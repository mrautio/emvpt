#[cfg(feature = "online-authorisation")]
mod authorisation;
#[cfg(feature = "online-authorisation")]
mod sent_dol;

use clap::{Parser, ValueEnum};
use hex;
use log::{debug, info, log, warn, Level, LevelFilter};
use log4rs;
use log4rs::append::file::FileAppender;
use log4rs::config::{Appender, Config, Logger, Root};
use log4rs::encode::pattern::PatternEncoder;
use pcsc::{Card, Context, Protocols, Scope, ShareMode, MAX_ATR_SIZE, MAX_BUFFER_SIZE};
use regex::Regex;
use std::fmt;
use std::io::{self, Write};
use std::path::PathBuf;
use std::str;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::{thread, time};

use emvpt::*;

static INTERACTIVE: AtomicBool = AtomicBool::new(false);
static PIN_OPTION: OnceLock<Option<String>> = OnceLock::new();
static LOG_TO_FILE: AtomicBool = AtomicBool::new(false);

/// Log the transaction outcome, echoing it to the terminal when logs are written to a file
fn report_outcome(level: Level, message: &str) {
    log!(level, "{}", message);

    if LOG_TO_FILE.load(Ordering::Relaxed) {
        if level == Level::Error {
            eprintln!("{}", message);
        } else {
            println!("{}", message);
        }
    }
}

fn print_prompt() -> Result<(), EmvError> {
    print!("> ");
    io::stdout()
        .flush()
        .map_err(|err| EmvError::Callback(err.to_string()))
}

pub enum ReaderError {
    ReaderConnectionFailed(String),
    ReaderNotFound,
    CardConnectionFailed(String),
    CardNotFound,
}

impl fmt::Display for ReaderError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ReaderError::ReaderConnectionFailed(msg) => write!(f, "{}", msg),
            ReaderError::ReaderNotFound => write!(f, "Reader not found"),
            ReaderError::CardConnectionFailed(msg) => write!(f, "{}", msg),
            ReaderError::CardNotFound => write!(f, "Card not found"),
        }
    }
}

/// Card interface of the transaction
#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum CardInterface {
    /// Deduce the interface from the card reader name
    Auto,
    /// Contact chip transaction
    Contact,
    /// Contactless transaction
    Contactless,
}

pub struct SmartCardConnection {
    ctx: Option<Context>,
    card: Option<Card>,
    pub contactless: bool,
    interface: CardInterface,
}

impl ApduInterface for SmartCardConnection {
    fn send_apdu(&self, apdu: &[u8]) -> Result<Vec<u8>, EmvError> {
        let Some(card) = self.card.as_ref() else {
            return Err(EmvError::Interface("Card not connected".to_string()));
        };

        let mut apdu_response_buffer = [0; MAX_BUFFER_SIZE];
        let response = card
            .transmit(apdu, &mut apdu_response_buffer)
            .map_err(|err| EmvError::Interface(format!("Transmit failed: {}", err)))?;

        Ok(response.to_vec())
    }
}

impl SmartCardConnection {
    pub fn new(interface: CardInterface) -> SmartCardConnection {
        SmartCardConnection {
            ctx: None,
            card: None,
            contactless: false,
            interface: interface,
        }
    }

    // Dual interface readers list the contactless interface as a separate PICC / contactless reader
    fn is_contactless_reader(reader_name: &str) -> bool {
        Regex::new(r"(?i)^ACS ACR12|PICC|contactless")
            .unwrap()
            .is_match(reader_name)
    }

    pub fn connect_to_card(&mut self) -> Result<(), ReaderError> {
        if !self.ctx.is_some() {
            self.ctx = match Context::establish(Scope::User) {
                Ok(ctx) => Some(ctx),
                Err(err) => {
                    return Err(ReaderError::ReaderConnectionFailed(format!(
                        "Failed to establish context: {}",
                        err
                    )));
                }
            };
        }

        let ctx = self.ctx.as_ref().unwrap();
        let readers_size = match ctx.list_readers_len() {
            Ok(readers_size) => readers_size,
            Err(err) => {
                return Err(ReaderError::ReaderConnectionFailed(format!(
                    "Failed to list readers size: {}",
                    err
                )));
            }
        };

        let mut readers_buf = vec![0; readers_size];
        let readers = match ctx.list_readers(&mut readers_buf) {
            Ok(readers) => readers,
            Err(err) => {
                return Err(ReaderError::ReaderConnectionFailed(format!(
                    "Failed to list readers: {}",
                    err
                )));
            }
        };

        // With an explicit interface the readers of that interface are tried first. A reader that does not look like one of
        // that interface is still used if it is the only one with a card, the interface is then taken as given.
        let mut readers: Vec<_> = readers
            .map(|reader| {
                let contactless_reader =
                    SmartCardConnection::is_contactless_reader(&reader.to_string_lossy());
                (reader, contactless_reader)
            })
            .collect();
        match self.interface {
            CardInterface::Auto => (),
            CardInterface::Contact => readers.sort_by_key(|(_, contactless)| *contactless),
            CardInterface::Contactless => readers.sort_by_key(|(_, contactless)| !*contactless),
        }

        for (reader, contactless_reader) in readers {
            self.card = match ctx.connect(reader, ShareMode::Shared, Protocols::ANY) {
                Ok(card) => {
                    self.contactless = match self.interface {
                        CardInterface::Auto => contactless_reader,
                        CardInterface::Contact => false,
                        CardInterface::Contactless => true,
                    };

                    if self.contactless != contactless_reader {
                        warn!(
                            "Card reader {:?} is deemed {}, {} interface used as requested",
                            reader,
                            if contactless_reader {
                                "contactless"
                            } else {
                                "contact"
                            },
                            if self.contactless {
                                "contactless"
                            } else {
                                "contact"
                            }
                        );
                    }

                    debug!(
                        "Card reader: {:?}, contactless:{}",
                        reader, self.contactless
                    );

                    Some(card)
                }
                _ => None,
            };

            if self.card.is_some() {
                break;
            }
        }

        if self.card.is_some() {
            const MAX_NAME_SIZE: usize = 2048;
            let mut names_buffer = [0; MAX_NAME_SIZE];
            let mut atr_buffer = [0; MAX_ATR_SIZE];
            let card_status = self
                .card
                .as_ref()
                .unwrap()
                .status2(&mut names_buffer, &mut atr_buffer)
                .unwrap();

            // https://www.eftlab.com/knowledge-base/171-atr-list-full/
            debug!(
                "Card ATR:\n{}",
                format!("{:02X?}", card_status.atr()).replace(
                    |c: char| !(c.is_ascii_alphanumeric() || c.is_ascii_whitespace()),
                    ""
                )
            );
            debug!("Card protocol: {:?}", card_status.protocol2().unwrap());
        } else {
            return Err(ReaderError::CardNotFound);
        }

        Ok(())
    }
}

fn pse_application_select(applications: &[EmvApplication]) -> Result<EmvApplication, EmvError> {
    let user_interactive = INTERACTIVE.load(Ordering::Relaxed);

    if user_interactive && applications.len() > 1 {
        println!("Select payment application:");
        for i in 0..applications.len() {
            println!(
                "{:02}. {}",
                i + 1,
                String::from_utf8_lossy(&applications[i].label)
            );
        }

        print_prompt()?;

        let mut stdin_buffer = String::new();
        io::stdin()
            .read_line(&mut stdin_buffer)
            .map_err(|err| EmvError::Callback(err.to_string()))?;

        return stdin_buffer
            .trim()
            .parse::<usize>()
            .ok()
            .and_then(|i| applications.get(i.checked_sub(1)?))
            .cloned()
            .ok_or_else(|| EmvError::Callback("Invalid application selection".to_string()));
    }

    Ok(applications[0].clone())
}

fn pin_entry() -> Result<String, EmvError> {
    let user_interactive = INTERACTIVE.load(Ordering::Relaxed);
    if let Some(Some(pin)) = PIN_OPTION.get() {
        return Ok(pin.clone());
    }

    if user_interactive {
        println!("Enter PIN:");
        print_prompt()?;

        return rpassword::read_password()
            .map(|pin| pin.trim().to_string())
            .map_err(|err| EmvError::Callback(err.to_string()));
    }

    Ok("".to_string())
}

fn amount_entry() -> Result<u64, EmvError> {
    let user_interactive = INTERACTIVE.load(Ordering::Relaxed);

    if user_interactive {
        println!("Enter amount:");
        print_prompt()?;
        let mut stdin_buffer = String::new();
        io::stdin()
            .read_line(&mut stdin_buffer)
            .map_err(|err| EmvError::Callback(err.to_string()))?;

        return match stdin_buffer.trim().parse::<f64>() {
            Ok(amount) if amount >= 0.0 => Ok((amount * 100.0).round() as u64),
            _ => Err(EmvError::Callback("Invalid amount".to_string())),
        };
    }

    Ok(1)
}

#[derive(Parser)]
#[command(version = "0.1")]
#[command(about = "EMV transaction simulation", long_about = None)]
struct Args {
    /// Simulate payment terminal purchase sequence
    #[arg(long, default_value_t = false)]
    interactive: bool,

    /// Print all read or generated tags
    #[arg(long = "print-tags", default_value_t = false)]
    print_tags: bool,

    /// Censor sensitive data from the output
    #[arg(long = "censor-sensitive-fields", default_value_t = false)]
    censor_sensitive_fields: bool,

    /// Exit after connecting the card
    #[arg(long = "stop-after-connect", default_value_t = false)]
    stop_after_connect: bool,

    /// Stop processing transaction after card data has been read
    #[arg(long = "stop-after-read", default_value_t = false)]
    stop_after_read: bool,

    /// Card PIN code to be used when PIN code is required
    #[arg(short, long, value_name = "PIN CODE")]
    pin: Option<String>,

    /// Terminal settings file
    #[arg(
        short,
        long,
        value_name = "settings file",
        default_value = "config/settings.yaml"
    )]
    settings: PathBuf,

    /// Print TLV data in human readable form
    #[arg(long, value_name = "TLV")]
    print_tlv: Option<String>,

    /// Card interface, auto deduces it from the card reader name
    #[arg(long, value_enum, default_value_t = CardInterface::Auto)]
    interface: CardInterface,

    /// Write logs to a file instead of stdout
    #[arg(long = "log-file", value_name = "log file")]
    log_file: Option<PathBuf>,

    /// Issuer host URL the ARQC is posted to for online authorisation (JSON, see README), simulated without it
    #[cfg(feature = "online-authorisation")]
    #[arg(long = "authorisation-url", value_name = "URL")]
    authorisation_url: Option<String>,
}

fn init_logging(log_file: Option<&PathBuf>) -> Result<(), String> {
    let Some(log_file) = log_file else {
        return log4rs::init_file("config/log4rs.yaml", Default::default())
            .map_err(|err| err.to_string());
    };

    let file_appender = FileAppender::builder()
        .encoder(Box::new(PatternEncoder::new(
            "{d(%Y-%m-%d %H:%M:%S%.6f %Z)} {l} {t} - {m}{n}",
        )))
        .build(log_file)
        .map_err(|err| format!("{}: {}", log_file.display(), err))?;

    let config = Config::builder()
        .appender(Appender::builder().build("file", Box::new(file_appender)))
        // ureq_proto traces raw HTTP bytes, the bearer token included
        .logger(Logger::builder().build("ureq_proto", LevelFilter::Debug))
        .build(Root::builder().appender("file").build(LevelFilter::Trace))
        .map_err(|err| err.to_string())?;

    log4rs::init_config(config)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

fn run() -> Result<Option<String>, String> {
    let args = Args::parse();

    if let Err(err) = init_logging(args.log_file.as_ref()) {
        eprintln!("Failed to initialize logging: {}", err);
        std::process::exit(1);
    }
    LOG_TO_FILE.store(args.log_file.is_some(), Ordering::Relaxed);

    INTERACTIVE.store(args.interactive, Ordering::Relaxed);
    let _ = PIN_OPTION.set(args.pin);
    let user_interactive = INTERACTIVE.load(Ordering::Relaxed);
    let censor_sensitive_fields = args.censor_sensitive_fields;
    let stop_after_connect = args.stop_after_connect;
    let stop_after_read = args.stop_after_read;
    let print_tags = args.print_tags;
    let print_tlv = args.print_tlv;
    let mut connection =
        EmvConnection::new(&args.settings.to_string_lossy()).map_err(|err| err.to_string())?;

    connection.settings.censor_sensitive_fields = censor_sensitive_fields;
    connection.pse_application_select_callback = Some(Box::new(pse_application_select));
    connection.pin_callback = Some(Box::new(pin_entry));

    #[cfg(feature = "online-authorisation")]
    let online_authorisation = match &args.authorisation_url {
        Some(url) => {
            // The bearer token is a secret, so it comes from the environment, never the command line
            let bearer_token = std::env::var("AUTHORISATION_BEARER_TOKEN").map_err(|_| {
                "--authorisation-url needs AUTHORISATION_BEARER_TOKEN in the environment"
            })?;
            let online = authorisation::OnlineAuthorisation::new(
                url.clone(),
                bearer_token,
                &connection.settings,
            )?;
            connection.apdu_hook = Some(Box::new(online.sent_dol.clone()));
            Some(online)
        }
        None => None,
    };
    #[cfg(feature = "online-authorisation")]
    let issuer_host = online_authorisation.as_ref().map(|online| {
        move |connection: &mut EmvConnection| authorisation::authorise_online(connection, online)
    });
    #[cfg(not(feature = "online-authorisation"))]
    let issuer_host: Option<fn(&mut EmvConnection) -> Result<bool, EmvError>> = None;
    let has_issuer_host = issuer_host.is_some();

    if print_tlv.is_some() {
        let tlv_hex_data = print_tlv
            .unwrap()
            .replace(|c: char| !(c.is_ascii_alphanumeric()), "");
        let tlv_data = hex::decode(&tlv_hex_data).map_err(|err| err.to_string())?;
        if censor_sensitive_fields {
            info!("input TLV:\n{}", connection.censored_tlv_hex(&tlv_data));
        } else {
            info!("input TLV: {}", tlv_hex_data);
        }
        connection.process_tlv(&tlv_data[..], 0);
        return Ok(None);
    }

    let purchase_amount = amount_entry().map_err(|err| err.to_string())?;

    let mut smart_card_connection = SmartCardConnection::new(args.interface);

    if let Err(err) = smart_card_connection.connect_to_card() {
        match err {
            ReaderError::CardNotFound => {
                if user_interactive {
                    println!("Please insert card");

                    loop {
                        match smart_card_connection.connect_to_card() {
                            Ok(_) => break,
                            Err(err) => match err {
                                ReaderError::CardNotFound => {
                                    thread::sleep(time::Duration::from_millis(250));
                                }
                                err => {
                                    return Err(format!("Could not connect to the reader: {}", err))
                                }
                            },
                        }
                    }
                } else {
                    return Err("Card not found.".to_string());
                }
            }
            err => return Err(format!("Could not connect to the reader: {}", err)),
        }
    }

    if stop_after_connect {
        return Ok(None);
    }

    connection.contactless = smart_card_connection.contactless;
    connection.interface = Some(Box::new(smart_card_connection));

    let outcome = purchase(
        &mut connection,
        purchase_amount,
        stop_after_read,
        issuer_host,
    )
    .map_err(|err| format!("Transaction terminated: {}", err))?;

    let decided_by = |went_online: bool| match (has_issuer_host, went_online) {
        (_, true) => "the online authorisation",
        (true, false) => "the simulated online authorisation, unable to go online",
        (false, false) => "the simulated online authorisation",
    };
    match outcome {
        // The ARQC of a contactless card is the Online Request outcome, without an authorisation host the online authorisation
        // decision is simulated
        Some(PurchaseOutcome {
            online_authorisation: Some(decision),
            went_online,
            ..
        }) => match decision {
            CryptogramType::TransactionCertificate => report_outcome(
                Level::Info,
                &format!("Purchase approved by {}! Application cryptogram: ARQC (Authorisation Request Cryptogram)", decided_by(went_online)),
            ),
            _ => report_outcome(
                Level::Warn,
                &format!("Purchase declined by {}! Application cryptogram: ARQC (Authorisation Request Cryptogram)", decided_by(went_online)),
            ),
        },
        Some(PurchaseOutcome {
            card_cryptogram_type: CryptogramType::TransactionCertificate,
            ..
        }) => report_outcome(
            Level::Info,
            "Purchase successful! Application cryptogram: TC (Transaction Certificate)",
        ),
        Some(PurchaseOutcome {
            card_cryptogram_type: CryptogramType::ApplicationAuthenticationCryptogram,
            ..
        }) => report_outcome(
            Level::Warn,
            "Purchase unsuccessful! Application cryptogram: AAC (Application Authentication Cryptogram)",
        ),
        Some(PurchaseOutcome {
            card_cryptogram_type: CryptogramType::AuthorisationRequestCryptogram,
            ..
        }) => report_outcome(
            Level::Warn,
            "Purchase unsuccessful! Application cryptogram: ARQC (Authorisation Request Cryptogram)",
        ),
        None => (),
    }

    if print_tags {
        connection.print_tags();
    }

    Ok(None)
}

/// Outcome of the purchase: the final cryptogram type of the card and the decision of the simulated online authorisation of a
/// contactless ARQC, which has no second GENERATE AC
struct PurchaseOutcome {
    card_cryptogram_type: CryptogramType,
    online_authorisation: Option<CryptogramType>,
    /// The issuer host's ARC decided, the terminal was able to go online
    went_online: bool,
}

/// Purchase sequence made of the transaction steps of the library, None when stopped after reading the card data. An ARQC goes
/// to `issuer_host`, which returns whether it went online.
fn purchase<F>(
    connection: &mut EmvConnection,
    purchase_amount: u64,
    stop_after_read: bool,
    issuer_host: Option<F>,
) -> Result<Option<PurchaseOutcome>, EmvError>
where
    F: Fn(&mut EmvConnection) -> Result<bool, EmvError>,
{
    let application = connection.select_payment_application()?;

    connection.process_settings()?;
    connection.add_tag(
        "9F02",
        bcdutil::ascii_to_bcd_n(format!("{}", purchase_amount).as_bytes(), 6)
            .map_err(|_| EmvError::Callback("Amount does not fit in 12 digits".to_string()))?,
    );

    connection.handle_get_processing_options()?;

    if stop_after_read {
        return Ok(None);
    }

    connection.handle_public_keys(&application)?;

    // EMV Book 3, 10.3: SDA, DDA or fDDA (EMV Contactless Book C-3, Annex C) here, CDA in GENERATE AC. A failure is set in TVR.
    connection.handle_offline_data_authentication()?;

    connection.handle_processing_restrictions()?;

    connection.handle_card_verification_methods()?;

    connection.handle_terminal_risk_management()?;

    connection.handle_terminal_action_analysis()?;

    let card_cryptogram_type = connection.handle_1st_generate_ac()?;
    let went_online = match (card_cryptogram_type, issuer_host) {
        (CryptogramType::AuthorisationRequestCryptogram, Some(issuer_host)) => {
            issuer_host(connection)?
        }
        _ => false,
    };
    let outcome = match card_cryptogram_type {
        CryptogramType::AuthorisationRequestCryptogram if connection.contactless => {
            PurchaseOutcome {
                card_cryptogram_type: card_cryptogram_type,
                online_authorisation: Some(connection.handle_2nd_generate_ac()?),
                went_online,
            }
        }
        CryptogramType::AuthorisationRequestCryptogram => PurchaseOutcome {
            card_cryptogram_type: connection.handle_2nd_generate_ac()?,
            online_authorisation: None,
            went_online,
        },
        _ => PurchaseOutcome {
            card_cryptogram_type: card_cryptogram_type,
            online_authorisation: None,
            went_online,
        },
    };

    Ok(Some(outcome))
}

fn main() {
    std::process::exit(match run() {
        Ok(None) => 0,
        Ok(msg) => {
            report_outcome(Level::Warn, &format!("{:?}", msg));
            0
        }
        Err(err) => {
            report_outcome(Level::Error, &err);
            1
        }
    });
}
