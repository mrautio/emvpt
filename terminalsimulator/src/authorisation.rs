//! Online authorisation by an issuer host over HTTPS. The terminal sends the DOL of the ARQC's command with its Related Data as
//! sent to the card, and the card's data objects of the response, so the host rebuilds the cryptogram input of its own scheme
//! and CVN. The host's Authorisation Response Code (8A) and Issuer Authentication Data (91) come back into the transaction.

use crate::sent_dol::{dol_values, SentDolData, SentDolRecorder};
use emvpt::{get_truncated_pan, EmvConnection, EmvError, Settings};
use log::{info, warn};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::Agent;

/// Card data objects of the ARQC response (EMV Book 3, 6.5.5.4) and the AIP, sent when the card has them
const CARD_TAGS: [&str; 5] = ["9F27", "9F36", "9F26", "9F10", "82"];

/// Hosts a plain HTTP URL may name, as the request then never leaves the machine
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Length range of Issuer Authentication Data, tag 91 (EMV Book 3, Annex A)
const ISSUER_AUTHENTICATION_DATA_LENGTH: std::ops::RangeInclusive<usize> = 8..=16;

/// The DOL of the command that produced the ARQC and its Related Data as sent to the card, hex is uppercase
#[derive(Serialize, Debug, PartialEq)]
pub struct SentDol {
    /// '9F38' (PDOL) or '8C' (CDOL1)
    pub tag: String,
    pub value: String,
    pub data: String,
}

/// Authorisation request sent to the issuer host, hex is uppercase
#[derive(Serialize, Debug, PartialEq)]
pub struct AuthorisationRequest {
    pub pan: String,
    /// None when the card has no PAN Sequence Number (5F34)
    pub psn: Option<String>,
    pub dol: SentDol,
    /// The card's data objects of CARD_TAGS it has, by tag
    pub card: BTreeMap<String, String>,
}

/// The issuer host's answer, hex. The terminal decides from the ARC (online_approved_authorisation_response_codes).
#[derive(Deserialize, Debug, PartialEq)]
pub struct AuthorisationResponse {
    pub arc: String,
    /// Tag 91 as is, the terminal doesn't need to know the ARPC method
    pub issuer_authentication_data: Option<String>,
}

/// Builds the authorisation request after the ARQC from `sent`, the DOL Related Data of the command the ARQC answered
pub fn authorisation_request(
    connection: &EmvConnection,
    sent: &SentDolData,
) -> Result<AuthorisationRequest, String> {
    let dol = connection.get_tag_value(sent.dol_tag).ok_or(format!(
        "DOL {} of the ARQC's command is missing",
        sent.dol_tag
    ))?;
    let pan = connection
        .get_tag_value("5A")
        .ok_or("PAN (5A) is missing for the online authorisation")?;
    let card = CARD_TAGS
        .iter()
        .filter_map(|tag| {
            connection
                .get_tag_value(tag)
                .map(|value| (tag.to_string(), hex::encode_upper(value)))
        })
        .collect();
    Ok(AuthorisationRequest {
        // An odd length PAN is padded with 'F' (EMV Book 3, 4.3 compressed numeric)
        pan: hex::encode_upper(pan).trim_end_matches('F').to_string(),
        psn: connection.get_tag_value("5F34").map(hex::encode_upper),
        dol: SentDol {
            tag: sent.dol_tag.to_string(),
            value: hex::encode_upper(dol),
            data: hex::encode_upper(&sent.data),
        },
        card,
    })
}

/// The request as logged: the exact JSON body so a run can be replayed against the host, or with --censor-sensitive-fields the
/// truncated PAN and the data objects censored like the rest of the logs
pub fn request_log(
    connection: &EmvConnection,
    request: &AuthorisationRequest,
) -> Result<String, String> {
    if !connection.settings.censor_sensitive_fields {
        return serde_json::to_string(request).map_err(|err| err.to_string());
    }
    // The DOL values and card objects as TLV, so censored_tlv_hex masks each by the sensitivity of its tag
    let decode = |value: &str| hex::decode(value).map_err(|err| err.to_string());
    let sent = dol_values(&decode(&request.dol.value)?, &decode(&request.dol.data)?)?;
    let card = request
        .card
        .iter()
        .map(|(tag, value)| Ok((tag.clone(), decode(value)?)))
        .collect::<Result<Vec<_>, String>>()?;
    let mut tlv = Vec::new();
    for (tag, value) in sent.iter().chain(card.iter()) {
        tlv.extend(decode(tag)?);
        // EMV Book 3, Annex B2: a length over 127 takes a '81' byte first, DOL lengths are one byte
        if value.len() > 127 {
            tlv.push(0x81);
        }
        tlv.push(value.len() as u8);
        tlv.extend(value);
    }
    Ok(format!(
        "PAN {}, PSN {:?}, {} Related Data and card data objects:\n{}",
        get_truncated_pan(&request.pan),
        request.psn,
        request.dol.tag,
        connection.censored_tlv_hex(&tlv)
    ))
}

/// Feeds the decision into the transaction after checking it: 8A, and 91 for EXTERNAL AUTHENTICATE when the host sent it
pub fn apply_authorisation(
    connection: &mut EmvConnection,
    response: &AuthorisationResponse,
) -> Result<(), String> {
    let decode = |name: &str, value: &str| {
        hex::decode(value).map_err(|err| format!("Invalid {} {:?}: {}", name, value, err))
    };
    let arc = decode("ARC", &response.arc)?;
    if arc.len() != 2 {
        return Err(format!("ARC {:?} is not 2 bytes", response.arc));
    }
    let issuer_authentication_data = match &response.issuer_authentication_data {
        Some(value) => {
            let data = decode("Issuer Authentication Data", value)?;
            if !ISSUER_AUTHENTICATION_DATA_LENGTH.contains(&data.len()) {
                return Err(format!(
                    "Issuer Authentication Data {:?} is not 8 to 16 bytes",
                    value
                ));
            }
            Some(data)
        }
        None => None,
    };
    connection.process_tag_as_tlv("8A", arc);
    if let Some(data) = issuer_authentication_data {
        connection.process_tag_as_tlv("91", data);
    }
    Ok(())
}

/// Where and as whom the terminal asks the issuer host for decisions
pub struct OnlineAuthorisation {
    pub url: String,
    /// AUTHORISATION_BEARER_TOKEN, sent as the bearer token
    pub bearer_token: String,
    agent: Agent,
    /// Installed as the connection's APDU hook, records what the ARQC was computed over
    pub sent_dol: SentDolRecorder,
}

impl OnlineAuthorisation {
    /// Refuses a URL or settings that can't work before any card is read
    pub fn new(
        url: String,
        bearer_token: String,
        settings: &Settings,
    ) -> Result<OnlineAuthorisation, String> {
        let uri: ureq::http::Uri = url
            .parse()
            .map_err(|err| format!("Invalid --authorisation-url {}: {}", url, err))?;
        match (uri.scheme_str(), uri.host()) {
            (Some("https"), Some(_)) => (),
            (Some("http"), Some(host)) if LOOPBACK_HOSTS.contains(&host) => (),
            _ => {
                return Err(format!(
                    "--authorisation-url {} must be https, plain http is only for localhost, 127.0.0.1 and [::1]",
                    url
                ))
            }
        }
        // Without approved ARCs emvpt ignores 8A and falls back to its simulated decision
        if settings
            .terminal
            .online_approved_authorisation_response_codes
            .is_none()
        {
            return Err(
                "Online authorisation needs terminal.online_approved_authorisation_response_codes, e.g. ['00'], in the settings"
                    .to_string(),
            );
        }
        let timeouts = &settings.online_authorisation;
        let agent: Agent = Agent::config_builder()
            .timeout_connect(Some(Duration::from_millis(timeouts.connect_timeout_ms)))
            .timeout_global(Some(Duration::from_millis(timeouts.timeout_ms)))
            // a redirect could move the request, bearer token and PAN included, to another host or to plain HTTP
            .max_redirects(0)
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .into();
        Ok(OnlineAuthorisation {
            url,
            bearer_token,
            agent,
            sent_dol: SentDolRecorder::default(),
        })
    }
}

/// Posts the authorisation request to the issuer host, any status but 2xx is an error
pub fn request_authorisation(
    online: &OnlineAuthorisation,
    request: &AuthorisationRequest,
) -> Result<AuthorisationResponse, String> {
    let failed = |err: String| format!("Online authorisation at {} failed: {}", online.url, err);
    let mut response = online
        .agent
        .post(&online.url)
        .header("Authorization", format!("Bearer {}", online.bearer_token))
        .send_json(request)
        .map_err(|err| failed(err.to_string()))?;
    // 4xx and 5xx are already errors, a 3xx comes back as is with redirects off
    if !response.status().is_success() {
        return Err(failed(format!("status {}", response.status())));
    }
    response
        .body_mut()
        .read_json::<AuthorisationResponse>()
        .map_err(|err| failed(err.to_string()))
}

/// Online authorisation of the card's ARQC by the issuer host, then issuer authentication on the contact interface. Returns
/// false when the terminal was unable to go online: the transaction goes on without 8A, as without a host.
pub fn authorise_online(
    connection: &mut EmvConnection,
    online: &OnlineAuthorisation,
) -> Result<bool, EmvError> {
    let decision = online
        .sent_dol
        .last()
        .ok_or_else(|| {
            "No GET PROCESSING OPTIONS or GENERATE AC was recorded for the ARQC".to_string()
        })
        .and_then(|sent| authorisation_request(connection, &sent))
        .and_then(|request| {
            info!(
                "Online authorisation request: {}",
                request_log(connection, &request)?
            );
            request_authorisation(online, &request)
        })
        .and_then(|response| {
            info!("Online authorisation response: {:?}", response);
            apply_authorisation(connection, &response)
        });
    if let Err(err) = decision {
        // EMV Book 4, A6: without 8A the terminal decides as unable to go online, the same as without a host
        warn!("Unable to go online: {}", err);
        return Ok(false);
    }
    // a contactless card has left the field after its ARQC (Book C-3 qVSDC), only a contact card can take 91
    if !connection.contactless {
        connection.handle_issuer_authentication_data()?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use emvpt::ApduHook;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::thread;

    const SETTINGS_FILE: &str = "../emvpt/src/config/settings.yaml";

    /// CDOL1 of the emv-card-simulator card
    const CDOL1: &str = "9F02069F03069F1A0295055F2A029A039C019F3704";
    /// The CDOL1 Related Data its contact GENERATE AC sent
    const CDOL1_DATA: &str = concat!(
        "000000001000",
        "000000000000",
        "0840",
        "0000000000",
        "0840",
        "261207",
        "00",
        "12345678"
    );

    /// The card's data objects after its contact GENERATE AC
    const CARD: [(&str, &str); 5] = [
        ("9F27", "80"),
        ("9F36", "00F1"),
        ("9F26", "D01C6A8AB4621B46"),
        ("9F10", "06011203A4A002"),
        ("82", "3C00"),
    ];

    fn contact_sent_dol() -> SentDolData {
        SentDolData {
            dol_tag: "8C",
            data: hex::decode(CDOL1_DATA).unwrap(),
        }
    }

    fn connection_after_arqc() -> EmvConnection {
        let mut connection = EmvConnection::new(SETTINGS_FILE).unwrap();
        connection.add_tag("8C", hex::decode(CDOL1).unwrap());
        connection.add_tag("5A", hex::decode("4761739001010010").unwrap());
        connection.add_tag("5F34", hex::decode("01").unwrap());
        for (tag, value) in CARD {
            connection.add_tag(tag, hex::decode(value).unwrap());
        }
        connection
    }

    /// The default settings with the approved ARC an online terminal is configured with
    fn online_settings() -> Settings {
        let mut settings = connection_after_arqc().settings;
        settings
            .terminal
            .online_approved_authorisation_response_codes = Some(vec!["00".to_string()]);
        settings
    }

    fn online(url: &str) -> OnlineAuthorisation {
        let mut settings = online_settings();
        settings.online_authorisation.timeout_ms = 500;
        OnlineAuthorisation::new(url.to_string(), "test-bearer-token".to_string(), &settings)
            .unwrap()
    }

    /// One-shot HTTP server: answers `response` and hands back the request line, the Authorization header and the body
    fn serve_once(response: String) -> (String, thread::JoinHandle<(String, String, String)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/authorisations", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let (mut content_length, mut authorization) = (0, String::new());
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header == "\r\n" {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = value.trim().parse().unwrap();
                }
                if let Some(value) = header.strip_prefix("authorization:") {
                    authorization = value.trim().to_string();
                }
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).unwrap();
            reader.get_mut().write_all(response.as_bytes()).unwrap();
            (
                request_line,
                authorization,
                String::from_utf8(body).unwrap(),
            )
        });
        (url, server)
    }

    fn json_response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
    }

    fn arc_and_issuer_authentication_data(
        connection: &EmvConnection,
    ) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        (
            connection.get_tag_value("8A").cloned(),
            connection.get_tag_value("91").cloned(),
        )
    }

    #[test]
    fn authorisation_request_carries_the_dol_as_sent_and_the_card_objects() {
        // Arrange
        let mut connection = connection_after_arqc();
        // the kernel sets TVR bits after the card computed its ARQC over the zeros it was sent
        connection.add_tag("95", hex::decode("8000000001").unwrap());
        let expected = AuthorisationRequest {
            pan: "4761739001010010".to_string(),
            psn: Some("01".to_string()),
            dol: SentDol {
                tag: "8C".to_string(),
                value: CDOL1.to_string(),
                data: CDOL1_DATA.to_string(),
            },
            card: CARD
                .iter()
                .map(|(tag, value)| (tag.to_string(), value.to_string()))
                .collect(),
        };

        // Act
        let actual = authorisation_request(&connection, &contact_sent_dol()).unwrap();

        // Assert
        assert_eq!(actual, expected);
    }

    #[test]
    fn request_log_truncates_the_pan_when_censoring() {
        // Arrange
        let mut connection = connection_after_arqc();
        connection.settings.censor_sensitive_fields = true;
        let request = authorisation_request(&connection, &contact_sent_dol()).unwrap();

        // Act
        let actual = request_log(&connection, &request).unwrap();

        // Assert
        assert!(
            actual.contains(&get_truncated_pan("4761739001010010"))
                && !actual.contains("4761739001010010")
        );
    }

    #[test]
    fn apply_authorisation_sets_arc_and_issuer_authentication_data() {
        // Arrange
        let mut connection = connection_after_arqc();
        let response = AuthorisationResponse {
            arc: "3030".to_string(),
            issuer_authentication_data: Some("FBF8F18200000000".to_string()),
        };
        let expected = (
            Some(b"00".to_vec()),
            Some(hex::decode("FBF8F18200000000").unwrap()),
        );

        // Act
        apply_authorisation(&mut connection, &response).unwrap();

        // Assert
        assert_eq!(arc_and_issuer_authentication_data(&connection), expected);
    }

    #[test]
    fn apply_authorisation_refuses_an_arc_that_is_not_two_bytes() {
        // Arrange
        let mut connection = connection_after_arqc();
        let response = AuthorisationResponse {
            arc: "303030".to_string(),
            issuer_authentication_data: None,
        };

        // Act
        let result = apply_authorisation(&mut connection, &response);

        // Assert
        assert!(result.is_err() && arc_and_issuer_authentication_data(&connection) == (None, None));
    }

    #[test]
    fn apply_authorisation_refuses_issuer_authentication_data_over_16_bytes() {
        // Arrange
        let mut connection = connection_after_arqc();
        // longer would overflow the one-byte Lc of EXTERNAL AUTHENTICATE
        let response = AuthorisationResponse {
            arc: "3030".to_string(),
            issuer_authentication_data: Some("00".repeat(17)),
        };

        // Act
        let result = apply_authorisation(&mut connection, &response);

        // Assert
        assert!(result.is_err() && arc_and_issuer_authentication_data(&connection) == (None, None));
    }

    #[test]
    fn new_refuses_plain_http_to_another_host() {
        // Arrange
        let settings = online_settings();

        // Act
        let result = OnlineAuthorisation::new(
            "http://issuer.example/authorisations".to_string(),
            "test-bearer-token".to_string(),
            &settings,
        );

        // Assert
        assert!(matches!(result, Err(msg) if msg.contains("https")));
    }

    #[test]
    fn new_allows_plain_http_to_loopback() {
        // Arrange
        let settings = online_settings();
        let urls = [
            "http://localhost:8000/a",
            "http://127.0.0.1:8000/a",
            "http://[::1]:8000/a",
        ];

        // Act
        let results: Vec<bool> = urls
            .iter()
            .map(|url| OnlineAuthorisation::new(url.to_string(), String::new(), &settings).is_ok())
            .collect();

        // Assert
        assert_eq!(results, vec![true, true, true]);
    }

    #[test]
    fn new_refuses_settings_without_approved_arcs() {
        // Arrange
        let mut settings = online_settings();
        settings
            .terminal
            .online_approved_authorisation_response_codes = None;

        // Act
        let result = OnlineAuthorisation::new(
            "https://issuer.example/authorisations".to_string(),
            "test-bearer-token".to_string(),
            &settings,
        );

        // Assert
        assert!(
            matches!(result, Err(msg) if msg.contains("online_approved_authorisation_response_codes"))
        );
    }

    #[test]
    fn request_authorisation_posts_json_and_reads_decision() {
        // Arrange
        let (url, server) = serve_once(json_response(
            r#"{"arc":"3030","issuer_authentication_data":"FBF8F18200000000"}"#,
        ));
        let request = authorisation_request(&connection_after_arqc(), &contact_sent_dol()).unwrap();
        let expected = (
            AuthorisationResponse {
                arc: "3030".to_string(),
                issuer_authentication_data: Some("FBF8F18200000000".to_string()),
            },
            "POST /authorisations HTTP/1.1\r\n".to_string(),
            "Bearer test-bearer-token".to_string(),
            serde_json::to_value(&request).unwrap(),
        );

        // Act
        let response = request_authorisation(&online(&url), &request).unwrap();

        // Assert
        let (request_line, authorization, body) = server.join().unwrap();
        // compare parsed JSON, ureq's serialisation whitespace isn't part of the contract
        let actual = (
            response,
            request_line,
            authorization,
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        );
        assert_eq!(actual, expected);
    }

    #[test]
    fn request_authorisation_does_not_follow_a_redirect() {
        // Arrange
        let (url, server) = serve_once(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://issuer.example/\r\nContent-Length: 0\r\n\r\n"
                .to_string(),
        );
        let request = authorisation_request(&connection_after_arqc(), &contact_sent_dol()).unwrap();

        // Act
        let result = request_authorisation(&online(&url), &request);

        // Assert
        server.join().unwrap();
        assert!(matches!(result, Err(msg) if msg.contains("307")));
    }

    #[test]
    fn request_authorisation_gives_up_on_a_silent_host() {
        // Arrange
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/authorisations", listener.local_addr().unwrap());
        let request = authorisation_request(&connection_after_arqc(), &contact_sent_dol()).unwrap();

        // Act
        let result = request_authorisation(&online(&url), &request);

        // Assert
        drop(listener);
        assert!(matches!(result, Err(msg) if msg.to_lowercase().contains("timeout")));
    }

    #[test]
    fn authorise_online_goes_on_without_arc_when_the_host_is_unreachable() {
        // Arrange
        let mut connection = connection_after_arqc();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let online = online(&format!("http://127.0.0.1:{}/authorisations", port));
        // CLA INS P1 P2, Lc 29, CDOL1 Related Data, Le
        let generate_ac = hex::decode(format!("80AE80001D{}00", CDOL1_DATA)).unwrap();
        online.sent_dol.on_exchange(&generate_ac, &[]);

        // Act
        let went_online = authorise_online(&mut connection, &online).unwrap();

        // Assert
        assert_eq!(
            (went_online, arc_and_issuer_authentication_data(&connection)),
            (false, (None, None))
        );
    }
}
