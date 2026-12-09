//! Online authorisation by an issuer host over HTTP: the ARQC and its inputs go to the issuer, whose
//! Authorisation Response Code (8A) and Issuer Authentication Data (91) come back into the transaction.

use crate::sent_dol::{dol_values, SentDolData, SentDolRecorder};
use emvpt::{EmvConnection, EmvError};
use log::info;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Data objects a Visa CVN 10/18 ARQC is computed over, plus the ARQC (9F26) itself
const ARQC_TAGS: [&str; 12] = [
    "9F02", "9F03", "9F1A", "95", "5F2A", "9A", "9C", "9F37", "82", "9F36", "9F10", "9F26",
];

/// Authorisation request sent to the issuer host, hex is uppercase
#[derive(Serialize, Debug, PartialEq)]
pub struct AuthorisationRequest {
    pub pan: String,
    pub psn: String,
    pub tags: BTreeMap<String, String>,
}

/// The issuer host's decision, ARPC and CSU only on approval
#[derive(Deserialize, Debug, PartialEq)]
pub struct AuthorisationResponse {
    pub approved: bool,
    pub arc: String,
    pub arpc: Option<String>,
    pub csu: Option<String>,
}

/// Builds the authorisation request from the card and terminal data of the transaction, after the ARQC. The terminal data objects come
/// from `sent`, the DOL Related Data of the command the ARQC answered, as the card computed it over those bytes.
pub fn authorisation_request(
    connection: &EmvConnection,
    sent: &SentDolData,
) -> Result<AuthorisationRequest, String> {
    let tag_hex = |tag: &str| {
        connection
            .get_tag_value(tag)
            .map(hex::encode_upper)
            .ok_or(format!(
                "Tag {} is missing for the online authorisation",
                tag
            ))
    };
    let mut tags = ARQC_TAGS
        .iter()
        .map(|tag| Ok((tag.to_string(), tag_hex(tag)?)))
        .collect::<Result<BTreeMap<String, String>, String>>()?;
    let dol = connection.get_tag_value(sent.dol_tag).ok_or(format!(
        "DOL {} of the ARQC's command is missing",
        sent.dol_tag
    ))?;
    for (tag, value) in dol_values(dol, &sent.data)? {
        if let Some(sent_value) = tags.get_mut(&tag) {
            *sent_value = hex::encode_upper(value);
        }
    }
    Ok(AuthorisationRequest {
        // An odd length PAN is padded with 'F' (EMV Book 3, 4.3 compressed numeric)
        pan: tag_hex("5A")?.trim_end_matches('F').to_string(),
        psn: tag_hex("5F34")?,
        tags,
    })
}

/// Feeds the decision into the transaction: 8A from the ARC, and 91 (ARPC || CSU) for EXTERNAL AUTHENTICATE when approved
pub fn apply_authorisation(
    connection: &mut EmvConnection,
    response: &AuthorisationResponse,
) -> Result<(), String> {
    let decode = |name: &str, value: &str| {
        hex::decode(value).map_err(|err| format!("Invalid {} {:?}: {}", name, value, err))
    };
    connection.process_tag_as_tlv("8A", decode("ARC", &response.arc)?);
    if let (Some(arpc), Some(csu)) = (&response.arpc, &response.csu) {
        // CVN 18 Method 2 Issuer Authentication Data, EMV Book 2, 8.2.2
        connection.process_tag_as_tlv("91", decode("ARPC || CSU", &format!("{}{}", arpc, csu))?);
    }
    Ok(())
}

/// Where and as whom the terminal asks the issuer host for decisions
pub struct OnlineAuthorisation {
    /// The issuer host's authorisation URL
    pub url: String,
    /// AUTHORISATION_BEARER_TOKEN, sent as the bearer token
    pub bearer_token: String,
    /// Installed as the connection's APDU hook, records what the ARQC was computed over
    pub sent_dol: SentDolRecorder,
}

/// Posts the authorisation request to the issuer host, any non-2xx status (401 included) is an error
pub fn request_authorisation(
    online: &OnlineAuthorisation,
    request: &AuthorisationRequest,
) -> Result<AuthorisationResponse, String> {
    ureq::post(&online.url)
        .header("Authorization", format!("Bearer {}", online.bearer_token))
        .send_json(request)
        .and_then(|mut response| response.body_mut().read_json::<AuthorisationResponse>())
        .map_err(|err| format!("Online authorisation at {} failed: {}", online.url, err))
}

/// Online authorisation of the card's ARQC by the issuer host, then issuer authentication on the contact interface
pub fn authorise_online(
    connection: &mut EmvConnection,
    online: &OnlineAuthorisation,
) -> Result<(), EmvError> {
    // Without approved ARCs emvpt ignores 8A and falls back to its simulated decision, so refuse to run like that
    if connection
        .settings
        .terminal
        .online_approved_authorisation_response_codes
        .is_none()
    {
        return Err(EmvError::Callback(
            "Online authorisation needs terminal.online_approved_authorisation_response_codes, e.g. ['00'], in the settings"
                .to_string(),
        ));
    }
    let sent = online.sent_dol.last().ok_or_else(|| {
        EmvError::Callback(
            "No GET PROCESSING OPTIONS or GENERATE AC was recorded for the ARQC".to_string(),
        )
    })?;
    let request = authorisation_request(connection, &sent).map_err(EmvError::Callback)?;
    // Logged as the exact JSON body so a run can be replayed against the host
    info!(
        "Online authorisation request: {}",
        serde_json::to_string(&request).map_err(|err| EmvError::Callback(err.to_string()))?
    );
    let response = request_authorisation(online, &request).map_err(EmvError::Callback)?;
    info!("Online authorisation: {:?}", response);
    apply_authorisation(connection, &response).map_err(EmvError::Callback)?;
    // a contactless card has left the field after its ARQC (Book C-3 qVSDC), only a contact card can take the ARPC
    if !connection.contactless {
        connection.handle_issuer_authentication_data()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::thread;

    const SETTINGS_FILE: &str = "../emvpt/src/config/settings.yaml";

    /// Contact GENERATE AC of the emv-card-simulator card
    const CONTACT_TAGS: [(&str, &str); 12] = [
        ("9F02", "000000001000"),
        ("9F03", "000000000000"),
        ("9F1A", "0840"),
        ("95", "0000000000"),
        ("5F2A", "0840"),
        ("9A", "261207"),
        ("9C", "00"),
        ("9F37", "12345678"),
        ("82", "3C00"),
        ("9F36", "00F1"),
        ("9F10", "06011203A4A002"),
        ("9F26", "D01C6A8AB4621B46"),
    ];

    /// CDOL1 of the emv-card-simulator card, the terminal data objects of CONTACT_TAGS
    const CDOL1: &str = "9F02069F03069F1A0295055F2A029A039C019F3704";

    /// The CDOL1 Related Data the contact GENERATE AC sent, the values of CONTACT_TAGS' terminal data objects
    fn contact_sent_dol() -> SentDolData {
        SentDolData {
            dol_tag: "8C",
            data: hex::decode(
                CONTACT_TAGS[..8]
                    .iter()
                    .map(|(_, value)| *value)
                    .collect::<String>(),
            )
            .unwrap(),
        }
    }

    fn connection_after_arqc() -> EmvConnection {
        let mut connection = EmvConnection::new(SETTINGS_FILE).unwrap();
        connection.add_tag("8C", hex::decode(CDOL1).unwrap());
        connection.add_tag("5A", hex::decode("4761739001010010").unwrap());
        connection.add_tag("5F34", hex::decode("01").unwrap());
        for (tag, value) in CONTACT_TAGS {
            connection.add_tag(tag, hex::decode(value).unwrap());
        }
        connection
    }

    #[test]
    fn authorisation_request_carries_card_identity_and_arqc_tags() {
        // Arrange
        let connection = connection_after_arqc();
        let expected = AuthorisationRequest {
            pan: "4761739001010010".to_string(),
            psn: "01".to_string(),
            tags: CONTACT_TAGS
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
    fn authorisation_request_takes_terminal_data_as_sent_to_the_card() {
        // Arrange
        let mut connection = connection_after_arqc();
        // the kernel sets TVR bits after the card computed its ARQC over the zeros it was sent
        connection.add_tag("95", hex::decode("8000000001").unwrap());
        let expected = Some("0000000000".to_string());

        // Act
        let request = authorisation_request(&connection, &contact_sent_dol()).unwrap();

        // Assert
        assert_eq!(request.tags.get("95").cloned(), expected);
    }

    #[test]
    fn apply_authorisation_sets_arc_and_issuer_authentication_data_on_approval() {
        // Arrange
        let mut connection = connection_after_arqc();
        let response = AuthorisationResponse {
            approved: true,
            arc: "3030".to_string(),
            arpc: Some("FBF8F182".to_string()),
            csu: Some("00000000".to_string()),
        };
        let expected = (
            Some(b"00".to_vec()),
            Some(hex::decode("FBF8F18200000000").unwrap()),
        );

        // Act
        apply_authorisation(&mut connection, &response).unwrap();

        // Assert
        let actual = (
            connection.get_tag_value("8A").cloned(),
            connection.get_tag_value("91").cloned(),
        );
        assert_eq!(actual, expected);
    }

    #[test]
    fn apply_authorisation_sets_only_arc_on_decline() {
        // Arrange
        let mut connection = connection_after_arqc();
        let response = AuthorisationResponse {
            approved: false,
            arc: "3035".to_string(),
            arpc: None,
            csu: None,
        };
        let expected = (Some(b"05".to_vec()), None);

        // Act
        apply_authorisation(&mut connection, &response).unwrap();

        // Assert
        let actual = (
            connection.get_tag_value("8A").cloned(),
            connection.get_tag_value("91").cloned(),
        );
        assert_eq!(actual, expected);
    }

    #[test]
    fn request_authorisation_posts_json_and_reads_decision() {
        // Arrange
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/authorisations", listener.local_addr().unwrap());
        // One-shot HTTP server: hands back the request line and body, answers with a canned approval
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut content_length = 0;
            let mut authorization = String::new();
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
            let response = r#"{"approved":true,"arc":"3030","arpc":"FBF8F182","csu":"00000000"}"#;
            write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                response.len(),
                response
            )
            .unwrap();
            (
                request_line,
                authorization,
                String::from_utf8(body).unwrap(),
            )
        });
        let request = authorisation_request(&connection_after_arqc(), &contact_sent_dol()).unwrap();
        let expected_response = AuthorisationResponse {
            approved: true,
            arc: "3030".to_string(),
            arpc: Some("FBF8F182".to_string()),
            csu: Some("00000000".to_string()),
        };
        let expected = (
            expected_response,
            "POST /authorisations HTTP/1.1\r\n".to_string(),
            "Bearer test-bearer-token".to_string(),
            serde_json::to_value(&request).unwrap(),
        );
        let online = OnlineAuthorisation {
            url,
            bearer_token: "test-bearer-token".to_string(),
            sent_dol: SentDolRecorder::default(),
        };

        // Act
        let response = request_authorisation(&online, &request).unwrap();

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
    fn authorise_online_refuses_settings_without_approved_arcs() {
        // Arrange
        let mut connection = connection_after_arqc();
        connection
            .settings
            .terminal
            .online_approved_authorisation_response_codes = None;
        let online = OnlineAuthorisation {
            url: "http://127.0.0.1:9/authorisations".to_string(),
            bearer_token: "test-bearer-token".to_string(),
            sent_dol: SentDolRecorder::default(),
        };

        // Act
        let actual = authorise_online(&mut connection, &online);

        // Assert
        assert!(
            matches!(actual, Err(EmvError::Callback(msg)) if msg.contains("online_approved_authorisation_response_codes"))
        );
    }
}
