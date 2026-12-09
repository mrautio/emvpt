//! DOL Related Data the terminal actually sent the card. An ARQC is computed over these bytes, while the kernel may update the
//! same data objects (e.g. the TVR) afterwards, so the online authorisation must use them instead of the current tag values.

use emvpt::ApduHook;
use std::sync::{Arc, Mutex};

/// DOL Related Data of one command, with the tag of the DOL that describes it
#[derive(Clone, Debug, PartialEq)]
pub struct SentDolData {
    /// '9F38' (PDOL) for GET PROCESSING OPTIONS, '8C' (CDOL1) for GENERATE AC
    pub dol_tag: &'static str,
    pub data: Vec<u8>,
}

/// APDU hook keeping the DOL Related Data of the last GET PROCESSING OPTIONS or GENERATE AC sent
#[derive(Clone, Default)]
pub struct SentDolRecorder(Arc<Mutex<Option<SentDolData>>>);

impl SentDolRecorder {
    /// DOL Related Data of the last GET PROCESSING OPTIONS or GENERATE AC, None before either
    pub fn last(&self) -> Option<SentDolData> {
        self.0.lock().unwrap().clone()
    }
}

impl ApduHook for SentDolRecorder {
    fn on_exchange(&self, command: &[u8], _response: &[u8]) {
        let sent = match command {
            // CLA INS P1 P2 Lc data, the PDOL Related Data in Command Template '83' (EMV Book 3, 6.5.8.3)
            [0x80, 0xA8, _, _, lc, data @ ..] => match data.get(..*lc as usize) {
                Some([0x83, 0x81, length, value @ ..]) | Some([0x83, length, value @ ..]) => {
                    value.get(..*length as usize).map(|value| SentDolData {
                        dol_tag: "9F38",
                        data: value.to_vec(),
                    })
                }
                _ => None,
            },
            // the online request follows the first GENERATE AC, so its data is taken as the CDOL1 Related Data
            [0x80, 0xAE, _, _, lc, data @ ..] => {
                data.get(..*lc as usize).map(|value| SentDolData {
                    dol_tag: "8C",
                    data: value.to_vec(),
                })
            }
            _ => None,
        };
        if let Some(sent) = sent {
            *self.0.lock().unwrap() = Some(sent);
        }
    }
}

/// Splits DOL Related Data into the value of each data object of the DOL (EMV Book 3, 5.4), tags as uppercase hex
pub fn dol_values(dol: &[u8], data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let (mut dol, mut data) = (dol, data);
    let mut values = Vec::new();
    while let Some(first_byte) = dol.first() {
        // a tag continues past a first byte with b5..b1 all set, and past each next byte with b8 set (EMV Book 3, Annex B1)
        let mut tag_length = 1;
        if first_byte & 0x1F == 0x1F {
            while dol.get(tag_length).ok_or("DOL ends inside a tag")? & 0x80 != 0 {
                tag_length += 1;
            }
            tag_length += 1;
        }
        let length = *dol.get(tag_length).ok_or("DOL ends before a length")? as usize;
        let value = data
            .get(..length)
            .ok_or("DOL Related Data is shorter than its DOL")?;
        values.push((hex::encode_upper(&dol[..tag_length]), value.to_vec()));
        dol = &dol[tag_length + 1..];
        data = &data[length..];
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Visa PDOL of the emv-card-simulator card: 9F66 9F02 9F03 9F1A 95 5F2A 9A 9C 9F37
    const VISA_PDOL: &str = "9F66049F02069F03069F1A0295055F2A029A039C019F3704";
    /// Values for VISA_PDOL with the Unpredictable Number one byte short
    const SHORT_PDOL_DATA: &str = concat!(
        "32A04000",
        "000000001000",
        "000000000000",
        "0246",
        "0000000000",
        "0978",
        "261208",
        "00",
        "521523"
    );

    #[test]
    fn dol_values_splits_data_by_the_dol() {
        // Arrange
        let dol = hex::decode("9F02069505").unwrap();
        let data = hex::decode("0000000010008000000001").unwrap();
        let expected = vec![
            ("9F02".to_string(), hex::decode("000000001000").unwrap()),
            ("95".to_string(), hex::decode("8000000001").unwrap()),
        ];

        // Act
        let actual = dol_values(&dol, &data).unwrap();

        // Assert
        assert_eq!(actual, expected);
    }

    #[test]
    fn dol_values_refuses_data_shorter_than_the_dol() {
        // Arrange
        let dol = hex::decode(VISA_PDOL).unwrap();
        let data = hex::decode(SHORT_PDOL_DATA).unwrap();

        // Act
        let actual = dol_values(&dol, &data);

        // Assert
        assert!(actual.is_err());
    }

    #[test]
    fn recorder_keeps_the_pdol_data_of_get_processing_options() {
        // Arrange
        let recorder = SentDolRecorder::default();
        let command = hex::decode("80A80000058303AABBCC00").unwrap();
        let expected = Some(SentDolData {
            dol_tag: "9F38",
            data: hex::decode("AABBCC").unwrap(),
        });

        // Act
        recorder.on_exchange(&command, &hex::decode("9000").unwrap());

        // Assert
        assert_eq!(recorder.last(), expected);
    }

    #[test]
    fn recorder_keeps_the_cdol1_data_of_generate_ac() {
        // Arrange
        let recorder = SentDolRecorder::default();
        let gpo = hex::decode("80A80000058303AABBCC00").unwrap();
        let generate_ac = hex::decode("80AE800002DDEE00").unwrap();
        let expected = Some(SentDolData {
            dol_tag: "8C",
            data: hex::decode("DDEE").unwrap(),
        });

        // Act
        recorder.on_exchange(&gpo, &[]);
        recorder.on_exchange(&generate_ac, &[]);

        // Assert
        assert_eq!(recorder.last(), expected);
    }

    #[test]
    fn recorder_ignores_other_commands() {
        // Arrange
        let recorder = SentDolRecorder::default();
        let read_record = hex::decode("00B2011C00").unwrap();

        // Act
        recorder.on_exchange(&read_record, &[]);

        // Assert
        assert_eq!(recorder.last(), None);
    }
}
