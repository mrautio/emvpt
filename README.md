![Build and test](https://github.com/mrautio/emvpt/workflows/Docker%20Image%20CI/badge.svg)

# emvpt - Minimum Viable Payment Terminal

Project's intention is to support simple EMV transaction cases for chip and contactless/NFC.

## Terminal simulator run

Note!
- You'll need a smart card reader device.
- If you need a test payment card, you can check [emv-card-simulator](https://github.com/mrautio/emv-card-simulator) project out.

```sh
terminalsimulator$ cargo run -- --help
```

### Online authorisation by an issuer host

Without a host, the online authorisation of an ARQC is simulated. With `--authorisation-url`, the terminal posts the
ARQC and the data it was computed over to an issuer host, and uses the host's Authorisation Response Code (8A) for the
online decision. On the contact interface, the host's ARPC is also sent to the card with EXTERNAL AUTHENTICATE (91).

```sh
terminalsimulator$ AUTHORISATION_BEARER_TOKEN=<token> cargo run -- --interactive -s <settings> --authorisation-url https://<host>/authorisations
```

- The settings need `terminal.online_approved_authorisation_response_codes`, e.g. `['00']`, the ARCs that approve.
- The bearer token is read from `AUTHORISATION_BEARER_TOKEN`, never from the command line.
- The terminal data objects are sent as they were given to the card in the PDOL or CDOL1 data, not as the kernel may have
  updated them afterwards (e.g. the TVR), so the host can recompute the ARQC.

Request, hex in uppercase:

```json
{ "pan": "4761739001010010", "psn": "01",
  "tags": { "9F02": "…", "9F03": "…", "9F1A": "…", "95": "…", "5F2A": "…", "9A": "…",
            "9C": "…", "9F37": "…", "82": "…", "9F36": "…", "9F10": "…", "9F26": "…" } }
```

Response, `arpc` and `csu` only when approved, tag 91 is ARPC || CSU (CVN 18 ARPC Method 2):

```json
{ "approved": true, "arc": "3030", "arpc": "FBF8F182", "csu": "00000000" }
```

## Library

```sh
emvpt$ cargo test
```

## Docker

```sh
docker build -t emvpt -f Dockerfile . && docker run --rm -t emvpt
```

## Update dependencies

Run the [GitHub Actions Workflow](https://github.com/mrautio/emvpt/actions/workflows/update-dependencies.yml).

## References

* [EMV Contact Specifications](https://www.emvco.com/emv-technologies/contact/)
* [EMV Contactless Specifications](https://www.emvco.com/emv-technologies/contactless/)
  * EMV Contactless Book C-1 - Kernel 1 (JCB and Visa)
  * EMV Contactless Book C-2 - Kernel 2 (MasterCard)
  * EMV Contactless Book C-3 - Kernel 3 (Visa)
  * EMV Contactless Book C-4 - Kernel 4 (American Express)
  * EMV Contactless Book C-5 - Kernel 5 (JCB)
  * EMV Contactless Book C-6 - Kernel 6 (Discover)
  * EMV Contactless Book C-7 - Kernel 7 (UnionPay)
* ISO codes
  * [Processing codes](http://www.fintrnmsgtool.com/iso-processing-code.html)
  * [Country codes](https://www.currency-iso.org/dam/downloads/lists/list_one.xml)
    * [FI country code](https://www.iso.org/obp/ui/#iso:code:3166:FI)
