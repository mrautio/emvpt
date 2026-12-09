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

Without a host, the online authorisation of an ARQC is simulated. Built with the `online-authorisation` feature and run
with `--authorisation-url`, the terminal posts the ARQC and the data it was computed over to an issuer host, and uses the
host's Authorisation Response Code (8A) for the online decision. On the contact interface, the host's Issuer
Authentication Data (91) is also sent to the card with EXTERNAL AUTHENTICATE.

```sh
terminalsimulator$ AUTHORISATION_BEARER_TOKEN=<token> cargo run --features online-authorisation -- --interactive -s <settings> --authorisation-url https://<host>/authorisations
```

- The settings need `terminal.online_approved_authorisation_response_codes`, e.g. `['00']`, the ARCs that approve.
- The URL must be `https`; plain `http` is allowed only for `localhost`, `127.0.0.1` and `[::1]`. Redirects are not
  followed. TLS is OpenSSL with the system's root certificates.
- `online_authorisation.connect_timeout_ms` and `online_authorisation.timeout_ms` in the settings bound the request.
- The bearer token is read from `AUTHORISATION_BEARER_TOKEN`, never from the command line.
- When the host can't be reached or its answer is invalid, the terminal is unable to go online: the transaction goes on
  without 8A, as without a host (EMV Book 4, A6).
- `--censor-sensitive-fields` censors the logged request like the rest of the logs.

The request carries the DOL of the command that returned the ARQC (`9F38` PDOL or `8C` CDOL1) with its Related Data as
sent to the card, not as the kernel may have updated it afterwards (e.g. the TVR), and the card's data objects of the
response it has, so the host rebuilds the cryptogram input of its scheme and CVN. Hex is uppercase:

```json
{ "pan": "4761739001010010", "psn": "01",
  "dol": { "tag": "8C", "value": "9F02069F03069F1A0295055F2A029A039C019F3704", "data": "…" },
  "card": { "9F27": "80", "9F36": "00F1", "9F26": "…", "9F10": "…", "82": "3C00" } }
```

The response has the ARC, and tag 91 as is when the host sends one (8 to 16 bytes):

```json
{ "arc": "3030", "issuer_authentication_data": "FBF8F18200000000" }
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
