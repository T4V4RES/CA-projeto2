# Digital signatures with distributed date validation

**Applied Cryptography · Project 2 · MCiber · Universidade de Aveiro · 2026/27**

**Authors:** Tiago Mendes (119378), Guilherme Tavares (119867), Rafael Soares (119638) and Pedro Martins (119916).

This project creates detached CMS signatures and checks their timestamps against evidence stored in an HTTPS ledger. The timestamp covers the **signature value**, not the original file. A decentralized identifier (DID) in the timestamp token links the signature to its ledger record.

## Quick start

Run all commands from the repository root in Bash. You need Python 3 with `venv` and an OpenSSL CLI with the `cms` and `ts` commands.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
./demo.sh
```

The first two commands create a local virtual environment and install the pinned dependencies. The demo starts the ledger and time-stamping authority (TSA) on ports 18443 and 18444, uses a temporary ledger and stops both services on exit. It uses port 18445 for the corrupted-ledger check.

| Demo steps | Expected result |
| --- | --- |
| 1–2. Sign and verify | The verifier prints `RESULT: VALID`. |
| 3. Modify the document | Verification fails at step 1 with `RESULT: INVALID`. |
| 4. Modify a ledger block | The ledger refuses to start with the modified copy. |
| 5. Register without a client certificate | The ledger returns HTTP 401. |
| 6. Request an unsupported DID method | The TSA rejects `did:web`. |
| 7. Cross-check with OpenSSL | Both the CMS signature and timestamp pass verification. |
| 8. Run the tests | The test suite reports `OK`. |

**The failures in demo steps 3–6 are intentional.** The demo steps are separate from the [eight verification checks](#verification-checks).

## Run the services manually

The repository includes a test PKI, a signed document and its ledger record. The private keys in [pki/](pki/) are public test fixtures. Do not use them outside this project.

### Verify the included signature

In terminal 1, start the ledger. It checks [the stored chain](ledger-data/chain.jsonl) before accepting requests.

```bash
.venv/bin/python sigblock/ledger.py
```

In terminal 2, verify the original document against its detached signature. The TSA does not need to be running for this check.

```bash
.venv/bin/python sigblock/verify.py exemplo.txt exemplo.txt.p7s
```

Expect `RESULT: VALID` with the included ledger at `https://localhost:8443`. The evidence records this endpoint, so serving the same chain at a different URL fails verification step 7.

### Create a new signature

Leave the ledger running. In terminal 2, start the TSA:

```bash
.venv/bin/python sigblock/tsa.py
```

In terminal 3, sign the document and verify the new signature:

```bash
.venv/bin/python sigblock/sign.py exemplo.txt -o sample.p7s
.venv/bin/python sigblock/verify.py exemplo.txt sample.p7s
```

The `-o` option writes or replaces `sample.p7s` instead of overwriting the included `exemplo.txt.p7s`. Signing appends a record to the running ledger. Use the demo instead if you want to leave the stored chain unchanged. Stop the TSA and ledger with Ctrl+C in their respective terminals.

### Configuration

Set these environment variables consistently across terminals before starting the services and clients.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SIGBLOCK_LEDGER_PORT` | `8443` | HTTPS ledger port |
| `SIGBLOCK_TSA_PORT` | `8444` | HTTPS timestamp endpoint at `/tsr` |
| `SIGBLOCK_LEDGER_DATA` | `ledger-data/chain.jsonl` | Append-only file with one JSON block per line |
| `SIGBLOCK_PKI` | `pki/` | CA, certificates and private keys |

[The PKI utility](sigblock/pki.py) reuses the existing CA and issues missing certificates. A missing CA or the `--force` option regenerates the PKI. Replacing the CA breaks trust in signatures issued under the previous CA.

## How signing works

1. [The signer](sigblock/sign.py) creates a detached CMS signature and sends the TSA a digest of the signature value, a nonce and the requested DID method (`didMethod`).
2. [The TSA](sigblock/tsa.py) chooses a generation time (`genTime`) and serial number, then registers the evidence with [the ledger](sigblock/ledger.py) through `POST /did` using mutual TLS (mTLS).
3. The ledger assigns a DID, records the authenticated registrant and links the new block to the previous block's hash. Reads are public.
4. The TSA embeds the DID in the `didEvidence` extension of `TSTInfo` **before** signing it. The TSA signature therefore covers the DID.
5. The signer checks the nonce, message imprint, TSA signature, certificate and DID method. It attaches the validated token to CMS as the unsigned `signatureTimeStampToken` attribute.

[CMS helpers](sigblock/cmsutil.py) handle signed attributes and DER encoding. [Shared settings](sigblock/common.py) define extension OIDs, hash algorithms and DID resolution.

## Verification checks

[The verifier](sigblock/verify.py) prints a status for each check. A required failure produces `FAIL` and exit code 1. A `WARN` alone does not invalidate the signature.

| Step | Check |
| --- | --- |
| 1 | Verify the detached CMS signature against the file and validate the signer certificate at the timestamp when available. |
| 2 | Recompute the digest of the signature value using the token's hash algorithm. |
| 3 | Compare the digest with the token's message imprint. |
| 4 | Check the TSA signature, ESSCertIDv2 and certificate. Unlike the signer, the verifier treats failure here as a warning. |
| 5 | Extract the DID and resolve its method to a ledger URL. |
| 6 | Fetch the DID document over HTTPS and validate the response structure. |
| 7 | Compare the evidence, token, registrant, ledger endpoint and time limits. |
| 8 | Check block indices, hash links, timestamps and the matching evidence record. An unavailable chain triggers a warning; an inconsistent chain fails verification. |

### Evidence and time limits

The DID document identifies the ledger (`service`), imprint (`documentHash`, `hashAlgorithm`, `target`), TSA (`tsa`, `tsaCertificateSha256`) and policy (`verificationPolicy`). Step 7 also compares the mTLS registrant, timestamp serial number and generation time with the token.

| Event | Allowed time relative to `genTime` |
| --- | --- |
| Ledger registration | 0 to 5 seconds later, inclusive |
| Signer's declared `signingTime` | 120 seconds earlier to 2 seconds later by default |

The TSA and ledger share a clock and record whole seconds, so both events can have the same timestamp. The five-second cap is a project choice for local HTTPS registration, not an assignment requirement. A stricter evidence policy or a smaller `--tolerance` can shorten the registration window. The signer may use a different clock. A missing `signingTime` produces a warning.

## OpenSSL cross-check

These checks use the included files and do not require running services. Verify the detached CMS signature against the original document:

```bash
openssl cms -verify -binary -inform DER -in exemplo.txt.p7s \
  -content exemplo.txt -CAfile pki/ca.pem -purpose any -out /dev/null
```

The signature is binary DER. The command supplies the detached content and test CA, accepts any certificate purpose for this cross-check and discards the recovered content.

Extract the timestamp into a temporary file, inspect the DID extension (`1.3.6.1.4.1.99999.2.2`) and verify the token:

```bash
token=$(mktemp)
imprint=$(.venv/bin/python sigblock/extract_token.py exemplo.txt.p7s "$token" |
  sed -n 's/^imprint [a-z0-9]*: //p')
openssl ts -reply -in "$token" -token_in -text
openssl ts -verify -in "$token" -token_in -digest "$imprint" -CAfile pki/ca.pem
rm "$token"
```

The [extractor](sigblock/extract_token.py) writes the DER token and prints its imprint. The second OpenSSL check uses that reported imprint, not an independently recomputed digest. Run the project verifier to check the binding to the signature value and the ledger evidence.

## Tests

Run the [53 automated tests](tests/test_sigblock.py) independently of the demo:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

The suite discovers tests in `tests/`, prints each result and uses temporary PKIs and local services on ports in the 19xxx range. It covers modified documents and tokens, inconsistent evidence, DID resolution, TLS and mTLS, nonce replay, unknown extensions and policies, malformed responses, ledger persistence, clock rollback, identifier collisions and OpenSSL interoperability.

Run [the extended suite](run_tests.sh) with `./run_tests.sh` to include the command-line workflow, live HTTPS services and OpenSSL checks. It uses ports 28443–28445, a temporary PKI and a separate ledger. It reports all failed checks before exiting with status 1, or 0 if all checks pass. Cleanup stops only the services started by the runner.

## Dependencies and limitations

The project imports [three pinned libraries](requirements.txt): `asn1crypto` for ASN.1 structures, `cryptography` for RSA and X.509, and `requests` for HTTPS. The modules identify their dependencies; no third-party source code was copied.

- The ledger runs in one process without replication or an external trust anchor. Hash links alone cannot detect a complete rewrite with recomputed hashes.
- The TSA and ledger share a clock. The ledger does not provide an independent time source.
- One test CA authenticates the participants, including the registrant. The project does not check certificate revocation.
- Signatures use RSA PKCS#1 v1.5 with SHA-2. The TSA keeps nonces in memory and loses replay history on restart.
