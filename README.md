# Digital signatures with distributed date validation

Applied Cryptography · Project 2 · MCiber · Universidade de Aveiro · 2026/27

Tiago Mendes (119378), Guilherme Tavares (119867), Rafael Soares (119638), Pedro Martins (119916)

The signer stores a detached CMS signature in a `.p7s` file. A time-stamping authority (TSA) timestamps the signature value and records the evidence in an HTTPS ledger. The verifier checks the document, the timestamp and the matching ledger record.

## Run the demo

From the repository root, use Bash, Python 3.10+ and OpenSSL with `cms` and `ts` support.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
./demo.sh
```

The demo uses a temporary ledger. Expect `RESULT: VALID` first, then four intentional rejections in steps 3–6. Each rejection counts as a pass only for the expected reason. After the OpenSSL checks and Python tests, the demo summarizes all eight steps and exits with code 0 only if all eight pass.

The TSA reserves each serial number in `pki/tsa-serial.sqlite3` before contacting the ledger. Failed requests may leave gaps. Keep this database with the TSA key across restarts. All processes using that identity must share the same database; deleting it or restoring an older copy can cause reuse.

## Verify the included signature

Start the ledger in one terminal:

```bash
.venv/bin/python sigblock/ledger.py
```

In a second terminal, run:

```bash
.venv/bin/python sigblock/verify.py exemplo.txt exemplo.txt.p7s
```

Expect `RESULT: VALID`. The TSA does not need to be running. Stop the ledger with Ctrl+C.

## Run all checks

```bash
./run_tests.sh
```

The runner starts its own services and exits with code 0 if all checks pass or 1 if any fail.

**For testing only:** The repository includes private keys. The ledger runs on a single host and shares the TSA's clock.
