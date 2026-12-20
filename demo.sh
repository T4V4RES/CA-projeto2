#!/usr/bin/env bash
# Run ./demo.sh from the project root. Steps 3–6 demonstrate expected failures.
set -u

cd "$(dirname "$0")" || exit 1
PYTHON="$PWD/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
    PYTHON=python3
fi

export SIGBLOCK_LEDGER_PORT=18443
export SIGBLOCK_TSA_PORT=18444
LEDGER_URL="https://localhost:$SIGBLOCK_LEDGER_PORT"
TSA_URL="https://localhost:$SIGBLOCK_TSA_PORT"
CA_CERT="${SIGBLOCK_PKI:-$PWD/pki}/ca.pem"

WORK_DIR=$(mktemp -d) || exit 1
export SIGBLOCK_LEDGER_DATA="$WORK_DIR/chain.jsonl"
DOCUMENT="$WORK_DIR/doc.txt"
SIGNATURE="$DOCUMENT.p7s"
TOKEN="$WORK_DIR/token.der"

cleanup() {
    if [[ -n ${TSA_PID:-} ]]; then
        kill "$TSA_PID" 2>/dev/null || true
    fi
    if [[ -n ${LEDGER_PID:-} ]]; then
        kill "$LEDGER_PID" 2>/dev/null || true
    fi
    wait 2>/dev/null
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

start_services() {
    "$PYTHON" sigblock/pki.py || return 1

    "$PYTHON" sigblock/ledger.py >"$WORK_DIR/ledger.log" 2>&1 &
    LEDGER_PID=$!
    "$PYTHON" sigblock/tsa.py >"$WORK_DIR/tsa.log" 2>&1 &
    TSA_PID=$!

    if ! wait_for_services || ! kill -0 "$LEDGER_PID" "$TSA_PID" 2>/dev/null; then
        cat "$WORK_DIR/ledger.log" "$WORK_DIR/tsa.log" >&2
        return 1
    fi
}

wait_for_services() {
    "$PYTHON" - "$CA_CERT" "$LEDGER_URL" "$TSA_URL" <<'PYTHON'
import sys
import time

import requests

ca, ledger, tsa = sys.argv[1:]
for attempt in range(50):
    try:
        requests.get(f"{ledger}/chain", verify=ca, timeout=1).raise_for_status()
        # An empty POST reaches the TSA without issuing a timestamp.
        requests.post(f"{tsa}/tsr", verify=ca, timeout=1).raise_for_status()
        break
    except requests.ConnectionError as error:
        if attempt == 49:
            sys.exit(f"Demo services failed to start: {error}")
        time.sleep(0.2)
PYTHON
}

heading() {
    printf '\n\033[1m== %s\033[0m\n' "$1"
}

check_tampered_ledger() {
    local modified_chain="$WORK_DIR/tampered.jsonl"

    # Add a second block, then modify the first block in a separate copy.
    "$PYTHON" sigblock/sign.py "$DOCUMENT" -o "$WORK_DIR/second.p7s" >/dev/null || return 1
    "$PYTHON" - "$SIGBLOCK_LEDGER_DATA" "$modified_chain" <<'PYTHON' || return 1
import json
import sys
from pathlib import Path

source, destination = map(Path, sys.argv[1:])
lines = source.read_text().splitlines()
first_block = json.loads(lines[0])
first_block["document"]["tsa"] = "Tampered TSA"
lines[0] = json.dumps(first_block)
destination.write_text("\n".join(lines) + "\n")
PYTHON

    SIGBLOCK_LEDGER_DATA="$modified_chain" SIGBLOCK_LEDGER_PORT=18445 \
        "$PYTHON" sigblock/ledger.py 2>&1 | tail -n 1
}

check_registration_without_certificate() {
    "$PYTHON" - "$CA_CERT" "$LEDGER_URL" <<'PYTHON'
import sys

import requests

ca, ledger = sys.argv[1:]
response = requests.post(f"{ledger}/did", json={"tsa": "Project 2 TSA"}, verify=ca, timeout=5)
print(f"{response.text}  (HTTP {response.status_code})")
PYTHON
}

check_openssl() {
    local imprint

    openssl cms -verify -binary -inform DER \
        -in "$SIGNATURE" -content "$DOCUMENT" \
        -CAfile "$CA_CERT" -purpose any -out /dev/null &&
        echo "openssl cms -verify: OK"

    imprint=$("$PYTHON" sigblock/extract_token.py "$SIGNATURE" "$TOKEN" |
        sed -n 's/^imprint [a-z0-9]*: //p')
    openssl ts -reply -in "$TOKEN" -token_in -text | sed -n '7,30p'

    printf 'openssl ts -verify: '
    openssl ts -verify -in "$TOKEN" -token_in \
        -digest "$imprint" -CAfile "$CA_CERT" 2>/dev/null | tail -n 1
}

start_services || exit 1

echo "Document to sign:"
printf 'Sample contract\n' >"$DOCUMENT"
cat "$DOCUMENT"

heading "1. Sign the document (detached CMS and TSA timestamp with a DID extension)"
"$PYTHON" sigblock/sign.py "$DOCUMENT" || exit 1

heading "2. Verify the signature (steps 1–8)"
"$PYTHON" sigblock/verify.py "$DOCUMENT" "$SIGNATURE"

heading "3. Tampered document: expect verification to fail at step 1"
cp "$DOCUMENT" "$WORK_DIR/tampered.txt"
echo "An extra line" >>"$WORK_DIR/tampered.txt"
"$PYTHON" sigblock/verify.py "$WORK_DIR/tampered.txt" "$SIGNATURE" | grep -E 'FAIL|RESULT'

heading "4. Tampered ledger: expect startup to fail"
check_tampered_ledger

heading "5. Registration without a client certificate: expect HTTP 401"
check_registration_without_certificate

heading "6. Unsupported DID method: expect the TSA to reject the request"
"$PYTHON" sigblock/sign.py "$DOCUMENT" --did-method did:web -o "$WORK_DIR/invalid.p7s"

heading "7. Cross-check the signature and timestamp with OpenSSL"
check_openssl

heading "8. Run automated tests"
"$PYTHON" -m unittest discover -s tests 2>&1 | tail -n 4
exit "${PIPESTATUS[0]}"
