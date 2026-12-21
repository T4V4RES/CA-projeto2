#!/usr/bin/env bash
# Stop on setup errors and report independent check failures together.
set -uo pipefail

cd "$(dirname "$0")" || exit 1
PYTHON="$PWD/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
    PYTHON=python3
fi

WORK_DIR=$(mktemp -d) || exit 1
export SIGBLOCK_PKI="$WORK_DIR/pki"
export SIGBLOCK_LEDGER_DATA="$WORK_DIR/chain.jsonl"
export SIGBLOCK_LEDGER_PORT=28443
export SIGBLOCK_TSA_PORT=28444

CA_CERT="$SIGBLOCK_PKI/ca.pem"
DOCUMENT="$WORK_DIR/contract.txt"
SIGNATURE="$DOCUMENT.p7s"
TOKEN="$WORK_DIR/token.der"
IMPRINT=""
FAILED_STEPS=()
LEDGER_PID=""
TSA_PID=""

cleanup() {
    local pid
    for pid in "$TSA_PID" "$LEDGER_PID"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

heading() {
    printf '\n== %s ==\n' "$1"
}

check() {
    local label=$1
    shift
    if "$@"; then
        printf '\033[32m[PASS]\033[0m %s\n' "$label"
    else
        printf '\033[31m[FAIL]\033[0m %s\n' "$label" >&2
        FAILED_STEPS+=("$label")
        return 1
    fi
}

finish() {
    heading "Summary"
    if (( ${#FAILED_STEPS[@]} )); then
        printf 'Failed checks: %d\n' "${#FAILED_STEPS[@]}"
        printf '  - %s\n' "${FAILED_STEPS[@]}"
        exit 1
    fi
    echo "All checks passed."
    exit 0
}

require_setup() {
    check "$@" || finish
}

# Run inline checks with the same module search path as the CLI tools.
project_python() {
    PYTHONPATH="$PWD/sigblock${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON" - "$@"
}

check_certificates() {
    project_python <<'PYTHON'
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from common import PKI_DIR

certs = {}
for name in ("ca", "tsa", "tsa-client", "ledger", "tsa-tls", "signer"):
    certs[name] = x509.load_pem_x509_certificate((PKI_DIR / f"{name}.pem").read_bytes())

tsa = certs["tsa"].extensions.get_extension_for_class(x509.ExtendedKeyUsage)
if not tsa.critical or list(tsa.value) != [ExtendedKeyUsageOID.TIME_STAMPING]:
    raise SystemExit("Expected a critical TSA EKU containing only timeStamping.")

client = certs["tsa-client"].extensions.get_extension_for_class(x509.ExtendedKeyUsage)
if ExtendedKeyUsageOID.CLIENT_AUTH not in client.value:
    raise SystemExit("Missing clientAuth EKU on the TSA client certificate.")
PYTHON
}

services_running() {
    if ! kill -0 "$LEDGER_PID" 2>/dev/null; then
        echo "Ledger failed to start on port $SIGBLOCK_LEDGER_PORT." >&2
        return 1
    fi
    if ! kill -0 "$TSA_PID" 2>/dev/null; then
        echo "TSA failed to start on port $SIGBLOCK_TSA_PORT." >&2
        return 1
    fi
}

wait_for_services() {
    local deadline=$((SECONDS + 15))
    # Each server prints its URL only after binding. Do not probe a different
    # process that was already listening on one of the test ports.
    until [[ -s "$WORK_DIR/ledger.log" && -s "$WORK_DIR/tsa.log" ]] &&
          grep -Fq "[ledger] https://localhost:$SIGBLOCK_LEDGER_PORT " "$WORK_DIR/ledger.log" &&
          grep -Fq "[tsa] https://localhost:$SIGBLOCK_TSA_PORT/tsr " "$WORK_DIR/tsa.log"; do
        services_running || return 1
        if (( SECONDS >= deadline )); then
            echo "Timed out waiting for the Ledger and TSA to start." >&2
            return 1
        fi
        sleep 0.1
    done

    project_python <<'PYTHON'
import requests

from common import LEDGER_URL, PKI_DIR, TSA_URL

ca = str(PKI_DIR / "ca.pem")
requests.get(f"{LEDGER_URL}/chain", verify=ca, timeout=5).raise_for_status()
# The TSA responds to an empty request without issuing a timestamp.
requests.post(TSA_URL, verify=ca, timeout=5).raise_for_status()
PYTHON
}

start_services() {
    "$PYTHON" sigblock/ledger.py >"$WORK_DIR/ledger.log" 2>&1 &
    LEDGER_PID=$!
    "$PYTHON" sigblock/tsa.py >"$WORK_DIR/tsa.log" 2>&1 &
    TSA_PID=$!

    if ! wait_for_services || ! services_running; then
        cat "$WORK_DIR/ledger.log" "$WORK_DIR/tsa.log" >&2
        return 1
    fi
}

verify_document() {
    local report="$WORK_DIR/verification.log"
    "$PYTHON" sigblock/verify.py "$DOCUMENT" "$SIGNATURE" | tee "$report" || return 1
    grep -Fxq 'RESULT: VALID' "$report" || return 1
    local step
    for step in {1..8}; do
        grep -Fq "[$step] OK" "$report" || return 1
    done
}

check_tampered_document() {
    local modified="$WORK_DIR/modified.txt" report
    cp "$DOCUMENT" "$modified" || return 1
    echo "Unexpected change" >>"$modified" || return 1
    report=$("$PYTHON" sigblock/verify.py "$modified" "$SIGNATURE" 2>&1)
    local status=$?
    printf '%s\n' "$report"
    [[ $status == 1 && "$report" == *"[1] FAIL"* && "$report" == *"RESULT: INVALID"* ]]
}

check_tampered_signature() {
    project_python "$DOCUMENT" "$SIGNATURE" <<'PYTHON'
import sys
from pathlib import Path

from asn1crypto import cms

import verify

document, signature = map(Path, sys.argv[1:])
data = signature.read_bytes()
signer = cms.ContentInfo.load(data)["content"]["signer_infos"][0]
value = signer["signature"].contents
modified = data.replace(value, value[:-1] + bytes([value[-1] ^ 1]), 1)
report = verify.verify(document.read_bytes(), modified, quiet=True)
if report.valid or report.state(1) != "FAIL":
    raise SystemExit("Expected signature verification to fail at step 1.")
PYTHON
}

check_tampered_ledger() {
    # Bound the runtime in case the ledger unexpectedly accepts the modified chain.
    project_python "$WORK_DIR/modified.jsonl" <<'PYTHON'
import json
import os
import subprocess
import sys
from pathlib import Path

from common import LEDGER_DATA

modified = Path(sys.argv[1])
lines = LEDGER_DATA.read_text().splitlines()
block = json.loads(lines[0])
block["document"]["tsa"] = "Modified TSA"
lines[0] = json.dumps(block)
modified.write_text("\n".join(lines) + "\n")

result = subprocess.run(
    [sys.executable, "sigblock/ledger.py"],
    env=dict(os.environ, SIGBLOCK_LEDGER_DATA=str(modified), SIGBLOCK_LEDGER_PORT="28445"),
    capture_output=True, text=True, timeout=5,
)
if not result.returncode or "corrupt ledger" not in result.stderr:
    raise SystemExit(f"Expected the ledger to reject the modified chain: {result.stderr}")
PYTHON
}

check_registration_without_certificate() {
    project_python <<'PYTHON'
import requests

from common import LEDGER_URL, PKI_DIR

response = requests.post(
    f"{LEDGER_URL}/did", json={"tsa": "Unregistered TSA"},
    verify=str(PKI_DIR / "ca.pem"), timeout=5,
)
if response.status_code != 401:
    raise SystemExit(f"Expected HTTP 401, got {response.status_code}.")
PYTHON
}

check_unsupported_method() {
    local output
    output=$("$PYTHON" sigblock/sign.py "$DOCUMENT" --did-method did:web -o "$WORK_DIR/invalid.p7s" 2>&1)
    local status=$?
    printf '%s\n' "$output"
    [[ $status == 1 && "$output" == *"unsupported DID method"* ]]
}

check_nonce_reuse() {
    project_python <<'PYTHON'
import sign
from common import TSA_URL

request = sign.build_request(b"sample signature", nonce=987654321)
sign.post_request(request, TSA_URL)
try:
    sign.post_request(request, TSA_URL)
except sign.TsaRefused as error:
    if "duplicate nonce" not in str(error):
        raise
else:
    raise SystemExit("The TSA accepted a duplicate nonce.")
PYTHON
}

extract_token() {
    local output
    output=$("$PYTHON" sigblock/extract_token.py "$SIGNATURE" "$TOKEN") || return 1
    printf '%s\n' "$output"
    IMPRINT=$(sed -n 's/^imprint [a-z0-9]*: //p' <<<"$output")
    [[ -s "$TOKEN" && -n "$IMPRINT" ]]
}

check_did_extension() {
    openssl ts -reply -in "$TOKEN" -token_in -text |
        grep -F -A 1 '1.3.6.1.4.1.99999.2.2:'
}

heading "1. Check tools and dependencies"
require_setup "Python" "$PYTHON" --version
require_setup "OpenSSL" openssl version
require_setup "Python packages" "$PYTHON" -c 'import asn1crypto, cryptography, requests'

heading "2. Create the test PKI"
require_setup "Generate test certificates" "$PYTHON" sigblock/pki.py --force
require_setup "Certificate files and TSA key usages" check_certificates

heading "3. Run unit and integration tests"
check "Python test suite" "$PYTHON" -m unittest discover -s tests -v

heading "4. Start isolated HTTPS services"
require_setup "Ledger on $SIGBLOCK_LEDGER_PORT and TSA on $SIGBLOCK_TSA_PORT" start_services

heading "5. Sign and verify a document"
printf 'Sample contract\n' >"$DOCUMENT"
check "Sign the document" "$PYTHON" sigblock/sign.py "$DOCUMENT" -o "$SIGNATURE"
check "Verify all eight steps" verify_document

heading "6. Check expected rejections"
check "Modified document" check_tampered_document
check "Modified signature" check_tampered_signature
check "Modified ledger" check_tampered_ledger
check "Registration without a client certificate" check_registration_without_certificate
check "Unsupported DID method" check_unsupported_method
check "Duplicate nonce" check_nonce_reuse

heading "7. Cross-check with OpenSSL"
check "Detached CMS signature" openssl cms -verify -binary -inform DER \
    -in "$SIGNATURE" -content "$DOCUMENT" -CAfile "$CA_CERT" -purpose any -out /dev/null
check "Extract timestamp token" extract_token
check "DID extension" check_did_extension
check "Timestamp signature" openssl ts -verify -in "$TOKEN" -token_in \
    -digest "$IMPRINT" -CAfile "$CA_CERT"

finish
