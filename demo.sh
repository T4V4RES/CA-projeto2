#!/usr/bin/env bash
# Run ./demo.sh from the project root. Steps 3–6 demonstrate expected failures.
set -uo pipefail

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
SUMMARY=()
PASSED=0
SIGNED=false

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
trap 'exit 130' INT
trap 'exit 143' TERM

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

step() {
    local label=$1 check=$2 requirement=${3:-} status
    # Checks can add a short explanation to their summary line.
    local detail=""
    heading "$label"
    if [[ $requirement == signature && $SIGNED != true ]]; then
        status=SKIP
        detail="no signature from step 1"
        echo "$detail"
    elif "$check"; then
        status=PASS
        PASSED=$((PASSED + 1))
    else
        status=FAIL
        printf 'Unexpected result: %s\n' "${detail:-$label}" >&2
    fi
    SUMMARY+=("[$status] $label${detail:+: $detail}")
}

sign_document() {
    printf 'Sample contract\n' >"$DOCUMENT" || return 1
    echo "Document to sign:"
    cat "$DOCUMENT"
    if ! "$PYTHON" sigblock/sign.py "$DOCUMENT"; then
        detail="signing failed"
        return 1
    fi
    if [[ ! -s "$SIGNATURE" ]]; then
        detail="missing or empty signature"
        return 1
    fi
    SIGNED=true
}

verify_document() {
    local report="$WORK_DIR/verification.log" n
    detail="expected RESULT: VALID"
    "$PYTHON" sigblock/verify.py "$DOCUMENT" "$SIGNATURE" | tee "$report" || return 1
    grep -Fxq 'RESULT: VALID' "$report" || return 1
    for n in {1..8}; do
        if ! grep -Eq "^\[$n\] OK " "$report" || grep -Eq "^\[$n\] (FAIL|WARN)" "$report"; then
            detail="expected OK at verifier step $n"
            return 1
        fi
    done
    detail=""
}

check_tampered_document() {
    local modified="$WORK_DIR/tampered.txt" report status
    cp "$DOCUMENT" "$modified" || return 1
    echo "An extra line" >>"$modified" || return 1
    report=$("$PYTHON" sigblock/verify.py "$modified" "$SIGNATURE" 2>&1)
    status=$?
    if [[ $status != 1 || $report != *"RESULT: INVALID (failed steps: [1])"* ]] ||
        ! grep -Eq '^\[1\] FAIL +CMS signature check' <<<"$report"; then
        printf '%s\n' "$report" >&2
        detail="expected a CMS signature failure at step 1"
        return 1
    fi
    grep -E 'FAIL|RESULT' <<<"$report"
}

check_tampered_ledger() {
    local modified_chain="$WORK_DIR/tampered.jsonl"

    # Add a second block, then modify the first block in a separate copy.
    if ! "$PYTHON" sigblock/sign.py "$DOCUMENT" -o "$WORK_DIR/second.p7s" >/dev/null; then
        detail="could not add the second block"
        return 1
    fi
    detail="expected a chain verification failure"
    "$PYTHON" - "$SIGBLOCK_LEDGER_DATA" "$modified_chain" <<'PYTHON' || return 1
import json
import os
import subprocess
import sys
from pathlib import Path

source, destination = map(Path, sys.argv[1:])
lines = source.read_text().splitlines()
first_block = json.loads(lines[0])
first_block["document"]["tsa"] = "Tampered TSA"
lines[0] = json.dumps(first_block)
destination.write_text("\n".join(lines) + "\n")

# An incorrectly accepted chain would leave the server running indefinitely.
try:
    result = subprocess.run(
        [sys.executable, "sigblock/ledger.py"],
        env=dict(os.environ, SIGBLOCK_LEDGER_DATA=str(destination), SIGBLOCK_LEDGER_PORT="18445"),
        capture_output=True, text=True, timeout=5,
    )
except subprocess.TimeoutExpired:
    sys.exit("The ledger did not reject the modified chain within 5 seconds.")
print(result.stderr.strip())
if result.returncode != 1 or "failed chain verification" not in result.stderr:
    sys.exit("Expected the ledger to reject the modified chain.")
PYTHON
    detail=""
}

check_registration_without_certificate() {
    local output status
    output=$("$PYTHON" - "$CA_CERT" "$LEDGER_URL" <<'PYTHON'
import sys

import requests

ca, ledger = sys.argv[1:]
try:
    response = requests.post(f"{ledger}/did", json={"tsa": "Project 2 TSA"}, verify=ca, timeout=5)
except requests.RequestException as error:
    print(type(error).__name__)
    sys.exit(1)
print(f"HTTP {response.status_code}")
print(response.text)
sys.exit(0 if response.status_code == 401 else 1)
PYTHON
    )
    status=$?
    printf '%s\n' "$output"
    detail=${output%%$'\n'*}
    if [[ $status != 0 ]]; then
        detail="${detail:-request failed} (expected HTTP 401)"
    fi
    return "$status"
}

check_unsupported_method() {
    local output status
    output=$("$PYTHON" sigblock/sign.py "$DOCUMENT" --did-method did:web -o "$WORK_DIR/invalid.p7s" 2>&1)
    status=$?
    printf '%s\n' "$output"
    if [[ $status != 1 || $output != *"unsupported DID method: did:web"* || -e "$WORK_DIR/invalid.p7s" ]]; then
        detail="expected TSA rejection without a signature"
        return 1
    fi
}

check_openssl() {
    local imprint

    detail="CMS verification failed"
    openssl cms -verify -binary -inform DER \
        -in "$SIGNATURE" -content "$DOCUMENT" \
        -CAfile "$CA_CERT" -purpose any -out /dev/null || return 1
    echo "openssl cms -verify: OK"

    detail="could not extract or read the timestamp"
    imprint=$("$PYTHON" sigblock/extract_token.py "$SIGNATURE" "$TOKEN" |
        sed -n 's/^imprint [a-z0-9]*: //p') || return 1
    [[ -s "$TOKEN" && -n "$imprint" ]] || return 1
    openssl ts -reply -in "$TOKEN" -token_in -text | sed -n '7,30p' || return 1

    detail="timestamp verification failed"
    printf 'openssl ts -verify: '
    openssl ts -verify -in "$TOKEN" -token_in \
        -digest "$imprint" -CAfile "$CA_CERT" || return 1
    detail=""
}

check_tests() {
    local log="$WORK_DIR/tests.log" count status
    "$PYTHON" -m unittest discover -s tests >"$log" 2>&1
    status=$?
    count=$(awk '/^Ran [0-9]+ tests? in / {print $2, $3}' "$log")
    if [[ $count == "0 tests" ]]; then
        tail -n 4 "$log"
        detail="no tests discovered"
        return 1
    fi
    if [[ $status != 0 || -z $count ]]; then
        tail -n 25 "$log" >&2
        detail="test suite failed"
        return 1
    fi
    tail -n 4 "$log"
    detail="$count"
}

if ! start_services; then
    heading "DEMO SUMMARY"
    echo "[FAIL] Service startup: no demo steps ran."
    exit 1
fi

step "1. Sign the document (detached CMS and TSA timestamp with a DID)" sign_document
step "2. Verify the original signature (steps 1–8)" verify_document signature
step "3. Reject the modified document at verifier step 1" check_tampered_document signature
step "4. Reject the modified ledger at startup" check_tampered_ledger signature
step "5. Reject registration without a client certificate" check_registration_without_certificate
step "6. Reject unsupported DID method did:web" check_unsupported_method
step "7. Verify the signature and timestamp with OpenSSL" check_openssl signature
step "8. Run automated tests" check_tests

heading "DEMO SUMMARY"
printf '%s\n' "${SUMMARY[@]}"
printf '\nResult: %d/%d checks passed\n' "$PASSED" "${#SUMMARY[@]}"
[[ $PASSED == "${#SUMMARY[@]}" ]] || exit 1
exit 0
