#!/usr/bin/env bash
# ==============================================================================
# CA - APPLIED CRYPTOGRAPHY: AUTOMATED TEST RUNNER
# Digital Signatures with Distributed Date Validation (MCiber, UA)
# ==============================================================================
#
# TESTING INFRASTRUCTURE GUIDELINES & RULES:
# ------------------------------------------------------------------------------
# 1. NON-DISRUPTIVE ISOLATION:
#    - Tests MUST NOT interfere with or disrupt any running development instances.
#    - The test runner provisions its own isolated infrastructure, using separate
#      high-range TCP ports (28443, 28444, 28445 vs dev 8443, 8444), separate
#      temporary ledger files, and dedicated temporary directories, ensuring zero
#      disruption to active development environments.
#
# 2. REPRODUCIBILITY & IDEMPOTENCY:
#    - Tests MUST produce identical, verifiable outcomes regardless of how many
#      times the suite is executed.
#    - Prior to execution, residual test processes and test ports are purged.
#    - On script completion (or on SIGINT/SIGTERM), an automated cleanup trap tears
#      down test infrastructure and removes test volumes so every run starts clean.
#
# 3. FAULT TOLERANCE & CI COMPLIANCE:
#    - If any single test step or assertion fails, the suite MUST NOT abort early.
#    - It must execute the entire testing suite so that all regressions are visible.
#    - All failed steps are recorded in the FAILED_STEPS array.
#    - At the end of the run, a consolidated failure report is displayed.
#    - The process exits with a non-zero code (1) on failure so that CI pipelines
#      and automation tools catch errors reliably, or exit code (0) on total success.
#
# 4. HUMAN-READABLE OUTPUT:
#    - All output must be formatted with standardized, color-coded status prefixes:
#      [INFO], [SUCCESS], [WARNING], [ERROR].
#    - Section banners clearly delineate individual test phases.
#    - Test executions display full output for real-time inspection.
# ==============================================================================

# Note: We do NOT use 'set -e' here because we want all test phases to run
# even if an earlier step fails.
set -u

# ANSI Color Formatting
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAILED_STEPS=()
OVERALL_SUCCESS=true
TEST_PIDS=()

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_header() {
    echo -e "\n${YELLOW}====================================================${NC}"
    echo -e "${YELLOW}${BOLD}  $1${NC}"
    echo -e "${YELLOW}====================================================${NC}\n"
}

print_header "CA Proj 2: Digital Signatures with Distributed Date Validation Test Suite"

# Locate Python Interpreter (prefer virtualenv if present)
PY="${SCRIPT_DIR}/.venv/bin/python"
if [ ! -x "$PY" ]; then
    PY="$(command -v python3)"
fi
log_info "Using Python runtime: ${PY}"

# ------------------------------------------------------------------------------
# Test Environment Configuration (Completely Isolated from Dev)
# ------------------------------------------------------------------------------
# Isolated High-Range TCP Ports (Dev uses 8443 / 8444)
TEST_LEDGER_PORT="28443"
TEST_TSA_PORT="28444"
TEST_LEDGER_ALT_PORT="28445"

TEST_LEDGER_URL="https://localhost:${TEST_LEDGER_PORT}"
TEST_TSA_URL="https://localhost:${TEST_TSA_PORT}/tsr"

# Create a dedicated, isolated temporary test workspace
TEST_TMP_DIR=$(mktemp -d /tmp/sigblock_test_XXXXXX)
TEST_PKI_DIR="${TEST_TMP_DIR}/pki"
TEST_LEDGER_DATA="${TEST_TMP_DIR}/chain.jsonl"
mkdir -p "${TEST_PKI_DIR}"

# Export environment variables for isolated child processes
export SIGBLOCK_LEDGER_PORT="${TEST_LEDGER_PORT}"
export SIGBLOCK_TSA_PORT="${TEST_TSA_PORT}"
export SIGBLOCK_LEDGER_DATA="${TEST_LEDGER_DATA}"
export SIGBLOCK_PKI="${TEST_PKI_DIR}"

log_info "Isolated test workspace created at: ${TEST_TMP_DIR}"
log_info "Dedicated test ledger chain:         ${TEST_LEDGER_DATA}"
log_info "Dedicated test PKI directory:        ${TEST_PKI_DIR}"
log_info "Isolated ports - Ledger: :${TEST_LEDGER_PORT}, TSA: :${TEST_TSA_PORT}"

# ------------------------------------------------------------------------------
# Cleanup Trap for Isolated Test Infrastructure and Artifacts
# ------------------------------------------------------------------------------
cleanup() {
    local exit_code=$?
    echo ""
    log_info "Cleaning up isolated test infrastructure (workspace: ${TEST_TMP_DIR})..."

    # 1. Terminate tracked background test processes
    for pid in "${TEST_PIDS[@]}"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done

    # 2. Safety purge on isolated test ports only (never touches dev ports 8443 / 8444)
    for p in "$TEST_LEDGER_PORT" "$TEST_TSA_PORT" "$TEST_LEDGER_ALT_PORT"; do
        if command -v fuser &>/dev/null; then
            fuser -k -s "${p}/tcp" 2>/dev/null || true
        fi
    done

    # 3. Remove dedicated test temporary directory
    if [ -d "$TEST_TMP_DIR" ]; then
        rm -rf "$TEST_TMP_DIR"
    fi

    log_success "Isolated test infrastructure cleanly destroyed. Active dev instances untouched."
    exit "$exit_code"
}
trap cleanup EXIT INT TERM

# Pre-flight purge of residual test ports (idempotency guarantee)
for p in "$TEST_LEDGER_PORT" "$TEST_TSA_PORT" "$TEST_LEDGER_ALT_PORT"; do
    if command -v fuser &>/dev/null; then
        fuser -k -s "${p}/tcp" 2>/dev/null || true
    fi
done

# ------------------------------------------------------------------------------
# Step 1: Tooling and Environment Validation
# ------------------------------------------------------------------------------
print_header "Step 1: Tooling & Environment Verification"
TOOLING_VALID=true

for tool in python3 curl openssl; do
    if command -v "$tool" &>/dev/null; then
        log_success "Required tool '$tool' is available ($(command -v "$tool"))."
    else
        log_error "Required tool '$tool' is MISSING from PATH!"
        TOOLING_VALID=false
    fi
done

# Verify critical Python packages (asn1crypto, cryptography, requests)
log_info "Verifying required Python cryptographic and networking libraries..."
if "$PY" -c "import asn1crypto, cryptography, requests" 2>/dev/null; then
    log_success "Python libraries 'asn1crypto', 'cryptography', and 'requests' are installed."
else
    log_error "Missing required Python dependencies! Run 'pip install -r requirements.txt'."
    TOOLING_VALID=false
fi

if [ "$TOOLING_VALID" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Tooling & Environment Check")
fi

# ------------------------------------------------------------------------------
# Step 2: Isolated PKI Infrastructure Provisioning
# ------------------------------------------------------------------------------
print_header "Step 2: Isolated PKI Infrastructure Provisioning"
log_info "Generating dedicated test PKI in ${TEST_PKI_DIR}..."

PKI_BUILD_PASS=true
if "$PY" "${SCRIPT_DIR}/sigblock/pki.py" --force; then
    log_success "PKI generation executed successfully."
else
    log_error "PKI generation script failed!"
    PKI_BUILD_PASS=false
fi

# Validate presence and critical extensions of generated certificates
for cert_name in ca tsa tsa-client ledger tsa-tls signer; do
    cert_path="${TEST_PKI_DIR}/${cert_name}.pem"
    if [ -f "$cert_path" ]; then
        log_success "Certificate '${cert_name}.pem' generated."
    else
        log_error "Missing certificate '${cert_name}.pem' in test PKI!"
        PKI_BUILD_PASS=false
    fi
done

# Validate TSA Certificate contains ExtendedKeyUsage: timeStamping
if openssl x509 -in "${TEST_PKI_DIR}/tsa.pem" -noout -text 2>/dev/null | grep -q "Time Stamping"; then
    log_success "TSA certificate conforms to RFC 3161 (critical ExtendedKeyUsage: timeStamping)."
else
    log_error "TSA certificate missing critical Time Stamping EKU!"
    PKI_BUILD_PASS=false
fi

# Validate TSA Client Certificate contains ExtendedKeyUsage: clientAuth (for ledger mTLS)
if openssl x509 -in "${TEST_PKI_DIR}/tsa-client.pem" -noout -text 2>/dev/null | grep -q "TLS Web Client Authentication"; then
    log_success "TSA mTLS client certificate verified (ExtendedKeyUsage: clientAuth)."
else
    log_error "TSA client certificate missing TLS Web Client Authentication EKU!"
    PKI_BUILD_PASS=false
fi

if [ "$PKI_BUILD_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Isolated PKI Infrastructure Provisioning")
fi

# ------------------------------------------------------------------------------
# Step 3: Run Automated Unit & Subsystem Test Suite
# ------------------------------------------------------------------------------
print_header "Step 3: Automated Unit & Subsystem Test Suite"
log_info "Executing test suite via unittest discover..."

# Output is shown live and also kept, so the test count comes from unittest itself ("Ran N tests").
UNITTEST_LOG="${TEST_TMP_DIR}/unittest.log"
(cd "${SCRIPT_DIR}" && "$PY" -m unittest discover -s tests -v) 2>&1 | tee "${UNITTEST_LOG}"
UNITTEST_STATUS=${PIPESTATUS[0]}
TEST_COUNT=$(sed -n 's/^Ran \([0-9][0-9]*\) tests\{0,1\} in .*/\1/p' "${UNITTEST_LOG}" | tail -1)

if [ "${UNITTEST_STATUS}" -eq 0 ]; then
    log_success "All ${TEST_COUNT:-?} unit and subsystem tests passed successfully."
else
    log_error "Unit test suite encountered failures!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Unit & Subsystem Test Suite")
fi

# ------------------------------------------------------------------------------
# Step 4: Provision Isolated Live Test Services (Ledger & TSA)
# ------------------------------------------------------------------------------
print_header "Step 4: Provision Isolated Live Test Services"
log_info "Starting isolated Ledger HTTPS server on port ${TEST_LEDGER_PORT}..."
(cd "${SCRIPT_DIR}/sigblock" && "$PY" ledger.py > "${TEST_TMP_DIR}/ledger.log" 2>&1) &
LEDGER_PID=$!
TEST_PIDS+=($LEDGER_PID)

log_info "Starting isolated TSA HTTPS server on port ${TEST_TSA_PORT}..."
(cd "${SCRIPT_DIR}/sigblock" && "$PY" tsa.py > "${TEST_TMP_DIR}/tsa.log" 2>&1) &
TSA_PID=$!
TEST_PIDS+=($TSA_PID)

log_info "Waiting for isolated Ledger and TSA endpoints to report ready (timeout 15s)..."
SERVICES_READY=true

# Probe Ledger /chain endpoint over HTTPS using the test CA
LEDGER_UP=false
for _ in {1..15}; do
    if curl -s --cacert "${TEST_PKI_DIR}/ca.pem" -m 1 "${TEST_LEDGER_URL}/chain" >/dev/null 2>&1; then
        LEDGER_UP=true
        break
    fi
    sleep 0.5
done

if [ "$LEDGER_UP" = true ]; then
    log_success "Ledger HTTPS service is UP on ${TEST_LEDGER_URL}"
else
    log_error "Ledger service timed out waiting for ready status! Log output:"
    cat "${TEST_TMP_DIR}/ledger.log" 2>/dev/null || true
    SERVICES_READY=false
fi

# Probe TSA /tsr endpoint over HTTPS using the test CA (empty POST gives 200 RFC 3161 rejection response)
TSA_UP=false
for _ in {1..15}; do
    if curl -s --cacert "${TEST_PKI_DIR}/ca.pem" -X POST -m 1 "${TEST_TSA_URL}" >/dev/null 2>&1; then
        TSA_UP=true
        break
    fi
    sleep 0.5
done

if [ "$TSA_UP" = true ]; then
    log_success "TSA RFC 3161 HTTPS service is UP on ${TEST_TSA_URL}"
else
    log_error "TSA service timed out waiting for ready status! Log output:"
    cat "${TEST_TMP_DIR}/tsa.log" 2>/dev/null || true
    SERVICES_READY=false
fi

if [ "$SERVICES_READY" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Isolated Live Services Provisioning")
fi

# ------------------------------------------------------------------------------
# Step 5: End-to-End Signature & Distributed Date Verification Workflow
# ------------------------------------------------------------------------------
print_header "Step 5: End-to-End Signature & Distributed Date Verification"

TEST_DOC="${TEST_TMP_DIR}/sample_contract.txt"
TEST_SIG="${TEST_TMP_DIR}/sample_contract.txt.p7s"
echo "CONTRATO TESTE - CA PROJETO 2 $(date -u)" > "$TEST_DOC"

log_info "Document created: $(cat "$TEST_DOC")"

# 5.1 Sign the document using sign.py against the isolated live TSA
log_info "Generating detached CMS signature and requesting DID timestamp token..."
SIGN_PASS=true
if "$PY" "${SCRIPT_DIR}/sigblock/sign.py" "$TEST_DOC" -o "$TEST_SIG"; then
    log_success "Document signed and verified by requester. Signature saved to ${TEST_SIG}."
else
    log_error "Signing application failed!"
    SIGN_PASS=false
fi

# 5.2 Validate with verify.py (All 8 specification steps)
log_info "Executing 8-step verification against the isolated ledger..."
VERIFY_PASS=true
VERIFY_OUTPUT=$("$PY" "${SCRIPT_DIR}/sigblock/verify.py" "$TEST_DOC" "$TEST_SIG" 2>&1) || VERIFY_PASS=false
echo "$VERIFY_OUTPUT"

if [ "$VERIFY_PASS" = true ] && echo "$VERIFY_OUTPUT" | grep -q "RESULTADO: VÁLIDO"; then
    log_success "All 8 verification steps completed successfully: Signature, Token, DID, and Ledger evidence validated."
else
    log_error "Signature validation pipeline failed!"
    VERIFY_PASS=false
fi

if [ "$SIGN_PASS" = false ] || [ "$VERIFY_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("End-to-End Signature & Verification Workflow")
fi

# ------------------------------------------------------------------------------
# Step 6: Security, Adversary & Negative Attack Validations
# ------------------------------------------------------------------------------
print_header "Step 6: Security, Adversary & Negative Attack Validations"

# 6.1 Tampered Document Attack (Must fail step 1)
log_info "Testing Defense 6.1: Tampered Document Content Detection..."
TAMPERED_DOC="${TEST_TMP_DIR}/tampered_contract.txt"
cp "$TEST_DOC" "$TAMPERED_DOC"
echo "ADULTERACAO MALICIOSA" >> "$TAMPERED_DOC"

TAMPER_REP=$("$PY" "${SCRIPT_DIR}/sigblock/verify.py" "$TAMPERED_DOC" "$TEST_SIG" 2>&1 || true)
if echo "$TAMPER_REP" | grep -q "\[1\] FALHA" && echo "$TAMPER_REP" | grep -q "RESULTADO: INVÁLIDO"; then
    log_success "Tampered Document Attack detected: Step 1 failed as expected."
else
    log_error "Tampered Document Attack was NOT caught by Step 1!"
    echo "$TAMPER_REP"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Tampered Document Detection")
fi

# 6.2 Tampered Signature Bytes Attack
log_info "Testing Defense 6.2: Tampered Signature Bytes Detection..."
TAMPER_SIG_PASS=true
"$PY" - <<PYEOF || TAMPER_SIG_PASS=false
import sys
sys.path.insert(0, "${SCRIPT_DIR}/sigblock")
from asn1crypto import cms
import verify

p7s = bytearray(open("${TEST_SIG}", "rb").read())
ci = cms.ContentInfo.load(bytes(p7s))
sig = ci["content"]["signer_infos"][0]["signature"].contents
p7s_bad = bytes(p7s).replace(sig, sig[:-1] + bytes([sig[-1] ^ 1]))
rep = verify.verify(open("${TEST_DOC}", "rb").read(), p7s_bad, quiet=True)
if rep.valid or rep.state(1) != "FALHA":
    sys.exit(1)
PYEOF

if [ "$TAMPER_SIG_PASS" = true ]; then
    log_success "Tampered Signature Bytes detected: Cryptographic signature verification failed."
else
    log_error "Tampered Signature Bytes were NOT detected!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Tampered Signature Bytes Detection")
fi

# 6.3 Tampered Ledger Chain Attack (Ledger fails startup integrity check)
log_info "Testing Defense 6.3: Corrupted Ledger Hash-Chain Detection..."
TAMPERED_CHAIN="${TEST_TMP_DIR}/tampered_chain.jsonl"
"$PY" - <<PYEOF
import json
lines = open("${TEST_LEDGER_DATA}").read().splitlines()
if lines:
    b = json.loads(lines[0])
    b["document"]["tsa"] = "Malicious Forged TSA"
    lines[0] = json.dumps(b)
open("${TAMPERED_CHAIN}", "w").write("\n".join(lines) + "\n")
PYEOF

LEDGER_TAMPER_OUTPUT=$(SIGBLOCK_LEDGER_DATA="${TAMPERED_CHAIN}" SIGBLOCK_LEDGER_PORT="${TEST_LEDGER_ALT_PORT}" \
    "$PY" "${SCRIPT_DIR}/sigblock/ledger.py" 2>&1 || true)

if echo "$LEDGER_TAMPER_OUTPUT" | grep -q "ledger corrompido"; then
    log_success "Corrupted Ledger Hash-Chain prevented: Ledger refused to start with tampered block."
else
    log_error "Corrupted Ledger Hash-Chain was not blocked on startup! Output: ${LEDGER_TAMPER_OUTPUT}"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Corrupted Ledger Chain Detection")
fi

# 6.4 Unauthorized Ledger Registration Defense (mTLS enforcement)
log_info "Testing Defense 6.4: Unauthorized Ledger Registration without Client Certificate..."
UNAUTH_CODE=$(curl -s -o /dev/null -w "%{http_code}" --cacert "${TEST_PKI_DIR}/ca.pem" \
    -X POST -H 'Content-Type: application/json' -d '{"tsa":"Rogue TSA"}' \
    "${TEST_LEDGER_URL}/did")

if [ "$UNAUTH_CODE" -eq 401 ]; then
    log_success "mTLS Enforcement active: Ledger rejected unauthenticated registration (HTTP 401)."
else
    log_error "mTLS check failed! Expected HTTP 401, got HTTP ${UNAUTH_CODE}"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Ledger Registration mTLS Enforcement")
fi

# 6.5 Invalid DID Method Rejection
log_info "Testing Defense 6.5: Unsupported DID Method Rejection by TSA..."
INVALID_METHOD_PASS=false
if "$PY" "${SCRIPT_DIR}/sigblock/sign.py" "$TEST_DOC" --did-method "did:web" -o "${TEST_TMP_DIR}/x.p7s" 2>&1 | grep -q "método DID não suportado"; then
    INVALID_METHOD_PASS=true
fi

if [ "$INVALID_METHOD_PASS" = true ]; then
    log_success "Unsupported DID Method correctly rejected by TSA (RFC 3161 rejection)."
else
    log_error "TSA failed to reject unsupported DID method 'did:web'!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Unsupported DID Method Rejection")
fi

# 6.6 Nonce Replay Attack Prevention
log_info "Testing Defense 6.6: TSA Nonce Replay Prevention..."
REPLAY_PASS=true
"$PY" - <<PYEOF || REPLAY_PASS=false
import sys
sys.path.insert(0, "${SCRIPT_DIR}/sigblock")
import sign
req = sign.build_request(b"fixed_sig_payload", nonce=987654321)
sign.post_request(req, "${TEST_TSA_URL}", "${TEST_PKI_DIR}/ca.pem")
try:
    sign.post_request(req, "${TEST_TSA_URL}", "${TEST_PKI_DIR}/ca.pem")
    sys.exit(1) # Should not reach here
except sign.TsaRefused as e:
    if "replay" not in str(e).lower() and "nonce" not in str(e).lower():
        sys.exit(1)
PYEOF

if [ "$REPLAY_PASS" = true ]; then
    log_success "TSA Anti-Replay active: Duplicate nonce request was rejected."
else
    log_error "TSA failed to reject replayed nonce request!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: TSA Nonce Replay Prevention")
fi

# ------------------------------------------------------------------------------
# Step 7: Standards Conformance & OpenSSL Interoperability
# ------------------------------------------------------------------------------
print_header "Step 7: Standards Conformance & OpenSSL Interoperability"

# 7.1 Verify detached CMS signature using standard OpenSSL
log_info "Verifying CMS signature using 'openssl cms -verify'..."
if openssl cms -verify -binary -inform DER -in "$TEST_SIG" -content "$TEST_DOC" \
    -CAfile "${TEST_PKI_DIR}/ca.pem" -purpose any -out /dev/null 2>/dev/null; then
    log_success "OpenSSL CMS verification: Signature valid according to RFC 5652."
else
    log_error "OpenSSL CMS verification failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("OpenSSL CMS Interoperability")
fi

# 7.2 Extract timestamp token and verify custom DID extension with OpenSSL
log_info "Extracting RFC 3161 timestamp token with extract_token.py..."
EXTRACTED_TOK="${TEST_TMP_DIR}/token.der"
DIGEST_OUTPUT=$("$PY" "${SCRIPT_DIR}/sigblock/extract_token.py" "$TEST_SIG" "$EXTRACTED_TOK" 2>&1)
IMPRINT=$(echo "$DIGEST_OUTPUT" | sed -n 's/^imprint [a-z0-9]*: //p')

if [ -f "$EXTRACTED_TOK" ] && [ -n "$IMPRINT" ]; then
    log_success "Timestamp token extracted. Message imprint: ${IMPRINT}"
else
    log_error "Failed to extract timestamp token!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Timestamp Token Extraction")
fi

log_info "Parsing RFC 3161 token using 'openssl ts -reply -text'..."
TS_TEXT=$(openssl ts -reply -in "$EXTRACTED_TOK" -token_in -text 2>/dev/null || true)
if echo "$TS_TEXT" | grep -q "1.3.6.1.4.1.99999.2.2"; then
    DID_VALUE=$(echo "$TS_TEXT" | grep -A 1 "1.3.6.1.4.1.99999.2.2" | tail -1 | tr -d ' .#')
    log_success "RFC 3161 Token contains custom DID extension (1.3.6.1.4.1.99999.2.2): ${DID_VALUE}"
else
    log_error "Custom DID extension (1.3.6.1.4.1.99999.2.2) not found in timestamp token!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("OpenSSL RFC 3161 Extension Inspection")
fi

log_info "Verifying RFC 3161 timestamp signature using 'openssl ts -verify'..."
if openssl ts -verify -in "$EXTRACTED_TOK" -token_in -digest "$IMPRINT" \
    -CAfile "${TEST_PKI_DIR}/ca.pem" 2>/dev/null | grep -q "Verification: OK"; then
    log_success "OpenSSL Timestamp verification: Token signature and message imprint verified."
else
    log_error "OpenSSL Timestamp verification failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("OpenSSL RFC 3161 Token Verification")
fi

# ------------------------------------------------------------------------------
# Final Summary Banner & CI Exit Code
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}====================================================${NC}"
if [ "$OVERALL_SUCCESS" = true ]; then
    log_success "${BOLD}ALL TESTS AND VALIDATIONS PASSED SUCCESSFULLY!${NC}"
    echo -e "${YELLOW}====================================================${NC}\n"
    exit 0
else
    log_error "${BOLD}TEST SUITE FAILED! The following ${#FAILED_STEPS[@]} step(s) encountered failures:${NC}"
    for step in "${FAILED_STEPS[@]}"; do
        echo -e "  ${RED}- $step${NC}"
    done
    echo -e "${YELLOW}====================================================${NC}\n"
    exit 1
fi
