"""
Share OIDs, hashing helpers, service settings and DID resolution.

The demo and tests override paths and ports through environment variables.
This module uses only the Python standard library.
"""

import hashlib
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKI_DIR = Path(os.environ.get("SIGBLOCK_PKI", ROOT / "pki"))

LEDGER_PORT = int(os.environ.get("SIGBLOCK_LEDGER_PORT", 8443))
TSA_PORT = int(os.environ.get("SIGBLOCK_TSA_PORT", 8444))
LEDGER_URL = f"https://localhost:{LEDGER_PORT}"
TSA_PATH = "/tsr"  # Only this path accepts timestamp requests.
TSA_URL = f"https://localhost:{TSA_PORT}{TSA_PATH}"
LEDGER_DATA = Path(os.environ.get("SIGBLOCK_LEDGER_DATA", ROOT / "ledger-data" / "chain.jsonl"))

DID_METHOD = "did:project_ledger"

# Custom extensions under an unregistered example OID arc.
OID_EXT_DID_METHOD = "1.3.6.1.4.1.99999.2.1"  # Request: preferred DID method.
OID_EXT_DID_EVIDENCE = "1.3.6.1.4.1.99999.2.2"  # Token: DID of the registered evidence.
OID_TSA_POLICY = "1.3.6.1.4.1.99999.2.3"

# Both the client and verifier reject unknown critical TSTInfo extensions
# following the critical extension rule in RFC 5280 §4.2.
KNOWN_TOKEN_EXTENSIONS = {OID_EXT_DID_EVIDENCE}

# Evidence document fields and registration policy shared with the TSA.
EVIDENCE_TYPE = "TSASignatureEvidenceDIDDocument"
EVIDENCE_TARGET = "signerInfo.signature"  # Hash the signature value, not the document.
MAX_REGISTRATION_DELAY = 5  # Maximum seconds from genTime to registration.

# Step 6 maps each DID method to the ledger that serves it.
DID_RESOLVERS = {DID_METHOD: LEDGER_URL}
DID_ID_RE = re.compile(r"[0-9a-f]{16}")  # Identifiers issued by the ledger.

HASHES = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


def digest(alg: str, data: bytes) -> bytes:
    return HASHES[alg](data).digest()


def parse_did(did: str, resolvers=DID_RESOLVERS) -> tuple[str, str]:
    """
    Resolve did:<method>:<id> to a ledger base URL and identifier.

    Raise ValueError for unknown methods or malformed identifiers. The identifier
    becomes part of the request path, so only accept the ledger's exact format.
    """
    method, sep, ident = did.rpartition(":")
    if not sep or not method.startswith("did:") or method not in resolvers:
        raise ValueError(f"no resolver for DID method: {method or did}")
    if not DID_ID_RE.fullmatch(ident):
        raise ValueError(f"invalid DID identifier: {ident!r}")
    return resolvers[method], ident
