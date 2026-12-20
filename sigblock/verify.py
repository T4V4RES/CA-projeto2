"""
Verify a detached signature and its timestamp using assignment steps 1–8.

Usage: verify.py FILE FILE.p7s [--ledger URL] [--tolerance S]

The DID method selects a ledger via common.DID_RESOLVERS. The --ledger
option overrides the project method's URL. Exit with 0 on success or 1
if a required step fails.

Dependencies: asn1crypto for CMS/TSP, cryptography for X.509 and RSA, and
requests for HTTPS. The test CA in pki/ca.pem is the sole trust anchor.
"""

import argparse
import datetime as dt
import hashlib
import sys
from pathlib import Path

import requests
from asn1crypto import cms, tsp
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

import cmsutil
from common import (DID_METHOD, DID_RESOLVERS, EVIDENCE_TARGET, EVIDENCE_TYPE, KNOWN_TOKEN_EXTENSIONS,
                    MAX_REGISTRATION_DELAY, OID_EXT_DID_EVIDENCE, PKI_DIR, digest, parse_did)
from ledger import check_chain, parse_time


class Report:
    def __init__(self, quiet=False):
        self.quiet = quiet
        self.items = []  # (step, status, message)

    def step(self, n, ok, msg, fatal=True):
        state = "OK" if ok else ("FAIL" if fatal else "WARN")
        self.items.append((n, state, msg))
        if not self.quiet:
            print(f"[{n}] {state:<5} {msg}")
        return ok

    def note(self, text):
        if not self.quiet:
            print("   ", text)

    @property
    def failed(self):
        return sorted({n for n, s, _ in self.items if s == "FAIL"})

    def state(self, n):
        """Return the worst result for step n (FAIL > WARN > OK), or None if skipped."""
        st = [s for k, s, _ in self.items if k == n]
        for s in ("FAIL", "WARN", "OK"):
            if s in st:
                return s
        return None

    @property
    def valid(self):
        return not self.failed


class Stop(Exception):
    pass


def _iso(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_evidence(r: requests.Response, tolerance):
    """
    Validate the GET /did response before steps 7 and 8 use it.

    Return the record, document, registrant, policy, registration time and
    effective tolerance. Invalid JSON or fields raise ValueError or TypeError.
    """
    rec = r.json()
    if not isinstance(rec, dict) or not isinstance(rec.get("document"), dict):
        raise ValueError("response missing DID document")
    doc = rec["document"]
    registrant = rec.get("registrant") or {}
    policy = doc.get("verificationPolicy") or {}
    if not isinstance(registrant, dict):
        raise ValueError("invalid registrant format")
    if not isinstance(policy, dict):
        raise ValueError("invalid verificationPolicy format")
    if not isinstance(doc.get("service") or [], list):
        raise ValueError("invalid service format")
    delay = policy.get("maxRegistrationDelaySeconds", tolerance)
    if isinstance(delay, bool) or not isinstance(delay, (int, float)):
        raise ValueError(f"non-numeric maxRegistrationDelaySeconds: {delay!r}")
    reg = parse_time(rec.get("registrationDate"))
    return rec, doc, registrant, policy, reg, min(MAX_REGISTRATION_DELAY, tolerance, delay)


def verify(data: bytes, p7s: bytes, ledger=None, tolerance=120, pki_dir=PKI_DIR, quiet=False) -> Report:
    """Verify the signature, optionally overriding the ledger URL for did:project_ledger."""
    rep = Report(quiet)
    resolvers = dict(DID_RESOLVERS, **({DID_METHOD: ledger} if ledger else {}))
    try:
        _verify(rep, data, p7s, resolvers, tolerance, pki_dir)
    except Stop:
        pass
    return rep


def _verify(rep, data, p7s, resolvers, tolerance, pki_dir):
    ca_pem = pki_dir / "ca.pem"
    ca = x509.load_pem_x509_certificate(ca_pem.read_bytes())
    try:
        sd = cms.ContentInfo.load(p7s)["content"]
        si = sd["signer_infos"][0]
        signer = cmsutil.find_cert(sd["certificates"], si["sid"])
        signed = {a["type"].native: a["values"][0].native for a in si["signed_attrs"]}
        uattrs = {x["type"].native: x["values"][0] for x in si["unsigned_attrs"]} if si["unsigned_attrs"].native else {}
    except Exception as e:
        rep.step(1, False, f"cannot read signature file ({e})"); raise Stop

    # Read genTime first so certificate checks use the timestamp rather than the current time.
    token_err, gen = None, None
    if "signature_time_stamp_token" not in uattrs:
        token_err = "signature has no timestamp token"
    else:
        try:
            tsd = uattrs["signature_time_stamp_token"]["content"]
            tst_der = tsd["encap_content_info"]["content"].contents
            tst = tsp.TSTInfo.load(tst_der); tst.native
            gen = tst["gen_time"].native
            mi = tst["message_imprint"]
            alg = mi["hash_algorithm"]["algorithm"].native
            tsi = tsd["signer_infos"][0]
            tsa_cert = cmsutil.find_cert(tsd["certificates"], tsi["sid"])
            tsa_cn = tsa_cert.subject.native["common_name"]
        except Exception as e:
            token_err, gen = f"cannot decode timestamp token ({e})", None
        else:
            # Reject unsupported critical extensions (RFC 5280 §4.2).
            unknown = cmsutil.unknown_critical_extensions(tst["extensions"], KNOWN_TOKEN_EXTENSIONS)
            if unknown:
                token_err, gen = f"token contains an unknown critical extension: {', '.join(unknown)}", None

    # Step 1: Verify the original signature and signer certificate at the timestamp, if available.
    try:
        cmsutil.verify_signer_info(si, signer, data, "data"); ok = True
    except Exception as e:
        ok = False; rep.note(str(e) or type(e).__name__)
    rep.step(1, ok, f"CMS signature check (signer: {signer.subject.native['common_name']})")
    when = gen or dt.datetime.now(dt.timezone.utc)
    try:
        cmsutil.check_cert(ca, signer, when, ExtendedKeyUsageOID.EMAIL_PROTECTION); ok = True
    except Exception as e:
        ok = False; rep.note(str(e) or type(e).__name__)
    rep.step(1, ok, f"Signer certificate issued by the CA and valid at {_iso(when)}"
                    + (" (genTime)" if gen else " (current time: no timestamp)"))
    if token_err:
        rep.step(2, False, token_err); raise Stop

    # Steps 2–3: Hash the signature value and compare it with the message imprint.
    try:
        recomputed = digest(alg, si["signature"].native)
    except KeyError:
        rep.step(2, False, f"unsupported imprint hash algorithm: {alg}"); raise Stop
    rep.step(2, True, f"Recomputed the {alg} digest of the signature value")
    rep.step(3, recomputed == mi["hashed_message"].native, "Token message imprint matches the recomputed digest")

    # Step 4: Verify the TSA signature. By design, failure only triggers a warning.
    try:
        cmsutil.verify_signer_info(tsi, tsa_cert, tst_der, "tst_info")
        cmsutil.check_cert(ca, tsa_cert, gen, ExtendedKeyUsageOID.TIME_STAMPING)
        if tst["tsa"].native is not None and tst["tsa"].chosen.native != tsa_cert.subject.native:
            raise ValueError("TSTInfo tsa field does not match the TSA certificate")
        ok = True
    except Exception as e:
        ok = False; rep.note(str(e) or type(e).__name__)
    rep.step(4, ok, f"TSA signature, ESSCertIDv2 and CA-issued certificate ({tsa_cn})", fatal=False)
    if not ok:
        rep.note("Step 4 is advisory. Timestamp validation relies on ledger evidence (steps 6–8).")

    # Step 5: Extract the DID and resolve its ledger.
    did = cmsutil.utf8_extension(tst["extensions"], OID_EXT_DID_EVIDENCE)
    try:
        base, ident = parse_did(did or "", resolvers); ok = did is not None
    except ValueError as e:
        ok = False; rep.note(str(e))
    if not rep.step(5, ok, f"DID in token extension: {did}"):
        raise Stop

    # Step 6: Fetch the DID document over HTTPS using the trusted CA.
    try:
        r = requests.get(f"{base}/did/{did}", verify=str(ca_pem), timeout=10)
        status = r.status_code
    except requests.RequestException as e:
        rep.step(6, False, f"ledger {base} unreachable or not authenticated ({type(e).__name__})"); raise Stop
    if not rep.step(6, status == 200, f"DID document from {base} (HTTP {status})"):
        raise Stop
    try:
        rec, doc, registrant, policy, reg, tol = _read_evidence(r, tolerance)
    except (ValueError, TypeError) as e:
        rep.step(6, False, f"malformed ledger response ({e})"); raise Stop

    # Step 7: Compare the evidence with the token and check the time limits.
    gen_s = _iso(gen)
    endpoints = [s.get("serviceEndpoint") for s in doc.get("service") or [] if isinstance(s, dict)]
    rep.step(7, doc.get("id") == did, "Document ID matches the token DID")
    rep.step(7, doc.get("type") == EVIDENCE_TYPE and doc.get("target") == EVIDENCE_TARGET,
             f"Evidence type and imprint target ({doc.get('target')})")
    rep.step(7, base in endpoints, "Evidence identifies the ledger that served it")
    rep.step(7, doc.get("tsa") == tsa_cn and doc.get("tsaCertificateSha256") == hashlib.sha256(tsa_cert.dump()).hexdigest(),
             f"TSA name and certificate hash match ({doc.get('tsa')})")
    rep.step(7, registrant.get("cn") == tsa_cn, f"Evidence registered by the mTLS-authenticated TSA ({registrant.get('cn')})")
    rep.step(7, policy.get("tsaPolicy") == tst["policy"].dotted, f"TSA policy matches ({tst['policy'].dotted})")
    rep.step(7, doc.get("serialNumber") == tst["serial_number"].native, "Timestamp serial number matches")
    rep.step(7, doc.get("signatureDate") == gen_s, f"Generation time matches ({gen_s})")
    rep.step(7, doc.get("documentHash") == mi["hashed_message"].native.hex() and doc.get("hashAlgorithm") == alg,
             "Message imprint matches")
    delta = (reg - gen).total_seconds()
    rep.step(7, 0 <= delta <= tol, f"Ledger registration: {delta:+.0f}s from genTime (allowed: 0 to {tol}s)")
    st = signed.get("signing_time")
    if st is None:
        rep.step(7, False, "Missing signingTime: cannot verify the claimed signing time", fatal=False)
    else:
        d = (gen - st).total_seconds()
        rep.step(7, -2 <= d <= tolerance, f"Claimed signingTime ({_iso(st)}) {d:+.0f}s before genTime (tolerance: {tolerance}s)")

    # Step 8: Check ledger integrity (optional in the assignment).
    try:
        chain = requests.get(f"{base}/chain", verify=str(ca_pem), timeout=10).json()
    except Exception as e:
        rep.step(8, False, f"Ledger chain unavailable ({type(e).__name__}); step skipped", fatal=False); return
    # Apply the same hash, link and timestamp checks as the ledger at startup.
    ok = check_chain(chain)
    n = len(chain) if isinstance(chain, list) else 0
    rep.step(8, ok, f"Ledger integrity (blocks: {n}, linked hashes and nondecreasing timestamps)")
    # Match the block against all fields used in steps 6 and 7, including the DID
    # and the registration time that anchors the allowed time window.
    i = rec.get("blockIndex")
    blk = chain[i] if ok and isinstance(i, int) and not isinstance(i, bool) and 0 <= i < n else None
    rep.step(8, blk is not None and blk["hash"] == rec.get("blockHash") and blk.get("id") == ident
             and blk["document"] == doc and blk.get("registrant") == rec.get("registrant")
             and blk["timestamp"] == rec["registrationDate"],
             f"Block {i} matches the evidence (DID, document, registrant and registration time)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("sig")
    ap.add_argument("--ledger", help=f"Ledger URL for {DID_METHOD} (default: {DID_RESOLVERS[DID_METHOD]})")
    ap.add_argument("--tolerance", type=int, default=120,
                    help="Maximum signing delay in seconds; can also shorten the Ledger registration window")
    a = ap.parse_args()
    rep = verify(Path(a.file).read_bytes(), Path(a.sig).read_bytes(), a.ledger, a.tolerance)
    print("\nRESULT:", "VALID" if rep.valid else f"INVALID (failed steps: {rep.failed})")
    sys.exit(0 if rep.valid else 1)


if __name__ == "__main__":
    main()
