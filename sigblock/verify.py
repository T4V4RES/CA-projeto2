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

    def step(self, n, ok, msg, fatal=True, *, failure=None):
        state = "OK" if ok else ("FAIL" if fatal else "WARN")
        if not ok and failure is not None:
            msg = failure
        self.items.append((n, state, msg))
        if not self.quiet:
            print(f"[{n}] {state:<5} {msg}")
        return ok

    def compare(self, n, label, expected, received):
        if received == expected:
            return self.step(n, True, f"{label} matches ({expected})")
        return self.step(n, False, f"{label} mismatch: expected {expected!r}, received {received!r}")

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
    name = signer.subject.native["common_name"]
    try:
        cmsutil.verify_signer_info(si, signer, data, "data")
    except Exception as e:
        rep.step(1, False, f"CMS signature check failed for {name}: {str(e) or type(e).__name__}")
    else:
        rep.step(1, True, f"CMS signature check passed for {name}")
    when = gen or dt.datetime.now(dt.timezone.utc)
    at = f"{_iso(when)} ({'genTime' if gen else 'current time: no usable timestamp'})"
    try:
        cmsutil.check_cert(ca, signer, when, ExtendedKeyUsageOID.EMAIL_PROTECTION)
    except Exception as e:
        rep.step(1, False, f"Signer certificate check failed at {at}: {str(e) or type(e).__name__}")
    else:
        rep.step(1, True, f"Signer certificate issued by the CA and valid at {at}")
    if token_err:
        rep.step(2, False, token_err); raise Stop

    # Steps 2–3: Hash the signature value and compare it with the message imprint.
    try:
        recomputed = digest(alg, si["signature"].native)
    except KeyError:
        rep.step(2, False, f"unsupported imprint hash algorithm: {alg}"); raise Stop
    rep.step(2, True, f"Recomputed the {alg} digest of the signature value")
    rep.step(3, recomputed == mi["hashed_message"].native,
             "Token message imprint matches the recomputed digest",
             failure="Token message imprint does not match the recomputed digest")

    # Step 4: Verify the TSA signature. By design, failure only triggers a warning.
    try:
        cmsutil.verify_signer_info(tsi, tsa_cert, tst_der, "tst_info")
        cmsutil.check_cert(ca, tsa_cert, gen, ExtendedKeyUsageOID.TIME_STAMPING)
        if tst["tsa"].native is not None and tst["tsa"].chosen.native != tsa_cert.subject.native:
            raise ValueError("TSTInfo tsa field does not match the TSA certificate")
    except Exception as e:
        rep.step(4, False, f"TSA signature or certificate check failed for {tsa_cn}: "
                           f"{str(e) or type(e).__name__}", fatal=False)
        rep.note("Step 4 is advisory. Timestamp validation relies on ledger evidence (steps 6–8).")
    else:
        rep.step(4, True, f"TSA signature and certificate checks passed for {tsa_cn}")

    # Step 5: Extract the DID and resolve its ledger.
    did = cmsutil.utf8_extension(tst["extensions"], OID_EXT_DID_EVIDENCE)
    try:
        base, ident = parse_did(did or "", resolvers)
    except ValueError as e:
        rep.step(5, False, f"Invalid token DID: {e}" if did else "Timestamp token has no evidence DID")
        raise Stop
    rep.step(5, True, f"Found a ledger resolver for {did}")

    # Step 6: Fetch the DID document over HTTPS using the trusted CA.
    try:
        r = requests.get(f"{base}/did/{did}", verify=str(ca_pem), timeout=10)
        status = r.status_code
    except requests.RequestException as e:
        rep.step(6, False, f"ledger {base} unreachable or not authenticated ({type(e).__name__})"); raise Stop
    if not rep.step(6, status == 200, f"Ledger {base} returned HTTP 200 for the DID request",
                    failure=f"Could not retrieve the DID document from {base} (HTTP {status})"):
        raise Stop
    try:
        rec, doc, registrant, policy, reg, tol = _read_evidence(r, tolerance)
    except (ValueError, TypeError) as e:
        rep.step(6, False, f"malformed ledger response ({e})"); raise Stop

    # Step 7: Compare the evidence with the token and check the time limits.
    gen_s = _iso(gen)
    endpoints = [s.get("serviceEndpoint") for s in doc.get("service") or [] if isinstance(s, dict)]
    rep.compare(7, "Document ID", did, doc.get("id"))
    rep.step(7, doc.get("type") == EVIDENCE_TYPE and doc.get("target") == EVIDENCE_TARGET,
             f"Evidence type and imprint target match ({EVIDENCE_TYPE}, {EVIDENCE_TARGET})",
             failure=f"Evidence type or imprint target mismatch: expected {EVIDENCE_TYPE}, {EVIDENCE_TARGET}; "
                     f"received {doc.get('type')!r}, {doc.get('target')!r}")
    rep.step(7, base in endpoints, "Evidence identifies the ledger that served it",
             failure=f"Evidence does not list {base} as a service endpoint")
    name_matches = doc.get("tsa") == tsa_cn
    rep.step(7, name_matches and doc.get("tsaCertificateSha256") == hashlib.sha256(tsa_cert.dump()).hexdigest(),
             f"TSA name and certificate hash match ({tsa_cn})",
             failure="TSA certificate hash does not match the token certificate" if name_matches else
                     f"TSA name mismatch: expected {tsa_cn!r}, received {doc.get('tsa')!r}")
    rep.compare(7, "mTLS registrant name", tsa_cn, registrant.get("cn"))
    rep.compare(7, "TSA policy", tst["policy"].dotted, policy.get("tsaPolicy"))
    rep.compare(7, "Timestamp serial number", tst["serial_number"].native, doc.get("serialNumber"))
    rep.compare(7, "Generation time", gen_s, doc.get("signatureDate"))
    algorithm_matches = doc.get("hashAlgorithm") == alg
    rep.step(7, doc.get("documentHash") == mi["hashed_message"].native.hex() and algorithm_matches,
             "Ledger message imprint matches the token",
             failure="Ledger message imprint does not match the token" if algorithm_matches else
                     f"Imprint algorithm mismatch: expected {alg!r}, received {doc.get('hashAlgorithm')!r}")
    delta = (reg - gen).total_seconds()
    ok = 0 <= delta <= tol
    rep.step(7, ok, f"Ledger registration: {delta:+.0f}s from genTime is "
                    f"{'within' if ok else 'outside'} the allowed range (0 to {tol}s)")
    st = signed.get("signing_time")
    if st is None:
        rep.step(7, False, "Missing signingTime: cannot verify the claimed signing time", fatal=False)
    else:
        d = (gen - st).total_seconds()
        ok = -2 <= d <= tolerance
        rep.step(7, ok, f"Claimed signingTime ({_iso(st)}) is {'within' if ok else 'outside'} the allowed range "
                        f"(genTime - signingTime: {d:+.0f}s, allowed: -2 to {tolerance}s)")

    # Step 8: Check ledger integrity (optional in the assignment).
    try:
        chain = requests.get(f"{base}/chain", verify=str(ca_pem), timeout=10).json()
    except Exception as e:
        rep.step(8, False, f"Ledger chain unavailable ({type(e).__name__}); step skipped", fatal=False); return
    # Apply the same hash, link and timestamp checks as the ledger at startup.
    ok = check_chain(chain)
    n = len(chain) if isinstance(chain, list) else 0
    rep.step(8, ok, f"Ledger integrity checks passed (blocks: {n})",
             failure="Ledger integrity check failed: invalid chain structure, block index, hash or timestamp")
    # Match the block against all fields used in steps 6 and 7, including the DID
    # and the registration time that anchors the allowed time window.
    i = rec.get("blockIndex")
    blk = chain[i] if ok and isinstance(i, int) and not isinstance(i, bool) and 0 <= i < n else None
    if not ok:
        rep.step(8, False, "Cannot confirm the evidence against an invalid ledger chain")
    elif blk is None:
        rep.step(8, False, f"Invalid evidence block index: {i!r} (chain length: {n})")
    else:
        rep.step(8, blk.get("hash") == rec.get("blockHash") and blk.get("id") == ident
                 and blk.get("document") == doc and blk.get("registrant") == rec.get("registrant")
                 and blk.get("timestamp") == rec.get("registrationDate"),
                 f"Block {i} matches the evidence",
                 failure=f"Block {i} does not match the evidence")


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
