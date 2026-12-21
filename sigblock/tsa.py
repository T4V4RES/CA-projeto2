"""
Issue RFC 3161-style timestamps that reference ledger evidence by DID.

Reserve a serial number in SQLite before registering evidence over mTLS.
Check the ledger's registration time before signing TSTInfo with the returned DID.

Dependencies: asn1crypto for ASN.1, cryptography for RSA via cmsutil and
requests for the ledger HTTPS client.
"""

import datetime as dt
import hashlib
import sqlite3
import ssl
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
from asn1crypto import cms, core, tsp, x509 as ax509

import cmsutil
from common import (DID_METHOD, EVIDENCE_TARGET, EVIDENCE_TYPE, HASHES, LEDGER_URL, MAX_REGISTRATION_DELAY,
                    OID_EXT_DID_EVIDENCE, OID_EXT_DID_METHOD, OID_TSA_POLICY, PKI_DIR, TSA_PATH, TSA_PORT)
from ledger import parse_time

KNOWN_REQUEST_EXTENSIONS = {OID_EXT_DID_METHOD}
# Start above the legacy Unix-seconds × 1,000 range, even for year 9999.
SERIAL_BASE = 1 << 48


def reject(info: str, bit="bad_request") -> bytes:
    return cmsutil.TimeStampResp({"status": {"status": "rejection",
            "status_string": [info], "fail_info": {bit}}}).dump()


class Tsa:
    def __init__(self, pki_dir=PKI_DIR, ledger_url=LEDGER_URL, mutate=None, ca_pem=None, client_pki=None):
        """
        Configure the TSA signing identity and ledger client credentials.

        client_pki defaults to pki_dir and supplies the tsa-client certificate
        and key. Tests use mutate to simulate inconsistent evidence.
        """
        self.cert = cmsutil.load_cert(pki_dir / "tsa.pem")
        self.key = cmsutil.load_key(pki_dir / "tsa.key")
        self.cn = self.cert.subject.native["common_name"]
        self.cert_sha256 = hashlib.sha256(self.cert.dump()).hexdigest()
        self.ca = str(ca_pem or pki_dir / "ca.pem")  # Trust anchor for ledger TLS.
        cdir = client_pki or pki_dir
        self.client = (str(cdir / "tsa-client.pem"), str(cdir / "tsa-client.key"))
        self.ledger_url = ledger_url
        self.mutate = mutate
        self.serial_db = pki_dir / "tsa-serial.sqlite3"
        # Initialize only at startup. Never recreate a missing counter during issuance.
        if not self.serial_db.exists():
            with closing(sqlite3.connect(self.serial_db)) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE IF NOT EXISTS counter (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)")
                db.execute("INSERT OR IGNORE INTO counter VALUES (1, ?)", (SERIAL_BASE,))
                db.commit()
        self.nonces: set[int] = set()
        self.lock = threading.Lock()

    def _reserve_serial(self) -> int:
        """Commit before contacting the ledger. Failed requests may leave gaps."""
        uri = self.serial_db.resolve().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE counter SET value = value + 1 WHERE id = 1")
            row = db.execute("SELECT value FROM counter WHERE id = 1").fetchone()
            if row is None or not isinstance(row[0], int) or row[0] <= SERIAL_BASE:
                raise sqlite3.DatabaseError("invalid TSA serial counter")
            db.commit()
            return row[0]

    def evidence(self, mi, alg: str, gen: dt.datetime, serial: int) -> dict:
        """Describe the evidence, issuing TSA, ledger endpoint and validation policy."""
        return {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "type": EVIDENCE_TYPE,
            "tsa": self.cn,
            "tsaCertificateSha256": self.cert_sha256,
            "serialNumber": serial,
            "signatureDate": gen.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "documentHash": mi["hashed_message"].native.hex(),
            "hashAlgorithm": alg,
            "target": EVIDENCE_TARGET,
            "verificationPolicy": {"tsaPolicy": OID_TSA_POLICY,
                                   "maxRegistrationDelaySeconds": MAX_REGISTRATION_DELAY},
            "service": [{"id": "#ledger", "type": "SignatureEvidenceLedger",
                         "serviceEndpoint": self.ledger_url}],
        }

    def _reject_registration(self, nonce, reason: str) -> bytes:
        # The ledger may already have stored the evidence, but no token was issued.
        with self.lock:
            self.nonces.discard(nonce)
        return reject(reason, "system_failure")

    def handle(self, body: bytes) -> bytes:
        try:
            req = tsp.TimeStampReq.load(body); req.native
        except Exception:
            return reject("invalid ASN.1 request")
        if req["version"].native != "v1":  # RFC 3161 §2.4.1 defines only v1.
            return reject(f"unsupported request version: {req['version'].native}")
        mi = req["message_imprint"]
        alg = mi["hash_algorithm"]["algorithm"].native
        if alg not in HASHES:
            return reject("unsupported hash algorithm", "bad_alg")
        if len(mi["hashed_message"].native) != HASHES[alg]().digest_size:
            return reject("incorrect digest length", "bad_data_format")
        if req["req_policy"].native is not None and req["req_policy"].dotted != OID_TSA_POLICY:
            return reject(f"unsupported policy: {req['req_policy'].dotted}", "unaccepted_policy")

        exts = req["extensions"] if req["extensions"].native else []
        for ext in exts:
            if ext["critical"].native and ext["extn_id"].dotted not in KNOWN_REQUEST_EXTENSIONS:
                return reject(f"unknown critical extension: {ext['extn_id'].dotted}", "unaccepted_extension")
        method = cmsutil.utf8_extension(req["extensions"], OID_EXT_DID_METHOD) or DID_METHOD
        if method != DID_METHOD:
            return reject(f"unsupported DID method: {method}", "unaccepted_extension")

        nonce = req["nonce"].native
        with self.lock:
            if nonce in self.nonces:
                return reject("duplicate nonce (replay)")
            try:
                serial = self._reserve_serial()
            except (sqlite3.Error, OSError) as e:
                print(f"[tsa] serial reservation failed: {e}", flush=True)
                return reject("could not reserve a timestamp serial number", "system_failure")
            if nonce is not None:
                self.nonces.add(nonce)
        gen = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        evidence = self.evidence(mi, alg, gen, serial)
        if self.mutate:
            evidence = self.mutate(evidence)
        try:
            r = requests.post(f"{self.ledger_url}/did", json=evidence, verify=self.ca, cert=self.client, timeout=10)
            r.raise_for_status()
        except requests.RequestException as e:
            print(f"[tsa] ledger registration failed: {e}", flush=True)
            return self._reject_registration(nonce, "could not register evidence in the ledger")

        try:
            registration = r.json()
            did = registration["did"]
            registered = parse_time(registration["registered"])
        except (ValueError, KeyError, TypeError):
            return self._reject_registration(nonce, "invalid ledger registration response")
        delay = (registered - gen).total_seconds()
        if not 0 <= delay <= MAX_REGISTRATION_DELAY:
            return self._reject_registration(nonce, "ledger registration time outside the allowed window")

        tst = tsp.TSTInfo({
            "version": "v1", "policy": OID_TSA_POLICY, "message_imprint": mi,
            "serial_number": serial, "gen_time": gen,
            "accuracy": {"seconds": 1},  # genTime has whole-second precision.
            **({"nonce": nonce} if nonce is not None else {}),
            "tsa": ax509.GeneralName({"directory_name": self.cert.subject}),
            "extensions": [{"extn_id": OID_EXT_DID_EVIDENCE, "critical": False,
                            "extn_value": core.UTF8String(did).dump()}],
        })
        tst_der = tst.dump()
        si = cmsutil.signer_info(self.cert, self.key, "tst_info", hashlib.sha256(tst_der).digest())
        sd = cms.SignedData({
            "version": "v3",
            "digest_algorithms": [{"algorithm": "sha256"}],
            "encap_content_info": {"content_type": "tst_info", "content": core.ParsableOctetString(tst_der)},
            "certificates": [self.cert] if req["cert_req"].native else [],
            "signer_infos": [si],
        })
        token = cms.ContentInfo({"content_type": "signed_data", "content": sd})
        print(f"[tsa] serial={serial} did={did}", flush=True)
        return cmsutil.TimeStampResp({"status": {"status": "granted"}, "time_stamp_token": token}).dump()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != TSA_PATH:
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
            return
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n) if n <= 64 * 1024 else b""
        try:
            out = self.server.tsa.handle(body)
        except Exception as e:
            print("[tsa] error:", e, flush=True)
            out = reject("internal error", "system_failure")
        self.send_response(200)
        self.send_header("Content-Type", "application/timestamp-reply")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers(); self.wfile.write(out)

    def log_message(self, *a):
        pass


def make_server(tsa: Tsa, port=TSA_PORT, pki_dir=PKI_DIR) -> ThreadingHTTPServer:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pki_dir / "tsa-tls.pem", pki_dir / "tsa-tls.key")
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.tsa = tsa
    return srv


def main():
    tsa = Tsa()
    srv = make_server(tsa)
    print(f"[tsa] https://localhost:{srv.server_port}/tsr  ({tsa.cn})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
