"""TSA personalizada (mimetiza RFC 3161) que regista evidência no ledger e a referencia por DID.

Fluxo: pedido DER (TimeStampReq) -> escolhe genTime/serial -> regista DID document no ledger
(autenticada por mTLS) -> insere o DID numa extensão do TSTInfo -> assina (CMS) -> TimeStampResp.
O DID é criado ANTES da assinatura, porque a extensão faz parte do conteúdo assinado.

Código importado (bibliotecas, não copiado): asn1crypto (tsp/cms/core/x509), cryptography (RSA, via
cmsutil), requests (cliente HTTPS do ledger). O resto é nosso.
"""
import datetime as dt
import hashlib
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
from asn1crypto import cms, core, tsp, x509 as ax509

import cmsutil
from common import (DID_METHOD, EVIDENCE_TARGET, EVIDENCE_TYPE, HASHES, LEDGER_URL, MAX_REGISTRATION_DELAY,
                    OID_EXT_DID_EVIDENCE, OID_EXT_DID_METHOD, OID_TSA_POLICY, PKI_DIR, TSA_PATH, TSA_PORT)

KNOWN_REQUEST_EXTENSIONS = {OID_EXT_DID_METHOD}


def reject(info: str, bit="bad_request") -> bytes:
    return cmsutil.TimeStampResp({"status": {"status": "rejection",
            "status_string": [info], "fail_info": {bit}}}).dump()


class Tsa:
    def __init__(self, pki_dir=PKI_DIR, ledger_url=LEDGER_URL, mutate=None, ca_pem=None, client_pki=None):
        """`mutate(evidence: dict) -> dict` só existe para os testes (forjar evidência incoerente).
        `client_pki`: diretório com o certificado de cliente TLS (tsa-client.*) usado no ledger;
        por omissão o mesmo de `pki_dir`."""
        self.cert = cmsutil.load_cert(pki_dir / "tsa.pem")
        self.key = cmsutil.load_key(pki_dir / "tsa.key")
        self.cn = self.cert.subject.native["common_name"]
        self.cert_sha256 = hashlib.sha256(self.cert.dump()).hexdigest()
        self.ca = str(ca_pem or pki_dir / "ca.pem")   # CA que autentica o TLS do ledger
        cdir = client_pki or pki_dir
        self.client = (str(cdir / "tsa-client.pem"), str(cdir / "tsa-client.key"))
        self.ledger_url = ledger_url
        self.mutate = mutate
        self.serial = int(dt.datetime.now().timestamp()) * 1000
        self.nonces: set[int] = set()
        self.lock = threading.Lock()

    def evidence(self, mi, alg: str, gen: dt.datetime, serial: int) -> dict:
        """DID document de evidência: onde está, que dados validar, que TSA o criou e que política aplicar."""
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

    def handle(self, body: bytes) -> bytes:
        try:
            req = tsp.TimeStampReq.load(body); req.native
        except Exception:
            return reject("pedido ASN.1 inválido")
        if req["version"].native != "v1":            # RFC 3161 §2.4.1: só existe a versão 1
            return reject(f"versão do pedido não suportada: {req['version'].native}")
        mi = req["message_imprint"]
        alg = mi["hash_algorithm"]["algorithm"].native
        if alg not in HASHES:
            return reject("algoritmo de hash não suportado", "bad_alg")
        if len(mi["hashed_message"].native) != HASHES[alg]().digest_size:
            return reject("comprimento do digest incorreto", "bad_data_format")
        if req["req_policy"].native is not None and req["req_policy"].dotted != OID_TSA_POLICY:
            return reject(f"política não suportada: {req['req_policy'].dotted}", "unaccepted_policy")

        exts = req["extensions"] if req["extensions"].native else []
        for ext in exts:
            if ext["critical"].native and ext["extn_id"].dotted not in KNOWN_REQUEST_EXTENSIONS:
                return reject(f"extensão crítica desconhecida: {ext['extn_id'].dotted}", "unaccepted_extension")
        method = cmsutil.utf8_extension(req["extensions"], OID_EXT_DID_METHOD) or DID_METHOD
        if method != DID_METHOD:
            return reject(f"método DID não suportado: {method}", "unaccepted_extension")

        nonce = req["nonce"].native
        with self.lock:
            if nonce is not None:
                if nonce in self.nonces:     # anti-replay: o mesmo pedido não é selado duas vezes
                    return reject("nonce repetido (replay)")
                self.nonces.add(nonce)
            self.serial += 1; serial = self.serial
        gen = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        evidence = self.evidence(mi, alg, gen, serial)
        if self.mutate:
            evidence = self.mutate(evidence)
        try:
            r = requests.post(f"{self.ledger_url}/did", json=evidence, verify=self.ca, cert=self.client, timeout=10)
            r.raise_for_status()
            did = r.json()["did"]
        except (requests.RequestException, ValueError, KeyError) as e:
            with self.lock:
                self.nonces.discard(nonce)   # o pedido não foi selado; pode ser repetido
            print(f"[tsa] registo no ledger falhou: {e}", flush=True)
            return reject("registo da evidência no ledger falhou", "system_failure")

        tst = tsp.TSTInfo({
            "version": "v1", "policy": OID_TSA_POLICY, "message_imprint": mi,
            "serial_number": serial, "gen_time": gen,
            "accuracy": {"seconds": 1},      # genTime truncado ao segundo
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
            print("[tsa] erro:", e, flush=True)
            out = reject("erro interno", "system_failure")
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
