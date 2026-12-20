"""
Ledger minimalista (append-only, encadeado por hash, persistente) servido por HTTPS.

POST /did        corpo: documento DID (JSON), exige certificado de cliente TLS (mTLS) emitido pela CA
                 -> {"did": "did:project_ledger:<id>", "registered": "..."}
GET  /did/<did>  -> {"document": {...}, "registrationDate": "...", "registrant": {...},
                     "blockIndex": n, "blockHash": "..."}
GET  /chain      -> cadeia completa (permite ao verificador fazer o passo 8)

Autenticação: o servidor autentica-se sempre (TLS); quem regista tem de apresentar um certificado de
cliente da CA (EKU clientAuth). O ledger grava no bloco quem registou (`registrant`: CN e SHA-256 do
certificado), e esse campo entra no hash do bloco. As leituras são públicas.

Persistência: um bloco JSON por linha em LEDGER_DATA (só se acrescenta). No arranque a cadeia
é revalidada; se estiver corrompida o ledger recusa-se a arrancar.

Código importado: apenas biblioteca standard (http.server, ssl, hashlib, json). Sem terceiros.
"""
import datetime as dt
import hashlib
import json
import os
import secrets
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from common import DID_METHOD, LEDGER_DATA, LEDGER_PORT, PKI_DIR

GENESIS = "0" * 64
MAX_BODY = 64 * 1024
BLOCK_FIELDS = ("index", "timestamp", "id", "document", "registrant", "prevHash")


def block_hash(b: dict) -> str:
    body = {k: b.get(k) for k in BLOCK_FIELDS}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def parse_time(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, TIME_FORMAT).replace(tzinfo=dt.timezone.utc)


def check_chain(chain) -> bool:
    """Cadeia íntegra: índices seguidos, cada bloco aponta para o hash do anterior, hashes corretos e
    timestamps que nunca recuam (é a sequência de blocos que dá credibilidade à data de cada registo).
    Usada pelo ledger no arranque e pelo verificador no passo 8 (cadeia recebida pela rede)."""
    if not isinstance(chain, list):
        return False
    prev, prev_t = GENESIS, None
    for i, b in enumerate(chain):
        if not isinstance(b, dict):
            return False
        if b.get("index") != i or b.get("prevHash") != prev or b.get("hash") != block_hash(b):
            return False
        try:
            t = parse_time(b.get("timestamp"))
        except (TypeError, ValueError):
            return False
        if prev_t is not None and t < prev_t:
            return False
        prev, prev_t = b["hash"], t
    return True


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime(TIME_FORMAT)


class ClockRollbackError(Exception):
    """The Ledger clock is behind the last recorded block."""


class Ledger:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.lock = threading.Lock()
        self.chain: list[dict] = []
        self.by_id: dict[str, dict] = {}
        if self.path and self.path.exists():
            try:
                self.chain = [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]
            except ValueError as e:              # JSON inválido ou bytes que não são UTF-8
                raise SystemExit(f"ledger corrompido: {self.path} não é JSON válido ({e})")
            if not check_chain(self.chain) or not all(isinstance(b.get("id"), str) for b in self.chain):
                raise SystemExit(f"ledger corrompido: {self.path} não passa a verificação da cadeia")
            self.by_id = {b["id"]: b for b in self.chain}

    def register(self, doc: dict, registrant: dict | None = None) -> dict:
        with self.lock:
            timestamp = now()
            if self.chain and parse_time(timestamp) < parse_time(self.chain[-1]["timestamp"]):
                raise ClockRollbackError("Ledger clock is behind the last block; retry later")
            ident = secrets.token_hex(8)
            while ident in self.by_id:                # colisão (improvável com 64 bits): sorteia outro
                ident = secrets.token_hex(8)
            did = f"{DID_METHOD}:{ident}"
            doc = dict(doc, id=did)  # o ledger impõe o id (a TSA não escolhe o identificador)
            prev = self.chain[-1]["hash"] if self.chain else GENESIS
            b = {"index": len(self.chain), "timestamp": timestamp, "id": ident, "document": doc,
                 "registrant": registrant, "prevHash": prev}
            b["hash"] = block_hash(b)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.path, "a") as f:
                    f.write(json.dumps(b, sort_keys=True) + "\n")
                    f.flush(); os.fsync(f.fileno())
            self.chain.append(b); self.by_id[ident] = b
            return b


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)

    def _registrant(self) -> dict | None:
        """CN e hash do certificado de cliente já validado pelo TLS (None se não houver)."""
        peer = self.connection.getpeercert()
        if not peer:
            return None
        subject = dict(rdn[0] for rdn in peer["subject"])
        return {"cn": subject.get("commonName"),
                "certSha256": hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()}

    def do_POST(self):
        if self.path != "/did":
            return self._send(404, {"error": "not found"})
        registrant = self._registrant()
        if registrant is None:
            return self._send(401, {"error": "registo exige certificado de cliente TLS (mTLS) da CA"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > MAX_BODY:
                return self._send(413, {"error": "documento demasiado grande"})
            doc = json.loads(self.rfile.read(n))
            assert isinstance(doc, dict)
        except Exception:
            return self._send(400, {"error": "documento JSON inválido"})
        try:
            b = self.server.ledger.register(doc, registrant)
        except ClockRollbackError as exc:
            return self._send(503, {"error": str(exc)})
        self._send(201, {"did": b["document"]["id"], "registered": b["timestamp"]})

    def do_GET(self):
        led = self.server.ledger
        if self.path == "/chain":
            return self._send(200, led.chain)
        prefix = "/did/"
        if self.path.startswith(prefix):
            ref = self.path[len(prefix):]          # aceita o DID completo ou só o identificador
            if ":" in ref and not ref.startswith(DID_METHOD + ":"):
                return self._send(404, {"error": "método DID não servido por este ledger"})
            b = led.by_id.get(ref.rsplit(":", 1)[-1])
            if b:
                return self._send(200, {"document": b["document"], "registrationDate": b["timestamp"],
                                        "registrant": b.get("registrant"),
                                        "blockIndex": b["index"], "blockHash": b["hash"]})
        self._send(404, {"error": "not found"})

    def log_message(self, fmt, *a):
        print("[ledger]", fmt % a, flush=True)


def make_server(ledger: Ledger, port=LEDGER_PORT, pki_dir=PKI_DIR, quiet=False) -> ThreadingHTTPServer:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pki_dir / "ledger.pem", pki_dir / "ledger.key")
    # mTLS opcional ao nível do TLS (as leituras são públicas); o POST recusa quem não apresentar certificado.
    # Um certificado apresentado tem de validar contra a CA e ter EKU clientAuth, senão o handshake falha.
    ctx.load_verify_locations(pki_dir / "ca.pem")
    ctx.verify_mode = ssl.CERT_OPTIONAL
    handler = Handler
    if quiet:
        handler = type("QuietHandler", (Handler,), {"log_message": lambda *a: None})
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.ledger = ledger
    return srv


def main():
    led = Ledger(LEDGER_DATA)
    srv = make_server(led)
    print(f"[ledger] https://localhost:{srv.server_port}  ({len(led.chain)} blocos em {LEDGER_DATA})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
