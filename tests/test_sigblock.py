"""Testes automáticos do sistema (unittest, sem dependências extra).

Sobem ledger(s) e TSA(s) HTTPS em portos locais 19xxx dentro do próprio processo, com uma PKI
descartável, e exercitam o caminho feliz e os ataques/falhas: ficheiro adulterado, token trocado,
evidência incoerente (TSA/data/imprint/série/signingTime), ledger adulterado, DID inexistente, ledger com
TLS não confiável, registo sem mTLS ou com certificado de cliente de outra CA, evidência servida por outro
ledger, método DID inválido, extensão crítica/política desconhecidas (no pedido e no token), replay de nonce,
TSA fora da CA (cliente recusa; verificador só avisa), ESSCertIDv2, formato do DID, persistência do ledger,
ledger que mente sobre a data de registo ou o identificador do bloco, timestamps da cadeia que recuam e
respostas malformadas (TSA em baixo/HTTP/DER inválido, ledger com JSON/campos inválidos, ficheiro da cadeia
ilegível) tratadas como falhas e não como exceções, caminho/versão do pedido à TSA e colisão de identificadores
no ledger.

Código importado: unittest/tempfile/subprocess (standard), asn1crypto, requests (via sigblock).
Correr:  .venv/bin/python -m unittest discover -s tests -v
"""
import copy
import datetime as dt
import hashlib
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sigblock"))

from asn1crypto import cms, core, tsp  # noqa: E402

import cmsutil  # noqa: E402
import common  # noqa: E402
import ledger as ledger_mod  # noqa: E402
import pki  # noqa: E402
import sign  # noqa: E402
import tsa as tsa_mod  # noqa: E402
import verify  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="sigblock-test-"))
GOOD, ROGUE = TMP / "pki", TMP / "rogue"
SERVERS = []
BASE = 19400
DATA = b"conteudo importante\n"


def serve(srv):
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    SERVERS.append(srv)
    return srv


def start_stack(port, mutate=None, ledger=None, tsa_pki=None, client_pki=None):
    """Ledger em port, TSA em port+1. Devolve (ledger, ledger_url, tsa_url).
    `tsa_pki`: PKI do certificado de assinatura da TSA; `client_pki`: do certificado mTLS no ledger."""
    led = ledger or ledger_mod.Ledger()
    serve(ledger_mod.make_server(led, port, GOOD, quiet=True))
    lurl = f"https://localhost:{port}"
    tsa = tsa_mod.Tsa(tsa_pki or GOOD, lurl, mutate, ca_pem=GOOD / "ca.pem", client_pki=client_pki or GOOD)
    serve(tsa_mod.make_server(tsa, port + 1, GOOD))
    return led, lurl, f"https://localhost:{port + 1}/tsr"


def setUpModule():
    pki.main(GOOD); pki.main(ROGUE)
    global LED, LURL, TURL
    LED, LURL, TURL = start_stack(BASE)


def tearDownModule():
    for s in SERVERS:
        s.shutdown(); s.server_close()
    shutil.rmtree(TMP, ignore_errors=True)


def run(data, p7s, ledger, **kw):
    return verify.verify(data, p7s, ledger, pki_dir=GOOD, quiet=True, **kw)


def client():
    """Certificado de cliente TLS da TSA (mTLS no POST /did)."""
    return str(GOOD / "tsa-client.pem"), str(GOOD / "tsa-client.key")


class FixedReply(BaseHTTPRequestHandler):
    """Responde a qualquer GET/POST com o (código HTTP, corpo) em server.reply."""
    def _reply(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        code, body = self.server.reply
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

    do_GET = do_POST = _reply

    def log_message(self, *a):
        pass


def fake_server(port, code=200, body=b""):
    """Servidor HTTPS (certificado do ledger, da CA boa) que dá sempre a mesma resposta; muda-se com .reply."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(GOOD / "ledger.pem", GOOD / "ledger.key")
    srv = ThreadingHTTPServer(("127.0.0.1", port), FixedReply)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.reply = (code, body)
    return serve(srv), f"https://localhost:{port}"


OID_UNKNOWN = "1.3.6.1.4.1.99999.2.9"   # extensão que nem o cliente nem o verificador conhecem


def token_of(p7s):
    return cms.ContentInfo.load(p7s)["content"]["signer_infos"][0]["unsigned_attrs"][0]["values"][0]


def with_extension(token, critical):
    """Token com o mesmo TSTInfo mais a extensão OID_UNKNOWN, reassinado com a chave da TSA verdadeira
    (simula uma TSA legítima que passou a emitir uma extensão que o cliente/verificador não conhece)."""
    info = tsp.TSTInfo.load(token["content"]["encap_content_info"]["content"].contents)
    exts = [{"extn_id": e["extn_id"].dotted, "critical": e["critical"].native, "extn_value": e["extn_value"].native}
            for e in info["extensions"]]
    info["extensions"] = exts + [{"extn_id": OID_UNKNOWN, "critical": critical,
                                  "extn_value": core.UTF8String("?").dump()}]
    der = info.dump(force=True)
    cert = cmsutil.load_cert(GOOD / "tsa.pem")
    si = cmsutil.signer_info(cert, cmsutil.load_key(GOOD / "tsa.key"), "tst_info", hashlib.sha256(der).digest())
    sd = cms.SignedData({"version": "v3", "digest_algorithms": [{"algorithm": "sha256"}],
                         "encap_content_info": {"content_type": "tst_info", "content": core.ParsableOctetString(der)},
                         "certificates": [cert], "signer_infos": [si]})
    return cms.ContentInfo({"content_type": "signed_data", "content": sd})


def rehash_from(chain, i):
    """Recalcula prevHash/hash a partir do bloco i (quem tem os dados em bruto pode refazer a cadeia)."""
    for j in range(i, len(chain)):
        chain[j]["prevHash"] = chain[j - 1]["hash"] if j else ledger_mod.GENESIS
        chain[j]["hash"] = ledger_mod.block_hash(chain[j])


def shift(timestamp, seconds):
    t = ledger_mod.parse_time(timestamp) + dt.timedelta(seconds=seconds)
    return t.strftime(ledger_mod.TIME_FORMAT)


class Honest(unittest.TestCase):
    def test_valid_signature_passes_all_steps(self):
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        rep = run(DATA, p7s, LURL)
        self.assertTrue(rep.valid, rep.items)
        for n in (1, 2, 3, 4, 5, 6, 7, 8):
            self.assertEqual(rep.state(n), "OK", (n, rep.items))

    def test_tampered_file_fails_step1(self):
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        rep = run(DATA + b"x", p7s, LURL)
        self.assertEqual(rep.state(1), "FALHA")
        self.assertFalse(rep.valid)

    def test_tampered_signature_bytes_fail(self):
        p7s = bytearray(sign.sign_bytes(DATA, TURL, pki_dir=GOOD))
        ci = cms.ContentInfo.load(bytes(p7s))
        sig = ci["content"]["signer_infos"][0]["signature"].contents
        p7s = bytes(p7s).replace(sig, sig[:-1] + bytes([sig[-1] ^ 1]))
        self.assertFalse(run(DATA, p7s, LURL).valid)

    def test_garbage_input_does_not_crash(self):
        self.assertFalse(run(DATA, b"lixo", LURL).valid)

    def test_token_from_other_signature_fails_step3(self):
        a = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        b = sign.sign_bytes(b"outro documento", TURL, pki_dir=GOOD)
        tok_b = cms.ContentInfo.load(b)["content"]["signer_infos"][0]["unsigned_attrs"][0]["values"][0].dump()
        swapped = cmsutil.set_unsigned_attrs(a, cmsutil.timestamp_attribute_der(tok_b))
        rep = run(DATA, swapped, LURL)
        self.assertEqual(rep.state(3), "FALHA")
        self.assertFalse(rep.valid)

    def test_unknown_critical_extension_in_token_fails_step2(self):
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        forged = cmsutil.set_unsigned_attrs(p7s, cmsutil.timestamp_attribute_der(
            with_extension(token_of(p7s), critical=True).dump()))
        rep = run(DATA, forged, LURL)
        self.assertEqual(rep.state(2), "FALHA", rep.items)
        self.assertIsNone(rep.state(5))                       # parou: o DID nem chega a ser lido
        self.assertFalse(rep.valid)

    def test_unknown_non_critical_extension_in_token_is_ignored(self):
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        forged = cmsutil.set_unsigned_attrs(p7s, cmsutil.timestamp_attribute_der(
            with_extension(token_of(p7s), critical=False).dump()))
        rep = run(DATA, forged, LURL)
        self.assertTrue(rep.valid, rep.items)

    def test_missing_token(self):
        stripped = cmsutil.set_unsigned_attrs(sign.sign_bytes(DATA, TURL, pki_dir=GOOD), None)
        rep = run(DATA, stripped, LURL)
        self.assertEqual(rep.state(2), "FALHA")

    def test_registration_window_enforced(self):
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        self.assertEqual(run(DATA, p7s, LURL, tolerance=-30).state(7), "FALHA")

    def test_incoherent_signing_time_fails_step7(self):
        # o signatário declara uma data um dia antes do selo: a assinatura em si é válida (passo 1)
        ontem = dt.datetime.now(dt.timezone.utc).replace(microsecond=0) - dt.timedelta(days=1)
        rep = run(DATA, sign.sign_bytes(DATA, TURL, pki_dir=GOOD, signing_time=ontem), LURL)
        self.assertEqual(rep.state(1), "OK")
        self.assertEqual(rep.state(7), "FALHA", rep.items)

    def test_evidence_served_by_other_ledger_fails_step7(self):
        # cópia fiel da cadeia noutro ledger: a evidência declara o ledger original no serviceEndpoint
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        copia = ledger_mod.Ledger()
        copia.chain = copy.deepcopy(LED.chain); copia.by_id = {b["id"]: b for b in copia.chain}
        serve(ledger_mod.make_server(copia, BASE + 50, GOOD, quiet=True))
        rep = run(DATA, p7s, f"https://localhost:{BASE + 50}")
        self.assertEqual(rep.state(6), "OK"); self.assertEqual(rep.state(8), "OK")
        self.assertEqual(rep.state(7), "FALHA", rep.items)


class ForgedEvidence(unittest.TestCase):
    """TSA desonesta/errada: o token é válido mas a evidência no ledger não bate."""
    port = BASE + 10

    @classmethod
    def setUpClass(cls):
        cls.stacks = {}
        for i, (name, fn) in enumerate({
            "tsa": lambda e: dict(e, tsa="Outra TSA"),
            "date": lambda e: dict(e, signatureDate="2020-01-01T00:00:00Z"),
            "imprint": lambda e: dict(e, documentHash="00" * 32),
            "serial": lambda e: dict(e, serialNumber=1),
        }.items()):
            cls.stacks[name] = start_stack(cls.port + 2 * i, mutate=fn)

    def _check(self, name):
        led, lurl, turl = self.stacks[name]
        rep = run(DATA, sign.sign_bytes(DATA, turl, pki_dir=GOOD), lurl)
        self.assertEqual(rep.state(7), "FALHA", rep.items)
        self.assertFalse(rep.valid)
        # os restantes passos continuam corretos: só a evidência é incoerente
        self.assertEqual(rep.state(1), "OK"); self.assertEqual(rep.state(3), "OK")

    def test_wrong_tsa(self): self._check("tsa")
    def test_wrong_date(self): self._check("date")
    def test_wrong_imprint(self): self._check("imprint")
    def test_wrong_serial(self): self._check("serial")


class LedgerAttacks(unittest.TestCase):
    def test_tampering_old_block_breaks_chain_step8(self):
        led, lurl, turl = start_stack(BASE + 30)
        sign.sign_bytes(b"primeiro", turl, pki_dir=GOOD)
        p7s = sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        self.assertTrue(run(DATA, p7s, lurl).valid)
        led.chain[0]["document"]["tsa"] = "adulterado"        # bloco antigo mudado
        rep = run(DATA, p7s, lurl)
        self.assertEqual(rep.state(8), "FALHA", rep.items)
        self.assertFalse(rep.valid)

    def test_rewritten_evidence_with_rehash_caught_by_step7(self):
        led, lurl, turl = start_stack(BASE + 32)
        p7s = sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        b = led.chain[-1]
        b["document"]["signatureDate"] = "2019-05-05T05:05:05Z"
        b["hash"] = ledger_mod.block_hash(b)                  # cadeia fica consistente (último bloco)
        rep = run(DATA, p7s, lurl)
        self.assertEqual(rep.state(7), "FALHA", rep.items)

    def test_ledger_serving_other_document_than_chain(self):
        led, lurl, turl = start_stack(BASE + 34)
        p7s = sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        ident = led.chain[-1]["id"]
        led.by_id[ident] = copy.deepcopy(led.by_id[ident])
        led.by_id[ident]["document"]["serialNumber"] = 7
        rep = run(DATA, p7s, lurl)
        self.assertFalse(rep.valid)

    def test_ledger_lying_about_registration_date_fails_step8(self):
        # GET /did devolve uma data de registo falsa mas dentro da janela: o passo 7 aceita-a, só o bloco a desmente
        led, lurl, turl = start_stack(BASE + 60)
        p7s = sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        ident = led.chain[-1]["id"]
        led.by_id[ident] = copy.deepcopy(led.by_id[ident])
        gen = led.by_id[ident]["document"]["signatureDate"]
        led.by_id[ident]["timestamp"] = shift(gen, 1) if led.by_id[ident]["timestamp"] == gen else gen
        rep = run(DATA, p7s, lurl)
        self.assertEqual(rep.state(7), "OK", rep.items)
        self.assertEqual(rep.state(8), "FALHA", rep.items)
        self.assertFalse(rep.valid)

    def test_block_id_differs_from_did_fails_step8(self):
        # o documento tem o id certo, mas o bloco da cadeia regista outro identificador (cadeia refeita)
        led, lurl, turl = start_stack(BASE + 62)
        p7s = sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        led.chain[-1]["id"] = "f" * 16
        rehash_from(led.chain, len(led.chain) - 1)
        rep = run(DATA, p7s, lurl)
        self.assertEqual(rep.state(7), "OK", rep.items)
        self.assertEqual(rep.state(8), "FALHA", rep.items)
        self.assertFalse(rep.valid)

    def test_block_timestamp_going_back_fails_step8(self):
        # bloco anterior empurrado para o futuro e cadeia toda refeita: hashes certos, datas fora de ordem
        led, lurl, turl = start_stack(BASE + 64)
        sign.sign_bytes(b"primeiro", turl, pki_dir=GOOD)
        p7s = sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        led.chain[-2]["timestamp"] = shift(led.chain[-2]["timestamp"], 3600)
        rehash_from(led.chain, len(led.chain) - 2)
        rep = run(DATA, p7s, lurl)
        self.assertEqual(rep.state(7), "OK", rep.items)
        self.assertEqual(rep.state(8), "FALHA", rep.items)
        self.assertFalse(rep.valid)

    def test_malformed_ledger_reply_fails_step6(self):
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        b = LED.chain[-1]
        rec = {"document": b["document"], "registrationDate": b["timestamp"], "registrant": b["registrant"],
               "blockIndex": b["index"], "blockHash": b["hash"]}
        doc = lambda **kw: dict(rec, document=dict(b["document"], **kw))   # noqa: E731
        srv, furl = fake_server(BASE + 70)
        for name, body in {
            "não JSON": b"lixo",
            "lista": b"[]",
            "documento não objeto": json.dumps(dict(rec, document="x")).encode(),
            "sem registrationDate": json.dumps({k: v for k, v in rec.items() if k != "registrationDate"}).encode(),
            "registrationDate inválida": json.dumps(dict(rec, registrationDate="ontem")).encode(),
            "registrant não objeto": json.dumps(dict(rec, registrant="x")).encode(),
            "política não objeto": json.dumps(doc(verificationPolicy="x")).encode(),
            "atraso não numérico": json.dumps(doc(verificationPolicy={"maxRegistrationDelaySeconds": "120"})).encode(),
            "service não lista": json.dumps(doc(service=5)).encode(),
        }.items():
            with self.subTest(name):
                srv.reply = (200, body)
                rep = run(DATA, p7s, furl)
                self.assertEqual(rep.state(6), "FALHA", rep.items)
                self.assertIsNone(rep.state(7))               # parou no passo 6
                self.assertFalse(rep.valid)

    def test_malformed_block_index_fails_step8(self):
        led, lurl, turl = start_stack(BASE + 72)
        p7s = sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        ident = led.chain[-1]["id"]
        for bad in ("0", None, True, 99, -1):
            with self.subTest(bad):
                led.by_id[ident] = dict(led.chain[-1], index=bad)   # só a resposta do GET /did muda
                rep = run(DATA, p7s, lurl)
                self.assertEqual(rep.state(8), "FALHA", rep.items)
                self.assertFalse(rep.valid)

    def test_unknown_did_fails_step6(self):
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        empty = ledger_mod.Ledger()
        serve(ledger_mod.make_server(empty, BASE + 36, GOOD, quiet=True))
        rep = run(DATA, p7s, f"https://localhost:{BASE + 36}")
        self.assertEqual(rep.state(6), "FALHA")

    def test_untrusted_ledger_tls_fails_step6(self):
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        serve(ledger_mod.make_server(ledger_mod.Ledger(), BASE + 38, ROGUE, quiet=True))
        rep = run(DATA, p7s, f"https://localhost:{BASE + 38}")
        self.assertEqual(rep.state(6), "FALHA")

    def test_ledger_rejects_bad_requests(self):
        import requests
        ca = str(GOOD / "ca.pem")
        self.assertEqual(requests.post(f"{LURL}/did", data=b"nao-json", verify=ca, cert=client()).status_code, 400)
        self.assertEqual(requests.post(f"{LURL}/did", json=[1, 2], verify=ca, cert=client()).status_code, 400)
        self.assertEqual(requests.get(f"{LURL}/did/did:project_ledger:inexistente", verify=ca).status_code, 404)
        self.assertEqual(requests.get(f"{LURL}/did/did:web:{LED.chain[0]['id']}", verify=ca).status_code, 404)

    def test_ledger_assigns_identifier(self):
        import requests
        r = requests.post(f"{LURL}/did", json={"id": "did:x:escolhido"}, verify=str(GOOD / "ca.pem"), cert=client())
        self.assertTrue(r.json()["did"].startswith("did:project_ledger:"))

    def test_register_requires_client_certificate(self):
        import requests
        r = requests.post(f"{LURL}/did", json={"tsa": "Projeto2 TSA"}, verify=str(GOOD / "ca.pem"))
        self.assertEqual(r.status_code, 401)

    def test_ledger_identifier_clash_draws_again(self):
        led = ledger_mod.Ledger()
        with mock.patch.object(ledger_mod.secrets, "token_hex", side_effect=["a" * 16, "a" * 16, "b" * 16]):
            first, second = led.register({"x": 1}), led.register({"x": 2})
        self.assertEqual((first["id"], second["id"]), ("a" * 16, "b" * 16))
        self.assertEqual(led.by_id["a" * 16]["document"]["x"], 1)    # o primeiro registo não foi substituído
        self.assertTrue(ledger_mod.check_chain(led.chain))

    def test_ledger_records_registrant(self):
        sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        reg = LED.chain[-1]["registrant"]
        self.assertEqual(reg["cn"], "Projeto2 TSA")
        self.assertEqual(len(reg["certSha256"]), 64)

    def test_tsa_with_foreign_client_certificate_cannot_register(self):
        _, _, turl = start_stack(BASE + 42, client_pki=ROGUE)
        with self.assertRaises(sign.TsaRefused) as c:
            sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        self.assertIn("ledger", str(c.exception))


class TsaBehaviour(unittest.TestCase):
    def test_invalid_did_method_rejected(self):
        with self.assertRaises(sign.TsaRefused) as c:
            sign.sign_bytes(DATA, TURL, method="did:web", pki_dir=GOOD)
        self.assertIn("rejection", str(c.exception)); self.assertIn("did:web", str(c.exception))

    def test_nonce_replay_rejected(self):
        req = sign.build_request(b"assinatura", nonce=123456789)
        sign.post_request(req, TURL, GOOD / "ca.pem")
        with self.assertRaises(sign.TsaRefused):
            sign.post_request(req, TURL, GOOD / "ca.pem")

    def test_malformed_requests_rejected(self):
        import requests
        from asn1crypto import tsp
        r = requests.post(TURL, data=b"\x00\x01", verify=str(GOOD / "ca.pem"))
        self.assertEqual(cmsutil.TimeStampResp.load(r.content)["status"]["status"].native, "rejection")
        req = tsp.TimeStampReq({"version": "v1", "message_imprint": {
            "hash_algorithm": {"algorithm": "sha256"}, "hashed_message": b"curto"}})
        r = requests.post(TURL, data=req.dump(), verify=str(GOOD / "ca.pem"))
        self.assertEqual(cmsutil.TimeStampResp.load(r.content)["status"]["status"].native, "rejection")

    def test_request_version_must_be_v1(self):
        req = sign.build_request(b"assinatura"); req["version"] = 2
        with self.assertRaises(sign.TsaRefused) as c:
            sign.post_request(req, TURL, GOOD / "ca.pem")
        self.assertIn("versão do pedido", str(c.exception))

    def test_tsa_only_answers_on_its_path(self):
        import requests
        req = sign.build_request(b"assinatura")
        r = requests.post(TURL.replace("/tsr", "/outro"), data=req.dump(), verify=str(GOOD / "ca.pem"))
        self.assertEqual(r.status_code, 404)
        sign.post_request(req, TURL, GOOD / "ca.pem")       # o mesmo pedido (nonce por usar) é aceite em /tsr

    def test_unknown_critical_extension_rejected(self):
        from asn1crypto import tsp
        req = sign.build_request(b"assinatura")
        exts = list(req["extensions"]) + [{"extn_id": "1.2.3.4", "critical": True, "extn_value": b"\x05\x00"}]
        req = tsp.TimeStampReq(dict(req.native, extensions=None)); req["extensions"] = exts
        with self.assertRaises(sign.TsaRefused) as c:
            sign.post_request(req, TURL, GOOD / "ca.pem")
        self.assertIn("1.2.3.4", str(c.exception))

    def test_unknown_policy_rejected(self):
        from asn1crypto import tsp
        req = sign.build_request(b"assinatura"); req["req_policy"] = "1.2.3.4"
        req = tsp.TimeStampReq.load(req.dump())
        with self.assertRaises(sign.TsaRefused) as c:
            sign.post_request(req, TURL, GOOD / "ca.pem")
        self.assertIn("política", str(c.exception))

    def test_signer_reports_unreachable_tsa(self):
        with self.assertRaises(sign.TsaRefused) as c:
            sign.sign_bytes(DATA, f"https://localhost:{BASE + 74}/tsr", pki_dir=GOOD)   # nada a escutar
        self.assertIn("inacessível", str(c.exception))

    def test_signer_reports_http_error(self):
        with self.assertRaises(sign.TsaRefused) as c:
            sign.sign_bytes(DATA, f"{LURL}/tsr", pki_dir=GOOD)       # o ledger responde 404
        self.assertIn("HTTP 404", str(c.exception))

    def test_signer_reports_invalid_reply(self):
        srv, furl = fake_server(BASE + 76)
        for body, msg in ((b"lixo", "TimeStampResp válido"),
                          (cmsutil.TimeStampResp({"status": {"status": "granted"}}).dump(), "sem token")):
            with self.subTest(msg):
                srv.reply = (200, body)
                with self.assertRaises(sign.TsaRefused) as c:
                    sign.sign_bytes(DATA, f"{furl}/tsr", pki_dir=GOOD)
                self.assertIn(msg, str(c.exception))

    def test_signer_rejects_token_with_unknown_critical_extension(self):
        req = sign.build_request(b"assinatura")
        tok = sign.post_request(req, TURL, GOOD / "ca.pem")            # token verdadeiro, validado
        sign.check_token(with_extension(tok, critical=False), req, GOOD / "ca.pem")   # não crítica: aceite
        with self.assertRaises(sign.TsaRefused) as c:
            sign.check_token(with_extension(tok, critical=True), req, GOOD / "ca.pem")
        self.assertIn("extensão crítica desconhecida", str(c.exception))

    def test_signer_rejects_token_from_untrusted_tsa(self):
        # o cliente valida o token antes de o anexar (RFC 3161 §2.4.2)
        _, _, turl = start_stack(BASE + 44, tsa_pki=ROGUE)
        with self.assertRaises(sign.TsaRefused) as c:
            sign.sign_bytes(DATA, turl, pki_dir=GOOD)
        self.assertIn("não validou", str(c.exception))

    def test_tsa_outside_ca_gives_step4_warning_only(self):
        # Certificado de assinatura da TSA que deixou de validar (aqui: de outra CA), mas TSA autenticada
        # no ledger: o passo 4 é obsoleto e só avisa, a evidência valida.
        _, lurl, turl = start_stack(BASE + 40, tsa_pki=ROGUE)
        rep = run(DATA, sign.sign_bytes(DATA, turl, pki_dir=GOOD, strict_tsa=False), lurl)
        self.assertEqual(rep.state(4), "AVISO", rep.items)
        self.assertEqual(rep.state(7), "OK", rep.items)
        self.assertTrue(rep.valid)


class Units(unittest.TestCase):
    def test_parse_did(self):
        self.assertEqual(common.parse_did("did:project_ledger:0123456789abcdef", {"did:project_ledger": "u"}),
                         ("u", "0123456789abcdef"))
        for bad in ("did:project_ledger:../chain", "did:project_ledger:", "did:web:0123456789abcdef",
                    "project_ledger:0123456789abcdef", "lixo"):
            with self.assertRaises(ValueError, msg=bad):
                common.parse_did(bad)

    def test_check_chain_timestamps(self):
        led = ledger_mod.Ledger()
        for x in range(3):
            led.register({"x": x})
        led.chain[1]["timestamp"] = led.chain[0]["timestamp"]           # igual ao anterior: permitido
        rehash_from(led.chain, 1)
        self.assertTrue(ledger_mod.check_chain(led.chain))
        led.chain[1]["timestamp"] = shift(led.chain[0]["timestamp"], -1)  # recua: recusado
        rehash_from(led.chain, 1)
        self.assertFalse(ledger_mod.check_chain(led.chain))
        led.chain[1]["timestamp"] = "ontem"                               # formato inválido: recusado
        rehash_from(led.chain, 1)
        self.assertFalse(ledger_mod.check_chain(led.chain))
        for bad in ({"a": 1}, "lixo", [1, 2], None):
            self.assertFalse(ledger_mod.check_chain(bad), bad)

    def test_ess_cert_id_binds_certificate(self):
        si = cms.ContentInfo.load(sign.sign_bytes(DATA, TURL, pki_dir=GOOD))["content"]["signer_infos"][0]
        cmsutil.verify_signer_info(si, cmsutil.load_cert(GOOD / "signer.pem"), DATA, "data")
        with self.assertRaises(ValueError) as c:
            cmsutil.verify_signer_info(si, cmsutil.load_cert(GOOD / "tsa.pem"), DATA, "data")
        self.assertIn("ESSCertIDv2", str(c.exception))


class Persistence(unittest.TestCase):
    def test_clock_rollback_preserves_chain_and_allows_recovery(self):
        path = TMP / "rollback.jsonl"
        led = ledger_mod.Ledger(path)
        stamp = "2026-12-20T10:00:05Z"
        with mock.patch.object(ledger_mod, "now", return_value=stamp) as clock:
            first = led.register({})
            saved = path.read_bytes()
            clock.return_value = shift(stamp, -1)
            with self.assertRaises(ledger_mod.ClockRollbackError):
                led.register({})
            self.assertEqual(led.chain, [first])
            self.assertEqual(led.by_id, {first["id"]: first})
            self.assertEqual(path.read_bytes(), saved)
            self.assertEqual(ledger_mod.Ledger(path).chain, [first])

            clock.return_value = stamp
            led.register({})
            clock.return_value = shift(stamp, 1)
            led.register({})
            self.assertEqual([b["timestamp"] for b in ledger_mod.Ledger(path).chain],
                             [stamp, stamp, shift(stamp, 1)])

    def test_clock_rollback_returns_503_and_allows_same_tsa_request(self):
        import requests
        led, lurl, turl = start_stack(BASE + 80)
        first = led.register({})
        req = sign.build_request(DATA)
        with mock.patch.object(ledger_mod, "now", return_value=shift(first["timestamp"], -1)):
            response = requests.post(f"{lurl}/did", json={}, cert=client(),
                                     verify=str(GOOD / "ca.pem"), timeout=5)
            self.assertEqual(response.status_code, 503)
            self.assertNotIn("did", response.json())
            with self.assertRaisesRegex(sign.TsaRefused, "ledger"):
                sign.post_request(req, turl, GOOD / "ca.pem")
            self.assertEqual(led.chain, [first])
        sign.post_request(req, turl, GOOD / "ca.pem")
        self.assertEqual(len(led.chain), 2)

    def test_chain_survives_restart_and_detects_corruption(self):
        f = TMP / "ledger" / "chain.jsonl"
        a = ledger_mod.Ledger(f)
        a.register({"x": 1}); a.register({"x": 2})
        b = ledger_mod.Ledger(f)
        self.assertEqual([x["hash"] for x in a.chain], [x["hash"] for x in b.chain])
        b.register({"x": 3})
        self.assertEqual(len(ledger_mod.Ledger(f).chain), 3)
        lines = f.read_text().splitlines()
        rec = json.loads(lines[1]); rec["document"]["x"] = 99
        lines[1] = json.dumps(rec)
        f.write_text("\n".join(lines) + "\n")
        with self.assertRaises(SystemExit):
            ledger_mod.Ledger(f)

    def test_ledger_refuses_unreadable_chain_file(self):
        f = TMP / "ledger-r" / "chain.jsonl"
        a = ledger_mod.Ledger(f)
        a.register({"x": 1})
        sem_id = dict(a.chain[0]); del sem_id["id"]
        rehash_from([sem_id], 0)                               # bloco com hash coerente mas sem id
        for name, content in {"não JSON": b"lixo\n", "não UTF-8": b"\xff\xfe\n",
                              "bloco sem id": json.dumps(sem_id).encode() + b"\n"}.items():
            with self.subTest(name):
                f.write_bytes(content)
                with self.assertRaises(SystemExit) as c:
                    ledger_mod.Ledger(f)
                self.assertIn("ledger corrompido", str(c.exception))

    def test_ledger_refuses_chain_with_timestamp_going_back(self):
        f = TMP / "ledger-t" / "chain.jsonl"
        a = ledger_mod.Ledger(f)
        a.register({"x": 1}); a.register({"x": 2})
        a.chain[0]["timestamp"] = shift(a.chain[0]["timestamp"], 3600)
        rehash_from(a.chain, 0)                               # hashes coerentes, só as datas recuam
        f.write_text("".join(json.dumps(b, sort_keys=True) + "\n" for b in a.chain))
        with self.assertRaises(SystemExit):
            ledger_mod.Ledger(f)


@unittest.skipUnless(shutil.which("openssl"), "openssl não instalado")
class CrossCheckOpenSSL(unittest.TestCase):
    def test_openssl_cms_verify_and_ts_reply(self):
        d = TMP / "xc"; d.mkdir()
        (d / "f").write_bytes(DATA)
        p7s = sign.sign_bytes(DATA, TURL, pki_dir=GOOD)
        (d / "f.p7s").write_bytes(p7s)
        r = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", d / "f.p7s",
                            "-content", d / "f", "-CAfile", GOOD / "ca.pem", "-purpose", "any", "-out", "/dev/null"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        tok = cms.ContentInfo.load(p7s)["content"]["signer_infos"][0]["unsigned_attrs"][0]["values"][0]
        (d / "tok").write_bytes(tok.dump())
        r = subprocess.run(["openssl", "ts", "-reply", "-in", d / "tok", "-token_in", "-text"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("1.3.6.1.4.1.99999.2.2", r.stdout)
        imprint = sign.digest("sha256", cms.ContentInfo.load(p7s)["content"]["signer_infos"][0]["signature"].native)
        r = subprocess.run(["openssl", "ts", "-verify", "-in", d / "tok", "-token_in", "-digest", imprint.hex(),
                            "-CAfile", GOOD / "ca.pem"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Verification: OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
