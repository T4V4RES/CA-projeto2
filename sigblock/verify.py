"""Validação completa (passos 1-8 do enunciado).

uso: verify.py FICHEIRO FICHEIRO.p7s [--ledger URL] [--tolerance S]
Termina com código 0 se válido, 1 se algum passo obrigatório falhar.
O ledger é escolhido pelo método do DID (common.DID_RESOLVERS); --ledger substitui o URL do método do projeto.

Código importado (bibliotecas, não copiado): asn1crypto (cms/tsp/core), cryptography (X.509, RSA),
requests (cliente HTTPS). A cadeia de confiança é só a CA de teste em pki/ca.pem.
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
        self.items = []          # (passo, estado, mensagem)

    def step(self, n, ok, msg, fatal=True):
        state = "OK" if ok else ("FALHA" if fatal else "AVISO")
        self.items.append((n, state, msg))
        if not self.quiet:
            print(f"[{n}] {state:<5} {msg}")
        return ok

    def note(self, text):
        if not self.quiet:
            print("   ", text)

    @property
    def failed(self):
        return sorted({n for n, s, _ in self.items if s == "FALHA"})

    def state(self, n):
        """Pior estado registado para o passo n (FALHA > AVISO > OK), ou None."""
        st = [s for k, s, _ in self.items if k == n]
        for s in ("FALHA", "AVISO", "OK"):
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
    """Resposta do GET /did -> (registo, documento, registante, política, data de registo, tolerância).

    Confirma a forma da resposta antes de os passos 7-8 a usarem; levanta ValueError/TypeError se não for a
    esperada (JSON inválido, campos em falta ou com o tipo errado)."""
    rec = r.json()
    if not isinstance(rec, dict) or not isinstance(rec.get("document"), dict):
        raise ValueError("resposta sem DID document")
    doc = rec["document"]
    registrant = rec.get("registrant") or {}
    policy = doc.get("verificationPolicy") or {}
    if not isinstance(registrant, dict):
        raise ValueError("registante com formato inválido")
    if not isinstance(policy, dict):
        raise ValueError("verificationPolicy com formato inválido")
    if not isinstance(doc.get("service") or [], list):
        raise ValueError("service com formato inválido")
    delay = policy.get("maxRegistrationDelaySeconds", tolerance)
    if isinstance(delay, bool) or not isinstance(delay, (int, float)):
        raise ValueError(f"maxRegistrationDelaySeconds não numérico: {delay!r}")
    reg = parse_time(rec.get("registrationDate"))
    return rec, doc, registrant, policy, reg, min(MAX_REGISTRATION_DELAY, tolerance, delay)


def verify(data: bytes, p7s: bytes, ledger=None, tolerance=120, pki_dir=PKI_DIR, quiet=False) -> Report:
    """`ledger`, se dado, é o URL usado para o método did:project_ledger (em vez do resolvedor por omissão)."""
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
        rep.step(1, False, f"ficheiro de assinatura ilegível ({e})"); raise Stop

    # O token é lido já aqui porque o seu genTime é a data a que se validam os certificados.
    token_err, gen = None, None
    if "signature_time_stamp_token" not in uattrs:
        token_err = "assinatura sem token de selo temporal"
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
            token_err, gen = f"token de selo temporal ilegível ({e})", None
        else:
            # RFC 5280 §4.2: uma extensão crítica que não se sabe interpretar obriga a recusar o token
            unknown = cmsutil.unknown_critical_extensions(tst["extensions"], KNOWN_TOKEN_EXTENSIONS)
            if unknown:
                token_err, gen = f"token com extensão crítica desconhecida: {', '.join(unknown)}", None

    # --- 1. assinatura original e certificado do signatário (à data do selo, se houver)
    try:
        cmsutil.verify_signer_info(si, signer, data, "data"); ok = True
    except Exception as e:
        ok = False; rep.note(str(e) or type(e).__name__)
    rep.step(1, ok, f"assinatura CMS válida (signatário: {signer.subject.native['common_name']})")
    when = gen or dt.datetime.now(dt.timezone.utc)
    try:
        cmsutil.check_cert(ca, signer, when, ExtendedKeyUsageOID.EMAIL_PROTECTION); ok = True
    except Exception as e:
        ok = False; rep.note(str(e) or type(e).__name__)
    rep.step(1, ok, f"certificado do signatário emitido pela CA e válido em {_iso(when)}"
                    + (" (genTime)" if gen else " (agora: sem selo)"))
    if token_err:
        rep.step(2, False, token_err); raise Stop

    # --- 2/3. recalcular o digest do alvo (valor da assinatura) e comparar com o message imprint
    try:
        recomputed = digest(alg, si["signature"].native)
    except KeyError:
        rep.step(2, False, f"algoritmo de hash do imprint não suportado: {alg}"); raise Stop
    rep.step(2, True, f"digest {alg} recomputado sobre o valor da assinatura (alvo do selo)")
    rep.step(3, recomputed == mi["hashed_message"].native, "message imprint do token coincide com o digest recomputado")

    # --- 4. assinatura da TSA sobre o token (obsoleta por desenho: falhar só dá aviso)
    try:
        cmsutil.verify_signer_info(tsi, tsa_cert, tst_der, "tst_info")
        cmsutil.check_cert(ca, tsa_cert, gen, ExtendedKeyUsageOID.TIME_STAMPING)
        if tst["tsa"].native is not None and tst["tsa"].chosen.native != tsa_cert.subject.native:
            raise ValueError("campo tsa do TSTInfo não corresponde ao certificado da TSA")
        ok = True
    except Exception as e:
        ok = False; rep.note(str(e) or type(e).__name__)
    rep.step(4, ok, f"assinatura da TSA válida (ESSCertIDv2) e certificado emitido pela CA ({tsa_cn})", fatal=False)
    if not ok:
        rep.note("passo 4 obsoleto: a data passa a assentar na evidência do ledger (passos 6-8)")

    # --- 5. extrair o DID e resolvê-lo para um ledger
    did = cmsutil.utf8_extension(tst["extensions"], OID_EXT_DID_EVIDENCE)
    try:
        base, ident = parse_did(did or "", resolvers); ok = did is not None
    except ValueError as e:
        ok = False; rep.note(str(e))
    if not rep.step(5, ok, f"DID na extensão do token: {did}"):
        raise Stop

    # --- 6. obter o DID document do ledger que resolve o método (HTTPS autenticado com a CA)
    try:
        r = requests.get(f"{base}/did/{did}", verify=str(ca_pem), timeout=10)
        status = r.status_code
    except requests.RequestException as e:
        rep.step(6, False, f"ledger {base} inacessível/não autenticado ({type(e).__name__})"); raise Stop
    if not rep.step(6, status == 200, f"DID document obtido de {base} (HTTP {status})"):
        raise Stop
    try:
        rec, doc, registrant, policy, reg, tol = _read_evidence(r, tolerance)
    except (ValueError, TypeError) as e:
        rep.step(6, False, f"resposta do ledger malformada ({e})"); raise Stop

    # --- 7. coerência evidência <-> token (TSA, selo, genTime, imprint) e datas
    gen_s = _iso(gen)
    endpoints = [s.get("serviceEndpoint") for s in doc.get("service") or [] if isinstance(s, dict)]
    rep.step(7, doc.get("id") == did, "id do documento = DID do token")
    rep.step(7, doc.get("type") == EVIDENCE_TYPE and doc.get("target") == EVIDENCE_TARGET,
             f"tipo de evidência e alvo do imprint ({doc.get('target')})")
    rep.step(7, base in endpoints, "a evidência indica o ledger de onde foi obtida")
    rep.step(7, doc.get("tsa") == tsa_cn and doc.get("tsaCertificateSha256") == hashlib.sha256(tsa_cert.dump()).hexdigest(),
             f"TSA coincide (nome e hash do certificado: {doc.get('tsa')})")
    rep.step(7, registrant.get("cn") == tsa_cn, f"evidência registada pela TSA autenticada por mTLS ({registrant.get('cn')})")
    rep.step(7, policy.get("tsaPolicy") == tst["policy"].dotted, f"política da TSA coincide ({tst['policy'].dotted})")
    rep.step(7, doc.get("serialNumber") == tst["serial_number"].native, "selo temporal coincide (número de série)")
    rep.step(7, doc.get("signatureDate") == gen_s, f"data de geração coincide ({gen_s})")
    rep.step(7, doc.get("documentHash") == mi["hashed_message"].native.hex() and doc.get("hashAlgorithm") == alg,
             "message imprint coincide")
    delta = (reg - gen).total_seconds()
    rep.step(7, 0 <= delta <= tol, f"Ledger registration: {delta:+.0f}s from genTime (allowed: 0 to {tol}s)")
    st = signed.get("signing_time")
    if st is None:
        rep.step(7, False, "assinatura sem signingTime: data declarada não verificada", fatal=False)
    else:
        d = (gen - st).total_seconds()
        rep.step(7, -2 <= d <= tolerance, f"signingTime declarado ({_iso(st)}) {d:+.0f}s antes do genTime (tolerância {tolerance}s)")

    # --- 8. integridade da cadeia do ledger (passo opcional no enunciado)
    try:
        chain = requests.get(f"{base}/chain", verify=str(ca_pem), timeout=10).json()
    except Exception as e:
        rep.step(8, False, f"cadeia do ledger indisponível ({type(e).__name__}); passo omitido", fatal=False); return
    # encadeamento, hashes e timestamps que nunca recuam (função comum com ledger.py, que a aplica no arranque)
    ok = check_chain(chain)
    n = len(chain) if isinstance(chain, list) else 0
    rep.step(8, ok, f"cadeia do ledger íntegra ({n} blocos: hashes encadeados e timestamps sem recuos)")
    # O bloco tem de confirmar tudo o que o GET /did devolveu e os passos 6-7 usaram, incluindo a data de
    # registo (a janela do passo 7 assenta nela) e o identificador do DID.
    i = rec.get("blockIndex")
    blk = chain[i] if ok and isinstance(i, int) and not isinstance(i, bool) and 0 <= i < n else None
    rep.step(8, blk is not None and blk["hash"] == rec.get("blockHash") and blk.get("id") == ident
             and blk["document"] == doc and blk.get("registrant") == rec.get("registrant")
             and blk["timestamp"] == rec["registrationDate"],
             f"bloco {i} coincide com a evidência (DID, documento, registante e data de registo)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("sig")
    ap.add_argument("--ledger", help=f"URL do ledger para {DID_METHOD} (por omissão: {DID_RESOLVERS[DID_METHOD]})")
    ap.add_argument("--tolerance", type=int, default=120,
                    help="Maximum signing delay in seconds; can also shorten the Ledger registration window")
    a = ap.parse_args()
    rep = verify(Path(a.file).read_bytes(), Path(a.sig).read_bytes(), a.ledger, a.tolerance)
    print("\nRESULTADO:", "VÁLIDO" if rep.valid else f"INVÁLIDO (passos {rep.failed})")
    sys.exit(0 if rep.valid else 1)


if __name__ == "__main__":
    main()
