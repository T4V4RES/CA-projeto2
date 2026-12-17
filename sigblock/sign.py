"""Aplicação de assinatura: CMS destacado + selo temporal da TSA personalizada (signature-time-stamp).

uso: sign.py FICHEIRO [-o FICHEIRO.p7s] [--tsa URL] [--did-method did:...]

Antes de anexar o token, o cliente confirma (RFC 3161 §2.4.2) que a resposta corresponde ao pedido
(nonce e message imprint), que a TSA o assinou com um certificado da CA com EKU timeStamping e que
traz a extensão com um DID do método pedido. Um token com uma extensão crítica desconhecida é recusado.

Código importado (bibliotecas, não copiado): asn1crypto (cms/tsp/core), requests, cryptography
(X.509; RSA via cmsutil).
"""
import argparse
import datetime as dt
import os
from pathlib import Path

import requests
from asn1crypto import cms, core, tsp
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

import cmsutil
from common import (DID_METHOD, KNOWN_TOKEN_EXTENSIONS, OID_EXT_DID_EVIDENCE, OID_EXT_DID_METHOD, PKI_DIR, TSA_URL,
                    digest)


class TsaRefused(RuntimeError):
    pass


def build_request(sig_value: bytes, alg="sha256", method=DID_METHOD, nonce=None) -> tsp.TimeStampReq:
    return tsp.TimeStampReq({
        "version": "v1",
        "message_imprint": {"hash_algorithm": {"algorithm": alg}, "hashed_message": digest(alg, sig_value)},
        "nonce": int.from_bytes(os.urandom(8), "big") if nonce is None else nonce,
        "cert_req": True,
        # Extensão do pedido: indica o método DID desejado para a evidência
        "extensions": [{"extn_id": OID_EXT_DID_METHOD, "critical": False,
                        "extn_value": core.UTF8String(method).dump()}],
    })


def check_token(tst: cms.ContentInfo, req: tsp.TimeStampReq, ca_pem):
    """Validação do token pelo requerente; levanta TsaRefused se algo não bater."""
    try:
        sd = tst["content"]
        tst_der = sd["encap_content_info"]["content"].contents
        info = tsp.TSTInfo.load(tst_der); info.native
    except Exception as e:
        raise TsaRefused(f"token da TSA ilegível ({str(e) or type(e).__name__})")
    if info["nonce"].native != req["nonce"].native:
        raise TsaRefused("nonce da resposta não corresponde ao pedido")
    a, b = info["message_imprint"], req["message_imprint"]
    if (a["hash_algorithm"]["algorithm"].native != b["hash_algorithm"]["algorithm"].native
            or a["hashed_message"].native != b["hashed_message"].native):
        raise TsaRefused("message imprint da resposta não corresponde ao pedido")
    unknown = cmsutil.unknown_critical_extensions(info["extensions"], KNOWN_TOKEN_EXTENSIONS)
    if unknown:
        raise TsaRefused(f"token com extensão crítica desconhecida: {', '.join(unknown)}")
    method = cmsutil.utf8_extension(req["extensions"], OID_EXT_DID_METHOD) or DID_METHOD
    did = cmsutil.utf8_extension(info["extensions"], OID_EXT_DID_EVIDENCE)
    if not did or not did.startswith(method + ":"):
        raise TsaRefused(f"token sem DID do método pedido ({did})")
    try:
        si = sd["signer_infos"][0]
        cert = cmsutil.find_cert(sd["certificates"], si["sid"])
        cmsutil.verify_signer_info(si, cert, tst_der, "tst_info")
        ca = x509.load_pem_x509_certificate(Path(ca_pem).read_bytes())
        cmsutil.check_cert(ca, cert, info["gen_time"].native, ExtendedKeyUsageOID.TIME_STAMPING)
    except Exception as e:
        raise TsaRefused(f"token da TSA não validou: {str(e) or type(e).__name__}")


def post_request(req: tsp.TimeStampReq, tsa_url: str, ca_pem=PKI_DIR / "ca.pem", strict=True) -> cms.ContentInfo:
    """Envia o pedido e devolve o token; qualquer falha (rede, TLS, HTTP, resposta ilegível ou recusada,
    token que não valida) é levantada como TsaRefused."""
    try:
        r = requests.post(tsa_url, data=req.dump(), headers={"Content-Type": "application/timestamp-query"},
                          verify=str(ca_pem), timeout=15)
    except requests.RequestException as e:
        raise TsaRefused(f"TSA {tsa_url} inacessível/não autenticada ({type(e).__name__})")
    if r.status_code != 200:
        raise TsaRefused(f"TSA {tsa_url} respondeu HTTP {r.status_code}")
    try:
        resp = cmsutil.TimeStampResp.load(r.content)
        status = resp["status"]["status"].native
        motivo = "; ".join(resp["status"]["status_string"].native or [])
    except Exception as e:
        raise TsaRefused(f"resposta da TSA não é um TimeStampResp válido ({str(e) or type(e).__name__})")
    if status not in ("granted", "granted_with_mods"):
        raise TsaRefused(f"TSA recusou ({status}): {motivo}")
    tst = resp["time_stamp_token"]
    if isinstance(tst, core.Void):           # campo opcional ausente
        raise TsaRefused("resposta da TSA concedida mas sem token")
    if strict:
        check_token(tst, req, ca_pem)
    else:
        try:
            nonce = tst["content"]["encap_content_info"]["content"].parsed["nonce"].native
        except Exception as e:
            raise TsaRefused(f"token da TSA ilegível ({str(e) or type(e).__name__})")
        if nonce != req["nonce"].native:
            raise TsaRefused("nonce da resposta não corresponde ao pedido")   # anti-replay, sempre
    return tst


def request_timestamp(sig_value: bytes, tsa_url: str, alg="sha256", method=DID_METHOD,
                      ca_pem=PKI_DIR / "ca.pem", strict=True) -> cms.ContentInfo:
    return post_request(build_request(sig_value, alg, method), tsa_url, ca_pem, strict)


def sign_bytes(data: bytes, tsa_url=TSA_URL, method=DID_METHOD, pki_dir=PKI_DIR,
               strict_tsa=True, signing_time: dt.datetime | None = None) -> bytes:
    """`strict_tsa=False` e `signing_time` só servem aos testes (simular um certificado da TSA que
    deixou de validar e uma data de assinatura declarada incoerente)."""
    cert = cmsutil.load_cert(pki_dir / "signer.pem")
    key = cmsutil.load_key(pki_dir / "signer.key")
    when = signing_time or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    st = cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": when})]})
    si = cmsutil.signer_info(cert, key, "data", digest("sha256", data), extra_attrs=[st])
    token = request_timestamp(si["signature"].native, tsa_url, method=method, ca_pem=pki_dir / "ca.pem",
                              strict=strict_tsa)

    sd = cms.SignedData({
        "version": "v1",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {"content_type": "data"},   # destacada
        "certificates": [cert],
        "signer_infos": [si],
    })
    base = cms.ContentInfo({"content_type": "signed_data", "content": sd}).dump()
    # o token é acrescentado como bytes (ver cmsutil.set_unsigned_attrs)
    return cmsutil.set_unsigned_attrs(base, cmsutil.timestamp_attribute_der(token.dump()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("-o"); ap.add_argument("--tsa", default=TSA_URL)
    ap.add_argument("--did-method", default=DID_METHOD, help="método DID pedido à TSA (extensão do pedido)")
    a = ap.parse_args()
    try:
        der = sign_bytes(open(a.file, "rb").read(), a.tsa, a.did_method)
    except TsaRefused as e:
        raise SystemExit(str(e))
    out = a.o or a.file + ".p7s"
    open(out, "wb").write(der)
    tok = cms.ContentInfo.load(der)["content"]["signer_infos"][0]["unsigned_attrs"][0]["values"][0]
    info = tsp.TSTInfo.load(tok["content"]["encap_content_info"]["content"].contents)
    print(f"assinatura escrita em {out}\n  token da TSA validado; DID da evidência: "
          f"{cmsutil.utf8_extension(info['extensions'], OID_EXT_DID_EVIDENCE)}")


if __name__ == "__main__":
    main()
