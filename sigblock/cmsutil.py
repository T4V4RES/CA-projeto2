"""Construção/verificação de CMS SignedData (RFC 5652) com asn1crypto + cryptography.

Código importado (bibliotecas, não copiado):
  - asn1crypto  (MIT)  : estruturas ASN.1 CMS/TSP (cms.SignerInfo, cms.SignedData, ...)
  - cryptography (Apache-2.0/BSD): RSA PKCS#1 v1.5, X.509, carregamento de chaves PEM
A lógica de montagem dos signed attributes e da verificação é nossa.
"""
import datetime as dt
import hashlib
from asn1crypto import cms, core, parser, tsp, x509 as ax509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from common import HASHES, digest


class TimeStampResp(core.Sequence):
    """RFC 3161 TimeStampResp com o token OPCIONAL (a classe do asn1crypto torna-o obrigatório,
    o que impede respostas de rejeição, que só levam o PKIStatusInfo)."""
    _fields = [("status", tsp.PKIStatusInfo),
               ("time_stamp_token", cms.ContentInfo, {"optional": True})]

CH = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}

def attrs_to_sign(signed_attrs: cms.CMSAttributes) -> bytes:
    """A assinatura cobre o SET OF com tag universal 0x31, não o [0] IMPLICIT em que viaja."""
    der = bytearray(signed_attrs.dump())
    der[0] = 0x31
    return bytes(der)

def load_cert(path) -> ax509.Certificate:
    with open(path, "rb") as f:
        pem = f.read()
    return ax509.Certificate.load(x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER))

def load_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), None)

def rsa_sign(key, data: bytes, alg="sha256") -> bytes:
    return key.sign(data, padding.PKCS1v15(), CH[alg]())

def rsa_verify(cert: ax509.Certificate, sig: bytes, data: bytes, alg: str):
    """Levanta InvalidSignature se falhar."""
    pub = x509.load_der_x509_certificate(cert.dump()).public_key()
    pub.verify(sig, data, padding.PKCS1v15(), CH[alg]())

def signer_info(cert, key, content_type, content_digest: bytes, alg="sha256", extra_attrs=()):
    cid = cms.SignerIdentifier({"issuer_and_serial_number": cms.IssuerAndSerialNumber(
        {"issuer": cert.issuer, "serial_number": cert.serial_number})})
    ess = hashlib.sha256(cert.dump()).digest()
    attrs = [
        cms.CMSAttribute({"type": "content_type", "values": [content_type]}),
        cms.CMSAttribute({"type": "message_digest", "values": [content_digest]}),
        cms.CMSAttribute({"type": "signing_certificate_v2", "values": [
            {"certs": [{"cert_hash": ess}]}]}),
        *extra_attrs,
    ]
    sa = cms.CMSAttributes(attrs)
    sig = rsa_sign(key, attrs_to_sign(sa), alg)
    return cms.SignerInfo({
        "version": "v1", "sid": cid,
        "digest_algorithm": {"algorithm": alg},
        "signed_attrs": sa,
        "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
        "signature": sig,
    })

def find_cert(certs, sid: cms.SignerIdentifier) -> ax509.Certificate:
    """Certificado do conjunto `certs` que corresponde ao SignerIdentifier (emissor+série ou SKI)."""
    for c in certs or []:
        c = c.chosen
        if sid.name == "issuer_and_serial_number":
            ias = sid.chosen
            if c.serial_number == ias["serial_number"].native and c.issuer == ias["issuer"]:
                return c
        elif c.key_identifier == sid.chosen.native:
            return c
    raise ValueError("certificado do signatário não incluído no CMS")

def verify_signer_info(si: cms.SignerInfo, cert, content: bytes | None, content_type: str | None = None):
    """Verifica content-type, message-digest (se `content` for dado), ESSCertIDv2 (se presente)
    e a assinatura RSA sobre os signed attributes. Levanta exceção à primeira falha."""
    alg = si["digest_algorithm"]["algorithm"].native
    attrs = {a["type"].native: a["values"][0] for a in si["signed_attrs"]}
    if content_type and attrs["content_type"].native != content_type:
        raise ValueError(f"content-type assinado é {attrs['content_type'].native}, esperado {content_type}")
    if content is not None and attrs["message_digest"].native != digest(alg, content):
        raise ValueError("message-digest dos signed attributes não corresponde ao conteúdo")
    if "signing_certificate_v2" in attrs:
        # RFC 5035/5816: liga a assinatura ao certificado (impede trocar por outro com a mesma chave/nome)
        ess = attrs["signing_certificate_v2"]["certs"][0]
        h = ess["hash_algorithm"]["algorithm"].native
        if ess["cert_hash"].native != digest(h, cert.dump()):
            raise ValueError("ESSCertIDv2 não corresponde ao certificado do signatário")
    rsa_verify(cert, si["signature"].native, attrs_to_sign(si["signed_attrs"]), alg)

def check_cert(ca: x509.Certificate, cert: ax509.Certificate, when: dt.datetime, eku):
    """Certificado emitido diretamente pela CA, válido na data `when` e com o EKU pedido."""
    c = x509.load_der_x509_certificate(cert.dump())
    c.verify_directly_issued_by(ca)               # assinatura da CA sobre o certificado
    if not c.not_valid_before_utc <= when <= c.not_valid_after_utc:
        raise ValueError(f"certificado fora de validade em {when:%Y-%m-%dT%H:%M:%SZ}")
    if eku not in c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
        raise ValueError(f"EKU {eku.dotted_string} em falta")

def utf8_extension(extensions, oid: str) -> str | None:
    """Valor (UTF8String) da extensão `oid` numa lista de Extensions do asn1crypto, ou None."""
    for ext in extensions if extensions.native else []:
        if ext["extn_id"].dotted == oid:
            return core.UTF8String.load(ext["extn_value"].native).native
    return None

def unknown_critical_extensions(extensions, known) -> list[str]:
    """OIDs das extensões marcadas como críticas que não estão em `known` (têm de levar à recusa)."""
    return [ext["extn_id"].dotted for ext in (extensions if extensions.native else [])
            if ext["critical"].native and ext["extn_id"].dotted not in known]


# --- Edição ao nível do DER do atributo não assinado -------------------------------------------
# O asn1crypto reserializa recursivamente (e com custo exponencial na profundidade, ~7 s para alguns
# tokens) um token já inserido numa estrutura nova. Como os atributos não assinados não são cobertos
# pela assinatura do signatário, acrescentamos o token diretamente nos bytes DER, o que também mantém o
# token da TSA byte-a-byte intacto.

OID_SIGNATURE_TIMESTAMP = "1.2.840.113549.1.9.16.2.14"

def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + ln + body

def _split(der: bytes):
    """[(tag_byte, corpo, bytes_completos)] dos TLVs consecutivos em `der`."""
    out, pos = [], 0
    while pos < len(der):
        _, _, _, header, contents, trailer = parser.parse(der[pos:])
        total = len(header) + len(contents) + len(trailer)
        out.append((header[0], contents, der[pos:pos + total]))
        pos += total
    return out

def timestamp_attribute_der(token_der: bytes) -> bytes:
    return _tlv(0x30, core.ObjectIdentifier(OID_SIGNATURE_TIMESTAMP).dump() + _tlv(0x31, token_der))

def set_unsigned_attrs(p7s: bytes, attrs_der: bytes | None) -> bytes:
    """Devolve o CMS com os unsignedAttrs do (único) SignerInfo substituídos por `attrs_der`
    (concatenação de Attributes já em DER) ou removidos (None)."""
    (_, ci, _), = _split(p7s)
    oid, explicit = _split(ci)
    (_, sd, _), = _split(explicit[1])
    parts = _split(sd)
    (_, si, _), = _split(parts[-1][1])            # SET OF SignerInfo -> corpo do único SignerInfo
    fields = [f for f in _split(si) if f[0] != 0xA1]   # tira o [1] unsignedAttrs, se existir
    new_si = b"".join(f[2] for f in fields) + (_tlv(0xA1, attrs_der) if attrs_der else b"")
    new_sd = b"".join(p[2] for p in parts[:-1]) + _tlv(0x31, _tlv(0x30, new_si))
    return _tlv(0x30, oid[2] + _tlv(0xA0, _tlv(0x30, new_sd)))
