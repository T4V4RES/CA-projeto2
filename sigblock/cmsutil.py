"""
Build and verify CMS SignedData (RFC 5652).

asn1crypto (MIT) provides CMS and TSP structures. cryptography (Apache-2.0/BSD)
handles RSA PKCS#1 v1.5, X.509 and PEM keys. This module assembles the signed
attributes and implements the verification logic.
"""

import datetime as dt
import hashlib

from asn1crypto import cms, core, parser, tsp, x509 as ax509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from common import HASHES, digest


class TimeStampResp(core.Sequence):
    """
    Allow RFC 3161 rejection responses to contain only PKIStatusInfo.

    Unlike the asn1crypto definition, this schema makes the token optional.
    """
    _fields = [("status", tsp.PKIStatusInfo),
               ("time_stamp_token", cms.ContentInfo, {"optional": True})]

CH = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def attrs_to_sign(signed_attrs: cms.CMSAttributes) -> bytes:
    """Sign the SET OF encoding (0x31), not the implicit [0] tag used in CMS."""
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
    """Raise InvalidSignature if RSA verification fails."""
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
    """Match the signer by issuer and serial number or by subject key identifier."""
    for c in certs or []:
        c = c.chosen
        if sid.name == "issuer_and_serial_number":
            ias = sid.chosen
            if c.serial_number == ias["serial_number"].native and c.issuer == ias["issuer"]:
                return c
        elif c.key_identifier == sid.chosen.native:
            return c
    raise ValueError("CMS does not include the signer certificate")


def verify_signer_info(si: cms.SignerInfo, cert, content: bytes | None, content_type: str | None = None):
    """
    Verify the signed attributes and their RSA signature, stopping at the first error.

    Check the content type, the digest when content is available, and ESSCertIDv2
    when the signer includes it.
    """
    alg = si["digest_algorithm"]["algorithm"].native
    attrs = {a["type"].native: a["values"][0] for a in si["signed_attrs"]}
    if content_type and attrs["content_type"].native != content_type:
        raise ValueError(f"signed content-type is {attrs['content_type'].native}, expected {content_type}")
    if content is not None and attrs["message_digest"].native != digest(alg, content):
        raise ValueError("signed message-digest does not match the content")
    if "signing_certificate_v2" in attrs:
        # ESSCertIDv2 binds the signature to this certificate, not just its key and name (RFC 5035/5816).
        ess = attrs["signing_certificate_v2"]["certs"][0]
        h = ess["hash_algorithm"]["algorithm"].native
        if ess["cert_hash"].native != digest(h, cert.dump()):
            raise ValueError("ESSCertIDv2 does not match the signer certificate")
    rsa_verify(cert, si["signature"].native, attrs_to_sign(si["signed_attrs"]), alg)


def check_cert(ca: x509.Certificate, cert: ax509.Certificate, when: dt.datetime, eku):
    """Check direct CA issuance, validity at the given time and the required EKU."""
    c = x509.load_der_x509_certificate(cert.dump())
    c.verify_directly_issued_by(ca)  # Verify the CA signature.
    if not c.not_valid_before_utc <= when <= c.not_valid_after_utc:
        raise ValueError(f"certificate is not valid at {when:%Y-%m-%dT%H:%M:%SZ}")
    if eku not in c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
        raise ValueError(f"missing EKU {eku.dotted_string}")


def utf8_extension(extensions, oid: str) -> str | None:
    """Return the UTF8String value for the requested OID, or None if absent."""
    for ext in extensions if extensions.native else []:
        if ext["extn_id"].dotted == oid:
            return core.UTF8String.load(ext["extn_value"].native).native
    return None


def unknown_critical_extensions(extensions, known) -> list[str]:
    """List unsupported critical extension OIDs so the caller can reject the token."""
    return [ext["extn_id"].dotted for ext in (extensions if extensions.native else [])
            if ext["critical"].native and ext["extn_id"].dotted not in known]


# Unsigned attributes in DER
#
# Editing the unsigned field directly preserves the exact TSA token bytes and
# avoids recursively re-encoding nested structures with asn1crypto. The signer
# does not cover this field.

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
    """Split consecutive DER elements into (tag byte, body, full encoding) tuples."""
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
    """
    Replace the sole SignerInfo's unsigned attributes with concatenated DER attributes.

    Pass None to remove the unsigned attributes entirely.
    """
    (_, ci, _), = _split(p7s)
    oid, explicit = _split(ci)
    (_, sd, _), = _split(explicit[1])
    parts = _split(sd)
    (_, si, _), = _split(parts[-1][1])  # Unpack the sole SignerInfo.
    fields = [f for f in _split(si) if f[0] != 0xA1]  # Drop the existing [1] unsignedAttrs.
    new_si = b"".join(f[2] for f in fields) + (_tlv(0xA1, attrs_der) if attrs_der else b"")
    new_sd = b"".join(p[2] for p in parts[:-1]) + _tlv(0x31, _tlv(0x30, new_si))
    return _tlv(0x30, oid[2] + _tlv(0xA0, _tlv(0x30, new_sd)))
