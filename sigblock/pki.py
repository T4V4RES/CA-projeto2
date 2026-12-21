"""
Generate the test CA and certificates for the signer, TSA and ledger.

Usage: pki.py [--force]

The TSA uses separate certificates for timestamping, TLS serving and mTLS
registration. By default, reuse the CA and issue only missing certificates
to preserve existing signatures and ledger records. A missing CA or --force
triggers full regeneration.

Dependency: cryptography (Apache-2.0/BSD) for X.509 and RSA.
"""

import argparse
import datetime as dt

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from common import PKI_DIR

TSA_CN = "Project 2 TSA"
END_ENTITIES = [
    # File stem, common name, extended key usages, subject alternative names.
    ("tsa", TSA_CN, [ExtendedKeyUsageOID.TIME_STAMPING], None),
    # Ledger registration via mTLS.
    ("tsa-client", TSA_CN, [ExtendedKeyUsageOID.CLIENT_AUTH], None),
    ("ledger", "localhost", [ExtendedKeyUsageOID.SERVER_AUTH], ["localhost"]),
    ("tsa-tls", "localhost", [ExtendedKeyUsageOID.SERVER_AUTH], ["localhost"]),
    ("signer", "Guilherme Tavares (test)", [ExtendedKeyUsageOID.EMAIL_PROTECTION, ExtendedKeyUsageOID.CODE_SIGNING], None),
]


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Project 2 CA"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _save(name, key, cert, PKI_DIR):
    (PKI_DIR / f"{name}.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (PKI_DIR / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _issue(cn, issuer_name, issuer_key, key, ca=False, eku=None, san=None, days=825):
    now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(issuer_name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now).not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        b = b.add_extension(x509.KeyUsage(True, True, False, False, False, False, False, False, False), critical=True)
    if eku:
        # RFC 3161 §2.3 requires a critical EKU containing only timeStamping.
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=(eku == [ExtendedKeyUsageOID.TIME_STAMPING]))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in san]), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def main(PKI_DIR=PKI_DIR, force=False):
    PKI_DIR.mkdir(parents=True, exist_ok=True)
    if not force and (PKI_DIR / "ca.pem").exists() and (PKI_DIR / "ca.key").exists():
        ca_key = serialization.load_pem_private_key((PKI_DIR / "ca.key").read_bytes(), None)
        ca = x509.load_pem_x509_certificate((PKI_DIR / "ca.pem").read_bytes())
    else:
        force = True  # Reissue every certificate under the new CA.
        ca_key = _key()
        ca_name = _name("Project 2 Root CA")
        ca = _issue("Project 2 Root CA", ca_name, ca_key, ca_key, ca=True, days=3650)
        _save("ca", ca_key, ca, PKI_DIR)
    new = []
    for fname, cn, eku, san in END_ENTITIES:
        if not force and (PKI_DIR / f"{fname}.pem").exists():
            continue
        # Keep both TSA identities aligned when repairing an existing PKI.
        if not force and fname in ("tsa", "tsa-client"):
            peer = PKI_DIR / ("tsa-client.pem" if fname == "tsa" else "tsa.pem")
            if peer.exists():
                subject = x509.load_pem_x509_certificate(peer.read_bytes()).subject
                cn = subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        k = _key()
        _save(fname, k, _issue(cn, ca.subject, ca_key, k, eku=eku, san=san), PKI_DIR)
        new.append(fname)
    print(f"PKI at {PKI_DIR}: " + (f"issued {', '.join(new)}" if new else "no certificates to issue"))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="generate a new CA and reissue all certificates")
    main(force=ap.parse_args().force)
