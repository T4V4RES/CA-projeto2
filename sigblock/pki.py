"""Gera a PKI de teste: CA raiz, TSA (EKU timeStamping crítico), cliente TLS da TSA (mTLS no ledger),
servidores TLS (ledger e TSA) e assinante.

uso: pki.py [--force]
Sem --force, reutiliza a CA que já exista e só emite os certificados em falta (assim as assinaturas
e o ledger já gravados continuam válidos). Com --force, ou se não houver CA, gera tudo de novo.

Código importado: biblioteca `cryptography` (x509.CertificateBuilder, rsa) — Apache-2.0/BSD.
"""
import argparse
import datetime as dt
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from common import PKI_DIR

TSA_CN = "Projeto2 TSA"
END_ENTITIES = [
    # ficheiro, CN, EKU, SAN
    ("tsa", TSA_CN, [ExtendedKeyUsageOID.TIME_STAMPING], None),
    ("tsa-client", TSA_CN, [ExtendedKeyUsageOID.CLIENT_AUTH], None),   # a TSA autentica-se no ledger
    ("ledger", "localhost", [ExtendedKeyUsageOID.SERVER_AUTH], ["localhost"]),
    ("tsa-tls", "localhost", [ExtendedKeyUsageOID.SERVER_AUTH], ["localhost"]),
    ("signer", "Guilherme Tavares (teste)", [ExtendedKeyUsageOID.EMAIL_PROTECTION, ExtendedKeyUsageOID.CODE_SIGNING], None),
]

def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CA Projeto 2"),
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
        # RFC 3161 §2.3: para a TSA o EKU timeStamping tem de ser o único e crítico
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
        force = True                     # CA nova: todos os certificados têm de ser reemitidos
        ca_key = _key()
        ca_name = _name("Projeto2 Root CA")
        ca = _issue("Projeto2 Root CA", ca_name, ca_key, ca_key, ca=True, days=3650)
        _save("ca", ca_key, ca, PKI_DIR)
    new = []
    for fname, cn, eku, san in END_ENTITIES:
        if not force and (PKI_DIR / f"{fname}.pem").exists():
            continue
        k = _key()
        _save(fname, k, _issue(cn, ca.subject, ca_key, k, eku=eku, san=san), PKI_DIR)
        new.append(fname)
    print(f"PKI em {PKI_DIR}: " + (f"emitidos {', '.join(new)}" if new else "nada a emitir"))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="gera uma CA nova e reemite todos os certificados")
    main(force=ap.parse_args().force)
