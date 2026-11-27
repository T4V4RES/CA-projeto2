"""Extrai o token RFC 3161 (signatureTimeStampToken) de um .p7s para DER e mostra o message imprint,
para o abrir/verificar com o OpenSSL:
    openssl ts -reply  -in tok.der -token_in -text
    openssl ts -verify -in tok.der -token_in -digest <imprint> -CAfile ../pki/ca.pem

uso: extract_token.py FICHEIRO.p7s tok.der
Código importado: asn1crypto (MIT), biblioteca.
"""
import sys
from asn1crypto import cms, tsp

p7s, out = sys.argv[1], sys.argv[2]
si = cms.ContentInfo.load(open(p7s, "rb").read())["content"]["signer_infos"][0]
tok = next(a["values"][0] for a in si["unsigned_attrs"] if a["type"].native == "signature_time_stamp_token")
open(out, "wb").write(tok.dump())
mi = tsp.TSTInfo.load(tok["content"]["encap_content_info"]["content"].contents)["message_imprint"]
print(f"token escrito em {out}")
print(f"imprint {mi['hash_algorithm']['algorithm'].native}: {mi['hashed_message'].native.hex()}")
