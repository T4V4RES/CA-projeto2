"""
Extract the RFC 3161 signatureTimeStampToken as DER and print its message imprint.

Usage: extract_token.py FILE.p7s tok.der

Inspect and verify the token with OpenSSL:
    openssl ts -reply  -in tok.der -token_in -text
    openssl ts -verify -in tok.der -token_in -digest <imprint> -CAfile ../pki/ca.pem

Dependency: asn1crypto (MIT).
"""

import sys

from asn1crypto import cms, tsp

p7s, out = sys.argv[1], sys.argv[2]
si = cms.ContentInfo.load(open(p7s, "rb").read())["content"]["signer_infos"][0]
tok = next(a["values"][0] for a in si["unsigned_attrs"] if a["type"].native == "signature_time_stamp_token")
open(out, "wb").write(tok.dump())
mi = tsp.TSTInfo.load(tok["content"]["encap_content_info"]["content"].contents)["message_imprint"]
print(f"Token written to {out}")
print(f"imprint {mi['hash_algorithm']['algorithm'].native}: {mi['hashed_message'].native.hex()}")
