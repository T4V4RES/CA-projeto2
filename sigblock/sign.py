"""
Create a detached CMS signature with a timestamp from the project TSA.

Usage: sign.py FILE [-o FILE.p7s] [--tsa URL] [--did-method did:...]

Before attaching the token, check the nonce and message imprint against the
request, verify the TSA signature and timeStamping certificate, and require
the requested DID method. Reject unknown critical extensions (RFC 3161 §2.4.2).

Dependencies: asn1crypto for CMS/TSP, requests for HTTPS and cryptography
for X.509 and RSA via cmsutil.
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
        # Tell the TSA which DID method to use for the evidence.
        "extensions": [{"extn_id": OID_EXT_DID_METHOD, "critical": False,
                        "extn_value": core.UTF8String(method).dump()}],
    })


def check_token(tst: cms.ContentInfo, req: tsp.TimeStampReq, ca_pem):
    """Check the token against the request and raise TsaRefused on a mismatch."""
    try:
        sd = tst["content"]
        tst_der = sd["encap_content_info"]["content"].contents
        info = tsp.TSTInfo.load(tst_der); info.native
    except Exception as e:
        raise TsaRefused(f"cannot decode TSA token ({str(e) or type(e).__name__})")
    if info["nonce"].native != req["nonce"].native:
        raise TsaRefused("response nonce does not match the request")
    a, b = info["message_imprint"], req["message_imprint"]
    if (a["hash_algorithm"]["algorithm"].native != b["hash_algorithm"]["algorithm"].native
            or a["hashed_message"].native != b["hashed_message"].native):
        raise TsaRefused("response message imprint does not match the request")
    unknown = cmsutil.unknown_critical_extensions(info["extensions"], KNOWN_TOKEN_EXTENSIONS)
    if unknown:
        raise TsaRefused(f"token contains an unknown critical extension: {', '.join(unknown)}")
    method = cmsutil.utf8_extension(req["extensions"], OID_EXT_DID_METHOD) or DID_METHOD
    did = cmsutil.utf8_extension(info["extensions"], OID_EXT_DID_EVIDENCE)
    if not did or not did.startswith(method + ":"):
        raise TsaRefused(f"token lacks a DID for the requested method ({did})")
    try:
        si = sd["signer_infos"][0]
        cert = cmsutil.find_cert(sd["certificates"], si["sid"])
        cmsutil.verify_signer_info(si, cert, tst_der, "tst_info")
        ca = x509.load_pem_x509_certificate(Path(ca_pem).read_bytes())
        cmsutil.check_cert(ca, cert, info["gen_time"].native, ExtendedKeyUsageOID.TIME_STAMPING)
    except Exception as e:
        raise TsaRefused(f"TSA token validation failed: {str(e) or type(e).__name__}")


def post_request(req: tsp.TimeStampReq, tsa_url: str, ca_pem=PKI_DIR / "ca.pem", strict=True) -> cms.ContentInfo:
    """
    Request a timestamp and return the token.

    Report transport, decoding, rejection and validation errors as TsaRefused.
    """
    try:
        r = requests.post(tsa_url, data=req.dump(), headers={"Content-Type": "application/timestamp-query"},
                          verify=str(ca_pem), timeout=15)
    except requests.RequestException as e:
        raise TsaRefused(f"TSA {tsa_url} unreachable or not authenticated ({type(e).__name__})")
    if r.status_code != 200:
        raise TsaRefused(f"TSA {tsa_url} respondeu HTTP {r.status_code}")
    try:
        resp = cmsutil.TimeStampResp.load(r.content)
        status = resp["status"]["status"].native
        reason = "; ".join(resp["status"]["status_string"].native or [])
    except Exception as e:
        raise TsaRefused(f"TSA response is not a valid TimeStampResp ({str(e) or type(e).__name__})")
    if status not in ("granted", "granted_with_mods"):
        raise TsaRefused(f"TSA rejected the request ({status}): {reason}")
    tst = resp["time_stamp_token"]
    if isinstance(tst, core.Void):  # The optional token is absent.
        raise TsaRefused("TSA granted the request without a token")
    if strict:
        check_token(tst, req, ca_pem)
    else:
        try:
            nonce = tst["content"]["encap_content_info"]["content"].parsed["nonce"].native
        except Exception as e:
            raise TsaRefused(f"cannot decode TSA token ({str(e) or type(e).__name__})")
        if nonce != req["nonce"].native:
            # Always check the nonce.
            raise TsaRefused("response nonce does not match the request")
    return tst


def request_timestamp(sig_value: bytes, tsa_url: str, alg="sha256", method=DID_METHOD,
                      ca_pem=PKI_DIR / "ca.pem", strict=True) -> cms.ContentInfo:
    return post_request(build_request(sig_value, alg, method), tsa_url, ca_pem, strict)


def sign_bytes(data: bytes, tsa_url=TSA_URL, method=DID_METHOD, pki_dir=PKI_DIR,
               strict_tsa=True, signing_time: dt.datetime | None = None) -> bytes:
    """
    Sign the document and timestamp the resulting signature value.

    Tests override strict_tsa and signing_time to simulate an untrusted TSA
    certificate or an inconsistent signing time.
    """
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
        "encap_content_info": {"content_type": "data"},  # Omit the detached content.
        "certificates": [cert],
        "signer_infos": [si],
    })
    base = cms.ContentInfo({"content_type": "signed_data", "content": sd}).dump()
    # Preserve the original token encoding (see cmsutil.set_unsigned_attrs).
    return cmsutil.set_unsigned_attrs(base, cmsutil.timestamp_attribute_der(token.dump()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("-o"); ap.add_argument("--tsa", default=TSA_URL)
    ap.add_argument("--did-method", default=DID_METHOD, help="DID method to request from the TSA (request extension)")
    a = ap.parse_args()
    try:
        der = sign_bytes(Path(a.file).read_bytes(), a.tsa, a.did_method)
    except TsaRefused as e:
        raise SystemExit(str(e))
    out = a.o or a.file + ".p7s"
    Path(out).write_bytes(der)
    tok = cms.ContentInfo.load(der)["content"]["signer_infos"][0]["unsigned_attrs"][0]["values"][0]
    info = tsp.TSTInfo.load(tok["content"]["encap_content_info"]["content"].contents)
    print(f"Signature written to {out}\n  TSA token validated; evidence DID: "
          f"{cmsutil.utf8_extension(info['extensions'], OID_EXT_DID_EVIDENCE)}")


if __name__ == "__main__":
    main()
