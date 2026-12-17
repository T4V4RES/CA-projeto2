"""Constantes e utilitários partilhados (OIDs, hashing, caminhos, portos, resolução de DIDs).

Código importado: apenas biblioteca standard (hashlib, os, pathlib, re).
Os caminhos e portos podem ser alterados por variáveis de ambiente (usado pelos testes e pela demo).
"""
import hashlib
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKI_DIR = Path(os.environ.get("SIGBLOCK_PKI", ROOT / "pki"))

LEDGER_PORT = int(os.environ.get("SIGBLOCK_LEDGER_PORT", 8443))
TSA_PORT = int(os.environ.get("SIGBLOCK_TSA_PORT", 8444))
LEDGER_URL = f"https://localhost:{LEDGER_PORT}"
TSA_PATH = "/tsr"                          # único caminho em que a TSA aceita pedidos
TSA_URL = f"https://localhost:{TSA_PORT}{TSA_PATH}"
LEDGER_DATA = Path(os.environ.get("SIGBLOCK_LEDGER_DATA", ROOT / "ledger-data" / "chain.jsonl"))

DID_METHOD = "did:project_ledger"
# OIDs privados (arco de exemplo; não registados) para as extensões customizadas.
OID_EXT_DID_METHOD = "1.3.6.1.4.1.99999.2.1"   # pedido: método DID pretendido
OID_EXT_DID_EVIDENCE = "1.3.6.1.4.1.99999.2.2"  # token: DID da evidência
OID_TSA_POLICY = "1.3.6.1.4.1.99999.2.3"
# Extensões do TSTInfo que o cliente e o verificador sabem interpretar; uma extensão crítica fora deste
# conjunto obriga a recusar o token (RFC 5280 §4.2, aplicado às extensões do TSTInfo).
KNOWN_TOKEN_EXTENSIONS = {OID_EXT_DID_EVIDENCE}

# Conteúdo do DID document de evidência (ver tsa.py) e política anunciada nele.
EVIDENCE_TYPE = "TSASignatureEvidenceDIDDocument"
EVIDENCE_TARGET = "signerInfo.signature"   # o message imprint é o digest do valor da assinatura
MAX_REGISTRATION_DELAY = 120               # s entre o genTime e o registo no ledger

# Resolução de DIDs: método -> URL base do ledger que o serve (passo 6: "ledger identificado pelo DID").
DID_RESOLVERS = {DID_METHOD: LEDGER_URL}
DID_ID_RE = re.compile(r"[0-9a-f]{16}")    # formato dos identificadores emitidos pelo ledger

HASHES = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


def digest(alg: str, data: bytes) -> bytes:
    return HASHES[alg](data).digest()


def parse_did(did: str, resolvers=DID_RESOLVERS) -> tuple[str, str]:
    """did:<método>:<id> -> (URL do ledger que resolve o método, id).

    Levanta ValueError se o método não tiver resolvedor ou se o id não tiver o formato emitido pelo
    ledger (o id vai parar ao caminho do URL, por isso não se aceita mais nada)."""
    method, sep, ident = did.rpartition(":")
    if not sep or not method.startswith("did:") or method not in resolvers:
        raise ValueError(f"método DID sem resolvedor: {method or did}")
    if not DID_ID_RE.fullmatch(ident):
        raise ValueError(f"identificador DID com formato inválido: {ident!r}")
    return resolvers[method], ident
