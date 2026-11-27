#!/usr/bin/env bash
# Demonstração ponta a ponta: PKI -> ledger HTTPS -> TSA -> assinatura -> verificação (+ ataques).
# uso: ./demo.sh        (usa .venv se existir; portos 18443/18444 e ledger descartável em /tmp)
set -u
cd "$(dirname "$0")"
PY="$(pwd)/.venv/bin/python"; [ -x "$PY" ] || PY=python3
export SIGBLOCK_LEDGER_PORT=18443 SIGBLOCK_TSA_PORT=18444
WORK="$(mktemp -d)"; export SIGBLOCK_LEDGER_DATA="$WORK/chain.jsonl"
(cd sigblock && "$PY" pki.py) || exit 1   # cria a PKI ou só os certificados em falta
cd sigblock
cleanup() { kill "${LP:-}" "${TP:-}" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT
"$PY" ledger.py >"$WORK/ledger.log" 2>&1 & LP=$!
"$PY" tsa.py    >"$WORK/tsa.log"    2>&1 & TP=$!
for i in $(seq 50); do
  curl -s --cacert ../pki/ca.pem https://localhost:$SIGBLOCK_LEDGER_PORT/chain >/dev/null 2>&1 && break; sleep 0.2
done
H() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

echo "Documento a assinar:"; printf 'contrato de exemplo\n' > "$WORK/doc.txt"; cat "$WORK/doc.txt"

H "1. Assinar (CMS destacado + selo da TSA personalizada com extensão DID)"
"$PY" sign.py "$WORK/doc.txt" || exit 1

H "2. Verificar (passos 1-8)"
"$PY" verify.py "$WORK/doc.txt" "$WORK/doc.txt.p7s"

H "3. Ataque: ficheiro adulterado (deve FALHAR no passo 1)"
cp "$WORK/doc.txt" "$WORK/adulterado.txt"; echo "mais uma linha" >> "$WORK/adulterado.txt"
"$PY" verify.py "$WORK/adulterado.txt" "$WORK/doc.txt.p7s" | grep -E "FALHA|RESULTADO"

H "4. Ataque: ficheiro de dados do ledger adulterado (o ledger recusa arrancar)"
"$PY" sign.py "$WORK/doc.txt" -o "$WORK/outra.p7s" >/dev/null
"$PY" - <<PYEOF
import json, os
f = os.environ["SIGBLOCK_LEDGER_DATA"]; L = open(f).read().splitlines()
b = json.loads(L[0]); b["document"]["tsa"] = "TSA adulterada"; L[0] = json.dumps(b)
open(f + ".adulterado", "w").write("\n".join(L) + "\n")
PYEOF
SIGBLOCK_LEDGER_DATA="$SIGBLOCK_LEDGER_DATA.adulterado" SIGBLOCK_LEDGER_PORT=18445 "$PY" ledger.py 2>&1 | tail -1

H "5. Registo no ledger sem certificado de cliente TLS (mTLS): recusado"
curl -s --cacert ../pki/ca.pem -X POST -H 'Content-Type: application/json' -d '{"tsa":"Projeto2 TSA"}' \
  -w '  (HTTP %{http_code})\n' https://localhost:$SIGBLOCK_LEDGER_PORT/did

H "6. Método DID inválido no pedido (a TSA deve recusar)"
"$PY" sign.py "$WORK/doc.txt" --did-method did:web -o "$WORK/x.p7s"

H "7. Verificação cruzada com OpenSSL"
openssl cms -verify -binary -inform DER -in "$WORK/doc.txt.p7s" -content "$WORK/doc.txt" \
  -CAfile ../pki/ca.pem -purpose any -out /dev/null && echo "openssl cms -verify: OK"
DIG=$("$PY" extract_token.py "$WORK/doc.txt.p7s" "$WORK/tok.der" | sed -n 's/^imprint [a-z0-9]*: //p')
openssl ts -reply -in "$WORK/tok.der" -token_in -text | sed -n 7,30p
printf 'openssl ts -verify: '; openssl ts -verify -in "$WORK/tok.der" -token_in -digest "$DIG" -CAfile ../pki/ca.pem 2>/dev/null | tail -1

H "8. Testes automáticos"
cd .. && "$PY" -m unittest discover -s tests 2>&1 | tail -4
