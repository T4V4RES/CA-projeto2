# CA — Projeto 2: assinaturas digitais com validação de data distribuída

Autores: Tiago Mendes (119378), Guilherme Tavares (119867), Rafael Soares (119638), Pedro Martins (119916).

Criptografia Aplicada (MCiber, Universidade de Aveiro, 2026/27), projeto 2: "Digital signatures with distributed date validation".

## Arquitetura
| Componente | Ficheiro |  |
|---|---|---|
| Aplicação de assinatura (CMS destacado + selo temporal, valida o token antes de o anexar) | `sigblock/sign.py` |  |
| TSA personalizada (RFC 3161 + extensão DID, regista a evidência no ledger com mTLS) | `sigblock/tsa.py` |  |
| Ledger HTTPS (append-only, encadeado por hash, persistente, registo só com mTLS) | `sigblock/ledger.py` |  |
| Verificador (passos 1–8 do enunciado) | `sigblock/verify.py` |  |
| PKI de teste (CA, TSA, cliente TLS da TSA, TLS do ledger e da TSA, signatário) | `sigblock/pki.py` |  |
| Apoio: CMS/DER (`cmsutil.py`), constantes e resolução de DIDs (`common.py`), extrair token (`extract_token.py`) | `sigblock/` |  |

Fluxo: `sign.py` assina o ficheiro e pede à TSA um selo sobre o valor da assinatura (pedido com extensão `didMethod`).
A TSA escolhe `genTime`/série, regista o DID document no ledger (`POST /did`, autenticada com o certificado `tsa-client`),
mete o DID na extensão `didEvidence` do `TSTInfo` (antes de assinar) e devolve o token. O cliente confere nonce, imprint,
assinatura e certificado da TSA e o DID, e só então anexa o token como atributo não assinado `signatureTimeStampToken`.
`verify.py` valida a assinatura, o imprint e o token, resolve o DID para o ledger do método, e compara a evidência com o token
(TSA por nome, hash do certificado e registante mTLS; política; série; `genTime`; imprint; janela de registo; `signingTime`)
e a cadeia do ledger.

O DID document indica onde está a evidência (`service`), que dados validar (`documentHash`, `hashAlgorithm`, `target`),
que TSA a criou (`tsa`, `tsaCertificateSha256`) e que política se aplica (`verificationPolicy`).

## Registration time (step 7)

The TSA and Ledger share a clock and record whole seconds, so two consecutive events can have the same timestamp.
The verifier accepts a Ledger registration from 0 to 5 seconds after `genTime`, inclusive.
Five seconds is a project limit for local HTTPS registration, not a requirement of the assignment.
A stricter evidence policy or a smaller `--tolerance` can shorten this window.
The signer may use a different clock: by default, `signingTime` can be up to 120 seconds before or 2 seconds after `genTime`.

## Executar
```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./demo.sh                                  # demonstração completa (PKI, serviços, assinar, verificar, ataques, OpenSSL, testes)
.venv/bin/python -m unittest discover -s tests -v   # 53 testes (~30 s)
```
Manualmente (portos por omissão 8443/8444; variáveis `SIGBLOCK_LEDGER_PORT`, `SIGBLOCK_TSA_PORT`, `SIGBLOCK_LEDGER_DATA`, `SIGBLOCK_PKI`):
```
cd sigblock && ../.venv/bin/python pki.py          # cria a PKI ou só os certificados em falta (--force: tudo novo)
../.venv/bin/python ledger.py &                     # grava em ledger-data/chain.jsonl
../.venv/bin/python tsa.py &
../.venv/bin/python sign.py ../exemplo.txt
../.venv/bin/python verify.py ../exemplo.txt ../exemplo.txt.p7s
```
`exemplo.txt.p7s` valida contra o ledger em `ledger-data/` (persistente) servido em 8443.
Verificação cruzada:
```
openssl cms -verify -binary -inform DER -in exemplo.txt.p7s -content exemplo.txt -CAfile pki/ca.pem -purpose any
python extract_token.py X.p7s tok.der              # escreve o token e mostra o imprint
openssl ts -reply -in tok.der -token_in -text      # mostra a extensão 1.3.6.1.4.1.99999.2.2 com o DID
openssl ts -verify -in tok.der -token_in -digest <imprint> -CAfile pki/ca.pem
```
As chaves em `pki/` são só de teste e estão no repositório para que a demo e o exemplo funcionem.

## Código importado
Só bibliotecas: `asn1crypto`, `cryptography`, `requests` (declaradas no cabeçalho de cada ficheiro). Nada copiado.

## Estado
- [x] Fluxo ponta a ponta; ficheiro adulterado → passo 1 falha.
- [x] 53 testes automáticos (adulterar ledger/DID/imprint/TSA errada, `signingTime` incoerente, evidência servida por outro ledger,
      registo sem mTLS ou com certificado de outra CA, método DID inválido, extensão crítica/política desconhecidas (no pedido e no token),
      ledger que mente sobre a data de registo ou o id do bloco, timestamps da cadeia que recuam, replay de nonce,
      TLS não confiável, token de TSA não confiável recusado pelo cliente, ESSCertIDv2, formato do DID, persistência, OpenSSL,
      respostas malformadas da TSA/ledger e ficheiro da cadeia ilegível reportados como falhas e não como exceções,
      caminho e versão do pedido à TSA, colisão de identificadores no ledger).
- [x] Ledger persistente, revalidado no arranque; registo autenticado por mTLS e registante gravado no bloco.
- [x] Token aberto com `openssl ts -reply -text` e verificado com `openssl ts -verify`.
- [x] Código importado declarado; `demo.sh`.

## Limitações conhecidas
Ledger de um só processo (sem replicação/âncora externa); a identidade do registante vem de um certificado da mesma CA de teste;
relógio partilhado; cadeia X.509 de um só nível sem revogação; só RSA PKCS#1 v1.5 + SHA-2; nonces em memória.
