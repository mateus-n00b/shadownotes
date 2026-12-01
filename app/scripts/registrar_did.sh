#!/usr/bin/env bash
# Registra o DID público do ACA-Py do evento na von-network (papel ENDORSER).
# A semente precisa ser a mesma passada ao agente (--seed) no docker-compose.yml.
set -euo pipefail
SEED="${SN_ACAPY_EVENTO_SEED:-shadownotes-evento-seed-00000001}"
VON="${SN_VON_URL:-http://localhost:9010}"
curl -fsS -X POST "$VON/register" -H 'Content-Type: application/json' \
  -d "{\"seed\": \"$SEED\", \"role\": \"ENDORSER\", \"alias\": \"shadownotes-evento\"}"
echo
