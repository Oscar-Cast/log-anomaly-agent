#!/usr/bin/env bash
# Ataque f) Enviar una alerta FALSA al servidor con una X-Signature inventada.
# Esperado: HTTP 401 (firma inválida). La Kali no tiene el secret, así que no puede firmar.
set -u
SRV="https://100.112.71.14:8443"
echo "=== Ataque f) alerta falsa con firma inventada -> $SRV/api/alerts ==="
date
echo "[*] Respuesta del servidor:"
curl -k -sS -w '\n--> HTTP=%{http_code}\n' \
  -X POST "$SRV/api/alerts" \
  -H "Content-Type: application/json" \
  -H "X-Agent-Id: abdel-deb1" \
  -H "X-Timestamp: $(date +%s)" \
  -H "X-Signature: 0000firmainventada0000000000000000000000000000000000000000000000" \
  --data '{"nonce":"fake-kali","host":"kali","event_time":"2026-01-01T00:00:00+0000","severity":"critical","category":"inyectada","reason":"alerta falsa desde la kali","log_line":"falsa"}'
echo "=== fin ataque f) ==="
