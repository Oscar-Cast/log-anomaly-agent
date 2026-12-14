#!/usr/bin/env bash
# Ataque g) Intentar LEER las alertas del servidor desde la Kali.
# Esperado: HTTP 403 (la Kali no está autorizada a leer las alertas).
set -u
SRV="https://100.112.71.14:8443"
echo "=== Ataque g) leer alertas -> $SRV/api/alerts ==="
date
echo "[*] Respuesta del servidor:"
curl -k -sS -w '\n--> HTTP=%{http_code}\n' "$SRV/api/alerts"
echo "=== fin ataque g) ==="
