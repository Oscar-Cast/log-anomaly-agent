#!/usr/bin/env bash
# Ataque e) Matar el agente: el atacante intenta silenciar la vigilancia.
# Se ejecuta EN LA DEBIAN (en la consola de la VM, no por SSH).
# Esperado: tras ~90 s sin latido, el servidor registra "agente sin latido" ALTA.
set -u
echo "=== Ataque e) matar el agente ==="
date
if sudo pkill -f "agent.py --config config.json"; then
  echo "[*] agente detenido"
else
  echo "[*] no se encontro un agente en ejecucion"
fi
echo "[*] Esperando 90 s para que el servidor note el latido perdido..."
sleep 90
echo "=== fin ataque e) ==="
