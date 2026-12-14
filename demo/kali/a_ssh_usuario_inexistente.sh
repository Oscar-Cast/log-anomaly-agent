#!/usr/bin/env bash
# Ataque a) SSH con usuario inexistente (2-3 intentos) hacia la Debian abdel-deb1.
# Esperado en el panel: "fuerza bruta" media.
set -u
DEB=192.168.3.150
echo "=== Ataque a) SSH con usuario inexistente -> $DEB ==="
date
for u in administrador soporte testuser; do
  echo ""
  echo "[*] Intento con usuario inexistente: $u (teclea cualquier cosa como contraseña)"
  ssh -o StrictHostKeyChecking=no -o ConnectTimeout=6 \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      "$u@$DEB"
done
echo ""
echo "=== fin ataque a) ==="
