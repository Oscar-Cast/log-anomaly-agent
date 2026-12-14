#!/usr/bin/env bash
# Ataque c) Entrar como 'alumno' (ya con su contraseña) y ejecutar 'sudo bash'.
# alumno NO está en sudoers: el intento queda registrado -> "escalada de privilegios" ALTA.
set -u
DEB=192.168.3.150
echo "=== Ataque c) escalada: alumno intenta 'sudo bash' en $DEB ==="
date
echo "[*] Te conectas como alumno (teclea su contraseña)."
echo "[*] Ya dentro, ejecuta:   sudo bash"
echo "    (dará 'alumno is not in the sudoers file' -> genera la alerta de escalada)"
echo "    Sal con:  exit"
echo ""
ssh -o StrictHostKeyChecking=no \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    "alumno@$DEB"
echo "=== fin ataque c) ==="
