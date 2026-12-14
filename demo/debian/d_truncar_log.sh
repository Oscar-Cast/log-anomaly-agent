#!/usr/bin/env bash
# Ataque d) Vaciar el log vigilado: el atacante (ya dentro, tras la escalada c)
# intenta borrar sus huellas truncando /var/log/auth.log.
# Se ejecuta EN LA DEBIAN, con el agente corriendo.
# Esperado en el panel: alerta "log manipulado" CRITICA + ventana emergente.
#
# DESTRUCTIVO: ten snapshot de la VM antes de ejecutarlo.
set -u
echo "=== Ataque d) truncar /var/log/auth.log ==="
date
echo "[*] Tamano antes:"; sudo wc -c /var/log/auth.log
sudo truncate -s 0 /var/log/auth.log
echo "[*] Tamano despues:"; sudo wc -c /var/log/auth.log
echo "=== fin ataque d) ==="
