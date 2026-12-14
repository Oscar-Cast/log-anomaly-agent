# Guía de la demo — Abdel (atacante) · Proyecto detección de anomalías

## ⭐ Lo único que pasa el día de la demo

1. **Prender todo** (VMs en bridged→Wi-Fi) + `tailscale ping` al server.
2. **Ajustar la IP de ataque** a la Tailscale fija (`sed` del paso 0.4).
3. **Snapshots** + arrancar el **agente limpio** en la Debian + Oscar **limpia el panel**.
4. **Lanzar ataques:** Kali (a, b, c, f, g) y Debian (d, e).

*(El detalle completo está abajo en la Fase 0 y la Fase 1.)*

## Datos rápidos

| Qué | Valor |
|---|---|
| Debian (víctima `abdel-deb1`) | LAN `192.168.3.150` · Tailscale **`100.117.74.86`** (fija) · user `theebu` · víctima `alumno` |
| Kali (atacante `kali-abdel`) | LAN `192.168.3.82` · Tailscale **`100.76.182.127`** |
| Servidor (Oscar) | Tailscale **`100.112.71.14:8443`** (fija) |
| Agente | `/opt/log-agent/` en la Debian |
| Scripts ataque | Kali `~/demo/` (a,b,c,f,g) · Debian `~/demo-debian/` (d,e) |
| Evidencias | la carpeta de evidencias de la laptop |

> **IP que NO cambian:** las de Tailscale (`100.x`). Las de LAN (`192.168.3.x`) **cambian** en el
> hotspot de la demo. Por eso conviene atacar la Debian por su **IP Tailscale `100.117.74.86`**.

---

## ¿Solo la Kali? — No: usarás las DOS VMs

- **Desde la Kali** (atacante remoto): ataques **a, b, c, f, g**.
- **En la Debian**: corre el **agente** (terminal visible) + el **tcpdump** del ataque b + los
  ataques **d** (truncar log) y **e** (matar agente) — representan "el atacante ya entró" (tras la escalada c).
- El **servidor** lo maneja **Oscar** en su laptop.

| Dónde | Qué haces |
|---|---|
| **Debian** | agente corriendo + `tcpdump` (ataque b) + ataques **d** y **e** |
| **Kali** | ataques **a, b, c, f, g** |
| **Servidor** | lo maneja Oscar |

---

## FASE 0 — Preparación (haz esto ~15 min antes de presentar)

1. **Red:** conecta la laptop al hotspot. Arranca las VMs "Debian 1" y "kali" en VMware con el
   adaptador en **puente (bridged) → Wi-Fi**.
2. **Snapshots** en VMware de **ambas** VMs ("base-demo"), por si hay que revertir (sobre todo por d y e).
3. **Tailscale arriba** (si el hotspot tiene internet, conecta solo):
   ```bash
   # en Debian y en Kali:
   tailscale status | head -3
   tailscale ping 100.112.71.14        # debe dar pong
   ```
4. **Ajusta la IP de ataque** en los scripts de la Kali para usar la Tailscale fija de la Debian:
   ```bash
   cd ~/demo && sed -i 's/192\.168\.3\.150/100.117.74.86/' a_*.sh b_*.sh c_*.sh
   grep -H '100.117.74.86\|192.168' *.sh     # verifica que quedó la 100.117.74.86
   ```
   (Si prefieres mostrar ataque por LAN, primero averigua la IP nueva de la Debian con `ip -4 addr`
   en la Debian y pon esa en lugar de `100.117.74.86`.)
5. **`lista.txt`** ya tiene la contraseña real de `alumno` al final. (Verifica: `wc -l ~/demo/lista.txt` → 10.)
6. **Arranca el agente LIMPIO en la Debian**, en una terminal visible (para que la audiencia vea las
   alertas en vivo). En la consola de la VM Debian:
   ```bash
   sudo rm -f /opt/log-agent/spool.jsonl          # empezar sin alertas viejas
   cd /opt/log-agent && sudo python3 agent.py --config config.json
   ```
   Debe salir: `[latido] conectado con https://100.112.71.14:8443`.
7. **Pídele a Oscar** que **limpie el panel** y confirme que **`abdel-deb1` aparece en línea**.
8. Deja **dos terminales** a mano en la Kali: una para lanzar ataques, otra libre.

---

## FASE 1 — Ataques, UNO POR UNO

> Patrón para guardar evidencia (cambia la letra): cada script ya imprime `date`.
> Ejecuta en la Kali y guarda con `tee`:
> ```bash
> cd ~/demo && ./a_ssh_usuario_inexistente.sh 2>&1 | tee ~/demo/evid_a_$(date +%F_%H%M).txt
> ```
> Al final copiarás todo a la laptop (ver Fase 2).

### a) SSH con usuario inexistente  → esperado: "fuerza bruta" (media)
- **Kali:** `./a_ssh_usuario_inexistente.sh` (teclea cualquier cosa como contraseña, 3 veces).
- **Panel:** alertas *fuerza bruta* **media**. Son solo 3 intentos: están por debajo del umbral
  (5) del agrupador por IP, así que **no** se dispara la alerta agrupada —quedan como medias sueltas.
- Di: "el atacante prueba usuarios al azar; el agente ya lo nota".

### b) Fuerza bruta con hydra  → esperado: medias y, al 5.º intento, una ALTA agrupada por IP
- **ANTES**, en la **Debian** (otra terminal), captura el tráfico:
  ```bash
  sudo tcpdump -i any port 8443 -w ~/alertas.pcap
  ```
- **Kali:** `./b_hydra_alumno.sh`  → hydra prueba la lista y acierta la última (la real).
- Cuando hydra termine, en la Debian **Ctrl+C** al tcpdump.
- **Panel:** los 4 primeros intentos llegan como *fuerza bruta* **media**; al 5.º, el **propio agente**
  (clase `RastreadorFuerzaBruta`) manda **una sola alerta ALTA agrupada** con la IP y el número de
  intentos, y a partir de ahí absorbe los demás para no saturar (vuelve a avisar pasados 60 s). En la
  consola del agente lo verás como `[FUERZA BRUTA] ...`. *(Antes, esta escalada la hacía el servidor
  por repetición; ahora la detecta el agente agrupando por IP.)*
- Copia el pcap a evidencias (ver Fase 2). En Wireshark se verá **solo TLS** (los logs no viajan en claro).
- Di: "aunque reviente la contraseña, las alertas ya salieron cifradas, y el agente agrupó el ataque por IP".

### c) Escalada: entrar como `alumno` y `sudo bash`  → esperado: "escalada de privilegios" (alta)
- **Kali:** `./c_escalada_alumno.sh` → entra con la contraseña de `alumno`, luego teclea `sudo bash`.
- `alumno` no está en sudoers → el intento se registra.
- **Panel:** alerta *escalada de privilegios* alta. Sal con `exit`.

### d) Vaciar el log  → esperado: "log manipulado" CRÍTICA + ventana emergente
- ⚠️ **DESTRUCTIVO.** Asegúrate de tener snapshot y de que **el agente sigue corriendo**.
- **Debian:** `~/demo-debian/d_truncar_log.sh`  (hace `sudo truncate -s 0 /var/log/auth.log`).
- **Panel:** alerta *log manipulado* **crítica** (y ventana emergente).
- Di: "el atacante borra sus huellas, pero la alerta ya quedó en el servidor".

### e) Matar el agente  → esperado: "agente sin latido" (alta), esperar 90 s
- **Debian:** `~/demo-debian/e_matar_agente.sh`  (mata el agente y espera 90 s).
- **Panel:** tras ~1-1.5 min, alerta *agente sin latido* alta.
- Di: "si tumban al agente, el servidor lo detecta por el latido perdido".

### f) Alerta falsa con firma inventada  → esperado: HTTP 401 (firma inválida)
- **Kali:** `./f_alerta_falsa.sh`  → el servidor rechaza porque la Kali no tiene el secret.
- Di: "sin la clave HMAC, nadie puede inyectar alertas falsas".

### g) Leer las alertas desde la Kali  → esperado: HTTP 403
- **Kali:** `./g_leer_alertas.sh`  → el servidor no deja leer las alertas a la Kali.
- Di: "y el atacante tampoco puede leer lo que el servidor guardó".

---

## FASE 2 — Cierre

1. **Copia las evidencias a la laptop** (desde PowerShell/terminal de la laptop):
   ```bash
   scp theebu@<IP-Kali>:~/demo/evid_*.txt       <carpeta-de-evidencias>/
   scp theebu@<IP-Debian>:~/alertas.pcap        <carpeta-de-evidencias>/
   ```
2. **Restaura el agente** si lo mataste (para dejar el sistema sano o repetir):
   ```bash
   cd /opt/log-agent && sudo python3 agent.py --config config.json
   ```
3. **Quita el sudo NOPASSWD** de la Debian (ya no hace falta):
   ```bash
   sudo rm /etc/sudoers.d/theebu-nopasswd
   ```
4. (Opcional) revierte las VMs al snapshot "base-demo".

---

## Tabla de resultados (lléname durante la demo)

| Prueba | Resultado esperado | Resultado obtenido | Evidencia |
|---|---|---|---|
| a) ssh usuario inexistente | fuerza bruta (media) | | evid_a_*.txt |
| b) hydra alumno | fuerza bruta → alta (5.ª) | | evid_b_*.txt + alertas.pcap |
| c) alumno + sudo bash | escalada privilegios (alta) | | evid_c_*.txt |
| d) truncar auth.log | log manipulado (crítica) | | evid_d_*.txt |
| e) matar agente | agente sin latido (alta) | | evid_e_*.txt |
| f) alerta falsa | 401 firma inválida | | evid_f_*.txt |
| g) leer alertas | 403 | | evid_g_*.txt |

---

## Problemas rápidos

| Síntoma | Qué hacer |
|---|---|
| `tailscale ping` no responde | El servidor de Oscar está apagado, o la Kali/Debian no entró a la tailnet. `tailscale status`. |
| hydra no acierta ninguna | La contraseña real de `alumno` no está al final de `lista.txt`, o cambió. |
| El agente no conecta (`servidor no disponible`) | Oscar no tiene `server.py` arriba, o si no hay internet, agrega la IP LAN del hotspot al inicio de `server_urls` en `/opt/log-agent/config.json`. |
| `401 timestamp fuera de rango` | Reloj de la Debian desfasado (`timedatectl`). |
| No sale la IP de ataque correcta | Reajusta con el `sed` del paso 0.4. |
