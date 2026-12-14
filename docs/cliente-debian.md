# Preparación del cliente Debian (`abdel-deb1`)

Pasos que seguí para dejar una VM **Debian** lista como cliente vigilado del sistema: un agente
(`agent.py`) lee `/var/log/auth.log`, detecta anomalías con reglas + LLM local y envía alertas
firmadas al servidor central. Este documento es la parte de cliente; el agente y el servidor viven
en `agent/` y `server/`.

## 1. Paquetes base

```bash
sudo apt update
sudo apt install -y python3 python3-pip rsyslog
pip install requests           # dependencia del agente
```

## 2. `rsyslog` → que exista `/var/log/auth.log`

En Debian 13 el sistema puede venir solo con `journald` y **sin** `/var/log/auth.log`, que es el
archivo que vigila el agente. `rsyslog` lo genera a partir del journal:

```bash
sudo systemctl enable --now rsyslog
# comprobar que se escribe al hacer login/sudo:
sudo tail -f /var/log/auth.log
```

## 3. Reloj en hora

El servidor rechaza alertas con más de 5 min de desfase (anti-replay). Hay que mantener la hora
sincronizada:

```bash
timedatectl set-ntp true
timedatectl        # verificar "System clock synchronized: yes"
```

## 4. Ollama + modelo local

El agente llama al LLM en `localhost:11434`. Modelo usado: `qwen2.5:3b` (el mejor en `eval/`),
corriendo en CPU.

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:3b
ollama list        # debe aparecer qwen2.5:3b
```

> La VM necesita RAM suficiente para el modelo (subí la VM a 8 GB para que `qwen2.5:3b` corra con
> holgura en CPU).

## 5. Usuario víctima

Para la demostración, un usuario sin privilegios que el atacante intentará reventar y escalar:

```bash
sudo useradd -m -s /bin/bash alumno
sudo passwd alumno            # (la contraseña no se guarda en el repositorio)
# alumno NO se agrega a sudoers: así 'sudo' genera la alerta de escalada.
```

## 6. Red: Tailscale en la VM

La VM con adaptador en puente no está en la red Tailscale de la laptop; se instala Tailscale dentro
de la propia VM. La IP `100.x` de Tailscale es fija (no cambia con el punto de acceso), a diferencia
de la de LAN.

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up --accept-dns=false      # authkey del proyecto
tailscale ip -4
tailscale ping <IP-Tailscale-del-servidor>   # debe dar pong
```

Detalles de red (LAN vs Tailscale, firewall del servidor) en [`redes.md`](redes.md).

## 7. Instalación del agente

El agente queda en `/opt/log-agent/`:

```bash
sudo mkdir -p /opt/log-agent
sudo cp agent.py            /opt/log-agent/
sudo cp server/certs/ca.crt /opt/log-agent/ca.crt          # copia de la CA del proyecto
sudo cp config-abdel-deb1.json /opt/log-agent/config.json  # lo imprimió 'manage.py add-agent'
sudo chmod 600 /opt/log-agent/config.json                  # contiene la clave HMAC del agente
```

> `config.json` lleva la clave HMAC del agente: permisos `600`, propietario `root`, y **nunca** se
> sube al repositorio ni se copia a la Kali.

## 8. Comprobaciones (todo verificado)

```bash
cd /opt/log-agent && sudo python3 agent.py --config config.json
```

- `/health` del servidor responde `{"ok": true}`.
- Sale `[latido] conectado con https://<servidor>:8443`.
- El agente recibe el **catálogo** de tipos de alerta del servidor.
- Detección **por reglas** (fuerza bruta en `auth.log`) y **por LLM** (acceso no autorizado) → se
  envían alertas firmadas (HMAC-SHA256).
- Con la red caída, las alertas quedan en el **spool** y se envían al reconectar.

## Nota para la demostración

El propio tráfico SSH de administración (mis conexiones a la VM) dispara alertas de "fuerza bruta"
y ensucia el panel. Por eso **dejo el agente parado hasta la demostración** y lo arranco limpio
(`rm -f /opt/log-agent/spool.jsonl`) justo antes, como indica `docs/demo-ataques.md` (Fase 0).
