# Agente local de detección de anomalías en logs (Ollama) + servidor central de alertas

## Arquitectura

```
 Equipo del laboratorio (cada uno)                         Servidor central
┌───────────────────────────────────────┐   HTTPS + HMAC   ┌───────────────────────┐
│ /var/log/auth.log ──► agent.py        │ ───────────────► │ FastAPI  /api/alerts  │
│                        │ prefiltro    │  solo ALERTAS    │  verifica firma       │
│                        ▼ regex        │  (JSON)          │  decide criticidad    │
│                     Ollama (LLM local)│ ◄─────────────── │  guarda en SQLite     │
│                        │ JSON         │  id + criticidad └──────────┬────────────┘
│                        ▼              │                             │ HTTPS
│          cola local (spool) si falla  │                  ┌──────────▼────────────┐
└───────────────────────────────────────┘                  │ panel_gui.py (admin)  │
                                                           └───────────────────────┘
```

Documentación del diseño:
[`docs/propuesta.md`](docs/propuesta.md) (propuesta del foro y qué falta cumplir) ·
[`docs/protocolo.md`](docs/protocolo.md) (formatos de mensajes, criticidad, CRUD y diagramas de secuencia) ·
[`docs/decisiones.md`](docs/decisiones.md) (por qué el proyecto es así) ·
[`docs/asesoria.md`](docs/asesoria.md) (puntos de la asesoría y dónde quedaron) ·
[`docs/redes.md`](docs/redes.md) (conexión por LAN y por Tailscale) ·
[`docs/pendientes.md`](docs/pendientes.md) (**lo que falta**, requisitos de la plantilla del documento final).

Ideas clave de la propuesta y dónde viven en el código:

| Propuesta | Implementación |
|---|---|
| Procesar logs en el equipo, no en la nube | `agent.py` llama a Ollama en `localhost:11434` |
| Solo viajan alertas, no todos los logs | Prefiltro + veredicto del LLM; solo `anomaly=true` se envía |
| Alerta registrada antes de que el atacante borre logs | Envío inmediato por línea + spool en disco si no hay red |
| Transmisión no interceptable / no falsificable | HMAC-SHA256 por agente + timestamp anti-replay + nonce (y TLS, ver abajo) |
| Salida estructurada del LLM | `format` con JSON Schema en la API de Ollama |

## Puesta en marcha

### Servidor central (laptop con el hotspot, Windows)

```powershell
pip install -r requirements.txt
cd server

# Una sola vez: la CA del proyecto (ya creada en server/certs/).
python manage.py init-ca

# Un registro por agente; imprime el config.json que lleva ese agente.
python manage.py add-agent deb-oscar
python manage.py list-agents

# Cada vez que te conectes al hotspot (la IP puede cambiar):
python manage.py server-cert
python server.py              # HTTPS en 0.0.0.0:8443
```

Regla de firewall (una vez, en PowerShell **como administrador**). Windows marca el hotspot
como red pública; `LocalSubnet` acepta solo equipos de la misma subred, sea cual sea la del hotspot:

```powershell
New-NetFirewallRule -DisplayName "Log anomaly server 8443" -Direction Inbound -Protocol TCP `
  -LocalPort 8443 -RemoteAddress LocalSubnet -Profile Any -Action Allow
# Para Tailscale (LocalSubnet no incluye 100.64.0.0/10):
New-NetFirewallRule -DisplayName "Log anomaly server 8443 (Tailscale)" -Direction Inbound -Protocol TCP `
  -LocalPort 8443 -RemoteAddress 100.64.0.0/10 -Profile Any -Action Allow
```

El agente acepta varias URLs del servidor (`server_urls`: LAN y Tailscale) y usa la que responda;
`python manage.py urls` las imprime. Detalles en [`docs/redes.md`](docs/redes.md).

### Panel (interfaz gráfica)

Con `server.py` corriendo, en otra terminal de la misma laptop:

```powershell
pip install ttkbootstrap
python panel_gui.py
```

Tiene tres pestañas: **Alertas** (coloreadas por criticidad; se cambia el estado a en revisión,
resuelta o falso positivo, y se exporta a CSV), **Agentes** (en línea o sin latido) y **Tipos de
alerta** (CRUD del catálogo que fija la criticidad mínima de cada categoría y, opcionalmente, un patrón
regex que los agentes reciben con el latido y usan para detectar). Se actualiza cada 5 s.

El servidor decide la criticidad final de cada alerta: nunca es menor que la del catálogo, y sube un
nivel si llegan 5 alertas iguales del mismo equipo en 2 min (`ESCALATE_COUNT`, `ESCALATE_WINDOW`).
Detalles en [`docs/protocolo.md`](docs/protocolo.md).

Sin interfaz, las mismas consultas desde la terminal (solo desde la laptop del servidor; desde otra
máquina hace falta la cabecera `X-Admin-Token` con el valor de la variable `ADMIN_TOKEN`):

```powershell
python -c "import requests; print(requests.get('https://127.0.0.1:8443/api/alerts', verify='certs/ca.crt').json())"
python -c "import requests; print(requests.get('https://127.0.0.1:8443/api/agents', verify='certs/ca.crt').json())"
```

### Agente (cada VM)

```bash
pip install requests
ollama pull qwen2.5:3b      # el mejor en eval/ (ver eval/summary.md)
cd agent
# config.json = lo que imprimió add-agent + log_file; ca.crt = copia de server/certs/ca.crt
python agent.py --config config.json            # cascada: reglas + LLM
python agent.py --config config.json --mock     # sin Ollama (para probar la red)
```

El reloj de cada VM debe estar en hora (máx. 5 min de diferencia con el servidor), o el servidor
rechaza las alertas como posible replay; el motivo aparece en la consola del servidor.

### Latido (heartbeat)

Cada agente envía un latido firmado cada `heartbeat_seconds` (30 s). Si el servidor pasa
`HEARTBEAT_TIMEOUT` (90 s) sin recibirlo, registra una alerta **high "agente sin latido"**: puede ser
un atacante que detuvo el agente, una VM apagada o la red caída. Cuando vuelve, registra
**"agente reconectado"** con el tiempo en silencio. Las alertas detectadas sin red quedan en el spool
y se envían con el primer latido que llegue.

### Seguridad del canal

| Amenaza | Defensa |
|---|---|
| Espiar alertas en el hotspot | TLS; los agentes solo confían en `ca.crt` del proyecto |
| Servidor falso | El agente rechaza certificados que no firmó la CA |
| Alertas falsas | HMAC-SHA256 con una clave por agente (`agent_keys.json`) |
| Reenviar una alerta capturada | Timestamp (±5 min) + nonce único |
| Reenviar latidos viejos para ocultar un agente detenido | El servidor exige timestamps crecientes por agente |
| Que la Kali lea qué se detectó | Lectura solo desde la laptop del servidor o con `X-Admin-Token` |
| Cuerpos enormes | Límite de 64 KB |

## Pendientes sugeridos (lista de trabajo del equipo)

1. ~~**TLS**~~: hecho (CA propia, `server/manage.py`).
2. **Evaluación del modelo**: armar un dataset etiquetado de líneas (p. ej. LogHub, o logs reales de la FEI)
   y medir precisión/recall/latencia de 2–3 modelos cuantizados. Esto alimenta la sección de resultados.
3. **Windows / Event Viewer**: añadir una fuente de eventos (`wevtutil` o `pywin32`) además de archivos de log.
4. **Contexto por ventana**: ~~agrupar por IP para detectar fuerza bruta~~ **hecho (13/12/2026):**
   `RastreadorFuerzaBruta` (`agent.py`) cuenta los intentos fallidos por IP en una ventana deslizante y,
   al cruzar el umbral, emite una sola alerta `high` agrupada en vez de una `medium` por intento. Falta
   (opcional): enviar además ventanas de N líneas al LLM para que vea el patrón directamente.
5. ~~**Panel**~~ (`panel_gui.py`) y ~~**escalado**~~ de alertas repetidas: hechos. Las repetidas de **fuerza
   bruta** ya se agrupan en origen por IP (ver punto 4); falta agrupar en un solo incidente las demás
   categorías repetidas (la saturación de alertas es parte del problema planteado).
6. **Servicio systemd** para el agente y rotación de logs.
7. **Seguridad**: ~~claves por agente~~ y ~~límite de body~~ hechos (`manage.py add-agent --rotate`);
   falta rate limiting.
