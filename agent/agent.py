"""Agente local de detección de anomalías en logs (Edge AI con Ollama).

Flujo:
  1. Lee nuevas líneas de un archivo de log (tail -f).
  2. Prefiltro barato (regex): descarta líneas claramente rutinarias para no
     gastar GPU/CPU en cada línea.
  3. Las líneas restantes se envían a un LLM cuantizado local (Ollama) que
     responde con JSON estructurado: {anomaly, severity, category, reason}.
  4. Si es anómala, se firma (HMAC) y se envía al servidor central.
     Si el servidor no está disponible, la alerta queda en una cola en disco
     (spool) y se reintenta.
     El config puede traer varias URLs del servidor (`server_urls`: LAN,
     Tailscale...). Se usa la última que respondió y, si la conexión falla,
     se prueban las demás en orden.
  5. En paralelo, cada `heartbeat_seconds` envía un latido firmado. Si el
     servidor deja de recibirlo, registra una alerta (agente detenido o caído).

Uso:
  python agent.py --config config.json
  python agent.py --config config.json --mock    # sin Ollama (heurística simple)
  python agent.py --config config.json --mode llm  # solo LLM, sin cascada de reglas
Por defecto se usa --mode cascade: reglas primero y LLM solo para lo que no coincida.
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import socket
import threading
import time
import uuid
from pathlib import Path

import requests

SYSTEM_PROMPT = """Eres un analista de seguridad (SOC). Recibes UNA línea de log de un equipo Linux/Windows.
Decide si es una anomalía de seguridad (intento de fuerza bruta, escalada de privilegios,
acceso no autorizado, cambios en cuentas, borrado/alteración de logs, ejecución sospechosa, etc.)
o actividad rutinaria. Responde SOLO con JSON."""

JSON_SCHEMA = {
    "type": "object",
    # Orden importante: el modelo genera el JSON en este orden, así que primero
    # razona (reason, category) y después decide (anomaly, severity). Con
    # "anomaly" primero, llama3.2:3b decidía antes de razonar y siempre daba false.
    "properties": {
        "reason": {"type": "string"},
        "category": {"type": "string"},
        "anomaly": {"type": "boolean"},
        "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
    },
    "required": ["reason", "category", "anomaly", "severity"],
}

# Líneas que casi nunca merecen análisis del LLM (ajustar según el entorno).
ROUTINE = re.compile(r"(CRON\[|session (opened|closed) for user root by \(uid=0\)|systemd\[1\]: (Started|Stopped))")
# Reglas para el modo mock y el primer paso de la cascada: (patrón, severidad, categoría).
# Ordenadas de más a menos grave: si una línea coincide con varias, gana la primera.
RULES = [(re.compile(p, re.I), sev, cat) for p, sev, cat in [
    (r"rm -rf /var/log|history -c",               "critical", "borrado de logs"),
    (r"nc -e|/dev/tcp/",                          "critical", "shell remota"),
    (r"useradd.*UID=0\b",                         "critical", "cuenta con privilegios de root"),
    # Archivos de credenciales/privilegios que quedan escribibles por todos o cambian de dueño.
    (r"(chmod\s+(-\w+\s+)*(777|666|[ao]\+w)|chown\s+(-\w+\s+)*\S+)\s+/etc/(shadow|gshadow|passwd|sudoers)\b",
                                                  "critical", "permisos en archivo sensible"),
    (r"sudo:.*(NOT in sudoers|incorrect password)", "high",   "escalada de privilegios"),
    (r"useradd|usermod|passwd\[",                 "high",     "cambio de cuentas"),
    (r"chmod 777",                                "medium",   "permisos inseguros"),
    (r"Failed password|authentication failure|invalid user", "medium", "fuerza bruta"),
]]


def load_config(path):
    cfg = json.loads(Path(path).read_text())
    cfg.setdefault("agent_id", socket.gethostname())
    cfg.setdefault("ollama_url", "http://localhost:11434")
    cfg.setdefault("model", "qwen2.5:3b")  # mejor en eval/: F1 0.889 solo, 0.947 en cascada
    cfg.setdefault("spool_file", "spool.jsonl")
    cfg.setdefault("poll_seconds", 1.0)
    cfg.setdefault("verify_tls", True)
    cfg.setdefault("heartbeat_seconds", 30)
    cfg.setdefault("connect_timeout", 5)
    # server_urls (lista) o server_url (una sola, formato anterior).
    urls = cfg.get("server_urls") or cfg.get("server_url")
    if not urls:
        raise SystemExit("Falta server_urls (o server_url) en el config.")
    urls = [urls] if isinstance(urls, str) else list(urls)
    cfg["server_urls"] = [u.rstrip("/") for u in urls]
    cfg["server_url"] = cfg["server_urls"][0]  # la URL en uso; cambia si falla
    base = Path(path).resolve().parent
    if cfg.get("ca_cert"):
        # Confiar solo en la CA del proyecto (ruta relativa al config.json).
        ca = Path(cfg["ca_cert"])
        ca = ca if ca.is_absolute() else base / ca
        if not ca.exists():
            raise SystemExit(f"No existe ca_cert: {ca}")
        cfg["verify_tls"] = str(ca)
    spool = Path(cfg["spool_file"])
    cfg["spool_file"] = str(spool if spool.is_absolute() else base / spool)
    for url in cfg["server_urls"]:
        if url.startswith("http://") and "localhost" not in url:
            print(f"AVISO: {url} usa http://; las alertas viajarán sin cifrar.")
    return cfg


def analyze_with_ollama(cfg, line):
    r = requests.post(
        f"{cfg['ollama_url']}/api/chat",
        json={
            "model": cfg["model"],
            "stream": False,
            "format": JSON_SCHEMA,
            "options": {"temperature": 0},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": line},
            ],
        },
        timeout=60,
    )
    r.raise_for_status()
    return json.loads(r.json()["message"]["content"])


def analyze_mock(cfg, line):
    for rx, severity, category in RULES:
        hit = rx.search(line)
        if hit:
            return {
                "anomaly": True,
                "severity": severity,
                "category": category,
                "reason": f"Coincide con patrón sospechoso: {hit.group(0)}",
            }
    return {"anomaly": False, "severity": "low", "category": "routine", "reason": "Sin patrón sospechoso"}


def analyze_cascade(cfg, line):
    """Reglas primero; el LLM solo analiza lo que las reglas no reconocen.

    En el benchmark (eval/) mock+qwen2.5:3b dio F1 0.947 contra 0.889 de qwen solo,
    con latencia media de 2.05 s contra 3.19 s. Además, si Ollama está caído,
    los ataques conocidos siguen generando alerta.
    """
    v = analyze_mock(cfg, line)
    return v if v["anomaly"] else analyze_with_ollama(cfg, line)


ANALYZERS = {"cascade": analyze_cascade, "llm": analyze_with_ollama, "mock": analyze_mock}


def sign(secret, timestamp, body):
    return hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


SPOOL_LOCK = threading.Lock()  # el hilo de latidos y el principal comparten el spool
URL_LOCK = threading.Lock()    # y también la URL del servidor en uso


def _candidate_urls(cfg):
    """Primero la URL que funcionó la última vez; después las demás, en orden."""
    with URL_LOCK:
        current = cfg["server_url"]
    return [current] + [u for u in cfg["server_urls"] if u != current]


def signed_post(cfg, path, payload):
    """POST firmado. Si no se puede conectar a una URL, prueba la siguiente.

    Solo se cambia de URL ante errores de conexión (rechazada, sin ruta, tiempo
    de conexión agotado, TLS con IP fuera del certificado). Si el servidor ya
    recibió la petición (respuesta HTTP o tiempo de lectura agotado), no se
    prueba otra URL: el error sube y la alerta va al spool, que la reenvía con
    el mismo nonce (el servidor descarta las repetidas).
    """
    body = json.dumps(payload, ensure_ascii=False).encode()
    error = None
    for url in _candidate_urls(cfg):
        ts = str(time.time())
        try:
            r = requests.post(
                f"{url}{path}",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Agent-Id": cfg["agent_id"],
                    "X-Timestamp": ts,
                    "X-Signature": sign(cfg["secret"], ts, body),
                },
                timeout=(cfg["connect_timeout"], 10),
                verify=cfg["verify_tls"],
            )
        except requests.ConnectionError as e:  # incluye ConnectTimeout y SSLError
            error = e
            continue
        r.raise_for_status()
        with URL_LOCK:
            if cfg["server_url"] != url:
                print(f"[red] el servidor responde en {url}; se usará esa URL")
                cfg["server_url"] = url
        return r
    raise error


def send_alert(cfg, alert):
    """Envía la alerta. El servidor responde cómo la registró (docs/protocolo.md)."""
    r = signed_post(cfg, "/api/alerts", alert)
    try:
        return r.json()
    except ValueError:
        return {}


def flush_spool(cfg):
    with SPOOL_LOCK:
        spool = Path(cfg["spool_file"])
        if not spool.exists():
            return
        pending = [json.loads(l) for l in spool.read_text(encoding="utf-8").splitlines() if l.strip()]
        if not pending:
            return
        remaining = []
        for alert in pending:
            try:
                send_alert(cfg, alert)
            except requests.RequestException:
                remaining.append(alert)
        spool.write_text("".join(json.dumps(a, ensure_ascii=False) + "\n" for a in remaining),
                         encoding="utf-8")
        if len(remaining) < len(pending):
            print(f"[spool] {len(pending) - len(remaining)} alertas pendientes enviadas")


def deliver(cfg, alert):
    try:
        resp = send_alert(cfg, alert)
        print(f"[ALERTA enviada] {alert['severity']} {alert['category']}: {alert['reason']}")
        final = resp.get("severity")
        if resp.get("escalated") or (final and final != alert["severity"]):
            # El servidor subió la criticidad (catálogo o escalado por repetición).
            print(f"  -> servidor la registró como #{resp.get('alert_id')} {final}"
                  f"{' (ESCALADA)' if resp.get('escalated') else ''}")
    except requests.RequestException as e:
        print(f"[servidor no disponible: {e.__class__.__name__}] alerta guardada en spool")
        with SPOOL_LOCK, open(cfg["spool_file"], "a", encoding="utf-8") as f:
            f.write(json.dumps(alert, ensure_ascii=False) + "\n")


def heartbeat_loop(cfg, mode, host):
    """Latido periódico; de paso reintenta el spool aunque no lleguen líneas nuevas."""
    online = None
    while True:
        try:
            signed_post(cfg, "/api/heartbeat", {
                "host": host, "mode": mode, "model": cfg["model"],
                "log_file": cfg["log_file"], "sent_at": time.time(),
            })
            if online is not True:
                print(f"[latido] conectado con {cfg['server_url']}")
            online = True
            flush_spool(cfg)
        except requests.RequestException as e:
            if online is not False:
                print(f"[latido] servidor no disponible ({e.__class__.__name__}); reintentando")
            online = False
        except Exception as e:  # nunca dejar morir el hilo de latidos
            print(f"[latido] error inesperado: {e}")
        time.sleep(cfg["heartbeat_seconds"])

"""
def follow(path, poll, from_start=False):
    with open(path, "r", errors="replace") as f:
        if not from_start:
            f.seek(0, 2)
        while True:
            line = f.readline()
            if line:
                yield line.rstrip("\n")
            else:
                time.sleep(poll)
"""


#modificacipn reciente -honey

def _abrir(path, poll):
    """Abre el log; si todavía no existe, espera a que aparezca."""
    while True:
        try:
            f = open(path, "r", errors="replace")
            s = os.fstat(f.fileno())
            return f, (s.st_dev, s.st_ino)
        except FileNotFoundError:
            time.sleep(poll)


def follow(path, poll, from_start=False, on_tamper=None):
    """Lee las líneas nuevas de un log (como tail -f) y vigila que no lo manipulen.

    Un atacante puede vaciar el log (truncate), borrarlo o reemplazarlo. Con un
    tail -f simple el agente se quedaría leyendo en la posición vieja y dejaría de
    ver líneas nuevas sin darse cuenta. Aquí, cuando no hay líneas nuevas:
      * si el archivo quedó más chico que la posición de lectura -> truncado (critical),
        se vuelve a leer desde el inicio;
      * si ya no existe o es otro archivo (otro inode) -> eliminado o reemplazado/rotado (high),
        primero se leen las líneas que quedaban en el archivo viejo y luego se abre el nuevo.
    on_tamper(severidad, detalle) se llama en cada caso para que el agente envíe la alerta.
    """
    def avisar(severidad, detalle):
        if on_tamper:
            on_tamper(severidad, detalle)

    f, ident = _abrir(path, poll)
    if not from_start:
        f.seek(0, 2)
    while True:
        line = f.readline()
        if line:
            yield line.rstrip("\n")
            continue
        # Sin líneas nuevas: ¿le hicieron algo al archivo?
        try:
            st = os.stat(path)
        except FileNotFoundError:
            st = None
        if st is None or (st.st_dev, st.st_ino) != ident:
            for resto in f:  # lo que alcanzó a escribirse antes del cambio
                yield resto.rstrip("\n")
            f.close()
            avisar("high", f"{path} fue eliminado" if st is None
                   else f"{path} fue reemplazado o rotado")
            f, ident = _abrir(path, poll)  # el archivo nuevo se lee completo
            continue
        posicion = f.tell()
        if st.st_size < posicion:
            avisar("critical", f"{path} fue truncado (de {posicion} a {st.st_size} bytes)")
            f.seek(0)
            continue
        time.sleep(poll)




def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--mode", choices=list(ANALYZERS), default="cascade",
                    help="cascade (por defecto): reglas y luego LLM; llm: solo LLM; mock: solo reglas")
    ap.add_argument("--mock", action="store_true", help="atajo de --mode mock (sin Ollama)")
    ap.add_argument("--from-start", action="store_true", help="leer el log desde el inicio")
    args = ap.parse_args()
    mode = "mock" if args.mock else args.mode

    cfg = load_config(args.config)
    analyze = ANALYZERS[mode]
    host = socket.gethostname()
    desc = "mock" if mode == "mock" else f"{mode}, {cfg['model']}"
    print(f"Agente '{cfg['agent_id']}' vigilando {cfg['log_file']} ({desc})")

    if cfg["heartbeat_seconds"] > 0:
        threading.Thread(target=heartbeat_loop, args=(cfg, mode, host), daemon=True).start()
    else:
        flush_spool(cfg)


    def alerta_manipulacion(severidad, detalle):
        print(f"[LOG MANIPULADO] {severidad}: {detalle}")
        deliver(cfg, {
            "nonce": uuid.uuid4().hex,
            "host": host,
            "event_time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "severity": severidad,
            "category": "log manipulado",
            "reason": detalle,
            "log_line": "(evento del propio archivo de log)",
        })


    for line in follow(cfg["log_file"], cfg["poll_seconds"], args.from_start, alerta_manipulacion):
        if not line.strip() or ROUTINE.search(line):
            continue
        try:
            verdict = analyze(cfg, line)
        except Exception as e:  # Ollama caído, JSON inválido, etc.
            print(f"[error de análisis] {e}")
            continue
        if verdict.get("anomaly"):
            deliver(cfg, {
                "nonce": uuid.uuid4().hex,
                "host": host,
                "event_time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "severity": verdict["severity"],
                "category": verdict["category"],
                "reason": verdict["reason"],
                "log_line": line,
            })


if __name__ == "__main__":
    main()
