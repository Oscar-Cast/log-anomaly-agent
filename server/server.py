"""Servidor central de alertas.

Recibe alertas estructuradas de los agentes locales, verifica su firma HMAC
(autenticidad + integridad) y las guarda en SQLite (append-only). Los agentes
también envían un latido (heartbeat) periódico: si un agente deja de latir,
el propio servidor registra una alerta, porque puede significar que un
atacante lo detuvo o apagó la máquina.

Preparación (una vez):   python manage.py init-ca
Cada vez que cambie la IP: python manage.py server-cert
Registrar agentes:       python manage.py add-agent <agent_id>
Ejecutar:                python server.py            (HTTPS en 0.0.0.0:8443)
Prueba local sin TLS:    python server.py --insecure

Lectura de alertas (GET /api/alerts, /api/agents): solo desde esta misma
máquina, o desde otra con la cabecera X-Admin-Token = variable ADMIN_TOKEN.
Así ni la Kali ni nadie en el hotspot puede ver qué se ha detectado.
"""
import argparse
import asyncio
import hashlib
import hmac
import json
import logging
import os
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, closing
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request

HERE = Path(__file__).resolve().parent
DB_PATH = os.environ.get("ALERTS_DB", str(HERE / "alerts.db"))
KEYS_FILE = Path(os.environ.get("AGENT_KEYS_FILE", HERE / "agent_keys.json"))
CERTS_DIR = Path(os.environ.get("CERTS_DIR", HERE / "certs"))
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
MAX_SKEW_SECONDS = 300      # tolerancia de reloj para evitar replay
MAX_BODY_BYTES = 64 * 1024  # una alerta es una línea de log, no un archivo
# Sin latido durante este tiempo => alerta. Los agentes laten cada 30 s por defecto.
HEARTBEAT_TIMEOUT = float(os.environ.get("HEARTBEAT_TIMEOUT", "90"))
MONITOR_EVERY = 10

log = logging.getLogger("servidor")
STARTED_AT = time.time()


# ---------------------------------------------------------------- claves

_keys_cache = {"mtime": None, "keys": {}}


def agent_keys():
    """Claves por agente: agent_keys.json (recargado si cambia) + variable AGENT_KEYS."""
    keys = json.loads(os.environ.get("AGENT_KEYS", "{}"))
    try:
        mtime = KEYS_FILE.stat().st_mtime
    except FileNotFoundError:
        return keys
    if mtime != _keys_cache["mtime"]:
        _keys_cache["keys"] = json.loads(KEYS_FILE.read_text(encoding="utf-8"))
        _keys_cache["mtime"] = mtime
    return {**keys, **_keys_cache["keys"]}


# ---------------------------------------------------------------- base de datos

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with closing(db()) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                received_at REAL NOT NULL,
                agent_id TEXT NOT NULL,
                host TEXT,
                event_time TEXT,
                severity TEXT,
                category TEXT,
                reason TEXT,
                log_line TEXT,
                nonce TEXT UNIQUE
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                host TEXT,
                ip TEXT,
                first_seen REAL,
                last_seen REAL,
                last_ts REAL,
                clock_skew REAL,
                status TEXT,
                info TEXT
            )"""
        )
        conn.commit()


def insert_alert(conn, agent_id, alert):
    conn.execute(
        """INSERT INTO alerts (received_at, agent_id, host, event_time, severity,
           category, reason, log_line, nonce) VALUES (?,?,?,?,?,?,?,?,?)""",
        (
            time.time(), agent_id, alert.get("host"), alert.get("event_time"),
            alert.get("severity"), alert.get("category"), alert.get("reason"),
            alert.get("log_line"), alert.get("nonce"),
        ),
    )


def server_alert(conn, agent_id, host, severity, category, reason):
    """Alerta generada por el propio servidor (no viene firmada por un agente)."""
    insert_alert(conn, agent_id, {
        "nonce": "srv-" + uuid.uuid4().hex,
        "host": host,
        "event_time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "severity": severity,
        "category": category,
        "reason": reason,
        "log_line": None,
    })
    log.warning("[%s] %s (%s): %s", severity, agent_id, category, reason)


# ---------------------------------------------------------------- monitor de latidos

def check_heartbeats(now=None):
    """Marca como offline a los agentes sin latido y registra una alerta por cada uno."""
    now = now or time.time()
    with closing(db()) as conn:
        rows = conn.execute("SELECT * FROM agents WHERE status = 'online'").fetchall()
        for r in rows:
            # Tras reiniciar el servidor, contar desde el arranque: mientras estuvo
            # caído los agentes no podían latir, y eso no es culpa de ellos.
            last = max(r["last_seen"], STARTED_AT)
            if now - last > HEARTBEAT_TIMEOUT:
                conn.execute("UPDATE agents SET status = 'offline' WHERE agent_id = ?", (r["agent_id"],))
                since = time.strftime("%H:%M:%S", time.localtime(r["last_seen"]))
                server_alert(
                    conn, r["agent_id"], r["host"], "high", "agente sin latido",
                    f"El agente no envía latidos desde las {since} (más de {HEARTBEAT_TIMEOUT:.0f} s). "
                    "Posible agente detenido por un atacante, equipo apagado o red caída.",
                )
        conn.commit()


async def heartbeat_monitor():
    while True:
        await asyncio.sleep(MONITOR_EVERY)
        try:
            check_heartbeats()
        except Exception:
            log.exception("error en el monitor de latidos")


@asynccontextmanager
async def lifespan(app):
    task = asyncio.create_task(heartbeat_monitor())
    yield
    task.cancel()


init_db()
app = FastAPI(title="Servidor central de alertas", lifespan=lifespan)


# ---------------------------------------------------------------- autenticación

def sign(secret: str, timestamp: str, body: bytes) -> str:
    return hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


async def verified_body(request: Request, agent_id: str, timestamp: str, signature: str) -> dict:
    """Comprueba agente, reloj, tamaño y firma. Devuelve el JSON del cuerpo."""
    client = request.client.host if request.client else "?"

    def reject(code, msg):
        log.warning("[rechazado] agente=%r ip=%s %s: %s", agent_id, client, request.url.path, msg)
        raise HTTPException(code, msg)

    secret = agent_keys().get(agent_id)
    if secret is None:
        reject(401, "agente desconocido")
    try:
        skew = time.time() - float(timestamp)
    except ValueError:
        reject(400, "timestamp inválido")
    if abs(skew) > MAX_SKEW_SECONDS:
        reject(401, f"timestamp fuera de rango (reloj desfasado {skew:+.0f} s; sincroniza la hora del agente)")
    if int(request.headers.get("content-length") or 0) > MAX_BODY_BYTES:
        reject(413, "cuerpo demasiado grande")
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        reject(413, "cuerpo demasiado grande")
    if not hmac.compare_digest(sign(secret, timestamp, body), signature):
        reject(401, "firma inválida")
    try:
        data = json.loads(body)
    except ValueError:
        reject(400, "JSON inválido")
    if not isinstance(data, dict):
        reject(400, "se esperaba un objeto JSON")
    return data


def require_reader(request: Request, token: str | None):
    """Lectura solo desde esta máquina o con el token de administración."""
    client = request.client.host if request.client else ""
    if client in ("127.0.0.1", "::1", "localhost", "testclient"):
        return
    if ADMIN_TOKEN and token and hmac.compare_digest(token, ADMIN_TOKEN):
        return
    raise HTTPException(403, "lectura permitida solo desde el servidor o con X-Admin-Token")


# ---------------------------------------------------------------- endpoints

@app.post("/api/alerts", status_code=201)
async def receive_alert(
    request: Request,
    x_agent_id: str = Header(...),
    x_timestamp: str = Header(...),
    x_signature: str = Header(...),
):
    alert = await verified_body(request, x_agent_id, x_timestamp, x_signature)
    try:
        with closing(db()) as conn:
            insert_alert(conn, x_agent_id, alert)
            conn.commit()
    except sqlite3.IntegrityError:
        # mismo nonce: reintento del agente o replay -> idempotente
        return {"status": "duplicate"}
    log.info("[alerta] %s %s %s: %s", x_agent_id, alert.get("severity"),
             alert.get("category"), alert.get("reason"))
    return {"status": "stored"}


@app.post("/api/heartbeat")
async def heartbeat(
    request: Request,
    x_agent_id: str = Header(...),
    x_timestamp: str = Header(...),
    x_signature: str = Header(...),
):
    info = await verified_body(request, x_agent_id, x_timestamp, x_signature)
    ts, now = float(x_timestamp), time.time()
    client = request.client.host if request.client else None
    with closing(db()) as conn:
        prev = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (x_agent_id,)).fetchone()
        # Un latido viejo reenviado (replay) no debe poder "mantener vivo" a un agente detenido.
        if prev and prev["last_ts"] is not None and ts <= prev["last_ts"]:
            raise HTTPException(409, "latido repetido o fuera de orden")
        conn.execute(
            """INSERT INTO agents (agent_id, host, ip, first_seen, last_seen, last_ts, clock_skew, status, info)
               VALUES (?,?,?,?,?,?,?,'online',?)
               ON CONFLICT(agent_id) DO UPDATE SET host=excluded.host, ip=excluded.ip,
                 last_seen=excluded.last_seen, last_ts=excluded.last_ts,
                 clock_skew=excluded.clock_skew, status='online', info=excluded.info""",
            (x_agent_id, info.get("host"), client, now, now, ts, now - ts,
             json.dumps(info, ensure_ascii=False)),
        )
        if prev is None:
            log.info("[nuevo agente] %s desde %s", x_agent_id, client)
        elif prev["status"] == "offline":
            server_alert(
                conn, x_agent_id, info.get("host"), "medium", "agente reconectado",
                f"El agente volvió a latir tras {now - prev['last_seen']:.0f} s en silencio. "
                "Revisar qué pasó en ese equipo durante ese intervalo.",
            )
        conn.commit()
    return {"status": "ok", "server_time": now}


@app.get("/api/alerts")
def list_alerts(request: Request, limit: int = 50, severity: str | None = None,
                x_admin_token: str | None = Header(None)):
    require_reader(request, x_admin_token)
    q = "SELECT * FROM alerts"
    params: list = []
    if severity:
        q += " WHERE severity = ?"
        params.append(severity)
    q += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(limit, 500)))
    with closing(db()) as conn:
        return [dict(r) for r in conn.execute(q, params)]


@app.get("/api/agents")
def list_agents(request: Request, x_admin_token: str | None = Header(None)):
    require_reader(request, x_admin_token)
    now = time.time()
    registered = agent_keys()
    with closing(db()) as conn:
        seen = {r["agent_id"]: dict(r) for r in conn.execute("SELECT * FROM agents")}
    out = []
    for agent_id in sorted(set(registered) | set(seen)):
        r = seen.get(agent_id)
        if r is None:
            out.append({"agent_id": agent_id, "status": "nunca conectado"})
            continue
        r["info"] = json.loads(r["info"]) if r["info"] else None
        r["seconds_since_last_seen"] = round(now - r["last_seen"], 1)
        r["registered"] = agent_id in registered
        out.append(r)
    return out


@app.get("/health")
def health():
    return {"ok": True}


# ---------------------------------------------------------------- arranque

def main():
    import uvicorn
    from manage import local_ipv4s

    ap = argparse.ArgumentParser(description="Servidor central de alertas")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--insecure", action="store_true", help="HTTP sin TLS (solo pruebas locales)")
    args = ap.parse_args()

    ssl = {}
    if not args.insecure:
        key, crt = CERTS_DIR / "server.key", CERTS_DIR / "server.crt"
        if not (key.exists() and crt.exists()):
            raise SystemExit("Falta el certificado. Corre: python manage.py init-ca "
                             "y luego python manage.py server-cert")
        ssl = {"ssl_keyfile": str(key), "ssl_certfile": str(crt)}
    if not agent_keys():
        print("AVISO: no hay agentes registrados (python manage.py add-agent <id>).")

    scheme = "http" if args.insecure else "https"
    print("Los agentes deben usar una de estas URL como server_url:")
    for ip in local_ipv4s():
        print(f"  {scheme}://{ip}:{args.port}")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    # Los latidos aceptados (5 agentes x cada 30 s) taparían las alertas en la consola.
    logging.getLogger("uvicorn.access").addFilter(
        lambda r: not ("/api/heartbeat" in r.getMessage() and " 200" in r.getMessage()))
    uvicorn.run(app, host=args.host, port=args.port, **ssl)


if __name__ == "__main__":
    main()
