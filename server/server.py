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

Lectura y administración (alertas, agentes, catálogo de tipos de alerta):
solo desde esta misma máquina, o desde otra con la cabecera
X-Admin-Token = variable ADMIN_TOKEN. Así ni la Kali ni nadie en el hotspot
puede ver qué se ha detectado. La interfaz gráfica es panel_gui.py.

Formatos de mensajes, códigos de error y diagramas de secuencia:
docs/protocolo.md
"""
import argparse
import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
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

# ---- grado de criticidad (docs/protocolo.md, sección "Criticidad")
SEVERITIES = ["low", "medium", "high", "critical"]
LEVEL = {s: i + 1 for i, s in enumerate(SEVERITIES)}   # low=1 ... critical=4
# Escalado: muchas alertas iguales de un mismo equipo en poco tiempo valen más
# que cada una por separado (p. ej. 5 "fuerza bruta" en 2 min = ataque en curso).
ESCALATE_COUNT = int(os.environ.get("ESCALATE_COUNT", "5"))
ESCALATE_WINDOW = float(os.environ.get("ESCALATE_WINDOW", "120"))
# Ciclo de vida de una alerta. La alerta en sí no se edita ni se borra
# (evidencia forense); solo cambia su estado de atención.
STATUSES = ["nueva", "en revisión", "resuelta", "falso positivo"]
# Patrón (regex) opcional de cada tipo: los agentes lo descargan con el latido y
# lo aplican antes del LLM. Límite de largo para que nadie mande un regex enorme.
MAX_PATTERN_LEN = 300
# Catálogo inicial de tipos de alerta: las categorías de las reglas del agente
# (agent/agent.py, RULES) y las que genera el propio servidor.
DEFAULT_TYPES = [
    ("borrado de logs", "critical", "Borrado de logs o del historial de comandos para ocultar actividad."),
    ("shell remota", "critical", "Conexión inversa (nc -e, /dev/tcp) que da control remoto al atacante."),
    ("cuenta con privilegios de root", "critical", "Creación de una cuenta con UID 0."),
    ("permisos en archivo sensible", "critical", "chmod/chown sobre /etc/shadow, passwd o sudoers."),
    ("escalada de privilegios", "high", "Uso de sudo no autorizado o con contraseña incorrecta."),
    ("cambio de cuentas", "high", "Alta o modificación de usuarios y contraseñas."),
    ("permisos inseguros", "medium", "Archivos con permisos 777."),
    ("fuerza bruta", "medium", "Intentos de acceso fallidos o con usuarios inexistentes."),
    ("agente sin latido", "high", "El servidor dejó de recibir latidos de un agente."),
    ("agente reconectado", "medium", "Un agente que estaba sin latido volvió a conectarse."),
]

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
        conn.execute(
            """CREATE TABLE IF NOT EXISTS alert_types (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL UNIQUE COLLATE NOCASE,
                severity TEXT NOT NULL,
                description TEXT
            )"""
        )
        # Migración: bases creadas antes de existir estas columnas.
        type_cols = {r["name"] for r in conn.execute("PRAGMA table_info(alert_types)")}
        if "pattern" not in type_cols:
            conn.execute("ALTER TABLE alert_types ADD COLUMN pattern TEXT")
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}
        for name, ddl in [
            ("agent_severity", "TEXT"),          # lo que dijo el agente, antes de decidir
            ("escalated", "INTEGER DEFAULT 0"),
            ("status", "TEXT DEFAULT 'nueva'"),
            ("notes", "TEXT"),
            ("updated_at", "REAL"),
        ]:
            if name not in cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {name} {ddl}")
        conn.execute("UPDATE alerts SET status = 'nueva' WHERE status IS NULL")
        if conn.execute("SELECT COUNT(*) FROM alert_types").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO alert_types (category, severity, description) VALUES (?,?,?)",
                DEFAULT_TYPES)
        conn.commit()


def decide_severity(conn, agent_id, category, agent_severity, now):
    """Toma de decisiones del servidor sobre la criticidad final de una alerta.

    1. Piso del catálogo: si la categoría está en alert_types, la alerta vale al
       menos la criticidad registrada ahí (un LLM puede subestimar un ataque).
    2. Escalado: con ESCALATE_COUNT o más alertas de la misma categoría y el
       mismo agente en ESCALATE_WINDOW segundos (contando esta), sube un nivel.
    Devuelve (criticidad_final, escalada?).
    """
    level = LEVEL.get(agent_severity, 1)
    row = conn.execute("SELECT severity FROM alert_types WHERE category = ?",
                       (category or "",)).fetchone()
    if row:
        level = max(level, LEVEL.get(row["severity"], 1))
    recent = conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE agent_id = ? AND category = ? AND received_at >= ?",
        (agent_id, category, now - ESCALATE_WINDOW)).fetchone()[0]
    escalated = recent + 1 >= ESCALATE_COUNT and level < LEVEL["critical"]
    if escalated:
        level += 1
    return SEVERITIES[level - 1], escalated


def insert_alert(conn, agent_id, alert):
    """Guarda la alerta aplicando la decisión de criticidad. Devuelve (id, criticidad, escalada)."""
    now = time.time()
    severity, escalated = decide_severity(conn, agent_id, alert.get("category"),
                                          alert.get("severity"), now)
    reason = alert.get("reason")
    if escalated:
        reason = (f"{reason} [ESCALADA: {ESCALATE_COUNT}+ alertas de esta categoría "
                  f"en {ESCALATE_WINDOW:.0f} s]")
    cur = conn.execute(
        """INSERT INTO alerts (received_at, agent_id, host, event_time, severity,
           category, reason, log_line, nonce, agent_severity, escalated, status)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,'nueva')""",
        (
            now, agent_id, alert.get("host"), alert.get("event_time"),
            severity, alert.get("category"), reason,
            alert.get("log_line"), alert.get("nonce"), alert.get("severity"), int(escalated),
        ),
    )
    return cur.lastrowid, severity, escalated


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
    """Lectura y administración solo desde esta máquina o con el token de administración."""
    client = request.client.host if request.client else ""
    if client in ("127.0.0.1", "::1", "localhost", "testclient"):
        return
    if ADMIN_TOKEN and token and hmac.compare_digest(token, ADMIN_TOKEN):
        return
    raise HTTPException(403, "lectura permitida solo desde el servidor o con X-Admin-Token")


def validate_alert(alert: dict):
    """Formato de una alerta (docs/protocolo.md). 422 si no cumple."""
    for field in ("nonce", "severity", "category", "reason"):
        if not isinstance(alert.get(field), str) or not alert[field].strip():
            raise HTTPException(422, f"falta el campo '{field}' o no es texto")
    if alert["severity"] not in LEVEL:
        raise HTTPException(422, f"severity debe ser una de {SEVERITIES}")


async def admin_json(request: Request) -> dict:
    try:
        data = await request.json()
    except ValueError:
        raise HTTPException(400, "JSON inválido")
    if not isinstance(data, dict):
        raise HTTPException(400, "se esperaba un objeto JSON")
    return data


def validate_type(data: dict) -> tuple:
    category = str(data.get("category") or "").strip()
    severity = str(data.get("severity") or "").strip()
    description = str(data.get("description") or "").strip()
    pattern = str(data.get("pattern") or "").strip() or None
    if not category:
        raise HTTPException(422, "la categoría no puede estar vacía")
    if severity not in LEVEL:
        raise HTTPException(422, f"severity debe ser una de {SEVERITIES}")
    if pattern is not None:
        if len(pattern) > MAX_PATTERN_LEN:
            raise HTTPException(422, f"el patrón no puede pasar de {MAX_PATTERN_LEN} caracteres")
        try:
            rx = re.compile(pattern, re.I)
        except re.error as e:
            raise HTTPException(422, f"patrón inválido: {e}")
        if rx.search(""):
            # p. ej. "a*" o "x?": coincidiría con todas las líneas del log
            raise HTTPException(422, "el patrón coincide con una línea vacía (marcaría todo el log)")
    return category, severity, description, pattern


def catalog(conn) -> dict:
    """Catálogo que se reparte a los agentes, con una versión para no reenviarlo en cada latido."""
    types = [dict(r) for r in conn.execute(
        "SELECT category, severity, description, pattern FROM alert_types ORDER BY category")]
    canon = json.dumps(types, ensure_ascii=False, sort_keys=True).encode()
    return {"version": hashlib.sha256(canon).hexdigest()[:16], "types": types}


# ---------------------------------------------------------------- endpoints

@app.post("/api/alerts", status_code=201)
async def receive_alert(
    request: Request,
    x_agent_id: str = Header(...),
    x_timestamp: str = Header(...),
    x_signature: str = Header(...),
):
    alert = await verified_body(request, x_agent_id, x_timestamp, x_signature)
    validate_alert(alert)
    try:
        with closing(db()) as conn:
            alert_id, severity, escalated = insert_alert(conn, x_agent_id, alert)
            conn.commit()
    except sqlite3.IntegrityError:
        # mismo nonce: reintento del agente o replay -> idempotente
        return {"status": "duplicate"}
    log.info("[alerta #%s] %s %s%s %s: %s", alert_id, x_agent_id, severity,
             " (ESCALADA)" if escalated else "", alert.get("category"), alert.get("reason"))
    # La respuesta le dice al agente cómo quedó registrada (criticidad decidida por el servidor).
    return {"status": "stored", "alert_id": alert_id, "severity": severity, "escalated": escalated}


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
        cat = catalog(conn)
    resp = {"status": "ok", "server_time": now, "catalog_version": cat["version"]}
    if info.get("catalog_version") != cat["version"]:
        resp["catalog"] = cat  # solo si el agente tiene otra versión (o ninguna)
    return resp


@app.get("/api/alerts")
def list_alerts(request: Request, limit: int = 50, severity: str | None = None,
                status: str | None = None, x_admin_token: str | None = Header(None)):
    require_reader(request, x_admin_token)
    where, params = [], []
    if severity:
        where.append("severity = ?")
        params.append(severity)
    if status:
        where.append("status = ?")
        params.append(status)
    q = "SELECT * FROM alerts" + (" WHERE " + " AND ".join(where) if where else "")
    q += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(limit, 1000)))
    with closing(db()) as conn:
        return [dict(r) for r in conn.execute(q, params)]


@app.patch("/api/alerts/{alert_id}")
async def update_alert(alert_id: int, request: Request, x_admin_token: str | None = Header(None)):
    """Solo cambia el estado de atención y las notas; el contenido de la alerta no se toca."""
    require_reader(request, x_admin_token)
    data = await admin_json(request)
    status = data.get("status")
    if status not in STATUSES:
        raise HTTPException(422, f"status debe ser uno de {STATUSES}")
    notes = str(data.get("notes") or "").strip() or None
    with closing(db()) as conn:
        cur = conn.execute("UPDATE alerts SET status = ?, notes = ?, updated_at = ? WHERE id = ?",
                           (status, notes, time.time(), alert_id))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(404, "no existe esa alerta")
        log.info("[estado] alerta #%s -> %s", alert_id, status)
        return dict(conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())


@app.get("/api/meta")
def meta(request: Request, x_admin_token: str | None = Header(None)):
    """Valores válidos para la interfaz: criticidades, estados y reglas de escalado."""
    require_reader(request, x_admin_token)
    return {"severities": SEVERITIES, "statuses": STATUSES,
            "escalate_count": ESCALATE_COUNT, "escalate_window": ESCALATE_WINDOW}


# ---- CRUD del catálogo de tipos de alerta

@app.get("/api/alert-types")
def list_types(request: Request, x_admin_token: str | None = Header(None)):
    require_reader(request, x_admin_token)
    with closing(db()) as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM alert_types ORDER BY category")]


@app.post("/api/alert-types", status_code=201)
async def create_type(request: Request, x_admin_token: str | None = Header(None)):
    require_reader(request, x_admin_token)
    category, severity, description, pattern = validate_type(await admin_json(request))
    try:
        with closing(db()) as conn:
            cur = conn.execute(
                "INSERT INTO alert_types (category, severity, description, pattern) VALUES (?,?,?,?)",
                (category, severity, description, pattern))
            conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(409, "ya existe un tipo con esa categoría")
    return {"id": cur.lastrowid, "category": category, "severity": severity,
            "description": description, "pattern": pattern}


@app.put("/api/alert-types/{type_id}")
async def update_type(type_id: int, request: Request, x_admin_token: str | None = Header(None)):
    require_reader(request, x_admin_token)
    category, severity, description, pattern = validate_type(await admin_json(request))
    try:
        with closing(db()) as conn:
            cur = conn.execute(
                "UPDATE alert_types SET category = ?, severity = ?, description = ?, pattern = ?"
                " WHERE id = ?",
                (category, severity, description, pattern, type_id))
            conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(409, "ya existe un tipo con esa categoría")
    if cur.rowcount == 0:
        raise HTTPException(404, "no existe ese tipo de alerta")
    return {"id": type_id, "category": category, "severity": severity,
            "description": description, "pattern": pattern}


@app.delete("/api/alert-types/{type_id}")
def delete_type(type_id: int, request: Request, x_admin_token: str | None = Header(None)):
    """Borra el tipo del catálogo; las alertas ya guardadas con esa categoría se conservan."""
    require_reader(request, x_admin_token)
    with closing(db()) as conn:
        cur = conn.execute("DELETE FROM alert_types WHERE id = ?", (type_id,))
        conn.commit()
    if cur.rowcount == 0:
        raise HTTPException(404, "no existe ese tipo de alerta")
    return {"status": "deleted"}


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
    from manage import is_tailscale, local_ipv4s, tailscale_ipv4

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
    ips = local_ipv4s()
    ts = tailscale_ipv4()
    if ts and ts not in ips:
        ips.append(ts)
    print("URLs de este servidor (van en server_urls del agente; ver docs/redes.md):")
    for ip in ips:
        print(f"  {scheme}://{ip}:{args.port}{'  (Tailscale)' if is_tailscale(ip) else ''}")
    if not ts:
        print("  (Tailscale sin sesión: solo se aceptan agentes por la LAN)")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    # Los latidos aceptados (5 agentes x cada 30 s) taparían las alertas en la consola.
    logging.getLogger("uvicorn.access").addFilter(
        lambda r: not ("/api/heartbeat" in r.getMessage() and " 200" in r.getMessage()))
    uvicorn.run(app, host=args.host, port=args.port, **ssl)


if __name__ == "__main__":
    main()
