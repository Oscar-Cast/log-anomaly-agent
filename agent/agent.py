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
  6. Con la respuesta al latido llega el catálogo de tipos de alerta del
     servidor (solo cuando cambió). Sus patrones se aplican junto con las
     reglas fijas. Con "llm_catalog": true, el LLM además elige la categoría
     de esa lista (desactivado por defecto: ver eval/run4_categorias_catalogo).
  5. En paralelo, cada `heartbeat_seconds` envía un latido firmado. Si el
     servidor deja de recibirlo, registra una alerta (agente detenido o caído).

Uso:
  python agent.py --config config.json
  python agent.py --config config.json --mock    # sin Ollama (heurística simple)
  python agent.py --config config.json --mode llm  # solo LLM, sin cascada de reglas
Por defecto se usa --mode cascade: reglas primero y LLM solo para lo que no coincida.
"""
import argparse
import copy
import hashlib
import hmac
import json
import os
import re
import socket
import threading
import time
import uuid
from collections import deque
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
SEV_LEVEL = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# --- Correlación de fuerza bruta por IP (ventana deslizante) -----------------
# El análisis por línea trata cada intento fallido por separado: un ataque de
# fuerza bruta genera una alerta media por CADA intento y satura el panel y la red.
# Un solo fallo puede ser el usuario legítimo equivocándose; lo que delata un
# ataque es el PATRÓN: muchos fallos desde la misma IP en poco tiempo.
# Este rastreador cuenta los intentos fallidos por IP dentro de una ventana de
# tiempo y, cuando una IP cruza el umbral, emite UNA sola alerta agrupada "high"
# con el número de intentos, y absorbe las líneas siguientes de esa IP para no
# repetir. Así el servidor ve el incidente, no cada evento suelto
# (pendientes #4 y #5 del README).
#
# Contamos SOLO la línea canónica de un intento SSH fallido: "Failed password ...
# from <IP>". sshd la emite UNA vez por intento, exista o no el usuario. Las otras
# líneas del MISMO intento no se cuentan, para no contar un intento dos o tres veces:
#   * "Invalid user X from <IP>"  (acompaña al Failed password de un usuario inexistente)
#   * "pam_unix(...): authentication failure; ... rhost=<IP>"  (de PAM; además trae
#     rhost= y no "from", así que ni siquiera da la IP por este patrón)
# Solo IPv4: los ataques de la demo son IPv4; para IPv6 habría que ampliar el regex.
INTENTO_FALLIDO = re.compile(r"Failed password\b.*\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b", re.I)


class RastreadorFuerzaBruta:
    """Agrupa los intentos de login fallidos por IP en una ventana deslizante.

    Lo usa solo el hilo principal (el bucle que lee el log), así que no necesita
    candado. Por cada IP guarda una cola con los instantes de sus últimos intentos
    fallidos; los que se salen de la ventana se descartan, de modo que `len(cola)`
    es siempre cuántos intentos lleva esa IP en los últimos `ventana` segundos.

    Usa la hora en que el agente LEE la línea (`time.time()`), que en el modo normal
    (tail -f, tiempo real) coincide con la del evento. Con `--from-start`, en cambio,
    todas las líneas viejas se leen casi a la vez y se cuentan como simultáneas; ese
    modo es solo para pruebas, no para vigilar en vivo.
    """

    def __init__(self, ventana_seg, umbral, reaviso_seg):
        self.ventana = ventana_seg        # ancho de la ventana de tiempo (s)
        self.umbral = umbral              # intentos para considerarlo fuerza bruta
        self.reaviso = reaviso_seg        # no repetir el aviso de una IP antes de esto (s)
        self.intentos = {}                # ip -> deque de timestamps (los recientes)
        self.ultimo_aviso = {}            # ip -> instante del último aviso emitido
        self._ultimo_barrido = 0.0        # para purgar IPs inactivas de vez en cuando

    def _purgar(self, ahora):
        """Olvida las IPs sin intentos dentro de la ventana, para que los
        diccionarios no crezcan sin límite en un agente que corre días enteros."""
        limite = ahora - self.ventana
        for ip in list(self.intentos):
            cola = self.intentos[ip]
            while cola and cola[0] < limite:
                cola.popleft()
            if not cola:
                del self.intentos[ip]
                self.ultimo_aviso.pop(ip, None)
        self._ultimo_barrido = ahora

    def registrar(self, line, ahora=None):
        """Procesa una línea del log y decide qué hacer con ella.

        Devuelve una tupla (suprimir, alerta):
          * (False, None)  -> no es un intento fallido con IP, o la IP aún no llega
                              al umbral: la línea sigue el flujo normal del agente.
          * (True, alerta) -> la IP acaba de cruzar el umbral: enviar esta alerta
                              agrupada en lugar de la línea suelta.
          * (True, None)   -> la IP ya está en racha y avisamos hace poco: se
                              absorbe la línea (no se manda nada) para no saturar.
        """
        if ahora is None:
            ahora = time.time()
        if ahora - self._ultimo_barrido >= self.ventana:
            self._purgar(ahora)            # limpieza periódica barata (1 vez por ventana)
        m = INTENTO_FALLIDO.search(line)
        if not m:
            return (False, None)
        ip = m.group(1)

        cola = self.intentos.setdefault(ip, deque())
        cola.append(ahora)
        limite = ahora - self.ventana
        while cola and cola[0] < limite:   # soltar los intentos que ya no cuentan
            cola.popleft()

        if len(cola) < self.umbral:        # todavía no parece ataque
            return (False, None)

        previo = self.ultimo_aviso.get(ip)
        if previo is not None and ahora - previo < self.reaviso:
            return (True, None)            # ya avisamos de esta IP hace poco
        self.ultimo_aviso[ip] = ahora
        alerta = {
            "severity": "high",
            "category": "fuerza bruta",
            "reason": (f"Fuerza bruta sostenida: {len(cola)} intentos fallidos "
                       f"desde {ip} en {int(ahora - cola[0])} s "
                       f"(umbral {self.umbral}/{self.ventana}s)"),
        }
        return (True, alerta)

# Catálogo de tipos de alerta del servidor (docs/protocolo.md, sección 4). Llega con
# la respuesta al latido y se guarda en disco para usarlo aunque el servidor no esté.
CATALOG_LOCK = threading.Lock()
CATALOG = {"version": None, "types": [], "rules": []}
# Categorías de eventos, no de líneas de log: el LLM no debe elegirlas.
EVENT_CATEGORIES = {"agente sin latido", "agente reconectado", "log manipulado"}


def apply_catalog(cat, source):
    """Compila los patrones del catálogo; uno inválido se omite sin tumbar al agente."""
    types = [t for t in cat.get("types", [])
             if isinstance(t, dict) and t.get("category") and t.get("severity") in SEV_LEVEL]
    rules = []
    for t in types:
        if t.get("pattern"):
            try:
                rules.append((re.compile(t["pattern"], re.I), t["severity"], t["category"]))
            except re.error as e:
                print(f"[catálogo] patrón inválido en '{t['category']}': {e}")
    with CATALOG_LOCK:
        CATALOG.update(version=cat.get("version"), types=types, rules=rules)
    print(f"[catálogo] versión {cat.get('version')} ({source}): "
          f"{len(types)} tipos, {len(rules)} con patrón")


def load_catalog_cache(cfg):
    path = Path(cfg["catalog_file"])
    if path.exists():
        try:
            apply_catalog(json.loads(path.read_text(encoding="utf-8")), "copia local")
        except (ValueError, OSError) as e:
            print(f"[catálogo] no se pudo leer {path}: {e}")


def save_catalog_cache(cfg, cat):
    path = Path(cfg["catalog_file"])
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cat, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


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
    cfg.setdefault("group_window", 30)  # segundos para agrupar alertas repetidas
    # Pasarle al LLM la lista de categorías del catálogo. En eval/ subió el recall
    # (1.0) pero dio 5 falsos positivos (sudo normal = "cuenta con privilegios
    # de root"): F1 de la cascada 0.889 contra 0.947 sin la lista.
    cfg.setdefault("llm_catalog", False)
    # Correlación de fuerza bruta por IP (RastreadorFuerzaBruta). El umbral por
    # defecto (5) coincide con el ESCALATE_COUNT del servidor.
    cfg.setdefault("brute_force_window", 60)      # ventana de tiempo (s)
    cfg.setdefault("brute_force_threshold", 5)    # intentos para considerarlo ataque
    cfg.setdefault("brute_force_reaviso", 60)     # no repetir el aviso de una IP antes de esto (s)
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
    catalog_file = Path(cfg.get("catalog_file", "catalog.json"))
    cfg["catalog_file"] = str(catalog_file if catalog_file.is_absolute() else base / catalog_file)
    for url in cfg["server_urls"]:
        if url.startswith("http://") and "localhost" not in url:
            print(f"AVISO: {url} usa http://; las alertas viajarán sin cifrar.")
    return cfg


def llm_instructions(cfg):
    """Prompt y esquema para el LLM. Con llm_catalog, la categoría sale del catálogo."""
    if not cfg.get("llm_catalog"):
        return SYSTEM_PROMPT, JSON_SCHEMA
    with CATALOG_LOCK:
        types = [t for t in CATALOG["types"] if t["category"] not in EVENT_CATEGORIES]
    if not types:
        return SYSTEM_PROMPT, JSON_SCHEMA
    lista = "\n".join(f"- {t['category']}: {t.get('description') or ''}".rstrip(": ")
                      for t in types)
    system = (f"{SYSTEM_PROMPT}\nEn category usa EXACTAMENTE uno de estos tipos; "
              f"\"otra\" si es anomalía pero ningún tipo aplica, \"rutina\" si no es anomalía:\n{lista}")
    schema = copy.deepcopy(JSON_SCHEMA)
    schema["properties"]["category"]["enum"] = [t["category"] for t in types] + ["otra", "rutina"]
    return system, schema


def analyze_with_ollama(cfg, line):
    system, schema = llm_instructions(cfg)
    r = requests.post(
        f"{cfg['ollama_url']}/api/chat",
        json={
            "model": cfg["model"],
            "stream": False,
            "format": schema,
            "options": {"temperature": 0},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": line},
            ],
        },
        timeout=60,
    )
    r.raise_for_status()
    return json.loads(r.json()["message"]["content"])


def analyze_mock(cfg, line):
    """Reglas fijas y patrones del catálogo. Si coinciden varias, gana la más grave
    (en empate, la del catálogo, que es lo que configuró el administrador)."""
    with CATALOG_LOCK:
        catalog_rules = CATALOG["rules"]
    best = None
    for rx, severity, category in catalog_rules + RULES:
        hit = rx.search(line)
        if hit and (best is None or SEV_LEVEL[severity] > SEV_LEVEL[best[0]]):
            best = (severity, category, hit.group(0))
    if best:
        severity, category, text = best
        return {
            "anomaly": True,
            "severity": severity,
            "category": category,
            "reason": f"Coincide con patrón sospechoso: {text}",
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


# Códigos 4xx que pueden resolverse solos: no se descarta la alerta, se reintenta.
# 401: reloj de la VM desfasado o clave en rotación; 408/429: tiempo agotado o saturación.
REINTENTABLES = (401, 408, 429)


def flush_spool(cfg):
    """Reenvía las alertas guardadas en disco mientras el servidor no estaba disponible.

    Mejoras sobre la versión anterior (cada una resuelve un fallo real):
      * Una línea dañada del spool ya no bloquea el reenvío: se aparta en
        <spool>.dañadas y se sigue con las demás.
      * Si el servidor no responde, se corta al primer fallo y se conserva el resto
        en su orden original. Antes se probaba cada alerta (con su tiempo de espera)
        y el candado quedaba tomado, frenando al hilo que lee el log.
      * Una alerta que el servidor rechaza de forma definitiva (400, 413, 422...) ya
        no bloquea la cola: se aparta en <spool>.rechazadas, con el código de
        respuesta, y se sigue con las demás. No se borra, para conservar la evidencia.
        Los errores que pueden pasar solos (401 por reloj desfasado o clave en
        rotación, 408, 429 y los 5xx) se reintentan: la alerta se conserva.
      * Tope de alertas guardadas (spool_max, 1000 por defecto): si se pasa, se
        descartan las más viejas, para que el archivo no crezca sin límite.
      * El archivo se reescribe de forma atómica (temporal + reemplazo), así un
        corte de luz a mitad de la escritura no pierde las alertas pendientes.
    """
    with SPOOL_LOCK:
        spool = Path(cfg["spool_file"])
        if not spool.exists():
            return
        pending, dañadas = [], []
        for linea in spool.read_text(encoding="utf-8", errors="replace").splitlines():
            if not linea.strip():
                continue
            try:
                alerta = json.loads(linea)
                if not isinstance(alerta, dict):
                    raise ValueError("no es un objeto JSON")
                pending.append(alerta)
            except ValueError:
                dañadas.append(linea)
        if dañadas:
            with open(str(spool) + ".dañadas", "a", encoding="utf-8") as f:
                f.write("".join(l + "\n" for l in dañadas))
            print(f"[spool] {len(dañadas)} líneas dañadas apartadas en {spool.name}.dañadas")
        tope = cfg.get("spool_max", 1000)
        if len(pending) > tope:
            print(f"[spool] más de {tope} alertas pendientes: se descartan las {len(pending) - tope} más viejas")
            pending = pending[-tope:]
        if not pending and not dañadas:
            return
        enviadas, apartadas = 0, 0
        restantes = list(pending)
        while restantes:
            try:
                send_alert(cfg, restantes[0])
                enviadas += 1
                restantes.pop(0)
            except requests.HTTPError as e:
                codigo = e.response.status_code if e.response is not None else None
                if codigo is not None and 400 <= codigo < 500 and codigo not in REINTENTABLES:
                    alerta = restantes.pop(0)
                    with open(str(spool) + ".rechazadas", "a", encoding="utf-8") as f:
                        f.write(json.dumps({"codigo": codigo, "alerta": alerta}, ensure_ascii=False) + "\n")
                    print(f"[spool] el servidor rechazó una alerta ({codigo}); apartada en {spool.name}.rechazadas")
                    apartadas += 1
                else:
                    break  # 401/408/429 o error 5xx: puede pasar solo, reintentar luego
            except requests.RequestException:
                break  # sin conexión: no vale la pena probar las demás ahora
        tmp = spool.with_suffix(spool.suffix + ".tmp")
        tmp.write_text("".join(json.dumps(a, ensure_ascii=False) + "\n" for a in restantes),
                       encoding="utf-8")
        tmp.replace(spool)
        if enviadas:
            print(f"[spool] {enviadas} alertas pendientes enviadas")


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
            with CATALOG_LOCK:
                version = CATALOG["version"]
            r = signed_post(cfg, "/api/heartbeat", {
                "host": host, "mode": mode, "model": cfg["model"],
                "log_file": cfg["log_file"], "sent_at": time.time(),
                "catalog_version": version,
            })
            cat = r.json().get("catalog")
            if isinstance(cat, dict):
                apply_catalog(cat, "servidor")
                save_catalog_cache(cfg, cat)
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




NIVELES = ["low", "medium", "high", "critical"]


class Agrupador:
    """Agrupa alertas repetidas antes de enviarlas al servidor.

    La primera alerta de cada tipo (categoría + severidad) se envía de inmediato,
    para no retrasar un aviso urgente. Las repetidas que lleguen dentro de la
    ventana no se envían una por una: se cuentan, y al cerrar la ventana se manda
    UNA sola alerta resumen ("se repitió N veces"). Con 5 o más repeticiones el
    resumen sube un nivel de severidad, igual que la regla de escalada del
    servidor (que ya no ve las alertas individuales).
    """

    def __init__(self, enviar, ventana=30, umbral_escalada=5):
        self.enviar = enviar
        self.ventana = ventana
        self.umbral = umbral_escalada
        self.grupos = {}
        self.lock = threading.Lock()
        threading.Thread(target=self._vigilar, daemon=True).start()

    def agregar(self, alerta):
        clave = (alerta["category"], alerta["severity"])
        with self.lock:
            g = self.grupos.get(clave)
            if g is not None:
                g["n"] += 1
                g["ultima"] = alerta
                return
            self.grupos[clave] = {"inicio": time.monotonic(), "n": 1, "ultima": alerta}
        self.enviar(alerta)  # la primera sale de inmediato

    def _resumen(self, g):
        u = dict(g["ultima"])
        sev = u["severity"]
        if g["n"] >= self.umbral and sev in NIVELES:
            sev = NIVELES[min(NIVELES.index(sev) + 1, len(NIVELES) - 1)]
        u["nonce"] = uuid.uuid4().hex
        u["severity"] = sev
        u["reason"] = f"{u['reason']} (se repitió {g['n']} veces en la ventana de {self.ventana} s)"
        return u

    def _cerrar_vencidos(self, todos=False):
        listos = []
        with self.lock:
            ahora = time.monotonic()
            for clave in list(self.grupos):
                g = self.grupos[clave]
                if todos or ahora - g["inicio"] >= self.ventana:
                    del self.grupos[clave]
                    if g["n"] > 1:
                        listos.append(g)
        for g in listos:
            self.enviar(self._resumen(g))

    def _vigilar(self):
        while True:
            time.sleep(1)
            self._cerrar_vencidos()

    def vaciar(self):
        """Envía ya los resúmenes pendientes (al cerrar el agente)."""
        self._cerrar_vencidos(todos=True)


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
    load_catalog_cache(cfg)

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


    agrupador = Agrupador(lambda a: deliver(cfg, a), ventana=cfg["group_window"])
    rastreador = RastreadorFuerzaBruta(
        cfg["brute_force_window"], cfg["brute_force_threshold"], cfg["brute_force_reaviso"])
    try:
        for line in follow(cfg["log_file"], cfg["poll_seconds"], args.from_start, alerta_manipulacion):
            if not line.strip() or ROUTINE.search(line):
                continue
            suprimir, agrupada = rastreador.registrar(line)
            if agrupada:
                print(f"[FUERZA BRUTA] {agrupada['reason']}")
                agrupador.agregar({
                    "nonce": uuid.uuid4().hex,
                    "host": host,
                    "event_time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "severity": agrupada["severity"],
                    "category": agrupada["category"],
                    "reason": agrupada["reason"],
                    "log_line": line,
                })
            if suprimir:
                continue
            try:
                verdict = analyze(cfg, line)
            except Exception as e:  # Ollama caído, JSON inválido, etc.
                print(f"[error de análisis] {e}")
                continue
            if verdict.get("anomaly"):
                agrupador.agregar({
                    "nonce": uuid.uuid4().hex,
                    "host": host,
                    "event_time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "severity": verdict["severity"],
                    "category": verdict["category"],
                    "reason": verdict["reason"],
                    "log_line": line,
                })


    finally:
        agrupador.vaciar()

if __name__ == "__main__":
    main()
