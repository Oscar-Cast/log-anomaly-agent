# Protocolo de comunicación agente ↔ servidor

Este documento describe cómo se comunican los agentes (uno por equipo) con el servidor central:
qué mensajes envían, qué responde el servidor, cómo se decide la criticidad de una alerta, y
los diagramas de secuencia de cada caso. Los diagramas están en Mermaid; GitHub los dibuja solo.

## 1. Vista general

| Elemento | Detalle |
|---|---|
| Transporte | HTTPS (TLS) al puerto 8443 del servidor. Los agentes solo confían en `ca.crt`, la CA del proyecto. |
| Formato | JSON en UTF-8, un objeto por petición, de 64 KB como máximo. |
| Autenticación de agentes | HMAC-SHA256 con una clave secreta por agente (`manage.py add-agent`). |
| Autenticación del panel | Conexión desde la propia laptop del servidor, o cabecera `X-Admin-Token`. |
| Almacenamiento | SQLite (`server/alerts.db`): tablas `alerts`, `agents` y `alert_types`. |

Hay tres actores:

- **Agente** (`agent/agent.py`): corre en cada VM, analiza el log con reglas + LLM local y envía alertas y latidos.
- **Servidor central** (`server/server.py`): verifica, decide la criticidad final, guarda y vigila los latidos.
- **Panel** (`server/panel_gui.py`): interfaz de escritorio del administrador; consulta y administra.

## 2. Mensajes del agente al servidor

Todas las peticiones de un agente llevan estas cabeceras:

| Cabecera | Contenido |
|---|---|
| `X-Agent-Id` | Identificador del agente, p. ej. `deb-oscar` |
| `X-Timestamp` | Hora del agente en segundos Unix (`time.time()`), p. ej. `1765500000.123` |
| `X-Signature` | `HMAC-SHA256(secreto, timestamp + "." + cuerpo)` en hexadecimal |

El servidor rechaza la petición si el agente no está registrado, si el reloj difiere más de 5 min
(posible *replay*), si la firma no coincide o si el cuerpo pasa de 64 KB.

### 2.1 Alerta — `POST /api/alerts`

Se envía en cuanto el agente detecta una anomalía en una línea de log.

```json
{
  "nonce": "9f1c2b7e4a4d4c0e8f3a6b2d1e0c9a87",
  "host": "debian-lab",
  "event_time": "2026-12-11T22:17:54-0600",
  "severity": "high",
  "category": "escalada de privilegios",
  "reason": "Coincide con patrón sospechoso: sudo: alumno : user NOT in sudoers",
  "log_line": "Dec 11 22:17:54 debian sudo: alumno : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/bash"
}
```

| Campo | Obligatorio | Descripción |
|---|---|---|
| `nonce` | sí | Identificador único de la alerta. Si llega repetido, el servidor no la duplica. |
| `severity` | sí | Criticidad propuesta por el agente: `low`, `medium`, `high` o `critical`. |
| `category` | sí | Tipo de anomalía (ver el catálogo, sección 4). |
| `reason` | sí | Explicación del agente: la regla que coincidió o el razonamiento del LLM. |
| `host`, `event_time`, `log_line` | no | Equipo, hora local del evento y línea original. |

**Respuestas del servidor**

| Código | Cuerpo | Significado |
|---|---|---|
| `201` | `{"status":"stored","alert_id":42,"severity":"critical","escalated":true}` | Guardada. `severity` es la criticidad **final** que decidió el servidor (sección 3). |
| `201` | `{"status":"duplicate"}` | Ese `nonce` ya existía (reintento del agente o *replay*): no se guarda de nuevo. |
| `401` | `{"detail":"firma inválida"}` | Agente desconocido, firma incorrecta o reloj desfasado. |
| `413` | `{"detail":"cuerpo demasiado grande"}` | Más de 64 KB. |
| `422` | `{"detail":"severity debe ser una de [...]"}` | Falta un campo obligatorio o tiene un valor no válido. |

Si no hay red o el servidor responde con error, el agente guarda la alerta en su **spool** (`spool.jsonl`)
y la reenvía después con el mismo `nonce`, así que nunca se duplica.

El agente puede conocer varias direcciones del servidor (`server_urls`: la de la LAN y la de
Tailscale). Usa la última que respondió; si **no logra conectarse** (conexión rechazada, sin ruta,
tiempo de conexión agotado o certificado que no incluye esa IP), prueba la siguiente antes de
recurrir al spool. Ver [`redes.md`](redes.md).

### 2.2 Latido — `POST /api/heartbeat`

Cada agente lo envía cada `heartbeat_seconds` (30 s por defecto).

```json
{
  "host": "debian-lab",
  "mode": "cascade",
  "model": "qwen2.5:3b",
  "log_file": "/var/log/auth.log",
  "sent_at": 1765500000.123,
  "catalog_version": "79d0afe502492138"
}
```

`catalog_version` es la versión del catálogo que tiene el agente (`null` si no tiene ninguno). La
respuesta trae el catálogo completo **solo si la versión cambió**; si no, son ~90 bytes. Ver la sección 4.1.

| Código | Cuerpo | Significado |
|---|---|---|
| `200` | `{"status":"ok","server_time":1765500000.456,"catalog_version":"0d50...","catalog":{...}}` | Latido aceptado. Con `server_time`, el agente puede comparar relojes. `catalog` solo aparece si el agente tenía otra versión. |
| `409` | `{"detail":"latido repetido o fuera de orden"}` | El timestamp no es mayor que el del último latido: posible *replay* de un latido viejo para ocultar un agente detenido. |
| `401` / `413` | igual que en las alertas | |

## 3. Criticidad y toma de decisiones del servidor

### 3.1 Escala de criticidad

| Nivel | Valor | Color en el panel | Ejemplos | Qué se espera del administrador |
|---|---|---|---|---|
| 1 | `low` | gris | Evento raro pero probablemente inofensivo | Revisar cuando haya tiempo |
| 2 | `medium` | azul | Intentos fallidos de contraseña, permisos 777 | Revisar en el día |
| 3 | `high` | naranja | `sudo` no autorizado, alta de usuarios, agente sin latido | Revisar en cuanto se vea |
| 4 | `critical` | rojo | Borrado de logs, shell remota, cuenta con UID 0 | Atender de inmediato |

### 3.2 Cómo se decide la criticidad final

El agente propone una criticidad, pero quien decide es el servidor, porque tiene dos cosas que el
agente no tiene: el catálogo del administrador y la vista de todas las alertas anteriores.

1. **Piso del catálogo.** Si la categoría de la alerta está en el catálogo de tipos de alerta, la
   criticidad final es al menos la del catálogo. Así, si el LLM subestima un borrado de logs y lo
   marca como `low`, se registra igualmente como `critical`.
2. **Escalado por repetición.** Si el mismo agente envía `ESCALATE_COUNT` alertas (5 por defecto) de la misma
   categoría en `ESCALATE_WINDOW` segundos (120 por defecto), contando la actual, la criticidad sube un nivel.
   Cinco intentos fallidos en dos minutos ya no son un error de tecleo, sino fuerza bruta en curso.
   La alerta queda marcada como `escalated` y su motivo lo indica.

La criticidad que propuso el agente se conserva en el campo `agent_severity`. Así se puede comparar
lo que dijo el agente con lo que decidió el servidor, y sirve como evidencia para evaluar el modelo.

### 3.3 Estados de una alerta

Una alerta guardada **no se edita ni se borra**: es evidencia. Lo único que cambia es su estado de atención:

```mermaid
stateDiagram-v2
    [*] --> nueva: el servidor la registra
    nueva --> en_revision: el admin la toma
    en_revision --> resuelta: era real y se atendió
    en_revision --> falso_positivo: no era un ataque
    nueva --> falso_positivo
    resuelta --> en_revision: se reabre
    falso_positivo --> en_revision: se reabre
```

(En la base de datos los valores son `nueva`, `en revisión`, `resuelta` y `falso positivo`.)

## 4. Catálogo de tipos de alerta (CRUD)

El administrador mantiene el catálogo desde la pestaña **Tipos de alerta** del panel. Cada tipo tiene
una categoría única (no distingue mayúsculas), una criticidad mínima y una descripción. El servidor lo
crea con las categorías de las reglas del agente y las del propio servidor:

| Categoría | Criticidad mínima |
|---|---|
| borrado de logs | critical |
| shell remota | critical |
| cuenta con privilegios de root | critical |
| permisos en archivo sensible | critical |
| escalada de privilegios | high |
| cambio de cuentas | high |
| agente sin latido | high |
| permisos inseguros | medium |
| fuerza bruta | medium |
| agente reconectado | medium |

Si se borra un tipo del catálogo, las alertas ya registradas con esa categoría se conservan; solo dejan
de recibir el piso de criticidad.

### 4.1 Reparto del catálogo a los agentes

Cada tipo puede llevar un **patrón** (expresión regular, opcional). Así el administrador puede enseñar a
los agentes a detectar algo nuevo sin tocar su código ni reinstalarlos:

```json
"catalog": {
  "version": "0d5009fb8a9b4553",
  "types": [
    {"category": "descarga sospechosa", "severity": "critical",
     "description": "Descarga y ejecución de scripts.", "pattern": "wget\\s+http|curl\\s+.*\\|\\s*sh"},
    {"category": "fuerza bruta", "severity": "medium",
     "description": "Intentos de acceso fallidos.", "pattern": null}
  ]
}
```

- **Versión.** Son los primeros 16 caracteres del SHA-256 del catálogo. Cambia con cualquier alta, edición
  o baja. El agente la manda en cada latido y el servidor solo reenvía el catálogo si no coincide, así que
  un cambio llega a todos los agentes en un latido (30 s) o menos.
- **En el agente.** Los patrones se aplican junto con las reglas fijas, antes del LLM. Si una línea
  coincide con varios, gana el más grave, y en empate el del catálogo.
- **LLM (opcional, `"llm_catalog": true`).** El LLM recibe la lista de categorías con sus descripciones
  y debe elegir una, `otra` (anomalía sin tipo) o `rutina`. Quedan fuera las categorías de eventos:
  `agente sin latido`, `agente reconectado` y `log manipulado`. Está **desactivado por defecto**,
  porque en `eval/run4_categorias_catalogo/` dio 5 falsos positivos (ver `decisiones.md`, D-13).
- **Sin servidor.** El agente guarda el catálogo en `catalog.json`, junto a su config. Si arranca
  sin red, usa esa copia.
- **Validación.** El servidor rechaza con `422` un patrón que no compila, que pasa de 300 caracteres o
  que coincide con una línea vacía (como `a*`), porque marcaría todo el log.
- **Autenticidad.** El catálogo llega en la respuesta al latido, por TLS y verificado con la CA del
  proyecto, así que nadie en la red puede inyectarle patrones al agente.

```mermaid
sequenceDiagram
    participant P as Panel (admin)
    participant S as Servidor
    participant A as Agente
    P->>S: PUT /api/alert-types/7 {pattern: "wget\s+http|scp\s"}
    S-->>P: 200 (la versión del catálogo cambia)
    A->>S: POST /api/heartbeat {catalog_version: "79d0..."}
    S-->>A: 200 {catalog_version: "0d50...", catalog: {...}}
    Note over A: compila los patrones y<br/>guarda catalog.json
    A->>S: POST /api/heartbeat {catalog_version: "0d50..."}
    S-->>A: 200 {catalog_version: "0d50..."} (sin catálogo)
    Note over A: llega "scp loot.tar evil@..."
    A->>S: POST /api/alerts {category: "descarga sospechosa", severity: "critical"}
```

## 5. Endpoints de administración (panel)

Solo responden si la conexión viene de la laptop del servidor o con `X-Admin-Token`. Si no, responden `403`.

| Operación | Método y ruta | Cuerpo | Respuesta |
|---|---|---|---|
| Listar alertas | `GET /api/alerts?limit=50&severity=high&status=nueva` | — | lista de alertas, la más reciente primero |
| Cambiar estado | `PATCH /api/alerts/{id}` | `{"status":"resuelta","notes":"..."}` | la alerta actualizada; `404` / `422` |
| Listar agentes | `GET /api/agents` | — | estado, IP y último latido de cada agente |
| Valores válidos | `GET /api/meta` | — | criticidades, estados y parámetros de escalado |
| Crear tipo (C) | `POST /api/alert-types` | `{"category","severity","description","pattern"}` (`pattern` opcional) | `201`; `409` si ya existe; `422` si es inválido |
| Leer tipos (R) | `GET /api/alert-types` | — | catálogo completo |
| Actualizar tipo (U) | `PUT /api/alert-types/{id}` | igual que crear | tipo actualizado; `404` / `409` / `422` |
| Eliminar tipo (D) | `DELETE /api/alert-types/{id}` | — | `{"status":"deleted"}`; `404` |

## 6. Diagramas de secuencia

### 6.1 Detección y envío de una alerta (caso normal)

```mermaid
sequenceDiagram
    autonumber
    participant L as auth.log
    participant A as Agente
    participant O as Ollama (LLM local)
    participant S as Servidor central
    participant DB as SQLite

    L->>A: nueva línea (tail -f)
    A->>A: prefiltro: ¿rutina? (CRON, systemd...)
    A->>A: reglas regex (cascada)
    alt ninguna regla coincide
        A->>O: POST /api/chat (línea + JSON Schema)
        O-->>A: {reason, category, anomaly, severity}
    end
    opt anomaly = true
        A->>A: arma la alerta + nonce, firma HMAC
        A->>S: POST /api/alerts (HTTPS, X-Agent-Id, X-Timestamp, X-Signature)
        S->>S: verifica agente, reloj ±5 min, tamaño, firma y campos
        S->>DB: consulta catálogo y alertas recientes
        S->>S: decide la criticidad final (piso + escalado)
        S->>DB: INSERT alerta (status = nueva)
        S-->>A: 201 {alert_id, severity, escalated}
        A->>A: muestra en consola si el servidor subió la criticidad
    end
```

### 6.2 Servidor no disponible: spool y reenvío

```mermaid
sequenceDiagram
    autonumber
    participant A as Agente
    participant F as spool.jsonl
    participant S as Servidor central

    A->>S: POST /api/alerts
    S--xA: sin respuesta (red caída / servidor apagado)
    A->>F: guarda la alerta (mismo nonce)
    Note over A,S: el atacante podría borrar el log local,<br/>pero la alerta ya está en el spool
    loop cada 30 s
        A->>S: POST /api/heartbeat
        S--xA: sin respuesta
    end
    A->>S: POST /api/heartbeat
    S-->>A: 200 ok
    A->>F: lee las alertas pendientes
    A->>S: POST /api/alerts (las del spool, con su nonce original)
    S-->>A: 201 stored (o duplicate si ya había llegado)
    A->>F: deja solo las que fallaron
```

### 6.3 Monitoreo de latidos: agente detenido y reconexión

```mermaid
sequenceDiagram
    autonumber
    participant A as Agente
    participant S as Servidor central
    participant M as Monitor de latidos (en el servidor)
    participant DB as SQLite

    loop cada 30 s
        A->>S: POST /api/heartbeat (firmado)
        S->>S: timestamp > último? (anti-replay)
        S->>DB: agents.status = online, last_seen = ahora
        S-->>A: 200 {server_time}
    end
    Note over A: un atacante detiene el agente<br/>o apaga la VM
    loop cada 10 s
        M->>DB: agentes online con last_seen > 90 s
    end
    M->>DB: status = offline
    M->>DB: INSERT alerta "agente sin latido" (high)
    Note over A: el agente vuelve
    A->>S: POST /api/heartbeat
    S->>DB: status = online
    S->>DB: INSERT alerta "agente reconectado" (medium, con el tiempo en silencio)
    S-->>A: 200
```

### 6.4 Rechazo de una alerta falsa o reenviada

```mermaid
sequenceDiagram
    autonumber
    participant K as Atacante (Kali)
    participant S as Servidor central

    K->>S: POST /api/alerts con X-Agent-Id robado, firma inventada
    S->>S: HMAC(secreto real, ts.cuerpo) ≠ firma
    S-->>K: 401 firma inválida
    Note over S: se registra en consola: [rechazado] agente, IP, motivo
    K->>S: reenvía una alerta legítima capturada hace 10 min
    S-->>K: 401 timestamp fuera de rango
    K->>S: reenvía una alerta capturada hace 1 min (firma válida)
    S-->>K: 201 duplicate (el nonce ya existe: no se guarda dos veces)
    K->>S: GET /api/alerts (quiere ver qué se detectó)
    S-->>K: 403 lectura solo desde el servidor o con X-Admin-Token
```

### 6.5 Administrador atiende una alerta desde el panel

```mermaid
sequenceDiagram
    autonumber
    actor U as Administrador
    participant P as Panel (panel_gui.py)
    participant S as Servidor central
    participant DB as SQLite

    loop cada 5 s (en un hilo aparte, la ventana no se congela)
        P->>S: GET /api/alerts, GET /api/agents
        S->>DB: SELECT
        S-->>P: listas JSON
        P->>P: actualiza las tablas (colores por criticidad)
    end
    U->>P: selecciona la alerta 42
    P->>P: muestra la línea de log y el motivo
    U->>P: estado = "en revisión", notas, Guardar estado
    P->>S: PATCH /api/alerts/42 {status, notes}
    S->>S: valida el estado
    S->>DB: UPDATE status, notes, updated_at
    S-->>P: 200 alerta actualizada
    U->>P: Exportar CSV
    P->>P: csv.DictWriter: alertas_YYYYMMDD_HHMM.csv
```

### 6.6 CRUD del catálogo de tipos de alerta

```mermaid
sequenceDiagram
    autonumber
    actor U as Administrador
    participant P as Panel
    participant S as Servidor central
    participant DB as SQLite

    U->>P: llena categoría, criticidad, descripción y pulsa Agregar
    P->>P: valida campos no vacíos
    P->>S: POST /api/alert-types
    alt categoría nueva
        S->>DB: INSERT alert_types
        S-->>P: 201
    else ya existe
        S-->>P: 409 ya existe un tipo con esa categoría
        P->>U: mensaje de error
    end
    U->>P: selecciona un tipo, cambia la criticidad, Actualizar
    P->>S: PUT /api/alert-types/{id}
    S->>DB: UPDATE
    S-->>P: 200
    Note over S: las alertas nuevas de esa categoría<br/>usan la criticidad nueva como piso
    U->>P: selecciona un tipo, Eliminar, confirma
    P->>S: DELETE /api/alert-types/{id}
    S->>DB: DELETE (las alertas viejas se conservan)
    S-->>P: 200
```
