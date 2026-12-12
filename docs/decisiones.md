# Registro de decisiones del proyecto

Por qué el proyecto está construido como está. Cada decisión tiene el problema que resolvía, la opción
elegida, las alternativas que se descartaron y su costo. Cuando el equipo tome una decisión nueva, se
agrega aquí con el siguiente número. No se borran las viejas: si una cambia, se marca como *reemplazada
por D-n*.

Resumen:

| # | Decisión | Estado |
|---|---|---|
| D-1 | El análisis de logs ocurre en cada equipo (Edge AI); solo viajan alertas | Vigente |
| D-2 | LLM pequeño y cuantizado con Ollama, salida JSON estructurada | Vigente |
| D-3 | Cascada: reglas primero, LLM solo para lo desconocido; modelo `qwen2.5:3b` | Vigente |
| D-4 | HTTPS con una CA propia del proyecto | Vigente |
| D-5 | Firma HMAC por agente + timestamp + nonce | Vigente |
| D-6 | Envío inmediato y spool en disco | Vigente |
| D-7 | Latido periódico; el servidor alerta si un agente calla | Vigente |
| D-8 | SQLite en el servidor; CSV solo para exportar | Vigente |
| D-9 | Las alertas no se editan ni se borran; tienen un estado de atención | Vigente |
| D-10 | Escala de criticidad de 4 niveles; el servidor decide la final | Vigente |
| D-11 | Interfaz de escritorio con tkinter + ttkbootstrap | Vigente |
| D-12 | Laboratorio: 3 laptops, hotspot y VMs en modo puente | Vigente |

---

## D-1. El análisis ocurre en cada equipo; solo viajan alertas

- **Problema.** Enviar todos los logs a un servidor central satura la red y el servidor, expone
  información sensible en tránsito y crea un único punto que, si cae, deja a todos sin análisis.
- **Decisión.** Cada equipo corre su propio agente con un LLM local. Al servidor solo llegan las
  alertas, unos cientos de bytes en JSON, nunca el log completo.
- **Alternativas descartadas.** SIEM centralizado con todos los logs (es lo que la propuesta critica);
  LLM en la nube (los logs saldrían de la red del laboratorio).
- **Costo.** Cada equipo necesita RAM/CPU para el modelo (~2–3 GB con un modelo de 3B). El servidor
  no puede reanalizar un log que nunca recibió: solo ve la línea que disparó la alerta.

## D-2. LLM pequeño y cuantizado con Ollama, salida JSON estructurada

- **Problema.** Un equipo de laboratorio no puede correr un modelo grande, y la respuesta en texto libre
  de un LLM no se puede procesar de forma confiable.
- **Decisión.** Ollama con modelos de ~3B parámetros cuantizados, usando el parámetro `format` con un
  JSON Schema: el modelo está obligado a responder `{reason, category, anomaly, severity}`.
- **Hallazgo importante.** El orden de los campos en el esquema importa. Con `anomaly` primero,
  `llama3.2:3b` decidía antes de razonar y respondía `false` siempre (F1 = 0.0, `eval/run1_anomaly_primero`).
  Con `reason` primero, subió a F1 = 0.519 (`eval/run2_reason_primero`).
- **Costo.** El modelo tarda unos 3 s por línea en CPU, así que no puede analizar todas las líneas (ver D-3).

## D-3. Cascada: reglas primero, LLM solo para lo desconocido

- **Problema.** Las reglas regex son instantáneas pero solo reconocen lo que alguien previó. El LLM
  generaliza, pero es lento y a veces se equivoca.
- **Decisión.** Modo `cascade` por defecto: un prefiltro descarta lo rutinario (CRON, systemd), luego
  se aplican las reglas, y solo lo que ninguna regla reconoce va al LLM. Modelo: `qwen2.5:3b`.
- **Evidencia** (`eval/summary.md`, 40 líneas etiquetadas):

  | Modo | Precisión | Recall | F1 | Latencia media |
  |---|---|---|---|---|
  | Solo reglas | 1.00 | 0.70 | 0.824 | ~0 s |
  | Solo `llama3.2:3b` | 1.00 | 0.35 | 0.519 | 3.23 s |
  | Solo `qwen2.5:3b` | 1.00 | 0.80 | 0.889 | 3.19 s |
  | **Reglas + `qwen2.5:3b`** | **1.00** | **0.90** | **0.947** | **2.05 s** |

- **Ventaja adicional.** Si Ollama se cae, los ataques conocidos siguen generando alertas.
- **Costo.** El dataset es pequeño (40 líneas); falta validar con logs reales del laboratorio.

## D-4. HTTPS con una CA propia del proyecto

- **Problema.** En el hotspot cualquiera puede escuchar el tráfico, y la IP del servidor cambia cada
  vez que se conecta, lo que invalida un certificado normal.
- **Decisión.** `manage.py init-ca` crea una CA del proyecto, y los agentes solo confían en ella
  (`ca.crt`). Cuando la IP cambia, `manage.py server-cert` emite un certificado nuevo sin tocar las VMs.
- **Alternativas descartadas.** HTTP plano (alertas legibles en la red); certificado autofirmado
  sin CA (habría que recopiarlo a cada VM con cada cambio de IP); `verify=False` (acepta un servidor falso).
- **Costo.** Hay que proteger `ca.key`: quien la tenga puede hacerse pasar por el servidor.

## D-5. Firma HMAC por agente + timestamp + nonce

- **Problema.** TLS cifra el canal, pero no impide que alguien de la red (la Kali) envíe alertas
  falsas o reenvíe alertas capturadas.
- **Decisión.** Cada agente tiene su propia clave secreta y firma `timestamp.cuerpo` con HMAC-SHA256.
  El servidor rechaza timestamps con más de ±5 min de diferencia y no guarda dos veces el mismo `nonce`.
  En los latidos exige además timestamps crecientes.
- **Alternativas descartadas.** Una clave compartida por todos (si roban una VM, se puede suplantar a
  cualquier agente); certificados de cliente (mTLS), más robustos pero más complejos de repartir en el laboratorio.
- **Costo.** Los relojes de las VMs deben estar sincronizados.

## D-6. Envío inmediato y spool en disco

- **Problema.** Un atacante con acceso al equipo borra los logs para ocultar lo que hizo (`rm -rf /var/log`).
- **Decisión.** La alerta se envía en cuanto se detecta, línea por línea, sin esperar lotes. Si no hay
  red, queda en `spool.jsonl` y se reenvía con el siguiente latido.
- **Costo.** Si el atacante borra el spool antes de que vuelva la red, esas alertas se pierden. El
  latido (D-7) cubre parte de ese hueco.

## D-7. Latido periódico; el servidor alerta si un agente calla

- **Problema.** Que no lleguen alertas no significa que todo esté bien: el agente pudo haber sido detenido.
- **Decisión.** Latido firmado cada 30 s. Tras 90 s sin latido, el servidor registra una alerta *high*
  "agente sin latido", y al volver, una alerta "agente reconectado" con el tiempo en silencio.
- **Costo.** Una VM apagada a propósito también genera una alerta (falso positivo esperado). Se marca
  como "falso positivo" en el panel.

## D-8. SQLite en el servidor; CSV solo para exportar

- **Problema.** El servidor necesita guardar alertas de forma persistente, con varios agentes
  escribiendo a la vez.
- **Decisión.** SQLite, porque viene con Python, no requiere instalar nada, hace transacciones y
  maneja la concurrencia. El panel exporta a CSV (`csv.DictWriter`) para el reporte y para abrirlo en Excel.
- **Alternativas descartadas.** CSV como almacenamiento principal: como dice la práctica de CSV del
  curso, CSV "no sustituye una base de datos con control de concurrencia y transacciones", y aquí
  escriben varios agentes y el monitor de latidos al mismo tiempo. PostgreSQL/MySQL: demasiado para un laboratorio.
- **Costo.** Un solo archivo en una sola laptop: si se pierde la laptop, se pierden las alertas. Hay que
  respaldar `alerts.db`.

## D-9. Las alertas no se editan ni se borran; tienen un estado de atención

- **Problema.** La asesoría pidió CRUD. Pero una alerta es evidencia de un incidente: si se pudiera editar
  o borrar, un atacante con acceso al panel podría limpiar su rastro, igual que con los logs.
- **Decisión.** El CRUD completo es sobre el **catálogo de tipos de alerta**. Sobre las alertas solo se
  permite cambiar el estado (`nueva → en revisión → resuelta / falso positivo`) y agregar notas.
- **Costo.** Las alertas de prueba no se pueden borrar desde el panel; se marcan como "falso positivo"
  o se usa una base de datos aparte para las pruebas (`ALERTS_DB`).

## D-10. Escala de criticidad de 4 niveles; el servidor decide la final

- **Problema.** El agente ve una sola línea. No sabe si es la primera o la número 50 de un ataque,
  y el LLM puede subestimar un evento grave.
- **Decisión.** Escala `low / medium / high / critical`, la que ya usaban el agente y el esquema del LLM.
  El servidor aplica un piso por tipo de alerta (catálogo) y sube un nivel cuando hay 5 alertas iguales
  del mismo equipo en 2 min. La criticidad que propuso el agente se conserva en `agent_severity`
  (detalles en `docs/protocolo.md`, sección 3).
- **Costo.** Los umbrales (5 alertas, 120 s) son una primera estimación; se ajustan con
  `ESCALATE_COUNT` y `ESCALATE_WINDOW` después de las pruebas con la Kali.

## D-11. Interfaz de escritorio con tkinter + ttkbootstrap

- **Problema.** Hasta ahora las alertas solo se veían con `requests.get(...)` en la terminal.
- **Decisión.** `server/panel_gui.py`: una aplicación de escritorio con las herramientas vistas en el
  curso (ttkbootstrap, `Treeview`, formularios con `Entry`/`Text`). Corre en la laptop del servidor y
  consume la misma API HTTPS. Las peticiones van en un hilo aparte para que la ventana no se congele.
- **Alternativas descartadas.** Panel web: exige HTML/JS y abre otra superficie de ataque en el hotspot.
  Solo consola: no permite ver de un vistazo el estado de los agentes ni atender alertas.
- **Costo.** Solo funciona donde haya entorno gráfico y Python. Desde otra máquina necesita `ADMIN_TOKEN`.

## D-12. Laboratorio: 3 laptops, hotspot y VMs en modo puente

- **Problema.** Hace falta una red aislada donde atacar con Kali sin afectar la red de la universidad.
- **Decisión.** Tres laptops conectadas a un hotspot. Una hace de servidor central y las VMs (Debian 13,
  Windows Server 2022) usan adaptador puente para tener IP en la misma red. La Kali corre en otra laptop.
- **Costo.** La IP del servidor cambia en cada sesión (resuelto con D-4) y la RAM limita cuántas VMs
  con LLM corren a la vez.

---

## Decisiones pendientes (para discutir en equipo)

1. **Windows Server:** ¿leer el Visor de eventos (`wevtutil` / `pywin32`) o exportar a archivo y usar el agente tal cual?
2. **Contexto por ventana:** ¿mandar al LLM ventanas de N líneas o agrupar por IP? Mejoraría la detección de
   fuerza bruta, pero aumenta la latencia.
3. **Umbrales de escalado:** confirmar 5 alertas / 120 s con los ataques reales de la Kali.
4. **Respaldo de `alerts.db`:** ¿copia automática al terminar cada sesión?
5. **Rate limiting** en el servidor, para que un agente comprometido no lo inunde.
