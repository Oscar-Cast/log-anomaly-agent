# Notas de la asesoría del proyecto

| Punto de la asesoría | Estado | Dónde quedó |
|---|---|---|
| Seguridad | ok (ya estaba) | TLS con CA propia + HMAC por agente: `README.md` → "Seguridad del canal"; `docs/decisiones.md` D-4, D-5 |
| Comunicación entre el cliente y el servidor: formatos de envío y recepción | hecho | `docs/protocolo.md` §2 (cabeceras, JSON de alerta y latido, respuestas y códigos de error) |
| El monitoreo | hecho | Latidos: `docs/protocolo.md` §6.3. Panel con agentes en línea y sin latido: `server/panel_gui.py`, pestaña Agentes |
| Mensajes de los clientes al servidor y respuestas del servidor a los clientes | hecho | El servidor ahora responde `alert_id`, la criticidad final y si se escaló; el agente lo muestra. `docs/protocolo.md` §2.1 |
| Toma de decisiones | hecho | Del proyecto: `docs/decisiones.md` (D-1 … D-12 + pendientes). Del servidor: piso por catálogo + escalado, `docs/protocolo.md` §3.2 |
| Muestreo de interfaz | hecho | `server/panel_gui.py` (tkinter + ttkbootstrap, como en la práctica de GUI del curso) |
| Realizar diagramas de secuencia | hecho | `docs/protocolo.md` §6: detección, spool, latidos, rechazo de ataques, panel y CRUD |
| Grado de criticidad | hecho | Escala de 4 niveles con colores y respuesta esperada: `docs/protocolo.md` §3.1 |
| Número o tipo de alerta (CRUDs) | hecho | CRUD del catálogo de tipos de alerta + estados de atención de cada alerta: `docs/protocolo.md` §3.3, §4 y §5; pestaña "Tipos de alerta" del panel |
| Almacenamiento y comunicación | hecho | SQLite (tablas `alerts`, `agents`, `alert_types`) + exportación CSV: `docs/decisiones.md` D-8 |

## Notas originales

- Seguridad: ok
- Comunicación entre el cliente y el servidor: formatos de envío y recepción entre los clientes y el servidor
- El monitoreo
- El envío de mensajes de los clientes al servidor y las respuestas del servidor a los clientes
- Toma de decisiones y muestreo de interfaz
- Realizar diagramas de secuencia
- Grado de criticidad
- Número o tipo de alerta (CRUDs)
- Almacenamiento y comunicación
