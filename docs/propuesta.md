# Propuesta del proyecto (publicada en el foro)

Texto que el equipo publicó en el foro de la materia. Corresponde a las secciones 1, 2.1 y 2.2 de la
plantilla del documento final (`docs/Plantilla_Proyecto_Integrador.docx`). Al final hay notas sobre lo
que la propuesta promete y el sistema todavía no cumple del todo.

---

## Agente Local Ligero de Detección de Anomalías en Logs con Ollama y Servidor Central de Alertas

**Área disciplinar:** Ciberseguridad → Inteligencia Artificial en Seguridad (Edge AI) → Detección de
Anomalías en Host → Monitoreo local de logs con LLMs cuantizados y centralización de alertas.

Tradicionalmente, enviar todos los registros de sistema a un servidor central satura la red, y subirlos
a una IA en la nube genera latencia y riesgos de privacidad de datos.

Al procesar los registros de auditoría directamente en los equipos finales mediante un modelo de
lenguaje ligero (ejecutado en la memoria gráfica local vía Ollama), el sistema logra una detección
semántica de comportamientos anómalos. La arquitectura cliente-servidor centraliza en tiempo real
únicamente las alertas estructuradas, garantizando el registro del incidente antes de que un atacante
pueda alterar los logs de la máquina local, optimizando al máximo los tiempos de respuesta y los
recursos de red.

### Antecedentes

El problema de la saturación de alertas y la trazabilidad de incidentes se vincula de manera directa
con los conocimientos de Sistemas Operativos (mediante la extracción e inspección de registros del
sistema como syslog o Event Viewer) y Seguridad en Redes (garantizando que la transmisión de la alerta
local hacia el servidor central no sea interceptada). Asimismo, el desarrollo de los agentes articula
competencias de Administración de Sistemas y programación en red, fundamentales para levantar la
comunicación (vía sockets o API REST) entre los agentes locales distribuidos y el servidor central,
logrando orquestar la telemetría sin depender de infraestructuras externas.

### Búsqueda exploratoria

#### 2.1 Framework PCC

| Elemento | Pregunta | Contenido del equipo |
|---|---|---|
| Población | ¿A quién afecta o quién usaría la solución? | Administradores de infraestructura de TI y encargados de laboratorios de cómputo universitarios. |
| Concepto | ¿Qué tipo de sistema se explora? | Sistema cliente-servidor con agentes de IA locales (LLMs cuantizados) para clasificación semántica y registro centralizado de logs anómalos. |
| Contexto | ¿Dónde o en qué ámbito aplica? | Infraestructura de red local institucional, específicamente en entornos de uso compartido como los laboratorios de la Facultad de Estadística e Informática (FEI) de la Universidad Veracruzana. |

#### 2.2 Cadena de búsqueda

Cadena utilizada en Google Académico:

```
("log anomaly detection" OR "host-based intrusion detection") AND ("large language models" OR "Ollama" OR "Edge AI") AND ("client-server" OR "REST API")
```

---

## Notas: propuesta vs. sistema actual (revisado el 11/12/2026)

### Lo que falta para completar la búsqueda exploratoria

- **2.3 Artículo de interés:** uno de los resultados de la cadena de búsqueda, con su tipo de documento.
- **2.4 Documentos que argumentan la problemática:** tres resultados que sustenten el problema.
- Las referencias se gestionan con **Zotero**, como pide el profe.

### Promesas que el sistema todavía no cumple del todo

Hay que resolverlas o matizarlas en el documento final.

1. **"Ejecutado en la memoria gráfica local".** En VirtualBox las VMs no usan la GPU de la laptop,
   así que el LLM corre en CPU: unos 3 s por línea según `eval/summary.md`. Opciones:
   - redactar "en GPU si existe, en CPU si no";
   - correr Ollama en la laptop anfitriona, que sí tiene GPU, y que el agente de la VM lo consulte
     por la red interna. El análisis sigue siendo local a esa laptop.
2. **"Event Viewer".** El agente solo lee archivos de texto (`/var/log/auth.log`). Todavía no hay
   fuente de eventos de Windows (`wevtutil` o `pywin32`). Si la VM de Windows Server participa en
   la defensa, esto hay que implementarlo.
3. **"Saturación de alertas".** El servidor escala las alertas repetidas (sube la criticidad), pero
   no las agrupa: 50 intentos de fuerza bruta siguen siendo 50 filas en el panel. Falta agruparlas
   en un solo incidente.
4. **"Vía sockets o API REST".** Se eligió API REST sobre HTTPS. La plantilla pide justificar las
   decisiones técnicas (*"por qué TCP y no UDP, por qué JSON"*), así que hay que explicar también
   por qué REST y no sockets directos (ver `docs/decisiones.md`).

### Lo que sí se cumple tal como se propuso

| Promesa | Cómo se cumple |
|---|---|
| Procesar los logs en el equipo final, no en la nube | Ollama en `localhost` dentro de cada equipo (`docs/decisiones.md` D-1, D-2) |
| Centralizar solo las alertas estructuradas | Solo viaja el JSON de la alerta, nunca el log completo (`docs/protocolo.md` §2.1) |
| En tiempo real | La alerta se envía en cuanto se detecta la línea |
| Registro antes de que el atacante altere los logs | Envío inmediato + spool en disco + latido que avisa si el agente se detiene (D-6, D-7) |
| Transmisión no interceptada | TLS con CA propia + firma HMAC por agente (D-4, D-5) |
| Sin depender de infraestructura externa | Todo corre en la red del laboratorio; el LLM es local |
