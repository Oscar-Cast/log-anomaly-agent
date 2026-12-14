# Pendientes del equipo

Recordatorios para quien retome el trabajo. Cuando terminen algo, márquenlo como hecho o bórrenlo en un commit.

## 1. Conexiones por Tailscale y por LAN (punto de acceso)

Hay que poder conectar los agentes con el servidor de dos maneras:

- **Tailscale:** para hacer pruebas a distancia, sin estar juntos.
- **LAN con un punto de acceso:** para la defensa del proyecto.

Los clientes son las **VMs de cada laptop** (Debian y Windows Server) y el atacante es la **Kali en la laptop de Abdel**.

Lo que ya se sabe que falta (revisado el 11/12/2026):

1. **Firewall del servidor.** La regla del README usa `-RemoteAddress LocalSubnet`, que **bloquea Tailscale**: ese tráfico llega desde la red `100.64.0.0/10`. Hay que agregar una regla para esa red (PowerShell como administrador):
   ```powershell
   New-NetFirewallRule -DisplayName "Log anomaly server 8443 (Tailscale)" -Direction Inbound -Protocol TCP `
     -LocalPort 8443 -RemoteAddress 100.64.0.0/10 -Profile Any -Action Allow
   ```
2. **Certificado.** Hay que iniciar sesión en Tailscale *antes* de correr `python manage.py server-cert`, para que el certificado incluya la IP `100.x.x.x` del servidor. Si no, los agentes rechazan la conexión. Esa IP no cambia, a diferencia de la del hotspot. Otra opción es agregarla a mano: `python manage.py server-cert --ip 100.x.x.x`.
3. **VMs.** Una VM con adaptador puente no está dentro de la red de Tailscale de su laptop. Hay dos opciones:
   - instalar Tailscale en cada VM, que es lo más simple;
   - que la laptop haga de *subnet router* para sus VMs.
4. ~~**Un solo `server_url` en el agente.**~~ **Hecho (13/12/2026):** el agente acepta `server_urls` (LAN y Tailscale) y cambia solo a la que responda. Ver [`redes.md`](redes.md). Falta: iniciar sesión en Tailscale en el servidor y en las VMs, crear la regla de firewall de Tailscale y reenviar los paquetes con el `server_urls` nuevo.
5. **Punto de acceso en la defensa.** Muchos puntos de acceso públicos o de la universidad aíslan a los clientes entre sí, y entonces los equipos no se ven. Lo seguro es llevar un router o AP propio, o usar el hotspot de una laptop.

## 2. Lo que pide la plantilla del documento final

Están en `docs/Plantilla_Proyecto_Integrador.docx` (Word, con citas de Zotero) y `docs/Plantilla_Proyecto_Integrador (1).tex` (LaTeX para Overleaf). Lo que hay que hacer **desde ya**:

- **Commits propios de cada integrante.** La sección 6.1 pide que *cada integrante implemente 3 funciones con los temas vistos en clase* y que *la autoría se respalde con los commits de Git*. Hoy los 5 commits del repositorio son de una sola cuenta (Oscar-Cast). Fati y Abdel deben hacer commits con su propia cuenta de GitHub. Revisen su configuración con `git config user.name` y `git config user.email`.
- **La interfaz gráfica no se evalúa.** Dice: *"Programas y algoritmos a nivel de servicios. La interfaz gráfica es opcional y no se evalúa."* El panel ayuda en la demostración, pero la nota sale del servidor, el agente y el protocolo.
- **Pruebas obligatorias en la tabla de evaluación:**
  - **Concurrencia:** 3 o más clientes simultáneos. Son las VMs de las tres laptops conectadas a la vez. **Primera evidencia (13/12/2026):** 3 agentes en línea a la vez y una ráfaga de 22 alertas sin perder latidos: `evidencias/evid_concurrencia_3-agentes_2026-12-13.txt`. Falta repetirla con ataques simultáneos a las tres VMs.
  - **Tolerancia a fallos:** desconectar un cliente a mitad de una operación. Se cubre con el spool y el latido.
  - Cada prueba necesita **evidencia fechada** (capturas o salidas de terminal).
- ~~**Justificación técnica:** explicar *por qué TCP y no UDP, por qué JSON*, etc.~~ **Hecho (13/12/2026):** `decisiones.md`, D-14.
- **Material de diseño que pide y ya existe:** el protocolo, los ejemplos de mensajes reales y el diagrama de arquitectura ya están en `docs/protocolo.md` y en el README. Falta el **pseudocódigo del algoritmo principal**.
- **Búsqueda exploratoria con marco PCC** (población, concepto, contexto), una cadena de búsqueda en Google Académico, 1 artículo de interés y 3 documentos que sustenten la problemática. El profe quiere que las referencias se gestionen con **Zotero**.
- **Repositorio:** debe ser público o los profesores deben tener acceso, y el README debe explicar cómo ejecutar el sistema (eso ya está).

## 3. Otros pendientes

- ~~**Reglas desde el catálogo.**~~ **Hecho (13/12/2026):** cada tipo puede llevar un patrón y los agentes lo reciben con el latido. Ver `protocolo.md`, sección 4.1.
- ~~**Agrupar la fuerza bruta por IP.**~~ **Hecho (13/12/2026):** `RastreadorFuerzaBruta` en `agent.py` cuenta los intentos fallidos por IP en una ventana deslizante y emite una sola alerta `high` agrupada al cruzar el umbral, en vez de una `medium` por intento. Cubre el punto 4 de los "Pendientes sugeridos" del README.
- **Capturas de Wireshark** que muestren las alertas cifradas y el rechazo de alertas falsas desde la Kali.
- **Probar el sistema completo en la red real**, con las 3 laptops.
