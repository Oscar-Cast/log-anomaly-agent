# Redes: Tailscale (pruebas a distancia) y LAN (defensa)

El agente y el servidor se comunican por HTTPS (TCP, puerto 8443). Hay dos maneras de
conectarlos, y la misma configuración sirve para las dos.

| Modo | Para qué | IP del servidor | ¿Cambia? |
|------|----------|-----------------|----------|
| **LAN** (hotspot o punto de acceso) | Defensa del proyecto, todos en el mismo lugar | La que asigne el DHCP del AP (p. ej. `192.168.x.x`) | Sí, cada vez que se conecta |
| **Tailscale** | Pruebas a distancia, cada quien en su casa | `100.x.x.x` (rango `100.64.0.0/10`) | No |

## Cómo elige el agente

El `config.json` del agente lleva una lista:

```json
"server_urls": ["https://192.168.1.129:8443", "https://100.101.102.103:8443"]
```

- Usa la URL que respondió la última vez.
- Si **no logra conectarse** (conexión rechazada, sin ruta, 5 s sin conectar —`connect_timeout`—
  o un certificado que no incluye esa IP), prueba la siguiente y se queda con la que funcione.
  En consola aparece `[red] el servidor responde en ...`.
- Si ninguna responde, la alerta va al spool, como antes.
- Si el servidor **sí** recibió la petición (respondió con error o tardó en contestar), no se
  prueba otra URL; el spool la reenvía con el mismo `nonce`.

TLS protege el cambio de red: si en otra red la IP de la LAN es de otro equipo, el certificado
no coincide y el agente pasa a la siguiente URL sin enviarle nada.

Los configs viejos con `"server_url": "https://..."` (una sola) siguen funcionando.

## Preparar el servidor (laptop de Oscar)

1. **Tailscale con sesión iniciada** (una vez): abrir la app Tailscale e iniciar sesión, o `tailscale up`.
   Comprobar con `tailscale ip -4`: debe dar una IP `100.x.x.x`. Si se queda en *"Tailscale is
   starting"* (`NoState`), abrir la app desde el menú Inicio: en Windows el servicio espera a la app
   de la bandeja.
2. **Reglas de firewall** (PowerShell como administrador, una vez):
   ```powershell
   # LAN: equipos de la misma subred, sea cual sea la del hotspot o AP
   New-NetFirewallRule -DisplayName "Log anomaly server 8443" -Direction Inbound -Protocol TCP `
     -LocalPort 8443 -RemoteAddress LocalSubnet -Profile Any -Action Allow
   # Tailscale: LocalSubnet NO incluye 100.64.0.0/10
   New-NetFirewallRule -DisplayName "Log anomaly server 8443 (Tailscale)" -Direction Inbound -Protocol TCP `
     -LocalPort 8443 -RemoteAddress 100.64.0.0/10 -Profile Any -Action Allow
   ```
3. **Certificado** (desde `server/`, cada vez que cambie la red):
   ```powershell
   python manage.py server-cert   # incluye la IP de Tailscale si hay sesión; si no, avisa
   python manage.py urls          # imprime el "server_urls" para los configs de los agentes
   python server.py
   ```

## Preparar los agentes (VMs)

Una VM en modo puente **no** está dentro de la red Tailscale de su laptop. La opción más simple
es instalar Tailscale en cada VM Debian, con la misma cuenta (tailnet) que el servidor:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up            # abre un enlace para iniciar sesión
tailscale ip -4              # comprobar
tailscale ping 100.x.x.x     # la IP del servidor
```

Para que entren a la tailnet de Oscar sin crear cuentas compartidas, él puede invitarlos desde la
consola de Tailscale (*Users → Invite*) o generar una *auth key* y usar `sudo tailscale up --authkey ...`.

La alternativa es que cada laptop sea *subnet router* de sus VMs, pero exige aprobar rutas en
la consola y activar el reenvío IP, así que no la recomendamos.

Después, poner en el `config.json` del agente el `server_urls` que imprimió `manage.py urls`.

## Comprobar la conexión

```bash
curl --cacert ca.crt https://100.x.x.x:8443/health      # por Tailscale
curl --cacert ca.crt https://192.168.x.x:8443/health    # por la LAN
```

Las dos deben responder `{"ok":true}`. En Windows, `curl` falla con *"the revocation status is
unknown"* porque intenta revisar la revocación y la CA del proyecto no publica esa lista; ahí hay
que agregar `--ssl-no-revoke`. En Linux no hace falta.

Si falla:

| Síntoma | Causa probable |
|---------|----------------|
| `Connection timed out` por Tailscale | Falta la regla de firewall de `100.64.0.0/10`, o la VM no está en la tailnet |
| `certificate verify failed` / `SSLError` | El certificado se generó sin esa IP: volver a correr `server-cert` y reiniciar el servidor |
| Por la LAN no se ven los equipos entre sí | El AP aísla a los clientes (ver abajo) |

## Defensa: punto de acceso

Muchos AP públicos o de la universidad activan el **aislamiento de clientes**: cada equipo llega a
internet, pero no a los demás. Por eso, en la defensa:

- Lo seguro es llevar un router o AP propio, o usar el hotspot de un celular o laptop.
- Tailscale sirve de respaldo aunque el AP aísle a los clientes, porque el tráfico sale por
  internet. Necesita internet y agrega latencia, pero no hay que tocar nada: el agente cambia
  solo a la URL de Tailscale.
- Antes de la demo: correr `manage.py server-cert` ya conectado a esa red y reiniciar el servidor.
