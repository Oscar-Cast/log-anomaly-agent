# Demostración del rol de atacante (VMs de Abdel)

Material para la demostración en vivo del sistema, desde el punto de vista del **atacante**.
Dos VMs: una **Kali** (atacante) y una **Debian** (cliente vigilado `abdel-deb1`, con el agente
corriendo). El servidor central lo opera Oscar.

> **No ejecutar nada fuera de la demostración.** Cada ataque se lanza uno por uno, en vivo, con
> snapshots de ambas VMs tomados antes (sobre todo por `d` y `e`, que son destructivos).

La guía paso a paso (fases, qué decir, tabla de resultados) está en
[`../docs/demo-ataques.md`](../docs/demo-ataques.md).

## Ataques

| # | Script | Dónde | Resultado esperado |
|---|--------|-------|--------------------|
| a | `kali/a_ssh_usuario_inexistente.sh` | Kali | "fuerza bruta" media |
| b | `kali/b_hydra_alumno.sh` | Kali | fuerza bruta; desde la 5.ª, alta (escalada) |
| c | `kali/c_escalada_alumno.sh` | Kali (entra a la Debian) | "escalada de privilegios" alta |
| d | `debian/d_truncar_log.sh` | **Debian** | "log manipulado" crítica + ventana emergente |
| e | `debian/e_matar_agente.sh` | **Debian** | "agente sin latido" alta (esperar ~90 s) |
| f | `kali/f_alerta_falsa.sh` | Kali | 401 firma inválida |
| g | `kali/g_leer_alertas.sh` | Kali | 403 (la Kali no puede leer alertas) |

Los ataques `f` y `g` ya quedaron verificados; su salida está en
[`../docs/evidencias/`](../docs/evidencias/).

## `kali/lista.txt` (diccionario para hydra)

Trae **solo contraseñas falsas**. Para que el ataque `b` acierte en el último intento, el día de la
demostración se agrega la contraseña real de `alumno` **al final**, a mano, en la Kali:

```bash
echo 'LA_CONTRASEÑA_REAL_DE_ALUMNO' >> ~/demo/lista.txt
```

La contraseña real **no** se guarda en el repositorio.

## IPs de los scripts

Los scripts de `kali/` apuntan a la Debian por su IP de LAN (`192.168.3.150`) de forma predeterminada.
Las IP de LAN cambian según el punto de acceso; para atacar por la IP fija de Tailscale, ajústalas el
día de la demostración (ver `docs/demo-ataques.md`, Fase 0):

```bash
cd ~/demo && sed -i 's/192\.168\.3\.150/<IP-Tailscale-de-la-Debian>/' a_*.sh b_*.sh c_*.sh
```

## Nota de seguridad

Esta Kali **no** tiene (ni debe tener) `config.json`, la clave HMAC ni `ca.crt` del agente: el
atacante no posee el secreto. Por eso `f` (alerta falsa) recibe 401 y `g` (leer alertas) recibe 403.
