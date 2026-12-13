"""Administración del servidor central: CA, certificado TLS y claves de agentes.

Uso (desde la carpeta server/):
  python manage.py init-ca                 # una sola vez: crea la CA del proyecto
  python manage.py server-cert             # certificado con las IPs actuales de esta laptop
  python manage.py server-cert --ip 10.0.0.5   # añadir IPs a mano
  python manage.py add-agent deb-oscar     # crea la clave de un agente e imprime su config
  python manage.py urls                    # server_urls actuales (LAN y Tailscale)
  python manage.py list-agents
  python manage.py remove-agent deb-oscar

Por qué una CA propia: con el hotspot la IP del servidor cambia cada vez que se
conecta. Los agentes confían en la CA (ca.crt), no en el certificado, así que
cuando la IP cambie basta con volver a correr `server-cert`; no hay que copiar
nada nuevo a las VMs, solo actualizar `server_urls` si la IP cambió.

Tailscale: si hay sesión iniciada al correr `server-cert` y `add-agent`, la IP
100.x.x.x de esta laptop entra en el certificado y en `server_urls`. Esa IP no
cambia, así que sirve para las pruebas a distancia (ver docs/redes.md).

Archivos generados (NO compartir ca.key, server.key ni agent_keys.json):
  certs/ca.key, certs/ca.crt          -> ca.crt se copia a cada agente
  certs/server.key, certs/server.crt  -> los usa server.py
  agent_keys.json                     -> {"agent_id": "secreto"}
"""
import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = Path(__file__).resolve().parent
CERTS_DIR = Path(os.environ.get("CERTS_DIR", HERE / "certs"))
KEYS_FILE = Path(os.environ.get("AGENT_KEYS_FILE", HERE / "agent_keys.json"))
AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")  # rango CGNAT que usa Tailscale
TAILSCALE_EXE = r"C:\Program Files\Tailscale\tailscale.exe"


def is_tailscale(ip):
    return ipaddress.ip_address(ip) in TAILSCALE_NET


def local_ipv4s():
    """IPv4 de esta máquina. La primera es la de la interfaz con ruta por defecto
    (con el hotspot conectado, la IP del wifi); después, las demás interfaces."""
    primary = None
    try:
        # No envía paquetes: un socket UDP "conectado" solo elige la interfaz de salida.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            primary = s.getsockname()[0]
    except OSError:
        pass
    others = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            others.add(info[4][0])
    except socket.gaierror:
        pass
    ips = ([primary] if primary else []) + sorted(others - {primary})
    return [ip for ip in ips if not ip.startswith(("127.", "169.254."))]


def tailscale_ipv4():
    """IP de Tailscale de esta máquina, o None si Tailscale no tiene sesión."""
    exe = shutil.which("tailscale") or (TAILSCALE_EXE if Path(TAILSCALE_EXE).exists() else None)
    if exe:
        try:
            out = subprocess.run([exe, "ip", "-4"], capture_output=True, text=True, timeout=5)
            for line in out.stdout.split():
                if is_tailscale(line.strip()):
                    return line.strip()
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
    return next((ip for ip in local_ipv4s() if is_tailscale(ip)), None)


def server_urls():
    """URLs para el config de un agente: primero la LAN, después Tailscale."""
    lan = [ip for ip in local_ipv4s() if not is_tailscale(ip)]
    ts = tailscale_ipv4()
    urls = [f"https://{lan[0] if lan else '<IP-del-servidor>'}:8443"]
    if ts:
        urls.append(f"https://{ts}:8443")
    return urls


def _write_key(path, key):
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))


def _now():
    return dt.datetime.now(dt.timezone.utc)


def init_ca(args):
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    key_path, crt_path = CERTS_DIR / "ca.key", CERTS_DIR / "ca.crt"
    if key_path.exists() and not args.force:
        sys.exit(f"Ya existe {key_path}. Usa --force para reemplazarla "
                 "(habría que volver a copiar ca.crt a todos los agentes).")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Log Anomaly Lab CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - dt.timedelta(days=1))
        .not_valid_after(_now() + dt.timedelta(days=3 * 365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write_key(key_path, key)
    crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"CA creada: {crt_path}\nCopia ca.crt (solo ese archivo) a cada agente.")


def server_cert(args):
    key_path, crt_path = CERTS_DIR / "ca.key", CERTS_DIR / "ca.crt"
    if not key_path.exists():
        sys.exit("No hay CA. Corre primero: python manage.py init-ca")
    ca_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(crt_path.read_bytes())

    ips = set(args.ip or [])
    ts = None
    if not args.no_auto:
        ips.update(local_ipv4s())
        ts = tailscale_ipv4()
        if ts:
            ips.add(ts)
    ips.add("127.0.0.1")
    hostname = socket.gethostname()
    sans = [x509.DNSName("localhost"), x509.DNSName(hostname)]
    sans += [x509.IPAddress(ipaddress.ip_address(ip)) for ip in sorted(ips)]

    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - dt.timedelta(days=1))
        .not_valid_after(_now() + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                       critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write_key(CERTS_DIR / "server.key", key)
    (CERTS_DIR / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print("Certificado del servidor válido para:")
    for ip in sorted(ips):
        print(f"  https://{ip}:8443")
    print(f"  https://{hostname}:8443  (solo si las VMs resuelven ese nombre)")
    print("Si la IP del hotspot cambia, vuelve a correr este comando y reinicia el servidor.")
    if not args.no_auto and not ts and not any(is_tailscale(ip) for ip in ips):
        print("AVISO: Tailscale no tiene sesión; el certificado no sirve para pruebas a distancia.\n"
              "       Inicia sesión (tailscale up) y vuelve a correr este comando.")


def load_keys():
    return json.loads(KEYS_FILE.read_text(encoding="utf-8")) if KEYS_FILE.exists() else {}


def save_keys(keys):
    tmp = KEYS_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(keys, indent=2), encoding="utf-8")
    tmp.replace(KEYS_FILE)


def add_agent(args):
    if not AGENT_ID_RE.match(args.agent_id):
        sys.exit("agent_id inválido: usa letras, números, punto, guion o guion bajo (máx. 64).")
    keys = load_keys()
    if args.agent_id in keys and not args.rotate:
        sys.exit(f"El agente {args.agent_id} ya existe. Usa --rotate para cambiar su clave.")
    keys[args.agent_id] = secrets.token_urlsafe(32)
    save_keys(keys)
    urls = server_urls()
    print(f"Agente {args.agent_id} registrado. El servidor lo acepta sin reiniciar.\n"
          "Pon esto en el config.json de ese agente (y copia certs/ca.crt junto a él):\n")
    print(json.dumps({
        "agent_id": args.agent_id,
        "secret": keys[args.agent_id],
        "server_urls": urls,
        "ca_cert": "ca.crt",
    }, indent=2))


def show_urls(args):
    print(json.dumps({"server_urls": server_urls()}, indent=2))
    if not tailscale_ipv4():
        print("(Tailscale sin sesión: no aparece su URL)")


def list_agents(args):
    keys = load_keys()
    print("\n".join(sorted(keys)) if keys else "No hay agentes registrados.")


def remove_agent(args):
    keys = load_keys()
    if keys.pop(args.agent_id, None) is None:
        sys.exit(f"No existe el agente {args.agent_id}.")
    save_keys(keys)
    print(f"Agente {args.agent_id} eliminado; sus alertas nuevas serán rechazadas.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init-ca", help="crear la CA del proyecto")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=init_ca)
    p = sub.add_parser("server-cert", help="certificado TLS con las IPs actuales")
    p.add_argument("--ip", action="append", help="IP extra (se puede repetir)")
    p.add_argument("--no-auto", action="store_true", help="no detectar IPs locales")
    p.set_defaults(func=server_cert)
    p = sub.add_parser("add-agent", help="registrar un agente y generar su clave")
    p.add_argument("agent_id")
    p.add_argument("--rotate", action="store_true", help="reemplazar la clave si ya existe")
    p.set_defaults(func=add_agent)
    sub.add_parser("urls", help="URLs de este servidor para server_urls").set_defaults(func=show_urls)
    sub.add_parser("list-agents").set_defaults(func=list_agents)
    p = sub.add_parser("remove-agent")
    p.add_argument("agent_id")
    p.set_defaults(func=remove_agent)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
