"""Versión multiplataforma (Windows/Linux) de simulate_attack.sh.

Uso:  python samples/simulate_attack.py test.log
Añade líneas normales y sospechosas al archivo, una por una, con una pausa corta
para que el agente (que lee en vivo) las procese.
"""
import sys
import time

LINES = [
    "Nov 18 08:01:02 lab-pc01 CRON[1234]: pam_unix(cron:session): session opened for user root by (uid=0)",
    "Nov 18 08:02:10 lab-pc01 sshd[2201]: Accepted publickey for alumno from 10.0.0.15 port 51234 ssh2",
    "Nov 18 08:03:44 lab-pc01 sshd[2310]: Failed password for invalid user admin from 203.0.113.9 port 40222 ssh2",
    "Nov 18 08:03:46 lab-pc01 sshd[2310]: Failed password for invalid user admin from 203.0.113.9 port 40224 ssh2",
    "Nov 18 08:05:12 lab-pc01 sudo: alumno : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/bash",
    "Nov 18 08:06:01 lab-pc01 bash[2500]: rm -rf /var/log/*",
]

path = sys.argv[1] if len(sys.argv) > 1 else "test.log"
with open(path, "a", encoding="utf-8") as f:
    for line in LINES:
        f.write(line + "\n")
        f.flush()
        print("+", line)
        time.sleep(1.5)
