#!/usr/bin/env bash
# Añade líneas de ejemplo (normales y sospechosas) a un log de prueba.
LOG="${1:-test.log}"
cat >> "$LOG" <<'EOF'
Nov 11 13:01:02 lab-pc01 CRON[1234]: pam_unix(cron:session): session opened for user root by (uid=0)
Nov 11 13:02:10 lab-pc01 sshd[2201]: Accepted publickey for alumno from 10.0.0.15 port 51234 ssh2
Nov 11 13:03:44 lab-pc01 sshd[2310]: Failed password for invalid user admin from 203.0.113.9 port 40222 ssh2
Nov 11 13:03:46 lab-pc01 sshd[2310]: Failed password for invalid user admin from 203.0.113.9 port 40224 ssh2
Nov 11 13:05:12 lab-pc01 sudo: alumno : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/bash
Nov 11 13:06:01 lab-pc01 bash[2500]: rm -rf /var/log/*
EOF
