#!/usr/bin/env bash
# Ubuntu Server dugumlerinde host-tabanli mikro-segmentasyon (UFW) uygular.
# Kullanim: sudo bash apply_host_firewall.sh <web|dns|app1|app2|filesrv|db|mgmt>

set -euo pipefail

ROLE="${1:-}"
MGMT_IP="10.10.50.10"

if [[ -z "$ROLE" ]]; then
  echo "Kullanim: sudo bash $0 <web|dns|app1|app2|filesrv|db|mgmt>"
  exit 1
fi

ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw logging on

# Tum dugumlerde SSH yalnizca Bastion (vm10-mgmt-log) uzerinden izinli (POL-06)
ufw allow from "$MGMT_IP" to any port 22 proto tcp comment "POL-06 Bastion SSH"

case "$ROLE" in
  web)
    ufw allow from 10.10.20.0/24 to any port 80 proto tcp comment "POL-01 HTTP"
    ufw allow from 10.10.20.0/24 to any port 443 proto tcp comment "POL-01 HTTPS"
    ;;
  dns)
    ufw allow from 10.10.0.0/16 to any port 53 comment "POL-02 DNS"
    ;;
  app1)
    ufw allow from 10.10.10.11 to any port 8080 proto tcp comment "POL-03 Web to App1"
    ;;
  app2)
    ufw allow from 10.10.10.11 to any port 80 proto tcp comment "POL-03 Web to App2"
    ;;
  filesrv)
    ufw allow from 10.10.20.21 to any port 445 proto tcp comment "POL-05 Win10 SMB"
    ufw allow from 10.10.20.22 to any port 445 proto tcp comment "POL-05 Win11 SMB"
    ;;
  db)
    ufw allow from 10.10.30.0/24 to any port 5432 proto tcp comment "POL-04 App to DB"
    ;;
  mgmt)
    ufw allow from 10.10.0.0/16 to any port 514 comment "POL-07 Syslog"
    ;;
  *)
    echo "Bilinmeyen rol: $ROLE"
    exit 1
    ;;
esac

ufw --force enable
ufw status numbered
