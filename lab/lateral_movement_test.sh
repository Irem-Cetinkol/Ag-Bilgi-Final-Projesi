#!/usr/bin/env bash
# Guvenli Yatay Hareket (SMB 445 / SSH 22) Tarama ve Erisim Deneme Scripti
# Yalnizca izole laboratuvar aglarinda (RFC 1918) calisir. Zararli kod icermez.
# Kullanim:
#   sudo bash lateral_movement_test.sh unsegmented 192.168.100.0/24
#   sudo bash lateral_movement_test.sh microsegmented "10.10.10.0/24 10.10.20.0/24 10.10.30.0/24 10.10.40.0/24 10.10.50.0/24"

set -euo pipefail

MODE="${1:-}"
TARGETS="${2:-}"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="./lab_results/${MODE}_${TIMESTAMP}"

if [[ -z "$MODE" || -z "$TARGETS" ]]; then
  echo "Kullanim: sudo bash $0 <unsegmented|microsegmented> \"<CIDR_LIST>\""
  exit 1
fi

# Etik Kural 1: Yalnizca RFC 1918 ozel ag araliklarina izin ver
for cidr in $TARGETS; do
  if [[ ! "$cidr" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.) ]]; then
    echo "HATA: Yalnizca izole RFC 1918 laboratuvar aglari taranabilir! Gecersiz hedef: $cidr"
    exit 2
  fi
done

mkdir -p "$OUT_DIR"
PCAP_FILE="${OUT_DIR}/capture_${MODE}.pcap"
CSV_FILE="${OUT_DIR}/summary_${MODE}.csv"

echo "[*] Mod: $MODE | Tarih: $(date -Iseconds)"
echo "[*] Hedefler: $TARGETS"

# Arka planda tcpdump ile SMB/SSH paket yakalama (Wireshark analizi icin)
TCPDUMP_PID=""
if command -v tcpdump >/dev/null 2>&1; then
  tcpdump -i any -w "$PCAP_FILE" 'tcp port 22 or tcp port 445' >/dev/null 2>&1 &
  TCPDUMP_PID=$!
  trap '[[ -n "$TCPDUMP_PID" ]] && kill "$TCPDUMP_PID" 2>/dev/null || true' EXIT
fi

# 1. Nmap ile kontrollu TCP SYN/Connect port taramasi (yalnizca 22 ve 445)
echo "[*] Nmap SMB (445) ve SSH (22) taramasi baslatiliyor..."
# shellcheck disable=SC2086
nmap -Pn -n -p 22,445 --open -oG "${OUT_DIR}/nmap_open.gnmap" -oN "${OUT_DIR}/nmap_full.txt" $TARGETS

echo "Target_IP,SSH_22_State,SSH_Probe,SMB_445_State,SMB_Probe" > "$CSV_FILE"

# 2. Acik bulunan hedeflerde zararsiz servis/erisim dogrulamasi
REACHABLE_HOSTS=0
SSH_OPEN=0
SMB_OPEN=0

mapfile -t OPEN_IPS < <(awk '/Ports:/{print $2}' "${OUT_DIR}/nmap_open.gnmap" | sort -u)

for ip in "${OPEN_IPS[@]}"; do
  REACHABLE_HOSTS=$((REACHABLE_HOSTS + 1))
  ssh_state="closed"
  ssh_probe="skipped"
  smb_state="closed"
  smb_probe="skipped"

  if grep -qE "Host: ${ip} .*22/open" "${OUT_DIR}/nmap_open.gnmap"; then
    ssh_state="open"
    SSH_OPEN=$((SSH_OPEN + 1))
    # Zararsiz SSH el sikisma / banner kontrolu (parola kirma YOKTUR)
    if ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no "labtest@${ip}" exit >/dev/null 2>&1; then
      ssh_probe="access_granted"
    else
      ssh_probe="banner_reachable_auth_required"
    fi
  fi

  if grep -qE "Host: ${ip} .*445/open" "${OUT_DIR}/nmap_open.gnmap"; then
    smb_state="open"
    SMB_OPEN=$((SMB_OPEN + 1))
    # Zararsiz SMB paylasim listeleme denemesi (anonim / test hesabi)
    if command -v smbclient >/dev/null 2>&1 && smbclient -L "//${ip}" -N --timeout=3 >/dev/null 2>&1; then
      smb_probe="shares_listed"
    else
      smb_probe="port_reachable_auth_required"
    fi
  fi

  echo "${ip},${ssh_state},${ssh_probe},${smb_state},${smb_probe}" >> "$CSV_FILE"
done

echo "=========================================="
echo "TEST OZETI ($MODE)"
echo "Erisilebilir Toplam Host : $REACHABLE_HOSTS"
echo "SSH (22) Acik Host       : $SSH_OPEN"
echo "SMB (445) Acik Host      : $SMB_OPEN"
echo "CSV Rapor                : $CSV_FILE"
echo "PCAP Kaydi               : $PCAP_FILE"
echo "=========================================="
