# VirtualBox + pfSense CE 10 VM Laboratuvar Kurulum Rehberi

Bu rehber, **Mikro-Segmentasyonun Yayılımı Sınırlama Etkisi** deneyini tamamen izole bir VirtualBox laboratuvarında tekrarlamak için gereken adımları içerir.

> **Etik Kurallar:** Tüm testler yalnızca VirtualBox `Internal Network` (izole sanal ağ) üzerinde yürütülür. Zararlı yazılım kullanılmaz; yalnızca standart ağ ölçüm/tarama araçları (`nmap`, `ssh`, `smbclient`, `tcpdump`, `iperf3`) kullanılır. Gerçek IP/parola/lisans bilgisi paylaşılmaz.

---

## 1. Standart Topoloji ve VirtualBox Ağ Adaptörleri

Standart akış: **İnternet (Simüle NAT Ağı) → `fw01-pfsense` (WAN) → DMZ, LAN-CLIENT, OPT1-APP, OPT2-DATA, OPT3-MGMT**

### Aşama A — Segmentsiz (Flat LAN) Kurulum
İlk ölçüm için tüm 10 VM tek bir izole dahili ağa bağlanır:
- VirtualBox Adaptör 1: `Internal Network`, İsim: `intnet-flat`, Alt Ağ: `192.168.100.0/24`
- `fw01-pfsense` LAN bacağı: `192.168.100.1/24` (Varsayılan `Allow LAN to any` kuralı açık, host firewall kapalı).

### Aşama B — Mikro-Segmentli (Zero-Trust) Kurulum
Ağ 5 ayrı izole VirtualBox dahili ağına (veya tek trunk üzerinde VLAN 10/20/30/40/50'ye) ayrılır ve `fw01-pfsense` merkezî politika noktası olur:

| pfSense Arayüzü | VirtualBox Internal Network | VLAN | Alt Ağ | Gateway IP | Bağlı VM'ler |
|---|---|---|---|---|---|
| `WAN` | NAT Network (`LabNAT`) | - | DHCP (Simüle) | NAT GW | Sadece paket kurulumu için kontrollü |
| `OPT1 (DMZ)` | `intnet-dmz` | 10 | `10.10.10.0/24` | `10.10.10.1` | `vm01-web`, `vm02-dns` |
| `LAN (CLIENT)` | `intnet-lan` | 20 | `10.10.20.0/24` | `10.10.20.1` | `vm03-kali`, `vm04-win10`, `vm05-win11` |
| `OPT2 (APP)` | `intnet-app` | 30 | `10.10.30.0/24` | `10.10.30.1` | `vm06-app1`, `vm07-app2` |
| `OPT3 (DATA)` | `intnet-data` | 40 | `10.10.40.0/24` | `10.10.40.1` | `vm08-filesrv`, `vm09-db` |
| `OPT4 (MGMT)` | `intnet-mgmt` | 50 | `10.10.50.0/24` | `10.10.50.1` | `vm10-mgmt-log` |

> **Not:** VirtualBox GUI varsayılan 4 NIC gösterir; `fw01-pfsense` için 6 NIC eklemek üzere `VBoxManage` kullanılabilir veya 1 trunk NIC üzerinde 802.1Q VLAN (10, 20, 30, 40, 50) tanımlanabilir:
> ```powershell
> VBoxManage modifyvm "fw01-pfsense" --nic5 intnet --intnet5 "intnet-data" --nictype5 virtio
> VBoxManage modifyvm "fw01-pfsense" --nic6 intnet --intnet6 "intnet-mgmt" --nictype6 virtio
> ```

---

## 2. 10 VM Kurulum ve Servis Özeti

| VM Adı | İşletim Sistemi (Sürüm) | RAM / CPU | Segmentli IP | Flat IP | Açık Servisler |
|---|---|---|---|---|---|
| `fw01-pfsense` | pfSense CE 2.7.2 | 1 GB / 2 vCPU | GW (.1) | `192.168.100.1` | Firewall, Suricata IDS |
| `vm01-web` | Ubuntu Server 24.04 LTS | 1 GB / 1 vCPU | `10.10.10.11` | `192.168.100.11` | Nginx (80/443), OpenSSH (22) |
| `vm02-dns` | Ubuntu Server 24.04 LTS | 1 GB / 1 vCPU | `10.10.10.12` | `192.168.100.12` | BIND9 (53), OpenSSH (22) |
| `vm03-kali` | Kali Linux 2024.4 | 2 GB / 2 vCPU | `10.10.20.10` | `192.168.100.10` | Test düğümü (`nmap`, `smbclient`, `tcpdump`) |
| `vm04-win10` | Windows 10 Pro 22H2 | 2 GB / 2 vCPU | `10.10.20.21` | `192.168.100.21` | SMB (445) |
| `vm05-win11` | Windows 11 Pro 23H2 | 2 GB / 2 vCPU | `10.10.20.22` | `192.168.100.22` | SMB (445) |
| `vm06-app1` | Ubuntu Server 24.04 LTS | 1 GB / 1 vCPU | `10.10.30.11` | `192.168.100.31` | HTTP-APP (8080), Samba (445), SSH (22) |
| `vm07-app2` | Ubuntu Server 24.04 LTS | 1 GB / 1 vCPU | `10.10.30.12` | `192.168.100.32` | DVWA/HTTP (80), OpenSSH (22) |
| `vm08-filesrv` | Ubuntu Server 24.04 LTS | 1 GB / 1 vCPU | `10.10.40.11` | `192.168.100.41` | Samba SMB (445), OpenSSH (22) |
| `vm09-db` | Ubuntu Server 24.04 LTS | 1 GB / 1 vCPU | `10.10.40.12` | `192.168.100.42` | PostgreSQL (5432), OpenSSH (22) |
| `vm10-mgmt-log` | Ubuntu Server 24.04 LTS | 2 GB / 2 vCPU | `10.10.50.10` | `192.168.100.50` | OpenSSH Bastion (22), rsyslog/Wazuh (514) |

> **Kaynak İpucu:** Aynı anda 10 VM + pfSense için ~16 GB RAM gerekir. RAM kısıtlıysa Ubuntu sunucular 512 MB RAM (minimal/headless) ile çalıştırılabilir veya Windows istemcilerden biri hafif Samba/Linux istemcisi ile doğrulanabilir.

---

## 3. pfSense CE Politika ve Suricata Kurulumu

1. **Firewall Kuralları:** `lab/pfsense_rules.csv` dosyasındaki kuralları ilgili arayüzlere (DMZ, LAN, APP, DATA, MGMT) sırasıyla ekleyin. Her arayüzün en altında `Default Deny + Log` kuralı bulunmalıdır.
2. **Aynı Segment İçi (East-West) İzolasyon:** Aynı subnet içindeki istemcilerin (`vm03-kali` → `vm04-win10`, `vm05-win11`) birbirine SMB/SSH ile erişememesi için:
   - Ubuntu sunucularda `sudo bash lab/apply_host_firewall.sh <role>` çalıştırın.
   - Windows 10/11 istemcilerinde Windows Defender Firewall üzerinden gelen TCP `445` portunu `10.10.20.0/24` için engelleyin:
     ```powershell
     New-NetFirewallRule -DisplayName "MicroSeg-Block-Peer-SMB" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 10.10.20.0/24 -Action Block
     ```
3. **Algılama ve Loglama:**
   - pfSense üzerinde `System → Package Manager → Available Packages → suricata` paketini kurun.
   - `LAN` ve `DMZ` arayüzlerinde Suricata'yı etkinleştirin; `ET Open` tarama/SMB kurallarını açın.
   - `Status → System Logs → Settings` altından Remote Syslog hedefini `10.10.50.10:514` (`vm10-mgmt-log`) olarak ayarlayın.

---

## 4. Testlerin Çalıştırılması (`vm03-kali`)

1. **Aşama A (Segmentsiz):**
   ```bash
   sudo bash lab/lateral_movement_test.sh unsegmented 192.168.100.0/24
   ```
2. **Aşama B (Mikro-Segmentli):**
   ```bash
   sudo bash lab/lateral_movement_test.sh microsegmented 10.10.10.0/24,10.10.20.0/24,10.10.30.0/24,10.10.40.0/24,10.10.50.0/24
   ```
3. **Ağ Performans Doğrulaması (İsteğe Bağlı):**
   `vm08-filesrv` üzerinde `iperf3 -s`, yetkili istemcide `iperf3 -c 10.10.40.11 -t 10` çalıştırılarak segmentasyon sonrası izinli trafiğin bant genişliği doğrulanır.
4. **Paket İnceleme:** Script otomatik olarak `tcpdump` ile `.pcap` kaydı alır; Wireshark ile `tcp.port == 445 || tcp.port == 22` filtresiyle engellenen SYN paketleri doğrulanır.
