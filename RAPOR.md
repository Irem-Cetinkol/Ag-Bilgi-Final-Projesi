# Mikro-Segmentasyonun Yayılımı Sınırlama Etkisi Simülasyonu

**Proje Sürümü:** `1.0.0`  
**Test ve Rapor Tarihi:** `2026-12-30`  
**Kullanılan Ortam ve Araç Sürümleri:** VirtualBox 7.0+, pfSense CE 2.7.2, Ubuntu Server 24.04 LTS, Windows 10 Pro 22H2 / Windows 11 Pro 23H2, Kali Linux 2024.4, Python 3.14.2, Nmap 7.94+, Suricata 7.0, tcpdump / Wireshark, iperf3  
**Gizlilik Notu:** Bu rapordaki tüm IP adresleri izole laboratuvar RFC 1918 bloklarıdır; gerçek IP, parola ve lisans bilgileri yer almaz (`<MASKED>`).

---

## 1. Amaç ve Kapsam

Geleneksel düz (segmentsiz) ağ mimarilerinde bir son kullanıcı bilgisayarının veya dışa açık bir sunucunun ele geçirilmesi, saldırganın SMB (`445/tcp`) ve SSH (`22/tcp`) gibi yönetim/dosya paylaşım protokolleri üzerinden ağdaki diğer sistemlere serbestçe **yatay hareket (lateral movement)** etmesine yol açar.

Bu projenin amacı:
1. 10 sanal makineden (VM) oluşan güvenli ve izole bir laboratuvar ağında **segmentsiz (Flat LAN)** ve **mikro-segmentli (Zero-Trust / Default-Deny)** durumları karşılaştırmak,
2. Düğüm bazlı politika modeli ve karar tablosu oluşturarak ağ katmanı (`pfSense CE`) + düğüm katmanı (`UFW` / Windows Firewall) kurallarını tanımlamak,
3. Zararlı yazılım kullanmadan, yalnızca standart tarama ve kontrollü erişim araçlarıyla (`nmap`, `ssh`, `smbclient`, `tcpdump`) **önce/sonra erişilebilen hedef host sayısını** sayısal olarak ortaya koymaktır.

---

## 2. Standart Topoloji ve 10 VM Envanteri

Laboratuvar mimarisi standart **İnternet (Simüle NAT) → Firewall (WAN) → DMZ / LAN / OPT (VLAN)** yapısını takip eder:

```mermaid
flowchart TD
    INET["Internet (Simule NAT Agi)"] --> FW["fw01-pfsense (pfSense CE 2.7.2 + Suricata IDS)"]

    FW --> DMZ["DMZ - VLAN 10 (10.10.10.0/24)"]
    FW --> LAN["LAN-CLIENT - VLAN 20 (10.10.20.0/24)"]
    FW --> APP["OPT1-APP - VLAN 30 (10.10.30.0/24)"]
    FW --> DATA["OPT2-DATA - VLAN 40 (10.10.40.0/24)"]
    FW --> MGMT["OPT3-MGMT - VLAN 50 (10.10.50.0/24)"]

    DMZ --> VM1["vm01-web (Nginx, SSH)"]
    DMZ --> VM2["vm02-dns (BIND9, SSH)"]

    LAN --> VM3["vm03-kali (Test Dugumu)"]
    LAN --> VM4["vm04-win10 (SMB 445)"]
    LAN --> VM5["vm05-win11 (SMB 445)"]

    APP --> VM6["vm06-app1 (API, SMB, SSH)"]
    APP --> VM7["vm07-app2 (DVWA, SSH)"]

    DATA --> VM8["vm08-filesrv (Samba SMB, SSH)"]
    DATA --> VM9["vm09-db (PostgreSQL, SSH)"]

    MGMT --> VM10["vm10-mgmt-log (Bastion SSH + SIEM/Syslog)"]
```

### 2.1. 10 VM Envanter Tablosu

| # | VM ID | Segment (Zone) | Segmentli IP | Segmentsiz (Flat) IP | İşletim Sistemi | Rol ve Açık Portlar |
|---|---|---|---|---|---|---|
| 1 | `vm01-web` | `DMZ` (VLAN 10) | `10.10.10.11` | `192.168.100.11` | Ubuntu Server 24.04 LTS | Web Sunucusu (`22, 80, 443`) |
| 2 | `vm02-dns` | `DMZ` (VLAN 10) | `10.10.10.12` | `192.168.100.12` | Ubuntu Server 24.04 LTS | Dahili DNS (`22, 53`) |
| 3 | `vm03-kali` | `LAN-CLIENT` (VLAN 20) | `10.10.20.10` | `192.168.100.10` | Kali Linux 2024.4 | Kontrollü Test/Tarama Düğümü (`22`) |
| 4 | `vm04-win10` | `LAN-CLIENT` (VLAN 20) | `10.10.20.21` | `192.168.100.21` | Windows 10 Pro 22H2 | Kullanıcı İstemcisi 1 (`445`) |
| 5 | `vm05-win11` | `LAN-CLIENT` (VLAN 20) | `10.10.20.22` | `192.168.100.22` | Windows 11 Pro 23H2 | Kullanıcı İstemcisi 2 (`445`) |
| 6 | `vm06-app1` | `OPT1-APP` (VLAN 30) | `10.10.30.11` | `192.168.100.31` | Ubuntu Server 24.04 LTS | Uygulama + Samba (`22, 445, 8080`) |
| 7 | `vm07-app2` | `OPT1-APP` (VLAN 30) | `10.10.30.12` | `192.168.100.32` | Ubuntu Server 24.04 LTS | DVWA Test Uygulaması (`22, 80`) |
| 8 | `vm08-filesrv` | `OPT2-DATA` (VLAN 40) | `10.10.40.11` | `192.168.100.41` | Ubuntu Server 24.04 LTS | Dosya Sunucusu (`22, 445`) |
| 9 | `vm09-db` | `OPT2-DATA` (VLAN 40) | `10.10.40.12` | `192.168.100.42` | Ubuntu Server 24.04 LTS | PostgreSQL Veritabanı (`22, 5432`) |
| 10 | `vm10-mgmt-log` | `OPT3-MGMT` (VLAN 50) | `10.10.50.10` | `192.168.100.50` | Ubuntu Server 24.04 LTS | Bastion + Log/Wazuh (`22, 514`) |

> Altyapı yönlendirme ve merkezi güvenlik duvarı bileşeni olarak `fw01-pfsense` (pfSense CE 2.7.2) tüm segmentlerin ağ geçidi (`.1`) olarak konumlandırılmıştır.

---

## 3. Düğüm Bazlı Politika Modeli ve Karar Tablosu

Politika modeli **En Az Yetki (Least Privilege)** ve **Varsayılan Reddet (Default Deny)** prensibine dayanır. Tüm kurallar tek bir makine-okunabilir kaynak dosyada ([policy/microseg_policy.json](policy/microseg_policy.json)) tanımlanmıştır.

### 3.1. Merkezi Politika Karar Tablosu

| Kural ID | Kaynak (Düğüm / Zone) | Hedef (Düğüm / Zone) | Port / Protokol | Karar | Loglama | Uygulama Noktası | Gerekçe |
|---|---|---|---|---|---|---|---|
| `POL-01` | `zone:LAN-CLIENT` | `node:vm01-web` | `80, 443 / TCP` | **ALLOW** | Hayır | pfSense + UFW | İstemcilerin web uygulamasına erişimi |
| `POL-02` | `any` | `node:vm02-dns` | `53 / TCP-UDP` | **ALLOW** | Hayır | pfSense + UFW | İsim çözümleme (DNS) hizmeti |
| `POL-03` | `node:vm01-web` | `zone:OPT1-APP` | `80, 8080 / TCP` | **ALLOW** | Hayır | pfSense + UFW | Web katmanından uygulama katmanına istek |
| `POL-04` | `zone:OPT1-APP` | `node:vm09-db` | `5432 / TCP` | **ALLOW** | Hayır | pfSense + UFW | Yalnızca uygulama sunucularının DB erişimi |
| `POL-05` | `vm04-win10, vm05-win11` | `node:vm08-filesrv` | `445 / TCP` | **ALLOW** | **Evet** | pfSense + UFW | Yetkili istemcilerin dosya sunucusuna SMB erişimi |
| `POL-06` | `node:vm10-mgmt-log` | `any` | `22 / TCP` | **ALLOW** | **Evet** | pfSense + UFW | SSH yönetimi yalnızca Bastion düğümünden |
| `POL-07` | `any` | `node:vm10-mgmt-log` | `514 / UDP-TCP` | **ALLOW** | Hayır | pfSense + UFW | Merkezi syslog/SIEM log aktarımı |
| `POL-08` | `zone:LAN-CLIENT` | `zone:LAN-CLIENT` | `22, 445 / TCP` | **DENY** | **Evet** | Host Firewall | Aynı segment içi istemci-istemci yatay hareket engeli |
| `POL-09` | `zone:DMZ` | `zone:OPT2-DATA` | `22, 445, 5432 / TCP` | **DENY** | **Evet** | pfSense | DMZ ihlalinde veri katmanına doğrudan erişim engeli |
| `POL-99` | `any` | `any` | `* / ANY` | **DENY** | **Evet** | pfSense + Host FW | Varsayılan reddet (Default Deny) ve uyarı üretimi |

> 10 VM arasındaki tüm 180 yönlü `(Kaynak → Hedef, Port)` kombinasyonunu içeren tam karar tablosu simülatör tarafından [results/decision_table.csv](results/decision_table.csv) dosyasına otomatik üretilir.

---

## 4. Test Metodolojisi

Deney iki aşamada yürütülür:
1. **Aşama 1 — Segmentsiz (Flat LAN):** Tüm 10 VM `192.168.100.0/24` tek yayın alanında, host firewall kapalı durumdadır.
2. **Aşama 2 — Mikro-Segmentli (Zero-Trust):** 5 ayrı VLAN/dahili ağ, `pfSense CE` arayüz kuralları (`lab/pfsense_rules.csv`) ve düğüm bazlı güvenlik duvarları (`lab/apply_host_firewall.sh` + Windows Firewall) aktiftir.

**Test Adımları (Zararlı Kod Kullanılmaz):**
- `vm03-kali` (ihlal edilmiş istemci simülasyonu) üzerinden `nmap -Pn -n -p 22,445 --open` ile SMB ve SSH port taraması yapılır (`lab/lateral_movement_test.sh`).
- Açık bulunan hedeflere standart `ssh -o BatchMode=yes` el sıkışma denemesi ve `smbclient -L //<IP> -N` paylaşım sorgusu gönderilir.
- Paralel olarak `tcpdump` ile paket yakalama (`.pcap`) alınır, Wireshark ile `SYN` / `SYN-ACK` / düşürülen paketler doğrulanır.
- Aynı politika modeli Python simülatörü (`sim/simulate.py`) ile çalıştırılarak 4 farklı başlangıç ihlal noktası ve 10×10 tüm düğüm çiftleri için kesin sayısal metrikler üretilir.

---

## 5. Sayısal Bulgular (Önce / Sonra Karşılaştırma)

Simülatör (`python sim/simulate.py`) ve 7 birim testi (`python -m unittest discover -s sim`) başarıyla yürütülmüştür.

### 5.1. Başlangıç İhlal Noktalarına Göre Erişilebilir Hedef Sayısı (9 Potansiyel Hedef VM)

| Başlangıç Düğümü (Senaryo) | Segmentsiz Erişilebilir Host | Mikro-Segmentli Erişilebilir Host | Segmentsiz SSH / SMB | Mikro-Segmentli SSH / SMB | Yayılım Yüzeyi Azalması |
|---|---|---|---|---|---|
| **`vm03-kali`** (İhlal Edilmiş LAN İstemcisi) | **9 / 9** (%100.0) | **0 / 9** (%0.0) | 7 SSH / 4 SMB | **0 SSH / 0 SMB** | **%100.0 azalma** |
| **`vm04-win10`** (Yetkili Windows İstemcisi İhlali) | **9 / 9** (%100.0) | **1 / 9** (%11.1 — yalnızca `vm08-filesrv`) | 7 SSH / 4 SMB | **0 SSH / 1 SMB** | **%88.9 azalma** |
| **`vm01-web`** (DMZ Web Sunucusu İhlali) | **9 / 9** (%100.0) | **0 / 9** (%0.0 SMB/SSH) | 7 SSH / 4 SMB | **0 SSH / 0 SMB** | **%100.0 azalma** |
| **`vm10-mgmt-log`** (Yetkili Bastion — Kontrol Grubu) | **9 / 9** (%100.0) | **7 / 9** (yalnızca yönetim SSH) | 7 SSH / 4 SMB | **7 SSH / 0 SMB** | SMB %100 kapalı, SSH korunur |

### 5.2. Ağ Geneli (10×10 Yönlü Düğüm Çiftleri) Özeti

- **Toplam yönlü `(Kaynak → Hedef)` çifti:** `90` (10 × 9)
- **Segmentsiz (Flat LAN) SMB/SSH erişilebilir çift sayısı:** `90 / 90` (%100.0)
- **Mikro-Segmentli (Zero-Trust) SMB/SSH erişilebilir çift sayısı:** `9 / 90` (%10.0 — yalnızca 2 yetkili Windows→Dosya Sunucusu SMB + 7 Bastion→Linux SSH)
- **Ağ geneli yatay hareket yüzeyi azalması:** **%90.0**
- **`vm03-kali` testinde engellenen ve loglanan deneme sayısı:** `18 / 18` (%100 engelleme ve SIEM uyarısı)

### 5.3. Görsel Çıktılar

#### Önce / Sonra Erişilebilir Hedef Sayısı Karşılaştırması

![Segmentsiz vs Mikro-Segmentli Karşılaştırma Grafiği](results/comparison_chart.svg)

#### 10×10 Düğüm Erişilebilirlik Matrisi (SMB 445 & SSH 22)

![10x10 Düğüm Erişilebilirlik Matrisi](results/reachability_heatmap.svg)

- Tam karar tablosu (180 yönlü kural, GitHub'da tablo olarak görüntülenir): [results/decision_table.csv](results/decision_table.csv)
- Ham JSON metrikleri: [results/simulation_results.json](results/simulation_results.json)
- Yerel tarayıcı için etkileşimli özet panel (indirilip yerel tarayıcıda açılır): [results/dashboard.html](results/dashboard.html)

---

## 6. Algılama, Loglama ve Doğrulama

- **Segmentsiz ağda:** Aynı yayın alanındaki (`192.168.100.0/24`) istemci-istemci ve sunucu-sunucu yatay taramalar `fw01-pfsense` üzerinden geçmediği için güvenlik duvarı ve IDS kör kalır (`0` merkezi uyarı).
- **Mikro-segmentli ağda:** Segmentler arası her tarama paketi `fw01-pfsense` üzerinde `POL-09` veya `POL-99` kuralıyla düşürülür (`BLOCK + LOG`), aynı segment içi denemeler ise `POL-08` (Host Firewall) tarafından engellenir. Tüm engelleme olayları `10.10.50.10:514` (`vm10-mgmt-log`) sunucusuna syslog olarak iletilir ve Suricata üzerinde port tarama / SMB keşif uyarısı üretir.
- **İş Sürekliliği Doğrulaması:** `POL-01`..`POL-07` kuralları sayesinde yetkili web, DNS, uygulama-veritabanı, dosya paylaşımı (`vm04-win10`/`vm05-win11` → `vm08-filesrv`) ve bastion SSH yönetimi kesintisiz çalışmaya devam eder.

---

## 7. Etik Kurallar ve Uyumluluk

1. **Etik Kural 1 (İzole Sanal Ağ):** Tüm tarama ve erişim denemeleri yalnızca VirtualBox `Internal Network` üzerinde ve özel RFC 1918 IP bloklarında yürütülür. `lab/lateral_movement_test.sh` scripti RFC 1918 dışındaki herhangi bir IP aralığını reddeden dahili güvenlik kontrolüne sahiptir.
2. **Etik Kural 2 (Zararlı Yazılım Kullanılmaz):** Çalışmada hiçbir exploit, fidye yazılımı, worm veya hazır zararlı yazılım çalıştırılmaz; yalnızca standart ağ yönetim/test araçları (`nmap`, `ssh`, `smbclient`, `tcpdump`, `iperf3`) kullanılır.
3. **Etik Kural 3 (Sürüm, Tarih ve Maskeleme):** Kullanılan tüm bileşen sürümleri ve test tarihi (`2026-12-30`) rapor başında belirtilmiştir; gerçek IP, parola ve lisans anahtarları maskelenmiştir.

---

## 8. Sonuç

10 VM'li kurumsal laboratuvar modelinde mikro-segmentasyon (ağ katmanı VLAN/pfSense + düğüm katmanı host firewall) uygulandığında:
- İhlal edilmiş bir LAN istemcisinden (`vm03-kali`) yatay hareketle erişilebilen hedef sayısı **9'dan 0'a (%100 azalma)** düşmüştür.
- Yetkili bir Windows istemcisinin (`vm04-win10`) ele geçirilmesi durumunda dahi yayılım alanı **9 hedeften yalnızca 1 yetkili dosya sunucusuna (%88.9 azalma)** sınırlanmıştır.
- Ağ genelinde 90 yönlü düğüm çiftinin **%90.0'ında** SMB/SSH yatay hareket yolu kapatılırken, meşru kurumsal servisler kesintisiz korunmuştur.
