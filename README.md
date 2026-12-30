# Mikro-Segmentasyonun Yayılımı Sınırlama Etkisi Simülasyonu (10 VM)

10 sanal makineli bir laboratuvar ağında **segmentsiz (Flat LAN)** ve **mikro-segmentli (Zero-Trust)** mimarilerin SMB (`445/tcp`) ve SSH (`22/tcp`) yatay hareket (lateral movement) üzerindeki etkisini sayısal olarak karşılaştıran final projesi paketi.

## Klasör Yapısı

- `policy/microseg_policy.json` — 10 VM envanteri, 5 segment (DMZ, LAN-CLIENT, OPT1-APP, OPT2-DATA, OPT3-MGMT) ve düğüm bazlı Allow/Deny politika kuralları.
- `sim/simulate.py` — Sıfır dış bağımlılıklı (Python 3 stdlib) 10 düğümlü simülatör; metrik, CSV karar tablosu, SVG grafikler ve HTML panel üretir.
- `sim/test_simulate.py` — Politika ve simülasyon doğrulama testleri (`unittest`).
- `results/` — Simülasyon çıktıları (`dashboard.html`, `comparison_chart.svg`, `reachability_heatmap.svg`, `decision_table.csv`, `simulation_results.json`).
- `lab/virtualbox_setup.md` — VirtualBox + pfSense CE 2.7.2 + 10 VM adım adım kurulum rehberi.
- `lab/pfsense_rules.csv` — pfSense CE arayüz/floating firewall kural tablosu.
- `lab/apply_host_firewall.sh` — Ubuntu sunucular için host-tabanlı UFW mikro-segmentasyon scripti.
- `lab/lateral_movement_test.sh` — Kali VM üzerinde çalıştırılacak zararlı kod içermeyen `nmap` + `ssh` + `smbclient` + `tcpdump` test scripti.
- `RAPOR.md` — Kapsamlı akademik proje raporu.

## Hızlı Çalıştırma (Bu Bilgisayarda)

```powershell
python -m unittest discover -s sim -v
python sim/simulate.py
```

Çıktıları görsel olarak incelemek için `results/dashboard.html` dosyasını tarayıcınızda açabilirsiniz.
