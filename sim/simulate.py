#!/usr/bin/env python3
"""10-VM Mikro-Segmentasyon Yayilim Sinirlama Simulatoru.

Saf Python standart kutuphanesi ile calisir.
policy/microseg_policy.json dosyasini okuyarak segmentsiz (Flat) ve
mikro-segmentli (Zero-Trust) aglarda SMB (445) ve SSH (22) yatay hareket
tarama + erisim denemelerini simule eder, sayisal metrikler, karar tablosu,
SVG grafikler ve HTML ozet raporu uretir.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "policy" / "microseg_policy.json"
RESULTS_DIR = ROOT / "results"


@dataclass(frozen=True)
class Evaluation:
    action: str
    rule_id: str
    rationale: str
    logged: bool


def load_policy(path: Path = POLICY_PATH) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _match_selector(selector: str, node: dict[str, Any]) -> bool:
    for token in (t.strip() for t in selector.split(",")):
        if token == "any":
            return True
        if token.startswith("node:") and token[5:] == node["id"]:
            return True
        if token.startswith("zone:") and token[5:] == node["zone"]:
            return True
    return False


def evaluate_packet(
    policy: dict[str, Any],
    src: dict[str, Any],
    dst: dict[str, Any],
    port: int,
    segmented: bool,
) -> Evaluation:
    """Kaynak -> Hedef + Port istegini segmentsiz veya mikro-segmentli moda gore degerlendirir."""
    if not segmented:
        return Evaluation(
            action="ALLOW",
            rule_id="FLAT-ALLOW",
            rationale="Segmentsiz (duz) agda tum dahili trafik acik",
            logged=False,
        )

    for rule in policy["rules"]:
        if not _match_selector(rule["source"], src):
            continue
        if not _match_selector(rule["destination"], dst):
            continue
        ports = rule["ports"]
        if "*" in ports or port in ports:
            return Evaluation(
                action=rule["action"],
                rule_id=rule["id"],
                rationale=rule["rationale"],
                logged=bool(rule.get("log", False)),
            )

    return Evaluation(
        action=policy["metadata"].get("default_action", "DENY"),
        rule_id="IMPLICIT-DENY",
        rationale="Varsayilan reddet politikasi",
        logged=True,
    )


def simulate_lateral_from(
    policy: dict[str, Any], source_id: str, segmented: bool
) -> dict[str, Any]:
    """Belirli bir baslangic dugumunden diger 9 dugume SMB/SSH tarama ve erisim denemesi."""
    nodes = policy["nodes"]
    src = next(n for n in nodes if n["id"] == source_id)
    lateral_ports: list[int] = policy["metadata"]["tested_lateral_ports"]

    attempts: list[dict[str, Any]] = []
    reachable_hosts: set[str] = set()
    compromisable_hosts: set[str] = set()
    reachable_by_port: dict[int, set[str]] = {p: set() for p in lateral_ports}
    blocked_attempts = 0
    logged_alerts = 0

    for dst in nodes:
        if dst["id"] == source_id:
            continue
        for port in lateral_ports:
            ev = evaluate_packet(policy, src, dst, port, segmented=segmented)
            service_open = str(port) in dst["open_ports"]
            auth_ok = bool(dst["auth_accepts_lateral"].get(str(port), False))

            if ev.action == "DENY":
                scan_result = "FILTERED"
                access_result = "BLOCKED"
                blocked_attempts += 1
                if ev.logged:
                    logged_alerts += 1
            elif not service_open:
                scan_result = "CLOSED"
                access_result = "NO_SERVICE"
            else:
                scan_result = "OPEN"
                reachable_hosts.add(dst["id"])
                reachable_by_port[port].add(dst["id"])
                if auth_ok:
                    access_result = "ACCESS_GRANTED"
                    compromisable_hosts.add(dst["id"])
                else:
                    access_result = "AUTH_DENIED"

            attempts.append(
                {
                    "source": src["id"],
                    "source_zone": src["zone"],
                    "target": dst["id"],
                    "target_zone": dst["zone"],
                    "target_ip": dst["ip"] if segmented else dst["flat_ip"],
                    "port": port,
                    "service": "SSH" if port == 22 else "SMB",
                    "policy_action": ev.action,
                    "rule_id": ev.rule_id,
                    "scan_result": scan_result,
                    "access_result": access_result,
                }
            )

    total_targets = len(nodes) - 1
    return {
        "source": source_id,
        "source_zone": src["zone"],
        "mode": "microsegmented" if segmented else "unsegmented",
        "total_other_hosts": total_targets,
        "reachable_host_count": len(reachable_hosts),
        "reachable_hosts": sorted(reachable_hosts),
        "compromisable_host_count": len(compromisable_hosts),
        "compromisable_hosts": sorted(compromisable_hosts),
        "ssh_reachable_count": len(reachable_by_port[22]),
        "smb_reachable_count": len(reachable_by_port[445]),
        "blast_radius_pct": round((len(reachable_hosts) / total_targets) * 100, 1),
        "blocked_attempts": blocked_attempts,
        "logged_alerts": logged_alerts,
        "attempts": attempts,
    }


def build_reachability_matrix(policy: dict[str, Any], segmented: bool) -> list[list[int]]:
    """10x10 matris: cell[i][j] = 1 ise node i, node j'ye SSH veya SMB ile ulasabilir."""
    nodes = policy["nodes"]
    ports = policy["metadata"]["tested_lateral_ports"]
    matrix: list[list[int]] = []
    for src in nodes:
        row: list[int] = []
        for dst in nodes:
            if src["id"] == dst["id"]:
                row.append(-1)
                continue
            can_reach = False
            for p in ports:
                ev = evaluate_packet(policy, src, dst, p, segmented=segmented)
                if ev.action == "ALLOW" and str(p) in dst["open_ports"]:
                    can_reach = True
                    break
            row.append(1 if can_reach else 0)
        matrix.append(row)
    return matrix


def write_decision_table_csv(policy: dict[str, Any], out_path: Path) -> None:
    """Tum 10 dugum arasindaki SMB/SSH politika karar tablosunu CSV olarak yazar."""
    nodes = policy["nodes"]
    ports = policy["metadata"]["tested_lateral_ports"]
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "Kaynak_VM",
                "Kaynak_Zone",
                "Hedef_VM",
                "Hedef_Zone",
                "Port",
                "Servis",
                "Segmentsiz_Durum",
                "MikroSeg_Karar",
                "Kural_ID",
                "Loglama",
                "Gerekce",
            ]
        )
        for src in nodes:
            for dst in nodes:
                if src["id"] == dst["id"]:
                    continue
                for port in ports:
                    ev = evaluate_packet(policy, src, dst, port, segmented=True)
                    writer.writerow(
                        [
                            src["id"],
                            src["zone"],
                            dst["id"],
                            dst["zone"],
                            port,
                            "SSH" if port == 22 else "SMB",
                            "ALLOW (Flat)",
                            ev.action,
                            ev.rule_id,
                            "EVET" if ev.logged else "HAYIR",
                            ev.rationale,
                        ]
                    )


def generate_comparison_svg(
    flat_kali: dict[str, Any],
    seg_kali: dict[str, Any],
    flat_win: dict[str, Any],
    seg_win: dict[str, Any],
    out_path: Path,
) -> None:
    """Once/sonra erisilebilir hedef sayisi karsilastirma SVG cubuk grafigi."""
    metrics = [
        ("Kali: Erisilebilir Host", flat_kali["reachable_host_count"], seg_kali["reachable_host_count"]),
        ("Kali: SSH (22) Acik", flat_kali["ssh_reachable_count"], seg_kali["ssh_reachable_count"]),
        ("Kali: SMB (445) Acik", flat_kali["smb_reachable_count"], seg_kali["smb_reachable_count"]),
        ("Win10: Erisilebilir Host", flat_win["reachable_host_count"], seg_win["reachable_host_count"]),
        ("Win10: SMB (445) Acik", flat_win["smb_reachable_count"], seg_win["smb_reachable_count"]),
    ]
    width, height = 780, 380
    chart_x, chart_y, chart_w, chart_h = 60, 70, 680, 230
    max_val = 9

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<text x="390" y="30" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="16" font-weight="bold" fill="#1e293b">Segmentsiz vs Mikro-Segmentli Ag: Erisilebilir Hedef Sayisi (9 Hedef VM)</text>',
        '<rect x="240" y="42" width="14" height="14" fill="#ef4444" rx="2"/>',
        '<text x="260" y="54" font-family="Segoe UI, Arial, sans-serif" font-size="12" fill="#334155">Segmentsiz (Flat LAN)</text>',
        '<rect x="420" y="42" width="14" height="14" fill="#10b981" rx="2"/>',
        '<text x="440" y="54" font-family="Segoe UI, Arial, sans-serif" font-size="12" fill="#334155">Mikro-Segmentli (Zero-Trust)</text>',
    ]

    # Yatay kilavuz cizgileri
    for val in range(0, max_val + 1, 3):
        y = chart_y + chart_h - (val / max_val) * chart_h
        lines.append(f'<line x1="{chart_x}" y1="{y:.1f}" x2="{chart_x + chart_w}" y2="{y:.1f}" stroke="#e2e8f0" stroke-width="1"/>')
        lines.append(f'<text x="{chart_x - 10}" y="{y + 4:.1f}" text-anchor="end" font-family="Segoe UI, Arial, sans-serif" font-size="11" fill="#64748b">{val}</text>')

    group_w = chart_w / len(metrics)
    bar_w = 34
    for i, (label, before, after) in enumerate(metrics):
        gx = chart_x + i * group_w + group_w / 2
        h1 = (before / max_val) * chart_h
        h2 = (after / max_val) * chart_h
        y1 = chart_y + chart_h - h1
        y2 = chart_y + chart_h - h2

        lines.append(f'<rect x="{gx - bar_w - 4:.1f}" y="{y1:.1f}" width="{bar_w}" height="{h1:.1f}" fill="#ef4444" rx="3"/>')
        lines.append(f'<text x="{gx - bar_w/2 - 4:.1f}" y="{y1 - 6:.1f}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="bold" fill="#991b1b">{before}</text>')

        lines.append(f'<rect x="{gx + 4:.1f}" y="{y2:.1f}" width="{bar_w}" height="{max(h2, 2):.1f}" fill="#10b981" rx="3"/>')
        lines.append(f'<text x="{gx + bar_w/2 + 4:.1f}" y="{y2 - 6:.1f}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="bold" fill="#065f46">{after}</text>')

        lines.append(f'<text x="{gx:.1f}" y="{chart_y + chart_h + 22}" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="11" fill="#334155">{label}</text>')

    lines.append(f'<line x1="{chart_x}" y1="{chart_y + chart_h}" x2="{chart_x + chart_w}" y2="{chart_y + chart_h}" stroke="#94a3b8" stroke-width="1.5"/>')
    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def generate_heatmap_svg(
    nodes: list[dict[str, Any]],
    flat_matrix: list[list[int]],
    seg_matrix: list[list[int]],
    out_path: Path,
) -> None:
    """10x10 dugum erisilebilirlik matrisi (Segmentsiz vs Mikro-Segmentli) SVG."""
    cell = 26
    n = len(nodes)
    left_pad = 105
    top_pad = 95
    gap = 120
    width = left_pad + n * cell + gap + n * cell + 40
    height = top_pad + n * cell + 60

    def draw_grid(matrix: list[list[int]], ox: int, title: str) -> list[str]:
        parts = [
            f'<text x="{ox + (n * cell) / 2:.1f}" y="32" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="bold" fill="#1e293b">{title}</text>'
        ]
        for j, nd in enumerate(nodes):
            cx = ox + j * cell + cell / 2
            parts.append(
                f'<text x="{cx:.1f}" y="{top_pad - 8}" text-anchor="start" transform="rotate(-45 {cx:.1f} {top_pad - 8})" font-family="Segoe UI, Arial, sans-serif" font-size="10" fill="#334155">{nd["id"]}</text>'
            )
        for i, nd in enumerate(nodes):
            cy = top_pad + i * cell + cell / 2 + 4
            parts.append(
                f'<text x="{ox - 8}" y="{cy:.1f}" text-anchor="end" font-family="Segoe UI, Arial, sans-serif" font-size="10" fill="#334155">{nd["id"]}</text>'
            )
            for j in range(n):
                val = matrix[i][j]
                color = "#cbd5e1" if val == -1 else ("#ef4444" if val == 1 else "#dcfce7")
                parts.append(
                    f'<rect x="{ox + j * cell}" y="{top_pad + i * cell}" width="{cell - 2}" height="{cell - 2}" fill="{color}" rx="3"/>'
                )
        return parts

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        *draw_grid(flat_matrix, left_pad, "Segmentsiz Ag (Flat LAN)"),
        *draw_grid(seg_matrix, left_pad + n * cell + gap, "Mikro-Segmentli Ag (Zero-Trust)"),
        f'<rect x="{left_pad}" y="{height - 32}" width="14" height="14" fill="#ef4444" rx="2"/>',
        f'<text x="{left_pad + 20}" y="{height - 21}" font-family="Segoe UI, Arial, sans-serif" font-size="11" fill="#334155">SMB/SSH Erisilebilir</text>',
        f'<rect x="{left_pad + 165}" y="{height - 32}" width="14" height="14" fill="#dcfce7" rx="2"/>',
        f'<text x="{left_pad + 185}" y="{height - 21}" font-family="Segoe UI, Arial, sans-serif" font-size="11" fill="#334155">Engellendi / Erisilemez</text>',
        f'<rect x="{left_pad + 345}" y="{height - 32}" width="14" height="14" fill="#cbd5e1" rx="2"/>',
        f'<text x="{left_pad + 365}" y="{height - 21}" font-family="Segoe UI, Arial, sans-serif" font-size="11" fill="#334155">Kendisi</text>',
        "</svg>",
    ]
    out_path.write_text("\n".join(lines), encoding="utf-8")


def generate_dashboard_html(summary: dict[str, Any], out_path: Path) -> None:
    """Tarayicida acilabilen ozet HTML raporu."""
    kali_flat = summary["scenarios"]["vm03-kali"]["unsegmented"]
    kali_seg = summary["scenarios"]["vm03-kali"]["microsegmented"]
    reduction = (
        round((1 - kali_seg["reachable_host_count"] / kali_flat["reachable_host_count"]) * 100, 1)
        if kali_flat["reachable_host_count"]
        else 0.0
    )

    rows_html = []
    for att_flat, att_seg in zip(kali_flat["attempts"], kali_seg["attempts"]):
        badge = (
            '<span class="allow">ALLOW</span>'
            if att_seg["policy_action"] == "ALLOW"
            else '<span class="deny">DENY</span>'
        )
        rows_html.append(
            f"<tr><td>{att_seg['target']}</td><td>{att_seg['target_zone']}</td>"
            f"<td>{att_seg['service']} ({att_seg['port']})</td>"
            f"<td>{att_flat['scan_result']} / {att_flat['access_result']}</td>"
            f"<td>{badge} ({att_seg['rule_id']})</td>"
            f"<td>{att_seg['scan_result']} / {att_seg['access_result']}</td></tr>"
        )

    html = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8"/>
<title>Mikro-Segmentasyon Simulasyon Sonuclari</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 28px auto; max-width: 1020px; color: #1e293b; background: #f8fafc; }}
  h1, h2 {{ color: #0f172a; }}
  .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 18px 0; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; }}
  .card .val {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
  .red {{ color: #dc2626; }} .green {{ color: #059669; }} .blue {{ color: #2563eb; }}
  .panel {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px; margin-bottom: 18px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }}
  th {{ background: #f1f5f9; }}
  .allow {{ background: #dcfce7; color: #166534; padding: 2px 7px; border-radius: 4px; font-weight: 600; }}
  .deny {{ background: #fee2e2; color: #991b1b; padding: 2px 7px; border-radius: 4px; font-weight: 600; }}
  img {{ max-width: 100%; height: auto; }}
</style>
</head>
<body>
  <h1>Mikro-Segmentasyonun Yayilimi Sinirlama Etkisi (10 VM)</h1>
  <p><strong>Test Tarihi:</strong> {summary['metadata']['test_date']} &nbsp;|&nbsp; <strong>Surum:</strong> {summary['metadata']['version']} &nbsp;|&nbsp; <strong>Kaynak Test Dugumu:</strong> vm03-kali (LAN-CLIENT)</p>

  <div class="cards">
    <div class="card"><div>Segmentsiz Erisilebilir Host</div><div class="val red">{kali_flat['reachable_host_count']} / 9</div></div>
    <div class="card"><div>Mikro-Segmentli Erisilebilir Host</div><div class="val green">{kali_seg['reachable_host_count']} / 9</div></div>
    <div class="card"><div>Yayilim Yuzeyi Azalmasi</div><div class="val blue">%{reduction}</div></div>
    <div class="card"><div>Engellenen / Loglanan Deneme</div><div class="val">{kali_seg['blocked_attempts']} / {kali_seg['logged_alerts']}</div></div>
  </div>

  <div class="panel">
    <h2>Once / Sonra Sayisal Karsilastirma</h2>
    <img src="comparison_chart.svg" alt="Karsilastirma Grafigi"/>
  </div>

  <div class="panel">
    <h2>10x10 Dugum Erisilebilirlik Matrisi (SMB &amp; SSH)</h2>
    <img src="reachability_heatmap.svg" alt="Erisilebilirlik Matrisi"/>
  </div>

  <div class="panel">
    <h2>vm03-kali Tarama ve Erisim Denemesi Detay Tablosu</h2>
    <table>
      <thead><tr><th>Hedef VM</th><th>Zone</th><th>Servis</th><th>Segmentsiz Sonuc</th><th>Mikro-Seg Kural</th><th>Mikro-Seg Sonuc</th></tr></thead>
      <tbody>{"".join(rows_html)}</tbody>
    </table>
  </div>
</body>
</html>
"""
    out_path.write_text(html, encoding="utf-8")


def run_simulation(policy_path: Path = POLICY_PATH, results_dir: Path = RESULTS_DIR) -> dict[str, Any]:
    policy = load_policy(policy_path)
    results_dir.mkdir(parents=True, exist_ok=True)

    # Ana senaryolar: Kali (ihlal edilmis LAN istemcisi), Win10 (yetkili SMB istemcisi), Web (DMZ), Bastion (MGMT)
    scenario_sources = ["vm03-kali", "vm04-win10", "vm01-web", "vm10-mgmt-log"]
    scenarios: dict[str, Any] = {}
    for src_id in scenario_sources:
        scenarios[src_id] = {
            "unsegmented": simulate_lateral_from(policy, src_id, segmented=False),
            "microsegmented": simulate_lateral_from(policy, src_id, segmented=True),
        }

    flat_matrix = build_reachability_matrix(policy, segmented=False)
    seg_matrix = build_reachability_matrix(policy, segmented=True)

    flat_pairs = sum(cell == 1 for row in flat_matrix for cell in row)
    seg_pairs = sum(cell == 1 for row in seg_matrix for cell in row)

    summary = {
        "metadata": policy["metadata"],
        "network_totals": {
            "total_vms": len(policy["nodes"]),
            "total_directed_pairs": len(policy["nodes"]) * (len(policy["nodes"]) - 1),
            "unsegmented_reachable_pairs": flat_pairs,
            "microsegmented_reachable_pairs": seg_pairs,
            "overall_pair_reduction_pct": round((1 - seg_pairs / flat_pairs) * 100, 1) if flat_pairs else 0.0,
        },
        "scenarios": scenarios,
    }

    (results_dir / "simulation_results.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    write_decision_table_csv(policy, results_dir / "decision_table.csv")
    generate_comparison_svg(
        scenarios["vm03-kali"]["unsegmented"],
        scenarios["vm03-kali"]["microsegmented"],
        scenarios["vm04-win10"]["unsegmented"],
        scenarios["vm04-win10"]["microsegmented"],
        results_dir / "comparison_chart.svg",
    )
    generate_heatmap_svg(policy["nodes"], flat_matrix, seg_matrix, results_dir / "reachability_heatmap.svg")
    generate_dashboard_html(summary, results_dir / "dashboard.html")
    return summary


if __name__ == "__main__":
    result = run_simulation()
    kali_before = result["scenarios"]["vm03-kali"]["unsegmented"]
    kali_after = result["scenarios"]["vm03-kali"]["microsegmented"]
    totals = result["network_totals"]
    print("=== Mikro-Segmentasyon Simulasyonu Tamamlandi ===")
    print(f"vm03-kali -> Erisilebilir host: {kali_before['reachable_host_count']}/9 (Segmentsiz) -> {kali_after['reachable_host_count']}/9 (Mikro-Segmentli)")
    print(f"vm03-kali -> SSH acik: {kali_before['ssh_reachable_count']} -> {kali_after['ssh_reachable_count']} | SMB acik: {kali_before['smb_reachable_count']} -> {kali_after['smb_reachable_count']}")
    print(f"Ag geneli erisilebilir cift (90 cift): {totals['unsegmented_reachable_pairs']} -> {totals['microsegmented_reachable_pairs']} (%{totals['overall_pair_reduction_pct']} azalma)")
    print(f"Ciktilar yazildi: {RESULTS_DIR}")
