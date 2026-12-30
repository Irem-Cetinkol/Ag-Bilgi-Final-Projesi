import tempfile
import unittest
from pathlib import Path

from sim.simulate import (
    build_reachability_matrix,
    evaluate_packet,
    load_policy,
    run_simulation,
    simulate_lateral_from,
)


class TestMicrosegmentationSimulation(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy()

    def test_ten_vms_present(self) -> None:
        self.assertEqual(len(self.policy["nodes"]), 10)

    def test_kali_lateral_movement_blocked_after_segmentation(self) -> None:
        before = simulate_lateral_from(self.policy, "vm03-kali", segmented=False)
        after = simulate_lateral_from(self.policy, "vm03-kali", segmented=True)

        self.assertEqual(before["reachable_host_count"], 9)
        self.assertEqual(before["ssh_reachable_count"], 7)
        self.assertEqual(before["smb_reachable_count"], 4)

        self.assertEqual(after["reachable_host_count"], 0)
        self.assertEqual(after["compromisable_host_count"], 0)
        self.assertEqual(after["blocked_attempts"], 18)

    def test_win10_only_reaches_authorized_file_server(self) -> None:
        after = simulate_lateral_from(self.policy, "vm04-win10", segmented=True)
        self.assertEqual(after["reachable_hosts"], ["vm08-filesrv"])
        self.assertEqual(after["smb_reachable_count"], 1)
        self.assertEqual(after["ssh_reachable_count"], 0)

    def test_bastion_retains_ssh_management_access(self) -> None:
        after = simulate_lateral_from(self.policy, "vm10-mgmt-log", segmented=True)
        # SSH acik olan diger 7 dugume (vm01, vm02, vm03, vm06, vm07, vm08, vm09) ulasabilir; SMB kapali
        self.assertEqual(after["ssh_reachable_count"], 7)
        self.assertEqual(after["smb_reachable_count"], 0)

    def test_dmz_cannot_reach_data_tier(self) -> None:
        nodes = {n["id"]: n for n in self.policy["nodes"]}
        ev_smb = evaluate_packet(self.policy, nodes["vm01-web"], nodes["vm08-filesrv"], 445, segmented=True)
        ev_db = evaluate_packet(self.policy, nodes["vm01-web"], nodes["vm09-db"], 5432, segmented=True)
        self.assertEqual(ev_smb.action, "DENY")
        self.assertEqual(ev_db.action, "DENY")

    def test_network_wide_reachability_drops_sharply(self) -> None:
        flat = build_reachability_matrix(self.policy, segmented=False)
        seg = build_reachability_matrix(self.policy, segmented=True)
        flat_count = sum(c == 1 for row in flat for c in row)
        seg_count = sum(c == 1 for row in seg for c in row)
        self.assertGreater(flat_count, 75)
        self.assertLess(seg_count, 15)

    def test_artifacts_generated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run_simulation(results_dir=out)
            for name in (
                "simulation_results.json",
                "decision_table.csv",
                "comparison_chart.svg",
                "reachability_heatmap.svg",
                "dashboard.html",
            ):
                self.assertTrue((out / name).exists(), f"Missing output {name}")


if __name__ == "__main__":
    unittest.main()
