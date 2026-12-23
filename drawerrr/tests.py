import csv
import subprocess
import sys
import unittest

binary = sys.argv.pop()


def run(*inputs):
    command = [binary]
    if inputs:
        command.append("--operator")

    output = subprocess.check_output(
        command, input="\n".join(inputs), text=True, stderr=subprocess.PIPE
    )
    return list(csv.DictReader(output.splitlines()))


class VacuumTests(unittest.TestCase):
    def test_comparison(self):
        rows = run()
        self.assertEqual(len(rows), 28)
        for a, b in zip(rows[::2], rows[1::2]):
            for field in (
                "ms",
                "seq",
                "requested_mps",
                "synthetic_primary",
                "synthetic_independent",
                "max_age_ms",
                "input",
                "evidence",
            ):
                self.assertEqual(a[field], b[field])
            self.assertEqual(a["applied_mps"], "0.050")
            if b["evidence"] != "clear":
                self.assertEqual(b["applied_mps"], "0.000")
        self.assertEqual(rows[7]["x_end_m"], "0.000")
        self.assertEqual(rows[6]["x_end_m"], "0.020")
        self.assertEqual(rows[-1]["x_end_m"], "0.005")
        self.assertEqual(rows, run())

    def test_clear(self):
        self.assertEqual(run("clear")[0]["applied_mps"], "0.050")

    def test_first_step_inhibition(self):
        for hazard in ("person", "obstacle", "unknown", "stale", "invalid"):
            row = run(hazard)[0]
            self.assertEqual(
                row["transition"], "AUTONOMOUS>PROTECTIVE_STOP>HUMAN_REQUIRED"
            )
            self.assertEqual(row["x_end_m"], "0.000")

    def test_unattended(self):
        rows = run("person", "clear", *(["wait"] * 600), "resume")
        self.assertEqual(len(rows), 603)
        self.assertTrue(all(r["x_end_m"] == "0.000" for r in rows))
        self.assertEqual(rows[-1]["decision"], "denied")

    def test_handoff(self):
        rows = run("person", "take", "resume", "clear", "wait", "resume", "wait")
        self.assertEqual(
            [r["decision"] for r in rows],
            ["blocked", "acknowledged", "denied", "held", "held", "rearmed", "allowed"],
        )
        self.assertTrue(all(r["applied_mps"] == "0.000" for r in rows[:-1]))
        self.assertEqual(rows[-2]["transition"], "HUMAN_CONTROL>READY")
        self.assertEqual(rows[-1]["transition"], "READY>AUTONOMOUS")
        self.assertGreater(int(rows[-1]["seq"]), int(rows[-2]["seq"]))
        self.assertEqual(rows[-1]["x_end_m"], "0.005")

    def test_recheck(self):
        rows = run("person", "take", "clear", "resume", "stale")
        self.assertEqual(rows[-1]["decision"], "blocked")
        self.assertEqual(rows[-1]["x_end_m"], "0.000")


unittest.main(verbosity=2)
