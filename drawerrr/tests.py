import csv
import subprocess
import sys
import unittest

frame_tests = sys.argv.pop()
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

    def test_takeover_stops_ready_and_autonomous(self):
        for inputs, transition, position in (
            (("person", "take", "clear", "resume"), "READY>HUMAN_CONTROL", "0.000"),
            (("clear",), "AUTONOMOUS>HUMAN_CONTROL", "0.005"),
        ):
            with self.subTest(inputs=inputs):
                rows = run(*inputs, "take", "wait", "resume", "wait")
                take, hold, resume, motion = rows[-4:]
                self.assertEqual(take["transition"], transition)
                self.assertEqual(take["decision"], "acknowledged")
                for row in (take, hold, resume):
                    self.assertEqual(row["applied_mps"], "0.000")
                    self.assertEqual(row["x_end_m"], position)
                self.assertEqual(resume["decision"], "rearmed")
                self.assertEqual(motion["applied_mps"], "0.050")

    def test_frame_boundaries(self):
        header = list(run()[0])
        output = subprocess.check_output([frame_tests], text=True)
        rows = list(csv.DictReader(output.splitlines(), fieldnames=header))
        self.assertEqual(len(rows), 20)
        self.assertEqual(
            [r["decision"] for r in rows[:5]],
            ["blocked", "acknowledged", "Clock", "Clock", "denied"],
        )
        wide = rows[5:13]
        self.assertEqual(
            [r["decision"] for r in wide],
            [
                "blocked",
                "acknowledged",
                "rearmed",
                "allowed",
                "acknowledged",
                "rearmed",
                "Clock",
                "Clock",
            ],
        )
        self.assertEqual(int(wide[1]["ms"]), 4294967300)
        self.assertEqual(int(wide[4]["seq"]), 4294967296)
        max_tick = ((1 << 64) - 1) // 100
        for row in wide[5:]:
            self.assertEqual(int(row["ms"]), max_tick * 100)
        self.assertEqual(int(wide[5]["seq"]), max_tick + 1)
        self.assertTrue(all(r["seq"] == "0" for r in wide[6:]))
        recovery = rows[13:]
        self.assertEqual(
            [r["decision"] for r in recovery],
            ["acknowledged", "denied", "denied", "denied", "held", "rearmed", "allowed"],
        )
        stationary = rows[:8] + rows[9:19]
        self.assertTrue(all(r["applied_mps"] == "0.000" for r in stationary))


unittest.main(verbosity=2)
