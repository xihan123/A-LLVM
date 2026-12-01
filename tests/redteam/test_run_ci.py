"""Baseline gate boundary tests; ELF parser tests live in test_metrics.py."""

import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import run_metrics_ci as ci
from test_metrics import make_elf


def minimal_elf():
    return bytearray(make_elf(with_eh_frame=False, with_hdr=False))


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.sample = {key: {"count": 100} for key in ci.GROUPS}
        self.sample["function_surface"].update(method="eh_frame", confidence="high")
        self.sample["symbols"]["has_symtab"] = True

    def compare(self, old, new):
        return ci.compare_samples({"x.so": new}, {"x.so": old}, 0.15)

    def test_tolerance_boundary_and_both_directions(self):
        for count, fail in ((85, False), (115, False), (84, True), (116, True)):
            with self.subTest(count=count):
                changed = copy.deepcopy(self.sample)
                changed["imports"]["count"] = count
                self.assertEqual(bool(self.compare(self.sample, changed)), fail)
        for count, fail in ((0.85, False), (1.15, False), (0.849999, True), (1.150001, True)):
            with self.subTest(count=count):
                before, changed = copy.deepcopy(self.sample), copy.deepcopy(self.sample)
                before["entropy"]["count"], changed["entropy"]["count"] = 1.0, count
                self.assertEqual(bool(self.compare(before, changed)), fail)

    def test_zero_null_boolean_and_method_changes(self):
        for old, new in ((0, 1), (None, 0), (True, 1), (False, True)):
            with self.subTest(old=old, new=new):
                before, after = copy.deepcopy(self.sample), copy.deepcopy(self.sample)
                before["imports"]["count"], after["imports"]["count"] = old, new
                self.assertTrue(self.compare(before, after))
        changed = copy.deepcopy(self.sample)
        changed["function_surface"]["method"] = "linear_scan"
        self.assertTrue(self.compare(self.sample, changed))

    def test_missing_samples_metrics_and_ignored_provenance(self):
        self.assertTrue(ci.compare_samples({}, {"x.so": self.sample}, 0.15))
        self.assertTrue(ci.compare_samples({"x.so": self.sample}, {}, 0.15))
        changed = copy.deepcopy(self.sample)
        del changed["entropy"]["count"]
        self.assertTrue(self.compare(self.sample, changed))
        changed = copy.deepcopy(self.sample)
        changed.update(path="elsewhere.so", sha256="changed")
        self.assertFalse(self.compare(self.sample, changed))

    def test_collection_error_is_not_silently_skipped(self):
        def denied_walk(_directory, onerror):
            onerror(PermissionError("unreadable sample directory"))
            yield  # os.walk is a lazy iterator.
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(ci.os, "walk", denied_walk):
                with self.assertRaisesRegex(PermissionError, "unreadable"):
                    ci.collect(Path(directory), [])

    def test_architecture_and_per_section_counts_are_compared(self):
        before, after = copy.deepcopy(self.sample), copy.deepcopy(self.sample)
        before["sample"], after["sample"] = {"machine": 183}, {"machine": 62}
        self.assertTrue(self.compare(before, after))
        after["sample"] = {"machine": 183}
        section = {"name": ".text", "address": 4096, "fde_count": 100}
        before["function_surface"]["executable_sections"] = [section]
        after["function_surface"]["executable_sections"] = [{**section, "fde_count": 50}]
        self.assertTrue(self.compare(before, after))
        shifted_before, shifted_after = copy.deepcopy(self.sample), copy.deepcopy(self.sample)
        shifted_before["function_surface"]["eh_frame_hdr"] = {"eh_frame_address": 8192}
        shifted_after["function_surface"]["eh_frame_hdr"] = {"eh_frame_address": 1056768}
        self.assertFalse(self.compare(shifted_before, shifted_after))

    def test_exact_include_prunes_unrelated_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "reference.so").write_bytes(b"fixture")
            (root / "unrelated").mkdir()
            original_walk = ci.os.walk

            def guarded_walk(directory, onerror):
                for current, dirs, files in original_walk(directory, onerror=onerror):
                    if Path(current).name == "unrelated":
                        self.fail("excluded directory was scanned")
                    yield current, dirs, files
            with patch.object(ci.os, "walk", guarded_walk):
                self.assertEqual(ci.collect(root, ["reference.so"]),
                                 [("reference.so", root / "reference.so")])


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.build = self.root / "build dir"
        self.build.mkdir()
        self.so = self.build / "reference.so"
        self.so.write_bytes(minimal_elf())
        self.baseline = self.root / "baseline.json"
        self.out = self.root / "report dir"

    def run_ci(self, *extra):
        return subprocess.run([sys.executable, str(ci.HERE / "run_metrics_ci.py"),
                               "--build-dir", str(self.build), "--out-dir", str(self.out),
                               "--baseline", str(self.baseline), *extra],
                              capture_output=True, text=True, check=False)

    def test_record_compare_drift_and_configuration_exits(self):
        missing = self.run_ci()
        self.assertEqual(missing.returncode, 2, missing.stderr)
        recorded = self.run_ci("--update-baseline")
        self.assertEqual(recorded.returncode, 0, recorded.stderr)
        self.assertEqual(self.run_ci("--tolerance", "0.15").returncode, 0)
        (self.build / "added.so").write_bytes(minimal_elf())
        self.assertEqual(self.run_ci().returncode, 1)
        self.assertIn("missing baseline", (self.out / "metrics.md").read_text(encoding="utf-8"))
        self.assertEqual(self.run_ci("--include", "reference.so").returncode, 0)
        self.assertEqual(self.run_ci("--include", "nothing.so").returncode, 2)
        self.assertEqual(self.run_ci("--tolerance", "nan").returncode, 2)

    def test_invalid_elf_does_not_update_baseline_and_writes_reports(self):
        self.assertEqual(self.run_ci("--update-baseline").returncode, 0)
        original = self.baseline.read_bytes()
        bad = minimal_elf()
        struct.pack_into("<Q", bad, 40, 0)
        struct.pack_into("<H", bad, 60, 0)
        self.so.write_bytes(bad)
        result = self.run_ci("--update-baseline")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.baseline.read_bytes(), original)
        report = json.loads((self.out / "metrics.json").read_text(encoding="utf-8"))
        self.assertEqual(report["comparison"]["status"], "invalid_elf")
        self.assertIn("reference.so", report["errors"])
        self.assertTrue((self.out / "metrics.md").is_file())

    def test_report_path_collision_preserves_baseline(self):
        self.out.mkdir()
        for name in ("metrics.json", "metrics.md"):
            with self.subTest(name=name):
                self.baseline = self.out / name
                self.baseline.write_bytes(b"existing baseline")
                result = self.run_ci()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(self.baseline.read_bytes(), b"existing baseline")

    def test_hardlinked_report_path_preserves_baseline(self):
        self.out.mkdir()
        self.baseline.write_bytes(b"existing baseline")
        report = self.out / "metrics.json"
        try:
            report.hardlink_to(self.baseline)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"hard links unavailable: {exc}")
        result = self.run_ci()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(self.baseline.read_bytes(), b"existing baseline")


if __name__ == "__main__":
    unittest.main()
