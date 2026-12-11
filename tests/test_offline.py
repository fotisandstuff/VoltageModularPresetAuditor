"""Public regression tests generate their own inputs and run the CLI with sockets denied."""
import csv
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

import vm_native
import vm_preset_auditor as vm
import vm_report_storage as storage

SOURCE = Path(vm.__file__).resolve()
TONE = "com/example/tone/Tone"
FILTER = "com/example/filter/Filter"
OFFLINE = """import runpy, sys
def deny(event, args):
    if event.startswith("socket."):
        raise AssertionError("Unexpected network access")
sys.addaudithook(deny)
sys.path.insert(0,sys.argv[1])
sys.argv=sys.argv[2:]
runpy.run_path(sys.argv[0],run_name="__main__")
"""


def dependencies(*classes):
    return b"\0".join(b"module-type\0" + cp.encode() + b"\0" for cp in classes)


class OfflineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.assets = self.root / "Patches"
        self.assets.mkdir()
        self.voltage = self.root / "Voltage"
        (self.voltage / "Modules").mkdir(parents=True)
        self.out = self.assets / "_VM_Audit_Offline"

    def run_auditor(self, *args, folder=None, expected=0):
        proc = subprocess.run([sys.executable, "-c", OFFLINE, str(SOURCE.parent), str(SOURCE),
                               str(folder or self.assets), "--voltage-root", str(self.voltage), *args],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, expected, proc.stdout + proc.stderr)

    def report(self):
        return json.loads((self.out / "report.json").read_text(encoding="utf-8"))

    def test_asset_counts_and_cabinet_instances(self):
        (self.assets / "Tone.voltagepreset").write_bytes(dependencies(TONE, FILTER))
        (self.assets / "Pair.cabinet").write_bytes(dependencies(TONE, TONE))
        self.run_auditor()
        report = self.report()
        self.assertTrue(report["audit_self_check"]["passed"])
        self.assertEqual(report["edition"], "offline")
        pkg = vm.canonical_package_from_classpath(TONE)
        usage = report["missing_modules"][pkg]
        self.assertEqual((usage["presets_affected"], usage["cabinets_affected"], usage["total_assets_affected"]), (1, 1, 2))
        self.assertEqual(report["cabinet_module_instances"]["Pair.cabinet"], 2)
        with (self.out / "missing_modules.csv").open(encoding="utf-8-sig", newline="") as file:
            csv_usage = {r["package_id"]: r for r in csv.DictReader(file)}
        self.assertEqual(int(csv_usage[pkg]["total_assets_affected"]), 2)
        main = (self.out / "report.html").read_text(encoding="utf-8")
        cabinet = (self.out / "cabinet_report.html").read_text(encoding="utf-8")
        for heading in ("Presets affected", "Cabinets affected", "Total assets"):
            self.assertIn(heading, main)
        self.assertIn("Cabinets affected", cabinet)
        self.assertNotIn("Presets affected", cabinet)

    def test_preset_report_only_has_preset_usage_and_escapes_text(self):
        asset = self.assets / "Patch <tag> & name.voltagepreset"
        dep = vm.Dependency(TONE, vm.canonical_package_from_classpath(TONE), "Tone <example>", False, "high")
        assets = {asset: [dep]}
        page = vm.write_local_html(self.root, self.assets, assets, {}, {asset: "ok"}, vm.summarize_missing(assets, {}))
        text = page.read_text(encoding="utf-8")
        self.assertIn("Presets affected", text)
        self.assertNotIn("Cabinets affected", text)
        self.assertIn("Patch &lt;tag&gt; &amp; name.voltagepreset", text)
        self.assertIn("Tone &lt;example&gt;", text)

    def test_warm_cache_resolves_current_installation(self):
        (self.assets / "One.voltagepreset").write_bytes(dependencies(TONE))
        self.run_auditor()
        self.assertEqual(self.report()["dependency_summary"]["unique_missing_package_count"], 1)
        (self.voltage / "Modules" / "example.module").write_bytes(TONE.encode())
        self.run_auditor()
        self.assertEqual(self.report()["scan_cache_summary"]["dependency_hits"], 1)
        self.assertEqual(self.report()["dependency_summary"]["unique_missing_package_count"], 0)

    def test_similar_installed_namespace_is_insufficient(self):
        sibling = vm.canonical_package_from_classpath("com/example/tone/Other")
        present, _, _ = vm.resolve_installed_package(TONE, {sibling}, vm.installed_namespaces_from_packages({sibling}))
        self.assertFalse(present)

    def test_changed_content_with_same_size_and_mtime_is_rescanned(self):
        file = self.assets / "Patch.voltagepreset"
        file.write_bytes(dependencies(TONE))
        self.run_auditor()
        stat = file.stat()
        file.write_bytes(dependencies(TONE.replace("Tone", "Solo")))
        os.utime(file, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        self.run_auditor()
        self.assertEqual(self.report()["scan_cache_summary"]["dependency_hits"], 0)
        self.assertIn("com.example.tone.solo.module", self.report()["missing_modules"])

    def test_unverified_assets_and_opaque_module_preset(self):
        (self.assets / "Unreadable.voltagepreset").write_bytes(b"unknown")
        (self.assets / "Unknown.modpreset").write_bytes(b"opaque")
        self.run_auditor()
        report = self.report()
        self.assertEqual(report["dependency_summary"]["complete_preset_count"], 0)
        self.assertEqual(report["dependency_summary"]["unverified_preset_count"], 1)
        self.assertEqual(report["modpresets"]["Unknown.modpreset"]["resolution_method"], "unresolved")
        self.assertEqual(report["audit_self_check"]["status"], "pass-with-warnings")
        self.assertIn("Unverified presets", (self.out / "report.html").read_text(encoding="utf-8"))

    def test_empty_or_mistyped_input_preserves_reports(self):
        self.out.mkdir()
        marker = self.out / "report.html"
        marker.write_text("Keep this report", encoding="utf-8")
        self.run_auditor(expected=3)
        self.assertEqual(marker.read_text(encoding="utf-8"), "Keep this report")
        absent = self.root / "Does not exist"
        self.run_auditor(folder=absent, expected=2)
        self.assertFalse(absent.exists())

    def test_existing_unrelated_output_is_preserved(self):
        (self.assets / "Patch.voltagepreset").write_bytes(dependencies(TONE))
        other = self.root / "Previous audit"
        other.mkdir()
        report = other / "report.json"
        report.write_text('{"previous": true}', encoding="utf-8")
        self.run_auditor("--out", str(other), expected=2)
        self.assertEqual(report.read_text(encoding="utf-8"), '{"previous": true}')

    def test_existing_files_without_report_json_are_preserved(self):
        (self.assets / "Patch.voltagepreset").write_bytes(dependencies(TONE))
        for index, name in enumerate(("report.html", "cabinet_summary.csv", "state_controls.csv",
                                      "topology_report.html", "scan_cache.tmp", "state_cache.sqlite3")):
            with self.subTest(name=name):
                target = self.out if index == 0 else self.root / f"Custom {index}"
                target.mkdir()
                (target / name).write_bytes(b"keep me")
                args = [] if index == 0 else ["--out", str(target)]
                self.run_auditor(*args, "--no-state", "--no-topology", expected=2)
                self.assertEqual({p.name: p.read_bytes() for p in target.iterdir()}, {name: b"keep me"})

    def test_unrecognized_marker_does_not_authorize_cleanup(self):
        (self.assets / "Patch.voltagepreset").write_bytes(dependencies(TONE))
        self.out.mkdir()
        marker = self.out / ".vm-offline-audit"
        marker.write_bytes(b"other project")
        old = self.out / "cabinet_summary.csv"
        old.write_bytes(b"keep me")
        self.run_auditor(expected=2)
        self.assertEqual(old.read_bytes(), b"keep me")
        self.assertEqual(marker.read_bytes(), b"other project")

    def test_windows_marker_permits_cached_rerun_and_preserves_notes(self):
        (self.assets / "Patch.voltagepreset").write_bytes(dependencies(TONE))
        self.out.mkdir()
        notes = self.out / "notes.txt"
        notes.write_bytes(b"personal notes")
        self.run_auditor()
        (self.out / ".vm-offline-audit").write_bytes(b"Voltage Modular Preset Auditor Offline\r\n")
        self.run_auditor()
        self.assertEqual(self.report()["scan_cache_summary"]["dependency_hits"], 1)
        self.assertEqual(notes.read_bytes(), b"personal notes")

    def test_linked_report_in_marked_directory_is_preserved(self):
        (self.assets / "Patch.voltagepreset").write_bytes(dependencies(TONE))
        self.run_auditor()
        other = self.root / "personal.html"
        other.write_bytes(b"keep me")
        report = self.out / "report.html"
        report.unlink()
        try:
            report.symlink_to(other)
        except (OSError, NotImplementedError):
            self.skipTest("Creating symbolic links is unavailable here")
        self.run_auditor(expected=2)
        self.assertTrue(report.is_symlink())
        self.assertEqual(other.read_bytes(), b"keep me")

    def test_report_outputs_and_share_archive(self):
        (self.assets / "Patch.voltagepreset").write_bytes(dependencies(FILTER))
        self.run_auditor("--state-detail-csv")
        self.assertTrue((self.out / "state_controls.csv").is_file())
        self.run_auditor()
        self.assertFalse((self.out / "state_controls.csv").exists())
        with gzip.open(self.out / "state.json.gz", "rt", encoding="utf-8") as file:
            self.assertIsInstance(json.load(file), dict)
        (self.out / "state_personal_notes.csv").write_text("private", encoding="utf-8")
        with zipfile.ZipFile(storage.share_audit(self.out)) as archive:
            names = {Path(n).name for n in archive.namelist()}
            self.assertIn("state.json.gz", names)
            self.assertIn("report.html", names)
            self.assertNotIn("state_personal_notes.csv", names)
            self.assertFalse(any("cache" in n for n in names))
        self.run_auditor("--no-topology", "--no-state")
        page = (self.out / "report.html").read_text(encoding="utf-8")
        for name in ("state_report.html", "topology_report.html"):
            self.assertNotIn(name, page)
            self.assertFalse((self.out / name).exists())

    def test_bounded_decoding_and_cosmetic_classification(self):
        file = self.assets / "Oversize.voltagepreset"
        file.write_bytes(b"main" * 50)
        with self.assertRaises(vm_native.NativeError) as error:
            vm_native.read_asset(file, max_bytes=32)
        self.assertEqual(error.exception.status, "skipped-size-limit")
        with self.assertRaises(ValueError):
            vm._bounded_inflate(zlib.compress(b"x" * 2000), 16)
        cosmetic = vm.Dependency("BlankPanel", "jackoats.example.blankpanel.module", "Panel", False, "high")
        self.assertEqual(vm.functional_classification([cosmetic])[0], "functionally-complete")
        other = vm.Dependency(TONE, vm.canonical_package_from_classpath(TONE), "Tone", False, "high")
        self.assertEqual(vm.functional_classification([cosmetic, other])[0], "incomplete")
