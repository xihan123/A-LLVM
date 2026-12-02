import argparse
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock


ROOT = Path(__file__).parents[2]
SPEC = importlib.util.spec_from_file_location("build_snapshot", ROOT / "scripts/build_snapshot.py")
snapshot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(snapshot)


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="snapshot test ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        original_cwd = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, original_cwd)
        self.environment = mock.patch.dict(os.environ, {"GITHUB_OUTPUT": "", "GITHUB_STEP_SUMMARY": "",
                                                      "GITHUB_SHA": "b" * 40})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.capture = mock.patch.object(snapshot, "capture", return_value="a" * 40)
        self.capture.start()
        self.addCleanup(self.capture.stop)
        tools = {name: {"path": "/host/" + name} for name in ("clang", "clang++", "cmake", "python")}
        self.identity = {"format": snapshot.FORMAT, "base_commit": "a" * 40, "llvm_major": 21,
                         "root": str(self.root), "host": "linux-x86_64", "image_version": "test-1",
                         "tools": tools, "cmake_args": snapshot.cmake_args(self.root, "AArch64;ARM;X86", tools)}
        self.write("llvm-project/.git/HEAD", b"ref: refs/heads/main\n")
        for name in ("llvm-project/llvm/CMakeLists.txt",
                     "llvm-project/llvm/lib/Transforms/Obfuscation/.ndkp-overlay-files.json",
                     "llvm-project/llvm/include/llvm/Transforms/Obfuscation/.ndkp-overlay-files.json",
                     "build/build.ninja", "build/.ninja_log", "build/.ninja_deps", "build/bin/clang",
                     "build/lib/clang/21/include/stddef.h", "build/Pass.cpp.o", "build/libObfuscation.a"):
            self.write(name, b"fixture\n")
        settings = {"CMAKE_HOME_DIRECTORY": str(self.root / "llvm-project/llvm"),
                    "CMAKE_CACHEFILE_DIR": str(self.root / "build"), "CMAKE_GENERATOR": "Ninja"}
        settings.update(option[2:].split("=", 1) for option in self.identity["cmake_args"] if option.startswith("-D"))
        self.write("build/CMakeCache.txt", "\n".join(f"{k}:STRING={v}" for k, v in settings.items()).encode())
        snapshot.write_json(snapshot.STATE_DIR / "expected.json", self.identity)
        self.reset_state()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def reset_state(self):
        snapshot.write_json(snapshot.STATE_DIR / "state.json", {
            "requested": True, "hit": False, "key": snapshot.cache_key(self.identity),
            "source_commit": "b" * 40, "overlay_sha256": "c" * 64, "restore_started_at": 0,
        })

    def validate(self, hit="true", matched_key="", head=""):
        with contextlib.redirect_stdout(io.StringIO()):
            snapshot.validate(argparse.Namespace(cache_hit=hit, cache_matched_key=matched_key, head=head))
        return snapshot.read_json(snapshot.STATE_DIR / "state.json")

    def test_complete_snapshot_is_reused(self):
        snapshot.seal()
        result = self.validate()
        self.assertTrue(result["hit"])
        self.assertEqual(result["snapshot_origin"]["repository_commit"], "b" * 40)
        self.assertTrue((self.root / "build/Pass.cpp.o").is_file())

    def test_missing_cache_discards_partial_restoration_only(self):
        self.write("keep.txt", b"keep workspace")
        result = self.validate("false")
        self.assertFalse(result["hit"])
        self.assertFalse((self.root / "build").exists())
        self.assertFalse((self.root / "llvm-project").exists())
        self.assertEqual((self.root / "keep.txt").read_bytes(), b"keep workspace")
        self.assertTrue((snapshot.STATE_DIR / "expected.json").exists())

    def test_same_size_corruption_with_preserved_mtime_is_detected(self):
        snapshot.seal()
        path = self.root / "build/Pass.cpp.o"
        before = path.stat()
        path.write_bytes(b"corrupt\n")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        result = self.validate()
        self.assertFalse(result["hit"])
        self.assertIn("contents or timestamps", result["reason"])

    def test_missing_object_is_detected(self):
        snapshot.seal()
        (self.root / "build/Pass.cpp.o").unlink()
        self.assertFalse(self.validate()["hit"])

    def test_changed_timestamp_is_detected(self):
        snapshot.seal()
        path = self.root / "build/Pass.cpp.o"
        before = path.stat()
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
        self.assertFalse(self.validate()["hit"])

    def test_incompatible_identity_is_rejected(self):
        snapshot.seal()
        manifest = snapshot.read_json(snapshot.MANIFEST)
        manifest["identity"]["base_commit"] = "d" * 40
        snapshot.write_json(snapshot.MANIFEST, manifest)
        self.assertIn("compatibility", self.validate()["reason"])

    def test_malformed_manifest_falls_back(self):
        self.write(snapshot.MANIFEST, b"not json")
        self.assertFalse(self.validate()["hit"])

    def test_compatible_restore_prefix_accepts_and_validates_snapshot(self):
        snapshot.seal()
        prefix = snapshot.cache_key(self.identity) + "-"
        state = snapshot.read_json(snapshot.STATE_DIR / "state.json")
        state.update(key=prefix + "d" * 40, restore_prefix=prefix)
        snapshot.write_json(snapshot.STATE_DIR / "state.json", state)
        result = self.validate("false", prefix + "c" * 40)
        self.assertTrue(result["hit"])

    def test_corrupt_snapshot_from_restore_prefix_falls_back(self):
        snapshot.seal()
        prefix = snapshot.cache_key(self.identity) + "-"
        state = snapshot.read_json(snapshot.STATE_DIR / "state.json")
        state.update(key=prefix + "d" * 40, restore_prefix=prefix)
        snapshot.write_json(snapshot.STATE_DIR / "state.json", state)
        self.write("build/Pass.cpp.o", b"corrupt\n")
        result = self.validate("false", prefix + "c" * 40)
        self.assertFalse(result["hit"])
        self.assertIn("contents or timestamps", result["reason"])

    def test_restore_prefix_still_checks_manifest_identity(self):
        snapshot.seal()
        prefix = snapshot.cache_key(self.identity) + "-"
        state = snapshot.read_json(snapshot.STATE_DIR / "state.json")
        state.update(key=prefix + "d" * 40, restore_prefix=prefix)
        snapshot.write_json(snapshot.STATE_DIR / "state.json", state)
        manifest = snapshot.read_json(snapshot.MANIFEST)
        manifest["identity"]["base_commit"] = "d" * 40
        snapshot.write_json(snapshot.MANIFEST, manifest)
        result = self.validate("false", prefix + "c" * 40)
        self.assertFalse(result["hit"])
        self.assertIn("compatibility manifest", result["reason"])

    def test_restore_from_source_requiring_cold_build_is_discarded(self):
        snapshot.seal()
        decision = {"incremental": False, "reason": "Pass header changed; cold build required"}
        with mock.patch.object(snapshot, "classify_strategy", return_value=decision):
            result = self.validate(head="e" * 40)
        self.assertFalse(result["hit"])
        self.assertIn("snapshot source requires a cold build", result["reason"])

    def test_restore_from_unknown_source_falls_back(self):
        snapshot.seal()
        result = self.validate(head="e" * 40)
        self.assertFalse(result["hit"])
        self.assertIn("unknown base commit", result["reason"])
        for name in snapshot.TREES:
            self.assertFalse((self.root / name).exists())

    def test_no_event_baseline_validates_actual_snapshot_source(self):
        def git(*args):
            return subprocess.check_output(["git", *args], text=True, encoding="utf-8").strip()

        with mock.patch.dict(os.environ, {"GIT_CONFIG_COUNT": "0"}):
            git("init", "-q")
            git("config", "user.name", "Snapshot tests")
            git("config", "user.email", "snapshot-tests@example.invalid")
            git("config", "commit.gpgsign", "false")
            self.write("scripts/config.txt", b"historical configuration\n")
            existing = "obfuscation/llvm-21/include/Existing.inc"
            added = "obfuscation/llvm-21/include/New.h"
            self.write(existing, b"// existing header\n")
            git("add", "scripts/config.txt", existing)
            git("commit", "-qm", "configuration")
            source = git("rev-parse", "HEAD")
            state = snapshot.read_json(snapshot.STATE_DIR / "state.json")
            state["source_commit"] = source
            snapshot.write_json(snapshot.STATE_DIR / "state.json", state)
            snapshot.seal()
            with contextlib.redirect_stdout(io.StringIO()):
                snapshot.strategy(argparse.Namespace(base="", head=source, request="auto"))
            self.assertTrue(snapshot.read_json(snapshot.STATE_DIR / "strategy.json")["incremental"])
            self.assertTrue(self.validate(head=source)["hit"])
            for deleted in (False, True):
                with self.subTest(deleted=deleted):
                    if deleted:
                        (self.root / added).unlink()
                        (self.root / existing).unlink()
                    else:
                        self.write(added, b"// new header\n")
                    git("add", "-A", "--", "obfuscation")
                    git("commit", "-qm", "change headers")
                    self.reset_state()
                    with mock.patch.object(snapshot, "discard") as discard:
                        result = self.validate(head=git("rev-parse", "HEAD"))
                    self.assertFalse(result["hit"])
                    self.assertIn("snapshot source requires a cold build: Pass header changed", result["reason"])
                    discard.assert_called_once_with(self.root)
            self.write(existing, b"// existing header\n")
            self.write("scripts/config.txt", b"new configuration\n")
            git("add", "scripts/config.txt", existing)
            git("commit", "-qm", "change configuration")
            self.reset_state()
            result = self.validate(head=git("rev-parse", "HEAD"))
            self.assertFalse(result["hit"])
            self.assertIn("snapshot source requires a cold build", result["reason"])
            for name in snapshot.TREES:
                self.assertFalse((self.root / name).exists())

    def test_restore_without_source_commit_falls_back(self):
        snapshot.seal()
        manifest = snapshot.read_json(snapshot.MANIFEST)
        manifest["origin"]["repository_commit"] = ""
        snapshot.write_json(snapshot.MANIFEST, manifest)
        result = self.validate(head="e" * 40)
        self.assertFalse(result["hit"])
        self.assertIn("origin commit is missing", result["reason"])

    def test_non_object_origin_falls_back(self):
        snapshot.seal()
        manifest = snapshot.read_json(snapshot.MANIFEST)
        for origin in (None, "", "corrupt", [], ["corrupt"], 0, 42, 1.5, False, True):
            with self.subTest(origin=origin):
                self.reset_state()
                for name in snapshot.TREES:
                    (self.root / name).mkdir(exist_ok=True)
                manifest["origin"] = origin
                snapshot.write_json(snapshot.MANIFEST, manifest)
                result = self.validate(head="e" * 40)
                self.assertFalse(result["hit"])
                self.assertIn("snapshot origin must be an object", result["reason"])
                self.assertIsNone(result["snapshot_origin"])
                for name in snapshot.TREES:
                    self.assertFalse((self.root / name).exists())
                self.assertFalse((self.root / snapshot.MANIFEST).exists())
                self.assertTrue((snapshot.STATE_DIR / "expected.json").exists())

    def test_corrupt_inventory_falls_back(self):
        snapshot.seal()
        manifest = snapshot.read_json(snapshot.MANIFEST)
        manifest["inventory"] = []
        snapshot.write_json(snapshot.MANIFEST, manifest)
        self.assertFalse(self.validate()["hit"])

    def test_snapshot_cannot_be_sealed_without_dependency_database(self):
        (self.root / "build/.ninja_deps").unlink()
        with self.assertRaisesRegex(ValueError, "incomplete snapshot"):
            snapshot.seal()

    def test_actual_cmake_configuration_must_match_identity(self):
        path = self.root / "build/CMakeCache.txt"
        path.write_text(path.read_text().replace("=Release", "=Debug"))
        with self.assertRaisesRegex(ValueError, "CMAKE_BUILD_TYPE"):
            snapshot.seal()

    def test_actual_base_revision_must_match(self):
        with mock.patch.object(snapshot, "capture", return_value="d" * 40):
            with self.assertRaisesRegex(ValueError, "Base revision"):
                snapshot.seal()

    def test_actual_python_path_must_match(self):
        path = self.root / "build/CMakeCache.txt"
        path.write_text(path.read_text().replace("=/host/python", "=/another/python"))
        with self.assertRaisesRegex(ValueError, "Python3_EXECUTABLE"):
            snapshot.seal()

    def test_compatibility_key_changes_for_build_environment(self):
        original = snapshot.cache_key(self.identity)
        for field, value in (("base_commit", "d" * 40), ("root", "/another/root"),
                             ("host", "windows-x86_64"), ("image_version", "test-2"),
                             ("tools", {"clang": {"path": "/new/clang"}}),
                             ("environment", {"CXXFLAGS": "-DNEW_CONFIG"}),
                             ("cmake_args", ["-DCMAKE_BUILD_TYPE=Debug"])):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.identity)
                changed[field] = value
                self.assertNotEqual(original, snapshot.cache_key(changed))

    def test_prepare_excludes_pass_content_commit_and_patchset_from_key(self):
        for name in ("obfuscation/llvm-21/registration.patch",
                     "obfuscation/llvm-21/Transforms/Obfuscation/CMakeLists.txt",
                     "obfuscation/llvm-21/Transforms/Obfuscation/Pass.cpp",
                     "scripts/apply_overlay.sh", "scripts/sync_overlay.py", "scripts/build_snapshot.py",
                     ".github/workflows/build.yml", "host-tool", "python-tool"):
            self.write(name, b"original")
        args = argparse.Namespace(base="a" * 40, major=21, targets="AArch64;ARM;X86", enabled=True,
                                  host="linux-x86_64", cache_salt="e" * 40)
        original_read = Path.read_text
        output_file = self.root / "github-output.txt"
        with mock.patch.object(snapshot.platform, "system", return_value="Linux"), \
                mock.patch.object(snapshot.platform, "machine", return_value="x86_64"), \
                mock.patch.object(snapshot.shutil, "which", return_value=str(self.root / "host-tool")), \
                mock.patch.object(snapshot.sys, "executable", str(self.root / "python-tool")), \
                mock.patch.object(snapshot, "capture", return_value="GNU tar test"), \
                mock.patch.object(Path, "read_text", autospec=True, side_effect=lambda p, **k: "Linux" if p.as_posix() == "/etc/os-release" else original_read(p, **k)), \
                mock.patch.dict(os.environ, {"ImageOS": "ubuntu24", "ImageVersion": "20261015.1",
                                             "GITHUB_OUTPUT": str(output_file)}), \
                contextlib.redirect_stdout(io.StringIO()):
            snapshot.prepare(args)
            first = snapshot.read_json(snapshot.STATE_DIR / "state.json")
            prepared_identity = snapshot.read_json(snapshot.STATE_DIR / "expected.json")
            self.assertEqual(first["key"], snapshot.cache_key(prepared_identity, "e" * 40))
            self.assertEqual(first["restore_prefix"], snapshot.cache_key(prepared_identity) + "-")
            prepared_outputs = dict(line.split("=", 1) for line in output_file.read_text().splitlines())
            self.assertEqual(prepared_outputs["key"], first["key"])
            self.assertEqual(prepared_outputs["restore_prefix"], first["restore_prefix"])
            self.write("obfuscation/llvm-21/Transforms/Obfuscation/Pass.cpp", b"changed pass")
            with mock.patch.dict(os.environ, {"GITHUB_SHA": "e" * 40, "PATCHSET_VERSION": "p99"}):
                snapshot.prepare(args)
            second = snapshot.read_json(snapshot.STATE_DIR / "state.json")
            self.assertEqual(first["key"], second["key"])
            self.assertEqual(first["restore_prefix"], second["restore_prefix"])
            self.assertNotEqual(first["overlay_sha256"], second["overlay_sha256"])
            for filename in ("obfuscation/llvm-21/registration.patch",
                             "obfuscation/llvm-21/Transforms/Obfuscation/CMakeLists.txt", "host-tool", "python-tool"):
                self.write(filename, b"changed configuration")
                snapshot.prepare(args)
                third = snapshot.read_json(snapshot.STATE_DIR / "state.json")
                self.assertNotEqual(second["key"], third["key"])
                second = third
            self.write("another-python", (self.root / "python-tool").read_bytes())
            with mock.patch.object(snapshot.sys, "executable", str(self.root / "another-python")):
                snapshot.prepare(args)
                before_new_salt = snapshot.read_json(snapshot.STATE_DIR / "state.json")
                self.assertNotEqual(second["key"], before_new_salt["key"])
                args.cache_salt = "f" * 40
                snapshot.prepare(args)
                salted = snapshot.read_json(snapshot.STATE_DIR / "state.json")
            self.assertNotEqual(before_new_salt["key"], salted["key"])
            self.assertEqual(salted["restore_prefix"], before_new_salt["restore_prefix"])
            args.enabled = False
            snapshot.strategy(argparse.Namespace(base="bad", head="bad", request="full"))
            snapshot.prepare(args)
            snapshot.report(argparse.Namespace(save_outcome="skipped"))
            reported = snapshot.read_json(snapshot.STATE_DIR / "report.json")["snapshot"]
            self.assertEqual(reported["reason"], "full build explicitly requested")
            self.assertFalse(reported["build_strategy"]["incremental"])
            self.assertEqual(reported["build_strategy"]["changed_files"], 0)
            self.assertEqual(reported["build_strategy"]["changed_lines"], 0)
            for payload in (b"not json", b"\xff", b"null", b"[]", b'"corrupt"', b"42",
                            b"{}", b'{"reason": null}', b'{"reason": []}'):
                for enabled in (False, True):
                    with self.subTest(strategy=payload, enabled=enabled):
                        self.write(".snapshot/strategy.json", payload)
                        args.enabled = enabled
                        with contextlib.redirect_stderr(io.StringIO()):
                            snapshot.prepare(args)
                        fallback = snapshot.read_json(snapshot.STATE_DIR / "state.json")
                        self.assertIsNone(fallback["build_strategy"])
                        self.assertEqual(fallback["requested"], enabled)
                        self.assertEqual(fallback["reason"], "not restored" if enabled else "disabled")
                        self.assertFalse(fallback["hit"])
            with mock.patch.object(snapshot, "read_json", side_effect=PermissionError("unreadable strategy")), \
                    contextlib.redirect_stderr(io.StringIO()):
                snapshot.prepare(args)
            self.assertIsNone(snapshot.read_json(snapshot.STATE_DIR / "state.json")["build_strategy"])

    def test_failed_build_is_recorded_and_propagated(self):
        result = snapshot.run_timed("compile", [sys.executable, "-c", "raise SystemExit(13)"])
        self.assertEqual(result, 13)
        data = snapshot.read_json(snapshot.STATE_DIR / "timings.json")
        self.assertEqual(data[0]["exit_code"], 13)
        self.assertTrue((self.root / "build").exists())

    def test_release_metadata_records_current_commit_and_snapshot_origin(self):
        state = snapshot.read_json(snapshot.STATE_DIR / "state.json")
        state.update(hit=True, reason="validated", snapshot_origin={"repository_commit": "d" * 40})
        snapshot.write_json(snapshot.STATE_DIR / "state.json", state)
        self.write("ndk/source.properties", b"Pkg.Revision = 29.0.14206865\n")
        subprocess.run([sys.executable, str(ROOT / "scripts/make_release_meta.py"),
                        "--ndk-dir", str(self.root / "ndk"), "--patchset", "p2",
                        "--snapshot-state", str(snapshot.STATE_DIR / "state.json")],
                       check=True, capture_output=True)
        info = snapshot.read_json(self.root / "ndk/NDKP-build-info.json")
        self.assertEqual(info["repository_commit"], "b" * 40)
        self.assertEqual(info["build_snapshot"]["snapshot_origin"]["repository_commit"], "d" * 40)
        self.assertTrue(info["build_snapshot"]["hit"])
        self.assertEqual(info["patchset"], "p2")

    def test_ninja_records_only_new_compile_and_link_outputs(self):
        before = "# ninja log v5\n0\t500\t10\told.o\thash\n"
        after = before + "0\t900\t11\tPass.cpp.o\thash2\n900\t1200\t12\tlib.a\thash3\n1200\t2500\t13\tbin/clang\thash4\n"
        measured = snapshot.ninja_measurements(before, after)
        self.assertEqual(measured["compile_edges"], 1)
        self.assertEqual(measured["link_edges"], 2)
        self.assertAlmostEqual(measured["compile_work_seconds"], 0.9)
        self.assertAlmostEqual(measured["link_work_seconds"], 1.6)
        self.assertEqual(snapshot.ninja_measurements(after, after)["compile_edges"], 0)

    def test_actions_posix_tar_roundtrip_preserves_snapshot_timestamps(self):
        # actions/cache uses --posix, which retains nanosecond mtimes through PAX.
        tar = os.environ.get("SNAPSHOT_TAR") or shutil.which("tar")
        if not tar or b"GNU tar" not in subprocess.check_output([tar, "--version"]):
            self.skipTest("GNU tar required; set SNAPSHOT_TAR on Windows")
        path = self.root / "build/Pass.cpp.o"
        os.utime(path, ns=(1_600_000_000_123_456_789,) * 2)
        self.write("llvm-project/.git/objects/readonly", b"git object")
        (self.root / "llvm-project/.git/objects/readonly").chmod(0o444)
        self.write("build/bin/clang.exe", b"executable fixture")
        snapshot.seal()
        subprocess.run([tar, "--posix", "-cf", "cache.tar", *snapshot.TREES, snapshot.MANIFEST], check=True)
        snapshot.discard(self.root)
        subprocess.run([tar, "-xf", "cache.tar"], check=True)
        self.assertTrue(self.validate()["hit"])
        snapshot.discard(self.root)

    def test_windows_configuration_paths_and_executable(self):
        self.identity["host"] = "windows-x86_64"
        self.write("build/bin/clang.exe", b"windows clang")
        cache_path = self.root / "build/CMakeCache.txt"
        cache_path.write_text(cache_path.read_text().replace("/host/", "C:/Host/"))
        self.identity["cmake_args"] = [arg.replace("/host/", "c:\\host\\") for arg in self.identity["cmake_args"]]
        snapshot.check_build(self.root, self.identity)
        (self.root / "build/bin/clang.exe").unlink()
        with self.assertRaisesRegex(ValueError, "clang.exe"):
            snapshot.check_build(self.root, self.identity)

    def test_windows_prepare_tracks_sdk_and_tools(self):
        for name in ("obfuscation/llvm-21/registration.patch",
                     "obfuscation/llvm-21/Transforms/Obfuscation/CMakeLists.txt",
                     "scripts/apply_overlay.sh", "scripts/sync_overlay.py", "scripts/build_snapshot.py",
                     ".github/workflows/build.yml",
                     "host-tool", "python-tool", "link.exe", "lib.exe"):
            self.write(name, b"original")
        environment = {name: "fixture" for name in (
            "VCToolsInstallDir", "VCToolsVersion", "WindowsSdkDir", "WindowsSDKVersion",
            "UniversalCRTSdkDir", "UCRTVersion", "INCLUDE", "LIB", "LIBPATH",
            "VSCMD_ARG_HOST_ARCH", "VSCMD_ARG_TGT_ARCH")}
        environment.update(ImageOS="win25", ImageVersion="20261015.1", SNAPSHOT_TAR="")
        environment.update({name: "" for name in ("CL", "_CL_", "LINK", "_LINK_")})
        args = argparse.Namespace(base="a" * 40, major=21, targets="AArch64;ARM;X86", enabled=True,
                                  host="windows-x86_64")
        with mock.patch.object(snapshot.platform, "system", return_value="Windows"), \
                mock.patch.object(snapshot.platform, "machine", return_value="AMD64"), \
                mock.patch.object(snapshot.shutil, "which", return_value=str(self.root / "host-tool")), \
                mock.patch.object(snapshot.sys, "executable", str(self.root / "python-tool")), \
                mock.patch.object(snapshot, "capture", return_value="GNU tar test"), \
                mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(io.StringIO()):
            snapshot.prepare(args)
            first = snapshot.read_json(snapshot.STATE_DIR / "expected.json")
            self.assertIn("cl", first["tools"])
            self.assertNotIn("-DLLVM_USE_LINKER=lld", first["cmake_args"])
            for variable in ("CL", "_CL_", "LINK", "_LINK_"):
                self.assertEqual(first["environment"][variable], "")
            for variable in ("WindowsSDKVersion", "VCToolsVersion", "LIB", "INCLUDE", "CXXFLAGS",
                             "CL", "_CL_", "LINK", "_LINK_"):
                with mock.patch.dict(os.environ, {variable: "changed"}):
                    snapshot.prepare(args)
                    self.assertNotEqual(snapshot.cache_key(first),
                                        snapshot.read_json(snapshot.STATE_DIR / "state.json")["key"])
            self.write("host-tool", b"changed compiler binary")
            snapshot.prepare(args)
            self.assertNotEqual(snapshot.cache_key(first), snapshot.read_json(snapshot.STATE_DIR / "state.json")["key"])
            with mock.patch.dict(os.environ, {"WindowsSDKVersion": ""}):
                with self.assertRaisesRegex(ValueError, "WindowsSDKVersion"):
                    snapshot.prepare(args)

    @unittest.skipUnless(os.name == "nt", "Windows junction")
    def test_junction_is_rejected_and_discard_does_not_follow_it(self):
        outside = self.root / "keep"
        outside.mkdir()
        (outside / "data").write_bytes(b"keep")
        shutil.rmtree(self.root / "build")
        subprocess.run(["cmd", "/c", "mklink", "/J", str(self.root / "build"), str(outside)],
                       check=True, capture_output=True)
        with self.assertRaisesRegex(ValueError, "linked snapshot"):
            snapshot.inventory(self.root)
        snapshot.discard(self.root)
        self.assertEqual((outside / "data").read_bytes(), b"keep")

    def test_discard_does_not_follow_linked_tree(self):
        outside = self.root / "keep"
        outside.mkdir()
        (outside / "data").write_bytes(b"keep")
        shutil.rmtree(self.root / "build")
        try:
            (self.root / "build").symlink_to(outside, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"symlinks unavailable: {error}")
        snapshot.discard(self.root)
        self.assertEqual((outside / "data").read_bytes(), b"keep")


class StrategyTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="snapshot strategy ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.original_cwd = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self.original_cwd)
        self.git_environment = mock.patch.dict(os.environ, {"GIT_CONFIG_COUNT": "0"})
        self.git_environment.start()
        self.addCleanup(self.git_environment.stop)
        self.git("init", "-q")
        self.git("config", "user.name", "Snapshot tests")
        self.git("config", "user.email", "snapshot-tests@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit("base")

    def git(self, *args):
        result = subprocess.run(["git", *args], cwd=self.root, check=False,
                                capture_output=True, text=True)
        if result.returncode:
            raise AssertionError(f"git {' '.join(args)} failed: {result.stderr}")
        return result.stdout.strip()

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def change(self, files):
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return self.commit("change")

    def classify(self, head, request="auto", base=None):
        return snapshot.classify_strategy(base or self.base, head, request, self.root)

    def test_small_pass_change_and_three_physical_copies_are_incremental(self):
        copies = (
            "obfuscation/llvm-20/Transforms/Obfuscation/Pass.cpp",
            "obfuscation/llvm-21/Transforms/Obfuscation/Pass.cpp",
            "llvm-project/llvm/lib/Transforms/Obfuscation/Pass.cpp",
        )
        for name in copies:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("int pass_value;\n", encoding="utf-8")
        self.base = self.commit("add pass copies")
        head = self.change({name: "int pass_value;\n// small edit\n" for name in copies})
        result = self.classify(head)
        self.assertTrue(result["incremental"])
        self.assertEqual(result["changed_files"], 1)
        self.assertEqual(result["changed_lines"], 3)

    def test_more_than_six_logical_files_requires_full_build(self):
        files = {f"obfuscation/llvm-21/Transforms/Obfuscation/Pass{i}.cpp": "int value;\n"
                 for i in range(7)}
        result = self.classify(self.change(files))
        self.assertFalse(result["incremental"])
        self.assertIn("too many changed pass files", result["reason"])
        self.assertEqual(result["changed_files"], 7)

    def test_more_than_1200_changed_lines_requires_full_build(self):
        content = "".join(f"int value{i};\n" for i in range(1201))
        result = self.classify(self.change({"obfuscation/llvm-21/Transforms/Obfuscation/Pass.cpp": content}))
        self.assertFalse(result["incremental"])
        self.assertIn("too many changed lines", result["reason"])
        self.assertEqual(result["changed_lines"], 1201)

    def test_build_configuration_script_workflow_and_registration_changes_require_full(self):
        paths = (
            "obfuscation/llvm-21/registration.patch",
            "obfuscation/llvm-21/Transforms/Obfuscation/CMakeLists.txt",
            "obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPlugin.cpp",
            "scripts/build_clang_local.sh",
            ".github/workflows/build.yml",
        )
        for name in paths:
            with self.subTest(path=name):
                head = self.change({name: "changed\n"})
                self.assertFalse(self.classify(head)["incremental"])
                self.base = head

    def test_pass_header_change_requires_cold_build(self):
        head = self.change({"obfuscation/llvm-21/Transforms/Obfuscation/Pass.h": "// changed\n"})
        result = self.classify(head)
        self.assertFalse(result["incremental"])
        self.assertIn("Pass header changed", result["reason"])

    def test_nested_test_and_docs_directories_do_not_hide_build_inputs(self):
        paths = (
            "obfuscation/llvm-21/include/test/Detail.h",
            "obfuscation/llvm-20/include/docs/Detail.h",
            "llvm-project/llvm/include/llvm/Transforms/Obfuscation/tests/Detail.h",
            "obfuscation/llvm-21/test/registration.patch",
            "obfuscation/llvm-21/Transforms/Obfuscation/docs/CMakeLists.txt",
            "runtime/test/helper.cpp",
        )
        for name in paths:
            with self.subTest(path=name):
                head = self.change({name: "// changed\n"})
                result = self.classify(head)
                self.assertFalse(result["incremental"])
                if name.endswith("Detail.h"):
                    self.assertIn("Pass header changed", result["reason"])
                self.base = head

    def test_new_and_deleted_pass_headers_require_cold_build(self):
        path = self.root / "obfuscation/llvm-21/Transforms/Obfuscation/Pass.inc"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("// existing\n", encoding="utf-8")
        self.base = self.commit("add existing header")
        path.unlink()
        deleted = self.commit("delete header")
        result = self.classify(deleted)
        self.assertFalse(result["incremental"])
        self.assertIn("Pass header changed", result["reason"])

    def test_new_and_deleted_overlay_include_headers_require_cold_build(self):
        for major in (20, 21):
            for suffix in ("h", "inc"):
                path = f"obfuscation/llvm-{major}/include/test/Detail.{suffix}"
                with self.subTest(path=path, deleted=False):
                    added = self.change({path: "// new header\n"})
                    result = self.classify(added)
                    self.assertFalse(result["incremental"])
                    self.assertIn("Pass header changed", result["reason"])
                self.base = added
                with self.subTest(path=path, deleted=True):
                    (self.root / path).unlink()
                    deleted = self.commit("delete overlay include header")
                    result = self.classify(deleted)
                    self.assertFalse(result["incremental"])
                    self.assertIn("Pass header changed", result["reason"])
                self.base = deleted

    def test_patchset_release_label_does_not_force_cold_build(self):
        head = self.change({"config/patchset.env": "p99\n",
                            "obfuscation/llvm-21/Transforms/Obfuscation/Pass.cpp": "// small edit\n"})
        result = self.classify(head)
        self.assertTrue(result["incremental"])
        self.assertEqual(result["changed_files"], 1)

    def test_docs_and_tests_are_ignored(self):
        head = self.change({"README.md": "updated docs\n", "tests/example/test_case.py": "updated test\n",
                            "docs/design.txt": "updated docs\n", "test/fixture.cpp": "test\n",
                            "sample/docs/guide.txt": "nested docs\n",
                            "sample/tests/test_case.py": "nested test\n",
                            "llvm-project/llvm/docs/guide.txt": "LLVM docs\n",
                            "llvm-project/llvm/test/fixture.ll": "; LLVM test\n",
                            "obfuscation/llvm-21/docs/README.md": "overlay docs\n"})
        result = self.classify(head)
        self.assertTrue(result["incremental"])
        self.assertEqual(result["changed_files"], 0)
        self.assertEqual(result["changed_lines"], 0)

    def test_docs_and_tests_do_not_affect_small_pass_classification(self):
        head = self.change({
            "docs/design.md": "updated docs\n",
            "tests/example/test_case.py": "updated test\n",
            "obfuscation/llvm-21/Transforms/Obfuscation/Pass.cpp": "// changed\n",
        })
        result = self.classify(head)
        self.assertTrue(result["incremental"])
        self.assertEqual(result["changed_files"], 1)
        self.assertEqual(result["changed_lines"], 1)

    def test_unknown_base_fails_closed(self):
        result = self.classify(self.base, base="f" * 40)
        self.assertFalse(result["incremental"])
        self.assertIn("unknown base commit", result["reason"])

    def test_no_event_baseline_uses_current_configuration_instead_of_historical_diff(self):
        head = self.change({"scripts/build_clang_local.sh": "historical configuration\n"})
        self.assertFalse(self.classify(head)["incremental"])
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": ""}), \
                contextlib.redirect_stdout(io.StringIO()):
            snapshot.strategy(argparse.Namespace(base="", head=head, request="auto"))
        result = snapshot.read_json(snapshot.STATE_DIR / "strategy.json")
        self.assertTrue(result["incremental"])
        self.assertIn("no reliable event baseline", result["reason"])
        self.assertFalse(snapshot.classify_strategy(self.base, head, repo=self.root)["incremental"])
        self.assertTrue(snapshot.classify_strategy(head, head, repo=self.root)["incremental"])

    def test_no_event_baseline_with_unknown_head_still_requires_cold_build(self):
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": ""}), \
                contextlib.redirect_stdout(io.StringIO()):
            snapshot.strategy(argparse.Namespace(base="", head="f" * 40, request="auto"))
        self.assertFalse(snapshot.read_json(snapshot.STATE_DIR / "strategy.json")["incremental"])

    def test_workflow_strategy_uses_event_baselines_and_emits_outputs_once(self):
        bash = shutil.which("bash")
        if os.name == "nt":
            git = shutil.which("git")
            candidates = []
            if git:
                git_root = Path(git).resolve().parent.parent
                candidates.extend((git_root / "bin/bash.exe", git_root / "usr/bin/bash.exe"))
            if bash:
                candidates.append(Path(bash))
            bash = next((str(path) for path in candidates if path.is_file()), None)
        self.assertIsNotNone(bash, "a Bash interpreter is required for workflow strategy tests")
        workflow = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        step = workflow.split("      id: build_strategy\n", 1)[1].split("\n    - name:", 1)[0]
        command = textwrap.dedent(step.split("      run: |\n", 1)[1])
        (self.root / "scripts").mkdir()
        shutil.copyfile(ROOT / "scripts/build_snapshot.py", self.root / "scripts/build_snapshot.py")
        baseline = self.change({"config/toolchain.txt": "original\n"})
        small = self.change({"obfuscation/llvm-21/Transforms/Obfuscation/Pass.cpp": "// small\n"})
        large = self.change({"config/toolchain.txt": "new configuration\n"})
        cases = (
            ("workflow_dispatch", "", "", large, "auto", True),
            ("push", baseline, "", small, "auto", True),
            ("push", small, "", large, "auto", False),
            ("pull_request", "", baseline, small, "auto", True),
            ("pull_request", "", small, large, "auto", False),
            ("push", "0" * 40, "", large, "auto", True),
            ("push", "f" * 40, "", large, "auto", False),
            ("workflow_dispatch", "", "", large, "full", False),
        )
        for event, before, pr_base, head, request, incremental in cases:
            with self.subTest(event=event, before=before, pr_base=pr_base, request=request):
                output_file = self.root / "github-output.txt"
                output_file.write_text("")
                environment = dict(os.environ, BUILD_STRATEGY=request, FORCE_SNAPSHOT="false",
                                   SNAPSHOT_PROBE="none", EVENT_NAME=event, EVENT_BEFORE=before,
                                   PR_BASE_SHA=pr_base, CURRENT_SHA=head, CURRENT_REF="refs/heads/dev",
                                   GITHUB_OUTPUT=str(output_file))
                result = subprocess.run([bash, "-euo", "pipefail", "-c", command],
                                        env=environment, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = output_file.read_text().splitlines()
                self.assertEqual(len(lines), 4)
                self.assertEqual(dict(line.split("=", 1) for line in lines)["incremental"],
                                 str(incremental).lower())

    def test_explicit_full_and_incremental_requests_override_auto_rules(self):
        head = self.change({"scripts/build_clang_local.sh": "large config change\n"})
        self.assertFalse(self.classify(head, "full")["incremental"])
        forced = snapshot.classify_strategy("invalid", "invalid", "incremental", self.root)
        self.assertTrue(forced["incremental"])
        self.assertIn("explicitly requested", forced["reason"])

    def test_git_diff_failure_fails_closed(self):
        failure = type("Result", (), {"returncode": 1, "stdout": b""})()
        with mock.patch.object(snapshot, "_resolve_commit", side_effect=["a" * 40, "b" * 40]), \
                mock.patch.object(snapshot.subprocess, "run", return_value=failure):
            result = self.classify(self.base)
        self.assertFalse(result["incremental"])
        self.assertEqual(result["reason"], "git diff failed")

    def test_strategy_writes_github_outputs(self):
        output_file = self.root / "github-output.txt"
        with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": str(output_file)}), \
                contextlib.redirect_stdout(io.StringIO()):
            snapshot.strategy(argparse.Namespace(base="bad", head="bad", request="full"))
        values = dict(line.split("=", 1) for line in output_file.read_text().splitlines())
        self.assertEqual(len(output_file.read_text().splitlines()), 4)
        self.assertEqual(values["incremental"], "false")
        self.assertEqual(values["reason"], "full build explicitly requested")
        self.assertEqual(values["changed_files"], "0")
        recorded = snapshot.read_json(snapshot.STATE_DIR / "strategy.json")
        self.assertEqual(recorded["reason"], values["reason"])


if __name__ == "__main__":
    unittest.main()
