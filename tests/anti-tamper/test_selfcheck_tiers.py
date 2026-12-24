"""Verify tiered VMP entry self-check (every/once/sample) and handler randomization IR & AArch64 codegen."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def _env_path(name):
    raw = os.environ.get(name)
    return Path(raw) if raw else None


def _discover_clang():
    explicit = _env_path("NDKP_TEST_CLANG")
    if explicit is not None:
        return explicit
    for candidate in (ROOT / "build/bin/clang.exe", ROOT / "build/bin/clang"):
        if candidate.is_file():
            return candidate
    return None


def _discover_ndk():
    explicit = _env_path("NDKP_TEST_NDK")
    if explicit is not None:
        return explicit
    for name in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        candidate = _env_path(name)
        if candidate is not None and candidate.is_dir():
            return candidate
    return None


DEFAULT_NDK = _discover_ndk()
DEFAULT_CLANG = _discover_clang()


def compile_ir(clang, ndk, src, out_dir, extra_flags, post=True):
    host = "windows-x86_64" if os.name == "nt" else "linux-x86_64"
    prebuilt = ndk / "toolchains/llvm/prebuilt" / host
    res = next((prebuilt / "lib/clang").iterdir())
    common = [
        str(clang),
        "--target=aarch64-linux-android26",
        f"--sysroot={prebuilt / 'sysroot'}",
        f"-resource-dir={res}",
        "-fPIC", "-fno-exceptions", "-frtti",
        "-fno-vectorize", "-fno-slp-vectorize", "-fno-unroll-loops",
    ]
    raw_ll = out_dir / "raw.ll"
    final_ll = out_dir / "final.ll"
    obj = out_dir / "final.o"
    subprocess.run(
        [*common, "-O1", "-fno-discard-value-names", *extra_flags,
         "-S", "-emit-llvm", str(src), "-o", str(raw_ll)],
        check=True, capture_output=True, text=True,
    )
    if post:
        subprocess.run(
            [*common, "-Oz", "-fno-discard-value-names", "-mllvm", "-irobf-vmp-post",
             "-S", "-emit-llvm", str(raw_ll), "-o", str(final_ll)],
            check=True, capture_output=True, text=True,
        )
    else:
        final_ll = raw_ll
    subprocess.run(
        [*common, "-Oz", "-Xclang", "-disable-llvm-passes", "-c", str(final_ll), "-o", str(obj)],
        check=True, capture_output=True, text=True,
    )
    return raw_ll.read_text(encoding="utf-8"), final_ll.read_text(encoding="utf-8"), obj


class TieredSelfCheckAndHandlerRandomizeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if DEFAULT_CLANG is None or DEFAULT_NDK is None or not DEFAULT_CLANG.is_file() or not DEFAULT_NDK.is_dir():
            raise unittest.SkipTest("set NDKP_TEST_CLANG and NDKP_TEST_NDK to run compiler/NDK checks")
        cls.src_dir = tempfile.TemporaryDirectory(prefix="ndkp-tiered-sc-")
        cls.src = Path(cls.src_dir.name) / "fixture.cpp"
        cls.src.write_text(
            'extern "C" {\n'
            '__attribute__((noinline)) int gate_fn(int x) { return (x * 7) ^ 0x5a5a; }\n'
            '__attribute__((noinline)) int init_fn(int x) { return (x + 13) * 3; }\n'
            '__attribute__((noinline)) int hot_fn(int x) { return (x ^ 0x1234) + 19; }\n'
            '}\n',
            encoding="utf-8",
        )

    @classmethod
    def tearDownClass(cls):
        cls.src_dir.cleanup()

    def test_tiered_selfcheck_emits_distinct_tiers_and_survives_vmp_post(self):
        with tempfile.TemporaryDirectory(prefix="ndkp-sc-tiers-") as tmp:
            raw_ir, post_ir, obj = compile_ir(
                DEFAULT_CLANG, DEFAULT_NDK, self.src, Path(tmp),
                [
                    "-mllvm", "-irobf", "-mllvm", "-irobf-vmp", "-mllvm", "-irobf-vmp-strict",
                    "-mllvm", "-irobf-vm_functions=gate_fn;init_fn;hot_fn",
                    "-mllvm", "-irobf-selfcheck", "-mllvm", "-irobf-selfcheck-entry",
                    "-mllvm", "-irobf-selfcheck-entry-mode=once",
                    "-mllvm", "-irobf-selfcheck-every=gate_fn",
                    "-mllvm", "-irobf-selfcheck-sample=hot_fn",
                    "-mllvm", "-irobf-selfcheck-sample-rate=8",
                ],
            )
            self.assertTrue(obj.is_file() and obj.stat().st_size > 0)
            # Load-time full verification constructor must still exist.
            self.assertIn("ndkp_selfcheck_verify", post_ir)
            # Check per-function metadata receipts survived -Oz and -irobf-vmp-post.
            meta = dict(re.findall(r"^!(\d+) = (.*)$", post_ir, re.M))
            for fn, expected in (("gate_fn", "every"), ("init_fn", "once"), ("hot_fn", "sample:8")):
                m = re.search(rf"define [^\n]*@{fn}\([^\n]*!ndkp\.selfcheck\.tier !(\d+)", post_ir)
                self.assertIsNotNone(m, f"missing tier metadata for {fn}")
                self.assertEqual(meta[m.group(1)], f'{{!"{expected}"}}'.replace("{", "!{", 1))
            # Check raw IR structures: once has once_flag/once_hash, sample has sample_state/atomicrmw, gate_fn has neither.
            self.assertIn("ndkp_selfcheck_once_flag_init_fn", raw_ir)
            self.assertIn("ndkp_selfcheck_once_hash_init_fn", raw_ir)
            self.assertIn("ndkp_selfcheck_sample_state_hot_fn", raw_ir)
            self.assertIn("atomicrmw add", raw_ir)
            self.assertNotIn("ndkp_selfcheck_once_flag_gate_fn", raw_ir)
            self.assertNotIn("ndkp_selfcheck_sample_state_gate_fn", raw_ir)

    def test_handler_table_randomize_default_off_and_opt_in_on(self):
        with tempfile.TemporaryDirectory(prefix="ndkp-hr-off-") as tmp_off, \
             tempfile.TemporaryDirectory(prefix="ndkp-hr-on-") as tmp_on:
            base_flags = [
                "-mllvm", "-irobf", "-mllvm", "-irobf-vmp", "-mllvm", "-irobf-vmp-strict",
                "-mllvm", "-irobf-vm_functions=gate_fn",
                "-mllvm", "-irobf-selfcheck", "-mllvm", "-irobf-selfcheck-entry",
            ]
            _, post_off, _ = compile_ir(DEFAULT_CLANG, DEFAULT_NDK, self.src, Path(tmp_off), base_flags)
            self.assertNotIn("!ndkp.vmp.handler_randomized", post_off)

            raw_on, post_on, obj_on = compile_ir(
                DEFAULT_CLANG, DEFAULT_NDK, self.src, Path(tmp_on),
                [*base_flags, "-mllvm", "-irobf-vmp-handler-table-randomize"],
            )
            self.assertTrue(obj_on.is_file() and obj_on.stat().st_size > 0)
            self.assertIn("vmp.dispatch.masked", raw_on)
            self.assertIn("!ndkp.vmp.handler_randomized", post_on)

    def test_invalid_entry_mode_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="ndkp-sc-bad-") as tmp:
            with self.assertRaises(subprocess.CalledProcessError):
                compile_ir(
                    DEFAULT_CLANG, DEFAULT_NDK, self.src, Path(tmp),
                    [
                        "-mllvm", "-irobf", "-mllvm", "-irobf-vmp",
                        "-mllvm", "-irobf-vm_functions=gate_fn",
                        "-mllvm", "-irobf-selfcheck", "-mllvm", "-irobf-selfcheck-entry",
                        "-mllvm", "-irobf-selfcheck-entry-mode=invalid_mode",
                    ],
                )


if __name__ == "__main__":
    unittest.main()
