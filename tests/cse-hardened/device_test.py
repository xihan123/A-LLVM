"""Build, seal and exercise CSE on an Android arm64 device (no APK required)."""
import argparse
from contextlib import nullcontext
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import seal_cse as cse


def run(*args, check=True):
    result = subprocess.run([str(a) for a in args], capture_output=True, text=True,
                            errors="replace", timeout=180)
    if check and result.returncode:
        raise RuntimeError(f"{args}\n{result.stdout}\n{result.stderr}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--clang", type=Path)
    parser.add_argument("--runtime-vmp", action="store_true", help="virtualize and verify runtime key derivation and authenticated open (LLVM 21)")
    parser.add_argument("--serial")
    parser.add_argument("--compile-only", action="store_true", help="cross-build and verify ELF artifacts without adb")
    parser.add_argument("--work-dir", type=Path, help="retain local artifacts for inspection")
    args = parser.parse_args()
    if not args.compile_only and not args.serial:
        parser.error("--serial is required unless --compile-only is used")
    host = "windows-x86_64" if os.name == "nt" else "linux-x86_64"
    ext = ".exe" if os.name == "nt" else ""
    prebuilt = args.ndk.resolve() / "toolchains/llvm/prebuilt" / host
    clang = args.clang.resolve() if args.clang else prebuilt / f"bin/clang{ext}"
    version = re.search(r"\bclang version (\d+)\.", run(clang, "--version").stdout)
    if not version:
        raise RuntimeError("cannot determine Clang major version")
    llvm_major = int(version[1])
    resource = max((prebuilt / "lib/clang").iterdir(), key=lambda p: int(p.name))
    common = ["--target=aarch64-linux-android21", f"--sysroot={prebuilt / 'sysroot'}",
              "-resource-dir", resource, f"-B{prebuilt / 'bin'}", "-std=c++17", "-fPIC"]
    adb = ["adb", "-s", args.serial]
    def device(*parts, **kwargs):
        if args.compile_only:
            return subprocess.CompletedProcess([], 0, "", "")
        return run(*adb, *parts, **kwargs)
    remote = "/data/local/tmp/ndkp-cse-" + uuid.uuid4().hex
    source = ROOT / "tests/cse-hardened"
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    with (nullcontext(args.work_dir) if args.work_dir else tempfile.TemporaryDirectory(prefix="ndkp-cse-")) as tmp:
        out = Path(tmp)
        device("shell", "mkdir", remote)
        try:
            run(clang, *common, "--driver-mode=g++", "-O2", "-static-libstdc++",
                source / "loader.cpp", "-ldl", "-o", out / "loader")
            device("push", out / "loader", remote + "/loader")
            device("shell", "chmod", "700", remote + "/loader")
            runtime_flags = ["-fno-lto", "-fno-exceptions", "-Wall", "-Wextra", "-Werror"]
            if args.runtime_vmp:
                vmp_flags = ["-O1", "-frtti", "-fno-vectorize", "-fno-slp-vectorize", "-fno-unroll-loops",
                             "-DNDKP_CSE_VMP", "-mllvm", "-irobf-vmp", "-mllvm", "-irobf-vmp-strict",
                             "-mllvm", "-irobf-vmp-memops", "-mllvm", "-irobf-selfcheck",
                             "-mllvm", "-irobf-selfcheck-entry"]
                raw, final = out / "runtime.raw.ll", out / "runtime.ll"
                run(clang, *common, *runtime_flags, *vmp_flags, "-S", "-emit-llvm",
                    ROOT / "runtime/ndkp_cse_runtime.cpp", "-o", raw)
                run(clang, *common, "-Oz", "-mllvm", "-irobf-vmp-post", "-S", "-emit-llvm", raw, "-o", final)
                original, hardened = raw.read_text(), final.read_text()
                names = re.findall(r'^define [^\n]*@(_ZN8ndkp_cse\w+)\([^\n]*!ndkp.vmp.protected', hardened, re.M)
                assert len(names) == 2 and "ndkp_selfcheck_one" in hardened, names
                code = r'^@gv_code_seg_\w+ = .*? c"([^"\n]+)"'
                assert re.findall(code, original, re.M) == re.findall(code, hardened, re.M)
                assert "ndkp.vmp.post" in hardened and "ndkp_certbind_mix" not in hardened
                run(clang, *common, *runtime_flags, "-Oz", "-Xclang", "-disable-llvm-passes",
                    "-c", final, "-o", out / "runtime.o")
                print("[runtime-vmp] key derivation/authenticated open; bytecode unchanged; selfcheck and post enabled", flush=True)
                run(clang, *common, "--driver-mode=g++", "-O2", "-static-libstdc++", "-I", ROOT / "runtime",
                    source / "runtime_crypto_driver.cpp", out / "runtime.o", "-ldl", "-o", out / "differential")
                device("push", out / "differential", remote + "/differential")
                device("shell", "chmod", "700", remote + "/differential")
                print(device("shell", remote + "/differential").stdout.strip(), flush=True)
            else:
                run(clang, *common, "-O2", *runtime_flags,
                    "-c", ROOT / "runtime/ndkp_cse_runtime.cpp", "-o", out / "runtime.o")
            for test, file, extra in (
                ("regions", source / "region_test.cpp", [out / "runtime.o", "-ldl"]),
                ("sha256", source / "sha256_driver.cpp", []),
                ("vm-decoder", source.parent / "vmp/crypto_cache_driver.cpp",
                 ["-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections"]),
                ("raw-exit", ROOT / "tests/anti-tamper/raw_exit.c",
                 ["-Wl,--wrap=getpid,--wrap=kill,--wrap=tgkill,--wrap=raise,--wrap=syscall"]),
            ):
                profile = common if test == "regions" else [flag for flag in common if flag != "-std=c++17"]
                cxx = ["--driver-mode=g++", "-static-libstdc++"] if test != "raw-exit" else []
                run(clang, *profile, *cxx, "-O2", "-I", ROOT / "runtime", file, *extra, "-o", out / test)
                device("push", out / test, remote + "/" + test)
                device("shell", "chmod", "700", remote + "/" + test)
                print(device("shell", remote + "/" + test).stdout.strip(), flush=True)
            run(clang, *common, "--driver-mode=g++", "-O2", "-static-libstdc++", "-I", ROOT / "runtime",
                source / "crypto_test.cpp", "-o", out / "crypto")
            device("push", out / "crypto", remote + "/crypto")
            device("shell", "chmod", "700", remote + "/crypto")
            print(device("shell", remote + "/crypto").stdout.strip(), flush=True)
            run(clang, *common, "--driver-mode=g++", "-O2", "-static-libstdc++", "-I", ROOT / "runtime",
                source / "io_test.cpp", "-o", out / "io-test")
            device("push", out / "io-test", remote + "/io-test")
            device("shell", "chmod", "700", remote + "/io-test")
            print(device("shell", remote + "/io-test").stdout.strip(), flush=True)
            def inspect_ir(optimization, flags, label):
                path = out / ("decoder-" + label + ".ll")
                run(clang, *common, "-" + optimization, *flags,
                    "-S", "-emit-llvm", source / "fixture.cpp", "-o", path)
                ir = path.read_text(encoding="utf-8")
                declaration = re.search(r"declare hidden void @ndkp_cse_decode_region_v1\(([^)]*)\)", ir)
                args = declaration[1].split(",") if declaration else []
                if len(args) != 3 or any(not arg.strip().startswith("ptr") for arg in args):
                    raise RuntimeError("decoder must receive only out/module/region pointers")
                if "ndkp_cse_decode_v1" in ir or "ndkp_cse_v1_regions" not in ir:
                    raise RuntimeError("missing CSE region ABI")
                guard = re.search(r"define private void @ndkp_cse_module_decode.*?^}", ir, re.M | re.S)
                if not guard or guard[0].count("load volatile") != 5 or 'section ".text.ndkp.cse.regions"' not in ir:
                    raise RuntimeError("missing module guard or authenticated region table")
                lazy = re.search(r"^define [^\n]*@get_lazy_secret\(.*?^}", ir, re.M | re.S)[0]
                if llvm_major >= 21:
                    shared = re.findall(r"^define private void @ndkp_decrypt_string_hardened\(ptr (%[\w.]+), ptr (%[\w.]+), ptr (%[\w.]+)\).*?^}", ir, re.M | re.S)
                    assert len(shared) == 1 and not re.search(r"^define [^\n]*@ndkp_decrypt_string_[0-9a-f]+\(", ir, re.M)
                    helper = re.search(r"^define private void @ndkp_decrypt_string_hardened\(.*?^}", ir, re.M | re.S)[0]
                    destination, state, region = shared[0]
                    assert re.search(r"cmpxchg ptr " + re.escape(state) + r", i32 0, i32 1 acquire monotonic", helper)
                    assert re.search(r"store atomic i32 2, ptr " + re.escape(state) + r" release", helper)
                    assert "call void @ndkp_cse_module_decode(ptr " + destination + ", ptr " + region + ")" in helper
                    calls = re.findall(r"call void @ndkp_decrypt_string_hardened\(ptr @(dec[\w.$]+), ptr @(dec_status_[\w.$]+),", lazy)
                    assert len(calls) == 1 and calls[0][1] == "dec_status_" + calls[0][0][3:], lazy
                else:
                    assert llvm_major == 20, llvm_major
                    helpers = {}
                    for match in re.finditer(r"^define private void @(ndkp_decrypt_string_[0-9a-f]+)\(ptr (%[\w.]+), ptr %[\w.]+\).*?^}", ir, re.M | re.S):
                        helper = match[0]
                        state = re.search(r"cmpxchg ptr @(dec_status_[\w.$]+), i32 0, i32 1 acquire monotonic", helper)
                        assert state, helper
                        assert "store atomic i32 2, ptr @" + state[1] + " release" in helper
                        assert "call void @ndkp_cse_module_decode(ptr " + match[2] + ", ptr " in helper
                        helpers[match[1]] = state[1]
                    calls = re.findall(r"call void @(ndkp_decrypt_string_[0-9a-f]+)\(ptr @(dec[\w.$]+),", lazy)
                    assert len(calls) == 1 and helpers.get(calls[0][0]) == "dec_status_" + calls[0][1][3:], lazy

            def execute(path, success, name=None):
                if args.compile_only:
                    return "compile-only"
                device("push", path, remote + "/test.so")
                command = [remote + "/loader", remote + "/test.so"]
                if name:
                    command = ["exec", "-a", name, *command]
                result = device("shell", *command, check=False)
                if success and (result.returncode or "result=0" not in result.stdout):
                    raise RuntimeError(f"expected success: {result.stdout} {result.stderr}")
                if not success and (result.returncode != 127 or "CSE validation failed" in result.stderr + result.stdout):
                    raise RuntimeError(f"expected controlled rejection: {result.returncode}: {result.stdout} {result.stderr}")
                return result.stdout.strip()

            for name in ("fixture", "other"):
                run(clang, *common, "-O2", "-c", source / f"{name}.cpp", "-o", out / f"{name}.o")
            run(clang, *common, "--driver-mode=g++", "-static-libstdc++", "-shared", "-Wl,--gc-sections,--no-undefined",
                out / "fixture.o", out / "other.o", "-ldl", "-o", out / "plain.so")
            print(f"[baseline] size={(out / 'plain.so').stat().st_size} {execute(out / 'plain.so', True)}", flush=True)

            for optimization, lto in (("O0", ""), ("O2", ""), ("Oz", ""), ("O2", "full"), ("O2", "thin")):
                flags = ["-mllvm", "-irobf-cse", "-mllvm", "-irobf-cse-hardened"]
                if lto:
                    flags += [f"-flto={lto}"]
                inspect_ir(optimization, flags, optimization + "-" + (lto or "no-lto"))
                for name in ("fixture", "other"):
                    run(clang, *common, f"-{optimization}", *flags, "-c", source / f"{name}.cpp", "-o", out / f"{name}.o")
                link = [clang, *common, "--driver-mode=g++", "-static-libstdc++", "-shared", "-Wl,--gc-sections,--no-undefined",
                        out / "fixture.o", out / "other.o", out / "runtime.o", "-ldl", "-o", out / "linked.so"]
                run(*link)
                original = (out / "linked.so").read_bytes()
                execute(out / "linked.so", False)
                sealed = cse.process(original)
                cse.process(sealed, True)
                (out / "sealed.so").write_bytes(sealed)
                stats = execute(out / "sealed.so", True)
                run(prebuilt / f"bin/llvm-strip{ext}", "--strip-all", out / "sealed.so")
                cse.process((out / "sealed.so").read_bytes(), True)
                execute(out / "sealed.so", True)
                assert b"NDKP_HARDENED_secret_19a7" not in sealed
                assert b"CSE validation failed" not in sealed
                image = cse.Elf(sealed)
                for va, size, offset in image.executable:
                    modified = bytearray(sealed)
                    modified[offset + size - 1] ^= 1
                    (out / "tampered.so").write_bytes(modified)
                    execute(out / "tampered.so", False)
                used = []
                for p, total in image.payloads():
                    blob = sealed[p:p + total]
                    key = cse.derive(blob, image.code_hash(), bytes(48))
                    for ordinal, r, capacity in cse.records(blob):
                        text = cse.decrypt(key, blob[r + 4:r + 16], cse.record_aad(blob, ordinal, capacity),
                                           blob[r + 32:r + 32 + capacity], blob[r + 16:r + 32])
                        if b"NDKP_HARDENED_secret_19a7" in text:
                            used = [p + 72, p + r + 16]
                if not used:
                    raise RuntimeError("fixture secret was optimized away")
                for offset in used:
                    modified = bytearray(sealed)
                    modified[offset] ^= 1
                    (out / "tampered.so").write_bytes(modified)
                    execute(out / "tampered.so", False)
                checks = "ELF authentication and strip" if args.compile_only else "strip, unsealed and tamper checks"
                print(f"[ok] {optimization}/{lto or 'no-lto'} size={len(sealed)} {stats}; {checks}", flush=True)

            # Actual package identity, private-process normalization and a hostile libc read.
            package = "com.ndkp.cse.fixture"
            for name in ("fixture", "other"):
                run(clang, *common, "-O2", "-mllvm", "-irobf-cse", "-mllvm", "-irobf-cse-hardened",
                    "-mllvm", "-irobf-cse-bind", "-mllvm", f"-irobf-cse-bind-package={package}",
                    "-c", source / f"{name}.cpp", "-o", out / f"{name}.o")
            run(*link)
            bound = cse.process((out / "linked.so").read_bytes())
            cse.process(bound, True, package)
            (out / "bound.so").write_bytes(bound)
            execute(out / "bound.so", True, package)
            execute(out / "bound.so", True, package + ":worker")
            execute(out / "bound.so", False, "wrong.package")
            poison = out / "poison.cpp"
            poison.write_text('''#include <unistd.h>
#include <fcntl.h>
#include <cstring>
static int target = -1;
extern "C" int __real_open(const char*, int, ...);
extern "C" ssize_t __real_read(int, void*, size_t);
extern "C" int __wrap_open(const char* path, int flags, ...) {
  int fd = __real_open(path, flags);
  if (!std::strcmp(path, "/proc/self/cmdline")) target = fd;
  return fd;
}
extern "C" ssize_t __wrap_read(int fd, void* data, size_t size) {
  if (fd == target && size >= 6) { std::memcpy(data, "fake!", 6); return 6; }
  return __real_read(fd, data, size);
}
''', encoding="utf-8")
            run(clang, *common, "-O2", "-c", poison, "-o", out / "poison.o")
            run(*link, out / "poison.o", "-Wl,--wrap=open,--wrap=read")
            (out / "poisoned.so").write_bytes(cse.process((out / "linked.so").read_bytes()))
            execute(out / "poisoned.so", False, package)
            print("[ok] package binding and hostile-hook fixture compiled" if args.compile_only else
                  "[ok] package, private process, wrong package and libc input forgery", flush=True)

            for target, flags in (("aarch64-linux-android21", ["-mllvm", "-irobf-cse-hardened"]),
                                  ("x86_64-linux-android21", ["-mllvm", "-irobf-cse-hardened", "-mllvm", "-irobf-cse"])):
                rejected = run(clang, *common, f"--target={target}", *flags, "-c", source / "other.cpp", "-o", out / "invalid.o", check=False)
                if rejected.returncode == 0 or "requires" not in rejected.stderr:
                    raise RuntimeError("invalid hardened mode was not diagnosed")
            print("[ok] unsupported ABI and missing CSE diagnostics", flush=True)
        finally:
            device("shell", "rm", "-rf", remote, check=False)


if __name__ == "__main__":
    main()
