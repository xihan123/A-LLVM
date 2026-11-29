"""Behavioral and IR regression for VMP eligibility fail-closed gates."""
import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid


REJECTED = (
    "eligibility_alloca_count",
    "eligibility_alloca_dynamic",
    "eligibility_alloca_alignment",
    "eligibility_alloca_alignment_offset",
    "eligibility_alloca_nonentry",
    "eligibility_alloca_addrspace",
    "eligibility_alloca_inalloca",
    "eligibility_alloca_swifterror",
    "eligibility_alloca_after_call",
    "eligibility_alloca_after_value",
    "eligibility_alloca_after_lifetime_constexpr",
    "eligibility_alloca_after_blockaddress",
    "eligibility_alloca_frame_limit",
    "eligibility_alloca_large",
    "eligibility_alloca_load_result_overflow",
    "eligibility_volatile_load",
    "eligibility_volatile_store",
    "eligibility_atomic_load",
    "eligibility_atomic_store",
    "eligibility_addressspace_load",
    "eligibility_addressspace_store",
    "eligibility_atomicrmw_max",
    "eligibility_atomicrmw_min",
    "eligibility_atomicrmw_nand",
    "eligibility_atomicrmw_add",
    "eligibility_atomicrmw_xchg",
    "eligibility_cmpxchg",
    "eligibility_fence_custom_scope",
)
UNSELECTED = "eligibility_unselected_dynamic"
SUPPORTED_IR = ("eligibility_fixed_array_ir", "eligibility_alloca_count_one",
                "eligibility_alloca_align8", "eligibility_alloca_aligned16",
                "eligibility_alloca_after_store_lifetime", "eligibility_alloca_4k",
                "eligibility_safe_memory_ir",
                "eligibility_fence_system", "eligibility_fence_singlethread")
SUPPORTED_C = ("eligibility_fixed_array", "eligibility_ordinary")

_COMMAND_LOG = None
_COMMANDS = []


def set_command_log(path):
    global _COMMAND_LOG
    _COMMAND_LOG = path
    _COMMANDS.clear()
    if path:
        path.write_text("[]\n", encoding="utf-8")


def _as_text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _record_command(command, stdout, stderr, return_code, timeout):
    if not _COMMAND_LOG:
        return
    _COMMANDS.append({
        "command": command,
        "cwd": str(Path.cwd()),
        "stdout": _as_text(stdout),
        "stderr": _as_text(stderr),
        "returnCode": return_code,
        "timeoutSeconds": timeout,
    })
    _COMMAND_LOG.write_text(json.dumps(_COMMANDS, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")


def invoke(*args, timeout=180):
    command = [str(arg) for arg in args]
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as error:
        _record_command(command, error.stdout, error.stderr, None, timeout)
        raise
    except OSError as error:
        _record_command(command, "", str(error), None, timeout)
        raise
    _record_command(command, result.stdout, result.stderr, result.returncode, timeout)
    return result


def require_success(result, description):
    if result.returncode:
        raise RuntimeError(f"{description} failed ({result.returncode}):\n{result.stdout}{result.stderr}")


def function_body(ir, name):
    pattern = (r"^define\b[^\n]*@" + re.escape(name) +
               r"\([^\n]*?\{(.*?)^\}\s*$")
    match = re.search(pattern, ir, re.M | re.S)
    if not match:
        raise AssertionError(f"function {name} missing from emitted IR")
    return match.group(1).strip()


def has_function_diagnostic(stderr, name):
    lines = stderr.splitlines()
    function_warning = re.compile(
        r"\[VMP Warning\]\s+(?:Function\s+['\"]?" + re.escape(name) +
        r"['\"]?\s*:|Unsupported instruction in function\s+['\"]?" +
        re.escape(name) + r"['\"]?\s*:)", re.I)
    for index, line in enumerate(lines):
        match = function_warning.search(line)
        if not match:
            continue
        reason = line[match.end():].strip()
        if re.search(r"unsupported|not support|reject|cannot|requires|overflow|alignment|"
                     r"outside|not represented|not proven|frame|offset", reason, re.I):
            return True
        if "Unsupported instruction" not in match.group():
            continue
        for following in lines[index + 1:index + 4]:
            if re.search(r"\[VMP Warning\]\s+Instruction type:\s+\w+", following):
                return True
    return False


def has_protection_receipt(ir, name):
    return bool(re.search(r"^define [^\n]*@" + re.escape(name) +
                          r"\([^\n]*!ndkp\.vmp\.protected !\d+", ir, re.M))


def has_bytecode(ir, name):
    return bool(re.search(r"^@gv_code_seg_" + re.escape(name) + r"\s*=", ir, re.M))


def vm_flags(names, strict=False):
    flags = ["-mllvm", "-irobf-vmp", "-mllvm", "-irobf-vm_functions=" + ";".join(names)]
    if strict:
        flags += ["-mllvm", "-irobf-vmp-strict"]
    return flags


def compile_ir(clang, common, source, output, flags=()):
    return invoke(clang, *common, "-O0", *flags, "-S", "-emit-llvm", source, "-o", output)


def check_baseline(clang, common, source, baseline_path):
    result = compile_ir(clang, common, source, baseline_path)
    require_success(result, "unflagged eligibility fixture compile")
    ir = baseline_path.read_text(encoding="utf-8")
    if "@gv_code_seg_" in ir or "!ndkp.vmp.protected" in ir:
        raise AssertionError("unflagged compile produced VMP protection output")
    lifetime = function_body(ir, "eligibility_alloca_after_lifetime_constexpr")
    if not re.search(r"call void @llvm\.lifetime\.start[^\n]*getelementptr", lifetime):
        raise AssertionError("lifetime regression lost its direct ConstantExpr operand")
    blockaddress = function_body(ir, "eligibility_alloca_after_blockaddress")
    if not re.search(r"store ptr blockaddress\([^\n]*ptr %holder", blockaddress):
        raise AssertionError("BlockAddress regression lost its pointer-argument destination")
    return ir


def check_nonstrict_rejections(clang, common, fixture, baseline, work):
    failures = []
    output = work / "nonstrict-all.ll"
    selected = (*REJECTED, *SUPPORTED_IR)
    result = compile_ir(clang, common, fixture, output, vm_flags(selected))
    if result.returncode:
        return ["batch non-strict compile failed instead of preserving unsupported functions: " +
                result.stderr.strip()]
    ir = output.read_text(encoding="utf-8")
    for name in REJECTED:
        if not has_function_diagnostic(result.stderr, name):
            failures.append(f"{name}: no explicit function-specific rejection diagnostic")
        try:
            if function_body(ir, name) != function_body(baseline, name):
                failures.append(f"{name}: rejected function body changed")
        except AssertionError as error:
            failures.append(f"{name}: {error}")
        if has_bytecode(ir, name):
            failures.append(f"{name}: rejected function still produced VMP bytecode")
        if has_protection_receipt(ir, name):
            failures.append(f"{name}: rejected function received a protection receipt")
    if has_function_diagnostic(result.stderr, UNSELECTED):
        failures.append("unselected function appeared in rejection diagnostics")
    if function_body(ir, UNSELECTED) != function_body(baseline, UNSELECTED):
        failures.append("unselected unsupported function body changed")
    if has_bytecode(ir, UNSELECTED) or has_protection_receipt(ir, UNSELECTED):
        failures.append("unselected unsupported function produced VMP protection output")
    for name in SUPPORTED_IR:
        if not has_bytecode(ir, name):
            failures.append(f"{name}: supported neighbor lost VMP output in rejection batch")
    return failures


def check_strict_rejections(clang, common, fixture, major, work):
    if major != 21:
        return []
    failures = []
    for name in REJECTED:
        output = work / f"strict-{name}.ll"
        result = compile_ir(clang, common, fixture, output, vm_flags((name,), strict=True))
        if result.returncode == 0:
            failures.append(f"{name}: LLVM 21 strict mode accepted a selected unsupported function")
        elif f"VMP strict: {name}" not in result.stderr:
            failures.append(f"{name}: strict failure lacked a function-specific diagnostic")
    return failures


def check_strict_supported(clang, common, fixture, major, work):
    if major != 21:
        return
    output = work / "supported-strict.ll"
    result = compile_ir(clang, common, fixture, output, vm_flags(SUPPORTED_IR, strict=True))
    require_success(result, "strict supported VMP IR compile")
    ir = output.read_text(encoding="utf-8")
    for name in SUPPORTED_IR:
        if not has_bytecode(ir, name):
            raise AssertionError(f"strict mode did not produce VMP bytecode for supported function {name}")
        if not has_protection_receipt(ir, name):
            raise AssertionError(f"strict mode omitted VMP protection receipt for supported function {name}")


def check_supported_ir(clang, common, fixture, work):
    output = work / "supported.ll"
    result = compile_ir(clang, common, fixture, output, vm_flags(SUPPORTED_IR))
    require_success(result, "supported VMP fixture compile")
    ir = output.read_text(encoding="utf-8")
    for name in SUPPORTED_IR:
        if not has_bytecode(ir, name):
            raise AssertionError(f"supported function {name} did not produce VMP bytecode")


def check_behavior(clang, common, source_dir, major, work, serial):
    plain_ir = work / "behavior-plain.ll"
    result = compile_ir(clang, common, source_dir / "eligibility_behavior.c", plain_ir)
    require_success(result, "plain source behavior compile")
    plain = plain_ir.read_text(encoding="utf-8")
    if not re.search(r"alloca \[4 x i32\]", function_body(plain, "eligibility_fixed_array")):
        raise AssertionError("-O0 source fixture did not retain its fixed array allocation shape")

    protected_ir = work / "behavior-protected.ll"
    result = compile_ir(clang, common, source_dir / "eligibility_behavior.c", protected_ir,
                        vm_flags(SUPPORTED_C))
    require_success(result, "supported source VMP compile")
    protected = protected_ir.read_text(encoding="utf-8")
    for name in SUPPORTED_C:
        if not has_bytecode(protected, name):
            raise AssertionError(f"supported source function {name} did not produce VMP bytecode")

    if major == 21:
        strict_ir = work / "behavior-strict.ll"
        result = compile_ir(clang, common, source_dir / "eligibility_behavior.c", strict_ir,
                            vm_flags(SUPPORTED_C, strict=True))
        require_success(result, "strict supported source VMP compile")
        strict = strict_ir.read_text(encoding="utf-8")
        for name in SUPPORTED_C:
            if not has_bytecode(strict, name):
                raise AssertionError(f"strict mode did not protect supported source function {name}")
            if not has_protection_receipt(strict, name):
                raise AssertionError(f"strict mode omitted VMP protection receipt for source function {name}")

    driver_object = work / "eligibility-driver.o"
    result = invoke(clang, *common, "-O0", "-c", source_dir / "eligibility_driver.c",
                    "-o", driver_object)
    require_success(result, "independent C oracle compile")
    protected_object = work / "eligibility-protected.o"
    result = invoke(clang, *common, "-c", protected_ir, "-o", protected_object)
    require_success(result, "supported VMP IR backend compile")
    binary = work / ("eligibility-test.exe" if os.name == "nt" else "eligibility-test")
    result = invoke(clang, "--driver-mode=g++", "-static-libstdc++", *common,
                    driver_object, protected_object, "-o", binary)
    require_success(result, "supported VMP oracle link")

    if serial:
        remote = "/data/local/tmp/ndkp-eligibility-" + uuid.uuid4().hex
        adb = ["adb", "-s", serial]
        try:
            require_success(invoke(*adb, "push", binary, remote), "device push")
            require_success(invoke(*adb, "shell", "chmod", "700", remote), "device chmod")
            result = invoke(*adb, "shell", "timeout", "90", remote, timeout=120)
            require_success(result, "device oracle execution")
            if "VMP eligibility supported forms OK" not in result.stdout:
                raise AssertionError(f"device oracle did not report success:\n{result.stdout}{result.stderr}")
            evidence = "device semantic execution"
        finally:
            invoke(*adb, "shell", "rm", "-f", remote)
    else:
        evidence = "compile/link only; device behavior not executed"
    return f"LLVM {major}: supported fixed-array and ordinary-memory oracle ({evidence})"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--clang", type=Path)
    parser.add_argument("--work-dir", type=Path,
                        help="retain artifacts, results.json and raw subprocess commands.json in a new subdirectory")
    parser.add_argument("--serial", help="run the arm64 oracle on this already-connected adb serial")
    args = parser.parse_args()

    host = "windows-x86_64" if os.name == "nt" else "linux-x86_64"
    base = args.ndk.resolve() / "toolchains/llvm/prebuilt" / host
    clang = args.clang.resolve() if args.clang else base / "bin" / ("clang.exe" if os.name == "nt" else "clang")
    if not clang.is_file():
        raise FileNotFoundError(f"Clang executable not found: {clang}")

    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
        work = args.work_dir.resolve() / ("eligibility-" + uuid.uuid4().hex)
        work.mkdir()
        context = nullcontext(work)
    else:
        context = tempfile.TemporaryDirectory(prefix="vmp-eligibility-")

    source_dir = Path(__file__).resolve().parent
    fixture = source_dir / "eligibility_reject.ll"

    with context as folder:
        work = Path(folder)
        set_command_log(work / "commands.json")
        if args.work_dir:
            print(f"Artifacts retained at {work}", flush=True)
        receipt = {"compiler": str(clang), "status": "failed",
                   "evidenceMode": "device" if args.serial else "build-only",
                   "serial": args.serial, "rejectedFunctions": REJECTED,
                   "supportedIRFunctions": SUPPORTED_IR, "supportedCFunctions": SUPPORTED_C}
        try:
            version = invoke(clang, "-dumpversion")
            require_success(version, "compiler version query")
            major = int(version.stdout.split(".", 1)[0])
            receipt["llvmMajor"] = major
            if major not in (20, 21):
                raise RuntimeError(f"eligibility fixtures target LLVM 20/21, got LLVM {major}")
            resource = base / "lib/clang" / str(major)
            if not resource.is_dir():
                raise RuntimeError(f"missing LLVM {major} resource directory: {resource}")
            common = ["--target=aarch64-linux-android26", f"--sysroot={base / 'sysroot'}",
                      "-resource-dir", resource, f"-B{base / 'bin'}"]
            baseline = check_baseline(clang, common, fixture, work / "unflagged.ll")
            failures = check_nonstrict_rejections(clang, common, fixture, baseline, work)
            failures.extend(check_strict_rejections(clang, common, fixture, major, work))
            receipt["failures"] = failures
            if failures:
                print(f"[FAIL] LLVM {major} VMP eligibility gates:")
                for failure in failures:
                    print("  - " + failure)
                return 1

            check_supported_ir(clang, common, fixture, work)
            check_strict_supported(clang, common, fixture, major, work)
            behavior = check_behavior(clang, common, source_dir, major, work, args.serial)
            receipt["status"] = "passed"
            strict_status = "; strict rejection and supported receipts checked" if major == 21 else ""
            print(f"[ok] LLVM {major}: no-flags/unselected unchanged, {len(REJECTED)} fail-closed rejections, {len(SUPPORTED_IR)} supported VMP forms{strict_status}")
            print("[ok] " + behavior)
        except (AssertionError, RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            receipt["error"] = str(error)
            print(f"[FAIL] {error}")
            return 1
        finally:
            (work / "results.json").write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n",
                                                encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
