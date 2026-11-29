"""Check selected-edge decoding for direct protected-global PHIs at O0."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess


FUNCTIONS = ("critical", "duplicate_multi", "duplicate_unique", "backedge", "predecessor_earlier_use", "head_tail_cache")


def blocks(ir, name):
    match = re.search(r"^define [^\n]*@" + name + r"\([^\n]*\).*?^}", ir, re.M | re.S)
    assert match, f"missing function {name}"
    result = {}
    current = None
    for line in match[0].splitlines()[1:-1]:
        label = re.match(r"^([-\w.]+):", line)
        if label:
            current = label[1]
            result[current] = []
        elif current:
            result[current].append(line)
    assert "entry" in result, (name, result)
    return result


def decodes(lines):
    records = []
    for line in lines:
        if re.search(r"\bcall\b.*@ndkp_decrypt_string_", line):
            record = re.search(r"@[^ ,)\n]*ndkp_string_(\d+)", line)
            assert record, f"unrecognized record decoder: {line}"
            records.append(int(record[1]))
    return records


def successors(lines):
    return re.findall(r"label %([-\w.]+)", "\n".join(lines))


def segment(graph, start, stop):
    """Follow the unique path created by edge splitting; do not cross stop."""
    found = []
    visited = set()
    while start != stop:
        assert start not in visited, ("unexpected cycle", start, stop)
        visited.add(start)
        found.extend(decodes(graph[start]))
        targets = successors(graph[start])
        assert len(targets) == 1, ("expected a single edge", start, targets)
        start = targets[0]
    return found


def check(ir):
    evidence = {}
    for name in FUNCTIONS:
        graph = blocks(ir, name)
        evidence[name] = {label: decodes(lines) for label, lines in graph.items()}
        if name == "duplicate_unique":
            assert decodes(graph["entry"]) == []
            assert decodes(graph["merge"]) == [0]
            assert decodes(graph["exit"]) == []
            continue
        if name == "backedge":
            assert decodes(graph["entry"]) == [0]
            assert decodes(graph["loop"]) == []
            assert decodes(graph["back"]) == []
            targets = successors(graph["back"])
            assert Counter(segment(graph, targets[0], "loop")) == Counter([1])
            assert segment(graph, targets[1], "exit") == []
            continue
        if name == "head_tail_cache":
            assert decodes(graph["entry"]) == []
            assert decodes(graph["merge"]) == []
            assert decodes(graph["other"]) == [1]
            late = graph["late"]
            assert decodes(late) == [0, 0]
            guards = [i for i, line in enumerate(late) if "@ndkp_decrypt_string_" in line]
            use = next(i for i, line in enumerate(late) if "@observe(" in line)
            assert guards[0] < use < guards[1], "PHI head and tail guards must not share readiness"
            continue
        assert decodes(graph["entry"]) == []
        assert decodes(graph["merge"]) == []
        targets = successors(graph["entry"])
        if name == "duplicate_multi":
            # switch default, case 0, case 1, case 2
            assert len(targets) == 4 and targets[1] == targets[2]
            assert segment(graph, targets[0], "exit") == []
            assert Counter(segment(graph, targets[1], "merge")) == Counter([0, 2])
            assert Counter(segment(graph, targets[3], "merge")) == Counter([1, 3])
        elif name == "critical":
            assert segment(graph, targets[0], "merge") == [0]
            assert segment(graph, targets[1], "merge") == [1]
        else:
            assert segment(graph, targets[0], "merge") == [0]
            late = graph["late"]
            assert decodes(late) == [1]
            guard = next(i for i, line in enumerate(late) if "@ndkp_decrypt_string_" in line)
            use = next(i for i, line in enumerate(late) if "@observe(" in line)
            assert guard < use, "earlier predecessor use must be guarded before observe"
            late_targets = successors(late)
            assert segment(graph, late_targets[0], "merge") == [1]
            assert segment(graph, late_targets[1], "exit") == []
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target", default="aarch64-linux-android29")
    parser.add_argument("--hardened", action="store_true")
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--segmented", action="store_true")
    args = parser.parse_args()
    if args.segmented and not (args.hardened and args.certificate):
        parser.error("--segmented requires --hardened and --certificate")
    args.output.mkdir(parents=True, exist_ok=False)
    fixture = Path(__file__).with_suffix(".ll")
    flags = ["-mllvm", "-irobf", "-mllvm", "-irobf-cse", "-mllvm", "-irobf-cse-perkey",
             "-mllvm", "-irobf-cse-phi-edges"]
    if args.hardened:
        flags += ["-mllvm", "-irobf-cse-hardened"]
    if args.certificate:
        flags += ["-mllvm", "-irobf-cert-bind", "-mllvm", f"-irobf-cert-file={args.certificate.resolve()}"]
    if args.segmented:
        flags += ["-mllvm", "-irobf-segmented-data", "-mllvm", f"-irobf-segmented-output={args.output.resolve() / 'segments'}"]
    ir_path = args.output / "protected.ll"
    command = [str(args.clang.resolve()), f"--target={args.target}", "-O0", "-fno-discard-value-names", *flags,
               "-S", "-emit-llvm", str(fixture.resolve()), "-o", str(ir_path.resolve())]
    result = subprocess.run(command, capture_output=True, text=True)
    (args.output / "command.json").write_text(json.dumps(command, indent=2), encoding="utf-8")
    (args.output / "compile.log").write_text(result.stdout + result.stderr, encoding="utf-8")
    result.check_returncode()
    ir = ir_path.read_text(encoding="utf-8")
    evidence = check(ir)
    # The previous eager merge behavior must be rejected by the checker.
    eager = re.sub(r"(?m)^(merge:[^\n]*\n)",
                   r"\1  call void @ndkp_decrypt_string_negative(ptr @dec_ndkp_string_0)\n", ir, count=1)
    assert eager != ir, "negative fixture must insert an eager merge decoder"
    try:
        check(eager)
    except AssertionError:
        pass
    else:
        raise AssertionError("checker accepted eager merge decoding")
    report = dict(compilerSha256=hashlib.sha256(args.clang.read_bytes()).hexdigest(),
                  fixtureSha256=hashlib.sha256(fixture.read_bytes()).hexdigest(),
                  irSha256=hashlib.sha256(ir_path.read_bytes()).hexdigest(),
                  blocks=evidence, negativeSelfCheck="passed",
                  limits="O0 direct-global PHI CFG checks; derived GEP/EH and dynamic crypto/JNI semantics are separate.")
    (args.output / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[ok] {len(FUNCTIONS)} direct-global PHI shapes; critical/duplicate/multiple/backedge/earlier-use guards")


if __name__ == "__main__":
    main()
