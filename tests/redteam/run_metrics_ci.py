#!/usr/bin/env python3
"""Collect ELF metrics and compare a deliberately recorded baseline."""

import argparse
import fnmatch
import json
import math
import os
from pathlib import Path
import sys

from gen_metrics import analyze, validate_metrics


HERE = Path(__file__).resolve().parent
GROUPS = ("function_surface", "code_density", "entropy", "imports", "strings", "symbols")


def numeric_metrics(value, prefix=""):
    """Compare scalar summaries; window and symbol lists are observations."""
    if isinstance(value, bool):
        yield prefix, value
    elif isinstance(value, (int, float)) or value is None:
        yield prefix, value
    elif isinstance(value, dict):
        for key, child in sorted(value.items()):
            if key in ("address", "eh_frame_address"):
                continue
            yield from numeric_metrics(child, f"{prefix}.{key}" if prefix else key)
    elif isinstance(value, list) and prefix.rsplit(".", 1)[-1] == "executable_sections":
        for index, section in enumerate(value):
            label = f"{prefix}[{index}:{section['name']}]"
            yield from numeric_metrics({key: child for key, child in section.items()
                                        if key not in ("name", "address")}, label)
    elif isinstance(value, str) and prefix.rsplit(".", 1)[-1] in (
        "method", "confidence", "status", "architecture", "supported"
    ):
        yield prefix, value


def compare_samples(current, baseline, tolerance):
    differences = []
    for name in sorted(current.keys() | baseline.keys()):
        if name not in baseline:
            differences.append(f"{name}: missing baseline sample")
            continue
        if name not in current:
            differences.append(f"{name}: missing current sample")
            continue
        for field in ("elf_class", "byte_order", "machine"):
            old = baseline[name].get("sample", {}).get(field)
            new = current[name].get("sample", {}).get(field)
            if old != new:
                differences.append(f"{name}: sample.{field}: {old!r} -> {new!r}")
        before = dict(numeric_metrics({key: baseline[name][key] for key in GROUPS}))
        after = dict(numeric_metrics({key: current[name][key] for key in GROUPS}))
        for metric in sorted(before.keys() | after.keys()):
            if metric not in before or metric not in after:
                differences.append(f"{name}: {metric}: metric added/removed")
                continue
            old, new = before[metric], after[metric]
            if isinstance(old, bool) or isinstance(new, bool) or old is None or new is None:
                changed = old != new or type(old) is not type(new)
            elif isinstance(old, (int, float)) and isinstance(new, (int, float)):
                delta, limit = abs(new - old), tolerance * abs(old)
                changed = delta > limit and not math.isclose(delta, limit, rel_tol=1e-12)
            else:
                changed = old != new
            if changed:
                differences.append(f"{name}: {metric}: {old!r} -> {new!r}")
    return differences


def load_baseline(filename):
    value = json.loads(filename.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {"schema_version", "samples"}:
        raise ValueError("baseline must contain exactly schema_version and samples")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ValueError("unsupported baseline schema_version")
    samples = value["samples"]
    if not isinstance(samples, dict) or not samples:
        raise ValueError("baseline has no samples; record one with --update-baseline")
    for name, sample in samples.items():
        if not name or not isinstance(sample, dict):
            raise ValueError("invalid baseline sample")
        validate_metrics(sample)
    return samples


def write_json(filename, value):
    with filename.open("w", encoding="utf-8", newline="\n") as output:
        output.write(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n")


def markdown(report):
    lines = ["# ELF protection metrics", "", f"Result: **{report['comparison']['status']}**",
             f"Tolerance: {report['comparison']['tolerance']:.0%} (absolute relative drift)", "",
             "Metric groups contain observations, not an overall protection score.", "",
             "| Sample | Metric group | Values |", "| --- | --- | --- |"]
    def escape(value):
        return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(
            ">", "&gt;").replace("|", "&#124;").replace("\r", " ").replace("\n", " ")
    for name, sample in sorted(report["samples"].items()):
        for group in GROUPS:
            values = "; ".join(f"{key}={value}" for key, value in numeric_metrics(sample[group]))
            lines.append(f"| {escape(name)} | {group} | {escape(values)} |")
    if report["errors"]:
        lines += ["", "## Errors", ""]
        lines += [f"- {escape(name)}: {escape(error)}" for name, error in sorted(report["errors"].items())]
    if report["comparison"]["differences"]:
        lines += ["", "## Differences", ""]
        lines += [f"- {escape(item)}" for item in report["comparison"]["differences"]]
    return "\n".join(lines) + "\n"


def collect(build_dir, patterns):
    if not build_dir.is_dir():
        raise ValueError(f"build directory does not exist: {build_dir}")
    samples = []
    def walk_error(error):
        raise error

    def may_match_directory(directory, pattern):
        wildcard = min((pattern.find(char) for char in "*?[" if char in pattern),
                       default=len(pattern))
        directory += "/"
        if wildcard == len(pattern):
            return pattern.startswith(directory)
        literal = pattern[:wildcard]
        prefix = literal[:literal.rfind("/") + 1]
        return directory.startswith(prefix) or prefix.startswith(directory)

    for directory, dirs, files in os.walk(build_dir, onerror=walk_error):
        dirs.sort()
        if patterns:
            relative = Path(directory).relative_to(build_dir)
            dirs[:] = [name for name in dirs if any(
                may_match_directory((relative / name).as_posix(), pattern) for pattern in patterns)]
        for filename in sorted(files):
            if not filename.endswith(".so"):
                continue
            path = Path(directory) / filename
            name = path.relative_to(build_dir).as_posix()
            if not patterns or any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns):
                samples.append((name, path))
    if not samples:
        raise ValueError("no .so samples matched in build directory")
    return samples


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=HERE.parents[1] / "build")
    parser.add_argument("--out-dir", type=Path, default=HERE / "out")
    parser.add_argument("--baseline", type=Path, default=HERE / "metrics.baseline.json")
    parser.add_argument("--include", action="append", default=[], metavar="GLOB",
                        help="repeatable, case-sensitive glob relative to build-dir")
    parser.add_argument("--tolerance", type=float, default=0.15)
    parser.add_argument("--update-baseline", action="store_true",
                        help="explicitly replace the baseline after successful collection")
    args = parser.parse_args(argv)
    if not math.isfinite(args.tolerance) or not 0 <= args.tolerance < 1:
        parser.error("--tolerance must be finite and in [0, 1)")
    report_paths = {args.out_dir.resolve() / "metrics.json",
                    args.out_dir.resolve() / "metrics.md"}
    if args.baseline.resolve() in report_paths or any(
            args.baseline.exists() and report.exists() and os.path.samefile(args.baseline, report)
            for report in report_paths):
        parser.error("baseline must not be an output report path")
    report = {"schema_version": 1, "samples": {}, "errors": {},
              "comparison": {"status": "error", "tolerance": args.tolerance, "differences": []}}
    exit_code = 2
    try:
        paths = collect(args.build_dir, args.include)
        for name, path in paths:
            try:
                sample = analyze(path)
                validate_metrics(sample)
                report["samples"][name] = sample
            except (OSError, ValueError) as exc:
                report["errors"][name] = str(exc)
        if report["errors"]:
            report["comparison"]["status"] = "invalid_elf"
            exit_code = 1
        elif args.update_baseline:
            write_json(args.baseline, {"schema_version": 1, "samples": report["samples"]})
            report["comparison"]["status"] = "baseline_updated"
            exit_code = 0
        else:
            baseline = load_baseline(args.baseline)
            differences = compare_samples(report["samples"], baseline, args.tolerance)
            report["comparison"].update(status="drift" if differences else "pass",
                                        differences=differences)
            exit_code = 1 if differences else 0
    except (OSError, ValueError) as exc:
        report["errors"]["configuration"] = str(exc)
    try:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        write_json(args.out_dir / "metrics.json", report)
        with (args.out_dir / "metrics.md").open("w", encoding="utf-8", newline="\n") as output:
            output.write(markdown(report))
    except (OSError, ValueError) as exc:
        print(f"redteam: cannot write reports: {exc}", file=sys.stderr)
        return 2
    print(f"redteam: {report['comparison']['status']}; "
          f"{len(report['samples'])} samples; reports: {args.out_dir}")
    for name, error in report["errors"].items():
        print(f"redteam: {name}: {error}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
