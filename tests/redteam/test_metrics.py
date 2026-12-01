#!/usr/bin/env python3
"""Synthetic ELF fixtures and metrics regressions; Python standard library only.

make_elf(...) returns bytes, so other tests may import it without a toolchain.
Fixtures use ELF data endianness for metadata and little-endian AArch64 code
(BE8). The default has two FDEs, one executable section, and a checked header.
"""

import copy
import json
import math
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import gen_metrics as metrics


def make_elf(bits=64, endian="little", machine=183, with_eh_frame=True,
             pcrel=True, with_hdr=True, text=None, strings=None, imports=None,
             defined_funcs=1, symtab=True):
    """Build a small sectioned ELF without compiling or invoking external tools."""
    prefix = "<" if endian == "little" else ">"
    width = bits // 8

    def pack(fmt, *values):
        return struct.pack(prefix + fmt, *values)

    def address(value):
        return value.to_bytes(width, endian)

    if text is None:
        words = (0xa9bf7bfd, 0xd503201f, 0x94000002, 0xd65f03c0,
                 0xa9bf7bfd, 0xd63f0200, 0xd61f0200, 0xd65f03c0)
        text = b"".join(word.to_bytes(4, "little") for word in words)
    if strings is None:
        strings = b"business_secret_message\0std::runtime_error\0libc.so\0_Unwind_Resume\0abc\0"
    if imports is None:
        imports = ("ptrace", "vfork", "inotify_init1", "memfd_create", "prctl",
                   "tgkill", "__xstat64", "lstat64", "faccessat", "puts")
    sections = [{"name": "", "type": 0, "flags": 0, "address": 0, "data": b""}]

    def add(name, data, section_type=1, flags=2, addr=0, link=0, entsize=0):
        sections.append({"name": name, "type": section_type, "flags": flags,
                         "address": addr, "data": data, "link": link, "entry_size": entsize})
        return len(sections) - 1

    text_index = add(".text", text, flags=6, addr=0x1000)
    add(".rodata", strings, addr=0x1800)
    dynstr = bytearray(b"\0")
    dynsymbols = bytearray(bytes(16 if bits == 32 else 24))

    def symbol(name, info, shndx, value=0, size=0):
        offset = len(dynstr)
        dynstr.extend(name.encode("ascii") + b"\0")
        if bits == 32:
            dynsymbols.extend(pack("IIIBBH", offset, value, size, info, 0, shndx))
        else:
            dynsymbols.extend(pack("IBBHQQ", offset, info, 0, shndx, value, size))

    for name in imports:
        symbol(name, 0x12, 0)
    for index in range(defined_funcs):
        symbol("exported_%d" % index, 0x12, text_index, 0x1000, len(text))
    dynstr_index = add(".dynstr", bytes(dynstr), section_type=3, addr=0x4000)
    add(".dynsym", bytes(dynsymbols), section_type=11, addr=0x5000,
        link=dynstr_index, entsize=16 if bits == 32 else 24)
    if symtab:
        add(".symtab", bytes(16 if bits == 32 else 24), section_type=2,
            flags=0, link=dynstr_index, entsize=16 if bits == 32 else 24)
    if with_eh_frame:
        encoding = 0x1b if pcrel else 0
        cie_body = pack("I", 0) + b"\x01zR\0\x01\x78\x1e\x01" + bytes([encoding])
        cie_body += bytes((-len(cie_body)) % 4)
        frame = bytearray(pack("I", len(cie_body)) + cie_body)
        starts = (0x1000, 0x1010)
        fde_locations = []
        for start in starts:
            record_offset = len(frame)
            fde_locations.append(0x2000 + record_offset)
            id_position = record_offset + 4
            body = pack("I", id_position)
            if pcrel:
                body += pack("iI", start - (0x2000 + id_position + 4), 16)
            else:
                body += address(start) + address(16)
            body += b"\0"  # zero-byte FDE augmentation
            body += bytes((-len(body)) % 4)
            frame.extend(pack("I", len(body)) + body)
        frame.extend(bytes(4))
        add(".eh_frame", bytes(frame), addr=0x2000)
        if with_hdr:
            header = bytearray(b"\x01\x1b\x03\x3b")
            header.extend(pack("iI", 0x2000 - 0x3004, len(starts)))
            for start, location in zip(starts, fde_locations):
                header.extend(pack("ii", start - 0x3000, location - 0x3000))
            add(".eh_frame_hdr", bytes(header), addr=0x3000)
    names = bytearray(b"\0")
    for section in sections[1:]:
        section["name_offset"] = len(names)
        names.extend(section["name"].encode("ascii") + b"\0")
    name_offset = len(names)
    names.extend(b".shstrtab\0")
    shstrndx = add(".shstrtab", bytes(names), section_type=3, flags=0)
    sections[shstrndx]["name_offset"] = name_offset
    ehsize, shentsize = (52, 40) if bits == 32 else (64, 64)
    output = bytearray(ehsize)
    for section in sections[1:]:
        output.extend(bytes((-len(output)) % 8))
        section["offset"] = len(output)
        output.extend(section["data"])
    output.extend(bytes((-len(output)) % 8))
    shoff = len(output)
    for index, section in enumerate(sections):
        values = (section.get("name_offset", 0), section["type"], section["flags"],
                  section["address"], section.get("offset", 0), len(section["data"]),
                  section.get("link", 0), 0, 4 if index else 0, section.get("entry_size", 0))
        output.extend(pack("IIIIIIIIII" if bits == 32 else "IIQQQQIIQQ", *values))
    output[:16] = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if endian == "little" else 2, 1]) + bytes(9)
    header_values = (3, machine, 1, 0, 0, shoff, 0, ehsize, 0, 0,
                     shentsize, len(sections), shstrndx)
    output[16:ehsize] = pack("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH", *header_values)
    return bytes(output)


def _section(data, name):
    """Locate fixture metadata for surgical corruption; never used by analysis."""
    elf = metrics._ELF(data)
    return elf, elf.named(name)


def _replace_payload(data, name, relative_offset, value):
    _, section = _section(data, name)
    changed = bytearray(data)
    offset = section["offset"] + relative_offset
    changed[offset:offset + len(value)] = value
    return bytes(changed)


def _section_field(data, name, field, value):
    elf, section = _section(data, name)
    wide = elf.bits == 64
    shoff = int.from_bytes(data[40:48] if wide else data[32:36], elf.endian)
    fields = ({"name_offset": (0, 4), "type": (4, 4), "flags": (8, 8),
               "address": (16, 8), "offset": (24, 8), "size": (32, 8),
               "link": (40, 4), "entry_size": (56, 8)} if wide else
              {"name_offset": (0, 4), "type": (4, 4), "flags": (8, 4),
               "address": (12, 4), "offset": (16, 4), "size": (20, 4),
               "link": (24, 4), "entry_size": (36, 4)})
    offset, size = fields[field]
    changed = bytearray(data)
    start = shoff + section["index"] * (64 if wide else 40) + offset
    changed[start:start + size] = value.to_bytes(size, elf.endian)
    return bytes(changed)


class MetricsTests(unittest.TestCase):
    def test_pcrel_fdes_header_density(self):
        document = metrics.analyze_bytes(make_elf(), filename="fixture.so")
        surface = document["function_surface"]
        self.assertEqual((surface["method"], surface["confidence"]), ("eh_frame", "high"))
        self.assertEqual(surface["fde_count"], 2)
        self.assertEqual(surface["function_count"], 2)
        self.assertEqual(surface["median_function_size_bytes"], 16)
        self.assertEqual(surface["executable_sections"][0]["fde_count"], 2)
        header = surface["eh_frame_hdr"]
        self.assertTrue(header["present"])
        self.assertEqual(header["table_encoding"], 0x3b)
        self.assertEqual(header["eh_frame_pointer_encoding"], 0x1b)
        self.assertEqual(header["header_fde_count"], 2)
        self.assertTrue(header["count_matches_fdes"])
        self.assertTrue(header["table_matches_fdes"])
        density = document["code_density"]
        self.assertEqual(density["executable_bytes"], 32)
        self.assertEqual(density["bytes_per_function"], 16)
        for opcode in ("bl", "blr", "br"):
            self.assertEqual(density["aarch64"][opcode + "_count"], 1)
            self.assertEqual(density["aarch64"][opcode + "_per_kib"], 32)
        self.assertIsNone(metrics.validate_metrics(document))

    def test_all_classes_endiannesses_and_pointer_forms(self):
        for bits in (32, 64):
            for endian in ("little", "big"):
                for pcrel in (False, True):
                    with self.subTest(bits=bits, endian=endian, pcrel=pcrel):
                        document = metrics.analyze_bytes(make_elf(bits=bits, endian=endian, pcrel=pcrel))
                        self.assertEqual(document["sample"]["elf_class"], bits)
                        self.assertEqual(document["sample"]["byte_order"], endian)
                        self.assertEqual(document["function_surface"]["fde_count"], 2)
                        # Big-endian ELF uses little-endian A64 instructions.
                        self.assertEqual(document["code_density"]["aarch64"]["bl_count"], 1)

    def test_import_families_strings_symbols(self):
        names = ("ptrace@LIBC", "__ptrace", "fork", "inotify_add_watch", "memfd_secret",
                 "arch_prctl", "pthread_kill", "fstatat64", "__lxstat64", "faccessat2", "status")
        document = metrics.analyze_bytes(make_elf(imports=names, defined_funcs=3))
        imports = document["imports"]
        self.assertEqual(imports["total_count"], len(names))
        self.assertEqual(imports["unique_count"], len(names))
        self.assertEqual(imports["by_family"]["ptrace"], 2)
        for family in metrics._FAMILIES[1:]:
            self.assertEqual(imports["by_family"][family], 1, family)
        self.assertEqual(document["symbols"], {"dynsym_defined_func_count": 3, "has_symtab": True})
        text = metrics._strings(b"abc\0business_literal\0std::bad_alloc\0libc.so\0_Unwind_Resume\0")
        self.assertEqual(text["total_count"], 4)
        self.assertEqual(text["excluded_runtime_count"], 3)
        self.assertEqual(text["business_plaintext_count"], 1)
        self.assertEqual(text["business_filter"], "heuristic")
        self.assertIn("heuristic", text["heuristic_description"])
        self.assertFalse(metrics.analyze_bytes(make_elf(symtab=False))["symbols"]["has_symtab"])

    def test_duplicate_imports_and_undefined_objects(self):
        data = make_elf(imports=("ptrace", "ptrace"))
        document = metrics.analyze_bytes(data)
        self.assertEqual(document["imports"]["total_count"], 2)
        self.assertEqual(document["imports"]["unique_count"], 1)
        # STT_OBJECT still denotes an imported symbol, not just STT_FUNC.
        changed = _replace_payload(data, ".dynsym", 24 + 4, b"\x11")
        self.assertEqual(metrics.analyze_bytes(changed)["imports"]["total_count"], 2)

    def test_runtime_string_filter_common_libc_and_std_typeinfo(self):
        excluded = (b"malloc", b"puts", b"strcmp", b"malloc@LIBC", b"puts@@GLIBC_2.2.5",
                    b"__memcpy", b"_ZTINSt3__112basic_stringIcEE",
                    b"_ZTVNSt3__112basic_stringIcEE", b"_ZTSNSt3__112basic_stringIcEE",
                    b"_ZTISt9exception", b"_ZTVSt9exception", b"_ZTSSt9exception")
        business = (b"malloc_request_failed", b"puts business message", b"my_strcmp",
                    b"_ZTIN8BusinessE", b"application_plaintext")
        data = b"\0".join(excluded + business) + b"\0"
        strings = metrics._strings(data)
        self.assertEqual(strings["total_count"], len(excluded) + len(business))
        self.assertEqual(strings["excluded_runtime_count"], len(excluded))
        self.assertEqual(strings["business_plaintext_count"], len(business))
        self.assertEqual(strings["business_filter"], "heuristic")
        self.assertIn("heuristic", strings["heuristic_description"])

    def test_missing_eh_frame_fallback_is_estimated(self):
        document = metrics.analyze_bytes(make_elf(with_eh_frame=False))
        surface = document["function_surface"]
        self.assertEqual(surface["fde_count"], 0)
        self.assertEqual(surface["method"], "linear_scan")
        self.assertEqual(surface["confidence"], "low")
        self.assertGreaterEqual(surface["function_count"], 2)
        self.assertFalse(surface["eh_frame_hdr"]["present"])

    def test_cie_only_and_empty_eh_frame_fallback(self):
        original = make_elf(with_hdr=False)
        elf, frame = _section(original, ".eh_frame")
        cie_size = int.from_bytes(elf.payload(frame)[:4], "little") + 4
        for size in (0, 4, cie_size):
            data = _section_field(original, ".eh_frame", "size", size)
            if size == 4:
                data = _replace_payload(data, ".eh_frame", 0, bytes(4))
            with self.subTest(size=size):
                document = metrics.analyze_bytes(data)
                self.assertEqual(document["function_surface"]["method"], "linear_scan")
                self.assertEqual(document["function_surface"]["confidence"], "low")

    def test_linear_scan_prologue_call_target_and_ret_boundaries(self):
        # A direct call to +12 adds a candidate without requiring a prologue.
        words = (0x94000003, 0xd503201f, 0xd65f03c0, 0xd503201f, 0xd65f03c0)
        text = b"".join(w.to_bytes(4, "little") for w in words)
        surface = metrics.analyze_bytes(make_elf(text=text, with_eh_frame=False))["function_surface"]
        self.assertEqual(surface["function_count"], 2)
        self.assertEqual(surface["median_function_size_bytes"], 10)

    def test_non_aarch64_counts_are_null_not_zero(self):
        for machine in (3, 40, 62, 243):
            with self.subTest(machine=machine):
                d = metrics.analyze_bytes(make_elf(machine=machine, with_eh_frame=False))
                self.assertEqual(d["function_surface"]["method"], "linear_scan")
                arm = d["code_density"]["aarch64"]
                self.assertFalse(arm["supported"])
                self.assertTrue(all(value is None for key, value in arm.items() if key != "supported"))

    def test_no_executable_bytes_has_no_invented_functions(self):
        data = _section_field(make_elf(with_eh_frame=False), ".text", "flags", 2)
        d = metrics.analyze_bytes(data)
        self.assertEqual(d["function_surface"]["function_count"], 0)
        self.assertIsNone(d["function_surface"]["median_function_size_bytes"])
        self.assertIsNone(d["code_density"]["bytes_per_function"])
        self.assertEqual(d["code_density"]["aarch64"]["bl_count"], 0)
        self.assertIsNone(d["code_density"]["aarch64"]["bl_per_kib"])

    def test_entropy_entire_file_tail_and_weighted_mean(self):
        data = bytes(4096) + bytes(range(256)) * 16 + bytes(range(256)) * 2
        e = metrics._entropy(data)
        self.assertEqual([w["size_bytes"] for w in e["windows"]], [4096, 4096, 512])
        self.assertEqual([w["shannon_bits_per_byte"] for w in e["windows"]], [0, 8, 8])
        self.assertEqual(e["high_entropy_bytes"], 4608)
        self.assertEqual(e["high_entropy_byte_fraction"], 4608 / len(data))
        self.assertEqual(e["mean_bits_per_byte"], 4608 * 8 / len(data))
        self.assertEqual(e["denominator"], "file_bytes")
        # 128 bins of p=1/256 plus 64 bins of p=1/128 give exactly 7.5.
        threshold = bytes(range(128)) * 16 + bytes(range(128, 192)) * 32
        threshold_entropy = metrics._entropy(threshold)
        self.assertEqual(threshold_entropy["windows"][0]["shannon_bits_per_byte"], 7.5)
        self.assertEqual(threshold_entropy["high_entropy_bytes"], 0)
        self.assertEqual(metrics._entropy(b"x")["windows"][0]["shannon_bits_per_byte"], 0)
        whole = make_elf() + bytes(4096) + bytes(range(256)) * 33
        d = metrics.analyze_bytes(whole)
        self.assertEqual(d["entropy"]["file_bytes"], len(whole))
        self.assertEqual(sum(w["size_bytes"] for w in d["entropy"]["windows"]), len(whole))

    def test_header_count_table_pointer_and_bounds_mismatch(self):
        data = make_elf()
        cases = {
            "count": _replace_payload(data, ".eh_frame_hdr", 8, struct.pack("<I", 1)),
            "table_start": _replace_payload(data, ".eh_frame_hdr", 12, struct.pack("<i", 0)),
            "table_fde": _replace_payload(data, ".eh_frame_hdr", 16, struct.pack("<i", 0)),
            "frame_pointer": _replace_payload(data, ".eh_frame_hdr", 4, bytes(4)),
            "version": _replace_payload(data, ".eh_frame_hdr", 0, b"\x02"),
            "encoding": _replace_payload(data, ".eh_frame_hdr", 3, b"\x07"),
            "truncated": _section_field(data, ".eh_frame_hdr", "size", 27),
        }
        for name, changed in cases.items():
            with self.subTest(name=name), self.assertRaises(metrics.ELFError):
                metrics.analyze_bytes(changed)

    def test_header_may_omit_count_and_lookup_table(self):
        for bits in (32, 64):
            for endian in ("little", "big"):
                with self.subTest(bits=bits, endian=endian):
                    data = bytearray(make_elf(bits=bits, endian=endian))
                    _, section = _section(bytes(data), ".eh_frame_hdr")
                    data[section["offset"] + 2:section["offset"] + 4] = b"\xff\xff"
                    data = bytearray(_section_field(bytes(data), ".eh_frame_hdr", "size", 8))
                    document = metrics.analyze_bytes(bytes(data))
                    metrics.validate_metrics(document)
                    header = document["function_surface"]["eh_frame_hdr"]
                    self.assertIsNone(header["header_fde_count"])
                    self.assertIsNone(header["table_entry_count"])
                    self.assertIsNone(header["count_matches_fdes"])
                    self.assertIsNone(header["table_matches_fdes"])

    def test_bad_fdes_never_fall_back(self):
        data = make_elf(with_hdr=False)
        elf, frame = _section(data, ".eh_frame")
        cie_size = int.from_bytes(elf.payload(frame)[:4], "little") + 4
        cases = {
            "huge_record": _replace_payload(data, ".eh_frame", cie_size, struct.pack("<I", 0xfffffffe)),
            "missing_cie": _replace_payload(data, ".eh_frame", cie_size + 4, struct.pack("<I", 1)),
            "short_fde": _replace_payload(data, ".eh_frame", cie_size, struct.pack("<I", 5)),
            "cie_version": _replace_payload(data, ".eh_frame", 8, b"\x02"),
            "cie_augmentation": _replace_payload(data, ".eh_frame", 10, b"Q"),
            "augmentation_bounds": _replace_payload(data, ".eh_frame", cie_size + 16, b"\x7f"),
            "trailing_nonzero": _replace_payload(data, ".eh_frame", frame["size"] - 1, b"\x01"),
        }
        for name, changed in cases.items():
            with self.subTest(name=name), self.assertRaises(metrics.ELFError):
                metrics.analyze_bytes(changed)

    def test_extended_section_counts_and_names(self):
        for bits in (32, 64):
            for endian in ("little", "big"):
                data = bytearray(make_elf(bits=bits, endian=endian))
                wide = bits == 64
                shoff = int.from_bytes(data[40:48] if wide else data[32:36], endian)
                count_at, names_at = (60, 62) if wide else (48, 50)
                count = int.from_bytes(data[count_at:count_at + 2], endian)
                names = int.from_bytes(data[names_at:names_at + 2], endian)
                data[count_at:count_at + 2] = bytes(2)
                data[names_at:names_at + 2] = b"\xff\xff"
                size_at, link_at = (32, 40) if wide else (20, 24)
                data[shoff + size_at:shoff + size_at + bits // 8] = count.to_bytes(bits // 8, endian)
                data[shoff + link_at:shoff + link_at + 4] = names.to_bytes(4, endian)
                with self.subTest(bits=bits, endian=endian):
                    self.assertEqual(metrics.analyze_bytes(bytes(data))["function_surface"]["fde_count"], 2)

    def test_malformed_elf_bounds_and_symbols(self):
        data = make_elf()
        cases = [b"", b"not ELF", data[:15], data[:63], data[:-1],
                 _section_field(data, ".text", "offset", len(data) + 1),
                 _section_field(data, ".text", "size", len(data)),
                 _section_field(data, ".dynsym", "entry_size", 0),
                 _section_field(data, ".dynsym", "link", 0xffff),
                 _section_field(data, ".dynstr", "type", 1),
                 _replace_payload(data, ".dynsym", 24, struct.pack("<I", 0xffffffff))]
        for index, changed in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(metrics.ELFError):
                metrics.analyze_bytes(changed)

    def test_zero_sections_is_cli_exit_one_for_all_formats(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.so"
            for bits in (32, 64):
                for endian in ("little", "big"):
                    data = bytearray(make_elf(bits=bits, endian=endian))
                    shoff_at, count_at, width = (40, 60, 8) if bits == 64 else (32, 48, 4)
                    data[shoff_at:shoff_at + width] = bytes(width)
                    data[count_at:count_at + 2] = bytes(2)
                    path.write_bytes(data)
                    result = subprocess.run([sys.executable, str(HERE / "gen_metrics.py"), str(path)],
                                            capture_output=True, text=True)
                    with self.subTest(bits=bits, endian=endian):
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertEqual(result.stdout, "")
                        self.assertIn("section header", result.stderr)

    def test_cli_output_validation_determinism_and_overwrite_protection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.so"
            output = Path(directory) / "new" / "metrics.json"
            data = make_elf()
            path.write_bytes(data)
            command = [sys.executable, str(HERE / "gen_metrics.py")]
            result = subprocess.run(command + ["--out", str(output), str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            raw = output.read_bytes()
            self.assertNotIn(b"\r\n", raw)
            document = json.loads(raw)
            self.assertEqual(document, metrics.analyze(path))
            self.assertEqual(document["sample"]["filename"], "sample.so")
            self.assertEqual(raw, (json.dumps(metrics.analyze(path), sort_keys=True, indent=2, allow_nan=False) + "\n").encode())
            result = subprocess.run(command + ["--validate", str(output)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run(command + ["--out", str(path), str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(path.read_bytes(), data)
            # A malformed input must not create an apparently valid JSON output.
            path.write_bytes(b"corrupt")
            missing = Path(directory) / "invalid.json"
            result = subprocess.run(command + ["--out", str(missing), str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(missing.exists())

    def test_schema_unknown_keywords_even_in_unvisited_branches(self):
        for schema in ({"type": "number", "format": "unknown"},
                       {"anyOf": [{"type": "number"}, {"not": {"const": 2}}]},
                       {"properties": {"unused": {"$ref": "#/anything"}}}):
            with self.subTest(schema=schema), self.assertRaisesRegex(ValueError, "unsupported schema keyword"):
                metrics.validate_schema(1, schema)

    def test_metrics_schema_and_semantic_rejections(self):
        good = metrics.analyze_bytes(make_elf())
        mutations = [
            lambda d: d.update(extra=1),
            lambda d: d["symbols"].update(extra=True),
            lambda d: d["function_surface"].update(fde_count=True),
            lambda d: d["code_density"].update(bytes_per_function=-1),
            lambda d: d["code_density"].update(bytes_per_function=math.inf),
            lambda d: d["code_density"]["aarch64"].update(bl_per_kib=math.nan),
            lambda d: d["function_surface"].update(method="linear_scan"),
            lambda d: d["entropy"].update(high_entropy_byte_fraction=1),
            lambda d: d["entropy"]["windows"][0].update(offset=1),
            lambda d: d["imports"].update(unique_count=0),
            lambda d: d["strings"].update(total_count=0),
            lambda d: d["function_surface"]["eh_frame_hdr"].update(count_matches_fdes=False),
        ]
        for index, mutate in enumerate(mutations):
            changed = copy.deepcopy(good)
            mutate(changed)
            with self.subTest(index=index), self.assertRaises(ValueError):
                metrics.validate_metrics(changed)

    def test_cli_rejects_nonfinite_and_duplicate_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            for content in ('{"schema_version": NaN}', '{"a":1,"a":2}', '{"value":1e999}'):
                path.write_text(content, encoding="utf-8")
                result = subprocess.run([sys.executable, str(HERE / "gen_metrics.py"), "--validate", str(path)],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)

    def test_schema_has_no_runtime_third_party_imports(self):
        schema = json.loads((HERE / "metrics.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertIsNone(metrics.validate_schema(metrics.analyze_bytes(make_elf()), schema))


if __name__ == "__main__":
    unittest.main()
