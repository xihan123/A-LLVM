#!/usr/bin/env python3
"""Deterministic, standard-library-only ELF metrics (single sample, schema v1).

API: analyze(path), analyze_bytes(data, filename='<bytes>') -> dict.
validate_metrics(document) and validate_schema(document, schema) return None or
raise ValueError. ELFError is a ValueError. The schema validator deliberately
implements only the keywords used by metrics.schema.json, NOT general JSON
Schema; unknown keywords are rejected, including in unvisited alternatives.

Core numeric paths (CI may compare these):
  function_surface.{fde_count,function_count,median_function_size_bytes}
  code_density.{executable_bytes,function_count,bytes_per_function}
  code_density.aarch64.{bl_count,blr_count,br_count,*_per_kib}
  entropy.{high_entropy_bytes,high_entropy_byte_fraction}
  imports.{total_count,unique_count,by_family.<family>}
  strings.{total_count,business_plaintext_count,excluded_runtime_count}
  symbols.{dynsym_defined_func_count,has_symtab}

FDEs are unwind coverage, not a proof of source-function boundaries. Missing or
empty .eh_frame uses method=linear_scan/confidence=low. AArch64 estimates use
instruction-aligned prologues, direct call targets, and boundaries after RET or
unconditional B; other architectures only estimate executable-section starts.
No external tools or disassembler are invoked. Authenticated branch variants
are not included in the exact BL/BLR/BR opcode counters.

Entropy windows cover the ENTIRE file, including the final partial window;
the high-entropy byte fraction has file size as its denominator. Strings are
ASCII runs in file bytes, not semantic literals. The runtime exclusion filter
is explicitly heuristic and cannot identify all libc/libc++/unwind content.
"""

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import struct
import sys


class ELFError(ValueError):
    """Invalid, truncated, or unsupported ELF metadata (never a fallback)."""


def _require(condition, message):
    if not condition:
        raise ELFError(message)


def _bounded(data, offset, size, label):
    _require(0 <= offset <= len(data) and 0 <= size <= len(data) - offset,
             "%s: file/record bounds exceeded" % label)
    return data[offset:offset + size]


class _Cursor:
    def __init__(self, data, endian, address=0, position=0, end=None):
        self.data = data
        self.endian = endian
        self.address = address
        self.pos = position
        self.end = len(data) if end is None else end
        _require(0 <= position <= self.end <= len(data), "invalid cursor bounds")

    def read(self, size):
        _require(size >= 0 and size <= self.end - self.pos, "truncated ELF record")
        result = self.data[self.pos:self.pos + size]
        self.pos += size
        return result

    def integer(self, size, signed=False):
        return int.from_bytes(self.read(size), self.endian, signed=signed)

    def leb(self, signed=False):
        value = 0
        for index in range(10):
            byte = self.integer(1)
            value |= (byte & 0x7f) << (7 * index)
            if not byte & 0x80:
                if signed and byte & 0x40:
                    value -= 1 << (7 * (index + 1))
                _require(-(1 << 63) <= value < (1 << 64), "LEB128 overflow")
                return value
        raise ELFError("unterminated/oversized LEB128")

    def cstring(self):
        end = self.data.find(b"\0", self.pos, self.end)
        _require(end >= 0, "unterminated ELF string")
        result = self.data[self.pos:end]
        self.pos = end + 1
        return result


class _ELF:
    def __init__(self, data):
        _require(isinstance(data, (bytes, bytearray)), "ELF input must be bytes")
        self.data = bytes(data)
        ident = _bounded(self.data, 0, 16, "ELF identification")
        _require(ident[:4] == b"\x7fELF", "not an ELF file")
        _require(ident[4] in (1, 2) and ident[5] in (1, 2) and ident[6] == 1,
                 "unsupported ELF class, byte order, or version")
        self.bits = 32 if ident[4] == 1 else 64
        self.width = self.bits // 8
        self.endian = "little" if ident[5] == 1 else "big"
        self.prefix = "<" if self.endian == "little" else ">"
        fmt = "HHIIIIIHHHHHH" if self.bits == 32 else "HHIQQQIHHHHHH"
        header = struct.unpack(self.prefix + fmt,
                               _bounded(self.data, 16, struct.calcsize(fmt), "ELF header"))
        (_, self.machine, version, _, phoff, shoff, _, ehsize, phentsize,
         phnum, shentsize, shnum, shstrndx) = header
        _require(version == 1 and ehsize >= 16 + struct.calcsize(fmt), "bad ELF header")
        _bounded(self.data, 0, ehsize, "ELF header size")
        _require(shoff != 0, "ELF section header table is absent (e_shoff=0)")
        shfmt = "IIIIIIIIII" if self.bits == 32 else "IIQQQQIIQQ"
        shsize = struct.calcsize(shfmt)
        _require(shentsize >= shsize, "invalid ELF section header entry size")

        def section_header(index):
            values = struct.unpack(self.prefix + shfmt, _bounded(
                self.data, shoff + index * shentsize, shsize, "section header"))
            keys = ("name_offset", "type", "flags", "address", "offset", "size",
                    "link", "info", "alignment", "entry_size")
            return dict(zip(keys, values))

        zero = section_header(0)
        _require(zero["type"] == 0, "section zero must be SHT_NULL")
        if shnum == 0:
            shnum = zero["size"]
        _require(shnum > 0, "ELF section header table has zero sections")
        _bounded(self.data, shoff, shnum * shentsize, "section header table")
        if shstrndx == 0xffff:
            shstrndx = zero["link"]
        _require(shstrndx < shnum, "section-name table index out of bounds")
        self.sections = []
        for index in range(shnum):
            section = section_header(index)
            section["index"] = index
            if index and section["type"] != 8:  # SHT_NOBITS has no file payload.
                _bounded(self.data, section["offset"], section["size"], "section payload")
            self.sections.append(section)
        names = b""
        if shstrndx:
            name_section = self.sections[shstrndx]
            _require(name_section["type"] == 3, "section names must use SHT_STRTAB")
            names = self.payload(name_section)
        for section in self.sections:
            section["name"] = (self.string(names, section["name_offset"])
                               if names else "")
        self.executable = [s for s in self.sections if s["flags"] & 4 and s["size"]]
        _require(all(s["type"] != 8 for s in self.executable),
                 "executable NOBITS section cannot be instruction-scanned")
        self.text_base = min((s["address"] for s in self.executable), default=None)
        # Program tables are not needed for section metrics, but corrupt declared
        # file ranges must not slip through merely because we do not use them.
        if phnum == 0xffff:
            phnum = zero["info"]
        if phnum:
            phsize = 32 if self.bits == 32 else 56
            _require(phoff != 0 and phentsize >= phsize, "invalid program header table")
            _bounded(self.data, phoff, phnum * phentsize, "program header table")
            for index in range(phnum):
                raw = _bounded(self.data, phoff + index * phentsize, phsize, "program header")
                values = struct.unpack(self.prefix + ("IIIIIIII" if self.bits == 32
                                                     else "IIQQQQQQ"), raw)
                offset, size = (values[1], values[4]) if self.bits == 32 else (values[2], values[5])
                _bounded(self.data, offset, size, "program payload")

    @staticmethod
    def string(data, offset):
        _require(0 <= offset < len(data), "string table offset out of bounds")
        end = data.find(b"\0", offset)
        _require(end >= 0, "unterminated string table entry")
        return data[offset:end].decode("utf-8", errors="replace")

    def payload(self, section):
        return _bounded(self.data, section["offset"], section["size"], section.get("name", "section"))

    def named(self, name):
        matches = [s for s in self.sections if s["name"] == name]
        _require(len(matches) <= 1, "duplicate %s sections" % name)
        return matches[0] if matches else None

    def dereference(self, address, width):
        for section in self.sections[1:]:
            offset = address - section["address"]
            if section["flags"] & 2 and section["type"] != 8 and 0 <= offset <= section["size"] - width:
                return int.from_bytes(self.payload(section)[offset:offset + width], self.endian)
        raise ELFError("encoded indirect pointer is outside file-backed allocated sections")

    def pointer(self, cursor, encoding, width=None, data_base=None, function_base=None,
                resolve_indirect=True):
        _require(encoding != 0xff, "unexpected DW_EH_PE_omit")
        width = self.width if width is None else width
        application = encoding & 0x70
        if application == 0x50:  # DW_EH_PE_aligned
            cursor.read((-(cursor.address + cursor.pos)) % width)
            application = 0
        field_address = cursor.address + cursor.pos
        form = encoding & 0x0f
        if form in (0, 8):
            value = cursor.integer(width, signed=form == 8)
        elif form == 1:
            value = cursor.leb()
        elif form in (2, 3, 4):
            value = cursor.integer({2: 2, 3: 4, 4: 8}[form])
        elif form == 9:
            value = cursor.leb(signed=True)
        elif form in (0xa, 0xb, 0xc):
            value = cursor.integer({0xa: 2, 0xb: 4, 0xc: 8}[form], signed=True)
        else:
            raise ELFError("unsupported DW_EH_PE format 0x%02x" % encoding)
        if application:
            bases = {0x10: field_address, 0x20: self.text_base,
                     0x30: data_base, 0x40: function_base}
            _require(application in bases and bases[application] is not None,
                     "unsupported DW_EH_PE relative base 0x%02x" % encoding)
            value += bases[application]
        if encoding & 0x80 and resolve_indirect:
            value = self.dereference(value, width)
        return value


def _read_cie(elf, cursor):
    version = cursor.integer(1)
    _require(version in (1, 3, 4), "unsupported CIE version")
    augmentation = cursor.cstring()
    width = elf.width
    if version == 4:
        width = cursor.integer(1)
        _require(width in (4, 8) and cursor.integer(1) == 0, "unsupported CIE address/segment size")
    if augmentation == b"eh":
        cursor.integer(width)
    _require(cursor.leb() > 0, "zero CIE code alignment")
    cursor.leb(signed=True)  # data alignment
    cursor.integer(1) if version == 1 else cursor.leb()  # return-address register
    encoding = 0
    lsda_encoding = 0xff
    has_z = augmentation.startswith(b"z")
    if has_z:
        size = cursor.leb()
        aug_end = cursor.pos + size
        _require(aug_end <= cursor.end, "CIE augmentation exceeds record bounds")
        aug = _Cursor(cursor.data, cursor.endian, cursor.address, cursor.pos, aug_end)
        for byte in augmentation[1:]:
            if byte == ord("R"):
                encoding = aug.integer(1)
                _require(encoding != 0xff, "CIE omits FDE addresses")
            elif byte == ord("L"):
                lsda_encoding = aug.integer(1)
            elif byte == ord("P"):
                personality_encoding = aug.integer(1)
                elf.pointer(aug, personality_encoding, width, resolve_indirect=False)
            elif byte == ord("G"):
                # GNU's G augmentation is a marker and carries no payload.
                pass
            elif byte not in (ord("S"), ord("B")):
                raise ELFError("unsupported CIE augmentation %r" % augmentation)
        _require(aug.pos == aug_end, "CIE augmentation length mismatch")
        cursor.pos = aug_end
    else:
        _require(augmentation in (b"", b"eh"), "unsupported unbounded CIE augmentation")
    return {"encoding": encoding, "width": width, "has_z": has_z,
            "lsda_encoding": lsda_encoding}


def _read_fdes(elf):
    section = elf.named(".eh_frame")
    if section is None:
        return [], None
    data = elf.payload(section)
    cursor = _Cursor(data, elf.endian, section["address"])
    cies = {}
    fdes = []
    while cursor.pos < cursor.end:
        record_offset = cursor.pos
        length = cursor.integer(4)
        if length == 0:
            _require(not any(data[cursor.pos:]), "nonzero bytes after .eh_frame terminator")
            break
        if length == 0xffffffff:
            length = cursor.integer(8)
        id_width = 4  # Extended length widens only the length field.
        end = cursor.pos + length
        _require(length >= id_width and end <= cursor.end, "bad .eh_frame record length")
        record = _Cursor(data, elf.endian, section["address"], cursor.pos, end)
        id_position = record.pos
        cie_pointer = record.integer(id_width)
        if cie_pointer == 0:
            cies[record_offset] = _read_cie(elf, record)
        else:
            cie = cies.get(id_position - cie_pointer)
            _require(cie is not None, "FDE references a missing or forward CIE")
            start = elf.pointer(record, cie["encoding"], cie["width"])
            size = elf.pointer(record, cie["encoding"] & 0x0f, cie["width"])
            _require(0 <= start < (1 << elf.bits) and 0 <= size < (1 << elf.bits)
                     and start + size <= (1 << elf.bits), "invalid FDE address range")
            if size == 0:
                # A zero-length FDE is a legal tombstone. It is not a
                # function range and is omitted from coverage statistics.
                cursor.pos = end
                continue
            frame_end = start + size
            _require(any(section["address"] <= start
                         and frame_end <= section["address"] + section["size"]
                         for section in elf.executable),
                     "FDE range is outside executable section coverage")
            if cie["has_z"]:
                aug_size = record.leb()
                aug_end = record.pos + aug_size
                _require(aug_end <= record.end, "FDE augmentation exceeds record bounds")
                aug = _Cursor(data, elf.endian, section["address"], record.pos, aug_end)
                if cie["lsda_encoding"] != 0xff:
                    elf.pointer(aug, cie["lsda_encoding"], cie["width"],
                                function_base=start, resolve_indirect=False)
                _require(not any(data[aug.pos:aug_end]), "unexpected FDE augmentation bytes")
                record.pos = aug_end
            fdes.append({"address": section["address"] + record_offset,
                         "start": start, "size": size})
        cursor.pos = end
    return fdes, section


_HDR_FIELDS = ("version", "eh_frame_pointer_encoding", "fde_count_encoding", "table_encoding",
               "eh_frame_address", "header_fde_count", "table_entry_count",
               "count_matches_fdes", "table_matches_fdes")


def _read_frame_header(elf, frame, fdes):
    section = elf.named(".eh_frame_hdr")
    result = {"present": section is not None, **dict.fromkeys(_HDR_FIELDS)}
    if section is None:
        return result
    cursor = _Cursor(elf.payload(section), elf.endian, section["address"])
    version, ptr_enc, count_enc, table_enc = (cursor.integer(1) for _ in range(4))
    _require(version == 1, "unsupported .eh_frame_hdr version")
    _require(frame is not None, ".eh_frame_hdr exists without .eh_frame")
    frame_address = elf.pointer(cursor, ptr_enc, data_base=section["address"])
    _require(frame_address == frame["address"], ".eh_frame_hdr pointer does not match .eh_frame")
    if count_enc == 0xff:
        _require(table_enc == 0xff and not any(cursor.data[cursor.pos:]),
                 ".eh_frame_hdr omitted count must also omit its lookup table")
        result.update(zip(_HDR_FIELDS, (version, ptr_enc, count_enc, table_enc, frame_address,
                                       None, None, None, None)))
        return result
    _require(count_enc & 0xf0 == 0, "FDE count encoding must be an absolute scalar")
    count = elf.pointer(cursor, count_enc)
    _require(count == len(fdes), ".eh_frame_hdr FDE count mismatch")
    _require(count >= 0 and count <= (cursor.end - cursor.pos) // 2,
             ".eh_frame_hdr count exceeds table bounds")
    entries = []
    if table_enc == 0xff:
        _require(count == 0, ".eh_frame_hdr omits a nonempty lookup table")
    else:
        for _ in range(count):
            start = elf.pointer(cursor, table_enc, data_base=section["address"])
            address = elf.pointer(cursor, table_enc, data_base=section["address"])
            entries.append((start, address))
    _require(entries == sorted(entries), ".eh_frame_hdr lookup table is not sorted")
    expected = sorted((fde["start"], fde["address"]) for fde in fdes)
    _require(entries == expected, ".eh_frame_hdr table does not match FDE addresses/starts")
    _require(not any(cursor.data[cursor.pos:]), "nonzero trailing .eh_frame_hdr data")
    result.update(zip(_HDR_FIELDS, (version, ptr_enc, count_enc, table_enc, frame_address,
                                   count, len(entries), True, True)))
    return result


def _aarch64_words(elf, section):
    data = elf.payload(section)
    # Instructions in AArch64 ELF are always stored little-endian, even when
    # ELF data structures use BE8. Ignore incomplete/alignment padding bytes.
    offset = (-section["address"]) % 4
    for pos in range(offset, len(data) - 3, 4):
        yield section["address"] + pos, int.from_bytes(data[pos:pos + 4], "little")


def _linear_ranges(elf):
    ranges = []
    for section in elf.executable:
        start, end = section["address"], section["address"] + section["size"]
        candidates = {start}
        if elf.machine == 183:
            for address, word in _aarch64_words(elf, section):
                # STP x29,x30,[sp,...] (signed offset or pre-index); PACIASP/
                # PACIBSP and BTI c/jc are additional possible function starts.
                if (word & 0xffc07fff in (0xa9807bfd, 0xa9007bfd)
                        or word in (0xd503233f, 0xd503237f, 0xd503245f, 0xd50324df)):
                    candidates.add(address)
                if word & 0xfc000000 == 0x94000000:  # direct BL target
                    immediate = word & 0x03ffffff
                    if immediate & 0x02000000:
                        immediate -= 1 << 26
                    target = address + immediate * 4
                    if start <= target < end and target % 4 == 0:
                        candidates.add(target)
                if (word & 0xfffffc1f == 0xd65f0000
                        or word & 0xfc000000 == 0x14000000):
                    if address + 4 < end:
                        candidates.add(address + 4)
            # Adjacent BTI/PAC/frame-setup instructions are one candidate
            # prologue. Do not merge genuine direct-call targets or RET edges.
            words = dict(_aarch64_words(elf, section))
            for address in sorted(candidates, reverse=True):
                previous = words.get(address - 4)
                if (address - 4 in candidates
                        and previous in (0xd503233f, 0xd503237f, 0xd503245f, 0xd50324df)
                        and (words.get(address, 0) & 0xffc07fff in (0xa9807bfd, 0xa9007bfd)
                             or words.get(address) in (0xd503233f, 0xd503237f))):
                    candidates.discard(address)
        boundaries = sorted(candidates) + [end]
        ranges.extend((boundaries[i], boundaries[i + 1] - boundaries[i])
                      for i in range(len(boundaries) - 1))
    return ranges


def _surface_and_density(elf):
    fdes, frame = _read_fdes(elf)
    header = _read_frame_header(elf, frame, fdes)
    ranges = sorted(set((fde["start"], fde["size"]) for fde in fdes)) if fdes else _linear_ranges(elf)
    distribution = []
    for section in elf.executable:
        start, end = section["address"], section["address"] + section["size"]
        distribution.append({"name": section["name"], "address": start,
                             "size_bytes": section["size"],
                             "fde_count": sum(start <= fde["start"] < end for fde in fdes),
                             "function_count": sum(start <= address < end for address, _ in ranges)})
    surface = {"method": "eh_frame" if fdes else "linear_scan",
               "confidence": "high" if fdes else "low", "fde_count": len(fdes),
               "function_count": len(ranges),
               "median_function_size_bytes": statistics.median([size for _, size in ranges]) if ranges else None,
               "executable_sections": distribution, "eh_frame_hdr": header}
    executable_bytes = sum(s["size"] for s in elf.executable)
    counts = dict.fromkeys(("bl", "blr", "br"), 0)
    if elf.machine == 183:
        for section in elf.executable:
            for _, word in _aarch64_words(elf, section):
                if word & 0xfc000000 == 0x94000000:
                    counts["bl"] += 1
                elif word & 0xfffffc1f == 0xd63f0000:
                    counts["blr"] += 1
                elif word & 0xfffffc1f == 0xd61f0000:
                    counts["br"] += 1
    instructions = {"supported": elf.machine == 183}
    for name, count in counts.items():
        instructions[name + "_count"] = count if instructions["supported"] else None
        instructions[name + "_per_kib"] = (count * 1024 / executable_bytes
                                           if instructions["supported"] and executable_bytes else None)
    density = {"executable_bytes": executable_bytes, "function_count": len(ranges),
               "bytes_per_function": executable_bytes / len(ranges) if ranges else None,
               "aarch64": instructions}
    return surface, density


def _entropy(data):
    windows = []
    high_bytes = 0
    weighted_sum = 0.0
    for offset in range(0, len(data), 4096):
        window = data[offset:offset + 4096]
        size = len(window)
        value = -sum((count / size) * math.log2(count / size)
                     for count in Counter(window).values())
        # Normalize negative zero to a conventional JSON numeric value.
        value = min(8.0, max(0.0, value))
        windows.append({"offset": offset, "size_bytes": size, "shannon_bits_per_byte": value})
        weighted_sum += value * size
        if value > 7.5:
            high_bytes += size
    return {"window_size_bytes": 4096, "high_entropy_threshold": 7.5,
            "denominator": "file_bytes", "file_bytes": len(data), "window_count": len(windows),
            "mean_bits_per_byte": weighted_sum / len(data) if data else 0.0,
            "max_bits_per_byte": max((w["shannon_bits_per_byte"] for w in windows), default=0.0),
            "high_entropy_bytes": high_bytes,
            "high_entropy_byte_fraction": high_bytes / len(data) if data else 0.0,
            "windows": windows}


_FAMILIES = ("ptrace", "fork", "inotify", "memfd", "prctl", "kill", "stat", "lstat", "access")
_IMPORT_PATTERNS = {
    "ptrace": r"ptrace(?:64)?", "fork": r"(?:fork|vfork|_Fork)",
    "inotify": r"inotify(?:_.*)?", "memfd": r"memfd(?:_.*)?",
    "prctl": r"(?:prctl|arch_prctl)", "kill": r"(?:kill|killpg|tkill|tgkill|pthread_kill)",
    "stat": r"(?:(?:fstatat|fstat|stat)(?:64)?|statx|__xstat(?:64)?|__fxstat(?:at)?(?:64)?)(?:_chk)?",
    "lstat": r"(?:lstat(?:64)?|__lxstat(?:64)?)(?:_chk)?",
    "access": r"(?:access|euidaccess|eaccess|faccessat2?)(?:_chk)?",
}


def _symbols(elf):
    names = []
    defined_functions = 0
    for section in elf.sections:
        if section["type"] != 11:  # SHT_DYNSYM
            continue
        entry_size = section["entry_size"]
        expected_size = 16 if elf.bits == 32 else 24
        _require(entry_size >= expected_size and section["size"] % entry_size == 0,
                 "invalid dynamic symbol entry size")
        _require(0 < section["link"] < len(elf.sections), "dynamic symbol string-table link out of bounds")
        strings = elf.sections[section["link"]]
        _require(strings["type"] == 3, "dynamic symbols must link to SHT_STRTAB")
        string_data = elf.payload(strings)
        data = elf.payload(section)
        extended = [s for s in elf.sections if s["type"] == 18 and s["link"] == section["index"]]
        _require(len(extended) <= 1, "duplicate extended symbol index tables")
        extended_data = elf.payload(extended[0]) if extended else None
        if extended_data is not None:
            _require(len(extended_data) == (len(data) // entry_size) * 4,
                     "extended symbol index table size mismatch")
        for index, offset in enumerate(range(0, len(data), entry_size)):
            raw = data[offset:offset + expected_size]
            if elf.bits == 32:
                name_offset, _, _, info, _, shndx = struct.unpack(elf.prefix + "IIIBBH", raw)
            else:
                name_offset, info, _, shndx, _, _ = struct.unpack(elf.prefix + "IBBHQQ", raw)
            if shndx == 0xffff:
                _require(extended_data is not None, "missing extended symbol section index")
                shndx = int.from_bytes(extended_data[index * 4:index * 4 + 4], elf.endian)
                _require(shndx < len(elf.sections), "extended symbol section index out of bounds")
            elif shndx < 0xff00:
                _require(shndx < len(elf.sections), "symbol section index out of bounds")
            name = elf.string(string_data, name_offset)
            if shndx == 0 and name and info >> 4 in (1, 2, 10):
                names.append(name)
            if shndx != 0 and info & 0xf == 2:
                defined_functions += 1
    families = dict.fromkeys(_FAMILIES, 0)
    for name in names:
        base = name.split("@", 1)[0]
        # Bionic/glibc private aliases may prepend '__' to public calls.
        variants = (base, base[2:]) if base.startswith("__") else (base,)
        for family, pattern in _IMPORT_PATTERNS.items():
            if any(re.fullmatch(pattern, candidate) for candidate in variants):
                families[family] += 1
    imports = {"total_count": len(names), "unique_count": len(set(names)),
               "names": sorted(set(names)), "by_family": families}
    symbols = {"dynsym_defined_func_count": defined_functions,
               "has_symtab": any(s["type"] == 2 for s in elf.sections)}
    return imports, symbols


_RUNTIME_STRING = re.compile(
    rb"(?:lib(?:c(?:\+\+)?|unwind|gcc_s|m|dl|pthread)(?:[._+-]|$)|"
    rb"(?:^|[^A-Za-z])(?:std::|__cxxabiv1|__cxa_|__gxx_|_Unwind_|unwind|libc\+\+|libc\.so)|"
    rb"^_Z(?:N(?:K)?St|St|T[ISV]N?St)|^GLIBC(?:XX)?_|^CXXABI_|"
    rb"^(?:__)?(?:malloc|calloc|realloc|free|aligned_alloc|posix_memalign|"
    rb"puts|putchar|printf|fprintf|sprintf|snprintf|vprintf|vfprintf|vsprintf|vsnprintf|"
    rb"strcmp|strncmp|strcpy|strncpy|strcat|strncat|strlen|strnlen|strchr|strrchr|strstr|strdup|"
    rb"memcpy|memmove|memset|memcmp|memchr|abort|exit|atexit|fopen|fclose|fread|fwrite|"
    rb"open|close|read|write)(?:@@?[A-Za-z0-9_.+-]+)?$|"
    rb"^__libc_|^__aeabi_|^/[^\x00]*[\\/](?:libcxx|libcxxabi|libunwind)[\\/])",
    re.IGNORECASE)


def _strings(data):
    total = excluded = 0
    for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
        total += 1
        if _RUNTIME_STRING.search(match.group()):
            excluded += 1
    return {"minimum_length": 4, "total_count": total,
            "business_plaintext_count": total - excluded, "excluded_runtime_count": excluded,
            "business_filter": "heuristic",
            "heuristic_description": "ASCII printable file runs >=4 bytes; exclude recognizable "
                                     "libc/libc++/ABI/unwind names (including exact common libc "
                                     "symbols), diagnostics and source paths "
                                     "by regex; remaining runs are only a business-plaintext heuristic, "
                                     "not attributed application literals."}


def analyze_bytes(data, filename="<bytes>"):
    """Analyze ELF bytes; malformed metadata raises ELFError, not fallback."""
    elf = _ELF(data)
    surface, density = _surface_and_density(elf)
    imports, symbols = _symbols(elf)
    document = {"schema_version": 1,
                "sample": {"filename": str(filename), "sha256": hashlib.sha256(elf.data).hexdigest(),
                           "size_bytes": len(elf.data), "elf_class": elf.bits,
                           "byte_order": elf.endian, "machine": elf.machine,
                           "architecture": "aarch64" if elf.machine == 183 else "other"},
                "function_surface": surface, "code_density": density,
                "entropy": _entropy(elf.data), "imports": imports, "strings": _strings(elf.data),
                "symbols": symbols}
    validate_metrics(document)
    return document


def analyze(path):
    """Analyze a file, recording only its basename for location-independent JSON."""
    path = Path(path)
    return analyze_bytes(path.read_bytes(), filename=path.name)


_SCHEMA_KEYWORDS = frozenset(("$schema", "$id", "title", "description", "type", "const",
                              "enum", "properties", "required", "additionalProperties",
                              "items", "minimum", "maximum", "minItems", "maxItems",
                              "minLength", "maxLength", "pattern", "anyOf"))


def validate_schema(document, schema):
    """Validate this project's schema subset, rejecting ALL unknown keywords.

    This is intentionally not a general-purpose Draft 2020-12 implementation.
    Supported: type, const, enum, properties/required/additionalProperties=false,
    items, numeric/length/item bounds, pattern, anyOf, and annotation keywords.
    """
    def check_schema(node):
        if not isinstance(node, dict):
            raise ValueError("schema nodes must be objects (boolean schemas unsupported)")
        unknown = set(node) - _SCHEMA_KEYWORDS
        if unknown:
            raise ValueError("unsupported schema keyword(s): %s" % ", ".join(sorted(unknown)))
        for key in ("minimum", "maximum"):
            if key in node and (type(node[key]) not in (int, float) or not math.isfinite(node[key])):
                raise ValueError("invalid schema numeric bound")
        for key in ("minItems", "maxItems", "minLength", "maxLength"):
            if key in node and (type(node[key]) is not int or node[key] < 0):
                raise ValueError("invalid schema size bound")
        if "type" in node and node["type"] not in ("object", "array", "string", "integer", "number", "boolean", "null"):
            raise ValueError("unsupported schema type")
        if "additionalProperties" in node and node["additionalProperties"] is not False:
            raise ValueError("only additionalProperties=false is supported")
        if "pattern" in node:
            try:
                re.compile(node["pattern"])
            except (re.error, TypeError) as exc:
                raise ValueError("invalid schema pattern") from exc
        if "properties" in node:
            if not isinstance(node["properties"], dict):
                raise ValueError("schema properties must be an object")
            for child in node["properties"].values():
                check_schema(child)
        if "required" in node and (not isinstance(node["required"], list)
                                   or not all(isinstance(s, str) for s in node["required"])):
            raise ValueError("schema required must be a list of strings")
        if "items" in node:
            check_schema(node["items"])
        if "enum" in node and (not isinstance(node["enum"], list) or not node["enum"]):
            raise ValueError("schema enum must be a nonempty array")
        if "anyOf" in node:
            if not isinstance(node["anyOf"], list) or not node["anyOf"]:
                raise ValueError("schema anyOf must be a nonempty array")
            for child in node["anyOf"]:
                check_schema(child)

    def finite_tree(value, path):
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(path + ": nonfinite JSON number")
        if isinstance(value, dict):
            if not all(isinstance(key, str) for key in value):
                raise ValueError(path + ": JSON object keys must be strings")
            for key, child in value.items():
                finite_tree(child, path + "." + key)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                finite_tree(child, "%s[%d]" % (path, index))
        elif value is not None and type(value) not in (str, int, float, bool):
            raise ValueError(path + ": not a JSON value")

    def matches_type(value, name):
        return {"object": isinstance(value, dict), "array": isinstance(value, list),
                "string": isinstance(value, str),
                "integer": (type(value) is int or (type(value) is float and value.is_integer())),
                "number": type(value) in (int, float), "boolean": type(value) is bool,
                "null": value is None}[name]

    def equal(left, right):
        # JSON Schema numbers share a value domain, but booleans do not.
        if isinstance(left, bool) != isinstance(right, bool):
            return False
        return left == right

    def visit(value, node, path):
        if "anyOf" in node:
            for child in node["anyOf"]:
                try:
                    visit(value, child, path)
                    break
                except ValueError:
                    pass
            else:
                raise ValueError(path + ": no anyOf alternative matches")
        if "type" in node and not matches_type(value, node["type"]):
            raise ValueError(path + ": expected " + node["type"])
        if "const" in node and not equal(value, node["const"]):
            raise ValueError(path + ": const mismatch")
        if "enum" in node and not any(equal(value, choice) for choice in node["enum"]):
            raise ValueError(path + ": enum mismatch")
        if isinstance(value, dict):
            properties = node.get("properties", {})
            if set(node.get("required", [])) - set(value):
                raise ValueError(path + ": missing required properties")
            if node.get("additionalProperties") is False and set(value) - set(properties):
                raise ValueError(path + ": additional properties forbidden")
            for key in set(value) & set(properties):
                visit(value[key], properties[key], path + "." + key)
        if isinstance(value, list):
            if len(value) < node.get("minItems", 0) or len(value) > node.get("maxItems", math.inf):
                raise ValueError(path + ": invalid array length")
            for index, child in enumerate(value):
                if "items" in node:
                    visit(child, node["items"], "%s[%d]" % (path, index))
        if isinstance(value, str):
            if len(value) < node.get("minLength", 0) or len(value) > node.get("maxLength", math.inf):
                raise ValueError(path + ": invalid string length")
            if "pattern" in node and re.search(node["pattern"], value) is None:
                raise ValueError(path + ": pattern mismatch")
        if type(value) in (int, float):
            if value < node.get("minimum", -math.inf) or value > node.get("maximum", math.inf):
                raise ValueError(path + ": numeric value out of bounds")

    check_schema(schema)
    finite_tree(document, "$")
    visit(document, schema, "$")


def validate_metrics(document):
    """Validate output shape and relationships; raise ValueError on any failure."""
    schema = json.loads(Path(__file__).with_name("metrics.schema.json").read_text(encoding="utf-8"))
    validate_schema(document, schema)

    def require(condition, message):
        if not condition:
            raise ValueError("metrics consistency: " + message)

    sample = document["sample"]
    surface = document["function_surface"]
    density = document["code_density"]
    entropy = document["entropy"]
    imports = document["imports"]
    strings = document["strings"]
    require((sample["machine"] == 183) == (sample["architecture"] == "aarch64"), "architecture")
    require((surface["fde_count"] > 0) == (surface["method"] == "eh_frame"), "FDE method")
    require(surface["confidence"] == ("high" if surface["fde_count"] else "low"), "confidence")
    require(surface["function_count"] == density["function_count"], "function counts")
    require((surface["median_function_size_bytes"] is None) == (surface["function_count"] == 0), "median")
    require(density["executable_bytes"] == sum(s["size_bytes"] for s in surface["executable_sections"]), "executable sizes")
    expected = density["executable_bytes"] / surface["function_count"] if surface["function_count"] else None
    require(density["bytes_per_function"] == expected, "bytes per function")
    header = surface["eh_frame_hdr"]
    if header["present"]:
        require(all(header[key] is not None for key in _HDR_FIELDS[:5]), "incomplete frame header")
        if header["header_fde_count"] is None:
            require(header["fde_count_encoding"] == 0xff
                    and header["table_entry_count"] is None
                    and header["count_matches_fdes"] is None
                    and header["table_matches_fdes"] is None,
                    "invalid omitted frame-header count state")
        else:
            require(header["table_entry_count"] is not None,
                    "incomplete frame-header table state")
            require(header["header_fde_count"] == header["table_entry_count"] == surface["fde_count"], "header counts")
            require(header["count_matches_fdes"] is True and header["table_matches_fdes"] is True, "header cross-check")
    else:
        require(all(header[key] is None for key in _HDR_FIELDS), "absent frame header fields")
    arm = density["aarch64"]
    require(arm["supported"] == (sample["architecture"] == "aarch64"), "branch support")
    for opcode in ("bl", "blr", "br"):
        count, rate = arm[opcode + "_count"], arm[opcode + "_per_kib"]
        if arm["supported"]:
            require(count is not None, "missing branch count")
            expected = count * 1024 / density["executable_bytes"] if density["executable_bytes"] else None
            require(rate == expected, "branch density")
        else:
            require(count is None and rate is None, "unsupported branch counts must be null")
    require(entropy["file_bytes"] == sample["size_bytes"], "entropy denominator")
    windows = entropy["windows"]
    require(len(windows) == entropy["window_count"] == (sample["size_bytes"] + 4095) // 4096, "entropy window count")
    for index, window in enumerate(windows):
        require(window["offset"] == index * 4096 and window["size_bytes"] == min(4096, sample["size_bytes"] - index * 4096), "entropy coverage")
    high_bytes = sum(w["size_bytes"] for w in windows if w["shannon_bits_per_byte"] > 7.5)
    require(entropy["high_entropy_bytes"] == high_bytes, "high entropy bytes")
    require(entropy["high_entropy_byte_fraction"] == high_bytes / sample["size_bytes"], "high entropy fraction")
    mean = sum(w["size_bytes"] * w["shannon_bits_per_byte"] for w in windows) / sample["size_bytes"]
    require(math.isclose(entropy["mean_bits_per_byte"], mean, rel_tol=1e-12, abs_tol=1e-12), "entropy weighted mean")
    require(entropy["max_bits_per_byte"] == max(w["shannon_bits_per_byte"] for w in windows), "entropy maximum")
    require(imports["names"] == sorted(set(imports["names"])) and len(imports["names"]) == imports["unique_count"] <= imports["total_count"], "import names/counts")
    require(all(n <= imports["total_count"] for n in imports["by_family"].values()), "import family counts")
    require(strings["business_plaintext_count"] + strings["excluded_runtime_count"] == strings["total_count"], "string counts")


def _load_json(path):
    def no_constant(value):
        raise ValueError("nonfinite JSON constant: " + value)

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON object key: " + key)
            result[key] = value
        return result

    return json.loads(Path(path).read_text(encoding="utf-8"),
                      parse_constant=no_constant, object_pairs_hook=unique_object)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", nargs="?", help="ELF shared object")
    parser.add_argument("--out", type=Path, help="output JSON (default: stdout)")
    parser.add_argument("--validate", type=Path, metavar="JSON", help="validate existing single-sample JSON")
    args = parser.parse_args(argv)
    if (args.validate is not None and (args.sample or args.out is not None)) or (args.validate is None and not args.sample):
        parser.error("use either [--out JSON] sample.so or --validate JSON")
    try:
        if args.validate is not None:
            validate_metrics(_load_json(args.validate))
        else:
            if args.out is not None:
                source = Path(args.sample)
                if (args.out.resolve() == source.resolve()
                        or (args.out.exists() and source.samefile(args.out))):
                    raise ValueError("--out must not overwrite the input ELF")
            document = analyze(args.sample)
            output = json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n"
            if args.out is not None:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                with args.out.open("w", encoding="utf-8", newline="\n") as stream:
                    stream.write(output)
            else:
                sys.stdout.write(output)
        return 0
    except (OSError, ValueError, OverflowError) as exc:
        print("gen_metrics: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
