#!/usr/bin/env python3
"""Stamp the final ELF CRC baseline for NDKP_FRIDA_SENSITIVE entries."""
import argparse
import os
from pathlib import Path
import struct
import tempfile
import zlib


MAGIC = 0x4E444B46  # NDKF
VERSION = 1
HEADER_SIZE = 16
RECORD_SIZE = 16
RELATIVE_RELOCS = {62: {8}, 183: {1027}}  # x86-64 / AArch64
SHT_RELA, SHT_REL, SHT_RELR = 4, 9, 19
SHT_ANDROID_REL, SHT_ANDROID_RELA = 0x60000001, 0x60000002
SHF_ALLOC = 2


def read_sleb(data, cursor, end):
    value = 0
    shift = 0
    for _ in range(10):
        if cursor >= end:
            raise ValueError("truncated SLEB128 relocation data")
        byte = data[cursor]
        cursor += 1
        payload = byte & 0x7f
        if shift == 63 and payload not in (0, 0x7f):
            raise ValueError("SLEB128 relocation value overflows 64 bits")
        value |= payload << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                value -= 1 << shift
            if not -(1 << 63) <= value < (1 << 63):
                raise ValueError("SLEB128 relocation value overflows 64 bits")
            return value, cursor
    raise ValueError("overlong SLEB128 relocation value")


def android_relocations(data, offset, size, has_addend):
    end = offset + size
    if size < 4 or data[offset:offset + 4] != b"APS2":
        raise ValueError("invalid Android packed relocation stream")
    count, cursor = read_sleb(data, offset + 4, end)
    relocation_offset, cursor = read_sleb(data, cursor, end)
    if not 0 <= count <= 10_000_000 or relocation_offset < 0:
        raise ValueError("invalid Android packed relocation header")
    seen = 0
    current_addend = 0
    result = []
    while seen < count:
        group_size, cursor = read_sleb(data, cursor, end)
        flags, cursor = read_sleb(data, cursor, end)
        if not 0 < group_size <= count - seen or not 0 <= flags <= 15:
            raise ValueError("invalid Android packed relocation group")
        grouped_offset = bool(flags & 2)
        grouped_info = bool(flags & 1)
        grouped_addend = bool(flags & 4)
        has_group_addend = bool(flags & 8)
        if (grouped_addend and not has_group_addend) or (has_group_addend and not has_addend):
            raise ValueError("invalid Android packed relocation addend flags")
        group_delta = group_info = group_addend_delta = 0
        if grouped_offset:
            group_delta, cursor = read_sleb(data, cursor, end)
        if grouped_info:
            group_info, cursor = read_sleb(data, cursor, end)
        if grouped_addend:
            group_addend_delta, cursor = read_sleb(data, cursor, end)
        for _ in range(group_size):
            delta = group_delta
            info = group_info
            addend_delta = group_addend_delta
            if not grouped_offset:
                delta, cursor = read_sleb(data, cursor, end)
            if not grouped_info:
                info, cursor = read_sleb(data, cursor, end)
            if has_group_addend and not grouped_addend:
                addend_delta, cursor = read_sleb(data, cursor, end)
            if delta < 0 or info < 0:
                raise ValueError("invalid Android packed relocation")
            relocation_offset += delta
            if relocation_offset >= 1 << 64:
                raise ValueError("Android packed relocation offset overflow")
            if has_group_addend:
                current_addend += addend_delta
                if not -(1 << 63) <= current_addend < (1 << 63):
                    raise ValueError("Android packed relocation addend overflow")
            else:
                current_addend = 0
            result.append((relocation_offset, info, current_addend if has_addend else None))
            seen += 1
    if cursor != end:
        raise ValueError("trailing data in Android packed relocation stream")
    return result


class Elf:
    def __init__(self, data):
        self.data = data
        if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
            raise ValueError("expected little-endian ELF64")
        (self.kind, self.machine, _, _, phoff, shoff, _, ehsize, phentsize,
         phnum, shentsize, shnum, shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
        if self.kind != 3 or self.machine not in RELATIVE_RELOCS:
            raise ValueError("expected an x86-64 or AArch64 ET_DYN ELF")
        if (ehsize != 64 or phentsize != 56 or not phnum or phnum > 4096 or
                phoff + phnum * phentsize > len(data)):
            raise ValueError("invalid ELF program headers")
        if (shnum and (shentsize != 64 or shnum > 65535 or
                       shoff + shnum * shentsize > len(data) or shstrndx >= shnum)):
            raise ValueError("invalid ELF section headers")
        self.loads = []
        self.dynamic = []
        for i in range(phnum):
            kind, flags, offset, vaddr, _, filesz, memsz, _ = struct.unpack_from(
                "<IIQQQQQQ", data, phoff + i * phentsize)
            if offset + filesz > len(data) or filesz > memsz or vaddr + memsz >= 1 << 64:
                raise ValueError("invalid ELF segment bounds")
            if kind == 1:
                self.loads.append((flags, offset, vaddr, filesz, memsz))
            elif kind == 2:
                self.dynamic.append((offset, filesz))
        self.sections = self._sections(shoff, shentsize, shnum, shstrndx)

    def _sections(self, shoff, shentsize, shnum, shstrndx):
        if not shnum:
            return {}
        headers = [struct.unpack_from("<IIQQQQIIQQ", self.data,
                                      shoff + i * shentsize) for i in range(shnum)]
        names = headers[shstrndx]
        strings = self._slice(names[4], names[5], "section string table")
        result = {}
        for header in headers:
            nameoff, _, _, _, offset, size, _, _, _, _ = header
            if nameoff >= len(strings):
                raise ValueError("invalid section name")
            end = strings.find(b"\0", nameoff)
            if end < 0:
                raise ValueError("unterminated section name")
            name = strings[nameoff:end].decode("ascii", "strict")
            if name:
                if name in result:
                    raise ValueError("duplicate ELF section: " + name)
                self._slice(offset, size, name)
                result[name] = (offset, size, header[3], header[1], header[2],
                                header[7], header[9])
        return result

    def _slice(self, offset, size, label):
        if offset > len(self.data) or size > len(self.data) - offset:
            raise ValueError("invalid bounds for " + label)
        return self.data[offset:offset + size]

    def _file_offset(self, vaddr, size):
        matches = []
        for flags, offset, start, filesz, _ in self.loads:
            if flags & 1 and start <= vaddr and size <= filesz and vaddr - start <= filesz - size:
                matches.append(offset + vaddr - start)
        if len(matches) != 1:
            raise ValueError("address is not uniquely backed by executable ELF bytes")
        return matches[0]

    def _mapped_offset(self, vaddr, size):
        matches = []
        for _, offset, start, filesz, _ in self.loads:
            if start <= vaddr and size <= filesz and vaddr - start <= filesz - size:
                matches.append(offset + vaddr - start)
        if len(matches) != 1:
            raise ValueError("address is not uniquely backed by ELF file bytes")
        return matches[0]

    def _relative_relocations(self):
        result = {}

        def add(target, info, addend):
            kind = info & 0xffffffff
            symbol = info >> 32
            if target in result:
                raise ValueError("duplicate relocation for snapshot pointer")
            result[target] = (kind, symbol, addend)

        for _, (offset, size, _, section_type, flags, info, entry_size) in self.sections.items():
            if info != 0 or not flags & SHF_ALLOC or not size:
                continue
            if section_type == SHT_RELA:
                if entry_size < 24 or size % entry_size:
                    raise ValueError("unsupported ELF RELA layout")
                for pos in range(offset, offset + size, entry_size):
                    target, reloc_info, addend = struct.unpack_from("<QQq", self.data, pos)
                    add(target, reloc_info, addend)
            elif section_type == SHT_REL:
                if entry_size < 16 or size % entry_size:
                    raise ValueError("unsupported ELF REL layout")
                for pos in range(offset, offset + size, entry_size):
                    target, reloc_info = struct.unpack_from("<QQ", self.data, pos)
                    add(target, reloc_info, None)
            elif section_type in (SHT_ANDROID_RELA, SHT_ANDROID_REL):
                for target, reloc_info, addend in android_relocations(
                        self.data, offset, size, section_type == SHT_ANDROID_RELA):
                    add(target, reloc_info, addend)
            elif section_type == SHT_RELR:
                if entry_size != 8 or size % 8:
                    raise ValueError("unsupported ELF RELR layout")
                cursor = 0
                have_base = False
                for pos in range(offset, offset + size, 8):
                    entry, = struct.unpack_from("<Q", self.data, pos)
                    if not entry & 1:
                        if entry & 7 or entry > (1 << 64) - 9:
                            raise ValueError("invalid RELR base relocation")
                        file_offset = self._mapped_offset(entry, 8)
                        add(entry, next(iter(RELATIVE_RELOCS[self.machine])),
                            struct.unpack_from("<Q", self.data, file_offset)[0])
                        cursor = entry + 8
                        have_base = True
                    else:
                        if not have_base:
                            raise ValueError("RELR bitmap appears before a base relocation")
                        for bit in range(1, 64):
                            if entry >> bit & 1:
                                target = cursor + (bit - 1) * 8
                                if target >= 1 << 64:
                                    raise ValueError("RELR relocation address overflow")
                                file_offset = self._mapped_offset(target, 8)
                                add(target, next(iter(RELATIVE_RELOCS[self.machine])),
                                    struct.unpack_from("<Q", self.data, file_offset)[0])
                        cursor += 63 * 8
                        if cursor >= 1 << 64:
                            raise ValueError("RELR relocation address overflow")
        return result

    def _dynamic_text_relocations(self):
        result = set()
        for _, (offset, size, _, section_type, flags, info, entry_size) in self.sections.items():
            if info != 0 or not flags & SHF_ALLOC or not size:
                continue
            if section_type in (SHT_RELA, SHT_REL):
                minimum = 24 if section_type == SHT_RELA else 16
                if entry_size < minimum or size % entry_size:
                    raise ValueError("invalid dynamic relocation table")
                for pos in range(offset, offset + size, entry_size):
                    target, = struct.unpack_from("<Q", self.data, pos)
                    result.add(target)
            elif section_type in (SHT_ANDROID_RELA, SHT_ANDROID_REL):
                result.update(target for target, _, _ in android_relocations(
                    self.data, offset, size, section_type == SHT_ANDROID_RELA))
            elif section_type == SHT_RELR:
                if entry_size != 8 or size % 8:
                    raise ValueError("invalid dynamic RELR table")
                cursor = 0
                have_base = False
                for pos in range(offset, offset + size, 8):
                    entry, = struct.unpack_from("<Q", self.data, pos)
                    if not entry & 1:
                        if entry & 7 or entry > (1 << 64) - 9:
                            raise ValueError("invalid RELR base relocation")
                        result.add(entry)
                        cursor = entry + 8
                        have_base = True
                    else:
                        if not have_base:
                            raise ValueError("RELR bitmap appears before a base relocation")
                        for bit in range(1, 64):
                            if entry >> bit & 1:
                                target = cursor + (bit - 1) * 8
                                if target >= 1 << 64:
                                    raise ValueError("RELR relocation address overflow")
                                result.add(target)
                        cursor += 63 * 8
                        if cursor >= 1 << 64:
                            raise ValueError("RELR relocation address overflow")
        return result

    def stamp(self):
        section = self.sections.get(".ndkp.frida.snapshot")
        if section is None:
            raise ValueError("missing .ndkp.frida.snapshot; no sensitive entries to stamp")
        offset, size, vaddr, section_type, flags, _, _ = section
        if section_type != 1 or flags & 0x3 != 0x3:
            raise ValueError("snapshot section must be allocated, writable, and file-backed")
        if size < HEADER_SIZE or (size - HEADER_SIZE) % RECORD_SIZE:
            raise ValueError("invalid Frida snapshot section size")
        magic, version, count, reserved = struct.unpack_from("<4I", self.data, offset)
        if (magic, version, reserved) != (MAGIC, VERSION, 0) or count < 3 or count > 65535:
            raise ValueError("invalid Frida snapshot header")
        if size != HEADER_SIZE + count * RECORD_SIZE:
            raise ValueError("Frida snapshot count does not match section size")
        relocations = self._relative_relocations()
        changed = bytearray(self.data)
        sensitive_entries = set()
        for index in range(count):
            record = offset + HEADER_SIZE + index * RECORD_SIZE
            pointer, _, _ = struct.unpack_from("<QII", self.data, record)
            relocation = relocations.get(vaddr + HEADER_SIZE + index * RECORD_SIZE)
            if relocation:
                kind, symbol, addend = relocation
                if kind not in RELATIVE_RELOCS[self.machine] or symbol != 0:
                    raise ValueError("unsupported snapshot pointer relocation")
                if addend is None:
                    addend_offset = self._mapped_offset(vaddr + HEADER_SIZE + index * RECORD_SIZE, 8)
                    addend, = struct.unpack_from("<Q", self.data, addend_offset)
                pointer = addend
            if not pointer:
                raise ValueError("snapshot contains a null sensitive-function pointer")
            if pointer in sensitive_entries:
                raise ValueError("sensitive entrypoints are not unique after linking")
            sensitive_entries.add(pointer)
            if any((target >= pointer and target - pointer < 64)
                   or (target < pointer and pointer - target < 8)
                   for target in self._dynamic_text_relocations()):
                raise ValueError("dynamic relocation overlaps sensitive function bytes")
            code_offset = self._file_offset(pointer, 64)
            checksum = zlib.crc32(self.data[code_offset:code_offset + 64]) & 0xFFFFFFFF
            struct.pack_into("<II", changed, record + 8, checksum, 1)
        return bytes(changed), count


def write_atomic(path, data):
    mode = path.stat().st_mode
    fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    except BaseException:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="final linked ELF shared object")
    parser.add_argument("--output", type=Path, help="stamped output (defaults to replacing input atomically)")
    args = parser.parse_args()
    try:
        source = args.input.read_bytes()
        stamped, count = Elf(source).stamp()
        output = args.output or args.input
        if output.resolve() == args.input.resolve():
            write_atomic(output, stamped)
        else:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(stamped)
        print(f"[ok] stamped {count} sensitive-function CRC32 baselines: {output}")
    except (OSError, ValueError, struct.error, UnicodeError) as error:
        parser.exit(1, f"stamp_frida: {error}\n")


if __name__ == "__main__":
    main()
