import importlib.util
from pathlib import Path
import struct
import unittest
import zlib


ROOT = Path(__file__).parents[2]
SCRIPT = ROOT / "scripts" / "stamp_frida.py"
SPEC = importlib.util.spec_from_file_location("stamp_frida", SCRIPT)
stamp_frida = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stamp_frida)


def sleb(value):
    result = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        done = (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40)
        result.append(byte if done else byte | 0x80)
        if done:
            return bytes(result)


def synthetic_elf(count=3, snapshot_flags=3, bad_pointer=False, reloc_kind=None,
                  text_relocation=False, duplicate_pointer=False):
    text_offset, text_address = 0x200, 0x1200
    snapshot_offset, snapshot_address = 0x300, 0x2300
    reloc_offset = 0x440
    strings_offset = 0x500
    names = b"\0.shstrtab\0.ndkp.frida.snapshot\0.rela.dyn\0.relr.dyn\0"
    sections_offset = 0x600
    has_relocation = reloc_kind is not None
    section_count = 4 if has_relocation else 3
    if reloc_kind == "rela":
        relocation_data = struct.pack("<QQq", snapshot_address + 16, 8, text_address)
        if text_relocation:
            relocation_data += struct.pack("<QQq", text_address + 8, 8, 0)
        relocation_type, relocation_entry = stamp_frida.SHT_RELA, 24
    elif reloc_kind == "android-rela":
        relocation_data = b"APS2" + sleb(1 + int(text_relocation)) + sleb(0)
        if text_relocation:
            relocation_data += (sleb(1) + sleb(15) + sleb(text_address + 8) +
                                sleb(8) + sleb(0))
        relocation_data += (sleb(1) + sleb(15) +
                            sleb(snapshot_address + 16 - (text_address + 8 if text_relocation else 0)) +
                            sleb(8) + sleb(text_address))
        relocation_type, relocation_entry = stamp_frida.SHT_ANDROID_RELA, 1
    elif reloc_kind == "relr":
        relocation_data = struct.pack("<Q", text_address + 8 if text_relocation else snapshot_address + 16)
        if text_relocation:
            relocation_data += struct.pack("<Q", snapshot_address + 16)
        relocation_type, relocation_entry = stamp_frida.SHT_RELR, 8
    else:
        relocation_data = b""
        relocation_type, relocation_entry = 0, 0
    data = bytearray(sections_offset + section_count * 64)
    ident = b"\x7fELF" + bytes((2, 1, 1)) + bytes(9)
    struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, ident, 3, 62, 1, 0,
                     64, sections_offset, 0, 64, 56, 2, 64,
                     section_count, 1)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, text_offset,
                     text_address, text_address, count * 64, count * 64, 0x1000)
    struct.pack_into("<IIQQQQQQ", data, 120, 1, 6, snapshot_offset,
                     snapshot_address, snapshot_address, 16 + count * 16,
                     16 + count * 16, 0x1000)
    for index in range(count):
        code = bytes((index + value) & 0xff for value in range(64))
        begin = text_offset + index * 64
        data[begin:begin + 64] = code
    struct.pack_into("<4I", data, snapshot_offset,
                     stamp_frida.MAGIC, stamp_frida.VERSION, count, 0)
    for index in range(count):
        pointer = 0x9999 if bad_pointer and index == 0 else text_address + index * 64
        if duplicate_pointer and index == 1:
            pointer = text_address
        if index == 0 and reloc_kind in ("rela", "android-rela"):
            pointer = 0
        struct.pack_into("<QII", data, snapshot_offset + 16 + index * 16,
                         pointer, 0, 0)
    data[strings_offset:strings_offset + len(names)] = names
    if has_relocation:
        data[reloc_offset:reloc_offset + len(relocation_data)] = relocation_data
    shstr_name = names.index(b".shstrtab")
    snapshot_name = names.index(b".ndkp.frida.snapshot")
    struct.pack_into("<IIQQQQIIQQ", data, sections_offset + 64,
                     shstr_name, 3, 0, 0, strings_offset, len(names), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", data, sections_offset + 128,
                     snapshot_name, 1, snapshot_flags, snapshot_address,
                     snapshot_offset, 16 + count * 16, 0, 0, 8, 0)
    if has_relocation:
        reloc_name = names.index(b".relr.dyn" if reloc_kind == "relr" else b".rela.dyn")
        struct.pack_into("<IIQQQQIIQQ", data, sections_offset + 192,
                         reloc_name, relocation_type, stamp_frida.SHF_ALLOC,
                         0x2440, reloc_offset, len(relocation_data), 0, 0,
                         8, relocation_entry)
    return bytes(data)

class StampFridaTest(unittest.TestCase):
    def test_stamps_real_machine_code_bytes_and_ready_words(self):
        original = synthetic_elf()
        stamped, count = stamp_frida.Elf(original).stamp()
        self.assertEqual(count, 3)
        self.assertEqual(original[0x300 + 24:0x300 + 28], bytes(4))
        for index in range(3):
            code = original[0x200 + index * 64:0x200 + (index + 1) * 64]
            record = 0x300 + 16 + index * 16
            expected = struct.unpack_from("<I", stamped, record + 8)[0]
            ready = struct.unpack_from("<I", stamped, record + 12)[0]
            self.assertEqual(expected, zlib.crc32(code) & 0xffffffff)
            self.assertEqual(ready, stamp_frida.VERSION)

    def test_rejects_fewer_than_three_sensitive_entries(self):
        with self.assertRaisesRegex(ValueError, "snapshot header"):
            stamp_frida.Elf(synthetic_elf(count=2)).stamp()

    def test_rejects_entry_outside_file_backed_executable_bytes(self):
        with self.assertRaisesRegex(ValueError, "executable ELF bytes"):
            stamp_frida.Elf(synthetic_elf(bad_pointer=True)).stamp()

    def test_rejects_function_folding_that_leaves_fewer_than_three_entries(self):
        with self.assertRaisesRegex(ValueError, "not unique after linking"):
            stamp_frida.Elf(synthetic_elf(duplicate_pointer=True)).stamp()

    def test_stamps_android_packed_rela_function_pointer(self):
        original = synthetic_elf(reloc_kind="android-rela")
        stamped, _ = stamp_frida.Elf(original).stamp()
        expected = zlib.crc32(original[0x200:0x240]) & 0xffffffff
        self.assertEqual(struct.unpack_from("<I", stamped, 0x318)[0], expected)

    def test_stamps_relr_implicit_function_pointer(self):
        original = bytearray(synthetic_elf(reloc_kind="relr"))
        struct.pack_into("<Q", original, 0x310, 0x1200)
        stamped, _ = stamp_frida.Elf(bytes(original)).stamp()
        expected = zlib.crc32(original[0x200:0x240]) & 0xffffffff
        self.assertEqual(struct.unpack_from("<I", stamped, 0x318)[0], expected)

    def test_rejects_dynamic_relocation_over_sensitive_code(self):
        with self.assertRaisesRegex(ValueError, "dynamic relocation overlaps"):
            stamp_frida.Elf(synthetic_elf(reloc_kind="rela", text_relocation=True)).stamp()

    def test_rejects_bad_android_packed_relocation(self):
        image = bytearray(synthetic_elf(reloc_kind="android-rela"))
        image[0x440:0x444] = b"NOPE"
        with self.assertRaisesRegex(ValueError, "Android packed relocation"):
            stamp_frida.Elf(bytes(image)).stamp()

    def test_detector_wiring_is_synchronized_and_cse_ordered(self):
        paths = [ROOT / "obfuscation/llvm-20/Transforms/Obfuscation/FridaInotify.cpp",
                 ROOT / "obfuscation/llvm-21/Transforms/Obfuscation/FridaInotify.cpp",
                 ROOT / "llvm-project/llvm/lib/Transforms/Obfuscation/FridaInotify.cpp"]
        sources = [path.read_bytes() for path in paths]
        self.assertTrue(all(source == sources[0] for source in sources[1:]))
        source = sources[0].decode("utf-8")
        self.assertIn('"irobf-frida-detect", cl::init(false)', source)
        self.assertIn('"irobf-inotify-watch", cl::init(false)', source)
        self.assertIn('Frida && (Cse == Options.end()', source)
        managers = [ROOT / "obfuscation/llvm-20/Transforms/Obfuscation/ObfuscationPassManager.cpp",
                    ROOT / "obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPassManager.cpp",
                    ROOT / "llvm-project/llvm/lib/Transforms/Obfuscation/ObfuscationPassManager.cpp"]
        cmakes = [ROOT / "obfuscation/llvm-20/Transforms/Obfuscation/CMakeLists.txt",
                  ROOT / "obfuscation/llvm-21/Transforms/Obfuscation/CMakeLists.txt",
                  ROOT / "llvm-project/llvm/lib/Transforms/Obfuscation/CMakeLists.txt"]
        for path in managers:
            manager = path.read_text(encoding="utf-8")
            self.assertLess(manager.index("createFridaInotifyPass()"),
                            manager.index("createStringEncryptionPass(Options.get())"))
            self.assertIn("isFridaInotifyEnabled()", manager)
        for path in cmakes:
            self.assertIn("FridaInotify.cpp", path.read_text(encoding="utf-8"))




    def test_detector_literals_and_inotify_events_follow_requested_paths(self):
        source = (ROOT / "llvm-project/llvm/lib/Transforms/Obfuscation/FridaInotify.cpp").read_text(encoding="utf-8")
        for signature in ("gum-js-loop", "frida-gadget", "frida-agent", "linjector"):
            self.assertIn(f'str("{signature}"', source)
        self.assertIn('GV->setSection(".AProtect.rodata")', source)
        self.assertIn('Frida && (Cse == Options.end()', source)
        self.assertIn("Frida && SensitiveFunctions.size() < 3", source)
        self.assertIn('str("/proc/self/maps"', source)
        self.assertIn('libc("inotify_init1"', source)
        self.assertIn('0x2 | 0x4 | 0x40 | 0x80', source)
        self.assertIn('ConstantInt::get(I32, 50)', source)

    def test_final_link_stamping_is_wired_and_cpp_helper_fails_closed(self):
        patch = (ROOT / "obfuscation/llvm-21/registration.patch").read_text(encoding="utf-8")
        cmake = (ROOT / "llvm-project/clang/lib/Driver/CMakeLists.txt").read_text(encoding="utf-8")
        helper_paths = [ROOT / "obfuscation/llvm-20/ClangDriver/FridaSnapshotStamp.cpp",
                        ROOT / "obfuscation/llvm-21/ClangDriver/FridaSnapshotStamp.cpp",
                        ROOT / "llvm-project/clang/lib/Driver/FridaSnapshotStamp.cpp"]
        helpers = [path.read_bytes() for path in helper_paths]
        self.assertTrue(all(helper == helpers[0] for helper in helpers[1:]))
        helper = helpers[0].decode("utf-8")
        self.assertIn("FridaSnapshotStamp.cpp", cmake)
        self.assertIn('hasMllvmOption(Args, "-irobf-frida-detect")', patch)
        self.assertIn("Action::LinkJobClass", patch)
        self.assertIn("stampFridaSnapshot(Output, true, Error)", patch)
        self.assertIn("containsFunction(Data, Sections, Address, SymbolSize)", helper)
        self.assertIn("sensitive entrypoints are not unique after linking", helper)
        self.assertIn("crc32(Data.data() + CodeOffset, FunctionBytes)", helper)
        self.assertIn("SensitiveEntries.size() < 3", helper)
        self.assertIn("writeAtomically(Path, Data, Error)", helper)


if __name__ == "__main__":
    unittest.main()
