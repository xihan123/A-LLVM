"""Compile-only scope regression; no NDK, device, or LLVM rebuild is needed."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
CLANG = ROOT / 'build/bin' / ('clang.exe' if os.name == 'nt' else 'clang')
HELPERS = (
    'vm_interpreter_scope', 'scase_interpreter_scope', 'scope_original',
    'vmp_scope_probe', 'ndkp_qseg_scope_probe', 'ndkp_cse_scope_probe',
    'ndkp_cert_scope_probe', 'ndkp_apkcert_scope_probe',
    'ndkp_verified_apk_scope_probe', 'ndkp_recheck_apk_scope_probe',
    'ndkp_raw_scope_probe',
)
SOURCE = '''extern int scope_left(int);
extern int scope_right(int);
#define BODY { if (value & 1) return scope_left(value); return scope_right(value + 1); }
int scope_business(int value) BODY
__attribute__((annotate("-indbr -icall"))) int scope_disabled(int value) BODY
__attribute__((section(".AProtect.text"))) int scope_section(int value) BODY
__attribute__((section(".s0"))) int scope_scrubbed_section(int value) BODY
int scope_protected_code(int value) BODY
''' + ''.join('int ' + name + '(int value) BODY\n' for name in HELPERS)


class ScopeTests(unittest.TestCase):
    clang = CLANG
    work_dir = None

    @classmethod
    def setUpClass(cls):
        cls.clang = cls.clang.resolve()
        if not cls.clang.is_file():
            raise unittest.SkipTest('supply the built compiler with --clang')
        if cls.work_dir is None:
            temporary = tempfile.TemporaryDirectory(prefix='ndkp-scope-')
            cls.addClassCleanup(temporary.cleanup)
            cls.work_dir = Path(temporary.name)
        cls.work_dir = cls.work_dir.resolve()
        cls.work_dir.mkdir(parents=True, exist_ok=True)
        cls.source = cls.work_dir / 'scope.c'
        cls.source.write_bytes(SOURCE.encode('ascii'))
        cls.sha256 = hashlib.sha256(cls.clang.read_bytes()).hexdigest()
        cls.commands, cls.compiled = [], {}
        cls.addClassCleanup(cls.save_report)

    @classmethod
    def save_report(cls):
        (cls.work_dir / 'commands.json').write_text(json.dumps({
            'clang': str(cls.clang), 'clangSha256': cls.sha256,
            'clangUnchanged': hashlib.sha256(cls.clang.read_bytes()).hexdigest() == cls.sha256,
            'commands': cls.commands,
        }, indent=2) + '\n', encoding='utf-8')

    def run_clang(self, label, arguments, success=True):
        command = [str(self.clang), '--target=aarch64-linux-android24'] + arguments
        result = subprocess.run(command, capture_output=True, text=True,
                                encoding='utf-8', errors='replace', timeout=120)
        (self.work_dir / (label + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
        self.commands.append({'argv': command, 'returncode': result.returncode,
                              'stdout': result.stdout, 'stderr': result.stderr})
        self.assertEqual(result.returncode == 0, success, label + ':\n' + result.stderr)
        self.assertEqual(hashlib.sha256(self.clang.read_bytes()).hexdigest(), self.sha256,
                         'compiler changed during the run; rerun after the shared build')
        return result

    def compile_ir_input(self, label, ir, options=()):
        input_path = self.work_dir / (label + '-input.ll')
        target = self.work_dir / (label + '.ll')
        input_path.write_text(ir, encoding='utf-8')
        arguments = ['-O0', '-S', '-emit-llvm', '-x', 'ir', str(input_path), '-o', str(target)]
        arguments += [part for option in options for part in ('-mllvm', option)]
        result = self.run_clang(label, arguments)
        return target.read_text(encoding='utf-8'), result.stderr

    def compile_ir(self, label, options=(), frontend=False):
        if label not in self.compiled:
            target = self.work_dir / (label + '.ll')
            arguments = ['-O0', '-S', '-emit-llvm', '-fno-discard-value-names',
                         str(self.source), '-o', str(target)]
            if frontend:
                arguments += ['-Xclang', '-disable-llvm-passes']
            arguments += [part for option in options for part in ('-mllvm', option)]
            result = self.run_clang(label, arguments)
            self.compiled[label] = target.read_text(encoding='utf-8'), result.stderr
        return self.compiled[label]

    def bodies(self, ir):
        functions = dict(re.findall(r'^define [^\n]*@(\w+)\([^\n]*\)[^{]*\{\n(.*?)^}',
                                    ir, re.MULTILINE | re.DOTALL))
        self.assertEqual(len(functions), len(HELPERS) + 5, 'fixture function missing from IR')
        return functions

    def add_protected_code_attribute(self, ir):
        match = re.search(r'(?m)^define [^\n]*@scope_protected_code\([^\n]*\) #(\d+) \{', ir)
        self.assertIsNotNone(match, 'protected-code fixture function missing')
        old_group = match.group(1)
        attr = re.search(r'(?m)^attributes #' + re.escape(old_group) + r' = \{[^\n]*\}$', ir)
        self.assertIsNotNone(attr, 'protected-code attribute group missing')
        line = attr.group(0)
        updated = ir[:attr.start()] + line[:-2] + ' "ndkp.protected-code" }' + ir[attr.end():]
        self.assertEqual(updated.count('"ndkp.protected-code"'), 1)
        return updated

    def assert_no_scope_tables(self, ir):
        for marker in ('IndirectCallee', 'IndirectBr', 'PageTable', 'page_table_'):
            self.assertNotIn(marker, ir, 'scope=none emitted ' + marker)
        self.assertNotIn('section ".AProtect.data"', ir,
                         'scope=none emitted an AProtect page table')

    def roundtrip(self, label):
        self.run_clang(label + '-roundtrip', ['-O0', '-c', '-x', 'ir',
                       str(self.work_dir / (label + '.ll')), '-o',
                       str(self.work_dir / (label + '.o'))])

    def test_no_options(self):
        plain, stderr = self.compile_ir('plain')
        frontend, _ = self.compile_ir('frontend', frontend=True)
        self.assertEqual(plain, frontend, 'no-option pipeline changed frontend IR')
        self.assertNotIn('[A-LLVM] warning:', stderr)
        for body in self.bodies(plain).values():
            self.assertIn('br i1 ', body)
            self.assertIn('call i32 @scope_left(', body)
            self.assertIn('call i32 @scope_right(', body)
            self.assertNotIn('indirectbr ', body)
        self.roundtrip('plain')

    def test_scope_only_all(self):
        baseline = self.bodies(self.compile_ir('plain')[0])
        for kind, pass_name in (('indbr', 'IndirectBranch'), ('icall', 'IndirectCall')):
            with self.subTest(kind=kind):
                option = '-irobf-' + kind
                label = kind + '-all'
                ir, stderr = self.compile_ir(label, [option + '-scope=all'])
                bodies = self.bodies(ir)
                self.assertIn(option + '-scope given without ' + option + '; enabling ' + pass_name,
                              stderr)
                self.assertEqual(stderr.count('[A-LLVM] warning:'), 1)
                if kind == 'indbr':
                    self.assertIn('indirectbr ', bodies['scope_business'])
                else:
                    self.assertRegex(bodies['scope_business'], r'call i32 %\w+\(')
                    self.assertNotIn('call i32 @scope_', bodies['scope_business'])
                if kind == 'indbr':
                    self.assertIn('indirectbr ', bodies['scope_protected_code'])
                else:
                    self.assertRegex(bodies['scope_protected_code'], r'call i32 %\w+\(')
                for name, body in bodies.items():
                    if name not in ('scope_business', 'scope_protected_code'):
                        with self.subTest(excluded=name):
                            self.assertEqual(body, baseline[name], name + ' was rewritten')
                self.roundtrip(label)

                protected_ir, protected_stderr = self.compile_ir_input(
                    label + '-protected-code',
                    self.add_protected_code_attribute(self.compile_ir('plain')[0]),
                    [option + '-scope=all'])
                protected = self.bodies(protected_ir)
                self.assertIn(option + '-scope given without ' + option, protected_stderr)
                self.assertEqual(protected['scope_protected_code'], baseline['scope_protected_code'])
                self.assertNotIn('indirectbr ', protected['scope_protected_code'])
                self.assertNotRegex(protected['scope_protected_code'], r'call i32 %\w+\(')
                self.roundtrip(label + '-protected-code')

    def test_scope_none(self):
        baseline = self.bodies(self.compile_ir('plain')[0])
        for kind in ('indbr', 'icall'):
            for explicit in (False, True):
                with self.subTest(kind=kind, explicit=explicit):
                    option = '-irobf-' + kind
                    label = kind + '-none' + ('-explicit' if explicit else '')
                    options = [option + '-scope=none'] + ([option] if explicit else [])
                    ir, _ = self.compile_ir(label, options)
                    self.assertEqual(self.bodies(ir), baseline)
                    self.assert_no_scope_tables(ir)
                    self.roundtrip(label)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--clang', type=Path, default=CLANG)
    parser.add_argument('--work-dir', type=Path, required=True, help='persist source, IR, objects and command logs')
    args = parser.parse_args()
    ScopeTests.clang, ScopeTests.work_dir = args.clang, args.work_dir
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ScopeTests))
    raise SystemExit(not result.wasSuccessful() or bool(result.skipped))
