import subprocess
import unittest

from device_check import kill_ok, normal_ok, init_array_order, fallback_ok, phase_samples
from pathlib import Path
import tempfile


class DeviceEvidenceTests(unittest.TestCase):
    def test_fallback_requires_interception_and_exit_group(self):
        output = ('TRACER attached child=42\nRAW_KILL caller=42 target=42 signal=9\n'
                  'FAULT_INJECT kill_signal=9 replacement=0 child=42\n'
                  'RAW_EXIT_GROUP caller=42 code=127\n'
                  'RESULT child=42 signal=0 exit=127 timeout=0\n')
        result = subprocess.CompletedProcess([], 127, output, '')
        self.assertTrue(fallback_ok(result, False))
        self.assertFalse(fallback_ok(result, True))
        result.stdout = output.replace('RAW_EXIT_GROUP caller=42', 'RAW_EXIT_GROUP caller=43')
        self.assertFalse(fallback_ok(result, False))
        result.stdout = output.replace('FAULT_INJECT', 'MISSING')
        self.assertFalse(fallback_ok(result, False))

    def test_phase_measurement_must_be_complete_and_consistent(self):
        output = ('TIMING bracket=1 dlopen_ns=100 to_ctor_upper_ns=90 '
                  'window_ns=60 order_ok=1 libc_ok=1\n'
                  'PHASES pid=42 load_ns=20 probe_ns=10 detect_window_ns=60 '
                  'post_ns=10 total_ns=100\n'
                  'RESULT child=42 signal=0 exit=0 timeout=0\n')
        result = subprocess.CompletedProcess([], 0, output, '')
        self.assertEqual(phase_samples(result), [20, 10, 60, 10, 100])
        for old, new in [('pid=42', 'pid=43'), ('probe_ns=10', 'probe_ns=11'),
                         ('window_ns=60 order', 'window_ns=59 order')]:
            result.stdout = output.replace(old, new)
            self.assertIsNone(phase_samples(result))
        result.stdout = output + output
        self.assertIsNone(phase_samples(result))

    def test_init_array_rejects_non_elf(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'invalid.so'
            path.write_bytes(b'not-ELF')
            with self.assertRaises(ValueError):
                init_array_order(path)

    def test_business_must_execute_once(self):
        output = ('APP_CTOR pid=42 libc_ok=1\nAPP_ORIGIN pid=42 ppid=40 origin=42\n'
                  'BUSINESS pid=42 value=33\nRESULT child=42 signal=0 exit=0 timeout=0\n')
        self.assertTrue(normal_ok(subprocess.CompletedProcess([], 0, output, '')))
        self.assertFalse(normal_ok(subprocess.CompletedProcess([], 0, 'BUSINESS pid=43 value=33\n' + output, '')))
        self.assertFalse(normal_ok(subprocess.CompletedProcess([], 0, 'APP_CTOR pid=43 libc_ok=1\n' + output, '')))
        self.assertFalse(normal_ok(subprocess.CompletedProcess([], 0, output.replace('BUSINESS pid=42', 'BUSINESS pid=43'), '')))
        self.assertFalse(normal_ok(subprocess.CompletedProcess([], 0, output.replace('origin=42', 'origin=43'), '')))

    def test_kill_must_be_self_kill_with_report(self):
        result = subprocess.CompletedProcess([], 137, 'TRACER attached child=42\nRESULT child=42 signal=9 exit=-1 timeout=0\n',
                                             '[AProtect] Debugger detected, exiting.\n')
        self.assertTrue(kill_ok(result, 'RAW_KILL caller=42 target=42 signal=9\n', True))
        self.assertFalse(kill_ok(result, 'RAW_KILL caller=41 target=42 signal=9\n', True))
        self.assertFalse(kill_ok(result, 'RAW_KILL caller=41 target=41 signal=9\n', True))
        self.assertFalse(kill_ok(result, 'RAW_KILL caller=42 target=42 signal=9\n', False))
        result.stdout += 'BUSINESS pid=42 value=33\n'
        self.assertFalse(kill_ok(result, 'RAW_KILL caller=42 target=42 signal=9\n', True))


if __name__ == '__main__':
    unittest.main()
