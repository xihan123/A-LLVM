"""Build arm64 entry fixtures and verify ctor semantics/kill/timing via adb."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import time
import uuid


TIMING = re.compile(r'TIMING bracket=1 dlopen_ns=(\d+) to_ctor_upper_ns=(\d+) '
                    r'window_ns=(\d+) order_ok=1 libc_ok=1')
PHASES = re.compile(r'PHASES pid=(\d+) load_ns=(\d+) probe_ns=(\d+) '
                    r'detect_window_ns=(\d+) post_ns=(\d+) total_ns=(\d+)')


def init_array_order(path):
    """Resolve actual arm64 ELF init_array entries, including RELATIVE relocations."""
    data = path.read_bytes()
    if data[:7] != b'\x7fELF\x02\x01\x01' or struct.unpack_from('<H', data, 18)[0] != 183:
        raise ValueError('not little-endian arm64 ELF: ' + str(path))
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names_index = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
    def section_bytes(header):
        return data[header[4]:header[4] + header[5]]
    def string(table, index):
        return table[index:table.index(b'\0', index)].decode('utf-8')
    names = section_bytes(headers[names_index])
    sections = {string(names, header[0]): header for header in headers}
    symbols = sections['.symtab']
    strings = section_bytes(headers[symbols[6]])
    addresses = {}
    for pos in range(symbols[4], symbols[4] + symbols[5], symbols[9]):
        name, info, _, _, address, _ = struct.unpack_from('<IBBHQQ', data, pos)
        if info & 15 == 2 and name:
            addresses[address] = string(strings, name)
    init = sections['.init_array']
    targets = {init[3] + pos: struct.unpack_from('<Q', data, init[4] + pos)[0]
               for pos in range(0, init[5], 8)}
    for header in headers:
        if header[1] == 4:  # SHT_RELA
            for pos in range(header[4], header[4] + header[5], header[9]):
                address, info, addend = struct.unpack_from('<QQq', data, pos)
                if address in targets and info & 0xffffffff == 1027:  # R_AARCH64_RELATIVE
                    targets[address] = addend
    return [addresses.get(target, hex(target)) for _, target in sorted(targets.items())]


def normal_ok(result):
    outcome = re.search(r'RESULT child=(\d+) signal=0 exit=0 timeout=0', result.stdout)
    if result.returncode or not outcome:
        return False
    child = outcome[1]
    values = re.findall(r'BUSINESS pid=(\d+) value=(-?\d+)', result.stdout)
    ctors = re.findall(r'APP_CTOR pid=(\d+) libc_ok=(\d+)', result.stdout)
    origins = re.findall(r'APP_ORIGIN pid=(\d+) ppid=\d+ origin=(\d+)', result.stdout)
    return values == [(child, '33')] and ctors == [(child, '1')] and origins == [(child, child)]


def kill_ok(result, trace, debug):
    # Match the traced process killing itself, excluding the supervisor's cleanup.
    outcome = re.search(r'RESULT child=(\d+) signal=9 exit=-1 timeout=0', result.stdout)
    if not outcome or 'TRACER attached child=' + outcome[1] + '\n' not in result.stdout:
        return False
    self_kill = False
    for line in trace.splitlines():
        match = re.match(r'RAW_KILL caller=(\d+) target=(\d+) signal=9$', line)
        if match and match[1] == match[2] == outcome[1]:
            self_kill = True
    report = '[AProtect] Debugger detected, exiting.'
    return (result.returncode == 137 and self_kill and 'TRACER attached child=' in result.stdout and
            re.search(r'RESULT child=\d+ signal=9 exit=-1 timeout=0', result.stdout) is not None and
            'BUSINESS' not in result.stdout and (report in result.stderr) == debug)


def fallback_ok(result, debug):
    outcome = re.search(r'RESULT child=(\d+) signal=0 exit=127 timeout=0', result.stdout)
    if result.returncode != 127 or not outcome:
        return False
    child = outcome[1]
    required = [f'TRACER attached child={child}',
                f'RAW_KILL caller={child} target={child} signal=9',
                f'FAULT_INJECT kill_signal=9 replacement=0 child={child}',
                f'RAW_EXIT_GROUP caller={child} code=127']
    return (all(line in result.stdout.splitlines() for line in required) and
            'BUSINESS' not in result.stdout and
            ('[AProtect] Debugger detected, exiting.' in result.stderr) == debug)


def phase_samples(result):
    """Accept only a single supervised child's complete, consistent measurement."""
    outcome = re.search(r'RESULT child=(\d+) signal=0 exit=0 timeout=0', result.stdout)
    timings = list(TIMING.finditer(result.stdout))
    phases = list(PHASES.finditer(result.stdout))
    if result.returncode or not outcome or len(timings) != 1 or len(phases) != 1:
        return None
    pid, load, probe, detect, post, total = map(int, phases[0].groups())
    elapsed, upper, window = map(int, timings[0].groups())
    if (pid != int(outcome[1]) or load + probe + detect + post != total or
            total != elapsed or load + probe + detect != upper or detect != window):
        return None
    return [load, probe, detect, post, total]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--clang', type=Path, required=True)
    parser.add_argument('--ndk', type=Path, required=True)
    parser.add_argument('--adb', default='adb')
    parser.add_argument('--serial', required=True)
    parser.add_argument('--samples', type=int, default=10)
    parser.add_argument('--out', type=Path, default=Path(__file__).parent / 'out/final')
    args = parser.parse_args()
    if args.samples < 1:
        parser.error('--samples must be positive')
    here = Path(__file__).resolve().parent
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    clang = args.clang.resolve()
    host = 'windows-x86_64' if os.name == 'nt' else 'linux-x86_64'
    suffix = '.exe' if os.name == 'nt' else ''
    base = args.ndk.resolve() / 'toolchains/llvm/prebuilt' / host
    report = {'status': '未通过', 'device': {}, 'commands': [], 'checks': {},
              'clang': str(clang), 'ndk': str(args.ndk.resolve()),
              'detection': 'idadetect', 'timingMethod': 'priority-103/104/105-bracket',
              'rootdetectEnabled': False, 'failures': [], 'timing': {},
              'minimalRepro': {}}
    adb = [args.adb, '-s', args.serial]

    def run(label, command, timeout=90):
        command = [str(value) for value in command]
        try:
            result = subprocess.run(command, capture_output=True, text=True,
                                    encoding='utf-8', errors='replace', timeout=timeout)
        except subprocess.TimeoutExpired as error:
            def decode(value):
                return value.decode('utf-8', 'replace') if isinstance(value, bytes) else value or ''
            result = subprocess.CompletedProcess(command, 124, decode(error.stdout),
                                                 decode(error.stderr) + '\nHOST_TIMEOUT\n')
        (out / (label + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
        report['commands'].append({'label': label, 'argv': command, 'returncode': result.returncode,
                                   'stdout': result.stdout, 'stderr': result.stderr})
        print(f'[{label}] exit={result.returncode}', flush=True)
        return result

    def checked(label, command):
        result = run(label, command)
        if result.returncode:
            raise RuntimeError(label + ': ' + result.stdout + result.stderr)
        return result.stdout.strip()

    def shell(label, command):
        return run(label, adb + ['shell', command], timeout=40)

    def mark(name, passed, detail):
        report['checks'][name] = {'status': '通过' if passed else '未通过', 'detail': detail}

    remote = '/data/local/tmp/ndkp-entry-' + uuid.uuid4().hex
    deployed = False
    try:
        report['clangVersion'] = checked('clang-version', [clang, '--version'])
        report['clangSha256'] = hashlib.sha256(clang.read_bytes()).hexdigest()
        report['ndkProperties'] = (args.ndk / 'source.properties').read_text(encoding='utf-8')
        resource = checked('ndk-resource', [base / ('bin/clang' + suffix), '--print-resource-dir'])
        common = [clang, '--target=aarch64-linux-android26', '--sysroot=' + str(base / 'sysroot'),
                  '-resource-dir=' + resource, '-O2', '-fPIC', '-fno-lto', '-Wall', '-Wextra', '-Werror']
        link = common + ['--ld-path=' + str(base / ('bin/ld.lld' + suffix))]
        observer = out / 'observer.o'
        checked('observer-object', common + ['-c', here / 'device_observer.c', '-o', observer])
        loader = out / 'entry-loader'
        checked('loader-build', link + [here / 'device_loader.c', '-ldl', '-o', loader])
        variants = []
        for kind, define, mode in [('library', [], 'auto'), ('jni', ['-DFIXTURE_JNI'], 'auto'),
                                    ('main', ['-DFIXTURE_MAIN'], 'auto'),
                                    ('main-ctor', ['-DFIXTURE_MAIN'], 'ctor')]:
            for protection in ('plain', 'debug', 'release'):
                name = kind + '-' + protection
                options = [] if protection == 'plain' else ['-mllvm', '-irobf-idadetect',
                                                            '-mllvm', '-irobf-detect-entry=' + mode]
                if protection == 'debug':
                    options += ['-mllvm', '-irobf-debug']
                ir = out / (name + '.ll')
                checked(name + '-ir', common + define + options + ['-S', '-emit-llvm',
                        here / 'device_fixture.c', '-o', ir])
                text = ir.read_text(encoding='utf-8')
                if protection != 'plain':
                    ctor = kind != 'main'
                    if ctor != bool(re.search(r'i32 104, ptr @ndkp_detect_ctor', text)):
                        raise RuntimeError(name + ': entry strategy mismatch')
                    if not ctor and not re.search(r'define[^\n]*@main\(.*?call void @check_debugger_port',
                                                  text, re.S):
                        raise RuntimeError(name + ': no main injection')
                if protection == 'plain' and 'ndkp_detect_ctor' in text:
                    raise RuntimeError(name + ': opt-in violation')
                obj = out / (name + '.o')
                binary = out / (name + ('.so' if kind in ('library', 'jni') else ''))
                checked(name + '-object', common + define + options +
                        ['-c', here / 'device_fixture.c', '-o', obj])
                checked(name + '-link', link + (['-shared', '-Wl,--no-undefined']
                        if binary.suffix == '.so' else []) + [obj, observer, '-o', binary])
                order = init_array_order(binary)
                if protection != 'plain' and kind != 'main':
                    positions = [order.index(symbol) for symbol in
                                 ('fixture_pre_ctor', 'ndkp_detect_ctor', 'application_ctor')]
                    if positions != sorted(positions):
                        raise RuntimeError(name + ': linked init_array order mismatch: ' + str(order))
                variants.append({'name': name, 'kind': kind, 'protection': protection,
                                 'binary': binary.name, 'initArrayOrder': order,
                                 'sha256': hashlib.sha256(binary.read_bytes()).hexdigest()})
        report['artifacts'] = variants
        minimal_variants = []
        for kind, define in [('library', []), ('main', ['-DMINIMAL_MAIN'])]:
            for protection in ('plain', 'debug', 'release'):
                name = 'minimal-' + kind + '-' + protection
                options = [] if protection == 'plain' else [
                    '-mllvm', '-irobf-idadetect',
                    '-mllvm', '-irobf-detect-entry=auto']
                if protection == 'debug':
                    options += ['-mllvm', '-irobf-debug']
                obj = out / (name + '.o')
                binary = out / (name + ('.so' if kind == 'library' else ''))
                checked(name + '-object', common + define + options +
                        ['-c', here / 'device_minimal.c', '-o', obj])
                checked(name + '-link', link + (['-shared', '-Wl,--no-undefined']
                        if kind == 'library' else []) + [obj, '-o', binary])
                minimal_variants.append({
                    'name': name, 'kind': kind, 'protection': protection,
                    'binary': binary.name, 'initArrayOrder': init_array_order(binary),
                    'sha256': hashlib.sha256(binary.read_bytes()).hexdigest()})
        report['minimalArtifacts'] = minimal_variants
        roundtrips = []
        for variant in variants:
            if variant['protection'] == 'plain':
                continue
            name = variant['name']
            diagnostic = run(name + '-ir-roundtrip', common +
                             ['-c', out / (name + '.ll'), '-o', out / (name + '-roundtrip.o')])
            roundtrips.append(diagnostic.returncode == 0)
        mark('f-ir-roundtrip', len(roundtrips) == 8 and all(roundtrips),
             'All eight protected fixtures: emitted LLVM IR compiles back to an object')
        checked('adb-devices', [args.adb, 'devices', '-l'])
        for prop in ('ro.product.model', 'ro.product.manufacturer', 'ro.build.version.release',
                     'ro.build.version.sdk', 'ro.product.cpu.abi', 'ro.build.fingerprint'):
            report['device'][prop] = checked('device-' + prop, adb + ['shell', 'getprop', prop])
        if report['device']['ro.product.cpu.abi'] != 'arm64-v8a':
            raise RuntimeError('device is not arm64-v8a')
        checked('device-id', adb + ['shell', 'id'])
        run('device-strace', adb + ['shell', 'strace', '-V'])
        checked('device-mkdir', adb + ['shell', 'mkdir', remote])
        deployed = True
        checked('device-push', adb + ['push', loader] +
                [out / v['binary'] for v in variants + minimal_variants] + [remote + '/'])
        checked('device-chmod', adb + ['shell', 'chmod 700 ' + remote + '/*'])
        normals, kills, fallbacks, orders, budgets = [], [], [], [], []
        for variant in variants:
            name = variant['name']
            command = ' '.join(shlex.quote(v) for v in [remote + '/entry-loader',
                    'load' if variant['kind'] in ('library', 'jni') else 'exec',
                    remote + '/' + variant['binary'], str(int(variant['kind'] == 'jni')),
                    str(int(variant['kind'] in ('library', 'jni')))])
            result = shell(name + '-normal', command)
            passed = normal_ok(result)
            normals.append(passed)
            if not passed:
                report['failures'].append(name + '-normal: ' + result.stdout + result.stderr)
            if variant['kind'] in ('library', 'jni') and variant['protection'] != 'plain':
                samples = [result]
                for index in range(1, args.samples):
                    sample = shell(name + '-timing-' + str(index), command)
                    samples.append(sample)
                    normals.append(normal_ok(sample))
                    if not normal_ok(sample):
                        report['failures'].append(name + '-timing-' + str(index) + ': ' + sample.stdout + sample.stderr)
                timings = [tuple(map(int, m.groups())) for r in samples
                           if r.returncode == 0 for m in TIMING.finditer(r.stdout)]
                report['timing'][name] = {'samples': timings,
                    'columns': ['dlopen_ns', 'to_ctor_upper_ns', 'window_ns'], 'budget_ns': 5000000,
                    'phases': [phase_samples(r) for r in samples],
                    'phaseColumns': ['load_ns', 'probe_ns', 'detect_window_ns', 'post_ns', 'total_ns']}
                order_ok = all(r.returncode == 0 and TIMING.search(r.stdout) and
                               len(TIMING.findall(r.stdout)) == r.stdout.count('TIMING bracket=1')
                               and phase_samples(r) is not None
                               for r in samples)
                orders.append(bool(order_ok))
                # The upper bound includes detection and the unprotected pre-ctor libc probe.
                budgets.append(bool(order_ok) and len(timings) == args.samples and all(
                    arrival <= 5000000 for _, arrival, _ in timings))
            if variant['protection'] != 'plain':
                traced = shell(name + '-traced', command + ' trace')
                passed = kill_ok(traced, traced.stdout, variant['protection'] == 'debug')
                if variant['kind'] != 'main':
                    passed = passed and 'APP_CTOR' not in traced.stdout
                kills.append(passed)
                if not passed:
                    report['failures'].append(name + '-traced: ' + traced.stdout + traced.stderr)
                fallback = shell(name + '-fallback', command + ' trace-fallback')
                passed = fallback_ok(fallback, variant['protection'] == 'debug')
                if variant['kind'] != 'main':
                    passed = passed and 'APP_CTOR' not in fallback.stdout
                fallbacks.append(passed)
                if not passed:
                    report['failures'].append(name + '-fallback: ' + fallback.stdout + fallback.stderr)
            else:
                traced = shell(name + '-trace-control', command + ' trace')
                control_ok = normal_ok(traced) and 'TRACER attached child=' in traced.stdout
                normals.append(control_ok)
                if not control_ok:
                    report['failures'].append(name + '-trace-control: ' + traced.stdout + traced.stderr)
        for variant in minimal_variants:
            name = variant['name']
            command = ' '.join(shlex.quote(v) for v in [remote + '/entry-loader',
                    'load' if variant['kind'] == 'library' else 'exec',
                    remote + '/' + variant['binary'], '0', '0'])
            result = shell(name + '-normal', command)
            app_ctors = re.findall(r'MIN_APP_CTOR pid=\d+', result.stdout)
            main_calls = re.findall(r'MIN_MAIN pid=\d+', result.stdout)
            business_calls = re.findall(r'BUSINESS pid=\d+ value=33', result.stdout)
            passed = (len(app_ctors) == 1 and result.returncode == 0 and
                      len(re.findall(r'MIN_PRE_CTOR pid=\d+', result.stdout)) == 1 and
                      ((variant['kind'] == 'library' and len(business_calls) == 1) or
                       (variant['kind'] == 'main' and len(main_calls) == 1)) and
                      re.search(r'RESULT child=\d+ signal=0 exit=0 timeout=0',
                                result.stdout) is not None)
            outcome = re.search(r'RESULT child=(\d+) signal=0 exit=0 timeout=0', result.stdout)
            fixture_pids = re.findall(r'(?:MIN_PRE_CTOR|MIN_APP_CTOR|MIN_MAIN|BUSINESS) pid=(\d+)',
                                      result.stdout)
            passed = passed and outcome is not None and all(pid == outcome[1] for pid in fixture_pids)
            normals.append(passed)
            report['minimalRepro'][name] = {
                'returncode': result.returncode,
                'stdout': result.stdout,
                'stderr': result.stderr,
                'appCtorCount': len(app_ctors),
                'mainCount': len(main_calls),
                'businessCount': len(business_calls),
                'duplicateReproduced': len(app_ctors) > 1 or len(main_calls) > 1,
                'normalPassed': bool(passed),
            }
            if not passed:
                report['failures'].append(name + '-minimal-repro: ' +
                                          result.stdout + result.stderr)
        mark('a-normal', all(normals), 'Original PID preserved; exactly one libc-ready app ctor and one business call with value 33')
        mark('b-debugger-kill', len(kills) == 8 and all(kills),
             'ptrace syscall tracer; self kill(SIGKILL), supervisor signal=9/exit=-1, adb exit=137; debug report/release silence')
        mark('c-order-libc', len(orders) == 4 and all(orders),
             'Actual linked init_array: pre/libc(103) < detector(104) < app(105); no classes.dex; runtime brackets checked')
        mark('d-budget', len(budgets) == 4 and all(budgets),
             'CLOCK_MONOTONIC dlopen start to app ctor(105), an upper bound on arrival/completion of detector(104); every sample <=5 ms')
        mark('e-kill-fallback', len(fallbacks) == 8 and all(fallbacks),
             'ptrace replaces self kill(pid,9) with kill(pid,0); unchanged detector must call exit_group(127)')
    except (OSError, RuntimeError, ValueError) as error:
        report['failures'].append(str(error))
    finally:
        if deployed:
            files = [remote + '/entry-loader'] + [remote + '/' + v['binary']
                                                  for v in report['artifacts'] + report.get('minimalArtifacts', [])]
            cleanup = shell('device-clean-files', 'rm -f ' + ' '.join(map(shlex.quote, files)))
            directory = shell('device-clean-directory', 'rmdir ' + shlex.quote(remote))
            if cleanup.returncode or directory.returncode:
                report['failures'].append('device cleanup failed: ' + remote)
        for name in ('a-normal', 'b-debugger-kill', 'c-order-libc', 'd-budget', 'e-kill-fallback', 'f-ir-roundtrip'):
            if name not in report['checks']:
                mark(name, False, 'Not executed: ' + '; '.join(report['failures']))
        if all(v['status'] == '通过' for v in report['checks'].values()) and not report['failures']:
            report['status'] = '通过'
        report['timestamp'] = time.strftime('%Y-%m-%dT%H:%M:%S%z')
        (out / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report['checks'], ensure_ascii=False, indent=2))
    print('Report: ' + str(out / 'report.json'))
    return 0 if report['status'] == '通过' else 1


if __name__ == '__main__':
    raise SystemExit(main())
