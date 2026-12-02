"""Compile the actual Watchdog pass and run isolated Android lifecycle tests."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import uuid


MODES = ('default', 'monitor', 'multi', 'denied', 'denied-kill',
         'degrade-monitor', 'kill-monitor', 'killed', 'signals', 'nocldwait',
         'pidfd-fail', 'clone-fail', 'name-fail', 'mask-fail', 'reload',
         'credentials', 'parent-exit', 'old-api-trap', 'api30-trap', 'fork-unload',
         'unload-fork-window',
         'policy-conflict',
         'wait4-denied', 'wait-both-denied', 'job-control', 'fork-control',
         'fork-init-unload')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_watchdog_ir(text, policy):
    ctors = re.search(r'^@llvm\.global_ctors\s*=\s*appending global\s+'
                      r'\[\d+ x [^\n]*?\]\s+(\[[^;\n]*?\])',
                      text, re.M)
    require(ctors and re.search(r'\{\s*i32 \d+,\s*ptr @ndkp_watchdog_ctor\s*,', ctors[1]),
            policy + ' IR does not register the watchdog constructor')
    marker = '__ndkp_watchdog_policy_' + policy
    used = re.search(r'^@llvm\.used\s*=\s*appending global\s+'
                     r'\[\d+ x ptr\]\s+(\[[^;\n]*?\])', text, re.M)
    require(used and re.search(r'@' + marker + r'(?=[,\s\]])', used[1]),
            policy + ' policy marker is not retained by @llvm.used')
    require('1499557217' not in text,
            policy + ' IR unexpectedly changes PR_SET_PTRACER')
    calls = re.findall(r'\bcall\b[^\n]*@__ndkp_watchdog_(?:raw|retry)\('
                       r'i64(?:\s+\w+)*\s+(\d+),\s*i64(?:\s+\w+)*\s+([^,\n]+),', text)
    # AArch64 prctl=167: retain PR_SET_NAME (15), reject host policy changes.
    require(any(nr == '167' for nr, _ in calls),
            policy + ' IR does not invoke prctl')
    require(all(nr != '167' or arg == '15' for nr, arg in calls),
            policy + ' IR unexpectedly invokes prctl other than PR_SET_NAME')
    # Both policies signal through pidfds; numeric-PID kill (129) is forbidden.
    require(all(nr != '129' for nr, _ in calls),
            policy + ' IR unexpectedly invokes numeric-PID kill')


def check_fd_counts(mode, output):
    counts = re.findall(r'^FD_COUNTS baseline=(\d+) final=(\d+) expected_delta=(-?\d+)\b',
                        output, re.M)
    early_exit = mode in ('parent-exit', 'kill-monitor', 'policy-conflict',
                         'fork-control', 'fork-init-unload')
    early_exit = early_exit and 'UNAVAILABLE mode=' + mode not in output
    require(early_exit or len(counts) == 1,
            mode + ' did not emit its FD count evidence')
    expected_delta = -2 if mode == 'unload-fork-window' else 0
    for baseline, final, delta in counts:
        require(int(delta) == expected_delta and
                int(final) == int(baseline) + expected_delta,
                mode + ' FD counts do not match the expected delta')
    return expected_delta if counts else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--clang', type=Path, required=True)
    parser.add_argument('--ndk', type=Path, required=True)
    parser.add_argument('--adb', default='adb')
    parser.add_argument('--serial')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--compile-only', action='store_true',
                        help='Run compile, IR, and ELF checks without adb/device tests.')
    parser.add_argument('--source-revision',
                        help='Full Git object ID to bind compile artifacts to source.')
    parser.add_argument('--mode', action='append', choices=MODES,
                        help='Run only selected device modes; compile checks still run.')
    parser.add_argument('--repeat', type=int, default=1)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error('--repeat must be at least 1')
    if not args.compile_only and not args.serial:
        parser.error('--serial is required unless --compile-only is used')
    if args.source_revision and not re.fullmatch(r'[0-9a-f]{40,64}', args.source_revision):
        parser.error('--source-revision must be a full Git object ID')
    here = Path(__file__).resolve().parent
    out = args.out.resolve()
    if out.exists():
        parser.error(f'output directory already exists: {out}')
    out.mkdir(parents=True)
    clang = args.clang.resolve()
    suffix = '.exe' if os.name == 'nt' else ''
    host = 'windows-x86_64' if os.name == 'nt' else 'linux-x86_64'
    base = args.ndk.resolve() / 'toolchains/llvm/prebuilt' / host
    report = {'commands': [], 'tests': {}, 'status': 'failed',
              'clang': str(clang),
              'clangSha256': hashlib.sha256(clang.read_bytes()).hexdigest()}
    if args.source_revision:
        report['sourceRevision'] = args.source_revision
    adb = [args.adb, '-s', args.serial] if args.serial else None
    remote = '/data/local/tmp/ndkp-watchdog-' + uuid.uuid4().hex[:12]
    remote_created = False

    def run(label, command, expect=0, timeout=120):
        command = list(map(str, command))
        result = subprocess.run(command, capture_output=True, text=True,
                                encoding='utf-8', errors='replace', timeout=timeout)
        (out / (label + '.log')).write_text(
            json.dumps(command, ensure_ascii=False) + '\n' + result.stdout + result.stderr,
            encoding='utf-8')
        report['commands'].append({'label': label, 'command': command,
                                   'exit': result.returncode})
        if expect is not None and result.returncode != expect:
            raise RuntimeError(f'{label}: exit={result.returncode}\n{result.stdout}{result.stderr}')
        return result

    def passed(name, details=None):
        result = {'passed': True, 'coverage': 'compile'}
        if details:
            result.update(details)
        report['tests'][name] = result

    try:
        report['version'] = run('version', [clang, '--version']).stdout
        if not args.compile_only:
            report['kernel'] = run('kernel', adb + ['shell', 'uname -a']).stdout.strip()
        resource = run('resource', [base / ('bin/clang' + suffix),
                                   '--print-resource-dir']).stdout.strip()
        common = [clang, '--target=aarch64-linux-android29',
                  '--sysroot=' + str(base / 'sysroot'), '-resource-dir=' + resource,
                  '-O2', '-fPIC', '-fno-lto', '-Wall', '-Wextra', '-Werror']
        link = common + ['--ld-path=' + str(base / ('bin/ld.lld' + suffix))]
        flags = ['-mllvm', '-irobf-watchdog', '-mllvm', '-irobf-detect-entry=ctor']
        run('observer', common + ['-c', here / 'observe.c', '-o', out / 'observe.o'])
        run('loader', link + [here / 'loader.c', '-ldl', '-pthread', '-Wl,--export-dynamic',
                             '-o', out / 'loader'])
        passed('observer-and-loader-compile')
        # Compile-time contract checks use the candidate Clang, never source strings.
        for name, options in [('plain', []), ('policy', ['-mllvm', '-irobf-watchdog-policy=kill'])]:
            run(name + '-ir', common + options + ['-S', '-emit-llvm', here / 'fixture.c',
                                                  '-o', out / (name + '.ll')])
        require((out / 'plain.ll').read_bytes() == (out / 'policy.ll').read_bytes(),
                'policy-alone changed IR with watchdog disabled')
        passed('watchdog-disabled-policy-is-inert')
        # Put both policy markers in one DSO. Each translation unit gets
        # unique probe names so its runtime ctor remains independently linked.
        policy_probe_names = ('fixture_probe',)
        for name, policy in [('degrade', []),
                             ('kill', ['-mllvm', '-irobf-watchdog-policy=kill'])]:
            rename = ['-D' + symbol + '=' + symbol + '_' + name
                      for symbol in policy_probe_names]
            run('policy-conflict-' + name, common + flags + policy + rename +
                ['-c', here / 'fixture.c', '-o', out / ('policy-conflict-' + name + '.o')])
        for first, second in [('degrade', 'kill'), ('kill', 'degrade')]:
            run('policy-conflict-link-' + first + '-first', link + [
                '-shared', '-Wl,--no-undefined',
                out / ('policy-conflict-' + first + '.o'),
                out / ('policy-conflict-' + second + '.o'),
                out / 'observe.o', '-pthread', '-o',
                out / ('policy-conflict-' + first + '-first.so')])
        for strategy in ('auto', 'main', 'jni'):
            result = run('reject-' + strategy, common + ['-mllvm', '-irobf-watchdog',
                         '-mllvm', '-irobf-detect-entry=' + strategy, '-c', here / 'fixture.c',
                         '-o', out / 'reject.o'], expect=None)
            require(result.returncode != 0 and
                    'requires -irobf-detect-entry=ctor' in result.stderr,
                    'watchdog accepted detect-entry=' + strategy)
        for target in ('armv7a-linux-androideabi29', 'x86_64-linux-android29',
                       'aarch64_be-linux-gnu', 'aarch64-windows-msvc'):
            result = run('reject-' + target, [clang, '--target=' + target, '-O2'] + flags +
                         ['-x', 'c', '-c', here / 'empty.c', '-o', out / 'reject.o'], expect=None)
            require(result.returncode != 0 and
                    'supports only little-endian Linux/Android AArch64 LP64' in result.stderr,
                    'watchdog accepted unsupported target ' + target)
        passed('entry-and-target-rejection')
        for name, policy in [('degrade', []), ('kill', ['-mllvm', '-irobf-watchdog-policy=kill'])]:
            ir = out / (name + '.ll')
            run(name + '-ir', common + flags + policy + ['-S', '-emit-llvm', here / 'fixture.c', '-o', ir])
            text = ir.read_text(encoding='utf-8')
            check_watchdog_ir(text, name)
            run(name + '-roundtrip', common + ['-c', '-x', 'ir', ir, '-o', out / (name + '.o')])
            for copy in ('a', 'b'):
                run(name + '-' + copy + '-link', link + ['-shared', '-Wl,--no-undefined',
                    out / (name + '.o'), out / 'observe.o', '-pthread', '-o',
                    out / (name + '-' + copy + '.so')])
        passed('watchdog-ir-and-dso-link')
        passed('mixed-policy-link-orders')
        required_device_artifacts = [
            'loader', 'degrade-a.so', 'degrade-b.so', 'kill-a.so', 'kill-b.so',
            'policy-conflict-degrade-first.so', 'policy-conflict-kill-first.so']
        missing_artifacts = [name for name in required_device_artifacts
                             if not (out / name).is_file()]
        require(not missing_artifacts,
                'missing device-test artifacts: ' + ', '.join(missing_artifacts))
        passed('device-test-artifacts', {'files': required_device_artifacts})
        if args.compile_only:
            report['deviceTestsSkipped'] = 'compile-only requested'
        else:
            remote_created = True
            run('mkdir', adb + ['shell', 'mkdir', remote])
            for path in [out / 'loader'] + list(out.glob('*.so')):
                run('push-' + path.name,
                    adb + ['push', path, remote + '/' + path.name])
            run('chmod', adb + ['shell', 'chmod', '700', remote + '/loader'])
            for iteration, mode in ((i, mode) for i in range(args.repeat)
                                    for mode in (args.mode or MODES)):
                policy = 'kill' if mode in ('multi', 'denied-kill', 'kill-monitor') else 'degrade'
                label = mode if args.repeat == 1 else mode + '-' + str(iteration + 1)
                first = (remote + '/policy-conflict-degrade-first.so'
                         if mode == 'policy-conflict'
                         else remote + '/' + policy + '-a.so')
                second = (remote + '/policy-conflict-kill-first.so'
                          if mode == 'policy-conflict'
                          else remote + '/' + policy + '-b.so')
                result = run(label, adb + ['shell', remote + '/loader', mode,
                             first, second], timeout=25)
                require('RESULT mode=' + mode in result.stdout,
                        label + ' did not emit its result record')
                fd_delta = check_fd_counts(mode, result.stdout + '\n' + result.stderr)
                unavailable = 'CAPABILITY pidfd=0' in result.stdout
                report['tests'][label] = {
                    'passed': True,
                    'coverage': 'safe-unavailable' if unavailable else 'runtime'}
                if fd_delta is not None:
                    report['tests'][label]['expectedFdDelta'] = fd_delta
                print(label + ': ' + report['tests'][label]['coverage'], flush=True)
        report['status'] = 'passed'
    except Exception as error:
        report['error'] = str(error)
        print(str(error), flush=True)
    finally:
        if remote_created:
            try:
                run('cleanup', adb + ['shell', 'rm', '-rf', remote], expect=None)
            except Exception as error:
                report['cleanupError'] = str(error)
                if report['status'] == 'passed':
                    report['status'] = 'failed'
        report['deviceArtifacts'] = [
            {'file': path.name,
             'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
             'bytes': path.stat().st_size}
            for path in [out / 'loader'] + sorted(out.glob('*.so'))
            if path.is_file()]
        (out / 'report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    return int(report['status'] != 'passed')


if __name__ == '__main__':
    raise SystemExit(main())
