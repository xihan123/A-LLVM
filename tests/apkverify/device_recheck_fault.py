"""Real APK verifier read-count and controlled callback fault tests; physical files stay unchanged."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import struct
import subprocess
import time
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('sdk', 'java-home', 'ndk', 'fixtures', 'baseline', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--serial')
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--device-only', action='store_true')
    args = parser.parse_args()
    if args.build_only and args.device_only:
        parser.error('choose build-only or device-only')
    if not args.build_only and not args.serial:
        parser.error('serial is required for device execution')
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=True)
    commands = []

    def run(command, check=True):
        start = time.monotonic()
        result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                                encoding='utf-8', errors='replace', timeout=120)
        commands.append({'command': list(map(str, command)), 'exitCode': result.returncode,
                         'seconds': time.monotonic() - start, 'stdout': result.stdout, 'stderr': result.stderr})
        (out / ('device-commands.json' if args.device_only else 'commands.json')).write_text(json.dumps(commands, indent=2) + '\n')
        if check and result.returncode:
            raise RuntimeError(commands[-1])
        return result

    tools = args.sdk / 'build-tools/37.0.0'
    java = args.java_home / 'bin/java.exe'
    manifest = out / 'manifest.json'
    if not args.device_only:
        base = args.ndk.resolve() / 'toolchains/llvm/prebuilt/windows-x86_64'
        compiler = base / 'bin/clang++.exe'
        flags = [compiler, '--target=aarch64-linux-android26', '--sysroot=' + str(base / 'sysroot'),
                 '-std=c++17', '-Oz', '-fPIC', '-fno-lto', '-fvisibility=hidden', '-fno-exceptions',
                 '-static-libstdc++', '-I' + str(ROOT / 'runtime'), '-I' + str(out),
                 '-Wl,--no-undefined', '-Wl,-z,max-page-size=16384']
        objects = sorted(p for p in (args.fixtures / 'native').glob('apkverify-*.o')
                         if p.name != 'apkverify-ndkp_apkverify.cpp.o')
        if len(objects) != 23:
            raise ValueError('expected the 23 unchanged verifier/vendor objects from a real verified fixture')
        cert = out / 'certificate.der'
        if not cert.exists():
            run([java.with_name('keytool.exe'), '-exportcert', '-keystore', args.fixtures / 'test.jks',
                 '-storepass', 'android', '-alias', 'test', '-file', cert])
        assert cert.read_bytes() == (args.fixtures / 'test.der').read_bytes()
        pin = hashlib.sha256(cert.read_bytes()).digest()
        (out / 'apkverify_policy.h').write_text('#include <cstdint>\nstatic const uint8_t ndkp_expected_certificate[32]={' + ','.join(map(str, pin)) + '};\n')
        sources = {}
        for label, path in (('baseline', args.baseline), ('candidate', ROOT / 'runtime/ndkp_apkverify.cpp')):
            source = path.read_text()
            original = 'return readAt<Raw>(*static_cast<int*>(opaque), offset, out, length);'
            assert source.count(original) == 1
            source = source.replace('namespace {', 'bool ndkp_test_apk_read(int, uint64_t, void*, size_t);\nnamespace {', 1)
            source = source.replace(original, original[:-1] + ' && ndkp_test_apk_read(*static_cast<int*>(opaque), offset, out, length);')
            copied = out / (label + '-runtime.cpp'); copied.write_text(source)
            sources[label] = {'original': str(path.resolve()), 'originalSha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                              'injectedSha256': hashlib.sha256(copied.read_bytes()).hexdigest()}
            run([*flags, '-shared', '-DTEST_RECHECK_MODULE', *(['-DTEST_LEGACY_RECHECK'] if label == 'baseline' else []),
                 copied, ROOT / 'tests/apkverify/runtime_recheck_fault.cpp', *objects, '-lz', '-ldl', '-o', out / (label + '.so')])
        run([*flags, ROOT / 'tests/apkverify/runtime_recheck_fault.cpp', '-ldl', '-o', out / 'driver'])

        def apk(label, library=None):
            raw, aligned, signed = (out / (label + suffix) for suffix in ('-raw.apk', '-aligned.apk', '.apk'))
            with zipfile.ZipFile(raw, 'w') as z:
                with zipfile.ZipFile(args.fixtures / 'manifest.apk') as original:
                    z.writestr('AndroidManifest.xml', original.read('AndroidManifest.xml'))
                z.writestr('assets/test', b'controlled signed-content read fault; physical file unchanged')
                if library:
                    z.write(out / (library + '.so'), 'lib/arm64-v8a/libcheck.so', compress_type=zipfile.ZIP_STORED)
            run([tools / 'zipalign.exe', '-P', '16', '-f', '4', raw, aligned])
            run([java, '-jar', tools / 'lib/apksigner.jar', 'sign', '--ks', args.fixtures / 'test.jks',
                 '--ks-key-alias', 'test', '--ks-pass', 'pass:android', '--min-sdk-version', '26', '--out', signed, aligned])
            run([java, '-jar', tools / 'lib/apksigner.jar', 'verify', '--min-sdk-version', '26', '--verbose', signed])
            return signed

        apks = {label: apk(label, label) for label in ('baseline', 'candidate')}
        apks['plain'] = apk('plain')
        offsets = {}
        for label, path in apks.items():
            with zipfile.ZipFile(path) as z:
                info = z.getinfo('assets/test')
            with path.open('rb') as stream:
                stream.seek(info.header_offset); header = stream.read(30)
            name, extra = struct.unpack_from('<HH', header, 26)
            offsets[label] = info.header_offset + 30 + name + extra
        manifest.write_text(json.dumps({'sources': sources, 'compilerSha256': hashlib.sha256(compiler.read_bytes()).hexdigest(),
                'objects': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in objects},
                'assetOffsets': offsets, 'apks': {k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in apks.items()},
                'injection': 'Only work copies replace readFile after real Raw pread; real ndkp_apkverify::verify and MbedTLS objects are unchanged.'}, indent=2) + '\n')
        print('prepared real-verifier callback-fault fixtures:', out, flush=True)
        if args.build_only:
            return
    metadata = json.loads(manifest.read_text())
    adb = [args.sdk / 'platform-tools/adb.exe', '-s', args.serial]

    def shell(*command, root=False, check=True):
        return run([*adb, 'shell', *(['su', '-c'] if root else []), shlex.join(map(str, command))], check)

    if 'uid=0' not in shell('id', root=True).stdout:
        raise RuntimeError('rooted test device required')
    token = uuid.uuid4().hex
    remote = '/data/local/tmp/ndkp-read-fault-' + token
    installed = '/data/app/ndkp-read-fault-' + token
    results = []
    try:
        shell('mkdir', remote); shell('mkdir', installed, root=True)
        for name in ('driver', 'baseline.apk', 'candidate.apk', 'plain.apk'):
            run([*adb, 'push', out / name, remote + '/' + name])
        shell('chmod', '755', remote + '/driver')
        for scope in ('standalone', 'installed'):
            for label in ('baseline', 'candidate'):
                if scope == 'standalone':
                    path = remote + '/' + label + '.apk'; paths = [path]; count = 1
                else:
                    for source, dest in (('plain', 'base'), (label, 'split_config.arm64'), ('plain', 'split_extra')):
                        shell('cp', remote + '/' + source + '.apk', installed + '/' + dest + '.apk', root=True)
                    path = installed + '/split_config.arm64.apk'
                    paths = [installed + '/' + x + '.apk' for x in ('base', 'split_config.arm64', 'split_extra')]; count = 3
                before = [(shell('sha256sum', p, root=True).stdout,
                           shell('stat', '-c', '%d:%i:%s:%y:%z', p, root=True).stdout) for p in paths]
                result = shell('timeout', '30', remote + '/driver', path + '!/lib/arm64-v8a/libcheck.so',
                               metadata['assetOffsets'][label], count if label == 'candidate' else 0, count, root=True, check=False)
                after = [(shell('sha256sum', p, root=True).stdout,
                          shell('stat', '-c', '%d:%i:%s:%y:%z', p, root=True).stdout) for p in paths]
                if before != after:
                    raise AssertionError('physical APK bytes or identity changed')
                expected = 127 if label == 'candidate' else 0
                stages = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
                if result.returncode != expected or len(stages) != (4 if label == 'candidate' else 5):
                    raise AssertionError((scope, label, expected, result.returncode, result.stdout, result.stderr))
                if 'controlled-read-fault force-recheck=attempt' not in result.stdout:
                    raise AssertionError('missing explicit boundary marker')
                if ('controlled-read-fault callback-byte-flipped' in result.stdout) != (label == 'candidate'):
                    raise AssertionError('candidate must reach real verifier reads; baseline remains cached')
                results.append({'scope': scope, 'version': label, 'exitCode': result.returncode, 'metrics': stages,
                                'physicalBytesAndIdentityUnchanged': True, 'physicalSnapshots': before,
                                'stdout': result.stdout, 'stderr': result.stderr})
                print('[ok]', scope, label, flush=True)
    finally:
        assert remote == '/data/local/tmp/ndkp-read-fault-' + token and installed == '/data/app/ndkp-read-fault-' + token
        shell('rm', '-r', installed, root=True, check=False); shell('rm', '-r', remote, check=False)
        (out / 'results.json').write_text(json.dumps({'serial': args.serial, 'results': results,
                'limit': 'Controlled callback fault injection, not an assertion that filesystem ctime can naturally be restored.'}, indent=2) + '\n')


if __name__ == '__main__':
    main()
