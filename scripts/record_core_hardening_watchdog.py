"""Collect and verify the core-hardening watchdog CI sample artifacts."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sample', type=Path, required=True)
    parser.add_argument('--clang', type=Path, required=True)
    parser.add_argument('--ndk', type=Path, required=True)
    parser.add_argument('--llvm-major', type=int, required=True)
    parser.add_argument('--source-revision', required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()

    sample = args.sample.resolve()
    clang = args.clang.resolve()
    ndk = args.ndk.resolve()
    out = args.out.resolve()
    if out.exists():
        parser.error(f'output directory already exists: {out}')
    if not re.fullmatch(r'[0-9a-f]{40,64}', args.source_revision):
        parser.error('source revision must be a full Git object ID')
    if args.llvm_major != 21:
        parser.error('the core-hardening sample requires LLVM 21')
    for path in (clang, ndk / 'source.properties'):
        if not path.exists():
            parser.error(f'required build input is missing: {path}')

    module = sample / 'module'
    raw_matches = sorted(module.rglob('arithmetic.raw.ll'))
    if len(raw_matches) != 1:
        parser.error(f'expected one fresh arithmetic.raw.ll, found {len(raw_matches)}')
    raw_ir = raw_matches[0]
    post_ir = raw_ir.with_name('arithmetic.ll')
    if not post_ir.is_file():
        parser.error(f'matching post IR is missing: {post_ir}')
    if b'ndkp_watchdog_ctor' not in raw_ir.read_bytes():
        parser.error('watchdog constructor is missing from arithmetic.raw.ll')

    host_apk = sample / 'host/build/outputs/apk/debug/host-debug.apk'
    module_apk = module / 'build/outputs/apk/release/module-release.apk'
    verification = module / 'build/reports/dex2c/release/apk-verification.json'
    for path in (host_apk, module_apk, verification):
        if not path.is_file():
            parser.error(f'required sample output is missing: {path}')

    report = json.loads(verification.read_text(encoding='utf-8'))
    if report.get('validationStatus') != 'passed':
        parser.error('signed APK verification did not pass')
    if report.get('apkSignatureVerification') is not True:
        parser.error('APK signature verification is not enabled in the verified artifact')
    recheck = report.get('integrityRecheckWiring', {})
    if recheck.get('validationStatus') != 'passed':
        parser.error('APK integrity recheck wiring did not pass verification')
    if len(report.get('criticalMethods') or []) != 2 or any(
            method.get('validationStatus') != 'passed'
            for method in report['criticalMethods']):
        parser.error('expected both critical methods to pass signed APK verification')
    module_records = [item for item in report.get('apks', [])
                      if item.get('file') == module_apk.name]
    if len(module_records) != 1 or module_records[0].get('sha256') != sha256(module_apk):
        parser.error('verification report does not bind the module APK hash')

    out.mkdir(parents=True)
    artifacts = {
        'host-debug.apk': host_apk,
        'module-release.apk': module_apk,
        'arithmetic.raw.ll': raw_ir,
        'arithmetic.ll': post_ir,
        'apk-verification.json': verification,
    }
    records = []
    for name, source in artifacts.items():
        destination = out / name
        shutil.copyfile(source, destination)
        records.append({'file': name, 'sha256': sha256(destination),
                        'bytes': destination.stat().st_size})

    version = subprocess.run([str(clang), '--version'], check=True,
                              capture_output=True, text=True).stdout.splitlines()[0]
    ndk_revision = next((line.split('=', 1)[1].strip()
                         for line in (ndk / 'source.properties').read_text(encoding='utf-8').splitlines()
                         if line.strip().startswith('Pkg.Revision =')), None)
    if not ndk_revision:
        parser.error('NDK source.properties has no Pkg.Revision')
    evidence = {
        'schemaVersion': 1,
        'sourceRevision': args.source_revision,
        'llvmMajor': args.llvm_major,
        'ndkRevision': ndk_revision,
        'watchdog': True,
        'compiler': {'sha256': sha256(clang), 'version': version},
        'artifacts': records,
    }
    (out / 'evidence.json').write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(f"Recorded {len(records)} verified sample artifacts in {out}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
