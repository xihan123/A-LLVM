# Bind APK verification to the loaded native library

> 历史实验快照（旧批次 p45，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

p45 closes a gap in the p44 runtime verifier when an LSPosed module is loaded inside a host process.
The verifier continues to identify its source from a hidden address in its own DSO; it does not use
the host package name, PackageManager signer identity, or the presence of LSPosed as an input.

## Runtime changes

The v2/v3 verifier now returns the exclusive start of the APK Signing Block as the signed-content
boundary, and only publishes it after every present signature scheme and content digest passes.
Failure still leaves the complete result unchanged.

For a library mapped directly from an APK, the runtime combines the anchor's file offset from
`/proc/self/maps` with the APK's signed ZIP index. It requires exactly one current-ABI
`lib/<abi>/*.so` STORED entry containing that offset. The local header, local filename and extra
fields, and complete entry data must end at or before the signed-content boundary; the local
filename must match the central-directory filename.
The ELF parser checks the current ABI's ELF class and machine, bounded program-header table, and
that the anchor's file offset lies within the `p_filesz` of a readable/executable `PT_LOAD`.

For extracted libraries, unique APK-entry discovery and the byte-for-byte STORED/DEFLATE comparison
remain in place. The entry's local data and compressed data must be inside signed content; the
extracted file is also checked for the same ABI-specific ELF anchor range. Unknown cache paths and
memfd-backed libraries remain rejected.

At initialization and immediately before and after explicit recheck, the verifier independently
reads the anchor mapping through Raw and Posix `/proc/self/maps` streams. Both observations must
agree with the initialized identity on path, device/inode, permissions, and the absolute file offset
at the anchor address. VMA start/end are ignored so a legitimate split or merge of the same mapping
does not fail recheck. Explicit recheck still reruns signature and content verification for every
retained base/split APK.

The binding proves that the anchor comes from bytes covered by a signed ABI library entry and lies
within an executable ELF file segment. It does not prove that every segment is mapped from that
entry, detect COW changes to mapped pages, or replace the separate CSE RX-integrity checks. It is
not a general process-mapping audit and does not defend against arbitrary writes in the host process,
kernel control, or replacement of the verifier itself.

## Regression evidence

The p44 baseline and p45 candidate were tested against an APK with an ELF payload appended as an
unknown APK Signing Block pair. `apksigner` still verified the APK's v2/v3 signatures. A device
driver loaded that payload by APK fd offset and called the runtime recheck. The frozen p44 baseline
accepted it; the candidate terminated with exit 127 before publishing success. Result records are
under `work/p45-apk-integrity/unsigned-baseline/` and
`work/p45-apk-integrity/unsigned-candidate-final/`.

The existing APK verifier host suite passed 33 signature cases. Final APK validation discovered 22
cases: 18 passed and four documented cases were skipped. The JNI recheck fixture and normal runtime
consumer fixture each exited 0. The cert-bind fixture passed 67 ownership/parser and runtime-mix
checks, including an entry whose data ends exactly at the signed-content boundary, rejection when
the boundary is one byte too early, and unique current-ABI offset/name matching.

The origin device matrix completed all 25 cases with expected results: 13 exited 0 and 12 expected
fail-closed cases exited 127. It includes a same-byte anonymous replacement of the anchor mapping,
which the candidate rejected with exit 127, and a legal VMA split, which the candidate accepted with
exit 0. A frozen p44 runtime binary was also run through the same recheck driver and probe: it
accepted the anonymous replacement (exit 0) and the legal VMA split (exit 0). These paired results
confirm the replacement regression is fixed while harmless VMA subdivision still works. Records
are in `work/p45-apk-integrity/origin/results.json` and
`work/p45-apk-integrity/mapping-baseline/results.json`.

The core-hardening sample exposes opt-in `dex2c.verifyApkSignature` and
`coreHardening.apkIntegrityRecheck` Gradle properties, both defaulting to false. Enabling the
explicit integrity checkpoint requires `dex2c.verifyApkSignature=true`; Gradle fails fast if the
checkpoint is enabled without runtime APK signature verification. The package-ready callback then
performs one low-frequency native recheck and logs `apk-integrity-checkpoint result=45`. In the
enabled and restored LSPosed phases, both main and worker processes passed all 39 existing checks,
logged checkpoint result 45, and reported the scoped probe result as zero. With the module disabled,
both processes produced the expected inactive-module failure before any protected probe ran. The
sequence ran on a OnePlus 7 (GM1901), ARM64, 4 KiB pages; the device fingerprint identifies Android
12 even though its SDK property reports 37, so this is not claimed as standard API 37 coverage.
Full phase records are in `work/p45-apk-integrity/sample-device/results.json`.

On the fixed APK-only recheck benchmark, the p44/p45 module libraries were interleaved for five
rounds, with eight warmups and 31 measured calls per round. For an approximately 1.2 MB signed APK,
recheck median was 3.179375 ms on p44 and 4.613333 ms on p45; constructor-inclusive `dlopen` median
was 12.067709 ms and 13.715625 ms, respectively. The APK was 1,208,669 bytes in both runs. The
runtime verifier object grew from 12,825 to 15,125 bytes of text and from 4,528 to 4,568 bytes of
BSS; data remained 40 bytes. These are measurements from one device and build, without CPU
frequency locking; they are not a general startup or performance guarantee.

## Verification status

The host parser suite, added cert-bind boundary checks, origin device matrix, paired p44/p45 mapping
regressions, unsigned-origin candidate rejection, and enabled/disabled/restored sample sequence
have passed. The repository patchset remains an unreleased candidate pending the project's normal
review and release process.
