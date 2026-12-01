# `.init_array` 真机证据（2026-12-01）

本文件保存实际执行的命令与输出摘录。完整日志分别位于 `out/final/`、`out/continued/`、`out/demo-final/`（被忽略）；重新运行脚本会生成新 PID 和新的远端临时目录。以下 adb 命令中的远端目录已经由脚本清理，复跑应从完整入口命令开始。所有产物本次都重新编译、链接；继续阶段未重建 Clang，验证对象固定为下述二进制。

- 机型：OnePlus GM1901（OnePlus 7）；设备 serial：`192.168.43.102:5555`。
- `getprop`：Android 17 / API 37 / arm64-v8a；SELinux Enforcing。
- build fingerprint：`OnePlus/OnePlus7/OnePlus7:12/SKQ1.211113.001/P.202303230244:user/release-keys`。fingerprint 含 Android 12，和 release/API 属性不一致；本报告记录原值，未独立核实系统版本。
- NDK r30：`30.0.16248370`，使用其 sysroot、resource headers 和 `ld.lld.exe`。
- 编译器：`build/bin/clang.exe`，LLVM 21.0.0git；SHA256：`3314257f79affbacde1ed8642a0ff3a7c8cba78e1b1ebce269bd63d69ab60c1e`。三轮 hash 相同。
- 检测只启用 `-irobf-idadetect`，debug 额外启用 `-irobf-debug`；未启用 rootdetect。

## 完整复跑入口

```powershell
python -B -m unittest discover -s tests/main-entry -p test_device_check.py -v
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --out tests/main-entry/out/demo-final
```

```text
Ran 3 tests
OK
[device-clean-files] exit=0
[device-clean-directory] exit=0
a-normal: 未通过
b-debugger-kill: 通过
c-order-libc: 通过
d-budget: 通过（仅 demo-final 这一轮）
脚本最终退出码：1
```

`device_check.py` 的退出码依据当前轮次判定；报告的总体结论保留首轮失败。修复后最小 fixture 只运行一次才判正常，不要求重复行为继续存在。

## 构建命令与输出

以下是最终一轮的实际命令；Clang 先生成目标文件，再由同一驱动通过 `--ld-path` 使用 NDK lld 链接。loader 和 observer 不挂检测参数。其余 plain/release 及强制 ctor 变体由完整入口同样生成。

### observer-object

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\device_observer.c' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\observer.o'
```

```text
exit=0
```

### loader-build

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '--ld-path=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\bin\ld.lld.exe' 'F:\Project\android\LLVM-Patch\tests\main-entry\device_loader.c' '-ldl' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\entry-loader'
```

```text
exit=0
```

### library-debug-object

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-mllvm' '-irobf-idadetect' '-mllvm' '-irobf-detect-entry=auto' '-mllvm' '-irobf-debug' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\device_fixture.c' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\library-debug.o'
```

```text
exit=0
[stderr]
[NDKP] IR obfuscation enabled:
[DEBUG] IdaDetect: Injecting debugger detection
```

### library-debug-link

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '--ld-path=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\bin\ld.lld.exe' '-shared' '-Wl,--no-undefined' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\library-debug.o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\observer.o' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\library-debug.so'
```

```text
exit=0
```

### jni-debug-object

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-DFIXTURE_JNI' '-mllvm' '-irobf-idadetect' '-mllvm' '-irobf-detect-entry=auto' '-mllvm' '-irobf-debug' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\device_fixture.c' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\jni-debug.o'
```

```text
exit=0
[stderr]
[NDKP] IR obfuscation enabled:
[DEBUG] IdaDetect: Injecting debugger detection
```

### jni-debug-link

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '--ld-path=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\bin\ld.lld.exe' '-shared' '-Wl,--no-undefined' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\jni-debug.o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\observer.o' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\jni-debug.so'
```

```text
exit=0
```

### main-debug-object

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-DFIXTURE_MAIN' '-mllvm' '-irobf-idadetect' '-mllvm' '-irobf-detect-entry=auto' '-mllvm' '-irobf-debug' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\device_fixture.c' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\main-debug.o'
```

```text
exit=0
[stderr]
[NDKP] IR obfuscation enabled:
[DEBUG] IdaDetect: Injecting debugger detection
```

### main-debug-link

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '--ld-path=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\bin\ld.lld.exe' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\main-debug.o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\observer.o' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\main-debug'
```

```text
exit=0
```

### minimal-library-debug-object

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-mllvm' '-irobf-idadetect' '-mllvm' '-irobf-detect-entry=auto' '-mllvm' '-irobf-debug' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\device_minimal.c' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\minimal-library-debug.o'
```

```text
exit=0
[stderr]
[NDKP] IR obfuscation enabled:
[DEBUG] IdaDetect: Injecting debugger detection
```

### minimal-library-debug-link

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '--ld-path=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\bin\ld.lld.exe' '-shared' '-Wl,--no-undefined' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\minimal-library-debug.o' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\minimal-library-debug.so'
```

```text
exit=0
```

### minimal-main-debug-object

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-DMINIMAL_MAIN' '-mllvm' '-irobf-idadetect' '-mllvm' '-irobf-detect-entry=auto' '-mllvm' '-irobf-debug' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\device_minimal.c' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\minimal-main-debug.o'
```

```text
exit=0
[stderr]
[NDKP] IR obfuscation enabled:
[DEBUG] IdaDetect: Injecting debugger detection
```

### minimal-main-debug-link

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '--ld-path=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\bin\ld.lld.exe' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\minimal-main-debug.o' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\minimal-main-debug'
```

```text
exit=0
```

## a 正常环境：未通过

对照 `.so`、JNI 的业务返回正确且只执行一次；受保护 fixture 无误杀，退出 0，但重复执行 ctor/main 违反加载语义。代表性原始输出如下。

### library-plain-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/library-plain.so 0 1'
```

```text
exit=0
APP_CTOR pid=20143 libc_ok=1
BUSINESS pid=20143 value=33
TIMING bracket=1 dlopen_ns=1098907 to_ctor_upper_ns=714011 window_ns=469 order_ok=1 libc_ok=1
RESULT child=20143 signal=0 exit=0 timeout=0
```

### jni-plain-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/jni-plain.so 1 1'
```

```text
exit=0
APP_CTOR pid=20255 libc_ok=1
JNI version=0x00010006
BUSINESS pid=20255 value=33
TIMING bracket=1 dlopen_ns=1016093 to_ctor_upper_ns=743802 window_ns=365 order_ok=1 libc_ok=1
RESULT child=20255 signal=0 exit=0 timeout=0
```

### library-debug-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/library-debug.so 0 1'
```

```text
exit=0
APP_CTOR pid=20150 libc_ok=1
APP_CTOR pid=20149 libc_ok=1
BUSINESS pid=20149 value=33
TIMING bracket=1 dlopen_ns=3607344 to_ctor_upper_ns=3353594 window_ns=2738750 order_ok=1 libc_ok=1
RESULT child=20149 signal=0 exit=0 timeout=0
```

### main-debug-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader exec /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/main-debug 0 0'
```

```text
exit=0
APP_CTOR pid=20373 libc_ok=1
BUSINESS pid=20374 value=33
BUSINESS pid=20373 value=33
RESULT child=20373 signal=0 exit=0 timeout=0
```

## b 调试器 report/kill：通过

loader 的子进程在 dlopen/exec 之前 `PTRACE_TRACEME` 并停止，父进程用 `PTRACE_SYSCALL` 和 arm64 `PTRACE_GETREGSET` 读取 syscall 129（kill）的目标与信号。只有 `caller == target == RESULT.child`、SIGKILL、退出 137、未执行业务且报告策略符合 debug/release 才算通过；监督进程最后的进程组清理不能满足这个断言。所有 plain trace 对照均正常返回。

### library-debug-traced

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/library-debug.so 0 1 trace'
```

```text
exit=137
TRACER attached child=20199
RAW_KILL caller=20199 target=20199 signal=9
RESULT child=20199 signal=9 exit=-1 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

### library-release-traced

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/library-release.so 0 1 trace'
```

```text
exit=137
TRACER attached child=20252
RAW_KILL caller=20252 target=20252 signal=9
RESULT child=20252 signal=9 exit=-1 timeout=0
```

### jni-debug-traced

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/jni-debug.so 1 1 trace'
```

```text
exit=137
TRACER attached child=20311
RAW_KILL caller=20311 target=20311 signal=9
RESULT child=20311 signal=9 exit=-1 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

### jni-release-traced

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/jni-release.so 1 1 trace'
```

```text
exit=137
TRACER attached child=20364
RAW_KILL caller=20364 target=20364 signal=9
RESULT child=20364 signal=9 exit=-1 timeout=0
```

### main-debug-traced

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader exec /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/main-debug 0 0 trace'
```

```text
exit=137
TRACER attached child=20378
APP_CTOR pid=20378 libc_ok=1
RAW_KILL caller=20378 target=20378 signal=9
RESULT child=20378 signal=9 exit=-1 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

### main-release-traced

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader exec /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/main-release 0 0 trace'
```

```text
exit=137
TRACER attached child=20386
APP_CTOR pid=20386 libc_ok=1
RAW_KILL caller=20386 target=20386 signal=9
RESULT child=20386 signal=9 exit=-1 timeout=0
```

### main-ctor-debug-traced

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader exec /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/main-ctor-debug 0 0 trace'
```

```text
exit=137
TRACER attached child=20400
RAW_KILL caller=20400 target=20400 signal=9
RESULT child=20400 signal=9 exit=-1 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

### main-ctor-release-traced

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader exec /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/main-ctor-release 0 0 trace'
```

```text
exit=137
TRACER attached child=20408
RAW_KILL caller=20408 target=20408 signal=9
RESULT child=20408 signal=9 exit=-1 timeout=0
```

## c 纯 `.so` 的 libc 和 ctor 顺序：通过

实际执行的 ELF 检查命令（退出 0）：

```powershell
python -B -c "import sys; from pathlib import Path; sys.path.insert(0, 'tests/main-entry'); from device_check import init_array_order; print('library-debug.so:', init_array_order(Path('tests/main-entry/out/demo-final/library-debug.so'))); print('jni-release.so:', init_array_order(Path('tests/main-entry/out/demo-final/jni-release.so'))); print('minimal-library-debug.so:', init_array_order(Path('tests/main-entry/out/demo-final/minimal-library-debug.so')))"
```

```text
library-debug.so: ['fixture_pre_ctor', 'ndkp_detect_ctor', 'application_ctor']
jni-release.so: ['fixture_pre_ctor', 'ndkp_detect_ctor', 'application_ctor']
minimal-library-debug.so: ['minimal_pre_ctor', 'ndkp_detect_ctor', 'minimal_app_ctor']
```

优先级分别是 103 / 104 / 105。103 内的 malloc、snprintf、strcmp、getenv、pthread_self 探针成功，说明执行 detector 前 libc 可调用；a 项输出中的 `order_ok=1 libc_ok=1` 又检查了 `dlopen_start <= pre_ctor <= app_ctor <= dlopen_done <= business`。没有 APK 或 classes.dex，JNI_OnLoad 通过 dlsym 显式调用。这个顺序结论不等同于 a 项的进程语义正确。

## d 5 ms 预算：未通过（保守上界口径）

`to_ctor_upper_ns = application_ctor(105) 入口时刻 - dlopen 开始时刻`，包括加载、前置 libc 探针与整个 detector(104)；`window_ns` 则从 103 探针结束到 105 入口。没有改写 detector 来插入计时。该口径保证上界 <=5 ms 时 detector 已在预算内完成；上界 >5 ms 不能独立证明 detector 的精确入口或执行耗时超标，因此不能声称已定位 detector 自身耗时根因。

实际统计命令（退出 0；下表为相同数据的展开）：

```powershell
python -B -c "import json; from pathlib import Path; names=('final', 'continued', 'demo-final'); [(print('round='+n), [print(k, 'samples=', len(t['samples']), 'min_ns=', min(v[1] for v in t['samples']), 'max_ns=', max(v[1] for v in t['samples']), 'over_5ms=', sum(v[1]>5000000 for v in t['samples'])) for k,t in json.loads(Path('tests/main-entry/out/'+n+'/report.json').read_text(encoding='utf-8'))['timing'].items()]) for n in names]"
```

| 轮次 / 时间 (+0800) | 变体 | n | min_ns | max_ns | >5 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| final / 13:08:38 | library-debug | 10 | 2871510 | 4795365 | 0 |
| final / 13:08:38 | library-release | 10 | 3058698 | 5569844 | 1 |
| final / 13:08:38 | jni-debug | 10 | 2675573 | 4270209 | 0 |
| final / 13:08:38 | jni-release | 10 | 2028698 | 5315729 | 1 |
| continued / 13:36:06 | library-debug | 10 | 2822604 | 4007083 | 0 |
| continued / 13:36:06 | library-release | 10 | 2330261 | 3569323 | 0 |
| continued / 13:36:06 | jni-debug | 10 | 2290521 | 4392395 | 0 |
| continued / 13:36:06 | jni-release | 10 | 2924948 | 3834479 | 0 |
| demo-final / 13:38:25 | library-debug | 10 | 2808385 | 4456250 | 0 |
| demo-final / 13:38:25 | library-release | 10 | 2556146 | 3541875 | 0 |
| demo-final / 13:38:25 | jni-debug | 10 | 3013698 | 4348854 | 0 |
| demo-final / 13:38:25 | jni-release | 10 | 2883750 | 4996771 | 0 |

120 个样本中 2 个上界超过预算，后两轮各 40 个样本均未超预算。不能用复测成功覆盖首轮失败。首轮两次失败的命令和原始输出：

### library-release-timing-4 (final)

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-947fe7371c564853a0b12604c0fff171/entry-loader load /data/local/tmp/ndkp-entry-947fe7371c564853a0b12604c0fff171/library-release.so 0 1'
```

```text
exit=0
APP_CTOR pid=19567 libc_ok=1
APP_CTOR pid=19566 libc_ok=1
BUSINESS pid=19566 value=33
TIMING bracket=1 dlopen_ns=5753594 to_ctor_upper_ns=5569844 window_ns=4886823 order_ok=1 libc_ok=1
RESULT child=19566 signal=0 exit=0 timeout=0
```

### jni-release-timing-6 (final)

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-947fe7371c564853a0b12604c0fff171/entry-loader load /data/local/tmp/ndkp-entry-947fe7371c564853a0b12604c0fff171/jni-release.so 1 1'
```

```text
exit=0
APP_CTOR pid=19689 libc_ok=1
APP_CTOR pid=19688 libc_ok=1
JNI version=0x00010006
BUSINESS pid=19688 value=33
TIMING bracket=1 dlopen_ns=5539115 to_ctor_upper_ns=5315729 window_ns=4720364 order_ok=1 libc_ok=1
RESULT child=19688 signal=0 exit=0 timeout=0
```

两次失败中，`window_ns` 分别为 4,886,823 与 4,720,364 ns；该窗口本身均小于 5 ms，上界超预算还包含加载和前置探针。fork/wait/ptrace/线程创建在窗口中执行已由源码确认，但调度抖动与各阶段占比尚未分离，这部分性能根因未完成。

三轮原始 `to_ctor_upper_ns` 样本（每行 10 个，单位 ns）：

```text
final library-debug: 4218698, 3109792, 3449740, 3189948, 2937448, 4795365, 3028542, 2871510, 2878802, 2903803
final library-release: 3060885, 3058698, 3188333, 4045833, 5569844, 3473698, 3200000, 3288333, 3166145, 3197344
final jni-debug: 2976927, 3098906, 3078385, 4078281, 2907396, 4270209, 3507240, 2933541, 2675573, 3058334
final jni-release: 2028698, 3139636, 2927500, 3273698, 3155573, 3729740, 5315729, 2647552, 2903230, 3296302
continued library-debug: 4007083, 3125364, 3166614, 2976770, 2822604, 3680833, 3340156, 3000417, 3060885, 3281041
continued library-release: 3444948, 3451875, 3018281, 3016562, 3187969, 2893229, 3275052, 3016458, 3569323, 2330261
continued jni-debug: 3070677, 2953958, 2916563, 3281927, 4025417, 4392395, 2933906, 4013489, 2290521, 3184688
continued jni-release: 3334375, 3215469, 3037395, 3005677, 2924948, 3225469, 3029271, 3040833, 3834479, 3070573
demo-final library-debug: 3353594, 3087969, 3806197, 3238333, 2808385, 3292187, 4070573, 3098490, 4456250, 2857604
demo-final library-release: 3158021, 3328177, 3425208, 3057761, 2556146, 3384479, 3105104, 3541875, 3448230, 3296563
demo-final jni-debug: 3137188, 3337500, 3354115, 4348854, 3133594, 3241771, 3262343, 3373438, 4044375, 3013698
demo-final jni-release: 2958125, 2883750, 2969479, 3134167, 4996771, 3206823, 3389219, 4042708, 3133281, 3436198
```

## 最小 demo 与跨作用域修复交接

`device_minimal.c` 只有两个 ctor、一个导出算术函数和可选 main。正常对照与 debug/release 共六个产物均重新编译并在真机运行；`.so` 无 main，main 变体使用默认 auto 入口策略。以下输出证明重复来自检测插入位置后的 fork 返回路径：

### minimal-library-plain-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/minimal-library-plain.so 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=20411
MIN_APP_CTOR pid=20411
BUSINESS pid=20411 value=33
TIMING bracket=0 dlopen_ns=752552 to_ctor_upper_ns=-1 window_ns=-1 order_ok=0 libc_ok=0
RESULT child=20411 signal=0 exit=0 timeout=0
```

### minimal-library-debug-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/minimal-library-debug.so 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=20414
MIN_APP_CTOR pid=20415
MIN_APP_CTOR pid=20414
BUSINESS pid=20414 value=33
TIMING bracket=0 dlopen_ns=3593750 to_ctor_upper_ns=-1 window_ns=-1 order_ok=0 libc_ok=0
RESULT child=20414 signal=0 exit=0 timeout=0
```

### minimal-library-release-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader load /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/minimal-library-release.so 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=20419
MIN_APP_CTOR pid=20420
MIN_APP_CTOR pid=20419
BUSINESS pid=20419 value=33
TIMING bracket=0 dlopen_ns=3963750 to_ctor_upper_ns=-1 window_ns=-1 order_ok=0 libc_ok=0
RESULT child=20419 signal=0 exit=0 timeout=0
```

### minimal-main-plain-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader exec /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/minimal-main-plain 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=20424
MIN_APP_CTOR pid=20424
MIN_MAIN pid=20424
RESULT child=20424 signal=0 exit=0 timeout=0
```

### minimal-main-debug-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader exec /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/minimal-main-debug 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=20427
MIN_APP_CTOR pid=20427
MIN_MAIN pid=20428
MIN_MAIN pid=20427
RESULT child=20427 signal=0 exit=0 timeout=0
```

### minimal-main-release-normal

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/entry-loader exec /data/local/tmp/ndkp-entry-3e8af7b918ab4d04954136dfd37d51f6/minimal-main-release 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=20432
MIN_APP_CTOR pid=20432
MIN_MAIN pid=20433
MIN_MAIN pid=20432
RESULT child=20432 signal=0 exit=0 timeout=0
```

已确认根因：`DetectUtils.cpp` 的 `createPtraceSelfAttachFunc` 调用 fork，child 在 TRACEME/SIGSTOP 之后 `ret void`，parent 在 waitpid/CONT/创建监控线程后也 `ret void`。两者都会回到调用方；ctor 路径因此重复后置 ctor，main 路径因此重复 main。只给 child 加退出会改变现有“子进程承载业务、父进程监控”的设计，不能作为未经验证的修复。

交 Lead 的最小隔离候选 diff（**未应用、未编译、未真机验证**）：

```diff
--- a/obfuscation/llvm-21/Transforms/Obfuscation/IdaDetect.cpp
+++ b/obfuscation/llvm-21/Transforms/Obfuscation/IdaDetect.cpp
@@
-    // ptrace自附加反调试：fork子进程PTRACE_TRACEME，父进程作为tracer
-    // 外部进程无法再ptrace附加，监控线程检测TracerPid是否被剥离
-    Function *PtraceSelfAttachFunc = DetectUtils::createPtraceSelfAttachFunc(M, ReportFunc);
@@
-    Function *Checks[] = {CheckFunc, TracerPidCheckFunc, PtraceSelfAttachFunc};
+    Function *Checks[] = {CheckFunc, TracerPidCheckFunc};
```

该候选保留启动时端口和 TracerPid 检查，停用自附加监控，因而改变了主动阻止后续 ptrace 附加的行为；是否接受该取舍或重做监控模型由 Lead/owner 决定。若采用，必须同步 llvm-21、llvm-project 构建副本、llvm-20，并重新验证 kill、延迟、一次执行语义。当前任务没有改动这些文件。

另外，原样生成的 LLVM IR 读回编译失败，独立诊断证据如下（不影响 C 直接编译生成的已测试 ELF，但不算 IR 验证通过）：

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Android\Sdk\ndk\30.0.16248370\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\library-debug.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\demo-final\ir-roundtrip.o'
```

```text
exit=1
[stderr]
error: invalid LLVM IR input: Cannot allocate unsized type
  %16 = alloca %pthread_t, align 8

1 error generated.
```

根因是 `createPtraceSelfAttachFunc` 用 opaque `%pthread_t` 创建 alloca；Android ABI 的实际 pthread_t 存储类型和 pthread_create 声明需由 DetectUtils.cpp owner 修复。

## 未完成 / 已知限制

- a 项未通过；d 项保守上界预算未通过，精确 detector 入口/执行时间和调度抖动根因未隔离。本次不构成发布通过结论。
- 调试器验证覆盖启动前已被 ptrace 的路径；未覆盖 dlopen 后才附加、SIGKILL 被拦截后的 fallback exit_group(127)、端口检测的单独触发矩阵。
- 设备 strace 4.25 对带 fork 的 loader 会挂起，kill 证据使用内置 ptrace syscall tracer。
- JNI 仅验证 dlopen+dlsym 显式调用；未覆盖 Java VM、真实 app、System.loadLibrary、多线程 dlopen 或热卸载。
- 只验证上述 LLVM 21 二进制、此 arm64 真机和 NDK r30；LLVM 20 未编译验证，其他 ABI 未做真机验证。
- 所有 overlay 修复候选均未应用；没有修改写作用域以外的文件。


## 分段计时与 kill fallback 补充（2026-12-01）

本节更新前述“fallback 未验证”和“阶段尚未分离”的边界；之前的历史结果原样保留。仍只修改测试，未修改 pass 或重建 Clang。SHA256 仍为 `3314257f79affbacde1ed8642a0ff3a7c8cba78e1b1ebce269bd63d69ab60c1e`。机型 GM1901 / OnePlus 7；getprop 为 Android 17 / API 37 / arm64-v8a，系统版本属性与 fingerprint 的不一致仍未核实。所有产物重新从 C 编译，NDK r30 lld 链接，无 rootdetect。

实际入口命令：

```powershell
python -B -m unittest discover -s tests/main-entry -p test_device_check.py -v
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --samples 30 --out tests/main-entry/out/phases-fallback
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --samples 1 --out tests/main-entry/out/loader-check
```

```text
Ran 5 tests / OK
phases-fallback: a 未通过 / b 通过 / c 通过 / d 未通过 / e-kill-fallback 通过；进程退出 1
loader-check: a 未通过 / b 通过 / c 通过 / d 通过（仅四个功能复测样本）/ e-kill-fallback 通过；进程退出 1
两轮 device-clean-files / device-clean-directory 均 exit=0
```

`phases-fallback` 是每变体 30 次的分段测量。初次故障注入时会把 kill 的 syscall 返回停止时的寄存器也打印成 RAW_KILL（x0 已变为返回值 0，不能当作另一次调用）；随后将输出过滤为自身 kill(pid,9) 的参数匹配，在 `loader-check` 用最终 loader 复验了全部 8 个 fallback 和 SIGKILL 场景。因此计时分析使用前一轮 120 个无外部 tracer 的样本，最终 kill 证据使用后一轮，功能复验的四个时间值不混入统计。

### 父子进程身份与正常加载（a 仍未通过）

103 ctor 保存原始 PID，105 ctor 打印当前 PID、PPID、原始 PID。`.so` 的两个后置 ctor 共享同一个 origin，新增进程的 PPID 等于 origin，证明 fork 发生在前置与后置 ctor 之间；main 默认策略仍重复业务。

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader load /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/library-debug.so 0 1'
```

```text
exit=0
APP_CTOR pid=21234 libc_ok=1
APP_CTOR pid=21233 libc_ok=1
APP_ORIGIN pid=21233 ppid=21231 origin=21233
APP_ORIGIN pid=21234 ppid=21233 origin=21233
BUSINESS pid=21233 value=33
TIMING bracket=1 dlopen_ns=4487396 to_ctor_upper_ns=4172604 window_ns=3518437 order_ok=1 libc_ok=1
PHASES pid=21233 load_ns=625209 probe_ns=28958 detect_window_ns=3518437 post_ns=314792 total_ns=4487396
RESULT child=21233 signal=0 exit=0 timeout=0
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader exec /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/main-debug 0 0'
```

```text
exit=0
APP_CTOR pid=21289 libc_ok=1
APP_ORIGIN pid=21289 ppid=21287 origin=21289
BUSINESS pid=21290 value=33
BUSINESS pid=21289 value=33
RESULT child=21289 signal=0 exit=0 timeout=0
```

### 分段结果与预算（d 仍未通过）

新增 PHASES 字段均以 CLOCK_MONOTONIC 的相邻边界相减：load 为 dlopen 开始→103 入口，probe 为 103 入口→探针结束，detect_window 为探针结束→105 入口，post 为 105 入口→dlopen 返回（含 fixture 打印）。脚本拒绝缺样本、重复样本、PID 不属于监督 child、分段和不等于总时长或与旧 TIMING 不一致的证据；本轮 120/120 样本通过这些一致性检查。

这里的 load 仍包含 Android linker 在前置 ctor 前的全部工作，detect_window 包含 ctor 调用和调度，并非单条检测 helper 的精确执行时间。新增 PID/时钟探针也有开销，不能将本轮数字无条件等同于无探针生产性能。

| 变体 | n | 到 105 入口最小 ns | 到 105 入口最大 ns | >5ms | load 最大 ns | probe 最大 ns | detect_window 最大 ns | detect_window >5ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| library-debug | 30 | 2170364 | 5272188 | 1 | 833593 | 49896 | 4700313 | 0 |
| library-release | 30 | 2647083 | 4214532 | 0 | 977083 | 43490 | 3594219 | 0 |
| jni-debug | 30 | 2064635 | 4715834 | 0 | 1043907 | 79479 | 3605781 | 0 |
| jni-release | 30 | 2918646 | 5000833 | 1 | 886562 | 54167 | 4405417 | 0 |

本轮额外 120 个无外部 tracer 的样本有 2 个超过到 105 入口的 5 ms 上界。两次均由小于 5 ms 的检测窗口加加载/探针共同组成；不能只归因于 detector 自身。原始命令与输出：

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-87c9be66189943d18e8f2bd06f8495aa/entry-loader load /data/local/tmp/ndkp-entry-87c9be66189943d18e8f2bd06f8495aa/library-debug.so 0 1'
```

```text
exit=0
APP_CTOR pid=20608 libc_ok=1
APP_ORIGIN pid=20608 ppid=20607 origin=20607
APP_CTOR pid=20607 libc_ok=1
APP_ORIGIN pid=20607 ppid=20605 origin=20607
BUSINESS pid=20607 value=33
TIMING bracket=1 dlopen_ns=5502240 to_ctor_upper_ns=5272188 window_ns=4700313 order_ok=1 libc_ok=1
PHASES pid=20607 load_ns=544427 probe_ns=27448 detect_window_ns=4700313 post_ns=230052 total_ns=5502240
RESULT child=20607 signal=0 exit=0 timeout=0
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-87c9be66189943d18e8f2bd06f8495aa/entry-loader load /data/local/tmp/ndkp-entry-87c9be66189943d18e8f2bd06f8495aa/jni-release.so 1 1'
```

```text
exit=0
APP_CTOR pid=21012 libc_ok=1
APP_ORIGIN pid=21012 ppid=21011 origin=21011
APP_CTOR pid=21011 libc_ok=1
APP_ORIGIN pid=21011 ppid=21009 origin=21011
JNI version=0x00010006
BUSINESS pid=21011 value=33
TIMING bracket=1 dlopen_ns=5670312 to_ctor_upper_ns=5000833 window_ns=4405417 order_ok=1 libc_ok=1
PHASES pid=21011 load_ns=562187 probe_ns=33229 detect_window_ns=4405417 post_ns=669479 total_ns=5670312
RESULT child=21011 signal=0 exit=0 timeout=0
```

前述旧三轮 120 个样本也有 2 个上界超预算。合并按“是否全部满足保守上界”判断仍未通过；由于探针有变化，性能分布分别呈现，不以合并分布估计平均值或分位数。ptrace 控制组自身耗时可达约 98 ms，明确不纳入无调试器的 5 ms 预算。

本轮原始分段数据（CSV，所有时长单位 ns）：

```csv
variant,sample,load_ns,probe_ns,detect_window_ns,post_ns,total_ns,to_ctor_upper_ns
library-debug,0,576458,45729,3385834,135208,4143229,4008021
library-debug,1,617604,30417,2761094,147708,3556823,3409115
library-debug,2,653333,31875,2427813,346198,3459219,3113021
library-debug,3,631041,46719,2585417,267812,3530989,3263177
library-debug,4,833593,45000,3210209,661093,4749895,4088802
library-debug,5,672760,31875,3291042,3306615,7302292,3995677
library-debug,6,673125,29947,3441303,172291,4316666,4144375
library-debug,7,697552,35104,2504584,1539427,4776667,3237240
library-debug,8,558750,28959,2296614,408750,3293073,2884323
library-debug,9,566041,32969,2370573,842292,3811875,2969583
library-debug,10,604948,29063,2394323,265885,3294219,3028334
library-debug,11,601511,33020,3311667,210729,4156927,3946198
library-debug,12,576718,28594,2504896,623125,3733333,3110208
library-debug,13,610937,29271,2279687,1030990,3950885,2919895
library-debug,14,714219,31354,2484427,144948,3374948,3230000
library-debug,15,643229,43438,2416146,221510,3324323,3102813
library-debug,16,546198,29375,2416979,1153386,4145938,2992552
library-debug,17,626459,27864,2426771,203646,3284740,3081094
library-debug,18,710260,41719,2677291,1167396,4596666,3429270
library-debug,19,671927,34271,2638281,905573,4250052,3344479
library-debug,20,563907,34062,2542188,1015677,4155834,3140157
library-debug,21,566823,28177,2538333,263021,3396354,3133333
library-debug,22,702708,36823,2985208,212709,3937448,3724739
library-debug,23,620781,34271,2693333,714948,4063333,3348385
library-debug,24,544427,27448,4700313,230052,5502240,5272188
library-debug,25,601927,33125,2381719,403386,3420157,3016771
library-debug,26,649584,49896,2250416,948229,3898125,2949896
library-debug,27,485312,26719,1658333,810365,2980729,2170364
library-debug,28,740469,31823,2307760,993907,4073959,3080052
library-debug,29,578958,31615,2633594,146614,3390781,3244167
library-release,0,651562,34896,2797292,203021,3686771,3483750
library-release,1,780989,43490,2339114,246459,3410052,3163593
library-release,2,591614,28438,3521093,1779480,5920625,4141145
library-release,3,611146,35729,3548802,271771,4467448,4195677
library-release,4,555885,27500,2063698,451823,3098906,2647083
library-release,5,622291,32605,2478281,582656,3715833,3133177
library-release,6,660833,32865,2795573,920052,4409323,3489271
library-release,7,592188,28125,3594219,238489,4453021,4214532
library-release,8,602969,25468,2140782,207239,2976458,2769219
library-release,9,707552,35677,2287396,283490,3314115,3030625
library-release,10,607656,33490,2432865,254322,3328333,3074011
library-release,11,977083,40938,2241822,169636,3429479,3259843
library-release,12,682656,36354,2357344,835521,3911875,3076354
library-release,13,656146,33490,2618698,230312,3538646,3308334
library-release,14,728593,41198,2677657,250781,3698229,3447448
library-release,15,674739,29531,2384428,864791,3953489,3088698
library-release,16,566094,31145,2362448,187865,3147552,2959687
library-release,17,562448,25417,2386562,208333,3182760,2974427
library-release,18,615833,33125,2536354,238802,3424114,3185312
library-release,19,671666,29584,2676458,569375,3947083,3377708
library-release,20,574687,34480,2304270,326303,3239740,2913437
library-release,21,650729,30416,2340938,225885,3247968,3022083
library-release,22,608437,28177,2296302,200313,3133229,2932916
library-release,23,580365,38593,2496667,140573,3256198,3115625
library-release,24,608802,31510,2390781,191094,3222187,3031093
library-release,25,568229,28542,2278020,186042,3060833,2874791
library-release,26,708177,34219,2349010,344740,3436146,3091406
library-release,27,544167,27083,2356615,175937,3103802,2927865
library-release,28,556770,29115,2518125,1168594,4272604,3104010
library-release,29,507864,28542,2796094,310364,3642864,3332500
jni-debug,0,693021,30990,2923020,359115,4006146,3647031
jni-debug,1,546198,29271,2520104,184062,3279635,3095573
jni-debug,2,728854,35469,2303958,325521,3393802,3068281
jni-debug,3,535208,28490,3399531,271875,4235104,3963229
jni-debug,4,615521,34218,2641094,295938,3586771,3290833
jni-debug,5,1043907,66146,3605781,386406,5102240,4715834
jni-debug,6,578437,39219,2893594,181666,3692916,3511250
jni-debug,7,685729,34792,2635417,435573,3791511,3355938
jni-debug,8,649166,36667,2695364,1171667,4552864,3381197
jni-debug,9,645052,27709,2378802,1758906,4810469,3051563
jni-debug,10,516093,31250,2370157,322552,3240052,2917500
jni-debug,11,560052,28958,2426719,779115,3794844,3015729
jni-debug,12,782604,41354,2386458,941563,4151979,3210416
jni-debug,13,577708,29844,3549583,265104,4422239,4157135
jni-debug,14,833698,68958,2732136,443281,4078073,3634792
jni-debug,15,552136,29896,2363333,619479,3564844,2945365
jni-debug,16,578333,28125,2383386,427916,3417760,2989844
jni-debug,17,828021,79479,2323021,241458,3471979,3230521
jni-debug,18,577657,31927,2460000,166198,3235782,3069584
jni-debug,19,529375,31458,2507605,1332760,4401198,3068438
jni-debug,20,473177,26250,1565208,283959,2348594,2064635
jni-debug,21,639844,33177,2651458,343854,3668333,3324479
jni-debug,22,537760,28334,2439791,311146,3317031,3005885
jni-debug,23,546250,31250,2440521,275364,3293385,3018021
jni-debug,24,549739,26250,2162657,360677,3099323,2738646
jni-debug,25,523178,34427,2293073,242239,3092917,2850678
jni-debug,26,502552,28698,2320937,174948,3027135,2852187
jni-debug,27,605365,28646,2486927,391562,3512500,3120938
jni-debug,28,571615,29844,2340468,193021,3134948,2941927
jni-debug,29,688855,40833,2707135,366667,3803490,3436823
jni-release,0,595469,30000,2457292,224427,3307188,3082761
jni-release,1,627396,36875,2388386,1726145,4778802,3052657
jni-release,2,735000,34219,2515573,258125,3542917,3284792
jni-release,3,652344,36354,2814792,248072,3751562,3503490
jni-release,4,547500,29583,2639844,1254115,4471042,3216927
jni-release,5,886562,44323,2978594,1650521,5560000,3909479
jni-release,6,584115,29062,2502500,1235729,4351406,3115677
jni-release,7,808281,53021,2857760,236771,3955833,3719062
jni-release,8,576979,33698,2655833,763698,4030208,3266510
jni-release,9,666510,32865,2546771,302239,3548385,3246146
jni-release,10,562187,33229,4405417,669479,5670312,5000833
jni-release,11,550677,28646,2575677,340417,3495417,3155000
jni-release,12,596875,31406,2532032,356197,3516510,3160313
jni-release,13,630781,29636,2318489,809323,3788229,2978906
jni-release,14,573073,34271,2446094,224166,3277604,3053438
jni-release,15,612500,32812,2434427,874480,3954219,3079739
jni-release,16,649740,54167,2761562,1001771,4467240,3465469
jni-release,17,590105,27760,2300781,250156,3168802,2918646
jni-release,18,615521,34739,2379584,222083,3251927,3029844
jni-release,19,523750,25781,2465000,719375,3733906,3014531
jni-release,20,561823,28750,2436823,285416,3312812,3027396
jni-release,21,671303,40260,2712656,240573,3664792,3424219
jni-release,22,671979,25000,2431354,244219,3372552,3128333
jni-release,23,526302,27656,3546979,251667,4352604,4100937
jni-release,24,564479,27344,3482812,1781927,5856562,4074635
jni-release,25,643906,34480,2375156,223854,3277396,3053542
jni-release,26,680989,41302,2444219,178490,3345000,3166510
jni-release,27,564323,28437,2527084,156250,3276094,3119844
jni-release,28,690364,36198,2501719,215833,3444114,3228281
jni-release,29,613646,33802,2678855,353697,3680000,3326303
```

### SIGKILL 未送达时的 exit_group fallback：通过

`trace-fallback` 在测试监督子进程的 syscall 参数匹配到 kill(child,9) 时，用 PTRACE_SETREGSET 把 signal 改成 0。内核实际执行 kill(child,0)，不发送终止信号；随后观察原样 detector 调用 arm64 syscall 94，即 exit_group(127)。脚本要求 tracer PID、kill PID、故障注入 PID、exit_group PID、最终退出 PID 全部相同；不能由监督进程的清理或随意返回 127 代替。

这是 SIGKILL 未送达的故障注入；没有模拟 kill 返回 EPERM/ESRCH，也没有拦截 exit_group。本路径说明即使 kill 未终止进程，实际 fallback 仍会退出。final loader 对 8 个变体结果：

| 变体 | 常规 ptrace adb exit | fallback adb exit | signal / exit |
| --- | ---: | ---: | --- |
| library-debug | 137 | 127 | 0 / 127 |
| library-release | 137 | 127 | 0 / 127 |
| jni-debug | 137 | 127 | 0 / 127 |
| jni-release | 137 | 127 | 0 / 127 |
| main-debug | 137 | 127 | 0 / 127 |
| main-release | 137 | 127 | 0 / 127 |
| main-ctor-debug | 137 | 127 | 0 / 127 |
| main-ctor-release | 137 | 127 | 0 / 127 |

debug 每次均有报告，release 每次均无报告；main auto 策略在 main 中检测，因此应用 ctor 先运行；其余 ctor 策略在检测触发后未执行应用 ctor。所有 fallback 中均未执行业务。以下是全部八个最终命令与输出：

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader load /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/library-debug.so 0 1 trace-fallback'
```

```text
exit=127
TRACER attached child=21241
RAW_KILL caller=21241 target=21241 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21241
RAW_EXIT_GROUP caller=21241 code=127
RESULT child=21241 signal=0 exit=127 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader load /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/library-release.so 0 1 trace-fallback'
```

```text
exit=127
TRACER attached child=21252
RAW_KILL caller=21252 target=21252 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21252
RAW_EXIT_GROUP caller=21252 code=127
RESULT child=21252 signal=0 exit=127 timeout=0
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader load /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/jni-debug.so 1 1 trace-fallback'
```

```text
exit=127
TRACER attached child=21269
RAW_KILL caller=21269 target=21269 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21269
RAW_EXIT_GROUP caller=21269 code=127
RESULT child=21269 signal=0 exit=127 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader load /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/jni-release.so 1 1 trace-fallback'
```

```text
exit=127
TRACER attached child=21280
RAW_KILL caller=21280 target=21280 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21280
RAW_EXIT_GROUP caller=21280 code=127
RESULT child=21280 signal=0 exit=127 timeout=0
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader exec /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/main-debug 0 0 trace-fallback'
```

```text
exit=127
TRACER attached child=21297
APP_CTOR pid=21297 libc_ok=1
APP_ORIGIN pid=21297 ppid=21295 origin=21297
RAW_KILL caller=21297 target=21297 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21297
RAW_EXIT_GROUP caller=21297 code=127
RESULT child=21297 signal=0 exit=127 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader exec /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/main-release 0 0 trace-fallback'
```

```text
exit=127
TRACER attached child=21308
APP_CTOR pid=21308 libc_ok=1
APP_ORIGIN pid=21308 ppid=21306 origin=21308
RAW_KILL caller=21308 target=21308 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21308
RAW_EXIT_GROUP caller=21308 code=127
RESULT child=21308 signal=0 exit=127 timeout=0
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader exec /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/main-ctor-debug 0 0 trace-fallback'
```

```text
exit=127
TRACER attached child=21325
RAW_KILL caller=21325 target=21325 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21325
RAW_EXIT_GROUP caller=21325 code=127
RESULT child=21325 signal=0 exit=127 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/entry-loader exec /data/local/tmp/ndkp-entry-493d3fc805794830a633c875e4771da5/main-ctor-release 0 0 trace-fallback'
```

```text
exit=127
TRACER attached child=21336
RAW_KILL caller=21336 target=21336 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21336
RAW_EXIT_GROUP caller=21336 code=127
RESULT child=21336 signal=0 exit=127 timeout=0
```

### 未完成 / 已知限制（本轮更新）

- a 仍未通过，未修复父子分支同时返回的 pass 缺陷；没有新的 overlay 修改或已验证修复。
- d 仍未通过保守上界预算。已把加载、探针、检测窗口、返回阶段分开，但尚未测量检测 ctor 本体精确入口/出口、单个 syscall/线程创建和调度各自的占比。
- fallback 只模拟信号被替换为 0，不代表已覆盖 kill 返回错误、任意 seccomp 策略或所有降级分支。外部调试器是在 dlopen/exec 前建立，加载后才附加仍未验证。
- 当前 PID 身份输出证明应用 ctor 重复；监督程序在主 child 退出后会清理其进程组，因此不能据此推断派生进程长期存活或长期业务行为。
- JNI 仍是显式 dlsym 调用；真实 JVM/APK、多线程加载、热卸载未验证。opaque pthread_t IR 问题仍未修复；LLVM 20 未编译验证，其他 ABI 未做真机验证。


## pass 修复后验证（2026-12-01）

本节对应新版 Clang SHA256 `d06e4c019212617eb8477da948b504cc9e684e0edc9fb3467aa885305cb42077`。旧版本失败记录保留，不能用于描述修复后的结果。开发代理删除 fork 自附加 helper 及唯一调用，保留端口与 TracerPid 启动检查；同步修复通用 pthread helper 的目标字长存储和线程返回类型。主动自附加/持续 tracer 监控停用，启动后附加不再由旧机制阻止或报告。

设备为 OnePlus GM1901 / OnePlus 7；getprop Android 17 / API 37 / arm64-v8a，SELinux Enforcing；fingerprint 仍含 Android 12，系统版本未独立核实。NDK r30 30.0.16248370。未启用 rootdetect。候选 NDK 位于 out/pass-fix-ndk，仅在测试目录安装新版 Clang，sysroot、lib、build 仍来自官方 NDK。

### 构建与三处同步

```text
[Build] log=F:\Project\android\LLVM-Patch\tests\main-entry\out\idadetect-pass-fix-build-20261201-142701.log
[Build] waiting for /tmp/ndkp-build.lock
[Build] lock acquired; timeout 900s ninja -C build clang
[1/4] Building CXX object lib\Transforms\Obfuscation\CMakeFiles\obj.Obfuscation.dir\IdaDetect.cpp.obj
[2/4] Building CXX object lib\Transforms\Obfuscation\CMakeFiles\obj.Obfuscation.dir\DetectUtils.cpp.obj
[3/4] Linking CXX static library lib\Obfuscation.lib
[4/4] Linking CXX executable bin\clang.exe
[Build] lock released; ninja exit=0
[Build] finished=2026-12-01T14:27:13.6527353+08:00 exit=0
```

三份 DetectUtils.cpp MD5 `eb29bc499c597c468fcae7f39928b7d2`，IdaDetect.cpp `116af0049b798e8a9eb77e43bc4f6418`，DetectUtils.h `588ee1a50e0d5ad87ae6b2f8067ce1c0`；同组逐字节一致，全部 LF。相对于派发时快照，每份 DetectUtils.cpp +4/-281，IdaDetect.cpp +4/-5，头文件 +0/-9；git diff 另包含既有并行变更。

### 命令与总体结果

```powershell
python -B -m unittest discover -s tests/main-entry -p test_device_check.py -v
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk tests/main-entry/out/pass-fix-ndk --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --samples 10 --out tests/main-entry/out/pass-fix-device
```

```text
Ran 5 tests / OK
device_check.py exit=0
f-ir-roundtrip: 通过 — All eight protected fixtures: emitted LLVM IR compiles back to an object
a-normal: 通过 — Original PID preserved; exactly one libc-ready app ctor and one business call with value 33
b-debugger-kill: 通过 — ptrace syscall tracer; self kill(SIGKILL), supervisor signal=9/exit=-1, adb exit=137; debug report/release silence
c-order-libc: 通过 — Actual linked init_array: pre/libc(103) < detector(104) < app(105); no classes.dex; runtime brackets checked
d-budget: 通过 — CLOCK_MONOTONIC dlopen start to app ctor(105), an upper bound on arrival/completion of detector(104); every sample <=5 ms
e-kill-fallback: 通过 — ptrace replaces self kill(pid,9) with kill(pid,0); unchanged detector must call exit_group(127)
device-clean-files: exit=0
device-clean-directory: exit=0
```

### 四项验收与 fallback 的命令、输出

以下逐命令保留三类 fixture 正常路径、8 个 protected kill/fallback 和最小 demo 的原始输出。完整机器报告在 out/pass-fix-device/report.json。

**library-plain-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/library-plain.so 0 1'
```

```text
exit=0
APP_CTOR pid=21446 libc_ok=1
APP_ORIGIN pid=21446 ppid=21444 origin=21446
BUSINESS pid=21446 value=33
TIMING bracket=1 dlopen_ns=857968 to_ctor_upper_ns=685156 window_ns=313 order_ok=1 libc_ok=1
PHASES pid=21446 load_ns=655156 probe_ns=29687 detect_window_ns=313 post_ns=172812 total_ns=857968
RESULT child=21446 signal=0 exit=0 timeout=0
```

**library-debug-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/library-debug.so 0 1'
```

```text
exit=0
APP_CTOR pid=21452 libc_ok=1
APP_ORIGIN pid=21452 ppid=21450 origin=21452
BUSINESS pid=21452 value=33
TIMING bracket=1 dlopen_ns=3362344 to_ctor_upper_ns=3066719 window_ns=2237396 order_ok=1 libc_ok=1
PHASES pid=21452 load_ns=799792 probe_ns=29531 detect_window_ns=2237396 post_ns=295625 total_ns=3362344
RESULT child=21452 signal=0 exit=0 timeout=0
```

**library-debug-traced**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/library-debug.so 0 1 trace'
```

```text
exit=137
TRACER attached child=21482
RAW_KILL caller=21482 target=21482 signal=9
RESULT child=21482 signal=9 exit=-1 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

**library-debug-fallback**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/library-debug.so 0 1 trace-fallback'
```

```text
exit=127
TRACER attached child=21485
RAW_KILL caller=21485 target=21485 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21485
RAW_EXIT_GROUP caller=21485 code=127
RESULT child=21485 signal=0 exit=127 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

**library-release-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/library-release.so 0 1'
```

```text
exit=0
APP_CTOR pid=21488 libc_ok=1
APP_ORIGIN pid=21488 ppid=21486 origin=21488
BUSINESS pid=21488 value=33
TIMING bracket=1 dlopen_ns=2618229 to_ctor_upper_ns=2473593 window_ns=1706718 order_ok=1 libc_ok=1
PHASES pid=21488 load_ns=730000 probe_ns=36875 detect_window_ns=1706718 post_ns=144636 total_ns=2618229
RESULT child=21488 signal=0 exit=0 timeout=0
```

**library-release-traced**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/library-release.so 0 1 trace'
```

```text
exit=137
TRACER attached child=21518
RAW_KILL caller=21518 target=21518 signal=9
RESULT child=21518 signal=9 exit=-1 timeout=0
```

**library-release-fallback**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/library-release.so 0 1 trace-fallback'
```

```text
exit=127
TRACER attached child=21521
RAW_KILL caller=21521 target=21521 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21521
RAW_EXIT_GROUP caller=21521 code=127
RESULT child=21521 signal=0 exit=127 timeout=0
```

**jni-plain-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/jni-plain.so 1 1'
```

```text
exit=0
APP_CTOR pid=21524 libc_ok=1
APP_ORIGIN pid=21524 ppid=21522 origin=21524
JNI version=0x00010006
BUSINESS pid=21524 value=33
TIMING bracket=1 dlopen_ns=781875 to_ctor_upper_ns=619948 window_ns=365 order_ok=1 libc_ok=1
PHASES pid=21524 load_ns=593385 probe_ns=26198 detect_window_ns=365 post_ns=161927 total_ns=781875
RESULT child=21524 signal=0 exit=0 timeout=0
```

**jni-debug-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/jni-debug.so 1 1'
```

```text
exit=0
APP_CTOR pid=21530 libc_ok=1
APP_ORIGIN pid=21530 ppid=21528 origin=21530
JNI version=0x00010006
BUSINESS pid=21530 value=33
TIMING bracket=1 dlopen_ns=2419532 to_ctor_upper_ns=2094844 window_ns=1531927 order_ok=1 libc_ok=1
PHASES pid=21530 load_ns=531094 probe_ns=31823 detect_window_ns=1531927 post_ns=324688 total_ns=2419532
RESULT child=21530 signal=0 exit=0 timeout=0
```

**jni-debug-traced**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/jni-debug.so 1 1 trace'
```

```text
exit=137
TRACER attached child=21560
RAW_KILL caller=21560 target=21560 signal=9
RESULT child=21560 signal=9 exit=-1 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

**jni-debug-fallback**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/jni-debug.so 1 1 trace-fallback'
```

```text
exit=127
TRACER attached child=21563
RAW_KILL caller=21563 target=21563 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21563
RAW_EXIT_GROUP caller=21563 code=127
RESULT child=21563 signal=0 exit=127 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

**jni-release-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/jni-release.so 1 1'
```

```text
exit=0
APP_CTOR pid=21566 libc_ok=1
APP_ORIGIN pid=21566 ppid=21564 origin=21566
JNI version=0x00010006
BUSINESS pid=21566 value=33
TIMING bracket=1 dlopen_ns=2870365 to_ctor_upper_ns=2590625 window_ns=1845416 order_ok=1 libc_ok=1
PHASES pid=21566 load_ns=705782 probe_ns=39427 detect_window_ns=1845416 post_ns=279740 total_ns=2870365
RESULT child=21566 signal=0 exit=0 timeout=0
```

**jni-release-traced**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/jni-release.so 1 1 trace'
```

```text
exit=137
TRACER attached child=21596
RAW_KILL caller=21596 target=21596 signal=9
RESULT child=21596 signal=9 exit=-1 timeout=0
```

**jni-release-fallback**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/jni-release.so 1 1 trace-fallback'
```

```text
exit=127
TRACER attached child=21599
RAW_KILL caller=21599 target=21599 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21599
RAW_EXIT_GROUP caller=21599 code=127
RESULT child=21599 signal=0 exit=127 timeout=0
```

**main-plain-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-plain 0 0'
```

```text
exit=0
APP_CTOR pid=21602 libc_ok=1
APP_ORIGIN pid=21602 ppid=21600 origin=21602
BUSINESS pid=21602 value=33
RESULT child=21602 signal=0 exit=0 timeout=0
```

**main-debug-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-debug 0 0'
```

```text
exit=0
APP_CTOR pid=21608 libc_ok=1
APP_ORIGIN pid=21608 ppid=21606 origin=21608
BUSINESS pid=21608 value=33
RESULT child=21608 signal=0 exit=0 timeout=0
```

**main-debug-traced**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-debug 0 0 trace'
```

```text
exit=137
TRACER attached child=21611
APP_CTOR pid=21611 libc_ok=1
APP_ORIGIN pid=21611 ppid=21609 origin=21611
RAW_KILL caller=21611 target=21611 signal=9
RESULT child=21611 signal=9 exit=-1 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

**main-debug-fallback**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-debug 0 0 trace-fallback'
```

```text
exit=127
TRACER attached child=21614
APP_CTOR pid=21614 libc_ok=1
APP_ORIGIN pid=21614 ppid=21612 origin=21614
RAW_KILL caller=21614 target=21614 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21614
RAW_EXIT_GROUP caller=21614 code=127
RESULT child=21614 signal=0 exit=127 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

**main-release-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-release 0 0'
```

```text
exit=0
APP_CTOR pid=21617 libc_ok=1
APP_ORIGIN pid=21617 ppid=21615 origin=21617
BUSINESS pid=21617 value=33
RESULT child=21617 signal=0 exit=0 timeout=0
```

**main-release-traced**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-release 0 0 trace'
```

```text
exit=137
TRACER attached child=21620
APP_CTOR pid=21620 libc_ok=1
APP_ORIGIN pid=21620 ppid=21618 origin=21620
RAW_KILL caller=21620 target=21620 signal=9
RESULT child=21620 signal=9 exit=-1 timeout=0
```

**main-release-fallback**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-release 0 0 trace-fallback'
```

```text
exit=127
TRACER attached child=21624
APP_CTOR pid=21624 libc_ok=1
APP_ORIGIN pid=21624 ppid=21622 origin=21624
RAW_KILL caller=21624 target=21624 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21624
RAW_EXIT_GROUP caller=21624 code=127
RESULT child=21624 signal=0 exit=127 timeout=0
```

**main-ctor-plain-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-ctor-plain 0 0'
```

```text
exit=0
APP_CTOR pid=21627 libc_ok=1
APP_ORIGIN pid=21627 ppid=21625 origin=21627
BUSINESS pid=21627 value=33
RESULT child=21627 signal=0 exit=0 timeout=0
```

**main-ctor-debug-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-ctor-debug 0 0'
```

```text
exit=0
APP_CTOR pid=21633 libc_ok=1
APP_ORIGIN pid=21633 ppid=21631 origin=21633
BUSINESS pid=21633 value=33
RESULT child=21633 signal=0 exit=0 timeout=0
```

**main-ctor-debug-traced**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-ctor-debug 0 0 trace'
```

```text
exit=137
TRACER attached child=21636
RAW_KILL caller=21636 target=21636 signal=9
RESULT child=21636 signal=9 exit=-1 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

**main-ctor-debug-fallback**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-ctor-debug 0 0 trace-fallback'
```

```text
exit=127
TRACER attached child=21639
RAW_KILL caller=21639 target=21639 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21639
RAW_EXIT_GROUP caller=21639 code=127
RESULT child=21639 signal=0 exit=127 timeout=0
[stderr]
A-Protector
Protection v1.2.0
[AProtect] Debugger detected, exiting.
```

**main-ctor-release-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-ctor-release 0 0'
```

```text
exit=0
APP_CTOR pid=21642 libc_ok=1
APP_ORIGIN pid=21642 ppid=21640 origin=21642
BUSINESS pid=21642 value=33
RESULT child=21642 signal=0 exit=0 timeout=0
```

**main-ctor-release-traced**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-ctor-release 0 0 trace'
```

```text
exit=137
TRACER attached child=21645
RAW_KILL caller=21645 target=21645 signal=9
RESULT child=21645 signal=9 exit=-1 timeout=0
```

**main-ctor-release-fallback**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/main-ctor-release 0 0 trace-fallback'
```

```text
exit=127
TRACER attached child=21648
RAW_KILL caller=21648 target=21648 signal=9
FAULT_INJECT kill_signal=9 replacement=0 child=21648
RAW_EXIT_GROUP caller=21648 code=127
RESULT child=21648 signal=0 exit=127 timeout=0
```

**minimal-library-plain-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/minimal-library-plain.so 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=21651
MIN_APP_CTOR pid=21651
BUSINESS pid=21651 value=33
TIMING bracket=0 dlopen_ns=995052 to_ctor_upper_ns=-1 window_ns=-1 order_ok=0 libc_ok=0
RESULT child=21651 signal=0 exit=0 timeout=0
```

**minimal-library-debug-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/minimal-library-debug.so 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=21654
MIN_APP_CTOR pid=21654
BUSINESS pid=21654 value=33
TIMING bracket=0 dlopen_ns=2783021 to_ctor_upper_ns=-1 window_ns=-1 order_ok=0 libc_ok=0
RESULT child=21654 signal=0 exit=0 timeout=0
```

**minimal-library-release-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader load /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/minimal-library-release.so 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=21657
MIN_APP_CTOR pid=21657
BUSINESS pid=21657 value=33
TIMING bracket=0 dlopen_ns=2510260 to_ctor_upper_ns=-1 window_ns=-1 order_ok=0 libc_ok=0
RESULT child=21657 signal=0 exit=0 timeout=0
```

**minimal-main-plain-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/minimal-main-plain 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=21660
MIN_APP_CTOR pid=21660
MIN_MAIN pid=21660
RESULT child=21660 signal=0 exit=0 timeout=0
```

**minimal-main-debug-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/minimal-main-debug 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=21663
MIN_APP_CTOR pid=21663
MIN_MAIN pid=21663
RESULT child=21663 signal=0 exit=0 timeout=0
```

**minimal-main-release-normal**

```powershell
& 'F:/Android/Sdk/platform-tools/adb.exe' '-s' '192.168.43.102:5555' 'shell' '/data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/entry-loader exec /data/local/tmp/ndkp-entry-b4ee9efd762f41028b130a2370c7f8e3/minimal-main-release 0 0'
```

```text
exit=0
MIN_PRE_CTOR pid=21666
MIN_APP_CTOR pid=21666
MIN_MAIN pid=21666
RESULT child=21666 signal=0 exit=0 timeout=0
```

### 计时原始值

每变体10次，无外部 tracer；单位 ns。上界是 dlopen 开始到应用 ctor105 入口，包含加载与103探针，并覆盖104检测；不能视为104的精确执行时间。40/40 上界均≤5ms。

**library-debug**

```json
{
  "columns": [
    "dlopen_ns",
    "to_ctor_upper_ns",
    "window_ns"
  ],
  "samples": [
    [
      3362344,
      3066719,
      2237396
    ],
    [
      2623386,
      2363490,
      1757709
    ],
    [
      2398438,
      2223334,
      1656563
    ],
    [
      2761198,
      2383906,
      1780364
    ],
    [
      2630000,
      2371614,
      1780677
    ],
    [
      2579792,
      2313698,
      1602083
    ],
    [
      2435469,
      2166198,
      1601875
    ],
    [
      2487552,
      2336355,
      1619480
    ],
    [
      2569583,
      2277083,
      1678802
    ],
    [
      2332708,
      2097552,
      1561719
    ]
  ],
  "phaseColumns": [
    "load_ns",
    "probe_ns",
    "detect_window_ns",
    "post_ns",
    "total_ns"
  ],
  "phases": [
    [
      799792,
      29531,
      2237396,
      295625,
      3362344
    ],
    [
      570469,
      35312,
      1757709,
      259896,
      2623386
    ],
    [
      538594,
      28177,
      1656563,
      175104,
      2398438
    ],
    [
      568542,
      35000,
      1780364,
      377292,
      2761198
    ],
    [
      561823,
      29114,
      1780677,
      258386,
      2630000
    ],
    [
      676250,
      35365,
      1602083,
      266094,
      2579792
    ],
    [
      538802,
      25521,
      1601875,
      269271,
      2435469
    ],
    [
      681407,
      35468,
      1619480,
      151197,
      2487552
    ],
    [
      573073,
      25208,
      1678802,
      292500,
      2569583
    ],
    [
      502500,
      33333,
      1561719,
      235156,
      2332708
    ]
  ]
}
```

**library-release**

```json
{
  "columns": [
    "dlopen_ns",
    "to_ctor_upper_ns",
    "window_ns"
  ],
  "samples": [
    [
      2618229,
      2473593,
      1706718
    ],
    [
      3130469,
      2822969,
      2039271
    ],
    [
      2831302,
      2668802,
      2033072
    ],
    [
      2773542,
      2462656,
      1735416
    ],
    [
      2462187,
      2276354,
      1650104
    ],
    [
      2490781,
      2356927,
      1728802
    ],
    [
      3085781,
      2827969,
      1908125
    ],
    [
      2405312,
      2268646,
      1635469
    ],
    [
      2683281,
      2396510,
      1639062
    ],
    [
      2296979,
      2147552,
      1588385
    ]
  ],
  "phaseColumns": [
    "load_ns",
    "probe_ns",
    "detect_window_ns",
    "post_ns",
    "total_ns"
  ],
  "phases": [
    [
      730000,
      36875,
      1706718,
      144636,
      2618229
    ],
    [
      735469,
      48229,
      2039271,
      307500,
      3130469
    ],
    [
      603907,
      31823,
      2033072,
      162500,
      2831302
    ],
    [
      694531,
      32709,
      1735416,
      310886,
      2773542
    ],
    [
      588646,
      37604,
      1650104,
      185833,
      2462187
    ],
    [
      596666,
      31459,
      1728802,
      133854,
      2490781
    ],
    [
      876094,
      43750,
      1908125,
      257812,
      3085781
    ],
    [
      602969,
      30208,
      1635469,
      136666,
      2405312
    ],
    [
      723281,
      34167,
      1639062,
      286771,
      2683281
    ],
    [
      526562,
      32605,
      1588385,
      149427,
      2296979
    ]
  ]
}
```

**jni-debug**

```json
{
  "columns": [
    "dlopen_ns",
    "to_ctor_upper_ns",
    "window_ns"
  ],
  "samples": [
    [
      2419532,
      2094844,
      1531927
    ],
    [
      2715625,
      2586563,
      1925313
    ],
    [
      2464323,
      2188229,
      1584740
    ],
    [
      2649115,
      2463802,
      1843073
    ],
    [
      2571094,
      2304219,
      1650937
    ],
    [
      2625938,
      2485781,
      1858802
    ],
    [
      2491458,
      2354792,
      1728438
    ],
    [
      2446511,
      2300678,
      1709063
    ],
    [
      2717552,
      2440729,
      1793229
    ],
    [
      2706875,
      2545730,
      1891875
    ]
  ],
  "phaseColumns": [
    "load_ns",
    "probe_ns",
    "detect_window_ns",
    "post_ns",
    "total_ns"
  ],
  "phases": [
    [
      531094,
      31823,
      1531927,
      324688,
      2419532
    ],
    [
      633438,
      27812,
      1925313,
      129062,
      2715625
    ],
    [
      568958,
      34531,
      1584740,
      276094,
      2464323
    ],
    [
      583750,
      36979,
      1843073,
      185313,
      2649115
    ],
    [
      618646,
      34636,
      1650937,
      266875,
      2571094
    ],
    [
      598385,
      28594,
      1858802,
      140157,
      2625938
    ],
    [
      593229,
      33125,
      1728438,
      136666,
      2491458
    ],
    [
      561355,
      30260,
      1709063,
      145833,
      2446511
    ],
    [
      614114,
      33386,
      1793229,
      276823,
      2717552
    ],
    [
      621823,
      32032,
      1891875,
      161145,
      2706875
    ]
  ]
}
```

**jni-release**

```json
{
  "columns": [
    "dlopen_ns",
    "to_ctor_upper_ns",
    "window_ns"
  ],
  "samples": [
    [
      2870365,
      2590625,
      1845416
    ],
    [
      2664271,
      2519427,
      1768802
    ],
    [
      2415417,
      2214219,
      1625573
    ],
    [
      2783698,
      2497604,
      1646719
    ],
    [
      2672135,
      2527239,
      1766250
    ],
    [
      2588386,
      2414479,
      1762656
    ],
    [
      2565417,
      2427865,
      1755834
    ],
    [
      3039688,
      2636927,
      1808489
    ],
    [
      2483802,
      2328282,
      1636302
    ],
    [
      2602812,
      2348437,
      1626927
    ]
  ],
  "phaseColumns": [
    "load_ns",
    "probe_ns",
    "detect_window_ns",
    "post_ns",
    "total_ns"
  ],
  "phases": [
    [
      705782,
      39427,
      1845416,
      279740,
      2870365
    ],
    [
      713281,
      37344,
      1768802,
      144844,
      2664271
    ],
    [
      560834,
      27812,
      1625573,
      201198,
      2415417
    ],
    [
      797396,
      53489,
      1646719,
      286094,
      2783698
    ],
    [
      720729,
      40260,
      1766250,
      144896,
      2672135
    ],
    [
      623334,
      28489,
      1762656,
      173907,
      2588386
    ],
    [
      638281,
      33750,
      1755834,
      137552,
      2565417
    ],
    [
      788229,
      40209,
      1808489,
      402761,
      3039688
    ],
    [
      659948,
      32032,
      1636302,
      155520,
      2483802
    ],
    [
      684219,
      37291,
      1626927,
      254375,
      2602812
    ]
  ]
}
```

### IR 与通用回归


```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\library-debug.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\library-debug-roundtrip.o'
```

```text
exit=0
```

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\library-release.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\library-release-roundtrip.o'
```

```text
exit=0
```

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\jni-debug.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\jni-debug-roundtrip.o'
```

```text
exit=0
```

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\jni-release.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\jni-release-roundtrip.o'
```

```text
exit=0
```

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\main-debug.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\main-debug-roundtrip.o'
```

```text
exit=0
```

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\main-release.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\main-release-roundtrip.o'
```

```text
exit=0
```

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\main-ctor-debug.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\main-ctor-debug-roundtrip.o'
```

```text
exit=0
```

```powershell
& 'F:\Project\android\LLVM-Patch\build\bin\clang.exe' '--target=aarch64-linux-android26' '--sysroot=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\sysroot' '-resource-dir=F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-ndk\toolchains\llvm\prebuilt\windows-x86_64\lib\clang\21' '-O2' '-fPIC' '-fno-lto' '-Wall' '-Wextra' '-Werror' '-c' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\main-ctor-release.ll' '-o' 'F:\Project\android\LLVM-Patch\tests\main-entry\out\pass-fix-device\main-ctor-release-roundtrip.o'
```

```text
exit=0
```

```powershell
& 'python' '-B' 'tests/overlay/test_sync_overlay.py'
```

```text
exit=0
..................
----------------------------------------------------------------------
Ran 18 tests in 0.784s

OK
```

```powershell
& 'git' '-C' 'llvm-project' 'rev-parse' 'HEAD'
```

```text
exit=0
2d287f51eff2a5fbf84458a33f7fb2493cf67965
```

```powershell
& 'git' 'apply' '--check' 'F:/Project/android/LLVM-Patch/obfuscation/llvm-20/registration.patch'
```

```text
exit=0
```

```powershell
& 'git' 'apply' '--check' 'F:/Project/android/LLVM-Patch/obfuscation/llvm-21/registration.patch'
```

```text
exit=0
```

```powershell
& 'C:/Program Files/Git/bin/bash.exe' 'tests/abi-smoke/run.sh' 'F:/Project/android/LLVM-Patch/tests/main-entry/out/pass-fix-ndk' 'windows-x86_64'
```

```text
exit=0
[info] clang: clang version 21.0.0git
[ok]   arm64-v8a -> AArch64
[ok]   armeabi-v7a -> ARM
[ok]   x86 -> Intel 80386
[ok]   x86_64 -> Advanced Micro Devices X86-64
```

```powershell
& 'C:/Program Files/Git/bin/bash.exe' 'tests/string-enc/check.sh' 'F:/Project/android/LLVM-Patch/tests/main-entry/out/pass-fix-ndk' 'windows-x86_64'
```

```text
exit=0
[ok]   -O0 基线含明文（样本有效）
[ok]   -O0 开启 -irobf-cse 后明文已消失
[ok]   -O0 开启 -irobf-cse-perkey 后明文已消失
[ok]   -O0 开启 -irobf-cse-bind 后明文已消失
[ok]   -O2 基线含明文（样本有效）
[ok]   -O2 开启 -irobf-cse 后明文已消失
[ok]   -O2 开启 -irobf-cse-perkey 后明文已消失
[ok]   -O2 开启 -irobf-cse-bind 后明文已消失
[ok]   -Oz 基线含明文（样本有效）
[ok]   -Oz 开启 -irobf-cse 后明文已消失
[ok]   -Oz 开启 -irobf-cse-perkey 后明文已消失
[ok]   -Oz 开启 -irobf-cse-bind 后明文已消失
```

```powershell
& 'C:/Program Files/Git/bin/bash.exe' 'tests/build-system-smoke/run.sh' 'F:/Project/android/LLVM-Patch/tests/main-entry/out/pass-fix-ndk' 'windows-x86_64'
```

```text
exit=0
-- The C compiler identification is Clang 21.0.0
-- Detecting C compiler ABI info
-- Detecting C compiler ABI info - done
-- Check for working C compiler: F:/Project/android/LLVM-Patch/tests/main-entry/out/pass-fix-ndk/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe - skipped
-- Detecting C compile features
-- Detecting C compile features - done
-- Configuring done (1.1s)
-- Generating done (0.0s)
-- Build files have been written to: F:/Users/MissYang/AppData/Local/Temp/tmp.mOB7nHKan5/cmake
[1/2] Building C object CMakeFiles/ndkp_build_system_smoke.dir/smoke.c.o
[2/2] Linking C shared library libndkp_build_system_smoke.so
[arm64-v8a] Compile        : ndkp_build_system_smoke <= smoke.c
[arm64-v8a] SharedLibrary  : libndkp_build_system_smoke.so
[arm64-v8a] Install        : libndkp_build_system_smoke.so => F:/Users/MissYang/AppData/Local/Temp/tmp.mOB7nHKan5/ndk-libs/arm64-v8a/libndkp_build_system_smoke.so
[ok] CMake toolchain 与 ndk-build 均可构建 arm64-v8a
F:/Project/android/LLVM-Patch/tests/main-entry/out/pass-fix-ndk/build/../build/core/init.mk:157: Android NDK: Unsupported build environment MSYS.
```

### 未完成 / 已知限制

- LLVM 20 未编译验证，仅三份源码文本一致；两份 registration.patch 本轮仅在 LLVM 21 checkout HEAD `2d287f51eff2a5fbf84458a33f7fb2493cf67965` 的独立文件上做 git apply --check，通过不代表 LLVM 20 对应 Base revision 已验证。
- 主动自附加与持续监控被停用；加载后才附加、真实 JVM/APK、多线程 dlopen、热卸载未验证。JNI_OnLoad 仍由 dlsym 显式调用。
- 通用 createThreadFunc 当前无 UseThread=true 的生产调用点；8种 IR 读回验证覆盖实际 idadetect 输出，不代表通用线程 helper 已做运行期验证。
- 40个正常计时样本通过只对应本设备、本编译器与本轮观察，不能承诺所有设备或长期尾延迟。
- fallback 通过测试 loader 把 kill 的 SIGKILL 改为0，验证后续 exit_group127；未模拟 EPERM/ESRCH。
- 四 ABI 为编链检查，真机仅 arm64；ndk-build 输出 Unsupported build environment MSYS 警告，但编译、链接和安装完成且退出0。


### 独立审查补证：真实 pthread helper（2026-12-01）

独立审查指出8份idadetect IR并未启用UseThread，因此补充 thread_helper_check.cpp，直接链接本次build/lib/Obfuscation.lib并调用真实DetectUtils::createThreadFunc。32/64位分别执行verifyModule、实际pthread_create调用参数/回调及目标字长槽检查，再以本次Clang读回生成ARM/AArch64对象；不执行生成线程。无需修改生产开关或重建Clang。

本机完整复现脚本如下（以仓库根目录执行，MSVC路径为本机安装位置）。保存输出目录内的reproduce.ps1是本机命令记录，下面保留其全部内容供复算。

```powershell
$ErrorActionPreference = 'Stop'
Set-Location 'F:/Project/android/LLVM-Patch'
$testOut = 'tests/main-entry/out/thread-helper-check-20261201'
New-Item -ItemType Directory -Path $testOut -Force | Out-Null
$vsEnv = & $env:ComSpec /d /c 'call "F:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && set'
if ($LASTEXITCODE -ne 0) { throw 'vcvars64 failed' }
foreach ($line in $vsEnv) {
  if ($line -match '^([^=]+)=(.*)$') {
    [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
  }
}
# Reuse the current clang target's exact link dependencies; no replacement helper or stubs.
$ninjaLines = [IO.File]::ReadAllLines((Join-Path (Get-Location) 'build/build.ninja'))
$clangIndex = -1
for ($i = 0; $i -lt $ninjaLines.Length; $i++) {
  if ($ninjaLines[$i].StartsWith('build bin\clang.exe:')) { $clangIndex = $i; break }
}
if ($clangIndex -lt 0) { throw 'clang link target not found' }
$linkLine = $ninjaLines[($clangIndex + 1)..($clangIndex + 12)] | Where-Object { $_ -match '^  LINK_LIBRARIES = ' } | Select-Object -First 1
if (-not $linkLine) { throw 'clang link libraries not found' }
$linkArgs = $linkLine.Substring('  LINK_LIBRARIES = '.Length).Trim()
# Paths in the ninja rule are relative to build; run the compiler there as well.
$rootPath = (Get-Location).Path
$outPath = Join-Path $rootPath $testOut
$rsp = @(
  '/nologo /std:c++17 /MD /O2 /GR- /EHs-c- /utf-8 /Zc:__cplusplus /D_HAS_EXCEPTIONS=0 /DLLVM_BUILD_STATIC',
  '/D_CRT_SECURE_NO_WARNINGS',
  ('/I"' + $rootPath + '/build/include" /I"' + $rootPath + '/llvm-project/llvm/include"'),
  ('"' + $rootPath + '/tests/main-entry/thread_helper_check.cpp"'),
  ('/Fo"' + $outPath + '/thread_helper_check.obj" /Fe"' + $outPath + '/thread_helper_check.exe"'),
  '/link /INCREMENTAL:NO /OPT:REF',
  $linkArgs
)
$rspPath = Join-Path $outPath 'compile.rsp'
[IO.File]::WriteAllLines($rspPath, $rsp)
Push-Location build
try {
  Write-Output ('COMMAND: cl.exe @"' + $rspPath + '"')
  & cl.exe ('@' + $rspPath)
  if ($LASTEXITCODE -ne 0) { throw ('MSVC compile/link exit=' + $LASTEXITCODE) }
} finally { Pop-Location }
Write-Output ('COMMAND: ' + $outPath + '/thread_helper_check.exe ' + $outPath)
& (Join-Path $outPath 'thread_helper_check.exe') $outPath
if ($LASTEXITCODE -ne 0) { throw ('harness exit=' + $LASTEXITCODE) }
foreach ($entry in @(@('32', 'armv7a-linux-androideabi21'), @('64', 'aarch64-linux-android21'))) {
  $bits = $entry[0]
  $target = $entry[1]
  $clangArgs = @(('--target=' + $target), '-Werror', '-c', (Join-Path $outPath ('thread-' + $bits + '.ll')), '-o', (Join-Path $outPath ('thread-' + $bits + '.o')))
  Write-Output ('COMMAND: build/bin/clang.exe ' + ($clangArgs -join ' '))
  & 'build/bin/clang.exe' @clangArgs
  if ($LASTEXITCODE -ne 0) { throw ('Android ' + $bits + ' roundtrip exit=' + $LASTEXITCODE) }
  Write-Output ('PASS Android ' + $bits + ' clang IR readback/codegen exit=0')
}
Write-Output 'PASS all checks'
```

实际输出中的命令与结果：

```text
Access is denied.
COMMAND: cl.exe @"F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201\compile.rsp"
cl: 命令行 warning D9002 :忽略未知选项“-delayload:shell32.dll”
cl: 命令行 warning D9002 :忽略未知选项“-delayload:ole32.dll”
COMMAND: F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201/thread_helper_check.exe F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201
PASS Android 32: verifyModule, alloca=4 bytes, pthread_create=i32(ptr,ptr,ptr,ptr), callback=ptr(ptr)/null; F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201/thread-32.ll
PASS Android 64: verifyModule, alloca=8 bytes, pthread_create=i32(ptr,ptr,ptr,ptr), callback=ptr(ptr)/null; F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201/thread-64.ll
COMMAND: build/bin/clang.exe --target=armv7a-linux-androideabi21 -Werror -c F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201\thread-32.ll -o F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201\thread-32.o
PASS Android 32 clang IR readback/codegen exit=0
COMMAND: build/bin/clang.exe --target=aarch64-linux-android21 -Werror -c F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201\thread-64.ll -o F:\Project\android\LLVM-Patch\tests\main-entry\out\thread-helper-check-20261201\thread-64.o
PASS Android 64 clang IR readback/codegen exit=0
PASS all checks
```

初始化环境曾打印 Access is denied，MSVC还输出D9002（ninja依赖中delayload参数被忽略）和LLVM头文件C4624警告；编译、链接、harness检查及两个Clang读回命令最终均成功。原始完整日志在out/thread-helper-check-20261201/validation.log。

```json
{
  "helper": "DetectUtils::createThreadFunc from build/lib/Obfuscation.lib",
  "cases": [
    {
      "bits": 32,
      "verifyModule": "passed",
      "thread_storage_bytes": 4,
      "signature_and_callback": "passed",
      "clang_roundtrip_exit": 0,
      "elf_machine": 40
    },
    {
      "bits": 64,
      "verifyModule": "passed",
      "thread_storage_bytes": 8,
      "signature_and_callback": "passed",
      "clang_roundtrip_exit": 0,
      "elf_machine": 183
    }
  ],
  "sha256": {
    "tests\\main-entry\\thread_helper_check.cpp": "4d0f530a621326f9303b05c54d888c2c1a2c9d765a3f84442a6d9b1c089ae403",
    "build\\lib\\Obfuscation.lib": "a2ccfab7b1e18920aae4ea72222e41285d5689d7568f1308d3c9085de74b322c",
    "build\\bin\\clang.exe": "d06e4c019212617eb8477da948b504cc9e684e0edc9fb3467aa885305cb42077",
    "tests\\main-entry\\out\\thread-helper-check-20261201\\thread-32.ll": "e492d0f6c05491ad458ba11b1c6cefe1ded738f7e42c3276a40f3505fb6c78c6",
    "tests\\main-entry\\out\\thread-helper-check-20261201\\thread-64.ll": "f68cad1cabdeb675bbfbedd8bea9aec70a57ee59f178957997cab0bda40f347e",
    "tests\\main-entry\\out\\thread-helper-check-20261201\\thread-32.o": "368887763f535c5c6c1e5f974f5ccd1a125c4fd19f61d6c7df68206d1a5cf048",
    "tests\\main-entry\\out\\thread-helper-check-20261201\\thread-64.o": "57e45890e3b3d45cd43d315474f110d37187db15a304ca863174a62c3ea39167"
  }
}
```

未完成 / 已知限制：此补测关闭生成IR未覆盖的缺口，仅验证LLVM21库的真实helper生成、IR结构与目标代码生成，不证明pthread运行期行为；LLVM20仍未编译验证。


独立复审结论（2026-12-01）：原P2“通用helper未被回归触发”已由真实helper的32/64位生成检查与IR读回证据关闭。审查未发现本次最终差异中的可行动功能缺陷、过度设计或明显冗余测试；LLVM21修复可交付，LLVM20仍未编译验证。线程运行期、启动后附加、JVM/APK及其他已列限制不变。
