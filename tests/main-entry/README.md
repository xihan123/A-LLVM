# main-only TU 诊断回归

> 最新结果见文末「pass 修复后的复验」；中间失败记录对应旧 Clang，作为历史证据保留。

本节仅回归 LLVM 20/21 中七种检测的历史 main-only 跳过与 strict 契约。
`check.py` 的编译显式传入 `-irobf-detect-entry=main`；当前默认 `auto` 会在无 main 的 TU
注入构造器，不适用本节的跳过断言。auto/ctor 的验证与历史设备证据见下文。
使用相应源码构建的 Clang 和独立候选 NDK；不覆盖已安装 SDK。

```powershell
python -B tests/main-entry/check.py --clang <候选clang.exe> --ndk <候选NDK目录> --work-dir work/main-entry-21
```

每个 major 使用不同 `--work-dir`。脚本持久保存命令、逐命令日志、IR、object、共享库及
`report.json`。资源目录由实际候选 Clang 的 `--print-resource-dir` 查询，要求位于所传 NDK
的 `lib/clang` 下且包含 `include`；查询命令及输出也写入日志和报告，不按目录名大小选头文件。
因此 `--clang` 应指向已装入该候选 NDK 的编译器。检查：

- O0/O2 下 no-option 与 strict-alone 的 IR 完全一致；仅跳过检测也保持无 main IR。
- 七开关逐项及组合，在无 main、仅声明 main 时输出带源模块标识的逐项 warning；strict 失败。
- 有 main 时 strict 允许注入，并逐项确认 main 调用了对应检测 helper；这些产物只静态检查。
- 同一 Clang 命令编译 main 与辅助 TU 时，仅辅助 TU 警告；另一 TU 的 main 不满足 strict。
- 无 main 的 object 和真实 arm64 SO，在普通、strict-alone、七项跳过三种模式下逐字节一致，
  因此用户已有的 `JNI_OnLoad` 和构造器没有被此批修改。

可加 `--serial <adb序列号>`，用不带检测开关编译的 loader 加载**无 main**的共享库，
核对既有构造器、普通函数和显式 `JNI_OnLoad` 的返回值。设备端仅运行这份安全 fixture；
含 main 的七种旧检测从不在设备运行。未传 serial 的报告明确记录设备验证未完成。

该测试只证明当前 TU 的诊断和跳过语义，不声明整个最终 SO/进程没有其他保护，
也不代表七种旧检测已经完成运行期有效性或兼容性验收。


独立的 scope 编译回归不需要 NDK 或设备：

```powershell
python -B tests/main-entry/test_scope.py --clang build/bin/clang.exe --work-dir tests/main-entry/out/scope
```

检查单独 `scope=all` 启用 indbr/icall 并告警、显式禁用注解与运行期 helper 排除、
`scope=none` 的函数体不变，以及无选项 IR 与禁用 LLVM passes 的前端 IR 逐字节一致。
`scope=none` 不声明整个模块 IR 逐字节相同；`icall-scope=none` 不注册 IndirectCall pass，
两种 scope=none 的函数体和 IndirectBr/IndirectCallee 表均不生成。scope 回归还验证仅携带
`ndkp.protected-code` 属性、段名不是 `.AProtect*` 的函数会被
`scope=all` 排除。
生成的 IR 均用同一 Clang 读回编译；不执行产物。

## 真机 `.init_array` / kill 路径验证（2026-12-01）

脚本会用构建树的 `build/bin/clang.exe` 编译三个 arm64 fixture：无 `main` 的 `.so`、带 `JNI_OnLoad` 的 `.so`、带 `main` 的可执行文件；链接器使用 NDK r30 的 `ld.lld`。普通 fixture、`-irobf-idadetect` 的 debug fixture 和 release fixture 都会编译并通过 adb 推送到设备。运行期不启用 `-irobf-rootdetect`。

```powershell
python -B -m unittest discover -s tests/main-entry -p test_device_check.py -v
python -B tests/main-entry/device_check.py `
  --clang build/bin/clang.exe `
  --ndk F:/Android/Sdk/ndk/30.0.16248370 `
  --adb F:/Android/Sdk/platform-tools/adb.exe `
  --serial 192.168.43.102:5555
```

脚本输出保存在 `tests/main-entry/out/final/`，包括每条编译、链接、adb 命令和 `report.json`。加载顺序由链接后 arm64 ELF 的 `.init_array` 解析和设备输出共同检查：`fixture_pre_ctor`（优先级 103）验证 libc 已可用，`ndkp_detect_ctor`（104）执行检测，`application_ctor`（105）再运行，业务调用最后发生。loader 的 `dlopen` 前后使用 `CLOCK_MONOTONIC` 记录时间。

设备记录：OnePlus GM1901（OnePlus 7），Android 17 / API 37，`arm64-v8a`，user/release-keys，SELinux Enforcing。NDK 为 r30 `30.0.16248370`；clang SHA256 为 `3314257f79affbacde1ed8642a0ff3a7c8cba78e1b1ebce269bd63d69ab60c1e`。

结果：

- a 正常加载：plain `.so` 与 JNI fixture 调用业务并返回 33，JNI 返回 `0x00010006`。受保护 `.so` 的检测自带 fork 会重复运行应用 ctor；带 `main` 的 idadetect fixture 还出现两个业务 PID，因此 a 未通过。输出见 `library-*-normal.log`、`jni-*-normal.log`、`main-debug-normal.log` 和 `main-release-normal.log`。
- b 调试器路径：通过。loader 内置 ptrace syscall tracer 捕获 8 个受保护产物的 `RAW_KILL caller=<pid> target=<pid> signal=9`，设备进程结果为 `signal=9 exit=-1`，adb 返回 137。debug fixture 输出 `[AProtect] Debugger detected, exiting.`，release fixture没有 debug 报告。
- c `.so` ctor 顺序：通过。`.so` 没有 classes.dex；链接后 `.init_array` 为 `fixture_pre_ctor, ndkp_detect_ctor, application_ctor`，libc 探针成功，业务函数在 `dlopen` 完成后调用。
- d 5 ms 预算：未通过。debug idadetect `.so` 的 `dlopen` 到 `application_ctor` 上界（覆盖 detector ctor）在 10 次样本中 library debug 为 2.87–4.80 ms，library release 为 3.06–5.57 ms，JNI debug 为 2.68–4.27 ms，JNI release 为 2.03–5.32 ms；release library 有 1 次、release JNI 有 1 次超过 5 ms。原始样本见 `report.json` 的 `timing`。

代表性设备输出：

```text
TRACER attached child=19543
RAW_KILL caller=19543 target=19543 signal=9
RESULT child=19543 signal=9 exit=-1 timeout=0
[AProtect] Debugger detected, exiting.
```


## 最小 demo 继续验证与总体结论（2026-12-01）

新增 `device_minimal.c`，仅保留 103/105 两个 ctor、一个导出业务函数和可选 main；沿用未启用检测的 loader。完整复跑命令：

```powershell
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --out tests/main-entry/out/demo-final
```

本轮重新编译并链接全部 fixture，复用了同一 SHA256 的 LLVM 21 Clang；脚本退出 1。原始命令、a/b/c/d 输出、三轮 120 个计时样本和给 Lead 的候选 diff 已保存到 [DEVICE-RESULTS.md](DEVICE-RESULTS.md)，不依赖被忽略的 out/ 才能查看证据。

| 验收项 | 总体结果 | 继续验证证据 |
| --- | --- | --- |
| a 正常加载、业务语义 | 未通过 | 无保护对照各执行一次；最小受保护 .so 的后置 ctor 在两个 PID 运行，最小受保护 executable 的 main 在两个 PID 运行。所有正常运行退出 0，没有观察到误杀。 |
| b debugger report/kill | 通过 | 完整矩阵的 8 个受保护变体再次捕获自身 kill(SIGKILL)，adb 返回 137；debug 有报告、release 无报告。 |
| c 纯 .so 的 libc / ctor 顺序 | 通过 | 链接后的 103→104→105 顺序和运行期 libc/order 断言均通过；JNI_OnLoad 经 dlsym 显式调用。 |
| d ≤5 ms | 未通过（保守上界预算） | 首轮 final 为 2/40 超预算，continued 与 demo-final 均为 0/40；不能用复测成功覆盖首轮失败。 |

最小 demo 的代表性输出（debug，完整命令见证据文件）：

```text
MIN_PRE_CTOR pid=20414
MIN_APP_CTOR pid=20415
MIN_APP_CTOR pid=20414
BUSINESS pid=20414 value=33

MIN_PRE_CTOR pid=20427
MIN_APP_CTOR pid=20427
MIN_MAIN pid=20428
MIN_MAIN pid=20427
```

根因已定位到 DetectUtils.cpp 的 ptrace_self_attach：fork 的 child 与 parent 分支都返回应用调用方。这个问题同时影响 ctor 和 main，修复需求超出当前写作用域，未改 pass。证据文件给出了停用 fork 自附加的隔离候选 diff（未应用、未验证，主动阻止后续 ptrace 附加的能力会改变），供 Lead 转派与决定。

### 未完成 / 已知限制

- 本节的 device_check.py 会运行 main 的 idadetect 变体；上文“只运行安全无 main fixture”的限制仅描述 check.py 的设备分支。
- 时间是从 dlopen 开始到 105 应用 ctor 入口，覆盖 detector 104 的保守上界，不能当作 detector 精确入口或执行耗时。两次失败的 103→105 窗口均小于 5 ms，上界还含加载与前置探针；调度和各阶段耗时根因未隔离，性能验收仍未通过。
- 最终一轮 demo-final 的范围为 library debug 2.808–4.456 ms、library release 2.556–3.542 ms、JNI debug 3.014–4.349 ms、JNI release 2.884–4.997 ms；只代表本轮各 10 次样本。
- getprop 报告 GM1901 / Android 17 / API 37 / arm64-v8a，fingerprint 仍包含 Android 12；记录原值，未独立核实系统版本。SELinux 再次确认为 Enforcing。
- 原样生成的 IR 读回编译仍失败：Cannot allocate unsized type（opaque pthread_t alloca），由 DetectUtils.cpp owner 修复。直接从 C 编译并链接的 ELF 已做真机测试，两者不能混为 IR 验证通过。
- 未做真实 JVM / APK、加载后才附加、多线程 dlopen、热卸载和 kill 失败后的 fallback 路径；LLVM 20 未编译验证，其他 ABI 未做真机验证。未启用 rootdetect。


## 分段计时与 kill fallback 继续验证（2026-12-01）

新增 PHASES 输出及校验，将 dlopen 总时长拆为加载→前置 libc 探针→检测窗口→返回四段；新增 APP_ORIGIN 记录 ctor 当前 PID/PPID 与 103 时的原始 PID。新增 trace-fallback 模式，通过测试 loader 的 ptrace 将自身 kill(pid,9) 改为 kill(pid,0)，验证未修改的 detector 是否走 exit_group(127)。仅编译测试产物，没有重建或改动 Clang/pass，未开 rootdetect。

```powershell
python -B -m unittest discover -s tests/main-entry -p test_device_check.py -v
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --samples 30 --out tests/main-entry/out/phases-fallback
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --samples 1 --out tests/main-entry/out/loader-check
```

5 项单测通过。phases-fallback 的 120 个分段样本全部满足 PID、样本数和分段求和一致性检查，仍有 2 个到 105 入口的上界超预算（5.272188 ms 与 5.000833 ms）。对应检测窗口为 4.700313 ms 与 4.405417 ms，加载/探针为 0.571875 ms 与 0.595416 ms。因此本轮不能声称 detector 自身超过 5 ms，也不能把到 105 入口的预算判通过。

最终 loader-check 确认：原始 SIGKILL 路径 8/8 返回 137，fallback 8/8 返回 127，debug 报告/release 静默符合设计；正常环境仍复现父子进程重复 ctor/main，a 未通过。两个脚本总体均退出 1。loader-check 每变体仅 1 个功能复测时间样本，不作为性能通过证明。机型、getprop API/ABI、NDK 和 Clang SHA256 与前节一致。

完整命令、原始输出与所有分段时间值见 [DEVICE-RESULTS.md 的分段计时与 fallback 补充](DEVICE-RESULTS.md#分段计时与-kill-fallback-补充2026-12-01)；机器报告分别在 out/phases-fallback/report.json 与 out/loader-check/report.json。

### 未完成 / 已知限制（本轮更新）

- a、d 的总体未通过结论不变。检测 ctor 精确入口/出口及各 helper/调度占比尚未隔离；探针本身有开销。
- fallback 用信号 0 替换 SIGKILL，只验证信号未终止进程的路径，未模拟 EPERM/ESRCH。之前“fallback 未验证”的记录是历史边界，由本节更新。
- 父子返回路径需要 pass owner 修复，当前写作用域内未修复。监督程序会清理进程组，不能据此推断派生进程长期行为。
- 加载后附加、真实 JVM/APK、多线程加载、热卸载仍未覆盖；IR 读回失败仍存在，LLVM 20 未编译验证，其他 ABI 未做真机验证。


## pass 修复后的复验（2026-12-01）

本节更新前述旧 Clang 的失败结论。新版 Clang SHA256 为 `d06e4c019212617eb8477da948b504cc9e684e0edc9fb3467aa885305cb42077`，由持锁的 Ninja 增量构建产生，实际重编 IdaDetect.cpp 和 DetectUtils.cpp 并重新链接 Clang。三份源码逐字节一致。

修复删除 fork 自附加 helper 及唯一调用，保留启动时的端口与 TracerPid 检查；同时将通用 pthread helper 的存储改成目标字长整数、线程函数返回值改为指针。**主动自附加与持续 tracer 监控已停用，启动后才附加不再由旧机制阻止或报告。**

```powershell
python -B -m unittest discover -s tests/main-entry -p test_device_check.py -v
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk tests/main-entry/out/pass-fix-ndk --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --samples 10 --out tests/main-entry/out/pass-fix-device
```

```text
Ran 5 tests / OK
a-normal: 通过（原PID，ctor/业务各一次；含最小demo）
b-debugger-kill: 通过（8/8，SIGKILL，adb=137；debug报告/release静默）
c-order-libc: 通过（纯.so 103→104→105；libc探针成功）
d-budget: 通过（40/40保守上界≤5ms）
e-kill-fallback: 通过（8/8，exit_group127）
f-ir-roundtrip: 通过（8/8受保护变体）
device_check.py exit=0；设备文件和目录清理exit=0
```

同一 OnePlus GM1901 / OnePlus 7，getprop Android 17 / API 37 / arm64-v8a，SELinux Enforcing；NDK r30 30.0.16248370。测试使用目录内的隔离候选 NDK，sysroot/运行库保持官方内容；未开启 rootdetect。到105入口的计时范围：

| 变体 | 样本数 | 最小—最大（ms） |
| --- | ---: | ---: |
| library-debug | 10 | 2.097552—3.066719 |
| library-release | 10 | 2.147552—2.827969 |
| jni-debug | 10 | 2.094844—2.586563 |
| jni-release | 10 | 2.214219—2.636927 |

额外回归通过：四ABI编链、string-enc O0/O2/Oz、CMake/ndk-build 冒烟、overlay同步工具18项，以及两份 registration.patch 在本次 LLVM 21 HEAD 独立文件上的 git apply --check。逐命令和原始输出、所有计时值见 [DEVICE-RESULTS.md](DEVICE-RESULTS.md#pass-修复后验证2026-12-01)；机器报告在 out/pass-fix-device/report.json 与 out/pass-fix-regression/report.json。

### 未完成 / 已知限制（修复后）

- LLVM 20 未编译验证，只同步文本；registration.patch 检查不替代 LLVM 20 对应 Base revision 验证。
- 主动自附加与持续监控能力已停用。未覆盖启动后附加、真实 JVM/APK、多线程dlopen、热卸载；JNI_OnLoad 仍通过 dlsym 显式调用。
- 通用 createThreadFunc 目前没有 UseThread=true 生产调用点，本轮验证实际 idadetect IR，未做通用线程 helper 运行期验证。
- 计时是本设备本轮40个样本的保守上界，不能代表所有设备/长期尾延迟；不是 detector 精确本体时间。
- fingerprint 含Android12，与release/API属性不一致，未独立核实系统版本。fallback仅将SIGKILL替换为0，未模拟EPERM/ESRCH；其他ABI仅编链，未做真机验证。
- ndk-build有Unsupported build environment MSYS警告，但完成编链并退出0。


真实线程 helper 补测：`thread_helper_check.cpp` 直接链接本次 `Obfuscation.lib` 调用 `createThreadFunc`。Android 32/64 位的 verifier、4/8 字节线程槽、pthread_create/回调签名及 IR 读回均通过（ARM/AArch64 ELF）。完整 MSVC 编译、执行命令与原始 PASS 输出见 [DEVICE-RESULTS.md](DEVICE-RESULTS.md#独立审查补证真实-pthread-helper2026-12-01)。补测不执行生成线程，LLVM 20 未编译验证的限制不变。


独立复审结论（2026-12-01）：原P2“通用helper未被回归触发”已由真实helper的32/64位生成检查与IR读回证据关闭。审查未发现本次最终差异中的可行动功能缺陷、过度设计或明显冗余测试；LLVM21修复可交付，LLVM20仍未编译验证。线程运行期、启动后附加、JVM/APK及其他已列限制不变。


## 当前提交前复核（2026-12-01）

针对间接化 scope 和入口策略的复核修复后，使用当前构建树 Clang（SHA256 `f1931623b2cc49f5671e38af674f8d099e02698a1ca5493ceba28c0653fb5e63`）重跑：`python -B tests/main-entry/test_scope.py --clang build/bin/clang.exe --work-dir tests/main-entry/out/review-current/scope`、`python -B tests/main-entry/check.py --clang tests/main-entry/out/pass-fix-ndk/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe --ndk tests/main-entry/out/pass-fix-ndk --work-dir tests/main-entry/out/review-current/main-check`，分别为 3/3 与历史 main-only 检查通过。设备复验继续使用 OnePlus GM1901 / API 37 / arm64-v8a、NDK r30，未启用 `-irobf-rootdetect`；当前提交前矩阵的 a/b/c/d/e/f 均通过，原始报告在 `out/review-current/device/report.json`。`scope=all` 的真机语义和 LLVM 20 编译仍未验证。

### 未完成 / 已知限制

- LLVM 20 仅完成文本同步，未编译验证。
- scope 回归是编译期 IR/读回检查；scope=all 未做真机运行时性能验证。
- 设备复验仍不覆盖真实 JVM/APK、加载后附加、多线程 dlopen、热卸载和其他 ABI 真机语义。

## 最终提交前复验（2026-12-01）

本节覆盖前文旧 Clang 的中间结果。构建树 `build/bin/clang.exe` 在持锁的 `ninja -C build clang` 后重新编译 `SelfCheck.cpp` 与 `ObfuscationPassManager.cpp` 并完成 Clang 重链，SHA256 为 `4da564ffa0c9f1ad472f7aadd56edec4665ee281ca2a2a54b7bb13cb0bfd1da8`。

```powershell
python -B -m unittest discover -s tests/main-entry -p 'test_*.py' -v
python -B -m unittest discover -s tests/redteam -p 'test_*.py' -v
python -B tests/main-entry/test_scope.py --clang build/bin/clang.exe --work-dir tests/main-entry/out/scope-final2
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --out tests/main-entry/out/current-final
```

结果为：main-entry 单测 8/8、redteam 单测 32/32、scope 编译回归 3/3；设备脚本 exit=0，a 正常加载与业务调用、b ptrace tracer 下自杀、c `.init_array` 顺序、d 5 ms 上界、e `exit_group(127)` fallback、f IR roundtrip 均通过。三类 fixture 均用 `build/bin/clang.exe` 编译 arm64-v8a，使用 NDK r30 `ld.lld` 链接；未启用 `-irobf-rootdetect`。

设备为 OnePlus GM1901（OnePlus 7），Android API 37，ABI arm64-v8a，SELinux Enforcing。`getprop` 的 fingerprint 原值仍包含 Android 12，未独立解释这一属性差异。10 次样本的 `dlopen` 到 104/105 ctor 上界范围为：library-debug 2.213542–2.966198 ms、library-release 1.909948–2.723437 ms、JNI-debug 2.137084–2.588490 ms、JNI-release 1.932084–2.662916 ms；每个样本均不超过 5 ms。完整命令、设备输出和原始样本见 `out/current-final/report.json`（该目录按测试规则忽略）。

### 未完成 / 已知限制

- LLVM 20 只完成文本同步，未编译验证；scope=all 只有 IR/读回回归，没有真机兼容性或性能矩阵。
- 设备验证使用纯 arm64 `.so` loader 和显式 `JNI_OnLoad` 调用，没有覆盖真实 APK/JVM `System.loadLibrary`、加载后附加、多线程 `dlopen`、热卸载或其他 ABI 真机语义。
- 当前检测实现已移除旧的 fork 自附加/持续 tracer 机制；本轮只验证启动前由 loader 注入的 ptrace syscall tracer 能触发 report/kill，未验证进程启动后再附加的检测能力。