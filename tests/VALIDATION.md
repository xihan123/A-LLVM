# 稳定性修复验证记录（2026-10-15）

2026-10-16 的 p3 结果见 [VMP 回归测试](vmp/README.md)。本记录为 p1 修复及后续代码清理的结果，CI 验证版本为 `5634b305effd549161211d36f6e7bf91235d46e9`。

## CI 构建（已启动，结果待定）

| NDK / LLVM | Linux | Windows |
| --- | --- | --- |
| r30 / LLVM 21 | [38742852164](https://github.com/xihan123/A-LLVM/actions/runs/38742852164) | [38742858923](https://github.com/xihan123/A-LLVM/actions/runs/38742858923) |
| r29-beta1 / LLVM 20 | [38743051472](https://github.com/xihan123/A-LLVM/actions/runs/38743051472) | [38743058073](https://github.com/xihan123/A-LLVM/actions/runs/38743058073) |

四组均使用 `mode=build`、`patchset=p1`、`AArch64;ARM;X86`，只生成验证产物。该提交的 [checks](https://github.com/xihan123/A-LLVM/actions/runs/38742592937) 已通过。

LLVM 20 基线已从官方 r29-beta1 Linux 安装包确认：`AndroidVersion.txt` 为 `20.0.0 / r547379`，`clang_source_info.md` 的 Base revision 为 `f142f8afe21bceb00fb495468aa0b5043e98c419`。`registration.patch` 已在该提交的 `llvm/lib/Transforms/CMakeLists.txt` 上通过 `git apply --check`；完整编译和语义回归以 CI 结果为准。

## 环境

- Host：Windows x86_64，MSVC + Ninja，Git Bash。
- 基座：官方 Windows NDK r29；LLVM 21 精确 Base revision `386af4a5c64ab75eaee2448dc38f2e34a40bfed0`。
- 构建：将 LLVM 21 overlay 应用到上述源码，构建 `clang` / `clang-resource-headers`，按白名单组装隔离的测试 NDK。
- 设备：Android 17 / API 37，arm64-v8a。
- APK 工具：build-tools 36.1.0、android-35/android.jar、JDK 21、OpenSSL。

## 修复与结果

| 项目 | 验证结果 |
| --- | --- |
| CSE 静态生命周期、原子初始化 | Windows：plain/CSE/perkey × O0/O2/Oz，每组合独立运行 3 次，16 线程；逃逸指针、分支、聚合表、4608 字节共享串及线程退出后访问全部通过 |
| CSE Android 行为 | 同一生命周期测试样本交叉编译后在 arm64 设备运行，CSE/perkey × O0/O2/Oz 全部通过 |
| 常量加密 APInt 乘积 | Windows：整数/浮点 × O0/O2/Oz × level 1–3，与独立未混淆调用方的期望结果一致 |
| 证书 helper 独立编译 | 宿主正确证书解出明文、错误证书不解出明文；helper 定义与 cert-bind 同编译单元的误配置被明确拒绝 |
| VMP TLS 与名称选择递归 | arm64 设备：plain/VMP/VMP+SelfCheck，8 线程、递归、VM→native→VM 回调，与独立原生参考实现一致 |
| 实际 APK 证书绑定 | CSE、VMP、CSE+VMP+SelfCheck 三组：正确签名全部 `OK`；错误签名分别为 `BAD`、`START`、`START` |
| NDK 集成 | 四 ABI 编链、字符串扫描、证书静态检查、anti-tamper 静态检查、fingerprint-scrub、CMake 与 ndk-build 冒烟、包结构/元数据检查均通过 |
| 基础脚本 | discovery 10 项、locate-llvm 1 项及 build-system-smoke runner 测试通过 |
| 补丁 | 两份相同 registration.patch 在干净 r29 LLVM 21 基线上 `git apply --check` 通过；不作为 LLVM 20 基线验证 |
| 源码一致性 | 两套 overlay 各 54 文件逐字节一致；Python 和逐文件 Bash 语法检查、`git diff --check` 通过；生成的 vm.h 与 registration.patch 未修改 |

APK 测试先写入 `START`，受保护调用完成后才写 `OK` 或 `BAD`。错误签名停留在 `START` 只证明观察窗口内未完成成功路径，不证明具体崩溃信号。每组先验证正确签名；临时 APK 使用随机包名并在结束时卸载。

## 重跑命令

在仓库根目录的 Bash/Git Bash 中执行。`CLANG` 指向本机可运行的自建编译器；`NDK` 指向组装后的 NDK。设备测试需要 `adb` 在 PATH 中，并显式设置 `SERIAL`。

```bash
# Windows 宿主；Linux 改为 x86_64-unknown-linux-gnu。
TARGET=x86_64-pc-windows-msvc
bash tests/string-enc/roundtrip.sh "$CLANG" --target="$TARGET"
bash tests/string-enc/lifetime.sh "$CLANG" --target="$TARGET"
bash tests/constant-enc/roundtrip.sh "$CLANG" --target="$TARGET"
bash tests/cert-bind/roundtrip.sh "$CLANG" --target="$TARGET"

# HOST 为 windows-x86_64 或 linux-x86_64。
bash tests/abi-smoke/run.sh "$NDK" "$HOST"
bash tests/string-enc/check.sh "$NDK" "$HOST"
bash tests/cert-bind/run.sh "$NDK" "$HOST"
bash tests/anti-tamper/run.sh "$NDK" "$HOST"
bash tests/fingerprint-scrub/run.sh "$NDK" "$HOST"
bash tests/build-system-smoke/run.sh "$NDK" "$HOST"
bash tests/package-layout/check_layout.sh "$NDK" "$HOST"

# 无 SERIAL 参数时 VMP 脚本只编链，不运行设备样本。
bash tests/vmp/roundtrip.sh "$NDK" "$HOST" "$SERIAL"
python tests/cert-bind/device_roundtrip.py \
  --ndk "$NDK" --build-tools "$BUILD_TOOLS" --android-jar "$ANDROID_JAR" \
  --java-home "$JAVA_HOME" --serial "$SERIAL" --openssl openssl
```

`build-system-smoke` 要求 CMake/Ninja 在 PATH 中；包结构检查要求先运行 `scripts/make_release_meta.py`。宿主往返测试调用原生可执行文件，不能用 Android target 替代宿主 target。

设备 CSE 验证使用 `tests/string-enc/lifetime.c` 与 `lifetime_driver.c`：driver 独立以 O2、无混淆编译；fixture 以 O0/O2/Oz 和 CSE/perkey 编译，链接成 arm64 可执行文件后通过 adb 执行。该矩阵为手动执行；自动设备脚本目前覆盖 VMP 和 APK 证书绑定。

## 行为边界与剩余验证

- 解密后的字符串保留静态存储期，明文会在首次使用后驻留内存；不再在基本块结束时清零，以维持原始字符串字面量的指针语义。
- 证书 helper 必须单独编译、不带混淆并关闭 LTO；集成示例见 [runtime/README.md](../runtime/README.md)。
- VMP 解释器仍仅支持 arm64，C 输入也需链接 libc++；信号处理器重入或异常传播未验证。
- CSE/FLA 正向注解不是函数白名单；所有功能仍需要开关。此次未引入 annotation-only 模式。
- Linux、LLVM 20 与 r30 较新 LLVM 21 基线的完整构建已启动，尚无最终结果。两套 overlay 字节一致不代替各自基线测试。
- CI 新增宿主语义测试与 Android VMP 编链；CI 不自动执行 adb 设备测试。
- anti-tamper 做了静态检查及未篡改的组合语义回归，未重跑篡改后终止的设备矩阵。

下一步检查四组 CI 的构建与回归结果；通过后再推进 [路线图](../ROADMAP.md) 中的性能/体积基准及功能扩展。

## ELF 静态保护指标（2026-12-01）

新增可复算入口 [`redteam/gen_metrics.py`](redteam/gen_metrics.py) 和
[`redteam/run_ci.sh`](redteam/run_ci.sh)，用法、统计口径、降级边界及清零节头负例见
[`redteam/README.md`](redteam/README.md)。仅使用 Python 3 标准库，单样本输出按
`metrics.schema.json`（Draft 2020-12）自校验；CI 输出 `metrics.json` / `metrics.md`，
以显式基线和默认 15% 相对差异比较，退出码分别为通过 0、超差/损坏样本 1、配置错误 2。

```bash
python tests/redteam/gen_metrics.py --out tests/redteam/out/sample.json build/cse-antitamper.so
python -m unittest discover -s tests/redteam -p 'test_*.py' -v
bash tests/redteam/run_ci.sh --include cse-antitamper.so --tolerance 0.15
```

FDE 与线性扫描估计分别标记方法/置信度；无 `.eh_frame` 时允许低置信度降级，
`e_shoff=0,e_shnum=0` 则必须硬失败。现存样本基线仅供复算，不代表三方产品排名；
具体本次执行结果以任务验证报告为准。此项为静态文件验证，未做真机验证。


## `.init_array` ctor 真机验证（2026-12-01）

> 以下几节保留旧编译器结果；本次修复的最终结果见文末「pass 修复后的复验」。

执行命令：

```powershell
python -B -m unittest discover -s tests/main-entry -p test_device_check.py -v
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --out tests/main-entry/out/final
```

设备：OnePlus GM1901 / OnePlus 7，Android 17 / API 37，arm64-v8a，SELinux Enforcing；NDK r30 `30.0.16248370`，LLVM `21.0.0git`，未启用 `-irobf-rootdetect`。脚本报告和逐命令输出位于 `tests/main-entry/out/final/report.json`。

| 验收项 | 结果 | 证据 |
| --- | --- | --- |
| a 正常环境加载和业务调用 | 未通过 | plain `.so` 与 JNI fixture 返回正确；受保护 `.so` 的 fork 重复执行应用 ctor，有 main 的 idadetect fixture 还出现父子两次业务输出，根因是 `ptrace_self_attach` 分支继续执行。 |
| b ptrace 调试器附加后 report/kill | 通过 | 8 个受保护产物均捕获自身 `kill(SIGKILL)`，结果 `signal=9`、adb 返回 137；debug 有报告，release 无 debug 报告。 |
| c 纯 `.so` ctor 顺序 | 通过 | arm64 ELF `.init_array` 为 103/104/105：libc 探针、`ndkp_detect_ctor`、业务 ctor；JNI_OnLoad 和业务函数可调用。 |
| d ctor 延迟 ≤5 ms | 未通过 | library release 10 次中 1 次、JNI release 10 次中 1 次超过 5 ms；library debug 范围 2.87–4.80 ms，library release 3.06–5.57 ms，JNI debug 2.68–4.27 ms，JNI release 2.03–5.32 ms。 |

代表性 kill 输出：

```text
TRACER attached child=19543
RAW_KILL caller=19543 target=19543 signal=9
RESULT child=19543 signal=9 exit=-1 timeout=0
[AProtect] Debugger detected, exiting.
```

### 未完成 / 已知限制

- 真机测试已完成，但 a 与 d 未通过，不能作为发布通过结论。
- `strace 4.25` 在本设备上对带 fork 的 loader 会挂起，因此 kill 证据使用 loader 内置的 ptrace syscall tracer；设备仍单独确认了 `/system/bin/strace` 可执行和版本。
- `-irobf-idadetect` 生成的 LLVM IR 含 opaque `%pthread_t` 的 `alloca`；直接编译生成 object/ELF 成功，但将该 IR 重新读回编译器会失败。因此 ctor 时间用链接后真实 ELF 的 103/104/105 包围测量，没有修改 pass 实现；该 IR 问题需 Lead 在 `DetectUtils.cpp` 写作用域处理。
- 本次没有做应用 APK / Java `classes.dex` 加载，c 项使用纯 arm64 `.so` loader，满足目标场景但不覆盖 Android Framework 的 `System.loadLibrary` 路径。


## ctor 真机继续验证：最小 demo 与三轮汇总（2026-12-01）

仍为 OnePlus GM1901 / OnePlus 7，arm64-v8a；getprop 报告 Android 17 / API 37，SELinux Enforcing。编译器 SHA256 与首轮相同（3314257f…ab60c1e），NDK r30 30.0.16248370；未开 rootdetect。继续阶段仅重新编译测试产物，没有重建或修改 overlay。

```powershell
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --out tests/main-entry/out/demo-final
```

```text
Ran 3 tests / OK（独立执行的 unittest）
a-normal: 未通过
b-debugger-kill: 通过（8/8，adb exit=137）
c-order-libc: 通过
d-budget: 通过（本轮 40/40 在保守上界 5 ms 内）
脚本总体退出码：1
```

总体验收保持 a 未通过、b 通过、c 通过、d 未通过（保守上界预算）。三轮共 120 个样本有 2 个上界超过 5 ms，均在首轮；后两轮各 40 次通过不能覆盖历史失败。最小 demo 在 debug/release 都复现：.so 只有一次前置 ctor，却有两个 PID 的后置 ctor；main 变体有两个 PID 的 main，无保护对照只执行一次。正常运行均退出 0，无观察到的误杀，业务重复本身仍是不通过原因。

[持久证据与交接](main-entry/DEVICE-RESULTS.md) 包含三类 fixture 的编译/NDK lld 链接命令、a/b/c/d 的设备命令与原始输出、120 个原始时间值、IR 读回失败输出及供 Lead 转派的候选 diff。报告还保存在 main-entry/out/demo-final/report.json。候选 diff 没有应用到 overlay；当前写作用域只包含测试和本文。

### 未完成 / 已知限制（继续验证）

- a 根因确认：DetectUtils.cpp 的 ptrace_self_attach 父子分支均 ret void 并回到业务调用方；修复超出写作用域。隔离候选会停用自附加监控，行为取舍与三处同步由 Lead/owner 处理，候选未编译、未真机验证。
- d 根因未完全定位：失败的上界包含加载、103 的 libc 探针和 detector；103→105 窗口为 4.887 / 4.720 ms，不能单凭上界超标断言 detector 精确入口或执行时间超标。调度与分阶段性能分析未完成，仍不能声明预算已满足。
- 设备 fingerprint 含 Android 12，与 release/API 属性不一致；未独立核实系统版本。仅以实际 getprop 返回值标注 API。
- 原样 IR 的 opaque pthread_t alloca 仍导致读回编译失败；未修复。未做 JVM/APK、加载后附加、fallback exit_group(127) 路径、多线程加载、热卸载；LLVM 20 未编译验证，其他 ABI 未做真机验证。


## ctor 验证补充：分段测量与 kill fallback（2026-12-01）

继续在同一 GM1901 / OnePlus 7 真机测试，getprop 为 Android 17 / API 37 / arm64-v8a；NDK r30 和 Clang SHA256 未变，未开 rootdetect。仅改测试，pass 未修复。

```powershell
python -B -m unittest discover -s tests/main-entry -p test_device_check.py -v
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --samples 30 --out tests/main-entry/out/phases-fallback
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --samples 1 --out tests/main-entry/out/loader-check
```

```text
Ran 5 tests / OK
phases-fallback: a 未通过 / b 通过 / c 通过 / d 未通过 / e-kill-fallback 通过 / exit=1
loader-check: a 未通过 / b 通过 / c 通过 / d 本轮四个样本通过 / e-kill-fallback 通过 / exit=1
device-clean-files / device-clean-directory: exit=0（两轮）
```

新增 120 个无外部 tracer 的分段样本中有 2 个上界超预算：5.272188 ms = 加载/探针 0.571875 ms + 检测窗口 4.700313 ms；5.000833 ms = 0.595416 ms + 4.405417 ms。全部检测窗口均小于 5 ms，分段求和、单样本和 PID 一致性校验通过。d 总体仍未通过，不能单凭上界认定 detector 本体超时。新增身份输出确认 fork 子进程的 PPID 等于原始 ctor PID，a 仍未通过。

原始 kill 路径 8/8 返回 137；测试侧将 kill(pid,9) 信号改为 0 后，8/8 都观察到原样 detector 的 exit_group(127)，最终 signal=0、exit=127，debug 有报告、release 无报告。此前“fallback 未验证”的历史边界由此更新。

[完整分段数据及 fallback 命令输出](main-entry/DEVICE-RESULTS.md#分段计时与-kill-fallback-补充2026-12-01) 已持久保存；两份 JSON 在 main-entry/out/phases-fallback/ 与 main-entry/out/loader-check/。

### 未完成 / 已知限制（分段与 fallback）

- a、d 未通过，pass 修复仍待 Lead 转派；没有应用候选 diff。
- 只分离了加载、探针、检测窗口和返回阶段，未测 detector 精确入口/出口或 helper/调度占比，探针也有开销。
- fallback 模拟信号 0，不覆盖 kill 返回 EPERM/ESRCH；加载后附加、JVM/APK、多线程与热卸载未测。原样 IR 读回仍失败；LLVM 20 未编译验证，其他 ABI 未做真机验证；设备版本属性不一致仍未核实。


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

额外回归通过：四ABI编链、string-enc O0/O2/Oz、CMake/ndk-build 冒烟、overlay同步工具18项，以及两份 registration.patch 在本次 LLVM 21 HEAD 独立文件上的 git apply --check。逐命令和原始输出、所有计时值见 [完整设备证据](main-entry/DEVICE-RESULTS.md#pass-修复后验证2026-12-01)；机器报告在 tests/main-entry/out/pass-fix-device/report.json 与 tests/main-entry/out/pass-fix-regression/report.json。

### 未完成 / 已知限制（修复后）

- LLVM 20 未编译验证，只同步文本；registration.patch 检查不替代 LLVM 20 对应 Base revision 验证。
- 主动自附加与持续监控能力已停用。未覆盖启动后附加、真实 JVM/APK、多线程dlopen、热卸载；JNI_OnLoad 仍通过 dlsym 显式调用。
- 通用 createThreadFunc 目前没有 UseThread=true 生产调用点，本轮验证实际 idadetect IR，未做通用线程 helper 运行期验证。
- 计时是本设备本轮40个样本的保守上界，不能代表所有设备/长期尾延迟；不是 detector 精确本体时间。
- fingerprint 含Android12，与release/API属性不一致，未独立核实系统版本。fallback仅将SIGKILL替换为0，未模拟EPERM/ESRCH；其他ABI仅编链，未做真机验证。
- ndk-build有Unsupported build environment MSYS警告，但完成编链并退出0。


真实线程 helper 补测：`thread_helper_check.cpp` 直接链接本次 `Obfuscation.lib` 调用 `createThreadFunc`。Android 32/64 位的 verifier、4/8 字节线程槽、pthread_create/回调签名及 IR 读回均通过（ARM/AArch64 ELF）。完整 MSVC 编译、执行命令与原始 PASS 输出见 [pthread helper补测证据](main-entry/DEVICE-RESULTS.md#独立审查补证真实-pthread-helper2026-12-01)。补测不执行生成线程，LLVM 20 未编译验证的限制不变。


独立复审结论（2026-12-01）：原P2“通用helper未被回归触发”已由真实helper的32/64位生成检查与IR读回证据关闭。审查未发现本次最终差异中的可行动功能缺陷、过度设计或明显冗余测试；LLVM21修复可交付，LLVM20仍未编译验证。线程运行期、启动后附加、JVM/APK及其他已列限制不变。


## 当前提交前复核（2026-12-01）

审查发现两处可复现的回归并已修复：一是仅传 `-irobf-indbr-scope=all` 或 `-irobf-icall-scope=all` 时，new-PM 入口未被 scope 触发；二是显式 `-irobf-detect-entry=main` 在无 main TU 中虽输出跳过告警仍生成检测 helper。修复后，三份 LLVM 21/构建树副本一致，LLVM 20 文本同步。

当前构建和回归命令：

```powershell
# 持锁执行 ninja clang；构建输出含 ObfuscationPassManager.cpp 编译和 Clang 重链
python -B tests/main-entry/test_scope.py --clang build/bin/clang.exe --work-dir tests/main-entry/out/review-current/scope
python -B tests/main-entry/check.py --clang tests/main-entry/out/pass-fix-ndk/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe --ndk tests/main-entry/out/pass-fix-ndk --work-dir tests/main-entry/out/review-current/main-check
python -B -m unittest discover -s tests/main-entry -p 'test_*.py' -v
python -B -m unittest discover -s tests/redteam -p 'test_*.py' -v
```

新增测试 3 项 scope 回归、main-entry 8 项单测、redteam 31 项单测均通过；ABI、string-enc、build-system-smoke、anti-tamper、cert-bind、fingerprint-scrub、raw-codegen 和 redteam baseline 回归均退出 0。设备报告为 OnePlus GM1901 / API 37 / arm64-v8a，未启用 `-irobf-rootdetect`，main-entry 当前矩阵 a/b/c/d/e/f 均通过。

### 未完成 / 已知限制

- LLVM 20 仅文本同步，未编译验证；registration.patch 检查不替代 LLVM 20 Base revision 构建。
- scope=all 只有编译期 IR/读回证据，尚未做真机运行时性能和兼容性验证。
- 设备验证不覆盖真实 JVM/APK、加载后附加、多线程 dlopen、热卸载和其他 ABI 真机语义；fingerprint/API 原值不一致的设备版本未独立核实。

## 最终 `.init_array` ctor 与 kill 路径复验（2026-12-01）

针对前文旧 Clang 的失败记录，当前源码经过 pass manager、DetectUtils 和 SelfCheck 修复后重新验证。持锁执行 `ninja -C build clang` 成功，实际重编 `SelfCheck.cpp`、`ObfuscationPassManager.cpp` 并重新链接；Clang SHA256 为 `4da564ffa0c9f1ad472f7aadd56edec4665ee281ca2a2a54b7bb13cb0bfd1da8`。

```powershell
python -B -m unittest discover -s tests/main-entry -p 'test_*.py' -v
python -B -m unittest discover -s tests/redteam -p 'test_*.py' -v
python -B tests/main-entry/test_scope.py --clang build/bin/clang.exe --work-dir tests/main-entry/out/scope-final2
python -B tests/main-entry/device_check.py --clang build/bin/clang.exe --ndk F:/Android/Sdk/ndk/30.0.16248370 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --out tests/main-entry/out/current-final
```

| 验收项 | 结果 | 证据 |
| --- | --- | --- |
| a 正常环境加载、ctor 和业务调用 | 通过 | 原始 PID 保持不变；三个受保护 `.so`/JNI 变体各执行一次 libc-ready ctor 和业务函数，返回值为 33；main 变体只执行一次 main。 |
| b 调试器附加后的 report/kill | 通过 | 内置 ptrace syscall tracer 捕获 8 个受保护变体的自 `kill(SIGKILL)`，设备结果 `signal=9`、adb 返回 137；debug 有报告，release 静默。 |
| c 纯 `.so` 初始化顺序 | 通过 | 无 `classes.dex`；链接后 `.init_array` 为 103 libc 探针、104 `ndkp_detect_ctor`、105 应用 ctor，业务调用在 `dlopen` 完成后发生。 |
| d 从 `dlopen` 到 ctor 的 5 ms 预算 | 通过 | library-debug 2.213542–2.966198 ms、library-release 1.909948–2.723437 ms、JNI-debug 2.137084–2.588490 ms、JNI-release 1.932084–2.662916 ms；40/40 样本通过。 |
| e kill 失败 fallback | 通过 | 将自杀信号改为 0 后，8/8 变体均进入 `exit_group(127)`，debug/release 输出符合契约。 |
| f 受保护 IR roundtrip | 通过 | 8 个受保护 fixture 的生成 LLVM IR 均重新编译为 object。 |

设备：OnePlus GM1901（OnePlus 7），Android API 37，arm64-v8a，SELinux Enforcing；NDK r30 `30.0.16248370`，未启用 `-irobf-rootdetect`。scope 回归 3/3、main-entry 单测 8/8、redteam 单测 32/32；设备脚本 exit=0。原始报告保存在 `tests/main-entry/out/current-final/report.json`，该目录按 `.gitignore` 忽略。

### 未完成 / 已知限制

- LLVM 20 仅文本同步，未编译验证；scope=all 只有编译期 IR/读回证据，未做真机兼容性或性能矩阵。
- 设备测试是纯 arm64 `.so` loader 和显式 JNI 调用，没有覆盖真实 JVM/APK、加载后附加、多线程 `dlopen`、热卸载或其他 ABI 真机语义。
- 旧的 fork 自附加与持续 tracer 机制已移除；本轮验证的是启动前由 loader 附加的 ptrace syscall tracer 触发 report/kill，启动后再附加的检测能力未验证。