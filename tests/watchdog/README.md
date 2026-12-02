# Watchdog 专项回归

本目录验证 `-irobf-watchdog -irobf-detect-entry=ctor` 生成的实际运行期。
无 watchdog 开关时不注入变换；单独 policy 参数也不启用 watchdog。
支持目标限 Linux/Android 小端 AArch64 LP64，其他入口策略和目标编译失败。

## 当前行为

默认策略为 `degrade`。`-irobf-watchdog-policy=kill` 仅在成功附加后的监控操作失败时，
通过预先获取的 parent pidfd 尝试 SIGKILL；附加被拒绝即使选择 kill 也安全降级。
同一 DSO 的 watchdog TU 若混用 `kill` 与 `degrade`，两个策略标记都会存在，初始化确定性失败为状态 4，
不创建 watchdog child 或保留运行期 FD；`policy-conflict` 专项将两种策略的 TU 链入一个 DSO 验证该结果。
运行期不调用 PR_SET_PTRACER、不清除宿主 Yama 授权，不修改 dumpable 或设置 EXITKILL。
测试 loader 为监控成功用例显式授权；生产环境没有此授权时可能正常降级。

每个进程通过抽象 Unix socket 协调多个独立 DSO，其他 DSO 记录 busy（6），不再创建竞争 watchdog。
owner 卸载后不自动将监控移交给仍加载的其他 DSO。
child 使用 CLONE_PIDFD 获取原子关联的实例句柄；父侧停止 child、child 侧执行 kill 策略均使用 pidfd，
不按可复用的数字 PID 发信号。watchdog 被杀后宿主保持存活。

私有 joinable pthread 创建并等待 exit_signal=0 的 raw clone child，不修改宿主 SIGCHLD 控制。
pthread 使用 pthread_sigmask 屏蔽应用信号并保留 libc 内部协调信号；raw child 再使用原始 syscall
屏蔽所有可屏蔽信号。child 不调用 libc、不返回业务代码，并关闭继承的业务 FD。
wait4 失败会尝试 waitid(P_PIDFD)，旧内核 EINVAL/ENOSYS 再尝试受 __WNOTHREAD 限制的 waitid(P_PID)。
两类等待都失败时保留准确错误和状态 7；child 的晚到状态更新不能覆盖该终态。

Android 在父线程任何 pidfd 调用前通过 weak android_get_device_api_level 查询 API，
缺少查询或 API<31 均记录 unavailable。pidfd_open 在 API30 的 app allowlist 中，
required pair 中的 pidfd_send_signal 从 API31 起支持，故联合门禁取 31。
API29/30 测试在 pidfd syscall 上安装 RET_TRAP，确认门禁避免进入这些调用。
这不是低版本真实 APK 验证，也不能保证 vendor 自定义 seccomp 的兼容性。

atfork 通过 `__register_atfork(..., __dso_handle)` 按 DSO 注册，缺少接口或注册失败安全退出初始化。
带 DSO handle 的清理回调先于 atfork 注册，最终卸载时先停止/回收线程并关闭 watchdog FD，之后 libc 才移除该 DSO 的 atfork 回调。
FD 锁覆盖 ctor socket/pidfd/mapping 的创建登记及
reaper pipe→reader/writer 登记→clone→writer 关闭→child pidfd 发布；槽位交换与 close 同属临界区。
临界区也覆盖 atfork prepare 与关闭路径，fork child 清理继承引用时不会与卸载关闭槽位并发。
临界区不调用 pthread_create/join。普通 fork 子进程关闭自身继承引用，不写父进程共享 stop、不 join 父线程。
clone 失败出口先解锁，再通过会取锁的清理函数关闭槽位。
Android 的 `unload-fork-window` 用例在 dlclose 清理暂停点并发执行 fork，检查 child FD 回到基线且父进程可重新加载。

glibc/Linux 运行期尚未验证首次 `dlopen`、最终 `dlclose` 与 fork 并发；在该平台上，宿主必须用自己的进程级同步，
让所有线程的 `fork()` 与 watchdog DSO 的首次 `dlopen()`、最终 `dlclose()` 串行执行。普通运行期 fork 无此额外限制。

状态为：0 disabled、1 starting、2 monitoring、3 degraded、4 unavailable、5 stopped、
6 another DSO owns monitoring、7 cannot reap。共享状态的错误字段用于专项观测，不是公开应用 API。

## 运行命令

从仓库根目录运行，每个 major 使用独立输出目录，保留失败目录，不覆盖首次失败证据：

```powershell
python -B tests/watchdog/check.py --clang build/bin/clang.exe --ndk work/watchdog-review-ndk21 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --out tests/watchdog/out/21-final-next
python -B tests/watchdog/check.py --clang work/build-llvm20-remediation/bin/clang.exe --ndk work/watchdog-review-ndk20 --adb F:/Android/Sdk/platform-tools/adb.exe --serial 192.168.43.102:5555 --out tests/watchdog/out/20-final-next
```

脚本用所传 Clang 编译实际 pass 产物，使用候选 NDK 的 sysroot、resource headers 和 linker。
重建后需先确保候选 NDK 的 resource headers 对应 major。可用 `--mode <模式>` 多次选择定向用例，
用 `--repeat 20` 重复运行；`--repeat` 必须至少为 1，`--out` 目标目录必须不存在，以免覆盖旧证据。
CI 的 `--compile-only` 会运行相同的编译、IR 与 ELF 检查并跳过 adb；它不代表设备运行期通过。
build workflow 会上传这些检查生成的 loader、共享库和 `report.json`，可直接推送到设备运行完整模式，
无需在本机重编测试二进制；报告记录其 Clang SHA256 与源码 revision。
设备模式的 report.json 保存 Clang SHA256、设备内核、逐命令退出码和测试结果；
各命令日志保存在同目录。设备命令有超时；失败返回非零，不静默跳过核心断言。

编译检查包括 policy-alone 与 plain IR 字节一致、入口/目标拒绝、IR 读回及两个独立 DSO 编链。
当前 27 个设备模式覆盖默认/显式策略、混合策略 TU、多 DSO、attach denial、监控失败、watchdog 被杀、
pidfd 实例身份、信号与 SIGCHLD、SA_NOCLDWAIT、初始化故障、反复卸载、凭据协调、
父退出、低 API RET_TRAP、fork 卸载、等待 fallback/双拒绝及 SIGSTOP/SIGCONT。
children 通过 /proc/*/status 的 PPid 计数（含 zombie），不依赖内核可能缺失的 task/TID/children。

## 首轮 FD 失败与已有验证

`out/20-final-current/fork-unload.log` 保留首次失败：父重载已回到 monitoring，
但 FD 计数不等；当时的 errno=4 不是额外 FD 的身份或泄漏证据。
后续逐项 FD 诊断定位到 bionic 延迟打开的 `/sys/kernel/tracing/trace_marker`，
是 libc tracing FD。loader 保留逐项 FD 输出，仅从 watchdog 基线计数排除两个已知 trace_marker 路径，
不排除 socket、pipe、pidfd。证据见 `out/20-fd-diagnostic/` 和 `out/20-fd-control/`。

此前定向结果：LLVM20 fork-control/fork-unload 各20轮、双等待拒绝/wait4 fallback 各10轮通过；
LLVM21 fork/status 定向40轮通过。报告为 `out/20-fork-current/report.json`、
`out/20-status-current/report.json`、`out/21-fork-status-current/report.json`。
这些结果使用之前的 Clang，不能代替最新源码的重新构建及完整矩阵。

## 历史专项与 NDK r30 证据

归档的完整专项报告各自记录了当时 25 个模式通过；它们使用审查修复前的 Clang，不能证明当前源码或新增的
`policy-conflict` 与并发 `unload-fork-window` 检查通过：

- `out/20-final-all/report.json`：LLVM20 Clang SHA256
  `e4bbf4a630ccd92e2b0d96909c4d0b0286a2bdd99ddaa22670348b61a271561c`。
- `out/21-final-all/report.json`：LLVM21 Clang SHA256
  `4f7de056cfd7809980b88071aa571a15ce8ff7376d61555dfa5949865e588758`。

历史矩阵包含 `fork-init-unload`。该模式的独立复跑报告为
`out/21-init-final/report.json`，使用同一 LLVM21 SHA256，结果为 `status=passed`。
它在 watchdog reaper 仍处于初始化事务时触发并发 fork，反复执行 child `dlclose`，
每轮记录 child fork 前后的 FD 基线并要求一致；初始化窗口样本与已进入正常 monitoring
的样本分开统计，后者不能使窗口覆盖断言通过。模式还临时屏蔽 SIGCHLD，避免测试 loader
自己的 handler 抢先回收被测普通 fork child。

另一组独立的 NDK r30 APK 证据记录在
`work/core-hardening-sample/r30-watchdog-validation/report.json`：NDK r30 Clang SHA256 为
`b90a672abc1fbeb9662744111c972edab0e9ba0da5a97c58846bf1737544d82c`，launcher 在 arithmetic TU 添加 watchdog 参数；
签名 APK 静态校验通过，设备 main/worker 各 39 个语义用例通过。该结果是 NDK r30 集成样本，
不是 LLVM20/21 最新 overlay 的完整 watchdog 矩阵，也不覆盖本节新增的两项并发/策略用例。
该样本引用的独立 watchdog 报告 `out/21-r30-b90a-20261201/report.json` 是 B90A 编译器的历史 25 模式结果，
早于本次修复，不应与当前 27 模式清单混为一谈。
样本的 `arithmetic.raw.ll` 与 post 处理后的 `arithmetic.ll` 是一对关联产物；修改编译器、watchdog pass 或 post 规则后，
必须从同一轮构建重新生成 raw IR 和 post IR，再重建、签名并验证 APK。不可把旧 raw/post 文件交叉配对。

最终 Clang 的通用回归已由主代理在 LLVM20 和 LLVM21 两个 major 全部通过：
每版四 ABI 编链、string-enc 12项以及 CMake/ndk-build build-system 检查均为 exit0。
逐项日志与审计报告见 `work/watchdog-review-regressions/report.json`。
两份 registration.patch 各自 Base revision 的正反向 apply --check 已由主代理验证 exit0。
额外 O0/O2 policy-alone、IR 读回、两个受保护 TU 的 LTO 共享库链接记录在
`work/watchdog-review-extra/`，没有 LTO 设备语义结果。

## 未完成 / 已知限制

- 历史 LLVM20/LLVM21 25 模式报告及 LLVM21 初始化窗口独立报告早于本次审查修复；当前 27 模式矩阵需用修复后的 Clang 重新运行。
- glibc/Linux 没有 fork 与首次加载/最终卸载并发的运行期验证，调用方必须按上文要求串行化这些操作。
- atfork 注册失败分支仍未注入运行期故障验证。
- 双等待 syscall 均被策略禁止时，库无法保证即时 reap；状态7明确报告该限制，外层测试 subreaper 在宿主退出后回收。
- 默认不修改 Yama，受权限/SELinux/已有 tracer 限制可能完全不监控；busy DSO 也不提供独立监控保证。
- 仅在 OnePlus GM1901、API属性37、SELinux Enforcing、arm64-v8a 的 adb shell loader 中验证，
  没有真实 APK/JVM、其他 ABI 设备、glibc Linux 运行期或 vendor seccomp 矩阵。
- API查询门禁不能排除 API31+ vendor 对允许 syscall 施加 RET_TRAP 的策略；未安装全局 SIGSYS handler。
- 保留历史失败和当前限制，不声明通用兼容性、无性能影响或已完成最终独立复审。
