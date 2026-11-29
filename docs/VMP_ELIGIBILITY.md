# VMP eligibility 首个窄增量

> 历史实验快照（旧批次 p46，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

P46 记录 C 的首轮安全收紧，以及 A 的部分交付：冻结 P45 工作区基线，并写清当前 Xposed/LSPosed 兼容与失败契约。
A 仍未完成；本轮不代表路线图整体完成，也不修改 runtime policy。

## A：已完成部分与未完成项

基线于 2026-11-29、HEAD `541ae7112015b6d1eeb397291e9082ceb97216dd` 捕获。
`work/p46-vmp-eligibility/baseline.json` 记录 80 个既有修改/未跟踪文件的 hash；
`before-working.diff` 和 `before-index.diff` 保留当时差异。P45 评估和样本证据继续作为历史快照。

LLVM 20/21 的 base revision 分别为 `f142f8afe21bceb00fb495468aa0b5043e98c419` 和
`2d287f51eff2a5fbf84458a33f7fb2493cf67965`；两份 registration patch 从各自精确 base 提取相关上游文件后，
`git apply --check` 通过。冻结 P45 Clang hash 和本轮构建输入记录在
`work/p46-vmp-eligibility/build-inputs.json`。

测试 candidate 复用既有 r30 布局的 sysroot 和工具，仅替换 Clang。LLVM 20 编译器源码对应精确 base，
但测试布局中的 `clang_source_info` 仍报告 LLVM 21 base，因此 LLVM 20 结果只能描述为本地 NDK 测试布局验证，
不能称为官方 NDK 20 发布包验证。测试设备为 GM1901、ARM64、4 KiB 页；fingerprint 对应 Android 12，
虽然 SDK 属性报告 37，不称为标准 API 37 覆盖。

A 尚缺最终 APK/方法级收据、启用/禁用/恢复矩阵和适配攻击者盲测；冻结输入与工作区基线本身不等于完成这些验收。

## C：保守 eligibility 合同

LLVM 20/21 对选中函数只在能证明当前 frame 编码保留必要语义时继续 VMP。门禁拒绝数量非恒为 1、非 entry block、
非零地址空间、`inalloca`/`swifterror` 等不能表示的 `alloca`。用于对齐证明的精确 `allocaCursor` 与保守
`frameUpperBound` 分开计数：无法证明精确 offset 时拒绝；对象须同时满足显式请求与类型 ABI 对齐，wrapper 的
16-byte 对齐不代表任意对象对齐。长度写在数组类型中的固定数组仍可进入支持验证。

`frameUpperBound` 上限为 **1 MiB（1,048,576 字节）**，计入参数/返回槽、对象及对齐余量、指令结果、operand 和
`ConstantExpr` 子 operand 的潜在辅助 slots，防止隐藏分配遗漏及大对象之后的结果槽溢出。该值是保守估计，可能拒绝实际
frame 小于 1 MiB 的函数；它不是单个 `alloca` 的可用额度，也不是线程栈、递归深度或整条调用链的栈安全保证。

volatile/atomic load/store、非零地址空间 load/store、所有 `AtomicRMW` 和 `cmpxchg` 均拒绝保护。`fence` 允许
`System` 与 `SingleThread` scope；当前 VM handler 使用 system `seq_cst`，对允许的 fence 提供保守加强，custom scope 拒绝。
普通非 atomic 访问和固定数组属于需由独立 fixture/oracle 覆盖的支持边界，不是对 LLVM 完整内存模型的承诺。非 strict
拒绝应报告函数和原因、保留其原 IR 且不产出该函数的 VMP 字节码；LLVM 21 strict 模式还应使所选不支持函数编译失败。
未选中的函数不受此门禁影响。

上述合同对应两版 `aVMP.cpp` 的 SHA-256（源码标识，不代表最终构建或测试通过）：

| LLVM | SHA-256 |
| --- | --- |
| 20 | `329731b242e74a491f9f27406eb3becdacd52200605b6867d27cc5ea2d7f7db2` |
| 21 | `aab759ad79aa073f5129bc6d33307bea8771ada18b9d30b5ea231490fc5d6e3c` |

## 本轮验证结果（2026-11-29）

本节依据 `work/p46-vmp-eligibility/` 中最终 `*-final.json` 及 roundtrip 的 `*-verified.json` 命令、退出码和对应 `.log`；
早期候选记录不代替最终结果。上述两版 overlay 源码 hash 与 `candidate20.json` / `candidate21.json` 中的构建输入一致，
实际测试布局内 Clang 的 SHA-256 已复核为：

| LLVM | Clang SHA-256 |
| --- | --- |
| 20 | `d1c485afb818bca136f9ae85221f850279b07c9cbbfe6c2a2671efd92c9be89a` |
| 21 | `423d58f7dc518fc94333f9272df6e6837deff9785d269d1dd4890f5e8c9bac01` |

主机为 Windows x86_64，NDK 测试布局和 GM1901 设备口径见上文。以下检查均退出 0，但覆盖范围分别限定如下：

| 检查与本地记录名 | 结果与范围 |
| --- | --- |
| `patchcheck20-final`、`patchcheck21-final` | 两版 registration patch 在精确 base 提取的相关上游文件上通过 `git apply --check`。 |
| `build20-final`、`build21-final` | Clang 与 resource headers 增量构建通过，分别耗时 19.54s、19.93s；不是冷构建成本。 |
| `strings20-final` / `strings21-final`、`abi20-final` / `abi21-final`、`buildsystem20-final` / `buildsystem21-final` | 字符串 O0/O2/Oz 的 plain/CSE/per-key/bind 四配置、四 ABI 编链、arm64 CMake/ndk-build smoke 通过；四 ABI 编链不等于四 ABI VM 设备语义覆盖。 |
| `strict21-final`、`post21-final` | strict 拒绝、兼容和无 flags 隔离、bytecode/receipt 检查通过；post 检查 16 个 native targets、286 个间接分支及 bytecode 不变。以上共 8 项 host matrix 命令通过。 |
| `eligibility20-final`、`eligibility21-final` | 每版 28 项拒绝：函数级诊断、被拒绝 IR 保持原样且无保护输出，无 flags/未选中路径不变；9 种合法 IR 形状产生真实 VMP bytecode。LLVM 21 另逐例验证 strict 拒绝诊断及合法函数 receipt。两版固定数组与普通内存访问的独立 C oracle 均在设备执行通过；9 种手写 IR 不全部属于设备动态覆盖。 |
| `callframes20-final`、`callframes21-final` | 两版各 plain/VMP/protected × O0/O2 六模式设备语义通过，耗时分别为 19.49s、18.53s；LLVM 21 protected/O2 包含真实 post。 |
| `memoryops20-final`、`memoryops21-final` | 两版拒绝/64-byte 边界等检查及 O0/O2 设备语义通过；LLVM 21 另含 inline constants 的 O0/O2-post 语义与 owned 分配回收观察。 |
| `fusion21-final` | `multi_cap` 融合 4 组、`reserved_fence` 融合 3 组，post IR、真实对象路径与独立设备 oracle 通过。 |
| `roundtrip20-verified`、`roundtrip21-verified` | 两版各 12 组合（concurrent 四模式、global O0/O2 各四模式）设备语义通过，分别耗时 25.56s、15.81s；每个保护模式逐一断言指定函数存在真实 bytecode，plain 模式断言无保护输出。 |

初版 Clang 的构建期负对照 `eligibility-first-negative20/21` 内 `results.json` 检出了 lifetime `ConstantExpr`、
`BlockAddress` 隐藏 slot 以及大对象后 load 结果槽三项误放行；最终双版对这些形状诊断拒绝。该对照仅证明这些
fixture 能检出初版问题，不泛化成旧版全部行为或设备错算结论。

roundtrip 正式引用 verified 结果，复现命令（仓库根目录、Git Bash）：

```bash
bash tests/vmp/roundtrip.sh work/p46-vmp-eligibility/candidate-ndk20 windows-x86_64 192.168.43.102:5555
bash tests/vmp/roundtrip.sh work/p46-vmp-eligibility/candidate-ndk21 windows-x86_64 192.168.43.102:5555
```

两条命令均退出 0；证据为 `work/p46-vmp-eligibility/roundtrip20-verified.json`、`roundtrip21-verified.json` 及同名
`.log`，JSON 保留实际命令。`global_roundtrip` / `global_tls` 局部使用 `optnone` 保留普通全局/TLS 内存引用，
不把这两个函数称为完全优化的 O2 覆盖。原 volatile fixture 在两版门禁下均拒绝（exit 1）；旧 `roundtrip20-final` /
`roundtrip21-final` 的 native fallback 仅作历史诊断，不作为本轮正式 VMP 回归证据。

新增 eligibility 检查已接入 `.github/workflows/build.yml` 的 build 模式，未传 `--serial`，执行主机编译/IR/链接检查，
不执行设备 oracle。本节设备结果来自本机手动指定 `--serial 192.168.43.102:5555` 的独立运行，不代表 CI 已完成设备验证。
本地日志、IR、对象及 `results.json`/`commands.json` 位于上述工作目录，不随 Git 交付；本轮没有新增完整 APK/LSPosed 验收。

审查状态：**【初审3项已修并真实回归，但最终Astra复审未完成/未获通过】**。主流程报告最终复审请求（含限定为编译器
正确性的请求）仍被工具以 cybersecurity risk 拦截，未获得最终通过结论；不将本轮描述为已通过完整独立审查。

## A：当前 Xposed/LSPosed 兼容与失败契约

受保护身份应来自模块自身 DSO 及其签名 APK 来源，不取宿主进程包名或宿主签名。兼容边界允许宿主侧 Java/ART hook、
模块回调和多类加载器；模块受保护 RX 页遭 inline 改写仍按篡改处理。

runtime 通过本 DSO 地址定位 APK 来源。仅当 `installedRoot(path, root)` 将该路径识别为 Android 安装目录时，
才枚举同目录 APK 集合，并要求存在 `base.apk` 且成员证书一致；自选的非标准来源路径不套用这套完整安装目录语义。
当前没有完整的 package name、version、split dependency 或允许 split 集合策略。

已检查的 APK 文件集合对应当前 DSO 生命周期快照。安装内容更新后，要使用新集合需建立新的 DSO 生命周期快照；当前没有
通用热重载协议，也不声称重启或重新加载能自动处理所有更新情形。验证失败当前调用 `exit_group(127)`，会终止承载模块的
LSPosed 宿主进程；只禁用模块功能的替代策略尚未实现。本记录说明现有行为，不改变 runtime policy。

## 明确留待后续

路线图 B 是**全 DSO 来源契约收敛**：定义并验证各 `PT_LOAD` 的文件来源、APK 条目与 offset、重定位、RELRO、BSS/零填充、
合法 VMA 拆分及可变元数据。P46 未交付 B。路线图 C 后续的 P2 schema/generator 与独立验证器、P3 每构建/每方法 ISA
及多样性也未交付；本增量不重写 VM、不扩张完整字节码架构，也不宣称完成全部 memory-model 语义。
