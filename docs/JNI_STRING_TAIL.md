# JNI 字符串创建尾部合并

> 历史实验快照（旧批次 p39，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-26（Asia/Shanghai）。这是本地候选；保留 p32–p38 修改和证据，未提交、
推送或发布。验证证据位于 `work/p39-jni-string-tail/`；该工作目录不随 Git 提供。
本轮最终候选已完成下述主机、真实 IR、设备正反例和同输入测量；核心实现与现有证据
已通过 Astra 独立复审，最终记录见
[`final-review.json`](../work/p39-jni-string-tail/final-review.json)。本机验证不扩大为发布
或目标业务应用验收。

## 实现范围

`StringProtection.source()` 保留每条字面量独立的静态数组、record 序号和编码选择。
各 case 只赋给普通 `const void*`，UTF16 case 同时赋 codeunit 长度，再跳到所选编码的
创建尾部。每种实际出现的编码只生成一处 `NewStringUTF` 或 `NewString` 调用。
空串和 UTF16 sentinel、MUTF8 NUL/代理编码、越界异常和 JNI 返回值语义沿用原实现。
`StringRuntime` 的 intern、按 classloader 缓存、16 把锁、失败重试和明文驻留生命周期保持原合同。

LLVM 20/21 新增默认关闭的 `-irobf-cse-phi-edges`。启用时，CSE 仅对直接引用保护字符串
global 的 PHI incoming，在普通 branch/switch 所选边初始化对应 record：

- 前驱只有一个 successor 时，在前驱 terminator 前插入。
- 目标只有一个唯一前驱时，在目标首个非 PHI 指令前插入；前驱的其他出口不执行该初始化。
- 其他情况使用 `SplitCriticalEdge`，合并同一个 switch 目标的重复边，并保留单输入 PHI。

`LowerConstantExpr` 后先保存原始指令快照，避免重扫新拆分块和新调用。
PHI 初始化缓存与普通块扫描的 `LiveBuffers` 独立，按插入块及首部/尾部位置分别缓存。
后继先布局而提前插入的前驱尾部 guard，不会抑制该前驱更早的普通使用或首部 PHI guard。

这是直接 protected-global PHI 的有限修复。由 `LowerConstantExpr` 物化的派生 GEP/bitcast、
间接指针查表以及 EH/callbr/indirectbr 仍沿用已有处理，不能声称任意指针 PHI 都只解密所选 record。
没有新增 JNI 专用 pass、volatile workaround、汇编屏障或运行时 helper。

`NativeCompiler` 仅在 `stringSymbols` 非空的 native IR 编译命令中显式启用
`-irobf-cse-phi-edges` 和已有的 `-switch-to-lookup=false`。
后者禁止 SimplifyCFG 将至少 3 个同编码 case 转成常量指针表，保留直接 global PHI；
作用范围是整个含字符串的 `native.cpp` 编译单元，也影响同单元普通 native 方法。
它不禁止后端生成机器跳表，最终 `.o` 的反汇编仍有机器跳表。
缺少 `-irobf-cse-phi-edges` 的旧 Clang 会报告 unknown option 并停止编译，避免旧 p38 编译器静默接受
新生成器后一次解密整个编码组。无字符串时不增加这一编译器能力要求。
原 IR 的 buffer/state/region/capacity 校验和验证后直接从同一 IR 生成对象的流程保留。
真实旧 p38 编译器拒绝证据见
[`reject-old-compiler-command.json`](../work/p39-jni-string-tail/reject-old-compiler-command.json)。

## 路线探针和被拒绝的方案

探针从冻结 p38 `StringProtection.java` 独立 javac 生成 old、plain-PHI 和 volatile-case 源。
冻结源 SHA-256 为 `c17c8eb606a12354af6758c39d7ff75c03481bf80d3cba32782981491a9bc8d7`。
大池包含 264 条记录：260 MUTF8、4 UTF16；另有各 2 条同编码和 4 条混合编码输入。

保存的 96 份旧编译器 IR 使用修正后的 CFG 检查器重新检查，原首次报告保留：

| 旧编译器路线 | IR 数 | 从 dispatch 到所选 case 的直接 record 调用 |
|---|---:|---|
| old 和一次普通 post-CSE 再优化 | 48 | 所选 record 一次 |
| plain-PHI / volatile-case，O0 | 16 | 所选 record 一次，仍为未优化局部变量形态 |
| plain-PHI / volatile-case，O2/Oz | 32 | 不安全；在共用编码尾部解密整组 incoming |

`probe-ir-recheck-v2.json` 修正了首次检查遗漏 dispatch/entry 调用和 `fastcc` 的问题。
无直接 switch 的形态返回 inconclusive，不能按安全通过。负例自检要求 entry 或 merge 的
额外 eager decode 被拒绝。检查器只观察直接 record decoder 站点和 CFG，不替代真实运行时验证。

volatile store 可被 SimplifyCFG sink 到共用尾部；两条同编码也出现相同问题。
因此放弃 volatile 源码方案。普通第二遍 `-Oz` 虽仍保持所选调用，但没有合并 JNI 站点：
大池普通 dispatch text 保持 9,284 B；QSEG 为 9,172 → 8,860 B，仍有 264 处创建调用。
该再优化还改变 decoder 调用约定/nonnull，并将 QSEG 共用 descriptor 参数从 6 项删为 5 项。
未采用这一改变既有 ABI 校验合同却未完成目标的路线。

## 定向回归与最终候选验证

`tests/string-enc/phi_edges.ll` 保留 O0 CFG 的六个场景：critical edge、重复 switch 边与多 PHI
共用 record、重复边的唯一前驱、backedge、后继先布局时的较早普通使用，以及同块首部/尾部
PHI 缓存冲突。`phi_edges.py` 验证 guard 位置、每条路径的 record 集合及缓存共用次数，
并注入 eager merge 调用证明检查器会拒绝旧错误行为。

```powershell
python tests/string-enc/phi_edges.py --clang <candidate-clang> --output <new-output>
# hardened 模式加 --hardened；LLVM 21 QSEG 另加 --certificate <public.der> --segmented。
```

新旧 tail 探针支持 `--major 20/21` 和 `--variants old plain-phi`；old 不启用新选项，
plain-PHI 启用上述两个选项。最终矩阵为 8 种输入形态（大池、混合编码、各 2/3/4 条全
MUTF8 或全 UTF16）× 3 个配置（LLVM 21 ordinary/QSEG、LLVM 20 ordinary）×
O0/O2/Oz × old/plain-PHI，共 24 组、144 次真实编译。全部 `selectedOnly=true`；
plain-PHI 每种实际编码只有一处 JNI 创建站点。无 switch 的形态仍为 inconclusive，
不计作安全通过。结果见
[`tail-matrix-summary.json`](../work/p39-jni-string-tail/tail-matrix-summary.json) 和
[`tail-matrix-final-commands.json`](../work/p39-jni-string-tail/tail-matrix-final-commands.json)。

最终 LLVM 21/20 两个独立候选已构建成功，registration patch 的 exact-base apply-check 通过。
候选 Clang SHA-256：

| major | SHA-256 |
|---|---|
| 21 | `34fd29345d57f04dca812fb5e23cbdb56be24bddd1a3144d1c51bcad69dc0e60` |
| 20 | `bce6be78e2f9f8c306f893c1b26ea63d6e40fc21ca6215d22c24904c0d1687ed` |

最终 Java core 测试 49 项通过、零失败/跳过，其中 `StringProtectionTest` 7 项通过，
包含主机 CheckJNI 差分和真实 ordinary/QSEG arm64 编译。新增 4 条同编码输入在
MUTF8/UTF16 × ordinary/QSEG × O2/Oz 下执行 8 次 IR 编译，验证共享创建站点、
直接 PHI、所选 record 和无 eager dispatch decode。报告见
[`final-java-results/`](../work/p39-jni-string-tail/final-java-results/) 和
[`final-java-test-command.json`](../work/p39-jni-string-tail/final-java-test-command.json)。

- LLVM 20/21 主机字符串 roundtrip、lifetime、string-enc、四 ABI 和 CMake/ndk-build
  smoke 通过；首个 build-system21 因候选 NDK 缺少 `build/cmake` 支持而失败，记录保留，
  补齐布局后的成功结果见
  [`host-rest-commands.json`](../work/p39-jni-string-tail/host-rest-commands.json)，其余见
  [`host-commands.json`](../work/p39-jni-string-tail/host-commands.json)。CSE 14 项和
  QSEG 236 项 Python 测试通过。
- 核心 CSE native/VMP、LLVM 20 native、scoped，以及 QSEG lifetime/scoped 设备
  回归通过，见 [`core-commands.json`](../work/p39-jni-string-tail/core-commands.json)。
- 普通和 QSEG 的完整 APK integrity 正反例、主机验签及 generated JNI 重检通过，见
  [`apk-device-commands.json`](../work/p39-jni-string-tail/apk-device-commands.json)。这些
  无字符串符号的编译不增加 lookup/PHI 选项。
- 最终普通与组合字符串 APK 的 ART/CheckJNI 差分和严格认证负例通过，分别见
  [`final-normal/device-results.json`](../work/p39-jni-string-tail/final-normal/device-results.json)
  和 [`final-combined/device-results.json`](../work/p39-jni-string-tail/final-combined/device-results.json)。
  最终 QSEG 字符串结果为 4 个正例（两个 main 的 baseline/protected）和 14 个负例通过，见
  [`final-qseg/device-results-v2.json`](../work/p39-jni-string-tail/final-qseg/device-results-v2.json)。
  纯字符串 QSEG 的最终 APK 主机检查执行 22 项，18 项通过、4 项因 fixture 前提跳过：
  3 项需要受保护方法/生成的 integrity-recheck fixture，1 项需要 VM 段。lifetime
  mismatch 用例仅在无 VM 段时跳过；含 VM 的 `qseg-integrity-p39` 定向复跑 1 项通过、
  零跳过，保留原 lifetime policy 拒绝断言。结果见
  [`final-qseg-apk-host-v2-command.json`](../work/p39-jni-string-tail/final-qseg-apk-host-v2-command.json)
  和 [`vm-lifetime-host-recheck-command.json`](../work/p39-jni-string-tail/vm-lifetime-host-recheck-command.json)，
  首次无 VM 导致 StopIteration 的失败日志 `final-qseg-apk-host.log` 保留。
- Python 探针/回归脚本语法检查与全仓库 `git diff --check` 通过。

Astra 审查发现的两个 P1 已修复：首部/尾部 PHI 缓存共用可能抑制首部 guard，已按
`(block, AtBlockStart)` 分开并由 `head_tail_cache` 回归覆盖；至少 3 条同编码 case
可能被 SimplifyCFG 转成指针表并提前解密整组，已在含字符串的 native 编译中关闭该
IR lookup 转换，并由上述 3/4 条同编码矩阵覆盖。旧编译器门槛也有真实拒绝检查。
核心实现与现有证据的 Astra 独立复审通过，未报告剩余代码阻塞；以
[`final-review.json`](../work/p39-jni-string-tail/final-review.json) 为最终记录。

QSEG 初次 `segment-aead` 负例只翻转容器末字节；最后的 `dex2c_runtime:cse` lazy 段
未被该 main 访问，因此该负例未触发预期拒绝。负例现从已认证原目录取全部 ENTRY，逐条
翻转其 ciphertext offset 的一个字节，再仅重算外层摘要；目录、tag、期望退出码 127
和禁止业务输出的断言保留，`index-aead` 仍只修改 offset 16。最终 v2 通过；原失败
[`final-qseg/device-results.json`](../work/p39-jni-string-tail/final-qseg/device-results.json)
及对应 APK 保留于 `qseg-first-attempt/`，不覆盖历史证据。

## 同输入体积与计时

普通和组合 fixture 各自按同一 fixture 输入、相同保护模式与配置对照；普通为 290 条
字符串，组合为 287 条，不能跨两组混用记录数。p38 before 与 p39 final 使用不同候选
编译器并各自独立生成签名证书，随机加密与链接/封装也存在差异，最终产物对照不是仅改变
生成器的单变量实验。共享尾部对 dispatch text 的隔离判断来自同编译器 old/plain-PHI
探针；下表记录固定输入的最终产物变化，不能将全部差异归因于尾部合并。
最终普通、组合与 QSEG IR 均保持逐条独立 decoder 站点，dispatch 无 eager record 调用，
每种编码只有一个 JNI 创建站点。

| 同组 p38 → p39 | 字符串 | dispatch text | native.o | 最终 SO | 签名 APK |
|---|---:|---:|---:|---:|---:|
| 普通 | 290 | 10,136 → 8,100 B | 89,568 → 83,944 B | 253,936 → 254,344 B | 2,867,616 → 2,867,616 B |
| 组合 | 287 | 10,028 → 8,020 B | 90,088 → 84,512 B | 1,188,912 → 1,183,424 B | 3,817,888 → 3,813,792 B |

两组 dispatch text 约减少 20%；普通 SO 增加 408 B，APK 不变，组合 SO 减少 5,488 B、
APK 减少 4,096 B。对象与最终链接/封装的变化不能互相替代，不能声称所有包体都缩小。
最终 QSEG 独立样本为 290 条，dispatch text 8,164 B、native.o 42,672 B、SO
232,488 B、APK 2,847,209 B；没有将其与普通配置当作同配置前后对照。
各最终 IR、对象、SO 与 APK 的测量和哈希见
[`artifact-metrics.json`](../work/p39-jni-string-tail/artifact-metrics.json)。

同一 GM1901、4 KiB 页、CheckJNI，固定读取 256 条字符串，普通和组合各 8 轮交替
p38/p39，每次启动新的 ART 进程。热路径预热 20,000 次后读取 2,000,000 次，包含
volatile sink 与索引分发成本。

| 指标 P50，p38 → p39 | 普通 | 组合 |
|---|---:|---:|
| 首个字符串，含库加载和首次绑定 | 19.637 → 19.911 ms | 34.341 → 33.129 ms |
| 256 条首次访问，含首个字符串 | 27.583 → 27.680 ms | 41.966 → 40.373 ms |
| 热读取 | 23.731 → 23.910 ns | 23.610 → 23.909 ns |

普通冷/热基本持平，组合本组冷读稍降、热读接近；8 轮单设备结果不支持普遍加速结论。
完整 P50/P95、原始样本和计时条件见
[`benchmark-normal.json`](../work/p39-jni-string-tail/benchmark-normal.json) 与
[`benchmark-combined.json`](../work/p39-jni-string-tail/benchmark-combined.json)。本轮未启用
`--enforce-reference-budgets`，不能宣称历史性能预算通过；这些数据也不是 Activity
或完整业务 APK 的启动测量。

## 证据边界

已安装 p31、外部工具链与 QD 工作区未改动。保全检查确认 22 个外部文件、1,963 个 p38
证据文件和 673 个冻结基线文件保持一致，见
[`preservation-check.json`](../work/p39-jni-string-tail/preservation-check.json)。
GM1901 报告 API 37，但 fingerprint 为 Android 12；其设备结果不能归为标准 API 37
兼容性证据。本轮未验证 API 26、16 KiB 页设备、Linux 消费者、完整 QD 应用或商用
方案等价性。direct-global PHI 以外的派生指针、EH 与 scoped 路径沿用原处理；Java
明文缓存和 native 明文生命周期未改变，不从尾部合并推导密码强度或明文驻留改善。
