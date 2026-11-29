# 保护强度研判与演进路线图

快照日期：2026-11-29。本文是评估与工程规划，不实施 runtime/pass 修改。商业样本五个 SO 的同一性及 IDA1–5/MT 静态观察已整合，尚无商业样本设备实测或同样本强度对测。

由多名 GPT-6.1 Sol 分工取证与编写，GPT-6 Astra 独立审查；审查结论随最终交付说明记录。

版本收束：当前工作区统一为 [p32 未发布候选](P32_CANDIDATE.md)，基于已提交 p31。商业样本观察、历史测试及源码行号引用保留原快照归属；p33–p46 仅为旧实验批次，不是 release。§3.4 与 §6 已补充后续 VMP eligibility 的实现状态，不能继续把已拒绝的 IR 形状表述为当前可达路径。

## 1. 结论与适用范围

当前工程已经有自定义字节码 VM，并非只有常见的控制流混淆：aVMP 把选中函数的 LLVM IR 编码为私有字节码，链接解释器 bitcode，按方法克隆和专用化解释器，并通过原生分发器保留外部调用。LLVM 21 进一步具有独立于 payload key 的逐方法 opcode 映射、有限多组融合、handler/操作数字段布局变体及部分敏感状态回收。应沿这条路径演进，不为“自定义 VM”这个名称重新写一套解释器。[E02–E08]

这里的“自定义”描述字节码和执行机制，不代表全部从零原创；解释器 README 标明其移植来源为 ALLVM。工程强度要看当前实现、生成产物和适配恢复成本，不能由“自研”标签推断。[E10]

但现有证据不足以声称达到“顶级商业壳”，也不能给出有意义的强度百分比或商业排名。当前更准确的定位是：**已有多层保护和较认真语义回归的专用保护工具链；抗适配恢复、复杂语义边界、跨设备兼容与完整业务成本仍需证据。** LLVM 20 与 21 的能力也不能合并表述。[E09–E17]

最高优先级之一是补齐适配攻击者盲测。历史旧恢复器在 p12 候选上从 9/9 恢复变成 0/9 通过格式校验时，9 个入口密钥和 971 个块标签仍能恢复；当时没有编写适配新映射的恢复器，也没有测出攻击耗时倍数。它证明旧恢复规则需要适配，不能证明算法难以恢复。更早的恢复后重链接使用了旧 IR 作为 JNI/分发环境，属于白盒链接验证，不能改称独立 APK-only 重链接。[E15、E16]

商业样本已从连续取指/分派/槽写回证实解释器核心，并呈现普通 DEX 与选择性 native 方法共存。这支持沿现有 aVMP 演进；近期优先闭合少量关键方法的启动、初始化、JNI、失败处置及结果消费，分别量测结构恢复、ABI 与缓冲区生命周期，而不是追求包装器数量或重写 VM。[§5.2]

本路线图面向合法 Xposed/LSPosed 模块：保护对象是**模块 APK、它携带的 DEX/资源/SO，以及选中的业务语义**，不是宿主 APK。Root、LSPosed 的存在不作默认拒绝理由；兼容范围允许宿主 Java/ART hook、模块回调及多类加载器。**模块受保护 RX 的 inline 改写，除非另有明确允许策略，仍按篡改处理**，不能与 CSE 全 RX 合同矛盾；下文 XP 兼容/零误杀验收均限于此范围。模块身份不能取成宿主的 PackageManager 签名或进程包名。完全控制客户端时，分析者仍能修改检查器、输入或结果；离线客户端不能承诺绝对防篡改，也不能在没有外部可信单调状态时承诺可靠防回滚。

## 2. 快照与证据规则

- 参考 HEAD：`541ae7112015b6d1eeb397291e9082ceb97216dd`，但本文判断基于当日**工作区文件**。已存在大量 runtime、Dex2C、tests、文档和配置修改；不是该提交的发布质量评估。
- [config/patchset.env](../config/patchset.env) 当前为 `p32`，注释日期 2026-11-29。原评估读取的 p45 配置仅为历史实验标识；已发布的 `0.1.12/p17` 与本地 p32 候选继续区分。配置版本不是发布凭据。
- **代码实现**：本次读到调用路径或实现；不等于已运行该路径。**历史验证**：仓库文档或既有本地结果记录的过去运行。**本次复验**：本轮实际执行的检查。**未验证**：尚无本轮可复核结果，不据此作强度结论。
- 本轮阅读历史 JSON 是证据审读，不是重跑设备，也没有重新 hash 全部历史产物。本地 `work/` 归档并非均随 Git 交付；下述历史数值不自动覆盖当前所有未提交改动。
- `docs/CORE_HARDENING_ROADMAP.md` 已记录 M1/M2/M3/M4 的阶段交付，本文不把它们重复列为尚未实现；其现行优先级仍是减少重复工作、提高敏感函数保护收益和验证成本。[E01]

## 3. 已实现能力、实际边界与证据

### 3.1 aVMP：已有的自定义 VM

| 维度 | 当前实现与边界 | 证据属性 |
| --- | --- | --- |
| 编译与执行 | IR → 字节码/数据槽 → 解释器 bitcode 链接 → 方法私有 clone → wrapper/原生分发。共享状态及解释器可变缓存在链接后设为 TLS；外部调用仍有可分析的原生边界。 | 本次代码审读，[E02、E08]。 |
| Opcode 映射 | LLVM 21 编译时另取系统随机源，为每方法生成映射并重写私有分发边，随机源或专用化失败终止编译。LLVM 20 仍从 `vm_function_key` 推导映射，不能宣传为同一代私有 ISA。 | 本次代码对比，[E03、E11]；p12 运行记录是历史证据。 |
| 字节码加密 | 基本块 payload 使用 ChaCha20 密钥流，另有 opcode 状态编码、块 token/链状态。算法名称不能证明密钥在离线客户端不可恢复，亦不能把整条 VM 格式称为已完成密码学认证。 | 本次代码审读，[E04]；历史密钥/块标签恢复见 [E15]。 |
| 融合 | LLVM 21 每函数最多四组，且受本函数未使用的四个保留语义码限制；只选同块、相邻、有依赖、首值仅被后者使用的同宽整数运算对。支持族为 add/sub/mul/and/or/xor，排除相关 wrap/exact 标记；不是任意基本块优化器。 | 本次代码审读，[E05]。 |
| Handler/字段布局 | 融合组 H0 使用原运算，H1 将其中首个适用 add/sub 改为同宽 carry/borrow；L0/L1 为四字段的两种读取顺序。并非所有 handler 已有多种实现，更不是每条指令都有任意布局。 | 本次代码与历史 M2 记录，[E05、E06]。 |
| 调用/状态生命周期 | 两版 p9 路径改为逐调用数据帧，避免回滚覆盖 caller 指针、别名和 sret 写入。LLVM 21 后续擦除退休控制帧、部分持久解码缓存、三处 owned 堆内联常量；不能据此声称所有数据帧、寄存器、spill 或消费者副本均擦除。 | 本次源码和历史记录，[E07、E12、E13]。 |
| 有界内存操作 | 显式 memops 开关把已选中函数内不超过 64 字节的部分标准 memcpy/memcmp 展开。动态长度、特殊约定等不在该降低范围；不能将此推导成整函数没有原生调用。 | 本次代码，[E14]。 |
| 生产链门禁 | Dex2C 的 LLVM 21 路径使用 strict、SelfCheck、entry 和 post；Oz/post 后核对 IR，生成对象时禁用进一步 LLVM IR passes。不能仅凭命令行旗标认定最终 APK 实际执行了所有保护。 | 本次调用链，[E17]。 |

共享解释器源目录不直接随 overlay 构建编译；实际输入是各 major 的 `vm.h`。本次读到 LLVM 20/21 的 `binary_ir_length` 分别为 158212/183036，头文件 SHA-256 分别为：

```text
LLVM 20  a2d21ccff800b78689815fb210ea632c5415a0021068a63c515de15723c6bff1
LLVM 21  ec262aef10c1b1142a321150cc2d105559c031e697afbda1dbe368b9a4669972
```

这是本轮读文件得到的标识，不是两份 bitcode 重新生成或执行通过的证明。解释器 README 的 p15 条目仍写 LLVM 21 为 152604 字节，不能用该历史尺寸代替当前头。当前 CORE 路线图及测试 README 明确后续 p26–p28 只更新 LLVM 21；LLVM 20 仍保留 p9。后续修订必须同时固定源、生成器、生产 Clang、目标 ABI 和生成头，不能仅提交共享 C++ 源。[E10、E12、E13]

### 3.2 SelfCheck 与其他 pass

SelfCheck 明确使用 FNV-1a64，只扫描符合条件的 VMP 字节码 blob；加载时校验并折入入口 key，entry 选项在每次入口复算当前方法。它不是密码学 MAC，不覆盖解释器全部机器码、DEX/ART 或 APK。LLVM 21 的分段路径还接入 QSEG 校验，不能把它与普通 blob 路径混写成一项独立信任根。[E18]

已有 CertBind 将证书混合值接入 VMP 入口 key 和字符串解码材料，不能说当前只有布尔检查；但公开证书输入不创造秘密，也不等于完整 APK 验签结果已约束全部业务。现有独立 CSE runtime 明确禁止自身 CSE/包名/证书绑定，以避免初始化循环，后续数据流接线应保留这一边界。[E34]

现有混淆组合包含常量变换、字符串保护、间接调用/全局引用/分支和控制流平坦化。它们可增加局部阅读与批处理成本，但 pass 数、IR 分支数或函数体积均不能直接当强度。Flattening 实现主动跳过 VMP wrapper 和 `.AProtect` 产物以避免膨胀/冲突；“再给解释器整体平坦化”不是可直接叠加的增强方案。[E19]

Root/debug/time/模拟环境/banDump/hideMaps/fakeMaps 七类现有检测是 main-only TU 接线。无 main 的 JNI SO 不自动连接到 JNI_OnLoad 或构造器，不能仅据旗标宣称 XP 动态防护已覆盖。`VmProtectDetect` 是环境/模拟器检测，和 aVMP 虚拟化不是同一功能；RootDetect 当前检查 uid==0 也不等于全面识别 root 环境。XP profile 不应照搬这些拒绝型策略。[E20]

`-irobf-cse-bind` 的进程 cmdline 包名约束与模块 APK 身份是两个维度。通用 XP profile 避免误启宿主包名约束；确有固定宿主需求时另行定义允许集合，不能代替模块证书和内容验证。[E21]

### 3.3 LLVM 20/21 必须分开交付

| 能力 | LLVM 20 | LLVM 21 |
| --- | --- | --- |
| p9 逐调用帧、外部原生异常穿越 | 已有实现和历史回归，仍有语义边界。 | 已有并继续演进。 |
| 独立于 payload key 的方法映射 | 当前仍为 key 派生映射。 | p12 私有映射与 dispatch 专用化。 |
| 多组融合、H/L 变体 | 当前源码没有相应实现。 | 有限四组及首批 H/L。 |
| p26/p27/p28 回收 | 未移植当前生成解释器。 | 历史专项和样例已记录。 |
| strict/post 与本项目 Dex2C 生产链 | 当前不提供同等 strict/post 路径；不能套用 LLVM 21 回执。 | NativeCompiler 明确要求 Clang 21 并接线。 |
| QSEG | pass manager 显式拒绝相关 segmented 选项。 | 已有实现；实际启用与最终包另验。 |
| 保守 VMP eligibility | 已加入 alloca/frame、volatile/atomic、地址空间及 fence scope 门禁，有本地编译/独立设备 oracle 历史记录。 | 同步门禁，另有所选函数 strict 拒绝与合法 receipt 检查。两版范围见 [E35]。 |

后续明确选择“LLVM 21 为新增保护主线，LLVM 20 维持已声明范围”或单独投入移植。移植需各自精确 Base revision、对应 reader 可读的 bitcode 和设备语义；跨版本复制文件或普通四 ABI 编链通过不能替代这些结果。[E09–E14、E17]

### 3.4 先补语义契约，再扩大保护面

原评估中 [E23、E24] 的风险链来自 eligibility 收紧前的冻结源码。当前 p32 已加入两版保守门禁，历史批次 p46 的编译、IR 与独立设备 oracle 结果见 [E35]；这些是历史专项记录，本次文档整理没有重跑设备。下列区分已拒绝形式、仍支持边界和后续工作，不能把拒绝门禁等同于实现完整 LLVM 内存模型：

1. 带 personality、内部 invoke/landingpad/funclet 等 EH 函数在 eligibility 阶段被拒绝；“已有异常支持”主要指原生异常穿过无 personality 的 VM 函数。向量/token 被拒绝，variadic 函数被跳过，strict 应将所选函数拒绝提升为编译失败。opcode 常量或 handler 存在不代表可交付该语义。[E22]
2. 两版现在拒绝数量非恒为 1、非 entry、非零地址空间、特殊标记或无法证明 offset/显式及 ABI 对齐的 alloca。精确 `allocaCursor` 与保守 `frameUpperBound` 分开，后者计入潜在辅助槽并限制为 1 MiB；超估可能拒绝实际较小的函数，该值不是递归/线程栈安全保证。`alloca [N x i32]` 的固定数组类型与独立数量仍分开处理，合法数组及普通内存访问有独立 C oracle 历史记录。[E23、E35]
3. 当前 eligibility 拒绝所有 AtomicRMW 和 cmpxchg，旧编码器/handler 中 max/min/nand 等不保真的静态链保留为拒绝依据，不能再描述为所选函数可通过当前门禁进入的保护路径。这一增量交付保守拒绝，不声称已实现这些原子语义。[E24、E35]
4. volatile/atomic load/store 与非零地址空间内存访问现在拒绝。fence 仅允许 System/SingleThread scope，VM 使用 system seq_cst，custom scope 拒绝；**更强 ordering 本身不是错误**。LLVM 21 strict 会使所选不支持函数编译失败；非 strict 诊断后保留其原 IR，不产生该函数字节码，未选中路径不受门禁影响。完整内存模型、其他目标和 ABI 仍需单独证据。[E24、E35]
5. 保留了原 call 的 calling convention/attributes 不等于所有 ABI 已验证。sret/byval、聚合返回、窄整数扩展、浮点/NaN/舍入、对齐、TLS、回调、异常生命周期和跨 DSO 都需要分 ABI 证据；不要将普通四 ABI smoke 解读成四 ABI VM 运行语义已覆盖。[E08、E25]
6. 跨 VM longjmp、线程取消、异步信号重入在历史 p9 边界外。数据帧按调用分配的栈峰值需结合递归深度；当前控制帧上限 256 也不是业务栈安全保证。正常/异常 pop 擦除控制帧不等于 wrapper 数据帧退出擦除。[E07、E23、E26]

## 4. 模块 APK 完整性与 XP 兼容

本节整合主代理提供并以仓库文档定位的 APK/CSE 事实，不重复实现审计。

### 已有基础，不重复造检查器

- `verifyApkSignature` 默认关闭；不开启时的证书提取/绑定不能称完整 APK 验签。开启的候选路径已有真实 v2/v3 签名与内容验证，固定 DER 证书身份；明确拒绝 v1-only、多签名者、轮换、v3.1、未知算法、ZIP64 等，不把它们写成已兼容。[E27]
- p32 候选包含历史批次 p45 的来源绑定，在初始化和复验时交叉核对 Raw/Posix 来源、anchor 映射及 ELF RX 文件范围，把 SO 与签名 APK 中匹配的库条目绑定；同目录 APK 与 base.apk 按固定证书核验。anchor 证明其对应文件来源，不自动证明所有 PT_LOAD 来源一致，也不能单独检测 COW。[E28]
- CSE 已对同 SO **全部可执行 PT_LOAD 文件字节**做代码摘要及实时页权限复验，不只是 `.text` 或单 anchor；已有 descriptor/region/blob/cache 范围与登记检查。下一步是收敛全 DSO 来源、跨层元数据和暖态窗口，不是从零增加 RX 保护。Raw/Posix 的同进程交叉检测不构成独立信任根。[E29]
- 显式 APK recheck 同步、加锁、重新扫描签名和内容；101 初始化与各零 pool TU 的 103 检查可重复扫描，不能写成启动只验一次。快路径 stat 核对也不能等同于每次调用都完整重验内容。[E27、E28]

### 下一步的契约

1. **模块身份与安装集合**：从实际加载模块 SO 的签名 APK 来源识别模块，不取宿主身份。为 base/split 的包名、version、split 依赖及允许集合定义一致性策略。当前同目录枚举和同证书核验不是 manifest 集合语义；这是待定义的策略，不据此声称正常 Android 安装已存在可利用漏洞。
2. **全 DSO 来源**：在既有 RX 摘要上逐 PT_LOAD 定义文件来源、APK 条目、offset/范围和 VMA 拆分关系，合理接受动态重定位、RELRO 转换、BSS/零填充与合法 split VMA。不要把 RW 内存与磁盘逐字节相等作为通用合同。数据注册表、GOT/函数指针等需区分允许变更与不可变身份；这仍不是全进程可信。
3. **时间与故障**：按冷启动、暖态、低频敏感业务入口和更新/重载安排检查。校验失败当前 `exit_group(127)` 会终止所在 LSPosed 宿主；接入方须明确何时允许进程级 fail-closed，何时可在首次发布受保护结果前禁用模块功能。不能认证失败后继续使用敏感结果，也不能无条件把杀宿主当兼容策略。
4. **分发演进**：有真实分发需求时，单独设计并测试多签名者/轮换/v3.1 的身份链及 SDK 选择；保持未知格式拒绝，不能为兼容而直接忽略。Android 官方 v2/v3/v3.1 分别定义签名覆盖、proof-of-rotation/SDK 范围和 Android 13 起的 v3.1 轮换选择，不能混为证书摘要白名单。[O3–O5]
5. **磁盘与执行态**：APK 内容签名覆盖磁盘 DEX/资源，不等于 DEX 加载后、ART/JIT、JNI 注册表或运行期对象均被认证。按实际模块加载器、桥接和回调界面规定执行态覆盖边界；避免引入“发现 Xposed 就拒绝”的自相矛盾策略。

## 5. 商业能力与实物对照的证据边界

### 5.1 官方能力说明

DexGuard 官方说明包含数据加密、控制流混淆、代码虚拟化、名字混淆、编译期多态与多处完整性/防篡改检查；DexProtector 官方文档列出证书/APK 内容检查、native 混淆/加密、资源保护和环境检测。[O1、O2] 这些是**厂商公开能力自述**，不是本轮商业样本实测，更不证明某一配置、版本、客户包或“顶级”排名。

O2 页面明确提示已不再更新、内容可能不准确，并指向 Licel 当前 Android 文档 [O6]。因此 O2 仅作官方历史能力目录，不用来证明最新版本的实现或验收效果。

可据此列评估维度，不能据功能菜单判胜负：本工程已在 VM、字符串、APK 内容验签和部分 RX/元数据检查上有实质实现；欠缺的关键证据是适配后恢复成本、保护点到真实业务的覆盖、执行态窗口、兼容矩阵与成本稳定性。商业产品的部署、策略与多层接线也应作为交付维度，而非只比某个 pass。环境检测能力不能直接搬到以合法 root/LSPosed 为前提的模块策略。

### 5.2 商业样本实物对照（已整合的只读静态观察）

主代理以 MT 完整读取五个 SO 条目（每页 65536 字节），SHA-256 与 IDA 原文件逐一一致，5/5；IDB 审计均为零补丁。完整 hash、APK 元数据和原始路径见主代理所有的 [PROTECTION_SAMPLE_EVIDENCE.json](PROTECTION_SAMPLE_EVIDENCE.json)，本编写者只读复核收据字段，未重新读取完整二进制。[E33]

| MT APK / ARM64 SO 对应 | 已核实的关联 |
| --- | --- |
| 相机 `com.xhey.xcamera`，`v3.0.505.1` / `30050501` | IDA1=`libshell-superv.com.xhey.xcamera.so`（742592 字节），IDA2=`libshell-supervbasic.com.xhey.xcamera.so`（1266120 字节）。输入目录虽标 `v3.0.500.8_30050008`，两库完整字节一致，允许关联代码观察；不等同两个整 APK 版本。 |
| 起点 `com.qidian.QDReader`，`7.9.486` / `2026` | IDA3=`libjiagu_vip.so`（1011328 字节），IDA4=`libmsaoaidauth.so`（421888 字节），IDA5=`libmsaoaidsec.so`（688128 字节），均匹配当前 APK 条目。 |

下表对应 JSON 的 `referenceObservations.id`，完整地址及 MT locators 在收据中；本编写者未重跑 IDA/MT。地址为 ELF 虚拟地址（imagebase 0），Smali 行号为 **0-based**。证据分层：**代码存在**只说明有实现；**静态构建选择**说明当前配置常量选择的分支；**静态路径可达**说明可从可见入口连接调用/数据流，仍受运行条件约束；**设备观察**才证明实际执行。本轮商业样本没有设备观察，不能将前三层写成已运行。

| 来源 ID / 对象 | 连续代码或数据流证据 | 能支持的判断与边界 |
| --- | --- | --- |
| CAM-START / CAM-VM：相机接线 | `TodayApplication.onCreate→ColdBootManager.f→CTaskManager.Companion.a→ot6.b/c→luk.a(List)→XHeyMediaInitTask.<clinit>`，调用 `init(150…135)`（Smali 56–92）。`vmppro.<clinit>` 保存路径并依次加载两库；I1 `0xD5B0–0xD6F4` 分配 144 字节并写 `vmpctx:J`，I2 读取同字段，`0xE8E78/0xE8F64` 写 `+0x60` 材料并调 `+0x68` 初始化。 | 静态路径可达，尚非设备执行；构造任务列表即可触发类初始化，background 注解不证明后台。普通 DEX 启动与部分任务 native 化共存。 |
| CAM-VM：注册与解释器 | I2 `init(I)V→sub_7E118` 按编号选择 3525 个注册 case；64–188 字节短包装器经回调桥到 I1 `sub_A338→sub_9F80→sub_30E40`。I1 `0x30EB0–0x30EE4` 以 `LDRH W24,[X22]` 取指、低八位索引 handler 并 BR；`0x47194–0x4720C` 拆操作数、映射八字节槽、XOR 写回、PC+=2 重分派。 | 取指—执行—写回闭环证实寄存器式解释核心，主代理已独立抽查对应指令；3525-case 函数本身是 JNI 注册器，数量不代表 VM 强度或业务覆盖率。 |
| CAM-DATA：材料与处置 | `0xCD0C–0xCD78` 输入到 C6DD0，`0x8878→0x2AFB8→0x29E80` 结合 `+0x60` 材料变换到 C6DC8，`0x9F80` 按方法编号取记录，输入随后 free/清指针。配置 `DescrtyUtil.reportSecurityLog`，接收端上报 SensorAnalyzeUtil，条件影响 ABCUtil 两个 setter。 | 变换算法/认证属性未知，free 不等于擦除；native→报告回调未闭合。ptrace/inotify/权限写入实现存在，运行启用未知；`0x95630` 的 dlopen/dlsym 用于 liblog，不能称自定义 loader。 |
| QD-START：起点接线 | 主进程且 `this.h` 时，`QDApplication.onCreate→l(builder,true)→AsyncInitKnobsTask.<clinit>→StubApp.interface11(26350)`（Smali 30–40）；另见 CommonApi 15048、AudioCarActivity 13492。StubApp 按 ABI loadLibrary jiagu，失败以 nativeLibraryDir 绝对 System.load。 | 普通 DEX 与 native 方法共存；编号到具体 VM 方法未闭合。`StubApp.load` 的 `interface20=false→System.exit(1)` 语义未知，只连到自身生命周期，不能称 QDApplication 实际验签门。 |
| QD-IDENTITY：身份进解密 | I3 `JNI_OnLoad(0x299B88)→0x299724→0x29CF34→0x29CBC4` 获取包名及首证书字节；`0x299CFC` 确认 MD5 结构，`0x299810–0x299830→0x29B72C(mode3)→0x29B298` 用包名摘要作 IV、证书摘要作 key 处理镜像前 80 字节，结构吻合 SM4-CFB。`0x2B800C=2` 保留证书摘要，配置 1 改用包名摘要。 | 静态数据流/当前构建选择支持身份参与解密，主代理抽查了参数流；未证实可信证书比较、完整 APK 验签或错误必终止，不把公开身份材料当秘密。 |
| QD-VM / QD-LOADER：执行与装载 | `0x162A4→0x14668→0x15CA4→0xD6D8` 解析字节流和 24 字节槽；`0xD7B0–0xD7D4` 从 X28[W22] 取 32 位指令、经 19A14 分派、D8DC–D8E4 循环，EE98–EEA8 float sub 写槽，另有无符号比较。`0x8F84→0x52CC→0x4374` 解析桥指针，`0x5028→0x3D48` 处理动态项/依赖/重定位，4374 解析 SysV/GNU 符号。 | VM 闭环及 loader 支撑有代码证据，主代理抽查取指/写回；15C58 是参数类型分派。符号重排可能误导 API 标签，inflate 标签不证明解压；`JNI_OoLoad(0x9694)` 不是真 JNI_OnLoad，目标未闭合，XP 检测链未证实。 |
| OAID-ROLE：SDK 授权 | 起点 `QDApplication.l→r→com.qidian.QDReader.r` 装载 msaoaidsec；PEM/cache `OAID_KEY→MdidSdkHelper.InitCert→native com.bun.miitmdid.e.a`。两 APK 的 CertChecker 加载 msaoaidauth 并声明 native verifyCert。 | `InitCert→verifyCert→比较/决定` 未闭合，SDK 授权不等于 APK 验签；同名 SDK 不保证两 APK 中库字节相同。该独立封装不能归为 360 自有机制。 |
| OAID-LOADER：独立封装 | I4 `0x13EE8→0x13238→0x136A4→0x83D4`、I5 `0x14400→0x13728→0x13B68→0x8784` 建句柄；外层 JNI_OnLoad 解析后在 I4 13674/I5 13B38 调内部入口。ELF 类型检查、重定位/权限恢复与 NagaLinker/v8.83 日志均存在。载荷 offset/len 分别 `0x55000/4989`、`0x5E000/235131`。 | 初始化到内部入口静态可连；日志不确证厂商/真实版本。载荷未展开、加密算法及内部 VM 未确认，未见闭环不能推导全库无 VM。 |
| OAID-CHECKS：检测与配置 | I5 `0x1CEF8→0x1C544` 定时检查线程 status 的 gum-js-loop/gmain、fd 的 linjector、maps/ELF/SONAME/符号，分别接 `0x1C150/0x1C264/0x1C53C` 的 `_exit`。`0x1B8D4` 轮询 TracerPid/线程状态并接 syscall 处置；48814=249 选择轮询，fork/ptrace 是另一支路。两库有 CRC32，但检查的 203/204 门控字段全零且仅见读取。 | 检测—处置代码及当前静态选择成立，主代理抽查前两处退出指令；无设备执行证明，不宣称 ptrace 已运行、CRC32 已启用或已有 APK 验签。拒绝策略不能默认照搬 XP。 |

**由观察调整优先级**：保留已有自定义 VM，先选少量关键方法，交付 Java/模块回调→初始化→JNI→方法记录→VM→结果消费及失败处置收据；该 P6 最小闭环随 A 提前开展。P1 分开测注册/编号映射、字节码/handler 结构与业务语义恢复成本；P2/P5 分开验证桥接 ABI、槽模型和缓冲区所有权。完整库/包装器数量、算法名称及厂商名字均不替代这些验收。

两 APK 整包 hash、实际签名有效性、商业设备行为及同函数/同输入/同 ABI/同预算对测均未验证；MT 证书/签名方案仅为元数据。用户所称“腾讯御安全”“360 加固”的产品归属未独立确证，不据此排名；观察到的配置不代表厂商全部能力。

## 6. 可执行路线图

成本等级是排期粗分，不是承诺工期：S 为局部契约/收据工作，M 为跨编译与运行时的小闭环，L 为跨层或多设备验证，XL 为需多轮对抗与兼容迭代。所有新增数量、耗时和体积阈值均为**建议/待 baseline**；正式预算由真实模块工作负载决定。任何安全语义错误、未声明的 fallback 或 §1 兼容范围内的 XP 误杀都优先停线。

### 首个迭代：仅三项交付

进度更新：A 已有历史批次 p46 的基线冻结与 XP 兼容/失败契约，仍缺完整当前 APK/方法收据及盲测；B 尚未交付；C 的保守拒绝门禁及独立 fixture 首批已实现，两版验证记录见 [E35]，完整 schema 仍待后续。下表保留原交付目标，不把 C 首批重新列为完全未实现，也不把三项整体写成已验收。

| 任务 | 依赖与交付件 | 建议量化验收 / 成本 / 停线条件 |
| --- | --- | --- |
| A. 冻结基线、XP 策略与安装集合（部分完成） | 当前以 p32 整包候选为验收对象；历史 p45 工作区冻结名保留。补全工作区清单、diff/文件 hash、Clang/生成头/NDK Base revision、最终 APK/SO/开关和证书收据；写出模块身份、base/split 一致性及宿主故障策略。选少量关键方法，接出启动/JNI/结果消费收据；同步冻结盲测输入和攻击预算，禁止把原 IR 混入黑盒材料。 | 收据覆盖 100% 声明受保护方法及最终打包库；启用/禁用/恢复×main/worker 记录齐全，合法 root/LSPosed 误拒绝 0；异常签名/已声明负例无误放行。S–M，设备扩展另计。身份误取宿主、丢失安装集合成员、不能区分历史产物与当前候选即停线。 |
| B. 全 DSO 来源契约收敛 | 复用 APK verifier 和 CSE RX，不再叠一个平行检查器。交付各段 origin/offset、重定位/RELRO/BSS、合法 VMA 拆分及元数据允许变更表；先覆盖当前模块 SO。 | 每个受管 PT_LOAD 的来源可解释；正常直映/解压加载、合法拆分均通过；来源替换和已声明 RX/注册元数据负例按合同拒绝。L；RW 合法变化误杀、COW 与文件来源混淆、回调/加载锁死即停线。 |
| C. eligibility 与独立语义 fixture（首批已实现） | 已保守拒绝未保真的 alloca、所有 AtomicRMW/cmpxchg 及 volatile/atomic 等形式；有拒绝诊断、合法数组/普通内存 oracle 和真实 bytecode 检查。后续补齐语义码/融合保留码与字段/效应清单，交 P2 收敛生成器；不把拒绝原子操作写成支持其副作用。 | 首批历史验证范围见 [E35]；LLVM 21 strict 逐项拒绝，LLVM 20 不宣称同等 strict 能力。后续支持边界继续独立差分；固定数组与独立数量分开，较强 ordering 不冒充错算。S–M；无诊断裸奔、错码/越界、静默 fallback 或依赖旧 IR 才能证明恢复即停线。 |

三项完成前不扩大 VMP 白名单、不增加全局拒绝型环境检查、不再用零散擦除微优化替代主风险闭环。A 已有历史基线冻结，当前 p32 盲测仍须绑定最终材料与预算；P6 的启动/接线/结果约束最小闭环同步推进，不等待 P3–P5 完成，设备矩阵扩展再按阶段验收。

### 后续阶段与依赖

| 阶段 | 依赖 | 交付件 | 建议验收 / 成本与停线条件 |
| --- | --- | --- | --- |
| P1 适配攻击者盲测，最高优先级 | A；实物观察可提供方法但不能替代本工程测试。 | 新旧候选和固定任务；攻击者只取签名 APK/公开源码及声明的符号条件，内部 IR/key 单列白盒组。分记注册/编号、字节码/handler 结构及业务语义恢复，适配方法映射、融合、H/L，不只跑旧 decoder。 | 建议每组至少 3 个构建、2 类业务函数和固定预算；报恢复正确率、首次/适配后人工工时、工具复用及语义差分，超时按删失数据报告。L–XL；不能运行正常样本/身份不一致不计加固成功；适配后恢复成本回到基线则重定向研发。 |
| P2 语义闭环与 schema/generator 首批 | C；优先复用现有 aVMP。 | 版本化 schema 生成编码/解码基础、独立验证器和可复现 fixture；按差异补 alloca、volatile/atomic 等明确支持或拒绝，保留原生 ABI 桥。 | 建议受支持类型/边界/副作用清单 100% 有 oracle，至少 O0/O2/post 及真实 AArch64 执行，无差分错误；增量语料固定后再用约 10,000 条 defined-behavior 随机向量起步。L；错误结果、内存模型误保真、UB oracle、静默裸奔即停线。 |
| P3 每构建/每方法 ISA 与有限多样性 | P1 的可恢复路径、P2 的版本契约。 | 沿已有方法映射扩展 instruction families/字段规则/handler 生成；构建级 ISA 家族与方法级选择分开；生产随机源与受控复现机制分开保管，私有 manifest 不随 APK 发布。 | 建议先 30 个同输入构建测规范化后 handler/reader CFG、数据流和跨方法匹配，按观察分布报告，不能把 hash/seed 不同当成功。M–L；优化后归一、反向映射整体泄露、生成器不一致即停线。 |
| P4 Superinstruction 与选择优化器 | P2、P3；真实 profile 和成本基线。 | 在现有最多四组相邻融合上做有收益的候选选择，先保留定宽、无副作用边界，再按证据扩展小型数据流片段。输出 code size、dispatch 次数、热点频次与 native 调用泄露的成本模型。 | 比较相同语义、相同保护面下的字节码/解释器/SO/APK 总量及 P50/P95；先建议关键热调用 P95 不超 A 冻结预算，具体阈值待 baseline。L；仅字节码变短而总成本/恢复成本无收益，或跨异常/内存边失真即停止扩展。 |
| P5 内存/调用帧/ABI 生命周期 | P2；复用 p9、p26–p28 与既有 QSEG/CSE 合同。 | 分开定义 JNI/native/VM 桥接 ABI、槽模型、frame ownership、返回值/sret/异常及 callback；跟踪输入→变换→消费→释放/擦除的缓冲区所有权，先测控制栈上限和递归峰值。 | 建议普通/异常/递归/八线程/native→VM 重入全部差分一致，退休帧/owned 缓冲完整长度及邻接哨兵核验；有 borrowed 对照和故障注入。L；擦除仍活跃 caller/返回对象、分配失败改变语义、异常泄漏或栈预算失守即停线。 |
| P6 APK/运行态跨层接线与成本 | A、B；与 P2–P5 按实际接线组合。 | 冷启动/暖态/业务检查点、更新/重载、并发/JNI/加载器与宿主故障策略；在已有 cert-key 混合/SelfCheck 上，让完整验签与复验结果约束记录认证/派生材料、业务数据流和 VM 可用状态，不只增加可统一跳过的 bool。交付 bootstrap → 验签 → CSE/VMP 就绪的无环依赖图，保留最小独立验证路径；轮换/v3.1 按需求单做。 | 建议两代系统、两类设备与物理 4/16 KiB 页，main/worker 及 §1 允许的宿主 Java/ART hook、模块回调零误杀；未获允许的模块受保护 RX inline 改写按篡改验收。声明注入点的检查跳过/未就绪/认证失败不得发布受保护输出；报告扫描/锁等待及启动/检查点 P95。L–XL；初始化循环、宿主稳定性、身份链或内容覆盖退化即停线。 |
| P7 后端与交付产品化 | P1 证明热点仍在 native/统一模式，P6 兼容成本可接受。 | 再决定是否推进已有 M5 AArch64 选定函数后端变换；保持 unwind、BTI/PAC、重定位、W^X、最终封装/签名顺序。形成按敏感度选择的 profile、版本矩阵和可审计产物收据。 | 建议每个新增机器码族都有最终反汇编、ABI/语义/设备与封装认证对照；按成本模型限制热点，LLVM 20 移植另预算。XL；RX 摘要失配、展开/分支距离/页权限错误或只能靠 RWX 运行即停线。 |

### 自定义 VM 的实施原则

- **演进而非重写**：现有方法私有 clone、映射、融合、post 和测试是可复用资产；schema 初期只收敛重复事实，不立即引入复杂 DSL/JIT/多后端。
- **同一 ISA 规格，独立语义参考**：encoder/decoder 可以由 schema 生成，但 oracle 不能照抄同一错误实现。native reference、LLVM verifier、Defined-Behavior IR、Java/native/VMP 差分各自证明不同层面。
- **虚拟内存不等于硬件隔离**：当前槽地址和原生指针可交互；新增边界检查要和 LLVM 前置条件、别名及外部调用契约一致。把“VM 内存管理”与“不可观察内存”分开。
- **先测后扩展 ISA**：扩充 opcode 空间先解决保留码竞争、格式版本与旧 reader 拒绝；每构建/方法变化应保留正确解码、崩溃定位和私有重现收据。发布不依赖 debug 日志，避免日志输出映射/key。
- **多样性要对抗归一化**：去掉符号、地址、常量 salt、块顺序后测 handler 语义族、reader 数据流、CFG、融合形态和跨构建恢复器复用程度。随机种子数量不是安全指标；30 次构建也只是建议初测样本，不是熵证明。
- **保护与性能一起选择**：低频核心算法优先 VMP；热路径先保留原生并用已验证的轻量组合。H1 carry/borrow 最坏成本、整段解释器复制、缓存重建/擦除和全 APK 复验均入预算。不得用关闭关键认证换取“保护更快”的宣传。
- **接线不创造信任根**：多处检查及其数据依赖提高绕过成本，不创造客户端秘密；同进程 raw/libc 两路也不是两套独立信任根。P6 的故障注入只证明声明场景，不证明完全控制客户端时无法统一修改认证和消费路径。

## 7. 验收证据包与本轮检查

每阶段至少交付：源码/工作区快照清单、对应工具链与生成头 hash、命令/环境、输入与实际选中方法、raw/post IR → 对象 → 链接 SO → 封装 SO → 最终签名 APK 的关联、stdout/stderr/退出码、设备 fingerprint/SDK/页大小/ABI，以及失败样本。保护覆盖以最终产物与实际执行路径证明，不能只数注解或 metadata。

### 历史结果：本轮只读核对

- p9/p12 及 M1/M2/M3 的 VM 语义、融合与生命周期设备验证见 [E12、E13、E15]；不是本轮重跑。M2 历史已覆盖有限 H/L 组合，但粗计时不能隔离 carry/borrow 成本，也没有商业对测。[E06]
- p45 文档记录 host 33、final APK 22 中 18 pass/4 skip、origin 25；主代理本轮读取 `work/p45-apk-integrity/origin/results.json`，确认 `exitCode` 为 13 个 0、12 个预期 127。不是新运行 25 项。[E30]
- 主代理本轮读取 `work/p45-apk-integrity/sample-device/results.json`：enabled/restored 的 main/worker 各 PASS 39、checkpoint 45/scoped 0；disabled 两进程 inactive 且无 protected probe。这仍不是本轮重装或新设备结果，也未重新 hash 全部旧产物。
- p45 的 GM1901 为 ARM64/4 KiB；fingerprint 指向 Android 12，SDK 属性报告 37，**不能称标准 API 37 设备覆盖**。更早文档的“API 37”保持历史归属，不据此扩大当前兼容矩阵。[E30]

### 本轮实际执行

本节“本轮”仅指原评估编写阶段；后来 eligibility 专项见 [E35]，本次 p32 整包主机复核与待验项见 [候选汇总](P32_CANDIDATE.md#本次-p32-主机验证2026-11-29)。各阶段结果分别归属，不扩大为本次设备或独立审核通过。

| 检查 | 执行方与结果 | 只能证明 |
| --- | --- | --- |
| `python -B -m unittest discover -s tests/vmp -p test_opcode_diversity.py` | Sol 本轮 12/12 通过；主代理独立同命令也报告 12/12。不合并成 24 个独立用例。 | 检查脚本的映射解析、规范化、重复/旧规则反例等合同；没有调用当前 Clang 构建新 VM。 |
| `python -B tests/vmp/test_gen_vm_bitcode.py` | Sol 本轮 3/3 通过，BASH 指向 Git Bash。 | 临时目录、假编译器的生成脚本版本保护与选择写入合同；没有生成生产解释器 bitcode。 |
| `python -B -m unittest discover -s tests/apkverify -p test_verify_result.py` | 主代理本轮报告 17/17 通过；包含故意模拟报告写失败，stderr 的 failed 不代表 unittest 失败。 | APK 验证报告契约；不是实际签名算法、最终 APK 验签或设备抗篡改验证。 |
| 商业样本 SO 同一性与收据一致性 | 主代理完成五个完整条目的 SHA-256 与 IDA 原文件对照，5/5；本编写者只读检查 E33 的 hash 字段、读取标志、分页数及 IDB 补丁计数一致。 | 允许关联这五个 SO 的静态观察；不证明两 APK 整包相同、签名有效、代码实际执行或商业保护效果。 |

本轮未执行：Clang 构建、精确 Base revision 的 overlay apply-check、生产 bitcode 重生成、VMP 编链/新语义运行、真机安装/测试、适配恢复器盲测、商业产品同样本对测。CI 的 VMP 任务主要是不带 serial 的编链/静态门禁；设备结果必须独立提供。[E31]

商业样本 IDA1–5/MT 的只读观察和五个 SO 同一性已整合；代码存在、静态构建选择、静态路径可达与设备观察已分层，不将静态链路写成设备执行。本次只新增本文，不改配置版本、不提交、不发布。

由多名 GPT-6.1 Sol 分工取证与编写，GPT-6 Astra 独立审查；审查结论随最终交付说明记录。

## 8. 源码与记录索引

以下路径相对仓库根，行号是原评估快照中的定位提示，当前整理及并行修改已使部分行号移动，不能当作当前源码逐行证明。[E23、E24] 解释门禁收紧前的历史风险；当前 eligibility 合同与验证以 [E35] 和两版实际源码为准。

| 编号 | 精确证据位置 | 支持范围 |
| --- | --- | --- |
| E01 | [docs/CORE_HARDENING_ROADMAP.md:1–13](CORE_HARDENING_ROADMAP.md#L1-L13)、[168–182](CORE_HARDENING_ROADMAP.md#L168-L182) | 当前优先级及已交付阶段，避免重复规划。 |
| E02 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp:5130–5203](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L5130-L5203)、[5213–5255](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L5213-L5255) | 私有 clone、融合/映射专用化、bitcode 链接及 TLS。 |
| E03 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp:669–696](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L669-L696) | 系统随机映射与 debug 泄露边界。 |
| E04 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp:699–767](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L699-L767)、[obfuscation/aVMPInterpreter/aVMPInterpreter.cpp:2961–3009](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L2961-L3009) | payload 加密与 opcode 解码状态。 |
| E05 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp:377–411](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L377-L411)、[1889–1955](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L1889-L1955) | 变体、字段顺序、融合族和保留码约束。 |
| E06 | [docs/CORE_HARDENING_ROADMAP.md:236–295](CORE_HARDENING_ROADMAP.md#L236-L295) | M2 历史结构/设备/计时及限制。 |
| E07 | [obfuscation/aVMPInterpreter/aVMPInterpreter.cpp:613–653](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L613-L653)、[512–525](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L512-L525)、[3598–3600](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L3598-L3600) | 控制帧恢复/擦除、缓存及退出清理。 |
| E08 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMPDispatcher.cpp:9–50](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMPDispatcher.cpp#L9-L50)、[aVMP.cpp:3926–3932](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L3926-L3932)、[4074–4110](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L4074-L4110) | 原生分发、逐调用数据帧与返回/异常出口。 |
| E09 | [obfuscation/llvm-20/Transforms/Obfuscation/ObfuscationPassManager.cpp:93–95](../obfuscation/llvm-20/Transforms/Obfuscation/ObfuscationPassManager.cpp#L93-L95)、[448–449](../obfuscation/llvm-20/Transforms/Obfuscation/ObfuscationPassManager.cpp#L448-L449)、[llvm-21 对应文件:229–240](../obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPassManager.cpp#L229-L240) | LLVM 20 QSEG 拒绝；LLVM 21 strict/post 选项。 |
| E10 | [obfuscation/aVMPInterpreter/README.md:3–35](../obfuscation/aVMPInterpreter/README.md#L3-L35)、[scripts/gen_vm_bitcode.sh:18–40](../scripts/gen_vm_bitcode.sh#L18-L40)、[LLVM 20 vm.h:4](../obfuscation/llvm-20/include/aVMP/vm.h#L4)、[LLVM 21 vm.h:4](../obfuscation/llvm-21/include/aVMP/vm.h#L4) | 移植来源、生成输入、reader 保护、当前字节长度与历史说明差异。 |
| E11 | [obfuscation/llvm-20/Transforms/Obfuscation/aVMP/aVMP.cpp:583–621](../obfuscation/llvm-20/Transforms/Obfuscation/aVMP/aVMP.cpp#L583-L621) | LLVM 20 key 派生映射。 |
| E12 | [tests/vmp/README.md:28–71](../tests/vmp/README.md#L28-L71)、[docs/CORE_HARDENING_ROADMAP.md:300–369](CORE_HARDENING_ROADMAP.md#L300-L369) | p26/p27 仅 LLVM 21，历史设备观察范围。 |
| E13 | [docs/CORE_HARDENING_ROADMAP.md:372–407](CORE_HARDENING_ROADMAP.md#L372-L407)、[obfuscation/aVMPInterpreter/aVMPInterpreter.cpp:1638–1640](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L1638-L1640)、[2414–2415](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L2414-L2415)、[2484–2485](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L2484-L2485) | owned 常量擦除及未覆盖的临时副本。 |
| E14 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMPMemoryOps.cpp:15–60](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMPMemoryOps.cpp#L15-L60)、[docs/vmp-memops-p8.md:8–17](vmp-memops-p8.md#L8-L17) | 64 字节及不转换边界、eligibility 顺序。 |
| E15 | [docs/vmp-offline-p12.md:11–54](vmp-offline-p12.md#L11-L54)、[64–92](vmp-offline-p12.md#L64-L92) | 旧恢复器、可恢复密钥/块标签及未做适配盲测。 |
| E16 | [dex2c/VALIDATION.md:225–232](../dex2c/VALIDATION.md#L225-L232) | 历史完整恢复及白盒重链接限制。 |
| E17 | [dex2c/core/src/main/java/io/github/xihan123/dex2c/core/NativeCompiler.java:76–114](../dex2c/core/src/main/java/io/github/xihan123/dex2c/core/NativeCompiler.java#L76-L114)、[155–173](../dex2c/core/src/main/java/io/github/xihan123/dex2c/core/NativeCompiler.java#L155-L173) | 实际 LLVM 21 strict/SelfCheck/post/对象生成链。 |
| E18 | [obfuscation/llvm-21/Transforms/Obfuscation/SelfCheck.cpp:5–8](../obfuscation/llvm-21/Transforms/Obfuscation/SelfCheck.cpp#L5-L8)、[131–151](../obfuscation/llvm-21/Transforms/Obfuscation/SelfCheck.cpp#L131-L151)、[189–241](../obfuscation/llvm-21/Transforms/Obfuscation/SelfCheck.cpp#L189-L241) | FNV 范围、加载与 entry、分段接线。 |
| E19 | [obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPassManager.cpp:600–649](../obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPassManager.cpp#L600-L649)、[Flattening.cpp:251–263](../obfuscation/llvm-21/Transforms/Obfuscation/Flattening.cpp#L251-L263) | pass 顺序与避免重复混淆 VM。 |
| E20 | [obfuscation/README.md:110–115](../obfuscation/README.md#L110-L115)、[obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPassManager.cpp:173–198](../obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPassManager.cpp#L173-L198)、[625–634](../obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPassManager.cpp#L625-L634)、[RootDetect.cpp:73–85](../obfuscation/llvm-21/Transforms/Obfuscation/RootDetect.cpp#L73-L85)、[VmProtectDetect.cpp:5–6](../obfuscation/llvm-21/Transforms/Obfuscation/VmProtectDetect.cpp#L5-L6) | main-only/环境检测，不是 JNI SO 已自动防护的证明。 |
| E21 | [obfuscation/llvm-21/Transforms/Obfuscation/StringEncryption.cpp:418–419](../obfuscation/llvm-21/Transforms/Obfuscation/StringEncryption.cpp#L418-L419)、[1429–1450](../obfuscation/llvm-21/Transforms/Obfuscation/StringEncryption.cpp#L1429-L1450)、[ObfuscationPassManager.cpp:102–113](../obfuscation/llvm-21/Transforms/Obfuscation/ObfuscationPassManager.cpp#L102-L113)、[runtime/CSE_HARDENED.md:121](../runtime/CSE_HARDENED.md#L121) | 包名绑定与模块身份不可混同。 |
| E22 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp:1725–1858](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L1725-L1858)、[5690–5731](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L5690-L5731) | 类型/EH/variadic 拒绝及 strict。 |
| E23 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp:2013–2035](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L2013-L2035)、[docs/vmp-call-frames-p9.md:51–61](vmp-call-frames-p9.md#L51-L61) | alloca 独立数量/对齐的源码可达风险；数组类型自带长度与此分开，未本轮设备复现。 |
| E24 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp:2046–2074](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L2046-L2074)、[3322–3368](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L3322-L3368)、[obfuscation/aVMPInterpreter/aVMPInterpreter.cpp:1577–1595](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L1577-L1595)、[3254–3267](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L3254-L3267)、[3318–3351](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L3318-L3351)、[3431–3494](../obfuscation/aVMPInterpreter/aVMPInterpreter.cpp#L3431-L3494) | AtomicRMW op 编码→默认 add 的静态错误链；另有 load/store 修饰及内存模型支持边界，不把较强 ordering 当错算。 |
| E25 | [obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp:1512–1529](../obfuscation/llvm-21/Transforms/Obfuscation/aVMP/aVMP.cpp#L1512-L1529)、[docs/vmp-call-frames-p9.md:28–42](vmp-call-frames-p9.md#L28-L42) | 调用属性保留与实际历史语义范围。 |
| E26 | [obfuscation/aVMPInterpreter/aVMPInterpreterConfig.h:12–14](../obfuscation/aVMPInterpreter/aVMPInterpreterConfig.h#L12-L14) | 控制帧固定上限。 |
| E27 | [runtime/APK_VERIFY.md:3–8](../runtime/APK_VERIFY.md#L3-L8)、[34–45](../runtime/APK_VERIFY.md#L34-L45)、[69–84](../runtime/APK_VERIFY.md#L69-L84) | 发布/候选、默认关闭、格式边界及完整扫描成本。 |
| E28 | [runtime/ndkp_apkverify.cpp:19](../runtime/ndkp_apkverify.cpp#L19)、[46–119](../runtime/ndkp_apkverify.cpp#L46-L119)、[183–195](../runtime/ndkp_apkverify.cpp#L183-L195)、[215–305](../runtime/ndkp_apkverify.cpp#L215-L305)、[315–316](../runtime/ndkp_apkverify.cpp#L315-L316) | 主代理 APK 调用链审读；模块来源、签名、集合枚举和失败。 |
| E29 | [runtime/CSE_HARDENED.md:115–121](../runtime/CSE_HARDENED.md#L115-L121)、[254–281](../runtime/CSE_HARDENED.md#L254-L281)、[336](../runtime/CSE_HARDENED.md#L336)、[runtime/ndkp_cse_runtime.cpp:368–429](../runtime/ndkp_cse_runtime.cpp#L368-L429) | 已有全部 RX、注册元数据、复验与信任边界。 |
| E30 | [APK 来源绑定报告](APK_INTEGRITY.md#regression-evidence) | 历史 33/22/25/39、设备标识与证据位置。 |
| E31 | [.github/workflows/build.yml:354–373](../.github/workflows/build.yml#L354-L373)、[tests/vmp/roundtrip.sh:22–41](../tests/vmp/roundtrip.sh#L22-L41)、[tests/vmp/call_frames.py:204–216](../tests/vmp/call_frames.py#L204-L216)、[tests/vmp/fusion.py:518–590](../tests/vmp/fusion.py#L518-L590) | 编链与 serial 运行区分、变体次数上限。 |
| E32 | [tests/vmp/opcode_diversity.py:35–87](../tests/vmp/opcode_diversity.py#L35-L87)、[180–196](../tests/vmp/opcode_diversity.py#L180-L196)、[tests/vmp/test_gen_vm_bitcode.py:13–62](../tests/vmp/test_gen_vm_bitcode.py#L13-L62) | 映射规范化/三次构建脚本与假编译器测试边界。 |
| E33 | [docs/PROTECTION_SAMPLE_EVIDENCE.json](PROTECTION_SAMPLE_EVIDENCE.json) | 主代理样本收据：APK 元数据、五 SO 全量 hash/IDA、原路径/零补丁、工作区 sourcehash；10 条 referenceObservations 以 ID 关联 §5.2，含地址、MT locators、证据状态/限制及抽查记录，不是设备或整包验签结果。 |
| E34 | [obfuscation/llvm-21/Transforms/Obfuscation/CertBind.cpp:133–175](../obfuscation/llvm-21/Transforms/Obfuscation/CertBind.cpp#L133-L175)、[StringEncryption.cpp:1539–1544](../obfuscation/llvm-21/Transforms/Obfuscation/StringEncryption.cpp#L1539-L1544)、[runtime/CSE_HARDENED.md:64–73](../runtime/CSE_HARDENED.md#L64-L73) | 已有证书混合值的数据流与 CSE runtime 防初始化循环约束；不代表完整验签结果已绑定全部业务。 |
| E35 | [VMP eligibility 合同](VMP_ELIGIBILITY.md#c保守-eligibility-合同)、[历史专项结果](VMP_ELIGIBILITY.md#本轮验证结果2026-11-29)、[测试入口](../tests/vmp/eligibility.py) | 当前双版保守拒绝合同及旧批次 p46 编译/设备记录；保留 NDK 测试布局、设备与独立复审未完成的限制。 |

官方资料：主代理提供，Sol 于 2026-11-29 通过只读 HTTP 复核下列页面；用于能力/格式说明，不作为商业攻击实测证据。

- O1：[Guardsquare DexGuard 官方产品说明](https://www.guardsquare.com/dexguard)。
- O2：[DexProtector 官方文档](https://dexprotector.com/docs)。
- O3：[Android APK Signature Scheme v2](https://source.android.com/docs/security/features/apksigning/v2)。
- O4：[Android APK Signature Scheme v3](https://source.android.com/docs/security/features/apksigning/v3)。
- O5：[Android APK Signature Scheme v3.1](https://source.android.com/docs/security/features/apksigning/v3-1)。
- O6：[Licel 当前 DexProtector Android 文档](https://licelus.com/products/dexprotector/docs/android/introduction-to-dexprotector)，由 O2 指向；入口可访问不等于完成其全部能力核验。
