# p32 未发布候选：整包范围与历史实验索引

整理日期：2026-11-29。已提交基线为 p31，HEAD
`541ae7112015b6d1eeb397291e9082ceb97216dd`；当前工作区全部增量合并为一个
`PATCHSET_VERSION=p32` 候选。尚未提交、推送或发布，本索引不宣称整包已通过最终审查或发布验收。
dex2c 源码版本仍为 `0.1.15-dev`，与 A-LLVM patchset 分别记版本。

## 相对 p31 的整包变化

| 主题 | 纳入 p32 的行为与边界 | 记录 |
| --- | --- | --- |
| dex2c 类型解析与注册 | 精简固定 java.lang 类型与空解析表；已完成注册和类型缓存使用免锁读取，首次注册仍串行；保留必要 native 桥接与类加载语义。 | [dex2c 验证](../dex2c/VALIDATION.md) |
| CSE/JNI 字符串 | LLVM 21 每 TU 共享解密 helper；MUTF8/UTF-16 按字面量择短；JNI 创建尾部合并及显式 PHI 边选项；保留逐记录认证、缓冲区、once、按需访问与 Java 缓存合同。 | [字符串验证](../dex2c/STRINGS_VALIDATION.md)、[JNI 尾部报告](JNI_STRING_TAIL.md) |
| 解码存储与生命周期 | 零解码缓冲及状态进入 BSS；QSEG 未压缩块直接在输出映射认证/解密，scoped CSE 减少临时明文副本；不据此声称 PSS 必降或全部明文已擦除。 | [BSS 报告](BSS_APK_INTEGRITY.md)、[CSE 合同](../runtime/CSE_HARDENED.md)、[QSEG 合同](../runtime/QSEG.md) |
| 密码实现与 RX 度量 | 流式 Poly1305、HMAC/HKDF 和有界 RX 摘要；敏感 SHA 工作状态清理及压缩代码/常量共享；同次 image recheck 复用已核验的 RX 度量，显式检查点继续 fresh 验证。 | 下表各主题报告 |
| APK 签名与来源 | Android arm64 SHA2 能力分派与软件回退；显式重扫签名和内容；把本 DSO anchor 绑定到签名覆盖内的当前 ABI 库条目，Raw/Posix 复核映射身份；样例提供默认关闭的验签/检查点开关。 | [APK 合同](../runtime/APK_VERIFY.md)、[来源绑定报告](APK_INTEGRITY.md)、[样例](../dex2c/samples/core-hardening/README.md) |
| VMP 正确性门禁 | LLVM 20/21 拒绝不能证明保真的 alloca、volatile/atomic 和非零地址空间内存访问、所有 AtomicRMW/cmpxchg；限制 frame 保守上界与 fence scope。新增独立 fixture/oracle 和 build 模式 CI 主机门禁，并调整旧 volatile 回归以确保真实 VMP 覆盖。 | [eligibility 报告](VMP_ELIGIBILITY.md)、[测试说明](../tests/vmp/README.md) |

LLVM 21 的共享 helper、PHI、scoped/QSEG 与 strict/post 能力按各自合同交付；不能把两版共享密码头和
eligibility 的同步修改解释为 LLVM 20 获得了全部 LLVM 21 功能。所有保护继续显式启用，无开关时不应变换 IR。

## 旧批次与主题报告

p33–p46 从未成为本次工作的独立 release；它们仅标识顺序实验及冻结比较输入。早期 p32 的测量也只指
当时那份 helper 实验产物。主题报告保留原始记录中的旧批次、工作目录、冻结产物名称、哈希、数据及失败记录，
报告中的“当前/本轮/候选”均按其原日期和输入解读。重命名只整理文档入口，不改写证据 JSON 或本地归档。

| 历史批次 | 主题报告 |
| --- | --- |
| p32–p36 | [dex2c/字符串逐批验证](../dex2c/STRINGS_VALIDATION.md)、[完整本地回归与后续优化快照](LOCAL_VALIDATION_AND_NEXT_STEPS.md) |
| p37 | [零对象 BSS 与显式 APK 完整复查](BSS_APK_INTEGRITY.md) |
| p38 | [分段 Poly1305 认证输入](STREAMING_POLY1305.md) |
| p39 | [JNI 字符串创建尾部合并](JNI_STRING_TAIL.md) |
| p40 | [敏感 SHA-256 工作数组清理](SENSITIVE_SHA_STATE.md) |
| p41 | [流式 HMAC/HKDF](STREAMING_HMAC.md) |
| p42 | [有界流式 RX 完整性摘要](RX_STREAMING.md) |
| p43 | [SHA-256 压缩代码与常量共享](SHA_COMPACTION.md) |
| p44 | [image recheck 复用 RX 度量](IMAGE_RECHECK.md) |
| p45 | [APK 验签与所加载 native 库绑定](APK_INTEGRITY.md) |
| p46 | [VMP eligibility 门禁及 XP 兼容/失败契约](VMP_ELIGIBILITY.md) |

## 本次 p32 主机验证（2026-11-29）

本次验证记录位于 `work/p32-diff-review-4ewqtn7y/`；主机命令、编译器输入与 Java 用例结果分别见
`host-results.json`、`compiler-inputs.json` 与 `java-results.json`，详细输出保留在同目录日志中。

| 检查 | 本次结果与范围 |
| --- | --- |
| 主机矩阵 | `host-results.json` 共 **21 条命令全部退出 0**：LLVM 20/21 各 strings、ABI、buildsystem、eligibility、PHI normal/hardened；LLVM 21 strict/post；dex2c/QSEG/CSE Python、APK vendor/result、discover/locate。 |
| Python 用例 | 共 **374 cases，1 skipped**：dex2c 95（含 1 skip）、QSEG 236、CSE 14、APK verifier 18、discover 10、locate 1；各套件均成功，不将 skip 写成执行通过。 |
| overlay 与编译器 | 两版精确基线 `git apply --check` 及增量 `ninja clang clang-resource-headers` 通过，Ninja 为 no work；`compiler-inputs.json` 两版 `sourceMismatches` 为空，完整 overlay 与构建源码逐字节一致，candidate Clang hash 与构建产物匹配。本次未执行冷构建。 |
| C++ 密码检查 | `crypto_test` 与 `sha256_driver` 使用 g++ / C++11 / O2 通过；不将其计入上述 21 条命令。Windows 主机未覆盖 Android arm64 SHA2 硬件分派。 |
| Java core | 指定 Clang/NDK 补跑后，`java-results.json` 合计 **49 tests，0 skipped，0 failures，0 errors**。初轮 49 tests / 7 skipped 仅作诊断，不替代补跑结果。 |
| CSE 跨版本测试修复 | 复现并修复 `device_test.py` 对 LLVM 20 误用 LLVM 21 shared helper 强断言的问题；按 Clang major 分别验证逐记录与共享 helper，保留 acquire/release 和 lazy 缓冲区/状态配对检查。修复后两版 compile-only 矩阵均通过，覆盖 O0/O2/Oz、full/thin LTO、sealing/strip 及绑定夹具/诊断；产物见 `cse20-fixed/`、`cse21-fixed/`。这两次补跑不计入上述 21 条命令。 |
| 设备 | 本次 adb 无设备，未运行设备验证；历史设备通过项不算本次设备结果。 |
| 独立审核 | 两条 Astra 审查均未完成：runtime 请求被工具以 cybersecurity risk 拦截，LLVM/dex2c 请求因路由返回 `401 USER_INACTIVE` 失败。本地差异核对与回归检查不替代独立复审，不能据此声明最终审查通过。 |

## 验收边界与后续

各报告记录的是各自冻结候选的本地验证。本次完成版本与文档收束、本地差异审查、CSE 测试修复及上节主机复核，
并验证现有 Clang 增量构建和产物一致性；未执行冷构建、设备矩阵或重新核验全部历史产物。
独立复审及设备验收仍需闭合，不能将历史通过项直接累加为当前发布通过。
本地 `work/` 证据不随 Git 提供，文中的工作目录链接仅供保有相应归档的环境使用。

eligibility 记录中的 GM1901 为 ARM64 / 4 KiB，fingerprint 指向 Android 12，SDK 属性虽报告 37，
不能称标准 API 37 覆盖；LLVM 20 使用本地测试布局，其 `clang_source_info` 元数据限制继续保留。
该批次没有新增完整 APK/LSPosed 验收，其最终独立复审未完成/未获通过的历史状态也保留。

完整 APK 验签与 segmentedData 默认关闭；验签失败当前会 `exit_group(127)`，终止所在宿主进程。
模块功能级失败策略、全 DSO 各 PT_LOAD 来源契约、适配攻击者盲测、完整业务/跨设备成本及 AArch64
后端保护仍待后续。现有 anchor 来源绑定不证明所有段来源或排除 COW，同进程任意写与检查器替换仍在边界外。
后续优先级见 [核心路线图](CORE_HARDENING_ROADMAP.md) 与 [保护强度路线图](PROTECTION_STRENGTH_ROADMAP.md)。
