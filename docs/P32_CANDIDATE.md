# p32 改动与验证记录

更新日期：2026-11-29。p32 基于 p31（`541ae7112015b6d1eeb397291e9082ceb97216dd`），
已通过 [PR #14](https://github.com/xihan123/A-LLVM/pull/14) 合入 `main`，尚未发布。
dex2c 源码版本为 `0.1.15-dev`，独立计版本。设备验收和独立复审仍待完成。

## 相对 p31 的变化

| 主题 | 改动 |
| --- | --- |
| dex2c 类型解析与注册 | 精简固定 java.lang 类型与空解析表；已完成注册和类型缓存使用免锁读取，首次注册仍串行；保留必要 native 桥接与类加载语义。 |
| CSE/JNI 字符串 | LLVM 21 每 TU 共享解密 helper；MUTF8/UTF-16 按字面量择短；合并 JNI 字符串创建尾部，增加显式 PHI 边选项。逐记录认证、缓冲区、once、按需访问与 Java 缓存行为保持原样。 |
| 解码存储与生命周期 | 零初始化解码缓冲及状态进入 BSS；QSEG 未压缩块直接在输出映射认证/解密，scoped CSE 减少临时明文副本。 |
| 密码实现与 RX 度量 | 流式 Poly1305、HMAC/HKDF 和有界 RX 摘要；清理敏感 SHA 工作状态，共享压缩代码与常量；同次 image recheck 复用已核验的 RX 度量，显式检查点仍重新验证。 |
| APK 签名与来源 | Android arm64 SHA2 能力分派与软件回退；显式重扫签名和内容；把本 DSO anchor 绑定到签名覆盖内的当前 ABI 库条目，Raw/Posix 复核映射身份；样例提供默认关闭的验签和检查点开关。 |
| VMP 准入检查 | LLVM 20/21 拒绝无法保留语义的 alloca、volatile/atomic、非零地址空间内存访问和所有 AtomicRMW/cmpxchg；限制 frame 上界与 fence scope。增加独立 fixture/oracle 和 build 模式 CI 检查，逐函数检查实际生成的 VMP 字节码。 |

共享密码头、VMP 准入检查和 PHI 边选项同时支持 LLVM 20/21；共享 helper、scoped/QSEG 与 strict/post
仅支持 LLVM 21。所有保护均需显式启用，无开关时不变换 IR。

原 p33–p46 均为实验编号，实现统一纳入 p32。本地 `work/` 归档中的旧编号保留，归档不随 Git 提供。
接入和测试命令见 [CSE](../runtime/CSE_HARDENED.md)、[QSEG](../runtime/QSEG.md)、
[APK 验签](../runtime/APK_VERIFY.md)、[字符串](../dex2c/STRINGS.md) 和 [VMP 测试](../tests/vmp/README.md)。

## 本次 p32 主机验证（2026-11-29）

本次验证记录位于 `work/p32-diff-review-4ewqtn7y/`；主机命令、编译器输入与 Java 用例结果分别见
`host-results.json`、`compiler-inputs.json` 与 `java-results.json`，详细输出保留在同目录日志中。

| 检查 | 结果与范围 |
| --- | --- |
| 主机矩阵 | `host-results.json` 共 **21 条命令全部退出 0**：LLVM 20/21 各 strings、ABI、buildsystem、eligibility、PHI normal/hardened；LLVM 21 strict/post；dex2c/QSEG/CSE Python、APK vendor/result、discover/locate。 |
| Python 用例 | 共 **374 cases，1 skipped**，无失败：dex2c 95（含 1 skip）、QSEG 236、CSE 14、APK verifier 18、discover 10、locate 1。 |
| overlay 与编译器 | 两版精确基线 `git apply --check` 及增量 `ninja clang clang-resource-headers` 通过，Ninja 为 no work；`compiler-inputs.json` 两版 `sourceMismatches` 为空，overlay 与构建源码逐字节一致，候选 Clang hash 与构建产物匹配。本次未执行冷构建。 |
| C++ 密码检查 | `crypto_test` 与 `sha256_driver` 使用 g++ / C++11 / O2 通过，未计入上述 21 条命令。Windows 主机未覆盖 Android arm64 SHA2 硬件分派。 |
| Java core | 指定 Clang/NDK 补跑后，`java-results.json` 合计 **49 tests，0 skipped，0 failures，0 errors**。初轮 49 tests / 7 skipped 的诊断记录保留。 |
| CSE 跨版本测试修复 | 修复 `device_test.py` 对 LLVM 20 误用 LLVM 21 shared helper 断言的问题；按 Clang major 分别验证逐记录与共享 helper，保留 acquire/release 和 lazy 缓冲区/状态配对检查。修复后两版 compile-only 矩阵通过，覆盖 O0/O2/Oz、full/thin LTO、sealing/strip 及绑定夹具/诊断；产物见 `cse20-fixed/`、`cse21-fixed/`，未计入上述 21 条命令。 |
| 设备 | 本次 adb 无设备，未运行设备验证。旧实验设备结果不能替代当前补丁集验收。 |
| 独立审核 | 最终复审未完成：runtime 审查请求被工具以 cybersecurity risk 拦截，LLVM/dex2c 审查路由返回 `401 USER_INACTIVE`。 |

## 待验项与限制

冷构建、当前补丁集的设备矩阵、完整 APK/LSPosed 验收和独立复审仍待完成，历史产物未全部重新核验。
CI 结果见 PR；发布前需按贡献指南完成相应验收。

旧实验中的 GM1901 为 ARM64 / 4 KiB，fingerprint 指向 Android 12；SDK 属性虽报告 37，
不属于标准 API 37 覆盖。LLVM 20 使用本地 NDK 测试布局，`clang_source_info` 仍报告 LLVM 21 base，
对应结果仅适用于该布局。

VMP 不支持 volatile/atomic、AtomicRMW/cmpxchg 及无法保留语义的 alloca。fence 仅接受 System/SingleThread
scope，System 按 seq_cst 保守处理；frame 的 1 MiB 上界不保证设备栈足够。具体准入条件见 VMP 测试说明。

root 和 LSPosed 本身允许存在；受保护模块自身 RX 的 inline 修改会被拒绝。模块身份与宿主身份分别验证。
完整 APK 验签与 segmentedData 默认关闭；验证失败当前会调用 `exit_group(127)`，终止所在宿主进程，
尚无按模块功能降级的失败策略。

全 DSO 各 PT_LOAD 来源检查、适配攻击者盲测、完整业务及跨设备成本测量、AArch64 后端保护仍待完成。
现有 anchor 绑定只验证该地址来源，未覆盖其他段或 COW；同进程任意写与检查器替换仍可绕过检查。
