# 敏感 SHA-256 工作数组清理

> 历史实验快照（旧批次 p40，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-26（Asia/Shanghai）。本轮为本地 LLVM 20/21 候选，未提交、推送或发布。
证据位于 `work/p40-owned-state/`，`work/` 不随 Git 提供。比较基线为该目录中冻结的
`baseline/` 和 `baseline-manifest.json`，包含已有 p32–p39 修改；不是与 Git HEAD 比较。

## 实现合同

`runtime/sha256.h` 和 LLVM 20/21 两份 overlay 中的 SHA 头逐字节一致，三份
`cse_crypto.h` 也逐字节一致。`sha256_impl`、ARM `compress_sha2` 增加默认 false 的
`Sensitive` 模板参数，使用 C++11 的 `if (Sensitive)` 常量分支。
只有 HMAC 的三处 SHA 调用使用 `sha256_sensitive`：长密钥预哈希、inner 和 outer。
HKDF 通过原有 HMAC 调用覆盖，不改变输出、派生规则、认证顺序或 wire 格式。

敏感路径在正常返回前，用独立于 CSE 头的 volatile 字节写清理以下 owned 数组：

| 对象 | 大小 | 清理位置 |
|---|---:|---|
| `sha256_impl::h[8]` | 32 字节 | digest 全部输出后 |
| `sha256_impl::block[64]` | 64 字节 | 最后尾块处理和 digest 输出后 |
| portable `processBlock::w[64]` | 256 字节 | 本块轮运算结束、chaining state 更新后 |
| ARM SHA2 `compress_sha2::w[4]` | 64 字节 | 本块轮运算结束、chaining state 更新后 |

数组清理均在对应 lifetime 结束前。未把标量或 NEON 寄存器转存到新数组来制造擦除对象。
保留 ARM `target("sha2")`/noinline 和运行时 HWCAP 门，敏感 wrapper 在
`NDKP_CSE_VMP` 下同样保留 native noinline 边界。true/false 实例拥有不同 COMDAT，
实际 VMP runtime IR 中敏感 SHA 保持 native 调用。

普通公共摘要仍使用 false 实例，包括证书、代码及 QSEG 密文摘要。
JNI 字符串所指共享 once 缓冲继续按原合同使用；本轮不清理或重置该缓存。

本合同只覆盖正常返回路径中的上述源代码数组，不保证寄存器、编译器额外 spill、
Java 明文或同进程任意读取都不可恢复。SHA 本身不分配、不抛异常；HMAC/HKDF 原有
`bad_alloc`、`abort` 等非正常退出的外层清理问题不在本轮处理范围内。

## 向量与独立差分

`host-sha/results.json` 记录旧/新头分别以 GNU C++11 O2/Os 编译的四种构建。
198 组输入来自密钥长度 0/1/32/64/65/131，消息长度
0/1/55/56/63/64/65/127/128/129/1024，输入偏移 0/1/3 的笛卡尔积。
每组同时对照 Python `hashlib`/`hmac` 的 SHA-256、HMAC 和固定 32 字节输出 HKDF，
四种构建全部匹配。198 是不同输入数，不能把四种构建算作 792 个不同场景。
`device-sha/results.json` 中同一 oracle 的 ARM64 旧/新 O2/Oz 四个 ELF 也全部匹配。

现有 `crypto_test.cpp` 保留 RFC 8439 和 RFC 5869，增加 RFC 4231 case 6：131 字节
密钥触发长密钥预哈希分支；另外校验独立空密钥/空消息 HMAC 向量。
现有 `sha256_driver.cpp` 在原有偏移 0–7、消息长度 0–257 循环中增加敏感 auto 和
敏感 forced-portable 对照，覆盖空输入、padding 边界和非对齐输入。
GNU C++11 O2 两个现有 driver 均通过；LLVM 21 native/VMP 和最终 LLVM 20 native
设备日志也报告 `hardware=1` 和 ordinary/sensitive 向量通过。

## 真实优化产物

`sol-codegen/commands.json` 保存真实 Clang 21 ARM64 Android API 21、C++11、O2/Oz
命令；同目录有完整 IR、汇编、ELF 对象和反汇编。`verification.json` 与 `verify.py`
记录数组清理及普通摘要的比较结果。

O2 中 h/block/ARM w 分别保留 32/64/64 条 volatile byte zero stores，portable w
保留迭代 256 次的 volatile 清理循环。Oz 中四处调用 `wipe_state` 的长度分别为
32/64/256/64，helper 的循环保留 volatile store。IR 和机器码均核对清理在最后使用后：
digest stores 先于 h/block 清理，本块 chaining state stores 先于 w 清理。
机器码具有对应的 `strb wzr` 或清理 helper 调用，不能仅用源码含 wipe 作为依据。

普通摘要使用单独的 public-only probe，与冻结旧头用同一编译器和选项构建。
O2 和 Oz 的全部可执行 ELF section 字节完全相同；仅规范化模板导致的符号改名后，
所有代码重定位也相同。普通 IR 无新增 volatile store 或 wipe 调用。
此证据支持该 probe 的普通路径没有新增逐块擦除成本，不是所有消费者最终二进制
大小或时延完全相同的承诺。

## 双 LLVM 与消费者验证

LLVM 21 exact base 为 `2d287f51eff2a5fbf84458a33f7fb2493cf67965`，LLVM 20 为
`f142f8afe21bceb00fb495468aa0b5043e98c419`。两套 registration patch 都在对应 base
索引上通过 `git apply --check --cached`，同步 overlay 后实际重新编译并链接 Clang。
LLVM 20 初次增量构建未触发源文件编译，随后重跑并确认 cpp compile、静态库和 clang
链接；最终消费者采用重建后的候选。以 `compiler20.json`/`compiler21.json` 和构建日志
为准，不把首次空增量当作重建证据。

已经落盘并通过的消费者结果：

| 范围 | 证据 |
|---|---|
| 双 LLVM string encryption、roundtrip、lifetime、ABI、build-system | `host-commands.json`，LLVM 20 最终候选以 `host20-final-commands.json` 和 `*-final.log` 为准 |
| CSE host 和 QSEG host | `cse-host.log`、`qseg-host.log` |
| LLVM 21 native/VMP CSE、scoped | `core-commands.json` 和对应日志 |
| 最终 LLVM 20 native CSE | `core20-retry-commands.json`、`cse20-native-retry.log` |
| QSEG lifetime、scoped | `qseg-lifetime.log`、`qseg-scoped-device.log` |
| 普通/QSEG APK 构建、签名完整性 host/device | `apk-build-commands.json`、`apk-device-commands.json` |
| 普通 APK warm JNI recheck | `normal-jni/recheck-device-results.json` |
| 调整布局后的 QSEG APK、host、warm JNI recheck | `qseg-recheck-final-commands.json`，三组 exit 0 |

上述设备验证使用单台 OnePlus 7、arm64-v8a、4 KiB page。设备报告 API 37，fingerprint
是 Android 12，不能作为标准 API 37 兼容性证据。负例的 expected-exit-signature
只证明指定子进程退出合同，不能唯一归因到某个 native 失败点。

## QSEG JNI 测例布局

原 `qseg-jni/recheck-device-results.json` 失败在 host 的 `select_anchor`，commands/cases
均为空。QSEG 使用 `--rosegment`，RX 只含 `.text`、`.s0`、`__lcxx_override`、`.plt`，
四节恰好连续，无可证明未使用的 RX padding；这是测例选址前提不满足，未执行运行时拒绝测试。

为补齐该项，`qseg-recheck-fixture-prepare.py` 复用原对象，在独立的
`qseg-integrity-p40-recheck/` 工作副本中通过 linker script 将 `.plt` 对齐至 64 字节。
未修改生产或测试代码，也未放宽 anchor 判定。原 fixture 全文件哈希和所有链接输入对象
哈希保持不变。新布局增加 48 字节 RX 空隙，安全 anchor 为 VA `0x4e950`、文件偏移
`0x4a950`，四字节全零，处于原 RX 地址范围；sealed/stripped 最终 SO 仍选中相同位置。
实际调用原 `seal_qseg.py` 重新封存、strip 和 staging/final 核对，并据真实产物更新
library/container/segments receipt 哈希。完整命令、输入哈希、布局和更新边界记录在
`qseg-integrity-p40-recheck/prepare-results.json`。初次 `section-start` 尝试产生不被
严格 ELF 解析接受的段布局，失败产物和记录也保留，不作通过证据。

随后使用未修改的现有工具重建最终 APK，并完成 host、device 和 JNI recheck。
`qseg-recheck-final-commands.json` 三组均 exit 0；
`qseg-recheck-final-jni/recheck-device-results.json` 的八个 case 全部 validated：
clean initialize/commit、RX 变异后的 hot/initialize/commit、权限变异后的
hot/initialize/commit。hot 继续返回原值，下一受保护 checkpoint 按预期退出，
clean 路径含并发检查。原选址失败记录继续保留，不用新结果覆盖它。

## 实测成本

`cost-long/results.json` 使用同一 p40 LLVM 21 编译器、同一 C++11 O2 probe，
仅切换冻结旧头和候选头。单台 GM1901 上通过 `taskset 80` 绑定 CPU 7，每版八个新进程，
交替执行旧/新顺序。HMAC/HKDF 每批预热 4096 次，再测 262144 次；SHA 预热 16 次，
再测 128 次。每个模式的所有输出 digest 均一致，以每批的 ns/call 计算八批中位数。
这是预热后的 primitive 批量调用成本，包含既有分配和派发，不是冷调用、VM 解释、
APK 校验或应用冷启动。频率与温度未锁定，不能把单设备样本外推为所有负载的固定比例。

| 操作与输入 | 旧 ns/call | 新 ns/call | 中位数变化 |
|---|---:|---:|---:|
| HMAC，32 字节 key / 128 字节消息 | 646.476 | 758.182 | +17.28% |
| HMAC，131 字节 key / 128 字节消息 | 845.955 | 1022.426 | +20.86% |
| HKDF，80 字节 IKM / 64 字节 info | 1271.714 | 1482.608 | +16.58% |
| 普通 SHA auto，4 MiB | 4286728.926 | 4319408.977 | +0.762% |
| 普通 SHA portable，64 KiB | 329985.758 | 330202.027 | +0.0655% |

清理有真实开销，长密钥 HMAC 还包含第三次敏感 SHA。普通 SHA 的少量时延变化应结合
频率/调度波动解释；普通路径没有新增逐块擦除的主要证据是上述机器码逐字节一致。
原 `device-sha/results.json` 短批次也完整保留：其 HMAC/HKDF 批次为 4096 次，
样本噪声较大，部分中位数看似改善；未选择这些较好数字代替长批次结果。

`cost-long/runtime-size.json` 另外记录同一编译器、Android ARM64 API 21、C++17、
PIC、无 LTO 的真实 `ndkp_cse_runtime.cpp` 对象，只替换基线/候选 runtime 头。
该测量使用普通 native runtime，不启用 VM lowering；统计全部 SHF_EXECINSTR section，
不能等同于最终 VM runtime、SO 或 APK 净变化。

| 优化 | 旧 executable 字节 | 新 executable 字节 | 增量 | 旧/新对象文件字节 |
|---|---:|---:|---:|---:|
| O2 | 30536 | 32412 | +1876（+6.14%） | 64480 / 68536 |
| Oz | 21788 | 22848 | +1060（+4.87%） | 75856 / 79760 |

对象文件大小也包含符号、重定位、只读数据和 unwind 信息。敏感与普通模板实例并存，
需要承担对应代码与常量副本成本；本轮不承诺缩包。

## 交付边界

本轮源码范围是六份头、两份既有 driver、patchset 配置和本文档，共十个文件。
独立源码/测试/codegen 审查未发现阻塞项，最终保全与证据审查由主代理汇总。
未执行商业壳等价评估、真实攻击进程内存取证或 QDReaderHook 业务集成。
消费者 fixture 以 API 26 目标构建并只在上述 4 KiB 设备上执行；API 21 是低层 probe/
runtime 对象的编译目标，不证明 API 21 全套消费者兼容，也不证明 API 26 标准设备矩阵。
链接采用 16 KiB max/common page alignment，不替代真 16 KiB page 设备验证。
后续可在保持敏感 wipe 合同的前提下减少 HMAC/HKDF 拼接堆副本，再实测能否回收成本；
该优化本轮未实现，不预报收益。
