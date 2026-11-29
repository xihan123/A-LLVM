# 流式 HMAC/HKDF

> 历史实验快照（旧批次 p41，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-26（Asia/Shanghai）。本轮为本地 LLVM 20/21 候选，未提交、推送或发布。
比较基线是 `work/p41-streaming-hmac/baseline/` 和 `baseline-manifest.json` 冻结的
677 个文件，包含已有 p32–p40 工作；不是 Git HEAD。证据在同一工作目录，`work/`
不随 Git 提供。p39/p40 证据和已安装工具链不作为本轮写入目标。

## 实现与合同

六份生产头保持 runtime、LLVM 20 和 LLVM 21 overlay 逐字节一致。
HMAC 不再分配 `inner(64 + n)` 并复制消息，改为在栈上将 64 字节 key block 转成 ipad，
以固定三段 `ipad / message / optional suffix` 交给同一 SHA-256 压缩实现。
HKDF 的 suffix 是末尾计数器字节 `1`，因此也移除 `expanded(info + counter)` vector。
长 key 预哈希、outer HMAC、32 字节 HKDF 输出、认证顺序和 CSE v1 wire 格式保持原合同。

`detail::Sha256Parts` 只有三组指针和长度。完整 64 字节块直接从输入读取，跨段的
不足一块数据才拼入原有 `block[64]`，最终以同一尾块做 padding。未增加可复制的
streaming state、finish/reset API 或第二份压缩算法。连续敏感 SHA 以单个非空段转发，
生产只保留 `Sensitive=true, Segmented=true` 的敏感实例，避免同时生成连续/分段两套
敏感压缩体和 K 表。普通 SHA 使用 `false,false`，不承担分段遍历与敏感清理成本。

HMAC 在输入读取前检查 `n <= SIZE_MAX - 64` 和 `sn <= SIZE_MAX - 64 - n`；
HKDF 在 extract 前检查 `info_length <= SIZE_MAX - 65`，IKM 长度由 extract HMAC
同样检查。使用减法检查避免校验表达式自身回绕。长度为零的段不做指针加法、读取或
零长度 memcpy，因此 key/message/IKM/info 的 `nullptr, 0` 合同保留；HKDF salt
仍须提供 32 字节。内部 parts 的总长度由调用方构造，不是新增外部输入接口。

全部 key/message 在写 HMAC 输出前消费完，HKDF 的 IKM/salt/info 也在写最终输出前
消费完，保留输出与这些输入部分重叠的行为。

p40 的正常返回清理保留：敏感 `h[8]`、尾块 `block[64]` 在 digest 写出后清理，
portable `w[64]` 和 ARM SHA2 `w[4]` 在本块 chaining state 更新后清理。
HMAC 的 key/ipad 和 outer buffer、HKDF PRK 也继续清理。数组清理用 volatile
字节写，均在对应 lifetime 结束前。保留 ARM `target("sha2")`/noinline 与运行时
HWCAP 门，VMP 模式下两层敏感 wrapper 保持 native noinline 调用边界。
该清理合同覆盖上述源代码数组的正常返回，不保证寄存器、编译器额外 spill 或进程内
任意读取不可恢复；长度拒绝的 abort 是非正常退出。

## 正确性与分配

独立 Python `hashlib`/`hmac` oracle 使用 key 长度 0/1/32/64/65/131，message 和
HKDF info 长度各为 0/1/55/56/63/64/65/127/128/129/1024，偏移 0/1/3，
共 2178 组不同输入，每组同时比对 SHA-256、HMAC 和固定 32 字节 HKDF。
`host-sha/results.json` 的 GNU C++11 baseline/candidate O2/Os 四种构建，以及
`device-sha/results.json` 的同一 p41 Clang baseline/candidate ARM64 O2/Oz
四种构建全部匹配。构建数不计作新增不同输入数。

两个既有 driver 保留 RFC 8439/5869/4231 向量并补充本轮的针对性检查：

- SHA 保留偏移 0–7、长度 0–257，并以实际 `true,true` 实例检查 forced-portable；
  三段长度各取 0/1/55/56/63/64/129 的 343 种组合，覆盖空首/中/末段、非对齐、
  跨段拼块和 padding，并对照普通连续 SHA。
- HMAC 输出分别与 32/131 字节 key、129 字节 message 在偏移 +3 处重叠；
  HKDF 输出分别与 IKM、salt、info 在 +3 处重叠，另含空 IKM/info 与 salt overlap。
- HMAC message 总长、suffix 总长、HKDF info 三种溢出模式使用无效输入指针，
  以子进程捕获 SIGABRT 并退出 77，确认长度拒绝先于输入读取。

GNU C++11 O2/Os 下两个 driver 均以 `-Wall -Wextra -Werror` 编译运行通过，
记录于 `sol-codegen/host-verification.json`。最终测试源码单独用 LLVM 20/21
C++11 O2 重编并在设备运行，`final-drivers/build.json` 绑定源码/编译器/ELF 哈希，
`final-drivers/results.json` 的四次 vectors 和六次 overflow 均符合预期。

`sol-codegen/allocation_probe.cpp` 在输入全部预分配后，才记录单次 HMAC/HKDF
调用期间的 `operator new` 次数和字节；40 种 HMAC、90 种 HKDF 输入各用 GNU
C++11 O2/Os 构建比较。基线/候选共用有效 info backing pointer，包括 info 长度为零，
避免基线旧版 `nullptr + 0` 的潜在未定义行为；候选 null/0 另由上述 driver 验证。
四份 `allocation-{baseline,candidate}-{O2,Os}.json` 中，p40 HMAC 每次分配一次，
HKDF 每次三或四次；p41 全部为零次、零字节。对应 ARM64 HMAC/HKDF 专用 native
和 VMP-boundary probe IR 也没有 new/delete/malloc/calloc/realloc 引用。
这不声称整个 runtime 或 APK 初始化不再分配。

## 最终优化产物

`sol-codegen/final-compiler.json` 将本轮最终产物绑定到 p41 Clang 21 SHA-256
`58a34bc67a7609d66bdfa40cab7320ee8202d01cacf2156135c94150c6594fb5`，
以及最终六头中的 runtime 源文件哈希。`final-commands.json` 保存 Android ARM64
API 21、C++11、O2/Oz 命令；同目录保留 IR、汇编、ELF 对象、反汇编和
`verify_final.py` / `final-verification.json`。早期 `ordinary-compiler.json` 明确
记录的是 p40 编译器；最终结论使用重新编译的 `final-*` 对象。

public-only probe 中，冻结 p40 和最终 p41 头用同一最终编译器构建：
O2 全部可执行 ELF section 共 1280 字节、Oz 共 1000 字节，字节完全相同；
仅规范化准确的模板/参数/lambda 符号改名后，19/14 项可执行代码重定位也完全相同。
普通 IR 没有新增 volatile store 或 wipe 调用。此结论限于该 probe，不能推为全部
消费者最终文件大小或耗时完全一致。

最终敏感 `true,true` 实例中，O2 的 h/block 保留 32+64 条 volatile byte zero
stores，portable w 保留 256 字节清理循环，ARM w 保留 64 条 zero stores。
Oz 分别调用 `wipe_state` 清理 32/64/256/64 字节，helper 内保留 volatile store。
IR 控制流及 ARM64 反汇编检查了最后使用、清理、lifetime/return 的先后：digest
输出循环完成后清理 h/block，chaining state 更新后清理 w。不是仅检查源码含 wipe。

native 和 VMP-boundary probe 中均无多余的敏感 `true,false` 实例；真实 native
runtime 对象也只含普通和固定分段敏感两份 K 表。真实 VM-lowered
`cse-vmp/runtime.ll` 中两层敏感 SHA wrapper 均保留 noinline，未带 VMP protected
metadata，HMAC 仍调用这些 native 实现；相应 IR 文件哈希已写入最终验证记录。

## 构建与消费者

LLVM 21 exact base 为 `2d287f51eff2a5fbf84458a33f7fb2493cf67965`，LLVM 20 为
`f142f8afe21bceb00fb495468aa0b5043e98c419`。两份 registration patch 在对应 base
索引通过 apply-check，同步 overlay 后实际编译并链接两套 Clang，证据为
`build-commands.json`、`forced-rebuild20.json`、`forced-rebuild21.json` 和
`compiler20.json` / `compiler21.json`。候选只在本轮 work 目录使用。

| 范围 | 完成结果与证据 |
|---|---|
| 双 LLVM string encryption、roundtrip、lifetime、ABI、build-system，以及 CSE/QSEG host | `host-commands.json`，12 组 exit 0 |
| LLVM 21 native/VMP CSE、scoped；LLVM 20 native CSE；QSEG lifetime/scoped | `core-commands.json`，7 组 exit 0 |
| 普通/QSEG 最终 APK 构建 | `apk-build-commands.json`，2 组 exit 0 |
| 普通/QSEG APK host/device 完整性与 warm JNI | `apk-device-commands.json`，6 组 exit 0 |
| 两套 JNI clean、RX/权限变异、initialize/commit/hot 检查 | `normal-jni/` 和 `qseg-jni/`，各 8 个 case validated |
| 最终两份测试源码的双 LLVM 设备补验 | `final-drivers/build.json` / `results.json`，10 次执行符合预期 |

本轮原始 QSEG fixture 自然具有安全 RX gap，`jni-anchor-preflight.json` 确认后直接
运行现有 checker，无需 p40 的工作副本 relink。设备是 GM1901 / OnePlus 7，
arm64-v8a、4 KiB page。设备报告 API 37，fingerprint 是 Android 12，不能视为标准
API 37 兼容性验证。消费者按既有 API 26 目标构建，API 21 是低层 probe/runtime
对象编译目标，不代表 API 21 全消费者兼容矩阵。负例预期退出签名只证明指定退出合同。

## 成本与体积取舍

`cost-long/results.json` 使用同一 p41 Clang 21、同一 C++11 O2 probe，仅切换冻结
p40 和最终 p41 头。`taskset 80` 绑定 CPU7，每版八个新进程，交替执行 baseline /
candidate。HMAC/HKDF 每批预热 4096 次、测 262144 次；SHA 预热 16 次、测 128 次。
所有输出摘要一致，下表是八批 ns/call 的中位数。

| 操作与输入 | p40 ns/call | p41 ns/call | 变化 |
|---|---:|---:|---:|
| HMAC，32 字节 key / 128 字节消息 | 755.254 | 637.115 | -15.642% |
| HMAC，131 字节 key / 128 字节消息 | 1044.919 | 949.449 | -9.137% |
| HKDF，80 字节 IKM / 64 字节 info | 1475.070 | 1135.810 | -23.000% |
| 普通 SHA auto，4 MiB | 4942136.023 | 4940004.676 | -0.0431% |
| 普通 SHA portable，64 KiB | 330385.539 | 330417.684 | +0.00973% |

这是单设备预热 primitive 批量调用成本，包含既有派发与基线分配，不能当作冷调用、VM
解释或应用冷启动收益。频率、温度未锁定；普通 SHA 的微小变化应结合噪声解释，普通
路径的直接证据是上述机器码相同。流式输入在保留 p40 清理的前提下降低本组 HMAC/HKDF
成本，不将 p39/p40 不同时刻测量混合计算回收比例。

`cost-long/runtime-size.json` 是同一编译器、ARM64 API 21、C++17、PIC、无 LTO
的真实 `ndkp_cse_runtime.cpp` 对象，普通 native runtime，无 VM lowering，统计全部
SHF_EXECINSTR section，不能等同最终 VM runtime、SO 或 APK 净变化。

| 优化 | p40 executable 字节 | p41 executable 字节 | 增量 | p40/p41 对象文件字节 |
|---|---:|---:|---:|---:|
| O2 | 32412 | 33452 | +1040（+3.21%） | 68536 / 69384 |
| Oz | 22848 | 22680 | -168（-0.735%） | 79760 / 78880 |

O2 确有体积增长，当前取舍接受它以保留输入合同、清理和测得的 HMAC/HKDF 性能收益。
对象文件还包含重定位、符号、只读数据和 unwind 信息；本轮不承诺所有优化档都缩包。
早期双敏感实例的隔离尺寸诊断保留在 `preliminary-size/`，不作为最终实现结果。

## 范围

生产源码范围为六份头、两个既有 driver、patchset 配置和本文档，共十个文件。
没有更改签名/派生/认证规则、扩展 SHA 公共状态 API，未执行商业壳等价评估、真实攻击
进程内存取证或 QDReaderHook 业务集成。独立代码与证据审查及最终文件保全由主代理汇总。
