# 有界流式 RX 完整性摘要

> 历史实验快照（旧批次 p42，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-26（Asia/Shanghai）。本轮为本地 LLVM 20/21 候选，未提交、推送或发布。
比较基线是 `work/p42-rx-streaming/baseline/` 和 `baseline-manifest.json` 冻结的
678 个文件，包含已有 p32–p41 工作，不是 Git HEAD。证据位于同一 work 目录，
`work/` 不随 Git 提供；本轮未修改 p41 证据、已安装 NDK 或 QDReaderHook 工作区。

## 实现合同

`hashImage` 原先每个 RX segment 分配 `vector(filesz)`，逐字节 volatile 复制后
规范化 ELF header 再计算摘要。本轮移除这份 O(RX size) heap 副本，改由
`sha256_rx(const volatile uint8_t*, size_t, uint64_t fileOffset, uint8_t out[32])`
按 64 字节读取，复用 SHA 原有 `block[64]` staging 和同一压缩、padding 算法。
`sha256_impl` 增加默认 false 的私有 Rx 模板模式；没有引入可复制 streaming context、
finish/reset API、第二套压缩算法或按输入长度分配的 stack buffer。

现场源数据仍逐字节 volatile 读取，包括随后会归零的字节。每个块先读取实际剩余的
`min(remaining, 64)` 字节到栈缓冲，再规范化，最后交给压缩器；硬件 SHA2 路径只读
栈上的块，不直接读取 RX mapping。零长度不读取源，尾部不越过 len，循环用剩余长度
减法控制。输入 staging 是固定 64 字节；chaining state、portable schedule 等也都是
固定大小，整个 hash 路径不递归、不按 filesz alloca。

规范化仍只归零 ELF 绝对文件偏移 `[40,48)`、`[58,64)`，以 `p_offset` 映射到
段内位置，不使用 vaddr。检查使用 `absolute >= fileOffset`、减法和实际块长度裁剪，
不求 `fileOffset + length`，高 offset 不会回绕到 header。所有需归零的文件位置
均小于 64，因此只可能落在输入首块。读取先于 mask，strip 前后的摘要合同不变。

`hashImage` 每段仍先完整核验 live maps 的可读/可执行/无写权限，再关闭 maps stream，
然后读取 RX。owner、映射边界、textrel、段 flags/filesz/memsz/大小及 regions 覆盖
检查保持原位置。每个 RX 段独立 SHA；最终 small material vector 保留
`NDKP-CODE-v1 || LE64(vaddr) || LE64(filesz) || segment_digest`，按原 phdr 顺序
追加所有段，再计算最终 SHA。无可执行段时仍不建立有效 image，多个段不合并为单条
内容 SHA，也不拼接 chunk digest。

运行时 SHA 头与 LLVM 20/21 overlay 的三份 SHA 头逐字节一致。普通 SHA 仍使用
`false,false,false`，p41 敏感路径仍使用 `true,true,false`。保留 HWCAP 门、ARM
`target("sha2")`/noinline、VMP native SHA 边界，以及 p40/p41 对敏感 h/block/w
和 HMAC/HKDF 自有数组的正常返回清理。

此实现不提供并发修改下的原子快照。原实现逐字节复制同样不是原子读取；流式读取和
压缩交错，观察时间窗可能改变，live permission 检查与后续读取之间仍有既有 TOCTOU
限制。本轮没有承诺消除并发修改、寄存器/spill 或任意进程内读取风险。

## 摘要、边界与拒绝验证

`rx-image/oracle-results.json` 记录真实 `hashImage` callback 的 447 个不同合成
场景，各自以冻结 p41 / 最终 p42 O2/Oz 四种构建运行，全部与独立 Python SHA256、
sealer 规范化规则和 LE64 descriptor 编码匹配。包含短长 RX、canonical offset
边界、高 offset、零长度和多段 phdr 顺序等场景。RX 实际末端紧邻 PROT_NONE guard，
四种构建均通过，没有以 padding 掩盖尾越读。每种构建另测三种 live 权限拒绝
（PROT_NONE、RWX、execute-only），均在读取前拒绝。447 是不同场景数，四种构建
不计作 1788 种不同场景。

既有 `sha256_driver.cpp` 新增 11 个 fileOffset（包括归零区两端和 UINT64_MAX-1/MAX）
乘 8 个长度，共 88 个直接 RX 对照，使用 copy+mask 的连续 SHA 作为参照，同时比
auto / forced-portable，覆盖 null/0、55/56/63/64/65/129 padding 与跨块边界。
原有普通/敏感/分段检查保留。GNU C++11 O2、warnings-as-errors 编译运行通过；
最终源码 SHA-256 `89f9038530b55b7deecb5263827a429e74b4050b9a52fd4863b5d9c230057dbb`
另由最终 LLVM 20/21 C++11 O2 构建上设备执行，见 `final-drivers/build.json` 和
`final-drivers/results.json`，两次 vectors 均 exit 0。未新增测试框架。

## 分配与实际成本

`rx-image/*-allocations.json` 在合成映射和输入准备后，测真实 hashImage 调用期间
`operator new` 请求次数、累计请求字节及最大同时存活请求字节，不是 allocator RSS。
O2/Oz 单个 1/4/16 MiB RX 段的 p41 均为 4 次分配，累计 `n + 4200` 字节，峰值
`n + 72` 字节；p42 均为 3 次、累计 4200 字节、峰值 4140 字节，独立于段大小。
保留的 maps/material 小分配仍存在，多段或空段的计数也可不同；不声称整个 runtime
或 checkpoint 零分配。

`rx-image/cost-results.json` 使用同一最终 Clang、O2、无分配计数插桩的真实
hashImage，包括 live maps 权限扫描和合成 RX。CPU7 每版八个新进程交替执行，
每批预热 16 次，64 KiB / 1 MiB / 4 MiB 分别测 512/128/32 次，下表为 ns/call
的八批中位数。

| 单段 RX 大小 | p41 ns/call | p42 ns/call | 变化 |
|---|---:|---:|---:|
| 64 KiB | 207493.489 | 200507.508 | -3.37% |
| 1 MiB | 2120122.273 | 1720018.922 | -18.87% |
| 4 MiB | 8681857.094 | 6778819.172 | -21.92% |

这是单台 GM1901 的合成映射 hashImage 批量调用，频率与温度未锁；不是整个完整性
checkpoint、VM 执行、应用冷启动或所有设备的固定收益。

## 真实优化产物与体积

`sol-codegen/compiler.json` 和 `commands.json` 将最终 ARM64 Android API21、
C++11 O2/Oz probe 绑定到 p42 Clang21 SHA-256
`55d27fe388e85792b65e6a846ea35ac811123575c2db1215f08afdaf89743391`，以及最终
SHA 头哈希 `834447ec99194ee8028d020f34094f99c7394680af21aef4cf2e00de0a771443`。
完整 IR、汇编、对象和反汇编、`verify_codegen.py` / `final-verification.json`
均保留在 sol-codegen。

combined probe 同时覆盖普通与 p41 实际敏感实例。冻结 p41 与最终 p42 的全部可执行
ELF section 在 O2 共 4628 字节、Oz 共 2340 字节，逐字节相同；只规范化新增的
默认 false 模板参数后，42/34 项代码重定位也相同。普通路径无新增擦除，敏感 h/block
O2 的 96 条 volatile zero stores、portable w 的 256 字节循环、ARM w 的 64 条
zero stores 及 Oz 的 32/64/256/64 清理都保留，机器码和重定位一致也约束其调用顺序。
该 probe 的结论不表示整个消费者文件大小相同。

RX O2/Oz 优化 IR 保留 bounded loop 内的 `load volatile i8`，原映射仅供这处
byte load，随后 store 到 block；没有把源读取变成 memcpy 或宽向量 load。
IR 中唯一 memcpy 初始化固定 32 字节 h 常量，与 RX 输入无关。每层 alloca 都固定
大小，无 heap 引用或动态 alloca；ARM64 反汇编对应 ldrb/strb 循环和固定栈帧。
HWCAP 检查、sha2 target/noinline 和 VMP RX wrapper noinline 都保留；真实 VM-lowered
`cse-vmp/runtime.ll` 中 RX wrapper 为 native，无 VMP protected metadata。

RX 新模板实例增加一套非敏感 body/K 常量，不能称为体积优化。
`rx-image/runtime-size.json` 统计同一编译器、ARM64 API21、C++17、PIC、无 LTO 的
真实 native runtime 对象全部 SHF_EXECINSTR/SHF_ALLOC section；不等于 VM runtime、
最终 SO 或 APK 的净变化。

| 优化 | p41/p42 executable 字节 | 增量 | p41/p42 allocated 字节 | p41/p42 对象文件字节 |
|---|---:|---:|---:|---:|
| O2 | 33452 / 35012 | +1560（+4.66%） | 37703 / 39647 | 69384 / 72704 |
| Oz | 22680 / 23484 | +804（+3.54%） | 27363 / 28415 | 78880 / 81536 |

当前取舍接受这些代码/常量增量，换取大 RX 段 heap 峰值消除和实测 hashImage 收益，
保持已有普通与敏感路径及算法合同；未为共享代码再扩大压缩 API。

## 双 LLVM 与消费者

LLVM21 exact base 为 `2d287f51eff2a5fbf84458a33f7fb2493cf67965`，LLVM20 为
`f142f8afe21bceb00fb495468aa0b5043e98c419`。同步 overlay 和实际编译链接记录见
`build-commands.json`、`compiler20.json` / `compiler21.json` 及构建日志。
LLVM20 最终候选 SHA-256 为
`922424771d1a6b6a3013129576abc98207cf68c9e2acac97bbe74203a1007baa`。

| 范围 | 结果与证据 |
|---|---|
| 双 LLVM string encryption、roundtrip、lifetime、ABI、build-system 与 CSE/QSEG host | `host-commands.json`，12 组通过 |
| native/VMP CSE、LLVM20 native、scoped、QSEG lifetime/scoped | `core-commands.json`，7 组通过 |
| 普通/QSEG APK 构建 | `apk-build-commands.json`，2 组通过 |
| 普通/QSEG APK host/device/JNI | `apk-device-commands.json`，6 组通过 |
| image recheck | 现有 image recheck 的 21 个 case 通过 |
| 普通与 QSEG warm JNI | 两套各 8 个 case validated |
| 最终 RX SHA driver | `final-drivers/`，LLVM20/21 两次通过 |

普通 APK host suite 共 22 项，其中 4 skip；QSEG 的 22 项全跑。普通 APK
`tampered-vm` 实际退出 137，符合该 fixture 允许的合同，不将所有篡改归称为 127。
严格 127 结论只适用于对应 JNI recheck/QSEG 拒绝测例。退出签名证明指定退出合同，
不唯一定位内部失败点。本轮普通/QSEG 原始 fixture 均找到安全 JNI RX anchor，未采用
p40 relink 工作副本方法。

设备 GM1901 / OnePlus7、arm64-v8a、4 KiB page，报告 SDK37 而 fingerprint 为
Android12，不视为标准 API37 兼容性证据。各消费夹具构建目标依场景为 API21、API26 或 API29；实际设备是单台 Android12
设备，未在这些系统版本分别执行兼容矩阵。

本轮生产范围为 runtime cpp、三份 SHA 头、一个既有 SHA driver、patchset 配置和
本文档。未改 sealer/wire/认证规则、小 material 策略，未执行真实攻击内存取证或
QDReaderHook 业务集成。最终独立代码/证据审查与文件保全由主代理汇总。
