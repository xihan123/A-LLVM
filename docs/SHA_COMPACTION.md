# SHA-256 压缩代码与常量共享

> 历史实验快照（旧批次 p43，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-26（Asia/Shanghai）。本轮为本地 LLVM 20/21 候选，未提交、推送或发布。
比较基线是 `work/p43-sha-compaction/baseline/` 中冻结的 p42 文件，不是 Git HEAD。
证据保存在 `work/p43-sha-compaction/`，不随 Git 提供。

## 实现合同

p43 将 SHA-256 portable 压缩体按敏感与普通状态各实例化一次；RX 路径继续使用普通
压缩实例。三种路径共享同一份 64 个 `uint32_t` 的 K 表（256 字节），不增加动态初始化
guard，也不增加 RX 专用压缩体。运行时 SHA 头和 LLVM 20/21 overlay 头逐字节一致，当前
三份 SHA-256 均为
`b46a55f69f3d12ee45da3c1052d847fc5fb26b7392a61a9830969b158ad444f4`。

敏感 SHA 仍在正常返回前清理自有工作数组：chaining state 32 字节、末块 64 字节、
portable schedule 256 字节；ARM SHA2 schedule 为 64 字节。O2/Oz 的清理均位于最后使用
之后。普通摘要不增加敏感擦除。HWCAP 检查及 ARM `target("sha2")`/noinline 路径保留。

RX 仍逐字节 volatile 读取至固定 64 字节 staging，再进行规范化和哈希；没有按 RX 长度
分配的临时缓冲。真实 VMP runtime 检查保留了 SHA native 边界与读取前的权限检查顺序；
SHA wrapper 没有被纳入受保护 metadata。该优化没有引入跨调用缓存。权限检查和后续读取
之间仍存在原有 TOCTOU 窗口。

## Codegen 与测试证据

`work/p43-sha-compaction/sol-codegen/final-verification.json` 是最终验证报告，状态为
`passed`。它将 ARM64 Android API 21、C++11 的 Clang 21 O2/Oz combined probe 和
`NDKP_CSE_VMP` boundary probe 绑定到完整 IR、对象、汇编、反汇编和符号文件。报告核对了
普通/敏感 portable helper 各一个、唯一 256 字节 K 常量且无 guard、敏感擦除顺序、固定
RX staging、HWCAP/SHA2 dispatch 及 SHA wrapper noinline 边界。LLVM 21 编译器哈希为
`ecca1b48ca8b39d1b2ca9995ddd86818200cac17c1a97056e9142762766845a8`；LLVM 20 编译器哈希
见 `work/p43-sha-compaction/compiler20.json`，为
`8a39aca21d9e4fff86470b3cb48d2890b4a50a78ac87afa05de113922dea6dc5`。

最终证据还包括：

- SHA device oracle 的 2,178 个输入场景在基线/候选 O2/Oz 四种构建全部匹配；LLVM 20/21
  最终 SHA driver 向量均通过。最终 driver 源没有因 p43 修改。
- 真实 `hashImage` RX oracle 的 447 个场景在四种构建全部匹配；RX 末端紧邻 guard page，
  各构建的三种 live 权限拒绝均通过。
- host 验证 12 组、core 验证 7 组、image recheck 21 项、普通/QSEG APK 构建 2 项、
  APK device 验证 6 组通过。普通与 QSEG JNI recheck 各 8 项通过。普通 host suite 有
  4 项 skip，QSEG host suite 无 skip。

`rx-image/*-allocations.json` 记录 `operator new` 请求量。对 p42 基线和 p43 候选，O2/Oz
下 1 MiB、4 MiB、16 MiB RX 案例均为 3 次分配、累计请求 4,200 字节、峰值同时存活请求
4,140 字节；这是请求字节数而非 allocator RSS，maps/material 等小分配仍存在。普通 APK
`tampered-vm` 测例实际退出 137，符合该 fixture 的允许合同；此结果不应描述为严格 127
拒绝。127 只适用于明确要求该退出合同的 JNI recheck/QSEG 测例。

主要记录位于 `device-sha/results.json`、`final-drivers/results.json`、
`rx-image/oracle-results.json`、`host-commands.json`、`core-commands.json`、
`image-recheck/results.json`、`apk-build-commands.json`、`apk-device-commands.json` 和
`normal-jni/`、`qseg-jni/` 子目录。

## 体积与性能

`rx-image/runtime-size.json` 比较同一 Clang 21、ARM64 Android API 21、C++17、PIC、无 LTO
构建的 native runtime 对象。此处的可执行字节和 allocated 字节是该对象的 section 汇总，
不是 VM runtime、最终 SO 或 APK 的大小承诺。

| 优化 | 可执行字节（p42 → p43） | Allocated 字节（p42 → p43） | 对象文件字节（p42 → p43） |
|---|---:|---:|---:|
| O2 | 35,012 → 33,884（−1,128，−3.22%） | 39,647 → 37,975（−1,672，−4.22%） | 72,704 → 70,144（−2,560，−3.52%） |
| Oz | 23,484 → 23,184（−300，−1.28%） | 28,415 → 27,635（−780，−2.75%） | 81,536 → 80,800（−736，−0.90%） |

`cost-long/results.json` 是单台 GM1901、CPU 7、同一 p43 LLVM 21 编译器的 warm primitive
p50 测量；每版本八个新进程交替测试（共 16 个），频率和温度未锁定。HMAC 32 字节 key / 128 字节消息
变化 −5.24%，HMAC 131 字节 key / 128 字节消息 −3.53%，HKDF 80 字节 IKM / 64 字节
info −5.46%；普通 SHA auto 4 MiB +0.681%，普通 portable 64 KiB +0.033%，敏感 portable
64 KiB −0.105%，RX portable 64 KiB +2.155%。RX portable 的小幅成本如实保留，本轮未另加
优化分支。

`rx-image/cost-results.json` 测量真实 `hashImage` 调用，包含 maps 权限扫描和合成 RX；
同一设备、O2、无分配计数插桩，每版本八个新进程交替测试（共 16 个），分别在 64 KiB / 1 MiB / 4 MiB 得到
基线与候选 p50：199,622.294 → 189,616.445 ns（−5.01%）、1,720,174.355 →
1,523,081.461 ns（−11.46%）、6,781,556.000 → 6,012,268.063 ns（−11.34%）。这是合成
映射的 `hashImage` 批量测量，不代表完整 checkpoint、应用启动或其他设备的固定收益。

单次最终消费者 fixture 的体积记录在 `consumer-size-observation.json`：

| Variant | SO（p42 → p43） | APK（p42 → p43） |
|---|---:|---:|
| 普通 | 321,296 → 323,128（+1,832） | 2,933,152 → 2,937,248（+4,096） |
| QSEG | 323,824 → 325,112（+1,288） | 2,941,417 → 2,945,513（+4,096） |

这些是各一个最终 fixture 的观测；VMP 随机化、证书和最终布局均不同，不能据此隔离
p43 对最终体积的因果影响，也不能将差异归因为单一因素。对象级缩小不表示 SO 或 APK
必然缩小；本轮不宣称消费者包体积下降。

## 边界与后续

本轮只优化 portable SHA 压缩体和常量的复用，保留原算法、dispatch、敏感清理和 RX
权限合同；不改变认证/wire 规则，不增加跨调用缓存，也不消除权限检查到读取之间的
TOCTOU 窗口。数组清理证据只覆盖源代码中拥有的工作数组，不延伸到寄存器或编译器额外
spill。

设备与目标覆盖限于单台 4 KiB GM1901；设备报告 SDK 37，但 fingerprint 标识 Android 12，
不能作为标准 Android API 37 覆盖证据。API 21/26/29 是不同夹具的编译目标，不代表已在
对应 Android 版本的真机执行。本轮未验证 16 KiB page、Linux 或完整 QDReaderHook 集成。
后续若继续压缩代码或优化 RX 成本，应另行测量其代码体积、性能和消费者产物。
