# image recheck 复用 RX 度量

> 历史实验快照（旧批次 p44，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-26（Asia/Shanghai）。本轮基于本地 LLVM 20/21 候选，未提交、推送或发布。
p44 冻结基线位于 `work/p44-image-recheck/baseline/`，清单为
`work/p44-image-recheck/baseline-manifest.json`。最终 runtime SHA-256：
`00caecc865d8946ef55a95e0b0db2c3fe3fbbda7edab552acace046cd915137e`。候选构建和运行证据
位于本地 `work/p44-image-recheck/`，不随 Git 提供。

## 实现合同

`ndkp_cse_recheck_image_v1` 对调用方 anchor 执行一次新鲜 RX 完整度量，并将这份
`Image` 传给同一已注册镜像中的每个模块。原来每个模块重新执行的 RX 哈希和 maps 权限
扫描被省去；每个模块仍独立核对 descriptor 快照、blob/cache 完整范围、完整 regions
表的 RX 范围、摘要、缓存输入和 sentinel 解码认证。没有跨调用缓存。

快速路径要求模块 `cache` 已为 state 2。N 个已注册 pool 的一次 image recheck 有 N+2
次 loader 遍历：一次 anchor 完整 RX 度量、一次 runtime 函数唯一归属扫描、每个模块
blob 各一次全局唯一归属扫描。只有 anchor 路径计算 RX digest 并读取 RX 映射权限；额外
扫描只检查 loader PHDR、地址范围、溢出和唯一归属，不读取或哈希其他映像的 RX。因此，
这是一次 RX 完整度量，不是一次 loader 遍历。

首次遇到 state 0 的模块仍由 `initialize()` 独立执行完整度量并填充 cache；初始化成本
保留。注册、非 image-recheck module 路径和 QSEG 度量入口仍按原合同独立测量。

唯一归属扫描保留旧拒绝语义：逐个 loader image 检查 PHDR 范围加法溢出，再以任一
PT_LOAD 内存范围判断候选 owner；同一目标必须恰有一个 owner，且其 base、PHDR 地址和
数量与刚度量的 image 一致。这会拒绝外部 DSO PHDR 伪造并覆盖当前模块 blob 的情况，
同时避免再次遍历 RX 或 `/proc/self/maps`。

## 最终验证

修正版 runtime 用候选 Clang 21 按 Android API 29、O2、`-fno-lto`、`-Wall -Wextra -Werror`
编译通过；image recheck Python 测试通过 `py_compile`。双 pool 本地 ELF 构建和封装解析
确认有两个独立模块（O2 样例分别为 512/3 与 448/2 字节/记录）。源码、最终 IR/对象和
消费者宏顺序复审均通过。

设备验证通过：native LLVM 21（`cse-native-final`）、VMP LLVM 21
（`cse-vmp-final-remaining`）、native LLVM 20（`cse20-native-final-remaining`），以及
`image-recheck-final/results.json` 的 32 项用例；其中包括第二 pool 的篡改拒绝、foreign
PHDR overlap 拒绝和 constructor concurrency。最终独立 ownership probe 中，baseline 和
candidate 均先通过一次 clean checkpoint（`checkpoint(5)==22`），再安装 foreign overlap
marker；二者均按预期退出 127。p44 初版的该用例曾接受 marker，修正版关闭了此回归。
早期 5037/5044 ADB daemon
连接失败属于未发送命令的本机连接错误；最终 wrapper 仅重试未发送的连接错误，不重试
设备断言失败。

最终源码绑定的 host suites 也通过：`tests/cse-hardened` 为 14 项，`tests/qseg` 为 236 项；
对应的输入清单绑定上述 runtime 源码散列。

普通与 QSEG fixture 的 APK build、host verifier、设备和 JNI 检查均已结束。普通 APK 的
host suite 为 22 项（4 项因需 QSEG/lifetime fixture 而跳过），设备 clean cold/warm 路径
通过；wrong-signer 按预期退出 127，tampered-vm 以测试合同允许的 137 退出（合同接受
127 或 137，且退出码本身不证明唯一失败原因）。QSEG host suite 22 项全过，设备 clean
cold/warm 路径和 15 个负例均符合预期（负例退出 127）。普通与 QSEG JNI recheck 各 8 项
全部通过。

## 计数、性能与体积

最终插桩计数确认 loader 遍历次数没有减少，而 RX 完整度量减少为一次：

| 已注册 pool 数 N | 基线 loader 遍历 / RX hash | 候选 loader 遍历 / RX hash |
|---:|---:|---:|
| 1 | 3 / 3 | 3 / 1 |
| 4 | 6 / 6 | 6 / 1 |

baseline 与 candidate 各自两轮 checkpoint 计数一致。最终无计数插桩的 checkpoint 性能
测试使用真实生成 checkpoint、注册和逐模块认证路径，相同 pool/checkpoint objects 对比；
不含 APK verifier，不代表启动耗时。测试在一台 GM1901（4 KiB pages）上进行，CPU 7
绑核，频率和温度未锁定。每个 case、每个版本各运行 8 个进程并交替顺序；每进程 8 次
warmup 加 64 次计时调用，共 48 个原始进程样本。RX padding 指附加 padding，非总 RX
大小；计数插桩与计时使用不同 runtime 构建。

| RX padding | N | 基线 p50（ns） | 候选 p50（ns） | 变化 |
|---:|---:|---:|---:|---:|
| 64 KiB | 1 | 714,293.21 | 261,487.23 | −63.3922% |
| 1 MiB | 1 | 4,935,782.87 | 1,830,124.10 | −62.9213% |
| 1 MiB | 4 | 11,077,895.91 | 1,675,453.29 | −84.8757% |

本次 N=4 candidate p50 低于 N=1，是不同 fixture 的观测结果，不代表耗时会随模块数增加
而单调下降；布局、频率和温度未控制。

API 29 native runtime 对象大小使用相同 Clang 21 编译器（SHA-256
`ecca1b48ca8b39d1b2ca9995ddd86818200cac17c1a97056e9142762766845a8`），比较冻结基线
runtime `68ff14aa666ac3eb0d99ab4f95442701532daed2cc882f754683a358dd4242b8` 与最终
candidate。以下为 object section 汇总，不代表最终 SO 或 APK 大小：

| 优化 | 指标 | 基线 → 候选 | 增量 |
|---|---|---:|---:|
| O2 | 可执行字节 | 33,908 → 34,680 | +772（+2.27%） |
| O2 | allocated 字节 | 37,968 → 38,764 | +796（+2.10%） |
| O2 | 对象文件字节 | 70,088 → 71,072 | +984（+1.40%） |
| Oz | 可执行字节 | 23,204 → 23,556 | +352（+1.52%） |
| Oz | allocated 字节 | 27,608 → 28,024 | +416（+1.51%） |
| Oz | 对象文件字节 | 80,760 → 81,592 | +832（+1.03%） |

单次消费者构建观察到的 p43→p44 normal SO/APK 大小为 323,128→325,976（+2,848）和
2,937,248→2,941,344（+4,096）字节；QSEG SO/APK 为 325,112→323,424（−1,688）和
2,945,513→2,941,417（−4,096）字节。构建包含随机 VMP、证书和布局变化，这些观察值
不能归因于单一改动，也不保证后续包体积的变化方向。

## 适用范围与限制

本轮不改变 CSE v1 wire 格式、ModuleV1 ABI 或 descriptor 五字段合同，不建立跨调用 RX
缓存。测试设备记录为 OnePlus 7 / Android 12 系统指纹，API 属性记录为 37，页大小为
4 KiB；测试工具使用 Android SDK/build-tools 37。API 29 是 native object 编译目标，不是
该 API 级别的真机覆盖。未覆盖 16 KiB 页设备、Linux、完整 QD 集成或商业等价性。image
recheck 仍存在检查后状态变化的 TOCTOU 窗口；认证不能阻止校验完成后的并发修改。
