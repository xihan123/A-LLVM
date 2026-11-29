# 零对象 BSS 与显式 APK 完整复查

> 历史实验快照（旧批次 p37，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-25（Asia/Shanghai）。这是 LLVM 21 / Windows x86_64 的本地候选，未发布。
本轮保留 p32–p36 的已有修改；没有提交、推送、覆盖已安装 p31 NDK 或修改 QDReaderHook 工作区。
生产变更只涉及零解码对象的 section 选择及 APK 显式复查接线，未改 CSE/QSEG 线格式、验签算法
或默认明文生命周期。完整本地证据位于 `work/p37-bss-apk-integrity/`，`work/` 不随 Git 提供。

## 最终行为

LLVM 21 StringEncryption 取消六处生成的零初始化 `DecGV`/`DecStatus` 的显式 section。
它们保留 private、mutable、独立地址、原对齐、noobf 和 once 语义，由 codegen 选择真正的
`SHT_NOBITS`；其他 `.AProtect.data` / 去指纹后的 `.s1` 非零对象保留原行为。
这减少对象文件中的零字节，不减少解码所需虚拟容量，也不证明 PSS 或静态明文驻留下降。

`NDKP_APK_VERIFY` 开启时，hidden `ndkp_recheck_apk()` 重新认证本 DSO 已绑定的全部 base/split
APK，并通过 Raw/Posix 路径核对当前 pathname 与保留的文件、安装目录及解压 SO 身份。
解压加载重新逐字节比较签名 ZIP 中唯一的 STORED/DEFLATE SO 条目，结束时再次核对整个集合。
新增的来源路径复查打开使用 `O_NOFOLLOW | O_NONBLOCK`，来源被 FIFO 替代时直接拒绝，不等待 writer。
失败仍执行 `exit_group(127)`，不会发布新证书或可用解密状态。

普通 CSE module 检查点、零池 image 检查点及 QSEG 显式复查接入完整扫描。
image 先检查本 SO 的全部登记模块，最后扫描一次 APK 集合，避免按登记模块重复扫描。
102 构造器只注册模块，不增加完整 APK 扫描。普通缓存读取仍核对 fd/stat；暖态普通 decode、
QSEG get/acquire/copy 不由此变成每次完整验签。

来源快照固定于 DSO 生命周期。移动祖先目录后，保留的 fd/stat 缓存可能仍通过，但显式复查
会拒绝改变后的来源路径。安装升级、替换路径或新增 split 也不会自动接受新快照，应重启进程
或重新加载 DSO，使映射和已验证集合同时更新。升级编译器时需同步 runtime/header 并重新链接。

## BSS 的受控归因

`measure_bss.py` 使用 `work/dex2c-mutf8/qd-v2/{app,fanqie,qqreader}/p36-native/native.ll`
三份冻结 IR，候选只移除零 decoder/status 的 `.s1` section，并断言逆变换逐字节恢复原 IR。
两侧使用同一新 Clang 和 `-Xclang -disable-llvm-passes`；统一 `-Wa,-L` 保留 private 临时符号，
用于观察地址与对齐。每对对象都断言可执行 section 指令摘要、text 字节数和重定位数量相同，
每个解码缓冲和 once 状态仍是独立 local 地址、原大小和对齐，候选全部属于 NOBITS。

| 冻结模块 | 全部解码缓冲字节 | once 状态字节 | NDKP 字符串解码子集 | 对象文件减少 | 布局用共享 ELF 减少 |
|---|---:|---:|---:|---:|---:|
| app | 164832 | 13144 | 110464 | 172944 | 176824 |
| fanqie | 40928 | 3848 | 24336 | 43608 | 44512 |
| qqreader | 47328 | 4176 | 24544 | 50096 | 51176 |
| 合计 | 253088 | 21168 | 159344 | 266648 | 272512 |

共 10584 个零全局，分配容量为 274256 字节。此前 p36 的 **159344** 只统计
`ndkp_string_` 解码子集，不是全部 decoder，也不是承诺的最终 APK 收益。
三个受控对象 NOBITS 分别由 84 增至 178060、44860、51588 字节，其中包含对齐。
对象文件与分配容量的差额来自 section/符号表及布局，不能互换统计口径。

共享 ELF 使用完全相同的真实 runtime 对象，显式允许未解析的 `d2c_*` 引用，只用于布局观察。
它们未构成完整、封装可部署的 QD 库；272512 不能称为完整 QD SO/APK 缩小量。
本轮没有重新构建完整 QD 业务 APK 或测量压缩收益。

证据：`bss-controlled-final-v3/controlled.json`、`actual-final.json`、`commands.json`。
首轮 `bss-controlled-final/` 链接缺少 d2c 实现失败；v2 已允许未解析引用，但初始脚本假设
private 临时符号保留，符号断言失败。两轮记录均保留。v3 只增加符号观测选项后完成全部断言。

## 最终真实 SO/APK

四组最终夹具的真实 IR/native.o 与最终 SO 均已读取。为观察被省略的 private 符号，使用各自
最终 IR 重编保留符号的对象，要求其指令摘要与真实对象严格相同，再逐个核对 NOBITS、地址、
大小和对齐。`actual-final.json` 同时保留全部 section 和 `PT_LOAD p_filesz/p_memsz`。
这些 SO 的可写加载段均有 `p_memsz > p_filesz`，零容量实际进入不占文件字节的加载尾部。

| 最终夹具 | SO 字节 | 签名 APK 字节 | SO 分配 NOBITS 字节 | native/protected/registration 中 103 数量 |
|---|---:|---:|---:|---:|
| normal-p37-final | 1177328 | 3805600 | 47672 | 0 |
| qseg-p37-final | 1077640 | 3785193 | 33432 | 0 |
| normal-integrity-p37-final | 322536 | 2937248 | 18848 | 0 |
| qseg-integrity-p37-final | 321528 | 2941417 | 24528 | 0 |

NOBITS 包含 runtime 状态及其他零全局，不能全归为 decoder。上表是本轮绝对值；APK 复查
runtime 同时增长，封装随机 ID 和链接布局也会变化，未把四夹具与旧样例的净差归因给 BSS。
四组 TU 都未生成零池 103 构造器，不能用它们证明 103 启动扫描次数。

## 显式扫描与启动成本

复查同步持有 APK 状态锁，普通缓存入口可能等待；QSEG 复查还持 QSEG 状态锁，资源获取、
释放或复制可能被完整扫描阻塞。成本随 APK 集合大小、RX 大小和模块数增长。
每个零 pool TU 的 103 构造器复用 image guard，会在 101 初次验签之外再扫描一次 APK 集合。
没有新增 first-call skip、后台扫描或生产 helper，也不能概括为启动只扫描一次或开销很低。

work 专项 `measure_ctor.py` 使用真实已生成的 O2 有池 102 与零池 103 两份 IR，只加入
计数开始/结束调用；APK runtime 的 work 副本仅记录 101、真实 read 回调和每文件完整验签次数。
保留原 guard、真实 native CSE crypto、同一批 23 个验签/Mbed TLS 对象及合法签名 APK。
设备结果位于 `ctor-scan-final-v2/`，原目录保留首轮 root-owned 暂存目录导致 adb push 失败的
前置错误及清理记录；v2 仅修正暂存目录所有者，全部 native/APK 字节保持相同。
这些计时包含计数探针和同步 guard 工作，不等于应用启动增量。

设备在独立 APK 与 base/两 split 两种来源各运行三个新进程，6 次全部通过。
每次 101/102/103 的每文件完整验签次数分别为 `N / 0 / N`，不同 APK fd 数也为 `N / 0 / N`。
101 与 103 的真实 verifier 读取次数和累计字节严格相同；102 仍重测 RX 并认证诱饵，
没有 APK 读取不表示没有成本。

| 来源 | 101 与 103 各自完整验签文件数 | 两阶段各自读取次数/字节 | 101 耗时中位数 | 102 耗时中位数 | 103 耗时中位数 |
|---|---:|---:|---:|---:|---:|
| 独立 APK | 1 | 6 / 1302957 | 11.473 ms | 5.290 ms | 9.003 ms |
| base + 两个 split | 3 | 16 / 1337069 | 15.384 ms | 1.839 ms | 11.218 ms |

103 三次原始耗时分别为独立 `9.003 / 8.575 / 15.691 ms`、安装集合
`12.551 / 11.218 / 9.003 ms`。这只量化该两 TU 探针的一次零池额外扫描；未控制文件缓存，
不能外推完整应用启动增量或比较两种来源的性能优劣。

真实 verifier 回调故障对照位于 `read-fault-final-v4/results.json`，物理 APK 的 SHA256、
dev/inode/size/mtime/ctime 前后保持一致。普通缓存分别连续调用 100 次，baseline/candidate
均没有 verifier 读取；随后显式边界中，baseline 仍走缓存并接受，候选实际扫描并拒绝
work 回调返回缓冲中注入的签名内容字节故障，退出 127。候选干净显式扫描的单次记录：

| 来源 | verifier 读取次数 | 累计读取字节 | 不同 APK fd | 本次耗时 |
|---|---:|---:|---:|---:|
| 独立 APK | 6 | 1274285 | 1 | 8.845 ms |
| base + 两个 split | 16 | 1308397 | 3 | 13.818 ms |

累计读取包含解析与摘要等重复读取，不等于 APK 文件长度。该注入只改变真实读取后的 work
回调缓冲，不声称自然文件系统能恢复 ctime，也不构成普遍性能结论。

## 本轮验证与覆盖

- 对精确 LLVM 21 base revision 检查 overlay、重建候选 Clang；字符串、生命周期、证书往返、
  4 ABI 编链、build-system、去指纹、自校验及相关主机套件最终通过。
- CSE native/VMP、module/image 显式复查四组核心设备回归通过。
- 四套最终 APK 分别通过普通 4 正向/7 拒绝、QSEG 4/15、普通 integrity 2/2、QSEG integrity 2/15。
  各自 final-APK 静态套件 22 项，skip 分别 6/2/4/0；跳过适用性与专用 fixture 项如实保留。
- 来源矩阵最终 23 cases：12 接受、11 拒绝，包括独立/安装/split、STORED/DEFLATE、重入、
  文件替换、两种祖先路径替换和 FIFO。祖先用例先通过 256 次保留 fd/stat 缓存，再于显式边界
  拒绝；FIFO 配置 15 秒超时，实际由 127 拒绝。最后用 `verify-origin-final-cleanup/` 独立重跑
  23 项，并确认本轮 UUID 临时目录无残留。
- 普通及 QSEG JNI 显式复查各 8 项通过；真实 read-fault 对照四组通过。

原 QSEG 设备首轮 adb 5037 daemon/transport 错误保留，在 `qseg-p37-final-retry/` 完整重跑通过。
read-fault v1/v2 缺少二进制 manifest 构建失败，v3 stat 命令空格格式前置失败；v4 只修 runner
格式，native 字节一致。来源 FIFO 回归曾留下 root-owned 测试目录，最小修复 cleanup 为 root
删除并检查退出状态，主代理清理旧 UUID 后独立重跑确认无残留。不能改记这些初始记录为通过。

候选 Clang SHA256：`737c5f249c7e60bd340a2b3a90c56b8753ca658dad54bd5b87f170fed5d7a84f`。
APK runtime SHA256：`b4b810015ff48ed59bd85ebf245b5c1078cec815456cc110a022f3c162b248af`。
四 runtime 文件和四套最终夹具的 1558 文件由 `runtime-final-freeze.json` 绑定；本轮前 396 文件
快照、原 p36 冻结文件及外部已安装产物的最终核验由主代理的 freeze/evidence 文件记录。
度量和报告不改写旧 p36 冻结证据。
最终统一索引由 `work/p37-bss-apk-integrity/final-validation-summary.json` 记录。

## 边界与下一步

当前证据不能宣称达到成熟商业壳的全部保护强度，也不能排除同进程任意写、修改检查器、
检查与使用竞态、内核/root 干预或读取运行中明文。普通 CSE 的静态解码容量和 Java/intern
副本仍保留原生命周期，完整验签也不是 APK-only 保密保证。

未扩展 Linux/LLVM 20 的新编译器行为、其他 ABI 设备语义、API 26/29 真机、物理 16 KiB 页、
完整 QD 业务启动或长期负载。4 ABI 编链及 16 KiB 文件对齐不能替代对应设备执行。
没有 PSS 或可外推的启动/性能测量，单次 I/O 和两 TU 探针耗时只描述具体样例。

下一步沿用 [p36 后续方向](LOCAL_VALIDATION_AND_NEXT_STEPS.md)：优先以分段 Poly1305 输入
移除 AEAD 临时 MAC vector，保留认证后解密、格式和 limb 算术，用 RFC 8439、独立差分及
真实 VMP/scoped/QSEG 验证。再研究 CSE lowering 后合并 JNI 创建尾部，必须先证明只解密
被选中记录。生命周期优化限于可证明不逃逸的 owned 临时缓冲，不以减少认证次数或持久 key
缓存换性能。
