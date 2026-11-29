# 字符串插件候选验证

当前仓库变更统一为 [p32 未发布候选](../docs/P32_CANDIDATE.md)。下文 p32–p46 分批记录属于历史实验快照，p33–p46 仅为旧批次标识，不是 release；各节“当前/本轮”和验证结论限于原日期与冻结输入，不代表整包当前验收。证据路径、哈希和测量值保留原名。

## p39 / 0.1.15-dev JNI 创建尾部合并（2026-11-26，本机未发布）

每条独立字符串 record 保留，case 通过普通指针跳到 MUTF8/UTF16 的共用创建尾部。
NativeCompiler 仅在 `stringSymbols` 非空的 native 编译中显式启用
`-irobf-cse-phi-edges` 与 `-switch-to-lookup=false`，旧 Clang 缺少前一选项
会在编译时报错；新选项默认关闭，仅处理普通 branch/switch 的直接 protected-global PHI
incoming。lookup 选项作用于整个含字符串的 `native.cpp`（含同单元普通 native 方法），
禁止 SimplifyCFG 常量指针表，后端机器跳表仍保留；派生 GEP、
指针查表、EH 和 scoped 路径沿用已有行为。JNI 编码、sentinel、长度、异常、Java
intern/cache 与明文生命周期保持原合同。

最终 Java core 49 项通过、零失败/跳过，其中 `StringProtectionTest` 7 项包含主机
CheckJNI 与真实 ordinary/QSEG arm64 编译，新增同编码输入执行 8 次 IR 回归。双 LLVM
主机 strings、四 ABI、build-system、CSE 14 项与 QSEG 236 项 Python 测试通过；核心
CSE/QSEG 设备、普通/QSEG APK integrity 正反例和 generated JNI 重检通过。最终普通、
组合与 QSEG 字符串 APK 的 ART/CheckJNI 及严格认证负例通过；QSEG 最终报告为
[`device-results-v2.json`](../work/p39-jni-string-tail/final-qseg/device-results-v2.json)，
旧失败报告和 APK 保留。QSEG `segment-aead` 负例已从只改末尾 lazy 段修正为按认证目录
全部 ENTRY 修改各密文段一个字节，仅重算外层摘要，保留 tag、退出码 127 和禁业务输出协议。
纯字符串 QSEG 的最终 APK 主机检查为 18 项通过、4 项按 fixture 前提跳过，其中 lifetime
mismatch 仅在无 VM 段时跳过；含 VM 的原 fixture 定向复跑 1 项通过、零跳过，原拒绝
断言保留。两份命令报告和首次失败日志的说明见下述 p39 文档。

tail 矩阵包含 8 种输入 × LLVM 21 ordinary/QSEG、LLVM 20 ordinary × O0/O2/Oz ×
old/plain-PHI，共 144 次真实编译、24 组，全部 `selectedOnly=true`。首部/尾部 PHI
缓存冲突与至少 3 条同编码 lookup 转换的两个 P1 已修复并覆盖；旧 p38 compiler 的
真实拒绝也通过。核心实现与现有证据的 Astra 独立复审通过，未报告剩余代码阻塞；
以 [`final-review.json`](../work/p39-jni-string-tail/final-review.json) 为最终记录。

前后各组保持同 fixture 输入、保护模式与配置，但使用不同候选编译器、独立生成的签名
证书以及随机加密/链接封装；最终产物差异不能仅归因于生成器改动。共享尾部的隔离收益
由同编译器 old/plain-PHI 探针的 dispatch text 验证。
普通 290 条字符串的 dispatch text 为 10,136 → 8,100 B、对象 89,568 → 83,944 B，
最终 SO 增加 408 B，APK 同为 2,867,616 B。组合 287 条字符串的 dispatch text 为
10,028 → 8,020 B，SO 减少 5,488 B、APK 减少 4,096 B。两组各 8 轮新 ART 进程交替
计时：普通 256 条冷读 P50 27.583 → 27.680 ms，热读 23.731 → 23.910 ns；组合
冷读 41.966 → 40.373 ms，热读 23.610 → 23.909 ns。不能据此宣称普遍加速或全部包体
缩小，本轮未 enforce 历史性能预算。

实现、最终报告链接、拒绝方案与测量见
[`JNI_STRING_TAIL.md`](../docs/JNI_STRING_TAIL.md)。GM1901 报告 API 37 但
fingerprint 为 Android 12，不能作为标准 API 37 证据；本轮未验证 API 26、16 KiB 页、
Linux 消费者、完整 QD 应用或商用方案等价性。已安装 p31、QD 工作区与冻结证据未改动，
工作证据不入 Git，未提交、推送或发布。

## p36 / 0.1.15-dev JNI 字符串容量与 scoped 明文副本裁剪（2026-11-25，本机未发布）

字符串插件逐字面量比较实际存储长度：MUTF8 包含末尾零，UTF16 包含原有非零 sentinel。
只有非空且 MUTF8 严格更短才生成 `char[]` / `NewStringUTF`，其他值继续生成
`jchar[]` / `NewString`。复用 `NativeText.quote`，按 Java UTF16 codeunit 编码：嵌入
NUL 为 `C0 80`，代理对的两个 codeunit 以及孤立代理各编码为三字节。空串保留
`jchar{1}`，避免全零常量退出 CSE。已有字符串去重、intern、懒解码缓存、JNI bridge 和
独立认证 record 保留，未合并 buffer 或扩大派生密钥缓存。

IR verifier 同时拒绝具名 i8/i16 明文并验证每条独立 buffer 的 decode 覆盖；共享 helper
仍绑定 buffer/state/region 序号。QSEG 参数的 encoding 必须匹配 buffer 元素宽度，
字节容量必须匹配数组大小，descriptor 仍为 kind2 且 offset/size 不得超出认证范围。
非分段 MUTF8 JNI 调用不再直接携带 `NewString` 的 codeunit 长度参数；bucket 和 QSEG
copy 的字节长度仍可见。此处仅减少一项直接长度线索，没有改变密码算法或离线恢复边界。

### QD 同输入实际对象

复用已保存的三个 QD 输入 JAR、选择规则、同一 p32 候选 Clang 和证书，使用冻结 p35
codegen 与 p36 codegen；14 份生成文件中，除 `native.cpp` 外的 13 份逐字节一致，包括
`classes.jar`、选择报告、protected/registration/runtime 源码与符号清单。使用实际
非分段 CSE 编译参数生成并验证 IR，再由同一 IR 生成对象；这是 native 对象对照，未重建
QD 原始 APK。

| 输入 | 字符串 / MUTF8 | native.o p35 → p36 | CSE section 减少 | 解码 buffer 容量减少 |
| --- | ---: | ---: | ---: | ---: |
| app | 2,164 / 1,896 | 3,168,376 → 2,967,936 B | 90,336 B | 90,336 B |
| fanqie | 601 / 554 | 789,608 → 750,704 B | 17,184 B | 17,184 B |
| qqreader | 590 / 526 | 1,049,368 → 1,015,560 B | 17,024 B | 17,024 B |
| 合计 | 3,355 / 2,976 | 5,007,352 → 4,734,200 B | 124,544 B | 124,544 B |

对象合计减少 273,152 bytes。CSE section 为 632,704 → 508,160 bytes，字符串解码
buffer 容量为 283,888 → 159,344 bytes；机器码合计减少 5,688 bytes。解码 buffer
位于自定义 `.s1` **PROGBITS**，该 section 还包含其他 CSE buffer 和状态，不能将上述
容量称为实际 BSS/PSS 缩减。三个对象的真实 NOBITS/BSS 合计均为 252 bytes。
固定容量/空白数据和对象符号表都会影响文件体积，不能直接推导压缩 APK 收益。

### Scoped CSE 减少 heap 明文驻留

原 scoped acquire 同时拥有匿名输出映射与 capacity-byte heap scratch，认证后将明文
复制到映射。现在将完整 capacity 的密文复制到私有 RW 映射，沿用原 open 的先认证后
解密顺序；读取并验证 length/encoding/ordinal/reserved 后，用 `memmove` 将 payload
向前移动 16 bytes，擦除 `[length, capacity)`，随后设为只读再发布基地址。
lease ABI、页对齐、反向释放、完整映射擦除/unmap 保留；普通解码继续使用原 range-vector
构造并擦除完整 scratch，避免新增零初始化。认证或 metadata 失败先擦除完整 capacity 再终止。

每个 scoped lease 删除一次 capacity-byte heap 分配及该处明文驻留，仍有一次密文复制、
一次 payload 前移，AEAD 认证内部也仍有密文副本，不能称为零复制。映射按完整 capacity
取整，在本机 Android 4 KiB 页和合法容量下与原映射页数相同；4/16/64 KiB 页的合法
pow2 容量枚举也相同，不据此声称任意 page-size 都相同。
以实际 scoped common flags、`-Oz`、同 Clang 比较独立 native-only runtime，
object 为 75,936 → 75,976 bytes（+40），text 为 21,780 → 21,852 bytes（+72）。
这隔离 C 源码的机器码成本；正式夹具保留两个密码 VMP 入口，并非改为 native crypto。

### 固定对象字符串夹具与验证范围

同一新增边界输入含 25 个保护方法（24 VMP + 1 native）、287 条字符串，其中 284 条选择
MUTF8。普通 CSE/QSEG 两版本均开启完整 APK 验签、同证书；设备候选只替换
`native.o`、`ndkp_cse_runtime.o`，普通 30 个链接对象中的 28 个、QSEG 32 个中的 30 个
逐字节不变。其他生成源、classes、业务 VM IR/bytecode、注册、QSEG image/loader 和
非 native staging 均保留，按相同顺序链接，再重新封装、strip 并验证。

| 实际产物/容量 | p35 | p36，固定其他对象 | 减少 |
| --- | ---: | ---: | ---: |
| 普通 CSE SO | 1,242,648 B | 1,209,392 B | 33,256 B |
| 普通最终签名 fixture APK | 3,871,136 B | 3,838,368 B | 32,768 B |
| 普通 native.o CSE section | 44,384 B | 27,648 B | 16,736 B |
| 普通 native.o `.s1` PROGBITS | 31,272 B | 14,536 B | 16,736 B |
| QSEG SO | 1,097,288 B | 1,088,056 B | 9,232 B |
| QSEG 最终签名 fixture APK | 3,805,673 B | 3,797,481 B | 8,192 B |
| QSEG container | 79,104 B | 78,901 B | 203 B |
| QSEG native.o `.s1` PROGBITS | 19,302 B | 10,314 B | 8,988 B |
| 四个压缩字符串池 plain | 23,743 B | 14,756 B | 8,987 B |
| 四个压缩字符串池 stored | 3,296 B | 3,093 B | 203 B |

QSEG 24 个未压缩 VM 资源仍为 73,984 bytes。四个字符串池的压缩前容量减少与 container
减少量不同；按 4 KiB 页计算的 pool 映射预算为 32,768 → 24,576 bytes，这是按目录
推算的映射容量，未测量驻留集合、heap 或 PSS。普通 SO 与 QSEG SO 的 NOBITS 总量还
受重编译 runtime/链接布局影响，不能将 B 的 buffer 减少当成真实进程内存收益。

7 项 `StringProtectionTest` 目标测试全部执行通过，包括最小编码选择/empty sentinel、
已有 host CheckJNI 差分与普通/分段 IR 校验，新增 i8 encoding/capacity 负例。
同一 `Run.boundary` 强制 MUTF8 路径覆盖 ASCII、NUL、07FF/0800 边界、代理对和孤立
代理，同时覆盖 empty、全 NUL 和中文 UTF16 回退；原 intern/concurrency 检查保留。

真实密码运行时的 scoped 设备验证在 GM1901/API37/arm64/4 KiB 页完成 22 项：O0/O2、
递归、线程、反向释放、静态池隔离、真实 RO 写入 fault、擦除/unmap 与 observer controls；
新增 observer 在设为 RO 前验证 payload 之后完整映射为零，再沿用原非零 padding 擦除
检查。签名容器 O0/O2、正常/worker 进程的生产包名/证书绑定及 guard/tag/wrong-cert/
wrong-package 负例通过。该 harness `apkVerifyMacro=false`、`nativeBinding=none`，
真实签名及生产输入绑定不等同于完整 APK 内容验签。length=0、最大 payload/跨页 tail
属于代码推理和页数枚举，本轮未增加设备覆盖。

证据在 `work/dex2c-mutf8/`：244 文件真实 p35 快照、额外两份测试基线的 HEAD+pre-edit
diff 恢复 provenance、QD 六份 IR/object 与哈希、两组固定对象/链接命令、fixture-sizes、
runtime-size、scoped-candidate/results 与主机目标测试。首次 QD 独立 javac 缺少未冻结的
Selector 依赖，失败日志保留；随后保留未变依赖 class 并覆盖编译冻结 core 源，六份实际
结果均完成验证。四份最终签名 fixture APK 的 ART/CheckJNI 报告全部通过，每份含
Java/Kotlin 原始与保护后共 4 行正例，输出为 42 / `kotlin-result=17:18`。普通两份
各 7 个负例，QSEG 两份各 15 个负例，均无业务 stdout 并符合原有退出门槛；普通
`tampered-vm` / `tampered-cse-vm` 以 137 退出（原门槛允许 127/137），其余普通
以及全部 QSEG 负例以 127 退出。raw VM 负例使用 Kotlin VM 入口，普通/QSEG 的
Unicode 边界均实际执行通过。同模式两版本 APK 的所有 DEX 条目逐字节一致，APK 内
SO/container 与最终对象重链接产物的哈希相符。实际 APK 减少量受 ZIP 对齐、封装与签名
影响，以上体积属于 fixture，未重建或推导 QD 业务 APK 体积。
最终报告汇总在 `device-summary.json`，各 fixture 的 `device-results.json` 保留原始
执行与签名/负例证据，最终源快照与 diff 清单绑定全部 11 个源/测试/文档改动。
未重建 LLVM，未改已安装 p31/原始 QD，未提交、推送或发布；未测量加速、业务启动、
API26/16 KiB 真机、Linux 消费者或完整业务保护预算。

## p35 / 0.1.15-dev QSEG 未压缩块临时副本裁剪（2026-11-25，本机未发布）

QSEG `codec=0` 块先检查 `stored == plain`，将密文直接读入尚未发布的 RW 输出映射，
沿用原 AEAD 的先验证 tag、后解密顺序，认证失败时擦除该块并终止。所有 chunk 完成后仍检查
总长度，随后设为只读并发布资源指针。`codec=1` 的临时缓冲区与 inflate 路径保持原样。
根密钥、HKDF、AAD/tag、checkpoint、按需解码、普通 lease/LRU 和敏感借用生命周期保留。
AEAD 认证内部仍会复制密文，不能将此改动描述为零复制，也没有缓存派生密钥。

### 固定对象对照

改动前保留 p34 的 241 份源码/运行时依赖及哈希快照。候选完整编译与单对象重链接都通过
封装和 strip 校验；设备对照使用后者：32 个链接对象中 31 个逐字节不变，只重新编译
`qseg-runtime.o`，沿用相同生成文件、证书、链接顺序和选项，再封装与 strip。
业务 VMP、native、注册、CSE 密码 IR 和 staging 均复用基线，避免重新混淆产生额外变量。
重链接后的代码布局仍可能变化；本组测量属于固定其他对象的运行时改动对照。

固定 fixture 仍为 25 个方法（24 VMP + 1 native）、284 条字符串、28 个单 chunk 条目。
其中 24 个 kind1 VM 块为未压缩的 73,984 bytes；四个 kind2 字符串池为压缩的
3,250 stored / 23,681 plain bytes。24 个 VM 资源各首次解码一次时，可确定移除 24 次临时
vector 分配，以及各 73,984 bytes 的初始化、明文复制和临时副本擦除；输出映射及其擦除保留。
这不是堆占用或 PSS 实测，四个压缩字符串池不获得这项裁剪收益。

### 已执行与测量范围

- 现有 QSEG 生命周期设备测试 O0/O2 通过，包含多 chunk、普通借用/LRU、敏感借用、
  冷分配失败及源映射擦除/调用方副本所有权。此夹具使用替代认证函数，不能替代真实 AEAD 验证。
- 设备负例 runner 的既有主机协议测试执行 15 项通过，1 项因 Windows 无 POSIX shell 跳过。
  新增 raw VM AEAD 负例保留索引和块 tag，篡改未压缩 VM 密文，重绑外层摘要并以原证书签名；
  `inputs.json` 的 `rawVmAeadMain` 为该负例指定 VM 入口，默认沿用 `sample.Run`。
  字符串 fixture 生成器写入 Kotlin 入口，后续重新生成也使用该入口；`:core:testClasses` 编译通过。
- 固定对象候选的最终签名 APK 在 ART/CheckJNI 下与原 DEX 的 Java/Kotlin 输出一致，
  分别为 42 / `kotlin-result=17:18`；15 个认证负例全部以 127 退出且没有业务标准输出。
  raw VM 负例使用 `kfixture.FixtureKt`，在输出前触达受保护的 Kotlin VMP 方法。
- 工作目录的外部探针绑定同一最终 SO 的 RX 字节、hidden offset 和 24 个描述符；新进程先
  完成加载及索引初始化，确认没有已解码资源，再仅计时 24 次首次 acquire。冷批次保持所有
  lease，完整 SHA-256 验证在计时外完成，随后 release。热测量为 1,000 批相同的 24 次
  acquire，release、内容读取、指针校验及末批完整 SHA 验证均在计时外，要求无驱逐。
  该探针不执行业务 VM，测量不包含完整验签、索引初始化或 Activity 启动。

同一 GM1901（API 37、arm64、4 KiB 页），20 轮 p34/p35 交错执行，每轮交换顺序，
每次启动新原生进程。P50 使用中位数，P95 使用最近秩；两版本每轮都完整校验 24 个资源，
初始 resident 为零，最终普通 idle 映射均为 135,168 bytes，无固定资源或驱逐。

| 指标 P50 / P95 | p34 | p35，固定其他对象 |
| --- | ---: | ---: |
| 24 个 VM 资源冷 acquire 合计 | 1.864 / 2.265 ms | 1.759 / 2.263 ms |
| 每资源冷 acquire 平均 | 77.662 / 94.386 µs | 73.286 / 94.288 µs |
| 已驻留资源热 acquire | 107.568 / 135.076 ns | 108.762 / 141.962 ns |

冷批次 P50 减少约 5.6%，P95 基本持平，热 acquire 没有改善；这组单设备固定产物测量
不足以宣称稳定加速或业务启动收益。未重新测量压缩字符串首读、Java heap/PSS 或完整应用
性能预算；135,168 bytes 是缓存统计的映射大小，不包含其他运行时分配。

证据位于 `work/dex2c-qseg-init/`，包含真实 p34 快照、固定对象哈希、两份 probe plan、
构建日志、生命周期报告、`fixed-device-corrected-entry.log`、候选 device-results 与
`raw-measurement/results.json`。已保留初次 raw 负例的入口选择失败证据：字符串入口没有调用 VM，
因此输出 42 并以 0 退出；修正为现有 Kotlin VM 入口，未放宽无业务输出/127 退出门槛。
未执行 API 26、16 KiB 页真机、Linux 消费者或完整业务 APK 验收，未提交、推送或发布。

## p34 / 0.1.15-dev 完整 APK 验签 SHA2 分派（2026-11-25，本机未发布）

本轮仅在 Android arm64 的共享验签配置中启用 Mbed TLS 已有的
`MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_IF_PRESENT`：运行时检查 `AT_HWCAP/HWCAP_SHA2`，
支持时调用 SHA2 实现，否则走保留的标量实现。未使用 `CRYPTO_ONLY` 或全局 `-march`，
未修改受 manifest 哈希约束的 vendor 源码。NativeCompiler 与 CMake 使用同一配置，
运行时 fingerprint 包含该文件，配置变化会使旧编译缓存失效。沿用 p32 Clang，没有重建 LLVM。

完整 APK 验签在构造器首次使用时执行；后续 `ndkp_verified_apk` 调用复验已保留 APK、
提取 SO 和安装目录的文件身份。验签器已复用同种算法的 v2/v3 内容摘要，QSEG 初始化的
两次 verified API 调用不能描述为两次完整验签。本轮保留内容摘要、签名算法与证书验证、
文件身份复验、QSEG 外层 SHA256、索引 AEAD、逐块 tag 和按需解码/lease/sensitive 生命周期。

### 同输入测量

p33 基线与 p34 候选直接使用同一组 14 份生成文件和同一证书，均逐字节一致；两者都开启
`segmentedData=true` 与 `verifyApkSignature=true`。固定输入保护 25 个方法（24 VMP +
1 native）和 284 条字符串，QSEG 为 28 个索引条目、79,058 bytes，全部单 chunk。
本轮未修改 QSEG 源码，也不能据此声称多 chunk 根密钥复用的收益。

同一 GM1901（API 37、arm64、4 KiB 页），20 轮 p33/p34 交错执行，每轮交换顺序，
每次启动新的 ART 进程并开启 CheckJNI。两者使用相同证书与编译选项，但分别重新混淆构建；
这是一台设备上一对固定产物的对照，不是完整业务 APK 或 Android Activity 启动测量。

| 指标 P50 / P95 | p33，QSEG + 完整验签 | p34，相同配置 |
| --- | ---: | ---: |
| 首个字符串，含库加载与首次绑定 | 33.454 / 34.623 ms | 18.933 / 19.273 ms |
| 256 条全部首次访问，含首个字符串 | 34.216 / 35.412 ms | 19.555 / 19.924 ms |
| 热读取 | 21.657 / 23.013 ns | 21.269 / 22.559 ns |
| Java heap 分配增量 | 96 / 96 KiB | 96 / 96 KiB |

本组首读 P50/P95 分别减少约 43.4%/44.3%，全量冷读也下降；热读数值接近。
另各 10 个新进程的外部反射探针中，加载阶段 P50 为 32.811 → 18.591 ms，加载后首次
解码为 0.118 → 0.114 ms，重复加载约 6 µs；这些顺序测量仅用于加载桶归因，包含反射开销，
不作为另一个加速基准。
未在本轮正式 enforce 历史预算，不能把本表当作预算验收或跨设备性能保证。
测试 APK 为 3,809,769 → 3,801,577 bytes，SO 为 1,100,592 → 1,094,152 bytes；
独立混淆构建的布局会变化，不以一次差异声称稳定体积收益。

### 已执行

- 同输入 QSEG + 完整验签的 p33/p34 构建、封装与 strip 校验通过；两份最终签名 APK 的
  Java 输出 42、Kotlin 输出 `kotlin-result=17:18`，各 14 个 QSEG 错签名/篡改负例通过。
- 主机 MSVC Release 的现有签名矩阵通过 6 个测试方法、33 个用例，零失败/跳过，覆盖
  RSA-PSS/RSA-PKCS1/EC 的 SHA256/SHA512、v2/v3/API26 规则、认证后的畸形记录和内容篡改。
  vendor manifest 哈希校验 1 项通过。
- Android SHA 对象保留 HWCAP 分派和标量函数，24 条 SHA2 指令全部位于硬件处理函数。
  独立 forced scalar 探针从相同候选验签对象链接，以 `--wrap=getauxval` 令能力检测返回零。
  正常分派与强制标量回退各在设备上通过上述 33 个签名正反例，6 个测试方法、零跳过，
  同时与主机结果一致；该回退探针没有加入生产配置或产物。

证据保留在 `work/dex2c-qseg-startup/`：p33 源码快照、fixed/same-generated-input、
build-comparison、两份 device-results、host-signature-matrix-final、device-signature-normal/
scalar、vendor 反汇编、两份 phases、cpu-features 和 `performance.json`。未提交、推送或发布；已安装 p31、
QDReaderHook 源码/原产物未改动。
本轮未执行 API 26、16 KiB 页真机、Linux 消费者或完整业务 APK 验收。

## p33 / 0.1.15-dev（2026-11-25，本机未发布）

首读路径为 Java 缓存未命中 → `System.loadLibrary` → CSE 模块构造器与 `JNI_OnLoad` 注册 →
单记录认证解码/`NewString` → Java `intern` 与缓存发布。对已签名 p32 APK 使用外部 ART
反射探针，10 个新进程的 P50：类初始化 0.239 ms、首次加载 50.581 ms、加载后首条解码与
intern 0.058 ms、第二条解码 0.034 ms、重复加载检查 0.0065 ms。加载阶段包含构造器及 JNI
注册，这些数据不能将全部耗时归给哈希。p33 的随后独立探针加载 P50 为 52.249 ms；
两组顺序测量只用于定位阶段，前后性能判断采用下面的交错基准。

本轮删除普通 hardened CSE 注册内的重复映像测量：内部复验返回同次已认证的 `Image`，
注册复用该结果检查 descriptor/blob/cache 归属及运行时入口所属的 RX 段。
首次初始化仍在读取输入前测量映像，输入后再进行新的测量和 sentinel 认证；每模块独立认证、
descriptor 快照、并发发布及显式 checkpoint 的 fresh 复验保留，没有跨 checkpoint 的信任缓存。
每模块首次注册由四次同 SO 测量减为两次；287 字符串夹具的三个模块由 12 次减为 6 次。
Java/JNI 生成逻辑、认证算法和按需解码范围未变。只有共享运行时源及 patchset 改为 p33，
继续使用 p32 Clang；已安装 p31、原 p32 证据和 QDReaderHook 源码/产物未改动。
本次消冗余针对普通 CSE 模块注册；QSEG 使用独立加载认证链，不能据此宣称 QSEG 首读收益。

### 同输入测量

候选直接使用 p32 的 14 份生成文件，逐字节一致，native 输入 SHA-256 为
`f6945a72a31d11c0d067b59c5aaa111d0382dee7956eab63cec4e3a7660ba2b7`。
同一 GM1901（API 37、arm64、4 KiB 页）、相同证书/编译选项与 CheckJNI 条件下，20 轮
p32/p33 交错执行，每轮交换先后顺序，每次启动新的 ART 进程。

| 指标 P50 / P95 | p32 | p33 |
| --- | ---: | ---: |
| 首个字符串，含库加载与首次绑定 | 59.482 / 107.703 ms | 51.071 / 92.295 ms |
| 256 条全部首次访问，含首个字符串 | 68.717 / 124.199 ms | 60.260 / 108.402 ms |
| 热读取 | 26.128 / 47.403 ns | 26.234 / 38.818 ns |
| Java heap 分配增量 | 96 / 96 KiB | 96 / 96 KiB |

此轮首读 P50/P95 分别减少 14.1%/14.3%，全量冷读也下降；热读取 P50 基本不变。
这是单设备 20 轮的观测结果，不能泛化为商用启动保证。候选首读、全量冷读和热读取 P95
仍超过历史参考预算，预算未通过。两个测试 APK 同为 2826656 bytes；最终 SO 为
213304 → 213560 bytes，本轮没有体积缩减结论，也未测量业务 APK。

### 已执行

- `StringProtectionTest` 6 项通过、零跳过，覆盖主机 CheckJNI 差分及普通/分段的实际 NDK 编译。
  同输入候选完成两个 CSE VMP 入口、自校验/post、封装及 strip 校验。
- 候选最终已签名 APK 的 Java 输出 42、Kotlin 输出 `kotlin-result=17:18`，6 个错误签名/篡改
  负例按已有严格退出码及零业务输出协议拒绝。
- 映像专项 21 个设备用例通过，覆盖 O0/O2、strip、缺模块、warm 映像/权限/缓存/sentinel/
  descriptor 篡改、两个 DSO 和构造器并发。仅补充一条直接注册另一个已成功认证 DSO 的
  descriptor 负例，实际以退出码 127 和零输出拒绝，覆盖本次运行时 RX 归属检查。
- scoped CSE 15 个设备用例通过，覆盖释放擦除、页面权限、guard/tag 拒绝及 observer 控制。
  本轮 scoped 未启用 signed 扩展，不据此宣称 scoped 错签名/包名覆盖。

源码及 p32 对照快照、同输入 SHA、`phases-p32.json`/`phases-p33.json`、`performance.json`、
核心测试快照和设备证据保留在 `work/dex2c-first-read/`。专项使用独立候选 NDK 布局；最初
直接使用 build 目录 Clang 的 scoped 构建因该布局缺少 Android builtins/libunwind 失败，
保留失败日志后改用已有完整候选布局，最终编译与设备验证通过。
未提交、推送或发布；未执行本轮 Linux、API 26、16 KiB 页真机或完整业务应用验收。

## p32 / 0.1.15-dev（2026-11-25，本机未发布）

LLVM 21 hardened CSE 在每个编译单元生成一个共享的 `noinline` 解码 helper，调用点仍逐条传入
原记录的缓冲区、状态及 CSE region，或 QSEG ref/offset/length/type。每条记录保留独立的
acquire 一次解码与 release 发布状态；首次访问仍只解码当前记录。认证失败处理、两个 CSE VMP
入口和 scoped acquire/release 生命周期不变，没有新增配置或全池预解密。
IR 校验同时接受 p31 的逐记录 helper 和 p32 的共享 helper；共享路径检查状态/缓冲区配对、
region 索引，分段 UTF-16 路径额外检查 ref descriptor 的 kind、总长度和调用边界。
该边界检查不能识别同一 ref 内错误但未越界的 offset。

候选 Clang SHA-256 为 `c1514a78a577acade6773a0ddbc695b63bd3d86e92f4257d7e5d0481fdab4be8`。
本机已安装 p31 未被覆盖；没有提交、推送或发布。环境为 Windows / JDK 21 / NDK
`30.0.16248370` / LLVM 21，设备为 API 37、arm64、4 KiB 页的 GM1901。

### 体积与按需访问

QDReaderHook app 的受控重建 `native.cpp` 输入在前后完全相同：1,573,044 bytes，SHA-256
`501fa27c3e3ce551def2bdfb34f95cc751b01a7d28b397ad2d17872eba677a38`。
使用相同证书和 ordinary hardened CSE 编译选项，比较已安装 p31 与候选 p32：

| 指标 | p31 | p32 |
| --- | ---: | ---: |
| 保留记录 / UTF-16 字符串 | 3286 / 2164 | 3286 / 2164 |
| 逐记录 helper / 共享 helper | 3286 / 0 | 0 / 1 |
| native IR 函数数 | 3593 | 308 |
| native IR bytes | 13189624 | 10141963（−23.1%） |
| native.o bytes | 4963560 | 3168376（−36.2%） |
| 解码调用点 | 11048 | 11048 |

全部 11048 个解码调用的函数、基本块和记录缓冲区逐条一致；6572 个记录缓冲区/状态全局的
类型、容量、节和对齐一致。未使用记录仍正常清理；表内 region 数为 3287，不等同保留记录数。
这项比较只覆盖 native IR 和对象文件。现有 QDReaderHook 最终产物使用分段保护及完整 APK
验签，不能与此 ordinary CSE 测量混合链接；本轮未重建业务 APK，也未改动其源码或已有产物。

另以同一份 287 字符串测试夹具完整编译、封装、strip 并签名：最终保护 SO 从 257320 降至
213304 bytes（−17.1%），`.text` 从 114700 降至 81612 bytes（−28.8%），测试 APK 减少
45056 bytes。这是独立夹具的最终产物结果，不代表 QDReaderHook 包体变化。

### 已执行与性能边界

- 核心全量 48 项通过、零跳过，包含主机 CheckJNI 差分和两个实际 NDK 编译测试。
  此后补充 ref descriptor 边界校验，定向重跑 `StringProtectionTest` 6 项通过、零跳过：
  实际 ordinary/segmented UTF-16 IR 校验，以及错状态、region、越界 offset、length、type、ref 和 kind 负例。
  更新后的校验器同时接受 p31/p32 QD IR 各 2164 字符串，以及分段组合夹具的 284 字符串。
- 字符串单独使用、与 dex2c 组合以及方法分段夹具通过实际设备 CheckJNI 差分和对应认证负例。
  scoped CSE 15 个用例通过；guard 在加载期拒绝，tag 在 acquire 时拒绝，
  均保持严格阶段标记和退出码检查。hardened CSE 的独立记录并发首次访问也通过设备回归。
- 分段字符串的初次 `authenticated-invalid-deflate` 负例未通过：脚本只改首个压缩块，Java
  入口未访问该记录。现有负例改为对所有压缩块注入认证后的无效 deflate，一次重算 index
  和外层摘要，保持零业务输出及退出码 127；不改变生产按需访问行为。
  主机确认全部目标块与 index 认证通过、每个目标的 deflate 无效，其他记录不变。
  最终设备复跑 Java 输出 42、Kotlin 输出 `kotlin-result=17:18`，14 个认证负例全部以
  零业务输出及退出码 127 拒绝，包含修正后的 deflate 负例。旧失败报告与 APK 独立保留，
  新结果保留于 `segmented-strings/device-results.json` 和 `segmented-strings-final-device.log`。

固定 256 条字符串，20 轮交错执行原版/p31/p32，每次启动新的 ART 进程并开启 CheckJNI；
热路径预热 20000 次后读取 2000000 次，包含 volatile sink 和索引分发成本。

| 指标 P50 / P95 | p31 | p32 |
| --- | ---: | ---: |
| 首个字符串，含库加载与首次绑定 | 70.993 / 102.937 ms | 70.521 / 105.545 ms |
| 256 条全部首次访问，含首个字符串 | 81.765 / 120.161 ms | 81.036 / 121.291 ms |
| 热读取 | 30.776 / 44.756 ns | 29.965 / 46.151 ns |
| Java heap 分配增量 | 96 / 96 KiB | 96 / 96 KiB |

本轮 P50 小幅降低，P95 小幅升高，没有足够证据给出稳定加速结论。p31 与 p32 的首读、
256 条首次访问和热读取 P95 均超过下述历史参考预算，不能宣称性能预算通过；heap 仍低于
160 KiB 门槛。该测量不是 Activity 启动耗时，也没有验收目标业务应用的启动或内存预算。
保护与 APK-only 离线恢复边界保持不变，不能据 helper 数量减少宣称密码强度提高。

证据保留于 `work/dex2c-strings-trim/`：`qd/{before,after}/metrics.json`、
`qd/path-coverage.json`、`fixture-sizes.json`、`performance.json`、全量与定向 core 测试快照、
`verifier-final.log`、各设备报告和 `segmented-strings-failed-evidence/`。
未执行 API 26、16 KiB 页真机、Linux 消费者或本轮完整业务 APK 验收。

## 0.1.13-strings1 历史验证

2026-10-22，`0.1.13-strings1`。Windows / JDK 21 / Gradle 9.8.1 / AGP 9.4.1 /
Kotlin 2.4.20 / NDK `30.0.16248370` / 本仓库 LLVM 21。
未改动 LLVM overlay、CSE 格式或底层密码运行时；不递增 NDK patchset。

## 已执行

- Java 主机 CheckJNI 差分：字符串插件单独使用、与 dex2c 组合、两种加载入口顺序。
  覆盖 UTF-16/NUL/代理项、intern 身份、初始化器/构造器/接口、lambda、拼接与并发读取。
- 独立运行时边界测试：模拟 OOM 后重试、并发首次解码一次、热缓存不再解码、ClassLoader 缓存隔离。
  此项替换了 native 边界，未测试同一 SO 文件跨 ClassLoader 的重复加载。
- 实际 A-LLVM arm64 编译、逐记录 CSE 缓冲区与调用检查、两个 CSE VMP 入口、自校验和 post CFG。
- AGP R8 Release：唯一 Java/Kotlin/native 测试明文不出现在 DEX/SO；两种插件应用顺序、
  dex2c 单独使用、Debug 未转换、零命中、缺证书失败、增量命中、配置缓存复用及 native 构建缓存恢复。
  原版、字符串、组合、dex2c-only、开启完整验签的最终 R8 APK 均在设备上通过 CheckJNI 执行。
- 本地发布检查：42 个 Gradle 测试、22 个 Python 测试通过，Gradle 用例零失败/跳过。
  两个插件 marker 和四个库共 90 个 staging 文件通过完整性校验；独立应用从 staging 消费，
  不使用 includeBuild，也通过上述构建、R8、组合及缓存场景。没有远程上传。
- 设备报告 API 37、arm64、4 KiB 页，型号 GM1901：Java/Kotlin（含协程）D8 语义差分通过。
  字符串单独使用和组合使用都拒绝错误签名、CSE 标签/密文篡改、代码段篡改、密码入口 VM 篡改和
  跨构建密文记录替换；组合产物额外拒绝业务 VM 篡改。
- 零命中独立验证：本地 Maven 消费者不提供证书或 Clang，指定不存在的 NDK，
  PATH 仅保留 JDK 和 Windows（无 Python），禁用构建缓存，Release 构建通过。
  日志保留在 `work/strings-maven-consumer/zero-tools.log`。
- 现有 hardened CSE 设备回归通过 O0/O2/Oz、无 LTO/full/thin/mixed/VMP 组合，
  覆盖冷/热篡改、缓存访问边界、strip、常驻指针和并发；VMP 加载期与冷/热入口篡改检测通过。
  证据目录为 `work/strings-cse-recheck/`。

原始证据保留在本机 `work/strings-device/`、`work/strings-gradle-art/` 与 Gradle 测试报告。
源码中不保存设备连接地址、测试 keystore 或构建产物。

## 基准方法与结果

固定 256 条不同字符串，20 轮交错执行 baseline / strings / combined，每次启动新的 ART 进程，
开启 CheckJNI。组合样本还包含现有 Java/Kotlin dex2c 方法保护；测试循环本身留在 ART。
热路径预热 20,000 次，随后读取 2,000,000 次，包含 volatile sink 和索引分发成本。

| 指标 P50 / P95 | 原版 | 字符串插件 | 与 dex2c 组合 |
|---|---:|---:|---:|
| 首个字符串，含库加载与首次绑定 | 0.015 / 0.016 ms | 28.53 / 29.57 ms | 35.70 / 36.52 ms |
| 256 条全部首次访问，含上述首个字符串 | 0.396 / 0.426 ms | 33.92 / 34.82 ms | 41.19 / 41.98 ms |
| 热读取 | 13.71 / 16.26 ns | 22.87 / 24.29 ns | 22.77 / 24.26 ns |
| Java heap 分配增量（未扣除全部临时对象） | 64 / 96 KiB | 96 / 96 KiB | 96 / 96 KiB |
| 测试进程 PSS | 44.89 / 45.06 MiB | 45.21 / 45.38 MiB | 46.09 / 46.27 MiB |

这些数值不是 Android Activity 启动耗时，也不构成跨设备保证；基准使用 D8，不与 R8 样例的
APK 大小混合比较。标准输出之后还需解密测试报告文本，未计入热读取指标。
独立 minified 样例一轮构建的 APK 大小约为 19.5 KiB（原版）、151.8 KiB（字符串）、199.7 KiB（组合）；
对应保护 SO 约 117.5 / 165.4 KiB。布局随机化会影响大小，构建耗时单次结果不作为稳定基准。

在同一参考设备、相同 fixture/CheckJNI 条件下锁定回归预算：字符串/组合的首读 P95 ≤45/55 ms，
256 条首次访问 P95 ≤50/60 ms，热读取 P95 ≤35 ns，Java heap 增量 P95 ≤160 KiB。
这是候选回归门槛，不能替代目标应用的启动、内存和包体预算。

## 复现

从仓库根目录运行，JDK 21 的 `JAVA_HOME` 已设置；设备参数必须显式指定。

```powershell
./dex2c/gradlew.bat -p dex2c check :gradle-plugin:validatePlugins `
  -Pdex2c.hostCompiler=F:/Project/android/LLVM-Patch/build/bin/clang.exe `
  -Pdex2c.ndk=F:/Android/Sdk/ndk/30.0.16248370

python tests/dex2c/strings_gradle.py --gradle dex2c/gradlew.bat `
  --sdk F:/Android/Sdk --clang build/bin/clang.exe --serial <serial> --work-dir work/strings-gradle-new
# 加 --staging <本地 Maven staging 目录> 可改为发布包消费验证。

./dex2c/gradlew.bat -p dex2c :core:prepareStringDeviceFixtures `
  -Pstrings.fixtureDirectory=F:/Project/android/LLVM-Patch/work/strings-new `
  -Pdex2c.hostCompiler=F:/Project/android/LLVM-Patch/build/bin/clang.exe `
  -Pdex2c.ndk=F:/Android/Sdk/ndk/30.0.16248370
# 再以独立目录加 -Pstrings.combined=true 生成组合 fixture。

python tests/dex2c/device.py --sdk F:/Android/Sdk --java "C:/Program Files/Java/jdk-21/bin/java.exe" `
  --serial <serial> --fixtures work/strings-new
# 对组合 fixture 同样执行，生成已签名测试 APK。

python tests/dex2c/strings_benchmark.py --adb F:/Android/Sdk/platform-tools/adb.exe `
  --serial <serial> --strings work/strings-new --combined work/strings-combined-new `
  --samples 20 --report work/strings-benchmark-new.json --enforce-reference-budgets

python tests/cse-hardened/recheck_test.py --ndk F:/Android/Sdk/ndk/30.0.16248370 `
  --clang build/bin/clang.exe --serial <serial> --work-dir work/strings-cse-recheck-new
```

`strings_gradle.py` 仅对其测试调用设置 `kotlin.internal.collectFUSMetrics=false`，避免 composite build 中
两份 Kotlin 插件统计服务的配置缓存反序列化冲突；生产插件不修改消费者的 Kotlin 统计设置。
使用本地 composite 样例直接运行 Gradle 时，遇到该冲突可为该次调用传同一 `-P` 参数。

## 发布前尚缺

API 26 和 16 KiB 页面的实际设备、目标业务应用的启动/内存/包体门槛，以及 Linux 消费者构建。
初始化后篡改及缓存边界已通过上述回归；Java 热缓存命中不进入 native，也不触发实时复验。
未执行这些验证，不上传正式版本。
