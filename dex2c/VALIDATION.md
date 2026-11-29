# dex2c 实施与验收记录

当前仓库变更统一为 [p32 未发布候选](../docs/P32_CANDIDATE.md)。下文 p32–p46 分批记录属于历史实验快照，p33–p46 仅为旧批次标识，不是 release；各节“当前/本轮”和验证结论限于原日期与冻结输入，不代表整包当前验收。证据路径、哈希和测量值保留原名。

日期：2026-10-19。p12 编译器已本地构建，NDK 整包尚未发布。

2026-10-20：0.1.5 继承选择候选仅发布到本机 staging。core 17 项测试中 16 项执行通过，1 项 NDK 编译测试未执行；已设置 hostCompiler，包含混合 native/VMP 源码的 CheckJNI 差分。消费样例的实际编译和 Release 构建成功，但 APK 增长约 50%–70%，且公开证书仍足以恢复 CSE 记录，安全与体积验收未通过。LLVM overlay/运行时未修改，未产生新 patchset。

## p36 / 0.1.15-dev JNI 字符串容量与 scoped 明文副本裁剪（2026-11-25，本机未发布）

字符串插件逐条比较含终止符的 JNI MUTF8 与含 sentinel 的 UTF16，只选择较小者；空串
保留原 sentinel，IR 校验继续绑定每条 i8/i16 buffer 的认证调用、状态、序号和 QSEG
descriptor/encoding/容量。ASCII、嵌入 NUL、代理对与孤立代理通过同一边界夹具的
CheckJNI 差分，7 项目标测试全部执行通过。

三个 QD 同输入、同编译器/证书、其他 13 份生成文件逐字节一致的 native 对象合计
5,007,352 → 4,734,200 bytes（−273,152）；CSE section 和解码 buffer 容量各减少
124,544 bytes。buffer 位于 `.s1` PROGBITS；这些对象的真实 NOBITS/BSS 合计仍为
252 bytes，不能推导 PSS 或业务 APK 体积。

scoped CSE 将容量完整的私有映射作为解密 scratch，认证和 metadata 检查后将 payload
向前移动 16 bytes，擦除尾部，再设为只读并发布。普通解码保留原 range-vector 构造；
每个 scoped lease 移除一次 capacity-byte heap 明文分配，认证内部仍复制密文。
沿用实际 scoped common flags 的独立 native-only 体积对照为 object +40 / text +72 bytes；
生产夹具仍保留两个密码 VMP 入口。实际 Android 4 KiB 页下映射页数不增加。
真实密码运行时的 scoped O0/O2、递归/线程/反向释放、签名容器的生产包名/证书绑定和
负例共 22 项通过；该 scoped 夹具 `apkVerifyMacro=false`、`nativeBinding=none`，
不等同于完整 APK 内容验签。length=0、最大 payload 和跨页擦尾属于源码推理与页数枚举，
本轮未声称设备覆盖这些边界。

同一新增边界输入的普通 CSE 和 QSEG 夹具开启完整 APK 验签，固定除 `native.o` 与
`ndkp_cse_runtime.o` 之外的对象（普通 30/28，QSEG 32/30）。普通 SO
1,242,648 → 1,209,392 bytes；QSEG SO 1,097,288 → 1,088,056 bytes，container
79,104 → 78,901 bytes。QSEG 四个压缩字符串池的 plain/stored 为
23,743/3,296 → 14,756/3,093 bytes，不能将 raw pool 减少量当成压缩 APK 减少量。
最终签名 fixture APK 普通 3,871,136 → 3,838,368 bytes（−32,768），QSEG
3,805,673 → 3,797,481 bytes（−8,192），两版本 APK 内 DEX 逐字节一致。
四份最终 ART/CheckJNI 报告均通过，每份 4 行 Java/Kotlin 正例；普通每份 7 个负例、
QSEG 每份 15 个负例均符合原有退出门槛并且无业务 stdout。普通两个 VM 负例以 137
退出，其余普通及全部 QSEG 负例以 127 退出。完整证据见
[字符串验证记录](STRINGS_VALIDATION.md)。
没有测量加速、业务启动、heap/PSS 或完整业务保护预算，未提交、推送或发布。

## p35 / 0.1.15-dev QSEG 未压缩块临时副本裁剪（2026-11-25，本机未发布）

未压缩块在尚未发布的 RW 输出映射中认证后解密，全部 chunk 成功后才改为只读并发布。
压缩块、AEAD、逐块派生、checkpoint 和普通/敏感资源生命周期保持原样；认证内部仍有
复制，不缓存派生密钥。24 个原始 VM 资源共 73,984 bytes，各首次解码一次时移除 24 次
临时分配及对应初始化、明文复制和临时擦除，压缩字符串池不受影响。
设备对照保持 32 个链接对象中的 31 个逐字节不变，只重编译 `qseg-runtime.o`，再按相同
选项重链接、封装和 strip。现有 O0/O2 生命周期设备测试通过；该夹具使用替代认证函数。
最终签名 APK 的 Java/Kotlin 差分及 15 个认证负例通过，raw VM 负例在 Kotlin VMP 入口
触达未压缩块，以 127 退出且无业务输出。20 轮新进程交错测量中，24 个资源冷 acquire
合计 P50 为 1.864 → 1.759 ms（约−5.6%），P95 为 2.265 → 2.263 ms；热 acquire
P50 为 107.568 → 108.762 ns，未改善。这不足以宣称稳定加速或业务启动收益。
该探针在存活 lease 下于计时外校验完整内容，排除加载/验签/索引初始化，不执行业务 VM，
也不测量 APK/Activity 启动、heap/PSS 或完整应用性能预算。
实现、测量方法与证据见 [字符串验证记录](STRINGS_VALIDATION.md)。没有提交、推送或发布。

## p34 / 0.1.15-dev 完整 APK 验签 SHA2 分派（2026-11-25，本机未发布）

Android arm64 的完整 APK 验签启用 vendor 已有的 HWCAP SHA2 分派，保留标量回退，
不使用 `CRYPTO_ONLY` 或全局 `-march`，不修改 vendor 源码、QSEG 认证或资源生命周期。
完整验签、证书绑定和每次 verified API 的文件身份复验保留，配置包含在构建缓存 fingerprint。
同一 14 份生成文件与证书、QSEG + 完整验签、20 轮新 ART 进程交错测量：首读 P50
33.454 → 18.933 ms，P95 34.623 → 19.273 ms；热读和 Java heap 数值接近。
这是单设备上一对独立混淆重建的固定产物，不是业务 APK 启动测量，本轮未正式 enforce
历史预算。两份最终签名 APK 的 Java/Kotlin 差分与各 14 个 QSEG 负例通过；主机签名矩阵
6 个方法/33 个用例、vendor 哈希校验通过；设备正常分派与强制标量回退也分别通过
6 个方法/33 个用例，零跳过。完整数据及回退验证见
[字符串验证记录](STRINGS_VALIDATION.md)。没有提交、推送或发布，未覆盖已安装 p31。

## p33 / 0.1.15-dev 首读注册消冗余（2026-11-25，本机未发布）

CSE 注册复用同次复验得到的映像结果，保留首次输入前后两次测量、每模块认证、RX 归属检查
和显式 checkpoint 的 fresh 复验；每模块首次加载测量由四次减为两次。
同一 287 字符串夹具、20 轮新 ART 进程交错测量：首读 P50 59.482 → 51.071 ms（−14.1%），
P95 107.703 → 92.295 ms（−14.3%）。单设备观测不构成商用保证，历史首读、冷读和热读 P95
预算仍未通过，测试 APK 大小不变。核心字符串 6 项、映像设备专项 21 项、scoped 设备 15 项
及已签名候选 APK 差分/6 个认证负例通过；细节见 [字符串验证记录](STRINGS_VALIDATION.md)。
没有覆盖已安装 p31 或修改 QDReaderHook 源码/产物，没有提交、推送或发布。

## p32 / 0.1.15-dev 字符串解码 helper 裁剪（2026-11-25，本机未发布）

hardened CSE 改为每编译单元一个共享 helper，独立记录的缓冲区、状态、调用位置及认证拒绝路径保留。
同一 QD app 重建 native 输入的 3286 个 helper 合并为一个，IR 减少 23.1%，native.o 减少 36.2%；
独立字符串夹具最终 SO 减少 17.1%。未重建 QDReaderHook 业务 APK，不能把对象体积变化当成业务包体结果。
核心全量 48 项通过，后续 ref 边界校验的定向字符串 6 项也通过，均零跳过。
20 轮 ART 基准 P50 小幅下降、P95 小幅升高；p31/p32 都超过历史首读、全量冷读和热读预算，
本轮不宣称稳定加速或预算通过。测试证据、分段负例修正及验收边界见
[字符串验证记录](STRINGS_VALIDATION.md)。已安装 p31 未被覆盖，没有提交、推送或发布。

## 0.1.15-dev 类型表与注册开销（2026-11-25，本机未发布）

类型表移除声明类自身及明确稳定的 `java.lang` 基础类型，空表不再生成 resolver。
其他类型保留 owner 内的 Class 字面量；没有合并跨 ClassLoader 类型表。
注册缓存区分注册中与已完成状态，热检查及类型/描述符缓存读取不再获取全运行时锁。
每方法 native bridge 和接口 bridge class 保留，按首次保护调用加载/注册，没有新增 owner 方法或字段。

以 HEAD `541ae711` 和当前 Transformer 处理同一份受控重建输入：从三个模块现有转换 JAR
保留依赖 classes，以模块/share 原始 Kotlin、javac classes 替换应用 classes，移除生成的运行时。
保护方法、模式、symbol、重检查标志及字符串数量逐条匹配当前构建和两次转换。
这是生成产物比较，未重建 QDReaderHook APK，未改动其已有产物。

| 模块 | 保护方法/bridge（不变） | 总方法数 | resolver / 类型项 | classes.jar bytes | 未压缩 class bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| app | 336 | 185048 → 185045 | 23 / 717 → 20 / 587 | 49567824 → 49565803 | 112806589 → 112802543 |
| fanqie | 61 | 161739 → 161737 | 11 / 252 → 9 / 197 | 44557339 → 44556438 | 102089708 → 102087966 |
| qqreader | 93 | 161703 → 161701 | 12 / 346 → 10 / 272 | 44530723 → 44529468 | 102038680 → 102036266 |

类数分别保持 23342、21007、20990；native 总方法数分别保持 474、199、233。
四份生成 C++ 合计分别减少 1078、701、862 bytes。三个模块都删除 `BaseXposedModule`
和共享 `BaseHook` 的 resolver，app 另删除 `MainHook$RewardVideoCallbacks$State` 的 resolver。
输入 SHA-256 与完整计数见 `work/dex2c-trim/metrics.json`；没有进行吞吐或延迟基准，不能据此给出加速百分比。

核心 48 项：46 执行通过、2 项 NDK 编译测试跳过；包含 host Clang CheckJNI 差分、并发首次调用、
静态/实例同步、无 resolver 类、私有类型及 desugar 类型字面量保留、注册失败重试、注册完成发布和无锁热检查。
插件 `validatePlugins` 通过。core-hardening 的 R8 Release 和最终 APK 验证通过，在线 ARM64/LSPosed
主进程与 worker 各 39 项通过；日志在 `work/dex2c-trim/sample/`。未验收生产 APK 或其他设备/ABI。

## p16 / 0.1.9（2026-10-21，本机候选）

CSE 标签恒时比较移到原生 primitive，open 的认证/解密控制和 derive 仍在 VM。
open 测试字节码 728 → 172 bytes；derive 保持 143 bytes。ARM64 SHA-256 按 HWCAP_SHA2
选硬件指令，保留软件回退；两条路径通过标准向量、长度/对齐/填充和大输入差分。
LLVM 21 私有解释器每次调用解析一次 TLS 地址，实时值读写和递归/重入保存恢复不变，
逐字节解码器接收缓存指针。黄金解码流 8d08b799e78b63e5 不变。
vm.h 由脚本重新生成，LLVM 20 只同步 CSE/SHA 头，未构建其工具链。

接入样例的初始化回调标记与 DexKit 扫描测得升级首次约 982 ms，缓存命中约
522–552 ms，独立缓存未命中约 973–993 ms。样本小于 1 秒，500 ms 未达到；不含
通用框架注入和模块构造，不代表完整注入开销。兼容层主 SO 从实测基线
4,524,496 降至 4,329,560 bytes；兼容层 695,672 → 590,552。

最终编译器通过 core/插件、ART/CheckJNI、错签名/篡改、调用帧、8 线程/递归/重入/global/TLS、
post、CSE 差分与 O0/O2/Oz/full/thin LTO、冷暖复验攻击、兼容层及接入样例构建和单测。
所有 SO 的 ZIP/ELF 16 KiB 静态对齐、签名与来源检查通过；无 16 KiB 或 API 26 真机验收。
APK-only 缺口未修复：SO + 公开证书仍可认证恢复所有 CSE 字符串。
编译器 SHA-256：35f45667ca475f2435e66c45a6bce5948c06aeb9205578754882483959556f40。

## p15 / 0.1.8（2026-10-21，本地验证，未远端发布）

LLVM 21 缓存每个 64 字节块的 schedule seed，并允许密码辅助算术先优化再执行 post。
黄金流摘要 `8d08b799e78b63e5` 不变。native 调用分发改用 switch，
只在选中后读取该调用的 frame 参数，保留 ABI、递归/重入、sret 与异常路径。
CSE 材料拼装移到原生 noinline helper，derive/open 仍是两个 VMP 入口；
这是缩小 VM 内低层操作范围的取舍，未改变密码格式或 APK-only 离线恢复边界。
生成头增加显式 CMake 对象依赖，避免本机 MSVC include 跟踪遗漏导致旧解释器残留。

三个接入模块在重存基线后对比：native 编译耗时上升约 3%–5%，主 SO 体积均有下降。
兼容层同步 CSE 头并重建，726,376 → 695,672 bytes。接入宿主的真实冷启动中位数
降低约 57.7%，未锁频或清磁盘缓存，升级后的首次启动仍明显更慢；该数字不能等同首屏耗时。

最终版本通过调用帧 O0/O2 真机差分、post、CSE 多输入/密码向量/并发/认证拒绝及 LTO 组合、
ART CheckJNI Java/Kotlin 三方差分、错误签名/篡改拒绝、插件校验与接入模块 Release 构建。
解码修改前序另通过 strict、opcode 裁剪、cast、memops、string-enc、ABI/build-system。
最终 APK 的签名、SO 回执/来源、ZIP/ELF 16 KB 静态对齐通过。
本机 build-script 直接测试受已有硬编码 NDK 路径影响；HEAD 脚本隔离副本 4 项通过。
具体日志在 `build/p15/`。
MT 检查最终包，IDA 数据库核对基线，未把基线反编译当作最终包结论。
LLVM 20 仅同步 CSE 头，未构建；没有进行 16 KB 真机或完整去虚拟化验收。

## p14 / 0.1.7（2026-10-21，本地验证，未远端发布）

LLVM 21 按每方法实际序列化的 opcode 裁剪解释器，保留每方法随机映射、payload 加密和非法 opcode 路径。
dex2c 对 raw/final IR 各建立一次索引并复用校验；生成 C++ 时删除基本指令的冗余异常边，
保留 JNI 引用复制 OOM、整数除零及 JNI 调用的异常处理。
同一份 p13 IR 的 hardened/post 校验分别从 9.860/23.751 秒降为 0.414/0.532 秒。

三个接入模块的最终 native 回执（p13 → p14）：业务 VMP 函数与 CSE VMP 入口数量不变，
单模块编译时间从 86/57/46 秒量级降至 25/16/16 秒量级，主 SO 体积减少 35%–46%。
完整构建从 4m16s 降为 2m36s；这是单次样本，随机混淆和调度会影响结果。
接入项目保留实时 BUILD_TIMESTAMP 和随机混淆，无修改构建仍会重跑，没有缓存命中。
兼容层 SO 从 1,423,416 降为 726,376 bytes，并修复 NDK 原地更新后 Ninja 复用旧对象的依赖问题。

core/插件检查、post/strict/opcode 裁剪回归、string-enc、四 ABI、CMake/ndk-build、
ART CheckJNI 三方差分、错签名/篡改拒绝、CSE 密码向量/并发/边界、调用帧、cast、memops 真机测试通过。
最终三个 APK 签名、SO 回执哈希、兼容层来源、ZIP/ELF 16 KiB 静态对齐检查通过。
构建和测试日志在 `build/p14/`。

LLVM 20 未改动，也未验证。未验收完整宿主启动及 16 KB 真机；p13 所述 SHA 内联 VM 语义问题
仍由原生 noinline 边界避开，公开材料可离线恢复 CSE 的边界不变。

## p13 / 0.1.6（2026-10-21，本地验证，未远端发布）

修复 post 跳转表文本输出的重复 SlotTracker 扫描：同一份样例 raw IR 的阶段耗时从
121.694 s 降为 11.880 s，`PrintModulePass` 从 108.448 s 降为 0.574 s。
文本 IR、字节码、自校验和最终 SO 验证均保留。

独立 CSE runtime 的密钥派生和认证解密入口加入 VMP、自校验及 post；标准密码原语保持原生边界。
修复多 VMP TU 链接时内部解释器辅助函数残留 COMDAT 的问题。
core 测试、Gradle 插件校验、LLVM 21 工具链/ABI/build-system/string-enc 回归、
真机 CSE 密码向量、native/VMP 差分、并发、篡改拒绝和 VMP call frame 验证通过。
三个接入模块实际 Release 构建通过；首次整轮 native 耗时分别为 87.733 / 52.236 / 43.136 s，
均包含新增两个 CSE VMP 入口。

设备样本首次惰性解密约 7 ms/字符串，缓存访问为纳秒级。内联 SHA 的某种 VM 翻译组合
仍存在已知语义问题，通过原生 noinline 边界避免，并保留差分回归。
公开证书方案的 APK 离线恢复边界不变。未验收真实宿主启动和 16 KB 页大小真机，
LLVM 20 仅同步源码，未构建验证。

## p12 离线指令映射候选（本地验证，NDK 未发布）

LLVM 21 增加与 payload key 独立的每方法指令映射，保持离线运行。MT / IDA 对照中，
旧恢复器从 9/9 成功变为 0/9；9 个入口密钥及 971 个块标签仍可恢复，不等于不可还原。
新编译的 55 方法 ART 差分、并发/重入、调用帧、工具链回归及受保护样例入口通过。
候选 SO 比 9 方法基线增加 15,848 bytes。使用本地 0.1.4 staging；完整证据、
摘要和边界见 [p12 离线加固记录](../docs/vmp-offline-p12.md)。

0.1.4 发布前另修复 Windows 指令映射的时间戳随机种子问题，并用最终 Clang 重新验证：
13 项 Gradle 测试无失败/跳过，55 方法 ART 三方差分及签名/篡改拒绝、Android R8/缓存回归通过。
五个 Maven 坐标共 85 个 staging 文件及校验和通过；此插件不包含 p12 Clang。

## 0.1.3 / p11 原生二次混淆与去虚拟化复验

- 原问题确认：0.1.2 在 VMP 后仅执行 `-Oz`；FLA 排除解释器，导致 `.s0` 没有二次混淆。
  p11 新增 `-irobf-vmp-post`，优化后展开 switch，再对入口、VM 和 `.s0` 辅助函数使用间接跳转。
  跳转目标使用加密的函数内相对偏移表，避免通用页表的大量动态重定位；入口密钥、分发比较做 CIE。
- 编译器逐函数验证 CFG 并写 `ndkp.vmp.post`，插件复核实际分支和 receipt；缺失能力、残留 switch/
  条件 br、重复处理等情况失败退出。字节码必须前后一致；交付对象从同份验证 IR 关闭后续 IR pass 生成。
- 12 项核心、插件校验、post/strict 回归、25 项 overlay、字符串加密、四种 ABI 和 CMake/ndk-build 通过。
  49 方法 ART CheckJNI 差分、错误证书/篡改拒绝、LibXposed 双进程/隔离加载器/重复注册通过。
  R8、Debug/buildTypes、缓存恢复、删除注解和已有 SO 共存通过。
- Maven 0.1.3 的 85 个版本文件逐字节核验通过。消费样例从远程仓库复建完成相同核验，
  受保护 SO 相对 0.1.2 增加 196,520 bytes，其余 SO 逐字节不变。
  初次通用跳转表方案为 1,085,304 bytes，相对偏移表减少了此项膨胀。大小随随机化略有变化。
- MT 和 IDA 核验最终 stripped SO；逐函数地址用同次 linked.so 辅助定位。四个 VM 的机器码无直接
  条件跳转。真机两次设置打开返回正常，APK 摘要和四个 SO 执行映射一致。最终 native 编译日志为
  8.872 秒，非稳定性能基准；设备为 API 37 / 4 KB，API 26 / 16 KB 真机仍未覆盖。
- **可恢复性边界**：0.1.2 从 APK 与 IDA 观察常量完整恢复 59,295 字节、349 块、2,319 条 VM 指令。
  从恢复结果生成直接 LLVM CFG，以旧 IR 仅作为 JNI/分发链接环境构建审计 APK，真机设置链路通过；
  此链接验证属于白盒验证，不是独立 APK-only 重链接器。
  0.1.3 远程复建产物从 APK 和 IDA 入口表达式同样完整恢复全部字节码（入口定位用构建符号辅助），
  167 条 CSE 记录仍可通过 APK 公开材料恢复并认证。二次混淆已生效，不构成不可去虚拟化的结论。

最终样例 APK SHA-256：`bf1cc76040ee4325999cea67a22645334967581339878fe60b0f8b0f19c3c18d`。
最终样例 SO SHA-256：`de840d289bd58721371adbcb812e819e4aa8c77eedca9b8871dd00efb72d9e6d`。

## 0.1.2 DEX 特征修正与 MT / IDA 验证

- 桥接、lambda 工厂、接口辅助类、运行时类和 SO 使用稳定短名，删除转换后 class 的选择注解。
- 类型解析改为数字索引，精确类型名称放入一段 native CSE 加密数据；保留 Class 字面量以适配 LSPosed 类型重命名。
- 只导出 JNI_OnLoad，它仅注册运行时入口；业务类仍按实际 Class 懒注册。
- 核心 11 测试无跳过；49 个 Java/Kotlin 方法通过 ART CheckJNI 原 DEX / 普通 JNI / VMP JNI 差分，含类名哈希碰撞用例。
- 错证书退出 127，篡改 VM 退出 137；Debug/R8/依赖回调/native 共存/缓存恢复/注解删除/buildTypes/缺证书拒绝通过。
- 消费样例从远程 Maven 0.1.2 构建并安装，单测与构建回归通过，设置入口两次打开返回和同进程热重载通过。
- MT 最终 DEX/ZIP 的旧前缀搜索 0 命中；受保护类型方法从 194 条指令/32 字符串引用缩为 69/0。
- IDA MCP 对最终 stripped SO 核对四个 432–452 bytes 入口分别调用独立 VM 与字节码自校验；证书及校验值参与 VM key。
  地址使用同次 linked.so 符号辅助定位；不能把自动分析的函数合并、unflatten 错误或基本块数量当成强度评分。
- 最终 SO 525,696 bytes，样例 APK 6,863,849 bytes；相较 0.1.1，DEX 减少 1,760 bytes，SO 增加 22,096 bytes。
  保留每方法独立 VM；随机化使重复编译尺寸存在波动。原有其他三个 SO 逐字节不变。
- Maven 五坐标 85 个版本文件匿名逐字节核验，metadata 保留三个版本；最终安装 APK 和四个 SO 执行映射核对通过。

APK SHA-256：`0069cc39fe37437b507bf116c2f570d2c7d7467d6fe11b02bb116efbbf0a5e78`。
SO SHA-256：`4e17a2e594d7aa521fcd9a2718e65c14bbb26caab7b0886af0505573f4680521`。

强度边界：159 项生成字符串静态明文检查通过，但只使用 APK 的公开证书和 SO 派生材料，
即可离线解密并认证 167 条 CSE 记录（基线 161 条）。CSE 不提供离线密钥保密；换签名/篡改负测
不代表主动分析者无法重新派生或封装。JNI 声明、签名、Class 字面量、NDKPCSE 标记仍可见。
未做完整去虚拟化、内存 dump、API 26 或 16 KB 真机验收；本次不改编译器，仍为 p10。

## 0.1.1 保护补齐与体积验收

本次只修改 dex2c 编译/校验链路，复用 p10 现有 pass 和运行时，未变更编译器 overlay 或解释器。

- 业务 strict VMP + hardened CSE + 证书绑定 + 加载/入口字节码自校验；注册边界 FLA，JNI 辅助代码 CSE。
- `protected.raw.ll` 虚拟化后以 `-Oz` 优化，复核所有 receipt、密钥折入和 bytecode，使用最终 IR 关闭进一步 LLVM pass 生成对象；最终 SO 逐方法核对 bytecode。
- 保留每方法独立随机化解释器；sections/GC、限制导出、移除 `.comment`，link → seal → strip → verify。
- 插件携带同源运行时和 Python 封装脚本，仅要求调用方提供公开签名证书；证书/Python 可执行文件纳入 Gradle 输入。
- 核心 10 测试（未跳过）、插件校验通过；48 个 Java/Kotlin 选中方法在 ART/CheckJNI 下与原 DEX/普通 JNI 差分一致；错误签名退出 127，篡改 VM 字节码退出 137，未执行业务。
- CSE 封装 14 测试、证书读取 66 项所有权/解析及 runtime mix 检查通过。
- 独立 Gradle 样例通过 Debug、R8、依赖回调、现有 SO 共存、16 KB 对齐、缓存恢复、注解删除、buildTypes 和缺少证书拒绝；失败任务不留可打包的旧 SO。
- Maven 五个坐标的 85 个版本文件匿名逐字节验证，元数据保留 0.1.0 并指向 0.1.1。

消费样例通过远程 Maven 0.1.1 复建（没有 includeBuild 或 staging 覆盖）并实际安装：

| 指标 | 结果 |
| --- | --- |
| 选中方法/回调 | 4 个；最终 DEX 均只保留 native 包装 |
| 受保护 SO | 999,384 → 503,600 bytes，减少 49.61% |
| APK 体积 | 减少 524,288 bytes |
| 字符串检查 | 147 个生成业务/JNI 字符串，基线全部明文可见，新 SO 均未检出 |
| ELF 导出 | 仅注册 JNI 入口，`.comment` 已移除 |
| 签名/对齐 | 证书与最终 signer 一致，CSE seal 验证通过，ELF/ZIP 16 KB 对齐 |
| 其他 native 库 | 兼容层、DexKit、MMKV 与旧包逐字节相同 |
| 主机回归 | 单元测试与 Python 构建测试通过 |
| 真机 | 两次进入/返回模块设置，同进程热重载后新建入口正常，无 JNI/加载/崩溃错误 |
| 安装核验 | APK 摘要一致，通过 APK/ELF 文件偏移核对四个 SO 的执行映射 |
| 本次编译耗时 | native 阶段 7.631 秒；含依赖刷新的 Maven 复建 1 分 56 秒，非严格性能基准 |

样例 APK SHA-256：`31eace850b1862a24bc7d15659ecf7f7947c69d1c5c2f93b8d390a87bca7004b`。
SO SHA-256：`90ca07c07d8ff5d915231d481549bc0a0fdbe831edac73bded72aefc7bc6e4c3`。
原始证据在 `dex2c/build/`、`work/dex2c-hardening-gradle/`。

可读 C++ 只留在构建目录；JNI 交互、标准库诊断以及运行时解密后的明文仍可观察。
证书/篡改失败会终止所在进程。未测全部宿主业务、API 26/16 KB 真机或 Linux CI。

## 已实现

- 独立 Gradle 构建：annotations、runtime、core、gradle-plugin，附 Gradle 9.8.1 wrapper、Kotlin 测试和 LibXposed 102 三模块样例。
- 方法/类级 `io.github.xihan123.dex2c.annotation.dex2c`，Release 默认转换，`buildTypes` 可配置；自动选择编译器生成的回调及状态机，报告结构性排除和选择来源。
- ASM → JNI/C++，保留原方法薄包装、同步语义、签名和 Kotlin metadata；接口默认方法使用同包桥接类。显式 Java 异常边、对象/数组、基本数值转换、同步和重入已在差分样例中验证。
- AGP 公共 ScopedArtifact.CLASSES（ALL）处理应用和依赖，生成 jniLibs 和 R8 规则；按实际 Class 注册，并适配 LSPosed API 类型在运行时重命名。
- LLVM 21 `-irobf-vmp-strict`、保护 receipt，逐方法检查输出 class JAR、IR 字节码和解释器入口；从同一份已验证 IR 生成交付对象。patchset 为 p10。
- 保护报告记录方法、桥接、回调关联、排除原因、IR/object/SO SHA-256 和包体大小。转换和 native 任务支持增量及缓存恢复，删除注解不残留保护 SO。
- CI 已增加插件检查和 LLVM 21 strict/cast、Windows JNI/VMP 编译门槛；工作流通过 actionlint。

## 环境

Windows / JDK 21 / Gradle 9.8.1 / AGP 9.4.1 / Kotlin 2.4.20 / NDK 30.0.16248370 / LLVM 21。

设备：OnePlus 7（GM1901），ARM64，Android API 37，4 KB 页面，LSPosed 2.2.1（7927），LibXposed API 102。

重建的 Clang 位于本仓库 `build/bin/clang.exe`。当前 NDK 安装内仍是旧 Clang，接入时应配置 `dex2c.clangExecutable` 指向上述文件，或先安装包含 p10 的工具链；旧版会被插件能力校验拒绝。

## 已通过的验证

| 检查 | 结果 |
| --- | --- |
| 核心测试 | 8/8 通过，0 跳过；包含 Java/Kotlin JNI 差分、回调选择、inline 拒绝、保护 receipt |
| ART 三方差分 | 原 DEX、普通 JNI、VMP JNI 的 Java/Kotlin 输出一致；48 个方法获 VMP receipt；CheckJNI 无警告 |
| JVM 语义样例 | 溢出/移位/负数转换、float/double、除零、数组及字段修改、异常/finally/身份、String 构造与 intern、同步、多线程、递归、回调重入 |
| 选择样例 | 方法与类注解、重载、接口默认方法、Kotlin object、捕获 lambda、匿名回调、Continuation/state machine |
| VMP strict | 成功 receipt、兼容跳过、无开关不变换、未启用 VMP 拒绝、EH 拒绝、不存在的函数拒绝、i24/i128 不支持类型拒绝 |
| Cast 回归 | 13 种整数/浮点/i1 转换，plain/VMP ARM64 真机均通过 |
| Xposed | 主进程及 worker 均返回 calculate=37、exception=-99；各进程独立宿主加载器通过；重复注册未叠加；既有 native 返回 102 |
| APK | 最终 DEX 的所有选中方法仅有注册、native 调用及 D8 同步包装；桥接均 native，无原算法体 |
| Gradle | Debug 原实现；Release/R8；依赖回调；CMake native 共存；UP-TO-DATE；native FROM-CACHE 且 SO 哈希一致；删注解移除 SO；buildTypes 切换到 Debug 生效 |
| 页面 | 保护 SO 的 ELF LOAD 段及 APK 内未压缩 SO 均满足 16 KB 对齐；4 KB 真机加载运行通过 |
| 既有 VMP | roundtrip 并发/递归/重入/global/TLS；call_frames 的 O0/O2 plain/VMP/selfcheck；memory_ops O0/O2 真机差分 |
| 工具链回归 | 字符串加密 O0/O2/Oz；arm64/arm/x86/x86_64 ABI 编链；CMake 与 ndk-build |
| 构建基础 | overlay 25 项、bitcode generator 3 项、build-system runner；LLVM 21 基线 registration.patch apply --check；插件 validatePlugins；Python 语法及 git diff --check |

真机验证期间发现并修复了 ART String 构造、VMP cast 编号映射/符号扩展，以及 LSPosed API 类型重命名造成的 JNI 注册失败。最终测试包含这些回归。

## 测量

同一台设备上的一次 ART/CheckJNI 运行，包含 ADB 和进程启动时间，不作为纯方法微基准：

| 样例 | 原 DEX | 普通 JNI | VMP JNI |
| --- | ---: | ---: | ---: |
| Java 综合语义（含 12,000 次字符串构造循环） | 1.152 s | 1.483 s | 12.328 s |
| Kotlin 回调/协程 | 1.155 s | 1.157 s | 1.178 s |

VMP 对长循环的开销明显，应按业务基准选择保护范围。

样例 Release APK：1,241,786 bytes；相同配置删除注解后：39,236 bytes，增量 1,202,550 bytes。保护 SO 为 1,189,664 bytes。Debug 包启用不同的 R8 配置，不用它计算保护开销。

独立样例副本在依赖缓存已热时：首次构建 11.125 s、增量 2.202 s、清理后缓存恢复 2.419 s。缓存恢复的 SO 哈希与原构建一致。数字受本机负载和缓存影响。

## 证据与复跑

### Maven 0.1.0 发布（2026-10-19）

- 发布配置已去除 gradle-plugin 的重复 publication，排除 kotlin-fixtures；四个库及 plugin marker 共五个坐标，包含八个二进制/源码 JAR、POM 和 Gradle metadata。
- `check :gradle-plugin:validatePlugins publishAllPublicationsToStagingRepository` 通过，核心测试 8/8、0 跳过。核对了 POM 依赖、plugin marker、JDK 8/21 目标、JNI 资源和许可文件。
- 独立 Android 消费项目分别从本地 Maven staging 和远程仓库解析 dex2c，无 includeBuild；Debug、R8 Release 均构建成功，Release 的一个方法通过 VMP 校验并打包 SO。远程消费验证先 clean 并禁用 build cache，日志记录了五个坐标的实际下载。
- 远程目标为 `https://mirrors.xihan.website/repository/maven-releases/`；发布前五个坐标的 0.1.0 产物均不存在。
- 远程发布成功：五个坐标全部通过 Gradle Maven 发布；匿名下载 110 个文件，17 个版本产物及其校验文件与本地 staging 逐字节一致。SHA-256/SHA-512/SHA-1/MD5 和 Maven 版本 metadata 均核验通过。未覆盖已有 Release。
- 本地发布副本：`dex2c/build/maven-staging`；报告：`work/dex2c-maven-release.json`；日志：`work/dex2c-maven-staging.log`、`work/dex2c-maven-consumer-staging.log`、`work/dex2c-maven-publish.log`、`work/dex2c-maven-consumer-remote.log`。

接入及完整命令见 [README.md](README.md)。关键证据（仓库内构建目录）：

- `dex2c/core/build/device-fixtures/device-results.json`：ART 三方输出与耗时。
- `dex2c/core/build/device-fixtures/native/protection.json`：48 个方法及 IR/object/SO 哈希。
- `work/dex2c-xposed-results.json`：最新样例进程主/worker 与独立加载器日志。
- `work/dex2c-build-acceptance/results.json`：构建、缓存、注解删除、buildTypes 和大小数据。
- `work/dex2c-*.log`：各工具链、主机、Gradle 和设备测试日志。

## 明确边界

- 尚未在 16 KB 页面设备和 API 26 设备运行；已验证实机为 API 37 / 4 KB。16 KB 仅完成静态对齐检查。
- 远程 GitHub CI 尚未触发。dex2c 验收范围为 Windows / LLVM 21 / ARM64，Linux、LLVM 20 或其他 Android ABI 未验证。
- 验证使用独立可控宿主和 LibXposed 模块，未替换或验证某个生产宿主 APK 的全部业务。
- 动态字符串反射目标需应用维护自己的 R8 规则。构造器、初始化代码、类结构、类型解析表和 JNI 交互仍可见；仅选中的实现进入 VMP。
- dex2c 插件 0.1.0 已发布到 Maven；p10 NDK 尚未发布。本地开发 Clang 与样例 APK 已生成。
