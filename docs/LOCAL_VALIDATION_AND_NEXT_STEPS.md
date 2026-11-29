# 完整本地回归与后续优化快照

> 历史实验快照（旧批次 p36，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-25（Asia/Shanghai）。本轮对当前 p36 候选做扩展本地回归，未增加生产实现，未提交、推送、发布或覆盖已安装 NDK。测试编排、边界夹具及完整日志位于 `work/p36-full-validation/`；`work/` 不随 Git 提供。原 p36 冻结证据仍位于 `work/dex2c-mutf8/`。

**结论：本轮最终执行的矩阵均通过，未发现需要修改 p36 生产代码的缺陷。** 初始环境、执行顺序和探针适配失败均保留，纠正后在独立输出中重跑；不能把初始失败改记为通过。结论限于下述工具链、样例与设备，不等同于所有平台验证完成，也不构成“已达到顶级商业壳”的证据。

## 基线与环境

- Git HEAD：`541ae7112015b6d1eeb397291e9082ceb97216dd`，保留已有 p32–p36 未提交修改。
- 候选 NDK：`work/dex2c-strings-trim/candidate-ndk`，LLVM 21，Windows x86_64。
- 候选 Clang SHA256：`c1514a78a577acade6773a0ddbc695b63bd3d86e92f4257d7e5d0481fdab4be8`。
- 原 p36 manifest SHA256：`855ea71f2cfaa5102e44f877d1457b9aec870494aff60db4e005a613e257104d`。该 manifest 的 11 个源文件保持原冻结字节；本报告另建，不改写原 manifest。
- JDK 21、Python 3.14、Android SDK build-tools 37.0.0、显式 Git Bash。
- 设备：GM1901 / OnePlus 7，报告 API 37、AArch64、4096 字节页。设备 fingerprint 仍显示 Android 12，两个字段均保留于设备证据，不据此外推标准 API 37 系统兼容性。

## 实际结果

| 范围 | 本轮结果 | 证据与含义 |
|---|---|---|
| Gradle 全量 `check` 与 `validatePlugins` | 58 tests，0 failure/error/skip；20 tasks 重新执行 | `gradle-summary.json`、JUnit XML；指定候选 hostCompiler/NDK |
| Python 单元测试 | 440 次普通执行 + QSEG `-O` 重跑 236 次，共 676 次，最终 0 failure/error/skip | `python-final-summary.json`；676 不是 676 个不同测试 |
| 工具链主机集成 | 15 组通过 | `host-matrix.json`；字符串/生命周期/常量/证书往返、包布局、4 ABI 编链、CMake/ndk-build、字符串隐藏、去指纹、自校验、VMP strict/post/opcode diversity |
| CSE/VMP 核心设备回归 | 11 组通过 | `device-matrix.json`；真实 crypto native/VMP、O0/O2/Oz、full/Thin LTO、seal/strip、冷/热篡改、描述符、零池/跨 DSO、并发构造器、VMP 递归/TLS/回调/调用帧/异常/内存操作/转换/融合 |
| 普通与 QSEG p36 字符串 APK | 8 次正向运行、22 次篡改拒绝通过 | `normal-p36-fixed/device-results.json`、`qseg-p36-fixed/device-results.json`；Java/Kotlin、CheckJNI、完整 APK 验签、MUTF8/UTF16/intern/并发 |
| 显式完整性复验 APK | 2 次正向运行、15 次拒绝通过；最终 APK 静态测试 22/22、0 skip | `qseg-integrity-p36/`、`integrity-host-after-package.log`；真实 initialize/commit/JNI_OnLoad 与三份 IR 回执 |
| scoped CSE 完整回归 | 22 cases 通过 | `scoped-full/results.json`；O0/O2、递归/并发、只读故障、擦尾、整段擦除/解除映射、观察器故障注入、签名包名/证书绑定 |
| scoped 新边界 | 30 cases 通过 | `scoped-boundaries/`；零载荷、4080 字节载荷/4096 字节记录、4095 字节载荷/8192 字节记录；各 O0/O2，真实认证、两个 crypto VM、自校验及 post |
| APK 密码签名矩阵 | 同一组 33 场景在主机、设备 SHA2、设备强制 scalar 三条路径通过 | `verify-host-corrected/`、`verify-sha2/`、`verify-scalar/`；各 6 methods、9 合法 + 24 拒绝、0 skip；不是 99 个不同场景 |
| APK 证书提取与来源 | native parser 通过；来源/重入/split/替换 15 cases 通过 | `apkcert-device.log`、`verify-origin/results.json`；证书提取不冒充密码签名认证；来源测试使用一次性设备目录 |
| 应用/模块 Gradle 集成 | dex2c 7 阶段、strings 12 阶段通过 | `consumer-matrix.json`、两个 consumer 的 `results.json`；Debug/R8、插件顺序、缓存恢复、零选中、移除注解、依赖回调、SO 共存、16 KiB ELF/APK 对齐、缺证书拒绝；本项是主机构建 |
| QSEG 生命周期隔离测试 | O0/O2 两轮通过 | `qseg-lifetime/results.json`；使用生产缓存实现与认证桩，仅证明生命周期/失败回收合同 |
| 大容量 QSEG 完整 APK | 2 次正向运行、15 次拒绝通过 | `qseg-large-calibrated-p36/device-results.json`；当前 runtime 新构建及真实签名/认证 |
| 大容量真实 lease/cache | 正向读与只读写故障检查通过 | `qseg-large-cache_probe/results.json`；89655 字节目标跨 64 KiB 块，其他映射 1175552 字节，超过 1 MiB idle budget；8 线程首次获取、旧映射消失与重载摘要正确 |
| 真实 QSEG copy | 1 正向 + 8 参数拒绝通过 | `qseg-copy-corrected/results.json`；6 切片、8 并发、独立缓冲/canary、零长度/奇偏移、回收后调用方副本保持正确、15 个调用方缓冲擦除读回 |

普通/QSEG 字符串 APK 的 final-APK 静态套件分别运行 22 项，其中跳过 6/2 项：两边各缺少 2 项专用 integrity fixture，普通版另有 4 项 QSEG 不适用。之后使用新建的 QSEG integrity fixture 完整执行 22/22，补上实际缺口；保留前两份真实 skip 记录。不能将所有 suite 笼统写为零 skip。

scoped 边界的 30 cases 包含 6 正向、12 tag/guard 拒绝、12 观察器故障注入。4080 是记录容量减去 16 字节头后的最大有效长度；4095 载荷本身未跨页，跨页的是 4097 字节零尾部。认证前填充非零 `0xA7` padding，检查 RO 发布前尾部全零及释放时整个映射擦除。

scoped 签名夹具验证真实包名/证书输入，但 `apkVerifyMacro=false`；完整 APK 内容认证由其他四组 APK 验证。cache/copy 探针直接调用最终认证 SO 的生产 ABI，未执行 Java wrapper，也没有直接观察被解除映射的源页擦除。copy 的明确擦除读回是调用方自己的缓冲；不能外推到 Java String/intern 副本。

## 保留的失败与修正

1. Python overlay/VMP 首轮选择了 Windows 系统 WSL `bash.exe`，其 UTF16LE stderr 与 Python 的 UTF-8/GBK 解码不匹配。显式 Git Bash 后重跑受影响套件通过；保留原始流、runner 快照及 `bash-selection-proof/`。
2. 主线程首次给签名 CLI 的 `--java` 传了 java.exe，而该 CLI 要 JDK home。前置身份验证拒绝，执行 0 cases；`verify-host-corrected/` 为正确参数的独立重跑。
3. integrity 首次在签名 APK 尚未生成前运行 final-APK CLI，失败原因是 `protected.apk` 不存在。随后 device runner 完成 D8/打包/签名与设备检查，再后置运行 host CLI，22/22 通过。
4. 默认大样例 256 rounds 的 VM 仅 30263 字节，未满足跨块/压力门槛。新 768 rounds 样例达到门槛；旧样例不计为压力通过。
5. 旧 copy probe 固定历史随机 ID、203 字节池和直接 copy IR，当前产物为随机新 ID、60 字节池和 shared helper。work 适配器绑定真实认证资源/精确 SSA 转发；首轮仍遗漏 C++ 的 203 断言，设备返回 134，后续负例未执行。修正 work C++ 的唯一长度断言后，在新目录完整重跑 9 cases 通过。原 tests/production 未改。最终适配配置 SHA256：`be52ce689faa21ee32c1311d79c95b0b979746ca96581697ace265d0d1800bf7`。

上述不是生产代码修复，也不能据此宣称原 copy CLI 已直接兼容 p36。今后重复运行应使用本轮冻结适配器或正式修复其历史 fixture 耦合。

## 最终保全与证据索引

`work/p36-full-validation/preservation-final.json` 记录收尾哈希核对：原 p36 manifest、其 11 个冻结文件、候选 Clang、已安装 p31 Clang 和原 QD APK 共 15 项均匹配。p35 基线与 p36 覆盖项组成的 246 文件集合也全部匹配；原 11 文件 `final-source.diff` 哈希保持一致。该差分仅表示 p35→p36，不能与包含此前修改的整份 Git diff 比较。

QD 工作区当前有 19 条状态记录，旧 p36 manifest 记载 17 条且没有相应逐文件快照；本轮保留其现状，只确认原 QD APK 字节未变，不据此断言整个 QD 源码工作区逐字节未变。本仓库保留原有 29 个 tracked 修改及未跟踪的 `RuntimeRegistrationTest.java`，本轮新增本报告和 `work/` 下证据。

`work/p36-full-validation/final-validation-summary.json` 汇总最终运行、保留的初始失败、跳过项和关键证据哈希。Astra 已独立核对上述设备结果、编译输入与产物回执，并复核本报告的统计口径、覆盖边界和优化依据；报告审查只要求收敛首轮 WSL 失败的措辞，已修正。

## 下一步核心优化顺序

以下是历史批次 p36 时的计划快照。BSS、流式 Poly1305、JNI 尾部合并及部分 SHA 状态清理已在
后续实验中实现，并一同纳入 p32 候选；对应报告及剩余验收见 [候选索引](P32_CANDIDATE.md)。
下文对“当前”代码的描述仅指该快照，不用于断言现行源码仍未实现这些项。

### 1. 零初始化解码缓冲进入真正 BSS：优先减少文件体积

源码明确给生成的零初始化 `DecGV`/`DecStatus` 设置 `.AProtect.data`，之后去指纹改为 `.s1`。显式 section 使 LLVM 不再自然选择 BSS。p36 三个 QD 对象仍有 **159344 字节解码容量位于 PROGBITS**，这是可调查的文件成本；原对象 NOBITS 合计只有 252 字节。

最小范围是只对这些生成的零对象省略显式 section，保留独立地址、private/mutable/noobf、对齐和 once 语义。不能全局修改 `.AProtect.data`/`.s1`，其中还有非零 VM 字节码与其他状态；也不能合并不同字符串的可写缓冲。仅改名为 `.AProtect.bss` 再去指纹不保证成为 `SHT_NOBITS`。

验收以真实 ELF `SHT_NOBITS`、`PT_LOAD p_filesz/p_memsz`、重定位、GC、最终 SO/APK 净差为准。布局改变后必须重新链接、封装与签名，并复跑普通/QSEG、并发 once、O0/O2/LTO/strip/篡改。159344 不是承诺的最终缩包数；虚拟容量、PSS 和解密后明文生命周期不会因此自动下降。

### 2. AEAD 认证改为分段 Poly1305 输入：减少分配和复制

`runtime/cse_crypto.h::auth` 当前拼接完整 `AAD + padding + ciphertext + padding + lengths` vector，随后再次扫描并擦除。先只移除这份 MAC vector，保持 Poly1305 limb 算术、wire 格式、tag 比较及“认证通过才解密”的顺序；不同时改 HMAC/SHA/HKDF，不增加派生 key 缓存。

- 普通 CSE AAD 为 40 字节；16 字节对齐记录每次临时 MAC 请求为 `capacity + 64`。
- QSEG 目录 AAD 为 32 字节；目录密文已对齐，每次请求为 `directoryBytes + 48`。
- QSEG chunk AAD 为 64 字节；请求为 `roundUp16(storedBytes) + 80`，65536 字节未压缩块对应 **65616 字节**。压缩块必须按 stored 长度计算。

验收使用 RFC 8439 与独立 Python 差分，覆盖 AAD/data 的 0/1/15/16/17 字节与大块边界、每个 tag 字节篡改后密文保持原值，以及真实 VMP/scoped/QSEG。分段边界的零填充与 Poly1305 追加 1 位置不能按多个独立短消息处理。比较分配次数、峰值临时字节、冷启动与热调用耗时和最终 text；不预报性能百分比，也不声称所有临时副本已清除。

### 3. 保持按需路径的 JNI 创建尾部合并：继续削减生成代码

当前三个 QD 对象的字符串 JNI 分派函数 text 分别 69872、19732、19396 字节，合计 **109000 字节**，约占这三个对象总 text 的 16.5%。每个 case 重复 NewStringUTF/NewString 创建尾部。该数字是成本基数，不是能全部删除的空间。

不能直接在 Java 生成器用 pointer PHI/select/静态指针表合并：当前 CSE 在 PHI 所在块前插入各 incoming record 的 decoder，可能变成提前解密多个字符串。优先研究在 CSE lowering 后、decoder 仍留在原 case 的 JNI 尾部汇合；若必须改 incoming-edge lowering，需要正确处理 critical edge、dominance、EH 和重复 incoming，属于编译器改动。

准入条件是实际 IR 与冷态计数证明每条路径只解密被选中的记录，完整保留 Unicode/MUTF8、空串/NUL、intern、并发和异常语义。比较 text、重定位、最终 APK 与冷调用，不能只看 C++ 行数减少。

### 4. 后续保护强度：缩短可证明不逃逸的明文与密钥临时状态生命周期

只对 Java 字符串创建后不再使用的 native 临时明文评估复制完成即擦除；通用 CSE 静态指针可能逃逸，不可统一擦除。保留 Java intern/缓存语义，避免按字符串新增 helper 或每次调用都 mmap。

对 Poly1305 标量及 SHA h/w 的 owned stack/spill 做实际候选汇编审计，补齐确有残留的局部擦除。现有 ChaCha、MAC、HMAC/HKDF 缓冲已有 wipe，避免重复实现。源码 wipe 不保证寄存器全部清零。

函数保护继续保留每方法 VM 专用化、自校验和布局差异；先调查最终产物中实际不可达 handler/冗余分派，再考虑剪裁。没有证据前不加入新的后端框架、不共享解释器，也不把减少认证次数或持久 key 缓存作为优化手段。

## 尚未覆盖的范围

本轮未重建完整 LLVM 分发包或运行远端 CI；Linux/LLVM 20、其他 ABI 的运行语义、标准 API 26/29 真机、物理 16 KiB 页设备、完整 QDReadHook 业务启动与长期负载尚未扩展验证。4 ABI 编链和 16 KiB 文件对齐不能替代对应设备执行。

没有新的受控 p35/p36 性能对照或 PSS 测量；测试日志中的单次耗时不能作为优化收益。此前 p36 相同输入的 QD 三对象 `native.o` 合计减少 273152 字节（5.46%）仍是历史固定输入测量，本轮未重新量化完整 QD APK。

同进程任意写、修改检查器、检查与使用之间的竞态和运行中明文获取仍不是上述通过结果所能排除的问题。对成熟顶级商业壳的差距应按实际字符串暴露窗口、每函数还原成本、最终产物体积及性能逐项测量；本轮先给出可执行、可量化的下一批核心实现方向。
