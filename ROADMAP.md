# 路线图

`[x]` 已完成，`[~]` 已实现但未完成端到端验证，`[ ]` 未开始。

LLVM 21 的多组 VM 指令融合、首批 handler/操作数布局变体，以及 M3 的 p26 退休控制帧、p27 持久解释器缓存、p28 堆内联常量三批回收已完成本地专项与样例验证。p29 QSEG 显式敏感 native 借用与 p30 scoped CSE region 首批也已通过独立签名 fixture 和旧路径回归；p30 的默认关闭独立样例 probe 已完成真实主/worker 验证。随后进入共享库完整性和 AArch64 机器码保护。当前改动与验收范围见 [p32 记录](./docs/P32_CANDIDATE.md)。

下面各阶段为历史记录，具体环境和验证范围见 [验证记录](./tests/VALIDATION.md)。

## 当前状态：p30 / M3 scoped CSE region

- [x] p30 为 LLVM 21 增加默认关闭的 `-irobf-cse-scoped` 与 `NDKP_CSE_SCOPED` 双重启用。原始 nounwind、直接不可变 byte/UTF-16 literal、普通返回的函数通过五字段 guard 与认证 RX region，每次调用独立认证并 RO 发布，普通返回前反序全页擦除、真实 munmap，lease 退休为 state2。未注解同 literal 保持静态 DecGV/once。局部指针存储/逃逸、非 inbounds GEP、对齐超过 4096、EH/非局部出口、业务 VMP/post 和 segmentedData 均拒绝；独立 crypto runtime 的两个 strict VMP 入口与真实 post 保持原链。详见 [生命周期与复现](./runtime/CSE_HARDENED.md#函数作用域明文p30llvm-21可选)。
- [x] p30 正式 `work/m3-cse-scoped-p30/scoped-fixture-3/` 已通过 O0/O2 native/bound 编链、24 个 IR 拒绝例、实际 C++ 65536 字节对齐拒绝例和两个 return block。OnePlus 7 / GM1901 / API37 / ARM64 / 4 KiB 的 22 个设备 case 全部符合预期，包括五个合法签名 APK、真实全页/RO/unmap 观察与四个遗漏清理的缺陷控制。冻结 p29 为 `81337e0c3d8b7707e2cc600751eb9900d4250a0c`；实际执行绑定 compiler-freeze-3 和 fixture-freeze-4，compiler-freeze-2 仅为 snapshot，失败目录 1/2 及原始日志保留。普通 CSE runtime、descriptor 和 recheck 回归通过。
- [x] p30 新增默认关闭的独立 `libcore_cse.so` probe，保留原算法、host 检查和 39 项断言。启用/恢复时 main/worker 各 39 PASS 且 probe 返回 0，禁用时均 inactive、无 probe；安装 APK hash 一致、scope 不变、末态 enabled。[样例回执](./dex2c/samples/core-hardening/README.md#p30-scoped-cse-probe) 与专项观察分开记录。清理保证仅覆盖 scoped 映射/lease；无新性能测量、物理 16 KiB/API26或29真机/Linux/完整业务覆盖声明，`NDKP_APK_VERIFY` 未启用。

- [x] p29 通过隐藏的 sensitive acquire/release 借用既有认证 QSEG 资源，使用独立只读映射。非零引用期间允许重入和并发，最后一次配对敏感释放立即擦除全部页取整字节并真实 munmap，不进入普通 1 MiB LRU；普通 get/pinned 无法延长该敏感映射的寿命，stats 仍只计普通缓存。该批生产只修改 QSEG runtime/header，编译器、CSE region、IR/回执协议及原样例算法和配置不变。OnePlus 7 / API37 / ARM64 / 4 KiB 的签名 native fixture 10 例全部通过，含原样/全页观察正例、拒写与配对/认证/ENOMEM/观察器控制；专项 host 12 项普通/`-O`、QSEG 全套 236 项、旧 lifetime O0/O2、未改样例主/worker 各 39 项及禁用/恢复通过。冻结 p28 基线为 `4715d680b1e4c1efd041ffd595828533be2263b0`，正式证据为 `work/m3-scoped-p29/sol/scoped-fixture-final/` 与 `sol/scoped-device/`，历史 [CI 44949515082](https://github.com/xihan123/A-LLVM/actions/runs/44949515082) 已成功。旧样例不执行新 API；清理保证只覆盖敏感映射，p29 未包含 CSE region scoped 接线、任意 native unwind、业务宿主及新性能评估。

- [x] p28 在 `store`、`insertvalue`、`extractvalue` 最后消费后、`free` 前，按原 `malloc` 长度用 volatile 字节循环擦除 owned 内联常量缓冲；borrowed `data_seg` 保持有效。专用 `noinline optnone` IR 的首 inline payload 以真实编译日志核验后，限定 XOR 成合法非零 VM 输入。O0/O2 真 post 的四个 pristine 和两个 observed 二进制均退出 0；观察分支各六行覆盖 17/24/31 字节与分配失败，释放前残留为 0、guard 完整、业务及后续 marker 正确。冻结 p27 两个负例均退出 60，完整 17/24/31 字节残留且输出仍正确。六个 pristine clone 的 12 个 owned 分配点完成原长度、消费→擦除→合并 free 静态核对，pristine/observed 两组对象到已执行二进制各匹配 31,346 条非重定位 ARM64 指令。这不表示 emitter 新增非零聚合支持，`malloc(0)` 仅静态核对。未改样例主/worker 各 39 项、禁用 inactive 和恢复通过。冻结 p27 对照为 `117ef36e16a13295ec8277ed9682f1f5de775364`，证据在 `work/m3-inline-wipe-p28/`，该批补丁集为 `p28`；无本批新增性能测量。
- [x] p27 在 native 分发前、正常/原生异常退出及失效点擦除 ChaCha、opcode 解码表和调试布局缓存；块替换保留有效 key/nonce，命中路径不变。最终六模式设备验证通过，含 O2 protected 的真实 post；冻结 p26 两个动态负例退出 50、残留位均为 102。未插观察器的 raw/post 保留 152 字节 ChaCha 和 48 字节其余缓存清理，真实对象到 APK 内库的代码绑定已核对。未改样例主/worker 各 39 项、禁用失败和恢复通过，22 个非 README 源文件未改。LLVM 21 融合 continuation 同时改为取真实标量 handler 的出口状态。证据在 `work/m3-cache-wipe-p27/`；冻结 p26 对照为 `baseline-manifest.json`，该批补丁集为 `p27`。
- [x] p26 在完整恢复调用者状态后，以 volatile 字节循环清零完整退休控制帧，包括 padding。真实 TLS 槽观察覆盖正常、原生异常、嵌套活跃帧与八线程；O0/O2 六种设备组合通过，含 O2 protected 的真实 post；p25 两个动态负例均退出 38。未改样例完成主/worker 各 39 项、禁用失败和恢复通过；真实对象到 APK 内恢复函数代码绑定已核对，22 个非 README 源文件未改。证据在 `work/m3-frame-wipe-p26/validation-report.json`。
- [x] 共用调用帧测试对实际 Clang 21 启用擦除观察、post 及其 O0 switch 结构断言；Clang 20 保留条件链分发器。实际 LLVM 20 默认六模式编链通过，TLS、无快照 malloc/free、入口复验与 callee 门禁保留；LLVM 20 未移植退休帧擦除。
- [x] p23 每函数最多四组整数融合、p24 dex2c 纯整数区段标量化保持生效。p25 在每组编译期独立选择原生运算或同宽 carry/borrow 循环，并选择 target 在前三个值之前或之后的布局；每组最多替换首个 add/sub，沿用系统随机源，无新增启用开关。
- [x] `tests/vmp/fusion.py --variant-coverage` 的 14 个候选和一个冻结 p24 基线全部通过 ARM64 设备参考差分；16 组覆盖 60 种有效 handler/布局组合。raw/post 的真实字段消费顺序和计算结构相同，专项总字节码均为 1585 字节；固定 64 位 add/xor 的四组合已从真实对象核到最终 SO 的原生运算或 carry 循环。
- [x] p25 的仓库内 [core-hardening 示例](./dex2c/samples/core-hardening/README.md) 两个未改 Java 方法各有四组融合，raw/post 各保留一个 carry/borrow 循环；字节码为 4158/1351 字节。同模块 native 为四组、一个循环、363 字节。真实对象、链接库和封装库的代码对应已核对，最终签名 APK 的两项关键方法静态检查通过。
- [x] p25 在 OnePlus 7 / API 37 / ARM64 / 4 KiB / LSPosed 2.2.1 API 102 上主/worker 各 39 项通过，禁用模块后两进程明确失败，恢复后再次通过；安装包哈希与冻结候选一致。证据在本地 `work/m2-variants-p25/validation-report.json`；样例算法、断言、配置及 22 个非 README 源文件未改。
- [x] 固定产物和冻结 driver 完成五轮交错复测，八项 checksum 一致；审查后新增两项高位可见向量，在原 15 份 SO 上追加语义复验全部通过。i64 H1/L0 的典型、64 轮 carry/borrow 输入中位数为 4.270/4.167/4.184 微秒，p24 为 3.203/3.211/3.224 微秒；同布局 H0 也有 4.136/4.144/4.075 微秒。整段 VM 粗计时未绑核或锁频，差异不能全部归于新增算法。
- [ ] 完整 QDReadHook 业务覆盖、发布预算与性能验收仍待单独完成。本轮保持每组最多一个 add/sub 变体，不扩大指令族；dex2c/native SO 相对 p24 为 267048→268056 / 31456→31544 字节，无整体体积或性能收益结论。

规划保留 p22 基线，p25 实现以 `b9c71b7` 的 p24 为冻结对照，p26 首批以 `3133e358` 的 p25 代码树为冻结对照，p27 以 `4e689504` 的 p26 为冻结对照，p28 以 `117ef36e` 的 p27 为冻结对照，p29 以 `4715d680` 的 p28 为冻结对照，p30 以 `81337e0c` 的 p29 为冻结对照。M1、M2 本批范围及 M3 退休控制帧、持久缓存、堆内联常量三批与 QSEG/CSE 敏感借用首批的本地验证已完成；局部 crypto 状态回收、共享库完整性和后端阶段仍待实施。

## 阶段 0 — 骨架

- [x] 仓库结构、`config/`（`channels.json` / `patchset.env`）
- [x] 版本发现 `discover_ndk.py`（分通道、按 Host 出构建矩阵、按 tag 出聚合发布矩阵、资产完整性去重）
- [x] 上游基线定位 `locate_llvm.py`（读 `clang_source_info.md` 的 Base revision，取不到即失败；不包含 Android 下游补丁）
- [x] 元数据 `make_release_meta.py`（`Ndkp.*` + build/patch JSON + `LICENSES/`）
- [x] 覆盖脚本 `apply_overlay.sh` / `overlay_ndk.sh`
- [x] 工作流 `discover.yml` / `build.yml` / `patch-check.yml`
- [x] 测试 `tests/package-layout`、`tests/abi-smoke`、`tests/string-enc`、`tests/build-system-smoke`、`tests/discover`
- [x] 用户注解宏 `include/ndkp.h`（`NDKP_STR_ENCRYPT` / `NDKP_FLATTEN` / `NDKP_VMP`）

## 阶段 1a — 无修改重打包

- [x] `mode=repack`：下载官方 NDK、写元数据、打包、发不可变 Release
- [x] 包结构与追溯元数据测试接入 `build.yml`
- [x] 多 Host artifact 聚合后生成单一 `SHA256SUMS` 并发布一次

## 阶段 1b — 自建 clang（无混淆）

- [x] 浅克隆 `llvm-project@base_commit`
- [x] cmake + ninja 编 `clang` 和 `clang-resource-headers`（Linux：free-disk-space）；lld/strip/objcopy 保留官方版本
- [x] `overlay_ndk.sh` 白名单覆盖官方 NDK 的 `bin/` + resource include
- [x] 四 ABI、CMake toolchain、ndk-build 冒烟接入 `build.yml`
- [x] `mode=build` 缺少对应 LLVM major overlay 时 fail closed
- [x] Linux/Windows `mode=build` 端到端构建并发布（[2026-09-09 Actions](https://github.com/xihan123/A-LLVM/actions/runs/34327396203)，[r30 产物](https://github.com/xihan123/A-LLVM/releases/tag/r30-30.0.16248370)）

## 阶段 1c — 混淆一期

- [x] overlay `obfuscation/llvm-20/` 与 `llvm-21/`（各 54 文件，逐字节相同）
- [x] `registration.patch`（静态 pass-plugin，仅追加一行 `add_subdirectory(Obfuscation)`）
- [x] new-PM 插件注册 `ObfuscationPlugin.cpp` + legacy 适配器
- [x] 命令行开关：`-irobf` / `-irobf-cse` / `-irobf-cie` / `-irobf-cfe` / `-irobf-fla` / `-irobf-indbr` / `-irobf-icall` / `-irobf-indgv` + `level-*`
- [x] `apply_overlay.sh` 用 `git apply --check` 门控 registration.patch
- [x] Pass 实现（字符串加密 / 平坦化 / 间接化 / 常量加密），本地验证：WSL/clang-20 编译 13 个 pass 0 错误；真实 r29 NDK 的 aarch64-android21 上 `tests/string-enc` rc=0
- [x] 读 `llvm.global.annotations`：`readAnnotate` 把 `ndkp.string_encrypt`→`+cse`、`ndkp.fla`→`+fla` 折叠；需配合功能开关，CSE/FLA 正向注解不构成白名单。保持现有行为，已更正文档
- [x] CSE 解密缓冲区保留静态存储期；解密、聚合初始化及包名缓存采用原子一次性发布，修复逃逸指针失效与并发读取。Windows 16 线程及 Android arm64 回归通过
- [x] 常量加密改用 APInt 计算常量乘积，兼容不支持 Mul ConstantExpr 的较新 LLVM 21 基线；Windows LLVM 21 的 O0/O2/Oz × level 1–3 整数/浮点往返通过

## 阶段 2 — VMP（函数级虚拟化）

- [x] `-irobf-vmp` / `NDKP_VMP` pass（移植 aVMP：IR→字节码 + aarch64 解释器 `Linker::linkModules` 链入）
- [x] translator eligibility 校验（拒绝向量/token/异常处理函数，fail-safe 跳过）
- [x] 本地 IR + clang codegen 验证（trivial/scalar-loop/全 flag 同开；产出原生 aarch64 `.so`）
- [x] 修复 `vmp_debug_id` 链接（解释器该符号漏了 `extern "C"`→C++ 修饰名，pass 的 `getFunction` 找不到→undefined symbol；曾阻塞任何 VMP 二进制链接）。真机 arm64-v8a 语义验证：单函数（compute 循环 / 返回字符串）+ 与 perkey/bind/fla 组合 + 纯 VMP+fla 均正确
- [x] 多函数规模化 + **真正经解释器执行**：关键修复 `VMProtectPreparePass`（`PipelineStartEP` 早期给 VMP 目标打 `NoInline`+`llvm.compiler.used`，令 IPSCCP 停止参数追踪→调用点不被折叠）——此前"~1.0× 原生"实为函数被 inline/常量折叠掉、VM 桩死代码、根本没走 VM。同时修复 translator 循环/PHI 前向引用 bug（`basicblock_map` operator[] 污染致分支全跳 BB0 死循环；PHI 回边值未分配槽；PHI bb_id 未回填）。真机 arm64-v8a：直线/循环(LCG,FNV)/递归(fib)/内存(alloca,load,store,gep)/switch/VM→native/float 全 == 原生；旧"compute 挂死"已修。性能：真解释后 hot 循环 ~10000× 原生（故仅虚拟化小型/关键函数）；向量指令拒绝→安全回退原生。体积 +~1.8MB；剩：各 ABI 解释器扩展（当前仅 aarch64 bitcode）

- [x] VMP 稳定性（2026-10-15）：执行状态、每函数数据区、解释器缓存及调用栈改为 TLS，并统一按注解/名称列表判断递归调用。Android 17 arm64 的 8 线程、递归、VM→native→VM 回调及 VMP+SelfCheck 语义回归通过

## 阶段 1d / 2b — 编译期扩展保护

- [x] 反分析检测注入 `-irobf-{idadetect,timedetect,rootdetect,vmdetect,bandump,hidemaps,fakemaps}`；注入点可配 `-irobf-detect-entry=auto|main|ctor|jni`（默认 `auto`，无 `main` 的 `.so` 改为生成 `ndkp_detect_ctor` 挂 `llvm.global_ctors` 优先级 104，实测目标文件出现 `.init_array.104`、ctor 体为 `check_debugger_port` + `check_tracerpid`，fork 自附加与持续 tracer 监控已停用；`main` 保留旧行为，`-irobf-main-entry-strict` 只在 `main` 模式 fatal；`-irobf-bandump-scope=call|ctor` 默认 `call` 时不在 ctor 路径直接 prctl）——已实现，idadetect 的 arm64 设备验证见 [main-entry 报告](tests/main-entry/README.md)，其余六种检测真机误报验收未完成
- [x] 代码完整性自校验 `-irobf-selfcheck` / `NDKP_SELFCHECK`（VMP 字节码内部校验：编译期对每函数字节码 blob `gv_code_seg_<fn>` 算 FNV-1a64 内嵌、注入 ELF 构造器加载期 volatile 重算比对、不符即 kill(SIGKILL)（主响应）；纵深防御层把哈希折进 VMP 密钥全局 `store (realkey^expected_acc)^runtime_acc`——**`VMProtectPreparePass` 修复 VMP 绕过后本层真机验证生效**：篡改→key 错→解释器解出乱码→崩溃，真正的密码学绑定非分支门禁（中和 kill 后未篡改仍正确、篡改即 rc=137）。真机 arm64-v8a：happy-path 正确、篡改即 SIGKILL。可选 `-irobf-selfcheck-hmac`（默认关）改用 HMAC-SHA256 32 字节 tag，密钥派生与 cert-bind 同构，失配仍走原 kill 路径；RFC 4231 向量 1、2 已验证，FNV 产物只含 `0xcbf2`/`0x8422`/`0x1b3`、HMAC 产物只含 SHA-256 IV `0x6a09e667`/`0xbb67ae85`，目标文件 31,920 → 52,048 字节；与 `-irobf-segmented-data` 互斥——已实现，HMAC 模式仅完成向量和静态产物验证，尚未做真机语义验证。
- [x] 字符串加密强化 `-irobf-cse-perkey` / `-irobf-cse-bind` / `NDKP_STR_BIND`
- [x] APK 签名证书绑定 `-irobf-cert-bind` / `-irobf-cert-file=`（把运行期 APK 签名证书 SHA-256 派生的 128-bit 混合值折进 CSE 字符串 pepper 与 VMP 函数密钥——与包名绑定同范式的非分支、fail-closed 门禁；证书从磁盘 APK v2/v3 签名块双源共识读取，避开 `getPackageInfo`。字符串需 `-irobf-cse`、VMP 密钥需 `-irobf-vmp`；VMP 密钥折入按 `!ndkp.vmpkey.entry` 标记命中入口桩密钥存，排在 SelfCheck 之后以与其完整性折入叠加。运行期读证书由 app 侧链接 `runtime/ndkp_apkcert.cpp` 提供，其余 IR 自动注入。helper 已改为不带混淆、关闭 LTO 的独立目标，并增加误配置诊断；静态测试与真实 APK 的 CSE / VMP / CSE+VMP+SelfCheck 正确、错误签名回归均在 Android 17 arm64 通过）
- [x] 间接跳转/调用作用域 `-irobf-indbr-scope` / `-irobf-icall-scope`（默认 `post` 保持既有产物逐字节不变；`all` 覆盖此前未受保护的 `.text` runtime 段，同一函数 baseline `br=0` → `all` 后 `br=5` 并生成 `.s1` 表段；解释器与 CSE/QSEG/证书 helper 仍在 deny 范围；`none` 关闭且与 `-irobf-vmp-post` 互斥）——已实现，scope=all 仅完成编译期 IR/读回验证，尚未做真机语义与性能验证
- [ ] 函数级 SO 自加密 `-irobf-pack` / `NDKP_PACK` + `tools/ndkp-postlink` + `runtime/ndkp_rt.c`
- [x] `include/ndkp.h` 已有 `NDKP_STR_BIND` / `NDKP_SELFCHECK`；`tests/anti-tamper` 已接入构建
- [ ] 自加密配套 `NDKP_PACK` 宏与 `tests/pack-roundtrip`

## 阶段 3 — 后端扩展 / macOS

- [ ] AArch64 后端机器码混淆（`-aarch64-obfuscate-*`，独立补丁 hunk）
- [ ] macOS host（`darwin-x86_64`，dmg 解包 + macOS runner + 签名/公证）
- [ ] 历史版本回填、性能/体积基准

## 多 Host 支持

发现与构建层当前只接受两个已接线 Host；darwin 在阶段 3 接入后再开放：

- [x] `linux-x86_64`：完整流水线（repack/build 已有 CI 产物）
- [x] `windows-x86_64`：完整流水线（repack/build 已有 CI 产物）
- [ ] `darwin-x86_64`：见阶段 3

## 当前优先事项

1. M1 多组融合与 M2 首批 handler/布局变体已在未改 Java/native 样例上完成本地验证；保持当前选择上限，完整业务覆盖与性能预算另行验收。
2. p29 QSEG 与 p30 scoped CSE 借用首批已完成本地验证；后续 crypto 状态清理与共享库完整性改动已纳入 [p32](./docs/P32_CANDIDATE.md)。当前补丁集设备验收、AArch64 后端保护和完整业务覆盖仍待完成。构建加速仍有独立的 [预构建复用计划](./BUILD_ACCELERATION_PLAN.md)。

## 发版前必做

以下完成项记录历史流水线。当前候选产物按 [贡献指南](./CONTRIBUTING.md) 要求重新完成相关构建、验证和发布门槛。

- [x] 跑一次 `patch-check.yml`（`mode=build` / AArch64+ARM+X86），验证 overlay、四 ABI、构建系统与字符串测试全绿
- [x] Linux `mode=build` 全量（四 ABI）端到端跑通一次
- [x] Windows host 在 `windows-latest` 上跑通一次（先验证 repack，再验证 build）
- [x] `LICENSE` 换成完整 GPL-3.0 文本
