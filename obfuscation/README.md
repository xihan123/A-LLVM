# 混淆 overlay

overlay 按 LLVM major 分目录，由 `scripts/apply_overlay.sh` 应用到 llvm-project。

```text
obfuscation/llvm-<major>/
  Transforms/Obfuscation/   -> llvm/lib/Transforms/Obfuscation/
  include/                  -> llvm/include/llvm/Transforms/Obfuscation/
  registration.patch       -> llvm-project 根目录
```

当前维护 `llvm-20` 和 `llvm-21`。构建时以 NDK 包内 `AndroidVersion.txt` 的 major 为准，不根据 NDK tag 推测。`build` 模式找不到对应目录时失败。

## 注册方式

`registration.patch` 只修改 `llvm/lib/Transforms/CMakeLists.txt`：

```cmake
add_subdirectory(Obfuscation)
```

`Transforms/Obfuscation/CMakeLists.txt` 使用 `add_llvm_pass_plugin` 构建静态插件，`ObfuscationPlugin.cpp` 通过 `registerOptimizerLastEPCallback` 注册。构建参数 `LLVM_OBFUSCATION_LINK_INTO_TOOLS=ON` 将插件链接到 clang。

一期不修改以下文件：

- Clang Driver；
- `PassBuilderPipelines.cpp`；
- `Options.td`；
- AArch64 后端。

## 目录内容

```text
Transforms/Obfuscation/
  CMakeLists.txt
  ObfuscationPlugin.cpp
  ObfuscationPassManager.cpp
  ObfuscationOptions.cpp
  CryptoUtils.cpp
  StringEncryption.cpp
  Flattening.cpp
  IndirectBranch.cpp
  IndirectCall.cpp
  IndirectGlobalVariable.cpp
  ConstantIntEncryption.cpp
  ConstantFPEncryption.cpp
  Utils.cpp
  LegacyLowerSwitch.cpp
  DetectUtils.cpp            # 反分析检测公共模块（report/kill、注入 main）
  IdaDetect.cpp             # 反调试
  TimeDetect.cpp            # 时间差反调试
  RootDetect.cpp            # Root 检测
  VmProtectDetect.cpp       # 模拟器/VM 检测
  BanDump.cpp               # 反内存转储
  HideMaps.cpp              # /proc/self/maps 隐藏
  FakeMaps.cpp              # 伪造 /proc maps
  aVMP/
    aVMP.cpp                # 函数级虚拟化（VMP）：IR→字节码 + 解释器链入
    aVMPCrypto.cpp
    aVMPDispatcher.cpp
```

各 pass 仍使用 legacy `ModulePass`，由 `ObfuscationPassManagerPass` 接入 new PM。VMP（`-irobf-vmp`）在流水线最前运行，其注入的解释器（段 `.AProtect.text`）被后续 CFG pass 按段名/函数名跳过。

> **VMProtectPreparePass（关键）**：VMP 主体在 `OptimizerLast` 运行，早于 inliner/IPSCCP。若不干预，被保护函数会在到达 VM 桩前被**内联进调用方**或**常量折叠**掉（如 `leaf(10)→55`），VM 桩沦为死代码、解释器根本不执行 → 密钥/完整性绑定全部失效。故新增一个 `PipelineStartEP`（早于 inliner）标记 pass：给每个 VMP 目标打 `NoInline` + `llvm.compiler.used`（后者令 `hasAddressTaken()` 为真 → IPSCCP 停止参数追踪 → 调用点不被折叠），保证目标以真实 `call` 存活到 `OptimizerLast` 被虚拟化、运行期真正走解释器。仅标记已选中的函数，不改变选择范围。**性能**：真正解释后小函数即比原生慢数千倍，故只应虚拟化小型/关键函数（如授权/密钥校验）。

## 开关

所有开关通过 `-mllvm` 传入：

| 开关 | 功能 |
| --- | --- |
| `-irobf` | 总开关 |
| `-irobf-cse` | 字符串加密 |
| `-irobf-cse-perkey` | 字符串加密强化：per-string 密钥由隐藏 pepper（分片存储）+ 串 id 经 ChaCha8 派生，密文表不再内联密钥 |
| `-irobf-cse-hardened` | Android arm64 专用的 CSE v1：ChaCha20-Poly1305、代码哈希及 build_nonce 绑定、加密元数据和诱饵；要求 `-irobf-cse`，必须链接独立运行时并在链接后封装，见 [接入说明](../runtime/CSE_HARDENED.md) |
| `-irobf-cse-bind` | 字符串加密强化：把运行期包名（`/proc/self/cmdline`，截到首个 `:` 前）哈希折进 pepper，`.so` 仅在目标 App 内解出正确明文（错包名→乱码，非分支）。蕴含 `-irobf-cse-perkey`；也可用 `NDKP_STR_BIND` 注解，标签 `ndkp.str_bind` |
| `-irobf-cse-bind-package=` | `-irobf-cse-bind` 的期望包名（如 `com.example.app`；若误带 `:proc` 后缀会被自动截断）；bind 开启但缺此项则构建失败（fail-closed） |
| `-irobf-cie` | 整数常量加密 |
| `-irobf-cfe` | 浮点常量加密 |
| `-irobf-fla` | 控制流平坦化 |
| `-irobf-indbr` | 间接跳转 |
| `-irobf-indbr-scope=` | `-irobf-indbr` 的挑函数口径：`post`（默认，历史选择逻辑，既有产物逐字节不变）、`all`（模块内所有非 `noobf` 函数，覆盖此前未受保护的 `.text` runtime 段；解释器与 CSE/QSEG/证书 runtime helper 仍排除）、`none`（关闭）。只给 scope 不给 `-irobf-indbr` 时告警并自动补开 pass |
| `-irobf-icall` | 间接调用 |
| `-irobf-icall-scope=` | 同 `-irobf-indbr-scope=`，作用于 `-irobf-icall` |
| `-irobf-indgv` | 间接全局变量访问 |
| `-irobf-vmp` | 函数级虚拟化（VMP） |
| `-irobf-vmp-memops` | 将选中 VMP 函数内不超过 64 字节的标准定长比较/复制放入 VM；默认关闭，边界见 [回归说明](../tests/vmp/README.md) |
| `-irobf-vm_functions=` | 指定 VMP 保护的函数，分号分隔（也可用 `NDKP_VMP` 注解，标签 `ndkp.vmp`） |
| `-irobf-vmp-noinline` | VMP 下强制禁用内联 |
| `-irobf-idadetect` | 调试器检测注入 |
| `-irobf-timedetect` | 时间差反调试注入 |
| `-irobf-rootdetect` | Root 检测注入 |
| `-irobf-vmdetect` | 模拟器/VM 检测注入 |
| `-irobf-bandump` | 反内存转储注入 |
| `-irobf-bandump-scope=` | BanDump 进程级 `prctl(PR_SET_DUMPABLE,0)` 的时机：`call`（默认，注入到加载期 ELF ctor 时不直接 prctl，避免整个进程在应用代码前就不可 dump）、`ctor`（旧行为，ctor 内直接 prctl） |
| `-irobf-hidemaps` | `/proc/self/maps` 隐藏注入 |
| `-irobf-fakemaps` | 伪造 `/proc` maps 注入 |
| `-irobf-detect-entry=` | 上述七种检测的注入点：`auto`（默认，有已定义 `main` 注到 `main`，否则 ELF 构造器）、`main`（旧行为，仅注入 `main`；无 `main` 的 TU 告警后跳过）、`ctor`（强制 ELF 构造器，`llvm.global_ctors` 优先级 104）、`jni`（优先 `JNI_OnLoad`，本 TU 无定义则退回 ELF 构造器） |
| `-irobf-main-entry-strict` | 仅在 `-irobf-detect-entry=main` 下生效：当前 TU 请求上述七种检测但没有定义 `main` 时编译失败；本开关不启用检测 |
| `-irobf-selfcheck` | 代码完整性自校验：校验 VMP 字节码 blob，篡改即加载期终止(SIGKILL)（需 `-irobf-vmp`） |
| `-irobf-selfcheck-entry` | 每次 VM 入口复验当前字节码，并将实测哈希折入密钥（需 `-irobf-selfcheck` 和 `-irobf-vmp`） |
| `-irobf-selfcheck-hmac` | 自校验升级为 HMAC-SHA256：每 blob 32 字节 tag，编译期与运行期同源派生密钥复算，失配仍走原 report/kill 路径；默认关（即 FNV-1a64）；需 `-irobf-selfcheck` |
| `-irobf-cert-bind` | APK 签名证书绑定：把运行期 APK 签名证书 SHA-256 派生的 128-bit 混合值折进 CSE 字符串 pepper 与 VMP 函数密钥；产物仅在被 `-irobf-cert-file` 指定证书签名时才正确运行（错签名/重打包→乱码，非分支、fail-closed）。字符串绑定需配合 `-irobf-cse`、VMP 密钥绑定需配合 `-irobf-vmp`；运行期读证书需 app 侧链接 `runtime/ndkp_apkcert.cpp`（见该目录 README） |
| `-irobf-cert-file=` | `-irobf-cert-bind` 的期望签名者证书（DER，也接受 PEM）；其 SHA-256 在构建期折入。bind 开启但缺此项/不可读则构建失败（fail-closed） |
| `-level-*` | 强度，范围 1 到 3 |
| `-irobf-debug` | 调试模式（默认关）。关闭时（release）额外做落地去指纹，见下 |

> **多进程说明**：解码器把 `/proc/self/cmdline` 截到首个 `:` 前再算哈希，因此**主进程与所有 `android:process=":suffix"` 私有子进程**都能正确解密（私有子进程 cmdline 为 `包名:suffix`，去后缀即包名；合法包名不含 `:`，截断无歧义）。**不支持**全局命名子进程（`android:process="some.other.name"`，无前导 `:`）——其进程名与包名无关，绑定串在该进程内会 fail-closed 解出乱码；请勿在此类进程放置绑定字符串。
>
> **运行期开销**：包名哈希每进程只算一次（`ready` 缓存），文件 I/O 一次性；每条串受 `dec_status` 幂等守卫，**每进程至多解密一次**（惰性、首次使用时，原子 acquire/release 发布），后续访问保留原子状态检查。解密后的字符串保持静态存储期，不在基本块结束时擦除，以支持保存指针和跨线程读取。派生的 ChaCha 主密钥仅依赖 pepper（+包名），每串重算而**不缓存**——刻意让主密钥不常驻 RW 内存，避免一次内存 dump 离线解出整表。

没有开关时不得执行 IR 变换。函数注解定义在 `include/ndkp.h`；当前注解仍需配合对应总开关。（`NDKP_STR_BIND` 会在模块级开启 bind 模式，但仍需 `-irobf-cse` 基础开关与 `-irobf-cse-bind-package=<包名>`。）

### 检测注入点（`-irobf-detect-entry`，默认 auto）

`-irobf-{idadetect,timedetect,rootdetect,vmdetect,bandump,hidemaps,fakemaps}`
这七种检测开关默认走 `-irobf-detect-entry=auto`：当前 TU 有已定义的 `main` 就注入 `main`；没有 `main`（典型 Android `.so`）
不再跳过，改为生成 `ndkp_detect_ctor` 挂到 `llvm.global_ctors` 优先级 **104**。

- **优先级 104 的由来**：排在 SelfCheck（101/102）、CertBind（101）、CSE hardened（102/103）之后，保证检测开始时 CSE 解密链路已就绪。
- **实证**：无 `main` 的 `.so` 目标文件出现节 `.init_array.104`，ctor 体为 `check_debugger_port` + `check_tracerpid`。fork 自附加及持续监控已停用；设备命令与输出见 [main-entry 结果](../tests/main-entry/README.md#pass-修复后的复验2026-12-01)。
- **`ctor`**：强制 ELF 构造器，即使 TU 定义了 `main` 也走 `.init_array`。
- **`jni`**：优先 `JNI_OnLoad`；本 TU 无 `JNI_OnLoad` 定义时退回 ELF 构造器。
- **`main`**：保持旧行为，只在定义了 `main` 时注入；无 `main` 或只有声明时，每个请求的开关输出含模块标识、`skipped`、`no defined main`、`TU scope` 的 warning，检测不注入。
- **适用场景**：`auto`（默认）同时覆盖可执行文件与 `.so`；需要加载期最小副作用时用 `main`；需要固定注入时机（与 CSE 优先级绑定）时用 `ctor`；JNI 库希望检测挂在 `JNI_OnLoad` 时用 `jni`。
- **加载期副作用**：`-irobf-bandump` 的进程级 `prctl(PR_SET_DUMPABLE,0)` 由 `-irobf-bandump-scope=` 控制，默认 `call` 时不在 ctor 路径直接调用（ctor 内只保留 `mlockall`/`setrlimit` 这类进程内低副作用操作）；`-irobf-hidemaps` 在 App 沙箱内写 `/data/local/tmp` 与 `mount --bind` 失败改为静默，不 abort/exit、不阻塞后续检测。
- **已知限制**：idadetect 已在 Android API 37 / ARM64 测试设备 / arm64-v8a 完成正常加载、kill/fallback 和加载顺序验证，见 [测试报告](../tests/main-entry/README.md)。其他六种检测未完成真机误报验收；BanDump 的 `call` 模式仅在 main/JNI 入口调用 prctl，无 main/JNI 的 ctor 路径不会自动补入首次业务调用。`mlockall`/`setrlimit` 仍有进程级副作用。

`-irobf-main-entry-strict` 只在 `-irobf-detect-entry=main` 下生效：当前 TU 请求这七种检测但没有定义
`main` 时编译失败。`auto`/`ctor`/`jni` 下无 `main` 是正常情况，不 fatal。它只约束当前 TU：
另一源文件定义了 `main` 也不能满足辅助 TU 的 strict 要求，所以应按源文件配置检测开关。
单独开启 strict 不启用任何检测，不改变 IR。在显式 `main` 模式下，仅请求这七种检测而当前 TU 无 `main` 时，
除诊断外保持 IR 不变；其他已请求的 CSE、VMP、证书绑定和自校验按各自规则处理。
该诊断不能证明整个最终 SO 或进程是否具有其他保护。

双 major 回归和可选的安全无 `main` 共享库设备语义测试见
[`tests/main-entry/README.md`](../tests/main-entry/README.md)。p19 当前为开发候选，未发布。

### 间接分支/调用作用域（`-irobf-indbr-scope` / `-irobf-icall-scope`）

历史实现里 `indbr`/`icall` 只有开/关一维，覆盖面完全由在哪些 TU 挂 flag 决定，`.text` 里的普通函数
（`JNI_OnLoad`、注册面、runtime helper 等）常完全未受保护。

| 取值 | 语义 |
| --- | --- |
| `post` | 默认。完全保持历史选择逻辑，既有产物逐字节不变 |
| `all` | 模块内所有 defined、非 `noobf` 函数都参与，覆盖此前完全未受保护的 `.text` runtime 段；仍可用 `-indbr`/`-icall` 注解显式关闭单个函数 |
| `none` | 关闭该 pass 的选择 |

- **实证**：同一函数 baseline `.text` 的 `br` 指令数为 0；`-irobf-indbr-scope=all` 后为 5，并生成 `.s1` 表段（release 默认去指纹后的段名）。
- **deny 范围**：VMP 解释器/派发器，以及 CSE、QSEG、证书绑定 runtime helper 一律排除，`all` 不改变这些链路的运行期自洽。
- **依赖**：显式指定 scope 会启用对应 pass；只给 scope 不给 `-irobf-indbr`/`-irobf-icall` 会输出 warning 并自动补开对应 pass。`-irobf-indbr-scope=none` 与 `-irobf-vmp-post` 互斥（编译期报错）。
- **适用场景**：需要让此前漏保护的 `.text` 函数（入口注册、JNI 导出、业务 helper）一并间接化时用 `all`；只想保持既有产物时用默认 `post`。
- **已知限制**：`all` 放大代码体积与运行期开销，不支持的函数形态仍按既有规则跳过；本轮仅有编译与目标文件级证据，**未做真机语义/性能验证**。

### Release 去指纹（`-irobf-debug` 关闭时，默认）

未开 `-irobf-debug` 时，所有混淆 pass 跑完后对整模块做一次去指纹，消除易被分析者用来识别工具链/定位 VM 的特征：

- **自曝段名改名**：`.AProtect.text/.data/.rodata/.bss` → `.s0/.s1/.s2/.s3`。ELF 段标志（AX/WA/A/NOBITS）由符号种类推导、与段名无关，故仅名字改变、布局与标志逐位不变。改名在流水线**最后**统一进行，不影响 Flattening/IndirectCall/VMP 在流水线中途按 `.AProtect` 前缀或 `aproc-vmp-artifact` 属性做的跳过。
- **VMP 调试串清除**：删除解释器中 3 个运行期门控的调试串 helper（`vm_debug_log_*`）及其落在 `.rodata` 的 `[vm-debug]…` 格式串与 `vm-entry`/`get-byte-after-chacha`/`vm-new-bb…` 等 stage 令牌。开 `-irobf-debug` 时保留这些串以便诊断。
- **clang 生产者横幅**：剥除本模块 `llvm.ident`（→ `.comment`）。

> **关于 `.comment` 的彻底清零**：编译期只能去掉**本模块**的贡献。最终 `.so` 的 `.comment` 还来自官方 NDK 的 CRT/libc++/compiler-rt 目标与 lld，工具链把链接后的 `.so` 直接交给用户、没有 link 后处理入口，故无法在 clang 内清零。需要时在 link 后自行执行 `llvm-strip -R .comment <输出.so>`（该工具已随 NDK 提供）。注意本项目的 clang 版本串与官方 NDK clang 相同，`.comment` **并非**混淆工具链的唯一指纹，此项为纵深防御。

VMP 执行状态及解释器可变缓存按线程隔离，内嵌只读字节码保持共享。p9 起每次调用使用独立栈上数据帧，TLS 保存当前帧指针，避免嵌套调用恢复旧快照时撤销合法出参写入；原生异常在恢复帧后重抛。运行语义变更须重新跑 `bash tests/vmp/roundtrip.sh <ndk> <host> <adb-serial>` 和 `python tests/vmp/call_frames.py --ndk <ndk> --serial <adb-serial>`（见 [调用帧测试](../tests/vmp/README.md#p9-调用帧与原生异常)）。即使输入为 C，VMP 产物也需用 `clang++` 链接或等效配置 libc++，因为解释器使用 C++ 异常辅助函数。上述七种检测类 pass 的注入点见前文检测注入点说明。

AArch64 后端混淆和对应的 Driver 参数尚未实现。

### 代码完整性自校验（`-irobf-selfcheck`）

只校验 VMP（`-irobf-vmp`）产出的每函数字节码 blob（`gv_code_seg_<fn>`）。该 blob 是编译期已知的常量字节（ChaCha 加密、无指针/无重定位、段 `.AProtect.data`），运行期解释器只读不写，故其内存字节恒等于编译期密文。

- Pass 在**编译期**直接算出各 blob 的 FNV-1a64 并内嵌，注入一个 ELF 构造器（`ndkp_selfcheck_verify`，`llvm.global_ctors` 优先级 101）加载期用 **volatile 读**重算比对（volatile 防止优化器对已知常量把校验折成恒真、删掉），不符即调用与检测类 pass 相同的 report/kill（裸 syscall `getpid`+`kill(SIGKILL)`，返回时循环调用 `exit_group(127)`）终止（**主响应**）。
- 哈希 XOR 累积值折入 VMP 入口密钥：`(realkey ^ expected_acc) ^ runtime_acc`，完整时抵消。FNV-1a64 不是密码学认证；修改检查器或同时修补期望值仍可能绕过。此机制不覆盖解释器机器码。
- p7 可加 `-irobf-selfcheck-entry`，每次 VM 入口只复验当前函数 blob，将实测哈希再折入入口密钥；默认仍只在加载期校验。入口按 `ndkp.vmpkey.entry` 元数据定位，整数混淆后也能生效。需要同时开启 `-irobf-selfcheck` 和 `-irobf-vmp`。
- **可选 HMAC-SHA256 模式**（`-irobf-selfcheck-hmac`，默认关）：把每 blob 的 8 字节 FNV-1a64 换成 32 字节 HMAC-SHA256 tag，编译期与运行期用同一密钥派生（build key、证书混合值、包名混合值、nonce 的异或，与 cert-bind 同构）复算，失配走上面同一条 report/kill 主响应路径。**实证**：FNV 产物只含常量 `0xcbf2`/`0x8422`/`0x1b3`；HMAC 产物只含 SHA-256 IV `0x6a09e667`/`0xbb67ae85`，目标文件 31,920 → 52,048 字节。实现已用 RFC 4231 向量 1、2 独立验证。**限制**：与 `-irobf-segmented-data` 互斥（blob 外置，同时给出即编译期报错）；体积与运行期开销随 blob 数增长；仍不覆盖解释器机器码，且本轮**未做真机验证**。
- 因此**无需链接后回填工具，也无需重定位归一化** —— 这是选「VMP 字节码」为校验对象（而非整个 `.text`）的原因。构造器注入使其在 `.so`（无 `main`）上也生效。
- **依赖 `-irobf-vmp`**：无被虚拟化函数即无 blob，本开关 no-op。`NDKP_SELFCHECK` 注解为 opt-in 标记，实际由开关控制。
- **范围**：只覆盖 VMP 字节码数据。VMP 自带的每 BB 加密无 blob 级 MAC（operand-level 字节翻转可被静默放过），本校验对整个 blob 做哈希比对、失配即加载期终止；但不覆盖解释器 `.text` 或非 VMP 代码。

## 适配新版本

1. 复制最近的 major 目录。
2. 在目标 NDK 的 `Base revision` 上运行 `git apply --check`。
3. 构建 clang。
4. 运行 `tests/string-enc` 和受影响的 ABI 测试。
5. 验证后再加入自动发现支持。

本目录新增代码按 GPL-3.0 分发；保留的 LLVM 和 LibTomCrypt 代码按其原始许可分发，见仓库 `LICENSES/`。
