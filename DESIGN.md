# Android NDK 混淆工具链设计

| 项目 | 当前约束 |
| --- | --- |
| 目标 | 构建带 IR 混淆 pass 的第三方 Android NDK |
| Host | `linux-x86_64`、`windows-x86_64` |
| 构建 | GitHub Actions，CMake + Ninja |
| 已实现 | 发现、重打包、自建 clang、LLVM 20/21 overlay、本地测试 |
| 待验证 | 当前 p1 修复的 Linux/Windows CI、LLVM 20 基线；Windows LLVM 21 与 Android arm64 结果见 `tests/VALIDATION.md` |
| 许可 | 项目新增代码 GPL-3.0；overlay 保留上游许可 |

## 1. 范围

流水线完成以下工作：

1. 从 Android NDK Releases 获取 Stable、Beta 和 RC 版本。
2. 从 NDK 包内读取 LLVM major 和上游 `Base revision`。
3. 按 LLVM major 应用混淆 overlay。
4. 构建 clang 和 clang-resource-headers；lld、llvm-strip、llvm-objcopy 当前保留官方版本。
5. 用自建工具覆盖官方 NDK 中对应的 Host 工具，保留 sysroot、libc++ 和各 ABI runtime。
6. 通过测试后打包并发布。

`Base revision` 只是官方编译器使用的上游 LLVM 基线，不包含 Google 未上游化的 Android Clang 补丁。因此产物兼容官方 NDK 的目录和构建入口，但不承诺与官方 clang 行为完全一致。

当前不做以下事项：

- 重建完整 Android NDK；
- 支持 macOS Host；
- 提供防破解保证；
- 在未完成设备验证前发布 VMP、自加密或反分析功能。

## 2. 设计约束

| 约束 | 处理方式 |
| --- | --- |
| 官方 NDK 作为发行基座 | 只覆盖受影响的 Host 工具和 clang resource headers |
| 源码版本必须可追踪 | `clang_source_info.md` 缺少 `Base revision` 时终止构建 |
| `build` 必须包含混淆 | 找不到对应 LLVM major overlay 时终止构建 |
| 默认不改变代码 | 没有开关时 overlay 不执行 IR 变换 |
| 发布不可覆盖 | 构建或参数变化时递增 patchset，生成新 tag |
| Host 发布保持一致 | 各 Host 先上传 artifact，再由一个 job 聚合发布 |

## 3. 流水线

```text
discover.yml
  Android NDK Releases API
    -> 通道过滤
    -> 读取内部版本
    -> 计算 our_tag
    -> 校验已有 Release 资产
    -> Host 构建矩阵 + tag 发布矩阵

build.yml（每个 Host）
  下载 NDK
    -> locate_llvm.py
    -> llvm-project@Base revision
    -> apply_overlay.sh
    -> CMake + Ninja
    -> overlay_ndk.sh
    -> make_release_meta.py
    -> 测试
    -> artifact

discover.yml（每个 tag）
  下载全部 Host artifact
    -> 校验资产数量
    -> 生成 SHA256SUMS
    -> 创建一次 Release
```

## 4. 仓库结构

```text
.github/workflows/     发现、构建和 patch 检查
config/                通道和 patchset
include/ndkp.h         用户注解宏
obfuscation/llvm-*/    按 LLVM major 维护的 overlay
scripts/               发现、定位、覆盖和元数据脚本
tests/                 包结构、ABI、构建系统、字符串和发现逻辑测试
README.md              用户入口
CONTRIBUTING.md        开发约定
ROADMAP.md             实现状态和待办
```

## 5. 构建

### 模式

- `repack`：不编译工具链，只写元数据并重新打包官方 NDK。
- `build`：定位上游 LLVM 基线、应用 overlay、构建并覆盖工具链。缺少 overlay 时失败。

Linux 使用 runner 自带 clang/lld 作为宿主编译器。Windows 使用 MSVC。默认构建 `AArch64;ARM;X86`，覆盖 arm64-v8a、armeabi-v7a、x86 和 x86_64。

覆盖脚本允许白名单中的 clang/lld/strip/objcopy，但当前流水线只构建并替换 clang 及 `lib/clang/<major>/include`。官方 NDK 的 sysroot、libc++、compiler-rt 和构建脚本保持不变。

LLVM major 从包内 `AndroidVersion.txt` 读取，不根据 NDK tag 推测。当前仓库维护 LLVM 20 和 21 overlay；遇到其他 major 时 `build` 失败。

## 6. 版本与发布

版本发现使用 `https://api.github.com/repos/android/ndk/releases`。默认检查最近 15 个 Release，自动处理 Stable、Beta 和 RC，Canary 默认关闭。

命名格式：

```text
tag:      r<major>[hotfix]-<internal>[-betaN|-rcN]-p<N>
artifact: android-ndk-<tag>-<host>.zip
```

示例：`r30-30.0.15729638-beta2-p2`。

去重同时检查 tag 和资产。请求的 Host zip 与 `SHA256SUMS` 全部存在时才跳过。已有 Release 缺少资产时终止自动发布，并要求递增 patchset；`force` 只重建 artifact，不覆盖 Release。

`build.yml` 只读取仓库、构建并上传 artifact，不持有 Release 写权限。只有 `discover.yml` 的聚合 job 拥有发布权限，并在全部 Host 成功后检查 tag、生成总校验文件并创建 Release。手动运行 `build.yml` 也只生成 artifact。

## 7. 混淆 overlay

目录约定：

```text
obfuscation/llvm-<major>/
  Transforms/Obfuscation/
  include/
  registration.patch
```

一期使用静态 pass plugin。`registration.patch` 只向 `llvm/lib/Transforms/CMakeLists.txt` 增加 `add_subdirectory(Obfuscation)`；插件通过 `registerOptimizerLastEPCallback` 注册，不修改 Clang Driver 或 AArch64 后端。

已实现的 `-mllvm` 开关：

- `-irobf`；
- `-irobf-cse`；
- `-irobf-cse-perkey`、`-irobf-cse-bind`、`-irobf-cse-bind-package=`（字符串加密强化：ChaCha8 派生 per-string 密钥 / 包名绑定）；
- `-irobf-cert-bind`、`-irobf-cert-file=`（APK 签名证书绑定：把运行期 APK 签名证书 SHA-256 派生的 128-bit 混合值折进 CSE 字符串 pepper 与 VMP 函数密钥——与包名绑定同一「非分支、fail-closed」范式，仅在被指定证书签名时才正确解密/执行；证书从磁盘 APK v2/v3 签名块双源共识读取，避开可被 hook 的 `getPackageInfo`。字符串绑定需 `-irobf-cse`、VMP 密钥绑定需 `-irobf-vmp`；运行期读证书由 app 侧链接 `runtime/ndkp_apkcert.cpp` 提供，其余 IR 由 overlay 自动注入）；
- `-irobf-cie`、`-irobf-cfe`；
- `-irobf-fla`；
- `-irobf-indbr`、`-irobf-icall`、`-irobf-indgv`；`-irobf-indbr-scope=`、`-irobf-icall-scope=`（默认 `post` 保持历史选择逻辑、既有产物逐字节不变；`all` 覆盖此前未受保护的 `.text` runtime 段，解释器与 CSE/QSEG/证书 runtime helper 仍排除；`none` 关闭。只给 scope 不给 pass 时告警并补开对应 pass；`-irobf-indbr-scope=none` 与 `-irobf-vmp-post` 互斥）；
- `-irobf-vmp`、`-irobf-vm_functions=`、`-irobf-vmp-noinline`（函数级虚拟化）；
- `-irobf-idadetect`、`-irobf-timedetect`、`-irobf-rootdetect`、`-irobf-vmdetect`、`-irobf-bandump`、`-irobf-hidemaps`、`-irobf-fakemaps`（反分析检测注入）；注入点由 `-irobf-detect-entry=auto|main|ctor|jni` 决定（默认 `auto`：有已定义 `main` 注到 `main`，否则生成 `ndkp_detect_ctor` 挂 `llvm.global_ctors` 优先级 104，排在 SelfCheck 101/102、CertBind 101、CSE hardened 102/103 之后以保证解密链路就绪；`main` 保留旧行为，`-irobf-main-entry-strict` 只在 `main` 模式 fatal）。`-irobf-bandump-scope=call|ctor`（默认 `call`）控制进程级 `prctl(PR_SET_DUMPABLE,0)` 是否在加载期 ctor 直接执行；HideMaps 在 App 沙箱内写 `/data/local/tmp` 与 `mount --bind` 失败改为静默。
- `-irobf-selfcheck-hmac`（默认关）：把 `-irobf-selfcheck` 的每 blob 8 字节 FNV-1a64 换成 32 字节 HMAC-SHA256 tag，编译期与运行期用同一密钥派生（build key、证书混合值、包名混合值、nonce 的异或，与 cert-bind 同构）复算，失配走原 report/kill 路径。产物证据：FNV 只含 `0xcbf2`/`0x8422`/`0x1b3`，HMAC 只含 SHA-256 IV `0x6a09e667`/`0xbb67ae85`，目标文件 31,920 → 52,048 字节；实现以 RFC 4231 向量 1、2 独立验证。与 `-irobf-segmented-data` 互斥。
- `-irobf-debug`（默认关）：调试模式。**关闭时（release，默认）**在所有 pass 跑完后对整模块去指纹——把 `.AProtect.*` 段改名为 `.s0/.s1/.s2/.s3`（标志由符号种类推导，逐位不变）、删除 VMP 解释器的 `vm_debug_log_*` 调试串（`[vm-debug]…`、`vm-entry` 等 stage 令牌）、剥除本模块 `llvm.ident`。开启时保留上述特征以便诊断。最终 `.so` 的 `.comment` 还含 NDK CRT/libc++/lld 贡献（无 link 后处理入口，且与官方 clang 同版本、非唯一指纹），彻底清零需 link 后 `llvm-strip -R .comment <输出.so>`。

`include/ndkp.h` 提供 `NDKP_STR_ENCRYPT`、`NDKP_STR_BIND`、`NDKP_FLATTEN`、`NDKP_VMP` 四个选择/配置注解宏及 `NDKP_SELFCHECK` 标记，分别写入标签 `ndkp.string_encrypt`、`ndkp.str_bind`、`ndkp.fla`、`ndkp.vmp`。`ndkp.string_encrypt` / `ndkp.str_bind` 折叠为 `+cse`、`ndkp.fla` 折叠为 `+fla`；`ndkp.vmp` 按函数名匹配，等价于 `-irobf-vm_functions=`。CSE/FLA 正向注解不构成白名单，未标记函数仍继承功能开关；VMP 按注解或函数名选择。所有注解仍需配合对应命令行开关（`-irobf-cse` / `-irobf-fla` / `-irobf-vmp`）。例外：`NDKP_STR_BIND` 只要出现在模块任一函数上即会模块级开启 bind 模式（字符串加密对全模块生效），但仍需 `-irobf-cse` 与 `-irobf-cse-bind-package=<包名>`。

AArch64 后端 `-aarch64-obfuscate-*` 尚未实现。

## 8. 发布门槛

每个 Host 在打包前执行：

- 包结构和 `Ndkp.*` 元数据检查；
- 四个 Android ABI 编链；
- CMake toolchain 构建；
- ndk-build 构建；
- `-O0`、`-O2`、`-Oz` 字符串加密扫描；
- 宿主字符串往返、生命周期/并发、常量加密与证书绑定语义测试；
- Android arm64 VMP 并发/递归/回调样本编链。

宿主测试实际运行编译产物；Android 样本在 CI 中仅编链，设备语义需显式运行。2026-10-15 已完成 Windows LLVM 21、Android arm64 VMP/CSE 并发和证书绑定完整 APK 回归，命令及覆盖边界见 [验证记录](./tests/VALIDATION.md)。

## 9. 元数据与许可

包内新增：

- `NDKP-build-info.json`；
- `NDKP-patch-report.json`；
- `LICENSES/NDKP-GPL-3.0.txt`；
- `LICENSES/LLVM-UIUC.txt`；
- `LICENSES/LIBTOMCRYPT-UNLICENSE.txt`；
- `source.properties` 中的 `Ndkp.*` 字段。

聚合发布生成一份覆盖全部 Host zip 的 `SHA256SUMS`。当前记录 `SOURCE_DATE_EPOCH`，但尚未完成固定随机种子和双构建一致性验证，因此不声明可复现构建。

## 10. 后续工作

实现顺序以 [ROADMAP.md](./ROADMAP.md) 为准。以下功能已实现于 overlay，但在满足前置条件（设备验证）前不进入自动发布：

| 功能 | 发布前置条件 |
| --- | --- |
| 字符串 per-key / 包名绑定（`-irobf-cse-perkey` / `-irobf-cse-bind`） | 已实现（ChaCha8 派生密钥 + `/proc/self/cmdline` 包名折入 pepper）；真机 arm64-v8a 与 armeabi-v7a 验证通过（细节见下文「实现记录」） |
| 反分析探针（`-irobf-*detect`/`bandump`/`*maps`） | 已实现；`-irobf-detect-entry` 默认 `auto` 下无 `main` 的 `.so` 注入 `.init_array` 优先级 104（排在 SelfCheck/CertBind/CSE hardened 之后），`main` 模式保留旧行为；`-irobf-bandump-scope` 默认 `call` 时 ctor 路径不直接 prctl。待误报测试 + 设备侧语义验证（本轮仅构建/目标文件级冒烟） |
| 代码完整性自校验（`-irobf-selfcheck`） | VMP 字节码内部校验：加载期以 volatile 读复算各 blob 的 FNV-1a64，失配时以裸 syscall 终止；运行期哈希累积值折入 VMP 入口密钥。p7 可加 `-irobf-selfcheck-entry`，在每次 VM 入口复验当前 blob 并折入实测哈希。入口用元数据标记定位，整数混淆后仍生效。FNV 不提供密码学认证，不覆盖解释器或其他机器码；本 SO 的代码复验另见 `NDKP_CSE_RECHECK`。可写数据和检查器本身仍可能被同进程攻击者改写。可选 `-irobf-selfcheck-hmac` 把 FNV-1a64 换成 HMAC-SHA256 32 字节 tag（默认关；RFC 4231 向量 1/2 已验证，设备侧语义待验证；与 `-irobf-segmented-data` 互斥）。 |
| VMP（`-irobf-vmp`） | 已实现，真机验证真正经解释器执行（关键修复与性能数据见下文「实现记录」） |
| AArch64 后端混淆 | 独立补丁和机器码测试 |
| macOS Host | runner、dmg 打包和签名处理 |

### 实现记录

字符串 per-key / 包名绑定：host 往返 + IR 校验 + 真机 arm64-v8a 与 armeabi-v7a（perkey 正确、bind 包名 happy-path 正确、错包名 fail-closed 乱码）均通过。历史测量体积开销 perkey +3.1KB / bind +3.8KB；当前解码一次性缓存并以原子状态发布，明文保留静态存储期。多进程 `:suffix` 私有子进程经 `:` 截断还原基础包名，真机验证正确解密（错包名仍 fail-closed）。并发/生命周期修复已通过 Windows 与 arm64 设备回归，当前 p1 仍待 CI。

VMP（`-irobf-vmp`）：已实现且真机验证真正经解释器执行。关键修复（2026-07）：VMP 在 OptimizerLast 运行，晚于 inliner/IPSCCP，导致被保护函数在到达 VM 桩前被内联/常量折叠掉、VM 桩沦为死代码（此前"~1.0× 原生"实为函数根本没走 VM）。新增 `VMProtectPreparePass`（PipelineStartEP 早期给目标打 `NoInline`+`llvm.compiler.used`，后者令 IPSCCP 停止参数追踪→调用点不被折叠）修复此绕过。同时修复 translator 的循环/PHI 前向引用 bug（`basicblock_map` 用 `.insert()` 被 operator[] 污染的 0 卡住→分支全跳 BB0 死循环；PHI 回边 incoming 值未分配槽 `packValue` 报错；PHI bb_id 未回填），改 `basicblock_map[bb]=` 覆盖 + PHI 值提前分配槽 + `phi_bb_map` 回填。真机 arm64-v8a：直线 64-bit、循环(LCG/FNV)、递归(fib)、内存(alloca/load/store/gep)、switch、VM→native 调用、float/double 全部 == 原生；旧"compute 挂死"已修。性能：真正解释后 hot 循环 ~10000× 原生（hot(1000) 54ms vs 0.005ms）——故仅虚拟化小型/关键函数；向量指令 translator 拒绝→安全回退原生。体积 +~1.8MB 解释器/模块；待各 ABI 解释器扩展。

LLVM 21 p20 增加标量二元运算融合：每个 VMP 函数在满足单使用者、同一基本块和无溢出语义标记的前提下，最多将一对相邻 `add`、`sub`、`mul`、`and`、`or`、`xor` 融合为一个私有 opcode，覆盖整数宽度 8/16/32/64。字节码按“目标槽位、第一条运算两个操作数、第二条运算的第三个操作数”布局；解释器私有 clone 在 opcode specialization 阶段内联两次运算并写回结果，随后清理桥接 helper。结果槽位复用 translator 已为 PHI/back-edge 预留的槽位，避免非拓扑块顺序造成重叠；融合边还复制 NOP continuation 的 PHI 语义并由 LLVM verifier 校验。当前实现每个函数最多一对融合，尚未覆盖多对融合、跨块语义融合或浮点/向量运算。融合减少一次 dispatch，但会增加私有 clone 的内联算术和 handler 代码；p20 已完成主机编链与 IR verifier 验证，设备性能和最终体积仍需在目标 ABI 上测量。

与成熟顶级商业壳的差距仍在生产核心能力：多层、多对语义融合和更丰富的函数级 handler；VM state、字节码和密钥的分层运行期保护；覆盖解释器/机器码的完整性认证与远端或设备绑定；以及 AArch64 后端机器码级变换、反调试和反转储的组合防护。现有 CSE、证书绑定和 VMP 字节码自校验提供基础，但不能等同于商业壳的全链路运行期防护。

函数级 SO 自加密只保留为实验项。开始实现前必须先验证：

1. 加密函数可放入页对齐、页独占的 `PT_LOAD`；
2. 加密页不存在动态 relocation 目标；
3. Android 允许匿名页从 RW 切换到 RX；
4. 可在原虚拟地址安全替换映射，保持直接调用、函数指针和 unwind 地址有效。

任一条件不成立即停止该方案，不在正式构建中降级启用。

## 11. 风险

| 风险 | 处理 |
| --- | --- |
| LLVM 更新导致 overlay 失效 | 按 major 维护，`git apply --check` 和构建测试 |
| 免费 runner 超时或磁盘不足 | 单链接任务，必要时使用 larger/self-hosted runner |
| 缺少 Android 下游补丁 | 在文档和元数据中明确第三方构建，不承诺官方行为一致 |
| 优化后重新出现明文 | 多优化级别扫描最终 ELF |
| Release 只包含部分 Host | 聚合发布；残缺 Release 不覆盖 |
| Windows 构建差异 | 发布前完成 Windows CI 实跑 |
| 随机化影响复现 | 后续接入固定 seed 并做双构建比对 |
