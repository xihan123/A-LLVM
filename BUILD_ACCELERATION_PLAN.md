# LLVM 构建加速计划

日期：2026-10-16（状态更新：2026-12-02）。双 Host 快照与流水线加速已实现；Linux/Windows × LLVM 20/21 四组真实 CI 性能验收未完成，不能宣称达到 600 秒目标。按 2026-12-02 用户要求，当前采用 `build_strategy=auto`：小改动增量构建、大改动冷构建。验收前关闭快照的建议属于历史决策，已由当前策略 supersede；下文保留原验收标准与历史记录。

## 10 分钟实施与验收

- 目标：Linux/Windows × LLVM 20/21，兼容快照命中后，单 Host job 从启动到测试、打包、上传完成小于 600 秒。排队、发现及独立 Release job 不计入；冷构建明确列为例外。
- 继续复用完整源码和构建目录，Windows 保留 MSVC，新增 SDK/工具版本及路径身份、GNU tar/PAX 往返检查；不改变混淆算法、后端和 Release 优化。
- 磁盘不足 20 GiB 才清理；Linux ZIP 使用 `-1`，Windows 使用 `-mx=1`，上传已压缩 ZIP 使用 `compression-level: 0`。打包后重新解压验证布局、四 ABI 和构建系统。
- `build`、`discover`、`patch-check` 均提供 `use_snapshot`，默认暂为 false；repack 不恢复快照。`patch-check` 默认四组矩阵，保留自定义 NDK 输入。
- `snapshot_probe=none/strings/vmp/multi` 提供可重复的热构建样本：在工作区源文件追加带 run ID 的注释，确保同步和编译真实发生；不修改仓库提交、不保存样本快照、不发布 Release。
- 精确键与清单格式升级为 v2，旧缓存不会误用。可信 dev/default 分支成功构建可保存，PR 只读；默认分支需建立相同配置基线后，PR 才能稳定读取默认分支缓存。
- 因打包参数改变产物，patchset 更新为 p4。现有 Release 保持不变。

预算：准备 60 秒、恢复校验 120 秒、增量编译链接 120 秒、组装测试 60 秒、打包上传 120 秒，余量 120 秒。阶段预算是目标，不是实测结论。

已确认历史 Linux 冷构建 [38751978627](https://github.com/xihan123/A-LLVM/actions/runs/38751978627) 共 98 分 38 秒，编译 5414 秒；快照压缩后 677,327,132 字节。清理磁盘 166 秒，但清理前已有约 86 GiB 可用；打包 147 秒，原有测试约 12 秒。

本地验证：Windows 快照 22 项、overlay 25 项、discovery 10 项、locate-llvm 1 项及 build-system-smoke runner 通过；GNU tar 在 Windows 实际归档往返保留纳秒级时间戳、只读 Git 对象和可执行文件属性；actionlint 通过。

完成条件：每组冷构建保存、无修改恢复及 strings/vmp/multi 三次热构建均运行完整回归；无修改恢复 C++ 编译数为零，样本仅重编真实依赖；三个修改样本各自 job 耗时均小于 600 秒。计时取 Actions API 的 started_at/completed_at，并报告未命中比例。上述真实四组验收尚未完成，因此不能宣布 CI 性能达标。

下文保留前两阶段的设计和历史验证记录。

## 目标与现状

保留当前静态链接的混淆插件和完整测试，通过复用同一 LLVM 基线的构建快照，缩短修改 Pass 后的 CI 等待时间。

| 已测项目 | 结果 |
| --- | --- |
| 历史 r30 Linux 构建 | 总计约 99 分钟，其中编译 93 分钟 |
| 历史 r30 Windows 构建 | 总计约 118 分钟，其中编译 113 分钟 |
| 本机 Windows 增量构建 | 修改 4 个 Pass 源文件后，Ninja 编译和链接约 9.9 秒 |
| 本机构建目录 / LLVM 源码 | 约 1.85 GiB / 1.92 GiB，均为未压缩大小 |
| 本机无修改检查 | `ninja -n clang clang-resource-headers`：无工作 |

历史 CI：[34327396203](https://github.com/xihan123/A-LLVM/actions/runs/34327396203)。本机结果只证明增量构建可行，不代表 CI 下载、恢复和测试的总耗时。

准备阶段已启动四组 p1 干净构建，后续状态记录在 [tests/VALIDATION.md](./tests/VALIDATION.md)。这些任务只上传最终 NDK，没有保存中间产物，不能直接充当基础快照。

## 采用的方案

在现有 `build.yml` 中增加可选的快照恢复和保存步骤，共用同一套编译、组装和测试流程。先验证 Linux，再验证 Windows；试验通过前保持默认关闭。

```text
安装宿主工具、读取 NDK 精确基线
  → 计算快照标识
  → 有兼容快照：恢复 LLVM 源码和构建目录
    无兼容快照：执行现有干净克隆和配置
  → 同步当前提交的 overlay
  → Ninja 构建 clang 和 resource headers
  → 组装当前 NDK、运行完整回归
  → 可信构建成功后保存快照和耗时记录
```

快照先使用 GitHub Actions Cache 的精确键恢复，不增加外部存储服务。失效或被淘汰时允许冷构建。先测压缩体积、恢复时间和四组矩阵的空间占用，再决定保留策略。

### 快照内容与兼容性

- 保存 `llvm-project/`、`build/` 和清单；保留源码时间戳、生成头文件、静态库、目标文件、Ninja 依赖数据库及 CMake 配置。首版保留浅克隆 Git 元数据，以维持 LLVM 版本生成逻辑。
- 不缓存官方 NDK、发布 ZIP 或用户工作区。每次仍组装当前选定的 NDK，并生成当前构建的追溯信息。
- 清单和缓存键包含：格式版本、LLVM Base revision、Host/架构、runner 镜像版本、编译器/链接器及 SDK 版本和路径、CMake/Ninja 版本、构建根路径、有效 CMake 参数、注册补丁与 overlay CMake 文件摘要。
- 普通 Pass 源码摘要和 patchset 不参与基础快照键，否则每次修改都会失去复用机会；快照中记录生成时的仓库提交和 overlay 摘要，用于追溯。恢复后必须同步本次提交的文件。
- 首版要求恢复到相同绝对路径。路径、工具链或配置不匹配时走冷构建，不改写 `build.ninja` 或放宽版本匹配。
- 仅允许受信任分支的成功构建写入基础快照；PR 构建不更新它。使用不可变精确键，不跨 LLVM 基线或 Host 模糊恢复。

### overlay 同步规则

阶段 1 已将 `apply_overlay.sh` 原先的 `cp -a` 和单向 `git apply --check` 改为可重复执行：

1. 未变化的文件保持内容和 mtime；内容变化的文件重写并更新 mtime，不能继承旧源文件时间。
2. 按清单清除已删除的 overlay 文件，只允许操作两个既定 overlay 目标目录，拒绝越界路径和不安全的链接目标。
3. 注册补丁未应用时检查并应用；已完整应用时用反向检查确认后跳过；其他状态报错。
4. 每次构建都检查当前 overlay 是否存在，维持 `build` 缺少 overlay 时失败的约束。

缓存缺失、清单不兼容或恢复不完整可以回退冷构建。当前源码的补丁、编译或测试失败必须直接报告，不能借冷构建重试掩盖错误。

## 实施顺序

| 阶段 | 工作 | 完成条件 |
| --- | --- | --- |
| 0：准备 | 核对链接方式、历史耗时、目录大小、路径约束和正在运行的 CI | 已完成；快照压缩/恢复耗时待实测 |
| 1：增量 overlay | 增加标准库 Python 同步工具，调整 `apply_overlay.sh`，补文件同步和补丁重复应用测试 | 已完成：相同内容不改 mtime；修改和删除能生效；重复应用成功，异常状态失败；验证结果见下文 |
| 2：Linux 试点 | 增加快照清单、精确键和恢复校验；在 `build.yml` 接入可选缓存和耗时统计 | 完成一次冷构建保存、一次无修改恢复、一次 Pass 修改后的热构建；所有现有测试通过 |
| 3：Windows 试点 | 验证 MSVC/SDK 路径、文件时间精度、长路径和缓存恢复 | 达到相同验收标准；不同时引入 sccache，便于定位快照问题 |
| 4：矩阵推广 | 覆盖 LLVM 20/21 × Linux/Windows，记录容量、命中率和冷/热耗时 | 四组均通过后再默认启用；保留手动禁用缓存的干净构建入口 |

第一实施单元只处理阶段 1，便于独立审查和测试。已修改的文件：

- `scripts/sync_overlay.py`：按内容同步和管理目标目录内的文件清单。
- `scripts/apply_overlay.sh`：调用同步工具，处理补丁未应用/已应用状态。
- `tests/overlay/`：临时目录测试，不依赖下载或编译完整 LLVM。
- `.github/workflows/checks.yml`、`patch-check.yml`：接入测试及相关路径触发。

阶段 2 再增加快照清单工具及其测试，修改 `build.yml`、构建元数据和文档。只增加一个是否使用快照的开关，不另建一套重复的构建工作流。

### 阶段 1 验证（2026-10-15）

- [overlay 回归](./tests/overlay/README.md)：Windows / Git Bash 25 项通过；Ubuntu / WSL 24 项通过，仅跳过 Windows junction 专项。测试在临时目录中执行，不依赖完整 LLVM。
- 原有 discovery 10 项、locate-llvm 1 项、build-system-smoke runner、Python 和 Bash 语法检查、`git diff --check` 通过。
- 注册补丁在 LLVM 20 `f142f8afe21bceb00fb495468aa0b5043e98c419`、LLVM 21 `386af4a5c64ab75eaee2448dc38f2e34a40bfed0` 的原始目标文件上通过正向检查、应用及反向检查。LLVM 20 从该提交获取目标文件，LLVM 21 从本机精确基线的 Git 对象读取。
- Windows / MSVC 真实 LLVM 21 构建树：同步当前 overlay 时仅 `Utils.cpp` 的既有注释差异触发更新；再次同步保留全部 53 个 overlay 文件及注册 CMake 文件的 mtime。Ninja 实际完成该文件编译、`Obfuscation.lib` 和 `clang.exe` 链接，没有重编其他 LLVM/Clang C++ 文件；随后无修改构建显示 `no work to do`。
- 用本次 Clang 更新本机隔离的 r29 NDK 后，字符串加密 O0/O2/Oz 检查、四 ABI 编链、CMake 和 ndk-build 冒烟通过。

本阶段不改变 Pass、编译参数或产物规则，patchset 保持 p1。未执行新的 Linux/LLVM 20 全量构建或设备测试，也尚未测量 CI 快照大小、恢复时间和冷/热构建总耗时。已有 CI 记录仍属于此前的 p1 构建，不作为本阶段提交的验证结果。

### 阶段 2 实施（2026-10-15）

已在同一 `build.yml` 接入 `use_snapshot=false` 开关、Linux 精确键恢复、完整清单校验、受信任分支成功后的保存，以及各构建阶段计时。全部现有回归保持启用。新元数据记录当前仓库提交、快照来源和当前 overlay 摘要，patchset 递增为 p2。

[快照测试与操作说明](./tests/build-snapshot/README.md)：Linux/WSL 19 项通过；Windows 18 项通过、跳过 GNU tar 专项。覆盖文件/时间戳损坏、不完整恢复、实际 CMake 配置与 LLVM 基线检查、Python 绝对路径及版本兼容性、键兼容性、编译错误透传、纳秒时间戳归档往返和构建追溯。工作流通过 actionlint 检查。

阶段 2 仍需真实 CI 完成冷构建保存、同代码恢复、单 Pass 修改恢复三轮。首次冷构建完成并成功保存前，不能报告 CI 加速比例；Linux/Windows 四组矩阵也尚未推广。

## 验收

- 无修改恢复后，不应重编 LLVM/Clang C++ 源文件；允许版本检查等必要的小型生成步骤。
- 修改单个 Pass 后，重编范围限于该源文件、真实依赖及必要链接。修改头文件、删除文件、修改 CMake/补丁都要有专门验证，避免使用旧对象。
- 修改基线、工具链、路径或构建参数时必须拒绝复用；缺失、损坏和不完整快照须明确记录原因并回退。
- 热构建与冷构建运行相同的宿主语义、四 ABI、构建系统、字符串、指纹、自校验和证书测试；VMP 设备验证仍按发布要求执行。
- 分别记录下载/解压、同步、编译、链接、测试和保存快照耗时，以及压缩前后体积。性能目标：同条件下，代表性 Pass 修改的热构建总耗时不超过冷构建的三分之一；该目标须由 CI 实测确认。
- 保留无缓存构建结果作为发布依据；缓存命中本身不是验证通过。混淆含随机性，不能以测试样本二进制逐字节相同替代语义回归。

本轮不调整混淆算法、动态插件接口或付费 runner。涉及产物的后续构建变更按 `CONTRIBUTING.md` 递增 patchset，不覆盖已有 Release。
