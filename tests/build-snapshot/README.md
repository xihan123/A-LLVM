# 双 Host 构建快照与增量构建

`build.yml`、`discover.yml` 和 `patch-check.yml` 默认使用 `build_strategy=auto`，支持 Linux 和 Windows 的 `mode=build`；repack 自动跳过。有可靠事件基线时，工作流比较 PR base 或 push 前一提交：只改 LLVM overlay 中少量 Pass 源码时从兼容快照恢复并由 Ninja 增量编译；触及构建配置/注册/脚本/工作流、改动超出阈值时冷构建。手动运行等没有事件基线时尝试当前精确配置的快照，再比较快照来源提交与当前提交决定是否复用，避免 dev 与默认分支间的历史配置差异永久禁用快照；未知提交及缺失、不兼容快照仍冷构建。阈值和允许增量的路径集中在 `scripts/build_snapshot.py`。手动可选 `full` 或 `incremental`；旧的 `use_snapshot=true` 仍兼容为强制增量策略。

快照仅从默认分支和 `dev` 保存。PR 可恢复默认分支的兼容快照，但不保存；快照损坏或缺失会安全回退冷构建。每个仓库提交使用独立 cache key，并用精确配置键作为 restore prefix，避免不可变 Actions cache 键阻止更新后的构建树保存。

```bash
python -m unittest discover -s tests/build-snapshot -p 'test_*.py' -v
```

测试不下载或构建 LLVM。两种宿主都用 GNU tar 的 `--posix` 格式验证时间戳及只读文件归档往返。Windows 本地需设置 `SNAPSHOT_TAR=C:\Program Files\Git\usr\bin\tar.exe`；不要将整个 Git usr/bin 提到 MSVC 的 PATH 前面。脚本仍仅依赖 Python 3.11+ 标准库。

`patch-check` 默认验证 r29-beta1 / LLVM 20 与 r30 / LLVM 21 的双 Host。填写 `ndk_tag` 和 `internal` 可改为指定 NDK 的双 Host；两者须同时填写。

`snapshot_probe` 默认 `none`；`strings` 修改 StringEncryption.cpp，`vmp` 修改 aVMP.cpp，`multi` 同时修改这两个文件及 SelfCheck.cpp、Utils.cpp。样本仅向工作区源文件追加唯一注释，不改变语义；必须启用快照，不写缓存。每个样本都经过正常编译、完整测试、ZIP 解压验证与上传，不能将样本耗时替代无修改恢复耗时。

## 快照边界

- 缓存仅包含 `llvm-project/`、`build/`、`.llvm-build-snapshot.json`。官方 NDK 和发布 ZIP 每次重新组装。
- v3 精确键包含绝对工作路径、Base revision、major、host/架构、runner 镜像、Linux 系统包版本、编译器/链接器/CMake/Ninja/Python/GNU tar 的路径、版本和二进制摘要、有效 CMake 参数、可能影响编译的环境变量、构建工作流、注册补丁、overlay CMake 文件及辅助脚本摘要。Windows 另记录 MSVC、SDK、UCRT 及 INCLUDE/LIB/LIBPATH 环境，并记录允许为空的 CL、_CL_、LINK、_LINK_ 隐式编译/链接参数。CMake 使用被记录的 Python 绝对路径。
- Pass 内容不进入兼容前缀；每个当前仓库提交附加独立 cache-key 后缀，来源提交与完整 overlay 摘要写入快照来源记录。恢复后仍同步当前提交的 overlay。
- 快照验证会再比较缓存来源提交与当前提交；如果跨度包含配置、插件注册或头文件变化，或 Pass 改动超出限制，就清理并冷构建。overlay 等构建输入中的嵌套 test/tests/docs 目录不会被当成测试或文档排除，真正的文档和测试仍不影响分类。这样即使 `auto` 的初始基线不准确，也不会因恢复旧快照而跳过必要构建。
- 清单检查所有文件的 SHA-256、大小、mtime 和权限，以及目录、符号链接目标；另检查 LLVM HEAD、实际 CMakeCache 和关键生成文件。时间戳恢复丢失精度也会拒绝复用。
- 缺失、不完整或不兼容快照只清除工作区内两个固定构建目录，再走冷构建。当前提交的补丁、配置、编译和测试错误不会触发冷构建重试。
- Actions cache 键不可覆盖。冷构建成功后也会在默认分支或 `dev` 保存快照，包括手动 `full` 策略；若缓存损坏，当前 job 会冷构建，之后的新提交会用新后缀保存有效快照。
- 生成快照清单和保存缓存仅用于优化；清单生成失败不阻断已通过测试和产物上传的构建，仅在清单步骤 outcome 为 success 时保存缓存，metrics 仍照常汇总和上传。

## 如何比较效果

1. 在默认分支或 `dev` 使用 `build_strategy=full` 运行一次，确认冷构建通过全部测试并成功保存缓存。
2. 使用一个小型 Pass-only 提交运行 `build_strategy=auto`，确认 `state.json` 中快照命中且 Ninja 只重编受影响目标。
3. 分别选择 strings、vmp、multi 样本重跑相同输入，确认缓存键不变、重编范围符合实际依赖、全部回归通过。每组三个样本 job 各小于 600 秒才达标。

每次构建上传 `build-metrics-<tag>-<host>` artifact，包含配置、样本名、命中原因、快照来源、计时及 Ninja 编译/链接输出列表。`.snapshot/strategy.json` 记录策略请求、基线、理由及改动文件/行数，prepare 将其保留到 state/report；主动冷构建也会记录分类理由。计时覆盖下载、解压、克隆、配置、同步、编译、NDK 组装、各测试、打包、包内工具验证、恢复校验和保存。`compile_work_seconds` / `link_work_seconds` 是 Ninja 任务耗时之和，不能当作并行构建的墙钟时间；总耗时以 Actions API 的 job started_at/completed_at 为准，另报告缓存未命中比例。

未压缩快照体积写入 `state.json`。压缩体积、下载/保存详情见 Actions Cache 步骤日志及仓库 Cache 页面；需要连同 runner 镜像和命中结果记录后再比较。只改变工具链、镜像或配置后发生的冷构建不算热构建样本。

包内 `NDKP-build-info.json` 记录当前仓库提交和快照来源，避免把基础快照的提交误当作当前产物版本。
