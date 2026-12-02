# 仓库开发约定

> 本文件是 A-LLVM 仓库的 **唯一权威约定**。任何人和任何 AI 代理在修改本仓库前必须先读本文件。
> 与 `CONTRIBUTING.md` 冲突时以本文件为准；本文件只写"必须遵守什么"，细节背景见 `DESIGN.md`、
> `ROADMAP.md`。

## 一、项目定位

A-LLVM 将带混淆 pass 的 Clang 打包进 Android NDK 布局，产物是 **第三方 Custom NDK**，不是 Google
官方构建（GPL-3.0）。

三个不可动摇的定位：

1. **叠加式**：以官方 NDK 为基座，只覆盖白名单工具和 clang resource headers，绝不重建整个 NDK。
2. **可选式**：没有混淆开关时，overlay 不执行任何 IR 变换（opt-in）。
3. **可追溯**：源码版本必须能追到 NDK 包内声明的 LLVM `Base revision`，取不到就失败。

## 三、核心约束（违反即视为破坏仓库）

| 角色       | 职责                                       | 写权限                                     |
|------------|--------------------------------------------|--------------------------------------------|
| **Lead**   | 拆任务、定作用域、仲裁冲突、最终集成与验证 | 全局（但只在冲突时介入）                   |
| **Impl**   | 实现                                       | 仅分配的文件/目录                          |
| **Verify** | 独立复算、跑回归、写证据                   | **只读**，只写自己的 `work/verify-*/` 报告 |
| **Docs**   | 文档同步                                   | 仅 `.md`                                   |

**硬规则**：一个文件同一时刻只能有一个 Impl 写。跨文件依赖（如 A 需要 B 改注册代码）由 Lead 转派给该文件的
owner，不要让 A 越界改。

每个任务结束必须给出 ≤80 行报告，含 5 节：

1. **改动文件**（含三处同步哈希）
2. **关键设计决定**（为什么这样做，放弃了什么）
3. **验证证据**（命令 + 输出摘要 + 数字）
4. **未完成 / 已知限制**（诚实清单，禁止把没做的写成做了）
5. **风险与建议下一步**

**禁止表述**：「已验证真机」「性能无影响」「完全兼容」——除非有对应证据。没有就写「未验证」。

### 3.1 构建与发布

| 编号 | 约束                                                                                 |
|------|--------------------------------------------------------------------------------------|
| C-01 | `build` 模式找不到对应 LLVM major overlay 时**失败**，不得降级。                     |
| C-02 | 读不到 `Base revision` 时**失败**，不得回退到近似 LLVM 版本。                        |
| C-03 | 无混淆开关时 overlay **不执行 IR 变换**。                                            |
| C-04 | 只覆盖白名单工具与 clang resource headers；sysroot / libc++ / compiler-rt 保持官方。 |
| C-05 | 已有 Release **不覆盖**；overlay 或构建参数变化时递增 `config/patchset.env`。        |
| C-06 | 自动发布必须等**全部 Host artifact** 完成，并生成一份总 `SHA256SUMS`。               |

### 3.2 代码同步（最容易漏的一条）

overlay 有 **三个物理副本**，改一处必须同步全部，否则构建行为与源码不一致：

```text
obfuscation/llvm-21/Transforms/Obfuscation/X.cpp    ← 手改这里
llvm-project/llvm/lib/Transforms/Obfuscation/X.cpp  ← 构建实际用这个
obfuscation/llvm-20/Transforms/Obfuscation/X.cpp    ← 兼容副本
```

`include/` 下的头文件同理（第三个路径是 `llvm-project/llvm/include/llvm/Transforms/Obfuscation/`）。

收尾必须验证三份一致：

```bash
md5sum obfuscation/llvm-20/Transforms/Obfuscation/X.cpp \
       obfuscation/llvm-21/Transforms/Obfuscation/X.cpp \
       llvm-project/llvm/lib/Transforms/Obfuscation/X.cpp
```

没有 LLVM 20 构建树时，至少保证文本一致，并在报告里 **显式标注「未编译验证」**。

### 3.3 行尾与文件形态

| 文件                                          | 规则                                                                     |
|-----------------------------------------------|--------------------------------------------------------------------------|
| `obfuscation/**/*.cpp` `*.h` `CMakeLists.txt` | LF（`.gitattributes` 强制）                                              |
| `obfuscation/**/registration.patch`           | `-text`，按二进制保真，禁止任何行尾转换                                  |
| `obfuscation/**/aVMP/vm.h`                    | 机器生成，`-diff`；用 `scripts/gen_vm_bitcode.sh` 重新生成，**禁止手改** |
| `runtime/third_party/mbedtls/**`              | `-text`，保留 vendored 原始字节                                          |
| `*.md`                                        | 历史上混用 CRLF/LF，**保持文件原有风格，禁止整文件重写**                 |

**整文件重写是本仓库最常见的破坏**。收尾自检：

```bash
git diff --numstat <file>   # 新增/删除行数应与实际改动量同量级
```

若增删行数接近文件总行数 → 行尾被改了，必须用 `git diff -w` 复查并修复。

### 3.4 依赖与语言

- Python 脚本 **只使用标准库**，不新增第三方依赖。
- Shell 脚本要求 Bash（Windows 用 Git Bash）。
- 构建用 CMake + Ninja；Windows 用 MSVC。

### 3.5 运行期安全

- 混淆参数 **只挂业务目标**，禁止写进 `CMAKE_C_FLAGS` / `CMAKE_CXX_FLAGS` 等全局变量——会污染 runtime
  helper，导致初始化循环。
- runtime helper 目标（`ndkp_cert*` / `ndkp_cse*` / `ndkp_qseg*` / `apkverify_*`） **禁止开
  CSE/cert-bind**。
- 证书读取 helper 必须 `-fno-lto -fvisibility=hidden`，且不带任何混淆参数。

## 四、常用命令

### 4.1 不依赖 NDK 的快速检查

```bash
python scripts/discover_ndk.py --dry-run --channels stable,beta,rc
python tests/discover/test_discover.py
python tests/locate-llvm/test_locate_llvm.py
python tests/overlay/test_sync_overlay.py
bash tests/build-system-smoke/test_run.sh
```

### 4.2 本地构建 clang

```bash
bash scripts/build_clang_local.sh --init   # 首次冷构建（浅克隆 llvm-project 到 base commit）
bash scripts/build_clang_local.sh          # overlay 改动后的增量重建
bash scripts/build_clang_local.sh --test   # 额外跑 build 模式测试套件
```

手工路径（先 checkout 到 NDK 的 `Base revision`，再应用 overlay）：

```bash
bash scripts/apply_overlay.sh --llvm-src "$PWD/llvm-project" --major 21
cmake -S llvm-project/llvm -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DLLVM_ENABLE_PROJECTS=clang \
  -DLLVM_OBFUSCATION_LINK_INTO_TOOLS=ON \
  -DLLVM_TARGETS_TO_BUILD="AArch64;ARM;X86"
ninja -C build clang clang-resource-headers
```

### 4.3 单模块增量编译（改 pass 时最快）

```bash
cd build && ninja lib/Transforms/Obfuscation/CMakeFiles/obj.Obfuscation.dir/<Pass>.cpp.obj
```

**注意**：`ninja: no work to do` 不代表你的改动生效。必须确认输出里出现
`Building CXX object .../X.cpp.obj`，否则可能是用了旧目标文件。

### 4.4 对已组装 NDK 的验证

```bash
bash tests/package-layout/check_layout.sh <ndk_dir> <host>
bash tests/abi-smoke/run.sh             <ndk_dir> <host>
bash tests/build-system-smoke/run.sh    <ndk_dir> <host>
bash tests/string-enc/check.sh          <ndk_dir> <host>  # host: linux-x86_64 / windows-x86_64
```

## 五、并发与协作（多代理/多人同时改仓库时）

### 5.1 写作用域

一个文件同一时刻 **只能有一个写者**。跨文件依赖（A 需要 B 的文件做注册改动）由协调者转派给该文件的
owner，不允许越界修改。

### 5.2 构建锁（共用 build/ 与 llvm-project/ 时强制）

```bash
lockbuild()   { for i in $(seq 1 120); do mkdir /tmp/ndkp-build.lock 2>/dev/null && return 0; sleep 5; done; return 1; }
unlockbuild() { rmdir /tmp/ndkp-build.lock 2>/dev/null; }
```

抢锁 → `ninja clang` → 立即解锁。抢锁失败就停下来报告， **不要裸跑 ninja**——并发 ninja 会破坏构建目录。

### 5.3 禁止操作

- 禁止 `git commit` / `git push` / `git checkout` / `git stash`，除非任务明确要求。
- 禁止修改 `config/patchset.env` 以外的方式"重新发布"同一个版本。
- 禁止在未验证时声称「真机已验证」「性能无影响」「完全兼容」。

## 六、编码风格

| 语言            | 约定                                               |
|-----------------|----------------------------------------------------|
| LLVM C++ / Bash | 两空格缩进                                         |
| Python          | 四空格缩进，`snake_case`                           |
| pass 命名       | 描述性，如 `SelfCheck.cpp`、`StringEncryption.cpp` |
| 公开宏          | `NDKP_` 前缀，定义在 `include/ndkp.h`              |

仓库 **没有**全局格式化器或 linter，遵循相邻代码即可。

## 七、测试要求

| 改动类型          | 必须执行                                                                              |
|-------------------|---------------------------------------------------------------------------------------|
| 任意 overlay 改动 | `git apply --check`、最小 clang 构建、`tests/string-enc`、受影响的 ABI 与构建系统测试 |
| 证书绑定 / 防篡改 | 额外跑 `tests/cert-bind`、`tests/anti-tamper`、`tests/fingerprint-scrub`              |
| VMP 运行期        | **必须有真机语义验证**才能发布；仅编链不算通过                                        |
| 多 major 拷贝     | 每个 major 分别在其对应 `Base revision` 上验证，不能只测一个                          |

Python 测试用 `unittest`（`test_*.py` + `test_*` 方法）；集成检查用 Bash 断言；无覆盖率阈值；回归用例加到对应功能目录。

## 八、提交与 PR

- 提交信息用 `type(scope): summary`，例如 `fix(cert-bind): handle MSYS paths`；中英文摘要均可。
- PR 必须说明：行为变化、关联 issue、执行的测试命令、覆盖的 LLVM major 与 Host、以及设备验证结果（如适用）。

## 九、给 AI 代理的额外约定

1. **动手前先读**本文件与相关的 `tests/<feature>/README.md`。
2. **改完必须自证**：构建输出、目标文件/IR 静态检查、或测试退出码。禁止只贴源码说"改好了"。
3. **报告必须包含「未完成/已知限制」一节**，诚实列出没做到的；没有真机就写"未做真机验证"。
4. **遇到跨作用域需求**（比如你只被允许改 A 文件，但需要改 B 文件才能生效），把 diff 写进报告交协调者转派，不要越界。
5. **不要用旧目标文件冒充成功**：见 §4.3 的 `no work to do` 警告。

## 十、快速排错

| 现象                             | 原因                                                           | 处理                                                     |
|----------------------------------|----------------------------------------------------------------|----------------------------------------------------------|
| 编译报 `C4003` / 宏参数不足      | `CryptoUtils.h` 的 `R`/`S`/`Ch`/`Maj` 宏与 LLVM 模板参数名冲突 | 把该 include 放到所有 LLVM 头之后，并立即 `#undef`       |
| `git apply --check` 失败         | overlay 与 base revision 不匹配，或 patch 行尾被改             | 确认 `.gitattributes` 的 `registration.patch -text` 生效 |
| 混淆参数没生效                   | CMake 去重吞掉了重复的 `-mllvm`                                | 用 `"SHELL:-mllvm ..."` 前缀                             |
| 构建目录损坏                     | 多个 ninja 并发                                                | 删 `build/` 重配，并启用 §5.2 构建锁                     |
| Windows 下 Python 打不开临时文件 | MSYS `/tmp` 与 Windows 路径不一致                              | 用 `cygpath -w` 转换                                     |

---

最后更新：2026-12-01。约束变更时必须同步更新本文件。
