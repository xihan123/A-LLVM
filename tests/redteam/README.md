# ELF 静态保护指标

脚本只依赖 Python 3 标准库，不执行输入的 `.so`，不依赖 `readelf`、
`objdump` 或 Android 设备。指标用于复算和定位变化，不合成为保护强度分数，
也不证明运行期安全、兼容性或性能。

## 单个样本与 schema 校验

在仓库根目录运行；Windows 使用 Git Bash 时，传给原生 Python 的路径应为
Windows 路径，或用 `cygpath -m` 转换：

```bash
python tests/redteam/gen_metrics.py \
  --out tests/redteam/out/sample.json build/cse-antitamper.so
python -c "import json,sys; from pathlib import Path; sys.path.insert(0,'tests/redteam'); from gen_metrics import validate_metrics; validate_metrics(json.loads(Path(sys.argv[1]).read_text(encoding='utf-8')))" \
  tests/redteam/out/sample.json
python -m unittest discover -s tests/redteam -p 'test_*.py' -v
```

`metrics.schema.json` 声明 JSON Schema Draft 2020-12。生成器在写出前使用
仓库内的标准库校验器读取该 schema 自校验；校验器仅实现本 schema 使用的
关键字，不是通用 JSON Schema 引擎。CI 的 `metrics.json` 是聚合信封，
`samples` 中的每个值单独符合该 schema。

## 指标口径

- `function_surface`：解析 `.eh_frame` 中的 CIE/FDE，按 FDE 的起始地址归属
  可执行节，计算范围大小中位数；存在 `.eh_frame_hdr` 时解码其表头和表项，
  与实际 FDE 交叉检查。FDE 是展开元数据记录，不等同于源代码函数。
- 无 `.eh_frame` 或无可用 FDE 时降级为 `method=linear_scan`、
  `confidence=low`；线性扫描只是候选函数边界估计。无展开信息本身不报错，
  但损坏的 ELF 结构或不一致的展开信息会报错，不能伪装成降级成功。
- `code_density`：只计算带执行标记的有文件内容节；每 KB 统一为每 1024
  字节。`bl` / `blr` / `br` 是 AArch64 对齐指令字的静态计数，包含可执行
  节内嵌数据误识别的可能；其他架构将这些计数标为不支持，不伪造为零。
- `entropy`：对整个文件按不重叠 4096 字节窗口计算 Shannon 熵，尾窗按
  实际长度计算；严格大于 7.5 bit/byte 的窗口，其字节数占整个文件的比率。
  高熵可来自压缩、加密或数据，不直接代表代码保护有效。
- `imports`：动态符号表中的未定义导入及反分析相关 API 家族命中；
  命中只说明有导入，不证明运行时调用，动态解析的 API 也可能漏掉。
- `strings`：连续至少 4 字节的 ASCII 可打印字符串；排除 libc、libc++、
  unwind 常见符号和运行库文本后的业务明文数是启发式值，不能精确识别
  字符串归属，也不覆盖 UTF-16、编码或运行期构造的字符串。
- `symbols`：`.dynsym` 中定义的函数符号数量，以及是否存在 `.symtab`；
  不把调试符号数量当作真实函数总数。

## CI 收集与基线

```bash
# 默认递归收集 build/ 下全部 *.so；不会自动创建或更新基线。
bash tests/redteam/run_ci.sh --tolerance 0.15

# 按相对 build-dir 的路径选择样本；可重复 --include。
bash tests/redteam/run_ci.sh --include cse-antitamper.so \
  --out-dir tests/redteam/out --tolerance 0.15

# 样本集发生变化时，先检查 JSON/Markdown，再显式记录新基线。
bash tests/redteam/run_ci.sh --build-dir path/to/build \
  --include '*.so' --baseline tests/redteam/metrics.baseline.json \
  --out-dir tests/redteam/out --update-baseline
```

`PYTHON` 可指定 Python 3 可执行文件，默认 `python`。所有相对参数路径以
调用者当前目录为准，默认 build、输出目录和基线路径以脚本位置为准。
输出为 `--out-dir/metrics.json` 与 `metrics.md`，包含样本、错误和比较结果。

基线保存每个样本的完整测量结果，样本名为相对 `build-dir` 的路径。仓库初始
基线来自当前环境已有的 `build/cse-antitamper.so`，只是可运行的比较参考，
不是三方产品排名或发布门槛。不同构建配置、架构或样本集应显式维护自己的
基线；默认扫描出其他样本时会报告缺少基线，不会悄悄忽略它们。

对六组指标内的标量汇总值，比较 `abs(current-baseline) >
tolerance * abs(baseline)`，双向变化都报告；基线为零时任何非零变化超差。
方法、置信度、支持状态、布尔值及 ELF 架构变化不应用数值容差；分节汇总值也
参与比较，节地址不比较。窗口明细、字符串列表、
文件路径及 SHA-256 等观察/来源信息不做数值漂移比较。新增或缺失样本、
指标结构变化也会失败。更新基线须全部样本解析和校验成功。

| 退出码 | 含义 |
| --- | --- |
| 0 | 比较通过，或显式更新基线成功 |
| 1 | 指标超差、样本增减，或样本 ELF 损坏（含节头被清零） |
| 2 | 参数、输出路径、基线等配置错误，或没有匹配的 `.so` |

单样本生成器使用退出码 `0` 表示成功，`1` 表示样本/校验失败；参数用法错误
由 argparse 返回 `2`。参数错误、基线与报告路径冲突或无法写输出目录时，
不保证报告文件存在；路径冲突会在写入前直接拒绝。

## 必须硬失败的负例：清零节头

此策略有意要求节头存在：部分可被装载的无节头 ELF 也会拒绝分析，避免把
不可计算的分节指标当成零。该负例与合法的无 `.eh_frame` 样本不同。
以下只修改临时副本；同时覆盖 ELF32/64 和端序的回归测试见 `test_metrics.py`。

```bash
python -c "import struct; from pathlib import Path; p=Path('build/cse-antitamper.so'); d=bytearray(p.read_bytes()); e='<' if d[5]==1 else '>'; wide=d[4]==2; struct.pack_into(e+('Q' if wide else 'I'),d,40 if wide else 32,0); struct.pack_into(e+'H',d,60 if wide else 48,0); o=Path('tests/redteam/out/no-section-headers.so'); o.parent.mkdir(parents=True,exist_ok=True); o.write_bytes(d)"
status=0
python tests/redteam/gen_metrics.py \
  --out tests/redteam/out/invalid.json tests/redteam/out/no-section-headers.so || status=$?
test "$status" -eq 1
```

真实无展开信息的三方样本（例如 `libjiagu_vip.so`）可用同一命令独立测量；
未持有该二进制时，单测只验证构造的合法无 `.eh_frame` ELF 降级行为，
不声称验证过该产品。这里只做静态文件测试，未做真机验证。
