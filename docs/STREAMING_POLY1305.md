# 分段 Poly1305 认证输入

> 历史实验快照（旧批次 p38，不是 release）。该批次的实现归入唯一的 [p32 未发布候选](P32_CANDIDATE.md)。
> 下文“本轮”“当前”“候选”和验证结论限于原记录的冻结输入与日期，不代表整包当前验收；旧批次名、路径、哈希及测量数据保持原样。

日期：2026-11-26（Asia/Shanghai）。本轮是 LLVM 20/21 本地候选优化，未发布、提交或推送。
保留已有 p32–p37 修改与冻结证据，没有覆盖已安装 p31 NDK、改动 QDReaderHook 工作区或
扩展 HMAC/HKDF、JNI、密钥缓存及明文生命周期。工作证据位于 `work/p38-streaming-poly1305/`，
`work/` 不随 Git 提供。

## 实现与合同

`runtime/cse_crypto.h` 及 LLVM 20/21 两份 overlay 头逐字节相同。
`auth()` 不再构造完整 `AAD + padding + ciphertext + padding + lengths` 临时 vector。
它保留一个 40 字节的 `Poly1305State`，先后吸收 AAD 字段、密文字段和固定 16 字节长度块，
最后只做一次原有约简及 tag 加法。原 26-bit limb 的乘法、进位、模约简和 tag 输出算术保持不变。

`poly1305_part` 是专用字段输入，不能作为任意切点的通用 update API：AEAD 字段的末块
先补零到 16 字节，再在第 16 字节追加 Poly1305 的 1；独立 primitive 的末块在实际长度处
追加 1。多个字段共用同一个累加器，不把它们分别算成短消息。零长度字段不加入额外块，
允许 AAD/data 为 null；长度块总是吸收一次。原独立 `poly1305()` 入口也保留。

原 `size_t` 向上取整及 AAD/密文合计长度的 overflow 检查保留，越界先 `abort()`。
`open()` 仍先认证并常时比较全部 16 字节 tag，成功后才解密；错误 tag、AAD 或密文不会修改
调用方 data。wire 格式、派生规则、nonce 和认证频次未改变。

one-time key 的 64 字节 ChaCha 首块、17 字节块缓冲和 16 字节长度缓冲仍通过 volatile wipe
清零，结束时明确擦除保存 r/h 的整个状态。未延长密钥缓存生命周期。
这说明源代码拥有的缓冲被擦除，不保证所有编译器产生的寄存器与 spill 副本均被清零。
VMP namespace 和 primitive 的 noinline 边界保留，未把 shared primitive 隐式纳入 VM。

## 移除的临时分配

对旧头和候选头使用同一份 `crypto_auth_probe.cpp`、同一主机编译器与输入，在 `measured_auth`
调用前后计数 `operator new` 的调用与请求字节。调用方 AAD/data vector 在计数开始前构造。
旧版每次 auth 请求一次完整 MAC vector，候选每次为 **0 次、0 字节**。
另外核对 ARM64 隔离 auth 对象的未解析符号：候选没有 new/delete/malloc/calloc/realloc 引用。
结论只针对 auth，HMAC/HKDF 和调用方缓冲仍有原有分配。

| 认证输入 | 旧版每次临时 MAC 请求 | 候选 auth 临时 heap 请求 |
|---|---:|---:|
| 普通 CSE，40 字节 AAD、16 字节对齐 capacity | capacity + 64 | 0 |
| QSEG 目录，32 字节 AAD、已对齐目录密文 | directoryBytes + 48 | 0 |
| QSEG chunk，64 字节 AAD | roundUp16(storedBytes) + 80 | 0 |
| 65536 字节未压缩 chunk | 65616 字节 | 0 |

这些是原 vector 请求字节，不是整个进程的分配峰值、PSS 或 RSS。
压缩 QSEG chunk 按 stored 密文长度计算，不能按恢复后的 resource 长度计算。

## 独立差分与拒绝验证

`host-crypto-final-v3/results.json` 记录固定旧头与新头在 g++ 16.2.0 的 O2/Os 四种构建。
每种运行 333 组输入，AEAD tag 对照未修改的 Python `seal_cse.tag()` 大整数 Poly1305，
独立 primitive tag 对照大整数实现。333 是不同输入数，四种构建共执行 1332 次对照，
不能称为 1332 个不同场景。

AAD/密文的 0/1/15/16/17/31/32/63/64/65 字节做完整笛卡尔积并使用三个不同确定性输入。
另外覆盖 CSE/QSEG 的 32/40/64 字节 AAD，1024、65535/65536/65537、
1048575/1048576/1048577 和 16777216 字节密文，以及大 AAD 与跨字段边界。
0 长度显式传 null。四种构建全部匹配 oracle，并分别证明旧 auth 一次分配、新 auth 零分配。

长度检查使用单独进程，将 SIGABRT 转为专用状态 77；正常返回为状态 2，signal 安装失败为
状态 4，空指针崩溃也不能冒充 77。旧/新 O2/Os 的五种 overflow 输入共 20 次均严格返回 77。

`crypto_test.cpp` 保留 RFC 8439 AEAD 和 RFC 5869，新增 RFC 8439 独立 Poly1305 向量。
AAD 10 种边界 × 密文 14 种边界共 140 组，逐组校验坏 tag/AAD/密文拒绝且 data 原值保持，
再校验正常解密。每组使用一个 tag 位篡改，RFC AEAD 代表样例额外遍历全部 16 个 tag 字节。
`runtime_crypto_driver.cpp` 的 140 组对应输入调用实际 `vmp::open`，保留原 derive/HMAC
差分；一个代表样例遍历全部 tag 字节。避免在每种长度重复整个常时比较测试。

可复现主机命令：

```powershell
python work/p38-streaming-poly1305/validate_crypto.py `
  --output work/p38-streaming-poly1305/<new-output> `
  --android-clang work/p38-streaming-poly1305/candidate-ndk/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe
python tests/cse-hardened/test_seal_cse.py
```

输出目录要求新建，以免覆盖已有证据。命令、源与产物 hash、oracle 和全部对照输出均保留。

## 代码大小的取舍

同一 p38 Clang、目标 Android AArch64 API 26、无 LTO、相同编译选项，仅替换冻结旧头或候选头。
`NDKP_CRYPTO_SIZE_ONLY` 去掉测试驱动、分配计数及 main，只保留真实 auth 包装入口和它所需
的 header 实例化。统计该对象全部 `.text*`，同时披露对象文件大小：

| 优化 | 旧 text | 新 text | text 变化 | 旧对象文件 | 新对象文件 |
|---|---:|---:|---:|---:|---:|
| O2 | 2760 | 2980 | +220 | 6888 | 6232 |
| Oz | 2116 | 1840 | -276 | 10304 | 6920 |

对象文件减少也包含 vector 模板、符号/重定位表等变化，不能只报对象净减而隐去 O2 text 增长。
这是隔离 auth 的 codegen 结果，不等于最终 runtime、VM、SO 或 APK 净变化，也不承诺缩包。

## 设备认证耗时探针

`auth-benchmark-final/` 的两个独立 profile 各将旧/新实现链入同一个 ELF：用不同 C++ namespace
隔离 COMDAT，noinline 包装、O2、无 LTO，同一 p38 Clang、Android AArch64 API 26。native profile 使用普通 primitive，
`primitive-noinline` profile 定义 `NDKP_CSE_VMP` 保留运行时 primitive 边界，但未执行 VM lowering。
两者测量 `CLOCK_MONOTONIC` 的 auth 调用经过时间，包含调度和旧分配，不是进程 CPU 时间；
不包含派生、VM 解释执行、APK 复查或业务启动。

固定 40 字节 AAD 与 32/128/1024/65536 字节 data，循环分别 100000/50000/10000/256 次。
三轮交替旧/新执行顺序，每次变化 nonce，并把 tag 写入累计 checksum，阻止整个调用被消除。
每对结果必须 tag 和 checksum 相同；输出每批次数、耗时、checksum 和 tag。
未绑定 CPU 或控制热状态，交替顺序只能减少部分顺序偏差，三个样本不能代表长期负载。

`auth-benchmark-device/results.json` 保存单台 OnePlus 7、arm64-v8a、4 KiB page 的结果。
设备报告 API 37，但 fingerprint 为 Android 12，不能作为标准 API 37 兼容性证据。
每个 profile 有 24 行（3 轮 × 4 种 data 长度 × 旧/新），全部配对 tag/checksum 相同并正常退出。
下表是各版本三批的单次摊销耗时中位数，单位 ns/auth；比值为新中位数/旧中位数。

| profile | data 字节 | 旧 ns/auth | 新 ns/auth | 新/旧 |
|---|---:|---:|---:|---:|
| native | 32 | 453.2 | 424.7 | 0.937 |
| native | 128 | 645.1 | 614.0 | 0.952 |
| native | 1024 | 2409.3 | 2353.9 | 0.977 |
| native | 65536 | 141996.1 | 127507.8 | 0.898 |
| primitive-noinline | 32 | 499.6 | 424.0 | 0.849 |
| primitive-noinline | 128 | 694.1 | 601.0 | 0.866 |
| primitive-noinline | 1024 | 2544.4 | 2154.2 | 0.847 |
| primitive-noinline | 65536 | 145933.6 | 114492.2 | 0.785 |

这些样例未观察到小记录的耗时回退，但只能说明此次运行；不能推出普遍性能、VM 执行或应用启动收益。

## 消费者回归矩阵

主代理对冻结候选执行以下检查。设备检查使用上述单台 arm64 设备，普通/QSEG APK 都是
本轮重新生成的测试 fixture。`expected-exit-signature` 只证明指定子进程退出合同，不能唯一
归因到某个 native 失败点。

| 范围 | 本轮结果 | 证据 |
|---|---|---|
| LLVM 20/21 主机检查 | 每 major 的 roundtrip、lifetime、string、4 ABI、build-system 均退出 0；CSE Python 14、QSEG Python 236 通过 | `host-commands.json` 及各日志 |
| LLVM 21 CSE native | O0/O2/Oz 无 LTO、O2 full/thin LTO；strip、unsealed、tamper、package、private process、hostile libc 与无效配置均通过 | `cse-native.log` |
| LLVM 21 CSE VMP runtime | 上述矩阵及 native/VMP 140 组 open 差分通过；保留 selfcheck/post 及 bytecode 不变检查 | `cse-vmp.log` |
| LLVM 20 CSE native，工作适配器 | 五种 O/LTO 组合及 strip、unsealed、tamper、package、private process、hostile libc 和无效配置均通过 | `core20-final-commands.json`、`cse20-native-final.log` |
| CSE scoped | 22 个设备用例通过，含 O0/O2、strip、guard/tag、签名与 private process | `cse-scoped/results.json` |
| QSEG lifetime | O0/O2 设备语义与生命周期检查通过 | `qseg-lifetime/results.json` |
| QSEG scoped | 10 个设备用例通过，含权限、释放、分配失败及认证拒绝 | `qseg-scoped-device/results.json` |
| 普通 integrity APK | baseline/protected 两个正例通过；wrong-signer 与 tampered-vm 两个预期拒绝通过 | `normal-integrity-p38/device-results.json` |
| QSEG integrity APK | 两个正例与 15 个预期拒绝通过，含目录/chunk/raw VM AEAD 与已认证无效数据 | `qseg-integrity-p38/device-results.json` |
| 最终 APK 静态检查 | 普通 22 项中 18 通过、4 因不适用跳过；QSEG 22 项全通过 | `normal-apk-host.log`、`qseg-apk-host.log` |
| 生成 JNI 入口复查 | 普通/QSEG 各 8 个设备用例通过 | `normal-jni/recheck-device-results.json`、`qseg-jni/recheck-device-results.json` |

LLVM 20 首次设备编译误选候选目录中的 LLVM 21 resource headers，出现 `__mfp8`/NEON 编译错误。
主代理在候选测试布局中换成刚构建的 LLVM 20 include，并保留唯一 resource 目录 20 后重试。
该布局仍使用原 NDK 21 的 compiler-rt，是 **local test-layout**，不是完整 NDK 20 发布包。
重试已通过 RFC/140 组 crypto、regions、SHA、VM decoder、raw termination 和 exact-read；随后
原 runner 的 IR 检查因要求 LLVM 21 p36 共享 helper 而停止，原失败日志保留。

LLVM 20 原有 lowering 仍为每条记录一个 decoder。本轮工作目录中的
`device_test_llvm20.py` 固定原 runner hash，只将共享 helper 形状断言替换为对应的逐条检查：
独立 once state、两个 acquire load、0→1 cmpxchg、release 发布 2、同 ordinal region 的 module
调用、输出/state 配对及 lazy 调用。原 ABI/module guard 与所有构建、strip、篡改、绑定和拒绝
矩阵保持。保存的 LLVM 20 IR 通过，六种破坏上述检查的变异均拒绝；该适配器只用于 native 20。
主代理完成完整适配后设备套件，退出 0，耗时 26.549 秒；命令保存在
`core20-final-commands.json`，产物和五份 IR 在新目录 `cse20-native-final/`，完整日志为
`cse20-native-final.log`。这是保留原功能验收的适配套件通过，不声称原共享-helper 断言通过，
也未验证 LLVM 20 的 VMP runtime。

## 工具链与最终范围

- LLVM 21 exact base：`2d287f51eff2a5fbf84458a33f7fb2493cf67965`。
- LLVM 20 exact base：`f142f8afe21bceb00fb495468aa0b5043e98c419`。
- 候选 21 Clang SHA256：`b8102fce6154be8dd2678e511bd431ad797c22e8381c7e9d4216c60decff9fd1`。
- 候选 20 Clang SHA256：`c2971abca01b30cc00caff812b581436d6e207d83ca8919998b6bb68efae5210`。
- 三份候选 crypto 头 SHA256：`cd01f89809eeb42c950d84dc0d426f5f26ca52e8bb914c67a66a234b123c822f`。

主代理完成两 major 精确 base apply-check、overlay 和重建，并负责 native/VMP、scoped、
QSEG 及普通/QSEG integrity 实际 APK 的编排与设备执行。最终矩阵、编译输入、产物和外部
保全证据由本轮 summary/freeze 记录，不改写旧 p37 的149项冻结证据。

原 `host-crypto-final/` 分配探针的 delete 被 GCC 内联后触发 mismatched-new-delete 诊断，
给测试 replacement delete 添加 noinline 后重跑。v2 的 oracle、分配和尺寸结果有效，但原
overflow runner 只检查非零退出，不能排除普通返回或空指针崩溃，未作为最终长度验证。
v3 改为 SIGABRT 专用状态并完整重跑；前两轮记录保留，未改记为通过。

本批没有重新构建完整 QD 业务 APK、测量 PSS 或普遍启动性能，也未扩展 HMAC/HKDF、JNI
尾部合并或业务明文回收。完整 APK 认证、once/scoped/QSEG 生命周期以及 p37 来源路径合同
继续保留。离线公开输入、运行时明文读取、同进程任意修改和检查与使用竞态的边界未改变。
