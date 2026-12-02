//===- ObfuscationPassManager.cpp -----------------------------------------===//
//
//                     The LLVM Compiler Infrastructure
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "llvm/Transforms/Obfuscation/ObfuscationPassManager.h"
#include "llvm/Transforms/Obfuscation/SegmentedData.h"
#include "llvm/Transforms/Obfuscation/Watchdog.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Transforms/Obfuscation/ObfuscationOptions.h"
#include "llvm/Transforms/Obfuscation/aVMP/aVMP.h"
#include "llvm/Transforms/Obfuscation/CryptoUtils.h"
#include "llvm/ADT/Twine.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Support/Base64.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Transforms/Obfuscation/LegacyLowerSwitch.h"
#include <cstdint>
#include <vector>

#define DEBUG_TYPE "ir-obfuscation"

using namespace llvm;

namespace llvm {
// 定义在 ObfuscationOptions.cpp：-irobf-indbr-scope / -irobf-icall-scope 的显式指定与取值。
bool isIndBrScopeConfigured();
bool isICallScopeConfigured();
bool isIndBrScopeNone();
bool isICallScopeNone();
bool isFridaInotifyEnabled();
ModulePass *createFridaInotifyPass();
} // namespace llvm

static cl::opt<bool>
EnableIRObfuscation("irobf", cl::init(false), cl::NotHidden,
                    cl::desc("Enable IR Code Obfuscation."), cl::ZeroOrMore);
static cl::opt<bool>
EnableIRObfuscationDebug("irobf-debug", cl::init(false), cl::NotHidden,
                         cl::desc("Enable debug output for obfuscation."),
                         cl::ZeroOrMore);

static cl::opt<bool>
EnableIndirectBr("irobf-indbr", cl::init(false), cl::NotHidden,
                 cl::desc("Enable IR Indirect Branch Obfuscation."),
                 cl::ZeroOrMore);
static cl::opt<uint32_t>
LevelIndirectBr("level-indbr", cl::init(0), cl::NotHidden,
                cl::desc("Set IR Indirect Branch Obfuscation Level."),
                cl::ZeroOrMore);

static cl::opt<bool>
EnableIndirectCall("irobf-icall", cl::init(false), cl::NotHidden,
                   cl::desc("Enable IR Indirect Call Obfuscation."),
                   cl::ZeroOrMore);
static cl::opt<uint32_t>
LevelIndirectCall("level-icall", cl::init(0), cl::NotHidden,
                  cl::desc("Set IR Indirect Call Obfuscation Level."),
                  cl::ZeroOrMore);

static cl::opt<bool>
EnableIndirectGV("irobf-indgv", cl::init(false), cl::NotHidden,
                 cl::desc("Enable IR Indirect Global Variable Obfuscation."),
                 cl::ZeroOrMore);
static cl::opt<uint32_t>
LevelIndirectGV("level-indgv", cl::init(0), cl::NotHidden,
                cl::desc("Set IR Indirect Global Variable Obfuscation Level."),
                cl::ZeroOrMore);

static cl::opt<bool>
EnableIRFlattening("irobf-fla", cl::init(false), cl::NotHidden,
                   cl::desc("Enable IR Control Flow Flattening Obfuscation."),
                   cl::ZeroOrMore);
static cl::opt<uint32_t>
LevelIRFlattening("level-fla", cl::init(0), cl::NotHidden,
                  cl::desc("Set IR Control Flow Flattening Obfuscation Level."),
                  cl::ZeroOrMore);

static cl::opt<bool>
EnableIRStringEncryption("irobf-cse", cl::init(false), cl::NotHidden,
                         cl::desc("Enable IR Constant String Encryption."),
                         cl::ZeroOrMore);

// 字符串加密强化（默认关 ⇒ 与基线逐字节一致）。
// perkey：per-string 密钥由隐藏 pepper（分片存储）+ 串 id 经 ChaCha8 派生，密文表
//         不再内联密钥；消除"密钥与密文相邻可离线还原"的缺陷。
static cl::opt<bool>
EnableStrPerKey("irobf-cse-perkey", cl::init(false), cl::NotHidden,
                cl::desc("Harden -irobf-cse: derive per-string keys from a hidden "
                         "split pepper via ChaCha8 (no key stored inline)."),
                cl::ZeroOrMore);
static cl::opt<bool> EnableCsePhiEdges(
    "irobf-cse-phi-edges", cl::init(false), cl::NotHidden,
    cl::desc("Decode direct protected-global PHI inputs on their selected ordinary CFG edges."));
static cl::opt<bool> EnableStrHardened(
    "irobf-cse-hardened", cl::init(false), cl::NotHidden,
    cl::desc("Opt-in arm64 Android CSE AEAD and post-link code binding."));
static cl::opt<bool> EnableStrScoped(
    "irobf-cse-scoped", cl::init(false), cl::NotHidden,
    cl::desc("Use per-invocation readonly mappings for NDKP_CSE_SCOPED functions (CSE v1)."));
// bind：把运行期包名（/proc/self/cmdline）哈希折进 pepper；错包名 → 解出乱码
//       （非分支、无可 patch 的 if）。bind 蕴含 perkey。
static cl::opt<bool>
EnableStrBind("irobf-cse-bind", cl::init(false), cl::NotHidden,
              cl::desc("Harden -irobf-cse: bind decryption to the running app's "
                       "package name (non-branch, fail-closed). Implies "
                       "-irobf-cse-perkey; requires -irobf-cse-bind-package."),
              cl::ZeroOrMore);
// bind 的期望包名（构建期）。bind 开但此项空 ⇒ StringEncryption 里 fail-closed 报错。
static cl::opt<std::string>
StrBindPackage("irobf-cse-bind-package", cl::init(""), cl::NotHidden,
               cl::desc("Expected Android package name to bind string decryption "
                        "to (e.g., com.example.app). Used with -irobf-cse-bind."),
               cl::ZeroOrMore);

static cl::opt<bool>
EnableIRConstantIntEncryption("irobf-cie", cl::init(false), cl::NotHidden,
                              cl::desc("Enable IR Constant Integer Encryption."),
                              cl::ZeroOrMore);
static cl::opt<uint32_t>
LevelIRConstantIntEncryption("level-cie", cl::init(0), cl::NotHidden,
                             cl::desc("Set IR Constant Integer Encryption Level."),
                             cl::ZeroOrMore);

static cl::opt<bool>
EnableIRConstantFPEncryption("irobf-cfe", cl::init(false), cl::NotHidden,
                             cl::desc("Enable IR Constant FP Encryption."),
                             cl::ZeroOrMore);
static cl::opt<uint32_t>
LevelIRConstantFPEncryption("level-cfe", cl::init(0), cl::NotHidden,
                            cl::desc("Set IR Constant FP Encryption Level."),
                            cl::ZeroOrMore);

static cl::opt<bool>
EnableIdaDetect("irobf-idadetect", cl::init(false), cl::NotHidden,
                cl::desc("Enable IR Debugger Detection Injection."),
                cl::ZeroOrMore);

static cl::opt<bool>
EnableTimeDetect("irobf-timedetect", cl::init(false), cl::NotHidden,
                 cl::desc("Enable IR Time-based Debugger Detection Injection."),
                 cl::ZeroOrMore);

static cl::opt<bool>
EnableRootDetect("irobf-rootdetect", cl::init(false), cl::NotHidden,
                 cl::desc("Enable IR Root Detection Injection."),
                 cl::ZeroOrMore);

static cl::opt<bool>
EnableVmProtectDetect("irobf-vmdetect", cl::init(false), cl::NotHidden,
                      cl::desc("Enable IR Emulator/VM Detection Injection."),
                      cl::ZeroOrMore);

static cl::opt<bool>
EnableBanDump("irobf-bandump", cl::init(false), cl::NotHidden,
              cl::desc("Enable IR Anti-Dump Injection."),
              cl::ZeroOrMore);

static cl::opt<bool>
EnableHideMaps("irobf-hidemaps", cl::init(false), cl::NotHidden,
               cl::desc("Enable IR /proc/self/maps Hiding Injection."),
               cl::ZeroOrMore);

static cl::opt<bool>
EnableFakeMaps("irobf-fakemaps", cl::init(false), cl::NotHidden,
               cl::desc("Enable IR Fake /proc maps Injection."),
               cl::ZeroOrMore);

static cl::opt<bool> StrictMainEntry(
    "irobf-main-entry-strict", cl::init(false), cl::NotHidden,
    cl::desc("Fail if requested main-only detections have no defined main in "
             "this translation unit; does not enable any detection."));

// -irobf-detect-entry 的当前取值。该 cl::opt 定义在 DetectUtils.cpp，此处只按名字
// 从全局注册表读取，不重复注册。
static bool isDetectEntryMainOnly() {
  auto &Options = cl::getRegisteredOptions();
  auto It = Options.find("irobf-detect-entry");
  if (It == Options.end() || It->second->getNumOccurrences() == 0)
    return false; // 未注册或未显式指定 ⇒ 默认 auto（非 main 策略）
  // 该选项在 DetectUtils.cpp 中的类型是 cl::opt<std::string>；仅读值，不改注册。
  return static_cast<cl::opt<std::string> *>(It->second)->getValue() == "main";
}

static bool checkMainOnlyOptions(Module &M) {
  Function *Main = M.getFunction("main");
  if (Main && !Main->isDeclaration())
    return true;
  // 入口策略 auto（默认）/ctor/jni 会把检测注入 ELF 构造器或 JNI_OnLoad，本 TU 没有
  // main 是正常情况，不能告警；只有历史模式 -irobf-detect-entry=main 才保留
  // "无 main 则跳过"的逐条告警与 -irobf-main-entry-strict 的硬失败。
  if (!isDetectEntryMainOnly())
    return false;
  const struct {
    bool Enabled;
    const char *Flag;
  } Options[] = {{EnableIdaDetect, "-irobf-idadetect"},
                 {EnableTimeDetect, "-irobf-timedetect"},
                 {EnableRootDetect, "-irobf-rootdetect"},
                 {EnableVmProtectDetect, "-irobf-vmdetect"},
                 {EnableBanDump, "-irobf-bandump"},
                 {EnableHideMaps, "-irobf-hidemaps"},
                 {EnableFakeMaps, "-irobf-fakemaps"}};
  bool Requested = false;
  for (const auto &Option : Options) {
    if (!Option.Enabled)
      continue;
    Requested = true;
    errs() << "[A-LLVM] warning: " << M.getModuleIdentifier() << ": " << Option.Flag
           << " skipped: no defined main in this translation unit (TU scope)\n";
  }
  if (Requested && StrictMainEntry)
    report_fatal_error(Twine("-irobf-main-entry-strict: ") + M.getModuleIdentifier() +
                       ": requested main-only detections have no defined main "
                       "in this translation unit (TU scope)");
  return false;
}

// 代码完整性自校验：对 VMP（-irobf-vmp）产出的每函数字节码 blob（gv_code_seg_<fn>）
// 注入加载期哈希校验，检测到篡改即终止。只在有被虚拟化函数时生效，否则 no-op。
static cl::opt<bool>
EnableSelfCheck("irobf-selfcheck", cl::init(false), cl::NotHidden,
                cl::desc("Enable IR Self Integrity Check Injection "
                         "(verifies VMP bytecode blobs; requires -irobf-vmp)."),
                cl::ZeroOrMore);

static cl::opt<bool>
EnableSelfCheckEntry("irobf-selfcheck-entry", cl::init(false), cl::NotHidden,
                     cl::desc("Recheck the current VMP bytecode at each entry "
                              "(requires -irobf-selfcheck and -irobf-vmp)."),
                     cl::ZeroOrMore);

bool llvm::isSelfCheckEntryEnabled() { return EnableSelfCheckEntry; }

// 阶段 2 VMP（函数级虚拟化）。被虚拟化的函数通过注解（ndkp.vmp / "vmp"）或
// -irobf-vm_functions= 指定；VMP 要求 -frtti -fno-exceptions（见 include/ndkp.h）。
static cl::opt<std::string>
VMFunctions("irobf-vm_functions", cl::init(""), cl::NotHidden,
            cl::desc("Specify VMP protected functions, separated by semicolon "
                     "(e.g., func1;func2;func3)."),
            cl::ZeroOrMore);
static cl::opt<bool>
EnableVMProtect("irobf-vmp", cl::init(false), cl::NotHidden,
                cl::desc("Enable VMProtect (function-level virtualization)."),
                cl::ZeroOrMore);
static cl::opt<bool>
ForceNoInline("irobf-vmp-noinline", cl::init(false), cl::NotHidden,
              cl::desc("Force disable inlining for all functions in VMP."),
              cl::ZeroOrMore);
static cl::opt<bool>
StrictVMProtect("irobf-vmp-strict", cl::init(false), cl::NotHidden,
                cl::desc("Fail compilation unless every selected VMP function is virtualized."),
                cl::ZeroOrMore);
static cl::opt<bool>
PostVMProtect("irobf-vmp-post", cl::init(false), cl::NotHidden,
              cl::desc("Harden verified VMP native IR after size optimization."),
              cl::ZeroOrMore);

// APK 签名证书绑定：把运行期 APK 签名证书 SHA-256 派生的 128-bit 混合值折进 CSE 字符串
// pepper 与 VMP 函数密钥。产物仅在被 -irobf-cert-file 指定证书签名时才正确运行（非分支、
// fail-closed）。运行期证书读取由 app 侧链接 runtime/ndkp_apkcert.cpp 提供。
static cl::opt<bool>
EnableCertBind("irobf-cert-bind", cl::init(false), cl::NotHidden,
               cl::desc("Bind decryption to the APK signing certificate (folds into "
                        "-irobf-cse strings and the VMP function key; non-branch, "
                        "fail-closed). Requires -irobf-cert-file; the app links "
                        "runtime/ndkp_apkcert.cpp."),
               cl::ZeroOrMore);
// 期望签名证书（构建期），DER 编码；其 SHA-256 在构建期折入。bind 开但此项空/不可读 ⇒
// StringEncryption/CertBind 取值时 fail-closed 报错。
static cl::opt<std::string>
CertBindFile("irobf-cert-file", cl::init(""), cl::NotHidden,
             cl::desc("Path to the expected signer certificate in DER form (PEM also "
                      "accepted); its SHA-256 is folded at build time. Used with "
                      "-irobf-cert-bind."),
             cl::ZeroOrMore);

bool llvm::isIRObfuscationDebugEnabled() { return EnableIRObfuscationDebug; }

std::string llvm::getVMFunctionsList() { return VMFunctions; }
bool llvm::isForceNoInlineEnabled() { return ForceNoInline; }
bool llvm::isVMProtectEnabled() { return EnableVMProtect; }
bool llvm::isVMProtectStrictEnabled() { return StrictVMProtect; }

// bind 蕴含 perkey：开启包名绑定即启用 ChaCha8 派生密钥路径。
bool llvm::isCsePerKeyEnabled() { return EnableStrPerKey || EnableStrBind || EnableStrHardened; }
bool llvm::isCseHardenedEnabled() { return EnableStrHardened; }
bool llvm::isCsePhiEdgesEnabled() { return EnableCsePhiEdges; }
bool llvm::isCseScopedEnabled() { return EnableStrScoped; }
bool llvm::isCseBindEnabled() { return EnableStrBind; }
std::string llvm::getCseBindPackage() { return StrBindPackage; }

// ---- APK 签名证书绑定（-irobf-cert-bind / -irobf-cert-file）构建期证书摘要 ----
// 首次取值时读文件→（PEM 则转 DER）→SHA-256→派生 128-bit 混合值并缓存。混合公式与
// 运行期 runtime/ndkp_apkcert.cpp（及 stringarmor2 jni.cpp initCertMix）逐字节一致：
//   lo = le64(sha[0:8]) ^ le64(sha[16:24]); hi = le64(sha[8:16]) ^ le64(sha[24:32])。
static bool CertMixReady = false;
static uint64_t CertMixLo = 0, CertMixHi = 0;

// 若缓冲是 PEM（含 "-----BEGIN"），抽取首个 BEGIN..END 之间的 base64 主体解码为 DER；
// 否则原样返回。令 -irobf-cert-file 既接受 keytool -exportcert 的 DER，也接受 PEM。
static std::vector<uint8_t> ndkpPemToDerIfNeeded(StringRef Bytes) {
  size_t P = Bytes.find("-----BEGIN");
  if (P == StringRef::npos)
    return std::vector<uint8_t>(Bytes.bytes_begin(), Bytes.bytes_end());
  size_t HdrEnd = Bytes.find('\n', P);
  if (HdrEnd == StringRef::npos)
    report_fatal_error("-irobf-cert-file: malformed PEM (no header newline)");
  size_t End = Bytes.find("-----END", HdrEnd);
  StringRef Body = Bytes.substr(HdrEnd + 1,
                                (End == StringRef::npos ? Bytes.size() : End) -
                                    (HdrEnd + 1));
  std::string B64;
  for (char C : Body)
    if (C != '\n' && C != '\r' && C != ' ' && C != '\t')
      B64.push_back(C);
  std::vector<char> Out;
  if (Error E = decodeBase64(B64, Out)) {
    consumeError(std::move(E));
    report_fatal_error("-irobf-cert-file: PEM base64 decode failed");
  }
  return std::vector<uint8_t>(Out.begin(), Out.end());
}

static void ensureCertMix() {
  if (CertMixReady)
    return;
  CertMixReady = true; // 只算一次（即便下面 report_fatal_error 也不会再进）。
  if (!EnableCertBind)
    return;
  // 先落到 std::string：cl::opt<std::string> 仅经用户定义转换给出 std::string，直接对其调
  // .empty() 或再隐式转 Twine/StringRef 需两次用户转换（不允许）。与本文件 BindPackage 同法。
  const std::string File = CertBindFile;
  if (File.empty())
    report_fatal_error("-irobf-cert-bind requires -irobf-cert-file=<cert.der>");
  ErrorOr<std::unique_ptr<MemoryBuffer>> Buf = MemoryBuffer::getFile(File);
  if (!Buf)
    report_fatal_error(Twine("-irobf-cert-file: cannot read '") + File + "'");
  std::vector<uint8_t> Der = ndkpPemToDerIfNeeded((*Buf)->getBuffer());
  if (Der.empty())
    report_fatal_error("-irobf-cert-file: empty certificate");
  CryptoUtils Crypto;
  unsigned char Sha[32];
  Crypto.sha256(Der.data(), static_cast<unsigned long>(Der.size()), Sha);
  auto le64 = [](const unsigned char *b) -> uint64_t {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
      v |= static_cast<uint64_t>(b[i]) << (8 * i);
    return v;
  };
  CertMixLo = le64(Sha) ^ le64(Sha + 16);
  CertMixHi = le64(Sha + 8) ^ le64(Sha + 24);
}

bool llvm::isCertBindEnabled() { return EnableCertBind; }
uint64_t llvm::getCertBindLo() {
  ensureCertMix();
  return CertMixLo;
}
uint64_t llvm::getCertBindHi() {
  ensureCertMix();
  return CertMixHi;
}

bool llvm::isIRObfuscationEnabled() {
  return isSegmentedDataEnabled() ||
         (isIndBrScopeConfigured() && !isIndBrScopeNone()) ||
         (isICallScopeConfigured() && !isICallScopeNone()) ||
         EnableIRObfuscation || EnableIndirectBr || EnableIndirectCall ||
         EnableIndirectGV || EnableIRFlattening || EnableIRStringEncryption ||
         EnableStrPerKey || EnableStrBind || EnableStrHardened || EnableStrScoped ||
         EnableIRConstantIntEncryption || EnableIRConstantFPEncryption ||
         EnableVMProtect || StrictVMProtect || PostVMProtect || EnableIdaDetect || EnableTimeDetect ||
         EnableRootDetect || EnableVmProtectDetect || EnableBanDump ||
         EnableHideMaps || EnableFakeMaps || isWatchdogEnabled() || EnableSelfCheck ||
          EnableSelfCheckEntry || EnableCertBind || isFridaInotifyEnabled();
}

// ---- 受保护产物的"属性/段名"双向判据 ----------------------------------------
// 历史脆弱链：VMP 与 Flattening 判断"这是不是受保护产物"时混用两种信号 ——
//   * 属性：wrapper 由 VMP 打 "aproc-vmp-artifact"，虚拟化凭据是 !ndkp.vmp.protected；
//   * 段名：interpreter/dispatch/anchor 等统一落在 .AProtect.text。
// release 模式（默认）在 run(M) 结束后把 .AProtect.text 改名成 .s0 去指纹，于是
// "starts_with(".AProtect")" 这类判断在改名之后一律失效。只要将来有人把改名提前到
// 某个 pass 之前（或新增一个在 scrub 之后运行的 pass），这些排除逻辑就会静默失效：
// VMP 巨函数被 FLA 扁平化会挂死，解释器被间接化会破坏字节码派发。
// 因此这里把判据收敛成"属性 or 段名任一命中"，并要求改名侧同步把段信号钉成属性。
static bool isWatchdogRuntimeFunction(const Function &F) {
  return F.hasFnAttribute("ndkp.watchdog-runtime");
}

static bool isProtectedCodeArtifact(const Function &F) {
  if (isWatchdogRuntimeFunction(F))
    return false;
  if (F.hasFnAttribute("aproc-vmp-artifact") ||
      F.hasFnAttribute("ndkp.protected-code") ||
      F.getMetadata("ndkp.vmp.protected"))
    return true;
  if (!F.hasSection())
    return false;
  StringRef S = F.getSection();
  return S.starts_with(".AProtect") || S == ".s0";
}

// 在所有 pass 之后改名；FLA、间接调用和 VMP 在执行期间依赖 .AProtect 段前缀。
// 不变量：本函数必须是 runOnModule 的最后一步（run(M) 之后），任何新增 pass 都要加在它
// 之前，否则段名信号会让 pass 之间的排除判断失配。
static void scrubPostLinkFingerprints(Module &M) {
  // 四类段分别改名，避免合并代码、只读数据和可写数据的段标志。
  static const struct {
    const char *From;
    const char *To;
  } kSectionMap[] = {
      {".AProtect.text", ".s0"},
      {".AProtect.data", ".s1"},
      {".AProtect.rodata", ".s2"},
      {".AProtect.bss", ".s3"},
  };
  auto remap = [&](GlobalObject &GO) {
    if (!GO.hasSection())
      return;
    StringRef S = GO.getSection();
    for (const auto &E : kSectionMap)
      if (S == E.From) {
        // 段名是易碎信号：改名后 starts_with(".AProtect") 再也命中不了。改名同时把
        // "这是受保护产物"钉成函数属性，供改名之后的判断按属性兜底。
        if (auto *Fn = dyn_cast<Function>(&GO))
          if (!isWatchdogRuntimeFunction(*Fn))
            Fn->addFnAttr("ndkp.protected-code");
        GO.setSection(E.To);
        return;
      }
  };
  for (Function &F : M)
    remap(F);
  for (GlobalVariable &GV : M.globals())
    remap(GV);

  // 只移除本模块的标识；最终 .comment 仍可能包含 CRT/libc++ 的贡献。
  if (NamedMDNode *Ident = M.getNamedMetadata("llvm.ident"))
    Ident->eraseFromParent();
}

namespace llvm {

// Run on the final optimized VM, without virtualizing it a second time. The
// existing FLA deliberately excludes these giant functions; lower switches and
// indirect branches instead, keeping native ABI/EH edges and the bytecode intact.
static void prepareVMPostProtection(Module &M) {
  if (EnableVMProtect)
    report_fatal_error("-irobf-vmp-post requires previously virtualized IR, without -irobf-vmp");
  bool HasReceipt = false;
  for (Function &F : M)
    HasReceipt |= F.getMetadata("ndkp.vmp.protected") != nullptr;
  if (!HasReceipt)
    report_fatal_error("-irobf-vmp-post requires VMP protection receipts");
  auto Lower = std::unique_ptr<FunctionPass>(createLegacyLowerSwitchPass());
  unsigned Targets = 0;
  for (Function &F : M) {
    if (F.isDeclaration())
      continue;
    bool Entry = F.hasFnAttribute("aproc-vmp-artifact");
    // 属性/段名任一命中即视为 VMP 产物（段名兼容去指纹后的 .s0）。
    if (!isProtectedCodeArtifact(F))
      continue;
    if (F.getMetadata("ndkp.vmp.post"))
      report_fatal_error("-irobf-vmp-post cannot be applied twice");
    Lower->runOnFunction(F);
    unsigned Edges = 0;
    for (BasicBlock &BB : F)
      if (auto *Br = dyn_cast<BranchInst>(BB.getTerminator()))
        Edges += Br->isConditional();
    F.setMetadata("ndkp.vmp.post.target", MDNode::get(M.getContext(),
        ConstantAsMetadata::get(ConstantInt::get(Type::getInt32Ty(M.getContext()), Edges))));
    // Encrypt entry keys and JNI dispatch constants. Encrypting every public
    // ChaCha/arithmetic constant in each VM clone only duplicates large tables.
    if (Entry || F.getName().contains("dispatch") ||
        F.getName() == "call_handler_with_exception_handling")
      F.setMetadata("ndkp.vmp.post.cie", MDNode::get(M.getContext(), {}));
    ++Targets;
  }
  if (!Targets)
    report_fatal_error("-irobf-vmp-post found no native VMP artifacts");
}

static void verifyVMPostProtection(Module &M) {
  for (Function &F : M) {
    MDNode *Target = F.getMetadata("ndkp.vmp.post.target");
    if (!Target)
      continue;
    unsigned Indirect = 0;
    for (BasicBlock &BB : F) {
      Instruction *Term = BB.getTerminator();
      if (isa<SwitchInst>(Term) ||
          (isa<BranchInst>(Term) && cast<BranchInst>(Term)->isConditional()))
        report_fatal_error(Twine("VMP post: native control flow was not hardened: ") + F.getName());
      Indirect += isa<IndirectBrInst>(Term);
    }
    auto *Before = mdconst::extract<ConstantInt>(Target->getOperand(0));
    if (Indirect != Before->getZExtValue() || verifyFunction(F, &errs()))
      report_fatal_error(Twine("VMP post: invalid native transformation: ") + F.getName());
    F.setMetadata("ndkp.vmp.post", MDNode::get(M.getContext(), {
        ConstantAsMetadata::get(Before), ConstantAsMetadata::get(
            ConstantInt::get(Type::getInt32Ty(M.getContext()), Indirect))}));
    F.setMetadata("ndkp.vmp.post.target", nullptr);
    F.setMetadata("ndkp.vmp.post.cie", nullptr);
  }
}

struct ObfuscationPassManager : public ModulePass {
  static char ID;
  SmallVector<Pass *, 8> Passes;

  ObfuscationPassManager() : ModulePass(ID) {
    initializeObfuscationPassManagerPass(*PassRegistry::getPassRegistry());
  }

  StringRef getPassName() const override { return "Obfuscation Pass Manager"; }

  bool doFinalization(Module &M) override {
    bool Change = false;
    for (Pass *P : Passes) {
      Change |= P->doFinalization(M);
      delete P;
    }
    Passes.clear();
    return Change;
  }

  void add(Pass *P) { Passes.push_back(P); }

  bool run(Module &M) {
    bool Change = false;
    for (Pass *P : Passes) {
      switch (P->getPassKind()) {
      case PassKind::PT_Function:
        Change |= runFunctionPass(M, (FunctionPass *)P);
        break;
      case PassKind::PT_Module:
        Change |= runModulePass(M, (ModulePass *)P);
        break;
      default:
        continue;
      }
    }
    return Change;
  }

  bool runFunctionPass(Module &M, FunctionPass *P) {
    bool Changed = false;
    Changed |= P->doInitialization(M);
    for (Function &F : M)
      Changed |= P->runOnFunction(F);
    return Changed;
  }

  bool runModulePass(Module &M, ModulePass *P) {
    return P->doInitialization(M) || P->runOnModule(M);
  }

  static std::shared_ptr<ObfuscationOptions> getOptions() {
    auto Opt = std::make_shared<ObfuscationOptions>();
    Opt->indBrOpt()->readOpt(EnableIndirectBr, LevelIndirectBr);
    Opt->iCallOpt()->readOpt(EnableIndirectCall, LevelIndirectCall);
    Opt->indGvOpt()->readOpt(EnableIndirectGV, LevelIndirectGV);
    Opt->flaOpt()->readOpt(EnableIRFlattening, LevelIRFlattening);
    Opt->cseOpt()->readOpt(EnableIRStringEncryption);
    Opt->cieOpt()->readOpt(EnableIRConstantIntEncryption,
                           LevelIRConstantIntEncryption);
    Opt->cfeOpt()->readOpt(EnableIRConstantFPEncryption,
                           LevelIRConstantFPEncryption);
    return Opt;
  }

  bool runOnModule(Module &M) override {
    // 仅用于 main 模式下的告警/strict 校验（见 checkMainOnlyOptions）。
    const bool HasMain = checkMainOnlyOptions(M);
    const bool HasDetectEntry = HasMain || !isDetectEntryMainOnly();
    validateSegmentedData(M);
    if (isSegmentedDataEnabled() && (!EnableStrHardened || !EnableCertBind))
      report_fatal_error("segmented-data requires hardened CSE and certificate binding");
    bool hasObf = isSegmentedDataEnabled() ||
                  (isIndBrScopeConfigured() && !isIndBrScopeNone()) ||
                  (isICallScopeConfigured() && !isICallScopeNone()) ||
                  EnableIndirectBr || EnableIndirectCall || EnableIndirectGV ||
                  EnableIRFlattening || EnableIRStringEncryption ||
                  EnableStrPerKey || EnableStrBind || EnableStrHardened || EnableStrScoped ||
                  EnableIRConstantIntEncryption || EnableIRConstantFPEncryption ||
                  isFridaInotifyEnabled() ||
                  EnableVMProtect || StrictVMProtect || PostVMProtect ||
                  (HasDetectEntry && (EnableIdaDetect || EnableTimeDetect || EnableRootDetect ||
                                      EnableVmProtectDetect || EnableBanDump || EnableHideMaps ||
                                      EnableFakeMaps)) ||
                  isWatchdogEnabled() || EnableSelfCheck || EnableSelfCheckEntry ||
                  EnableCertBind;
    if (hasObf)
      EnableIRObfuscation = true;

    if (!EnableIRObfuscation)
      return run(M);

    if (EnableStrScoped) {
      if (!EnableIRStringEncryption || !EnableStrHardened)
        report_fatal_error("-irobf-cse-scoped requires -irobf-cse and -irobf-cse-hardened");
      if (isSegmentedDataEnabled())
        report_fatal_error("-irobf-cse-scoped supports CSE v1, not segmented-data/QSEG CSE v2");
    }
    rejectCseScopedVmp(M, PostVMProtect);

    if (PostVMProtect)
      prepareVMPostProtection(M);

    if (StrictVMProtect && !EnableVMProtect)
      report_fatal_error("-irobf-vmp-strict requires -irobf-vmp");
    if (EnableSelfCheckEntry && (!EnableSelfCheck || !EnableVMProtect))
      report_fatal_error("-irobf-selfcheck-entry requires -irobf-selfcheck and -irobf-vmp");

    if (EnableStrHardened) {
      const Triple T(M.getTargetTriple());
      if (!EnableIRStringEncryption)
        report_fatal_error("-irobf-cse-hardened requires -irobf-cse");
      if (!T.isAndroid() || T.getArch() != Triple::aarch64)
        report_fatal_error("-irobf-cse-hardened requires Android arm64");
    }
    if (Function *Helper = M.getFunction("ndkp_cse_decode_region_v1"))
      if (!Helper->isDeclaration() &&
          (!(EnableVMProtect || PostVMProtect) || EnableIRStringEncryption || EnableStrPerKey ||
           EnableStrBind || EnableStrHardened || EnableStrScoped || EnableCertBind))
        report_fatal_error("compile ndkp_cse_runtime.cpp separately with -fno-lto; "
                           "only crypto-core VMP without CSE/cert-bind is allowed");

    if (EnableCertBind) {
      if (Function *Helper = M.getFunction("ndkp_certbind_mix"))
        if (!Helper->isDeclaration())
          report_fatal_error("compile ndkp_certbind_mix separately without "
                             "obfuscation flags and with -fno-lto; certificate "
                             "initialization must not depend on bound strings");
    }

    const auto Options(getOptions());

    // Emit detector helpers before CSE so their literals use the optional
    // encryption pass without making CSE a prerequisite for this feature.
    if (isFridaInotifyEnabled())
      add(llvm::createFridaInotifyPass());

    // 显式指定非 none 的 scope 时告警并补开对应 pass。
    if (isIndBrScopeConfigured() && !isIndBrScopeNone() &&
        !Options->indBrOpt()->isEnabled()) {
      errs() << "[A-LLVM] warning: " << M.getModuleIdentifier()
             << ": -irobf-indbr-scope given without -irobf-indbr; enabling "
                "IndirectBranch\n";
      Options->indBrOpt()->setEnable(true);
      EnableIndirectBr = true;
    }
    // -irobf-vmp-post 依赖 indbr 把 VMP native CFG 全部转成间接跳转；scope=none 会让
    // verifyVMPostProtection 稍后才报晦涩错误，这里提前给出可读的失败原因。
    if (PostVMProtect && isIndBrScopeNone())
      report_fatal_error("-irobf-vmp-post requires -irobf-indbr-scope != none");
    if (isICallScopeConfigured() && !isICallScopeNone() &&
        !Options->iCallOpt()->isEnabled()) {
      errs() << "[A-LLVM] warning: " << M.getModuleIdentifier()
             << ": -irobf-icall-scope given without -irobf-icall; enabling "
                "IndirectCall\n";
      Options->iCallOpt()->setEnable(true);
      EnableIndirectCall = true;
    }

    unsigned pointerSize = M.getDataLayout().getTypeAllocSize(
        PointerType::getUnqual(M.getContext()));

    if (isIRObfuscationDebugEnabled()) {
      errs() << "[NDKP] IR obfuscation enabled:\n";
      if (EnableVMProtect)               errs() << "  + VMProtect\n";
      if (EnableIRConstantIntEncryption) errs() << "  + ConstantIntEncryption\n";
      if (EnableIRConstantFPEncryption)  errs() << "  + ConstantFPEncryption\n";
      if (EnableIRStringEncryption)      errs() << "  + StringEncryption\n";
      if (EnableIndirectGV)              errs() << "  + IndirectGlobalVariable\n";
      if (EnableIndirectCall)            errs() << "  + IndirectCall\n";
      if (EnableIRFlattening)            errs() << "  + Flattening\n";
      if (EnableIndirectBr)              errs() << "  + IndirectBranch\n";
    }

    // The early side-effect markers have preserved calls through optimization.
    // Remove them before VMP translates the body; CSE installs the real guards.
    if (EnableStrHardened)
      removeCseRecheckMarkers(M);

    // VMP 最先：在常量/字符串/CFG pass 改写 IR 之前，对干净 IR 做虚拟化；其产物
    // （vm_interpreter / *_original / vm_*_seg）被后续 pass 按名跳过。
    if (EnableVMProtect)
      add(llvm::createVMProtectPass(true));

    if (PostVMProtect || EnableIRConstantIntEncryption || Options->cieOpt()->isEnabled())
      add(llvm::createConstantIntEncryptionPass(Options.get()));
    if (EnableIRConstantFPEncryption || Options->cfeOpt()->isEnabled())
      add(llvm::createConstantFPEncryptionPass(Options.get()));
    if (EnableIRStringEncryption || EnableStrPerKey || EnableStrBind ||
        Options->cseOpt()->isEnabled())
      add(llvm::createStringEncryptionPass(Options.get()));
    if (EnableIndirectGV || Options->indGvOpt()->isEnabled())
      add(llvm::createIndirectGlobalVariablePass(Options.get()));
    if (!isICallScopeNone() && (EnableIndirectCall || Options->iCallOpt()->isEnabled()))
      add(llvm::createIndirectCallPass(Options.get()));
    if (EnableIRFlattening || Options->flaOpt()->isEnabled())
      add(llvm::createFlatteningPass(pointerSize, Options.get()));
    if (PostVMProtect || EnableIndirectBr || Options->indBrOpt()->isEnabled())
      add(llvm::createIndirectBranchPass(Options.get()));

    // 入口选择交给 DetectUtils（-irobf-detect-entry=auto|main|ctor|jni）：没有 main 的
    // .so 也能把检测挂到 .init_array / JNI_OnLoad，故这里不再按 HasMain 过滤。
    if (HasDetectEntry && EnableIdaDetect)
      add(llvm::createIdaDetectPass());
    if (HasDetectEntry && EnableTimeDetect)
      add(llvm::createTimeDetectPass());
    if (HasDetectEntry && EnableRootDetect)
      add(llvm::createRootDetectPass());
    if (HasDetectEntry && EnableVmProtectDetect)
      add(llvm::createVmProtectDetectPass());
    if (HasDetectEntry && EnableBanDump)
      add(llvm::createBanDumpPass());
    if (HasDetectEntry && EnableHideMaps)
      add(llvm::createHideMapsPass());
    if (HasDetectEntry && EnableFakeMaps)
      add(llvm::createFakeMapsPass());
    if (isWatchdogEnabled())
      add(llvm::createWatchdogPass());

    // 自校验最后：读取 VMP 产出的 gv_code_seg_<fn> 最终字节，注入加载期完整性校验。
    // 必须在 VMP 之后（此处检测块 = run(M) 末尾即满足）；仍早于 run(M) 之后的段改名。
    if (EnableSelfCheck)
      add(llvm::createSelfCheckPass());

    // 两种密钥折入都按 !ndkp.vmpkey.entry 标记命中；整数混淆后仍能包裹当前值。
    // 保留 SelfCheck → CertBind 的既有顺序。
    if (EnableCertBind)
      add(llvm::createCertBindPass());

    bool Changed = run(M);
    finishSegmentedData(M);
    if (PostVMProtect)
      verifyVMPostProtection(M);
    // Release 模式（默认，未开 -irobf-debug）：所有 pass 跑完后统一去指纹。
    if (!isIRObfuscationDebugEnabled())
      scrubPostLinkFingerprints(M);
    return Changed;
  }
};

} // namespace llvm

char ObfuscationPassManager::ID = 0;

ModulePass *llvm::createObfuscationPassManager() {
  return new ObfuscationPassManager();
}

INITIALIZE_PASS_BEGIN(ObfuscationPassManager, "irobf", "Enable IR Obfuscation",
                      false, false)
INITIALIZE_PASS_END(ObfuscationPassManager, "irobf", "Enable IR Obfuscation",
                    false, false)
