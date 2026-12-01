//===- ObfuscationOptions.cpp - 混淆选项配置文件----------------------===//
//
//                     The LLVM Compiler Infrastructure
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//
//
// 本文件实现混淆选项配置，从配置文件读取混淆参数
//
//===----------------------------------------------------------------------===//

#include "llvm/Support/ErrorOr.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Transforms/Obfuscation/ObfuscationOptions.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/DiagnosticInfo.h"
#include "llvm/Support/JSON.h"

using namespace llvm;

namespace llvm {

// ---- 间接分支/间接调用的挑函数口径（-irobf-indbr-scope / -irobf-icall-scope）----
//
// 背景：改动前 toObfuscate 对 indbr/icall 只有"开/关"一个维度，覆盖面完全由调用方
// 决定在哪些 TU 上挂 flag；想让 .text 里的普通函数（JNI_OnLoad、注册面、helper）
// 也吃到 pass 时既没有可调口径，也没有把解释器/运行期 helper 排除掉的显式依据。
//
//   post（默认）：完全保持历史选择逻辑，逐字节兼容既有产物。
//   all        ：模块内所有 defined、非 noobf 函数都开（仍可用 -indbr/-icall 注解
//                显式关闭），但解释器/VM 派发器与 QSEG-CSE-证书运行期 helper 一律回避。
//   none       ：显式关闭该 pass（pass 仍注册，但不再改写任何函数）。
enum class IndirectScopeMode { Post, All, None };

static cl::opt<IndirectScopeMode> IndBrScope(
    "irobf-indbr-scope", cl::init(IndirectScopeMode::Post), cl::NotHidden,
    cl::desc("Function scope for -irobf-indbr: post = legacy selection (default), "
             "all = every non-noobf module function except VM/runtime helpers, "
             "none = disabled."),
    cl::values(clEnumValN(IndirectScopeMode::Post, "post", "legacy selection (default)"),
               clEnumValN(IndirectScopeMode::All, "all",
                          "all non-noobf module functions except VM/runtime helpers"),
               clEnumValN(IndirectScopeMode::None, "none", "disable the pass")),
    cl::ZeroOrMore);

static cl::opt<IndirectScopeMode> ICallScope(
    "irobf-icall-scope", cl::init(IndirectScopeMode::Post), cl::NotHidden,
    cl::desc("Function scope for -irobf-icall: post = legacy selection (default), "
             "all = every non-noobf module function except VM/runtime helpers, "
             "none = disabled."),
    cl::values(clEnumValN(IndirectScopeMode::Post, "post", "legacy selection (default)"),
               clEnumValN(IndirectScopeMode::All, "all",
                          "all non-noobf module functions except VM/runtime helpers"),
               clEnumValN(IndirectScopeMode::None, "none", "disable the pass")),
    cl::ZeroOrMore);

// 供 ObfuscationPassManager 打印"只给 scope 没给 pass"的告警。
bool isIndBrScopeConfigured() { return IndBrScope.getNumOccurrences() > 0; }
bool isICallScopeConfigured() { return ICallScope.getNumOccurrences() > 0; }
bool isIndBrScopeNone() { return IndBrScope.getValue() == IndirectScopeMode::None; }
bool isICallScopeNone() { return ICallScope.getValue() == IndirectScopeMode::None; }

static IndirectScopeMode scopeModeFor(StringRef AttributeName) {
  if (AttributeName == "indbr")
    return IndBrScope.getValue();
  if (AttributeName == "icall")
    return ICallScope.getValue();
  return IndirectScopeMode::Post; // 其余 pass 不受 scope 开关影响
}

// scope=all 时必须回避的函数。判据按"属性 > 段名 > 函数名"三层兜底：
//  - 属性：VM 产物（aproc-vmp-artifact）与虚拟化凭据（ndkp.vmp.protected）；
//  - 段名：.AProtect.* 以及去指纹后的 .s0（scrubPostLinkFingerprints 的产物）；
//  - 函数名：解释器（vm_interpreter / scase_interpreter / *_original）、共享派发器
//    （vmp_*）、QSEG/CSE/证书读取运行期 helper（runtime/ndkp_qseg_runtime.cpp、
//    ndkp_cse_runtime.cpp、ndkp_certbind.cpp、ndkp_apkverify.cpp 导出的 ndkp_* 接口）。
//    这些 helper 参与解密/校验初始化链，间接化会改变初始化顺序或破坏字节码派发。
static bool isObfuscationHelper(const Function &F) {
  if (F.hasFnAttribute("aproc-vmp-artifact") ||
      F.hasFnAttribute("ndkp.protected-code") ||
      F.getMetadata("ndkp.vmp.protected"))
    return true;
  if (F.hasSection()) {
    StringRef Section = F.getSection();
    if (Section.starts_with(".AProtect") || Section == ".s0")
      return true;
  }
  StringRef Name = F.getName();
  if (Name.contains("vm_interpreter") || Name.contains("scase_interpreter") ||
      Name.ends_with("_original") || Name.starts_with("vmp_"))
    return true;
  static const char *const HelperPrefixes[] = {
      "ndkp_qseg_",       // QSEG 段落解密/校验运行期
      "ndkp_cse_",        // CSE 区段解密/校验运行期
      "ndkp_cert",        // 证书绑定混合值（ndkp_certbind_mix）
      "ndkp_apkcert",     // 证书读取 helper
      "ndkp_verified_apk",// APK 签名校验
      "ndkp_recheck_apk", // 签名复检
      "ndkp_raw_",        // 裸系统调用 helper
  };
  for (const char *Prefix : HelperPrefixes)
    if (Name.starts_with(Prefix))
      return true;
  return false;
}

/**
 * @brief 读取函数的注解信息
 * @param f 要读取注解的函数
 * @return 返回注解字符串列表
 */
SmallVector<std::string> readAnnotate(Function *f) {
  SmallVector<std::string> annotations;

  auto *Annotations = f->getParent()->getGlobalVariable(
      "llvm.global.annotations");
  auto *C = dyn_cast_or_null<Constant>(Annotations);
  if (!C || C->getNumOperands() != 1)
    return annotations;

  C = cast<Constant>(C->getOperand(0));

  for (auto &Op : C->operands()) {
    auto *OpC = dyn_cast<ConstantStruct>(&Op);
    if (!OpC || OpC->getNumOperands() < 2)
      continue;
    auto *Fn = dyn_cast<Function>(OpC->getOperand(0)->stripPointerCasts());
    if (Fn != f)
      continue;
    auto *StrC = dyn_cast<GlobalValue>(OpC->getOperand(1)->stripPointerCasts());
    if (!StrC)
      continue;
    auto *StrData = dyn_cast<ConstantDataSequential>(StrC->getOperand(0));
    if (!StrData)
      continue;
    annotations.emplace_back(StrData->getAsString());
  }

  // Fold ndkp.* annotation tags (ndkp.h) into the +<name> form toObfuscate reads.
  static const struct {
    const char *tag;
    const char *plus;
  } NdkpTags[] = {
      {"ndkp.string_encrypt", "+cse"},
      {"ndkp.str_bind", "+cse"},
      {"ndkp.fla", "+fla"},
  };
  SmallVector<std::string> extra;
  for (const auto &a : annotations)
    for (const auto &t : NdkpTags)
      if (a.find(t.tag) != std::string::npos)
        extra.emplace_back(t.plus);
  annotations.append(extra.begin(), extra.end());

  return annotations;
}

/**
 * @brief 从配置文件读取混淆选项
 * @param FileName 配置文件路径
 * @return 返回混淆选项对象的智能指针
 */
std::shared_ptr<ObfuscationOptions> ObfuscationOptions::readConfigFile(
    const Twine &FileName) {

  std::shared_ptr<ObfuscationOptions> result = std::make_shared<
    ObfuscationOptions>();
  if (FileName.str().empty()) {
    return result;
  }
  if (!sys::fs::exists(FileName)) {
    report_fatal_error("Config file doesn't exist: " + FileName);
  }

  auto BufOrErr = MemoryBuffer::getFileOrSTDIN(FileName);
  if (const auto ErrCode = BufOrErr.getError()) {
    report_fatal_error(
        ("Can not read config file: " + ErrCode.message()).c_str());
  }

  const auto &    buf = *BufOrErr.get();
  llvm::SourceMgr sm;

  auto jsonRoot = json::parse(buf.getBuffer());
  if (!jsonRoot) {
    report_fatal_error(jsonRoot.takeError());
  }
  auto rootObj = jsonRoot->getAsObject();
  if (!rootObj) {
    report_fatal_error("Json root is not an object.");
  }

  static auto procObj = [](const std::shared_ptr<ObfOpt> &obfOpt,
                           const detail::DenseMapPair<
                             json::ObjectKey, json::Value> &
                           obj) ->bool {

    static auto procOptValue = [](const std::shared_ptr<ObfOpt> &obfOpt,
                                  const json::Value &            value) {
      if (auto optObj = value.getAsObject()) {
        if (auto enable = optObj->getBoolean("enable")) {
          obfOpt->setEnable(enable.value());
        }
        if (auto level = optObj->getInteger("level")) {
          obfOpt->setLevel(static_cast<uint32_t>(level.value()));
        }
      }
    };

    std::string key = obj.getFirst().str();
    auto &      value = obj.getSecond();

    if (key == obfOpt->attributeName()) {
      procOptValue(obfOpt, value);
      return true;
    }
    return false;
  };

  SmallVector<std::shared_ptr<ObfOpt>, 16> allOpt = result->getAllOpt();
  for (auto &obj : *rootObj) {
    if (obj.getFirst().str() == "randomSeed") {
      if (auto objStr = obj.getSecond().getAsString()) {
        const auto &seedStr = objStr.value();
        auto &seed = result->randomSeed();
        seed = seedStr;
        seed.resize(32, 0);
      }
      continue;
    }
    bool objHit = false;
    for (auto &opt : allOpt) {
      if ((objHit = procObj(opt, obj))) {
        break;
      }
    }
    if (!objHit) {
      llvm::errs() << "warning: unknown hikari config node: "
        << obj.getFirst().str() << '\n';
    }
  }
  return result;
}

/**
 * @brief 根据函数和选项确定是否执行混淆
 * @param option 混淆选项
 * @param f 要处理的函数
 * @return 返回混淆选项对象
 */
ObfOpt ObfuscationOptions::toObfuscate(const std::shared_ptr<ObfOpt> &option,
                                       Function *                     f) {
  const auto attrEnable = "+" + option->attributeName();
  const auto attrDisable = "-" + option->attributeName();
  const auto attrLevel = "^" + option->attributeName();
  ObfOpt     result = option->none();
  const IndirectScopeMode Scope = scopeModeFor(option->attributeName());
  // none：显式关闭（连 VMP post 快路径一起关掉）。
  if (Scope == IndirectScopeMode::None)
    return result;
  if (f->isDeclaration() || f->getMetadata("noobf")) {
    return result;
  }
  if ((option->attributeName() == "indbr" && f->getMetadata("ndkp.vmp.post.target")) ||
      (option->attributeName() == "cie" && f->getMetadata("ndkp.vmp.post.cie")))
    return ObfOpt{true, 0, option->attributeName()};

  if (f->hasAvailableExternallyLinkage() != 0) {
    return result;
  }

  // all：解释器/VM 派发器/QSEG-CSE-证书 helper 一律回避（ICall 另有按名跳过解释器的
  // 逻辑，这里补齐 indbr 侧以及所有 name/属性/段名兜底）。
  if (Scope == IndirectScopeMode::All && isObfuscationHelper(*f))
    return result;

  bool annotationEnableFound = false;
  bool annotationDisableFound = false;

  auto annotations = readAnnotate(f);
  int  levelSet = 0;
  if (!annotations.empty()) {
    for (const auto &annotation : annotations) {
      if (annotation.find(attrDisable) != std::string::npos) {
        result.setEnable(false);
        annotationDisableFound = true;
      }
      if (annotation.find(attrEnable) != std::string::npos) {
        result.setEnable(true);
        annotationEnableFound = true;
      }
      if (const auto levelPos = annotation.find(attrLevel);
        levelPos != std::string::npos) {
        if (annotation.find(attrLevel, levelPos + 1) != std::string::npos) {
          f->getContext().diagnose(DiagnosticInfoUnsupported{
              *f,
              f->getName() + " has multiple annotations for setting " + result.
              attributeName() +
              " factors, What are you the fucking want to do?"});
          return result.none();
        }
        int32_t    level = -1;
        const auto equalPos = annotation.find('=', levelPos + 1);
        if (equalPos == std::string::npos) {
          f->getContext().diagnose(DiagnosticInfoUnsupported{
              *f,
              f->getName() + ": " + annotation +
              " missing equal sign, sample: " + attrLevel + " = 0"});
          return result.none();
        }

        for (size_t i = levelPos + attrLevel.length(); i < equalPos; ++i) {
          if (annotation[i] == ' ') {
            continue;
          }
          f->getContext().diagnose(DiagnosticInfoUnsupported{
              *f,
              f->getName() + ": " + annotation +
              " unexpected characters, sample: " + attrLevel + " = 0"});
          return result.none();
        }

        for (size_t i = equalPos + 1; i < annotation.length(); ++i) {
          if (annotation[i] == ' ') {
            continue;
          }
          level = annotation[i] - '0';
          if (level < 0 || level > 9) {
            f->getContext().diagnose(DiagnosticInfoUnsupported{
                *f,
                f->getName() + ": " + annotation +
                " unexpected character: " + std::string{annotation[i]} +
                ", sample: " + attrLevel + " = 0"});
            return result.none();
          }
          break;
        }
        if (level == -1) {
          f->getContext().diagnose(DiagnosticInfoUnsupported{
              *f,
              f->getName() + ": " + annotation +
              " level value not found, sample: " + attrLevel + " = 0"});
          return result.none();
        }

        ++levelSet;
        result.setLevel(level);
      }
    }
  }

  if (annotationDisableFound && annotationEnableFound) {
    f->getContext().diagnose(DiagnosticInfoUnsupported{
        *f,
        f->getName() +
        " having both enable annotation and disable annotation, What are you the fucking want to do?"});
    return result.none();
  }

  if (levelSet > 1) {
    f->getContext().diagnose(DiagnosticInfoUnsupported{
        *f,
        f->getName() + " has multiple annotations for setting " + result.
        attributeName() + " factors, What are you the fucking want to do?"});
    return result.none();
  }

  if (!annotationDisableFound && !annotationEnableFound) {
    // all：即使调用方没在该 TU 上挂 -irobf-indbr/-irobf-icall 也强制开；
    // 显式的 -indbr/-icall 注解依旧是最高优先级（上面已完成覆盖）。
    result.setEnable(option->isEnabled() || Scope == IndirectScopeMode::All);
  }
  if (!levelSet) {
    result.setLevel(option->level());
  }
  return result;
}

}
