//===- ObfuscationPassManager.h --------------------------------*- C++ -*-===//
//
//                     The LLVM Compiler Infrastructure
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef OBFUSCATION_OBFUSCATIONPASSMANAGER_H
#define OBFUSCATION_OBFUSCATIONPASSMANAGER_H

#include "llvm/Transforms/Obfuscation/StringEncryption.h"
#include "llvm/Transforms/Obfuscation/Flattening.h"
#include "llvm/Transforms/Obfuscation/IndirectBranch.h"
#include "llvm/Transforms/Obfuscation/IndirectCall.h"
#include "llvm/Transforms/Obfuscation/IndirectGlobalVariable.h"
#include "llvm/Transforms/Obfuscation/ConstantIntEncryption.h"
#include "llvm/Transforms/Obfuscation/ConstantFPEncryption.h"
#include "llvm/Transforms/Obfuscation/IdaDetect.h"
#include "llvm/Transforms/Obfuscation/TimeDetect.h"
#include "llvm/Transforms/Obfuscation/RootDetect.h"
#include "llvm/Transforms/Obfuscation/VmProtectDetect.h"
#include "llvm/Transforms/Obfuscation/BanDump.h"
#include "llvm/Transforms/Obfuscation/HideMaps.h"
#include "llvm/Transforms/Obfuscation/FakeMaps.h"
#include "llvm/Transforms/Obfuscation/SelfCheck.h"
#include "llvm/Transforms/Obfuscation/CertBind.h"
#include "llvm/Passes/PassBuilder.h"
#include <string>
#include <cstdint>

namespace llvm {
class ModulePass;
class PassRegistry;

bool isIRObfuscationEnabled();
bool isIRObfuscationDebugEnabled();
bool isSelfCheckEntryEnabled();

// VMP（-irobf-vmp）辅助开关读取，供 aVMP pass 使用。
std::string getVMFunctionsList();
bool isForceNoInlineEnabled();
bool isVMProtectEnabled();
bool isVMProtectStrictEnabled();

// 字符串加密强化开关读取，供 StringEncryption pass 使用。
// perkey：per-string 密钥由隐藏 pepper + 串 id 经 ChaCha8 派生，不再内联存储。
// bind：把运行期包名（/proc/self/cmdline）哈希折进 pepper（非分支、fail-closed）；
//       bind 蕴含 perkey，期望包名由 -irobf-cse-bind-package 提供。
bool isCsePerKeyEnabled();
bool isCseHardenedEnabled();
bool isCsePhiEdgesEnabled();
bool isCseScopedEnabled();
bool isCseBindEnabled();
std::string getCseBindPackage();

// APK 签名证书绑定开关/构建期证书摘要读取，供 StringEncryption 与 CertBind pass 使用。
// isCertBindEnabled：-irobf-cert-bind 是否开启。
// getCertBindLo/Hi：-irobf-cert-file 的 DER 证书 SHA-256 派生的 128-bit 混合值（首次
//   读取时算一次并缓存；bind 开但文件缺失/不可读 ⇒ fail-closed 构建报错）。
bool isCertBindEnabled();
uint64_t getCertBindLo();
uint64_t getCertBindHi();

ModulePass *createObfuscationPassManager();
void initializeObfuscationPassManagerPass(PassRegistry &Registry);

class ObfuscationPassManagerPass
    : public PassInfoMixin<ObfuscationPassManagerPass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &AM) {
    ModulePass *OPM = createObfuscationPassManager();
    bool Changed = OPM->runOnModule(M);
    OPM->doFinalization(M);
    delete OPM;
    return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }

  static StringRef name() { return "ObfuscationPassManagerPass"; }
};

} // namespace llvm

#endif
