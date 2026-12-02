//===- Watchdog.h - Opt-in constructor watchdog ------------------*- C++ -*-===//
#ifndef LLVM_TRANSFORMS_OBFUSCATION_WATCHDOG_H
#define LLVM_TRANSFORMS_OBFUSCATION_WATCHDOG_H

namespace llvm {
class ModulePass;
bool isWatchdogEnabled();
ModulePass *createWatchdogPass();
} // namespace llvm

#endif
