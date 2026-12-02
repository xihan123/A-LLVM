#ifndef LLVM_CLANG_DRIVER_FRIDA_SNAPSHOT_STAMP_H
#define LLVM_CLANG_DRIVER_FRIDA_SNAPSHOT_STAMP_H

#include <string>

namespace llvm {
class StringRef;
}

namespace clang {
namespace driver {
bool stampFridaSnapshot(llvm::StringRef Path, bool Required, std::string &Error);
} // namespace driver
} // namespace clang

#endif
