// Link against the built Obfuscation.lib and LLVM libraries (MSVC /MD, /GR-).
// Run: thread_helper_check.exe <existing-output-directory>
// Then: clang.exe --target=armv7a-linux-androideabi21 -c thread-32.ll -o thread-32.o
//       clang.exe --target=aarch64-linux-android21 -c thread-64.ll -o thread-64.o
// The harness calls the production helper; it never executes generated threads.

#include "llvm/Transforms/Obfuscation/DetectUtils.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"

using namespace llvm;

static bool require(bool Condition, const char *Message) {
  if (!Condition)
    errs() << "FAIL: " << Message << '\n';
  return Condition;
}

static bool checkThreadHelper(unsigned Bits, StringRef Directory) {
  LLVMContext Context;
  Module M("thread-helper", Context);
  M.setTargetTriple(Triple(Bits == 32 ? "armv7-unknown-linux-android21"
                                    : "aarch64-unknown-linux-android21"));
  // Layouts emitted by the same clang for the two Android targets above.
  M.setDataLayout(Bits == 32
                     ? "e-m:e-p:32:32-Fi8-i64:64-v128:64:128-a:0:32-n32-S64"
                     : "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-"
                       "i16:16:32-i64:64-i128:128-n32:64-S128-Fn32");
  Type *Void = Type::getVoidTy(Context);
  Type *Ptr = PointerType::get(Context, 0);
  auto *Check = Function::Create(FunctionType::get(Void, false),
                                 GlobalValue::InternalLinkage, "fixture_check", M);
  IRBuilder<> Builder(BasicBlock::Create(Context, "entry", Check));
  Builder.CreateRetVoid();

  Function *Start = DetectUtils::createThreadFunc(M, Check, DetectOptions::create(true));
  if (!require(!verifyModule(M, &errs()), "verifyModule") ||
      !require(Start && Start->getParent() == &M, "helper belongs to module"))
    return false;

  Function *Create = M.getFunction("pthread_create");
  auto *ExpectedCreate = FunctionType::get(Type::getInt32Ty(Context),
                                          {Ptr, Ptr, Ptr, Ptr}, false);
  if (!require(Create && Create->isDeclaration() &&
                   Create->getFunctionType() == ExpectedCreate,
               "pthread_create must be i32(ptr, ptr, ptr, ptr)"))
    return false;

  CallInst *CreateCall = nullptr;
  unsigned CreateCalls = 0;
  for (BasicBlock &BB : *Start)
    for (Instruction &I : BB)
      if (auto *Call = dyn_cast<CallInst>(&I))
        if (Call->getCalledFunction() == Create) {
          CreateCall = Call;
          ++CreateCalls;
        }
  if (!require(CreateCalls == 1, "exactly one pthread_create call"))
    return false;

  auto *Thread = dyn_cast<AllocaInst>(CreateCall->getArgOperand(0)->stripPointerCasts());
  if (!require(Thread && Thread->getAllocatedType()->isIntegerTy(Bits) &&
                   !Thread->isArrayAllocation() &&
                   M.getDataLayout().getTypeAllocSize(Thread->getAllocatedType()) == Bits / 8 &&
                   Thread->getAlign().value() == Bits / 8,
               "pthread_t alloca must have target word type, size and alignment"))
    return false;

  auto *Callback = dyn_cast<Function>(CreateCall->getArgOperand(2)->stripPointerCasts());
  if (!require(Callback && !Callback->isDeclaration() &&
                   Callback->getFunctionType() == FunctionType::get(Ptr, {Ptr}, false),
               "pthread callback must be defined ptr(ptr)"))
    return false;
  unsigned CheckCalls = 0;
  unsigned NullReturns = 0;
  for (BasicBlock &BB : *Callback)
    for (Instruction &I : BB) {
      if (auto *Call = dyn_cast<CallInst>(&I))
        if (Call->getCalledFunction() == Check)
          ++CheckCalls;
      if (auto *Ret = dyn_cast<ReturnInst>(&I)) {
        if (!require(Ret->getReturnValue() &&
                         isa<ConstantPointerNull>(Ret->getReturnValue()),
                     "callback must return ptr null"))
          return false;
        ++NullReturns;
      }
    }
  if (!require(CheckCalls == 1 && NullReturns == 1,
               "callback calls the fixture once and returns null once"))
    return false;

  std::string Path = Directory.str() + "/thread-" + std::to_string(Bits) + ".ll";
  std::error_code Error;
  raw_fd_ostream Output(Path, Error, sys::fs::OF_Text);
  if (!require(!Error, "open output IR"))
    return false;
  M.print(Output, nullptr);
  Output.close();
  if (!require(!Output.has_error(), "write output IR"))
    return false;
  outs() << "PASS Android " << Bits << ": verifyModule, alloca=" << Bits / 8
         << " bytes, pthread_create=i32(ptr,ptr,ptr,ptr), callback=ptr(ptr)/null; "
         << Path << '\n';
  return true;
}

int main(int Argc, char **Argv) {
  if (Argc != 2) {
    errs() << "Usage: thread_helper_check.exe <existing-output-directory>\n";
    return 2;
  }
  bool Passed32 = checkThreadHelper(32, Argv[1]);
  bool Passed64 = checkThreadHelper(64, Argv[1]);
  return Passed32 && Passed64 ? 0 : 1;
}
