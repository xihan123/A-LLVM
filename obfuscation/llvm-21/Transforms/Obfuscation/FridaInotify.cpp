//===- FridaInotify.cpp - Frida/maps and shared-object watch pass ----------===//
//
// Opt-in detector emitter. Run this module pass before StringEncryption so
// every detector literal is consumed by the existing CSE pass.
//
//===----------------------------------------------------------------------===//

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/Pass.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/IR/Verifier.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Obfuscation/ObfuscationOptions.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include <cstdint>
#include <string>
#include <vector>

using namespace llvm;

static cl::opt<bool> EnableFridaDetect(
    "irobf-frida-detect", cl::init(false), cl::NotHidden,
    cl::desc("Enable opt-in Frida maps, port, and code-integrity checks."),
    cl::ZeroOrMore);
static cl::opt<bool> EnableInotifyWatch(
    "irobf-inotify-watch", cl::init(false), cl::NotHidden,
    cl::desc("Watch this shared object and its directory for replacement."),
    cl::ZeroOrMore);
static cl::opt<std::string> AntiHookPolicy(
    "irobf-antihook-policy", cl::init("degrade"), cl::NotHidden,
    cl::desc("Frida/inotify response: kill, report, or degrade."),
    cl::ZeroOrMore);

namespace {

constexpr uint32_t SnapshotMagic = 0x4e444b46u; // NDKF
constexpr uint32_t SnapshotVersion = 1;
constexpr uint32_t SnapshotUnstamped = 0;
constexpr uint32_t SnapshotReady = 1;

struct FridaInotifyPass : public ModulePass {
  static char ID;
  FridaInotifyPass() : ModulePass(ID) {}
  bool runOnModule(Module &M) override;
};

class RuntimeEmitter {
  Module &M;
  LLVMContext &C;
  Type *VoidTy;
  Type *I1;
  Type *I8;
  Type *I16;
  Type *I32;
  Type *I64;
  Type *Ptr;
  Type *IntPtr;
  GlobalVariable *Stop;
  GlobalVariable *Thread;
  GlobalVariable *ThreadStarted;
  GlobalVariable *AntiHookState;
  GlobalVariable *EventReported;
  GlobalVariable *Snapshot;
  unsigned SnapshotCount;
  std::string Policy;
  bool DoFrida;
  bool DoInotify;

  Constant *str(StringRef Text, StringRef Name) {
    Constant *Init = ConstantDataArray::getString(C, Text, true);
    auto *GV = new GlobalVariable(M, Init->getType(), true,
                                  GlobalValue::PrivateLinkage, Init, Name);
    GV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    GV->setAlignment(Align(1));
    GV->setSection(".AProtect.rodata");
    Constant *Zero = ConstantInt::get(I32, 0);
    SmallVector<Constant *, 2> Indices{Zero, Zero};
    return ConstantExpr::getInBoundsGetElementPtr(
        Init->getType(), GV, Indices);
  }

  Function *function(StringRef Name, Type *Ret, ArrayRef<Type *> Args,
                     GlobalValue::LinkageTypes Linkage = GlobalValue::InternalLinkage) {
    return Function::Create(FunctionType::get(Ret, Args, false), Linkage,
                            M.getDataLayout().getProgramAddressSpace(), Name, &M);
  }

  FunctionCallee libc(StringRef Name, Type *Ret, ArrayRef<Type *> Args) {
    return M.getOrInsertFunction(Name, FunctionType::get(Ret, Args, false));
  }

  FunctionCallee libcVarargs(StringRef Name, Type *Ret, ArrayRef<Type *> Args) {
    return M.getOrInsertFunction(Name, FunctionType::get(Ret, Args, true));
  }

  BasicBlock *block(Function *F, StringRef Name) {
    return BasicBlock::Create(C, Name, F);
  }

  Value *gep(IRBuilder<> &B, Type *ElementTy, Value *Base, Value *Index) {
    return B.CreateGEP(ElementTy, Base, Index);
  }

  Value *gep(IRBuilder<> &B, Type *ElementTy, Value *Base, uint64_t Index) {
    return B.CreateGEP(ElementTy, Base, ConstantInt::get(IntPtr, Index));
  }

  LoadInst *atomicLoad(IRBuilder<> &B, Type *Ty, Value *Address) {
    auto *Load = B.CreateLoad(Ty, Address);
    Load->setAtomic(AtomicOrdering::Acquire);
    return Load;
  }

  void atomicStore(IRBuilder<> &B, Value *ValueToStore, Value *Address) {
    auto *Store = B.CreateStore(ValueToStore, Address);
    Store->setAtomic(AtomicOrdering::Release);
  }

  void reportMessage(IRBuilder<> &B, StringRef Text, StringRef Name) {
    FunctionCallee Write = libc("write", IntPtr, {I32, Ptr, IntPtr});
    B.CreateCall(Write, {ConstantInt::get(I32, 2), str(Text, Name),
                         ConstantInt::get(IntPtr, Text.size())});
  }

  void degrade(IRBuilder<> &B, StringRef Text, StringRef Name, uint32_t Code,
               bool StopWorker = true) {
    reportMessage(B, Text, Name);
    atomicStore(B, ConstantInt::get(I32, Code), AntiHookState);
    if (StopWorker)
      atomicStore(B, ConstantInt::get(I32, 1), Stop);
  }

  void policyCall(IRBuilder<> &B, StringRef Text, StringRef Name, uint32_t Code) {
    if (Policy == "degrade") {
      degrade(B, Text, Name, Code);
      return;
    }
    if (Policy == "kill") {
      atomicStore(B, ConstantInt::get(I32, Code), AntiHookState);
      reportMessage(B, Text, Name);
      FunctionCallee Getpid = libc("getpid", I32, {});
      FunctionCallee Kill = libc("kill", I32, {I32, I32});
      FunctionCallee Abort = libc("abort", VoidTy, {});
      B.CreateCall(Kill, {B.CreateCall(Getpid), ConstantInt::get(I32, 9)});
      B.CreateCall(Abort);
      return;
    }
    Function *Current = cast<Function>(B.GetInsertBlock()->getParent());
    BasicBlock *First = block(Current, "report.first");
    BasicBlock *Done = block(Current, "report.done");
    Value *Claim = B.CreateAtomicCmpXchg(
        EventReported, ConstantInt::get(I32, 0), ConstantInt::get(I32, 1),
        MaybeAlign(4), AtomicOrdering::Monotonic, AtomicOrdering::Monotonic);
    B.CreateCondBr(B.CreateExtractValue(Claim, 1), First, Done);
    B.SetInsertPoint(First);
    atomicStore(B, ConstantInt::get(I32, Code), AntiHookState);
    reportMessage(B, Text, Name);
    B.CreateBr(Done);
    B.SetInsertPoint(Done);
  }

  Function *emitMapsPath(Function *Self) {
    Function *F = function("__ndkp_frida_self_path", Ptr, {Ptr});
    BasicBlock *Entry = block(F, "entry");
    BasicBlock *Loop = block(F, "loop");
    BasicBlock *Check = block(F, "check");
    BasicBlock *Found = block(F, "found");
    BasicBlock *Done = block(F, "done");
    BasicBlock *NoFile = block(F, "no.file");
    IRBuilder<> B(Entry);
    AllocaInst *Line = B.CreateAlloca(ArrayType::get(I8, 4096), nullptr, "line");
    AllocaInst *Start = B.CreateAlloca(I64, nullptr, "map.start");
    AllocaInst *End = B.CreateAlloca(I64, nullptr, "map.end");
    AllocaInst *Path = B.CreateAlloca(ArrayType::get(I8, 4096), nullptr, "map.path");
    Value *LinePtr = B.CreateInBoundsGEP(ArrayType::get(I8, 4096), Line,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0)});
    Value *PathPtr = B.CreateInBoundsGEP(ArrayType::get(I8, 4096), Path,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0)});
    Value *MapsPath = str("/proc/self/maps", "__ndkp_frida_maps_path");
    Value *ReadMode = str("r", "__ndkp_frida_read_mode");
    Value *Format = str("%llx-%llx %*s %*s %*s %*s %4095[^\n]",
                        "__ndkp_frida_maps_format");
    FunctionCallee Fopen = libc("fopen", Ptr, {Ptr, Ptr});
    FunctionCallee Fgets = libc("fgets", Ptr, {Ptr, I32, Ptr});
    FunctionCallee Fclose = libc("fclose", I32, {Ptr});
    FunctionCallee Sscanf = M.getOrInsertFunction(
        "sscanf", FunctionType::get(I32, {Ptr, Ptr, Ptr, Ptr, Ptr}, true));
    FunctionCallee Strchr = libc("strchr", Ptr, {Ptr, I32});
    FunctionCallee Strdup = libc("strdup", Ptr, {Ptr});
    Value *File = B.CreateCall(Fopen, {MapsPath, ReadMode});
    B.CreateCondBr(B.CreateIsNotNull(File), Loop, NoFile);
    B.SetInsertPoint(Loop);
    Value *Got = B.CreateCall(Fgets, {LinePtr, ConstantInt::get(I32, 4096), File});
    B.CreateCondBr(B.CreateIsNotNull(Got), Check, Done);
    B.SetInsertPoint(Check);
    Value *Parsed = B.CreateCall(Sscanf, {LinePtr, Format,
        B.CreateBitCast(Start, Ptr), B.CreateBitCast(End, Ptr),
        B.CreateBitCast(PathPtr, Ptr)});
    BasicBlock *ParsedPath = block(F, "parsed.maps.path");
    B.CreateCondBr(B.CreateICmpSGE(Parsed, ConstantInt::get(I32, 3)),
                   ParsedPath, Loop);
    B.SetInsertPoint(ParsedPath);
    Value *Address = B.CreatePtrToInt(F->getArg(0), I64);
    Value *HasPath = B.CreateIsNotNull(B.CreateCall(
        Strchr, {PathPtr, ConstantInt::get(I32, '/')}));
    Value *InMap = B.CreateAnd(
        B.CreateAnd(B.CreateICmpUGE(Address, B.CreateLoad(I64, Start)),
                    B.CreateICmpULT(Address, B.CreateLoad(I64, End))), HasPath);
    B.CreateCondBr(InMap, Found, Loop);
    B.SetInsertPoint(Found);
    B.CreateCall(Fclose, {File});
    B.CreateRet(B.CreateCall(Strdup, {PathPtr}));
    B.SetInsertPoint(Done);
    B.CreateCall(Fclose, {File});
    B.CreateRet(ConstantPointerNull::get(cast<PointerType>(Ptr)));
    B.SetInsertPoint(NoFile);
    B.CreateRet(ConstantPointerNull::get(cast<PointerType>(Ptr)));
    return F;
  }

  Function *emitMapsCheck() {
    Function *F = function("__ndkp_frida_scan_maps", I1, {});
    BasicBlock *Entry = block(F, "entry");
    BasicBlock *Loop = block(F, "loop");
    BasicBlock *ReadLine = block(F, "read.line");
    BasicBlock *Check0 = block(F, "check.0");
    BasicBlock *Check1 = block(F, "check.1");
    BasicBlock *Check2 = block(F, "check.2");
    BasicBlock *Check3 = block(F, "check.3");
    BasicBlock *Found = block(F, "found");
    BasicBlock *NoFile = block(F, "no.file");
    BasicBlock *Done = block(F, "done");
    IRBuilder<> B(Entry);
    AllocaInst *Line = B.CreateAlloca(ArrayType::get(I8, 4096), nullptr, "line");
    AllocaInst *Path = B.CreateAlloca(ArrayType::get(I8, 4096), nullptr, "maps.path");
    Value *MapsPath = str("/proc/self/maps", "__ndkp_frida_maps_path");
    Value *ReadMode = str("r", "__ndkp_frida_read_mode");
    Value *Format = str("%*s %*s %*s %*s %*s %4095[^\n]",
                        "__ndkp_frida_maps_path_format");
    FunctionCallee Fopen = libc("fopen", Ptr, {Ptr, Ptr});
    FunctionCallee Fgets = libc("fgets", Ptr, {Ptr, I32, Ptr});
    FunctionCallee Fclose = libc("fclose", I32, {Ptr});
    FunctionCallee Sscanf = libcVarargs("sscanf", I32, {Ptr, Ptr});
    FunctionCallee Strstr = libc("strstr", Ptr, {Ptr, Ptr});
    Value *File = B.CreateCall(Fopen, {MapsPath, ReadMode});
    B.CreateCondBr(B.CreateIsNotNull(File), Loop, NoFile);

    B.SetInsertPoint(Loop);
    Value *LinePtr = B.CreateInBoundsGEP(ArrayType::get(I8, 4096), Line,
                                         {ConstantInt::get(I32, 0),
                                          ConstantInt::get(I32, 0)});
    Value *Got = B.CreateCall(Fgets, {LinePtr, ConstantInt::get(I32, 4096), File});
    B.CreateCondBr(B.CreateIsNotNull(Got), ReadLine, Done);

    B.SetInsertPoint(ReadLine);
    Value *PathPtr = B.CreateInBoundsGEP(ArrayType::get(I8, 4096), Path,
                                         {ConstantInt::get(I32, 0),
                                          ConstantInt::get(I32, 0)});
    Value *Parsed = B.CreateCall(Sscanf, {LinePtr, Format, PathPtr});
    Value *S0 = str("gum-js-loop", "__ndkp_frida_sig0");
    Value *S1 = str("frida-gadget", "__ndkp_frida_sig1");
    Value *S2 = str("frida-agent", "__ndkp_frida_sig2");
    Value *S3 = str("linjector", "__ndkp_frida_sig3");
    B.CreateCondBr(B.CreateICmpEQ(Parsed, ConstantInt::get(I32, 1)), Check0, Loop);

    B.SetInsertPoint(Check0);
    B.CreateCondBr(B.CreateIsNotNull(B.CreateCall(Strstr, {PathPtr, S0})), Found, Check1);
    B.SetInsertPoint(Check1);
    B.CreateCondBr(B.CreateIsNotNull(B.CreateCall(Strstr, {PathPtr, S1})), Found, Check2);
    B.SetInsertPoint(Check2);
    B.CreateCondBr(B.CreateIsNotNull(B.CreateCall(Strstr, {PathPtr, S2})), Found, Check3);
    B.SetInsertPoint(Check3);
    B.CreateCondBr(B.CreateIsNotNull(B.CreateCall(Strstr, {PathPtr, S3})), Found, Loop);

    B.SetInsertPoint(Found);
    B.CreateCall(Fclose, {File});
    B.CreateRet(ConstantInt::getTrue(C));
    B.SetInsertPoint(Done);
    B.CreateCall(Fclose, {File});
    B.CreateRet(ConstantInt::getFalse(C));
    B.SetInsertPoint(NoFile);
    B.CreateRet(ConstantInt::getFalse(C));
    return F;
  }

  Function *emitPortCheck() {
    Function *F = function("__ndkp_frida_check_port", I1, {I8, I8});
    Value *High = F->getArg(0);
    Value *Low = F->getArg(1);
    BasicBlock *Entry = block(F, "entry");
    BasicBlock *Connected = block(F, "connected");
    BasicBlock *Wait = block(F, "wait");
    BasicBlock *PollResult = block(F, "poll.result");
    BasicBlock *SocketError = block(F, "socket.error");
    BasicBlock *CleanupFalse = block(F, "cleanup.false");
    IRBuilder<> B(Entry);
    FunctionCallee Socket = libc("socket", I32, {I32, I32, I32});
    FunctionCallee Connect = libc("connect", I32, {I32, Ptr, I32});
    FunctionCallee Poll = libc("poll", I32, {Ptr, IntPtr, I32});
    FunctionCallee GetSockOpt = libc("getsockopt", I32, {I32, I32, I32, Ptr, Ptr});
    FunctionCallee Close = libc("close", I32, {I32});
    Value *Fd = B.CreateCall(Socket,
        {ConstantInt::get(I32, 2), ConstantInt::get(I32, 0x800 | 0x80000 | 1),
         ConstantInt::get(I32, 0)});
    B.CreateCondBr(B.CreateICmpSGE(Fd, ConstantInt::get(I32, 0)), Wait,
                   CleanupFalse);

    B.SetInsertPoint(Wait);
    AllocaInst *Addr = B.CreateAlloca(ArrayType::get(I8, 16), nullptr, "sockaddr");
    for (unsigned I = 0; I != 16; ++I) {
      Value *P = B.CreateInBoundsGEP(ArrayType::get(I8, 16), Addr,
                                    {ConstantInt::get(I32, 0), ConstantInt::get(I32, I)});
      B.CreateStore(ConstantInt::get(I8, 0), P);
    }
    auto AddrByte = [&](unsigned I) {
      return B.CreateInBoundsGEP(ArrayType::get(I8, 16), Addr,
                                 {ConstantInt::get(I32, 0), ConstantInt::get(I32, I)});
    };
    B.CreateStore(ConstantInt::get(I8, 2), AddrByte(0));
    B.CreateStore(High, AddrByte(2));
    B.CreateStore(Low, AddrByte(3));
    B.CreateStore(ConstantInt::get(I8, 127), AddrByte(4));
    B.CreateStore(ConstantInt::get(I8, 0), AddrByte(5));
    B.CreateStore(ConstantInt::get(I8, 0), AddrByte(6));
    B.CreateStore(ConstantInt::get(I8, 1), AddrByte(7));
    Value *ConnectRet = B.CreateCall(Connect,
        {Fd, B.CreateBitCast(Addr, Ptr), ConstantInt::get(I32, 16)});
    B.CreateCondBr(B.CreateICmpEQ(ConnectRet, ConstantInt::get(I32, 0)),
                   Connected, PollResult);

    B.SetInsertPoint(PollResult);
    StructType *PollFdTy = StructType::get(C, {I32, I16, I16});
    AllocaInst *PollFd = B.CreateAlloca(PollFdTy, nullptr, "pollfd");
    B.CreateStore(Fd, B.CreateStructGEP(PollFdTy, PollFd, 0));
    B.CreateStore(ConstantInt::get(I16, 4), B.CreateStructGEP(PollFdTy, PollFd, 1));
    B.CreateStore(ConstantInt::get(I16, 0), B.CreateStructGEP(PollFdTy, PollFd, 2));
    Value *Ready = B.CreateCall(Poll,
        {B.CreateBitCast(PollFd, Ptr), ConstantInt::get(IntPtr, 1), ConstantInt::get(I32, 50)});
    BasicBlock *TimedOut = block(F, "timed.out");
    BasicBlock *PollFailed = block(F, "poll.failed");
    B.CreateCondBr(B.CreateICmpSGT(Ready, ConstantInt::get(I32, 0)), SocketError,
                   TimedOut);

    B.SetInsertPoint(TimedOut);
    B.CreateCondBr(B.CreateICmpEQ(Ready, ConstantInt::get(I32, 0)), CleanupFalse,
                   PollFailed);
    B.SetInsertPoint(PollFailed);
    B.CreateBr(CleanupFalse);

    B.SetInsertPoint(SocketError);
    AllocaInst *Err = B.CreateAlloca(I32, nullptr, "socket.error");
    AllocaInst *ErrLen = B.CreateAlloca(I32, nullptr, "socket.error.length");
    B.CreateStore(ConstantInt::get(I32, 0), Err);
    B.CreateStore(ConstantInt::get(I32, 4), ErrLen);
    Value *OptRet = B.CreateCall(GetSockOpt,
        {Fd, ConstantInt::get(I32, 1), ConstantInt::get(I32, 4),
         B.CreateBitCast(Err, Ptr), B.CreateBitCast(ErrLen, Ptr)});
    BasicBlock *SocketRefused = block(F, "socket.refused");
    BasicBlock *SocketInconclusive = block(F, "socket.inconclusive");
    B.CreateCondBr(B.CreateICmpNE(OptRet, ConstantInt::get(I32, 0)),
                   CleanupFalse, SocketInconclusive);
    B.SetInsertPoint(SocketInconclusive);
    Value *SocketErrorCode = B.CreateLoad(I32, Err);
    B.CreateCondBr(B.CreateICmpEQ(SocketErrorCode, ConstantInt::get(I32, 0)),
                   Connected, SocketRefused);
    B.SetInsertPoint(SocketRefused);
    B.CreateCondBr(B.CreateICmpEQ(SocketErrorCode, ConstantInt::get(I32, 111)),
                    CleanupFalse, CleanupFalse);

    B.SetInsertPoint(Connected);
    B.CreateCall(Close, {Fd});
    B.CreateRet(ConstantInt::getTrue(C));
    B.SetInsertPoint(CleanupFalse);
    B.CreateCall(Close, {Fd});
    B.CreateRet(ConstantInt::getFalse(C));
    return F;
  }

  Function *emitSnapshotCheck() {
    if (!Snapshot)
      return nullptr;
    StructType *TableTy = cast<StructType>(Snapshot->getValueType());
    StructType *HeaderTy = cast<StructType>(TableTy->getElementType(0));
    StructType *RecordTy = cast<StructType>(TableTy->getElementType(1)->getArrayElementType());
    Function *F = function("__ndkp_frida_check_snapshot", I1, {});
    BasicBlock *Entry = block(F, "entry");
    BasicBlock *InitIndex = block(F, "init.index");
    BasicBlock *NextRecord = block(F, "next.record");
    BasicBlock *Body = block(F, "record.body");
    BasicBlock *Bad = block(F, "bad");
    BasicBlock *Good = block(F, "good");
    IRBuilder<> B(Entry);
    Value *Header = B.CreateStructGEP(TableTy, Snapshot, 0);
    LoadInst *Magic = B.CreateLoad(I32, B.CreateStructGEP(HeaderTy, Header, 0));
    Magic->setVolatile(true);
    LoadInst *Version = B.CreateLoad(I32, B.CreateStructGEP(HeaderTy, Header, 1));
    Version->setVolatile(true);
    LoadInst *Count = B.CreateLoad(I32, B.CreateStructGEP(HeaderTy, Header, 2));
    Count->setVolatile(true);
    Value *HeaderOK = B.CreateAnd(
        B.CreateAnd(B.CreateICmpEQ(Magic, ConstantInt::get(I32, SnapshotMagic)),
                    B.CreateICmpEQ(Version, ConstantInt::get(I32, SnapshotVersion))),
        B.CreateICmpEQ(Count, ConstantInt::get(I32, SnapshotCount)));
    B.CreateCondBr(HeaderOK, InitIndex, Bad);

    B.SetInsertPoint(InitIndex);
    AllocaInst *Index = B.CreateAlloca(I32, nullptr, "snapshot.index");
    B.CreateStore(ConstantInt::get(I32, 0), Index);
    B.CreateBr(NextRecord);
    B.SetInsertPoint(NextRecord);
    Value *I = B.CreateLoad(I32, Index);
    B.CreateCondBr(B.CreateICmpULT(I, ConstantInt::get(I32, SnapshotCount)),
                   Body, Good);
    B.SetInsertPoint(Body);
    Value *Array = B.CreateStructGEP(TableTy, Snapshot, 1);
    Value *RecordArray = B.CreateBitCast(Array, PointerType::getUnqual(RecordTy));
    Value *Record = B.CreateGEP(RecordTy, RecordArray, I);
    LoadInst *Target = B.CreateLoad(Ptr, B.CreateStructGEP(RecordTy, Record, 0));
    Target->setVolatile(true);
    LoadInst *Expected = B.CreateLoad(I32, B.CreateStructGEP(RecordTy, Record, 1));
    Expected->setVolatile(true);
    LoadInst *Ready = B.CreateLoad(I32, B.CreateStructGEP(RecordTy, Record, 2));
    Ready->setVolatile(true);
    Value *RecordOK = B.CreateAnd(
        B.CreateAnd(B.CreateIsNotNull(Target),
                    B.CreateICmpEQ(Ready, ConstantInt::get(I32, SnapshotReady))),
        B.CreateICmpEQ(Expected, B.CreateCall(emitCRC32(), {Target})));
    BasicBlock *Advance = block(F, "advance");
    B.CreateCondBr(RecordOK, Advance, Bad);
    B.SetInsertPoint(Advance);
    B.CreateStore(B.CreateAdd(I, ConstantInt::get(I32, 1)), Index);
    B.CreateBr(NextRecord);

    B.SetInsertPoint(Bad);
    B.CreateRet(ConstantInt::getFalse(C));
    B.SetInsertPoint(Good);
    B.CreateRet(ConstantInt::getTrue(C));
    return F;
  }

  Function *emitCRC32() {
    if (Function *Existing = M.getFunction("__ndkp_frida_crc32"))
      return Existing;
    Function *F = function("__ndkp_frida_crc32", I32, {Ptr});
    IRBuilder<> B(block(F, "entry"));
    Value *CRC = ConstantInt::get(I32, 0xffffffffu);
    for (unsigned I = 0; I != 64; ++I) {
      Value *P = gep(B, I8, F->getArg(0), I);
      LoadInst *Byte = B.CreateLoad(I8, P);
      Byte->setVolatile(true);
      CRC = B.CreateXor(CRC, B.CreateZExt(Byte, I32));
      for (unsigned Bit = 0; Bit != 8; ++Bit) {
        Value *LowBit = B.CreateAnd(CRC, ConstantInt::get(I32, 1));
        Value *Mask = B.CreateSub(ConstantInt::get(I32, 0), LowBit);
        CRC = B.CreateXor(B.CreateLShr(CRC, 1),
                          B.CreateAnd(Mask, ConstantInt::get(I32, 0xedb88320u)));
      }
    }
    B.CreateRet(B.CreateXor(CRC, ConstantInt::get(I32, 0xffffffffu)));
    return F;
  }

  Function *emitInspect(Function *Maps, Function *Port, Function *SnapshotCheck) {
    Function *F = function("__ndkp_frida_inspect", VoidTy, {});
    BasicBlock *Entry = block(F, "entry");
    BasicBlock *SnapshotOK = block(F, "snapshot.ok");
    BasicBlock *MapsCheck = block(F, "maps.check");
    BasicBlock *MapsFound = block(F, "maps.found");
    BasicBlock *Port0Check = block(F, "port.27042");
    BasicBlock *Port0Found = block(F, "port.27042.found");
    BasicBlock *Port1Check = block(F, "port.27043");
    BasicBlock *Port1Found = block(F, "port.27043.found");
    BasicBlock *Return = block(F, "return");
    BasicBlock *SnapshotBad = block(F, "snapshot.bad");
    IRBuilder<> B(Entry);
    if (SnapshotCheck) {
      Value *OK = B.CreateCall(SnapshotCheck);
      B.CreateCondBr(OK, SnapshotOK, SnapshotBad);
      B.SetInsertPoint(SnapshotBad);
      policyCall(B, "[A-LLVM] sensitive code snapshot mismatch\n", "__ndkp_frida_snapshot_report", 1);
      B.CreateRetVoid();
    } else {
      B.CreateBr(SnapshotOK);
      IRBuilder<> Unused(SnapshotBad);
      Unused.CreateUnreachable();
    }
    B.SetInsertPoint(SnapshotOK);
    B.CreateBr(MapsCheck);

    B.SetInsertPoint(MapsCheck);
    Value *HasMap = B.CreateCall(Maps);
    B.CreateCondBr(HasMap, MapsFound, Port0Check);
    B.SetInsertPoint(MapsFound);
    policyCall(B, "[A-LLVM] Frida maps indicator detected\n", "__ndkp_frida_maps_report", 2);
    B.CreateRetVoid();

    B.SetInsertPoint(Port0Check);
    Value *Port0 = B.CreateCall(Port, {ConstantInt::get(I8, 0x69), ConstantInt::get(I8, 0xa2)});
    B.CreateCondBr(Port0, Port0Found, Port1Check);
    B.SetInsertPoint(Port0Found);
    policyCall(B, "[A-LLVM] Frida local port detected\n", "__ndkp_frida_port_report", 3);
    B.CreateRetVoid();

    B.SetInsertPoint(Port1Check);
    Value *Port1 = B.CreateCall(Port, {ConstantInt::get(I8, 0x69), ConstantInt::get(I8, 0xa3)});
    B.CreateCondBr(Port1, Port1Found, Return);
    B.SetInsertPoint(Port1Found);
    policyCall(B, "[A-LLVM] Frida local port detected\n",
               "__ndkp_frida_port_report", 3);
    B.CreateRetVoid();
    B.SetInsertPoint(Return);
    B.CreateRetVoid();
    return F;
  }

  Function *emitEventCheck() {
    Function *F = function("__ndkp_frida_read_events", I1, {I32, I32, I32, Ptr});
    Value *Fd = F->getArg(0), *FileWd = F->getArg(1), *DirWd = F->getArg(2),
          *BaseName = F->getArg(3);
    BasicBlock *Entry = block(F, "entry");
    BasicBlock *Loop = block(F, "loop");
    BasicBlock *Body = block(F, "body");
    BasicBlock *CheckDir = block(F, "check.dir");
    BasicBlock *ValidEvent = block(F, "valid.event");
    BasicBlock *Advance = block(F, "advance");
    BasicBlock *Hit = block(F, "hit");
    BasicBlock *Miss = block(F, "miss");
    IRBuilder<> B(Entry);
    AllocaInst *Buffer = B.CreateAlloca(ArrayType::get(I8, 4096), nullptr, "events");
    Value *BufferPtr = B.CreateInBoundsGEP(ArrayType::get(I8, 4096), Buffer,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0)});
    FunctionCallee Read = libc("read", IntPtr, {I32, Ptr, IntPtr});
    Value *N = B.CreateCall(Read, {Fd, BufferPtr, ConstantInt::get(IntPtr, 4096)});
    B.CreateCondBr(B.CreateICmpSGT(N, ConstantInt::get(IntPtr, 0)), Loop, Miss);
    B.SetInsertPoint(Loop);
    AllocaInst *Offset = B.CreateAlloca(IntPtr, nullptr, "offset");
    B.CreateStore(ConstantInt::get(IntPtr, 0), Offset);
    B.CreateBr(Body);
    B.SetInsertPoint(Body);
    Value *At = B.CreateLoad(IntPtr, Offset);
    Value *Enough = B.CreateICmpULE(B.CreateAdd(At, ConstantInt::get(IntPtr, 16)), N);
    BasicBlock *Header = block(F, "event.header");
    B.CreateCondBr(Enough, Header, Miss);
    B.SetInsertPoint(Header);
    Value *Event = gep(B, I8, BufferPtr, At);
    Value *NameLenPtr = gep(B, I8, Event, 12);
    Value *NameLen32 = B.CreateLoad(I32, B.CreateBitCast(NameLenPtr, PointerType::getUnqual(I32)));
    Value *NameLen = B.CreateZExt(NameLen32, IntPtr);
    Value *Payload = B.CreateSub(N, B.CreateAdd(At, ConstantInt::get(IntPtr, 16)));
    Value *Aligned = B.CreateICmpEQ(
        B.CreateAnd(NameLen32, ConstantInt::get(I32, 3)), ConstantInt::get(I32, 0));
    B.CreateCondBr(B.CreateAnd(Enough,
                              B.CreateAnd(Aligned, B.CreateICmpULE(NameLen, Payload))),
                   ValidEvent, Miss);
    B.SetInsertPoint(ValidEvent);
    Value *EventWd = B.CreateLoad(I32, B.CreateBitCast(Event, PointerType::getUnqual(I32)));
    Value *MaskPtr = gep(B, I8, Event, 4);
    Value *Mask = B.CreateLoad(I32, B.CreateBitCast(MaskPtr, PointerType::getUnqual(I32)));
    Value *FileMask = B.CreateICmpNE(
        B.CreateAnd(Mask, ConstantInt::get(I32, 0x2 | 0x4 | 0x8 | 0x400 | 0x800 | 0x8000)),
        ConstantInt::get(I32, 0));
    Value *FileEvent = B.CreateAnd(B.CreateICmpEQ(EventWd, FileWd), FileMask);
    Value *DirMask = B.CreateICmpNE(
        B.CreateAnd(Mask, ConstantInt::get(I32, 0x40 | 0x80 | 0x100 | 0x200)),
        ConstantInt::get(I32, 0));
    Value *DirEvent = B.CreateAnd(B.CreateICmpEQ(EventWd, DirWd), DirMask);
    Value *Overflow = B.CreateICmpNE(
        B.CreateAnd(Mask, ConstantInt::get(I32, 0x4000)), ConstantInt::get(I32, 0));
    B.CreateCondBr(B.CreateOr(FileEvent, Overflow), Hit, CheckDir);
    B.SetInsertPoint(CheckDir);
    BasicBlock *HasName = block(F, "event.has.name");
    B.CreateCondBr(B.CreateAnd(DirEvent, B.CreateICmpNE(NameLen, ConstantInt::get(IntPtr, 0))),
                   HasName, Advance);
    B.SetInsertPoint(HasName);
    Value *EventName = gep(B, I8, Event, 16);
    FunctionCallee Strnlen = libc("strnlen", IntPtr, {Ptr, IntPtr});
    FunctionCallee Strlen = libc("strlen", IntPtr, {Ptr});
    FunctionCallee Memcmp = libc("memcmp", I32, {Ptr, Ptr, IntPtr});
    Value *EventNameLen = B.CreateCall(Strnlen,
        {EventName, NameLen});
    Value *BaseNameLen = B.CreateCall(Strlen, {BaseName});
    Value *NameTerminated = B.CreateICmpULT(EventNameLen, NameLen);
    Value *SameLength = B.CreateICmpEQ(EventNameLen, BaseNameLen);
    Value *SameBytes = B.CreateICmpEQ(B.CreateCall(Memcmp,
        {EventName, BaseName, EventNameLen}), ConstantInt::get(I32, 0));
    Value *SameName = B.CreateAnd(NameTerminated, B.CreateAnd(SameLength, SameBytes));
    B.CreateCondBr(SameName, Hit, Advance);
    B.SetInsertPoint(Advance);
    Value *Step = B.CreateAdd(ConstantInt::get(IntPtr, 16), NameLen);
    B.CreateStore(B.CreateAdd(At, Step), Offset);
    B.CreateBr(Body);
    B.SetInsertPoint(Hit);
    B.CreateRet(ConstantInt::getTrue(C));
    B.SetInsertPoint(Miss);
    B.CreateRet(ConstantInt::getFalse(C));
    return F;
  }

  Function *emitWorker(Function *Inspect) {
    Function *F = function("__ndkp_frida_worker", Ptr, {Ptr});
    BasicBlock *Entry = block(F, "entry");
    BasicBlock *Loop = block(F, "loop");
    BasicBlock *AfterInspect = block(F, "after.inspect");
    BasicBlock *PollBlock = block(F, "poll");
    BasicBlock *ReadEvents = block(F, "read.events");
    BasicBlock *HandleEvent = block(F, "handle.event");
    BasicBlock *Exit = block(F, "exit");
    BasicBlock *InitFailure = block(F, "initialization.failure");
    IRBuilder<> B(Entry);
    FunctionCallee Poll = libc("poll", I32, {Ptr, IntPtr, I32});
    FunctionCallee InotifyInit = libc("inotify_init1", I32, {I32});
    FunctionCallee AddWatch = libc("inotify_add_watch", I32, {I32, Ptr, I32});
    FunctionCallee Close = libc("close", I32, {I32});
    FunctionCallee Fopen = libc("fopen", Ptr, {Ptr, Ptr});
    FunctionCallee Fgets = libc("fgets", Ptr, {Ptr, I32, Ptr});
    FunctionCallee Fclose = libc("fclose", I32, {Ptr});
    FunctionCallee Sscanf = libcVarargs("sscanf", I32, {Ptr, Ptr});
    FunctionCallee Strchr = libc("strchr", Ptr, {Ptr, I32});
    FunctionCallee Strdup = libc("strdup", Ptr, {Ptr});
    FunctionCallee Free = libc("free", VoidTy, {Ptr});
    FunctionCallee Strrchr = libc("strrchr", Ptr, {Ptr, I32});
    AllocaInst *InFdSlot = B.CreateAlloca(I32, nullptr, "inotify.fd");
    AllocaInst *FileWdSlot = B.CreateAlloca(I32, nullptr, "file.watch");
    AllocaInst *DirWdSlot = B.CreateAlloca(I32, nullptr, "directory.watch");
    AllocaInst *FilePathSlot = B.CreateAlloca(Ptr, nullptr, "file.path");
    AllocaInst *DirPathSlot = B.CreateAlloca(Ptr, nullptr, "directory.path");
    AllocaInst *BaseNameSlot = B.CreateAlloca(Ptr, nullptr, "base.name");
    B.CreateStore(ConstantInt::get(I32, -1), InFdSlot);
    B.CreateStore(ConstantInt::get(I32, -1), FileWdSlot);
    B.CreateStore(ConstantInt::get(I32, -1), DirWdSlot);
    B.CreateStore(ConstantPointerNull::get(cast<PointerType>(Ptr)), FilePathSlot);
    B.CreateStore(ConstantPointerNull::get(cast<PointerType>(Ptr)), DirPathSlot);
    B.CreateStore(ConstantPointerNull::get(cast<PointerType>(Ptr)), BaseNameSlot);

    Value *InFd = ConstantInt::get(I32, -1);
    Value *FileWd = ConstantInt::get(I32, -1);
    Value *DirWd = ConstantInt::get(I32, -1);

    if (DoInotify) {
      Function *SelfPath = emitMapsPath(F);
      Value *Path = B.CreateCall(SelfPath, {B.CreateBitCast(F, Ptr)});
      B.CreateStore(Path, FilePathSlot);
      BasicBlock *PathFound = block(F, "maps.path.found");
      B.CreateCondBr(B.CreateIsNotNull(Path), PathFound, InitFailure);
      B.SetInsertPoint(PathFound);
      Value *Directory = B.CreateCall(Strdup, {Path});
      B.CreateStore(Directory, DirPathSlot);
      BasicBlock *GotPath = block(F, "got.maps.path");
      B.CreateCondBr(B.CreateIsNotNull(Directory), GotPath, InitFailure);
      B.SetInsertPoint(GotPath);
      Value *Dir = B.CreateLoad(Ptr, DirPathSlot);
      Value *File = B.CreateLoad(Ptr, FilePathSlot);
      Value *Slash = B.CreateCall(Strrchr, {Dir, ConstantInt::get(I32, '/')});
      Value *FileSlash = B.CreateCall(Strrchr, {File, ConstantInt::get(I32, '/')});
      BasicBlock *GotSlash = block(F, "got.path.slash");
      B.CreateCondBr(B.CreateAnd(B.CreateIsNotNull(Slash),
                                 B.CreateIsNotNull(FileSlash)),
                     GotSlash, InitFailure);
      B.SetInsertPoint(GotSlash);
      B.CreateStore(gep(B, I8, FileSlash, 1),
                    BaseNameSlot);
      BasicBlock *RootDirectory = block(F, "root.directory");
      BasicBlock *ParentDirectory = block(F, "parent.directory");
      BasicBlock *DirectoryReady = block(F, "directory.ready");
      B.CreateCondBr(B.CreateICmpEQ(Slash, Dir), RootDirectory, ParentDirectory);
      B.SetInsertPoint(RootDirectory);
      B.CreateStore(ConstantInt::get(I8, 0), gep(B, I8, Slash, 1));
      B.CreateBr(DirectoryReady);
      B.SetInsertPoint(ParentDirectory);
      B.CreateStore(ConstantInt::get(I8, 0), Slash);
      B.CreateBr(DirectoryReady);
      B.SetInsertPoint(DirectoryReady);
      InFd = B.CreateCall(InotifyInit, {ConstantInt::get(I32, 0x800 | 0x80000)});
      B.CreateStore(InFd, InFdSlot);
      BasicBlock *GotFd = block(F, "got.inotify.fd");
      B.CreateCondBr(B.CreateICmpSGE(InFd, ConstantInt::get(I32, 0)),
                     GotFd, InitFailure);
      B.SetInsertPoint(GotFd);
      FileWd = B.CreateCall(AddWatch,
          {InFd, File, ConstantInt::get(I32, 0x2 | 0x4 | 0x40 | 0x80 |
                                         0x400 | 0x800)});
      DirWd = B.CreateCall(AddWatch,
          {InFd, Dir, ConstantInt::get(I32, 0x40 | 0x80 | 0x100 | 0x200)});
      Value *WatchesOK = B.CreateAnd(B.CreateICmpSGE(FileWd, ConstantInt::get(I32, 0)),
                                     B.CreateICmpSGE(DirWd, ConstantInt::get(I32, 0)));
      BasicBlock *WatchesReady = block(F, "watches.ready");
      B.CreateCondBr(WatchesOK, WatchesReady, InitFailure);
      B.SetInsertPoint(WatchesReady);
      B.CreateStore(FileWd, FileWdSlot);
      B.CreateStore(DirWd, DirWdSlot);
      B.CreateBr(Loop);
    } else {
      B.CreateBr(Loop);
    }
    B.SetInsertPoint(Loop);
    LoadInst *StopValue = atomicLoad(B, I32, Stop);
    StopValue->setVolatile(true);
    B.CreateCondBr(B.CreateICmpNE(StopValue, ConstantInt::get(I32, 0)), Exit,
                   AfterInspect);
    B.SetInsertPoint(AfterInspect);
    if (DoFrida)
      B.CreateCall(Inspect);
    B.CreateBr(PollBlock);

    B.SetInsertPoint(PollBlock);
    if (DoInotify) {
      Value *ActiveFd = B.CreateLoad(I32, InFdSlot);
      BasicBlock *PollActive = block(F, "poll.inotify.active");
      BasicBlock *PollDormant = block(F, "poll.inotify.dormant");
      B.CreateCondBr(B.CreateICmpSGE(ActiveFd, ConstantInt::get(I32, 0)),
                     PollActive, PollDormant);
      B.SetInsertPoint(PollDormant);
      B.CreateCall(Poll, {ConstantPointerNull::get(cast<PointerType>(Ptr)),
                          ConstantInt::get(IntPtr, 0), ConstantInt::get(I32, 1000)});
      B.CreateBr(Loop);
      B.SetInsertPoint(PollActive);
      StructType *PollFdTy = StructType::get(C, {I32, I16, I16});
      AllocaInst *PollFd = B.CreateAlloca(PollFdTy, nullptr, "pollfd");
      B.CreateStore(ActiveFd, B.CreateStructGEP(PollFdTy, PollFd, 0));
      B.CreateStore(ConstantInt::get(I16, 1), B.CreateStructGEP(PollFdTy, PollFd, 1));
      B.CreateStore(ConstantInt::get(I16, 0), B.CreateStructGEP(PollFdTy, PollFd, 2));
      Value *Ready = B.CreateCall(Poll,
          {B.CreateBitCast(PollFd, Ptr), ConstantInt::get(IntPtr, 1), ConstantInt::get(I32, 1000)});
      BasicBlock *PollFailure = block(F, "poll.failure");
      BasicBlock *PollReady = block(F, "poll.ready");
      B.CreateCondBr(B.CreateICmpSLT(Ready, ConstantInt::get(I32, 0)),
                     PollFailure, PollReady);
      B.SetInsertPoint(PollFailure);
      B.CreateBr(InitFailure);
      B.SetInsertPoint(PollReady);
      B.CreateCondBr(B.CreateICmpSGT(Ready, ConstantInt::get(I32, 0)), ReadEvents, Loop);
      B.SetInsertPoint(ReadEvents);
      Function *ReadEventFn = emitEventCheck();
      Value *Changed = B.CreateCall(ReadEventFn,
          {ActiveFd, B.CreateLoad(I32, FileWdSlot), B.CreateLoad(I32, DirWdSlot),
           B.CreateLoad(Ptr, BaseNameSlot)});
      B.CreateCondBr(Changed, HandleEvent, Loop);
      B.SetInsertPoint(HandleEvent);
      policyCall(B, "[A-LLVM] watched shared object changed\n", "__ndkp_inotify_changed_report", 4);
      Value *NewWd = B.CreateCall(AddWatch,
          {ActiveFd, B.CreateLoad(Ptr, FilePathSlot), ConstantInt::get(I32, 0x2 | 0x4 | 0x40 | 0x80 | 0x400 | 0x800)});
      BasicBlock *WatchRestored = block(F, "watch.restored");
      B.CreateCondBr(B.CreateICmpSGE(NewWd, ConstantInt::get(I32, 0)), WatchRestored,
                     InitFailure);
      B.SetInsertPoint(WatchRestored);
      B.CreateStore(NewWd, FileWdSlot);
      B.CreateBr(Loop);
    } else {
      B.CreateCall(Poll, {ConstantPointerNull::get(cast<PointerType>(Ptr)),
                          ConstantInt::get(IntPtr, 0), ConstantInt::get(I32, 1000)});
      B.CreateBr(Loop);
      IRBuilder<> UnusedRead(ReadEvents);
      UnusedRead.CreateUnreachable();
      IRBuilder<> UnusedEvent(HandleEvent);
      UnusedEvent.CreateUnreachable();
    }
    B.SetInsertPoint(Exit);
    Value *ExitFd = B.CreateLoad(I32, InFdSlot);
    BasicBlock *CloseExitFd = block(F, "exit.close.fd");
    BasicBlock *ExitDone = block(F, "exit.done");
    B.CreateCondBr(B.CreateICmpSGE(ExitFd, ConstantInt::get(I32, 0)),
                   CloseExitFd, ExitDone);
    B.SetInsertPoint(CloseExitFd);
    B.CreateCall(Close, {ExitFd});
    B.CreateBr(ExitDone);
    B.SetInsertPoint(ExitDone);
    B.CreateCall(Free, {B.CreateLoad(Ptr, FilePathSlot)});
    B.CreateCall(Free, {B.CreateLoad(Ptr, DirPathSlot)});
    B.CreateRet(ConstantPointerNull::get(cast<PointerType>(Ptr)));
    B.SetInsertPoint(InitFailure);
    if (DoInotify) {
      Value *OpenFd = B.CreateLoad(I32, InFdSlot);
      BasicBlock *HasFd = block(F, "failure.has.fd");
      BasicBlock *NoFd = block(F, "failure.no.fd");
      B.CreateCondBr(B.CreateICmpSGE(OpenFd, ConstantInt::get(I32, 0)), HasFd, NoFd);
      B.SetInsertPoint(HasFd);
      B.CreateStore(ConstantInt::get(I32, -1), InFdSlot);
      B.CreateCall(Close, {OpenFd});
      B.CreateBr(NoFd);
      B.SetInsertPoint(NoFd);
    }
    B.CreateCall(Free, {B.CreateLoad(Ptr, FilePathSlot)});
    B.CreateCall(Free, {B.CreateLoad(Ptr, DirPathSlot)});
    B.CreateStore(ConstantPointerNull::get(cast<PointerType>(Ptr)), FilePathSlot);
    B.CreateStore(ConstantPointerNull::get(cast<PointerType>(Ptr)), DirPathSlot);
    B.CreateStore(ConstantPointerNull::get(cast<PointerType>(Ptr)), BaseNameSlot);
    degrade(B, "[A-LLVM] inotify setup failed\n", "__ndkp_inotify_init_report", 5, !DoFrida);
    B.CreateBr(Loop);
    return F;
  }

  void makeSnapshot(ArrayRef<Function *> Functions) {
    if (Functions.empty())
      return;
    SnapshotCount = Functions.size();
    StructType *HeaderTy = StructType::get(C, {I32, I32, I32, I32});
    StructType *RecordTy = StructType::get(C, {Ptr, I32, I32});
    ArrayType *RecordsTy = ArrayType::get(RecordTy, SnapshotCount);
    StructType *TableTy = StructType::get(C, {HeaderTy, RecordsTy});
    Constant *Header = ConstantStruct::get(HeaderTy, {
        ConstantInt::get(I32, SnapshotMagic), ConstantInt::get(I32, SnapshotVersion),
        ConstantInt::get(I32, SnapshotCount), ConstantInt::get(I32, 0)});
    SmallVector<Constant *, 8> Entries;
    for (Function *F : Functions) {
      Entries.push_back(ConstantStruct::get(RecordTy, {
          ConstantExpr::getBitCast(F, cast<PointerType>(Ptr)),
          ConstantInt::get(I32, 0), ConstantInt::get(I32, SnapshotUnstamped)}));
    }
    Constant *Init = ConstantStruct::get(TableTy,
        {Header, ConstantArray::get(RecordsTy, Entries)});
    Snapshot = new GlobalVariable(M, TableTy, false, GlobalValue::InternalLinkage,
                                  Init, "__ndkp_frida_snapshot_v1");
    Snapshot->setSection(".ndkp.frida.snapshot");
    Snapshot->setAlignment(Align(8));
    SmallVector<GlobalValue *, 1> Used{Snapshot};
    appendToCompilerUsed(M, Used);
  }

  Function *emitDestructor() {
    Function *F = function("__ndkp_frida_dtor", VoidTy, {});
    BasicBlock *Entry = block(F, "entry");
    BasicBlock *Join = block(F, "join");
    BasicBlock *JoinFailed = block(F, "join.failed");
    BasicBlock *RetryWait = block(F, "retry.wait");
    BasicBlock *RetryJoin = block(F, "retry.join");
    BasicBlock *Joined = block(F, "joined");
    BasicBlock *Done = block(F, "done");
    IRBuilder<> B(Entry);
    atomicStore(B, ConstantInt::get(I32, 1), Stop);
    LoadInst *Started = atomicLoad(B, I32, ThreadStarted);
    Started->setVolatile(true);
    B.CreateCondBr(B.CreateICmpNE(Started, ConstantInt::get(I32, 0)), Join, Done);
    FunctionCallee PthreadJoin = libc("pthread_join", I32, {IntPtr, Ptr});
    B.SetInsertPoint(Join);
    Value *JoinResult = B.CreateCall(
        PthreadJoin, {atomicLoad(B, IntPtr, Thread),
                      ConstantPointerNull::get(cast<PointerType>(Ptr))});
    B.CreateCondBr(B.CreateICmpEQ(JoinResult, ConstantInt::get(I32, 0)),
                   Joined, JoinFailed);
    B.SetInsertPoint(JoinFailed);
    reportMessage(B, "[A-LLVM] detector thread join failed; waiting before unload\n",
                  "__ndkp_frida_join_report");
    B.CreateBr(RetryWait);
    FunctionCallee Poll = libc("poll", I32, {Ptr, IntPtr, I32});
    B.SetInsertPoint(RetryWait);
    B.CreateCall(Poll, {ConstantPointerNull::get(cast<PointerType>(Ptr)),
                        ConstantInt::get(IntPtr, 0), ConstantInt::get(I32, 10)});
    B.CreateBr(RetryJoin);
    B.SetInsertPoint(RetryJoin);
    Value *RetryResult = B.CreateCall(
        PthreadJoin, {atomicLoad(B, IntPtr, Thread),
                      ConstantPointerNull::get(cast<PointerType>(Ptr))});
    B.CreateCondBr(B.CreateICmpEQ(RetryResult, ConstantInt::get(I32, 0)),
                   Joined, RetryWait);
    B.SetInsertPoint(Joined);
    atomicStore(B, ConstantInt::get(I32, 0), ThreadStarted);
    B.CreateBr(Done);
    B.SetInsertPoint(Done);
    B.CreateRetVoid();
    return F;
  }

  Function *emitStatusGetter() {
    Function *F = function("__ndkp_antihook_status", I32, {},
                           GlobalValue::WeakODRLinkage);
    F->setVisibility(GlobalValue::DefaultVisibility);
    F->setComdat(M.getOrInsertComdat("__ndkp_antihook_status"));
    IRBuilder<> B(block(F, "entry"));
    LoadInst *Status = atomicLoad(B, I32, AntiHookState);
    Status->setVolatile(true);
    B.CreateRet(Status);
    return F;
  }

public:
  RuntimeEmitter(Module &Mod, StringRef PolicyName, bool Frida, bool Inotify)
      : M(Mod), C(Mod.getContext()), VoidTy(Type::getVoidTy(C)),
        I1(Type::getInt1Ty(C)), I8(Type::getInt8Ty(C)), I16(Type::getInt16Ty(C)),
        I32(Type::getInt32Ty(C)), I64(Type::getInt64Ty(C)),
        Ptr(PointerType::get(C, 0)),
        IntPtr(Mod.getDataLayout().getIntPtrType(C)), Stop(nullptr), Thread(nullptr),
        ThreadStarted(nullptr), AntiHookState(nullptr), EventReported(nullptr),
        Snapshot(nullptr), SnapshotCount(0),
        Policy(PolicyName.str()), DoFrida(Frida), DoInotify(Inotify) {}

  bool emit(ArrayRef<Function *> SensitiveFunctions) {
    if (M.getFunction("__ndkp_frida_ctor"))
      return false;
    Stop = new GlobalVariable(M, I32, false, GlobalValue::InternalLinkage,
                              ConstantInt::get(I32, 0), "__ndkp_frida_stop");
    Thread = new GlobalVariable(M, IntPtr, false, GlobalValue::InternalLinkage,
                                ConstantInt::get(IntPtr, 0), "__ndkp_frida_thread");
    ThreadStarted = new GlobalVariable(
        M, I32, false, GlobalValue::InternalLinkage, ConstantInt::get(I32, 0),
        "__ndkp_frida_thread_started");
    AntiHookState = new GlobalVariable(
        M, I32, false, GlobalValue::WeakODRLinkage, ConstantInt::get(I32, 0),
        "__ndkp_antihook_state");
    AntiHookState->setVisibility(GlobalValue::HiddenVisibility);
    AntiHookState->setComdat(M.getOrInsertComdat("__ndkp_antihook_state"));
    EventReported = new GlobalVariable(
        M, I32, false, GlobalValue::WeakODRLinkage, ConstantInt::get(I32, 0),
        "__ndkp_antihook_reported");
    EventReported->setVisibility(GlobalValue::HiddenVisibility);
    EventReported->setComdat(M.getOrInsertComdat("__ndkp_antihook_reported"));
    if (DoFrida)
      makeSnapshot(SensitiveFunctions);
    Function *Maps = DoFrida ? emitMapsCheck() : nullptr;
    Function *Port = DoFrida ? emitPortCheck() : nullptr;
    Function *SnapshotCheck = Snapshot ? emitSnapshotCheck() : nullptr;
    Function *Inspect = DoFrida ? emitInspect(Maps, Port, SnapshotCheck) : nullptr;
    Function *Worker = emitWorker(Inspect);
    emitStatusGetter();

    Function *Ctor = function("__ndkp_frida_ctor", VoidTy, {});
    IRBuilder<> B(block(Ctor, "entry"));
    FunctionCallee PthreadCreate = libc("pthread_create", I32, {Ptr, Ptr, Ptr, Ptr});
    Value *CreateRet = B.CreateCall(PthreadCreate,
        {B.CreateBitCast(Thread, Ptr), ConstantPointerNull::get(cast<PointerType>(Ptr)),
         B.CreateBitCast(Worker, Ptr), ConstantPointerNull::get(cast<PointerType>(Ptr))});
    BasicBlock *Created = block(Ctor, "created");
    BasicBlock *Failed = block(Ctor, "failed");
    B.CreateCondBr(B.CreateICmpEQ(CreateRet, ConstantInt::get(I32, 0)), Created, Failed);
    B.SetInsertPoint(Created);
    atomicStore(B, ConstantInt::get(I32, 1), ThreadStarted);
    BasicBlock *Done = block(Ctor, "done");
    B.CreateBr(Done);
    B.SetInsertPoint(Failed);
    degrade(B, "[A-LLVM] detector thread creation failed\n", "__ndkp_frida_thread_report", 6);
    B.CreateBr(Done);
    B.SetInsertPoint(Done);
    B.CreateRetVoid();
    appendToGlobalCtors(M, Ctor, 105);
    appendToGlobalDtors(M, emitDestructor(), 105);
    return true;
  }
};

bool FridaInotifyPass::runOnModule(Module &M) {
  const bool Frida = EnableFridaDetect;
  const bool Inotify = EnableInotifyWatch;
  if (!Frida && !Inotify)
    return false;
  if (AntiHookPolicy != "kill" && AntiHookPolicy != "report" &&
      AntiHookPolicy != "degrade")
    report_fatal_error("-irobf-antihook-policy must be kill, report, or degrade");
  auto &Options = cl::getRegisteredOptions();
  auto Cse = Options.find("irobf-cse");
  if (Frida && (Cse == Options.end() ||
                !static_cast<cl::opt<bool> *>(Cse->second)->getValue()))
    report_fatal_error("Frida detection requires -irobf-cse and must run before CSE");
  Triple T(M.getTargetTriple());
  if ((!T.isOSLinux() && !T.isAndroid()) || !M.getDataLayout().isLittleEndian() ||
      M.getDataLayout().getPointerSizeInBits() != 64 ||
      (T.getArch() != Triple::aarch64 && T.getArch() != Triple::x86_64))
    report_fatal_error("Frida/inotify detection currently requires Linux/Android AArch64 or x86_64 LP64");
  if (M.getFunction("__ndkp_frida_ctor"))
    return false;

  SmallVector<Function *, 8> SensitiveFunctions;
  for (Function &F : M) {
    if (F.isDeclaration())
      continue;
    for (const std::string &Annotation : readAnnotate(&F)) {
      if (StringRef(Annotation).rtrim('\0') == "ndkp.frida-sensitive") {
        SensitiveFunctions.push_back(&F);
        break;
      }
    }
  }

  if (Frida && SensitiveFunctions.size() < 3)
    report_fatal_error(Twine("Frida snapshot stamping requires at least 3 ") +
                       Twine("ndkp.frida-sensitive functions; selected ") +
                       Twine(SensitiveFunctions.size()));

  RuntimeEmitter Emitter(M, AntiHookPolicy, Frida, Inotify);
  bool Changed = Emitter.emit(SensitiveFunctions);
  if (Changed && verifyModule(M, &errs()))
    report_fatal_error("Frida/inotify pass emitted invalid LLVM IR");
  return Changed;
}

} // namespace

char FridaInotifyPass::ID = 0;

namespace llvm {
bool isFridaInotifyEnabled() { return EnableFridaDetect || EnableInotifyWatch; }
ModulePass *createFridaInotifyPass() { return new FridaInotifyPass(); }
} // namespace llvm
