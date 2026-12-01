//===- DetectUtils.cpp - 检测工具公共模块实现 ------------------===//
//
//                     The LLVM Compiler Infrastructure
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "llvm/Transforms/Obfuscation/DetectUtils.h"
#include "llvm/Transforms/Obfuscation/ObfuscationPassManager.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#define DEBUG_TYPE "detectutils"

using namespace llvm;

Constant* DetectUtils::createGlobalString(Module &M, const std::string &str, const std::string &name) {
    LLVMContext &Ctx = M.getContext();
    Constant *StrConst = ConstantDataArray::getString(Ctx, str);
    GlobalVariable *StrGV = new GlobalVariable(
        M, StrConst->getType(), true,
        GlobalValue::PrivateLinkage, StrConst,
        name
    );
    StrGV->setSection(".AProtect.rodata");
    return ConstantExpr::getBitCast(StrGV, PointerType::get(Ctx, 0));
}

// Linux syscall numbers belong to the target ABI, never the compiler host.
struct RawCalls { unsigned write, getpid, kill, exitGroup; };
static bool rawCalls(const Module &M, RawCalls &Calls) {
  Triple T(M.getTargetTriple());
  if (!T.isOSLinux()) return false;
  switch (T.getArch()) {
  case Triple::aarch64: Calls = {64, 172, 129, 94}; return true;
  case Triple::arm:
  case Triple::thumb: Calls = {4, 20, 37, 248}; return true;
  case Triple::x86: Calls = {4, 20, 37, 252}; return true;
  case Triple::x86_64: Calls = {1, 39, 62, 231}; return true;
  default: return false;
  }
}

static Value *emitRawCall(Module &M, IRBuilder<> &B, unsigned Number,
                          Value *A = nullptr, Value *C = nullptr, Value *D = nullptr) {
  Type *Word = M.getDataLayout().getIntPtrType(M.getContext());
  Value *Zero = ConstantInt::get(Word, 0);
  A = A ? A : Zero; C = C ? C : Zero; D = D ? D : Zero;
  Value *N = ConstantInt::get(Word, Number);
  std::string Asm, Constraints;
  SmallVector<Value *, 4> Args;
  switch (Triple(M.getTargetTriple()).getArch()) {
  case Triple::aarch64:
    Asm = "svc #0";
    Constraints = "={x0},0,{x1},{x2},{x8},~{memory},~{cc}";
    Args = {A, C, D, N}; break;
  case Triple::arm:
  case Triple::thumb:
    // Preserve the Thumb frame pointer without requiring an allocatable r7.
    Asm = "mov r12, r7\n\tmov r7, #" + std::to_string(Number) +
          "\n\tsvc #0\n\tmov r7, r12";
    Constraints = "={r0},0,{r1},{r2},~{r12},~{memory},~{cc}";
    Args = {A, C, D}; break;
  case Triple::x86:
    Asm = "int $$0x80";
    Constraints = "={eax},0,{ebx},{ecx},{edx},~{memory},~{cc}";
    Args = {N, A, C, D}; break;
  case Triple::x86_64:
    Asm = "syscall";
    Constraints = "={rax},0,{rdi},{rsi},{rdx},~{rcx},~{r11},~{memory},~{cc}";
    Args = {N, A, C, D}; break;
  default: llvm_unreachable("unsupported raw syscall target");
  }
  SmallVector<Type *, 4> Types(Args.size(), Word);
  auto *Ty = FunctionType::get(Word, Types, false);
  return B.CreateCall(InlineAsm::get(Ty, Asm, Constraints, true), Args);
}

static void createStderrWrite(Module &M, IRBuilder<> &Builder,
                              const std::string &message,
                              const std::string &globalName) {
    LLVMContext &Ctx = M.getContext();
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    Type *Int64Ty = Type::getInt64Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);

    RawCalls Calls;
    if (rawCalls(M, Calls)) {
        Type *Word = M.getDataLayout().getIntPtrType(Ctx);
        Constant *Message = DetectUtils::createGlobalString(M, message, globalName);
        emitRawCall(M, Builder, Calls.write, ConstantInt::get(Word, 2),
                    Builder.CreatePtrToInt(Message, Word), ConstantInt::get(Word, message.size()));
        return;
    }

    FunctionCallee WriteFunc = M.getOrInsertFunction(
        "write",
        FunctionType::get(Int64Ty, {Int32Ty, CharPtrTy, Int64Ty}, false)
    );

    Constant *MsgPtr = DetectUtils::createGlobalString(M, message, globalName);
    Builder.CreateCall(WriteFunc, {
        ConstantInt::get(Int32Ty, 2),
        MsgPtr,
        ConstantInt::get(Int64Ty, message.size())
    });
}

static void createAProtectBannerWrite(Module &M, IRBuilder<> &Builder) {
    createStderrWrite(M, Builder, "A-Protector\n", ".detect.banner");
    createStderrWrite(M, Builder, "Protection v1.2.0\n", ".detect.version");
}

Function* DetectUtils::createReportAndKillFunc(Module &M, const std::string &detectName) {
    LLVMContext &Ctx = M.getContext();
    
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    
    FunctionType *FuncTy = FunctionType::get(VoidTy, {}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "detect_report_and_kill",
        &M
    );
    
    Func->addFnAttr(Attribute::NoInline);
    Func->addFnAttr(Attribute::OptimizeNone);
    Func->addFnAttr(Attribute::NoReturn);
    Func->addFnAttr(Attribute::Cold);
    
    BasicBlock *BB = BasicBlock::Create(Ctx, "entry", Func);
    IRBuilder<> Builder(BB);

    if (isIRObfuscationDebugEnabled()) {
        createAProtectBannerWrite(M, Builder);
        createStderrWrite(
            M,
            Builder,
            "[AProtect] " + detectName + " detected, exiting.\n",
            ".detect.report.debug"
        );
    }

    RawCalls Calls;
    if (rawCalls(M, Calls)) {
        Type *Word = M.getDataLayout().getIntPtrType(Ctx);
        BasicBlock *KillBB = BasicBlock::Create(Ctx, "signal", Func);
        BasicBlock *ExitBB = BasicBlock::Create(Ctx, "exit", Func);
        Value *Pid = emitRawCall(M, Builder, Calls.getpid);
        Builder.CreateCondBr(Builder.CreateICmpSGT(Pid, ConstantInt::get(Word, 0)), KillBB, ExitBB);
        Builder.SetInsertPoint(KillBB);
        emitRawCall(M, Builder, Calls.kill, Pid, ConstantInt::get(Word, 9));
        Builder.CreateBr(ExitBB);
        Builder.SetInsertPoint(ExitBB);
        emitRawCall(M, Builder, Calls.exitGroup, ConstantInt::get(Word, 127));
        Builder.CreateBr(ExitBB);
        return Func;
    }

    // 获取进程ID并终止
    FunctionCallee GetpidFunc = M.getOrInsertFunction(
        "getpid",
        FunctionType::get(Int32Ty, {}, false)
    );
    
    FunctionCallee KillFunc = M.getOrInsertFunction(
        "kill",
        FunctionType::get(Int32Ty, {Int32Ty, Int32Ty}, false)
    );
    
    Value *Pid = Builder.CreateCall(GetpidFunc);
    Value *Sigkill = ConstantInt::get(Int32Ty, 9);
    Builder.CreateCall(KillFunc, {Pid, Sigkill});

    // 使用内联汇编确保终止（根据架构选择正确的指令）
    FunctionType *AsmTy = FunctionType::get(VoidTy, {}, false);
    // getTargetTriple() 在 LLVM 20 返回 std::string、在较新 21 返回 Triple；
    // 用 llvm::Triple(...) 构造后取 str()，两种返回类型都能编译。
    std::string Triple = llvm::Triple(M.getTargetTriple()).str();
    std::string AsmInst;
    if (Triple.find("aarch64") != std::string::npos || Triple.find("arm64") != std::string::npos) {
        AsmInst = "brk #0";
    } else if (Triple.find("arm") != std::string::npos) {
        AsmInst = "bkpt #0";
    } else if (Triple.find("x86_64") != std::string::npos || Triple.find("amd64") != std::string::npos) {
        AsmInst = "int3";
    } else if (Triple.find("i386") != std::string::npos || Triple.find("i686") != std::string::npos || Triple.find("x86") != std::string::npos) {
        AsmInst = "int3";
    } else {
        // 默认使用空汇编，让 kill 函数处理终止
        Builder.CreateUnreachable();
        return Func;
    }
    InlineAsm *Asm = InlineAsm::get(AsmTy, AsmInst, "", true, false);
    Builder.CreateCall(Asm);

    Builder.CreateUnreachable();
    
    return Func;
}

Function* DetectUtils::createStealthKillFunc(Module &M, const DetectOptions &opts) {
    LLVMContext &Ctx = M.getContext();
    
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);
    
    FunctionType *FuncTy = FunctionType::get(VoidTy, {}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "stealth_kill",
        &M
    );
    
    Func->addFnAttr(Attribute::NoInline);
    
    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "entry", Func);
    BasicBlock *DelayBB = BasicBlock::Create(Ctx, "delay", Func);
    BasicBlock *KillBB = BasicBlock::Create(Ctx, "kill", Func);
    
    IRBuilder<> Builder(EntryBB);
    
    // 隐蔽模式：先随机延迟，再终止
    if (opts.StealthMode) {
        Builder.CreateBr(DelayBB);
        
        Builder.SetInsertPoint(DelayBB);
        
        // 初始化随机数种子
        FunctionCallee SrandFunc = M.getOrInsertFunction(
            "srand",
            FunctionType::get(VoidTy, {Int32Ty}, false)
        );
        
        FunctionCallee TimeFunc = M.getOrInsertFunction(
            "time",
            FunctionType::get(Type::getInt64Ty(Ctx), {CharPtrTy}, false)
        );
        
        Value *TimeVal = Builder.CreateCall(TimeFunc, {ConstantPointerNull::get(CharPtrTy)});
        Value *TimeInt = Builder.CreateTrunc(TimeVal, Int32Ty);
        Builder.CreateCall(SrandFunc, {TimeInt});
        
        // 计算随机延迟
        FunctionCallee RandFunc = M.getOrInsertFunction(
            "rand",
            FunctionType::get(Int32Ty, {}, false)
        );
        
        FunctionCallee UsleepFunc = M.getOrInsertFunction(
            "usleep",
            FunctionType::get(Int32Ty, {Int32Ty}, false)
        );
        
        Value *RandVal = Builder.CreateCall(RandFunc);
        int range = opts.MaxDelayMs - opts.MinDelayMs;
        Value *RangeVal = ConstantInt::get(Int32Ty, range);
        Value *MinVal = ConstantInt::get(Int32Ty, opts.MinDelayMs);
        
        Value *ModVal = Builder.CreateURem(RandVal, RangeVal);
        Value *DelayMs = Builder.CreateAdd(ModVal, MinVal);
        Value *DelayUs = Builder.CreateMul(DelayMs, ConstantInt::get(Int32Ty, 1000));
        
        Builder.CreateCall(UsleepFunc, {DelayUs});
        Builder.CreateBr(KillBB);
    } else {
        Builder.CreateBr(KillBB);
    }
    
    Builder.SetInsertPoint(KillBB);
    
    // 调用统一的报告和终止函数
    Function *ReportFunc = createReportAndKillFunc(M);
    Builder.CreateCall(ReportFunc);
    
    Builder.CreateRetVoid();
    
    return Func;
}

Function* DetectUtils::createRandomDelayFunc(Module &M, int minMs, int maxMs) {
    LLVMContext &Ctx = M.getContext();
    
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);
    
    FunctionType *FuncTy = FunctionType::get(VoidTy, {}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "random_delay",
        &M
    );
    
    Func->addFnAttr(Attribute::NoInline);
    
    BasicBlock *BB = BasicBlock::Create(Ctx, "entry", Func);
    IRBuilder<> Builder(BB);
    
    // 初始化随机数种子
    FunctionCallee SrandFunc = M.getOrInsertFunction(
        "srand",
        FunctionType::get(VoidTy, {Int32Ty}, false)
    );
    
    FunctionCallee TimeFunc = M.getOrInsertFunction(
        "time",
        FunctionType::get(Type::getInt64Ty(Ctx), {CharPtrTy}, false)
    );
    
    Value *TimeVal = Builder.CreateCall(TimeFunc, {ConstantPointerNull::get(CharPtrTy)});
    Value *TimeInt = Builder.CreateTrunc(TimeVal, Int32Ty);
    Builder.CreateCall(SrandFunc, {TimeInt});
    
    // 计算随机延迟
    FunctionCallee RandFunc = M.getOrInsertFunction(
        "rand",
        FunctionType::get(Int32Ty, {}, false)
    );
    
    FunctionCallee UsleepFunc = M.getOrInsertFunction(
        "usleep",
        FunctionType::get(Int32Ty, {Int32Ty}, false)
    );
    
    Value *RandVal = Builder.CreateCall(RandFunc);
    int range = maxMs - minMs;
    Value *RangeVal = ConstantInt::get(Int32Ty, range);
    Value *MinVal = ConstantInt::get(Int32Ty, minMs);
    
    Value *ModVal = Builder.CreateURem(RandVal, RangeVal);
    Value *DelayMs = Builder.CreateAdd(ModVal, MinVal);
    Value *DelayUs = Builder.CreateMul(DelayMs, ConstantInt::get(Int32Ty, 1000));
    
    Builder.CreateCall(UsleepFunc, {DelayUs});
    Builder.CreateRetVoid();
    
    return Func;
}

Function* DetectUtils::createThreadFunc(Module &M, Function *checkFunc, const DetectOptions &opts) {
    LLVMContext &Ctx = M.getContext();
    
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);
    
    // 创建线程函数
    FunctionType *ThreadFuncTy = FunctionType::get(CharPtrTy, {CharPtrTy}, false);
    Function *ThreadFunc = Function::Create(
        ThreadFuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "detect_thread_func",
        &M
    );
    
    ThreadFunc->addFnAttr(Attribute::NoInline);
    
    BasicBlock *ThreadBB = BasicBlock::Create(Ctx, "entry", ThreadFunc);
    IRBuilder<> ThreadBuilder(ThreadBB);
    
    // 调用检测函数
    ThreadBuilder.CreateCall(checkFunc);
    ThreadBuilder.CreateRet(ConstantPointerNull::get(CharPtrTy));
    
    // 创建启动线程函数
    FunctionType *FuncTy = FunctionType::get(VoidTy, {}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "detect_start_thread",
        &M
    );
    
    Func->addFnAttr(Attribute::NoInline);
    
    BasicBlock *BB = BasicBlock::Create(Ctx, "entry", Func);
    IRBuilder<> Builder(BB);
    
    // 随机化线程属性
    if (opts.RandomThreadAttr) {
        // 设置随机线程名（使用prctl PR_SET_NAME）
        FunctionCallee SrandFunc = M.getOrInsertFunction(
            "srand",
            FunctionType::get(VoidTy, {Int32Ty}, false)
        );
        
        FunctionCallee TimeFunc = M.getOrInsertFunction(
            "time",
            FunctionType::get(Type::getInt64Ty(Ctx), {CharPtrTy}, false)
        );
        
        Value *TimeVal = Builder.CreateCall(TimeFunc, {ConstantPointerNull::get(CharPtrTy)});
        Value *TimeInt = Builder.CreateTrunc(TimeVal, Int32Ty);
        Builder.CreateCall(SrandFunc, {TimeInt});
        
        // 创建随机线程名
        FunctionCallee RandFunc = M.getOrInsertFunction(
            "rand",
            FunctionType::get(Int32Ty, {}, false)
        );

        // 创建一个随机名称缓冲区
        Type *NameBufTy = ArrayType::get(Type::getInt8Ty(Ctx), 16);
        Value *NameBuf = Builder.CreateAlloca(NameBufTy, nullptr, "thread_name");
        Value *NameBufPtr = Builder.CreateBitCast(NameBuf, CharPtrTy);

        FunctionCallee SprintfFunc = M.getOrInsertFunction(
            "sprintf",
            FunctionType::get(Int32Ty, {CharPtrTy, CharPtrTy}, true)
        );
        
        Constant *FmtStr = ConstantDataArray::getString(Ctx, "thr_%d");
        GlobalVariable *FmtGV = new GlobalVariable(
            M, FmtStr->getType(), true,
            GlobalValue::PrivateLinkage, FmtStr,
            ".thread.fmt"
        );
        FmtGV->setSection(".AProtect.rodata");
        
        Value *RandName = Builder.CreateCall(RandFunc);
        Builder.CreateCall(SprintfFunc, {
            NameBufPtr,
            ConstantExpr::getBitCast(FmtGV, CharPtrTy),
            RandName
        });
    }
    
    // 创建pthread线程
    // Android/Linux pthread_t occupies one target word, not an opaque struct.
    Type *PthreadTy = M.getDataLayout().getIntPtrType(Ctx);
    Value *Thread = Builder.CreateAlloca(PthreadTy, nullptr, "thread");
    
    FunctionCallee PthreadCreateFunc = M.getOrInsertFunction(
        "pthread_create",
        FunctionType::get(Int32Ty, {CharPtrTy, CharPtrTy, CharPtrTy, CharPtrTy}, false)
    );
    
    Value *ThreadPtr = Builder.CreateBitCast(Thread, CharPtrTy);
    Value *ThreadFuncPtr = Builder.CreateBitCast(ThreadFunc, CharPtrTy);
    
    Builder.CreateCall(PthreadCreateFunc, {
        ThreadPtr,
        ConstantPointerNull::get(CharPtrTy),
        ThreadFuncPtr,
        ConstantPointerNull::get(CharPtrTy)
    });
    
    Builder.CreateRetVoid();
    
    return Func;
}

Function* DetectUtils::createTracerPidCheckFunc(Module &M, Function *reportFunc) {
    LLVMContext &Ctx = M.getContext();
    
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int8Ty = Type::getInt8Ty(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    Type *Int64Ty = Type::getInt64Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);
    
    FunctionType *FuncTy = FunctionType::get(VoidTy, {}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "check_tracerpid",
        &M
    );
    
    Func->addFnAttr(Attribute::NoInline);
    
    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "entry", Func);
    BasicBlock *OpenOkBB = BasicBlock::Create(Ctx, "open_ok", Func);
    BasicBlock *OpenFailBB = BasicBlock::Create(Ctx, "open_fail", Func);
    BasicBlock *LoopBB = BasicBlock::Create(Ctx, "loop", Func);
    BasicBlock *CheckLineBB = BasicBlock::Create(Ctx, "check_line", Func);
    BasicBlock *ParsePidBB = BasicBlock::Create(Ctx, "parse_pid", Func);
    BasicBlock *TracerDetectedBB = BasicBlock::Create(Ctx, "tracer_detected", Func);
    BasicBlock *ExitBB = BasicBlock::Create(Ctx, "exit", Func);
    
    IRBuilder<> Builder(EntryBB);
    
    // 打开 /proc/self/status
    FunctionCallee FopenFunc = M.getOrInsertFunction(
        "fopen",
        FunctionType::get(CharPtrTy, {CharPtrTy, CharPtrTy}, false)
    );
    
    FunctionCallee FgetsFunc = M.getOrInsertFunction(
        "fgets",
        FunctionType::get(CharPtrTy, {CharPtrTy, Int32Ty, CharPtrTy}, false)
    );
    
    FunctionCallee FcloseFunc = M.getOrInsertFunction(
        "fclose",
        FunctionType::get(Int32Ty, {CharPtrTy}, false)
    );
    
    FunctionCallee StrstrFunc = M.getOrInsertFunction(
        "strstr",
        FunctionType::get(CharPtrTy, {CharPtrTy, CharPtrTy}, false)
    );
    
    FunctionCallee StrtoulFunc = M.getOrInsertFunction(
        "strtoul",
        FunctionType::get(Int64Ty, {CharPtrTy, CharPtrTy, Int32Ty}, false)
    );
    
    auto makeString = [&](const char *str) -> Constant* {
        return createGlobalString(M, str, ".tracer.str");
    };
    
    Constant *StatusPath = makeString("/proc/self/status");
    Constant *ReadMode = makeString("r");
    Constant *TracerPidNeedle = makeString("TracerPid:");
    
    Value *Fp = Builder.CreateCall(FopenFunc, {StatusPath, ReadMode});
    Value *FpNotNull = Builder.CreateICmpNE(Fp, ConstantPointerNull::get(CharPtrTy));
    Builder.CreateCondBr(FpNotNull, OpenOkBB, OpenFailBB);
    
    Builder.SetInsertPoint(OpenFailBB);
    Builder.CreateBr(ExitBB);
    
    Builder.SetInsertPoint(OpenOkBB);
    
    Type *LineBufTy = ArrayType::get(Int8Ty, 512);
    Value *LineBuf = Builder.CreateAlloca(LineBufTy, nullptr, "linebuf");
    Value *LineBufPtr = Builder.CreateBitCast(LineBuf, CharPtrTy);
    
    Builder.CreateBr(LoopBB);
    
    Builder.SetInsertPoint(LoopBB);
    
    Value *Line = Builder.CreateCall(FgetsFunc, {LineBufPtr, ConstantInt::get(Int32Ty, 512), Fp});
    Value *LineNotNull = Builder.CreateICmpNE(Line, ConstantPointerNull::get(CharPtrTy));
    Builder.CreateCondBr(LineNotNull, CheckLineBB, ExitBB);
    
    Builder.SetInsertPoint(CheckLineBB);
    
    Value *FoundTracer = Builder.CreateCall(StrstrFunc, {LineBufPtr, TracerPidNeedle});
    Value *FoundTracerNotNull = Builder.CreateICmpNE(FoundTracer, ConstantPointerNull::get(CharPtrTy));
    Builder.CreateCondBr(FoundTracerNotNull, ParsePidBB, LoopBB);
    
    Builder.SetInsertPoint(ParsePidBB);
    
    // 找到TracerPid行，解析值
    // TracerPid:	0 格式，需要跳过"TracerPid:"和空白
    Constant *ColonNeedle = makeString(":");
    Value *ColonPos = Builder.CreateCall(StrstrFunc, {LineBufPtr, ColonNeedle});
    
    BasicBlock *ParseOkBB = BasicBlock::Create(Ctx, "parse_ok", Func);
    BasicBlock *ParseFailBB = BasicBlock::Create(Ctx, "parse_fail", Func);
    
    Value *ColonNotNull = Builder.CreateICmpNE(ColonPos, ConstantPointerNull::get(CharPtrTy));
    Builder.CreateCondBr(ColonNotNull, ParseOkBB, ParseFailBB);
    
    Builder.SetInsertPoint(ParseOkBB);
    
    // 跳过冒号和空白
    Value *ColonPlusOne = Builder.CreateGEP(Int8Ty, ColonPos, ConstantInt::get(Int64Ty, 1));
    
    // 跳过空白字符
    FunctionCallee IsspaceFunc = M.getOrInsertFunction(
        "isspace",
        FunctionType::get(Int32Ty, {Int32Ty}, false)
    );
    
    BasicBlock *SkipSpaceBB = BasicBlock::Create(Ctx, "skip_space", Func);
    BasicBlock *CheckPidBB = BasicBlock::Create(Ctx, "check_pid", Func);
    
    Builder.CreateBr(SkipSpaceBB);
    
    Builder.SetInsertPoint(SkipSpaceBB);
    PHINode *CurrentPtr = Builder.CreatePHI(CharPtrTy, 2, "ptr");
    CurrentPtr->addIncoming(ColonPlusOne, ParseOkBB);
    
    Value *CharVal = Builder.CreateLoad(Int8Ty, CurrentPtr);
    Value *CharInt = Builder.CreateSExt(CharVal, Int32Ty);
    Value *IsSpace = Builder.CreateCall(IsspaceFunc, {CharInt});
    Value *IsSpaceBool = Builder.CreateICmpNE(IsSpace, ConstantInt::get(Int32Ty, 0));
    
    Value *NextPtr = Builder.CreateGEP(Int8Ty, CurrentPtr, ConstantInt::get(Int64Ty, 1));
    CurrentPtr->addIncoming(NextPtr, SkipSpaceBB);
    
    Builder.CreateCondBr(IsSpaceBool, SkipSpaceBB, CheckPidBB);
    
    Builder.SetInsertPoint(CheckPidBB);
    
    // 解析PID值
    Value *PidValue = Builder.CreateCall(StrtoulFunc, {CurrentPtr, ConstantPointerNull::get(CharPtrTy), ConstantInt::get(Int32Ty, 10)});
    
    // 检查是否为0（非调试状态）
    Value *IsTracer = Builder.CreateICmpNE(PidValue, ConstantInt::get(Int64Ty, 0));
    Builder.CreateCondBr(IsTracer, TracerDetectedBB, ParseFailBB);
    
    Builder.SetInsertPoint(ParseFailBB);
    Builder.CreateBr(LoopBB);
    
    Builder.SetInsertPoint(TracerDetectedBB);
    Builder.CreateCall(FcloseFunc, {Fp});
    Builder.CreateCall(reportFunc);
    Builder.CreateBr(ExitBB);
    
    Builder.SetInsertPoint(ExitBB);
    Builder.CreateRetVoid();
    
    return Func;
}

bool DetectUtils::injectToMain(Module &M, Function *checkFunc, const DetectOptions &opts) {
    Function *MainFunc = M.getFunction("main");
    if (!MainFunc || MainFunc->isDeclaration() || MainFunc->empty()) {
        return false;
    }
    
    BasicBlock &EntryBB = MainFunc->getEntryBlock();
    IRBuilder<> Builder(&EntryBB, EntryBB.getFirstInsertionPt());
    
    if (opts.UseThread) {
        // 使用后台线程检测
        Function *ThreadFunc = createThreadFunc(M, checkFunc, opts);
        Builder.CreateCall(ThreadFunc);
    } else {
        // 直接调用检测函数
        Builder.CreateCall(checkFunc);
    }
    
    return true;
}

//===----------------------------------------------------------------------===//
// 入口注入策略：main / ELF ctor(.init_array) / JNI_OnLoad
//
// 背景：检测 pass 原先只支持"插入 main 入口"，对 Android .so（JNI 库、无 main）
// 全部静默失效。这里把入口选择抽出来，.so 上退回 ELF 构造器，加载期即生效。
//===----------------------------------------------------------------------===//

static cl::opt<std::string> DetectEntryModeOpt(
    "irobf-detect-entry", cl::init("auto"), cl::NotHidden,
    cl::desc("Entry point for anti-analysis detections: "
             "auto|main|ctor|jni (auto: main when defined, else ELF ctor)."),
    cl::ZeroOrMore);

// 构造器优先级 104：避开 SelfCheck(101/102)、CertBind(101)、CSE(102/103) 的占用。
static const int DetectCtorPriority = 104;

enum class DetectEntryMode { Auto, Main, Ctor, JNILoad };

static DetectEntryMode detectEntryMode() {
    const std::string Mode = DetectEntryModeOpt;
    if (Mode == "auto") return DetectEntryMode::Auto;
    if (Mode == "main") return DetectEntryMode::Main;
    if (Mode == "ctor") return DetectEntryMode::Ctor;
    if (Mode == "jni")  return DetectEntryMode::JNILoad;
    report_fatal_error(Twine("-irobf-detect-entry: unknown mode '") + Mode +
                       "', expected auto|main|ctor|jni");
}

// 把一批检测调用插到给定函数入口（main / JNI_OnLoad 共用）。
static void emitDetectCalls(Module &M, Function *Entry,
                            ArrayRef<Function *> Checks,
                            const DetectOptions &opts) {
    BasicBlock &EntryBB = Entry->getEntryBlock();
    IRBuilder<> Builder(&EntryBB, EntryBB.getFirstInsertionPt());
    for (Function *Check : Checks) {
        if (!Check)
            continue;
        if (opts.UseThread) {
            Function *ThreadFunc = DetectUtils::createThreadFunc(M, Check, opts);
            Builder.CreateCall(ThreadFunc);
        } else {
            Builder.CreateCall(Check);
        }
    }
}

// 创建 void() 内部构造函数，加载期（.init_array）依次调用各检测。
static Function *createDetectCtor(Module &M, ArrayRef<Function *> Checks,
                                  const DetectOptions &opts) {
    LLVMContext &Ctx = M.getContext();
    Function *Ctor = Function::Create(
        FunctionType::get(Type::getVoidTy(Ctx), {}, false),
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(), "ndkp_detect_ctor", &M);
    Ctor->addFnAttr(Attribute::NoInline);

    BasicBlock *BB = BasicBlock::Create(Ctx, "entry", Ctor);
    IRBuilder<> Builder(BB);
    for (Function *Check : Checks) {
        if (!Check)
            continue;
        if (opts.UseThread) {
            Function *ThreadFunc = DetectUtils::createThreadFunc(M, Check, opts);
            Builder.CreateCall(ThreadFunc);
        } else {
            Builder.CreateCall(Check);
        }
    }
    Builder.CreateRetVoid();
    return Ctor;
}

static bool injectToCtor(Module &M, ArrayRef<Function *> Checks,
                         const DetectOptions &opts) {
    Function *Ctor = createDetectCtor(M, Checks, opts);
    appendToGlobalCtors(M, Ctor, /*Priority=*/DetectCtorPriority);
    return true;
}

bool DetectUtils::injectToJNILoad(Module &M, ArrayRef<Function *> Checks,
                                  const DetectOptions &opts) {
    Function *OnLoad = M.getFunction("JNI_OnLoad");
    if (!OnLoad || OnLoad->isDeclaration() || OnLoad->empty())
        return false;
    emitDetectCalls(M, OnLoad, Checks, opts);
    return true;
}

bool DetectUtils::injectCallsToEntry(Module &M, ArrayRef<Function *> Checks,
                                     const DetectOptions &opts) {
    if (Checks.empty())
        return false;

    switch (detectEntryMode()) {
    case DetectEntryMode::Main:
        // 严格回退到旧行为：只有已定义的 main 才注入（.so 上即静默跳过）。
        if (Function *Main = M.getFunction("main"))
            if (!Main->isDeclaration() && !Main->empty()) {
                emitDetectCalls(M, Main, Checks, opts);
                return true;
            }
        return false;
    case DetectEntryMode::Ctor:
        return injectToCtor(M, Checks, opts);
    case DetectEntryMode::JNILoad:
        // 优先 JNI_OnLoad；该 TU 里没有 JNI_OnLoad 定义时退回 ELF 构造器。
        if (injectToJNILoad(M, Checks, opts))
            return true;
        return injectToCtor(M, Checks, opts);
    case DetectEntryMode::Auto:
        break;
    }

    if (Function *Main = M.getFunction("main"))
        if (!Main->isDeclaration() && !Main->empty()) {
            emitDetectCalls(M, Main, Checks, opts);
            return true;
        }
    return injectToCtor(M, Checks, opts);
}

bool DetectUtils::usesMainEntry(Module &M) {
    if (detectEntryMode() == DetectEntryMode::Ctor)
        return false;
    if (detectEntryMode() == DetectEntryMode::JNILoad) {
        Function *OnLoad = M.getFunction("JNI_OnLoad");
        return OnLoad && !OnLoad->isDeclaration() && !OnLoad->empty();
    }
    if (Function *Main = M.getFunction("main"))
        if (!Main->isDeclaration() && !Main->empty())
            return true;
    return false;
}

bool DetectUtils::injectToEntry(Module &M, Function *checkFunc,
                                const DetectOptions &opts) {
    if (!checkFunc)
        return false;
    return injectCallsToEntry(M, ArrayRef<Function *>(&checkFunc, 1), opts);
}

Function* DetectUtils::createEnvVarCheckFunc(Module &M, Function *reportFunc, const std::string &envKey) {
    LLVMContext &Ctx = M.getContext();

    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int8Ty = Type::getInt8Ty(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    Type *Int64Ty = Type::getInt64Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);

    FunctionType *FuncTy = FunctionType::get(VoidTy, {}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "check_env_var",
        &M
    );

    Func->addFnAttr(Attribute::NoInline);
    Func->addFnAttr(Attribute::OptimizeNone);

    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "entry", Func);
    BasicBlock *GetEnvOkBB = BasicBlock::Create(Ctx, "getenv_ok", Func);
    BasicBlock *GetEnvFailBB = BasicBlock::Create(Ctx, "getenv_fail", Func);
    BasicBlock *CmpLoopBB = BasicBlock::Create(Ctx, "cmp_loop", Func);
    BasicBlock *CmpBodyBB = BasicBlock::Create(Ctx, "cmp_body", Func);
    BasicBlock *MismatchBB = BasicBlock::Create(Ctx, "mismatch", Func);
    BasicBlock *MatchBB = BasicBlock::Create(Ctx, "match", Func);
    BasicBlock *ExitBB = BasicBlock::Create(Ctx, "exit", Func);

    IRBuilder<> Builder(EntryBB);

    // 内嵌密钥：如果传入了密钥则直接使用，否则使用占位符
    std::string keyToUse = envKey.empty() ? std::string(ENV_KEY_PLACEHOLDER, 32) : envKey;
    Constant *KeyStr = ConstantDataArray::getString(Ctx, keyToUse, /*AddNull=*/false);
    GlobalVariable *KeyGV = new GlobalVariable(
        M, KeyStr->getType(), true,
        GlobalValue::PrivateLinkage, KeyStr,
        ".env.key"
    );
    KeyGV->setSection(".AProtect.rodata");

    // 环境变量名 "lc"
    Constant *EnvNameStr = ConstantDataArray::getString(Ctx, "lc");
    GlobalVariable *EnvNameGV = new GlobalVariable(
        M, EnvNameStr->getType(), true,
        GlobalValue::PrivateLinkage, EnvNameStr,
        ".env.name"
    );
    EnvNameGV->setSection(".AProtect.rodata");

    // getenv("lc")
    FunctionCallee GetenvFunc = M.getOrInsertFunction(
        "getenv",
        FunctionType::get(CharPtrTy, {CharPtrTy}, false)
    );

    Value *EnvNamePtr = ConstantExpr::getBitCast(EnvNameGV, CharPtrTy);
    Value *EnvVal = Builder.CreateCall(GetenvFunc, {EnvNamePtr});

    // 调试输出（仅在 -irobf-debug 开启时生成）
    if (isIRObfuscationDebugEnabled()) {
        FunctionCallee PrintfFunc = M.getOrInsertFunction(
            "printf",
            FunctionType::get(Int32Ty, {CharPtrTy}, true)
        );
        Constant *DbgStr = ConstantDataArray::getString(Ctx, "[EnvCheck] getenv(lc)=%p\n");
        GlobalVariable *DbgGV = new GlobalVariable(
            M, DbgStr->getType(), true, GlobalValue::PrivateLinkage,
            DbgStr, ".env.dbg");
        Constant *DbgPtr = ConstantExpr::getBitCast(DbgGV, CharPtrTy);
        Builder.CreateCall(PrintfFunc, {DbgPtr, EnvVal});
    }

    // 检查 getenv 返回值是否为 NULL
    Value *EnvNotNull = Builder.CreateICmpNE(EnvVal, ConstantPointerNull::get(CharPtrTy));
    Builder.CreateCondBr(EnvNotNull, GetEnvOkBB, GetEnvFailBB);

    // getenv 返回 NULL → 环境变量不存在 → kill
    Builder.SetInsertPoint(GetEnvFailBB);
    if (isIRObfuscationDebugEnabled()) {
        createStderrWrite(
            M,
            Builder,
            "[EnvCheck] lc is missing, expected linker wrapper.\n",
            ".env.missing"
        );
    }
    Builder.CreateCall(reportFunc);
    Builder.CreateUnreachable();

    // getenv 返回非空 → 逐字节比较
    Builder.SetInsertPoint(GetEnvOkBB);

    // 循环变量 i
    Value *Zero = ConstantInt::get(Int64Ty, 0);
    Value *ThirtyTwo = ConstantInt::get(Int64Ty, 32);

    Builder.CreateBr(CmpLoopBB);

    Builder.SetInsertPoint(CmpLoopBB);
    PHINode *IPhi = Builder.CreatePHI(Int64Ty, 2, "i");
    IPhi->addIncoming(Zero, GetEnvOkBB);

    // i < 32 ?
    Value *ILt32 = Builder.CreateICmpSLT(IPhi, ThirtyTwo);
    Builder.CreateCondBr(ILt32, CmpBodyBB, MatchBB);

    Builder.SetInsertPoint(CmpBodyBB);

    // 读取 env_val[i]
    Value *EnvCharPtr = Builder.CreateGEP(Int8Ty, EnvVal, IPhi);
    Value *EnvChar = Builder.CreateLoad(Int8Ty, EnvCharPtr);

    // 读取 key[i]
    Value *KeyPtr = Builder.CreateGEP(KeyGV->getValueType(), KeyGV,
        {ConstantInt::get(Int64Ty, 0), IPhi});
    Value *KeyChar = Builder.CreateLoad(Int8Ty, KeyPtr);

    // 比较
    Value *CharsEqual = Builder.CreateICmpEQ(EnvChar, KeyChar);
    Value *INext = Builder.CreateAdd(IPhi, ConstantInt::get(Int64Ty, 1));
    IPhi->addIncoming(INext, CmpBodyBB);
    Builder.CreateCondBr(CharsEqual, CmpLoopBB, MismatchBB);

    // 不匹配 → kill
    Builder.SetInsertPoint(MismatchBB);
    if (isIRObfuscationDebugEnabled()) {
        createStderrWrite(
            M,
            Builder,
            "[EnvCheck] lc mismatch, expected linker wrapper value.\n",
            ".env.mismatch"
        );
    }
    Builder.CreateCall(reportFunc);
    Builder.CreateUnreachable();

    // 全部匹配 → 清除环境变量 → 正常退出
    Builder.SetInsertPoint(MatchBB);

    // unsetenv("lc") - 清除环境变量
    FunctionCallee UnsetenvFunc = M.getOrInsertFunction(
        "unsetenv",
        FunctionType::get(Int32Ty, {CharPtrTy}, false)
    );
    Builder.CreateCall(UnsetenvFunc, {EnvNamePtr});

    Builder.CreateBr(ExitBB);

    Builder.SetInsertPoint(ExitBB);
    Builder.CreateRetVoid();

    return Func;
}

Function* DetectUtils::createGzEnvVarCheckFunc(Module &M, Function *reportFunc, const std::string &envKey) {
    LLVMContext &Ctx = M.getContext();

    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int8Ty = Type::getInt8Ty(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    Type *Int64Ty = Type::getInt64Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);

    FunctionType *FuncTy = FunctionType::get(VoidTy, {}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "check_gz_env_var",
        &M
    );

    Func->addFnAttr(Attribute::NoInline);
    Func->addFnAttr(Attribute::OptimizeNone);

    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "entry", Func);
    BasicBlock *GetEnvOkBB = BasicBlock::Create(Ctx, "getenv_ok", Func);
    BasicBlock *GetEnvFailBB = BasicBlock::Create(Ctx, "getenv_fail", Func);
    BasicBlock *CmpLoopBB = BasicBlock::Create(Ctx, "cmp_loop", Func);
    BasicBlock *CmpBodyBB = BasicBlock::Create(Ctx, "cmp_body", Func);
    BasicBlock *MismatchBB = BasicBlock::Create(Ctx, "mismatch", Func);
    BasicBlock *MatchBB = BasicBlock::Create(Ctx, "match", Func);
    BasicBlock *ExitBB = BasicBlock::Create(Ctx, "exit", Func);

    IRBuilder<> Builder(EntryBB);

    // 内嵌密钥：如果传入了密钥则直接使用，否则使用占位符
    std::string keyToUse = envKey.empty() ? std::string(GZ_ENV_KEY_PLACEHOLDER, 32) : envKey;
    Constant *KeyStr = ConstantDataArray::getString(Ctx, keyToUse, /*AddNull=*/false);
    GlobalVariable *KeyGV = new GlobalVariable(
        M, KeyStr->getType(), true,
        GlobalValue::PrivateLinkage, KeyStr,
        ".gz.env.key"
    );
    KeyGV->setSection(".AProtect.rodata");

    // 环境变量名 "lc_gz"
    Constant *EnvNameStr = ConstantDataArray::getString(Ctx, "lc_gz");
    GlobalVariable *EnvNameGV = new GlobalVariable(
        M, EnvNameStr->getType(), true,
        GlobalValue::PrivateLinkage, EnvNameStr,
        ".gz.env.name"
    );
    EnvNameGV->setSection(".AProtect.rodata");

    // getenv("lc_gz")
    FunctionCallee GetenvFunc = M.getOrInsertFunction(
        "getenv",
        FunctionType::get(CharPtrTy, {CharPtrTy}, false)
    );

    Value *EnvNamePtr = ConstantExpr::getBitCast(EnvNameGV, CharPtrTy);
    Value *EnvVal = Builder.CreateCall(GetenvFunc, {EnvNamePtr});

    // 调试输出（仅在 -irobf-debug 开启时生成）
    if (isIRObfuscationDebugEnabled()) {
        FunctionCallee PrintfFunc = M.getOrInsertFunction(
            "printf",
            FunctionType::get(Int32Ty, {CharPtrTy}, true)
        );
        Constant *DbgStr = ConstantDataArray::getString(Ctx, "[GzEnvCheck] getenv(lc_gz)=%p\n");
        GlobalVariable *DbgGV = new GlobalVariable(
            M, DbgStr->getType(), true, GlobalValue::PrivateLinkage,
            DbgStr, ".gz.env.dbg");
        Constant *DbgPtr = ConstantExpr::getBitCast(DbgGV, CharPtrTy);
        Builder.CreateCall(PrintfFunc, {DbgPtr, EnvVal});
    }

    // 检查 getenv 返回值是否为 NULL
    Value *EnvNotNull = Builder.CreateICmpNE(EnvVal, ConstantPointerNull::get(CharPtrTy));
    Builder.CreateCondBr(EnvNotNull, GetEnvOkBB, GetEnvFailBB);

    // getenv 返回 NULL → 环境变量不存在 → kill
    Builder.SetInsertPoint(GetEnvFailBB);
    if (isIRObfuscationDebugEnabled()) {
        createStderrWrite(
            M,
            Builder,
            "[GzEnvCheck] lc_gz is missing, expected gz wrapper.\n",
            ".gz.env.missing"
        );
    }
    Builder.CreateCall(reportFunc);
    Builder.CreateUnreachable();

    // getenv 返回非空 → 逐字节比较
    Builder.SetInsertPoint(GetEnvOkBB);

    Value *Zero = ConstantInt::get(Int64Ty, 0);
    Value *ThirtyTwo = ConstantInt::get(Int64Ty, 32);

    Builder.CreateBr(CmpLoopBB);

    Builder.SetInsertPoint(CmpLoopBB);
    PHINode *IPhi = Builder.CreatePHI(Int64Ty, 2, "i");
    IPhi->addIncoming(Zero, GetEnvOkBB);

    Value *ILt32 = Builder.CreateICmpSLT(IPhi, ThirtyTwo);
    Builder.CreateCondBr(ILt32, CmpBodyBB, MatchBB);

    Builder.SetInsertPoint(CmpBodyBB);

    Value *EnvCharPtr = Builder.CreateGEP(Int8Ty, EnvVal, IPhi);
    Value *EnvChar = Builder.CreateLoad(Int8Ty, EnvCharPtr);

    Value *KeyPtr = Builder.CreateGEP(KeyGV->getValueType(), KeyGV,
        {ConstantInt::get(Int64Ty, 0), IPhi});
    Value *KeyChar = Builder.CreateLoad(Int8Ty, KeyPtr);

    Value *CharsEqual = Builder.CreateICmpEQ(EnvChar, KeyChar);
    Value *INext = Builder.CreateAdd(IPhi, ConstantInt::get(Int64Ty, 1));
    IPhi->addIncoming(INext, CmpBodyBB);
    Builder.CreateCondBr(CharsEqual, CmpLoopBB, MismatchBB);

    // 不匹配 → kill
    Builder.SetInsertPoint(MismatchBB);
    if (isIRObfuscationDebugEnabled()) {
        createStderrWrite(
            M,
            Builder,
            "[GzEnvCheck] lc_gz mismatch, expected gz wrapper value.\n",
            ".gz.env.mismatch"
        );
    }
    Builder.CreateCall(reportFunc);
    Builder.CreateUnreachable();

    // 全部匹配 → 清除环境变量 → 正常退出
    Builder.SetInsertPoint(MatchBB);

    // unsetenv("lc_gz") - 清除环境变量
    FunctionCallee UnsetenvFunc = M.getOrInsertFunction(
        "unsetenv",
        FunctionType::get(Int32Ty, {CharPtrTy}, false)
    );
    Builder.CreateCall(UnsetenvFunc, {EnvNamePtr});

    Builder.CreateBr(ExitBB);

    Builder.SetInsertPoint(ExitBB);
    Builder.CreateRetVoid();

    return Func;
}

Function* DetectUtils::createRandomThreadAttrFunc(Module &M) {
    LLVMContext &Ctx = M.getContext();
    
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);
    
    FunctionType *FuncTy = FunctionType::get(VoidTy, {}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M.getDataLayout().getProgramAddressSpace(),
        "random_thread_attr",
        &M
    );
    
    Func->addFnAttr(Attribute::NoInline);
    
    BasicBlock *BB = BasicBlock::Create(Ctx, "entry", Func);
    IRBuilder<> Builder(BB);
    
    // 初始化随机数种子
    FunctionCallee SrandFunc = M.getOrInsertFunction(
        "srand",
        FunctionType::get(VoidTy, {Int32Ty}, false)
    );
    
    FunctionCallee TimeFunc = M.getOrInsertFunction(
        "time",
        FunctionType::get(Type::getInt64Ty(Ctx), {CharPtrTy}, false)
    );
    
    Value *TimeVal = Builder.CreateCall(TimeFunc, {ConstantPointerNull::get(CharPtrTy)});
    Value *TimeInt = Builder.CreateTrunc(TimeVal, Int32Ty);
    Builder.CreateCall(SrandFunc, {TimeInt});
    
    // 生成随机线程名
    FunctionCallee RandFunc = M.getOrInsertFunction(
        "rand",
        FunctionType::get(Int32Ty, {}, false)
    );
    
    // 使用prctl设置线程名
    FunctionCallee PrctlFunc = M.getOrInsertFunction(
        "prctl",
        FunctionType::get(Int32Ty, {Int32Ty, CharPtrTy, Int32Ty, Int32Ty, Int32Ty}, false)
    );
    
    // PR_SET_NAME = 15
    Value *PrSetName = ConstantInt::get(Int32Ty, 15);
    
    // 创建随机名称缓冲区
    Type *NameBufTy = ArrayType::get(Type::getInt8Ty(Ctx), 16);
    Value *NameBuf = Builder.CreateAlloca(NameBufTy, nullptr, "thread_name");
    Value *NameBufPtr = Builder.CreateBitCast(NameBuf, CharPtrTy);
    
    // 格式化随机名称
    Constant *FmtStr = ConstantDataArray::getString(Ctx, "thr_%d");
    GlobalVariable *FmtGV = new GlobalVariable(
        M, FmtStr->getType(), true,
        GlobalValue::PrivateLinkage, FmtStr,
        ".thread.fmt"
    );
    FmtGV->setSection(".AProtect.rodata");
    
    FunctionCallee SprintfFunc = M.getOrInsertFunction(
        "sprintf",
        FunctionType::get(Int32Ty, {CharPtrTy, CharPtrTy}, true)
    );
    
    Value *RandName = Builder.CreateCall(RandFunc);
    Builder.CreateCall(SprintfFunc, {
        NameBufPtr,
        ConstantExpr::getBitCast(FmtGV, CharPtrTy),
        RandName
    });
    
    // 设置线程名
    Builder.CreateCall(PrctlFunc, {PrSetName, NameBufPtr, ConstantInt::get(Int32Ty, 0), ConstantInt::get(Int32Ty, 0), ConstantInt::get(Int32Ty, 0)});
    
    Builder.CreateRetVoid();
    
    return Func;
}
