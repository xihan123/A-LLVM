//===- SelfCheck.cpp - VMP 字节码完整性自校验注入 Pass -------------===//
//
//                     The LLVM Compiler Infrastructure
//
// 对 VMP 字节码常量计算编译期摘要，在加载期构造器中用 volatile 读复算，不匹配时终止进程。
// 字节码不含重定位，可直接比较编译期与运行期字节；volatile 读防止校验被常量折叠。
// 各 blob 的运行期摘要还会折入 VMP 入口密钥：realkey ^ expected_acc ^ runtime_acc。
//
// 两种校验模式（-irobf-selfcheck-hmac 选择，默认关 = 向后兼容）：
//   ① FNV-1a64（默认）：每 blob 8 字节哈希，代码最小。
//   ② HMAC-SHA256：每 blob 32 字节 tag，密钥为 32 字节构建期随机材料，运行期按
//      build_key ^ (certmix_rt ^ certmix_build) ^ (pkg_rt ^ pkg_build) ^ nonce 复算。
//      SHA-256 压缩函数以 IR 形式发射进产物（不进 VM 帧、不依赖外部 runtime），因此
//      产物里可直接看到 FIPS 180-4 的初始常量 0x6a09e667/0xbb67ae85。
// 两种模式共用同一套"折入 VMP 入口密钥"机制（折入值取 4×u64 rolling XOR）。
//
// 覆盖范围（-irobf-selfcheck-scope=blob|pages|all，默认 blob）仍是 VMP 字节码；pages 范围
// （解释器/dex2c 机器码）目前只解析并告警，设计与阻塞点见 docs/selfcheck-hmac 报告。
//
//===----------------------------------------------------------------------===//

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Transforms/Obfuscation/SelfCheck.h"
#include "llvm/Transforms/Obfuscation/CertBind.h"
#include "llvm/Transforms/Obfuscation/DetectUtils.h"
#include "llvm/Transforms/Obfuscation/ObfuscationPassManager.h"
#include "llvm/Transforms/Obfuscation/sha256.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Type.h"
#include "llvm/Pass.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include <cstdint>
#include <string>
#include <vector>

// CryptoUtils.h 把 SHA-256 的辅助宏（Ch/Maj/S/R/Sigma0/Sigma1/Gamma0/Gamma1/MIN/RND/
// RORc）定义成无前缀全局宏。必须放在所有 LLVM 头之后，并立即 #undef：否则 LLVM 模板
// 里名为 R、S 的形参会被宏替换，GCC/Clang 报 "expected expression"、MSVC 报 C4003。
// 本文件只用 CryptoUtils 类与 cryptoutils（构建期随机材料），不用这些宏。
#include "llvm/Transforms/Obfuscation/CryptoUtils.h"
#undef Ch
#undef Maj
#undef S
#undef R
#undef Sigma0
#undef Sigma1
#undef Gamma0
#undef Gamma1
#undef MIN
#undef RND
#undef RORc

#define DEBUG_TYPE "selfcheck"

#if __has_include("llvm/Transforms/Obfuscation/SegmentedData.h")
#include "llvm/Transforms/Obfuscation/SegmentedData.h"
#define NDKP_SELFCHECK_HAS_SEGMENTED 1
#else
#define NDKP_SELFCHECK_HAS_SEGMENTED 0
#endif

using namespace llvm;

// 编译期摘要模式：默认 FNV-1a64（保持既有产物不变）。
static cl::opt<bool>
    EnableSelfCheckHmac("irobf-selfcheck-hmac", cl::init(false), cl::NotHidden,
                        cl::desc("Use HMAC-SHA256 (32-byte tags, key derived from "
                                 "build key/cert/package/nonce) instead of FNV-1a64 "
                                 "for -irobf-selfcheck (default: FNV, for "
                                 "backward compatibility)."),
                        cl::ZeroOrMore);

// 覆盖范围：blob（默认，仅 VMP 字节码）/ pages（PT_LOAD RX 段）/ all。
static cl::opt<std::string>
    SelfCheckScope("irobf-selfcheck-scope", cl::init("blob"), cl::NotHidden,
                   cl::desc("Self-check coverage: blob (VMP bytecode, default), "
                            "pages (RX PT_LOAD segments, best-effort), or all."),
                   cl::ZeroOrMore);

// 入口自校验分层（默认 every，保持历史产物 100% 向后兼容）：
//   every  — 每次入口均完整校验（安全门默认）
//   once   — 进程生命周期内首次入口完整校验，后续复用已校验摘要（跳过即密钥失配）
//   sample — 首次入口必检，后续按 1/N 随机采样校验（默认 N=16）
// 优先级：-irobf-selfcheck-every > -irobf-selfcheck-once > -irobf-selfcheck-sample > -irobf-selfcheck-entry-mode。
// 加载期完整构造器（ndkp_selfcheck_verify）始终保留。
static cl::opt<std::string>
    SelfCheckEntryMode("irobf-selfcheck-entry-mode", cl::init("every"),
                       cl::NotHidden,
                       cl::desc("Default entry self-check tier when -irobf-selfcheck-entry "
                                "is enabled: every (default), once, or sample."),
                       cl::ZeroOrMore);

static cl::opt<std::string>
    SelfCheckEveryList("irobf-selfcheck-every", cl::init(""), cl::NotHidden,
                       cl::desc("Semicolon-separated function names forced to every-call "
                                "entry self-check."),
                       cl::ZeroOrMore);

static cl::opt<std::string>
    SelfCheckOnceList("irobf-selfcheck-once", cl::init(""), cl::NotHidden,
                      cl::desc("Semicolon-separated function names using once-per-process "
                               "entry self-check."),
                      cl::ZeroOrMore);

static cl::opt<std::string>
    SelfCheckSampleList("irobf-selfcheck-sample", cl::init(""), cl::NotHidden,
                        cl::desc("Semicolon-separated function names using random-sampled "
                                 "entry self-check."),
                        cl::ZeroOrMore);

static cl::opt<unsigned>
    SelfCheckSampleRate("irobf-selfcheck-sample-rate", cl::init(16u),
                        cl::NotHidden,
                        cl::desc("1-in-N sampling denominator for sample entry self-check "
                                 "tier (default: 16; must be >= 1)."),
                        cl::ZeroOrMore);

namespace {

enum class EntryCheckTier { Every, Once, Sample };

static EntryCheckTier parseEntryCheckTier(StringRef Mode) {
  if (Mode == "every")
    return EntryCheckTier::Every;
  if (Mode == "once")
    return EntryCheckTier::Once;
  if (Mode == "sample")
    return EntryCheckTier::Sample;
  report_fatal_error(Twine("-irobf-selfcheck-entry-mode must be every, once, or sample (got '") +
                     Mode + "')");
}

static StringSet<> parseNameList(StringRef Raw) {
  StringSet<> Names;
  while (!Raw.empty()) {
    auto [Head, Tail] = Raw.split(';');
    StringRef Item = Head.trim();
    if (!Item.empty())
      Names.insert(Item);
    Raw = Tail;
  }
  return Names;
}

static uint64_t nextRandomU64(CryptoUtils &Random) {
  uint64_t V = 0;
  for (int K = 0; K < 8; ++K)
    V |= static_cast<uint64_t>(Random.get_uint8_t()) << (8 * K);
  return V;
}

// 与 createCheckOneFunc 生成的运行期 FNV-1a64 保持一致。
static uint64_t selfcheckFnv1a64(StringRef Bytes) {
  uint64_t H = 0xcbf29ce484222325ULL;
  for (unsigned char C : Bytes) {
    H ^= static_cast<uint64_t>(C);
    H *= 0x100000001b3ULL;
  }
  return H;
}

// 小端 u64（与运行期 IR 的 load/store i64 逐字节一致）。
static void storeLe64(uint8_t *P, uint64_t V) {
  for (int I = 0; I < 8; ++I)
    P[I] = static_cast<uint8_t>(V >> (8 * I));
}

static uint64_t loadLe64(const uint8_t *P) {
  uint64_t V = 0;
  for (int I = 0; I < 8; ++I)
    V |= static_cast<uint64_t>(P[I]) << (8 * I);
  return V;
}

// ---------------------------------------------------------------------------
// 运行期 SHA-256 / HMAC-SHA256（FIPS 180-4 / RFC 2104）的 IR 发射器。
//
// 产物必须自带 SHA-256：只能链接 runtime 的外部 helper 就无法在 .o 里看到常量，
// 也无法在无 runtime 依赖的构建里使用。这里发射 5 个内部函数：
//   fill      —— 把三段消息的第 [off, off+cnt) 字节搬进 64 字节块（volatile 读）
//   compress  —— 单块压缩（h += 压缩(blk)），K 表放在私有常量全局
//   sha256    —— 三段消息的 one-shot 摘要（含 padding 与长度块）
//   hmac      —— 两段消息的 HMAC（32 字节密钥，零填充到 64 字节块）
//   hmac_one  —— HMAC 结果与期望 tag 比对，失配调用 KillFn；返回 4×u64 折入值
// 全部 NoInline + OptimizeNone：保证 volatile 读与常量表不被折叠。
// ---------------------------------------------------------------------------

static const uint32_t SelfCheckSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static Value *ror32(IRBuilder<> &B, Value *X, uint64_t N) {
  return B.CreateOr(B.CreateLShr(X, N), B.CreateShl(X, 32 - N));
}

static void markNoOpt(Function *F) {
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr(Attribute::OptimizeNone);
}

// void fill(i8* blk, i64 off, i64 cnt, i8* p0, i64 n0, i8* p1, i64 n1, i8* p2, i64 n2)
static Function *emitFill(Module &M) {
  LLVMContext &Ctx = M.getContext();
  Type *I8 = Type::getInt8Ty(Ctx), *I64 = Type::getInt64Ty(Ctx);
  Type *Ptr = PointerType::get(Ctx, 0);
  Function *F = Function::Create(
      FunctionType::get(Type::getVoidTy(Ctx),
                        {Ptr, I64, I64, Ptr, I64, Ptr, I64, Ptr, I64}, false),
      GlobalValue::InternalLinkage, "ndkp_selfcheck_fill", &M);
  markNoOpt(F);
  Value *Blk = F->getArg(0), *Off = F->getArg(1), *Cnt = F->getArg(2);
  Value *P[3] = {F->getArg(3), F->getArg(5), F->getArg(7)};
  Value *N[3] = {F->getArg(4), F->getArg(6), F->getArg(8)};

  BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", F);
  BasicBlock *Loop = BasicBlock::Create(Ctx, "loop", F);
  BasicBlock *Body = BasicBlock::Create(Ctx, "body", F);
  BasicBlock *Done = BasicBlock::Create(Ctx, "done", F);
  IRBuilder<> B(Entry);
  B.CreateBr(Loop);

  B.SetInsertPoint(Loop);
  PHINode *J = B.CreatePHI(I64, 2, "j");
  J->addIncoming(ConstantInt::get(I64, 0), Entry);
  B.CreateCondBr(B.CreateICmpULT(J, Cnt), Body, Done);

  B.SetInsertPoint(Body);
  Value *Idx = B.CreateAdd(Off, J, "idx");
  Value *N01 = B.CreateAdd(N[0], N[1], "n01");
  Value *In1 = B.CreateICmpUGE(Idx, N[0], "in1");
  Value *In2 = B.CreateICmpUGE(Idx, N01, "in2");
  Value *A0 = B.CreateGEP(I8, P[0], Idx, "a0");
  Value *A1 = B.CreateGEP(I8, P[1], B.CreateSub(Idx, N[0]), "a1");
  Value *A2 = B.CreateGEP(I8, P[2], B.CreateSub(Idx, N01), "a2");
  Value *Q = B.CreateSelect(In2, A2, B.CreateSelect(In1, A1, A0), "src");
  LoadInst *Byte = B.CreateLoad(I8, Q, "b");
  Byte->setVolatile(true);
  B.CreateStore(Byte, B.CreateGEP(I8, Blk, J));
  J->addIncoming(B.CreateAdd(J, ConstantInt::get(I64, 1)), Body);
  B.CreateBr(Loop);

  B.SetInsertPoint(Done);
  B.CreateRetVoid();
  return F;
}

// void compress(i32* h, i8* blk)
static Function *emitCompress(Module &M) {
  LLVMContext &Ctx = M.getContext();
  Type *I8 = Type::getInt8Ty(Ctx), *I32 = Type::getInt32Ty(Ctx);
  Type *Ptr = PointerType::get(Ctx, 0);
  ArrayType *KTy = ArrayType::get(I32, 64);
  auto *KTbl = new GlobalVariable(M, KTy, /*isConstant=*/true,
                                  GlobalValue::PrivateLinkage,
                                  ConstantDataArray::get(Ctx, SelfCheckSha256K),
                                  "ndkp_selfcheck_k");
  Function *F = Function::Create(
      FunctionType::get(Type::getVoidTy(Ctx), {Ptr, Ptr}, false),
      GlobalValue::InternalLinkage, "ndkp_selfcheck_compress", &M);
  markNoOpt(F);
  Value *H = F->getArg(0), *Blk = F->getArg(1);

  BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", F);
  IRBuilder<> B(Entry);
  AllocaInst *W = B.CreateAlloca(ArrayType::get(I32, 64), nullptr, "w");
  auto WM = [&](uint64_t T) {
    return B.CreateGEP(I32, W, ConstantInt::get(I32, T));
  };
  // W[0..15]：从块字节大端组装（volatile 读，防常量折叠）。
  for (uint64_t T = 0; T < 16; ++T) {
    Value *V = ConstantInt::get(I32, 0);
    for (uint64_t I = 0; I < 4; ++I) {
      LoadInst *Ld = B.CreateLoad(
          I8, B.CreateGEP(I8, Blk, ConstantInt::get(I32, T * 4 + I)));
      Ld->setVolatile(true);
      Value *Z = B.CreateZExt(Ld, I32);
      // 大端：字节 I 位于 bit (24 - 8I)。I == 3 时移位为 0，无需 CreateShl。
      if (I != 3)
        Z = B.CreateShl(Z, (3 - I) * 8);
      V = B.CreateOr(V, Z);
    }
    B.CreateStore(V, WM(T));
  }
  // W[16..63]：σ0/σ1 扩展。
  for (uint64_t T = 16; T < 64; ++T) {
    Value *W15 = B.CreateLoad(I32, WM(T - 15));
    Value *S0 = B.CreateXor(B.CreateXor(ror32(B, W15, 7), ror32(B, W15, 18)),
                            B.CreateLShr(W15, 3));
    Value *W2 = B.CreateLoad(I32, WM(T - 2));
    Value *S1 = B.CreateXor(B.CreateXor(ror32(B, W2, 17), ror32(B, W2, 19)),
                            B.CreateLShr(W2, 10));
    Value *Sum = B.CreateAdd(B.CreateAdd(B.CreateLoad(I32, WM(T - 16)), S0),
                             B.CreateAdd(B.CreateLoad(I32, WM(T - 7)), S1));
    B.CreateStore(Sum, WM(T));
  }
  Value *A[8];
  for (uint64_t I = 0; I < 8; ++I)
    A[I] = B.CreateLoad(I32, B.CreateGEP(I32, H, ConstantInt::get(I32, I)));
  for (uint64_t T = 0; T < 64; ++T) {
    Value *S1 = B.CreateXor(B.CreateXor(ror32(B, A[4], 6), ror32(B, A[4], 11)),
                            ror32(B, A[4], 25));
    Value *Ch = B.CreateXor(B.CreateAnd(A[4], A[5]),
                            B.CreateAnd(B.CreateNot(A[4]), A[6]));
    Value *Kv = B.CreateLoad(
        I32, B.CreateGEP(KTy, KTbl, {ConstantInt::get(I32, 0),
                                     ConstantInt::get(I32, T)}));
    Value *T1 = B.CreateAdd(B.CreateAdd(B.CreateAdd(A[7], S1), Ch),
                            B.CreateAdd(Kv, B.CreateLoad(I32, WM(T))));
    Value *S0 = B.CreateXor(B.CreateXor(ror32(B, A[0], 2), ror32(B, A[0], 13)),
                            ror32(B, A[0], 22));
    Value *Maj = B.CreateXor(B.CreateXor(B.CreateAnd(A[0], A[1]),
                                         B.CreateAnd(A[0], A[2])),
                             B.CreateAnd(A[1], A[2]));
    Value *T2 = B.CreateAdd(S0, Maj);
    A[7] = A[6];
    A[6] = A[5];
    A[5] = A[4];
    A[4] = B.CreateAdd(A[3], T1);
    A[3] = A[2];
    A[2] = A[1];
    A[1] = A[0];
    A[0] = B.CreateAdd(T1, T2);
  }
  for (uint64_t I = 0; I < 8; ++I) {
    Value *P = B.CreateGEP(I32, H, ConstantInt::get(I32, I));
    B.CreateStore(B.CreateAdd(B.CreateLoad(I32, P), A[I]), P);
  }
  B.CreateRetVoid();
  return F;
}

// void sha256(i8* p0, i64 n0, i8* p1, i64 n1, i8* p2, i64 n2, i8* out32)
static Function *emitSha256(Module &M, Function *Fill, Function *Compress) {
  LLVMContext &Ctx = M.getContext();
  Type *I8 = Type::getInt8Ty(Ctx), *I32 = Type::getInt32Ty(Ctx);
  Type *I64 = Type::getInt64Ty(Ctx);
  Type *Ptr = PointerType::get(Ctx, 0);
  ArrayType *H8 = ArrayType::get(I32, 8);
  ArrayType *B64 = ArrayType::get(I8, 64);
  static const uint32_t IV[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u,
                                 0xa54ff53au, 0x510e527fu, 0x9b05688cu,
                                 0x1f83d9abu, 0x5be0cd19u};
  Function *F = Function::Create(
      FunctionType::get(Type::getVoidTy(Ctx),
                        {Ptr, I64, Ptr, I64, Ptr, I64, Ptr}, false),
      GlobalValue::InternalLinkage, "ndkp_selfcheck_sha256", &M);
  markNoOpt(F);
  Value *P[3] = {F->getArg(0), F->getArg(2), F->getArg(4)};
  Value *N[3] = {F->getArg(1), F->getArg(3), F->getArg(5)};
  Value *Out = F->getArg(6);

  BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", F);
  BasicBlock *Loop = BasicBlock::Create(Ctx, "blk", F);
  BasicBlock *LoopBody = BasicBlock::Create(Ctx, "blkbody", F);
  BasicBlock *Pad = BasicBlock::Create(Ctx, "pad", F);
  BasicBlock *PadLong = BasicBlock::Create(Ctx, "padlong", F);
  BasicBlock *Tail = BasicBlock::Create(Ctx, "tail", F);
  BasicBlock *Emit = BasicBlock::Create(Ctx, "emit", F);

  IRBuilder<> B(Entry);
  AllocaInst *H = B.CreateAlloca(H8, nullptr, "h");
  AllocaInst *Blk = B.CreateAlloca(B64, nullptr, "blk");
  for (uint64_t I = 0; I < 8; ++I)
    B.CreateStore(ConstantInt::get(I32, IV[I]),
                  B.CreateGEP(I32, H, ConstantInt::get(I32, I)));
  Value *Total = B.CreateAdd(B.CreateAdd(N[0], N[1]), N[2], "total");
  Value *NFull = B.CreateLShr(Total, 6, "nfull");
  B.CreateBr(Loop);

  B.SetInsertPoint(Loop);
  PHINode *I = B.CreatePHI(I64, 2, "i");
  I->addIncoming(ConstantInt::get(I64, 0), Entry);
  B.CreateCondBr(B.CreateICmpULT(I, NFull), LoopBody, Pad);

  B.SetInsertPoint(LoopBody);
  B.CreateCall(Fill, {Blk, B.CreateShl(I, 6), ConstantInt::get(I64, 64), P[0],
                      N[0], P[1], N[1], P[2], N[2]});
  B.CreateCall(Compress, {H, Blk});
  I->addIncoming(B.CreateAdd(I, ConstantInt::get(I64, 1)), LoopBody);
  B.CreateBr(Loop);

  // 尾块：先清零，再填剩余字节，置 0x80；rem >= 56 时先压缩一满块。
  B.SetInsertPoint(Pad);
  for (uint64_t J = 0; J < 64; ++J)
    B.CreateStore(ConstantInt::get(I8, 0),
                  B.CreateGEP(I8, Blk, ConstantInt::get(I64, J)));
  Value *Rem = B.CreateAnd(Total, ConstantInt::get(I64, 63), "rem");
  B.CreateCall(Fill, {Blk, B.CreateShl(NFull, 6), Rem, P[0], N[0], P[1], N[1],
                      P[2], N[2]});
  B.CreateStore(ConstantInt::get(I8, 0x80), B.CreateGEP(I8, Blk, Rem));
  B.CreateCondBr(B.CreateICmpUGE(Rem, ConstantInt::get(I64, 56)), PadLong, Tail);

  B.SetInsertPoint(PadLong);
  B.CreateCall(Compress, {H, Blk});
  for (uint64_t J = 0; J < 64; ++J)
    B.CreateStore(ConstantInt::get(I8, 0),
                  B.CreateGEP(I8, Blk, ConstantInt::get(I64, J)));
  B.CreateBr(Tail);

  B.SetInsertPoint(Tail);
  Value *Bits = B.CreateShl(Total, 3, "bits");
  for (uint64_t J = 0; J < 8; ++J) {
    Value *Byte = B.CreateTrunc(
        B.CreateLShr(Bits, ConstantInt::get(I64, 56 - 8 * J)), I8);
    B.CreateStore(Byte, B.CreateGEP(I8, Blk, ConstantInt::get(I64, 56 + J)));
  }
  B.CreateCall(Compress, {H, Blk});
  B.CreateBr(Emit);

  B.SetInsertPoint(Emit);
  for (uint64_t J = 0; J < 8; ++J) {
    Value *Hi = B.CreateLoad(I32, B.CreateGEP(I32, H, ConstantInt::get(I32, J)));
    for (uint64_t K = 0; K < 4; ++K) {
      Value *Byte = B.CreateTrunc(
          B.CreateLShr(Hi, ConstantInt::get(I32, 24 - 8 * K)), I8);
      B.CreateStore(Byte,
                    B.CreateGEP(I8, Out, ConstantInt::get(I64, J * 4 + K)));
    }
  }
  B.CreateRetVoid();
  return F;
}

// void hmac(i8* key32, i8* m0, i64 n0, i8* m1, i64 n1, i8* out32)
static Function *emitHmac(Module &M, Function *Sha) {
  LLVMContext &Ctx = M.getContext();
  Type *I8 = Type::getInt8Ty(Ctx), *I64 = Type::getInt64Ty(Ctx);
  Type *Ptr = PointerType::get(Ctx, 0);
  ArrayType *B64 = ArrayType::get(I8, 64);
  ArrayType *B32 = ArrayType::get(I8, 32);
  Function *F = Function::Create(
      FunctionType::get(Type::getVoidTy(Ctx), {Ptr, Ptr, I64, Ptr, I64, Ptr},
                        false),
      GlobalValue::InternalLinkage, "ndkp_selfcheck_hmac", &M);
  markNoOpt(F);
  Value *Key = F->getArg(0), *M0 = F->getArg(1), *N0 = F->getArg(2);
  Value *M1 = F->getArg(3), *N1 = F->getArg(4), *Out = F->getArg(5);

  BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", F);
  BasicBlock *Loop = BasicBlock::Create(Ctx, "loop", F);
  BasicBlock *Body = BasicBlock::Create(Ctx, "body", F);
  BasicBlock *Done = BasicBlock::Create(Ctx, "done", F);
  IRBuilder<> B(Entry);
  AllocaInst *IPad = B.CreateAlloca(B64, nullptr, "ipad");
  AllocaInst *OPad = B.CreateAlloca(B64, nullptr, "opad");
  AllocaInst *Inner = B.CreateAlloca(B32, nullptr, "inner");
  Value *Zero = ConstantPointerNull::get(cast<PointerType>(Ptr));
  B.CreateBr(Loop);

  B.SetInsertPoint(Loop);
  PHINode *J = B.CreatePHI(I64, 2, "j");
  J->addIncoming(ConstantInt::get(I64, 0), Entry);
  B.CreateCondBr(B.CreateICmpULT(J, ConstantInt::get(I64, 64)), Body, Done);

  B.SetInsertPoint(Body);
  // 32 字节密钥零填充到 64 字节块（与编译期 hmac_sha256 一致）。
  Value *UseKey = B.CreateICmpULT(J, ConstantInt::get(I64, 32), "usekey");
  // Key points to exactly 32 bytes. Select a valid index before loading; a
  // select around the loaded value would still evaluate the out-of-bounds load.
  Value *SafeJ = B.CreateSelect(UseKey, J, ConstantInt::get(I64, 0), "safe_key_index");
  Value *KeyByte = B.CreateLoad(I8, B.CreateGEP(I8, Key, SafeJ));
  Value *Kb = B.CreateSelect(UseKey, KeyByte, ConstantInt::get(I8, 0), "kb");
  B.CreateStore(B.CreateXor(Kb, ConstantInt::get(I8, 0x36)),
                B.CreateGEP(I8, IPad, J));
  B.CreateStore(B.CreateXor(Kb, ConstantInt::get(I8, 0x5c)),
                B.CreateGEP(I8, OPad, J));
  J->addIncoming(B.CreateAdd(J, ConstantInt::get(I64, 1)), Body);
  B.CreateBr(Loop);

  B.SetInsertPoint(Done);
  B.CreateCall(Sha, {IPad, ConstantInt::get(I64, 64), M0, N0, M1, N1, Inner});
  B.CreateCall(Sha, {OPad, ConstantInt::get(I64, 64), Inner,
                     ConstantInt::get(I64, 32), Zero, ConstantInt::get(I64, 0),
                     Out});
  B.CreateRetVoid();
  return F;
}

// i64 hmac_one(i8* label, i64 labLen, i8* msg, i64 len, i8* expTag, i8* key)
static Function *emitHmacOne(Module &M, Function *Hmac, Function *KillFn) {
  LLVMContext &Ctx = M.getContext();
  Type *I8 = Type::getInt8Ty(Ctx), *I64 = Type::getInt64Ty(Ctx);
  Type *Ptr = PointerType::get(Ctx, 0);
  ArrayType *B32 = ArrayType::get(I8, 32);
  Function *F = Function::Create(
      FunctionType::get(I64, {Ptr, I64, Ptr, I64, Ptr, Ptr}, false),
      GlobalValue::InternalLinkage, "ndkp_selfcheck_hmac_one", &M);
  markNoOpt(F);
  Value *Label = F->getArg(0), *LabLen = F->getArg(1);
  Value *Msg = F->getArg(2), *Len = F->getArg(3);
  Value *Exp = F->getArg(4), *Key = F->getArg(5);

  BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", F);
  BasicBlock *Tamper = BasicBlock::Create(Ctx, "tamper", F);
  BasicBlock *Ok = BasicBlock::Create(Ctx, "ok", F);
  IRBuilder<> B(Entry);
  AllocaInst *Tag = B.CreateAlloca(B32, nullptr, "tag");
  B.CreateCall(Hmac, {Key, Label, LabLen, Msg, Len, Tag});
  Value *Diff = ConstantInt::get(I64, 0);
  Value *Fold = ConstantInt::get(I64, 0);
  for (uint64_t I = 0; I < 4; ++I) {
    Value *T = B.CreateLoad(I64, B.CreateGEP(I8, Tag, ConstantInt::get(I64, 8 * I)));
    LoadInst *E =
        B.CreateLoad(I64, B.CreateGEP(I8, Exp, ConstantInt::get(I64, 8 * I)));
    E->setVolatile(true);
    Diff = B.CreateOr(Diff, B.CreateXor(T, E));
    Fold = B.CreateXor(Fold, T);
  }
  B.CreateCondBr(B.CreateICmpNE(Diff, ConstantInt::get(I64, 0)), Tamper, Ok);

  B.SetInsertPoint(Tamper);
  B.CreateCall(KillFn);
  B.CreateUnreachable();

  B.SetInsertPoint(Ok);
  B.CreateRet(Fold);
  return F;
}

// ---------------------------------------------------------------------------
// HMAC 密钥派生（构建期）。
//   K_build[i] = build_key[i] ^ nonce[i] ^ (i<2 ? certmix_build : pkg_build)
// 运行期按 K_build ^ (certmix_rt ^ certmix_build) ^ (pkg_rt ^ pkg_build) 复算：
// 未被篡改时两个 delta 均为 0，K_rt == K_build；证书/包名不符则 delta != 0，tag 失配。
// certmix 与 CertBind 同构（getCertBindLo/Hi，le64 公式见 runtime/ndkp_apkcert.cpp），
// 包名沿用 -irobf-cse-bind-package= 的 FNV-1a64。
// ---------------------------------------------------------------------------
struct HmacKey {
  uint64_t W[4] = {0, 0, 0, 0};  ///< 构建期嵌入的 32 字节密钥（小端 4×u64）
  bool UseCert = false;          ///< 运行期折入证书混合值
  bool UsePkg = false;           ///< 运行期折入包名 key
  uint64_t CertBuild = 0;        ///< lo ^ hi（构建期）
  uint64_t PkgBuild = 0;         ///< FNV-1a64(包名)（构建期）
};

static HmacKey buildHmacKey(Module &M) {
  HmacKey HK;
  // 构建期随机材料：CryptoUtils 每次实例化按 /dev/random 播种（与
  // ObfuscationPassManager 的 cert 摘要用法同源），因此 build_key 与 nonce 每次编译都不同。
  CryptoUtils Random;
  uint64_t BW[4], NW[4];
  for (int I = 0; I < 4; ++I) {
    uint64_t B = 0, N = 0;
    for (int K = 0; K < 8; ++K) {
      B |= static_cast<uint64_t>(Random.get_uint8_t()) << (8 * K);
      N |= static_cast<uint64_t>(Random.get_uint8_t()) << (8 * K);
    }
    BW[I] = B;
    NW[I] = N;
  }
  for (int I = 0; I < 4; ++I)
    HK.W[I] = BW[I] ^ NW[I];
  if (isCertBindEnabled()) {
    HK.UseCert = true;
    HK.CertBuild = getCertBindLo() ^ getCertBindHi();
    HK.W[0] ^= HK.CertBuild;
    HK.W[1] ^= HK.CertBuild;
  }
  std::string Pkg = getCseBindPackage();
  if (std::string::size_type Pos = Pkg.find(':');
      Pos != std::string::npos)
    Pkg.erase(Pos);
  // 运行期包名 key 由 StringEncryption 发射的 ndkp_cse_get_pkgkey 提供；仅在绑定开启
  // 且该函数确实存在于本模块时才折入（否则该部分为 TODO，见报告）。
  if (!Pkg.empty() && M.getFunction("ndkp_cse_get_pkgkey")) {
    HK.UsePkg = true;
    HK.PkgBuild = selfcheckFnv1a64(Pkg);
    HK.W[2] ^= HK.PkgBuild;
    HK.W[3] ^= HK.PkgBuild;
  }
  return HK;
}

// 把运行期密钥写进 4×u64 全局（.AProtect.data，volatile 存），返回其指针。
static Value *emitHmacKey(Module &M, IRBuilder<> &B, const HmacKey &HK) {
  LLVMContext &Ctx = M.getContext();
  Type *I64 = Type::getInt64Ty(Ctx);
  ArrayType *K4 = ArrayType::get(I64, 4);
  auto *KeyGV = new GlobalVariable(M, K4, /*isConstant=*/false,
                                   GlobalValue::InternalLinkage,
                                   ConstantAggregateZero::get(K4),
                                   "ndkp_selfcheck_key");
  KeyGV->setSection(".AProtect.data");
  KeyGV->setMetadata("noobf", MDNode::get(Ctx, {}));
  Value *DCert = ConstantInt::get(I64, 0);
  Value *DPkg = ConstantInt::get(I64, 0);
  if (HK.UseCert) {
    NdkpCertMixGlobals G = getOrCreateNdkpCertMix(M);
    LoadInst *Lo = B.CreateLoad(I64, G.Lo, "cert_lo");
    Lo->setVolatile(true);
    LoadInst *Hi = B.CreateLoad(I64, G.Hi, "cert_hi");
    Hi->setVolatile(true);
    DCert = B.CreateXor(B.CreateXor(Lo, Hi), ConstantInt::get(I64, HK.CertBuild));
  }
  if (HK.UsePkg) {
    FunctionCallee PkgFn = M.getOrInsertFunction(
        "ndkp_cse_get_pkgkey", FunctionType::get(I64, false));
    Value *Pk = B.CreateCall(PkgFn, {}, "pkg");
    DPkg = B.CreateXor(Pk, ConstantInt::get(I64, HK.PkgBuild));
  }
  for (uint64_t I = 0; I < 4; ++I) {
    Value *Word = ConstantInt::get(I64, HK.W[I]);
    Word = B.CreateXor(Word, I < 2 ? DCert : DPkg);
    StoreInst *St = B.CreateStore(
        Word, B.CreateGEP(K4, KeyGV, {ConstantInt::get(I64, 0),
                                      ConstantInt::get(I64, I)}));
    St->setVolatile(true);
  }
  return B.CreateBitCast(KeyGV, PointerType::get(Ctx, 0), "key");
}

struct SelfCheck : public ModulePass {
  static char ID;

  SelfCheck() : ModulePass(ID) {
    initializeSelfCheckPass(*PassRegistry::getPassRegistry());
  }

  StringRef getPassName() const override { return {"SelfCheck"}; }

  bool runOnModule(Module &M) override;

private:
  // 返回运行期哈希；与 expected 不符时调用 KillFn。
  Function *createCheckOneFunc(Module &M, Function *KillFn);
};

} // namespace

char SelfCheck::ID = 0;

Function *SelfCheck::createCheckOneFunc(Module &M, Function *KillFn) {
  LLVMContext &Ctx = M.getContext();
  Type *Int8Ty = Type::getInt8Ty(Ctx);
  Type *Int64Ty = Type::getInt64Ty(Ctx);
  PointerType *PtrTy = PointerType::get(Ctx, 0);

  FunctionType *FuncTy =
      FunctionType::get(Int64Ty, {PtrTy, Int64Ty, Int64Ty}, false);
  Function *Func = Function::Create(
      FuncTy, GlobalValue::InternalLinkage,
      M.getDataLayout().getProgramAddressSpace(), "ndkp_selfcheck_one", &M);
  // NoInline + OptimizeNone：保证 FNV 循环与 volatile 读逐字节保留、不被特化/折叠。
  Func->addFnAttr(Attribute::NoInline);
  Func->addFnAttr(Attribute::OptimizeNone);

  Argument *Base = Func->getArg(0);
  Argument *Len = Func->getArg(1);
  Argument *Expected = Func->getArg(2);

  BasicBlock *EntryBB = BasicBlock::Create(Ctx, "entry", Func);
  BasicBlock *LoopBB = BasicBlock::Create(Ctx, "loop", Func);
  BasicBlock *BodyBB = BasicBlock::Create(Ctx, "body", Func);
  BasicBlock *DoneBB = BasicBlock::Create(Ctx, "done", Func);
  BasicBlock *TamperBB = BasicBlock::Create(Ctx, "tamper", Func);
  BasicBlock *OkBB = BasicBlock::Create(Ctx, "ok", Func);

  IRBuilder<> B(EntryBB);
  B.CreateBr(LoopBB);

  B.SetInsertPoint(LoopBB);
  PHINode *I = B.CreatePHI(Int64Ty, 2, "i");
  PHINode *H = B.CreatePHI(Int64Ty, 2, "h");
  I->addIncoming(ConstantInt::get(Int64Ty, 0), EntryBB);
  H->addIncoming(ConstantInt::get(Int64Ty, 0xcbf29ce484222325ULL), EntryBB);
  Value *Cond = B.CreateICmpULT(I, Len);
  B.CreateCondBr(Cond, BodyBB, DoneBB);

  B.SetInsertPoint(BodyBB);
  Value *EltPtr = B.CreateGEP(Int8Ty, Base, I);
  LoadInst *Byte = B.CreateLoad(Int8Ty, EltPtr, /*isVolatile=*/true);
  Value *ByteExt = B.CreateZExt(Byte, Int64Ty);
  Value *HXor = B.CreateXor(H, ByteExt);
  Value *HMul = B.CreateMul(HXor, ConstantInt::get(Int64Ty, 0x100000001b3ULL));
  Value *INext = B.CreateAdd(I, ConstantInt::get(Int64Ty, 1));
  I->addIncoming(INext, BodyBB);
  H->addIncoming(HMul, BodyBB);
  B.CreateBr(LoopBB);

  B.SetInsertPoint(DoneBB);
  Value *Mismatch = B.CreateICmpNE(H, Expected);
  B.CreateCondBr(Mismatch, TamperBB, OkBB);

  B.SetInsertPoint(TamperBB);
  B.CreateCall(KillFn);
  B.CreateUnreachable();

  B.SetInsertPoint(OkBB);
  B.CreateRet(H);

  return Func;
}

bool SelfCheck::runOnModule(Module &M) {
  const bool HmacMode = EnableSelfCheckHmac;
  const std::string Scope = SelfCheckScope;
  if (Scope != "blob")
    report_fatal_error("-irobf-selfcheck-scope only supports blob; pages/all are not implemented");
  const EntryCheckTier DefaultTier = parseEntryCheckTier(SelfCheckEntryMode);
  const unsigned SampleRate = SelfCheckSampleRate;
  if (SampleRate == 0)
    report_fatal_error("-irobf-selfcheck-sample-rate must be >= 1");
  const StringSet<> EverySet = parseNameList(SelfCheckEveryList);
  const StringSet<> OnceSet = parseNameList(SelfCheckOnceList);
  const StringSet<> SampleSet = parseNameList(SelfCheckSampleList);
#if NDKP_SELFCHECK_HAS_SEGMENTED
  if (HmacMode && isSegmentedDataEnabled())
    report_fatal_error("-irobf-selfcheck-hmac is not supported with "
                       "-irobf-segmented-data (blobs are externalized); use FNV mode");
#endif
  // 在 VMP 之后、段改名之前扫描字节码；排除可写的数据区。
  struct Blob {
    GlobalVariable *GV;
    uint64_t Len;
    uint64_t Expected;               ///< FNV 值或 HMAC 折入值
    GlobalVariable *TagGV = nullptr;   ///< HMAC：32 字节期望 tag
    GlobalVariable *LabelGV = nullptr; ///< HMAC：消息前缀（GV 名）
    uint64_t LabelLen = 0;
  };
  std::vector<Blob> Blobs;
  HmacKey HK;
  if (HmacMode)
    HK = buildHmacKey(M);
  uint8_t KeyBytes[32];
  for (int I = 0; I < 4; ++I)
    storeLe64(KeyBytes + 8 * I, HK.W[I]);

  for (GlobalVariable &GV : M.globals()) {
    if (!GV.getName().starts_with("gv_code_seg_"))
      continue;
    if (!GV.isConstant() || !GV.hasInitializer())
      continue;
    if (!GV.hasSection() || GV.getSection() != ".AProtect.data")
      continue;
    auto *CDA = dyn_cast<ConstantDataArray>(GV.getInitializer());
    if (!CDA || !CDA->getElementType()->isIntegerTy(8))
      continue;
    StringRef Bytes = CDA->getRawDataValues();
    Blob Bl;
    Bl.GV = &GV;
    Bl.Len = static_cast<uint64_t>(Bytes.size());
    if (HmacMode) {
      // tag = HMAC(K_build, gv_name || bytes)：前缀把 tag 绑到具体 blob，防止搬运。
      std::string Msg(GV.getName());
      Bl.LabelLen = Msg.size();
      Msg.append(Bytes.data(), Bytes.size());
      uint8_t Tag[32];
      stringarmor::sha2::hmac_sha256(KeyBytes, sizeof KeyBytes,
                                     reinterpret_cast<const uint8_t *>(Msg.data()),
                                     Msg.size(), Tag);
      uint64_t Fold = 0;
      for (int I = 0; I < 4; ++I)
        Fold ^= loadLe64(Tag + 8 * I);
      Bl.Expected = Fold;
      LLVMContext &Ctx = M.getContext();
      Bl.TagGV = new GlobalVariable(
          M, ArrayType::get(Type::getInt8Ty(Ctx), 32), /*isConstant=*/true,
          GlobalValue::PrivateLinkage, ConstantDataArray::get(Ctx, Tag),
          "ndkp_selfcheck_tag");
      Bl.LabelGV = new GlobalVariable(
          M, ArrayType::get(Type::getInt8Ty(Ctx), Bl.LabelLen), /*isConstant=*/true,
          GlobalValue::PrivateLinkage,
          ConstantDataArray::get(Ctx,
                                 ArrayRef<uint8_t>(
                                     reinterpret_cast<const uint8_t *>(
                                         GV.getName().data()),
                                     Bl.LabelLen)),
          "ndkp_selfcheck_label");
    } else {
      Bl.Expected = selfcheckFnv1a64(Bytes);
    }
    Blobs.push_back(Bl);
  }

  if (Blobs.empty()) {
    if (isIRObfuscationDebugEnabled())
      errs() << "[NDKP] selfcheck: no VMP bytecode blobs found (requires "
                "-irobf-vmp with virtualized functions); no-op\n";
    return false;
  }

  if (isIRObfuscationDebugEnabled())
    errs() << "[NDKP] selfcheck: protecting " << Blobs.size()
           << " VMP bytecode blob(s) with "
           << (HmacMode ? "HMAC-SHA256" : "FNV-1a64") << "\n";

  LLVMContext &Ctx = M.getContext();
  Type *VoidTy = Type::getVoidTy(Ctx);
  Type *Int64Ty = Type::getInt64Ty(Ctx);

  uint64_t ExpectedAcc = 0;
  for (const Blob &Bl : Blobs)
    ExpectedAcc ^= Bl.Expected;

  GlobalVariable *RuntimeAccGV = new GlobalVariable(
      M, Int64Ty, /*isConstant=*/false, GlobalValue::InternalLinkage,
      ConstantInt::get(Int64Ty, 0), "ndkp_selfcheck_runtime_acc");
  RuntimeAccGV->setSection(".AProtect.data");

  Function *KillFn = DetectUtils::createReportAndKillFunc(M, "SelfCheck");
  Function *CheckOne = HmacMode ? nullptr : createCheckOneFunc(M, KillFn);
  Function *HmacOne = nullptr;
  if (HmacMode) {
    Function *Fill = emitFill(M);
    Function *Compress = emitCompress(M);
    Function *Sha = emitSha256(M, Fill, Compress);
    Function *Hmac = emitHmac(M, Sha);
    HmacOne = emitHmacOne(M, Hmac, KillFn);
  }

  FunctionType *CtorFnTy = FunctionType::get(VoidTy, {}, false);
  Function *CtorFn = Function::Create(
      CtorFnTy, GlobalValue::InternalLinkage,
      M.getDataLayout().getProgramAddressSpace(), "ndkp_selfcheck_verify", &M);
  CtorFn->addFnAttr(Attribute::NoInline);
  BasicBlock *BB = BasicBlock::Create(Ctx, "entry", CtorFn);
  IRBuilder<> B(BB);
  Value *Acc = ConstantInt::get(Int64Ty, 0);
  Value *HmacKeyPtr = nullptr;
  if (HmacMode)
    HmacKeyPtr = emitHmacKey(M, B, HK);
#if NDKP_SELFCHECK_HAS_SEGMENTED
  if (isSegmentedDataEnabled()) {
    auto Verify = M.getOrInsertFunction("ndkp_qseg_verify", FunctionType::get(VoidTy, false));
    cast<Function>(Verify.getCallee())->setVisibility(GlobalValue::HiddenVisibility);
    B.CreateCall(Verify);
    Acc = ConstantInt::get(Int64Ty, ExpectedAcc);
  }
#endif
  for (const Blob &Bl : Blobs) {
#if NDKP_SELFCHECK_HAS_SEGMENTED
    if (isSegmentedDataEnabled()) continue;
#endif
    if (HmacMode) {
      Value *Fold = B.CreateCall(
          HmacOne, {Bl.LabelGV, ConstantInt::get(Int64Ty, Bl.LabelLen), Bl.GV,
                    ConstantInt::get(Int64Ty, Bl.Len), Bl.TagGV, HmacKeyPtr});
      Acc = B.CreateXor(Acc, Fold);
    } else {
      Value *H = B.CreateCall(CheckOne, {Bl.GV, ConstantInt::get(Int64Ty, Bl.Len),
                                         ConstantInt::get(Int64Ty, Bl.Expected)});
      Acc = B.CreateXor(Acc, H);
    }
  }
  // volatile 存：阻止 IPO/GVN 把 runtime_acc 证成常量、折掉入口桩里的 XOR。
  B.CreateStore(Acc, RuntimeAccGV)->setVolatile(true);
  B.CreateRetVoid();

  // 注册为 ELF 构造器（.init_array）。优先级 101：在应用 ctor（默认 65535）之前、
  // 加载期即校验；101 避开 0..100 的系统/ABI 保留区。HMAC 模式折入证书混合值时
  // 必须排在 CertBind 的 101 构造器之后（102），否则读到未初始化的 0。
  int CtorPriority = 101;
#if NDKP_SELFCHECK_HAS_SEGMENTED
  if (isSegmentedDataEnabled())
    CtorPriority = 102;
#endif
  if (HmacMode && HK.UseCert)
    CtorPriority = 102;
  appendToGlobalCtors(M, CtorFn, CtorPriority);

  // 入口标记在整数混淆后仍保留；排除 vm_restore_call_frame 的无标记动态存储。
  // 未篡改时 expected_acc 与 runtime_acc 抵消。
  if (GlobalVariable *KeyGV =
          M.getGlobalVariable("vmp_shared_vm_function_key", /*AllowInternal=*/true)) {
    Constant *ExpAccC = ConstantInt::get(Int64Ty, ExpectedAcc);
    SmallVector<StoreInst *, 8> Stores;
    for (User *U : KeyGV->users())
      if (auto *SI = dyn_cast<StoreInst>(U))
        if (SI->getPointerOperand() == KeyGV &&
            (SI->getMetadata(NdkpVmpKeyEntryMD) ||
             isa<ConstantInt>(SI->getValueOperand())))
          Stores.push_back(SI);
    CryptoUtils SampleRandom;
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    unsigned TierEveryCount = 0, TierOnceCount = 0, TierSampleCount = 0;
    for (StoreInst *SI : Stores) {
      IRBuilder<> IB(SI);
      LoadInst *Ld = IB.CreateLoad(Int64Ty, RuntimeAccGV);
      Ld->setVolatile(true);
      Value *Biased = IB.CreateXor(SI->getValueOperand(), ExpAccC);
      if (isSelfCheckEntryEnabled()) {
        // Recheck only this entry's blob; no shared accumulator writes on hot paths.
        Function *Fn = SI->getFunction();
        StringRef FnName = Fn->getName();
        const Blob *Current = nullptr;
        for (const Blob &Bl : Blobs)
          if (Bl.GV->getName() == ("gv_code_seg_" + FnName).str())
            Current = &Bl;
        if (!Current)
          report_fatal_error("selfcheck-entry cannot identify VMP entry bytecode");

        EntryCheckTier Tier = DefaultTier;
        if (EverySet.contains(FnName))
          Tier = EntryCheckTier::Every;
        else if (OnceSet.contains(FnName))
          Tier = EntryCheckTier::Once;
        else if (SampleSet.contains(FnName))
          Tier = EntryCheckTier::Sample;

        std::string TierLabel = "every";
        if (Tier == EntryCheckTier::Once) {
          TierLabel = "once";
          ++TierOnceCount;
        } else if (Tier == EntryCheckTier::Sample) {
          TierLabel = "sample:" + std::to_string(SampleRate);
          ++TierSampleCount;
        } else {
          ++TierEveryCount;
        }
        Fn->setMetadata("ndkp.selfcheck.tier",
                        MDNode::get(Ctx, {MDString::get(Ctx, TierLabel)}));

        auto emitBlobCheck = [&](IRBuilder<> &CB) -> Value * {
          if (HmacMode) {
            return CB.CreateCall(
                HmacOne,
                {Current->LabelGV, ConstantInt::get(Int64Ty, Current->LabelLen),
                 Current->GV, ConstantInt::get(Int64Ty, Current->Len),
                 Current->TagGV, HmacKeyPtr});
          }
#if NDKP_SELFCHECK_HAS_SEGMENTED
          Value *H = CB.CreateCall(CheckOne, {
              segmentVMData(CB, Current->GV, true), ConstantInt::get(Int64Ty, Current->Len),
              ConstantInt::get(Int64Ty, Current->Expected)});
          releaseVMData(CB, Current->GV);
          return H;
#else
          return CB.CreateCall(CheckOne, {Current->GV,
                                          ConstantInt::get(Int64Ty, Current->Len),
                                          ConstantInt::get(Int64Ty, Current->Expected)});
#endif
        };

        Constant *ExpectedC = ConstantInt::get(Int64Ty, Current->Expected);
        if (Tier == EntryCheckTier::Every ||
            (Tier == EntryCheckTier::Sample && SampleRate == 1)) {
          Value *Hash = emitBlobCheck(IB);
          Biased = IB.CreateXor(Biased, IB.CreateXor(Hash, ExpectedC));
          SI->setOperand(0, IB.CreateXor(Biased, Ld));
        } else {
          // once / sample 分层：状态全局置零初始化，若绕过校验则缓存哈希仍为 0 != Expected，
          // 依然破坏 vmp_shared_vm_function_key（fail-closed）。
          const bool IsOnce = (Tier == EntryCheckTier::Once);
          std::string Prefix = IsOnce ? "ndkp_selfcheck_once_" : "ndkp_selfcheck_sample_";
          std::string FlagName = Prefix + "flag_" + FnName.str();
          std::string HashName = Prefix + "hash_" + FnName.str();
          GlobalVariable *FlagGV = M.getGlobalVariable(FlagName, /*AllowInternal=*/true);
          if (!FlagGV) {
            FlagGV = new GlobalVariable(M, Int32Ty, /*isConstant=*/false,
                                        GlobalValue::InternalLinkage,
                                        ConstantInt::get(Int32Ty, 0), FlagName);
            FlagGV->setSection(".AProtect.data");
            FlagGV->setAlignment(Align(4));
            FlagGV->setMetadata("noobf", MDNode::get(Ctx, {}));
          }
          GlobalVariable *HashGV = M.getGlobalVariable(HashName, /*AllowInternal=*/true);
          if (!HashGV) {
            HashGV = new GlobalVariable(M, Int64Ty, /*isConstant=*/false,
                                        GlobalValue::InternalLinkage,
                                        ConstantInt::get(Int64Ty, 0), HashName);
            HashGV->setSection(".AProtect.data");
            HashGV->setAlignment(Align(8));
            HashGV->setMetadata("noobf", MDNode::get(Ctx, {}));
          }

          BasicBlock *CurBB = SI->getParent();
          BasicBlock *MergeBB = CurBB->splitBasicBlock(SI, "ndkp.sc.merge");
          BasicBlock *RunBB = BasicBlock::Create(Ctx, "ndkp.sc.run", Fn, MergeBB);
          BasicBlock *SkipBB = BasicBlock::Create(Ctx, "ndkp.sc.skip", Fn, MergeBB);

          Instruction *OldTerm = CurBB->getTerminator();
          IRBuilder<> CB(OldTerm);
          LoadInst *FlagVal = CB.CreateLoad(Int32Ty, FlagGV, "sc.flag");
          FlagVal->setAtomic(AtomicOrdering::Acquire);
          FlagVal->setAlignment(Align(4));
          Value *FirstCall = CB.CreateICmpEQ(FlagVal, ConstantInt::get(Int32Ty, 0), "sc.first");
          Value *NeedCheck = FirstCall;
          if (!IsOnce) {
            std::string StateName = Prefix + "state_" + FnName.str();
            GlobalVariable *StateGV = M.getGlobalVariable(StateName, /*AllowInternal=*/true);
            if (!StateGV) {
              uint64_t Seed = nextRandomU64(SampleRandom) | 1ULL;
              StateGV = new GlobalVariable(M, Int64Ty, /*isConstant=*/false,
                                           GlobalValue::InternalLinkage,
                                           ConstantInt::get(Int64Ty, Seed), StateName);
              StateGV->setSection(".AProtect.data");
              StateGV->setAlignment(Align(8));
              StateGV->setMetadata("noobf", MDNode::get(Ctx, {}));
            }
            uint64_t Step = (nextRandomU64(SampleRandom) ^ 0x9e3779b97f4a7c15ULL) | 1ULL;
            AtomicRMWInst *RawCtr = CB.CreateAtomicRMW(
                AtomicRMWInst::Add, StateGV, ConstantInt::get(Int64Ty, Step),
                Align(8), AtomicOrdering::Monotonic);
            Value *M1 = CB.CreateXor(RawCtr, CB.CreateLShr(RawCtr, 30));
            Value *M2 = CB.CreateMul(M1, ConstantInt::get(Int64Ty, 0xbf58476d1ce4e5b9ULL));
            Value *M3 = CB.CreateXor(M2, CB.CreateLShr(M2, 27));
            Value *M4 = CB.CreateMul(M3, ConstantInt::get(Int64Ty, 0x94d049bb133111ebULL));
            Value *Mix = CB.CreateXor(M4, CB.CreateLShr(M4, 31));
            Value *Rem = CB.CreateURem(Mix, ConstantInt::get(Int64Ty, SampleRate));
            Value *SampleHit = CB.CreateICmpEQ(Rem, ConstantInt::get(Int64Ty, 0), "sc.hit");
            NeedCheck = CB.CreateOr(FirstCall, SampleHit, "sc.need");
          }
          CB.CreateCondBr(NeedCheck, RunBB, SkipBB);
          OldTerm->eraseFromParent();

          IRBuilder<> RB(RunBB);
          Value *RunHash = emitBlobCheck(RB);
          StoreInst *SaveHash = RB.CreateStore(RunHash, HashGV);
          SaveHash->setVolatile(true);
          SaveHash->setAlignment(Align(8));
          StoreInst *SetFlag = RB.CreateStore(ConstantInt::get(Int32Ty, 1), FlagGV);
          SetFlag->setAtomic(AtomicOrdering::Release);
          SetFlag->setAlignment(Align(4));
          BasicBlock *RunEndBB = RB.GetInsertBlock();
          RB.CreateBr(MergeBB);

          IRBuilder<> SB(SkipBB);
          LoadInst *CachedHash = SB.CreateLoad(Int64Ty, HashGV, "sc.cached");
          CachedHash->setVolatile(true);
          CachedHash->setAlignment(Align(8));
          SB.CreateBr(MergeBB);

          IRBuilder<> MB(SI);
          PHINode *HashPhi = MB.CreatePHI(Int64Ty, 2, "sc.hash");
          HashPhi->addIncoming(RunHash, RunEndBB);
          HashPhi->addIncoming(CachedHash, SkipBB);
          Value *Folded = MB.CreateXor(Biased, MB.CreateXor(HashPhi, ExpectedC));
          SI->setOperand(0, MB.CreateXor(Folded, Ld));
        }
      } else {
        SI->setOperand(0, IB.CreateXor(Biased, Ld));
      }
    }
    if (isIRObfuscationDebugEnabled())
      errs() << "[NDKP] selfcheck: folded integrity into " << Stores.size()
             << " VM entry-stub key store(s) (every=" << TierEveryCount
             << " once=" << TierOnceCount << " sample=" << TierSampleCount
             << " rate=1/" << SampleRate << ")\n";
  }

  return true;
}

ModulePass *llvm::createSelfCheckPass() { return new SelfCheck(); }

INITIALIZE_PASS_BEGIN(SelfCheck, "selfcheck",
                      "Inject VMP bytecode self integrity check", false, false)
INITIALIZE_PASS_END(SelfCheck, "selfcheck",
                    "Inject VMP bytecode self integrity check", false, false)
