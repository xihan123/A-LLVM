//===- aVMP.cpp - 虚拟机保护混淆Pass ---------------------------===//
//
//                     The LLVM Compiler Infrastructure
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/MapVector.h"
#include "llvm/ADT/Twine.h"
#include "llvm/Analysis/AliasAnalysis.h"
#include "llvm/Analysis/AssumptionCache.h"
#include "llvm/Analysis/InlineCost.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/IR/ReplaceConstant.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalAlias.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Value.h"
#include "llvm/IR/ValueHandle.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Linker/Linker.h"
#include "llvm/Pass.h"
#include "llvm/Transforms/Obfuscation/ObfuscationPassManager.h"
#include "llvm/Transforms/Obfuscation/SegmentedData.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/ManagedStatic.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/PrettyStackTrace.h"
#include "llvm/Support/RandomNumberGenerator.h"
#include "llvm/Support/Signals.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/SystemUtils.h"
#include "llvm/Support/ToolOutputFile.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include "llvm/Transforms/Utils/Local.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include "llvm/Transforms/Utils/ValueMapper.h"
#include "llvm/Transforms/Obfuscation/aVMP/aVMP.h"
#include "llvm/Transforms/Obfuscation/aVMP/vm.h"
#include "llvm/Transforms/Obfuscation/aVMP/aVMPCrypto.h"
#include "llvm/Transforms/Obfuscation/aVMP/aVMPDispatcher.h"
#include "llvm/Transforms/Obfuscation/aVMP/aVMPMemoryOps.h"
#include "llvm/Transforms/Obfuscation/CryptoUtils.h"
#include <assert.h>

static uint64_t vmpSplitmix64NextLocal(uint64_t &State) {
    State += 0x9e3779b97f4a7c15ULL;
    uint64_t Value = State;
    Value ^= Value >> 30;
    Value *= 0xbf58476d1ce4e5b9ULL;
    Value ^= Value >> 27;
    Value *= 0x94d049bb133111ebULL;
    Value ^= Value >> 31;
    return Value;
}

uint64_t deriveVMFunctionKey(const llvm::Function &F);
uint64_t deriveBBToken(uint64_t FunctionKey, uint32_t BBOffset);
uint32_t deriveBBTag(uint64_t FunctionKey, uint32_t BBOffset);
uint64_t deriveOpcodeSeed(uint64_t BBToken);
uint64_t deriveVMSeed(uint64_t FunctionKey, uint64_t BBToken);
uint64_t deriveChainSeed(uint64_t FunctionKey, uint64_t BBToken,
                         uint32_t BBOffset);
void deriveChaCha20Material(uint64_t FunctionKey, uint64_t PayloadSeed,
                            uint64_t ChainSeed, uint32_t BBOffset,
                            uint32_t KeyWords[8], uint32_t NonceWords[3]);
void chacha20Block(const uint32_t KeyWords[8], uint32_t Counter,
                   const uint32_t NonceWords[3], uint8_t Out[64]);
uint8_t chacha20ByteAt(uint64_t FunctionKey, uint64_t PayloadSeed,
                       uint64_t ChainSeed, uint32_t BBOffset,
                       uint32_t PayloadIndex);

#include <cstdint>
#include <algorithm>
#include <limits>
#include <functional>
#include <map>
#include <set>

using namespace llvm;
using namespace std;

// 异常处理转换 Pass
namespace {

struct ExceptionToErrorHandlingPass : public FunctionPass {
  static char ID;
  ExceptionToErrorHandlingPass() : FunctionPass(ID) {}

  bool runOnFunction(Function &F) override {
    // 检查函数是否使用了异常处理
    bool hasExceptions = false;
    SmallVector<Instruction*, 16> toRemove;

    for (inst_iterator I = inst_begin(F), E = inst_end(F); I != E; ++I) {
      Instruction *Inst = &*I;

      if (isa<InvokeInst>(Inst) || isa<LandingPadInst>(Inst) ||
          isa<ResumeInst>(Inst) || isa<CatchSwitchInst>(Inst) ||
          isa<CatchReturnInst>(Inst) || isa<CleanupReturnInst>(Inst)) {
        hasExceptions = true;
        break;
      }
    }

    if (!hasExceptions) {
      return false;
    }

    // Legacy pass warning: the main VMProtect pipeline has partial EH support now,
    // but this compatibility pass still declines EH-heavy functions when invoked.
    errs() << "[VMP Legacy Warning] Function '" << F.getName()
           << "' uses C++ exception handling.\n";
    errs() << "[VMP Legacy Warning] This compatibility pass is outdated relative to the main VMP EH support.\n";
    errs() << "[VMP Legacy Warning] If this pass is enabled, VMP protection will be skipped for this function.\n";

    // 移除 VMP 保护属性
    F.removeFnAttr("vmp");

    return false;
  }
};

}

char ExceptionToErrorHandlingPass::ID = 0;
static RegisterPass<ExceptionToErrorHandlingPass>
    ExceptionToErrorHandlingPassReg("exception-to-error", "Convert C++ exceptions to error handling", false, false);
#include <memory>
#include <set>
#include <string>
#include <sstream>
#include <vector>

#define ENABLE_VMP
#ifdef ENABLE_VMP

using namespace llvm;
using namespace std;

static void normalizeLocalDefaultVisibility(GlobalValue *GV) {
    if (!GV || !GV->hasLocalLinkage()) {
        return;
    }
    if (GV->getVisibility() != GlobalValue::DefaultVisibility) {
        GV->setVisibility(GlobalValue::DefaultVisibility);
    }
}

static void normalizeModuleLocalDefaultVisibility(Module &M) {
    for (Function &F : M) {
        normalizeLocalDefaultVisibility(&F);
    }
    for (GlobalVariable &GV : M.globals()) {
        normalizeLocalDefaultVisibility(&GV);
    }
    for (GlobalAlias &GA : M.aliases()) {
        normalizeLocalDefaultVisibility(&GA);
    }
}
// code and data segment
// extern GlobalVariable * gv_code_seg;
// extern GlobalVariable * gv_data_seg;
// extern GlobalVariable * ip;
// extern GlobalVariable * data_seg_addr;
GlobalVariable * gv_code_seg;
GlobalVariable * gv_data_seg;
GlobalVariable * ip;
GlobalVariable * data_seg_addr;
GlobalVariable * code_seg_addr;
GlobalVariable *exception_thrown;
GlobalVariable *exception_ptr_global;
GlobalVariable *exception_selector_global;
GlobalVariable *last_br_from_bb_id;
GlobalVariable *current_bb_id;

static bool isKnownStdlibLikeFunctionName(const std::string &funcName) {
    if (funcName.length() >= 2 && funcName[0] == '_' && funcName[1] == '_') {
        return true;
    }
    if (funcName.find("__syscall_") == 0 || funcName.find("__real_") == 0) {
        return true;
    }
    if (funcName.find("St6__ndk1") != std::string::npos ||
        funcName.find("St3__1") != std::string::npos ||
        funcName.find("std::") != std::string::npos ||
        funcName.find("basic_ostream") != std::string::npos ||
        funcName.find("basic_ios") != std::string::npos ||
        funcName.find("basic_istream") != std::string::npos ||
        funcName.find("basic_string") != std::string::npos ||
        funcName.find("basic_iostream") != std::string::npos ||
        funcName.find("basic_fstream") != std::string::npos ||
        funcName.find("basic_ifstream") != std::string::npos ||
        funcName.find("basic_ofstream") != std::string::npos ||
        funcName.find("basic_stringbuf") != std::string::npos ||
        funcName.find("basic_istringstream") != std::string::npos ||
        funcName.find("basic_ostringstream") != std::string::npos ||
        funcName.find("basic_stringstream") != std::string::npos ||
        funcName.find("ctype") != std::string::npos ||
        funcName.find("locale") != std::string::npos ||
        funcName.find("char_traits") != std::string::npos ||
        funcName.find("numpunct") != std::string::npos ||
        funcName.find("num_put") != std::string::npos ||
        funcName.find("allocator") != std::string::npos ||
        funcName.find("ios_base") != std::string::npos ||
        funcName.find("ostreambuf") != std::string::npos ||
        funcName.find("istreambuf") != std::string::npos ||
        funcName.find("exception") != std::string::npos ||
        funcName.find("random_device") != std::string::npos ||
        funcName.find("mt19937") != std::string::npos ||
        funcName.find("mt19937_64") != std::string::npos ||
        funcName.find("minstd_rand") != std::string::npos ||
        funcName.find("minstd_rand0") != std::string::npos ||
        funcName.find("ranlux24") != std::string::npos ||
        funcName.find("ranlux48") != std::string::npos ||
        funcName.find("knuth_b") != std::string::npos ||
        funcName.find("linear_congruential_engine") != std::string::npos ||
        funcName.find("mersenne_twister_engine") != std::string::npos ||
        funcName.find("subtract_with_carry_engine") != std::string::npos ||
        funcName.find("discard_block_engine") != std::string::npos ||
        funcName.find("independent_bits_engine") != std::string::npos ||
        funcName.find("shuffle_order_engine") != std::string::npos ||
        funcName.find("uniform_int_distribution") != std::string::npos ||
        funcName.find("uniform_real_distribution") != std::string::npos ||
        funcName.find("bernoulli_distribution") != std::string::npos ||
        funcName.find("binomial_distribution") != std::string::npos ||
        funcName.find("geometric_distribution") != std::string::npos ||
        funcName.find("negative_binomial_distribution") != std::string::npos ||
        funcName.find("poisson_distribution") != std::string::npos ||
        funcName.find("exponential_distribution") != std::string::npos ||
        funcName.find("gamma_distribution") != std::string::npos ||
        funcName.find("weibull_distribution") != std::string::npos ||
        funcName.find("extreme_value_distribution") != std::string::npos ||
        funcName.find("normal_distribution") != std::string::npos ||
        funcName.find("lognormal_distribution") != std::string::npos ||
        funcName.find("chi_squared_distribution") != std::string::npos ||
        funcName.find("cauchy_distribution") != std::string::npos ||
        funcName.find("fisher_f_distribution") != std::string::npos ||
        funcName.find("student_t_distribution") != std::string::npos ||
        funcName.find("discrete_distribution") != std::string::npos ||
        funcName.find("piecewise_constant_distribution") != std::string::npos ||
        funcName.find("piecewise_linear_distribution") != std::string::npos ||
        funcName.find("seed_seq") != std::string::npos) {
        return true;
    }
    return false;
}

namespace {
bool isVMProtectTarget(Function *F);
}

// data and code seg size
#define VM_CODE_SEG_SIZE 5000
#define VM_DATA_SEG_SIZE 5000

// Interpreter
// extern Function * govm_interpreter;
Function * govm_interpreter;


// Opcode 
#define NOP_OP              0x00
#define ALLOCA_OP           0x01
#define LOAD_OP             0x02
#define STORE_OP            0x03
#define BinaryOperator_OP   0x04
#define GEP_OP              0x05
#define CMP_OP              0x06
#define CAST_OP             0x07
#define BR_OP               0x08
#define Call_OP             0x09
#define Ret_OP              0x0A
#define SWITCH_OP           0x0B
#define INSERTVALUE_OP      0x0C
#define EXTRACTVALUE_OP     0x0D
#define PHI_OP              0x0E
#define SELECT_OP           0x0F
#define LANDINGPAD_OP       0x10
#define RESUME_OP           0x11
#define INDIRECTBR_OP       0x12
#define EXTRACTELEMENT_OP   0x13
#define INSERTELEMENT_OP    0x14
#define SHUFFLEVECTOR_OP    0x15
#define FREEZE_OP           0x16
#define CATCHSWITCH_OP      0x17  // 新增：异常分发
#define CALLBR_OP           0x18  // 新增：CallBr 指令
#define FENCE_OP            0x19  // 新增：内存屏障指令
#define ATOMIC_CMPXCHG_OP   0x1A  // 新增：原子比较交换指令
#define ATOMIC_RMW_OP       0x1B  // 新增：原子读-修改-写指令
#define VAARG_OP            0x1C  // 新增：可变参数指令

#define OP_TOTAL            0x1C





/* ********************************************************************
*   PROJECT_LOGUTILS_H
***********************************************************************
*/

class LogUtils {
    public:
        static std::string *log_title(const char *);
};

std::string *LogUtils::log_title(const char *title) {
    int width = 64-4;
    int title_len = strlen(title);
    int pos = width/2-title_len/2;
    if (title_len%2) {
        pos -= 1;
    }

    assert(strlen(title) <= 60);

    std::string *res = new std::string("");
    *res += "\n\n################################################################\n";
    *res += "##                                                            ##\n";
    *res += "##                                                            ##\n";
    *res += "##";
    for (int i = 0; i < pos; i++) {
        *res += " ";
    }
    *res += title;
    for (int i = 0; i < width-pos-title_len; i++) {
        *res += " ";
    }
    *res += "##\n";

    *res += "##                                                            ##\n";
    *res += "##                                                            ##\n";
    *res += "################################################################\n\n";

    return res;
}


/* ********************************************************************
*   GOVMTRANSLATOR_H
***********************************************************************
*/


// GEP 信息结构体（全局定义，供 GOVMTranslator 和 GOVMModifier 共享）
struct GEPInfo {
    GlobalVariable *GV;
    int gep_offset;  // GEP 计算出的偏移量
};

struct BlockAddressInfo {
    BlockAddress *BA;
};

struct VMPFusionSpec {
    BinaryOperator *First = nullptr;
    BinaryOperator *Second = nullptr;
    uint8_t SemanticOpcode = 0;
    unsigned FirstOpcode = 0;
    unsigned SecondOpcode = 0;
    unsigned Width = 0;
    bool FirstIsLHS = false;
    uint8_t HandlerVariant = 0;
    uint8_t OperandLayout = 0;

    ArrayRef<unsigned> fieldOrder() const {
        static const unsigned Orders[2][4] = {{0, 1, 2, 3}, {1, 2, 3, 0}};
        if (OperandLayout > 1)
            report_fatal_error("VMP: invalid fusion operand layout");
        return Orders[OperandLayout];
    }
};

static bool isVMPFusionCarryOpcode(unsigned Opcode) {
    return Opcode == Instruction::Add || Opcode == Instruction::Sub;
}

static bool isVMPFusionBinaryOpcode(unsigned Opcode) {
    switch (Opcode) {
    case Instruction::Add:
    case Instruction::Sub:
    case Instruction::Mul:
    case Instruction::And:
    case Instruction::Or:
    case Instruction::Xor:
        return true;
    default:
        return false;
    }
}

/***
 * The main class that modify the callsite of vm-function.
 */
class GOVMTranslator {

    public:
        GOVMTranslator(Function * F) {
            this->Mod = F->getParent();
            this->F = F;
            this->modDataLayout = const_cast<DataLayout *>(&this->Mod->getDataLayout());
            this->pointer_size = modDataLayout->getPointerSize();  // 动态获取指针大小
            this->has_unsupported_instruction = false;  // 初始化标志
            this->vm_function_key = deriveVMFunctionKey(*F);
            this->gv_code_seg = nullptr;
            this->gv_data_seg = nullptr;
            this->ip = nullptr;
            this->data_seg_addr = nullptr;
            this->code_seg_addr = nullptr;
            this->exception_thrown = nullptr;
            this->exception_ptr_global = nullptr;
            this->exception_selector_global = nullptr;
            this->last_br_from_bb_id = nullptr;
            this->current_bb_id = nullptr;
            this->vmp_debug_enabled_gv = nullptr;
            this->callinst_handler = nullptr;
            this->callinst_handler_conBBL = nullptr;
            this->callinst_handler_entryBB = nullptr;
            this->targetfunc_id = nullptr;
            this->callinst_handler_curr_idx = 0;
            this->init_opcode_variant();
        }

        Module * Mod;
        Function * F;
        DataLayout * modDataLayout;
        unsigned pointer_size;  // 动态获取的指针大小,支持不同架构
        bool has_unsupported_instruction;  // 标记是否遇到不支持的指令
        uint64_t vm_function_key;

        // Global variables for VM interpreter
        GlobalVariable *gv_code_seg;
        GlobalVariable *gv_data_seg;
        GlobalVariable *ip;
        GlobalVariable *data_seg_addr;
        GlobalVariable *code_seg_addr;
        GlobalVariable *exception_thrown;
        GlobalVariable *exception_ptr_global;
        GlobalVariable *exception_selector_global;
        GlobalVariable *last_br_from_bb_id;
        GlobalVariable *current_bb_id;
        GlobalVariable *vmp_debug_enabled_gv;  // Debug mode control

        // construct callinst_handler to interprete callinst 
        Function * callinst_handler;
        BasicBlock * callinst_handler_conBBL;
        BasicBlock * callinst_handler_entryBB;  // 保存entryBB用于添加if-else
        Value * targetfunc_id;
        unsigned callinst_handler_curr_idx;
        std::map<Function *, unsigned> function_id_map;

        // hex code
        std::vector<uint8_t> vm_code;

        // map
        std::map<Value *, int> value_map;
        std::map<Value *, int> alloca_area_map;
        std::map<BasicBlock *, int> basicblock_map;
        std::vector<pair<int, BasicBlock *>> br_map;
        // PHI 各 incoming 的 bb_id 字段位置 + 前驱 BB，emit 后回填其真实偏移
        // （前驱可能是尚未 emit 的回边 BB，emit 时不可知）。与 br_map 同机制。
        std::vector<pair<int, BasicBlock *>> phi_bb_map;
        std::map<CallBase *, long long> callinst_map;

        // LLVM 21: SwitchInst支持
        std::vector<std::tuple<int, BasicBlock *, int>> switch_map;  // (code_pos, target_bb, case_value)

        // collect global variable
        std::map<GlobalValue *, int> gv_value_map;

        // collect GEP results (保存 GEP 信息：全局变量和偏移量)
        std::map<int, GEPInfo> gep_info_map;  // key: data_seg 中的偏移量

        // collect BlockAddress constants used by indirectbr/callbr dispatch
        std::map<int, BlockAddressInfo> blockaddress_info_map;  // key: data_seg 中的偏移量
        std::vector<std::tuple<Instruction *, unsigned, ConstantExpr *, Instruction *>> lowered_constexprs;

        // current offset in data_seg
        int curr_data_offset = 0;

        SmallVector<VMPFusionSpec, 4> fusion_specs;


        virtual bool run ();
        virtual bool prescan_supported_ir();
        virtual bool is_supported_instruction(Instruction *ins);
        virtual void selectFusionCandidates();
        virtual void rollback_created_ir();
        virtual void handle_inst(Instruction *);
        virtual void handle_fused_binary(const VMPFusionSpec &);
        virtual void construct_gv();

        // create callinst_handler function, add instructions to callinst_handler and create ret basicblock to callinst_handler 
        virtual void setup_callinst_handler();
        virtual void handle_callinst(CallBase * inst, long long curr_func_id);
        virtual void finish_callinst_handler();

        // get a NULL value
        std::vector<uint8_t> get_null_value() {
            return std::vector<uint8_t>(2 + pointer_size);
        }

        // pack a value
        #define GET_PACK_VALUE(value) (packValue(value, &value_map))


        // construct function and global variables
        void init() {
            // construct_gv();
            setup_callinst_handler();  // 创建call_handler

            // encrypt opcode
            init_xorshift32();
        }

        Function *get_callinst_handler() {
            return this->callinst_handler;
        }
        Function *get_function() { return this->F; }

        GlobalVariable *get_gv_data_seg() { return this->gv_data_seg; }
        GlobalVariable *get_gv_code_seg() { return this->gv_code_seg; }
        GlobalVariable *get_ip() { return this->ip; }
        GlobalVariable *get_data_seg_addr() { return this->data_seg_addr; }
        GlobalVariable *get_code_seg_addr() { return this->code_seg_addr; }
        uint64_t get_vm_function_key() const { return this->vm_function_key; }
        const uint8_t *get_opcode_dispatch_map() const { return opcode_dispatch_map; }
        const bool *get_used_opcodes() const { return used_opcodes; }
        int get_data_seg_size() { return this->curr_data_offset; }
        ArrayRef<VMPFusionSpec> get_fusion_specs() const { return fusion_specs; }
        std::map<GlobalValue *, int> *get_gv_value_map() { return &gv_value_map; }
        std::map<int, GEPInfo> *get_gep_info_map() { return &gep_info_map; }
        std::map<int, BlockAddressInfo> *get_blockaddress_info_map() { return &blockaddress_info_map; }
        std::map<Value *, int> *get_value_map() { return &value_map; }

    private:
        // insert arg into res.end
        template <typename T, typename Arg>
        void vector_appender(T &res, Arg arg)
        {
            res.insert(res.end(), arg.begin(), arg.end());
        }

        // combine multiple vector, result in res
        template <typename T, typename... Args>
        void ins_to_hex(T &res, Args ... arg)
        {
            (void)std::initializer_list<int>{ (vector_appender(res, arg), 0)... };
        }


        // insert a value to value_map
        void insert_to_value_map(std::map<Value *, int> * value_map, Value * value, int offset){
            value_map->insert(pair<Value *, int>(value, offset));
        }


        void dump_vector(std::vector<uint8_t> v){
            if (isIRObfuscationDebugEnabled()) {
                for(auto i : v){
                    errs() << int(i) << " ";
                }
                errs() << "\n";
            }
        }


        // pack a int to vector<uint8_t>(4)
        std::vector<uint8_t> p32(int int32){
            std::vector<uint8_t> tmp;
            tmp.push_back(int32 & 0xFF);
            tmp.push_back((int32 >> 8) & 0xFF);
            tmp.push_back((int32 >> 16) & 0xFF);
            tmp.push_back((int32 >> 24) & 0xFF);
            return tmp;
        }

        // pack a int to vector<uint8_t>(1-8)
        std::vector<uint8_t> pack(long long int int_n, int size){

            if (size > 8){
                // long long is 64bit
                assert(0);
            }

            std::vector<uint8_t> tmp;
            while(size > 0){
                tmp.push_back((int_n) & 0xFF);
                size --;
                int_n = int_n >> 8;
            }
            return tmp;
        }

        // encrypt opcode, use xorshift
        uint64_t xorshift32_state = 0;
        uint64_t xorshift32_seed = 0;
        uint8_t opcode_encode_map[OP_TOTAL + 1] = {};
        uint8_t opcode_decode_map[OP_TOTAL + 1] = {};
        uint8_t opcode_dispatch_map[OP_TOTAL + 1] = {};
        bool used_opcodes[OP_TOTAL + 1] = {};

        /* encrypt vm_code */
        // mark seed for each basicblock
        std::vector<std::tuple<uint64_t, uint64_t, uint32_t, uint32_t>> vm_code_seed_map;

        void init_xorshift32() {
            xorshift32_seed = vm_function_key;
        }

        /* The state word must be initialized to non-zero */
        uint64_t xorshift32(uint64_t *state)
        {
            return vmpSplitmix64NextLocal(*state);
        }

        void init_opcode_variant() {
            for (unsigned i = 0; i <= OP_TOTAL; ++i) {
                opcode_encode_map[i] = 0;
                opcode_decode_map[i] = 0;
            }

            for (unsigned i = 1; i <= OP_TOTAL; ++i) {
                opcode_decode_map[i] = static_cast<uint8_t>(i);
            }

            uint64_t state = vm_function_key ^ 0x6d2b79f5aa17c3e9ULL;
            if (state == 0) {
                state = 0x9e3779b97f4a7c15ULL;
            }

            for (int i = OP_TOTAL; i > 1; --i) {
                uint64_t r = vmpSplitmix64NextLocal(state);
                int j = static_cast<int>(r % static_cast<uint64_t>(i)) + 1;
                uint8_t tmp = opcode_decode_map[i];
                opcode_decode_map[i] = opcode_decode_map[j];
                opcode_decode_map[j] = tmp;
            }

            for (unsigned ordinal = 1; ordinal <= OP_TOTAL; ++ordinal) {
                uint8_t semantic = opcode_decode_map[ordinal];
                if (semantic <= OP_TOTAL) {
                    opcode_encode_map[semantic] = static_cast<uint8_t>(ordinal);
                }
            }

            // Keep wire ordinals independent of the recoverable payload key.
            // Sattolo's cycle changes every semantic; its inverse lives in dispatch edges.
            CryptoUtils RandomEngine;
            // CryptoUtils defaults to a time-based seed on Windows.
            uint8_t OpcodeSeed[16];
            if (getRandomBytes(OpcodeSeed, sizeof(OpcodeSeed)))
                report_fatal_error("VMP: cannot obtain private opcode randomness");
            RandomEngine.prng_seed(toHex(ArrayRef<uint8_t>(OpcodeSeed)));
            for (unsigned i = OP_TOTAL; i > 1; --i) {
                unsigned j = RandomEngine.get_range(i - 1) + 1;
                std::swap(opcode_encode_map[i], opcode_encode_map[j]);
            }
            for (unsigned semantic = 1; semantic <= OP_TOTAL; ++semantic)
                opcode_dispatch_map[semantic] =
                    opcode_decode_map[opcode_encode_map[semantic]];

            if (isIRObfuscationDebugEnabled()) {
                errs() << "[VMP_VARIANT] function=" << F->getName()
                       << " key=0x" << Twine::utohexstr(vm_function_key)
                       << " semantic_to_ordinal=";
                for (unsigned semantic = 1; semantic <= OP_TOTAL; ++semantic) {
                    errs() << semantic << ":" << (unsigned)opcode_encode_map[semantic];
                    if (semantic != OP_TOTAL) {
                        errs() << ",";
                    }
                }
                errs() << "\n";
            }
        }

        void encrypt_vm_code() {
            const bool debugEnabled = isIRObfuscationDebugEnabled();
            for (auto &p : vm_code_seed_map) {
                uint64_t vm_code_seed = std::get<0>(p);
                uint64_t chain_seed = std::get<1>(p);
                uint32_t begin = std::get<2>(p);
                uint32_t end = std::get<3>(p);
                if (begin > end || end > vm_code.size()) {
                    if (debugEnabled) {
                        errs() << "[VM_ENCRYPT_WARN] invalid_range begin=" << begin
                               << " end=" << end
                               << " vm_code_size=" << vm_code.size()
                               << " seed=0x" << Twine::utohexstr(vm_code_seed) << "\n";
                    }
                    continue;
                }
                if (begin == end) {
                    if (debugEnabled) {
                        errs() << "[VM_ENCRYPT_WARN] empty_range begin=" << begin
                               << " seed=0x" << Twine::utohexstr(vm_code_seed) << "\n";
                    }
                    continue;
                }

                uint8_t first_before = vm_code[begin];
                uint32_t bb_offset = begin >= 4 ? begin - 4 : 0;
                uint8_t first_key =
                    chacha20ByteAt(vm_function_key, vm_code_seed, chain_seed,
                                   bb_offset, 0);
                if (debugEnabled && bb_offset == 0) {
                    uint32_t key_words[8];
                    uint32_t nonce_words[3];
                    uint8_t block[64];
                    deriveChaCha20Material(vm_function_key, vm_code_seed, chain_seed,
                                           bb_offset, key_words, nonce_words);
                    chacha20Block(key_words, 0, nonce_words, block);
                    errs() << "[VM_BB0_ENCRYPT] function_key=0x"
                           << Twine::utohexstr(vm_function_key)
                           << " vm_seed=0x" << Twine::utohexstr(vm_code_seed)
                           << " chain_seed=0x" << Twine::utohexstr(chain_seed)
                           << " first_plain=0x" << Twine::utohexstr(first_before)
                           << " first_key=0x" << Twine::utohexstr(first_key)
                           << " first_cipher=0x"
                           << Twine::utohexstr((uint8_t)(first_before ^ first_key))
                           << "\n";
                    errs() << "[VM_BB0_MATERIAL] key="
                           << format_hex_no_prefix(key_words[0], 8) << " "
                           << format_hex_no_prefix(key_words[1], 8) << " "
                           << format_hex_no_prefix(key_words[2], 8) << " "
                           << format_hex_no_prefix(key_words[3], 8) << " "
                           << format_hex_no_prefix(key_words[4], 8) << " "
                           << format_hex_no_prefix(key_words[5], 8) << " "
                           << format_hex_no_prefix(key_words[6], 8) << " "
                           << format_hex_no_prefix(key_words[7], 8)
                           << " nonce="
                           << format_hex_no_prefix(nonce_words[0], 8) << " "
                           << format_hex_no_prefix(nonce_words[1], 8) << " "
                           << format_hex_no_prefix(nonce_words[2], 8)
                           << " block="
                           << format_hex_no_prefix(block[0], 2) << " "
                           << format_hex_no_prefix(block[1], 2) << " "
                           << format_hex_no_prefix(block[2], 2) << " "
                           << format_hex_no_prefix(block[3], 2) << "\n";
                }
                for (uint32_t addr = begin; addr < end; addr++) {
                    vm_code[addr] ^= chacha20ByteAt(vm_function_key, vm_code_seed,
                                                    chain_seed, bb_offset,
                                                    addr - begin);
                }
                if (debugEnabled && first_key != 0 && vm_code[begin] == first_before) {
                    errs() << "[VM_ENCRYPT_WARN] unchanged_first_byte begin=" << begin
                           << " end=" << end
                           << " first=0x" << Twine::utohexstr(first_before)
                           << " key=0x" << Twine::utohexstr(first_key)
                           << " seed=0x" << Twine::utohexstr(std::get<0>(p)) << "\n";
                }
            }
        }

        // pack one byte opcode
        std::vector<uint8_t> pack_op(uint8_t op){
            if (op <= OP_TOTAL)
                used_opcodes[op] = true;
            uint8_t ordinal = op;
            if (op > 0 && op <= OP_TOTAL) {
                ordinal = opcode_encode_map[op] ? opcode_encode_map[op] : op;
            }

            uint8_t res = 0;
            std::vector<uint8_t> his;
            const int MAX_RETRIES = 1000;
            int total_retries = 0;
            
            for (int i = 0; i < ordinal; i++) {
                if (total_retries >= MAX_RETRIES) {
                    res = (uint8_t)xorshift32(&xorshift32_state);
                    break;
                }
                
                uint8_t tmp = (uint8_t)xorshift32(&xorshift32_state);
                if (find(his.begin(), his.end(), tmp) == his.end()) {
                    his.push_back(tmp);
                    res = tmp;
                }
                else {
                    i--;
                    total_retries++;
                }
            }
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[pack_op] op=" << (int)op
                       << " ordinal=" << (int)ordinal
                       << " res=" << (int)res
                       << " xorshift32_state=" << xorshift32_state << "\n";
            }
            return pack(res, 1);
        }

        // pack a Constant to a vector
        std::vector<uint8_t> pack_const_value(Value * const_value){
            std::vector<uint8_t> res;
            Type * type = const_value->getType();
            int type_size = modDataLayout->getTypeAllocSize(type);
            int64_t value = 0;
            bool handled = false;

            if (type_size > 8 &&
                (cast<Constant>(const_value)->isNullValue() ||
                 isa<UndefValue>(const_value) ||
                 isa<PoisonValue>(const_value))) {
                return std::vector<uint8_t>(type_size, 0);
            }

            if (type->isIntegerTy()){
                if (ConstantInt* CI = dyn_cast<ConstantInt>(const_value)) {
                    if (CI->getBitWidth() <= 64) {
                        // VM stores integer constants as raw low-order bytes.  Using
                        // sign-extension turns i1 true into 0xff, so `xor i1 %v, true`
                        // becomes `%v ^ 0xff` and any non-zero byte is treated as true
                        // by the branch handler.
                        value = static_cast<int64_t>(CI->getZExtValue());
                        handled = true;
                    }
                } else if (isa<UndefValue>(const_value) || isa<PoisonValue>(const_value)) {
                    value = 0;
                    handled = true;
                }
            }

            if (!handled) {
                if (ConstantFP *CFP = dyn_cast<ConstantFP>(const_value)) {
                    APInt api = CFP->getValueAPF().bitcastToAPInt();
                    value = api.getZExtValue();
                    handled = true;
                }
            }

            if (!handled && isa<ConstantPointerNull>(const_value)) {
                value = 0;
                handled = true;
            }

            if (!handled && (isa<UndefValue>(const_value) || isa<PoisonValue>(const_value))) {
                value = 0;
                handled = true;
            }

            // Handle function pointer constants (like std::endl)
            // Function pointers are stored as addresses, we pack 0 as placeholder
            // The actual address will be resolved at runtime
            if (!handled && isa<Function>(const_value)) {
                // Function pointer - pack as 0, actual address resolved at runtime
                value = 0;
                handled = true;
            }

            // Handle GlobalValue pointers (functions, global variables)
            if (!handled && isa<GlobalValue>(const_value)) {
                // Global value pointer - pack as 0, actual address resolved at runtime
                value = 0;
                handled = true;
            }

            if (!handled) {
                if (isIRObfuscationDebugEnabled()) {
                    errs() << "Unsport const value: " << *const_value << "\n";
                }
                value = 0;
            }

            res = pack(value, type_size);

            return res;
        }


        // pack type to a vector(2)
        // {size, TypeID}
        std::vector<uint8_t> type_to_hex(Type * type){
            std::vector<uint8_t> res;
            res.push_back(modDataLayout->getTypeAllocSize(type));
            res.push_back(type->getTypeID());
            return res;
        }


        // pack a value
        std::vector<uint8_t> packValue(Value * value, std::map<Value *, int> * value_map) {
            std::vector<uint8_t> res;
            std::vector<uint8_t> packed;
            std::vector<uint8_t> packType = type_to_hex(value->getType());

            if(ConstantData* CD = dyn_cast<ConstantData>(value)){
                // 对于常量值，直接打包常量值，设置 type_id = 1 表示常量
                packed = pack_const_value(value);
                packType[1] = 1;  // 标记为常量
            }
            else if(ConstantExpr* CE = dyn_cast<ConstantExpr>(value)){
                if (CE->getOpcode() == Instruction::GetElementPtr) {
                    if (GlobalVariable *GV = dyn_cast<GlobalVariable>(CE->getOperand(0))) {
                        // 将全局变量添加到 gv_value_map
                        if (gv_value_map.find(GV) == gv_value_map.end()) {
                            gv_value_map.insert({GV, curr_data_offset});
                            insert_to_value_map(value_map, GV, curr_data_offset);
                            // 地址槽大小与全局变量的值类型无关。
                            int res_size = pointer_size;
                            curr_data_offset += res_size;
                        }

                        // 计算 GEP 的偏移量
                        APInt offset(64, 0);
                        if (GEPOperator *GEP = dyn_cast<GEPOperator>(CE)) {
                            if (GEP->accumulateConstantOffset(*modDataLayout, offset)) {
                                // 成功计算偏移量
                                int gep_offset_val = offset.getSExtValue();

                                // 将 GEP 信息添加到 gep_info_map
                                int data_offset = curr_data_offset;
                                insert_to_value_map(value_map, value, curr_data_offset);
                                curr_data_offset += pointer_size;

                                GEPInfo info;
                                info.GV = GV;
                                info.gep_offset = gep_offset_val;
                                gep_info_map.insert({data_offset, info});

                                packed = pack(data_offset, pointer_size);
                            } else {
                                // 无法计算偏移量，使用全局变量的偏移量
                                packed = pack((*value_map)[GV], pointer_size);
                            }
                        } else {
                            packed = pack((*value_map)[GV], pointer_size);
                        }
                    } else {
                        packed = pack(0, pointer_size);
                    }
                } else if (CE->getOpcode() == Instruction::BitCast) {
                    return packValue(CE->getOperand(0), value_map);
                } else {
                    packed = pack(0, pointer_size);
                }
                packType[1] = 0;
            }
            else if (BlockAddress *BA = dyn_cast<BlockAddress>(value)) {
                auto existing = value_map->find(BA);
                if (existing == value_map->end()) {
                    int data_offset = curr_data_offset;
                    insert_to_value_map(value_map, BA, data_offset);
                    curr_data_offset += pointer_size;
                    blockaddress_info_map.insert({data_offset, {BA}});
                    existing = value_map->find(BA);
                }

                packed = pack(existing->second, pointer_size);
                packType[1] = 0;
            }
            else{
                // if value not in map
                if (value_map->find(value) == value_map->end()) {
                    // Variables, functions and aliases all need real address slots.
                    if (GlobalValue *gv = dyn_cast<GlobalValue>(value)) {
                        insert_to_value_map(value_map, value, curr_data_offset);
                        gv_value_map.insert({gv, curr_data_offset});
                        int res_size = pointer_size;
                        curr_data_offset += res_size;
                    }
                    else {
                        if (isIRObfuscationDebugEnabled()) {
                            errs() << "[packValue] ERROR: Value not in map and not a GlobalVariable/Function/GlobalValue!\n";
                            errs() << "[packValue] Value: " << *value << "\n";
                            errs() << "[packValue] Type: " << *value->getType() << "\n";
                        }
                        // Instead of asserting, add it to value_map
                        insert_to_value_map(value_map, value, curr_data_offset);
                        int res_size = modDataLayout->getTypeAllocSize(value->getType());
                        curr_data_offset += res_size;
                    }
                }

                packed = pack((*value_map)[value], pointer_size);
                // variable，packtype->TypeID=0
                packType[1] = 0;
            }

            res.insert(res.end(), packType.begin(), packType.end());
            res.insert(res.end(), packed.begin(), packed.end());

            return res;
        }

};




/* ********************************************************************
*   GOVMTRANSLATOR_CPP
***********************************************************************
*/

// GlobalVariable * gv_code_seg;
// GlobalVariable * gv_data_seg;
// GlobalVariable * ip;
// GlobalVariable * data_seg_addr;
// GlobalVariable * code_seg_addr;

static GlobalVariable *getOrCreateSharedGV(Module *M, Type *Ty, Constant *Init,
                                            StringRef Name);

void GOVMTranslator::construct_gv() {
    // construct code global array from vm_code
    
    // set Initializer for gv_code_seg
    ArrayRef<uint8_t> code_seg_arrayref(vm_code);
    Constant * code_seg_init = ConstantDataArray::get(Mod->getContext(), code_seg_arrayref);

    ArrayType * code_seg_type = ArrayType::get(IntegerType::get(Mod->getContext(), 8), vm_code.size());
    // ArrayType * code_seg_type = ArrayType::get(IntegerType::get(Mod->getContext(), 8), VM_CODE_SEG_SIZE);
    // global
    gv_code_seg = new GlobalVariable(
                                                    /*Module=*/*Mod,
                                                    /*Type=*/code_seg_type,
                                                    /*isConstant=*/true,
                                                    /*Linkage=*/GlobalValue::InternalLinkage,
                                                    /*Initializer=*/code_seg_init, // has initializer, specified
                                                                                    // below
                                                    /*Name=*/"gv_code_seg_"+F->getName());
    // 设置段名为 .AProtect.data
    gv_code_seg->setSection(".AProtect.data");
    if (isSegmentedDataEnabled()) {
      GlobalVariable *Ref = stageSegment(*Mod, F->getName(), 1, vm_code);
      gv_code_seg->setMetadata("ndkp.qseg", MDNode::get(Mod->getContext(), ValueAsMetadata::get(Ref)));
    }
    


    // Each invocation owns its storage. TLS only selects the active frame for
    // native call handlers; recursive calls must not overwrite caller objects.
    auto *framePtrTy = PointerType::get(Mod->getContext(), 0);
    gv_data_seg = new GlobalVariable(
        *Mod, framePtrTy, false, GlobalValue::InternalLinkage,
        ConstantPointerNull::get(framePtrTy), "gv_data_seg_" + F->getName());
    gv_data_seg->setThreadLocalMode(GlobalVariable::GeneralDynamicTLSModel);


    ip = getOrCreateSharedGV(Mod, Type::getInt32Ty(Mod->getContext()),
                             ConstantInt::get(Type::getInt32Ty(Mod->getContext()), 0),
                             "vmp_shared_ip");

    data_seg_addr = getOrCreateSharedGV(Mod, Type::getInt64Ty(Mod->getContext()),
                                        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
                                        "vmp_shared_data_seg_addr");

    code_seg_addr = getOrCreateSharedGV(Mod, Type::getInt64Ty(Mod->getContext()),
                                        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
                                        "vmp_shared_code_seg_addr");

    exception_thrown = getOrCreateSharedGV(Mod, Type::getInt8Ty(Mod->getContext()),
                                           ConstantInt::get(Type::getInt8Ty(Mod->getContext()), 0),
                                           "vmp_shared_exception_thrown");

    exception_ptr_global = getOrCreateSharedGV(Mod, PointerType::get(Mod->getContext(), 0),
                                               ConstantPointerNull::get(PointerType::get(Mod->getContext(), 0)),
                                               "vmp_shared_exception_ptr");

    exception_selector_global = getOrCreateSharedGV(Mod, Type::getInt32Ty(Mod->getContext()),
                                                    ConstantInt::get(Type::getInt32Ty(Mod->getContext()), 0),
                                                    "vmp_shared_exception_selector");

    last_br_from_bb_id = getOrCreateSharedGV(Mod, Type::getInt64Ty(Mod->getContext()),
                                             ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
                                             "vmp_shared_last_br_from_bb_id");

    current_bb_id = getOrCreateSharedGV(Mod, Type::getInt64Ty(Mod->getContext()),
                                        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
                                        "vmp_shared_current_bb_id");

    uint8_t debug_enabled = isIRObfuscationDebugEnabled() ? 1 : 0;
    vmp_debug_enabled_gv = getOrCreateSharedGV(Mod, Type::getInt8Ty(Mod->getContext()),
                                               ConstantInt::get(Type::getInt8Ty(Mod->getContext()), debug_enabled),
                                               "vmp_shared_debug_enabled");
}

void GOVMTranslator::setup_callinst_handler() {
    // collect dispatch function args type
    std::vector<Type*> FuncTy_args;
    // param: targetfunc_id_value
    FuncTy_args.push_back(Type::getInt64Ty(Mod->getContext()));

    // get dispatch function type
    FunctionType* FuncTy = FunctionType::get(
        /*Result=*/Type::getVoidTy(this->Mod->getContext()),  // returning void
        /*Params=*/FuncTy_args,
        /*isVarArg=*/false);
    // Constant *tmp = Mod->getOrInsertFunction("",FuncTy);
    Constant *tmp = Function::Create(FuncTy, llvm::GlobalValue::LinkageTypes::InternalLinkage, "vm_interpreter_callinst_dispatch_"+F->getName(), Mod);
    Function *func =  cast<Function>(tmp);
    // func->setLinkage(llvm::GlobalValue::LinkageTypes::InternalLinkage);

    // 设置段名为 .AProtect.text
    func->setSection(".AProtect.text");

    // create entry BasicBlock
    BasicBlock *entryBB = BasicBlock::Create(func->getContext(), "entryBB", func);
    IRBuilder<> IRBentryBB(entryBB);

    // Store params
    Value *target_id_value;
    for (auto arg = func->arg_begin(); arg != func->arg_end(); arg++) {
        Value *tmparg = &*arg;
        if (arg == func->arg_begin()) {
            // targetfunc_id_value
            Value *paramPtr = IRBentryBB.CreateAlloca(Type::getInt64Ty(Mod->getContext()));
            IRBentryBB.CreateStore(tmparg, paramPtr);
            target_id_value = IRBentryBB.CreateLoad(Type::getInt64Ty(Mod->getContext()), paramPtr);
        } 
    }

    // 不在这里创建返回指令，会在handle_callinst中添加条件跳转
    // 最后一个基本块会在finish_callinst_handler中添加返回指令

    this->callinst_handler_curr_idx = 0;

    this->callinst_handler = func;
    BasicBlock *defaultBB = BasicBlock::Create(func->getContext(), "unknownCall", func);
    IRBentryBB.CreateSwitch(target_id_value, defaultBB);
    this->callinst_handler_conBBL = defaultBB;

    this->targetfunc_id = target_id_value;
    
    this->callinst_handler_entryBB = entryBB;
}

void GOVMTranslator::finish_callinst_handler() {
    // 为最后一个基本块添加返回指令
    IRBuilder<> IRB(this->callinst_handler_conBBL);
    IRB.CreateRetVoid();
}

void GOVMTranslator::handle_callinst(CallBase *inst, long long curr_func_id) {

    // Check if this is an InvokeInst
    // 完整支持异常处理
    bool isInvoke = isa<InvokeInst>(inst);
    Function *debugCallee = inst->getCalledFunction();

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[CALL_MAP] funcid=" << curr_func_id
               << " invoke=" << (isInvoke ? 1 : 0)
               << " indirect=" << (inst->isIndirectCall() ? 1 : 0);
        if (debugCallee) {
            errs() << " callee=" << debugCallee->getName();
        } else {
            errs() << " callee=<indirect>";
        }
        errs() << " ret_type=" << *inst->getType() << "\n";

        errs() << "[handle_callinst] Processing callinst #" << curr_func_id << "\n";
        if (isInvoke) {
            errs() << "[handle_callinst]   This is an InvokeInst (exception handling enabled)\n";
        }
        Function *callee = inst->getCalledFunction();
        if (callee) {
            errs() << "[handle_callinst]   Callee: " << callee->getName() << "\n";
        } else {
            errs() << "[handle_callinst]   Indirect call\n";
        }
    }
    
    if (!this->callinst_handler_conBBL) {
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[handle_callinst] ERROR: callinst_handler_conBBL is null!\n";
        }
        return;
    }
    
    // Decode arguments only for the selected call site, never for other frames.
    BasicBlock *callFunction = BasicBlock::Create(Mod->getContext(), "callFunction_" + to_string(this->callinst_handler_curr_idx), this->callinst_handler);
    IRBuilder<> IRBcon(callFunction);
    Value *dataFrame = IRBcon.CreateLoad(gv_data_seg->getValueType(),
                                        gv_data_seg, "vm_caller_frame");
    Function *directCallee = inst->isIndirectCall() ? nullptr : inst->getCalledFunction();
    std::string tracedCallName;
    if (directCallee && directCallee->hasName()) {
        StringRef calleeName = directCallee->getName();
        if (calleeName == "_Z8httppostRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_S7_") {
            tracedCallName = "httppost";
        } else if (calleeName == "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2B8ne210000ILi0EEEPKc") {
            tracedCallName = "string_ctor_cstr";
        } else if (calleeName == "_Z33b263fe5d59982e095638f763b0155ae8eRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_") {
            tracedCallName = "b263";
        } else if (calleeName == "_Z33h3489af11618a58be3cd5128cf0e932d0RKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_") {
            tracedCallName = "h3489";
        } else if (calleeName == "_Z33uaf2c82b988c77fae683d2c5c8331faeeRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE") {
            tracedCallName = "uaf2";
        } else if (calleeName == "_Z33rf89634bf35a0f3833c8c765bfa7a6e2eRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE") {
            tracedCallName = "rf";
        }
    }
    auto isAggregateLikeAddress = [&](Type *T) -> bool {
        if (!T) return false;
        if (T->isAggregateType()) return true;
        return T->isSized() && modDataLayout->getTypeAllocSize(T) > pointer_size;
    };
    auto shouldPassPointerArgByAddress = [&](Value *V) -> bool {
        if (!V) return false;
        V = V->stripPointerCasts();

        if (AllocaInst *AI = dyn_cast<AllocaInst>(V)) {
            return isAggregateLikeAddress(AI->getAllocatedType());
        }

        if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(V)) {
            Value *base = GEP->getPointerOperand()->stripPointerCasts();
            if (AllocaInst *AI = dyn_cast<AllocaInst>(base)) {
                return isAggregateLikeAddress(AI->getAllocatedType());
            }
            if (GlobalVariable *GV = dyn_cast<GlobalVariable>(base)) {
                return isAggregateLikeAddress(GV->getValueType());
            }
        }

        if (GlobalVariable *GV = dyn_cast<GlobalVariable>(V)) {
            return isAggregateLikeAddress(GV->getValueType());
        }

        return false;
    };
    auto resolveAllocaAreaOffset = [&](Value *V) -> int {
        if (!V) return -1;
        V = V->stripPointerCasts();

        if (AllocaInst *AI = dyn_cast<AllocaInst>(V)) {
            auto it = alloca_area_map.find(AI);
            if (it != alloca_area_map.end()) {
                return it->second;
            }
        }

        if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(V)) {
            Value *base = GEP->getPointerOperand()->stripPointerCasts();
            if (AllocaInst *AI = dyn_cast<AllocaInst>(base)) {
                auto it = alloca_area_map.find(AI);
                if (it != alloca_area_map.end()) {
                    APInt gepOffset(64, 0);
                    if (GEP->accumulateConstantOffset(*modDataLayout, gepOffset)) {
                        return it->second + static_cast<int>(gepOffset.getSExtValue());
                    }
                    return it->second;
                }
            }
        }

        return -1;
    };

    // firstly,  we need to unpack function args
    // errs() << "[handle_callinst] Unpacking args, arg_size=" << inst->arg_size() << "\n";
    std::vector<Value *> target_func_args;
    
    for (unsigned idx = 0; idx < inst->arg_size(); idx++){
        // errs() << "[handle_callinst] Processing arg " << idx << "\n";
        Value * currarg = inst->getArgOperand(idx);

        // if value is a constant, use it directly
        if(isa<Constant>(currarg)){
            // Handle ConstantExpr GEP (like stdout)
            if (ConstantExpr *CE = dyn_cast<ConstantExpr>(currarg)) {
                if (CE->getOpcode() == Instruction::GetElementPtr) {
                    target_func_args.push_back(currarg);
                    if (isIRObfuscationDebugEnabled()) {
                        errs() << "[handle_callinst][" << tracedCallName << "] const-gep-direct arg " << idx
                               << " value=" << *currarg << "\n";
                        errs() << "[handle_callinst] Arg " << idx << " is ConstantExpr GEP, passing directly\n";
                    }
                    continue;
                } else if (CE->getOpcode() == Instruction::BitCast) {
                    // For BitCast, get the underlying value
                    Value *underlyingValue = CE->getOperand(0);
                    if (isa<Function>(underlyingValue) || isa<GlobalValue>(underlyingValue)) {
                        // It's a function pointer or global value being bitcast
                        // Use the BitCast result directly - LLVM will handle the address
                        target_func_args.push_back(currarg);
                        if (isIRObfuscationDebugEnabled()) {
                            errs() << "[handle_callinst][" << tracedCallName << "] const-bitcast arg " << idx
                                   << " value=" << *currarg << "\n";
                        }
                        continue;
                    }
                }
            }
            // Handle Function* directly (like std::endl)
            if (isa<Function>(currarg)) {
                // It's a direct function pointer (like std::endl)
                target_func_args.push_back(currarg);
                if (isIRObfuscationDebugEnabled()) {
                    errs() << "[handle_callinst][" << tracedCallName << "] function arg " << idx
                           << " value=" << *currarg << "\n";
                }
                continue;
            }
            if (GlobalVariable *GV = dyn_cast<GlobalVariable>(currarg)) {
                if (GV->getValueType()->isArrayTy()) {
                    Constant *Zero32 = ConstantInt::get(Type::getInt32Ty(Mod->getContext()), 0);
                    SmallVector<Constant *, 2> DecayIndices = {Zero32, Zero32};
                    Constant *DecayPtr = ConstantExpr::getGetElementPtr(
                        GV->getValueType(), GV, DecayIndices);
                    target_func_args.push_back(DecayPtr);
                    if (isIRObfuscationDebugEnabled()) {
                        errs() << "[handle_callinst][" << tracedCallName << "] global-array arg " << idx
                               << " decayed_from=" << *currarg << "\n";
                    }
                    continue;
                }
            }
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[handle_callinst][" << tracedCallName << "] const arg " << idx
                       << " value=" << *currarg << "\n";
            }
            target_func_args.push_back(currarg);
            continue;
        }

        if (value_map.find(currarg) == value_map.end()) {
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[handle_callinst][" << tracedCallName << "] arg " << idx
                       << " missing in value_map: " << *currarg << "\n";
            }
            // 检查是否是 GetElementPtrInst
            if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(currarg)) {
                // GetElementPtrInst：检查其操作数是否是全局变量
                Value *ptrOperand = GEP->getPointerOperand();
                if (GlobalVariable *GV = dyn_cast<GlobalVariable>(ptrOperand)) {
                    // 全局变量的 GEP：从 gv_value_map 中查找偏移量
                    if (gv_value_map.find(GV) != gv_value_map.end()) {
                        unsigned curroffset = gv_value_map[GV];
                        Value * offset_value = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), curroffset);
                        Value * gepinst = IRBcon.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, offset_value);
                        Value * ptr_addr = IRBcon.CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));
                        Value * actual_ptr = IRBcon.CreateLoad(PointerType::get(Mod->getContext(), 0), ptr_addr);
                        target_func_args.push_back(actual_ptr);
                        if (isIRObfuscationDebugEnabled()) {
                            errs() << "[handle_callinst] Arg " << idx << " is GetElementPtrInst of GlobalVariable, loading from data_seg[" << curroffset << "]\n";
                        }
                        continue;
                    }
                }
            }
            // 检查是否是全局变量
            if (GlobalVariable *GV = dyn_cast<GlobalVariable>(currarg)) {
                // 全局变量：从 gv_value_map 中查找偏移量
                if (gv_value_map.find(GV) != gv_value_map.end()) {
                    unsigned curroffset = gv_value_map[GV];
                    Value * offset_value = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), curroffset);
                    Value * gepinst = IRBcon.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, offset_value);
                    Value * ptr_addr = IRBcon.CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));
                    Value * actual_ptr = IRBcon.CreateLoad(PointerType::get(Mod->getContext(), 0), ptr_addr);
                    target_func_args.push_back(actual_ptr);
                    if (isIRObfuscationDebugEnabled()) {
                        errs() << "[handle_callinst] Arg " << idx << " is GlobalVariable, loading from data_seg[" << curroffset << "]\n";
                    }
                    continue;
                }
            }
            // errs() << "[VMP] ERROR: arg not found in value_map for call: " << *inst << "\n";
            target_func_args.push_back(UndefValue::get(currarg->getType()));
            continue;
        }
        // errs() << "[handle_callinst] Arg " << idx << " found in value_map\n";
        unsigned curroffset = value_map[currarg];
        // construct load
        Value * offset_value = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), curroffset);
        Value * gepinst = IRBcon.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, offset_value);

        // LLVM 中的引用参数最终也表现为指针实参，而 data_seg 为指针 SSA 值保存的是
        // “指针值本身”，不是对象内容。这里统一从 data_seg 槽位中取出实际指针，
        // 避免把槽位地址误当成聚合对象地址传给被调函数。
        if (currarg->getType()->isPointerTy()) {
            // 查找这个参数在 value_map 中对应的原始值
            // 通过遍历 value_map 找到对应的值
            Value *originalValue = nullptr;
            for (auto &pair : value_map) {
                if (pair.second == (int)curroffset) {
                    originalValue = pair.first;
                    break;
                }
            }

            bool aggregateLikePointer =
                shouldPassPointerArgByAddress(currarg) ||
                shouldPassPointerArgByAddress(originalValue);
            int aggregateAreaOffset = aggregateLikePointer ? resolveAllocaAreaOffset(currarg) : -1;
            if (aggregateAreaOffset < 0 && aggregateLikePointer) {
                aggregateAreaOffset = resolveAllocaAreaOffset(originalValue);
            }

            if (isIRObfuscationDebugEnabled()) {
                errs() << "[handle_callinst][" << tracedCallName << "] arg " << idx
                       << " offset=" << curroffset
                       << " currarg=" << *currarg;
                if (originalValue) {
                    errs() << " original=" << *originalValue;
                } else {
                    errs() << " original=<null>";
                }
                errs() << " aggregate_like=" << (aggregateLikePointer ? 1 : 0);
                if (aggregateAreaOffset >= 0) {
                    errs() << " aggregate_area_offset=" << aggregateAreaOffset;
                }
                errs() << "\n";
            }

            if (aggregateAreaOffset >= 0) {
                Value *areaOffsetValue = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), aggregateAreaOffset);
                Value *areaGep = IRBcon.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, areaOffsetValue);
                Value *direct_obj_addr = IRBcon.CreatePointerCast(areaGep, PointerType::get(Mod->getContext(), 0));
                target_func_args.push_back(direct_obj_addr);
            } else {
                Value * ptr_addr = IRBcon.CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));
                Value * actual_ptr = IRBcon.CreateLoad(PointerType::get(Mod->getContext(), 0), ptr_addr);
                target_func_args.push_back(actual_ptr);
            }

            // #region debug-point callinst-pointer-arg
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[handle_callinst] Saving pointer arg " << idx
                       << " from data_seg[" << curroffset << "]"
                       << " arg_type=" << *currarg->getType();
                if (aggregateLikePointer) {
                    errs() << " aggregate_like=1";
                }
                if (originalValue) {
                    errs() << " original_type=" << *originalValue->getType();
                }
                errs() << "\n";
            }
            // #endregion
        } else {
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[handle_callinst][" << tracedCallName << "] non-pointer arg " << idx
                       << " offset=" << curroffset
                       << " currarg=" << *currarg << "\n";
            }
            // 非指针类型，从data_seg加载值
            Value * ptr = IRBcon.CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));
            Value * arg = IRBcon.CreateLoad(currarg->getType(), ptr);
            target_func_args.push_back(arg);

            if (isIRObfuscationDebugEnabled()) {
                errs() << "[handle_callinst] Saving arg " << idx << " from data_seg[" << curroffset << "]\n";
            }
        }
    }


    // errs() << "[handle_callinst] Args done, creating callFunction BB\n";
    // secondly, we create a new basic block to construct callinst
    IRBuilder<> IRBcallFunction(callFunction);
    
    // DEBUG: 添加调试输出
    if (isIRObfuscationDebugEnabled()) {
        errs() << "[handle_callinst] Created callFunction BB: " << callFunction->getName() << "\n";
        errs() << "[handle_callinst] callFunction parent: " << callFunction->getParent()->getName() << "\n";
        errs() << "[handle_callinst] IRBcallFunction.GetInsertBlock(): " << IRBcallFunction.GetInsertBlock()->getName() << "\n";
        errs() << "[handle_callinst] IRBcallFunction.GetInsertPoint(): ";
        if (IRBcallFunction.GetInsertPoint() == callFunction->end()) {
            errs() << "end() of BB\n";
        } else {
            errs() << &*IRBcallFunction.GetInsertPoint() << "\n";
        }
    }

    Function *printf_func = Mod->getFunction("printf");
    if (!printf_func) {
        FunctionType *printf_type = FunctionType::get(
            Type::getInt32Ty(Mod->getContext()),
            {PointerType::get(Mod->getContext(), 0)},
            true);
        printf_func = Function::Create(printf_type, Function::ExternalLinkage, "printf", Mod);
    }
    
    Value *resultValue = nullptr;
    bool isInvokeCall = isa<InvokeInst>(inst);
    IRBuilder<> *resultBuilder = &IRBcallFunction;
    std::unique_ptr<IRBuilder<>> invokeNormalBuilder;

    auto clearExceptionState = [&](IRBuilder<> &B) {
        B.CreateStore(ConstantInt::get(Type::getInt8Ty(Mod->getContext()), 0), exception_thrown);
        B.CreateStore(ConstantPointerNull::get(PointerType::get(Mod->getContext(), 0)), exception_ptr_global);
        B.CreateStore(ConstantInt::get(Type::getInt32Ty(Mod->getContext()), 0), exception_selector_global);
    };

    auto copyOriginalCallABI = [&](CallBase *newCall) {
        if (!newCall) {
            return;
        }
        newCall->setCallingConv(inst->getCallingConv());
        newCall->setAttributes(inst->getAttributes());
        newCall->setDebugLoc(inst->getDebugLoc());
        if (auto *newCI = dyn_cast<CallInst>(newCall)) {
            if (auto *oldCI = dyn_cast<CallInst>(inst)) {
                newCI->setTailCallKind(oldCI->getTailCallKind());
            }
        }
    };

    auto emitCallLike = [&](FunctionType *funcType, Value *calleeValue) -> Value * {
        if (!isInvokeCall) {
            CallInst *newCall = IRBcallFunction.CreateCall(funcType, calleeValue, ArrayRef<Value *>(target_func_args));
            copyOriginalCallABI(newCall);
            return newCall;
        }

        InvokeInst *originalInvoke = cast<InvokeInst>(inst);
        if (!this->callinst_handler->hasPersonalityFn() && F->hasPersonalityFn()) {
            this->callinst_handler->setPersonalityFn(cast<Constant>(F->getPersonalityFn()));
        }

        BasicBlock *normalBB = BasicBlock::Create(
            Mod->getContext(),
            "invokeNormal_" + to_string(this->callinst_handler_curr_idx),
            this->callinst_handler);
        BasicBlock *unwindBB = BasicBlock::Create(
            Mod->getContext(),
            "invokeUnwind_" + to_string(this->callinst_handler_curr_idx),
            this->callinst_handler);

        InvokeInst *newInvoke = IRBcallFunction.CreateInvoke(
            funcType,
            calleeValue,
            normalBB,
            unwindBB,
            ArrayRef<Value *>(target_func_args));
        copyOriginalCallABI(newInvoke);

        invokeNormalBuilder = std::make_unique<IRBuilder<>>(normalBB);
        resultBuilder = invokeNormalBuilder.get();
        clearExceptionState(*resultBuilder);

        IRBuilder<> IRBunwind(unwindBB);
        LandingPadInst *sourceLandingPad = nullptr;
        for (Instruction &UI : *originalInvoke->getUnwindDest()) {
            if (auto *LP = dyn_cast<LandingPadInst>(&UI)) {
                sourceLandingPad = LP;
                break;
            }
        }

        StructType *landingPadTy = StructType::get(
            PointerType::get(Mod->getContext(), 0),
            Type::getInt32Ty(Mod->getContext()));
        unsigned clauseCount = sourceLandingPad ? sourceLandingPad->getNumClauses() : 0;
        LandingPadInst *newLandingPad = IRBunwind.CreateLandingPad(landingPadTy, clauseCount);
        if (sourceLandingPad) {
            newLandingPad->setCleanup(sourceLandingPad->isCleanup());
            for (unsigned i = 0; i < sourceLandingPad->getNumClauses(); ++i) {
                newLandingPad->addClause(sourceLandingPad->getClause(i));
            }
        } else {
            newLandingPad->setCleanup(true);
        }

        Value *excObj = IRBunwind.CreateExtractValue(newLandingPad, 0);
        Value *excSel = IRBunwind.CreateExtractValue(newLandingPad, 1);

        IRBunwind.CreateStore(ConstantInt::get(Type::getInt8Ty(Mod->getContext()), 1), exception_thrown);
        IRBunwind.CreateStore(excObj, exception_ptr_global);
        IRBunwind.CreateStore(excSel, exception_selector_global);
        IRBunwind.CreateRetVoid();
        return newInvoke;
    };

    // errs() << "[handle_callinst] isIndirectCall=" << inst->isIndirectCall() << "\n";
    
    bool treatAsIndirect = inst->isIndirectCall();
    Function *callee = nullptr;
    Value *calledValue = nullptr;
    
    if (!inst->isIndirectCall()) {
        // errs() << "[handle_callinst] Direct call\n";
        callee = inst->getCalledFunction();
        
        if (!callee) {
            // errs() << "[handle_callinst] WARNING: callee is null for direct call, treating as indirect: " << *inst << "\n";
            treatAsIndirect = true;
            calledValue = inst->getCalledOperand();
        } else {
            // errs() << "[handle_callinst] Callee: " << callee->getName() << "\n";
            // Force disable inlining for the callee if -irobf-vmp-noinline is enabled
            if (isForceNoInlineEnabled() && callee->hasName()) {
                callee->addFnAttr(Attribute::NoInline);
                if (isIRObfuscationDebugEnabled()) {
                    errs() << "[handle_callinst] Added NoInline attribute to: " << callee->getName() << "\n";
                }
            }
        }
    }

    if (!treatAsIndirect && callee) {
        // 对于普通函数调用，需要判断是标准库函数还是用户函数
        // GOVMModifier会将原函数重命名为"原函数名_original"并创建wrapper
        
        // 只把真正的外部/运行库调用当成“当前 VM 内存写入”的调用。
        // 之前使用 substring 匹配会把用户函数 `power` 错误识别成 `pow`。
        bool is_stdlib = callee->isDeclaration() || callee->isIntrinsic();
        if (callee->hasName()) {
            std::string calleeName = callee->getName().str();
            if (isKnownStdlibLikeFunctionName(calleeName)) {
                is_stdlib = true;
            }
        }

            if (is_stdlib) {
                // 标准库函数，直接调用；对 InvokeInst 需要保留 unwind 语义
                if (isIRObfuscationDebugEnabled() &&
                    tracedCallName == "string_ctor_cstr" && target_func_args.size() >= 2) {
                    Value *objPtr = IRBcallFunction.CreatePointerCast(target_func_args[0], PointerType::get(Mod->getContext(), 0));
                    Value *cstrPtr = IRBcallFunction.CreatePointerCast(target_func_args[1], PointerType::get(Mod->getContext(), 0));
                    Value *firstChar = IRBcallFunction.CreateLoad(Type::getInt8Ty(Mod->getContext()), cstrPtr);
                    Value *firstCharInt = IRBcallFunction.CreateSExt(firstChar, Type::getInt32Ty(Mod->getContext()));
                    Value *preFmt = IRBcallFunction.CreateGlobalString("[VMP_CTOR_PRE] this=%p cstr=%p first=%d\n");
                    IRBcallFunction.CreateCall(printf_func, {preFmt, objPtr, cstrPtr, firstCharInt});
                }
                resultValue = emitCallLike(callee->getFunctionType(), callee);
                if (isIRObfuscationDebugEnabled() &&
                    tracedCallName == "string_ctor_cstr" && target_func_args.size() >= 1) {
                    Value *objPtr = resultBuilder->CreatePointerCast(target_func_args[0], PointerType::get(Mod->getContext(), 0));
                    Value *word0 = resultBuilder->CreateLoad(Type::getInt64Ty(Mod->getContext()), objPtr);
                    Value *objPtr8 = resultBuilder->CreateConstGEP1_64(Type::getInt8Ty(Mod->getContext()), objPtr, 8);
                    Value *word1 = resultBuilder->CreateLoad(Type::getInt64Ty(Mod->getContext()), objPtr8);
                    Value *objPtr16 = resultBuilder->CreateConstGEP1_64(Type::getInt8Ty(Mod->getContext()), objPtr, 16);
                    Value *word2 = resultBuilder->CreateLoad(Type::getInt64Ty(Mod->getContext()), objPtr16);
                    Value *postFmt = resultBuilder->CreateGlobalString("[VMP_CTOR_POST] this=%p w0=%llx w1=%llx w2=%llx\n");
                    resultBuilder->CreateCall(printf_func, {postFmt, objPtr, word0, word1, word2});
                }
            } else {
                // 用户函数，调用wrapper函数（原函数名）
                // wrapper函数会设置VM环境并调用vm_interpreter
                resultValue = emitCallLike(callee->getFunctionType(), callee);
            }
    }
    else {
        // indirect call (or direct call with null callee treated as indirect)
        if (!calledValue) {
            calledValue = inst->getCalledOperand();
        }
        if (value_map.find(calledValue) == value_map.end()) {
            // errs() << "[VMP] WARNING: called_value not found in value_map for indirect call: " << *inst << "\n";
            // fallback: use a direct call approach by calling the function directly
            FunctionType *funcType = inst->getFunctionType();
            Value *funcPtr = IRBcallFunction.CreatePointerCast(calledValue, PointerType::get(Mod->getContext(), 0));
            resultValue = emitCallLike(funcType, funcPtr);
        } else {
            unsigned called_value_offset = value_map[calledValue];

            // load value from gv_data_seg
            Value * offset_value = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), called_value_offset);
            Value * gepinst = IRBcallFunction.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, offset_value);

            // convert gep from i8* to value->getType() *
            Value * ptr = IRBcallFunction.CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));
            
            // load from gv_data_seg
            Value * value = IRBcallFunction.CreateLoad(calledValue->getType(), ptr);


            // indirect call - need to cast the function pointer
            FunctionType *funcType = inst->getFunctionType();
            Value *funcPtr = IRBcallFunction.CreatePointerCast(value, PointerType::get(Mod->getContext(), 0));
            resultValue = emitCallLike(funcType, funcPtr);
        }
    }

    // Pointer and sret writes already target live caller storage. Only the
    // register return value needs a slot; never restore an old byte snapshot.
    Value *saved_result = inst->getType()->isVoidTy() ? nullptr : resultValue;
    if (saved_result != nullptr) {
        if (value_map.find(inst) == value_map.end()) {
            // errs() << "[VMP] ERROR: call result not found in value_map: " << *inst << "\n";
        } else {
            unsigned result_value_offset = value_map[inst];

            // DEBUG: 添加调试输出
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[handle_callinst] Storing result to data_seg[" << result_value_offset << "]\n";
            }

            // 存储到 data_seg[result_offset]
            Value * offset_value = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), result_value_offset);
            Value * gepinst = resultBuilder->CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, offset_value);
            Value * ptr = resultBuilder->CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));
            resultBuilder->CreateStore(saved_result, ptr);
        }
    }
    
    // Create Return
    resultBuilder->CreateRetVoid();
    

    auto *dispatch = cast<SwitchInst>(this->callinst_handler_entryBB->getTerminator());
    dispatch->addCase(ConstantInt::get(Type::getInt64Ty(Mod->getContext()), curr_func_id), callFunction);

}


// VM 字节码只建模标量整型/指针；含向量(定长或 scalable)或 token 类型的结果/操作数
// 的指令无法序列化——放行会让 handle_inst 在打包阶段崩溃。故在 eligibility 阶段按
// 类型拦截：-O2 自动向量化产生的 <N x T> 二元运算 / insertelement / shufflevector /
// extractelement / llvm.vector.reduce.* 均由此被拒 → 函数 fail-safe 跳过、保持原样。
static bool vmpTypeIsUnsupported(Type *Ty) {
    if (!Ty)
        return false;
    if (Ty->isVectorTy() || Ty->isTokenTy())  // isVectorTy 涵盖 Fixed 与 Scalable
        return true;
    if (isVMProtectStrictEnabled()) {
        if (auto *Integer = dyn_cast<IntegerType>(Ty)) {
            unsigned Bits = Integer->getBitWidth();
            if (Bits != 1 && Bits != 8 && Bits != 16 && Bits != 32 && Bits != 64)
                return true;
        }
        if (Ty->isFloatingPointTy() && !Ty->isFloatTy() && !Ty->isDoubleTy())
            return true;
    }
    return false;
}

bool GOVMTranslator::is_supported_instruction(Instruction *ins) {
    // 类型闸门（先于 opcode 判定）：结果或任一操作数为向量/token → 不支持。
    if (vmpTypeIsUnsupported(ins->getType()))
        return false;
    for (unsigned i = 0; i < ins->getNumOperands(); ++i) {
        Value *Op = ins->getOperand(i);
        if (Op && vmpTypeIsUnsupported(Op->getType()))
            return false;
    }

    if (CallBase *CB = dyn_cast<CallBase>(ins)) {
        if (Function *Callee = CB->getCalledFunction()) {
            if (Callee->isIntrinsic()) {
                Intrinsic::ID IID = Callee->getIntrinsicID();
                if (IID == Intrinsic::lifetime_start ||
                    IID == Intrinsic::lifetime_end ||
                    IID == Intrinsic::dbg_declare ||
                    IID == Intrinsic::dbg_value ||
                    IID == Intrinsic::dbg_assign) {
                    return true;
                }
            }
        }
    }

    if (UnaryOperator *UO = dyn_cast<UnaryOperator>(ins)) {
        return UO->getOpcode() == Instruction::FNeg;
    }

    return isa<AllocaInst>(ins) || isa<LoadInst>(ins) || isa<StoreInst>(ins) ||
           ins->isBinaryOp() || isa<CmpInst>(ins) || isa<GetElementPtrInst>(ins) ||
           isa<CastInst>(ins) || isa<BranchInst>(ins) || isa<ReturnInst>(ins) ||
           isa<InvokeInst>(ins) || isa<CallBase>(ins) || isa<PHINode>(ins) ||
           isa<SelectInst>(ins) || isa<SwitchInst>(ins) || isa<ExtractValueInst>(ins) ||
           isa<UnreachableInst>(ins) || isa<LandingPadInst>(ins) || isa<ResumeInst>(ins) ||
           isa<InsertValueInst>(ins) || isa<IndirectBrInst>(ins) ||
           isa<ExtractElementInst>(ins) || isa<InsertElementInst>(ins) ||
           isa<ShuffleVectorInst>(ins) || isa<FreezeInst>(ins) ||
           isa<CatchSwitchInst>(ins) || isa<CatchReturnInst>(ins) ||
           isa<CleanupReturnInst>(ins) || isa<CallBrInst>(ins) || isa<FenceInst>(ins) ||
           isa<AtomicCmpXchgInst>(ins) || isa<AtomicRMWInst>(ins) || isa<VAArgInst>(ins);
}

bool GOVMTranslator::prescan_supported_ir() {
    const int MAX_BASIC_BLOCKS = 10000;
    const int MAX_INSTRUCTIONS = 100000;
    int bb_count = 0;
    int total_instructions = 0;

    // 切片期不虚拟化带异常处理的函数：EH 虚拟化路径（Itanium invoke/landingpad/
    // resume + personality）尚未做设备语义验证，保守拒绝、函数保持原样（fail-safe）。
    // hasPersonalityFn 覆盖 Android(Itanium) 上几乎所有 EH 函数；下方指令级检查兜底。
    if (F->hasPersonalityFn()) {
        errs() << "[VMP Warning] Function '" << F->getName()
               << "' has a personality function (exception handling); skipping VMP.\n";
        return false;
    }

    auto rejectMemoryIR = [&](Instruction &I, StringRef Reason) {
        errs() << "[VMP Warning] Function '" << F->getName() << "': " << Reason << "\n";
        errs() << "[VMP Warning]   " << I << "\n";
        errs() << "[VMP Warning] Skipping VMP protection for this function.\n";
    };
    // shortcut: cap the conservative frame bound at 1 MiB until the encoder
    // uses checked offsets; this also leaves ample headroom for its int cursor.
    constexpr uint64_t MaxFrameSize = 1ULL << 20;
    uint64_t allocaCursor = 0;
    auto addFrameSize = [&](Type *Ty) {
        if (!Ty->isSized())
            return false;
        TypeSize Size = modDataLayout->getTypeAllocSize(Ty);
        if (Size.isScalable() || Size.getFixedValue() >
                                     MaxFrameSize - allocaCursor)
            return false;
        allocaCursor += Size.getFixedValue();
        return true;
    };
    if (!F->getReturnType()->isVoidTy() && !addFrameSize(F->getReturnType())) {
        errs() << "[VMP Warning] Function '" << F->getName()
               << "': return slot exceeds the conservative VM frame limit (1 MiB); skipping VMP.\n";
        return false;
    }
    for (Argument &Arg : F->args()) {
        if (!addFrameSize(Arg.getType())) {
            errs() << "[VMP Warning] Function '" << F->getName()
                   << "': argument slots exceed the conservative VM frame limit (1 MiB); skipping VMP.\n";
            return false;
        }
    }
    allocaCursor = std::max<uint64_t>(allocaCursor, 16);
    if (allocaCursor > static_cast<uint64_t>(std::numeric_limits<int>::max()) - (pointer_size - 1)) {
        errs() << "[VMP Warning] Function '" << F->getName()
               << "': initial VM frame alignment overflows the VM frame offset range; skipping VMP.\n";
        return false;
    }
    allocaCursor = (allocaCursor + pointer_size - 1) / pointer_size * pointer_size;
    bool allocaOffsetKnown = true;
    uint64_t frameUpperBound = allocaCursor;
    auto addFrameBound = [&](uint64_t Size) {
        if (Size > MaxFrameSize - frameUpperBound)
            return false;
        frameUpperBound += Size;
        return true;
    };
    auto addTypeBound = [&](Type *Ty) {
        if (!Ty->isSized())
            return false;
        TypeSize Size = modDataLayout->getTypeAllocSize(Ty);
        return !Size.isScalable() && addFrameBound(Size.getFixedValue());
    };

    for (BasicBlock &BB : *F) {
        if (bb_count >= MAX_BASIC_BLOCKS) {
            errs() << "[VMP Warning] Function '" << F->getName()
                   << "' exceeds VMP basic block limit.\n";
            return false;
        }
        bb_count++;

        for (Instruction &I : BB) {
            if (total_instructions >= MAX_INSTRUCTIONS) {
                errs() << "[VMP Warning] Function '" << F->getName()
                       << "' exceeds VMP instruction limit.\n";
                return false;
            }
            total_instructions++;

            // Keep the upper bound separate from the exact alloca-prefix cursor.
            if (!I.getType()->isVoidTy() && !addTypeBound(I.getType())) {
                rejectMemoryIR(I, "instruction result exceeds the conservative VM frame limit (1 MiB)");
                return false;
            }
            SmallVector<Value *, 16> PendingOperands;
            for (Value *Operand : I.operands())
                PendingOperands.push_back(Operand);
            while (!PendingOperands.empty()) {
                Value *Operand = PendingOperands.pop_back_val();
                if (Operand->getType()->isSized() && !addTypeBound(Operand->getType())) {
                    rejectMemoryIR(I, "operand slots exceed the conservative VM frame limit (1 MiB)");
                    return false;
                }
                // Covers lazy globals/GEPs, call-address and PHI-forward slots,
                // including operands of directly lowered constant expressions.
                if (!addFrameBound(4 * pointer_size)) {
                    rejectMemoryIR(I, "potential auxiliary slots exceed the conservative VM frame limit (1 MiB)");
                    return false;
                }
                if (auto *CE = dyn_cast<ConstantExpr>(Operand))
                    for (Value *Nested : CE->operands())
                        PendingOperands.push_back(Nested);
            }

            if (auto *AI = dyn_cast<AllocaInst>(&I)) {
                auto *Count = dyn_cast<ConstantInt>(AI->getArraySize());
                if (!Count || !Count->isOne()) {
                    rejectMemoryIR(I, "alloca requires a constant allocation count of exactly one");
                    return false;
                }
                if (AI->getParent() != &F->getEntryBlock()) {
                    rejectMemoryIR(I, "alloca outside the entry block may execute repeatedly");
                    return false;
                }
                if (AI->getAddressSpace() != 0) {
                    rejectMemoryIR(I, "alloca in a nonzero address space is unsupported by the VM frame");
                    return false;
                }
                if (AI->isUsedWithInAlloca() || AI->isSwiftError()) {
                    rejectMemoryIR(I, "inalloca and swifterror allocation semantics are unsupported by the VM frame");
                    return false;
                }
                if (!allocaOffsetKnown) {
                    rejectMemoryIR(I, "cannot prove the encoded frame offset after preceding value or call slots");
                    return false;
                }
                if (allocaCursor > static_cast<uint64_t>(std::numeric_limits<int>::max()) - pointer_size) {
                    rejectMemoryIR(I, "alloca pointer slot overflows the VM frame offset range");
                    return false;
                }
                uint64_t ObjectOffset = allocaCursor + pointer_size;
                TypeSize ObjectSize = modDataLayout->getTypeAllocSize(AI->getAllocatedType());
                if (ObjectSize.isScalable() || ObjectSize.getFixedValue() >
                        static_cast<uint64_t>(std::numeric_limits<int>::max()) - ObjectOffset) {
                    rejectMemoryIR(I, "alloca object size overflows the VM frame offset range");
                    return false;
                }
                if (!addFrameBound(ObjectSize.getFixedValue() + pointer_size - 1)) {
                    rejectMemoryIR(I, "alloca and subsequent frame slots exceed the conservative VM frame limit (1 MiB)");
                    return false;
                }
                // The wrapper guarantees 16-byte alignment, not alignment of every object.
                uint64_t RequiredAlignment = std::max<uint64_t>(
                    AI->getAlign().value(), modDataLayout->getABITypeAlign(AI->getAllocatedType()).value());
                if (RequiredAlignment > 16 || ObjectOffset % RequiredAlignment != 0) {
                    rejectMemoryIR(I, "encoded alloca frame offset does not satisfy the requested alignment");
                    return false;
                }
                allocaCursor = ObjectOffset + ObjectSize.getFixedValue();
                if (allocaCursor > static_cast<uint64_t>(std::numeric_limits<int>::max()) - (pointer_size - 1)) {
                    rejectMemoryIR(I, "alloca end alignment overflows the VM frame offset range");
                    return false;
                }
                allocaCursor = (allocaCursor + pointer_size - 1) / pointer_size * pointer_size;
            } else if (!I.getType()->isVoidTy()) {
                allocaOffsetKnown = false;
            } else {
                // shortcut: only the exact alloca prefix (and slot-free stores/debug
                // intrinsics) is modeled; extend alongside the encoder if needed.
                bool SlotFree = isa<StoreInst>(&I);
                if (auto *II = dyn_cast<IntrinsicInst>(&I)) {
                    Intrinsic::ID ID = II->getIntrinsicID();
                    SlotFree = ID == Intrinsic::lifetime_start || ID == Intrinsic::lifetime_end ||
                               ID == Intrinsic::dbg_declare || ID == Intrinsic::dbg_value ||
                               ID == Intrinsic::dbg_assign;
                }
                for (Value *Op : I.operands()) {
                    if (isa<ConstantExpr>(Op))
                        SlotFree = false;
                    if (isa<StoreInst>(&I) && !isa<ConstantData>(Op) &&
                        !isa<Argument>(Op) && !isa<AllocaInst>(Op))
                        SlotFree = false;
                }
                allocaOffsetKnown &= SlotFree;
            }
            if (auto *LI = dyn_cast<LoadInst>(&I)) {
                if (LI->isVolatile() || LI->isAtomic()) {
                    rejectMemoryIR(I, "volatile and atomic loads are not represented by VM load semantics");
                    return false;
                }
                if (LI->getPointerAddressSpace() != 0) {
                    rejectMemoryIR(I, "load from a nonzero address space is unsupported by the VM");
                    return false;
                }
            }
            if (auto *SI = dyn_cast<StoreInst>(&I)) {
                if (SI->isVolatile() || SI->isAtomic()) {
                    rejectMemoryIR(I, "volatile and atomic stores are not represented by VM store semantics");
                    return false;
                }
                if (SI->getPointerAddressSpace() != 0) {
                    rejectMemoryIR(I, "store to a nonzero address space is unsupported by the VM");
                    return false;
                }
            }
            if (isa<AtomicRMWInst>(&I) || isa<AtomicCmpXchgInst>(&I)) {
                rejectMemoryIR(I, "atomic operation rejected: VM atomic ordering, sync scope, alignment, and operation coverage are not proven equivalent");
                return false;
            }
            if (auto *FI = dyn_cast<FenceInst>(&I)) {
                if (FI->getSyncScopeID() != SyncScope::System &&
                    FI->getSyncScopeID() != SyncScope::SingleThread) {
                    rejectMemoryIR(I, "fence with a custom sync scope is not proven equivalent to the VM system fence");
                    return false;
                }
                AtomicOrdering Order = FI->getOrdering();
                if (Order != AtomicOrdering::Acquire && Order != AtomicOrdering::Release &&
                    Order != AtomicOrdering::AcquireRelease &&
                    Order != AtomicOrdering::SequentiallyConsistent) {
                    rejectMemoryIR(I, "fence ordering must be acquire, release, acq_rel, or seq_cst");
                    return false;
                }
                // The runtime's system seq_cst fence strengthens either built-in scope.
            }

            // EH 指令（含 funclet 变体）→ 拒绝该函数（见上，切片期不做 EH 虚拟化）。
            if (isa<InvokeInst>(&I) || isa<LandingPadInst>(&I) || isa<ResumeInst>(&I) ||
                isa<CatchSwitchInst>(&I) || isa<CatchPadInst>(&I) ||
                isa<CleanupPadInst>(&I) || isa<CatchReturnInst>(&I) ||
                isa<CleanupReturnInst>(&I)) {
                errs() << "[VMP Warning] Function '" << F->getName()
                       << "' uses exception handling (" << I.getOpcodeName()
                       << "); skipping VMP protection for this function.\n";
                return false;
            }

            if (!is_supported_instruction(&I)) {
                errs() << "[VMP Warning] Unsupported instruction in function '" << F->getName() << "':\n";
                errs() << "[VMP Warning]   " << I << "\n";
                errs() << "[VMP Warning]   Instruction type: " << I.getOpcodeName() << "\n";
                errs() << "[VMP Warning] Skipping VMP protection for this function.\n";
                return false;
            }

            for (unsigned idx = 0; idx < I.getNumOperands(); idx++) {
                if (ConstantExpr *Op = dyn_cast<ConstantExpr>(I.getOperand(idx))) {
                    Instruction *ConstInst = Op->getAsInstruction();
                    bool Supported = is_supported_instruction(ConstInst);
                    if (!Supported) {
                        errs() << "[VMP Warning] Unsupported constant expression lowering in function '"
                               << F->getName() << "':\n";
                        errs() << "[VMP Warning]   " << *ConstInst << "\n";
                        errs() << "[VMP Warning]   Instruction type: " << ConstInst->getOpcodeName() << "\n";
                        errs() << "[VMP Warning] Skipping VMP protection for this function.\n";
                    }
                    ConstInst->deleteValue();
                    if (!Supported) {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

void GOVMTranslator::rollback_created_ir() {
    for (auto it = lowered_constexprs.rbegin(); it != lowered_constexprs.rend(); ++it) {
        Instruction *UserInst = std::get<0>(*it);
        unsigned OperandIndex = std::get<1>(*it);
        ConstantExpr *OriginalExpr = std::get<2>(*it);
        Instruction *LoweredInst = std::get<3>(*it);
        if (UserInst && UserInst->getParent() && OperandIndex < UserInst->getNumOperands()) {
            UserInst->setOperand(OperandIndex, OriginalExpr);
        }
        if (LoweredInst && LoweredInst->getParent()) {
            LoweredInst->eraseFromParent();
        }
    }
    lowered_constexprs.clear();
    if (callinst_handler) {
        callinst_handler->eraseFromParent();
        callinst_handler = nullptr;
    }
    if (gv_code_seg) {
        gv_code_seg->eraseFromParent();
        gv_code_seg = nullptr;
    }
    if (gv_data_seg) {
        gv_data_seg->eraseFromParent();
        gv_data_seg = nullptr;
    }
}

void GOVMTranslator::selectFusionCandidates() {
    fusion_specs.clear();

    bool Reserved[4] = {};
    for (Instruction &I : instructions(F)) {
        if (isa<FenceInst>(&I)) Reserved[0] = true;
        if (isa<AtomicCmpXchgInst>(&I)) Reserved[1] = true;
        if (isa<AtomicRMWInst>(&I)) Reserved[2] = true;
        if (isa<VAArgInst>(&I)) Reserved[3] = true;
    }

    static const uint8_t ReservedOpcodes[] = {
        FENCE_OP, ATOMIC_CMPXCHG_OP, ATOMIC_RMW_OP, VAARG_OP};
    SmallVector<uint8_t, 4> AvailableOpcodes;
    for (unsigned I = 0; I < 4; ++I)
        if (!Reserved[I])
            AvailableOpcodes.push_back(ReservedOpcodes[I]);

    std::set<Instruction *> SelectedInstructions;
    for (BasicBlock &BB : *F) {
        if (fusion_specs.size() >= AvailableOpcodes.size())
            break;
        for (Instruction &I : BB) {
            if (fusion_specs.size() >= AvailableOpcodes.size())
                break;
            if (SelectedInstructions.count(&I))
                continue;
            auto *First = dyn_cast<BinaryOperator>(&I);
            auto *Second = dyn_cast_or_null<BinaryOperator>(I.getNextNode());
            if (!First || !Second || First->getParent() != Second->getParent() ||
                !First->hasOneUse() || !isVMPFusionBinaryOpcode(First->getOpcode()) ||
                !isVMPFusionBinaryOpcode(Second->getOpcode()) ||
                First->hasNoSignedWrap() || First->hasNoUnsignedWrap() || First->isExact() ||
                Second->hasNoSignedWrap() || Second->hasNoUnsignedWrap() || Second->isExact())
                continue;

            auto *IntTy = dyn_cast<IntegerType>(First->getType());
            if (!IntTy || Second->getType() != IntTy)
                continue;
            unsigned Bits = IntTy->getBitWidth();
            if (Bits != 8 && Bits != 16 && Bits != 32 && Bits != 64)
                continue;

            if (*First->user_begin() != Second)
                continue;
            bool IsLHS = Second->getOperand(0) == First;
            if (!IsLHS && Second->getOperand(1) != First)
                continue;

            VMPFusionSpec Spec;
            Spec.First = First;
            Spec.Second = Second;
            Spec.SemanticOpcode = AvailableOpcodes[fusion_specs.size()];
            Spec.FirstOpcode = First->getOpcode();
            Spec.SecondOpcode = Second->getOpcode();
            Spec.Width = Bits;
            Spec.FirstIsLHS = IsLHS;
            uint8_t Choices;
            if (getRandomBytes(&Choices, sizeof(Choices)))
                report_fatal_error("VMP: cannot obtain fusion variant randomness");
            Spec.HandlerVariant = (isVMPFusionCarryOpcode(Spec.FirstOpcode) ||
                                   isVMPFusionCarryOpcode(Spec.SecondOpcode))
                                      ? Choices & 1 : 0;
            Spec.OperandLayout = (Choices >> 1) & 1;
            fusion_specs.push_back(Spec);
            SelectedInstructions.insert(First);
            SelectedInstructions.insert(Second);
        }
    }

    if (isIRObfuscationDebugEnabled()) {
        for (const VMPFusionSpec &Spec : fusion_specs) {
            errs() << "[VMP_FUSION] function=" << F->getName()
                   << " opcode=" << (unsigned)Spec.SemanticOpcode
                   << " first=" << Spec.First->getOpcodeName()
                   << " second=" << Spec.Second->getOpcodeName()
                   << " width=" << Spec.Width
                   << " first_is_lhs=" << (Spec.FirstIsLHS ? 1 : 0)
                   << " handler=" << (unsigned)Spec.HandlerVariant
                   << " layout=" << (unsigned)Spec.OperandLayout << "\n";
        }
    }
}

void GOVMTranslator::handle_fused_binary(const VMPFusionSpec &Spec) {
    BinaryOperator *Inst = Spec.Second;
    if (!Inst || !Spec.First || !Spec.SemanticOpcode)
        report_fatal_error("VMP: invalid fused binary translation state");

    auto Entry = value_map.emplace(Inst, curr_data_offset);
    int ResultOffset = Entry.first->second;
    if (Entry.second)
        curr_data_offset += modDataLayout->getTypeAllocSize(Inst->getType());

    std::vector<uint8_t> Fields[4];
    Fields[0] = pack(ResultOffset, pointer_size);
    Fields[1] = GET_PACK_VALUE(Spec.First->getOperand(0));
    Fields[2] = GET_PACK_VALUE(Spec.First->getOperand(1));
    Value *ThirdOperand = Inst->getOperand(Spec.FirstIsLHS ? 1 : 0);
    Fields[3] = GET_PACK_VALUE(ThirdOperand);

    std::vector<uint8_t> HexCode = pack_op(Spec.SemanticOpcode);
    for (unsigned Field : Spec.fieldOrder())
        HexCode.insert(HexCode.end(), Fields[Field].begin(), Fields[Field].end());
    vm_code.insert(vm_code.end(), HexCode.begin(), HexCode.end());
}

void GOVMTranslator::handle_inst(Instruction *ins) {
    if (CallBase *CB = dyn_cast<CallBase>(ins)) {
        if (Function *Callee = CB->getCalledFunction()) {
            if (Callee->isIntrinsic()) {
                Intrinsic::ID IID = Callee->getIntrinsicID();
                if (IID == Intrinsic::lifetime_start ||
                    IID == Intrinsic::lifetime_end ||
                    IID == Intrinsic::dbg_declare ||
                    IID == Intrinsic::dbg_value ||
                    IID == Intrinsic::dbg_assign) {
                    return;
                }
            }
        }
    }

    // switch inst type
    if(AllocaInst * inst = dyn_cast<AllocaInst>(ins)){
        // alloca memory for AllocaInst_Res and AllocaInst_alloca_area

        // AllocaInst_Res
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        // AllocaInst_alloca_area
        int area_offset = curr_data_offset;
        alloca_area_map[inst] = area_offset;
        int alloca_size = modDataLayout->getTypeAllocSize(inst->getAllocatedType());
        curr_data_offset += alloca_size;
        
        // align to pointer_size for next allocation
        if (curr_data_offset % pointer_size != 0) {
            curr_data_offset += pointer_size - (curr_data_offset % pointer_size);
        }

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(ALLOCA_OP), packed_res, pack(area_offset, pointer_size));
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        #ifdef GOVTRANSLATOR_DEBUG
        // errs() << "[*] AllocaInst: " << *inst << "\n";
        // errs() << "\t area_offset: " << area_offset << "\tarea_size: " << alloca_size << "\n";
        // errs() << "\t current code_pos: " << vm_code.size() - hex_code.size() << "\n";
        // errs() << "\t Hex Code: "; dump_vector(hex_code); errs() << "\n";
        #endif
    }

    else if(LoadInst * inst = dyn_cast<LoadInst>(ins)){
        
        // return
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        // PointerOperand
        std::vector<uint8_t> packed_pointer_operand = GET_PACK_VALUE(inst->getPointerOperand());


        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(LOAD_OP), packed_res, packed_pointer_operand);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(StoreInst * inst = dyn_cast<StoreInst>(ins)){
        
        // ValueOperand
        std::vector<uint8_t> packed_value_operand = GET_PACK_VALUE(inst->getValueOperand());

        // PointerOperand
        std::vector<uint8_t> packed_pointer_operand = GET_PACK_VALUE(inst->getPointerOperand());

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(STORE_OP), packed_value_operand, packed_pointer_operand);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
        
        #ifdef GOVTRANSLATOR_DEBUG
        // errs() << "[*] StoreInst: " << *inst << "\n";
        // errs() << "\t current code_pos: " << vm_code.size() - hex_code.size() << "\n";
        // errs() << "\t Hex Code: "; dump_vector(hex_code); errs() << "\n";
        #endif
    }

    else if(UnaryOperator * inst = dyn_cast<UnaryOperator>(ins)) {
        if (inst->getOpcode() == Instruction::FNeg) {
            insert_to_value_map(&value_map, inst, curr_data_offset);
            int res_size = modDataLayout->getTypeAllocSize(inst->getType());
            curr_data_offset += res_size;

            std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
            std::vector<uint8_t> packed_fneg = {static_cast<uint8_t>(31)};
            std::vector<uint8_t> packed_op0 = GET_PACK_VALUE(inst->getOperand(0));

            std::vector<uint8_t> hex_code;
            ins_to_hex(hex_code, pack_op(BinaryOperator_OP), packed_fneg, packed_res, packed_op0);
            vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
        }
    }

    else if(ins->isBinaryOp()){
        BinaryOperator * inst = dyn_cast<BinaryOperator>(ins);

        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;
        
        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        std::vector<uint8_t> packed_binaryOpcode = {static_cast<uint8_t>(inst->getOpcode())};

        std::vector<uint8_t> packed_op0 = GET_PACK_VALUE(inst->getOperand(0));
        std::vector<uint8_t> packed_op1 = GET_PACK_VALUE(inst->getOperand(1));


        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(BinaryOperator_OP), packed_binaryOpcode, packed_res, packed_op0, packed_op1);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(CmpInst * inst = dyn_cast<CmpInst>(ins)){

        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        std::vector<uint8_t> packed_op0 = GET_PACK_VALUE(inst->getOperand(0));
        std::vector<uint8_t> packed_op1 = GET_PACK_VALUE(inst->getOperand(1));

        unsigned predicate_val = inst->getPredicate();
        if (inst->isFPPredicate()) {
            predicate_val += 42;
        }
        std::vector<uint8_t> packed_predicate = {static_cast<uint8_t>(predicate_val)};

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(CMP_OP), packed_predicate, packed_res, packed_op0, packed_op1);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[CMP] pred=" << predicate_val 
                   << " op0_type=" << *inst->getOperand(0)->getType()
                   << " op1_type=" << *inst->getOperand(1)->getType()
                   << " res_offset=" << (curr_data_offset - res_size)
                   << "\n";
        }
    }

    else if(GetElementPtrInst * inst = dyn_cast<GetElementPtrInst>(ins)){
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        std::vector<uint8_t> packed_ptr = GET_PACK_VALUE(inst->getPointerOperand());

        // get indices
        // but only consider last indice
        std::vector<Value *> indices;
        for (auto curr_idx=inst->idx_begin(); curr_idx != inst->idx_end(); curr_idx++){
            indices.push_back(*curr_idx);
        }

        // GEP type
        // {0, 0}: structure value is offset
        // {x, x}: array, value is offset
        Type * srcType = inst->getSourceElementType();
        std::vector<uint8_t> gep_type;
        std::vector<uint8_t> packed_value;
        if (dyn_cast<StructType>(srcType)) {
            // is struct type
            StructType * st = dyn_cast<StructType>(srcType);
            gep_type = {0, 0};
            if (indices.empty()) {
                // zero-index GEP on struct: result is same as base pointer
                packed_value = {0, 0};
            } else {
                Value* last_idx = indices.back();
                if (ConstantInt* CI = dyn_cast<ConstantInt>(last_idx)) {
                    int element_idx = CI->getSExtValue();
                    // Use proper struct layout to get correct offset with alignment
                    const StructLayout *SL = modDataLayout->getStructLayout(st);
                    int curr_element_offset = SL->getElementOffset(element_idx);
                    packed_value = pack(curr_element_offset, pointer_size);
                    packed_value.insert(packed_value.begin(), 1);
                    packed_value.insert(packed_value.begin(), pointer_size);
                } else {
                    // last index is not a constant, use it as a variable
                    packed_value = GET_PACK_VALUE(last_idx);
                }
            }
        } else {
            // is array type
            gep_type = type_to_hex(inst->getResultElementType());
            if (indices.empty()) {
                packed_value = {0, 0};
            } else {
                packed_value = GET_PACK_VALUE(indices.back());
            }
        }

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(GEP_OP), gep_type, packed_res, packed_ptr, packed_value);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());


        #ifdef GOVTRANSLATOR_DEBUG
        // errs() << "[*] GetElementPtrInst: " << *inst << "\n";
        // errs() << "\t res_size: " << res_size << "\n";
        // errs() << "\t is struct gep: " << (dyn_cast<StructType>(srcType) != 0) << "\n";
        // errs() << "\t current code_pos: " << vm_code.size() - hex_code.size() << "\n";
        // errs() << "\n";
        #endif
    }

    else if(CastInst * inst = dyn_cast<CastInst>(ins)){
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        // The bytecode cast ordinals are independent of LLVM Instruction.def.
        uint8_t cast_op;
        switch (inst->getOpcode()) {
        case Instruction::Trunc: cast_op = inst->getType()->isIntegerTy(1) ? 13 : 0; break;
        case Instruction::ZExt: cast_op = 1; break;
        case Instruction::SExt: cast_op = 2; break;
        case Instruction::FPTrunc: cast_op = 3; break;
        case Instruction::FPExt: cast_op = 4; break;
        case Instruction::FPToUI: cast_op = 5; break;
        case Instruction::FPToSI: cast_op = 6; break;
        case Instruction::UIToFP: cast_op = 7; break;
        case Instruction::SIToFP: cast_op = 8; break;
        case Instruction::PtrToInt: cast_op = 9; break;
        case Instruction::IntToPtr: cast_op = 10; break;
        case Instruction::BitCast: cast_op = 11; break;
        case Instruction::AddrSpaceCast: cast_op = 12; break;
        default: llvm_unreachable("unrecognized cast instruction");
        }
        int op_size = modDataLayout->getTypeAllocSize(inst->getOperand(0)->getType());
        if (inst->getOperand(0)->getType()->isIntegerTy(1))
            op_size = 0; // i1 is stored in a byte, but its sign bit is bit zero.
        std::vector<uint8_t> packed_cast_op = pack(cast_op, 1);
        std::vector<uint8_t> packed_op_size = pack(op_size, 1);
        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        std::vector<uint8_t> packed_value = GET_PACK_VALUE(inst->getOperand(0));

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(CAST_OP), packed_cast_op, packed_op_size, packed_res, packed_value);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        #ifdef GOVTRANSLATOR_DEBUG
        // errs() << "[*] CastInst: " << *inst << "\n";
        // errs() << "\t res_size: " << res_size << "\n";
        // errs() << "\t Op 0 Type: " << *inst->getOperand(0)->getType() << "\t Op 0 Size: " << modDataLayout->getTypeAllocSize(inst->getOperand(0)->getType()) << "\n";
        // errs() << "\t current code_pos: " << vm_code.size() - hex_code.size() << "\n";
        // errs() << "\n";
        #endif
    }

    else if(BranchInst * inst = dyn_cast<BranchInst>(ins)){
        std::vector<uint8_t> hex_code;
        hex_code = pack_op(BR_OP);
        std::vector<uint8_t> padding = pack(0, pointer_size);
        int source_bb_offset = basicblock_map[inst->getParent()];
        std::vector<uint8_t> packed_source_bb = pack(source_bb_offset, pointer_size);

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[BR] source_bb_offset=" << source_bb_offset 
                   << " for BB " << inst->getParent()->getName().str()
                   << " current code_pos=" << vm_code.size() << "\n";
        }

        if (inst->isUnconditional()) {
            hex_code.push_back(0);
            hex_code.insert(hex_code.end(), packed_source_bb.begin(), packed_source_bb.end());
            br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+hex_code.size(), inst->getSuccessor(0)));
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[BR] Unconditional to BB " << inst->getSuccessor(0)->getName().str() << "\n";
                errs() << "[BR] packed_source_bb bytes: ";
                for (auto b : packed_source_bb) errs() << (int)b << " ";
                errs() << "\n";
            }
            hex_code.insert(hex_code.end(), padding.begin(), padding.end());
        } else {
            hex_code.push_back(1);
            hex_code.insert(hex_code.end(), packed_source_bb.begin(), packed_source_bb.end());
            std::vector<uint8_t> pack_condition = packValue(inst->getCondition(), &value_map);
            hex_code.insert(hex_code.end(), pack_condition.begin(), pack_condition.end());

            if (isIRObfuscationDebugEnabled()) {
                errs() << "[BR] Conditional: true->BB " << inst->getSuccessor(0)->getName().str()
                       << " false->BB " << inst->getSuccessor(1)->getName().str() << "\n";
                errs() << "[BR] packed_source_bb bytes: ";
                for (auto b : packed_source_bb) errs() << (int)b << " ";
                errs() << "\n";
            }
            br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+hex_code.size(), inst->getSuccessor(0)));
            hex_code.insert(hex_code.end(), padding.begin(), padding.end());
            br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+hex_code.size(), inst->getSuccessor(1)));
            hex_code.insert(hex_code.end(), padding.begin(), padding.end());
        }
        

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        // errs() << "[*] BranchInst: " << *inst << "\n";
        // if (inst->isConditional())
        //     errs() << "\t Condition: " << *inst->getCondition() << "\n";
        // for (unsigned i=0; i<inst->getNumSuccessors(); i++) {
        //     errs() << "\t Successors: " << inst->getSuccessor(i)->getName().str() << "\n";
        // }
        // errs() << "\t current code_pos: " << vm_code.size() - hex_code.size() << "\n";
        // errs() << "\n";
    }
    
    else if(ReturnInst * inst = dyn_cast<ReturnInst>(ins)) {
        std::vector<uint8_t> value;

        if (inst->getNumOperands() == 0){           // return void
            value = get_null_value();
        }
        else{                                       // return something
            value = GET_PACK_VALUE(inst->getReturnValue());
        }

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(Ret_OP), value);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(InvokeInst * inst = dyn_cast<InvokeInst>(ins)) {
        // 完整支持异常处理：生成Call_OP + 条件分支
        long long curr_func_id = this->callinst_handler_curr_idx++;
        std::vector<uint8_t> packed_funcid = pack(curr_func_id, pointer_size);

        std::vector<uint8_t> packed_res;
        if (inst->getType() != Type::getVoidTy(this->Mod->getContext())) {
            insert_to_value_map(&value_map, inst, curr_data_offset);
            int res_size = modDataLayout->getTypeAllocSize(inst->getType());
            curr_data_offset += res_size;
            packed_res = GET_PACK_VALUE(inst);
        } else {
            // void return - generate a placeholder packed_res (type_size=0, type_id=0, offset=0)
            packed_res = {0, 0}; // type_size=0, type_id=VoidTyID
            std::vector<uint8_t> zero_offset = pack(0, pointer_size);
            packed_res.insert(packed_res.end(), zero_offset.begin(), zero_offset.end());
        }

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(Call_OP), packed_funcid, packed_res);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        callinst_map.insert(std::pair<CallBase *, long long>(cast<CallBase>(inst), curr_func_id));

        // 检查异常标志，决定跳转到normal还是unwind目标
        std::vector<uint8_t> br_hex;
        br_hex = pack_op(BR_OP);
        br_hex.push_back(2); // invoke-exception branch

        int current_bb_offset = vm_code.size();
        std::vector<uint8_t> packed_src_bb = pack(current_bb_offset, pointer_size);
        br_hex.insert(br_hex.end(), packed_src_bb.begin(), packed_src_bb.end());

        // true_target: unwind目标（异常处理）
        std::vector<uint8_t> padding = pack(0, pointer_size);
        br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+br_hex.size(), inst->getUnwindDest()));
        br_hex.insert(br_hex.end(), padding.begin(), padding.end());

        // false_target: normal目标（正常返回）
        br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+br_hex.size(), inst->getNormalDest()));
        br_hex.insert(br_hex.end(), padding.begin(), padding.end());

        vm_code.insert(vm_code.end(), br_hex.begin(), br_hex.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[INVOKE] Generated Call_OP + conditional BR for " << inst->getName() << "\n";
            errs() << "[INVOKE]   normal dest: " << inst->getNormalDest()->getName() << "\n";
            errs() << "[INVOKE]   unwind dest: " << inst->getUnwindDest()->getName() << "\n";
        }
    }

    else if(CallBase * inst = dyn_cast<CallBase>(ins)) {

        if (isIRObfuscationDebugEnabled()) {
            Function *callee = inst->getCalledFunction();
            if (callee) {
                errs() << "[Translator] Handling CallBase to: " << callee->getName() << "\n";
            } else {
                errs() << "[Translator] Handling CallBase (indirect call)\n";
            }
        }

        // 遍历参数，处理 ConstantExpr GEP 和 GetElementPtrInst (like stdout)
        for (unsigned idx = 0; idx < inst->arg_size(); idx++) {
            Value *currarg = inst->getArgOperand(idx);
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[Translator]   Arg " << idx << ": " << *currarg << "\n";
                errs() << "[Translator]     Type: " << *currarg->getType() << "\n";
                errs() << "[Translator]     IsConstant: " << isa<Constant>(currarg) << "\n";
                errs() << "[Translator]     IsConstantExpr: " << isa<ConstantExpr>(currarg) << "\n";
                errs() << "[Translator]     IsGetElementPtrInst: " << isa<GetElementPtrInst>(currarg) << "\n";
            }

            // 处理 ConstantExpr GEP
            if (ConstantExpr *CE = dyn_cast<ConstantExpr>(currarg)) {
                if (isIRObfuscationDebugEnabled()) {
                    errs() << "[Translator]     Opcode: " << CE->getOpcodeName() << "\n";
                }
                if (CE->getOpcode() == Instruction::GetElementPtr) {
                    if (isIRObfuscationDebugEnabled()) {
                        errs() << "[Translator]   Found ConstantExpr GEP in arg " << idx << ", calling packValue...\n";
                    }
                    // 调用 packValue 来填充 gep_value_map
                    std::vector<uint8_t> packed = packValue(currarg, &value_map);
                }
            }
            // 处理 GetElementPtrInst (like stdout)
            else if (GetElementPtrInst *GEP = dyn_cast<GetElementPtrInst>(currarg)) {
                if (isIRObfuscationDebugEnabled()) {
                    errs() << "[Translator]     Found GetElementPtrInst in arg " << idx << "\n";
                }
                Value *ptrOperand = GEP->getPointerOperand();
                if (isIRObfuscationDebugEnabled()) {
                    errs() << "[Translator]       Pointer operand: " << *ptrOperand << "\n";
                }
                if (GlobalVariable *GV = dyn_cast<GlobalVariable>(ptrOperand)) {
                    if (isIRObfuscationDebugEnabled()) {
                        errs() << "[Translator]       Pointer is GlobalVariable: " << GV->getName() << "\n";
                    }
                    // 将全局变量添加到 gv_value_map
                    if (gv_value_map.find(GV) == gv_value_map.end()) {
                        gv_value_map.insert({GV, curr_data_offset});
                        insert_to_value_map(&value_map, GV, curr_data_offset);
                        int res_size = pointer_size;
                        curr_data_offset += res_size;
                        if (isIRObfuscationDebugEnabled()) {
                            errs() << "[Translator]       Added GV to gv_value_map: offset=" << curr_data_offset - res_size << "\n";
                        }
                    }

                    // 计算 GEP 的偏移量
                    APInt gep_offset(64, 0);
                    if (GEP->accumulateConstantOffset(*modDataLayout, gep_offset)) {
                        int offset_val = gep_offset.getSExtValue();
                        if (isIRObfuscationDebugEnabled()) {
                            errs() << "[Translator]       GEP offset: " << offset_val << "\n";
                        }

                        // 将 GEP 信息添加到 gep_info_map
                        int data_offset = curr_data_offset;
                        insert_to_value_map(&value_map, currarg, curr_data_offset);
                        curr_data_offset += pointer_size;

                        GEPInfo info;
                        info.GV = GV;
                        info.gep_offset = offset_val;
                        gep_info_map.insert({data_offset, info});

                        if (isIRObfuscationDebugEnabled()) {
                            errs() << "[Translator]       Added GEP to gep_info_map: data_offset=" << data_offset
                                   << ", gep_offset=" << offset_val << "\n";
                        }
                    }
                }
            }
        }

        // current function id
        long long curr_func_id = this->callinst_handler_curr_idx ++;

        std::vector<uint8_t> packed_funcid = pack(curr_func_id, pointer_size);

        // check if this callsite return a void
        std::vector<uint8_t> packed_res;
        if (inst->getType() != Type::getVoidTy(this->Mod->getContext())) {
            // return a value
            Type *retType = inst->getType();
            int res_size = modDataLayout->getTypeAllocSize(retType);

            if (isIRObfuscationDebugEnabled()) {
                errs() << "[Translator]   Return type: " << *retType << "\n";
                errs() << "[Translator]   Return type size: " << res_size << " bytes\n";
                errs() << "[Translator]   Is struct: " << retType->isStructTy() << "\n";
                if (retType->isStructTy()) {
                    StructType *ST = cast<StructType>(retType);
                    errs() << "[Translator]   Struct name: " << (ST->hasName() ? ST->getName() : "<anonymous>") << "\n";
                    errs() << "[Translator]   Num elements: " << ST->getNumElements() << "\n";
                    for (unsigned i = 0; i < ST->getNumElements(); i++) {
                        errs() << "[Translator]     Element " << i << ": " << *ST->getElementType(i)
                               << " (size=" << modDataLayout->getTypeAllocSize(ST->getElementType(i)) << ")\n";
                    }
                }
            }

            insert_to_value_map(&value_map, inst, curr_data_offset);
            curr_data_offset += res_size;

            packed_res = GET_PACK_VALUE(inst);
        } else {
            // void return - generate a placeholder packed_res (type_size=0, type_id=0, offset=0)
            packed_res = {0, 0}; // type_size=0, type_id=VoidTyID
            std::vector<uint8_t> zero_offset = pack(0, pointer_size);
            packed_res.insert(packed_res.end(), zero_offset.begin(), zero_offset.end());
        }

        // construct hex code
        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(Call_OP), packed_funcid, packed_res);

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        callinst_map.insert(std::pair<CallBase *, long long>(cast<CallBase>(ins), curr_func_id));
    }

    else if(PHINode * inst = dyn_cast<PHINode>(ins)) {
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        unsigned num_incoming = inst->getNumIncomingValues();
        std::vector<uint8_t> packed_num = pack(num_incoming, 4);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(PHI_OP), packed_res, packed_num);

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[PHI] num_incoming=" << num_incoming << " at code_pos=" << vm_code.size() << "\n";
        }

        for (unsigned i = 0; i < num_incoming; i++) {
            BasicBlock *incoming_bb = inst->getIncomingBlock(i);
            Value *incoming_val = inst->getIncomingValue(i);
            // 回边前向引用修复：incoming 值可能是尚未 emit 的后继 BB 里定义的指令
            // （SSA 里唯有 PHI 操作数能前向引用）。此时它不在 value_map → packValue 报错。
            // 提前给它分配 data-seg 槽；其定义指令稍后 emit 时 insert 为 no-op、沿用此槽
            // （仅多占一个 curr_data_offset 槽，无害），故 PHI 读、定义写同一槽。
            if (isa<Instruction>(incoming_val) &&
                value_map.find(incoming_val) == value_map.end()) {
                int isz = modDataLayout->getTypeAllocSize(incoming_val->getType());
                insert_to_value_map(&value_map, incoming_val, curr_data_offset);
                curr_data_offset += isz;
            }
            // bb_id（前驱 BB 偏移）：前驱可能是回边 BB、此刻未 emit → 用 .find 避免
            // operator[] 污染 basicblock_map；真实偏移 emit 后由 phi_bb_map 回填。
            auto bbit = basicblock_map.find(incoming_bb);
            int bb_id = (bbit != basicblock_map.end()) ? bbit->second : 0;
            // 记录 bb_id 字段在最终 vm_code 中的绝对偏移，供回填（此处 vm_code 未变、
            // hex_code 尚未 append 本条 → 该位置即 bb_id 起始）。
            int bb_id_code_pos = (int)(vm_code.size() + hex_code.size());
            phi_bb_map.push_back(pair<int, BasicBlock *>(bb_id_code_pos, incoming_bb));
            std::vector<uint8_t> packed_bb_id = pack(bb_id, pointer_size);

            if (isIRObfuscationDebugEnabled()) {
                errs() << "[PHI] incoming[" << i << "] bb_id=" << bb_id
                       << " incoming_bb=" << incoming_bb->getName().str()
                       << " (backpatched later)\n";
            }

            std::vector<uint8_t> packed_incoming = GET_PACK_VALUE(incoming_val);
            ins_to_hex(hex_code, packed_bb_id, packed_incoming);
        }

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(SelectInst * inst = dyn_cast<SelectInst>(ins)) {
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        std::vector<uint8_t> packed_cond = GET_PACK_VALUE(inst->getCondition());
        std::vector<uint8_t> packed_true = GET_PACK_VALUE(inst->getTrueValue());
        std::vector<uint8_t> packed_false = GET_PACK_VALUE(inst->getFalseValue());

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(SELECT_OP), packed_res, packed_cond, packed_true, packed_false);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    // LLVM 21: SwitchInst支持
    else if(SwitchInst * inst = dyn_cast<SwitchInst>(ins)) {
        std::vector<uint8_t> hex_code;
        hex_code = pack_op(SWITCH_OP);
        
        // pack condition value
        std::vector<uint8_t> packed_condition = GET_PACK_VALUE(inst->getCondition());
        hex_code.insert(hex_code.end(), packed_condition.begin(), packed_condition.end());
        
        // number of cases (excluding default)
        uint32_t num_cases = inst->getNumCases();
        std::vector<uint8_t> packed_num_cases = pack(num_cases, 4);
        hex_code.insert(hex_code.end(), packed_num_cases.begin(), packed_num_cases.end());
        
        // case value size (needed by interpreter to parse each case)
        int case_val_size = modDataLayout->getTypeAllocSize(inst->getCondition()->getType());
        std::vector<uint8_t> packed_case_size = pack(case_val_size, 4);
        hex_code.insert(hex_code.end(), packed_case_size.begin(), packed_case_size.end());
        
        // default case target (will be filled later)
        std::vector<uint8_t> padding = pack(0, pointer_size);
        int default_code_pos = vm_code.size() + hex_code.size();
        switch_map.push_back(std::make_tuple(default_code_pos, inst->getDefaultDest(), -1));
        hex_code.insert(hex_code.end(), padding.begin(), padding.end());
        
        // pack each case
        for (auto it = inst->case_begin(); it != inst->case_end(); ++it) {
            ConstantInt *case_value = it->getCaseValue();
            BasicBlock *case_bb = it->getCaseSuccessor();
            
            // pack case value
            int64_t case_val = case_value->getSExtValue();
            std::vector<uint8_t> packed_case_val = pack(case_val, case_val_size);
            hex_code.insert(hex_code.end(), packed_case_val.begin(), packed_case_val.end());
            
            // case target (will be filled later)
            int case_code_pos = vm_code.size() + hex_code.size();
            switch_map.push_back(std::make_tuple(case_code_pos, case_bb, (int)case_val));
            hex_code.insert(hex_code.end(), padding.begin(), padding.end());
        }
        
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    // ExtractValueInst支持 - 从结构体/数组中提取值
    else if(ExtractValueInst * inst = dyn_cast<ExtractValueInst>(ins)) {
        Value *aggregate = inst->getAggregateOperand();
        Type *aggType = aggregate->getType();
        
        // 计算偏移量
        unsigned offset = 0;
        Type *currentType = aggType;
        for (unsigned idx : inst->indices()) {
            if (StructType *ST = dyn_cast<StructType>(currentType)) {
                const StructLayout *SL = modDataLayout->getStructLayout(ST);
                offset += SL->getElementOffset(idx);
                currentType = ST->getElementType(idx);
            } else if (ArrayType *AT = dyn_cast<ArrayType>(currentType)) {
                offset += idx * modDataLayout->getTypeAllocSize(AT->getElementType());
                currentType = AT->getElementType();
            }
        }
        
        // 结果值
        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        
        // 聚合操作数
        std::vector<uint8_t> packed_agg = GET_PACK_VALUE(aggregate);
        
        // 偏移量作为常量
        std::vector<uint8_t> packed_offset = pack(offset, pointer_size);
        packed_offset.insert(packed_offset.begin(), 1);  // type = 1 (常量)
        packed_offset.insert(packed_offset.begin(), pointer_size);  // size
        
        // 结果类型大小
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        std::vector<uint8_t> packed_size = pack(res_size, 4);
        
        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(EXTRACTVALUE_OP), packed_res, packed_agg, packed_offset, packed_size);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    // UnreachableInst支持 - 生成无条件跳转到错误处理
    else if(isa<UnreachableInst>(ins)) {
        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(BR_OP));
        // 目标地址填0（表示退出VM）
        std::vector<uint8_t> packed_target = pack(0, pointer_size);
        hex_code.insert(hex_code.end(), packed_target.begin(), packed_target.end());
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    // C++ 异常处理指令 - 完整实现RTTI类型匹配
    // landingpad: 异常处理入口，返回异常对象和类型
    else if(LandingPadInst * inst = dyn_cast<LandingPadInst>(ins)) {
        // 分配结果空间（异常对象和类型选择器）
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        // 提取所有catch和filter clauses
        unsigned num_clauses = inst->getNumClauses();
        std::vector<uint8_t> packed_num_clauses = pack(num_clauses, 4);

        std::vector<uint8_t> hex_code;
        hex_code = pack_op(LANDINGPAD_OP);
        hex_code.insert(hex_code.end(), packed_res.begin(), packed_res.end());
        hex_code.insert(hex_code.end(), packed_num_clauses.begin(), packed_num_clauses.end());

        // 存储每个clause的类型信息
        for (unsigned i = 0; i < num_clauses; i++) {
            Constant *clause = inst->getClause(i);
            
            // 判断是catch还是filter
            bool is_catch = inst->isCatch(i);
            hex_code.push_back(is_catch ? 1 : 0);  // 1=catch, 0=filter

            if (is_catch) {
                // Catch clause: 存储类型信息
                if (GlobalVariable *GV = dyn_cast<GlobalVariable>(clause)) {
                    // 存储类型信息的地址
                    uint64_t type_info_addr = (uint64_t)(uintptr_t)GV;
                    std::vector<uint8_t> packed_type_info = pack(type_info_addr, pointer_size);
                    hex_code.insert(hex_code.end(), packed_type_info.begin(), packed_type_info.end());
                } else if (ConstantPointerNull *CPN = dyn_cast<ConstantPointerNull>(clause)) {
                    // catch (...) - null表示捕获所有异常
                    std::vector<uint8_t> zero_type = pack(0, pointer_size);
                    hex_code.insert(hex_code.end(), zero_type.begin(), zero_type.end());
                } else {
                    // 其他常量，存储其值
                    uint64_t type_info_val = 0;
                    if (ConstantInt *CI = dyn_cast<ConstantInt>(clause)) {
                        type_info_val = CI->getZExtValue();
                    }
                    std::vector<uint8_t> packed_type_info = pack(type_info_val, pointer_size);
                    hex_code.insert(hex_code.end(), packed_type_info.begin(), packed_type_info.end());
                }
            } else {
                // Filter clause: 存储类型数组
                if (ConstantArray *CA = dyn_cast<ConstantArray>(clause)) {
                    // Filter包含多个类型
                    unsigned num_types = CA->getNumOperands();
                    std::vector<uint8_t> packed_num_types = pack(num_types, 4);
                    hex_code.insert(hex_code.end(), packed_num_types.begin(), packed_num_types.end());

                    for (unsigned j = 0; j < num_types; j++) {
                        Constant *type_const = CA->getOperand(j);
                        uint64_t type_info_addr = 0;
                        if (GlobalVariable *GV = dyn_cast<GlobalVariable>(type_const)) {
                            type_info_addr = (uint64_t)(uintptr_t)GV;
                        }
                        std::vector<uint8_t> packed_type = pack(type_info_addr, pointer_size);
                        hex_code.insert(hex_code.end(), packed_type.begin(), packed_type.end());
                    }
                } else {
                    // 单个类型filter
                    std::vector<uint8_t> packed_num_types = pack(1, 4);
                    hex_code.insert(hex_code.end(), packed_num_types.begin(), packed_num_types.end());

                    uint64_t type_info_addr = 0;
                    if (GlobalVariable *GV = dyn_cast<GlobalVariable>(clause)) {
                        type_info_addr = (uint64_t)(uintptr_t)GV;
                    }
                    std::vector<uint8_t> packed_type = pack(type_info_addr, pointer_size);
                    hex_code.insert(hex_code.end(), packed_type.begin(), packed_type.end());
                }
            }
        }

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[LANDINGPAD] Generated LANDINGPAD_OP with " << num_clauses << " clauses at code_pos=" 
                   << (vm_code.size() - hex_code.size()) << "\n";
            for (unsigned i = 0; i < num_clauses; i++) {
                errs() << "[LANDINGPAD]   Clause " << i << ": " 
                       << (inst->isCatch(i) ? "catch" : "filter") << "\n";
            }
        }
    }

    // resume: 恢复异常传播
    else if(ResumeInst * inst = dyn_cast<ResumeInst>(ins)) {
        // 获取异常对象
        std::vector<uint8_t> packed_exc = GET_PACK_VALUE(inst->getValue());

        // 生成RESUME_OP指令
        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(RESUME_OP), packed_exc);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[RESUME] Generated RESUME_OP at code_pos=" << (vm_code.size() - hex_code.size()) << "\n";
        }
    }

    // insertvalue: 插入值到聚合类型
    else if(InsertValueInst *inst = dyn_cast<InsertValueInst>(ins)) {
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        unsigned offset = 0;
        Type *currentType = inst->getAggregateOperand()->getType();
        for (unsigned idx : inst->indices()) {
            if (StructType *ST = dyn_cast<StructType>(currentType)) {
                const StructLayout *SL = modDataLayout->getStructLayout(ST);
                offset += SL->getElementOffset(idx);
                currentType = ST->getElementType(idx);
            } else if (ArrayType *AT = dyn_cast<ArrayType>(currentType)) {
                offset += idx * modDataLayout->getTypeAllocSize(AT->getElementType());
                currentType = AT->getElementType();
            }
        }

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        std::vector<uint8_t> packed_agg = GET_PACK_VALUE(inst->getAggregateOperand());
        std::vector<uint8_t> packed_val = GET_PACK_VALUE(inst->getInsertedValueOperand());
        std::vector<uint8_t> packed_offset = pack(offset, pointer_size);
        packed_offset.insert(packed_offset.begin(), 1);
        packed_offset.insert(packed_offset.begin(), pointer_size);
        std::vector<uint8_t> packed_size =
            pack((uint32_t)modDataLayout->getTypeAllocSize(inst->getInsertedValueOperand()->getType()), 4);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(INSERTVALUE_OP), packed_res, packed_agg, packed_val, packed_offset, packed_size);
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[INSERTVALUE_TRANSLATOR] " << *inst << "\n";
            errs() << "[INSERTVALUE_DETAIL] res_size=" << res_size
                   << " indices=" << inst->getNumIndices()
                   << " offset=" << offset
                   << " agg_type=" << *inst->getAggregateOperand()->getType()
                   << " inserted_type=" << *inst->getInsertedValueOperand()->getType()
                   << " packed_res=" << packed_res.size()
                   << " packed_agg=" << packed_agg.size()
                   << " packed_val=" << packed_val.size()
                   << " packed_offset=" << packed_offset.size()
                   << " packed_size=" << packed_size.size()
                   << " total_bytes=" << hex_code.size() << "\n";
            errs() << "[INSERTVALUE_DETAIL] agg_is_const=" << isa<Constant>(inst->getAggregateOperand())
                   << " agg_is_constexpr=" << isa<ConstantExpr>(inst->getAggregateOperand())
                   << " agg_is_aggregate_zero=" << isa<ConstantAggregateZero>(inst->getAggregateOperand())
                   << " agg_is_poison=" << isa<PoisonValue>(inst->getAggregateOperand())
                   << " agg_is_undef=" << isa<UndefValue>(inst->getAggregateOperand())
                   << " inserted_is_const=" << isa<Constant>(inst->getInsertedValueOperand())
                   << " inserted_is_constexpr=" << isa<ConstantExpr>(inst->getInsertedValueOperand())
                   << "\n";
            errs() << "[INSERTVALUE_DETAIL] agg_operand=" << *inst->getAggregateOperand() << "\n";
            errs() << "[INSERTVALUE_DETAIL] inserted_operand=" << *inst->getInsertedValueOperand() << "\n";
        }
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    // extractvalue: 从聚合类型提取值
    else if(ExtractValueInst *inst = dyn_cast<ExtractValueInst>(ins)) {
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        unsigned offset = 0;
        Type *currentType = inst->getAggregateOperand()->getType();
        for (unsigned idx : inst->indices()) {
            if (StructType *ST = dyn_cast<StructType>(currentType)) {
                const StructLayout *SL = modDataLayout->getStructLayout(ST);
                offset += SL->getElementOffset(idx);
                currentType = ST->getElementType(idx);
            } else if (ArrayType *AT = dyn_cast<ArrayType>(currentType)) {
                offset += idx * modDataLayout->getTypeAllocSize(AT->getElementType());
                currentType = AT->getElementType();
            }
        }
        
        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        std::vector<uint8_t> packed_agg = GET_PACK_VALUE(inst->getAggregateOperand());
        std::vector<uint8_t> packed_offset = pack(offset, pointer_size);
        packed_offset.insert(packed_offset.begin(), 1);
        packed_offset.insert(packed_offset.begin(), pointer_size);
        std::vector<uint8_t> packed_size = pack((uint32_t)res_size, 4);
        
        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(EXTRACTVALUE_OP), packed_res, packed_agg, packed_offset, packed_size);
        // #region debug-point translator-extractvalue
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[EXTRACTVALUE_TRANSLATOR] res_size=" << res_size
                   << " indices=" << inst->getNumIndices()
                   << " offset=" << offset
                   << " agg_type=" << *inst->getAggregateOperand()->getType()
                   << " packed_res=" << packed_res.size()
                   << " packed_agg=" << packed_agg.size()
                   << " packed_offset=" << packed_offset.size()
                   << " packed_size=" << packed_size.size()
                   << " total_bytes=" << hex_code.size() << "\n";
        }
        // #endregion
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(IndirectBrInst * inst = dyn_cast<IndirectBrInst>(ins)) {
        std::vector<uint8_t> hex_code;
        hex_code = pack_op(INDIRECTBR_OP);

        std::vector<uint8_t> packed_addr = GET_PACK_VALUE(inst->getAddress());
        hex_code.insert(hex_code.end(), packed_addr.begin(), packed_addr.end());

        std::vector<uint8_t> packed_num_targets = pack((uint32_t)inst->getNumSuccessors(), 4);
        hex_code.insert(hex_code.end(), packed_num_targets.begin(), packed_num_targets.end());

        std::vector<uint8_t> padding = pack(0, pointer_size);
        for (unsigned idx = 0; idx < inst->getNumSuccessors(); ++idx) {
            BasicBlock *targetBB = inst->getSuccessor(idx);
            std::vector<uint8_t> packed_expected_addr =
                packValue(BlockAddress::get(F, targetBB), &value_map);
            hex_code.insert(hex_code.end(), packed_expected_addr.begin(), packed_expected_addr.end());
            br_map.push_back(pair<int, BasicBlock *>(vm_code.size() + hex_code.size(), targetBB));
            hex_code.insert(hex_code.end(), padding.begin(), padding.end());
        }

        // #region debug-point translator-indirectbr
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[INDIRECTBR_TRANSLATOR] addr_type=" << *inst->getAddress()->getType()
                   << " packed_addr=" << packed_addr.size()
                   << " num_successors=" << inst->getNumSuccessors()
                   << "\n";
        }
        // #endregion

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(ExtractElementInst * inst = dyn_cast<ExtractElementInst>(ins)) {
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        Value *vec = inst->getVectorOperand();
        Value *idx = inst->getIndexOperand();
        Type *vecType = vec->getType();
        Type *elemType = nullptr;
        if (FixedVectorType *FVT = dyn_cast<FixedVectorType>(vecType))
            elemType = FVT->getElementType();
        else if (ScalableVectorType *SVT = dyn_cast<ScalableVectorType>(vecType))
            elemType = SVT->getElementType();

        int elem_size = elemType ? modDataLayout->getTypeAllocSize(elemType) : 4;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        std::vector<uint8_t> packed_vec = GET_PACK_VALUE(vec);
        std::vector<uint8_t> packed_idx = GET_PACK_VALUE(idx);
        std::vector<uint8_t> packed_elem_size = pack(elem_size, 4);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(EXTRACTELEMENT_OP), packed_res, packed_vec, packed_idx, packed_elem_size);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(InsertElementInst * inst = dyn_cast<InsertElementInst>(ins)) {
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        Value *vec = inst->getOperand(0);
        Value *elem = inst->getOperand(1);
        Value *idx = inst->getOperand(2);
        Type *elemType = elem->getType();
        int elem_size = modDataLayout->getTypeAllocSize(elemType);
        int vec_total_size = res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        std::vector<uint8_t> packed_vec = GET_PACK_VALUE(vec);
        std::vector<uint8_t> packed_elem = GET_PACK_VALUE(elem);
        std::vector<uint8_t> packed_idx = GET_PACK_VALUE(idx);
        std::vector<uint8_t> packed_esize = pack(elem_size, 4);
        std::vector<uint8_t> packed_vsize = pack(vec_total_size, 4);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(INSERTELEMENT_OP), packed_res, packed_vec, packed_elem, packed_idx, packed_esize, packed_vsize);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(ShuffleVectorInst * inst = dyn_cast<ShuffleVectorInst>(ins)) {
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        Value *v1 = inst->getOperand(0);
        Value *v2 = inst->getOperand(1);
        Value *mask = inst->getOperand(2);

        Type *elemType = nullptr;
        if (FixedVectorType *FVT = dyn_cast<FixedVectorType>(v1->getType()))
            elemType = FVT->getElementType();
        int elem_size = elemType ? modDataLayout->getTypeAllocSize(elemType) : 8;

        int v1_num_elements = 0;
        if (FixedVectorType *FVT = dyn_cast<FixedVectorType>(v1->getType()))
            v1_num_elements = FVT->getNumElements();

        unsigned mask_num_elements = 0;
        if (FixedVectorType *FVT = dyn_cast<FixedVectorType>(inst->getType()))
            mask_num_elements = FVT->getNumElements();

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        std::vector<uint8_t> packed_v1 = GET_PACK_VALUE(v1);
        std::vector<uint8_t> packed_v2 = GET_PACK_VALUE(v2);
        std::vector<uint8_t> packed_esize = pack(elem_size, 4);
        std::vector<uint8_t> packed_v1num = pack(v1_num_elements, 4);
        std::vector<uint8_t> packed_masknum = pack(mask_num_elements, 4);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(SHUFFLEVECTOR_OP), packed_res, packed_v1, packed_v2, packed_esize, packed_v1num, packed_masknum);

        if (Constant *maskConst = dyn_cast<Constant>(mask)) {
            if (ConstantDataVector *CDV = dyn_cast<ConstantDataVector>(maskConst)) {
                for (unsigned i = 0; i < CDV->getNumElements(); i++) {
                    int64_t mask_val = -1;
                    if (ConstantInt *CI = dyn_cast<ConstantInt>(CDV->getElementAsConstant(i)))
                        mask_val = CI->getSExtValue();
                    std::vector<uint8_t> packed_mask_val = pack((int)(mask_val), 4);
                    hex_code.insert(hex_code.end(), packed_mask_val.begin(), packed_mask_val.end());
                }
            } else if (ConstantVector *CV = dyn_cast<ConstantVector>(maskConst)) {
                for (unsigned i = 0; i < CV->getNumOperands(); i++) {
                    int64_t mask_val = -1;
                    if (ConstantInt *CI = dyn_cast<ConstantInt>(CV->getOperand(i)))
                        mask_val = CI->getSExtValue();
                    std::vector<uint8_t> packed_mask_val = pack((int)(mask_val), 4);
                    hex_code.insert(hex_code.end(), packed_mask_val.begin(), packed_mask_val.end());
                }
            }
        } else {
            for (unsigned i = 0; i < mask_num_elements; i++) {
                std::vector<uint8_t> packed_mask_val = pack(-1, 4);
                hex_code.insert(hex_code.end(), packed_mask_val.begin(), packed_mask_val.end());
            }
        }

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    else if(FreezeInst * inst = dyn_cast<FreezeInst>(ins)) {
        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);
        std::vector<uint8_t> packed_val = GET_PACK_VALUE(inst->getOperand(0));

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(FREEZE_OP), packed_res, packed_val);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());
    }

    // CatchSwitchInst: 异常处理分发 - 完整实现异常类型匹配
    else if(CatchSwitchInst * inst = dyn_cast<CatchSwitchInst>(ins)) {
        std::vector<uint8_t> hex_code;
        hex_code = pack_op(CATCHSWITCH_OP);

        // 获取handler数量
        unsigned num_handlers = inst->getNumHandlers();
        std::vector<uint8_t> packed_num_handlers = pack(num_handlers, 4);
        hex_code.insert(hex_code.end(), packed_num_handlers.begin(), packed_num_handlers.end());

        // unwind目标（如果没有，填0表示退出）
        std::vector<uint8_t> padding = pack(0, pointer_size);
        if (inst->hasUnwindDest()) {
            br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+hex_code.size(), inst->getUnwindDest()));
        }
        hex_code.insert(hex_code.end(), padding.begin(), padding.end());

        // 遍历每个handler，提取类型信息
        for (auto it = inst->handler_begin(); it != inst->handler_end(); ++it) {
            BasicBlock *handler_bb = *it;
            
            // 查找handler块中的CatchPadInst
            CatchPadInst *catchPad = nullptr;
            for (Instruction &I : *handler_bb) {
                if (CatchPadInst *CPI = dyn_cast<CatchPadInst>(&I)) {
                    catchPad = CPI;
                    break;
                }
            }

            // 存储handler目标地址（稍后回填）
            br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+hex_code.size(), handler_bb));
            hex_code.insert(hex_code.end(), padding.begin(), padding.end());

            // 存储异常类型信息
            if (catchPad && catchPad->arg_size() > 0) {
                // CatchPadInst的参数：第一个参数通常是异常类型信息
                Value *typeInfo = catchPad->getArgOperand(0);
                
                if (Constant *constTypeInfo = dyn_cast<Constant>(typeInfo)) {
                    // 如果是常量（类型信息），存储其地址
                    if (GlobalVariable *GV = dyn_cast<GlobalVariable>(constTypeInfo)) {
                        // 存储全局变量的地址（作为类型ID）
                        uint64_t type_id = (uint64_t)(uintptr_t)GV;
                        std::vector<uint8_t> packed_type_id = pack(type_id, pointer_size);
                        hex_code.insert(hex_code.end(), packed_type_id.begin(), packed_type_id.end());
                    } else {
                        // 其他常量，存储0表示catch-all
                        std::vector<uint8_t> zero_type = pack(0, pointer_size);
                        hex_code.insert(hex_code.end(), zero_type.begin(), zero_type.end());
                    }
                } else {
                    // 非常量类型信息，存储0表示catch-all
                    std::vector<uint8_t> zero_type = pack(0, pointer_size);
                    hex_code.insert(hex_code.end(), zero_type.begin(), zero_type.end());
                }
            } else {
                // 没有类型信息，表示catch-all (...)
                std::vector<uint8_t> zero_type = pack(0, pointer_size);
                hex_code.insert(hex_code.end(), zero_type.begin(), zero_type.end());
            }
        }

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[CATCHSWITCH] Generated CATCHSWITCH_OP with " << num_handlers << " handlers\n";
            if (inst->hasUnwindDest()) {
                errs() << "[CATCHSWITCH]   Unwind dest: " << inst->getUnwindDest()->getName() << "\n";
            }
            for (auto it = inst->handler_begin(); it != inst->handler_end(); ++it) {
                errs() << "[CATCHSWITCH]   Handler: " << (*it)->getName() << "\n";
            }
        }
    }

    // CatchReturnInst: 异常处理返回
    else if(CatchReturnInst * inst = dyn_cast<CatchReturnInst>(ins)) {
        // 跳转到catchret的目标
        std::vector<uint8_t> hex_code;
        hex_code = pack_op(BR_OP);
        hex_code.push_back(0); // unconditional

        int current_bb_offset = vm_code.size();
        std::vector<uint8_t> packed_src_bb = pack(current_bb_offset, pointer_size);
        hex_code.insert(hex_code.end(), packed_src_bb.begin(), packed_src_bb.end());

        std::vector<uint8_t> padding = pack(0, pointer_size);
        br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+hex_code.size(), inst->getSuccessor()));
        hex_code.insert(hex_code.end(), padding.begin(), padding.end());

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[CATCHRETURN] Generated unconditional BR to " << inst->getSuccessor()->getName() << "\n";
        }
    }

    // CleanupReturnInst: 清理返回
    else if(CleanupReturnInst * inst = dyn_cast<CleanupReturnInst>(ins)) {
        // 跳转到cleanupret的目标或unwind目标
        std::vector<uint8_t> hex_code;
        hex_code = pack_op(BR_OP);
        hex_code.push_back(0); // unconditional

        int current_bb_offset = vm_code.size();
        std::vector<uint8_t> packed_src_bb = pack(current_bb_offset, pointer_size);
        hex_code.insert(hex_code.end(), packed_src_bb.begin(), packed_src_bb.end());

        std::vector<uint8_t> padding = pack(0, pointer_size);
        if (inst->hasUnwindDest()) {
            br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+hex_code.size(), inst->getUnwindDest()));
        } else {
            // 没有unwind目标，跳转到退出
            std::vector<uint8_t> zero_target = pack(0, pointer_size);
            hex_code.insert(hex_code.end(), zero_target.begin(), zero_target.end());
        }
        hex_code.insert(hex_code.end(), padding.begin(), padding.end());

        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[CLEANUPRETURN] Generated unconditional BR\n";
        }
    }

    // Android/Itanium EH 中，catchpad/cleanuppad 主要承载 funclet 元数据。
    // 当前 VM 的异常分发实际依赖 landingpad/catchswitch/catchret/cleanupret，
    // 因此这里将 pad 指令视为已消费的结构化元数据，避免整函数因 unsupported 回退。
    else if (isa<CatchPadInst>(ins)) {
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[CATCHPAD] Treat as metadata-only funclet pad in VM for: "
                   << F->getName() << "\n";
        }
    }
    else if (isa<CleanupPadInst>(ins)) {
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[CLEANUPPAD] Treat as metadata-only funclet pad in VM for: "
                   << F->getName() << "\n";
        }
    }

    // ==================== 新增指令支持 ====================

    // CallBrInst: CallBr 指令 - 类似 Invoke，但用于间接分支
    else if(CallBrInst * inst = dyn_cast<CallBrInst>(ins)) {
        // CallBr 类似于 Invoke，但有间接分支目标
        // 处理方式：生成 Call_OP + 间接跳转

        long long curr_func_id = this->callinst_handler_curr_idx++;
        std::vector<uint8_t> packed_funcid = pack(curr_func_id, pointer_size);

        std::vector<uint8_t> packed_res;
        if (inst->getType() != Type::getVoidTy(this->Mod->getContext())) {
            insert_to_value_map(&value_map, inst, curr_data_offset);
            int res_size = modDataLayout->getTypeAllocSize(inst->getType());
            curr_data_offset += res_size;
            packed_res = GET_PACK_VALUE(inst);
        } else {
            packed_res = {0, 0};
            std::vector<uint8_t> zero_offset = pack(0, pointer_size);
            packed_res.insert(packed_res.end(), zero_offset.begin(), zero_offset.end());
        }

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(CALLBR_OP), packed_funcid, packed_res);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        callinst_map.insert(std::pair<CallBase *, long long>(cast<CallBase>(inst), curr_func_id));

        // 生成间接跳转到 default 目标
        std::vector<uint8_t> br_hex;
        br_hex = pack_op(BR_OP);
        br_hex.push_back(0); // unconditional

        int current_bb_offset = vm_code.size();
        std::vector<uint8_t> packed_src_bb = pack(current_bb_offset, pointer_size);
        br_hex.insert(br_hex.end(), packed_src_bb.begin(), packed_src_bb.end());

        std::vector<uint8_t> padding = pack(0, pointer_size);
        br_map.push_back(pair<int, BasicBlock *>(vm_code.size()+br_hex.size(), inst->getDefaultDest()));
        br_hex.insert(br_hex.end(), padding.begin(), padding.end());

        vm_code.insert(vm_code.end(), br_hex.begin(), br_hex.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[CALLBR] Generated CALLBR_OP for " << inst->getName() << "\n";
            errs() << "[CALLBR]   Default dest: " << inst->getDefaultDest()->getName() << "\n";
            errs() << "[CALLBR]   Num indirect dests: " << inst->getNumIndirectDests() << "\n";
        }
    }

    // FenceInst: 内存屏障指令
    else if(FenceInst * inst = dyn_cast<FenceInst>(ins)) {
        // Fence 指令确保内存操作的顺序性
        // 序列化操作，生成 FENCE_OP

        // 获取内存序
        AtomicOrdering ordering = inst->getOrdering();
        uint8_t ordering_val = 0;
        switch (ordering) {
            case AtomicOrdering::NotAtomic: ordering_val = 0; break;
            case AtomicOrdering::Unordered: ordering_val = 1; break;
            case AtomicOrdering::Monotonic: ordering_val = 2; break;
            case AtomicOrdering::Acquire: ordering_val = 3; break;
            case AtomicOrdering::Release: ordering_val = 4; break;
            case AtomicOrdering::AcquireRelease: ordering_val = 5; break;
            case AtomicOrdering::SequentiallyConsistent: ordering_val = 6; break;
        }

        std::vector<uint8_t> packed_ordering = {ordering_val};

        // 同步作用域
        SyncScope::ID scope = inst->getSyncScopeID();
        std::vector<uint8_t> packed_scope = pack(static_cast<uint32_t>(scope), 4);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(FENCE_OP), packed_ordering, packed_scope);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[FENCE] Generated FENCE_OP with ordering=" << (int)ordering_val
                   << " scope=" << scope << "\n";
        }
    }

    // AtomicCmpXchgInst: 原子比较交换指令
    else if(AtomicCmpXchgInst * inst = dyn_cast<AtomicCmpXchgInst>(ins)) {
        // 原子比较并交换操作
        // 返回值是一个结构体：{原始值, 比较结果}

        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        // 指针操作数
        std::vector<uint8_t> packed_ptr = GET_PACK_VALUE(inst->getPointerOperand());

        // 比较值
        std::vector<uint8_t> packed_cmp = GET_PACK_VALUE(inst->getCompareOperand());

        // 新值
        std::vector<uint8_t> packed_new = GET_PACK_VALUE(inst->getNewValOperand());

        // 内存序
        AtomicOrdering success_ordering = inst->getSuccessOrdering();
        AtomicOrdering failure_ordering = inst->getFailureOrdering();
        uint8_t success_ordering_val = 0;
        uint8_t failure_ordering_val = 0;

        switch (success_ordering) {
            case AtomicOrdering::Monotonic: success_ordering_val = 2; break;
            case AtomicOrdering::Acquire: success_ordering_val = 3; break;
            case AtomicOrdering::Release: success_ordering_val = 4; break;
            case AtomicOrdering::AcquireRelease: success_ordering_val = 5; break;
            case AtomicOrdering::SequentiallyConsistent: success_ordering_val = 6; break;
            default: success_ordering_val = 6;
        }

        switch (failure_ordering) {
            case AtomicOrdering::Monotonic: failure_ordering_val = 2; break;
            case AtomicOrdering::Acquire: failure_ordering_val = 3; break;
            case AtomicOrdering::SequentiallyConsistent: failure_ordering_val = 6; break;
            default: failure_ordering_val = 6;
        }

        std::vector<uint8_t> packed_ordering = {success_ordering_val, failure_ordering_val};

        // 值类型大小
        int val_size = modDataLayout->getTypeAllocSize(inst->getCompareOperand()->getType());
        std::vector<uint8_t> packed_val_size = pack(val_size, 4);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(ATOMIC_CMPXCHG_OP), packed_res, packed_ptr, packed_cmp, packed_new, packed_ordering, packed_val_size);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[ATOMIC_CMPXCHG] Generated ATOMIC_CMPXCHG_OP at code_pos=" << (vm_code.size() - hex_code.size())
                   << " val_size=" << val_size << "\n";
        }
    }

    // AtomicRMWInst: 原子读-修改-写指令
    else if(AtomicRMWInst * inst = dyn_cast<AtomicRMWInst>(ins)) {
        // 原子读-修改-写操作

        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        // 操作类型
        AtomicRMWInst::BinOp op = inst->getOperation();
        uint8_t op_val = 0;
        switch (op) {
            case AtomicRMWInst::Xchg: op_val = 0; break;
            case AtomicRMWInst::Add: op_val = 1; break;
            case AtomicRMWInst::Sub: op_val = 2; break;
            case AtomicRMWInst::And: op_val = 3; break;
            case AtomicRMWInst::Nand: op_val = 4; break;
            case AtomicRMWInst::Or: op_val = 5; break;
            case AtomicRMWInst::Xor: op_val = 6; break;
            case AtomicRMWInst::Max: op_val = 7; break;
            case AtomicRMWInst::Min: op_val = 8; break;
            case AtomicRMWInst::UMax: op_val = 9; break;
            case AtomicRMWInst::UMin: op_val = 10; break;
            case AtomicRMWInst::FAdd: op_val = 11; break;
            case AtomicRMWInst::FSub: op_val = 12; break;
            case AtomicRMWInst::FMax: op_val = 13; break;
            case AtomicRMWInst::FMin: op_val = 14; break;
            // FMaximum/FMinimum（op_val 15/16）在 r29 基线 LLVM 的 AtomicRMWInst 中尚未引入，
            // 移除以适配基线；atomicrmw fmaximum/fminimum 将走 default（不支持则跳过虚拟化）。
            case AtomicRMWInst::UIncWrap: op_val = 17; break;
            case AtomicRMWInst::UDecWrap: op_val = 18; break;
            case AtomicRMWInst::USubCond: op_val = 19; break;
            case AtomicRMWInst::USubSat: op_val = 20; break;
            default:
                // Handle any future operations
                op_val = 0; break;
        }

        std::vector<uint8_t> packed_op = {op_val};

        // 指针操作数
        std::vector<uint8_t> packed_ptr = GET_PACK_VALUE(inst->getPointerOperand());

        // 值操作数
        std::vector<uint8_t> packed_val = GET_PACK_VALUE(inst->getValOperand());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[ATOMIC_RMW] packed_val size=" << packed_val.size() << "\n";
            errs() << "[ATOMIC_RMW] val operand: " << *inst->getValOperand() << "\n";
        }

        // 内存序
        AtomicOrdering ordering = inst->getOrdering();
        uint8_t ordering_val = 0;
        switch (ordering) {
            case AtomicOrdering::Monotonic: ordering_val = 2; break;
            case AtomicOrdering::Acquire: ordering_val = 3; break;
            case AtomicOrdering::Release: ordering_val = 4; break;
            case AtomicOrdering::AcquireRelease: ordering_val = 5; break;
            case AtomicOrdering::SequentiallyConsistent: ordering_val = 6; break;
            default: ordering_val = 6;
        }

        std::vector<uint8_t> packed_ordering = {ordering_val};

        // 值类型大小
        int val_size = modDataLayout->getTypeAllocSize(inst->getValOperand()->getType());
        std::vector<uint8_t> packed_val_size = pack(val_size, 4);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(ATOMIC_RMW_OP), packed_op, packed_res, packed_ptr, packed_val, packed_ordering, packed_val_size);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[ATOMIC_RMW] Generated ATOMIC_RMW_OP with op=" << (int)op_val
                   << " val_size=" << val_size << "\n";
        }
    }

    // VAArgInst: 可变参数指令
    else if(VAArgInst * inst = dyn_cast<VAArgInst>(ins)) {
        // 访问可变参数函数的参数

        insert_to_value_map(&value_map, inst, curr_data_offset);
        int res_size = modDataLayout->getTypeAllocSize(inst->getType());
        curr_data_offset += res_size;

        std::vector<uint8_t> packed_res = GET_PACK_VALUE(inst);

        // va_list 指针
        std::vector<uint8_t> packed_va_list = GET_PACK_VALUE(inst->getPointerOperand());

        // 参数类型大小
        int arg_size = modDataLayout->getTypeAllocSize(inst->getType());
        std::vector<uint8_t> packed_arg_size = pack(arg_size, 4);

        // 参数类型信息
        Type *argType = inst->getType();
        std::vector<uint8_t> packed_type = type_to_hex(argType);

        std::vector<uint8_t> hex_code;
        ins_to_hex(hex_code, pack_op(VAARG_OP), packed_res, packed_va_list, packed_arg_size, packed_type);
        vm_code.insert(vm_code.end(), hex_code.begin(), hex_code.end());

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[VAARG] Generated VAARG_OP at code_pos=" << (vm_code.size() - hex_code.size())
                   << " arg_size=" << arg_size << "\n";
        }
    }

    else{
        // 遇到不支持的指令类型
        has_unsupported_instruction = true;

        // 打印警告信息
        errs() << "[VMP Warning] Unsupported instruction in function '" << F->getName() << "':\n";
        errs() << "[VMP Warning]   " << *ins << "\n";
        errs() << "[VMP Warning]   Instruction type: " << ins->getOpcodeName() << "\n";
        errs() << "[VMP Warning] Skipping VMP protection for this function.\n";
    }
}


// 将全部 GEP 索引折算为字节偏移，供 VM 的单偏移指令使用。
static void lowerVMGEPOffsets(Function &F, const DataLayout &DL) {
    SmallVector<GetElementPtrInst *, 16> GEPs;
    for (Instruction &I : instructions(F))
        if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) GEPs.push_back(GEP);
    for (GetElementPtrInst *GEP : GEPs) {
        unsigned Width = DL.getIndexSizeInBits(GEP->getPointerAddressSpace());
        SmallMapVector<Value *, APInt, 4> Variables;
        APInt Constant(Width, 0);
        if (!GEP->collectOffset(DL, Width, Variables, Constant))
            report_fatal_error("VMP: unsupported scalable GEP offset");
        IRBuilder<> Builder(GEP);
        Type *IndexTy = IntegerType::get(F.getContext(), Width);
        Value *Offset = ConstantInt::get(F.getContext(), Constant);
        for (auto &Term : Variables) {
            Value *Index = Builder.CreateSExtOrTrunc(Term.first, IndexTy);
            Value *Scaled = Builder.CreateMul(Index, ConstantInt::get(F.getContext(), Term.second));
            Offset = Builder.CreateAdd(Offset, Scaled);
        }
        auto *Bytes = GetElementPtrInst::Create(Type::getInt8Ty(F.getContext()),
                                                GEP->getPointerOperand(), {Offset});
        Builder.Insert(Bytes);
        Bytes->takeName(GEP);
        GEP->replaceAllUsesWith(Bytes);
        GEP->eraseFromParent();
    }
}

// Translator
bool GOVMTranslator::run(){
    if (isIRObfuscationDebugEnabled()) {
        errs() << "[Translator] Starting for function: " << F->getName() << "\n";
    }

    if (!prescan_supported_ir()) {
        return false;
    }
    bool loweredMemoryOps = lowerVMPMemoryOps(*F);
    auto failTranslation = [&]() {
        rollback_created_ir();
        // Never emit native expanded code while claiming VMP was skipped.
        if (loweredMemoryOps)
            report_fatal_error(Twine("VMP: translation failed after memory-operation lowering for ") +
                               F->getName());
        return false;
    };
    lowerVMGEPOffsets(*F, *modDataLayout);
    selectFusionCandidates();
    init();
    
    bool has_exception_handling = false;
    for(auto &BB : *F) {
        for(auto &I : BB) {
            if(isa<LandingPadInst>(&I)) {
                has_exception_handling = true;
                break;
            }
        }
        if(has_exception_handling) break;
    }
    
    if(has_exception_handling) {
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[Translator] Function has exception handling\n";
        }
    }
    
    curr_data_offset = 0;

    // if return not void, alloca a memory at offset 0
    if (!F->getReturnType()->isVoidTy()) {
        // 返回值存储在偏移量 0
        // 注意：不需要插入到 value_map，因为返回值没有对应的 Value*
        curr_data_offset += modDataLayout->getTypeAllocSize(F->getReturnType());
    }

    // parameter allocation
    if(!F->isVarArg()){
        for(auto arg = F->arg_begin(); arg != F->arg_end(); ++arg) {

            Value * tmparg = &*arg;
            insert_to_value_map(&value_map, tmparg, curr_data_offset);

            curr_data_offset += modDataLayout->getTypeAllocSize(tmparg->getType());
        }
    }
    
    // 确保数据段至少有最小大小（16字节），避免空数据段导致的内存访问问题
    if (curr_data_offset < 16) {
        curr_data_offset = 16;
    }

    // Align curr_data_offset to pointer alignment for subsequent allocations
    if (curr_data_offset % pointer_size != 0) {
        curr_data_offset += pointer_size - (curr_data_offset % pointer_size);
    }

    // traverse whole function
    int bb_count = 0;
    const int MAX_BASIC_BLOCKS = 10000;
    const int MAX_INSTRUCTIONS = 100000;
    int total_instructions = 0;
    
    // errs() << "[Translator] Data offset: " << curr_data_offset << ", starting traversal\n";
    
    for(auto bbl = F->begin(); bbl != F->end(); bbl++){
        
        if (bb_count >= MAX_BASIC_BLOCKS) {
            has_unsupported_instruction = true;
            return failTranslation();
        }

        BasicBlock * bb = &*bbl;
        // 用 operator[]= 覆盖赋值，而非 .insert()（对已存在键是 no-op）。PHI/BR 处理里
        // 对前向引用 BB 的 basicblock_map[bb] 读会把 {bb:0} 提前插入；若这里用 insert
        // 则真实偏移写不进去、该 BB 永远解析成 0 → 分支全跳 BB0 → 死循环。
        basicblock_map[bb] = (int)vm_code.size();

        uint32_t bb_offset = (uint32_t)vm_code.size();
        uint64_t bb_token = deriveBBToken(vm_function_key, bb_offset);
        uint32_t bb_tag = deriveBBTag(vm_function_key, bb_offset);
        uint64_t opcode_seed = deriveOpcodeSeed(bb_token);
        uint64_t vm_code_seed = deriveVMSeed(vm_function_key, bb_token);
        uint64_t chain_seed = deriveChainSeed(vm_function_key, bb_token, bb_offset);
        xorshift32_seed = opcode_seed;
        xorshift32_state = opcode_seed;
        std::vector<uint8_t> bb_header = pack(bb_tag, sizeof(uint32_t));
        vm_code.insert(vm_code.end(), bb_header.begin(), bb_header.end());
        uint32_t currbb_begin = (uint32_t)vm_code.size();

        std::vector<Instruction *> instructions_to_process;
        for(auto ins = bbl->begin(); ins != bbl->end(); ins++){
            instructions_to_process.push_back(&*ins);
        }
        
        // errs() << "[Translator] BB " << bb_count << " has " << instructions_to_process.size() << " instructions\n";
        
        for(Instruction *inst : instructions_to_process){

            if (total_instructions >= MAX_INSTRUCTIONS) {
                has_unsupported_instruction = true;
                return failTranslation();
            }
            
            if (!inst || inst->getParent() != bb) {
                continue;
            }

            std::vector<std::pair<unsigned, ConstantExpr *>> const_exprs;
            for (unsigned idx = 0; idx < inst->getNumOperands(); idx++) {
                if (ConstantExpr * Op = dyn_cast<ConstantExpr>(inst->getOperand(idx))) {
                    const_exprs.push_back(std::make_pair(idx, Op));
                }
            }
            
            for (auto &pair : const_exprs) {
                unsigned idx = pair.first;
                ConstantExpr *Op = pair.second;
                
                if (!inst || inst->getParent() != bb) {
                    break;
                }
                
                Instruction * const_inst = Op->getAsInstruction();
                
                if (isa<PHINode>(inst) && !isa<PHINode>(const_inst)) {
                    BasicBlock::iterator insertPos = bb->getFirstInsertionPt();
                    const_inst->insertBefore(insertPos);
                } else {
                    const_inst->insertBefore(inst->getIterator());
                }

                inst->setOperand(idx, const_inst);
                lowered_constexprs.emplace_back(inst, idx, Op, const_inst);

                handle_inst(const_inst);
            }
            
            if (inst && inst->getParent() == bb) {
                // errs() << "[Translator] Handling inst #" << total_instructions << ": " << inst->getOpcodeName() << "\n";
                const VMPFusionSpec *Fusion = nullptr;
                for (const VMPFusionSpec &Spec : fusion_specs) {
                    if (Spec.First == inst) {
                        Fusion = &Spec;
                        break;
                    }
                    if (Spec.Second == inst) {
                        Fusion = &Spec;
                        break;
                    }
                }
                if (Fusion && Fusion->First == inst) {
                    // The first operation is encoded as part of its adjacent
                    // dependent second operation.
                } else if (Fusion && Fusion->Second == inst)
                    handle_fused_binary(*Fusion);
                else if (!Fusion)
                    handle_inst(inst);
            }
            total_instructions++;
        }
        
        if (total_instructions >= MAX_INSTRUCTIONS) {
            has_unsupported_instruction = true;
            return failTranslation();
        }

        uint32_t currbb_end = vm_code.size();
        if (isIRObfuscationDebugEnabled() && bb_offset == 0) {
            errs() << "[VM_BB0_PLAINTEXT] begin=" << currbb_begin
                   << " end=" << currbb_end << " bytes=";
            uint32_t dump_end = std::min<uint32_t>(currbb_begin + 16, currbb_end);
            for (uint32_t idx = currbb_begin; idx < dump_end; ++idx) {
                errs() << format_hex_no_prefix(vm_code[idx], 2);
                if (idx + 1 != dump_end) errs() << " ";
            }
            errs() << "\n";
        }
        vm_code_seed_map.emplace_back(vm_code_seed, chain_seed, currbb_begin, currbb_end);
        bb_count++;
    }

    // fill br map
    for(auto it=br_map.rbegin(); it!=br_map.rend(); it++) {
        int code_pos = it->first;
        BasicBlock * target_bb = it->second;
        auto bb_it = basicblock_map.find(target_bb);
        if (bb_it != basicblock_map.end()) {
            uint32_t target_offset = bb_it->second;
            if (target_offset >= vm_code.size()) {
                target_offset = 0;
            }
            std::vector<uint8_t> bb_addr = pack(target_offset, pointer_size);
            if (code_pos + pointer_size <= (int)vm_code.size()) {
                std::copy(bb_addr.begin(), bb_addr.end(), vm_code.begin()+code_pos);
            }
        }
    }
    
    // fill phi bb_id map（PHI 各 incoming 的前驱 BB 偏移，机制同 br_map；
    // 前驱可能是回边 BB、emit PHI 时未知，故一律 emit 后回填）
    for(auto it=phi_bb_map.rbegin(); it!=phi_bb_map.rend(); it++) {
        int code_pos = it->first;
        BasicBlock * pred_bb = it->second;
        auto bb_it = basicblock_map.find(pred_bb);
        if (bb_it != basicblock_map.end()) {
            uint32_t off = bb_it->second;
            std::vector<uint8_t> bb_addr = pack(off, pointer_size);
            if (code_pos + pointer_size <= (int)vm_code.size()) {
                std::copy(bb_addr.begin(), bb_addr.end(), vm_code.begin()+code_pos);
            }
        }
    }

    // LLVM 21: Fill switch_map
    for(auto it=switch_map.rbegin(); it!=switch_map.rend(); it++) {
        int code_pos = std::get<0>(*it);
        BasicBlock * target_bb = std::get<1>(*it);
        auto bb_it = basicblock_map.find(target_bb);
        if (bb_it != basicblock_map.end()) {
            uint32_t target_offset = bb_it->second;
            if (target_offset >= vm_code.size()) {
                target_offset = 0;
            }
            std::vector<uint8_t> bb_addr = pack(target_offset, pointer_size);
            if (code_pos + pointer_size <= (int)vm_code.size()) {
                std::copy(bb_addr.begin(), bb_addr.end(), vm_code.begin()+code_pos);
            }
        }
    }

    /* vm_code finish */

    // errs() << "[Translator] Encrypting vm_code...\n";
    // encrypt vm_code with basicblock seed
    encrypt_vm_code();

    // errs() << "[Translator] Constructing gv...\n";
    construct_gv();

    // errs() << "[Translator] Handling callinst...\n";
    // handle callinst
    for (auto p: callinst_map) {
        handle_callinst(p.first, p.second);
    }

    // errs() << "[Translator] Finishing callinst_handler...\n";
    // callinst_handler fini
    finish_callinst_handler();

    // 检查是否遇到不支持的指令
    if (has_unsupported_instruction) {
        errs() << "[VMP Warning] Function '" << F->getName() << "' contains unsupported instructions.\n";
        errs() << "[VMP Warning] VMP protection has been skipped for this function.\n";
        return failTranslation();
    }

    lowered_constexprs.clear();
    // errs() << "[Translator] Done!\n";
    return true;  // 返回 true 表示成功处理
}



/* ********************************************************************
*   GOVMMODIFIER_H
***********************************************************************
*/

#define GOVMMODIFIER_DEBUG

/***
 * The main class that modify the callsite of vm-function.
 */
class GOVMModifier {

    public:
        GOVMModifier(Function * F, std::map<GlobalValue *, int> *gv_value_map,
                     std::map<int, GEPInfo> *gep_info_map, std::map<int, BlockAddressInfo> *blockaddress_info_map,
                     std::map<Value *, int> *value_map,
                     GlobalVariable *gv_data_seg, GlobalVariable *gv_code_seg,
                     GlobalVariable *ip, GlobalVariable *data_seg_addr,
                     GlobalVariable *code_seg_addr,
                     GlobalVariable *dispatch_code_seg_addr,
                     GlobalVariable *exception_thrown_gv,
                     GlobalVariable *exception_ptr_gv,
                     GlobalVariable *exception_selector_gv,
                     GlobalVariable *vm_block_chain_state_gv,
                     GlobalVariable *expected_bb_token_gv,
                     GlobalVariable *vm_function_key_gv,
                     GlobalVariable *opcode_xorshift32_state_gv,
                     GlobalVariable *vm_code_state_gv,
                     uint64_t vm_function_key,
                     Function *govm_interpreter,
                     Function *resume_unwind_helper,
                     int data_seg_size) {
            this->Mod = F->getParent();
            this->F = F;
            this->modDataLayout = const_cast<DataLayout *>(&this->Mod->getDataLayout());
            this->gv_value_map = gv_value_map;
            this->gep_info_map = gep_info_map;
            this->blockaddress_info_map = blockaddress_info_map;
            this->value_map = value_map;
            this->gv_data_seg = gv_data_seg;
            this->gv_code_seg = gv_code_seg;
            this->ip = ip;
            this->data_seg_addr = data_seg_addr;
            this->code_seg_addr = code_seg_addr;
            this->dispatch_code_seg_addr = dispatch_code_seg_addr;
            this->exception_thrown_gv = exception_thrown_gv;
            this->exception_ptr_gv = exception_ptr_gv;
            this->exception_selector_gv = exception_selector_gv;
            this->vm_block_chain_state_gv = vm_block_chain_state_gv;
            this->expected_bb_token_gv = expected_bb_token_gv;
            this->vm_function_key_gv = vm_function_key_gv;
            this->opcode_xorshift32_state_gv = opcode_xorshift32_state_gv;
            this->vm_code_state_gv = vm_code_state_gv;
            this->vm_function_key = vm_function_key;
            this->govm_interpreter = govm_interpreter;
            this->resume_unwind_helper = resume_unwind_helper;
            this->data_seg_size = data_seg_size;
        }

        Module * Mod;
        Function * F;
        DataLayout * modDataLayout;

        std::map<GlobalValue *, int> *gv_value_map;
        std::map<int, GEPInfo> *gep_info_map;
        std::map<int, BlockAddressInfo> *blockaddress_info_map;
        std::map<Value *, int> *value_map;

        GlobalVariable *gv_data_seg;
        GlobalVariable *gv_code_seg;
        GlobalVariable *ip;
        GlobalVariable *data_seg_addr;
        GlobalVariable *code_seg_addr;
        GlobalVariable *dispatch_code_seg_addr;
        GlobalVariable *exception_thrown_gv;
        GlobalVariable *exception_ptr_gv;
        GlobalVariable *exception_selector_gv;
        GlobalVariable *vm_block_chain_state_gv;
        GlobalVariable *expected_bb_token_gv;
        GlobalVariable *vm_function_key_gv;
        GlobalVariable *opcode_xorshift32_state_gv;
        GlobalVariable *vm_code_state_gv;
        uint64_t vm_function_key;
        Function *govm_interpreter;
        Function *resume_unwind_helper;
        int data_seg_size;


        virtual void run ();


};



/* ********************************************************************
*   GOVMMODIFIER_CPP
***********************************************************************
*/

void GOVMModifier::run() {

    // 仅原函数声明不会展开 C++ 异常时借用；其余保留固定驻留，避免未知出口泄漏引用。
    const bool qsegLease = F->doesNotThrow();

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier] Starting run() for function: " << F->getName() << "\n";
    }

    // 第二步改为强制内联，让 wrapper 尽量并回调用点。
    F->removeFnAttr(Attribute::OptimizeNone);
    F->removeFnAttr(Attribute::NoInline);
    F->addFnAttr(Attribute::AlwaysInline);
    // 标记为 VMP 成果物，供后续 pass（如 Flattening）精确跳过：wrapper 仅是设置 VM
    // 环境并调用 vm_interpreter 的 trampoline，真正逻辑已在字节码中，对其再扁平化无
    // 保护价值，且因 AlwaysInline 会在每个调用点膨胀。解释器/派发/anchor 另有
    // .AProtect.* 段名兜底，唯独 wrapper 保留原段名，故必须在此显式打标。
    F->addFnAttr("aproc-vmp-artifact");

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Added alwaysinline attribute for wrapper folding\n";
    }

    std::string orig_name = F->getName().str();

    if (!blockaddress_info_map->empty()) {
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[GOVMModifier]   Cloning blockaddress anchor function for " << F->getName() << "\n";
        }

        Function *BlockAddrAnchor = Function::Create(
            F->getFunctionType(),
            GlobalValue::InternalLinkage,
            orig_name + "_blockaddr_anchor",
            Mod);
        BlockAddrAnchor->setCallingConv(F->getCallingConv());
        BlockAddrAnchor->setSection(".AProtect.text");
        BlockAddrAnchor->copyAttributesFrom(F);
        BlockAddrAnchor->removeFnAttr(Attribute::AlwaysInline);

        ValueToValueMapTy BlockAddrVMap;
        Function::arg_iterator DestI = BlockAddrAnchor->arg_begin();
        for (const Argument &I : F->args()) {
            DestI->setName(I.getName());
            BlockAddrVMap[&I] = &*DestI++;
        }

        SmallVector<ReturnInst *, 8> returns;
        CloneFunctionInto(BlockAddrAnchor, F, BlockAddrVMap, CloneFunctionChangeType::DifferentModule, returns);

        for (auto &entry : *blockaddress_info_map) {
            BlockAddress *OldBA = entry.second.BA;
            auto mappedBB = BlockAddrVMap.find(OldBA->getBasicBlock());
            if (mappedBB == BlockAddrVMap.end()) {
                continue;
            }

            BasicBlock *NewBB = cast<BasicBlock>(mappedBB->second);
            BlockAddress *NewBA = BlockAddress::get(BlockAddrAnchor, NewBB);
            OldBA->replaceAllUsesWith(NewBA);
            entry.second.BA = NewBA;
        }
    }
    
    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Deleting function body...\n";
    }
    F->deleteBody();
    
    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Creating new basic block...\n";
    }
    BasicBlock* body_bbl = BasicBlock::Create(this->Mod->getContext(), "entry", F);
    IRBuilder<> irbuilder(body_bbl);

    Value *previousFrame = irbuilder.CreateLoad(gv_data_seg->getValueType(),
                                                gv_data_seg, "vm_previous_frame");
    auto *frameType = ArrayType::get(Type::getInt8Ty(Mod->getContext()), data_seg_size);
    AllocaInst *dataFrame = irbuilder.CreateAlloca(frameType, nullptr, "vm_data_frame");
    dataFrame->setAlignment(Align(16));
    irbuilder.CreateMemSet(dataFrame, irbuilder.getInt8(0), data_seg_size, Align(16));
    irbuilder.CreateStore(dataFrame, gv_data_seg);

    assert(!F->isVarArg());

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Processing arguments...\n";
    }
    std::vector<pair<Value*, int>> args_map;
    int arg_offset = 0;
    if (!F->getReturnType()->isVoidTy()) {
        arg_offset += modDataLayout->getTypeAllocSize(F->getReturnType());
    }

    std::map<int, std::pair<Value*, int>> wrapper_arg_to_orig;
    int wrapper_arg_idx = 0;
    for (auto arg = F->arg_begin(); arg != F->arg_end(); arg++, wrapper_arg_idx++) {
        Value *tmparg = &*arg;
        
        if (value_map->find(tmparg) != value_map->end()) {
            int orig_offset = (*value_map)[tmparg];
            wrapper_arg_to_orig[wrapper_arg_idx] = std::make_pair(tmparg, orig_offset);
        }
        
        arg_offset += modDataLayout->getTypeAllocSize(tmparg->getType());
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Storing global variable addresses (gv_value_map size=" << gv_value_map->size() << ")...\n";
    }
    for (auto p: *gv_value_map) {
        GlobalValue *gv = p.first;
        int offset = p.second;

        Value * gv_addr_int = irbuilder.CreatePtrToInt(gv,Type::getInt64Ty(Mod->getContext()));

        Value * offset_value = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), offset);
        Value * gepinst = irbuilder.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, offset_value);

        Value * ptr = irbuilder.CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));

        irbuilder.CreateStore(gv_addr_int, ptr);
    }

    // 存储 GEP 的结果地址
    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Storing GEP result addresses (gep_info_map size=" << gep_info_map->size() << ")...\n";
    }
    for (auto p: *gep_info_map) {
        int data_offset = p.first;
        GEPInfo info = p.second;

        errs() << "[GOVMModifier]   Processing GEP: data_offset=" << data_offset
               << ", GV=" << info.GV->getName() << ", gep_offset=" << info.gep_offset << "\n";

        // 获取全局变量的地址
        Value * gv_addr_int = irbuilder.CreatePtrToInt(info.GV, Type::getInt64Ty(Mod->getContext()));

        // 计算 GEP 结果地址
        Value * offset_int = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), info.gep_offset);
        Value * result_addr = irbuilder.CreateAdd(gv_addr_int, offset_int);

        // 存储结果地址到 data_seg
        Value * data_offset_val = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), data_offset);
        Value * gepinst = irbuilder.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, data_offset_val);
        Value * ptr = irbuilder.CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));
        irbuilder.CreateStore(result_addr, ptr);

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[GOVMModifier]     Stored GEP result at data_seg[" << data_offset << "]\n";
        }
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Storing BlockAddress values (blockaddress_info_map size="
               << blockaddress_info_map->size() << ")...\n";
    }
    for (auto p : *blockaddress_info_map) {
        int data_offset = p.first;
        BlockAddress *BA = p.second.BA;

        Value *ba_addr_int = irbuilder.CreatePtrToInt(BA, Type::getInt64Ty(Mod->getContext()));
        Value *offset_value = ConstantInt::get(Type::getInt64Ty(Mod->getContext()), data_offset);
        Value *gepinst = irbuilder.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, offset_value);
        Value *ptr = irbuilder.CreatePointerCast(gepinst, PointerType::get(Mod->getContext(), 0));
        irbuilder.CreateStore(ba_addr_int, ptr);
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Processing argument mappings...\n";
    }
    int temp_arg_idx = 0;
    for (auto arg = F->arg_begin(); arg != F->arg_end(); arg++, temp_arg_idx++) {
        Value *tmparg = &*arg;
        
        auto it = wrapper_arg_to_orig.find(temp_arg_idx);
        if (it == wrapper_arg_to_orig.end()) {
            continue;
        }
        
        Value *paramPtr = irbuilder.CreateAlloca(tmparg->getType());
        irbuilder.CreateStore(tmparg, paramPtr);
        Value *currvalue = irbuilder.CreateLoad(tmparg->getType(), paramPtr);
        
        int offset = it->second.second;
        
        Value * const_curr_value_offset = ConstantInt::get(Type::getInt64Ty(F->getContext()), offset);
        Value * gepinst = irbuilder.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, const_curr_value_offset);

        Value * ptr = irbuilder.CreatePointerCast(gepinst, PointerType::get(F->getContext(), 0));
        
        irbuilder.CreateStore(currvalue, ptr);
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Setting data_seg_addr and code_seg_addr...\n";
    }


    Value * data_seg_ptr2int = irbuilder.CreatePtrToInt(dataFrame, Type::getInt64Ty(Mod->getContext()));
    irbuilder.CreateStore(data_seg_ptr2int, data_seg_addr);
    setSegmentLifetime(*F, gv_code_seg, qsegLease);
    Value * code_seg_ptr2int = irbuilder.CreatePtrToInt(segmentVMData(irbuilder, gv_code_seg, qsegLease), Type::getInt64Ty(Mod->getContext()));
    irbuilder.CreateStore(code_seg_ptr2int, code_seg_addr);
    irbuilder.CreateStore(irbuilder.CreatePtrToInt(gv_code_seg, Type::getInt64Ty(Mod->getContext())), dispatch_code_seg_addr);

    StoreInst *ndkp_vmkey_store = irbuilder.CreateStore(ConstantInt::get(Type::getInt64Ty(Mod->getContext()), vm_function_key), vm_function_key_gv);
    // 打 !ndkp.vmpkey.entry 标记：供 CertBind（-irobf-cert-bind）按标记命中此入口桩密钥常量
    // 存并"包裹当前值"折入 APK 签名证书混合值。即便 SelfCheck 已就地把值改成非常量，标记仍
    // 在，故 CertBind 与 SelfCheck 的密钥折入可顺序无关地叠加（标记名见 CertBind.h）。
    ndkp_vmkey_store->setMetadata(NdkpVmpKeyEntryMD, MDNode::get(Mod->getContext(), {}));

    // 重置 ip 为 0，确保每次调用都从函数开头执行
    irbuilder.CreateStore(ConstantInt::get(Type::getInt32Ty(Mod->getContext()), 0), ip);
    irbuilder.CreateStore(ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0), vm_block_chain_state_gv);
    irbuilder.CreateStore(ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0), expected_bb_token_gv);
    irbuilder.CreateStore(ConstantInt::get(Type::getInt8Ty(Mod->getContext()), 0), exception_thrown_gv);
    irbuilder.CreateStore(ConstantPointerNull::get(PointerType::get(Mod->getContext(), 0)), exception_ptr_gv);
    irbuilder.CreateStore(ConstantInt::get(Type::getInt32Ty(Mod->getContext()), 0), exception_selector_gv);

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Creating call to vm_interpreter...\n";
    }
    irbuilder.CreateCall(govm_interpreter);

    // 在正常返回和 VM 记录的异常传播分支之前归还；递归各层分别持有引用。
    if (qsegLease) releaseVMData(irbuilder, gv_code_seg);

    BasicBlock *normalReturnBB = BasicBlock::Create(this->Mod->getContext(), "vm_normal_return", F);
    BasicBlock *resumeExceptionBB = BasicBlock::Create(this->Mod->getContext(), "vm_resume_exception", F);
    Value *exceptionThrownFlag = irbuilder.CreateLoad(Type::getInt8Ty(Mod->getContext()), exception_thrown_gv);
    Value *hasUnhandledException = irbuilder.CreateICmpNE(
        exceptionThrownFlag,
        ConstantInt::get(Type::getInt8Ty(Mod->getContext()), 0));
    irbuilder.CreateCondBr(hasUnhandledException, resumeExceptionBB, normalReturnBB);

    IRBuilder<> normalBuilder(normalReturnBB);

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMModifier]   Creating return...\n";
    }

    if (!F->getReturnType()->isVoidTy()) {
        ConstantInt *Zero = ConstantInt::get(Type::getInt64Ty(F->getContext()), 0);
        Value * gepinst = normalBuilder.CreateGEP(Type::getInt8Ty(Mod->getContext()), dataFrame, Zero);
        Value * ptr = normalBuilder.CreatePointerCast(gepinst, PointerType::get(F->getContext(), 0));
        Value * retval = normalBuilder.CreateLoad(F->getReturnType(), ptr);
        normalBuilder.CreateStore(previousFrame, gv_data_seg);
        normalBuilder.CreateRet(retval);
    }
    else {
        normalBuilder.CreateStore(previousFrame, gv_data_seg);
        normalBuilder.CreateRetVoid();
    }

    IRBuilder<> resumeBuilder(resumeExceptionBB);
    Value *resumeExceptionPtr = resumeBuilder.CreateLoad(PointerType::get(Mod->getContext(), 0), exception_ptr_gv);
    resumeBuilder.CreateStore(previousFrame, gv_data_seg);
    resumeBuilder.CreateCall(resume_unwind_helper, {resumeExceptionPtr});
    resumeBuilder.CreateUnreachable();
}



/* ********************************************************************
*   GOVMINTERPRETER_H
***********************************************************************
*/

#define GOVMINTERPRETER_DEBUG


/***
 * The main class that construct the interpreter of vm-function.
 */
class GOVMInterpreter {
    
    public:
        GOVMInterpreter(Function * F, Function * callinst_handler, 
                        GlobalVariable *gv_data_seg, GlobalVariable *gv_code_seg,
                        GlobalVariable *ip, GlobalVariable *data_seg_addr, 
                        GlobalVariable *code_seg_addr,
                        GlobalVariable *exc_thrown_gv,
                        GlobalVariable *exc_ptr_gv,
                        GlobalVariable *exc_sel_gv) {
            this->Mod = F->getParent();
            this->F = F;
            this->modDataLayout = const_cast<DataLayout *>(&this->Mod->getDataLayout());
            this->callinst_handler = callinst_handler;
            this->gv_data_seg = gv_data_seg;
            this->gv_code_seg = gv_code_seg;
            this->ip = ip;
            this->data_seg_addr = data_seg_addr;
            this->code_seg_addr = code_seg_addr;
            this->exc_thrown_gv = exc_thrown_gv;
            this->exc_ptr_gv = exc_ptr_gv;
            this->exc_sel_gv = exc_sel_gv;

            construct_gv();
        }

        Module * Mod;
        Function * F;
        DataLayout * modDataLayout;

        Function *callinst_handler;

        GlobalVariable *dispatch_code_seg_addr;
        GlobalVariable *gv_data_seg;
        GlobalVariable *gv_code_seg;
        GlobalVariable *ip;
        GlobalVariable *data_seg_addr;
        GlobalVariable *code_seg_addr;
        GlobalVariable *pointer_size_gv;
        GlobalVariable *opcode_xorshift32_state;
        GlobalVariable *vm_code_state;
        GlobalVariable *vm_function_key_gv;
        GlobalVariable *vm_block_chain_state_gv;
        GlobalVariable *expected_bb_token_gv;
        GlobalVariable *exc_thrown_gv;
        GlobalVariable *exc_ptr_gv;
        GlobalVariable *exc_sel_gv;
        GlobalVariable *last_bb_gv;
        GlobalVariable *curr_bb_gv;
        GlobalVariable *vmp_debug_enabled_gv;  // Debug mode control

        virtual void run ();
        virtual void construct_gv ();
        GlobalVariable *get_vm_block_chain_state_gv() { return vm_block_chain_state_gv; }
        GlobalVariable *get_expected_bb_token_gv() { return expected_bb_token_gv; }
        GlobalVariable *get_vm_function_key_gv() { return vm_function_key_gv; }
        GlobalVariable *get_dispatch_code_seg_addr_gv() { return dispatch_code_seg_addr; }
        GlobalVariable *get_opcode_xorshift32_state_gv() { return opcode_xorshift32_state; }
        GlobalVariable *get_vm_code_state_gv() { return vm_code_state; }


        Module *llvm_parse_bitcode_from_string()
        {
            // Use the new binary_ir_data array
            std::vector<char> binary_ir = get_binary_ir();
            
            StringRef str_ref(binary_ir.data(), binary_ir.size());
            MemoryBufferRef buf_ref = MemoryBufferRef(str_ref, "aVMPInterpreter.bc");
            
            // Try parseBitcodeFile first (more reliable for embedded bitcode)
            Expected<std::unique_ptr<Module>> ModuleOrErr = parseBitcodeFile(buf_ref, Mod->getContext());
            if (!ModuleOrErr) {
                return nullptr;
            }
            
            return ModuleOrErr.get().release();
        }

        Module *llvm_parse_bitcode()
        {
            SMDiagnostic Err;
            // LLVMContext *LLVMCtx = new LLVMContext();
            LLVMContext *LLVMCtx = &Mod->getContext();          // match Mod context
            unique_ptr<Module> M = parseIRFile("../c-implement/govm.bc", Err, *LLVMCtx);
            return M.release();
        }

};


#define IS_INLINE_FUNC

// memcpy functions: for points to and taint propagation.
const std::set<std::string> interpreter_function_names{
#ifndef IS_INLINE_FUNC
                                                        "xorshift32",
                                                        "get_byte_code",
                                                        "get_xorshift_seed",
                                                        "unpack_code",
                                                        "unpack_data",
                                                        "unpack_addr",
                                                        "pack_store_addr", 
                                                        "get_value_with_size", 
                                                        "get_value",
                                                        "alloca_handler",
                                                        "load_handler",
                                                        "store_handler",
                                                        "binaryOperator_handler",
                                                        "gep_handler",
                                                        "cmp_handler",
                                                        "cast_handler",
                                                        "br_handler",
                                                        "return_handler",
                                                        "get_opcode",
#endif
                                                        "splitmix64Next",
                                                        "load32_le",
                                                        "store32_le",
                                                        "chacha_rotl32",
                                                        "chacha20_block",
                                                        "derive_chacha_material",
                                                        "vmp_schedule_bitrev6",
                                                        "vmp_schedule_rotl6",
                                                        "vmp_schedule_seed",
                                                        "vmp_schedule_index",
                                                        "vmp_schedule_mask",
                                                        "chacha20_byte_at",
                                                        "vm_layout_mix64",
                                                        "vm_prepare_layout_variant",
                                                        "vm_trace_encode_payload",
                                                        "vm_trace_decode_payload",
                                                        "vm_debug_layout_value",
                                                        "vm_debug_log_stdio_entry",
                                                        "vm_debug_log_ip_stage",
                                                        "vm_debug_log_u32_stage",
                                                        "vm_trace_push",
                                                        "vm_dump_fault_context",
                                                        "call_handler_with_exception_handling",
                                                        "vmp_report_and_kill",
                                                        "__clang_call_terminate",
                                                        "get_aggregate_addr",
                                                        "vmp_resume_unwind",
                                                        "vm_interpreter",
                                                        "vm_interpreter_callinst_dispatch"      // only for check annotation

                                                        };



// check targetfunction is c-implement functions
        bool is_interpreter_function(Function *targetFunction) {
            if(!targetFunction->isDeclaration() && targetFunction->hasName()) {
                std::string func_name = targetFunction->getName().str();
                // errs() << "is_interpreter_function: " << func_name << "\n";
                for (const std::string &curr_func: interpreter_function_names) {
                    if (func_name.find(curr_func.c_str()) != std::string::npos) {
                    // if (targetFunction->getName().str() == curr_func.c_str()) {
                        // 排除callinst_dispatch函数，因为它是在当前模块中创建的，不是解释器模块中的
                        if (func_name.find("vm_interpreter_callinst_dispatch") != std::string::npos) {
                            return false;
                        }
                        return true;
                    }
                }
            }
            return false;
        }
        std::string get_vm_function_name(Function *targetFunction) {
            if(!targetFunction->isDeclaration() && targetFunction->hasName()) {
                std::string func_name = targetFunction->getName().str();
                // errs() << "is_interpreter_function: " << func_name << "\n";
                for (const std::string &curr_func: interpreter_function_names) {
                    size_t pos = func_name.find(curr_func.c_str());
                    if (pos != std::string::npos) {
                        if (func_name.length() <= pos+curr_func.length()) {
                            // just vm function self
                            return func_name;
                        } else {
                            return func_name.substr(pos+curr_func.length()+1);
                        }
                    }
                }
            }
            return "";
        }


/* ********************************************************************
*   GOVMINTERPRETER_CPP
***********************************************************************
*/

static GlobalVariable *getOrCreateSharedGV(Module *M, Type *Ty, Constant *Init,
                                            StringRef Name) {
    if (GlobalVariable *GV = M->getGlobalVariable(Name, true)) {
        return GV;
    }
    GlobalVariable *GV = new GlobalVariable(*M, Ty, false, GlobalValue::InternalLinkage,
                                            Init, Name);
    GV->setThreadLocalMode(GlobalVariable::GeneralDynamicTLSModel);
    // Use the target's TLS sections; mixing TLS and ordinary .AProtect.data is invalid.
    return GV;
}

void GOVMInterpreter::construct_gv() {
    unsigned ptr_size = modDataLayout->getPointerSize();
    dispatch_code_seg_addr = getOrCreateSharedGV(
        Mod, Type::getInt64Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
        "vmp_shared_dispatch_code_seg_addr");

    pointer_size_gv = getOrCreateSharedGV(
        Mod, Type::getInt32Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt32Ty(Mod->getContext()), ptr_size),
        "vmp_shared_pointer_size");

    opcode_xorshift32_state = getOrCreateSharedGV(
        Mod, Type::getInt64Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
        "vmp_shared_opcode_xorshift32_state");

    vm_code_state = getOrCreateSharedGV(
        Mod, Type::getInt64Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
        "vmp_shared_vm_code_state");

    vm_function_key_gv = getOrCreateSharedGV(
        Mod, Type::getInt64Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
        "vmp_shared_vm_function_key");

    vm_block_chain_state_gv = getOrCreateSharedGV(
        Mod, Type::getInt64Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
        "vmp_shared_vm_block_chain_state");

    expected_bb_token_gv = getOrCreateSharedGV(
        Mod, Type::getInt64Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
        "vmp_shared_expected_bb_token");

    assert(exc_thrown_gv && "missing shared exception_thrown global");
    assert(exc_ptr_gv && "missing shared exception_ptr global");
    assert(exc_sel_gv && "missing shared exception_selector global");

    last_bb_gv = getOrCreateSharedGV(
        Mod, Type::getInt64Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
        "vmp_shared_last_br_from_bb_id");

    curr_bb_gv = getOrCreateSharedGV(
        Mod, Type::getInt64Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt64Ty(Mod->getContext()), 0),
        "vmp_shared_current_bb_id");

    uint8_t debug_enabled = isIRObfuscationDebugEnabled() ? 1 : 0;
    vmp_debug_enabled_gv = getOrCreateSharedGV(
        Mod, Type::getInt8Ty(Mod->getContext()),
        ConstantInt::get(Type::getInt8Ty(Mod->getContext()), debug_enabled),
        "vmp_shared_debug_enabled");
}

// Function *govm_interpreter;

// Release 模式（未开 -irobf-debug）去除解释器里 3 个运行期门控的调试串 helper 及其
// 落在 .rodata 的字面量。默认解释器配置（VM_ENABLE_DEBUG_TRACE=0）下，这 3 个 helper
// 是仅存的调试串来源：`[vm-debug]…` 格式串（在 helper 体内）+ stage 令牌（"vm-entry"/
// "get-byte-after-chacha"/"vm-new-bb-enter" 等，作为调用点实参传入）。它们被 vmp_debug_enabled
// 运行期守卫置零后静默，但字符串常量始终编入 .rodata。VMP 在 OptimizerLast 运行、其后无
// 必然的 GlobalDCE，故必须在此显式删除。
static void stripVmpDebugStrings(Module *Mod) {
    // 解释器是 C++ TU，这 3 个 static helper 的符号名被 C++ 修饰（如
    // _ZL24vm_debug_log_stdio_entryPKc），精确名 getFunction 找不到，故按子串匹配。
    // 修饰名均含 "vm_debug_log_"；vm_debug_layout_* 含的是 "vm_debug_layout" 不误命中。
    SmallVector<Function *, 4> Helpers;
    for (Function &Fn : *Mod)
        if (Fn.getName().contains("vm_debug_log_"))
            Helpers.push_back(&Fn);

    SmallVector<GlobalVariable *, 32> MaybeDead;
    auto noteOperand = [&](Value *V) {
        if (auto *GV = dyn_cast<GlobalVariable>(V->stripPointerCasts()))
            MaybeDead.push_back(GV);
    };
    for (Function *H : Helpers) {
        // 收集全部调用点（先快照，勿边遍历 users() 边删）。
        SmallVector<CallBase *, 16> Calls;
        for (User *U : H->users())
            if (auto *CB = dyn_cast<CallBase>(U))
                if (CB->getCalledFunction() == H)
                    Calls.push_back(CB);

        // 删除前先记录死串候选：
        //  (a) helper 体内引用的常量全局 —— `[vm-debug]…` 格式串；
        //  (b) 各调用点的指针实参 —— stage 令牌（调用点实参，不在 helper 体内）。
        for (Instruction &I : instructions(*H))
            for (Use &Op : I.operands())
                noteOperand(Op.get());
        for (CallBase *CB : Calls)
            for (Use &A : CB->args())
                if (A.get()->getType()->isPointerTy())
                    noteOperand(A.get());

        for (CallBase *CB : Calls)
            CB->eraseFromParent(); // helper 返回 void，无需 RAUW。

        H->removeDeadConstantUsers();
        if (H->use_empty())
            H->eraseFromParent();
    }

    // 回收因上面删除而变死的字面量全局。保守：仅删 private/internal 的常量且无使用者。
    for (GlobalVariable *GV : MaybeDead) {
        if (!GV->getParent())
            continue; // 已被删（候选可能重复）。
        GV->removeDeadConstantUsers();
        if (GV->use_empty() && GV->isConstant() && GV->hasLocalLinkage())
            GV->eraseFromParent();
    }
}

// Create debug print function using IRBuilder (like IdaDetect does)
// Uses integer ID instead of string to avoid string constant cloning issues
// If debug is disabled, creates a no-op function
static Function* createVmpDebugId(Module *M, bool debug_enabled, std::string funcName = "vmp_debug_id") {
    LLVMContext &Ctx = M->getContext();
    Type *VoidTy = Type::getVoidTy(Ctx);
    Type *Int32Ty = Type::getInt32Ty(Ctx);
    Type *Int64Ty = Type::getInt64Ty(Ctx);
    PointerType *CharPtrTy = PointerType::get(Ctx, 0);
    
    FunctionType *FuncTy = FunctionType::get(VoidTy, {Int32Ty, Int64Ty}, false);
    Function *Func = Function::Create(
        FuncTy,
        GlobalValue::InternalLinkage,
        M->getDataLayout().getProgramAddressSpace(),
        funcName,
        M
    );
    
    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "entry", Func);
    IRBuilder<> Builder(EntryBB);
    
    if (!debug_enabled) {
        // Debug disabled: create no-op function
        Builder.CreateRetVoid();
        return Func;
    }
    
    // Debug enabled: create switch-based debug output
    BasicBlock *NewBBBlock = BasicBlock::Create(Ctx, "new_bb", Func);
    BasicBlock *OpcodeBlock = BasicBlock::Create(Ctx, "opcode", Func);
    BasicBlock *CmpBlock = BasicBlock::Create(Ctx, "cmp", Func);
    BasicBlock *DefaultBlock = BasicBlock::Create(Ctx, "default", Func);
    
    Value *Id = Func->arg_begin();
    Value *Val = Func->arg_begin() + 1;
    
    // Switch on ID
    SwitchInst *Switch = Builder.CreateSwitch(Id, DefaultBlock, 10);
    Switch->addCase(cast<ConstantInt>(ConstantInt::get(Int32Ty, 1)), NewBBBlock);
    Switch->addCase(cast<ConstantInt>(ConstantInt::get(Int32Ty, 2)), OpcodeBlock);
    Switch->addCase(cast<ConstantInt>(ConstantInt::get(Int32Ty, 3)), CmpBlock);
    
    // Get printf
    FunctionCallee PrintfFunc = M->getOrInsertFunction(
        "printf",
        FunctionType::get(Int32Ty, {CharPtrTy}, true)
    );
    
    // New BB block: printf("[BB] IP=%ld\n", val)
    IRBuilder<> NewBBBuilder(NewBBBlock);
    Constant *NewBBStr = ConstantDataArray::getString(Ctx, "[BB] IP=%ld\n");
    GlobalVariable *NewBBGV = new GlobalVariable(
        *M, NewBBStr->getType(), true,
        GlobalValue::PrivateLinkage, NewBBStr, ".vmp.dbg.bb"
    );
    NewBBBuilder.CreateCall(PrintfFunc, {
        ConstantExpr::getBitCast(NewBBGV, CharPtrTy), Val
    });
    NewBBBuilder.CreateBr(DefaultBlock);
    
    // Opcode block: printf("[OP] %ld\n", val)
    IRBuilder<> OpcodeBuilder(OpcodeBlock);
    Constant *OpcodeStr = ConstantDataArray::getString(Ctx, "[OP] %ld\n");
    GlobalVariable *OpcodeGV = new GlobalVariable(
        *M, OpcodeStr->getType(), true,
        GlobalValue::PrivateLinkage, OpcodeStr, ".vmp.dbg.op"
    );
    OpcodeBuilder.CreateCall(PrintfFunc, {
        ConstantExpr::getBitCast(OpcodeGV, CharPtrTy), Val
    });
    OpcodeBuilder.CreateBr(DefaultBlock);
    
    // CMP block: printf("[CMP] pred=%ld\n", val)
    IRBuilder<> CmpBuilder(CmpBlock);
    Constant *CmpStr = ConstantDataArray::getString(Ctx, "[CMP] pred=%ld\n");
    GlobalVariable *CmpGV = new GlobalVariable(
        *M, CmpStr->getType(), true,
        GlobalValue::PrivateLinkage, CmpStr, ".vmp.dbg.cmp"
    );
    CmpBuilder.CreateCall(PrintfFunc, {
        ConstantExpr::getBitCast(CmpGV, CharPtrTy), Val
    });
    CmpBuilder.CreateBr(DefaultBlock);
    
    // Default block: just return
    IRBuilder<> DefaultBuilder(DefaultBlock);
    DefaultBuilder.CreateRetVoid();
    
    return Func;
}

static std::string vmpHex64(uint64_t Value) {
    static const char Hex[] = "0123456789abcdef";
    std::string Out;
    Out.reserve(16);
    for (int Shift = 60; Shift >= 0; Shift -= 4) {
        Out.push_back(Hex[(Value >> Shift) & 0xFULL]);
    }
    return Out;
}

static std::string vmpMakeSafeSymbolSuffix(StringRef Name, uint64_t Key) {
    std::string Suffix;
    Suffix.reserve(Name.size() + 24);
    for (char C : Name) {
        bool Keep = (C >= 'a' && C <= 'z') ||
                    (C >= 'A' && C <= 'Z') ||
                    (C >= '0' && C <= '9') ||
                    C == '_' || C == '$' || C == '.';
        Suffix.push_back(Keep ? C : '_');
    }
    if (Suffix.empty()) {
        Suffix = "anon";
    }
    Suffix += "_k";
    Suffix += vmpHex64(Key);
    return Suffix;
}

struct VMPDispatchCase {
    ConstantInt *Value;
    BasicBlock *Dest;
};

static SwitchInst *findVmOpcodeDispatchSwitch(Function *F) {
    if (!F) {
        return nullptr;
    }

    for (Instruction &I : instructions(F)) {
        SwitchInst *SI = dyn_cast<SwitchInst>(&I);
        if (!SI) {
            continue;
        }
        if (!SI->getCondition()->getType()->isIntegerTy(8)) {
            continue;
        }

        bool Seen[OP_TOTAL + 1] = {};
        unsigned Matched = 0;
        for (auto CaseIt = SI->case_begin(); CaseIt != SI->case_end(); ++CaseIt) {
            ConstantInt *CaseValue = CaseIt->getCaseValue();
            if (!CaseValue) {
                continue;
            }
            uint64_t Opcode = CaseValue->getZExtValue();
            if (Opcode <= OP_TOTAL && !Seen[Opcode]) {
                Seen[Opcode] = true;
                ++Matched;
            }
        }

        if (Matched >= OP_TOTAL) {
            return SI;
        }
    }

    return nullptr;
}

static void addPhiIncomingForNewDispatchPred(BasicBlock *Dest,
                                             BasicBlock *OldPred,
                                             BasicBlock *NewPred) {
    if (!Dest || !OldPred || !NewPred) {
        return;
    }

    for (PHINode &PN : Dest->phis()) {
        Value *Incoming = nullptr;
        for (unsigned I = 0, E = PN.getNumIncomingValues(); I != E; ++I) {
            if (PN.getIncomingBlock(I) == OldPred) {
                Incoming = PN.getIncomingValue(I);
                break;
            }
        }
        if (!Incoming) {
            report_fatal_error("VMP: PHI is missing its original dispatch edge");
        }

        PN.addIncoming(Incoming, NewPred);

        int NewIndex = PN.getBasicBlockIndex(NewPred);
        if (NewIndex < 0 || PN.getIncomingValue((unsigned)NewIndex) != Incoming) {
            report_fatal_error("VMP: failed to add fused continuation PHI incoming");
        }
    }
}

static void removePhiIncomingForOldDispatchPred(BasicBlock *Dest,
                                                BasicBlock *OldPred) {
    if (!Dest || !OldPred) {
        return;
    }

    for (PHINode &PN : Dest->phis()) {
        while (true) {
            int Index = PN.getBasicBlockIndex(OldPred);
            if (Index < 0) {
                break;
            }
            PN.removeIncomingValue((unsigned)Index, false);
        }
    }
}

static bool switchHasSuccessor(const SwitchInst *SI, BasicBlock *Dest) {
    if (!SI || !Dest) {
        return false;
    }
    if (SI->getDefaultDest() == Dest) {
        return true;
    }
    for (auto CaseIt = SI->case_begin(); CaseIt != SI->case_end(); ++CaseIt) {
        if (CaseIt->getCaseSuccessor() == Dest) {
            return true;
        }
    }
    return false;
}

struct VMPFusionContinuation {
    BasicBlock *Block = nullptr;
    SmallVector<std::pair<PHINode *, Value *>, 4> Incoming;
};

static VMPFusionContinuation findFusionContinuation(SwitchInst *SI) {
    if (!SI)
        report_fatal_error("VMP: missing fusion dispatch switch");

    VMPFusionContinuation Continuation;
    BasicBlock *ScalarHandler = nullptr;
    for (auto Case : SI->cases()) {
        uint64_t Opcode = Case.getCaseValue()->getZExtValue();
        if (Opcode == NOP_OP)
            Continuation.Block = Case.getCaseSuccessor();
        if (Opcode == BinaryOperator_OP)
            ScalarHandler = Case.getCaseSuccessor();
    }
    if (!Continuation.Block || !ScalarHandler || ScalarHandler == Continuation.Block)
        report_fatal_error("VMP: missing scalar fusion continuation");

    // NOP is never returned by get_opcode(), so optimization may assign its
    // unreachable PHI edge any value.  Use the real scalar arithmetic handler's
    // normal exits instead; they continue in the same BB as a fused handler.
    SmallVector<BasicBlock *, 32> Pending = {ScalarHandler};
    SmallPtrSet<BasicBlock *, 32> Visited;
    SmallPtrSet<BasicBlock *, 8> Exits;
    while (!Pending.empty()) {
        BasicBlock *BB = Pending.pop_back_val();
        if (!Visited.insert(BB).second)
            continue;
        if (BB == SI->getParent())
            report_fatal_error("VMP: scalar handler bypasses its continuation");
        for (BasicBlock *Successor : successors(BB)) {
            if (Successor == Continuation.Block)
                Exits.insert(BB);
            else
                Pending.push_back(Successor);
        }
    }
    if (Exits.empty())
        report_fatal_error("VMP: scalar handler has no normal continuation");

    DominatorTree DT(*SI->getFunction());
    for (PHINode &PN : Continuation.Block->phis()) {
        Value *Incoming = nullptr;
        for (BasicBlock *Pred : Exits) {
            int Index = PN.getBasicBlockIndex(Pred);
            if (Index < 0)
                report_fatal_error("VMP: scalar continuation PHI is missing an edge");
            Value *ValueOnEdge = PN.getIncomingValue((unsigned)Index);
            if (Incoming && Incoming != ValueOnEdge)
                report_fatal_error("VMP: scalar continuation PHI is ambiguous");
            Incoming = ValueOnEdge;
        }
        if (auto *I = dyn_cast<Instruction>(Incoming))
            if (!DT.dominates(I, SI))
                report_fatal_error("VMP: scalar continuation value is not available at dispatch");
        Continuation.Incoming.push_back({&PN, Incoming});
    }
    return Continuation;
}

static bool specializeFusionOpcode(Function *Clone,
                                   uint64_t FunctionKey,
                                   const VMPFusionSpec &Spec,
                                   const bool *UsedOpcodes,
                                   const VMPFusionContinuation &NormalContinuation) {
    auto FusionFailure = []() -> void {
        report_fatal_error("VMP: emitted fusion opcode specialization failed");
    };
    if (!Clone || !Spec.First || !Spec.Second || !UsedOpcodes ||
        Spec.SemanticOpcode > OP_TOTAL || !UsedOpcodes[Spec.SemanticOpcode] ||
        !isVMPFusionBinaryOpcode(Spec.FirstOpcode) ||
        !isVMPFusionBinaryOpcode(Spec.SecondOpcode) ||
        Spec.HandlerVariant > 1 || Spec.OperandLayout > 1 ||
        (Spec.HandlerVariant && !isVMPFusionCarryOpcode(Spec.FirstOpcode) &&
         !isVMPFusionCarryOpcode(Spec.SecondOpcode)) ||
        (Spec.Width != 8 && Spec.Width != 16 && Spec.Width != 32 && Spec.Width != 64))
        FusionFailure();

    SwitchInst *SI = findVmOpcodeDispatchSwitch(Clone);
    if (!SI)
        FusionFailure();

    BasicBlock *Continuation = NormalContinuation.Block;
    BasicBlock *OldFusionHandler = nullptr;
    unsigned FusionSuccessorIndex = 0;
    unsigned CaseIndex = 0;
    for (auto CaseIt = SI->case_begin(); CaseIt != SI->case_end(); ++CaseIt, ++CaseIndex) {
        uint64_t Semantic = CaseIt->getCaseValue()->getZExtValue();
        if (Semantic == Spec.SemanticOpcode) {
            if (OldFusionHandler)
                FusionFailure();
            OldFusionHandler = CaseIt->getCaseSuccessor();
            FusionSuccessorIndex = CaseIndex + 1;
        }
    }
    if (!Continuation || !OldFusionHandler || OldFusionHandler == Continuation)
        FusionFailure();

    Module *M = Clone->getParent();
    LLVMContext &Ctx = Clone->getContext();
    Type *I64Ty = Type::getInt64Ty(Ctx);
    Type *I32Ty = Type::getInt32Ty(Ctx);
    FunctionType *ReadType = FunctionType::get(I64Ty, false);
    FunctionType *WriteType = FunctionType::get(Type::getVoidTy(Ctx),
                                                 {I64Ty, I64Ty, I32Ty}, false);
    Function *ReadTarget = M->getFunction("vmp_fusion_read_target");
    Function *ReadValue = M->getFunction("vmp_fusion_read_value");
    Function *WriteResult = M->getFunction("vmp_fusion_write_result");
    auto IsBridge = [](Function *F, FunctionType *Ty) {
        return F && !F->isDeclaration() && F->getFunctionType() == Ty &&
               F->getCallingConv() == CallingConv::C;
    };
    if (!IsBridge(ReadTarget, ReadType) || !IsBridge(ReadValue, ReadType) ||
        !IsBridge(WriteResult, WriteType))
        FusionFailure();

    BasicBlock *FusionBB = BasicBlock::Create(
        Ctx, "vmp.fusion." + vmpHex64(FunctionKey), Clone, Continuation);
    IRBuilder<> Builder(FusionBB);
    SmallVector<CallBase *, 5> PendingBridgeCalls;
    Value *Fields[4] = {};
    static const char *FieldNames[] = {
        "vmp.fusion.target", "vmp.fusion.lhs", "vmp.fusion.rhs", "vmp.fusion.third"};
    for (unsigned Field : Spec.fieldOrder()) {
        CallInst *Read = Builder.CreateCall(Field == 0 ? ReadTarget : ReadValue,
                                            {}, FieldNames[Field]);
        Fields[Field] = Read;
        PendingBridgeCalls.push_back(Read);
    }
    Value *Target = Fields[0];

    IntegerType *ValueTy = IntegerType::get(Ctx, Spec.Width);
    Value *LHS = Builder.CreateTrunc(Fields[1], ValueTy);
    Value *RHS = Builder.CreateTrunc(Fields[2], ValueTy);
    Value *Third = Builder.CreateTrunc(Fields[3], ValueTy);
    bool UsedCarry = false;
    auto BuildBinary = [&](unsigned Opcode, Value *A, Value *B) -> Value * {
        if (Spec.HandlerVariant && !UsedCarry && isVMPFusionCarryOpcode(Opcode)) {
            UsedCarry = true;
            BasicBlock *Before = Builder.GetInsertBlock();
            BasicBlock *Loop = BasicBlock::Create(Ctx, "vmp.fusion.carry", Clone, Continuation);
            BasicBlock *Done = BasicBlock::Create(Ctx, "vmp.fusion.carry.done", Clone, Continuation);
            Builder.CreateBr(Loop);
            Builder.SetInsertPoint(Loop);
            PHINode *Accum = Builder.CreatePHI(ValueTy, 2, "vmp.fusion.accum");
            PHINode *Carry = Builder.CreatePHI(ValueTy, 2, "vmp.fusion.pending");
            Accum->addIncoming(A, Before);
            Carry->addIncoming(B, Before);
            BasicBlock *Step = BasicBlock::Create(Ctx, "vmp.fusion.carry.step", Clone, Done);
            Builder.CreateCondBr(Builder.CreateIsNull(Carry), Done, Step);
            Builder.SetInsertPoint(Step);
            // Each round moves the remaining carry/borrow one bit left, so
            // modulo-2^Width arithmetic terminates in at most Width rounds.
            Value *Bits = Opcode == Instruction::Sub ? Builder.CreateNot(Accum) : Accum;
            Value *NextCarry = Builder.CreateShl(Builder.CreateAnd(Bits, Carry), 1);
            Value *NextAccum = Builder.CreateXor(Accum, Carry);
            Builder.CreateBr(Loop);
            Accum->addIncoming(NextAccum, Step);
            Carry->addIncoming(NextCarry, Step);
            Builder.SetInsertPoint(Done);
            return Accum;
        }
        switch (Opcode) {
        case Instruction::Add: return Builder.CreateAdd(A, B);
        case Instruction::Sub: return Builder.CreateSub(A, B);
        case Instruction::Mul: return Builder.CreateMul(A, B);
        case Instruction::And: return Builder.CreateAnd(A, B);
        case Instruction::Or: return Builder.CreateOr(A, B);
        case Instruction::Xor: return Builder.CreateXor(A, B);
        default: FusionFailure(); return nullptr;
        }
    };
    Value *FirstResult = BuildBinary(Spec.FirstOpcode, LHS, RHS);
    Value *SecondLHS = Spec.FirstIsLHS ? FirstResult : Third;
    Value *SecondRHS = Spec.FirstIsLHS ? Third : FirstResult;
    Value *Result = BuildBinary(Spec.SecondOpcode, SecondLHS, SecondRHS);
    Value *Result64 = Spec.Width == 64 ? Result : Builder.CreateZExt(Result, I64Ty);
    CallInst *WriteCall = Builder.CreateCall(
        WriteResult, {Target, Result64, ConstantInt::get(I32Ty, Spec.Width / 8)});
    PendingBridgeCalls.push_back(WriteCall);
    BranchInst *ContinueBranch = Builder.CreateBr(Continuation);

    // Inline one call at a time and remove its pointer from the pending list
    // before InlineFunction erases the call instruction.  This keeps the
    // iteration free of stale CallBase pointers if inlining mutates the block.
    while (!PendingBridgeCalls.empty()) {
        CallBase *Call = PendingBridgeCalls.pop_back_val();
        if (!Call || !Call->getParent())
            FusionFailure();
        InlineFunctionInfo IFI;
        InlineResult Result = InlineFunction(*Call, IFI);
        if (!Result.isSuccess())
            FusionFailure();
    }
    if (!ContinueBranch->getParent() ||
        ContinueBranch->getSuccessor(0) != Continuation)
        FusionFailure();

    SI->setSuccessor(FusionSuccessorIndex, FusionBB);
    if (!switchHasSuccessor(SI, OldFusionHandler))
        removePhiIncomingForOldDispatchPred(OldFusionHandler, SI->getParent());
    for (auto [PN, Incoming] : NormalContinuation.Incoming) {
        if (PN->getParent() != Continuation)
            FusionFailure();
        PN->addIncoming(Incoming, ContinueBranch->getParent());
        int Index = PN->getBasicBlockIndex(ContinueBranch->getParent());
        if (Index < 0 || PN->getIncomingValue((unsigned)Index) != Incoming)
            FusionFailure();
    }

    removeFromUsedLists(*M, [&](Constant *C) {
        Constant *Stripped = C->stripPointerCasts();
        return Stripped == ReadTarget || Stripped == ReadValue ||
               Stripped == WriteResult;
    });

    if (verifyFunction(*Clone, &errs()))
        FusionFailure();

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[VMP_FUSION_SPECIALIZE] clone=" << Clone->getName()
               << " semantic=" << (unsigned)Spec.SemanticOpcode
               << " width=" << Spec.Width
               << " first=" << Spec.FirstOpcode
               << " second=" << Spec.SecondOpcode
               << " handler=" << (unsigned)Spec.HandlerVariant
               << " layout=" << (unsigned)Spec.OperandLayout << "\n";
    }
    return true;
}

// Fusion bridge functions are imported with the interpreter bitcode so that
// each private clone can inline their stateful operations.  Once all clones
// have been specialized, no definition should remain in the output module.
// Keep externally supplied declarations intact; they may be resolved by the
// final link and are not owned by this pass.
static void cleanupVMPFusionHelpers(Module &M) {
    static constexpr StringLiteral HelperNames[] = {
        "vmp_fusion_read_target",
        "vmp_fusion_read_value",
        "vmp_fusion_write_result",
    };

    SmallVector<Function *, 3> Definitions;
    for (StringLiteral Name : HelperNames) {
        Function *Helper = M.getFunction(Name);
        if (Helper && !Helper->isDeclaration())
            Definitions.push_back(Helper);
    }
    if (Definitions.empty())
        return;

    // The interpreter module contributes llvm.used/llvm.compiler.used entries
    // through appending globals.  Rebuild those arrays explicitly after the
    // link: this also handles the opaque-pointer ConstantArray shape produced
    // by the linker, where the generic helper can leave a stale aggregate use
    // behind.
    auto IsFusionHelper = [&](Constant *C) {
        Constant *Stripped = C->stripPointerCasts();
        return llvm::any_of(Definitions, [&](Function *Helper) {
            return Stripped == Helper;
        });
    };
    auto RemoveFromUsedList = [&](StringRef Name) {
        GlobalVariable *GV = M.getNamedGlobal(Name);
        if (!GV || !GV->hasInitializer())
            return;
        auto *Array = dyn_cast<ConstantArray>(GV->getInitializer());
        if (!Array)
            return;

        SmallVector<Constant *, 16> Kept;
        Kept.reserve(Array->getNumOperands());
        bool Changed = false;
        for (Value *Operand : Array->operands()) {
            Constant *Entry = cast<Constant>(Operand);
            if (IsFusionHelper(Entry)) {
                Changed = true;
                continue;
            }
            Kept.push_back(Entry);
        }
        if (!Changed)
            return;

        Type *ElementType = Array->getType()->getElementType();
        GlobalValue::ThreadLocalMode ThreadLocalMode =
            GV->getThreadLocalMode();
        unsigned AddressSpace = GV->getAddressSpace();
        if (Kept.empty()) {
            GV->eraseFromParent();
            return;
        }

        ArrayType *NewArrayType = ArrayType::get(ElementType, Kept.size());
        auto *Replacement = new GlobalVariable(
            M, NewArrayType, false, GlobalValue::AppendingLinkage,
            ConstantArray::get(NewArrayType, Kept), "", GV, ThreadLocalMode,
            AddressSpace);
        Replacement->setSection(GV->getSection());
        Replacement->takeName(GV);
        GV->eraseFromParent();
    };
    RemoveFromUsedList("llvm.used");
    RemoveFromUsedList("llvm.compiler.used");

    for (Function *Helper : Definitions) {
        Helper->removeDeadConstantUsers();
        if (!Helper->use_empty()) {
            if (isIRObfuscationDebugEnabled()) {
                errs() << "[VMP_FUSION_CLEANUP] remaining uses for "
                       << Helper->getName() << ":\n";
                for (Use &U : Helper->uses()) {
                    errs() << "  user=";
                    U.getUser()->print(errs());
                    errs() << "\n";
                }
            }
            report_fatal_error(Twine("VMP: fusion bridge helper still has uses: ") +
                               Helper->getName());
        }
        if (isIRObfuscationDebugEnabled())
            errs() << "[VMP_FUSION_CLEANUP] erased=" << Helper->getName()
                   << "\n";
        Helper->eraseFromParent();
    }
}

static cl::opt<bool> EnableVMPHandlerTableRandomize(
    "irobf-vmp-handler-table-randomize", cl::init(false), cl::NotHidden,
    cl::desc("Opt-in: randomize interpreter handler dispatch decision tree "
             "and basic-block layout (default: off)."),
    cl::ZeroOrMore);

static bool randomizeVmOpcodeDispatch(Function *Clone,
                                      uint64_t FunctionKey,
                                      GlobalVariable *SaltGV,
                                      const uint8_t *DispatchMap,
                                      const bool *UsedOpcodes) {
    SwitchInst *SI = findVmOpcodeDispatchSwitch(Clone);
    if (!SI) {
        if (isIRObfuscationDebugEnabled() && Clone) {
            errs() << "[VMP_DISPATCH_RANDOMIZE] no opcode switch in "
                   << Clone->getName() << "\n";
        }
        return false;
    }

    BasicBlock *SwitchBB = SI->getParent();
    BasicBlock *DefaultDest = SI->getDefaultDest();
    Value *OpcodeValue = SI->getCondition();
    IntegerType *OpcodeTy = dyn_cast<IntegerType>(OpcodeValue->getType());
    if (!SwitchBB || !DefaultDest || !OpcodeTy) {
        return false;
    }

    std::vector<VMPDispatchCase> Cases;
    std::set<BasicBlock *> OriginalDestinations = {DefaultDest};
    Cases.reserve(SI->getNumCases());
    for (auto CaseIt = SI->case_begin(); CaseIt != SI->case_end(); ++CaseIt) {
        uint64_t Semantic = CaseIt->getCaseValue()->getZExtValue();
        if (Semantic > OP_TOTAL)
            return false;
        OriginalDestinations.insert(CaseIt->getCaseSuccessor());
        // Only remove handlers unreachable from this method's serialized code.
        // Wire mappings, payload encryption and the invalid-opcode path stay intact.
        if (!UsedOpcodes[Semantic])
            continue;
        Cases.push_back({ConstantInt::get(OpcodeTy, DispatchMap[Semantic]),
                         CaseIt->getCaseSuccessor()});
    }
    if (Cases.empty()) {
        return false;
    }

    uint64_t State = FunctionKey ^ 0x94d049bb133111ebULL;
    if (State == 0) {
        State = 0xd1b54a32d192ed03ULL;
    }
    for (size_t I = Cases.size(); I > 1; --I) {
        uint64_t R = vmpSplitmix64NextLocal(State);
        size_t J = static_cast<size_t>(R % I);
        std::swap(Cases[I - 1], Cases[J]);
    }

    Function *F = SwitchBB->getParent();
    LLVMContext &Ctx = F->getContext();
    std::string BaseName = "vmp.dispatch." + vmpHex64(FunctionKey);
    if (EnableVMPHandlerTableRandomize) {
        const unsigned BitWidth = OpcodeTy->getBitWidth();
        const uint64_t MaskBits = BitWidth >= 64 ? ~0ULL : ((1ULL << BitWidth) - 1ULL);
        uint64_t Mask = vmpSplitmix64NextLocal(State) & MaskBits;
        if (Mask == 0)
            Mask = 0x5aULL & MaskBits;

        struct MaskedTreeCase {
            uint64_t Key;
            BasicBlock *Dest;
        };
        std::vector<MaskedTreeCase> TreeCases;
        TreeCases.reserve(Cases.size());
        for (const VMPDispatchCase &C : Cases) {
            TreeCases.push_back({(C.Value->getZExtValue() ^ Mask) & MaskBits, C.Dest});
        }
        std::sort(TreeCases.begin(), TreeCases.end(),
                  [](const MaskedTreeCase &A, const MaskedTreeCase &B) {
                      return A.Key < B.Key;
                  });

        IRBuilder<> EntryBuilder(SI);
        Value *MaskedOp = EntryBuilder.CreateXor(
            OpcodeValue, ConstantInt::get(OpcodeTy, Mask), "vmp.dispatch.masked");

        struct TreeBuilder {
            Function *F;
            LLVMContext &Ctx;
            BasicBlock *SwitchBB;
            BasicBlock *DefaultDest;
            Value *MaskedOp;
            IntegerType *OpcodeTy;
            GlobalVariable *SaltGV;
            const std::string &BaseName;
            const std::vector<MaskedTreeCase> &TreeCases;
            size_t NodeIdx = 0;

            BasicBlock *build(size_t Lo, size_t Hi) {
                size_t Mid = Lo + (Hi - Lo) / 2;
                BasicBlock *EqBB = BasicBlock::Create(
                    Ctx, BaseName + ".t" + std::to_string(NodeIdx++), F);
                BasicBlock *CaseDest = TreeCases[Mid].Dest;
                addPhiIncomingForNewDispatchPred(CaseDest, SwitchBB, EqBB);

                IRBuilder<> B(EqBB);
                Constant *MidC = ConstantInt::get(OpcodeTy, TreeCases[Mid].Key);
                Value *LHS = MaskedOp;
                Value *RHS = MidC;
                if (SaltGV && SaltGV->getValueType()->isIntegerTy(64)) {
                    LoadInst *SaltA = B.CreateLoad(SaltGV->getValueType(), SaltGV,
                                                   "vmp.dispatch.salt.a");
                    LoadInst *SaltB = B.CreateLoad(SaltGV->getValueType(), SaltGV,
                                                   "vmp.dispatch.salt.b");
                    SaltA->setVolatile(true);
                    SaltB->setVolatile(true);
                    LHS = B.CreateXor(MaskedOp, B.CreateTrunc(SaltA, OpcodeTy));
                    RHS = B.CreateXor(MidC, B.CreateTrunc(SaltB, OpcodeTy));
                }
                Value *EqCond = B.CreateICmpEQ(LHS, RHS);

                const bool HasLeft = (Lo < Mid);
                const bool HasRight = (Mid + 1 < Hi);
                BasicBlock *FalseDest = nullptr;
                if (!HasLeft && !HasRight) {
                    FalseDest = DefaultDest;
                    addPhiIncomingForNewDispatchPred(DefaultDest, SwitchBB, EqBB);
                } else if (!HasLeft) {
                    FalseDest = build(Mid + 1, Hi);
                } else if (!HasRight) {
                    FalseDest = build(Lo, Mid);
                } else {
                    BasicBlock *SplitBB = BasicBlock::Create(
                        Ctx, BaseName + ".s" + std::to_string(NodeIdx++), F);
                    BasicBlock *LeftBB = build(Lo, Mid);
                    BasicBlock *RightBB = build(Mid + 1, Hi);
                    IRBuilder<> SB(SplitBB);
                    Value *LtCond = SB.CreateICmpULT(MaskedOp, MidC);
                    SB.CreateCondBr(LtCond, LeftBB, RightBB);
                    FalseDest = SplitBB;
                }
                B.CreateCondBr(EqCond, CaseDest, FalseDest);
                return EqBB;
            }
        } Builder{F, Ctx, SwitchBB, DefaultDest, MaskedOp, OpcodeTy, SaltGV, BaseName, TreeCases};

        BasicBlock *RootBB = Builder.build(0, TreeCases.size());
        EntryBuilder.CreateBr(RootBB);
        SI->eraseFromParent();

        for (BasicBlock *Dest : OriginalDestinations) {
            removePhiIncomingForOldDispatchPred(Dest, SwitchBB);
        }
        removeUnreachableBlocks(*Clone);

        if (isIRObfuscationDebugEnabled()) {
            errs() << "[VMP_DISPATCH_RANDOMIZE] clone=" << F->getName()
                   << " cases=" << TreeCases.size()
                   << " style=masked-balanced-tree"
                   << " key=0x" << Twine::utohexstr(FunctionKey)
                   << "\n";
        }
        return true;
    }

    std::vector<BasicBlock *> TestBlocks;
    TestBlocks.reserve(Cases.size());
    for (size_t I = 0; I < Cases.size(); ++I) {
        TestBlocks.push_back(BasicBlock::Create(
            Ctx, BaseName + "." + std::to_string(I), F));
    }

    for (size_t I = 0; I < Cases.size(); ++I) {
        BasicBlock *TestBB = TestBlocks[I];
        BasicBlock *CaseDest = Cases[I].Dest;
        BasicBlock *FalseDest = (I + 1 < Cases.size()) ? TestBlocks[I + 1] : DefaultDest;

        addPhiIncomingForNewDispatchPred(CaseDest, SwitchBB, TestBB);

        IRBuilder<> Builder(TestBB);
        Value *LHS = OpcodeValue;
        Value *RHS = Cases[I].Value;

        if (SaltGV && SaltGV->getValueType()->isIntegerTy(64)) {
            LoadInst *SaltA = Builder.CreateLoad(SaltGV->getValueType(), SaltGV,
                                                 "vmp.dispatch.salt.a");
            LoadInst *SaltB = Builder.CreateLoad(SaltGV->getValueType(), SaltGV,
                                                 "vmp.dispatch.salt.b");
            SaltA->setVolatile(true);
            SaltB->setVolatile(true);
            Value *SaltAOp = Builder.CreateTrunc(SaltA, OpcodeTy);
            Value *SaltBOp = Builder.CreateTrunc(SaltB, OpcodeTy);
            LHS = Builder.CreateXor(OpcodeValue, SaltAOp);
            RHS = Builder.CreateXor(Cases[I].Value, SaltBOp);
        }

        Value *Cond = Builder.CreateICmpEQ(LHS, RHS);
        Builder.CreateCondBr(Cond, CaseDest, FalseDest);
    }

    addPhiIncomingForNewDispatchPred(DefaultDest, SwitchBB, TestBlocks.back());

    IRBuilder<> EntryBuilder(SI);
    EntryBuilder.CreateBr(TestBlocks.front());
    SI->eraseFromParent();

    for (BasicBlock *Dest : OriginalDestinations) {
        removePhiIncomingForOldDispatchPred(Dest, SwitchBB);
    }
    removeUnreachableBlocks(*Clone);

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[VMP_DISPATCH_RANDOMIZE] clone=" << F->getName()
               << " cases=" << Cases.size()
               << " style=volatile-xor-chain"
               << " key=0x" << Twine::utohexstr(FunctionKey)
               << "\n";
    }

    return true;
}

// Resolve each TLS address once per invocation; keep all loads/stores live so
// nested VM calls still observe the wrapper's saved/restored active frame.
static void pinInterpreterTLSAddresses(Function &F) {
  SmallVector<Constant *, 32> TLS;
  for (GlobalVariable &GV : F.getParent()->globals())
    if (GV.isThreadLocal()) TLS.push_back(&GV);
  convertUsersOfConstantsToInstructions(TLS, &F);
  IRBuilder<> B(&*F.getEntryBlock().getFirstInsertionPt());
  for (Constant *C : TLS) {
    SmallVector<Use *, 32> Uses;
    for (Use &U : C->uses())
      if (auto *I = dyn_cast<Instruction>(U.getUser()))
        if (I->getFunction() == &F) Uses.push_back(&U);
    if (Uses.empty()) continue;
    Value *Address = B.CreateThreadLocalAddress(C);
    for (Use *U : Uses) U->set(Address);
  }
}

static Function *cloneVmInterpreterForFunction(Module *M,
                                               Function *SharedInterpreter,
                                               Function *TargetFunction,
                                               uint64_t FunctionKey,
                                               const uint8_t *DispatchMap,
                                               const bool *UsedOpcodes,
                                               ArrayRef<VMPFusionSpec> FusionSpecs) {
    if (!M || !SharedInterpreter || !TargetFunction || SharedInterpreter->empty()) {
        report_fatal_error("VMP: missing interpreter for private opcode dispatch");
    }

    std::string Suffix = vmpMakeSafeSymbolSuffix(TargetFunction->getName(), FunctionKey);
    std::string CloneName = "vm_interpreter_" + Suffix;

    Function *Clone = Function::Create(
        SharedInterpreter->getFunctionType(),
        GlobalValue::InternalLinkage,
        CloneName,
        M);
    Clone->copyAttributesFrom(SharedInterpreter);
    Clone->setCallingConv(SharedInterpreter->getCallingConv());
    Clone->setDSOLocal(true);
    normalizeLocalDefaultVisibility(Clone);

    ValueToValueMapTy VMap;
    Function::arg_iterator DestI = Clone->arg_begin();
    for (const Argument &Arg : SharedInterpreter->args()) {
        DestI->setName(Arg.getName());
        VMap[&Arg] = &*DestI++;
    }

    SmallVector<ReturnInst *, 8> Returns;
    CloneFunctionInto(Clone, SharedInterpreter, VMap,
                      CloneFunctionChangeType::LocalChangesOnly, Returns);
    Clone->setSection(".AProtect.text");
    normalizeLocalDefaultVisibility(Clone);

    IntegerType *I64Ty = Type::getInt64Ty(M->getContext());
    uint64_t Salt = FunctionKey ^ 0xa0761d6478bd642fULL;
    GlobalVariable *SaltGV = new GlobalVariable(
        *M,
        I64Ty,
        false,
        GlobalValue::InternalLinkage,
        ConstantInt::get(I64Ty, Salt),
        "vmp_interpreter_clone_salt_" + Suffix);
    SaltGV->setSection(".AProtect.data");
    SaltGV->setAlignment(Align(8));

    BasicBlock &Entry = Clone->getEntryBlock();
    IRBuilder<> Builder(&*Entry.getFirstInsertionPt());
    LoadInst *SaltLoad = Builder.CreateLoad(I64Ty, SaltGV, "vmp.clone.salt");
    SaltLoad->setVolatile(true);

    // Snapshot before any reserved opcode replaces the scalar handler itself.
    VMPFusionContinuation NormalContinuation;
    if (!FusionSpecs.empty())
        NormalContinuation = findFusionContinuation(findVmOpcodeDispatchSwitch(Clone));
    for (const VMPFusionSpec &Spec : FusionSpecs)
        if (!specializeFusionOpcode(Clone, FunctionKey, Spec, UsedOpcodes,
                                    NormalContinuation))
            report_fatal_error("VMP: emitted fusion opcode specialization failed");

    if (!randomizeVmOpcodeDispatch(Clone, FunctionKey, SaltGV, DispatchMap, UsedOpcodes))
        report_fatal_error("VMP: private opcode dispatch specialization failed");

    pinInterpreterTLSAddresses(*Clone);

    if (EnableVMPHandlerTableRandomize) {
        std::vector<BasicBlock *> NonEntryBBs;
        for (BasicBlock &BB : *Clone) {
            if (&BB != &Clone->getEntryBlock())
                NonEntryBBs.push_back(&BB);
        }
        if (NonEntryBBs.size() > 1) {
            uint64_t LayoutState = FunctionKey ^ 0x517cc1b727220a95ULL;
            if (LayoutState == 0)
                LayoutState = 0x9e3779b97f4a7c15ULL;
            for (size_t I = NonEntryBBs.size(); I > 1; --I) {
                uint64_t R = vmpSplitmix64NextLocal(LayoutState);
                size_t J = static_cast<size_t>(R % I);
                std::swap(NonEntryBBs[I - 1], NonEntryBBs[J]);
            }
            BasicBlock *Prev = &Clone->getEntryBlock();
            for (BasicBlock *BB : NonEntryBBs) {
                BB->moveAfter(Prev);
                Prev = BB;
            }
        }
        Clone->setMetadata("ndkp.vmp.handler_randomized",
                           MDNode::get(M->getContext(), {}));
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[VMP_INTERPRETER_CLONE] function=" << TargetFunction->getName()
               << " key=0x" << Twine::utohexstr(FunctionKey)
               << " clone=" << Clone->getName() << "\n";
    }

    return Clone;
}

// 全量链接解释器，以保留间接调用的 helper、异常处理和静态初始化依赖。
void GOVMInterpreter::run() {

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMInterpreter] Starting run() for function: " << F->getName() << "\n";
        errs() << "[GOVMInterpreter] Step 1: Parsing interpreter bitcode...\n";
    }
    Module *interpreter_raw = llvm_parse_bitcode_from_string();
    if (!interpreter_raw) {
        if (isIRObfuscationDebugEnabled()) {
            errs() << "[GOVMInterpreter] ERROR: Failed to parse bitcode\n";
        }
        return;
    }
    std::unique_ptr<Module> interpreter_module_ptr(interpreter_raw);

    std::set<std::string> pre_link_globals;
    for (GlobalVariable &GV : Mod->globals())
        pre_link_globals.insert(GV.getName().str());

    std::set<std::string> pre_link_functions;
    for (Function &EF : *Mod) {
        pre_link_functions.insert(EF.getName().str());
    }
    unsigned interpreter_defined_count = 0;
    for (Function &IF : *interpreter_module_ptr) {
        if (!IF.isDeclaration())
            ++interpreter_defined_count;
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMInterpreter] Step 1: Bitcode parsed ("
               << interpreter_defined_count << " defined fns)\n";
        errs() << "[GOVMInterpreter] Step 2: Linking interpreter module into target...\n";
    }

    if (Linker::linkModules(*Mod, std::move(interpreter_module_ptr))) {
        errs() << "[GOVMInterpreter] ERROR: Linker::linkModules failed; skipping VMP for this module\n";
        return;
    }

    // Isolate interpreter-owned mutable caches and the recursive call stack.
    // Apply this after linking so constant remapping sees the original globals.
    for (GlobalVariable &GV : Mod->globals()) {
        if (!GV.isDeclaration() && !GV.isConstant() &&
            !GV.hasAppendingLinkage() &&
            !pre_link_globals.count(GV.getName().str())) {
            GV.setThreadLocalMode(GlobalVariable::GeneralDynamicTLSModel);
            GV.setSection("");
        }
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMInterpreter] Step 2: Link complete\n";
        errs() << "[GOVMInterpreter] Step 3: Remapping shared globals...\n";
    }

    const struct {
        const char *Name;
        GlobalVariable *Replacement;
    } SharedGlobals[] = {
        {"gv_data_seg", gv_data_seg},
        {"gv_code_seg", gv_code_seg},
        {"ip", ip},
        {"data_seg_addr", data_seg_addr},
        {"code_seg_addr", code_seg_addr},
        {"dispatch_code_seg_addr", dispatch_code_seg_addr},
        {"pointer_size", pointer_size_gv},
        {"opcode_xorshift32_state", opcode_xorshift32_state},
        {"vm_code_state", vm_code_state},
        {"vm_function_key", vm_function_key_gv},
        {"vm_block_chain_state", vm_block_chain_state_gv},
        {"expected_bb_token", expected_bb_token_gv},
        {"exception_thrown", exc_thrown_gv},
        {"exception_ptr", exc_ptr_gv},
        {"exception_selector", exc_sel_gv},
        {"last_br_from_bb_id", last_bb_gv},
        {"current_bb_id", curr_bb_gv},
        {"vmp_debug_enabled", vmp_debug_enabled_gv},
    };
    for (const auto &Entry : SharedGlobals) {
        GlobalVariable *Old = Mod->getGlobalVariable(Entry.Name, /*AllowInternal=*/true);
        GlobalVariable *Replacement = Entry.Replacement;
        if (!Old || !Replacement || Old == Replacement)
            continue;
        if (Old->getType() != Replacement->getType()) {
            if (isIRObfuscationDebugEnabled())
                errs() << "[GOVMInterpreter]   WARNING: type mismatch remapping '"
                       << Entry.Name << "', skipped\n";
            continue;
        }
        Old->replaceAllUsesWith(Replacement);
        Old->eraseFromParent();
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMInterpreter] Step 4: Wiring call_handler + vmp_debug_id...\n";
    }

    // 将解释器的外部调用入口接到共享分发器。
    if (Function *ch = Mod->getFunction("call_handler")) {
        if (callinst_handler && ch != callinst_handler) {
            ch->replaceAllUsesWith(callinst_handler);
            ch->eraseFromParent();
        }
    }

    // debug 关闭时仍需提供 no-op 定义以解析外部引用。
    std::string debugFuncName = "vmp_debug_id_" + F->getName().str();
    Function *DebugIdFunc = createVmpDebugId(Mod, isIRObfuscationDebugEnabled(), debugFuncName);
    if (Function *dbg = Mod->getFunction("vmp_debug_id")) {
        if (DebugIdFunc && dbg != DebugIdFunc) {
            dbg->replaceAllUsesWith(DebugIdFunc);
            dbg->eraseFromParent();
        }
    }

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMInterpreter] Step 5: Internalizing interpreter functions...\n";
    }

    // 只内部化新导入的定义，保留用户函数和运行库外部声明。
    for (Function &Fn : *Mod) {
        if (Fn.isDeclaration())
            continue;
        if (pre_link_functions.count(Fn.getName().str()))
            continue;
        Fn.setLinkage(GlobalValue::InternalLinkage);
        // Internal helpers belong to this VM instance. Keeping their original
        // COMDAT lets another VMP TU discard sections still referenced here.
        Fn.setComdat(nullptr);
        Fn.setDSOLocal(true);
        Fn.setSection(".AProtect.text");
        normalizeLocalDefaultVisibility(&Fn);
    }

    // cloneVmInterpreterForFunction 和 modifier 按 *_shared 名查找入口。
    if (Function *vi = Mod->getFunction("vm_interpreter")) {
        if (!Mod->getFunction("vm_interpreter_shared"))
            vi->setName("vm_interpreter_shared");
    }
    if (Function *ru = Mod->getFunction("vmp_resume_unwind")) {
        if (!Mod->getFunction("vmp_resume_unwind_shared"))
            ru->setName("vmp_resume_unwind_shared");
    }

    if (!isIRObfuscationDebugEnabled())
        stripVmpDebugStrings(Mod);

    if (isIRObfuscationDebugEnabled()) {
        errs() << "[GOVMInterpreter] run() complete (Linker path)\n";
    }
}

namespace {

    std::string readAnnotate(Function *f) {
        std::string annotation = "";

        // Get annotation variable
        GlobalVariable *glob =
            f->getParent()->getGlobalVariable("llvm.global.annotations");

        if (glob != NULL && glob->hasInitializer()) {
            Constant *init = glob->getInitializer();
            if (!init) return annotation;
            
            // Get the array
            if (ConstantArray *ca = dyn_cast<ConstantArray>(init)) {
            for (unsigned i = 0; i < ca->getNumOperands(); ++i) {
                // Get the struct
                if (ConstantStruct *structAn =
                        dyn_cast<ConstantStruct>(ca->getOperand(i))) {
                    
                // Get the annotated function
                // Can be a ConstantExpr (BitCast) or a direct Function pointer
                Function *annotatedFunc = nullptr;
                Value *op0 = structAn->getOperand(0);
                
                if (ConstantExpr *expr = dyn_cast<ConstantExpr>(op0)) {
                    // It's a ConstantExpr (e.g., BitCast)
                    if (expr->getOpcode() == Instruction::BitCast) {
                        annotatedFunc = dyn_cast<Function>(expr->getOperand(0));
                    }
                } else if (Function *directFunc = dyn_cast<Function>(op0)) {
                    // It's a direct Function pointer
                    annotatedFunc = directFunc;
                }
                
                if (annotatedFunc == f) {
                    // Found annotation for this function
                    // Get the annotation string
                    // Can be a ConstantExpr (GetElementPtr) or a direct GlobalVariable
                    Value *op1 = structAn->getOperand(1);
                    GlobalVariable *annoteStr = nullptr;
                    
                    if (ConstantExpr *note = dyn_cast<ConstantExpr>(op1)) {
                        // It's a ConstantExpr (e.g., GetElementPtr)
                        if (note->getOpcode() == Instruction::GetElementPtr) {
                            annoteStr = dyn_cast<GlobalVariable>(note->getOperand(0));
                        }
                    } else if (GlobalVariable *directGV = dyn_cast<GlobalVariable>(op1)) {
                        // It's a direct GlobalVariable pointer
                        annoteStr = directGV;
                    }
                    
                    if (annoteStr) {
                        if (ConstantDataSequential *data =
                                dyn_cast<ConstantDataSequential>(annoteStr->getInitializer())) {
                            if (data->isString()) {
                                annotation += data->getAsString().lower() + " ";
                            }
                        }
                    }
                }
                }
            }
            }
        }
        return annotation;
        }
    bool toObfuscateModule(bool global_flag,Module* M,std::string attribute)
        {
        std::string attr = "cpp_" + attribute;
        std::string noattr = "cpp_no" + attribute;
        for(auto Func = M->begin();Func!=M->end();++Func)
        {
            if(Function * f = dyn_cast<Function>(Func))
            {
            if (readAnnotate(f).find(attr) != std::string::npos)
            {
                return true;
            }
            if (readAnnotate(f).find(noattr) != std::string::npos)
            {
                return false;
            }
            }
        }
        return global_flag;
            
        }

    std::set<string> used_passes;

    bool toObfuscateFunction(bool global_flag, Function *f, std::string attribute) {
        std::string attr = attribute;
        std::string attrNo = "no" + attr;
        
        std::string annotation = readAnnotate(f);
        
        if (annotation.find(attrNo) != std::string::npos) {
            return false;
        }

        if (annotation.find(attr) != std::string::npos) {
            used_passes.insert(attribute);
            return true;
        }
        
        std::string vmFunctionsList = getVMFunctionsList();
        if (!vmFunctionsList.empty()) {
            std::string funcName = f->getName().str();
            std::istringstream ss(vmFunctionsList);
            std::string token;
            while (std::getline(ss, token, ';')) {
                if (!token.empty() && funcName == token) {
                    used_passes.insert(attribute);
                    return true;
                }
            }
        }
        
        return false;
    }

    // VMProtectPreparePass 用的选择器：等价于 toObfuscateFunction(false, f, "vmp")，
    // 但不写 used_passes（早期标记 pass 只读判定，不参与 pass 计数）。覆盖注解
    // (ndkp.vmp / novmp) 与 -irobf-vm_functions 两条选择路径。
    bool isVMProtectTarget(Function *f) {
        std::string annotation = readAnnotate(f);
        if (annotation.find("novmp") != std::string::npos)
            return false;
        if (annotation.find("vmp") != std::string::npos)
            return true;
        std::string vmFunctionsList = getVMFunctionsList();
        if (!vmFunctionsList.empty()) {
            std::string funcName = f->getName().str();
            std::istringstream ss(vmFunctionsList);
            std::string token;
            while (std::getline(ss, token, ';')) {
                if (!token.empty() && funcName == token)
                    return true;
            }
        }
        return false;
    }

// A receipt is attached only after replacement and interpreter linkage succeed.
static void recordVMProtection(Function *F, GlobalVariable *Code, Function *Interpreter) {
  bool CallsInterpreter = false;
  if (Interpreter)
    for (Instruction &I : instructions(F))
      if (auto *Call = dyn_cast<CallBase>(&I))
        CallsInterpreter |= Call->getCalledFunction() == Interpreter;
  bool Valid = Code && Code->hasInitializer() && Interpreter &&
               !Interpreter->isDeclaration() && CallsInterpreter &&
               !verifyFunction(*F, &errs());
  if (!Valid) {
    if (isVMProtectStrictEnabled())
      report_fatal_error(Twine("VMP strict: replacement or interpreter linkage failed for ") + F->getName());
    return;
  }
  F->setMetadata("ndkp.vmp.protected", MDNode::get(F->getContext(), {
      ValueAsMetadata::get(Code), ValueAsMetadata::get(Interpreter)}));
}

static void rejectStrictVMProtection(Function *F, StringRef Reason) {
  if (isVMProtectStrictEnabled())
    report_fatal_error(Twine("VMP strict: ") + F->getName() + ": " + Reason);
}

static void validateStrictVMTargets(Module &M) {
  if (!isVMProtectStrictEnabled())
    return;
  for (Function &F : M)
    if (isVMProtectTarget(&F) && F.isDeclaration())
      rejectStrictVMProtection(&F, "declaration-only function");
  std::istringstream Names(getVMFunctionsList());
  std::string Name;
  while (std::getline(Names, Name, ';')) {
    if (Name.empty())
      continue;
    Function *F = M.getFunction(Name);
    if (!F || !isVMProtectTarget(F))
      report_fatal_error(Twine("VMP strict: requested function missing or excluded: ") + Name);
    if (F->isDeclaration())
      rejectStrictVMProtection(F, "declaration-only function");
  }
}

struct VMProtect : public ModulePass {
  static char ID;
  bool flag;
  VMProtect() : ModulePass(ID) {}
  VMProtect(bool flag): ModulePass(ID)
  {
    this->flag = flag;
  }
  virtual bool runOnModule(Module &M)
  {
      validateStrictVMTargets(M);

      if (isIRObfuscationDebugEnabled()) {
        errs() << "[DEBUG] VMProtect: Starting runOnModule\n";
      }
      
      // 先收集所有需要处理的函数，避免在遍历时修改模块
      std::vector<Function *> functions_to_process;
      for(auto Func = M.begin(); Func != M.end(); ++Func)
      {
        Function *F = &*Func;
        // errs() << "[VMProtect] Checking function: " << F->getName() << "\n";
        
        if(toObfuscateFunction(this->flag,F,"vmp"))
        {
          if(F->isVarArg()) {
            rejectStrictVMProtection(F, "variadic function");
            errs() << "[VMP Warning] Function '" << F->getName()
                   << "' is variadic, which is not supported by VMP.\n";
            errs() << "[VMP Warning] Skipping VMP protection for this function.\n";
            continue;
          }
          if (F->isDeclaration()) {
            rejectStrictVMProtection(F, "declaration-only function");
            errs() << "[VMP Warning] Function '" << F->getName()
                   << "' is declaration-only, which is not supported by VMP.\n";
            errs() << "[VMP Warning] Skipping VMP protection for this function.\n";
            continue;
          }
          functions_to_process.push_back(F);
        }
      }
      
      // 如果没有函数需要保护，直接返回
      if (functions_to_process.empty()) {
        return false;
      }
      
      std::vector<GOVMTranslator *> translators;
      for(Function *F : functions_to_process)
      {
        if (isIRObfuscationDebugEnabled()) {
          errs() << "[VMP] Translating function: " << F->getName() << "\n";
        }
        GOVMTranslator *translator = new GOVMTranslator(F);
        if (translator->run()) {
          translators.push_back(translator);
        } else {
          rejectStrictVMProtection(F, "translation rejected; see preceding diagnostic");
        }
      }

      if (translators.empty()) {
        return false;
      }

      GlobalVariable *dispatch_code_seg_addr = getOrCreateSharedGV(
          &M, Type::getInt64Ty(M.getContext()),
          ConstantInt::get(Type::getInt64Ty(M.getContext()), 0),
          "vmp_shared_dispatch_code_seg_addr");
      std::vector<VMPDispatchTarget> dispatch_targets;
      dispatch_targets.reserve(translators.size());
      for (GOVMTranslator *translator : translators) {
        dispatch_targets.push_back({translator->get_gv_code_seg(),
                                    translator->get_callinst_handler()});
      }
      Function *shared_dispatcher = buildSharedCallDispatcher(
          &M, dispatch_targets, dispatch_code_seg_addr);
      GOVMInterpreter *interpreter = new GOVMInterpreter(
          translators.front()->get_function(), shared_dispatcher,
          translators.front()->get_gv_data_seg(),
          translators.front()->get_gv_code_seg(),
          translators.front()->get_ip(),
          translators.front()->get_data_seg_addr(),
          translators.front()->get_code_seg_addr(),
          translators.front()->exception_thrown,
          translators.front()->exception_ptr_global,
          translators.front()->exception_selector_global);
      interpreter->run();

      Function *shared_vm_interpreter_func = M.getFunction("vm_interpreter_shared");
      Function *resume_unwind_helper_func = M.getFunction("vmp_resume_unwind_shared");
      for (GOVMTranslator *translator : translators) {
        Function *F = translator->get_function();
        Function *vm_interpreter_func = cloneVmInterpreterForFunction(
            &M, shared_vm_interpreter_func, F, translator->get_vm_function_key(),
            translator->get_opcode_dispatch_map(), translator->get_used_opcodes(),
            translator->get_fusion_specs());
        GOVMModifier *modifier = new GOVMModifier(F, translator->get_gv_value_map(), translator->get_gep_info_map(),
                                                   translator->get_blockaddress_info_map(),
                                                   translator->get_value_map(),
                                                   translator->get_gv_data_seg(),
                                                   translator->get_gv_code_seg(),
                                                   translator->get_ip(),
                                                   translator->get_data_seg_addr(),
                                                   translator->get_code_seg_addr(),
                                                   dispatch_code_seg_addr,
                                                   translator->exception_thrown,
                                                   translator->exception_ptr_global,
                                                   translator->exception_selector_global,
                                                   interpreter->get_vm_block_chain_state_gv(),
                                                   interpreter->get_expected_bb_token_gv(),
                                                   interpreter->get_vm_function_key_gv(),
                                                   interpreter->get_opcode_xorshift32_state_gv(),
                                                   interpreter->get_vm_code_state_gv(),
                                                   translator->get_vm_function_key(),
                                                   vm_interpreter_func,
                                                   resume_unwind_helper_func,
                                                   translator->get_data_seg_size());
        modifier->run();
        recordVMProtection(F, translator->get_gv_code_seg(), vm_interpreter_func);
        if (isIRObfuscationDebugEnabled()) {
          errs() << "[VMP] Function done: " << F->getName() << "\n";
        }
      }

      cleanupVMPFusionHelpers(M);
      normalizeModuleLocalDefaultVisibility(M);
      return true;

  }


}; // end of struct InlineFunction
}  // end of anonymous namespace

char VMProtect::ID = 0;
static RegisterPass<VMProtect> X("aVMP", "aVMP",false,true);
Pass *llvm::createVMProtectPass(bool flag) {
  return new VMProtect(flag);
}

// New PassManager support
PreservedAnalyses llvm::VMProtectPass::run(Module &M, ModuleAnalysisManager &AM) {
  validateStrictVMTargets(M);
  bool changed = false;
  
  std::vector<Function *> functions_to_process;
  for(auto Func = M.begin(); Func != M.end(); ++Func)
  {
    Function *F = &*Func;
    if(toObfuscateFunction(this->flag,F,"vmp"))
    {
      if(F->isVarArg()) {
        rejectStrictVMProtection(F, "variadic function");
        errs() << "[VMP Warning] Function '" << F->getName()
               << "' is variadic, which is not supported by VMP.\n";
        errs() << "[VMP Warning] Skipping VMP protection for this function.\n";
        continue;
      }
      if (F->isDeclaration()) {
        rejectStrictVMProtection(F, "declaration-only function");
        errs() << "[VMP Warning] Function '" << F->getName()
               << "' is declaration-only, which is not supported by VMP.\n";
        errs() << "[VMP Warning] Skipping VMP protection for this function.\n";
        continue;
      }
      
      functions_to_process.push_back(F);
    }
  }
  
  // 如果没有函数需要保护，直接返回
  if (functions_to_process.empty()) {
    return PreservedAnalyses::all();
  }
  
  std::vector<GOVMTranslator *> translators;
  for(Function *F : functions_to_process) {
    GOVMTranslator *translator = new GOVMTranslator(F);
    if (translator->run()) {
      translators.push_back(translator);
    } else {
      rejectStrictVMProtection(F, "translation rejected; see preceding diagnostic");
    }
  }

  if (translators.empty()) {
    return PreservedAnalyses::all();
  }

  GlobalVariable *dispatch_code_seg_addr = getOrCreateSharedGV(
      &M, Type::getInt64Ty(M.getContext()),
      ConstantInt::get(Type::getInt64Ty(M.getContext()), 0),
      "vmp_shared_dispatch_code_seg_addr");
  std::vector<VMPDispatchTarget> dispatch_targets;
  dispatch_targets.reserve(translators.size());
  for (GOVMTranslator *translator : translators) {
    dispatch_targets.push_back({translator->get_gv_code_seg(),
                                translator->get_callinst_handler()});
  }
  Function *shared_dispatcher = buildSharedCallDispatcher(
      &M, dispatch_targets, dispatch_code_seg_addr);
  GOVMInterpreter *interpreter = new GOVMInterpreter(
      translators.front()->get_function(), shared_dispatcher,
      translators.front()->get_gv_data_seg(),
      translators.front()->get_gv_code_seg(),
      translators.front()->get_ip(),
      translators.front()->get_data_seg_addr(),
      translators.front()->get_code_seg_addr(),
      translators.front()->exception_thrown,
      translators.front()->exception_ptr_global,
      translators.front()->exception_selector_global);
  interpreter->run();

  Function *shared_vm_interpreter_func = M.getFunction("vm_interpreter_shared");
  Function *resume_unwind_helper_func = M.getFunction("vmp_resume_unwind_shared");
  for (GOVMTranslator *translator : translators) {
    Function *F = translator->get_function();
    Function *vm_interpreter_func = cloneVmInterpreterForFunction(
        &M, shared_vm_interpreter_func, F, translator->get_vm_function_key(),
        translator->get_opcode_dispatch_map(), translator->get_used_opcodes(),
        translator->get_fusion_specs());
    GOVMModifier *modifier = new GOVMModifier(F, translator->get_gv_value_map(), translator->get_gep_info_map(),
                                               translator->get_blockaddress_info_map(),
                                               translator->get_value_map(),
                                               translator->get_gv_data_seg(),
                                               translator->get_gv_code_seg(),
                                               translator->get_ip(),
                                               translator->get_data_seg_addr(),
                                               translator->get_code_seg_addr(),
                                               dispatch_code_seg_addr,
                                               translator->exception_thrown,
                                               translator->exception_ptr_global,
                                               translator->exception_selector_global,
                                               interpreter->get_vm_block_chain_state_gv(),
                                               interpreter->get_expected_bb_token_gv(),
                                               interpreter->get_vm_function_key_gv(),
                                               interpreter->get_opcode_xorshift32_state_gv(),
                                               interpreter->get_vm_code_state_gv(),
                                               translator->get_vm_function_key(),
                                               vm_interpreter_func,
                                               resume_unwind_helper_func,
                                               translator->get_data_seg_size());
    modifier->run();
    recordVMProtection(F, translator->get_gv_code_seg(), vm_interpreter_func);
    changed = true;
  }

  cleanupVMPFusionHelpers(M);
  normalizeModuleLocalDefaultVisibility(M);

  return changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
}

// NoInline 阻止内联，compiler.used 阻止 IPSCCP 折叠调用，保留目标供 OptimizerLast 虚拟化。
// optnone 不能阻止 IPSCCP，且与后续 wrapper 的 AlwaysInline 冲突。
PreservedAnalyses llvm::VMProtectPreparePass::run(Module &M,
                                                  ModuleAnalysisManager &AM) {
  SmallVector<GlobalValue *, 8> Marked;
  for (Function &F : M) {
    if (F.isDeclaration() || F.isVarArg())
      continue;
    if (!isVMProtectTarget(&F))
      continue;
    F.addFnAttr(Attribute::NoInline);
    Marked.push_back(&F);
    if (isIRObfuscationDebugEnabled())
      errs() << "[NDKP] vmprotect-prepare: pinned VMP target (noinline + "
                "compiler.used): " << F.getName() << "\n";
  }
  if (Marked.empty())
    return PreservedAnalyses::all();
  appendToCompilerUsed(M, Marked);
  return PreservedAnalyses::none();
}
#endif
