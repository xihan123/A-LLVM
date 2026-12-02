//===- Watchdog.cpp - Opt-in, one-way Linux AArch64 watchdog ---------------===//
//
// The raw-clone child uses only syscalls and never returns to application code.
// A joinable reaper thread owns clone/wait; the caller's signal mask and SIGCHLD
// disposition are untouched. No EXITKILL, dumpable or PR_SET_PTRACER changes.
// Status: 0 disabled, 1 starting, 2 monitoring, 3 degraded, 4 unavailable,
// 5 stopped, 6 another DSO owns monitoring, 7 cannot reap (policy denied).
// Failure errno is shared word 2; reaping errno/result are words 3/4.
// pidfds are mandatory: unsupported kernels fail setup without numeric kills.
//===----------------------------------------------------------------------===//

#include "llvm/Transforms/Obfuscation/Watchdog.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Linker/Linker.h"
#include "llvm/Pass.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include <string>
#include "llvm/Transforms/Obfuscation/CryptoUtils.h"
#undef R
#undef S
#undef Ch
#undef Maj

using namespace llvm;

namespace {
cl::opt<bool> EnableWatchdog(
    "irobf-watchdog", cl::init(false), cl::NotHidden,
    cl::desc("Enable the Linux AArch64 ctor watchdog (requires detect-entry=ctor)."),
    cl::ZeroOrMore);

enum class WatchdogPolicy { Kill, Degrade };
cl::opt<WatchdogPolicy> Policy(
    "irobf-watchdog-policy", cl::init(WatchdogPolicy::Degrade), cl::NotHidden,
    cl::desc("Watchdog monitor failure policy; attach denial always degrades."),
    cl::values(clEnumValN(WatchdogPolicy::Kill, "kill", "Signal parent on post-attach monitor failure"),
               clEnumValN(WatchdogPolicy::Degrade, "degrade", "Record failure and stop monitoring")),
    cl::ZeroOrMore);

// Keeping the runtime CFG in IR makes the syscall ABI and every child exit
// explicit. It is parsed and verified before linking; it has no host ABI types.
// Hidden linkonce state is shared by TUs in one ELF image. Each TU has private
// code/name data, but cmpxchg permits exactly one ctor winner, including LTO.
// A kernel abstract-socket claim coordinates independently linked DSOs.
const char RuntimeIR[] = R"WD(
$__ndkp_watchdog_guard = comdat any
@__ndkp_watchdog_guard = linkonce_odr hidden global i32 0, comdat, align 4
@__ndkp_watchdog_owner = linkonce_odr hidden global i64 0, comdat($__ndkp_watchdog_guard), align 8
@__ndkp_watchdog_child = linkonce_odr hidden global i64 -1, comdat($__ndkp_watchdog_guard), align 8
@__ndkp_watchdog_reader = linkonce_odr hidden global i64 -1, comdat($__ndkp_watchdog_guard), align 8
@__ndkp_watchdog_status = linkonce_odr hidden global ptr null, comdat($__ndkp_watchdog_guard), align 8
@__ndkp_watchdog_setup = linkonce_odr hidden global i32 0, comdat($__ndkp_watchdog_guard), align 4
@__ndkp_watchdog_parentfd = linkonce_odr hidden global i64 -1, comdat($__ndkp_watchdog_guard), align 8
@__ndkp_watchdog_lockfd = linkonce_odr hidden global i64 -1, comdat($__ndkp_watchdog_guard), align 8
@__ndkp_watchdog_writer = linkonce_odr hidden global i64 -1, comdat($__ndkp_watchdog_guard), align 8
@__ndkp_watchdog_thread = linkonce_odr hidden global i64 0, comdat($__ndkp_watchdog_guard), align 8
@__ndkp_watchdog_joinable = linkonce_odr hidden global i1 false, comdat($__ndkp_watchdog_guard), align 1
@__ndkp_watchdog_fdlock = linkonce_odr hidden global i32 0, comdat($__ndkp_watchdog_guard), align 4
@__dso_handle = external hidden global i8
declare i32 @pthread_create(ptr, ptr, ptr, ptr)
declare i32 @pthread_join(i64, ptr)
declare i32 @pthread_sigmask(i32, ptr, ptr)
declare extern_weak i32 @android_get_device_api_level()
declare extern_weak i32 @__register_atfork(ptr, ptr, ptr, ptr)
declare extern_weak i32 @__cxa_atexit(ptr, ptr, ptr)
@__ndkp_watchdog_name = private constant [9 x i8] c"WATCHDOG_NAME\00"
@__ndkp_watchdog_fd_path = private constant [14 x i8] c"/proc/self/fd\00"
; Each TU defines only its selected marker. Weak references let every TU
; detect a mixed-policy DSO before any TU can start the watchdog.
; WATCHDOG_POLICY_MARKERS

; AArch64 Linux: x8=number, x0..x5=arguments, signed x0=result.
define internal i64 @__ndkp_watchdog_raw(i64 %n, i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f) alwaysinline nounwind {
  %r = call i64 asm sideeffect "svc #0", "={x0},0,{x1},{x2},{x3},{x4},{x5},{x8},~{memory},~{cc}"(i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f, i64 %n)
  ret i64 %r
}

; EINTR is the raw negative errno, not libc errno. Never retry close/clone.
define internal i64 @__ndkp_watchdog_retry(i64 %n, i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f) nounwind {
entry:
  br label %again
again:
  %r = call i64 @__ndkp_watchdog_raw(i64 %n, i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f)
  %intr = icmp eq i64 %r, -4
  br i1 %intr, label %again, label %done
done:
  ret i64 %r
}

define internal void @__ndkp_watchdog_exit() noreturn nounwind {
entry:
  br label %again
again:
  %r = call i64 @__ndkp_watchdog_raw(i64 94, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0)
  br label %again
}

; Parse only a complete, bounded decimal fd name. Dot entries return -1.
define internal i64 @__ndkp_watchdog_fd_number(ptr %name, i64 %limit) nounwind {
entry:
  br label %scan
scan:
  %pos = phi i64 [ 0, %entry ], [ %nextpos, %advance ]
  %value = phi i64 [ 0, %entry ], [ %nextvalue, %advance ]
  %inbounds = icmp ult i64 %pos, %limit
  br i1 %inbounds, label %read, label %invalid
read:
  %p = getelementptr i8, ptr %name, i64 %pos
  %c = load i8, ptr %p, align 1
  %end = icmp eq i8 %c, 0
  br i1 %end, label %done, label %digit
digit:
  %d = sub i8 %c, 48
  %decimal = icmp ult i8 %d, 10
  %digit64 = zext i8 %d to i64
  %scaled = mul i64 %value, 10
  %nextvalue = add i64 %scaled, %digit64
  %fits = icmp ule i64 %nextvalue, 2147483647
  %valid = and i1 %decimal, %fits
  br i1 %valid, label %advance, label %invalid
advance:
  %nextpos = add i64 %pos, 1
  br label %scan
done:
  %nonempty = icmp ne i64 %pos, 0
  %result = select i1 %nonempty, i64 %value, i64 -1
  ret i64 %result
invalid:
  ret i64 -1
}

; The raw-clone child must not retain application pipe/socket/file lifetimes.
; Keep the watchdog writer and parent pidfd, plus the directory fd while scanning.
; No close_range dependency; an inaccessible/malformed enumeration fails setup.
define internal i1 @__ndkp_watchdog_close_fds(i64 %writer, i64 %parentfd) nounwind {
entry:
  %buffer = alloca [4096 x i8], align 8
  %bp = ptrtoint ptr %buffer to i64
  %path = ptrtoint ptr @__ndkp_watchdog_fd_path to i64
  ; AArch64: O_DIRECTORY=040000 (16384), O_CLOEXEC=02000000 (524288).
  ; openat(AT_FDCWD, path, O_RDONLY|O_DIRECTORY|O_CLOEXEC, 0).
  %dir = call i64 @__ndkp_watchdog_retry(i64 56, i64 -100, i64 %path, i64 540672, i64 0, i64 0, i64 0)
  %opened = icmp sge i64 %dir, 0
  br i1 %opened, label %batch, label %failed
batch:
  %n = call i64 @__ndkp_watchdog_retry(i64 61, i64 %dir, i64 %bp, i64 4096, i64 0, i64 0, i64 0)
  %eof = icmp eq i64 %n, 0
  br i1 %eof, label %finish, label %check_batch
check_batch:
  %positive = icmp sgt i64 %n, 0
  %fits = icmp ule i64 %n, 4096
  %valid = and i1 %positive, %fits
  br i1 %valid, label %record, label %close_failed
record:
  %offset = phi i64 [ 0, %check_batch ], [ %next, %advance ]
  %remaining = sub i64 %n, %offset
  %has_header = icmp uge i64 %remaining, 20
  br i1 %has_header, label %length, label %close_failed
length:
  ; linux_dirent64: u64 ino, s64 off, u16 reclen, u8 type, char name[].
  %recordp = getelementptr i8, ptr %buffer, i64 %offset
  %lenp = getelementptr i8, ptr %recordp, i64 16
  %len16 = load i16, ptr %lenp, align 1
  %len = zext i16 %len16 to i64
  %long_enough = icmp uge i64 %len, 20
  %within = icmp ule i64 %len, %remaining
  %valid_length = and i1 %long_enough, %within
  br i1 %valid_length, label %name, label %close_failed
name:
  %namep = getelementptr i8, ptr %recordp, i64 19
  %limit = sub i64 %len, 19
  %fd = call i64 @__ndkp_watchdog_fd_number(ptr %namep, i64 %limit)
  %numeric = icmp sge i64 %fd, 0
  %is_writer = icmp eq i64 %fd, %writer
  %is_dir = icmp eq i64 %fd, %dir
  %is_parentfd = icmp eq i64 %fd, %parentfd
  %keep0 = or i1 %is_writer, %is_dir
  %keep = or i1 %keep0, %is_parentfd
  %other = xor i1 %keep, true
  %close = and i1 %numeric, %other
  br i1 %close, label %close_fd, label %advance
close_fd:
  ; Linux releases the descriptor even on EINTR. Retrying close can close a
  ; reused descriptor; EBADF is harmless for an already-closed directory entry.
  %closed = call i64 @__ndkp_watchdog_raw(i64 57, i64 %fd, i64 0, i64 0, i64 0, i64 0, i64 0)
  %ok = icmp eq i64 %closed, 0
  %intr = icmp eq i64 %closed, -4
  %absent = icmp eq i64 %closed, -9
  %released = or i1 %ok, %intr
  %safe = or i1 %released, %absent
  br i1 %safe, label %advance, label %close_failed
advance:
  %next = add i64 %offset, %len
  %more = icmp ult i64 %next, %n
  br i1 %more, label %record, label %batch
finish:
  %finished = call i64 @__ndkp_watchdog_raw(i64 57, i64 %dir, i64 0, i64 0, i64 0, i64 0, i64 0)
  %finished_ok = icmp eq i64 %finished, 0
  %finished_intr = icmp eq i64 %finished, -4
  %success = or i1 %finished_ok, %finished_intr
  ret i1 %success
close_failed:
  %discard = call i64 @__ndkp_watchdog_raw(i64 57, i64 %dir, i64 0, i64 0, i64 0, i64 0, i64 0)
  br label %failed
failed:
  ret i1 false
}

; nanosleep remainder prevents signal delivery from turning the loop busy.
define internal i1 @__ndkp_watchdog_delay(i64 %ns) nounwind {
entry:
  %ts = alloca { i64, i64 }, align 8
  %rem = alloca { i64, i64 }, align 8
  %interval = insertvalue { i64, i64 } zeroinitializer, i64 %ns, 1
  store { i64, i64 } %interval, ptr %ts, align 8
  %req = ptrtoint ptr %ts to i64
  %left = ptrtoint ptr %rem to i64
  br label %sleep
sleep:
  %r = call i64 @__ndkp_watchdog_raw(i64 101, i64 %req, i64 %left, i64 0, i64 0, i64 0, i64 0)
  %intr = icmp eq i64 %r, -4
  br i1 %intr, label %resume, label %done
resume:
  %remaining = load { i64, i64 }, ptr %rem, align 8
  store { i64, i64 } %remaining, ptr %ts, align 8
  br label %sleep
done:
  %ok = icmp eq i64 %r, 0
  ret i1 %ok
}

; events=0 on the write end detects loss of every reader without SIGPIPE.
define internal i1 @__ndkp_watchdog_alive(i64 %parent, i64 %writer) nounwind {
entry:
  %poll = alloca { i32, i16, i16 }, align 4
  %timeout = alloca { i64, i64 }, align 8
  %wfd = trunc i64 %writer to i32
  %v = insertvalue { i32, i16, i16 } zeroinitializer, i32 %wfd, 0
  store { i32, i16, i16 } %v, ptr %poll, align 4
  store { i64, i64 } zeroinitializer, ptr %timeout, align 8
  %fp = ptrtoint ptr %poll to i64
  %tp = ptrtoint ptr %timeout to i64
  %p = call i64 @__ndkp_watchdog_raw(i64 173, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0)
  %same = icmp eq i64 %p, %parent
  %r = call i64 @__ndkp_watchdog_retry(i64 73, i64 %fp, i64 1, i64 %tp, i64 0, i64 8, i64 0)
  %quiet = icmp eq i64 %r, 0
  %alive = and i1 %same, %quiet
  ret i1 %alive
}

; Only the child applies policy, using the pre-clone parent instance handle.
define internal void @__ndkp_watchdog_fail(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd, i64 %error) noreturn nounwind {
entry:
  %status = getelementptr i32, ptr %shared, i32 1
  %errno = getelementptr i32, ptr %shared, i32 2
  %err32 = trunc i64 %error to i32
  store atomic i32 %err32, ptr %errno release, align 4
  call void @__ndkp_watchdog_status_store(ptr %status, i32 3)
  %alive = call i1 @__ndkp_watchdog_alive(i64 %parent, i64 %writer)
  %gate = load atomic i32, ptr %shared acquire, align 4
  %running = icmp eq i32 %gate, 1
  %valid = and i1 %alive, %running
  %kill = and i1 %valid, WATCHDOG_KILL
  br i1 %kill, label %signal, label %exit
signal:
  %r = call i64 @__ndkp_watchdog_retry(i64 424, i64 %parentfd, i64 9, i64 0, i64 0, i64 0, i64 0)
  br label %exit
exit:
  call void @__ndkp_watchdog_exit()
  unreachable
}

define internal void @__ndkp_watchdog_child_loop(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd) noreturn nounwind {
entry:
  %status = getelementptr i32, ptr %shared, i32 1
  %waitstatus = alloca i32, align 4
  %wp = ptrtoint ptr %waitstatus to i64
  br label %barrier
barrier:
  %live0 = call i1 @__ndkp_watchdog_alive(i64 %parent, i64 %writer)
  br i1 %live0, label %gate, label %exit
gate:
  %g = load atomic i32, ptr %shared acquire, align 4
  switch i32 %g, label %exit [ i32 0, label %barrier_sleep
                              i32 1, label %name ]
barrier_sleep:
  %slept0 = call i1 @__ndkp_watchdog_delay(i64 100000000)
  br i1 %slept0, label %barrier, label %setup_failure
name:
  %np = ptrtoint ptr @__ndkp_watchdog_name to i64
  %named = call i64 @__ndkp_watchdog_raw(i64 167, i64 15, i64 %np, i64 0, i64 0, i64 0, i64 0)
  %nameok = icmp eq i64 %named, 0
  br i1 %nameok, label %check, label %setup_failure
check:
  %live = call i1 @__ndkp_watchdog_alive(i64 %parent, i64 %writer)
  %mode = load atomic i32, ptr %shared acquire, align 4
  %enabled = icmp eq i32 %mode, 1
  %go = and i1 %live, %enabled
  br i1 %go, label %seize, label %exit
seize:
  ; PTRACE_SEIZE=0x4206, options=0: no injected SIGSTOP, no EXITKILL.
  ; A killed watchdog can be auto-detached without stranding a group-stop.
  %seized = call i64 @__ndkp_watchdog_retry(i64 117, i64 16902, i64 %parent, i64 0, i64 0, i64 0, i64 0)
  %seizedok = icmp eq i64 %seized, 0
  br i1 %seizedok, label %interrupt, label %seize_failure
interrupt:
  ; PTRACE_INTERRUPT=0x4207 produces PTRACE_EVENT_STOP, normally SIGTRAP.
  %interrupted = call i64 @__ndkp_watchdog_retry(i64 117, i64 16903, i64 %parent, i64 0, i64 0, i64 0, i64 0)
  %interruptok = icmp eq i64 %interrupted, 0
  br i1 %interruptok, label %wait, label %interrupt_failure
wait:
  ; __WALL permits waiting for this tracee, even though it is our parent.
  %waited = call i64 @__ndkp_watchdog_retry(i64 260, i64 %parent, i64 %wp, i64 1073741825, i64 0, i64 0, i64 0)
  %pending = icmp eq i64 %waited, 0
  br i1 %pending, label %wait_pending, label %wait_result
wait_pending:
  %wait_live = call i1 @__ndkp_watchdog_alive(i64 %parent, i64 %writer)
  %wait_gate = load atomic i32, ptr %shared acquire, align 4
  %wait_running = icmp eq i32 %wait_gate, 1
  %wait_go = and i1 %wait_live, %wait_running
  br i1 %wait_go, label %wait_sleep, label %exit
wait_sleep:
  %wait_slept = call i1 @__ndkp_watchdog_delay(i64 1000000)
  br i1 %wait_slept, label %wait, label %delay_failure
wait_result:
  %waitok = icmp eq i64 %waited, %parent
  br i1 %waitok, label %stopped, label %wait_failure
stopped:
  %ws = load i32, ptr %waitstatus, align 4
  %low = and i32 %ws, 255
  %isstop = icmp eq i32 %low, 127
  br i1 %isstop, label %signal_kind, label %exit
signal_kind:
  %shifted = lshr i32 %ws, 8
  %sig = and i32 %shifted, 255
  %event = lshr i32 %ws, 16
  %eventstop = icmp eq i32 %event, 128
  br i1 %eventstop, label %event_stop, label %delivery_stop
event_stop:
  %trap = icmp eq i32 %sig, 5
  br i1 %trap, label %detach, label %group_stop
group_stop:
  ; Genuine job-control stops are not our synthetic interrupt. LISTEN keeps
  ; their stopped state intact until SIGCONT produces the next event-stop.
  %stop = icmp eq i32 %sig, 19
  %tstp = icmp eq i32 %sig, 20
  %ttin = icmp eq i32 %sig, 21
  %ttou = icmp eq i32 %sig, 22
  %job1 = or i1 %stop, %tstp
  %job2 = or i1 %ttin, %ttou
  %job = or i1 %job1, %job2
  br i1 %job, label %listen, label %unexpected_stop
listen:
  %listened = call i64 @__ndkp_watchdog_retry(i64 117, i64 16904, i64 %parent, i64 0, i64 0, i64 0, i64 0)
  %listenok = icmp eq i64 %listened, 0
  br i1 %listenok, label %wait, label %listen_failure
delivery_stop:
  %delivery = icmp eq i32 %event, 0
  br i1 %delivery, label %forward, label %unexpected_stop
forward:
  ; Forward real signals (including an application SIGTRAP). Reissue the
  ; interrupt after CONT: a racing delivery-stop may consume the first one.
  %sig64 = zext i32 %sig to i64
  %continued = call i64 @__ndkp_watchdog_retry(i64 117, i64 7, i64 %parent, i64 0, i64 %sig64, i64 0, i64 0)
  %contok = icmp eq i64 %continued, 0
  br i1 %contok, label %interrupt, label %continue_failure
detach:
  ; DETACH is legal only after wait4 reported the tracing stop.
  %detached = call i64 @__ndkp_watchdog_retry(i64 117, i64 17, i64 %parent, i64 0, i64 0, i64 0, i64 0)
  %detachok = icmp eq i64 %detached, 0
  br i1 %detachok, label %delay, label %detach_failure
delay:
  call void @__ndkp_watchdog_status_store(ptr %status, i32 2)
  %slept = call i1 @__ndkp_watchdog_delay(i64 100000000)
  br i1 %slept, label %check, label %delay_failure
seize_failure:
  ; Yama, SELinux and an existing tracer all produce attach denial. Without
  ; changing host-wide authorization this is expected and must never kill.
  %errno = getelementptr i32, ptr %shared, i32 2
  %err32 = trunc i64 %seized to i32
  store atomic i32 %err32, ptr %errno release, align 4
  call void @__ndkp_watchdog_status_store(ptr %status, i32 3)
  br label %exit
interrupt_failure:
  call void @__ndkp_watchdog_fail(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd, i64 %interrupted)
  unreachable
listen_failure:
  call void @__ndkp_watchdog_fail(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd, i64 %listened)
  unreachable
unexpected_stop:
  call void @__ndkp_watchdog_fail(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd, i64 -1)
  unreachable
wait_failure:
  call void @__ndkp_watchdog_fail(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd, i64 %waited)
  unreachable
continue_failure:
  call void @__ndkp_watchdog_fail(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd, i64 %continued)
  unreachable
detach_failure:
  call void @__ndkp_watchdog_fail(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd, i64 %detached)
  unreachable
delay_failure:
  call void @__ndkp_watchdog_fail(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd, i64 -1)
  unreachable
setup_failure:
  call void @__ndkp_watchdog_status_store(ptr %status, i32 4)
  br label %exit
exit:
  call void @__ndkp_watchdog_exit()
  unreachable
}

; Fork callbacks serialize only raw descriptor transactions. They never hold
; this lock across pthread_create/join, registration, or another libc lock.
define internal void @__ndkp_watchdog_fd_lock() nounwind {
entry:
  br label %try
try:
  %pair = cmpxchg ptr @__ndkp_watchdog_fdlock, i32 0, i32 1 acquire monotonic
  %won = extractvalue { i32, i1 } %pair, 1
  br i1 %won, label %done, label %yield
yield:
  %r = call i64 @__ndkp_watchdog_raw(i64 124, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0)
  br label %try
done:
  ret void
}

define internal void @__ndkp_watchdog_fd_unlock() nounwind {
  store atomic i32 0, ptr @__ndkp_watchdog_fdlock release, align 4
  ret void
}

; A reaper failure is terminal. Child-side status updates may race it through
; the shared mapping, so status 7 is a one-way value.
define internal void @__ndkp_watchdog_status_store(ptr %status, i32 %value) nounwind {
entry:
  br label %try
try:
  %old = load atomic i32, ptr %status acquire, align 4
  %terminal = icmp eq i32 %old, 7
  br i1 %terminal, label %done, label %exchange
exchange:
  %pair = cmpxchg ptr %status, i32 %old, i32 %value acq_rel acquire
  %won = extractvalue { i32, i1 } %pair, 1
  br i1 %won, label %done, label %try
done:
  ret void
}

; Exchange descriptor ownership before close; never retry close.
define internal void @__ndkp_watchdog_close_slot_locked(ptr %slot) nounwind {
entry:
  %fd = atomicrmw xchg ptr %slot, i64 -1 acq_rel, align 8
  %valid = icmp sge i64 %fd, 0
  br i1 %valid, label %close, label %done
close:
  %r = call i64 @__ndkp_watchdog_raw(i64 57, i64 %fd, i64 0, i64 0, i64 0, i64 0, i64 0)
  br label %done
done:
  ret void
}

define internal void @__ndkp_watchdog_close_slot(ptr %slot) nounwind {
entry:
  call void @__ndkp_watchdog_fd_lock()
  call void @__ndkp_watchdog_close_slot_locked(ptr %slot)
  call void @__ndkp_watchdog_fd_unlock()
  ret void
}

define internal void @__ndkp_watchdog_fork_prepare() nounwind {
  call void @__ndkp_watchdog_fd_lock()
  ret void
}

define internal void @__ndkp_watchdog_fork_parent() nounwind {
  call void @__ndkp_watchdog_fd_unlock()
  ret void
}

define internal void @__ndkp_watchdog_fork_child() nounwind {
entry:
  ; The child has no reaper thread. The prepare lock is inherited held.
  call void @__ndkp_watchdog_fd_unlock()
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_writer)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_reader)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_child)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_parentfd)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_lockfd)
  %shared = load ptr, ptr @__ndkp_watchdog_status, align 8
  store ptr null, ptr @__ndkp_watchdog_status, align 8
  store i1 false, ptr @__ndkp_watchdog_joinable, align 1
  %mapped = icmp ne ptr %shared, null
  br i1 %mapped, label %unmap, label %done
unmap:
  %addr = ptrtoint ptr %shared to i64
  %u = call i64 @__ndkp_watchdog_raw(i64 215, i64 %addr, i64 4096, i64 0, i64 0, i64 0, i64 0)
  br label %done
done:
  store atomic i32 5, ptr @__ndkp_watchdog_setup release, align 4
  ret void
}

; This pthread owns all child waits. clone's exit_signal=0 avoids application
; SIGCHLD handlers, including SA_NOCLDWAIT. __WCLONE selects only our child.
; libc keeps its internal coordination signals available on the pthread.
; The raw child is outside libc's thread list and blocks every maskable signal.
define internal ptr @__ndkp_watchdog_reaper(ptr %shared) nounwind {
entry:
  %status = getelementptr i32, ptr %shared, i32 1
  ; Linux glibc sigset_t is 128 bytes, bionic's is 8; provide enough for both.
  %mask = alloca [16 x i64], align 8
  store [16 x i64] [i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1, i64 -1], ptr %mask, align 8
  %masked = call i32 @pthread_sigmask(i32 2, ptr %mask, ptr null)
  %maskok = icmp eq i32 %masked, 0
  br i1 %maskok, label %check, label %failed
check:
  %gate = load atomic i32, ptr %shared acquire, align 4
  %running = icmp eq i32 %gate, 1
  br i1 %running, label %clone, label %return
clone:
  call void @__ndkp_watchdog_fd_lock()
  %fds = alloca [2 x i32], align 4
  %fp = ptrtoint ptr %fds to i64
  %piped = call i64 @__ndkp_watchdog_raw(i64 59, i64 %fp, i64 526336, i64 0, i64 0, i64 0, i64 0)
  %pipeok = icmp eq i64 %piped, 0
  br i1 %pipeok, label %fork, label %pipe_failed
pipe_failed:
  call void @__ndkp_watchdog_fd_unlock()
  br label %failed
fork:
  %read32 = load i32, ptr %fds, align 4
  %wptr = getelementptr [2 x i32], ptr %fds, i32 0, i32 1
  %write32 = load i32, ptr %wptr, align 4
  %reader = sext i32 %read32 to i64
  %writer = sext i32 %write32 to i64
  store atomic i64 %reader, ptr @__ndkp_watchdog_reader release, align 8
  store atomic i64 %writer, ptr @__ndkp_watchdog_writer release, align 8
  %parent = load i64, ptr @__ndkp_watchdog_owner, align 8
  %parentfd = load i64, ptr @__ndkp_watchdog_parentfd, align 8
  %childfd32 = alloca i32, align 4
  %cp = ptrtoint ptr %childfd32 to i64
  ; CLONE_PIDFD is atomic with process creation; no pidfd_open(PID) race.
  %child = call i64 @__ndkp_watchdog_raw(i64 220, i64 4096, i64 0, i64 %cp, i64 0, i64 0, i64 0)
  %ischild = icmp eq i64 %child, 0
  br i1 %ischild, label %child_path, label %parent_path
child_path:
  %mp = ptrtoint ptr %mask to i64
  %child_masked = call i64 @__ndkp_watchdog_raw(i64 135, i64 2, i64 %mp, i64 0, i64 8, i64 0, i64 0)
  %child_maskok = icmp eq i64 %child_masked, 0
  br i1 %child_maskok, label %child_fds, label %child_failed
child_fds:
  %clean = call i1 @__ndkp_watchdog_close_fds(i64 %writer, i64 %parentfd)
  br i1 %clean, label %child_ready, label %child_failed
child_ready:
  call void @__ndkp_watchdog_child_loop(ptr %shared, i64 %parent, i64 %writer, i64 %parentfd)
  unreachable
child_failed:
  call void @__ndkp_watchdog_status_store(ptr %status, i32 4)
  call void @__ndkp_watchdog_exit()
  unreachable
parent_path:
  call void @__ndkp_watchdog_close_slot_locked(ptr @__ndkp_watchdog_writer)
  %forkok = icmp sgt i64 %child, 0
  br i1 %forkok, label %publish, label %clone_failed
publish:
  %cfd32 = load i32, ptr %childfd32, align 4
  %cfd = sext i32 %cfd32 to i64
  store atomic i64 %cfd, ptr @__ndkp_watchdog_child release, align 8
  call void @__ndkp_watchdog_fd_unlock()
  ; Dtor may have run before publication. It joins us before closing pidfds.
  %mode = load atomic i32, ptr %shared acquire, align 4
  %go = icmp eq i32 %mode, 1
  br i1 %go, label %wait, label %stop
stop:
  %k = call i64 @__ndkp_watchdog_raw(i64 424, i64 %cfd, i64 9, i64 0, i64 0, i64 0, i64 0)
  br label %wait
wait:
  %ws = alloca i32, align 4
  %wp = ptrtoint ptr %ws to i64
  %reaped = call i64 @__ndkp_watchdog_retry(i64 260, i64 %child, i64 %wp, i64 2684354560, i64 0, i64 0, i64 0)
  %reap_errno = getelementptr i32, ptr %shared, i32 3
  %reap_state = getelementptr i32, ptr %shared, i32 4
  %wait_ok = icmp eq i64 %reaped, %child
  %no_child = icmp eq i64 %reaped, -10
  %finished = or i1 %wait_ok, %no_child
  br i1 %finished, label %reap_done, label %wait_error
wait_error:
  %wait_err = trunc i64 %reaped to i32
  store atomic i32 %wait_err, ptr %reap_errno release, align 4
  br label %waitid_pidfd
waitid_pidfd:
  %info = alloca [128 x i8], align 8
  %ip = ptrtoint ptr %info to i64
  ; P_PIDFD=3 binds the fallback wait to the same process instance.
  %wait_id = call i64 @__ndkp_watchdog_retry(i64 95, i64 3, i64 %cfd, i64 %ip, i64 2684354564, i64 0, i64 0)
  %id_ok = icmp eq i64 %wait_id, 0
  %id_no_child = icmp eq i64 %wait_id, -10
  %id_finished = or i1 %id_ok, %id_no_child
  br i1 %id_finished, label %id_reap_done, label %waitid_compat
waitid_compat:
  %old_kernel = icmp eq i64 %wait_id, -22
  %no_syscall = icmp eq i64 %wait_id, -38
  %compat = or i1 %old_kernel, %no_syscall
  br i1 %compat, label %waitid_pid, label %reap_failed
waitid_pid:
  ; Old pidfd backports may lack P_PIDFD waitid. __WNOTHREAD restricts this
  ; wait to this private pthread, which creates exactly one child, once.
  ; Even if the host reaps it first, a reused PID owned by another thread
  ; cannot match. No numeric PID is ever used to send a signal.
  %pid_wait = call i64 @__ndkp_watchdog_retry(i64 95, i64 1, i64 %child, i64 %ip, i64 2684354564, i64 0, i64 0)
  %pid_ok = icmp eq i64 %pid_wait, 0
  %pid_no_child = icmp eq i64 %pid_wait, -10
  %pid_finished = or i1 %pid_ok, %pid_no_child
  br i1 %pid_finished, label %pid_reap_done, label %reap_failed
id_reap_done:
  %id_result = select i1 %id_ok, i32 1, i32 2
  store atomic i32 %id_result, ptr %reap_state release, align 4
  br label %close_reader
pid_reap_done:
  %pid_result = select i1 %pid_ok, i32 1, i32 2
  store atomic i32 %pid_result, ptr %reap_state release, align 4
  br label %close_reader
reap_done:
  %wait_result = select i1 %wait_ok, i32 1, i32 2
  store atomic i32 %wait_result, ptr %reap_state release, align 4
  br label %close_reader
reap_failed:
  %last_error = phi i64 [ %wait_id, %waitid_compat ], [ %pid_wait, %waitid_pid ]
  %id_err = trunc i64 %last_error to i32
  store atomic i32 %id_err, ptr %reap_errno release, align 4
  store atomic i32 3, ptr %reap_state release, align 4
  store atomic i32 7, ptr %status release, align 4
  br label %close_reader
close_reader:
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_writer)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_reader)
  ; Preserve explicit degraded/setup failure states; an externally killed
  ; watchdog records stopped and never kills the surviving host.
  %old = load atomic i32, ptr %status acquire, align 4
  %active = icmp ule i32 %old, 2
  br i1 %active, label %stopped, label %return
stopped:
  call void @__ndkp_watchdog_status_store(ptr %status, i32 5)
  br label %return
clone_failed:
  call void @__ndkp_watchdog_fd_unlock()
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_writer)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_reader)
  br label %failed
failed:
  call void @__ndkp_watchdog_status_store(ptr %status, i32 4)
  br label %return
return:
  ret ptr null
}

define internal void @ndkp_watchdog_ctor() nounwind {
entry:
  %has_kill_policy = icmp ne ptr @__ndkp_watchdog_policy_kill, null
  %has_degrade_policy = icmp ne ptr @__ndkp_watchdog_policy_degrade, null
  %mixed_policy = and i1 %has_kill_policy, %has_degrade_policy
  br i1 %mixed_policy, label %policy_conflict, label %claim_guard
policy_conflict:
  store atomic i32 4, ptr @__ndkp_watchdog_setup release, align 4
  ret void
claim_guard:
  %claim = cmpxchg ptr @__ndkp_watchdog_guard, i32 0, i32 1 acq_rel acquire
  %won = extractvalue { i32, i1 } %claim, 1
  br i1 %won, label %start, label %return
start:
  store atomic i32 1, ptr @__ndkp_watchdog_setup release, align 4
  %parent = call i64 @__ndkp_watchdog_raw(i64 172, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0)
  store i64 %parent, ptr @__ndkp_watchdog_owner, align 8
  br i1 WATCHDOG_ANDROID, label %android_api, label %register_check
android_api:
  ; Both required pidfd syscalls are in bionic's app policy from API31.
  ; Weak lookup avoids a new strong API29 dependency on older devices.
  %has_api_query = icmp ne ptr @android_get_device_api_level, null
  br i1 %has_api_query, label %android_version, label %unavailable
android_version:
  %api = call i32 @android_get_device_api_level()
  %supported_api = icmp sge i32 %api, 31
  br i1 %supported_api, label %register_check, label %unavailable
register_check:
  ; Register cleanup before opening descriptors. __cxa_finalize invokes this
  ; DSO-bound callback before libc unregisters its atfork handlers on dlclose.
  %has_cxa_atexit = icmp ne ptr @__cxa_atexit, null
  br i1 %has_cxa_atexit, label %atexit_register, label %unavailable
atexit_register:
  %atexit_result = call i32 @__cxa_atexit(ptr @__ndkp_watchdog_dlclose_cleanup, ptr null, ptr @__dso_handle)
  %atexit_ok = icmp eq i32 %atexit_result, 0
  br i1 %atexit_ok, label %register_atfork_check, label %unavailable
register_atfork_check:
  ; Registration precedes every FD creation and is tied to this ELF image.
  ; libc unregisters callbacks on __cxa_finalize(__dso_handle) at dlclose.
  %has_register = icmp ne ptr @__register_atfork, null
  br i1 %has_register, label %register, label %unavailable
register:
  %registered = call i32 @__register_atfork(ptr @__ndkp_watchdog_fork_prepare, ptr @__ndkp_watchdog_fork_parent, ptr @__ndkp_watchdog_fork_child, ptr @__dso_handle)
  %registered_ok = icmp eq i32 %registered, 0
  br i1 %registered_ok, label %claim_socket, label %unavailable
claim_socket:
  ; Abstract namespace socket: one owner per TGID, independent of ELF binding.
  ; The claim is held until the owner's dtor joins its reaper.
  call void @__ndkp_watchdog_fd_lock()
  %lock = call i64 @__ndkp_watchdog_raw(i64 198, i64 1, i64 524290, i64 0, i64 0, i64 0, i64 0)
  %lockok = icmp sge i64 %lock, 0
  br i1 %lockok, label %bind, label %unlock_unavailable
bind:
  store atomic i64 %lock, ptr @__ndkp_watchdog_lockfd release, align 8
  %addr = alloca { i16, [14 x i8], i64 }, align 8
  store { i16, [14 x i8], i64 } { i16 1, [14 x i8] c"\00ndkp.watch.v1", i64 0 }, ptr %addr, align 8
  %pidp = getelementptr { i16, [14 x i8], i64 }, ptr %addr, i32 0, i32 2
  store i64 %parent, ptr %pidp, align 8
  %ap = ptrtoint ptr %addr to i64
  %bound = call i64 @__ndkp_watchdog_raw(i64 200, i64 %lock, i64 %ap, i64 24, i64 0, i64 0, i64 0)
  %boundok = icmp eq i64 %bound, 0
  br i1 %boundok, label %pidfd, label %bind_failed
bind_failed:
  %busy = icmp eq i64 %bound, -98
  %state = select i1 %busy, i32 6, i32 4
  store atomic i32 %state, ptr @__ndkp_watchdog_setup release, align 4
  call void @__ndkp_watchdog_fd_unlock()
  br label %cleanup
pidfd:
  %pfd = call i64 @__ndkp_watchdog_raw(i64 434, i64 %parent, i64 0, i64 0, i64 0, i64 0, i64 0)
  %pfdok = icmp sge i64 %pfd, 0
  br i1 %pfdok, label %map, label %unlock_unavailable
map:
  store atomic i64 %pfd, ptr @__ndkp_watchdog_parentfd release, align 8
  %mapped = call i64 @__ndkp_watchdog_raw(i64 222, i64 0, i64 4096, i64 3, i64 33, i64 -1, i64 0)
  %mapok = icmp ult i64 %mapped, -4095
  br i1 %mapok, label %thread, label %unlock_unavailable
thread:
  %shared = inttoptr i64 %mapped to ptr
  store ptr %shared, ptr @__ndkp_watchdog_status, align 8
  store atomic i32 1, ptr %shared release, align 4
  %status = getelementptr i32, ptr %shared, i32 1
  store atomic i32 1, ptr %status release, align 4
  call void @__ndkp_watchdog_fd_unlock()
  %created = call i32 @pthread_create(ptr @__ndkp_watchdog_thread, ptr null, ptr @__ndkp_watchdog_reaper, ptr %shared)
  %ok = icmp eq i32 %created, 0
  br i1 %ok, label %started, label %thread_failed
started:
  store i1 true, ptr @__ndkp_watchdog_joinable, align 1
  br label %return
thread_failed:
  call void @__ndkp_watchdog_status_store(ptr %status, i32 4)
  br label %unavailable
unlock_unavailable:
  call void @__ndkp_watchdog_fd_unlock()
  br label %unavailable
unavailable:
  store atomic i32 4, ptr @__ndkp_watchdog_setup release, align 4
  br label %cleanup
cleanup:
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_parentfd)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_lockfd)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_writer)
  call void @__ndkp_watchdog_fd_lock()
  %cleanup_shared = load ptr, ptr @__ndkp_watchdog_status, align 8
  %cleanup_mapped = icmp ne ptr %cleanup_shared, null
  br i1 %cleanup_mapped, label %unmap, label %cleanup_unlock
unmap:
  %cleanup_addr = ptrtoint ptr %cleanup_shared to i64
  store ptr null, ptr @__ndkp_watchdog_status, align 8
  %unmapped = call i64 @__ndkp_watchdog_raw(i64 215, i64 %cleanup_addr, i64 4096, i64 0, i64 0, i64 0, i64 0)
  br label %cleanup_unlock
cleanup_unlock:
  call void @__ndkp_watchdog_fd_unlock()
  br label %return
return:
  ret void
}

define internal void @ndkp_watchdog_dtor() nounwind {
entry:
  %me = call i64 @__ndkp_watchdog_raw(i64 172, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0)
  %owner = load i64, ptr @__ndkp_watchdog_owner, align 8
  %mine = icmp eq i64 %me, %owner
  br i1 %mine, label %claim_guard, label %fork_cleanup
fork_cleanup:
  ; Ordinary fork copied fds and this DSO's globals, but not the pthread.
  ; Drop only the child's references: never change the parent's shared gate.
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_writer)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_reader)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_child)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_parentfd)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_lockfd)
  call void @__ndkp_watchdog_fd_lock()
  %fork_shared = load ptr, ptr @__ndkp_watchdog_status, align 8
  %fork_mapped = icmp ne ptr %fork_shared, null
  br i1 %fork_mapped, label %fork_unmap, label %fork_unlock
fork_unmap:
  %fork_addr = ptrtoint ptr %fork_shared to i64
  store ptr null, ptr @__ndkp_watchdog_status, align 8
  %fork_unmapped = call i64 @__ndkp_watchdog_raw(i64 215, i64 %fork_addr, i64 4096, i64 0, i64 0, i64 0, i64 0)
  br label %fork_unlock
fork_unlock:
  call void @__ndkp_watchdog_fd_unlock()
  br label %return
claim_guard:
  %claim = cmpxchg ptr @__ndkp_watchdog_guard, i32 1, i32 2 acq_rel acquire
  %won = extractvalue { i32, i1 } %claim, 1
  br i1 %won, label %stop, label %return
stop:
  %shared = load ptr, ptr @__ndkp_watchdog_status, align 8
  %mapped = icmp ne ptr %shared, null
  br i1 %mapped, label %stop_shared, label %finish
stop_shared:
  store atomic i32 2, ptr %shared release, align 4
  %childfd = load atomic i64, ptr @__ndkp_watchdog_child acquire, align 8
  %valid = icmp sge i64 %childfd, 0
  br i1 %valid, label %signal, label %join_check
signal:
  %k = call i64 @__ndkp_watchdog_raw(i64 424, i64 %childfd, i64 9, i64 0, i64 0, i64 0, i64 0)
  br label %join_check
join_check:
  %joinable = load i1, ptr @__ndkp_watchdog_joinable, align 1
  br i1 %joinable, label %join, label %release
join:
  %thread = load i64, ptr @__ndkp_watchdog_thread, align 8
  %joined = call i32 @pthread_join(i64 %thread, ptr null)
  ; Never return into dlclose while this DSO's reaper could still execute.
  %ok = icmp eq i32 %joined, 0
  br i1 %ok, label %release, label %join_fatal
join_fatal:
  call void @__ndkp_watchdog_exit()
  unreachable
release:
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_child)
  ; Join above without fd_lock; then transfer/unmap the status mapping as one
  ; transaction with fork's prepare handler.
  call void @__ndkp_watchdog_fd_lock()
  %release_shared = load ptr, ptr @__ndkp_watchdog_status, align 8
  %release_mapped = icmp ne ptr %release_shared, null
  br i1 %release_mapped, label %release_unmap, label %release_unlock
release_unmap:
  %addr = ptrtoint ptr %release_shared to i64
  store ptr null, ptr @__ndkp_watchdog_status, align 8
  %u = call i64 @__ndkp_watchdog_raw(i64 215, i64 %addr, i64 4096, i64 0, i64 0, i64 0, i64 0)
  br label %release_unlock
release_unlock:
  call void @__ndkp_watchdog_fd_unlock()
  br label %finish
finish:
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_parentfd)
  call void @__ndkp_watchdog_close_slot(ptr @__ndkp_watchdog_lockfd)
  store atomic i32 5, ptr @__ndkp_watchdog_setup release, align 4
  br label %return
return:
  ret void
}

define internal void @__ndkp_watchdog_dlclose_cleanup(ptr %arg) nounwind {
  call void @ndkp_watchdog_dtor()
  ret void
}

)WD";

class Watchdog : public ModulePass {
public:
  static char ID;
  Watchdog() : ModulePass(ID) {}

  bool runOnModule(Module &M) override {
    if (!EnableWatchdog)
      return false;
    auto &Options = cl::getRegisteredOptions();
    auto It = Options.find("irobf-detect-entry");
    if (It == Options.end() ||
        static_cast<cl::opt<std::string> *>(It->second)->getValue() != "ctor")
      report_fatal_error("-irobf-watchdog requires -irobf-detect-entry=ctor (auto/main/jni are unsupported)");
    Triple T(M.getTargetTriple());
    if (!T.isOSLinux() || T.getArch() != Triple::aarch64 ||
        !M.getDataLayout().isLittleEndian() ||
        M.getDataLayout().getPointerSizeInBits() != 64)
      report_fatal_error("-irobf-watchdog supports only little-endian Linux/Android AArch64 LP64");
    // Survives LTO and a second execution of the obfuscation pipeline.
    if (M.getNamedMetadata("ndkp.watchdog.injected"))
      return false;
    for (const GlobalValue &G : M.global_values())
      if (G.getName().starts_with("__ndkp_watchdog_") ||
          G.getName() == "ndkp_watchdog_ctor" || G.getName() == "ndkp_watchdog_dtor")
        report_fatal_error("-irobf-watchdog: reserved runtime symbol collision");

    static const char Alphabet[] =
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    std::string Name;
    for (unsigned I = 0; I != 8; ++I)
      Name += Alphabet[cryptoutils->get_range(sizeof(Alphabet) - 1)];
    std::string IR = RuntimeIR;
    IR.replace(IR.find("WATCHDOG_NAME"), sizeof("WATCHDOG_NAME") - 1, Name);
    IR.replace(IR.find("WATCHDOG_KILL"), sizeof("WATCHDOG_KILL") - 1,
               Policy == WatchdogPolicy::Kill ? "true" : "false");
    IR.replace(IR.find("WATCHDOG_ANDROID"), sizeof("WATCHDOG_ANDROID") - 1,
               T.isAndroid() ? "true" : "false");
    const bool KillPolicy = Policy == WatchdogPolicy::Kill;
    const char *Selected = KillPolicy ? "kill" : "degrade";
    const char *Other = KillPolicy ? "degrade" : "kill";
    std::string MarkerIR = "$__ndkp_watchdog_policy_";
    MarkerIR += Selected;
    MarkerIR += " = comdat any\n@__ndkp_watchdog_policy_";
    MarkerIR += Selected;
    MarkerIR += " = linkonce_odr hidden global i8 0, comdat($__ndkp_watchdog_policy_";
    MarkerIR += Selected;
    MarkerIR += ")\n@__ndkp_watchdog_policy_";
    MarkerIR += Other;
    MarkerIR += " = extern_weak hidden global i8";
    IR.replace(IR.find("; WATCHDOG_POLICY_MARKERS"),
               sizeof("; WATCHDOG_POLICY_MARKERS") - 1, MarkerIR);
    SMDiagnostic Err;
    LLVMContext &Ctx = M.getContext();
    const bool DiscardNames = Ctx.shouldDiscardValueNames();
    // Textual IR parsing requires names, even in Clang's release context.
    Ctx.setDiscardValueNames(false);
    auto Runtime = parseIR(MemoryBufferRef(IR, "watchdog-runtime"), Err, Ctx);
    Ctx.setDiscardValueNames(DiscardNames);
    if (!Runtime) {
      Err.print("-irobf-watchdog", errs());
      report_fatal_error("invalid embedded watchdog IR");
    }
    std::string MarkerName = "__ndkp_watchdog_policy_";
    MarkerName += Selected;
    GlobalVariable *PolicyMarker = Runtime->getGlobalVariable(MarkerName);
    if (!PolicyMarker)
      report_fatal_error("watchdog policy marker is missing");
    appendToUsed(*Runtime, {PolicyMarker});
    Runtime->setTargetTriple(M.getTargetTriple());
    Runtime->setDataLayout(M.getDataLayout());
    MDNode *NoObf = MDNode::get(M.getContext(), {});
    for (Function &F : *Runtime) {
      F.setMetadata("noobf", NoObf);
      F.addFnAttr("ndkp.watchdog-runtime");
      F.addFnAttr("ndkp.protected-code");
      F.setSection(".AProtect.text");
    }
    appendToGlobalCtors(*Runtime, Runtime->getFunction("ndkp_watchdog_ctor"), 104);
    appendToGlobalDtors(*Runtime, Runtime->getFunction("ndkp_watchdog_dtor"), 104);
    if (verifyModule(*Runtime, &errs()))
      report_fatal_error("watchdog runtime failed IR verification");
    if (Linker::linkModules(M, std::move(Runtime)))
      report_fatal_error("could not link watchdog runtime");
    M.getOrInsertNamedMetadata("ndkp.watchdog.injected")->addOperand(NoObf);
    return true;
  }
};
char Watchdog::ID = 0;
} // namespace

bool llvm::isWatchdogEnabled() { return EnableWatchdog; }
ModulePass *llvm::createWatchdogPass() { return new Watchdog(); }
