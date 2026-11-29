define i32 @eligibility_alloca_count(i32 %value) {
entry:
  %items = alloca i32, i64 4, align 4
  store i32 %value, ptr %items, align 4
  %result = load i32, ptr %items, align 4
  ret i32 %result
}

define i32 @eligibility_alloca_count_one(i32 %value) {
entry:
  %item = alloca i32, i64 1, align 4
  store i32 %value, ptr %item, align 4
  %result = load i32, ptr %item, align 4
  ret i32 %result
}

define i32 @eligibility_alloca_dynamic(i32 %value, i64 %count) {
entry:
  %items = alloca i32, i64 %count, align 4
  store i32 %value, ptr %items, align 4
  %result = load i32, ptr %items, align 4
  ret i32 %result
}

define i64 @eligibility_alloca_alignment(i64 %value) {
entry:
  %slot = alloca i64, align 32
  store i64 %value, ptr %slot, align 32
  %result = load i64, ptr %slot, align 32
  ret i64 %result
}

define i32 @eligibility_alloca_nonentry(i32 %value, i1 %condition) {
entry:
  br i1 %condition, label %allocate, label %empty
allocate:
  %slot = alloca i32, align 4
  store i32 %value, ptr %slot, align 4
  %result = load i32, ptr %slot, align 4
  ret i32 %result
empty:
  ret i32 0
}

define i32 @eligibility_alloca_addrspace(i32 %value) {
entry:
  %slot = alloca i32, i64 1, align 4, addrspace(1)
  store i32 %value, ptr addrspace(1) %slot, align 4
  %result = load i32, ptr addrspace(1) %slot, align 4
  ret i32 %result
}

define i32 @eligibility_alloca_alignment_offset(i32 %value) {
entry:
  %slot = alloca i32, align 16
  store i32 %value, ptr %slot, align 4
  %result = load i32, ptr %slot, align 4
  ret i32 %result
}

define i32 @eligibility_alloca_after_call(i32 %value) {
entry:
  call void @eligibility_void_call()
  %slot = alloca i32, align 4
  store i32 %value, ptr %slot, align 4
  %result = load i32, ptr %slot, align 4
  ret i32 %result
}

define i32 @eligibility_alloca_after_value(i32 %value) {
entry:
  %next = add i32 %value, 1
  %slot = alloca i32, align 4
  store i32 %next, ptr %slot, align 4
  %result = load i32, ptr %slot, align 4
  ret i32 %result
}

define i32 @eligibility_alloca_inalloca(i32 %value) {
entry:
  %slot = alloca inalloca i32, align 4
  store i32 %value, ptr %slot, align 4
  %result = load i32, ptr %slot, align 4
  ret i32 %result
}

define void @eligibility_alloca_swifterror() {
entry:
  %slot = alloca swifterror ptr, align 8
  store ptr null, ptr %slot, align 8
  ret void
}

define i64 @eligibility_alloca_after_lifetime_constexpr(i64 %seed, i32 %value) {
entry:
  call void @llvm.lifetime.start.p0(i64 16, ptr getelementptr inbounds ([32 x i8], ptr @eligibility_lifetime_object, i64 0, i64 1))
  %slot = alloca i32, align 16
  store i32 %value, ptr %slot, align 4
  %result = load i32, ptr %slot, align 4
  %extended = zext i32 %result to i64
  %sum = add i64 %seed, %extended
  ret i64 %sum
}

define i32 @eligibility_alloca_after_blockaddress(i64 %seed, i32 %value, ptr %holder) {
entry:
  store ptr blockaddress(@eligibility_alloca_after_blockaddress, %destination), ptr %holder, align 8
  %slot = alloca i32, align 16
  store i32 %value, ptr %slot, align 4
  indirectbr ptr blockaddress(@eligibility_alloca_after_blockaddress, %destination), [label %destination]
destination:
  %low = trunc i64 %seed to i32
  ret i32 %low
}

define i8 @eligibility_alloca_large(i64 %index, i8 %value) {
entry:
  %bytes = alloca [2147483640 x i8], align 8
  %address = getelementptr inbounds [2147483640 x i8], ptr %bytes, i64 0, i64 %index
  store i8 %value, ptr %address, align 1
  %result = load i8, ptr %address, align 1
  ret i8 %result
}

; The object alone is 1 MiB, before the required argument/pointer frame slots.
define i32 @eligibility_alloca_frame_limit(i32 %value) {
entry:
  %bytes = alloca [1048576 x i8], align 8
  store i32 %value, ptr %bytes, align 4
  %result = load i32, ptr %bytes, align 4
  ret i32 %result
}

define i64 @eligibility_alloca_load_result_overflow(i64 %seed) {
entry:
  %bytes = alloca [2147483616 x i8], align 8
  store i64 %seed, ptr %bytes, align 8
  %result = load i64, ptr %bytes, align 8
  ret i64 %result
}

define i32 @eligibility_volatile_load(ptr %address) {
entry:
  %value = load volatile i32, ptr %address, align 4
  ret i32 %value
}

define void @eligibility_volatile_store(ptr %address, i32 %value) {
entry:
  store volatile i32 %value, ptr %address, align 4
  ret void
}

define i32 @eligibility_atomic_load(ptr %address) {
entry:
  %value = load atomic i32, ptr %address acquire, align 4
  ret i32 %value
}

define void @eligibility_atomic_store(ptr %address, i32 %value) {
entry:
  store atomic i32 %value, ptr %address release, align 4
  ret void
}

define i32 @eligibility_addressspace_load(ptr addrspace(1) %address) {
entry:
  %value = load i32, ptr addrspace(1) %address, align 4
  ret i32 %value
}

define void @eligibility_addressspace_store(ptr addrspace(1) %address, i32 %value) {
entry:
  store i32 %value, ptr addrspace(1) %address, align 4
  ret void
}

define i32 @eligibility_atomicrmw_max(ptr %address, i32 %value) {
entry:
  %old = atomicrmw max ptr %address, i32 %value monotonic
  ret i32 %old
}

define i32 @eligibility_atomicrmw_min(ptr %address, i32 %value) {
entry:
  %old = atomicrmw min ptr %address, i32 %value monotonic
  ret i32 %old
}

define i32 @eligibility_atomicrmw_nand(ptr %address, i32 %value) {
entry:
  %old = atomicrmw nand ptr %address, i32 %value monotonic
  ret i32 %old
}

define i32 @eligibility_atomicrmw_add(ptr %address, i32 %value) {
entry:
  %old = atomicrmw add ptr %address, i32 %value monotonic
  ret i32 %old
}

define i32 @eligibility_atomicrmw_xchg(ptr %address, i32 %value) {
entry:
  %old = atomicrmw xchg ptr %address, i32 %value monotonic
  ret i32 %old
}

define i32 @eligibility_cmpxchg(ptr %address, i32 %expected, i32 %desired) {
entry:
  %pair = cmpxchg ptr %address, i32 %expected, i32 %desired monotonic monotonic
  %old = extractvalue { i32, i1 } %pair, 0
  ret i32 %old
}

define void @eligibility_fence_custom_scope() {
entry:
  fence syncscope("agent") seq_cst
  ret void
}

define void @eligibility_fence_system() {
entry:
  fence seq_cst
  ret void
}

define void @eligibility_fence_singlethread() {
entry:
  fence syncscope("singlethread") seq_cst
  ret void
}

define i32 @eligibility_unselected_dynamic(i32 %value, i64 %count) {
entry:
  %items = alloca i32, i64 %count, align 4
  store i32 %value, ptr %items, align 4
  %result = load i32, ptr %items, align 4
  ret i32 %result
}

define i32 @eligibility_fixed_array_ir(i32 %seed) {
entry:
  %items = alloca [4 x i32], align 4
  %first = getelementptr inbounds [4 x i32], ptr %items, i64 0, i64 0
  %second = getelementptr inbounds [4 x i32], ptr %items, i64 0, i64 1
  store i32 %seed, ptr %first, align 4
  %next = add i32 %seed, 9
  store i32 %next, ptr %second, align 4
  %a = load i32, ptr %first, align 4
  %b = load i32, ptr %second, align 4
  %sum = add i32 %a, %b
  ret i32 %sum
}

define i32 @eligibility_alloca_align8(i32 %value) {
entry:
  %slot = alloca i32, align 8
  store i32 %value, ptr %slot, align 4
  %result = load i32, ptr %slot, align 4
  ret i32 %result
}

; Return and argument slots round to 24 bytes, then the pointer makes offset 32.
define i64 @eligibility_alloca_aligned16(i64 %seed, i32 %value) {
entry:
  %slot = alloca i32, align 16
  store i32 %value, ptr %slot, align 4
  %result = load i32, ptr %slot, align 4
  %extended = zext i32 %result to i64
  %sum = add i64 %seed, %extended
  ret i64 %sum
}

define i32 @eligibility_alloca_after_store_lifetime(i32 %value) {
entry:
  %first = alloca i32, align 4
  store i32 %value, ptr %first, align 4
  call void @llvm.lifetime.start.p0(i64 4, ptr %first)
  %second = alloca i32, align 8
  store i32 %value, ptr %second, align 4
  %result = load i32, ptr %second, align 4
  ret i32 %result
}

; Compile-only supported boundary; the device oracle uses the small C fixtures.
define i32 @eligibility_alloca_4k(i32 %value) {
entry:
  %bytes = alloca [4096 x i8], align 8
  store i32 %value, ptr %bytes, align 4
  %result = load i32, ptr %bytes, align 4
  ret i32 %result
}

define i32 @eligibility_safe_memory_ir(ptr %address, i32 %value) {
entry:
  %old = load i32, ptr %address, align 4
  %next = add i32 %old, %value
  store i32 %next, ptr %address, align 4
  ret i32 %next
}

declare void @eligibility_void_call()
declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture)
@eligibility_lifetime_object = external global [32 x i8], align 16
