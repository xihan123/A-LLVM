; Keep these CFG shapes at O0: each direct record PHI must decode on its incoming edge.
@ndkp_string_0 = private constant [9 x i8] c"record-0\00"
@ndkp_string_1 = private constant [9 x i8] c"record-1\00"
@ndkp_string_2 = private constant [9 x i8] c"record-2\00"
@ndkp_string_3 = private constant [9 x i8] c"record-3\00"

declare void @observe(ptr)

define void @critical(i1 %choose) {
entry:
  br i1 %choose, label %merge, label %other
other:
  br label %merge
merge:
  %text = phi ptr [ @ndkp_string_0, %entry ], [ @ndkp_string_1, %other ]
  call void @observe(ptr %text)
  ret void
}

; Repeated switch edges, multiple PHIs, and reuse of one record on the same edge.
define void @duplicate_multi(i32 %index) {
entry:
  switch i32 %index, label %exit [
    i32 0, label %merge
    i32 1, label %merge
    i32 2, label %other
  ]
other:
  br label %merge
merge:
  %first = phi ptr [ @ndkp_string_0, %entry ], [ @ndkp_string_0, %entry ], [ @ndkp_string_1, %other ]
  %same = phi ptr [ @ndkp_string_0, %entry ], [ @ndkp_string_0, %entry ], [ @ndkp_string_1, %other ]
  %second = phi ptr [ @ndkp_string_2, %entry ], [ @ndkp_string_2, %entry ], [ @ndkp_string_3, %other ]
  call void @observe(ptr %first)
  call void @observe(ptr %same)
  call void @observe(ptr %second)
  ret void
exit:
  ret void
}

; The merge is reached only from entry, but entry also has an unrelated exit.
define void @duplicate_unique(i32 %index) {
entry:
  switch i32 %index, label %exit [
    i32 0, label %merge
    i32 1, label %merge
  ]
merge:
  %text = phi ptr [ @ndkp_string_0, %entry ], [ @ndkp_string_0, %entry ]
  call void @observe(ptr %text)
  ret void
exit:
  ret void
}

define void @backedge(i1 %again, i1 %repeat) {
entry:
  br label %loop
loop:
  %text = phi ptr [ @ndkp_string_0, %entry ], [ @ndkp_string_1, %back ]
  call void @observe(ptr %text)
  br i1 %again, label %back, label %exit
back:
  br i1 %repeat, label %loop, label %exit
exit:
  ret void
}

; Scan merge before late: its tail guard cannot mark late's earlier use ready.
define void @predecessor_earlier_use(i1 %first, i1 %second) {
entry:
  br i1 %first, label %merge, label %late
merge:
  %text = phi ptr [ @ndkp_string_0, %entry ], [ @ndkp_string_1, %late ]
  call void @observe(ptr %text)
  ret void
late:
  call void @observe(ptr @ndkp_string_1)
  br i1 %second, label %merge, label %exit
exit:
  ret void
}

; A PHI guard at late's tail cannot satisfy a different PHI at late's head.
define void @head_tail_cache(i1 %choose) {
entry:
  br i1 %choose, label %late, label %other
merge:
  %next = phi ptr [ @ndkp_string_0, %late ], [ @ndkp_string_1, %other ]
  call void @observe(ptr %next)
  ret void
late:
  %first = phi ptr [ @ndkp_string_0, %entry ]
  call void @observe(ptr %first)
  br label %merge
other:
  br label %merge
}
