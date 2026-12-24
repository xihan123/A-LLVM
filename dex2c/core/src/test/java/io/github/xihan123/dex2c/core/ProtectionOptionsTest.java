package io.github.xihan123.dex2c.core;

import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class ProtectionOptionsTest {
    @Test
    void defaultsAreSafeAndOptInFeaturesOff() {
        var d = NativeCompiler.ProtectionOptions.DEFAULT;
        assertEquals(1048576, d.qsegIdleBudgetBytes());
        assertEquals("every", d.selfCheckEntryMode());
        assertEquals(16, d.selfCheckSampleRate());
        assertFalse(d.selfCheckStrict());
        assertFalse(d.enableWatchdog());
        assertEquals("degrade", d.watchdogPolicy());
        assertEquals(0, d.periodicApkRecheckSeconds());
        assertFalse(d.vmpHandlerTableRandomize());
    }

    @Test
    void rejectsOutOfBoundsQsegBudgetAndInvalidOptions() {
        assertThrows(IllegalArgumentException.class, () -> new NativeCompiler.ProtectionOptions(
                2097152, "every", Set.of(), Set.of(), Set.of(), 16, false, false, "degrade", 0, false));
        assertThrows(IllegalArgumentException.class, () -> new NativeCompiler.ProtectionOptions(
                1048576, "bogus", Set.of(), Set.of(), Set.of(), 16, false, false, "degrade", 0, false));
        assertThrows(IllegalArgumentException.class, () -> new NativeCompiler.ProtectionOptions(
                1048576, "sample", Set.of(), Set.of(), Set.of(), 0, false, false, "degrade", 0, false));
        assertThrows(IllegalArgumentException.class, () -> new NativeCompiler.ProtectionOptions(
                1048576, "every", Set.of(), Set.of(), Set.of(), 16, false, true, "panic", 0, false));
        assertThrows(IllegalArgumentException.class, () -> new NativeCompiler.ProtectionOptions(
                1048576, "every", Set.of(), Set.of(), Set.of(), 16, false, false, "degrade", 2, false));
    }

    @Test
    void resolvesTierSymbolsByMethodNamePrefixOrSymbol() {
        Map<String, String> vmpMap = new LinkedHashMap<>();
        vmpMap.put("com/example/app/SecurityGate.verify()Z", "d2c_aaa");
        vmpMap.put("com/example/app/HotPath.schedule(Landroid/app/Activity;I)V", "d2c_bbb");
        vmpMap.put("com/example/app/StubProxy.dispatch$lambda$0(Ljava/lang/String;Lcom/example/app/MethodHookParam;)Lkotlin/Unit;", "d2c_ccc");
        var symbols = List.of("d2c_aaa", "d2c_bbb", "d2c_ccc");

        assertEquals(List.of("d2c_aaa"), NativeCompiler.resolveTierSymbols(
                vmpMap, symbols, Set.of("com.example.app.SecurityGate.verify")));
        assertEquals(List.of("d2c_bbb"), NativeCompiler.resolveTierSymbols(
                vmpMap, symbols, Set.of("com/example/app/HotPath.schedule")));
        assertEquals(List.of("d2c_ccc"), NativeCompiler.resolveTierSymbols(
                vmpMap, symbols, Set.of("d2c_ccc")));
    }

    @Test
    void verifyPostIrSkipsWatchdogRuntimeFunctions() {
        String sym = "d2c_0123456789abcdef01234567";
        String ir = """
                @gv_code_seg_%s = internal constant [4 x i8] c"\\01\\02\\03\\04"
                define internal i32 @%s() section ".s0" !ndkp.vmp.protected !0 !ndkp.vmp.post !1 {
                entry:
                  call void @vm_interpreter_%s()
                  indirectbr ptr null, [label %%exit]
                exit:
                  ret i32 0
                }
                define internal void @vm_interpreter_%s() section ".s0" !ndkp.vmp.post !1 {
                entry:
                  indirectbr ptr null, [label %%exit]
                exit:
                  ret void
                }
                define internal void @__ndkp_watchdog_raw() #5 section ".s0" {
                entry:
                  ret void
                }
                attributes #5 = { nounwind "ndkp.watchdog-runtime" }
                !0 = !{ptr @gv_code_seg_%s, ptr @vm_interpreter_%s}
                !1 = !{i32 1, i32 1}
                """.formatted(sym, sym, sym, sym, sym, sym);
        var branches = NativeCompiler.verifyPostIr(ir, List.of(sym));
        assertEquals(1, branches.get(sym));
        assertEquals(1, branches.get("vm_interpreter_" + sym));
        assertFalse(branches.containsKey("__ndkp_watchdog_raw"));
    }
}
