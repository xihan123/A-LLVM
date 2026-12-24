package io.github.xihan123.dex2c.gradle;

import org.gradle.api.file.RegularFileProperty;
import org.gradle.api.provider.SetProperty;
import org.gradle.api.provider.Property;

public abstract class Dex2cExtension {
    /** Optional frozen critical method/protection manifest for final APK verification. */
    public abstract RegularFileProperty getCoverageRequirementsFile();
    /** Opt-in native APK v2/v3 verification before protected code executes. */
    public abstract Property<Boolean> getVerifyApkSignature();
    /** Opt-in authenticated asset segments. Requires A-LLVM LLVM 21 with segmented-data support. */
    public abstract Property<Boolean> getSegmentedData();
    /** Bounded QSEG idle plaintext cache budget in bytes (256 KiB..1.5 MiB; default 1 MiB). */
    public abstract Property<Integer> getQsegIdleBudgetBytes();
    /** Default VMP entry self-check tier: every (default), once, or sample. */
    public abstract Property<String> getSelfCheckEntryMode();
    /** VMP method identifiers forced to every-call self-check (security gates). */
    public abstract SetProperty<String> getSelfCheckEveryMethods();
    /** VMP method identifiers using once-per-process entry self-check (lifecycle). */
    public abstract SetProperty<String> getSelfCheckOnceMethods();
    /** VMP method identifiers using random-sampled entry self-check (hot paths). */
    public abstract SetProperty<String> getSelfCheckSampleMethods();
    /** 1-in-N denominator for sampled entry self-check (default 16; >= 1). */
    public abstract Property<Integer> getSelfCheckSampleRate();
    /** Opt-in high-security override: force every-call self-check across all VMP entries (default false). */
    public abstract Property<Boolean> getSelfCheckStrict();
    /** Opt-in p33 Linux/Android AArch64 ctor watchdog (default false). */
    public abstract Property<Boolean> getEnableWatchdog();
    /** Opt-in watchdog failure policy: degrade (default) or kill. */
    public abstract Property<String> getWatchdogPolicy();
    /** Opt-in periodic APK signature re-verification interval in seconds (0 = OFF, or 5..86400). */
    public abstract Property<Integer> getPeriodicApkRecheckSeconds();
    /** Opt-in VMP interpreter handler dispatch-tree and block-layout randomization (default false). */
    public abstract Property<Boolean> getVmpHandlerTableRandomize();
    public abstract SetProperty<String> getBuildTypes();
    /** Explicit class#method(JVM descriptor) roots; callbacks use native CSE instead of VMP. */
    public abstract SetProperty<String> getInheritedMethods();
    /** Optional locally rebuilt Clang; sysroot and libraries still come from android.ndkVersion/ndkPath. */
    public abstract RegularFileProperty getClangExecutable();
    /** Public DER/PEM certificate of the APK signer, never a private key or keystore. */
    public abstract RegularFileProperty getCertificateFile();
    /** Python 3 used by the bundled A-LLVM sealer; defaults to python on PATH. */
    public abstract RegularFileProperty getPythonExecutable();
}
