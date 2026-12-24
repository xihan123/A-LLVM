package io.github.xihan123.dex2c.gradle;

import org.gradle.api.*;

public final class Dex2cPlugin implements Plugin<Project> {
    @Override public void apply(Project project) {
        Dex2cExtension extension=project.getExtensions().create("dex2c",Dex2cExtension.class);
        extension.getBuildTypes().convention(java.util.Set.of("release"));
        extension.getInheritedMethods().convention(java.util.Set.of());
        extension.getSegmentedData().convention(false);
        extension.getVerifyApkSignature().convention(false);
        extension.getQsegIdleBudgetBytes().convention(1048576);
        extension.getSelfCheckEntryMode().convention("every");
        extension.getSelfCheckEveryMethods().convention(java.util.Set.of());
        extension.getSelfCheckOnceMethods().convention(java.util.Set.of());
        extension.getSelfCheckSampleMethods().convention(java.util.Set.of());
        extension.getSelfCheckSampleRate().convention(16);
        extension.getSelfCheckStrict().convention(false);
        extension.getEnableWatchdog().convention(false);
        extension.getWatchdogPolicy().convention("degrade");
        extension.getPeriodicApkRecheckSeconds().convention(0);
        extension.getVmpHandlerTableRandomize().convention(false);
        project.getPluginManager().withPlugin("com.android.application",ignored->{
            project.getDependencies().add("compileOnly","io.github.xihan123.dex2c:annotations:0.1.15-dev");
            project.getDependencies().add("implementation","io.github.xihan123.dex2c:runtime:0.1.15-dev");
        });
        ProtectionCoordinator.install(project);
    }
}
