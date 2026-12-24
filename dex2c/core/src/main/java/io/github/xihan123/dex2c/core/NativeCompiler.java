package io.github.xihan123.dex2c.core;

import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.*;

/** Compile once to verified VMP IR, then emit the object from those exact bytes. */
public final class NativeCompiler {
    static final List<String> CSE_VMP_SYMBOLS=List.of(
            "_ZN8ndkp_cse3vmp6deriveEPKhS2_S2_Ph",
            "_ZN8ndkp_cse3vmp4openEPKhS2_S2_mPhmS2_");
    public record ProtectionOptions(
            int qsegIdleBudgetBytes,
            String selfCheckEntryMode,
            Set<String> selfCheckEveryMethods,
            Set<String> selfCheckOnceMethods,
            Set<String> selfCheckSampleMethods,
            int selfCheckSampleRate,
            boolean selfCheckStrict,
            boolean enableWatchdog,
            String watchdogPolicy,
            int periodicApkRecheckSeconds,
            boolean vmpHandlerTableRandomize) {
        public static final int DEFAULT_QSEG_IDLE_BUDGET_BYTES = 1048576;
        public static final int MIN_QSEG_IDLE_BUDGET_BYTES = 262144;
        public static final int MAX_QSEG_IDLE_BUDGET_BYTES = 1572864;
        public static final ProtectionOptions DEFAULT = new ProtectionOptions(
                DEFAULT_QSEG_IDLE_BUDGET_BYTES, "every", Set.of(), Set.of(), Set.of(), 16,
                false, false, "degrade", 0, false);
        public ProtectionOptions {
            if(qsegIdleBudgetBytes<MIN_QSEG_IDLE_BUDGET_BYTES || qsegIdleBudgetBytes>MAX_QSEG_IDLE_BUDGET_BYTES)
                throw new IllegalArgumentException("dex2c: qsegIdleBudgetBytes must be 262144..1572864");
            selfCheckEntryMode=selfCheckEntryMode==null?"every":selfCheckEntryMode;
            if(!List.of("every","once","sample").contains(selfCheckEntryMode))
                throw new IllegalArgumentException("dex2c: invalid selfCheckEntryMode: "+selfCheckEntryMode);
            selfCheckEveryMethods=selfCheckEveryMethods==null?Set.of():Set.copyOf(selfCheckEveryMethods);
            selfCheckOnceMethods=selfCheckOnceMethods==null?Set.of():Set.copyOf(selfCheckOnceMethods);
            selfCheckSampleMethods=selfCheckSampleMethods==null?Set.of():Set.copyOf(selfCheckSampleMethods);
            if(selfCheckSampleRate<1)throw new IllegalArgumentException("dex2c: selfCheckSampleRate must be >= 1");
            watchdogPolicy=watchdogPolicy==null?"degrade":watchdogPolicy;
            if(!List.of("degrade","kill").contains(watchdogPolicy))
                throw new IllegalArgumentException("dex2c: invalid watchdogPolicy: "+watchdogPolicy);
            if(periodicApkRecheckSeconds!=0 && (periodicApkRecheckSeconds<5 || periodicApkRecheckSeconds>86400))
                throw new IllegalArgumentException("dex2c: periodicApkRecheckSeconds must be 0 or 5..86400");
        }
    }
    public void compile(Path generated,Path output,Path ndk,Path compiler,String library,int minSdk,
                        Path certificate,Path python) throws Exception {
        compile(generated,output,ndk,compiler,library,minSdk,certificate,python,false);
    }
    public void compile(Path generated,Path output,Path ndk,Path compiler,String library,int minSdk,
                        Path certificate,Path python,boolean segmented) throws Exception {
        compile(generated,output,ndk,compiler,library,minSdk,certificate,python,segmented,false);
    }
    public void compile(Path generated,Path output,Path ndk,Path compiler,String library,int minSdk,
                        Path certificate,Path python,boolean segmented,boolean verifyApkSignature) throws Exception {
        compile(generated,output,ndk,compiler,library,minSdk,certificate,python,segmented,verifyApkSignature,ProtectionOptions.DEFAULT);
    }
    public void compile(Path generated,Path output,Path ndk,Path compiler,String library,int minSdk,
                        Path certificate,Path python,boolean segmented,boolean verifyApkSignature,
                        ProtectionOptions options) throws Exception {
        if(options==null)options=ProtectionOptions.DEFAULT;
        if(options.periodicApkRecheckSeconds()>0 && !verifyApkSignature)
            throw new IllegalArgumentException("dex2c: periodicApkRecheckSeconds requires verifyApkSignature=true");
        long started=System.nanoTime();
        if(minSdk<26)throw new IllegalArgumentException("dex2c requires minSdk >= 26");
        if(!library.matches("[A-Za-z][A-Za-z0-9_]*"))throw new IllegalArgumentException("invalid dex2c library name");
        Files.createDirectories(output);
        Files.createDirectories(output.resolve("assets"));
        try(var files=Files.list(output.resolve("assets"))){for(Path file:files.toList())Files.delete(file);}
        Path packaged=output.resolve("jniLibs/arm64-v8a/lib"+library+".so");
        // This task owns jniLibs; a renamed namespace must not leave the previous library packaged.
        if(Files.exists(output.resolve("jniLibs")))try(var files=Files.walk(output.resolve("jniLibs"))) {
            for(Path file:files.filter(Files::isRegularFile).toList())Files.delete(file);
        }
        for(String name:List.of("protection.json","segments.json","protected.ll","protected.o","native.ll","native.o","registration.o","dex2c_runtime.o","linked.so"))
            Files.deleteIfExists(output.resolve(name));
        List<String> symbols=Files.readAllLines(generated.resolve("symbols.txt")).stream().filter(s->!s.isBlank()).toList();
        List<String> nativeSymbols=Files.exists(generated.resolve("native-symbols.txt"))
                ?Files.readAllLines(generated.resolve("native-symbols.txt")).stream().filter(s->!s.isBlank()).toList():List.of();
        List<String> stringSymbols=Files.exists(generated.resolve("string-symbols.txt"))
                ?Files.readAllLines(generated.resolve("string-symbols.txt")).stream().filter(s->!s.isBlank()).toList():List.of();
        int stringCount=Files.exists(generated.resolve("string-count.txt"))?Integer.parseInt(Files.readString(generated.resolve("string-count.txt"))):0;
        List<String> allNativeSymbols=new ArrayList<>(nativeSymbols);allNativeSymbols.addAll(stringSymbols);
        List<String> rechecks=Files.exists(generated.resolve("recheck-symbols.txt"))
                ?Files.readAllLines(generated.resolve("recheck-symbols.txt")).stream().filter(s->!s.isBlank()).toList():List.of();
        Set<String> selected=new HashSet<>(symbols);selected.addAll(nativeSymbols);
        if(new HashSet<>(rechecks).size()!=rechecks.size() || !selected.containsAll(rechecks))
            throw new IllegalStateException("dex2c: invalid integrity recheck manifest");
        List<String> recheckEntries=new ArrayList<>();Map<String,String> recheckIrHashes=new TreeMap<>();
        if(symbols.isEmpty() && allNativeSymbols.isEmpty()) {
            Files.createDirectories(packaged.getParent());
            Files.writeString(output.resolve("protection.json"),"{\"schemaVersion\":1,\"protectedMethods\":0}\n");return;
        }
        if(certificate==null)throw new IllegalArgumentException("dex2c: certificateFile must contain the APK signing certificate (public DER/PEM)");
        byte[] certBytes;
        try(InputStream input=Files.newInputStream(certificate)) {
            certBytes=CertificateFactory.getInstance("X.509").generateCertificate(input).getEncoded();
        }
        Path publicCert=output.resolve("signing-cert.der");Files.write(publicCert,certBytes);
        if(python==null)throw new IllegalArgumentException("dex2c: Python 3 is required to seal hardened CSE; set pythonExecutable");
        if(ndk==null || !Files.isDirectory(ndk))throw new IllegalArgumentException("A-LLVM: install NDK r30 and set android.ndkVersion or android.ndkPath");
        Path runtime=Files.createDirectories(output.resolve("a_llvm"));
        for(String name:List.of("ndkp_apkcert.cpp","ndkp_cse_runtime.cpp","cse_crypto.h","cse_region.h","apkcert.h","apkcert_io.h","sha256.h","seal_cse.py","seal_qseg.py","qseg.h","ndkp_qseg_runtime.cpp")) {
            try(InputStream input=Objects.requireNonNull(NativeCompiler.class.getResourceAsStream("/a_llvm/"+name))) {
                Files.copy(input,runtime.resolve(name),StandardCopyOption.REPLACE_EXISTING);
            }
        }
        if(verifyApkSignature)ApkVerifierBuild.prepare(runtime,certBytes);
        Properties properties=new Properties();
        try(Reader reader=Files.newBufferedReader(ndk.resolve("source.properties"))){properties.load(reader);}
        if(!properties.getProperty("Pkg.Revision","").startsWith("30."))throw new IllegalArgumentException("dex2c requires NDK r30");
        String host=System.getProperty("os.name").startsWith("Windows")?"windows-x86_64":"linux-x86_64";
        Path prebuilt=ndk.resolve("toolchains/llvm/prebuilt/"+host);
        if(compiler==null)compiler=prebuilt.resolve("bin/clang"+(host.startsWith("windows")?".exe":""));
        run(List.of(compiler.toString(),"--version"),output.resolve("compiler.log"));
        String version=Files.readString(output.resolve("compiler.log"));
        if(!Pattern.compile("clang version 21\\.").matcher(version).find())throw new IllegalArgumentException("dex2c requires Clang 21: "+version.strip());
        Path resource;
        try(var paths=Files.list(prebuilt.resolve("lib/clang"))){resource=paths.filter(Files::isDirectory).filter(p->p.getFileName().toString().startsWith("21")).findFirst().orElseThrow(()->new IOException("NDK r30 Clang 21 resource directory missing"));}
        List<String> common=List.of(compiler.toString(),"--driver-mode=g++","--target=aarch64-linux-android"+minSdk,
                "--sysroot="+prebuilt.resolve("sysroot"),"-resource-dir="+resource,"-std=gnu++17","-fPIC","-fvisibility=hidden",
                "-fno-exceptions","-frtti","-fno-fast-math","-ffp-contract=off","-ffunction-sections","-fdata-sections","-I"+generated.toAbsolutePath());
        if(verifyApkSignature)common=command(common,"-DNDKP_APK_VERIFY");
        List<String> hardened=command(common,"-mllvm","-irobf-cse","-mllvm","-irobf-cse-hardened",
                "-mllvm","-irobf-cert-bind","-mllvm","-irobf-cert-file="+publicCert.toAbsolutePath());
        String runtimeKey=runtimeFingerprint(runtime,compiler,ndk,resource,publicCert);
        Path runtimeCache=output.resolve("runtime-cache");
        Path ir=output.resolve("protected.ll"),object=output.resolve("protected.o");
        Path rawIr=output.resolve("protected.raw.ll");
        List<Path> stages=new ArrayList<>();
        Path protectedStage=output.resolve("staging/protected");
        List<String> vmpCommand=new ArrayList<>(command(segmentFlags(hardened,segmented && !symbols.isEmpty(),protectedStage,stages),
                "-O1","-fno-discard-value-names","-fno-vectorize","-fno-slp-vectorize","-fno-unroll-loops","-DD2C_VMP",
                "-mllvm","-irobf-vmp","-mllvm","-irobf-vmp-strict","-mllvm","-irobf-selfcheck","-mllvm","-irobf-selfcheck-entry"));
        boolean tieredRequested=!options.selfCheckEntryMode().equals("every")
                || !options.selfCheckEveryMethods().isEmpty()
                || !options.selfCheckOnceMethods().isEmpty()
                || !options.selfCheckSampleMethods().isEmpty();
        if(!symbols.isEmpty()) {
            if(options.selfCheckStrict()) {
                vmpCommand.addAll(List.of("-mllvm","-irobf-selfcheck-entry-mode=every"));
            } else if(tieredRequested) {
                Map<String,String> vmpMethodMap=parseVmpSelectionMethods(generated.resolve("selection.json"));
                List<String> everySyms=resolveTierSymbols(vmpMethodMap,symbols,options.selfCheckEveryMethods());
                List<String> onceSyms=resolveTierSymbols(vmpMethodMap,symbols,options.selfCheckOnceMethods());
                List<String> sampleSyms=resolveTierSymbols(vmpMethodMap,symbols,options.selfCheckSampleMethods());
                vmpCommand.addAll(List.of("-mllvm","-irobf-selfcheck-entry-mode="+options.selfCheckEntryMode()));
                if(!everySyms.isEmpty())vmpCommand.addAll(List.of("-mllvm","-irobf-selfcheck-every="+String.join(";",everySyms)));
                if(!onceSyms.isEmpty())vmpCommand.addAll(List.of("-mllvm","-irobf-selfcheck-once="+String.join(";",onceSyms)));
                if(!sampleSyms.isEmpty())vmpCommand.addAll(List.of("-mllvm","-irobf-selfcheck-sample="+String.join(";",sampleSyms)));
                vmpCommand.addAll(List.of("-mllvm","-irobf-selfcheck-sample-rate="+options.selfCheckSampleRate()));
            }
            if(options.enableWatchdog()) {
                vmpCommand.addAll(List.of("-mllvm","-irobf-detect-entry=ctor","-mllvm","-irobf-watchdog",
                        "-mllvm","-irobf-watchdog-policy="+options.watchdogPolicy()));
            }
            if(options.vmpHandlerTableRandomize()) {
                vmpCommand.addAll(List.of("-mllvm","-irobf-vmp-handler-table-randomize"));
            }
        }
        vmpCommand.addAll(List.of("-S","-emit-llvm",generated.resolve("protected.cpp").toString(),"-o",rawIr.toString()));
        run(vmpCommand,output.resolve("vmp.log"));
        IrIndex rawIndex=new IrIndex(Files.readString(rawIr));
        if(!symbols.isEmpty())verifyHardenedIr(rawIndex,symbols);
        List<String> vmpRechecks=rechecks.stream().filter(symbols::contains).toList();
        for(String symbol:vmpRechecks)verifyRecheckIr(rawIndex,symbol,segmented);
        // The post pass runs after size optimization; no optimizer may run after verification.
        run(command(symbols.isEmpty()?common:command(common,"-mllvm","-irobf-vmp-post"),"-Oz","-fno-discard-value-names","-S","-emit-llvm",rawIr.toString(),"-o",ir.toString()),output.resolve("optimize.log"));
        IrIndex index=new IrIndex(Files.readString(ir));
        if(!symbols.isEmpty())verifyHardenedIr(index,symbols);
        Map<String,Integer> postBranches=verifyPostIr(index,symbols);
        Map<String,String> selfCheckTiers=readSelfCheckTiers(index,symbols,tieredRequested && !options.selfCheckStrict());
        if(options.vmpHandlerTableRandomize() && !symbols.isEmpty())verifyHandlerRandomization(index,symbols);
        Map<String,byte[]> bytecodes=symbols.isEmpty()?Map.of():segmented?stagedBytecodes(protectedStage,symbols):bytecodes(index,symbols);
        Map<String,byte[]> originalBytecodes=segmented?bytecodes:bytecodes(rawIndex,symbols);
        if(segmented && !symbols.isEmpty())verifySegmentedIrPair(rawIndex,index,symbols);
        for(String symbol:symbols)if(!Arrays.equals(bytecodes.get(symbol),originalBytecodes.get(symbol)))
            throw new IllegalStateException("dex2c: VM bytecode changed during size optimization: "+symbol);
        String irHash=hash(ir);
        for(String symbol:vmpRechecks)recheckEntries.add(recheckEntry(symbol,"protected",verifyRecheckIr(index,symbol,segmented)));
        if(!vmpRechecks.isEmpty())recheckIrHashes.put("protected",irHash);
        run(command(common,"-Oz","-Xclang","-disable-llvm-passes","-c",ir.toString(),"-o",object.toString()),output.resolve("object.log"));
        if(!irHash.equals(hash(ir)))throw new IOException("dex2c: verified IR changed during object compilation");
        List<String> objects=new ArrayList<>();objects.add(object.toString());
        if(verifyApkSignature) {
            List<String> apkCommon=options.periodicApkRecheckSeconds()>0
                    ?command(common,"-DNDKP_APK_RECHECK_INTERVAL_SEC="+options.periodicApkRecheckSeconds()):common;
            String apkRuntimeKey=options.periodicApkRecheckSeconds()>0
                    ?runtimeKey+":recheck="+options.periodicApkRecheckSeconds():runtimeKey;
            objects.addAll(ApkVerifierBuild.compile(apkCommon,runtime,output,runtimeCache,apkRuntimeKey));
        }
        if(!allNativeSymbols.isEmpty()) {
            Path nativeIr=output.resolve("native.ll"),nativeObject=output.resolve("native.o");
            List<String> nativeFlags=stringSymbols.isEmpty()?hardened:command(hardened,"-mllvm","-irobf-cse-phi-edges","-mllvm","-switch-to-lookup=false");
            run(command(segmentFlags(nativeFlags,segmented,output.resolve("staging/native"),stages),"-Oz","-S","-emit-llvm",generated.resolve("native.cpp").toString(),"-o",nativeIr.toString()),output.resolve("native.log"));
            verifyNativeIr(Files.readString(nativeIr),allNativeSymbols);
            if(!stringSymbols.isEmpty())verifyStringIr(Files.readString(nativeIr),stringCount);
            String nativeIrHash=hash(nativeIr);
            IrIndex nativeIndex=new IrIndex(Files.readString(nativeIr));
            for(String symbol:rechecks.stream().filter(nativeSymbols::contains).toList()) {
                recheckEntries.add(recheckEntry(symbol,"native",verifyRecheckIr(nativeIndex,symbol,segmented)));
                recheckIrHashes.put("native",nativeIrHash);
            }
            run(command(common,"-Oz","-Xclang","-disable-llvm-passes","-c",nativeIr.toString(),"-o",nativeObject.toString()),output.resolve("native-object.log"));
            if(!nativeIrHash.equals(hash(nativeIr)))throw new IOException("dex2c: verified native IR changed during compilation");
            objects.add(nativeObject.toString());
        }
        for(String source:List.of("registration","dex2c_runtime")) {
            Path target=output.resolve(source+".o");
            Path helperIr=output.resolve(source+".ll");
            // Flatten the registration boundary. Inflating generic JNI arithmetic/array helpers adds no business protection.
            List<String> helperFlags=source.equals("registration")?command(hardened,"-mllvm","-irobf-fla"):hardened;
            run(command(segmentFlags(helperFlags,segmented,output.resolve("staging/"+source),stages),"-Oz","-S","-emit-llvm",generated.resolve(source+".cpp").toString(),"-o",helperIr.toString()),output.resolve(source+".log"));
            verifyCseIr(Files.readString(helperIr));
            String helperIrHash=hash(helperIr);
            if(source.equals("registration")&&!rechecks.isEmpty()) {
                recheckEntries.add(recheckEntry("JNI_OnLoad",source,verifyRecheckIr(new IrIndex(Files.readString(helperIr)),"JNI_OnLoad",segmented)));
                recheckIrHashes.put(source,helperIrHash);
            }
            run(command(common,"-Oz","-Xclang","-disable-llvm-passes","-c",helperIr.toString(),"-o",target.toString()),output.resolve(source+"-object.log"));
            if(!helperIrHash.equals(hash(helperIr)))throw new IOException("dex2c: verified helper IR changed during compilation");
            objects.add(target.toString());
        }
        Path certObject=output.resolve("ndkp_apkcert.o");
        cachedRun(command(common,"-Oz","-fno-lto","-c",runtime.resolve("ndkp_apkcert.cpp").toString(),"-o",certObject.toString()),output.resolve("ndkp_apkcert.log"),certObject,runtimeCache,runtimeKey);
        objects.add(certObject.toString());
        // No CSE/cert-bind on the bootstrap TU: only the annotated crypto cores
        // are virtualized, so reading certificate and code inputs cannot recurse.
        Path cseRaw=output.resolve("cse-runtime.raw.ll"),cseIr=output.resolve("cse-runtime.ll");
        Path cseObject=output.resolve("ndkp_cse_runtime.o");
        List<String> cryptoCommon=segmented?command(common,"-DNDKP_QSEG"):common;
        cachedRun(command(cryptoCommon,"-O1","-fno-lto","-fno-vectorize","-fno-slp-vectorize","-fno-unroll-loops",
                "-DNDKP_CSE_VMP","-mllvm","-irobf-vmp","-mllvm","-irobf-vmp-strict",
                "-mllvm","-irobf-vmp-memops","-mllvm","-irobf-selfcheck","-mllvm","-irobf-selfcheck-entry",
                "-S","-emit-llvm",runtime.resolve("ndkp_cse_runtime.cpp").toString(),"-o",cseRaw.toString()),output.resolve("cse-vmp.log"),cseRaw,runtimeCache,runtimeKey);
        IrIndex cseRawIndex=new IrIndex(Files.readString(cseRaw));
        verifyCryptoIr(cseRawIndex);
        cachedRun(command(common,"-Oz","-mllvm","-irobf-vmp-post","-S","-emit-llvm",cseRaw.toString(),"-o",cseIr.toString()),output.resolve("cse-optimize.log"),cseIr,runtimeCache,runtimeKey+hash(cseRaw));
        IrIndex cseIndex=new IrIndex(Files.readString(cseIr));
        verifyCryptoIr(cseIndex);
        Map<String,Integer> cseBranches=verifyPostIr(cseIndex,CSE_VMP_SYMBOLS);
        Map<String,byte[]> cseBytecodes=bytecodes(cseIndex,CSE_VMP_SYMBOLS);
        Map<String,byte[]> cseOriginal=bytecodes(cseRawIndex,CSE_VMP_SYMBOLS);
        for(String symbol:CSE_VMP_SYMBOLS)if(!Arrays.equals(cseBytecodes.get(symbol),cseOriginal.get(symbol)))
            throw new IllegalStateException("dex2c: CSE VM bytecode changed during optimization: "+symbol);
        String cseIrHash=hash(cseIr);
        cachedRun(command(common,"-Oz","-fno-lto","-Xclang","-disable-llvm-passes","-c",cseIr.toString(),"-o",cseObject.toString()),output.resolve("cse-object.log"),cseObject,runtimeCache,runtimeKey+cseIrHash);
        if(!cseIrHash.equals(hash(cseIr)))throw new IOException("dex2c: verified CSE IR changed during compilation");
        objects.add(cseObject.toString());
        Path container=output.resolve("assets/"+library+".qseg");
        List<String> sealSegments=new ArrayList<>(List.of(python.toString(),runtime.resolve("seal_qseg.py").toString(),
                "--cert-file",publicCert.toString()));
        for(Path stage:stages)sealSegments.addAll(List.of("--staging",stage.toString()));
        if(segmented) {
            Path imageSource=output.resolve("qseg-image.cpp"),imageObject=output.resolve("qseg-image.o");
            run(command(sealSegments,"--asset","assets/"+library+".qseg","--source",imageSource.toString()),output.resolve("qseg-prepare.log"));
            run(command(common,"-Oz","-fno-lto","-c",imageSource.toString(),"-o",imageObject.toString()),output.resolve("qseg-image.log"));
            objects.add(imageObject.toString());
            Path loaderObject=output.resolve("qseg-runtime.o");
            List<String> qsegCommon=options.qsegIdleBudgetBytes()!=ProtectionOptions.DEFAULT_QSEG_IDLE_BUDGET_BYTES
                    ?command(common,"-DNDKP_QSEG_IDLE_BUDGET_BYTES="+options.qsegIdleBudgetBytes()):common;
            String qsegRuntimeKey=options.qsegIdleBudgetBytes()!=ProtectionOptions.DEFAULT_QSEG_IDLE_BUDGET_BYTES
                    ?runtimeKey+":qsegBudget="+options.qsegIdleBudgetBytes():runtimeKey;
            cachedRun(command(qsegCommon,"-Oz","-fno-lto","-c",runtime.resolve("ndkp_qseg_runtime.cpp").toString(),"-o",loaderObject.toString()),output.resolve("qseg-runtime.log"),loaderObject,runtimeCache,qsegRuntimeKey);
            objects.add(loaderObject.toString());
        }
        Files.createDirectories(packaged.getParent());
        Path exports=output.resolve("exports.map"),linked=output.resolve("linked.so");
        Files.writeString(exports,"{ global: JNI_OnLoad; local: *; };\n");
        List<String> link=new ArrayList<>(common);link.addAll(objects);
        if(verifyApkSignature)link.add("-lz");
        if(segmented)link.addAll(List.of("-lz","-Wl,--rosegment"));
        link.addAll(List.of("--ld-path="+prebuilt.resolve("bin/ld.lld"+(host.startsWith("windows")?".exe":"")),"-shared","-static-libstdc++",
                "-Wl,--gc-sections","-Wl,--exclude-libs,ALL","-Wl,--version-script="+exports.toAbsolutePath(),
                "-Wl,--no-undefined","-Wl,-z,max-page-size=16384","-Wl,-z,common-page-size=16384","-lm","-ldl","-llog","-o",linked.toString()));
        run(link,output.resolve("link.log"));
        if(segmented)run(command(sealSegments,"--input",linked.toString(),"--output",packaged.toString(),"--container",container.toString(),
                "--receipt",output.resolve("segments.json").toString()),output.resolve("seal.log"));
        else run(List.of(python.toString(),runtime.resolve("seal_cse.py").toString(),"--input",linked.toString(),"--output",packaged.toString()),output.resolve("seal.log"));
        Path strip=prebuilt.resolve("bin/llvm-strip"+(host.startsWith("windows")?".exe":""));
        run(List.of(strip.toString(),"--strip-unneeded","-R",".comment",packaged.toString()),output.resolve("strip.log"));
        if(segmented) {
            run(command(sealSegments,"--input",packaged.toString(),"--verify","--container",container.toString()),output.resolve("seal-verify.log"));
            byte[] finalLibrary=Files.readAllBytes(packaged);
            for(byte[] code:bytecodes.values())if(indexOf(finalLibrary,code)>=0)throw new IllegalStateException("dex2c: external VM duplicate survived in SO");
        } else {
            run(List.of(python.toString(),runtime.resolve("seal_cse.py").toString(),"--input",packaged.toString(),"--verify","--cert-file",publicCert.toString()),output.resolve("seal-verify.log"));
            verifyBytecodesInLibrary(Files.readAllBytes(packaged),bytecodes);
        }
        verifyBytecodesInLibrary(Files.readAllBytes(packaged),cseBytecodes);
        Files.writeString(output.resolve("protection.json"),"{\"schemaVersion\":"+(segmented?7:6)+",\"abi\":\"arm64-v8a\",\"protectedMethods\":"+(symbols.size()+nativeSymbols.size())
                +",\"vmpMethods\":"+symbols.size()+",\"nativeMethods\":"+nativeSymbols.size()
                +",\"protectedStrings\":"+stringCount
                +",\"stringSymbols\":["+String.join(",",stringSymbols.stream().map(Transformer::json).toList())+"]"
                +",\"stringSelectionSha256\":"+(stringCount==0?"null":Transformer.json(hash(generated.resolve("string-selection.json"))))
                +",\"classesSha256\":"+Transformer.json(hash(generated.resolve("classes.jar")))
                +",\"compilerIdentity\":"+compilerIdentity(compiler,ndk,prebuilt,version,runtimeKey)
                +",\"configuration\":{\"minSdk\":"+minSdk+",\"library\":"+Transformer.json(library)
                +",\"segmentedData\":"+segmented+",\"apkSignatureVerification\":"+verifyApkSignature
                +",\"commonArguments\":["+String.join(",",common.stream().map(Transformer::json).toList())+"]}"
                +",\"apkSignatureVerification\":"+verifyApkSignature
                +",\"cseVmpMethods\":"+CSE_VMP_SYMBOLS.size()+",\"cseRuntimeIrSha256\":"+Transformer.json(cseIrHash)
                +",\"cseVmpIndirectBranches\":{"+String.join(",",cseBranches.entrySet().stream().map(e->Transformer.json(e.getKey())+":"+e.getValue()).toList())+"}"
                +",\"nativeSymbols\":["+String.join(",",nativeSymbols.stream().map(Transformer::json).toList())+"]"
                +",\"vmpStrict\":true,\"cseHardened\":true,\"selfCheckEntry\":true,\"certificateBound\":true,\"registrationFlattening\":true"
                +",\"vmpPost\":true,\"nativeIndirectBranches\":{"
                +String.join(",",postBranches.entrySet().stream().map(e->Transformer.json(e.getKey())+":"+e.getValue()).toList())+"}"
                +",\"certificateSha256\":"+Transformer.json(hash(publicCert))+",\"compileMillis\":"+(System.nanoTime()-started)/1000000
                +",\"irSha256\":"+Transformer.json(irHash)+",\"objectSha256\":"+Transformer.json(hash(object))
                +",\"selectionSha256\":"+Transformer.json(hash(generated.resolve("selection.json")))
                +",\"integrityRecheck\":"+(rechecks.isEmpty()?"null":"{\"schemaVersion\":1,\"runtime\":"
                    +Transformer.json(segmented?"ndkp_qseg_recheck":"ndkp_cse_recheck_module_v1")
                    +",\"entries\":["+String.join(",",recheckEntries)+"],\"irSha256\":{"+String.join(",",recheckIrHashes.entrySet().stream()
                        .map(e->Transformer.json(e.getKey())+":"+Transformer.json(e.getValue())).toList())+"}}")
                +",\"nativeIrSha256\":"+(allNativeSymbols.isEmpty()?"null":Transformer.json(hash(output.resolve("native.ll"))))
                +",\"librarySha256\":"+Transformer.json(hash(packaged))+",\"libraryBytes\":"+Files.size(packaged)
                +",\"segmentedData\":"+segmented+",\"containerSha256\":"+(segmented?Transformer.json(hash(container)):"null")
                +",\"qsegLifetimeAbi\":"+(segmented?1:0)+",\"idlePlaintextBudgetBytes\":"+(segmented?options.qsegIdleBudgetBytes():0)
                +",\"selfCheckEntryMode\":"+Transformer.json(options.selfCheckStrict()?"every":options.selfCheckEntryMode())
                +",\"selfCheckSampleRate\":"+options.selfCheckSampleRate()
                +",\"selfCheckStrict\":"+options.selfCheckStrict()
                +",\"selfCheckTiers\":{"+String.join(",",selfCheckTiers.entrySet().stream().map(e->Transformer.json(e.getKey())+":"+Transformer.json(e.getValue())).toList())+"}"
                +",\"watchdogEnabled\":"+options.enableWatchdog()
                +",\"watchdogPolicy\":"+(options.enableWatchdog()?Transformer.json(options.watchdogPolicy()):"null")
                +",\"periodicApkRecheckSeconds\":"+options.periodicApkRecheckSeconds()
                +",\"vmpHandlerTableRandomize\":"+options.vmpHandlerTableRandomize()
                +",\"nestedVmp\":false"
                +",\"vmLifetimePolicies\":{"+(segmented?String.join(",",symbols.stream().map(symbol->
                    Transformer.json(symbol)+":"+Transformer.json(segmentLifetime(index,symbol))).toList()):"")+"}"
                +",\"containerBytes\":"+(segmented?Files.size(container):0)+",\"segmentsReceiptSha256\":"+(segmented?Transformer.json(hash(output.resolve("segments.json"))):"null")
                +",\"bytecodeVerifiedInLibrary\":"+!segmented+",\"bytecodeVerifiedInContainer\":"+segmented+",\"methodBytecodeBytes\":{"
                +String.join(",",bytecodes.entrySet().stream().map(e->Transformer.json(e.getKey())+":"+e.getValue().length).toList())+"}"
                +",\"symbols\":["+String.join(",",symbols.stream().map(Transformer::json).toList())+"]}\n");
    }
    private record IrFunction(String header,String body) {}
    private record VmReceipt(String code,String interpreter) {}
    private static String recheckEntry(String symbol,String unit,String guard) {
        return "{\"symbol\":"+Transformer.json(symbol)+",\"translationUnit\":"+Transformer.json(unit)+",\"guard\":"+Transformer.json(guard)+"}";
    }
    static String verifyRecheckIr(String ir,String symbol,boolean segmented) {
        return verifyRecheckIr(new IrIndex(ir),symbol,segmented);
    }
    private static String directIrCall(String line) {
        Matcher direct=Pattern.compile("^\\s*(?:%[^=\\n]+?=\\s*)?(?:(?:musttail|notail|tail)\\s+)?(?:call|invoke)\\b[^%@\"\\n]*@([A-Za-z0-9_.$]+)\\(").matcher(line);
        return direct.find()?direct.group(1):null;
    }
    private static String verifyRecheckIr(IrIndex ir,String symbol,boolean segmented) {
        IrFunction function=ir.functions.get(symbol);
        String body=function==null?"":function.body();
        Matcher calls=Pattern.compile("(?m)^\\s*(?:%[^=\\n]+?=\\s*)?(?:(?:musttail|notail|tail)\\s+)?(?:call|invoke|callbr)\\b[^\\n]*").matcher(body);
        String target=null;int offset=-1;
        while(calls.find()) {
            String callee=directIrCall(calls.group());
            if(callee!=null&&(callee.startsWith("llvm.dbg.")||callee.startsWith("llvm.lifetime.")))continue;
            target=callee;offset=calls.start();break;
        }
        Matcher terminator=Pattern.compile("(?m)^\\s*(?:br|switch|ret|resume|unreachable|indirectbr)\\b").matcher(body);
        if(target==null || terminator.find()&&terminator.start()<offset || ir.text.contains("!ndkp.cse.recheck.prepare"))
            throw new IllegalStateException("dex2c: missing entry integrity recheck for "+symbol);
        String runtime=segmented?"ndkp_qseg_recheck":"ndkp_cse_recheck_module_v1";
        // The v2 helper may be inlined by the verified size-optimization stage.
        if(segmented&&target.equals(runtime))return target;
        if(!segmented&&imageRecheckGuard(ir,target))return target;
        String guard=segmented?"ndkp_cse_module_recheck_v2":"ndkp_cse_module_recheck";
        IrFunction helper=ir.functions.get(target);
        if(!target.matches(Pattern.quote(guard)+"(?:\\.[0-9]+)?") || helper==null
                || helper.body().lines().noneMatch(line->runtime.equals(directIrCall(line)))
                || (!segmented && helper.body().lines().filter(line->line.contains("load volatile ")).count()!=5)
                || !checkedGuardReturns(helper.body(),runtime))
            throw new IllegalStateException("dex2c: invalid integrity recheck guard for "+symbol);
        return target;
    }
    private static boolean imageRecheckGuard(IrIndex ir,String target) {
        if(!target.matches("ndkp_cse_image_recheck(?:\\.[0-9]+)?"))return false;
        IrFunction helper=ir.functions.get(target);
        String runtime="ndkp_cse_recheck_image_v1";
        if(helper==null)return false;
        List<String> calls=helper.body().lines().map(line->line.split(";",2)[0])
                .filter(line->runtime.equals(directIrCall(line))).toList();
        return helper.header().contains("define private void @")
                && helper.header().contains("!noobf !")
                && calls.size()==1
                && Pattern.compile("^\\s*(?:(?:musttail|notail|tail)\\s+)?call\\b[^%@\"\\n]*@"+runtime+"\\(ptr @"+Pattern.quote(target)+"\\)").matcher(calls.getFirst()).find()
                && Pattern.compile("i32 103, ptr @"+Pattern.quote(target)+"[, }]").matcher(ir.globals.getOrDefault("llvm.global_ctors","").split(";",2)[0]).find()
                && checkedGuardReturns(helper.body(),runtime);
    }
    private static boolean checkedGuardReturns(String body,String runtime) {
        Map<String,List<String>> blocks=new LinkedHashMap<>();String name="";
        blocks.put(name,new ArrayList<>());
        for(String raw:body.split("\n")) {
            String line=raw.strip();if(line.isEmpty()||line.startsWith(";"))continue;
            Matcher label=Pattern.compile("^([A-Za-z0-9_.$-]+):(?:\\s*;.*)?$").matcher(line);
            if(label.matches()) {
                name=label.group(1);if(blocks.putIfAbsent(name,new ArrayList<>())!=null)return false;
            } else blocks.get(name).add(line);
        }
        if(blocks.get("").isEmpty())blocks.remove("");
        if(blocks.isEmpty())return false;
        record State(String block,boolean checked) {}
        Deque<State> pending=new ArrayDeque<>();Set<State> seen=new HashSet<>();boolean reached=false;
        pending.add(new State(blocks.keySet().iterator().next(),false));
        while(!pending.isEmpty()) {
            State state=pending.remove();if(!seen.add(state))continue;
            List<String> lines=blocks.get(state.block());if(lines==null||lines.isEmpty())return false;
            boolean checked=state.checked();
            for(String line:lines)if(runtime.equals(directIrCall(line))) {checked=true;reached=true;}
            String end=lines.getLast();
            if(end.startsWith("ret ")) {if(!checked)return false;}
            else if(!end.equals("unreachable")) {
                if(!end.startsWith("br "))return false;
                Matcher edge=Pattern.compile("\\blabel %([A-Za-z0-9_.$-]+)").matcher(end);int count=0;
                while(edge.find()){pending.add(new State(edge.group(1),checked));count++;}
                if(count<1||count>2)return false;
            }
        }
        return reached;
    }
    /** Index definitions once; per-method full-module regex searches dominate large VM IR. */
    private static final class IrIndex {
        final String text;
        final Map<String,IrFunction> functions=new LinkedHashMap<>();
        final Map<String,String> metadata=new HashMap<>(),globals=new HashMap<>(),attributes=new HashMap<>();
        IrIndex(String text) {
            this.text=text;
            Matcher definitions=Pattern.compile("(?m)^(define [^\\n]*@([A-Za-z0-9_.$]+)\\([^\\n]* \\{)\\n").matcher(text);
            while(definitions.find()) {
                int end=text.indexOf("\n}",definitions.end());
                if(end<0)throw new IllegalStateException("dex2c: unterminated IR function");
                if(functions.put(definitions.group(2),new IrFunction(definitions.group(1),
                        text.substring(definitions.end(),end)))!=null)
                    throw new IllegalStateException("dex2c: duplicate IR function");
                definitions.region(end+2,text.length());
            }
            Matcher nodes=Pattern.compile("(?m)^!(\\d+) = ([^\\n]*)$").matcher(text);
            while(nodes.find())if(metadata.put(nodes.group(1),nodes.group(2))!=null)
                throw new IllegalStateException("dex2c: duplicate IR metadata");
            Matcher code=Pattern.compile("(?m)^@([A-Za-z0-9_.$]+) = ([^\\n]*)$").matcher(text);
            while(code.find())if(globals.put(code.group(1),code.group(2))!=null)
                throw new IllegalStateException("dex2c: duplicate VM bytecode");
            Matcher attrs=Pattern.compile("(?m)^attributes #(\\d+) = \\{([^\\n}]*)}").matcher(text);
            while(attrs.find())attributes.put(attrs.group(1),attrs.group(2));
        }
        boolean isWatchdogRuntime(String header) {
            if(header.contains("\"ndkp.watchdog-runtime\""))return true;
            Matcher ref=Pattern.compile("#(\\d+)").matcher(header);
            while(ref.find()) {
                if(attributes.getOrDefault(ref.group(1),"").contains("\"ndkp.watchdog-runtime\""))return true;
            }
            return false;
        }
        VmReceipt receipt(String symbol) {
            IrFunction function=functions.get(symbol);
            Matcher marker=Pattern.compile("!ndkp\\.vmp\\.protected !(\\d+)").matcher(function==null?"":function.header());
            if(!marker.find())throw new IllegalStateException("dex2c: missing VMP receipt for "+symbol);
            Matcher receipt=Pattern.compile("!\\{ptr @(gv_code_seg_"+Pattern.quote(symbol)+"), ptr @([A-Za-z0-9_.$]+)}")
                    .matcher(metadata.getOrDefault(marker.group(1),""));
            if(!receipt.matches())throw new IllegalStateException("dex2c: invalid VMP receipt for "+symbol);
            return new VmReceipt(receipt.group(1),receipt.group(2));
        }
    }
    public static void verifyNativeIr(String ir,List<String> symbols) {
        IrIndex index=new IrIndex(ir);
        for(String symbol:symbols) {
            if(!symbol.matches("d2c_[a-f0-9]{24}"))throw new IllegalArgumentException("invalid protected symbol: "+symbol);
            if(!index.functions.containsKey(symbol))
                throw new IllegalStateException("dex2c: missing native implementation for "+symbol);
        }
        if(ir.contains("!ndkp.vmp.protected"))throw new IllegalStateException("dex2c: native callback unexpectedly virtualized");
        if(Pattern.compile("(?m)^@\\.str[^\\n]*\\bconstant\\b[^\\n]*c\"").matcher(ir).find())
            throw new IllegalStateException("dex2c: plaintext string survived native CSE");
        if(ir.contains("section \".ndkp.cse\""))verifyCseIr(ir);
    }
    static void verifyStringIr(String ir,int count) {
        verifyCseIr(ir);
        // Each generated record has a named global; CSE must remove its plaintext initializer.
        if(Pattern.compile("(?m)^@[^\\n]*ndkp_string_[0-9]+[^\\n]*constant[^\\n]*\\[[0-9]+ x i(?:8|16)]").matcher(ir).find())
            throw new IllegalStateException("strings: plaintext record survived CSE");
        if(count<=0)throw new IllegalStateException("strings: invalid record count");
        Set<Integer> records=new HashSet<>();
        Set<String> decoded=new HashSet<>();
        Matcher calls=Pattern.compile("call void @ndkp_decrypt_string_[0-9a-f]+\\(ptr @(dec[0-9a-f]+_[^ ,\\n]*ndkp_string_[0-9]+)[,)]").matcher(ir);
        while(calls.find())decoded.add(calls.group(1));
        if(ir.contains("@ndkp_decrypt_string_hardened(")) {
            IrIndex index=new IrIndex(ir);
            Matcher shared=Pattern.compile("(?m)call void @ndkp_decrypt_string_hardened\\(ptr @(dec([0-9a-f]+)_[^ ,\\n]*ndkp_string_[0-9]+), ptr @([^ ,\\n]+), ([^\\n]*)\\)(?: #[0-9]+)?$").matcher(ir);
            while(shared.find()) {
                String buffer=shared.group(1),state=shared.group(3),arguments=shared.group(4);
                if(!state.equals("dec_status_"+buffer.substring(3)) ||
                        !index.globals.getOrDefault(state,"").startsWith("private global i32 0,"))
                    throw new IllegalStateException("strings: shared decode state differs from record buffer");
                int ordinal=Integer.parseUnsignedInt(shared.group(2),16);
                if(index.globals.containsKey("ndkp_cse_v1_regions")) {
                    Matcher region=Pattern.compile("ptr getelementptr inbounds \\(\\[[0-9]+ x \\{ i32, i32, i32 }], ptr @ndkp_cse_v1_regions, i32 0, i32 ([0-9]+)\\)").matcher(arguments);
                    if(arguments.equals("ptr @ndkp_cse_v1_regions") ? ordinal!=0 :
                            !region.matches() || Integer.parseInt(region.group(1))!=ordinal)
                        throw new IllegalStateException("strings: shared decode region differs from record buffer");
                } else {
                    Matcher segment=Pattern.compile("ptr @([A-Za-z0-9_.$]+), i32 ([0-9]+), i32 ([0-9]+), i32 ([12])").matcher(arguments);
                    Matcher storage=Pattern.compile("private global \\[([0-9]+) x i(8|16)] zeroinitializer.*").matcher(index.globals.getOrDefault(buffer,""));
                    if(!segment.matches() || !storage.matches() ||
                            Integer.parseInt(segment.group(4))!=Integer.parseInt(storage.group(2))/8 ||
                            Long.parseLong(segment.group(3))!=Long.parseLong(segment.group(4))*Long.parseLong(storage.group(1)) ||
                            !index.globals.getOrDefault(segment.group(1),"").contains("section \".text.ndkp.qseg.refs\""))
                        throw new IllegalStateException("strings: invalid shared segmented decode arguments");
                    Matcher descriptor=Pattern.compile("private constant \\[24 x i8] c\"([^\"]*)\".*").matcher(index.globals.get(segment.group(1)));
                    if(!descriptor.matches())throw new IllegalStateException("strings: invalid shared segment descriptor");
                    ByteArrayOutputStream bytes=new ByteArrayOutputStream();String encoded=descriptor.group(1);
                    for(int i=0;i<encoded.length();i++) {
                        char c=encoded.charAt(i);
                        if(c!='\\')bytes.write(c);
                        else if(encoded.charAt(i+1)=='\\'){bytes.write('\\');i++;}
                        else {bytes.write(Integer.parseInt(encoded.substring(i+1,i+3),16));i+=2;}
                    }
                    if(bytes.size()!=24)throw new IllegalStateException("strings: invalid shared segment descriptor size");
                    var fields=java.nio.ByteBuffer.wrap(bytes.toByteArray()).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                    long size=Integer.toUnsignedLong(fields.getInt(16)),offset=Long.parseLong(segment.group(2));
                    if(fields.getInt(20)!=2 || offset>size || Long.parseLong(segment.group(3))>size-offset)
                        throw new IllegalStateException("strings: shared segment copy exceeds authenticated descriptor");
                }
                decoded.add(buffer);
            }
        }
        Matcher buffers=Pattern.compile("(?m)^@(dec[0-9a-f]+_[^ \\n]*ndkp_string_([0-9]+)) = private global \\[[0-9]+ x i(?:8|16)] zeroinitializer").matcher(ir);
        while(buffers.find()) {
            int id=Integer.parseInt(buffers.group(2));
            if(!records.add(id) || !decoded.contains(buffers.group(1)))
                throw new IllegalStateException("strings: missing or duplicate authenticated decode for record "+id);
        }
        if(records.size()!=count || !records.containsAll(java.util.stream.IntStream.range(0,count).boxed().toList()))
            throw new IllegalStateException("strings: CSE record coverage differs from string selection");
    }
    public static void verifyIr(String ir,List<String> symbols) {
        verifyIr(new IrIndex(ir),symbols);
    }
    private static void verifyIr(IrIndex ir,List<String> symbols) {
        for(String symbol:symbols) {
            if(!symbol.matches("d2c_[a-f0-9]{24}") && !CSE_VMP_SYMBOLS.contains(symbol))throw new IllegalArgumentException("invalid protected symbol: "+symbol);
            VmReceipt receipt=ir.receipt(symbol);
            if(ir.globals.getOrDefault(receipt.code(),"").contains("!ndkp.qseg"))segmentDescriptor(ir,symbol);
            IrFunction function=ir.functions.get(symbol);
            if(Pattern.compile("\\b(call|invoke)\\b[^\\n]*@(?:_Z[0-9]+)?d2c_").matcher(function.body()).find()
                    || ir.functions.containsKey(symbol+"_original"))
                throw new IllegalStateException("dex2c: original implementation survived VMP for "+symbol);
            if(!(Pattern.compile("\\[[1-9][0-9]* x i8] c\"").matcher(ir.globals.getOrDefault(receipt.code(),"")).find()
                    || (ir.globals.getOrDefault(receipt.code(),"").contains("!ndkp.qseg") &&
                        (function.body().contains("@ndkp_qseg_get(") || function.body().contains("@ndkp_qseg_acquire_v1("))))
                    || !ir.functions.containsKey(receipt.interpreter())
                    || !Pattern.compile("\\bcall\\b[^\\n]*@"+Pattern.quote(receipt.interpreter())+"\\(").matcher(function.body()).find())
                throw new IllegalStateException("dex2c: missing bytecode or interpreter call for "+symbol);
            if(ir.globals.getOrDefault(receipt.code(),"").contains("!ndkp.qseg"))verifySegmentLifetime(ir,symbol);
        }
    }
    public static void verifyHardenedIr(String ir,List<String> symbols) {
        verifyHardenedIr(new IrIndex(ir),symbols);
    }
    private static void verifyHardenedIr(IrIndex ir,List<String> symbols) {
        verifyIr(ir,symbols);verifyCseIr(ir.text);
        for(String symbol:symbols) {
            String body=ir.functions.get(symbol).body();
            if(!body.contains("@ndkp_cert_k64") || !body.contains("@ndkp_selfcheck_one")
                    || !body.contains("!ndkp.vmpkey.entry"))
                throw new IllegalStateException("dex2c: missing certificate/integrity key binding for "+symbol);
        }
        if(!ir.text.contains("call void @ndkp_certbind_mix("))throw new IllegalStateException("dex2c: missing certificate runtime initialization");
    }
    public static void verifyCseIr(String ir) {
        if((!ir.contains("section \".ndkp.cse\"") || !ir.contains("@ndkp_cse_decode_region_v1("))
                && (!ir.contains("@ndkp_qseg_copy(") || !ir.contains("section \".text.ndkp.qseg.refs\""))) {
            IrIndex index=new IrIndex(ir);
            if(index.functions.keySet().stream().noneMatch(name->imageRecheckGuard(index,name)))
                throw new IllegalStateException("dex2c: missing hardened CSE payload/runtime");
        }
        if(Pattern.compile("(?m)^@\\.str[^\\n]*\\bconstant\\b[^\\n]*c\"").matcher(ir).find())
            throw new IllegalStateException("dex2c: plaintext string survived CSE");
    }
    static void verifyCryptoIr(String ir) {
        verifyCryptoIr(new IrIndex(ir));
    }
    private static void verifyCryptoIr(IrIndex ir) {
        verifyIr(ir,CSE_VMP_SYMBOLS);
        for(String symbol:CSE_VMP_SYMBOLS) {
            String body=ir.functions.get(symbol).body();
            if(!body.contains("@ndkp_selfcheck_one") || !body.contains("!ndkp.vmpkey.entry"))
                throw new IllegalStateException("dex2c: missing CSE VM integrity binding for "+symbol);
        }
        if(ir.text.contains("section \".ndkp.cse\"") || ir.text.contains("@ndkp_certbind_mix("))
            throw new IllegalStateException("dex2c: CSE runtime must not depend on bound strings/cert initialization");
    }
    /** Verify the actual native CFG as well as the compiler's post-pass receipts. */
    public static Map<String,Integer> verifyPostIr(String ir,List<String> symbols) {
        return verifyPostIr(new IrIndex(ir),symbols);
    }
    private static Map<String,Integer> verifyPostIr(IrIndex ir,List<String> symbols) {
        verifyIr(ir,symbols);
        Set<String> required=new HashSet<>(symbols);
        for(String symbol:symbols) {
            required.add(ir.receipt(symbol).interpreter());
        }
        Map<String,Integer> result=new LinkedHashMap<>();
        for(var entry:ir.functions.entrySet()) {
            String header=entry.getValue().header(),name=entry.getKey(),body=entry.getValue().body();
            if(!required.contains(name) && ir.isWatchdogRuntime(header))continue;
            if(!required.contains(name) && !header.contains("section \".s0\"") && !header.contains("section \".AProtect.text\""))continue;
            Matcher marker=Pattern.compile("!ndkp\\.vmp\\.post !(\\d+)").matcher(header);
            if(!marker.find())throw new IllegalStateException("dex2c: missing VMP post receipt for "+name+" (requires A-LLVM p11)");
            Matcher receipt=Pattern.compile("!\\{i32 (\\d+), i32 (\\d+)}").matcher(ir.metadata.getOrDefault(marker.group(1),""));
            long branches=Pattern.compile("(?m)^\\s*indirectbr ").matcher(body).results().count();
            if(!receipt.matches() || Long.parseLong(receipt.group(1))!=branches || Long.parseLong(receipt.group(2))!=branches
                    || Pattern.compile("(?m)^\\s*(switch\\s|br\\s+i1\\s)").matcher(body).find())
                throw new IllegalStateException("dex2c: invalid VMP post control flow for "+name);
            result.put(name,Math.toIntExact(branches));
        }
        if(!result.keySet().containsAll(required))throw new IllegalStateException("dex2c: unverified native VMP artifacts");
        return result;
    }
    static Map<String,byte[]> bytecodes(String ir,List<String> symbols) {
        return bytecodes(new IrIndex(ir),symbols);
    }
    private static Map<String,byte[]> bytecodes(IrIndex ir,List<String> symbols) {
        Map<String,byte[]> result=new LinkedHashMap<>();
        for(String symbol:symbols) {
            Matcher global=Pattern.compile("\\[([0-9]+) x i8] c\"([^\"\\n]+)\"").matcher(ir.globals.getOrDefault("gv_code_seg_"+symbol,""));
            if(!global.find())throw new IllegalStateException("dex2c: bytecode missing: "+symbol);
            ByteArrayOutputStream bytes=new ByteArrayOutputStream();String value=global.group(2);
            for(int i=0;i<value.length();i++) {
                char c=value.charAt(i);
                if(c!='\\')bytes.write(c);
                else if(value.charAt(i+1)=='\\'){bytes.write('\\');i++;}
                else {bytes.write(Integer.parseInt(value.substring(i+1,i+3),16));i+=2;}
            }
            if(bytes.size()!=Integer.parseInt(global.group(1)))throw new IllegalStateException("dex2c: invalid bytecode length: "+symbol);
            result.put(symbol,bytes.toByteArray());
        }
        return result;
    }
    static void verifyBytecodesInLibrary(byte[] library,Map<String,byte[]> bytecodes) {
        String contents=new String(library,java.nio.charset.StandardCharsets.ISO_8859_1);
        for(var entry:bytecodes.entrySet())if(!contents.contains(new String(entry.getValue(),java.nio.charset.StandardCharsets.ISO_8859_1)))
            throw new IllegalStateException("dex2c: verified bytecode missing from SO: "+entry.getKey());
    }
    private static int indexOf(byte[] bytes,byte[] value) {
        return new String(bytes,java.nio.charset.StandardCharsets.ISO_8859_1).indexOf(new String(value,java.nio.charset.StandardCharsets.ISO_8859_1));
    }
    private static List<String> segmentFlags(List<String> flags,boolean enabled,Path directory,List<Path> stages) throws IOException {
        if(!enabled)return flags;
        Files.createDirectories(directory);
        // A failed compile cannot accidentally reuse a previous staging manifest.
        try(var files=Files.list(directory)){for(Path file:files.toList())Files.delete(file);}
        stages.add(directory);
        return command(flags,"-mllvm","-irobf-segmented-data","-mllvm","-irobf-segmented-output="+directory.toAbsolutePath());
    }
    private static Map<String,byte[]> stagedBytecodes(Path stage,List<String> symbols) throws IOException {
        Map<String,byte[]> result=new LinkedHashMap<>();
        for(String symbol:symbols) {
            byte[] data=Files.readAllBytes(stage.resolve(symbol+".bin"));
            if(data.length==0)throw new IllegalStateException("empty staged bytecode");
            result.put(symbol,data);
        }
        return result;
    }
    private static String segmentDescriptor(IrIndex index,String symbol) {
        String token=index.globals.getOrDefault("gv_code_seg_"+symbol,"");
        Matcher marker=Pattern.compile("!ndkp\\.qseg !(\\d+)").matcher(token);
        if(!marker.find())throw new IllegalStateException("missing segmented receipt for "+symbol);
        Matcher ref=Pattern.compile("!\\{ptr @([A-Za-z0-9_.$]+)}").matcher(index.metadata.getOrDefault(marker.group(1),""));
        if(!ref.matches())throw new IllegalStateException("invalid segmented receipt for "+symbol);
        String global=index.globals.getOrDefault(ref.group(1),"");
        Matcher bytes=Pattern.compile("\\[24 x i8] c\"([^\"]*)\"").matcher(global);
        if(!bytes.find() || !global.contains(".text.ndkp.qseg.refs"))throw new IllegalStateException("invalid segmented descriptor");
        return bytes.group(1);
    }
    private static String segmentLifetime(IrIndex index,String symbol) {
        IrFunction function=index.functions.get(symbol);
        Matcher marker=Pattern.compile("!ndkp\\.qseg\\.lifetime !(\\d+)").matcher(function.header());
        if(!marker.find())return "pinned-legacy";
        String node=index.metadata.getOrDefault(marker.group(1),"");
        Matcher mode=Pattern.compile("!\\{!\"([^\"]+)\"}").matcher(node);
        if(!mode.matches())throw new IllegalStateException("dex2c: invalid segmented lifetime receipt for "+symbol);
        return mode.group(1);
    }
    private static void verifySegmentLifetime(IrIndex index,String symbol) {
        IrFunction function=index.functions.get(symbol);
        String mode=segmentLifetime(index,symbol);
        if(mode.equals("pinned-legacy")) {
            if(!function.body().contains("@ndkp_qseg_get("))
                throw new IllegalStateException("dex2c: missing segmented lifetime receipt for "+symbol);
            return; // 旧编译器固定驻留接口保留兼容，不能宣称可回收。
        }
        long acquired=Pattern.compile("@ndkp_qseg_acquire_v1\\(").matcher(function.body()).results().count();
        long released=Pattern.compile("@ndkp_qseg_release_v1\\(").matcher(function.body()).results().count();
        boolean pinned=function.body().contains("@ndkp_qseg_get(");
        if(acquired!=released || (mode.equals("lease-v1") ? pinned || acquired==0 :
                !mode.equals("pinned-unproven-unwind") || !pinned))
            throw new IllegalStateException("dex2c: invalid segmented lifetime calls for "+symbol);
    }
    private static void verifySegmentedIrPair(IrIndex raw,IrIndex optimized,List<String> symbols) {
        for(String symbol:symbols) {
            if(!segmentDescriptor(raw,symbol).equals(segmentDescriptor(optimized,symbol)))
                throw new IllegalStateException("segmented VM descriptor changed during optimization: "+symbol);
            if(!segmentLifetime(raw,symbol).equals(segmentLifetime(optimized,symbol)))
                throw new IllegalStateException("segmented VM lifetime changed during optimization: "+symbol);
            verifySegmentLifetime(raw,symbol); verifySegmentLifetime(optimized,symbol);
        }
    }
    private static Map<String,String> parseVmpSelectionMethods(Path selectionPath) throws IOException {
        Map<String,String> result=new LinkedHashMap<>();
        if(!Files.isRegularFile(selectionPath))return result;
        String text=Files.readString(selectionPath);
        Matcher entry=Pattern.compile("\\{\"method\":\"([^\"]+)\",\"symbol\":\"([^\"]+)\",\"reason\":\"[^\"]*\",\"protection\":\"([^\"]+)\"").matcher(text);
        while(entry.find()) {
            if("vmp".equals(entry.group(3)))result.put(entry.group(1),entry.group(2));
        }
        return result;
    }
    static List<String> resolveTierSymbols(Map<String,String> vmpMethodMap,List<String> symbols,Set<String> patterns) {
        if(patterns==null || patterns.isEmpty())return List.of();
        Set<String> symbolSet=new HashSet<>(symbols);
        Set<String> resolved=new LinkedHashSet<>();
        for(String raw:patterns) {
            if(raw==null || raw.isBlank())continue;
            String pat=raw.strip();
            if(symbolSet.contains(pat)){resolved.add(pat);continue;}
            String normalized=pat.contains("/")?pat:normalizeMethodPattern(pat);
            for(var e:vmpMethodMap.entrySet()) {
                String method=e.getKey();
                if(method.equals(pat) || method.equals(normalized)
                        || method.startsWith(pat+"(") || method.startsWith(normalized+"(")) {
                    resolved.add(e.getValue());
                }
            }
        }
        return new ArrayList<>(resolved);
    }
    private static String normalizeMethodPattern(String pattern) {
        int paren=pattern.indexOf('(');
        String head=paren>=0?pattern.substring(0,paren):pattern;
        int dot=head.lastIndexOf('.');
        if(dot<=0)return pattern;
        return head.substring(0,dot).replace('.','/')+"."+head.substring(dot+1)+(paren>=0?pattern.substring(paren):"");
    }
    private static Map<String,String> readSelfCheckTiers(IrIndex ir,List<String> symbols,boolean required) {
        Map<String,String> tiers=new LinkedHashMap<>();
        for(String symbol:symbols) {
            IrFunction fn=ir.functions.get(symbol);
            Matcher marker=fn==null?null:Pattern.compile("!ndkp\\.selfcheck\\.tier !(\\d+)").matcher(fn.header());
            if(marker!=null && marker.find()) {
                Matcher value=Pattern.compile("!\\{!\"([^\"]+)\"}").matcher(ir.metadata.getOrDefault(marker.group(1),""));
                if(!value.matches())throw new IllegalStateException("dex2c: invalid selfcheck tier metadata for "+symbol);
                tiers.put(symbol,value.group(1));
            } else if(required) {
                throw new IllegalStateException("dex2c: missing selfcheck tier metadata for "+symbol+" (requires updated A-LLVM)");
            } else {
                tiers.put(symbol,"every");
            }
        }
        return tiers;
    }
    private static void verifyHandlerRandomization(IrIndex ir,List<String> symbols) {
        for(String symbol:symbols) {
            String interpreter=ir.receipt(symbol).interpreter();
            IrFunction fn=ir.functions.get(interpreter);
            if(fn==null || !fn.header().contains("!ndkp.vmp.handler_randomized"))
                throw new IllegalStateException("dex2c: missing handler table randomization receipt for "+interpreter);
        }
    }
    private static List<String> command(List<String> prefix,String... arguments) {List<String> result=new ArrayList<>(prefix);result.addAll(List.of(arguments));return result;}
    static String compilerIdentity(Path compiler,Path ndk,Path prebuilt,String version,String runtimeKey) throws Exception {
        String suffix=System.getProperty("os.name").startsWith("Windows")?".exe":"";
        return "{\"compilerSha256\":"+Transformer.json(hash(compiler))+",\"version\":"+Transformer.json(version.strip())
                +",\"ndkPropertiesSha256\":"+Transformer.json(hash(ndk.resolve("source.properties")))
                +",\"linkerSha256\":"+Transformer.json(hash(prebuilt.resolve("bin/ld.lld"+suffix)))
                +",\"stripSha256\":"+Transformer.json(hash(prebuilt.resolve("bin/llvm-strip"+suffix)))
                +",\"runtimeFingerprint\":"+Transformer.json(runtimeKey)+"}";
    }
    static String runtimeFingerprint(Path runtime,Path compiler,Path ndk,Path resource,Path certificate) throws Exception {
        MessageDigest digest=MessageDigest.getInstance("SHA-256");
        for(Path file:List.of(compiler,ndk.resolve("source.properties"),certificate))digest.update(hash(file).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        for(Path directory:List.of(runtime,resource.resolve("include"),ndk.resolve("toolchains/llvm/prebuilt/"+
                (System.getProperty("os.name").startsWith("Windows")?"windows-x86_64":"linux-x86_64")+"/sysroot/usr/include"))) {
            try(var paths=Files.walk(directory)) {
                for(Path path:paths.filter(Files::isRegularFile)
                        .filter(p->!directory.equals(runtime)||!runtime.relativize(p).startsWith("__pycache__"))
                        .sorted().toList()) {
                    digest.update(directory.relativize(path).toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    digest.update(hash(path).getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }
    static void cachedRun(List<String> command,Path log,Path artifact,Path cache,String inputs) throws Exception {
        MessageDigest digest=MessageDigest.getInstance("SHA-256");
        digest.update(inputs.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        for(String argument:command){digest.update((byte)0);digest.update(argument.getBytes(java.nio.charset.StandardCharsets.UTF_8));}
        Path entry=cache.resolve(HexFormat.of().formatHex(digest.digest()));
        Path cached=entry.resolve("artifact"),receipt=entry.resolve("sha256");
        if(Files.isRegularFile(cached)&&Files.isRegularFile(receipt)&&hash(cached).equals(Files.readString(receipt).strip())) {
            Files.copy(cached,artifact,StandardCopyOption.REPLACE_EXISTING);
            Files.writeString(log,"dex2c: runtime cache hit; sha256="+hash(artifact)+"\n");return;
        }
        run(command,log);
        Files.createDirectories(entry);
        Files.copy(artifact,cached,StandardCopyOption.REPLACE_EXISTING);
        Files.writeString(receipt,hash(cached)+"\n");
    }
    private static void run(List<String> command,Path log) throws IOException,InterruptedException {
        Process process=new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if(!process.waitFor(20,TimeUnit.MINUTES)){process.destroyForcibly();throw new IOException("dex2c compiler timed out; "+log);}
        if(process.exitValue()!=0) {
            String text=Files.readString(log);
            throw new IOException("dex2c command failed ("+process.exitValue()+"): "+command.getFirst()+"; "+log+"\n"+text.substring(0,Math.min(text.length(),12000)));
        }
    }
    private static String hash(Path path) throws Exception {
        MessageDigest digest=MessageDigest.getInstance("SHA-256");
        try(InputStream input=Files.newInputStream(path)){byte[] buffer=new byte[65536];for(int n;(n=input.read(buffer))!=-1;)digest.update(buffer,0,n);}
        return HexFormat.of().formatHex(digest.digest());
    }
}
