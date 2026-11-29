package io.github.xihan123.dex2c.core;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import javax.tools.ToolProvider;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.JarFile;
import java.util.regex.Pattern;
import static org.junit.jupiter.api.Assertions.*;

class StringProtectionTest {
    @TempDir Path temp;

    Path fixture() throws Exception {
        Path source=temp.resolve("Run.java"),classes=Files.createDirectories(temp.resolve("classes"));
        try(var input=getClass().getResourceAsStream("/fixtures/strings/Run.java")) {Files.copy(input,source);}
        assertEquals(0,ToolProvider.getSystemJavaCompiler().run(null,null,null,"-g","-cp",System.getProperty("java.class.path"),"-d",classes.toString(),source.toString()));
        return classes;
    }
    Transformer.Result transform(Path input,boolean combined) throws Exception {
        return new Transformer().transform(List.of(input),temp.resolve("generated"),"strings_test",Set.of(),combined,Set.of("sample"),Set.of());
    }
    @Test void extractsLiteralsConcatAndPreservesPublicMetadata() throws Exception {
        var result=transform(fixture(),false);
        assertTrue(result.methods().isEmpty());
        String report=Files.readString(temp.resolve("generated/string-selection.json"));
        assertTrue(report.contains("ConstantValue"));
        assertFalse(report.contains("native-only-marker-42f35a63"));
        try(JarFile jar=new JarFile(result.classes().toFile())) {
            for(var entry:jar.stream().toList()) {
                if(!entry.getName().startsWith("sample/"))continue;
                ClassNode node=new ClassNode();new ClassReader(jar.getInputStream(entry)).accept(node,0);
                for(var method:node.methods)for(var instruction:method.instructions) {
                    assertFalse(instruction instanceof LdcInsnNode ldc && ldc.cst instanceof String,method.name);
                    assertFalse(instruction instanceof InvokeDynamicInsnNode indy && indy.bsm.getOwner().endsWith("StringConcatFactory"));
                }
                if(node.name.equals("sample/Run"))assertEquals("retained-public-field",node.fields.getFirst().value);
                assertFalse(new String(jar.getInputStream(entry).readAllBytes(),java.nio.charset.StandardCharsets.ISO_8859_1).contains("native-only-marker-42f35a63"));
            }
        }
        assertTrue(Files.readString(temp.resolve("generated/native.cpp")).contains("env->NewString(static_cast<const jchar*>(text),length)"));
        assertTrue(Files.readString(result.rules()).contains(" { *; }"));
    }
    @Test void choosesSmallerJniEncodingAndKeepsEmptySentinel() {
        StringProtection protection=new StringProtection("encoding",Set.of("sample"),Set.of());
        for(String value:List.of("", "\0\0", "plain-ascii", "中文字符串", "\u0800"))
            protection.strings.put(value,protection.strings.size());
        String source=protection.source();
        assertTrue(source.contains("jchar ndkp_string_0[]={1}; text=ndkp_string_0; length=0; goto utf16"));
        assertTrue(source.contains("char ndkp_string_1[]=\"\\300\\200\\300\\200\"; text=ndkp_string_1; goto utf8"));
        assertTrue(source.contains("char ndkp_string_2[]=\"plain-ascii\"; text=ndkp_string_2; goto utf8"));
        assertTrue(source.contains("jchar ndkp_string_3[]={20013,25991,23383,31526,20018,1}; text=ndkp_string_3; length=5; goto utf16"));
        assertTrue(source.contains("jchar ndkp_string_4[]={2048,1}; text=ndkp_string_4; length=1; goto utf16"));
        assertEquals(1,source.split("env->NewStringUTF\\(",-1).length-1);
        assertEquals(1,source.split("env->NewString\\(",-1).length-1);
    }
    @Test void packageBoundariesAndZeroSelectionNeedNoToolchain() throws Exception {
        Path classes=fixture();
        var result=new Transformer().transform(List.of(classes),temp.resolve("none"),"empty",Set.of(),false,Set.of("sam"),Set.of());
        assertEquals("0",Files.readString(temp.resolve("none/string-count.txt")));
        new NativeCompiler().compile(temp.resolve("none"),temp.resolve("native"),null,null,"empty",26,null,null);
        assertFalse(Files.exists(temp.resolve("native/jniLibs/arm64-v8a/libempty.so")));
        new Transformer().transform(List.of(classes),temp.resolve("excluded"),"empty",Set.of(),false,Set.of("sample"),Set.of("sample"));
        assertEquals("0",Files.readString(temp.resolve("excluded/string-count.txt")));
        assertThrows(IllegalArgumentException.class,()->StringProtection.packages(Set.of("sample.*")));
    }
    @Test void combinedSelectionDoesNotExtractMethodWrappers() throws Exception {
        var result=transform(fixture(),true);
        assertEquals(1,result.methods().size());
        String report=Files.readString(temp.resolve("generated/string-selection.json"));
        assertFalse(report.contains("sample/Run.converted"));
        String registration=Files.readString(result.registration());
        assertEquals(1,registration.split("JNI_OnLoad",-1).length-1);
        assertTrue(registration.contains("if(register_strings(env)!=0)return JNI_ERR;"));
    }
    @Test void unsupportedBootstrapAndDynamicConstantFailAtSource() throws Exception {
        for(boolean dynamic:List.of(false,true)) {
            ClassWriter writer=new ClassWriter(ClassWriter.COMPUTE_MAXS);
            writer.visit(Opcodes.V17,Opcodes.ACC_PUBLIC,"sample/Bad",null,"java/lang/Object",null);
            var method=writer.visitMethod(Opcodes.ACC_PUBLIC|Opcodes.ACC_STATIC,"bad","()Ljava/lang/String;",null,null);
            method.visitCode();
            Handle bootstrap=new Handle(Opcodes.H_INVOKESTATIC,"sample/Bootstrap","custom","()V",false);
            if(dynamic)method.visitLdcInsn(new ConstantDynamic("text","Ljava/lang/String;",bootstrap));
            else method.visitInvokeDynamicInsn("text","()Ljava/lang/String;",bootstrap);
            method.visitInsn(Opcodes.ARETURN);method.visitMaxs(0,0);method.visitEnd();writer.visitEnd();
            Path classes=Files.createDirectories(temp.resolve("bad"+dynamic));Files.write(classes.resolve("Bad.class"),writer.toByteArray());
            var error=assertThrows(IllegalArgumentException.class,()->new Transformer().transform(List.of(classes),temp.resolve("bad-output"),"bad",Set.of(),false,Set.of("sample"),Set.of()));
            assertTrue(error.getMessage().contains("sample/Bad.bad"));
        }
    }
    @Test void stringsNativeMatchesJvm() throws Exception {
        String compiler=System.getProperty("dex2c.hostCompiler","");
        Assumptions.assumeFalse(compiler.isBlank(),"host JNI compiler required");
        Path input=fixture();
        Path jdk=Path.of(System.getProperty("java.home"));
        boolean windows=System.getProperty("os.name").startsWith("Windows");
        String java=jdk.resolve("bin/"+(windows?"java.exe":"java")).toString();
        String expected=run(List.of(java,"-Xcheck:jni","-cp",input+File.pathSeparator+System.getProperty("java.class.path"),"sample.Run"));
        for(boolean combined:List.of(false,true)) {
            var result=transform(input,combined);
            var compile=new ArrayList<>(List.of(compiler,"--driver-mode=g++","-std=gnu++17","-shared","-fno-exceptions","-I"+jdk.resolve("include"),
                "-I"+jdk.resolve("include/"+(windows?"win32":"linux")),result.nativeSource().toString(),
                temp.resolve("generated/native.cpp").toString(),result.registration().toString(),temp.resolve("generated/dex2c_runtime.cpp").toString(),
                "-o",temp.resolve(windows?"strings_test.dll":"libstrings_test.so").toString()));
            if(!windows)compile.add(1,"-fPIC");
            run(compile);
            for(String order:List.of("", "native-first")) {
                var command=new ArrayList<>(List.of(java,"-Xcheck:jni","-Djava.library.path="+temp,"-cp",result.classes()+File.pathSeparator+System.getProperty("java.class.path"),"sample.Run"));
                if(!order.isEmpty())command.add(order);
                assertEquals(expected,run(command));
            }
        }
    }
    @Test void stringsCompileToVerifiedArm64() throws Exception {
        String ndk=System.getProperty("dex2c.ndk",""),compiler=System.getProperty("dex2c.hostCompiler","");
        Assumptions.assumeFalse(ndk.isBlank()||compiler.isBlank(),"patched Clang and NDK required");
        transform(fixture(),false);
        new NativeCompiler().compile(temp.resolve("generated"),temp.resolve("native"),Path.of(ndk),Path.of(compiler),"strings_test",26,TestSigning.certificate(temp),TestSigning.python());
        String receipt=Files.readString(temp.resolve("native/protection.json"));
        assertTrue(receipt.contains("\"protectedMethods\":0"));
        assertFalse(receipt.contains("\"protectedStrings\":0"));
        assertTrue(receipt.contains("\"cseVmpMethods\":2"));
        String ir=Files.readString(temp.resolve("native/native.ll"));
        int count=Integer.parseInt(Files.readString(temp.resolve("generated/string-count.txt")));
        assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(ir,count+1));
        assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(ir.replaceFirst("call void @ndkp_decrypt_string_(?:[0-9a-f]+|hardened)", "call void @unprotected"),count));
        if(ir.contains("@ndkp_decrypt_string_hardened(")) {
            assertEquals(1,java.util.regex.Pattern.compile("(?m)^define private void @ndkp_decrypt_string_hardened\\(").matcher(ir).results().count());
            var call=java.util.regex.Pattern.compile("call void @ndkp_decrypt_string_hardened\\(ptr @(dec[0-9a-f]+_[^ ,\\n]*ndkp_string_[0-9]+), ptr @([^ ,\\n]+), ([^\\n]*)\\)$",java.util.regex.Pattern.MULTILINE).matcher(ir);
            assertTrue(call.find());
            String original=call.group(),prefix="call void @ndkp_decrypt_string_hardened(ptr @"+call.group(1)+", ptr @";
            assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(ir.replace(original,prefix+"unrelated, "+call.group(3)+")"),count));
            assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(ir.replace(original,prefix+call.group(2)+", ptr @unrelated)"),count));
        }
        new NativeCompiler().compile(temp.resolve("generated"),temp.resolve("segmented"),Path.of(ndk),Path.of(compiler),"strings_test",26,TestSigning.certificate(temp),TestSigning.python(),true);
        String segmented=Files.readString(temp.resolve("segmented/native.ll"));
        if(segmented.contains("@ndkp_decrypt_string_hardened(")) {
            var copy=java.util.regex.Pattern.compile("call void @ndkp_decrypt_string_hardened\\(ptr @(dec[0-9a-f]+_[^ ,\\n]*ndkp_string_[0-9]+), ptr @([^ ,\\n]+), ptr @([^ ,\\n]+), i32 ([0-9]+), i32 ([0-9]+), i32 2\\)").matcher(segmented);
            assertTrue(copy.find());
            String original=copy.group(),prefix="call void @ndkp_decrypt_string_hardened(ptr @"+copy.group(1)+", ptr @"+copy.group(2)+", ptr @"+copy.group(3)+", i32 ";
            for(String arguments:List.of("4294967295, i32 "+copy.group(5)+", i32 2)",
                    copy.group(4)+", i32 "+(Long.parseLong(copy.group(5))+2)+", i32 2)",
                    copy.group(4)+", i32 "+copy.group(5)+", i32 1)"))
                assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(segmented.replace(original,prefix+arguments),count));
            assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(segmented.replace(original,original.replace("ptr @"+copy.group(3)+",", "ptr @unrelated,")),count));
            var descriptor=java.util.regex.Pattern.compile("(?m)^@"+java.util.regex.Pattern.quote(copy.group(3))+" = [^\\n]*$").matcher(segmented);
            assertTrue(descriptor.find());String record=descriptor.group(),wrongKind=record.replace("\\02\\00\\00\\00\"", "\\01\\00\\00\\00\"");
            assertNotEquals(record,wrongKind);
            assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(segmented.replace(record,wrongKind),count));
            var byteCopy=java.util.regex.Pattern.compile("call void @ndkp_decrypt_string_hardened\\(ptr @(dec[0-9a-f]+_[^ ,\\n]*ndkp_string_[0-9]+), ptr @([^ ,\\n]+), ptr @([^ ,\\n]+), i32 ([0-9]+), i32 ([0-9]+), i32 1\\)").matcher(segmented);
            assertTrue(byteCopy.find());String byteOriginal=byteCopy.group();
            assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(segmented.replace(byteOriginal,byteOriginal.replace("i32 1)","i32 2)")),count));
            assertThrows(IllegalStateException.class,()->NativeCompiler.verifyStringIr(segmented.replace(byteOriginal,byteOriginal.replace(", i32 "+byteCopy.group(5)+", i32 1)",", i32 "+(Long.parseLong(byteCopy.group(5))+1)+", i32 1)")),count));
        }
        sameEncodingStringsKeepSelectedPaths(Path.of(ndk),compiler);
    }
    private void sameEncodingStringsKeepSelectedPaths(Path ndk,String compiler) throws Exception {
        String host=System.getProperty("os.name").startsWith("Windows")?"windows-x86_64":"linux-x86_64";
        Path prebuilt=ndk.resolve("toolchains/llvm/prebuilt/"+host),certificate=temp.resolve("native/signing-cert.der");
        for(boolean utf16:List.of(false,true)) {
            StringProtection protection=new StringProtection("same_encoding_"+utf16,Set.of("sample"),Set.of());
            for(int index=0;index<4;index++)protection.strings.put((utf16?"中":"a").repeat(index+1),index);
            Path source=temp.resolve("same-encoding-"+utf16+".cpp");
            Files.writeString(source,"#include <jni.h>\n"+protection.source());
            for(boolean segmented:List.of(false,true))for(String optimization:List.of("-O2","-Oz")) {
                Path output=Files.createDirectory(temp.resolve("same-encoding-"+utf16+"-"+segmented+optimization));
                Path ir=output.resolve("native.ll");
                var command=new ArrayList<>(List.of(compiler,"--driver-mode=g++","--target=aarch64-linux-android26",
                    "--sysroot="+prebuilt.resolve("sysroot"),"-resource-dir="+prebuilt.resolve("lib/clang/21"),
                    "-std=gnu++17","-fPIC","-fvisibility=hidden","-fno-exceptions","-frtti",
                    "-fno-fast-math","-ffp-contract=off","-ffunction-sections","-fdata-sections",
                    "-mllvm","-irobf-cse","-mllvm","-irobf-cse-hardened","-mllvm","-irobf-cert-bind",
                    "-mllvm","-irobf-cert-file="+certificate,"-mllvm","-irobf-cse-phi-edges","-mllvm","-switch-to-lookup=false"));
                if(segmented)command.addAll(List.of("-mllvm","-irobf-segmented-data","-mllvm","-irobf-segmented-output="+output));
                command.addAll(List.of(optimization,"-S","-emit-llvm",source.toString(),"-o",ir.toString()));
                run(command);
                assertSelectedStringPaths(Files.readString(ir),protection.symbol,utf16?1304:1336);
            }
        }
    }
    private static void assertSelectedStringPaths(String ir,String symbol,int jniOffset) {
        var function=Pattern.compile("(?ms)^define [^\\n]*@"+Pattern.quote(symbol)+"\\([^\\n]*\\{(.*?)^}").matcher(ir);
        assertTrue(function.find(),"missing string dispatcher");String body=function.group(1);
        var labels=Pattern.compile("(?m)^([\\w.$-]+):[^\\n]*\\n").matcher(body).results().toList();
        assertFalse(labels.isEmpty(),"missing dispatch blocks");
        Map<String,String> blocks=new LinkedHashMap<>();blocks.put("entry",body.substring(0,labels.getFirst().start()));
        for(int i=0;i<labels.size();i++)blocks.put(labels.get(i).group(1),body.substring(labels.get(i).end(),i+1<labels.size()?labels.get(i+1).start():body.length()));
        Map<Integer,String> cases=new TreeMap<>();
        Pattern.compile("i32 ([0-9]+), label %([\\w.$-]+)").matcher(blocks.get("entry")).results()
            .forEach(match->cases.put(Integer.parseInt(match.group(1)),match.group(2)));
        assertEquals(Set.of(0,1,2,3),cases.keySet(),"direct switch required; lookup table is unsafe here");
        Pattern decoder=Pattern.compile("call (?:fastcc )?void @ndkp_decrypt_string_(?:hardened|[0-9a-f]+)\\(ptr @[^,\\n]*ndkp_string_([0-9]+),");
        assertFalse(decoder.matcher(blocks.get("entry")).find(),"eager decode before dispatch");
        assertEquals(1,Pattern.compile("getelementptr[^\\n]* i64 "+jniOffset+"\\b").matcher(body).results().count());
        assertEquals(0,Pattern.compile("getelementptr[^\\n]* i64 "+(jniOffset==1304?1336:1304)+"\\b").matcher(body).results().count());
        for(var selected:cases.entrySet()) {
            List<Integer> decoded=new ArrayList<>();Set<String> visited=new HashSet<>();String block=selected.getValue();
            while(true) {
                assertTrue(visited.add(block),"cycle in selected path");assertTrue(blocks.containsKey(block),"unknown CFG successor");
                String text=blocks.get(block);
                decoder.matcher(text).results().forEach(match->decoded.add(Integer.parseInt(match.group(1))));
                var successors=Pattern.compile("label %([\\w.$-]+)").matcher(text).results().map(match->match.group(1)).distinct().toList();
                if(successors.isEmpty()) {assertTrue(text.contains("ret ptr"),"selected path must return");break;}
                assertEquals(1,successors.size(),"expected one path from case to shared JNI tail");block=successors.getFirst();
            }
            assertEquals(List.of(selected.getKey()),decoded,"each selected path must decode only its own record once");
        }
    }
    private String run(List<String> command) throws Exception {
        Process process=new ProcessBuilder(command).redirectErrorStream(true).start();
        String output=new String(process.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);
        assertEquals(0,process.waitFor(),output);
        return output.replace("\r\n","\n");
    }
}
