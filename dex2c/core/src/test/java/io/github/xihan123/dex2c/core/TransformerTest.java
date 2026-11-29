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
import static org.junit.jupiter.api.Assertions.*;

class TransformerTest {
    @TempDir Path temp;
    @Test void primitiveInstructionsDoNotCreateJniExceptionEdges() {
        var method=new MethodNode(Opcodes.ACC_STATIC,"sum","()I",null,null);
        method.visitInsn(Opcodes.ICONST_2);method.visitInsn(Opcodes.ICONST_3);
        method.visitInsn(Opcodes.IADD);method.visitInsn(Opcodes.IRETURN);method.visitMaxs(2,0);
        String cpp=new CppEmitter(new MethodKey("sample/Primitive","sum","()I"),method,
                new HashSet<>(),new HashSet<>()).emit();
        assertEquals(1,cpp.lines().filter(line->line.contains("ExceptionCheck()")).count());
        assertFalse(cpp.contains("goto E"));
    }
    @Test void referenceAllocationAndIntegerDivisionRetainExceptionEdges() {
        var ref=new MethodNode(Opcodes.ACC_STATIC,"copy","(Ljava/lang/Object;)Ljava/lang/Object;",null,null);
        ref.visitVarInsn(Opcodes.ALOAD,0);ref.visitInsn(Opcodes.ARETURN);ref.visitMaxs(1,1);
        String cpp=new CppEmitter(new MethodKey("sample/Reference","copy",ref.desc),ref,
                new HashSet<>(),new HashSet<>()).emit();
        assertTrue(cpp.contains("goto E0;"),"NewLocalRef OOM must still propagate");
        var divide=new MethodNode(Opcodes.ACC_STATIC,"divide","(II)I",null,null);
        Label start=new Label(),end=new Label(),handler=new Label();
        divide.visitTryCatchBlock(start,end,handler,"java/lang/ArithmeticException");
        divide.visitLabel(start);divide.visitVarInsn(Opcodes.ILOAD,0);divide.visitVarInsn(Opcodes.ILOAD,1);
        divide.visitInsn(Opcodes.IDIV);divide.visitLabel(end);divide.visitInsn(Opcodes.IRETURN);
        divide.visitLabel(handler);divide.visitVarInsn(Opcodes.ASTORE,2);
        divide.visitInsn(Opcodes.ICONST_M1);divide.visitInsn(Opcodes.IRETURN);divide.visitMaxs(2,3);
        cpp=new CppEmitter(new MethodKey("sample/Division","divide",divide.desc),divide,
                new HashSet<>(),new HashSet<>()).emit();
        assertTrue(cpp.contains("goto E3;"));
        assertTrue(cpp.contains("d2c_catch(f, \"java/lang/ArithmeticException\""));
    }
    Path compileFixture() throws Exception {
        return compileFixture("/fixtures/Run.java");
    }
    Path compileFixture(String resource) throws Exception {
        Path source=temp.resolve("Run.java");
        try(InputStream input=getClass().getResourceAsStream(resource)){Files.copy(Objects.requireNonNull(input),source);}
        Path classes=Files.createDirectories(temp.resolve("classes"));
        assertEquals(0,ToolProvider.getSystemJavaCompiler().run(null,null,null,"-g","-classpath",System.getProperty("java.class.path"),"-d",classes.toString(),source.toString()));
        return classes;
    }
    @Test void selectsCallbacksAndRemovesOriginalBodies() throws Exception {
        var result=new Transformer().transform(List.of(compileFixture()),temp.resolve("generated"),"dex2c_test");
        assertTrue(result.methods().stream().anyMatch(m->m.name().startsWith("lambda$")));
        assertTrue(result.methods().stream().anyMatch(m->m.owner().equals("sample/MethodOnly")&&m.name().equals("selected")));
        assertTrue(result.methods().stream().anyMatch(m->m.owner().equals("sample/MethodOnly")&&m.name().startsWith("lambda$")));
        assertFalse(result.methods().stream().anyMatch(m->m.name().equals("untouched")));
        assertTrue(result.methods().stream().anyMatch(m->m.owner().equals("sample/Logic$1")&&m.name().equals("run")));
        assertFalse(result.methods().stream().anyMatch(m->m.name().startsWith("<")));
        String report=Files.readString(result.report());assertTrue(report.contains("constructor or class initializer"));
        try(JarFile jar=new JarFile(result.classes().toFile())) {
            byte[] bytes=jar.getInputStream(jar.getJarEntry("sample/Logic.class")).readAllBytes();
            new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override public MethodVisitor visitMethod(int access,String name,String desc,String signature,String[] exceptions) {
                    if(name.equals("work"))return new MethodVisitor(Opcodes.ASM9){
                        @Override public void visitFieldInsn(int opcode,String owner,String name,String desc){fail("original field access remains in DEX bridge");}
                    };
                    return null;
                }
            },0);
        }
        assertTrue(Files.readString(result.nativeSource()).contains("d2c_catch"));
        assertTrue(Files.readString(result.rules()).contains("sample.Parent"));
    }
    @Test void nativeAndJvmSemanticsMatchWithCheckJni() throws Exception {
        nativeAndJvmSemanticsMatch("/fixtures/Run.java", "-O0");
    }
    @Test void primitiveSegmentsMatchJvmWithCheckJni() throws Exception {
        nativeAndJvmSemanticsMatch("/fixtures/primitive/Run.java", "-O1");
    }
    @Test void primitiveFixtureReusesReferenceAndCategoryTwoLocalSlots() throws Exception {
        Path classes=compileFixture("/fixtures/primitive/Run.java");
        var node=new ClassNode();
        new ClassReader(Files.readAllBytes(classes.resolve("sample/PrimitiveLogic.class"))).accept(node,0);
        var method=node.methods.stream().filter(m->m.name.equals("reuse")).findFirst().orElseThrow();
        var slots=new HashMap<Integer,Set<String>>();
        for(var local:method.localVariables)if(local.name.equals("value"))
            slots.computeIfAbsent(local.index,ignored->new HashSet<>()).add(local.desc);
        assertTrue(slots.values().stream().anyMatch(types->types.containsAll(Set.of("Ljava/lang/Object;","I","J"))),
                "the semantic fixture must reuse the same JVM local for reference, int and long values");
        assertTrue(Arrays.stream(method.instructions.toArray()).anyMatch(i->i.getOpcode()==Opcodes.DUP2),
                "the fixture must also exercise a primitive category-2 stack copy");
    }
    private void nativeAndJvmSemanticsMatch(String resource,String optimization) throws Exception {
        String compiler=System.getProperty("dex2c.hostCompiler","");
        Assumptions.assumeFalse(compiler.isBlank(),"set -Pdex2c.hostCompiler=<clang++> to run JNI differential tests");
        Path classes=compileFixture(resource);
        var result=new Transformer().transform(List.of(classes),temp.resolve("generated"),"dex2c_test");
        boolean windows=System.getProperty("os.name").startsWith("Windows");
        Path jdk=Path.of(System.getProperty("java.home"));
        Path library=temp.resolve(windows?"dex2c_test.dll":"libdex2c_test.so");
        run(List.of(compiler,"--driver-mode=g++","-std=gnu++17",optimization,"-shared","-fno-exceptions","-fno-fast-math","-ffp-contract=off",
                "-I"+jdk.resolve("include"),"-I"+jdk.resolve("include").resolve(windows?"win32":"linux"),
                result.nativeSource().toString(),result.registration().toString(),result.nativeSource().resolveSibling("dex2c_runtime.cpp").toString(),"-o",library.toString()));
        String java=jdk.resolve("bin").resolve(windows?"java.exe":"java").toString();
        String original=run(List.of(java,"-Xcheck:jni","-cp",classes+File.pathSeparator+System.getProperty("java.class.path"),"sample.Run"));
        String converted=run(List.of(java,"-Xcheck:jni","-Djava.library.path="+temp,"-cp",result.classes()+File.pathSeparator+System.getProperty("java.class.path"),"sample.Run"));
        assertEquals(original,converted,"JNI diagnostics or semantic differences");
        if(resource.equals("/fixtures/Run.java")) {
            Path probe=temp.resolve("RegistrationProbe.java");
            Files.writeString(probe,"""
                    import java.lang.reflect.*;
                    public class RegistrationProbe {
                        public static void main(String[] args) throws Exception {
                            Class<?> runtime=Class.forName(args[0]);
                            Method ensure=runtime.getMethod(args[1],Class.class,String.class,String.class);
                            for(int i=0;i<2;i++) {
                                try { ensure.invoke(null,RegistrationProbe.class,"dex2c_test",null); throw new AssertionError("registration failure was cached as success"); }
                                catch(InvocationTargetException e) {
                                    if(!(e.getCause() instanceof UnsatisfiedLinkError) || !e.getCause().getMessage().contains("class missing")) throw e;
                                }
                            }
                            Class.forName("sample.Run").getMethod("main",String[].class).invoke(null,(Object)new String[0]);
                            try { ensure.invoke(null,Class.forName("sample.CompactLogic"),"conflict",null); throw new AssertionError("library conflict accepted"); }
                            catch(InvocationTargetException e) { if(!(e.getCause() instanceof LinkageError)) throw e; }
                        }
                    }
                    """);
            assertEquals(0,ToolProvider.getSystemJavaCompiler().run(null,null,null,"-d",temp.toString(),probe.toString()));
            RuntimeLayout runtime=new RuntimeLayout("dex2c_test","sample/Logic");
            assertEquals(original,run(List.of(java,"-Xcheck:jni","-Djava.library.path="+temp,"-cp",temp+File.pathSeparator+result.classes()+File.pathSeparator+System.getProperty("java.class.path"),
                    "RegistrationProbe",runtime.owner.replace('/','.'),runtime.name("ensureRegistered"))));
        }
    }
    @Test void artifactNamesAndNumericResolversAreCompleteAndDeterministic() throws Exception {
        Path input=compileFixture();
        var result=new Transformer().transform(List.of(input),temp.resolve("one"),"module");
        var repeated=new Transformer().transform(List.of(input),temp.resolve("two"),"module");
        assertArrayEquals(Files.readAllBytes(result.classes()),Files.readAllBytes(repeated.classes()));
        try(JarFile jar=new JarFile(result.classes().toFile())) {
            assertNull(jar.getJarEntry(RuntimeLayout.TEMPLATE+".class"));
            ClassNode compact=new ClassNode();new ClassReader(jar.getInputStream(jar.getJarEntry("sample/CompactLogic.class"))).accept(compact,0);
            assertEquals(9,compact.methods.size(),"four wrappers and native bridges plus the original constructor");
            assertNull(Selector.find(compact,RuntimeLayout.resolver(compact.name),"(I)Ljava/lang/Class;"));
            int resolvers=0;
            for(var entry:jar.stream().toList()) {
                ClassNode node=new ClassNode();new ClassReader(jar.getInputStream(entry)).accept(node,0);
                for(MethodNode method:node.methods) {
                    assertFalse(method.name.contains("__dex2c"));
                    if(method.invisibleAnnotations!=null)assertFalse(method.invisibleAnnotations.stream().anyMatch(a->a.desc.equals(Selector.ANNOTATION)));
                    if(!method.name.equals(RuntimeLayout.resolver(node.name)))continue;
                    resolvers++;
                    assertEquals("(I)Ljava/lang/Class;",method.desc);
                    assertTrue(Arrays.stream(method.instructions.toArray()).anyMatch(i->i instanceof LookupSwitchInsnNode));
                    assertFalse(Arrays.stream(method.instructions.toArray()).anyMatch(i->i instanceof LdcInsnNode l&&l.cst instanceof String));
                }
            }
            assertTrue(resolvers>1);
        }
        String nativeSource=Files.readString(result.registration());
        assertTrue(nativeSource.contains("JNI_OnLoad"));
        String types=Files.readString(result.registration().resolveSibling("dex2c_runtime.cpp"));
        assertTrue(types.contains("sample/Aa")&&types.contains("sample/BB"));
        assertFalse(nativeSource.contains("Java_io_github")||nativeSource.contains("__dex2c"));
    }
    @Test void onlyBootstrapTypesAreRemovedFromRelocationResolvers() throws Exception {
        Path source=temp.resolve("Types.java"),input=Files.createDirectory(temp.resolve("types"));
        Files.writeString(source,"""
                package sample;
                import io.github.xihan123.dex2c.annotation.dex2c;
                @dex2c class Types {
                    static Class<?> platform() { return String.class; }
                    static Class<?> desugared() { return java.time.LocalDate.class; }
                    private static class Hidden {}
                    static Class<?> privateType() { return Hidden.class; }
                }
                """);
        assertEquals(0,ToolProvider.getSystemJavaCompiler().run(null,null,null,"-classpath",System.getProperty("java.class.path"),"-d",input.toString(),source.toString()));
        var result=new Transformer().transform(List.of(input),temp.resolve("types-out"),"types");
        try(JarFile jar=new JarFile(result.classes().toFile())) {
            ClassNode owner=new ClassNode();new ClassReader(jar.getInputStream(jar.getJarEntry("sample/Types.class"))).accept(owner,0);
            MethodNode resolver=Selector.find(owner,RuntimeLayout.resolver(owner.name),"(I)Ljava/lang/Class;");
            Set<String> literals=new TreeSet<>();
            for(var instruction:resolver.instructions)if(instruction instanceof LdcInsnNode ldc&&ldc.cst instanceof Type type)literals.add(type.getInternalName());
            assertEquals(Set.of("java/time/LocalDate","sample/Types$Hidden"),literals);
        }
    }
    @Test void explicitNativeAndConflictingClassInputsFail() throws Exception {
        ClassWriter writer=new ClassWriter(0);writer.visit(Opcodes.V17,Opcodes.ACC_PUBLIC,"Bad",null,"java/lang/Object",null);
        var method=writer.visitMethod(Opcodes.ACC_PUBLIC|Opcodes.ACC_NATIVE,"bad","()V",null,null);
        method.visitAnnotation(Selector.ANNOTATION,false).visitEnd();method.visitEnd();writer.visitEnd();
        Path input=Files.createDirectory(temp.resolve("input"));Files.write(input.resolve("Bad.class"),writer.toByteArray());
        var error=assertThrows(IllegalArgumentException.class,()->new Transformer().transform(List.of(input),temp.resolve("out"),"dex2c_test"));
        assertTrue(error.getMessage().contains("existing native method"));
    }
    private String run(List<String> arguments) throws Exception {
        Process process=new ProcessBuilder(arguments).redirectErrorStream(true).start();
        String output=new String(process.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8);
        assertEquals(0,process.waitFor(),String.join(" ",arguments)+"\n"+output);
        return output.replace("\r\n","\n");
    }
}
