package autosp.java.agent.probe;

import java.io.InputStream;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * Task 305 (D-304, tasks/301 S4): the agent's second job, SQL capture for Gate 2's
 * sqli-queryshape-java-v1. Off until the oracle turns it on; then every class loaded after that
 * which implements {@code java.sql.Connection}, {@code Statement}, {@code PreparedStatement} or
 * {@code CallableStatement} (supertypes read as class-file resources: no class loading here) has
 * its JDBC methods probed:
 * <ul>
 *   <li>{@code prepareStatement}, {@code prepareCall}, {@code nativeSQL}, and {@code execute*} /
 *       {@code addBatch} with a String first: the SQL text, at entry;
 *   <li>{@code set*(int, value)}: the bound value, to know the marker arrived;
 *   <li>every one of those, and the no-argument {@code execute*}: a throwable leaving it is
 *       reported, then rethrown unchanged.
 * </ul>
 * Known escaping helpers report that values went into the SQL text on the client (INTERPOLATED).
 * The Recorder keeps only the outermost JDBC call per thread (a pool and its driver count once).
 *
 * <p>The handler added around a method has one full stack map frame: {@code this} and the
 * parameters, the Throwable on the stack. That holds for code that never stores a value of
 * another type in a parameter's slot, which javac never does; a class that fails to rewrite
 * runs unprobed, and an unobserved statement can only make Gate 2 fail or skip, never pass.
 */
public final class Sql implements ClassFileTransformer {
    static final String RECORDER = "autosp/java/agent/Recorder";
    static final int CONNECTION = 1;
    static final int STATEMENT = 2;
    static final int PREPARED = 4;
    /** Connector/J 26.10's own quoting (ConnectionWrapper and pooled ones call ConnectionImpl's). */
    private static final Set<String> ENQUOTE = Set.of("enquoteLiteral", "enquoteIdentifier", "enquoteNCharLiteral");
    // Escaping helpers whose use means the SQL text holds values (class -> methods): pgjdbc's
    // public API and its internal Utils, Connector/J's enquote*, OWASP ESAPI's encoder (names
    // checked in pgjdbc 42.7.15 and Connector/J 26.10.0). The JDK's default Statement.enquoteLiteral
    // is not seen (java/ is never changed): its doubled quotes fail the rule, as quote-doubling does.
    // Called inside a JDBC method (the driver itself) they don't count: the Recorder's outermost check.
    static final Map<String, Set<String>> ESCAPERS = Map.of(
            "org/postgresql/core/Utils", Set.of("escapeLiteral", "escapeIdentifier"),
            "org/postgresql/jdbc/PgConnection", Set.of("escapeLiteral", "escapeIdentifier", "escapeString"),
            "com/mysql/cj/jdbc/ConnectionImpl", ENQUOTE,
            "com/mysql/cj/jdbc/StatementImpl", ENQUOTE,
            "org/owasp/esapi/reference/DefaultEncoder", Set.of("encodeForSQL"));

    private final Map<String, Integer> kinds = new ConcurrentHashMap<>();
    private final Set<String> instrumented;

    /** {@code instrumented} is the Recorder's set of "class#method" names it treats as JDBC. */
    public Sql(Set<String> instrumented) {
        this.instrumented = instrumented;
    }

    @Override
    public byte[] transform(ClassLoader loader, String name, Class<?> redefined, ProtectionDomain pd,
            byte[] bytes) {
        if (name == null || bytes == null || name.startsWith("java/") || name.startsWith("javax/")
                || name.startsWith("jdk/") || name.startsWith("sun/") || name.startsWith("com/sun/")
                || name.startsWith("autosp/") || name.startsWith("org/junit/")
                || name.startsWith("org/opentest4j/") || name.startsWith("org/objectweb/asm/")) {
            return null;
        }
        try {
            Set<String> escapers = ESCAPERS.get(name);
            ClassReader cr = new ClassReader(bytes);
            int kind = (cr.getAccess() & Opcodes.ACC_INTERFACE) != 0 ? 0 : walk(loader, cr, new ArrayList<>());
            if (kind == 0 && escapers == null) {
                return null;
            }
            ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
            Methods methods = new Methods(cw, name, kind, escapers == null ? Set.of() : escapers);
            cr.accept(methods, 0);
            byte[] out = cw.toByteArray();
            instrumented.addAll(methods.done);
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    private int walk(ClassLoader loader, ClassReader cr, List<String> seen) {
        int k = 0;
        for (String i : cr.getInterfaces()) {
            k |= type(loader, i, seen);
        }
        if (cr.getSuperName() != null) {
            k |= type(loader, cr.getSuperName(), seen);
        }
        return k;
    }

    private int type(ClassLoader loader, String name, List<String> seen) {
        switch (name) {
            case "java/sql/Connection":
                return CONNECTION;
            case "java/sql/Statement":
                return STATEMENT;
            case "java/sql/PreparedStatement":
            case "java/sql/CallableStatement":
                return STATEMENT | PREPARED;
            default:
                break;
        }
        if (name.startsWith("java/") || name.startsWith("javax/") || seen.contains(name) || seen.size() > 64) {
            return 0;
        }
        seen.add(name);
        Integer cached = kinds.get(name);
        if (cached != null) {
            return cached;
        }
        ClassLoader l = loader != null ? loader : ClassLoader.getSystemClassLoader();
        int k = 0;
        try (InputStream in = l.getResourceAsStream(name + ".class")) {
            if (in != null) {
                k = walk(loader, new ClassReader(in.readAllBytes()), seen);
            }
        } catch (Exception e) {
            k = 0;
        }
        kinds.put(name, k);
        return k;
    }

    /** What a method is to the probe: 1 SQL text, 2 bound value, 3 execute only, 4 escaper, 0 none. */
    static int role(int kind, String m, String desc, Set<String> escapers) {
        if (escapers.contains(m)) {
            return 4;
        }
        boolean text = desc.startsWith("(Ljava/lang/String;");
        if ((kind & CONNECTION) != 0 && text
                && (m.equals("prepareStatement") || m.equals("prepareCall") || m.equals("nativeSQL"))) {
            return 1;
        }
        boolean exec = m.equals("execute") || m.equals("executeQuery") || m.equals("executeUpdate")
                || m.equals("executeLargeUpdate");
        if ((kind & STATEMENT) != 0 && text && (exec || m.equals("addBatch"))) {
            return 1;
        }
        if ((kind & STATEMENT) != 0 && desc.startsWith("()")
                && (exec || m.equals("executeBatch") || m.equals("executeLargeBatch"))) {
            return 3;
        }
        if ((kind & PREPARED) != 0 && m.startsWith("set") && m.length() > 3 && desc.startsWith("(I")
                && Type.getArgumentTypes(desc).length >= 2) {
            return 2;
        }
        return 0;
    }

    static final class Methods extends ClassVisitor {
        final String owner;
        final int kind;
        final Set<String> escapers;
        final List<String> done = new ArrayList<>();

        Methods(ClassVisitor cv, String owner, int kind, Set<String> escapers) {
            super(Opcodes.ASM9, cv);
            this.owner = owner;
            this.kind = kind;
            this.escapers = escapers;
        }

        @Override
        public MethodVisitor visitMethod(int access, String m, String desc, String sig, String[] ex) {
            MethodVisitor mv = super.visitMethod(access, m, desc, sig, ex);
            if ((access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_BRIDGE
                    | Opcodes.ACC_SYNTHETIC)) != 0 || m.startsWith("<")) {
                return mv;
            }
            int role = role(kind, m, desc, escapers);
            if (role == 0) {
                return mv;
            }
            boolean isStatic = (access & Opcodes.ACC_STATIC) != 0;
            if (role != 4 && isStatic) {
                return mv;
            }
            String dotted = owner.replace('/', '.');
            if (role != 4) {
                done.add(dotted + "#" + m);  // JDBC methods only: an escaper must not hide itself
            }
            return new Probe(mv, owner, dotted, m, desc, role, isStatic);
        }
    }

    /** Entry call (text, value or escaper), and a handler that reports a throwable and rethrows. */
    static final class Probe extends MethodVisitor {
        final String owner;
        final String dotted;
        final String name;
        final String desc;
        final int role;
        final boolean isStatic;
        final Label start = new Label();
        final Label end = new Label();
        final Label handler = new Label();

        Probe(MethodVisitor mv, String owner, String dotted, String name, String desc, int role, boolean isStatic) {
            super(Opcodes.ASM9, mv);
            this.owner = owner;
            this.dotted = dotted;
            this.name = name;
            this.desc = desc;
            this.role = role;
            this.isStatic = isStatic;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            Type[] args = Type.getArgumentTypes(desc);
            if (role == 1) {
                super.visitVarInsn(Opcodes.ALOAD, 1);
                super.visitLdcInsn(dotted);
                super.visitLdcInsn(name);
                super.visitMethodInsn(Opcodes.INVOKESTATIC, RECORDER, "sql",
                        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V", false);
            } else if (role == 2) {
                int slot = isStatic ? 1 : 2;  // after `this` and the int index
                box(args[1], slot);
                super.visitLdcInsn(dotted);
                super.visitLdcInsn(name);
                super.visitMethodInsn(Opcodes.INVOKESTATIC, RECORDER, "bind",
                        "(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/String;)V", false);
            } else if (role == 4) {
                super.visitLdcInsn(dotted + "." + name);
                super.visitMethodInsn(Opcodes.INVOKESTATIC, RECORDER, "escaped", "(Ljava/lang/String;)V", false);
                return;  // no handler: an escaper's own failure is not a statement's
            }
            super.visitLabel(start);  // the handler's range starts after the entry call
        }

        private void box(Type t, int slot) {
            super.visitVarInsn(t.getOpcode(Opcodes.ILOAD), slot);
            String wrapper;
            switch (t.getSort()) {
                case Type.BOOLEAN: wrapper = "java/lang/Boolean"; break;
                case Type.CHAR: wrapper = "java/lang/Character"; break;
                case Type.BYTE: wrapper = "java/lang/Byte"; break;
                case Type.SHORT: wrapper = "java/lang/Short"; break;
                case Type.INT: wrapper = "java/lang/Integer"; break;
                case Type.FLOAT: wrapper = "java/lang/Float"; break;
                case Type.LONG: wrapper = "java/lang/Long"; break;
                case Type.DOUBLE: wrapper = "java/lang/Double"; break;
                default: return;  // already an object
            }
            super.visitMethodInsn(Opcodes.INVOKESTATIC, wrapper, "valueOf",
                    "(" + t.getDescriptor() + ")L" + wrapper + ";", false);
        }

        @Override
        public void visitMaxs(int maxStack, int maxLocals) {
            if (role != 4) {
                super.visitLabel(end);
                // Added last, so it is the last entry of the exception table: the method's own
                // handlers run first and the code behaves as before (a handler added first would
                // catch what the driver catches and converts itself). MethodWriter reads the
                // table when it computes the maximums, after this.
                super.visitTryCatchBlock(start, end, handler, "java/lang/Throwable");
                super.visitLabel(handler);
                List<Object> locals = new ArrayList<>();
                if (!isStatic) {
                    locals.add(owner);
                }
                for (Type t : Type.getArgumentTypes(desc)) {
                    locals.add(frameType(t));
                }
                super.visitFrame(Opcodes.F_FULL, locals.size(), locals.toArray(), 1,
                        new Object[] {"java/lang/Throwable"});
                super.visitInsn(Opcodes.DUP);
                super.visitLdcInsn(dotted);
                super.visitLdcInsn(name);
                super.visitMethodInsn(Opcodes.INVOKESTATIC, RECORDER, "error",
                        "(Ljava/lang/Throwable;Ljava/lang/String;Ljava/lang/String;)V", false);
                super.visitInsn(Opcodes.ATHROW);
            }
            super.visitMaxs(maxStack, maxLocals);
        }

        private static Object frameType(Type t) {
            switch (t.getSort()) {
                case Type.BOOLEAN:
                case Type.CHAR:
                case Type.BYTE:
                case Type.SHORT:
                case Type.INT:
                    return Opcodes.INTEGER;
                case Type.FLOAT:
                    return Opcodes.FLOAT;
                case Type.LONG:
                    return Opcodes.LONG;
                case Type.DOUBLE:
                    return Opcodes.DOUBLE;
                default:
                    return t.getInternalName();
            }
        }
    }
}
