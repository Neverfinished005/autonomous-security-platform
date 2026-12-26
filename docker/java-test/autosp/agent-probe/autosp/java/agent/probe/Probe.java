package autosp.java.agent.probe;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import java.util.Set;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Task 304 (D-303, tasks/301 S3): inserts {@code Recorder.line(n)} at the first instruction of
 * every line-table entry for a targeted line, in the classes compiled from the finding's file:
 * the class's package matches and its SourceFile attribute names that file (nested, anonymous and
 * other top-level classes of the file included; lambdas are methods of the class).
 *
 * <p>Classes of other packages are passed over on their name alone, before any byte is read
 * (S5: reading every class cost 12 s in 40 runs). Loaded by the agent's own loader, with
 * autosp's ASM; the probed code reaches the Recorder through the app's loaders by name only.
 */
public final class Probe implements ClassFileTransformer {
    private static final String RECORDER = "autosp/java/agent/Recorder";

    private final String prefix;
    private final String source;
    private final Set<Integer> lines;
    private final Set<Integer> seen;
    private final Set<String> loaded;

    public Probe(String prefix, String source, Set<Integer> lines, Set<Integer> seen, Set<String> loaded) {
        this.prefix = prefix;
        this.source = source;
        this.lines = lines;
        this.seen = seen;
        this.loaded = loaded;
    }

    @Override
    public byte[] transform(ClassLoader loader, String name, Class<?> redefined, ProtectionDomain pd,
            byte[] bytes) {
        if (name == null || bytes == null || !name.startsWith(prefix)
                || name.indexOf('/', prefix.length()) >= 0) {
            return null;
        }
        try {
            ClassReader cr = new ClassReader(bytes);
            SourceName sn = new SourceName();
            cr.accept(sn, ClassReader.SKIP_CODE | ClassReader.SKIP_FRAMES);
            if (!source.equals(sn.file)) {
                return null;
            }
            ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
            Lines probed = new Lines(cw);
            cr.accept(probed, 0);
            byte[] out = cw.toByteArray();
            loaded.add(name);
            seen.addAll(probed.found);  // only once the class was rewritten whole
            return out;
        } catch (Throwable t) {  // a class the probe can't rewrite runs unprobed: no "0" for it
            return null;
        }
    }

    /** Reads only the SourceFile attribute. */
    static final class SourceName extends ClassVisitor {
        String file;

        SourceName() {
            super(Opcodes.ASM9);
        }

        @Override
        public void visitSource(String s, String debug) {
            file = s;
        }
    }

    final class Lines extends ClassVisitor {
        final Set<Integer> found = new java.util.TreeSet<>();

        Lines(ClassVisitor cv) {
            super(Opcodes.ASM9, cv);
        }

        @Override
        public MethodVisitor visitMethod(int access, String m, String desc, String sig, String[] ex) {
            return new LineProbe(super.visitMethod(access, m, desc, sig, ex), found);
        }
    }

    /**
     * ASM reports a label, its line number, then that label's stack map frame. A probe emitted at
     * the line-number event would land before the frame (S3's VerifyError, trap 10), so it waits
     * for the next instruction, which comes after the frame. The call takes and leaves nothing on
     * the operand stack, so the frames stay valid.
     */
    final class LineProbe extends MethodVisitor {
        private final Set<Integer> found;
        private int pending = -1;

        LineProbe(MethodVisitor mv, Set<Integer> found) {
            super(Opcodes.ASM9, mv);
            this.found = found;
        }

        @Override
        public void visitLineNumber(int line, Label start) {
            super.visitLineNumber(line, start);
            if (lines.contains(line)) {
                pending = line;
            }
        }

        private void flush() {
            if (pending < 0) {
                return;
            }
            int line = pending;
            pending = -1;
            found.add(line);
            super.visitLdcInsn(line);
            super.visitMethodInsn(Opcodes.INVOKESTATIC, RECORDER, "line", "(I)V", false);
        }

        @Override public void visitInsn(int o) { flush(); super.visitInsn(o); }
        @Override public void visitIntInsn(int o, int a) { flush(); super.visitIntInsn(o, a); }
        @Override public void visitVarInsn(int o, int v) { flush(); super.visitVarInsn(o, v); }
        @Override public void visitTypeInsn(int o, String t) { flush(); super.visitTypeInsn(o, t); }
        @Override public void visitFieldInsn(int o, String w, String n, String d) {
            flush();
            super.visitFieldInsn(o, w, n, d);
        }
        @Override public void visitMethodInsn(int o, String w, String n, String d, boolean i) {
            flush();
            super.visitMethodInsn(o, w, n, d, i);
        }
        @Override public void visitInvokeDynamicInsn(String n, String d, Handle h, Object... a) {
            flush();
            super.visitInvokeDynamicInsn(n, d, h, a);
        }
        @Override public void visitJumpInsn(int o, Label l) { flush(); super.visitJumpInsn(o, l); }
        @Override public void visitLdcInsn(Object v) { flush(); super.visitLdcInsn(v); }
        @Override public void visitIincInsn(int v, int i) { flush(); super.visitIincInsn(v, i); }
        @Override public void visitTableSwitchInsn(int a, int b, Label d, Label... l) {
            flush();
            super.visitTableSwitchInsn(a, b, d, l);
        }
        @Override public void visitLookupSwitchInsn(Label d, int[] k, Label[] l) {
            flush();
            super.visitLookupSwitchInsn(d, k, l);
        }
        @Override public void visitMultiANewArrayInsn(String d, int n) {
            flush();
            super.visitMultiANewArrayInsn(d, n);
        }
    }
}
