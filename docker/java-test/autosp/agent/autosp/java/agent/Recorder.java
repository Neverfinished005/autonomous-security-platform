package autosp.java.agent;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Task 304: what the probed code reports, and the one line autosp reads at the end:
 * {@code <marker> executed=1} (a targeted line started), {@code executed=0} (the target's class
 * was probed at that line, and it never started) or {@code executed=unknown} (no class of that
 * file was loaded, or the line has no entry in its line table: a continuation line, a comment).
 *
 * <p>The launcher calls {@link #report()} just before it halts the JVM; the halt skips shutdown
 * hooks, so a run that ends any other way (System.exit, a crash) prints nothing: "unknown".
 *
 * <p>Limit (as Node's tracer, D-301): the test shares this JVM, so it could call these methods or
 * print a marker line itself. The marker is a nonce in this run's environment only.
 */
public final class Recorder {
    static final Set<Integer> SEEN = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final Set<String> LOADED = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final AtomicBoolean HIT = new AtomicBoolean();
    private static final AtomicBoolean DONE = new AtomicBoolean();
    private static volatile String marker;
    private static volatile boolean on;

    private Recorder() {}

    static void start(String nonce, boolean probing) {
        marker = nonce;
        on = probing;
    }

    /** Called by the probe at the first instruction of a targeted line. */
    public static void line(int n) {
        HIT.set(true);
    }

    /** The one result line, on the real stderr, once. */
    public static void report() {
        String m = marker;
        if (m == null || !DONE.compareAndSet(false, true)) {
            return;
        }
        String result = !on ? "unknown" : HIT.get() ? "1" : SEEN.isEmpty() ? "unknown" : "0";
        PrintStream err = new PrintStream(new FileOutputStream(FileDescriptor.err), true, StandardCharsets.UTF_8);
        err.print("\n" + m + " executed=" + result + "\n");
        err.flush();
    }
}
