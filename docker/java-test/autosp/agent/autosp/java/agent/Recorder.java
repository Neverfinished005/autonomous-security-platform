package autosp.java.agent;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * What the probed code reports. Its methods never throw: a probe's call can't change what the
 * code under test does.
 *
 * <p>E2 (Task 304): the one line autosp reads at the end, {@code <marker> executed=1} (a targeted
 * line started), {@code executed=0} (the target's class was probed at that line, and it never
 * started) or {@code executed=unknown} (no class of that file was loaded, or the line has no
 * entry in its line table). The launcher calls {@link #report()} just before it halts the JVM;
 * the halt skips shutdown hooks, so a run that ends any other way prints nothing: "unknown".
 *
 * <p>SQL (Task 305, D-304): statements, bound values and statement errors, from the outermost
 * JDBC call on each thread only (a pool's proxy and its driver count once: tasks/301 S4), and the
 * escaping helpers called outside the driver. Read and cleared by Gate 2's oracle.
 *
 * <p>Limit (as Node's tracer and oracle, D-301): the test shares this JVM, so it could call these
 * methods itself. The E2 marker is a nonce in this run's environment only.
 */
public final class Recorder {
    static final Set<Integer> SEEN = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final Set<String> LOADED = Collections.newSetFromMap(new ConcurrentHashMap<>());
    static final Set<String> INSTRUMENTED = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final AtomicBoolean HIT = new AtomicBoolean();
    private static final AtomicBoolean DONE = new AtomicBoolean();
    private static final StackWalker WALKER = StackWalker.getInstance();
    private static final List<String[]> STATEMENTS = Collections.synchronizedList(new ArrayList<>());
    private static final List<String> VALUES = Collections.synchronizedList(new ArrayList<>());
    private static final List<String> ERRORS = Collections.synchronizedList(new ArrayList<>());
    private static final Set<String> CLIENT_SIDE = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final int MAX_RECORDS = 10_000;
    private static volatile String marker;
    private static volatile boolean on;

    private Recorder() {}

    static void start(String nonce, boolean probing) {
        marker = nonce;
        on = probing;
    }

    // ---------- E2 ----------

    /** Called by the line probe at the first instruction of a targeted line. */
    public static void line(int n) {
        HIT.set(true);
    }

    /** The one E2 result line, on the real stderr, once; nothing outside a traced run. */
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

    // ---------- SQL: called by the SQL probe ----------

    /** True when a JDBC method this agent probed is already running below the caller's caller. */
    private static boolean nested() {
        try {
            // the stream starts here: skip this method, its caller (a Recorder method) and the
            // probed method itself
            return WALKER.walk(s -> s.skip(3)
                    .anyMatch(f -> INSTRUMENTED.contains(f.getClassName() + "#" + f.getMethodName())));
        } catch (RuntimeException e) {
            return true;  // can't tell: record nothing rather than a duplicate
        }
    }

    public static void sql(String text, String owner, String method) {
        if (text != null && STATEMENTS.size() < MAX_RECORDS && !nested()) {
            STATEMENTS.add(new String[] {owner + "#" + method, text});
        }
    }

    public static void bind(Object value, String owner, String method) {
        if (VALUES.size() < MAX_RECORDS && !nested()) {
            try {
                VALUES.add(String.valueOf(value));
            } catch (RuntimeException e) {
                VALUES.add("?");  // a value whose toString throws
            }
        }
    }

    /**
     * A throwable leaving a JDBC method. Recorded when it is an SQLException that isn't a
     * connection problem (SQLState class 08), from the outermost call.
     */
    public static void error(Throwable t, String owner, String method) {
        if (!(t instanceof SQLException) || ERRORS.size() >= MAX_RECORDS || nested()) {
            return;
        }
        String state = ((SQLException) t).getSQLState();
        if (state != null && state.startsWith("08")) {
            return;
        }
        ERRORS.add(t.getClass().getName() + (state == null ? "" : " " + state));
    }

    /**
     * An escaping helper; counts only when the app calls it. Not when its own library does (pgjdbc
     * escapes literals itself while it opens a connection, and PgConnection.escapeLiteral calls
     * Utils.escapeLiteral), nor inside a JDBC method.
     */
    public static void escaped(String helper) {
        try {
            String[] parts = helper.split("\\.");
            String library = parts.length > 2 ? parts[0] + "." + parts[1] + "." : helper;
            boolean inDriver = WALKER.walk(s -> s.skip(2)  // this method and the escaper
                    .findFirst().map(f -> f.getClassName().startsWith(library)).orElse(true))
                    || WALKER.walk(s -> s.skip(2)
                    .anyMatch(f -> INSTRUMENTED.contains(f.getClassName() + "#" + f.getMethodName())));
            if (!inDriver) {
                CLIENT_SIDE.add(helper);
            }
        } catch (RuntimeException e) {
            CLIENT_SIDE.add(helper);  // can't tell: the rule must not judge
        }
    }

    // ---------- SQL: read by Gate 2's oracle ----------

    /** Clears the statements, values and errors; client-side escaping, once seen, stays. */
    public static void clear() {
        STATEMENTS.clear();
        VALUES.clear();
        ERRORS.clear();
    }

    /** Each statement as {"class#method", "sql text"}, in order. */
    public static List<String[]> statements() {
        synchronized (STATEMENTS) {
            return new ArrayList<>(STATEMENTS);
        }
    }

    public static List<String> values() {
        synchronized (VALUES) {
            return new ArrayList<>(VALUES);
        }
    }

    public static List<String> errors() {
        synchronized (ERRORS) {
            return new ArrayList<>(ERRORS);
        }
    }

    public static Set<String> clientSide() {
        return new TreeSet<>(CLIENT_SIDE);
    }
}
