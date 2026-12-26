package autosp.java.agent;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * autosp's Java agent: E2 for RED (Task 304, D-303) and SQL capture for Gate 2 (Task 305, D-304).
 *
 * <p>Every Java run starts it, idle (runners.py's {@code -javaagent}). Idle, it registers nothing,
 * so classes load untouched. Two things wake it:
 * <ul>
 *   <li>RED's traced run sets {@code AUTOSP_TRACE_FILE}, {@code AUTOSP_TRACE_LINES} and
 *       {@code AUTOSP_TRACE_MARKER} (and {@code JAVA_TOOL_OPTIONS}, which loads this jar a second
 *       time: the second call changes nothing). The line probe goes on at start.
 *   <li>Gate 2's oracle calls {@link #captureSql()} in its own run; SQL capture goes on then, for
 *       classes loaded after that (each variant loads the app and its driver in a fresh loader).
 * </ul>
 *
 * <p>The probes use ASM, loaded by a class loader of their own over autosp's ASM jar and the
 * probes' classes, with the platform loader as parent: autosp's ASM never meets a copy the app
 * brings (D-303 asked for ASM renamed; this keeps them apart with no relocation tool). The probed
 * code calls {@link Recorder}, which is on the JVM's class path with this class.
 *
 * <p>Anything wrong in the set-up leaves that probe off: no E2 line ("unknown"), or no SQL
 * captured (Gate 2 skips: never a pass).
 */
public final class Agent {
    static final Path HOME = Paths.get("/opt/autosp/java");
    private static final Pattern FILE = Pattern.compile(
            "src/main/java/((?:[A-Za-z_$][A-Za-z0-9_$]*/)*)([A-Za-z_$][A-Za-z0-9_$]*\\.java)");
    private static final Pattern LINES = Pattern.compile("[1-9][0-9]{0,6}(?:,[1-9][0-9]{0,6}){0,63}");
    private static final Pattern MARKER = Pattern.compile("AUTOSPTRACE[0-9a-f]{16}");
    private static volatile Instrumentation inst;
    private static URLClassLoader probes;
    private static boolean sql;

    private Agent() {}

    public static synchronized void premain(String args, Instrumentation instrumentation) {
        if (inst != null) {
            return;  // loaded twice (the command line and JAVA_TOOL_OPTIONS)
        }
        inst = instrumentation;
        String file = System.getenv("AUTOSP_TRACE_FILE");
        String lines = System.getenv("AUTOSP_TRACE_LINES");
        String marker = System.getenv("AUTOSP_TRACE_MARKER");
        if (file == null || lines == null || marker == null || !MARKER.matcher(marker).matches()
                || !LINES.matcher(lines).matches()) {
            return;  // not a traced run
        }
        Matcher m = FILE.matcher(file);
        if (!m.matches()) {
            Recorder.start(marker, false);  // a file outside src/main/java: "unknown"
            return;
        }
        Set<Integer> wanted = new TreeSet<>();
        for (String n : lines.split(",")) {
            wanted.add(Integer.parseInt(n));
        }
        try {
            ClassFileTransformer probe = (ClassFileTransformer) probeLoader()
                    .loadClass("autosp.java.agent.probe.Probe")
                    .getConstructor(String.class, String.class, Set.class, Set.class, Set.class)
                    .newInstance(m.group(1), m.group(2), wanted, Recorder.SEEN, Recorder.LOADED);
            Recorder.start(marker, true);
            instrumentation.addTransformer(probe);
        } catch (ReflectiveOperationException | java.io.IOException | RuntimeException e) {
            Recorder.start(marker, false);
        }
    }

    /**
     * Gate 2: turns SQL capture on for classes loaded from now on. False if the agent isn't
     * loaded or the probe can't start; the oracle then skips every variant.
     */
    public static synchronized boolean captureSql() {
        if (sql) {
            return true;
        }
        Instrumentation i = inst;
        if (i == null) {
            return false;
        }
        try {
            ClassFileTransformer probe = (ClassFileTransformer) probeLoader()
                    .loadClass("autosp.java.agent.probe.Sql")
                    .getConstructor(Set.class)
                    .newInstance(Recorder.INSTRUMENTED);
            i.addTransformer(probe);
            sql = true;
            return true;
        } catch (ReflectiveOperationException | java.io.IOException | RuntimeException e) {
            return false;
        }
    }

    private static synchronized URLClassLoader probeLoader() throws java.io.IOException {
        if (probes == null) {
            URL[] path = {
                HOME.resolve("asm").resolve("asm-9.11.1.jar").toUri().toURL(),
                HOME.resolve("agent-probe-classes").toUri().toURL(),
            };
            probes = new URLClassLoader(path, ClassLoader.getPlatformClassLoader());  // lives until exit
        }
        return probes;
    }
}
