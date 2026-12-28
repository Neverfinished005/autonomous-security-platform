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
 * Task 304 (D-303): autosp's E2 agent. Loaded with {@code JAVA_TOOL_OPTIONS=-javaagent:...} for
 * RED's traced run only; nothing is written to the workspace. It reads three variables autosp
 * sets (a repo's test_env can't: JAVA_TOOL_OPTIONS is reserved, and these are set last):
 * {@code AUTOSP_TRACE_FILE} (the finding's file, {@code src/main/java/<package>/<Name>.java}),
 * {@code AUTOSP_TRACE_LINES} (comma-separated line numbers) and {@code AUTOSP_TRACE_MARKER}.
 *
 * <p>The probe that rewrites classes uses ASM, which is loaded by a class loader of its own over
 * autosp's ASM jar and the probe's classes, with the platform loader as parent. So autosp's ASM
 * never meets a copy the app brings (the brief asked for ASM renamed; this keeps them apart with
 * no relocation tool). The probed code calls {@link Recorder}, which is on the JVM's class path
 * with this class, so every loader of the app reaches it.
 *
 * <p>Anything wrong in the set-up leaves the agent off: no line is printed, and the run's answer
 * is "unknown", never E2.
 */
public final class Agent {
    static final Path HOME = Paths.get("/opt/autosp/java");
    private static final Pattern FILE = Pattern.compile(
            "src/main/java/((?:[A-Za-z_$][A-Za-z0-9_$]*/)*)([A-Za-z_$][A-Za-z0-9_$]*\\.java)");
    private static final Pattern LINES = Pattern.compile("[1-9][0-9]{0,6}(?:,[1-9][0-9]{0,6}){0,63}");
    private static final Pattern MARKER = Pattern.compile("AUTOSPTRACE[0-9a-f]{16}");

    private Agent() {}

    public static void premain(String args, Instrumentation inst) {
        String file = System.getenv("AUTOSP_TRACE_FILE");
        String lines = System.getenv("AUTOSP_TRACE_LINES");
        String marker = System.getenv("AUTOSP_TRACE_MARKER");
        if (file == null || lines == null || marker == null || !MARKER.matcher(marker).matches()
                || !LINES.matcher(lines).matches()) {
            return;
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
            URL[] path = {
                HOME.resolve("asm").resolve("asm-9.11.1.jar").toUri().toURL(),
                HOME.resolve("agent-probe-classes").toUri().toURL(),
            };
            @SuppressWarnings("resource")  // lives as long as the JVM: the probe runs until exit
            URLClassLoader probes = new URLClassLoader(path, ClassLoader.getPlatformClassLoader());
            ClassFileTransformer probe = (ClassFileTransformer) probes
                    .loadClass("autosp.java.agent.probe.Probe")
                    .getConstructor(String.class, String.class, Set.class, Set.class, Set.class)
                    .newInstance(m.group(1), m.group(2), wanted, Recorder.SEEN, Recorder.LOADED);
            Recorder.start(marker, true);
            inst.addTransformer(probe);
        } catch (ReflectiveOperationException | java.io.IOException | RuntimeException e) {
            Recorder.start(marker, false);
        }
    }
}
