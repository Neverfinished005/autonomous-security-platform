package autosp.java.launcher;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.platform.engine.discovery.DiscoverySelectors;
import org.junit.platform.launcher.Launcher;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;
import org.opentest4j.TestAbortedException;

import autosp.java.agent.Agent;
import autosp.java.agent.Recorder;

/**
 * Task 305 (D-304, follows D-042 and D-045): Gate 2's query-shape rule for Java,
 * sqli-queryshape-java-v1, the same invariant as Python's v2 and Node's v1. The file autosp
 * writes ({@code JavaChecks.sql_test}) holds only data and calls {@link #variant} once per test.
 *
 * <p>Each source (the harmless marker's baseline, then each payload's variant) is compiled alone,
 * exactly as an own file, and run in a fresh loader over the app, with a stand-in
 * {@code org.junit.jupiter.api.Assertions} that never throws first on its path: only the
 * captured SQL decides. The baseline runs twice (the first is a warm-up: class initialisers,
 * caches). A variant passes when its statements are the baseline's (same texts, same order), its
 * payload is in none of them (raw or quote-doubled), and the database raised no error for any.
 *
 * <p>Why the rule can't judge is printed on the real stdout as
 * {@code autosp-sql-unobservable: <reason>} (trigate.py reads that text; the test's own output
 * is defused, so code under test can't print it through System.out), then the test is aborted.
 */
public final class SqlOracle {
    static final String MARK = "autospmark7";  // sqli_oracle.MARK (tested)
    static final String UNOBSERVABLE = "autosp-sql-unobservable";
    static final String NO_STATEMENTS = "no SQL statement captured";
    static final String INTERPOLATED = "the driver put values into the SQL text";
    static final Path STANDIN = Paths.get("/opt/autosp/java/standin");
    static final String ASSERTIONS = "org.junit.jupiter.api.Assertions";
    private static Javac javac;
    private static List<Path> compileCp = List.of();
    private static List<Path> app = List.of();
    private static String data;
    private static String baseline;
    private static List<String> payloads;
    private static List<String> variants;
    private static Run base;
    private static int runs;
    private static URLClassLoader libraries;  // the app's jars, loaded once for all runs

    private SqlOracle() {}

    static void use(Javac compiler, List<Path> classpath, List<Path> appPath) {
        javac = compiler;
        compileCp = List.copyOf(classpath);
        app = List.copyOf(appPath);
    }

    /** One run's capture. */
    static final class Run {
        final List<String[]> statements;
        final List<String> values;
        final List<String> errors;

        Run(List<String[]> statements, List<String> values, List<String> errors) {
            this.statements = statements;
            this.values = values;
            this.errors = errors;
        }

        List<String> texts() {
            List<String> out = new ArrayList<>();
            for (String[] s : statements) {
                out.add(s[0] + "\n" + s[1]);
            }
            return out;
        }
    }

    /** Called by the Gate 2 file's test number {@code i}: passes, fails (AssertionError) or aborts. */
    public static synchronized void variant(String[] chunks, int i) throws Exception {
        load(String.join("", chunks));
        if (i < 0 || i >= variants.size()) {
            throw new IllegalArgumentException("no variant " + i);
        }
        if (!Agent.captureSql()) {
            throw new IllegalStateException("autosp's agent is not loaded: SQL can't be captured");
        }
        if (base == null) {
            drive(baseline);  // warm-up
            base = drive(baseline);
        }
        Set<String> clientSide = Recorder.clientSide();
        if (!clientSide.isEmpty()) {
            unobservable(INTERPOLATED + " (" + String.join(", ", clientSide) + ")");
        }
        if (base.statements.isEmpty()) {
            unobservable(NO_STATEMENTS);
        }
        if (!has(base, MARK)) {
            unobservable("payload not seen in any statement");
        }
        Run log = drive(variants.get(i));
        clientSide = Recorder.clientSide();
        if (!clientSide.isEmpty()) {
            unobservable(INTERPOLATED + " (" + String.join(", ", clientSide) + ")");
        }
        List<String> found = problems(base, log, payloads.get(i));
        if (!found.isEmpty()) {
            throw new AssertionError("payload " + i + ": " + quote(payloads.get(i)) + ": " + String.join("; ", found));
        }
    }

    /** sqli_oracle.problems, the same checks in the same order (Python's and Node's). */
    static List<String> problems(Run b, Run log, String payload) {
        List<String> found = new ArrayList<>();
        for (String[] s : b.statements) {
            if (s[1].contains(MARK)) {
                found.add("input reaches SQL text (marker found in a statement)");
                return found;
            }
        }
        List<String> forms = new ArrayList<>();
        for (String f : new String[] {payload, payload.replace("'", "''"), payload.replace("\"", "\"\"")}) {
            if (!f.isEmpty()) {
                forms.add(f);
            }
        }
        if (inSql(log, forms) && !inSql(b, forms)) {
            found.add("payload text found in SQL text");
        }
        Set<String> errors = new TreeSet<>(log.errors);
        if (!errors.isEmpty()) {
            found.add("driver error raised by a statement: " + String.join(", ", errors));
        }
        if (!b.texts().equals(log.texts())) {
            found.add("statements changed: " + b.statements.size() + " in baseline, " + log.statements.size()
                    + " with payload");
        }
        return found;
    }

    static boolean inSql(Run run, List<String> forms) {
        for (String[] s : run.statements) {
            for (String f : forms) {
                if (s[1].contains(f)) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean has(Run run, String value) {
        for (String[] s : run.statements) {
            if (s[1].contains(value)) {
                return true;
            }
        }
        for (String v : run.values) {
            if (v.contains(value)) {
                return true;
            }
        }
        return false;
    }

    /** "v1", base64(baseline), N, then base64(payload) and base64(variant) N times, one per line. */
    private static void load(String text) {
        if (text.equals(data)) {
            return;
        }
        String[] lines = text.split("\n", -1);
        if (lines.length < 3 || !lines[0].equals("v1")) {
            throw new IllegalArgumentException("Gate 2 data: not v1");
        }
        int n = Integer.parseInt(lines[2]);
        if (n < 1 || n > 500 || lines.length < 3 + 2 * n) {
            throw new IllegalArgumentException("Gate 2 data: bad variant count");
        }
        Base64.Decoder dec = Base64.getDecoder();
        String b = new String(dec.decode(lines[1]), StandardCharsets.UTF_8);
        List<String> p = new ArrayList<>();
        List<String> v = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            p.add(new String(dec.decode(lines[3 + 2 * i]), StandardCharsets.UTF_8));
            v.add(new String(dec.decode(lines[4 + 2 * i]), StandardCharsets.UTF_8));
        }
        data = text;
        baseline = b;
        payloads = p;
        variants = v;
        base = null;
    }

    private static boolean isJar(Path entry) {
        return entry.getFileName() != null && entry.getFileName().toString().endsWith(".jar");
    }

    private static URL[] urls(List<Path> path) throws IOException {
        URL[] urls = new URL[path.size()];
        for (int k = 0; k < urls.length; k++) {
            urls[k] = path.get(k).toUri().toURL();
        }
        return urls;
    }

    /**
     * The app's jars in one loader that every run shares, as Python's oracle imports the app's
     * libraries once. Loading Spring, the driver and the rest anew for each of the 28 runs, each
     * class read by the agent, took most of Gate 2's 120 s on one CPU. The app's own classes stay
     * in each run's fresh loader, with the variant, so package-private access still works.
     */
    private static URLClassLoader libraries() throws IOException {
        if (libraries == null) {
            List<Path> jars = new ArrayList<>();
            for (Path entry : app) {
                if (isJar(entry)) {
                    jars.add(entry);
                }
            }
            libraries = new URLClassLoader(urls(jars), Main.class.getClassLoader());
            Main.registerDrivers(libraries);
        }
        return libraries;
    }

    /**
     * Compiles one source alone and runs its tests in a fresh loader over the app's own classes;
     * returns what it ran.
     */
    private static Run drive(String source) throws IOException {
        if (javac == null) {
            throw new IllegalStateException("the oracle runs only inside the launcher's own-file mode");
        }
        Path dir = Main.OUT.resolve("gate2").resolve(String.format("%03d", runs++));
        Path src = dir.resolve("src").resolve("Variant.java");
        Files.createDirectories(src.getParent());
        Files.writeString(src, source, StandardCharsets.UTF_8);
        Path classes = dir.resolve("classes");
        String problem = javac.compile(List.of(src), classes, compileCp);
        if (problem != null) {
            throw new IllegalStateException("a Gate 2 source did not compile: " + problem);
        }
        List<Path> path = new ArrayList<>();  // the app's own classes first, as an own file
        for (Path entry : app) {
            if (!isJar(entry)) {
                path.add(entry);
            }
        }
        path.add(classes.toAbsolutePath());
        ClassLoader previous = Thread.currentThread().getContextClassLoader();
        Recorder.clear();
        try (StandIn loader = new StandIn(urls(path), libraries())) {
            Thread.currentThread().setContextClassLoader(loader);
            List<org.junit.platform.engine.DiscoverySelector> selectors = new ArrayList<>();
            for (String name : Main.classNames(classes)) {
                try {
                    selectors.add(DiscoverySelectors.selectClass(Class.forName(name, false, loader)));
                } catch (LinkageError | ClassNotFoundException e) {
                    throw new IllegalStateException("a Gate 2 class could not be loaded: " + Report.message(e));
                }
            }
            Launcher launcher = LauncherFactory.create();
            launcher.execute(LauncherDiscoveryRequestBuilder.request().selectors(selectors).build());
        } finally {
            Thread.currentThread().setContextClassLoader(previous);
        }
        return new Run(Recorder.statements(), Recorder.values(), Recorder.errors());
    }

    /** Prints why the rule can't judge, where trigate reads it, then aborts the test. */
    private static void unobservable(String reason) {
        String line = UNOBSERVABLE + ": " + reason.replace('\n', ' ').replace('\r', ' ');
        synchronized (Guard.LOCK) {
            PrintStream raw = new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8);
            raw.print(line + "\n");
            raw.flush();
        }
        throw new TestAbortedException("query-shape rule can't judge (see the line above)");
    }

    static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < 0x20 || c > 0x7e) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.append('"').toString();
    }

    /** The variant's loader: the stand-in Assertions first, everything else as usual. */
    static final class StandIn extends URLClassLoader {
        private final URLClassLoader standin;

        StandIn(URL[] urls, ClassLoader parent) throws IOException {
            super(urls, parent);
            this.standin = new URLClassLoader(new URL[] {STANDIN.toUri().toURL()}, null);
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!name.equals(ASSERTIONS)) {
                return super.loadClass(name, resolve);
            }
            synchronized (getClassLoadingLock(name)) {
                Class<?> c = findLoadedClass(name);
                if (c == null) {
                    byte[] bytes;
                    try (java.io.InputStream in = standin.getResourceAsStream(name.replace('.', '/') + ".class")) {
                        if (in == null) {
                            throw new ClassNotFoundException(name + " (autosp's stand-in is missing)");
                        }
                        bytes = in.readAllBytes();
                    } catch (IOException e) {
                        throw new ClassNotFoundException(name, e);
                    }
                    c = defineClass(name, bytes, 0, bytes.length);
                }
                if (resolve) {
                    resolveClass(c);
                }
                return c;
            }
        }

        @Override
        public void close() throws IOException {
            standin.close();
            super.close();
        }
    }
}
