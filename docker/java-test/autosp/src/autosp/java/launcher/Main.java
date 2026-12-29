package autosp.java.launcher;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.platform.engine.DiscoverySelector;
import org.junit.platform.engine.discovery.DiscoverySelectors;
import org.junit.platform.launcher.Launcher;
import org.junit.platform.launcher.LauncherDiscoveryRequest;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;

/**
 * Task 302 (D-301): compile a Maven-layout repo with javac in this JVM and run its JUnit tests
 * through the JUnit Platform Launcher. Maven, Gradle and the repo's build files are never run.
 *
 * <pre>
 *   Main --release N suite        the repo's suite: src/main/java, then src/test/java
 *   Main --release N own DIR      each .java file under DIR alone (autosp's own tests)
 * </pre>
 *
 * <p>Dependencies (Task 303, D-302): when /deps/classpath.txt exists, main code compiles against
 * its compile and provided jars, and tests compile and run with compile, provided, runtime and
 * test jars. Processor jars are never used: annotation processors don't run.
 *
 * Run from the repo's writable copy (/workspace). Compiled classes go to .autosp-out/ there, never
 * beside the sources: autosp's own folders are mounted read-only (tasks/300, trap 4).
 *
 * <p>Class loaders (traps 2 and 3): the suite runs in one loader holding the app's classes and
 * resources and the test classes. Each own file is compiled into its own folder and runs in a
 * fresh loader with the app and that folder only, so files that declare the same class never meet
 * and package-private members stay reachable. Each loader's parent is the one holding this
 * launcher and JUnit: the engine and the tests must share JUnit's annotation classes.
 *
 * <p>The exit code is 0 when every test passed and at least one ran, else 1. The JVM halts at the
 * end without running the app's shutdown hooks, which could otherwise print after the summary.
 */
public final class Main {
    static final Path HOME = Paths.get("/opt/autosp/java");
    static final Path DEPS = Paths.get("/deps");  // Task 303: the lock's jars, read-only
    static final Path OUT = Paths.get(".autosp-out");
    // Surefire's default includes, so the suite is the one `mvn test` runs; nested classes (with
    // "$") are reached through their outer class, as there.
    private static final Pattern SUITE_CLASS =
            Pattern.compile("(?:.*\\.)?(?:Test[^.]*|[^.]*Test|[^.]*Tests|[^.]*TestCase)");

    private Main() {}

    public static void main(String[] args) {
        PrintStream raw = new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8);
        Guard out = new Guard(raw, "| ");
        Guard err = new Guard(raw, "! ");
        System.setOut(out.stream());
        System.setErr(err.stream());
        Report report = new Report(raw);
        int code;
        try {
            code = run(args, raw, report);
        } catch (Throwable t) {  // autosp's own failure: an error, never a pass
            report.file("autosp");
            report.line("autosp launcher", "errors", Report.message(t));
            code = 1;
        }
        out.finish();
        err.finish();
        report.summary();
        raw.flush();
        trace();
        Runtime.getRuntime().halt(code);
    }

    /**
     * Task 304: the E2 agent's one line, when RED's traced run loaded it (JAVA_TOOL_OPTIONS).
     * Called here because the halt skips shutdown hooks. Without the agent the class isn't on the
     * class path and nothing is printed.
     */
    static void trace() {
        try {
            Class.forName("autosp.java.agent.Recorder", true, ClassLoader.getSystemClassLoader())
                    .getMethod("report").invoke(null);
        } catch (ReflectiveOperationException | LinkageError e) {
            // no agent, or it failed: no line, so the answer is "unknown"
        }
    }

    static int run(String[] args, PrintStream raw, Report report) throws Exception {
        if (args.length < 3 || !args[0].equals("--release") || !args[1].matches("\\d{1,2}")) {
            throw new IllegalArgumentException("usage: --release N (suite | own DIR)");
        }
        String mode = args[2];
        boolean suite = mode.equals("suite") && args.length == 3;
        if (!suite && !(mode.equals("own") && args.length == 4)) {
            throw new IllegalArgumentException("usage: --release N (suite | own DIR)");
        }
        Files.createDirectories(Paths.get(System.getProperty("java.io.tmpdir")));
        Javac javac = new Javac(args[1], raw);
        List<Path> junit = jars(HOME.resolve("junit"));

        Path mainSrc = Paths.get("src/main/java");
        if (!Files.isDirectory(mainSrc)) {
            report.file("src/main/java");
            report.line("compile src/main/java", "errors",
                    "no src/main/java: autosp reads Maven-layout repos (tasks/300)");
            return 1;
        }
        Deps deps = Deps.read(DEPS);
        Path mainOut = OUT.resolve("main");
        String problem = javac.compile(Javac.sources(mainSrc), mainOut, deps.main());
        if (problem != null) {
            report.file("src/main/java");
            report.line("compile src/main/java", "errors", problem);
            return 1;
        }
        // Maven's test order: test classes and resources, then main's, then the jars (tests run
        // with every jar but processors), so a test resource overrides a main one.
        List<Path> app = existing(mainOut, Paths.get("src/main/resources"));
        app.addAll(deps.test());
        List<Path> compileCp = new ArrayList<>(List.of(mainOut));
        compileCp.addAll(junit);  // autosp's JUnit first: the loader's parent holds it, so it wins
        compileCp.addAll(deps.test());
        Launcher launcher = LauncherFactory.create();
        SqlOracle.use(javac, compileCp, app);  // Task 305: Gate 2's file compiles variants the same way

        if (suite) {
            report.file("suite");
            Path testOut = OUT.resolve("test");
            problem = javac.compile(Javac.sources(Paths.get("src/test/java")), testOut, compileCp);
            if (problem != null) {
                report.line("compile src/test/java", "errors", problem);
                return 1;
            }
            List<Path> loader = existing(testOut, Paths.get("src/test/resources"));
            loader.addAll(app);
            execute(launcher, report, loader, testOut, true);
        } else {
            Path dir = Paths.get(args[3]);
            List<Path> own = Javac.sources(dir);
            for (int i = 0; i < own.size(); i++) {
                Path file = own.get(i);
                report.file(dir.relativize(file).toString().replace('\\', '/'));
                Path classes = OUT.resolve("own").resolve(String.format("%03d", i));
                problem = javac.compile(List.of(file), classes, compileCp);
                if (problem != null) {
                    report.line("compile " + file.getFileName(), "errors", problem);
                    continue;
                }
                // App first: an own file can't replace an app class by declaring its name.
                List<Path> loader = new ArrayList<>(app);
                loader.add(classes);
                execute(launcher, report, loader, classes, false);
            }
        }
        return report.bad() == 0 && report.ran() > 0 ? 0 : 1;
    }

    /**
     * Registers the JDBC drivers that {@code loader} provides. DriverManager looks for drivers once, in
     * the first loader that asks, and hands a driver only to code whose loader sees that very class: a
     * second fresh loader would find no driver at all, where Maven's one loader finds it.
     */
    static void registerDrivers(ClassLoader loader) {
        Iterator<java.sql.Driver> drivers = ServiceLoader.load(java.sql.Driver.class, loader).iterator();
        try {
            while (drivers.hasNext()) {
                drivers.next();  // made: its static initializer registers it, as with Maven
            }
        } catch (ServiceConfigurationError | LinkageError e) {
            // a broken driver entry stops the search: a test that needs a driver fails and says why
        }
    }

    /** Runs the test classes found in {@code classes}, loaded by a fresh loader over {@code path}. */
    static void execute(Launcher launcher, Report report, List<Path> path, Path classes, boolean suiteOnly)
            throws IOException {
        URL[] urls = new URL[path.size()];
        for (int i = 0; i < urls.length; i++) {
            urls[i] = path.get(i).toUri().toURL();
        }
        ClassLoader previous = Thread.currentThread().getContextClassLoader();
        try (URLClassLoader loader = new URLClassLoader(urls, Main.class.getClassLoader())) {
            Thread.currentThread().setContextClassLoader(loader);  // junit-platform.properties, as Maven
            registerDrivers(loader);
            List<DiscoverySelector> selectors = new ArrayList<>();
            for (String name : classNames(classes)) {
                if (suiteOnly && !SUITE_CLASS.matcher(name).matches()) {
                    continue;
                }
                try {
                    selectors.add(DiscoverySelectors.selectClass(Class.forName(name, false, loader)));
                } catch (LinkageError | ClassNotFoundException e) {
                    report.line(name, "errors", Report.message(e));
                }
            }
            if (selectors.isEmpty()) {
                return;
            }
            LauncherDiscoveryRequest request = LauncherDiscoveryRequestBuilder.request().selectors(selectors).build();
            launcher.execute(request, report);
        } finally {
            Thread.currentThread().setContextClassLoader(previous);
        }
    }

    static List<String> classNames(Path root) throws IOException {
        if (!Files.isDirectory(root)) {
            return List.of();
        }
        try (Stream<Path> s = Files.walk(root)) {
            return s.filter(p -> p.toString().endsWith(".class") && !p.getFileName().toString().contains("$"))
                    .map(p -> {
                        String rel = root.relativize(p).toString().replace('\\', '/');
                        return rel.substring(0, rel.length() - ".class".length()).replace('/', '.');
                    })
                    .filter(n -> !n.endsWith("package-info") && !n.endsWith("module-info"))
                    .sorted()
                    .collect(Collectors.toList());
        }
    }

    static List<Path> jars(Path dir) throws IOException {
        List<Path> out = new ArrayList<>();
        try (DirectoryStream<Path> s = Files.newDirectoryStream(dir, "*.jar")) {
            s.forEach(out::add);
        }
        out.sort(null);
        return out;
    }

    static List<Path> existing(Path... paths) {
        List<Path> out = new ArrayList<>();
        for (Path p : paths) {
            if (Files.isDirectory(p)) {
                out.add(p.toAbsolutePath());
            }
        }
        return out;
    }
}
