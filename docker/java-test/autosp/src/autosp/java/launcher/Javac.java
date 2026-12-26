package autosp.java.launcher;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * Task 302 (D-301): javac in this JVM. One compiler task per call, each into its own folder:
 * Task 301's S5 measured 3.8-5.5 s per separate javac process, which 40 Gate 2 variants can't
 * afford. Annotation processors never run (-proc:none): Task 303 lets locked ones in.
 */
final class Javac {
    private static final int MAX_SHOWN = 20;

    private final JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    private final StandardJavaFileManager files;
    private final String release;
    private final PrintStream raw;

    Javac(String release, PrintStream raw) {
        if (compiler == null) {
            throw new IllegalStateException("this JVM has no Java compiler (a JRE, not a JDK)");
        }
        this.files = compiler.getStandardFileManager(null, Locale.ROOT, StandardCharsets.UTF_8);
        this.release = release;
        this.raw = raw;
    }

    static List<Path> sources(Path root) throws IOException {
        if (!Files.isDirectory(root)) {
            return List.of();
        }
        try (Stream<Path> s = Files.walk(root)) {
            return s.filter(p -> p.toString().endsWith(".java") && Files.isRegularFile(p))
                    .sorted()
                    .collect(Collectors.toList());
        }
    }

    /**
     * Compiles {@code sources} into {@code out} against {@code classpath}. Returns null when it
     * compiled, else the first error, after printing every error (defused, prefixed "! ").
     */
    String compile(List<Path> sources, Path out, List<Path> classpath) throws IOException {
        Files.createDirectories(out);
        if (sources.isEmpty()) {
            return null;
        }
        List<String> options = new ArrayList<>(List.of(
                "-g", "-encoding", "UTF-8", "--release", release, "-proc:none", "-implicit:none",
                "-nowarn", "-Xlint:none", "-d", out.toString(),
                // an explicit path: javac must never fall back to autosp's own class path
                "-classpath", classpath.isEmpty() ? out.toString()
                        : classpath.stream().map(Path::toString).collect(Collectors.joining(":"))));
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        boolean ok = compiler.getTask(null, files, diagnostics, options, null,
                files.getJavaFileObjectsFromPaths(sources)).call();
        String first = null;
        int shown = 0;
        for (Diagnostic<? extends JavaFileObject> d : diagnostics.getDiagnostics()) {
            if (d.getKind() != Diagnostic.Kind.ERROR) {
                continue;
            }
            String where = d.getSource() == null ? "" : d.getSource().getName() + ":" + d.getLineNumber() + ": ";
            String text = where + d.getMessage(Locale.ROOT);
            if (first == null) {
                first = text;
            }
            if (shown++ < MAX_SHOWN) {
                Guard.print(raw, "! javac: ", text);
            }
        }
        if (!ok && first == null) {
            first = "javac failed without an error message";
        }
        return ok ? null : first;
    }
}
