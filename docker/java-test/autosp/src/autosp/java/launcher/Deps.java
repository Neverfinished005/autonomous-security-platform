package autosp.java.launcher;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Task 303 (D-302): the lock's jars, as autosp copied them into /deps. classpath.txt holds one
 * "&lt;scope&gt; /deps/jars/&lt;group&gt;/&lt;file&gt;.jar" line per jar, written by autosp
 * (autosp.java.maven). Any other line is autosp's own failure, never guessed around.
 */
final class Deps {
    private static final Pattern LINE =
            Pattern.compile("(compile|runtime|test|provided|processor) (/deps/jars/[A-Za-z0-9_.-]+/[A-Za-z0-9_.+-]+\\.jar)");
    private static final Set<String> MAIN = Set.of("compile", "provided");
    private static final Set<String> TEST = Set.of("compile", "provided", "runtime", "test");

    private final List<String[]> entries;

    private Deps(List<String[]> entries) {
        this.entries = entries;
    }

    static Deps read(Path root) throws IOException {
        Path list = root.resolve("classpath.txt");
        List<String[]> entries = new ArrayList<>();
        if (!Files.isRegularFile(list)) {
            return new Deps(entries);
        }
        for (String line : Files.readAllLines(list, StandardCharsets.UTF_8)) {
            if (line.isEmpty()) {
                continue;
            }
            var m = LINE.matcher(line);
            if (!m.matches() || m.group(2).contains("..")) {
                throw new IOException("bad line in /deps/classpath.txt: " + line);
            }
            if (!Files.isRegularFile(Path.of(m.group(2)))) {
                throw new IOException("missing jar " + m.group(2));
            }
            entries.add(new String[] {m.group(1), m.group(2)});
        }
        return new Deps(entries);
    }

    /** What main code compiles against: compile and provided jars. */
    List<Path> main() {
        return pick(MAIN);
    }

    /** What tests compile and run with: compile, provided, runtime and test jars. */
    List<Path> test() {
        return pick(TEST);
    }

    private List<Path> pick(Set<String> scopes) {
        List<Path> out = new ArrayList<>();
        for (String[] e : entries) {
            if (scopes.contains(e[0])) {
                out.add(Path.of(e[1]));
            }
        }
        return out;
    }
}
