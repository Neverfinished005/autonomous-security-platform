package autosp.java.launcher;

import java.io.PrintStream;
import java.util.Optional;

import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.engine.TestSource;
import org.junit.platform.engine.support.descriptor.ClassSource;
import org.junit.platform.engine.support.descriptor.MethodSource;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;

/**
 * Task 302 (D-301): autosp's reporter lines, the same shape as reporter-node.mjs. One
 * {@code AUTOSP-TEST {json}} per test, {@code AUTOSP-SKIP <reason>} per skip reason, and one
 * {@code AUTOSP-SUMMARY {counts}} at the end, printed by {@link Main}. Status rules:
 * <ul>
 *   <li>failed: the test threw an AssertionError or a subclass (JUnit 4 and 5/6 both do);
 *   <li>errors: any other throwable, a failed container (a failed {@code @BeforeAll}, a class that
 *       can't be loaded), and a source file that does not compile;
 *   <li>skipped: disabled tests and containers, and aborted ones (failed assumptions);
 *   <li>passed: everything else that finished.
 * </ul>
 */
final class Report implements TestExecutionListener {
    private final PrintStream raw;
    private String file = "";
    int passed;
    int failed;
    int errors;
    int skipped;

    Report(PrintStream raw) {
        this.raw = raw;
    }

    /** The file (or "suite") the next results belong to, shown in each line. */
    void file(String name) {
        this.file = name;
    }

    int bad() {
        return failed + errors;
    }

    int ran() {
        return passed + failed + errors + skipped;
    }

    @Override
    public void executionSkipped(TestIdentifier id, String reason) {
        skip(name(id), reason);
    }

    @Override
    public void executionFinished(TestIdentifier id, TestExecutionResult result) {
        TestExecutionResult.Status status = result.getStatus();
        Optional<Throwable> thrown = result.getThrowable();
        String message = thrown.map(Report::message).orElse("");
        if (status == TestExecutionResult.Status.ABORTED) {
            skip(name(id), message);
        } else if (status == TestExecutionResult.Status.FAILED) {
            boolean assertion = id.isTest() && thrown.isPresent() && thrown.get() instanceof AssertionError;
            line(name(id), assertion ? "failed" : "errors", message);
        } else if (id.isTest()) {
            line(name(id), "passed", "");
        }
    }

    void skip(String name, String reason) {
        synchronized (Guard.LOCK) {
            if (reason != null && !reason.isBlank()) {
                raw.print("AUTOSP-SKIP " + Guard.clean(reason.replace('\n', ' ')) + "\n");
            }
            line(name, "skipped", reason == null ? "" : reason);
        }
    }

    /** One result line; also used for compile errors and classes that can't be loaded. */
    void line(String name, String status, String message) {
        synchronized (Guard.LOCK) {
            switch (status) {
                case "passed" -> passed++;
                case "failed" -> failed++;
                case "skipped" -> skipped++;
                default -> errors++;
            }
            raw.print("AUTOSP-TEST {\"name\":" + json(name) + ",\"file\":" + json(file)
                    + ",\"status\":" + json(status) + ",\"message\":" + json(cap(message, 300)) + "}\n");
            raw.flush();
        }
    }

    void summary() {
        synchronized (Guard.LOCK) {
            raw.print("AUTOSP-SUMMARY {\"passed\":" + passed + ",\"failed\":" + failed + ",\"errors\":"
                    + errors + ",\"skipped\":" + skipped + "}\n");
            raw.flush();
        }
    }

    static String message(Throwable t) {
        String text = t.getMessage();
        String first = text == null ? "" : text.strip().split("\n", 2)[0];
        return t.getClass().getName() + (first.isEmpty() ? "" : ": " + first);
    }

    static String name(TestIdentifier id) {
        Optional<TestSource> source = id.getSource();
        if (source.isPresent() && source.get() instanceof MethodSource m) {
            String shown = id.getLegacyReportingName();
            return m.getClassName() + "." + (shown.isEmpty() ? m.getMethodName() + "()" : shown);
        }
        if (source.isPresent() && source.get() instanceof ClassSource c) {
            return c.getClassName();
        }
        return id.getDisplayName();
    }

    static String cap(String s, int n) {
        return s.length() > n ? s.substring(0, n) : s;
    }

    /** A JSON string: quotes, backslash and control characters escaped; "autosp-" defused. */
    static String json(String s) {
        String text = Guard.clean(s.replace('\n', ' '));
        StringBuilder b = new StringBuilder(text.length() + 2).append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                default -> {
                    if (c < 0x20 || c == 0x2028 || c == 0x2029) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
                }
            }
        }
        return b.append('"').toString();
    }
}
