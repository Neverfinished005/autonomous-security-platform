package autosp.java.launcher;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Task 302 (D-301): the test's own System.out and System.err. Each line reaches the real stdout
 * with a prefix ("| " or "! "), at most 500 characters, and every "autosp-" (any case) defused to
 * "autosp_", so code under test can't print a line autosp reads. Writes are serialised with the
 * reporter's on {@link #LOCK}.
 *
 * <p>Limit (D-301): code under test shares this JVM, so it can still write to the raw file
 * descriptor (FileDescriptor.out). A forged line that disagrees with the real results makes the
 * run an error when Python parses it, never a pass.
 */
final class Guard extends OutputStream {
    static final Object LOCK = new Object();
    private static final Pattern MARK = Pattern.compile("(?i)autosp-");
    private static final int MAX_LINE = 500;
    private static final int MAX_BUFFER = 64 * 1024;

    private final PrintStream raw;
    private final String prefix;
    private final ByteArrayOutputStream line = new ByteArrayOutputStream();

    Guard(PrintStream raw, String prefix) {
        this.raw = raw;
        this.prefix = prefix;
    }

    PrintStream stream() {
        return new PrintStream(this, true, StandardCharsets.UTF_8);
    }

    /** One defused, prefixed line, for text autosp prints on the test's behalf (javac's messages). */
    static void print(PrintStream raw, String prefix, String text) {
        synchronized (LOCK) {
            for (String part : text.split("\n", -1)) {
                if (!part.isEmpty()) {
                    raw.print(prefix + clean(part) + "\n");
                }
            }
            raw.flush();
        }
    }

    static String clean(String text) {
        String s = MARK.matcher(text.replace("\r", "")).replaceAll("autosp_");
        return s.length() > MAX_LINE ? s.substring(0, MAX_LINE) : s;
    }

    @Override
    public void write(int b) {
        synchronized (LOCK) {
            if (b == '\n') {
                emit();
            } else {
                line.write(b);
                if (line.size() >= MAX_BUFFER) {
                    emit();
                }
            }
        }
    }

    @Override
    public void write(byte[] b, int off, int len) {
        synchronized (LOCK) {
            for (int i = off; i < off + len; i++) {
                write(b[i]);
            }
        }
    }

    @Override
    public void flush() {
        synchronized (LOCK) {
            raw.flush();
        }
    }

    /** Ends a partial last line, so it is never glued to the reporter's next line. */
    void finish() {
        synchronized (LOCK) {
            if (line.size() > 0) {
                emit();
            }
        }
    }

    private void emit() {
        String text = line.toString(StandardCharsets.UTF_8);
        line.reset();
        raw.print(prefix + clean(text) + "\n");
        raw.flush();
    }
}
