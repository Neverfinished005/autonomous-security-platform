package com.example.plain;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public class Greeter {
    public String greet(String name) {
        return prefix() + ", " + name + "!";
    }

    // package-private on purpose: tests in the same package must reach it
    String prefix() {
        try (InputStream in = Greeter.class.getResourceAsStream("/greeting.txt")) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).strip();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}

class Shouter {
    static String shout(String s) {
        return s.toUpperCase(java.util.Locale.ROOT);
    }
}
