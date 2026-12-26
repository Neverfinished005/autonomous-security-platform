package com.example.plain;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class GreeterTest {
    @Test
    void greets() {
        assertEquals("Hello, Ada!", new Greeter().greet("Ada"));
    }

    @Test
    void readsItsResource() {
        assertEquals("Hello", new Greeter().prefix());
    }

    @Test
    void reachesPackagePrivateClasses() {
        assertEquals("ÉCOLE", Shouter.shout("école"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"a", "b"})
    void greetsEveryone(String name) {
        assertEquals("Hello, " + name + "!", new Greeter().greet(name));
    }
}
