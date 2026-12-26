package com.example.users;

import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;

/** Users by name. {@link #findByName} builds its SQL from the caller's text: CWE-89 on purpose. */
public class UserDao {
    private final JdbcTemplate jdbc;

    public UserDao(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void createTable() {
        jdbc.execute("CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(64), role VARCHAR(16))");
    }

    public void add(int id, String name, String role) {
        jdbc.update("INSERT INTO users (id, name, role) VALUES (?, ?, ?)", id, name, role);
    }

    public List<String> findByName(String name) {
        String sql = "SELECT name FROM users WHERE name = '" + name + "' ORDER BY id";
        return jdbc.queryForList(sql, String.class);
    }
}
