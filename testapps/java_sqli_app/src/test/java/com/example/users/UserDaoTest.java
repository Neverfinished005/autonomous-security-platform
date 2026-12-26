package com.example.users;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

class UserDaoTest {
    private UserDao dao;

    @BeforeEach
    void setUp() {
        DriverManagerDataSource ds = new DriverManagerDataSource(
                "jdbc:h2:mem:users" + System.nanoTime() + ";DB_CLOSE_DELAY=-1", "sa", "");
        dao = new UserDao(new JdbcTemplate(ds));
        dao.createTable();
        dao.add(1, "alice", "admin");
        dao.add(2, "bob", "user");
    }

    @Test
    void findsOneUserByName() {
        assertEquals(List.of("bob"), dao.findByName("bob"));
    }

    @Test
    void findsNobodyForAnUnknownName() {
        assertEquals(List.of(), dao.findByName("carol"));
    }
}
