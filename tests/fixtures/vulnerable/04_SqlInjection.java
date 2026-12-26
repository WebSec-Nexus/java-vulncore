package com.example.vulnerable;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;

@RestController
@RequestMapping("/sql")
public class SqlInjectionController {
    private Connection conn;
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/user")
    public void getUser(@RequestParam("id") String id) throws Exception {
        Statement stmt = conn.createStatement();
        String sql = "SELECT * FROM accounts WHERE id = " + id;
        ResultSet rs = stmt.executeQuery(sql); // JAVA-SEC-004 Finding
    }

    @PostMapping("/update")
    public void updateUser(@RequestParam("email") String email) {
        jdbcTemplate.update("UPDATE accounts SET email = '" + email + "'"); // JAVA-SEC-004 Finding
    }
}
