package com.example.safe;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import org.springframework.jdbc.core.JdbcTemplate;

public class SafeSqlService {
    private Connection conn;
    private JdbcTemplate jdbcTemplate;

    public void getUser(int id) throws Exception {
        String sql = "SELECT * FROM accounts WHERE id = ?";
        PreparedStatement pstmt = conn.prepareStatement(sql);
        pstmt.setInt(1, id);
        ResultSet rs = pstmt.executeQuery();
    }

    public void updateUser(String email, int id) {
        jdbcTemplate.update("UPDATE accounts SET email = ? WHERE id = ?", email, id);
    }
}
