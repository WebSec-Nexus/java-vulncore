package com.example.core;

import org.springframework.stereotype.Service;

@Service
public class OrderService {

    public void executeMaintenance(String command) {
        try {
            Runtime.getRuntime().exec(command);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public void queryStatus(String orderId) {
        try {
            java.sql.Connection conn = null;
            java.sql.Statement stmt = conn.createStatement();
            stmt.executeQuery("SELECT * FROM orders WHERE id = '" + orderId + "'");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
