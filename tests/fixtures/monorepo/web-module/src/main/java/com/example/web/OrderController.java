package com.example.web;

import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.beans.factory.annotation.Autowired;
import com.example.core.OrderService;

@RestController
public class OrderController {

    @Autowired
    private OrderService orderService;

    @GetMapping("/order/maintenance")
    public void runMaintenance(@RequestParam("cmd") String userCmd) {
        orderService.executeMaintenance(userCmd);
    }

    @GetMapping("/order/safe")
    public void runSafe(@RequestParam("id") String orderId) {
        if (orderId.matches("^[0-9]+$")) {
            orderService.executeMaintenance(orderId);
        }
    }
}
