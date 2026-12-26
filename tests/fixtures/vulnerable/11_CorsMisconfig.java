package com.example.vulnerable;

import org.springframework.web.bind.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

@CrossOrigin(origins = "*", allowCredentials = "true") // JAVA-SEC-011 Finding
@RestController
@RequestMapping("/api/insecure")
public class CorsMisconfigController {
    public void configure(HttpSecurity http) throws Exception {
        http.csrf().disable(); // JAVA-SEC-011 Finding
    }
}
