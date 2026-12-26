package com.example.safe;

import org.springframework.web.bind.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

@CrossOrigin(origins = "https://app.example.com", allowCredentials = "true") // Safe explicit origin
@RestController
@RequestMapping("/api/secure")
public class SafeCorsController {
    public void configure(HttpSecurity http) throws Exception {
        // CSRF protection remains enabled by default
    }
}
