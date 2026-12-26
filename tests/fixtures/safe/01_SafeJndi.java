package com.example.safe;

import javax.naming.InitialContext;
import javax.naming.NamingException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/safe/jndi")
public class SafeJndiController {
    private static final Logger logger = LoggerFactory.getLogger(SafeJndiController.class);

    @GetMapping("/lookup")
    public void doLookup() throws NamingException {
        InitialContext ctx = new InitialContext();
        ctx.lookup("java:comp/env/jdbc/MyDataSource"); // Safe constant lookup
    }

    @PostMapping("/log")
    public void logInput(@RequestParam("name") String name) {
        logger.info("Processing user request for username: {}", name); // Parameterized log
    }
}
