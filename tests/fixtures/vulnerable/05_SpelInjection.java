package com.example.vulnerable;

import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/spel")
public class SpelInjectionController {
    private final ExpressionParser parser = new SpelExpressionParser();

    @GetMapping("/eval")
    public Object evaluate(@RequestParam("expr") String expr) {
        return parser.parseExpression(expr).getValue(); // JAVA-SEC-005 Finding
    }
}
