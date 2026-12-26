package com.example.safe;

import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

public class SafeSpelService {
    private final ExpressionParser parser = new SpelExpressionParser();

    public Object evaluateSafe(String expr, Object root) {
        SimpleEvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        return parser.parseExpression(expr).getValue(context, root);
    }
}
