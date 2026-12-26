import test from 'node:test';
import assert from 'node:assert/strict';
import { JavaLexer, TokenType } from '../src/core/java_lexer.mjs';

test('JavaLexer tokenizes annotations, keywords and strings', () => {
  const code = `
    package com.example.security;
    import org.springframework.web.bind.annotation.*;

    @RestController
    @RequestMapping("/api/v1")
    public class VulnController {
        @GetMapping("/exec")
        public String execute(@RequestParam("cmd") String cmd) {
            return "ok: " + cmd;
        }
    }
  `;

  const lexer = new JavaLexer(code, 'Test.java');
  const tokens = lexer.tokenize();

  const annotations = tokens.filter(t => t.type === TokenType.ANNOTATION).map(t => t.value);
  assert.deepEqual(annotations, ['RestController', 'RequestMapping', 'GetMapping', 'RequestParam']);

  const keywords = tokens.filter(t => t.type === TokenType.KEYWORD).map(t => t.value);
  assert(keywords.includes('package'));
  assert(keywords.includes('import'));
  assert(keywords.includes('public'));
  assert(keywords.includes('class'));
  assert(keywords.includes('return'));

  const strings = tokens.filter(t => t.type === TokenType.STRING).map(t => t.value);
  assert(strings.includes('/api/v1'));
  assert(strings.includes('/exec'));
  assert(strings.includes('cmd'));
  assert(strings.includes('ok: '));
});

test('JavaLexer handles text blocks, unicode escapes, numbers and comments', () => {
  const code = `
    // Single line comment
    /* Multiline
       comment */
    String block = """
      SELECT * FROM users
      WHERE id = 1
    """;
    long val = 0x1A_3FL;
    char ch = '\\u0041';
  `;

  const lexer = new JavaLexer(code, 'BlockTest.java');
  const tokens = lexer.tokenize(true);

  const comments = tokens.filter(t => t.type === TokenType.COMMENT);
  assert.equal(comments.length, 2);
  assert.equal(comments[0].isBlock, false);
  assert.equal(comments[1].isBlock, true);

  const blockTokens = tokens.filter(t => t.type === TokenType.STRING && t.isTextBlock);
  assert.equal(blockTokens.length, 1);
  assert(blockTokens[0].value.includes('SELECT * FROM users'));

  const num = tokens.find(t => t.type === TokenType.NUMBER);
  assert.equal(num.value, '0x1A_3FL');

  const charTok = tokens.find(t => t.type === TokenType.CHAR);
  assert.equal(charTok.value, 'A');
});
