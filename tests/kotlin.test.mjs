import test from 'node:test';
import assert from 'node:assert/strict';
import { KotlinLexer, KotlinParser } from '../src/core/kotlin_parser.mjs';
import { ASTNodeType } from '../src/core/java_ast_parser.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';

test('KotlinLexer tokenizes keywords, string templates, and operators', () => {
  const source = `
    package com.example.service
    import org.springframework.web.bind.annotation.*

    @RestController
    class UserController(val db: Database) {
      @GetMapping("/user")
      fun getUser(@RequestParam id: String): String {
        val query = "SELECT * FROM users WHERE id = '$id'"
        return db.executeQuery(query)
      }
    }
  `;

  const lexer = new KotlinLexer(source, 'UserController.kt');
  const tokens = lexer.tokenize();

  assert(tokens.length > 10, 'Should produce a stream of tokens');
  const hasAnnotation = tokens.some(t => t.value === '@RestController');
  const hasFun = tokens.some(t => t.value === 'fun');
  assert(hasAnnotation, 'Must identify @RestController annotation');
  assert(hasFun, 'Must identify fun keyword');
});

test('KotlinParser parses class declarations, methods, parameters, and annotations', () => {
  const source = `
    package com.example.api
    import org.springframework.web.bind.annotation.RequestParam

    class SafeService {
      fun compute(@RequestParam data: String): Int {
        val count = 42
        return count
      }
    }
  `;

  const ast = KotlinParser.parse(source, 'SafeService.kt');
  assert.equal(ast.type, ASTNodeType.COMPILATION_UNIT);
  assert.equal(ast.packageDeclaration.name, 'com.example.api');
  assert.equal(ast.types.length, 1);

  const cls = ast.types[0];
  assert.equal(cls.name, 'SafeService');
  assert.equal(cls.methods.length, 1);

  const method = cls.methods[0];
  assert.equal(method.name, 'compute');
  assert.equal(method.parameters.length, 1);
  assert.equal(method.parameters[0].name, 'data');
  assert.equal(method.parameters[0].annotations[0].name, 'RequestParam');
});

test('KotlinParser parses top-level functions into synthetic FileKt class', () => {
  const source = `
    package com.example.utils

    fun sanitizePath(input: String): String {
      return input.replace("..", "")
    }
  `;

  const ast = KotlinParser.parse(source, 'Utils.kt');
  assert.equal(ast.types.length, 1);
  assert.equal(ast.types[0].name, 'UtilsKt');
  assert.equal(ast.types[0].methods.length, 1);
  assert.equal(ast.types[0].methods[0].name, 'sanitizePath');
});

test('RuleManager detects SQL Injection in vulnerable Kotlin controller', () => {
  const source = `
    package com.example.vuln
    import org.springframework.web.bind.annotation.RequestParam
    import org.springframework.web.bind.annotation.RestController
    import java.sql.Statement

    @RestController
    class VulnerableKotlinController {
      fun search(@RequestParam input: String, stmt: Statement): String {
        val query = "SELECT * FROM accounts WHERE name = " + input
        stmt.executeQuery(query)
        return "done"
      }
    }
  `;

  const ast = KotlinParser.parse(source, 'VulnerableKotlinController.kt');
  const ruleManager = new RuleManager();
  const findings = ruleManager.runAll(ast);

  const sqli = findings.find(f => f.ruleId === 'JAVA-SEC-004');
  assert(sqli, 'RuleManager must detect SQL Injection in Kotlin code');
  assert.equal(sqli.severity, 'HIGH');
  assert.equal(sqli.cwe, 'CWE-89');
});

test('RuleManager detects Command Injection in vulnerable Kotlin service', () => {
  const source = `
    package com.example.vuln
    import org.springframework.web.bind.annotation.RequestParam
    import org.springframework.web.bind.annotation.RestController

    @RestController
    class CommandService {
      fun ping(@RequestParam host: String) {
        val cmd = "ping -c 1 " + host
        Runtime.getRuntime().exec(cmd)
      }
    }
  `;

  const ast = KotlinParser.parse(source, 'CommandService.kt');
  const ruleManager = new RuleManager();
  const findings = ruleManager.runAll(ast);

  const cmdi = findings.find(f => f.ruleId === 'JAVA-SEC-003');
  assert(cmdi, 'RuleManager must detect Command Injection in Kotlin code');
  assert.equal(cmdi.severity, 'CRITICAL');
});
