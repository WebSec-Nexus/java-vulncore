import test from 'node:test';
import assert from 'node:assert/strict';
import { JavaParser, ASTNodeType } from '../src/core/java_ast_parser.mjs';

test('JavaParser parses Spring controller class and methods', () => {
  const code = `
    package com.example.web;
    import org.springframework.web.bind.annotation.*;
    import java.io.*;

    @RestController
    @RequestMapping("/users")
    public class UserController {
        @GetMapping("/{id}")
        public String getUser(@PathVariable("id") String id) {
            String query = "SELECT * FROM users WHERE id = " + id;
            return query;
        }
    }
  `;

  const ast = JavaParser.parse(code, 'UserController.java');
  assert.equal(ast.type, ASTNodeType.COMPILATION_UNIT);
  assert.equal(ast.package, 'com.example.web');
  assert.equal(ast.imports.length, 2);

  const type = ast.types[0];
  assert.equal(type.name, 'UserController');
  assert.equal(type.kind, 'class');
  assert.equal(type.annotations.length, 2);
  assert.equal(type.annotations[0].name, 'RestController');

  const method = type.methods[0];
  assert.equal(method.name, 'getUser');
  assert.equal(method.parameters.length, 1);
  assert.equal(method.parameters[0].name, 'id');
  assert.equal(method.parameters[0].annotations[0].name, 'PathVariable');

  const varDecl = method.body.statements[0];
  assert.equal(varDecl.type, ASTNodeType.VARIABLE_DECLARATION);
  assert.equal(varDecl.name, 'query');
  assert.equal(varDecl.initializer.type, ASTNodeType.BINARY_EXPRESSION);

  const retStmt = method.body.statements[1];
  assert.equal(retStmt.type, ASTNodeType.RETURN_STATEMENT);
  assert.equal(retStmt.argument.name, 'query');
});

test('JavaParser handles Java 17+ record and try-with-resources', () => {
  const code = `
    public record UserDto(String username, int roleId) {}

    public class FileService {
        public void readFile(String path) {
            try (FileInputStream fis = new FileInputStream(path)) {
                fis.read();
            } catch (IOException e) {
                e.printStackTrace();
            }
        }
    }
  `;

  const ast = JavaParser.parse(code, 'RecordTest.java');
  assert.equal(ast.types.length, 2);

  const recordType = ast.types[0];
  assert.equal(recordType.kind, 'record');
  assert.equal(recordType.name, 'UserDto');
  assert.equal(recordType.recordComponents.length, 2);

  const classType = ast.types[1];
  const method = classType.methods[0];
  const tryStmt = method.body.statements[0];
  assert.equal(tryStmt.type, ASTNodeType.TRY_STATEMENT);
  assert.equal(tryStmt.resources.length, 1);
  assert.equal(tryStmt.catchClauses.length, 1);
});

test('JavaParser parses lambda expressions (single param, zero param, multi-param, block body)', () => {
  const code = `
    public class LambdaTest {
        public void testLambdas() {
            Runnable r1 = () -> System.out.println("zero");
            Function<String, Integer> f1 = x -> x.length();
            BiFunction<Integer, Integer, Integer> f2 = (a, b) -> a + b;
            Consumer<String> c1 = (String msg) -> {
                System.out.println(msg);
            };
            list.forEach(item -> process(item));
        }
    }
  `;

  const ast = JavaParser.parse(code, 'LambdaTest.java');
  const method = ast.types[0].methods[0];
  const stmts = method.body.statements;

  // 1. () -> ...
  const r1 = stmts[0];
  assert.equal(r1.initializer.type, ASTNodeType.LAMBDA);
  assert.equal(r1.initializer.parameters.length, 0);

  // 2. x -> ...
  const f1 = stmts[1];
  assert.equal(f1.initializer.type, ASTNodeType.LAMBDA);
  assert.equal(f1.initializer.parameters.length, 1);
  assert.equal(f1.initializer.parameters[0].name, 'x');

  // 3. (a, b) -> ...
  const f2 = stmts[2];
  assert.equal(f2.initializer.type, ASTNodeType.LAMBDA);
  assert.equal(f2.initializer.parameters.length, 2);
  assert.equal(f2.initializer.parameters[0].name, 'a');
  assert.equal(f2.initializer.parameters[1].name, 'b');

  // 4. (String msg) -> { ... }
  const c1 = stmts[3];
  assert.equal(c1.initializer.type, ASTNodeType.LAMBDA);
  assert.equal(c1.initializer.body.type, ASTNodeType.BLOCK_STATEMENT);

  // 5. list.forEach(item -> process(item))
  const invocationStmt = stmts[4];
  assert.equal(invocationStmt.expression.type, ASTNodeType.METHOD_INVOCATION);
  const lambdaArg = invocationStmt.expression.arguments[0];
  assert.equal(lambdaArg.type, ASTNodeType.LAMBDA);
  assert.equal(lambdaArg.parameters[0].name, 'item');
});

test('JavaParser parses method references :: and enum declarations with constants', () => {
  const code = `
    public enum Priority {
        LOW,
        MEDIUM("MED"),
        HIGH("HI", 100);

        private String label;
        Priority(String label) { this.label = label; }
        public String getLabel() { return this.label; }
    }

    public class MethodRefTest {
        public void testRef() {
            Function<String, String> f = String::valueOf;
            Consumer<String> p = System.out::println;
        }
    }
  `;

  const ast = JavaParser.parse(code, 'EnumRefTest.java');
  assert.equal(ast.types.length, 2);

  // Enum tests
  const enumType = ast.types[0];
  assert.equal(enumType.kind, 'enum');
  assert.equal(enumType.name, 'Priority');
  assert.equal(enumType.constants.length, 3);
  assert.equal(enumType.constants[0].name, 'LOW');
  assert.equal(enumType.constants[1].name, 'MEDIUM');
  assert.equal(enumType.constants[1].arguments.length, 1);
  assert.equal(enumType.constants[2].name, 'HIGH');
  assert.equal(enumType.constants[2].arguments.length, 2);
  assert(enumType.methods.length >= 2);

  // Method reference tests
  const classType = ast.types[1];
  const method = classType.methods[0];
  const var1 = method.body.statements[0];
  assert.equal(var1.initializer.type, ASTNodeType.METHOD_REFERENCE);
  assert.equal(var1.initializer.target.name, 'String');
  assert.equal(var1.initializer.methodName, 'valueOf');

  const var2 = method.body.statements[1];
  assert.equal(var2.initializer.type, ASTNodeType.METHOD_REFERENCE);
  assert.equal(var2.initializer.methodName, 'println');
});

test('JavaParser parses interface declarations with abstract and default methods', () => {
  const code = `
    public interface PaymentGateway extends BaseGateway {
        void processPayment(double amount);
        default boolean isHealthy() {
            return true;
        }
    }
  `;

  const ast = JavaParser.parse(code, 'PaymentGateway.java');
  const iface = ast.types[0];
  assert.equal(iface.kind, 'interface');
  assert.equal(iface.name, 'PaymentGateway');
  assert.equal(iface.implements.length, 1);
  assert.equal(iface.implements[0], 'BaseGateway');
  assert.equal(iface.methods.length, 2);
  assert.equal(iface.methods[0].name, 'processPayment');
  assert.equal(iface.methods[0].body, null);
  assert.equal(iface.methods[1].name, 'isHealthy');
  assert.notEqual(iface.methods[1].body, null);
});
