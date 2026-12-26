import test from 'node:test';
import assert from 'node:assert/strict';
import { JavaParser } from '../src/core/java_ast_parser.mjs';
import { TaintEngine } from '../src/core/taint_engine.mjs';
import { CallGraph } from '../src/core/call_graph.mjs';

test('TaintEngine detects parameter sources and propagates taint', () => {
  const code = `
    public class TestController {
        public void execute(@RequestParam("data") String data) {
            String sanitized = "fixed";
            String cmd = "sh -c " + data;
            String alias = cmd;
        }
    }
  `;

  const ast = JavaParser.parse(code, 'TestController.java');
  const engine = new TaintEngine(ast);
  engine.analyzeAll();

  assert.equal(engine.isVariableTaintedInMethod('execute', 'data'), true);
  assert.equal(engine.isVariableTaintedInMethod('execute', 'cmd'), true);
  assert.equal(engine.isVariableTaintedInMethod('execute', 'alias'), true);
  assert.equal(engine.isVariableTaintedInMethod('execute', 'sanitized'), false);
});

test('TaintEngine detects sanitization via conditional checks', () => {
  const code = `
    public class PathController {
        public void handleFile(String userPath) {
            File f = new File(userPath);
            if (f.getCanonicalPath().startsWith("/var/app/data")) {
                // sanitized branch
                String safe = userPath;
            }
        }
    }
  `;

  const ast = JavaParser.parse(code, 'PathController.java');
  const engine = new TaintEngine(ast);
  engine.analyzeAll();

  assert.equal(engine.isVariableSanitizedInMethod('handleFile', 'userPath'), true);
});

test('CallGraph traces caller and callee relationships', () => {
  const code = `
    public class OrderService {
        public void processOrder() {
            validate();
            chargeCard();
        }

        public void validate() {}
        public void chargeCard() {}
    }
  `;

  const ast = JavaParser.parse(code, 'OrderService.java');
  const cg = new CallGraph();
  cg.addCompilationUnit(ast);

  assert.equal(cg.hasCallPath('OrderService.processOrder', 'validate'), true);
  assert.equal(cg.hasCallPath('OrderService.processOrder', 'chargeCard'), true);
  assert.equal(cg.hasCallPath('OrderService.validate', 'chargeCard'), false);
});

test('TaintEngine tracks inter-procedural return value taint across methods', () => {
  const code = `
    public class ServiceController {
        public String getPayload(HttpServletRequest req) {
            return req.getParameter("data");
        }

        public void process(HttpServletRequest req) {
            String p = getPayload(req);
            String safe = "fixed";
        }
    }
  `;

  const ast = JavaParser.parse(code, 'ServiceController.java');
  const engine = new TaintEngine(ast);
  engine.analyzeAll();

  assert.equal(engine.methodReturnTainted.get('getPayload'), true);
  assert.equal(engine.isVariableTaintedInMethod('process', 'p'), true);
  assert.equal(engine.isVariableTaintedInMethod('process', 'safe'), false);
});

test('TaintEngine propagates taint through StringBuilder and ProcessBuilder builder chains', () => {
  const code = `
    public class BuilderController {
        public void buildCmd(@RequestParam("input") String input) {
            StringBuilder sb = new StringBuilder();
            sb.append("sh -c ").append(input);

            ProcessBuilder pb = new ProcessBuilder();
            pb.command("bash", "-c", input);
        }
    }
  `;

  const ast = JavaParser.parse(code, 'BuilderController.java');
  const engine = new TaintEngine(ast);
  engine.analyzeAll();

  assert.equal(engine.isVariableTaintedInMethod('buildCmd', 'sb'), true);
  assert.equal(engine.isVariableTaintedInMethod('buildCmd', 'pb'), true);
});
