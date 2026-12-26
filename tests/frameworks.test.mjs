import test from 'node:test';
import assert from 'node:assert/strict';
import { JavaParser } from '../src/core/java_ast_parser.mjs';
import { TaintEngine } from '../src/core/taint_engine.mjs';
import { CdiBeanGraph } from '../src/core/cdi_bean_graph.mjs';
import { CallGraph } from '../src/core/call_graph.mjs';
import { GraalvmReflectionScanner } from '../src/core/graalvm_reflection.mjs';

test('Quarkus RESTEasy Reactive parameter annotations are marked tainted', () => {
  const code = `
    package com.example.quarkus;

    import io.quarkus.resteasy.reactive.RestQuery;
    import io.quarkus.resteasy.reactive.RestPath;
    import io.quarkus.resteasy.reactive.RestHeader;
    import jakarta.ws.rs.Path;
    import jakarta.ws.rs.GET;

    @Path("/quarkus")
    public class ReactiveResource {
        @GET
        @Path("/lookup")
        public String executeQuery(
            @RestQuery String query,
            @RestPath String id,
            @RestHeader String authHeader
        ) {
            String q = query;
            String i = id;
            String h = authHeader;
            return q;
        }
    }
  `;

  const ast = JavaParser.parse(code, 'ReactiveResource.java');
  const engine = new TaintEngine(ast);
  engine.analyzeAll();

  assert.equal(engine.isVariableTaintedInMethod('executeQuery', 'query'), true);
  assert.equal(engine.isVariableTaintedInMethod('executeQuery', 'id'), true);
  assert.equal(engine.isVariableTaintedInMethod('executeQuery', 'authHeader'), true);
  assert.equal(engine.isVariableTaintedInMethod('executeQuery', 'q'), true);
  assert.equal(engine.isVariableTaintedInMethod('executeQuery', 'i'), true);
  assert.equal(engine.isVariableTaintedInMethod('executeQuery', 'h'), true);
});

test('Micronaut HTTP controller annotations are marked tainted', () => {
  const code = `
    package com.example.micronaut;

    import io.micronaut.http.annotation.Controller;
    import io.micronaut.http.annotation.Get;
    import io.micronaut.http.annotation.QueryValue;
    import io.micronaut.http.annotation.PathVariable;
    import io.micronaut.http.annotation.Body;

    @Controller("/micronaut")
    public class MicronautController {
        @Get("/search")
        public String search(
            @QueryValue String term,
            @PathVariable String section,
            @Body String payload
        ) {
            String t = term;
            String s = section;
            String p = payload;
            return t;
        }
    }
  `;

  const ast = JavaParser.parse(code, 'MicronautController.java');
  const engine = new TaintEngine(ast);
  engine.analyzeAll();

  assert.equal(engine.isVariableTaintedInMethod('search', 'term'), true);
  assert.equal(engine.isVariableTaintedInMethod('search', 'section'), true);
  assert.equal(engine.isVariableTaintedInMethod('search', 'payload'), true);
  assert.equal(engine.isVariableTaintedInMethod('search', 't'), true);
  assert.equal(engine.isVariableTaintedInMethod('search', 's'), true);
  assert.equal(engine.isVariableTaintedInMethod('search', 'p'), true);
});

test('CdiBeanGraph indexes bean scopes, @Inject fields, and resolves dependencies', () => {
  const serviceCode = `
    package com.example.service;

    import jakarta.enterprise.context.ApplicationScoped;

    @ApplicationScoped
    public class OrderServiceImpl implements OrderService {
        public void processOrder() {}
    }
  `;

  const controllerCode = `
    package com.example.controller;

    import jakarta.inject.Inject;
    import jakarta.enterprise.context.RequestScoped;
    import com.example.service.OrderService;

    @RequestScoped
    public class OrderController {
        @Inject
        private OrderService orderService;

        public void handleRequest() {
            orderService.processOrder();
        }
    }
  `;

  const serviceAst = JavaParser.parse(serviceCode, 'OrderServiceImpl.java');
  const controllerAst = JavaParser.parse(controllerCode, 'OrderController.java');

  const beanGraph = new CdiBeanGraph();
  beanGraph.addCompilationUnit(serviceAst);
  beanGraph.addCompilationUnit(controllerAst);

  const serviceBean = beanGraph.getBean('OrderServiceImpl');
  assert(serviceBean !== null);
  assert.equal(serviceBean.scope, 'ApplicationScoped');
  assert(serviceBean.interfaces.includes('OrderService'));

  const controllerBean = beanGraph.getBean('OrderController');
  assert(controllerBean !== null);
  assert.equal(controllerBean.scope, 'RequestScoped');
  assert.equal(controllerBean.injectedFields.length, 1);
  assert.equal(controllerBean.injectedFields[0].name, 'orderService');

  const resolved = beanGraph.resolveInjectedTarget('OrderController', 'orderService');
  assert(resolved !== null);
  assert.equal(resolved.className, 'OrderServiceImpl');

  const callGraph = new CallGraph();
  callGraph.addCompilationUnit(controllerAst);
  beanGraph.enrichCallGraph(callGraph);
  assert(callGraph.hasCallPath('OrderController.orderService.processOrder', 'OrderServiceImpl.processOrder'));
});

test('GraalvmReflectionScanner flags high-risk reflection configurations', () => {
  const scanner = new GraalvmReflectionScanner();
  const reflectJson = `
    [
      {
        "name": "com.example.safe.SafeDto",
        "allPublicMethods": true
      },
      {
        "name": "java.lang.Runtime",
        "allPublicMethods": true
      },
      {
        "name": "javax.naming.InitialContext",
        "allPublicConstructors": true
      },
      {
        "name": "org.apache.commons.beanutils.BeanComparator",
        "allPublicMethods": true
      },
      {
        "name": "sun.misc.Unsafe",
        "allDeclaredMethods": true
      }
    ]
  `;

  const findings = scanner.scanReflectConfigJson(reflectJson, 'META-INF/native-image/reflect-config.json');

  assert.equal(findings.length, 4); // Runtime, InitialContext, BeanComparator, Unsafe
  assert(findings.some(f => f.snippet.includes('java.lang.Runtime') && f.severity === 'CRITICAL'));
  assert(findings.some(f => f.snippet.includes('javax.naming.InitialContext') && f.severity === 'CRITICAL'));
  assert(findings.some(f => f.snippet.includes('BeanComparator') && f.severity === 'HIGH'));
  assert(findings.some(f => f.snippet.includes('sun.misc.Unsafe') && f.severity === 'CRITICAL'));
});
