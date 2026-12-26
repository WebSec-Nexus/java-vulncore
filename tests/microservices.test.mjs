import test from 'node:test';
import assert from 'node:assert/strict';
import { MicroserviceTracer } from '../src/microservices/microservice_tracer.mjs';
import { DistributedCallGraph } from '../src/microservices/distributed_call_graph.mjs';
import { JavaParser } from '../src/core/java_ast_parser.mjs';

test('MicroserviceTracer indexes OpenFeign client interfaces and REST endpoints', () => {
  const feignCode = `
    package com.example.client;
    import org.springframework.cloud.openfeign.FeignClient;
    import org.springframework.web.bind.annotation.GetMapping;
    import org.springframework.web.bind.annotation.PathVariable;

    @FeignClient(name = "billing-service")
    public interface BillingClient {
        @GetMapping("/billing/{account}")
        String getInvoice(@PathVariable("account") String account);
    }
  `;

  const controllerCode = `
    package com.example.controller;
    import org.springframework.web.bind.annotation.RestController;
    import org.springframework.web.bind.annotation.RequestMapping;
    import org.springframework.web.bind.annotation.GetMapping;
    import org.springframework.web.bind.annotation.PathVariable;

    @RestController
    @RequestMapping("/billing")
    public class BillingController {
        @GetMapping("/{account}")
        public String getInvoice(@PathVariable("account") String account) {
            return "Invoice for " + account;
        }
    }
  `;

  const tracer = new MicroserviceTracer();
  const feignAst = JavaParser.parse(feignCode, 'BillingClient.java');
  const controllerAst = JavaParser.parse(controllerCode, 'BillingController.java');

  tracer.indexCompilationUnit(feignAst, 'order-service');
  tracer.indexCompilationUnit(controllerAst, 'billing-service');

  assert(tracer.feignClients.has('BillingClient'), 'Must index BillingClient Feign interface');
  const endpoints = Array.from(tracer.restEndpoints.keys());
  assert(endpoints.some(e => e.includes('/billing')), 'Must index /billing endpoint');
});

test('MicroserviceTracer indexes Kafka message listeners and producers', () => {
  const listenerCode = `
    package com.example.events;
    import org.springframework.kafka.annotation.KafkaListener;
    import org.springframework.stereotype.Service;

    @Service
    public class OrderEventListener {
        @KafkaListener(topics = "order-created")
        public void onOrderCreated(String eventPayload) {
            System.out.println("Processing " + eventPayload);
        }
    }
  `;

  const producerCode = `
    package com.example.order;
    import org.springframework.kafka.core.KafkaTemplate;
    import org.springframework.stereotype.Service;

    @Service
    public class OrderService {
        private KafkaTemplate<String, String> kafkaTemplate;

        public void submitOrder(String orderId) {
            kafkaTemplate.send("order-created", orderId);
        }
    }
  `;

  const tracer = new MicroserviceTracer();
  const lAst = JavaParser.parse(listenerCode, 'OrderEventListener.java');
  const pAst = JavaParser.parse(producerCode, 'OrderService.java');

  tracer.indexCompilationUnit(lAst, 'notification-service');
  tracer.indexCompilationUnit(pAst, 'order-service');

  assert(tracer.messageListeners.has('order-created'), 'Must register KafkaListener for order-created topic');
  assert.equal(tracer.messageProducers.length, 1, 'Must register KafkaTemplate.send producer');
  assert.equal(tracer.messageProducers[0].topic, 'order-created');
});

test('DistributedCallGraph traces cross-service Kafka taint reaching dangerous sink', () => {
  const producerCode = `
    package com.service.checkout;
    import org.springframework.web.bind.annotation.RequestParam;
    import org.springframework.web.bind.annotation.RestController;
    import org.springframework.kafka.core.KafkaTemplate;

    @RestController
    public class CheckoutController {
        private KafkaTemplate<String, String> kafkaTemplate;

        public void checkout(@RequestParam String rawPayload) {
            kafkaTemplate.send("payment-topic", rawPayload);
        }
    }
  `;

  const consumerCode = `
    package com.service.payment;
    import org.springframework.kafka.annotation.KafkaListener;
    import org.springframework.stereotype.Service;
    import java.sql.Statement;

    @Service
    public class PaymentProcessor {
        private Statement stmt;

        @KafkaListener(topics = "payment-topic")
        public void processPayment(String untrustedPayload) throws Exception {
            String sql = "INSERT INTO logs VALUES ('" + untrustedPayload + "')";
            stmt.executeQuery(sql);
        }
    }
  `;

  const graph = new DistributedCallGraph();
  const prodAst = JavaParser.parse(producerCode, 'CheckoutController.java');
  const consAst = JavaParser.parse(consumerCode, 'PaymentProcessor.java');

  graph.addCompilationUnit(prodAst, 'checkout-service');
  graph.addCompilationUnit(consAst, 'payment-service');

  const edges = graph.buildDistributedGraph();
  assert(edges.length > 0, 'Must construct distributed edge between checkout and payment services');

  const findings = graph.traceDistributedTaint();
  assert(findings.length > 0, 'Must detect distributed taint flowing into dangerous SQL sink');

  const distFinding = findings[0];
  assert.equal(distFinding.ruleId, 'DIST-SEC-001');
  assert.equal(distFinding.severity, 'CRITICAL');
  assert(distFinding.distributedTrace, 'Must contain distributedTrace metadata');
  assert.equal(distFinding.distributedTrace.originService, 'checkout-service');
  assert.equal(distFinding.distributedTrace.targetService, 'payment-service');
});
