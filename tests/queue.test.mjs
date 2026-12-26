import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { QueueSecurityVerifier, QUEUE_SECURITY_RULES } from '../src/queue/queue_security_verifier.mjs';

test('QUEUE-SEC-001 flags channel.basicReject with requeue=true', () => {
  const verifier = new QueueSecurityVerifier();
  const javaCode = `
    public class OrderConsumer implements ChannelAwareMessageListener {
      @Override
      public void onMessage(Message message, Channel channel) throws Exception {
        try {
          processOrder(message);
        } catch (Exception e) {
          channel.basicReject(message.getMessageProperties().getDeliveryTag(), true);
        }
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'OrderConsumer.java');
  const f = findings.find(x => x.ruleId === 'QUEUE-SEC-001');
  assert.ok(f, 'Should flag basicReject with requeue=true');
  assert.equal(f.severity, 'HIGH');
});

test('QUEUE-SEC-001 approves channel.basicReject with requeue=false', () => {
  const verifier = new QueueSecurityVerifier();
  const javaCode = `
    public class SafeOrderConsumer implements ChannelAwareMessageListener {
      @Override
      public void onMessage(Message message, Channel channel) throws Exception {
        try {
          processOrder(message);
        } catch (Exception e) {
          channel.basicReject(message.getMessageProperties().getDeliveryTag(), false);
        }
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafeOrderConsumer.java');
  const f = findings.filter(x => x.ruleId === 'QUEUE-SEC-001');
  assert.equal(f.length, 0, 'requeue=false should not be flagged');
});

test('QUEUE-SEC-001 flags Pulsar consumer without DeadLetterPolicy', () => {
  const verifier = new QueueSecurityVerifier();
  const javaCode = `
    public class PulsarOrderConsumer {
      public Consumer<OrderEvent> subscribe(PulsarClient client) throws Exception {
        return client.newConsumer()
            .topic("order-topic")
            .subscriptionName("order-sub")
            .subscribe();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'PulsarOrderConsumer.java');
  const f = findings.find(x => x.ruleId === 'QUEUE-SEC-001');
  assert.ok(f, 'Should flag Pulsar consumer missing DeadLetterPolicy');
});

test('QUEUE-SEC-001 approves Pulsar consumer with DeadLetterPolicy', () => {
  const verifier = new QueueSecurityVerifier();
  const javaCode = `
    public class SafePulsarOrderConsumer {
      public Consumer<OrderEvent> subscribe(PulsarClient client) throws Exception {
        return client.newConsumer()
            .topic("order-topic")
            .subscriptionName("order-sub")
            .deadLetterPolicy(DeadLetterPolicy.builder().maxRedeliverCount(3).build())
            .subscribe();
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafePulsarOrderConsumer.java');
  const f = findings.filter(x => x.ruleId === 'QUEUE-SEC-001');
  assert.equal(f.length, 0, 'Pulsar consumer with DeadLetterPolicy should not be flagged');
});

test('QUEUE-SEC-003 flags financial transaction listener without idempotency verification', () => {
  const verifier = new QueueSecurityVerifier();
  const javaCode = `
    public class PaymentListener implements MessageListener {
      public void payment(PaymentEvent event) {
        accountService.transfer(event.getFrom(), event.getTo(), event.getAmount());
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'PaymentListener.java');
  const f = findings.find(x => x.ruleId === 'QUEUE-SEC-003');
  assert.ok(f, 'Should flag missing idempotency in transactional consumer');
});

test('QUEUE-SEC-003 approves financial transaction listener with idempotency guard', () => {
  const verifier = new QueueSecurityVerifier();
  const javaCode = `
    public class SafePaymentListener implements MessageListener {
      public void payment(PaymentEvent event) {
        if (!idempotentStore.checkAndSet(event.getIdempotencyKey())) {
          return;
        }
        accountService.transfer(event.getFrom(), event.getTo(), event.getAmount());
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafePaymentListener.java');
  const f = findings.filter(x => x.ruleId === 'QUEUE-SEC-003');
  assert.equal(f.length, 0, 'Idempotent listener should not be flagged');
});

test('QUEUE-SEC-004 flags unencrypted sensitive payload forwarding to DLQ', () => {
  const verifier = new QueueSecurityVerifier();
  const javaCode = `
    public class InsecureDlqRecoverer {
      public void republishMessage(Message msg, String password) {
        dlqTemplate.send("dlq-topic", msg);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'InsecureDlqRecoverer.java');
  const f = findings.find(x => x.ruleId === 'QUEUE-SEC-004');
  assert.ok(f, 'Should flag cleartext sensitive payload DLQ routing');
});

test('auditConfigFile detects default-requeue-rejected=true in rabbitmq config', () => {
  const verifier = new QueueSecurityVerifier();
  const tmpFile = path.join('tmp', 'test-rabbit-app.properties');
  fs.mkdirSync('tmp', { recursive: true });
  fs.writeFileSync(tmpFile, `
spring.rabbitmq.listener.simple.default-requeue-rejected=true
  `, 'utf8');

  try {
    const findings = verifier.auditConfigFile(tmpFile);
    assert.ok(findings.some(f => f.ruleId === 'QUEUE-SEC-001'), 'Should flag default-requeue-rejected=true');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('auditSource handles Kotlin consumer code correctly', () => {
  const verifier = new QueueSecurityVerifier();
  const ktCode = `
    class KotlinRabbitConsumer {
      fun handle(channel: Channel, tag: Long) {
        channel.basicReject(tag, true)
      }
    }
  `;
  const findings = verifier.auditSource(ktCode, 'KotlinRabbitConsumer.kt');
  assert.ok(findings.some(f => f.ruleId === 'QUEUE-SEC-001'));
});

test('exportQueueReport exports valid JSON and Markdown reports', () => {
  const verifier = new QueueSecurityVerifier();
  const findings = [{
    ruleId: 'QUEUE-SEC-001',
    cwe: 'CWE-835',
    name: 'Poison Pill Loop',
    severity: 'HIGH',
    filename: 'RabbitConsumer.java',
    line: 18,
    col: 1,
    snippet: 'channel.basicReject(tag, true)',
    message: 'basicReject with requeue=true',
    remediation: 'Set requeue=false'
  }];

  const jsonOut = path.join('tmp', 'queue-report.json');
  const mdOut = path.join('tmp', 'queue-report.md');

  try {
    verifier.exportQueueReport(findings, jsonOut, 'json');
    assert.ok(fs.existsSync(jsonOut));
    const jsonContent = JSON.parse(fs.readFileSync(jsonOut, 'utf8'));
    assert.equal(jsonContent.summary.high, 1);

    verifier.exportQueueReport(findings, mdOut, 'markdown');
    assert.ok(fs.existsSync(mdOut));
    const mdContent = fs.readFileSync(mdOut, 'utf8');
    assert.ok(mdContent.includes('QUEUE-SEC-001'));
  } finally {
    if (fs.existsSync(jsonOut)) fs.unlinkSync(jsonOut);
    if (fs.existsSync(mdOut)) fs.unlinkSync(mdOut);
  }
});

test('auditFile returns empty array on nonexistent file', () => {
  const verifier = new QueueSecurityVerifier();
  assert.deepEqual(verifier.auditFile('nonexistent-queue.java'), []);
});
