import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AmqpSecurityAuditor, AMQP_SECURITY_RULES } from '../src/amqp/amqp_security_auditor.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('AMQP-SEC-001 flags dynamic routing key concatenation in rabbitTemplate', () => {
  const code = `
    import org.springframework.amqp.rabbit.core.RabbitTemplate;

    public class OrderPublisher {
      private RabbitTemplate rabbitTemplate;

      public void publishOrder(String userType, Object order) {
        rabbitTemplate.convertAndSend("orders.exchange", "order." + userType, order);
      }
    }
  `;

  const auditor = new AmqpSecurityAuditor();
  const findings = auditor.auditSource(code, 'OrderPublisher.java');

  const amqp001 = findings.filter(f => f.ruleId === 'AMQP-SEC-001');
  assert.ok(amqp001.length >= 1, `Expected AMQP-SEC-001 finding, got ${amqp001.length}`);
  assert.equal(amqp001[0].severity, 'HIGH');
  assert.equal(amqp001[0].cwe, 'CWE-940');
});

test('AMQP-SEC-001 approves routing key when strict whitelist or regex validation is present', () => {
  const code = `
    import org.springframework.amqp.rabbit.core.RabbitTemplate;
    import java.util.regex.Pattern;

    public class SafeOrderPublisher {
      private static final Pattern ROUTING_KEY_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]+$");
      private RabbitTemplate rabbitTemplate;

      public void publishOrder(String userType, Object order) {
        if (ROUTING_KEY_PATTERN.matcher(userType).matches()) {
          rabbitTemplate.convertAndSend("orders.exchange", "order." + userType, order);
        }
      }
    }
  `;

  const auditor = new AmqpSecurityAuditor();
  const findings = auditor.auditSource(code, 'SafeOrderPublisher.java');

  const amqp001 = findings.filter(f => f.ruleId === 'AMQP-SEC-001');
  assert.equal(amqp001.length, 0, 'Must NOT flag when ROUTING_KEY_PATTERN validation is present');
});

test('AMQP-SEC-002 flags channel.basicNack with requeue=true without backoff or DLQ', () => {
  const code = `
    import com.rabbitmq.client.Channel;

    public class ConsumerHandler {
      public void onError(Channel channel, long deliveryTag) throws Exception {
        channel.basicNack(deliveryTag, false, true);
      }
    }
  `;

  const auditor = new AmqpSecurityAuditor();
  const findings = auditor.auditSource(code, 'ConsumerHandler.java');

  const amqp002 = findings.filter(f => f.ruleId === 'AMQP-SEC-002');
  assert.ok(amqp002.length >= 1, 'Expected AMQP-SEC-002 finding for infinite requeue');
  assert.equal(amqp002[0].severity, 'HIGH');
  assert.equal(amqp002[0].cwe, 'CWE-835');
});

test('AMQP-SEC-002 approves channel.basicNack when retry template and backoff are configured', () => {
  const code = `
    import com.rabbitmq.client.Channel;
    import org.springframework.retry.support.RetryTemplate;

    public class SafeConsumerHandler {
      private RetryTemplate retryTemplate;

      public void handle(Channel channel, long deliveryTag) throws Exception {
        int maxAttempts = 3;
        channel.basicNack(deliveryTag, false, false);
      }
    }
  `;

  const auditor = new AmqpSecurityAuditor();
  const findings = auditor.auditSource(code, 'SafeConsumerHandler.java');

  const amqp002 = findings.filter(f => f.ruleId === 'AMQP-SEC-002');
  assert.equal(amqp002.length, 0, 'Must NOT flag when retry backoff policy is present');
});

test('AMQP-SEC-003 flags unencrypted sensitive payload transmission', () => {
  const code = `
    import org.apache.pulsar.client.api.Producer;

    public class UserTokenSender {
      public void sendSecret(Producer<byte[]> producer, byte[] userPassword) throws Exception {
        producer.newMessage().value(userPassword).send();
      }
    }
  `;

  const auditor = new AmqpSecurityAuditor();
  const findings = auditor.auditSource(code, 'UserTokenSender.java');

  const amqp003 = findings.filter(f => f.ruleId === 'AMQP-SEC-003');
  assert.ok(amqp003.length >= 1, 'Expected AMQP-SEC-003 finding for unencrypted sensitive payload');
  assert.equal(amqp003[0].severity, 'HIGH');
});

test('AMQP-SEC-003 approves sensitive payload when cryptoKeyReader encryption is configured', () => {
  const code = `
    import org.apache.pulsar.client.api.CryptoKeyReader;
    import org.apache.pulsar.client.api.Producer;

    public class SafeUserTokenSender {
      private CryptoKeyReader cryptoKeyReader;

      public void sendSecret(Producer<byte[]> producer, byte[] userPassword) throws Exception {
        producer.newMessage().value(userPassword).send();
      }
    }
  `;

  const auditor = new AmqpSecurityAuditor();
  const findings = auditor.auditSource(code, 'SafeUserTokenSender.java');

  const amqp003 = findings.filter(f => f.ruleId === 'AMQP-SEC-003');
  assert.equal(amqp003.length, 0, 'Must NOT flag when cryptoKeyReader encryption is present');
});

test('AMQP-SEC-004 flags plaintext amqp:// broker connection URL', () => {
  const code = `
    import com.rabbitmq.client.ConnectionFactory;

    public class RabbitClientConfig {
      public ConnectionFactory factory() throws Exception {
        ConnectionFactory factory = new ConnectionFactory();
        factory.setUri("amqp://guest:guest@localhost:5672/");
        return factory;
      }
    }
  `;

  const auditor = new AmqpSecurityAuditor();
  const findings = auditor.auditSource(code, 'RabbitClientConfig.java');

  const amqp004 = findings.filter(f => f.ruleId === 'AMQP-SEC-004');
  assert.ok(amqp004.length >= 1, 'Expected AMQP-SEC-004 finding for plaintext amqp:// URL');
  assert.equal(amqp004[0].severity, 'MEDIUM');
  assert.equal(amqp004[0].cwe, 'CWE-319');
});

test('AMQP auditor inspects configuration files for plaintext broker URLs', () => {
  const tmpConfigFile = path.join(ROOT_DIR, 'tests', 'temp_amqp_config.properties');
  fs.writeFileSync(tmpConfigFile, 'spring.rabbitmq.addresses=amqp://guest:guest@rabbitmq-cluster:5672/\n', 'utf8');

  const auditor = new AmqpSecurityAuditor();
  const findings = auditor.auditConfigFile(tmpConfigFile);

  assert.ok(findings.some(f => f.ruleId === 'AMQP-SEC-004'));
  fs.unlinkSync(tmpConfigFile);
});

test('AMQP auditor exports JSON and Markdown reports', () => {
  const auditor = new AmqpSecurityAuditor();
  const dummyFindings = [{
    ruleId: 'AMQP-SEC-001',
    cwe: 'CWE-940',
    name: 'Dynamic AMQP Routing Key Injection',
    severity: 'HIGH',
    filename: 'Test.java',
    line: 10,
    col: 5,
    snippet: 'rabbitTemplate.convertAndSend(exchange, key, msg)',
    message: 'Dynamic routing key injection',
    remediation: 'Validate routing keys'
  }];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_amqp_report.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_amqp_report.md');

  auditor.exportAmqpReport(dummyFindings, tmpJson, 'json');
  assert.ok(fs.existsSync(tmpJson));
  const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(parsed.subsystem, 'amqp-security-auditor');
  fs.unlinkSync(tmpJson);

  auditor.exportAmqpReport(dummyFindings, tmpMd, 'markdown');
  assert.ok(fs.existsSync(tmpMd));
  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert.ok(mdContent.includes('Apache Pulsar & RabbitMQ AMQP Security Audit Report'));
  fs.unlinkSync(tmpMd);
});
