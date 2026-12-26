import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  MqttSecurityVerifier,
  MQTT_SECURITY_RULES,
  auditMqtt,
  exportMqttReport
} from '../src/mqtt/mqtt_security_verifier.mjs';

// ==========================================
// 1. MQTT-SEC-001 (CWE-940, CRITICAL) - Topic Injection
// ==========================================

test('MQTT-SEC-001 flags dynamic topic concatenation in Eclipse Paho subscribe()', () => {
  const verifier = new MqttSecurityVerifier();
  const javaCode = `
    import org.eclipse.paho.client.mqttv3.MqttClient;

    public class TelemetrySubscriber {
      public void subscribeTenant(MqttClient client, String tenantId) throws Exception {
        String topic = "sensors/" + tenantId + "/telemetry";
        client.subscribe(topic);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'TelemetrySubscriber.java');
  const f = findings.find(x => x.ruleId === 'MQTT-SEC-001');
  assert.ok(f, 'Should detect unvalidated topic concatenation');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-940');
});

test('MQTT-SEC-001 approves topic subscription when validateTopic is used', () => {
  const verifier = new MqttSecurityVerifier();
  const javaCode = `
    import org.eclipse.paho.client.mqttv3.MqttClient;
    import org.eclipse.paho.client.mqttv3.MqttTopic;

    public class SafeSubscriber {
      public void subscribeTenant(MqttClient client, String tenantId) throws Exception {
        String topic = "sensors/" + tenantId.replace("+", "").replace("#", "") + "/telemetry";
        MqttTopic.validateTopic(topic, true);
        client.subscribe(topic);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SafeSubscriber.java');
  const f = findings.find(x => x.ruleId === 'MQTT-SEC-001');
  assert.equal(f, undefined, 'Should not flag validated topic');
});

test('MQTT-SEC-001 flags Kotlin string template in HiveMQ subscribeWith', () => {
  const verifier = new MqttSecurityVerifier();
  const ktCode = `
    import com.hivemq.client.mqtt.mqtt5.Mqtt5BlockingClient

    class KotlinMqttSubscriber {
      fun listen(client: Mqtt5BlockingClient, userFilter: String) {
        client.subscribeWith()
          .topicFilter("events/\${userFilter}/#")
          .send()
      }
    }
  `;
  const findings = verifier.auditSource(ktCode, 'KotlinMqttSubscriber.kt');
  const f = findings.find(x => x.ruleId === 'MQTT-SEC-001');
  assert.ok(f, 'Should detect dynamic topic filter in Kotlin');
});

// ==========================================
// 2. MQTT-SEC-002 (CWE-400, HIGH) - Insecure Clean Session
// ==========================================

test('MQTT-SEC-002 flags setCleanSession(false) with Long.MAX_VALUE in Java', () => {
  const verifier = new MqttSecurityVerifier();
  const javaCode = `
    import org.eclipse.paho.client.mqttv3.MqttConnectOptions;

    public class ConnectionFactory {
      public MqttConnectOptions createOptions() {
        MqttConnectOptions options = new MqttConnectOptions();
        options.setCleanSession(false);
        long sessionExpiryInterval = Long.MAX_VALUE;
        return options;
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'ConnectionFactory.java');
  const f = findings.find(x => x.ruleId === 'MQTT-SEC-002');
  assert.ok(f, 'Should detect insecure persistent clean session');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-400');
});

test('MQTT-SEC-002 flags unlimited max-queued-messages in hivemq.xml', () => {
  const verifier = new MqttSecurityVerifier();
  const tmpXml = path.join(process.cwd(), 'tests', 'temp_hivemq.xml');
  fs.writeFileSync(tmpXml, '<hivemq><mqtt><max-queued-messages>0</max-queued-messages></mqtt></hivemq>\n', 'utf8');

  try {
    const findings = verifier.auditConfigFile(tmpXml);
    const f = findings.find(x => x.ruleId === 'MQTT-SEC-002');
    assert.ok(f, 'Should flag unlimited queued messages in hivemq.xml');
  } finally {
    if (fs.existsSync(tmpXml)) fs.unlinkSync(tmpXml);
  }
});

// ==========================================
// 3. MQTT-SEC-003 (CWE-319, HIGH) - Plaintext Transport
// ==========================================

test('MQTT-SEC-003 flags tcp://1883 plaintext broker URL in Java', () => {
  const verifier = new MqttSecurityVerifier();
  const javaCode = `
    import org.eclipse.paho.client.mqttv3.MqttClient;

    public class InsecureClientFactory {
      public MqttClient buildClient() throws Exception {
        return new MqttClient("tcp://broker.hivemq.com:1883", "clientId123");
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'InsecureClientFactory.java');
  const f = findings.find(x => x.ruleId === 'MQTT-SEC-003');
  assert.ok(f, 'Should detect plaintext port 1883 connection');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-319');
});

test('MQTT-SEC-003 flags plaintext port 1883 and allow_anonymous true in mosquitto.conf', () => {
  const verifier = new MqttSecurityVerifier();
  const tmpConf = path.join(process.cwd(), 'tests', 'temp_mosquitto.conf');
  fs.writeFileSync(tmpConf, 'listener 1883\nallow_anonymous true\n', 'utf8');

  try {
    const findings = verifier.auditConfigFile(tmpConf);
    const plainF = findings.find(x => x.ruleId === 'MQTT-SEC-003' && x.message.includes('1883'));
    const anonF = findings.find(x => x.ruleId === 'MQTT-SEC-003' && x.message.includes('anonymous'));
    assert.ok(plainF, 'Should flag port 1883 in mosquitto.conf');
    assert.ok(anonF, 'Should flag allow_anonymous true in mosquitto.conf');
  } finally {
    if (fs.existsSync(tmpConf)) fs.unlinkSync(tmpConf);
  }
});

// ==========================================
// 4. MQTT-SEC-004 (CWE-345, MEDIUM) - Missing Payload Signature
// ==========================================

test('MQTT-SEC-004 flags sensitive payment payload published without signature', () => {
  const verifier = new MqttSecurityVerifier();
  const javaCode = `
    import org.eclipse.paho.client.mqttv3.MqttClient;
    import org.eclipse.paho.client.mqttv3.MqttMessage;

    public class PaymentPublisher {
      public void sendPayment(MqttClient client, byte[] paymentCommandPayload) throws Exception {
        MqttMessage msg = new MqttMessage(paymentCommandPayload);
        client.publish("admin/payment/execute", msg);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'PaymentPublisher.java');
  const f = findings.find(x => x.ruleId === 'MQTT-SEC-004');
  assert.ok(f, 'Should detect unsigned payment payload');
  assert.equal(f.severity, 'MEDIUM');
  assert.equal(f.cwe, 'CWE-345');
});

test('MQTT-SEC-004 approves payload when sign() is applied', () => {
  const verifier = new MqttSecurityVerifier();
  const javaCode = `
    import org.eclipse.paho.client.mqttv3.MqttClient;
    import org.eclipse.paho.client.mqttv3.MqttMessage;

    public class SignedPaymentPublisher {
      public void sendPayment(MqttClient client, byte[] paymentCommandPayload) throws Exception {
        byte[] signed = sign(paymentCommandPayload);
        MqttMessage msg = new MqttMessage(signed);
        client.publish("admin/payment/execute", msg);
      }
    }
  `;
  const findings = verifier.auditSource(javaCode, 'SignedPaymentPublisher.java');
  const f = findings.find(x => x.ruleId === 'MQTT-SEC-004');
  assert.equal(f, undefined, 'Should not flag digitally signed payload');
});

// ==========================================
// 5. Exporter & Helper APIs
// ==========================================

test('MqttSecurityVerifier exports JSON and Markdown reports', () => {
  const dummyFindings = [
    {
      ruleId: 'MQTT-SEC-001',
      cwe: 'CWE-940',
      name: 'Dynamic Topic Filter Injection',
      severity: 'CRITICAL',
      filename: 'MqttService.java',
      line: 15,
      snippet: 'client.subscribe(topic);',
      message: 'Unvalidated topic',
      remediation: 'Validate topic paths'
    }
  ];

  const tmpJson = path.join(process.cwd(), 'tests', 'temp_mqtt_report.json');
  const tmpMd = path.join(process.cwd(), 'tests', 'temp_mqtt_report.md');

  try {
    exportMqttReport(dummyFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(parsed.subsystem, 'mqtt-security-verifier');
    assert.equal(parsed.totalFindings, 1);

    exportMqttReport(dummyFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('# Eclipse Mosquitto & HiveMQ MQTT Client Broker Security Audit Report'));
    assert.ok(mdContent.includes('MQTT-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});

test('auditMqtt helper audits file and directory cleanly', () => {
  const results = auditMqtt(path.join(process.cwd(), 'tests', 'fixtures', 'vulnerable'));
  assert.ok(Array.isArray(results));
});
