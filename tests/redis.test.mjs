import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RedisSecurityVerifier, REDIS_SECURITY_RULES } from '../src/redis/redis_security_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('REDIS-SEC-001 flags dynamic string concatenation in jedis.eval()', () => {
  const code = `
    import redis.clients.jedis.Jedis;

    public class DynamicRedisService {
      public void runScript(Jedis jedis, String userInput) {
        String script = "return redis.call('get', '" + userInput + "')";
        jedis.eval(script);
      }
    }
  `;

  const verifier = new RedisSecurityVerifier();
  const findings = verifier.auditSource(code, 'DynamicRedisService.java');

  const red001 = findings.filter(f => f.ruleId === 'REDIS-SEC-001');
  assert.ok(red001.length >= 1, `Expected REDIS-SEC-001 finding, got ${red001.length}`);
  assert.equal(red001[0].severity, 'HIGH');
  assert.equal(red001[0].cwe, 'CWE-89');
});

test('REDIS-SEC-001 approves parameterized Lua script via DefaultRedisScript', () => {
  const code = `
    import org.springframework.data.redis.core.StringRedisTemplate;
    import org.springframework.data.redis.core.script.DefaultRedisScript;
    import java.util.Collections;

    public class SafeRedisService {
      public void runScript(StringRedisTemplate redisTemplate, String userInput) {
        DefaultRedisScript<String> script = new DefaultRedisScript<>("return redis.call('get', KEYS[1])", String.class);
        redisTemplate.execute(script, Collections.singletonList(userInput));
      }
    }
  `;

  const verifier = new RedisSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeRedisService.java');

  const red001 = findings.filter(f => f.ruleId === 'REDIS-SEC-001');
  assert.equal(red001.length, 0, 'Must NOT flag when parameterized script with KEYS is used');
});

test('REDIS-SEC-002 flags Redisson lock with fixed lease time disabling watchdog', () => {
  const code = `
    import org.redisson.api.RLock;
    import org.redisson.api.RedissonClient;
    import java.util.concurrent.TimeUnit;

    public class OrderLockService {
      public void processOrder(RedissonClient redisson, String orderId) {
        RLock lock = redisson.getLock("order:" + orderId);
        lock.lock(10, TimeUnit.SECONDS);
        try {
          // business logic
        } finally {
          lock.unlock();
        }
      }
    }
  `;

  const verifier = new RedisSecurityVerifier();
  const findings = verifier.auditSource(code, 'OrderLockService.java');

  const red002 = findings.filter(f => f.ruleId === 'REDIS-SEC-002');
  assert.ok(red002.length >= 1, `Expected REDIS-SEC-002 finding, got ${red002.length}`);
  assert.equal(red002[0].severity, 'HIGH');
  assert.equal(red002[0].cwe, 'CWE-667');
});

test('REDIS-SEC-002 approves Redisson lock() with default watchdog auto-renewal and finally unlock', () => {
  const code = `
    import org.redisson.api.RLock;
    import org.redisson.api.RedissonClient;

    public class SafeOrderLockService {
      public void processOrder(RedissonClient redisson, String orderId) {
        RLock lock = redisson.getLock("order:" + orderId);
        lock.lock();
        try {
          // business logic safely guarded by watchdog
        } finally {
          lock.unlock();
        }
      }
    }
  `;

  const verifier = new RedisSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeOrderLockService.java');

  const red002 = findings.filter(f => f.ruleId === 'REDIS-SEC-002');
  assert.equal(red002.length, 0, 'Must NOT flag when lock() is used with finally unlock');
});

test('REDIS-SEC-003 flags plaintext redis:// and disabled SSL in config', () => {
  const tmpConfig = path.join(ROOT_DIR, 'temp_redis_vuln.properties');
  fs.writeFileSync(tmpConfig, 'spring.data.redis.url=redis://redis-prod.internal:6379\nspring.data.redis.ssl.enabled=false\n', 'utf8');

  try {
    const verifier = new RedisSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpConfig);

    const red003 = findings.filter(f => f.ruleId === 'REDIS-SEC-003');
    assert.ok(red003.length >= 1, `Expected REDIS-SEC-003 finding, got ${red003.length}`);
    assert.equal(red003[0].severity, 'MEDIUM');
    assert.equal(red003[0].cwe, 'CWE-319');
  } finally {
    if (fs.existsSync(tmpConfig)) fs.unlinkSync(tmpConfig);
  }
});

test('REDIS-SEC-004 flags reactiveRedisTemplate.keys("*") wildcard scan', () => {
  const code = `
    import org.springframework.data.redis.core.ReactiveRedisTemplate;
    import reactor.core.publisher.Flux;

    public class ReactiveRedisScanner {
      public Flux<String> scanAll(ReactiveRedisTemplate<String, String> reactiveRedisTemplate) {
        return reactiveRedisTemplate.keys("*");
      }
    }
  `;

  const verifier = new RedisSecurityVerifier();
  const findings = verifier.auditSource(code, 'ReactiveRedisScanner.java');

  const red004 = findings.filter(f => f.ruleId === 'REDIS-SEC-004');
  assert.ok(red004.length >= 1, `Expected REDIS-SEC-004 finding, got ${red004.length}`);
  assert.equal(red004[0].severity, 'MEDIUM');
  assert.equal(red004[0].cwe, 'CWE-400');
});

test('RedisSecurityVerifier exports JSON and Markdown reports', () => {
  const verifier = new RedisSecurityVerifier();
  const sampleFindings = [
    {
      ruleId: 'REDIS-SEC-001',
      cwe: 'CWE-89',
      name: 'Redis Command Injection via Dynamic String Concatenation & Raw EVAL',
      severity: 'HIGH',
      filename: 'RedisDao.java',
      line: 42,
      col: 1,
      snippet: 'jedis.eval("return " + input)',
      message: 'Dynamic command injection.',
      remediation: 'Use parameterized scripts.'
    }
  ];

  const tmpJson = path.join(ROOT_DIR, 'temp_redis_report.json');
  const tmpMd = path.join(ROOT_DIR, 'temp_redis_report.md');

  try {
    verifier.exportRedisReport(sampleFindings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const jsonContent = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
    assert.equal(jsonContent.totalFindings, 1);

    verifier.exportRedisReport(sampleFindings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    const mdContent = fs.readFileSync(tmpMd, 'utf8');
    assert.ok(mdContent.includes('REDIS-SEC-001'));
  } finally {
    if (fs.existsSync(tmpJson)) fs.unlinkSync(tmpJson);
    if (fs.existsSync(tmpMd)) fs.unlinkSync(tmpMd);
  }
});
