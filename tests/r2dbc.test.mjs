import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { R2dbcSecurityVerifier, R2DBC_SECURITY_RULES } from '../src/r2dbc/r2dbc_security_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('R2DBC-SEC-001 flags reactive SQL injection in DatabaseClient.sql()', () => {
  const code = `
    import org.springframework.r2dbc.core.DatabaseClient;
    import reactor.core.publisher.Flux;

    public class ReactiveUserRepository {
      private final DatabaseClient databaseClient;

      public ReactiveUserRepository(DatabaseClient databaseClient) {
        this.databaseClient = databaseClient;
      }

      public Flux<User> findByCustomFilter(String userInput) {
        return databaseClient.sql("SELECT * FROM users WHERE username = '" + userInput + "'")
          .map((row, metadata) -> new User(row.get("username", String.class)))
          .all();
      }
    }
  `;

  const verifier = new R2dbcSecurityVerifier();
  const findings = verifier.auditSource(code, 'ReactiveUserRepository.java');

  const r2dbc001 = findings.filter(f => f.ruleId === 'R2DBC-SEC-001');
  assert.ok(r2dbc001.length >= 1, `Expected R2DBC-SEC-001 finding, got ${r2dbc001.length}`);
  assert.equal(r2dbc001[0].severity, 'CRITICAL');
  assert.equal(r2dbc001[0].cwe, 'CWE-89');
});

test('R2DBC-SEC-001 approves DatabaseClient.sql() with parameterized bind marker', () => {
  const code = `
    import org.springframework.r2dbc.core.DatabaseClient;
    import reactor.core.publisher.Flux;

    public class SafeReactiveUserRepository {
      private final DatabaseClient databaseClient;

      public SafeReactiveUserRepository(DatabaseClient databaseClient) {
        this.databaseClient = databaseClient;
      }

      public Flux<User> findBySafeFilter(String username) {
        return databaseClient.sql("SELECT * FROM users WHERE username = :username")
          .bind("username", username)
          .map((row, metadata) -> new User(row.get("username", String.class)))
          .all();
      }
    }
  `;

  const verifier = new R2dbcSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeReactiveUserRepository.java');

  const r2dbc001 = findings.filter(f => f.ruleId === 'R2DBC-SEC-001');
  assert.equal(r2dbc001.length, 0, 'Must NOT flag when .bind() is used');
});

test('R2DBC-SEC-002 flags fetch().all() cursor stream without limitRate', () => {
  const code = `
    import org.springframework.r2dbc.core.DatabaseClient;
    import reactor.core.publisher.Flux;

    public class UnboundedFeedService {
      public Flux<FeedItem> getAllItems(DatabaseClient client) {
        return client.sql("SELECT * FROM feed_events")
          .fetch()
          .all();
      }
    }
  `;

  const verifier = new R2dbcSecurityVerifier();
  const findings = verifier.auditSource(code, 'UnboundedFeedService.java');

  const r2dbc002 = findings.filter(f => f.ruleId === 'R2DBC-SEC-002');
  assert.ok(r2dbc002.length >= 1, 'Expected R2DBC-SEC-002 finding for unmetered .all() stream');
  assert.equal(r2dbc002[0].severity, 'HIGH');
});

test('R2DBC-SEC-002 approves fetch().all() when limitRate is attached', () => {
  const code = `
    import org.springframework.r2dbc.core.DatabaseClient;
    import reactor.core.publisher.Flux;

    public class BoundedFeedService {
      public Flux<FeedItem> getBoundedItems(DatabaseClient client) {
        return client.sql("SELECT * FROM feed_events")
          .fetch()
          .all()
          .limitRate(50);
      }
    }
  `;

  const verifier = new R2dbcSecurityVerifier();
  const findings = verifier.auditSource(code, 'BoundedFeedService.java');

  const r2dbc002 = findings.filter(f => f.ruleId === 'R2DBC-SEC-002');
  assert.equal(r2dbc002.length, 0, 'Must NOT flag when .limitRate() is present');
});

test('R2DBC-SEC-003 flags ConnectionPoolConfiguration missing maxAcquireTime', () => {
  const code = `
    import io.r2dbc.pool.ConnectionPoolConfiguration;
    import io.r2dbc.spi.ConnectionFactory;

    public class DatabasePoolConfig {
      public ConnectionPoolConfiguration createPool(ConnectionFactory factory) {
        return ConnectionPoolConfiguration.builder(factory)
          .maxSize(100)
          .build();
      }
    }
  `;

  const verifier = new R2dbcSecurityVerifier();
  const findings = verifier.auditSource(code, 'DatabasePoolConfig.java');

  const r2dbc003 = findings.filter(f => f.ruleId === 'R2DBC-SEC-003');
  assert.ok(r2dbc003.length >= 1, 'Expected R2DBC-SEC-003 finding for missing maxAcquireTime');
});

test('R2DBC-SEC-003 flags unbounded pool max-size in configuration file', () => {
  const config = `
    spring.r2dbc.pool.max-size=0
  `;

  const tmpFile = path.join(ROOT_DIR, 'tests', 'temp_r2dbc.properties');
  fs.writeFileSync(tmpFile, config, 'utf8');

  try {
    const verifier = new R2dbcSecurityVerifier();
    const findings = verifier.auditConfigFile(tmpFile);

    assert.ok(findings.some(f => f.ruleId === 'R2DBC-SEC-003'), 'Expected R2DBC-SEC-003 on max-size=0');
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});

test('R2DBC-SEC-004 flags TransactionalOperator with error swallowing lacking rollback', () => {
  const code = `
    import org.springframework.transaction.reactive.TransactionalOperator;
    import reactor.core.publisher.Mono;

    public class PaymentService {
      public Mono<Void> processPayment(TransactionalOperator transactionalOperator) {
        return transactionalOperator.execute(status -> {
          return executePayment()
            .onErrorResume(e -> Mono.empty()); // Swallows error without status.setRollbackOnly()
        }).then();
      }
    }
  `;

  const verifier = new R2dbcSecurityVerifier();
  const findings = verifier.auditSource(code, 'PaymentService.java');

  const r2dbc004 = findings.filter(f => f.ruleId === 'R2DBC-SEC-004');
  assert.ok(r2dbc004.length >= 1, 'Expected R2DBC-SEC-004 finding for swallowed error in transaction');
});

test('R2DBC-SEC-004 approves TransactionalOperator when status.setRollbackOnly() is called', () => {
  const code = `
    import org.springframework.transaction.reactive.TransactionalOperator;
    import reactor.core.publisher.Mono;

    public class SafePaymentService {
      public Mono<Void> processPayment(TransactionalOperator transactionalOperator) {
        return transactionalOperator.execute(status -> {
          return executePayment()
            .onErrorResume(e -> {
              status.setRollbackOnly();
              return Mono.empty();
            });
        }).then();
      }
    }
  `;

  const verifier = new R2dbcSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafePaymentService.java');

  const r2dbc004 = findings.filter(f => f.ruleId === 'R2DBC-SEC-004');
  assert.equal(r2dbc004.length, 0, 'Must NOT flag when status.setRollbackOnly() is called');
});

test('R2dbcSecurityVerifier exports JSON and Markdown reports', () => {
  const verifier = new R2dbcSecurityVerifier();
  const findings = [
    {
      ruleId: 'R2DBC-SEC-001',
      cwe: 'CWE-89',
      name: 'Reactive SQL Injection',
      severity: 'CRITICAL',
      filename: 'UserDao.java',
      line: 25,
      col: 1,
      snippet: 'databaseClient.sql("SELECT * FROM u WHERE id = " + id)',
      message: 'Raw query concatenation',
      remediation: 'Use bind parameter'
    }
  ];

  const jsonPath = path.join(ROOT_DIR, 'tests', 'temp_r2dbc_report.json');
  const mdPath = path.join(ROOT_DIR, 'tests', 'temp_r2dbc_report.md');

  try {
    verifier.exportR2dbcReport(findings, jsonPath, 'json');
    verifier.exportR2dbcReport(findings, mdPath, 'markdown');

    assert.ok(fs.existsSync(jsonPath));
    assert.ok(fs.existsSync(mdPath));

    const jsonParsed = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
    assert.equal(jsonParsed.totalFindings, 1);
    assert.equal(jsonParsed.findings[0].ruleId, 'R2DBC-SEC-001');

    const mdContent = fs.readFileSync(mdPath, 'utf8');
    assert.ok(mdContent.includes('# R2DBC Reactive Database Security Audit Report'));
    assert.ok(mdContent.includes('R2DBC-SEC-001'));
  } finally {
    if (fs.existsSync(jsonPath)) fs.unlinkSync(jsonPath);
    if (fs.existsSync(mdPath)) fs.unlinkSync(mdPath);
  }
});
