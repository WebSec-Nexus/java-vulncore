import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { GeodeSecurityAuditor, GEODE_SECURITY_RULES } from '../src/geode/geode_security_auditor.mjs';

test('GEODE-SEC-001 flags raw string concatenation in QueryService.newQuery()', () => {
  const auditor = new GeodeSecurityAuditor();
  const javaCode = `
    public class GeodeQueryService {
      public SelectResults<Customer> findCustomer(String userId) throws Exception {
        QueryService queryService = cache.getQueryService();
        Query query = queryService.newQuery("SELECT * FROM /Customers WHERE id = '" + userId + "'");
        return (SelectResults<Customer>) query.execute();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'GeodeQueryService.java');
  const f = findings.find(x => x.ruleId === 'GEODE-SEC-001');
  assert.ok(f, 'Should flag dynamic OQL query concatenation');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-89');
});

test('GEODE-SEC-001 flags raw OQL injection in Region.query() and GemfireTemplate.query()', () => {
  const auditor = new GeodeSecurityAuditor();
  const javaCode = `
    public class RegionAndTemplateQueryService {
      private Region<String, Customer> customerRegion;
      private GemfireTemplate gemfireTemplate;

      public SelectResults<Customer> findByStatus(String status) throws Exception {
        return customerRegion.query("status = '" + status + "'");
      }

      public SelectResults<Order> findOrders(String accountKey) {
        return gemfireTemplate.query("SELECT * FROM /Orders WHERE accountKey = '" + accountKey + "'");
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'RegionAndTemplateQueryService.java');
  const oqlFindings = findings.filter(x => x.ruleId === 'GEODE-SEC-001');
  assert.equal(oqlFindings.length, 2, 'Should flag both Region.query() and GemfireTemplate.query()');
  assert.ok(oqlFindings.every(f => f.severity === 'CRITICAL' && f.cwe === 'CWE-89'));
});

test('GEODE-SEC-001 detects variable-constructed OQL and String.format() passed to newQuery()', () => {
  const auditor = new GeodeSecurityAuditor();
  const javaCode = `
    public class DynamicOqlBuilderService {
      public SelectResults<Customer> search(QueryService qs, String email, String city) throws Exception {
        String oql = "SELECT * FROM /Customers WHERE email = '" + email + "'";
        qs.newQuery(oql);
        String formatted = String.format("SELECT * FROM /Customers WHERE city = '%s'", city);
        return (SelectResults<Customer>) qs.newQuery(formatted).execute();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DynamicOqlBuilderService.java');
  const oqlFindings = findings.filter(x => x.ruleId === 'GEODE-SEC-001');
  assert.equal(oqlFindings.length, 2, 'Should trace concatenated local vars and String.format() into newQuery()');
});

test('GEODE-SEC-001 approves parameterized OQL queries using bind parameters ($1)', () => {
  const auditor = new GeodeSecurityAuditor();
  const javaCode = `
    public class SafeGeodeQueryService {
      private Region<String, Customer> region;
      private GemfireTemplate gemfireTemplate;

      public SelectResults<Customer> findCustomer(String userId) throws Exception {
        QueryService queryService = cache.getQueryService();
        Query query = queryService.newQuery("SELECT * FROM /Customers WHERE id = $1");
        region.query("status = 'ACTIVE'");
        gemfireTemplate.query("SELECT * FROM /Customers WHERE id = $1");
        return (SelectResults<Customer>) query.execute(userId);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeGeodeQueryService.java');
  const f = findings.filter(x => x.ruleId === 'GEODE-SEC-001');
  assert.equal(f.length, 0, 'Parameterized OQL query should not be flagged');
});

test('GEODE-SEC-001 flags Spring Data Geode @Query with string concatenation and approves $1/$2 bind parameters', () => {
  const auditor = new GeodeSecurityAuditor();
  const unsafeCode = `
    public interface CustomerRepository extends GemfireRepository<Customer, Long> {
      @Query("SELECT * FROM /Customer WHERE name = '" + param + "'")
      List<Customer> findByName(String param);
    }
  `;
  const unsafeFindings = auditor.auditSource(unsafeCode, 'CustomerRepository.java');
  const f = unsafeFindings.find(x => x.ruleId === 'GEODE-SEC-001');
  assert.ok(f, 'Should flag @Query concatenation');

  const safeCode = `
    public interface SafeCustomerRepository extends GemfireRepository<Customer, Long> {
      @Query("SELECT * FROM /Customer WHERE name = $1 AND tier = $2")
      List<Customer> findByNameAndTier(String name, String tier);
    }
  `;
  const safeFindings = auditor.auditSource(safeCode, 'SafeCustomerRepository.java');
  assert.equal(safeFindings.filter(x => x.ruleId === 'GEODE-SEC-001').length, 0, 'Parameterized @Query($1, $2) must not trigger false positives');
});

test('GEODE-SEC-002 flags geode.properties with jmx-manager=true lacking SSL and security-manager', () => {
  const auditor = new GeodeSecurityAuditor();
  const tempProps = path.join(process.cwd(), 'tests', 'temp_geode_jmx.properties');
  fs.writeFileSync(tempProps, `
jmx-manager=true
jmx-manager-ssl-enabled=false
  `, 'utf8');

  try {
    const findings = auditor.auditConfigFile(tempProps);
    const f = findings.find(x => x.ruleId === 'GEODE-SEC-002');
    assert.ok(f, 'Should flag unauthenticated JMX management console');
    assert.equal(f.severity, 'HIGH');
    assert.equal(findings.filter(x => x.ruleId === 'GEODE-SEC-003').length, 0, 'Should not spuriously trigger GEODE-SEC-003 without locators or ssl-enabled-components');
  } finally {
    if (fs.existsSync(tempProps)) fs.unlinkSync(tempProps);
  }
});

test('GEODE-SEC-002 flags Java CacheFactory, ServerLauncher, and LocatorLauncher setting jmx-manager without security-manager', () => {
  const auditor = new GeodeSecurityAuditor();
  const unsafeJava = `
    public class JmxBootstrap {
      public void startCache() {
        Cache cache = new CacheFactory()
            .set("jmx-manager", "true")
            .set("jmx-manager-start", "true")
            .create();
      }

      public void startServer() {
        ServerLauncher server = new ServerLauncher.Builder()
            .set("jmx-manager", "true")
            .build();
      }

      public void startLocator() {
        LocatorLauncher locator = new LocatorLauncher.Builder()
            .set("jmx-manager", "true")
            .build();
      }
    }
  `;
  const findings = auditor.auditSource(unsafeJava, 'JmxBootstrap.java');
  const jmxFindings = findings.filter(x => x.ruleId === 'GEODE-SEC-002');
  assert.equal(jmxFindings.length, 3, 'Should flag CacheFactory, ServerLauncher, and LocatorLauncher missing security-manager');
  assert.ok(jmxFindings.every(f => f.severity === 'HIGH' && f.cwe === 'CWE-306'));
});

test('GEODE-SEC-002 approves Java CacheFactory setting jmx-manager with security-manager', () => {
  const auditor = new GeodeSecurityAuditor();
  const safeJava = `
    public class SafeJmxBootstrap {
      public Cache startSecureCache() {
        return new CacheFactory()
            .set("jmx-manager", "true")
            .set("jmx-manager-ssl-enabled", "true")
            .set("security-manager", "com.example.GeodeSecurityManager")
            .create();
      }
    }
  `;
  const findings = auditor.auditSource(safeJava, 'SafeJmxBootstrap.java');
  assert.equal(findings.filter(x => x.ruleId === 'GEODE-SEC-002').length, 0, 'CacheFactory with security-manager must not trigger GEODE-SEC-002');
});

test('GEODE-SEC-003 flags ssl-enabled-components missing cluster or locator encryption', () => {
  const auditor = new GeodeSecurityAuditor();
  const tempProps = path.join(process.cwd(), 'tests', 'temp_geode_ssl.properties');
  fs.writeFileSync(tempProps, `
ssl-enabled-components=web,gateway
ssl-protocols=TLSv1.3
  `, 'utf8');

  try {
    const findings = auditor.auditConfigFile(tempProps);
    const f = findings.find(x => x.ruleId === 'GEODE-SEC-003');
    assert.ok(f, 'Should flag ssl-enabled-components missing cluster/locator encryption');
  } finally {
    if (fs.existsSync(tempProps)) fs.unlinkSync(tempProps);
  }
});

test('GEODE-SEC-003 flags ssl-enabled-components=none and locators= missing ssl-enabled-components', () => {
  const auditor = new GeodeSecurityAuditor();
  const tempNone = path.join(process.cwd(), 'tests', 'temp_geode_ssl_none.properties');
  const tempLoc = path.join(process.cwd(), 'tests', 'temp_geode_locators_no_ssl.properties');

  fs.writeFileSync(tempNone, `
locators=10.0.0.1[10334]
ssl-enabled-components=none
  `, 'utf8');

  fs.writeFileSync(tempLoc, `
locators=10.0.0.1[10334],10.0.0.2[10334]
mcast-port=0
  `, 'utf8');

  try {
    const noneFindings = auditor.auditConfigFile(tempNone);
    assert.ok(noneFindings.some(x => x.ruleId === 'GEODE-SEC-003'), 'Should flag ssl-enabled-components=none');

    const locFindings = auditor.auditConfigFile(tempLoc);
    assert.ok(locFindings.some(x => x.ruleId === 'GEODE-SEC-003'), 'Should flag locators= missing ssl-enabled-components');
  } finally {
    if (fs.existsSync(tempNone)) fs.unlinkSync(tempNone);
    if (fs.existsSync(tempLoc)) fs.unlinkSync(tempLoc);
  }
});

test('GEODE-SEC-003 flags deprecated TLSv1.0, TLSv1.1, and SSLv3 in ssl-protocols', () => {
  const auditor = new GeodeSecurityAuditor();
  const tempProps = path.join(process.cwd(), 'tests', 'temp_geode_proto.properties');
  fs.writeFileSync(tempProps, `
ssl-enabled-components=all
ssl-protocols=TLSv1.0,TLSv1.2
  `, 'utf8');

  try {
    const findings = auditor.auditConfigFile(tempProps);
    const f = findings.find(x => x.ruleId === 'GEODE-SEC-003');
    assert.ok(f, 'Should flag deprecated TLSv1.0 protocol');
  } finally {
    if (fs.existsSync(tempProps)) fs.unlinkSync(tempProps);
  }
});

test('GEODE-SEC-003 flags Java ClientCacheFactory and CacheFactory setting ssl-enabled-components=none or disabling SSL', () => {
  const auditor = new GeodeSecurityAuditor();
  const unsafeJava = `
    public class InsecureTlsConfig {
      public ClientCache createClient() {
        return new ClientCacheFactory()
            .addPoolLocator("10.0.0.1", 10334)
            .set("ssl-enabled-components", "none")
            .create();
      }

      public Cache createPeerCache() {
        return new CacheFactory()
            .set("cluster-ssl-enabled", "false")
            .set("ssl-protocols", "SSLv3,TLSv1.1")
            .create();
      }
    }
  `;
  const findings = auditor.auditSource(unsafeJava, 'InsecureTlsConfig.java');
  const tlsFindings = findings.filter(x => x.ruleId === 'GEODE-SEC-003');
  assert.equal(tlsFindings.length, 3, 'Should flag ClientCacheFactory ssl-enabled-components=none, cluster-ssl-enabled=false, and deprecated ssl-protocols');
});

test('GEODE-SEC-002 & GEODE-SEC-003 approve hardened geode.properties configuration', () => {
  const auditor = new GeodeSecurityAuditor();
  const safeProps = path.join(process.cwd(), 'tests', 'temp_geode_hardened.properties');
  fs.writeFileSync(safeProps, `
locators=10.0.0.1[10334],10.0.0.2[10334]
jmx-manager=true
jmx-manager-ssl-enabled=true
security-manager=com.corp.security.GeodeAuthManager
ssl-enabled-components=all
ssl-protocols=TLSv1.3,TLSv1.2
  `, 'utf8');

  try {
    const findings = auditor.auditFile(safeProps);
    assert.equal(findings.length, 0, 'Hardened geode.properties should produce 0 findings');
  } finally {
    if (fs.existsSync(safeProps)) fs.unlinkSync(safeProps);
  }
});

test('GEODE-SEC-004 flags DistributedLockService.lock with infinite wait timeout (-1)', () => {
  const auditor = new GeodeSecurityAuditor();
  const javaCode = `
    public class LockServiceManager {
      private DistributedLockService dls;

      public void executeWithLock(String lockName) {
        dls.lock(lockName, -1, -1);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'LockServiceManager.java');
  const f = findings.find(x => x.ruleId === 'GEODE-SEC-004');
  assert.ok(f, 'Should flag indefinite lock lease');
  assert.equal(f.severity, 'HIGH');
});

test('GEODE-SEC-004 flags missing lease timeout, lockInterruptibly(-1), and getDistributedLock() without bounded timeout', () => {
  const auditor = new GeodeSecurityAuditor();
  const javaCode = `
    public class UnboundedLocks {
      private DistributedLockService dls;

      public void missingLease(String key) {
        dls.lock(key, 5000);
      }

      public void interruptibleInfinite(String key) throws InterruptedException {
        dls.lockInterruptibly(key, 5000, -1);
      }

      public void regionLockUnbounded(Region<String, Object> region, String key) {
        Lock lock = region.getDistributedLock(key);
        lock.lock();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'UnboundedLocks.java');
  const lockFindings = findings.filter(x => x.ruleId === 'GEODE-SEC-004');
  assert.equal(lockFindings.length, 3, 'Should flag missing lease timeout, lockInterruptibly(-1), and getDistributedLock().lock()');
});

test('GEODE-SEC-004 approves bounded lock wait/lease timeouts and bounded getDistributedLock().tryLock()', () => {
  const auditor = new GeodeSecurityAuditor();
  const javaCode = `
    public class SafeLockManager {
      private DistributedLockService dls;

      public void executeWithLock(String lockName) {
        long waitTime = 5000;
        long leaseTime = 30000;
        dls.lock(lockName, waitTime, leaseTime);
      }

      public void executeWithRegionLock(Region<String, Object> region, String key) throws InterruptedException {
        Lock lock = region.getDistributedLock(key);
        if (lock.tryLock(5000, TimeUnit.MILLISECONDS)) {
          try {
            region.put(key, "ok");
          } finally {
            lock.unlock();
          }
        }
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SafeLockManager.java');
  const f = findings.filter(x => x.ruleId === 'GEODE-SEC-004');
  assert.equal(f.length, 0, 'Bounded DLS and bounded tryLock should not trigger GEODE-SEC-004');
});

test('GeodeSecurityAuditor handles Kotlin cache services, string templates, and safe $1 parameters correctly', () => {
  const auditor = new GeodeSecurityAuditor();
  const kotlinCode = `
    class CustomerService(
      private val cache: GemFireCache,
      private val region: Region<String, Any>,
      private val dls: DistributedLockService
    ) {
      fun getCustomer(id: String): SelectResults<Any> {
        val qs = cache.queryService
        val q = qs.newQuery("SELECT * FROM /Customers WHERE id = '" + id + "'")
        return q.execute() as SelectResults<Any>
      }

      fun findByTemplate(name: String): Any {
        return region.query("SELECT * FROM /Customers WHERE name = '$name'")
      }

      fun safeParameterized(id: String): SelectResults<Any> {
        val qs = cache.queryService
        return qs.newQuery("SELECT * FROM /Customers WHERE id = \\$1").execute(id) as SelectResults<Any>
      }

      fun safeLiteralBind(id: String): SelectResults<Any> {
        val qs = cache.queryService
        return qs.newQuery("SELECT * FROM /Customers WHERE id = $1").execute(id) as SelectResults<Any>
      }

      fun startCluster() {
        CacheFactory().set("jmx-manager", "true").create()
        ClientCacheFactory().set("ssl-enabled-components", "none").create()
        dls.lock("order-lock", -1L, -1L)
      }
    }
  `;
  const findings = auditor.auditSource(kotlinCode, 'CustomerService.kt');
  const oqlFindings = findings.filter(x => x.ruleId === 'GEODE-SEC-001');
  assert.equal(oqlFindings.length, 2, 'Should flag Kotlin OQL concatenation and template interpolation while keeping $1 safe');
  assert.ok(findings.some(x => x.ruleId === 'GEODE-SEC-002'), 'Should flag Kotlin CacheFactory jmx-manager without security-manager');
  assert.ok(findings.some(x => x.ruleId === 'GEODE-SEC-003'), 'Should flag Kotlin ClientCacheFactory ssl-enabled-components=none');
  assert.ok(findings.some(x => x.ruleId === 'GEODE-SEC-004'), 'Should flag Kotlin DistributedLockService -1L');
});

test('exportGeodeReport generates valid JSON and Markdown reports and handles nested paths and null outputPath', () => {
  const auditor = new GeodeSecurityAuditor();
  const findings = [
    {
      ruleId: 'GEODE-SEC-001',
      cwe: 'CWE-89',
      name: 'Raw OQL (Object Query Language) String Concatenation Injection',
      severity: 'CRITICAL',
      filename: 'GeodeQueryService.java',
      line: 6,
      col: 1,
      snippet: 'newQuery("SELECT * FROM /Customers WHERE id = " + userId)',
      message: 'OQL query injection vulnerability.',
      remediation: 'Use bind parameters $1.'
    }
  ];

  const tmpDir = path.join(process.cwd(), 'tests', 'temp_geode_reports_nested');
  const tmpJson = path.join(tmpDir, 'nested', 'temp_geode_report.json');
  const tmpMd = path.join(tmpDir, 'nested', 'temp_geode_report.md');

  try {
    const jsonOutput = auditor.exportGeodeReport(findings, tmpJson, 'json');
    assert.ok(fs.existsSync(tmpJson));
    const parsed = JSON.parse(jsonOutput);
    assert.equal(parsed.subsystem, 'geode-security-auditor');
    assert.equal(parsed.version, '3.10.0');
    assert.ok(parsed.timestamp);
    assert.equal(parsed.totalFindings, 1);
    assert.equal(parsed.summary.totalFindings, 1);
    assert.equal(parsed.critical, 1);
    assert.equal(parsed.summary.critical, 1);
    assert.equal(parsed.high, 0);
    assert.equal(parsed.findings.length, 1);

    const mdOutput = auditor.exportGeodeReport(findings, tmpMd, 'markdown');
    assert.ok(fs.existsSync(tmpMd));
    assert.ok(mdOutput.includes('# Apache Geode & GemFire Security Audit Report'));
    assert.ok(mdOutput.includes('geode-security-auditor'));
    assert.ok(mdOutput.includes('GEODE-SEC-001'));

    const inMemJson = JSON.parse(auditor.exportGeodeReport(findings, null, 'json'));
    assert.equal(inMemJson.subsystem, 'geode-security-auditor');
    assert.equal(inMemJson.summary.totalFindings, 1);

    const inMemMd = auditor.exportGeodeReport([], '', 'markdown');
    assert.ok(inMemMd.includes('No Geode or GemFire vulnerabilities detected.'));
  } finally {
    if (fs.existsSync(tmpDir)) fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('GEODE-SEC-003 flags cache.xml with <cache-server> lacking ssl-enabled-components and approves safe ClientCacheFactory', () => {
  const auditor = new GeodeSecurityAuditor();
  const tempXml = path.join(process.cwd(), 'tests', 'temp_geode_cache.xml');
  fs.writeFileSync(tempXml, `
<cache>
  <cache-server port="40404"/>
  <region name="Customers" refid="PARTITION"/>
</cache>
  `, 'utf8');

  try {
    const xmlFindings = auditor.auditFile(tempXml);
    assert.ok(xmlFindings.some(f => f.ruleId === 'GEODE-SEC-003'), 'Should flag <cache-server> lacking ssl-enabled-components');
  } finally {
    if (fs.existsSync(tempXml)) fs.unlinkSync(tempXml);
  }

  const safeClientJava = `
    public class SafeClientBootstrap {
      public ClientCache createClient() {
        return new ClientCacheFactory()
            .addPoolLocator("10.0.0.1", 10334)
            .set("ssl-enabled-components", "locator,server")
            .set("ssl-protocols", "TLSv1.3,TLSv1.2")
            .create();
      }
    }
  `;
  const clientFindings = auditor.auditSource(safeClientJava, 'SafeClientBootstrap.java');
  assert.equal(clientFindings.length, 0, 'Safe ClientCacheFactory with locator,server SSL and TLSv1.3 should pass');
});

test('GeodeSecurityAuditor avoids false positives on non-Geode JdbcTemplate.query and exposes all 4 rules', () => {
  const auditor = new GeodeSecurityAuditor();
  const nonGeodeJava = `
    public class SqlDao {
      private JdbcTemplate jdbcTemplate;
      public List<User> find(String id) {
        return jdbcTemplate.query("SELECT * FROM users WHERE id = '" + id + "'", rowMapper);
      }
    }
  `;
  const findings = auditor.auditSource(nonGeodeJava, 'SqlDao.java');
  assert.equal(findings.filter(f => f.ruleId === 'GEODE-SEC-001').length, 0, 'Should not flag JdbcTemplate.query');
  assert.equal(Object.keys(GEODE_SECURITY_RULES).length, 4);
  assert.equal(GEODE_SECURITY_RULES.OQL_INJECTION.ruleId, 'GEODE-SEC-001');
  assert.equal(GEODE_SECURITY_RULES.UNAUTHENTICATED_JMX.ruleId, 'GEODE-SEC-002');
  assert.equal(GEODE_SECURITY_RULES.MISSING_TLS.ruleId, 'GEODE-SEC-003');
  assert.equal(GEODE_SECURITY_RULES.UNCONSTRAINED_LOCK_LEASE.ruleId, 'GEODE-SEC-004');
});
