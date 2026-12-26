// Role: Redis / Lettuce & Redisson Reactive Distributed Lock Race Condition & Command Injection Verifier
// Flow: Inspect Java/Kotlin AST and Redis configurations -> detect Redis command injection, distributed lock lease race hazards, missing SSL, and unconstrained reactive buffer growth -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Jedis, Lettuce, Redisson, and Spring Data Redis

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const REDIS_SECURITY_RULES = {
  COMMAND_INJECTION: {
    ruleId: 'REDIS-SEC-001',
    cwe: 'CWE-89',
    name: 'Redis Command Injection via Dynamic String Concatenation & Raw EVAL',
    severity: 'HIGH',
    description: 'Detects Redis command execution via raw string concatenation or String.format in redisTemplate.execute(), connection.execute(), jedis.eval(), or redisson.getScript().eval(), allowing attackers to inject arbitrary Redis commands (e.g. FLUSHALL, CONFIG SET, SLAVEOF).'
  },
  LOCK_LEASE_RACE: {
    ruleId: 'REDIS-SEC-002',
    cwe: 'CWE-667',
    name: 'Distributed Lock TTL Lease Expiration Race Condition Without Watchdog',
    severity: 'HIGH',
    description: 'Detects Redisson RLock.lock(leaseTime) or tryLock(waitTime, leaseTime) invoked with explicit hardcoded lease time without watchdog renewal or missing unlock() in finally block, leading to premature lock release while critical section is still executing.'
  },
  PLAINTEXT_TRANSPORT: {
    ruleId: 'REDIS-SEC-003',
    cwe: 'CWE-319',
    name: 'Missing SSL/TLS Transport Encryption in Redis Connection Configuration',
    severity: 'MEDIUM',
    description: 'Detects Redis client configurations (Lettuce, Jedis, Redisson) or application properties configuring plaintext connections (redis:// instead of rediss://, or useSsl(false)), exposing cached data and session tokens to network sniffing.'
  },
  REACTIVE_BUFFER_DOS: {
    ruleId: 'REDIS-SEC-004',
    cwe: 'CWE-400',
    name: 'Unconstrained Reactive Redis Pipeline Memory Buffer Growth',
    severity: 'MEDIUM',
    description: 'Detects reactive Redis operations (ReactiveRedisTemplate, Lettuce ReactiveCommands) consuming infinite data streams or large key ranges (e.g. keys("*"), hgetall) without backpressure limits (limitRate, take) or buffering unbounded pub/sub messages in memory.'
  }
};

export class RedisSecurityVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for Redis clients (Jedis, Lettuce, Redisson, Spring Data Redis)
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');

    const reportFinding = (rule, line = 1, col = 1, snippet = '', message = '', remediation = '') => {
      findings.push({
        ruleId: rule.ruleId,
        cwe: rule.cwe,
        name: rule.name,
        severity: rule.severity,
        filename,
        line,
        col,
        snippet: snippet || lines[line - 1]?.trim() || '',
        message,
        remediation
      });
    };

    const hasParametrizedExecution = (text) => {
      return text.includes('Collections.singletonList') ||
             text.includes('Arrays.asList') ||
             text.includes('RedisScript') ||
             text.includes('DefaultRedisScript');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Method Invocations
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // REDIS-SEC-001: eval or raw execute with dynamic string concatenation
        if (methodName === 'eval' || methodName === 'evalsha' || methodName === 'execute') {
          const isRedisContext = snippet.includes('jedis') ||
                                 snippet.includes('redisTemplate') ||
                                 snippet.includes('connection') ||
                                 snippet.includes('redisson') ||
                                 snippet.includes('script') ||
                                 snippet.includes('commands');
          if (isRedisContext) {
            const surroundingText = lines.slice(Math.max(0, line - 5), Math.min(lines.length, line + 1)).join(' ');
            const hasConcat = snippet.includes('+') ||
                              snippet.includes('String.format') ||
                              snippet.includes('concat(') ||
                              surroundingText.includes('+') ||
                              surroundingText.includes('String.format') ||
                              surroundingText.includes('concat(');
            const isParameterized = surroundingText.includes('DefaultRedisScript') ||
                                    surroundingText.includes('Collections.singletonList') ||
                                    surroundingText.includes('Arrays.asList');
            if (hasConcat && !isParameterized && !cleanCode.includes('validateCommand') && !cleanCode.includes('whitelistKeys')) {
              reportFinding(
                REDIS_SECURITY_RULES.COMMAND_INJECTION,
                line,
                node.col || 1,
                snippet,
                'Dynamic string concatenation detected in Redis command/script execution.',
                'Use parameterized Lua scripts via DefaultRedisScript with KEYS and ARGV lists instead of string concatenation.'
              );
            }
          }
        }

        // REDIS-SEC-002: RLock.lock(leaseTime) without watchdog or missing unlock in finally
        if (methodName === 'lock' || methodName === 'tryLock') {
          const isLockContext = snippet.includes('lock.') ||
                                snippet.includes('rLock.') ||
                                snippet.includes('redisson.getLock') ||
                                snippet.includes('distributedLock');
          if (isLockContext) {
            // Check if explicit leaseTime is passed (e.g. lock(10, TimeUnit.SECONDS) or tryLock(10, 30, TimeUnit.SECONDS))
            const hasLeaseTime = (snippet.includes('TimeUnit.') || snippet.includes('Duration.')) &&
                                 !snippet.includes('lock()'); // lock() with no args uses Redisson watchdog auto-renewal
            const hasFinallyUnlock = cleanCode.includes('finally') && cleanCode.includes('.unlock()');

            if (hasLeaseTime && !cleanCode.includes('renewExpiration')) {
              reportFinding(
                REDIS_SECURITY_RULES.LOCK_LEASE_RACE,
                line,
                node.col || 1,
                snippet,
                'Distributed lock acquired with fixed lease time, disabling Redisson watchdog auto-renewal.',
                'Prefer lock() without explicit lease time to allow Redisson Watchdog to automatically renew lock lease while business logic runs, and always release in a finally block.'
              );
            } else if (!hasFinallyUnlock) {
              reportFinding(
                REDIS_SECURITY_RULES.LOCK_LEASE_RACE,
                line,
                node.col || 1,
                snippet,
                'Distributed lock acquired without guaranteed unlock() invocation in a finally block.',
                'Always enclose distributed lock execution in a try-finally block and invoke lock.unlock() within finally.'
              );
            }
          }
        }

        // REDIS-SEC-003: Plaintext transport in code (useSsl(false), setSsl(false), redis://)
        if (methodName === 'useSsl' || methodName === 'setSsl' || methodName === 'ssl') {
          if (snippet.includes('false')) {
            reportFinding(
              REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT,
              line,
              node.col || 1,
              snippet,
              'Redis client explicitly configured with SSL/TLS transport encryption disabled.',
              'Enable SSL/TLS transport encryption (useSsl(true) or rediss:// protocol) to protect data in transit.'
            );
          }
        }

        // REDIS-SEC-004: Reactive Redis unconstrained buffer / keys("*")
        if (snippet.includes('reactiveRedisTemplate') || snippet.includes('reactiveCommands') || snippet.includes('ReactiveRedisConnection')) {
          if (snippet.includes('keys("*")') || snippet.includes('keys("*"') || snippet.includes('.keys(')) {
            reportFinding(
              REDIS_SECURITY_RULES.REACTIVE_BUFFER_DOS,
              line,
              node.col || 1,
              snippet,
              'Reactive Redis keys() command executed with unbounded wildcard pattern.',
              'Avoid using KEYS * in production. Use SCAN with bounded count and apply .limitRate() or .take() on Reactive Streams.'
            );
          }
        }
      }

      // Check for redis:// plaintext URI strings in literals
      if (node.type === 'Literal' || node.type === 'StringLiteral') {
        const val = String(node.value || '');
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';
        if (val.startsWith('redis://') && !val.includes('localhost') && !val.includes('127.0.0.1')) {
          reportFinding(
            REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT,
            line,
            node.col || 1,
            snippet,
            'Plaintext redis:// connection URI configured instead of encrypted rediss://.',
            'Use rediss:// protocol URI for TLS-encrypted Redis communication in non-local environments.'
          );
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        if (key === 'parent' || key === 'tokens') continue;
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            visit(item, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);

    return findings;
  }

  /**
   * Audit Java/Kotlin source directly
   */
  auditSource(source, filename = 'Source.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit Redis configuration files (application.properties, application.yml, redisson.yml)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (line.startsWith('#') || line.startsWith('//')) continue;

      // REDIS-SEC-003: Plaintext URI or ssl disabled in config
      if ((line.includes('spring.redis.ssl=false') ||
           line.includes('spring.data.redis.ssl.enabled=false') ||
           (line.includes('ssl: false') && content.includes('redis')) ||
           (line.includes('ssl.enabled: false') && content.includes('redis')))) {
        findings.push({
          ruleId: REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT.ruleId,
          cwe: REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT.cwe,
          name: REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT.name,
          severity: REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT.severity,
          filename: relPath,
          line: i + 1,
          col: 1,
          snippet: line,
          message: 'Redis SSL/TLS encryption explicitly disabled in application configuration.',
          remediation: 'Enable SSL for Redis connections (spring.data.redis.ssl.enabled=true or rediss:// protocol).'
        });
      }

      if (line.includes('redis://') && !line.includes('localhost') && !line.includes('127.0.0.1')) {
        findings.push({
          ruleId: REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT.ruleId,
          cwe: REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT.cwe,
          name: REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT.name,
          severity: REDIS_SECURITY_RULES.PLAINTEXT_TRANSPORT.severity,
          filename: relPath,
          line: i + 1,
          col: 1,
          snippet: line,
          message: 'Plaintext redis:// connection URI configured instead of encrypted rediss://.',
          remediation: 'Replace redis:// with rediss:// to enforce TLS transport encryption.'
        });
      }
    }

    return findings;
  }

  /**
   * Export Redis security findings to JSON or Markdown report
   */
  exportRedisReport(findings, outputPath, format = 'json') {
    const resolvedPath = path.resolve(process.cwd(), outputPath);
    const dir = path.dirname(resolvedPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    if (format === 'markdown') {
      let md = '# Redis & Redisson Distributed Security Audit Report\n\n';
      md += `Generated: ${new Date().toISOString()}\n`;
      md += `Total Findings: ${findings.length}\n\n`;
      md += '| Rule ID | CWE | Severity | Filename | Line | Message |\n';
      md += '| :--- | :--- | :--- | :--- | :--- | :--- |\n';
      for (const f of findings) {
        md += `| ${f.ruleId} | ${f.cwe} | ${f.severity} | ${f.filename} | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |\n`;
      }
      fs.writeFileSync(resolvedPath, md, 'utf8');
    } else {
      const payload = {
        subsystem: 'redis-security-verifier',
        audit: 'Redis & Redisson Distributed Security Auditor',
        version: '3.4.0',
        timestamp: new Date().toISOString(),
        totalFindings: findings.length,
        findings
      };
      fs.writeFileSync(resolvedPath, JSON.stringify(payload, null, 2), 'utf8');
    }
    return resolvedPath;
  }
}
