// Role: Java SAST Rule Manager & Dispatcher
// Flow: Register 12 OWASP 2026 Core Rules -> execute AST analysis -> aggregate & deduplicate findings
// Boundary: Pure JavaScript ESM, zero external dependencies

import { JndiLog4shellRule } from './jndi_log4shell.mjs';
import { DeserializationRule } from './deserialization.mjs';
import { CommandInjectionRule } from './command_injection.mjs';
import { SqlInjectionRule } from './sql_injection.mjs';
import { SpelInjectionRule } from './spel_injection.mjs';
import { SsrfRule } from './ssrf.mjs';
import { PathTraversalRule } from './path_traversal.mjs';
import { XxeRule } from './xxe.mjs';
import { HardcodedSecretsRule } from './hardcoded_secrets.mjs';
import { WeakCryptoRule } from './weak_crypto.mjs';
import { CorsSecurityRule } from './cors_security.mjs';
import { OpenRedirectRule } from './open_redirect.mjs';

export class RuleManager {
  constructor() {
    this.rules = new Map();
    this.registerDefaultRules();
  }

  registerDefaultRules() {
    const defaultRules = [
      new JndiLog4shellRule(),
      new DeserializationRule(),
      new CommandInjectionRule(),
      new SqlInjectionRule(),
      new SpelInjectionRule(),
      new SsrfRule(),
      new PathTraversalRule(),
      new XxeRule(),
      new HardcodedSecretsRule(),
      new WeakCryptoRule(),
      new CorsSecurityRule(),
      new OpenRedirectRule()
    ];

    for (const rule of defaultRules) {
      this.rules.set(rule.id, rule);
    }
  }

  getRule(id) {
    return this.rules.get(id);
  }

  getAllRules() {
    return Array.from(this.rules.values());
  }

  runAll(ast, context = {}) {
    const allFindings = [];

    for (const rule of this.rules.values()) {
      try {
        const findings = rule.check(ast, context);
        if (Array.isArray(findings)) {
          allFindings.push(...findings);
        }
      } catch (err) {
        console.warn(`[Rule Warning] Error executing rule ${rule.id} on ${ast.file}: ${err.message}`);
      }
    }

    return this.deduplicateFindings(allFindings);
  }

  deduplicateFindings(findings) {
    const seen = new Set();
    const unique = [];

    // Severity rank for deterministic ordering
    const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

    for (const f of findings) {
      const key = `${f.ruleId}:${f.file}:${f.line}`;
      if (!seen.has(key)) {
        seen.add(key);
        unique.push(f);
      }
    }

    return unique.sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || a.line - b.line);
  }
}
