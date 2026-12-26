// Role: Abstract Base Rule for Java SAST Rules
// Flow: Rule Definition -> check(ast, context) -> Finding[]
// Boundary: Pure JavaScript ESM, zero external dependencies

export class BaseRule {
  constructor(metadata) {
    this.id = metadata.id;
    this.name = metadata.name;
    this.description = metadata.description;
    this.severity = metadata.severity; // 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
    this.cwe = metadata.cwe;
    this.owasp = metadata.owasp; // e.g. 'A05:2026'
    this.cvssVector = metadata.cvssVector;
    this.remediation = metadata.remediation;
  }

  createFinding({ file, line, col = 1, message, snippet = '', confidence = 'HIGH', context = {} }) {
    return {
      ruleId: this.id,
      ruleName: this.name,
      severity: this.severity,
      cwe: this.cwe,
      owasp: this.owasp,
      cvssVector: this.cvssVector,
      file,
      line,
      col,
      message,
      snippet,
      confidence,
      remediation: this.remediation,
      context
    };
  }

  // Abstract check method to be implemented by each rule
  check(ast, context = {}) {
    return [];
  }
}
