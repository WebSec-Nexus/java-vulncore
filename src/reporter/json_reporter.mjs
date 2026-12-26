// Role: Machine-Readable JSON Audit Reporter
// Flow: Audit results -> Structured JSON schema -> Output string
// Boundary: Pure JavaScript ESM, zero external dependencies

export class JsonReporter {
  static format(results) {
    const { findings = [], target = '', scanTimeMs = 0, engine = 'java-vulncore', version = '1.0.0' } = results;

    const summary = {
      totalFindings: findings.length,
      critical: findings.filter(f => f.severity === 'CRITICAL').length,
      high: findings.filter(f => f.severity === 'HIGH').length,
      medium: findings.filter(f => f.severity === 'MEDIUM').length,
      low: findings.filter(f => f.severity === 'LOW').length,
      sastCount: findings.filter(f => f.type !== 'SCA').length,
      scaCount: findings.filter(f => f.type === 'SCA').length
    };

    const output = {
      schemaVersion: '1.0.0',
      scanner: {
        name: engine,
        version,
        standard: 'OWASP 2026 Compliant'
      },
      metadata: {
        target,
        timestamp: new Date().toISOString(),
        scanTimeMs
      },
      summary,
      findings
    };

    return JSON.stringify(output, null, 2);
  }
}
