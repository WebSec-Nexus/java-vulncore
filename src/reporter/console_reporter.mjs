// Role: Terminal ANSI Console Reporter
// Flow: Findings list -> Formatted ASCII table & Summary Statistics -> Terminal output
// Boundary: Pure JavaScript ESM, zero external dependencies

export class ConsoleReporter {
  static format(results) {
    const { findings = [], target = '', scanTimeMs = 0 } = results;

    const SEV_COLORS = {
      CRITICAL: '\x1b[31;1m', // Bold Red
      HIGH: '\x1b[31m',       // Red
      MEDIUM: '\x1b[33m',     // Yellow
      LOW: '\x1b[36m',        // Cyan
      RESET: '\x1b[0m'
    };

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const f of findings) {
      if (counts[f.severity] !== undefined) counts[f.severity]++;
    }

    let out = '\n';
    out += '================================================================================\n';
    out += '               JAVA-VULNCORE ENTERPRISE SECURITY AUDIT REPORT                  \n';
    out += '================================================================================\n';
    out += `Target   : ${target || process.cwd()}\n`;
    out += `Duration : ${scanTimeMs}ms\n`;
    out += `Findings : ${findings.length} total [ ${SEV_COLORS.CRITICAL}${counts.CRITICAL} Critical${SEV_COLORS.RESET} | ${SEV_COLORS.HIGH}${counts.HIGH} High${SEV_COLORS.RESET} | ${SEV_COLORS.MEDIUM}${counts.MEDIUM} Medium${SEV_COLORS.RESET} | ${SEV_COLORS.LOW}${counts.LOW} Low${SEV_COLORS.RESET} ]\n`;
    out += '--------------------------------------------------------------------------------\n';

    if (findings.length === 0) {
      out += ' [✓] Zero security vulnerabilities or supply chain issues detected.\n';
      out += '================================================================================\n';
      return out;
    }

    out += 'ID            | SEVERITY | CWE      | LOCATION                      | MESSAGE\n';
    out += '--------------+----------+----------+-------------------------------+-----------\n';

    for (const f of findings) {
      const color = SEV_COLORS[f.severity] || '';
      const reset = SEV_COLORS.RESET;
      const id = f.ruleId.padEnd(13, ' ');
      const sev = `${color}${f.severity.padEnd(8, ' ')}${reset}`;
      const cwe = (f.cwe || 'N/A').padEnd(8, ' ');
      const loc = `${f.file || f.manifest || 'unknown'}:${f.line || 1}`.slice(0, 29).padEnd(29, ' ');
      const msg = f.message || f.description || '';

      out += `${id} | ${sev} | ${cwe} | ${loc} | ${msg}\n`;
    }

    out += '================================================================================\n';
    return out;
  }
}
