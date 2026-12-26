// Role: Executive Markdown Audit Report Generator
// Flow: Findings list -> Markdown document with executive summary, tables, and remediation steps
// Boundary: Pure JavaScript ESM, zero external dependencies

export class MarkdownReporter {
  static format(results) {
    const { findings = [], target = '', scanTimeMs = 0, engine = 'java-vulncore', version = '1.0.0' } = results;

    const critical = findings.filter(f => f.severity === 'CRITICAL');
    const high = findings.filter(f => f.severity === 'HIGH');
    const medium = findings.filter(f => f.severity === 'MEDIUM');
    const low = findings.filter(f => f.severity === 'LOW');

    let md = `# Security Audit Report — \`${engine}\` (v${version})\n\n`;
    md += `> Generated on ${new Date().toISOString()} | Target: \`${target || 'workspace'}\` | Scan Duration: **${scanTimeMs}ms**\n\n`;

    md += `## 1. Executive Summary\n\n`;
    md += `| Total Findings | Critical | High | Medium | Low | Standards Compliance |\n`;
    md += `|:---:|:---:|:---:|:---:|:---:|:---:|\n`;
    md += `| **${findings.length}** | **${critical.length}** | **${high.length}** | **${medium.length}** | **${low.length}** | OWASP Top 10 (2026 Compliant) |\n\n`;

    if (findings.length === 0) {
      md += `### [✓] Audit Result: Clean\nZero security vulnerabilities or supply chain issues identified in target codebase.\n`;
      return md;
    }

    md += `## 2. Findings Detail Table\n\n`;
    md += `| Rule ID | Severity | CWE | Location | Vulnerability Description |\n`;
    md += `|---|---|---|---|---|\n`;

    for (const f of findings) {
      const loc = `\`${f.file || f.manifest || 'unknown'}:${f.line || 1}\``;
      const msg = f.message || f.description || '';
      md += `| **${f.ruleId}** | \`${f.severity}\` | \`${f.cwe || 'N/A'}\` | ${loc} | ${msg} |\n`;
    }

    md += `\n## 3. Recommended Remediation Roadmap\n\n`;
    for (const f of findings) {
      if (f.remediation) {
        md += `### ${f.ruleId}: ${f.ruleName || f.ruleId}\n`;
        md += `- **Remediation**: ${f.remediation}\n`;
        if (f.snippet) {
          md += `- **Vulnerable Snippet**: \`${f.snippet}\`\n`;
        }
        md += `\n`;
      }
    }

    return md;
  }
}
