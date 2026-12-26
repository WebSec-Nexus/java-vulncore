// Role: OASIS Static Analysis Results Interchange Format (SARIF) 2.1.0 Reporter
// Flow: Findings list -> SARIF 2.1.0 JSON format for GitHub Code Scanning
// Boundary: Pure JavaScript ESM, zero external dependencies

export class SarifReporter {
  static format(results) {
    const { findings = [], engine = 'java-vulncore', version = '1.0.0' } = results;

    const LEVEL_MAP = {
      CRITICAL: 'error',
      HIGH: 'error',
      MEDIUM: 'warning',
      LOW: 'note'
    };

    // Deduplicate rules for driver.rules
    const ruleMap = new Map();
    for (const f of findings) {
      if (!ruleMap.has(f.ruleId)) {
        ruleMap.set(f.ruleId, {
          id: f.ruleId,
          name: f.ruleName || f.ruleId,
          shortDescription: { text: f.ruleName || f.ruleId },
          fullDescription: { text: f.message || f.description || f.ruleName },
          defaultConfiguration: {
            level: LEVEL_MAP[f.severity] || 'warning'
          },
          properties: {
            tags: ['security', 'java', 'sast', f.cwe || 'CWE', f.owasp || 'OWASP-2026'],
            precision: f.confidence ? f.confidence.toLowerCase() : 'high'
          }
        });
      }
    }

    const sarifResults = findings.map(f => {
      const uri = (f.file || f.manifest || 'unknown').replace(/\\/g, '/');
      const startLine = Number(f.line) > 0 ? Number(f.line) : 1;
      const startColumn = Number(f.col) > 0 ? Number(f.col) : 1;

      const resultObj = {
        ruleId: f.ruleId,
        level: LEVEL_MAP[f.severity] || 'warning',
        message: {
          text: f.message || f.description || f.ruleName
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri,
                uriBaseId: '%SRCROOT%'
              },
              region: {
                startLine,
                startColumn,
                snippet: {
                  text: f.snippet || ''
                }
              }
            }
          }
        ]
      };

      if (Array.isArray(f.suppressions) && f.suppressions.length > 0) {
        resultObj.suppressions = f.suppressions;
      } else if (f.suppression) {
        resultObj.suppressions = [f.suppression];
      }

      return resultObj;
    });

    const sarifLog = {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: engine,
              version,
              informationUri: 'https://github.com/WebSec-Nexus/java-vulncore',
              rules: Array.from(ruleMap.values())
            }
          },
          results: sarifResults
        }
      ]
    };

    return JSON.stringify(sarifLog, null, 2);
  }
}
