// Role: Unified Java Supply Chain (SCA) Engine
// Flow: Discover pom.xml / build.gradle / gradle.lockfile -> parse dependencies -> evaluate against CVE Catalog -> return SCA findings
// Boundary: Pure JavaScript ESM, zero external dependencies

import fs from 'node:fs';
import path from 'node:path';
import { PomParser } from './pom_parser.mjs';
import { GradleParser } from './gradle_parser.mjs';
import { MavenVersion } from './maven_version.mjs';
import { MavenCveCatalog } from './maven_cve_catalog.mjs';

export class ScaEngine {
  constructor(cveCatalog = MavenCveCatalog) {
    this.cveCatalog = cveCatalog;
  }

  scanManifestContent(content, filename) {
    const baseName = path.basename(filename).toLowerCase();
    let parsed = null;

    if (baseName === 'pom.xml') {
      parsed = PomParser.parse(content, filename);
    } else if (baseName === 'build.gradle' || baseName === 'build.gradle.kts' || baseName.endsWith('.lockfile')) {
      parsed = GradleParser.parse(content, filename);
    } else {
      return [];
    }

    return this.auditDependencies(parsed.dependencies || []);
  }

  scanManifestFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    return this.scanManifestContent(content, filePath);
  }

  auditDependencies(dependencies) {
    const findings = [];

    for (const dep of dependencies) {
      if (!dep.version) continue;

      for (const advisory of this.cveCatalog) {
        if (advisory.groupId === dep.groupId && advisory.artifactId === dep.artifactId) {
          if (MavenVersion.satisfies(dep.version, advisory.vulnerableRange)) {
            findings.push({
              ruleId: advisory.cve,
              ruleName: advisory.name,
              type: 'SCA',
              manifest: dep.manifest,
              manifestType: dep.manifestType,
              component: `${dep.groupId}:${dep.artifactId}`,
              version: dep.version,
              vulnerableRange: advisory.vulnerableRange,
              severity: advisory.severity,
              cvssScore: advisory.cvssScore,
              cvssVector: advisory.cvssVector,
              cwe: advisory.cwe,
              owasp: 'A03:2026',
              description: advisory.description,
              remediation: advisory.remediation,
              confidence: 'HIGH'
            });
          }
        }
      }
    }

    return findings;
  }

  scanDirectory(dirPath) {
    const findings = [];
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });

    for (const entry of entries) {
      const fullPath = path.join(dirPath, entry.name);
      if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (lower === 'pom.xml' || lower === 'build.gradle' || lower === 'build.gradle.kts' || lower === 'gradle.lockfile') {
          findings.push(...this.scanManifestFile(fullPath));
        }
      } else if (entry.isDirectory() && entry.name !== 'node_modules' && entry.name !== '.git' && entry.name !== 'target') {
        findings.push(...this.scanDirectory(fullPath));
      }
    }

    return findings;
  }
}
