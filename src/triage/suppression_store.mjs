// Role: SARIF Baseline Suppression & False Positive Triage Store
// Flow: Load baseline suppressions -> add/update suppression rules -> resilient location drift matching -> filter active/suppressed findings -> export OASIS SARIF v2.1.0 suppressions
// Boundary: Pure JavaScript ESM, zero external dependencies

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export class SuppressionStore {
  constructor(options = {}) {
    this.defaultAuthor = options.defaultAuthor || 'security-team';
    this.filePath = options.filePath ? path.resolve(options.filePath) : null;
    this.suppressions = [];

    if (this.filePath && fs.existsSync(this.filePath)) {
      this.load(this.filePath);
    }
  }

  static computeLineHash(content) {
    if (content === null || content === undefined) return null;
    const normalized = String(content).trim();
    return crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');
  }

  static normalizePath(filePath) {
    if (!filePath || typeof filePath !== 'string') return '';
    return filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  }

  load(targetPath = null) {
    const fileToLoad = targetPath ? path.resolve(targetPath) : this.filePath;
    if (!fileToLoad) return [];

    this.filePath = fileToLoad;
    if (!fs.existsSync(fileToLoad)) {
      this.suppressions = [];
      return [];
    }

    try {
      const raw = fs.readFileSync(fileToLoad, 'utf8');
      const parsed = JSON.parse(raw);
      this.suppressions = [];

      // Support 1: Standard SuppressionStore schema { suppressions: [...] }
      if (parsed && Array.isArray(parsed.suppressions)) {
        for (const item of parsed.suppressions) {
          this.suppressions.push(this.normalizeSuppressionItem(item));
        }
      }
      // Support 2: Direct array [ ... ]
      else if (Array.isArray(parsed)) {
        for (const item of parsed) {
          this.suppressions.push(this.normalizeSuppressionItem(item));
        }
      }
      // Support 3: OASIS SARIF 2.1.0 log format { runs: [ { results: [ ... ] } ] }
      else if (parsed && Array.isArray(parsed.runs)) {
        for (const run of parsed.runs) {
          for (const result of run.results || []) {
            const loc = result.locations?.[0]?.physicalLocation;
            const file = loc?.artifactLocation?.uri || '';
            const line = loc?.region?.startLine || 1;
            const snippet = loc?.region?.snippet?.text || '';

            for (const supp of result.suppressions || []) {
              this.suppressions.push(this.normalizeSuppressionItem({
                id: supp.guid,
                ruleId: result.ruleId,
                file,
                line,
                lineHash: supp.properties?.lineHash || (snippet ? SuppressionStore.computeLineHash(snippet) : null),
                status: supp.status || 'accepted',
                justification: supp.justification || '',
                author: supp.properties?.author || this.defaultAuthor,
                createdAt: supp.properties?.createdAt || null,
                expiresAt: supp.properties?.expiresAt || null
              }));
            }
          }
        }
      }

      return this.suppressions;
    } catch (err) {
      console.warn(`[SuppressionStore] Failed to load suppressions from ${fileToLoad}: ${err.message}`);
      this.suppressions = [];
      return [];
    }
  }

  save(targetPath = null) {
    const fileToSave = targetPath ? path.resolve(targetPath) : this.filePath;
    if (!fileToSave) {
      throw new Error('SuppressionStore: Cannot save without a valid filePath specified.');
    }

    this.filePath = fileToSave;
    const parentDir = path.dirname(fileToSave);
    if (!fs.existsSync(parentDir)) {
      fs.mkdirSync(parentDir, { recursive: true });
    }

    // Deterministic ordering: ruleId ASC, file ASC, line ASC
    const sorted = [...this.suppressions].sort((a, b) => {
      if (a.ruleId !== b.ruleId) return (a.ruleId || '').localeCompare(b.ruleId || '');
      if (a.file !== b.file) return (a.file || '').localeCompare(b.file || '');
      return (Number(a.line) || 0) - (Number(b.line) || 0);
    });

    const formattedSuppressions = sorted.map(item => ({
      id: item.id || `SUP-${crypto.randomBytes(4).toString('hex')}`,
      ruleId: item.ruleId,
      file: item.file,
      line: Number(item.line) || 1,
      lineHash: item.lineHash || null,
      status: item.status || 'accepted',
      justification: item.justification || '',
      author: item.author || this.defaultAuthor,
      createdAt: item.createdAt || new Date().toISOString(),
      expiresAt: item.expiresAt || null
    }));

    const output = {
      $schema: 'https://raw.githubusercontent.com/WebSec-Nexus/java-vulncore/main/schema/suppressions-schema.json',
      version: '1.0.0',
      suppressions: formattedSuppressions
    };

    fs.writeFileSync(fileToSave, JSON.stringify(output, null, 2) + '\n', 'utf8');
    return output;
  }

  normalizeSuppressionItem(raw) {
    return {
      id: raw.id || `SUP-${crypto.randomBytes(4).toString('hex')}`,
      ruleId: raw.ruleId || raw.id || '',
      file: SuppressionStore.normalizePath(raw.file || raw.manifest || ''),
      line: Number(raw.line) > 0 ? Number(raw.line) : 1,
      lineHash: raw.lineHash || null,
      status: raw.status || 'accepted',
      justification: raw.justification || '',
      author: raw.author || this.defaultAuthor,
      createdAt: raw.createdAt || new Date().toISOString(),
      expiresAt: raw.expiresAt || null
    };
  }

  addSuppression(entry) {
    if (!entry || !entry.ruleId) {
      throw new Error('SuppressionStore: addSuppression requires at least a ruleId.');
    }

    const normalizedFile = SuppressionStore.normalizePath(entry.file || '');
    let lineHash = entry.lineHash || null;

    if (!lineHash && entry.lineContent) {
      lineHash = SuppressionStore.computeLineHash(entry.lineContent);
    }

    const item = {
      id: entry.id || `SUP-${crypto.randomBytes(4).toString('hex')}`,
      ruleId: entry.ruleId,
      file: normalizedFile,
      line: Number(entry.line) > 0 ? Number(entry.line) : 1,
      lineHash,
      status: entry.status || 'accepted',
      justification: entry.justification || '',
      author: entry.author || this.defaultAuthor,
      createdAt: entry.createdAt || new Date().toISOString(),
      expiresAt: entry.expiresAt || null
    };

    // Replace if exact match exists, else push
    const idx = this.suppressions.findIndex(s =>
      s.ruleId === item.ruleId &&
      s.file === item.file &&
      s.line === item.line
    );

    if (idx >= 0) {
      this.suppressions[idx] = { ...this.suppressions[idx], ...item };
      return this.suppressions[idx];
    }

    this.suppressions.push(item);
    return item;
  }

  isSuppressed(finding, sourceCode = null) {
    if (!finding) return false;

    const ruleId = finding.ruleId || finding.id || '';
    const findingFile = SuppressionStore.normalizePath(finding.file || finding.manifest || '');
    const findingLine = Number(finding.line) > 0 ? Number(finding.line) : 1;
    const now = Date.now();

    let lines = null;
    let findingLineHash = null;

    if (typeof sourceCode === 'string') {
      lines = sourceCode.split(/\r?\n/);
      const lineContent = lines[findingLine - 1] || '';
      findingLineHash = SuppressionStore.computeLineHash(lineContent);
    } else if (Array.isArray(sourceCode)) {
      lines = sourceCode;
      const lineContent = lines[findingLine - 1] || '';
      findingLineHash = SuppressionStore.computeLineHash(lineContent);
    } else if (finding.snippet) {
      findingLineHash = SuppressionStore.computeLineHash(finding.snippet);
    } else if (finding.lineHash) {
      findingLineHash = finding.lineHash;
    }

    // Match candidate suppressions by ruleId
    for (const supp of this.suppressions) {
      if (supp.ruleId !== ruleId) continue;

      // Status check: Rejected suppressions never suppress findings
      if (supp.status === 'rejected') continue;

      // Expiration check: Past expiration date renders suppression inactive
      if (supp.expiresAt) {
        const expDate = new Date(supp.expiresAt);
        if (!isNaN(expDate.getTime()) && expDate.getTime() < now) {
          continue;
        }
      }

      // File path matching (resilient against relative vs absolute paths)
      const suppFile = supp.file;
      const fileMatches = suppFile === findingFile ||
        findingFile.endsWith(`/${suppFile}`) ||
        suppFile.endsWith(`/${findingFile}`) ||
        findingFile.endsWith(suppFile) ||
        suppFile.endsWith(findingFile);

      if (!fileMatches) continue;

      // Case 1: Exact line number match
      if (supp.line === findingLine) {
        // If full sourceCode is provided and line content at findingLine differs from supp.lineHash,
        // check whether the original line drifted to another location nearby
        if (lines && supp.lineHash && findingLineHash && supp.lineHash !== findingLineHash) {
          const start = Math.max(0, findingLine - 16);
          const end = Math.min(lines.length, findingLine + 15);
          let foundDrift = false;
          for (let i = start; i < end; i++) {
            if (SuppressionStore.computeLineHash(lines[i]) === supp.lineHash) {
              foundDrift = true;
              break;
            }
          }
          if (foundDrift) {
            // The suppressed line exists at a different line number nearby; do not suppress this line
            continue;
          }
        }
        return true;
      }

      // Case 2: Location drift - line numbers differ but SHA-256 lineHash matches finding
      if (supp.lineHash && findingLineHash && supp.lineHash === findingLineHash) {
        return true;
      }

      // Case 3: Location drift - scan sourceCode lines within drift window (+/- 20 lines)
      if (lines && supp.lineHash) {
        const start = Math.max(0, supp.line - 21);
        const end = Math.min(lines.length, supp.line + 20);
        for (let i = start; i < end; i++) {
          if (SuppressionStore.computeLineHash(lines[i]) === supp.lineHash) {
            if (i + 1 === findingLine) {
              return true;
            }
          }
        }
      }
    }

    return false;
  }

  filterFindings(findings, options = {}) {
    const showSuppressed = Boolean(options.showSuppressed);
    const sourceCodeMap = options.sourceCodeMap || null;

    const active = [];
    const suppressed = [];

    for (const finding of findings || []) {
      const sourceCode = sourceCodeMap?.get?.(finding.file) ||
        sourceCodeMap?.[finding.file] ||
        null;

      const isSupp = this.isSuppressed(finding, sourceCode);

      if (isSupp) {
        const matchingSuppression = this.findMatchingSuppression(finding, sourceCode);
        const enriched = {
          ...finding,
          isSuppressed: true,
          suppression: matchingSuppression ? this.toSarifSuppression(matchingSuppression) : null
        };
        suppressed.push(enriched);
      } else {
        active.push(finding);
      }
    }

    return {
      active,
      suppressed,
      all: showSuppressed ? [...active, ...suppressed] : active
    };
  }

  findMatchingSuppression(finding, sourceCode = null) {
    const ruleId = finding.ruleId || finding.id;
    const findingFile = SuppressionStore.normalizePath(finding.file || '');
    const findingLine = Number(finding.line) || 1;

    for (const supp of this.suppressions) {
      if (supp.ruleId !== ruleId) continue;
      if (supp.status === 'rejected') continue;
      if (supp.file === findingFile || findingFile.endsWith(supp.file) || supp.file.endsWith(findingFile)) {
        if (supp.line === findingLine) return supp;
        if (supp.lineHash && finding.lineHash && supp.lineHash === finding.lineHash) return supp;
      }
    }
    return this.suppressions.find(s => s.ruleId === ruleId) || null;
  }

  toSarifSuppression(suppression) {
    if (!suppression) return null;

    const statusMap = {
      accepted: 'accepted',
      false_positive: 'accepted',
      in_review: 'underReview',
      underReview: 'underReview',
      rejected: 'rejected'
    };

    return {
      guid: suppression.id || crypto.randomUUID(),
      kind: 'external',
      status: statusMap[suppression.status] || 'accepted',
      justification: suppression.justification || '',
      location: {
        physicalLocation: {
          artifactLocation: {
            uri: (suppression.file || '').replace(/\\/g, '/')
          },
          region: {
            startLine: Number(suppression.line) || 1
          }
        }
      },
      properties: {
        author: suppression.author || this.defaultAuthor,
        createdAt: suppression.createdAt || new Date().toISOString(),
        expiresAt: suppression.expiresAt || null,
        lineHash: suppression.lineHash || null
      }
    };
  }
}
