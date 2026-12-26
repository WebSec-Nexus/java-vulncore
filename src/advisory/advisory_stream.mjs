// Role: Real-time Live Advisory Stream & Offline Cryptographic Snapshot Store
// Flow: OSV v1 JSON schema parsing -> SHA-256 integrity check -> Deterministic snapshot store -> Package query & SCA enrichment
// Boundary: Pure JavaScript ESM, zero external dependencies

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { MavenVersion } from '../sca/maven_version.mjs';
import { CvssCalculator } from '../cve/cvss_calculator.mjs';

export class AdvisoryStream {
  constructor() {
    this.advisories = new Map(); // id -> parsed advisory
    this.packageIndex = new Map(); // 'groupId:artifactId' -> Array<{ advisory, package }>
  }

  get size() {
    return this.advisories.size;
  }

  clear() {
    this.advisories.clear();
    this.packageIndex.clear();
  }

  /**
   * Parses an OSV (Open Source Vulnerabilities) v1 JSON schema entry.
   *
   * @param {object} entry - OSV v1 schema JSON object
   * @returns {object} Normalized advisory object
   */
  parseOsvEntry(entry) {
    if (!entry || typeof entry !== 'object') {
      throw new Error('Invalid OSV entry: expected object');
    }

    const id = entry.id || '';
    const aliases = Array.isArray(entry.aliases) ? [...entry.aliases] : [];

    // Find CVE alias or check if id is CVE
    const cve = aliases.find(a => /^CVE-\d{4}-\d+$/i.test(a)) ||
      (/^CVE-\d{4}-\d+$/i.test(id) ? id : null);

    const summary = entry.summary || '';
    const details = entry.details || '';
    const published = entry.published || null;
    const modified = entry.modified || null;

    // Extract CVSS v3 vector & compute score
    let cvssVector = null;
    if (Array.isArray(entry.severity)) {
      const v3 = entry.severity.find(s =>
        s.type === 'CVSS_V3' ||
        s.type === 'CVSS_V4' ||
        (typeof s.score === 'string' && s.score.startsWith('CVSS:3'))
      );
      if (v3?.score) cvssVector = v3.score;
    }

    if (!cvssVector && entry.database_specific?.cvssVector) {
      cvssVector = entry.database_specific.cvssVector;
    }

    let cvssScore = null;
    if (cvssVector) {
      try {
        cvssScore = CvssCalculator.calculateScore(cvssVector);
      } catch {
        cvssScore = null;
      }
    }

    if (cvssScore === null && entry.database_specific?.cvssScore !== undefined) {
      cvssScore = Number(entry.database_specific.cvssScore);
    }

    // Determine severity rating
    let severity = 'UNKNOWN';
    if (entry.database_specific?.severity) {
      severity = String(entry.database_specific.severity).toUpperCase();
    } else if (cvssScore !== null) {
      severity = CvssCalculator.getSeverityRating(cvssScore);
    }

    // Extract CWE IDs
    const cweList = [];
    if (Array.isArray(entry.database_specific?.cwe_ids)) {
      cweList.push(...entry.database_specific.cwe_ids);
    }

    // Parse affected packages and version intervals
    const affectedPackages = [];
    if (Array.isArray(entry.affected)) {
      for (const aff of entry.affected) {
        const ecosystem = aff.package?.ecosystem || 'Maven';
        const rawName = aff.package?.name || '';
        let groupId = '';
        let artifactId = '';

        if (rawName.includes(':')) {
          const parts = rawName.split(':');
          groupId = parts[0].trim();
          artifactId = parts[1].trim();
        } else if (aff.package?.purl && aff.package.purl.startsWith('pkg:maven/')) {
          const match = aff.package.purl.match(/^pkg:maven\/([^/@]+)\/([^/@]+)/);
          if (match) {
            groupId = match[1];
            artifactId = match[2];
          }
        } else {
          artifactId = rawName.trim();
        }

        const component = groupId && artifactId ? `${groupId}:${artifactId}` : rawName;

        // Parse OSV events into concrete intervals
        const intervals = [];
        if (Array.isArray(aff.ranges)) {
          for (const r of aff.ranges) {
            let currentIntro = null;
            for (const ev of r.events || []) {
              if (ev.introduced !== undefined) {
                if (currentIntro !== null) {
                  intervals.push({ introduced: currentIntro, fixed: null, lastAffected: null });
                }
                currentIntro = ev.introduced;
              } else if (ev.fixed !== undefined) {
                intervals.push({ introduced: currentIntro ?? '0', fixed: ev.fixed, lastAffected: null });
                currentIntro = null;
              } else if (ev.last_affected !== undefined) {
                intervals.push({ introduced: currentIntro ?? '0', fixed: null, lastAffected: ev.last_affected });
                currentIntro = null;
              } else if (ev.limit !== undefined) {
                intervals.push({ introduced: currentIntro ?? '0', fixed: ev.limit, lastAffected: null });
                currentIntro = null;
              }
            }
            if (currentIntro !== null) {
              intervals.push({ introduced: currentIntro, fixed: null, lastAffected: null });
            }
          }
        }

        // Generate Maven version range strings from intervals
        const rangeStrings = [];
        for (const it of intervals) {
          let rangeStr = '';
          if (it.lastAffected) {
            rangeStr = (it.introduced === '0' || !it.introduced)
              ? `(, ${it.lastAffected}]`
              : `[${it.introduced}, ${it.lastAffected}]`;
          } else if (it.fixed) {
            rangeStr = (it.introduced === '0' || !it.introduced)
              ? `(, ${it.fixed})`
              : `[${it.introduced}, ${it.fixed})`;
          } else {
            rangeStr = (it.introduced === '0' || !it.introduced)
              ? `(, )`
              : `[${it.introduced}, )`;
          }
          rangeStrings.push(rangeStr);
        }

        const fixedVersions = intervals.map(i => i.fixed).filter(Boolean);
        const primaryFixed = fixedVersions[0] || null;

        if (Array.isArray(aff.database_specific?.cwe_ids)) {
          cweList.push(...aff.database_specific.cwe_ids);
        }

        affectedPackages.push({
          groupId,
          artifactId,
          component,
          ecosystem,
          intervals,
          rangeStrings,
          versions: Array.isArray(aff.versions) ? [...aff.versions] : [],
          fixedVersion: primaryFixed,
          databaseSpecific: aff.database_specific || {}
        });
      }
    }

    // Extract references
    const references = [];
    if (Array.isArray(entry.references)) {
      for (const ref of entry.references) {
        if (typeof ref === 'string') {
          references.push(ref);
        } else if (ref && typeof ref === 'object' && ref.url) {
          references.push(ref.url);
        }
      }
    }

    return {
      id,
      aliases,
      cve,
      summary,
      details,
      severity,
      cvssScore,
      cvssVector,
      cwe: Array.from(new Set(cweList)),
      affectedPackages,
      references,
      published,
      modified,
      raw: entry
    };
  }

  /**
   * Adds a single OSV advisory entry into memory and builds indices.
   *
   * @param {object} entry - Raw OSV JSON entry or parsed advisory
   * @returns {object} Parsed advisory
   */
  addAdvisory(entry) {
    const parsed = entry.affectedPackages ? entry : this.parseOsvEntry(entry);
    this.advisories.set(parsed.id, parsed);

    for (const pkg of parsed.affectedPackages) {
      if (pkg.component) {
        if (!this.packageIndex.has(pkg.component)) {
          this.packageIndex.set(pkg.component, []);
        }
        this.packageIndex.get(pkg.component).push({ advisory: parsed, package: pkg });
      }
    }

    return parsed;
  }

  /**
   * Retrieves an advisory by its primary identifier.
   *
   * @param {string} id - Advisory ID (e.g., 'GHSA-...' or 'CVE-...')
   * @returns {object|null}
   */
  getAdvisory(id) {
    return this.advisories.get(id) || null;
  }

  /**
   * Verifies SHA-256 cryptographic integrity of a data buffer against expected hex string.
   *
   * @param {Buffer|string} dataBuffer - Input data
   * @param {string} expectedSha256 - Expected 64-char hex hash (supports sha256sum format with filenames)
   * @returns {boolean} True if matching, false otherwise
   */
  verifyIntegrity(dataBuffer, expectedSha256) {
    if (!dataBuffer || !expectedSha256) return false;
    const actualHash = crypto.createHash('sha256').update(dataBuffer).digest('hex').toLowerCase();
    const cleanExpected = String(expectedSha256).trim().split(/\s+/)[0].toLowerCase();
    return actualHash === cleanExpected && actualHash.length === 64;
  }

  /**
   * Creates a deterministic JSON snapshot and a companion .sha256 cryptographic integrity file.
   *
   * @param {Array<object>} advisories - Array of OSV advisory entries
   * @param {string} outputPath - Output file path
   * @returns {{ outputPath: string, sha256Path: string, sha256: string, count: number }}
   */
  createSnapshot(advisories, outputPath) {
    if (!Array.isArray(advisories)) {
      throw new Error('createSnapshot expects an array of advisories');
    }

    // Deterministic sorting by advisory ID
    const sorted = [...advisories].sort((a, b) => (a.id || '').localeCompare(b.id || ''));
    const content = JSON.stringify(sorted, null, 2) + '\n';

    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, content, 'utf8');

    const hash = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
    const sha256Path = `${outputPath}.sha256`;
    fs.writeFileSync(sha256Path, `${hash}  ${path.basename(outputPath)}\n`, 'utf8');

    return {
      outputPath,
      sha256Path,
      sha256: hash,
      count: sorted.length
    };
  }

  /**
   * Loads advisories from an offline snapshot file with optional SHA-256 integrity verification.
   *
   * @param {string} filePath - Path to JSON snapshot file
   * @param {object} [options]
   * @param {boolean} [options.verifySha256=true] - Verify companion .sha256 file
   * @param {string} [options.sha256Path] - Custom path to .sha256 file
   * @param {boolean} [options.requireSha256=false] - Fail if .sha256 companion is missing
   * @returns {{ count: number, filePath: string, verified: boolean }}
   */
  loadSnapshot(filePath, options = {}) {
    if (!fs.existsSync(filePath)) {
      throw new Error(`Snapshot file not found: ${filePath}`);
    }

    const verifySha256 = options.verifySha256 !== false;
    const sha256Path = options.sha256Path || `${filePath}.sha256`;
    const dataBuffer = fs.readFileSync(filePath);
    let verified = false;

    if (verifySha256) {
      if (fs.existsSync(sha256Path)) {
        const expectedSha = fs.readFileSync(sha256Path, 'utf8');
        if (!this.verifyIntegrity(dataBuffer, expectedSha)) {
          throw new Error(`SHA-256 integrity verification failed for snapshot: ${filePath}`);
        }
        verified = true;
      } else if (options.requireSha256) {
        throw new Error(`Companion .sha256 integrity file not found: ${sha256Path}`);
      }
    }

    const parsed = JSON.parse(dataBuffer.toString('utf8'));
    const entries = Array.isArray(parsed)
      ? parsed
      : (Array.isArray(parsed.advisories) ? parsed.advisories : [parsed]);

    let loadedCount = 0;
    for (const entry of entries) {
      this.addAdvisory(entry);
      loadedCount++;
    }

    return {
      count: loadedCount,
      filePath,
      verified
    };
  }

  /**
   * Queries advisory stream for vulnerabilities matching a specific Maven package and version.
   * Supports:
   *   queryPackage(groupId, artifactId, version)
   *   queryPackage('groupId:artifactId', version)
   *
   * @param {string} groupIdOrCoord - Maven groupId or 'groupId:artifactId' coordinate
   * @param {string} artifactIdOrVersion - Maven artifactId or version string if coordinate used
   * @param {string} [versionOpt] - Version string when groupId and artifactId provided separately
   * @returns {Array<object>} Matching advisories
   */
  queryPackage(groupIdOrCoord, artifactIdOrVersion, versionOpt) {
    let groupId;
    let artifactId;
    let version;

    if (versionOpt !== undefined) {
      groupId = groupIdOrCoord;
      artifactId = artifactIdOrVersion;
      version = versionOpt;
    } else if (typeof groupIdOrCoord === 'string' && groupIdOrCoord.includes(':')) {
      const parts = groupIdOrCoord.split(':');
      groupId = parts[0].trim();
      artifactId = parts[1].trim();
      version = artifactIdOrVersion;
    } else {
      groupId = groupIdOrCoord;
      artifactId = artifactIdOrVersion;
      version = null;
    }

    if (!groupId || !artifactId || !version) {
      return [];
    }

    const key = `${groupId}:${artifactId}`;
    const candidates = this.packageIndex.get(key) || [];
    const results = [];
    const seenIds = new Set();

    for (const { advisory, package: pkg } of candidates) {
      let isAffected = false;
      let matchedRange = null;

      // 1. Direct explicit version match
      if (pkg.versions.includes(version)) {
        isAffected = true;
        matchedRange = `version:${version}`;
      }

      // 2. Interval evaluation using MavenVersion comparator
      if (!isAffected && pkg.intervals.length > 0) {
        for (let i = 0; i < pkg.intervals.length; i++) {
          const it = pkg.intervals[i];
          let satisfiesLower = true;
          let satisfiesUpper = true;

          if (it.introduced && it.introduced !== '0') {
            satisfiesLower = MavenVersion.compare(version, it.introduced) >= 0;
          }

          if (it.fixed) {
            satisfiesUpper = MavenVersion.compare(version, it.fixed) < 0;
          } else if (it.lastAffected) {
            satisfiesUpper = MavenVersion.compare(version, it.lastAffected) <= 0;
          }

          if (satisfiesLower && satisfiesUpper) {
            isAffected = true;
            matchedRange = pkg.rangeStrings[i] || `${it.introduced || 0} - ${it.fixed || 'latest'}`;
            break;
          }
        }
      }

      // 3. Fallback evaluation with MavenVersion.satisfies against rangeStrings
      if (!isAffected && pkg.rangeStrings.length > 0) {
        for (const rStr of pkg.rangeStrings) {
          if (MavenVersion.satisfies(version, rStr)) {
            isAffected = true;
            matchedRange = rStr;
            break;
          }
        }
      }

      if (isAffected && !seenIds.has(advisory.id)) {
        seenIds.add(advisory.id);
        results.push({
          id: advisory.id,
          aliases: advisory.aliases,
          cve: advisory.cve,
          summary: advisory.summary,
          details: advisory.details,
          severity: advisory.severity,
          cvssScore: advisory.cvssScore,
          cvssVector: advisory.cvssVector,
          cwe: advisory.cwe,
          component: key,
          matchedVersion: version,
          vulnerableRange: matchedRange || pkg.rangeStrings[0] || '',
          fixedVersion: pkg.fixedVersion,
          references: advisory.references
        });
      }
    }

    return results;
  }

  /**
   * Enriches SCA findings by cross-referencing with the advisory stream.
   *
   * @param {Array<object>} scaFindings - Array of SCA finding objects
   * @returns {Array<object>} Enriched findings
   */
  enrichScaFindings(scaFindings) {
    if (!Array.isArray(scaFindings)) return [];

    for (const finding of scaFindings) {
      let component = finding.component;
      if (!component && finding.groupId && finding.artifactId) {
        component = `${finding.groupId}:${finding.artifactId}`;
      }

      const version = finding.version;
      if (!component || !version) continue;

      const matches = this.queryPackage(component, version);
      if (matches.length > 0) {
        finding.liveAdvisories = matches.map(m => m.id);
        const aliases = matches.flatMap(m => m.aliases || []);
        finding.aliases = Array.from(new Set([...(finding.aliases || []), ...aliases]));
        finding.enriched = true;

        // Upgrade CVSS if live stream provides a higher calculated score
        const maxScore = Math.max(...matches.map(m => m.cvssScore || 0));
        if (maxScore > (finding.cvssScore || 0)) {
          finding.cvssScore = maxScore;
          const matchWithMax = matches.find(m => m.cvssScore === maxScore);
          if (matchWithMax?.cvssVector) {
            finding.cvssVector = matchWithMax.cvssVector;
          }
        }

        // Attach fixed version remediation recommendation
        const fixed = matches.find(m => m.fixedVersion)?.fixedVersion;
        if (fixed && !finding.fixedVersion) {
          finding.fixedVersion = fixed;
          if (!finding.remediation) {
            finding.remediation = `Upgrade ${component} to version ${fixed} or higher`;
          }
        }

        // Merge references
        const allRefs = matches.flatMap(m => m.references || []);
        if (allRefs.length > 0) {
          finding.references = Array.from(new Set([...(finding.references || []), ...allRefs]));
        }
      }
    }

    return scaFindings;
  }
}
