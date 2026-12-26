// Role: Autonomous CI/CD Automated PR Review Bot & Git Diff Matcher
// Flow: Parse unified git diff -> match SAST/SCA findings against modified hunks -> partition introduced vs pre-existing -> generate GitHub PR Review API JSON & inline code suggestions
// Boundary: Pure JavaScript ESM, zero external dependencies (Node.js node:fs, node:path)

import fs from 'node:fs';
import path from 'node:path';
import { PatchGenerator } from '../remediation/patch_generator.mjs';

/**
 * Unified Git Diff Parser.
 * Parses git diff output into structured per-file hunks and modified line number sets.
 */
export class PrDiffParser {
  /**
   * Parses unified diff text into an array of file diff descriptors.
   * @param {string} diffText - Raw unified diff string (git diff output)
   * @returns {Array<Object>} List of parsed file diff objects
   */
  static parse(diffText = '') {
    if (!diffText || typeof diffText !== 'string') return [];

    const fileDiffs = [];
    const lines = diffText.split(/\r?\n/);
    let currentFile = null;
    let currentChunk = null;
    let currentNewLineNum = 0;
    let diffPosition = 0;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];

      // File header: diff --git a/path b/path
      if (line.startsWith('diff --git ')) {
        if (currentFile) {
          fileDiffs.push(currentFile);
        }

        const match = line.match(/^diff --git a\/(.+?) b\/(.+?)$/);
        const oldPath = match ? match[1] : '';
        const newPath = match ? match[2] : '';

        currentFile = {
          oldFile: oldPath,
          newFile: newPath,
          file: newPath || oldPath,
          isNew: false,
          isDeleted: false,
          isRename: oldPath !== newPath && oldPath !== '' && newPath !== '',
          chunks: [],
          modifiedLines: new Set(),
          addedLines: [],
          diffPositions: new Map()
        };
        currentChunk = null;
        diffPosition = 0;
        continue;
      }

      if (!currentFile) continue;

      diffPosition++;

      if (line.startsWith('new file mode ')) {
        currentFile.isNew = true;
        continue;
      }

      if (line.startsWith('deleted file mode ')) {
        currentFile.isDeleted = true;
        continue;
      }

      if (line.startsWith('--- ')) {
        if (line.includes('/dev/null')) {
          currentFile.isNew = true;
        }
        continue;
      }

      if (line.startsWith('+++ ')) {
        if (line.includes('/dev/null')) {
          currentFile.isDeleted = true;
        } else {
          const match = line.match(/^\+\+\+ b\/(.+)$/);
          if (match) {
            currentFile.newFile = match[1];
            currentFile.file = match[1];
          }
        }
        continue;
      }

      // Chunk header: @@ -oldStart,oldLen +newStart,newLen @@
      if (line.startsWith('@@ ')) {
        const chunkMatch = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/);
        if (chunkMatch) {
          const oldStart = parseInt(chunkMatch[1], 10);
          const oldLen = chunkMatch[2] !== undefined ? parseInt(chunkMatch[2], 10) : 1;
          const newStart = parseInt(chunkMatch[3], 10);
          const newLen = chunkMatch[4] !== undefined ? parseInt(chunkMatch[4], 10) : 1;

          currentNewLineNum = newStart;
          currentChunk = {
            header: line,
            oldStart,
            oldLen,
            newStart,
            newLen,
            context: chunkMatch[5]?.trim() || '',
            lines: []
          };
          currentFile.chunks.push(currentChunk);
        }
        continue;
      }

      // Inside a chunk
      if (currentChunk) {
        currentChunk.lines.push(line);

        if (line.startsWith('+')) {
          // Added / modified line
          currentFile.modifiedLines.add(currentNewLineNum);
          currentFile.addedLines.push({
            line: currentNewLineNum,
            content: line.slice(1)
          });
          currentFile.diffPositions.set(currentNewLineNum, diffPosition);
          currentNewLineNum++;
        } else if (line.startsWith('-')) {
          // Deleted line in old file, does not advance currentNewLineNum
        } else if (line.startsWith(' ') || line === '') {
          // Context line
          currentFile.diffPositions.set(currentNewLineNum, diffPosition);
          currentNewLineNum++;
        }
      }
    }

    if (currentFile) {
      fileDiffs.push(currentFile);
    }

    // Convert Set & Map to serializable structures for each file
    for (const fd of fileDiffs) {
      fd.modifiedLinesList = Array.from(fd.modifiedLines).sort((a, b) => a - b);
    }

    return fileDiffs;
  }
}

/**
 * CI/CD PR Review Engine.
 * Matches findings against diff modified lines, computes review verdict, and formats GitHub API payloads.
 */
export class PrReviewEngine {
  /**
   * Matches SAST / SCA findings against parsed git diff.
   * @param {Array<Object>} findings - Scanner findings
   * @param {Array<Object>} parsedDiffs - Parsed file diffs from PrDiffParser
   * @param {Object} [options={}] - Review configuration
   * @returns {Object} Partitioned findings and review verdict
   */
  static matchFindings(findings = [], parsedDiffs = [], options = {}) {
    const diffMap = new Map();
    for (const d of parsedDiffs) {
      const normalizedNew = d.newFile.replace(/\\/g, '/');
      const normalizedOld = d.oldFile.replace(/\\/g, '/');
      diffMap.set(normalizedNew, d);
      if (normalizedOld && !diffMap.has(normalizedOld)) {
        diffMap.set(normalizedOld, d);
      }
    }

    const introduced = [];
    const preExisting = [];

    for (const finding of findings) {
      const findingFile = (finding.file || '').replace(/\\/g, '/');
      const findingLine = finding.line || 1;

      // Find matching diff
      let matchedDiff = diffMap.get(findingFile);
      if (!matchedDiff) {
        // Try suffix match (e.g. src/App.java matches a/src/App.java or project/src/App.java)
        for (const [key, d] of diffMap.entries()) {
          if (key.endsWith(findingFile) || findingFile.endsWith(key)) {
            matchedDiff = d;
            break;
          }
        }
      }

      if (!matchedDiff) {
        // File not touched in this PR -> pre-existing
        preExisting.push(finding);
        continue;
      }

      // If file is newly created, all findings in it are introduced
      if (matchedDiff.isNew) {
        introduced.push({
          ...finding,
          isNewFile: true,
          diffPosition: matchedDiff.diffPositions?.get(findingLine) || 1
        });
        continue;
      }

      // Check if finding line is within modified lines
      if (matchedDiff.modifiedLines.has(findingLine)) {
        introduced.push({
          ...finding,
          isNewFile: false,
          diffPosition: matchedDiff.diffPositions?.get(findingLine) || 1
        });
      } else {
        preExisting.push(finding);
      }
    }

    // Determine GitHub Review event verdict
    const SEV_WEIGHT = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
    const maxIntroducedSev = introduced.reduce(
      (max, f) => Math.max(max, SEV_WEIGHT[f.severity] || 0),
      0
    );

    let event = 'APPROVE';
    let summaryHeadline = '✅ Approved: No new security vulnerabilities introduced in this pull request.';

    if (maxIntroducedSev >= 3) {
      // CRITICAL or HIGH introduced
      event = 'REQUEST_CHANGES';
      summaryHeadline = '❌ Changes Requested: High-severity or critical security vulnerabilities introduced in this PR.';
    } else if (maxIntroducedSev > 0) {
      // MEDIUM or LOW introduced
      event = options.failOnMedium ? 'REQUEST_CHANGES' : 'COMMENT';
      summaryHeadline = '💬 Review Comments: Security risks or code quality findings identified in changed lines.';
    } else if (preExisting.length > 0) {
      summaryHeadline = `✅ Approved: PR changes are clean (note: ${preExisting.length} pre-existing baseline findings exist in the codebase).`;
    }

    return {
      event,
      summaryHeadline,
      stats: {
        totalFindings: findings.length,
        introducedCount: introduced.length,
        preExistingCount: preExisting.length,
        criticalCount: introduced.filter(f => f.severity === 'CRITICAL').length,
        highCount: introduced.filter(f => f.severity === 'HIGH').length,
        mediumCount: introduced.filter(f => f.severity === 'MEDIUM').length,
        lowCount: introduced.filter(f => f.severity === 'LOW').length
      },
      introduced,
      preExisting
    };
  }

  /**
   * Formats the review result into a standard GitHub Pull Request Review API payload.
   * @param {Object} reviewResult - Output from matchFindings()
   * @param {Object} [options={}] - Options (commitId, workspaceRoot, etc.)
   * @returns {Object} Standard GitHub PR Review API JSON payload
   */
  static formatGitHubReview(reviewResult, options = {}) {
    const { event, summaryHeadline, stats, introduced, preExisting } = reviewResult;
    const comments = [];

    for (const f of introduced) {
      let commentBody = `### [${f.severity || 'MEDIUM'}] ${f.name || f.ruleId}\n\n`;
      commentBody += `**Rule:** \`${f.ruleId}\` | **CWE:** \`${f.cwe || 'N/A'}\` | **CVSS:** \`${f.cvssScore || 'N/A'}\`\n\n`;
      commentBody += `${f.description || f.message || ''}\n\n`;

      if (f.remediation) {
        commentBody += `> **Remediation Advice:** ${f.remediation}\n\n`;
      }

      // Check if automated patch suggestion can be generated
      let hasSuggestion = false;
      const workspaceRoot = options.workspaceRoot || process.cwd();
      const absFile = path.isAbsolute(f.file) ? f.file : path.join(workspaceRoot, f.file);

      if (PatchGenerator.canRemediate(f) && fs.existsSync(absFile)) {
        try {
          const sourceCode = fs.readFileSync(absFile, 'utf8');
          const patch = PatchGenerator.generatePatch(sourceCode, f, { filePath: f.file });
          if (patch && Array.isArray(patch.replacementLines) && patch.replacementLines.length > 0) {
            commentBody += `#### Proposed Remediation:\n\`\`\`suggestion\n${patch.replacementLines.join('\n')}\n\`\`\`\n`;
            hasSuggestion = true;
          }
        } catch {
          // Fallback to text advice if patch generation fails
        }
      }

      if (!hasSuggestion && f.remediationCode) {
        commentBody += `#### Proposed Fix:\n\`\`\`suggestion\n${f.remediationCode}\n\`\`\`\n`;
      }

      comments.push({
        path: f.file,
        line: f.line || 1,
        side: 'RIGHT',
        body: commentBody.trim()
      });
    }

    // Generate Markdown summary table
    let markdownTable = `## java-vulncore Security Review Report\n\n`;
    markdownTable += `### ${summaryHeadline}\n\n`;
    markdownTable += `| Metric | Count |\n|:---|:---:|\n`;
    markdownTable += `| **PR-Introduced Findings** | **${stats.introducedCount}** |\n`;
    markdownTable += `| 🚨 Critical | ${stats.criticalCount} |\n`;
    markdownTable += `| ⚠️ High | ${stats.highCount} |\n`;
    markdownTable += `| ℹ️ Medium | ${stats.mediumCount} |\n`;
    markdownTable += `| 🔍 Low | ${stats.lowCount} |\n`;
    markdownTable += `| 📦 Pre-existing Baseline | ${stats.preExistingCount} |\n\n`;

    if (introduced.length > 0) {
      markdownTable += `### New Vulnerabilities Introduced in this PR\n\n`;
      markdownTable += `| Severity | Rule ID | File:Line | Description | Auto-Fix |\n`;
      markdownTable += `|:---:|:---|:---|:---|:---:|\n`;
      for (const f of introduced) {
        const canFix = PatchGenerator.canRemediate(f) ? '✅ Available' : 'Manual';
        const cleanDesc = (f.description || f.message || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
        markdownTable += `| **${f.severity}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${cleanDesc} | ${canFix} |\n`;
      }
      markdownTable += `\n`;
    }

    if (preExisting.length > 0 && options.includeBaselineSummary) {
      markdownTable += `### Pre-Existing Baseline Findings (${preExisting.length} items)\n\n`;
      markdownTable += `> *Note: These vulnerabilities existed in the baseline prior to this PR and were not introduced in modified lines.*\n\n`;
    }

    markdownTable += `\n*Automated review generated by [java-vulncore](https://github.com/WebSec-Nexus/java-vulncore) v2.3.0*`;

    return {
      commit_id: options.commitId || undefined,
      event,
      body: markdownTable,
      comments
    };
  }
}

/**
 * Programmatic Autonomous PR Reviewer.
 */
export class PrReviewer {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Parses git diff text into structured file hunks.
   * @param {string} diffText
   * @returns {Array<Object>}
   */
  parseDiff(diffText) {
    return PrDiffParser.parse(diffText);
  }

  /**
   * Reviews findings against a git diff.
   * @param {Object} params
   * @param {string} [params.diffText] - Raw diff text
   * @param {string} [params.diffFile] - Path to diff file
   * @param {Array<Object>} params.findings - SAST / SCA findings
   * @param {Object} [params.options] - Configuration
   * @returns {Object} Review report with GitHub review payload
   */
  review({ diffText, diffFile, findings = [], options = {} }) {
    let rawDiff = diffText;
    if (!rawDiff && diffFile && fs.existsSync(diffFile)) {
      rawDiff = fs.readFileSync(diffFile, 'utf8');
    }

    if (!rawDiff) {
      throw new Error('PR Review requires either diffText or a valid diffFile path');
    }

    const parsedDiffs = PrDiffParser.parse(rawDiff);
    const matched = PrReviewEngine.matchFindings(findings, parsedDiffs, options);
    const githubReview = PrReviewEngine.formatGitHubReview(matched, {
      ...this.options,
      ...options
    });

    return {
      ...matched,
      githubReview
    };
  }

  /**
   * Exports the review payload to a JSON or Markdown file.
   * @param {Object} reviewResult
   * @param {string} outputPath
   */
  exportReview(reviewResult, outputPath) {
    const resolved = path.resolve(process.cwd(), outputPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });

    if (outputPath.endsWith('.json')) {
      fs.writeFileSync(resolved, JSON.stringify(reviewResult.githubReview, null, 2), 'utf8');
    } else {
      fs.writeFileSync(resolved, reviewResult.githubReview.body, 'utf8');
    }
    return resolved;
  }
}
