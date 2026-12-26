// Role: Automated Remediation Patch & Unified Diff Generator
// Flow: Inspect findings -> match secure fix pattern -> generate code replacement, unified diff & LSP textEdits
// Boundary: Pure JavaScript ESM, zero external dependencies

export class PatchGenerator {
  /**
   * Determine if an automated remediation recipe is available for the given finding.
   * @param {Object} finding
   * @returns {boolean}
   */
  static canRemediate(finding) {
    if (!finding || !finding.ruleId) return false;
    const supportedRules = new Set([
      'JAVA-SEC-004', // SQL Injection
      'JAVA-SEC-005', // SpEL Injection
      'JAVA-SEC-007', // Path Traversal / Zip Slip
      'JAVA-SEC-008', // XXE Injection
      'JAVA-SEC-009', // Hardcoded Secrets
      'JAVA-SEC-010', // Weak Cryptography
      'JAVA-SEC-011', // CORS Misconfiguration / CSRF
      'JAVA-SEC-012'  // Open Redirect
    ]);
    return supportedRules.has(finding.ruleId);
  }

  /**
   * Propose a remediation fix for a single finding on the provided source code.
   * @param {string} sourceCode Full Java source code
   * @param {Object} finding Vulnerability finding from RuleManager
   * @param {Object} options Options like filePath
   * @returns {Object|null} Remediation object with replacement and diff
   */
  static generatePatch(sourceCode, finding, options = {}) {
    if (!sourceCode || !finding || !finding.line) return null;

    const lines = sourceCode.split(/\r?\n/);
    const lineIdx = finding.line - 1;
    if (lineIdx < 0 || lineIdx >= lines.length) return null;

    const targetLine = lines[lineIdx];
    const indentMatch = targetLine.match(/^(\s*)/);
    const indent = indentMatch ? indentMatch[1] : '        ';

    let replacementLines = null;
    let description = '';
    let startLine = lineIdx;
    let endLine = lineIdx + 1; // exclusive

    switch (finding.ruleId) {
      case 'JAVA-SEC-010': {
        // Weak Cryptography fixes
        if (targetLine.includes('MessageDigest.getInstance("MD5"') || targetLine.includes("MessageDigest.getInstance('MD5'")) {
          replacementLines = [targetLine.replace(/MessageDigest\.getInstance\(["']MD5["']\)/g, 'MessageDigest.getInstance("SHA-256")')];
          description = 'Replace weak MD5 hash with cryptographic SHA-256';
        } else if (targetLine.includes('MessageDigest.getInstance("SHA-1"') || targetLine.includes("MessageDigest.getInstance('SHA-1'")) {
          replacementLines = [targetLine.replace(/MessageDigest\.getInstance\(["']SHA-1["']\)/g, 'MessageDigest.getInstance("SHA-256")')];
          description = 'Replace deprecated SHA-1 hash with cryptographic SHA-256';
        } else if (targetLine.includes('DES/CBC/PKCS5Padding') || targetLine.includes('DES/ECB/PKCS5Padding') || targetLine.includes('"DES"')) {
          replacementLines = [targetLine.replace(/Cipher\.getInstance\([^)]+\)/g, 'Cipher.getInstance("AES/GCM/NoPadding")')];
          description = 'Replace broken DES cipher with authenticated AES/GCM/NoPadding';
        } else if (targetLine.includes('AES/ECB/PKCS5Padding') || targetLine.includes('AES/ECB/NoPadding')) {
          replacementLines = [targetLine.replace(/Cipher\.getInstance\([^)]+\)/g, 'Cipher.getInstance("AES/GCM/NoPadding")')];
          description = 'Replace insecure AES/ECB mode with authenticated AES/GCM/NoPadding';
        } else if (targetLine.includes('new Random()')) {
          replacementLines = [targetLine.replace(/new\s+Random\(\)/g, 'new java.security.SecureRandom()')];
          description = 'Replace non-cryptographic Random with SecureRandom';
        }
        break;
      }

      case 'JAVA-SEC-004': {
        // SQL Injection fixes
        // Pattern 1: jdbcTemplate.update("... '" + var + "'") -> jdbcTemplate.update("... ?", var)
        const jdbcConcatMatch = targetLine.match(/jdbcTemplate\.update\(\s*"([^"]+)"\s*\+\s*([a-zA-Z0-9_]+)(?:\s*\+\s*"([^"]*)")?\s*\)/);
        if (jdbcConcatMatch) {
          const prefix = jdbcConcatMatch[1].replace(/'\s*$/, '').trim();
          const varName = jdbcConcatMatch[2];
          const suffix = (jdbcConcatMatch[3] || '').replace(/^\s*'/, '').trim();
          const query = `${prefix} ?${suffix ? ' ' + suffix : ''}`;
          replacementLines = [`${indent}jdbcTemplate.update("${query}", ${varName});`];
          description = 'Convert concatenated SQL query in JdbcTemplate to parameterized placeholder';
          break;
        }

        // Pattern 2: Statement stmt = conn.createStatement() & String sql = "... " + id; stmt.executeQuery(sql)
        if (targetLine.includes('stmt.executeQuery(') || targetLine.includes('.createStatement()')) {
          // Look backwards for String sql definition
          let sqlLineIdx = -1;
          for (let k = lineIdx; k >= Math.max(0, lineIdx - 5); k--) {
            if (/String\s+([a-zA-Z0-9_]+)\s*=\s*".*"\s*\+/.test(lines[k])) {
              sqlLineIdx = k;
              break;
            }
          }

          if (sqlLineIdx !== -1) {
            const sqlLine = lines[sqlLineIdx];
            const sqlVarMatch = sqlLine.match(/String\s+([a-zA-Z0-9_]+)\s*=\s*"([^"]+)"\s*\+\s*([a-zA-Z0-9_]+)/);
            if (sqlVarMatch) {
              const sqlVar = sqlVarMatch[1];
              const rawSql = sqlVarMatch[2].replace(/'\s*$/, '').trim();
              const paramVar = sqlVarMatch[3];

              startLine = sqlLineIdx;
              endLine = lineIdx + 1;
              replacementLines = [
                `${indent}String ${sqlVar} = "${rawSql} ?";`,
                `${indent}try (java.sql.PreparedStatement pstmt = conn.prepareStatement(${sqlVar})) {`,
                `${indent}    pstmt.setString(1, ${paramVar});`,
                `${indent}    try (java.sql.ResultSet rs = pstmt.executeQuery()) {`,
                `${indent}        // Process secure parameterized query results`,
                `${indent}    }`,
                `${indent}}`
              ];
              description = 'Convert Statement concatenation to safe PreparedStatement parameter binding';
              break;
            }
          }

          // Direct statement query replacement fallback
          replacementLines = [
            `${indent}// REMEDIATION (JAVA-SEC-004): Use PreparedStatement with parameterized query binding:`,
            `${indent}try (java.sql.PreparedStatement pstmt = conn.prepareStatement("/* Parameterized query */")) {`,
            `${indent}    // pstmt.setObject(1, parameter);`,
            `${indent}    try (java.sql.ResultSet rs = pstmt.executeQuery()) { /* ... */ }`,
            `${indent}}`
          ];
          description = 'Convert raw Statement to PreparedStatement';
        }
        break;
      }

      case 'JAVA-SEC-005': {
        // SpEL Injection fixes
        if (targetLine.includes('.getValue()')) {
          replacementLines = [
            targetLine.replace(
              /\.getValue\(\)/g,
              '.getValue(org.springframework.expression.spel.support.SimpleEvaluationContext.forReadOnlyDataBinding().build())'
            )
          ];
          description = 'Enforce SimpleEvaluationContext.forReadOnlyDataBinding() to restrict SpEL evaluation';
        } else if (targetLine.includes('new StandardEvaluationContext(')) {
          replacementLines = [
            targetLine.replace(
              /new\s+StandardEvaluationContext\([^)]*\)/g,
              'org.springframework.expression.spel.support.SimpleEvaluationContext.forReadOnlyDataBinding().build()'
            )
          ];
          description = 'Replace unsafe StandardEvaluationContext with restricted SimpleEvaluationContext';
        }
        break;
      }

      case 'JAVA-SEC-008': {
        // XXE Injection fixes: inject safe parser configuration
        if (targetLine.includes('DocumentBuilderFactory.newInstance()')) {
          const varMatch = targetLine.match(/([a-zA-Z0-9_]+)\s*=\s*DocumentBuilderFactory\.newInstance\(\)/);
          const varName = varMatch ? varMatch[1] : 'factory';
          replacementLines = [
            targetLine,
            `${indent}${varName}.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);`,
            `${indent}${varName}.setFeature("http://xml.org/sax/features/external-general-entities", false);`,
            `${indent}${varName}.setFeature("http://xml.org/sax/features/external-parameter-entities", false);`
          ];
          description = 'Configure XML parser factory with disallow-doctype-decl and disable external general/parameter entities';
        } else if (targetLine.includes('SAXParserFactory.newInstance()')) {
          const varMatch = targetLine.match(/([a-zA-Z0-9_]+)\s*=\s*SAXParserFactory\.newInstance\(\)/);
          const varName = varMatch ? varMatch[1] : 'factory';
          replacementLines = [
            targetLine,
            `${indent}${varName}.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);`,
            `${indent}${varName}.setFeature("http://xml.org/sax/features/external-general-entities", false);`,
            `${indent}${varName}.setFeature("http://xml.org/sax/features/external-parameter-entities", false);`
          ];
          description = 'Configure SAX parser factory to disallow DOCTYPE declarations and external entities';
        }
        break;
      }

      case 'JAVA-SEC-007': {
        // Path Traversal / Zip Slip fixes
        if (targetLine.includes('new File(') || targetLine.includes('new FileInputStream(')) {
          const fileVarMatch = targetLine.match(/File\s+([a-zA-Z0-9_]+)\s*=\s*new\s+File\(\s*([a-zA-Z0-9_]+)\s*,\s*([a-zA-Z0-9_]+)\s*\)/);
          if (fileVarMatch) {
            const destVar = fileVarMatch[1];
            const baseDirVar = fileVarMatch[2];
            replacementLines = [
              targetLine,
              `${indent}if (!${destVar}.getCanonicalPath().startsWith(${baseDirVar}.getCanonicalPath() + java.io.File.separator)) {`,
              `${indent}    throw new SecurityException("Path traversal or zip slip attempt detected: " + ${destVar}.getName());`,
              `${indent}}`
            ];
            description = 'Add canonical path boundary verification guard against Zip Slip and Path Traversal';
          } else {
            replacementLines = [
              `${indent}// Verify canonical path resides strictly inside intended root directory:`,
              `${indent}java.io.File targetFile = /* file reference */;`,
              `${indent}if (!targetFile.getCanonicalPath().startsWith(allowedDir.getCanonicalPath() + java.io.File.separator)) {`,
              `${indent}    throw new SecurityException("Illegal directory traversal path: " + targetFile.getName());`,
              `${indent}}`,
              targetLine
            ];
            description = 'Add path canonicalization check';
          }
        }
        break;
      }

      case 'JAVA-SEC-009': {
        // Hardcoded Secrets fixes: replace with System.getenv()
        if (targetLine.match(/["'][A-Za-z0-9+/=_-]{16,}["']/)) {
          const secretMatch = targetLine.match(/([a-zA-Z0-9_]+)\s*=\s*["'][^"']+["']/);
          if (secretMatch) {
            const varName = secretMatch[1];
            const envKey = varName.replace(/([a-z])([A-Z])/g, '$1_$2').toUpperCase();
            replacementLines = [
              targetLine.replace(/=\s*["'][^"']+["']/, `= System.getenv("${envKey}") != null ? System.getenv("${envKey}") : ""`)
            ];
            description = `Replace hardcoded secret literal with environment variable System.getenv("${envKey}")`;
          }
        }
        break;
      }

      case 'JAVA-SEC-011': {
        // CORS / CSRF fixes
        if (targetLine.includes('@CrossOrigin("*")') || targetLine.includes('@CrossOrigin(origins = "*")')) {
          replacementLines = [
            targetLine.replace(/@CrossOrigin\([^)]*\)/, '@CrossOrigin(origins = "${cors.allowed-origins}")')
          ];
          description = 'Replace wildcard CORS origin with restricted configurable property binding';
        } else if (targetLine.includes('.csrf().disable()')) {
          replacementLines = [
            targetLine.replace(/\.csrf\(\)\.disable\(\)/, '.csrf(org.springframework.security.config.Customizer.withDefaults())')
          ];
          description = 'Re-enable default Spring Security CSRF protection';
        }
        break;
      }

      case 'JAVA-SEC-012': {
        // Open Redirect fixes
        if (targetLine.includes('.sendRedirect(')) {
          const redMatch = targetLine.match(/([a-zA-Z0-9_]+)\.sendRedirect\(\s*([a-zA-Z0-9_]+)\s*\)/);
          if (redMatch) {
            const respVar = redMatch[1];
            const urlVar = redMatch[2];
            replacementLines = [
              `${indent}if (!${urlVar}.startsWith("/") || ${urlVar}.startsWith("//")) {`,
              `${indent}    throw new IllegalArgumentException("Untrusted external redirect URL: " + ${urlVar});`,
              `${indent}}`,
              targetLine
            ];
            description = 'Validate redirect target begins with a relative path and rejects external URLs';
          }
        }
        break;
      }
    }

    if (!replacementLines) return null;

    const originalChunk = lines.slice(startLine, endLine).join('\n');
    const replacementChunk = replacementLines.join('\n');

    // Build new source code with this patch applied
    const newLines = [...lines.slice(0, startLine), ...replacementLines, ...lines.slice(endLine)];
    const remediatedSource = newLines.join('\n');

    const filePath = options.filePath || finding.file || 'Source.java';
    const diff = PatchGenerator.generateUnifiedDiff(filePath, originalChunk, replacementChunk, startLine + 1);

    // Compute LSP TextEdit range (0-based)
    const textEdit = {
      range: {
        start: { line: startLine, character: 0 },
        end: { line: endLine - 1, character: lines[endLine - 1].length }
      },
      newText: replacementChunk
    };

    return {
      ruleId: finding.ruleId,
      file: filePath,
      line: finding.line,
      col: finding.col || 1,
      description,
      originalText: originalChunk,
      replacementText: replacementChunk,
      remediatedSource,
      diff,
      textEdit
    };
  }

  /**
   * Apply all available remediation patches to a source code string in reverse line order.
   * Reverse line order prevents line offset skewing.
   * @param {string} sourceCode
   * @param {Array<Object>} findings
   * @param {Object} options
   * @returns {Object}
   */
  static applyAllPatches(sourceCode, findings = [], options = {}) {
    if (!sourceCode) {
      return { remediatedSource: '', diff: '', appliedCount: 0, patches: [] };
    }

    const remediable = findings
      .filter(f => PatchGenerator.canRemediate(f))
      .sort((a, b) => b.line - a.line); // Sort descending by line

    let currentSource = sourceCode;
    const appliedPatches = [];

    for (const finding of remediable) {
      const patch = PatchGenerator.generatePatch(currentSource, finding, options);
      if (patch && patch.remediatedSource) {
        currentSource = patch.remediatedSource;
        appliedPatches.push(patch);
      }
    }

    const filePath = options.filePath || (findings[0] && findings[0].file) || 'Source.java';
    const fullDiff = PatchGenerator.generateUnifiedDiff(filePath, sourceCode, currentSource);

    return {
      remediatedSource: currentSource,
      diff: fullDiff,
      appliedCount: appliedPatches.length,
      patches: appliedPatches
    };
  }

  /**
   * Generate standard unified diff string representation (compatible with git apply / patch).
   * @param {string} filePath
   * @param {string} oldText
   * @param {string} newText
   * @param {number} [startLine=1]
   * @returns {string}
   */
  static generateUnifiedDiff(filePath, oldText, newText, startLine = 1) {
    if (oldText === newText) return '';

    const oldLines = oldText ? oldText.split(/\r?\n/) : [];
    const newLines = newText ? newText.split(/\r?\n/) : [];

    const header = [
      `--- a/${filePath}`,
      `+++ b/${filePath}`,
      `@@ -${startLine},${oldLines.length} +${startLine},${newLines.length} @@`
    ];

    const diffLines = [];
    for (const line of oldLines) {
      diffLines.push(`-${line}`);
    }
    for (const line of newLines) {
      diffLines.push(`+${line}`);
    }

    return [...header, ...diffLines].join('\n') + '\n';
  }
}
