// Role: Bouncy Castle OpenPGP & Signed Detached Armor Cryptographic Verifier
// Flow: Inspect Java/Kotlin AST and PGP keyrings -> detect unverified subkey expiration, weak digest algorithms, missing keyring integrity, and armored stream smuggling -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering org.bouncycastle.openpgp classes, methods, and ASCII Armor streams

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const PGP_SECURITY_RULES = {
  UNVERIFIED_SUBKEY_EXPIRATION: {
    ruleId: 'PGP-SEC-001',
    cwe: 'CWE-295',
    name: 'Unverified Signature Subkey Expiration & Revocation Status',
    severity: 'CRITICAL',
    description: 'Detects Bouncy Castle OpenPGP signature verification routines (PGPSignature.verify(), PGPSignature.verifyCertification(), or PGPSignatureList) where subkey expiration checks (getKeyExpirationTime(), getValidSeconds(), hasRevocation()) or revocation checks (isRevoked()) are missing before trusting the signature. Expired or revoked signing subkeys compromise cryptographic trust chains.'
  },
  WEAK_DIGEST_ALGORITHM: {
    ruleId: 'PGP-SEC-002',
    cwe: 'CWE-328',
    name: 'Weak Digest Algorithm in PGP Signature Generation or Verification',
    severity: 'HIGH',
    description: 'Detects usage of deprecated or broken hash algorithms in PGP signature generator (PGPSignatureGenerator) or verification routines. Flags HashAlgorithmTags.MD5, HashAlgorithmTags.SHA1, HashAlgorithmTags.RIPEMD160, PGPUtil.MD5, PGPUtil.SHA1, or legacy numeric hash algorithm IDs (1, 2, 3). Mandates modern SHA-256 (HashAlgorithmTags.SHA256), SHA-384, SHA-512, or EdDSA.'
  },
  MISSING_KEYRING_INTEGRITY: {
    ruleId: 'PGP-SEC-003',
    cwe: 'CWE-347',
    name: 'Missing Keyring Integrity Verification & Fingerprint Validation',
    severity: 'HIGH',
    description: 'Detects loading of PGPPublicKeyRing, PGPPublicKeyRingCollection, PGPSecretKeyRing, or KeyRing streams without calculating and verifying the master key fingerprint (getFingerprint(), getPublicKey().getFingerprint(), or comparison against an authorized fingerprint allowlist). Importing unauthenticated public keyrings enables man-in-the-middle key substitution.'
  },
  ARMORED_ASCII_SMUGGLING: {
    ruleId: 'PGP-SEC-004',
    cwe: 'CWE-20',
    name: 'Unchecked Armored ASCII Stream & Signature Packet Boundary Smuggling',
    severity: 'MEDIUM',
    description: 'Detects parsing of ArmoredInputStream or PGPUtil.getDecoderStream() without checking for cleartext signature headers (isClearText()), lacking armor header validation (getArmorHeaders()), or neglecting packet boundary verification, allowing armored signature smuggling or trailing unauthenticated payload injection.'
  }
};

const WEAK_HASH_REGEX = /(?:HashAlgorithmTags\.(?:MD5|SHA1|RIPEMD160)|PGPUtil\.(?:MD5|SHA1|RIPEMD160)|PGPHashAlgorithm\.(?:MD5|SHA1|RIPEMD160))/i;
const NUMERIC_WEAK_HASH_REGEX = /new\s+(?:Jca)?PGPContentSignerBuilder\s*\(\s*(?:1|2|3|HashAlgorithmTags\.MD5|HashAlgorithmTags\.SHA1|HashAlgorithmTags\.RIPEMD160|PGPUtil\.MD5|PGPUtil\.SHA1)\s*[,)]/i;

export class OpenPgpVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for OpenPGP signatures, keyrings, and armored streams
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];

    const reportFinding = (rule, line = 1, col = 1, snippet = '', message = '', remediation = '') => {
      findings.push({
        ruleId: rule.ruleId,
        cwe: rule.cwe,
        name: rule.name,
        severity: rule.severity,
        filename,
        line,
        col,
        snippet: snippet || lines[line - 1]?.trim() || '',
        message,
        remediation
      });
    };

    const hasRevocationOrExpiryCheckInScope = (node) => {
      if (!source) return false;
      const lower = source.toLowerCase();
      return lower.includes('isrevoked()') ||
             lower.includes('getkeyexpirationtime()') ||
             lower.includes('getvalidseconds()') ||
             lower.includes('hasrevocation()') ||
             lower.includes('checkexpiration(') ||
             lower.includes('checkrevocation(');
    };

    const hasFingerprintCheckInScope = () => {
      if (!source) return false;
      const lower = source.toLowerCase();
      return lower.includes('getfingerprint()') ||
             lower.includes('fingerprint') && lower.includes('equals(') ||
             lower.includes('allowlist') ||
             lower.includes('trustedfingerprint');
    };

    const hasArmoredHeaderCheckInScope = () => {
      if (!source) return false;
      const lower = source.toLowerCase();
      return lower.includes('iscleartext()') ||
             lower.includes('getarmorheaders()') ||
             lower.includes('checkarmor(') ||
             lower.includes('validaterange(');
    };

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // Inspect Method Invocations
      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // PGP-SEC-001: Signature verify without subkey expiration / revocation check
        if ((methodName === 'verify' || methodName === 'verifyCertification') && 
            (snippet.includes('PGPSignature') || snippet.includes('signature.') || snippet.includes('sig.'))) {
          if (!hasRevocationOrExpiryCheckInScope(node)) {
            reportFinding(
              PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION,
              line,
              1,
              snippet,
              'PGP signature verified without verifying subkey expiration (getKeyExpirationTime()) or revocation status (isRevoked()).',
              'Check publicKey.isRevoked() and verify (key.getValidSeconds() == 0 || System.currentTimeMillis() <= expirationTime) before accepting the signature.'
            );
          }
        }

        // PGP-SEC-004: ArmoredInputStream without clearText or header validation
        if (snippet.includes('ArmoredInputStream') && (methodName === 'read' || snippet.includes('new ArmoredInputStream'))) {
          if (!hasArmoredHeaderCheckInScope()) {
            reportFinding(
              PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING,
              line,
              1,
              snippet,
              'ArmoredInputStream opened without validating armor headers (getArmorHeaders()) or cleartext signature bounds (isClearText()).',
              'Verify armoredStream.isClearText() and validate armoredStream.getArmorHeaders() to avoid signature boundary smuggling.'
            );
          }
        }
      }

      // Inspect NewClass / Object Instantiations
      if (node.type === 'NewClass' || node.type === 'ConstructorCall' || node.type === 'NewExpression') {
        const className = node.className || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // PGP-SEC-002: Weak digest in signer builder or generator
        if (className.includes('PGPContentSignerBuilder') || className.includes('PGPSignatureGenerator') || snippet.includes('PGPContentSignerBuilder')) {
          if (WEAK_HASH_REGEX.test(snippet) || NUMERIC_WEAK_HASH_REGEX.test(snippet)) {
            reportFinding(
              PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM,
              line,
              1,
              snippet,
              'Weak or deprecated hash algorithm (MD5/SHA1/RIPEMD160) used in OpenPGP signer builder.',
              'Upgrade to modern cryptographic digest HashAlgorithmTags.SHA256, SHA384, or SHA512.'
            );
          }
        }

        // PGP-SEC-003: Keyring loading without fingerprint validation
        if (className === 'PGPPublicKeyRing' || className === 'PGPPublicKeyRingCollection' ||
            className === 'PGPSecretKeyRing' || className === 'PGPSecretKeyRingCollection' ||
            snippet.includes('new PGPPublicKeyRing') || snippet.includes('new PGPPublicKeyRingCollection')) {
          if (!hasFingerprintCheckInScope()) {
            reportFinding(
              PGP_SECURITY_RULES.MISSING_KEYRING_INTEGRITY,
              line,
              1,
              snippet,
              `PGP KeyRing instance '${className}' instantiated without master key fingerprint allowlist verification.`,
              'Compute key.getFingerprint() and verify against a trusted cryptographic fingerprint store.'
            );
          }
        }

        // PGP-SEC-004: ArmoredInputStream
        if (className === 'ArmoredInputStream' || snippet.includes('new ArmoredInputStream')) {
          if (!hasArmoredHeaderCheckInScope()) {
            reportFinding(
              PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING,
              line,
              1,
              snippet,
              'ArmoredInputStream instantiated without armor header or cleartext stream boundary checks.',
              'Check armoredStream.isClearText() and validate armor headers before processing packets.'
            );
          }
        }
      }

      // Traverse children
      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') visit(item, node);
          }
        } else if (val && typeof val === 'object' && key !== 'parent') {
          visit(val, node);
        }
      }
    };

    visit(ast);
    return findings;
  }

  /**
   * Audit Java or Kotlin source code
   */
  auditSource(source, filename = 'Source.java') {
    let ast = null;
    try {
      if (filename.endsWith('.kt') || filename.endsWith('.kts')) {
        ast = KotlinParser.parse(source, filename);
      } else {
        ast = JavaParser.parse(source, filename);
      }
    } catch {
      // Fallback regex scan if parser encounters incomplete snippet
    }

    const astFindings = ast ? this.auditAst(ast, filename, source) : [];
    
    // Supplement with high-precision source regex checks if AST did not trigger
    const findings = [...astFindings];
    const lines = source.split(/\r?\n/);

    const hasFinding = (ruleId, lineNum) => findings.some(f => f.ruleId === ruleId && Math.abs(f.line - lineNum) <= 2);

    lines.forEach((line, idx) => {
      const lineNum = idx + 1;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*')) return;

      // PGP-SEC-002: Direct regex check for weak PGP digest
      if (WEAK_HASH_REGEX.test(trimmed) || NUMERIC_WEAK_HASH_REGEX.test(trimmed)) {
        if (!hasFinding(PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.ruleId, lineNum)) {
          findings.push({
            ruleId: PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.ruleId,
            cwe: PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.cwe,
            name: PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.name,
            severity: PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Weak or deprecated digest algorithm (MD5/SHA1/RIPEMD160) specified for OpenPGP operation.',
            remediation: 'Use HashAlgorithmTags.SHA256, SHA384, or SHA512.'
          });
        }
      }

      // PGP-SEC-001: Direct regex check for signature verification without revocation / expiry checks
      if (/(?:sig|signature)\.verify(?:Certification)?\s*\(/i.test(trimmed) &&
          !hasFinding(PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION.ruleId, lineNum)) {
        const lower = source.toLowerCase();
        if (!lower.includes('isrevoked()') && !lower.includes('getkeyexpirationtime()') && !lower.includes('getvalidseconds()')) {
          findings.push({
            ruleId: PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION.ruleId,
            cwe: PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION.cwe,
            name: PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION.name,
            severity: PGP_SECURITY_RULES.UNVERIFIED_SUBKEY_EXPIRATION.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'Signature verified without checking key revocation or expiration.',
            remediation: 'Verify key.isRevoked() and key.getKeyExpirationTime() before accepting signature.'
          });
        }
      }

      // PGP-SEC-003: Keyring loaded without fingerprint check
      if (/new\s+(?:PGPPublicKeyRing(?:Collection)?|PGPSecretKeyRing(?:Collection)?)\s*\(/i.test(trimmed) &&
          !hasFinding(PGP_SECURITY_RULES.MISSING_KEYRING_INTEGRITY.ruleId, lineNum)) {
        const lower = source.toLowerCase();
        if (!lower.includes('getfingerprint()') && !lower.includes('fingerprint')) {
          findings.push({
            ruleId: PGP_SECURITY_RULES.MISSING_KEYRING_INTEGRITY.ruleId,
            cwe: PGP_SECURITY_RULES.MISSING_KEYRING_INTEGRITY.cwe,
            name: PGP_SECURITY_RULES.MISSING_KEYRING_INTEGRITY.name,
            severity: PGP_SECURITY_RULES.MISSING_KEYRING_INTEGRITY.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'PGP Keyring loaded without validating key fingerprint against trusted store.',
            remediation: 'Validate getFingerprint() before trusting public keys.'
          });
        }
      }

      // PGP-SEC-004: ArmoredInputStream
      if (/new\s+ArmoredInputStream\s*\(/i.test(trimmed) &&
          !hasFinding(PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.ruleId, lineNum)) {
        const lower = source.toLowerCase();
        if (!lower.includes('iscleartext()') && !lower.includes('getarmorheaders()')) {
          findings.push({
            ruleId: PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.ruleId,
            cwe: PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.cwe,
            name: PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.name,
            severity: PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.severity,
            filename,
            line: lineNum,
            col: 1,
            snippet: trimmed,
            message: 'ArmoredInputStream created without clearText or armor header validation.',
            remediation: 'Check isClearText() and examine getArmorHeaders() for packet smuggling.'
          });
        }
      }
    });

    return findings;
  }

  /**
   * Audit an ASCII Armor or binary OpenPGP keyring file on disk
   */
  auditKeyringFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf8');
    const findings = [];
    const lines = content.split(/\r?\n/);

    const isArmored = content.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----') ||
                      content.includes('-----BEGIN PGP SIGNATURE-----') ||
                      content.includes('-----BEGIN PGP PRIVATE KEY BLOCK-----');

    if (isArmored) {
      // Check for CRC-24 checksum line (=xxxx) before END line
      const hasChecksum = lines.some(l => /^=[A-Za-z0-9+/]{4}$/.test(l.trim()));
      const hasEnd = content.includes('-----END PGP');

      if (!hasChecksum && hasEnd) {
        findings.push({
          ruleId: PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.ruleId,
          cwe: PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.cwe,
          name: PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.name,
          severity: PGP_SECURITY_RULES.ARMORED_ASCII_SMUGGLING.severity,
          filename: filePath,
          line: 1,
          col: 1,
          snippet: lines[0] || '',
          message: 'ASCII Armored PGP file is missing RFC 4880 CRC-24 armored checksum (=xxxx).',
          remediation: 'Ensure all armored OpenPGP keys and detached signatures include standard CRC-24 checksum validation.'
        });
      }

      // Check for weak version/comment headers indicating legacy software
      lines.forEach((l, idx) => {
        if (/^(?:Version|Comment):\s*.*(?:PGP\s*[2-6]|GnuPG\s*v1\.|old PGP)/i.test(l)) {
          findings.push({
            ruleId: PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.ruleId,
            cwe: PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.cwe,
            name: PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.name,
            severity: PGP_SECURITY_RULES.WEAK_DIGEST_ALGORITHM.severity,
            filename: filePath,
            line: idx + 1,
            col: 1,
            snippet: l.trim(),
            message: 'Legacy OpenPGP generation tool detected in armor header, vulnerable to deprecated algorithms (MD5/SHA1).',
            remediation: 'Regenerate keyring using modern GnuPG v2.4+ with SHA-256 or Ed25519.'
          });
        }
      });
    }

    return findings;
  }

  /**
   * Audit a single file on disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const base = path.basename(filePath).toLowerCase();

    if (base.endsWith('.asc') || base.endsWith('.pgp') || base.endsWith('.gpg') || base.endsWith('.pkr')) {
      return this.auditKeyringFile(filePath);
    }

    const content = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(content, filePath);
  }

  /**
   * Export structured report (.json or .md)
   */
  exportPgpReport(findings, outputPath, format = 'json') {
    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

    if (format === 'markdown' || outputPath.endsWith('.md')) {
      let md = `# OpenPGP & Signed Detached Armor Security Audit Report\n\n`;
      md += `**Total Findings**: ${findings.length}\n\n`;
      md += `| Rule ID | Severity | File:Line | Title | Remediation |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const f of findings) {
        md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}:${f.line}\` | ${f.name} | ${f.remediation} |\n`;
      }
      fs.writeFileSync(outputPath, md, 'utf8');
    } else {
      fs.writeFileSync(outputPath, JSON.stringify({
        scanner: 'java-vulncore',
        subsystem: 'openpgp-verifier',
        module: 'OpenPgpVerifier',
        totalFindings: findings.length,
        findings
      }, null, 2), 'utf8');
    }
  }
}
