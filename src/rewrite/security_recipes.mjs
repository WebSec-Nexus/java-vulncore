// Role: OpenRewrite-Style Declarative Security Recipes
// Flow: Define transformation recipes -> parse AST/tokens -> apply semantic rewrites -> generate clean modern Java source
// Boundary: Pure JavaScript ESM, zero external dependencies

/**
 * Catalog of Built-in OpenRewrite Security Recipes
 */
export const SECURITY_RECIPES = [
  {
    id: 'jakarta-namespace-migration',
    name: 'Jakarta EE Namespace Migration',
    description: 'Migrates legacy Java EE javax.* package imports to modern Jakarta EE jakarta.* equivalents (servlet, persistence, annotation, validation, transaction, ws.rs, xml.bind).',
    category: 'Architecture Migration',
    tags: ['jakarta', 'java-ee', 'spring-boot-3', 'migration'],
    apply: applyJakartaMigration
  },
  {
    id: 'spring-security-6-modernization',
    name: 'Spring Security 6 Deprecations Modernization',
    description: 'Replaces deprecated Spring Security 5 chained configuration methods with modern Spring Security 6 lambda DSL and requestMatchers.',
    category: 'Framework Modernization',
    tags: ['spring', 'spring-security', 'spring-boot-3', 'auth'],
    apply: applySpringSecurity6
  },
  {
    id: 'crypto-modernization',
    name: 'Cryptographic Primitives Modernization',
    description: 'Replaces broken hashing (MD5, SHA-1) with SHA-256 and legacy ciphers (DES, Blowfish) with AES/GCM/NoPadding, plus insecure java.util.Random with SecureRandom.',
    category: 'Vulnerability Remediation',
    tags: ['crypto', 'cwe-327', 'sha-256', 'aes-gcm', 'secure-random'],
    apply: applyCryptoModernization
  },
  {
    id: 'log4j-parameterized-modernization',
    name: 'Log4j & SLF4J Parameterized Modernization',
    description: 'Converts vulnerable and expensive string concatenation in logging statements to parameterized logging with {} placeholders.',
    category: 'Code Quality & Injection Prevention',
    tags: ['logging', 'log4j', 'slf4j', 'cwe-117'],
    apply: applyLog4jParameterized
  },
  {
    id: 'secure-xml-factories',
    name: 'Secure XML Parser Factory Mitigation',
    description: 'Configures secure entity expansion and disallows DOCTYPE declarations on DocumentBuilderFactory instances to eliminate XXE vulnerabilities.',
    category: 'Vulnerability Remediation',
    tags: ['xxe', 'cwe-611', 'xml', 'owasp'],
    apply: applySecureXmlFactories
  }
];

/**
 * Recipe 1: Jakarta EE Namespace Migration
 */
export function applyJakartaMigration(sourceCode) {
  let modified = false;
  let changesCount = 0;
  let newCode = sourceCode;

  const replacements = [
    { from: /\bjavax\.servlet\b/g, to: 'jakarta.servlet' },
    { from: /\bjavax\.persistence\b/g, to: 'jakarta.persistence' },
    { from: /\bjavax\.annotation\b/g, to: 'jakarta.annotation' },
    { from: /\bjavax\.validation\b/g, to: 'jakarta.validation' },
    { from: /\bjavax\.transaction\b/g, to: 'jakarta.transaction' },
    { from: /\bjavax\.ws\.rs\b/g, to: 'jakarta.ws.rs' },
    { from: /\bjavax\.xml\.bind\b/g, to: 'jakarta.xml.bind' },
    { from: /\bjavax\.inject\b/g, to: 'jakarta.inject' }
  ];

  for (const r of replacements) {
    const matches = newCode.match(r.from);
    if (matches && matches.length > 0) {
      newCode = newCode.replace(r.from, r.to);
      changesCount += matches.length;
      modified = true;
    }
  }

  return {
    modified,
    newSource: newCode,
    changesCount,
    description: `Migrated ${changesCount} javax.* package reference(s) to jakarta.* namespace.`
  };
}

/**
 * Recipe 2: Spring Security 6 Deprecations Modernization
 */
export function applySpringSecurity6(sourceCode) {
  let modified = false;
  let changesCount = 0;
  let newCode = sourceCode;

  const patterns = [
    { from: /\.authorizeRequests\s*\(\s*\)/g, to: '.authorizeHttpRequests()' },
    { from: /\.antMatchers\s*\(/g, to: '.requestMatchers(' },
    { from: /\.csrf\s*\(\s*\)\s*\.disable\s*\(\s*\)/g, to: '.csrf(csrf -> csrf.disable())' },
    { from: /\.cors\s*\(\s*\)\s*\.and\s*\(\s*\)/g, to: '.cors(org.springframework.security.config.Customizer.withDefaults())' }
  ];

  for (const p of patterns) {
    const matches = newCode.match(p.from);
    if (matches && matches.length > 0) {
      newCode = newCode.replace(p.from, p.to);
      changesCount += matches.length;
      modified = true;
    }
  }

  return {
    modified,
    newSource: newCode,
    changesCount,
    description: `Modernized ${changesCount} deprecated Spring Security 5 pattern(s) to Spring Security 6 lambda DSL.`
  };
}

/**
 * Recipe 3: Cryptographic Primitives Modernization
 */
export function applyCryptoModernization(sourceCode) {
  let modified = false;
  let changesCount = 0;
  let newCode = sourceCode;

  // MD5 / SHA-1 -> SHA-256
  const hashMatches = newCode.match(/MessageDigest\.getInstance\s*\(\s*["'](MD5|SHA-1|SHA1)["']\s*\)/gi);
  if (hashMatches) {
    newCode = newCode.replace(/MessageDigest\.getInstance\s*\(\s*["'](MD5|SHA-1|SHA1)["']\s*\)/gi, 'MessageDigest.getInstance("SHA-256")');
    changesCount += hashMatches.length;
    modified = true;
  }

  // DES / DESede / Blowfish -> AES/GCM/NoPadding
  const cipherMatches = newCode.match(/Cipher\.getInstance\s*\(\s*["'](DES|DESede|Blowfish|DES\/ECB\/PKCS5Padding)["']\s*\)/gi);
  if (cipherMatches) {
    newCode = newCode.replace(/Cipher\.getInstance\s*\(\s*["'](DES|DESede|Blowfish|DES\/ECB\/PKCS5Padding)["']\s*\)/gi, 'Cipher.getInstance("AES/GCM/NoPadding")');
    changesCount += cipherMatches.length;
    modified = true;
  }

  // java.util.Random -> java.security.SecureRandom
  const randomImportMatches = newCode.match(/import\s+java\.util\.Random\s*;/g);
  if (randomImportMatches) {
    newCode = newCode.replace(/import\s+java\.util\.Random\s*;/g, 'import java.security.SecureRandom;');
    changesCount += randomImportMatches.length;
    modified = true;
  }

  const randomNewMatches = newCode.match(/new\s+Random\s*\(\s*\)/g);
  if (randomNewMatches) {
    newCode = newCode.replace(/new\s+Random\s*\(\s*\)/g, 'new SecureRandom()');
    changesCount += randomNewMatches.length;
    modified = true;
  }

  return {
    modified,
    newSource: newCode,
    changesCount,
    description: `Upgraded ${changesCount} broken cryptographic primitive(s) to high-assurance equivalents (SHA-256, AES/GCM, SecureRandom).`
  };
}

/**
 * Recipe 4: Log4j & SLF4J Parameterized Modernization
 */
export function applyLog4jParameterized(sourceCode) {
  let modified = false;
  let changesCount = 0;
  const lines = sourceCode.split(/\r?\n/);
  const logRegex = /(log(?:ger)?\.(?:trace|debug|info|warn|error))\s*\(\s*("(?:[^"\\]|\\.)*")\s*\+\s*([a-zA-Z0-9_$.()]+)\s*\)/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const match = logRegex.exec(line);
    if (match) {
      const callPrefix = match[1];
      const stringLiteral = match[2]; // e.g. "User logged in: "
      const rawString = stringLiteral.slice(1, -1);
      const variableExpr = match[3];

      // Format parameterized message
      const modernizedLine = line.replace(
        match[0],
        `${callPrefix}("${rawString}{}", ${variableExpr})`
      );

      lines[i] = modernizedLine;
      changesCount++;
      modified = true;
    }
  }

  return {
    modified,
    newSource: lines.join('\n'),
    changesCount,
    description: `Converted ${changesCount} string-concatenated log statement(s) to parameterized format.`
  };
}

/**
 * Recipe 5: Secure XML Parser Factory Mitigation
 */
export function applySecureXmlFactories(sourceCode) {
  let modified = false;
  let changesCount = 0;
  const lines = sourceCode.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Check for DocumentBuilderFactory.newInstance()
    if (/DocumentBuilderFactory\s+([a-zA-Z0-9_$]+)\s*=\s*DocumentBuilderFactory\.newInstance\s*\(\s*\)/.test(line)) {
      const match = line.match(/DocumentBuilderFactory\s+([a-zA-Z0-9_$]+)\s*=\s*DocumentBuilderFactory\.newInstance/);
      const varName = match[1];

      // Check if subsequent lines already have disallow-doctype-decl
      const nextChunk = lines.slice(i, i + 10).join('\n');
      if (!nextChunk.includes('disallow-doctype-decl')) {
        const indent = line.match(/^\s*/)[0];
        const secureProps = [
          line,
          `${indent}${varName}.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);`,
          `${indent}${varName}.setFeature("http://xml.org/sax/features/external-general-entities", false);`,
          `${indent}${varName}.setFeature("http://xml.org/sax/features/external-parameter-entities", false);`
        ].join('\n');

        lines[i] = secureProps;
        changesCount += 3;
        modified = true;
      }
    }
  }

  return {
    modified,
    newSource: lines.join('\n'),
    changesCount,
    description: `Injected OWASP XXE mitigation features on ${changesCount / 3} XML DocumentBuilderFactory instance(s).`
  };
}
