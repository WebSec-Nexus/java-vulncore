import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  TokenizerSecurityAuditor,
  TOKENIZER_SECURITY_RULES,
  stripCommentsPreserveLines,
  extractStringLiteral,
  isCatastrophicBacktrackingRegex
} from '../src/tokenizer/tokenizer_security_auditor.mjs';

// ==========================================
// 1. SEARCH-SEC-005 (CWE-1333, HIGH) - ReDoS
// ==========================================

test('SEARCH-SEC-005 flags (a+)+ nested quantifier in PatternTokenizer', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    import org.apache.lucene.analysis.pattern.PatternTokenizer;
    import java.util.regex.Pattern;
    import java.io.Reader;

    public class RedosTokenizerFactory {
      public PatternTokenizer createTokenizer(Reader reader) {
        Pattern pattern = Pattern.compile("(a+)+");
        return new PatternTokenizer(reader, pattern, -1);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'RedosTokenizerFactory.java');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-005');
  assert.ok(f, 'Should detect (a+)+ ReDoS in PatternTokenizer');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-1333');
});

test('SEARCH-SEC-005 flags ([a-zA-Z]+)* in PatternTokenizer inline compile', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    import org.apache.lucene.analysis.pattern.PatternTokenizer;
    import java.util.regex.Pattern;
    import java.io.StringReader;

    public class AlphaTokenizer {
      public PatternTokenizer build() {
        return new PatternTokenizer(new StringReader(""), Pattern.compile("([a-zA-Z]+)*"), 0);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'AlphaTokenizer.java');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-005');
  assert.ok(f, 'Should detect ([a-zA-Z]+)* ReDoS');
  assert.equal(f.severity, 'HIGH');
});

test('SEARCH-SEC-005 flags (x|y+)+ in PatternReplaceCharFilter', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    import org.apache.lucene.analysis.pattern.PatternReplaceCharFilter;
    import java.util.regex.Pattern;
    import java.io.Reader;

    public class ReplaceFilterFactory {
      public Reader create(Reader reader) {
        return new PatternReplaceCharFilter(Pattern.compile("(x|y+)+"), "replacement", reader);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'ReplaceFilterFactory.java');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-005');
  assert.ok(f, 'Should detect (x|y+)+ ReDoS in PatternReplaceCharFilter');
  assert.equal(f.severity, 'HIGH');
});

test('SEARCH-SEC-005 flags (a|b+)* in PatternAnalyzer', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    import org.apache.lucene.analysis.miscellaneous.PatternAnalyzer;
    import java.util.regex.Pattern;

    public class CustomAnalyzerFactory {
      public PatternAnalyzer createAnalyzer() {
        return new PatternAnalyzer(Pattern.compile("(a|b+)*"), true, null);
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'CustomAnalyzerFactory.java');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-005');
  assert.ok(f, 'Should detect (a|b+)* in PatternAnalyzer');
});

test('SEARCH-SEC-005 flags ReDoS in Kotlin tokenizer code', () => {
  const auditor = new TokenizerSecurityAuditor();
  const ktCode = `
    import org.apache.lucene.analysis.pattern.PatternTokenizer
    import java.util.regex.Pattern
    import java.io.StringReader

    class KotlinTokenizerProvider {
      fun getTokenizer(): PatternTokenizer {
        val pattern = Pattern.compile("([0-9]+)+")
        return PatternTokenizer(StringReader(""), pattern, -1)
      }
    }
  `;
  const findings = auditor.auditSource(ktCode, 'KotlinTokenizerProvider.kt');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-005');
  assert.ok(f, 'Should detect ReDoS in Kotlin code');
});

test('SEARCH-SEC-005 flags ReDoS in YAML tokenizer configuration', () => {
  const auditor = new TokenizerSecurityAuditor();
  const tmpYaml = path.join(process.cwd(), 'temp', 'test_redos_opensearch.yml');
  fs.mkdirSync(path.dirname(tmpYaml), { recursive: true });
  fs.writeFileSync(tmpYaml, `
    index:
      analysis:
        tokenizer:
          custom_redos_tokenizer:
            type: pattern
            pattern: "([a-zA-Z]+)*"
  `);

  const findings = auditor.auditConfigFile(tmpYaml);
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-005');
  assert.ok(f, 'Should detect ReDoS pattern in YAML config');
  assert.equal(f.severity, 'HIGH');

  try { fs.unlinkSync(tmpYaml); } catch {}
});

test('SEARCH-SEC-005 approves safe regex patterns without nested quantifiers', () => {
  const auditor = new TokenizerSecurityAuditor();
  const safeJava = `
    import org.apache.lucene.analysis.pattern.PatternTokenizer;
    import java.util.regex.Pattern;
    import java.io.Reader;

    public class SafeTokenizerFactory {
      public PatternTokenizer createTokenizer(Reader reader) {
        Pattern pattern = Pattern.compile("[a-zA-Z0-9]+");
        Pattern wordPattern = Pattern.compile("\\\\w+");
        Pattern emailPattern = Pattern.compile("[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\\\.[a-zA-Z]{2,6}");
        return new PatternTokenizer(reader, pattern, -1);
      }
    }
  `;
  const findings = auditor.auditSource(safeJava, 'SafeTokenizerFactory.java');
  const f = findings.filter(x => x.ruleId === 'SEARCH-SEC-005');
  assert.equal(f.length, 0, 'Safe regexes should not trigger SEARCH-SEC-005');
});

// ==========================================
// 2. SEARCH-SEC-006 (CWE-400, HIGH) - Buffer
// ==========================================

test('SEARCH-SEC-006 flags unconstrained termAtt.resizeBuffer in custom TokenFilter', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    import org.apache.lucene.analysis.TokenFilter;
    import org.apache.lucene.analysis.TokenStream;
    import org.apache.lucene.analysis.tokenattributes.CharTermAttribute;
    import java.io.IOException;

    public class VulnerableCustomFilter extends TokenFilter {
      private final CharTermAttribute termAtt = addAttribute(CharTermAttribute.class);

      public VulnerableCustomFilter(TokenStream input) {
        super(input);
      }

      @Override
      public boolean incrementToken() throws IOException {
        if (input.incrementToken()) {
          int newSize = termAtt.length() * 2;
          termAtt.resizeBuffer(newSize);
          return true;
        }
        return false;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'VulnerableCustomFilter.java');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-006');
  assert.ok(f, 'Should flag unconstrained resizeBuffer in TokenFilter');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-400');
});

test('SEARCH-SEC-006 flags unconstrained char array allocation in CharTokenizer', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    import org.apache.lucene.analysis.util.CharTokenizer;
    import java.io.IOException;

    public class VulnerableCharTokenizer extends CharTokenizer {
      @Override
      public boolean incrementToken() throws IOException {
        int streamSize = 100000;
        char[] buffer = new char[streamSize];
        return true;
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'VulnerableCharTokenizer.java');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-006');
  assert.ok(f, 'Should flag unconstrained char[] allocation in CharTokenizer');
});

test('SEARCH-SEC-006 approves bounded resizeBuffer with MAX_TOKEN_LENGTH check', () => {
  const auditor = new TokenizerSecurityAuditor();
  const safeJava = `
    import org.apache.lucene.analysis.TokenFilter;
    import org.apache.lucene.analysis.TokenStream;
    import org.apache.lucene.analysis.tokenattributes.CharTermAttribute;
    import java.io.IOException;

    public class SafeBoundedFilter extends TokenFilter {
      public static final int MAX_TOKEN_LENGTH = 255;
      private final CharTermAttribute termAtt = addAttribute(CharTermAttribute.class);

      public SafeBoundedFilter(TokenStream input) {
        super(input);
      }

      @Override
      public boolean incrementToken() throws IOException {
        if (input.incrementToken()) {
          int newSize = termAtt.length() * 2;
          if (newSize > MAX_TOKEN_LENGTH) {
            newSize = MAX_TOKEN_LENGTH;
          }
          termAtt.resizeBuffer(newSize);
          return true;
        }
        return false;
      }
    }
  `;
  const findings = auditor.auditSource(safeJava, 'SafeBoundedFilter.java');
  const f = findings.filter(x => x.ruleId === 'SEARCH-SEC-006');
  assert.equal(f.length, 0, 'Bounded buffer resize should not trigger SEARCH-SEC-006');
});

test('SEARCH-SEC-006 approves resizeBuffer guarded by Math.min', () => {
  const auditor = new TokenizerSecurityAuditor();
  const safeJava = `
    import org.apache.lucene.analysis.TokenFilter;
    import org.apache.lucene.analysis.TokenStream;
    import org.apache.lucene.analysis.tokenattributes.CharTermAttribute;
    import java.io.IOException;

    public class MathMinBoundedFilter extends TokenFilter {
      public static final int DEFAULT_MAX_TOKEN_LENGTH = 255;
      private final CharTermAttribute termAtt = addAttribute(CharTermAttribute.class);

      public MathMinBoundedFilter(TokenStream input) {
        super(input);
      }

      @Override
      public boolean incrementToken() throws IOException {
        if (input.incrementToken()) {
          int clamped = Math.min(termAtt.length() * 2, DEFAULT_MAX_TOKEN_LENGTH);
          termAtt.resizeBuffer(clamped);
          return true;
        }
        return false;
      }
    }
  `;
  const findings = auditor.auditSource(safeJava, 'MathMinBoundedFilter.java');
  const f = findings.filter(x => x.ruleId === 'SEARCH-SEC-006');
  assert.equal(f.length, 0, 'Math.min bounded buffer resize should pass');
});

// ==========================================
// 3. SEARCH-SEC-007 (CWE-693, CRITICAL) - Plugin
// ==========================================

test('SEARCH-SEC-007 flags AccessController.doPrivileged in OpenSearch plugin', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    package org.opensearch.plugin.analysis;

    import org.opensearch.plugins.Plugin;
    import org.opensearch.plugins.AnalysisPlugin;
    import java.security.AccessController;
    import java.security.PrivilegedAction;

    public class CustomAnalysisPlugin extends Plugin implements AnalysisPlugin {
      public void setupClassLoader() {
        AccessController.doPrivileged((PrivilegedAction<Void>) () -> {
          System.setProperty("unrestricted", "true");
          return null;
        });
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'CustomAnalysisPlugin.java');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-007');
  assert.ok(f, 'Should detect AccessController.doPrivileged in OpenSearch plugin');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-693');
});

test('SEARCH-SEC-007 flags custom URLClassLoader in OpenSearch plugin', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    package org.opensearch.plugin.custom;

    import org.opensearch.plugins.Plugin;
    import java.net.URL;
    import java.net.URLClassLoader;

    public class DynamicLoaderPlugin extends Plugin {
      public ClassLoader loadExternal(URL[] urls) {
        return new URLClassLoader(urls, getClass().getClassLoader());
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DynamicLoaderPlugin.java');
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-007');
  assert.ok(f, 'Should detect custom URLClassLoader in OpenSearch plugin');
  assert.equal(f.severity, 'CRITICAL');
});

test('SEARCH-SEC-007 flags AllPermission and suppressAccessChecks in plugin-security.policy', () => {
  const auditor = new TokenizerSecurityAuditor();
  const tmpPolicy = path.join(process.cwd(), 'temp', 'plugin-security.policy');
  fs.mkdirSync(path.dirname(tmpPolicy), { recursive: true });
  fs.writeFileSync(tmpPolicy, `
    grant {
      permission java.security.AllPermission;
      permission java.lang.reflect.ReflectPermission "suppressAccessChecks";
      permission java.lang.RuntimePermission "createClassLoader";
    };
  `);

  const findings = auditor.auditConfigFile(tmpPolicy);
  const allPerm = findings.find(x => x.snippet.includes('AllPermission'));
  const reflectPerm = findings.find(x => x.snippet.includes('suppressAccessChecks'));
  const loaderPerm = findings.find(x => x.snippet.includes('createClassLoader'));

  assert.ok(allPerm, 'Should flag AllPermission in plugin policy');
  assert.ok(reflectPerm, 'Should flag suppressAccessChecks in plugin policy');
  assert.ok(loaderPerm, 'Should flag createClassLoader in plugin policy');
  assert.equal(allPerm.severity, 'CRITICAL');

  try { fs.unlinkSync(tmpPolicy); } catch {}
});

test('SEARCH-SEC-007 approves standard PluginClassLoader and restricted policy', () => {
  const auditor = new TokenizerSecurityAuditor();
  const safeJava = `
    package org.opensearch.plugin.safe;

    import org.opensearch.plugins.Plugin;

    public class SafePlugin extends Plugin {
      public ClassLoader getSafeLoader() {
        return getClass().getClassLoader();
      }
    }
  `;
  const findings = auditor.auditSource(safeJava, 'SafePlugin.java');
  const f = findings.filter(x => x.ruleId === 'SEARCH-SEC-007');
  assert.equal(f.length, 0, 'Standard classloader usage should not trigger SEARCH-SEC-007');

  const tmpSafePolicy = path.join(process.cwd(), 'temp', 'safe-plugin-security.policy');
  fs.writeFileSync(tmpSafePolicy, `
    grant {
      permission java.net.SocketPermission "*", "connect,resolve";
    };
  `);
  const policyFindings = auditor.auditConfigFile(tmpSafePolicy);
  assert.equal(policyFindings.length, 0, 'Restricted socket permission should not trigger SEARCH-SEC-007');
  try { fs.unlinkSync(tmpSafePolicy); } catch {}
});

// ==========================================
// 4. SEARCH-SEC-008 (CWE-306, HIGH) - Transport
// ==========================================

test('SEARCH-SEC-008 flags plugins.security.disabled: true in opensearch.yml', () => {
  const auditor = new TokenizerSecurityAuditor();
  const tmpYaml = path.join(process.cwd(), 'temp', 'opensearch.yml');
  fs.mkdirSync(path.dirname(tmpYaml), { recursive: true });
  fs.writeFileSync(tmpYaml, `
    cluster.name: my-cluster
    plugins.security.disabled: true
  `);

  const findings = auditor.auditConfigFile(tmpYaml);
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-008');
  assert.ok(f, 'Should detect plugins.security.disabled: true');
  assert.equal(f.severity, 'HIGH');
  assert.equal(f.cwe, 'CWE-306');

  try { fs.unlinkSync(tmpYaml); } catch {}
});

test('SEARCH-SEC-008 flags plugins.security.ssl.transport.enabled: false in opensearch.yml', () => {
  const auditor = new TokenizerSecurityAuditor();
  const tmpYaml = path.join(process.cwd(), 'temp', 'opensearch_transport.yml');
  fs.mkdirSync(path.dirname(tmpYaml), { recursive: true });
  fs.writeFileSync(tmpYaml, `
    cluster.name: secure-cluster
    plugins.security.disabled: false
    plugins.security.ssl.transport.enabled: false
  `);

  const findings = auditor.auditConfigFile(tmpYaml);
  const f = findings.find(x => x.ruleId === 'SEARCH-SEC-008');
  assert.ok(f, 'Should detect plugins.security.ssl.transport.enabled: false');
  assert.equal(f.severity, 'HIGH');

  try { fs.unlinkSync(tmpYaml); } catch {}
});

test('SEARCH-SEC-008 flags programmatic security disabling in Java code', () => {
  const auditor = new TokenizerSecurityAuditor();
  const javaCode = `
    import org.opensearch.common.settings.Settings;

    public class ClusterConfig {
      public Settings buildSettings() {
        return Settings.builder()
          .put("plugins.security.disabled", true)
          .put("plugins.security.ssl.transport.enabled", false)
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'ClusterConfig.java');
  const f = findings.filter(x => x.ruleId === 'SEARCH-SEC-008');
  assert.ok(f.length >= 1, 'Should detect programmatic cluster transport disabling');
});

test('SEARCH-SEC-008 approves secure cluster configuration', () => {
  const auditor = new TokenizerSecurityAuditor();
  const tmpYaml = path.join(process.cwd(), 'temp', 'secure_opensearch.yml');
  fs.mkdirSync(path.dirname(tmpYaml), { recursive: true });
  fs.writeFileSync(tmpYaml, `
    cluster.name: hardened-cluster
    plugins.security.disabled: false
    plugins.security.ssl.transport.enabled: true
    plugins.security.ssl.transport.enforce_hostname_verification: true
  `);

  const findings = auditor.auditConfigFile(tmpYaml);
  const f = findings.filter(x => x.ruleId === 'SEARCH-SEC-008');
  assert.equal(f.length, 0, 'Hardened cluster config should pass');

  try { fs.unlinkSync(tmpYaml); } catch {}
});

// ==========================================
// 5. Project Audit & Report Export Tests
// ==========================================

test('auditProject audits directory containing multiple files', () => {
  const auditor = new TokenizerSecurityAuditor();
  const tmpDir = path.join(process.cwd(), 'temp', 'sample_tokenizer_project');
  fs.mkdirSync(tmpDir, { recursive: true });

  fs.writeFileSync(path.join(tmpDir, 'MyTokenizer.java'), `
    import org.apache.lucene.analysis.pattern.PatternTokenizer;
    import java.util.regex.Pattern;
    public class MyTokenizer {
      public PatternTokenizer get() {
        return new PatternTokenizer(null, Pattern.compile("(a+)+"), -1);
      }
    }
  `);

  fs.writeFileSync(path.join(tmpDir, 'opensearch.yml'), `
    plugins.security.disabled: true
  `);

  fs.writeFileSync(path.join(tmpDir, 'plugin-security.policy'), `
    grant {
      permission java.security.AllPermission;
    };
  `);

  const findings = auditor.auditProject(tmpDir);
  assert.ok(findings.some(x => x.ruleId === 'SEARCH-SEC-005'), 'Project audit detects SEARCH-SEC-005');
  assert.ok(findings.some(x => x.ruleId === 'SEARCH-SEC-007'), 'Project audit detects SEARCH-SEC-007');
  assert.ok(findings.some(x => x.ruleId === 'SEARCH-SEC-008'), 'Project audit detects SEARCH-SEC-008');

  // Clean up
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('exportTokenizerReport generates JSON and Markdown reports accurately', () => {
  const auditor = new TokenizerSecurityAuditor();
  const sampleFindings = [
    {
      ruleId: 'SEARCH-SEC-005',
      cwe: 'CWE-1333',
      name: 'Catastrophic Backtracking Polynomial ReDoS in Custom Regex Tokenizers',
      severity: 'HIGH',
      filename: 'Sample.java',
      line: 10,
      col: 1,
      snippet: 'Pattern.compile("(a+)+")',
      message: 'ReDoS pattern detected',
      remediation: 'Simplify regex'
    },
    {
      ruleId: 'SEARCH-SEC-007',
      cwe: 'CWE-693',
      name: 'Custom Plugin Classloading Escapes Bypassing OpenSearch Java Security Manager',
      severity: 'CRITICAL',
      filename: 'plugin-security.policy',
      line: 2,
      col: 1,
      snippet: 'permission java.security.AllPermission;',
      message: 'AllPermission granted',
      remediation: 'Remove AllPermission'
    }
  ];

  // 1. JSON export
  const jsonPath = path.join(process.cwd(), 'temp', 'report.json');
  const jsonContent = auditor.exportTokenizerReport(sampleFindings, jsonPath, 'json');
  assert.ok(fs.existsSync(jsonPath), 'JSON file should be created');
  const parsed = JSON.parse(jsonContent);
  assert.equal(parsed.subsystem, 'tokenizer-security-auditor');
  assert.equal(parsed.totalFindings, 2);
  assert.equal(parsed.critical, 1);
  assert.equal(parsed.high, 1);

  // 2. Markdown export
  const mdPath = path.join(process.cwd(), 'temp', 'report.md');
  const mdContent = auditor.exportTokenizerReport(sampleFindings, mdPath, 'markdown');
  assert.ok(fs.existsSync(mdPath), 'Markdown file should be created');
  assert.ok(mdContent.includes('# OpenSearch & Apache Lucene Tokenizer Security Audit Report'));
  assert.ok(mdContent.includes('SEARCH-SEC-005'));
  assert.ok(mdContent.includes('SEARCH-SEC-007'));
  assert.ok(mdContent.includes('## Executive Summary'));

  try {
    fs.unlinkSync(jsonPath);
    fs.unlinkSync(mdPath);
  } catch {}
});

// ==========================================
// 6. Helper Functions & Regex Engine Tests
// ==========================================

test('isCatastrophicBacktrackingRegex correctly identifies ReDoS variants', () => {
  // Vulnerable
  assert.equal(isCatastrophicBacktrackingRegex('(a+)+'), true);
  assert.equal(isCatastrophicBacktrackingRegex('([a-zA-Z]+)*'), true);
  assert.equal(isCatastrophicBacktrackingRegex('(x|y+)+'), true);
  assert.equal(isCatastrophicBacktrackingRegex('(a|b+)*'), true);
  assert.equal(isCatastrophicBacktrackingRegex('(.*)*'), true);
  assert.equal(isCatastrophicBacktrackingRegex('([0-9]+)+'), true);
  assert.equal(isCatastrophicBacktrackingRegex('(\\w+)+'), true);
  assert.equal(isCatastrophicBacktrackingRegex('((a)+)+'), true);

  // Safe
  assert.equal(isCatastrophicBacktrackingRegex('[a-zA-Z0-9]+'), false);
  assert.equal(isCatastrophicBacktrackingRegex('\\s+'), false);
  assert.equal(isCatastrophicBacktrackingRegex('\\w+'), false);
  assert.equal(isCatastrophicBacktrackingRegex('[a-z]+,[a-z]+'), false);
  assert.equal(isCatastrophicBacktrackingRegex('(?:abc)+'), false);
  assert.equal(isCatastrophicBacktrackingRegex('([a-z]+)'), false);
  assert.equal(isCatastrophicBacktrackingRegex('[0-9]{4}-[0-9]{2}-[0-9]{2}'), false);
});

test('stripCommentsPreserveLines and extractStringLiteral utility functions', () => {
  const codeWithComments = `
    // line 1 comment
    /* multi
       line
       comment */
    int x = 42;
  `;
  const stripped = stripCommentsPreserveLines(codeWithComments);
  const origLines = codeWithComments.split('\n').length;
  const strippedLines = stripped.split('\n').length;
  assert.equal(origLines, strippedLines, 'Line counts should match exactly');
  assert.ok(!stripped.includes('line 1 comment'));
  assert.ok(!stripped.includes('multi'));
  assert.ok(stripped.includes('int x = 42;'));

  // extractStringLiteral
  assert.equal(extractStringLiteral({ type: 'Literal', value: 'hello', literalType: 'string' }), 'hello');
  assert.equal(
    extractStringLiteral({
      type: 'BinaryExpression',
      operator: '+',
      left: { type: 'Literal', value: 'foo', literalType: 'string' },
      right: { type: 'Literal', value: 'bar', literalType: 'string' }
    }),
    'foobar'
  );
  assert.equal(extractStringLiteral(null), null);
});

test('TOKENIZER_SECURITY_RULES exports all required rule metadata', () => {
  assert.ok(TOKENIZER_SECURITY_RULES.REGEX_REDOS_TOKENIZER);
  assert.ok(TOKENIZER_SECURITY_RULES.UNCONSTRAINED_BUFFER_ALLOCATION);
  assert.ok(TOKENIZER_SECURITY_RULES.PLUGIN_CLASSLOADING_ESCAPE);
  assert.ok(TOKENIZER_SECURITY_RULES.UNAUTHENTICATED_CLUSTER_TRANSPORT);

  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-005'].ruleId, 'SEARCH-SEC-005');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-006'].ruleId, 'SEARCH-SEC-006');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-007'].ruleId, 'SEARCH-SEC-007');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-008'].ruleId, 'SEARCH-SEC-008');

  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-005'].cwe, 'CWE-1333');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-006'].cwe, 'CWE-400');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-007'].cwe, 'CWE-693');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-008'].cwe, 'CWE-306');

  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-005'].severity, 'HIGH');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-006'].severity, 'HIGH');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-007'].severity, 'CRITICAL');
  assert.equal(TOKENIZER_SECURITY_RULES['SEARCH-SEC-008'].severity, 'HIGH');
});
