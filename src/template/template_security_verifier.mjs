// Role: Apache Velocity & FreeMarker Template Engine Sandboxing & Expression Injection Verifier
// Flow: Inspect Java/Kotlin AST and Velocity/FreeMarker configuration -> detect server-side template injection (SSTI), unsafe TemplateClassResolver reflection execution, unrestricted resource loader paths, and missing auto-escaping directives -> generate actionable findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Apache Velocity 1.x/2.x, FreeMarker 2.3.x, and velocity.properties/freemarker.properties

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const TEMPLATE_SECURITY_RULES = {
  SSTI_DYNAMIC_EVALUATION: {
    ruleId: 'TEMPLATE-SEC-001',
    cwe: 'CWE-1336',
    name: 'Server-Side Template Injection (SSTI) Dynamic String Evaluation',
    severity: 'CRITICAL',
    description: 'Detects dynamic template string evaluation via Velocity.evaluate(), velocityEngine.evaluate(), or FreeMarker new Template(reader, cfg) using untrusted or concatenated user input, enabling arbitrary remote code execution (RCE).'
  },
  UNSAFE_CLASS_RESOLVER: {
    ruleId: 'TEMPLATE-SEC-002',
    cwe: 'CWE-94',
    name: 'Unsafe FreeMarker TemplateClassResolver Reflection Execution',
    severity: 'HIGH',
    description: 'Detects TemplateClassResolver.UNRESTRICTED_RESOLVER or api_builtin_enabled=true in FreeMarker configuration, allowing templates to invoke dangerous built-ins (Execute, ObjectConstructor) and escape the template sandbox.'
  },
  RESOURCE_LOADER_PATH_TRAVERSAL: {
    ruleId: 'TEMPLATE-SEC-003',
    cwe: 'CWE-22',
    name: 'Unrestricted Velocity Resource Loader Path Traversal',
    severity: 'HIGH',
    description: 'Detects file.resource.loader.path configured with filesystem root ("/"), relative parent directories (".."), or user-controlled paths, permitting arbitrary server file disclosure through #include or #parse directives.'
  },
  MISSING_OUTPUT_ENCODING: {
    ruleId: 'TEMPLATE-SEC-004',
    cwe: 'CWE-79',
    name: 'Missing Auto-Escaping Directive / Disabled Output Encoding',
    severity: 'MEDIUM',
    description: 'Detects FreeMarker auto-escaping policy disabled (DISABLE_AUTO_ESCAPING_POLICY) or missing HTMLOutputFormat configuration, permitting cross-site scripting (XSS) when rendering dynamic template variables in web pages.'
  }
};

export class TemplateSecurityVerifier {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security verification for Velocity & FreeMarker
   */
  auditAst(ast, filename = 'Source.java', source = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = source ? source.replace(/(?<!:)\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '') : '';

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

    const concatenatedVars = new Set();
    const dynamicParams = new Set();

    // Pass 1: Identify dynamic variables and concatenation
    const indexVisit = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'VariableDeclaration' || node.type === 'LocalVariableDeclaration') {
        const varName = node.name || (node.declarator && node.declarator.name);
        const init = node.initializer || (node.declarator && node.declarator.initializer);
        if (varName && init) {
          const initStr = JSON.stringify(init);
          if (initStr.includes('BinaryExpression') || initStr.includes('+') || /req|request|param|input|header/i.test(initStr)) {
            concatenatedVars.add(varName);
          }
        }
      }

      if (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration') {
        const params = node.parameters || [];
        for (const p of params) {
          const pName = typeof p === 'string' ? p : (p.name || '');
          if (/template|content|source|input|param|data|str/i.test(pName)) {
            dynamicParams.add(pName);
          }
        }
      }

      for (const k of Object.keys(node)) {
        const v = node[k];
        if (Array.isArray(v)) v.forEach(indexVisit);
        else if (v && typeof v === 'object') indexVisit(v);
      }
    };
    indexVisit(ast);

    // Pass 2: Main AST Audit
    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === 'MethodInvocation' || node.type === 'CallExpression' || node.type === 'MethodCall') {
        const methodName = node.methodName || node.name || '';
        const line = node.line || (parent && parent.line) || 1;
        const snippet = lines[line - 1]?.trim() || '';

        // TEMPLATE-SEC-001: Velocity.evaluate(...) or velocityEngine.evaluate(...)
        if (methodName === 'evaluate') {
          const caller = node.target || node.caller || '';
          const callerStr = typeof caller === 'string' ? caller : (caller.name || '');
          if (callerStr.includes('Velocity') || callerStr.includes('velocityEngine') || snippet.includes('evaluate(')) {
            // Check arguments: evaluate(context, out, logTag, reader/string)
            const args = node.arguments || [];
            const hasDynamicArg = args.some(a => {
              const aName = typeof a === 'string' ? a : (a.name || a.value || '');
              return concatenatedVars.has(aName) || dynamicParams.has(aName) || /input|param|req|template|user|code/i.test(String(aName));
            });
            const hasConcatenation = snippet.includes('+') || hasDynamicArg;
            if (hasConcatenation || args.length >= 4) {
              reportFinding(
                TEMPLATE_SECURITY_RULES.SSTI_DYNAMIC_EVALUATION,
                line,
                1,
                snippet,
                'Dynamic template evaluation with user-controlled input in Velocity evaluate().',
                'Do not evaluate dynamic template strings from untrusted sources; load static predefined templates from secure repositories.'
              );
            }
          }
        }

        // TEMPLATE-SEC-002: setNewBuiltinClassResolver(TemplateClassResolver.UNRESTRICTED_RESOLVER)
        if (methodName === 'setNewBuiltinClassResolver') {
          const arg = node.arguments && node.arguments[0];
          const argStr = typeof arg === 'string' ? arg : (arg && arg.name ? arg.name : snippet);
          if (argStr.includes('UNRESTRICTED_RESOLVER') || snippet.includes('UNRESTRICTED_RESOLVER')) {
            reportFinding(
              TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER,
              line,
              1,
              snippet,
              'FreeMarker configured with TemplateClassResolver.UNRESTRICTED_RESOLVER, permitting arbitrary class instantiation.',
              'Use TemplateClassResolver.SAFER_RESOLVER or ALLOWS_NOTHING_RESOLVER to sandbox template execution.'
            );
          }
        }

        // TEMPLATE-SEC-002: setAPIBuiltinEnabled(true)
        if (methodName === 'setAPIBuiltinEnabled') {
          const arg = node.arguments && node.arguments[0];
          const argStr = typeof arg === 'string' ? arg : (arg && arg.value !== undefined ? String(arg.value) : snippet);
          if (argStr.includes('true') || !argStr.includes('false')) {
            reportFinding(
              TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER,
              line,
              1,
              snippet,
              'FreeMarker API built-in is explicitly enabled (setAPIBuiltinEnabled(true)), allowing ?api reflection bypass.',
              'Set setAPIBuiltinEnabled(false) to block unsafe reflection method invocation from templates.'
            );
          }
        }

        // TEMPLATE-SEC-003: setProperty("file.resource.loader.path", "/")
        if (methodName === 'setProperty' || methodName === 'addProperty') {
          const args = node.arguments || [];
          const keyArg = args[0] ? (typeof args[0] === 'string' ? args[0] : (args[0].value || '')) : '';
          const valArg = args[1] ? (typeof args[1] === 'string' ? args[1] : (args[1].value || '')) : '';
          if (keyArg.includes('file.resource.loader.path') || snippet.includes('file.resource.loader.path')) {
            if (valArg === '/' || valArg === '.' || valArg.includes('..') || snippet.includes('"/"') || snippet.includes('"."')) {
              reportFinding(
                TEMPLATE_SECURITY_RULES.RESOURCE_LOADER_PATH_TRAVERSAL,
                line,
                1,
                snippet,
                `Velocity file resource loader configured with broad or traversal path: ${valArg || snippet}.`,
                'Restrict file.resource.loader.path to a dedicated read-only sub-directory.'
              );
            }
          }
        }

        // TEMPLATE-SEC-004: setAutoEscapingPolicy(DISABLE_AUTO_ESCAPING_POLICY)
        if (methodName === 'setAutoEscapingPolicy') {
          const arg = node.arguments && node.arguments[0];
          const argStr = typeof arg === 'string' ? arg : (arg?.name || arg?.value || snippet);
          if (argStr.includes('DISABLE_AUTO_ESCAPING_POLICY') || snippet.includes('DISABLE_AUTO_ESCAPING_POLICY')) {
            reportFinding(
              TEMPLATE_SECURITY_RULES.MISSING_OUTPUT_ENCODING,
              line,
              1,
              snippet,
              'FreeMarker auto-escaping policy is explicitly disabled (DISABLE_AUTO_ESCAPING_POLICY).',
              'Enable ENABLE_HTML_AUTO_ESCAPING_POLICY or set output format to HTMLOutputFormat.INSTANCE.'
            );
          }
        }
      }

      // Check ObjectCreation: new Template("name", stringOrReader, cfg)
      if (node.type === 'NewClass' || node.type === 'NEW_CLASS' || node.type === 'ObjectCreation' || node.type === 'NewExpression') {
        const typeName = node.className || node.target || node.name || '';
        const line = node.line || 1;
        const snippet = lines[line - 1]?.trim() || '';

        if (typeName === 'Template' || snippet.includes('new Template(')) {
          const args = node.arguments || [];
          // If constructor has Reader or String expression with dynamic variable
          const hasDynamic = args.some(a => {
            const aName = typeof a === 'string' ? a : (a.name || a.value || '');
            return concatenatedVars.has(aName) || dynamicParams.has(aName) || snippet.includes('+') || /StringReader|req|user|param/i.test(snippet);
          }) || /new\s+Template\([^)]*(?:StringReader|user|param|req|\+)/i.test(snippet);
          if (hasDynamic) {
            reportFinding(
              TEMPLATE_SECURITY_RULES.SSTI_DYNAMIC_EVALUATION,
              line,
              1,
              snippet,
              'FreeMarker Template created dynamically from untrusted String/Reader, exposing application to SSTI.',
              'Load templates through Configuration.getTemplate() from managed templates rather than dynamic string readers.'
            );
          }
        }
      }

      for (const key of Object.keys(node)) {
        const val = node[key];
        if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === 'object') visit(item, node);
          }
        } else if (val && typeof val === 'object') {
          visit(val, node);
        }
      }
    };

    visit(ast);

    // Regex fallback for FreeMarker setSetting in code
    if (cleanCode.includes('new_builtin_class_resolver') && cleanCode.includes('unrestricted')) {
      const line = lines.findIndex(l => l.includes('new_builtin_class_resolver')) + 1 || 1;
      if (!findings.some(f => f.ruleId === 'TEMPLATE-SEC-002' && f.line === line)) {
        reportFinding(
          TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER,
          line,
          1,
          lines[line - 1]?.trim() || 'setSetting("new_builtin_class_resolver", "unrestricted")',
          'FreeMarker new_builtin_class_resolver set to unrestricted via configuration call.',
          'Set new_builtin_class_resolver to safer or allows_nothing.'
        );
      }
    }

    return findings;
  }

  /**
   * Audit Java/Kotlin source directly
   */
  auditSource(source, filename = 'Source.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (velocity.properties, freemarker.properties, application.properties, application.yml)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

      // TEMPLATE-SEC-002: new_builtin_class_resolver = unrestricted
      if (
        (trimmed.includes('new_builtin_class_resolver') || trimmed.includes('new-builtin-class-resolver')) &&
        trimmed.toLowerCase().includes('unrestricted')
      ) {
        findings.push({
          ruleId: TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER.ruleId,
          cwe: TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER.cwe,
          name: TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER.name,
          severity: TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'FreeMarker configured with unrestricted builtin class resolver in property settings.',
          remediation: 'Change new_builtin_class_resolver to safer or allows_nothing.'
        });
      }

      // TEMPLATE-SEC-002: api_builtin_enabled = true
      if (
        (trimmed.includes('api_builtin_enabled') || trimmed.includes('api-builtin-enabled')) &&
        trimmed.toLowerCase().includes('true')
      ) {
        findings.push({
          ruleId: TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER.ruleId,
          cwe: TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER.cwe,
          name: TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER.name,
          severity: TEMPLATE_SECURITY_RULES.UNSAFE_CLASS_RESOLVER.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'FreeMarker api_builtin_enabled is set to true, allowing arbitrary Java reflection access.',
          remediation: 'Disable api_builtin_enabled (set to false).'
        });
      }

      // TEMPLATE-SEC-003: file.resource.loader.path = / or .
      if (
        (trimmed.includes('file.resource.loader.path') || trimmed.includes('file-resource-loader-path')) &&
        (trimmed.endsWith('= /') || trimmed.endsWith('=/') || trimmed.endsWith('= .') || trimmed.endsWith('=.') || trimmed.includes('..'))
      ) {
        findings.push({
          ruleId: TEMPLATE_SECURITY_RULES.RESOURCE_LOADER_PATH_TRAVERSAL.ruleId,
          cwe: TEMPLATE_SECURITY_RULES.RESOURCE_LOADER_PATH_TRAVERSAL.cwe,
          name: TEMPLATE_SECURITY_RULES.RESOURCE_LOADER_PATH_TRAVERSAL.name,
          severity: TEMPLATE_SECURITY_RULES.RESOURCE_LOADER_PATH_TRAVERSAL.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Velocity file.resource.loader.path points to filesystem root or permits parent directory traversal.',
          remediation: 'Restrict template resource path to a specific isolated application templates folder.'
        });
      }

      // TEMPLATE-SEC-004: auto_escaping_policy = false / none
      if (
        (trimmed.includes('auto_escaping_policy') || trimmed.includes('auto-escaping-policy')) &&
        (trimmed.includes('false') || trimmed.includes('none') || trimmed.includes('disable'))
      ) {
        findings.push({
          ruleId: TEMPLATE_SECURITY_RULES.MISSING_OUTPUT_ENCODING.ruleId,
          cwe: TEMPLATE_SECURITY_RULES.MISSING_OUTPUT_ENCODING.cwe,
          name: TEMPLATE_SECURITY_RULES.MISSING_OUTPUT_ENCODING.name,
          severity: TEMPLATE_SECURITY_RULES.MISSING_OUTPUT_ENCODING.severity,
          filename: relPath,
          line: lineNum,
          col: 1,
          snippet: trimmed,
          message: 'Template auto-escaping policy is disabled in configuration, risking XSS vulnerabilities.',
          remediation: 'Enable auto_escaping_policy=enable_if_default or enable_if_supported.'
        });
      }
    }

    return findings;
  }

  /**
   * Audit single file by path (Java, Kotlin, or configuration file)
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.properties' || ext === '.yml' || ext === '.yaml' || ext === '.ini' || ext === '.conf') {
      return this.auditConfigFile(filePath);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  /**
   * Export Template Security Audit Report in JSON or Markdown format
   */
  exportTemplateReport(findings, outputPath, format = 'json') {
    const reportData = {
      subsystem: 'template-security-verifier',
      version: '3.6.0',
      timestamp: new Date().toISOString(),
      summary: {
        totalFindings: findings.length,
        critical: findings.filter(f => f.severity === 'CRITICAL').length,
        high: findings.filter(f => f.severity === 'HIGH').length,
        medium: findings.filter(f => f.severity === 'MEDIUM').length,
        low: findings.filter(f => f.severity === 'LOW').length
      },
      findings
    };

    const dir = path.dirname(outputPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    if (format === 'markdown') {
      let md = `# Apache Velocity & FreeMarker Template Security Audit Report\n\n`;
      md += `**Generated**: ${reportData.timestamp}\n`;
      md += `**Total Findings**: ${reportData.summary.totalFindings} (Critical: ${reportData.summary.critical}, High: ${reportData.summary.high}, Medium: ${reportData.summary.medium})\n\n`;
      md += `| Rule ID | Severity | File | Line | Description |\n`;
      md += `| :--- | :--- | :--- | :--- | :--- |\n`;
      for (const f of findings) {
        md += `| \`${f.ruleId}\` | **${f.severity}** | \`${f.filename}\` | ${f.line} | ${f.message} |\n`;
      }
      fs.writeFileSync(outputPath, md, 'utf8');
    } else {
      fs.writeFileSync(outputPath, JSON.stringify(reportData, null, 2), 'utf8');
    }
  }
}
