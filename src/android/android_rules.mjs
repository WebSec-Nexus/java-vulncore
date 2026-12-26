// Role: Android Code Security Rules (Java & Kotlin)
// Flow: Inspect AST for WebView misconfigurations, insecure storage modes, and mutable PendingIntents
// Boundary: Pure JavaScript ESM, zero external dependencies

import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';

export class AndroidSecurityRules {
  static checkAll(ast) {
    const findings = [];
    if (!ast) return findings;

    for (const type of ast.types || []) {
      for (const method of type.methods || []) {
        if (!method.body) continue;

        JavaParser.walk(method.body, node => {
          // Rule ANDROID-SEC-005: Insecure WebView Configuration & addJavascriptInterface
          if (node.type === ASTNodeType.METHOD_INVOCATION) {
            const mName = node.methodName;

            // 1. addJavascriptInterface
            if (mName === 'addJavascriptInterface') {
              findings.push({
                ruleId: 'ANDROID-SEC-005',
                name: 'Insecure WebView: Bridge Interface Injected',
                description: 'Invoking addJavascriptInterface on WebView exposes Java/Kotlin methods to JavaScript execution context, risking remote code execution or data exfiltration.',
                severity: 'CRITICAL',
                cwe: 'CWE-749',
                owasp: 'M01:2024',
                cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H',
                cvssScore: 8.8,
                file: ast.file,
                line: node.line,
                col: node.col,
                snippet: `addJavascriptInterface(...)`,
                remediation: 'Avoid addJavascriptInterface or ensure all exposed methods are annotated with @JavascriptInterface and the WebView loads only trusted local HTTPS domains.'
              });
            }

            // 2. setAllowUniversalAccessFromFileURLs(true) or setAllowFileAccessFromFileURLs(true)
            if (mName === 'setAllowUniversalAccessFromFileURLs' || mName === 'setAllowFileAccessFromFileURLs') {
              const arg = node.arguments?.[0];
              const isTrue = arg?.value === true || arg?.name === 'true' || arg?.raw === 'true';
              if (isTrue) {
                findings.push({
                  ruleId: 'ANDROID-SEC-005',
                  name: 'Insecure WebView: Universal File Access Enabled',
                  description: `Calling ${mName}(true) allows local file scheme pages to access arbitrary local and remote cross-origin resources.`,
                  severity: 'HIGH',
                  cwe: 'CWE-749',
                  owasp: 'M01:2024',
                  cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N',
                  cvssScore: 6.5,
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  snippet: `${mName}(true)`,
                  remediation: `Set ${mName}(false) to enforce same-origin policy on file:/// URLs.`
                });
              }
            }

            // 3. onReceivedSslError handler.proceed()
            if (mName === 'proceed' && (node.callee?.includes('handler') || node.object?.name === 'handler')) {
              findings.push({
                ruleId: 'ANDROID-SEC-005',
                name: 'Insecure WebView: SSL Certificate Validation Ignored',
                description: 'Calling SslErrorHandler.proceed() bypasses TLS/SSL certificate validation, exposing all WebView network traffic to man-in-the-middle interception.',
                severity: 'CRITICAL',
                cwe: 'CWE-295',
                owasp: 'M05:2024',
                cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
                cvssScore: 7.4,
                file: ast.file,
                line: node.line,
                col: node.col,
                snippet: `handler.proceed()`,
                remediation: 'Do not call handler.proceed(). Call handler.cancel() and alert the user when TLS verification fails.'
              });
            }

            // Rule ANDROID-SEC-006: MODE_WORLD_READABLE / MODE_WORLD_WRITEABLE
            if (mName === 'getSharedPreferences' || mName === 'openFileOutput') {
              const secondArg = node.arguments?.[1];
              const argStr = JSON.stringify(secondArg || {});
              if (argStr.includes('MODE_WORLD_READABLE') || argStr.includes('MODE_WORLD_WRITEABLE')) {
                findings.push({
                  ruleId: 'ANDROID-SEC-006',
                  name: 'Insecure Storage: World-Accessible SharedPreferences / File',
                  description: 'Using Context.MODE_WORLD_READABLE or MODE_WORLD_WRITEABLE allows other applications installed on the device to read or modify private data.',
                  severity: 'HIGH',
                  cwe: 'CWE-312',
                  owasp: 'M02:2024',
                  cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
                  cvssScore: 7.7,
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  snippet: `${mName}(..., Context.MODE_WORLD_...)`,
                  remediation: 'Use Context.MODE_PRIVATE and EncryptedSharedPreferences (Jetpack Security) for storing sensitive application state.'
                });
              }
            }

            // Rule ANDROID-SEC-007: Mutable PendingIntent
            if (['getActivity', 'getService', 'getBroadcast', 'getForegroundService'].includes(mName)) {
              const lastArg = node.arguments?.[node.arguments.length - 1];
              const argStr = JSON.stringify(lastArg || {});
              if (argStr.includes('FLAG_MUTABLE') && !argStr.includes('FLAG_IMMUTABLE')) {
                findings.push({
                  ruleId: 'ANDROID-SEC-007',
                  name: 'Insecure Component: Mutable PendingIntent Created',
                  description: 'Creating a PendingIntent with PendingIntent.FLAG_MUTABLE without explicit Intent component resolution allows malicious apps to mutate the wrapped intent and escalate privileges.',
                  severity: 'HIGH',
                  cwe: 'CWE-927',
                  owasp: 'M01:2024',
                  cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
                  cvssScore: 7.7,
                  file: ast.file,
                  line: node.line,
                  col: node.col,
                  snippet: `PendingIntent.${mName}(..., FLAG_MUTABLE)`,
                  remediation: 'Use PendingIntent.FLAG_IMMUTABLE wherever possible, or set an explicit ComponentName on the underlying Intent.'
                });
              }
            }
          }
        });
      }
    }

    return findings;
  }
}
