// Role: AndroidManifest.xml Static Security Auditor
// Flow: Parse XML manifest tags -> Audit exported components, deeplinks, and security flags -> Generate standard findings
// Boundary: Pure JavaScript ESM, zero external dependencies

export class ManifestAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  audit(xmlContent, filename = 'AndroidManifest.xml') {
    const findings = [];
    const lines = xmlContent.split('\n');

    // Helper to find line number of a tag or attribute
    const findLine = (pattern) => {
      const idx = lines.findIndex(l => pattern.test(l));
      return idx >= 0 ? idx + 1 : 1;
    };

    // 1. Audit <application> flags
    const appMatch = xmlContent.match(/<application\b([^>]*)/i);
    if (appMatch) {
      const appAttrs = appMatch[1];
      const appLine = findLine(/<application/i);

      // android:debuggable="true"
      if (/android:debuggable\s*=\s*["']true["']/i.test(appAttrs)) {
        findings.push({
          ruleId: 'ANDROID-SEC-003',
          name: 'Permissive Application Flag: Insecure Debuggable Enabled',
          description: 'The application is marked android:debuggable="true", allowing unauthorized debugging, process memory inspection, and runtime manipulation.',
          severity: 'CRITICAL',
          cwe: 'CWE-215',
          owasp: 'M01:2024',
          cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
          cvssScore: 9.8,
          file: filename,
          line: findLine(/android:debuggable/i),
          col: 1,
          snippet: lines[findLine(/android:debuggable/i) - 1]?.trim() || '<application android:debuggable="true">',
          remediation: 'Set android:debuggable="false" for all production builds or omit the attribute.'
        });
      }

      // android:allowBackup="true"
      if (/android:allowBackup\s*=\s*["']true["']/i.test(appAttrs)) {
        findings.push({
          ruleId: 'ANDROID-SEC-003',
          name: 'Permissive Application Flag: Insecure Backup Enabled',
          description: 'The application allows ADB backup (android:allowBackup="true"), exposing sensitive local files, databases, and keystores to device extraction.',
          severity: 'MEDIUM',
          cwe: 'CWE-200',
          owasp: 'M02:2024',
          cvssVector: 'CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
          cvssScore: 4.6,
          file: filename,
          line: findLine(/android:allowBackup/i),
          col: 1,
          snippet: lines[findLine(/android:allowBackup/i) - 1]?.trim() || '<application android:allowBackup="true">',
          remediation: 'Explicitly set android:allowBackup="false" unless cloud backup is securely configured with excluded rules.'
        });
      }

      // android:usesCleartextTraffic="true"
      if (/android:usesCleartextTraffic\s*=\s*["']true["']/i.test(appAttrs)) {
        findings.push({
          ruleId: 'ANDROID-SEC-003',
          name: 'Permissive Application Flag: Cleartext HTTP Traffic Enabled',
          description: 'The application permits unencrypted cleartext HTTP communication (android:usesCleartextTraffic="true"), vulnerable to eavesdropping and MITM attacks.',
          severity: 'HIGH',
          cwe: 'CWE-319',
          owasp: 'M05:2024',
          cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
          cvssScore: 7.4,
          file: filename,
          line: findLine(/android:usesCleartextTraffic/i),
          col: 1,
          snippet: lines[findLine(/android:usesCleartextTraffic/i) - 1]?.trim() || '<application android:usesCleartextTraffic="true">',
          remediation: 'Disable cleartext traffic with android:usesCleartextTraffic="false" and enforce TLS 1.3.'
        });
      }
    }

    // 2. Audit Components: <activity>, <service>, <receiver>, <provider>
    const componentRegex = /<(activity|service|receiver|provider)\b([^>]*?)(?:\/>|>([\s\S]*?)<\/\1>)/gi;
    let match;

    while ((match = componentRegex.exec(xmlContent)) !== null) {
      const compType = match[1].toLowerCase();
      const attrs = match[2];
      const body = match[3] || '';

      const nameMatch = attrs.match(/android:name\s*=\s*["']([^"']+)["']/i);
      const compName = nameMatch ? nameMatch[1] : `Unnamed${compType}`;

      const exportedExplicitTrue = /android:exported\s*=\s*["']true["']/i.test(attrs);
      const exportedExplicitFalse = /android:exported\s*=\s*["']false["']/i.test(attrs);
      const hasIntentFilter = /<intent-filter\b/i.test(body);

      // Under Android rules, if intent-filter exists and exported is not explicitly false, it is exported
      const isExported = exportedExplicitTrue || (hasIntentFilter && !exportedExplicitFalse);
      const hasPermission = /android:permission\s*=\s*["']([^"']+)["']/i.test(attrs);

      // Line number for component
      const compLine = findLine(new RegExp(`android:name\\s*=\\s*["']${compName.replace('.', '\\.')}["']`, 'i'));

      // Check ANDROID-SEC-001: Exported component without permission
      if (isExported && !hasPermission) {
        // Exclude default launcher main activity from being flagged as unprotected export
        const isMainActivity = /android\.intent\.action\.MAIN/i.test(body) && /android\.intent\.category\.LAUNCHER/i.test(body);
        if (!isMainActivity) {
          findings.push({
            ruleId: 'ANDROID-SEC-001',
            name: `Unprotected Exported Android ${compType.charAt(0).toUpperCase() + compType.slice(1)}`,
            description: `The ${compType} "${compName}" is exported without an enclosing android:permission, allowing unauthorized third-party apps to invoke internal functionality.`,
            severity: compType === 'provider' ? 'CRITICAL' : 'HIGH',
            cwe: 'CWE-926',
            owasp: 'M01:2024',
            cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
            cvssScore: 7.7,
            file: filename,
            line: compLine,
            col: 1,
            snippet: lines[compLine - 1]?.trim() || `<${compType} android:name="${compName}" android:exported="true">`,
            remediation: `Set android:exported="false" or protect the component with a custom android:permission requiring signature or privileged protectionLevel.`
          });
        }
      }

      // Check ANDROID-SEC-002: Insecure Deeplinks
      if (hasIntentFilter) {
        const filterRegex = /<intent-filter\b([^>]*?)>([\s\S]*?)<\/intent-filter>/gi;
        let filterMatch;

        while ((filterMatch = filterRegex.exec(body)) !== null) {
          const filterAttrs = filterMatch[1];
          const filterBody = filterMatch[2];

          const isViewAction = /android:name\s*=\s*["']android\.intent\.action\.VIEW["']/i.test(filterBody);
          const isBrowsable = /android:name\s*=\s*["']android\.intent\.category\.BROWSABLE["']/i.test(filterBody);
          const autoVerify = /android:autoVerify\s*=\s*["']true["']/i.test(filterAttrs);

          if (isViewAction && isBrowsable) {
            // Check data schemes
            const dataMatches = filterBody.match(/<data\b[^>]*android:scheme\s*=\s*["']([^"']+)["'][^>]*>/gi) || [];
            const schemes = dataMatches.map(dm => {
              const m = dm.match(/android:scheme\s*=\s*["']([^"']+)["']/i);
              return m ? m[1].toLowerCase() : '';
            });

            const hasHttpOrHttps = schemes.includes('http') || schemes.includes('https');
            const hasCustomScheme = schemes.some(s => s && s !== 'http' && s !== 'https');

            if (hasHttpOrHttps && !autoVerify) {
              findings.push({
                ruleId: 'ANDROID-SEC-002',
                name: 'Insecure Android Deeplink: Missing App Links autoVerify',
                description: `Activity "${compName}" defines an HTTP/HTTPS browsable intent filter without android:autoVerify="true", allowing intent spoofing and deeplink hijacking.`,
                severity: 'HIGH',
                cwe: 'CWE-940',
                owasp: 'M01:2024',
                cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N',
                cvssScore: 6.5,
                file: filename,
                line: compLine,
                col: 1,
                snippet: lines[compLine - 1]?.trim() || `<activity android:name="${compName}">`,
                remediation: 'Add android:autoVerify="true" to verify domain ownership via Digital Asset Links (.well-known/assetlinks.json).'
              });
            } else if (hasCustomScheme && !hasPermission) {
              findings.push({
                ruleId: 'ANDROID-SEC-002',
                name: 'Insecure Android Custom Scheme Deeplink',
                description: `Activity "${compName}" accepts unvalidated custom scheme deeplinks without signature permission verification, susceptible to URL injection and phishing.`,
                severity: 'MEDIUM',
                cwe: 'CWE-940',
                owasp: 'M01:2024',
                cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N',
                cvssScore: 5.4,
                file: filename,
                line: compLine,
                col: 1,
                snippet: lines[compLine - 1]?.trim() || `<activity android:name="${compName}">`,
                remediation: 'Validate incoming Intent URI schemes, hosts, and query parameters strictly before processing.'
              });
            }
          }
        }
      }

      // Check ANDROID-SEC-004: ContentProvider Dangerous Permissions
      if (compType === 'provider') {
        const grantUriPerms = /android:grantUriPermissions\s*=\s*["']true["']/i.test(attrs);
        const hasReadPerm = /android:readPermission\s*=\s*["']([^"']+)["']/i.test(attrs);
        const hasWritePerm = /android:writePermission\s*=\s*["']([^"']+)["']/i.test(attrs);

        if (grantUriPerms && isExported) {
          findings.push({
            ruleId: 'ANDROID-SEC-004',
            name: 'Dangerous ContentProvider URI Permissions Granted',
            description: `ContentProvider "${compName}" enables android:grantUriPermissions="true" while exported, enabling transient permission elevation to arbitrary clients.`,
            severity: 'HIGH',
            cwe: 'CWE-280',
            owasp: 'M01:2024',
            cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
            cvssScore: 7.7,
            file: filename,
            line: compLine,
            col: 1,
            snippet: lines[compLine - 1]?.trim() || `<provider android:name="${compName}">`,
            remediation: 'Use granular <grant-uri-permission> sub-elements with specific path prefixes instead of blanket global grantUriPermissions.'
          });
        }
      }
    }

    return findings;
  }
}
