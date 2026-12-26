import test from 'node:test';
import assert from 'node:assert/strict';
import { ManifestAuditor } from '../src/android/manifest_auditor.mjs';
import { AndroidSecurityRules } from '../src/android/android_rules.mjs';
import { JavaParser } from '../src/core/java_ast_parser.mjs';

test('ManifestAuditor flags debuggable, allowBackup, and cleartext traffic', () => {
  const xml = `<?xml version="1.0" encoding="utf-8"?>
  <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vuln.app">
      <application
          android:allowBackup="true"
          android:debuggable="true"
          android:usesCleartextTraffic="true"
          android:icon="@mipmap/ic_launcher">
          <activity android:name=".MainActivity" android:exported="true">
              <intent-filter>
                  <action android:name="android.intent.action.MAIN" />
                  <category android:name="android.intent.category.LAUNCHER" />
              </intent-filter>
          </activity>
      </application>
  </manifest>`;

  const auditor = new ManifestAuditor();
  const findings = auditor.audit(xml, 'AndroidManifest.xml');

  const debuggable = findings.find(f => f.name.includes('Debuggable'));
  const backup = findings.find(f => f.name.includes('Backup'));
  const cleartext = findings.find(f => f.name.includes('Cleartext'));

  assert(debuggable, 'Must flag debuggable enabled');
  assert.equal(debuggable.severity, 'CRITICAL');
  assert(backup, 'Must flag allowBackup enabled');
  assert(cleartext, 'Must flag cleartext HTTP enabled');
});

test('ManifestAuditor flags exported activity and dangerous content provider', () => {
  const xml = `<?xml version="1.0" encoding="utf-8"?>
  <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vuln.app">
      <application>
          <activity android:name=".SecretActivity" android:exported="true" />
          <service android:name=".BackgroundWorker" android:exported="true" />
          <provider
              android:name=".DataProvider"
              android:authorities="com.vuln.provider"
              android:exported="true"
              android:grantUriPermissions="true" />
      </application>
  </manifest>`;

  const auditor = new ManifestAuditor();
  const findings = auditor.audit(xml, 'AndroidManifest.xml');

  const exportedComp = findings.filter(f => f.ruleId === 'ANDROID-SEC-001');
  assert.equal(exportedComp.length, 3, 'Must flag 3 exported components without permission');

  const grantPerms = findings.find(f => f.ruleId === 'ANDROID-SEC-004');
  assert(grantPerms, 'Must flag dangerous ContentProvider grantUriPermissions');
});

test('ManifestAuditor flags insecure deeplink without autoVerify', () => {
  const xml = `<?xml version="1.0" encoding="utf-8"?>
  <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vuln.app">
      <application>
          <activity android:name=".DeeplinkActivity" android:exported="true">
              <intent-filter>
                  <action android:name="android.intent.action.VIEW" />
                  <category android:name="android.intent.category.DEFAULT" />
                  <category android:name="android.intent.category.BROWSABLE" />
                  <data android:scheme="https" android:host="app.example.com" />
              </intent-filter>
          </activity>
      </application>
  </manifest>`;

  const auditor = new ManifestAuditor();
  const findings = auditor.audit(xml, 'AndroidManifest.xml');

  const deeplink = findings.find(f => f.ruleId === 'ANDROID-SEC-002');
  assert(deeplink, 'Must detect insecure Deeplink missing autoVerify');
  assert.equal(deeplink.severity, 'HIGH');
});

test('AndroidSecurityRules detects WebView JavaScript interface and universal access', () => {
  const code = `
    package com.vuln.app;
    import android.webkit.WebView;
    import android.webkit.WebSettings;

    public class WebActivity {
        public void setup(WebView webView) {
            webView.addJavascriptInterface(new Object(), "AndroidBridge");
            WebSettings settings = webView.getSettings();
            settings.setAllowUniversalAccessFromFileURLs(true);
        }
    }
  `;

  const ast = JavaParser.parse(code, 'WebActivity.java');
  const findings = AndroidSecurityRules.checkAll(ast);

  const bridge = findings.find(f => f.name.includes('Bridge'));
  assert(bridge, 'Must detect addJavascriptInterface');
  assert.equal(bridge.severity, 'CRITICAL');

  const fileAccess = findings.find(f => f.name.includes('Universal File Access'));
  assert(fileAccess, 'Must detect setAllowUniversalAccessFromFileURLs(true)');
});

test('AndroidSecurityRules detects SSL bypass and world-readable storage', () => {
  const code = `
    package com.vuln.app;
    import android.webkit.SslErrorHandler;
    import android.content.Context;

    public class StorageAndSslActivity {
        public void onReceivedSslError(SslErrorHandler handler) {
            handler.proceed();
        }

        public void saveData(Context ctx) {
            ctx.getSharedPreferences("prefs", Context.MODE_WORLD_READABLE);
        }
    }
  `;

  const ast = JavaParser.parse(code, 'StorageAndSslActivity.java');
  const findings = AndroidSecurityRules.checkAll(ast);

  const sslBypass = findings.find(f => f.name.includes('SSL Certificate'));
  assert(sslBypass, 'Must detect handler.proceed() SSL validation bypass');

  const worldReadable = findings.find(f => f.ruleId === 'ANDROID-SEC-006');
  assert(worldReadable, 'Must detect MODE_WORLD_READABLE');
});

test('AndroidSecurityRules detects mutable PendingIntent without immutable flag', () => {
  const code = `
    package com.vuln.app;
    import android.app.PendingIntent;
    import android.content.Context;
    import android.content.Intent;

    public class NotificationUtil {
        public PendingIntent createPending(Context ctx, Intent intent) {
            return PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE);
        }
    }
  `;

  const ast = JavaParser.parse(code, 'NotificationUtil.java');
  const findings = AndroidSecurityRules.checkAll(ast);

  const mutablePI = findings.find(f => f.ruleId === 'ANDROID-SEC-007');
  assert(mutablePI, 'Must detect mutable PendingIntent');
  assert.equal(mutablePI.severity, 'HIGH');
});
