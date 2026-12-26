import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DependencyFirewall, FIREWALL_RULES, VexReachabilityGraph } from '../src/sca/dependency_firewall.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('VexReachabilityGraph manages dependency reachability states and call paths', () => {
  const graph = new VexReachabilityGraph();
  graph.addDependency({ groupId: 'org.apache.logging.log4j', artifactId: 'log4j-core', version: '2.14.1' });
  assert.equal(graph.getReachability('org.apache.logging.log4j', 'log4j-core'), 'NOT_REACHABLE');

  graph.markReachable('org.apache.logging.log4j', 'log4j-core', 'LogController.java -> JndiLookup', 'REACHABLE');
  assert.equal(graph.getReachability('org.apache.logging.log4j', 'log4j-core'), 'REACHABLE');

  const nodes = graph.getAllNodes();
  assert.equal(nodes.length, 1);
  assert.equal(nodes[0].callPaths.length, 1);
});

test('DependencyFirewall flags insecure HTTP repository in build manifests (FW-SEC-004)', () => {
  const firewall = new DependencyFirewall();
  const tmpDir = path.join(ROOT_DIR, 'tests', 'temp_firewall_http_repo');
  fs.mkdirSync(tmpDir, { recursive: true });

  const pomXml = `
    <project>
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId>
      <artifactId>demo</artifactId>
      <version>1.0.0</version>
      <repositories>
        <repository>
          <id>insecure-repo</id>
          <url>http://insecure.internal.repo/maven2</url>
        </repository>
      </repositories>
    </project>
  `;
  fs.writeFileSync(path.join(tmpDir, 'pom.xml'), pomXml, 'utf8');

  const findings = firewall.auditManifests(tmpDir);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, FIREWALL_RULES.INSECURE_HTTP_REPOSITORY.ruleId);
  assert.equal(findings[0].severity, 'HIGH');

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('DependencyFirewall flags unpinned dynamic SNAPSHOT dependencies (FW-SEC-003)', () => {
  const firewall = new DependencyFirewall();
  const tmpDir = path.join(ROOT_DIR, 'tests', 'temp_firewall_snapshot');
  fs.mkdirSync(tmpDir, { recursive: true });

  const pomXml = `
    <project>
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId>
      <artifactId>demo</artifactId>
      <version>1.0.0</version>
      <dependencies>
        <dependency>
          <groupId>com.example.common</groupId>
          <artifactId>utils</artifactId>
          <version>1.0.0-SNAPSHOT</version>
        </dependency>
      </dependencies>
    </project>
  `;
  fs.writeFileSync(path.join(tmpDir, 'pom.xml'), pomXml, 'utf8');

  const findings = firewall.auditManifests(tmpDir);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, FIREWALL_RULES.UNPINNED_DYNAMIC_DEPENDENCY.ruleId);
  assert.equal(findings[0].severity, 'MEDIUM');

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('DependencyFirewall flags suspicious typosquatting namespace (FW-SEC-002)', () => {
  const firewall = new DependencyFirewall();
  const tmpDir = path.join(ROOT_DIR, 'tests', 'temp_firewall_typo');
  fs.mkdirSync(tmpDir, { recursive: true });

  const gradle = `
    dependencies {
      implementation 'org.springframevvork:spring-core:5.3.0'
    }
  `;
  fs.writeFileSync(path.join(tmpDir, 'build.gradle'), gradle, 'utf8');

  const findings = firewall.auditManifests(tmpDir);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, FIREWALL_RULES.SUSPICIOUS_NAMESPACE.ruleId);
  assert.equal(findings[0].severity, 'HIGH');

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('DependencyFirewall computes reachability and evaluates firewall policy', () => {
  const firewall = new DependencyFirewall();
  const tmpDir = path.join(ROOT_DIR, 'tests', 'temp_firewall_reachability');
  fs.mkdirSync(tmpDir, { recursive: true });

  const pomXml = `
    <project>
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example</groupId>
      <artifactId>demo</artifactId>
      <version>1.0.0</version>
      <dependencies>
        <dependency>
          <groupId>org.apache.logging.log4j</groupId>
          <artifactId>log4j-core</artifactId>
          <version>2.14.1</version>
        </dependency>
        <dependency>
          <groupId>commons-io</groupId>
          <artifactId>commons-io</artifactId>
          <version>2.11.0</version>
        </dependency>
      </dependencies>
    </project>
  `;
  fs.writeFileSync(path.join(tmpDir, 'pom.xml'), pomXml, 'utf8');

  const javaCode = `
    package com.example;
    import org.apache.logging.log4j.core.lookup.JndiLookup;

    public class App {
      public void run() {
        JndiLookup lookup = new JndiLookup();
      }
    }
  `;
  fs.writeFileSync(path.join(tmpDir, 'App.java'), javaCode, 'utf8');

  const evalResult = firewall.evaluateFirewall(tmpDir, { maxCritical: 0 });
  assert.equal(evalResult.verdict, 'BLOCKED');
  assert.equal(evalResult.summary.reachableVulnerabilities, 1);
  assert.equal(evalResult.summary.unreachableDependencies, 1);

  // Export report
  const tmpReport = path.join(tmpDir, 'firewall_report.json');
  firewall.exportFirewallReport(evalResult, tmpReport, 'json');
  assert.ok(fs.existsSync(tmpReport));

  const tmpReportMd = path.join(tmpDir, 'firewall_report.md');
  firewall.exportFirewallReport(evalResult, tmpReportMd, 'markdown');
  assert.ok(fs.existsSync(tmpReportMd));

  fs.rmSync(tmpDir, { recursive: true, force: true });
});
