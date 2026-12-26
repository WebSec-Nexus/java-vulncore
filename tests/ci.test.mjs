import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PrReviewer,
  PrDiffParser,
  PrReviewEngine
} from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const sampleDiff = `diff --git a/src/main/java/com/example/OrderService.java b/src/main/java/com/example/OrderService.java
index 1234567..89abcdef 100644
--- a/src/main/java/com/example/OrderService.java
+++ b/src/main/java/com/example/OrderService.java
@@ -10,6 +10,8 @@ public class OrderService {
     public void processOrder(String orderId) {
+        String query = "SELECT * FROM orders WHERE id = '" + orderId + "'";
+        statement.executeQuery(query);
         System.out.println("Order processed: " + orderId);
     }
 }
diff --git a/src/main/java/com/example/NewFeature.java b/src/main/java/com/example/NewFeature.java
new file mode 100644
index 0000000..abcdef1
--- /dev/null
+++ b/src/main/java/com/example/NewFeature.java
@@ -0,0 +1,5 @@
+package com.example;
+public class NewFeature {
+    public void execute(String cmd) throws Exception {
+        Runtime.getRuntime().exec(cmd);
+    }
+}
`;

test('PrDiffParser parses multi-file unified git diff accurately', () => {
  const parsed = PrDiffParser.parse(sampleDiff);
  assert.equal(parsed.length, 2);

  // File 1: Modified existing file
  const f1 = parsed[0];
  assert.equal(f1.file, 'src/main/java/com/example/OrderService.java');
  assert.equal(f1.isNew, false);
  assert.equal(f1.chunks.length, 1);
  assert.ok(f1.modifiedLines.has(11));
  assert.ok(f1.modifiedLines.has(12));
  assert.equal(f1.modifiedLines.has(10), false);

  // File 2: Newly created file
  const f2 = parsed[1];
  assert.equal(f2.file, 'src/main/java/com/example/NewFeature.java');
  assert.equal(f2.isNew, true);
  assert.equal(f2.chunks.length, 1);
  assert.ok(f2.modifiedLines.has(1));
  assert.ok(f2.modifiedLines.has(4));
});

test('PrReviewEngine partitions findings into introduced and pre-existing', () => {
  const parsedDiffs = PrDiffParser.parse(sampleDiff);

  const findings = [
    // Finding on modified line 12 in OrderService.java -> INTRODUCED
    {
      ruleId: 'JAVA-SEC-004',
      name: 'SQL Injection',
      severity: 'HIGH',
      cwe: 'CWE-89',
      cvssScore: 8.8,
      file: 'src/main/java/com/example/OrderService.java',
      line: 12,
      description: 'SQL injection via concatenation'
    },
    // Finding on untouched line 5 in OrderService.java -> PRE-EXISTING
    {
      ruleId: 'JAVA-SEC-010',
      name: 'Weak Crypto',
      severity: 'LOW',
      cwe: 'CWE-327',
      cvssScore: 3.5,
      file: 'src/main/java/com/example/OrderService.java',
      line: 5,
      description: 'DES cipher used'
    },
    // Finding in new file NewFeature.java -> INTRODUCED
    {
      ruleId: 'JAVA-SEC-003',
      name: 'Command Injection',
      severity: 'CRITICAL',
      cwe: 'CWE-78',
      cvssScore: 9.8,
      file: 'src/main/java/com/example/NewFeature.java',
      line: 4,
      description: 'Runtime exec with parameter'
    },
    // Finding in untouched file -> PRE-EXISTING
    {
      ruleId: 'JAVA-SEC-009',
      name: 'Hardcoded Secret',
      severity: 'MEDIUM',
      file: 'src/main/java/com/example/OldConfig.java',
      line: 18,
      description: 'Hardcoded API secret'
    }
  ];

  const matched = PrReviewEngine.matchFindings(findings, parsedDiffs);

  assert.equal(matched.introduced.length, 2);
  assert.equal(matched.preExisting.length, 2);
  assert.equal(matched.stats.criticalCount, 1);
  assert.equal(matched.stats.highCount, 1);
  assert.equal(matched.event, 'REQUEST_CHANGES');
  assert.ok(matched.summaryHeadline.includes('Changes Requested'));
});

test('PrReviewEngine approves clean pull requests with no introduced vulnerabilities', () => {
  const parsedDiffs = PrDiffParser.parse(sampleDiff);

  // Only findings in untouched files
  const findings = [
    {
      ruleId: 'JAVA-SEC-009',
      severity: 'MEDIUM',
      file: 'src/main/java/com/example/Untouched.java',
      line: 20
    }
  ];

  const matched = PrReviewEngine.matchFindings(findings, parsedDiffs);
  assert.equal(matched.introduced.length, 0);
  assert.equal(matched.preExisting.length, 1);
  assert.equal(matched.event, 'APPROVE');
  assert.ok(matched.summaryHeadline.includes('Approved'));
});

test('PrReviewEngine formats GitHub PR Review API payload with inline comments', () => {
  const parsedDiffs = PrDiffParser.parse(sampleDiff);
  const findings = [
    {
      ruleId: 'JAVA-SEC-004',
      name: 'SQL Injection',
      severity: 'HIGH',
      cwe: 'CWE-89',
      cvssScore: 8.8,
      file: 'src/main/java/com/example/OrderService.java',
      line: 12,
      description: 'SQL injection via dynamic string concatenation',
      remediation: 'Use PreparedStatement with query parameters',
      remediationCode: 'PreparedStatement ps = connection.prepareStatement("SELECT * FROM orders WHERE id = ?");\nps.setString(1, orderId);'
    }
  ];

  const matched = PrReviewEngine.matchFindings(findings, parsedDiffs);
  const review = PrReviewEngine.formatGitHubReview(matched, { commitId: 'abcdef0123456789' });

  assert.equal(review.commit_id, 'abcdef0123456789');
  assert.equal(review.event, 'REQUEST_CHANGES');
  assert.ok(review.body.includes('java-vulncore Security Review Report'));
  assert.ok(review.body.includes('| **PR-Introduced Findings** | **1** |'));
  assert.equal(review.comments.length, 1);

  const comment = review.comments[0];
  assert.equal(comment.path, 'src/main/java/com/example/OrderService.java');
  assert.equal(comment.line, 12);
  assert.ok(comment.body.includes('[HIGH] SQL Injection'));
  assert.ok(comment.body.includes('```suggestion'));
  assert.ok(comment.body.includes('PreparedStatement'));
});

test('PrReviewer class reviews diff text and exports report to disk', () => {
  const reviewer = new PrReviewer();
  const findings = [
    {
      ruleId: 'JAVA-SEC-003',
      name: 'Command Injection',
      severity: 'CRITICAL',
      cwe: 'CWE-78',
      file: 'src/main/java/com/example/NewFeature.java',
      line: 4,
      description: 'Direct invocation of Runtime.exec'
    }
  ];

  const result = reviewer.review({
    diffText: sampleDiff,
    findings
  });

  assert.equal(result.event, 'REQUEST_CHANGES');
  assert.equal(result.introduced.length, 1);

  // Export JSON review
  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_pr_review_export.json');
  reviewer.exportReview(result, tmpJson);
  assert.ok(fs.existsSync(tmpJson));
  const parsedJson = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(parsedJson.event, 'REQUEST_CHANGES');

  // Export Markdown review
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_pr_review_export.md');
  reviewer.exportReview(result, tmpMd);
  assert.ok(fs.existsSync(tmpMd));
  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert.ok(mdContent.includes('java-vulncore Security Review Report'));

  // Clean up
  fs.unlinkSync(tmpJson);
  fs.unlinkSync(tmpMd);
});
