import test from 'node:test';
import assert from 'node:assert/strict';
import { CvssCalculator } from '../src/cve/cvss_calculator.mjs';
import { lookupCve } from '../src/cve/cve_kb.mjs';

test('CvssCalculator computes exact FIRST.org scores with Scope Changed and Unchanged', () => {
  // 1. Log4Shell: Scope Changed (S:C) -> 10.0 Critical
  const log4jVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H';
  const log4jScore = CvssCalculator.calculateScore(log4jVector);
  assert.equal(log4jScore, 10.0);
  assert.equal(CvssCalculator.getSeverityRating(log4jScore), 'CRITICAL');

  // 2. Spring4Shell: Scope Unchanged (S:U) -> 9.8 Critical
  const springVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
  const springScore = CvssCalculator.calculateScore(springVector);
  assert.equal(springScore, 9.8);
  assert.equal(CvssCalculator.getSeverityRating(springScore), 'CRITICAL');

  // 3. Spring MVC Path Traversal: S:U -> 8.6 High
  const pathVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L';
  const pathScore = CvssCalculator.calculateScore(pathVector);
  assert.equal(pathScore, 8.6);
  assert.equal(CvssCalculator.getSeverityRating(pathScore), 'HIGH');

  // 4. Open Redirect: Scope Changed (S:C), User Interaction Required (UI:R) -> 6.1 Medium
  const redirectVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N';
  const redirectScore = CvssCalculator.calculateScore(redirectVector);
  assert.equal(redirectScore, 6.1);
  assert.equal(CvssCalculator.getSeverityRating(redirectScore), 'MEDIUM');
});

test('lookupCve resolves metadata and computed scores', () => {
  const log4j = lookupCve('CVE-2021-44228');
  assert(log4j);
  assert.equal(log4j.score, 10.0);
  assert.equal(log4j.severity, 'CRITICAL');
  assert.equal(log4j.owasp, 'A05:2026');

  assert.equal(lookupCve('CVE-NONEXISTENT'), null);
});
