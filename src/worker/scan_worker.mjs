// Role: Java & Kotlin SAST Scan Worker Thread
// Flow: Listen for file scan tasks via parentPort -> Parse Java/Kotlin AST -> Execute RuleManager & Android rules -> Post findings back to parent
// Boundary: Pure JavaScript ESM, zero external dependencies

import { parentPort } from 'node:worker_threads';
import fs from 'node:fs';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';
import { RuleManager } from '../rules/rule_manager.mjs';
import { GraalvmReflectionScanner } from '../core/graalvm_reflection.mjs';
import { AndroidSecurityRules } from '../android/android_rules.mjs';

// Lazy-initialized reusable scanner instances per thread to avoid instantiation overhead
let cachedRuleManager = null;
let cachedReflectionScanner = null;

export function getRuleManager() {
  if (!cachedRuleManager) {
    cachedRuleManager = new RuleManager();
  }
  return cachedRuleManager;
}

export function getReflectionScanner() {
  if (!cachedReflectionScanner) {
    cachedReflectionScanner = new GraalvmReflectionScanner();
  }
  return cachedReflectionScanner;
}

/**
 * Executes a single SAST scan task synchronously.
 * Shared between worker thread execution and sequential fallback mode.
 *
 * @param {object} task - Task payload { id, code, filePath, filename, context, type }
 * @param {object} [scanners] - Optional custom scanner instances
 * @returns {object} Scan result { id, success, file, findings }
 */
export function executeScanTask(task, scanners = {}) {
  const { id, context } = task;
  const filename = task.filename || task.filePath || task.file || 'Source.java';
  let code = task.code ?? task.source ?? task.content;

  if (code === undefined && task.filePath) {
    code = fs.readFileSync(task.filePath, 'utf8');
  }

  if (typeof code !== 'string') {
    throw new Error(`Worker task ${id}: missing source code or readable filePath`);
  }

  const rm = scanners.ruleManager || getRuleManager();
  const rs = scanners.reflectionScanner || getReflectionScanner();

  let findings = [];
  const lower = filename.toLowerCase();

  if (lower.endsWith('reflect-config.json')) {
    findings = rs.scanReflectConfigJson(code, filename);
  } else {
    const isKotlin = lower.endsWith('.kt') || lower.endsWith('.kts');
    const ast = isKotlin ? KotlinParser.parse(code, filename) : JavaParser.parse(code, filename);
    findings = rm.runAll(ast, context || {});
    findings.push(...AndroidSecurityRules.checkAll(ast));
  }

  return {
    id,
    success: true,
    file: filename,
    findings: findings || []
  };
}

// Active worker thread execution loop
if (parentPort) {
  parentPort.on('message', async (task) => {
    try {
      if (!task || typeof task !== 'object') {
        throw new Error('Invalid task message received by scan worker');
      }

      if (task.type === 'ping') {
        parentPort.postMessage({ id: task.id, success: true, pong: true });
        return;
      }

      const result = executeScanTask(task);
      parentPort.postMessage(result);
    } catch (err) {
      parentPort.postMessage({
        id: task?.id,
        success: false,
        error: err.message,
        stack: err.stack,
        findings: []
      });
    }
  });
}
