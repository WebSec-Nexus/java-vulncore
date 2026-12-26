// Role: Java 21 Virtual Threads & Structured Concurrency Race Hazard Analyzer
// Flow: Inspect Java AST & source -> Detect pinned carrier threads (synchronized + blocking IO), ThreadLocal leaks, Structured Concurrency cancellation flaws, and race hazards
// Boundary: Pure JavaScript ESM, zero external dependencies

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser, ASTNodeType } from '../core/java_ast_parser.mjs';

/**
 * Catalog of Virtual Threads & Concurrency Security Rules
 */
export const LOOM_SECURITY_RULES = {
  PINNED_CARRIER_THREAD: {
    ruleId: 'LOOM-SEC-001',
    name: 'Pinned Carrier Thread Blocking Hazard in Synchronized Scope',
    severity: 'HIGH',
    cwe: 'CWE-400',
    owasp: 'A05:2021-Security Misconfiguration',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    description: 'Blocking I/O, sleep, or lock wait executed inside a synchronized block or synchronized method. Under Java 21+ Project Loom, virtual threads cannot unmount from carrier OS threads while holding a monitor lock, causing carrier thread pinning and ForkJoinPool starvation.',
    remediation: 'Replace synchronized block/method with java.util.concurrent.locks.ReentrantLock (e.g. lock.lock() / try { ... } finally { lock.unlock(); }) which allows virtual threads to yield freely during blocking operations.'
  },
  THREAD_LOCAL_LEAK: {
    ruleId: 'LOOM-SEC-002',
    name: 'Unconfined ThreadLocal State & Context Leakage Under Virtual Threads',
    severity: 'HIGH',
    cwe: 'CWE-488',
    owasp: 'A04:2021-Insecure Design',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L',
    description: 'ThreadLocal or InheritableThreadLocal used in virtual thread context without deterministic cleanup or allocated per task. Proliferation of millions of virtual threads carrying thread-local state causes massive heap consumption, memory leaks, and cross-task context leakage.',
    remediation: 'Migrate to Java 21 ScopedValue (ScopedValue.where(KEY, value).run(...)) for lightweight, immutable context passing, or guarantee explicit threadLocal.remove() inside a finally block.'
  },
  STRUCTURED_CONCURRENCY_HAZARD: {
    ruleId: 'LOOM-SEC-003',
    name: 'Structured Concurrency Cancellation & Timeout Hazard',
    severity: 'MEDIUM',
    cwe: 'CWE-653',
    owasp: 'A04:2021-Insecure Design',
    cvssScore: 5.3,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
    description: 'StructuredTaskScope subtask catches InterruptedException without restoring interrupt flag, or scope.fork() called without scope.join(), or ShutdownOnFailure missing scope.throwIfFailed(). This breaks cooperative cancellation and leaves orphan tasks running.',
    remediation: 'Preserve thread interruption status with Thread.currentThread().interrupt() in catch blocks, ensure scope.join() is called, and invoke scope.throwIfFailed() when using ShutdownOnFailure.'
  },
  SHARED_MUTABLE_STATE_RACE: {
    ruleId: 'LOOM-SEC-004',
    name: 'Shared Mutable State & Race Hazard under Virtual Threads',
    severity: 'HIGH',
    cwe: 'CWE-362',
    owasp: 'A04:2021-Insecure Design',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L',
    description: 'Virtual thread task accesses or mutates non-thread-safe collections (HashMap, ArrayList, SimpleDateFormat) or bare counters without synchronization or atomic primitives under high concurrency.',
    remediation: 'Use thread-safe concurrent collections (ConcurrentHashMap, CopyOnWriteArrayList) or atomic variables (AtomicInteger, AtomicLong, LongAdder) for state shared across virtual threads.'
  }
};

/**
 * Blocking calls that pin carrier threads when executed inside a synchronized monitor
 */
const BLOCKING_CALL_PATTERNS = [
  // Sleep / wait
  { receiver: 'Thread', method: 'sleep' },
  { receiver: null, method: 'wait' },
  { receiver: 'LockSupport', method: 'park' },
  { receiver: 'LockSupport', method: 'parkNanos' },
  { receiver: 'LockSupport', method: 'parkUntil' },

  // Stream / IO
  { receiver: null, method: 'read' },
  { receiver: null, method: 'readLine' },
  { receiver: null, method: 'readAllBytes' },
  { receiver: null, method: 'write' },
  { receiver: null, method: 'flush' },

  // Network / Socket
  { receiver: 'Socket', method: 'connect' },
  { receiver: 'SocketChannel', method: 'open' },
  { receiver: 'HttpClient', method: 'send' },
  { receiver: 'HttpURLConnection', method: 'connect' },
  { receiver: null, method: 'openStream' },

  // Database / JDBC
  { receiver: null, method: 'executeQuery' },
  { receiver: null, method: 'executeUpdate' },
  { receiver: null, method: 'execute' },

  // Concurrency Queues / Latches / Futures
  { receiver: null, method: 'take' },
  { receiver: null, method: 'put' },
  { receiver: null, method: 'await' },
  { receiver: null, method: 'get' }
];

/**
 * Non-thread-safe types hazardous to share across virtual threads
 */
const UNSAFE_COLLECTION_TYPES = new Set([
  'HashMap',
  'ArrayList',
  'HashSet',
  'TreeMap',
  'TreeSet',
  'LinkedList',
  'SimpleDateFormat',
  'StringBuilder'
]);

/**
 * Java 21 Virtual Threads & Structured Concurrency Race Hazard Analyzer
 */
export class VirtualThreadAnalyzer {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Helper to format a finding object conforming to standard SAST schema
   */
  createFinding(rule, { file, line = 1, col = 1, message, snippet = '', context = {} }) {
    return {
      ruleId: rule.ruleId,
      ruleName: rule.name,
      severity: rule.severity,
      cwe: rule.cwe,
      owasp: rule.owasp,
      cvssScore: rule.cvssScore,
      cvssVector: rule.cvssVector,
      file,
      line,
      col,
      message,
      snippet,
      confidence: 'HIGH',
      remediation: rule.remediation,
      context
    };
  }

  /**
   * Analyzes parsed Java AST for Loom & concurrency hazards
   * @param {Object} ast - CompilationUnit AST node
   * @param {string} filename - Relative or absolute file path
   * @param {string} sourceCode - Raw source code for snippet extraction
   * @returns {Array<Object>} List of security findings
   */
  analyzeAst(ast, filename = '<anonymous>', sourceCode = '') {
    const findings = [];
    if (!ast) return findings;

    const lines = sourceCode ? sourceCode.split(/\r?\n/) : [];

    const getSnippet = (lineNum) => {
      if (lines.length > 0 && lineNum > 0 && lineNum <= lines.length) {
        return lines[lineNum - 1].trim();
      }
      return '';
    };

    // Helper to traverse AST nodes
    const walk = (node, parent = null, state = {}) => {
      if (!node || typeof node !== 'object') return;

      // 1. LOOM-SEC-001: Pinned Carrier Thread Detection
      // Check for synchronized method or synchronized statement
      let inSynchronizedScope = state.inSynchronizedScope || false;
      let syncNode = state.syncNode || null;

      if (node.type === ASTNodeType.METHOD_DECLARATION) {
        const isSyncMethod = Array.isArray(node.modifiers) && node.modifiers.includes('synchronized');
        if (isSyncMethod) {
          inSynchronizedScope = true;
          syncNode = node;
        }
      } else if (node.type === ASTNodeType.SYNCHRONIZED_STATEMENT) {
        inSynchronizedScope = true;
        syncNode = node;
      }

      // Check if inside synchronized scope and calling blocking method
      if (inSynchronizedScope && node.type === ASTNodeType.METHOD_INVOCATION) {
        const methodName = node.methodName || node.name || '';
        const receiverObj = node.object || node.receiver;
        const receiverName = receiverObj ? (receiverObj.name || receiverObj.value || '') : '';

        const isBlocking = BLOCKING_CALL_PATTERNS.some(b => {
          if (b.method !== methodName) return false;
          if (!b.receiver) return true;
          return receiverName === b.receiver || receiverName.endsWith(b.receiver);
        });

        if (isBlocking) {
          const findingLine = node.line || syncNode?.line || 1;
          findings.push(this.createFinding(LOOM_SECURITY_RULES.PINNED_CARRIER_THREAD, {
            file: filename,
            line: findingLine,
            col: node.col || 1,
            message: `Carrier thread pinning hazard: blocking call '${receiverName ? receiverName + '.' : ''}${methodName}()' invoked within synchronized scope. In Java 21 Loom, virtual threads cannot yield carrier threads holding object monitors.`,
            snippet: getSnippet(findingLine),
            context: {
              method: methodName,
              receiver: receiverName,
              syncLine: syncNode?.line || findingLine
            }
          }));
        }
      }

      // 2. LOOM-SEC-002: ThreadLocal Unconfined State Leakage
      // Check for ThreadLocal instantiation or set() in virtual thread / async context
      if (node.type === ASTNodeType.NEW_CLASS) {
        const typeName = node.className || '';
        if (typeName.includes('ThreadLocal') || typeName.includes('InheritableThreadLocal')) {
          // Check if file uses virtual threads or StructuredTaskScope
          const usesVirtualThreads = sourceCode.includes('ofVirtual') ||
                                    sourceCode.includes('newVirtualThreadPerTaskExecutor') ||
                                    sourceCode.includes('StructuredTaskScope');

          // If ThreadLocal is created inside a method or without clear scoped lifecycle
          if (usesVirtualThreads && state.currentMethod) {
            const findingLine = node.line || 1;
            findings.push(this.createFinding(LOOM_SECURITY_RULES.THREAD_LOCAL_LEAK, {
              file: filename,
              line: findingLine,
              col: node.col || 1,
              message: `Unconfined ThreadLocal allocation '${typeName}' inside virtual thread / concurrent execution path. Large numbers of virtual threads holding ThreadLocal state cause severe heap memory bloat and cross-request leakage.`,
              snippet: getSnippet(findingLine),
              context: {
                typeName,
                method: state.currentMethod.name
              }
            }));
          }
        }
      }

      // Also check for threadLocal.set(...) without finally { threadLocal.remove(); } in the same method
      if (node.type === ASTNodeType.METHOD_DECLARATION) {
        const methodCode = lines.length > 0 && node.line
          ? lines.slice(node.line - 1, node.line + 40).join('\n')
          : '';

        if (methodCode.includes('.set(') && (methodCode.includes('ThreadLocal') || sourceCode.includes('ThreadLocal'))) {
          const hasSet = /\.set\s*\(/.test(methodCode);
          const hasRemove = /\.remove\s*\(\s*\)/.test(methodCode);
          const hasFinally = /finally\s*\{/.test(methodCode);

          if (hasSet && (!hasRemove || !hasFinally)) {
            // Check if virtual threads are active
            const usesVirtualThreads = sourceCode.includes('ofVirtual') ||
                                      sourceCode.includes('newVirtualThreadPerTaskExecutor') ||
                                      sourceCode.includes('VirtualThread');
            if (usesVirtualThreads) {
              const findingLine = node.line || 1;
              findings.push(this.createFinding(LOOM_SECURITY_RULES.THREAD_LOCAL_LEAK, {
                file: filename,
                line: findingLine,
                col: node.col || 1,
                message: `ThreadLocal.set() invoked in method '${node.name}' without explicit .remove() in a finally block under virtual thread environment. Migrating to Java 21 ScopedValue is recommended.`,
                snippet: getSnippet(findingLine),
                context: {
                  method: node.name
                }
              }));
            }
          }
        }
      }

      // 3. LOOM-SEC-003: Structured Concurrency Hazards
      if (node.type === ASTNodeType.METHOD_DECLARATION) {
        const rawMethodCode = lines.length > 0 && node.line
          ? lines.slice(node.line - 1, node.line + 60).join('\n')
          : '';
        // Strip comments to avoid false matches on comments mentioning methods
        const methodCode = rawMethodCode.replace(/\/\/[^\r\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');

        if (methodCode.includes('StructuredTaskScope') || sourceCode.includes('StructuredTaskScope')) {
          // Check 1: scope.fork called but scope.join() missing
          const hasFork = /\.fork\s*\(/.test(methodCode);
          const hasJoin = /\.join\s*\(/.test(methodCode) || /\.joinUntil\s*\(/.test(methodCode);
          if (hasFork && !hasJoin) {
            findings.push(this.createFinding(LOOM_SECURITY_RULES.STRUCTURED_CONCURRENCY_HAZARD, {
              file: filename,
              line: node.line || 1,
              col: node.col || 1,
              message: `StructuredTaskScope.fork() invoked in '${node.name}' without calling scope.join() or scope.joinUntil(). Subtasks may run uncontained or leak resources upon early exit.`,
              snippet: getSnippet(node.line),
              context: { method: node.name, defect: 'missing_join' }
            }));
          }

          // Check 2: ShutdownOnFailure used, join() called, but throwIfFailed() omitted
          const isShutdownOnFailure = methodCode.includes('ShutdownOnFailure');
          const hasThrowIfFailed = /\.throwIfFailed\s*\(/.test(methodCode);
          if (isShutdownOnFailure && hasJoin && !hasThrowIfFailed) {
            findings.push(this.createFinding(LOOM_SECURITY_RULES.STRUCTURED_CONCURRENCY_HAZARD, {
              file: filename,
              line: node.line || 1,
              col: node.col || 1,
              message: `StructuredTaskScope.ShutdownOnFailure used in '${node.name}' with scope.join() but without scope.throwIfFailed(). Subtask failures will be silently swallowed.`,
              snippet: getSnippet(node.line),
              context: { method: node.name, defect: 'missing_throwIfFailed' }
            }));
          }

          // Check 3: InterruptedException caught without restoring interrupt flag
          if (methodCode.includes('catch (InterruptedException') || methodCode.includes('catch(InterruptedException')) {
            const hasInterruptRestore = /Thread\.currentThread\(\)\.interrupt\(\)/.test(methodCode) || /throw\s+new/.test(methodCode);
            if (!hasInterruptRestore) {
              findings.push(this.createFinding(LOOM_SECURITY_RULES.STRUCTURED_CONCURRENCY_HAZARD, {
                file: filename,
                line: node.line || 1,
                col: node.col || 1,
                message: `InterruptedException caught in StructuredTaskScope scope without re-asserting Thread.currentThread().interrupt(). Cooperative cancellation signals are suppressed.`,
                snippet: getSnippet(node.line),
                context: { method: node.name, defect: 'swallowed_interrupt' }
              }));
            }
          }
        }
      }

      // 4. LOOM-SEC-004: Shared Mutable State & Race Hazards
      // Check for Thread.ofVirtual().start(...) or executor.submit(...) executing lambdas modifying unsafe collections
      if (node.type === ASTNodeType.METHOD_INVOCATION) {
        const isVirtualSpawn = (node.name === 'start' && sourceCode.includes('ofVirtual')) ||
                              (node.name === 'submit' && sourceCode.includes('newVirtualThreadPerTaskExecutor'));

        if (isVirtualSpawn) {
          // Check if arguments contain lambda or runnable accessing non-concurrent collections
          const scanForUnsafeState = (subNode) => {
            if (!subNode || typeof subNode !== 'object') return;

            // Check new unsafe collection inside virtual thread task
            if (subNode.type === ASTNodeType.NEW_CLASS) {
              const type = subNode.className || '';
              if (UNSAFE_COLLECTION_TYPES.has(type)) {
                // If it's declared and shared, or used directly
                findings.push(this.createFinding(LOOM_SECURITY_RULES.SHARED_MUTABLE_STATE_RACE, {
                  file: filename,
                  line: subNode.line || node.line || 1,
                  col: subNode.col || 1,
                  message: `Non-thread-safe collection '${type}' instantiated/accessed within virtual thread task. Concurrent mutations under Project Loom lead to silent data corruption or race hazards.`,
                  snippet: getSnippet(subNode.line || node.line),
                  context: { typeName: type }
                }));
              }
            }

            // Check raw increment (count++)
            if (subNode.type === ASTNodeType.UNARY_EXPRESSION && (subNode.operator === '++' || subNode.operator === '--')) {
              findings.push(this.createFinding(LOOM_SECURITY_RULES.SHARED_MUTABLE_STATE_RACE, {
                file: filename,
                line: subNode.line || node.line || 1,
                col: subNode.col || 1,
                message: `Unsynchronized counter mutation ('${subNode.operator}') inside virtual thread task. Use AtomicInteger/AtomicLong or LongAdder to prevent data races.`,
                snippet: getSnippet(subNode.line || node.line),
                context: { operator: subNode.operator }
              }));
            }

            for (const key of Object.keys(subNode)) {
              if (key === 'parent') continue;
              const child = subNode[key];
              if (Array.isArray(child)) {
                for (const c of child) scanForUnsafeState(c);
              } else if (child && typeof child === 'object') {
                scanForUnsafeState(child);
              }
            }
          };

          if (node.arguments) {
            for (const arg of node.arguments) {
              scanForUnsafeState(arg);
            }
          }
        }
      }

      // Propagate state down the AST tree
      const nextState = {
        ...state,
        inSynchronizedScope,
        syncNode,
        currentMethod: node.type === ASTNodeType.METHOD_DECLARATION ? node : state.currentMethod
      };

      for (const key of Object.keys(node)) {
        if (key === 'parent') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) {
            walk(item, node, nextState);
          }
        } else if (child && typeof child === 'object') {
          walk(child, node, nextState);
        }
      }
    };

    walk(ast, null, {});

    // Regex fallback for edge cases or non-AST parsed code constructs
    findings.push(...this.auditRegexFallback(sourceCode, filename, lines, findings));

    return this.deduplicateFindings(findings);
  }

  /**
   * Fast regex pattern auditor for virtual thread constructs
   */
  auditRegexFallback(sourceCode, filename, lines, existingFindings = []) {
    const findings = [];
    if (!sourceCode) return findings;

    const existingLines = new Set(existingFindings.map(f => `${f.ruleId}:${f.line}`));

    // Check synchronized block with Thread.sleep
    const syncBlockRegex = /synchronized\s*\([^)]+\)\s*\{([^}]+)\}/g;
    let match;
    while ((match = syncBlockRegex.exec(sourceCode)) !== null) {
      const blockBody = match[1];
      if (/Thread\.sleep\s*\(/.test(blockBody) || /\.read\s*\(/.test(blockBody) || /LockSupport\.park/.test(blockBody)) {
        const offset = match.index;
        const lineNum = sourceCode.slice(0, offset).split(/\r?\n/).length;
        const key = `${LOOM_SECURITY_RULES.PINNED_CARRIER_THREAD.ruleId}:${lineNum}`;
        if (!existingLines.has(key)) {
          existingLines.add(key);
          findings.push(this.createFinding(LOOM_SECURITY_RULES.PINNED_CARRIER_THREAD, {
            file: filename,
            line: lineNum,
            col: 1,
            message: `Carrier thread pinning hazard: blocking call inside synchronized block. In Java 21 Loom, virtual threads cannot yield carrier threads while holding monitors.`,
            snippet: lines[lineNum - 1]?.trim() || '',
            context: { block: match[0].slice(0, 80) }
          }));
        }
      }
    }

    // Check ofVirtual().start(() -> { count++; })
    const raceRegex = /Thread\.ofVirtual\(\)\s*\.start\s*\(\s*\(\)\s*->\s*\{([^}]+)\}\s*\)/g;
    while ((match = raceRegex.exec(sourceCode)) !== null) {
      const body = match[1];
      if (/\+\+|\-\-/.test(body) && !/Atomic|synchronized|Lock/.test(body)) {
        const lineNum = sourceCode.slice(0, match.index).split(/\r?\n/).length;
        const key = `${LOOM_SECURITY_RULES.SHARED_MUTABLE_STATE_RACE.ruleId}:${lineNum}`;
        if (!existingLines.has(key)) {
          existingLines.add(key);
          findings.push(this.createFinding(LOOM_SECURITY_RULES.SHARED_MUTABLE_STATE_RACE, {
            file: filename,
            line: lineNum,
            col: 1,
            message: `Unsynchronized counter/state modification in Thread.ofVirtual task. Concurrent mutations without atomic primitives cause race hazards.`,
            snippet: lines[lineNum - 1]?.trim() || '',
            context: { body: body.trim() }
          }));
        }
      }
    }

    return findings;
  }

  /**
   * Audits raw source code by parsing AST and running analyzer
   */
  auditSource(sourceCode, filename = '<anonymous>') {
    try {
      const ast = JavaParser.parse(sourceCode, filename);
      return this.analyzeAst(ast, filename, sourceCode);
    } catch {
      // In case of syntax error in incomplete snippet, run regex fallback
      const lines = sourceCode.split(/\r?\n/);
      return this.auditRegexFallback(sourceCode, filename, lines, []);
    }
  }

  /**
   * Audits a file on disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const code = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(code, filePath);
  }

  /**
   * Audits an entire project directory recursively for Java files
   */
  auditProject(projectDir) {
    const findings = [];
    const walkDir = (dir) => {
      if (!fs.existsSync(dir)) return;
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!['node_modules', '.git', 'target', 'build', 'dist', '.idea'].includes(entry.name)) {
            walkDir(fullPath);
          }
        } else if (entry.isFile() && entry.name.endsWith('.java')) {
          findings.push(...this.auditFile(fullPath));
        }
      }
    };
    walkDir(projectDir);
    return this.deduplicateFindings(findings);
  }

  /**
   * Deduplicates findings by ruleId, file, and line
   */
  deduplicateFindings(findings) {
    const seen = new Set();
    return findings.filter(f => {
      const key = `${f.ruleId}:${f.file}:${f.line}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }
}
