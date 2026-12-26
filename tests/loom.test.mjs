import { test } from 'node:test';
import assert from 'node:assert';
import { VirtualThreadAnalyzer, LOOM_SECURITY_RULES } from '../src/loom/virtual_thread_analyzer.mjs';

test('VirtualThreadAnalyzer detects pinned carrier threads in synchronized block (LOOM-SEC-001)', () => {
  const code = `
package com.example.service;

public class PinnedThreadExample {
    private final Object lock = new Object();

    public void processData() {
        synchronized (lock) {
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/PinnedThreadExample.java');

  assert.ok(findings.length > 0, 'Should detect pinned carrier thread');
  const pinnedFinding = findings.find(f => f.ruleId === 'LOOM-SEC-001');
  assert.ok(pinnedFinding, 'Should have LOOM-SEC-001 finding');
  assert.strictEqual(pinnedFinding.severity, 'HIGH');
  assert.strictEqual(pinnedFinding.cwe, 'CWE-400');
  assert.ok(pinnedFinding.message.includes('Carrier thread pinning hazard'));
});

test('VirtualThreadAnalyzer detects pinned carrier threads in synchronized method (LOOM-SEC-001)', () => {
  const code = `
package com.example.service;

import java.io.InputStream;
import java.io.IOException;

public class PinnedMethodExample {
    public synchronized void readFromStream(InputStream is) throws IOException {
        byte[] buffer = new byte[1024];
        is.read(buffer);
    }
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/PinnedMethodExample.java');

  const pinned = findings.find(f => f.ruleId === 'LOOM-SEC-001');
  assert.ok(pinned, 'Should detect pinned thread in synchronized method');
  assert.strictEqual(pinned.file, 'src/PinnedMethodExample.java');
});

test('VirtualThreadAnalyzer does not flag safe concurrency using ReentrantLock', () => {
  const code = `
package com.example.service;

import java.util.concurrent.locks.ReentrantLock;

public class SafeLockExample {
    private final ReentrantLock lock = new ReentrantLock();

    public void safeProcess() {
        lock.lock();
        try {
            Thread.sleep(500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            lock.unlock();
        }
    }
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/SafeLockExample.java');

  const pinned = findings.filter(f => f.ruleId === 'LOOM-SEC-001');
  assert.strictEqual(pinned.length, 0, 'ReentrantLock should not be flagged as pinned carrier thread');
});

test('VirtualThreadAnalyzer detects unconfined ThreadLocal leakage in virtual thread context (LOOM-SEC-002)', () => {
  const code = `
package com.example.context;

import java.util.concurrent.Executors;

public class ThreadLocalLeakExample {
    private static final ThreadLocal<String> USER_CONTEXT = new ThreadLocal<>();

    public void handleRequest(String user) {
        var executor = Executors.newVirtualThreadPerTaskExecutor();
        executor.submit(() -> {
            USER_CONTEXT.set(user);
            doWork();
        });
    }

    private void doWork() {}
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/ThreadLocalLeakExample.java');

  const tlFinding = findings.find(f => f.ruleId === 'LOOM-SEC-002');
  assert.ok(tlFinding, 'Should detect unconfined ThreadLocal leakage in virtual thread context');
  assert.strictEqual(tlFinding.cwe, 'CWE-488');
});

test('VirtualThreadAnalyzer approves safe ScopedValue context passing in Java 21', () => {
  const code = `
package com.example.context;

public class SafeScopedValueExample {
    public static final ScopedValue<String> USER = ScopedValue.newInstance();

    public void handleRequest(String user) {
        ScopedValue.where(USER, user).run(() -> {
            doWork();
        });
    }

    private void doWork() {}
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/SafeScopedValueExample.java');

  assert.strictEqual(findings.length, 0, 'ScopedValue should not produce ThreadLocal findings');
});

test('VirtualThreadAnalyzer detects Structured Concurrency swallowed interrupt (LOOM-SEC-003)', () => {
  const code = `
package com.example.structured;

import java.util.concurrent.StructuredTaskScope;

public class UnstructuredHazard {
    public void runSubtasks() {
        try (var scope = new StructuredTaskScope.ShutdownOnFailure()) {
            var subtask1 = scope.fork(() -> "result1");
            var subtask2 = scope.fork(() -> "result2");
            scope.join();
            scope.throwIfFailed();
        } catch (InterruptedException e) {
            // Swallowing interrupt without restoring flag!
            System.err.println("Task was interrupted");
        }
    }
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/UnstructuredHazard.java');

  const scFinding = findings.find(f => f.ruleId === 'LOOM-SEC-003');
  assert.ok(scFinding, 'Should detect swallowed InterruptedException in StructuredTaskScope');
  assert.strictEqual(scFinding.severity, 'MEDIUM');
  assert.ok(scFinding.message.includes('InterruptedException'));
});

test('VirtualThreadAnalyzer detects StructuredTaskScope fork without join (LOOM-SEC-003)', () => {
  const code = `
package com.example.structured;

import java.util.concurrent.StructuredTaskScope;

public class MissingJoinHazard {
    public void runOrphanSubtask() {
        var scope = new StructuredTaskScope<String>();
        scope.fork(() -> "orphan");
        // missing scope.join()!
    }
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/MissingJoinHazard.java');

  const scFinding = findings.find(f => f.ruleId === 'LOOM-SEC-003');
  assert.ok(scFinding, 'Should detect missing scope.join() on forked scope');
  assert.strictEqual(scFinding.context.defect, 'missing_join');
});

test('VirtualThreadAnalyzer detects shared mutable collection race in virtual thread (LOOM-SEC-004)', () => {
  const code = `
package com.example.concurrency;

import java.util.HashMap;

public class RaceHazardExample {
    private int counter = 0;

    public void executeConcurrent() {
        Thread.ofVirtual().start(() -> {
            var map = new HashMap<String, String>();
            map.put("key", "val");
            counter++;
        });
    }
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/RaceHazardExample.java');

  const raceFindings = findings.filter(f => f.ruleId === 'LOOM-SEC-004');
  assert.ok(raceFindings.length > 0, 'Should detect shared mutable state / race hazard');
  assert.strictEqual(raceFindings[0].cwe, 'CWE-362');
});

test('VirtualThreadAnalyzer approves thread-safe AtomicInteger and ConcurrentHashMap', () => {
  const code = `
package com.example.concurrency;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class SafeConcurrentExample {
    private final AtomicInteger counter = new AtomicInteger(0);
    private final ConcurrentHashMap<String, String> cache = new ConcurrentHashMap<>();

    public void executeSafe() {
        Thread.ofVirtual().start(() -> {
            cache.put("k", "v");
            counter.incrementAndGet();
        });
    }
}
`;
  const analyzer = new VirtualThreadAnalyzer();
  const findings = analyzer.auditSource(code, 'src/SafeConcurrentExample.java');

  const raceFindings = findings.filter(f => f.ruleId === 'LOOM-SEC-004');
  assert.strictEqual(raceFindings.length, 0, 'AtomicInteger and ConcurrentHashMap should not produce race findings');
});
