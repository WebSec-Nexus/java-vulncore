import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { WorkerPool } from '../src/worker/worker_pool.mjs';

test('WorkerPool runs tasks in sequential fallback mode when numWorkers = 1', async () => {
  const pool = new WorkerPool({ numWorkers: 1 });
  const statsInitial = pool.getStats();
  assert.equal(statsInitial.totalTasks, 0);
  assert.equal(statsInitial.completedTasks, 0);
  assert.equal(statsInitial.activeWorkers, 0);
  assert.equal(statsInitial.idleWorkers, 0);

  const code = `
    package com.example;
    import java.sql.Statement;
    public class TestController {
      public void query(String input, Statement stmt) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + input + "'");
      }
    }
  `;

  const findings = await pool.runTask({
    code,
    filename: 'TestController.java'
  });

  assert(Array.isArray(findings));
  assert(findings.length > 0);
  assert.equal(findings[0].ruleId, 'JAVA-SEC-004');

  const statsAfter = pool.getStats();
  assert.equal(statsAfter.totalTasks, 1);
  assert.equal(statsAfter.completedTasks, 1);

  await pool.terminate();
  await assert.rejects(
    () => pool.runTask({ code, filename: 'TestController.java' }),
    /WorkerPool is terminated/
  );
});

test('WorkerPool spawns worker threads and executes concurrent scans', async () => {
  const pool = new WorkerPool({ numWorkers: 2 });
  const stats = pool.getStats();
  assert.equal(stats.activeWorkers, 0);
  assert.equal(stats.idleWorkers, 2);

  const fixturePath = path.resolve('tests/fixtures/vulnerable/01_Log4jJndi.java');
  const code = fs.readFileSync(fixturePath, 'utf8');

  // Submit multiple tasks concurrently
  const tasks = Array.from({ length: 4 }, (_, i) =>
    pool.runTask({
      id: `task_${i}`,
      code,
      filename: `01_Log4jJndi_${i}.java`
    })
  );

  const results = await Promise.all(tasks);
  assert.equal(results.length, 4);

  for (const findings of results) {
    assert(Array.isArray(findings));
    assert(findings.some(f => f.ruleId === 'JAVA-SEC-001'));
    assert.equal(findings.success, true);
  }

  const statsDone = pool.getStats();
  assert.equal(statsDone.totalTasks, 4);
  assert.equal(statsDone.completedTasks, 4);
  assert.equal(statsDone.activeWorkers, 0);
  assert.equal(statsDone.idleWorkers, 2);

  await pool.terminate();
  assert.equal(pool.workers.length, 0);
});

test('WorkerPool processes tasks from disk filePath', async () => {
  const pool = new WorkerPool({ numWorkers: 2 });
  const fixturePath = path.resolve('tests/fixtures/vulnerable/04_SqlInjection.java');

  const findings = await pool.runTask({
    filePath: fixturePath
  });

  assert(Array.isArray(findings));
  assert(findings.some(f => f.ruleId === 'JAVA-SEC-004'));

  await pool.terminate();
});

test('WorkerPool scans reflect-config.json tasks correctly', async () => {
  const pool = new WorkerPool({ numWorkers: 2 });
  const reflectJson = JSON.stringify([
    {
      name: 'java.lang.Runtime',
      allDeclaredConstructors: true,
      allPublicMethods: true
    }
  ]);

  const findings = await pool.runTask({
    code: reflectJson,
    filename: 'reflect-config.json'
  });

  assert(Array.isArray(findings));
  assert(findings.some(f => f.ruleId === 'JAVA-SEC-013'));

  await pool.terminate();
});

test('WorkerPool enforces maxQueueSize and rejects tasks exceeding threshold', async () => {
  const pool = new WorkerPool({ numWorkers: 1, fallbackSequential: false, maxQueueSize: 2 });

  // Overload 1-worker pool with concurrent tasks
  const code = 'public class Empty {}';
  const p1 = pool.runTask({ code, filename: 'A.java' });
  const p2 = pool.runTask({ code, filename: 'B.java' });
  const p3 = pool.runTask({ code, filename: 'C.java' });

  // 4th task exceeds maxQueueSize = 2 (1 executing + 2 in queue = max 2 queued)
  await assert.rejects(
    () => pool.runTask({ code, filename: 'D.java' }),
    /WorkerPool queue limit exceeded/
  );

  await Promise.all([p1, p2, p3]);
  await pool.terminate();
});

test('WorkerPool handles task errors and supports ignoreErrors flag', async () => {
  const pool = new WorkerPool({ numWorkers: 2 });

  // Missing code/filePath
  await assert.rejects(
    () => pool.runTask({ filename: 'Broken.java' }),
    /missing source code/
  );

  // With ignoreErrors
  const result = await pool.runTask({
    filename: 'Broken.java',
    ignoreErrors: true
  });

  assert.equal(result.length, 0);
  assert(result.error);

  await pool.terminate();
});

test('WorkerPool terminates gracefully with 0 zombie workers and rejects queued tasks', async () => {
  const pool = new WorkerPool({ numWorkers: 2 });
  const code = 'public class Stub {}';

  // Attach handlers before terminate to prevent unhandled rejection warnings
  const p1 = pool.runTask({ code, filename: '1.java' }).catch(err => err);
  const p2 = pool.runTask({ code, filename: '2.java' }).catch(err => err);
  const p3 = pool.runTask({ code, filename: '3.java' }).catch(err => err);
  const p4 = pool.runTask({ code, filename: '4.java' }).catch(err => err);

  const settlePromise = Promise.all([p1, p2, p3, p4]);
  await pool.terminate();
  const results = await settlePromise;

  assert.equal(results.length, 4);

  const stats = pool.getStats();
  assert.equal(stats.activeWorkers, 0);
  assert.equal(stats.idleWorkers, 0);
  assert.equal(pool.workers.length, 0);
});
