// Role: High-Performance Multi-Threaded Worker Pool Scanning Engine
// Flow: Task queueing -> Worker thread dispatch -> SAST execution -> Promise resolution / lifecycle management
// Boundary: Pure JavaScript ESM, zero external dependencies, native node:worker_threads

import { Worker } from 'node:worker_threads';
import os from 'node:os';
import { executeScanTask } from './scan_worker.mjs';

export class WorkerPool {
  /**
   * @param {object} [options]
   * @param {number} [options.numWorkers] - Number of worker threads (defaults to CPU cores, min 1)
   * @param {number} [options.maxQueueSize] - Maximum pending queue size before rejecting tasks (defaults to Infinity)
   * @param {string|URL} [options.workerScript] - Path/URL to worker script (defaults to ./scan_worker.mjs)
   * @param {boolean} [options.fallbackSequential] - Force single-threaded sequential execution
   * @param {boolean} [options.sequential] - Alias for fallbackSequential
   */
  constructor(options = {}) {
    const defaultWorkers = Math.max(1, os.cpus()?.length || 4);
    this.numWorkers = options.numWorkers !== undefined ? Number(options.numWorkers) : defaultWorkers;
    this.maxQueueSize = options.maxQueueSize !== undefined ? Number(options.maxQueueSize) : Infinity;
    this.workerScript = options.workerScript || new URL('./scan_worker.mjs', import.meta.url);

    if (options.fallbackSequential === false || options.sequential === false) {
      this.isSequential = false;
    } else if (options.fallbackSequential === true || options.sequential === true) {
      this.isSequential = true;
    } else {
      this.isSequential = this.numWorkers <= 1;
    }

    this.workers = [];
    this.queue = [];
    this.pendingTasks = new Map(); // id -> { task, resolve, reject, workerEntry }
    this.totalTasks = 0;
    this.completedTasks = 0;
    this.taskSequence = 0;
    this.isTerminated = false;

    if (!this.isSequential) {
      this._initWorkers();
    }
  }

  _initWorkers() {
    for (let i = 0; i < this.numWorkers; i++) {
      this._spawnWorker(i);
    }
  }

  _spawnWorker(index) {
    const worker = new Worker(this.workerScript);
    const workerEntry = {
      id: index,
      worker,
      busy: false,
      currentTaskId: null
    };

    worker.on('message', (msg) => {
      this._handleWorkerMessage(workerEntry, msg);
    });

    worker.on('error', (err) => {
      this._handleWorkerError(workerEntry, err);
    });

    worker.on('exit', (code) => {
      this._handleWorkerExit(workerEntry, code);
    });

    this.workers.push(workerEntry);
  }

  _replaceWorker(deadWorkerEntry) {
    const idx = this.workers.indexOf(deadWorkerEntry);
    if (idx !== -1) {
      this.workers.splice(idx, 1);
    }
    if (!this.isTerminated) {
      this._spawnWorker(deadWorkerEntry.id);
    }
  }

  _handleWorkerMessage(workerEntry, msg) {
    const taskId = msg?.id || workerEntry.currentTaskId;
    const pending = this.pendingTasks.get(taskId);

    workerEntry.busy = false;
    workerEntry.currentTaskId = null;
    this.pendingTasks.delete(taskId);
    this.completedTasks++;

    if (pending) {
      if (msg.success) {
        pending.resolve(this._formatResult(msg));
      } else {
        if (pending.task?.ignoreErrors) {
          const res = this._formatResult({ ...msg, findings: [] });
          res.error = msg.error;
          pending.resolve(res);
        } else {
          const err = new Error(msg.error || 'Worker task failed');
          if (msg.stack) err.stack = msg.stack;
          pending.reject(err);
        }
      }
    }

    // Process next queued task if pool is alive
    this._drainQueue();
  }

  _handleWorkerError(workerEntry, err) {
    const taskId = workerEntry.currentTaskId;
    if (taskId) {
      const pending = this.pendingTasks.get(taskId);
      if (pending) {
        this.pendingTasks.delete(taskId);
        this.completedTasks++;
        pending.reject(err);
      }
    }
    workerEntry.busy = false;
    workerEntry.currentTaskId = null;

    if (!this.isTerminated) {
      this._replaceWorker(workerEntry);
    }
  }

  _handleWorkerExit(workerEntry, code) {
    if (code !== 0 && !this.isTerminated) {
      const taskId = workerEntry.currentTaskId;
      if (taskId) {
        const pending = this.pendingTasks.get(taskId);
        if (pending) {
          this.pendingTasks.delete(taskId);
          this.completedTasks++;
          pending.reject(new Error(`Worker thread ${workerEntry.id} exited unexpectedly with code ${code}`));
        }
      }
      this._replaceWorker(workerEntry);
    }
  }

  _drainQueue() {
    if (this.isTerminated || this.queue.length === 0) return;

    const idleWorker = this.workers.find(w => !w.busy);
    if (!idleWorker) return;

    const next = this.queue.shift();
    if (next) {
      this._dispatch(idleWorker, next.task, next.resolve, next.reject);
    }
  }

  _dispatch(workerEntry, task, resolve, reject) {
    workerEntry.busy = true;
    workerEntry.currentTaskId = task.id;
    this.pendingTasks.set(task.id, { task, resolve, reject, workerEntry });
    workerEntry.worker.postMessage(task);
  }

  _formatResult(msg) {
    const findings = Array.isArray(msg.findings) ? [...msg.findings] : [];
    findings.id = msg.id;
    findings.success = Boolean(msg.success);
    findings.file = msg.file;
    findings.findings = findings;
    return findings;
  }

  /**
   * Submits a scanning task to the worker pool.
   *
   * @param {object} taskData - Payload { id, code, filePath, filename, context, ignoreErrors }
   * @returns {Promise<Array>} Resolves with findings array (also having .findings, .id, .success properties)
   */
  runTask(taskData) {
    if (this.isTerminated) {
      return Promise.reject(new Error('WorkerPool is terminated'));
    }

    if (!taskData || typeof taskData !== 'object') {
      return Promise.reject(new Error('Invalid task data: expected object'));
    }

    const taskId = taskData.id || `task_${++this.taskSequence}_${Date.now()}`;
    const task = { ...taskData, id: taskId };

    // Sequential fallback mode execution
    if (this.isSequential) {
      this.totalTasks++;
      try {
        const result = executeScanTask(task);
        this.completedTasks++;
        return Promise.resolve(this._formatResult(result));
      } catch (err) {
        this.completedTasks++;
        if (task.ignoreErrors) {
          const res = this._formatResult({ id: taskId, success: false, file: task.filename, findings: [] });
          res.error = err.message;
          return Promise.resolve(res);
        }
        return Promise.reject(err);
      }
    }

    // Multi-threaded mode execution
    if (this.queue.length >= this.maxQueueSize) {
      return Promise.reject(new Error(`WorkerPool queue limit exceeded (max: ${this.maxQueueSize})`));
    }

    this.totalTasks++;

    return new Promise((resolve, reject) => {
      const idleWorker = this.workers.find(w => !w.busy);
      if (idleWorker) {
        this._dispatch(idleWorker, task, resolve, reject);
      } else {
        this.queue.push({ task, resolve, reject });
      }
    });
  }

  /**
   * Retrieves operational statistics of the worker pool.
   *
   * @returns {{ totalTasks: number, completedTasks: number, activeWorkers: number, idleWorkers: number, queueSize: number }}
   */
  getStats() {
    const activeWorkers = this.isSequential ? 0 : this.workers.filter(w => w.busy).length;
    const idleWorkers = this.isSequential ? 0 : this.workers.filter(w => !w.busy).length;

    return {
      totalTasks: this.totalTasks,
      completedTasks: this.completedTasks,
      activeWorkers,
      idleWorkers,
      queueSize: this.queue.length
    };
  }

  /**
   * Gracefully terminates all worker threads and clears pending tasks.
   * Guarantees 0 memory leaks and 0 zombie processes.
   *
   * @returns {Promise<void>}
   */
  async terminate() {
    if (this.isTerminated) return;
    this.isTerminated = true;

    // Reject all queued tasks
    while (this.queue.length > 0) {
      const item = this.queue.shift();
      item.reject(new Error('WorkerPool terminated'));
    }

    // Reject all in-flight worker tasks
    for (const [, pending] of this.pendingTasks.entries()) {
      pending.reject(new Error('WorkerPool terminated'));
    }
    this.pendingTasks.clear();

    // Gracefully terminate all active worker threads
    if (!this.isSequential && this.workers.length > 0) {
      const terminations = this.workers.map(w => {
        w.busy = false;
        w.currentTaskId = null;
        return w.worker.terminate().catch(() => {});
      });
      await Promise.all(terminations);
      this.workers = [];
    }
  }
}
