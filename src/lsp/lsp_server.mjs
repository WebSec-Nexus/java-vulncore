// Role: Language Server Protocol (LSP v3.17) Daemon for Java Security Diagnostics & Quick-Fixes
// Flow: Stdio JSON-RPC 2.0 framing -> document sync -> pure AST SAST diagnostics -> CodeAction quick-fixes via PatchGenerator
// Boundary: Pure JavaScript ESM, zero external dependencies

import { JavaParser } from '../core/java_ast_parser.mjs';
import { RuleManager } from '../rules/rule_manager.mjs';
import { PatchGenerator } from '../remediation/patch_generator.mjs';

export class LspServer {
  /**
   * @param {Object} options
   * @param {NodeJS.ReadableStream} [options.inStream=process.stdin]
   * @param {NodeJS.WritableStream} [options.outStream=process.stdout]
   * @param {Function} [options.onExit] Optional exit callback for testing
   */
  constructor(options = {}) {
    this.inStream = options.inStream || process.stdin;
    this.outStream = options.outStream || process.stdout;
    this.onExit = options.onExit || null;

    this.ruleManager = new RuleManager();
    this.documents = new Map(); // uri -> { text, version, findings }
    this.buffer = Buffer.alloc(0);
    this.isShutdown = false;
    this.isListening = false;
  }

  /**
   * Start listening on input stream.
   */
  start() {
    if (this.isListening) return;
    this.isListening = true;

    this.inStream.on('data', (chunk) => {
      this.handleData(chunk);
    });

    this.inStream.on('end', () => {
      if (!this.isShutdown) {
        this.stop();
      }
    });
  }

  /**
   * Stop server and clean up streams.
   */
  stop() {
    this.isListening = false;
    this.documents.clear();
    if (typeof this.onExit === 'function') {
      this.onExit(this.isShutdown ? 0 : 1);
    }
  }

  /**
   * Process raw byte chunks from the LSP client stream.
   * @param {Buffer} chunk
   */
  handleData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);

    while (true) {
      // Look for the end of header \r\n\r\n
      const headerEndIdx = this.buffer.indexOf('\r\n\r\n');
      if (headerEndIdx === -1) {
        break; // Wait for more data
      }

      const headerText = this.buffer.subarray(0, headerEndIdx).toString('utf8');
      const lengthMatch = headerText.match(/Content-Length:\s*(\d+)/i);
      if (!lengthMatch) {
        // Corrupted header, skip past \r\n\r\n
        this.buffer = this.buffer.subarray(headerEndIdx + 4);
        continue;
      }

      const contentLength = parseInt(lengthMatch[1], 10);
      const messageStartIdx = headerEndIdx + 4;
      const totalMessageLength = messageStartIdx + contentLength;

      if (this.buffer.length < totalMessageLength) {
        break; // Wait for full message payload
      }

      const payloadBuf = this.buffer.subarray(messageStartIdx, totalMessageLength);
      this.buffer = this.buffer.subarray(totalMessageLength);

      try {
        const payloadText = payloadBuf.toString('utf8');
        const message = JSON.parse(payloadText);
        this.handleMessage(message);
      } catch (err) {
        this.sendError(null, -32700, `Parse error: ${err.message}`);
      }
    }
  }

  /**
   * Dispatch parsed JSON-RPC 2.0 message.
   * @param {Object} msg
   */
  handleMessage(msg) {
    if (Array.isArray(msg)) {
      for (const single of msg) {
        this.handleSingleMessage(single);
      }
    } else {
      this.handleSingleMessage(msg);
    }
  }

  /**
   * Handle single request or notification.
   * @param {Object} req
   */
  handleSingleMessage(req) {
    const isRequest = req.id !== undefined && req.id !== null;

    switch (req.method) {
      case 'initialize':
        this.handleInitialize(req);
        break;

      case 'initialized':
        // Client acknowledgment notification
        break;

      case 'textDocument/didOpen':
        this.handleDidOpen(req.params);
        break;

      case 'textDocument/didChange':
        this.handleDidChange(req.params);
        break;

      case 'textDocument/didSave':
        this.handleDidSave(req.params);
        break;

      case 'textDocument/didClose':
        this.handleDidClose(req.params);
        break;

      case 'textDocument/codeAction':
        this.handleCodeAction(req);
        break;

      case 'shutdown':
        this.isShutdown = true;
        this.sendResponse(req.id, null);
        break;

      case 'exit':
        this.stop();
        if (!this.onExit && typeof process.exit === 'function') {
          process.exit(this.isShutdown ? 0 : 1);
        }
        break;

      default:
        if (isRequest) {
          this.sendError(req.id, -32601, `Method not found: ${req.method}`);
        }
        break;
    }
  }

  /**
   * Handle LSP initialize request.
   */
  handleInitialize(req) {
    const result = {
      capabilities: {
        textDocumentSync: 1, // Full document sync
        codeActionProvider: {
          codeActionKinds: ['quickfix']
        },
        diagnosticProvider: {
          interFileDependencies: false,
          workspaceDiagnostics: false
        }
      },
      serverInfo: {
        name: 'java-vulncore-lsp',
        version: '1.2.0'
      }
    };
    this.sendResponse(req.id, result);
  }

  /**
   * Handle textDocument/didOpen notification.
   */
  handleDidOpen(params) {
    if (!params || !params.textDocument) return;
    const { uri, text, version = 1 } = params.textDocument;
    this.documents.set(uri, { text, version, findings: [] });
    this.analyzeAndPublish(uri, text);
  }

  /**
   * Handle textDocument/didChange notification.
   */
  handleDidChange(params) {
    if (!params || !params.textDocument || !Array.isArray(params.contentChanges)) return;
    const { uri, version } = params.textDocument;
    // For textDocumentSync: 1 (Full), the last change contains the entire document text
    const lastChange = params.contentChanges[params.contentChanges.length - 1];
    if (!lastChange || typeof lastChange.text !== 'string') return;

    this.documents.set(uri, { text: lastChange.text, version, findings: [] });
    this.analyzeAndPublish(uri, lastChange.text);
  }

  /**
   * Handle textDocument/didSave notification.
   */
  handleDidSave(params) {
    if (!params || !params.textDocument) return;
    const { uri } = params.textDocument;
    const doc = this.documents.get(uri);
    if (doc) {
      this.analyzeAndPublish(uri, doc.text);
    }
  }

  /**
   * Handle textDocument/didClose notification.
   */
  handleDidClose(params) {
    if (!params || !params.textDocument) return;
    const { uri } = params.textDocument;
    this.documents.delete(uri);
    // Clear published diagnostics for closed document
    this.sendNotification('textDocument/publishDiagnostics', {
      uri,
      diagnostics: []
    });
  }

  /**
   * Analyze Java source and publish LSP diagnostics.
   * @param {string} uri
   * @param {string} text
   */
  analyzeAndPublish(uri, text) {
    const filePath = this.uriToPath(uri);
    let findings = [];

    try {
      const ast = JavaParser.parse(text, filePath);
      findings = this.ruleManager.runAll(ast);
    } catch {
      // In case of transient syntax errors while typing, keep previous or empty
    }

    const doc = this.documents.get(uri);
    if (doc) {
      doc.findings = findings;
    }

    const diagnostics = findings.map(f => {
      const line = Math.max(0, (f.line || 1) - 1);
      const col = Math.max(0, (f.col || 1) - 1);
      const len = f.snippet ? f.snippet.length : 15;

      let severity = 1; // Error (Critical & High)
      if (f.severity === 'MEDIUM') severity = 2; // Warning
      if (f.severity === 'LOW') severity = 3; // Information

      const cweNum = f.cwe ? f.cwe.replace(/^CWE-/, '') : '502';

      return {
        range: {
          start: { line, character: col },
          end: { line, character: col + len }
        },
        severity,
        code: f.ruleId,
        codeDescription: {
          href: `https://cwe.mitre.org/data/definitions/${cweNum}.html`
        },
        source: 'java-vulncore',
        message: `[${f.ruleId}] ${f.message}${f.remediation ? ` — Remediation: ${f.remediation}` : ''}`,
        data: f
      };
    });

    this.sendNotification('textDocument/publishDiagnostics', {
      uri,
      diagnostics
    });
  }

  /**
   * Handle textDocument/codeAction request.
   */
  handleCodeAction(req) {
    const { textDocument, range, context } = req.params || {};
    if (!textDocument || !textDocument.uri) {
      this.sendResponse(req.id, []);
      return;
    }

    const uri = textDocument.uri;
    const doc = this.documents.get(uri);
    if (!doc || !doc.text) {
      this.sendResponse(req.id, []);
      return;
    }

    const codeActions = [];
    const clientDiagnostics = (context && context.diagnostics) || [];

    // Filter relevant findings from client diagnostics or cached document findings
    for (const diag of clientDiagnostics) {
      const ruleId = diag.code || (diag.data && diag.data.ruleId);
      const finding = diag.data || (doc.findings || []).find(f => f.ruleId === ruleId && f.line === (diag.range.start.line + 1));

      if (finding && PatchGenerator.canRemediate(finding)) {
        const patch = PatchGenerator.generatePatch(doc.text, finding, { filePath: this.uriToPath(uri) });
        if (patch && patch.textEdit) {
          codeActions.push({
            title: `[java-vulncore] ${patch.description}`,
            kind: 'quickfix',
            diagnostics: [diag],
            isPreferred: true,
            edit: {
              changes: {
                [uri]: [patch.textEdit]
              }
            }
          });
        }
      }
    }

    this.sendResponse(req.id, codeActions);
  }

  /**
   * Convert file:// URI to relative or local file path.
   * @param {string} uri
   * @returns {string}
   */
  uriToPath(uri) {
    if (!uri) return 'Source.java';
    return uri.replace(/^file:\/\/\/?/, '').replace(/\\/g, '/');
  }

  /**
   * Send JSON-RPC 2.0 success response.
   * @param {number|string} id
   * @param {any} result
   */
  sendResponse(id, result) {
    this.sendRaw({
      jsonrpc: '2.0',
      id,
      result
    });
  }

  /**
   * Send JSON-RPC 2.0 error response.
   * @param {number|string|null} id
   * @param {number} code
   * @param {string} message
   */
  sendError(id, code, message) {
    this.sendRaw({
      jsonrpc: '2.0',
      id,
      error: { code, message }
    });
  }

  /**
   * Send JSON-RPC 2.0 notification.
   * @param {string} method
   * @param {any} params
   */
  sendNotification(method, params) {
    this.sendRaw({
      jsonrpc: '2.0',
      method,
      params
    });
  }

  /**
   * Format and write message to outgoing stream with Content-Length header.
   * @param {Object} obj
   */
  sendRaw(obj) {
    try {
      const payloadStr = JSON.stringify(obj);
      const payloadBuf = Buffer.from(payloadStr, 'utf8');
      const headerBuf = Buffer.from(`Content-Length: ${payloadBuf.length}\r\n\r\n`, 'utf8');
      this.outStream.write(Buffer.concat([headerBuf, payloadBuf]));
    } catch (err) {
      console.error('[LSP Daemon Error] Failed to write outgoing message:', err.message);
    }
  }
}
