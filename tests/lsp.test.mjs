import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { LspServer } from '../src/lsp/lsp_server.mjs';

function createLspHarness() {
  const clientToServer = new PassThrough();
  const serverToClient = new PassThrough();

  let exitCode = null;
  const server = new LspServer({
    inStream: clientToServer,
    outStream: serverToClient,
    onExit: (code) => { exitCode = code; }
  });
  server.start();

  let buffer = Buffer.alloc(0);
  const receivedMessages = [];

  serverToClient.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (true) {
      const idx = buffer.indexOf('\r\n\r\n');
      if (idx === -1) break;

      const header = buffer.subarray(0, idx).toString('utf8');
      const m = header.match(/Content-Length:\s*(\d+)/i);
      if (!m) {
        buffer = buffer.subarray(idx + 4);
        continue;
      }

      const len = parseInt(m[1], 10);
      const start = idx + 4;
      const end = start + len;
      if (buffer.length < end) break;

      const payload = JSON.parse(buffer.subarray(start, end).toString('utf8'));
      receivedMessages.push(payload);
      buffer = buffer.subarray(end);
    }
  });

  function send(msg) {
    const payload = Buffer.from(JSON.stringify(msg), 'utf8');
    const header = Buffer.from(`Content-Length: ${payload.length}\r\n\r\n`, 'utf8');
    clientToServer.write(Buffer.concat([header, payload]));
  }

  async function waitForMessage(predicate, timeoutMs = 2000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const match = receivedMessages.find(predicate);
      if (match) return match;
      await new Promise(r => setTimeout(r, 20));
    }
    throw new Error('Timed out waiting for expected LSP message');
  }

  return { server, send, waitForMessage, receivedMessages, getExitCode: () => exitCode };
}

test('LspServer handles initialize request and advertises capabilities', async () => {
  const harness = createLspHarness();

  harness.send({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { capabilities: {} }
  });

  const res = await harness.waitForMessage(m => m.id === 1);
  assert.equal(res.result.serverInfo.name, 'java-vulncore-lsp');
  assert.equal(res.result.capabilities.textDocumentSync, 1);
  assert(res.result.capabilities.codeActionProvider.codeActionKinds.includes('quickfix'));

  harness.server.stop();
});

test('LspServer analyzes Java source and publishes diagnostics on didOpen', async () => {
  const harness = createLspHarness();

  const vulnJava = `
package com.example;
import java.security.MessageDigest;

public class Vulnerable {
    public void run() throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
    }
}
`;

  harness.send({
    jsonrpc: '2.0',
    method: 'textDocument/didOpen',
    params: {
      textDocument: {
        uri: 'file:///C:/src/Vulnerable.java',
        languageId: 'java',
        version: 1,
        text: vulnJava
      }
    }
  });

  const notif = await harness.waitForMessage(m => m.method === 'textDocument/publishDiagnostics');
  assert.equal(notif.params.uri, 'file:///C:/src/Vulnerable.java');
  assert(notif.params.diagnostics.length > 0);

  const diag = notif.params.diagnostics.find(d => d.code === 'JAVA-SEC-010');
  assert(diag, 'Should detect JAVA-SEC-010 weak crypto');
  assert.equal(diag.source, 'java-vulncore');
  assert.equal(diag.severity, 2, 'Medium severity maps to LSP Warning (2)');

  harness.server.stop();
});

test('LspServer provides quickfix CodeActions for detected diagnostics', async () => {
  const harness = createLspHarness();

  const code = `
public class TestService {
    public void hash() throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
    }
}
`;
  const uri = 'file:///C:/src/TestService.java';

  harness.send({
    jsonrpc: '2.0',
    method: 'textDocument/didOpen',
    params: {
      textDocument: { uri, languageId: 'java', version: 1, text: code }
    }
  });

  const notif = await harness.waitForMessage(m => m.method === 'textDocument/publishDiagnostics');
  const diag = notif.params.diagnostics[0];

  harness.send({
    jsonrpc: '2.0',
    id: 42,
    method: 'textDocument/codeAction',
    params: {
      textDocument: { uri },
      range: diag.range,
      context: { diagnostics: [diag] }
    }
  });

  const res = await harness.waitForMessage(m => m.id === 42);
  assert(Array.isArray(res.result));
  assert(res.result.length > 0);

  const action = res.result[0];
  assert.equal(action.kind, 'quickfix');
  assert(action.title.includes('SHA-256'));
  assert(action.edit.changes[uri]);
  assert(action.edit.changes[uri][0].newText.includes('SHA-256'));

  harness.server.stop();
});

test('LspServer handles shutdown and exit cleanly', async () => {
  const harness = createLspHarness();

  harness.send({
    jsonrpc: '2.0',
    id: 99,
    method: 'shutdown',
    params: null
  });

  const res = await harness.waitForMessage(m => m.id === 99);
  assert.equal(res.result, null);
  assert.equal(harness.server.isShutdown, true);

  harness.send({
    jsonrpc: '2.0',
    method: 'exit',
    params: null
  });

  await new Promise(r => setTimeout(r, 50));
  assert.equal(harness.getExitCode(), 0);
});
