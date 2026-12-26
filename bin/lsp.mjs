#!/usr/bin/env node
// Role: Standalone LSP Server Executable for IDE Integration (IntelliJ IDEA, VS Code, Eclipse)
// Flow: Initialize LspServer over process.stdin and process.stdout -> process JSON-RPC requests -> exit on shutdown
// Boundary: Pure JavaScript ESM, zero external dependencies

import { LspServer } from '../src/lsp/lsp_server.mjs';

const server = new LspServer({
  inStream: process.stdin,
  outStream: process.stdout
});

server.start();
