// Role: Distributed Microservices Cross-Boundary Call Graph & Taint Engine
// Flow: Map Feign, gRPC, and Message Bus topology -> Propagate cross-service taint -> Flag distributed vulnerabilities
// Boundary: Pure JavaScript ESM, zero external dependencies

import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';
import { TaintEngine } from '../core/taint_engine.mjs';
import { MicroserviceTracer } from './microservice_tracer.mjs';

export class DistributedCallGraph {
  constructor(options = {}) {
    this.options = options;
    this.tracer = new MicroserviceTracer();
    this.compilationUnits = new Map(); // file -> { ast, serviceName }
    this.distributedEdges = []; // { fromService, fromMethod, toService, toMethod, protocol, channel }
  }

  addCompilationUnit(ast, serviceName = 'default-service') {
    if (!ast) return;
    this.compilationUnits.set(ast.file, { ast, serviceName });
    this.tracer.indexCompilationUnit(ast, serviceName);
  }

  buildDistributedGraph() {
    this.distributedEdges = [];

    // 1. Resolve Feign Client calls to REST Controller endpoints
    for (const [clientName, clientInfo] of this.tracer.feignClients.entries()) {
      for (const clientMethod of clientInfo.methods) {
        // Look up corresponding REST endpoint matching path or method name
        for (const [endpointPath, endpointInfo] of this.tracer.restEndpoints.entries()) {
          const pathMatches = clientMethod.path && (endpointPath.endsWith(clientMethod.path) || clientMethod.path.endsWith(endpointPath));
          const nameMatches = clientMethod.name.toLowerCase() === endpointInfo.methodName.toLowerCase();

          if (pathMatches || nameMatches) {
            this.distributedEdges.push({
              protocol: 'FEIGN_HTTP',
              channel: endpointPath,
              fromService: clientInfo.serviceName,
              fromClass: clientInfo.className,
              fromMethod: clientMethod.name,
              toService: endpointInfo.serviceName,
              toClass: endpointInfo.className,
              toMethod: endpointInfo.methodName,
              toFile: endpointInfo.file,
              toLine: endpointInfo.line
            });
          }
        }
      }
    }

    // 2. Resolve gRPC Client stub calls to gRPC Service implementations
    for (const stubCall of this.tracer.grpcStubs) {
      for (const [serviceClass, serviceInfo] of this.tracer.grpcServices.entries()) {
        const targetMethod = serviceInfo.methods.find(m => m.name === stubCall.methodName);
        if (targetMethod) {
          this.distributedEdges.push({
            protocol: 'GRPC_RPC',
            channel: stubCall.stubName,
            fromService: stubCall.serviceName,
            fromClass: stubCall.callerClass,
            fromMethod: stubCall.callerMethod,
            toService: serviceInfo.serviceName,
            toClass: serviceClass,
            toMethod: targetMethod.name,
            toFile: serviceInfo.file,
            toLine: targetMethod.line
          });
        }
      }
    }

    // 3. Resolve Message Producers (Kafka / RabbitMQ) to Listeners
    for (const producer of this.tracer.messageProducers) {
      const listeners = this.tracer.messageListeners.get(producer.topic) || [];
      for (const listener of listeners) {
        this.distributedEdges.push({
          protocol: producer.protocol,
          channel: producer.topic,
          fromService: producer.serviceName,
          fromClass: producer.className,
          fromMethod: producer.methodName,
          toService: listener.serviceName,
          toClass: listener.className,
          toMethod: listener.methodName,
          toFile: listener.file,
          toLine: listener.line,
          targetParam: listener.paramName
        });
      }
    }

    return this.distributedEdges;
  }

  traceDistributedTaint() {
    this.buildDistributedGraph();
    const findings = [];

    // Common dangerous sinks across services
    const DANGEROUS_SINKS = new Set([
      'executeQuery', 'executeUpdate', 'execute', 'query',
      'exec', 'openStream', 'sendRedirect', 'getValue'
    ]);

    for (const edge of this.distributedEdges) {
      // Find the source unit and the target unit
      const targetUnitEntry = Array.from(this.compilationUnits.values()).find(u => u.ast.file === edge.toFile);
      if (!targetUnitEntry) continue;

      const targetAst = targetUnitEntry.ast;
      const targetType = (targetAst.types || []).find(t => t.name === edge.toClass);
      const targetMethod = (targetType?.methods || []).find(m => m.name === edge.toMethod);
      if (!targetMethod || !targetMethod.body) continue;

      // In target method, parameter is tainted from remote distributed caller
      const targetTaint = new TaintEngine(targetAst);
      const taintedVars = new Set();
      const sanitizedVars = new Set();
      const varDefs = new Map();

      // Mark parameters of target method as tainted from distributed bus/RPC
      for (const p of targetMethod.parameters || []) {
        taintedVars.add(p.name);
      }

      // Propagate taint through method statements
      if (targetMethod.body?.statements) {
        targetTaint.scanStatements(targetMethod.body.statements, taintedVars, sanitizedVars, varDefs, targetMethod.name);
      }

      // Check if tainted parameter reaches any dangerous sink inside target method
      JavaParser.walk(targetMethod.body, node => {
        if (node.type === ASTNodeType.METHOD_INVOCATION && DANGEROUS_SINKS.has(node.methodName)) {
          const firstArg = node.arguments?.[0];
          const isTainted = firstArg && targetTaint.isExpressionTainted(firstArg, taintedVars);

          if (isTainted) {
            findings.push({
              ruleId: 'DIST-SEC-001',
              name: `Distributed Microservice Taint: Remote ${edge.protocol} Flow Reaches Sink`,
              description: `User input originating in service "${edge.fromService}" propagates across ${edge.protocol} channel "${edge.channel}" to "${edge.toService}::${edge.toClass}.${edge.toMethod}" and reaches dangerous sink "${node.methodName}".`,
              severity: 'CRITICAL',
              cwe: 'CWE-20',
              owasp: 'A05:2026',
              cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
              cvssScore: 10.0,
              file: edge.toFile,
              line: node.line,
              col: node.col,
              snippet: `${edge.toClass}.${edge.toMethod} -> ${node.methodName}(...)`,
              distributedTrace: {
                originService: edge.fromService,
                originCaller: `${edge.fromClass}.${edge.fromMethod}`,
                protocol: edge.protocol,
                channel: edge.channel,
                targetService: edge.toService,
                targetHandler: `${edge.toClass}.${edge.toMethod}`,
                sinkMethod: node.methodName
              },
              remediation: `Sanitize and validate distributed payloads at service boundaries ("${edge.toClass}.${edge.toMethod}") before passing arguments into sink "${node.methodName}".`
            });
          }
        }
      });
    }

    return findings;
  }
}
