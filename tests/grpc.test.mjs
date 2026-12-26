import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GrpcSecurityVerifier, GRPC_SECURITY_RULES } from '../src/grpc/grpc_security_verifier.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('GRPC-SEC-001 flags maxInboundMessageSize(Integer.MAX_VALUE)', () => {
  const code = `
    import io.grpc.ServerBuilder;

    public class GrpcServerConfig {
      public void buildServer() {
        ServerBuilder.forPort(8080)
          .maxInboundMessageSize(Integer.MAX_VALUE)
          .build();
      }
    }
  `;

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditSource(code, 'GrpcServerConfig.java');

  const grpc001 = findings.filter(f => f.ruleId === 'GRPC-SEC-001');
  assert.ok(grpc001.length >= 1, `Expected GRPC-SEC-001 finding, got ${grpc001.length}`);
  assert.equal(grpc001[0].severity, 'HIGH');
  assert.equal(grpc001[0].cwe, 'CWE-400');
});

test('GRPC-SEC-001 approves reasonable bounded maxInboundMessageSize', () => {
  const code = `
    import io.grpc.ServerBuilder;

    public class SafeGrpcServerConfig {
      public void buildServer() {
        ServerBuilder.forPort(8080)
          .maxInboundMessageSize(4 * 1024 * 1024)
          .build();
      }
    }
  `;

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeGrpcServerConfig.java');

  const grpc001 = findings.filter(f => f.ruleId === 'GRPC-SEC-001');
  assert.equal(grpc001.length, 0, 'Must NOT flag when bounded maxInboundMessageSize is set');
});

test('GRPC-SEC-002 flags ProtoReflectionService.newInstance() without dev profile check', () => {
  const code = `
    import io.grpc.ServerBuilder;
    import io.grpc.protobuf.services.ProtoReflectionService;

    public class ReflectionServer {
      public void start() {
        ServerBuilder.forPort(9090)
          .addService(ProtoReflectionService.newInstance())
          .build();
      }
    }
  `;

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditSource(code, 'ReflectionServer.java');

  const grpc002 = findings.filter(f => f.ruleId === 'GRPC-SEC-002');
  assert.ok(grpc002.length >= 1, 'Expected GRPC-SEC-002 finding for unprotected gRPC reflection');
  assert.equal(grpc002[0].severity, 'MEDIUM');
  assert.equal(grpc002[0].cwe, 'CWE-200');
});

test('GRPC-SEC-002 approves ProtoReflectionService when guarded by profile check', () => {
  const code = `
    import io.grpc.ServerBuilder;
    import io.grpc.protobuf.services.ProtoReflectionService;

    public class SafeReflectionServer {
      public void start(boolean isDevProfile) {
        ServerBuilder builder = ServerBuilder.forPort(9090);
        if (isDevProfile) {
          builder.addService(ProtoReflectionService.newInstance());
        }
        builder.build();
      }
    }
  `;

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeReflectionServer.java');

  const grpc002 = findings.filter(f => f.ruleId === 'GRPC-SEC-002');
  assert.equal(grpc002.length, 0, 'Must NOT flag when isDevProfile check is present');
});

test('GRPC-SEC-003 flags gRPC stub call without withDeadline', () => {
  const code = `
    import io.grpc.ManagedChannel;

    public class OrderClient {
      private OrderServiceGrpc.OrderServiceBlockingStub blockingStub;

      public OrderResponse getOrder(OrderRequest req) {
        return blockingStub.getOrderBlocking(req);
      }
    }
  `;

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditSource(code, 'OrderClient.java');

  const grpc003 = findings.filter(f => f.ruleId === 'GRPC-SEC-003');
  assert.ok(grpc003.length >= 1, 'Expected GRPC-SEC-003 finding for stub call missing deadline');
  assert.equal(grpc003[0].severity, 'HIGH');
  assert.equal(grpc003[0].cwe, 'CWE-400');
});

test('GRPC-SEC-003 approves gRPC stub call when withDeadlineAfter is configured', () => {
  const code = `
    import io.grpc.ManagedChannel;
    import java.util.concurrent.TimeUnit;

    public class SafeOrderClient {
      private OrderServiceGrpc.OrderServiceBlockingStub blockingStub;

      public OrderResponse getOrder(OrderRequest req) {
        return blockingStub.withDeadlineAfter(5, TimeUnit.SECONDS).getOrderBlocking(req);
      }
    }
  `;

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeOrderClient.java');

  const grpc003 = findings.filter(f => f.ruleId === 'GRPC-SEC-003');
  assert.equal(grpc003.length, 0, 'Must NOT flag when withDeadlineAfter is configured');
});

test('GRPC-SEC-004 flags dynamic user input in Metadata.put without CRLF sanitization', () => {
  const code = `
    import io.grpc.Metadata;
    import jakarta.servlet.http.HttpServletRequest;

    public class AuthInterceptor {
      public void intercept(Metadata metadata, HttpServletRequest request) {
        String token = request.getHeader("X-Custom-Auth");
        Metadata.Key<String> key = Metadata.Key.of("custom-auth", Metadata.ASCII_STRING_MARSHALLER);
        metadata.put(key, token);
      }
    }
  `;

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditSource(code, 'AuthInterceptor.java');

  const grpc004 = findings.filter(f => f.ruleId === 'GRPC-SEC-004');
  assert.ok(grpc004.length >= 1, 'Expected GRPC-SEC-004 finding for unvalidated metadata header input');
  assert.equal(grpc004[0].severity, 'HIGH');
  assert.equal(grpc004[0].cwe, 'CWE-113');
});

test('GRPC-SEC-004 approves Metadata.put when CRLF is sanitized', () => {
  const code = `
    import io.grpc.Metadata;
    import jakarta.servlet.http.HttpServletRequest;

    public class SafeAuthInterceptor {
      public void intercept(Metadata metadata, HttpServletRequest request) {
        String token = request.getHeader("X-Custom-Auth");
        String sanitized = token.replace("\\r", "").replace("\\n", "");
        Metadata.Key<String> key = Metadata.Key.of("custom-auth", Metadata.ASCII_STRING_MARSHALLER);
        metadata.put(key, sanitized);
      }
    }
  `;

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditSource(code, 'SafeAuthInterceptor.java');

  const grpc004 = findings.filter(f => f.ruleId === 'GRPC-SEC-004');
  assert.equal(grpc004.length, 0, 'Must NOT flag when CRLF sanitization is present');
});

test('gRPC auditor inspects configuration files for reflection enabled', () => {
  const tmpConfigFile = path.join(ROOT_DIR, 'tests', 'temp_grpc_config.properties');
  fs.writeFileSync(tmpConfigFile, 'grpc.server.reflection.enabled=true\n', 'utf8');

  const verifier = new GrpcSecurityVerifier();
  const findings = verifier.auditConfigFile(tmpConfigFile);

  assert.ok(findings.some(f => f.ruleId === 'GRPC-SEC-002'));
  fs.unlinkSync(tmpConfigFile);
});

test('gRPC auditor exports JSON and Markdown reports', () => {
  const verifier = new GrpcSecurityVerifier();
  const dummyFindings = [{
    ruleId: 'GRPC-SEC-001',
    cwe: 'CWE-400',
    name: 'Unconstrained gRPC Message Size',
    severity: 'HIGH',
    filename: 'Server.java',
    line: 8,
    col: 3,
    snippet: 'maxInboundMessageSize(Integer.MAX_VALUE)',
    message: 'Unbounded inbound message size',
    remediation: 'Limit to 4MB'
  }];

  const tmpJson = path.join(ROOT_DIR, 'tests', 'temp_grpc_report.json');
  const tmpMd = path.join(ROOT_DIR, 'tests', 'temp_grpc_report.md');

  verifier.exportGrpcReport(dummyFindings, tmpJson, 'json');
  assert.ok(fs.existsSync(tmpJson));
  const parsed = JSON.parse(fs.readFileSync(tmpJson, 'utf8'));
  assert.equal(parsed.subsystem, 'grpc-security-verifier');
  fs.unlinkSync(tmpJson);

  verifier.exportGrpcReport(dummyFindings, tmpMd, 'markdown');
  assert.ok(fs.existsSync(tmpMd));
  const mdContent = fs.readFileSync(tmpMd, 'utf8');
  assert.ok(mdContent.includes('gRPC Java & Protobuf Security Verification Report'));
  fs.unlinkSync(tmpMd);
});
