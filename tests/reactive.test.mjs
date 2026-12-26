import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ReactiveStreamVerifier, REACTIVE_SECURITY_RULES } from '../src/reactive/reactive_stream_verifier.mjs';

test('ReactiveStreamVerifier flags unbounded SSE streaming endpoints without backpressure (REAC-SEC-001)', () => {
  const code = `
    package com.example.reactive;
    import jakarta.ws.rs.*;
    import jakarta.ws.rs.core.MediaType;
    import reactor.core.publisher.Flux;

    @Path("/events")
    public class SseEventResource {
        @GET
        @Produces(MediaType.SERVER_SENT_EVENTS)
        public Flux<String> streamTelemetry() {
            return Flux.interval(Duration.ofMillis(100))
                       .map(i -> "tick-" + i);
        }
    }
  `;

  const verifier = new ReactiveStreamVerifier();
  const findings = verifier.auditSource(code, 'SseEventResource.java');

  assert.ok(findings.length >= 1, `Expected finding for unbounded SSE stream, got ${findings.length}`);
  const sseFinding = findings.find(f => f.ruleId === REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.ruleId);
  assert.ok(sseFinding);
  assert.equal(sseFinding.severity, 'HIGH');
  assert.equal(sseFinding.cwe, 'CWE-400');
});

test('ReactiveStreamVerifier approves reactive streaming with onBackpressureBuffer or limitRate', () => {
  const code = `
    package com.example.reactive;
    import jakarta.ws.rs.*;
    import jakarta.ws.rs.core.MediaType;
    import reactor.core.publisher.Flux;

    @Path("/events")
    public class SecureEventResource {
        @GET
        @Produces(MediaType.SERVER_SENT_EVENTS)
        public Flux<String> streamTelemetry() {
            return Flux.interval(Duration.ofMillis(100))
                       .onBackpressureBuffer(256, BufferOverflowStrategy.DROP_OLDEST)
                       .map(i -> "tick-" + i);
        }
    }
  `;

  const verifier = new ReactiveStreamVerifier();
  const findings = verifier.auditSource(code, 'SecureEventResource.java');
  assert.equal(findings.filter(f => f.ruleId === REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.ruleId).length, 0);
});

test('ReactiveStreamVerifier flags thread switching without reactive security context propagation (REAC-SEC-002)', () => {
  const code = `
    package com.example.reactive;
    import reactor.core.publisher.Mono;
    import reactor.core.scheduler.Schedulers;

    public class UserProfileService {
        public Mono<UserProfile> fetchUserProfile(String userId) {
            return Mono.fromCallable(() -> loadFromDb(userId))
                       .subscribeOn(Schedulers.boundedElastic())
                       .map(profile -> enrichProfile(profile));
        }
    }
  `;

  const verifier = new ReactiveStreamVerifier();
  const findings = verifier.auditSource(code, 'UserProfileService.java');

  const contextFindings = findings.filter(f => f.ruleId === REACTIVE_SECURITY_RULES.REACTIVE_CONTEXT_PROPAGATION_LEAK.ruleId);
  assert.ok(contextFindings.length >= 1);
  assert.equal(contextFindings[0].severity, 'HIGH');
  assert.equal(contextFindings[0].cwe, 'CWE-488');
});

test('ReactiveStreamVerifier approves reactive pipelines with contextWrite or ReactiveSecurityContextHolder', () => {
  const code = `
    package com.example.reactive;
    import org.springframework.security.core.context.ReactiveSecurityContextHolder;
    import reactor.core.publisher.Mono;
    import reactor.core.scheduler.Schedulers;

    public class SecureProfileService {
        public Mono<UserProfile> fetchUserProfile(String userId) {
            return Mono.fromCallable(() -> loadFromDb(userId))
                       .subscribeOn(Schedulers.boundedElastic())
                       .contextWrite(ReactiveSecurityContextHolder.withAuthentication(auth));
        }
    }
  `;

  const verifier = new ReactiveStreamVerifier();
  const findings = verifier.auditSource(code, 'SecureProfileService.java');
  assert.equal(findings.filter(f => f.ruleId === REACTIVE_SECURITY_RULES.REACTIVE_CONTEXT_PROPAGATION_LEAK.ruleId).length, 0);
});

test('ReactiveStreamVerifier flags reactive error swallowing bypassing security authorization (REAC-SEC-003)', () => {
  const code = `
    package com.example.reactive;
    import reactor.core.publisher.Mono;

    public class AuthorizationBridge {
        public Mono<Boolean> checkAccess(String resourceId) {
            return verifyRole(resourceId)
                       .onErrorResume(e -> Mono.empty())
                       .defaultIfEmpty(true);
        }
    }
  `;

  const verifier = new ReactiveStreamVerifier();
  const findings = verifier.auditSource(code, 'AuthorizationBridge.java');

  const swallowFindings = findings.filter(f => f.ruleId === REACTIVE_SECURITY_RULES.REACTIVE_ERROR_SWALLOWING.ruleId);
  assert.ok(swallowFindings.length >= 1);
  assert.equal(swallowFindings[0].severity, 'MEDIUM');
  assert.equal(swallowFindings[0].cwe, 'CWE-391');
});

test('ReactiveStreamVerifier flags raw reactive chunk ingestion without timeouts or byte bounds (REAC-SEC-004)', () => {
  const code = `
    package com.example.reactive;
    import org.springframework.core.io.buffer.DataBuffer;
    import org.springframework.web.bind.annotation.*;
    import reactor.core.publisher.Flux;

    @RestController
    public class FileUploadController {
        @PostMapping("/upload")
        public Mono<Void> uploadFile(@RequestBody Flux<DataBuffer> bodyStream) {
            return bodyStream.map(buf -> processBuffer(buf)).then();
        }
    }
  `;

  const verifier = new ReactiveStreamVerifier();
  const findings = verifier.auditSource(code, 'FileUploadController.java');

  const ingestionFindings = findings.filter(f => f.ruleId === REACTIVE_SECURITY_RULES.UNMETERED_STREAM_INGESTION.ruleId);
  assert.ok(ingestionFindings.length >= 1);
  assert.equal(ingestionFindings[0].severity, 'HIGH');
  assert.equal(ingestionFindings[0].cwe, 'CWE-20');
});

test('ReactiveStreamVerifier exports structured JSON and Markdown reports to disk', () => {
  const tmpDir = path.resolve('tests/fixtures/reactive_test_export');
  fs.mkdirSync(tmpDir, { recursive: true });

  const jsonReportPath = path.join(tmpDir, 'reactive-report.json');
  const mdReportPath = path.join(tmpDir, 'reactive-report.md');

  const mockFindings = [
    {
      ruleId: REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.ruleId,
      cwe: REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.cwe,
      name: REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.name,
      severity: REACTIVE_SECURITY_RULES.UNBOUNDED_REACTIVE_STREAM_DOS.severity,
      filename: 'StreamEndpoint.java',
      line: 25,
      col: 5,
      snippet: 'public Flux<String> stream()',
      message: 'Unbounded SSE stream',
      remediation: 'Use onBackpressureBuffer()'
    }
  ];

  const verifier = new ReactiveStreamVerifier();
  verifier.exportReactiveReport(mockFindings, jsonReportPath, 'json');
  verifier.exportReactiveReport(mockFindings, mdReportPath, 'markdown');

  assert.ok(fs.existsSync(jsonReportPath));
  assert.ok(fs.existsSync(mdReportPath));

  const jsonContent = JSON.parse(fs.readFileSync(jsonReportPath, 'utf8'));
  assert.equal(jsonContent.subsystem, 'reactive-stream-verifier');
  assert.equal(jsonContent.totalFindings, 1);

  const mdContent = fs.readFileSync(mdReportPath, 'utf8');
  assert.ok(mdContent.includes('# Jakarta REST & MicroProfile Reactive Stream Security Report'));
  assert.ok(mdContent.includes('REAC-SEC-001'));

  // Cleanup
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
