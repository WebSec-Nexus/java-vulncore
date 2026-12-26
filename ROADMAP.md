# Product Engineering Roadmap (2026 - 2027)

`java-vulncore` follows a disciplined release schedule focused on zero runtime dependencies, deterministic execution, and developer velocity for enterprise Java security auditing.

---

## Q4 2026 - Milestone 1.0 (Core Engine & OWASP 2026 Coverage) - Complete
- [x] **Zero-Dependency Java 8-21+ Pratt AST Parser**:
  - Full AST construction for classes, records, interfaces, lambdas, and modern Java features.
- [x] **Spring Boot & Jakarta Inter-procedural Taint Engine**:
  - Source tracking across `@RequestParam`, `@PathVariable`, `@RequestBody`, and servlet APIs.
- [x] **12 Core Security Rules**:
  - 100% detection rate on 12 vulnerable fixtures with 0 false positives on safe counterparts.
- [x] **Multi-Manifest SCA Engine**:
  - Support for `pom.xml`, `build.gradle`, `build.gradle.kts`, and `gradle.lockfile`.
- [x] **FIRST.org CVSS v3.1 & OASIS SARIF 2.1.0 Telemetry**:
  - Automated GitHub Code Scanning integration and ANSI/Markdown reporting.

---

## Q1 2027 - Milestone 1.1 (Framework Expansion & Microservices) - Complete
- [x] **Quarkus & Micronaut Native Framework Analyzers**:
  - Reactive endpoint routing analysis for Quarkus RESTEasy Reactive and Micronaut HTTP controllers.
  - CDI injection bean graphing and GraalVM native-image reflection configuration audits (`reflect-config.json`).
- [x] **Extended Java Deserialization Gadget Chain Mapping**:
  - Enhanced heuristics for detecting gadget chain entry points across Commons-Beanutils, ROME, and Groovy runtimes.
- [x] **Incremental AST & Taint Hash Caching**:
  - Persistent SHA-256 fingerprinting for multi-module Maven and Gradle enterprise monorepos.

---

## Q2 2027 - Milestone 1.2 (IDE & Developer Experience) - Complete
- [x] **Language Server Protocol (LSP v3.17) Daemon**:
  - Native stdio-based LSP server integration (`src/lsp/lsp_server.mjs`, `bin/lsp.mjs`, `java-vulncore --lsp`) for IntelliJ IDEA, VS Code, and Eclipse.
  - Interactive quick-fixes (`textDocument/codeAction`) for automatic remediation of vulnerable Java patterns.
- [x] **Automated Remediation Patch Generator**:
  - Generation of unified diff (`.patch`) files proposing secure alternatives across SQLi, SpEL, XXE, Weak Crypto, and CORS.
  - Direct in-place remediation via CLI `--remediate`.

---

## Q3 2027 - Milestone 2.0 (High-Performance Distributed Scanning & Enterprise Monorepo) - Complete
- [x] **High-Performance Multi-Threaded Worker Pool Scanning Engine**:
  - Multi-threaded scanning over Node.js worker pools (`src/worker/worker_pool.mjs`) for multi-million line Java enterprise monorepos.
  - CLI `--threads <number>` option and programmatic `scanProjectAsync()` API.
- [x] **Real-time Live Advisory Stream & Offline Cryptographic Snapshot Store**:
  - Full OSV v1 and GitHub Security Advisory parser (`src/advisory/advisory_stream.mjs`) with offline SHA-256 integrity verification.
  - Package version interval evaluation and live SCA findings enrichment.
- [x] **Enterprise Monorepo Cross-Module Taint Graph**:
  - Distributed call graph linking independent Maven `<modules>` and Gradle `include` project dependencies (`src/core/monorepo_graph.mjs`).
  - End-to-end taint flow tracing across module boundaries from controllers to sinks.
- [x] **SARIF Baseline Suppression & False Positive Triage Store**:
  - Automated `.sarif-suppressions.json` storage to maintain audit history and exclude approved risk acceptances (`src/triage/suppression_store.mjs`).
  - Location drift resilience via SHA-256 line hashes and expiration validation.

---

## Q4 2027 - Milestone 2.1 (Cloud-Native Ecosystem & Mobile Security) - Complete
- [x] **Kotlin AST & Android Security Rules**:
  - Native Kotlin grammar support (`src/core/kotlin_parser.mjs`) for Kotlin 1.9/2.0+ classes, extension functions, lambdas, and string templates.
  - Comprehensive `AndroidManifest.xml` static auditor (`src/android/manifest_auditor.mjs`) auditing exported components, deeplink autoVerify, and application flags.
  - Android code rules (`src/android/android_rules.mjs`) auditing WebView bridges, universal file access, SSL validation bypass, world-readable storage, and mutable PendingIntents.
- [x] **Cloud-Native Microservices Taint Tracing**:
  - Distributed microservices tracer (`src/microservices/microservice_tracer.mjs`) indexing OpenFeign clients, gRPC protobuf stubs, and event-driven message listeners.
  - Cross-boundary distributed call graph (`src/microservices/distributed_call_graph.mjs`) tracing taint across network RPC and event bus boundaries to remote sinks.
- [x] **Dynamic Binary Translation & DAST Fuzzing Seed Generator**:
  - Automated fuzzing corpus synthesizer (`src/fuzz/seed_generator.mjs`) producing ready-to-run Jazzer Java test harnesses, AFL++ dictionaries, and concrete seed payloads.

---

## Q1 2028 - Milestone 2.2 (Distributed Cloud Cache & Formal Verification) - Complete
- [x] **Distributed CI Cache & Remote S3/GCS Snapshot Synchronization**:
  - Remote cloud cache store integration for enterprise build runners supporting local filesystem, HTTP REST, and AWS S3 / GCS with native SigV4 signing.
- [x] **LLM-Assisted SAST Exploit Verification & Auto-PoC Synthesizer**:
  - Formal constraint solver generating deterministic HTTP replay curl commands, Python scripts, and JUnit test PoCs for verified taint paths.
- [x] **eBPF Runtime Kernel Observability & Dynamic Security Policy Engine**:
  - Linux eBPF tracepoint probe generator monitoring syscall invocations (`execve`, `openat`, `connect`, `mprotect`) with bpftrace, Cilium Tetragon, and libbpf C code.

---

## Q2 2028 - Milestone 2.3 (Cryptographic Attestation & Runtime Sandboxing) - Complete
- [x] **CycloneDX v1.5 & SPDX v3.0 Cryptographic VEX Attestation**:
  - Machine-readable vulnerability exploitability exchange (VEX) attestation with in-toto DSSE Ed25519/ECDSA cryptographic signing.
- [x] **WebAssembly (WASM) Sandbox Runtime Policy Verification**:
  - Memory bounds verification, WASI capability sandboxing, and host AST security audits for polyglot microservice extensions.
- [x] **Autonomous CI/CD Automated PR Review Bot**:
  - Native pull request diff reviewer commenting directly on PR changes with inline AST diagnostic annotations and automated patch suggestions.

---

## Q3 2028 - Milestone 2.4 (Virtual Threads, Concurrency & Automated Refactoring) - Complete
- [x] **Java 21 Virtual Threads & Structured Concurrency Race Hazard Analyzer**:
  - AST detection of pinned carrier threads in `synchronized` blocks and methods (`LOOM-SEC-001`), unconfined thread-local state leakage (`LOOM-SEC-002`), cooperative cancellation hazards in `StructuredTaskScope` (`LOOM-SEC-003`), and shared mutable collection data race hazards (`LOOM-SEC-004`).
- [x] **OpenRewrite Autonomous Security Recipe Runner & Semantic Refactoring**:
  - Declarative AST recipe transformer generating multi-file architectural refactoring migrations across Jakarta EE namespace transitions, Spring Security 6 deprecations, cryptographic modernizations (MD5/DES to SHA-256/AES-GCM), parameterized logging, and OWASP XXE mitigations with unified diff export (`--rewrite-recipe`, `--rewrite-dry-run`, `--rewrite-apply`, `--rewrite-patch`).
- [x] **Multi-Architecture GraalVM Native Image & JNI Memory Safety Verifier**:
  - Static audit of GraalVM native image reflection descriptors (`GRAAL-SEC-001`), Java 22+ Panama Foreign Function & Memory (FFM) API unbounded memory segment reinterpretation (`FFM-SEC-001`) and use-after-free hazards (`FFM-SEC-002`), and legacy JNI unchecked buffer boundary exposure (`JNI-SEC-001`).

---

## Q4 2028 - Milestone 2.5 (AI Model Deserialization, Post-Quantum Cryptography & SBOM Reachability) - Complete
- [x] **AI/ML Model Deserialization & ONNX / TorchScript Security Auditor**:
  - Static AST and manifest auditing (`src/aiml/aiml_model_auditor.mjs`) for Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java, and PMML model loading routines detecting unverified model weights (`AIML-SEC-001`), unverified custom operator DLL/SO execution (`AIML-SEC-002`), remote model repository SSRF (`AIML-SEC-003`), and unbounded tensor buffer allocations (`AIML-SEC-004`).
- [x] **Post-Quantum Cryptography (PQC) & NIST FIPS 203/204 Migration Validator**:
  - AST analysis detecting classical public-key cryptography (RSA-2048/4096, ECDSA, ECDH) and validating migration readiness to NIST post-quantum cryptographic standards (ML-KEM / CRYSTALS-Kyber and ML-DSA / CRYSTALS-Dilithium) in Bouncy Castle and Java 24+ security providers (`PQC-SEC-001` through `PQC-SEC-004`).
- [x] **Supply Chain SBOM VEX Graph & Continuous Dependency Firewall**:
  - Graph-based dependency reachable path verification correlating Maven/Gradle transitive dependency trees with static call-graph call-paths to determine whether high-severity CVE vulnerable methods are actively invocable from application code (`FW-SEC-001` through `FW-SEC-004`).

---

## Q1 2029 - Milestone 2.6 (AOT Cache State, Reactive Stream Security & HSM Key Lifecycle) - Complete
- [x] **Java 25 Ahead-of-Time (AOT) Cache & Class Pre-Initialization Verifier**:
  - Static AST and configuration auditing (`src/aot/aot_cache_verifier.mjs`, `AotCacheVerifier`) for Project Leyden CDS / Java 25 AOT heap archives detecting mutable secrets cached in native static memory (`AOT-SEC-001`), PRNG seed pre-baking (`AOT-SEC-002`), dynamic runtime host state capture (`AOT-SEC-003`), and insecure Leyden AOT configuration flags (`AOT-SEC-004`).
- [x] **Jakarta REST & MicroProfile Reactive Security Stream Verifier**:
  - Reactive endpoint and stream pipeline auditor (`src/reactive/reactive_stream_verifier.mjs`, `ReactiveStreamVerifier`) covering Project Reactor (Flux/Mono), SmallRye Mutiny (Multi/Uni), RxJava 3, and Jakarta REST SSE for unbounded SSE backpressure DoS (`REAC-SEC-001`), reactive context propagation leaks across thread hops (`REAC-SEC-002`), silent reactive error swallowing & security bypass (`REAC-SEC-003`), and unmetered stream ingestion (`REAC-SEC-004`).
- [x] **Hardware Security Module (HSM) & PKCS#11 Native Key Lifecycle Auditor**:
  - Static auditor (`src/hsm/hsm_key_auditor.mjs`, `HsmKeyAuditor`) inspecting SunPKCS11 configuration files and ASTs across Cloud HSMs (AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM) for plaintext PIN / slot password exposure (`HSM-SEC-001`), unclosed token sessions and concurrent session handle reuse (`HSM-SEC-002`), insecure key generation attributes (`CKA_EXTRACTABLE=true`, `CKA_SENSITIVE=false`, disabling FIPS mode) (`HSM-SEC-003`), and silent software keystore fallback upon token failure (`HSM-SEC-004`).

---

## Q2 2029 - Milestone 2.7 (Zero-Trust Workload Identity, Off-Heap Memory Profiler & GraalVM Polyglot Isolation) - Complete
- [x] **Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS SAN Verifier**:
  - Static AST and SPIRE configuration auditor (`src/spiffe/spiffe_workload_verifier.mjs`, `SpiffeWorkloadVerifier`) validating SPIFFE ID format, X.509 SVID Subject Alternative Name (SAN) verification in custom TrustManagers, automated trust bundle rotation, and JWT-SVID audience constraint checking across gRPC and Spring Security mTLS channels (`SPIFFE-SEC-001` through `SPIFFE-SEC-004`).
- [x] **Real-time Memory Profiler & Off-Heap Netty ByteBuf Leak Detector**:
  - Static AST and Netty configuration auditor (`src/netty/netty_leak_detector.mjs`, `NettyLeakDetector`) detecting unreleased incoming `ByteBuf` instances in Netty channel handlers (`NETTY-SEC-001`), insecure leak detection levels set to DISABLED or SIMPLE in production (`NETTY-SEC-002`), unbounded direct buffer allocations in hot event loops (`NETTY-SEC-003`), and use-after-free or double-free reference counting hazards (`NETTY-SEC-004`).
- [x] **GraalVM Substrate VM Polyglot Context Isolation Auditor**:
  - Security auditor (`src/polyglot/polyglot_isolation_auditor.mjs`, `PolyglotIsolationAuditor`) inspecting GraalVM Polyglot `Context.Builder` options, host reflective access via `HostAccess.ALL` (`POLY-SEC-001`), excessive guest privileges (`allowAllAccess`, `allowNativeAccess`, `allowCreateProcess`, `allowIO`) (`POLY-SEC-002`), missing resource limits, statement limits or timeouts on guest script execution (`POLY-SEC-003`), and high-privilege Java host objects injected into script bindings (`POLY-SEC-004`).

---

## Q3 2029 - Milestone 2.8 (Distributed Tracing, Enterprise Kerberos & JCA Providers) - Complete
- [x] **Distributed Tracing W3C TraceContext & Baggage Taint Correlator**:
  - Static and runtime AST auditing (`src/tracing/distributed_trace_auditor.mjs`, `DistributedTraceAuditor`) for OpenTelemetry Java SDK and W3C `traceparent` / `tracestate` baggage propagation, unescaped baggage header injection (`TRACE-SEC-001`), untruncated span attribute memory DoS (`TRACE-SEC-002`), sensitive credential leakages into distributed span attributes (`TRACE-SEC-003`), and unvalidated upstream traceparent spoofing (`TRACE-SEC-004`).
- [x] **Enterprise Kerberos / SPNEGO Ticket Replay & GSS-API Credential Auditor**:
  - Security inspection (`src/kerberos/kerberos_gss_auditor.mjs`, `KerberosGssAuditor`) of Java GSS-API (`GSSContext`), JAAS `Krb5LoginModule`, and Spring Security Kerberos extensions, detecting disabled replay cache in code and `krb5.conf` (`KERB-SEC-001`), missing mutual authentication (`KERB-SEC-002`), unconstrained credential delegation (`KERB-SEC-003`), and weak encryption types / excessive ticket lifetimes in `krb5.conf` (`KERB-SEC-004`).
- [x] **Java Cryptography Architecture (JCA) Custom Security Provider Integrity Verifier**:
  - Verification of custom `java.security.Provider` registrations, SPI implementations, and `java.security` properties (`src/jca/jca_provider_verifier.mjs`, `JcaProviderVerifier`) detecting unverified custom provider position 1 hijacking (`JCA-SEC-001`), missing runtime JAR code signing and CodeSource certificate verification (`JCA-SEC-002`), timing side-channel byte comparisons in `SignatureSpi` and `CipherSpi` (`JCA-SEC-003`), and insecure IV/nonce generation (`JCA-SEC-004`).

---

## Q4 2029 - Milestone 2.9 (JFR Telemetry, OAuth 2.1 DPoP Token Binding & Secret Zeroization) - Complete
- [x] **Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Leak Verifier**:
  - Static AST and JFC configuration auditor (`src/jfr/jfr_event_auditor.mjs`, `JfrEventAuditor`) for OpenJDK Java Flight Recorder (`jdk.jfr.Event`) custom event publishers detecting sensitive credential, PII, and decryption key emission into continuous buffers (`JFR-SEC-001`), unbounded event buffer allocations under high throughput (`JFR-SEC-002`), unauthenticated JMX flight recording trigger vulnerabilities (`JFR-SEC-003`), and insecure JFC disk profiles with unrestricted file paths (`JFR-SEC-004`).
- [x] **Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding Auditor**:
  - Security inspection (`src/oauth/dpop_mtls_auditor.mjs`, `DpopMtlsAuditor`) of Spring Security OAuth 2.0 / Nimbus SDK implementations enforcing Demonstrating Proof-of-Possession (DPoP - RFC 9449) and Certificate-Bound Access Tokens (RFC 8705), detecting missing token binding validation (`OAUTH-SEC-001`), DPoP proof replay vulnerabilities via non-monotonic thumbprint verification or missing JTI replay cache (`OAUTH-SEC-002`), authorization code injection & insecure PKCE configuration (`OAUTH-SEC-003`), and insecure client credentials flow (`OAUTH-SEC-004`).
- [x] **Static Secret Zeroization & JVM Native Heap Scavenging Security Verifier**:
  - Static AST verification (`src/memory/secret_zeroization_verifier.mjs`, `SecretZeroizationVerifier`) detecting immutable `String` usage for passwords and cryptographic keys instead of `char[]` or zeroizable off-heap segments (`ZERO-SEC-001`), missing `Arrays.fill(..., (char)0)` wiping in finally blocks (`ZERO-SEC-002`), static or singleton secret array persistence (`ZERO-SEC-003`), and unsafe secret stringification / logging leaks (`ZERO-SEC-004`).

---

## Q1 2030 - Milestone 3.0 (Bouncy Castle OpenPGP, JNI Pointer Safety & Modern Security Architecture) - Complete
- [x] **Bouncy Castle OpenPGP & Signed Detached Armor Cryptographic Verifier**:
  - Static AST and detached signature verification for Java Bouncy Castle PGP (`org.bouncycastle.openpgp`), detecting unverified signature subkey expiration (`PGP-SEC-001`), weak SHA-1 / MD5 digest algorithms in signature calculation (`PGP-SEC-002`), missing keyring integrity verification (`PGP-SEC-003`), and uncompressed / cleartext Armor ASCII packet injection (`PGP-SEC-004`).
- [x] **Java Native Interface (JNI) Boundary Sanitization & Raw Pointer Safety Auditor**:
  - Cross-language boundary AST analysis verifying JNI method bindings (`native` methods and companion C/C++ exports), detecting unvalidated array pointer offset math (`JNI-SEC-001`), missing `ReleaseByteArrayElements` / `ReleaseStringUTFChars` critical release calls causing native memory leaks (`JNI-SEC-002`), unchecked exception states (`ExceptionCheck()` / `ExceptionClear()`) prior to native return (`JNI-SEC-003`), and untrusted shared library loading (`JNI-SEC-004`).
- [x] **Java Security Manager Deprecation & Modern SM-Free Security Architecture Verifier**:
  - Migration analyzer auditing codebases for deprecated `System.setSecurityManager()`, `AccessController.doPrivileged()`, and custom `SecurityManager` implementations (JEP 411 / JEP 486 in Java 24/25), detecting deprecated SM usage (`SM-MIG-001`), privilege escalation bypasses (`SM-SEC-002`), deficiency of in-process SecurityManager without OS container sandboxing (`SM-SEC-003`), and synthesizing modern OpenRewrite migration recipes (`SM-SEC-004`).

---

## Q2 2030 - Milestone 3.1 (HTTP/2 Rapid Reset, JSON Parser Bombs & Cloud SDK SSRF) - Complete
- [x] **Java HTTP/2 & HTTP/3 Rapid Reset (CVE-2023-44487) & Stream Multiplexing DoS Auditor**:
  - Static AST and server configuration auditor for Netty, Undertow, Jetty, Tomcat, and Spring Boot HTTP/2 stream settings, detecting vulnerable stream reset handling without reset limits (`H2-SEC-001`), unbounded concurrent streams (`H2-SEC-002`), HPACK decompression bombs (`H2-SEC-003`), and CONTINUATION frame flood vulnerabilities (`H2-SEC-004`).
- [x] **Jakarta JSON Processing (JSON-P) & JSON-B Infinite Recursion & Parser Bomb Verifier**:
  - Static AST auditor for Jakarta JSON Processing, Jackson, and Gson, detecting unbounded recursive deserialization stack exhaustion (`JSON-SEC-001`), missing max string length or depth limits (`JSON-SEC-002`), polymorphic type deserialization bypass (`JSON-SEC-003`), and BigDecimal parsing CPU exhaustion (`JSON-SEC-004`).
- [x] **AWS SDK v2 & Azure Identity Cloud Credential IMDSv1 SSRF & STS Session Hijack Auditor**:
  - Security inspection of Java cloud SDK integrations (AWS SDK for Java v2, Azure SDK for Java, GCP Google Auth Library), detecting legacy IMDSv1 fallback without hop-limit enforcement (`CLOUD-SEC-001`), missing assume-role external IDs (`CLOUD-SEC-002`), unrotated STS temporary credentials in thread-local storage (`CLOUD-SEC-003`), and permissive default credential provider chains (`CLOUD-SEC-004`).

---

## Q3 2030 - Milestone 3.2 (GraphQL Query Depth, Reactive R2DBC & Distributed Trace Logging) - Complete
- [x] **GraphQL Java & Netflix DGS Query Depth & Introspection Directive Injection Auditor**:
  - Static AST and schema auditor for GraphQL Java and Netflix DGS Framework, detecting unbounded query depth and complexity (`GRAPHQL-SEC-001`), introspection queries enabled in production environments (`GRAPHQL-SEC-002`), cyclic fragment recursion DoS (`GRAPHQL-SEC-003`), and field-level authorization directive bypasses (`GRAPHQL-SEC-004`).
- [x] **R2DBC & Reactive Relational Database SQL Injection & Connection Pool Starvation Verifier**:
  - Static AST and reactive pipeline auditor for Spring Data R2DBC, jOOQ reactive, and PostgreSQL/MySQL R2DBC drivers, detecting raw statement interpolation in `DatabaseClient` queries (`R2DBC-SEC-001`), missing backpressure guards on reactive SQL cursors (`R2DBC-SEC-002`), unconstrained reactive connection pool allocation (`R2DBC-SEC-003`), and missing transaction boundary rollbacks on Mono/Flux error cancellations (`R2DBC-SEC-004`).
- [x] **Zipkin & Jaeger B3 Multi-Header Trace Context Injection & Distributed Log Smuggling Verifier**:
  - Security inspection of OpenZipkin Brave and Jaeger B3 propagation implementations, detecting CRLF injection in B3 headers (`B3-SEC-001`), log forgery and injection via untrusted trace identifiers propagated into SLF4J MDC (`B3-SEC-002`), unauthenticated span reporting over plaintext UDP/HTTP endpoints (`B3-SEC-003`), and distributed trace ID spoofing (`B3-SEC-004`).

---

## Q4 2030 - Milestone 3.3 (Message Queue Injection, PKCS#12 KeyStore Tampering & gRPC DoS) - Complete
- [x] **Apache Pulsar & RabbitMQ AMQP Message Routing & Dead Letter Queue Injection Auditor**:
  - Static AST and messaging broker configuration auditor for Apache Pulsar (`PulsarClient`), RabbitMQ (`RabbitTemplate`, `Channel`), and Spring AMQP, detecting routing key injection allowing message misrouting (`AMQP-SEC-001`), unacknowledged dead-letter queue (DLQ) infinite poison pill redelivery loops (`AMQP-SEC-002`), missing end-to-end payload message signature / encryption in multi-tenant namespaces (`AMQP-SEC-003`), and unauthenticated plaintext broker endpoint connection fallback (`AMQP-SEC-004`).
- [x] **Java Cryptography Extension (JCE) Encrypted Private Key & KeyStore PKCS#12 Tampering Verifier**:
  - Static AST and file structure auditor for Java KeyStore (JKS, PKCS#12, BCFKS), detecting weak password-based encryption algorithms (PBEWithSHA1AndRC2_40, PBEWithMD5AndDES) in legacy JKS stores (`KEYSTORE-SEC-001`), missing integrity MAC verification on PKCS#12 key stores (`KEYSTORE-SEC-002`), hardcoded keystore passwords in constructor parameters (`KEYSTORE-SEC-003`), and unclosed / unzeroized `KeyStore.PasswordProtection` instances (`KEYSTORE-SEC-004`).
- [x] **gRPC Java & Protobuf Infinite Message Recursion & Reflection Denial-of-Service Verifier**:
  - Security inspection of gRPC Java servers (`ServerBuilder`), Protobuf 3/4 runtime, and Envoy gRPC bridges, detecting unconstrained max inbound message size (`maxInboundMessageSize(Integer.MAX_VALUE)`) causing OOM DoS (`GRPC-SEC-001`), gRPC Server Reflection (`ProtoReflectionService`) enabled in production profiles exposing private Protobuf schemas (`GRPC-SEC-002`), missing per-RPC deadline / timeout context propagation (`GRPC-SEC-003`), and unvalidated gRPC metadata header injection (`GRPC-SEC-004`).

---

## Q1 2031 - Milestone 3.4 (Actuator Exfiltration, Reactive Redis Locks & Dubbo RPC) - Complete
- [x] **Spring Boot Actuator & Micrometer Prometheus Metrics Exposure & Heap Dump Exfiltration Auditor**:
  - Static AST and configuration auditor for Spring Boot Actuator (`/actuator/heapdump`, `/actuator/env`), detecting unrestricted heap dump endpoint exposure (`ACTUATOR-SEC-001`), unauthenticated actuator endpoints on public web interfaces (`ACTUATOR-SEC-002`), sensitive environment property leakage without key masking (`ACTUATOR-SEC-003`), and Prometheus metrics cardinality explosion DoS (`ACTUATOR-SEC-004`).
- [x] **Redis / Lettuce & Redisson Reactive Distributed Lock Race Condition & Command Injection Verifier**:
  - Static AST and reactive data-flow auditor for Redis clients (Jedis, Lettuce, Redisson), detecting Redis command injection in dynamic keys or EVAL scripts (`REDIS-SEC-001`), distributed lock TTL lease expiration race hazards without watchdog renewal (`REDIS-SEC-002`), missing SSL/TLS in Redis configurations (`REDIS-SEC-003`), and unconstrained reactive Redis pipeline buffer growth (`REDIS-SEC-004`).
- [x] **Apache Dubbo & Hessian2 RPC Remote Code Execution & Serialization Filter Verifier**:
  - Static AST and configuration inspector for Apache Dubbo RPC framework and Hessian2 binary serialization protocol, detecting missing JEP 290 serialization whitelisting (`DUBBO-SEC-001`), exposed unauthenticated Dubbo admin or telnet debugging interfaces (`DUBBO-SEC-002`), generic invoke (`GenericService.$invoke`) reflection gadget injection (`DUBBO-SEC-003`), and plaintext ZooKeeper/Nacos registry coordination fallback (`DUBBO-SEC-004`).

---

## Q2 2031 - Milestone 3.5 (Vault Secrets, Cassandra CQL & Shiro Deserialization) - Complete
- [x] **HashiCorp Vault Java Driver & Transit Secret Engine Token Revocation & Plaintext Leaks Verifier**:
  - Static AST and configuration inspector for Spring Cloud Vault and BetterCloud Vault Java driver, detecting unrotated root/admin tokens in configuration (`VAULT-SEC-001`), missing lease renewal listener causing token expiration failures (`VAULT-SEC-002`), unencrypted plaintext transit secret logging (`VAULT-SEC-003`), and disabled TLS verification (`VAULT-SEC-004`).
- [x] **Apache Cassandra & ScyllaDB CQL Injection & Unbounded Partition Key Range Scan Auditor**:
  - Static AST and reactive data-flow auditor for Datastax Java Driver for Apache Cassandra and Spring Data Cassandra, detecting CQL injection via raw string interpolation without prepared statements (`CASS-SEC-001`), `ALLOW FILTERING` full cluster scan denial-of-service (`CASS-SEC-002`), missing client-to-node TLS encryption (`CASS-SEC-003`), and unpaged unbounded partition key result streaming (`CASS-SEC-004`).
- [x] **Apache Shiro & Spring Security Session Hijacking & RememberMe Deserialization Verifier**:
  - Security verifier for Apache Shiro and Spring Security Session, detecting default or hardcoded AES RememberMe cipher keys allowing deserialization RCE (`SHIRO-SEC-001`), session fixation vulnerabilities missing `migrateSession()` on login (`SHIRO-SEC-002`), URL path pattern traversal bypass (`/resource/..;/admin`) (`SHIRO-SEC-003`), and missing HttpOnly / Secure cookie flags (`SHIRO-SEC-004`).

---

## Q3 2031 - Milestone 3.6 (Service Discovery, Circuit Breakers & Template Sandboxing) - Complete
- [x] **Netflix Eureka & Spring Cloud Consul Service Discovery Registry Tampering & MitM Verifier**:
  - Static AST and configuration inspector for Spring Cloud Netflix Eureka and HashiCorp Consul Discovery, detecting unauthenticated service registry endpoints (`EUREKA-SEC-001`), missing mTLS / HTTPS encryption in service discovery heartbeats (`EUREKA-SEC-002`), instance metadata injection poisoning distributed service routing (`EUREKA-SEC-003`), and unvalidated DNS SRV lookups (`EUREKA-SEC-004`).
- [x] **Resilience4j & Hystrix Circuit Breaker Fallback Injection & Thread Pool Starvation Auditor**:
  - Static AST and reactive data-flow auditor for Resilience4j and Netflix Hystrix, detecting silent fallback swallows masking security failures (`RESIL-SEC-001`), unbounded bulkhead thread pool queue capacity causing host thread starvation (`RESIL-SEC-002`), dynamic user inputs interpolated into circuit breaker metric tags (`RESIL-SEC-003`), and missing retry jitter causing distributed thundering herd DoS (`RESIL-SEC-004`).
- [x] **Apache Velocity & FreeMarker Template Engine Sandboxing & Expression Injection Verifier**:
  - Static AST and configuration verifier for Apache Velocity and FreeMarker, detecting server-side template injection (SSTI) via dynamic template string evaluation (`TEMPLATE-SEC-001`), unsafe FreeMarker `TemplateClassResolver` permitting reflection execution (`TEMPLATE-SEC-002`), unrestricted Velocity resource loader path traversal (`TEMPLATE-SEC-003`), and missing output encoding directives causing persistent cross-site scripting (`TEMPLATE-SEC-004`).

---

## Q4 2031 - Milestone 3.7 (Enterprise Integration, Cloud OIDC & Search Engine Security) - Complete
- [x] **Apache Camel & Spring Integration Dynamic Endpoint Route Injection & Header Tampering Auditor**:
  - Static AST and XML DSL inspector for Apache Camel (`ProducerTemplate`, `EndpointUriFactory`) and Spring Integration (`IntegrationFlow`), detecting unvalidated dynamic recipient list injection allowing arbitrary protocol execution (`CAMEL-SEC-001`), message header injection tampering with routing slips (`CAMEL-SEC-002`), unmarshaling with insecure XML/JSON data formats (`CAMEL-SEC-003`), and unauthenticated JMS/ActiveMQ connection fallbacks (`CAMEL-SEC-004`).
- [x] **Micronaut Security & Keycloak OIDC Token Exfiltration & Replay Attack Verifier**:
  - Security verifier for Micronaut Security and Keycloak Java adapter, detecting missing token expiration clock skew validation (`OIDC-SEC-001`), signature verification disabled with `none` algorithm acceptance (`OIDC-SEC-002`), insecure refresh token rotation allowing token reuse replay attacks (`OIDC-SEC-003`), and permissive CORS allow-origin reflections on auth callback endpoints (`OIDC-SEC-004`).
- [x] **Apache Solr & Elasticsearch Lucene Query Injection & Script Score RCE Verifier**:
  - Static AST and query builder auditor for Apache Solr and Elasticsearch Java API Client, detecting raw Lucene query syntax injection (`SOLR-SEC-001`), dynamic Painless script score interpolation allowing remote code execution (`SOLR-SEC-002`), unconstrained deep pagination memory DoS (`SOLR-SEC-003`), and missing cluster HTTPS/TLS node transport encryption (`SOLR-SEC-004`).

---

## Q1 2032 - Milestone 3.8 (Enterprise Workflow, In-Memory Data Grid & Graph DB Security) - Complete
- [x] **Temporal & Camunda BPMN Workflow State Tampering & Signal Injection Auditor**:
  - Static AST and workflow definition auditor for Temporal Java SDK and Camunda BPMN engines, detecting workflow signal/query injection via unvalidated dynamic signal names (`WORKFLOW-SEC-001`), unauthenticated workflow cluster gRPC/REST transport missing mTLS (`WORKFLOW-SEC-002`), unbounded workflow history event cardinality DoS (`WORKFLOW-SEC-003`), and untrusted custom payload DataConverter deserialization (`WORKFLOW-SEC-004`).
- [x] **Apache Ignite & Hazelcast In-Memory Data Grid (IMDG) Remote Code Execution & Cleartext Cache Verifier**:
  - Static AST and cluster configuration inspector for Apache Ignite and Hazelcast IMDG, detecting insecure peer class loading allowing remote code execution in distributed compute grids (`IMDG-SEC-001`), missing in-transit TLS encryption across cluster members and client topologies (`IMDG-SEC-002`), hardcoded cluster group credentials and static discovery IP joins (`IMDG-SEC-003`), and unauthenticated REST/SQL management interfaces (`IMDG-SEC-004`).
- [x] **Neo4j & Apache TinkerPop Gremlin Graph Query Injection & Traversal Bomb Auditor**:
  - Static AST and query builder auditor for Neo4j Cypher and Apache TinkerPop Gremlin, detecting raw Cypher/Gremlin query string interpolation injection (`GRAPH-SEC-001`), unbounded graph traversal depth and combinatorial explosion DoS (`GRAPH-SEC-002`), missing Bolt protocol TLS encryption in driver configuration (`GRAPH-SEC-003`), and APOC procedure execution sandbox escapes (`GRAPH-SEC-004`).

---

## Q2 2032 - Milestone 3.9 (Streaming State, Cloud Object Storage & Message Poison Pill) - Complete
- [x] **Apache Flink & Spark Streaming State Store Deserialization & Checkpoint Tampering Auditor**:
  - Static AST and streaming state backend inspector for Apache Flink (`StateBackend`, `ValueStateDescriptor`) and Apache Spark Structured Streaming (`StateStoreProvider`), detecting unsafe Kryo or Java serialization without type registration (`STREAM-SEC-001`), unencrypted state store checkpoints and savepoints in distributed storage (`STREAM-SEC-002`), unvalidated state evolution and schema migration injection (`STREAM-SEC-003`), and unbounded RocksDB native off-heap memory consumption DoS (`STREAM-SEC-004`).
- [x] **MinIO & AWS S3 Java SDK Presigned URL Exfiltration & Insecure Object ACL Auditor**:
  - Static AST and client builder verifier for MinIO Java Client (`MinioClient`) and AWS SDK v2 S3 (`S3Client`, `S3Presigner`), detecting excessive presigned URL expiration lifetimes and unrestricted HTTP methods (`S3-SEC-001`), insecure object ACL permissions granting public read/write access (`S3-SEC-002`), missing server-side encryption (SSE-S3 / SSE-KMS) enforcement (`S3-SEC-003`), and unvalidated S3 bucket path traversal / overwrite hazards (`S3-SEC-004`).
- [x] **Apache Pulsar & RabbitMQ Dead Letter Queue (DLQ) Poison Pill & Replay Storm Verifier**:
  - Static AST and consumer policy auditor for Apache Pulsar (`ConsumerBuilder`, `DeadLetterPolicy`) and Spring RabbitMQ (`SimpleMessageListenerContainer`, `RepublishMessageRecoverer`), detecting unhandled consumer poison pill infinite redelivery loops (`QUEUE-SEC-001`), missing DLQ retention limits causing broker storage exhaustion (`QUEUE-SEC-002`), unauthenticated message replay storms without deduplication (`QUEUE-SEC-003`), and unencrypted cleartext payload forwarding to secondary queues (`QUEUE-SEC-004`).

---

## Q3 2032 - Milestone 3.10 (API Gateway, Fault Tolerance & Distributed Lock Security) - Complete
- [x] **Envoy & Spring Cloud Gateway Route Filter Injection & Header Smuggling Auditor**:
  - Static AST and YAML gateway route configuration inspector for Spring Cloud Gateway (`RouteLocatorBuilder`, `GatewayFilter`) and Envoy Proxy Java control plane, detecting dynamic URI route definition injection (`GATEWAY-SEC-001`), HTTP hop-by-hop header smuggling and X-Forwarded-* header spoofing (`GATEWAY-SEC-002`), missing route rate limiter filters causing backend cluster starvation (`GATEWAY-SEC-003`), and CORS filter misconfigurations on proxy ingress (`GATEWAY-SEC-004`).
- [x] **Quarkus & Helidon MicroProfile Fault Tolerance Timeout & Thread Bulkhead Leak Verifier**:
  - Static AST and annotation auditor for MicroProfile Fault Tolerance (`@Timeout`, `@Bulkhead`, `@CircuitBreaker`, `@Fallback`, `@Retry`) in Quarkus and Oracle Helidon, detecting missing fallback methods or raw exception leakage (`FAULT-SEC-001`), thread pool bulkhead queue exhaustion without rejection handlers (`FAULT-SEC-002`), infinite retry loops on non-transient security authorization exceptions (`FAULT-SEC-003`), and circuit breaker metrics tag injection (`FAULT-SEC-004`).
- [x] **Apache Geode & GemFire Distributed Lock Eviction & Cache Injection Auditor**:
  - Static AST and configuration inspector for Apache Geode / VMware GemFire (`ClientCache`, `Region`, `DistributedLockService`), detecting raw OQL query string concatenation injection (`GEODE-SEC-001`), unauthenticated JMX management console exposure (`GEODE-SEC-002`), missing in-transit SSL/TLS encryption across cluster peer locators and cache servers (`GEODE-SEC-003`), and unconstrained distributed lock leasing without automatic release watchdog (`GEODE-SEC-004`).

---

## Q4 2032 - Milestone 3.11 (Event Streaming CDC, Batch Orchestration & Lakehouse Security) - Complete
- [x] **Apache Kafka Streams & Debezium CDC Schema Registry Poisoning & Avro Deserialization Auditor**:
  - Static AST and configuration inspector for Apache Kafka Streams (`Topology`, `StreamsBuilder`) and Debezium CDC connectors, detecting untrusted Avro/Protobuf schema evolution and reflection deserialization (`KAFKA-SEC-001`), missing mTLS / SASL_SCRAM authentication on broker and Schema Registry clients (`KAFKA-SEC-002`), plaintext topic state store changelogs without encryption (`KAFKA-SEC-003`), and unbounded RocksDB/processor topology state stores causing disk exhaustion (`KAFKA-SEC-004`).
- [x] **Jakarta Batch (JSR 352) & Spring Batch Job Parameter Injection & Chunk Commit Auditor**:
  - Static AST and XML/Java DSL verifier for Spring Batch (`JobBuilder`, `StepBuilder`) and Jakarta Batch (`JobOperator`), detecting dynamic job parameter concatenation in SQL/item reader queries (`BATCH-SEC-001`), missing chunk commit intervals or unbounded skip/retry fault tolerance limits (`BATCH-SEC-002`), unencrypted job execution context persistence of sensitive credentials (`BATCH-SEC-003`), and unauthenticated remote job launch endpoints (`BATCH-SEC-004`).
- [x] **Apache Iceberg & Delta Lake JVM Table Format Credential Vending & Partition Path Traversal Auditor**:
  - Static AST and catalog inspector for Apache Iceberg (`Catalog`, `HadoopTables`, `RESTCatalog`) and Delta Lake JVM engine, detecting static cloud storage credentials leaked in table metadata or catalog properties (`LAKE-SEC-001`), unvalidated partition spec or snapshot path traversal in table location overrides (`LAKE-SEC-002`), missing TLS/OAuth2 token vending enforcement on REST catalogs (`LAKE-SEC-003`), and unconstrained time-travel / metadata snapshot scans causing driver OOM (`LAKE-SEC-004`).

---

## Q1 2033 - Milestone 3.12 (Workflow DAGs, OLAP SQL & Tokenizer ReDoS) - Complete
- [x] **Apache Airflow Java Client & Dagster Trigger Dynamic DAG Injection & Remote Execution Auditor**:
  - Static AST and configuration auditor for Apache Airflow Java SDK and Dagster Java clients, detecting unvalidated dynamic DAG run configuration injection (`DAG-SEC-001`), missing Airflow experimental/v1 API authentication and unencrypted JWT transport (`DAG-SEC-002`), untrusted task instance XCom variable deserialization (`DAG-SEC-003`), and unbounded batch DAG trigger thread pool exhaustion (`DAG-SEC-004`).
- [x] **Apache Druid & ClickHouse JDBC Dynamic SQL Concatenation & Vector Scan Memory DoS Auditor**:
  - Static AST and reactive data-flow verifier for Apache Druid SQL and ClickHouse JDBC drivers, detecting raw ingestion spec or SQL query concatenation (`OLAP-SEC-001`), unbounded vector query batch sizes and unpaged segment scans causing driver/broker OOM (`OLAP-SEC-002`), unauthenticated native Druid coordinator/overlord console exposure (`OLAP-SEC-003`), and missing TLS encryption on ClickHouse native TCP/HTTP ports (`OLAP-SEC-004`).
- [x] **OpenSearch & Apache Lucene Custom Tokenizer Bytecode Sandboxing & Regex ReDoS Auditor**:
  - Static AST and plugin security auditor for OpenSearch / Lucene custom token filters, script analyzers, and query builders, detecting catastrophic backtracking polynomial ReDoS in regex tokenizers (`SEARCH-SEC-005`), unconstrained byte array allocations in custom Lucene TokenFilter buffers (`SEARCH-SEC-006`), custom plugin classloading escapes bypassing OpenSearch Java Security Manager sandboxes (`SEARCH-SEC-007`), and unauthenticated OpenSearch cluster transport coordinator communication (`SEARCH-SEC-008`).

---

## Q2 2033 - Milestone 3.13 (APM Instrumentation, Distributed Query Engines & MQTT Messaging) - Complete
- [x] **Apache Pinpoint & SkyWalking APM Agent Bytecode Instrumentation & Class Injection Auditor**:
  - Static AST and Java agent manifest inspector for Apache Pinpoint and Apache SkyWalking APM Java agents (`ByteBuddy`, `ClassFileTransformer`, `AgentBuilder`), detecting unvalidated dynamic bytecode injection into bootstrap classloaders (`APM-SEC-001`), missing signature verification on dynamically attached Java agent JARs (`APM-SEC-002`), sensitive HTTP header and SQL parameter exfiltration in distributed trace spans without masking (`APM-SEC-003`), and unauthenticated gRPC/REST collector reporting endpoints (`APM-SEC-004`).
- [x] **Presto & Trino Distributed Query Engine Session Property Injection & Catalog Escape Verifier**:
  - Static AST and client configuration auditor for Presto / Trino Java clients (`TrinoClient`, `ClientSession`), detecting unvalidated session property injection allowing security authorization bypasses (`TRINO-SEC-001`), raw SQL query string interpolation in dynamic catalog/schema queries (`TRINO-SEC-002`), unauthenticated native coordinator HTTP endpoints missing OAuth2/Kerberos authentication (`TRINO-SEC-003`), and unconstrained memory query allocations causing cluster-wide spill-to-disk OOM (`TRINO-SEC-004`).
- [x] **Eclipse Mosquitto & HiveMQ MQTT Client Broker Session Hijacking & Payload Injection Verifier**:
  - Static AST and reactive data-flow verifier for HiveMQ Java Client and Eclipse Paho MQTT (`MqttClient`, `MqttAsyncClient`), detecting unvalidated dynamic topic filter injection (`MQTT-SEC-001`), insecure clean session flags (`cleanSession=false`) causing offline queue memory exhaustion (`MQTT-SEC-002`), unencrypted plaintext broker connections (`tcp://` without TLS on port 1883 instead of 8883) (`MQTT-SEC-003`), and missing message payload signature/authentication in multi-tenant broker fabrics (`MQTT-SEC-004`).

---

## Q3 2033 - Milestone 3.14 (Distributed Storage RPC, Stream Pipelines & Authorization Servers) - Upcoming
- [ ] **Apache Hadoop HDFS & YARN Kerberos Token Delegation & NameNode Traversal Auditor**:
  - Static AST and Hadoop configuration auditor for HDFS `FileSystem` and YARN `RMProxy`, detecting unvalidated HDFS path traversal (`HADOOP-SEC-001`), missing Kerberos authentication / simple auth fallback (`HADOOP-SEC-002`), unbounded delegation token lifetime without renewal limits (`HADOOP-SEC-003`), and unencrypted RPC wire transport (`hadoop.rpc.protection=authentication`) (`HADOOP-SEC-004`).
- [ ] **Apache Beam & Dataflow Pipeline Side-Input Deserialization & Unbounded Window OOM Verifier**:
  - Static AST and pipeline verifier for Apache Beam Java SDK (`Pipeline`, `PCollection`, `Coder`), detecting unsafe custom `SerializableCoder` deserialization without type allowlists (`BEAM-SEC-001`), unbounded global window triggers causing worker OOM (`BEAM-SEC-002`), hardcoded GCP/cloud service account secrets in `PipelineOptions` (`BEAM-SEC-003`), and unvalidated dynamic BigQuery/JDBC sink SQL queries (`BEAM-SEC-004`).
- [ ] **Keycloak Admin Client & Spring Authorization Server PKCE Downgrade & Dynamic Client Registration Auditor**:
  - Static AST and OAuth2 server configuration auditor for Spring Authorization Server (`RegisteredClientRepository`, `OAuth2AuthorizationServerConfigurer`) and Keycloak Admin Client, detecting optional PKCE downgrade vulnerabilities (`requireProofKey=false`) (`AUTHZ-SEC-001`), unauthenticated dynamic OIDC client registration endpoints (`AUTHZ-SEC-002`), wildcard redirect URI prefix matching (`AUTHZ-SEC-003`), and missing JWK set key rotation policies (`AUTHZ-SEC-004`).
