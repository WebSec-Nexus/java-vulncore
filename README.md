# java-vulncore

| [KR 한국어](./docs/locales/README.ko.md) | [US English](./README.md) | [JP 日本語](./docs/locales/README.ja.md) | [CN 简体中文](./docs/locales/README.zh.md) | [ES Español](./docs/locales/README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./docs/locales/README.fr.md) | [DE Deutsch](./docs/locales/README.de.md) | [RU Русский](./docs/locales/README.ru.md) | [SA العربية](./docs/locales/README.ar.md) | [IN हिन्दी](./docs/locales/README.hi.md) |

---

**java-vulncore** is an enterprise-grade, zero-dependency, pure ESM Static Application Security Testing (SAST) and Software Composition Analysis (SCA) audit engine for Java 8 through 21+ and Kotlin 1.9/2.0+ codebases. Engineered from first principles with custom Pratt-precedence Java and Kotlin parsers, Apache Pinpoint & SkyWalking APM Java agent dynamic bytecode instrumentation, JAR signature verification, span secret masking & collector transport auditing (`APM-SEC-001` through `APM-SEC-004`), Presto & Trino distributed query session property injection, catalog SQL interpolation, coordinator authentication & query memory OOM verification (`TRINO-SEC-001` through `TRINO-SEC-004`), Eclipse Mosquitto & HiveMQ MQTT dynamic topic filter injection, persistent offline queue exhaustion, cleartext broker URI & payload authentication verification (`MQTT-SEC-001` through `MQTT-SEC-004`), Apache Airflow Java SDK & Dagster Trigger dynamic DAG run config injection, XCom deserialization & thread pool exhaustion auditing (`DAG-SEC-001` through `DAG-SEC-004`), Apache Druid & ClickHouse JDBC dynamic SQL query concatenation, vector scan memory DoS & TLS auditing (`OLAP-SEC-001` through `OLAP-SEC-004`), OpenSearch & Apache Lucene custom tokenizer bytecode sandboxing, byte buffer allocation & regex ReDoS auditing (`SEARCH-SEC-005` through `SEARCH-SEC-008`), Apache Kafka Streams & Debezium CDC Schema Registry poisoning & Avro reflection deserialization auditing (`KAFKA-SEC-001` through `KAFKA-SEC-004`), Spring & Jakarta Batch (JSR 352) job parameter SQL injection, unbounded skip/retry & credential persistence auditing (`BATCH-SEC-001` through `BATCH-SEC-004`), Apache Iceberg & Delta Lake JVM table format cloud credential vending & partition path traversal auditing (`LAKE-SEC-001` through `LAKE-SEC-004`), Envoy & Spring Cloud Gateway route filter injection & header smuggling auditing (`GATEWAY-SEC-001` through `GATEWAY-SEC-004`), Quarkus & Helidon MicroProfile Fault Tolerance timeout, fallback leakage & bulkhead verification (`FAULT-SEC-001` through `FAULT-SEC-004`), Apache Geode & GemFire distributed lock eviction & OQL cache injection auditing (`GEODE-SEC-001` through `GEODE-SEC-004`), Apache Flink & Spark Streaming state store deserialization & checkpoint tampering auditing (`STREAM-SEC-001` through `STREAM-SEC-004`), MinIO & AWS S3 Java SDK presigned URL exfiltration & insecure object ACL auditing (`S3-SEC-001` through `S3-SEC-004`), Apache Pulsar & RabbitMQ dead letter queue (DLQ) poison pill & replay storm verification (`QUEUE-SEC-001` through `QUEUE-SEC-004`), Temporal & Camunda BPMN workflow state tampering & signal injection auditing (`WORKFLOW-SEC-001` through `WORKFLOW-SEC-004`), Apache Ignite & Hazelcast in-memory data grid (IMDG) remote code execution & cleartext cache verification (`IMDG-SEC-001` through `IMDG-SEC-004`), Neo4j & Apache TinkerPop Gremlin graph query injection & traversal bomb auditing (`GRAPH-SEC-001` through `GRAPH-SEC-004`), Apache Camel & Spring Integration dynamic route injection & header tampering auditing (`CAMEL-SEC-001` through `CAMEL-SEC-004`), Micronaut Security & Keycloak OIDC token exfiltration & replay attack verification (`OIDC-SEC-001` through `OIDC-SEC-004`), Apache Solr & Elasticsearch Lucene query injection & script score RCE verification (`SOLR-SEC-001` through `SOLR-SEC-004`), Netflix Eureka & Spring Cloud Consul service discovery registry tampering & MitM verification (`EUREKA-SEC-001` through `EUREKA-SEC-004`), Resilience4j & Hystrix circuit breaker fallback injection & thread pool starvation auditing (`RESIL-SEC-001` through `RESIL-SEC-004`), Apache Velocity & FreeMarker template engine sandboxing & expression injection verification (`TEMPLATE-SEC-001` through `TEMPLATE-SEC-004`), HashiCorp Vault Java driver & Transit secret engine token revocation & plaintext leak verification (`VAULT-SEC-001` through `VAULT-SEC-004`), Apache Cassandra & ScyllaDB CQL injection & unbounded partition key range scan auditing (`CASS-SEC-001` through `CASS-SEC-004`), Apache Shiro & Spring Security session hijacking & RememberMe deserialization verification (`SHIRO-SEC-001` through `SHIRO-SEC-004`), Apache Pulsar & RabbitMQ AMQP message routing & dead letter queue injection auditing (`AMQP-SEC-001` through `AMQP-SEC-004`), Java Cryptography Extension (JCE) KeyStore & PKCS#12 tampering verification (`KEYSTORE-SEC-001` through `KEYSTORE-SEC-004`), gRPC Java & Protobuf infinite message recursion & reflection denial-of-service verification (`GRPC-SEC-001` through `GRPC-SEC-004`), Spring Boot Actuator & Micrometer Prometheus metrics exposure & heap dump exfiltration auditing (`ACTUATOR-SEC-001` through `ACTUATOR-SEC-004`), Redis / Lettuce & Redisson reactive distributed lock race condition & command injection verification (`REDIS-SEC-001` through `REDIS-SEC-004`), Apache Dubbo & Hessian2 RPC remote code execution & serialization filter verification (`DUBBO-SEC-001` through `DUBBO-SEC-004`), GraphQL Java & Netflix DGS query depth & introspection directive injection auditing (`GRAPHQL-SEC-001` through `GRAPHQL-SEC-004`), Spring Data R2DBC & reactive relational database SQL injection & connection pool starvation verification (`R2DBC-SEC-001` through `R2DBC-SEC-004`), OpenZipkin Brave & Jaeger B3 multi-header trace context injection & distributed log smuggling verification (`B3-SEC-001` through `B3-SEC-004`), Java HTTP/2 & HTTP/3 Rapid Reset (CVE-2023-44487) & Stream Multiplexing DoS auditing (`H2-SEC-001` through `H2-SEC-004`), Jakarta JSON Processing (JSON-P) & JSON-B infinite recursion & parser bomb verification (`JSON-SEC-001` through `JSON-SEC-004`), AWS SDK v2 & Azure Identity cloud credential IMDSv1 SSRF & STS session hijack auditing (`CLOUD-SEC-001` through `CLOUD-SEC-004`), Bouncy Castle OpenPGP & signed detached armor cryptographic verification (`PGP-SEC-001` through `PGP-SEC-004`), Java Native Interface (JNI) boundary sanitization & raw pointer safety auditing (`JNI-SEC-001` through `JNI-SEC-004`), Java Security Manager deprecation & modern SM-free architecture verification (`SM-MIG-001` through `SM-SEC-004`), Java Flight Recorder (JFR) custom event & sensitive telemetry leak verification (`JFR-SEC-001` through `JFR-SEC-004`), Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding auditing (`OAUTH-SEC-001` through `OAUTH-SEC-004`), Static Secret Zeroization & JVM Native Heap Scavenging security verification (`ZERO-SEC-001` through `ZERO-SEC-004`), OpenTelemetry and W3C distributed trace context and baggage taint analysis (`TRACE-SEC-001` through `TRACE-SEC-004`), Enterprise Kerberos / SPNEGO ticket replay and GSS-API security verification (`KERB-SEC-001` through `KERB-SEC-004`), Java Cryptography Architecture (JCA) custom provider registration and SPI integrity auditing (`JCA-SEC-001` through `JCA-SEC-004`), Zero-Trust SPIFFE/SPIRE workload identity and mTLS SAN verification (`SPIFFE-SEC-001` through `SPIFFE-SEC-004`), real-time memory profiler and off-heap Netty ByteBuf leak detection (`NETTY-SEC-001` through `NETTY-SEC-004`), GraalVM Substrate VM Polyglot context isolation auditing (`POLY-SEC-001` through `POLY-SEC-004`), Java 25 Ahead-of-Time (AOT) cache and class pre-initialization auditing (`AOT-SEC-001` through `AOT-SEC-004`), Jakarta REST & MicroProfile reactive security stream verification (`REAC-SEC-001` through `REAC-SEC-004`), Hardware Security Module (HSM) and SunPKCS11 native key lifecycle auditing (`HSM-SEC-001` through `HSM-SEC-004`), AI/ML deep learning model deserialization and tensor memory auditing (`AIML-SEC-001` through `AIML-SEC-004`), Post-Quantum Cryptography (PQC) and NIST FIPS 203/204/205 migration validation (`PQC-SEC-001` through `PQC-SEC-004`), supply chain SBOM reachability analysis and continuous dependency firewall (`FW-SEC-001` through `FW-SEC-004`), Java 21 Project Loom virtual threads and Structured Concurrency race hazard analysis (`LOOM-SEC-001` through `LOOM-SEC-004`), OpenRewrite autonomous declarative security recipe migrations (Jakarta EE, Spring Security 6, crypto modernization, parameterized logging, OWASP XXE), multi-architecture GraalVM native image descriptor inspection and Java 22+ Panama Foreign Function & Memory (FFM) / JNI memory safety verification, machine-readable vulnerability exploitability exchange (VEX) attestation for CycloneDX v1.5 and SPDX v3.0 with in-toto DSSE Ed25519/ECDSA cryptographic signing, WebAssembly (.wasm) sandbox runtime policy verification and WASI capability isolation, autonomous CI/CD pull request review bot with inline AST diagnostics and automated remediation suggestions, high-performance multi-threaded worker pool, enterprise monorepo cross-module taint graph, cloud-native microservices distributed taint tracing (OpenFeign, gRPC, Kafka, RabbitMQ), Android Manifest & component security auditor, dynamic DAST fuzzing seed and Jazzer harness generator, distributed CI cache with AWS S3 / GCS SigV4 synchronization, SAST exploit verification with automated curl / Python / JUnit PoC synthesis, Linux eBPF kernel observability and Cilium Tetragon runtime policy generator, real-time OSV live advisory streaming with cryptographic offline snapshots, SARIF baseline suppression triage store with location drift resilience, inter-procedural taint propagation for Spring MVC, Jakarta EE, Quarkus, and Micronaut, native Language Server Protocol (LSP v3.17) daemon, and automated remediation patch generation.

```
[Node.js >= 18.0.0]  [Zero External Dependencies]  [OWASP Top 10 (2026 Compliant)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[Flink & Spark Streaming]  [MinIO & AWS S3 Storage]  [Pulsar & RabbitMQ DLQ]
[Temporal & Camunda Workflow]  [Ignite & Hazelcast IMDG]  [Neo4j & Gremlin Graph]
[Apache Camel Route & Header Auditor]  [Micronaut & Keycloak OIDC]  [Solr & ES Injection]
[Netflix Eureka & Consul Verifier]  [Resilience4j Circuit Breaker]  [Velocity & FreeMarker SSTI]
[HashiCorp Vault & Transit Verifier]  [Cassandra CQL & Scan Auditor]  [Apache Shiro & Session Auditor]
[AMQP & Pulsar Message Routing]  [KeyStore PKCS#12 Verifier]  [gRPC DoS Inspector]
[Spring Actuator & Micrometer]  [Redis Lock Race & Injection]  [Dubbo RPC Deserialization]
[GraphQL Query Depth Auditor]  [R2DBC Reactive SQLi Verifier]  [Zipkin & Jaeger B3 Tracing]
[HTTP/2 Rapid Reset Auditor]  [Jakarta JSON Parser Bomb]  [Cloud SDK IMDSv1 SSRF]
[OpenPGP Cryptographic Verifier]  [JNI Boundary Safety]  [SecurityManager Migration]
[JFR Telemetry Leak Verifier]  [OAuth 2.1 DPoP & MTLS]  [Secret Zeroization Verifier]
[W3C Distributed Tracing]  [Kerberos SPNEGO Replay]  [JCA Provider Integrity]
[Zero-Trust SPIFFE/SPIRE]  [Netty ByteBuf Leak Detector]  [GraalVM Polyglot Isolation]
[Project Leyden AOT Cache Security]  [Reactive Stream Verifier]  [HSM PKCS#11 Key Lifecycle]
[AI/ML Model Deserialization]  [NIST FIPS 203/204 PQC]  [Dependency Firewall & VEX Graph]
[Project Loom Virtual Threads]  [OpenRewrite Security Recipes]  [Panama FFM & GraalVM Safety]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [WebAssembly Sandbox Policy]  [Autonomous PR Review Bot]
[Kotlin 1.9/2.0+ AST]  [Android Manifest Auditor]  [Cloud Microservices Taint]
[DAST Fuzzing Seed Generator]  [Distributed CI S3/GCS Cache]  [Exploit Verification PoCs]
[eBPF Runtime Observability & Tetragon]  [Multi-Threaded Worker Pool]  [Cross-Module Taint Graph]
[OSV Advisory Stream]  [SARIF Baseline & Triage Store]  [LSP v3.17 Daemon]  [License: MIT]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 Math Engine]  [Persistent SHA-256 AST Cache]
```

---

<details>
<summary><b>Architectural Topology & Framework Engine</b></summary>

```
Java & Kotlin Source Code / Android Manifests / Build Manifests
        │
        ├── [1] Lexical Stream Analysis (JavaLexer & KotlinLexer)
        │       ├─ Tokenization (Unicode Escapes, Annotations, Text Blocks """...""", String Templates)
        │       └─ Modern Kotlin Grammar (classes, interfaces, extension fun, lambdas, soft keywords)
        │
        ├── [2] AST Syntactic Reconstruction (JavaAstParser & KotlinParser)
        │       ├─ Java 8-21+ Pratt Precedence (Records, Sealed Classes, Pattern Matching instanceof)
        │       └─ Kotlin 1.9/2.0+ AST Nodes (Extension Functions, Data Classes, When Expressions)
        │
        ├── [3] Distributed Concurrent Scanning (WorkerPool & scan_worker.mjs)
        │       ├─ Multi-Threaded Worker Pool via node:worker_threads (--threads <N>)
        │       ├─ Batch Queue Throttling, Zero-Zombie Process Termination & Sequential Fallback
        │       └─ Persistent SHA-256 AST Incremental Cache (AstCache)
        │
        ├── [4] Android Security & Manifest Subsystem (ManifestAuditor & AndroidSecurityRules)
        │       ├─ AndroidManifest.xml Static Audit (Exported Components, Deeplink autoVerify, Flags)
        │       ├─ WebView Security (addJavascriptInterface, universal file access, SSL validation bypass)
        │       └─ Storage & IPC Audits (MODE_WORLD_READABLE, mutable PendingIntent)
        │
        ├── [5] Cloud-Native Microservices Subsystem (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Spring Cloud OpenFeign Interface Mapping (@FeignClient -> @RestController)
        │       ├─ gRPC Protobuf Stubs & Service Handlers (extends ...ImplBase)
        │       ├─ Event-Driven Message Bus Tracking (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ Cross-Service Distributed Taint Flow Propagation (--microservices)
        │
        ├── [6] Enterprise Monorepo & Framework Analysis (MonorepoGraph & CallGraph)
        │       ├─ Maven <modules> & Gradle include Discovery (Multi-Module Topology)
        │       ├─ Cross-Module Call Graph Linkage & Inter-Module Taint Propagation
        │       ├─ CDI Injection Bean Graphing (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Quarkus RESTEasy Reactive & Micronaut HTTP Controllers
        │       └─ GraalVM Native-Image Reflection Configuration Audit (reflect-config.json)
        │
        ├── [7] Inter-Procedural Taint & Gadget Engine (TaintEngine & GadgetChainAnalyzer)
        │       ├─ Sources (@RequestParam, @PathVariable, @RequestBody, @RestQuery, @QueryValue)
        │       ├─ Sinks (InitialContext, Runtime.exec, Statement.executeQuery, SpEL, URL, ZipEntry)
        │       ├─ Deserialization Gadget Chain Heuristics (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ StringBuilder & Data-Flow Variable Propagation
        │       └─ Sanitizer Boundary Checks (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12 Core Security Rules & Android Rules (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, Deserialization, Command Injection, SQLi, SpEL, SSRF, XXE, WebView, Intents...
        │
        ├── [9] Dynamic DAST Fuzzing Seed Generator (FuzzSeedGenerator)
        │       ├─ Automated Jazzer Java Test Harness Generation (fuzzerTestOneInput)
        │       ├─ AFL++ / LibFuzzer Token Dictionaries (.dict)
        │       └─ Concrete Ingestion Seed Payload Synthesis across detected sinks (--generate-seeds)
        │
        ├── [10] Supply Chain Vulnerability Auditor & Live Advisory Stream (ScaEngine & AdvisoryStream)
        │       ├─ Maven pom.xml Recursive Property Interpolation & Dependency Resolution
        │       ├─ Gradle Groovy / Kotlin DSL & gradle.lockfile Parsers
        │       ├─ Live OSV v1 / GHSA Advisory Stream & SHA-256 Cryptographic Offline Snapshots
        │       └─ Dynamic Finding Enrichment & Maven Version Interval Comparator
        │
        ├── [11] SARIF Baseline Suppression & Triage Store (SuppressionStore)
        │       ├─ Persistent Baseline Storage (.sarif-suppressions.json)
        │       ├─ Location Drift Resilience via SHA-256 Line Hashing (lineHash)
        │       └─ Triage Status (accepted, false_positive, mitigated, under_review) & Expiration
        │
        ├── [12] Distributed CI Cloud Cache (DistributedCache)
        │       ├─ Local Atomic Storage with TTL & LRU Eviction (LocalCacheAdapter)
        │       ├─ HTTP REST Endpoint Client with Bearer Token Authorization (HttpCacheAdapter)
        │       └─ AWS S3 & Google Cloud Storage with Native SigV4 HMAC-SHA256 Signing (S3CacheAdapter)
        │
        ├── [13] SAST Exploit Verification & Auto-PoC Synthesizer (PoCSynthesizer & ConstraintSolver)
        │       ├─ Formal AST Path Condition & Control-Flow Constraint Solver
        │       ├─ Ready-to-Run curl Commands & Raw RFC 7230 HTTP Wire Requests
        │       ├─ Standalone Python Requests Replay Scripts (*_verify.py)
        │       └─ Self-Contained JUnit 5 / SpringBootTest Java Exploitation Test Harnesses
        │
        ├── [14] eBPF Runtime Kernel Observability & Dynamic Policy Engine (EbpfPolicyGenerator)
        │       ├─ Syscall Mappings: execve (Cmd Injection), openat (Traversal), connect (SSRF/JNDI)
        │       ├─ Standalone bpftrace Probes (.bt) with JVM Process Filtering
        │       ├─ Cilium Tetragon Kubernetes TracingPolicy YAML Manifests
        │       └─ Standalone libbpf / BCC C Code (.bpf.c) with Ring Buffer Output
        │
        ├── [15] Cryptographic VEX Attestation (VexAttestation & in-toto DSSE)
        │       ├─ CycloneDX v1.5 VEX & SPDX v3.0 JSON-LD Generation
        │       ├─ in-toto Attestation Specification v1.0 Statement Encapsulation
        │       └─ DSSE Pre-Authentication Encoding (PAE) with Native Ed25519 & ECDSA P-256 Signatures
        │
        ├── [16] WebAssembly Sandbox Policy & Binary Auditor (WasmPolicyAuditor)
        │       ├─ WASM Bytecode Section Inspection (LEB128 varuints, linear memory bounds, WASI imports)
        │       ├─ Java/Kotlin Host AST Rules (unbounded memory, WASI escapes, reflection/JNI leaks, SHA-256 validation)
        │       └─ Least-Privilege WASI Capability Sandboxing Policy Generation (JSON/YAML)
        │
        ├── [17] Autonomous CI/CD PR Review Bot (PrReviewer & PrDiffParser)
        │       ├─ Unified Git Diff Parser (added lines, hunk offsets, diff positions)
        │       ├─ Diff-to-Findings Matcher (introduced vs pre-existing baseline partitioning)
        │       └─ GitHub PR Review API Synthesis with Inline Diagnostic Comments & Patch Suggestions
        │
        ├── [18] Project Loom Virtual Threads & Structured Concurrency Subsystem (VirtualThreadAnalyzer)
        │       ├─ Pinned Carrier Thread Blocking Hazard in Synchronized Scopes (LOOM-SEC-001 / CWE-400)
        │       ├─ Unconfined ThreadLocal State & Context Leakage Under High Concurrency (LOOM-SEC-002 / CWE-488)
        │       ├─ StructuredTaskScope Cooperative Cancellation & Timeout Hazards (LOOM-SEC-003 / CWE-653)
        │       └─ Shared Mutable State & Race Hazards across Virtual Thread Tasks (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] OpenRewrite Semantic Refactoring Subsystem (RecipeRunner & security_recipes.mjs)
        │       ├─ Jakarta EE Namespace Migration (javax.* -> jakarta.*)
        │       ├─ Spring Security 6 Modernization (requestMatchers, lambda DSL)
        │       ├─ Cryptographic Modernization (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Log4j Parameterized Modernization & OWASP XXE Secure Factories
        │       └─ Unified Diff (.patch) Synthesis, Simulated Dry-Run & Safe In-Place Refactoring
        │
        ├── [20] Native Memory & GraalVM Safety Subsystem (NativeMemoryAuditor)
        │       ├─ GraalVM Native Image Reflection Descriptors Audit (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Panama Foreign Function & Memory (FFM) Unbounded Reinterpret (FFM-SEC-001 / CWE-119)
        │       ├─ Panama FFM Confined Arena Use-After-Free & Pointer Arithmetic (FFM-SEC-002 / CWE-416)
        │       └─ Legacy JNI Unchecked Buffer Boundaries & Native Bridge Overflows (JNI-SEC-001 / CWE-120)
        │
        ├── [21] AI/ML Deep Learning Model Security Subsystem (AimlModelAuditor)
        │       ├─ Model Deserialization & Weights Loading Verification (AIML-SEC-001 / CWE-502)
        │       ├─ Custom Operator Dynamic Library Execution (AIML-SEC-002 / CWE-829)
        │       ├─ Remote Model Repository Ingestion & SSRF (AIML-SEC-003 / CWE-918)
        │       └─ Unbounded Tensor Dimensions & Memory Exhaustion (AIML-SEC-004 / CWE-400)
        │
        ├── [22] Post-Quantum Cryptography & NIST FIPS Migration Subsystem (PqcValidator)
        │       ├─ Classical Asymmetric Public-Key Crypto (RSA, ECDSA, ECDH) vs Shor's Algorithm (PQC-SEC-001)
        │       ├─ Pre-Standard Draft Parameter Usage (Kyber/Dilithium -> FIPS 203/204) (PQC-SEC-002)
        │       ├─ Lack of Hybrid Dual-KEM (X25519MLKEM768) in TLS Handshakes (PQC-SEC-003)
        │       ├─ Quantum Downgrade Attack Negotiation Hazard (PQC-SEC-004)
        │       └─ Automated Migration Plan Generator (NIST FIPS 203 ML-KEM & FIPS 204 ML-DSA)
        │
        ├── [23] Continuous Dependency Firewall & VEX Reachability Graph (DependencyFirewall)
        │       ├─ Reachable Known Critical CVE in Static Call Path (FW-SEC-001 / CWE-1395)
        │       ├─ Typosquatting & Malicious Namespace Ingestion (FW-SEC-002 / CWE-1104)
        │       ├─ Unpinned Dynamic & Mutable Snapshot Dependencies (FW-SEC-003 / CWE-829)
        │       ├─ Insecure Plaintext HTTP Repository Mirrors (FW-SEC-004 / CWE-494)
        │       └─ Automated VEX Justification Enrichment (code_not_reachable)
        │
        ├── [24] Project Leyden AOT Cache & Pre-Initialization Verifier (AotCacheVerifier)
        │       ├─ Mutable Secrets & Credentials Baked in Native Heap Archive (AOT-SEC-001 / CWE-312)
        │       ├─ Non-Deterministic Seed / PRNG Pre-Baking in AOT Cache (AOT-SEC-002 / CWE-330)
        │       ├─ Dynamic Runtime Environment State Capture in Static Initializers (AOT-SEC-003 / CWE-488)
        │       └─ Insecure Leyden AOT Cache Configuration & Missing Verification (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Jakarta REST & MicroProfile Reactive Security Stream Verifier (ReactiveStreamVerifier)
        │       ├─ Unbounded / Unbackpressured Reactive Stream & SSE DoS (REAC-SEC-001 / CWE-400)
        │       ├─ Reactive Context Propagation & Security Principal Leakage (REAC-SEC-002 / CWE-488)
        │       ├─ Reactive Error Swallowing & Silent Security Filter Bypass (REAC-SEC-003 / CWE-391)
        │       └─ Reactive Tainted Stream Ingestion without In-Flight Limits (REAC-SEC-004 / CWE-20)
        │
        ├── [26] Hardware Security Module (HSM) & SunPKCS11 Native Key Lifecycle Auditor (HsmKeyAuditor)
        │       ├─ Plaintext PIN / Slot Password Exposure in SunPKCS11 Configuration (HSM-SEC-001 / CWE-798)
        │       ├─ Insecure PKCS#11 Token Session Handling & Handle Reuse (HSM-SEC-002 / CWE-324)
        │       ├─ Disabling FIPS Mode / Insecure Key Attributes CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ Cloud HSM Fallback to Software Keystore on Token Failure (HSM-SEC-004 / CWE-326)
        │
        ├── [27] Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS SAN Subsystem (SpiffeWorkloadVerifier)
        │       ├─ Missing SPIFFE ID / Wildcard SAN in Custom TrustManagers (SPIFFE-SEC-001 / CWE-295)
        │       ├─ Static SVID Credential Caching Lacking Workload API Socket Rotation (SPIFFE-SEC-002 / CWE-324)
        │       ├─ JWT-SVID Audience Bypass & Signature Validation Flaws (SPIFFE-SEC-003 / CWE-287)
        │       └─ Plaintext Transport Fallback on Workload Channel Failure (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Netty ByteBuf Off-Heap Leaks & Memory Profiler Subsystem (NettyLeakDetector)
        │       ├─ Unreleased ChannelHandler Incoming ByteBuf Leaks (NETTY-SEC-001 / CWE-401)
        │       ├─ Insecure Production ResourceLeakDetector Levels (NETTY-SEC-002 / CWE-489)
        │       ├─ Unbounded Direct ByteBuf Allocation in Hot Loops (NETTY-SEC-003 / CWE-770)
        │       └─ Use-After-Free & Double-Free Reference Counting Hazards (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] GraalVM Substrate VM Polyglot Context Isolation Subsystem (PolyglotIsolationAuditor)
        │       ├─ Unrestricted Host Reflective Access via HostAccess.ALL (POLY-SEC-001 / CWE-269)
        │       ├─ Excessive Guest Privileges & Native/Process Access (POLY-SEC-002 / CWE-250)
        │       ├─ Missing Resource Limits & Execution Timeouts on Guest Scripts (POLY-SEC-003 / CWE-400)
        │       └─ High-Privilege Host Object Leakage into Guest Bindings (POLY-SEC-004 / CWE-732)
        │
        ├── [30] Distributed Tracing W3C TraceContext & Baggage Subsystem (DistributedTraceAuditor)
        │       ├─ Unescaped Baggage Header Injection & Context Splitting (TRACE-SEC-001 / CWE-113)
        │       ├─ Untruncated Span Attribute Memory & Cardinality DoS (TRACE-SEC-002 / CWE-400)
        │       ├─ Sensitive Credential & PII Leakage into Span Attributes (TRACE-SEC-003 / CWE-532)
        │       └─ Unvalidated Upstream Traceparent Spoofing & Forgery (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] Enterprise Kerberos / SPNEGO Ticket Replay Subsystem (KerberosGssAuditor)
        │       ├─ Disabled Replay Cache & Kerberos Ticket Replay (KERB-SEC-001 / CWE-294)
        │       ├─ Missing Mutual Authentication & SPNEGO Service Spoofing (KERB-SEC-002 / CWE-287)
        │       ├─ Unconstrained Credential Delegation & Forwarding Hazard (KERB-SEC-003 / CWE-272)
        │       └─ Weak Encryption Types & Excessive Ticket Lifetime in krb5.conf (KERB-SEC-004 / CWE-326)
        │
        ├── [32] JCA Custom Security Provider Integrity Subsystem (JcaProviderVerifier)
        │       ├─ Unverified Custom Provider Position 1 Hijacking (JCA-SEC-001 / CWE-327)
        │       ├─ Missing JAR Code Signing & CodeSource Certificate Checks (JCA-SEC-002 / CWE-347)
        │       ├─ Timing Side-Channel Byte Comparisons in SPI Engines (JCA-SEC-003 / CWE-208)
        │       └─ Insecure Nonce / IV Generation & Static State in CipherSpi (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Java Flight Recorder (JFR) Telemetry Subsystem (JfrEventAuditor)
        │       ├─ Sensitive Credential & PII Leakage in JFR Custom Events (JFR-SEC-001 / CWE-532)
        │       ├─ Unbounded Event Buffer Allocation & Overhead DoS (JFR-SEC-002 / CWE-400)
        │       ├─ Unauthenticated JMX Flight Recording Remote Triggers (JFR-SEC-003 / CWE-306)
        │       └─ Insecure JFC Configuration Profiles & World-Readable Dumps (JFR-SEC-004 / CWE-200)
        │
        ├── [34] Enterprise OAuth 2.1 DPoP & MTLS PoP Subsystem (DpopMtlsAuditor)
        │       ├─ Missing Token Binding & Bearer Acceptance on DPoP Endpoints (OAUTH-SEC-001 / CWE-287)
        │       ├─ DPoP Proof Replay Vulnerabilities & JTI Thumbprint Flaws (OAUTH-SEC-002 / CWE-294)
        │       ├─ Authorization Code Injection & Insecure PKCE Configurations (OAUTH-SEC-003 / CWE-384)
        │       └─ Insecure Client Credentials Flow & Unencrypted Transmission (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] Static Secret Zeroization & Heap Scavenging Subsystem (SecretZeroizationVerifier)
        │       ├─ Immutable String Usage for Cryptographic Keys & Passwords (ZERO-SEC-001 / CWE-244)
        │       ├─ Missing Explicit Arrays.fill Zeroization in Finally Blocks (ZERO-SEC-002 / CWE-14)
        │       ├─ Static & Singleton Secret Array Persistence Across Runtime (ZERO-SEC-003 / CWE-244)
        │       └─ Stringification & Unsafe Logging of Zeroizable Secret Arrays (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] OpenPGP & Signed Detached Armor Cryptographic Subsystem (OpenPgpVerifier)
        │       ├─ Unverified Signature Subkey Expiration & Revocation Status (PGP-SEC-001 / CWE-295)
        │       ├─ Weak MD5 / SHA-1 Digest Algorithms in PGP Signatures (PGP-SEC-002 / CWE-328)
        │       ├─ Missing Master Key Fingerprint Integrity Verification (PGP-SEC-003 / CWE-347)
        │       └─ Unchecked Armored ASCII Streams & Boundary Smuggling (PGP-SEC-004 / CWE-20)
        │
        ├── [37] Java Native Interface (JNI) Boundary Safety Subsystem (JniBoundaryAuditor)
        │       ├─ Unvalidated Array Offset / Length Math in Native Boundary (JNI-SEC-001 / CWE-129)
        │       ├─ Missing JNI Critical Buffer Release Causing Native Leaks (JNI-SEC-002 / CWE-401)
        │       ├─ Unchecked JNI Exception State Prior to Native Return (JNI-SEC-003 / CWE-703)
        │       └─ Untrusted Shared Library Loading & DLL/SO Hijacking (JNI-SEC-004 / CWE-426)
        │
        ├── [38] Java Security Manager Deprecation & Modern Architecture Subsystem (SecurityManagerAuditor)
        │       ├─ Deprecated SecurityManager & doPrivileged Invocation (SM-MIG-001 / CWE-477)
        │       ├─ Privilege Escalation & Bypass in Custom SecurityManager (SM-SEC-002 / CWE-269)
        │       ├─ Deficiency of In-Process SM Without OS Container Sandboxing (SM-SEC-003 / CWE-693)
        │       └─ Synthesized OpenRewrite Modernization Recipe Generation (SM-SEC-004 / CWE-16)
        │
        ├── [39] Java HTTP/2 & HTTP/3 Rapid Reset Subsystem (Http2SecurityAuditor)
        │       ├─ Rapid Reset Stream Cancellation Flood Vulnerability (H2-SEC-001 / CWE-400)
        │       ├─ Unbounded HTTP/2 Concurrent Streams Allocation DoS (H2-SEC-002 / CWE-770)
        │       ├─ HPACK Header Table Decompression Memory Bomb (H2-SEC-003 / CWE-400)
        │       └─ CONTINUATION Frame Flood Vulnerability (H2-SEC-004 / CWE-400)
        │
        ├── [40] Jakarta JSON Processing & Parser Bomb Subsystem (JsonParserAuditor)
        │       ├─ Unbounded Recursive JSON Deserialization Stack Exhaustion (JSON-SEC-001 / CWE-674)
        │       ├─ Missing StreamReadConstraints Document Size Limits (JSON-SEC-002 / CWE-770)
        │       ├─ Insecure Polymorphic Type Deserialization Bypass (JSON-SEC-003 / CWE-502)
        │       └─ Unconstrained BigDecimal/BigInteger Scale CPU Exhaustion (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Cloud SDK & Credential Security Subsystem (CloudCredentialAuditor)
        │       ├─ AWS EC2 IMDSv1 Fallback & Permissive Instance Metadata Access (CLOUD-SEC-001 / CWE-918)
        │       ├─ Missing ExternalId in AWS STS AssumeRole Authentication (CLOUD-SEC-002 / CWE-287)
        │       ├─ Static Temporary Cloud Credential Persistence & Hijack Hazard (CLOUD-SEC-003 / CWE-200)
        │       └─ Permissive Default Credential Provider Chain in Production (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] GraphQL & Netflix DGS Subsystem (GraphqlSecurityAuditor)
        │       ├─ Unbounded Query Depth & Complexity Resource Exhaustion (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ GraphQL Introspection Enabled in Production (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ Cyclic Fragment Recursion & Unbounded Batch DataLoader DoS (GRAPHQL-SEC-003 / CWE-674)
        │       └─ Field-Level Authorization Directive Missing in Mutator (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] R2DBC Reactive Relational Database Subsystem (R2dbcSecurityVerifier)
        │       ├─ Reactive SQL Injection via Raw Concatenation in DatabaseClient (R2DBC-SEC-001 / CWE-89)
        │       ├─ Unbounded Reactive Cursor Stream Ingestion DoS (R2DBC-SEC-002 / CWE-400)
        │       ├─ Unconstrained Connection Pool Sizing & Acquisition Deadlock (R2DBC-SEC-003 / CWE-400)
        │       └─ Missing Transaction Rollback on Reactive Error Swallowing (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] Zipkin & Jaeger B3 Distributed Tracing Subsystem (B3TraceVerifier)
        │       ├─ CRLF Header Injection & Trace Context Smuggling in B3 (B3-SEC-001 / CWE-113)
        │       ├─ Distributed Log Forgery via Untrusted Trace Identifier in MDC (B3-SEC-002 / CWE-117)
        │       ├─ Plaintext HTTP / Insecure UDP Transport for Span Exporters (B3-SEC-003 / CWE-319)
        │       └─ Unverified Ingress B3 Trace Context Spoofing & Trust Bypass (B3-SEC-004 / CWE-290)
        │
        ├── [45] Apache Pulsar & RabbitMQ AMQP Subsystem (AmqpSecurityAuditor)
        │       ├─ Dynamic AMQP / Pulsar Routing Key Injection (AMQP-SEC-001 / CWE-940)
        │       ├─ Unacknowledged Dead-Letter Queue (DLQ) Infinite Poison Pill Loop (AMQP-SEC-002 / CWE-835)
        │       ├─ Missing End-to-End Payload Encryption in Multi-Tenant Messaging (AMQP-SEC-003 / CWE-311)
        │       └─ Plaintext AMQP / Pulsar Broker Endpoint Connection Fallback (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] KeyStore PKCS#12 & JCE Subsystem (KeystoreSecurityVerifier)
        │       ├─ Weak Password-Based Encryption Algorithm in Legacy KeyStore (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ Missing Integrity MAC / Password Verification on PKCS#12 KeyStore (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ Hardcoded KeyStore / Private Key Password in Constructor (KEYSTORE-SEC-003 / CWE-798)
        │       └─ Unclosed / Unzeroized KeyStore.PasswordProtection Instance (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] gRPC Java & Protobuf Denial-of-Service Subsystem (GrpcSecurityVerifier)
        │       ├─ Unconstrained Max Inbound Message Size in gRPC Server/Client (GRPC-SEC-001 / CWE-400)
        │       ├─ gRPC Server Reflection Enabled in Production Profile (GRPC-SEC-002 / CWE-200)
        │       ├─ Missing Per-RPC Deadline / Timeout Context Propagation (GRPC-SEC-003 / CWE-400)
        │       └─ Unvalidated gRPC Metadata Header Injection & Header Splitting (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Envoy & Spring Cloud Gateway Security Subsystem (GatewaySecurityAuditor)
        │       ├─ Dynamic Gateway Route URI & Rewrite Injection (GATEWAY-SEC-001 / CWE-94)
        │       ├─ HTTP Hop-by-Hop Header Smuggling & Untrusted X-Forwarded-* (GATEWAY-SEC-002 / CWE-444)
        │       ├─ Missing RequestRateLimiter Route Filter & Backend Starvation (GATEWAY-SEC-003 / CWE-400)
        │       └─ Wildcard CORS Origins with Credentials & Origin Reflection (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] MicroProfile Fault Tolerance Subsystem (FaultToleranceVerifier)
        │       ├─ Missing @Fallback Targets & Raw Exception Leakage (FAULT-SEC-001 / CWE-755)
        │       ├─ Thread Pool Bulkhead Waiting Queue Exhaustion (FAULT-SEC-002 / CWE-400)
        │       ├─ Infinite @Retry Loops & Missing abortOn on Auth Paths (FAULT-SEC-003 / CWE-390)
        │       └─ Dynamic Circuit Breaker & Telemetry Tag Cardinality Injection (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Apache Geode & GemFire Security Subsystem (GeodeSecurityAuditor)
        │       ├─ Raw OQL String Concatenation Query Injection (GEODE-SEC-001 / CWE-89)
        │       ├─ Unauthenticated JMX Management Console Exposure (GEODE-SEC-002 / CWE-306)
        │       ├─ Missing In-Transit SSL/TLS Across Locators & Peers (GEODE-SEC-003 / CWE-319)
        │       └─ Unconstrained Distributed Lock Leases Without Watchdog (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Apache Kafka Streams & Debezium CDC Subsystem (KafkaStreamAuditor)
        │       ├─ Untrusted Schema Registry Poisoning & Avro Deserialization (KAFKA-SEC-001 / CWE-502)
        │       ├─ Missing Broker & Schema Registry mTLS / SASL Authentication (KAFKA-SEC-002 / CWE-306)
        │       ├─ Plaintext State Store Changelog Topic Exposure (KAFKA-SEC-003 / CWE-312)
        │       └─ Unbounded RocksDB & Window Retention State Store Resource Exhaustion (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Spring Batch & Jakarta Batch Subsystem (BatchSecurityAuditor)
        │       ├─ Dynamic Job Parameter Concatenation in SQL / ItemReader Queries (BATCH-SEC-001 / CWE-89)
        │       ├─ Missing Chunk Commit Interval or Unbounded Skip / Retry Limits (BATCH-SEC-002 / CWE-400)
        │       ├─ Unencrypted Sensitive Credential Persistence in Batch Execution Context (BATCH-SEC-003 / CWE-312)
        │       └─ Unauthenticated Remote Batch Job Launch Endpoint (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Apache Iceberg & Delta Lake Subsystem (LakeTableAuditor)
        │       ├─ Static Cloud Storage Credential Leak in Table Metadata / Catalog Properties (LAKE-SEC-001 / CWE-798)
        │       ├─ Unvalidated Table Location Override / Partition Spec Path Traversal (LAKE-SEC-002 / CWE-22)
        │       ├─ Unencrypted HTTP / Unauthenticated REST Catalog & Disabled Token Vending (LAKE-SEC-003 / CWE-306)
        │       └─ Unconstrained Snapshot Time-Travel Scans & Missing Metadata Retention (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Apache Airflow & Dagster Orchestration Subsystem (DagSecurityAuditor)
        │       ├─ Unvalidated Dynamic DAG Run Configuration Injection (DAG-SEC-001 / CWE-94)
        │       ├─ Deprecated Experimental API & Plaintext Token Transport (DAG-SEC-002 / CWE-319)
        │       ├─ Untrusted Task Instance XCom Variable Deserialization (DAG-SEC-003 / CWE-502)
        │       └─ Unbounded Batch DAG Trigger Thread Pool Exhaustion (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Apache Druid & ClickHouse OLAP Subsystem (OlapSecurityAuditor)
        │       ├─ Dynamic SQL String Concatenation & Unvalidated Ingestion Specs (OLAP-SEC-001 / CWE-89)
        │       ├─ Unbounded Vector Query Batch Sizes & Unpaged Segment Scans (OLAP-SEC-002 / CWE-400)
        │       ├─ Unauthenticated Native Druid Coordinator Exposure (OLAP-SEC-003 / CWE-306)
        │       └─ Plaintext ClickHouse Native TCP Transport (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] OpenSearch & Apache Lucene Tokenizer Subsystem (TokenizerSecurityAuditor)
        │       ├─ Catastrophic Backtracking Polynomial ReDoS in Custom PatternTokenizers (SEARCH-SEC-005 / CWE-1333)
        │       ├─ Unconstrained Byte Array Buffer Allocations in TokenFilters (SEARCH-SEC-006 / CWE-789)
        │       ├─ Custom Plugin Classloading Java Security Manager Escape (SEARCH-SEC-007 / CWE-94)
        │       └─ Unauthenticated Search Coordinator Node & Cleartext Transport (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Apache Pinpoint & SkyWalking APM Subsystem (ApmSecurityAuditor)
        │       ├─ Unvalidated Dynamic Bytecode Instrumentation & Bootstrap Injection (APM-SEC-001 / CWE-94)
        │       ├─ Missing Cryptographic Signature Check on Attached Agent JARs (APM-SEC-002 / CWE-345)
        │       ├─ Sensitive HTTP Header & SQL Parameter Leakage in Trace Spans (APM-SEC-003 / CWE-532)
        │       └─ Unauthenticated gRPC/REST Collector Endpoints & Missing TLS (APM-SEC-004 / CWE-319)
        │
        ├── [58] Presto & Trino Distributed Query Subsystem (TrinoSecurityVerifier)
        │       ├─ Unvalidated Session Property Injection Bypassing Catalog Authz (TRINO-SEC-001 / CWE-285)
        │       ├─ Raw SQL Catalog & Schema String Interpolation Injection (TRINO-SEC-002 / CWE-89)
        │       ├─ Unauthenticated Native Coordinator HTTP Endpoints (TRINO-SEC-003 / CWE-306)
        │       └─ Unconstrained Query Memory Spill-to-Disk Cluster OOM (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Eclipse Mosquitto & HiveMQ MQTT Subsystem (MqttSecurityVerifier)
        │       ├─ Unvalidated Dynamic MQTT Topic Filter & Wildcard Injection (MQTT-SEC-001 / CWE-940)
        │       ├─ Persistent Offline Queue Memory Exhaustion via cleanSession=false (MQTT-SEC-002 / CWE-400)
        │       ├─ Unencrypted Plaintext tcp:// Port 1883 Broker Connections (MQTT-SEC-003 / CWE-319)
        │       └─ Missing Payload Signature / Authentication in Multi-Tenant Brokers (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] IDE Daemon & Automated Remediation
        │       ├─ Language Server Protocol (LSP v3.17) Daemon via Stdio (LspServer)
        │       ├─ Interactive Quick-Fix CodeActions for IntelliJ, VS Code & Eclipse
        │       └─ Unified Diff (.patch) Generator & In-Place Remediation (PatchGenerator)
        │
        └── [61] Telemetry & Security Reporting
                ├─ Executive Terminal ANSI Table (ConsoleReporter)
                ├─ OASIS SARIF v2.1.0 with Suppression Metadata (SarifReporter)
                ├─ Machine-Readable Structured JSON (JsonReporter)
                ├─ Executive Markdown Summary (MarkdownReporter)
                └─ FIRST CVSS v3.1 Mathematical Scoring Vector (CvssCalculator)
```

### Deep Framework & Engine Analysis

- **Apache Pinpoint & SkyWalking APM Agent Bytecode Instrumentation & Class Injection Auditor (`ApmSecurityAuditor`)**:
  Performs static AST and Java agent configuration audits across Apache Pinpoint, Apache SkyWalking, ByteBuddy `AgentBuilder`, and `ClassFileTransformer` instrumentations. Detects unvalidated dynamic bytecode injection and bootstrap classloader transformations (`APM-SEC-001`), missing cryptographic JAR signature checks on dynamically attached Java agent archives (`APM-SEC-002`), sensitive HTTP headers (`Authorization`, `Cookie`, `X-Api-Key`), raw credentials, or unmasked SQL parameters captured in distributed trace spans (`APM-SEC-003`), and unauthenticated plaintext gRPC/REST APM collector endpoints (`APM-SEC-004`).
- **Presto & Trino Distributed Query Engine Session Property Injection & Catalog Escape Verifier (`TrinoSecurityVerifier`)**:
  Performs static AST and query engine configuration audits across Trino/Presto `ClientSession` builders, JDBC drivers, and coordinator `config.properties`. Detects unvalidated user input passed into session properties or `SET SESSION` statements enabling authorization bypasses (`TRINO-SEC-001`), raw SQL catalog/schema string interpolation (`TRINO-SEC-002`), unauthenticated native coordinator HTTP endpoints lacking TLS, OAuth2, or Kerberos (`TRINO-SEC-003`), and unconstrained query memory limits (`query.max-memory`, `query.max-memory-per-node`) causing cluster-wide spill-to-disk OOM crashes (`TRINO-SEC-004`).
- **Eclipse Mosquitto & HiveMQ MQTT Client Broker Session Hijacking & Payload Injection Verifier (`MqttSecurityVerifier`)**:
  Performs static AST and MQTT broker configuration audits across Eclipse Paho (`MqttClient`, `MqttAsyncClient`), HiveMQ MQTT Java Client, `mosquitto.conf`, and `hivemq.xml`. Detects dynamic wildcard (`#`/`+`) topic filter injection (`MQTT-SEC-001`), persistent session hijacking and broker offline queue memory exhaustion via `cleanSession=false` (`MQTT-SEC-002`), unencrypted plaintext `tcp://` port 1883 broker connections (`MQTT-SEC-003`), and missing message payload signatures/MACs across multi-tenant MQTT fabrics (`MQTT-SEC-004`).
- **Apache Airflow Java Client & Dagster Trigger Dynamic DAG Injection & Remote Execution Auditor (`DagSecurityAuditor`)**:
  Performs static AST and Airflow/Dagster configuration audits across Apache Airflow Java SDK / REST API and Dagster Java clients. Detects unvalidated dynamic DAG run configuration injection in `triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun`, and `runConfigData` (`DAG-SEC-001`), deprecated experimental API usage (`/api/experimental/`), plaintext HTTP transport schemes for Airflow API endpoints, and disabled authentication backends (`DAG-SEC-002`), untrusted task instance XCom variable deserialization with `enable_xcom_pickling=true` or unvalidated `ObjectInputStream` consumption (`DAG-SEC-003`), and unbounded batch DAG trigger loops without rate limiting (`DAG-SEC-004`).
- **Apache Druid & ClickHouse JDBC Dynamic SQL Concatenation & Vector Scan Memory DoS Auditor (`OlapSecurityAuditor`)**:
  Performs static AST and OLAP configuration audits across Apache Druid SQL and ClickHouse JDBC drivers. Detects dynamic SQL query string concatenation and unvalidated ingestion spec interpolation in `druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()`, and `ClickHouseClient.read()` (`OLAP-SEC-001`), unbounded vector query batch sizes and unpaged segment scans lacking `LIMIT` clauses or exceeding memory bounds (`batchSize > 100000`, `maxRowsInMemory > 500000`, `statement.setMaxRows(Integer.MAX_VALUE)`) causing broker and driver OOM crashes (`OLAP-SEC-002`), unauthenticated native Druid coordinator/overlord console exposure with `NoopEscalator` or empty `druid.auth.authenticatorChain` (`OLAP-SEC-003`), and missing TLS encryption on ClickHouse native ports (8123/9000 with `ssl=false`) (`OLAP-SEC-004`).
- **OpenSearch & Apache Lucene Custom Tokenizer Bytecode Sandboxing & Regex ReDoS Auditor (`TokenizerSecurityAuditor`)**:
  Performs static AST and OpenSearch/Lucene tokenizer and plugin configuration audits. Detects catastrophic backtracking polynomial ReDoS in regex tokenizers and pattern filters with nested quantifiers (`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`) (`SEARCH-SEC-005`), unconstrained byte array allocations and unbounded `termAtt.resizeBuffer()` in custom `TokenFilter` or `CharTokenizer` implementations (`SEARCH-SEC-006`), custom plugin classloading escapes bypassing OpenSearch Java Security Manager sandboxes (`AccessController.doPrivileged`, `URLClassLoader`) (`SEARCH-SEC-007`), and unauthenticated OpenSearch cluster transport coordinator communication (`plugins.security.disabled: true`, `plugins.security.ssl.transport.enabled: false`) (`SEARCH-SEC-008`).
- **Apache Kafka Streams & Debezium CDC Schema Registry Poisoning & Avro Deserialization Auditor (`KafkaStreamAuditor`)**:
  Performs static AST and messaging configuration audits across Apache Kafka Streams (`Topology`, `StreamsBuilder`, `KStream`), Debezium CDC connectors, and Confluent Schema Registry clients. Detects untrusted Avro, Protobuf, or JSON Schema reflection deserialization where `specific.avro.reader=false` permits dynamic schema substitution or deserialization gadget attacks (`KAFKA-SEC-001`), missing broker and Schema Registry mTLS / SASL_SCRAM transport security (`security.protocol=PLAINTEXT`, plaintext `http://` Schema Registry URLs, disabled hostname verification) (`KAFKA-SEC-002`), sensitive tokens, passwords, payment details, or PII stored in Kafka Streams state stores with default plaintext changelog topics (`KAFKA-SEC-003`), and unbounded RocksDB/processor state stores configured without memory caps or with unbounded `TimeWindows.ofSizeWithNoGrace()` retention (`KAFKA-SEC-004`).
- **Spring Batch & Jakarta Batch (JSR 352) Job Parameter SQL Injection & Chunk Commit Auditor (`BatchSecurityAuditor`)**:
  Performs static AST and XML/properties configuration audits across Spring Batch (`JobBuilder`, `StepBuilder`, `ItemReader`) and Jakarta Batch (`JobOperator`). Detects dynamic SQL query string concatenation or interpolation in `JdbcCursorItemReader`, `JdbcPagingItemReader`, `JpaPagingItemReader`, and `SqlPagingQueryProvider` lacking parameterized bind markers (`?`, `:param`) and `PreparedStatementSetter` (`BATCH-SEC-001`), invalid or unbounded chunk commit intervals (`chunk(0)`, `chunk(Integer.MAX_VALUE)`), unbounded fault-tolerant `skipLimit` / `retryLimit` on security authorization exceptions (`BATCH-SEC-002`), sensitive plaintext passwords or API keys persisted into `ExecutionContext` or `JobParameters` and stored in batch metadata tables (`BATCH-SEC-003`), and unauthenticated REST controller endpoints triggering batch job executions without `@PreAuthorize` or `@Secured` role checks (`BATCH-SEC-004`).
- **Apache Iceberg & Delta Lake JVM Table Format Credential Vending & Partition Path Traversal Auditor (`LakeTableAuditor`)**:
  Performs static AST and Lakehouse catalog configuration audits across Apache Iceberg (`RESTCatalog`, `TableMetadata`, `CatalogProperties`) and Delta Lake JVM engines. Detects hardcoded static cloud storage credentials (AWS S3 keys, Azure storage keys, GCS tokens) leaked in table metadata or catalog properties (`LAKE-SEC-001`), unvalidated partition spec or snapshot path traversal (`../`) in table location overrides (`setLocation()`, `DeltaTable.forPath()`) (`LAKE-SEC-002`), unencrypted plaintext HTTP REST catalog URIs, disabled OAuth2 token vending, or disabled SSL certificate verification (`LAKE-SEC-003`), and unconstrained time-travel / historical snapshot queries (`asOfTime()`, `snapshotId()`, `versionAsOf`) without partition filtering or row limits causing driver heap exhaustion (`LAKE-SEC-004`).
- **Envoy & Spring Cloud Gateway Route Filter Injection & Header Smuggling Auditor (`GatewaySecurityAuditor`)**:
  Performs static AST and YAML/properties configuration audits across Spring Cloud Gateway (`RouteLocatorBuilder`, `GatewayFilter`, `ServerWebExchangeUtils`) and Envoy Proxy Java control plane builders (`Route.newBuilder()`, `RouteAction`, `VirtualHost`). Detects dynamic route URI or Envoy host/prefix rewrite injection constructed from untrusted request data or template expressions (`GATEWAY-SEC-001`), HTTP hop-by-hop header smuggling (`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`) and untrusted `X-Forwarded-*` forwarding without `trusted-proxies` CIDR allowlists (`GATEWAY-SEC-002`), missing `RequestRateLimiter` filters on gateway routes leaving downstream clusters vulnerable to traffic floods (`GATEWAY-SEC-003`), and wildcard CORS ingress (`*`) enabled alongside `allowCredentials(true)` or untrusted `Origin` reflection (`GATEWAY-SEC-004`).
- **Quarkus & Helidon MicroProfile Fault Tolerance Timeout & Thread Bulkhead Leak Verifier (`FaultToleranceVerifier`)**:
  Performs static AST and MicroProfile configuration audits across Quarkus SmallRye Fault Tolerance and Oracle Helidon Fault Tolerance APIs. Detects `@Fallback` annotations lacking a valid `fallbackMethod` or `FallbackHandler` and fallback handlers leaking raw exception messages or stack traces (`FAULT-SEC-001`), `@Bulkhead` waiting queues exceeding bounded thresholds (`> 1000`), asynchronous bulkheads missing `waitingTaskQueue`, or Helidon `Bulkhead.builder().queueLength(...)` configurations without rejection fallbacks (`FAULT-SEC-002`), `@Retry` annotations on security-sensitive methods lacking `abortOn` or configured with infinite/excessive retries (`maxRetries = -1`) (`FAULT-SEC-003`), and untrusted request inputs interpolated into `@CircuitBreaker` names or telemetry `.tag()` / `.withTag()` metrics (`FAULT-SEC-004`).
- **Apache Geode & GemFire Distributed Lock Eviction & Cache Injection Auditor (`GeodeSecurityAuditor`)**:
  Performs static AST and cluster configuration audits across Apache Geode and VMware GemFire (`QueryService`, `Region`, `GemfireTemplate`, `DistributedLockService`, `geode.properties`). Detects raw Object Query Language (OQL) string concatenation injection in `newQuery()`, `Region.query()`, and Spring Data Geode `@Query` instead of positional bind parameters (`$1`, `$2`) (`GEODE-SEC-001`), unauthenticated JMX management console exposure lacking `jmx-manager-ssl-enabled=true` and `security-manager` (`GEODE-SEC-002`), missing in-transit SSL/TLS encryption across cluster, locator, and server topologies or deprecated TLS protocols (`GEODE-SEC-003`), and unconstrained `DistributedLockService.lock()` or `Region.getDistributedLock()` acquisitions lacking explicit lease timeouts (`GEODE-SEC-004`).
- **Apache Pulsar & RabbitMQ AMQP Message Routing & Dead Letter Queue Injection Auditor (`AmqpSecurityAuditor`)**:
  Performs static AST, Spring AMQP, and Apache Pulsar configuration audits across message-driven architectures. Detects dynamic unvalidated request parameters or tainted inputs concatenated into AMQP routing keys (`rabbitTemplate.convertAndSend`, `channel.basicPublish`) or Pulsar topics (`pulsarClient.newProducer().topic(...)`) allowing message misrouting and exchange hijacking (`AMQP-SEC-001`), message listeners configured with infinite requeue (`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`) without maximum retry limits or Dead-Letter Queue (DLQ) routing causing poison pill crash loops and broker memory starvation (`AMQP-SEC-002`), sensitive payload data (credentials, PII, payment tokens) published without end-to-end encryption (`cryptoKeyReader`, AES-GCM) in multi-tenant namespaces (`AMQP-SEC-003`), and unencrypted plaintext broker connection URLs (`amqp://`, `pulsar://`, `ssl.enabled=false`) exposing message streams to network interception (`AMQP-SEC-004`).
- **Java Cryptography Extension (JCE) Encrypted Private Key & KeyStore PKCS#12 Tampering Verifier (`KeystoreSecurityVerifier`)**:
  Performs static AST and keystore binary audits inspecting Java KeyStore (JKS, PKCS#12, BCFKS) operations. Detects legacy weak password-based encryption algorithms (`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`) or deprecated proprietary JKS keystores (`KeyStore.getInstance("JKS")`) vulnerable to offline brute-force attacks (`KEYSTORE-SEC-001`), `KeyStore.load(stream, null)` invocations on PKCS#12 keystores bypassing cryptographic MAC integrity checks and enabling unauthenticated tampering (`KEYSTORE-SEC-002`), hardcoded keystore and private key passwords passed as string literals into `KeyStore.load()`, `PasswordProtection`, or `KeyManagerFactory.init()` (`KEYSTORE-SEC-003`), and `KeyStore.PasswordProtection` instances instantiated without calling `destroy()` in a `finally` block leaving plaintext credentials lingering in heap memory (`KEYSTORE-SEC-004`).
- **gRPC Java & Protobuf Infinite Message Recursion & Reflection Denial-of-Service Verifier (`GrpcSecurityVerifier`)**:
  Performs static AST and configuration audits inspecting gRPC Java servers (`ServerBuilder`), client stubs, and Protobuf runtimes. Detects unconstrained or excessive max inbound message sizes (`maxInboundMessageSize(Integer.MAX_VALUE)` or > 16MB) enabling attackers to trigger out-of-memory (OOM) denial-of-service via large Protobuf frames (`GRPC-SEC-001`), `ProtoReflectionService.newInstance()` registered without development profile guards exposing complete internal Protobuf schemas, service definitions, and RPC methods to untrusted clients (`GRPC-SEC-002`), gRPC client stub calls (`blockingStub`, `asyncStub`) invoked without an explicit per-RPC deadline (`.withDeadlineAfter(...)`), causing client thread starvation and connection pool exhaustion on slow or malicious servers (`GRPC-SEC-003`), and dynamic untrusted strings inserted into gRPC Metadata headers without CRLF sanitization or ASCII validation enabling pseudo-header injection (`GRPC-SEC-004`).

- **GraphQL Java & Netflix DGS Query Depth & Introspection Directive Injection Auditor (`GraphqlSecurityAuditor`)**:
  Performs static AST, schema, and DGS framework configuration audits across GraphQL Java and Netflix DGS components. Detects missing `MaxQueryDepthInstrumentation` or `MaxQueryComplexityInstrumentation` permitting unbounded nested queries that exhaust server thread stack and memory resources (`GRAPHQL-SEC-001`), schema introspection explicitly enabled in production configurations (`graphql.tools.introspection-enabled=true`, `dgs.graphql.introspection.enabled=true`, or `Introspection.enabled(false)` missing) exposing full types and mutations to unauthenticated discovery (`GRAPHQL-SEC-002`), self-referential cyclic fragment spreads (`...FragmentName`) and unconstrained `DataLoader` batch fetching without `setMaxBatchSize` limits enabling query amplification DoS (`GRAPHQL-SEC-003`), and sensitive mutator or query resolvers (`@DgsMutation`, `@DgsQuery`, `@DgsData`) missing `@PreAuthorize`, `@Secured`, or schema `@auth` directives (`GRAPHQL-SEC-004`).
- **R2DBC & Reactive Relational Database SQL Injection & Connection Pool Starvation Verifier (`R2dbcSecurityVerifier`)**:
  Performs static AST and reactive data-flow audits across Spring Data R2DBC, jOOQ reactive, and R2DBC connection pools. Detects reactive SQL injection vulnerabilities in `DatabaseClient.sql(...)` or `R2dbcEntityTemplate` where queries are constructed via dynamic string concatenation (`+`) or `String.format` without parameterized bind markers (`:param`, `$1`) (`R2DBC-SEC-001`), unmetered `.fetch().all()` cursor streams returned or consumed without `.limitRate(...)` or `.take(...)` backpressure flow control causing heap/off-heap buffer exhaustion under high volume (`R2DBC-SEC-002`), unconstrained `ConnectionPoolConfiguration.builder()` sizing (`maxSize <= 0` or missing `maxAcquireTime`/`maxIdleTime` timeouts) leading to reactive event loop deadlocks (`R2DBC-SEC-003`), and `TransactionalOperator.execute(...)` blocks swallowing downstream errors (`onErrorResume`, `onErrorReturn`) without calling `status.setRollbackOnly()` causing partial commits (`R2DBC-SEC-004`).
- **Zipkin & Jaeger B3 Multi-Header Trace Context Injection & Distributed Log Smuggling Verifier (`B3TraceVerifier`)**:
  Performs static AST and distributed tracing configuration audits across OpenZipkin Brave, Jaeger B3, and Micrometer Tracing. Detects unvalidated user inputs or untrusted HTTP request headers injected into B3 propagation headers (`X-B3-TraceId`, `X-B3-SpanId`, `b3`) without CRLF (`\r`, `\n`) sanitization allowing HTTP response splitting and trace smuggling (`B3-SEC-001`), untrusted trace identifiers propagated directly into logging Mapped Diagnostic Context (`MDC.put("traceId", ...)`, `ThreadContext.put(...)`) without strict 16/32-character hexadecimal format validation (`^[0-9a-fA-F]{16,32}$`) enabling log forging and carriage return injection into SIEM log streams (`B3-SEC-002`), plaintext HTTP (`http://`) or unauthenticated UDP exporter endpoints for Zipkin / Jaeger span collectors exposing distributed traces to network eavesdropping (`B3-SEC-003`), and custom `TraceContext.Extractor` implementations accepting unverified external ingress B3 headers without gateway edge verification (`B3-SEC-004`).
- **Java HTTP/2 & HTTP/3 Rapid Reset & Stream Multiplexing DoS Auditor (`Http2SecurityAuditor`)**:
  Performs static AST and server configuration audits across Netty, Jetty, Undertow, Tomcat, and Spring Boot HTTP/2 engines. Detects missing RST_STREAM rate limits or burst thresholds exposing servers to rapid reset cancellation floods (CVE-2023-44487) (`H2-SEC-001`), unbounded concurrent stream limits (`maxConcurrentStreams` > 1000 or unbounded `-1`) leading to memory exhaustion (`H2-SEC-002`), oversized or unbounded HPACK header table sizes (> 65536 bytes) vulnerable to decompression bombs (`H2-SEC-003`), and unconstrained CONTINUATION frame sequences lacking `END_HEADERS` flags (CVE-2024-27983) (`H2-SEC-004`).
- **Jakarta JSON Processing (JSON-P) & JSON-B Infinite Recursion & Parser Bomb Verifier (`JsonParserAuditor`)**:
  Performs static AST and configuration audits inspecting Jakarta JSON Processing (`jakarta.json.stream.JsonParser`), Jackson (`ObjectMapper`), and Gson parser routines. Detects recursive JSON tree traversals lacking recursion depth limits risking JVM `StackOverflowError` (`JSON-SEC-001`), missing `StreamReadConstraints` (`maxStringLength`, `maxNumberLength`, `maxNestingDepth`) allowing parser memory DoS (`JSON-SEC-002`), insecure polymorphic default typing (`enableDefaultTyping` or permissive `PolymorphicTypeValidator`) allowing arbitrary gadget RCE (`JSON-SEC-003`), and unconstrained `BigDecimal`/`BigInteger` parsing scale CPU exhaustion (CVE-2022-21449) (`JSON-SEC-004`).
- **AWS SDK v2 & Azure Identity Cloud Credential IMDSv1 SSRF & STS Session Hijack Auditor (`CloudCredentialAuditor`)**:
  Inspects Java cloud SDK integrations (AWS SDK for Java v2, Azure Identity SDK, GCP Auth Library). Detects queries to EC2 metadata endpoint `169.254.169.254` without IMDSv2 session tokens or explicit IMDSv1 fallback (`AWS_EC2_METADATA_V1_DISABLED=false`) exposing credentials to SSRF (`CLOUD-SEC-001`), AWS STS `AssumeRoleRequest` invocations missing cryptographic `externalId()` allowing Confused Deputy attacks (`CLOUD-SEC-002`), static or `ThreadLocal` storage of temporary credentials/tokens without automatic refresh (`CLOUD-SEC-003`), and permissive default credential provider chains in production container workloads (`CLOUD-SEC-004`).
- **Bouncy Castle OpenPGP & Signed Detached Armor Cryptographic Verifier (`OpenPgpVerifier`)**:
  Performs static AST and keyring security audits inspecting Java Bouncy Castle PGP (`org.bouncycastle.openpgp`) implementations. Detects unverified signature subkey expiration or missing revocation checks before trusting detached signatures (`PGP-SEC-001`), deprecated MD5, SHA-1, or RIPEMD160 digest algorithms specified in signature generators (`PGP-SEC-002`), unauthenticated public keyring collection loading without master key fingerprint allowlist verification (`PGP-SEC-003`), and unvalidated `ArmoredInputStream` instances lacking cleartext header or CRC-24 checksum verification (`PGP-SEC-004`).
- **Java Native Interface (JNI) Boundary Sanitization & Raw Pointer Safety Auditor (`JniBoundaryAuditor`)**:
  Cross-language boundary analysis verifying Java `native` method bindings and companion C/C++ bridge implementations. Detects unvalidated array offset and length arguments passed into native methods without bounds checks (`JNI-SEC-001`), missing `ReleaseByteArrayElements` / `ReleaseStringUTFChars` critical release calls causing native memory leaks and JVM heap pinning (`JNI-SEC-002`), unchecked JNI exception states (`ExceptionCheck()`) prior to native return (`JNI-SEC-003`), and dangerous native library loading without absolute path or SHA-256 verification (`JNI-SEC-004`).
- **Java Security Manager Deprecation & Modern SM-Free Architecture Verifier (`SecurityManagerAuditor`)**:
  Migration analyzer and OpenRewrite recipe synthesizer auditing codebases for deprecated `System.setSecurityManager()` and `AccessController.doPrivileged()` usage (JEP 411 / JEP 486) (`SM-MIG-001`), permissive permission overrides in custom `SecurityManager` subclasses (`SM-SEC-002`), architectural deficiency of in-process SecurityManager without OS container sandboxing (`SM-SEC-003`), and automated generation of OpenRewrite modernization recipes (`SM-SEC-004`).

- **Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Leak Verifier (`JfrEventAuditor`)**:
  Performs static AST and `.jfc` XML profile security audits inspecting OpenJDK Java Flight Recorder (`jdk.jfr.Event`) custom event publishers and recording settings. Detects sensitive credentials, passwords, cryptographic keys, tokens, PINs, or SSNs emitted into continuous flight recorder buffers (`JFR-SEC-001`), unbounded event buffer allocations lacking `@Threshold` or `@StackTrace(false)` under high throughput (`JFR-SEC-002`), unauthenticated JMX flight recording remote triggers exposing `FlightRecorderMXBean` (`JFR-SEC-003`), and insecure JFC disk profiles with unrestricted file paths in `/tmp` (`JFR-SEC-004`).
- **Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding Auditor (`DpopMtlsAuditor`)**:
  Inspects Spring Security OAuth 2.0 / Nimbus SDK implementations enforcing Demonstrating Proof-of-Possession (DPoP - RFC 9449) and Certificate-Bound Access Tokens (RFC 8705). Detects resource servers accepting unbound Bearer tokens on DPoP/MTLS endpoints without validating the `cnf` thumbprint claim (`OAUTH-SEC-001`), DPoP proof replay vulnerabilities via missing JTI replay cache or excessive clock skew tolerance (`OAUTH-SEC-002`), authorization code injection & insecure PKCE configuration (`OAUTH-SEC-003`), and insecure client credentials flow with plaintext secrets over non-mTLS endpoints (`OAUTH-SEC-004`).
- **Static Secret Zeroization & JVM Native Heap Scavenging Security Verifier (`SecretZeroizationVerifier`)**:
  Audits sensitive credential memory lifecycles in Java and Kotlin codebases. Flags immutable `String` declarations for passwords, symmetric keys, and master tokens preventing timely heap wiping (`ZERO-SEC-001`), missing `Arrays.fill(..., 0)` zeroization calls in `finally` blocks or `close()` methods for sensitive mutable arrays (`ZERO-SEC-002`), static or singleton persistence of secret byte/char arrays (`ZERO-SEC-003`), and unsafe stringification or logging of secret arrays via `new String()`, `Arrays.toString()`, or logger calls (`ZERO-SEC-004`).
- **Distributed Tracing W3C TraceContext & Baggage Taint Correlator (`DistributedTraceAuditor`)**:
  Performs static AST and distributed tracing configuration audits inspecting OpenTelemetry Java SDK, Micrometer Tracing, and Spring Cloud Sleuth integrations. Detects unvalidated user inputs directly injected into OpenTelemetry Baggage or W3C TraceContext headers (`traceparent`/`tracestate`) without sanitizing CRLF (`\r\n`), commas, or semicolons (`TRACE-SEC-001`), unbounded user payloads, raw request bodies, or unbounded dynamic user keys recorded as span attributes without length truncation limits (`TRACE-SEC-002`), sensitive authentication tokens, authorization headers (`Bearer`), API keys, passwords, and private secrets recorded in trace spans (`TRACE-SEC-003`), and unvalidated upstream traceparent spoofing on untrusted ingress endpoints (`TRACE-SEC-004`).
- **Enterprise Kerberos / SPNEGO Ticket Replay & GSS-API Credential Auditor (`KerberosGssAuditor`)**:
  Inspects Java GSS-API (`GSSContext`), JAAS `Krb5LoginModule`, and Spring Security Kerberos configurations. Detects disabled Kerberos replay cache (`rcache=none` or `sun.security.krb5.rcache=none`) in `krb5.conf` or `GSSContext.acceptSecContext()` implementations omitting replay detection verification (`KERB-SEC-001`), missing mutual authentication in SPNEGO security contexts (`KERB-SEC-002`), unconstrained credential delegation hazards (`requestCredDeleg(true)`) lacking S4U2Proxy bounds (`KERB-SEC-003`), and weak encryption types (`des-cbc-md5`, `rc4-hmac`) or excessive ticket lifetimes (> 24h) in `krb5.conf` (`KERB-SEC-004`).
- **Java Cryptography Architecture (JCA) Custom Security Provider Integrity Verifier (`JcaProviderVerifier`)**:
  Audits custom `java.security.Provider` registrations, SPI engine implementations (`CipherSpi`, `SignatureSpi`, `MacSpi`), and `java.security` properties. Detects dynamic registration of unverified custom Security Providers at priority position 1 (`Security.insertProviderAt(provider, 1)`) or in `java.security` properties (`JCA-SEC-001`), missing runtime JAR code signing and CodeSource certificate verification (`JCA-SEC-002`), timing side-channel byte comparisons (`Arrays.equals()`) in `SignatureSpi` or `CipherSpi` instead of `MessageDigest.isEqual()` (`JCA-SEC-003`), and insecure IV/nonce generation using `java.util.Random` or static all-zero constants (`JCA-SEC-004`).
- **Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS SAN Verifier (`SpiffeWorkloadVerifier`)**:
  Performs static AST and SPIRE agent/server configuration audits inspecting custom X.509 `TrustManager` implementations, `SSLParameters`, and SPIFFE ID workload validations. Detects wildcard SAN acceptance or missing SPIFFE ID verification in mTLS handshakes (`SPIFFE-SEC-001`), static SVID credential caching lacking dynamic rotation via SPIRE Workload API Unix domain sockets (`SPIFFE-SEC-002`), JWT-SVID audience bypass (`SPIFFE-SEC-003`), and plaintext transport fallback upon SPIRE workload channel errors (`SPIFFE-SEC-004`).
- **Real-time Memory Profiler & Off-Heap Netty ByteBuf Leak Detector (`NettyLeakDetector`)**:
  Audits Netty channel pipeline handlers, reference counting lifecycles, and configuration properties. Flags unreleased incoming `ByteBuf` buffers in `ChannelInboundHandler` implementations missing `ReferenceCountUtil.release()` or `fireChannelRead()` delegation (`NETTY-SEC-001`), production environments disabling leak detection via `-Dio.netty.leakDetection.level=DISABLED` or `SIMPLE` (`NETTY-SEC-002`), unpooled or unbounded direct buffer allocations inside loops (`NETTY-SEC-003`), and double-free or use-after-free reference counting hazards (`NETTY-SEC-004`).
- **GraalVM Substrate VM Polyglot Context Isolation Auditor (`PolyglotIsolationAuditor`)**:
  Audits GraalVM Polyglot `Context.Builder` instances and script evaluation configurations across multi-language runtimes (JavaScript/TypeScript, Python, Ruby, WebAssembly). Detects unrestricted host reflection and class lookups via `HostAccess.ALL` (`POLY-SEC-001`), excessive guest permissions (`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`) (`POLY-SEC-002`), missing execution timeouts, statement limits, or memory thresholds (`POLY-SEC-003`), and high-privilege host Java objects injected into guest bindings (`POLY-SEC-004`).
- **Java 25 Ahead-of-Time (AOT) Cache & Class Pre-Initialization Verifier (`AotCacheVerifier`)**:
  Performs static AST and Leyden JVM configuration audits inspecting static initialization blocks (`<clinit>`), static fields, and AOT archive parameters. Detects mutable secrets or API credentials permanently serialized into native heap archives (`AOT-SEC-001`), non-deterministic seed / PRNG pre-baking (`AOT-SEC-002`), dynamic runtime host state capture (`AOT-SEC-003`), and insecure cache flags (`-Xverify:none`, `-XX:-VerifyAOTCache`) or world-writable storage paths (`AOT-SEC-004`).
- **Jakarta REST & MicroProfile Reactive Security Stream Verifier (`ReactiveStreamVerifier`)**:
  Audits reactive streaming pipelines across Project Reactor (`Flux`/`Mono`), SmallRye Mutiny (`Multi`/`Uni`), RxJava 3 (`Flowable`/`Observable`), and Jakarta REST SSE. Flags unbounded reactive streams & SSE backpressure DoS (`REAC-SEC-001`), cross-thread reactive security context propagation leaks (`REAC-SEC-002`), silent reactive error swallowing & security filter bypass (`REAC-SEC-003`), and unmetered tainted stream ingestion without backpressure guards (`REAC-SEC-004`).
- **Hardware Security Module (HSM) & SunPKCS11 Key Auditor (`HsmKeyAuditor`)**:
  Audits Java PKCS#11 and SunPKCS11 configuration files and ASTs across Cloud HSMs (AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM) and OASIS PKCS#11 interfaces. Detects plaintext PIN / slot password exposure in configurations or source code (`HSM-SEC-001`), unclosed token sessions and concurrent session handle reuse without synchronization (`HSM-SEC-002`), insecure key generation attributes (`CKA_EXTRACTABLE=true`, `CKA_SENSITIVE=false`, disabling FIPS mode) (`HSM-SEC-003`), and silent software keystore fallback upon token failure (`HSM-SEC-004`).

- **AI/ML Model Deserialization & Deep Learning Inferencing Auditor (`AimlModelAuditor`)**:
  Performs static and manifest security audits of Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java, and PMML model loading and inferencing routines. Flags unverified model weights loading (`AIML-SEC-001`), unverified custom operator DLL/SO execution (`AIML-SEC-002`), remote model repository SSRF (`AIML-SEC-003`), and unbounded tensor buffer allocations (`AIML-SEC-004`).
- **Post-Quantum Cryptography (PQC) & NIST FIPS 203/204 Migration Validator (`PqcValidator`)**:
  Audits cryptographic ASTs detecting classical public-key cryptography (RSA, ECDSA, ECDH, DSA) susceptible to polynomial-time compromise under Shor's algorithm (`PQC-SEC-001`). Validates migration readiness to finalized NIST post-quantum standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA), identifies pre-standard draft parameters (`PQC-SEC-002`), enforces hybrid dual-KEM (`X25519MLKEM768`) in TLS handshakes (`PQC-SEC-003`), and detects quantum downgrade hazards (`PQC-SEC-004`). Synthesizes actionable migration roadmaps and code snippets.
- **Supply Chain SBOM VEX Graph & Continuous Dependency Firewall (`DependencyFirewall`)**:
  Correlates Maven `pom.xml` and Gradle build manifests with static application call-paths to determine whether high-severity CVE vulnerable methods (Log4j `JndiLookup`, Spring4Shell, Fastjson, Jackson) are actively invocable along application entry points (`FW-SEC-001`). Detects typosquatting namespaces (`FW-SEC-002`), unpinned snapshot dependencies (`FW-SEC-003`), and plaintext HTTP repository mirrors (`FW-SEC-004`). Automatically enriches VEX attestations with `code_not_reachable` justifications.
- **Java 21 Project Loom Virtual Threads & Structured Concurrency Analyzer (`VirtualThreadAnalyzer`)**:
  High-precision static analyzer auditing Java 21+ Project Loom applications for carrier thread pinning hazards in `synchronized` scopes (`LOOM-SEC-001`), unconfined `ThreadLocal` memory and security context leakage under massive virtual thread allocations (`LOOM-SEC-002`), cooperative cancellation and timeout flaws in `StructuredTaskScope` (`LOOM-SEC-003`), and shared mutable collection data race hazards (`LOOM-SEC-004`).
- **OpenRewrite Autonomous Security Recipe Runner & Semantic Refactoring (`RecipeRunner`)**:
  Declarative AST refactoring engine executing multi-file modernization migrations across Jakarta EE namespace transitions (`javax.*` to `jakarta.*`), Spring Security 6 deprecations (lambda DSL and `requestMatchers`), cryptographic primitive modernizations (MD5/DES to SHA-256/AES-GCM), parameterized logging, and OWASP XXE mitigations. Synthesizes standard `.patch` unified diffs with dry-run verification and safe in-place refactoring.
- **Multi-Architecture GraalVM Native Image & JNI Memory Safety Verifier (`NativeMemoryAuditor`)**:
  Low-level native boundary verifier inspecting GraalVM native image descriptors (`reflect-config.json`, `jni-config.json`) for sensitive JVM internals exposed to reflection (`GRAAL-SEC-001`), Java 22+ Panama Foreign Function & Memory (FFM) API usages for unbounded memory segment reinterpretation (`FFM-SEC-001`) and off-heap dangling pointer use-after-free hazards (`FFM-SEC-002`), and legacy JNI native method bridges for unchecked buffer boundary overflows (`JNI-SEC-001`).

- **Cryptographic VEX Attestation Engine (`VexAttestation`)**:
  Generates machine-readable vulnerability exploitability exchange (VEX) documents in CycloneDX v1.5 BOM and SPDX v3.0 JSON-LD formats with standardized analysis states and machine justifications. Encapsulates attestations into in-toto v1.0 Statements and signs/verifies Dead Simple Signing Envelopes (DSSE v1) using zero-dependency Node.js native `crypto` with Ed25519 and ECDSA (P-256) keypairs.
- **WebAssembly (WASM) Sandbox Runtime Policy Verification (`WasmPolicyAuditor`)**:
  Performs low-level bytecode inspection of `.wasm` binaries decoding LEB128 integers, section definitions, and host imports. Detects unbounded linear memory (`WASM-SEC-001`), insecure WASI host capabilities (`WASM-SEC-002`), reflection/JNI leaks (`WASM-SEC-003`), and unverified binary loads (`WASM-SEC-004`). Automatically synthesizes least-privilege WASI capability sandboxing policies.
- **Autonomous CI/CD Automated PR Review Bot (`PrReviewer` & `PrDiffParser`)**:
  Parses unified git diffs, matches SAST/SCA findings against modified lines, and cleanly partitions introduced vulnerabilities from pre-existing baseline findings. Synthesizes standard GitHub Pull Request Review API payloads with automated remediation suggestions (`\`\`\`suggestion`) powered by `PatchGenerator`.
- **Distributed CI Cloud Cache (`DistributedCache`)**:
  Eliminates redundant AST parsing and taint tracking in enterprise CI runners. Supports local atomic caching, HTTP REST artifact endpoints with Bearer auth, and zero-dependency AWS S3 / Google Cloud Storage buckets implementing native SigV4 signing without third-party AWS SDKs.
- **SAST Exploit Verification & Auto-PoC Synthesizer (`PoCSynthesizer` & `ConstraintSolver`)**:
  Solves symbolic AST branch conditions along taint traces to synthesize concrete exploit verification assets. Generates ready-to-run `curl` commands, Python verification scripts, and JUnit 5 test harnesses asserting dangerous sink invocation, calculating CVSS v3.1 exploit code maturity.
- **eBPF Runtime Kernel Observability & Dynamic Security Policy Engine (`EbpfPolicyGenerator`)**:
  Correlates static SAST findings directly to Linux kernel tracepoints (`execve`, `openat`, `connect`, `mprotect`). Generates `bpftrace` scripts, Cilium Tetragon Kubernetes `TracingPolicy` manifests, and libbpf C programs to monitor and enforce runtime syscall boundaries for running JVM instances.
- **Modern Kotlin 1.9/2.0+ Pratt AST Parser (`KotlinParser`)**:
  Native AST parsing for Kotlin files (`.kt`, `.kts`). Recognizes classes, data classes, sealed hierarchies, interfaces, companion objects, extension functions, lambdas, safe calls (`?.`), elvis operators (`?:`), when expressions, and string templates (`"${untrusted}"`), creating AST nodes directly analyzable by `TaintEngine` and detection rules.
- **Android Manifest & Mobile Code Security Subsystem (`ManifestAuditor` & `AndroidSecurityRules`)**:
  Static analysis of `AndroidManifest.xml` identifying unprotected exported components (`ANDROID-SEC-001`), insecure deeplinks lacking App Links `autoVerify` (`ANDROID-SEC-002`), dangerous debug/backup/cleartext runtime flags (`ANDROID-SEC-003`), and permissive ContentProvider permissions (`ANDROID-SEC-004`). In code, detects high-risk WebView interfaces (`ANDROID-SEC-005`), world-readable storage modes (`ANDROID-SEC-006`), and mutable PendingIntents (`ANDROID-SEC-007`).
- **Cloud-Native Microservices Cross-Boundary Taint Tracing (`DistributedCallGraph`)**:
  Maps multi-service topologies across Spring Cloud OpenFeign interfaces (`@FeignClient`), REST endpoints (`@RestController`), gRPC protobuf stubs, and event-driven message listeners/producers (`@KafkaListener`, `@RabbitListener`, `kafkaTemplate.send()`). Traces untrusted data flow originating in upstream callers across RPC and event bus boundaries into remote downstream sinks (`DIST-SEC-001`).
- **Dynamic DAST Fuzzing Seed & Jazzer Harness Generator (`FuzzSeedGenerator`)**:
  Bridges static SAST findings directly into dynamic coverage-guided fuzzers. Generates ready-to-run Jazzer Java test harnesses implementing `fuzzerTestOneInput(FuzzedDataProvider data)`, AFL++ / LibFuzzer token dictionaries (`.dict`), and tailored seed payload files for detected vulnerability sinks.
- **Distributed Multi-Threaded Worker Pool (`WorkerPool`)**:
  Harnesses Node.js `node:worker_threads` for parallelized AST construction and rule evaluation across CPU cores. Features adaptive file batching, queue backpressure throttling, automatic thread crash recovery, zero-zombie teardown (`pool.terminate()`), and deterministic single-threaded fallback.
- **Enterprise Monorepo Cross-Module Taint Graph (`MonorepoGraph`)**:
  Autonomously resolves multi-module topologies across Maven `<modules>` and Gradle `include` settings. Synthesizes a unified cross-module call graph to track untrusted data flow originating in web-tier controllers across module boundaries into data-tier sinks (`SOURCE` -> `CROSS_MODULE_CALL` -> `SINK`).
- **Real-Time Live Advisory Stream & Offline Cryptographic Snapshots (`AdvisoryStream`)**:
  Integrates Open Source Vulnerabilities (OSV) v1 schema and GitHub Security Advisory (GHSA) feeds. Enforces SHA-256 digest validation on offline snapshot archives for air-gapped environments and enriches SCA findings with live CVE identifiers, upgraded CVSS v3.1 vectors, and vendor mitigations.
- **SARIF Baseline Suppression & Drift-Resilient Triage (`SuppressionStore`)**:
  Maintains `.sarif-suppressions.json` baseline stores with dual-layer identity matching (`ruleId`, relative file path, and SHA-256 `lineHash`). Prevents triage invalidation during normal code refactoring and serializes compliant OASIS SARIF v2.1.0 `suppressions` for GitHub Code Scanning.

</details>

---

## Key Capabilities

1. **Zero Runtime Dependencies**: Standard ESM only using native Node.js primitives (`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`). No third-party parsers, native binaries, or JVM requirements.
2. **Project Loom Virtual Threads & Concurrency Race Hazard Analyzer**: Audits Java 21+ Project Loom applications for pinned carrier threads in `synchronized` blocks (`LOOM-SEC-001`), unconfined `ThreadLocal` memory leakage (`LOOM-SEC-002`), `StructuredTaskScope` cancellation hazards (`LOOM-SEC-003`), and shared mutable collection data race hazards (`LOOM-SEC-004`).
3. **OpenRewrite Autonomous Declarative Security Recipe Runner**: Executes semantic AST refactoring migrations across Jakarta EE (`javax.*` to `jakarta.*`), Spring Security 6 deprecations (lambda DSL and `requestMatchers`), crypto modernizations (MD5/DES to SHA-256/AES-GCM), parameterized logging, and OWASP XXE mitigations.
4. **GraalVM Native Image & Panama FFM Memory Safety Verifier**: Audits GraalVM reflection descriptors (`reflect-config.json`), Java 22+ Panama Foreign Function & Memory (FFM) unbounded reinterpretation (`FFM-SEC-001`) and use-after-free hazards (`FFM-SEC-002`), and legacy JNI unchecked buffer boundaries (`JNI-SEC-001`).
5. **Cryptographic VEX Attestation Engine**: Exports CycloneDX v1.5 and SPDX v3.0 vulnerability exploitability exchange documents signed with Ed25519/ECDSA in-toto DSSE envelopes.
6. **WebAssembly (WASM) Sandbox Runtime Policy Verification**: Bytecode-level inspection of `.wasm` binaries and Java/Kotlin host integration ASTs with automated least-privilege WASI capability policy synthesis.
7. **Autonomous CI/CD Automated PR Review Bot**: Matches scanner findings against git diff modified lines, partitioning introduced vs pre-existing findings, and synthesizing GitHub PR Review API payloads with automated inline patch suggestions.
8. **Distributed CI Cloud Cache**: Synchronizes AST and findings cache snapshots across CI runners via local filesystem, HTTP REST, or zero-dependency AWS S3 / GCS with native SigV4 signing.
9. **Automated Exploit Verification & PoC Synthesizer**: Generates executable `curl` commands, Python scripts, and JUnit 5 test harnesses solving AST path conditions for detected vulnerabilities.
10. **Linux eBPF Observability & Tetragon Policy Engine**: Translates SAST findings into `bpftrace` scripts, Cilium Tetragon Kubernetes `TracingPolicy` manifests, and libbpf C probes.
11. **Dual Java & Kotlin Pratt Precedence Parsers**: High-throughput recursive-descent parsers handling complex Java 8-21+ records and pattern matching as well as Kotlin 1.9/2.0+ extension functions, lambdas, and string templates.
12. **Android Security & Manifest Audit Subsystem**: Scans `AndroidManifest.xml` for exported components, unverified deeplinks, and insecure flags, auditing WebView bridges, world-readable storage, and mutable PendingIntents.
13. **Cloud-Native Microservices Distributed Taint Tracing**: Links OpenFeign clients, gRPC protobuf stubs, and Kafka/RabbitMQ message buses, tracing distributed taint across service network boundaries.
14. **Dynamic DAST Fuzzing Corpus & Jazzer Harness Synthesis**: Generates ready-to-run Jazzer Java test harnesses, AFL++ dictionaries, and concrete injection seeds for verified SAST taint findings.
15. **Multi-Threaded Worker Pool Scanning Engine**: Native `node:worker_threads` worker pool distributing AST parsing and rule evaluation across CPU cores with queue throttling and automatic single-threaded fallback.
16. **Enterprise Monorepo Cross-Module Taint Graph**: Automatically discovers multi-module Maven (`<modules>`) and Gradle (`include`) layouts, tracing taint propagation across module boundaries from API controllers to data sinks.
17. **Real-Time Live Advisory Stream & Offline Snapshots**: Ingests OSV v1 and GHSA vulnerability databases with SHA-256 offline snapshot integrity verification and dynamic SCA findings enrichment.
18. **SARIF Baseline Suppression & Triage Store**: Manages `.sarif-suppressions.json` baselines with SHA-256 line-hash drift resilience, expiration tracking, and native OASIS SARIF 2.1.0 suppression output.
19. **Inter-Procedural Data-Flow Analysis**: Tracks tainted data across method invocations, variable reassignments, and `StringBuilder` accumulations while respecting verified sanitizers.
20. **12 Built-In Detection Rules**: Pre-configured rules covering OWASP Top 10 (2026 update) and CWE classifications with FIRST CVSS v3.1 base score vectors.
21. **Multi-Manifest SCA Engine**: Parses Maven `pom.xml` with recursive property substitution and Gradle Groovy/Kotlin manifests with offline CVE database checks.
22. **Persistent SHA-256 Incremental Cache**: Skips unchanged source files using cryptographic hashing while preserving call-graph integrity for sub-second enterprise scans.
23. **Automated Remediation Patch Generator**: Generates unified diff (`.patch`) files proposing secure alternatives or applies fixes in-place via `--remediate`.
24. **Language Server Protocol Daemon (LSP v3.17)**: Stdio-based daemon serving real-time diagnostics and interactive quick-fixes to IntelliJ IDEA, VS Code, and Eclipse.
25. **Strict False-Positive Elimination**: 100% detection rate on vulnerable fixtures with 0 false positives on canonicalized and sanitized code patterns.
26. **AI/ML Model Deserialization & Tensor Memory Auditor**: Audits Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java, and PMML model loading routines for unverified weights loading (`AIML-SEC-001`), custom operator DLL/SO execution (`AIML-SEC-002`), remote model repo SSRF (`AIML-SEC-003`), and unbounded tensor allocations (`AIML-SEC-004`).
27. **Post-Quantum Cryptography (PQC) & NIST FIPS Migration Validator**: Static cryptographic AST analysis detecting classical public-key cryptography (RSA, ECDSA, ECDH) vulnerable to Shor's algorithm (`PQC-SEC-001`), flagging pre-standard draft parameters (`PQC-SEC-002`), enforcing hybrid dual-KEM (`X25519MLKEM768`) in TLS (`PQC-SEC-003`), and detecting quantum downgrade hazards (`PQC-SEC-004`) with automated FIPS 203/204 migration plan synthesis.
28. **Supply Chain Continuous Dependency Firewall & VEX Reachability Graph**: Maps Maven and Gradle dependency trees to static application call-paths to determine whether critical CVE vulnerable methods are reachable (`FW-SEC-001`), detects typosquatting namespaces (`FW-SEC-002`), unpinned snapshot dependencies (`FW-SEC-003`), and plaintext HTTP repository mirrors (`FW-SEC-004`), automatically enriching VEX attestations with `code_not_reachable` justifications.
29. **Java 25 Ahead-of-Time (AOT) Cache & Class Pre-Initialization Verifier**: Audits Project Leyden CDS / Java 25 AOT heap archives and static initialization blocks (`<clinit>`) for mutable secrets baked into native archives (`AOT-SEC-001`), PRNG seed pre-baking (`AOT-SEC-002`), dynamic runtime host state capture (`AOT-SEC-003`), and insecure Leyden AOT configuration options (`AOT-SEC-004`).
30. **Jakarta REST & MicroProfile Reactive Security Stream Verifier**: Audits reactive streaming pipelines (Project Reactor, SmallRye Mutiny, RxJava 3, Jakarta REST SSE) for unbounded SSE backpressure DoS (`REAC-SEC-001`), reactive context propagation leaks (`REAC-SEC-002`), silent error swallowing (`REAC-SEC-003`), and unmetered stream ingestion (`REAC-SEC-004`).
31. **Hardware Security Module (HSM) & SunPKCS11 Native Key Lifecycle Auditor**: Audits SunPKCS11 configuration files and ASTs across Cloud HSMs (AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM) for plaintext PINs (`HSM-SEC-001`), unclosed sessions (`HSM-SEC-002`), insecure key attributes (`CKA_EXTRACTABLE=true`, disabling FIPS mode) (`HSM-SEC-003`), and silent software keystore fallback (`HSM-SEC-004`).
32. **Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS SAN Verifier**: Static AST and SPIRE configuration auditor detecting missing SPIFFE ID checks (`SPIFFE-SEC-001`), static SVID credential caching lacking dynamic rotation (`SPIFFE-SEC-002`), JWT-SVID audience bypass (`SPIFFE-SEC-003`), and plaintext transport fallback (`SPIFFE-SEC-004`).
33. **Real-time Memory Profiler & Off-Heap Netty ByteBuf Leak Detector**: Audits Netty channel handlers and JVM configurations for unreleased direct ByteBuf memory (`NETTY-SEC-001`), insecure leak detection levels in production (`NETTY-SEC-002`), unbounded direct buffer allocations in hot loops (`NETTY-SEC-003`), and reference-count double-free hazards (`NETTY-SEC-004`).
34. **GraalVM Substrate VM Polyglot Context Isolation Auditor**: Inspects GraalVM multi-language Polyglot `Context` configurations for unrestricted host reflection (`POLY-SEC-001`), excessive guest privileges (`allowAllAccess`, `allowNativeAccess`, `allowCreateProcess`, `allowIO`) (`POLY-SEC-002`), missing resource thresholds and execution limits (`POLY-SEC-003`), and high-privilege Java objects injected into guest bindings (`POLY-SEC-004`).
35. **Distributed Tracing W3C TraceContext & Baggage Taint Correlator**: Audits OpenTelemetry and W3C trace propagation for unescaped baggage header injection (`TRACE-SEC-001`), untruncated span attribute memory DoS (`TRACE-SEC-002`), sensitive credential and PII leakages into distributed span attributes (`TRACE-SEC-003`), and unvalidated upstream traceparent spoofing (`TRACE-SEC-004`).
36. **Enterprise Kerberos / SPNEGO Ticket Replay & GSS-API Credential Auditor**: Inspects Java GSS-API, JAAS, and Spring Security Kerberos for disabled replay cache (`KERB-SEC-001`), missing mutual authentication in SPNEGO security contexts (`KERB-SEC-002`), unconstrained credential delegation hazards (`KERB-SEC-003`), and weak encryption types / excessive ticket lifetimes in `krb5.conf` (`KERB-SEC-004`).
37. **Java Cryptography Architecture (JCA) Custom Security Provider Integrity Verifier**: Audits custom `java.security.Provider` registrations, SPI implementations, and `java.security` properties for provider position 1 hijacking (`JCA-SEC-001`), missing JAR code signing and CodeSource certificate verification (`JCA-SEC-002`), timing side-channels in SPI byte comparisons (`JCA-SEC-003`), and insecure IV/nonce generation (`JCA-SEC-004`).
38. **Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Leak Verifier**: Audits OpenJDK JFR custom event publishers and `.jfc` profiles for sensitive credential and PII emission (`JFR-SEC-001`), unbounded event buffer allocations under high throughput (`JFR-SEC-002`), unauthenticated JMX flight recording triggers (`JFR-SEC-003`), and insecure JFC disk profiles with unrestricted file paths (`JFR-SEC-004`).
39. **Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding Auditor**: Audits Spring Security OAuth2 and Nimbus SDK implementations for missing token binding validation on DPoP/MTLS endpoints (`OAUTH-SEC-001`), DPoP proof replay vulnerabilities (`OAUTH-SEC-002`), authorization code injection & insecure PKCE configuration (`OAUTH-SEC-003`), and insecure client credentials transmission (`OAUTH-SEC-004`).
40. **Static Secret Zeroization & JVM Native Heap Scavenging Security Verifier**: Audits immutable `String` usage for passwords and cryptographic keys (`ZERO-SEC-001`), missing `Arrays.fill(..., 0)` zeroization in `finally` blocks (`ZERO-SEC-002`), static secret array persistence across runtime (`ZERO-SEC-003`), and unsafe secret stringification or logging leaks (`ZERO-SEC-004`).
41. **Bouncy Castle OpenPGP & Signed Detached Armor Cryptographic Verifier**: Audits Bouncy Castle OpenPGP signature verification for unverified subkey expiration / revocation (`PGP-SEC-001`), deprecated MD5/SHA-1 digest algorithms (`PGP-SEC-002`), missing master key fingerprint validation on imported keyrings (`PGP-SEC-003`), and unchecked armored ASCII streams / boundary smuggling (`PGP-SEC-004`).
42. **Java Native Interface (JNI) Boundary Sanitization & Raw Pointer Safety Auditor**: Audits Java native method declarations and JNI C/C++ bridge implementations for unvalidated array offset/length boundary math (`JNI-SEC-001`), missing critical buffer releases causing native memory leaks (`JNI-SEC-002`), unchecked JNI exception states prior to return (`JNI-SEC-003`), and untrusted DLL/SO shared library loading (`JNI-SEC-004`).
43. **Java Security Manager Deprecation & Modern Architecture Migration Subsystem**: Audits codebases for deprecated `System.setSecurityManager()` and `AccessController.doPrivileged()` usage (JEP 411 / JEP 486) (`SM-MIG-001`), custom `SecurityManager` subclasses with permissive checkPermission implementations (`SM-SEC-002`), deficiency of in-process SecurityManager without OS container sandboxing (`SM-SEC-003`), and synthesizes OpenRewrite modernizing recipes (`SM-SEC-004`).
44. **Java HTTP/2 & HTTP/3 Rapid Reset & Stream Multiplexing DoS Auditor**: Audits Netty, Undertow, Jetty, and Tomcat HTTP/2 configurations for RST_STREAM rapid reset cancellation floods (CVE-2023-44487) (`H2-SEC-001`), unbounded concurrent stream allocations (`H2-SEC-002`), HPACK dynamic header table decompression bombs (`H2-SEC-003`), and CONTINUATION frame flood attacks (CVE-2024-27983) (`H2-SEC-004`).
45. **Jakarta JSON Processing (JSON-P) & JSON-B Infinite Recursion & Parser Bomb Verifier**: Audits Jakarta JSON-P, Jackson, and Gson parser routines for unbounded recursive deserialization stack exhaustion (`JSON-SEC-001`), missing StreamReadConstraints maximum string/depth constraints (`JSON-SEC-002`), insecure polymorphic default typing RCE gadgets (`JSON-SEC-003`), and unconstrained BigDecimal/BigInteger scale CPU exhaustion (`JSON-SEC-004`).
46. **AWS SDK v2 & Azure Identity Cloud Credential IMDSv1 SSRF & STS Session Hijack Auditor**: Audits Java cloud SDK integrations for EC2 IMDSv1 SSRF fallback without IMDSv2 token enforcement (`CLOUD-SEC-001`), missing externalId in AWS STS AssumeRole cross-account delegation (`CLOUD-SEC-002`), static temporary credential persistence (`CLOUD-SEC-003`), and permissive default credential provider chains (`CLOUD-SEC-004`).
47. **Apache Pulsar & RabbitMQ AMQP Message Routing & DLQ Injection Auditor**: Audits message-driven architectures for dynamic routing key injection (`AMQP-SEC-001`), unacknowledged dead-letter queue (DLQ) infinite poison pill redelivery loops (`AMQP-SEC-002`), missing end-to-end payload message signature / encryption in multi-tenant namespaces (`AMQP-SEC-003`), and unauthenticated plaintext broker endpoint connection fallback (`AMQP-SEC-004`).
48. **Java Cryptography Extension (JCE) Encrypted Private Key & KeyStore PKCS#12 Tampering Verifier**: Audits Java KeyStore (JKS, PKCS#12, BCFKS) for weak password-based encryption algorithms (`KEYSTORE-SEC-001`), missing integrity MAC verification on PKCS#12 key stores loaded with null password (`KEYSTORE-SEC-002`), hardcoded keystore passwords in constructor parameters (`KEYSTORE-SEC-003`), and unclosed / unzeroized `KeyStore.PasswordProtection` instances (`KEYSTORE-SEC-004`).
49. **gRPC Java & Protobuf Infinite Message Recursion & Reflection Denial-of-Service Verifier**: Audits gRPC Java servers, client stubs, and Protobuf runtimes for unconstrained max inbound message size causing OOM DoS (`GRPC-SEC-001`), gRPC Server Reflection enabled in production profiles (`GRPC-SEC-002`), missing per-RPC deadline / timeout context propagation (`GRPC-SEC-003`), and unvalidated gRPC metadata header injection (`GRPC-SEC-004`).
50. **Spring Boot Actuator & Micrometer Prometheus Metrics Exposure & Heap Dump Exfiltration Auditor**: Audits Spring Boot Actuator endpoints and Micrometer metrics for unrestricted `/actuator/heapdump` exposure leaking passwords/keys (`ACTUATOR-SEC-001`), unauthenticated actuator endpoints on public web interfaces (`ACTUATOR-SEC-002`), sensitive environment property leakage via `/actuator/env` without key masking (`ACTUATOR-SEC-003`), and Prometheus metrics cardinality explosion DoS via unbounded user/IP tags (`ACTUATOR-SEC-004`).
51. **Redis / Lettuce & Redisson Reactive Distributed Lock Race Condition & Command Injection Verifier**: Audits Jedis, Lettuce, Redisson, and Spring Data Redis for command injection via dynamic string concatenation in `eval()`/`execute()` (`REDIS-SEC-001`), distributed lock TTL lease expiration race hazards without watchdog auto-renewal or finally blocks (`REDIS-SEC-002`), plaintext transport encryption fallback (`redis://` without SSL) (`REDIS-SEC-003`), and unconstrained reactive Redis pipeline buffer growth / wildcard keys scans (`REDIS-SEC-004`).
52. **Apache Dubbo & Hessian2 RPC Remote Code Execution & Serialization Filter Verifier**: Audits Apache Dubbo RPC framework and Hessian2 protocol for missing `SerializableClassChecker` serialization filters allowing deserialization RCE (`DUBBO-SEC-001`), exposed unauthenticated QOS or telnet management interfaces accepting foreign IP traffic (`DUBBO-SEC-002`), generic reflection invoke (`GenericService.$invoke`) gadget manipulation (`DUBBO-SEC-003`), and plaintext unauthenticated ZooKeeper/Nacos registry coordination (`DUBBO-SEC-004`).
53. **HashiCorp Vault & Transit Secret Engine Verifier**: Audits Spring Cloud Vault and BetterCloud Vault drivers for hardcoded root tokens (`VAULT-SEC-001`), missing lease renewal listeners (`VAULT-SEC-002`), plaintext transit logging (`VAULT-SEC-003`), and disabled SSL verification (`VAULT-SEC-004`).
54. **Apache Cassandra & ScyllaDB CQL Injection Auditor**: Audits Datastax Java Driver and Spring Data Cassandra for CQL injection in `SimpleStatement` (`CASS-SEC-001`), `ALLOW FILTERING` full-cluster DoS (`CASS-SEC-002`), missing node TLS (`CASS-SEC-003`), and unpaged result set memory exhaustion (`CASS-SEC-004`).
55. **Apache Shiro & Spring Security Session Hijacking Verifier**: Audits Apache Shiro and Spring Session for hardcoded AES RememberMe cipher keys (`SHIRO-SEC-001`), session fixation vulnerabilities (`SHIRO-SEC-002`), URL path traversal bypass (`SHIRO-SEC-003`), and missing cookie security flags (`SHIRO-SEC-004`).
56. **Netflix Eureka & Spring Cloud Consul Service Discovery Verifier**: Audits service registry endpoints for unauthenticated registration (`EUREKA-SEC-001`), cleartext HTTP heartbeats missing mTLS (`EUREKA-SEC-002`), instance metadata injection routing poisoning (`EUREKA-SEC-003`), and unvalidated DNS SRV lookups (`EUREKA-SEC-004`).
57. **Resilience4j & Hystrix Circuit Breaker Fallback Auditor**: Audits circuit breaker configurations for silent fallback exception swallows bypassing authorization (`RESIL-SEC-001`), unbounded bulkhead thread pool queue capacity (`RESIL-SEC-002`), dynamic user input in metric tags (`RESIL-SEC-003`), and missing retry randomized jitter (`RESIL-SEC-004`).
58. **Apache Velocity & FreeMarker Template Sandboxing Verifier**: Audits template engines for server-side template injection (SSTI) via dynamic evaluation (`TEMPLATE-SEC-001`), unsafe `TemplateClassResolver` reflection execution (`TEMPLATE-SEC-002`), resource loader path traversal (`TEMPLATE-SEC-003`), and disabled auto-escaping (`TEMPLATE-SEC-004`).
59. **Apache Camel & Spring Integration Route Injection Auditor**: Audits enterprise integration flows for dynamic recipient list route injection (`CAMEL-SEC-001`), routing slip header tampering (`CAMEL-SEC-002`), unsafe unmarshaling deserialization (`CAMEL-SEC-003`), and plaintext broker endpoints (`CAMEL-SEC-004`).
60. **Micronaut Security & Keycloak OIDC Token Verifier**: Audits token resolvers and Keycloak adapters for token expiration clock skew bypass (`OIDC-SEC-001`), JWS 'none' algorithm acceptance (`OIDC-SEC-002`), insecure refresh token rotation (`OIDC-SEC-003`), and permissive callback CORS allow-origin (`OIDC-SEC-004`).
61. **Apache Solr & Elasticsearch Lucene Query Injection Verifier**: Audits search clients for raw Lucene query injection (`SOLR-SEC-001`), dynamic Painless script score RCE (`SOLR-SEC-002`), unconstrained deep pagination memory DoS (`SOLR-SEC-003`), and cleartext search cluster transport (`SOLR-SEC-004`).
62. **Temporal & Camunda BPMN Workflow State Tampering Auditor**: Audits workflow definitions and execution clients for dynamic signal/query injection (`WORKFLOW-SEC-001`), unauthenticated cluster transport missing mTLS (`WORKFLOW-SEC-002`), unbounded history event cardinality loop DoS (`WORKFLOW-SEC-003`), and untrusted DataConverter deserialization (`WORKFLOW-SEC-004`).
63. **Apache Ignite & Hazelcast In-Memory Data Grid (IMDG) Verifier**: Audits compute grids and distributed caches for insecure peer class loading RCE (`IMDG-SEC-001`), missing in-transit TLS encryption (`IMDG-SEC-002`), hardcoded cluster credentials (`IMDG-SEC-003`), and unauthenticated management consoles (`IMDG-SEC-004`).
64. **Neo4j & Apache TinkerPop Gremlin Graph Query Injection Auditor**: Audits graph database clients for raw Cypher/Gremlin query injection (`GRAPH-SEC-001`), unbounded variable-length relationship traversal depth DoS (`GRAPH-SEC-002`), missing Bolt protocol TLS encryption (`GRAPH-SEC-003`), and unrestricted APOC procedures (`GRAPH-SEC-004`).
65. **Apache Flink & Spark Streaming State Store Deserialization Auditor**: Audits streaming state backends for unsafe generic/Kryo serialization (`STREAM-SEC-001`), unencrypted state store checkpoints and savepoints in distributed storage (`STREAM-SEC-002`), unvalidated state evolution and schema migration injection (`STREAM-SEC-003`), and unbounded RocksDB native off-heap memory consumption DoS (`STREAM-SEC-004`).
66. **MinIO & AWS S3 Java SDK Presigned URL Exfiltration Auditor**: Audits S3 object storage clients for excessive presigned URL expiration lifetimes (`S3-SEC-001`), insecure public canned ACL assignments (`S3-SEC-002`), missing server-side encryption enforcement (`S3-SEC-003`), and unvalidated object key path traversal (`S3-SEC-004`).
67. **Apache Pulsar & RabbitMQ Dead Letter Queue (DLQ) Poison Pill Verifier**: Audits message consumers for poison pill infinite redelivery loops (`QUEUE-SEC-001`), missing DLQ retention limits & broker storage exhaustion (`QUEUE-SEC-002`), message replay storms without deduplication (`QUEUE-SEC-003`), and unencrypted sensitive payload forwarding to dead letter queues (`QUEUE-SEC-004`).
68. **Envoy & Spring Cloud Gateway Route Filter & Header Smuggling Auditor**: Audits Spring Cloud Gateway routes and Envoy Java control plane configurations for dynamic route URI injection (`GATEWAY-SEC-001`), HTTP hop-by-hop header smuggling and untrusted `X-Forwarded-*` forwarding (`GATEWAY-SEC-002`), missing `RequestRateLimiter` filters (`GATEWAY-SEC-003`), and wildcard CORS origin reflection (`GATEWAY-SEC-004`).
69. **Quarkus & Helidon MicroProfile Fault Tolerance Verifier**: Audits `@Fallback`, `@Bulkhead`, `@Retry`, and `@CircuitBreaker` configurations for missing fallback targets and raw exception leakage (`FAULT-SEC-001`), unbounded bulkhead queues (`FAULT-SEC-002`), infinite retries or missing `abortOn` on security methods (`FAULT-SEC-003`), and dynamic circuit breaker tag cardinality injection (`FAULT-SEC-004`).
70. **Apache Geode & GemFire Distributed Lock & Cache Injection Auditor**: Audits Geode/GemFire queries, management consoles, and locks for raw OQL concatenation injection (`GEODE-SEC-001`), unauthenticated JMX exposure (`GEODE-SEC-002`), missing cluster/locator/server SSL/TLS (`GEODE-SEC-003`), and unconstrained distributed lock leases (`GEODE-SEC-004`).
71. **Apache Airflow & Dagster Orchestration Auditor**: Audits Apache Airflow Java SDK and Dagster clients for dynamic DAG run configuration injection (`DAG-SEC-001`), deprecated experimental APIs and cleartext auth transport (`DAG-SEC-002`), XCom deserialization (`DAG-SEC-003`), and unbounded batch DAG triggers (`DAG-SEC-004`).
72. **Apache Druid & ClickHouse OLAP Query Auditor**: Audits Druid SQL and ClickHouse JDBC drivers for dynamic SQL concatenation (`OLAP-SEC-001`), unbounded vector batch scans (`OLAP-SEC-002`), unauthenticated coordinator exposure (`OLAP-SEC-003`), and cleartext transport (`OLAP-SEC-004`).
73. **OpenSearch & Apache Lucene Tokenizer Security Auditor**: Audits custom Lucene/OpenSearch tokenizers and plugins for polynomial ReDoS patterns (`SEARCH-SEC-005`), unconstrained byte array buffer allocations (`SEARCH-SEC-006`), Java Security Manager plugin escapes (`SEARCH-SEC-007`), and unauthenticated cluster transport (`SEARCH-SEC-008`).
74. **Apache Pinpoint & SkyWalking APM Agent Instrumentation Auditor**: Audits `ByteBuddy` and `ClassFileTransformer` instrumentations for bootstrap bytecode injection (`APM-SEC-001`), unsigned agent attachment (`APM-SEC-002`), unmasked trace span secrets (`APM-SEC-003`), and unauthenticated collector endpoints (`APM-SEC-004`).
75. **Presto & Trino Distributed Query Engine Security Verifier**: Audits Trino/Presto `ClientSession` and JDBC integrations for session property injection (`TRINO-SEC-001`), dynamic catalog SQL interpolation (`TRINO-SEC-002`), unauthenticated coordinator HTTP endpoints (`TRINO-SEC-003`), and unconstrained query memory limits (`TRINO-SEC-004`).
76. **Eclipse Mosquitto & HiveMQ MQTT Client Broker Security Verifier**: Audits Paho and HiveMQ Java MQTT clients and broker configs for dynamic topic filter injection (`MQTT-SEC-001`), persistent session queue exhaustion (`MQTT-SEC-002`), plaintext `tcp://` port 1883 broker connections (`MQTT-SEC-003`), and unauthenticated multi-tenant message payloads (`MQTT-SEC-004`).

---

## Installation & CLI Usage

### Standalone Executable
```bash
# Clone the repository
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore

# Link CLI globally (optional)
npm link
```

### CLI Commands & Execution Examples

```bash
# 1. Standard full-project SAST & SCA scan
node bin/cli.mjs ./src

# 2. Multi-threaded worker pool scan with incremental caching
node bin/cli.mjs . --threads 8 --cache

# 3. Cloud-native microservices distributed taint tracing
node bin/cli.mjs . --microservices

# 4. Generate DAST fuzzing corpus and Jazzer harnesses for detected findings
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. Enterprise Monorepo Cross-Module Taint Analysis
node bin/cli.mjs . --monorepo

# 6. Live Advisory Stream enrichment (air-gapped with SHA-256 validation)
node bin/cli.mjs . --advisory-file advisories.json

# 7. Audit with SARIF baseline suppression store
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. Record a new finding suppression with justification
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "Analytical batch query in private VPC"

# 9. Automated remediation patch generation
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. Direct in-place code remediation
node bin/cli.mjs ./src --remediate

# 11. Stdio Language Server Protocol (LSP) Daemon
node bin/cli.mjs --lsp

# 12. Remote CI cache pull and push with S3 / HTTP
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. Synthesize exploit PoCs and verification test cases
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. Export Linux eBPF tracepoints and Tetragon runtime policies
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. Export signed in-toto CycloneDX v1.5 VEX attestation
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. WebAssembly sandbox runtime verification & WASI policy synthesis
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. Autonomous CI/CD PR Review Bot against Git diff
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. Audit Project Loom virtual threads for carrier pinning & race hazards
node bin/cli.mjs ./src --audit-loom

# 19. Run OpenRewrite security recipe migration and export patch
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. Audit GraalVM reflection descriptors, Panama FFM and JNI memory safety
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. Audit AI/ML deep learning model loading, custom ops & tensor memory
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. Audit post-quantum cryptographic readiness and generate migration plan
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. Run continuous supply chain dependency reachability firewall
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. Audit Project Leyden AOT cache pre-initialization and JVM flags
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. Audit Jakarta REST & MicroProfile reactive streams and SSE endpoints
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. Audit Hardware Security Module (HSM) SunPKCS11 configuration and key lifecycle
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. Audit Zero-Trust SPIFFE/SPIRE workload identities and trust bundles
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. Audit Netty ByteBuf reference counting and off-heap memory leaks
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. Audit GraalVM Polyglot guest script isolation and sandbox privileges
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. Audit OpenTelemetry distributed tracing and W3C baggage propagation
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. Audit Kerberos GSS-API mutual auth and ticket replay detection
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. Audit Java Cryptography Architecture (JCA) custom provider registration
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. Audit Java Flight Recorder (JFR) custom events and .jfc profiles
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. Audit OAuth 2.1 / OIDC DPoP proof-of-possession and MTLS token binding
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. Audit static secret zeroization and memory hygiene
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json

# 36. Audit OpenPGP signatures, weak digests and keyring integrity
node bin/cli.mjs ./src --audit-pgp --pgp-keyring pubring.asc --pgp-report pgp-report.json

# 37. Audit JNI boundary bounds, memory releases and native library loading
node bin/cli.mjs . --audit-jni --jni-report jni-report.json

# 38. Audit SecurityManager deprecation and synthesize OpenRewrite migration recipe
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. Audit HTTP/2 Rapid Reset and stream multiplexing settings
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. Audit Jakarta JSON processing recursion and parser bombs
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. Audit Cloud SDK credentials and IMDSv1 SSRF fallback
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. Audit GraphQL query depth and schema introspection
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. Audit R2DBC reactive database SQLi and pool starvation
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. Audit Zipkin & Jaeger B3 distributed trace context
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. Audit Apache Pulsar & RabbitMQ AMQP message routing & DLQ poison pill loops
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. Audit Java KeyStore (JKS/PKCS#12) weak PBE algorithms and tampering
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. Audit gRPC unbounded message size and production server reflection DoS
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. Audit Spring Boot Actuator heap dump and metrics DoS
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. Audit Redis distributed lock race condition and command injection
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. Audit Apache Dubbo RPC serialization filters and exposed QOS
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. Audit HashiCorp Vault token revocation, lease renewal and transit secret leaks
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. Audit Apache Cassandra & ScyllaDB CQL injection, ALLOW FILTERING & unpaged scans
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. Audit Apache Shiro & Spring Security session fixation & RememberMe deserialization
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. Audit Netflix Eureka & Spring Cloud Consul service discovery & cleartext endpoints
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. Audit Resilience4j & Hystrix circuit breaker fallback swallows & thread pool DoS
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. Audit Apache Velocity & FreeMarker template injection (SSTI) & path traversal
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. Audit Apache Camel & Spring Integration dynamic route injection & header tampering
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. Audit Micronaut Security & Keycloak OIDC token replay & clock skew bypass
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. Audit Apache Solr & Elasticsearch Lucene query injection & script score RCE
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. Audit Temporal & Camunda BPMN workflow signal/query injection & transport
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. Audit Apache Ignite & Hazelcast peer class loading & cluster TLS
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. Audit Neo4j & TinkerPop Gremlin Cypher/Gremlin injection & traversal bomb
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. Audit Apache Flink & Spark Streaming state deserialization & checkpoints
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. Audit MinIO & AWS S3 presigned URL expiration & object ACLs
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. Audit Apache Pulsar & RabbitMQ DLQ poison pill redelivery & replay storms
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. Audit Envoy & Spring Cloud Gateway dynamic routes, header smuggling & CORS
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. Audit MicroProfile Fault Tolerance fallbacks, bulkheads & retry amplification
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. Audit Apache Geode & GemFire OQL injection, JMX exposure, TLS & distributed locks
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. Audit Apache Kafka Streams schema poisoning, plaintext changelogs & unbounded stores
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. Audit Spring & Jakarta Batch SQL injection, unbounded skip/retry & credential leaks
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. Audit Apache Iceberg & Delta Lake static credentials, path traversal & OOM scans
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. Audit Apache Airflow & Dagster dynamic DAG injection, XCom deserialization & thread pool exhaustion
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. Audit Apache Druid & ClickHouse JDBC dynamic SQL concatenation, vector scan DoS & TLS
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. Audit OpenSearch & Lucene custom tokenizer ReDoS, byte buffer allocation & sandbox escapes
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. Audit Apache Pinpoint & SkyWalking APM bytecode instrumentation, JAR signatures & span telemetry
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. Audit Presto & Trino session property injection, catalog SQL interpolation & query memory bounds
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. Audit Eclipse Mosquitto & HiveMQ MQTT topic injection, offline session queues & broker TLS
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## Programmatic API

```javascript
import {
  scanProject,
  scanProjectAsync,
  scanSource,
  scanSca,
  KotlinParser,
  ManifestAuditor,
  AndroidSecurityRules,
  DistributedCallGraph,
  FuzzSeedGenerator,
  WorkerPool,
  AdvisoryStream,
  MonorepoGraph,
  SuppressionStore,
  DistributedCache,
  PoCSynthesizer,
  EbpfPolicyGenerator,
  VexAttestation,
  WasmPolicyAuditor,
  PrReviewer,
  VirtualThreadAnalyzer,
  RecipeRunner,
  NativeMemoryAuditor,
  AimlModelAuditor,
  PqcValidator,
  DependencyFirewall,
  AotCacheVerifier,
  ReactiveStreamVerifier,
  HsmKeyAuditor,
  SpiffeWorkloadVerifier,
  NettyLeakDetector,
  PolyglotIsolationAuditor,
  DistributedTraceAuditor,
  KerberosGssAuditor,
  JcaProviderVerifier,
  JfrEventAuditor,
  DpopMtlsAuditor,
  SecretZeroizationVerifier,
  OpenPgpVerifier,
  JniBoundaryAuditor,
  SecurityManagerAuditor,
  Http2SecurityAuditor,
  JsonParserAuditor,
  CloudCredentialAuditor,
  GraphqlSecurityAuditor,
  R2dbcSecurityVerifier,
  B3TraceVerifier,
  AmqpSecurityAuditor,
  KeystoreSecurityVerifier,
  GrpcSecurityVerifier,
  ActuatorSecurityAuditor,
  RedisSecurityVerifier,
  DubboSecurityVerifier,
  VaultSecurityVerifier,
  CassandraSecurityAuditor,
  ShiroSecurityVerifier,
  WorkflowSecurityAuditor,
  ImdgSecurityVerifier,
  GraphSecurityAuditor,
  StreamSecurityAuditor,
  S3SecurityAuditor,
  QueueSecurityVerifier,
  GatewaySecurityAuditor,
  FaultToleranceVerifier,
  GeodeSecurityAuditor,
  KafkaStreamAuditor,
  BatchSecurityAuditor,
  LakeTableAuditor,
  DagSecurityAuditor,
  OlapSecurityAuditor,
  TokenizerSecurityAuditor,
  ApmSecurityAuditor,
  TrinoSecurityVerifier,
  MqttSecurityVerifier
} from 'java-vulncore';

// 1. Concurrent multi-threaded scan (WorkerPool)
const asyncResult = await scanProjectAsync('./my-enterprise-monorepo', {
  threads: 8,
  useCache: true,
  monorepo: true,
  microservices: true,
  generateSeeds: './fuzz-output',
  generatePoc: './audit-pocs',
  generateEbpf: './runtime-ebpf',
  baseline: '.sarif-suppressions.json',
  advisoryFile: 'advisories-offline.json'
});
console.log(`Scan completed in ${asyncResult.scanTimeMs}ms with ${asyncResult.findings.length} findings`);

// 2. Cryptographic VEX Attestation (CycloneDX & in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'my-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`VEX Attestation verification status: ${isVerified.valid}`);

// 3. WebAssembly (.wasm) Sandbox Runtime Policy Verification
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. Autonomous CI/CD PR Review Bot
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`PR Review Verdict: ${prReviewResult.event} (${prReviewResult.introduced.length} introduced)`);

// 5. Synchronize Distributed CI Cache (AWS S3 SigV4 or HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. Synthesize Automated Exploit Verification PoCs & JUnit 5 Test Harnesses
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. Generate Linux eBPF bpftrace Probes & Cilium Tetragon Policies
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Java 21 Project Loom Virtual Threads & Concurrency Race Hazard Audit
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`Virtual thread concurrency findings: ${loomFindings.length}`);

// 9. OpenRewrite Semantic Refactoring (Jakarta Migration, Spring 6, Crypto)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`OpenRewrite modifications: ${rewriteOutcome.totalChanges} across ${rewriteOutcome.filesModified} files`);

// 10. GraalVM Native Image & Panama FFM Memory Safety Audit
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. AI/ML Deep Learning Model Loading & Tensor Dimension Audit
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. Post-Quantum Cryptography (PQC) & NIST FIPS Migration Validator
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. Supply Chain Continuous Dependency Firewall & VEX Reachability
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`Dependency Firewall Status: ${firewallOutcome.verdict} (${firewallOutcome.summary.reachableVulnerabilities} reachable CVEs)`);

// 14. Java 25 Ahead-of-Time (AOT) Cache & Class Pre-Initialization Audit
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Jakarta REST & MicroProfile Reactive Security Stream Verification
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. Hardware Security Module (HSM) & SunPKCS11 Native Key Lifecycle Audit
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS SAN Verification
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Netty ByteBuf Off-Heap Leaks & Memory Profiler Audit
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. GraalVM Substrate VM Polyglot Context Isolation Audit
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. Distributed Tracing W3C TraceContext & Baggage Taint Audit
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. Enterprise Kerberos / SPNEGO Replay & Mutual Auth Audit
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Java Cryptography Architecture (JCA) Custom Provider Integrity Audit
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Audit
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. OAuth 2.1 / OIDC DPoP Proof of Possession & MTLS Token Binding Audit
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. Static Secret Zeroization & JVM Native Heap Scavenging Audit
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Bouncy Castle OpenPGP Signature & Keyring Integrity Audit
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Java Native Interface (JNI) Boundary & Raw Pointer Safety Audit
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Java Security Manager Deprecation & Modern SM-Free Migration
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');

// 29. Java HTTP/2 & HTTP/3 Rapid Reset & Stream Multiplexing Audit
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Jakarta JSON Processing Recursion & Parser Bomb Audit
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Cloud SDK Credential & IMDSv1 SSRF Audit
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Apache Pulsar & RabbitMQ AMQP Message Routing & Poison Pill DLQ Audit
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Java Cryptography Extension (JCE) KeyStore & PKCS#12 Tampering Audit
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. gRPC Java & Protobuf Infinite Recursion & Reflection DoS Audit
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Spring Boot Actuator & Micrometer Metrics Exposure Audit
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Redis Distributed Lock & Command Injection Audit
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Apache Dubbo & Hessian2 Serialization Filter Audit
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. HashiCorp Vault Token Revocation & Plaintext Leaks Audit
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Cassandra & ScyllaDB CQL Injection & ALLOW FILTERING Audit
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Apache Shiro & Spring Security Session Hijacking Audit
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Netflix Eureka & Spring Cloud Consul Service Discovery Audit
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Resilience4j & Hystrix Circuit Breaker Security Audit
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Apache Velocity & FreeMarker Template Security Audit
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Apache Camel & Spring Integration Route & Header Security Audit
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Micronaut Security & Keycloak OIDC Token Verification
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Apache Solr & Elasticsearch Lucene Query Injection Audit
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Envoy & Spring Cloud Gateway Route & Header Smuggling Audit
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 48. MicroProfile Fault Tolerance Fallback, Bulkhead & Retry Audit
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 49. Apache Geode & GemFire OQL Injection, JMX, TLS & Distributed Lock Audit
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 50. Apache Pinpoint & SkyWalking APM Bytecode Instrumentation & Telemetry Leak Audit
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 51. Presto & Trino Session Property Injection & Query Memory Security Audit
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 52. Eclipse Mosquitto & HiveMQ MQTT Client Topic Injection & Broker Security Audit
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');
```

---

## Verification & Test Suite

All algorithms, AST parser features, security rules, multi-threaded worker pools, monorepo analyzers, Android auditors, distributed call graphs, fuzzing generators, distributed cache engines, PoC synthesizers, eBPF policy generators, VEX attestations, WASM sandbox verifiers, Loom virtual thread hazard analyzers, OpenRewrite recipe refactorers, GraalVM / Panama FFM native memory safety verifiers, AI/ML model deserialization auditors, PQC NIST FIPS migration validators, supply chain dependency firewalls, Project Leyden AOT cache verifiers, Jakarta reactive stream verifiers, HSM PKCS#11 key auditors, Zero-Trust SPIFFE/SPIRE workload verifiers, Netty ByteBuf leak detectors, GraalVM polyglot context isolation auditors, OpenTelemetry distributed tracing auditors, Kerberos GSS-API auditors, JCA provider integrity verifiers, JFR custom event verifiers, OAuth 2.1 DPoP token binding auditors, static secret zeroization verifiers, OpenPGP cryptographic verifiers, JNI boundary safety auditors, SecurityManager deprecation verifiers, HTTP/2 rapid reset auditors, Jakarta JSON parser bomb verifiers, Cloud SDK credential auditors, GraphQL depth verifiers, R2DBC reactive SQL auditors, B3 distributed trace inspectors, Apache Pulsar & RabbitMQ AMQP message routing auditors, Java KeyStore PKCS#12 tampering verifiers, gRPC Java unbounded message recursion verifiers, HashiCorp Vault token revocation & transit leaks verifiers, Apache Cassandra & ScyllaDB CQL injection auditors, Apache Shiro session hijacking verifiers, Netflix Eureka & Consul service discovery tampering verifiers, Resilience4j & Hystrix circuit breaker fallback auditors, Apache Velocity & FreeMarker template engine sandboxing verifiers, Apache Camel & Spring Integration dynamic route injection auditors, Micronaut Security & Keycloak OIDC token verifiers, Apache Solr & Elasticsearch Lucene query injection verifiers, Temporal & Camunda BPMN workflow state tampering verifiers, Apache Ignite & Hazelcast IMDG remote code execution verifiers, Neo4j & Apache TinkerPop Gremlin graph query injection verifiers, Apache Flink & Spark Streaming state store deserialization verifiers, MinIO & AWS S3 object ACL verifiers, Apache Pulsar & RabbitMQ DLQ verifiers, Envoy & Spring Cloud Gateway auditors, MicroProfile Fault Tolerance verifiers, Apache Geode & GemFire cache auditors, Apache Kafka Streams & Debezium CDC auditors, Spring & Jakarta Batch auditors, Apache Iceberg & Delta Lakehouse auditors, Apache Airflow & Dagster DAG auditors, Apache Druid & ClickHouse OLAP auditors, OpenSearch & Lucene tokenizer auditors, Apache Pinpoint & SkyWalking APM auditors, Presto & Trino query engine verifiers, and Eclipse Mosquitto & HiveMQ MQTT client verifiers are verified through the native Node.js test runner (`node:test`) across 777 tests:

```bash
npm test
```

Verification covers:
- Apache Pinpoint & SkyWalking APM Agent Bytecode Instrumentation & Class Injection Auditor (`ApmSecurityAuditor`, unvalidated ByteBuddy/`ClassFileTransformer` bootstrap bytecode injection `APM-SEC-001`, missing cryptographic signature check on attached Java agent JARs `APM-SEC-002`, unmasked HTTP headers and SQL parameters in trace spans `APM-SEC-003`, and unauthenticated gRPC/REST collector endpoints `APM-SEC-004`).
- Presto & Trino Distributed Query Engine Session Property Injection & Catalog Escape Verifier (`TrinoSecurityVerifier`, unvalidated session property injection bypassing catalog authorization `TRINO-SEC-001`, raw SQL catalog/schema string interpolation `TRINO-SEC-002`, unauthenticated native coordinator HTTP endpoints `TRINO-SEC-003`, and unconstrained query memory spill-to-disk cluster OOM `TRINO-SEC-004`).
- Eclipse Mosquitto & HiveMQ MQTT Client Broker Session Hijacking & Payload Injection Verifier (`MqttSecurityVerifier`, unvalidated dynamic MQTT topic filter and wildcard injection `MQTT-SEC-001`, persistent offline queue memory exhaustion via `cleanSession=false` `MQTT-SEC-002`, unencrypted plaintext `tcp://` port 1883 broker connections `MQTT-SEC-003`, and missing payload signature/authentication in multi-tenant brokers `MQTT-SEC-004`).
- Apache Airflow & Dagster DAG Injection, Druid & ClickHouse OLAP SQL Concatenation, and OpenSearch & Lucene Custom Tokenizer ReDoS Auditors (`DagSecurityAuditor`, `DAG-SEC-001`..`004`; `OlapSecurityAuditor`, `OLAP-SEC-001`..`004`; `TokenizerSecurityAuditor`, `SEARCH-SEC-005`..`008`).
- Envoy & Spring Cloud Gateway Route Filter Injection & Header Smuggling Auditor (`GatewaySecurityAuditor`, dynamic route URI & Envoy rewrite injection `GATEWAY-SEC-001`, HTTP hop-by-hop header smuggling & untrusted `X-Forwarded-*` `GATEWAY-SEC-002`, missing `RequestRateLimiter` filters `GATEWAY-SEC-003`, wildcard CORS with credentials & origin reflection `GATEWAY-SEC-004`).
- Quarkus & Helidon MicroProfile Fault Tolerance Timeout & Thread Bulkhead Leak Verifier (`FaultToleranceVerifier`, missing `@Fallback` targets & raw exception leakage `FAULT-SEC-001`, unbounded bulkhead waiting queues `FAULT-SEC-002`, infinite `@Retry` loops & missing `abortOn` on auth methods `FAULT-SEC-003`, dynamic circuit breaker & telemetry tag cardinality injection `FAULT-SEC-004`).
- Apache Geode & GemFire Distributed Lock Eviction & Cache Injection Auditor (`GeodeSecurityAuditor`, raw OQL concatenation injection `GEODE-SEC-001`, unauthenticated JMX management exposure `GEODE-SEC-002`, missing cluster/locator/server SSL/TLS encryption `GEODE-SEC-003`, unconstrained distributed lock leases `GEODE-SEC-004`).
- Apache Flink & Spark Streaming State Store Deserialization & Checkpoint Tampering Auditor (`StreamSecurityAuditor`, unsafe Kryo/Java serialization `STREAM-SEC-001`, unencrypted checkpoints `STREAM-SEC-002`, schema migration injection `STREAM-SEC-003`, unbounded RocksDB memory DoS `STREAM-SEC-004`).
- MinIO & AWS S3 Java SDK Presigned URL Exfiltration & Insecure Object ACL Auditor (`S3SecurityAuditor`, excessive presigned URL expiry `S3-SEC-001`, public canned ACLs `S3-SEC-002`, missing SSE encryption `S3-SEC-003`, object key path traversal `S3-SEC-004`).
- Apache Pulsar & RabbitMQ Dead Letter Queue (DLQ) Poison Pill & Replay Storm Verifier (`QueueSecurityVerifier`, poison pill redelivery loops `QUEUE-SEC-001`, missing DLQ retention limits `QUEUE-SEC-002`, replay storms without deduplication `QUEUE-SEC-003`, cleartext sensitive payload forwarding `QUEUE-SEC-004`).
- Temporal & Camunda BPMN Workflow State Tampering & Signal Injection Auditor (`WorkflowSecurityAuditor`, dynamic signal/query injection `WORKFLOW-SEC-001`, unauthenticated cluster transport `WORKFLOW-SEC-002`, unbounded history cardinality loop DoS `WORKFLOW-SEC-003`, untrusted DataConverter deserialization `WORKFLOW-SEC-004`).
- Apache Ignite & Hazelcast In-Memory Data Grid (IMDG) Remote Code Execution & Cleartext Cache Verifier (`ImdgSecurityVerifier`, insecure peer class loading RCE `IMDG-SEC-001`, missing in-transit TLS `IMDG-SEC-002`, hardcoded cluster credentials `IMDG-SEC-003`, unauthenticated management console `IMDG-SEC-004`).
- Neo4j & Apache TinkerPop Gremlin Graph Query Injection & Traversal Bomb Auditor (`GraphSecurityAuditor`, raw Cypher & Gremlin injection `GRAPH-SEC-001`, unbounded graph traversal depth DoS `GRAPH-SEC-002`, missing Bolt TLS encryption `GRAPH-SEC-003`, unrestricted APOC procedures `GRAPH-SEC-004`).
- Apache Camel & Spring Integration Dynamic Endpoint Route Injection & Header Tampering Auditor (`CamelSecurityAuditor`, dynamic route injection `CAMEL-SEC-001`, routing slip header tampering `CAMEL-SEC-002`, unsafe unmarshaling deserialization `CAMEL-SEC-003`, plaintext broker endpoints `CAMEL-SEC-004`).
- Micronaut Security & Keycloak OIDC Token Exfiltration & Replay Attack Verifier (`OidcSecurityVerifier`, token expiration clock skew bypass `OIDC-SEC-001`, JWS 'none' algorithm acceptance `OIDC-SEC-002`, insecure refresh token rotation `OIDC-SEC-003`, permissive callback CORS allow-origin `OIDC-SEC-004`).
- Apache Solr & Elasticsearch Lucene Query Injection & Script Score RCE Verifier (`SearchSecurityVerifier`, raw Lucene query syntax injection `SOLR-SEC-001`, dynamic Painless script score RCE `SOLR-SEC-002`, unconstrained deep pagination memory DoS `SOLR-SEC-003`, cleartext search cluster transport `SOLR-SEC-004`).
- Netflix Eureka & Spring Cloud Consul Service Discovery Registry Tampering & MitM Verifier (`EurekaSecurityVerifier`, unauthenticated service registry defaultZone URLs `EUREKA-SEC-001`, cleartext HTTP heartbeats & missing mTLS `EUREKA-SEC-002`, instance metadata injection routing poisoning `EUREKA-SEC-003`, unvalidated DNS SRV lookups with cache poisoning `EUREKA-SEC-004`).
- Resilience4j & Hystrix Circuit Breaker Fallback Injection & Thread Pool Starvation Auditor (`ResilienceSecurityAuditor`, silent fallback exception swallows bypassing authorization `RESIL-SEC-001`, unbounded bulkhead thread pool queue capacity `RESIL-SEC-002`, dynamic user input in circuit breaker metric tags DoS `RESIL-SEC-003`, missing retry randomized jitter thundering herd `RESIL-SEC-004`).
- Apache Velocity & FreeMarker Template Engine Sandboxing & Expression Injection Verifier (`TemplateSecurityVerifier`, server-side template injection via dynamic evaluation `TEMPLATE-SEC-001`, unsafe TemplateClassResolver reflection execution `TEMPLATE-SEC-002`, unrestricted file resource loader path traversal `TEMPLATE-SEC-003`, disabled auto-escaping policy persistent XSS `TEMPLATE-SEC-004`).
- HashiCorp Vault Java Driver & Transit Secret Engine Token Revocation & Plaintext Leaks Verifier (`VaultSecurityVerifier`, hardcoded Vault root/admin tokens `VAULT-SEC-001`, missing lease renewal lifecycle listener `VAULT-SEC-002`, unencrypted plaintext transit logging `VAULT-SEC-003`, disabled SSL verification `VAULT-SEC-004`).
- Apache Cassandra & ScyllaDB CQL Injection & Unbounded Partition Key Range Scan Auditor (`CassandraSecurityAuditor`, dynamic CQL injection in statements `CASS-SEC-001`, ALLOW FILTERING full-cluster scans `CASS-SEC-002`, missing client-to-node TLS `CASS-SEC-003`, unpaged result set memory exhaustion `CASS-SEC-004`).
- Apache Shiro & Spring Security Session Hijacking & RememberMe Deserialization Verifier (`ShiroSecurityVerifier`, default/hardcoded AES RememberMe cipher keys `SHIRO-SEC-001`, session fixation vulnerabilities `SHIRO-SEC-002`, URL path traversal bypass `SHIRO-SEC-003`, insecure cookie flags `SHIRO-SEC-004`).
- Spring Boot Actuator & Micrometer Prometheus Metrics Exposure & Heap Dump Exfiltration Auditor (`ActuatorSecurityAuditor`, unrestricted heap dump exposure `ACTUATOR-SEC-001`, unauthenticated actuator endpoints `ACTUATOR-SEC-002`, sensitive environment property leakage `ACTUATOR-SEC-003`, metrics cardinality explosion DoS `ACTUATOR-SEC-004`).
- Redis / Lettuce & Redisson Reactive Distributed Lock Race Condition & Command Injection Verifier (`RedisSecurityVerifier`, raw command injection `REDIS-SEC-001`, distributed lock lease expiration race `REDIS-SEC-002`, plaintext transport without SSL `REDIS-SEC-003`, reactive buffer DoS `REDIS-SEC-004`).
- Apache Dubbo & Hessian2 RPC Remote Code Execution & Serialization Filter Verifier (`DubboSecurityVerifier`, missing serialization filter `DUBBO-SEC-001`, exposed foreign QOS/telnet interfaces `DUBBO-SEC-002`, generic invoke reflection `DUBBO-SEC-003`, plaintext registry coordination `DUBBO-SEC-004`).
- Apache Pulsar & RabbitMQ AMQP Message Routing & Poison Pill DLQ Injection Auditor (`AmqpSecurityAuditor`, dynamic routing key injection `AMQP-SEC-001`, poison pill DLQ loops `AMQP-SEC-002`, unencrypted sensitive message payloads `AMQP-SEC-003`, plaintext broker connections `AMQP-SEC-004`).
- Java KeyStore (JKS) & PKCS#12 Cryptographic Secret Tampering Verifier (`KeystoreSecurityVerifier`, legacy weak PBE/MD5 algorithms `KEYSTORE-SEC-001`, legacy JKS file format tampering `KEYSTORE-SEC-002`, hardcoded KeyStore passwords `KEYSTORE-SEC-003`, unclosed PasswordProtection heap exposure `KEYSTORE-SEC-004`).
- gRPC Java & Protobuf Infinite Recursion & Production Reflection Denial-of-Service Verifier (`GrpcSecurityVerifier`, unbounded message size DoS `GRPC-SEC-001`, production server reflection `GRPC-SEC-002`, missing channel keepalive/idle timeouts `GRPC-SEC-003`, missing authentication call credentials `GRPC-SEC-004`).
- GraphQL Query Depth & Schema Introspection Auditor (`GraphqlSecurityAuditor`, unbounded query depth DoS `GQL-SEC-001`, circular schema fragment recursion `GQL-SEC-002`, production schema introspection leak `GQL-SEC-003`, unbounded batching / query multiplexing `GQL-SEC-004`).
- R2DBC Reactive Relational Database SQL Injection & Pool Starvation Auditor (`R2dbcSecurityVerifier`, reactive String concatenated SQL queries `R2DBC-SEC-001`, unbounded reactive connection pool exhaustion `R2DBC-SEC-002`, missing statement cancellation timeout `R2DBC-SEC-003`, unencrypted connection URLs `R2DBC-SEC-004`).
- Zipkin & Jaeger B3 Distributed Trace Context Injection & Leak Verifier (`B3TraceVerifier`, unsanitized B3 HTTP header injection `B3-SEC-001`, trace sampling manipulation DoS `B3-SEC-002`, sensitive credential leakage in B3 baggage `B3-SEC-003`, missing TLS in Zipkin/Jaeger reporter `B3-SEC-004`).
- Java HTTP/2 & HTTP/3 Rapid Reset & Stream Multiplexing DoS Auditor (`Http2SecurityAuditor`, RST_STREAM rapid reset flood `H2-SEC-001`, unbounded concurrent streams `H2-SEC-002`, HPACK decompression bombs `H2-SEC-003`, CONTINUATION frame flood attacks `H2-SEC-004`).
- Jakarta JSON Processing (JSON-P) & JSON-B Infinite Recursion & Parser Bomb Verifier (`JsonParserAuditor`, recursive deserialization stack exhaustion `JSON-SEC-001`, missing StreamReadConstraints `JSON-SEC-002`, polymorphic default typing RCE `JSON-SEC-003`, unconstrained BigDecimal scale CPU exhaustion `JSON-SEC-004`).
- AWS SDK v2 & Azure Identity Cloud Credential IMDSv1 SSRF & STS Session Hijack Auditor (`CloudCredentialAuditor`, EC2 IMDSv1 SSRF fallback `CLOUD-SEC-001`, missing externalId in AssumeRole `CLOUD-SEC-002`, static temporary token persistence `CLOUD-SEC-003`, permissive default credential chains `CLOUD-SEC-004`).
- Bouncy Castle OpenPGP Signature & Detached Armor Cryptographic Verifier (`OpenPgpVerifier`, unverified signature subkey expiration & revocation `PGP-SEC-001`, weak MD5/SHA-1 digest algorithms `PGP-SEC-002`, missing keyring integrity verification & fingerprint validation `PGP-SEC-003`, unchecked armored ASCII stream smuggling `PGP-SEC-004`).
- Java Native Interface (JNI) Boundary Sanitization & Raw Pointer Safety Auditor (`JniBoundaryAuditor`, unvalidated array offset/length arithmetic in native boundary `JNI-SEC-001`, missing JNI critical buffer release `JNI-SEC-002`, unchecked JNI exception state prior to return `JNI-SEC-003`, untrusted native shared library loading `JNI-SEC-004`).
- Java Security Manager Deprecation & Modern SM-Free Architecture Verifier (`SecurityManagerAuditor`, deprecated Java Security Manager & AccessController invocation `SM-MIG-001`, privilege escalation & permissive bypass in custom SecurityManager `SM-SEC-002`, reliance on in-process SecurityManager without OS container sandboxing `SM-SEC-003`, synthesized OpenRewrite modernization recipe generation `SM-SEC-004`).
- Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Leak Verifier (`JfrEventAuditor`, sensitive telemetry leak `JFR-SEC-001`, unbounded event buffer DoS `JFR-SEC-002`, unauthenticated JMX flight recording triggers `JFR-SEC-003`, insecure JFC profiles `JFR-SEC-004`).
- Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding Auditor (`DpopMtlsAuditor`, missing token binding `OAUTH-SEC-001`, DPoP proof replay vulnerabilities `OAUTH-SEC-002`, authorization code injection & insecure PKCE `OAUTH-SEC-003`, insecure client credentials flow `OAUTH-SEC-004`).
- Static Secret Zeroization & JVM Native Heap Scavenging Security Verifier (`SecretZeroizationVerifier`, immutable String secrets `ZERO-SEC-001`, missing Arrays.fill zeroization in finally blocks `ZERO-SEC-002`, persistent static secret arrays `ZERO-SEC-003`, secret stringification leaks `ZERO-SEC-004`).
- Distributed Tracing W3C TraceContext & Baggage Taint Correlator (`DistributedTraceAuditor`, unescaped baggage injection `TRACE-SEC-001`, untruncated span attribute memory DoS `TRACE-SEC-002`, sensitive credential leakages `TRACE-SEC-003`, unvalidated traceparent spoofing `TRACE-SEC-004`).
- Enterprise Kerberos / SPNEGO Ticket Replay & GSS-API Credential Auditor (`KerberosGssAuditor`, disabled replay cache `KERB-SEC-001`, missing mutual authentication `KERB-SEC-002`, unconstrained credential delegation `KERB-SEC-003`, weak encryption types and excessive ticket lifetime in krb5.conf `KERB-SEC-004`).
- Java Cryptography Architecture (JCA) Custom Security Provider Integrity Verifier (`JcaProviderVerifier`, position 1 provider hijacking `JCA-SEC-001`, missing JAR code signing / CodeSource certificates `JCA-SEC-002`, timing side-channels in SPI byte comparisons `JCA-SEC-003`, insecure IV/nonce generation `JCA-SEC-004`).
- Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS SAN Verifier (`SpiffeWorkloadVerifier`, missing SPIFFE ID checks `SPIFFE-SEC-001`, static SVID credential caching lacking dynamic rotation `SPIFFE-SEC-002`, JWT-SVID audience bypass `SPIFFE-SEC-003`, plaintext fallback `SPIFFE-SEC-004`).
- Real-time Memory Profiler & Off-Heap Netty ByteBuf Leak Detector (`NettyLeakDetector`, unreleased incoming ByteBuf `NETTY-SEC-001`, disabled or simple leak detection level in production `NETTY-SEC-002`, unbounded direct allocations in loops `NETTY-SEC-003`, use-after-free and double-free hazards `NETTY-SEC-004`).
- GraalVM Substrate VM Polyglot Context Isolation Auditor (`PolyglotIsolationAuditor`, unrestricted host reflection via HostAccess.ALL `POLY-SEC-001`, excessive guest privileges allowAllAccess/allowNativeAccess `POLY-SEC-002`, missing resource limits or statement execution limits `POLY-SEC-003`, high-privilege Java objects injected into script bindings `POLY-SEC-004`).
- Java 25 Ahead-of-Time (AOT) Cache & Pre-Initialization (`AotCacheVerifier`, mutable secrets and credentials cached in native heap archives `AOT-SEC-001`, PRNG and UUID seed pre-baking `AOT-SEC-002`, dynamic runtime environment state capture `AOT-SEC-003`, insecure Leyden AOT cache configuration and missing verification `AOT-SEC-004`).
- Jakarta REST & MicroProfile Reactive Security Stream Verifier (`ReactiveStreamVerifier`, unbounded reactive stream & SSE backpressure DoS `REAC-SEC-001`, cross-thread security context propagation leakage `REAC-SEC-002`, silent reactive error swallowing & filter bypass `REAC-SEC-003`, unmetered tainted stream ingestion `REAC-SEC-004`).
- Hardware Security Module (HSM) & SunPKCS11 Native Key Lifecycle Auditor (`HsmKeyAuditor`, plaintext PIN / slot password exposure `HSM-SEC-001`, unclosed token session and concurrent handle reuse `HSM-SEC-002`, disabling FIPS mode & insecure key generation attributes `HSM-SEC-003`, silent software keystore fallback upon token failure `HSM-SEC-004`).
- Java 21 Project Loom Virtual Threads (`VirtualThreadAnalyzer`, carrier thread pinning in `synchronized` scopes `LOOM-SEC-001`, unconfined `ThreadLocal` context leakage `LOOM-SEC-002`, `StructuredTaskScope` cooperative cancellation hazards `LOOM-SEC-003`, shared mutable collection data race hazards `LOOM-SEC-004`).
- OpenRewrite Autonomous Security Recipes (`RecipeRunner`, `SECURITY_RECIPES`, Jakarta EE namespace migration, Spring Security 6 lambda DSL, cryptographic modernizations MD5/DES to SHA-256/AES-GCM, parameterized logging, OWASP XXE mitigations, simulated dry-run and in-place refactoring).
- Native Memory & GraalVM Safety Verifier (`NativeMemoryAuditor`, GraalVM `reflect-config.json` sensitive internals exposure `GRAAL-SEC-001`, Java 22+ Panama FFM unbounded memory reinterpretation `FFM-SEC-001`, off-heap dangling pointer use-after-free `FFM-SEC-002`, legacy JNI unchecked buffer boundary exposure `JNI-SEC-001`).
- Cryptographic VEX Attestation (`VexAttestation`, CycloneDX v1.5, SPDX v3.0 JSON-LD, in-toto v1.0 Statement, DSSE PAE, Ed25519 & ECDSA P-256 signatures).
- WebAssembly Sandbox Runtime Policy Verification (`WasmPolicyAuditor`, LEB128 varuint decoding, WASM section inspection, linear memory bounds, WASI capability policies).
- Autonomous CI/CD Automated PR Review Bot (`PrReviewer`, `PrDiffParser`, `PrReviewEngine`, introduced vs baseline partitioning, inline GitHub review comments).
- Distributed CI Cache (`DistributedCache`, atomic `LocalCacheAdapter`, `HttpCacheAdapter`, zero-dependency `S3CacheAdapter` AWS SigV4 HMAC-SHA256 calculations).
- Automated Exploit Verification & PoC Synthesizer (`PoCSynthesizer`, `ConstraintSolver`, curl commands, raw RFC 7230 HTTP requests, Python replay scripts, JUnit 5 test harnesses, CVSS v3.1 exploit maturity).
- Linux eBPF Runtime Kernel Observability (`EbpfPolicyGenerator`, `SYSCALL_PROBES`, bpftrace scripts with JVM filtering, Cilium Tetragon TracingPolicy Kubernetes CRDs, libbpf C code).
- Lexer tokenization (Unicode escapes, text blocks, numeric separators, annotations).
- Java 8-21+ Pratt AST parser (Records, sealed classes, pattern matching instanceof, try-with-resources, lambdas).
- Kotlin 1.9/2.0+ AST parser (Classes, objects, extension functions, lambdas, string templates, contextual soft keywords).
- Android Manifest static security auditor (`ManifestAuditor`, exported components, deeplinks autoVerify, flags).
- Android AST code security rules (`AndroidSecurityRules`, WebView interfaces, universal file access, SSL bypass, mutable PendingIntents).
- Cloud-Native Microservices distributed tracer and distributed call graph (`MicroserviceTracer`, `DistributedCallGraph`, Feign, gRPC, Kafka).
- Dynamic DAST Fuzzing seed and Jazzer harness generator (`FuzzSeedGenerator`).
- Multi-threaded Worker Pool (`WorkerPool`, `scan_worker.mjs`, queue limits, error tolerance, zero zombie workers).
- Enterprise Monorepo Cross-Module Taint Graph (`MonorepoGraph`, Maven `<modules>`, Gradle `include`, inter-module data flows).
- Real-Time Live Advisory Stream (`AdvisoryStream`, OSV v1 schema, SHA-256 cryptographic verification, version interval matching).
- SARIF Baseline Suppression Store (`SuppressionStore`, SHA-256 lineHash drift matching, expiration, status partitioning).
- Framework analysis (Spring Boot, Quarkus RESTEasy, Micronaut HTTP controllers, CDI bean graph).
- Taint data-flow engine (Inter-procedural return values, StringBuilder chains, sanitizer neutralization).
- Deserialization gadget chain detection (Commons-Beanutils, ROME, Groovy).
- 12 vulnerable fixtures (100% true-positive recall).
- 12 sanitized fixtures (0% false-positive rate).
- Automated remediation patch generator (SQLi, SpEL, XXE, Weak Crypto).
- Language Server Protocol daemon lifecycle, real-time diagnostics, and quick-fixes.
- FIRST CVSS v3.1 mathematical equation adherence.
- Multi-manifest SCA parsing (`pom.xml` recursive properties, `build.gradle`, `gradle.lockfile`).

---

## License

MIT © 2026 WebSec-Nexus / Matteo Valenti. See [LICENSE](./LICENSE-MIT) for terms.
