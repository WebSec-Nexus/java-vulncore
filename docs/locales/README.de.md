# java-vulncore (Deutsche Dokumentation)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore** ist eine unternehmenstaugliche, von externen Laufzeitabhängigkeiten freie (Zero-Dependency) SAST- (Static Application Security Testing) und SCA- (Software Composition Analysis) Audit-Engine auf reiner ESM-Basis für Java 8 bis 21+ sowie Kotlin 1.9/2.0+. Entwickelt nach First-Principles mit maßgeschneiderten Pratt-Präzedenz-Parsern für Java und Kotlin, Apache Pinpoint & SkyWalking APM Java-Agent dynamischem Bytecode-Instrumentierungs-, JAR-Signaturprüfungs-, Span-Secret-Maskierungs- und Collector-Transport-Auditing (`APM-SEC-001` bis `APM-SEC-004`), Presto & Trino verteilter Abfrage-Session-Property-Injektions-, Katalog-SQL-Interpolations-, Koordinator-Authentifizierungs- und Abfragespeicher-OOM-Verifizierung (`TRINO-SEC-001` bis `TRINO-SEC-004`), Eclipse Mosquitto & HiveMQ MQTT dynamischer Topic-Filter-Injektions-, persistenter Offline-Queue-Erschöpfungs-, Klartext-Broker-URI- und Payload-Authentifizierungs-Verifizierung (`MQTT-SEC-001` bis `MQTT-SEC-004`), Auditierung dynamischer DAG-Injektionen und Remote-Ausführung für Apache Airflow & Dagster (`DAG-SEC-001` bis `DAG-SEC-004`), Auditierung dynamischer SQL-Konkatenation und Vektor-Scan-Speicher-DoS für Apache Druid & ClickHouse JDBC (`OLAP-SEC-001` bis `OLAP-SEC-004`), Sandboxing benutzerdefinierter Tokenizer und Regex-ReDoS-Auditierung für OpenSearch & Apache Lucene (`SEARCH-SEC-005` bis `SEARCH-SEC-008`), Envoy & Spring Cloud Gateway Routenfilter-Injektions- und Header-Smuggling-Auditing (`GATEWAY-SEC-001` bis `GATEWAY-SEC-004`), Quarkus & Helidon MicroProfile Fault Tolerance Timeout-, Fallback-Leckage- und Bulkhead-Verifizierung (`FAULT-SEC-001` bis `FAULT-SEC-004`), Apache Geode & GemFire Distributed-Lock-Eviction- und OQL-Cache-Injektions-Auditing (`GEODE-SEC-001` bis `GEODE-SEC-004`), Apache Flink & Spark Streaming State-Store-Deserialisierungs- und Checkpoint-Manipulations-Auditing (`STREAM-SEC-001` bis `STREAM-SEC-004`), MinIO & AWS S3 Java SDK Auditing für vorab signierte URL-Exfiltration und unsichere Objekt-ACLs (`S3-SEC-001` bis `S3-SEC-004`), Apache Pulsar & RabbitMQ Dead-Letter-Queue- (DLQ) Giftpillen- und Replay-Sturm-Verifizierung (`QUEUE-SEC-001` bis `QUEUE-SEC-004`), Temporal & Camunda BPMN Workflow-Statusmanipulations- und Signal-Injektions-Auditing (`WORKFLOW-SEC-001` bis `WORKFLOW-SEC-004`), Apache Ignite & Hazelcast In-Memory Data Grid (IMDG) Remote Code Execution und Klartext-Cache-Verifizierung (`IMDG-SEC-001` bis `IMDG-SEC-004`), Neo4j & Apache TinkerPop Gremlin Graph-Abfrage-Injektions- und Traversierungsbomben-Auditing (`GRAPH-SEC-001` bis `GRAPH-SEC-004`), Apache Camel & Spring Integration dynamischem Route-Injektions- und Header-Manipulations-Auditing (`CAMEL-SEC-001` bis `CAMEL-SEC-004`), Micronaut Security & Keycloak OIDC Token-Exfiltrations- und Replay-Angriffs-Verifizierung (`OIDC-SEC-001` bis `OIDC-SEC-004`), Apache Solr & Elasticsearch Lucene-Abfrage-Injektions- und Script-Score-RCE-Verifizierung (`SOLR-SEC-001` bis `SOLR-SEC-004`), Netflix Eureka & Spring Cloud Consul Service-Discovery-Registry-Manipulations- und MitM-Verifizierung (`EUREKA-SEC-001` bis `EUREKA-SEC-004`), Resilience4j & Hystrix Circuit-Breaker-Fallback-Injektions- und Thread-Pool-Erschöpfungs-Auditing (`RESIL-SEC-001` bis `RESIL-SEC-004`), Apache Velocity & FreeMarker Template-Engine-Sandboxing und Expression-Injection-Verifizierung (`TEMPLATE-SEC-001` bis `TEMPLATE-SEC-004`), HashiCorp Vault Java-Treiber & Transit Secret Engine Token-Widerrufs- und Klartext-Leck-Verifizierung (`VAULT-SEC-001` bis `VAULT-SEC-004`), Apache Cassandra & ScyllaDB CQL-Injection- und unbegrenzten Partitionsschlüsselbereichs-Scan-Auditing (`CASS-SEC-001` bis `CASS-SEC-004`), Apache Shiro & Spring Security Session-Hijacking- und RememberMe-Deserialisierungsprüfung (`SHIRO-SEC-001` bis `SHIRO-SEC-004`), Apache Pulsar & RabbitMQ AMQP Nachrichten-Routing- und Dead-Letter-Queue-Injektions-Auditing (`AMQP-SEC-001` bis `AMQP-SEC-004`), Java Cryptography Extension (JCE) KeyStore- und PKCS#12-Manipulationsprüfung (`KEYSTORE-SEC-001` bis `KEYSTORE-SEC-004`), gRPC Java & Protobuf unendlicher Nachrichtenrekursions- und Reflexions-Denial-of-Service-Verifizierung (`GRPC-SEC-001` bis `GRPC-SEC-004`), Spring Boot Actuator & Micrometer Prometheus Metriken-Expositions- und Heap-Dump-Exfiltrations-Auditing (`ACTUATOR-SEC-001` bis `ACTUATOR-SEC-004`), Redis / Lettuce & Redisson reaktiver verteilter Sperr-Race-Condition- und Befehls-Injektions-Verifizierung (`REDIS-SEC-001` bis `REDIS-SEC-004`), Apache Dubbo & Hessian2 RPC Remote Code Execution und Serialisierungsfilter-Verifizierung (`DUBBO-SEC-001` bis `DUBBO-SEC-004`), GraphQL Java & Netflix DGS Abfragetiefen- und Introspektions-Direktiven-Injektions-Auditing (`GRAPHQL-SEC-001` bis `GRAPHQL-SEC-004`), Spring Data R2DBC & reaktiver relationaler Datenbank-SQL-Injektions- und Connection-Pool-Erschöpfungsverifizierung (`R2DBC-SEC-001` bis `R2DBC-SEC-004`), OpenZipkin Brave & Jaeger B3 Multi-Header Trace-Kontext-Injektions- und verteilter Protokoll-Schmuggel-Verifizierung (`B3-SEC-001` bis `B3-SEC-004`), Java HTTP/2 & HTTP/3 Rapid Reset (CVE-2023-44487) und Stream-Multiplexing-DoS-Auditing (`H2-SEC-001` bis `H2-SEC-004`), Jakarta JSON Processing (JSON-P) & JSON-B unendlicher Rekursions- und Parser-Bomben-Verifizierung (`JSON-SEC-001` bis `JSON-SEC-004`), AWS SDK v2 & Azure Identity Cloud-Anmeldeinformationen IMDSv1-SSRF- und STS-Sitzungsübernahme-Auditing (`CLOUD-SEC-001` bis `CLOUD-SEC-004`), Bouncy Castle OpenPGP & signierter Detached-Armor-Kryptografie-Verifizierung (`PGP-SEC-001` bis `PGP-SEC-004`), Java Native Interface (JNI) Grenzbereinigungs- und Rohzeiger-Sicherheits-Auditing (`JNI-SEC-001` bis `JNI-SEC-004`), Java Security Manager Deprecation und moderner SM-freier Architektur-Verifizierung (`SM-MIG-001` bis `SM-SEC-004`), Java Flight Recorder (JFR) Custom-Event- und sensible Telemetrie-Leck-Verifizierung (`JFR-SEC-001` bis `JFR-SEC-004`), Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token-Bindungs-Auditing (`OAUTH-SEC-001` bis `OAUTH-SEC-004`), statischer Geheimnis-Nullung (Zeroization) & JVM Native Heap Scavenging Sicherheitsverifizierung (`ZERO-SEC-001` bis `ZERO-SEC-004`), OpenTelemetry und W3C verteilter TraceContext- und Baggage-Taint-Analyse (`TRACE-SEC-001` bis `TRACE-SEC-004`), Enterprise Kerberos / SPNEGO Ticket-Replay- und GSS-API Sicherheitsverifizierung (`KERB-SEC-001` bis `KERB-SEC-004`), Java Cryptography Architecture (JCA) Custom-Provider-Registrierungs- und SPI-Integritäts-Auditing (`JCA-SEC-001` bis `JCA-SEC-004`), Zero-Trust SPIFFE/SPIRE Workload-Identitäts- und mTLS SAN-Verifizierung (`SPIFFE-SEC-001` bis `SPIFFE-SEC-004`), Echtzeit-Speicherprofiler und Off-Heap Netty ByteBuf Leckdetektor (`NETTY-SEC-001` bis `NETTY-SEC-004`), GraalVM Substrate VM Polyglot Kontext-Isolations-Auditing (`POLY-SEC-001` bis `POLY-SEC-004`), Java 25 Ahead-of-Time- (AOT) Cache- und Klassen-Vorinitialisierungs-Auditing (`AOT-SEC-001` bis `AOT-SEC-004`), Jakarta REST & MicroProfile reaktiver Sicherheitsstream-Verifizierung (`REAC-SEC-001` bis `REAC-SEC-004`), Hardware-Sicherheitsmodul- (HSM) und SunPKCS11-Native-Schlüssel-Lebenszyklus-Auditing (`HSM-SEC-001` bis `HSM-SEC-004`), KI/ML-Deep-Learning-Modelldeserialisierungs- und Tensorenspeicher-Auditing (`AIML-SEC-001` bis `AIML-SEC-004`), Post-Quanten-Kryptografie- (PQC) und NIST FIPS 203/204/205 Migrationsvalidierung (`PQC-SEC-001` bis `PQC-SEC-004`), Lieferketten-SBOM-Erreichbarkeitsanalyse und kontinuierlicher Abhängigkeits-Firewall (`FW-SEC-001` bis `FW-SEC-004`), Java 21 Project Loom virtuellen Threads und Structured Concurrency Race-Hazard-Analyse (`LOOM-SEC-001` bis `LOOM-SEC-004`), autonomen deklarativen OpenRewrite-Sicherheitsrezept-Migrationen (Jakarta EE, Spring Security 6, Krypto-Modernisierung, parametrisiertes Logging, OWASP XXE), Multi-Architektur-GraalVM-Native-Image-Deskriptorinspektion und Java 22+ Panama Foreign Function & Memory (FFM) / JNI Speichersicherheits-Verifizierung, maschinenlesbarer VEX-Attestierung (Vulnerability Exploitability eXchange) für CycloneDX v1.5 und SPDX v3.0 mit kryptografischen in-toto DSSE Ed25519/ECDSA-Signaturen, WebAssembly (.wasm) Sandbox-Laufzeitrichtlinienprüfung und WASI-Fähigkeitsisolation, autonomem CI/CD Pull-Request-Review-Bot mit Inline-AST-Diagnosen und automatischen Behebungsvorschlägen, leistungsstarkem Multi-Thread-Worker-Pool, modulübergreifendem Taint-Graphen für Enterprise-Monorepos, verteilter Taint-Verfolgung für Cloud-Native-Microservices (OpenFeign, gRPC, Kafka, RabbitMQ), Android-Manifest- und Komponenten-Sicherheitsauditor, dynamischem DAST-Fuzzing-Seed- und Jazzer-Testharnisch-Generator, verteilter CI-Cache-Synchronisation über AWS S3 / GCS SigV4, SAST-Exploit-Verifizierung mit automatisierter curl- / Python- / JUnit-PoC-Synthese, Linux eBPF Kernel-Observability und Cilium Tetragon Laufzeitrichtlinien-Generator, OSV-Live-Sicherheitshinweis-Streaming in Echtzeit mit kryptografischen SHA-256 Offline-Snapshots, zeilendriftresistentem SARIF-Baseline-Unterdrückungsspeicher, interprozeduraler Taint-Ausbreitung für Spring MVC, Jakarta EE, Quarkus und Micronaut, nativem Language Server Protocol (LSP v3.17) Daemon Apache Kafka Streams & Debezium CDC Schema-Registry-Vergiftung & Avro-Deserialisierungs-Auditor (`KAFKA-SEC-001` bis `KAFKA-SEC-004`), Jakarta Batch (JSR 352) & Spring Batch Job-Parameter-SQL-Injektion & Chunk-Commit-Auditor (`BATCH-SEC-001` bis `BATCH-SEC-004`), Apache Iceberg & Delta Lake JVM Tabellenformat-Anmeldedatenvergabe & Partitionspfad-Traversal-Auditor (`LAKE-SEC-001` bis `LAKE-SEC-004`), sowie automatischer Generierung von Behebungspatches.

```
[Node.js >= 18.0.0]  [Keine externen Abhängigkeiten]  [OWASP Top 10 (2026 konform)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[Flink & Spark Streaming]  [MinIO & AWS S3 Storage]  [Pulsar & RabbitMQ DLQ]
[Temporal & Camunda Workflow]  [Ignite & Hazelcast IMDG]  [Neo4j & Gremlin Graph]
[Apache Camel Route & Header Auditor]  [Micronaut & Keycloak OIDC]  [Solr & ES Injection]
[Netflix Eureka & Consul Verifizierer]  [Resilience4j Trennschalter]  [Velocity & FreeMarker SSTI]
[HashiCorp Vault & Transit Prüfer]  [Cassandra CQL & Scan Prüfer]  [Apache Shiro & Session Prüfer]
[AMQP & Pulsar Nachrichten-Routing]  [KeyStore PKCS#12 Prüfer]  [gRPC DoS Prüfer]
[Spring Actuator & Micrometer]  [Redis Sperr-Wettlauf & Injection]  [Dubbo RPC Deserialisierung]
[GraphQL Abfragetiefen-Prüfer]  [R2DBC Reaktiver SQLi-Prüfer]  [Zipkin & Jaeger B3 Tracing]
[HTTP/2 Rapid Reset Prüfer]  [Jakarta JSON Parser-Bombe]  [Cloud SDK IMDSv1 SSRF]
[OpenPGP Kryptografie-Prüfer]  [JNI Grenzsicherheit]  [SecurityManager Migration]
[JFR-Telemetrie-Leckprüfer]  [OAuth 2.1 DPoP & MTLS]  [Geheimnis-Nullungsprüfer]
[W3C Verteilte Traces]  [Kerberos SPNEGO Replay-Schutz]  [JCA Provider-Integrität]
[Zero-Trust SPIFFE/SPIRE]  [Netty ByteBuf Leckdetektor]  [GraalVM Polyglot Isolation]
[Project Leyden AOT Cache Sicherheit]  [Reaktiver Stream-Prüfer]  [HSM PKCS#11 Schlüssel-Lebenszyklus]
[KI/ML-Modelldeserialisierung]  [NIST FIPS 203/204 PQC]  [Abhängigkeits-Firewall & VEX]
[Project Loom Virtuelle Threads]  [OpenRewrite Sicherheitsrezepte]  [Panama FFM & GraalVM Speichersicherheit]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [WebAssembly Sandbox Policy]  [Autonomer PR-Review-Bot]
[Kotlin 1.9/2.0+ AST]  [Android Manifest Audit]  [Cloud Microservices Taint]
[DAST Fuzzing Seed Generator]  [Verteilter CI S3/GCS Cache]  [Exploit-Verifizierungs-PoCs]
[eBPF Kernel-Observability & Tetragon]  [Multi-Threaded Worker Pool]  [Cross-Module Taint Graph]
[OSV Advisory Stream]  [SARIF Baseline & Triage Store]  [LSP v3.17 Daemon]  [Lizenz: MIT]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 Math Engine]  [Persistenter SHA-256 AST Cache]
```

---

<details>
<summary><b>Architektur-Topologie und Framework-Engine</b></summary>

```
Java & Kotlin Quellcode / Android-Manifeste / Build-Manifeste
        │
        ├── [1] Lexikalische Analyse (JavaLexer & KotlinLexer)
        │       ├─ Tokenisierung (Unicode-Escapes, Annotationen, Text Blocks """...""", String-Templates)
        │       └─ Moderne Kotlin-Grammatik (Klassen, Interfaces, Extension Functions, Lambdas, Soft-Keywords)
        │
        ├── [2] AST Syntaktische Rekonstruktion (JavaAstParser & KotlinParser)
        │       ├─ Java 8-21+ Pratt-Präzedenz (Records, Sealed Classes, Pattern Matching instanceof)
        │       └─ Kotlin 1.9/2.0+ AST-Knoten (Extension Functions, Data Classes, When-Ausdrücke)
        │
        ├── [3] Verteiltes paralleles Scannen (WorkerPool & scan_worker.mjs)
        │       ├─ Multi-Thread-Worker-Pool über node:worker_threads (--threads <N>)
        │       ├─ Batch-Queue-Drosselung, Zero-Zombie-Terminierung & sequenzieller Fallback
        │       └─ Persistenter inkrementeller SHA-256 AST-Cache (AstCache)
        │
        ├── [4] Android-Sicherheits- & Manifest-Subsystem (ManifestAuditor & AndroidSecurityRules)
        │       ├─ Statisches AndroidManifest.xml-Audit (Exportierte Komponenten, Deeplink autoVerify, Flags)
        │       ├─ WebView-Sicherheit (addJavascriptInterface, universeller Dateizugriff, SSL-Bypass)
        │       └─ Speicher- & IPC-Audits (MODE_WORLD_READABLE, veränderliche PendingIntents)
        │
        ├── [5] Cloud-Native Microservices-Subsystem (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Spring Cloud OpenFeign Schnittstellen-Mapping (@FeignClient -> @RestController)
        │       ├─ gRPC Protobuf Stubs & Service-Handler (extends ...ImplBase)
        │       ├─ Ereignisgesteuertes Message-Bus-Tracking (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ Dienstübergreifende verteilte Taint-Flow-Ausbreitung (--microservices)
        │
        ├── [6] Enterprise Monorepo & Framework-Analyse (MonorepoGraph & CallGraph)
        │       ├─ Maven <modules> & Gradle include Erkennung (Multi-Modul-Topologie)
        │       ├─ Modulübergreifende Call-Graph-Verknüpfung & Inter-Modul-Taint-Ausbreitung
        │       ├─ CDI Injection Bean Graphing (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Quarkus RESTEasy Reactive & Micronaut HTTP-Controller
        │       └─ GraalVM Native-Image Reflection-Konfigurationsaudit (reflect-config.json)
        │
        ├── [7] Interprozedurale Taint- & Gadget-Engine (TaintEngine & GadgetChainAnalyzer)
        │       ├─ Quellen (@RequestParam, @PathVariable, @RequestBody, @RestQuery, @QueryValue)
        │       ├─ Senken (InitialContext, Runtime.exec, Statement.executeQuery, SpEL, URL, ZipEntry)
        │       ├─ Deserialisierungs-Gadget-Chain-Heuristiken (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ StringBuilder & Datenfluss-Variablenausbreitung
        │       └─ Sanitizer-Grenzprüfungen (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12 Kernsicherheitsregeln & Android-Regeln (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, Deserialisierung, Command Injection, SQLi, SpEL, SSRF, XXE, WebView, Intents...
        │
        ├── [9] Dynamischer DAST-Fuzzing-Seed-Generator (FuzzSeedGenerator)
        │       ├─ Automatisierte Jazzer Java-Testharnisch-Generierung (fuzzerTestOneInput)
        │       ├─ AFL++ / LibFuzzer Token-Wörterbücher (.dict)
        │       └─ Konkrete Ingestion-Seed-Payload-Synthese für erkannte Senken (--generate-seeds)
        │
        ├── [10] Lieferketten-Schwachstellen-Auditor & Live-Advisory-Stream (ScaEngine & AdvisoryStream)
        │       ├─ Rekursive Maven pom.xml Eigenschaftsinterpolation & Abhängigkeitsauflösung
        │       ├─ Gradle Groovy / Kotlin DSL & gradle.lockfile Parser
        │       ├─ Live OSV v1 / GHSA Advisory-Stream & kryptografische SHA-256 Offline-Snapshots
        │       └─ Dynamische Befundanreicherung & Maven Versionsintervall-Komparator
        │
        ├── [11] SARIF-Baseline-Unterdrückung & Triage-Speicher (SuppressionStore)
        │       ├─ Persistente Baseline-Speicherung (.sarif-suppressions.json)
        │       ├─ Zeilendrift-Resistenz via SHA-256 Zeilen-Hashing (lineHash)
        │       └─ Triage-Status (accepted, false_positive, mitigated, under_review) & Ablaufzeit
        │
        ├── [12] Verteilter CI-Cloud-Cache (DistributedCache)
        │       ├─ Lokaler atomarer Speicher mit TTL & LRU-Verdrängung (LocalCacheAdapter)
        │       ├─ HTTP-REST-Endpunkt-Client mit Bearer-Token-Autorisierung (HttpCacheAdapter)
        │       └─ AWS S3 & Google Cloud Storage mit nativer SigV4 HMAC-SHA256 Signatur (S3CacheAdapter)
        │
        ├── [13] SAST-Exploit-Verifizierung & Auto-PoC-Synthesizer (PoCSynthesizer & ConstraintSolver)
        │       ├─ Formaler AST-Pfadbedingungs- & Kontrollfluss-Constraint-Solver
        │       ├─ Ausführbare curl-Befehle & rohe RFC 7230 HTTP-Wire-Requests
        │       ├─ Eigenständige Python-Requests-Replay-Skripte (*_verify.py)
        │       └─ Eigenständige JUnit 5 / SpringBootTest Java-Exploit-Testharnische
        │
        ├── [14] eBPF Kernel-Observability & dynamische Richtlinien-Engine (EbpfPolicyGenerator)
        │       ├─ Syscall-Mappings: execve (Cmd Injection), openat (Traversal), connect (SSRF/JNDI)
        │       ├─ Eigenständige bpftrace-Sonden (.bt) mit JVM-Prozessfilterung
        │       ├─ Cilium Tetragon Kubernetes TracingPolicy YAML-Manifeste
        │       └─ Eigenständiger libbpf / BCC C-Code (.bpf.c) mit Ring-Buffer-Ausgabe
        │
        ├── [15] Kryptografische VEX-Attestierung (VexAttestation & in-toto DSSE)
        │       ├─ CycloneDX v1.5 VEX & SPDX v3.0 JSON-LD Generierung
        │       ├─ in-toto Attestation Specification v1.0 Statement-Kapselung
        │       └─ DSSE Pre-Authentication Encoding (PAE) mit nativen Ed25519 & ECDSA P-256 Signaturen
        │
        ├── [16] WebAssembly Sandbox-Richtlinien & Binärprüfer (WasmPolicyAuditor)
        │       ├─ WASM-Bytecode-Sektionsinspektion (LEB128 varuints, Linear-Memory-Grenzen, WASI-Imports)
        │       ├─ Java/Kotlin Host-AST-Regeln (unbegrenzter Speicher, WASI-Ausbrüche, Reflexion/JNI-Lecks, SHA-256)
        │       └─ Generierung von Least-Privilege WASI Capability Sandboxing-Richtlinien (JSON/YAML)
        │
        ├── [17] Autonomer CI/CD PR-Review-Bot (PrReviewer & PrDiffParser)
        │       ├─ Unified Git-Diff-Parser (hinzugefügte Zeilen, Hunk-Offsets, Diff-Positionen)
        │       ├─ Diff-zu-Befund-Abgleich (Trennung neu eingeführter vs. bestehender Baseline-Befunde)
        │       └─ GitHub PR-Review-API-Synthese mit Inline-Diagnosekommentaren & Patch-Vorschlägen
        │
        ├── [18] Project Loom Virtuelle Threads & Structured Concurrency Subsystem (VirtualThreadAnalyzer)
        │       ├─ Carrier-Thread-Pinning-Blockade in Synchronized-Scopes (LOOM-SEC-001 / CWE-400)
        │       ├─ Unbegrenzter ThreadLocal-Zustand & Kontextleckage unter hoher Nebenläufigkeit (LOOM-SEC-002 / CWE-488)
        │       ├─ Kooperative Abbruch- & Timeout-Risiken in StructuredTaskScope (LOOM-SEC-003 / CWE-653)
        │       └─ Gemeinsamer veränderlicher Zustand & Race-Hazards in Virtual-Thread-Tasks (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] OpenRewrite Semantisches Refactoring Subsystem (RecipeRunner & security_recipes.mjs)
        │       ├─ Jakarta EE Namespace-Migration (javax.* -> jakarta.*)
        │       ├─ Spring Security 6 Modernisierung (requestMatchers, Lambda-DSL)
        │       ├─ Kryptografische Modernisierung (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Parametrisierte Log4j-Modernisierung & sichere OWASP XXE Factories
        │       └─ Unified Diff (.patch) Synthese, simulierter Dry-Run & sicheres In-Place-Refactoring
        │
        ├── [20] Native Speichersicherheit & GraalVM Subsystem (NativeMemoryAuditor)
        │       ├─ GraalVM Native Image Reflection-Deskriptor-Audit (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Panama Foreign Function & Memory (FFM) unbegrenzte Reinterpretation (FFM-SEC-001 / CWE-119)
        │       ├─ Panama FFM Confined Arena Use-After-Free & Zeigerarithmetik (FFM-SEC-002 / CWE-416)
        │       └─ Legacy JNI ungeprüfte Puffergrenzen & Native-Bridge-Überläufe (JNI-SEC-001 / CWE-120)
        │
        ├── [21] KI/ML Deep Learning Modellsicherheits-Subsystem (AimlModelAuditor)
        │       ├─ Modelldeserialisierung & Überprüfung des Gewichteladens (AIML-SEC-001 / CWE-502)
        │       ├─ Dynamische Bibliotheksausführung benutzerdefinierter Operatoren (AIML-SEC-002 / CWE-829)
        │       ├─ Einbindung entfernter Modell-Repositories & SSRF (AIML-SEC-003 / CWE-918)
        │       └─ Unbegrenzte Tensordimensionen & Speichererschöpfung (AIML-SEC-004 / CWE-400)
        │
        ├── [22] Post-Quanten-Kryptografie & NIST FIPS Migration Subsystem (PqcValidator)
        │       ├─ Klassische asymmetrische Public-Key-Krypto (RSA, ECDSA, ECDH) vs. Shor-Algorithmus (PQC-SEC-001)
        │       ├─ Verwendung vorläufiger Entwurfsparameter (Kyber/Dilithium -> FIPS 203/204) (PQC-SEC-002)
        │       ├─ Fehlendes hybrides Dual-KEM (X25519MLKEM768) in TLS-Handshakes (PQC-SEC-003)
        │       ├─ Risiko von Quanten-Downgrade-Angriffen bei der Aushandlung (PQC-SEC-004)
        │       └─ Automatisierter Migrationsplan-Generator (NIST FIPS 203 ML-KEM & FIPS 204 ML-DSA)
        │
        ├── [23] Kontinuierliche Abhängigkeits-Firewall & VEX-Erreichbarkeitsgraph (DependencyFirewall)
        │       ├─ Erreichbare kritische bekannte CVEs im statischen Call-Path (FW-SEC-001 / CWE-1395)
        │       ├─ Typosquatting & bösartige Namespace-Einbindung (FW-SEC-002 / CWE-1104)
        │       ├─ Unfixierte dynamische & veränderliche Snapshot-Abhängigkeiten (FW-SEC-003 / CWE-829)
        │       ├─ Unsichere Klartext-HTTP-Repository-Spiegel (FW-SEC-004 / CWE-494)
        │       └─ Automatisierte VEX-Begründungsanreicherung (code_not_reachable)
        │
        ├── [24] Project Leyden AOT Cache- & Vorinitialisierungsprüfer (AotCacheVerifier)
        │       ├─ Veränderliche Secrets & Credentials im nativen Heap-Archiv (AOT-SEC-001 / CWE-312)
        │       ├─ Nicht-deterministische Seed- / PRNG-Vorinitialisierung im AOT-Cache (AOT-SEC-002 / CWE-330)
        │       ├─ Erfassung dynamischen Laufzeit-Umgebungszustands in statischen Initialisierern (AOT-SEC-003 / CWE-488)
        │       └─ Unsichere Leyden AOT Cache-Konfiguration & fehlende Verifizierung (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Jakarta REST & MicroProfile Reaktiver Sicherheitsstream-Prüfer (ReactiveStreamVerifier)
        │       ├─ Unbegrenzter reaktiver Stream ohne Backpressure & SSE-DoS (REAC-SEC-001 / CWE-400)
        │       ├─ Reaktive Kontextausbreitung & Sicherheits-Principal-Leckage (REAC-SEC-002 / CWE-488)
        │       ├─ Reaktive Fehlerunterdrückung & stille Umgehung von Sicherheitsfiltern (REAC-SEC-003 / CWE-391)
        │       └─ Reaktive Verarbeitung kontaminierter Streams ohne In-Flight-Limits (REAC-SEC-004 / CWE-20)
        │
        ├── [26] Hardware-Sicherheitsmodul (HSM) & SunPKCS11 Native Schlüssel-Lebenszyklus-Auditor (HsmKeyAuditor)
        │       ├─ Klartext-PIN / Slot-Passwort-Exposition in SunPKCS11-Konfiguration (HSM-SEC-001 / CWE-798)
        │       ├─ Unsichere PKCS#11-Token-Sitzungsverwaltung & Handle-Wiederverwendung (HSM-SEC-002 / CWE-324)
        │       ├─ Deaktivierung des FIPS-Modus / unsichere Schlüsselattribute CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ Cloud-HSM-Fallback auf Software-KeyStore bei Token-Fehler (HSM-SEC-004 / CWE-326)
        │
        ├── [27] Zero-Trust SPIFFE/SPIRE Workload-Identität & mTLS SAN Subsystem (SpiffeWorkloadVerifier)
        │       ├─ Fehlende SPIFFE-ID / Wildcard-SAN in benutzerdefinierten TrustManagern (SPIFFE-SEC-001 / CWE-295)
        │       ├─ Statisches SVID-Credential-Caching ohne Workload-API-Socket-Rotation (SPIFFE-SEC-002 / CWE-324)
        │       ├─ JWT-SVID-Zielgruppen-Bypass & Signaturprüfungsfehler (SPIFFE-SEC-003 / CWE-287)
        │       └─ Klartext-Transport-Fallback bei Workload-Kanalfehlern (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Netty ByteBuf Off-Heap Leckdetektor & Speicherprofiler Subsystem (NettyLeakDetector)
        │       ├─ Nicht freigegebene eingehende ByteBufs in ChannelHandlern (NETTY-SEC-001 / CWE-401)
        │       ├─ Unsichere ResourceLeakDetector-Level in der Produktion (NETTY-SEC-002 / CWE-489)
        │       ├─ Unbegrenzte direkte ByteBuf-Allokation in Hot Loops (NETTY-SEC-003 / CWE-770)
        │       └─ Use-After-Free- & Double-Free-Referenzzählungsrisiken (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] GraalVM Substrate VM Polyglot Kontext-Isolations-Subsystem (PolyglotIsolationAuditor)
        │       ├─ Uneingeschränkter reflektiver Host-Zugriff über HostAccess.ALL (POLY-SEC-001 / CWE-269)
        │       ├─ Übermäßige Gastrechte & Native-/Prozess-Zugriff (POLY-SEC-002 / CWE-250)
        │       ├─ Fehlende Ressourcenlimits & Ausführungs-Timeouts für Gastskripte (POLY-SEC-003 / CWE-400)
        │       └─ Leckage hochprivilegierter Host-Objekte in Gast-Bindings (POLY-SEC-004 / CWE-732)
        │
        ├── [30] Verteiltes Tracing W3C TraceContext & Baggage Subsystem (DistributedTraceAuditor)
        │       ├─ Unmaskierte Baggage-Header-Injektion & Kontext-Aufspaltung (TRACE-SEC-001 / CWE-113)
        │       ├─ Unbegrenzter Span-Attributspeicher & Kardinalitäts-DoS (TRACE-SEC-002 / CWE-400)
        │       ├─ Leckage sensibler Anmeldeinformationen & PII in Span-Attributen (TRACE-SEC-003 / CWE-532)
        │       └─ Unvalidiertes Upstream-Traceparent-Spoofing & -Fälschung (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] Enterprise Kerberos / SPNEGO Ticket-Replay-Subsystem (KerberosGssAuditor)
        │       ├─ Deaktivierter Replay-Cache & Kerberos-Ticket-Replay (KERB-SEC-001 / CWE-294)
        │       ├─ Fehlende gegenseitige Authentifizierung & SPNEGO-Dienst-Spoofing (KERB-SEC-002 / CWE-287)
        │       ├─ Uneingeschränkte Credential-Delegation & Weiterleitungsrisiko (KERB-SEC-003 / CWE-272)
        │       └─ Schwache Verschlüsselungsverfahren & übermäßige Ticket-Lebensdauer in krb5.conf (KERB-SEC-004 / CWE-326)
        │
        ├── [32] JCA Custom Security Provider Integritäts-Subsystem (JcaProviderVerifier)
        │       ├─ Ungeprüftes Provider-Hijacking an Prioritätsposition 1 (JCA-SEC-001 / CWE-327)
        │       ├─ Fehlende JAR-Codesignatur & CodeSource-Zertifikatsprüfung (JCA-SEC-002 / CWE-347)
        │       ├─ Timing-Seitenkanal-Bytevergleiche in SPI-Engines (JCA-SEC-003 / CWE-208)
        │       └─ Unsichere Nonce-/IV-Generierung & statischer Zustand in CipherSpi (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Java Flight Recorder (JFR) Telemetrie-Subsystem (JfrEventAuditor)
        │       ├─ Leckage sensibler Anmeldeinformationen & PII in benutzerdefinierten JFR-Events (JFR-SEC-001 / CWE-532)
        │       ├─ Unbegrenzte Event-Puffer-Allokation & Overhead-DoS (JFR-SEC-002 / CWE-400)
        │       ├─ Unauthentifizierte JMX-Flight-Recording-Remote-Trigger (JFR-SEC-003 / CWE-306)
        │       └─ Unsichere JFC-Konfigurationsprofile & weltweit lesbare Dumps (JFR-SEC-004 / CWE-200)
        │
        ├── [34] Enterprise OAuth 2.1 DPoP & MTLS PoP Subsystem (DpopMtlsAuditor)
        │       ├─ Fehlende Token-Bindung & Bearer-Akzeptanz an DPoP-Endpunkten (OAUTH-SEC-001 / CWE-287)
        │       ├─ DPoP-Proof-Replay-Schwachstellen & JTI-Thumbprint-Fehler (OAUTH-SEC-002 / CWE-294)
        │       ├─ Autorisierungscode-Injektion & unsichere PKCE-Konfigurationen (OAUTH-SEC-003 / CWE-384)
        │       └─ Unsicherer Client-Credentials-Flow & unverschlüsselte Übertragung (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] Statische Geheimnis-Nullung & Heap-Scavenging-Subsystem (SecretZeroizationVerifier)
        │       ├─ Unveränderliche String-Verwendung für kryptografische Schlüssel & Passwörter (ZERO-SEC-001 / CWE-244)
        │       ├─ Fehlende explizite Arrays.fill-Nullung in Finally-Blöcken (ZERO-SEC-002 / CWE-14)
        │       ├─ Statische & Singleton-Persistenz geheimer Arrays über die Laufzeit (ZERO-SEC-003 / CWE-244)
        │       └─ Stringifizierung & unsichere Protokollierung nullbarer Geheimnis-Arrays (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] OpenPGP & signierter Detached-Armor-Kryptografieprüfer (OpenPgpVerifier)
        │       ├─ Ungeprüfter Ablauf & Widerrufsstatus von Signatur-Unterschlüsseln (PGP-SEC-001 / CWE-295)
        │       ├─ Schwache MD5-/SHA-1-Digest-Algorithmen in PGP-Signaturen (PGP-SEC-002 / CWE-328)
        │       ├─ Fehlende Integritätsprüfung des Master-Key-Fingerprints (PGP-SEC-003 / CWE-347)
        │       └─ Ungeprüfte ASCII-Armored-Streams & Grenz-Schmuggel (PGP-SEC-004 / CWE-20)
        │
        ├── [37] Java Native Interface (JNI) Grenzsicherheitsprüfer (JniBoundaryAuditor)
        │       ├─ Unvalidierte Array-Offset-/Längenberechnung an nativer Grenze (JNI-SEC-001 / CWE-129)
        │       ├─ Fehlende Freigabe kritischer JNI-Puffer mit nativen Speicherlecks (JNI-SEC-002 / CWE-401)
        │       ├─ Ungeprüfter JNI-Ausnahmezustand vor nativer Rückkehr (JNI-SEC-003 / CWE-703)
        │       └─ Laden nicht vertrauenswürdiger Shared Libraries & DLL/SO-Hijacking (JNI-SEC-004 / CWE-426)
        │
        ├── [38] Java Security Manager Deprecation & moderne Architekturprüfer (SecurityManagerAuditor)
        │       ├─ Veraltete SecurityManager- & doPrivileged-Aufrufe (SM-MIG-001 / CWE-477)
        │       ├─ Privilegienerweiterung & Umgehung in eigenem SecurityManager (SM-SEC-002 / CWE-269)
        │       ├─ Unzulänglichkeit eines In-Process-SM ohne OS-Container-Sandboxing (SM-SEC-003 / CWE-693)
        │       └─ Generierung synthetisierter OpenRewrite-Modernisierungsrezepte (SM-SEC-004 / CWE-16)
        │
        ├── [39] Java HTTP/2 & HTTP/3 Rapid Reset Subsystem (Http2SecurityAuditor)
        │       ├─ Rapid-Reset-Stream-Abbruchflut-Schwachstelle (H2-SEC-001 / CWE-400)
        │       ├─ Unbegrenzte gleichzeitige HTTP/2-Streams DoS (H2-SEC-002 / CWE-770)
        │       ├─ HPACK-Header-Tabellen-Dekompressions-Speicherbombe (H2-SEC-003 / CWE-400)
        │       └─ CONTINUATION-Frame-Flut-Schwachstelle (H2-SEC-004 / CWE-400)
        │
        ├── [40] Jakarta JSON Processing & Parser-Bomben-Subsystem (JsonParserAuditor)
        │       ├─ Unbegrenzte rekursive JSON-Deserialisierungs-Stack-Erschöpfung (JSON-SEC-001 / CWE-674)
        │       ├─ Fehlende StreamReadConstraints-Dokumentgrößenlimits (JSON-SEC-002 / CWE-770)
        │       ├─ Umgehung unsicherer polymorpher Typdeserialisierung (JSON-SEC-003 / CWE-502)
        │       └─ Unbegrenzte BigDecimal/BigInteger-Skalen-CPU-Erschöpfung (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Cloud SDK & Anmeldeinformations-Sicherheits-Subsystem (CloudCredentialAuditor)
        │       ├─ AWS EC2 IMDSv1-Fallback & permissiver Metadaten-Zugriff (CLOUD-SEC-001 / CWE-918)
        │       ├─ Fehlende ExternalId bei AWS STS AssumeRole-Authentifizierung (CLOUD-SEC-002 / CWE-287)
        │       ├─ Statische Persistenz temporärer Cloud-Credentials & Hijack-Risiko (CLOUD-SEC-003 / CWE-200)
        │       └─ Permissive Standard-Credential-Provider-Ketten in Produktion (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] GraphQL & Netflix DGS Subsystem (GraphqlSecurityAuditor)
        │       ├─ Unbegrenzte Abfragetiefe und Komplexität DoS-Ressourcenerschöpfung (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ In Produktion aktivierte Schema-Introspektion (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ Zyklische Fragment-Rekursion und unbegrenzte Batch-DataLoader-DoS (GRAPHQL-SEC-003 / CWE-674)
        │       └─ Fehlende Autorisierungsdirektive auf Feldebene in Mutatoren (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] R2DBC Reaktives relationales Datenbank-Subsystem (R2dbcSecurityVerifier)
        │       ├─ Reaktive SQL-Injektion durch Rohkonkatenation in DatabaseClient (R2DBC-SEC-001 / CWE-89)
        │       ├─ Unbegrenzte reaktive Cursor-Stream-Ingestion DoS (R2DBC-SEC-002 / CWE-400)
        │       ├─ Unbegrenzte Verbindungspool-Dimensionierung & Acquisition-Deadlock (R2DBC-SEC-003 / CWE-400)
        │       └─ Fehlender Transaktions-Rollback bei reaktiver Fehlerunterdrückung (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] Zipkin & Jaeger B3 Verteiltes Tracing Subsystem (B3TraceVerifier)
        │       ├─ CRLF-Header-Injektion & Trace-Kontext-Schmuggel in B3 (B3-SEC-001 / CWE-113)
        │       ├─ Verteilte Log-Fälschung über nicht vertrauenswürdige Trace-ID im MDC (B3-SEC-002 / CWE-117)
        │       ├─ Klartext-HTTP- / unsicherer UDP-Transport für Span-Exporter (B3-SEC-003 / CWE-319)
        │       └─ Ungeprüftes Ingress-B3-Trace-Kontext-Spoofing & Vertrauensumgehung (B3-SEC-004 / CWE-290)
        │
        ├── [45] Apache Pulsar & RabbitMQ AMQP Subsystem (AmqpSecurityAuditor)
        │       ├─ Dynamische AMQP- / Pulsar-Routing-Key-Injektion (AMQP-SEC-001 / CWE-940)
        │       ├─ Unbestätigte Dead-Letter-Queue- (DLQ) Giftpillen-Endlosschleife (AMQP-SEC-002 / CWE-835)
        │       ├─ Fehlende Ende-zu-Ende-Nutzlastverschlüsselung in mandantenfähigen Umgebungen (AMQP-SEC-003 / CWE-311)
        │       └─ Klartext-AMQP- / Pulsar-Broker-Verbindungs-Fallback (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] KeyStore PKCS#12 & JCE Subsystem (KeystoreSecurityVerifier)
        │       ├─ Schwacher passwortbasierter Verschlüsselungsalgorithmus in altem KeyStore (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ Fehlende Integritäts-MAC / Passwortprüfung bei PKCS#12 KeyStore (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ Fest kodiertes KeyStore- / Private-Key-Passwort im Konstruktor (KEYSTORE-SEC-003 / CWE-798)
        │       └─ Nicht geschlossene / nicht genullte KeyStore.PasswordProtection-Instanz (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] gRPC Java & Protobuf Denial-of-Service Subsystem (GrpcSecurityVerifier)
        │       ├─ Unbegrenzte maximale eingehende Nachrichtengröße in gRPC Server/Client (GRPC-SEC-001 / CWE-400)
        │       ├─ In Produktionsprofilen aktivierte gRPC-Server-Reflexion (GRPC-SEC-002 / CWE-200)
        │       ├─ Fehlende Weitergabe von Deadlines / Timeouts pro RPC (GRPC-SEC-003 / CWE-400)
        │       └─ Unvalidierte gRPC-Metadata-Header-Injektion & Header-Splitting (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Envoy & Spring Cloud Gateway Sicherheits-Subsystem (GatewaySecurityAuditor)
        │       ├─ Dynamische Gateway-Route-URI- & Rewrite-Injektion (GATEWAY-SEC-001 / CWE-94)
        │       ├─ HTTP Hop-by-Hop Header-Smuggling & nicht vertrauenswürdiges X-Forwarded-* (GATEWAY-SEC-002 / CWE-444)
        │       ├─ Fehlender RequestRateLimiter-Route-Filter & Backend-Erschöpfung (GATEWAY-SEC-003 / CWE-400)
        │       └─ Wildcard-CORS-Origins mit Credentials & Origin-Reflexion (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] MicroProfile Fault Tolerance Subsystem (FaultToleranceVerifier)
        │       ├─ Fehlende @Fallback-Ziele & Leckage roher Ausnahmen (FAULT-SEC-001 / CWE-755)
        │       ├─ Erschöpfung der Thread-Pool-Bulkhead-Warteschlange (FAULT-SEC-002 / CWE-400)
        │       ├─ Endlose @Retry-Schleifen & fehlendes abortOn auf Auth-Pfaden (FAULT-SEC-003 / CWE-390)
        │       └─ Dynamische Circuit-Breaker- & Telemetrie-Tag-Kardinalitäts-Injektion (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Apache Geode & GemFire Sicherheits-Subsystem (GeodeSecurityAuditor)
        │       ├─ Rohe OQL-String-Konkatenations-Abfrage-Injektion (GEODE-SEC-001 / CWE-89)
        │       ├─ Unauthentifizierte JMX-Management-Konsole (GEODE-SEC-002 / CWE-306)
        │       ├─ Fehlende In-Transit-SSL/TLS-Verschlüsselung zwischen Locators & Peers (GEODE-SEC-003 / CWE-319)
        │       └─ Unbegrenzte Distributed-Lock-Leases ohne Watchdog (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Apache Kafka Streams & Debezium CDC Subsystem (KafkaStreamAuditor)
        │       ├─ Nicht vertrauenswürdige Schema-Registry-Vergiftung & Avro-Deserialisierung (KAFKA-SEC-001 / CWE-502)
        │       ├─ Fehlende Broker & Schema-Registry mTLS / SASL-Authentifizierung (KAFKA-SEC-002 / CWE-306)
        │       ├─ Klartext-State-Store-Changelog-Topic-Exposition (KAFKA-SEC-003 / CWE-312)
        │       └─ Unbegrenzte RocksDB & Window-Retention State-Store-Ressourcenerschöpfung (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Spring Batch & Jakarta Batch Subsystem (BatchSecurityAuditor)
        │       ├─ Dynamische Job-Parameter-Verkettung in SQL / ItemReader-Abfragen (BATCH-SEC-001 / CWE-89)
        │       ├─ Fehlendes Chunk-Commit-Intervall oder unbegrenzte Skip / Retry-Grenzwerte (BATCH-SEC-002 / CWE-400)
        │       ├─ Unverschlüsselte sensible Anmeldedaten-Persistenz im Batch-Kontext (BATCH-SEC-003 / CWE-312)
        │       └─ Unauthentifizierter Remote-Batch-Job-Start-Endpunkt (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Apache Iceberg & Delta Lake Subsystem (LakeTableAuditor)
        │       ├─ Statische Cloud-Speicher-Anmeldedaten in Tabellenmetadaten / Katalogeigenschaften (LAKE-SEC-001 / CWE-798)
        │       ├─ Unvalidierte Tabellenpfad-Überschreibung / Partitionsspezifikations-Traversal (LAKE-SEC-002 / CWE-22)
        │       ├─ Unverschlüsselter HTTP / unauthentifizierter REST-Katalog & deaktivierte Token-Vergabe (LAKE-SEC-003 / CWE-306)
        │       └─ Unbeschränkte Snapshot-Time-Travel-Scans & fehlende Metadaten-Retention (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Apache Airflow & Dagster Orchestrierungs-Subsystem (DagSecurityAuditor)
        │       ├─ Unvalidierte dynamische DAG-Run-Konfigurationsinjektion (DAG-SEC-001 / CWE-94)
        │       ├─ Veraltete experimentelle API & Klartext-Token-Übertragung (DAG-SEC-002 / CWE-319)
        │       ├─ Nicht vertrauenswürdige Task-Instance-XCom-Deserialisierung (DAG-SEC-003 / CWE-502)
        │       └─ Unbegrenzte Batch-DAG-Trigger-Thread-Pool-Erschöpfung (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Apache Druid & ClickHouse OLAP-Subsystem (OlapSecurityAuditor)
        │       ├─ Dynamische SQL-String-Konkatenation & unvalidierte Ingestion-Specs (OLAP-SEC-001 / CWE-89)
        │       ├─ Unbegrenzte Vektorabfrage-Batchgrößen & unpaginierte Segment-Scans (OLAP-SEC-002 / CWE-400)
        │       ├─ Unauthentifizierte native Druid-Coordinator-Exposition (OLAP-SEC-003 / CWE-306)
        │       └─ Klartext-ClickHouse-Native-TCP-Transport (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] OpenSearch & Apache Lucene Tokenizer-Subsystem (TokenizerSecurityAuditor)
        │       ├─ Katastrophales Backtracking polynomieller ReDoS in Custom-PatternTokenizern (SEARCH-SEC-005 / CWE-1333)
        │       ├─ Unbeschränkte Byte-Array-Pufferallokationen in TokenFiltern (SEARCH-SEC-006 / CWE-789)
        │       ├─ Custom-Plugin-Classloading Java Security Manager Escape (SEARCH-SEC-007 / CWE-94)
        │       └─ Unauthentifizierter Search-Coordinator-Knoten & Klartext-Transport (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Apache Pinpoint & SkyWalking APM-Subsystem (ApmSecurityAuditor)
        │       ├─ Unvalidierte dynamische Bytecode-Instrumentierung & Bootstrap-Injektion (APM-SEC-001 / CWE-94)
        │       ├─ Fehlende kryptografische Signaturprüfung auf angehängten Agent-JARs (APM-SEC-002 / CWE-345)
        │       ├─ Leckage sensibler HTTP-Header & SQL-Parameter in Trace-Spans (APM-SEC-003 / CWE-532)
        │       └─ Unauthentifizierte gRPC/REST-Collector-Endpunkte & fehlendes TLS (APM-SEC-004 / CWE-319)
        │
        ├── [58] Presto & Trino Verteilte Abfrage-Subsystem (TrinoSecurityVerifier)
        │       ├─ Unvalidierte Session-Property-Injektion zur Umgehung der Katalog-Autorisierung (TRINO-SEC-001 / CWE-285)
        │       ├─ Rohe SQL-Katalog- & Schema-String-Interpolations-Injektion (TRINO-SEC-002 / CWE-89)
        │       ├─ Unauthentifizierte native Coordinator-HTTP-Endpunkte (TRINO-SEC-003 / CWE-306)
        │       └─ Unbegrenztes Query-Memory-Spill-to-Disk Cluster-OOM (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Eclipse Mosquitto & HiveMQ MQTT-Subsystem (MqttSecurityVerifier)
        │       ├─ Unvalidierte dynamische MQTT-Topic-Filter- & Wildcard-Injektion (MQTT-SEC-001 / CWE-940)
        │       ├─ Persistente Offline-Queue-Speichererschöpfung über cleanSession=false (MQTT-SEC-002 / CWE-400)
        │       ├─ Unverschlüsselte Klartext-tcp://-Port-1883-Broker-Verbindungen (MQTT-SEC-003 / CWE-319)
        │       └─ Fehlende Payload-Signatur / Authentifizierung in mandantenfähigen Brokern (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] IDE-Daemon & Automatisierte Behebung
        │       ├─ Language Server Protocol (LSP v3.17) Daemon via Stdio (LspServer)
        │       ├─ Interaktive Quick-Fix CodeActions für IntelliJ, VS Code & Eclipse
        │       └─ Unified Diff (.patch) Generator & In-Place-Behebung (PatchGenerator)
        │
        └── [61] Telemetrie & Sicherheitsberichte
                ├─ Executive Terminal ANSI-Tabelle (ConsoleReporter)
                ├─ OASIS SARIF v2.1.0 mit Unterdrückungsmetadaten (SarifReporter)
                ├─ Maschinenlesbares strukturiertes JSON (JsonReporter)
                ├─ Executive Markdown-Zusammenfassung (MarkdownReporter)
                └─ FIRST CVSS v3.1 mathematischer Bewertungsvektor (CvssCalculator)
```

### Detaillierte Engine- & Framework-Analyse

- **Apache Pinpoint & SkyWalking APM Agent Bytecode-Instrumentierungs- & Klassen-Injektions-Auditor (`ApmSecurityAuditor`)**:
  Führt statische AST- und Java-Agent-Konfigurationsaudits für Apache Pinpoint, Apache SkyWalking, ByteBuddy `AgentBuilder` und `ClassFileTransformer`-Instrumentierungen durch. Erkennt unvalidierte dynamische Bytecode-Injektionen und Bootstrap-Classloader-Transformationen (`APM-SEC-001`), fehlende kryptografische JAR-Signaturprüfungen bei dynamisch angehängten Java-Agent-Archiven (`APM-SEC-002`), sensible HTTP-Header (`Authorization`, `Cookie`, `X-Api-Key`), Klartext-Anmeldeinformationen oder unmaskierte SQL-Parameter in verteilten Trace-Spans (`APM-SEC-003`) sowie unauthentifizierte Klartext-gRPC/REST-APM-Collector-Endpunkte (`APM-SEC-004`).
- **Presto & Trino Verteilte Abfrage-Engine Session-Property-Injektions- & Katalog-Escape-Prüfer (`TrinoSecurityVerifier`)**:
  Führt statische AST- und Query-Engine-Konfigurationsaudits für Trino/Presto `ClientSession`-Builder, JDBC-Treiber und Coordinator-`config.properties` durch. Erkennt unvalidierte Benutzereingaben in Session-Properties oder `SET SESSION`-Anweisungen, die Autorisierungsumgehungen ermöglichen (`TRINO-SEC-001`), rohe SQL-Katalog-/Schema-String-Interpolation (`TRINO-SEC-002`), unauthentifizierte native Coordinator-HTTP-Endpunkte ohne TLS, OAuth2 oder Kerberos (`TRINO-SEC-003`) sowie unbegrenzte Abfragespeicher-Limits (`query.max-memory`, `query.max-memory-per-node`), die clusterweite Spill-to-Disk-OOM-Abstürze auslösen (`TRINO-SEC-004`).
- **Eclipse Mosquitto & HiveMQ MQTT-Client Broker-Session-Hijacking- & Payload-Injektions-Prüfer (`MqttSecurityVerifier`)**:
  Führt statische AST- und MQTT-Broker-Konfigurationsaudits für Eclipse Paho (`MqttClient`, `MqttAsyncClient`), HiveMQ MQTT Java Client, `mosquitto.conf` und `hivemq.xml` durch. Erkennt dynamische Wildcard- (`#`/`+`) Topic-Filter-Injektionen (`MQTT-SEC-001`), persistentes Session-Hijacking und Speichererschöpfung der Broker-Offline-Warteschlange über `cleanSession=false` (`MQTT-SEC-002`), unverschlüsselte Klartext-`tcp://`-Port-1883-Broker-Verbindungen (`MQTT-SEC-003`) sowie fehlende Nachrichten-Payload-Signaturen/MACs in mandantenfähigen MQTT-Netzen (`MQTT-SEC-004`).
- **Apache Airflow Java-Client & Dagster dynamischer DAG-Injektions- und Remote-Ausführungs-Prüfer (`DagSecurityAuditor`)**:
  Führt statische AST- und Konfigurationsprüfungen für Apache Airflow Java SDK / REST API und Dagster Java-Clients durch. Erkennt unvalidierte dynamische DAG-Run-Konfigurationsinjektionen in `triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun` und `runConfigData` (`DAG-SEC-001`), veraltete experimentelle API-Aufrufe (`/api/experimental/`), Klartext-HTTP-Übertragungsschemata für Airflow-API-Endpunkte sowie deaktivierte Authentifizierungs-Backends (`DAG-SEC-002`), nicht vertrauenswürdige XCom-Variablendeserialisierung mit `enable_xcom_pickling=true` oder unvalidiertem `ObjectInputStream` (`DAG-SEC-003`) und unbegrenzte Batch-DAG-Triggerschleifen ohne Ratenbegrenzung (`DAG-SEC-004`).
- **Apache Druid & ClickHouse JDBC dynamischer SQL-Konkatenations- und Vektor-Scan-Speicher-DoS-Prüfer (`OlapSecurityAuditor`)**:
  Führt statische AST- und OLAP-Konfigurationsaudits für Apache Druid SQL und ClickHouse JDBC-Treiber durch. Erkennt dynamische SQL-String-Konkatenation und unvalidierte Ingestion-Spec-Interpolation in `druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()` und `ClickHouseClient.read()` (`OLAP-SEC-001`), unbegrenzte Vektorabfrage-Batchgrößen und unpaginierte Segmentschnittstellen-Scans ohne `LIMIT`-Klauseln oder mit Überschreitung von Speicherobergrenzen (`batchSize > 100000`, `maxRowsInMemory > 500000`, `statement.setMaxRows(Integer.MAX_VALUE)`), die Broker- und Treiber-OOM-Abstürze verursachen (`OLAP-SEC-002`), unauthentifizierte native Druid-Coordinator/Overlord-Konsolen mit `NoopEscalator` oder leerer `druid.auth.authenticatorChain` (`OLAP-SEC-003`) sowie fehlende TLS-Verschlüsselung auf nativen ClickHouse-Ports (8123/9000 mit `ssl=false`) (`OLAP-SEC-004`).
- **OpenSearch & Apache Lucene benutzerdefinierter Tokenizer-Bytecode-Sandboxing- und Regex-ReDoS-Prüfer (`TokenizerSecurityAuditor`)**:
  Führt statische AST-Prüfungen für OpenSearch/Lucene Tokenizer- und Plugin-Konfigurationen durch. Erkennt katastrophales Backtracking (polynomielle ReDoS) in regulären Ausdrücken von Tokenizern und Musterfiltern mit geschachtelten Quantifizierern (`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`) (`SEARCH-SEC-005`), unbeschränkte Byte-Array-Allokationen und unbegrenztes `termAtt.resizeBuffer()` in benutzerdefinierten `TokenFilter`- oder `CharTokenizer`-Implementierungen (`SEARCH-SEC-006`), Sandbox-Escapes durch benutzerdefiniertes Plugin-Classloading, die den OpenSearch Java Security Manager umgehen (`AccessController.doPrivileged`, `URLClassLoader`) (`SEARCH-SEC-007`), sowie unauthentifizierte OpenSearch Cluster Transport Coordinator-Kommunikation (`plugins.security.disabled: true`, `plugins.security.ssl.transport.enabled: false`) (`SEARCH-SEC-008`).
- **Apache Kafka Streams & Debezium CDC Schema-Registry-Vergiftungs- & Avro-Deserialisierungs-Auditor (`KafkaStreamAuditor`)**:
  Führt statische AST- und Messaging-Konfigurationsaudits für Apache Kafka Streams (`Topology`, `StreamsBuilder`, `KStream`), Debezium CDC-Konnektoren und Confluent Schema-Registry-Clients durch. Erkennt nicht vertrauenswürdige Avro-, Protobuf- oder JSON-Schema-Reflection-Deserialisierung, bei der `specific.avro.reader=false` dynamische Schema-Substitution oder Deserialisierungs-Gadget-Angriffe ermöglicht (`KAFKA-SEC-001`), fehlende Broker- und Schema-Registry-mTLS-/SASL_SCRAM-Transportsicherheit (`security.protocol=PLAINTEXT`, Klartext-`http://`-Schema-Registry-URLs, deaktivierte Hostname-Verifizierung) (`KAFKA-SEC-002`), sensible Tokens, Passwörter, Zahlungsdaten oder PII in Kafka-Streams-State-Stores mit unverschlüsselten Standard-Changelog-Topics (`KAFKA-SEC-003`) sowie unbegrenzte RocksDB-/Processor-State-Stores ohne Speicherlimits oder mit unbegrenzter `TimeWindows.ofSizeWithNoGrace()`-Retention (`KAFKA-SEC-004`).
- **Spring Batch & Jakarta Batch (JSR 352) Job-Parameter-SQL-Injektions- & Chunk-Commit-Auditor (`BatchSecurityAuditor`)**:
  Führt statische AST- und XML/Properties-Konfigurationsaudits für Spring Batch (`JobBuilder`, `StepBuilder`, `ItemReader`) und Jakarta Batch (`JobOperator`) durch. Erkennt dynamische SQL-String-Konkatenation oder -Interpolation in `JdbcCursorItemReader`, `JdbcPagingItemReader`, `JpaPagingItemReader` und `SqlPagingQueryProvider` ohne parametrisierte Bind-Marker (`?`, `:param`) und `PreparedStatementSetter` (`BATCH-SEC-001`), ungültige oder unbegrenzte Chunk-Commit-Intervalle (`chunk(0)`, `chunk(Integer.MAX_VALUE)`) sowie unbegrenzte fehlertolerante `skipLimit`/`retryLimit`-Werte bei Sicherheits- und Autorisierungsausnahmen (`BATCH-SEC-002`), unverschlüsselte Klartext-Passwörter oder API-Schlüssel in `ExecutionContext` oder `JobParameters` mit Persistenz in Batch-Metadatentabellen (`BATCH-SEC-003`) sowie unauthentifizierte REST-Controller-Endpunkte zum Starten von Batch-Jobs ohne `@PreAuthorize`- oder `@Secured`-Rollenprüfungen (`BATCH-SEC-004`).
- **Apache Iceberg & Delta Lake JVM-Tabellenformat Anmeldedatenvergabe- & Partitionspfad-Traversal-Auditor (`LakeTableAuditor`)**:
  Führt statische AST- und Lakehouse-Katalog-Konfigurationsaudits für Apache Iceberg (`RESTCatalog`, `TableMetadata`, `CatalogProperties`) und Delta Lake JVM-Engines durch. Erkennt fest kodierte statische Cloud-Speicher-Anmeldeinformationen (AWS S3 Keys, Azure Storage Keys, GCS Tokens) in Tabellenmetadaten oder Katalogeigenschaften (`LAKE-SEC-001`), unvalidierte Partitionsspezifikations- oder Snapshot-Pfadüberquerungen (`../`) in Tabellenpfad-Überschreibungen (`setLocation()`, `DeltaTable.forPath()`) (`LAKE-SEC-002`), unverschlüsselte Klartext-HTTP-REST-Katalog-URIs, deaktiviertes OAuth2-Token-Vending oder deaktivierte SSL-Zertifikatsprüfung (`LAKE-SEC-003`) sowie unbegrenzte Time-Travel-/historische Snapshot-Abfragen (`asOfTime()`, `snapshotId()`, `versionAsOf`) ohne Partitionsfilter oder Zeilenlimits mit Gefahr der Treiber-Heap-Erschöpfung (`LAKE-SEC-004`).
- **Envoy & Spring Cloud Gateway Routenfilter-Injektions- und Header-Smuggling-Prüfer (`GatewaySecurityAuditor`)**:
  Führt statische AST- und YAML/Properties-Konfigurationsaudits für Spring Cloud Gateway (`RouteLocatorBuilder`, `GatewayFilter`, `ServerWebExchangeUtils`) sowie Envoy Proxy Java Control-Plane-Builder (`Route.newBuilder()`, `RouteAction`, `VirtualHost`) durch. Erkennt dynamische Injektionen von Route-URIs oder Envoy-Host-/Prefix-Rewrites aus nicht vertrauenswürdigen Eingabedaten oder Template-Ausdrücken (`GATEWAY-SEC-001`), HTTP Hop-by-Hop Header-Smuggling (`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`) sowie ungeprüfte `X-Forwarded-*`-Weiterleitung ohne `trusted-proxies` CIDR-Allowlists (`GATEWAY-SEC-002`), fehlende `RequestRateLimiter`-Filter auf Gateway-Routen, die nachgelagerte Cluster Traffic-Fluten aussetzen (`GATEWAY-SEC-003`), und Wildcard-CORS-Ingress (`*`) in Kombination mit `allowCredentials(true)` oder ungeprüfter `Origin`-Reflexion (`GATEWAY-SEC-004`).
- **Quarkus & Helidon MicroProfile Fault Tolerance Timeout- & Thread-Bulkhead-Leckprüfer (`FaultToleranceVerifier`)**:
  Auditiert statische ASTs und MicroProfile-Konfigurationen für Quarkus SmallRye Fault Tolerance und Oracle Helidon Fault Tolerance APIs. Erkennt `@Fallback`-Annotationen ohne gültige `fallbackMethod` oder `FallbackHandler` sowie Fallback-Handler, die rohe Fehlermeldungen oder Stacktraces preisgeben (`FAULT-SEC-001`), `@Bulkhead`-Warteschlangen oberhalb sicherer Schwellenwerte (`> 1000`), asynchrone Bulkheads ohne `waitingTaskQueue` oder Helidon `Bulkhead.builder().queueLength(...)` ohne Ablehnungs-Fallbacks (`FAULT-SEC-002`), `@Retry`-Annotationen auf sicherheitskritischen Methoden ohne `abortOn` oder mit unendlichen/übermäßigen Wiederholungen (`maxRetries = -1`) (`FAULT-SEC-003`) sowie nicht vertrauenswürdige Anfragedaten, die in `@CircuitBreaker`-Namen oder Telemetrie-Tags `.tag()` / `.withTag()` interpoliert werden (`FAULT-SEC-004`).
- **Apache Geode & GemFire Distributed-Lock-Eviction- und Cache-Injektions-Auditor (`GeodeSecurityAuditor`)**:
  Führt statische AST- und Cluster-Konfigurationsaudits für Apache Geode und VMware GemFire (`QueryService`, `Region`, `GemfireTemplate`, `DistributedLockService`, `geode.properties`) durch. Erkennt rohe Object Query Language (OQL) String-Konkatenations-Injektion in `newQuery()`, `Region.query()` und Spring Data Geode `@Query` anstelle von Positions-Bind-Parametern (`$1`, `$2`) (`GEODE-SEC-001`), unauthentifizierte JMX-Management-Konsolen ohne `jmx-manager-ssl-enabled=true` und `security-manager` (`GEODE-SEC-002`), fehlende In-Transit-SSL/TLS-Verschlüsselung zwischen Cluster-, Locator- und Server-Topologien oder veraltete TLS-Protokolle (`GEODE-SEC-003`) sowie uneingeschränkte `DistributedLockService.lock()`- oder `Region.getDistributedLock()`-Sperren ohne explizite Lease-Timeouts (`GEODE-SEC-004`).
- **Apache Pulsar & RabbitMQ AMQP Nachrichten-Routing und Dead-Letter-Queue (DLQ) Giftpillen-Prüfer (`AmqpSecurityAuditor`)**:
  Auditiert statische ASTs, Spring AMQP und Apache Pulsar Konfigurationen in ereignisgesteuerten Architekturen. Erkennt dynamische Injektionen von Routing-Keys in AMQP (`rabbitTemplate.convertAndSend`, `channel.basicPublish`) oder Pulsar-Topics (`pulsarClient.newProducer().topic(...)`) durch unvalidierte Benutzereingaben ohne Whitelist oder strikte Regex-Validierung (`^[a-zA-Z0-9._-]+$`) (`AMQP-SEC-001`), Listener mit unbegrenztem Requeue (`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`) ohne Retry-Limits oder DLQ-Routing, was zu Crash-Schleifen und Pufferüberlauf führt (`AMQP-SEC-002`), Produzenten, die sensible Daten (PII, Credentials, Tokens) ohne Ende-zu-Ende-Verschlüsselung (`cryptoKeyReader`, AES-GCM) übertragen (`AMQP-SEC-003`), und unverschlüsselte Klartext-Broker-Verbindungen (`amqp://`, `pulsar://`, `ssl.enabled=false`), die den Datenverkehr abhörbar machen (`AMQP-SEC-004`).
- **Java Cryptography Extension (JCE) KeyStore PKCS#12 Manipulationsprüfer (`KeystoreSecurityVerifier`)**:
  Prüft Operationen mit Java KeyStore (JKS, PKCS#12, BCFKS) via statischer AST- und Binärdateianalyse. Erkennt veraltete schwache passwortbasierte Verschlüsselungsalgorithmen (`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`) oder proprietäre JKS-Formate (`KeyStore.getInstance("JKS")`) (`KEYSTORE-SEC-001`), Aufrufe von `KeyStore.load(stream, null)` auf PKCS#12-Stores ohne Passwortprüfung, wodurch die kryptografische MAC-Prüfung umgangen wird (`KEYSTORE-SEC-002`), fest im Quellcode kodierte Passwörter in `KeyStore.load(...)`, `KeyStore.PasswordProtection(...)` oder `KeyManagerFactory.init(...)` (`KEYSTORE-SEC-003`), sowie nicht in einem `finally`-Block durch `destroy()` zerstörte `KeyStore.PasswordProtection`-Instanzen, die Klartextpasswörter im Heap hinterlassen (`KEYSTORE-SEC-004`).
- **gRPC Java & Protobuf Denial-of-Service (DoS) und Reflexionsprüfer (`GrpcSecurityVerifier`)**:
  Auditiert gRPC-Java-Server (`ServerBuilder`), Client-Stubs und die Protobuf-Laufzeit. Erkennt unbegrenzte oder übermäßige maximale Nachrichtengrößen (`maxInboundMessageSize(Integer.MAX_VALUE)` oder > 16 MB), die über große Protobuf-Frames zu Out-of-Memory- (OOM) DoS-Angriffen führen (`GRPC-SEC-001`), in Produktionsumgebungen ohne Schutz aktivierte Server-Reflexion (`ProtoReflectionService.newInstance()`), die interne Schemas und Dienstdefinitionen exponiert (`GRPC-SEC-002`), Client-Stub-Aufrufe ohne explizite Deadlines (`.withDeadlineAfter(...)`), was bei langsamen oder böswilligen Servern zum Hängenbleiben von Client-Threads führt (`GRPC-SEC-003`), sowie ungeprüfte Benutzereingaben in gRPC-Metadata-Headern (`metadata.put(key, value)`) ohne Zeilenumbruch-Filterung (`\r\n`) (`GRPC-SEC-004`).
- **GraphQL Java & Netflix DGS Abfragetiefen- und Introspektionsprüfer (`GraphqlSecurityAuditor`)**:
  Auditiert ASTs, Schemadateien (`.graphqls`) und Netflix DGS Konfigurationen. Erkennt fehlende Tiefen- oder Komplexitätsbegrenzungen (`MaxQueryDepthInstrumentation`), die Server-Threads und Speicher erschöpfen (`GRAPHQL-SEC-001`), in Produktion aktivierte Schema-Introspektion (`graphql.tools.introspection-enabled=true`, `dgs.graphql.introspection.enabled=true`), die interne Typen und Mutationen exponiert (`GRAPHQL-SEC-002`), zyklische Fragment-Rekursion und unbegrenzte `DataLoader`-Batches (`GRAPHQL-SEC-003`), sowie sensible Mutationen und Resolver ohne Autorisierungsrichtlinien (`@PreAuthorize`, `@Secured`, `@auth`) (`GRAPHQL-SEC-004`).
- **R2DBC Reaktive relationale Datenbank-SQL-Injektion und Pool-Erschöpfung (`R2dbcSecurityVerifier`)**:
  Auditiert reaktive Datenflüsse in Spring Data R2DBC, jOOQ reactive und R2DBC-Pools. Erkennt reaktive SQL-Injektionen durch dynamische String-Konkatenation in `DatabaseClient.sql(...)` ohne Parameterbindung (`:param`, `$1`) (`R2DBC-SEC-001`), unregulierte Cursor-Streams ohne Backpressure-Steuerung (`.limitRate()`, `.take()`), die den JVM-Heap überlasten (`R2DBC-SEC-002`), unbegrenzte Poolgrößen (`maxSize <= 0`) oder fehlende Timeouts (`R2DBC-SEC-003`), und das Verschlucken von Ausnahmen in `TransactionalOperator.execute()`, was Rollbacks verhindert (`R2DBC-SEC-004`).
- **Zipkin & Jaeger B3 Multi-Header Trace-Kontext-Injektion und Log-Schmuggel (`B3TraceVerifier`)**:
  Auditiert OpenZipkin Brave, Jaeger B3 und Micrometer Tracing. Erkennt CRLF-Injektionen in B3-Header (`X-B3-TraceId`, `X-B3-SpanId`, `b3`), die HTTP-Response-Splitting ermöglichen (`B3-SEC-001`), die unvalidierte Übernahme von Trace-IDs in den MDC-Logging-Kontext (`^[0-9a-fA-F]{16,32}$`) (`B3-SEC-002`), unverschlüsselte Klartext-Übertragung von Spans (`http://`, UDP) an externe Kollektoren (`B3-SEC-003`), sowie die blinde Übernahme externer B3-Header an Edge-Gateways (`B3-SEC-004`).
- **Java HTTP/2 & HTTP/3 Rapid Reset & Stream-Multiplexing DoS-Prüfer (`Http2SecurityAuditor`)**:
  Führt statische AST- und Server-Konfigurationsaudits für Netty, Jetty, Undertow, Tomcat und Spring Boot HTTP/2-Engines durch. Erkennt fehlende `RST_STREAM`-Ratenlimits oder Burst-Schwellenwerte, die Server Rapid-Reset-Abbruchfluten aussetzen (CVE-2023-44487) (`H2-SEC-001`), unbegrenzte gleichzeitige Stream-Limits (`maxConcurrentStreams` > 1000 oder `-1`) mit Speichererschöpfungsrisiko (`H2-SEC-002`), übergroße oder unbegrenzte HPACK-Header-Tabellengrößen (> 65536 Bytes) als Ziel für Dekompressionsbomben (`H2-SEC-003`) und unbegrenzte `CONTINUATION`-Frame-Sequenzen ohne `END_HEADERS`-Flag (CVE-2024-27983) (`H2-SEC-004`).
- **Jakarta JSON Processing (JSON-P) & JSON-B Unendliche Rekursion & Parser-Bomben-Prüfer (`JsonParserAuditor`)**:
  Führt statische AST- und Konfigurationsaudits für Jakarta JSON Processing (`jakarta.json.stream.JsonParser`), Jackson (`ObjectMapper`) und Gson-Parser-Routinen durch. Erkennt rekursive JSON-Baum-Traversierungen ohne Tiefenlimit mit Gefahr eines JVM `StackOverflowError` (`JSON-SEC-001`), fehlende `StreamReadConstraints` (`maxStringLength`, `maxNumberLength`, `maxNestingDepth`) für Parser-Speicher-DoS (`JSON-SEC-002`), unsicheres polymorphes Default Typing (`enableDefaultTyping` oder permissiver `PolymorphicTypeValidator`) mit Gadget-RCE-Risiko (`JSON-SEC-003`) sowie unbeschränkte `BigDecimal`/`BigInteger`-Skalierungen mit CPU-Erschöpfung (CVE-2022-21449) (`JSON-SEC-004`).
- **AWS SDK v2 & Azure Identity Cloud-Anmeldeinformationen IMDSv1 SSRF & STS Session-Hijack Prüfer (`CloudCredentialAuditor`)**:
  Prüft Java Cloud SDK-Integrationen (AWS SDK for Java v2, Azure Identity SDK, GCP Auth Library). Erkennt Abfragen an den EC2-Metadaten-Endpunkt `169.254.169.254` ohne IMDSv2-Session-Tokens oder mit explizitem IMDSv1-Fallback (`AWS_EC2_METADATA_V1_DISABLED=false`) mit SSRF-Exposition (`CLOUD-SEC-001`), AWS STS `AssumeRoleRequest`-Aufrufe ohne kryptografische `externalId()` mit Confused-Deputy-Risiko (`CLOUD-SEC-002`), statische oder `ThreadLocal`-Speicherung temporärer Anmeldeinformationen ohne automatische Erneuerung (`CLOUD-SEC-003`) sowie permissive Standard-Credential-Provider-Ketten in Produktiv-Containern (`CLOUD-SEC-004`).
- **Bouncy Castle OpenPGP & Signierter Detached Armor Kryptografieprüfer (`OpenPgpVerifier`)**:
  Führt statische AST- und Keyring-Sicherheitsaudits für Java Bouncy Castle PGP (`org.bouncycastle.openpgp`) durch. Erkennt ungeprüfte Ablaufdaten von Signatur-Unterschlüsseln oder fehlende Widerrufsprüfungen vor Vertrauen in Detached Signatures (`PGP-SEC-001`), veraltete MD5-, SHA-1- oder RIPEMD160-Digest-Algorithmen in Signaturgeneratoren (`PGP-SEC-002`), unauthentifiziertes Laden öffentlicher Keyring-Sammlungen ohne Master-Key-Fingerprint-Allowlist (`PGP-SEC-003`) sowie ungeprüfte `ArmoredInputStream`-Instanzen ohne Klartext-Header- oder CRC-24-Prüfsummenkontrolle (`PGP-SEC-004`).
- **Java Native Interface (JNI) Grenzbereinigungs- & Rohzeiger-Sicherheitsprüfer (`JniBoundaryAuditor`)**:
  Sprachübergreifende Grenzanalyse für Java `native`-Methodenbindungen und begleitende C/C++-Bridge-Implementierungen. Erkennt nicht validierte Array-Offset- und Längenargumente ohne Bereichsprüfung (`JNI-SEC-001`), fehlende `ReleaseByteArrayElements` / `ReleaseStringUTFChars`-Freigabeaufrufe mit nativen Speicherlecks und JVM-Heap-Pinning (`JNI-SEC-002`), ungeprüfte JNI-Ausnahmezustände (`ExceptionCheck()`) vor nativer Rückkehr (`JNI-SEC-003`) sowie gefährliches Laden nativer Bibliotheken ohne absoluten Pfad oder SHA-256-Prüfung (`JNI-SEC-004`).
- **Java Security Manager Deprecation & Moderne SM-Freie Architektur-Verifizierung (`SecurityManagerAuditor`)**:
  Migrationsanalysator und OpenRewrite-Rezept-Synthesizer zur Prüfung auf veraltete Aufrufe von `System.setSecurityManager()` und `AccessController.doPrivileged()` (JEP 411 / JEP 486) (`SM-MIG-001`), permissive Berechtigungs-Overrides in eigenen `SecurityManager`-Unterklassen (`SM-SEC-002`), strukturelle Schwächen von In-Process-SecurityManagern ohne OS-Container-Sandboxing (`SM-SEC-003`) sowie automatisierte Generierung von OpenRewrite-Modernisierungsrezepten (`SM-SEC-004`).
- **Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Leak Verifier (`JfrEventAuditor`)**:
  Führt statische AST- und `.jfc`-XML-Profil-Sicherheitsaudits durch, die OpenJDK Java Flight Recorder (`jdk.jfr.Event`) Custom Event Publisher und Aufzeichnungseinstellungen prüfen. Erkennt sensible Anmeldedaten, Passwörter, kryptografische Schlüssel, Tokens, PINs oder Sozialversicherungsnummern, die in kontinuierliche Flight Recorder Buffer geschrieben werden (`JFR-SEC-001`), unbegrenzte Event-Buffer-Allokationen ohne `@Threshold` oder `@StackTrace(false)` unter hohem Durchsatz (`JFR-SEC-002`), nicht authentifizierte JMX Flight Recording Remote-Trigger, die `FlightRecorderMXBean` exponieren (`JFR-SEC-003`), und unsichere JFC-Festplattenprofile mit uneingeschränkten Dateipfaden in `/tmp` (`JFR-SEC-004`).
- **Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding Auditor (`DpopMtlsAuditor`)**:
  Prüft Spring Security OAuth 2.0 / Nimbus SDK Implementierungen, die Proof-of-Possession (DPoP - RFC 9449) und Certificate-Bound Access Tokens (RFC 8705) erzwingen. Erkennt Ressourcen-Server, die ungebundene Bearer-Tokens an DPoP/MTLS-Endpunkten ohne Validierung des `cnf`-Thumbprint-Claims akzeptieren (`OAUTH-SEC-001`), DPoP-Proof-Replay-Schwachstellen durch fehlenden JTI-Replay-Cache oder übermäßige Clock-Skew-Toleranz (`OAUTH-SEC-002`), Autorisierungscode-Injection & unsichere PKCE-Konfigurationen (`OAUTH-SEC-003`), und unsichere Client-Credentials-Flows mit Klartext-Geheimnissen über Nicht-mTLS-Endpunkte (`OAUTH-SEC-004`).
- **Statische Geheimnis-Nullung & JVM Native Heap Scavenging Sicherheitsprüfer (`SecretZeroizationVerifier`)**:
  Auditiert den Speicherlebenszyklus sensibler Anmeldedaten in Java- und Kotlin-Codebasen. Flaggt unveränderliche `String`-Deklarationen für Passwörter, symmetrische Schlüssel und Master-Tokens, die ein zeitnahes Löschen aus dem Heap verhindern (`ZERO-SEC-001`), fehlende `Arrays.fill(..., 0)`-Nullungsaufrufe in `finally`-Blöcken oder `close()`-Methoden für sensible veränderliche Arrays (`ZERO-SEC-002`), statische oder Singleton-Persistenz von geheimen Byte/Char-Arrays (`ZERO-SEC-003`), und unsichere String-Konvertierung oder Protokollierung geheimer Arrays über `new String()`, `Arrays.toString()` oder Logger-Aufrufe (`ZERO-SEC-004`).
- **Verteiltes Tracing W3C TraceContext & Baggage Taint-Korrelator (`DistributedTraceAuditor`)**:
  Führt statische AST- und Konfigurationsaudits für OpenTelemetry Java SDK, Micrometer Tracing und Spring Cloud Sleuth durch. Erkennt unvalidierte Benutzereingaben, die direkt in OpenTelemetry Baggage oder W3C TraceContext-Header (`traceparent`/`tracestate`) ohne Bereinigung von CRLF (`\r\n`), Kommas oder Semikolons injiziert werden (`TRACE-SEC-001`), unbegrenzte Payloads oder dynamische Schlüssel in Span-Attributen ohne Längenbegrenzung (`TRACE-SEC-002`), sensible Tokens (`Bearer`), API-Schlüssel und Passwörter in Trace-Spans (`TRACE-SEC-003`) sowie unvalidiertes Upstream-Traceparent-Spoofing an nicht vertrauenswürdigen Ingress-Endpunkten (`TRACE-SEC-004`).
- **Enterprise Kerberos / SPNEGO Ticket-Replay & GSS-API Credential Auditor (`KerberosGssAuditor`)**:
  Prüft Java GSS-API (`GSSContext`), JAAS `Krb5LoginModule` und Spring Security Kerberos-Konfigurationen. Erkennt deaktivierte Kerberos Replay-Caches (`rcache=none` oder `sun.security.krb5.rcache=none`) in `krb5.conf` oder `GSSContext.acceptSecContext()` ohne Replay-Prüfung (`KERB-SEC-001`), fehlende gegenseitige Authentifizierung in SPNEGO-Sicherheitskontexten (`KERB-SEC-002`), uneingeschränkte Credential-Delegation (`requestCredDeleg(true)`) ohne S4U2Proxy-Grenzen (`KERB-SEC-003`) sowie schwache Verschlüsselungsarten (`des-cbc-md5`, `rc4-hmac`) oder überlange Ticket-Lebensdauern (> 24h) (`KERB-SEC-004`).
- **Java Cryptography Architecture (JCA) Custom Security Provider Integritätsprüfer (`JcaProviderVerifier`)**:
  Auditiert benutzerdefinierte `java.security.Provider`-Registrierungen, SPI-Engine-Implementierungen (`CipherSpi`, `SignatureSpi`, `MacSpi`) und `java.security`-Eigenschaften. Erkennt dynamische Registrierung ungeprüfter Custom Security Provider auf Prioritätsposition 1 (`Security.insertProviderAt(provider, 1)`) (`JCA-SEC-001`), fehlende JAR-Codesignatur- und `CodeSource`-Zertifikatsprüfung zur Laufzeit (`JCA-SEC-002`), Timing-Seitenkanal-Bytevergleiche (`Arrays.equals()`) statt `MessageDigest.isEqual()` (`JCA-SEC-003`) sowie unsichere IV/Nonce-Erzeugung mit `java.util.Random` oder Null-Konstanten (`JCA-SEC-004`).
- **Zero-Trust SPIFFE/SPIRE Workload-Identitäts- & mTLS SAN Prüfer (`SpiffeWorkloadVerifier`)**:
  Führt statische AST- und SPIRE-Agent/Server-Konfigurationsaudits für benutzerdefinierte X.509 `TrustManager`, `SSLParameters` und SPIFFE-ID-Prüfungen durch. Erkennt Wildcard-SAN-Akzeptanz oder fehlende SPIFFE-ID-Validierung in mTLS-Handshakes (`SPIFFE-SEC-001`), statisches SVID-Caching ohne dynamische Rotation über SPIRE Workload API Unix-Domain-Sockets (`SPIFFE-SEC-002`), JWT-SVID-Zielgruppen-Bypass (`SPIFFE-SEC-003`) und Klartext-Transport-Fallback bei Kanalfehlern (`SPIFFE-SEC-004`).
- **Echtzeit-Speicherprofiler & Off-Heap Netty ByteBuf Leckdetektor (`NettyLeakDetector`)**:
  Auditiert Netty Channel-Pipeline-Handler, Reference-Counting-Lebenszyklen und JVM-Konfigurationen. Erkennt nicht freigegebene eingehende `ByteBuf`-Puffer in `ChannelInboundHandler` ohne `ReferenceCountUtil.release()` oder `fireChannelRead()` (`NETTY-SEC-001`), in Produktion deaktivierte Leckerkennung über `-Dio.netty.leakDetection.level=DISABLED|SIMPLE` (`NETTY-SEC-002`), ungepoolte oder unbegrenzte Direct-Buffer-Allokationen in Schleifen (`NETTY-SEC-003`) und Double-Free- oder Use-After-Free-Referenzzählungsfehler (`NETTY-SEC-004`).
- **GraalVM Substrate VM Polyglot Kontext-Isolationsprüfer (`PolyglotIsolationAuditor`)**:
  Auditiert GraalVM Polyglot `Context.Builder`-Instanzen und Skript-Evaluierungen über mehrere Gast-Laufzeiten (JavaScript/TypeScript, Python, Ruby, WebAssembly). Erkennt uneingeschränkte Host-Reflexion via `HostAccess.ALL` (`POLY-SEC-001`), übermäßige Gast-Berechtigungen (`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`) (`POLY-SEC-002`), fehlende Timeouts, Statement-Limits oder Speicherschwellenwerte (`POLY-SEC-003`) und Injektion hochprivilegierter Host-Java-Objekte in Gast-Bindings (`POLY-SEC-004`).
- **Java 25 Ahead-of-Time (AOT) Cache- & Klassen-Vorinitialisierungsprüfer (`AotCacheVerifier`)**:
  Führt statische AST- und Leyden-JVM-Konfigurationsaudits für statische Initialisierungsblöcke (`<clinit>`), statische Felder und AOT-Archivparameter durch. Erkennt dauerhaft in native Heap-Archive serialisierte veränderliche Secrets oder API-Anmeldeinformationen (`AOT-SEC-001`), vorab berechnete nicht-deterministische Seeds / PRNGs (`AOT-SEC-002`), Erfassung dynamischen Host-Laufzeitzustands (`AOT-SEC-003`) sowie unsichere Cache-Flags (`-Xverify:none`, `-XX:-VerifyAOTCache`) oder weltweit beschreibbare Speicherpfade (`AOT-SEC-004`).
- **Jakarta REST & MicroProfile Reaktiver Sicherheitsstream-Prüfer (`ReactiveStreamVerifier`)**:
  Auditiert reaktive Streaming-Pipelines für Project Reactor (`Flux`/`Mono`), SmallRye Mutiny (`Multi`/`Uni`), RxJava 3 und Jakarta REST SSE. Flaggt unbegrenzte reaktive Streams & SSE-Backpressure-DoS (`REAC-SEC-001`), threadübergreifende Kontext-Ausbreitungslecks (`REAC-SEC-002`), stille Fehlerunterdrückung & Sicherheitsfilter-Bypass (`REAC-SEC-003`) sowie ungedrosselte Stream-Ingestion ohne Backpressure-Schutz (`REAC-SEC-004`).
- **Hardware-Sicherheitsmodul (HSM) & SunPKCS11 Schlüssel-Auditor (`HsmKeyAuditor`)**:
  Auditiert Java PKCS#11- und SunPKCS11-Konfigurationsdateien sowie ASTs für Cloud-HSMs (AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM) und OASIS PKCS#11. Erkennt Klartext-PIN / Slot-Passwort-Exposition (`HSM-SEC-001`), nicht geschlossene Token-Sitzungen und unsynchronisierte Handle-Wiederverwendung (`HSM-SEC-002`), unsichere Schlüsselerzeugungsattribute (`CKA_EXTRACTABLE=true`, deaktivierter FIPS-Modus) (`HSM-SEC-003`) und stilles Fallback auf Software-KeyStores bei Token-Fehlern (`HSM-SEC-004`).
- **KI/ML-Modelldeserialisierungs- & Deep-Learning-Inferenz-Auditor (`AimlModelAuditor`)**:
  Führt statische und Manifest-Sicherheitsaudits für Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java und PMML-Modell-Laderoutinen durch. Flaggt ungeprüftes Laden von Modellgewichten (`AIML-SEC-001`), unsichere DLL/SO-Ausführung benutzerdefinierter Operatoren (`AIML-SEC-002`), Remote-Modell-Repository-SSRF (`AIML-SEC-003`) und unbegrenzte Tensor-Pufferallokationen (`AIML-SEC-004`).
- **Post-Quanten-Kryptografie (PQC) & NIST FIPS 203/204 Migrationsvalidator (`PqcValidator`)**:
  Auditiert kryptografische ASTs zur Erkennung klassischer asymmetrischer Public-Key-Kryptografie (RSA, ECDSA, ECDH, DSA), die anfällig für Shors Algorithmus ist (`PQC-SEC-001`). Validiert die Migrationsbereitschaft zu finalisierten NIST Post-Quantum-Standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA), identifiziert vorläufige Entwurfsparameter (`PQC-SEC-002`), erzwingt hybrides Dual-KEM (`X25519MLKEM768`) in TLS-Handshakes (`PQC-SEC-003`) und erkennt Quanten-Downgrade-Risiken (`PQC-SEC-004`).
- **Lieferketten-SBOM-VEX-Graph & kontinuierlicher Abhängigkeits-Firewall (`DependencyFirewall`)**:
  Korreliert Maven `pom.xml`- und Gradle-Build-Manifeste mit statischen Call-Paths der Anwendung, um zu bestimmen, ob kritische CVE-Methoden über Einstiegspunkte erreichbar sind (`FW-SEC-001`). Erkennt Typosquatting-Namespaces (`FW-SEC-002`), unfixierte Snapshot-Abhängigkeiten (`FW-SEC-003`) und Klartext-HTTP-Spiegel (`FW-SEC-004`). Reichert VEX-Attestierungen automatisch mit `code_not_reachable`-Begründungen an.
- **Java 21 Project Loom Virtuelle Threads & Structured Concurrency Analysator (`VirtualThreadAnalyzer`)**:
  Hochpräziser statischer Analysator für Java 21+ Project Loom Anwendungen zur Erkennung von Carrier-Thread-Pinning in `synchronized`-Scopes (`LOOM-SEC-001`), unbegrenzter `ThreadLocal`-Speicher- und Sicherheitskontext-Leckage unter massiven Virtual-Thread-Allokationen (`LOOM-SEC-002`), kooperativen Abbruch- und Timeout-Mängeln in `StructuredTaskScope` (`LOOM-SEC-003`) sowie Datenwettläufen auf gemeinsam genutzten veränderlichen Kollektionen (`LOOM-SEC-004`).
- **OpenRewrite Autonomer Sicherheitsrezept-Runner & Semantisches Refactoring (`RecipeRunner`)**:
  Deklarative AST-Refactoring-Engine für dateiübergreifende Modernisierungen bei Jakarta EE Namespace-Übergängen (`javax.*` nach `jakarta.*`), Spring Security 6 Deprecations (Lambda-DSL und `requestMatchers`), kryptografischen Primitiv-Modernisierungen (MD5/DES nach SHA-256/AES-GCM), parametrisiertem Logging und OWASP XXE-Maßnahmen. Synthetisiert `.patch` Unified Diffs mit Dry-Run-Verifizierung und sicherem In-Place-Refactoring.
- **Multi-Architektur GraalVM Native Image & JNI Speichersicherheitsprüfer (`NativeMemoryAuditor`)**:
  Low-Level-Grenzprüfer für GraalVM Native-Image-Deskriptoren (`reflect-config.json`, `jni-config.json`) auf exponierte interne JVM-Typen (`GRAAL-SEC-001`), Java 22+ Panama Foreign Function & Memory (FFM) APIs auf unbegrenzte Speichersegment-Reinterpretation (`FFM-SEC-001`) und Off-Heap Use-After-Free (`FFM-SEC-002`) sowie klassische JNI-Brücken auf ungeprüfte Pufferüberläufe (`JNI-SEC-001`).
- **Kryptografische VEX-Attestierungs-Engine (`VexAttestation`)**:
  Erzeugt maschinenlesbare Vulnerability Exploitability eXchange (VEX) Dokumente in CycloneDX v1.5 BOM und SPDX v3.0 JSON-LD mit standardisierten Analysestatus und Begründungen. Kapselt Attestierungen in in-toto v1.0 Statements und signiert/verifiziert Dead Simple Signing Envelopes (DSSE v1) mittels Node.js native `crypto` mit Ed25519- und ECDSA (P-256)-Schlüsseln.
- **WebAssembly (WASM) Sandbox-Laufzeitrichtlinien-Prüfung (`WasmPolicyAuditor`)**:
  Führt Low-Level-Bytecode-Inspektionen von `.wasm`-Binärdateien durch (LEB128-Ganzzahlen, Sektionsdefinitionen, Host-Importe). Erkennt unbegrenzten linearen Speicher (`WASM-SEC-001`), unsichere WASI-Host-Capabilities (`WASM-SEC-002`), Reflexions-/JNI-Lecks (`WASM-SEC-003`) und ungeprüftes Laden von Binärdateien (`WASM-SEC-004`). Synthetisiert automatisch Least-Privilege WASI Capability Sandboxing-Richtlinien.
- **Autonomer CI/CD PR-Review-Bot (`PrReviewer` & `PrDiffParser`)**:
  Parst Unified Git Diffs, gleicht SAST/SCA-Befunde mit geänderten Zeilen ab und trennt neu eingeführte Schwachstellen sauber von bestehenden Baseline-Befunden. Synthetisiert standardkonforme GitHub Pull Request Review API Payloads mit automatischen Behebungsvorschlägen (`\`\`\`suggestion`) über `PatchGenerator`.
- **Verteilter CI-Cloud-Cache (`DistributedCache`)**:
  Eliminiert redundantes AST-Parsing und Taint-Tracking in Enterprise-CI-Runnern. Unterstützt lokales atomares Caching, HTTP-REST-Endpunkte mit Bearer-Auth sowie AWS S3 / Google Cloud Storage Buckets mit nativer SigV4-Signierung ohne externe AWS-SDKs.
- **SAST-Exploit-Verifizierung & Auto-PoC-Synthesizer (`PoCSynthesizer` & `ConstraintSolver`)**:
  Löst symbolische AST-Verzweigungsbedingungen entlang von Taint-Spuren auf, um konkrete Exploit-Verifizierungs-Assets zu synthetisieren. Erstellt ausführbare `curl`-Befehle, Python-Prüfskripte und JUnit 5 Testharnische zur Bestätigung gefährlicher Senken inklusive CVSS v3.1 Exploit-Reifegradberechnung.
- **eBPF Kernel-Observability & dynamische Sicherheitsrichtlinien-Engine (`EbpfPolicyGenerator`)**:
  Korreliert statische SAST-Befunde direkt mit Linux-Kernel-Tracepoints (`execve`, `openat`, `connect`, `mprotect`). Erzeugt `bpftrace`-Skripte, Cilium Tetragon Kubernetes `TracingPolicy`-Manifeste und libbpf C-Programme zur Durchsetzung von Syscall-Grenzen in laufenden JVM-Instanzen.
- **Moderner Kotlin 1.9/2.0+ Pratt AST-Parser (`KotlinParser`)**:
  Natives AST-Parsing für Kotlin-Dateien (`.kt`, `.kts`). Erkennt Klassen, Data Classes, Sealed Hierarchies, Interfaces, Companion Objects, Extension Functions, Lambdas, Safe Calls (`?.`), Elvis-Operatoren (`?:`), When-Ausdrücke und String-Templates (`"${untrusted}"`) zur direkten Analyse durch `TaintEngine`.
- **Android-Manifest- & Mobile-Code-Sicherheits-Subsystem (`ManifestAuditor` & `AndroidSecurityRules`)**:
  Statische Analyse von `AndroidManifest.xml` zur Identifizierung ungeschützter exportierter Komponenten (`ANDROID-SEC-001`), unsicherer Deeplinks ohne App Links `autoVerify` (`ANDROID-SEC-002`), riskanter Debug-/Backup-/Cleartext-Flags (`ANDROID-SEC-003`) und permissiver ContentProvider (`ANDROID-SEC-004`). Im Code werden WebView-Risiken (`ANDROID-SEC-005`), weltweit lesbarer Speicher (`ANDROID-SEC-006`) und veränderliche PendingIntents (`ANDROID-SEC-007`) erkannt.
- **Verteiltes Microservices-Taint-Tracing über Systemgrenzen (`DistributedCallGraph`)**:
  Bildet Multi-Service-Topologien über Spring Cloud OpenFeign (`@FeignClient`), REST-Endpunkte (`@RestController`), gRPC Protobuf Stubs und Event-Bus-Consumer/Producer (`@KafkaListener`, `@RabbitListener`, `kafkaTemplate.send()`) ab und verfolgt nicht vertrauenswürdige Datenflüsse über RPC- und Message-Bus-Grenzen (`DIST-SEC-001`).
- **Dynamischer DAST-Fuzzing-Seed- & Jazzer-Harnisch-Generator (`FuzzSeedGenerator`)**:
  Schlägt die Brücke von statischen SAST-Befunden zu abdeckungsgeführten Fuzzern. Generiert ausführbare Jazzer Java-Testharnische (`fuzzerTestOneInput(FuzzedDataProvider data)`), AFL++ / LibFuzzer Token-Wörterbücher (`.dict`) und maßgeschneiderte Seed-Payload-Dateien.
- **Verteilter Multi-Thread-Worker-Pool (`WorkerPool`)**:
  Nutzt `node:worker_threads` zur parallelen AST-Konstruktion und Regelauswertung über alle CPU-Kerne. Bietet adaptives Batching, Backpressure-Drosselung, automatische Thread-Wiederherstellung, Zero-Zombie-Terminierung (`pool.terminate()`) und deterministischen Single-Thread-Fallback.
- **Enterprise Monorepo modulübergreifender Taint-Graph (`MonorepoGraph`)**:
  Löst automatisch Multi-Modul-Topologien über Maven `<modules>` und Gradle `include` auf und verfolgt nicht vertrauenswürdige Datenflüsse von Web-Controllern über Modulgrenzen bis in Datensenken (`SOURCE` -> `CROSS_MODULE_CALL` -> `SINK`).
- **Echtzeit-Live-Advisory-Stream & kryptografische Offline-Snapshots (`AdvisoryStream`)**:
  Bindet Open Source Vulnerabilities (OSV) v1 und GitHub Security Advisory (GHSA) Feeds ein. Erzwingt SHA-256 Integritätsprüfungen für Offline-Snapshot-Archive in Air-Gapped-Umgebungen und reichert SCA-Befunde mit aktuellen CVEs und CVSS v3.1 Vektoren an.
- **SARIF-Baseline-Unterdrückung & driftresistentes Triage (`SuppressionStore`)**:
  Verwaltet `.sarif-suppressions.json`-Baselines mit zweischichtiger Identitätsprüfung (`ruleId`, relativer Dateipfad und SHA-256 `lineHash`) zur Vermeidung ungültiger Ausnahmen bei Refactorings und exportiert konforme OASIS SARIF v2.1.0 `suppressions`.

</details>

---

## Hauptfunktionen

1. **Keine externen Laufzeitabhängigkeiten**: Standard Node.js Native ESM (`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`).
2. **Project Loom Virtuelle Threads & Datenwettlauf-Analyse**: Erkennt Träger-Thread-Blockaden (`LOOM-SEC-001`) und ThreadLocal-Lecks (`LOOM-SEC-002`).
3. **OpenRewrite Deklarative Sicherheitsrezepte**: Automatische Migration von Jakarta EE, Spring Security 6 und Krypto-Primitiven.
4. **GraalVM Native Image & Panama FFM Speichersicherheit**: Erkennt Reflexionslecks und Off-Heap Use-After-Free (`FFM-SEC-002`).
5. **Kryptografische VEX-Attestierung**: CycloneDX v1.5 und SPDX v3.0 mit in-toto DSSE Ed25519/ECDSA Signaturen.
6. **WebAssembly Sandbox-Laufzeitprüfung**: WASM-Bytecode-Inspektion und Generierung von Least-Privilege WASI-Richtlinien.
7. **Autonomer CI/CD PR-Review-Bot**: Trennt neu eingeführte von bestehenden Befunden mit Inline-Vorschlägen.
8. **Verteilter CI-Cloud-Cache**: Synchronisiert Build-Caches über lokales Dateisystem, HTTP REST oder AWS S3 mit SigV4.
9. **Automatisierte Exploit-Verifizierung**: Erzeugt ausführbare curl-Befehle, Python-Skripte und JUnit 5 Tests.
10. **Linux eBPF Kernel-Observability**: Übersetzt SAST-Befunde in bpftrace-Sonden und Cilium Tetragon CRDs.
11. **Duale Pratt-Parser für Java und Kotlin**: Vollständige Unterstützung von Java 8-21+ und Kotlin 1.9/2.0+.
12. **Android-Sicherheits- und Manifest-Subsystem**: Umfassende statische Prüfung von AndroidManifest.xml und IPC.
13. **Verteiltes Taint-Tracking für Microservices**: Bildet OpenFeign, gRPC und Kafka-Topologien ab.
14. **DAST-Fuzzing-Corpus-Generierung**: Generiert Jazzer-Java-Harnische und AFL++ Dictionaries.
15. **Multi-Thread-Worker-Pool**: Parallele Ausführung über CPU-Kerne mit Zero-Zombie-Garantie.
16. **Monorepo-Modulübergreifender Taint-Graph**: Verfolgt Datenflüsse über Modulgrenzen hinweg.
17. **Live-Sicherheitshinweis-Stream**: Bindet OSV v1 und GHSA mit SHA-256 Integritätsprüfung ein.
18. **SARIF-Baseline-Unterdrückungsspeicher**: Drift-resistente Ausnahmenverwaltung mit SHA-256 Hashes.
19. **Interprozedurale Datenflussanalyse**: Verfolgt Taint-Flüsse über Methodenaufrufe und StringBuilder.
20. **12 integrierte OWASP 2026 Regeln**: Umfassende Kernregeln mit CVSS v3.1 Bewertung.
21. **Multi-Manifest SCA-Engine**: Analyse von Maven `pom.xml` und Gradle-Build-Dateien.
22. **Persistenter SHA-256 Cache**: Beschleunigt wiederholte Scans durch Datei-Hashing.
23. **Automatisierter Behebungspatch-Generator**: Erstellt Unified Diff Patches oder wendet Fixes in-place an.
24. **Language Server Protocol (LSP v3.17) Daemon**: Stellt Diagnosen und Quick-Fixes für IDEs bereit.
25. **Strikte Falsch-Positiv-Eliminierung**: 100 % Erkennungsrate und 0 % Fehlalarme auf Referenzmustern.
26. **KI/ML-Modelldeserialisierung & Tensorenspeicher-Audit**: Auditiert ONNX Runtime, DJL und TensorFlow Java (`AIML-SEC-001`..`004`).
27. **Post-Quanten-Kryptografie & NIST FIPS Migration**: Erkennt klassische Krypto (`PQC-SEC-001`) und generiert FIPS 203/204 Pläne.
28. **Lieferketten-Abhängigkeits-Firewall & VEX-Erreichbarkeit**: Überprüft Erreichbarkeit bekannter CVEs im Call-Graph (`FW-SEC-001`..`004`).
29. **Java 25 AOT-Cache- und Klassen-Vorinitialisierungsprüfung**: Prüft Leyden CDS Archive auf feste Secrets (`AOT-SEC-001`..`004`).
30. **Jakarta REST & MicroProfile Reaktive Sicherheitsstreams**: Erkennt unbegrenzte SSE-Streams und Kontextlecks (`REAC-SEC-001`..`004`).
31. **Hardware-Sicherheitsmodul (HSM) & SunPKCS11 Schlüssel-Lebenszyklus**: Erkennt Klartext-PINs und unsichere Sessions (`HSM-SEC-001`..`004`).
32. **Zero-Trust SPIFFE/SPIRE Workload-Identität & mTLS SAN**: Erkennt fehlende SPIFFE ID Prüfungen (`SPIFFE-SEC-001`), statisches SVID-Caching (`SPIFFE-SEC-002`), JWT-SVID Audience-Bypass (`SPIFFE-SEC-003`) und Klartext-Fallbacks (`SPIFFE-SEC-004`).
33. **Netty ByteBuf Off-Heap Leckdetektor & Speicherprofiler**: Erkennt nicht freigegebene ByteBufs (`NETTY-SEC-001`), unsichere Leak-Detection-Level (`NETTY-SEC-002`), unbegrenzte Allokationen in Schleifen (`NETTY-SEC-003`) und Use-After-Free (`NETTY-SEC-004`).
34. **GraalVM Substrate VM Polyglot Kontext-Isolationsprüfer**: Prüft HostAccess.ALL (`POLY-SEC-001`), übermäßige Gast-Rechte (`POLY-SEC-002`), fehlende Ressourcenlimits (`POLY-SEC-003`) und Objektlecks in Gast-Bindings (`POLY-SEC-004`).
35. **Verteiltes Tracing W3C TraceContext & Baggage-Taint-Korrelator**: Erkennt ungesäuberte Baggage-Header-Injektion (`TRACE-SEC-001`), unbegrenzte Span-Attribut-Speicher-DoS (`TRACE-SEC-002`), sensible Anmeldedaten-Lecks (`TRACE-SEC-003`) und unvalidiertes Upstream-Traceparent-Spoofing (`TRACE-SEC-004`).
36. **Enterprise Kerberos / SPNEGO Ticket-Replay & GSS-API Sicherheitsprüfer**: Erkennt deaktivierten Replay-Cache (`KERB-SEC-001`), fehlende gegenseitige Authentifizierung (`KERB-SEC-002`), uneingeschränkte Credential-Delegation (`KERB-SEC-003`) und schwache Krypto/übermäßige Ticket-Lebenszeit in krb5.conf (`KERB-SEC-004`).
37. **Java Cryptography Architecture (JCA) Custom-Provider-Integritätsprüfer**: Erkennt Hijacking der Provider-Priorität 1 (`JCA-SEC-001`), fehlende JAR-Codesignatur/Zertifikatsprüfung (`JCA-SEC-002`), Timing-Seitenkanäle in SPI-Engines (`JCA-SEC-003`) und unsichere IV/Nonce-Generierung (`JCA-SEC-004`).
38. **Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Leak Verifier**: Prüft OpenJDK JFR Custom Event Publisher und `.jfc`-Profile auf sensible Anmeldedaten und PII-Leaks (`JFR-SEC-001`), unbegrenzte Event-Buffer-Allokationen unter hoher Last (`JFR-SEC-002`), nicht authentifizierte JMX-Trigger (`JFR-SEC-003`) und unsichere JFC-Dateipfade (`JFR-SEC-004`).
39. **Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding Auditor**: Auditiert Spring Security OAuth2 und Nimbus SDK auf fehlende Token-Bindungsvalidierung an DPoP/MTLS-Endpunkten (`OAUTH-SEC-001`), DPoP-Proof-Replay-Schwachstellen (`OAUTH-SEC-002`), Autorisierungscode-Injection & unsichere PKCE-Konfiguration (`OAUTH-SEC-003`) und unsichere Client-Credentials-Übertragung (`OAUTH-SEC-004`).
40. **Statische Geheimnis-Nullung & JVM Native Heap Scavenging Sicherheitsprüfer**: Erkennt unveränderliche `String`-Nutzung für Passwörter und Schlüssel (`ZERO-SEC-001`), fehlende `Arrays.fill(..., 0)`-Nullung in `finally`-Blöcken (`ZERO-SEC-002`), persistente statische Secret-Arrays (`ZERO-SEC-003`) und unsichere String-Konvertierung oder Logging-Leaks (`ZERO-SEC-004`).
41. **Bouncy Castle OpenPGP & Detached Armor Kryptografischer Prüfer**: Erkennt abgelaufene oder widerrufene Unterschlüssel (`PGP-SEC-001`), schwache MD5/SHA-1-Algorithmen (`PGP-SEC-002`), fehlende Schlüsselbund-Integritätsprüfung (`PGP-SEC-003`) und Schmuggel in ASCII-Armored-Streams (`PGP-SEC-004`).
42. **Java Native Interface (JNI) Grenzsicherheitsprüfer**: Prüft Zeigerarithmetik in nativen Methoden (`JNI-SEC-001`), Speicherlecks durch fehlende Pufferfreigabe (`JNI-SEC-002`), ungeprüfte JNI-Ausnahmezustände (`JNI-SEC-003`) und das Laden nicht vertrauenswürdiger nativer Bibliotheken (`JNI-SEC-004`).
43. **Java Security Manager Deprecation & SM-Free Architekturprüfer**: Erkennt veraltete `System.setSecurityManager()`-Aufrufe (`SM-MIG-001`), Privilegienerweiterungen in eigenen SecurityManagern (`SM-SEC-002`), strukturelle Mängel in-process (`SM-SEC-003`) und erzeugt OpenRewrite-Rezepte (`SM-SEC-004`).
44. **Java HTTP/2 & HTTP/3 Rapid Reset & Stream-Multiplexing DoS-Prüfer**: Erkennt Rapid-Reset-Angriffe (CVE-2023-44487) (`H2-SEC-001`), unbegrenzte gleichzeitige Streams (`H2-SEC-002`), HPACK-Dekompressionsbomben (`H2-SEC-003`) und CONTINUATION-Frame-Fluten (`H2-SEC-004`).
45. **Jakarta JSON Processing (JSON-P) & JSON-B Unendliche Rekursion Prüfer**: Erkennt StackOverflowError durch Rekursion (`JSON-SEC-001`), fehlende StreamReadConstraints (`JSON-SEC-002`), polymorphe Typisierungs-RCE (`JSON-SEC-003`) und BigDecimal CPU-Erschöpfung (`JSON-SEC-004`).
46. **AWS SDK v2 & Azure Identity Cloud-Anmeldedaten IMDSv1 SSRF Prüfer**: Erkennt EC2 IMDSv1 Fallback (`CLOUD-SEC-001`), fehlende externalId bei AssumeRole (`CLOUD-SEC-002`), persistente temporäre Tokens (`CLOUD-SEC-003`) und permissive Standard-Anmeldeketten (`CLOUD-SEC-004`).
47. **Apache Pulsar & RabbitMQ AMQP Nachrichten-Routing- und DLQ-Prüfer**: Erkennt dynamische Routing-Key-Injektion (`AMQP-SEC-001`), DLQ-Giftpillen-Endlosschleifen (`AMQP-SEC-002`), unverschlüsselte mandantenfähige Nachrichten (`AMQP-SEC-003`) und Klartext-Broker-Verbindungen (`AMQP-SEC-004`).
48. **Java Cryptography Extension (JCE) KeyStore PKCS#12 Manipulationsprüfer**: Erkennt veraltete PBE-Algorithmen (`KEYSTORE-SEC-001`), fehlende MAC-Prüfung bei PKCS#12 (`KEYSTORE-SEC-002`), fest kodierte Passwörter (`KEYSTORE-SEC-003`) und nicht zerstörte PasswordProtection-Instanzen (`KEYSTORE-SEC-004`).
49. **gRPC Java & Protobuf DoS- und Reflexionsprüfer**: Erkennt unbegrenzte Nachrichtengrößen (`GRPC-SEC-001`), in Produktion aktive Server-Reflexion (`GRPC-SEC-002`), fehlende RPC-Deadlines (`GRPC-SEC-003`) und ungeprüfte Header-Injektion (`GRPC-SEC-004`).
50. **Spring Boot Actuator & Micrometer Prometheus Metriken-Expositions- und Heap-Dump-Prüfer**: Auditiert Actuator-Endpunkte auf ungeschütztes `/actuator/heapdump` (`ACTUATOR-SEC-001`), unauthentifizierte Endpunkte auf öffentlichen Schnittstellen (`ACTUATOR-SEC-002`), Leckage sensibler Umgebungsvariablen über `/actuator/env` (`ACTUATOR-SEC-003`) und Prometheus-Kardinalitätsexplosionen durch unbegrenzte Benutzer-/IP-Tags (`ACTUATOR-SEC-004`).
51. **Redis / Lettuce & Redisson Reaktiver verteilter Sperr-Wettlauf- & Befehlsinjektionsprüfer**: Auditiert Jedis, Lettuce, Redisson und Spring Data Redis auf Befehlsinjektionen via String-Konkatenation in `eval()`/`execute()` (`REDIS-SEC-001`), Race Conditions durch ablaufende Distributed-Lock-Leases ohne Watchdog (`REDIS-SEC-002`), Klartext-Transport (`redis://` ohne SSL) (`REDIS-SEC-003`) und unbegrenzte reaktive Pipeline-Puffer / Wildcard-Key-Scans (`REDIS-SEC-004`).
52. **Apache Dubbo & Hessian2 RPC RCE- & Serialisierungsfilterprüfer**: Auditiert Apache Dubbo und Hessian2 auf fehlende `SerializableClassChecker`-Filter mit Deserialisierungs-RCE (`DUBBO-SEC-001`), exponierte unauthentifizierte QOS- oder Telnet-Management-Ports (`DUBBO-SEC-002`), `GenericService.$invoke` Reflexions-Gadget-Manipulation (`DUBBO-SEC-003`) und Klartext-ZooKeeper/Nacos-Registrierung (`DUBBO-SEC-004`).
53. **HashiCorp Vault & Transit Secret Engine Prüfer**: Auditiert Spring Cloud Vault und BetterCloud Vault Treiber auf fest kodierte Root-Tokens (`VAULT-SEC-001`), fehlende Lease-Renewal-Listener (`VAULT-SEC-002`), Klartext-Transit-Logging (`VAULT-SEC-003`) und deaktivierte SSL-Prüfung (`VAULT-SEC-004`).
54. **Apache Cassandra & ScyllaDB CQL-Injektionsprüfer**: Auditiert DataStax Java Driver und Spring Data Cassandra auf CQL-Injection in `SimpleStatement` (`CASS-SEC-001`), `ALLOW FILTERING` Cluster-Vollscans (`CASS-SEC-002`), fehlendes Node-TLS (`CASS-SEC-003`) und unpaginierte ResultSet-Speichererschöpfung (`CASS-SEC-004`).
55. **Apache Shiro & Spring Security Session-Hijacking-Prüfer**: Auditiert Apache Shiro und Spring Session auf fest kodierte AES RememberMe-Schlüssel (`SHIRO-SEC-001`), Session-Fixation (`SHIRO-SEC-002`), URL-Path-Traversal-Bypass (`SHIRO-SEC-003`) und fehlende Cookie-Sicherheitsflags (`SHIRO-SEC-004`).
56. **Netflix Eureka & Spring Cloud Consul Service-Discovery-Prüfer**: Auditiert Service-Registry-Endpunkte auf unauthentifizierte Registrierung (`EUREKA-SEC-001`), Klartext-HTTP-Heartbeats ohne mTLS (`EUREKA-SEC-002`), Routing-Vergiftung via Instance-Metadaten (`EUREKA-SEC-003`) und unvalidierte DNS-SRV-Lookups (`EUREKA-SEC-004`).
57. **Resilience4j & Hystrix Circuit-Breaker-Fallback-Prüfer**: Auditiert Circuit-Breaker-Konfigurationen auf stilles Verschlucken von Ausnahmen in Fallbacks mit Autorisierungsumgehung (`RESIL-SEC-001`), unbegrenzte Bulkhead-Thread-Pool-Warteschlangen (`RESIL-SEC-002`), dynamische Nutzereingaben in Metrik-Tags (`RESIL-SEC-003`) und fehlenden randomisierten Retry-Jitter (`RESIL-SEC-004`).
58. **Apache Velocity & FreeMarker Template-Sandboxing-Prüfer**: Auditiert Template-Engines auf Server-Side Template Injection (SSTI) durch dynamische Auswertung (`TEMPLATE-SEC-001`), unsichere `TemplateClassResolver`-Reflexionsausführung (`TEMPLATE-SEC-002`), Resource-Loader-Pfadüberquerung (`TEMPLATE-SEC-003`) und deaktiviertes Auto-Escaping (`TEMPLATE-SEC-004`).
59. **Apache Camel & Spring Integration Route-Injektions-Prüfer**: Auditiert Enterprise-Integration-Flows auf dynamische Recipient-List-Routeninjektion (`CAMEL-SEC-001`), Routing-Slip-Header-Manipulation (`CAMEL-SEC-002`), unsichere Unmarshaling-Deserialisierung (`CAMEL-SEC-003`) und Klartext-Broker-Endpunkte (`CAMEL-SEC-004`).
60. **Micronaut Security & Keycloak OIDC Token-Prüfer**: Auditiert Token-Resolver und Keycloak-Adapter auf Umgehung des Token-Ablaufs via Clock Skew (`OIDC-SEC-001`), Akzeptanz des JWS-`none`-Algorithmus (`OIDC-SEC-002`), unsichere Refresh-Token-Rotation (`OIDC-SEC-003`) und permissive Callback-CORS-Origins (`OIDC-SEC-004`).
61. **Apache Solr & Elasticsearch Lucene-Abfrage-Injektionsprüfer**: Auditiert Such-Clients auf rohe Lucene-Query-Injektion (`SOLR-SEC-001`), dynamische Painless-Script-Score-RCE (`SOLR-SEC-002`), unbegrenzte Deep-Pagination-Speicher-DoS (`SOLR-SEC-003`) und unverschlüsselten Suchcluster-Transport (`SOLR-SEC-004`).
62. **Temporal & Camunda BPMN Workflow-Statusmanipulations-Prüfer**: Auditiert Workflow-Definitionen und Clients auf dynamische Signal-/Query-Injektion (`WORKFLOW-SEC-001`), unauthentifizierten Cluster-Transport ohne mTLS (`WORKFLOW-SEC-002`), unbegrenzte History-Event-Kardinalitätsschleifen (`WORKFLOW-SEC-003`) und nicht vertrauenswürdige DataConverter-Deserialisierung (`WORKFLOW-SEC-004`).
63. **Apache Ignite & Hazelcast In-Memory Data Grid (IMDG) Prüfer**: Auditiert Compute Grids und verteilte Caches auf unsicheres Peer-Class-Loading-RCE (`IMDG-SEC-001`), fehlende In-Transit-TLS-Verschlüsselung (`IMDG-SEC-002`), fest kodierte Cluster-Zugangsdaten (`IMDG-SEC-003`) und unauthentifizierte Management-Konsolen (`IMDG-SEC-004`).
64. **Neo4j & Apache TinkerPop Gremlin Graph-Abfrage-Injektionsprüfer**: Auditiert Graphdatenbank-Clients auf rohe Cypher-/Gremlin-Injektion (`GRAPH-SEC-001`), unbegrenzte variable Pfadtiefen-Traversierung (`GRAPH-SEC-002`), fehlende Bolt-Protokoll-TLS-Verschlüsselung (`GRAPH-SEC-003`) und uneingeschränkte APOC-Prozeduren (`GRAPH-SEC-004`).
65. **Apache Flink & Spark Streaming State-Store-Deserialisierungsprüfer**: Auditiert Streaming-State-Backends auf unsichere generische/Kryo-Serialisierung (`STREAM-SEC-001`), unverschlüsselte State-Store-Checkpoints und Savepoints (`STREAM-SEC-002`), unvalidierte Schema-Migrationsinjektion (`STREAM-SEC-003`) und unbegrenzten Off-Heap-RocksDB-Speicherverbrauch (`STREAM-SEC-004`).
66. **MinIO & AWS S3 Java SDK Prüfer für vorab signierte URL-Exfiltration**: Auditiert S3-Objektspeicher-Clients auf überlange Laufzeiten vorab signierter URLs (`S3-SEC-001`), unsichere öffentliche Canned-ACLs (`S3-SEC-002`), fehlende serverseitige Verschlüsselung (`S3-SEC-003`) und Pfadüberquerung in Objektschlüsseln (`S3-SEC-004`).
67. **Apache Pulsar & RabbitMQ Dead-Letter-Queue (DLQ) Giftpillen-Prüfer**: Auditiert Message-Consumer auf endlose Giftpillen-Wiederholungsschleifen (`QUEUE-SEC-001`), fehlende DLQ-Aufbewahrungsgrenzen (`QUEUE-SEC-002`), Replay-Stürme ohne Deduplizierung (`QUEUE-SEC-003`) und unverschlüsselte Weiterleitung sensibler Nutzlasten an DLQs (`QUEUE-SEC-004`).
68. **Envoy & Spring Cloud Gateway Routenfilter- & Header-Smuggling-Prüfer**: Auditiert Spring Cloud Gateway Routen und Envoy Java Control-Plane-Konfigurationen auf dynamische Route-URI-Injektion (`GATEWAY-SEC-001`), HTTP Hop-by-Hop Header-Smuggling & nicht vertrauenswürdige `X-Forwarded-*`-Weiterleitung (`GATEWAY-SEC-002`), fehlende `RequestRateLimiter`-Filter (`GATEWAY-SEC-003`) und Wildcard-CORS-Origin-Reflexion (`GATEWAY-SEC-004`).
69. **Quarkus & Helidon MicroProfile Fault Tolerance Prüfer**: Auditiert `@Fallback`, `@Bulkhead`, `@Retry` und `@CircuitBreaker` auf fehlende Fallback-Ziele & Leckage roher Ausnahmen (`FAULT-SEC-001`), unbegrenzte Bulkhead-Warteschlangen (`FAULT-SEC-002`), Endlos-Retries oder fehlendes `abortOn` auf Sicherheitsmethoden (`FAULT-SEC-003`) und dynamische Circuit-Breaker-Tag-Kardinalitäts-Injektion (`FAULT-SEC-004`).
70. **Apache Geode & GemFire Distributed-Lock- & Cache-Injektions-Prüfer**: Auditiert Geode-/GemFire-Abfragen, Management-Konsolen und verteilte Sperren auf rohe OQL-Konkatenations-Injektion (`GEODE-SEC-001`), unauthentifizierte JMX-Exposition (`GEODE-SEC-002`), fehlendes Cluster-/Locator-/Server-SSL/TLS (`GEODE-SEC-003`) und unbegrenzte Distributed-Lock-Leases (`GEODE-SEC-004`).
71. **Apache Airflow & Dagster Orchestrierungs-Auditor**: Auditiert Apache Airflow Java SDK und Dagster-Clients auf dynamische DAG-Run-Konfigurationsinjektion (`DAG-SEC-001`), veraltete experimentelle APIs und Klartext-Auth-Transport (`DAG-SEC-002`), XCom-Deserialisierung (`DAG-SEC-003`) sowie unbegrenzte Batch-DAG-Trigger (`DAG-SEC-004`).
72. **Apache Druid & ClickHouse OLAP-Abfrage-Auditor**: Auditiert Druid SQL und ClickHouse JDBC-Treiber auf dynamische SQL-Konkatenation (`OLAP-SEC-001`), unbegrenzte Vektor-Batch-Scans (`OLAP-SEC-002`), unauthentifizierte Coordinator-Exposition (`OLAP-SEC-003`) und Klartext-Transport (`OLAP-SEC-004`).
73. **OpenSearch & Apache Lucene Tokenizer-Sicherheits-Auditor**: Auditiert benutzerdefinierte Lucene/OpenSearch-Tokenizer und Plugins auf polynomielle ReDoS-Muster (`SEARCH-SEC-005`), unbegrenzte Byte-Array-Pufferallokationen (`SEARCH-SEC-006`), Java Security Manager Plugin-Escapes (`SEARCH-SEC-007`) und unauthentifizierten Cluster-Transport (`SEARCH-SEC-008`).
74. **Apache Pinpoint & SkyWalking APM Agent Instrumentierungs-Auditor**: Auditiert `ByteBuddy`- und `ClassFileTransformer`-Instrumentierungen auf Bootstrap-Bytecode-Injektion (`APM-SEC-001`), unsignierte Agent-Einbindung (`APM-SEC-002`), unmaskierte Trace-Span-Secrets (`APM-SEC-003`) und unauthentifizierte Collector-Endpunkte (`APM-SEC-004`).
75. **Presto & Trino Verteilte Abfrage-Engine Sicherheitsprüfer**: Auditiert Trino/Presto `ClientSession`- und JDBC-Integrationen auf Session-Property-Injektion (`TRINO-SEC-001`), dynamische Katalog-SQL-Interpolation (`TRINO-SEC-002`), unauthentifizierte Coordinator-HTTP-Endpunkte (`TRINO-SEC-003`) und unbegrenzte Abfragespeicher-Limits (`TRINO-SEC-004`).
76. **Eclipse Mosquitto & HiveMQ MQTT-Client Broker-Sicherheitsprüfer**: Auditiert Paho- und HiveMQ-Java-MQTT-Clients sowie Broker-Konfigurationen auf dynamische Topic-Filter-Injektion (`MQTT-SEC-001`), Erschöpfung persistenter Session-Warteschlangen (`MQTT-SEC-002`), Klartext-`tcp://`-Port-1883-Broker-Verbindungen (`MQTT-SEC-003`) und unauthentifizierte mandantenfähige Nachrichten-Payloads (`MQTT-SEC-004`).

---

## Installation & CLI-Verwendung

### Eigenständige Installation
```bash
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore
npm link
```

### CLI-Befehle und Ausführungsbeispiele

```bash
# 1. Standard-Vollscan des Projekts (SAST & SCA)
node bin/cli.mjs ./src

# 2. Multi-Threaded Scan mit inkrementellem Caching
node bin/cli.mjs . --threads 8 --cache

# 3. Verteilte Taint-Verfolgung für Microservices
node bin/cli.mjs . --microservices

# 4. Generierung von DAST-Fuzzing-Corpora und Jazzer-Harnischen
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. Modulübergreifende Monorepo-Taint-Analyse
node bin/cli.mjs . --monorepo

# 6. Anreicherung mit Live-Sicherheitshinweisen (SHA-256 validiert)
node bin/cli.mjs . --advisory-file advisories.json

# 7. Audit mit SARIF-Baseline-Unterdrückungsspeicher
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. Neue Ausnahme mit Begründung registrieren
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "Analytische Batch-Abfrage in privater VPC"

# 9. Automatisierte Behebungspatches generieren
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. Direkte Quellcode-Behebung an Ort und Stelle
node bin/cli.mjs ./src --remediate

# 11. Stdio Language Server Protocol (LSP v3.17) Daemon
node bin/cli.mjs --lsp

# 12. Remote-CI-Cache mit S3 oder HTTP synchronisieren
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. Verifizierungs-PoCs und JUnit 5 Testharnische synthetisieren
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. Linux eBPF Sonden und Cilium Tetragon Richtlinien exportieren
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. Signierte in-toto CycloneDX v1.5 VEX-Attestierung exportieren
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. WebAssembly Sandbox-Laufzeitprüfung & WASI-Richtliniengenerierung
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. Autonomer CI/CD PR-Review-Bot für Git-Diffs
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. Project Loom virtuelle Threads auf Carrier-Pinning und Wettläufe prüfen
node bin/cli.mjs ./src --audit-loom

# 19. OpenRewrite Sicherheitsrezept ausführen und Patch exportieren
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. GraalVM Reflexionsdeskriptoren und Panama FFM Speichersicherheit prüfen
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. KI/ML-Modelldeserialisierung und Tensorenspeicher prüfen
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. Post-Quanten-Kryptografie prüfen und Migrationsplan erstellen
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. Kontinuierliche Abhängigkeits-Firewall ausführen
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. Project Leyden AOT Cache-Vorinitialisierung prüfen
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. Jakarta REST & MicroProfile reaktive Streams prüfen
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. Hardware-Sicherheitsmodul (HSM) SunPKCS11 Konfiguration prüfen
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. Zero-Trust SPIFFE/SPIRE Workload-Identitäten und Trust-Bundles prüfen
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. Netty ByteBuf Referenzzählung und Off-Heap Speicherlecks prüfen
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. GraalVM Polyglot Gast-Skript-Isolation und Sandbox-Rechte prüfen
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. OpenTelemetry verteiltes Tracing und W3C Baggage-Ausbreitung prüfen
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. Kerberos GSS-API gegenseitige Authentifizierung und Ticket-Replay-Erkennung prüfen
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. Java Cryptography Architecture (JCA) Custom-Provider-Integrität prüfen
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. Java Flight Recorder (JFR) Custom Events und .jfc Profile prüfen
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. OAuth 2.1 / OIDC DPoP Proof of Possession und MTLS Token-Bindung prüfen
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. Statische Geheimnis-Nullung und Speicherhygiene prüfen
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json

# 36. OpenPGP-Signaturen, schwache Digests und Schlüsselring-Integrität prüfen
node bin/cli.mjs ./src --audit-pgp --pgp-keyring pubring.asc --pgp-report pgp-report.json

# 37. JNI-Grenzen, Speicherfreigaben und Laden nativer Bibliotheken prüfen
node bin/cli.mjs . --audit-jni --jni-report jni-report.json

# 38. SecurityManager-Veraltung prüfen und OpenRewrite-Migrationsrezept erzeugen
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. HTTP/2 Rapid Reset und Stream-Multiplexing-Konfigurationen prüfen
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. Jakarta JSON Parsing-Rekursion und Parser-Bomben prüfen
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. Cloud SDK Anmeldeinformationen und IMDSv1 SSRF Fallback prüfen
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. GraphQL Java & Netflix DGS Abfragetiefe und Introspektion prüfen
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. R2DBC reaktive SQL-Injektion und Verbindungspools prüfen
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. Zipkin & Jaeger B3 verteilten Tracing-Kontext prüfen
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. Apache Pulsar & RabbitMQ AMQP Nachrichten-Routing und DLQ-Schleifen prüfen
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. Java KeyStore (JKS/PKCS#12) schwache PBE-Algorithmen und Manipulation prüfen
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. gRPC Java unbegrenzte Nachrichtengröße und Produktions-Reflexion prüfen
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. Spring Boot Actuator Heap-Dump-Exposition und Metrik-DoS prüfen
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. Redis Distributed-Lock-Race-Conditions und Befehlsinjektionen prüfen
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. Apache Dubbo RPC Serialisierungsfilter und exponierte QOS-Ports prüfen
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. HashiCorp Vault Token-Widerruf, Lease-Erneuerung und Klartext-Lecks prüfen
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. Apache Cassandra & ScyllaDB CQL-Injektion, ALLOW FILTERING & unpaginierte Scans prüfen
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. Apache Shiro & Spring Security Session-Fixation & RememberMe-Deserialisierung prüfen
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. Netflix Eureka & Spring Cloud Consul Service Discovery & Klartext-Endpunkte prüfen
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. Resilience4j & Hystrix Circuit-Breaker-Fallback-Unterdrückung & Thread-Pool-DoS prüfen
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. Apache Velocity & FreeMarker Template-Injektion (SSTI) & Pfadüberquerung prüfen
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. Apache Camel & Spring Integration dynamische Routeninjektion & Header-Manipulation prüfen
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. Micronaut Security & Keycloak OIDC Token-Replay & Clock-Skew-Umgehung prüfen
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. Apache Solr & Elasticsearch Lucene-Abfrage-Injektion & Script-Score-RCE prüfen
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. Temporal & Camunda BPMN Workflow-Signal-/Abfrage-Injektion & Transport prüfen
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. Apache Ignite & Hazelcast Peer-Class-Loading & Cluster-TLS prüfen
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. Neo4j & TinkerPop Gremlin Cypher/Gremlin-Injektion & Traversierungsbombe prüfen
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. Apache Flink & Spark Streaming Zustandsdeserialisierung & Checkpoints prüfen
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. MinIO & AWS S3 Ablaufzeiten vorab signierter URLs & Objekt-ACLs prüfen
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. Apache Pulsar & RabbitMQ DLQ Giftpillen-Wiederholungen & Replay-Stürme prüfen
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. Envoy & Spring Cloud Gateway dynamische Routen, Header-Smuggling & CORS prüfen
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. MicroProfile Fault Tolerance Fallbacks, Bulkheads & Retry-Verstärkung prüfen
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. Apache Geode & GemFire OQL-Injektion, JMX-Exposition, TLS & verteilte Sperren prüfen
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. Apache Kafka Streams Schema-Vergiftung, Klartext-Changelogs & unbegrenzte State-Stores prüfen
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. Spring & Jakarta Batch SQL-Injektion, unbegrenzte Skip/Retry-Limits & Anmeldedaten-Lecks prüfen
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. Apache Iceberg & Delta Lake statische Anmeldedaten, Pfadüberquerung & OOM-Scans prüfen
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. Apache Airflow & Dagster dynamische DAG-Injektion, XCom-Deserialisierung & Thread-Pool-Erschöpfung prüfen
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. Apache Druid & ClickHouse JDBC dynamische SQL-Konkatenation, Vektor-Scan-DoS & TLS prüfen
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. OpenSearch & Lucene benutzerdefinierte Tokenizer-ReDoS, Pufferallokation & Sandbox-Escapes prüfen
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. Apache Pinpoint & SkyWalking APM Bytecode-Instrumentierung, JAR-Signaturen & Span-Telemetrie prüfen
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. Presto & Trino Session-Property-Injektion, Katalog-SQL-Interpolation & Abfragespeicher-Limits prüfen
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. Eclipse Mosquitto & HiveMQ MQTT Topic-Injektion, Offline-Session-Queues & Broker-TLS prüfen
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## Programmatische API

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

// 1. Paralleler Multi-Thread-Scan (WorkerPool)
const asyncResult = await scanProjectAsync('./mein-monorepo', {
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
console.log(`Scan abgeschlossen in ${asyncResult.scanTimeMs}ms mit ${asyncResult.findings.length} Befunden`);

// 2. Kryptografische VEX-Attestierung (CycloneDX & in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'mein-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`VEX Verifizierungsstatus: ${isVerified.valid}`);

// 3. WebAssembly (.wasm) Sandbox-Laufzeitrichtlinienprüfung
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. Autonomer CI/CD PR-Review-Bot
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`PR-Review-Urteil: ${prReviewResult.event} (${prReviewResult.introduced.length} neu eingeführt)`);

// 5. Verteilten CI-Cache synchronisieren (AWS S3 SigV4 oder HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. Automatisierte Exploit-Verifizierungs-PoCs & JUnit 5 Testharnische synthetisieren
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. Linux eBPF bpftrace-Sonden & Cilium Tetragon Richtlinien generieren
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Java 21 Project Loom Virtuelle Threads & Concurrency-Race-Hazard-Audit
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`Befunde zu Virtual-Thread-Nebenläufigkeit: ${loomFindings.length}`);

// 9. OpenRewrite Semantisches Refactoring (Jakarta-Migration, Spring 6, Krypto)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`OpenRewrite Änderungen: ${rewriteOutcome.totalChanges} in ${rewriteOutcome.filesModified} Dateien`);

// 10. GraalVM Native Image & Panama FFM Speichersicherheits-Audit
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. KI/ML Deep Learning Modell-Lade- & Tensordimensions-Audit
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. Post-Quanten-Kryptografie (PQC) & NIST FIPS Migrationsvalidator
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. Kontinuierlicher Lieferketten-Abhängigkeits-Firewall & VEX-Erreichbarkeit
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`Abhängigkeits-Firewall-Status: ${firewallOutcome.verdict} (${firewallOutcome.summary.reachableVulnerabilities} erreichbare CVEs)`);

// 14. Java 25 Ahead-of-Time (AOT) Cache- & Klassen-Vorinitialisierungs-Audit
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Jakarta REST & MicroProfile Reaktive Sicherheitsstream-Verifizierung
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. Hardware-Sicherheitsmodul (HSM) Schlüssel-Lebenszyklusprüfung
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. Zero-Trust SPIFFE/SPIRE Workload-Identitätsverifizierung
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Netty ByteBuf Off-Heap Leckdetektor & Speicherprofiler
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. GraalVM Substrate VM Polyglot Kontext-Isolation
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. W3C TraceContext & Baggage-Taint in verteiltem Tracing prüfen
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. Enterprise Kerberos / SPNEGO Ticket-Replay und gegenseitige Auth
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Java Cryptography Architecture (JCA) Custom-Provider-Integrität
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. Java Flight Recorder (JFR) Custom Event & sensible Telemetrie-Prüfung
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. OAuth 2.1 / OIDC DPoP Proof of Possession & MTLS Token-Bindungsprüfung
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. Statische Geheimnis-Nullung & JVM Native Heap Scavenging Prüfung
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Bouncy Castle OpenPGP Signatur- & Schlüsselring-Integritätsprüfung
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Java Native Interface (JNI) Grenz- & Rohzeiger-Sicherheitsprüfung
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Java Security Manager Deprecation & moderne SM-freie Migration
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');

// 29. Java HTTP/2 & HTTP/3 Rapid Reset & Stream-Multiplexing Audit
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Jakarta JSON Processing unendliche Rekursion & Parser-Bomben Audit
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Cloud SDK Anmeldeinformationen & IMDSv1 SSRF Audit
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Apache Pulsar & RabbitMQ AMQP Nachrichten-Routing & DLQ Audit
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Java KeyStore PKCS#12 & JCE Manipulationsaudit
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. gRPC Java & Protobuf unendliche Rekursion & DoS Audit
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Spring Boot Actuator & Micrometer Metriken-Expositions-Audit
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Redis Distributed-Lock & Befehlsinjektions-Audit
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Apache Dubbo & Hessian2 Serialisierungsfilter-Audit
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. HashiCorp Vault Token-Widerruf & Klartext-Lecks Audit
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Cassandra & ScyllaDB CQL-Injection & ALLOW FILTERING Audit
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Apache Shiro & Spring Security Session-Hijacking Audit
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Netflix Eureka und Spring Cloud Consul Service Discovery Sicherheitsprüfung
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Resilience4j und Hystrix Circuit Breaker Sicherheitsprüfung
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Apache Velocity und FreeMarker Template-Sicherheitsprüfung
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Apache Camel & Spring Integration Routen- & Header-Sicherheitsprüfung
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Micronaut Security & Keycloak OIDC Token-Verifizierung
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Apache Solr & Elasticsearch Lucene-Abfrage-Injektionsprüfung
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Envoy & Spring Cloud Gateway Routen- & Header-Smuggling-Audit
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 48. MicroProfile Fault Tolerance Fallback-, Bulkhead- & Retry-Audit
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 49. Apache Geode & GemFire OQL-Injektion, JMX, TLS & Distributed-Lock-Audit
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 50. Apache Pinpoint & SkyWalking APM Bytecode-Instrumentierungs- & Telemetrie-Leck-Audit
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 51. Presto & Trino Session-Property-Injektions- & Abfragespeicher-Sicherheitsaudit
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 52. Eclipse Mosquitto & HiveMQ MQTT-Client Topic-Injektions- & Broker-Sicherheitsaudit
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');
```

---

## Verifizierung & Testsuite

Alle Algorithmen, AST-Parser-Funktionen, Sicherheitsregeln, Multi-Thread-Worker-Pools, Monorepo-Analysatoren, Android-Prüfer, verteilten Call-Graphen, Fuzzing-Generatoren, verteilten Cache-Engines, PoC-Synthesizer, eBPF-Richtliniengeneratoren, VEX-Attestierungen, WASM-Sandbox-Verifizierer, Loom-Analysatoren, OpenRewrite-Refactorer, GraalVM-/Panama-FFM-Speichersicherheitsprüfer, KI/ML-Modelldeserialisierungs-Auditoren, PQC NIST FIPS Migrationsvalidatoren, Lieferketten-Abhängigkeits-Firewalls, Project Leyden AOT Cache-Verifizierer, Jakarta reaktiven Stream-Prüfer, HSM PKCS#11 Schlüssel-Auditoren, Zero-Trust SPIFFE/SPIRE Workload-Verifizierer, Netty ByteBuf Leckdetektoren, GraalVM Polyglot Kontext-Isolationsprüfer, OpenTelemetry Distributed-Tracing-Prüfer, Kerberos GSS-API Prüfer, JCA-Provider-Integritätsprüfer, JFR Custom-Event-Prüfer, OAuth 2.1 DPoP Token-Bindungsprüfer, statischen Geheimnis-Nullungsprüfer, OpenPGP-Kryptografieprüfer, JNI-Grenzsicherheitsprüfer, SecurityManager-Veraltungsprüfer, HTTP/2-Rapid-Reset-Prüfer, Jakarta-JSON-Parser-Bomben-Prüfer, Cloud-SDK-Anmeldeinformationsprüfer, GraphQL-Tiefenprüfer, R2DBC-reaktiven-SQL-Prüfer, B3-Distributed-Trace-Prüfer, Apache Pulsar & RabbitMQ AMQP Nachrichten-Routing-Prüfer, Java KeyStore PKCS#12 Manipulationsprüfer, gRPC Java Nachrichtenrekursions-Prüfer, HashiCorp Vault Token-Widerrufs- & Transit-Leckprüfer, Apache Cassandra & ScyllaDB CQL-Injektionsprüfer, Apache Shiro Session-Hijacking-Prüfer, Netflix Eureka & Consul Service-Discovery-Prüfer, Resilience4j & Hystrix Circuit-Breaker-Fallback-Prüfer, Apache Velocity & FreeMarker Template-Sandboxing-Prüfer, Apache Camel & Spring Integration Routeninjektionsprüfer, Micronaut Security & Keycloak OIDC Token-Prüfer, Apache Solr & Elasticsearch Lucene-Abfrage-Prüfer, Temporal & Camunda BPMN Workflow-Prüfer, Apache Ignite & Hazelcast IMDG RCE-Prüfer, Neo4j & Apache TinkerPop Gremlin Graph-Injektionsprüfer, Apache Flink & Spark Streaming State-Store-Prüfer, MinIO & AWS S3 Objekt-ACL-Prüfer, Apache Pulsar & RabbitMQ DLQ-Prüfer, Envoy & Spring Cloud Gateway Prüfer, MicroProfile Fault Tolerance Prüfer, Apache Geode & GemFire Cache-Prüfer, Apache Kafka Streams & Debezium CDC-Auditoren, Spring & Jakarta Batch-Auditoren, Apache Iceberg & Delta Lakehouse-Auditoren, Apache Airflow & Dagster DAG-Auditoren, Apache Druid & ClickHouse OLAP-Auditoren, OpenSearch & Lucene Tokenizer-Auditoren, Apache Pinpoint & SkyWalking APM-Auditoren, Presto & Trino Query-Engine-Prüfer sowie Eclipse Mosquitto & HiveMQ MQTT-Client-Prüfer werden über den nativen Node.js Test-Runner (`node:test`) in 777 Tests vollständig verifiziert:

```bash
npm test
```

Die Verifizierung umfasst:
- Apache Pinpoint & SkyWalking APM Agent Bytecode-Instrumentierungs- & Klassen-Injektions-Auditor (`ApmSecurityAuditor`, unvalidierte ByteBuddy/`ClassFileTransformer`-Bootstrap-Bytecode-Injektion `APM-SEC-001`, fehlende kryptografische Signaturprüfung auf angehängten Java-Agent-JARs `APM-SEC-002`, unmaskierte HTTP-Header und SQL-Parameter in Trace-Spans `APM-SEC-003` und unauthentifizierte gRPC/REST-Collector-Endpunkte `APM-SEC-004`).
- Presto & Trino Verteilte Abfrage-Engine Session-Property-Injektions- & Katalog-Escape-Prüfer (`TrinoSecurityVerifier`, unvalidierte Session-Property-Injektion zur Umgehung der Katalog-Autorisierung `TRINO-SEC-001`, rohe SQL-Katalog-/Schema-String-Interpolation `TRINO-SEC-002`, unauthentifizierte native Coordinator-HTTP-Endpunkte `TRINO-SEC-003` und unbegrenztes Query-Memory-Spill-to-Disk Cluster-OOM `TRINO-SEC-004`).
- Eclipse Mosquitto & HiveMQ MQTT-Client Broker-Session-Hijacking- & Payload-Injektions-Prüfer (`MqttSecurityVerifier`, unvalidierte dynamische MQTT-Topic-Filter- und Wildcard-Injektion `MQTT-SEC-001`, Erschöpfung persistenter Offline-Warteschlangen über `cleanSession=false` `MQTT-SEC-002`, unverschlüsselte Klartext-`tcp://`-Port-1883-Broker-Verbindungen `MQTT-SEC-003` und fehlende Payload-Signatur/Authentifizierung in mandantenfähigen Brokern `MQTT-SEC-004`).
- Apache Airflow & Dagster DAG-Injektions-, Druid & ClickHouse OLAP-SQL-Konkatenations- sowie OpenSearch & Lucene benutzerdefinierte Tokenizer-ReDoS-Auditoren (`DagSecurityAuditor`, `DAG-SEC-001`..`004`; `OlapSecurityAuditor`, `OLAP-SEC-001`..`004`; `TokenizerSecurityAuditor`, `SEARCH-SEC-005`..`008`).
- Envoy & Spring Cloud Gateway Routenfilter-Injektion & Header-Smuggling-Prüfer (`GatewaySecurityAuditor`, dynamische Route-URI- & Envoy-Rewrite-Injektion `GATEWAY-SEC-001`, HTTP Hop-by-Hop Header-Smuggling & nicht vertrauenswürdiges `X-Forwarded-*` `GATEWAY-SEC-002`, fehlende `RequestRateLimiter`-Filter `GATEWAY-SEC-003`, Wildcard-CORS mit Credentials & Origin-Reflexion `GATEWAY-SEC-004`).
- Quarkus & Helidon MicroProfile Fault Tolerance Timeout- & Thread-Bulkhead-Leckprüfer (`FaultToleranceVerifier`, fehlende `@Fallback`-Ziele & Leckage roher Ausnahmen `FAULT-SEC-001`, unbegrenzte Bulkhead-Warteschlangen `FAULT-SEC-002`, endlose `@Retry`-Schleifen & fehlendes `abortOn` auf Auth-Methoden `FAULT-SEC-003`, dynamische Circuit-Breaker- & Telemetrie-Tag-Kardinalitäts-Injektion `FAULT-SEC-004`).
- Apache Geode & GemFire Distributed-Lock-Eviction- & Cache-Injektions-Prüfer (`GeodeSecurityAuditor`, rohe OQL-Konkatenations-Injektion `GEODE-SEC-001`, unauthentifizierte JMX-Exposition `GEODE-SEC-002`, fehlende Cluster-/Locator-/Server-SSL/TLS-Verschlüsselung `GEODE-SEC-003`, unbegrenzte Distributed-Lock-Leases `GEODE-SEC-004`).
- Apache Flink & Spark Streaming State-Store Deserialisierung & Checkpoint-Manipulationsprüfer (`StreamSecurityAuditor`, unsichere Kryo/Java-Serialisierung `STREAM-SEC-001`, unverschlüsselte Checkpoints `STREAM-SEC-002`, Schema-Migrationsinjektion `STREAM-SEC-003`, unbegrenzter RocksDB-Speicher DoS `STREAM-SEC-004`).
- MinIO & AWS S3 Java SDK vorab signierte URLs Exfiltration & unsichere Objekt-ACLs (`S3SecurityAuditor`, übermäßige URL-Gültigkeit `S3-SEC-001`, öffentliche Canned-ACLs `S3-SEC-002`, fehlende SSE-Verschlüsselung `S3-SEC-003`, Objekt-Schlüssel-Pfadüberquerung `S3-SEC-004`).
- Apache Pulsar & RabbitMQ Dead-Letter-Queue (DLQ) Giftpillen & Replay-Sturm-Prüfer (`QueueSecurityVerifier`, Giftpillen-Wiederholungsschleifen `QUEUE-SEC-001`, fehlende DLQ-Aufbewahrungsgrenzen `QUEUE-SEC-002`, Replay-Stürme ohne Deduplizierung `QUEUE-SEC-003`, Klartext-Nutzlastweiterleitung `QUEUE-SEC-004`).
- Temporal & Camunda BPMN Workflow-Statusmanipulations- & Signal-Injektionsprüfer (`WorkflowSecurityAuditor`, dynamische Signal-/Abfrageinjektion `WORKFLOW-SEC-001`, unauthentifizierter Cluster-Transport `WORKFLOW-SEC-002`, unbegrenzte History-Kardinalitätsschleifen `WORKFLOW-SEC-003`, nicht vertrauenswürdige DataConverter-Deserialisierung `WORKFLOW-SEC-004`).
- Apache Ignite & Hazelcast In-Memory Data Grid (IMDG) RCE- & Klartext-Cache-Prüfer (`ImdgSecurityVerifier`, unsicheres Peer-Class-Loading `IMDG-SEC-001`, fehlendes In-Transit-TLS `IMDG-SEC-002`, fest kodierte Cluster-Zugangsdaten `IMDG-SEC-003`, unauthentifizierte Management-Konsole `IMDG-SEC-004`).
- Neo4j & Apache TinkerPop Gremlin Graph-Abfrage-Injektions- & Traversierungsbomben-Prüfer (`GraphSecurityAuditor`, rohe Cypher- & Gremlin-Injektion `GRAPH-SEC-001`, unbegrenzte Traversierungstiefe `GRAPH-SEC-002`, fehlendes Bolt-TLS `GRAPH-SEC-003`, uneingeschränkte APOC-Prozeduren `GRAPH-SEC-004`).
- Apache Camel & Spring Integration dynamischer Endpunkt-Routeninjektions- & Header-Manipulationsprüfer (`CamelSecurityAuditor`, dynamische Routeninjektion `CAMEL-SEC-001`, Routing-Slip-Header-Manipulation `CAMEL-SEC-002`, unsichere Unmarshaling-Deserialisierung `CAMEL-SEC-003`, Klartext-Broker-Endpunkte `CAMEL-SEC-004`).
- Micronaut Security & Keycloak OIDC Token-Exfiltrations- & Replay-Prüfer (`OidcSecurityVerifier`, Clock-Skew-Umgehung `OIDC-SEC-001`, JWS-`none`-Algorithmus `OIDC-SEC-002`, unsichere Refresh-Token-Rotation `OIDC-SEC-003`, permissive Callback-CORS-Origins `OIDC-SEC-004`).
- Apache Solr & Elasticsearch Lucene-Abfrage-Injektions- & Script-Score-RCE-Prüfer (`SearchSecurityVerifier`, rohe Lucene-Abfragesyntax-Injektion `SOLR-SEC-001`, dynamische Painless-Script-Score-RCE `SOLR-SEC-002`, unbegrenzte Deep-Pagination-Speicher-DoS `SOLR-SEC-003`, Klartext-Suchcluster-Transport `SOLR-SEC-004`).
- Netflix Eureka & Spring Cloud Consul Service-Discovery-Registry-Prüfer (`EurekaSecurityVerifier`, unauthentifizierte defaultZone-URLs `EUREKA-SEC-001`, Klartext-HTTP-Heartbeats & fehlendes mTLS `EUREKA-SEC-002`, Instance-Metadaten-Routing-Vergiftung `EUREKA-SEC-003`, unvalidierte DNS-SRV-Lookups mit Cache Poisoning `EUREKA-SEC-004`).
- Resilience4j & Hystrix Circuit-Breaker-Fallback- & Thread-Pool-Erschöpfungsprüfer (`ResilienceSecurityAuditor`, stilles Verschlucken von Ausnahmen im Fallback `RESIL-SEC-001`, unbegrenzte Bulkhead-Warteschlangen `RESIL-SEC-002`, dynamische Eingaben in Metrik-Tags `RESIL-SEC-003`, fehlender Retry-Jitter `RESIL-SEC-004`).
- Apache Velocity & FreeMarker Template-Engine-Sandboxing-Prüfer (`TemplateSecurityVerifier`, Server-Side Template Injection `TEMPLATE-SEC-001`, unsichere TemplateClassResolver-Reflexion `TEMPLATE-SEC-002`, Datei-Resource-Loader-Pfadüberquerung `TEMPLATE-SEC-003`, deaktiviertes Auto-Escaping `TEMPLATE-SEC-004`).
- HashiCorp Vault Java-Treiber & Transit Secret Engine Prüfer (`VaultSecurityVerifier`, fest kodierte Root-/Admin-Tokens `VAULT-SEC-001`, fehlender Lease-Renewal-Listener `VAULT-SEC-002`, Klartext-Transit-Logging `VAULT-SEC-003`, deaktivierte SSL-Prüfung `VAULT-SEC-004`).
- Apache Cassandra & ScyllaDB CQL-Injektions- & Range-Scan-Prüfer (`CassandraSecurityAuditor`, dynamische CQL-Injektion `CASS-SEC-001`, ALLOW FILTERING Cluster-Scans `CASS-SEC-002`, fehlendes Client-zu-Node-TLS `CASS-SEC-003`, unpaginierte ResultSets `CASS-SEC-004`).
- Apache Shiro & Spring Security Session-Hijacking-Prüfer (`ShiroSecurityVerifier`, Standard-/hartkodierte AES-RememberMe-Schlüssel `SHIRO-SEC-001`, Session-Fixation `SHIRO-SEC-002`, URL-Path-Traversal-Bypass `SHIRO-SEC-003`, unsichere Cookie-Flags `SHIRO-SEC-004`).
- Spring Boot Actuator & Micrometer Prometheus Metriken- & Heap-Dump-Prüfer (`ActuatorSecurityAuditor`, unbeschränkte Heap-Dump-Exposition `ACTUATOR-SEC-001`, unauthentifizierte Endpunkte `ACTUATOR-SEC-002`, Leckage sensibler Umgebungsvariablen `ACTUATOR-SEC-003`, Metrik-Kardinalitätsexplosion `ACTUATOR-SEC-004`).
- Redis / Lettuce & Redisson reaktiver Distributed-Lock- & Befehlsinjektionsprüfer (`RedisSecurityVerifier`, rohe Befehlsinjektion `REDIS-SEC-001`, Lease-Ablauf-Wettlauf `REDIS-SEC-002`, Klartext-Transport ohne SSL `REDIS-SEC-003`, reaktiver Puffer-DoS `REDIS-SEC-004`).
- Apache Dubbo & Hessian2 RPC RCE- & Serialisierungsfilterprüfer (`DubboSecurityVerifier`, fehlender Serialisierungsfilter `DUBBO-SEC-001`, exponierte QOS-/Telnet-Schnittstellen `DUBBO-SEC-002`, Generic-Invoke-Reflexion `DUBBO-SEC-003`, Klartext-Registry-Koordination `DUBBO-SEC-004`).
- Apache Pulsar & RabbitMQ AMQP Nachrichten-Routing & Giftpillen-DLQ-Prüfer (`AmqpSecurityAuditor`, dynamische Routing-Key-Injektion `AMQP-SEC-001`, DLQ-Giftpillen-Schleifen `AMQP-SEC-002`, unverschlüsselte sensible Nutzlasten `AMQP-SEC-003`, Klartext-Broker-Verbindungen `AMQP-SEC-004`).
- Java KeyStore (JKS) & PKCS#12 Manipulationsprüfer (`KeystoreSecurityVerifier`, schwache PBE/MD5-Algorithmen `KEYSTORE-SEC-001`, Manipulation des JKS-Dateiformats `KEYSTORE-SEC-002`, fest kodierte KeyStore-Passwörter `KEYSTORE-SEC-003`, PasswordProtection Heap-Exposition `KEYSTORE-SEC-004`).
- gRPC Java & Protobuf unendliche Rekursion und DoS-Prüfer (`GrpcSecurityVerifier`, unbegrenzte Nachrichtengröße DoS `GRPC-SEC-001`, Server-Reflexion in Produktion `GRPC-SEC-002`, fehlende Keepalive-/Idle-Timeouts `GRPC-SEC-003`, fehlende Call-Credentials `GRPC-SEC-004`).
- GraphQL Abfragetiefen- und Introspektionsprüfer (`GraphqlSecurityAuditor`, unbegrenzte Abfragetiefe DoS `GRAPHQL-SEC-001`, Introspektion in Produktion `GRAPHQL-SEC-002`, zyklische Fragmente DoS `GRAPHQL-SEC-003`, fehlende Feld-Autorisierung `GRAPHQL-SEC-004`).
- R2DBC Reaktive relationale Datenbank-SQL-Injektion und Pool-Erschöpfung (`R2dbcSecurityVerifier`, DatabaseClient SQLi `R2DBC-SEC-001`, unregulierte Cursor-Streams DoS `R2DBC-SEC-002`, unbegrenzter Verbindungspool `R2DBC-SEC-003`, fehlender Transaktions-Rollback `R2DBC-SEC-004`).
- Zipkin & Jaeger B3 Verteiltes Tracing-Subsystem (`B3TraceVerifier`, CRLF-Header-Injektion `B3-SEC-001`, MDC-Log-Fälschung `B3-SEC-002`, unverschlüsselte Übertragung `B3-SEC-003`, blinde Übernahme externer Header `B3-SEC-004`).
- Java HTTP/2 & HTTP/3 Rapid Reset & Stream-Multiplexing DoS-Prüfer (`Http2SecurityAuditor`, Rapid Reset Flut `H2-SEC-001`, unbegrenzte gleichzeitige Streams `H2-SEC-002`, HPACK Dekompressionsbomben `H2-SEC-003`, CONTINUATION Frame Flut `H2-SEC-004`).
- Jakarta JSON Processing (JSON-P) & JSON-B unendliche Rekursion und Parser-Bomben-Prüfer (`JsonParserAuditor`, JVM-Stapelerschöpfung durch Rekursion `JSON-SEC-001`, fehlende StreamReadConstraints `JSON-SEC-002`, RCE durch polymorphe Standardtypisierung `JSON-SEC-003`, CPU-Erschöpfung durch BigDecimal `JSON-SEC-004`).
- AWS SDK v2 & Azure Identity Cloud-Anmeldeinformationen IMDSv1 SSRF & STS-Sitzungsübernahme-Prüfer (`CloudCredentialAuditor`, EC2 IMDSv1 SSRF Fallback `CLOUD-SEC-001`, fehlende externalId bei AssumeRole `CLOUD-SEC-002`, statische persistente Token `CLOUD-SEC-003`, permissive Anmeldeinformationsketten `CLOUD-SEC-004`).
- Bouncy Castle OpenPGP Signatur- & Detached-Armor-Kryptografieprüfer (`OpenPgpVerifier`, ungeprüfter Ablauf/Widerruf von Unterschlüsseln `PGP-SEC-001`, schwache MD5/SHA-1-Digest-Algorithmen `PGP-SEC-002`, fehlende Keyring-Integritätsprüfung `PGP-SEC-003`, ASCII-Armored-Stream-Schmuggel `PGP-SEC-004`).
- Java Native Interface (JNI) Grenzbereinigungs- & Rohzeiger-Sicherheitsprüfer (`JniBoundaryAuditor`, unvalidierte Array-Offset-/Längenberechnung `JNI-SEC-001`, fehlende Freigabe kritischer JNI-Puffer `JNI-SEC-002`, ungeprüfter JNI-Ausnahmezustand `JNI-SEC-003`, Laden nicht vertrauenswürdiger nativer Bibliotheken `JNI-SEC-004`).
- Java Security Manager Deprecation & moderne SM-freie Architektur-Verifizierung (`SecurityManagerAuditor`, veraltete SecurityManager- & AccessController-Aufrufe `SM-MIG-001`, Privilegienerweiterung in eigenem SecurityManager `SM-SEC-002`, In-Process-SM ohne OS-Container-Sandboxing `SM-SEC-003`, Generierung von OpenRewrite-Modernisierungsrezepten `SM-SEC-004`).
- Java Flight Recorder (JFR) Custom Events & sensible Telemetrie-Lecks (`JfrEventAuditor`, sensible Telemetrie-Lecks `JFR-SEC-001`, unbegrenzter Event-Puffer DoS `JFR-SEC-002`, unauthentifizierte JMX-Flight-Recording-Trigger `JFR-SEC-003`, unsichere JFC-Profile `JFR-SEC-004`).
- Enterprise OIDC / OAuth 2.1 Mutual-TLS PoP & DPoP Token-Bindung (`DpopMtlsAuditor`, fehlende Token-Bindung `OAUTH-SEC-001`, DPoP-Proof-Replay-Schwachstellen `OAUTH-SEC-002`, Autorisierungscode-Injektion & unsicheres PKCE `OAUTH-SEC-003`, unsicherer Client-Credentials-Flow `OAUTH-SEC-004`).
- Statische Geheimnis-Nullung & Heap-Scavenging (`SecretZeroizationVerifier`, unveränderliche String-Secrets `ZERO-SEC-001`, fehlende Arrays.fill-Nullung in finally-Blöcken `ZERO-SEC-002`, persistente statische Secret-Arrays `ZERO-SEC-003`, Secret-Stringifizierungslecks `ZERO-SEC-004`).
- Verteiltes Tracing W3C TraceContext & Baggage-Taint (`DistributedTraceAuditor`, unmaskierte Baggage-Injektion `TRACE-SEC-001`, unbegrenzter Span-Attribut-Speicher-DoS `TRACE-SEC-002`, Leckage sensibler Anmeldeinformationen `TRACE-SEC-003`, unvalidiertes Traceparent-Spoofing `TRACE-SEC-004`).
- Enterprise Kerberos / SPNEGO Ticket-Replay & GSS-API (`KerberosGssAuditor`, deaktivierter Replay-Cache `KERB-SEC-001`, fehlende gegenseitige Authentifizierung `KERB-SEC-002`, uneingeschränkte Credential-Delegation `KERB-SEC-003`, schwache Verschlüsselung und überlange Ticket-Lebensdauer in krb5.conf `KERB-SEC-004`).
- JCA Custom Security Provider Integritätsprüfung (`JcaProviderVerifier`, Priorität-1-Provider-Hijacking `JCA-SEC-001`, fehlende JAR-Codesignatur / CodeSource-Zertifikate `JCA-SEC-002`, Timing-Seitenkanäle in SPI-Bytevergleichen `JCA-SEC-003`, unsichere IV/Nonce-Generierung `JCA-SEC-004`).
- Zero-Trust SPIFFE/SPIRE Workload-Identität (`SpiffeWorkloadVerifier`, fehlende SPIFFE-ID-Prüfungen `SPIFFE-SEC-001`, statisches SVID-Caching ohne dynamische Rotation `SPIFFE-SEC-002`, JWT-SVID-Audience-Bypass `SPIFFE-SEC-003`, Klartext-Fallback `SPIFFE-SEC-004`).
- Netty ByteBuf Off-Heap Leckdetektor (`NettyLeakDetector`, nicht freigegebene eingehende ByteBufs `NETTY-SEC-001`, deaktivierte oder einfache Leak-Detection-Level in Produktion `NETTY-SEC-002`, unbegrenzte direkte Allokationen in Schleifen `NETTY-SEC-003`, Use-After-Free und Double-Free `NETTY-SEC-004`).
- GraalVM Polyglot Kontext-Isolation (`PolyglotIsolationAuditor`, uneingeschränkte Host-Reflexion via HostAccess.ALL `POLY-SEC-001`, übermäßige Gastrechte allowAllAccess/allowNativeAccess `POLY-SEC-002`, fehlende Ressourcen- oder Statement-Limits `POLY-SEC-003`, hochprivilegierte Java-Objekte in Skript-Bindings `POLY-SEC-004`).
- Java 25 Ahead-of-Time (AOT) Cache & Vorinitialisierung (`AotCacheVerifier`, veränderliche Secrets im nativen Heap-Archiv `AOT-SEC-001`, PRNG- und UUID-Seed-Vorinitialisierung `AOT-SEC-002`, Erfassung dynamischen Laufzeitzustands `AOT-SEC-003`, unsichere Leyden AOT Konfiguration `AOT-SEC-004`).
- Jakarta REST & MicroProfile reaktiver Stream-Sicherheitsprüfer (`ReactiveStreamVerifier`, unbegrenzter reaktiver Stream & SSE-Backpressure-DoS `REAC-SEC-001`, threadübergreifende Sicherheitskontext-Leckage `REAC-SEC-002`, stille Fehlerunterdrückung & Filter-Bypass `REAC-SEC-003`, ungedrosselte Stream-Ingestion `REAC-SEC-004`).
- Hardware-Sicherheitsmodul (HSM) & SunPKCS11 (`HsmKeyAuditor`, Klartext-PIN / Slot-Passwort-Exposition `HSM-SEC-001`, nicht geschlossene Token-Sitzung und gleichzeitige Handle-Wiederverwendung `HSM-SEC-002`, Deaktivierung des FIPS-Modus & unsichere Schlüsselattribute `HSM-SEC-003`, stiller Software-Keystore-Fallback `HSM-SEC-004`).
- Java 21 Project Loom Virtuelle Threads (`VirtualThreadAnalyzer`, Carrier-Thread-Pinning in `synchronized`-Scopes `LOOM-SEC-001`, unbegrenzte `ThreadLocal`-Kontextleckage `LOOM-SEC-002`, kooperative Abbruchrisiken in `StructuredTaskScope` `LOOM-SEC-003`, Data-Race-Risiken auf veränderlichen Kollektionen `LOOM-SEC-004`).
- OpenRewrite Autonome Sicherheitsrezepte (`RecipeRunner`, `SECURITY_RECIPES`, Jakarta EE Namespace-Migration, Spring Security 6 Lambda-DSL, Krypto-Modernisierungen MD5/DES nach SHA-256/AES-GCM, parametrisiertes Logging, OWASP XXE, Dry-Run-Simulation und In-Place-Refactoring).
- Native Speichersicherheit & GraalVM (`NativeMemoryAuditor`, GraalVM `reflect-config.json` `GRAAL-SEC-001`, Java 22+ Panama FFM `FFM-SEC-001`, Off-Heap Use-After-Free `FFM-SEC-002`, Legacy JNI ungeprüfte Puffergrenzen `JNI-SEC-001`).
- Kryptografische VEX-Attestierung (`VexAttestation`, CycloneDX v1.5, SPDX v3.0 JSON-LD, in-toto v1.0 Statement, DSSE PAE, Ed25519 & ECDSA P-256 Signaturen).
- WebAssembly Sandbox-Laufzeitrichtlinienprüfung (`WasmPolicyAuditor`, LEB128 varuint-Dekodierung, WASM-Sektionsinspektion, Linear-Memory-Grenzen, WASI Capability-Richtlinien).
- Autonomer CI/CD PR-Review-Bot (`PrReviewer`, `PrDiffParser`, `PrReviewEngine`, Trennung neu eingeführter vs. Baseline-Befunde, Inline GitHub Review-Kommentare).
- Verteilter CI-Cache (`DistributedCache`, atomarer `LocalCacheAdapter`, `HttpCacheAdapter`, Zero-Dependency `S3CacheAdapter` AWS SigV4 HMAC-SHA256 Berechnungen).
- Automatisierte Exploit-Verifizierung & PoC-Synthesizer (`PoCSynthesizer`, `ConstraintSolver`, curl-Befehle, rohe RFC 7230 HTTP-Requests, Python-Replay-Skripte, JUnit 5 Testharnische, CVSS v3.1 Exploit-Reifegrad).
- Linux eBPF Laufzeit-Kernel-Observability (`EbpfPolicyGenerator`, `SYSCALL_PROBES`, bpftrace-Skripte mit JVM-Filterung, Cilium Tetragon TracingPolicy Kubernetes CRDs, libbpf C-Code).
- Lexikalische Tokenisierung (Unicode-Escapes, Text-Blöcke, numerische Trennzeichen, Annotationen).
- Java 8-21+ Pratt AST-Parser (Records, Sealed Classes, Pattern Matching instanceof, try-with-resources, Lambdas).
- Kotlin 1.9/2.0+ AST-Parser (Klassen, Objekte, Extension Functions, Lambdas, String-Templates, kontextuelle Soft-Keywords).
- Android Manifest statischer Sicherheitsauditor (`ManifestAuditor`, exportierte Komponenten, Deeplinks autoVerify, Flags).
- Android AST Code-Sicherheitsregeln (`AndroidSecurityRules`, WebView-Schnittstellen, universeller Dateizugriff, SSL-Bypass, veränderliche PendingIntents).
- Cloud-Native Microservices verteilter Tracer & Call-Graph (`MicroserviceTracer`, `DistributedCallGraph`, Feign, gRPC, Kafka).
- Dynamischer DAST-Fuzzing-Seed- und Jazzer-Harnisch-Generator (`FuzzSeedGenerator`).
- Multi-Thread-Worker-Pool (`WorkerPool`, `scan_worker.mjs`, Queue-Limits, Fehlertoleranz, keine Zombie-Worker).
- Enterprise Monorepo modulübergreifender Taint-Graph (`MonorepoGraph`, Maven `<modules>`, Gradle `include`, modulübergreifende Datenflüsse).
- Echtzeit-Live-Advisory-Stream (`AdvisoryStream`, OSV v1 Schema, kryptografische SHA-256 Verifizierung, Versionsintervall-Abgleich).
- SARIF-Baseline-Unterdrückungsspeicher (`SuppressionStore`, SHA-256 lineHash Drift-Abgleich, Ablaufdatum, Status-Partitionierung).
- Framework-Analyse (Spring Boot, Quarkus RESTEasy, Micronaut HTTP-Controller, CDI Bean-Graph).
- Taint-Datenfluss-Engine (interprozedurale Rückgabewerte, StringBuilder-Ketten, Sanitizer-Neutralisierung).
- Deserialisierungs-Gadget-Chain-Erkennung (Commons-Beanutils, ROME, Groovy).
- 12 verwundbare Test-Fixtures (100 % Erkennungsrate / True-Positive-Recall).
- 12 bereinigte Test-Fixtures (0 % Fehlalarmrate / False-Positive-Rate).
- Automatisierter Behebungspatch-Generator (SQLi, SpEL, XXE, schwache Krypto).
- Language Server Protocol Daemon-Lebenszyklus, Echtzeit-Diagnosen und Quick-Fixes.
- Einhaltung der mathematischen FIRST CVSS v3.1 Gleichungen.
- Multi-Manifest SCA-Parsing (`pom.xml` rekursive Properties, `build.gradle`, `gradle.lockfile`).

---

## Lizenz

MIT © 2026 WebSec-Nexus / Matteo Valenti. Siehe [LICENSE](../../LICENSE-MIT) für Lizenzdetails.
