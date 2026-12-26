# Security Policy

## Supported Versions

Security updates and patches are actively applied to the following release trains:

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `3.13.x` | :white_check_mark: | Current Active Release (Pinpoint/SkyWalking APM Instrumentation, Presto/Trino Session Injection & Mosquitto/HiveMQ MQTT Security Verifiers) |
| `3.12.x` | :white_check_mark: | Stable Release (Airflow DAG Injection, Druid/ClickHouse OLAP & OpenSearch Tokenizer ReDoS Verifiers) |
| `3.11.x` | :white_check_mark: | Stable Release (Kafka Streams & CDC, Spring/Jakarta Batch & Iceberg/Delta Lakehouse Verifiers) |
| `3.10.x` | :white_check_mark: | Stable Release (Gateway Route, MicroProfile Fault Tolerance & Apache Geode Verifiers) |
| `3.9.x` | :white_check_mark: | Stable Release (Flink/Spark Streaming, MinIO/S3 & Pulsar/RabbitMQ DLQ Verifiers) |
| `3.8.x` | :white_check_mark: | Stable Release (Temporal Workflow, Hazelcast IMDG & Neo4j Graph Verifiers) |
| `3.7.x` | :white_check_mark: | Stable Release (Camel Dynamic Routing, Micronaut OIDC & Solr/Elasticsearch Verifiers) |
| `3.6.x` | :white_check_mark: | Stable Release (Eureka & Consul, Resilience4j & Template Engine Verifier) |
| `3.5.x` | :white_check_mark: | Stable Release (HashiCorp Vault, Cassandra CQL & Shiro Deserialization Verifier) |
| `3.4.x` | :white_check_mark: | Stable Release (Spring Actuator, Redis Distributed Lock & Dubbo RPC Deserialization Verifier) |
| `3.3.x` | :white_check_mark: | Stable Release (AMQP Message Routing, KeyStore PKCS#12 Tampering & gRPC DoS Verifier) |
| `3.2.x` | :white_check_mark: | Stable Release (GraphQL Query Depth, R2DBC Reactive SQL & Zipkin B3 Tracing) |
| `3.1.x` | :white_check_mark: | Stable Release (HTTP/2 Rapid Reset, Jakarta JSON Parser Bomb & Cloud SDK IMDSv1 SSRF) |
| `3.0.x` | :white_check_mark: | Stable Release (OpenPGP Verifier, JNI Boundary Safety & SecurityManager Migration) |
| `2.9.x` | :white_check_mark: | Stable Release (JFR Telemetry, OAuth 2.1 DPoP Token Binding & Secret Zeroization) |
| `2.8.x` | :white_check_mark: | Stable Release (W3C Distributed Tracing, Kerberos SPNEGO Replay & JCA Provider Integrity) |
| `2.7.x` | :white_check_mark: | Stable Release (Zero-Trust SPIFFE/SPIRE, Netty ByteBuf Leaks & GraalVM Polyglot Isolation) |
| `2.6.x` | :white_check_mark: | Stable Release (Java 25 AOT Cache, Reactive Stream Verifier & HSM PKCS#11 Lifecycle) |
| `2.5.x` | :white_check_mark: | Stable Release (AI/ML Models Deserialization, Post-Quantum Crypto & Dependency Firewall) |
| `2.4.x` | :white_check_mark: | Stable Release (Virtual Threads Race Hazards, OpenRewrite Recipes & Native Memory Safety) |
| `2.3.x` | :white_check_mark: | Stable Release (VEX Attestation, WebAssembly Sandboxing & CI PR Review Bot) |
| `2.2.x` | :white_check_mark: | Stable Release (Distributed CI Cache, Exploit Verification PoCs & eBPF Observability) |
| `2.1.x` | :white_check_mark: | Stable Release (Kotlin AST, Android Security, Cloud Microservices Taint, Fuzzing Corpus) |
| `2.0.x` | :white_check_mark: | Stable Release (Worker Pool, Advisory Stream, Monorepo Graph, SARIF Suppression) |
| `1.2.x` | :white_check_mark: | Stable Release (LSP v3.17 Daemon, Automated Remediation Generator) |
| `1.1.x` | :white_check_mark: | Maintenance Release (Quarkus/Micronaut Native, Gadget Chains, SHA-256 AST Cache) |
| `1.0.x` | :white_check_mark: | Maintenance Release (Pure Java AST, Spring/Jakarta Taint, SCA) |
| `< 1.0.0` | :x: | Deprecated Pre-releases |

---

## Reporting a Vulnerability

The security and integrity of `java-vulncore` are paramount. If you discover a security vulnerability or bypass in the taint engine, Java parser, or security detection rules:

1. **Do NOT open a public GitHub issue.**
2. Report it privately on GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**.
3. Include:
   - A minimal reproducible Java code sample (`.java`, `pom.xml`, or `build.gradle`).
   - Expected behavior vs. actual behavior (e.g., false negative bypass or parser crash).
   - Any proposed patch or rule enhancement.

We will acknowledge receipt within 24 hours and coordinate a coordinated disclosure timeline.
