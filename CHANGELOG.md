# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [3.13.0] - 2026-11-11

### Added
- **Apache Pinpoint & SkyWalking APM Agent Bytecode Instrumentation & Class Injection Auditor (`ApmSecurityAuditor`)**:
  - High-precision static AST and APM configuration inspector (`src/apm/apm_security_auditor.mjs`):
    - `APM-SEC-001` (CWE-94 / Severity: CRITICAL): Unvalidated Dynamic Bytecode Injection into Bootstrap Classloaders. Detects `Instrumentation.appendToBootstrapClassLoaderSearch()`, `redefineClasses()`, `retransformClasses()`, and ByteBuddy `AgentBuilder` bootstrap classloader mutations without bytecode verification or class allowlist enforcement.
    - `APM-SEC-002` (CWE-347 / Severity: HIGH): Missing Signature Verification on Dynamically Attached Java Agent JARs. Detects `VirtualMachine.attach()` and `loadAgent()` invocations lacking digital signature (`CodeSigner`, `JarFile.getCertificates()`) or SHA-256 digest checks.
    - `APM-SEC-003` (CWE-532 / Severity: HIGH): Sensitive HTTP Header and SQL Parameter Exfiltration in Distributed Trace Spans Without Masking. Detects unmasked tagging of sensitive headers (`Authorization`, `Cookie`, `X-Api-Key`), credentials, or raw SQL bind parameters in SkyWalking `TraceContext` / `ContextManager` or `agent.config` without masking filters.
    - `APM-SEC-004` (CWE-306 / Severity: HIGH): Unauthenticated gRPC/REST Collector Reporting Endpoints. Detects `ManagedChannelBuilder.usePlaintext()`, plaintext HTTP collector URLs, disabled TLS (`agent.force_tls=false`), or missing authentication tokens in `skywalking-agent.config` / `pinpoint.config`.
  - CLI flags: `--audit-apm`, `--apm-report <file>`. Programmatic `ApmSecurityAuditor` API.
- **Presto & Trino Distributed Query Engine Session Property Injection & Catalog Escape Verifier (`TrinoSecurityVerifier`)**:
  - High-precision static AST and Trino/Presto configuration inspector (`src/trino/trino_security_verifier.mjs`):
    - `TRINO-SEC-001` (CWE-285 / Severity: CRITICAL): Unvalidated Session Property Injection in Presto/Trino Client Sessions. Detects unvalidated dynamic calls to `setSessionProperty()`, `withSessionProperty()`, or `withExtraCredential()` without strict property allowlist checks.
    - `TRINO-SEC-002` (CWE-89 / Severity: HIGH): Raw SQL Query String Interpolation in Dynamic Catalog/Schema Queries. Detects dynamic SQL string concatenation or Kotlin template interpolation passed to `TrinoClient.execute()`, `StatementClient`, or `PrestoConnection` instead of parameterized `PreparedStatement` bindings.
    - `TRINO-SEC-003` (CWE-306 / Severity: HIGH): Unauthenticated Native Coordinator HTTP Endpoints Missing OAuth2/Kerberos Authentication. Detects plaintext `http://` Trino/Presto coordinator URIs, `http-server.https.enabled=false`, or `http-server.authentication.type=none` in `config.properties`.
    - `TRINO-SEC-004` (CWE-400 / Severity: HIGH): Unconstrained Memory Query Allocations Causing Cluster-Wide Spill-to-Disk OOM. Detects excessive memory settings (`query_max_memory` set to `Integer.MAX_VALUE`, `Long.MAX_VALUE`, or `100TB`) risking coordinator and worker node OOM degradation.
  - CLI flags: `--audit-trino`, `--trino-report <file>`. Programmatic `TrinoSecurityVerifier` API.
- **Eclipse Mosquitto & HiveMQ MQTT Client Broker Session Hijacking & Payload Injection Verifier (`MqttSecurityVerifier`)**:
  - High-precision static AST and MQTT broker configuration inspector (`src/mqtt/mqtt_security_verifier.mjs`):
    - `MQTT-SEC-001` (CWE-940 / Severity: CRITICAL): Unvalidated Dynamic Topic Filter Injection in MQTT Subscriptions and Publications. Detects dynamic topic string concatenation or interpolation in Eclipse Paho (`subscribe()`, `publish()`) and HiveMQ (`subscribeWith()`, `topicFilter()`) without `MqttTopic.validateTopic()` or wildcard (`+`/`#`) sanitization.
    - `MQTT-SEC-002` (CWE-400 / Severity: HIGH): Insecure Clean Session Flags Causing Offline Queue Memory Exhaustion. Detects `setCleanSession(false)` or `cleanStart(false)` paired with unbounded session expiry intervals or `max-queued-messages` configured as unlimited (`0`/`-1`) in `hivemq.xml`.
    - `MQTT-SEC-003` (CWE-319 / Severity: HIGH): Unencrypted Plaintext Broker Connections (Port 1883 vs 8883/TLS). Detects plaintext `tcp://` port `1883` connections in Java/Kotlin clients, or `listener 1883` without TLS and `allow_anonymous true` in `mosquitto.conf`.
    - `MQTT-SEC-004` (CWE-345 / Severity: MEDIUM): Missing Message Payload Signature/Authentication in Multi-Tenant Broker Fabrics. Detects sensitive control or payment command payloads published over MQTT without cryptographic HMAC signatures or payload encryption.
  - CLI flags: `--audit-mqtt`, `--mqtt-report <file>`. Programmatic `MqttSecurityVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/apm.test.mjs` (15 comprehensive unit & integration tests).
  - Added `tests/trino.test.mjs` (12 comprehensive unit & integration tests).
  - Added `tests/mqtt.test.mjs` (11 comprehensive unit & integration tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-apm`, `--audit-trino`, and `--audit-mqtt` (total 73 CLI tests).
  - Total test suite expanded to **777 tests passing with 100% success rate and 0 failures**.

---

## [3.12.0] - 2026-11-11

### Added
- **Apache Airflow Java Client & Dagster Trigger Dynamic DAG Injection & Remote Execution Auditor (`DagSecurityAuditor`)**:
  - High-precision static AST and Airflow/Dagster configuration inspector (`src/dag/dag_security_auditor.mjs`):
    - `DAG-SEC-001` (CWE-94 / Severity: CRITICAL): Unvalidated Dynamic DAG Run Configuration Injection. Detects raw string concatenation, string formatting, or unvalidated map interpolation in `triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun`, and `runConfigData`, preventing parameter tampering and task code injection in Airflow/Dagster orchestrators.
    - `DAG-SEC-002` (CWE-306 / Severity: HIGH): Missing Airflow Experimental/v1 API Authentication & Unencrypted JWT Transport. Detects usage of deprecated `/api/experimental/` endpoints, plaintext `http://` transport schemes for Airflow/Dagster API endpoints, and `airflow.api.auth.backend.default` or disabled authentication backends in `airflow.cfg`.
    - `DAG-SEC-003` (CWE-502 / Severity: CRITICAL): Untrusted Task Instance XCom Variable Deserialization. Detects `enable_xcom_pickling=true` in Airflow configurations or unvalidated `xcom_pull` / `getXComValue` calls piped into `ObjectInputStream.readObject()` or unvalidated deserializers without type whitelisting.
    - `DAG-SEC-004` (CWE-400 / Severity: HIGH): Unbounded Batch DAG Trigger Thread Pool Exhaustion. Detects batch `triggerDagRun` or `executeRun` calls in unconstrained loops (`for`, `while`, `forEach`) without rate limiting (`RateLimiter`, `Semaphore`), causing scheduler thread starvation and broker overwhelm.
  - CLI flags: `--audit-dag`, `--dag-report <file>`. Programmatic `DagSecurityAuditor` API.
- **Apache Druid & ClickHouse JDBC Dynamic SQL Concatenation & Vector Scan Memory DoS Auditor (`OlapSecurityAuditor`)**:
  - High-precision static AST and Druid/ClickHouse query and configuration inspector (`src/olap/olap_security_auditor.mjs`):
    - `OLAP-SEC-001` (CWE-89 / Severity: CRITICAL): Raw Ingestion Spec & SQL Query Concatenation in Druid / ClickHouse. Detects dynamic SQL string concatenation in `druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()`, and `ClickHouseClient.read()` without prepared parameters, as well as raw JSON string interpolation in Druid `IndexTask` specs.
    - `OLAP-SEC-002` (CWE-400 / Severity: HIGH): Unbounded Vector Query Batch Sizes & Unpaged Segment Scans Memory DoS. Detects missing `LIMIT` clauses on Druid `ScanQuery` builders, excessive `batchSize(> 100000)`, unbounded `maxRowsInMemory(> 500000)`, or JDBC `statement.setMaxRows(Integer.MAX_VALUE)` and excessive `setFetchSize`, preventing driver and historical node OOM crashes.
    - `OLAP-SEC-003` (CWE-306 / Severity: HIGH): Unauthenticated Native Druid Coordinator & Overlord Console Exposure. Detects `druid.escalator.type=noop`, `new NoopEscalator()`, empty or disabled `druid.auth.authenticatorChain`, exposing coordinator and overlord consoles to unauthenticated remote access.
    - `OLAP-SEC-004` (CWE-319 / Severity: HIGH): Missing TLS Encryption on ClickHouse Native TCP/HTTP Ports. Detects ClickHouse JDBC URLs using plaintext HTTP port 8123 or native TCP port 9000, `ssl=false`, `sslmode=none`, or `ClickHouseNode.of("http://...")` without TLS encryption.
  - CLI flags: `--audit-olap`, `--olap-report <file>`. Programmatic `OlapSecurityAuditor` API.
- **OpenSearch & Apache Lucene Custom Tokenizer Bytecode Sandboxing & Regex ReDoS Auditor (`TokenizerSecurityAuditor`)**:
  - High-precision static AST and OpenSearch/Lucene tokenizer and plugin configuration inspector (`src/tokenizer/tokenizer_security_auditor.mjs`):
    - `SEARCH-SEC-005` (CWE-1333 / Severity: HIGH): Catastrophic Backtracking Polynomial ReDoS in Custom Regex Tokenizers. Detects nested quantifiers and exponential backtracking patterns (`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`, `(a|b+)*`) in `PatternTokenizer`, `PatternReplaceCharFilter`, and analyzer configurations.
    - `SEARCH-SEC-006` (CWE-400 / Severity: HIGH): Unconstrained Byte Array Allocations in Custom Lucene TokenFilter Buffers. Detects custom `TokenFilter` or `CharTokenizer` implementations expanding `termAtt.resizeBuffer()` or allocating byte/char buffers without bounds checks or `DEFAULT_MAX_TOKEN_LENGTH` guards.
    - `SEARCH-SEC-007` (CWE-693 / Severity: CRITICAL): Custom Plugin Classloading Escapes Bypassing OpenSearch Java Security Manager. Detects `AccessController.doPrivileged()` with unrestricted permissions, custom `URLClassLoader` creation, or permissive `plugin-security.policy` definitions in OpenSearch plugins.
    - `SEARCH-SEC-008` (CWE-306 / Severity: HIGH): Unauthenticated OpenSearch Cluster Transport Coordinator Communication. Detects `plugins.security.disabled: true` or `plugins.security.ssl.transport.enabled: false` in `opensearch.yml` or cluster configurations.
  - CLI flags: `--audit-tokenizer`, `--tokenizer-report <file>`. Programmatic `TokenizerSecurityAuditor` API.
- **Test Suite Expansion**:
  - Added `tests/dag.test.mjs` (16 comprehensive unit & integration tests).
  - Added `tests/olap.test.mjs` (21 comprehensive unit & integration tests).
  - Added `tests/tokenizer.test.mjs` (24 comprehensive unit & integration tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-dag`, `--audit-olap`, and `--audit-tokenizer` (total 70 CLI tests).
  - Total test suite expanded to **736 tests passing with 100% success rate and 0 failures**.

---

## [3.11.0] - 2026-11-11

### Added
- **Apache Kafka Streams & Debezium CDC Schema Registry Poisoning & Avro Deserialization Auditor (`KafkaStreamAuditor`)**:
  - High-precision static AST and Kafka/Schema Registry configuration inspector (`src/kafka/kafka_stream_auditor.mjs`):
    - `KAFKA-SEC-001` (CWE-502 / Severity: CRITICAL): Untrusted Schema Registry Poisoning & Avro/Protobuf Reflection Deserialization. Detects `KafkaAvroDeserializer` or `GenericDatumReader` configured with `specific.avro.reader=false` with untrusted payloads, dynamic schema evolution without schema registry subject validation, and `auto.register.schemas` enabled on consumers.
    - `KAFKA-SEC-002` (CWE-306 / Severity: HIGH): Missing Broker & Schema Registry mTLS / SASL Authentication. Detects Kafka clients, streams topologies, or Debezium CDC connectors configured with `security.protocol=PLAINTEXT`, missing SASL mechanisms, plaintext HTTP Schema Registry endpoints (`http://` instead of `https://`), or disabled SSL hostname verification (`ssl.endpoint.identification.algorithm=""`).
    - `KAFKA-SEC-003` (CWE-312 / Severity: HIGH): Plaintext State Store Changelog Topic Exposure for Sensitive Data. Detects Kafka Streams state stores (`Materialized.as()`, `Stores.persistentKeyValueStore()`) containing sensitive tokens, passwords, payment info, or PII configured with unencrypted changelog topics.
    - `KAFKA-SEC-004` (CWE-400 / Severity: HIGH): Unbounded RocksDB & Window Retention State Store Resource Exhaustion. Detects Kafka Streams windowed aggregations without bounded retention/grace periods (`TimeWindows.ofSizeWithNoGrace()`), missing `statestore.cache.max.bytes`, or custom RocksDB state stores without `RocksDBConfigSetter` memory caps.
  - CLI flags: `--audit-kafka`, `--kafka-report <file>`. Programmatic `KafkaStreamAuditor` API.
- **Jakarta Batch (JSR 352) & Spring Batch Job Parameter Injection & Chunk Commit Auditor (`BatchSecurityAuditor`)**:
  - High-precision static AST and Spring/Jakarta Batch configuration inspector (`src/batch/batch_security_auditor.mjs`):
    - `BATCH-SEC-001` (CWE-89 / Severity: CRITICAL): Dynamic Job Parameter Concatenation in SQL / ItemReader Queries. Detects dynamic concatenation (`+`), `String.format`, or Kotlin string templates interpolating `jobParameters`, `stepExecution`, or user parameters into SQL queries in `JdbcCursorItemReader`, `JdbcPagingItemReader`, `JpaPagingItemReader`, or `SqlPagingQueryProvider` without parameterized bind markers (`?`, `:param`) and `PreparedStatementSetter`.
    - `BATCH-SEC-002` (CWE-400 / Severity: HIGH): Missing Chunk Commit Interval or Unbounded Skip / Retry Limits. Detects `StepBuilder.chunk()` configured with non-positive or excessive commit intervals (`> 10000` or `Integer.MAX_VALUE`), or `faultTolerant()` steps with `skipLimit(Integer.MAX_VALUE)` or retry policies on authentication/security exceptions.
    - `BATCH-SEC-003` (CWE-312 / Severity: HIGH): Unencrypted Sensitive Credential Persistence in Batch Execution Context. Detects passwords, API keys, private tokens, or secret credentials stored in `ExecutionContext` or unencrypted `JobParameters`, which are serialized in plaintext into Spring Batch metadata tables (`BATCH_JOB_EXECUTION_PARAMS`, `BATCH_STEP_EXECUTION_CONTEXT`).
    - `BATCH-SEC-004` (CWE-306 / Severity: HIGH): Unauthenticated Remote Batch Job Launch Endpoint. Detects web controller endpoints (`@RestController`, `@Controller`, `@PostMapping`, `@GetMapping`) that expose `JobLauncher.run()`, `JobOperator.start()`, or `JobOperator.restart()` without method-level security annotations (`@PreAuthorize`, `@Secured`, `@RolesAllowed`).
  - CLI flags: `--audit-batch`, `--batch-report <file>`. Programmatic `BatchSecurityAuditor` API.
- **Apache Iceberg & Delta Lake JVM Table Format Credential Vending & Partition Path Traversal Auditor (`LakeTableAuditor`)**:
  - High-precision static AST and Lakehouse catalog configuration inspector (`src/lake/lake_table_auditor.mjs`):
    - `LAKE-SEC-001` (CWE-798 / Severity: CRITICAL): Static Cloud Storage Credential Leak in Table Metadata / Catalog Properties. Detects hardcoded AWS access/secret keys, session tokens, Azure storage account keys, or GCS credentials in Iceberg `CatalogProperties`, `TableMetadata`, Hadoop configuration (`fs.s3a.secret.key`), or Delta Lake Spark configs.
    - `LAKE-SEC-002` (CWE-22 / Severity: HIGH): Unvalidated Table Location Override / Partition Spec Path Traversal. Detects unvalidated path traversal (`../` or unvalidated concatenation) in table locations (`setLocation()`, `DeltaTable.forPath()`), custom partition spec paths, or data file locations without path normalization.
    - `LAKE-SEC-003` (CWE-306 / Severity: HIGH): Unencrypted HTTP / Unauthenticated REST Catalog & Disabled Token Vending. Detects Apache Iceberg `RESTCatalog` configured with plaintext `http://` endpoint URIs, disabled OAuth2 token vending or missing Bearer credentials, or disabled SSL certificate verification (`rest.client.ssl.insecure=true`).
    - `LAKE-SEC-004` (CWE-400 / Severity: HIGH): Unconstrained Snapshot Time-Travel Scans & Missing Metadata Retention. Detects unconstrained snapshot scans (`table.newScan().asOfTime()`, `snapshotId()`, or Delta `versionAsOf`) without partition filters or projection limits, and missing metadata expiration policies.
  - CLI flags: `--audit-lake`, `--lake-report <file>`. Programmatic `LakeTableAuditor` API.
- **Test Suite Expansion**:
  - Added `tests/kafka.test.mjs` (10 comprehensive unit tests).
  - Added `tests/batch.test.mjs` (9 comprehensive unit tests).
  - Added `tests/lake.test.mjs` (8 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-kafka`, `--audit-batch`, and `--audit-lake` (total 67 CLI tests).
  - Total test suite expanded to 672 tests passing with 100% success rate and 0 failures.

---

## [3.10.0] - 2026-11-11

### Added
- **Envoy & Spring Cloud Gateway Route Filter Injection & Header Smuggling Auditor (`GatewaySecurityAuditor`)**:
  - High-precision static AST and YAML/properties gateway route inspector (`src/gateway/gateway_security_auditor.mjs`):
    - `GATEWAY-SEC-001` (CWE-94 / Severity: CRITICAL): Dynamic Gateway Route Definition Injection. Detects Spring Cloud Gateway `RouteLocatorBuilder` `.uri(...)` destinations, Envoy Java control plane `Route.newBuilder()` / `RouteAction` host or prefix rewrites, and YAML/properties route templates constructed from untrusted inputs or expressions (`${...}`, `#{...}`), preventing SSRF and backend pivoting.
    - `GATEWAY-SEC-002` (CWE-444 / Severity: HIGH): HTTP Hop-by-Hop Header Smuggling & Insecure Proxy Forwarding. Detects gateway filters forwarding or preserving hop-by-hop headers (`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`), `PreserveHostHeader` / `use_remote_address: false`, or untrusted `X-Forwarded-*` headers without `trusted-proxies` CIDR validation.
    - `GATEWAY-SEC-003` (CWE-400 / Severity: HIGH): Missing Gateway Route Rate Limiter Filter & Backend Starvation. Detects Spring Cloud Gateway `RouteLocator` route builders and YAML/properties route entries configured without a `RequestRateLimiter` or token-bucket filter.
    - `GATEWAY-SEC-004` (CWE-942 / Severity: HIGH): Insecure Gateway CORS Ingress Configuration & Wildcard Origin Reflection. Detects global and route-level CORS rules enabling wildcard origins (`*`) alongside `allowCredentials(true)` or reflecting untrusted `Origin` request headers.
  - CLI flags: `--audit-gateway`, `--gateway-report <file>`. Programmatic `GatewaySecurityAuditor` API.
- **Quarkus & Helidon MicroProfile Fault Tolerance Timeout & Thread Bulkhead Leak Verifier (`FaultToleranceVerifier`)**:
  - High-precision static AST and MicroProfile Fault Tolerance inspector (`src/fault/fault_tolerance_verifier.mjs`):
    - `FAULT-SEC-001` (CWE-755 / Severity: HIGH): Missing Fallback Method or Raw Exception Leakage. Detects `@Fallback` annotations lacking `fallbackMethod` or `FallbackHandler`, and inspects fallback methods and Helidon `.fallback(...)` / `.addFallback(...)` handlers for raw `getMessage()`, `getStackTrace()`, `printStackTrace()`, or unhandled exception re-throws.
    - `FAULT-SEC-002` (CWE-400 / Severity: HIGH): Thread Pool Bulkhead Queue Exhaustion Without Rejection Handler. Detects `@Bulkhead` configurations with `waitingTaskQueue > 1000`, `@Asynchronous` + `@Bulkhead` lacking bounded `waitingTaskQueue`, Helidon `Bulkhead.builder().queueLength(> 1000)` without rejection fallbacks, and excessive MicroProfile queue limits.
    - `FAULT-SEC-003` (CWE-390 / Severity: HIGH): Infinite or Unbounded Retry Loops on Security Authorization Failures. Detects `@Retry` annotations on security-sensitive methods (`authenticate`, `login`, `validateToken`, `authorize`, `checkPermission`, `verifySignature`) missing `abortOn`, and infinite/excessive retry limits (`maxRetries = -1` or `> 100`).
    - `FAULT-SEC-004` (CWE-117 / Severity: MEDIUM): Unbounded Circuit Breaker Metrics Tag & Telemetry Cardinality Injection. Detects untrusted client request data interpolated into `@CircuitBreaker` / `@CircuitBreakerName` names or telemetry `.tag()` / `.withTag()` calls causing Prometheus/Micrometer cardinality explosion.
  - CLI flags: `--audit-fault`, `--fault-report <file>`. Programmatic `FaultToleranceVerifier` API.
- **Apache Geode & GemFire Distributed Lock Eviction & Cache Injection Auditor (`GeodeSecurityAuditor`)**:
  - High-precision static AST and cache configuration inspector (`src/geode/geode_security_auditor.mjs`):
    - `GEODE-SEC-001` (CWE-89 / Severity: CRITICAL): Raw OQL String Concatenation Injection. Detects dynamic OQL query construction via string concatenation or interpolation in `QueryService.newQuery()`, `Region.query()`, `GemfireTemplate.query()`, and Spring Data Geode `@Query` annotations instead of positional bind parameters (`$1`, `$2`).
    - `GEODE-SEC-002` (CWE-306 / Severity: HIGH): Unauthenticated Geode JMX Management Console Exposure. Detects `jmx-manager=true` in `geode.properties` / `gemfire.properties` or Java `CacheFactory` / `ServerLauncher` / `LocatorLauncher` builders without `jmx-manager-ssl-enabled=true` and `security-manager` authentication.
    - `GEODE-SEC-003` (CWE-319 / Severity: HIGH): Missing In-Transit SSL/TLS Encryption Across Cluster Locators & Peers. Detects `ssl-enabled-components=none` or partial cluster/locator/server coverage, deprecated `ssl-protocols` (`SSLv3`, `TLSv1`, `TLSv1.0`, `TLSv1.1`), and cluster locator configurations omitting TLS.
    - `GEODE-SEC-004` (CWE-667 / Severity: HIGH): Unconstrained Distributed Lock Leasing Without Release Watchdog. Detects `DistributedLockService.lock()` / `lockInterruptibly()` invoked with `-1` indefinite timeouts or missing lease timeout bounds, and unbounded `Region.getDistributedLock()` lock acquisitions.
  - CLI flags: `--audit-geode`, `--geode-report <file>`. Programmatic `GeodeSecurityAuditor` API.
- **Test Suite Expansion**:
  - Added `tests/gateway.test.mjs` (18 comprehensive unit tests).
  - Added `tests/fault.test.mjs` (21 comprehensive unit tests).
  - Added `tests/geode.test.mjs` (20 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-gateway`, `--audit-fault`, and `--audit-geode` (total 64 CLI tests).
  - Total test suite expanded to 642 tests passing with 100% success rate and 0 failures.

---

## [3.9.0] - 2026-11-10

### Added
- **Apache Flink & Spark Streaming State Store Deserialization & Checkpoint Tampering Auditor (`StreamSecurityAuditor`)**:
  - High-precision static AST and streaming state backend inspector (`src/stream/stream_security_auditor.mjs`):
    - `STREAM-SEC-001` (CWE-502 / Severity: CRITICAL): Unsafe Kryo / Java Serialization in State Backend. Detects state backends or streaming execution environments configured with generic Java serialization or unconstrained Kryo serialization without type registration (`enableGenericTypes()`, `setRegistrationRequired(false)`, `registerTypeWithKryoSerializer` with `JavaSerializer`), allowing arbitrary class instantiation and remote code execution during state restoration.
    - `STREAM-SEC-002` (CWE-312 / Severity: HIGH): Unencrypted Streaming State Store Checkpoints & Savepoints. Detects Flink checkpoints (`setCheckpointStorage`) or Spark streaming state directories stored on plaintext filesystems or object storage lacking server-side encryption (SSE) or in-transit TLS.
    - `STREAM-SEC-003` (CWE-94 / Severity: HIGH): Unvalidated State Evolution & Schema Migration Injection. Detects custom `TypeSerializerSnapshot` or `StateStoreProvider` implementations performing dynamic reflection or arbitrary class loading (`Class.forName`) during state schema evolution without class allowlists.
    - `STREAM-SEC-004` (CWE-400 / Severity: HIGH): Unbounded RocksDB Native Memory Allocation DoS. Detects `EmbeddedRocksDBStateBackend` instantiated without managed memory or bounded block cache configurations, allowing unconstrained off-heap memory consumption and JVM SIGKILL eviction.
  - CLI flags: `--audit-stream`, `--stream-report <file>`. Programmatic `StreamSecurityAuditor` API.
- **MinIO & AWS S3 Java SDK Presigned URL Exfiltration & Insecure Object ACL Auditor (`S3SecurityAuditor`)**:
  - High-precision static AST and S3 configuration inspector (`src/s3/s3_security_auditor.mjs`):
    - `S3-SEC-001` (CWE-613 / Severity: HIGH): Excessive Presigned URL Expiration Lifetime or Permissive Method. Detects S3 presigned URLs generated with expiration lifetimes exceeding 1 hour (3600 seconds) or permissive HTTP methods (PUT/DELETE) without restricted scope, increasing the exposure window for unauthorized data retrieval or object overwrite.
    - `S3-SEC-002` (CWE-732 / Severity: CRITICAL): Insecure S3 Object ACL Granting Public Read/Write Access. Detects S3 putObject requests or ACL assignments using PublicRead, PublicReadWrite, or AuthenticatedRead canned ACLs (`ObjectCannedACL.PUBLIC_READ`), exposing private storage assets to unauthenticated internet access.
    - `S3-SEC-003` (CWE-311 / Severity: HIGH): Missing Server-Side Encryption (SSE-S3 / SSE-KMS) Enforcement. Detects S3 upload operations (`PutObjectRequest`) missing server-side encryption headers (`aws:kms` or `AES256`), storing objects in cleartext at rest.
    - `S3-SEC-004` (CWE-22 / Severity: HIGH): Unvalidated S3 Object Key Path Traversal & Overwrite Hazard. Detects S3 object keys constructed via dynamic string concatenation with untrusted input without path sanitization (e.g. key containing `../` or unvalidated filename), allowing directory traversal or unauthorized object overwrite.
  - CLI flags: `--audit-s3`, `--s3-report <file>`. Programmatic `S3SecurityAuditor` API.
- **Apache Pulsar & RabbitMQ Dead Letter Queue (DLQ) Poison Pill & Replay Storm Verifier (`QueueSecurityVerifier`)**:
  - High-precision static AST and message broker queue configuration auditor (`src/queue/queue_security_verifier.mjs`):
    - `QUEUE-SEC-001` (CWE-835 / Severity: HIGH): Consumer Poison Pill Infinite Redelivery Loop. Detects messaging consumers (Pulsar/RabbitMQ) without a dead-letter policy or configuring `basicReject` with `requeue=true` in exception handlers, causing infinite message redelivery loops and CPU/IO starvation.
    - `QUEUE-SEC-002` (CWE-400 / Severity: HIGH): Missing DLQ Message Retention Limits & Broker Storage Exhaustion. Detects dead-letter queues (DLQ) or dead-letter topics created without explicit TTL (`x-message-ttl`), max-length (`x-max-length`), or retention size policies, causing permanent disk fill and broker outages.
    - `QUEUE-SEC-003` (CWE-294 / Severity: HIGH): Message Replay Storm Hazard Without Idempotent Deduplication. Detects message consumer listener handlers processing financial, transactional, or stateful messages without an idempotency key verification cache or deduplication guard against burst replay attacks.
    - `QUEUE-SEC-004` (CWE-319 / Severity: HIGH): Unencrypted Sensitive Payload Forwarding to Dead Letter Queue. Detects dead-letter recovery handlers routing raw unencrypted message bodies containing sensitive fields (passwords, tokens, PII) directly to unencrypted error topics or logging raw payload bytes.
  - CLI flags: `--audit-queue`, `--queue-report <file>`. Programmatic `QueueSecurityVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/stream.test.mjs` (12 comprehensive unit tests).
  - Added `tests/s3.test.mjs` (11 comprehensive unit tests).
  - Added `tests/queue.test.mjs` (11 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-stream`, `--audit-s3`, and `--audit-queue` (total 61 CLI tests).
  - Total test suite expanded to 580 tests passing with 100% success rate and 0 failures.

---

## [3.8.0] - 2026-11-10

### Added
- **Temporal & Camunda BPMN Workflow State Tampering & Signal Injection Auditor (`WorkflowSecurityAuditor`)**:
  - High-precision static AST and workflow definition auditor (`src/workflow/workflow_security_auditor.mjs`):
    - `WORKFLOW-SEC-001` (CWE-94 / Severity: CRITICAL): Dynamic Workflow Signal & Query Injection. Detects dynamic signal or query execution where signal names, queries, or event correlation keys are constructed from untrusted inputs without validation, allowing arbitrary workflow state tampering and unauthorized execution.
    - `WORKFLOW-SEC-002` (CWE-306 / Severity: HIGH): Unauthenticated Workflow Cluster Transport Missing TLS. Detects Temporal `WorkflowServiceStubs` or Camunda/Zeebe client connections configured with plaintext transport (`usePlaintext`) or missing mutual TLS (mTLS) certificate verification.
    - `WORKFLOW-SEC-003` (CWE-400 / Severity: HIGH): Unbounded Workflow History Event Cardinality & Loop DoS. Detects workflow execution loops lacking `Workflow.continueAsNew()`, unconstrained timer allocations, or unbounded child workflow fan-out, leading to event history exceeding maximum cardinality (50,000 events) and worker host crash.
    - `WORKFLOW-SEC-004` (CWE-502 / Severity: HIGH): Untrusted Payload DataConverter Deserialization Without Allowlist. Detects custom Temporal `DataConverter`, `JacksonJsonDataConverter`, or Camunda Spin object serializers configured with permissive polymorphic typing or missing class allowlists.
  - CLI flags: `--audit-workflow`, `--workflow-report <file>`. Programmatic `WorkflowSecurityAuditor` API.
- **Apache Ignite & Hazelcast In-Memory Data Grid (IMDG) Remote Code Execution & Cleartext Cache Verifier (`ImdgSecurityVerifier`)**:
  - High-precision static AST and cluster configuration inspector (`src/imdg/imdg_security_verifier.mjs`):
    - `IMDG-SEC-001` (CWE-94 / Severity: CRITICAL): Insecure Peer Class Loading Remote Code Execution. Detects peer class loading enabled in Apache Ignite (`setPeerClassLoadingEnabled(true)`) or Hazelcast `UserCodeDeploymentConfig` enabled without restrictions, allowing remote cluster nodes or rogue clients to load and execute arbitrary bytecode.
    - `IMDG-SEC-002` (CWE-319 / Severity: HIGH): Missing In-Transit TLS Cluster & Client Encryption. Detects IMDG cluster member communication or client connector initialized without TLS encryption (`SslContextFactory` omitted or `SSLConfig` disabled).
    - `IMDG-SEC-003` (CWE-798 / Severity: HIGH): Hardcoded Cluster Credentials & Static Discovery Joins. Detects hardcoded default cluster names or passwords (e.g. `dev`/`dev-pass`, `ignite`/`ignite` in `SimpleAuthenticationProcessor` or `GroupConfig`) and static unverified IP discovery lists.
    - `IMDG-SEC-004` (CWE-306 / Severity: MEDIUM): Unauthenticated Management Center & REST Endpoint Exposure. Detects Hazelcast `ManagementCenterConfig` or Ignite REST/Jetty HTTP connector configured over unencrypted HTTP (`http://`) or enabled without authentication credentials.
  - CLI flags: `--audit-imdg`, `--imdg-report <file>`. Programmatic `ImdgSecurityVerifier` API.
- **Neo4j & Apache TinkerPop Gremlin Graph Query Injection & Traversal Bomb Auditor (`GraphSecurityAuditor`)**:
  - High-precision static AST and query builder auditor (`src/graph/graph_security_auditor.mjs`):
    - `GRAPH-SEC-001` (CWE-89 / Severity: CRITICAL): Raw Cypher & Gremlin Graph Query String Injection. Detects raw Cypher or Gremlin query strings constructed via dynamic string concatenation (`session.run`, `tx.run`, `client.submit`) instead of parameterized query maps or Gremlin Bytecode bindings.
    - `GRAPH-SEC-002` (CWE-400 / Severity: HIGH): Unbounded Graph Traversal Depth & Combinatorial Explosion DoS. Detects variable-length Cypher relationship patterns without upper hop boundaries (e.g. `()-[:REL*]->()` or `[:REL*1..]`) or Gremlin `repeat()` steps without `.times(N)` or `.limit(N)`.
    - `GRAPH-SEC-003` (CWE-319 / Severity: HIGH): Missing Bolt Protocol TLS Encryption & Insecure Trust Strategy. Detects Neo4j Java Driver configured with `withoutEncryption()`, `TrustStrategy.trustAllCertificates()`, or unencrypted `bolt://` scheme.
    - `GRAPH-SEC-004` (CWE-250 / Severity: HIGH): Unrestricted APOC Procedure Execution & Sandbox Escape. Detects invocations of dangerous APOC utility procedures (`apoc.export.*`, `apoc.import.*`, `apoc.cypher.runMany`) or `neo4j.conf` with `dbms.security.procedures.unrestricted=apoc.*`.
  - CLI flags: `--audit-graph`, `--graph-report <file>`. Programmatic `GraphSecurityAuditor` API.
- **Test Suite Expansion**:
  - Added `tests/workflow.test.mjs` (9 comprehensive unit tests).
  - Added `tests/imdg.test.mjs` (8 comprehensive unit tests).
  - Added `tests/graph.test.mjs` (11 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-workflow`, `--audit-imdg`, and `--audit-graph` (total 58 CLI tests).
  - Total test suite expanded to 540 tests passing with 100% success rate and 0 failures.

---

## [3.7.0] - 2026-11-10

### Added
- **Apache Camel & Spring Integration Dynamic Endpoint Route Injection & Header Tampering Auditor (`CamelSecurityAuditor`)**:
  - High-precision static AST and Camel/Spring Integration configuration auditor (`src/camel/camel_security_auditor.mjs`):
    - `CAMEL-SEC-001` (CWE-94 / Severity: CRITICAL): Dynamic Recipient List & Endpoint Route Injection. Detects dynamic route construction and recipient list resolution using unvalidated user input or expressions (`toD`, `recipientList`, `createEndpoint`, `sendBodyAndHeader`), allowing arbitrary endpoint protocol execution (`file:`, `exec:`, `http:` SSRF, etc.).
    - `CAMEL-SEC-002` (CWE-644 / Severity: HIGH): Camel Message Header Injection & Routing Slip Tampering. Detects untrusted or unsanitized user inputs assigned to sensitive Camel headers (`Exchange.HTTP_URI`, `CamelHttpUri`, `CamelRecipientList`, `CamelVelocityTemplate`, `CamelFileName`) or Spring Integration headers, enabling routing slip override and header smuggling.
    - `CAMEL-SEC-003` (CWE-502 / Severity: HIGH): Unsafe DataFormat Deserialization Without Type Filter. Detects unmarshaling with insecure XML/JSON data formats (`unmarshal().xstream()`, `unmarshal().jacksonXml()`, `unmarshal().jaxb()`) or Spring Integration `UnmarshallingTransformer` without class whitelist permissions or type filter restrictions.
    - `CAMEL-SEC-004` (CWE-306 / Severity: MEDIUM): Unauthenticated Plaintext Broker Endpoint Transport. Detects external broker endpoints (ActiveMQ, JMS, Kafka, MQTT) configured over cleartext transport (`tcp://` without SSL/TLS) or with unauthenticated/anonymous access in code or application properties.
  - CLI flags: `--audit-camel`, `--camel-report <file>`. Programmatic `CamelSecurityAuditor` API.
- **Micronaut Security & Keycloak OIDC Token Exfiltration & Replay Attack Verifier (`OidcSecurityVerifier`)**:
  - High-precision static AST and Micronaut Security/Keycloak OIDC configuration auditor (`src/oidc/oidc_security_verifier.mjs`):
    - `OIDC-SEC-001` (CWE-613 / Severity: HIGH): Missing or Excessive Token Expiration Clock Skew. Detects token expiration validation disabled (`validateExpiration(false)`, `verifyExpiration=false`) or excessive clock skew tolerance (> 300s) in Micronaut Security or Keycloak token validators, allowing expired or revoked JWT tokens to be accepted.
    - `OIDC-SEC-002` (CWE-347 / Severity: CRITICAL): Insecure JWS none Algorithm & Disabled Signature Verification. Detects acceptance of unsigned tokens via `JWSAlgorithm.NONE`, `algorithms.add("none")`, or `micronaut.security.token.jwt.signatures.none.enabled=true`, allowing adversaries to forge valid arbitrary identity tokens.
    - `OIDC-SEC-003` (CWE-294 / Severity: HIGH): Insecure Refresh Token Rotation & Missing Replay Revocation. Detects missing refresh token one-time-use invalidation (`duplicate-revocation=false`, `revokeRefreshTokenOnUse=false`), enabling stolen refresh tokens to be replayed without triggering automated family revocation.
    - `OIDC-SEC-004` (CWE-942 / Severity: HIGH): Permissive CORS Allow-Origin on OAuth Callback Endpoint. Detects wildcard or reflective CORS allow-origin (`@CrossOrigin(origins = "*")`) configured on OIDC authentication callback endpoints, risking authorization code and token exfiltration by malicious third-party origins.
  - CLI flags: `--audit-oidc`, `--oidc-report <file>`. Programmatic `OidcSecurityVerifier` API.
- **Apache Solr & Elasticsearch Lucene Query Injection & Script Score RCE Verifier (`SearchSecurityVerifier`)**:
  - High-precision static AST and search client configuration auditor (`src/search/search_security_verifier.mjs`):
    - `SOLR-SEC-001` (CWE-89 / Severity: HIGH): Raw Lucene Query Syntax Injection. Detects raw user input concatenated directly into `SolrQuery` or Elasticsearch `queryStringQuery` without escaping via `ClientUtils.escapeQueryChars()`, enabling Lucene query syntax injection, boolean manipulation, and unauthorized index exfiltration.
    - `SOLR-SEC-002` (CWE-94 / Severity: CRITICAL): Dynamic Painless Script Score Remote Code Execution. Detects dynamic user input interpolated directly into inline Painless script source code (`new Script("..." + input)`) instead of utilizing parameterized params maps, leading to Painless script injection and arbitrary JVM execution.
    - `SOLR-SEC-003` (CWE-400 / Severity: MEDIUM): Unconstrained Deep Pagination Memory & Cluster DoS. Detects unbounded deep pagination (`setRows(Integer.MAX_VALUE)`, or `from + size > 10,000`) in Solr or Elasticsearch without using `search_after`, Point-In-Time (PIT), or `CursorMark`, leading to heap exhaustion and cluster node crashing.
    - `SOLR-SEC-004` (CWE-319 / Severity: HIGH): Cleartext HTTP Search Cluster Transport & Missing TLS. Detects Solr or Elasticsearch client initialized with cleartext `http://` scheme (`HttpSolrClient.Builder("http://...")`, `RestClient.builder(new HttpHost("...", 9200, "http"))`) or plaintext cluster URIs in configuration.
  - CLI flags: `--audit-search`, `--search-report <file>`. Programmatic `SearchSecurityVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/camel.test.mjs` (10 comprehensive unit tests).
  - Added `tests/oidc.test.mjs` (9 comprehensive unit tests).
  - Added `tests/search.test.mjs` (7 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-camel`, `--audit-oidc`, and `--audit-search` (total 55 CLI tests).
  - Total test suite expanded to 512 tests passing with 100% success rate and 0 failures.

---

## [3.6.0] - 2026-11-07

### Added
- **Netflix Eureka & Spring Cloud Consul Service Discovery Registry Tampering & MitM Verifier (`EurekaSecurityVerifier`)**:
  - High-precision static AST and service discovery configuration auditor (`src/eureka/eureka_security_verifier.mjs`):
    - `EUREKA-SEC-001` (CWE-306 / Severity: HIGH): Unauthenticated Service Registry Endpoint Insecure Access. Detects Eureka service URL (`eureka.client.serviceUrl.defaultZone`) or Consul discovery host configured without authentication credentials or ACL tokens (`spring.cloud.consul.discovery.acl-token`), allowing rogue microservices to register unauthorized instances and poison cluster routing.
    - `EUREKA-SEC-002` (CWE-319 / Severity: HIGH): Cleartext HTTP Service Discovery Heartbeat & Missing mTLS Encryption. Detects non-secure port enabled (`nonSecurePortEnabled=true` / `securePortEnabled=false`) or cleartext HTTP scheme in service discovery registration, exposing heartbeats and health check endpoints to adversary eavesdropping.
    - `EUREKA-SEC-003` (CWE-472 / Severity: MEDIUM): Instance Metadata Injection Distributed Service Routing Poisoning. Detects untrusted or unsanitized dynamic user inputs inserted into Eureka/Consul instance metadata map, risking metadata pollution, routing divergence, and client-side load balancer subversion.
    - `EUREKA-SEC-004` (CWE-346 / Severity: MEDIUM): Unvalidated DNS SRV Discovery Resolution & Cache Poisoning Hazard. Detects `useDnsForFetchingServiceUrls` enabled without DNSSEC or TLS verification, exposing microservice discovery resolution to local DNS cache poisoning and malicious registrar hijacking.
  - CLI flags: `--audit-eureka`, `--eureka-report <file>`. Programmatic `EurekaSecurityVerifier` API.
- **Resilience4j & Hystrix Circuit Breaker Fallback Injection & Thread Pool Starvation Auditor (`ResilienceSecurityAuditor`)**:
  - High-precision static AST, Resilience4j, and Hystrix circuit breaker auditor (`src/resilience/resilience_security_auditor.mjs`):
    - `RESIL-SEC-001` (CWE-390 / Severity: HIGH): Silent Circuit Breaker Fallback Swallowing Security Exceptions. Detects circuit breaker fallback methods that return dummy or default responses upon catching security exceptions (e.g. `AccessDeniedException`, `AuthenticationException`, `SecurityException`), effectively bypassing authorization controls during failures.
    - `RESIL-SEC-002` (CWE-400 / Severity: HIGH): Unbounded Bulkhead Thread Pool Queue Capacity Host Starvation. Detects unbounded or excessively large thread pool queue capacity (`queueCapacity >= 10,000` or `Integer.MAX_VALUE`) in Resilience4j `ThreadPoolBulkhead` or Hystrix, risking host memory exhaustion and thread pool starvation under sustained load.
    - `RESIL-SEC-003` (CWE-20 / Severity: MEDIUM): Dynamic User Input in Circuit Breaker Metric Tags Cardinality DoS. Detects dynamic user IDs or request parameters interpolated into circuit breaker metric tags (`Tags.of`) or dynamic circuit breaker naming, causing unbounded heap memory allocation in Micrometer/Prometheus registries.
    - `RESIL-SEC-004` (CWE-400 / Severity: MEDIUM): Missing Retry Randomized Jitter Distributed Thundering Herd DoS. Detects high-frequency retry configurations (`maxAttempts >= 4`) with fixed delay and missing randomized backoff jitter (`ofExponentialRandomBackoff`), causing synchronized thundering herd spikes against upstream services during outages.
  - CLI flags: `--audit-resilience`, `--resilience-report <file>`. Programmatic `ResilienceSecurityAuditor` API.
- **Apache Velocity & FreeMarker Template Engine Sandboxing & Expression Injection Verifier (`TemplateSecurityVerifier`)**:
  - High-precision static AST, Apache Velocity, and FreeMarker template auditor (`src/template/template_security_verifier.mjs`):
    - `TEMPLATE-SEC-001` (CWE-1336 / Severity: CRITICAL): Server-Side Template Injection (SSTI) Dynamic String Evaluation. Detects dynamic template string evaluation via `Velocity.evaluate()`, `velocityEngine.evaluate()`, or FreeMarker `new Template(reader, cfg)` using untrusted or concatenated user input, enabling arbitrary remote code execution (RCE).
    - `TEMPLATE-SEC-002` (CWE-94 / Severity: HIGH): Unsafe FreeMarker TemplateClassResolver Reflection Execution. Detects `TemplateClassResolver.UNRESTRICTED_RESOLVER` or `api_builtin_enabled=true` in FreeMarker configuration, allowing templates to invoke dangerous built-ins (`Execute`, `ObjectConstructor`) and escape the template sandbox.
    - `TEMPLATE-SEC-003` (CWE-22 / Severity: HIGH): Unrestricted Velocity Resource Loader Path Traversal. Detects `file.resource.loader.path` configured with filesystem root (`/`), relative parent directories (`..`), or user-controlled paths, permitting arbitrary server file disclosure through `#include` or `#parse` directives.
    - `TEMPLATE-SEC-004` (CWE-79 / Severity: MEDIUM): Missing Auto-Escaping Directive / Disabled Output Encoding. Detects FreeMarker auto-escaping policy disabled (`DISABLE_AUTO_ESCAPING_POLICY`) or missing `HTMLOutputFormat` configuration, permitting cross-site scripting (XSS) when rendering dynamic template variables in web pages.
  - CLI flags: `--audit-template`, `--template-report <file>`. Programmatic `TemplateSecurityVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/eureka.test.mjs` (7 comprehensive unit tests).
  - Added `tests/resilience.test.mjs` (7 comprehensive unit tests).
  - Added `tests/template.test.mjs` (7 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-eureka`, `--audit-resilience`, and `--audit-template` (total 52 CLI tests).
  - Total test suite expanded to 483 tests passing with 100% success rate and 0 failures.

---

## [3.5.0] - 2026-11-07

### Added
- **HashiCorp Vault Java Driver & Transit Secret Engine Token Revocation & Plaintext Leaks Verifier (`VaultSecurityVerifier`)**:
  - High-precision static AST and Vault configuration auditor (`src/vault/vault_security_verifier.mjs`):
    - `VAULT-SEC-001` (CWE-798 / Severity: CRITICAL): Hardcoded HashiCorp Vault Root / Admin Token. Detects static or hardcoded Vault root/admin tokens (e.g. `s.***`, `hvs.***`, `root`, or static credentials assigned to `spring.cloud.vault.token`, `vault.token`, or `VaultToken.of()`) in configuration or source code, allowing unauthorized access to enterprise secrets.
    - `VAULT-SEC-002` (CWE-404 / Severity: HIGH): Missing Secret Lease Renewal Lifecycle Listener. Detects Vault operations using `VaultTemplate`, read/write, or Transit operations without registering a `SecretLeaseEventPublisher` or `LifecycleAwareSessionManager`, or explicitly disabling lifecycle renewal (`spring.cloud.vault.config.lifecycle.enabled=false`), risking service outage or secret expiration.
    - `VAULT-SEC-003` (CWE-532 / Severity: HIGH): Unencrypted Plaintext Transit Secret Logging or Stringification. Detects Transit Secret Engine decrypted plaintext (`Plaintext.of()`, `plaintext.asString()`, `decrypt()`) passed directly into log statements (`logger.info`, `logger.debug`, `System.out.println`) or stored in unzeroized immutable strings.
    - `VAULT-SEC-004` (CWE-295 / Severity: MEDIUM): Insecure TLS Certificate Verification Disabled in Vault Client. Detects Vault client builder or configuration disabling SSL verification (`ssl.verify=false`, `SslConfiguration.unverified()`, `ssl.trust-store=null`, `insecureSsl=true`), exposing Vault API communication and credentials to man-in-the-middle interception.
  - CLI flags: `--audit-vault`, `--vault-report <file>`. Programmatic `VaultSecurityVerifier` API.
- **Apache Cassandra & ScyllaDB CQL Injection & Unbounded Partition Key Range Scan Auditor (`CassandraSecurityAuditor`)**:
  - High-precision static AST, Datastax Java Driver, and Spring Data Cassandra auditor (`src/cassandra/cassandra_security_auditor.mjs`):
    - `CASS-SEC-001` (CWE-89 / Severity: CRITICAL): Cassandra / ScyllaDB CQL Injection via Dynamic String Concatenation. Detects dynamic string concatenation, format strings, or unescaped variables passed directly to `SimpleStatement.newInstance()`, `session.execute()`, or `cqlTemplate` methods without prepared statements or bind markers (`?` or `:param`), allowing CQL injection attacks.
    - `CASS-SEC-002` (CWE-400 / Severity: HIGH): Cassandra ALLOW FILTERING Full Cluster Partition Scan Denial-of-Service. Detects CQL queries with `ALLOW FILTERING` in production statements, forcing full-cluster non-indexed partition scans that exhaust coordinator memory and cause cluster-wide node starvation.
    - `CASS-SEC-003` (CWE-319 / Severity: MEDIUM): Missing Client-to-Node TLS Encryption in Cassandra Driver. Detects Cassandra `CqlSession` or cluster builder initialized without TLS/SSL encryption (missing `withSslContext()`, or `spring.data.cassandra.ssl=false` / `advanced.ssl-engine-factory` disabled in configuration), exposing CQL wire protocol to network interception.
    - `CASS-SEC-004` (CWE-770 / Severity: HIGH): Unpaged Unbounded Cassandra Result Set Ingestion and Memory Exhaustion. Detects unpaged or unmetered Cassandra result set fetching (e.g. calling `resultSet.all()` synchronously, `setPageSize(Integer.MAX_VALUE)`, or missing reactive backpressure limits), causing JVM OutOfMemoryError under large partition sizes.
  - CLI flags: `--audit-cassandra`, `--cassandra-report <file>`. Programmatic `CassandraSecurityAuditor` API.
- **Apache Shiro & Spring Security Session Hijacking & RememberMe Deserialization Verifier (`ShiroSecurityVerifier`)**:
  - High-precision static AST, Apache Shiro, and Spring Security session auditor (`src/shiro/shiro_security_verifier.mjs`):
    - `SHIRO-SEC-001` (CWE-502 / Severity: CRITICAL): Apache Shiro Hardcoded / Default AES RememberMe Cipher Key Deserialization. Detects default or static hardcoded AES RememberMe cipher keys in `CookieRememberMeManager` or configuration (such as `kPH+bIxk5D2deZiIxcaaaA==`, `2AvVhdsgUs0FSA3SDFAdag==`), allowing remote attackers to forge encrypted RememberMe cookies and achieve unauthenticated remote code execution.
    - `SHIRO-SEC-002` (CWE-384 / Severity: HIGH): Session Fixation Vulnerability Missing Session Invalidation on Authentication. Detects session fixation protection disabled (`sessionFixation().none()` in Spring Security) or missing session migration / invalidation upon subject login in Apache Shiro, allowing attackers to hijack authenticated sessions.
    - `SHIRO-SEC-003` (CWE-287 / Severity: HIGH): Apache Shiro URL Path Traversal / Semicolon Authorization Bypass. Detects path matching discrepancies and permissive single-wildcard patterns (e.g. `/admin/*` instead of `/admin/**`) or unnormalized semicolon/traversal paths in Shiro filter chains, allowing authentication and authorization bypass.
    - `SHIRO-SEC-004` (CWE-614 / Severity: MEDIUM): Insecure Session / RememberMe Cookie Missing HttpOnly or Secure Attribute. Detects RememberMe or sessionId cookies configured with `httpOnly=false`, `secure=false`, or missing explicit protection in `SimpleCookie` / `shiro.ini`, risking cookie theft via XSS or plaintext eavesdropping.
  - CLI flags: `--audit-shiro`, `--shiro-report <file>`. Programmatic `ShiroSecurityVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/vault.test.mjs` (11 comprehensive unit tests).
  - Added `tests/cassandra.test.mjs` (9 comprehensive unit tests).
  - Added `tests/shiro.test.mjs` (8 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-vault`, `--audit-cassandra`, and `--audit-shiro` (total 49 CLI tests).
  - Total test suite expanded to 459 tests passing with 100% success rate and 0 failures.

---

## [3.4.0] - 2026-11-06

### Added
- **Spring Boot Actuator & Micrometer Prometheus Metrics Exposure & Heap Dump Exfiltration Auditor (`ActuatorSecurityAuditor`)**:
  - High-precision static AST and Spring configuration auditor (`src/actuator/actuator_security_auditor.mjs`):
    - `ACTUATOR-SEC-001` (CWE-200 / Severity: CRITICAL): Unrestricted Spring Boot Actuator Heap Dump Endpoint Exposure. Detects Spring Boot Actuator `/actuator/heapdump` exposed over HTTP (`management.endpoints.web.exposure.include` containing `*` or `heapdump`), enabling unauthenticated or low-privilege actors to download JVM memory snapshots containing plaintext passwords, encryption keys, and session tokens.
    - `ACTUATOR-SEC-002` (CWE-306 / Severity: HIGH): Unauthenticated Actuator Endpoints on Public Web Interface. Detects Spring Security configuration granting `permitAll()` to `/actuator/**` without authentication or role restrictions, or running management endpoints on the same port as public traffic without security filter enforcement.
    - `ACTUATOR-SEC-003` (CWE-200 / Severity: HIGH): Sensitive Environment Property Leakage via Actuator Env / Configprops. Detects `/actuator/env` or `/actuator/configprops` endpoints enabled with `management.endpoint.env.show-values=ALWAYS` or missing keys-to-sanitize masks, causing credentials, API tokens, and database passwords to be exposed in plaintext JSON.
    - `ACTUATOR-SEC-004` (CWE-400 / Severity: MEDIUM): Prometheus / Micrometer Metrics Cardinality Explosion DoS. Detects unconstrained or dynamic user inputs (such as user IDs, request URIs, IP addresses, or UUIDs) used as Micrometer meter tags (`Tag.of("user", taintedValue)`), leading to memory exhaustion and Prometheus scrape timeouts through unbounded cardinality explosion.
  - CLI flags: `--audit-actuator`, `--actuator-report <file>`. Programmatic `ActuatorSecurityAuditor` API.
- **Redis / Lettuce & Redisson Reactive Distributed Lock Race Condition & Command Injection Verifier (`RedisSecurityVerifier`)**:
  - High-precision static AST, Redis client, and reactive data-flow auditor (`src/redis/redis_security_verifier.mjs`):
    - `REDIS-SEC-001` (CWE-89 / Severity: HIGH): Redis Command Injection via Dynamic String Concatenation & Raw EVAL. Detects Redis command execution via raw string concatenation or `String.format` in `redisTemplate.execute()`, `connection.execute()`, `jedis.eval()`, or `redisson.getScript().eval()`, allowing attackers to inject arbitrary Redis commands (e.g. `FLUSHALL`, `CONFIG SET`, `SLAVEOF`).
    - `REDIS-SEC-002` (CWE-667 / Severity: HIGH): Distributed Lock TTL Lease Expiration Race Condition Without Watchdog. Detects Redisson `RLock.lock(leaseTime)` or `tryLock(waitTime, leaseTime)` invoked with explicit hardcoded lease time without watchdog renewal or missing `unlock()` in finally block, leading to premature lock release while critical section is still executing.
    - `REDIS-SEC-003` (CWE-319 / Severity: MEDIUM): Missing SSL/TLS Transport Encryption in Redis Connection Configuration. Detects Redis client configurations (Lettuce, Jedis, Redisson) or application properties configuring plaintext connections (`redis://` instead of `rediss://`, or `useSsl(false)`), exposing cached data and session tokens to network sniffing.
    - `REDIS-SEC-004` (CWE-400 / Severity: MEDIUM): Unconstrained Reactive Redis Pipeline Memory Buffer Growth. Detects reactive Redis operations (`ReactiveRedisTemplate`, Lettuce `ReactiveCommands`) consuming infinite data streams or large key ranges (e.g. `keys("*")`, `hgetall`) without backpressure limits (`limitRate`, `take`) or buffering unbounded pub/sub messages in memory.
  - CLI flags: `--audit-redis`, `--redis-report <file>`. Programmatic `RedisSecurityVerifier` API.
- **Apache Dubbo & Hessian2 RPC Remote Code Execution & Serialization Filter Verifier (`DubboSecurityVerifier`)**:
  - High-precision static AST and Dubbo RPC configuration auditor (`src/dubbo/dubbo_security_verifier.mjs`):
    - `DUBBO-SEC-001` (CWE-502 / Severity: CRITICAL): Missing Serialization Filter & Unchecked Hessian2 Deserialization. Detects Apache Dubbo provider or consumer configured with native Java or Hessian2 serialization without JEP 290 or Dubbo `SerializableClassChecker` (`dubbo.security.serialize.check-serializable=true` or `dubbo.security.serialize.allow-list`) enabled, exposing RPC endpoints to arbitrary remote code execution via deserialization gadget chains.
    - `DUBBO-SEC-002` (CWE-306 / Severity: HIGH): Exposed Unauthenticated Dubbo Admin & Telnet QOS Management Interface. Detects Apache Dubbo Quality of Service (QOS) or telnet command interface exposed to public or foreign network interfaces (`dubbo.application.qos-accept-foreign-ip=true` or `qos-enable=true` on public IP), allowing unauthenticated remote attackers to execute management commands, offline services, or dump configuration data.
    - `DUBBO-SEC-003` (CWE-470 / Severity: HIGH): Untrusted Generic Service Reflection Invocation (`$invoke`). Detects Apache Dubbo `GenericService.$invoke(method, parameterTypes, args)` called with unvalidated, user-controlled method names or type signatures, enabling arbitrary class instantiation, reflection manipulation, and gadget chain execution.
    - `DUBBO-SEC-004` (CWE-319 / Severity: MEDIUM): Plaintext ZooKeeper / Nacos Registry Coordination Without Authentication. Detects Apache Dubbo registry configuration using unencrypted and unauthenticated registry protocols (e.g. `zookeeper://` or `nacos://` over plaintext HTTP/TCP without ACL, digest auth, or TLS), enabling man-in-the-middle attacks, provider poisoning, and route hijacking.
  - CLI flags: `--audit-dubbo`, `--dubbo-report <file>`. Programmatic `DubboSecurityVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/actuator.test.mjs` (8 comprehensive unit tests).
  - Added `tests/redis.test.mjs` (7 comprehensive unit tests).
  - Added `tests/dubbo.test.mjs` (7 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-actuator`, `--audit-redis`, and `--audit-dubbo` (total 46 CLI tests).
  - Total test suite expanded to 425 tests passing with 100% success rate and 0 failures.

---

## [3.3.0] - 2026-11-06

### Added
- **Apache Pulsar & RabbitMQ AMQP Message Routing & Dead Letter Queue Injection Auditor (`AmqpSecurityAuditor`)**:
  - High-precision static AST, Spring AMQP, and Pulsar configuration auditor (`src/amqp/amqp_security_auditor.mjs`):
    - `AMQP-SEC-001` (CWE-940 / Severity: HIGH): Dynamic AMQP / Pulsar Routing Key Injection & Message Misrouting. Detects unvalidated user inputs or request parameters concatenated into AMQP routing keys or Pulsar topics (`rabbitTemplate.convertAndSend`, `channel.basicPublish`, `pulsarClient.newProducer().topic(...)`) without whitelist or strict regex validation (`^[a-zA-Z0-9._-]+$`), allowing attackers to hijack exchanges or misroute messages.
    - `AMQP-SEC-002` (CWE-835 / Severity: HIGH): Unacknowledged Dead-Letter Queue (DLQ) Infinite Poison Pill Redelivery Loop. Detects message listeners or error handlers configured with unconstrained requeue (`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`) without maximum retry limits or Dead-Letter Queue routing, causing infinite consumer crash loops and broker buffer exhaustion.
    - `AMQP-SEC-003` (CWE-311 / Severity: HIGH): Missing End-to-End Payload Encryption in Multi-Tenant Messaging. Detects Apache Pulsar or RabbitMQ message producers transmitting sensitive data (PII, credentials, payment tokens) in multi-tenant namespaces without end-to-end message payload encryption (`cryptoKeyReader`, `messageCrypto`, or AES-GCM cipher).
    - `AMQP-SEC-004` (CWE-319 / Severity: MEDIUM): Plaintext AMQP / Pulsar Broker Endpoint Connection Fallback. Detects message broker connection configurations using unencrypted plaintext protocols (`amqp://` instead of `amqps://`, `pulsar://` instead of `pulsar+ssl://`, `ssl.enabled=false`), exposing payloads, credentials, and headers to network eavesdropping.
  - CLI flags: `--audit-amqp`, `--amqp-report <file>`. Programmatic `AmqpSecurityAuditor` API.
- **Java Cryptography Extension (JCE) Encrypted Private Key & KeyStore PKCS#12 Tampering Verifier (`KeystoreSecurityVerifier`)**:
  - High-precision static AST and file structure auditor (`src/keystore/keystore_security_verifier.mjs`):
    - `KEYSTORE-SEC-001` (CWE-327 / Severity: HIGH): Weak Password-Based Encryption (PBE) Algorithm in Legacy KeyStore. Detects legacy password-based encryption algorithms (`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`, `PBEWithSHA1AndDESede`) or deprecated proprietary JKS keystores (`KeyStore.getInstance("JKS")`) instead of standard PKCS12 (PBES2 with AES-256 and HMAC-SHA256) or BCFKS.
    - `KEYSTORE-SEC-002` (CWE-353 / Severity: HIGH): Missing Integrity MAC / Password Verification on PKCS#12 KeyStore. Detects `KeyStore.load(stream, null)` or PKCS#12 keystore ingestion without password integrity check, disabling cryptographic MAC authentication and allowing unauthenticated tampering or silent substitution of trusted certificates.
    - `KEYSTORE-SEC-003` (CWE-798 / Severity: CRITICAL): Hardcoded KeyStore / Private Key Password in Constructor or Source Code. Detects plaintext hardcoded passwords passed as string literals or character arrays into `KeyStore.load(...)`, `KeyStore.PasswordProtection("secret".toCharArray())`, or `KeyManagerFactory.init(...)`, exposing master private keys to reverse engineering.
    - `KEYSTORE-SEC-004` (CWE-404 / Severity: MEDIUM): Unclosed / Unzeroized KeyStore.PasswordProtection Instance. Detects `KeyStore.PasswordProtection` instances instantiated without invoking `passwordProtection.destroy()` in a finally block, leaving sensitive plaintext password byte/char arrays lingering in heap memory accessible via heap dumps.
  - Binary inspection: Detects legacy JKS magic header bytes (`0xFEEDFEED`).
  - CLI flags: `--audit-keystore`, `--keystore-report <file>`. Programmatic `KeystoreSecurityVerifier` API.
- **gRPC Java & Protobuf Infinite Message Recursion & Reflection Denial-of-Service Verifier (`GrpcSecurityVerifier`)**:
  - High-precision static AST and gRPC configuration auditor (`src/grpc/grpc_security_verifier.mjs`):
    - `GRPC-SEC-001` (CWE-400 / Severity: HIGH): Unconstrained Max Inbound Message Size in gRPC Server / Client. Detects gRPC `ServerBuilder` or `ManagedChannelBuilder` configured with unbounded or excessive max inbound message sizes (`maxInboundMessageSize(Integer.MAX_VALUE)` or > 16MB), enabling attackers to trigger out-of-memory (OOM) denial-of-service via large Protobuf frames.
    - `GRPC-SEC-002` (CWE-200 / Severity: MEDIUM): gRPC Server Reflection Enabled in Production Profile. Detects `ProtoReflectionService.newInstance()` registered with `ServerBuilder` without environment profile restrictions (`isDevProfile`), exposing complete internal Protobuf schemas, service definitions, and method signatures to untrusted clients.
    - `GRPC-SEC-003` (CWE-400 / Severity: HIGH): Missing Per-RPC Deadline / Timeout Context Propagation. Detects gRPC client stub calls (`blockingStub`, `asyncStub`, `futureStub`) invoked without configuring an explicit deadline (`.withDeadlineAfter(...)` or `Context.current().withDeadlineAfter(...)`), causing indefinite thread hangs and client connection pool starvation on slow or malicious servers.
    - `GRPC-SEC-004` (CWE-113 / Severity: HIGH): Unvalidated gRPC Metadata Header Injection & Header Splitting. Detects untrusted user inputs or HTTP headers inserted directly into gRPC Metadata headers (`metadata.put(key, value)`) without ASCII validation or carriage-return/newline filtering, enabling gRPC pseudo-header injection and HTTP/2 framing bypass.
  - CLI flags: `--audit-grpc`, `--grpc-report <file>`. Programmatic `GrpcSecurityVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/amqp.test.mjs` (9 comprehensive unit tests).
  - Added `tests/keystore.test.mjs` (9 comprehensive unit tests).
  - Added `tests/grpc.test.mjs` (10 comprehensive unit tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI integration tests covering `--audit-amqp`, `--audit-keystore`, and `--audit-grpc` (total 43 CLI tests).
  - Total test suite expanded to 403 tests passing with 100% success rate and 0 failures.

---

## [3.2.0] - 2026-11-05

### Added
- **GraphQL Java & Netflix DGS Query Depth & Introspection Directive Injection Auditor (`GraphqlSecurityAuditor`)**:
  - High-precision static AST, schema, and DGS configuration auditor (`src/graphql/graphql_security_auditor.mjs`):
    - `GRAPHQL-SEC-001` (CWE-400 / Severity: HIGH): Unbounded GraphQL Query Depth & Complexity Resource Exhaustion Hazard. Detects GraphQL Java (`GraphQL.newGraphQL`), Spring GraphQL, or Netflix DGS configurations missing `MaxQueryDepthInstrumentation` or `MaxQueryComplexityInstrumentation`, allowing deeply nested queries to exhaust server thread stack and memory resources.
    - `GRAPHQL-SEC-002` (CWE-200 / Severity: MEDIUM): GraphQL Introspection Query Enabled in Production Environment. Detects GraphQL schema introspection enabled in production configurations (`graphql.tools.introspection-enabled=true`, `dgs.graphql.introspection.enabled=true`, or missing `Introspection.enabled(false)`), exposing full schema types, fields, and mutations to unauthenticated discovery.
    - `GRAPHQL-SEC-003` (CWE-674 / Severity: HIGH): Cyclic Fragment Recursion & Unbounded Batch DataLoader Amplification. Detects cyclic GraphQL fragment spreads (`...FragmentName` referencing itself or circular loops) and unbounded `BatchLoader`/`DataLoader` configurations lacking `setMaxBatchSize` limits, enabling algorithmic complexity and query amplification DoS.
    - `GRAPHQL-SEC-004` (CWE-285 / Severity: CRITICAL): Field-Level GraphQL Authorization Directive Missing or Bypass in Mutator Resolver. Detects sensitive GraphQL mutators and queries (`@DgsMutation`, `@DgsQuery`, `@DgsData`, `DataFetcher`) modifying state without `@Secured`, `@PreAuthorize`, or custom directive authorization, or `SchemaDirectiveWiring` implementations returning raw data fetchers without context validation.
  - CLI flags: `--audit-graphql`, `--graphql-report <file>`. Programmatic `GraphqlSecurityAuditor` API.
- **R2DBC & Reactive Relational Database SQL Injection & Connection Pool Starvation Verifier (`R2dbcSecurityVerifier`)**:
  - High-precision static AST and reactive pipeline auditor (`src/r2dbc/r2dbc_security_verifier.mjs`):
    - `R2DBC-SEC-001` (CWE-89 / Severity: CRITICAL): Reactive SQL Injection via Raw Concatenation in DatabaseClient. Detects Spring Data R2DBC `DatabaseClient.sql(...)`, `R2dbcEntityTemplate`, or raw `Connection.createStatement(...)` constructing queries via string concatenation (`+`) or `String.format` without bind parameter markers (`$1`, `:param`), enabling reactive SQL injection attacks.
    - `R2DBC-SEC-002` (CWE-400 / Severity: HIGH): Unbounded Reactive SQL Cursor Ingestion & Memory Buffer DoS. Detects `DatabaseClient.sql(...).fetch().all()` or reactive R2DBC repository `findAll()` returned directly or consumed without `.limitRate(...)`, `.take(...)`, or pagination guards, allowing large streaming database result sets to cause off-heap/heap buffer exhaustion.
    - `R2DBC-SEC-003` (CWE-400 / Severity: HIGH): Unconstrained R2DBC Connection Pool Sizing & Thread Starvation Hazard. Detects `ConnectionPoolConfiguration.builder()` or R2DBC configuration properties configured with unbounded pool sizes (`maxSize <= 0`) or missing `maxAcquireTime` / `maxIdleTime` acquisition timeouts, risking database socket exhaustion and reactive event loop stalls.
    - `R2DBC-SEC-004` (CWE-460 / Severity: HIGH): Missing Transaction Boundary Rollback on Reactive Stream Error or Fallback. Detects `TransactionalOperator.execute(status -> ...)` reactive transactions where error handlers (`onErrorResume`, `onErrorReturn`) swallow exceptions or return fallback Mono/Flux instances without explicitly invoking `status.setRollbackOnly()`, risking partial commits and data corruption.
  - CLI flags: `--audit-r2dbc`, `--r2dbc-report <file>`. Programmatic `R2dbcSecurityVerifier` API.
- **Zipkin & Jaeger B3 Multi-Header Trace Context Injection & Distributed Log Smuggling Verifier (`B3TraceVerifier`)**:
  - High-precision static AST and distributed tracing configuration auditor (`src/b3/b3_trace_verifier.mjs`):
    - `B3-SEC-001` (CWE-113 / Severity: HIGH): CRLF Header Injection & Trace Context Smuggling in B3 Propagation. Detects unvalidated user input or untrusted request headers injected into B3 propagation headers (`X-B3-TraceId`, `X-B3-SpanId`, `b3`) or `TraceContext.Injector` without CRLF (`\r`, `\n`) filtering, enabling HTTP response splitting and distributed trace context smuggling.
    - `B3-SEC-002` (CWE-117 / Severity: HIGH): Distributed Log Forgery & Injection via Untrusted Trace Identifier in MDC. Detects incoming trace identifiers populated into SLF4J MDC (`MDC.put("traceId", ...)`, `ThreadContext.put(...)`) without strict 16/32-character hexadecimal format validation (`^[0-9a-fA-F]{16,32}$`), allowing attackers to forge audit logs and inject carriage returns into SIEM streams.
    - `B3-SEC-003` (CWE-319 / Severity: MEDIUM): Plaintext HTTP / Insecure UDP Transport for Zipkin/Jaeger Span Reporter. Detects Zipkin or Jaeger telemetry exporters (`AsyncReporter.builder`, `OkHttpSender.create`, `UdpSender`) configured with unencrypted plaintext HTTP URLs (`http://`) or UDP sockets without TLS encryption or token authorization, exposing distributed trace spans and payload metadata to network eavesdropping.
    - `B3-SEC-004` (CWE-290 / Severity: HIGH): Unverified Ingress B3 Trace Context Spoofing & Edge Trust Bypass. Detects custom `TraceContext.Extractor` or Spring Cloud Sleuth / Micrometer Tracing filters accepting incoming B3 headers unconditionally from external untrusted edge clients without ingress gateway sanitization or `stripTraceHeaders()` filters, allowing external attackers to spoof internal trace correlations.
  - CLI flags: `--audit-b3`, `--b3-report <file>`. Programmatic `B3TraceVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/graphql.test.mjs` (9 comprehensive tests).
  - Added `tests/r2dbc.test.mjs` (9 comprehensive tests).
  - Added `tests/b3.test.mjs` (9 comprehensive tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI tests covering `--audit-graphql`, `--audit-r2dbc`, and `--audit-b3` (total 40 CLI tests).
  - Total test suite expanded to 369 tests passing with 100% success rate and 0 failures.

---

## [3.1.0] - 2026-11-05

### Added
- **Java HTTP/2 & HTTP/3 Rapid Reset (CVE-2023-44487) & Stream Multiplexing DoS Auditor (`Http2SecurityAuditor`)**:
  - High-precision static AST and server configuration auditor (`src/http2/http2_security_auditor.mjs`):
    - `H2-SEC-001` (CWE-400 / Severity: CRITICAL): HTTP/2 Rapid Reset Stream Cancellation Flood Vulnerability (CVE-2023-44487). Detects Netty (`Http2FrameCodec`, `Http2Settings`, `Http2ConnectionHandler`), Jetty (`HTTP2ServerConnectionFactory`), Undertow, or Tomcat HTTP/2 server implementations lacking RST_STREAM rate limiting or stream cancellation thresholds. Attackers repeatedly open and immediately reset streams via RST_STREAM frames, consuming server CPU and memory without hitting concurrent stream limits.
    - `H2-SEC-002` (CWE-770 / Severity: HIGH): Unbounded HTTP/2 Concurrent Streams Allocation DoS. Detects HTTP/2 server configurations where `maxConcurrentStreams` is unconfigured, explicitly set to unbounded (`-1`, `0`, or `Integer.MAX_VALUE`), or configured excessively high (> 1000 streams per connection), exposing the JVM to memory exhaustion and thread starvation from unbounded stream multiplexing.
    - `H2-SEC-003` (CWE-400 / Severity: HIGH): HTTP/2 HPACK Header Table Decompression Memory Bomb. Detects unconstrained HPACK dynamic table size or `maxHeaderListSize` settings allowing decompressed header table memory bombs or CPU exhaustion through dynamic table state manipulation (> 65536 bytes or unbounded `Integer.MAX_VALUE`).
    - `H2-SEC-004` (CWE-400 / Severity: CRITICAL): HTTP/2 CONTINUATION Frame Flood Vulnerability (CVE-2024-27983). Detects HTTP/2 server handlers vulnerable to CONTINUATION frame flood attacks where an attacker sends a continuous stream of CONTINUATION frames without setting the `END_HEADERS` flag, evading frame limits and causing JVM OutOfMemoryError.
  - CLI flags: `--audit-http2`, `--http2-report <file>`. Programmatic `Http2SecurityAuditor` API.
- **Jakarta JSON Processing (JSON-P) & JSON-B Infinite Recursion & Parser Bomb Verifier (`JsonParserAuditor`)**:
  - High-precision static AST and JSON parser configuration auditor (`src/json/json_parser_auditor.mjs`):
    - `JSON-SEC-001` (CWE-674 / Severity: HIGH): Unbounded Recursive JSON Deserialization Stack Exhaustion. Detects recursive JSON tree traversal or custom recursive deserializers in Jakarta JSON-P (`jakarta.json.stream.JsonParser`), Jackson (`JsonNode`, `TreeModel`), or Gson lacking recursion depth limits, permitting deeply nested JSON structures to trigger StackOverflowError and JVM crash.
    - `JSON-SEC-002` (CWE-770 / Severity: HIGH): Missing Maximum String Length & Document Size Constraints in JSON Parser. Detects instantiation of Jackson `ObjectMapper`, `JsonFactory`, Jakarta `JsonReader`, or `Gson` without `StreamReadConstraints` (`maxStringLength`, `maxNumberLength`, `maxNestingDepth`), exposing the server to memory exhaustion DoS via excessively large string tokens or deeply nested documents.
    - `JSON-SEC-003` (CWE-502 / Severity: CRITICAL): Insecure Polymorphic Type Deserialization Bypass. Detects unsafe polymorphic type deserialization in Jackson (`enableDefaultTyping`, `activateDefaultTyping` with `LaissezFaireSubTypeValidator` or `allowIfSubType(Object.class)`), or `@JsonTypeInfo(use = Id.CLASS/MINIMAL_CLASS)` without strict `PolymorphicTypeValidator` allowlist or explicit `@JsonSubTypes` declarations, enabling Remote Code Execution (RCE) via arbitrary gadget instantiation.
    - `JSON-SEC-004` (CWE-400 / Severity: HIGH): Unconstrained BigDecimal/BigInteger Scale CPU Exhaustion in JSON Parsing (CVE-2022-21449). Detects parsing of floating-point JSON tokens into `BigDecimal` or `BigInteger` (`USE_BIG_DECIMAL_FOR_FLOATS`, `JsonParser.getBigDecimal()`, or unconstrained `new BigDecimal(str)`) without precision or scale guards, permitting algorithmic CPU exhaustion during arithmetic operations or string serialization.
  - CLI flags: `--audit-json`, `--json-report <file>`. Programmatic `JsonParserAuditor` API.
- **AWS SDK v2 & Azure Identity Cloud Credential IMDSv1 SSRF & STS Session Hijack Auditor (`CloudCredentialAuditor`)**:
  - Security inspection of Java cloud SDK integrations (`src/cloud/cloud_credential_auditor.mjs`):
    - `CLOUD-SEC-001` (CWE-918 / Severity: HIGH): AWS EC2 IMDSv1 Fallback & Permissive Instance Metadata Access. Detects AWS SDK for Java v2 or custom HTTP client calls querying EC2 Instance Metadata Service (`169.254.169.254`) without enforcing IMDSv2 session token acquisition (`HttpPut` token request with `X-aws-ec2-metadata-token-ttl-seconds`), or explicitly allowing IMDSv1 fallback (`AWS_EC2_METADATA_V1_DISABLED=false`), exposing cloud credentials to SSRF exploitation.
    - `CLOUD-SEC-002` (CWE-287 / Severity: CRITICAL): Missing ExternalId in AWS STS AssumeRole Cross-Account Authentication. Detects AWS STS AssumeRole requests (`StsClient.assumeRole`, `AssumeRoleRequest.builder()`) configured without an `externalId()` parameter or using trivial hardcoded string literals, exposing cross-account integrations to Confused Deputy authorization bypasses.
    - `CLOUD-SEC-003` (CWE-200 / Severity: HIGH): Static or Thread-Local Temporary Cloud Credential Persistence & Hijack Hazard. Detects caching or storage of short-lived AWS STS (`AssumeRoleResponse`, `Credentials`, `AwsSessionCredentials`), Azure `AccessToken`, or GCP OAuth2 `AccessToken` instances in static fields, singletons, or unconfined `ThreadLocal` variables without automated refresh decorators, risking stale token persistence and token theft across threads.
    - `CLOUD-SEC-004` (CWE-285 / Severity: MEDIUM): Permissive Default Credential Provider Chain in Production Workloads. Detects unconstrained instantiation of `DefaultCredentialsProvider.create()` (AWS) or `new DefaultAzureCredentialBuilder().build()` without specifying explicit identity sources or omitting `managedIdentityClientId` in production container workloads, risking privilege escalation via local ambient credentials.
  - CLI flags: `--audit-cloud`, `--cloud-report <file>`. Programmatic `CloudCredentialAuditor` API.
- **Test Suite Expansion**:
  - Added `tests/http2.test.mjs` (8 comprehensive tests).
  - Added `tests/json.test.mjs` (9 comprehensive tests).
  - Added `tests/cloud.test.mjs` (9 comprehensive tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI tests covering `--audit-http2`, `--audit-json`, and `--audit-cloud` (total 37 CLI tests).
  - Total test suite expanded to 342 tests passing with 100% success rate and 0 failures.

---

## [3.0.0] - 2026-11-05

### Added
- **Bouncy Castle OpenPGP & Signed Detached Armor Cryptographic Verifier (`OpenPgpVerifier`)**:
  - High-precision static AST and OpenPGP keyring auditor (`src/pgp/openpgp_verifier.mjs`):
    - `PGP-SEC-001` (CWE-295 / Severity: CRITICAL): Unverified Signature Subkey Expiration & Revocation Status. Detects Bouncy Castle OpenPGP signature verification routines (`PGPSignature.verify()`, `PGPSignature.verifyCertification()`, or `PGPSignatureList`) where subkey expiration check (`getKeyExpirationTime()`, `getValidSeconds()`) or revocation check (`isRevoked()`) is missing before trusting the signature.
    - `PGP-SEC-002` (CWE-328 / Severity: HIGH): Weak Digest Algorithm in PGP Signature Generation or Verification. Detects usage of deprecated or broken hash algorithms (`HashAlgorithmTags.MD5`, `HashAlgorithmTags.SHA1`, `HashAlgorithmTags.RIPEMD160`, `PGPUtil.MD5`, `PGPUtil.SHA1`, or numeric identifiers 1, 2, 3) in PGP signature generation or signer builder.
    - `PGP-SEC-003` (CWE-347 / Severity: HIGH): Missing Keyring Integrity Verification & Fingerprint Validation. Detects loading of `PGPPublicKeyRing`, `PGPPublicKeyRingCollection`, or `PGPSecretKeyRing` from unauthenticated streams without calculating and verifying the master key fingerprint (`getFingerprint()`).
    - `PGP-SEC-004` (CWE-20 / Severity: MEDIUM): Unchecked Armored ASCII Stream & Signature Packet Boundary Smuggling. Detects parsing of `ArmoredInputStream` without checking for cleartext signature headers (`isClearText()`), lacking armor header validation (`getArmorHeaders()`), or missing RFC 4880 CRC-24 checksums (`=xxxx`).
  - CLI flags: `--audit-pgp`, `--pgp-report <file>`, and `--pgp-keyring <file>`. Programmatic `OpenPgpVerifier` API.
- **Java Native Interface (JNI) Boundary Sanitization & Raw Pointer Safety Auditor (`JniBoundaryAuditor`)**:
  - Cross-language boundary AST analysis (`src/jni/jni_boundary_auditor.mjs`):
    - `JNI-SEC-001` (CWE-129 / Severity: CRITICAL): Unvalidated Array Offset / Length Math in Native Method Boundary. Detects Java native methods or wrapper functions taking raw array containers with offset and length parameters (`byte[] b, int off, int len`) where bounds checks (`Objects.checkFromIndexSize`) are omitted before invoking the native boundary.
    - `JNI-SEC-002` (CWE-401 / Severity: HIGH): Missing JNI Critical Buffer Release (`Get*Elements` without `Release*Elements`). Detects acquisition of native pointers (`GetByteArrayElements`, `GetStringUTFChars`, `GetPrimitiveArrayCritical`) without guaranteed matching release calls in cleanup blocks or destructors.
    - `JNI-SEC-003` (CWE-703 / Severity: HIGH): Unchecked JNI Exception State Prior to Native Method Return. Detects JNI native invocation pipelines calling JNI environment functions that can throw Java exceptions without inspecting `ExceptionCheck()` / `ExceptionOccurred()` and handling with `ExceptionClear()`.
    - `JNI-SEC-004` (CWE-426 / Severity: HIGH): Untrusted Native Shared Library Loading (DLL/SO Hijacking). Detects dynamic or unsanitized library names passed to `System.loadLibrary()`, or `System.load()` without validating canonical absolute paths and cryptographic SHA-256 hashes.
  - CLI flags: `--audit-jni`, `--jni-report <file>`. Programmatic `JniBoundaryAuditor` API.
- **Java Security Manager Deprecation & Modern SM-Free Architecture Verifier (`SecurityManagerAuditor`)**:
  - Migration analyzer and OpenRewrite recipe synthesizer (`src/securitymanager/security_manager_auditor.mjs`):
    - `SM-MIG-001` (CWE-477 / Severity: MEDIUM): Deprecated Java Security Manager & AccessController Invocation. Detects calls to `System.setSecurityManager()`, `System.getSecurityManager()`, and `AccessController.doPrivileged()` (JEP 411 / JEP 486).
    - `SM-SEC-002` (CWE-269 / Severity: HIGH): Privilege Escalation & Permissive Bypass in Custom SecurityManager. Detects custom `SecurityManager` subclasses overriding `checkPermission` without calling `super.checkPermission()`.
    - `SM-SEC-003` (CWE-693 / Severity: HIGH): Reliance on In-Process SecurityManager Without OS Container Sandboxing. Detects untrusted plugin sandboxing architectures relying solely on in-process JVM SecurityManager.
    - `SM-SEC-004` (CWE-16 / Severity: INFO): Synthesized OpenRewrite Recipe & Modern Architecture Migration Guide. Generates declarative OpenRewrite recipes (`ModernizeSecurityManagerDeprecation`) to unwrap `doPrivileged()` into direct invocations.
  - CLI flags: `--audit-sm`, `--sm-report <file>`, `--sm-migrate`. Programmatic `SecurityManagerAuditor` API.
- **Test Suite Expansion**:
  - Added `tests/pgp.test.mjs` (8 comprehensive tests).
  - Added `tests/jni.test.mjs` (8 comprehensive tests).
  - Added `tests/securitymanager.test.mjs` (5 comprehensive tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI tests covering `--audit-pgp`, `--audit-jni`, `--audit-sm`, and `--sm-migrate` (total 34 CLI tests).
  - Total test suite expanded to 313 tests passing with 100% success rate and 0 failures.

---

## [2.9.0] - 2026-11-04

### Added
- **Java Flight Recorder (JFR) Custom Event & Sensitive Telemetry Leak Verifier (`JfrEventAuditor`)**:
  - High-precision static AST and `.jfc` XML configuration auditor (`src/jfr/jfr_event_auditor.mjs`):
    - `JFR-SEC-001` (CWE-532 / Severity: CRITICAL): Sensitive Credential, PII & Secret Telemetry Emission in JFR Custom Events. Detects classes extending `jdk.jfr.Event` or annotated with `@Category`/`@Label`/`@Name` storing sensitive credentials, passwords, cryptographic keys, tokens, PINs, SSNs, or setter/constructor invocations writing sensitive variables into continuous event buffers.
    - `JFR-SEC-002` (CWE-400 / Severity: HIGH): Unbounded JFR Custom Event Buffer Allocation & High-Frequency Overhead DoS. Detects custom `Event` definitions lacking `@Threshold` or missing `@StackTrace(false)` when used in high-frequency loops or packet handlers, or events storing unbounded `String` / byte array / collection fields without size truncation, causing continuous flight recording memory buffer exhaustion and native ring buffer drops.
    - `JFR-SEC-003` (CWE-306 / Severity: HIGH): Unauthenticated JMX Flight Recording Remote Trigger Vulnerability. Detects invocation or exposure of `FlightRecorderMXBean` / `ManagementFactory.getPlatformMXBean(FlightRecorderMXBean.class)` calling `newRecording()`, `startRecording()`, `dumpRecording()`, or `copyTo()` in web controller handlers or unauthenticated RPC endpoints.
    - `JFR-SEC-004` (CWE-200 / Severity: MEDIUM): Insecure JFC Configuration Profile & Unrestricted Dump Storage. In `.jfc` XML or properties configuration files, detects `disk=true` with continuous recording without file retention limits (`maxsize`, `maxage`), or sensitive events explicitly enabled (`jdk.SecurityPropertyModification`, `jdk.SocketRead`, `jdk.FileRead`) with `stackTrace=true` directed to world-readable or unencrypted dump paths (`/tmp`, unvalidated path expressions).
  - CLI flags: `--audit-jfr`, `--jfr-report <file>`, and `--jfc-config <file>`. Programmatic `JfrEventAuditor` API.
- **Enterprise OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) & DPoP Token Binding Auditor (`DpopMtlsAuditor`)**:
  - Security inspection (`src/oauth/dpop_mtls_auditor.mjs`) of Spring Security OAuth 2.0 / Nimbus SDK implementations enforcing Demonstrating Proof-of-Possession (DPoP - RFC 9449) and Certificate-Bound Access Tokens (RFC 8705):
    - `OAUTH-SEC-001` (CWE-287 / Severity: CRITICAL): Missing Token Binding Validation & Bearer Acceptance on DPoP/MTLS Endpoints. In Spring Security OAuth2 resource server / filter configurations (`SecurityFilterChain`, `OAuth2ResourceServerConfigurer`, `BearerTokenAuthenticationFilter`), detects endpoints accepting unbound Bearer tokens instead of enforcing DPoP (`DPoPAuthenticationFilter`, `dpop()`, `NimbusJwtDecoder`) or missing Certificate-Bound Access Token (`cnf.x5t#S256`) certificate thumbprint verification against client TLS certificate (`jakarta.servlet.request.X509Certificate`).
    - `OAUTH-SEC-002` (CWE-294 / Severity: HIGH): DPoP Proof Replay Vulnerability & Insecure JTI Thumbprint Verification. Detects missing `jti` (JWT ID) replay cache validation in custom DPoP validators (Nimbus / NimbusDS / custom `DPoPProofVerifier`), missing verification of `htm` (HTTP Method) and `htu` (HTTP URI without query string), or clock skew tolerance exceeding 300 seconds (5 minutes).
    - `OAUTH-SEC-003` (CWE-384 / Severity: HIGH): Authorization Code Injection & Insecure PKCE Verification. Detects OAuth 2.1 client or authorization server configurations omitting PKCE (`code_challenge` / `code_verifier`), using `code_challenge_method = "plain"` instead of `"S256"`, or client registrations with `authorization_code` grant omitting PKCE requirement.
    - `OAUTH-SEC-004` (CWE-522 / Severity: MEDIUM): Insecure Client Credentials Flow & Unencrypted Secret Transmission. Detects `ClientSecretBasic` or plaintext `client_secret` authentication over non-mTLS / non-private_key_jwt token endpoints, or hardcoded client secrets in OAuth client registrations.
  - CLI flags: `--audit-oauth`, `--oauth-report <file>`, and `--oauth-config <file>`. Programmatic `DpopMtlsAuditor` API.
- **Static Secret Zeroization & JVM Native Heap Scavenging Security Verifier (`SecretZeroizationVerifier`)**:
  - Static AST and memory handling auditor (`src/memory/secret_zeroization_verifier.mjs`):
    - `ZERO-SEC-001` (CWE-244 / Severity: HIGH): Immutable String Usage for Cryptographic Keys & Sensitive Credentials. Detects variable declarations, method parameters, or field declarations where sensitive identifiers (passwords, secret keys, master tokens, PINs) use immutable `java.lang.String` instead of mutable `char[]`, `byte[]`, or Panama `MemorySegment`, preventing timely in-memory wiping.
    - `ZERO-SEC-002` (CWE-14 / Severity: HIGH): Missing Explicit Secret Zeroization in Finally Block or Lifecycle Cleanup. Detects methods processing sensitive mutable arrays (`char[] password`, `byte[] key`, etc.) where `Arrays.fill(..., (char) 0)` or `Arrays.fill(..., (byte) 0)` is omitted from the enclosing `finally` block or `close()` method, leaving plain secrets in JVM heap memory vulnerable to memory dumps.
    - `ZERO-SEC-003` (CWE-244 / Severity: MEDIUM): Static or Long-Lived Singleton Persistence of Sensitive Secret Arrays. Detects `static char[]` or `static byte[]` holding passwords or cryptographic keys without lifecycle deregistration / wiping mechanism.
    - `ZERO-SEC-004` (CWE-316 / Severity: MEDIUM): Stringification or Unsafe Logging of Zeroizable Secret Arrays. Detects `Arrays.toString(secret)`, `String.valueOf(secret)`, `new String(secret)`, or logger statements converting mutable secret arrays into immutable strings, defeating secret zeroization guarantees.
  - CLI flags: `--audit-zeroize`, `--zeroize-report <file>`. Programmatic `SecretZeroizationVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/jfr.test.mjs` (9 comprehensive tests).
  - Added `tests/oauth.test.mjs` (8 comprehensive tests).
  - Added `tests/zeroize.test.mjs` (10 comprehensive tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI tests covering `--audit-jfr`, `--audit-oauth`, and `--audit-zeroize` (total 31 CLI tests).
  - Total test suite expanded to 289 tests passing with 100% success rate and 0 failures.

---

## [2.8.0] - 2026-11-04

### Added
- **Distributed Tracing W3C TraceContext & Baggage Taint Correlator (`DistributedTraceAuditor`)**:
  - High-precision static AST and distributed tracing configuration auditor (`src/tracing/distributed_trace_auditor.mjs`):
    - `TRACE-SEC-001` (CWE-113 / Severity: CRITICAL): Unescaped Baggage Header Injection & W3C TraceContext Splitting. Detects unvalidated user inputs directly injected into OpenTelemetry Baggage or W3C TraceContext headers (`traceparent`/`tracestate`) without sanitizing CRLF (`\r\n`), commas, or semicolons. Downstream HTTP trace propagation causes HTTP header injection, distributed context corruption, and tenant context spoofing.
    - `TRACE-SEC-002` (CWE-400 / Severity: HIGH): Untruncated Span Attribute Memory & High-Cardinality DoS. Detects unbounded user payloads, raw request bodies, or unbounded dynamic user keys recorded as span attributes or events without length truncation limits or cardinality bounds. In high-throughput distributed microservices, this triggers rapid JVM heap exhaustion (`OutOfMemoryError`) or collector buffer overflow.
    - `TRACE-SEC-003` (CWE-532 / Severity: HIGH): Sensitive Credential & PII Leakage into Distributed Span Attributes. Detects recording sensitive authentication tokens, authorization headers (`Bearer`), API keys, passwords, private secrets, or PII into OpenTelemetry Baggage or Span attributes. Distributed traces are propagated to external collectors (Jaeger, Zipkin, Tempo, Datadog), causing persistent secret exposure in logs and APM dashboards.
    - `TRACE-SEC-004` (CWE-290 / Severity: MEDIUM): Unvalidated Upstream Traceparent Spoofing & Distributed Context Forgery. Detects extracting `traceparent`/`tracestate` from incoming requests and adopting them directly on untrusted public ingress endpoints without origin verification, or configuring always-on samplers without rate limiting, allowing external attackers to force 100% trace sampling on malicious requests.
  - CLI flags: `--audit-tracing`, `--tracing-report <file>`, and `--tracing-config <file>`. Programmatic `DistributedTraceAuditor` API.
- **Enterprise Kerberos / SPNEGO Ticket Replay & GSS-API Credential Auditor (`KerberosGssAuditor`)**:
  - Security inspection (`src/kerberos/kerberos_gss_auditor.mjs`) of Java GSS-API (`GSSContext`), JAAS `Krb5LoginModule`, and Spring Security Kerberos extensions:
    - `KERB-SEC-001` (CWE-294 / Severity: CRITICAL): Disabled Replay Cache & Kerberos Ticket Replay Vulnerability. Detects disabled Kerberos replay cache (`rcache=none` or `sun.security.krb5.rcache=none`) in `krb5.conf` or `GSSContext.acceptSecContext()` implementations omitting replay detection verification (`getReplayDetState()` / `requestReplayDet(false)`). Allows captured SPNEGO tokens or service tickets to be replayed within the ticket lifetime window.
    - `KERB-SEC-002` (CWE-287 / Severity: HIGH): Missing Mutual Authentication & SPNEGO Service Spoofing. Detects Java `GSSContext` or SPNEGO client configurations establishing security contexts without requesting mutual authentication (`requestMutualAuth(true)` missing or `getMutualAuthState()` unverified). Attackers spoofing server DNS or SPN endpoints can intercept Kerberos authentication without verifying server identity.
    - `KERB-SEC-003` (CWE-272 / Severity: HIGH): Unconstrained Kerberos Credential Delegation & Ticket Forwarding Hazard. Detects unconstrained credential delegation (`requestCredDeleg(true)` or `forwardable=true` with `proxiable=true`) without Resource-Based Constrained Delegation (RBCD) or S4U2Proxy bounds. Compromise of an intermediary service grants attackers unrestricted TGT impersonation across the enterprise realm.
    - `KERB-SEC-004` (CWE-326 / Severity: HIGH): Weak Encryption Types & Excessive Ticket Lifetime in krb5.conf. Detects deprecated/broken encryption types (`des-cbc-md5`, `des3-cbc-sha1`, `rc4-hmac`) in `default_tkt_enctypes` or `permitted_enctypes`, excessive ticket lifetimes (> 24h), renew lifetimes (> 7d), or excessive clock skew allowances (> 300s) in Kerberos configuration files.
  - CLI flags: `--audit-kerberos`, `--kerberos-report <file>`, `--krb5-config <file>`, and `--jaas-config <file>`. Programmatic `KerberosGssAuditor` API.
- **Java Cryptography Architecture (JCA) Custom Security Provider Integrity Verifier (`JcaProviderVerifier`)**:
  - Verification of custom `java.security.Provider` registrations, SPI implementations, and `java.security` properties (`src/jca/jca_provider_verifier.mjs`):
    - `JCA-SEC-001` (CWE-327 / Severity: CRITICAL): Unverified Custom Provider Registration & Position Hijacking (`Security.insertProviderAt`). Detects dynamic registration of unverified custom Security Providers at priority position 1 (`Security.insertProviderAt(provider, 1)`) or in `java.security` properties (`security.provider.1`). Custom providers at position 1 intercept all default `Cipher`, `KeyAgreement`, `Signature`, and `SecureRandom` instances across the entire JVM.
    - `JCA-SEC-002` (CWE-347 / Severity: HIGH): Missing JAR Code Signing & CodeSource Certificate Verification in JCA Provider. Detects custom Provider or `CipherSpi` implementations that lack runtime JAR code signing and CodeSource certificate verification (`getCodeSource().getCertificates()`), or perform reflection tampering on `javax.crypto.JceSecurity` to bypass JDK crypto provider verification requirements.
    - `JCA-SEC-003` (CWE-208 / Severity: HIGH): Timing Side-Channel Vulnerability in Custom Cryptographic SPI Implementations. Detects non-constant-time comparisons (`Arrays.equals()`, `Objects.equals()`, or early return loops upon mismatch) inside `SignatureSpi.engineVerify()`, `MacSpi.engineDoFinal()`, or `CipherSpi` implementations instead of `MessageDigest.isEqual()`, exposing secret keys or authentication tags to timing attacks.
    - `JCA-SEC-004` (CWE-330 / Severity: HIGH): Insecure Nonce / IV Generation & Static Initialization in Custom CipherSpi. Detects insecure random number generators (`java.util.Random`) or static/all-zero constant IV buffers utilized for initialization vectors in custom `CipherSpi` implementations, violating cryptographic semantic security.
  - CLI flags: `--audit-jca`, `--jca-report <file>`, and `--security-properties <file>`. Programmatic `JcaProviderVerifier` API.
- **Test Suite Expansion**:
  - Added `tests/tracing.test.mjs` (6 comprehensive tests).
  - Added `tests/kerberos.test.mjs` (5 comprehensive tests).
  - Added `tests/jca.test.mjs` (6 comprehensive tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI tests covering `--audit-tracing`, `--audit-kerberos`, and `--audit-jca` (total 28 CLI tests).
  - Total test suite expanded to 259 tests passing with 100% success rate and 0 failures.

---

## [2.7.0] - 2026-11-04

### Added
- **Zero-Trust SPIFFE/SPIRE Workload Identity & mTLS SAN Verifier (`SpiffeWorkloadVerifier`)**:
  - High-precision static AST and SPIRE configuration auditor (`src/spiffe/spiffe_workload_verifier.mjs`):
    - `SPIFFE-SEC-001` (CWE-295 / Severity: CRITICAL): Missing / Insecure SPIFFE Workload Identity Validation & Wildcard SAN Acceptance. Detects mTLS or SSLContext trust managers that fail to validate client/server SPIFFE IDs, accept wildcard Subject Alternative Names (SANs), or accept arbitrary peer identities without trust domain or path verification.
    - `SPIFFE-SEC-002` (CWE-297 / Severity: HIGH): Static / Missing SPIRE Trust Bundle Rotation & Stale Workload SVID Caching. Detects hardcoded X.509 SVID credentials or static KeyManager/TrustManager initialization lacking dynamic SPIRE Agent Workload API integration (`watchX509Context` / `X509Source`), preventing automated certificate and trust bundle rotation.
    - `SPIFFE-SEC-003` (CWE-287 / Severity: HIGH): JWT-SVID Audience Constraint Bypass & Missing Claims Verification. Detects JWT-SVID token validation routines that omit audience (`aud`) constraint checking, accept unconstrained wildcards, or skip token expiration and trust domain verification.
    - `SPIFFE-SEC-004` (CWE-300 / Severity: HIGH): Plaintext Fallback on SPIFFE Workload API Channel Failure. Detects exception handling routines where failure in SPIFFE Workload API or mTLS negotiation silently degrades communication to insecure plaintext channels or unauthenticated fallbacks.
  - CLI flags: `--audit-spiffe`, `--spiffe-report <file>`, and `--spiffe-config <file>`. Programmatic `SpiffeWorkloadVerifier` API.
- **Real-time Memory Profiler & Off-Heap Netty ByteBuf Leak Detector (`NettyLeakDetector`)**:
  - Static AST and Netty configuration auditor (`src/netty/netty_leak_detector.mjs`) inspecting Netty 4.1/4.2+ ByteBuf lifecycles and off-heap memory boundaries:
    - `NETTY-SEC-001` (CWE-401 / Severity: HIGH): Missing `ByteBuf.release()` / `ReferenceCountUtil.release()` in Netty Channel Handlers. Detects Netty channel handler methods (`channelRead`) that consume incoming ByteBuf or allocate direct ByteBufs without calling `ByteBuf.release()`, `ReferenceCountUtil.release()`, or forwarding via `ctx.fireChannelRead()`.
    - `NETTY-SEC-002` (CWE-770 / Severity: HIGH): Insecure Netty Leak Detection Level (Disabled / Minimal in Production). Detects configurations or source code setting `io.netty.leakDetection.level` to `DISABLED` or `SIMPLE`, blinding monitoring systems to silent off-heap buffer leaks.
    - `NETTY-SEC-003` (CWE-400 / Severity: HIGH): Direct Off-Heap `ByteBuf` Allocation in Hot Event Loops without Max Memory Bounds. Detects calls to `Unpooled.directBuffer()`, `ctx.alloc().directBuffer()`, or `ByteBufAllocator.DEFAULT.directBuffer()` inside loops or hot event streams without backpressure, capacity bounds, or pooling.
    - `NETTY-SEC-004` (CWE-672 / Severity: MEDIUM): Use-After-Free / Double Free Hazard in Netty Reference-Counted Buffers. Detects sequential access to ByteBuf methods (`readBytes`, `writeBytes`, `toString`) after `release()` has already been invoked, or duplicate `release()` invocations without intermediate `retain()` calls.
  - CLI flags: `--audit-netty`, `--netty-report <file>`, and `--netty-config <file>`. Programmatic `NettyLeakDetector` API.
- **GraalVM Substrate VM Polyglot Context Isolation Auditor (`PolyglotIsolationAuditor`)**:
  - Static AST and Polyglot configuration auditor (`src/polyglot/polyglot_isolation_auditor.mjs`) inspecting GraalVM Polyglot `Context.Builder`, `HostAccess`, `IOAccess`, and guest script sandboxing:
    - `POLY-SEC-001` (CWE-265 / Severity: CRITICAL): Unrestricted Host Access & Permissive Host Class Filtering (`HostAccess.ALL`). Detects GraalVM Polyglot Context configurations using `HostAccess.ALL` or unrestricted `allowHostClassLookup` predicates, granting guest code reflective access to any public Java class or method.
    - `POLY-SEC-002` (CWE-250 / Severity: CRITICAL): Excessive Polyglot Guest Privileges (`allowAllAccess` / Native / Process Execution). Detects GraalVM Polyglot Contexts configured with `allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, or unrestricted `allowIO(IOAccess.ALL)`.
    - `POLY-SEC-003` (CWE-400 / Severity: HIGH): Missing Resource Limits on Polyglot Execution (Timeouts, Memory, Statements). Detects GraalVM Context instantiation without `ResourceLimits`, statement iteration bounds, or execution timeouts.
    - `POLY-SEC-004` (CWE-749 / Severity: HIGH): Inter-Language Boundary Privilege Escalation & Unsanitized Bindings Injection. Detects exposing dangerous Java host objects (`Runtime`, `ProcessBuilder`, `System`, `ClassLoader`, reflection members) into Polyglot guest script bindings via `putMember()`.
  - CLI flags: `--audit-polyglot`, `--polyglot-report <file>`, and `--polyglot-config <file>`. Programmatic `PolyglotIsolationAuditor` API.
- **Pratt AST Parser Polish & Concurrency Hardening**:
  - Enhanced Java Pratt AST parser (`src/core/java_ast_parser.mjs`) with postfix unary `++` and `--` operators (`ASTNodeType.UNARY_EXPRESSION`), improved traditional `for` loop update expression sequencing, and robust type casting detection for primitive and reference types in parenthesized expressions `(char) expr`.
- **Test Suite Expansion**:
  - Added `tests/spiffe.test.mjs` (7 comprehensive tests).
  - Added `tests/netty.test.mjs` (7 comprehensive tests).
  - Added `tests/polyglot.test.mjs` (6 comprehensive tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI tests covering `--audit-spiffe`, `--audit-netty`, and `--audit-polyglot` (total 25 CLI tests).
  - Total test suite expanded to 239 tests passing with 100% success rate and 0 failures.

---

## [2.6.0] - 2026-11-04

### Added
- **Java 25 Ahead-of-Time (AOT) Cache & Class Pre-Initialization Verifier (`AotCacheVerifier`)**:
  - High-precision static AST and configuration security auditor (`src/aot/aot_cache_verifier.mjs`) for Project Leyden CDS / Java 25 AOT heap archives and static initialization blocks (`<clinit>`):
    - `AOT-SEC-001` (CWE-312 / Severity: CRITICAL): Mutable Secrets / Credentials Cached in Native Heap Archive. Detects static initializers or static fields capturing sensitive secrets, API keys, passwords, or authentication tokens permanently serialized into Leyden AOT heap archives.
    - `AOT-SEC-002` (CWE-330 / Severity: HIGH): Non-Deterministic Seed / PRNG Pre-Baking in AOT Cache. Flags instantiation or seeding of `SecureRandom`, `Random`, or UUID generation in static contexts, which causes identical pseudo-random sequences across all JVM processes booting from the archived cache.
    - `AOT-SEC-003` (CWE-488 / Severity: MEDIUM): Dynamic Runtime Environment State Baking into Static Initializers. Flags capture of dynamic host environment variables (`System.getenv`), system properties (`System.getProperty`), local network identity, or timestamps in static fields, freezing build-time host environment state into runtime heap snapshots.
    - `AOT-SEC-004` (CWE-284 / Severity: MEDIUM): Insecure Leyden AOT Cache Configuration / Unrestricted Archive Permissions. Flags disabled bytecode verification (`-Xverify:none`, `-noverify`), missing archive verification (`-XX:-VerifyAOTCache`), or world-writable AOT cache storage paths in JVM arguments and configuration files.
  - CLI flags: `--audit-aot`, `--aot-report <file>`, and `--aot-config <file>`. Programmatic `AotCacheVerifier` API.
- **Jakarta REST & MicroProfile Reactive Security Stream Verifier (`ReactiveStreamVerifier`)**:
  - Static AST and pipeline auditor (`src/reactive/reactive_stream_verifier.mjs`) inspecting reactive endpoint implementations across Project Reactor (`Flux`/`Mono`), SmallRye Mutiny (`Multi`/`Uni`), RxJava 3 (`Flowable`/`Observable`), and Jakarta REST SSE:
    - `REAC-SEC-001` (CWE-400 / Severity: HIGH): Unbounded / Unbackpressured Reactive Stream & Server-Sent Events (SSE) DoS. Detects reactive stream and SSE endpoints emitting unbounded continuous event streams lacking backpressure operators (`onBackpressureBuffer`, `onBackpressureDrop`, `limitRate`, `sample`), rate limits, or explicit cancellation limits.
    - `REAC-SEC-002` (CWE-488 / Severity: HIGH): Reactive Context Propagation & Security Principal Leakage. Detects cross-thread scheduler execution (`subscribeOn`, `publishOn`, `runOn`) without explicit security context propagation (`contextWrite`, `SecurityContextHolder`, `RequestContextHolder`), causing security principal loss or cross-tenant context bleed.
    - `REAC-SEC-003` (CWE-391 / Severity: MEDIUM): Reactive Error Swallowing & Silent Security Filter Bypass. Detects reactive fallback error handlers (`onErrorResume`, `onErrorReturn`, `onErrorComplete`) trapping and swallowing authorization exceptions (`AccessDeniedException`, `AuthenticationException`) and emitting default authorized payloads.
    - `REAC-SEC-004` (CWE-20 / Severity: HIGH): Reactive Tainted Stream Ingestion without In-Flight Rate/Payload Limits. Detects consumption of raw reactive request bodies (`Flux<DataBuffer>`, `Multi<ByteBuffer>`) lacking in-flight resource guards (`takeUntil`, `timeout`, `maxBytes`, `limitRequest`).
  - CLI flags: `--audit-reactive` and `--reactive-report <file>`. Programmatic `ReactiveStreamVerifier` API.
- **Hardware Security Module (HSM) & SunPKCS11 Native Key Lifecycle Auditor (`HsmKeyAuditor`)**:
  - Static security auditor (`src/hsm/hsm_key_auditor.mjs`) inspecting SunPKCS11 configuration files and ASTs across Cloud HSMs (AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM) and OASIS PKCS#11 v2.40/v3.0 interfaces:
    - `HSM-SEC-001` (CWE-798 / Severity: CRITICAL): Plaintext PIN / Slot Password Exposure in SunPKCS11 Configuration or Source. Flags hardcoded PINs, slot passwords, or SO-PINs in configuration files or Java source literals.
    - `HSM-SEC-002` (CWE-324 / Severity: HIGH): Insecure PKCS#11 Token Session Handling & Concurrent Session Handle Reuse. Detects unclosed token sessions, shared static session handles accessed across concurrent threads without synchronization, and missing logout/close in finally blocks.
    - `HSM-SEC-003` (CWE-327 / Severity: HIGH): Disabling FIPS Mode / Insecure Key Generation Attributes. Detects configurations disabling FIPS 140 mode (`fips=false`) or setting insecure key generation attributes (`CKA_EXTRACTABLE=true`, `CKA_SENSITIVE=false`, `CKA_COPYABLE=true`) permitting private key exfiltration from the cryptographic boundary.
    - `HSM-SEC-004` (CWE-326 / Severity: HIGH): Cloud HSM Fallback to Software Keystore on Token Failure. Detects catch blocks trapping PKCS#11 errors and silently falling back to software keystores (`JKS`, `PKCS12`), compromising hardware isolation guarantees.
  - CLI flags: `--audit-hsm`, `--hsm-report <file>`, and `--hsm-config <file>`. Programmatic `HsmKeyAuditor` API.
- **Test Suite Expansion**:
  - Added `tests/aot.test.mjs` (6 comprehensive tests).
  - Added `tests/reactive.test.mjs` (6 comprehensive tests).
  - Added `tests/hsm.test.mjs` (7 comprehensive tests).
  - Expanded `tests/cli.test.mjs` with 3 CLI tests covering `--audit-aot`, `--audit-reactive`, and `--audit-hsm`.
  - Expanded entire test suite to 216 tests passing with 100% success rate and 0 failures.

---

## [2.5.0] - 2026-11-03

### Added
- **AI/ML Model Deserialization & Deep Learning Inferencing Auditor (`AimlModelAuditor`)**:
  - High-precision static and manifest security auditor (`src/aiml/aiml_model_auditor.mjs`) auditing Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java, and PMML model loading and inferencing routines:
    - `AIML-SEC-001` (CWE-502 / Severity: CRITICAL): Unsafe Deep Learning Model Deserialization & Weights Loading. Detects loading unverified AI/ML models (`OrtEnvironment.createSession`, `Model.load`, `SavedModelBundle.load`, `TorchScript.load`, `PMML.unmarshal`) from dynamic paths without cryptographic SHA-256 digest validation.
    - `AIML-SEC-002` (CWE-829 / Severity: HIGH): Unverified Custom Operator & Native Dynamic Library Execution. Flags registration or dynamic linking of unverified custom ONNX / PyTorch operators or native DLL/SO libraries capable of arbitrary native code execution (`options.registerCustomOpLibrary`).
    - `AIML-SEC-003` (CWE-918 / Severity: HIGH): Insecure Remote Model Repository Ingestion & SSRF. Flags dynamic fetching of deep learning model checkpoints or weights directly from remote URLs, Hugging Face repos, or S3 buckets without domain allowlisting or TLS pinning.
    - `AIML-SEC-004` (CWE-400 / Severity: MEDIUM): Unbounded Tensor Dimensions & Native Buffer Memory Exhaustion. Detects instantiation of ONNX tensors (`OnnxTensor.createTensor`) or DJL NDArrays from user-supplied dimensions or unvalidated buffer lengths leading to native memory exhaustion and JVM termination.
  - CLI flags: `--audit-aiml` and `--aiml-report <file>`.
- **Post-Quantum Cryptography (PQC) & NIST FIPS 203/204 Migration Validator (`PqcValidator`)**:
  - Static cryptographic AST analyzer (`src/crypto/pqc_validator.mjs`) guiding enterprise migration to finalized NIST post-quantum standards:
    - `PQC-SEC-001` (CWE-326 / Severity: HIGH): Classical Public-Key Cryptography Vulnerable to Quantum Decryption (Shor's Algorithm). Detects classical asymmetric public-key cryptography (RSA, DSA, ECDSA, ECDH) susceptible to polynomial-time compromise on cryptanalytically relevant quantum computers (CRQC), recommending NIST FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65).
    - `PQC-SEC-002` (CWE-327 / Severity: MEDIUM): Pre-Standard Draft Post-Quantum Parameter Usage. Detects pre-standard round-3 draft parameter identifiers (`Kyber512`/`Kyber768`/`Dilithium2`) that diverge from finalized FIPS 203/204 wire specifications.
    - `PQC-SEC-003` (CWE-310 / Severity: LOW): Absence of Hybrid Quantum-Safe Key Encapsulation (Dual-KEM). Identifies TLS and KeyAgreement handshakes lacking hybrid key encapsulation (e.g. `X25519MLKEM768`), exposing recorded traffic to "Harvest Now, Decrypt Later" (HNDL) attacks.
    - `PQC-SEC-004` (CWE-757 / Severity: HIGH): Quantum Downgrade Negotiation Vulnerability. Identifies configurations allowing unverified downgrade from post-quantum suites to classical RSA/ECDSA.
  - Automated migration plan generator (`generateMigrationPlan`) outputting multi-phase roadmaps and Bouncy Castle / Java 24+ code snippets.
  - CLI flags: `--audit-pqc`, `--pqc-report <file>`, and `--pqc-plan <file>`.
- **Supply Chain SBOM VEX Graph & Continuous Dependency Firewall (`DependencyFirewall`)**:
  - Graph-based dependency reachability engine (`src/sca/dependency_firewall.mjs`) correlating Maven `pom.xml` and Gradle build manifests with static application call paths:
    - `FW-SEC-001` (CWE-1395 / Severity: CRITICAL): Reachable Known Critical CVE Vulnerability in Application Call Path. Traces if vulnerable classes/methods in critical CVEs (Log4j `JndiLookup`, Spring4Shell, Fastjson, Jackson) are directly invocable along application entry points.
    - `FW-SEC-002` (CWE-1104 / Severity: HIGH): Typosquatting or Suspicious Third-Party Dependency Namespace. Detects malicious coordinate spoofing mimicking popular open-source libraries.
    - `FW-SEC-003` (CWE-829 / Severity: MEDIUM): Unpinned Dynamic or Mutable Snapshot Dependency in Production Build. Detects floating version ranges and SNAPSHOT dependencies in release builds.
    - `FW-SEC-004` (CWE-494 / Severity: HIGH): Insecure Plaintext HTTP Repository Mirror. Detects unencrypted HTTP repository endpoints exposing the build artifact supply chain to MITM tampering.
  - Automated VEX justification enrichment: automatically maps unreachable dependencies to standard CycloneDX / SPDX VEX `code_not_reachable` justifications.
  - Policy evaluation engine returning `PASSED` or `BLOCKED` verdicts based on user-defined threshold policies.
  - CLI flags: `--dependency-firewall`, `--firewall-policy <file>`, and `--firewall-report <file>`.

---

## [2.4.0] - 2026-11-03

### Added
- **Java 21 Project Loom Virtual Threads & Concurrency Race Hazard Analyzer (`VirtualThreadAnalyzer`)**:
  - High-precision static analyzer (`src/loom/virtual_thread_analyzer.mjs`) auditing Java 21+ Project Loom applications for concurrency risks and performance collapse under massive thread counts:
    - `LOOM-SEC-001` (CWE-400 / Severity: HIGH): Pinned Carrier Thread Blocking Hazard. Detects blocking calls (`Thread.sleep`, socket reads/writes, JDBC queries, `HttpClient.send`, `BlockingQueue.take`/`put`, `LockSupport.park`) inside `synchronized` blocks or methods, which pin virtual threads to underlying ForkJoinPool carrier OS threads and cause JVM-wide starvation.
    - `LOOM-SEC-002` (CWE-488 / Severity: HIGH): Unconfined ThreadLocal State & Context Leakage. Detects unmanaged `ThreadLocal` allocations in virtual thread tasks or `.set()` calls without explicit `.remove()` in `finally` blocks, preventing massive heap bloat and cross-request tenant leakage (recommends Java 21 `ScopedValue`).
    - `LOOM-SEC-003` (CWE-653 / Severity: MEDIUM): Structured Concurrency Cancellation & Timeout Hazard. Flags improper usage of `StructuredTaskScope` (swallowing `InterruptedException` without restoring interrupt status, forking subtasks without `scope.join()`, or omitting `scope.throwIfFailed()` with `ShutdownOnFailure`).
    - `LOOM-SEC-004` (CWE-362 / Severity: HIGH): Shared Mutable State & Race Hazards. Detects tasks spawned in `Thread.ofVirtual()` or virtual thread executors mutating non-thread-safe collections (`HashMap`, `ArrayList`, `SimpleDateFormat`) or bare counters without atomic/concurrent primitives.
  - CLI flag: `--audit-loom`.
- **OpenRewrite Autonomous Security Recipe Runner & Semantic Refactoring (`RecipeRunner`)**:
  - Declarative semantic AST refactoring engine (`src/rewrite/recipe_runner.mjs` & `src/rewrite/security_recipes.mjs`) executing multi-file modernization migrations:
    - `jakarta-namespace-migration`: Migrates legacy Java EE `javax.*` packages (`servlet`, `persistence`, `annotation`, `validation`, `transaction`, `ws.rs`, `xml.bind`, `inject`) to modern Jakarta EE `jakarta.*` equivalents.
    - `spring-security-6-modernization`: Modernizes deprecated Spring Security 5 chained configurations (`authorizeRequests()`, `antMatchers()`, `.csrf().disable()`, `.cors().and()`) to Spring Security 6 lambda DSL and `requestMatchers`.
    - `crypto-modernization`: Automatically migrates legacy broken hashes (`MD5`, `SHA-1`) to `SHA-256`, ciphers (`DES`, `DESede`, `Blowfish`) to `AES/GCM/NoPadding`, and `java.util.Random` to `java.security.SecureRandom`.
    - `log4j-parameterized-modernization`: Converts string-concatenated logging calls to parameterized `{}` placeholders, eliminating Log4j/SLF4J injection vectors and unnecessary string allocations.
    - `secure-xml-factories`: Injects standard OWASP XXE mitigation features on `DocumentBuilderFactory` instances.
  - Generates standard unified diff (`.patch`) migration files and supports both simulated dry-run verification and safe in-place refactoring.
  - CLI flags: `--rewrite-recipe <id|all>`, `--rewrite-dry-run`, `--rewrite-apply`, and `--rewrite-patch <file>`.
- **Multi-Architecture GraalVM Native Image & JNI Memory Safety Verifier (`NativeMemoryAuditor`)**:
  - Low-level native boundary verifier (`src/native/native_memory_auditor.mjs`) detecting off-heap memory safety violations and descriptor exposures:
    - `GRAAL-SEC-001` (CWE-200 / Severity: HIGH): Sensitive Internal Types Exposed in GraalVM Native Image Descriptors. Audits `reflect-config.json`, `jni-config.json`, and `serialization-config.json` for sensitive JVM internals (`sun.misc.Unsafe`, `ProcessBuilder`, `Runtime`) or credential providers exposed with unrestricted reflection.
    - `FFM-SEC-001` (CWE-119 / Severity: HIGH): Panama FFM Unbounded Memory Segment Reinterpretation. Inspects Java 22+ Panama Foreign Function & Memory (FFM) API usages, detecting `MemorySegment.reinterpret()` with unchecked or unbounded sizes (`Long.MAX_VALUE`) allowing arbitrary off-heap read/write out of bounds.
    - `FFM-SEC-002` (CWE-416 / Severity: HIGH): Panama FFM Dangling Pointer & Off-Heap Use-After-Free Hazard. Detects returning confined `MemorySegment` references outside `Arena` try-with-resources scopes or performing raw off-heap pointer arithmetic (`segment.address() + offset`).
    - `JNI-SEC-001` (CWE-120 / Severity: MEDIUM): Unchecked Buffer Boundary & Raw Pointer Exposure in Legacy JNI Bridges. Detects calls to `native` methods with arrays or raw byte buffers without preceding length/offset boundary checks.
  - CLI flags: `--audit-native` and `--native-report <file>`.

---

## [2.3.0] - 2026-11-03

### Added
- **Cryptographic VEX Attestation Engine (`VexAttestation`)**:
  - Machine-readable vulnerability exploitability exchange (VEX) generation supporting CycloneDX v1.5 BOM and SPDX v3.0 JSON-LD specifications.
  - Standardized VEX analysis states (`affected`, `not_affected`, `fixed`, `under_investigation`) and machine justifications (`code_not_present`, `code_not_reachable`, `protected_at_perimeter`, `protected_by_mitigating_control`).
  - Cryptographic attestation pipeline implementing in-toto Attestation Specification v1.0 Statement structure and Dead Simple Signing Envelope (DSSE v1) Pre-Authentication Encoding (PAE).
  - Native zero-dependency cryptographic signing and verification using Node.js `node:crypto` supporting Ed25519 and ECDSA (prime256v1 / P-256) keypairs.
  - CLI flags: `--export-vex <cyclonedx|spdx|intoto>`, `--vex-output <file>`, `--sign-key <keyFile>`, and `--key-id <id>`.
- **WebAssembly (WASM) Sandbox Runtime Policy Verification (`WasmPolicyAuditor`)**:
  - Bytecode-level WASM binary auditor (`src/wasm/wasm_policy_auditor.mjs`) decoding binary magic, version, LEB128 varuints, and WASM section headers (Types, Imports, Memories, Exports).
  - Security inspection rules:
    - `WASM-SEC-001` (CWE-400): Unbounded linear memory allocation without maximum page limits, mitigating guest host JVM Denial-of-Service via linear memory expansion.
    - `WASM-SEC-002` (CWE-250): Insecure WASI host system call capabilities (`inheritAll()`, `allowAllAccess(true)`, `preopenedDir("/")`), preventing privilege escalation and host filesystem escapes.
    - `WASM-SEC-003` (CWE-749): Unrestricted host reflection / JNI bridge exposures (`Method.invoke`, `Class.forName`) inside WASM host functions.
    - `WASM-SEC-004` (CWE-353): Unverified WASM bytecode compilation and loading lacking SHA-256 cryptographic checksum validation.
  - Automated least-privilege WASI capability sandboxing policy generator producing structured JSON and Kubernetes-friendly YAML manifests with resource limits, filesystem jail directives, and syscall allow/deny lists.
  - CLI flags: `--audit-wasm` and `--wasm-policy <outputFile>`.
- **Autonomous CI/CD Automated PR Review Bot (`PrReviewer` & `PrDiffParser`)**:
  - Unified git diff parser (`src/ci/pr_reviewer.mjs`) extracting modified hunks, added lines, and diff positions across single-file and multi-file pull requests.
  - Intelligent diff matching engine partitioning scanner findings into introduced vulnerabilities (lines modified in the PR) versus pre-existing baseline findings.
  - Automated GitHub Pull Request Review API payload synthesis (`event: APPROVE | REQUEST_CHANGES | COMMENT`) with contextual inline comments and automated code remediation suggestions (` ```suggestion `) powered by `PatchGenerator`.
  - Comprehensive Markdown summary report tables with breakdown by severity and automated fix availability.
  - CLI flags: `--review-pr`, `--pr-diff <file>`, and `--pr-output <file>`.

---

## [2.2.0] - 2026-11-03

### Added
- **Distributed CI Cache & Remote S3/GCS Snapshot Synchronization (`DistributedCache`)**:
  - High-performance distributed caching architecture (`src/cache/distributed_cache.mjs`) for enterprise CI/CD runners (GitHub Actions, GitLab CI, remote runners).
  - Pluggable storage adapters:
    - `LocalCacheAdapter`: Atomic tmp-file filesystem storage with configurable TTL and LRU max-entries eviction.
    - `HttpCacheAdapter`: HTTP/HTTPS REST endpoint client supporting Bearer token authorization and custom headers.
    - `S3CacheAdapter`: Zero-dependency AWS S3 & Google Cloud Storage compatible object store client implementing native AWS Signature Version 4 (SigV4) HMAC-SHA256 signing.
  - Deterministic multi-factor cache key calculation (`DistributedCache.computeCacheKey()`) combining git commit hashes, lockfile digests, rule hashes, and engine versions.
  - Native Gzip compression/decompression via `node:zlib` reducing payload size and network transfer bandwidth.
  - CLI flags: `--cache-remote <url>`, `--cache-backend <s3|http|local>`, `--cache-token <token>`, `--cache-pull`, and `--cache-push`.
- **SAST Exploit Verification & Auto-PoC Synthesizer (`PoCSynthesizer` & `ConstraintSolver`)**:
  - Formal AST path condition solver (`src/verify/poc_synthesizer.mjs`) analyzing control flow guards, prefix/suffix requirements, and string length boundaries along taint traces.
  - Multi-target exploit PoC generator:
    - Ready-to-run `curl` commands and raw RFC 7230 HTTP/1.1 request wire payloads.
    - Standalone Python `requests` verification scripts (`*_verify.py`).
    - Self-contained JUnit 5 / SpringBootTest Java classes asserting reachability and execution of dangerous sinks.
  - Automated exploitability assessment evaluating reachability, auth barriers (`@PreAuthorize`, `@RolesAllowed`), and CVSS v3.1 Exploit Code Maturity (`E:H`, `E:F`, `E:P`, `E:U`).
  - CLI flag `--generate-poc <outputDir>` and programmatic `PoCSynthesizer` export API.
- **eBPF Runtime Kernel Observability & Dynamic Security Policy Engine (`EbpfPolicyGenerator`)**:
  - Linux system call correlation engine (`src/ebpf/policy_generator.mjs`) linking static SAST findings to Linux kernel tracepoints:
    - Command Injection (`JAVA-SEC-003`) -> `sys_enter_execve`, `sys_enter_execveat`
    - Path Traversal (`JAVA-SEC-007`) -> `sys_enter_openat`, `sys_enter_openat2`
    - SSRF & JNDI Out-of-Band (`JAVA-SEC-001`, `JAVA-SEC-006`) -> `sys_enter_connect`, `sys_enter_getaddrinfo`
    - Deserialization & Native Execution (`JAVA-SEC-002`, `JAVA-SEC-010`) -> `sys_enter_mprotect`, `sys_enter_ptrace`, `sys_enter_memfd_create`
  - Multi-format policy synthesis:
    - `bpftrace` scripts (`.bt`) with JVM process filtering (`comm == "java"` or `pid == $1`) and alert telemetry.
    - Cilium Tetragon Kubernetes `TracingPolicy` YAML manifests with kprobes, argument matching, and enforcement actions (`Post`, `Sigkill`).
    - Standalone libbpf / BCC C source code (`.bpf.c`) with perf ring buffer events.
  - CLI flags `--generate-ebpf <outputDir>` and `--ebpf-format <tetragon|bpftrace|bcc|all>`.

---

## [2.1.0] - 2026-11-02

### Added
- **Kotlin 1.9/2.0+ Pratt AST Parser (`KotlinParser`)**:
  - Pure ESM tokenizer and recursive-descent Pratt parser (`src/core/kotlin_parser.mjs`) supporting modern Kotlin declarations (`class`, `data class`, `sealed class`, `interface`, `object`, `companion object`, `fun`, `val`, `var`).
  - First-class support for Kotlin syntax constructs including extension functions, suspend functions, lambdas, safe navigation (`?.`), elvis operators (`?:`), and string templates (`"${tainted}"`).
  - Seamless compilation unit synthesis compatible with `TaintEngine` and the core security rule suite.
- **Android Security & Manifest Auditor Subsystem (`ManifestAuditor` & `AndroidSecurityRules`)**:
  - High-precision static XML auditor (`src/android/manifest_auditor.mjs`) evaluating `AndroidManifest.xml` files:
    - `ANDROID-SEC-001` (CWE-926): Unprotected exported components (`<activity>`, `<service>`, `<receiver>`, `<provider>`) lacking enclosing permissions.
    - `ANDROID-SEC-002` (CWE-940): Insecure Android deeplinks and browsable intent filters missing domain ownership verification (`android:autoVerify="true"`).
    - `ANDROID-SEC-003` (CWE-200/215/319): Insecure application runtime flags (`android:debuggable="true"`, `android:allowBackup="true"`, `android:usesCleartextTraffic="true"`).
    - `ANDROID-SEC-004` (CWE-280): Dangerous ContentProvider `grantUriPermissions="true"` configurations.
  - Code-level Android AST rules (`src/android/android_rules.mjs`):
    - `ANDROID-SEC-005` (CWE-749/295): Insecure WebView configurations (`addJavascriptInterface`, `setAllowUniversalAccessFromFileURLs(true)`, SSL validation bypass via `handler.proceed()`).
    - `ANDROID-SEC-006` (CWE-312): Insecure world-accessible local storage (`Context.MODE_WORLD_READABLE`, `MODE_WORLD_WRITEABLE`).
    - `ANDROID-SEC-007` (CWE-927): Mutable `PendingIntent` creation (`FLAG_MUTABLE`) without explicit component targeting.
- **Cloud-Native Microservices Cross-Boundary Taint Tracing (`DistributedCallGraph`)**:
  - Comprehensive service interface and communication topology discovery (`src/microservices/microservice_tracer.mjs`) mapping Spring Cloud OpenFeign interfaces (`@FeignClient`), gRPC protobuf stubs, and event-driven message listeners/producers (`@KafkaListener`, `@RabbitListener`, `kafkaTemplate.send()`).
  - End-to-end distributed taint propagation engine (`src/microservices/distributed_call_graph.mjs`) linking upstream microservice callers to downstream service handlers across RPC and event bus boundaries (`DIST-SEC-001`).
  - CLI flag `--microservices` and programmatic API.
- **Dynamic Binary Translation & DAST Fuzzing Seed Generator (`FuzzSeedGenerator`)**:
  - Automated fuzzing corpus synthesizer (`src/fuzz/seed_generator.mjs`) transforming static SAST findings into dynamic fuzz testing assets.
  - Synthesizes ready-to-run Jazzer Java test harnesses implementing `fuzzerTestOneInput(FuzzedDataProvider data)` targeting detected tainted sink paths.
  - Generates AFL++ / LibFuzzer token mutation dictionaries (`.dict`) and concrete injection seed payloads across SQLi, Command Injection, SpEL, Log4j, SSRF, XXE, and Deserialization sinks.
  - CLI flag `--generate-seeds <outputDir>`.

---

## [2.0.0] - 2026-11-02

### Added
- **High-Performance Multi-Threaded Worker Pool Scanning Engine (`WorkerPool`)**:
  - Native Node.js `node:worker_threads` worker pool (`src/worker/worker_pool.mjs` and `src/worker/scan_worker.mjs`) for concurrent parallel SAST parsing and rule evaluation.
  - Multi-threaded file batching enabling sub-second scans of multi-thousand file enterprise Java codebases.
  - Graceful worker thread lifecycle management with automated worker crash recovery, queue size throttling, and zero-zombie process termination (`pool.terminate()`).
  - Seamless fallback to deterministic single-threaded sequential execution when `numWorkers = 1` or explicitly requested.
  - CLI `--threads <number>` option and programmatic `scanProjectAsync()` library API.
- **Real-Time Live Advisory Stream & Offline Cryptographic Snapshot Store (`AdvisoryStream`)**:
  - Full Open Source Vulnerabilities (OSV) v1 schema and GitHub Security Advisory parser (`src/advisory/advisory_stream.mjs`).
  - Cryptographic SHA-256 offline snapshot storage with automated integrity validation (`verifyIntegrity()`).
  - Package coordinate matching supporting exact version ranges (`[1.0, 2.0)`) and interval conversions via `MavenVersion`.
  - Dynamic SCA findings enrichment augmenting static supply chain audits with live advisory identifiers, CVE aliases, upgraded CVSS v3.1 vectors, and vendor mitigation references.
  - CLI `--advisory-file <file>` flag for offline and air-gapped security audits.
- **Enterprise Monorepo Cross-Module Taint Graph (`MonorepoGraph`)**:
  - Automated project topology discovery for multi-module Maven setups (root `pom.xml` `<modules>`) and multi-project Gradle builds (`settings.gradle` / `settings.gradle.kts` `include` directives).
  - Cross-module AST compilation unit linkage and inter-module call graph edge derivation linking controllers, interfaces, and service beans across module boundaries.
  - End-to-end cross-module taint propagation tracing user-supplied inputs from web controllers in one module to dangerous sinks in dependent service/data modules with full multi-hop path attribution (`SOURCE` -> `CROSS_MODULE_CALL` -> `SINK`).
  - CLI `--monorepo` flag and automated multi-module project auto-detection.
- **SARIF Baseline Suppression & False Positive Triage Store (`SuppressionStore`)**:
  - Enterprise audit triage store (`src/triage/suppression_store.mjs`) managing `.sarif-suppressions.json` baseline files.
  - Resilient location drift matching combining `ruleId`, normalized relative file paths, line numbers, and SHA-256 line content hashes to prevent audit invalidation during code churn.
  - Expiration tracking (`expiresAt`) and triage status partitioning (`accepted_risk`, `false_positive`, `mitigated_externally`, `under_review`).
  - Native OASIS SARIF v2.1.0 `suppressions` serialization (`src/reporter/sarif_reporter.mjs`) compliant with GitHub Code Scanning triage workflows.
  - CLI `--baseline <file>`, `--suppress <ruleId:file:line>`, `--reason <text>`, and `--show-suppressed` options.

---

## [1.2.0] - 2026-11-02

### Added
- **Language Server Protocol (LSP v3.17) Daemon (`LspServer`)**:
  - Native stdio-based JSON-RPC 2.0 language server daemon (`src/lsp/lsp_server.mjs`, `bin/lsp.mjs`, and `java-vulncore --lsp`).
  - Zero-dependency document synchronization (`textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, `textDocument/didClose`).
  - Real-time diagnostic publishing (`textDocument/publishDiagnostics`) mapping SAST findings with precise line, column, severity, and CWE documentation links.
  - Interactive quick-fix CodeActions (`textDocument/codeAction`) delivering automated in-editor one-click remediations.
- **Automated Remediation Patch & Unified Diff Generator (`PatchGenerator`)**:
  - Deterministic remediation engine (`src/remediation/patch_generator.mjs`) generating verified secure replacements for high-impact vulnerability patterns:
    - `JAVA-SEC-004` (SQL Injection): Converts raw statement concatenations and `JdbcTemplate` string operations into parameterized queries.
    - `JAVA-SEC-005` (SpEL Injection): Enforces restricted `SimpleEvaluationContext.forReadOnlyDataBinding()`.
    - `JAVA-SEC-008` (XXE Injection): Injects secure parser factory configurations (`disallow-doctype-decl`, disabled external general/parameter entities).
    - `JAVA-SEC-010` (Weak Cryptography): Upgrades broken hashes (MD5, SHA-1) to SHA-256, ciphers (DES, AES/ECB) to AES/GCM/NoPadding, and pseudo-random generators to `SecureRandom`.
    - `JAVA-SEC-007` (Path Traversal / Zip Slip): Injects canonical root path boundary validation guards.
    - `JAVA-SEC-009` (Hardcoded Secrets): Replaces literal credentials with `System.getenv()` lookups.
    - `JAVA-SEC-011` (Insecure CORS & CSRF): Enforces strict origin configurations and active CSRF protection.
    - `JAVA-SEC-012` (Open Redirect): Validates redirection URIs against relative URL boundaries.
  - Multi-patch reverse-order application preventing line skewing across large source files.
  - Standard unified diff (`.patch`) generator compatible with `git apply` and POSIX `patch`.
- **CLI Remediation Commands**:
  - `--patch`: Outputs unified diff representations of all proposed fixes or exports to diff files with `-o <file>`.
  - `--remediate`: Applies verified secure fixes directly in-place to affected source files.
  - `--lsp`: Runs the LSP daemon over standard I/O for IDE plugin integration.

---

## [1.1.0] - 2026-11-02

### Added
- **Quarkus & Micronaut Native Framework Analyzers**:
  - Reactive endpoint routing analysis for Quarkus RESTEasy Reactive (`@RestQuery`, `@RestPath`, `@RestHeader`, `@RestCookie`, `@RestForm`).
  - Native controller and argument extraction for Micronaut HTTP controllers (`@Controller`, `@Get`, `@Post`, `@QueryValue`, `@PathVariable`, `@Header`, `@CookieValue`, `@Body`, `@Part`).
  - CDI injection bean graphing (`src/core/cdi_bean_graph.mjs`) indexing bean scopes (`@ApplicationScoped`, `@RequestScoped`, `@Singleton`) and tracking tainted bean dataflows through `@Inject` dependencies.
  - GraalVM native-image reflection configuration audits (`src/core/graalvm_reflection.mjs`) scanning `reflect-config.json` for unsafe deserialization targets and exposed classes.
- **Extended Java Deserialization Gadget Chain Mapping (`GadgetChainAnalyzer`)**:
  - Heuristics detecting custom `readObject()` trigger points, polymorphic invocation sinks, and known gadget chain libraries (Commons-Beanutils `BeanComparator`, ROME `ToStringBean`, Groovy `ConvertedClosure`, Spring `PropertyPathFactoryBean`, Commons-Collections).
  - Tainted deserialization stream path correlation connecting web inputs directly to vulnerable gadget sinks.
- **Incremental AST & Taint Hash Caching (`AstCache`)**:
  - In-memory and persistent SHA-256 fingerprinting for multi-module Maven and Gradle enterprise monorepos.
  - Sub-second incremental scans by skipping unchanged files while preserving cross-file call-graph integrity.

---

## [1.0.0] - 2026-11-02

### Added
- **Zero-Dependency Java 8-21+ Pratt AST Parser**:
  - High-performance lexer and Pratt parser supporting modern Java language constructs.
- **Inter-procedural Taint Tracking Engine**:
  - Method return taint propagation, string builder chains, and multi-step call graph traversal.
- **12 Core OWASP 2026 Security Rules**:
  - Detection for Log4Shell, Deserialization, Command Injection, SQL Injection, SpEL, SSRF, Path Traversal, XXE, Secrets, Weak Crypto, CORS, and Open Redirect.
- **Maven & Gradle SCA Supply Chain Engine**:
  - Native XML and Groovy/Kotlin lockfile parsing with exact version range resolution.
- **Multi-Format Telemetry & CLI**:
  - FIRST.org CVSS v3.1 mathematical calculation and ANSI table, JSON, SARIF 2.1.0, and Markdown reporters.
