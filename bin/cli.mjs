#!/usr/bin/env node
// Role: Standalone CLI executable for java-vulncore
// Flow: Parse CLI arguments -> run scanProject() / scanProjectAsync() / launch LSP / generate remediation patch -> format output -> exit
// Boundary: Pure JavaScript ESM, zero external dependencies

import fs from 'node:fs';
import path from 'node:path';
import {
  scanProject,
  scanProjectAsync,
  PatchGenerator,
  LspServer,
  SuppressionStore,
  AdvisoryStream,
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
  HsmKeyAuditor
} from '../src/index.mjs';
import { ConsoleReporter, JsonReporter, SarifReporter, MarkdownReporter } from '../src/reporter/index.mjs';

const args = process.argv.slice(2);

function printHelp() {
  console.log(`
java-vulncore — Enterprise Pure Java AST SAST, APM, Trino & MQTT Verifiers (v3.13.0)

USAGE:
  java-vulncore [path] [options]

OPTIONS:
  --format <table|json|sarif|markdown|patch> Output report format (default: table)
  -o, --output <file>                   Write scan report or patch diff to file
  --sast-only                           Run static application security testing only
  --sca-only                            Run supply chain analysis only
  --fail-on <critical|high|medium|low>  Fail with non-zero exit code on matching severity
  --cache                               Enable SHA-256 incremental AST & findings cache
  --cache-file <file>                   Custom path to cache file (default: .java-vulncore-cache.json)
  --clear-cache                         Purge persistent cache file before scanning
  --cache-remote <url>                  Remote CI cache endpoint URL (S3 bucket or HTTP REST API)
  --cache-backend <s3|http|local>       Specify cache storage backend
  --cache-token <token>                 Bearer token or secret for remote cache authorization
  --cache-pull                          Synchronize cache from remote store prior to scan
  --cache-push                          Upload compressed cache snapshot to remote store after scan
  --threads <number>                    Run multi-threaded worker pool scan (default: CPU cores)
  --advisory-file <file>                Enrich SCA findings with OSV/GHSA JSON advisory snapshot
  --baseline <file>                     Filter findings against SARIF baseline / suppression store
  --show-suppressed                     Include suppressed findings in output reports
  --monorepo                            Explicitly enable enterprise monorepo cross-module taint tracing
  --microservices                       Enable cloud-native distributed microservices taint tracing (Feign, gRPC, Kafka)
  --generate-seeds <outputDir>          Export Jazzer test harnesses, AFL++ dictionaries, and fuzzing seed corpus
  --generate-poc <outputDir>            Synthesize curl commands, Python scripts, and JUnit test PoCs
  --generate-ebpf <outputDir>           Export eBPF bpftrace probes, Tetragon policies, and libbpf C code
  --ebpf-format <tetragon|bpftrace|bcc|all> Target format for runtime observability export (default: all)
  --export-vex <cyclonedx|spdx|intoto>  Export CycloneDX v1.5, SPDX v3.0, or signed in-toto VEX attestation
  --vex-output <file>                   Output path for exported VEX attestation document
  --sign-key <keyFile>                  Private key PEM file for cryptographic DSSE envelope signing
  --key-id <id>                         Key ID identifier for cryptographic attestation (default: key-1)
  --audit-wasm                          Enable WebAssembly (.wasm) binary & host runtime AST security policy audit
  --wasm-policy <outputFile>            Synthesize and export least-privilege WASI capability sandboxing policy
  --audit-loom                          Audit Java 21 Project Loom carrier thread pinning, ThreadLocal leaks & race hazards
  --rewrite-recipe <id|all>             Execute OpenRewrite declarative security recipes (e.g. jakarta, spring6, crypto)
  --rewrite-dry-run                     Simulate OpenRewrite migrations without writing to disk (default)
  --rewrite-apply                       Apply OpenRewrite refactoring modifications directly in-place
  --rewrite-patch <file>                Export OpenRewrite unified diff migration patch to file
  --audit-native                        Audit GraalVM reflection descriptors, Panama FFM and JNI memory safety
  --native-report <file>                Export GraalVM / FFM / JNI native memory security audit report (.json or .md)
  --audit-aiml                          Audit AI/ML model loading (ONNX, PyTorch, DJL), custom ops, repo SSRF & tensor memory
  --aiml-report <file>                  Export AI/ML model security audit report (.json or .md)
  --audit-pqc                           Audit post-quantum cryptographic readiness (NIST FIPS 203/204/205)
  --pqc-report <file>                   Export PQC migration audit report (.json or .md)
  --pqc-plan <file>                     Export actionable PQC migration plan (.json or .md)
  --dependency-firewall                 Run continuous supply chain dependency reachability firewall
  --firewall-policy <file>              Specify firewall policy threshold file (.json)
  --firewall-report <file>              Export dependency firewall report (.json or .md)
  --audit-aot                           Audit Java 25 Ahead-of-Time (AOT) cache pre-initialization & Leyden configurations
  --aot-report <file>                   Export AOT cache security audit report (.json or .md)
  --aot-config <file>                   Audit specific Leyden AOT configuration or JVM options file
  --audit-reactive                      Audit Jakarta REST & MicroProfile reactive streams, SSE backpressure & context leaks
  --reactive-report <file>              Export reactive stream security audit report (.json or .md)
  --audit-hsm                           Audit Hardware Security Module (HSM) & PKCS#11 key lifecycle, token sessions & fallback
  --hsm-report <file>                   Export HSM / PKCS#11 security audit report (.json or .md)
  --hsm-config <file>                   Audit specific SunPKCS11 configuration file
  --audit-spiffe                        Audit Zero-Trust SPIFFE/SPIRE workload identities, mTLS SANs & trust bundle rotation
  --spiffe-report <file>                Export SPIFFE / mTLS workload identity audit report (.json or .md)
  --spiffe-config <file>                Audit specific SPIRE agent/server configuration file
  --audit-netty                         Audit Netty ByteBuf reference counting, off-heap leaks & memory profiler
  --netty-report <file>                 Export Netty ByteBuf leak audit report (.json or .md)
  --netty-config <file>                 Audit specific Netty configuration properties file
  --audit-polyglot                      Audit GraalVM Substrate VM Polyglot guest script isolation & sandbox escapes
  --polyglot-report <file>              Export GraalVM Polyglot isolation audit report (.json or .md)
  --polyglot-config <file>              Audit specific GraalVM Polyglot configuration properties file
  --audit-tracing                       Audit OpenTelemetry / W3C distributed trace context and baggage
  --tracing-report <file>               Export distributed tracing audit report (.json or .md)
  --tracing-config <file>               Audit specific distributed tracing properties file
  --audit-kerberos                      Audit Kerberos / SPNEGO ticket replay and GSS-API security
  --kerberos-report <file>              Export Kerberos security audit report (.json or .md)
  --krb5-config <file>                  Audit specific krb5.conf file
  --jaas-config <file>                  Audit specific jaas.conf file
  --audit-jca                           Audit Java Cryptography Architecture (JCA) custom provider integrity
  --jca-report <file>                   Export JCA security audit report (.json or .md)
  --security-properties <file>          Audit specific java.security properties file
  --audit-jfr                           Audit Java Flight Recorder (JFR) custom events and sensitive telemetry leaks
  --jfr-report <file>                   Export JFR security audit report (.json or .md)
  --jfc-config <file>                   Audit specific .jfc configuration profile
  --audit-oauth                         Audit OAuth 2.1 / OIDC DPoP proof-of-possession and MTLS token binding
  --oauth-report <file>                 Export OAuth 2.1 / DPoP security audit report (.json or .md)
  --oauth-config <file>                 Audit specific OAuth configuration (application.yml or properties)
  --audit-zeroize                       Audit static secret zeroization and heap scavenging hygiene
  --zeroize-report <file>               Export secret zeroization security audit report (.json or .md)
  --audit-pgp                           Audit Bouncy Castle OpenPGP signatures, weak digests and keyring integrity
  --pgp-report <file>                   Export OpenPGP security audit report (.json or .md)
  --pgp-keyring <file>                  Audit specific PGP armored keyring or detached signature file
  --audit-jni                           Audit JNI boundary sanitization, buffer releases and DLL/SO hijacking
  --jni-report <file>                   Export JNI boundary security audit report (.json or .md)
  --audit-sm                            Audit Java SecurityManager / AccessController deprecation and modern migration
  --sm-report <file>                    Export SecurityManager audit report (.json or .md)
  --sm-migrate                          Generate OpenRewrite recipe and migration guide for modern SM-free architecture
  --audit-http2                         Audit HTTP/2 Rapid Reset (CVE-2023-44487), CONTINUATION flood & multiplexing DoS
  --http2-report <file>                 Export HTTP/2 security audit report (.json or .md)
  --audit-json                          Audit Jakarta JSON-P / Jackson recursion stack exhaustion & parser bombs
  --json-report <file>                  Export JSON parser security audit report (.json or .md)
  --audit-cloud                         Audit AWS SDK v2 / Azure IMDSv1 SSRF fallback & STS externalId hijacking
  --cloud-report <file>                 Export Cloud SDK & credential security audit report (.json or .md)
  --audit-graphql                       Audit GraphQL Java & Netflix DGS query depth, cyclic fragments & directive bypass
  --graphql-report <file>               Export GraphQL security audit report (.json or .md)
  --audit-r2dbc                         Audit Spring Data R2DBC reactive SQLi, cursor backpressure & pool starvation
  --r2dbc-report <file>                 Export R2DBC reactive database security report (.json or .md)
  --audit-b3                            Audit Zipkin & Jaeger B3 header CRLF injection, MDC log forgery & trace spoofing
  --b3-report <file>                    Export B3 distributed tracing security audit report (.json or .md)
  --audit-amqp                          Audit Apache Pulsar & RabbitMQ dynamic routing key injection & DLQ loops
  --amqp-report <file>                  Export AMQP messaging security audit report (.json or .md)
  --audit-keystore                      Audit Java KeyStore (JKS/PKCS#12) weak PBE algorithms & tampering
  --keystore-report <file>              Export KeyStore security verification report (.json or .md)
  --audit-grpc                          Audit gRPC Java & Protobuf unbounded message size & reflection DoS
  --grpc-report <file>                  Export gRPC security audit report (.json or .md)
  --audit-actuator                      Audit Spring Boot Actuator heap dump exposure, unauthenticated endpoints & metrics DoS
  --actuator-report <file>              Export Actuator security audit report (.json or .md)
  --audit-redis                         Audit Redis command injection, distributed lock race hazards & plaintext transport
  --redis-report <file>                 Export Redis distributed lock & command security report (.json or .md)
  --audit-dubbo                         Audit Apache Dubbo & Hessian2 serialization filters, exposed QOS & $invoke RCE
  --dubbo-report <file>                 Export Dubbo RPC security audit report (.json or .md)
  --audit-vault                         Audit HashiCorp Vault token revocation, lease renewal & transit leaks
  --vault-report <file>                 Export HashiCorp Vault security audit report (.json or .md)
  --audit-cassandra                     Audit Cassandra & ScyllaDB CQL injection, ALLOW FILTERING & unpaged DoS
  --cassandra-report <file>             Export Cassandra security audit report (.json or .md)
  --audit-shiro                         Audit Apache Shiro RememberMe deserialization, session fixation & bypass
  --shiro-report <file>                 Export Apache Shiro security audit report (.json or .md)
  --audit-eureka                        Audit Eureka & Consul registry tampering, cleartext endpoints & MitM
  --eureka-report <file>                Export Eureka & Consul security audit report (.json or .md)
  --audit-resilience                    Audit Resilience4j & Hystrix circuit breaker fallback swallows & queue DoS
  --resilience-report <file>            Export Resilience4j security audit report (.json or .md)
  --audit-template                      Audit Velocity & FreeMarker SSTI, unsafe class resolvers & path traversal
  --template-report <file>              Export Velocity & FreeMarker template security report (.json or .md)
  --audit-camel                         Audit Apache Camel & Spring Integration route injection & header tampering
  --camel-report <file>                 Export Apache Camel security audit report (.json or .md)
  --audit-oidc                          Audit Micronaut Security & Keycloak OIDC token replay & clock skew
  --oidc-report <file>                  Export Micronaut Security & Keycloak OIDC report (.json or .md)
  --audit-search                        Audit Solr & Elasticsearch Lucene query injection & Painless script RCE
  --search-report <file>                Export Solr & Elasticsearch security audit report (.json or .md)
  --audit-workflow                      Audit Temporal & Camunda BPMN workflow signal/query injection, loop DoS & transport
  --workflow-report <file>              Export Temporal & Camunda BPMN workflow report (.json or .md)
  --audit-imdg                          Audit Apache Ignite & Hazelcast peer class loading RCE, missing TLS & credentials
  --imdg-report <file>                  Export Apache Ignite & Hazelcast IMDG report (.json or .md)
  --audit-graph                         Audit Neo4j & TinkerPop Gremlin Cypher/Gremlin injection, traversal bomb & TLS
  --graph-report <file>                 Export Neo4j & TinkerPop Gremlin graph security report (.json or .md)
  --audit-stream                        Audit Apache Flink & Spark Streaming state deserialization, unencrypted checkpoints & RocksDB memory DoS
  --stream-report <file>                Export Apache Flink & Spark Streaming security report (.json or .md)
  --audit-s3                            Audit MinIO & AWS S3 presigned URL expiration, public ACLs & missing SSE encryption
  --s3-report <file>                    Export MinIO & AWS S3 security audit report (.json or .md)
  --audit-queue                         Audit Apache Pulsar & RabbitMQ poison pill loops, storage exhaustion & replay storms
  --queue-report <file>                 Export Apache Pulsar & RabbitMQ DLQ security report (.json or .md)
  --audit-gateway                       Audit Envoy & Spring Cloud Gateway dynamic route injection, header smuggling & CORS
  --gateway-report <file>               Export Envoy & Spring Cloud Gateway security audit report (.json or .md)
  --audit-fault                         Audit Quarkus & Helidon MicroProfile Fault Tolerance fallbacks, bulkheads & retries
  --fault-report <file>                 Export MicroProfile Fault Tolerance security audit report (.json or .md)
  --audit-geode                         Audit Apache Geode & GemFire OQL injection, unauthenticated JMX, TLS & distributed locks
  --geode-report <file>                 Export Apache Geode & GemFire security audit report (.json or .md)
  --audit-kafka                         Audit Apache Kafka Streams, Debezium CDC & Schema Registry deserialization & mTLS
  --kafka-report <file>                 Export Apache Kafka Streams security audit report (.json or .md)
  --audit-batch                         Audit Spring & Jakarta Batch SQL injection, unbounded skip/retry & credential leaks
  --batch-report <file>                 Export Spring & Jakarta Batch security audit report (.json or .md)
  --audit-lake                          Audit Apache Iceberg & Delta Lake credential vending, path traversal & OOM scans
  --lake-report <file>                  Export Apache Iceberg & Delta Lake security audit report (.json or .md)
  --audit-dag                           Audit Apache Airflow Java SDK & Dagster dynamic DAG injection, XCom & DoS
  --dag-report <file>                   Export Apache Airflow & Dagster security audit report (.json or .md)
  --audit-olap                          Audit Apache Druid & ClickHouse JDBC SQL injection, vector scan DoS & TLS
  --olap-report <file>                  Export Apache Druid & ClickHouse OLAP security audit report (.json or .md)
  --audit-tokenizer                     Audit OpenSearch & Lucene custom tokenizer ReDoS, byte buffers & sandbox escapes
  --tokenizer-report <file>             Export OpenSearch & Lucene tokenizer security audit report (.json or .md)
  --audit-apm                           Audit Apache Pinpoint & SkyWalking APM bytecode injection, trace exfiltration & collector TLS
  --apm-report <file>                   Export Apache Pinpoint & SkyWalking APM security audit report (.json or .md)
  --audit-trino                         Audit Presto & Trino session property injection, raw SQL & coordinator TLS
  --trino-report <file>                 Export Presto & Trino security audit report (.json or .md)
  --audit-mqtt                          Audit Eclipse Mosquitto & HiveMQ MQTT topic injection, session exhaustion & TLS
  --mqtt-report <file>                  Export Eclipse Mosquitto & HiveMQ MQTT security audit report (.json or .md)
  --review-pr                           Run autonomous CI/CD pull request review against git diff
  --pr-diff <file>                      Path to unified git diff file for PR review
  --pr-output <file>                    Output path for PR review report (.json or .md)
  --suppress <ruleId:file:line>         Register a finding suppression with --reason
  --reason <text>                       Justification text for finding suppression
  --patch                               Generate unified diff (.patch) proposing secure remediations
  --remediate                           Automatically apply available remediation patches in-place
  --lsp                                 Launch Language Server Protocol (LSP v3.17) daemon over stdio
  -v, --version                         Print scanner version
  -h, --help                            Print this help documentation

EXAMPLES:
  java-vulncore ./src
  java-vulncore . --threads 4 --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push
  java-vulncore . --export-vex cyclonedx --vex-output vex-cyclonedx.json
  java-vulncore . --audit-wasm --wasm-policy wasi-policy.json
  java-vulncore . --audit-aot --aot-report aot-audit.json
  java-vulncore . --audit-reactive --reactive-report reactive-audit.md
  java-vulncore . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json
  java-vulncore . --review-pr --pr-diff pr.diff --pr-output pr-review.json
  java-vulncore . --generate-poc ./audit-pocs --generate-ebpf ./runtime-ebpf
  java-vulncore ./pom.xml --sca-only --format json
  java-vulncore . --format sarif --output results.sarif --fail-on high
  java-vulncore . --baseline .sarif-suppressions.json --show-suppressed
  java-vulncore . --advisory-file advisory-snapshot.json
  java-vulncore . --monorepo
  java-vulncore --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "Analytical batch query in private VPC"
  java-vulncore ./src --patch -o fixes.patch
  java-vulncore ./src --remediate
  java-vulncore --lsp
`);
}

if (args.includes('-h') || args.includes('--help')) {
  printHelp();
  process.exit(0);
}

if (args.includes('-v') || args.includes('--version')) {
  console.log('java-vulncore v3.13.0 (Apache Pinpoint/SkyWalking APM, Trino & MQTT Verifiers)');
  process.exit(0);
}

if (args.includes('--lsp')) {
  const server = new LspServer({
    inStream: process.stdin,
    outStream: process.stdout
  });
  server.start();
  // LSP server manages its own lifecycle over stdio
} else {
  let format = 'table';
  let outputFile = null;
  let sastOnly = false;
  let scaOnly = false;
  let failOn = null;
  let targetPath = '.';
  let useCache = false;
  let cacheFile = null;
  let cacheRemote = null;
  let cacheBackend = null;
  let cacheToken = null;
  let cachePull = false;
  let cachePush = false;
  let generatePatchOnly = false;
  let applyRemediation = false;
  let threads = null;
  let advisoryFile = null;
  let baseline = null;
  let showSuppressed = false;
  let monorepo = undefined;
  let microservices = false;
  let generateSeeds = null;
  let generatePoc = null;
  let generateEbpf = null;
  let ebpfFormat = 'all';
  let exportVex = null;
  let vexOutput = null;
  let signKey = null;
  let keyId = null;
  let auditWasm = false;
  let wasmPolicy = null;
  let auditLoom = false;
  let rewriteRecipe = null;
  let rewriteDryRun = true;
  let rewriteApply = false;
  let rewritePatch = null;
  let auditNative = false;
  let nativeReport = null;
  let auditAiml = false;
  let aimlReport = null;
  let auditPqc = false;
  let pqcReport = null;
  let pqcPlan = null;
  let dependencyFirewall = false;
  let firewallPolicy = null;
  let firewallReport = null;
  let auditAot = false;
  let aotReport = null;
  let aotConfig = null;
  let auditReactive = false;
  let reactiveReport = null;
  let auditHsm = false;
  let hsmReport = null;
  let hsmConfig = null;
  let auditSpiffe = false;
  let spiffeReport = null;
  let spiffeConfig = null;
  let auditNetty = false;
  let nettyReport = null;
  let nettyConfig = null;
  let auditPolyglot = false;
  let polyglotReport = null;
  let polyglotConfig = null;
  let auditTracing = false;
  let tracingReport = null;
  let tracingConfig = null;
  let auditKerberos = false;
  let kerberosReport = null;
  let krb5Config = null;
  let jaasConfig = null;
  let auditJca = false;
  let jcaReport = null;
  let securityProperties = null;
  let auditJfr = false;
  let jfrReport = null;
  let jfcConfig = null;
  let auditOAuth = false;
  let oauthReport = null;
  let oauthConfig = null;
  let auditZeroize = false;
  let zeroizeReport = null;
  let auditPgp = false;
  let pgpReport = null;
  let pgpKeyring = null;
  let auditJni = false;
  let jniReport = null;
  let auditSm = false;
  let smReport = null;
  let smMigrate = false;
  let auditHttp2 = false;
  let http2Report = null;
  let auditJson = false;
  let jsonReport = null;
  let auditCloud = false;
  let cloudReport = null;
  let auditGraphql = false;
  let graphqlReport = null;
  let auditR2dbc = false;
  let r2dbcReport = null;
  let auditB3 = false;
  let b3Report = null;
  let auditAmqp = false;
  let amqpReport = null;
  let auditKeystore = false;
  let keystoreReport = null;
  let auditGrpc = false;
  let grpcReport = null;
  let auditActuator = false;
  let actuatorReport = null;
  let auditRedis = false;
  let redisReport = null;
  let auditDubbo = false;
  let dubboReport = null;
  let auditVault = false;
  let vaultReport = null;
  let auditCassandra = false;
  let cassandraReport = null;
  let auditShiro = false;
  let shiroReport = null;
  let auditEureka = false;
  let eurekaReport = null;
  let auditResilience = false;
  let resilienceReport = null;
  let auditTemplate = false;
  let templateReport = null;
  let auditCamel = false;
  let camelReport = null;
  let auditOidc = false;
  let oidcReport = null;
  let auditSearch = false;
  let searchReport = null;
  let auditWorkflow = false;
  let workflowReport = null;
  let auditImdg = false;
  let imdgReport = null;
  let auditGraph = false;
  let graphReport = null;
  let auditStream = false;
  let streamReport = null;
  let auditS3 = false;
  let s3Report = null;
  let auditQueue = false;
  let queueReport = null;
  let auditGateway = false;
  let gatewayReport = null;
  let auditFault = false;
  let faultReport = null;
  let auditGeode = false;
  let geodeReport = null;
  let auditKafka = false;
  let kafkaReport = null;
  let auditBatch = false;
  let batchReport = null;
  let auditLake = false;
  let lakeReport = null;
  let auditDag = false;
  let dagReport = null;
  let auditOlap = false;
  let olapReport = null;
  let auditTokenizer = false;
  let tokenizerReport = null;
  let auditApm = false;
  let apmReport = null;
  let auditTrino = false;
  let trinoReport = null;
  let auditMqtt = false;
  let mqttReport = null;
  let reviewPr = false;
  let prDiff = null;
  let prOutput = null;
  let suppressTarget = null;
  let suppressReason = 'Approved security risk exception';

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--format' && i + 1 < args.length) {
      format = args[++i].toLowerCase();
    } else if ((arg === '-o' || arg === '--output') && i + 1 < args.length) {
      outputFile = args[++i];
    } else if (arg === '--sast-only') {
      sastOnly = true;
    } else if (arg === '--sca-only') {
      scaOnly = true;
    } else if (arg === '--fail-on' && i + 1 < args.length) {
      failOn = args[++i].toUpperCase();
    } else if (arg === '--cache') {
      useCache = true;
    } else if (arg === '--cache-file' && i + 1 < args.length) {
      useCache = true;
      cacheFile = args[++i];
    } else if (arg === '--cache-remote' && i + 1 < args.length) {
      cacheRemote = args[++i];
      useCache = true;
    } else if (arg === '--cache-backend' && i + 1 < args.length) {
      cacheBackend = args[++i];
    } else if (arg === '--cache-token' && i + 1 < args.length) {
      cacheToken = args[++i];
    } else if (arg === '--cache-pull') {
      cachePull = true;
      useCache = true;
    } else if (arg === '--cache-push') {
      cachePush = true;
      useCache = true;
    } else if (arg === '--clear-cache') {
      const targetCache = cacheFile || '.java-vulncore-cache.json';
      if (fs.existsSync(targetCache)) {
        fs.unlinkSync(targetCache);
        console.log(`[✓] Cleared cache file: ${targetCache}`);
      }
    } else if (arg === '--threads' && i + 1 < args.length) {
      threads = Number(args[++i]);
    } else if (arg === '--advisory-file' && i + 1 < args.length) {
      advisoryFile = args[++i];
    } else if (arg === '--baseline' && i + 1 < args.length) {
      baseline = args[++i];
    } else if (arg === '--show-suppressed') {
      showSuppressed = true;
    } else if (arg === '--monorepo') {
      monorepo = true;
    } else if (arg === '--microservices') {
      microservices = true;
    } else if (arg === '--generate-seeds' && i + 1 < args.length) {
      generateSeeds = args[++i];
    } else if (arg === '--generate-poc' && i + 1 < args.length) {
      generatePoc = args[++i];
    } else if (arg === '--generate-ebpf' && i + 1 < args.length) {
      generateEbpf = args[++i];
    } else if (arg === '--ebpf-format' && i + 1 < args.length) {
      ebpfFormat = args[++i].toLowerCase();
    } else if (arg === '--export-vex' && i + 1 < args.length) {
      exportVex = args[++i];
    } else if (arg === '--vex-output' && i + 1 < args.length) {
      vexOutput = args[++i];
    } else if (arg === '--sign-key' && i + 1 < args.length) {
      signKey = args[++i];
    } else if (arg === '--key-id' && i + 1 < args.length) {
      keyId = args[++i];
    } else if (arg === '--audit-wasm') {
      auditWasm = true;
    } else if (arg === '--wasm-policy' && i + 1 < args.length) {
      wasmPolicy = args[++i];
    } else if (arg === '--audit-loom') {
      auditLoom = true;
    } else if (arg === '--rewrite-recipe' && i + 1 < args.length) {
      rewriteRecipe = args[++i];
    } else if (arg === '--rewrite-dry-run') {
      rewriteDryRun = true;
    } else if (arg === '--rewrite-apply') {
      rewriteApply = true;
      rewriteDryRun = false;
    } else if (arg === '--rewrite-patch' && i + 1 < args.length) {
      rewritePatch = args[++i];
    } else if (arg === '--audit-native') {
      auditNative = true;
    } else if (arg === '--native-report' && i + 1 < args.length) {
      nativeReport = args[++i];
    } else if (arg === '--audit-aiml') {
      auditAiml = true;
    } else if (arg === '--aiml-report' && i + 1 < args.length) {
      aimlReport = args[++i];
    } else if (arg === '--audit-pqc') {
      auditPqc = true;
    } else if (arg === '--pqc-report' && i + 1 < args.length) {
      pqcReport = args[++i];
    } else if (arg === '--pqc-plan' && i + 1 < args.length) {
      pqcPlan = args[++i];
    } else if (arg === '--dependency-firewall') {
      dependencyFirewall = true;
    } else if (arg === '--firewall-policy' && i + 1 < args.length) {
      dependencyFirewall = true;
      firewallPolicy = args[++i];
    } else if (arg === '--firewall-report' && i + 1 < args.length) {
      dependencyFirewall = true;
      firewallReport = args[++i];
    } else if (arg === '--audit-aot') {
      auditAot = true;
    } else if (arg === '--aot-report' && i + 1 < args.length) {
      aotReport = args[++i];
    } else if (arg === '--aot-config' && i + 1 < args.length) {
      aotConfig = args[++i];
    } else if (arg === '--audit-reactive') {
      auditReactive = true;
    } else if (arg === '--reactive-report' && i + 1 < args.length) {
      reactiveReport = args[++i];
    } else if (arg === '--audit-hsm') {
      auditHsm = true;
    } else if (arg === '--hsm-report' && i + 1 < args.length) {
      hsmReport = args[++i];
    } else if (arg === '--hsm-config' && i + 1 < args.length) {
      hsmConfig = args[++i];
    } else if (arg === '--audit-spiffe') {
      auditSpiffe = true;
    } else if (arg === '--spiffe-report' && i + 1 < args.length) {
      spiffeReport = args[++i];
    } else if (arg === '--spiffe-config' && i + 1 < args.length) {
      spiffeConfig = args[++i];
    } else if (arg === '--audit-netty') {
      auditNetty = true;
    } else if (arg === '--netty-report' && i + 1 < args.length) {
      nettyReport = args[++i];
    } else if (arg === '--netty-config' && i + 1 < args.length) {
      nettyConfig = args[++i];
    } else if (arg === '--audit-polyglot') {
      auditPolyglot = true;
    } else if (arg === '--polyglot-report' && i + 1 < args.length) {
      polyglotReport = args[++i];
    } else if (arg === '--polyglot-config' && i + 1 < args.length) {
      polyglotConfig = args[++i];
    } else if (arg === '--audit-tracing') {
      auditTracing = true;
    } else if (arg === '--tracing-report' && i + 1 < args.length) {
      tracingReport = args[++i];
    } else if (arg === '--tracing-config' && i + 1 < args.length) {
      tracingConfig = args[++i];
    } else if (arg === '--audit-kerberos') {
      auditKerberos = true;
    } else if (arg === '--kerberos-report' && i + 1 < args.length) {
      kerberosReport = args[++i];
    } else if (arg === '--krb5-config' && i + 1 < args.length) {
      krb5Config = args[++i];
    } else if (arg === '--jaas-config' && i + 1 < args.length) {
      jaasConfig = args[++i];
    } else if (arg === '--audit-jca') {
      auditJca = true;
    } else if (arg === '--jca-report' && i + 1 < args.length) {
      jcaReport = args[++i];
    } else if (arg === '--security-properties' && i + 1 < args.length) {
      securityProperties = args[++i];
    } else if (arg === '--audit-jfr') {
      auditJfr = true;
    } else if (arg === '--jfr-report' && i + 1 < args.length) {
      jfrReport = args[++i];
    } else if (arg === '--jfc-config' && i + 1 < args.length) {
      jfcConfig = args[++i];
    } else if (arg === '--audit-oauth') {
      auditOAuth = true;
    } else if (arg === '--oauth-report' && i + 1 < args.length) {
      oauthReport = args[++i];
    } else if (arg === '--oauth-config' && i + 1 < args.length) {
      oauthConfig = args[++i];
    } else if (arg === '--audit-zeroize') {
      auditZeroize = true;
    } else if (arg === '--zeroize-report' && i + 1 < args.length) {
      zeroizeReport = args[++i];
    } else if (arg === '--audit-pgp') {
      auditPgp = true;
    } else if (arg === '--pgp-report' && i + 1 < args.length) {
      pgpReport = args[++i];
    } else if (arg === '--pgp-keyring' && i + 1 < args.length) {
      pgpKeyring = args[++i];
    } else if (arg === '--audit-jni') {
      auditJni = true;
    } else if (arg === '--jni-report' && i + 1 < args.length) {
      jniReport = args[++i];
    } else if (arg === '--audit-sm') {
      auditSm = true;
    } else if (arg === '--sm-report' && i + 1 < args.length) {
      smReport = args[++i];
    } else if (arg === '--sm-migrate') {
      smMigrate = true;
    } else if (arg === '--audit-http2') {
      auditHttp2 = true;
    } else if (arg === '--http2-report' && i + 1 < args.length) {
      http2Report = args[++i];
    } else if (arg === '--audit-json') {
      auditJson = true;
    } else if (arg === '--json-report' && i + 1 < args.length) {
      jsonReport = args[++i];
    } else if (arg === '--audit-cloud') {
      auditCloud = true;
    } else if (arg === '--cloud-report' && i + 1 < args.length) {
      cloudReport = args[++i];
    } else if (arg === '--audit-graphql') {
      auditGraphql = true;
    } else if (arg === '--graphql-report' && i + 1 < args.length) {
      graphqlReport = args[++i];
    } else if (arg === '--audit-r2dbc') {
      auditR2dbc = true;
    } else if (arg === '--r2dbc-report' && i + 1 < args.length) {
      r2dbcReport = args[++i];
    } else if (arg === '--audit-b3') {
      auditB3 = true;
    } else if (arg === '--b3-report' && i + 1 < args.length) {
      b3Report = args[++i];
    } else if (arg === '--audit-amqp') {
      auditAmqp = true;
    } else if (arg === '--amqp-report' && i + 1 < args.length) {
      amqpReport = args[++i];
    } else if (arg === '--audit-keystore') {
      auditKeystore = true;
    } else if (arg === '--keystore-report' && i + 1 < args.length) {
      keystoreReport = args[++i];
    } else if (arg === '--audit-grpc') {
      auditGrpc = true;
    } else if (arg === '--grpc-report' && i + 1 < args.length) {
      grpcReport = args[++i];
    } else if (arg === '--audit-actuator') {
      auditActuator = true;
    } else if (arg === '--actuator-report' && i + 1 < args.length) {
      actuatorReport = args[++i];
    } else if (arg === '--audit-redis') {
      auditRedis = true;
    } else if (arg === '--redis-report' && i + 1 < args.length) {
      redisReport = args[++i];
    } else if (arg === '--audit-dubbo') {
      auditDubbo = true;
    } else if (arg === '--dubbo-report' && i + 1 < args.length) {
      dubboReport = args[++i];
    } else if (arg === '--audit-vault') {
      auditVault = true;
    } else if (arg === '--vault-report' && i + 1 < args.length) {
      vaultReport = args[++i];
    } else if (arg === '--audit-cassandra') {
      auditCassandra = true;
    } else if (arg === '--cassandra-report' && i + 1 < args.length) {
      cassandraReport = args[++i];
    } else if (arg === '--audit-shiro') {
      auditShiro = true;
    } else if (arg === '--shiro-report' && i + 1 < args.length) {
      shiroReport = args[++i];
    } else if (arg === '--audit-eureka') {
      auditEureka = true;
    } else if (arg === '--eureka-report' && i + 1 < args.length) {
      eurekaReport = args[++i];
    } else if (arg === '--audit-resilience') {
      auditResilience = true;
    } else if (arg === '--resilience-report' && i + 1 < args.length) {
      resilienceReport = args[++i];
    } else if (arg === '--audit-template') {
      auditTemplate = true;
    } else if (arg === '--template-report' && i + 1 < args.length) {
      templateReport = args[++i];
    } else if (arg === '--audit-camel') {
      auditCamel = true;
    } else if (arg === '--camel-report' && i + 1 < args.length) {
      camelReport = args[++i];
    } else if (arg === '--audit-oidc') {
      auditOidc = true;
    } else if (arg === '--oidc-report' && i + 1 < args.length) {
      oidcReport = args[++i];
    } else if (arg === '--audit-search') {
      auditSearch = true;
    } else if (arg === '--search-report' && i + 1 < args.length) {
      searchReport = args[++i];
    } else if (arg === '--audit-workflow') {
      auditWorkflow = true;
    } else if (arg === '--workflow-report' && i + 1 < args.length) {
      workflowReport = args[++i];
    } else if (arg === '--audit-imdg') {
      auditImdg = true;
    } else if (arg === '--imdg-report' && i + 1 < args.length) {
      imdgReport = args[++i];
    } else if (arg === '--audit-graph') {
      auditGraph = true;
    } else if (arg === '--graph-report' && i + 1 < args.length) {
      graphReport = args[++i];
    } else if (arg === '--audit-stream') {
      auditStream = true;
    } else if (arg === '--stream-report' && i + 1 < args.length) {
      streamReport = args[++i];
    } else if (arg === '--audit-s3') {
      auditS3 = true;
    } else if (arg === '--s3-report' && i + 1 < args.length) {
      s3Report = args[++i];
    } else if (arg === '--audit-queue') {
      auditQueue = true;
    } else if (arg === '--queue-report' && i + 1 < args.length) {
      queueReport = args[++i];
    } else if (arg === '--audit-gateway') {
      auditGateway = true;
    } else if (arg === '--gateway-report' && i + 1 < args.length) {
      gatewayReport = args[++i];
    } else if (arg === '--audit-fault') {
      auditFault = true;
    } else if (arg === '--fault-report' && i + 1 < args.length) {
      faultReport = args[++i];
    } else if (arg === '--audit-geode') {
      auditGeode = true;
    } else if (arg === '--geode-report' && i + 1 < args.length) {
      geodeReport = args[++i];
    } else if (arg === '--audit-kafka') {
      auditKafka = true;
    } else if (arg === '--kafka-report' && i + 1 < args.length) {
      kafkaReport = args[++i];
    } else if (arg === '--audit-batch') {
      auditBatch = true;
    } else if (arg === '--batch-report' && i + 1 < args.length) {
      batchReport = args[++i];
    } else if (arg === '--audit-lake') {
      auditLake = true;
    } else if (arg === '--lake-report' && i + 1 < args.length) {
      lakeReport = args[++i];
    } else if (arg === '--audit-dag') {
      auditDag = true;
    } else if (arg === '--dag-report' && i + 1 < args.length) {
      dagReport = args[++i];
    } else if (arg === '--audit-olap') {
      auditOlap = true;
    } else if (arg === '--olap-report' && i + 1 < args.length) {
      olapReport = args[++i];
    } else if (arg === '--audit-tokenizer') {
      auditTokenizer = true;
    } else if (arg === '--tokenizer-report' && i + 1 < args.length) {
      tokenizerReport = args[++i];
    } else if (arg === '--audit-apm') {
      auditApm = true;
    } else if (arg === '--apm-report' && i + 1 < args.length) {
      apmReport = args[++i];
    } else if (arg === '--audit-trino') {
      auditTrino = true;
    } else if (arg === '--trino-report' && i + 1 < args.length) {
      trinoReport = args[++i];
    } else if (arg === '--audit-mqtt') {
      auditMqtt = true;
    } else if (arg === '--mqtt-report' && i + 1 < args.length) {
      mqttReport = args[++i];
    } else if (arg === '--review-pr' || arg === '--pr-review') {
      reviewPr = true;
    } else if (arg === '--pr-diff' && i + 1 < args.length) {
      prDiff = args[++i];
    } else if (arg === '--pr-output' && i + 1 < args.length) {
      prOutput = args[++i];
    } else if (arg === '--suppress' && i + 1 < args.length) {
      suppressTarget = args[++i];
    } else if (arg === '--reason' && i + 1 < args.length) {
      suppressReason = args[++i];
    } else if (arg === '--patch') {
      generatePatchOnly = true;
    } else if (arg === '--remediate') {
      applyRemediation = true;
    } else if (!arg.startsWith('-')) {
      targetPath = arg;
    }
  }

  // Handle suppression creation
  if (suppressTarget) {
    const parts = suppressTarget.split(':');
    if (parts.length < 3) {
      console.error('[Error] Invalid suppression target. Format: --suppress "<ruleId>:<file>:<line>"');
      process.exit(1);
    }
    const [ruleId, filePath, lineStr] = parts;
    const line = parseInt(lineStr, 10) || 1;
    const storeFile = baseline || '.sarif-suppressions.json';
    const store = new SuppressionStore({ filePath: storeFile });
    store.addSuppression({
      ruleId,
      file: filePath,
      line,
      status: 'accepted',
      justification: suppressReason,
      author: process.env.USER || process.env.USERNAME || 'security-team'
    });
    store.save(storeFile);
    console.log(`[✓] Registered suppression for ${ruleId} at ${filePath}:${line} in ${storeFile}`);
    process.exit(0);
  }

  const resolvedTarget = path.resolve(process.cwd(), targetPath);
  if (!fs.existsSync(resolvedTarget)) {
    console.error(`[Error] Target path does not exist: ${resolvedTarget}`);
    process.exit(1);
  }

  const activeCacheFile = cacheFile || '.java-vulncore-cache.json';
  let distCache = null;
  if (cacheRemote || cacheBackend || cachePull || cachePush) {
    distCache = new DistributedCache({
      remoteUrl: cacheRemote,
      backend: cacheBackend,
      token: cacheToken
    });
    if (cachePull) {
      const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.3.0' });
      const pulled = await distCache.pull(cacheKey, activeCacheFile);
      if (pulled) {
        console.log(`[✓] Successfully pulled CI cache snapshot from ${distCache.activeBackend}`);
        useCache = true;
      }
    }
  }

  const scanOptions = {
    sastOnly,
    scaOnly,
    useCache,
    cacheFile: activeCacheFile,
    threads,
    advisoryFile,
    baseline,
    showSuppressed,
    monorepo,
    microservices,
    generateSeeds,
    generatePoc,
    generateEbpf,
    ebpfFormat,
    exportVex,
    vexOutput,
    signKey,
    keyId,
    auditWasm,
    wasmPolicy,
    auditLoom,
    rewriteRecipe,
    rewriteApply,
    rewritePatch,
    auditNative,
    nativeReport,
    auditAiml,
    aimlReport,
    auditPqc,
    pqcReport,
    pqcPlan,
    dependencyFirewall,
    firewallPolicy,
    firewallReport,
    auditAot,
    aotReport,
    aotConfig,
    auditReactive,
    reactiveReport,
    auditHsm,
    hsmReport,
    hsmConfig,
    auditSpiffe,
    spiffeReport,
    spiffeConfig,
    auditNetty,
    nettyReport,
    nettyConfig,
    auditPolyglot,
    polyglotReport,
    polyglotConfig,
    auditTracing,
    tracingReport,
    tracingConfig,
    auditKerberos,
    kerberosReport,
    krb5Config,
    jaasConfig,
    auditJca,
    jcaReport,
    securityProperties,
    auditJfr,
    jfrReport,
    jfcConfig,
    auditOAuth,
    oauthReport,
    oauthConfig,
    auditZeroize,
    zeroizeReport,
    auditPgp,
    pgpReport,
    pgpKeyring,
    auditJni,
    jniReport,
    auditSm,
    smReport,
    smMigrate,
    auditHttp2,
    http2Report,
    auditJson,
    jsonReport,
    auditCloud,
    cloudReport,
    auditGraphql,
    graphqlReport,
    auditR2dbc,
    r2dbcReport,
    auditB3,
    b3Report,
    auditAmqp,
    amqpReport,
    auditKeystore,
    keystoreReport,
    auditGrpc,
    grpcReport,
    auditActuator,
    actuatorReport,
    auditRedis,
    redisReport,
    auditDubbo,
    dubboReport,
    auditVault,
    vaultReport,
    auditCassandra,
    cassandraReport,
    auditShiro,
    shiroReport,
    auditEureka,
    eurekaReport,
    auditResilience,
    resilienceReport,
    auditTemplate,
    templateReport,
    auditCamel,
    camelReport,
    auditOidc,
    oidcReport,
    auditSearch,
    searchReport,
    auditWorkflow,
    workflowReport,
    auditImdg,
    imdgReport,
    auditGraph,
    graphReport,
    auditStream,
    streamReport,
    auditS3,
    s3Report,
    auditQueue,
    queueReport,
    auditGateway,
    gatewayReport,
    auditFault,
    faultReport,
    auditGeode,
    geodeReport,
    auditKafka,
    kafkaReport,
    auditBatch,
    batchReport,
    auditLake,
    lakeReport,
    auditDag,
    dagReport,
    auditOlap,
    olapReport,
    auditTokenizer,
    tokenizerReport,
    auditApm,
    apmReport,
    auditTrino,
    trinoReport,
    auditMqtt,
    mqttReport
  };

  let results;
  if (threads && threads > 1) {
    results = await scanProjectAsync(resolvedTarget, scanOptions);
  } else {
    results = scanProject(resolvedTarget, scanOptions);
  }

  if (distCache && cachePush && fs.existsSync(activeCacheFile)) {
    const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.6.0' });
    const pushed = await distCache.push(cacheKey, activeCacheFile);
    if (pushed) {
      console.log(`[✓] Successfully pushed CI cache snapshot to ${distCache.activeBackend}`);
    }
  }

  if (exportVex && vexOutput) {
    console.log(`[✓] VEX attestation (${exportVex}) written to ${vexOutput}`);
  }

  if (wasmPolicy) {
    console.log(`[✓] WASI sandbox policy written to ${wasmPolicy}`);
  }

  if (nativeReport) {
    console.log(`[✓] Native memory safety report written to ${nativeReport}`);
  }

  if (aimlReport) {
    console.log(`[✓] AI/ML model security report written to ${aimlReport}`);
  }

  if (pqcReport) {
    console.log(`[✓] Post-quantum cryptography audit report written to ${pqcReport}`);
  }

  if (aotReport) {
    console.log(`[✓] Leyden AOT cache security report written to ${aotReport}`);
  }

  if (reactiveReport) {
    console.log(`[✓] Reactive stream security report written to ${reactiveReport}`);
  }

  if (hsmReport) {
    console.log(`[✓] HSM / PKCS#11 security report written to ${hsmReport}`);
  }

  if (spiffeReport) {
    console.log(`[✓] SPIFFE / mTLS workload identity report written to ${spiffeReport}`);
  }

  if (nettyReport) {
    console.log(`[✓] Netty off-heap memory leak report written to ${nettyReport}`);
  }

  if (polyglotReport) {
    console.log(`[✓] GraalVM Polyglot isolation report written to ${polyglotReport}`);
  }

  if (tracingReport) {
    console.log(`[✓] Distributed tracing audit report written to ${tracingReport}`);
  }

  if (kerberosReport) {
    console.log(`[✓] Kerberos security audit report written to ${kerberosReport}`);
  }

  if (jcaReport) {
    console.log(`[✓] JCA security audit report written to ${jcaReport}`);
  }

  if (jfrReport) {
    console.log(`[✓] JFR security audit report written to ${jfrReport}`);
  }

  if (oauthReport) {
    console.log(`[✓] OAuth 2.1 / DPoP security audit report written to ${oauthReport}`);
  }

  if (zeroizeReport) {
    console.log(`[✓] Secret zeroization security audit report written to ${zeroizeReport}`);
  }

  if (pgpReport) {
    console.log(`[✓] OpenPGP security audit report written to ${pgpReport}`);
  }

  if (jniReport) {
    console.log(`[✓] JNI boundary security audit report written to ${jniReport}`);
  }

  if (smReport) {
    console.log(`[✓] SecurityManager audit report written to ${smReport}`);
  }

  if (http2Report) {
    console.log(`[✓] HTTP/2 security audit report written to ${http2Report}`);
  }

  if (jsonReport) {
    console.log(`[✓] JSON parser security audit report written to ${jsonReport}`);
  }

  if (cloudReport) {
    console.log(`[✓] Cloud SDK & credential security audit report written to ${cloudReport}`);
  }

  if (graphqlReport) {
    console.log(`[✓] GraphQL security audit report written to ${graphqlReport}`);
  }

  if (r2dbcReport) {
    console.log(`[✓] R2DBC reactive database security report written to ${r2dbcReport}`);
  }

  if (b3Report) {
    console.log(`[✓] B3 distributed tracing security report written to ${b3Report}`);
  }

  if (amqpReport) {
    console.log(`[✓] AMQP messaging security audit report written to ${amqpReport}`);
  }

  if (keystoreReport) {
    console.log(`[✓] KeyStore security verification report written to ${keystoreReport}`);
  }

  if (grpcReport) {
    console.log(`[✓] gRPC security audit report written to ${grpcReport}`);
  }

  if (actuatorReport) {
    console.log(`[✓] Actuator security audit report written to ${actuatorReport}`);
  }

  if (redisReport) {
    console.log(`[✓] Redis security audit report written to ${redisReport}`);
  }

  if (dubboReport) {
    console.log(`[✓] Dubbo security audit report written to ${dubboReport}`);
  }

  if (vaultReport) {
    console.log(`[✓] HashiCorp Vault security audit report written to ${vaultReport}`);
  }

  if (cassandraReport) {
    console.log(`[✓] Cassandra security audit report written to ${cassandraReport}`);
  }

  if (shiroReport) {
    console.log(`[✓] Apache Shiro security audit report written to ${shiroReport}`);
  }

  if (eurekaReport) {
    console.log(`[✓] Eureka & Consul service discovery security audit report written to ${eurekaReport}`);
  }

  if (resilienceReport) {
    console.log(`[✓] Resilience4j & Hystrix circuit breaker security audit report written to ${resilienceReport}`);
  }

  if (templateReport) {
    console.log(`[✓] Apache Velocity & FreeMarker template security audit report written to ${templateReport}`);
  }

  if (camelReport) {
    console.log(`[✓] Apache Camel & Spring Integration security audit report written to ${camelReport}`);
  }

  if (oidcReport) {
    console.log(`[✓] Micronaut Security & Keycloak OIDC security audit report written to ${oidcReport}`);
  }

  if (searchReport) {
    console.log(`[✓] Apache Solr & Elasticsearch security audit report written to ${searchReport}`);
  }

  if (gatewayReport) {
    console.log(`[✓] Envoy & Spring Cloud Gateway security audit report written to ${gatewayReport}`);
  }

  if (faultReport) {
    console.log(`[✓] MicroProfile Fault Tolerance security audit report written to ${faultReport}`);
  }

  if (geodeReport) {
    console.log(`[✓] Apache Geode & GemFire security audit report written to ${geodeReport}`);
  }

  if (kafkaReport) {
    console.log(`[✓] Apache Kafka Streams security audit report written to ${kafkaReport}`);
  }

  if (batchReport) {
    console.log(`[✓] Spring & Jakarta Batch security audit report written to ${batchReport}`);
  }

  if (lakeReport) {
    console.log(`[✓] Apache Iceberg & Delta Lake security audit report written to ${lakeReport}`);
  }

  if (apmReport && fs.existsSync(path.resolve(process.cwd(), apmReport))) {
    console.log(`[✓] Apache Pinpoint & SkyWalking APM security audit report written to ${apmReport}`);
  }

  if (trinoReport && fs.existsSync(path.resolve(process.cwd(), trinoReport))) {
    console.log(`[✓] Presto & Trino security audit report written to ${trinoReport}`);
  }

  if (mqttReport && fs.existsSync(path.resolve(process.cwd(), mqttReport))) {
    console.log(`[✓] Eclipse Mosquitto & HiveMQ MQTT security audit report written to ${mqttReport}`);
  }

  if (smMigrate && results.smMigrationRecipe) {
    console.log(`[✓] Synthesized modern OpenRewrite migration recipe for SM-free architecture`);
  }

  if (pqcPlan) {
    try {
      const validator = new PqcValidator();
      const plan = validator.generateMigrationPlan(results.findings.filter(f => f.ruleId.startsWith('PQC-')));
      fs.writeFileSync(path.resolve(process.cwd(), pqcPlan), JSON.stringify(plan, null, 2), 'utf8');
      console.log(`[✓] Post-quantum migration plan written to ${pqcPlan}`);
    } catch (e) {
      console.warn(`[PQC Plan Notice] Error writing PQC plan: ${e.message}`);
    }
  }

  if (firewallReport) {
    console.log(`[✓] Supply chain dependency firewall report written to ${firewallReport}`);
  }

  if (results.firewallOutcome) {
    const fo = results.firewallOutcome;
    console.log(`\n=== [Supply Chain Continuous Dependency Firewall] ===`);
    console.log(`  Verdict: ${fo.verdict} | Dependencies: ${fo.summary.totalDependencies} | Reachable CVEs: ${fo.summary.reachableVulnerabilities}`);
    console.log(`  VEX Justifications (code_not_reachable): ${fo.summary.unreachableDependencies} | Policy Violations: ${fo.summary.manifestViolations}`);
  }

  if (results.rewriteOutcome) {
    const ro = results.rewriteOutcome;
    console.log(`\n=== [OpenRewrite Security Recipes Summary] ===`);
    console.log(`  Mode: ${ro.dryRun ? 'Dry-Run (Simulated)' : 'In-Place Refactoring'}`);
    console.log(`  Files scanned: ${ro.filesScanned} | Files modified: ${ro.filesModified} | Changes: ${ro.totalChanges}`);
    if (ro.recipesSummary && ro.recipesSummary.length > 0) {
      for (const r of ro.recipesSummary) {
        console.log(`  - [${r.id}]: ${r.count} modification(s)`);
      }
    }
    if (ro.patchWritten) {
      console.log(`  [✓] Migration patch written to: ${rewritePatch}`);
    }
  }

  // Handle autonomous PR Review
  if (reviewPr) {
    const reviewer = new PrReviewer();
    let diffText = '';
    if (prDiff && fs.existsSync(prDiff)) {
      diffText = fs.readFileSync(path.resolve(process.cwd(), prDiff), 'utf8');
    } else if (!prDiff) {
      try {
        const { execSync } = await import('node:child_process');
        diffText = execSync('git diff HEAD~1', { encoding: 'utf8' });
      } catch {
        diffText = '';
      }
    }

    const reviewResult = reviewer.review({
      diffText,
      diffFile: prDiff,
      findings: results.findings,
      options: { workspaceRoot: resolvedTarget }
    });

    if (prOutput) {
      reviewer.exportReview(reviewResult, prOutput);
      console.log(`[✓] PR review output saved to ${prOutput}`);
    } else {
      console.log(reviewResult.githubReview.body);
    }

    if (reviewResult.event === 'REQUEST_CHANGES' && failOn) {
      process.exit(1);
    }
    process.exit(0);
  }

  // Handle automated remediation and patch generation
  if (generatePatchOnly || format === 'patch' || applyRemediation) {
    const findingsByFile = new Map();
    for (const f of results.findings) {
      if (PatchGenerator.canRemediate(f)) {
        const fileKey = path.isAbsolute(f.file) ? f.file : path.resolve(resolvedTarget, f.file);
        if (!findingsByFile.has(fileKey)) {
          findingsByFile.set(fileKey, []);
        }
        findingsByFile.get(fileKey).push(f);
      }
    }

    let fullPatchDiff = '';
    let totalRemediated = 0;

    for (const [absFile, fileFindings] of findingsByFile.entries()) {
      if (fs.existsSync(absFile)) {
        const origCode = fs.readFileSync(absFile, 'utf8');
        const rel = path.relative(process.cwd(), absFile).replace(/\\/g, '/');
        const res = PatchGenerator.applyAllPatches(origCode, fileFindings, { filePath: rel });

        if (res.diff) {
          fullPatchDiff += res.diff;
          totalRemediated += res.appliedCount;
        }

        if (applyRemediation && res.appliedCount > 0) {
          fs.writeFileSync(absFile, res.remediatedSource, 'utf8');
          console.log(`[✓ Remediated] Applied ${res.appliedCount} fix(es) to ${rel}`);
        }
      }
    }

    if (generatePatchOnly || format === 'patch') {
      if (outputFile) {
        fs.writeFileSync(path.resolve(process.cwd(), outputFile), fullPatchDiff, 'utf8');
        console.log(`[✓] Unified diff patch written to ${outputFile} (${totalRemediated} remediations)`);
      } else {
        console.log(fullPatchDiff || '[Notice] No automated remediations available for detected findings.');
      }
      process.exit(0);
    }

    if (applyRemediation) {
      console.log(`[✓] Completed automatic remediation. Total fixes applied: ${totalRemediated}`);
      process.exit(0);
    }
  }

  let formattedOutput = '';
  switch (format) {
    case 'json':
      formattedOutput = JsonReporter.format(results);
      break;
    case 'sarif':
      formattedOutput = SarifReporter.format(results);
      break;
    case 'markdown':
    case 'md':
      formattedOutput = MarkdownReporter.format(results);
      break;
    case 'table':
    default:
      formattedOutput = ConsoleReporter.format(results);
      break;
  }

  if (outputFile) {
    fs.writeFileSync(path.resolve(process.cwd(), outputFile), formattedOutput, 'utf8');
    console.log(`[✓] Report written to ${outputFile}`);
  } else {
    console.log(formattedOutput);
  }

  // Evaluate fail-on condition
  if (failOn) {
    const SEV_LEVELS = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    const threshold = SEV_LEVELS[failOn] || 3;
    const hasFailure = results.findings.some(f => (SEV_LEVELS[f.severity] || 0) >= threshold);
    if (hasFailure) {
      process.exit(1);
    }
  }

  process.exit(0);
}
