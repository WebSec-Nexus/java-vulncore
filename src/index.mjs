// Role: Main Library API for java-vulncore
// Flow: Export scanner APIs (scanSource, scanProject, scanProjectAsync, scanSca) + core components
// Boundary: Pure JavaScript ESM, zero external dependencies

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from './core/java_ast_parser.mjs';
import { KotlinParser } from './core/kotlin_parser.mjs';
import { RuleManager } from './rules/rule_manager.mjs';
import { ScaEngine } from './sca/sca_engine.mjs';
import { ConsoleReporter, JsonReporter, SarifReporter, MarkdownReporter } from './reporter/index.mjs';
import { CvssCalculator } from './cve/cvss_calculator.mjs';
import { CdiBeanGraph } from './core/cdi_bean_graph.mjs';
import { GraalvmReflectionScanner } from './core/graalvm_reflection.mjs';
import { GadgetChainAnalyzer } from './core/gadget_chain_analyzer.mjs';
import { AstCache } from './core/ast_cache.mjs';
import { PatchGenerator } from './remediation/patch_generator.mjs';
import { LspServer } from './lsp/lsp_server.mjs';
import { WorkerPool } from './worker/worker_pool.mjs';
import { AdvisoryStream } from './advisory/advisory_stream.mjs';
import { MonorepoGraph } from './core/monorepo_graph.mjs';
import { SuppressionStore } from './triage/suppression_store.mjs';
import { ManifestAuditor } from './android/manifest_auditor.mjs';
import { AndroidSecurityRules } from './android/android_rules.mjs';
import { MicroserviceTracer } from './microservices/microservice_tracer.mjs';
import { DistributedCallGraph } from './microservices/distributed_call_graph.mjs';
import { FuzzSeedGenerator } from './fuzz/seed_generator.mjs';
import { DistributedCache, LocalCacheAdapter, HttpCacheAdapter, S3CacheAdapter } from './cache/distributed_cache.mjs';
import { PoCSynthesizer, ConstraintSolver } from './verify/poc_synthesizer.mjs';
import { EbpfPolicyGenerator, SYSCALL_PROBES } from './ebpf/policy_generator.mjs';
import {
  VexAttestation,
  generateCycloneDxVex,
  generateSpdxVex,
  buildInTotoEnvelope,
  computePae,
  signEnvelope,
  verifyEnvelope,
  CYCLONEDX_JUSTIFICATIONS,
  SPDX_JUSTIFICATIONS
} from './attestation/vex_attestation.mjs';
import {
  WasmPolicyAuditor,
  validateWasmBinary,
  generateWasiPolicy,
  readVarUint,
  readWasmString,
  WASM_SECURITY_RULES
} from './wasm/wasm_policy_auditor.mjs';
import { PrReviewer, PrDiffParser, PrReviewEngine } from './ci/pr_reviewer.mjs';
import { VirtualThreadAnalyzer, LOOM_SECURITY_RULES } from './loom/virtual_thread_analyzer.mjs';
import { RecipeRunner } from './rewrite/recipe_runner.mjs';
import { SECURITY_RECIPES } from './rewrite/security_recipes.mjs';
import { NativeMemoryAuditor, NATIVE_SECURITY_RULES } from './native/native_memory_auditor.mjs';
import { AimlModelAuditor, AIML_SECURITY_RULES } from './aiml/aiml_model_auditor.mjs';
import { PqcValidator, PQC_RULES, PQC_STANDARDS } from './crypto/pqc_validator.mjs';
import { DependencyFirewall, FIREWALL_RULES, VexReachabilityGraph } from './sca/dependency_firewall.mjs';
import { AotCacheVerifier, AOT_SECURITY_RULES } from './aot/aot_cache_verifier.mjs';
import { ReactiveStreamVerifier, REACTIVE_SECURITY_RULES } from './reactive/reactive_stream_verifier.mjs';
import { HsmKeyAuditor, HSM_SECURITY_RULES } from './hsm/hsm_key_auditor.mjs';
import { SpiffeWorkloadVerifier, SPIFFE_SECURITY_RULES } from './spiffe/spiffe_workload_verifier.mjs';
import { NettyLeakDetector, NETTY_SECURITY_RULES } from './netty/netty_leak_detector.mjs';
import { PolyglotIsolationAuditor, POLYGLOT_SECURITY_RULES } from './polyglot/polyglot_isolation_auditor.mjs';
import { DistributedTraceAuditor, TRACE_SECURITY_RULES } from './tracing/distributed_trace_auditor.mjs';
import { KerberosGssAuditor, KERBEROS_SECURITY_RULES } from './kerberos/kerberos_gss_auditor.mjs';
import { JcaProviderVerifier, JCA_SECURITY_RULES } from './jca/jca_provider_verifier.mjs';
import { JfrEventAuditor, JFR_SECURITY_RULES } from './jfr/jfr_event_auditor.mjs';
import { SecretZeroizationVerifier, ZERO_SECURITY_RULES } from './memory/secret_zeroization_verifier.mjs';
import { DpopMtlsAuditor, OAUTH_SECURITY_RULES } from './oauth/dpop_mtls_auditor.mjs';
import { OpenPgpVerifier, PGP_SECURITY_RULES } from './pgp/openpgp_verifier.mjs';
import { JniBoundaryAuditor, JNI_SECURITY_RULES } from './jni/jni_boundary_auditor.mjs';
import { SecurityManagerAuditor, SM_SECURITY_RULES } from './securitymanager/security_manager_auditor.mjs';
import { Http2SecurityAuditor, HTTP2_SECURITY_RULES } from './http2/http2_security_auditor.mjs';
import { JsonParserAuditor, JSON_SECURITY_RULES } from './json/json_parser_auditor.mjs';
import { CloudCredentialAuditor, CLOUD_SECURITY_RULES } from './cloud/cloud_credential_auditor.mjs';
import { GraphqlSecurityAuditor, GRAPHQL_SECURITY_RULES } from './graphql/graphql_security_auditor.mjs';
import { R2dbcSecurityVerifier, R2DBC_SECURITY_RULES } from './r2dbc/r2dbc_security_verifier.mjs';
import { B3TraceVerifier, B3_SECURITY_RULES } from './b3/b3_trace_verifier.mjs';
import { AmqpSecurityAuditor, AMQP_SECURITY_RULES } from './amqp/amqp_security_auditor.mjs';
import { KeystoreSecurityVerifier, KEYSTORE_SECURITY_RULES } from './keystore/keystore_security_verifier.mjs';
import { GrpcSecurityVerifier, GRPC_SECURITY_RULES } from './grpc/grpc_security_verifier.mjs';
import { ActuatorSecurityAuditor, ACTUATOR_SECURITY_RULES } from './actuator/actuator_security_auditor.mjs';
import { RedisSecurityVerifier, REDIS_SECURITY_RULES } from './redis/redis_security_verifier.mjs';
import { DubboSecurityVerifier, DUBBO_SECURITY_RULES } from './dubbo/dubbo_security_verifier.mjs';
import { VaultSecurityVerifier, VAULT_SECURITY_RULES } from './vault/vault_security_verifier.mjs';
import { CassandraSecurityAuditor, CASSANDRA_SECURITY_RULES } from './cassandra/cassandra_security_auditor.mjs';
import { ShiroSecurityVerifier, SHIRO_SECURITY_RULES } from './shiro/shiro_security_verifier.mjs';
import { EurekaSecurityVerifier, EUREKA_SECURITY_RULES } from './eureka/eureka_security_verifier.mjs';
import { ResilienceSecurityAuditor, RESILIENCE_SECURITY_RULES } from './resilience/resilience_security_auditor.mjs';
import { TemplateSecurityVerifier, TEMPLATE_SECURITY_RULES } from './template/template_security_verifier.mjs';
import { CamelSecurityAuditor, CAMEL_SECURITY_RULES } from './camel/camel_security_auditor.mjs';
import { OidcSecurityVerifier, OIDC_SECURITY_RULES } from './oidc/oidc_security_verifier.mjs';
import { SearchSecurityVerifier, SEARCH_SECURITY_RULES } from './search/search_security_verifier.mjs';
import { WorkflowSecurityAuditor, WORKFLOW_SECURITY_RULES } from './workflow/workflow_security_auditor.mjs';
import { ImdgSecurityVerifier, IMDG_SECURITY_RULES } from './imdg/imdg_security_verifier.mjs';
import { GraphSecurityAuditor, GRAPH_SECURITY_RULES } from './graph/graph_security_auditor.mjs';
import { StreamSecurityAuditor, STREAM_SECURITY_RULES } from './stream/stream_security_auditor.mjs';
import { S3SecurityAuditor, S3_SECURITY_RULES } from './s3/s3_security_auditor.mjs';
import { QueueSecurityVerifier, QUEUE_SECURITY_RULES } from './queue/queue_security_verifier.mjs';
import { GatewaySecurityAuditor, GATEWAY_SECURITY_RULES } from './gateway/gateway_security_auditor.mjs';
import { FaultToleranceVerifier, FAULT_TOLERANCE_RULES } from './fault/fault_tolerance_verifier.mjs';
import { GeodeSecurityAuditor, GEODE_SECURITY_RULES } from './geode/geode_security_auditor.mjs';
import { KafkaStreamAuditor, KAFKA_SECURITY_RULES } from './kafka/kafka_stream_auditor.mjs';
import { BatchSecurityAuditor, BATCH_SECURITY_RULES } from './batch/batch_security_auditor.mjs';
import { LakeTableAuditor, LAKE_SECURITY_RULES } from './lake/lake_table_auditor.mjs';
import { DagSecurityAuditor, DAG_SECURITY_RULES } from './dag/dag_security_auditor.mjs';
import { OlapSecurityAuditor, OLAP_SECURITY_RULES } from './olap/olap_security_auditor.mjs';
import { TokenizerSecurityAuditor, TOKENIZER_SECURITY_RULES } from './tokenizer/tokenizer_security_auditor.mjs';
import { ApmSecurityAuditor, APM_SECURITY_RULES, auditApm, exportApmReport } from './apm/apm_security_auditor.mjs';
import { TrinoSecurityVerifier, TRINO_SECURITY_RULES, auditTrino, exportTrinoReport } from './trino/trino_security_verifier.mjs';
import { MqttSecurityVerifier, MQTT_SECURITY_RULES, auditMqtt, exportMqttReport } from './mqtt/mqtt_security_verifier.mjs';

export {
  JavaParser,
  KotlinParser,
  RuleManager,
  ScaEngine,
  CvssCalculator,
  CdiBeanGraph,
  GraalvmReflectionScanner,
  GadgetChainAnalyzer,
  AstCache,
  PatchGenerator,
  LspServer,
  WorkerPool,
  AdvisoryStream,
  MonorepoGraph,
  SuppressionStore,
  ManifestAuditor,
  AndroidSecurityRules,
  MicroserviceTracer,
  DistributedCallGraph,
  FuzzSeedGenerator,
  DistributedCache,
  LocalCacheAdapter,
  HttpCacheAdapter,
  S3CacheAdapter,
  PoCSynthesizer,
  ConstraintSolver,
  EbpfPolicyGenerator,
  SYSCALL_PROBES,
  VexAttestation,
  generateCycloneDxVex,
  generateSpdxVex,
  buildInTotoEnvelope,
  computePae,
  signEnvelope,
  verifyEnvelope,
  CYCLONEDX_JUSTIFICATIONS,
  SPDX_JUSTIFICATIONS,
  WasmPolicyAuditor,
  validateWasmBinary,
  generateWasiPolicy,
  readVarUint,
  readWasmString,
  WASM_SECURITY_RULES,
  PrReviewer,
  PrDiffParser,
  PrReviewEngine,
  VirtualThreadAnalyzer,
  LOOM_SECURITY_RULES,
  RecipeRunner,
  SECURITY_RECIPES,
  NativeMemoryAuditor,
  NATIVE_SECURITY_RULES,
  AimlModelAuditor,
  AIML_SECURITY_RULES,
  PqcValidator,
  PQC_RULES,
  PQC_STANDARDS,
  DependencyFirewall,
  FIREWALL_RULES,
  VexReachabilityGraph,
  AotCacheVerifier,
  AOT_SECURITY_RULES,
  ReactiveStreamVerifier,
  REACTIVE_SECURITY_RULES,
  HsmKeyAuditor,
  HSM_SECURITY_RULES,
  SpiffeWorkloadVerifier,
  SPIFFE_SECURITY_RULES,
  NettyLeakDetector,
  NETTY_SECURITY_RULES,
  PolyglotIsolationAuditor,
  POLYGLOT_SECURITY_RULES,
  DistributedTraceAuditor,
  TRACE_SECURITY_RULES,
  KerberosGssAuditor,
  KERBEROS_SECURITY_RULES,
  JcaProviderVerifier,
  JCA_SECURITY_RULES,
  JfrEventAuditor,
  JFR_SECURITY_RULES,
  SecretZeroizationVerifier,
  ZERO_SECURITY_RULES,
  DpopMtlsAuditor,
  OAUTH_SECURITY_RULES,
  OpenPgpVerifier,
  PGP_SECURITY_RULES,
  JniBoundaryAuditor,
  JNI_SECURITY_RULES,
  SecurityManagerAuditor,
  SM_SECURITY_RULES,
  Http2SecurityAuditor,
  HTTP2_SECURITY_RULES,
  JsonParserAuditor,
  JSON_SECURITY_RULES,
  CloudCredentialAuditor,
  CLOUD_SECURITY_RULES,
  GraphqlSecurityAuditor,
  GRAPHQL_SECURITY_RULES,
  R2dbcSecurityVerifier,
  R2DBC_SECURITY_RULES,
  B3TraceVerifier,
  B3_SECURITY_RULES,
  AmqpSecurityAuditor,
  AMQP_SECURITY_RULES,
  KeystoreSecurityVerifier,
  KEYSTORE_SECURITY_RULES,
  GrpcSecurityVerifier,
  GRPC_SECURITY_RULES,
  ActuatorSecurityAuditor,
  ACTUATOR_SECURITY_RULES,
  RedisSecurityVerifier,
  REDIS_SECURITY_RULES,
  DubboSecurityVerifier,
  DUBBO_SECURITY_RULES,
  VaultSecurityVerifier,
  VAULT_SECURITY_RULES,
  CassandraSecurityAuditor,
  CASSANDRA_SECURITY_RULES,
  ShiroSecurityVerifier,
  SHIRO_SECURITY_RULES,
  EurekaSecurityVerifier,
  EUREKA_SECURITY_RULES,
  ResilienceSecurityAuditor,
  RESILIENCE_SECURITY_RULES,
  TemplateSecurityVerifier,
  TEMPLATE_SECURITY_RULES,
  CamelSecurityAuditor,
  CAMEL_SECURITY_RULES,
  OidcSecurityVerifier,
  OIDC_SECURITY_RULES,
  SearchSecurityVerifier,
  SEARCH_SECURITY_RULES,
  WorkflowSecurityAuditor,
  WORKFLOW_SECURITY_RULES,
  ImdgSecurityVerifier,
  IMDG_SECURITY_RULES,
  GraphSecurityAuditor,
  GRAPH_SECURITY_RULES,
  StreamSecurityAuditor,
  STREAM_SECURITY_RULES,
  S3SecurityAuditor,
  S3_SECURITY_RULES,
  QueueSecurityVerifier,
  QUEUE_SECURITY_RULES,
  GatewaySecurityAuditor,
  GATEWAY_SECURITY_RULES,
  FaultToleranceVerifier,
  FAULT_TOLERANCE_RULES,
  GeodeSecurityAuditor,
  GEODE_SECURITY_RULES,
  KafkaStreamAuditor,
  KAFKA_SECURITY_RULES,
  BatchSecurityAuditor,
  BATCH_SECURITY_RULES,
  LakeTableAuditor,
  LAKE_SECURITY_RULES,
  DagSecurityAuditor,
  DAG_SECURITY_RULES,
  OlapSecurityAuditor,
  OLAP_SECURITY_RULES,
  TokenizerSecurityAuditor,
  TOKENIZER_SECURITY_RULES,
  ApmSecurityAuditor,
  APM_SECURITY_RULES,
  auditApm,
  exportApmReport,
  TrinoSecurityVerifier,
  TRINO_SECURITY_RULES,
  auditTrino,
  exportTrinoReport,
  MqttSecurityVerifier,
  MQTT_SECURITY_RULES,
  auditMqtt,
  exportMqttReport,
  ConsoleReporter,
  JsonReporter,
  SarifReporter,
  MarkdownReporter
};

export function scanSource(source, filename = 'Source.java', options = {}) {
  const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
  const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
  const ruleManager = new RuleManager();
  const findings = ruleManager.runAll(ast);
  findings.push(...AndroidSecurityRules.checkAll(ast));

  if (options.auditLoom || source.includes('ofVirtual') || source.includes('StructuredTaskScope') || source.includes('synchronized')) {
    const loom = new VirtualThreadAnalyzer();
    findings.push(...loom.analyzeAst(ast, filename, source));
  }

  if (options.auditNative || source.includes('foreign') || source.includes('native')) {
    const nativeAuditor = new NativeMemoryAuditor();
    findings.push(...nativeAuditor.auditSource(source, filename));
  }

  if (options.auditAiml || source.includes('createSession') || source.includes('Model.load') || source.includes('registerCustomOp') || source.includes('OnnxTensor')) {
    const aimlAuditor = new AimlModelAuditor();
    findings.push(...aimlAuditor.auditAst(ast, filename, source));
  }

  if (options.auditPqc || source.includes('getInstance') || source.includes('KeyPairGenerator') || source.includes('KeyAgreement') || source.includes('Signature')) {
    const pqcValidator = new PqcValidator();
    findings.push(...pqcValidator.auditAst(ast, filename, source));
  }

  if (options.auditAot || source.includes('AOTCache') || source.includes('AOTMode') || source.includes('SecureRandom') || source.includes('static {')) {
    const aotVerifier = new AotCacheVerifier();
    findings.push(...aotVerifier.auditAst(ast, filename, source));
  }

  if (options.auditReactive || source.includes('Flux') || source.includes('Multi') || source.includes('Flowable') || source.includes('subscribeOn') || source.includes('onErrorResume') || source.includes('SseEventSink')) {
    const reactiveVerifier = new ReactiveStreamVerifier();
    findings.push(...reactiveVerifier.auditAst(ast, filename, source));
  }

  if (options.auditHsm || source.includes('PKCS11') || source.includes('SunPKCS11') || source.includes('PasswordProtection') || source.includes('CKA_EXTRACTABLE')) {
    const hsmAuditor = new HsmKeyAuditor();
    findings.push(...hsmAuditor.auditAst(ast, filename, source));
  }

  if (options.auditSpiffe || source.includes('spiffe') || source.includes('Spiffe') || source.includes('SVID') || source.includes('SPIRE') || source.includes('mTLS')) {
    const spiffeVerifier = new SpiffeWorkloadVerifier();
    findings.push(...spiffeVerifier.auditAst(ast, filename, source));
  }

  if (options.auditNetty || source.includes('ByteBuf') || source.includes('ResourceLeakDetector') || source.includes('ChannelInboundHandler')) {
    const nettyDetector = new NettyLeakDetector();
    findings.push(...nettyDetector.auditAst(ast, filename, source));
  }

  if (options.auditPolyglot || source.includes('HostAccess') || source.includes('allowAllAccess') || source.includes('Polyglot') || source.includes('org.graalvm.polyglot') || source.includes('allowNativeAccess')) {
    const polyglotAuditor = new PolyglotIsolationAuditor();
    findings.push(...polyglotAuditor.auditAst(ast, filename, source));
  }

  if (options.auditTracing || source.includes('opentelemetry') || source.includes('traceparent') || source.includes('tracestate') || source.includes('Baggage') || source.includes('Span.current')) {
    const traceAuditor = new DistributedTraceAuditor();
    findings.push(...traceAuditor.auditSource(source, filename));
  }

  if (options.auditKerberos || source.includes('jgss') || source.includes('GSSContext') || source.includes('Krb5LoginModule') || source.includes('Kerberos')) {
    const kerbAuditor = new KerberosGssAuditor();
    findings.push(...kerbAuditor.auditSource(source, filename));
  }

  if (options.auditJca || source.includes('Security.insertProviderAt') || source.includes('CipherSpi') || source.includes('SignatureSpi') || source.includes('Provider')) {
    const jcaVerifier = new JcaProviderVerifier();
    findings.push(...jcaVerifier.auditSource(source, filename));
  }

  if (options.auditJfr || source.includes('jdk.jfr') || source.includes('FlightRecorder') || source.includes('Event') || source.includes('.jfc')) {
    const jfrAuditor = new JfrEventAuditor();
    findings.push(...jfrAuditor.auditSource(source, filename));
  }

  if (options.auditZeroize || options.auditZeroization) {
    const zeroVerifier = new SecretZeroizationVerifier();
    findings.push(...zeroVerifier.auditSource(source, filename));
  }

  if (options.auditOAuth || source.includes('oauth2ResourceServer') || source.includes('DPoP') || source.includes('dpop') || source.includes('BearerTokenAuthenticationFilter') || source.includes('codeChallengeMethod') || source.includes('code_challenge_method')) {
    const oauthAuditor = new DpopMtlsAuditor();
    findings.push(...oauthAuditor.auditSource(source, filename));
  }

  if (options.auditPgp || source.includes('openpgp') || source.includes('PGPSignature') || source.includes('ArmoredInputStream') || source.includes('PGPPublicKeyRing')) {
    const pgpVerifier = new OpenPgpVerifier();
    findings.push(...pgpVerifier.auditSource(source, filename));
  }

  if (options.auditJni || source.includes('native') || source.includes('GetByteArrayElements') || source.includes('GetStringUTFChars') || source.includes('System.load')) {
    const jniAuditor = new JniBoundaryAuditor();
    findings.push(...jniAuditor.auditSource(source, filename));
  }

  if (options.auditSm || source.includes('SecurityManager') || source.includes('AccessController.doPrivileged') || source.includes('System.setSecurityManager')) {
    const smAuditor = new SecurityManagerAuditor();
    findings.push(...smAuditor.auditSource(source, filename));
  }

  if (options.auditHttp2 || source.includes('http2') || source.includes('Http2') || source.includes('HTTP2')) {
    const http2Auditor = new Http2SecurityAuditor();
    findings.push(...http2Auditor.auditSource(source, filename));
  }

  if (options.auditJson || source.includes('jackson') || source.includes('jakarta.json') || source.includes('ObjectMapper') || source.includes('JsonParser') || source.includes('gson') || source.includes('fastjson')) {
    const jsonAuditor = new JsonParserAuditor();
    findings.push(...jsonAuditor.auditSource(source, filename));
  }

  if (options.auditCloud || source.includes('awssdk') || source.includes('AssumeRole') || source.includes('DefaultAzureCredential') || source.includes('169.254.169.254')) {
    const cloudAuditor = new CloudCredentialAuditor();
    findings.push(...cloudAuditor.auditSource(source, filename));
  }

  if (options.auditGraphql || source.includes('graphql') || source.includes('GraphQL') || source.includes('DgsMutation') || source.includes('DgsQuery')) {
    const gqlAuditor = new GraphqlSecurityAuditor();
    findings.push(...gqlAuditor.auditSource(source, filename));
  }

  if (options.auditR2dbc || source.includes('r2dbc') || source.includes('DatabaseClient') || source.includes('ConnectionPoolConfiguration') || source.includes('TransactionalOperator')) {
    const r2dbcVerifier = new R2dbcSecurityVerifier();
    findings.push(...r2dbcVerifier.auditSource(source, filename));
  }

  if (options.auditB3 || source.includes('X-B3-') || source.includes('TraceContext') || source.includes('OkHttpSender') || (source.includes('MDC.put') && source.includes('traceId'))) {
    const b3Verifier = new B3TraceVerifier();
    findings.push(...b3Verifier.auditSource(source, filename));
  }

  if (options.auditAmqp || source.includes('rabbitTemplate') || source.includes('RabbitTemplate') || source.includes('pulsarClient') || source.includes('amqp://') || source.includes('pulsar://') || source.includes('basicNack')) {
    const amqpAuditor = new AmqpSecurityAuditor();
    findings.push(...amqpAuditor.auditSource(source, filename));
  }

  if (options.auditKeystore || source.includes('KeyStore') || source.includes('PasswordProtection') || source.includes('KeyManagerFactory') || source.includes('PBEWith')) {
    const ksVerifier = new KeystoreSecurityVerifier();
    findings.push(...ksVerifier.auditSource(source, filename));
  }

  if (options.auditGrpc || source.includes('io.grpc') || source.includes('ServerBuilder') || source.includes('ProtoReflectionService') || source.includes('maxInboundMessageSize') || source.includes('Metadata.Key') || source.includes('blockingStub')) {
    const grpcVerifier = new GrpcSecurityVerifier();
    findings.push(...grpcVerifier.auditSource(source, filename));
  }

  if (options.auditActuator || source.includes('actuator') || source.includes('heapdump') || source.includes('MeterRegistry') || source.includes('Tag.of') || source.includes('Tags.of') || source.includes('Counter.builder')) {
    const actuatorAuditor = new ActuatorSecurityAuditor();
    findings.push(...actuatorAuditor.auditSource(source, filename));
  }

  if (options.auditRedis || source.includes('redis') || source.includes('Redis') || source.includes('jedis') || source.includes('Jedis') || source.includes('redisson') || source.includes('Redisson') || source.includes('RLock')) {
    const redisVerifier = new RedisSecurityVerifier();
    findings.push(...redisVerifier.auditSource(source, filename));
  }

  if (options.auditDubbo || source.includes('dubbo') || source.includes('Dubbo') || source.includes('GenericService') || source.includes('hessian2')) {
    const dubboVerifier = new DubboSecurityVerifier();
    findings.push(...dubboVerifier.auditSource(source, filename));
  }

  if (options.auditVault || source.includes('vault') || source.includes('Vault') || source.includes('VaultTemplate') || source.includes('VaultToken')) {
    const vaultVerifier = new VaultSecurityVerifier();
    findings.push(...vaultVerifier.auditSource(source, filename));
  }

  if (options.auditCassandra || source.includes('cassandra') || source.includes('Cassandra') || source.includes('CqlSession') || source.includes('ALLOW FILTERING') || source.includes('SimpleStatement')) {
    const cassAuditor = new CassandraSecurityAuditor();
    findings.push(...cassAuditor.auditSource(source, filename));
  }

  if (options.auditShiro || source.includes('shiro') || source.includes('Shiro') || source.includes('RememberMe') || source.includes('sessionFixation')) {
    const shiroVerifier = new ShiroSecurityVerifier();
    findings.push(...shiroVerifier.auditSource(source, filename));
  }

  if (options.auditEureka || source.includes('eureka') || source.includes('Eureka') || source.includes('consul') || source.includes('Consul')) {
    const eurekaVerifier = new EurekaSecurityVerifier();
    findings.push(...eurekaVerifier.auditSource(source, filename));
  }

  if (options.auditResilience || source.includes('resilience4j') || source.includes('CircuitBreaker') || source.includes('Bulkhead') || source.includes('Retry') || source.includes('Hystrix')) {
    const resilAuditor = new ResilienceSecurityAuditor();
    findings.push(...resilAuditor.auditSource(source, filename));
  }

  if (options.auditTemplate || source.includes('velocity') || source.includes('Velocity') || source.includes('freemarker') || source.includes('FreeMarker') || source.includes('TemplateClassResolver')) {
    const templateVerifier = new TemplateSecurityVerifier();
    findings.push(...templateVerifier.auditSource(source, filename));
  }

  if (options.auditCamel || source.includes('camel') || source.includes('Camel') || source.includes('EndpointUriFactory') || source.includes('ProducerTemplate') || source.includes('IntegrationFlow')) {
    const camelAuditor = new CamelSecurityAuditor();
    findings.push(...camelAuditor.auditSource(source, filename));
  }

  if (options.auditOidc || source.includes('micronaut.security') || source.includes('TokenResolver') || source.includes('KeycloakSecurityContext') || source.includes('keycloak') || source.includes('Keycloak')) {
    const oidcVerifier = new OidcSecurityVerifier();
    findings.push(...oidcVerifier.auditSource(source, filename));
  }

  if (options.auditSearch || source.includes('solr') || source.includes('Solr') || source.includes('elasticsearch') || source.includes('Elasticsearch') || source.includes('Lucene') || source.includes('Painless')) {
    const searchVerifier = new SearchSecurityVerifier();
    findings.push(...searchVerifier.auditSource(source, filename));
  }

  if (options.auditWorkflow || source.includes('Workflow') || source.includes('Temporal') || source.includes('Zeebe') || source.includes('Camunda')) {
    const workflowAuditor = new WorkflowSecurityAuditor();
    findings.push(...workflowAuditor.auditSource(source, filename));
  }

  if (options.auditImdg || source.includes('Ignite') || source.includes('Hazelcast') || source.includes('peerClassLoading') || source.includes('UserCodeDeployment')) {
    const imdgVerifier = new ImdgSecurityVerifier();
    findings.push(...imdgVerifier.auditSource(source, filename));
  }

  if (options.auditGraph || source.includes('neo4j') || source.includes('Neo4j') || source.includes('Cypher') || source.includes('Gremlin') || source.includes('TinkerPop') || source.includes('bolt://')) {
    const graphAuditor = new GraphSecurityAuditor();
    findings.push(...graphAuditor.auditSource(source, filename));
  }

  if (options.auditStream || source.includes('StateBackend') || source.includes('flink') || source.includes('Flink') || source.includes('RocksDB') || source.includes('spark.serializer')) {
    const streamAuditor = new StreamSecurityAuditor();
    findings.push(...streamAuditor.auditSource(source, filename));
  }

  if (options.auditS3 || source.includes('S3Client') || source.includes('S3Presigner') || source.includes('MinioClient') || source.includes('PutObjectRequest') || source.includes('ObjectCannedACL')) {
    const s3Auditor = new S3SecurityAuditor();
    findings.push(...s3Auditor.auditSource(source, filename));
  }

  if (options.auditQueue || source.includes('DeadLetterPolicy') || source.includes('Pulsar') || source.includes('RabbitMQ') || source.includes('RabbitListener') || source.includes('basicReject')) {
    const queueVerifier = new QueueSecurityVerifier();
    findings.push(...queueVerifier.auditSource(source, filename));
  }

  if (
    options.auditGateway ||
    source.includes('RouteLocatorBuilder') ||
    source.includes('GatewayFilter') ||
    source.includes('ServerWebExchangeUtils') ||
    source.includes('RouteAction') ||
    source.includes('CorsConfiguration')
  ) {
    const gatewayAuditor = new GatewaySecurityAuditor();
    findings.push(...gatewayAuditor.auditSource(source, filename));
  }

  if (
    options.auditFault ||
    source.includes('@Fallback') ||
    source.includes('@Bulkhead') ||
    source.includes('@Retry') ||
    source.includes('@CircuitBreaker') ||
    source.includes('FaultTolerance') ||
    source.includes('FallbackHandler')
  ) {
    const faultVerifier = new FaultToleranceVerifier();
    findings.push(...faultVerifier.auditSource(source, filename));
  }

  if (
    options.auditGeode ||
    source.includes('QueryService') ||
    source.includes('DistributedLockService') ||
    source.includes('GemFireCache') ||
    source.includes('ClientCacheFactory') ||
    source.includes('GemfireTemplate') ||
    source.includes('GemfireRepository') ||
    source.includes('getDistributedLock')
  ) {
    const geodeAuditor = new GeodeSecurityAuditor();
    findings.push(...geodeAuditor.auditSource(source, filename));
  }

  if (
    options.auditKafka ||
    source.includes('Kafka') ||
    source.includes('SpecificDatumReader') ||
    source.includes('GenericDatumReader') ||
    source.includes('TimeWindows') ||
    source.includes('StreamsBuilder') ||
    source.includes('Materialized')
  ) {
    const kafkaAuditor = new KafkaStreamAuditor();
    findings.push(...kafkaAuditor.auditSource(source, filename));
  }

  if (
    options.auditBatch ||
    source.includes('ItemReader') ||
    source.includes('StepBuilder') ||
    source.includes('JobBuilder') ||
    source.includes('JobLauncher') ||
    source.includes('JobOperator') ||
    source.includes('ExecutionContext')
  ) {
    const batchAuditor = new BatchSecurityAuditor();
    findings.push(...batchAuditor.auditSource(source, filename));
  }

  if (
    options.auditLake ||
    source.includes('Iceberg') ||
    source.includes('DeltaTable') ||
    source.includes('RESTCatalog') ||
    source.includes('CatalogProperties') ||
    source.includes('TableMetadata') ||
    source.includes('asOfTime')
  ) {
    const lakeAuditor = new LakeTableAuditor();
    findings.push(...lakeAuditor.auditSource(source, filename));
  }

  if (
    options.auditDag ||
    source.includes('triggerDagRun') ||
    source.includes('createDagRun') ||
    source.includes('executeRun') ||
    source.includes('launchRun') ||
    source.includes('xcom_pull') ||
    source.includes('getXComValue') ||
    source.includes('AirflowClient') ||
    source.includes('DagsterClient') ||
    source.includes('enable_xcom_pickling')
  ) {
    const dagAuditor = new DagSecurityAuditor();
    findings.push(...dagAuditor.auditSource(source, filename));
  }

  if (
    options.auditOlap ||
    source.includes('druid') ||
    source.includes('Druid') ||
    source.includes('clickhouse') ||
    source.includes('ClickHouse') ||
    source.includes('SqlQuerySpec') ||
    source.includes('ScanQuery') ||
    source.includes('NoopEscalator')
  ) {
    const olapAuditor = new OlapSecurityAuditor();
    findings.push(...olapAuditor.auditSource(source, filename));
  }

  if (
    options.auditTokenizer ||
    source.includes('PatternTokenizer') ||
    source.includes('TokenFilter') ||
    source.includes('AccessController') ||
    source.includes('PatternReplaceCharFilter') ||
    source.includes('plugins.security')
  ) {
    const tokenizerAuditor = new TokenizerSecurityAuditor();
    findings.push(...tokenizerAuditor.auditSource(source, filename));
  }

  if (
    options.auditApm ||
    source.includes('ByteBuddy') ||
    source.includes('AgentBuilder') ||
    source.includes('appendToBootstrapClassLoaderSearch') ||
    source.includes('redefineClasses') ||
    source.includes('retransformClasses') ||
    source.includes('VirtualMachine') ||
    source.includes('ContextManager') ||
    source.includes('TraceContext') ||
    source.includes('SkyWalking') ||
    source.includes('Pinpoint')
  ) {
    const apmAuditor = new ApmSecurityAuditor();
    findings.push(...apmAuditor.auditSource(source, filename));
  }

  if (
    options.auditTrino ||
    source.includes('TrinoClient') ||
    source.includes('ClientSession') ||
    source.includes('StatementClient') ||
    source.includes('PrestoConnection') ||
    source.includes('setSessionProperty')
  ) {
    const trinoVerifier = new TrinoSecurityVerifier();
    findings.push(...trinoVerifier.auditSource(source, filename));
  }

  if (
    options.auditMqtt ||
    source.includes('MqttClient') ||
    source.includes('MqttAsyncClient') ||
    source.includes('Mqtt5') ||
    source.includes('Mqtt3') ||
    source.includes('MqttConnectOptions') ||
    source.includes('setCleanSession')
  ) {
    const mqttVerifier = new MqttSecurityVerifier();
    findings.push(...mqttVerifier.auditSource(source, filename));
  }

  return ruleManager.deduplicateFindings(findings);
}

export function scanSca(projectDir) {
  const scaEngine = new ScaEngine();
  return scaEngine.scanDirectory(projectDir);
}

export function scanProject(projectDir, options = {}) {
  const startTime = Date.now();
  const ruleManager = new RuleManager();
  const scaEngine = new ScaEngine();
  const reflectionScanner = new GraalvmReflectionScanner();
  const manifestAuditor = new ManifestAuditor();
  const findings = [];
  const astIndex = []; // for microservices analysis if enabled

  const includeSast = !options.scaOnly;
  const includeSca = !options.sastOnly;
  const useCache = Boolean(options.useCache || options.cacheFile);
  const cache = useCache ? new AstCache({ cacheFile: options.cacheFile || '.java-vulncore-cache.json' }) : null;

  function walk(dir) {
    if (!fs.existsSync(dir)) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true });

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');

      if (entry.isDirectory()) {
        if (!['node_modules', '.git', 'target', 'build', 'dist', '.idea'].includes(entry.name)) {
          walk(fullPath);
        }
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();

        // SAST scan on .java, .kt, and .kts files
        if (includeSast && (lower.endsWith('.java') || lower.endsWith('.kt') || lower.endsWith('.kts'))) {
          try {
            const code = fs.readFileSync(fullPath, 'utf8');

            if (cache) {
              const cached = cache.get(fullPath, code);
              if (cached) {
                findings.push(...cached.findings);
                continue;
              }
            }

            const isKotlin = lower.endsWith('.kt') || lower.endsWith('.kts');
            const ast = isKotlin ? KotlinParser.parse(code, relPath) : JavaParser.parse(code, relPath);
            const sastFindings = ruleManager.runAll(ast);
            sastFindings.push(...AndroidSecurityRules.checkAll(ast));

            if (options.auditLoom || code.includes('ofVirtual') || code.includes('StructuredTaskScope') || code.includes('synchronized')) {
              const loom = new VirtualThreadAnalyzer();
              sastFindings.push(...loom.analyzeAst(ast, relPath, code));
            }

            if (options.auditNative || code.includes('foreign') || code.includes('native')) {
              const nativeAuditor = new NativeMemoryAuditor();
              sastFindings.push(...nativeAuditor.auditSource(code, relPath));
            }

            if (options.auditWasm || code.includes('chicory') || code.includes('wasmtime') || code.includes('wasmer') || code.includes('extism') || code.includes('.wasm')) {
              const wasmAuditor = new WasmPolicyAuditor();
              sastFindings.push(...wasmAuditor.auditAst(ast, relPath));
            }

            if (options.auditAiml || code.includes('createSession') || code.includes('Model.load') || code.includes('registerCustomOp') || code.includes('OnnxTensor')) {
              const aimlAuditor = new AimlModelAuditor();
              sastFindings.push(...aimlAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditPqc || code.includes('getInstance') || code.includes('KeyPairGenerator') || code.includes('KeyAgreement') || code.includes('Signature')) {
              const pqcValidator = new PqcValidator();
              sastFindings.push(...pqcValidator.auditAst(ast, relPath, code));
            }

            if (options.auditAot || code.includes('AOTCache') || code.includes('AOTMode') || code.includes('SecureRandom') || code.includes('static {') || code.includes('static Random')) {
              const aotVerifier = new AotCacheVerifier();
              sastFindings.push(...aotVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditReactive || code.includes('Flux') || code.includes('Multi') || code.includes('Flowable') || code.includes('subscribeOn') || code.includes('onErrorResume') || code.includes('SseEventSink')) {
              const reactiveVerifier = new ReactiveStreamVerifier();
              sastFindings.push(...reactiveVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditHsm || code.includes('PKCS11') || code.includes('SunPKCS11') || code.includes('PasswordProtection') || code.includes('CKA_EXTRACTABLE')) {
              const hsmAuditor = new HsmKeyAuditor();
              sastFindings.push(...hsmAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditSpiffe || code.includes('spiffe') || code.includes('Spiffe') || code.includes('SVID') || code.includes('SPIRE') || code.includes('mTLS')) {
              const spiffeVerifier = new SpiffeWorkloadVerifier();
              sastFindings.push(...spiffeVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditNetty || code.includes('ByteBuf') || code.includes('ResourceLeakDetector') || code.includes('ChannelInboundHandler')) {
              const nettyDetector = new NettyLeakDetector();
              sastFindings.push(...nettyDetector.auditAst(ast, relPath, code));
            }

            if (options.auditPolyglot || code.includes('HostAccess') || code.includes('allowAllAccess') || code.includes('Polyglot') || code.includes('org.graalvm.polyglot') || code.includes('allowNativeAccess')) {
              const polyglotAuditor = new PolyglotIsolationAuditor();
              sastFindings.push(...polyglotAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditTracing || code.includes('opentelemetry') || code.includes('traceparent') || code.includes('tracestate') || code.includes('Baggage') || code.includes('Span.current')) {
              const traceAuditor = new DistributedTraceAuditor();
              sastFindings.push(...traceAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditKerberos || code.includes('jgss') || code.includes('GSSContext') || code.includes('Krb5LoginModule') || code.includes('Kerberos')) {
              const kerbAuditor = new KerberosGssAuditor();
              sastFindings.push(...kerbAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditJca || code.includes('Security.insertProviderAt') || code.includes('CipherSpi') || code.includes('SignatureSpi') || code.includes('Provider')) {
              const jcaVerifier = new JcaProviderVerifier();
              sastFindings.push(...jcaVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditJfr || code.includes('jdk.jfr') || code.includes('FlightRecorder') || code.includes('Event') || code.includes('.jfc')) {
              const jfrAuditor = new JfrEventAuditor();
              sastFindings.push(...jfrAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditOAuth || code.includes('oauth2') || code.includes('DPoP') || code.includes('dpop') || code.includes('BearerToken') || code.includes('codeChallenge') || code.includes('code_challenge')) {
              const oauthAuditor = new DpopMtlsAuditor();
              sastFindings.push(...oauthAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditZeroize || options.auditZeroization || code.includes('password') || code.includes('secret') || code.includes('apiKey') || code.includes('privateKey') || code.includes('token') || code.includes('Arrays.fill')) {
              const zeroVerifier = new SecretZeroizationVerifier();
              sastFindings.push(...zeroVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditPgp || code.includes('openpgp') || code.includes('PGPSignature') || code.includes('ArmoredInputStream') || code.includes('PGPPublicKeyRing')) {
              const pgpVerifier = new OpenPgpVerifier();
              sastFindings.push(...pgpVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditJni || code.includes('native') || code.includes('GetByteArrayElements') || code.includes('GetStringUTFChars') || code.includes('System.load')) {
              const jniAuditor = new JniBoundaryAuditor();
              sastFindings.push(...jniAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditSm || code.includes('SecurityManager') || code.includes('AccessController.doPrivileged') || code.includes('System.setSecurityManager')) {
              const smAuditor = new SecurityManagerAuditor();
              sastFindings.push(...smAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditHttp2 || code.includes('http2') || code.includes('Http2') || code.includes('HTTP2')) {
              const http2Auditor = new Http2SecurityAuditor();
              sastFindings.push(...http2Auditor.auditAst(ast, relPath, code));
            }

            if (options.auditJson || code.includes('jackson') || code.includes('jakarta.json') || code.includes('ObjectMapper') || code.includes('JsonParser') || code.includes('gson') || code.includes('fastjson')) {
              const jsonAuditor = new JsonParserAuditor();
              sastFindings.push(...jsonAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditCloud || code.includes('awssdk') || code.includes('AssumeRole') || code.includes('DefaultAzureCredential') || code.includes('169.254.169.254')) {
              const cloudAuditor = new CloudCredentialAuditor();
              sastFindings.push(...cloudAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditGraphql || code.includes('graphql') || code.includes('GraphQL') || code.includes('DgsMutation') || code.includes('DgsQuery')) {
              const gqlAuditor = new GraphqlSecurityAuditor();
              sastFindings.push(...gqlAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditR2dbc || code.includes('r2dbc') || code.includes('DatabaseClient') || code.includes('ConnectionPoolConfiguration') || code.includes('TransactionalOperator')) {
              const r2dbcVerifier = new R2dbcSecurityVerifier();
              sastFindings.push(...r2dbcVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditB3 || code.includes('X-B3-') || code.includes('TraceContext') || code.includes('OkHttpSender') || (code.includes('MDC.put') && code.includes('traceId'))) {
              const b3Verifier = new B3TraceVerifier();
              sastFindings.push(...b3Verifier.auditAst(ast, relPath, code));
            }

            if (options.auditAmqp || code.includes('rabbitTemplate') || code.includes('RabbitTemplate') || code.includes('pulsarClient') || code.includes('amqp://') || code.includes('pulsar://') || code.includes('basicNack')) {
              const amqpAuditor = new AmqpSecurityAuditor();
              sastFindings.push(...amqpAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditKeystore || code.includes('KeyStore') || code.includes('PasswordProtection') || code.includes('KeyManagerFactory') || code.includes('PBEWith')) {
              const ksVerifier = new KeystoreSecurityVerifier();
              sastFindings.push(...ksVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditGrpc || code.includes('io.grpc') || code.includes('ServerBuilder') || code.includes('ProtoReflectionService') || code.includes('maxInboundMessageSize') || code.includes('Metadata.Key') || code.includes('blockingStub')) {
              const grpcVerifier = new GrpcSecurityVerifier();
              sastFindings.push(...grpcVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditActuator || code.includes('actuator') || code.includes('heapdump') || code.includes('MeterRegistry') || code.includes('Tag.of') || code.includes('Tags.of') || code.includes('Counter.builder')) {
              const actuatorAuditor = new ActuatorSecurityAuditor();
              sastFindings.push(...actuatorAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditRedis || code.includes('redis') || code.includes('Redis') || code.includes('jedis') || code.includes('Jedis') || code.includes('redisson') || code.includes('Redisson') || code.includes('RLock')) {
              const redisVerifier = new RedisSecurityVerifier();
              sastFindings.push(...redisVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditDubbo || code.includes('dubbo') || code.includes('Dubbo') || code.includes('GenericService') || code.includes('hessian2')) {
              const dubboVerifier = new DubboSecurityVerifier();
              sastFindings.push(...dubboVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditVault || code.includes('vault') || code.includes('Vault') || code.includes('VaultTemplate') || code.includes('VaultToken')) {
              const vaultVerifier = new VaultSecurityVerifier();
              sastFindings.push(...vaultVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditCassandra || code.includes('cassandra') || code.includes('Cassandra') || code.includes('CqlSession') || code.includes('ALLOW FILTERING') || code.includes('SimpleStatement')) {
              const cassAuditor = new CassandraSecurityAuditor();
              sastFindings.push(...cassAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditShiro || code.includes('shiro') || code.includes('Shiro') || code.includes('RememberMe') || code.includes('sessionFixation')) {
              const shiroVerifier = new ShiroSecurityVerifier();
              sastFindings.push(...shiroVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditEureka || code.includes('eureka') || code.includes('Eureka') || code.includes('consul') || code.includes('Consul')) {
              const eurekaVerifier = new EurekaSecurityVerifier();
              sastFindings.push(...eurekaVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditResilience || code.includes('resilience4j') || code.includes('CircuitBreaker') || code.includes('Bulkhead') || code.includes('Retry') || code.includes('Hystrix')) {
              const resilAuditor = new ResilienceSecurityAuditor();
              sastFindings.push(...resilAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditTemplate || code.includes('velocity') || code.includes('Velocity') || code.includes('freemarker') || code.includes('FreeMarker') || code.includes('TemplateClassResolver')) {
              const templateVerifier = new TemplateSecurityVerifier();
              sastFindings.push(...templateVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditCamel || code.includes('camel') || code.includes('Camel') || code.includes('EndpointUriFactory') || code.includes('ProducerTemplate') || code.includes('IntegrationFlow')) {
              const camelAuditor = new CamelSecurityAuditor();
              sastFindings.push(...camelAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditOidc || code.includes('micronaut.security') || code.includes('TokenResolver') || code.includes('KeycloakSecurityContext') || code.includes('keycloak') || code.includes('Keycloak')) {
              const oidcVerifier = new OidcSecurityVerifier();
              sastFindings.push(...oidcVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditSearch || code.includes('solr') || code.includes('Solr') || code.includes('elasticsearch') || code.includes('Elasticsearch') || code.includes('Lucene') || code.includes('Painless')) {
              const searchVerifier = new SearchSecurityVerifier();
              sastFindings.push(...searchVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditWorkflow || code.includes('Workflow') || code.includes('Temporal') || code.includes('Zeebe') || code.includes('Camunda')) {
              const workflowAuditor = new WorkflowSecurityAuditor();
              sastFindings.push(...workflowAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditImdg || code.includes('Ignite') || code.includes('Hazelcast') || code.includes('peerClassLoading') || code.includes('UserCodeDeployment')) {
              const imdgVerifier = new ImdgSecurityVerifier();
              sastFindings.push(...imdgVerifier.auditAst(ast, relPath, code));
            }

            if (options.auditGraph || code.includes('neo4j') || code.includes('Neo4j') || code.includes('Cypher') || code.includes('Gremlin') || code.includes('TinkerPop') || code.includes('bolt://')) {
              const graphAuditor = new GraphSecurityAuditor();
              sastFindings.push(...graphAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditStream || code.includes('StateBackend') || code.includes('flink') || code.includes('Flink') || code.includes('RocksDB') || code.includes('spark.serializer')) {
              const streamAuditor = new StreamSecurityAuditor();
              sastFindings.push(...streamAuditor.auditAst(ast, relPath, code));
            }

            if (options.auditS3 || code.includes('S3Client') || code.includes('S3Presigner') || code.includes('MinioClient') || code.includes('PutObjectRequest') || code.includes('ObjectCannedACL')) {
              const s3Auditor = new S3SecurityAuditor();
              sastFindings.push(...s3Auditor.auditAst(ast, relPath, code));
            }

            if (options.auditQueue || code.includes('DeadLetterPolicy') || code.includes('Pulsar') || code.includes('RabbitMQ') || code.includes('RabbitListener') || code.includes('basicReject')) {
              const queueVerifier = new QueueSecurityVerifier();
              sastFindings.push(...queueVerifier.auditAst(ast, relPath, code));
            }

            if (
              options.auditGateway ||
              code.includes('RouteLocatorBuilder') ||
              code.includes('GatewayFilter') ||
              code.includes('ServerWebExchangeUtils') ||
              code.includes('RouteAction') ||
              code.includes('CorsConfiguration')
            ) {
              const gatewayAuditor = new GatewaySecurityAuditor();
              sastFindings.push(...gatewayAuditor.auditAst(ast, relPath, code));
            }

            if (
              options.auditFault ||
              code.includes('@Fallback') ||
              code.includes('@Bulkhead') ||
              code.includes('@Retry') ||
              code.includes('@CircuitBreaker') ||
              code.includes('FaultTolerance') ||
              code.includes('FallbackHandler')
            ) {
              const faultVerifier = new FaultToleranceVerifier();
              sastFindings.push(...faultVerifier.auditAst(ast, relPath, code));
            }

            if (
              options.auditGeode ||
              code.includes('QueryService') ||
              code.includes('DistributedLockService') ||
              code.includes('GemFireCache') ||
              code.includes('ClientCacheFactory') ||
              code.includes('GemfireTemplate') ||
              code.includes('GemfireRepository') ||
              code.includes('getDistributedLock')
            ) {
              const geodeAuditor = new GeodeSecurityAuditor();
              sastFindings.push(...geodeAuditor.auditAst(ast, relPath, code));
            }

            if (
              options.auditKafka ||
              code.includes('Kafka') ||
              code.includes('SpecificDatumReader') ||
              code.includes('GenericDatumReader') ||
              code.includes('TimeWindows') ||
              code.includes('StreamsBuilder') ||
              code.includes('Materialized')
            ) {
              const kafkaAuditor = new KafkaStreamAuditor();
              sastFindings.push(...kafkaAuditor.auditAst(ast, relPath, code));
            }

            if (
              options.auditBatch ||
              code.includes('ItemReader') ||
              code.includes('StepBuilder') ||
              code.includes('JobBuilder') ||
              code.includes('JobLauncher') ||
              code.includes('JobOperator') ||
              code.includes('ExecutionContext')
            ) {
              const batchAuditor = new BatchSecurityAuditor();
              sastFindings.push(...batchAuditor.auditAst(ast, relPath, code));
            }

            if (
              options.auditLake ||
              code.includes('Iceberg') ||
              code.includes('DeltaTable') ||
              code.includes('RESTCatalog') ||
              code.includes('CatalogProperties') ||
              code.includes('TableMetadata') ||
              code.includes('asOfTime')
            ) {
              const lakeAuditor = new LakeTableAuditor();
              sastFindings.push(...lakeAuditor.auditAst(ast, relPath, code));
            }

            if (
              options.auditOlap ||
              code.includes('druid') ||
              code.includes('Druid') ||
              code.includes('clickhouse') ||
              code.includes('ClickHouse') ||
              code.includes('SqlQuerySpec') ||
              code.includes('ScanQuery') ||
              code.includes('NoopEscalator')
            ) {
              const olapAuditor = new OlapSecurityAuditor();
              sastFindings.push(...olapAuditor.auditAst(ast, relPath, code));
            }

            if (
              options.auditTokenizer ||
              code.includes('PatternTokenizer') ||
              code.includes('TokenFilter') ||
              code.includes('AccessController') ||
              code.includes('PatternReplaceCharFilter') ||
              code.includes('plugins.security')
            ) {
              const tokenizerAuditor = new TokenizerSecurityAuditor();
              sastFindings.push(...tokenizerAuditor.auditAst(ast, relPath, code));
            }

            if (
              options.auditApm ||
              code.includes('ByteBuddy') ||
              code.includes('AgentBuilder') ||
              code.includes('appendToBootstrapClassLoaderSearch') ||
              code.includes('redefineClasses') ||
              code.includes('retransformClasses') ||
              code.includes('VirtualMachine') ||
              code.includes('ContextManager') ||
              code.includes('TraceContext') ||
              code.includes('SkyWalking') ||
              code.includes('Pinpoint')
            ) {
              const apmAuditor = new ApmSecurityAuditor();
              sastFindings.push(...apmAuditor.auditSource(code, relPath));
            }

            if (
              options.auditTrino ||
              code.includes('TrinoClient') ||
              code.includes('ClientSession') ||
              code.includes('StatementClient') ||
              code.includes('PrestoConnection') ||
              code.includes('setSessionProperty')
            ) {
              const trinoVerifier = new TrinoSecurityVerifier();
              sastFindings.push(...trinoVerifier.auditSource(code, relPath));
            }

            if (
              options.auditMqtt ||
              code.includes('MqttClient') ||
              code.includes('MqttAsyncClient') ||
              code.includes('Mqtt5') ||
              code.includes('Mqtt3') ||
              code.includes('MqttConnectOptions') ||
              code.includes('setCleanSession')
            ) {
              const mqttVerifier = new MqttSecurityVerifier();
              sastFindings.push(...mqttVerifier.auditSource(code, relPath));
            }

            findings.push(...sastFindings);

            if (options.microservices) {
              astIndex.push({ ast, relPath });
            }

            if (cache) {
              cache.set(fullPath, code, ast, sastFindings);
            }
          } catch (err) {
            console.warn(`[Scan Notice] Error scanning ${relPath}: ${err.message}`);
          }
        }

        // Android Manifest Security Audit
        if (includeSast && (lower === 'androidmanifest.xml' || lower.endsWith('manifest.xml'))) {
          try {
            const xmlContent = fs.readFileSync(fullPath, 'utf8');
            const manifestFindings = manifestAuditor.audit(xmlContent, relPath);
            findings.push(...manifestFindings);
          } catch (err) {
            console.warn(`[Manifest Notice] Error auditing ${relPath}: ${err.message}`);
          }
        }

        // GraalVM native image reflection configuration audit
        if (includeSast && (lower.endsWith('.json') && (lower.includes('reflect') || lower.includes('jni') || lower.includes('serialization')))) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            if (lower === 'reflect-config.json') {
              findings.push(...reflectionScanner.scanReflectConfigJson(content, relPath));
            }
            const nativeAuditor = new NativeMemoryAuditor();
            findings.push(...nativeAuditor.auditGraalConfig(content, relPath));
          } catch (err) {
            console.warn(`[Reflect Notice] Error scanning ${relPath}: ${err.message}`);
          }
        }

        // OpenPGP Keyring and ASCII Armor file audit
        if (includeSast && (lower.endsWith('.asc') || lower.endsWith('.pgp') || lower.endsWith('.gpg') || lower.endsWith('.pkr'))) {
          try {
            const pgpVerifier = new OpenPgpVerifier();
            const keyringFindings = pgpVerifier.auditKeyringFile(fullPath);
            findings.push(...keyringFindings);
          } catch (err) {
            console.warn(`[PGP Keyring Notice] Error auditing ${relPath}: ${err.message}`);
          }
        }

        // JNI C/C++ source code audit
        if (includeSast && (lower.endsWith('.c') || lower.endsWith('.cpp') || lower.endsWith('.cc') || lower.endsWith('.h')) && (lower.includes('jni') || lower.includes('native'))) {
          try {
            const jniAuditor = new JniBoundaryAuditor();
            const jniFindings = jniAuditor.auditFile(fullPath);
            findings.push(...jniFindings);
          } catch (err) {
            console.warn(`[JNI Native Notice] Error auditing ${relPath}: ${err.message}`);
          }
        }

        // HTTP/2 and Cloud Configuration Files Audit
        if (includeSast && (lower.endsWith('.properties') || lower.endsWith('.yml') || lower.endsWith('.yaml') || (lower.endsWith('.xml') && lower !== 'pom.xml' && !lower.includes('manifest')))) {
          try {
            const http2Auditor = new Http2SecurityAuditor();
            findings.push(...http2Auditor.auditConfigFile(fullPath));

            const cloudAuditor = new CloudCredentialAuditor();
            findings.push(...cloudAuditor.auditConfigFile(fullPath));
          } catch (err) {
            console.warn(`[Config Audit Notice] Error auditing ${relPath}: ${err.message}`);
          }
        }

        // SCA scan on manifests
        if (includeSca && (lower === 'pom.xml' || lower === 'build.gradle' || lower === 'build.gradle.kts' || lower === 'gradle.lockfile')) {
          try {
            const scaFindings = scaEngine.scanManifestFile(fullPath);
            for (const sf of scaFindings) {
              sf.file = relPath;
              findings.push(sf);
            }
          } catch (err) {
            console.warn(`[SCA Notice] Error evaluating manifest ${relPath}: ${err.message}`);
          }
        }

        // WebAssembly (.wasm) binary security verification
        if ((options.auditWasm || !options.scaOnly) && lower.endsWith('.wasm')) {
          try {
            const wasmAuditor = new WasmPolicyAuditor();
            const report = wasmAuditor.validateWasmBinary(fullPath);
            for (const wf of report.findings) {
              wf.file = relPath;
              findings.push(wf);
            }
          } catch (err) {
            console.warn(`[WASM Notice] Error auditing binary ${relPath}: ${err.message}`);
          }
        }

        // Leyden AOT configuration audit
        if (includeSast && (lower.endsWith('.aotconf') || lower.includes('aot.conf') || lower === 'jvm.options' || lower === 'aot-config.json')) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            const aotVerifier = new AotCacheVerifier();
            findings.push(...aotVerifier.auditAotConfig(relPath, content));
          } catch (err) {
            console.warn(`[AOT Notice] Error auditing AOT config ${relPath}: ${err.message}`);
          }
        }

        // Hardware Security Module (HSM) SunPKCS11 configuration audit
        if (includeSast && (lower.endsWith('.cfg') || lower.endsWith('.conf') || lower === 'pkcs11.cfg' || lower === 'sunpkcs11.conf')) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            if (content.includes('name =') || content.includes('library =') || content.includes('pin =') || content.includes('slot')) {
              const hsmAuditor = new HsmKeyAuditor();
              findings.push(...hsmAuditor.auditConfig(relPath, content));
            }
          } catch (err) {
            console.warn(`[HSM Notice] Error auditing PKCS#11 config ${relPath}: ${err.message}`);
          }
        }

        // Kerberos krb5.conf / jaas.conf audit
        if (includeSast && (lower.includes('krb5') || lower.includes('jaas') || (lower.endsWith('.conf') && fs.readFileSync(fullPath, 'utf8').includes('[libdefaults]')))) {
          try {
            const kerbAuditor = new KerberosGssAuditor();
            findings.push(...kerbAuditor.auditFile(fullPath));
          } catch (err) {
            console.warn(`[Kerberos Notice] Error auditing Kerberos config ${relPath}: ${err.message}`);
          }
        }

        // JCA java.security properties audit
        if (includeSast && (lower === 'java.security' || (lower.endsWith('.properties') && fs.readFileSync(fullPath, 'utf8').includes('security.provider.')))) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            const jcaVerifier = new JcaProviderVerifier();
            findings.push(...jcaVerifier.auditSecurityProperties(content, relPath));
          } catch (err) {
            console.warn(`[JCA Notice] Error auditing java.security ${relPath}: ${err.message}`);
          }
        }

        // Distributed Tracing otel.properties / application.properties audit
        if (includeSast && (lower.includes('otel') || lower === 'application.properties') && (lower.endsWith('.properties') || lower.endsWith('.yml') || lower.endsWith('.yaml'))) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            if (content.includes('otel.') || content.includes('traceparent') || content.includes('baggage')) {
              const traceAuditor = new DistributedTraceAuditor();
              findings.push(...traceAuditor.auditConfig(content, relPath));
            }
          } catch (err) {
            console.warn(`[Tracing Notice] Error auditing trace config ${relPath}: ${err.message}`);
          }
        }

        // JFR .jfc configuration profile audit
        if (includeSast && (lower.endsWith('.jfc') || ((lower.endsWith('.xml') || lower.endsWith('.properties')) && (lower.includes('jfr') || lower.includes('flightrecorder'))))) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            if (content.includes('configuration') || content.includes('jfr') || content.includes('disk=')) {
              const jfrAuditor = new JfrEventAuditor();
              findings.push(...jfrAuditor.auditJfcConfig(content, relPath));
            }
          } catch (err) {
            console.warn(`[JFR Notice] Error auditing JFR config ${relPath}: ${err.message}`);
          }
        }

        // OAuth 2.1 & DPoP / MTLS configuration audit
        if (includeSast && (lower.endsWith('.yml') || lower.endsWith('.yaml') || lower.endsWith('.properties')) && (lower.includes('oauth') || lower.includes('security') || lower === 'application.yml' || lower === 'application.yaml' || lower === 'application.properties')) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            if (content.includes('oauth2') || content.includes('dpop') || content.includes('client-secret') || content.includes('client_secret')) {
              const oauthAuditor = new DpopMtlsAuditor();
              findings.push(...oauthAuditor.auditConfig(content, relPath));
            }
          } catch (err) {
            console.warn(`[OAuth Notice] Error auditing OAuth config ${relPath}: ${err.message}`);
          }
        }

        // GraphQL Schema definition audit (.graphql / .graphqls)
        if (includeSast && (lower.endsWith('.graphql') || lower.endsWith('.graphqls'))) {
          try {
            const gqlAuditor = new GraphqlSecurityAuditor();
            findings.push(...gqlAuditor.auditFile(fullPath));
          } catch (err) {
            console.warn(`[GraphQL Notice] Error auditing schema ${relPath}: ${err.message}`);
          }
        }

        // GraphQL, R2DBC, B3 configuration properties audit
        if (includeSast && (lower.endsWith('.properties') || lower.endsWith('.yml') || lower.endsWith('.yaml'))) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            if (content.includes('graphql') || content.includes('dgs.')) {
              const gqlAuditor = new GraphqlSecurityAuditor();
              findings.push(...gqlAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('r2dbc')) {
              const r2dbcVerifier = new R2dbcSecurityVerifier();
              findings.push(...r2dbcVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('zipkin') || content.includes('sleuth')) {
              const b3Verifier = new B3TraceVerifier();
              findings.push(...b3Verifier.auditConfigFile(fullPath));
            }
            if (content.includes('rabbitmq') || content.includes('pulsar')) {
              const amqpAuditor = new AmqpSecurityAuditor();
              findings.push(...amqpAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('grpc')) {
              const grpcVerifier = new GrpcSecurityVerifier();
              findings.push(...grpcVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('actuator') || content.includes('management.')) {
              const actuatorAuditor = new ActuatorSecurityAuditor();
              findings.push(...actuatorAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('redis')) {
              const redisVerifier = new RedisSecurityVerifier();
              findings.push(...redisVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('dubbo')) {
              const dubboVerifier = new DubboSecurityVerifier();
              findings.push(...dubboVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('vault')) {
              const vaultVerifier = new VaultSecurityVerifier();
              findings.push(...vaultVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('cassandra')) {
              const cassAuditor = new CassandraSecurityAuditor();
              findings.push(...cassAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('shiro')) {
              const shiroVerifier = new ShiroSecurityVerifier();
              findings.push(...shiroVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('eureka') || content.includes('consul')) {
              const eurekaVerifier = new EurekaSecurityVerifier();
              findings.push(...eurekaVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('resilience4j') || content.includes('bulkhead') || content.includes('circuitbreaker')) {
              const resilAuditor = new ResilienceSecurityAuditor();
              findings.push(...resilAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('velocity') || content.includes('freemarker') || content.includes('auto_escaping')) {
              const templateVerifier = new TemplateSecurityVerifier();
              findings.push(...templateVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('camel') || content.includes('activemq')) {
              const camelAuditor = new CamelSecurityAuditor();
              findings.push(...camelAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('micronaut.security') || content.includes('keycloak') || content.includes('duplicate-revocation')) {
              const oidcVerifier = new OidcSecurityVerifier();
              findings.push(...oidcVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('solr') || content.includes('elasticsearch')) {
              const searchVerifier = new SearchSecurityVerifier();
              findings.push(...searchVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('temporal') || content.includes('zeebe') || content.includes('camunda') || content.includes('spin')) {
              const workflowAuditor = new WorkflowSecurityAuditor();
              findings.push(...workflowAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('ignite') || content.includes('hazelcast') || content.includes('peerClassLoading')) {
              const imdgVerifier = new ImdgSecurityVerifier();
              findings.push(...imdgVerifier.auditConfigFile(fullPath));
            }
            if (content.includes('neo4j') || content.includes('gremlin') || content.includes('tinkerpop') || content.includes('apoc') || content.includes('bolt://')) {
              const graphAuditor = new GraphSecurityAuditor();
              findings.push(...graphAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('flink') || content.includes('spark.serializer') || content.includes('state.checkpoints.dir') || content.includes('rocksdb')) {
              const streamAuditor = new StreamSecurityAuditor();
              findings.push(...streamAuditor.auditConfigFile(fullPath));
            }
            if (content.includes('aws.s3') || content.includes('minio') || content.includes('presigned') || content.includes('s3.url')) {
              const s3Auditor = new S3SecurityAuditor();
              findings.push(...s3Auditor.auditConfigFile(fullPath));
            }
            if (content.includes('rabbitmq') || content.includes('pulsar') || content.includes('dead-letter') || content.includes('dlq')) {
              const queueVerifier = new QueueSecurityVerifier();
              findings.push(...queueVerifier.auditConfigFile(fullPath));
            }
            if (
              options.auditGateway ||
              content.includes('spring.cloud.gateway') ||
              content.includes('globalcors') ||
              content.includes('envoy') ||
              content.includes('use_remote_address') ||
              content.includes('forward-headers')
            ) {
              const gatewayAuditor = new GatewaySecurityAuditor();
              findings.push(...gatewayAuditor.auditConfigFile(fullPath));
            }
            if (
              options.auditFault ||
              content.includes('waitingTaskQueue') ||
              content.includes('max-queue-size') ||
              content.includes('maxRetries') ||
              content.includes('faulttolerance') ||
              content.includes('bulkhead/') ||
              content.includes('retry/')
            ) {
              const faultVerifier = new FaultToleranceVerifier();
              findings.push(...faultVerifier.auditConfigFile(fullPath));
            }
            if (
              options.auditGeode ||
              content.includes('jmx-manager') ||
              content.includes('ssl-enabled-components') ||
              content.includes('ssl-protocols') ||
              content.includes('security-manager') ||
              content.includes('geode') ||
              content.includes('gemfire')
            ) {
              const geodeAuditor = new GeodeSecurityAuditor();
              findings.push(...geodeAuditor.auditConfigFile(fullPath));
            }
            if (
              options.auditKafka ||
              content.includes('schema.registry') ||
              content.includes('specific.avro.reader') ||
              content.includes('statestore.cache') ||
              content.includes('spring.kafka') ||
              content.includes('bootstrap.servers')
            ) {
              const kafkaAuditor = new KafkaStreamAuditor();
              findings.push(...kafkaAuditor.auditConfigFile(fullPath));
            }
            if (
              options.auditBatch ||
              content.includes('spring.batch') ||
              content.includes('commit-interval') ||
              content.includes('job.parameters')
            ) {
              const batchAuditor = new BatchSecurityAuditor();
              findings.push(...batchAuditor.auditConfigFile(fullPath));
            }
            if (
              options.auditLake ||
              content.includes('fs.s3a') ||
              content.includes('spark.hadoop') ||
              content.includes('catalog-impl') ||
              content.includes('iceberg') ||
              content.includes('delta')
            ) {
              const lakeAuditor = new LakeTableAuditor();
              findings.push(...lakeAuditor.auditConfigFile(fullPath));
            }
            if (
              options.auditOlap ||
              content.includes('druid') ||
              content.includes('clickhouse')
            ) {
              const olapAuditor = new OlapSecurityAuditor();
              findings.push(...olapAuditor.auditConfigFile(fullPath));
            }
            if (
              options.auditTokenizer ||
              content.includes('plugins.security') ||
              content.includes('opensearch') ||
              content.includes('plugin-security')
            ) {
              const tokenizerAuditor = new TokenizerSecurityAuditor();
              findings.push(...tokenizerAuditor.auditConfigFile(fullPath));
            }
            if (
              options.auditApm ||
              content.includes('collector.backend_service') ||
              content.includes('agent.authentication') ||
              content.includes('profiler.collector') ||
              content.includes('plugin.http.include_http_headers') ||
              lower.includes('pinpoint') ||
              lower.includes('skywalking')
            ) {
              const apmAuditor = new ApmSecurityAuditor();
              findings.push(...apmAuditor.auditConfigFile(fullPath, relPath));
            }
            if (
              options.auditTrino ||
              content.includes('http-server.http.enabled') ||
              content.includes('http-server.authentication.type') ||
              content.includes('query.max-memory') ||
              lower.includes('trino') ||
              lower.includes('presto')
            ) {
              const trinoVerifier = new TrinoSecurityVerifier();
              findings.push(...trinoVerifier.auditConfigFile(fullPath, relPath));
            }
            if (
              options.auditMqtt ||
              content.includes('allow_anonymous') ||
              content.includes('max-queued-messages') ||
              lower.includes('mosquitto') ||
              lower.includes('hivemq') ||
              lower.includes('mqtt')
            ) {
              const mqttVerifier = new MqttSecurityVerifier();
              findings.push(...mqttVerifier.auditConfigFile(fullPath, relPath));
            }
          } catch (err) {}
        }

        // Shiro INI, MQTT Mosquitto CONF, and Cassandra CONF file audit (.ini, .conf)
        if (includeSast && (lower.endsWith('.ini') || lower.endsWith('.conf'))) {
          try {
            if (lower.endsWith('.ini')) {
              const shiroVerifier = new ShiroSecurityVerifier();
              findings.push(...shiroVerifier.auditConfigFile(fullPath));
            }
            if (lower.endsWith('.conf')) {
              const cassAuditor = new CassandraSecurityAuditor();
              findings.push(...cassAuditor.auditConfigFile(fullPath));
              const graphAuditor = new GraphSecurityAuditor();
              findings.push(...graphAuditor.auditConfigFile(fullPath));
              const gatewayAuditor = new GatewaySecurityAuditor();
              findings.push(...gatewayAuditor.auditConfigFile(fullPath));
              const geodeAuditor = new GeodeSecurityAuditor();
              findings.push(...geodeAuditor.auditConfigFile(fullPath));
              const confContent = fs.readFileSync(fullPath, 'utf8');
              if (
                options.auditMqtt ||
                lower.includes('mosquitto') ||
                lower.includes('mqtt') ||
                confContent.includes('allow_anonymous') ||
                /^(?:port|listener)\s+1883\b/im.test(confContent)
              ) {
                const mqttVerifier = new MqttSecurityVerifier();
                findings.push(...mqttVerifier.auditConfigFile(fullPath, relPath));
              }
            }
          } catch (err) {}
        }

        // Apache Pinpoint & SkyWalking APM .config files (agent.config, pinpoint.config, skywalking-agent.config)
        if (includeSast && lower.endsWith('.config')) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            if (
              options.auditApm ||
              lower.includes('agent.config') ||
              lower.includes('pinpoint') ||
              lower.includes('skywalking') ||
              content.includes('collector.backend_service') ||
              content.includes('agent.authentication') ||
              content.includes('profiler.collector') ||
              content.includes('plugin.http.include_http_headers')
            ) {
              const apmAuditor = new ApmSecurityAuditor();
              findings.push(...apmAuditor.auditConfigFile(fullPath, relPath));
            }
          } catch (err) {}
        }

        // Geode cache.xml and HiveMQ broker XML security audit
        if (includeSast && lower.endsWith('.xml') && lower !== 'pom.xml' && !lower.includes('manifest')) {
          try {
            const xmlText = fs.readFileSync(fullPath, 'utf8');
            if (xmlText.includes('geode.apache.org') || xmlText.includes('cache-server') || xmlText.includes('gemfire')) {
              const geodeAuditor = new GeodeSecurityAuditor();
              findings.push(...geodeAuditor.auditConfigFile(fullPath));
            }
            if (options.auditMqtt || xmlText.includes('hivemq') || xmlText.includes('max-queued-messages')) {
              const mqttVerifier = new MqttSecurityVerifier();
              findings.push(...mqttVerifier.auditConfigFile(fullPath, relPath));
            }
          } catch (err) {}
        }

        // KeyStore binary file audit (.jks, .p12, .pfx, .keystore)
        if (includeSast && (lower.endsWith('.jks') || lower.endsWith('.p12') || lower.endsWith('.pfx') || lower.endsWith('.keystore'))) {
          try {
            const ksVerifier = new KeystoreSecurityVerifier();
            findings.push(...ksVerifier.auditKeyStoreFile(fullPath));
          } catch (err) {
            console.warn(`[KeyStore Notice] Error auditing ${relPath}: ${err.message}`);
          }
        }
      }
    }
  }

  const stat = fs.statSync(projectDir);
  if (stat.isFile()) {
    const lower = projectDir.toLowerCase();
    if ((lower.endsWith('.java') || lower.endsWith('.kt') || lower.endsWith('.kts')) && includeSast) {
      findings.push(...scanSource(fs.readFileSync(projectDir, 'utf8'), projectDir, options));
      if (options.auditWasm) {
        const wasmAuditor = new WasmPolicyAuditor();
        findings.push(...wasmAuditor.auditSource(fs.readFileSync(projectDir, 'utf8'), projectDir));
      }
    } else if (lower.endsWith('.wasm') && (options.auditWasm || !options.scaOnly)) {
      const wasmAuditor = new WasmPolicyAuditor();
      findings.push(...wasmAuditor.validateWasmBinary(projectDir).findings);
    } else if (lower.endsWith('androidmanifest.xml') && includeSast) {
      findings.push(...manifestAuditor.audit(fs.readFileSync(projectDir, 'utf8'), projectDir));
    } else if (lower.endsWith('reflect-config.json') && includeSast) {
      findings.push(...reflectionScanner.scanReflectConfigJson(fs.readFileSync(projectDir, 'utf8'), projectDir));
    } else if ((lower.endsWith('.aotconf') || lower.includes('aot.conf') || lower === 'jvm.options' || lower === 'aot-config.json') && includeSast) {
      const aotVerifier = new AotCacheVerifier();
      findings.push(...aotVerifier.auditAotConfig(projectDir, fs.readFileSync(projectDir, 'utf8')));
    } else if ((lower.endsWith('.cfg') || lower.endsWith('.conf') || lower === 'pkcs11.cfg' || lower === 'sunpkcs11.conf') && includeSast) {
      const confContent = fs.readFileSync(projectDir, 'utf8');
      const hsmAuditor = new HsmKeyAuditor();
      findings.push(...hsmAuditor.auditConfig(projectDir, confContent));
      if (
        lower.endsWith('.conf') &&
        (options.auditMqtt || lower.includes('mosquitto') || lower.includes('mqtt') || confContent.includes('allow_anonymous') || /^(?:port|listener)\s+1883\b/im.test(confContent))
      ) {
        findings.push(...new MqttSecurityVerifier().auditConfigFile(projectDir, path.basename(projectDir)));
      }
    } else if (lower.endsWith('.config') && includeSast) {
      const content = fs.readFileSync(projectDir, 'utf8');
      if (
        options.auditApm ||
        lower.includes('agent.config') ||
        lower.includes('pinpoint') ||
        lower.includes('skywalking') ||
        content.includes('collector.backend_service') ||
        content.includes('agent.authentication') ||
        content.includes('profiler.collector') ||
        content.includes('plugin.http.include_http_headers')
      ) {
        findings.push(...new ApmSecurityAuditor().auditConfigFile(projectDir, path.basename(projectDir)));
      }
    } else if ((lower.includes('krb5') || lower.includes('jaas')) && includeSast) {
      const kerbAuditor = new KerberosGssAuditor();
      findings.push(...kerbAuditor.auditFile(projectDir));
    } else if ((lower === 'java.security' || (lower.endsWith('.properties') && fs.readFileSync(projectDir, 'utf8').includes('security.provider.'))) && includeSast) {
      const jcaVerifier = new JcaProviderVerifier();
      findings.push(...jcaVerifier.auditSecurityProperties(fs.readFileSync(projectDir, 'utf8'), projectDir));
    } else if ((lower.includes('otel') || lower === 'application.properties') && includeSast) {
      const traceAuditor = new DistributedTraceAuditor();
      findings.push(...traceAuditor.auditConfig(fs.readFileSync(projectDir, 'utf8'), projectDir));
    } else if ((lower.endsWith('.jfc') || ((lower.endsWith('.xml') || lower.endsWith('.properties')) && (lower.includes('jfr') || lower.includes('flightrecorder')))) && includeSast) {
      const jfrAuditor = new JfrEventAuditor();
      findings.push(...jfrAuditor.auditJfcConfig(fs.readFileSync(projectDir, 'utf8'), projectDir));
    } else if ((lower.endsWith('.graphql') || lower.endsWith('.graphqls')) && includeSast) {
      const gqlAuditor = new GraphqlSecurityAuditor();
      findings.push(...gqlAuditor.auditFile(projectDir));
    } else if ((lower.endsWith('.jks') || lower.endsWith('.p12') || lower.endsWith('.pfx') || lower.endsWith('.keystore')) && includeSast) {
      const ksVerifier = new KeystoreSecurityVerifier();
      findings.push(...ksVerifier.auditKeyStoreFile(projectDir));
    } else if (includeSast && (lower.endsWith('.yml') || lower.endsWith('.yaml') || lower.endsWith('.properties'))) {
      const content = fs.readFileSync(projectDir, 'utf8');
      if (options.auditGateway || content.includes('spring.cloud.gateway') || content.includes('globalcors') || content.includes('envoy') || content.includes('use_remote_address')) {
        findings.push(...new GatewaySecurityAuditor().auditConfigFile(projectDir));
      }
      if (options.auditFault || content.includes('waitingTaskQueue') || content.includes('max-queue-size') || content.includes('maxRetries') || content.includes('faulttolerance') || content.includes('bulkhead/') || content.includes('retry/')) {
        findings.push(...new FaultToleranceVerifier().auditConfigFile(projectDir));
      }
      if (options.auditGeode || content.includes('jmx-manager') || content.includes('ssl-enabled-components') || content.includes('ssl-protocols') || content.includes('geode') || content.includes('gemfire')) {
        findings.push(...new GeodeSecurityAuditor().auditConfigFile(projectDir));
      }
      if (options.auditApm || content.includes('collector.backend_service') || content.includes('agent.authentication') || content.includes('profiler.collector') || content.includes('plugin.http.include_http_headers') || lower.includes('pinpoint') || lower.includes('skywalking')) {
        findings.push(...new ApmSecurityAuditor().auditConfigFile(projectDir, path.basename(projectDir)));
      }
      if (options.auditTrino || content.includes('http-server.http.enabled') || content.includes('http-server.authentication.type') || content.includes('query.max-memory') || lower.includes('trino') || lower.includes('presto')) {
        findings.push(...new TrinoSecurityVerifier().auditConfigFile(projectDir, path.basename(projectDir)));
      }
      if (options.auditMqtt || content.includes('allow_anonymous') || content.includes('max-queued-messages') || lower.includes('mosquitto') || lower.includes('hivemq') || lower.includes('mqtt')) {
        findings.push(...new MqttSecurityVerifier().auditConfigFile(projectDir, path.basename(projectDir)));
      }
    } else if (includeSast && lower.endsWith('.xml') && !lower.endsWith('pom.xml') && !lower.includes('manifest')) {
      const xmlText = fs.readFileSync(projectDir, 'utf8');
      if (options.auditMqtt || xmlText.includes('hivemq') || xmlText.includes('max-queued-messages')) {
        findings.push(...new MqttSecurityVerifier().auditConfigFile(projectDir, path.basename(projectDir)));
      }
    } else if (includeSca) {
      findings.push(...scaEngine.scanManifestFile(projectDir));
    }
  } else {
    walk(projectDir);

    // Monorepo cross-module taint analysis
    const isMonorepoTarget = options.monorepo !== undefined
      ? Boolean(options.monorepo)
      : (fs.existsSync(path.join(projectDir, 'pom.xml')) && fs.readFileSync(path.join(projectDir, 'pom.xml'), 'utf8').includes('<modules>')) ||
        (fs.existsSync(path.join(projectDir, 'settings.gradle')) || fs.existsSync(path.join(projectDir, 'settings.gradle.kts')));

    if (includeSast && isMonorepoTarget) {
      try {
        const monorepo = new MonorepoGraph({ rootDir: projectDir });
        const monoFindings = monorepo.traceCrossModuleTaint();
        findings.push(...monoFindings);
      } catch (err) {
        console.warn(`[Monorepo Notice] Error in cross-module analysis: ${err.message}`);
      }
    }

    // Cloud-native microservices distributed taint tracing
    if (includeSast && options.microservices && astIndex.length > 0) {
      try {
        const distGraph = new DistributedCallGraph();
        for (const item of astIndex) {
          const serviceName = item.relPath.split('/')[0] || 'service';
          distGraph.addCompilationUnit(item.ast, serviceName);
        }
        const distFindings = distGraph.traceDistributedTaint();
        findings.push(...distFindings);
      } catch (err) {
        console.warn(`[Microservices Notice] Error in distributed call-graph analysis: ${err.message}`);
      }
    }
  }

  if (cache) {
    cache.save();
  }

  // Live Advisory Stream enrichment
  if (options.advisoryFile && fs.existsSync(options.advisoryFile)) {
    try {
      const stream = new AdvisoryStream();
      stream.loadSnapshot(options.advisoryFile, { verifySha256: options.verifyAdvisorySha256 ?? true });
      stream.enrichScaFindings(findings);
    } catch (err) {
      console.warn(`[Advisory Notice] Error enriching advisories: ${err.message}`);
    }
  }

  if (options.tracingConfig && fs.existsSync(options.tracingConfig)) {
    try {
      const traceAuditor = new DistributedTraceAuditor();
      findings.push(...traceAuditor.auditConfig(fs.readFileSync(options.tracingConfig, 'utf8'), options.tracingConfig));
    } catch {}
  }

  if (options.krb5Config && fs.existsSync(options.krb5Config)) {
    try {
      const kerbAuditor = new KerberosGssAuditor();
      findings.push(...kerbAuditor.auditKrb5Conf(fs.readFileSync(options.krb5Config, 'utf8'), options.krb5Config));
    } catch {}
  }

  if (options.jaasConfig && fs.existsSync(options.jaasConfig)) {
    try {
      const kerbAuditor = new KerberosGssAuditor();
      findings.push(...kerbAuditor.auditJaasConf(fs.readFileSync(options.jaasConfig, 'utf8'), options.jaasConfig));
    } catch {}
  }

  if (options.securityProperties && fs.existsSync(options.securityProperties)) {
    try {
      const jcaVerifier = new JcaProviderVerifier();
      findings.push(...jcaVerifier.auditSecurityProperties(fs.readFileSync(options.securityProperties, 'utf8'), options.securityProperties));
    } catch {}
  }

  if (options.jfcConfig && fs.existsSync(options.jfcConfig)) {
    try {
      const jfrAuditor = new JfrEventAuditor();
      findings.push(...jfrAuditor.auditJfcConfig(fs.readFileSync(options.jfcConfig, 'utf8'), options.jfcConfig));
    } catch {}
  }

  if (options.oauthConfig && fs.existsSync(options.oauthConfig)) {
    try {
      const oauthAuditor = new DpopMtlsAuditor();
      findings.push(...oauthAuditor.auditConfig(fs.readFileSync(options.oauthConfig, 'utf8'), options.oauthConfig));
    } catch {}
  }

  let finalFindings = ruleManager.deduplicateFindings(findings);

  // Baseline suppression triage
  const suppressionFile = options.suppressionFile || options.baseline;
  if (suppressionFile && fs.existsSync(suppressionFile)) {
    try {
      const suppressionStore = new SuppressionStore({ filePath: suppressionFile });
      const partitioned = suppressionStore.filterFindings(finalFindings, { showSuppressed: Boolean(options.showSuppressed) });
      finalFindings = options.showSuppressed ? finalFindings : partitioned.active;
    } catch (err) {
      console.warn(`[Suppression Notice] Error applying baseline suppressions: ${err.message}`);
    }
  }

  // Optional Fuzzing Seed & Harness Export
  if (options.generateSeeds) {
    try {
      const fuzzer = new FuzzSeedGenerator();
      fuzzer.exportCorpus(finalFindings, options.generateSeeds);
    } catch (err) {
      console.warn(`[Fuzz Generator Notice] Error exporting fuzzing seeds: ${err.message}`);
    }
  }

  // Optional Automated Exploit Verification & PoC Synthesizer
  if (options.generatePoc) {
    try {
      const synthesizer = new PoCSynthesizer();
      synthesizer.exportAllPoCs(finalFindings, options.generatePoc);
    } catch (err) {
      console.warn(`[PoC Synthesizer Notice] Error exporting verification PoCs: ${err.message}`);
    }
  }

  // Optional eBPF Runtime Observability Policy Export
  if (options.generateEbpf) {
    try {
      const ebpf = new EbpfPolicyGenerator();
      const formats = options.ebpfFormat ? [options.ebpfFormat] : ['all'];
      ebpf.exportPolicies(finalFindings, options.generateEbpf, formats);
    } catch (err) {
      console.warn(`[eBPF Policy Notice] Error exporting runtime policies: ${err.message}`);
    }
  }

  // Optional WASI Capability Sandboxing Policy Export
  if (options.wasmPolicy) {
    try {
      const wasmAuditor = new WasmPolicyAuditor();
      wasmAuditor.exportWasiPolicy(options, options.wasmPolicy);
    } catch (err) {
      console.warn(`[WASM Policy Notice] Error exporting WASI policy: ${err.message}`);
    }
  }

  // Optional VEX Attestation Export
  if (options.exportVex) {
    try {
      const vex = new VexAttestation();
      const format = (typeof options.exportVex === 'string' ? options.exportVex : 'cyclonedx').toLowerCase();
      let vexContent = '';
      if (format === 'intoto') {
        const envelope = vex.createAttestation(finalFindings, {
          componentName: path.basename(projectDir),
          privateKey: options.signKey ? fs.readFileSync(options.signKey, 'utf8') : undefined,
          keyId: options.keyId || 'key-1'
        });
        vexContent = JSON.stringify(envelope, null, 2);
      } else {
        vexContent = vex.exportVex(finalFindings, {
          format,
          componentName: path.basename(projectDir)
        });
      }
      if (options.vexOutput) {
        const outPath = path.resolve(process.cwd(), options.vexOutput);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, vexContent, 'utf8');
      }
    } catch (err) {
      console.warn(`[VEX Notice] Error exporting VEX attestation: ${err.message}`);
    }
  }

  // Optional Native Memory Report Export
  if (options.nativeReport) {
    try {
      const nativeAuditor = new NativeMemoryAuditor();
      const nativeFindings = finalFindings.filter(f => f.ruleId.startsWith('GRAAL-') || f.ruleId.startsWith('FFM-') || f.ruleId.startsWith('JNI-'));
      nativeAuditor.exportNativeReport(nativeFindings, options.nativeReport, options.nativeReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Native Report Notice] Error exporting native report: ${err.message}`);
    }
  }

  // Optional AI/ML Model Report Export
  if (options.aimlReport) {
    try {
      const aimlAuditor = new AimlModelAuditor();
      const aimlFindings = finalFindings.filter(f => f.ruleId.startsWith('AIML-'));
      aimlAuditor.exportAimlReport(aimlFindings, options.aimlReport, options.aimlReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[AIML Report Notice] Error exporting AI/ML report: ${err.message}`);
    }
  }

  // Optional PQC Report Export
  if (options.pqcReport) {
    try {
      const pqcValidator = new PqcValidator();
      const pqcFindings = finalFindings.filter(f => f.ruleId.startsWith('PQC-'));
      pqcValidator.exportPqcReport(pqcFindings, options.pqcReport, options.pqcReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[PQC Report Notice] Error exporting PQC report: ${err.message}`);
    }
  }

  // Optional Leyden AOT Cache Security Report Export
  if (options.aotReport) {
    try {
      const aotVerifier = new AotCacheVerifier();
      const aotFindings = finalFindings.filter(f => f.ruleId.startsWith('AOT-'));
      aotVerifier.exportAotReport(aotFindings, options.aotReport, options.aotReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[AOT Report Notice] Error exporting AOT report: ${err.message}`);
    }
  }

  // Optional Reactive Stream Security Report Export
  if (options.reactiveReport) {
    try {
      const reactiveVerifier = new ReactiveStreamVerifier();
      const reactiveFindings = finalFindings.filter(f => f.ruleId.startsWith('REAC-'));
      reactiveVerifier.exportReactiveReport(reactiveFindings, options.reactiveReport, options.reactiveReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Reactive Report Notice] Error exporting reactive report: ${err.message}`);
    }
  }

  // Optional HSM / PKCS#11 Security Report Export
  if (options.hsmReport) {
    try {
      const hsmAuditor = new HsmKeyAuditor();
      const hsmFindings = finalFindings.filter(f => f.ruleId.startsWith('HSM-'));
      hsmAuditor.exportHsmReport(hsmFindings, options.hsmReport, options.hsmReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[HSM Report Notice] Error exporting HSM report: ${err.message}`);
    }
  }

  // Optional SPIFFE Security Report Export
  if (options.spiffeReport) {
    try {
      const spiffeVerifier = new SpiffeWorkloadVerifier();
      const spiffeFindings = finalFindings.filter(f => f.ruleId.startsWith('SPIFFE-'));
      spiffeVerifier.exportSpiffeReport(spiffeFindings, options.spiffeReport, options.spiffeReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[SPIFFE Report Notice] Error exporting SPIFFE report: ${err.message}`);
    }
  }

  // Optional Netty Leak Security Report Export
  if (options.nettyReport) {
    try {
      const nettyDetector = new NettyLeakDetector();
      const nettyFindings = finalFindings.filter(f => f.ruleId.startsWith('NETTY-'));
      nettyDetector.exportNettyReport(nettyFindings, options.nettyReport, options.nettyReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Netty Report Notice] Error exporting Netty report: ${err.message}`);
    }
  }

  // Optional Polyglot Isolation Security Report Export
  if (options.polyglotReport) {
    try {
      const polyglotAuditor = new PolyglotIsolationAuditor();
      const polyglotFindings = finalFindings.filter(f => f.ruleId.startsWith('POLY-'));
      polyglotAuditor.exportPolyglotReport(polyglotFindings, options.polyglotReport, options.polyglotReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Polyglot Report Notice] Error exporting Polyglot report: ${err.message}`);
    }
  }

  // Optional Distributed Tracing Security Report Export
  if (options.tracingReport) {
    try {
      const traceAuditor = new DistributedTraceAuditor();
      const traceFindings = finalFindings.filter(f => f.ruleId.startsWith('TRACE-'));
      traceAuditor.exportTraceReport(traceFindings, options.tracingReport, options.tracingReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Tracing Report Notice] Error exporting Tracing report: ${err.message}`);
    }
  }

  // Optional Kerberos Security Report Export
  if (options.kerberosReport) {
    try {
      const kerbAuditor = new KerberosGssAuditor();
      const kerbFindings = finalFindings.filter(f => f.ruleId.startsWith('KERB-'));
      kerbAuditor.exportKerberosReport(kerbFindings, options.kerberosReport, options.kerberosReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Kerberos Report Notice] Error exporting Kerberos report: ${err.message}`);
    }
  }

  // Optional JCA Security Report Export
  if (options.jcaReport) {
    try {
      const jcaVerifier = new JcaProviderVerifier();
      const jcaFindings = finalFindings.filter(f => f.ruleId.startsWith('JCA-'));
      jcaVerifier.exportJcaReport(jcaFindings, options.jcaReport, options.jcaReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[JCA Report Notice] Error exporting JCA report: ${err.message}`);
    }
  }

  // Optional JFR Security Report Export
  if (options.jfrReport) {
    try {
      const jfrAuditor = new JfrEventAuditor();
      const jfrFindings = finalFindings.filter(f => f.ruleId.startsWith('JFR-'));
      jfrAuditor.exportJfrReport(jfrFindings, options.jfrReport, options.jfrReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[JFR Report Notice] Error exporting JFR report: ${err.message}`);
    }
  }

  // Optional OAuth 2.1 / DPoP & MTLS Security Report Export
  if (options.oauthReport) {
    try {
      const oauthAuditor = new DpopMtlsAuditor();
      const oauthFindings = finalFindings.filter(f => f.ruleId.startsWith('OAUTH-'));
      oauthAuditor.exportOAuthReport(oauthFindings, options.oauthReport, options.oauthReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[OAuth Report Notice] Error exporting OAuth report: ${err.message}`);
    }
  }

  // Optional Secret Zeroization Security Report Export
  if (options.zeroizeReport) {
    try {
      const zeroVerifier = new SecretZeroizationVerifier();
      const zeroFindings = finalFindings.filter(f => f.ruleId.startsWith('ZERO-'));
      zeroVerifier.exportZeroizeReport(zeroFindings, options.zeroizeReport, options.zeroizeReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Zeroize Report Notice] Error exporting Zeroize report: ${err.message}`);
    }
  }

  // Optional Continuous Dependency Firewall Evaluation
  let firewallOutcome = null;
  if (options.dependencyFirewall || options.firewallPolicy || options.firewallReport) {
    try {
      const fw = new DependencyFirewall();
      firewallOutcome = fw.evaluateFirewall(projectDir, {
        scaFindings: finalFindings.filter(f => f.manifestType || f.cve),
        ...(options.firewallPolicy ? JSON.parse(fs.readFileSync(options.firewallPolicy, 'utf8')) : {})
      });
      finalFindings.push(...firewallOutcome.findings);
      if (options.firewallReport) {
        fw.exportFirewallReport(firewallOutcome, options.firewallReport, options.firewallReport.endsWith('.md') ? 'markdown' : 'json');
      }
    } catch (err) {
      console.warn(`[Dependency Firewall Notice] Error evaluating firewall: ${err.message}`);
    }
  }

  // Optional OpenRewrite Recipes Execution
  let rewriteOutcome = null;
  if (options.rewriteRecipe || options.rewriteApply || options.rewritePatch) {
    try {
      const runner = new RecipeRunner();
      rewriteOutcome = runner.runProject(projectDir, {
        recipes: options.rewriteRecipe || 'all',
        dryRun: !Boolean(options.rewriteApply),
        applyInPlace: Boolean(options.rewriteApply),
        outputPatchFile: options.rewritePatch || null
      });
    } catch (err) {
      console.warn(`[OpenRewrite Notice] Error executing recipes: ${err.message}`);
    }
  }

  // Export OpenPGP Audit Report if requested
  if (options.pgpReport) {
    try {
      const verifier = new OpenPgpVerifier();
      verifier.exportPgpReport(
        finalFindings.filter(f => f.ruleId?.startsWith('PGP-')),
        options.pgpReport,
        options.pgpReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[PGP Report Notice] Error exporting PGP report: ${err.message}`);
    }
  }

  // Export JNI Boundary Safety Report if requested
  if (options.jniReport) {
    try {
      const auditor = new JniBoundaryAuditor();
      auditor.exportJniReport(
        finalFindings.filter(f => f.ruleId?.startsWith('JNI-')),
        options.jniReport,
        options.jniReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[JNI Report Notice] Error exporting JNI report: ${err.message}`);
    }
  }

  // Export SecurityManager Audit Report / OpenRewrite Migration Recipe
  let smMigrationRecipe = null;
  if (options.smReport || options.smMigrate) {
    try {
      const smAuditor = new SecurityManagerAuditor();
      const smFindings = finalFindings.filter(f => f.ruleId?.startsWith('SM-'));
      if (options.smReport) {
        smAuditor.exportSmReport(
          smFindings,
          options.smReport,
          options.smReport.endsWith('.md') ? 'markdown' : 'json'
        );
      }
      if (options.smMigrate) {
        smMigrationRecipe = smAuditor.generateMigrationRecipe(smFindings);
      }
    } catch (err) {
      console.warn(`[SecurityManager Notice] Error generating SM report or recipe: ${err.message}`);
    }
  }

  // Export HTTP/2 Audit Report if requested
  if (options.http2Report) {
    try {
      const auditor = new Http2SecurityAuditor();
      auditor.exportHttp2Report(
        finalFindings.filter(f => f.ruleId?.startsWith('H2-')),
        options.http2Report,
        options.http2Report.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[HTTP/2 Report Notice] Error exporting HTTP/2 report: ${err.message}`);
    }
  }

  // Export JSON Parser Audit Report if requested
  if (options.jsonReport) {
    try {
      const auditor = new JsonParserAuditor();
      auditor.exportJsonReport(
        finalFindings.filter(f => f.ruleId?.startsWith('JSON-')),
        options.jsonReport,
        options.jsonReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[JSON Report Notice] Error exporting JSON report: ${err.message}`);
    }
  }

  // Export Cloud Credential Audit Report if requested
  if (options.cloudReport) {
    try {
      const auditor = new CloudCredentialAuditor();
      auditor.exportCloudReport(
        finalFindings.filter(f => f.ruleId?.startsWith('CLOUD-')),
        options.cloudReport,
        options.cloudReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Cloud Report Notice] Error exporting Cloud report: ${err.message}`);
    }
  }

  // Export GraphQL Security Audit Report if requested
  if (options.graphqlReport) {
    try {
      const auditor = new GraphqlSecurityAuditor();
      auditor.exportGraphqlReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GRAPHQL-')),
        options.graphqlReport,
        options.graphqlReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[GraphQL Report Notice] Error exporting GraphQL report: ${err.message}`);
    }
  }

  // Export R2DBC Security Audit Report if requested
  if (options.r2dbcReport) {
    try {
      const verifier = new R2dbcSecurityVerifier();
      verifier.exportR2dbcReport(
        finalFindings.filter(f => f.ruleId?.startsWith('R2DBC-')),
        options.r2dbcReport,
        options.r2dbcReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[R2DBC Report Notice] Error exporting R2DBC report: ${err.message}`);
    }
  }

  // Export B3 Distributed Trace Security Audit Report if requested
  if (options.b3Report) {
    try {
      const verifier = new B3TraceVerifier();
      verifier.exportB3Report(
        finalFindings.filter(f => f.ruleId?.startsWith('B3-')),
        options.b3Report,
        options.b3Report.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[B3 Report Notice] Error exporting B3 report: ${err.message}`);
    }
  }

  // Export AMQP Security Audit Report if requested
  if (options.amqpReport) {
    try {
      const auditor = new AmqpSecurityAuditor();
      auditor.exportAmqpReport(
        finalFindings.filter(f => f.ruleId?.startsWith('AMQP-')),
        options.amqpReport,
        options.amqpReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[AMQP Report Notice] Error exporting AMQP report: ${err.message}`);
    }
  }

  // Export KeyStore Security Audit Report if requested
  if (options.keystoreReport) {
    try {
      const verifier = new KeystoreSecurityVerifier();
      verifier.exportKeystoreReport(
        finalFindings.filter(f => f.ruleId?.startsWith('KEYSTORE-')),
        options.keystoreReport,
        options.keystoreReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[KeyStore Report Notice] Error exporting KeyStore report: ${err.message}`);
    }
  }

  // Export gRPC Security Audit Report if requested
  if (options.grpcReport) {
    try {
      const verifier = new GrpcSecurityVerifier();
      verifier.exportGrpcReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GRPC-')),
        options.grpcReport,
        options.grpcReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[gRPC Report Notice] Error exporting gRPC report: ${err.message}`);
    }
  }

  // Export Actuator Security Audit Report if requested
  if (options.actuatorReport) {
    try {
      const auditor = new ActuatorSecurityAuditor();
      auditor.exportActuatorReport(
        finalFindings.filter(f => f.ruleId?.startsWith('ACTUATOR-')),
        options.actuatorReport,
        options.actuatorReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Actuator Report Notice] Error exporting Actuator report: ${err.message}`);
    }
  }

  // Export Redis Security Audit Report if requested
  if (options.redisReport) {
    try {
      const verifier = new RedisSecurityVerifier();
      verifier.exportRedisReport(
        finalFindings.filter(f => f.ruleId?.startsWith('REDIS-')),
        options.redisReport,
        options.redisReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Redis Report Notice] Error exporting Redis report: ${err.message}`);
    }
  }

  // Export Dubbo Security Audit Report if requested
  if (options.dubboReport) {
    try {
      const verifier = new DubboSecurityVerifier();
      verifier.exportDubboReport(
        finalFindings.filter(f => f.ruleId?.startsWith('DUBBO-')),
        options.dubboReport,
        options.dubboReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Dubbo Report Notice] Error exporting Dubbo report: ${err.message}`);
    }
  }

  // Export Vault Security Audit Report if requested
  if (options.vaultReport) {
    try {
      const verifier = new VaultSecurityVerifier();
      verifier.exportVaultReport(
        finalFindings.filter(f => f.ruleId?.startsWith('VAULT-')),
        options.vaultReport,
        options.vaultReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Vault Report Notice] Error exporting Vault report: ${err.message}`);
    }
  }

  // Export Cassandra Security Audit Report if requested
  if (options.cassandraReport) {
    try {
      const auditor = new CassandraSecurityAuditor();
      auditor.exportCassandraReport(
        finalFindings.filter(f => f.ruleId?.startsWith('CASS-')),
        options.cassandraReport,
        options.cassandraReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Cassandra Report Notice] Error exporting Cassandra report: ${err.message}`);
    }
  }

  // Export Shiro Security Audit Report if requested
  if (options.shiroReport) {
    try {
      const verifier = new ShiroSecurityVerifier();
      verifier.exportShiroReport(
        finalFindings.filter(f => f.ruleId?.startsWith('SHIRO-')),
        options.shiroReport,
        options.shiroReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Shiro Report Notice] Error exporting Shiro report: ${err.message}`);
    }
  }

  // Export Eureka Security Audit Report if requested
  if (options.eurekaReport) {
    try {
      const verifier = new EurekaSecurityVerifier();
      verifier.exportEurekaReport(
        finalFindings.filter(f => f.ruleId?.startsWith('EUREKA-')),
        options.eurekaReport,
        options.eurekaReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Eureka Report Notice] Error exporting Eureka report: ${err.message}`);
    }
  }

  // Export Resilience Security Audit Report if requested
  if (options.resilienceReport) {
    try {
      const auditor = new ResilienceSecurityAuditor();
      auditor.exportResilienceReport(
        finalFindings.filter(f => f.ruleId?.startsWith('RESIL-')),
        options.resilienceReport,
        options.resilienceReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Resilience Report Notice] Error exporting Resilience report: ${err.message}`);
    }
  }

  // Export Template Security Audit Report if requested
  if (options.templateReport) {
    try {
      const verifier = new TemplateSecurityVerifier();
      verifier.exportTemplateReport(
        finalFindings.filter(f => f.ruleId?.startsWith('TEMPLATE-')),
        options.templateReport,
        options.templateReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Template Report Notice] Error exporting Template report: ${err.message}`);
    }
  }

  // Export Camel Security Audit Report if requested
  if (options.camelReport) {
    try {
      const auditor = new CamelSecurityAuditor();
      auditor.exportCamelReport(
        finalFindings.filter(f => f.ruleId?.startsWith('CAMEL-')),
        options.camelReport,
        options.camelReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Camel Report Notice] Error exporting Camel report: ${err.message}`);
    }
  }

  // Export OIDC Security Audit Report if requested
  if (options.oidcReport) {
    try {
      const verifier = new OidcSecurityVerifier();
      verifier.exportOidcReport(
        finalFindings.filter(f => f.ruleId?.startsWith('OIDC-')),
        options.oidcReport,
        options.oidcReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[OIDC Report Notice] Error exporting OIDC report: ${err.message}`);
    }
  }

  // Export Search Security Audit Report if requested
  if (options.searchReport) {
    try {
      const verifier = new SearchSecurityVerifier();
      verifier.exportSearchReport(
        finalFindings.filter(f => f.ruleId?.startsWith('SOLR-')),
        options.searchReport,
        options.searchReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Search Report Notice] Error exporting Search report: ${err.message}`);
    }
  }

  // Export Workflow Security Audit Report if requested
  if (options.workflowReport) {
    try {
      const auditor = new WorkflowSecurityAuditor();
      auditor.exportWorkflowReport(
        finalFindings.filter(f => f.ruleId?.startsWith('WORKFLOW-')),
        options.workflowReport,
        options.workflowReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Workflow Report Notice] Error exporting Workflow report: ${err.message}`);
    }
  }

  // Export IMDG Security Audit Report if requested
  if (options.imdgReport) {
    try {
      const verifier = new ImdgSecurityVerifier();
      verifier.exportImdgReport(
        finalFindings.filter(f => f.ruleId?.startsWith('IMDG-')),
        options.imdgReport,
        options.imdgReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[IMDG Report Notice] Error exporting IMDG report: ${err.message}`);
    }
  }

  // Export Graph Security Audit Report if requested
  if (options.graphReport) {
    try {
      const auditor = new GraphSecurityAuditor();
      auditor.exportGraphReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GRAPH-')),
        options.graphReport,
        options.graphReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Graph Report Notice] Error exporting Graph report: ${err.message}`);
    }
  }

  // Export Stream Security Audit Report if requested
  if (options.streamReport) {
    try {
      const auditor = new StreamSecurityAuditor();
      auditor.exportStreamReport(
        finalFindings.filter(f => f.ruleId?.startsWith('STREAM-')),
        options.streamReport,
        options.streamReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Stream Report Notice] Error exporting Stream report: ${err.message}`);
    }
  }

  // Export S3 Security Audit Report if requested
  if (options.s3Report) {
    try {
      const auditor = new S3SecurityAuditor();
      auditor.exportS3Report(
        finalFindings.filter(f => f.ruleId?.startsWith('S3-')),
        options.s3Report,
        options.s3Report.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[S3 Report Notice] Error exporting S3 report: ${err.message}`);
    }
  }

  // Export Queue Security Audit Report if requested
  if (options.queueReport) {
    try {
      const verifier = new QueueSecurityVerifier();
      verifier.exportQueueReport(
        finalFindings.filter(f => f.ruleId?.startsWith('QUEUE-')),
        options.queueReport,
        options.queueReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Queue Report Notice] Error exporting Queue report: ${err.message}`);
    }
  }

  // Export Gateway Security Audit Report if requested
  if (options.gatewayReport) {
    try {
      const auditor = new GatewaySecurityAuditor();
      auditor.exportGatewayReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GATEWAY-')),
        options.gatewayReport,
        options.gatewayReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Gateway Report Notice] Error exporting Gateway report: ${err.message}`);
    }
  }

  // Export Fault Tolerance Security Audit Report if requested
  if (options.faultReport) {
    try {
      const verifier = new FaultToleranceVerifier();
      verifier.exportFaultReport(
        finalFindings.filter(f => f.ruleId?.startsWith('FAULT-')),
        options.faultReport,
        options.faultReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Fault Report Notice] Error exporting Fault Tolerance report: ${err.message}`);
    }
  }

  // Export Geode Security Audit Report if requested
  if (options.geodeReport) {
    try {
      const auditor = new GeodeSecurityAuditor();
      auditor.exportGeodeReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GEODE-')),
        options.geodeReport,
        options.geodeReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Geode Report Notice] Error exporting Geode report: ${err.message}`);
    }
  }

  // Export Kafka Streams Security Audit Report if requested
  if (options.kafkaReport) {
    try {
      const auditor = new KafkaStreamAuditor();
      auditor.exportKafkaReport(
        finalFindings.filter(f => f.ruleId?.startsWith('KAFKA-')),
        options.kafkaReport,
        options.kafkaReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Kafka Report Notice] Error exporting Kafka report: ${err.message}`);
    }
  }

  // Export Batch Security Audit Report if requested
  if (options.batchReport) {
    try {
      const auditor = new BatchSecurityAuditor();
      auditor.exportBatchReport(
        finalFindings.filter(f => f.ruleId?.startsWith('BATCH-')),
        options.batchReport,
        options.batchReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Batch Report Notice] Error exporting Batch report: ${err.message}`);
    }
  }

  // Export Lakehouse Security Audit Report if requested
  if (options.lakeReport) {
    try {
      const auditor = new LakeTableAuditor();
      auditor.exportLakeReport(
        finalFindings.filter(f => f.ruleId?.startsWith('LAKE-')),
        options.lakeReport,
        options.lakeReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Lake Report Notice] Error exporting Lake report: ${err.message}`);
    }
  }

  // Export Apache Airflow & Dagster Trigger Security Audit Report if requested
  if (options.dagReport) {
    try {
      const auditor = new DagSecurityAuditor();
      auditor.exportDagReport(
        finalFindings.filter(f => f.ruleId?.startsWith('DAG-')),
        options.dagReport,
        options.dagReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[DAG Report Notice] Error exporting DAG report: ${err.message}`);
    }
  }

  // Export Apache Druid & ClickHouse OLAP Security Audit Report if requested
  if (options.olapReport) {
    try {
      const auditor = new OlapSecurityAuditor();
      auditor.exportOlapReport(
        finalFindings.filter(f => f.ruleId?.startsWith('OLAP-')),
        options.olapReport,
        options.olapReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[OLAP Report Notice] Error exporting OLAP report: ${err.message}`);
    }
  }

  // Export OpenSearch & Lucene Tokenizer Security Audit Report if requested
  if (options.tokenizerReport) {
    try {
      const auditor = new TokenizerSecurityAuditor();
      auditor.exportTokenizerReport(
        finalFindings.filter(f => f.ruleId?.startsWith('SEARCH-SEC-005') || f.ruleId?.startsWith('SEARCH-SEC-006') || f.ruleId?.startsWith('SEARCH-SEC-007') || f.ruleId?.startsWith('SEARCH-SEC-008')),
        options.tokenizerReport,
        options.tokenizerReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Tokenizer Report Notice] Error exporting Tokenizer report: ${err.message}`);
    }
  }

  // Export Apache Pinpoint & SkyWalking APM Security Audit Report if requested
  if (options.apmReport) {
    try {
      const auditor = new ApmSecurityAuditor();
      auditor.exportApmReport(
        finalFindings.filter(f => f.ruleId?.startsWith('APM-')),
        options.apmReport,
        options.apmReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[APM Report Notice] Error exporting APM report: ${err.message}`);
    }
  }

  // Export Presto & Trino Security Audit Report if requested
  if (options.trinoReport) {
    try {
      const verifier = new TrinoSecurityVerifier();
      verifier.exportTrinoReport(
        finalFindings.filter(f => f.ruleId?.startsWith('TRINO-')),
        options.trinoReport,
        options.trinoReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Trino Report Notice] Error exporting Trino report: ${err.message}`);
    }
  }

  // Export Eclipse Mosquitto & HiveMQ MQTT Security Audit Report if requested
  if (options.mqttReport) {
    try {
      const verifier = new MqttSecurityVerifier();
      verifier.exportMqttReport(
        finalFindings.filter(f => f.ruleId?.startsWith('MQTT-')),
        options.mqttReport,
        options.mqttReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[MQTT Report Notice] Error exporting MQTT report: ${err.message}`);
    }
  }

  const scanTimeMs = Date.now() - startTime;
  return {
    engine: 'java-vulncore',
    version: '3.13.0',
    target: projectDir,
    scanTimeMs,
    cacheStats: cache ? cache.getStats() : null,
    rewriteOutcome,
    firewallOutcome,
    smMigrationRecipe,
    findings: finalFindings
  };
}

export async function scanProjectAsync(projectDir, options = {}) {
  const threads = options.threads !== undefined ? Number(options.threads) : 4;
  if (threads <= 1) {
    return scanProject(projectDir, options);
  }

  const startTime = Date.now();
  const ruleManager = new RuleManager();
  const scaEngine = new ScaEngine();
  const reflectionScanner = new GraalvmReflectionScanner();
  const manifestAuditor = new ManifestAuditor();
  const findings = [];

  const includeSast = !options.scaOnly;
  const includeSca = !options.sastOnly;
  const useCache = Boolean(options.useCache || options.cacheFile);
  const cache = useCache ? new AstCache({ cacheFile: options.cacheFile || '.java-vulncore-cache.json' }) : null;

  const stat = fs.statSync(projectDir);
  if (stat.isFile()) {
    return scanProject(projectDir, options);
  }

  // Collect files
  const sourceFiles = [];
  const reflectFiles = [];
  const manifestXmlFiles = [];
  const buildManifestFiles = [];
  const wasmFiles = [];
  const aotConfigFiles = [];
  const hsmConfigFiles = [];

  function collect(dir) {
    if (!fs.existsSync(dir)) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');
      if (entry.isDirectory()) {
        if (!['node_modules', '.git', 'target', 'build', 'dist', '.idea'].includes(entry.name)) {
          collect(fullPath);
        }
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (includeSast && (lower.endsWith('.java') || lower.endsWith('.kt') || lower.endsWith('.kts'))) {
          sourceFiles.push({ fullPath, relPath, isKotlin: lower.endsWith('.kt') || lower.endsWith('.kts') });
        } else if (includeSast && (lower === 'androidmanifest.xml' || lower.endsWith('manifest.xml'))) {
          manifestXmlFiles.push({ fullPath, relPath });
        } else if (includeSast && lower === 'reflect-config.json') {
          reflectFiles.push({ fullPath, relPath });
        } else if (includeSca && (lower === 'pom.xml' || lower === 'build.gradle' || lower === 'build.gradle.kts' || lower === 'gradle.lockfile')) {
          buildManifestFiles.push({ fullPath, relPath });
        } else if ((options.auditWasm || !options.scaOnly) && lower.endsWith('.wasm')) {
          wasmFiles.push({ fullPath, relPath });
        } else if (includeSast && (lower.endsWith('.aotconf') || lower.includes('aot.conf') || lower === 'jvm.options' || lower === 'aot-config.json')) {
          aotConfigFiles.push({ fullPath, relPath });
        } else if (includeSast && (lower.endsWith('.cfg') || lower.endsWith('.conf') || lower === 'pkcs11.cfg' || lower === 'sunpkcs11.conf')) {
          hsmConfigFiles.push({ fullPath, relPath });
        }
      }
    }
  }

  collect(projectDir);

  // Parallel SAST execution using WorkerPool
  if (includeSast && (sourceFiles.length > 0 || reflectFiles.length > 0)) {
    const pool = new WorkerPool({ numWorkers: threads });
    try {
      const tasks = [];
      for (const sf of sourceFiles) {
        const code = fs.readFileSync(sf.fullPath, 'utf8');
        if (cache) {
          const cached = cache.get(sf.fullPath, code);
          if (cached) {
            findings.push(...cached.findings);
            continue;
          }
        }
        tasks.push(
          pool.runTask({
            code,
            filename: sf.relPath,
            ignoreErrors: true
          }).then(res => {
            const workerFindings = Array.isArray(res) ? res : (res?.findings || []);
            findings.push(...workerFindings);
            if (cache) {
              cache.set(sf.fullPath, code, null, workerFindings);
            }
          })
        );
      }

      for (const rf of reflectFiles) {
        const content = fs.readFileSync(rf.fullPath, 'utf8');
        tasks.push(
          pool.runTask({
            isReflectConfig: true,
            content,
            filename: rf.relPath,
            ignoreErrors: true
          }).then(res => {
            const reflFindings = Array.isArray(res) ? res : (res?.findings || []);
            findings.push(...reflFindings);
          })
        );
      }

      await Promise.all(tasks);
    } finally {
      await pool.terminate();
    }
  }

  // Android Manifest audits
  if (includeSast && manifestXmlFiles.length > 0) {
    for (const mf of manifestXmlFiles) {
      try {
        const xml = fs.readFileSync(mf.fullPath, 'utf8');
        findings.push(...manifestAuditor.audit(xml, mf.relPath));
      } catch (err) {
        console.warn(`[Manifest Notice] Error auditing ${mf.relPath}: ${err.message}`);
      }
    }
  }

  // Sequential SCA scan
  if (includeSca) {
    for (const mf of buildManifestFiles) {
      try {
        const scaFindings = scaEngine.scanManifestFile(mf.fullPath);
        for (const sf of scaFindings) {
          sf.file = mf.relPath;
          findings.push(sf);
        }
      } catch (err) {
        console.warn(`[SCA Notice] Error evaluating manifest ${mf.relPath}: ${err.message}`);
      }
    }
  }

  // WebAssembly (.wasm) binary security audits
  if ((options.auditWasm || !options.scaOnly) && wasmFiles.length > 0) {
    const wasmAuditor = new WasmPolicyAuditor();
    for (const wf of wasmFiles) {
      try {
        const report = wasmAuditor.validateWasmBinary(wf.fullPath);
        for (const f of report.findings) {
          f.file = wf.relPath;
          findings.push(f);
        }
      } catch (err) {
        console.warn(`[WASM Notice] Error auditing binary ${wf.relPath}: ${err.message}`);
      }
    }
  }

  // Leyden AOT configuration audits
  if (includeSast && aotConfigFiles.length > 0) {
    const aotVerifier = new AotCacheVerifier();
    for (const af of aotConfigFiles) {
      try {
        const content = fs.readFileSync(af.fullPath, 'utf8');
        findings.push(...aotVerifier.auditAotConfig(af.relPath, content));
      } catch (err) {
        console.warn(`[AOT Notice] Error auditing ${af.relPath}: ${err.message}`);
      }
    }
  }

  // Hardware Security Module (HSM) PKCS#11 configuration audits
  if (includeSast && hsmConfigFiles.length > 0) {
    const hsmAuditor = new HsmKeyAuditor();
    for (const hf of hsmConfigFiles) {
      try {
        const content = fs.readFileSync(hf.fullPath, 'utf8');
        if (content.includes('name =') || content.includes('library =') || content.includes('pin =') || content.includes('slot')) {
          findings.push(...hsmAuditor.auditConfig(hf.relPath, content));
        }
      } catch (err) {
        console.warn(`[HSM Notice] Error auditing ${hf.relPath}: ${err.message}`);
      }
    }
  }

  if (options.aotConfig && fs.existsSync(options.aotConfig)) {
    try {
      const aotVerifier = new AotCacheVerifier();
      findings.push(...aotVerifier.auditAotConfig(options.aotConfig));
    } catch {}
  }

  if (options.hsmConfig && fs.existsSync(options.hsmConfig)) {
    try {
      const hsmAuditor = new HsmKeyAuditor();
      findings.push(...hsmAuditor.auditConfig(options.hsmConfig));
    } catch {}
  }

  // Monorepo cross-module taint analysis
  const isMonorepoTarget = options.monorepo !== undefined
    ? Boolean(options.monorepo)
    : (fs.existsSync(path.join(projectDir, 'pom.xml')) && fs.readFileSync(path.join(projectDir, 'pom.xml'), 'utf8').includes('<modules>')) ||
      (fs.existsSync(path.join(projectDir, 'settings.gradle')) || fs.existsSync(path.join(projectDir, 'settings.gradle.kts')));

  if (includeSast && isMonorepoTarget) {
    try {
      const monorepo = new MonorepoGraph({ rootDir: projectDir });
      const monoFindings = monorepo.traceCrossModuleTaint();
      findings.push(...monoFindings);
    } catch (err) {
      console.warn(`[Monorepo Notice] Error in cross-module analysis: ${err.message}`);
    }
  }

  if (cache) {
    cache.save();
  }

  // Live Advisory Stream enrichment
  if (options.advisoryFile && fs.existsSync(options.advisoryFile)) {
    try {
      const stream = new AdvisoryStream();
      stream.loadSnapshot(options.advisoryFile, { verifySha256: options.verifyAdvisorySha256 ?? true });
      stream.enrichScaFindings(findings);
    } catch (err) {
      console.warn(`[Advisory Notice] Error enriching advisories: ${err.message}`);
    }
  }

  if (options.tracingConfig && fs.existsSync(options.tracingConfig)) {
    try {
      const traceAuditor = new DistributedTraceAuditor();
      findings.push(...traceAuditor.auditConfig(fs.readFileSync(options.tracingConfig, 'utf8'), options.tracingConfig));
    } catch {}
  }

  if (options.krb5Config && fs.existsSync(options.krb5Config)) {
    try {
      const kerbAuditor = new KerberosGssAuditor();
      findings.push(...kerbAuditor.auditKrb5Conf(fs.readFileSync(options.krb5Config, 'utf8'), options.krb5Config));
    } catch {}
  }

  if (options.jaasConfig && fs.existsSync(options.jaasConfig)) {
    try {
      const kerbAuditor = new KerberosGssAuditor();
      findings.push(...kerbAuditor.auditJaasConf(fs.readFileSync(options.jaasConfig, 'utf8'), options.jaasConfig));
    } catch {}
  }

  if (options.securityProperties && fs.existsSync(options.securityProperties)) {
    try {
      const jcaVerifier = new JcaProviderVerifier();
      findings.push(...jcaVerifier.auditSecurityProperties(fs.readFileSync(options.securityProperties, 'utf8'), options.securityProperties));
    } catch {}
  }

  if (options.jfcConfig && fs.existsSync(options.jfcConfig)) {
    try {
      const jfrAuditor = new JfrEventAuditor();
      findings.push(...jfrAuditor.auditJfcConfig(fs.readFileSync(options.jfcConfig, 'utf8'), options.jfcConfig));
    } catch {}
  }

  if (options.oauthConfig && fs.existsSync(options.oauthConfig)) {
    try {
      const oauthAuditor = new DpopMtlsAuditor();
      findings.push(...oauthAuditor.auditConfig(fs.readFileSync(options.oauthConfig, 'utf8'), options.oauthConfig));
    } catch {}
  }

  let finalFindings = ruleManager.deduplicateFindings(findings);

  // Baseline suppression triage
  const suppressionFile = options.suppressionFile || options.baseline;
  if (suppressionFile && fs.existsSync(suppressionFile)) {
    try {
      const suppressionStore = new SuppressionStore({ filePath: suppressionFile });
      const partitioned = suppressionStore.filterFindings(finalFindings, { showSuppressed: Boolean(options.showSuppressed) });
      finalFindings = options.showSuppressed ? finalFindings : partitioned.active;
    } catch (err) {
      console.warn(`[Suppression Notice] Error applying baseline suppressions: ${err.message}`);
    }
  }

  // Optional Fuzzing Seed & Harness Export
  if (options.generateSeeds) {
    try {
      const fuzzer = new FuzzSeedGenerator();
      fuzzer.exportCorpus(finalFindings, options.generateSeeds);
    } catch (err) {
      console.warn(`[Fuzz Generator Notice] Error exporting fuzzing seeds: ${err.message}`);
    }
  }

  // Optional Automated Exploit Verification & PoC Synthesizer
  if (options.generatePoc) {
    try {
      const synthesizer = new PoCSynthesizer();
      synthesizer.exportAllPoCs(finalFindings, options.generatePoc);
    } catch (err) {
      console.warn(`[PoC Synthesizer Notice] Error exporting verification PoCs: ${err.message}`);
    }
  }

  // Optional eBPF Runtime Observability Policy Export
  if (options.generateEbpf) {
    try {
      const ebpf = new EbpfPolicyGenerator();
      const formats = options.ebpfFormat ? [options.ebpfFormat] : ['all'];
      ebpf.exportPolicies(finalFindings, options.generateEbpf, formats);
    } catch (err) {
      console.warn(`[eBPF Policy Notice] Error exporting runtime policies: ${err.message}`);
    }
  }

  // Optional WASI Capability Sandboxing Policy Export
  if (options.wasmPolicy) {
    try {
      const wasmAuditor = new WasmPolicyAuditor();
      wasmAuditor.exportWasiPolicy(options, options.wasmPolicy);
    } catch (err) {
      console.warn(`[WASM Policy Notice] Error exporting WASI policy: ${err.message}`);
    }
  }

  // Optional VEX Attestation Export
  if (options.exportVex) {
    try {
      const vex = new VexAttestation();
      const format = (typeof options.exportVex === 'string' ? options.exportVex : 'cyclonedx').toLowerCase();
      let vexContent = '';
      if (format === 'intoto') {
        const envelope = vex.createAttestation(finalFindings, {
          componentName: path.basename(projectDir),
          privateKey: options.signKey ? fs.readFileSync(options.signKey, 'utf8') : undefined,
          keyId: options.keyId || 'key-1'
        });
        vexContent = JSON.stringify(envelope, null, 2);
      } else {
        vexContent = vex.exportVex(finalFindings, {
          format,
          componentName: path.basename(projectDir)
        });
      }
      if (options.vexOutput) {
        const outPath = path.resolve(process.cwd(), options.vexOutput);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, vexContent, 'utf8');
      }
    } catch (err) {
      console.warn(`[VEX Notice] Error exporting VEX attestation: ${err.message}`);
    }
  }

  // Optional Native Memory Report Export
  if (options.nativeReport) {
    try {
      const nativeAuditor = new NativeMemoryAuditor();
      const nativeFindings = finalFindings.filter(f => f.ruleId.startsWith('GRAAL-') || f.ruleId.startsWith('FFM-') || f.ruleId.startsWith('JNI-'));
      nativeAuditor.exportNativeReport(nativeFindings, options.nativeReport, options.nativeReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Native Report Notice] Error exporting native report: ${err.message}`);
    }
  }

  // Optional AI/ML Model Report Export
  if (options.aimlReport) {
    try {
      const aimlAuditor = new AimlModelAuditor();
      const aimlFindings = finalFindings.filter(f => f.ruleId.startsWith('AIML-'));
      aimlAuditor.exportAimlReport(aimlFindings, options.aimlReport, options.aimlReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[AIML Report Notice] Error exporting AI/ML report: ${err.message}`);
    }
  }

  // Optional PQC Report Export
  if (options.pqcReport) {
    try {
      const pqcValidator = new PqcValidator();
      const pqcFindings = finalFindings.filter(f => f.ruleId.startsWith('PQC-'));
      pqcValidator.exportPqcReport(pqcFindings, options.pqcReport, options.pqcReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[PQC Report Notice] Error exporting PQC report: ${err.message}`);
    }
  }

  // Optional Leyden AOT Cache Security Report Export
  if (options.aotReport) {
    try {
      const aotVerifier = new AotCacheVerifier();
      const aotFindings = finalFindings.filter(f => f.ruleId.startsWith('AOT-'));
      aotVerifier.exportAotReport(aotFindings, options.aotReport, options.aotReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[AOT Report Notice] Error exporting AOT report: ${err.message}`);
    }
  }

  // Optional Reactive Stream Security Report Export
  if (options.reactiveReport) {
    try {
      const reactiveVerifier = new ReactiveStreamVerifier();
      const reactiveFindings = finalFindings.filter(f => f.ruleId.startsWith('REAC-'));
      reactiveVerifier.exportReactiveReport(reactiveFindings, options.reactiveReport, options.reactiveReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Reactive Report Notice] Error exporting reactive report: ${err.message}`);
    }
  }

  // Optional HSM / PKCS#11 Security Report Export
  if (options.hsmReport) {
    try {
      const hsmAuditor = new HsmKeyAuditor();
      const hsmFindings = finalFindings.filter(f => f.ruleId.startsWith('HSM-'));
      hsmAuditor.exportHsmReport(hsmFindings, options.hsmReport, options.hsmReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[HSM Report Notice] Error exporting HSM report: ${err.message}`);
    }
  }

  // Optional SPIFFE Security Report Export
  if (options.spiffeReport) {
    try {
      const spiffeVerifier = new SpiffeWorkloadVerifier();
      const spiffeFindings = finalFindings.filter(f => f.ruleId.startsWith('SPIFFE-'));
      spiffeVerifier.exportSpiffeReport(spiffeFindings, options.spiffeReport, options.spiffeReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[SPIFFE Report Notice] Error exporting SPIFFE report: ${err.message}`);
    }
  }

  // Optional Netty Leak Security Report Export
  if (options.nettyReport) {
    try {
      const nettyDetector = new NettyLeakDetector();
      const nettyFindings = finalFindings.filter(f => f.ruleId.startsWith('NETTY-'));
      nettyDetector.exportNettyReport(nettyFindings, options.nettyReport, options.nettyReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Netty Report Notice] Error exporting Netty report: ${err.message}`);
    }
  }

  // Optional Polyglot Isolation Security Report Export
  if (options.polyglotReport) {
    try {
      const polyglotAuditor = new PolyglotIsolationAuditor();
      const polyglotFindings = finalFindings.filter(f => f.ruleId.startsWith('POLY-'));
      polyglotAuditor.exportPolyglotReport(polyglotFindings, options.polyglotReport, options.polyglotReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Polyglot Report Notice] Error exporting Polyglot report: ${err.message}`);
    }
  }

  // Optional Distributed Tracing Security Report Export
  if (options.tracingReport) {
    try {
      const traceAuditor = new DistributedTraceAuditor();
      const traceFindings = finalFindings.filter(f => f.ruleId.startsWith('TRACE-'));
      traceAuditor.exportTraceReport(traceFindings, options.tracingReport, options.tracingReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Tracing Report Notice] Error exporting Tracing report: ${err.message}`);
    }
  }

  // Optional Kerberos Security Report Export
  if (options.kerberosReport) {
    try {
      const kerbAuditor = new KerberosGssAuditor();
      const kerbFindings = finalFindings.filter(f => f.ruleId.startsWith('KERB-'));
      kerbAuditor.exportKerberosReport(kerbFindings, options.kerberosReport, options.kerberosReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Kerberos Report Notice] Error exporting Kerberos report: ${err.message}`);
    }
  }

  // Optional JCA Security Report Export
  if (options.jcaReport) {
    try {
      const jcaVerifier = new JcaProviderVerifier();
      const jcaFindings = finalFindings.filter(f => f.ruleId.startsWith('JCA-'));
      jcaVerifier.exportJcaReport(jcaFindings, options.jcaReport, options.jcaReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[JCA Report Notice] Error exporting JCA report: ${err.message}`);
    }
  }

  // Optional JFR Security Report Export
  if (options.jfrReport) {
    try {
      const jfrAuditor = new JfrEventAuditor();
      const jfrFindings = finalFindings.filter(f => f.ruleId.startsWith('JFR-'));
      jfrAuditor.exportJfrReport(jfrFindings, options.jfrReport, options.jfrReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[JFR Report Notice] Error exporting JFR report: ${err.message}`);
    }
  }

  // Optional OAuth 2.1 / DPoP & MTLS Security Report Export
  if (options.oauthReport) {
    try {
      const oauthAuditor = new DpopMtlsAuditor();
      const oauthFindings = finalFindings.filter(f => f.ruleId.startsWith('OAUTH-'));
      oauthAuditor.exportOAuthReport(oauthFindings, options.oauthReport, options.oauthReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[OAuth Report Notice] Error exporting OAuth report: ${err.message}`);
    }
  }

  // Optional Secret Zeroization Security Report Export
  if (options.zeroizeReport) {
    try {
      const zeroVerifier = new SecretZeroizationVerifier();
      const zeroFindings = finalFindings.filter(f => f.ruleId.startsWith('ZERO-'));
      zeroVerifier.exportZeroizeReport(zeroFindings, options.zeroizeReport, options.zeroizeReport.endsWith('.md') ? 'markdown' : 'json');
    } catch (err) {
      console.warn(`[Zeroize Report Notice] Error exporting Zeroize report: ${err.message}`);
    }
  }

  // Optional Continuous Dependency Firewall Evaluation
  let firewallOutcome = null;
  if (options.dependencyFirewall || options.firewallPolicy || options.firewallReport) {
    try {
      const fw = new DependencyFirewall();
      firewallOutcome = fw.evaluateFirewall(projectDir, {
        scaFindings: finalFindings.filter(f => f.manifestType || f.cve),
        ...(options.firewallPolicy ? JSON.parse(fs.readFileSync(options.firewallPolicy, 'utf8')) : {})
      });
      finalFindings.push(...firewallOutcome.findings);
      if (options.firewallReport) {
        fw.exportFirewallReport(firewallOutcome, options.firewallReport, options.firewallReport.endsWith('.md') ? 'markdown' : 'json');
      }
    } catch (err) {
      console.warn(`[Dependency Firewall Notice] Error evaluating firewall: ${err.message}`);
    }
  }

  // Optional OpenRewrite Recipes Execution
  let rewriteOutcome = null;
  if (options.rewriteRecipe || options.rewriteApply || options.rewritePatch) {
    try {
      const runner = new RecipeRunner();
      rewriteOutcome = runner.runProject(projectDir, {
        recipes: options.rewriteRecipe || 'all',
        dryRun: !Boolean(options.rewriteApply),
        applyInPlace: Boolean(options.rewriteApply),
        outputPatchFile: options.rewritePatch || null
      });
    } catch (err) {
      console.warn(`[OpenRewrite Notice] Error executing recipes: ${err.message}`);
    }
  }

  // Export OpenPGP Audit Report if requested
  if (options.pgpReport) {
    try {
      const verifier = new OpenPgpVerifier();
      verifier.exportPgpReport(
        finalFindings.filter(f => f.ruleId?.startsWith('PGP-')),
        options.pgpReport,
        options.pgpReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[PGP Report Notice] Error exporting PGP report: ${err.message}`);
    }
  }

  // Export JNI Boundary Safety Report if requested
  if (options.jniReport) {
    try {
      const auditor = new JniBoundaryAuditor();
      auditor.exportJniReport(
        finalFindings.filter(f => f.ruleId?.startsWith('JNI-')),
        options.jniReport,
        options.jniReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[JNI Report Notice] Error exporting JNI report: ${err.message}`);
    }
  }

  // Export SecurityManager Audit Report / OpenRewrite Migration Recipe
  let smMigrationRecipe = null;
  if (options.smReport || options.smMigrate) {
    try {
      const smAuditor = new SecurityManagerAuditor();
      const smFindings = finalFindings.filter(f => f.ruleId?.startsWith('SM-'));
      if (options.smReport) {
        smAuditor.exportSmReport(
          smFindings,
          options.smReport,
          options.smReport.endsWith('.md') ? 'markdown' : 'json'
        );
      }
      if (options.smMigrate) {
        smMigrationRecipe = smAuditor.generateMigrationRecipe(smFindings);
      }
    } catch (err) {
      console.warn(`[SecurityManager Notice] Error generating SM report or recipe: ${err.message}`);
    }
  }

  // Export HTTP/2 Audit Report if requested
  if (options.http2Report) {
    try {
      const auditor = new Http2SecurityAuditor();
      auditor.exportHttp2Report(
        finalFindings.filter(f => f.ruleId?.startsWith('H2-')),
        options.http2Report,
        options.http2Report.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[HTTP/2 Report Notice] Error exporting HTTP/2 report: ${err.message}`);
    }
  }

  // Export JSON Parser Audit Report if requested
  if (options.jsonReport) {
    try {
      const auditor = new JsonParserAuditor();
      auditor.exportJsonReport(
        finalFindings.filter(f => f.ruleId?.startsWith('JSON-')),
        options.jsonReport,
        options.jsonReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[JSON Report Notice] Error exporting JSON report: ${err.message}`);
    }
  }

  // Export Cloud Credential Audit Report if requested
  if (options.cloudReport) {
    try {
      const auditor = new CloudCredentialAuditor();
      auditor.exportCloudReport(
        finalFindings.filter(f => f.ruleId?.startsWith('CLOUD-')),
        options.cloudReport,
        options.cloudReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Cloud Report Notice] Error exporting Cloud report: ${err.message}`);
    }
  }

  // Export GraphQL Security Audit Report if requested
  if (options.graphqlReport) {
    try {
      const auditor = new GraphqlSecurityAuditor();
      auditor.exportGraphqlReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GRAPHQL-')),
        options.graphqlReport,
        options.graphqlReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[GraphQL Report Notice] Error exporting GraphQL report: ${err.message}`);
    }
  }

  // Export R2DBC Security Audit Report if requested
  if (options.r2dbcReport) {
    try {
      const verifier = new R2dbcSecurityVerifier();
      verifier.exportR2dbcReport(
        finalFindings.filter(f => f.ruleId?.startsWith('R2DBC-')),
        options.r2dbcReport,
        options.r2dbcReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[R2DBC Report Notice] Error exporting R2DBC report: ${err.message}`);
    }
  }

  // Export B3 Distributed Trace Security Audit Report if requested
  if (options.b3Report) {
    try {
      const verifier = new B3TraceVerifier();
      verifier.exportB3Report(
        finalFindings.filter(f => f.ruleId?.startsWith('B3-')),
        options.b3Report,
        options.b3Report.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[B3 Report Notice] Error exporting B3 report: ${err.message}`);
    }
  }

  // Export AMQP Security Audit Report if requested
  if (options.amqpReport) {
    try {
      const auditor = new AmqpSecurityAuditor();
      auditor.exportAmqpReport(
        finalFindings.filter(f => f.ruleId?.startsWith('AMQP-')),
        options.amqpReport,
        options.amqpReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[AMQP Report Notice] Error exporting AMQP report: ${err.message}`);
    }
  }

  // Export KeyStore Security Audit Report if requested
  if (options.keystoreReport) {
    try {
      const verifier = new KeystoreSecurityVerifier();
      verifier.exportKeystoreReport(
        finalFindings.filter(f => f.ruleId?.startsWith('KEYSTORE-')),
        options.keystoreReport,
        options.keystoreReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[KeyStore Report Notice] Error exporting KeyStore report: ${err.message}`);
    }
  }

  // Export gRPC Security Audit Report if requested
  if (options.grpcReport) {
    try {
      const verifier = new GrpcSecurityVerifier();
      verifier.exportGrpcReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GRPC-')),
        options.grpcReport,
        options.grpcReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[gRPC Report Notice] Error exporting gRPC report: ${err.message}`);
    }
  }

  // Export Actuator Security Audit Report if requested
  if (options.actuatorReport) {
    try {
      const auditor = new ActuatorSecurityAuditor();
      auditor.exportActuatorReport(
        finalFindings.filter(f => f.ruleId?.startsWith('ACTUATOR-')),
        options.actuatorReport,
        options.actuatorReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Actuator Report Notice] Error exporting Actuator report: ${err.message}`);
    }
  }

  // Export Redis Security Audit Report if requested
  if (options.redisReport) {
    try {
      const verifier = new RedisSecurityVerifier();
      verifier.exportRedisReport(
        finalFindings.filter(f => f.ruleId?.startsWith('REDIS-')),
        options.redisReport,
        options.redisReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Redis Report Notice] Error exporting Redis report: ${err.message}`);
    }
  }

  // Export Dubbo Security Audit Report if requested
  if (options.dubboReport) {
    try {
      const verifier = new DubboSecurityVerifier();
      verifier.exportDubboReport(
        finalFindings.filter(f => f.ruleId?.startsWith('DUBBO-')),
        options.dubboReport,
        options.dubboReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Dubbo Report Notice] Error exporting Dubbo report: ${err.message}`);
    }
  }

  // Export Vault Security Audit Report if requested
  if (options.vaultReport) {
    try {
      const verifier = new VaultSecurityVerifier();
      verifier.exportVaultReport(
        finalFindings.filter(f => f.ruleId?.startsWith('VAULT-')),
        options.vaultReport,
        options.vaultReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Vault Report Notice] Error exporting Vault report: ${err.message}`);
    }
  }

  // Export Cassandra Security Audit Report if requested
  if (options.cassandraReport) {
    try {
      const auditor = new CassandraSecurityAuditor();
      auditor.exportCassandraReport(
        finalFindings.filter(f => f.ruleId?.startsWith('CASS-')),
        options.cassandraReport,
        options.cassandraReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Cassandra Report Notice] Error exporting Cassandra report: ${err.message}`);
    }
  }

  // Export Shiro Security Audit Report if requested
  if (options.shiroReport) {
    try {
      const verifier = new ShiroSecurityVerifier();
      verifier.exportShiroReport(
        finalFindings.filter(f => f.ruleId?.startsWith('SHIRO-')),
        options.shiroReport,
        options.shiroReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Shiro Report Notice] Error exporting Shiro report: ${err.message}`);
    }
  }

  // Export Eureka Security Audit Report if requested
  if (options.eurekaReport) {
    try {
      const verifier = new EurekaSecurityVerifier();
      verifier.exportEurekaReport(
        finalFindings.filter(f => f.ruleId?.startsWith('EUREKA-')),
        options.eurekaReport,
        options.eurekaReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Eureka Report Notice] Error exporting Eureka report: ${err.message}`);
    }
  }

  // Export Resilience Security Audit Report if requested
  if (options.resilienceReport) {
    try {
      const auditor = new ResilienceSecurityAuditor();
      auditor.exportResilienceReport(
        finalFindings.filter(f => f.ruleId?.startsWith('RESIL-')),
        options.resilienceReport,
        options.resilienceReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Resilience Report Notice] Error exporting Resilience report: ${err.message}`);
    }
  }

  // Export Template Security Audit Report if requested
  if (options.templateReport) {
    try {
      const verifier = new TemplateSecurityVerifier();
      verifier.exportTemplateReport(
        finalFindings.filter(f => f.ruleId?.startsWith('TEMPLATE-')),
        options.templateReport,
        options.templateReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Template Report Notice] Error exporting Template report: ${err.message}`);
    }
  }

  // Export Camel Security Audit Report if requested
  if (options.camelReport) {
    try {
      const auditor = new CamelSecurityAuditor();
      auditor.exportCamelReport(
        finalFindings.filter(f => f.ruleId?.startsWith('CAMEL-')),
        options.camelReport,
        options.camelReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Camel Report Notice] Error exporting Camel report: ${err.message}`);
    }
  }

  // Export OIDC Security Audit Report if requested
  if (options.oidcReport) {
    try {
      const verifier = new OidcSecurityVerifier();
      verifier.exportOidcReport(
        finalFindings.filter(f => f.ruleId?.startsWith('OIDC-')),
        options.oidcReport,
        options.oidcReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[OIDC Report Notice] Error exporting OIDC report: ${err.message}`);
    }
  }

  // Export Search Security Audit Report if requested
  if (options.searchReport) {
    try {
      const verifier = new SearchSecurityVerifier();
      verifier.exportSearchReport(
        finalFindings.filter(f => f.ruleId?.startsWith('SOLR-')),
        options.searchReport,
        options.searchReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Search Report Notice] Error exporting Search report: ${err.message}`);
    }
  }

  // Export Workflow Security Audit Report if requested
  if (options.workflowReport) {
    try {
      const auditor = new WorkflowSecurityAuditor();
      auditor.exportWorkflowReport(
        finalFindings.filter(f => f.ruleId?.startsWith('WORKFLOW-')),
        options.workflowReport,
        options.workflowReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Workflow Report Notice] Error exporting Workflow report: ${err.message}`);
    }
  }

  // Export IMDG Security Audit Report if requested
  if (options.imdgReport) {
    try {
      const verifier = new ImdgSecurityVerifier();
      verifier.exportImdgReport(
        finalFindings.filter(f => f.ruleId?.startsWith('IMDG-')),
        options.imdgReport,
        options.imdgReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[IMDG Report Notice] Error exporting IMDG report: ${err.message}`);
    }
  }

  // Export Graph Security Audit Report if requested
  if (options.graphReport) {
    try {
      const auditor = new GraphSecurityAuditor();
      auditor.exportGraphReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GRAPH-')),
        options.graphReport,
        options.graphReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Graph Report Notice] Error exporting Graph report: ${err.message}`);
    }
  }

  // Export Stream Security Audit Report if requested
  if (options.streamReport) {
    try {
      const auditor = new StreamSecurityAuditor();
      auditor.exportStreamReport(
        finalFindings.filter(f => f.ruleId?.startsWith('STREAM-')),
        options.streamReport,
        options.streamReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Stream Report Notice] Error exporting Stream report: ${err.message}`);
    }
  }

  // Export S3 Security Audit Report if requested
  if (options.s3Report) {
    try {
      const auditor = new S3SecurityAuditor();
      auditor.exportS3Report(
        finalFindings.filter(f => f.ruleId?.startsWith('S3-')),
        options.s3Report,
        options.s3Report.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[S3 Report Notice] Error exporting S3 report: ${err.message}`);
    }
  }

  // Export Queue Security Audit Report if requested
  if (options.queueReport) {
    try {
      const verifier = new QueueSecurityVerifier();
      verifier.exportQueueReport(
        finalFindings.filter(f => f.ruleId?.startsWith('QUEUE-')),
        options.queueReport,
        options.queueReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Queue Report Notice] Error exporting Queue report: ${err.message}`);
    }
  }

  // Export Gateway Security Audit Report if requested
  if (options.gatewayReport) {
    try {
      const auditor = new GatewaySecurityAuditor();
      auditor.exportGatewayReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GATEWAY-')),
        options.gatewayReport,
        options.gatewayReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Gateway Report Notice] Error exporting Gateway report: ${err.message}`);
    }
  }

  // Export Fault Tolerance Security Audit Report if requested
  if (options.faultReport) {
    try {
      const verifier = new FaultToleranceVerifier();
      verifier.exportFaultReport(
        finalFindings.filter(f => f.ruleId?.startsWith('FAULT-')),
        options.faultReport,
        options.faultReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Fault Report Notice] Error exporting Fault Tolerance report: ${err.message}`);
    }
  }

  // Export Geode Security Audit Report if requested
  if (options.geodeReport) {
    try {
      const auditor = new GeodeSecurityAuditor();
      auditor.exportGeodeReport(
        finalFindings.filter(f => f.ruleId?.startsWith('GEODE-')),
        options.geodeReport,
        options.geodeReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Geode Report Notice] Error exporting Geode report: ${err.message}`);
    }
  }

  // Export Kafka Streams Security Audit Report if requested
  if (options.kafkaReport) {
    try {
      const auditor = new KafkaStreamAuditor();
      auditor.exportKafkaReport(
        finalFindings.filter(f => f.ruleId?.startsWith('KAFKA-')),
        options.kafkaReport,
        options.kafkaReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Kafka Report Notice] Error exporting Kafka report: ${err.message}`);
    }
  }

  // Export Batch Security Audit Report if requested
  if (options.batchReport) {
    try {
      const auditor = new BatchSecurityAuditor();
      auditor.exportBatchReport(
        finalFindings.filter(f => f.ruleId?.startsWith('BATCH-')),
        options.batchReport,
        options.batchReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Batch Report Notice] Error exporting Batch report: ${err.message}`);
    }
  }

  // Export Lakehouse Security Audit Report if requested
  if (options.lakeReport) {
    try {
      const auditor = new LakeTableAuditor();
      auditor.exportLakeReport(
        finalFindings.filter(f => f.ruleId?.startsWith('LAKE-')),
        options.lakeReport,
        options.lakeReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Lake Report Notice] Error exporting Lake report: ${err.message}`);
    }
  }

  // Export Apache Airflow & Dagster Trigger Security Audit Report if requested
  if (options.dagReport) {
    try {
      const auditor = new DagSecurityAuditor();
      auditor.exportDagReport(
        finalFindings.filter(f => f.ruleId?.startsWith('DAG-')),
        options.dagReport,
        options.dagReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[DAG Report Notice] Error exporting DAG report: ${err.message}`);
    }
  }

  // Export Apache Druid & ClickHouse OLAP Security Audit Report if requested
  if (options.olapReport) {
    try {
      const auditor = new OlapSecurityAuditor();
      auditor.exportOlapReport(
        finalFindings.filter(f => f.ruleId?.startsWith('OLAP-')),
        options.olapReport,
        options.olapReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[OLAP Report Notice] Error exporting OLAP report: ${err.message}`);
    }
  }

  // Export OpenSearch & Lucene Tokenizer Security Audit Report if requested
  if (options.tokenizerReport) {
    try {
      const auditor = new TokenizerSecurityAuditor();
      auditor.exportTokenizerReport(
        finalFindings.filter(f => f.ruleId?.startsWith('SEARCH-SEC-005') || f.ruleId?.startsWith('SEARCH-SEC-006') || f.ruleId?.startsWith('SEARCH-SEC-007') || f.ruleId?.startsWith('SEARCH-SEC-008')),
        options.tokenizerReport,
        options.tokenizerReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Tokenizer Report Notice] Error exporting Tokenizer report: ${err.message}`);
    }
  }

  // Export Apache Pinpoint & SkyWalking APM Security Audit Report if requested
  if (options.apmReport) {
    try {
      const auditor = new ApmSecurityAuditor();
      auditor.exportApmReport(
        finalFindings.filter(f => f.ruleId?.startsWith('APM-')),
        options.apmReport,
        options.apmReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[APM Report Notice] Error exporting APM report: ${err.message}`);
    }
  }

  // Export Presto & Trino Security Audit Report if requested
  if (options.trinoReport) {
    try {
      const verifier = new TrinoSecurityVerifier();
      verifier.exportTrinoReport(
        finalFindings.filter(f => f.ruleId?.startsWith('TRINO-')),
        options.trinoReport,
        options.trinoReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[Trino Report Notice] Error exporting Trino report: ${err.message}`);
    }
  }

  // Export Eclipse Mosquitto & HiveMQ MQTT Security Audit Report if requested
  if (options.mqttReport) {
    try {
      const verifier = new MqttSecurityVerifier();
      verifier.exportMqttReport(
        finalFindings.filter(f => f.ruleId?.startsWith('MQTT-')),
        options.mqttReport,
        options.mqttReport.endsWith('.md') ? 'markdown' : 'json'
      );
    } catch (err) {
      console.warn(`[MQTT Report Notice] Error exporting MQTT report: ${err.message}`);
    }
  }

  const scanTimeMs = Date.now() - startTime;
  return {
    engine: 'java-vulncore',
    version: '3.13.0',
    target: projectDir,
    scanTimeMs,
    cacheStats: cache ? cache.getStats() : null,
    rewriteOutcome,
    firewallOutcome,
    smMigrationRecipe,
    findings: finalFindings
  };
}
