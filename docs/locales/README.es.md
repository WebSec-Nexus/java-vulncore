# java-vulncore (Documentación en Español)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore** es un motor de auditoría de Pruebas Estáticas de Seguridad de Aplicaciones (SAST) y Análisis de Composición de Software (SCA) de nivel empresarial, con cero dependencias externas y arquitectura ESM pura, diseñado para bases de código Java 8 a 21+ y Kotlin 1.9/2.0+. Diseñado desde primeros principios con analizadores sintácticos de precedencia Pratt para Java y Kotlin, auditoría de instrumentación dinámica de bytecode en agentes Java APM de Apache Pinpoint y SkyWalking, verificación de firmas JAR, enmascaramiento de secretos en spans y transporte hacia colectores (`APM-SEC-001` a `APM-SEC-004`), verificación de inyección de propiedades de sesión, interpolación SQL de catálogos, autenticación de coordinadores y agotamiento de memoria OOM en consultas distribuidas de Presto y Trino (`TRINO-SEC-001` a `TRINO-SEC-004`), verificación de inyección dinámica de filtros de tópicos MQTT, agotamiento de colas persistentes offline, conexiones en texto claro y autenticación de cargas útiles en Eclipse Mosquitto y HiveMQ (`MQTT-SEC-001` a `MQTT-SEC-004`), auditoría de inyección dinámica de DAG y ejecución remota en Apache Airflow y Dagster (`DAG-SEC-001` a `DAG-SEC-004`), auditoría de concatenación SQL dinámica y DoS de memoria por escaneo vectorial en Apache Druid y ClickHouse JDBC (`OLAP-SEC-001` a `OLAP-SEC-004`), auditoría de sandboxing de tokenizadores personalizados y ReDoS regex en OpenSearch y Apache Lucene (`SEARCH-SEC-005` a `SEARCH-SEC-008`), auditoría de envenenamiento de Schema Registry y deserialización Avro por reflexión en Apache Kafka Streams y Debezium CDC (`KAFKA-SEC-001` a `KAFKA-SEC-004`), auditoría de inyección SQL en parámetros de trabajo, límites de omitidos/reintentos y persistencia de credenciales en Spring Batch y Jakarta Batch (JSR 352) (`BATCH-SEC-001` a `BATCH-SEC-004`), auditoría de emisión de credenciales en la nube y recorrido de rutas de particiones en formatos de tabla JVM Apache Iceberg y Delta Lake (`LAKE-SEC-001` a `LAKE-SEC-004`), auditoría de inyección de filtros de rutas y contrabando de cabeceras en Envoy y Spring Cloud Gateway (`GATEWAY-SEC-001` a `GATEWAY-SEC-004`), verificación de tiempos de espera, fugas en fallbacks y mamparos (bulkheads) en Quarkus y Helidon MicroProfile Fault Tolerance (`FAULT-SEC-001` a `FAULT-SEC-004`), auditoría de desalojo de bloqueos distribuidos e inyección en caché OQL de Apache Geode y GemFire (`GEODE-SEC-001` a `GEODE-SEC-004`), auditoría de deserialización de almacenes de estado y manipulación de puntos de control en Apache Flink y Spark Streaming (`STREAM-SEC-001` a `STREAM-SEC-004`), exfiltración de URLs prefirmadas y ACLs inseguras en MinIO y AWS S3 Java SDK (`S3-SEC-001` a `S3-SEC-004`), verificación de píldoras venenosas y tormentas de reproducción en colas de mensajes no entregados (DLQ) de Apache Pulsar y RabbitMQ (`QUEUE-SEC-001` a `QUEUE-SEC-004`), auditoría de manipulación de estado e inyección de señales en flujos de trabajo Temporal y Camunda BPMN (`WORKFLOW-SEC-001` a `WORKFLOW-SEC-004`), verificación de ejecución remota de código y caché en texto claro en redes de datos en memoria (IMDG) Apache Ignite y Hazelcast (`IMDG-SEC-001` a `IMDG-SEC-004`), auditoría de inyección de consultas de grafos y bombas de recorrido en Neo4j y Apache TinkerPop Gremlin (`GRAPH-SEC-001` a `GRAPH-SEC-004`), auditoría de inyección dinámica de rutas y manipulación de cabeceras en Apache Camel y Spring Integration (`CAMEL-SEC-001` a `CAMEL-SEC-004`), verificación de exfiltración de tokens y ataques de reproducción OIDC en Micronaut Security y Keycloak (`OIDC-SEC-001` a `OIDC-SEC-004`), verificación de inyección de consultas Lucene y RCE por script score en Apache Solr y Elasticsearch (`SOLR-SEC-001` a `SOLR-SEC-004`), verificación de manipulación del registro de descubrimiento de servicios y MitM en Netflix Eureka y Spring Cloud Consul (`EUREKA-SEC-001` a `EUREKA-SEC-004`), auditoría de inyección en fallbacks de disyuntores y saturación de pools de hilos en Resilience4j y Hystrix (`RESIL-SEC-001` a `RESIL-SEC-004`), verificación de sandboxing e inyección de expresiones en motores de plantillas Apache Velocity y FreeMarker (`TEMPLATE-SEC-001` a `TEMPLATE-SEC-004`), verificación de revocación de tokens y fugas en texto claro en el controlador Java de HashiCorp Vault y el motor Transit (`VAULT-SEC-001` a `VAULT-SEC-004`), auditoría de inyección CQL y escaneos de rango sin límites en Apache Cassandra y ScyllaDB (`CASS-SEC-001` a `CASS-SEC-004`), verificación de secuestro de sesiones y deserialización RememberMe en Apache Shiro y Spring Security (`SHIRO-SEC-001` a `SHIRO-SEC-004`), auditor de enrutamiento de mensajes Apache Pulsar y RabbitMQ AMQP y bucles de inyección en colas de mensajes no entregados (DLQ) (`AMQP-SEC-001` a `AMQP-SEC-004`), verificador de manipulación de claves privadas cifradas de Java Cryptography Extension (JCE) y almacenes KeyStore PKCS#12 (`KEYSTORE-SEC-001` a `KEYSTORE-SEC-004`), verificador de denegación de servicio (DoS) por recursión infinita y reflexión en gRPC Java y Protobuf (`GRPC-SEC-001` a `GRPC-SEC-004`), auditoría de exposición de métricas Prometheus y exfiltración de volcados de heap en Spring Boot Actuator y Micrometer (`ACTUATOR-SEC-001` a `ACTUATOR-SEC-004`), verificación de condiciones de carrera en bloqueos distribuidos reactivos e inyección de comandos en Redis / Lettuce y Redisson (`REDIS-SEC-001` a `REDIS-SEC-004`), verificación de ejecución remota de código y filtros de serialización en Apache Dubbo y Hessian2 RPC (`DUBBO-SEC-001` a `DUBBO-SEC-004`), auditor de profundidad de consultas GraphQL Java y Netflix DGS e inyección de directivas de introspección (`GRAPHQL-SEC-001` a `GRAPHQL-SEC-004`), verificador de inyección SQL reactiva y agotamiento del pool de conexiones R2DBC (`R2DBC-SEC-001` a `R2DBC-SEC-004`), verificador de inyección de contexto de trazas OpenZipkin Brave y Jaeger B3 y contrabando de logs distribuidos (`B3-SEC-001` a `B3-SEC-004`), auditoría de DoS por Rapid Reset (CVE-2023-44487) y multiplexación de flujos en Java HTTP/2 y HTTP/3 (`H2-SEC-001` a `H2-SEC-004`), verificación de recursión infinita y bombas de parser en Jakarta JSON Processing (JSON-P) y JSON-B (`JSON-SEC-001` a `JSON-SEC-004`), auditoría de SSRF a IMDSv1 y secuestro de sesiones STS para credenciales en la nube en AWS SDK v2 y Azure Identity (`CLOUD-SEC-001` a `CLOUD-SEC-004`), verificación criptográfica de firmas ASCII armored separadas en Bouncy Castle OpenPGP (`PGP-SEC-001` a `PGP-SEC-004`), auditoría de saneamiento de fronteras y seguridad de punteros en Java Native Interface (JNI) (`JNI-SEC-001` a `JNI-SEC-004`), verificación de obsolescencia de Java Security Manager y arquitectura moderna libre de SM (`SM-MIG-001` a `SM-SEC-004`), verificación de eventos personalizados y fugas de telemetría sensible en Java Flight Recorder (JFR) (`JFR-SEC-001` a `JFR-SEC-004`), auditoría de vinculación de tokens DPoP y prueba de posesión Mutual-TLS (MTLS PoP) en OIDC / OAuth 2.1 empresarial (`OAUTH-SEC-001` a `OAUTH-SEC-004`), verificación de puesta a cero de secretos estáticos y limpieza del heap nativo de la JVM (`ZERO-SEC-001` a `ZERO-SEC-004`), correlador de contaminación OpenTelemetry y W3C TraceContext y Baggage en trazabilidad distribuida (`TRACE-SEC-001` a `TRACE-SEC-004`), auditor de seguridad Enterprise Kerberos / SPNEGO y reproducción de tickets con GSS-API (`KERB-SEC-001` a `KERB-SEC-004`), verificador de integridad de proveedores personalizados y SPI de Java Cryptography Architecture (JCA) (`JCA-SEC-001` a `JCA-SEC-004`), verificación de identidad de cargas Zero-Trust SPIFFE/SPIRE y mTLS SAN (`SPIFFE-SEC-001` a `SPIFFE-SEC-004`), detector de fugas off-heap Netty ByteBuf y perfilador de memoria (`NETTY-SEC-001` a `NETTY-SEC-004`), auditor de aislamiento de contexto Polyglot en GraalVM Substrate VM (`POLY-SEC-001` a `POLY-SEC-004`), auditoría de preinicialización y caché Ahead-of-Time (AOT) de Java 25 Project Leyden (`AOT-SEC-001` a `AOT-SEC-004`), verificación de flujos reactivos de seguridad Jakarta REST & MicroProfile (`REAC-SEC-001` a `REAC-SEC-004`), auditoría de ciclo de vida de claves nativas en módulos de seguridad de hardware (HSM) y SunPKCS11 (`HSM-SEC-001` a `HSM-SEC-004`), auditoría de deserialización de modelos de deep learning AI/ML y memoria de tensores (`AIML-SEC-001` a `AIML-SEC-004`), validación de migración a criptografía post-cuántica (PQC) NIST FIPS 203/204/205 (`PQC-SEC-001` a `PQC-SEC-004`), análisis de alcanzabilidad SBOM y firewall continuo de dependencias (`FW-SEC-001` a `FW-SEC-004`), análisis de riesgos de concurrencia y carreras en hilos virtuales de Java 21 Project Loom y Structured Concurrency (`LOOM-SEC-001` a `LOOM-SEC-004`), migraciones declarativas autónomas con recetas de seguridad OpenRewrite (espacios de nombres Jakarta EE, Spring Security 6, modernización criptográfica, registro parametrizado, OWASP XXE), inspección de descriptores de imagen nativa GraalVM multiarquitectura y verificación de seguridad de memoria en Java 22+ Panama Foreign Function & Memory (FFM) / JNI, atestación legible por máquina para intercambio de explotabilidad de vulnerabilidades (VEX) en formatos CycloneDX v1.5 y SPDX v3.0 con firma criptográfica Ed25519 y ECDSA P-256 en sobres in-toto DSSE, verificación de políticas de runtime en sandbox WebAssembly (.wasm) y aislamiento de capacidades WASI con mínimo privilegio, bot autónomo de revisión de pull requests en CI/CD con diagnósticos AST en línea y sugerencias de remediación automáticas, grupo de subprocesos (Worker Pool) multihilo de alto rendimiento, grafo de contaminación entre módulos para monorepositorios empresariales, trazado de flujo de contaminación (taint) distribuido para microservicios nativos de la nube (OpenFeign, gRPC, Kafka, RabbitMQ), auditor de seguridad de AndroidManifest y componentes móviles, generador de semillas y harnesses de fuzzing dinámico DAST para Jazzer y AFL++, caché en la nube distribuida para CI con sincronización AWS S3 / GCS SigV4, verificación de exploits SAST y sintetizador automatizado de PoCs (curl, Python, JUnit 5), observabilidad del kernel Linux mediante eBPF y generador de políticas dinámicas Cilium Tetragon, flujo de avisos de seguridad OSV en tiempo real con instantáneas criptográficas SHA-256 fuera de línea, almacén de supresión de línea base SARIF resistente al desplazamiento de líneas, propagación de contaminación interprocedimental para Spring MVC, Jakarta EE, Quarkus y Micronaut, demonio nativo de Language Server Protocol (LSP v3.17) y generador automático de parches de remediación.

```
[Node.js >= 18.0.0]  [Cero Dependencias Externas]  [OWASP Top 10 (2026 Compliant)]
[Airflow y Dagster DAGs]  [Druid y ClickHouse OLAP]  [OpenSearch y Lucene Tokenizer]
[Pinpoint y SkyWalking APM]  [Presto y Trino SQL]  [Mosquitto y HiveMQ MQTT]
[Kafka Streams y CDC]  [Spring y Jakarta Batch]  [Iceberg y Delta Lake]
[Envoy y Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode y GemFire]
[Flink y Spark Streaming]  [Almacenamiento MinIO y AWS S3]  [DLQ Pulsar y RabbitMQ]
[Flujos Temporal y Camunda]  [Ignite y Hazelcast IMDG]  [Grafos Neo4j y Gremlin]
[Auditor Rutas y Cabeceras Camel]  [Micronaut y Keycloak OIDC]  [Inyección Solr y ES]
[Verificador Eureka y Consul]  [Disyuntores Resilience4j]  [SSTI Velocity y FreeMarker]
[Verificador HashiCorp Vault]  [Auditor CQL Cassandra]  [Auditor Sesión Apache Shiro]
[Enrutamiento de Mensajes AMQP y Pulsar]  [Verificador KeyStore PKCS#12]  [Auditor DoS gRPC]
[Spring Actuator y Micrometer]  [Carrera Bloqueos e Inyección Redis]  [Deserialización RPC Dubbo]
[Auditor Profundidad GraphQL]  [Verificador SQLi Reactivo R2DBC]  [Rastreo Zipkin y Jaeger B3]
[Auditor HTTP/2 Rapid Reset]  [Bomba de Parser Jakarta JSON]  [SSRF Cloud SDK IMDSv1]
[Verificador Criptográfico OpenPGP]  [Seguridad Límites JNI]  [Migración SecurityManager]
[Verificador de Fugas JFR]  [OAuth 2.1 DPoP y MTLS]  [Puesta a Cero de Secretos]
[Trazabilidad Distribuida W3C]  [Anti-Replay Kerberos SPNEGO]  [Integridad Proveedores JCA]
[Zero-Trust SPIFFE/SPIRE]  [Detector Fugas Netty ByteBuf]  [Aislamiento Polyglot GraalVM]
[Seguridad Caché AOT Project Leyden]  [Verificador Streams Reactivos]  [Ciclo de Vida Claves HSM PKCS#11]
[Deserialización Modelos AI/ML]  [NIST FIPS 203/204 PQC]  [Firewall de Dependencias y VEX]
[Hilos Virtuales Project Loom]  [Recetas de Seguridad OpenRewrite]  [Seguridad de Memoria Panama FFM y GraalVM]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [WebAssembly Sandbox Policy]  [Bot Autónomo de Revisión PR]
[Kotlin 1.9/2.0+ AST]  [Auditor de Android Manifest]  [Taint en Microservicios Cloud]
[Generador de Semillas DAST]  [Caché CI Distribuida S3/GCS]  [PoCs de Verificación de Exploits]
[Observabilidad eBPF & Tetragon]  [Multi-Threaded Worker Pool]  [Cross-Module Taint Graph]
[OSV Advisory Stream]  [SARIF Baseline & Triage Store]  [LSP v3.17 Daemon]  [Licencia: MIT]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 Math Engine]  [Caché Incremental SHA-256 AST]
```

---

<details>
<summary><b>Topología de Arquitectura y Motor de Análisis</b></summary>

```
Código Fuente Java y Kotlin / Android Manifest / Manifiestos de Compilación
        │
        ├── [1] Análisis de Flujo Léxico (JavaLexer & KotlinLexer)
        │       ├─ Tokenización (Escapes Unicode, Anotaciones, Text Blocks """...""", Plantillas de String)
        │       └─ Gramática Kotlin Moderna (clases, interfaces, funciones de extensión, lambdas)
        │
        ├── [2] Reconstrucción Sintáctica AST (JavaAstParser & KotlinParser)
        │       ├─ Precedencia Pratt para Java 8-21+ (Records, Clases Selladas, Pattern Matching instanceof)
        │       └─ Nodos AST para Kotlin 1.9/2.0+ (Funciones de Extensión, Data Classes, Expresiones When)
        │
        ├── [3] Motor de Escaneo Concurrente Distribuido (WorkerPool & scan_worker.mjs)
        │       ├─ Grupo de subprocesos multihilo mediante node:worker_threads (--threads <N>)
        │       ├─ Control de contrapresión de cola, garantía Zero-Zombie y retorno seguro a un solo hilo
        │       └─ Caché incremental persistente SHA-256 (AstCache)
        │
        ├── [4] Subsistema de Seguridad Android y Manifiesto (ManifestAuditor & AndroidSecurityRules)
        │       ├─ Auditoría estática de AndroidManifest.xml (Componentes exportados, Deeplink autoVerify)
        │       ├─ Auditoría de WebView (addJavascriptInterface, acceso universal a archivos, bypass SSL)
        │       └─ Almacenamiento local e IPC (MODE_WORLD_READABLE, PendingIntent mutable)
        │
        ├── [5] Subsistema de Microservicios Cloud-Native (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Mapeo de interfaces Spring Cloud OpenFeign (@FeignClient -> @RestController)
        │       ├─ Stubs y manejadores de servicios gRPC Protobuf (extends ...ImplBase)
        │       ├─ Trazado de bus de mensajes (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ Propagación de contaminación distribuida a través de límites de red (--microservices)
        │
        ├── [6] Monorepositorio Empresarial y Análisis de Frameworks (MonorepoGraph & CallGraph)
        │       ├─ Descubrimiento automático de Maven <modules> y Gradle include (Topología Multi-Módulo)
        │       ├─ Enlace de grafo de llamadas intermodular y trazado de contaminación entre módulos
        │       ├─ Grafo de inyección de beans CDI (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Soporte para Quarkus RESTEasy Reactive y controladores HTTP de Micronaut
        │       └─ Auditoría de configuración de reflexión en GraalVM Native-Image (reflect-config.json)
        │
        ├── [7] Motor de Contaminación Interprocedimental y Cadenas de Gadgets (TaintEngine & GadgetChainAnalyzer)
        │       ├─ Fuentes (@RequestParam, @PathVariable, @RequestBody, @RestQuery)
        │       ├─ Sumideros peligrosos (InitialContext, Runtime.exec, Statement.executeQuery, SpEL)
        │       ├─ Detección de cadenas de gadgets de deserialización (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ Cadenas de StringBuilder y propagación de variables de flujo de datos
        │       └─ Neutralización verificada por sanitizadores (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12 Reglas Principales de Seguridad y Reglas de Android (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, Deserialización, Inyección de Comandos, SQLi, SpEL, SSRF, XXE, WebView...
        │
        ├── [9] Generador Dinámico de Semillas DAST y Harnesses Jazzer (FuzzSeedGenerator)
        │       ├─ Síntesis automatizada de test harnesses Java para Jazzer (fuzzerTestOneInput)
        │       ├─ Diccionarios de mutación de tokens para AFL++ y LibFuzzer (.dict)
        │       └─ Corpus de semillas de bytes de inyección adaptadas a cada sumidero (--generate-seeds)
        │
        ├── [10] Auditor de Seguridad de la Cadena de Suministro y Avisos en Vivo (ScaEngine & AdvisoryStream)
        │       ├─ Interpolación recursiva de propiedades en Maven pom.xml y resolución de dependencias
        │       ├─ Analizadores de Gradle Groovy / Kotlin DSL y gradle.lockfile
        │       ├─ Flujo de avisos en tiempo real OSV v1 / GHSA con instantáneas fuera de línea SHA-256
        │       └─ Enriquecimiento dinámico de hallazgos y comparador de intervalos de versión Maven
        │
        ├── [11] Almacén de Supresión de Línea Base SARIF y Clasificación (SuppressionStore)
        │       ├─ Almacenamiento persistente (.sarif-suppressions.json)
        │       ├─ Resistencia al desplazamiento de código mediante hash SHA-256 de línea (lineHash)
        │       └─ Estados de clasificación (accepted, false_positive, mitigated) y seguimiento de caducidad
        │
        ├── [12] Caché Distribuida CI en la Nube (DistributedCache)
        │       ├─ Almacenamiento atómico local con TTL y política de desalojo LRU (LocalCacheAdapter)
        │       ├─ Cliente HTTP REST con soporte para autorización Bearer (HttpCacheAdapter)
        │       └─ Adaptador AWS S3 y Google Cloud Storage con firma nativa SigV4 HMAC-SHA256 (S3CacheAdapter)
        │
        ├── [13] Verificación de Exploits SAST y Sintetizador de PoCs (PoCSynthesizer & ConstraintSolver)
        │       ├─ Solucionador formal de restricciones de flujo de control AST
        │       ├─ Comandos curl ejecutables y solicitudes HTTP RFC 7230 en formato raw
        │       ├─ Scripts de prueba independientes en Python requests (*_verify.py)
        │       └─ Harnesses de prueba unitaria en Java JUnit 5 / SpringBootTest
        │
        ├── [14] Observabilidad de Kernel en Tiempo de Ejecución con eBPF (EbpfPolicyGenerator)
        │       ├─ Mapeo de syscalls: execve (Inyección de Comandos), openat (Path Traversal), connect (SSRF/JNDI)
        │       ├─ Sondas bpftrace autónomas (.bt) con filtrado de proceso JVM
        │       ├─ Manifiestos YAML de Cilium Tetragon Kubernetes TracingPolicy
        │       └─ Sondas en lenguaje C para libbpf / BCC (.bpf.c) con ring buffer
        │
        ├── [15] Atestación Criptográfica VEX (VexAttestation & in-toto DSSE)
        │       ├─ Generación de VEX en CycloneDX v1.5 y SPDX v3.0 JSON-LD
        │       ├─ Encapsulación en Declaración in-toto Attestation Specification v1.0
        │       └─ Pre-Authentication Encoding (PAE) DSSE con firmas nativas Ed25519 y ECDSA P-256
        │
        ├── [16] Políticas de Sandbox y Auditoría Binaria WebAssembly (WasmPolicyAuditor)
        │       ├─ Inspección de secciones de bytecode WASM (varuints LEB128, memoria lineal, imports WASI)
        │       ├─ Reglas AST anfitrión Java/Kotlin (memoria ilimitada, escapes WASI, fugas JNI, SHA-256)
        │       └─ Síntesis de políticas de aislamiento de capacidades WASI de mínimo privilegio (JSON/YAML)
        │
        ├── [17] Bot Autónomo de Revisión de Pull Requests en CI/CD (PrReviewer & PrDiffParser)
        │       ├─ Analizador de diffs unificados de Git (líneas añadidas, offsets de hunks, posiciones de diff)
        │       ├─ Emparejamiento de hallazgos con diffs (particionamiento entre introducidas y preexistentes)
        │       └─ Síntesis de payload para GitHub PR Review API con diagnósticos en línea y sugerencias
        │
        ├── [18] Subsistema de Hilos Virtuales y Concurrencia Estructurada Project Loom (VirtualThreadAnalyzer)
        │       ├─ Bloqueo por fijación de hilo portador (carrier) en ámbitos synchronized (LOOM-SEC-001 / CWE-400)
        │       ├─ Estado ThreadLocal no confinado y fuga de contexto en alta concurrencia (LOOM-SEC-002 / CWE-488)
        │       ├─ Cancelación cooperativa y riesgos de tiempo de espera en StructuredTaskScope (LOOM-SEC-003 / CWE-653)
        │       └─ Estado mutable compartido y riesgos de carreras en tareas de hilos virtuales (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] Subsistema de Refactorización Semántica OpenRewrite (RecipeRunner & security_recipes.mjs)
        │       ├─ Migración de espacio de nombres Jakarta EE (javax.* -> jakarta.*)
        │       ├─ Modernización de Spring Security 6 (requestMatchers, lambda DSL)
        │       ├─ Modernización criptográfica (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Modernización de registros parametrizados Log4j y fábricas seguras OWASP XXE
        │       └─ Síntesis de parches Unified Diff (.patch), simulación Dry-Run y refactorización in situ segura
        │
        ├── [20] Subsistema de Memoria Nativa y Seguridad GraalVM (NativeMemoryAuditor)
        │       ├─ Auditoría de descriptores de reflexión de imagen nativa GraalVM (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Reinterpretación no acotada de segmentos de memoria en Panama FFM (FFM-SEC-001 / CWE-119)
        │       ├─ Uso tras liberación (UAF) y aritmética de punteros en Arena confinada Panama FFM (FFM-SEC-002 / CWE-416)
        │       └─ Límites de búfer no comprobados y desbordamientos en puentes JNI heredados (JNI-SEC-001 / CWE-120)
        │
        ├── [21] Subsistema de Seguridad de Modelos Deep Learning AI/ML (AimlModelAuditor)
        │       ├─ Verificación de deserialización y pesos de modelos (AIML-SEC-001 / CWE-502)
        │       ├─ Ejecución de librerías dinámicas de operadores personalizados (AIML-SEC-002 / CWE-829)
        │       ├─ Ingesta de repositorios remotos y SSRF (AIML-SEC-003 / CWE-918)
        │       └─ Dimensiones de tensores no acotadas y agotamiento de memoria (AIML-SEC-004 / CWE-400)
        │
        ├── [22] Criptografía Post-Cuántica y Migración NIST FIPS (PqcValidator)
        │       ├─ Criptografía asimétrica clásica frente al algoritmo de Shor (PQC-SEC-001 / CWE-326)
        │       ├─ Uso de conjuntos de parámetros de borradores preliminares (PQC-SEC-002 / CWE-327)
        │       ├─ Ausencia de Dual-KEM híbrido en handshakes TLS (PQC-SEC-003 / CWE-310)
        │       └─ Riesgo de negociación de degradación cuántica (PQC-SEC-004 / CWE-757)
        │
        ├── [23] Firewall Continuo de Dependencias y Grafo VEX de Cadena de Suministro (DependencyFirewall)
        │       ├─ Vulnerabilidades CVE críticas alcanzables en ruta de llamadas estáticas (FW-SEC-001 / CWE-1395)
        │       ├─ Typosquatting y namespaces sospechosos de terceros (FW-SEC-002 / CWE-1104)
        │       ├─ Dependencias dinámicas y SNAPSHOT mutables no fijadas (FW-SEC-003 / CWE-829)
        │       ├─ Espejos de repositorios HTTP en texto plano (FW-SEC-004 / CWE-494)
        │       └─ Enriquecimiento automático de justificaciones VEX (code_not_reachable)
        │
        ├── [24] Verificador de Caché AOT y Preinicialización Project Leyden (AotCacheVerifier)
        │       ├─ Credenciales mutables y secretos serializados en archivo nativo (AOT-SEC-001 / CWE-312)
        │       ├─ Semillas no deterministas y PRNG preinicializados en caché AOT (AOT-SEC-002 / CWE-330)
        │       ├─ Captura de variables de entorno y estado dinámico del host (AOT-SEC-003 / CWE-488)
        │       └─ Configuración AOT insegura y verificación de caché omitida (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Verificador de Flujos Reactivos de Seguridad Jakarta REST & MicroProfile (ReactiveStreamVerifier)
        │       ├─ DoS por flujos reactivos y eventos SSE sin contrapresión (REAC-SEC-001 / CWE-400)
        │       ├─ Fugas de contexto de seguridad y principal en cambios de hilos (REAC-SEC-002 / CWE-488)
        │       ├─ Supresión silenciosa de excepciones de seguridad en flujos (REAC-SEC-003 / CWE-391)
        │       └─ Ingesta de flujos de datos sin límites de recursos en vuelo (REAC-SEC-004 / CWE-20)
        │
        ├── [26] Auditor de Ciclo de Vida de Claves de Módulos HSM y SunPKCS11 (HsmKeyAuditor)
        │       ├─ Exposición de PIN y contraseñas de slot en texto plano (HSM-SEC-001 / CWE-798)
        │       ├─ Manejo inseguro de sesiones y reutilización concurrente de manejadores (HSM-SEC-002 / CWE-324)
        │       ├─ Desactivación de FIPS 140 y atributos de clave extractable CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ Degradación silenciosa a almacén de claves de software (HSM-SEC-004 / CWE-326)
        │
        ├── [27] Subsistema de Identidad de Cargas Zero-Trust SPIFFE/SPIRE y mTLS SAN (SpiffeWorkloadVerifier)
        │       ├─ Omisión de validación de SPIFFE ID y comodines SAN en TrustManagers (SPIFFE-SEC-001 / CWE-295)
        │       ├─ Caché estática de SVID sin rotación dinámica por socket Workload API (SPIFFE-SEC-002 / CWE-324)
        │       ├─ Evasión de validación de audiencia y firma en JWT-SVID (SPIFFE-SEC-003 / CWE-287)
        │       └─ Caída insegura a transporte en texto claro ante fallo de canal (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Detector de Fugas Off-Heap Netty ByteBuf y Perfilador de Memoria (NettyLeakDetector)
        │       ├─ Fugas de ByteBuf entrante no liberado en ChannelInboundHandler (NETTY-SEC-001 / CWE-401)
        │       ├─ Niveles inseguros de ResourceLeakDetector desactivados en producción (NETTY-SEC-002 / CWE-489)
        │       ├─ Asignación masiva sin límites de direct ByteBuf en bucles críticos (NETTY-SEC-003 / CWE-770)
        │       └─ Riesgos de Use-After-Free y doble liberación de conteo de referencias (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] Auditor de Aislamiento de Contexto Polyglot en GraalVM Substrate VM (PolyglotIsolationAuditor)
        │       ├─ Acceso reflexivo sin restricciones al host mediante HostAccess.ALL (POLY-SEC-001 / CWE-269)
        │       ├─ Privilegios excesivos al script allowAllAccess, allowNativeAccess, allowCreateProcess (POLY-SEC-002 / CWE-250)
        │       ├─ Falta de límites de ejecución, cuotas de sentencias y timeouts en scripts (POLY-SEC-003 / CWE-400)
        │       └─ Inyección de objetos Java de alto privilegio en enlaces de script (POLY-SEC-004 / CWE-732)
        │
        ├── [30] Subsistema de Trazabilidad Distribuida W3C TraceContext & Baggage (DistributedTraceAuditor)
        │       ├─ Inyección de Cabecera Baggage sin Escapar y División de Contexto (TRACE-SEC-001 / CWE-113)
        │       ├─ Memoria Desbordada en Atributos Span y DoS por Alta Cardinalidad (TRACE-SEC-002 / CWE-400)
        │       ├─ Fuga de Credenciales Sensibles y PII en Atributos de Trazas (TRACE-SEC-003 / CWE-532)
        │       └─ Falsificación y Spoofing de Traceparent Upstream no Validado (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] Subsistema Anti-Replay de Tickets Enterprise Kerberos / SPNEGO (KerberosGssAuditor)
        │       ├─ Caché de Replay Desactivada y Replay de Tickets Kerberos (KERB-SEC-001 / CWE-294)
        │       ├─ Falta de Autenticación Mutua y Suplantación de Servicio SPNEGO (KERB-SEC-002 / CWE-287)
        │       ├─ Delegación de Credenciales sin Restricciones y Riesgo de Desvío (KERB-SEC-003 / CWE-272)
        │       └─ Tipos de Cifrado Débiles y Excesiva Vida de Ticket en krb5.conf (KERB-SEC-004 / CWE-326)
        │
        ├── [32] Subsistema de Integridad de Proveedores de Seguridad JCA (JcaProviderVerifier)
        │       ├─ Secuestro de Posición de Prioridad 1 por Proveedor no Verificado (JCA-SEC-001 / CWE-327)
        │       ├─ Ausencia de Firma de Código JAR y Verificación de Certificados CodeSource (JCA-SEC-002 / CWE-347)
        │       ├─ Comparaciones de Bytes por Canales Laterales de Tiempo en Motores SPI (JCA-SEC-003 / CWE-208)
        │       └─ Generación Insegura de Nonce/IV y Estado Estático en CipherSpi (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Subsistema de Telemetría Java Flight Recorder (JFR) (JfrEventAuditor)
        │       ├─ Fuga de credenciales sensibles y PII en eventos personalizados de JFR (JFR-SEC-001 / CWE-532)
        │       ├─ Asignación de búfer de eventos ilimitada y DoS por sobrecarga (JFR-SEC-002 / CWE-400)
        │       ├─ Disparadores remotos de grabación de vuelo JMX no autenticados (JFR-SEC-003 / CWE-306)
        │       └─ Perfiles de configuración JFC inseguros y volcados legibles por todos (JFR-SEC-004 / CWE-200)
        │
        ├── [34] Subsistema OAuth 2.1 DPoP y MTLS PoP Empresarial (DpopMtlsAuditor)
        │       ├─ Falta de vinculación de tokens y aceptación de Bearer en endpoints DPoP (OAUTH-SEC-001 / CWE-287)
        │       ├─ Vulnerabilidades de repetición de pruebas DPoP y fallas de huella JTI (OAUTH-SEC-002 / CWE-294)
        │       ├─ Inyección de código de autorización y configuraciones PKCE inseguras (OAUTH-SEC-003 / CWE-384)
        │       └─ Flujo inseguro de credenciales de cliente y transmisión en texto claro (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] Subsistema de Puesta a Cero de Secretos y Limpieza de Heap (SecretZeroizationVerifier)
        │       ├─ Uso de String inmutable para claves criptográficas y contraseñas (ZERO-SEC-001 / CWE-244)
        │       ├─ Omisión de puesta a cero explícita Arrays.fill en bloques finally (ZERO-SEC-002 / CWE-14)
        │       ├─ Persistencia estática y singleton de matrices de secretos en tiempo de ejecución (ZERO-SEC-003 / CWE-244)
        │       └─ Conversión a String y registro inseguro en logs de matrices de secretos (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] Subsistema Criptográfico OpenPGP y Blindaje Separado (OpenPgpVerifier)
        │       ├─ Expiración y Revocación de Subclaves de Firma sin Verificar (PGP-SEC-001 / CWE-295)
        │       ├─ Algoritmos de Resumen Débiles MD5 / SHA-1 en Firmas PGP (PGP-SEC-002 / CWE-328)
        │       ├─ Ausencia de Verificación de Integridad de Huella de Clave Maestra (PGP-SEC-003 / CWE-347)
        │       └─ Flujos ASCII Armored sin Comprobación y Contrabando de Límites (PGP-SEC-004 / CWE-20)
        │
        ├── [37] Subsistema de Seguridad en Límites JNI (JniBoundaryAuditor)
        │       ├─ Aritmética de Desplazamiento / Longitud de Matriz no Validada en Límite Nativo (JNI-SEC-001 / CWE-129)
        │       ├─ Omisión de Liberación Crítica de Búfer JNI Provocando Fugas Nativas (JNI-SEC-002 / CWE-401)
        │       ├─ Estado de Excepción JNI sin Comprobar Antes del Retorno Nativo (JNI-SEC-003 / CWE-703)
        │       └─ Carga de Bibliotecas Compartidas no Confiables y Secuestro DLL/SO (JNI-SEC-004 / CWE-426)
        │
        ├── [38] Obsolescencia de Java Security Manager y Arquitectura SM-Free (SecurityManagerAuditor)
        │       ├─ Invocaciones Obsoletas de SecurityManager y doPrivileged (SM-MIG-001 / CWE-477)
        │       ├─ Escalada de Privilegios y Evasión en SecurityManager Personalizado (SM-SEC-002 / CWE-269)
        │       ├─ Deficiencia de SM en Proceso sin Sandboxing de Contenedor OS (SM-SEC-003 / CWE-693)
        │       └─ Generación de Recetas de Modernización OpenRewrite Sintetizadas (SM-SEC-004 / CWE-16)
        │
        ├── [39] Auditor de Java HTTP/2 y HTTP/3 Rapid Reset (Http2SecurityAuditor)
        │       ├─ Vulnerabilidad de Inundación de Cancelación Rapid Reset (H2-SEC-001 / CWE-400)
        │       ├─ DoS por Asignación Ilimitada de Flujos Concurrentes HTTP/2 (H2-SEC-002 / CWE-770)
        │       ├─ Bomba de Memoria por Descompresión de Tablas HPACK (H2-SEC-003 / CWE-400)
        │       └─ Vulnerabilidad de Inundación de Tramas CONTINUATION (H2-SEC-004 / CWE-400)
        │
        ├── [40] Jakarta JSON Processing y Bombas de Parser (JsonParserAuditor)
        │       ├─ Agotamiento de Pila JVM por Deserialización Recursiva (JSON-SEC-001 / CWE-674)
        │       ├─ DoS de Documentos Grandes por Ausencia de StreamReadConstraints (JSON-SEC-002 / CWE-770)
        │       ├─ Gadgets RCE por Tipado Polimórfico por Defecto Inseguro (JSON-SEC-003 / CWE-502)
        │       └─ Agotamiento de CPU por Escala BigDecimal/BigInteger sin Restricciones (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Subsistema de Seguridad de Credenciales y Cloud SDK (CloudCredentialAuditor)
        │       ├─ Evasión de SSRF por Retorno a AWS EC2 IMDSv1 (CLOUD-SEC-001 / CWE-918)
        │       ├─ Prevención de Confused Deputy por Falta de externalId en AssumeRole (CLOUD-SEC-002 / CWE-287)
        │       ├─ Persistencia de Credenciales Temporales STS y Secuestro de Sesión (CLOUD-SEC-003 / CWE-200)
        │       └─ Cadenas de Credenciales por Defecto Permisivas en Contenedores (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] Subsistema de Seguridad GraphQL y Netflix DGS (GraphqlSecurityAuditor)
        │       ├─ Agotamiento de Recursos por Profundidad y Complejidad no Acotada (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ Introspección GraphQL Habilitada en Producción (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ Recursión Cíclica de Fragmentos y Amplificación DataLoader (GRAPHQL-SEC-003 / CWE-674)
        │       └─ Ausencia de Directiva de Autorización a Nivel de Campo (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] Subsistema de Base de Datos Reactiva R2DBC (R2dbcSecurityVerifier)
        │       ├─ Inyección SQL Reactiva por Concatenación en DatabaseClient (R2DBC-SEC-001 / CWE-89)
        │       ├─ Ingestión no Acotada de Cursores Reactivos y DoS de Búfer (R2DBC-SEC-002 / CWE-400)
        │       ├─ Dimensionamiento no Acotado del Pool de Conexiones R2DBC (R2DBC-SEC-003 / CWE-400)
        │       └─ Pérdida de Rollback Transaccional al Ignorar Errores (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] Subsistema de Trazabilidad Distribuida Zipkin y Jaeger B3 (B3TraceVerifier)
        │       ├─ Inyección de Cabeceras CRLF y Contrabando de Trazas B3 (B3-SEC-001 / CWE-113)
        │       ├─ Falsificación de Logs en MDC por Identificadores no Confiables (B3-SEC-002 / CWE-117)
        │       ├─ Transporte HTTP en Texto Plano / UDP Inseguro en Exportadores (B3-SEC-003 / CWE-319)
        │       └─ Suplantación de Contexto B3 de Entrada sin Validación (B3-SEC-004 / CWE-290)
        │
        ├── [45] Subsistema de Enrutamiento de Mensajes AMQP y Pulsar (AmqpSecurityAuditor)
        │       ├─ Inyección Dinámica de Routing Key en AMQP / Pulsar (AMQP-SEC-001 / CWE-940)
        │       ├─ Bucle Infinito de Poison Pill en Dead-Letter Queue (DLQ) sin Confirmar (AMQP-SEC-002 / CWE-835)
        │       ├─ Omisión de Cifrado de Carga Útil Extremo a Extremo en Mensajería Multinquilino (AMQP-SEC-003 / CWE-311)
        │       └─ Caída a Conexión de Broker en Texto Plano AMQP / Pulsar (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] Subsistema de Manipulación de KeyStore PKCS#12 y JCE (KeystoreSecurityVerifier)
        │       ├─ Algoritmo Débil de Cifrado Basado en Contraseña (PBE) en KeyStore Heredado (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ Falta de Verificación MAC / Contraseña de Integridad en KeyStore PKCS#12 (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ Contraseña de KeyStore / Clave Privada Codificada en el Constructor (KEYSTORE-SEC-003 / CWE-798)
        │       └─ Instancia KeyStore.PasswordProtection No Liberada / No Puesta a Cero en Memoria Heap (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] Subsistema de Denegación de Servicio (DoS) en gRPC Java y Protobuf (GrpcSecurityVerifier)
        │       ├─ Tamaño Máximo de Mensaje Entrante No Acotado en Servidor/Cliente gRPC DoS (GRPC-SEC-001 / CWE-400)
        │       ├─ Reflexión de Servidor gRPC Habilitada en Perfiles de Producción (GRPC-SEC-002 / CWE-200)
        │       ├─ Ausencia de Propagación de Plazo / Tiempo de Espera por Invocación RPC (GRPC-SEC-003 / CWE-400)
        │       └─ Inyección de Encabezados de Metadatos gRPC y División de Encabezados (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Subsistema de Seguridad de Envoy y Spring Cloud Gateway (GatewaySecurityAuditor)
        │       ├─ Inyección Dinámica de URI de Ruta y Reescritura de Envoy (GATEWAY-SEC-001 / CWE-94)
        │       ├─ Contrabando de Cabeceras HTTP Hop-by-Hop y X-Forwarded-* No Confiable (GATEWAY-SEC-002 / CWE-444)
        │       ├─ Ausencia de Filtro RequestRateLimiter e Inanición de Backend (GATEWAY-SEC-003 / CWE-400)
        │       └─ Orígenes CORS Comodín con Credenciales y Reflexión de Origin (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] Subsistema de Tolerancia a Fallos MicroProfile (FaultToleranceVerifier)
        │       ├─ Objetivos @Fallback Ausentes y Fuga de Excepciones Crudas (FAULT-SEC-001 / CWE-755)
        │       ├─ Agotamiento de Cola de Espera de Mamparos (Bulkhead) (FAULT-SEC-002 / CWE-400)
        │       ├─ Bucles @Retry Infinitos y Ausencia de abortOn en Rutas de Autenticación (FAULT-SEC-003 / CWE-390)
        │       └─ Disyuntor Dinámico e Inyección de Cardinalidad de Etiquetas de Telemetría (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Subsistema de Seguridad Apache Geode y GemFire (GeodeSecurityAuditor)
        │       ├─ Inyección de Consultas OQL por Concatenación de Cadenas (GEODE-SEC-001 / CWE-89)
        │       ├─ Exposición de Consola de Administración JMX No Autenticada (GEODE-SEC-002 / CWE-306)
        │       ├─ Ausencia de Cifrado SSL/TLS en Tránsito entre Locators y Pares (GEODE-SEC-003 / CWE-319)
        │       └─ Arrendamientos de Bloqueos Distribuidos Sin Vigilante (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Subsistema Apache Kafka Streams y Debezium CDC (KafkaStreamAuditor)
        │       ├─ Envenenamiento de Schema Registry No Confiable y Deserialización Avro (KAFKA-SEC-001 / CWE-502)
        │       ├─ Ausencia de Autenticación mTLS / SASL en Brokers y Schema Registry (KAFKA-SEC-002 / CWE-306)
        │       ├─ Exposición de Tópicos Changelog de Almacén de Estado en Texto Claro (KAFKA-SEC-003 / CWE-312)
        │       └─ Almacenes RocksDB Ilimitados y Agotamiento de Recursos por Retención (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Subsistema Spring Batch y Jakarta Batch (BatchSecurityAuditor)
        │       ├─ Concatenación Dinámica de Parámetros de Trabajo en Consultas SQL / ItemReader (BATCH-SEC-001 / CWE-89)
        │       ├─ Ausencia de Intervalo de Commit de Chunk o Límites Skip / Retry Ilimitados (BATCH-SEC-002 / CWE-400)
        │       ├─ Persistencia No Cifrada de Credenciales Sensibles en Contexto Batch (BATCH-SEC-003 / CWE-312)
        │       └─ Endpoint Remoto No Autenticado de Lanzamiento de Trabajos Batch (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Subsistema Apache Iceberg y Delta Lake (LakeTableAuditor)
        │       ├─ Filtración de Credenciales Estáticas de Almacenamiento en Metadatos / Catálogo (LAKE-SEC-001 / CWE-798)
        │       ├─ Modificación de Ubicación de Tabla Sin Validar / Recorrido de Rutas (LAKE-SEC-002 / CWE-22)
        │       ├─ Catálogo REST HTTP No Cifrado / No Autenticado y Emisión de Tokens Inactiva (LAKE-SEC-003 / CWE-306)
        │       └─ Consultas Time-Travel Ilimitadas de Instantáneas y OOM del Controlador (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Subsistema de Orquestación Apache Airflow y Dagster (DagSecurityAuditor)
        │       ├─ Inyección de Configuración Dinámica de Ejecución de DAG sin Validar (DAG-SEC-001 / CWE-94)
        │       ├─ API Experimental Obsoleta y Transporte de Tokens en Texto Plano (DAG-SEC-002 / CWE-319)
        │       ├─ Deserialización de Variables XCom de Instancias de Tarea no Confiables (DAG-SEC-003 / CWE-502)
        │       └─ Agotamiento del Pool de Hilos por Disparo de DAG por Lotes Ilimitado (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Subsistema OLAP Apache Druid y ClickHouse (OlapSecurityAuditor)
        │       ├─ Concatenación Dinámica de Cadenas SQL y Especificaciones de Ingestión sin Validar (OLAP-SEC-001 / CWE-89)
        │       ├─ Tamaños de Lote de Consulta Vectorial Ilimitados y Escaneos sin Paginar (OLAP-SEC-002 / CWE-400)
        │       ├─ Exposición del Coordinador Nativo de Druid sin Autenticación (OLAP-SEC-003 / CWE-306)
        │       └─ Transporte TCP Nativo de ClickHouse en Texto Plano (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] Subsistema de Tokenizadores OpenSearch y Apache Lucene (TokenizerSecurityAuditor)
        │       ├─ ReDoS Polinomial de Retroceso Catastrófico en PatternTokenizers Personalizados (SEARCH-SEC-005 / CWE-1333)
        │       ├─ Asignación Ilimitada de Búferes de Matrices de Bytes en TokenFilters (SEARCH-SEC-006 / CWE-789)
        │       ├─ Escape de Java Security Manager en Carga de Clases de Complementos (SEARCH-SEC-007 / CWE-94)
        │       └─ Nodo Coordinador de Búsqueda sin Autenticar y Transporte en Texto Claro (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Subsistema APM Apache Pinpoint y SkyWalking (ApmSecurityAuditor)
        │       ├─ Instrumentación Dinámica de Bytecode sin Validar e Inyección Bootstrap (APM-SEC-001 / CWE-94)
        │       ├─ Ausencia de Verificación de Firma Criptográfica en JARs de Agente Adjuntos (APM-SEC-002 / CWE-345)
        │       ├─ Fuga de Cabeceras HTTP Sensibles y Parámetros SQL en Spans de Trazas (APM-SEC-003 / CWE-532)
        │       └─ Endpoints de Colector gRPC/REST sin Autenticación ni TLS (APM-SEC-004 / CWE-319)
        │
        ├── [58] Subsistema de Consultas Distribuidas Presto y Trino (TrinoSecurityVerifier)
        │       ├─ Inyección de Propiedades de Sesión sin Validar Evadiendo Autorización de Catálogo (TRINO-SEC-001 / CWE-285)
        │       ├─ Inyección por Interpolación Cruda de Catálogo y Esquema en SQL (TRINO-SEC-002 / CWE-89)
        │       ├─ Endpoints HTTP del Coordinador Nativo sin Autenticación (TRINO-SEC-003 / CWE-306)
        │       └─ Volcado a Disco sin Límites de Memoria de Consulta Provocando OOM en Clúster (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Subsistema MQTT Eclipse Mosquitto y HiveMQ (MqttSecurityVerifier)
        │       ├─ Inyección Dinámica de Filtros de Tópicos MQTT y Comodines sin Validar (MQTT-SEC-001 / CWE-940)
        │       ├─ Agotamiento de Memoria de Cola Offline Persistente mediante cleanSession=false (MQTT-SEC-002 / CWE-400)
        │       ├─ Conexiones de Broker en Puerto 1883 sin Cifrar tcp:// en Texto Plano (MQTT-SEC-003 / CWE-319)
        │       └─ Ausencia de Firma / Autenticación de Carga Útil en Brokers Multinquilino (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] Demonio IDE y Generador de Parches de Remediación
        │       ├─ Demonio Language Server Protocol (LSP v3.17) basado en Stdio (LspServer)
        │       ├─ Acciones de Código Interactivas (Quick-Fix) para IntelliJ, VS Code y Eclipse
        │       └─ Generador de Unified Diff (.patch) y Reparación In Situ (PatchGenerator)
        │
        └── [61] Telemetría y Generación de Informes de Seguridad
                ├─ Tabla ANSI de Terminal de Alto Contraste (ConsoleReporter)
                ├─ Informe OASIS SARIF v2.1.0 con Metadatos de Supresión (SarifReporter)
                ├─ Informe JSON Estructurado Legible por Máquina (JsonReporter)
                ├─ Tablas Resumen en Markdown para Directivos (MarkdownReporter)
                └─ Motor de Cálculo Matemático de Vectores FIRST CVSS v3.1 (CvssCalculator)
```

### Análisis Profundo de Motores y Frameworks

- **Auditor de Instrumentación de Bytecode e Inyección de Clases en Agentes APM Apache Pinpoint y SkyWalking (`ApmSecurityAuditor`)**:
  Realiza auditorías estáticas de AST y de configuración de agentes Java en instrumentaciones de Apache Pinpoint, Apache SkyWalking, ByteBuddy `AgentBuilder` y `ClassFileTransformer`. Detecta inyección dinámica de bytecode sin validar y transformaciones del cargador de clases bootstrap (`APM-SEC-001`), ausencia de verificación criptográfica de firma JAR en archivos de agentes Java adjuntados dinámicamente (`APM-SEC-002`), cabeceras HTTP sensibles (`Authorization`, `Cookie`, `X-Api-Key`), credenciales en texto plano o parámetros SQL sin enmascarar capturados en spans de trazas distribuidas (`APM-SEC-003`), y endpoints de colectores APM gRPC/REST en texto plano sin autenticación (`APM-SEC-004`).
- **Verificador de Inyección de Propiedades de Sesión y Escape de Catálogos en Presto y Trino (`TrinoSecurityVerifier`)**:
  Realiza auditorías estáticas de AST y configuración del motor de consultas en constructores `ClientSession` de Trino/Presto, controladores JDBC y archivos `config.properties` del coordinador. Detecta entradas de usuario sin validar pasadas a propiedades de sesión o sentencias `SET SESSION` que habilitan evasiones de autorización (`TRINO-SEC-001`), interpolación cruda de cadenas de catálogo/esquema en SQL (`TRINO-SEC-002`), endpoints HTTP nativos del coordinador sin autenticación que carecen de TLS, OAuth2 o Kerberos (`TRINO-SEC-003`), y límites de memoria de consulta sin restricción (`query.max-memory`, `query.max-memory-per-node`) que provocan caídas por agotamiento de memoria (OOM) en el clúster al volcar a disco (`TRINO-SEC-004`).
- **Verificador de Secuestro de Sesión de Broker e Inyección de Carga Útil en Clientes MQTT Eclipse Mosquitto y HiveMQ (`MqttSecurityVerifier`)**:
  Realiza auditorías estáticas de AST y configuración de brokers MQTT en Eclipse Paho (`MqttClient`, `MqttAsyncClient`), HiveMQ MQTT Java Client, `mosquitto.conf` y `hivemq.xml`. Detecta inyección dinámica de comodines (`#`/`+`) en filtros de tópicos (`MQTT-SEC-001`), secuestro de sesión persistente y agotamiento de memoria de la cola offline del broker mediante `cleanSession=false` (`MQTT-SEC-002`), conexiones de broker sin cifrar en texto plano `tcp://` puerto 1883 (`MQTT-SEC-003`), y ausencia de firmas o MAC en cargas útiles de mensajes en despliegues MQTT multinquilino (`MQTT-SEC-004`).
- **Auditor de Inyección Dinámica de DAG y Ejecución Remota para Apache Airflow & Dagster (`DagSecurityAuditor`)**:
  Realiza auditorías estáticas de AST y configuración en Apache Airflow Java SDK / REST API y clientes Java de Dagster. Detecta inyección de configuración dinámica de ejecución de DAG no validada en `triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun` y `runConfigData` (`DAG-SEC-001`), uso de API experimental obsoleta (`/api/experimental/`), esquemas de transporte HTTP en texto plano y backends de autenticación deshabilitados (`DAG-SEC-002`), deserialización de variables XCom no confiables con `enable_xcom_pickling=true` o consumo de `ObjectInputStream` no validado (`DAG-SEC-003`), y bucles de disparo de DAG por lotes ilimitados sin limitación de tasa (`DAG-SEC-004`).
- **Auditor de Concatenación SQL Dinámica y DoS de Memoria por Escaneo Vectorial en Apache Druid & ClickHouse JDBC (`OlapSecurityAuditor`)**:
  Realiza auditorías estáticas de AST y configuración OLAP en Apache Druid SQL y controladores JDBC de ClickHouse. Detecta concatenación de consultas SQL dinámicas e interpolación de especificaciones de ingestión no validadas en `druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()` y `ClickHouseClient.read()` (`OLAP-SEC-001`), tamaños de lote de consultas vectoriales ilimitados y escaneos de segmentos no paginados sin cláusulas `LIMIT` o que exceden los límites de memoria (`batchSize > 100000`, `maxRowsInMemory > 500000`, `statement.setMaxRows(Integer.MAX_VALUE)`) provocando fallos por OOM (`OLAP-SEC-002`), consolas de coordinador/overlord nativas de Druid no autenticadas con `NoopEscalator` o `druid.auth.authenticatorChain` vacío (`OLAP-SEC-003`), y falta de cifrado TLS en puertos nativos de ClickHouse (8123/9000 con `ssl=false`) (`OLAP-SEC-004`).
- **Auditor de Sandboxing de Bytecode de Tokenizadores Personalizados y ReDoS Regex en OpenSearch & Apache Lucene (`TokenizerSecurityAuditor`)**:
  Realiza auditorías estáticas de AST en configuraciones de tokenizadores y complementos de OpenSearch/Lucene. Detecta vulnerabilidades de ReDoS polinomial catastrófico en tokenizadores de expresiones regulares y filtros de patrones con cuantificadores anidados (`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`) (`SEARCH-SEC-005`), asignaciones de matrices de bytes no restringidas y llamadas ilimitadas a `termAtt.resizeBuffer()` en implementaciones personalizadas de `TokenFilter` o `CharTokenizer` (`SEARCH-SEC-006`), escapes de carga de clases de complementos que evaden los sandboxes de Java Security Manager en OpenSearch (`AccessController.doPrivileged`, `URLClassLoader`) (`SEARCH-SEC-007`), y comunicación no autenticada de coordinadores de transporte de clúster OpenSearch (`plugins.security.disabled: true`, `plugins.security.ssl.transport.enabled: false`) (`SEARCH-SEC-008`).
- **Auditor de Envenenamiento de Schema Registry y Deserialización Avro en Apache Kafka Streams y Debezium CDC (`KafkaStreamAuditor`)**:
  Realiza auditorías estáticas de AST y configuración de mensajería en Apache Kafka Streams (`Topology`, `StreamsBuilder`, `KStream`), conectores Debezium CDC y clientes Confluent Schema Registry. Detecta deserialización por reflexión Avro, Protobuf o JSON Schema no confiable cuando `specific.avro.reader=false` permite sustitución dinámica de esquemas o ataques con gadgets de deserialización (`KAFKA-SEC-001`), ausencia de seguridad de transporte mTLS / SASL_SCRAM entre broker y Schema Registry (`security.protocol=PLAINTEXT`, URLs `http://` en texto plano, verificación de nombre de host deshabilitada) (`KAFKA-SEC-002`), almacenamiento de tokens, contraseñas, datos de pago o PII en almacenes de estado de Kafka Streams con tópicos changelog en texto plano (`KAFKA-SEC-003`), y almacenes de estado RocksDB/procesador configurados sin límites de memoria o con retención ilimitada mediante `TimeWindows.ofSizeWithNoGrace()` (`KAFKA-SEC-004`).
- **Auditor de Inyección SQL en Parámetros de Trabajo y Confirmación de Chunks en Spring Batch y Jakarta Batch (`BatchSecurityAuditor`)**:
  Realiza auditorías estáticas de AST y configuración XML/properties en Spring Batch (`JobBuilder`, `StepBuilder`, `ItemReader`) y Jakarta Batch (`JobOperator`). Detecta concatenación o interpolación dinámica de consultas SQL en `JdbcCursorItemReader`, `JdbcPagingItemReader`, `JpaPagingItemReader` y `SqlPagingQueryProvider` sin marcadores parametrizados (`?`, `:param`) ni `PreparedStatementSetter` (`BATCH-SEC-001`), intervalos de confirmación de chunk inválidos o ilimitados (`chunk(0)`, `chunk(Integer.MAX_VALUE)`) y límites tolerantes a fallos `skipLimit` / `retryLimit` ilimitados en excepciones de autorización (`BATCH-SEC-002`), contraseñas o claves API en texto plano persistidas en `ExecutionContext` o `JobParameters` dentro de tablas de metadatos batch (`BATCH-SEC-003`), y endpoints de controladores REST sin autenticación que disparan trabajos batch sin comprobaciones de rol `@PreAuthorize` o `@Secured` (`BATCH-SEC-004`).
- **Auditor de Emisión de Credenciales y Recorrido de Rutas de Partición en Apache Iceberg y Delta Lake (`LakeTableAuditor`)**:
  Realiza auditorías estáticas de AST y configuración de catálogos Lakehouse en Apache Iceberg (`RESTCatalog`, `TableMetadata`, `CatalogProperties`) y motores JVM de Delta Lake. Detecta credenciales estáticas de almacenamiento en la nube (claves AWS S3, Azure Storage, tokens GCS) filtradas en metadatos de tabla o propiedades de catálogo (`LAKE-SEC-001`), recorrido de rutas (`../`) sin validar en especificaciones de partición o instantáneas dentro de anulaciones de ubicación de tabla (`setLocation()`, `DeltaTable.forPath()`) (`LAKE-SEC-002`), URIs HTTP en texto plano para catálogos REST, emisión de tokens OAuth2 desactivada o validación SSL deshabilitada (`LAKE-SEC-003`), y consultas time-travel o de instantáneas históricas sin restricción (`asOfTime()`, `snapshotId()`, `versionAsOf`) sin filtrado de partición ni límite de filas causando agotamiento de heap del controlador (`LAKE-SEC-004`).
- **Auditor de Inyección de Filtros de Rutas y Contrabando de Cabeceras en Envoy y Spring Cloud Gateway (`GatewaySecurityAuditor`)**:
  Realiza auditorías estáticas de AST y configuración YAML/properties en Spring Cloud Gateway (`RouteLocatorBuilder`, `GatewayFilter`, `ServerWebExchangeUtils`) y constructores Java del plano de control de Envoy Proxy (`Route.newBuilder()`, `RouteAction`, `VirtualHost`). Detecta inyección dinámica de URI de ruta o reescritura de host/prefijo de Envoy construida desde datos de solicitud no confiables o expresiones de plantilla (`GATEWAY-SEC-001`), contrabando de cabeceras HTTP hop-by-hop (`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`) y reenvío no confiable de `X-Forwarded-*` sin listas de permitidos CIDR `trusted-proxies` (`GATEWAY-SEC-002`), ausencia de filtros `RequestRateLimiter` dejando a los clústeres posteriores expuestos a inundaciones de tráfico (`GATEWAY-SEC-003`), e ingresos CORS comodín (`*`) habilitados junto a `allowCredentials(true)` o reflexión de `Origin` no confiable (`GATEWAY-SEC-004`).
- **Verificador de Tiempos de Espera, Fugas en Fallbacks y Mamparos en Quarkus y Helidon MicroProfile Fault Tolerance (`FaultToleranceVerifier`)**:
  Realiza auditorías estáticas de AST y configuración MicroProfile en Quarkus SmallRye Fault Tolerance y las APIs Oracle Helidon Fault Tolerance. Detecta anotaciones `@Fallback` sin un `fallbackMethod` o `FallbackHandler` válido y manejadores que filtran mensajes de excepción crudos o trazas de pila (`FAULT-SEC-001`), colas de espera de `@Bulkhead` que exceden umbrales acotados (`> 1000`), mamparos asíncronos sin `waitingTaskQueue` o configuraciones `Bulkhead.builder().queueLength(...)` sin fallbacks de rechazo (`FAULT-SEC-002`), anotaciones `@Retry` en métodos sensibles sin `abortOn` o configuradas con reintentos infinitos/excesivos (`maxRetries = -1`) (`FAULT-SEC-003`), y entradas no confiables interpoladas en nombres de `@CircuitBreaker` o métricas `.tag()` / `.withTag()` (`FAULT-SEC-004`).
- **Auditor de Desalojo de Bloqueos Distribuidos e Inyección en Caché en Apache Geode y GemFire (`GeodeSecurityAuditor`)**:
  Realiza auditorías estáticas de AST y configuración de clúster en Apache Geode y VMware GemFire (`QueryService`, `Region`, `GemfireTemplate`, `DistributedLockService`, `geode.properties`). Detecta inyección en Object Query Language (OQL) por concatenación cruda de cadenas en `newQuery()`, `Region.query()` y `@Query` de Spring Data Geode en lugar de parámetros posicionales (`$1`, `$2`) (`GEODE-SEC-001`), exposición sin autenticación de consolas de gestión JMX carentes de `jmx-manager-ssl-enabled=true` y `security-manager` (`GEODE-SEC-002`), ausencia de cifrado SSL/TLS en tránsito en topologías de clúster, locator y servidor o protocolos TLS obsoletos (`GEODE-SEC-003`), y adquisiciones sin límite de `DistributedLockService.lock()` o `Region.getDistributedLock()` sin tiempos de expiración explícitos (`GEODE-SEC-004`).
- **Auditor de Enrutamiento de Mensajes Apache Pulsar y RabbitMQ AMQP y Bucles de Inyección DLQ (`AmqpSecurityAuditor`)**:
  Audita configuraciones y AST estático en arquitecturas basadas en mensajes con Spring AMQP y Apache Pulsar. Detecta parámetros no validados concatenados en claves de enrutamiento AMQP o temas Pulsar (`AMQP-SEC-001`), oyentes de mensajes configurados con reencolado infinito (`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`) sin límites máximos de reintentos ni enrutamiento a Dead-Letter Queue (DLQ), provocando bucles de caída del consumidor y agotamiento de memoria del broker (`AMQP-SEC-002`), productores de mensajes que transmiten datos confidenciales (PII, credenciales, tokens) en espacios de nombres multinquilino sin cifrado extremo a extremo de la carga (`cryptoKeyReader`, AES-GCM) (`AMQP-SEC-003`), y configuraciones de conexión que utilizan protocolos en texto plano no cifrados (`amqp://`, `pulsar://`, `ssl.enabled=false`), exponiendo cargas y credenciales a interceptación en red (`AMQP-SEC-004`).
- **Verificador de Manipulación de Claves Privadas Cifradas de Java Cryptography Extension (JCE) y KeyStore PKCS#12 (`KeystoreSecurityVerifier`)**:
  Inspecciona operaciones con Java KeyStore (JKS, PKCS#12, BCFKS) mediante AST estático y auditoría de archivos de almacén. Detecta algoritmos heredados débiles basados en contraseña (`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`) o almacenes propietarios JKS obsoletos (`KeyStore.getInstance("JKS")`) (`KEYSTORE-SEC-001`), invocaciones `KeyStore.load(stream, null)` en almacenes PKCS#12 sin comprobación de contraseña, omitiendo la verificación MAC criptográfica y permitiendo la sustitución silenciosa de certificados (`KEYSTORE-SEC-002`), contraseñas codificadas en texto plano pasadas a `KeyStore.load(...)`, `KeyStore.PasswordProtection(...)` o `KeyManagerFactory.init(...)` (`KEYSTORE-SEC-003`), e instancias `KeyStore.PasswordProtection` instanciadas sin invocar `destroy()` en un bloque `finally`, dejando matrices de contraseñas residuales en la memoria heap (`KEYSTORE-SEC-004`).
- **Verificador de Denegación de Servicio (DoS) por Recursión Infinita y Reflexión en gRPC Java y Protobuf (`GrpcSecurityVerifier`)**:
  Audita implementaciones de servidores gRPC Java (`ServerBuilder`), stubs de cliente y el runtime de Protobuf. Detecta `ServerBuilder` o `ManagedChannelBuilder` configurados con tamaño máximo de mensaje entrante no acotado o excesivo (`maxInboundMessageSize(Integer.MAX_VALUE)` o > 16MB), permitiendo ataques de denegación de servicio por agotamiento de memoria (OOM) mediante tramas Protobuf gigantescas (`GRPC-SEC-001`), reflexión de servidor (`ProtoReflectionService.newInstance()`) registrada sin protección de entorno (`isDevProfile`), exponiendo esquemas Protobuf y firmas de métodos completos a clientes no confiables (`GRPC-SEC-002`), llamadas a stubs de cliente gRPC (`blockingStub`, `asyncStub`) invocadas sin un plazo explícito (`.withDeadlineAfter(...)`), causando bloqueos indefinidos de hilos y agotamiento de pools de conexiones (`GRPC-SEC-003`), e inserción directa de entradas no confiables en encabezados gRPC Metadata (`metadata.put(key, value)`) sin filtrado de saltos de línea (`\r\n`) ni validación ASCII (`GRPC-SEC-004`).
- **Auditor de Profundidad de Consultas e Introspección GraphQL Java & Netflix DGS (`GraphqlSecurityAuditor`)**:
  Audita el AST estático, esquemas SDL (`.graphqls`) y configuraciones de Netflix DGS. Detecta la ausencia de `MaxQueryDepthInstrumentation` o complejidad que permite consultas anidadas no acotadas que agotan el stack y memoria (`GRAPHQL-SEC-001`), introspección de esquema habilitada en producción (`graphql.tools.introspection-enabled=true`, `dgs.graphql.introspection.enabled=true` o falta de `Introspection.enabled(false)`) exponiendo tipos y mutaciones (`GRAPHQL-SEC-002`), fragmentos cíclicos autorreferenciales (`...FragmentName`) y `DataLoader` sin límite `setMaxBatchSize` provocando amplificación DoS (`GRAPHQL-SEC-003`), y mutadores/consultas sensibles sin directivas `@PreAuthorize`, `@Secured` o `@auth` (`GRAPHQL-SEC-004`).
- **Verificador de Inyección SQL Reactiva y Agotamiento de Pool R2DBC (`R2dbcSecurityVerifier`)**:
  Audita el flujo de datos reactivo y AST en Spring Data R2DBC, jOOQ reactive y pools R2DBC. Detecta inyecciones SQL reactivas en `DatabaseClient.sql(...)` o `R2dbcEntityTemplate` por concatenación dinámica (`+`) o `String.format` sin marcadores parametrizados (`:param`, `$1`) (`R2DBC-SEC-001`), flujos de cursor `.fetch().all()` sin contrapresión (`.limitRate(...)`, `.take(...)`) que provocan agotamiento de búfer (`R2DBC-SEC-002`), dimensionamiento no acotado en `ConnectionPoolConfiguration.builder()` (`R2DBC-SEC-003`), y bloques `TransactionalOperator.execute(...)` que suprimen errores sin invocar `status.setRollbackOnly()` (`R2DBC-SEC-004`).
- **Verificador de Inyección de Cabeceras B3 y Contrabando de Logs en Zipkin y Jaeger (`B3TraceVerifier`)**:
  Audita el AST y configuraciones de trazabilidad en OpenZipkin Brave, Jaeger B3 y Micrometer Tracing. Detecta inyecciones CRLF (`\r`, `\n`) en cabeceras B3 (`X-B3-TraceId`, `X-B3-SpanId`, `b3`) permitiendo división de respuestas HTTP y contrabando de trazas (`B3-SEC-001`), propagación de identificadores de traza no confiables en el MDC sin validación estricta hexadecimal de 16/32 caracteres (`B3-SEC-002`), exportadores HTTP en texto claro (`http://`) o UDP no autenticado para Zipkin/Jaeger (`B3-SEC-003`), y aceptación de cabeceras B3 externas sin verificación de pasarela (`B3-SEC-004`).
- **Auditor de DoS por Rapid Reset y Multiplexación de Flujos en Java HTTP/2 y HTTP/3 (`Http2SecurityAuditor`)**:
  Realiza auditorías estáticas de AST y configuración de servidor en motores HTTP/2 de Netty, Jetty, Undertow, Tomcat y Spring Boot. Detecta la ausencia de límites de tasa de `RST_STREAM` o umbrales de ráfaga exponiendo los servidores a inundaciones de cancelación rápida (CVE-2023-44487) (`H2-SEC-001`), límites ilimitados de flujos concurrentes (`maxConcurrentStreams` > 1000 o `-1`) provocando agotamiento de memoria (`H2-SEC-002`), tamaños desmesurados o ilimitados de tabla de cabeceras HPACK (> 65536 bytes) vulnerables a bombas de descompresión (`H2-SEC-003`), y secuencias sin restricción de tramas `CONTINUATION` sin bandera `END_HEADERS` (CVE-2024-27983) (`H2-SEC-004`).
- **Verificador de Recursión Infinita y Bombas de Parser en Jakarta JSON Processing (JSON-P) y JSON-B (`JsonParserAuditor`)**:
  Realiza auditorías estáticas de AST y configuración inspeccionando rutinas de análisis en Jakarta JSON Processing (`jakarta.json.stream.JsonParser`), Jackson (`ObjectMapper`) y Gson. Detecta recorridos recursivos de árboles JSON sin límites de profundidad con riesgo de `StackOverflowError` en la JVM (`JSON-SEC-001`), ausencia de `StreamReadConstraints` (`maxStringLength`, `maxNumberLength`, `maxNestingDepth`) permitiendo DoS de memoria del parser (`JSON-SEC-002`), tipado polimórfico por defecto inseguro (`enableDefaultTyping` o `PolymorphicTypeValidator` permisivo) habilitando RCE por gadgets arbitrarios (`JSON-SEC-003`), y agotamiento de CPU por escala sin límite en `BigDecimal`/`BigInteger` (CVE-2022-21449) (`JSON-SEC-004`).
- **Auditor de SSRF a IMDSv1 y Secuestro de Sesión STS en Credenciales Cloud SDK AWS v2 y Azure Identity (`CloudCredentialAuditor`)**:
  Inspecciona integraciones Java con SDKs en la nube (AWS SDK para Java v2, Azure Identity SDK, GCP Auth Library). Detecta consultas al endpoint de metadatos EC2 `169.254.169.254` sin tokens de sesión IMDSv2 o con retorno explícito a IMDSv1 (`AWS_EC2_METADATA_V1_DISABLED=false`) exponiendo credenciales a SSRF (`CLOUD-SEC-001`), invocaciones AWS STS `AssumeRoleRequest` sin `externalId()` criptográfico permitiendo ataques Confused Deputy (`CLOUD-SEC-002`), almacenamiento estático o en `ThreadLocal` de credenciales temporales sin renovación automática (`CLOUD-SEC-003`), y cadenas de proveedores de credenciales por defecto permisivas en cargas de contenedores en producción (`CLOUD-SEC-004`).
- **Verificador Criptográfico OpenPGP y Blindaje Separado Bouncy Castle (`OpenPgpVerifier`)**:
  Realiza auditorías estáticas de AST y seguridad de llaveros sobre implementaciones Java Bouncy Castle PGP (`org.bouncycastle.openpgp`). Detecta expiración de subclaves de firma sin verificar o ausencia de comprobaciones de revocación antes de confiar en firmas separadas (`PGP-SEC-001`), algoritmos de resumen obsoletos MD5, SHA-1 o RIPEMD160 en generadores de firmas (`PGP-SEC-002`), carga sin autenticar de colecciones de llaveros públicos sin verificación por lista blanca de huellas de clave maestra (`PGP-SEC-003`), e instancias `ArmoredInputStream` sin validar carentes de verificación de cabecera en claro o suma de comprobación CRC-24 (`PGP-SEC-004`).
- **Auditor de Saneamiento de Fronteras y Seguridad de Punteros en Java Native Interface (JNI) (`JniBoundaryAuditor`)**:
  Análisis de frontera entre lenguajes que verifica declaraciones de métodos `native` en Java e implementaciones puente en C/C++. Detecta argumentos de desplazamiento y longitud de matriz sin validar pasados a métodos nativos sin comprobaciones de límites (`JNI-SEC-001`), omisión de llamadas críticas de liberación `ReleaseByteArrayElements` / `ReleaseStringUTFChars` provocando fugas nativas y fijación del heap JVM (`JNI-SEC-002`), estados de excepción JNI sin comprobar (`ExceptionCheck()`) antes del retorno nativo (`JNI-SEC-003`), y carga peligrosa de bibliotecas nativas sin ruta absoluta ni verificación SHA-256 (`JNI-SEC-004`).
- **Verificador de Obsolescencia de Java Security Manager y Arquitectura Moderna Libre de SM (`SecurityManagerAuditor`)**:
  Analizador de migración y sintetizador de recetas OpenRewrite que audita bases de código por uso obsoleto de `System.setSecurityManager()` y `AccessController.doPrivileged()` (JEP 411 / JEP 486) (`SM-MIG-001`), anulaciones permisivas de permisos en subclases personalizadas de `SecurityManager` (`SM-SEC-002`), deficiencia arquitectónica del SecurityManager en proceso sin aislamiento de contenedor del sistema operativo (`SM-SEC-003`), y generación automatizada de recetas de modernización OpenRewrite (`SM-SEC-004`).
- **Verificador de Eventos Personalizados y Fugas de Telemetría Sensible de Java Flight Recorder (JFR) (`JfrEventAuditor`)**:
  Audita el AST estático y perfiles XML `.jfc` inspeccionando emisores de eventos personalizados de OpenJDK Java Flight Recorder (`jdk.jfr.Event`) y opciones de grabación. Detecta credenciales sensibles, contraseñas, claves criptográficas, tokens, PINs o SSNs emitidos en búferes continuos de grabación (`JFR-SEC-001`), asignaciones no acotadas de búfer de eventos sin `@Threshold` o `@StackTrace(false)` bajo alto rendimiento (`JFR-SEC-002`), disparadores remotos de grabación JMX no autenticados que exponen `FlightRecorderMXBean` (`JFR-SEC-003`), y perfiles de disco JFC inseguros con rutas no restringidas en `/tmp` (`JFR-SEC-004`).
- **Auditor de Vinculación de Tokens DPoP y Prueba de Posesión Mutual-TLS (MTLS PoP) para OIDC / OAuth 2.1 Empresarial (`DpopMtlsAuditor`)**:
  Inspecciona implementaciones de Spring Security OAuth 2.0 / Nimbus SDK que aplican Demostración de Prueba de Posesión (DPoP - RFC 9449) y tokens de acceso vinculados a certificados (RFC 8705). Detecta servidores de recursos que aceptan tokens Bearer no vinculados en endpoints DPoP/MTLS sin validar la notificación de huella `cnf` (`OAUTH-SEC-001`), vulnerabilidades de repetición de pruebas DPoP por falta de caché de replay JTI o tolerancia excesiva de desvío de reloj (`OAUTH-SEC-002`), inyección de código de autorización y configuración PKCE insegura (`OAUTH-SEC-003`), y flujo inseguro de credenciales de cliente con secretos en texto claro transmitidos sin mTLS (`OAUTH-SEC-004`).
- **Verificador de Seguridad de Puesta a Cero de Secretos Estáticos (Zeroization) y Barrido de Memoria del Heap Nativo de la JVM (`SecretZeroizationVerifier`)**:
  Audita el ciclo de vida en memoria de credenciales sensibles en bases de código Java y Kotlin. Marca declaraciones de `String` inmutables para contraseñas, claves simétricas y tokens maestros que impiden la limpieza oportuna del heap (`ZERO-SEC-001`), llamadas omitidas a `Arrays.fill(..., 0)` en bloques `finally` o métodos `close()` para matrices mutables sensibles (`ZERO-SEC-002`), persistencia estática o singleton de matrices byte/char de secretos (`ZERO-SEC-003`), y conversión a cadena o registro inseguro en logs de matrices de secretos mediante `new String()`, `Arrays.toString()` o llamadas al logger (`ZERO-SEC-004`).
- **Correlador de Contaminación de Trazabilidad Distribuida W3C TraceContext y Baggage (`DistributedTraceAuditor`)**:
  Audita el AST estático y configuraciones de trazabilidad distribuida para integraciones OpenTelemetry Java SDK, Micrometer Tracing y Spring Cloud Sleuth. Detecta entradas de usuario no saneadas inyectadas directamente en encabezados Baggage o W3C TraceContext (`traceparent`/`tracestate`) sin escape de saltos de línea (`\r\n`), comas o puntos y coma (`TRACE-SEC-001`), cuerpos de petición crudos o claves dinámicas de usuario registradas en atributos de Span sin límites de truncamiento (`TRACE-SEC-002`), tokens Bearer, claves de API, contraseñas y secretos registrados en tramas de trazas (`TRACE-SEC-003`), y suplantación de encabezados upstream traceparent sin validar en puntos de entrada no confiables (`TRACE-SEC-004`).
- **Auditor de Reproducción de Tickets Enterprise Kerberos / SPNEGO y Credenciales GSS-API (`KerberosGssAuditor`)**:
  Inspecciona configuraciones de Java GSS-API (`GSSContext`), JAAS `Krb5LoginModule` y Spring Security Kerberos. Detecta caché de reproducción desactivada (`rcache=none`) en `krb5.conf` o implementaciones `GSSContext.acceptSecContext()` sin verificación de replay (`KERB-SEC-001`), ausencia de autenticación mutua en contextos de seguridad SPNEGO (`KERB-SEC-002`), riesgos de delegación irrestricta de credenciales (`requestCredDeleg(true)`) sin límites S4U2Proxy (`KERB-SEC-003`), y tipos de cifrado débiles (`des-cbc-md5`, `rc4-hmac`) o tiempos de vida de ticket excesivos (> 24h) en `krb5.conf` (`KERB-SEC-004`).
- **Verificador de Integridad de Proveedores Personalizados de Java Cryptography Architecture (JCA) (`JcaProviderVerifier`)**:
  Audita registros de proveedores `java.security.Provider` personalizados, implementaciones SPI (`CipherSpi`, `SignatureSpi`, `MacSpi`) y propiedades `java.security`. Detecta registro dinámico de proveedores no verificados en posición de prioridad 1 (`Security.insertProviderAt(provider, 1)`) (`JCA-SEC-001`), falta de verificación de firma de código JAR y certificados CodeSource en runtime (`JCA-SEC-002`), comparaciones de bytes vulnerables a canales laterales de tiempo (`Arrays.equals()`) en `SignatureSpi` o `CipherSpi` en vez de `MessageDigest.isEqual()` (`JCA-SEC-003`), y generación insegura de IV/nonce mediante `java.util.Random` o constantes estáticas (`JCA-SEC-004`).

- **Verificador de Identidad de Cargas Zero-Trust SPIFFE/SPIRE y mTLS SAN (`SpiffeWorkloadVerifier`)**:
  Audita a nivel AST implementaciones personalizadas de `TrustManager`, `SSLParameters` y archivos de configuración de SPIRE Agent y Server (`.conf`, `.yaml`). Detecta omisión de validación de SPIFFE ID o aceptación de comodines SAN en conexiones mTLS (`SPIFFE-SEC-001`), almacenamiento en caché de credenciales SVID sin rotación dinámica a través de sockets Unix de Workload API (`SPIFFE-SEC-002`), evasión de audiencia en tokens JWT-SVID (`SPIFFE-SEC-003`) y caída a transporte en texto claro no cifrado ante fallos del canal SPIRE (`SPIFFE-SEC-004`).
- **Detector de Fugas Off-Heap Netty ByteBuf y Perfilador de Memoria (`NettyLeakDetector`)**:
  Audita manejadores de canal Netty, el ciclo de vida del conteo de referencias y propiedades de JVM. Detecta buffers `ByteBuf` entrantes no liberados en `ChannelInboundHandler` sin delegación a `ReferenceCountUtil.release()` o `fireChannelRead()` (`NETTY-SEC-001`), configuraciones de producción con detección de fugas desactivada `-Dio.netty.leakDetection.level=DISABLED|SIMPLE` (`NETTY-SEC-002`), asignación directa de memoria sin pool en bucles (`NETTY-SEC-003`), y riesgos de reutilización tras liberación (Use-After-Free) o doble liberación (`NETTY-SEC-004`).
- **Auditor de Aislamiento de Contexto Polyglot en GraalVM Substrate VM (`PolyglotIsolationAuditor`)**:
  Audita configuraciones de `Context.Builder` de GraalVM Polyglot en entornos multilingües (JS/TS, Python, Ruby, WASM). Detecta reflexión irrestricta y búsqueda de clases mediante `HostAccess.ALL` (`POLY-SEC-001`), concesión de privilegios excesivos al script invitado (`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`) (`POLY-SEC-002`), ausencia de límites de recursos, timeouts o cuotas de sentencias (`POLY-SEC-003`) e inyección de objetos Java del host con privilegios elevados en enlaces de scripts (`POLY-SEC-004`).
- **Verificador de Caché AOT y Preinicialización de Clases Java 25 (`AotCacheVerifier`)**:
  Audita a bajo nivel archivos de heap nativo de Project Leyden CDS / Java 25 AOT e inicializadores estáticos (`<clinit>`), campos estáticos y opciones de JVM. Detecta credenciales y claves API serializadas permanentemente en imágenes AOT (`AOT-SEC-001`), preinicialización determinista de `SecureRandom`, `Random` o UUID (`AOT-SEC-002`), captura de variables de entorno del host de compilación (`AOT-SEC-003`) y configuraciones AOT permisivas o sin verificación de integridad (`AOT-SEC-004`).
- **Verificador de Seguridad de Flujos Reactivos Jakarta REST & MicroProfile (`ReactiveStreamVerifier`)**:
  Audita canalizaciones reactivas en Project Reactor (`Flux`/`Mono`), SmallRye Mutiny (`Multi`/`Uni`), RxJava 3 y Jakarta REST SSE. Detecta emisión de eventos continuos sin contrapresión (`REAC-SEC-001`), pérdidas de contexto de seguridad y principal en saltos de schedulers (`REAC-SEC-002`), captura y supresión de excepciones de autenticación (`REAC-SEC-003`) y consumo de cuerpos de petición reactivos sin límites en vuelo (`REAC-SEC-004`).
- **Auditor de Ciclo de Vida de Claves de Módulos HSM y SunPKCS11 (`HsmKeyAuditor`)**:
  Audita archivos de configuración SunPKCS11 y código fuente Java/Kotlin para integraciones con AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM y PKCS#11 estándar. Detecta PINs en texto plano (`HSM-SEC-001`), sesiones no cerradas o reutilizadas sin sincronización entre hilos (`HSM-SEC-002`), atributos que permiten extracción de claves privadas (`CKA_EXTRACTABLE=true`, desactivación de FIPS 140) (`HSM-SEC-003`) y caídas hacia almacenes de software (`HSM-SEC-004`).
- **Auditor de Modelos Deep Learning AI/ML y Memoria de Tensores (`AimlModelAuditor`)**:
  Audita rutinas de carga de modelos ONNX Runtime, DJL, TensorFlow Java y PMML, detectando pesos no verificados (`AIML-SEC-001`), carga de operadores personalizados nativos (`AIML-SEC-002`), SSRF en repositorios remotos (`AIML-SEC-003`) y agotamiento de memoria por tensores ilimitados (`AIML-SEC-004`).
- **Validador de Migración a Criptografía Post-Cuántica (PQC) NIST FIPS (`PqcValidator`)**:
  Audita algoritmos asimétricos clásicos (RSA, ECDSA, ECDH) vulnerables al algoritmo de Shor (`PQC-SEC-001`), detecta parámetros en borrador (`PQC-SEC-002`), exige Dual-KEM híbrido (`X25519MLKEM768`) en TLS (`PQC-SEC-003`) y genera hojas de ruta de migración a NIST FIPS 203/204.
- **Firewall Continuo de Dependencias y Grafo de Alcanzabilidad VEX (`DependencyFirewall`)**:
  Correlaciona árboles de dependencias con grafos de llamadas estáticas para identificar CVEs críticos invocables (`FW-SEC-001`), nombres confusos (`FW-SEC-002`), dependencias SNAPSHOT (`FW-SEC-003`) y repositorios HTTP planos (`FW-SEC-004`), enriqueciendo VEX con `code_not_reachable`.

- **Analizador de Hilos Virtuales y Concurrencia Estructurada de Java 21 Project Loom (`VirtualThreadAnalyzer`)**:
  Analizador estático de alta precisión que audita aplicaciones Java 21+ Project Loom detectando fijación de hilos portadores en bloques `synchronized` (`LOOM-SEC-001`), fugas de memoria y contexto de seguridad en `ThreadLocal` bajo asignaciones masivas de hilos virtuales (`LOOM-SEC-002`), fallos de cancelación cooperativa y timeout en `StructuredTaskScope` (`LOOM-SEC-003`), y condiciones de carrera en colecciones mutables compartidas (`LOOM-SEC-004`).
- **Ejecutor Autónomo de Recetas de Seguridad y Refactorización Semántica OpenRewrite (`RecipeRunner`)**:
  Motor declarativo de refactorización AST que ejecuta migraciones multifichero en la transición de espacios de nombres Jakarta EE (`javax.*` a `jakarta.*`), modernizaciones de Spring Security 6 (lambda DSL y `requestMatchers`), actualización de primitivas criptográficas obsoletas (MD5/DES a SHA-256/AES-GCM), registros parametrizados y mitigaciones de OWASP XXE. Sintetiza parches unificados `.patch`, verificación simulada y remediación in situ.
- **Verificador de Seguridad de Memoria Nativa GraalVM y JNI Multiarquitectura (`NativeMemoryAuditor`)**:
  Inspecciona descriptores de imágenes nativas GraalVM (`reflect-config.json`, `jni-config.json`) en busca de tipos internos expuestos a reflexión (`GRAAL-SEC-001`), usos de la API Panama Foreign Function & Memory (FFM) en Java 22+ con reinterpretación de memoria no acotada (`FFM-SEC-001`) o uso tras liberación (UAF) de punteros fuera del heap (`FFM-SEC-002`), y puentes JNI heredados sin verificación de límites de búfer (`JNI-SEC-001`).
- **Motor de Atestación Criptográfica VEX (`VexAttestation`)**:
  Genera documentos legibles por máquina de intercambio de explotabilidad de vulnerabilidades (VEX) en formatos CycloneDX v1.5 BOM y SPDX v3.0 JSON-LD con estados estandarizados y justificaciones de mitigación. Encapsula las atestaciones en declaraciones in-toto v1.0 y firma/verifica sobres Dead Simple Signing Envelopes (DSSE v1) mediante el módulo criptográfico nativo de Node.js con pares de claves Ed25519 y ECDSA (P-256).
- **Verificación de Políticas en Tiempo de Ejecución de Sandbox WebAssembly (`WasmPolicyAuditor`)**:
  Inspecciona a bajo nivel el bytecode de binarios `.wasm` decodificando enteros LEB128, definiciones de secciones e importaciones del anfitrión. Detecta memoria lineal ilimitada (`WASM-SEC-001`), capacidades inseguras de WASI (`WASM-SEC-002`), fugas de reflexión/JNI (`WASM-SEC-003`) y carga de binarios sin verificar (`WASM-SEC-004`). Sintetiza automáticamente políticas de sandbox WASI con mínimo privilegio.
- **Bot Autónomo de Revisión de Pull Requests en CI/CD (`PrReviewer` y `PrDiffParser`)**:
  Analiza diffs unificados de git, compara los hallazgos SAST/SCA contra las líneas modificadas y particiona limpiamente las vulnerabilidades introducidas de los hallazgos preexistentes de línea base. Sintetiza cargas útiles estándar para la API de GitHub Pull Request Review con sugerencias de remediación automáticas (`\`\`\`suggestion`) impulsadas por `PatchGenerator`.
- **Caché Distribuida CI en la Nube (`DistributedCache`)**:
  Elimina el análisis AST y el seguimiento de contaminación redundantes en ejecutores de CI empresariales. Soporta almacenamiento atómico local, endpoints HTTP REST con autorización Bearer y buckets AWS S3 / Google Cloud Storage con firma nativa SigV4 sin SDKs de terceros.
- **Verificación de Exploits SAST y Sintetizador de PoCs (`PoCSynthesizer` y `ConstraintSolver`)**:
  Resuelve condiciones de bifurcación AST simbólicas a lo largo de las trazas de flujo para sintetizar activos de prueba concretos. Genera comandos `curl` listos para ejecutar, scripts de verificación en Python y test harnesses JUnit 5 que comprueban la activación del sumidero vulnerable.
- **Observabilidad de Kernel Linux con eBPF y Motor de Políticas Tetragon (`EbpfPolicyGenerator`)**:
  Correlaciona hallazgos SAST con tracepoints del kernel de Linux (`execve`, `openat`, `connect`, `mprotect`). Genera scripts `bpftrace`, manifiestos Kubernetes `TracingPolicy` de Cilium Tetragon y programas C libbpf para monitorizar y aplicar límites de llamadas al sistema en instancias JVM en ejecución.
- **Analizador Sintáctico Pratt para Kotlin 1.9/2.0+ (`KotlinParser`)**:
  Análisis sintáctico nativo de archivos Kotlin (`.kt`, `.kts`). Reconoce clases, data classes, jerarquías selladas, interfaces, companion objects, funciones de extensión, lambdas, operadores elvis (`?:`) y plantillas de cadenas (`"${untrusted}"`).
- **Subsistema de Seguridad Android y Manifiesto (`ManifestAuditor` y `AndroidSecurityRules`)**:
  Análisis estático de `AndroidManifest.xml` identificando componentes exportados no protegidos (`ANDROID-SEC-001`), deeplinks inseguros sin `autoVerify` (`ANDROID-SEC-002`), flags peligrosas de depuración/backup (`ANDROID-SEC-003`) y permisos permisivos en ContentProvider (`ANDROID-SEC-004`).
- **Trazado de Contaminación Distribuida en Microservicios (`DistributedCallGraph`)**:
  Mapea topologías de microservicios a través de interfaces Spring Cloud OpenFeign (`@FeignClient`), endpoints REST (`@RestController`), stubs gRPC y productores/consumidores de eventos (`@KafkaListener`, `@RabbitListener`, `kafkaTemplate.send()`).
- **Corpus de Fuzzing Dinámico DAST y Generador de Harnesses Jazzer (`FuzzSeedGenerator`)**:
  Conecta hallazgos estáticos SAST con fuzzers guiados por cobertura. Genera harnesses de prueba en Java para Jazzer implementando `fuzzerTestOneInput`, diccionarios de mutación AFL++ / LibFuzzer y archivos de semillas adaptados.
- **Grupo de Subprocesos Multihilo Distribuido (`WorkerPool`)**:
  Aprovecha `node:worker_threads` para la construcción paralela de AST y evaluación de reglas en múltiples núcleos de CPU. Incluye procesamiento por lotes, control de contrapresión, recuperación ante fallos y modo alternativo determinista de un solo hilo.
- **Grafo de Contaminación entre Módulos en Monorepositorios (`MonorepoGraph`)**:
  Resuelve topologías multimódulo en Maven (`<modules>`) y Gradle (`include`). Sintetiza un grafo de llamadas unificado para rastrear datos no confiables desde controladores web hasta sumideros en capas de datos.
- **Flujo de Avisos en Vivo e Instantáneas Criptográficas Fuera de Línea (`AdvisoryStream`)**:
  Integra fuentes OSV v1 y GHSA. Aplica validación SHA-256 en archivos fuera de línea para entornos aislados (air-gapped) y enriquece los hallazgos SCA con CVEs en vivo, vectores CVSS v3.1 actualizados y mitigaciones oficiales.
- **Almacén de Supresión de Línea Base SARIF (`SuppressionStore`)**:
  Mantiene almacenes `.sarif-suppressions.json` con emparejamiento de identidad de doble capa (`ruleId`, ruta de archivo y hash SHA-256 `lineHash`), evitando invalidaciones accidentales durante refactorizaciones.

</details>

---

## Capacidades Principales

1. **Cero Dependencias Externas (Zero-Dependency)**: Construido exclusivamente con módulos estándar de Node.js (`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`). Sin analizadores de terceros ni requisitos de JVM.
2. **Analizador de Hilos Virtuales Project Loom y Riesgos de Carreras de Concurrencia**: Audita aplicaciones Java 21+ detectando fijación de portadores en bloques `synchronized` (`LOOM-SEC-001`), fugas de memoria en `ThreadLocal` (`LOOM-SEC-002`), fallos en `StructuredTaskScope` (`LOOM-SEC-003`) y condiciones de carrera en colecciones mutables (`LOOM-SEC-004`).
3. **Ejecutor Autónomo de Recetas Declarativas de Seguridad OpenRewrite**: Ejecuta migraciones semánticas AST en Jakarta EE (`javax.*` -> `jakarta.*`), Spring Security 6 (lambda DSL), actualización criptográfica (MD5/DES -> SHA-256/AES-GCM), logs parametrizados y fábricas XML seguras contra XXE.
4. **Verificador de Seguridad de Memoria Nativa GraalVM y Panama FFM**: Audita descriptores de reflexión GraalVM expuestos (`GRAAL-SEC-001`), reinterpretación de memoria no acotada en Panama FFM (`FFM-SEC-001`), riesgos de uso tras liberación fuera del heap (`FFM-SEC-002`) y límites de búfer no comprobados en JNI (`JNI-SEC-001`).
5. **Motor de Atestación Criptográfica VEX**: Exporta documentos de intercambio de explotabilidad de vulnerabilidades en CycloneDX v1.5 y SPDX v3.0 firmados con sobres in-toto DSSE Ed25519/ECDSA.
6. **Verificación de Políticas de Sandbox WebAssembly (WASM)**: Inspección de binarios `.wasm` a nivel de bytecode y de la integración anfitrión en Java/Kotlin con síntesis automática de políticas WASI de mínimo privilegio.
7. **Bot Autónomo de Revisión de Pull Requests en CI/CD**: Empareja hallazgos del escáner contra líneas modificadas en git diffs, particionando vulnerabilidades nuevas de las preexistentes y sintetizando comentarios de revisión con sugerencias de código inline.
8. **Caché Distribuida CI en la Nube**: Sincroniza instantáneas de caché entre ejecutores de CI a través del sistema de archivos local, HTTP REST o AWS S3 / GCS con firma nativa SigV4.
9. **Verificación Automatizada de Exploits y Generador de PoCs**: Resuelve condiciones de ruta AST para sintetizar comandos curl ejecutables, scripts en Python y tests JUnit 5.
10. **Observabilidad eBPF de Linux y Motor de Políticas Tetragon**: Convierte hallazgos SAST en sondas bpftrace, manifiestos TracingPolicy de Cilium Tetragon y código C libbpf.
11. **Doble Analizador Sintáctico Pratt para Java y Kotlin**: Soporte de alto rendimiento para Java 8 a 21+ y Kotlin 1.9/2.0+ (records, sealed classes, pattern matching, funciones de extensión, lambdas y plantillas de string).
12. **Auditoría de Seguridad Android y Manifiesto**: Inspección estática de `AndroidManifest.xml` (componentes exportados, deeplinks autoVerify, flags de depuración) y reglas de código móvil.
13. **Trazado de Contaminación Distribuida en Microservicios**: Conecta interfaces OpenFeign, stubs gRPC y buses de mensajería Kafka/RabbitMQ para rastrear contaminación entre límites de servicio.
14. **Corpus de Fuzzing Dinámico DAST y Harnesses Jazzer**: Genera harnesses de prueba en Java para Jazzer, diccionarios de mutación AFL++ y archivos de semillas adaptados a cada sumidero.
15. **Motor de Escaneo Multihilo con Worker Pool**: Distribuye el análisis sintáctico y la evaluación de reglas entre los núcleos de la CPU con control de contrapresión.
16. **Gráfico de Contaminación entre Módulos en Monorepositorios**: Descubre la topología en Maven y Gradle rastreando el flujo de datos desde controladores hasta sumideros de datos.
17. **Flujo de Avisos en Vivo y Snapshots Criptográficos Fuera de Línea**: Integra bases de datos de vulnerabilidades OSV v1 y GHSA con verificación de integridad SHA-256.
18. **Almacén de Supresión de Línea Base SARIF**: Gestión de excepciones con resistencia al desplazamiento de líneas mediante SHA-256 lineHash y seguimiento de fechas de expiración.
19. **Análisis de Flujo de Datos Interprocedimental**: Sigue los datos no confiables a través de métodos, reasignaciones y cadenas `StringBuilder`, validando sanitizadores legítimos.
20. **12 Reglas de Seguridad OWASP 2026 Incorporadas**: Cobertura completa de los estándares de seguridad modernos con vectores de puntuación FIRST CVSS v3.1.
21. **Motor SCA para Múltiples Manifiestos**: Análisis de Maven `pom.xml` con interpolación recursiva de propiedades y manifiestos de Gradle.
22. **Caché Incremental Persistente SHA-256**: Acelera los escaneos en monorepositorios empresariales omitiendo archivos no modificados.
23. **Generador Automatizado de Parches de Remediación**: Exporta parches en formato Unified Diff (`.patch`) o aplica correcciones directamente en el código fuente con `--remediate`.
24. **Demonio Language Server Protocol (LSP v3.17)**: Proporciona diagnósticos en tiempo real y correcciones interactivas para IntelliJ, VS Code y Eclipse.
25. **Cero Falsos Positivos Garantizados**: 100% de tasa de detección en muestras vulnerables y 0% de falsos positivos en código seguro comprobado mecánicamente.
26. **Auditor de Modelos Deep Learning AI/ML y Memoria de Tensores**: Audita rutinas de carga de modelos ONNX Runtime, DJL, TensorFlow Java y PMML (`AIML-SEC-001` a `AIML-SEC-004`).
27. **Validador de Migración a Criptografía Post-Cuántica (PQC) NIST FIPS**: Audita algoritmos asimétricos clásicos frente a Shor (`PQC-SEC-001`), Dual-KEM híbrido (`PQC-SEC-003`) y genera hojas de ruta FIPS 203/204.
28. **Firewall Continuo de Dependencias y Grafo de Alcanzabilidad VEX**: Analiza alcanzabilidad de CVEs críticos (`FW-SEC-001`), typosquatting (`FW-SEC-002`) y genera justificaciones VEX automáticas.
29. **Verificador de Caché AOT y Preinicialización Project Leyden**: Audita Project Leyden CDS / Java 25 AOT heap archives y bloques `<clinit>` en busca de secretos fijos (`AOT-SEC-001`), PRNG preinicializados (`AOT-SEC-002`), captura de estado dinámico (`AOT-SEC-003`) y configuraciones inseguras (`AOT-SEC-004`).
30. **Verificador de Flujos Reactivos de Seguridad Jakarta REST & MicroProfile**: Audita flujos reactivos (Reactor, Mutiny, RxJava, SSE) en busca de DoS sin contrapresión (`REAC-SEC-001`), fugas de contexto de seguridad (`REAC-SEC-002`), supresión de excepciones (`REAC-SEC-003`) e ingesta no limitada (`REAC-SEC-004`).
31. **Auditor de Ciclo de Vida de Claves de Módulos HSM y SunPKCS11**: Audita integraciones Cloud HSM y SunPKCS11 detectando PINs en texto plano (`HSM-SEC-001`), sesiones inseguras (`HSM-SEC-002`), atributos extractables (`HSM-SEC-003`) y caídas a software (`HSM-SEC-004`).
32. **Verificador de Identidad de Cargas Zero-Trust SPIFFE/SPIRE y mTLS SAN**: Audita implementaciones personalizadas de TrustManager y configuración de SPIRE en busca de omisión de SPIFFE ID (`SPIFFE-SEC-001`), almacenamiento estático de SVID sin rotación dinámica (`SPIFFE-SEC-002`), evasión de audiencia en JWT-SVID (`SPIFFE-SEC-003`) y caída a texto claro (`SPIFFE-SEC-004`).
33. **Detector de Fugas Off-Heap Netty ByteBuf y Perfilador de Memoria**: Audita manejadores Netty detectando buffers entrantes no liberados (`NETTY-SEC-001`), desactivación de niveles de detección de fugas en producción (`NETTY-SEC-002`), asignación directa masiva en bucles (`NETTY-SEC-003`) y doble liberación o Use-After-Free (`NETTY-SEC-004`).
34. **Auditor de Aislamiento de Contexto Polyglot en GraalVM Substrate VM**: Inspecciona configuraciones Polyglot en busca de reflexión irrestricta con HostAccess.ALL (`POLY-SEC-001`), privilegios excesivos al script (`allowAllAccess` y acceso nativo) (`POLY-SEC-002`), ausencia de límites y timeouts (`POLY-SEC-003`) e inyección de objetos Java privilegiados en enlaces (`POLY-SEC-004`).
35. **Correlador de Contaminación de Trazabilidad Distribuida W3C TraceContext y Baggage**: Audita la inyección de cabeceras Baggage sin escapar (`TRACE-SEC-001`), DoS por desbordamiento de memoria en atributos de span (`TRACE-SEC-002`), fuga de credenciales sensibles en atributos de trazas (`TRACE-SEC-003`), y falsificación upstream de traceparent (`TRACE-SEC-004`).
36. **Auditor de Reproducción de Tickets Enterprise Kerberos / SPNEGO y Credenciales GSS-API**: Inspecciona desactivación de replay cache (`KERB-SEC-001`), falta de autenticación mutua SPNEGO (`KERB-SEC-002`), delegación irrestricta de credenciales (`KERB-SEC-003`), y algoritmos débiles con tiempos excesivos en krb5.conf (`KERB-SEC-004`).
37. **Verificador de Integridad de Proveedores Personalizados JCA**: Audita secuestro de posición 1 de proveedores (`JCA-SEC-001`), omisión de firma de código JAR (`JCA-SEC-002`), canales laterales de tiempo en motores SPI (`JCA-SEC-003`), y generación insegura de IV/Nonce en CipherSpi (`JCA-SEC-004`).
38. **Verificador de Eventos Personalizados y Fugas de Telemetría Sensible de Java Flight Recorder (JFR)**: Audita emisores de eventos personalizados OpenJDK JFR y perfiles `.jfc` para detectar fugas de credenciales y PII (`JFR-SEC-001`), asignaciones no acotadas de búfer bajo alta concurrencia (`JFR-SEC-002`), disparadores JMX no autenticados (`JFR-SEC-003`) y perfiles JFC inseguros (`JFR-SEC-004`).
39. **Auditor de Vinculación de Tokens DPoP y Prueba de Posesión Mutual-TLS (MTLS PoP) para OIDC / OAuth 2.1 Empresarial**: Audita implementaciones Spring Security OAuth2 y Nimbus SDK frente a falta de vinculación de tokens en endpoints DPoP/MTLS (`OAUTH-SEC-001`), repetición de pruebas DPoP (`OAUTH-SEC-002`), inyección de código de autorización y PKCE inseguro (`OAUTH-SEC-003`) y transmisión en texto claro (`OAUTH-SEC-004`).
40. **Verificador de Seguridad de Puesta a Cero de Secretos Estáticos (Zeroization) y Barrido de Heap de JVM**: Audita uso de `String` inmutable para contraseñas y claves (`ZERO-SEC-001`), omisión de puesta a cero con `Arrays.fill(..., 0)` en bloques `finally` (`ZERO-SEC-002`), persistencia estática de secretos (`ZERO-SEC-003`) y fugas por conversión a String o registro en logs (`ZERO-SEC-004`).
41. **Verificador Criptográfico OpenPGP y Blindaje Separado Bouncy Castle**: Audita firmas OpenPGP detectando subclaves revocadas/expiradas (`PGP-SEC-001`), algoritmos MD5/SHA-1 débiles (`PGP-SEC-002`), integridad de llaveros (`PGP-SEC-003`) y contrabando en flujos ASCII Armored (`PGP-SEC-004`).
42. **Auditor de Límites JNI y Seguridad de Punteros Directos**: Audita métodos nativos y llamadas C/C++ frente a aritmética de punteros sin verificar (`JNI-SEC-001`), fugas por omisión de liberación de búferes críticos (`JNI-SEC-002`), excepciones JNI no comprobadas (`JNI-SEC-003`) y carga de librerías no confiables (`JNI-SEC-004`).
43. **Verificador de Obsolescencia de Java Security Manager y Arquitectura SM-Free**: Audita llamadas obsoletas a `System.setSecurityManager()` y `AccessController` (`SM-MIG-001`), evasiones en SecurityManager personalizado (`SM-SEC-002`), deficiencias de SM en proceso (`SM-SEC-003`) y sintetiza recetas OpenRewrite (`SM-SEC-004`).
44. **Auditor de Java HTTP/2 & HTTP/3 Rapid Reset y DoS de Multiplexación**: Detecta ataques Rapid Reset (CVE-2023-44487) (`H2-SEC-001`), flujos concurrentes no acotados (`H2-SEC-002`), bombas de descompresión HPACK (`H2-SEC-003`) e inundación de tramas CONTINUATION (`H2-SEC-004`).
45. **Verificador de Jakarta JSON Processing (JSON-P) & JSON-B con Recursión Infinita**: Detecta agotamiento de pila por deserialización recursiva (`JSON-SEC-001`), falta de StreamReadConstraints (`JSON-SEC-002`), RCE por tipado polimórfico (`JSON-SEC-003`) y agotamiento de CPU por BigDecimal (`JSON-SEC-004`).
46. **Auditor de Credenciales Cloud SDK AWS v2 & Azure Identity IMDSv1 SSRF**: Audita retorno a EC2 IMDSv1 (`CLOUD-SEC-001`), falta de externalId en AssumeRole (`CLOUD-SEC-002`), persistencia de tokens temporales STS (`CLOUD-SEC-003`) y cadenas de credenciales permisivas (`CLOUD-SEC-004`).
47. **Auditor de Enrutamiento de Mensajes Apache Pulsar y RabbitMQ AMQP e Inyección en DLQ**: Audita inyección de routing keys (`AMQP-SEC-001`), bucles infinitos de poison pill en DLQ (`AMQP-SEC-002`), cargas sin cifrar en mensajería multinquilino (`AMQP-SEC-003`) y conexiones no cifradas a brokers (`AMQP-SEC-004`).
48. **Verificador de Manipulación de Claves Privadas Cifradas JCE y KeyStore PKCS#12**: Audita algoritmos PBE débiles (`KEYSTORE-SEC-001`), omisión de MAC en KeyStore PKCS#12 (`KEYSTORE-SEC-002`), contraseñas codificadas en código (`KEYSTORE-SEC-003`) e instancias PasswordProtection no destruidas (`KEYSTORE-SEC-004`).
49. **Verificador de Denegación de Servicio (DoS) por Recursión y Reflexión en gRPC Java**: Audita tamaño máximo de mensaje no acotado (`GRPC-SEC-001`), reflexión de servidor habilitada en producción (`GRPC-SEC-002`), ausencia de plazos RPC (`GRPC-SEC-003`) e inyección de encabezados de metadatos (`GRPC-SEC-004`).
50. **Auditor de Exposición de Métricas Prometheus y Exfiltración de Volcados de Heap en Spring Boot Actuator y Micrometer**: Audita endpoints de Actuator y métricas de Micrometer para detectar exposición irrestricta de `/actuator/heapdump` filtrando contraseñas y claves (`ACTUATOR-SEC-001`), endpoints sin autenticar en interfaces web públicas (`ACTUATOR-SEC-002`), fugas de propiedades de entorno mediante `/actuator/env` sin enmascaramiento (`ACTUATOR-SEC-003`), y explosión de cardinalidad de métricas Prometheus mediante etiquetas de usuario/IP sin límites (`ACTUATOR-SEC-004`).
51. **Verificador de Condiciones de Carrera en Bloqueos Distribuidos Reactivos e Inyección de Comandos en Redis / Lettuce y Redisson**: Audita Jedis, Lettuce, Redisson y Spring Data Redis para inyección de comandos vía concatenación en `eval()`/`execute()` (`REDIS-SEC-001`), carreras por expiración de TTL de bloqueos distribuidos sin renovación automática ni bloques `finally` (`REDIS-SEC-002`), transporte en texto plano (`redis://` sin SSL) (`REDIS-SEC-003`), y crecimiento descontrolado de búferes reactivos o escaneos comodín de claves (`REDIS-SEC-004`).
52. **Verificador de Ejecución Remota de Código y Filtros de Serialización en Apache Dubbo y Hessian2 RPC**: Audita Apache Dubbo y el protocolo Hessian2 por ausencia de filtros de serialización `SerializableClassChecker` permitiendo RCE (`DUBBO-SEC-001`), interfaces de gestión QOS o telnet expuestas sin autenticación aceptando tráfico externo (`DUBBO-SEC-002`), manipulación de invocación genérica por reflexión (`GenericService.$invoke`) (`DUBBO-SEC-003`), y coordinación sin autenticación ni cifrado con registros ZooKeeper/Nacos (`DUBBO-SEC-004`).
53. **Verificador de HashiCorp Vault y Motor de Secretos Transit**: Audita Spring Cloud Vault y BetterCloud Vault para detectar tokens raíz codificados (`VAULT-SEC-001`), ausencia de listeners de renovación de arrendamientos (`VAULT-SEC-002`), registro en claro de operaciones transit (`VAULT-SEC-003`), y verificación SSL deshabilitada (`VAULT-SEC-004`).
54. **Auditor de Inyección CQL en Apache Cassandra y ScyllaDB**: Audita DataStax Java Driver y Spring Data Cassandra por inyección CQL en `SimpleStatement` (`CASS-SEC-001`), DoS de clúster completo por `ALLOW FILTERING` (`CASS-SEC-002`), falta de TLS hacia nodos (`CASS-SEC-003`), y agotamiento de memoria por conjuntos de resultados sin paginar (`CASS-SEC-004`).
55. **Verificador de Secuestro de Sesiones en Apache Shiro y Spring Security**: Audita Apache Shiro y Spring Session por claves AES RememberMe codificadas (`SHIRO-SEC-001`), vulnerabilidades de fijación de sesión (`SHIRO-SEC-002`), evasión por recorrido de rutas URL (`SHIRO-SEC-003`), y ausencia de banderas de seguridad en cookies (`SHIRO-SEC-004`).
56. **Verificador de Descubrimiento de Servicios en Netflix Eureka y Spring Cloud Consul**: Audita registros de servicios por registro sin autenticación (`EUREKA-SEC-001`), latidos HTTP en texto plano sin mTLS (`EUREKA-SEC-002`), envenenamiento de enrutamiento mediante inyección de metadatos de instancia (`EUREKA-SEC-003`), y búsquedas DNS SRV sin validar (`EUREKA-SEC-004`).
57. **Auditor de Fallbacks de Disyuntores Resilience4j e Hystrix**: Audita configuraciones de disyuntores por supresión silenciosa de excepciones en fallbacks evadiendo autorización (`RESIL-SEC-001`), capacidad ilimitada de colas en pools de hilos bulkhead (`RESIL-SEC-002`), entrada de usuario dinámica en etiquetas de métricas (`RESIL-SEC-003`), y ausencia de jitter aleatorizado en reintentos (`RESIL-SEC-004`).
58. **Verificador de Sandboxing de Plantillas Apache Velocity y FreeMarker**: Audita motores de plantillas por inyección de plantillas en servidor (SSTI) mediante evaluación dinámica (`TEMPLATE-SEC-001`), ejecución reflexiva insegura `TemplateClassResolver` (`TEMPLATE-SEC-002`), recorrido de rutas en cargadores de recursos (`TEMPLATE-SEC-003`), y escape automático desactivado (`TEMPLATE-SEC-004`).
59. **Auditor de Inyección de Rutas en Apache Camel y Spring Integration**: Audita flujos de integración empresarial por inyección dinámica de rutas en listas de destinatarios (`CAMEL-SEC-001`), manipulación de cabeceras de hoja de ruta (`CAMEL-SEC-002`), deserialización insegura al desserializar (`CAMEL-SEC-003`), y endpoints de broker en texto plano (`CAMEL-SEC-004`).
60. **Verificador de Tokens OIDC en Micronaut Security y Keycloak**: Audita resolutores de tokens y adaptadores Keycloak por evasión de expiración por desvío de reloj (`OIDC-SEC-001`), aceptación del algoritmo JWS `'none'` (`OIDC-SEC-002`), rotación insegura de tokens de refresco (`OIDC-SEC-003`), y políticas CORS permisivas en callbacks (`OIDC-SEC-004`).
61. **Verificador de Inyección de Consultas Lucene en Apache Solr y Elasticsearch**: Audita clientes de búsqueda por inyección cruda de sintaxis Lucene (`SOLR-SEC-001`), RCE por puntuación dinámica con scripts Painless (`SOLR-SEC-002`), DoS de memoria por paginación profunda sin límites (`SOLR-SEC-003`), y transporte de clúster de búsqueda en texto plano (`SOLR-SEC-004`).
62. **Auditor de Manipulación de Estado en Flujos de Trabajo Temporal y Camunda BPMN**: Audita definiciones de flujos y clientes de ejecución por inyección dinámica de señales y consultas (`WORKFLOW-SEC-001`), transporte de clúster sin autenticación ni mTLS (`WORKFLOW-SEC-002`), DoS por bucles de cardinalidad de eventos en historial (`WORKFLOW-SEC-003`), y deserialización no confiable de `DataConverter` (`WORKFLOW-SEC-004`).
63. **Verificador de Redes de Datos en Memoria (IMDG) Apache Ignite y Hazelcast**: Audita mallas de cómputo y cachés distribuidas por RCE en carga de clases entre pares (`IMDG-SEC-001`), falta de cifrado TLS en tránsito (`IMDG-SEC-002`), credenciales de clúster codificadas (`IMDG-SEC-003`), y consolas de gestión sin autenticación (`IMDG-SEC-004`).
64. **Auditor de Inyección de Consultas de Grafos Neo4j y Apache TinkerPop Gremlin**: Audita clientes de bases de datos de grafos por inyección cruda en Cypher/Gremlin (`GRAPH-SEC-001`), DoS por profundidad ilimitada en recorridos de longitud variable (`GRAPH-SEC-002`), ausencia de cifrado TLS en el protocolo Bolt (`GRAPH-SEC-003`), y procedimientos APOC sin restricciones (`GRAPH-SEC-004`).
65. **Auditor de Deserialización de Almacenes de Estado en Apache Flink y Spark Streaming**: Audita backends de estado en streaming por serialización genérica/Kryo insegura (`STREAM-SEC-001`), puntos de control (checkpoints/savepoints) sin cifrar en almacenamiento distribuido (`STREAM-SEC-002`), inyección en evolución de estado y migración de esquemas (`STREAM-SEC-003`), y DoS por consumo ilimitado de memoria nativa off-heap en RocksDB (`STREAM-SEC-004`).
66. **Auditor de Exfiltración por URL Prefirmadas en MinIO y AWS S3 Java SDK**: Audita clientes de almacenamiento de objetos S3 por expiración excesiva de URLs prefirmadas (`S3-SEC-001`), asignación de ACLs públicas predefinidas (`S3-SEC-002`), falta de cifrado obligatorio en el servidor (`S3-SEC-003`), y recorrido de rutas en claves de objetos sin validar (`S3-SEC-004`).
67. **Verificador de Píldoras Venenosas en Colas de Mensajes No Entregados (DLQ) de Apache Pulsar y RabbitMQ**: Audita consumidores de mensajes por bucles infinitos de reenvío de píldoras venenosas (`QUEUE-SEC-001`), falta de límites de retención en DLQ con agotamiento de almacenamiento del broker (`QUEUE-SEC-002`), tormentas de reproducción sin deduplicación (`QUEUE-SEC-003`), y reenvío sin cifrar de cargas sensibles hacia DLQs (`QUEUE-SEC-004`).
68. **Auditor de Filtros de Ruta y Contrabando de Cabeceras en Envoy y Spring Cloud Gateway**: Audita rutas de Spring Cloud Gateway y configuraciones del plano de control Java de Envoy por inyección dinámica de URI de ruta (`GATEWAY-SEC-001`), contrabando de cabeceras HTTP hop-by-hop y reenvío no confiable de `X-Forwarded-*` (`GATEWAY-SEC-002`), ausencia de filtros `RequestRateLimiter` (`GATEWAY-SEC-003`), y reflexión comodín de origen CORS (`GATEWAY-SEC-004`).
69. **Verificador de Quarkus y Helidon MicroProfile Fault Tolerance**: Audita configuraciones `@Fallback`, `@Bulkhead`, `@Retry` y `@CircuitBreaker` por objetivos fallback faltantes y fuga de excepciones crudas (`FAULT-SEC-001`), colas de espera de mamparos ilimitadas (`FAULT-SEC-002`), reintentos infinitos o falta de `abortOn` en métodos de seguridad (`FAULT-SEC-003`), e inyección dinámica de cardinalidad en etiquetas de disyuntores (`FAULT-SEC-004`).
70. **Auditor de Bloqueos Distribuidos e Inyección en Caché de Apache Geode y GemFire**: Audita consultas, consolas de gestión y bloqueos de Geode/GemFire por inyección OQL por concatenación (`GEODE-SEC-001`), exposición JMX sin autenticar (`GEODE-SEC-002`), ausencia de SSL/TLS entre clúster, locator y servidor (`GEODE-SEC-003`), y arrendamientos de bloqueos distribuidos sin restricción (`GEODE-SEC-004`).
71. **Auditor de Orquestación Apache Airflow y Dagster**: Audita clientes Apache Airflow Java SDK y Dagster por inyección dinámica de configuración de ejecución de DAG (`DAG-SEC-001`), APIs experimentales obsoletas y transporte de autenticación en texto claro (`DAG-SEC-002`), deserialización XCom (`DAG-SEC-003`), y disparadores por lotes de DAG ilimitados (`DAG-SEC-004`).
72. **Auditor de Consultas OLAP Apache Druid y ClickHouse**: Audita controladores JDBC de Druid SQL y ClickHouse por concatenación SQL dinámica (`OLAP-SEC-001`), escaneos de lotes vectoriales ilimitados (`OLAP-SEC-002`), exposición de coordinadores sin autenticar (`OLAP-SEC-003`), y transporte en texto claro (`OLAP-SEC-004`).
73. **Auditor de Seguridad de Tokenizadores OpenSearch y Apache Lucene**: Audita tokenizadores y complementos personalizados de Lucene/OpenSearch por patrones ReDoS polinomiales (`SEARCH-SEC-005`), asignaciones ilimitadas de búferes de matrices de bytes (`SEARCH-SEC-006`), escapes de plugins de Java Security Manager (`SEARCH-SEC-007`), y transporte de clúster sin autenticar (`SEARCH-SEC-008`).
74. **Auditor de Instrumentación de Agentes APM Apache Pinpoint y SkyWalking**: Audita instrumentaciones `ByteBuddy` y `ClassFileTransformer` por inyección de bytecode bootstrap (`APM-SEC-001`), adjuntado de agentes sin firma (`APM-SEC-002`), secretos sin enmascarar en spans de trazas (`APM-SEC-003`), y endpoints de colectores sin autenticación (`APM-SEC-004`).
75. **Verificador de Seguridad del Motor de Consultas Distribuidas Presto y Trino**: Audita integraciones `ClientSession` y JDBC de Trino/Presto por inyección de propiedades de sesión (`TRINO-SEC-001`), interpolación SQL dinámica de catálogos (`TRINO-SEC-002`), endpoints HTTP del coordinador sin autenticación (`TRINO-SEC-003`), y límites de memoria de consulta sin restricción (`TRINO-SEC-004`).
76. **Verificador de Seguridad de Brokers y Clientes MQTT Eclipse Mosquitto y HiveMQ**: Audita clientes MQTT Java de Paho y HiveMQ y configuraciones de brokers por inyección dinámica de filtros de tópicos (`MQTT-SEC-001`), agotamiento de colas de sesión persistente (`MQTT-SEC-002`), conexiones en texto plano `tcp://` puerto 1883 (`MQTT-SEC-003`), y cargas de mensajes multinquilino sin autenticación (`MQTT-SEC-004`).

---

## Instalación y Comandos CLI

### Instalación Autónoma
```bash
# Clonar el repositorio
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore

# Enlazar la CLI globalmente (opcional)
npm link
```

### Comandos CLI y Ejemplos de Ejecución

```bash
# 1. Escaneo estándar del proyecto completo (SAST y SCA)
node bin/cli.mjs ./src

# 2. Escaneo multihilo con caché incremental
node bin/cli.mjs . --threads 8 --cache

# 3. Trazado de contaminación distribuida en microservicios
node bin/cli.mjs . --microservices

# 4. Generación de corpus DAST y harnesses Jazzer
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. Análisis de contaminación entre módulos en monorepositorio
node bin/cli.mjs . --monorepo

# 6. Enriquecimiento con flujo de avisos en vivo (con validación SHA-256)
node bin/cli.mjs . --advisory-file advisories.json

# 7. Auditoría con almacén de supresión de línea base SARIF
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. Registro de una nueva supresión con justificación
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "Consulta analítica en VPC privada"

# 9. Generación de parches de remediación automatizados
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. Remediación directa in situ en el código fuente
node bin/cli.mjs ./src --remediate

# 11. Demonio Language Server Protocol (LSP v3.17) sobre Stdio
node bin/cli.mjs --lsp

# 12. Sincronización de caché CI distribuida con S3 o HTTP
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. Exportación de PoCs de verificación y harnesses de prueba
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. Exportación de sondas eBPF y políticas Cilium Tetragon
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. Exportación de atestación VEX CycloneDX v1.5 firmada con in-toto
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. Verificación de runtime de sandbox WebAssembly y políticas WASI
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. Bot autónomo de revisión de Pull Requests en CI/CD sobre Git diff
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. Auditar hilos virtuales Project Loom para fijación de portadores y carreras
node bin/cli.mjs ./src --audit-loom

# 19. Ejecutar migración de recetas de seguridad OpenRewrite y exportar parche
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. Auditar descriptores de reflexión GraalVM, Panama FFM y seguridad JNI
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. Auditar modelos deep learning AI/ML, operadores personalizados y memoria
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. Auditar preparación criptográfica post-cuántica y generar plan de migración
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. Ejecutar firewall continuo de dependencias y análisis de alcanzabilidad
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. Auditar preinicialización de caché AOT Project Leyden y opciones de JVM
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. Auditar flujos reactivos Jakarta REST & MicroProfile y eventos SSE
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. Auditar configuración SunPKCS11 de módulos HSM y ciclo de vida de claves
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. Auditar identidades de carga Zero-Trust SPIFFE/SPIRE y certificados mTLS
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. Auditar conteo de referencias Netty ByteBuf y fugas de memoria off-heap
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. Auditar aislamiento de scripts Polyglot en GraalVM y privilegios del sandbox
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. Auditar trazabilidad distribuida OpenTelemetry y propagación W3C baggage
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. Auditar autenticación mutua Kerberos GSS-API y detección de ticket replay
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. Auditar integridad de proveedores personalizados de Java Cryptography Architecture (JCA)
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. Auditar eventos personalizados y perfiles .jfc de Java Flight Recorder (JFR)
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. Auditar prueba de posesión DPoP y vinculación de tokens MTLS en OAuth 2.1 / OIDC
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. Auditar puesta a cero de secretos estáticos e higiene de memoria
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json


# 36. Auditoría OpenPGP e integridad de llaveros
node bin/cli.mjs ./src --audit-pgp --pgp-report pgp-report.json --pgp-keyring ./secring.gpg

# 37. Auditoría de límites JNI y seguridad de punteros
node bin/cli.mjs ./src --audit-jni --jni-report jni-report.json

# 38. Auditoría de SecurityManager y receta OpenRewrite
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. Auditoría de HTTP/2 Rapid Reset y multiplexación de flujos
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. Auditoría de recursión de análisis y bombas de parser en Jakarta JSON
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. Auditoría de credenciales Cloud SDK y retorno a IMDSv1 SSRF
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. Auditoría de profundidad de consultas GraphQL Java y Netflix DGS
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. Verificación de inyección SQL reactiva y pool de conexiones R2DBC
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. Verificación de inyección de trazas distribuidas Zipkin y Jaeger B3
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. Auditoría de enrutamiento de mensajes Apache Pulsar y RabbitMQ AMQP
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. Auditoría de manipulación de KeyStore PKCS#12 y JCE
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. Auditoría de denegación de servicio (DoS) y reflexión en gRPC Java
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. Auditar exposición de volcados de heap y DoS de métricas en Spring Boot Actuator
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. Auditar condiciones de carrera en bloqueos distribuidos e inyección de comandos en Redis
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. Auditar filtros de serialización y puertos QOS expuestos en Apache Dubbo RPC
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. Auditar revocación de tokens, renovación de arrendamientos y fugas transit en HashiCorp Vault
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. Auditar inyección CQL, ALLOW FILTERING y escaneos sin paginar en Apache Cassandra y ScyllaDB
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. Auditar fijación de sesión y deserialización RememberMe en Apache Shiro y Spring Security
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. Auditar descubrimiento de servicios y endpoints en texto plano en Netflix Eureka y Spring Cloud Consul
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. Auditar supresión de excepciones en fallbacks y DoS de pools de hilos en Resilience4j e Hystrix
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. Auditar inyección de plantillas (SSTI) y recorrido de rutas en Apache Velocity y FreeMarker
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. Auditar inyección dinámica de rutas y manipulación de cabeceras en Apache Camel y Spring Integration
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. Auditar reproducción de tokens OIDC y evasión de desvío de reloj en Micronaut Security y Keycloak
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. Auditar inyección de consultas Lucene y RCE por script score en Apache Solr y Elasticsearch
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. Auditar inyección de señales y DoS en flujo de trabajo Temporal & Camunda
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. Auditar RCE y falta de TLS en Apache Ignite & Hazelcast IMDG
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. Auditar inyección Cypher/Gremlin y bombas de recorrido en Neo4j & Gremlin
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. Auditar deserialización de estado y puntos de control en Apache Flink y Spark Streaming
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. Auditar expiración de URL prefirmadas y ACLs de objeto en MinIO y AWS S3
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. Auditar reenvío de píldoras venenosas en DLQ y tormentas de reproducción en Apache Pulsar y RabbitMQ
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. Auditar rutas dinámicas, contrabando de cabeceras y CORS en Envoy y Spring Cloud Gateway
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. Auditar fallbacks, mamparos y amplificación de reintentos en MicroProfile Fault Tolerance
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. Auditar inyección OQL, exposición JMX, TLS y bloqueos distribuidos en Apache Geode y GemFire
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. Auditar envenenamiento de esquemas, changelogs en texto plano y almacenes sin límite en Apache Kafka Streams
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. Auditar inyección SQL, límites skip/retry sin acotar y fugas de credenciales en Spring y Jakarta Batch
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. Auditar credenciales estáticas, recorrido de rutas y escaneos OOM en Apache Iceberg y Delta Lake
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. Auditar inyección dinámica de DAG, deserialización XCom y agotamiento de pool de hilos en Apache Airflow y Dagster
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. Auditar concatenación SQL dinámica, DoS de escaneo vectorial y TLS en Apache Druid y ClickHouse JDBC
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. Auditar ReDoS en tokenizadores personalizados, asignación de búferes de bytes y escapes de sandbox en OpenSearch y Lucene
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. Auditar instrumentación de bytecode, firmas JAR y telemetría de spans en Apache Pinpoint y SkyWalking APM
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. Auditar inyección de propiedades de sesión, interpolación SQL de catálogos y límites de memoria en Presto y Trino
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. Auditar inyección de tópicos, colas de sesión offline y TLS de broker en Eclipse Mosquitto y HiveMQ MQTT
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## API Programática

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

// 1. Escaneo multihilo concurrente (WorkerPool)
const asyncResult = await scanProjectAsync('./mi-monorepositorio', {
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
console.log(`Escaneo completado en ${asyncResult.scanTimeMs}ms con ${asyncResult.findings.length} hallazgos`);

// 2. Atestación Criptográfica VEX (CycloneDX y DSSE in-toto)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'mi-microservicio',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`Estado de verificación de atestación VEX: ${isVerified.valid}`);

// 3. Verificación de Políticas de Runtime de WebAssembly (.wasm)
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensiones/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. Bot Autónomo de Revisión de Pull Requests en CI/CD
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`Veredicto de PR: ${prReviewResult.event} (${prReviewResult.introduced.length} introducidas)`);

// 5. Sincronización de Caché Distribuida CI (AWS S3 SigV4 o HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. Síntesis Automatizada de PoCs de Verificación y Tests JUnit 5
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. Generación de Sondas Linux eBPF bpftrace y Políticas Cilium Tetragon
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Auditoría de hilos virtuales Java 21 Project Loom y carreras de concurrencia
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`Hallazgos de concurrencia en hilos virtuales: ${loomFindings.length}`);

// 9. Refactorización semántica OpenRewrite (migración Jakarta, Spring 6, criptografía)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`Modificaciones OpenRewrite: ${rewriteOutcome.totalChanges} en ${rewriteOutcome.filesModified} archivos`);

// 10. Auditoría de seguridad de memoria GraalVM Native Image y Panama FFM
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. Auditoría de carga de modelos deep learning AI/ML y tensores
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. Validación de migración a criptografía post-cuántica (PQC) NIST FIPS
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. Firewall continuo de dependencias y alcanzabilidad VEX
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`Estado del firewall de dependencias: ${firewallOutcome.verdict} (${firewallOutcome.summary.reachableVulnerabilities} CVEs alcanzables)`);

// 14. Auditoría de preinicialización y caché AOT Java 25 Project Leyden
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Verificación de flujos reactivos de seguridad Jakarta REST & MicroProfile
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. Auditoría de ciclo de vida de claves nativas de módulos HSM y SunPKCS11
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. Verificación de identidad de cargas Zero-Trust SPIFFE/SPIRE y mTLS SAN
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Auditoría de fugas off-heap Netty ByteBuf y perfilador de memoria
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. Auditoría de aislamiento de scripts invitados Polyglot en GraalVM
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. Auditoría de contaminación W3C TraceContext y Baggage en trazabilidad distribuida
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. Auditoría de autenticación mutua y replay en Kerberos / SPNEGO
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Auditoría de integridad de proveedores de seguridad personalizados JCA
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. Eventos personalizados y telemetría sensible en Java Flight Recorder (JFR)
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. Prueba de posesión DPoP y vinculación de tokens MTLS en OAuth 2.1 / OIDC
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. Puesta a cero de secretos estáticos y barrido de memoria de la JVM
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Auditoría de firmas e integridad de llaveros OpenPGP con Bouncy Castle
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Auditoría de fronteras Java Native Interface (JNI) y seguridad de punteros
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Obsolescencia de Java Security Manager y migración moderna libre de SM
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');

// 29. Auditoría de Java HTTP/2 & HTTP/3 Rapid Reset y multiplexación
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Verificación de recursión infinita y bombas en Jakarta JSON Processing
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Auditoría de credenciales Cloud SDK e IMDSv1 SSRF
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Auditoría de enrutamiento de mensajes AMQP y DLQ
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Verificación de manipulación de KeyStore PKCS#12 y JCE
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. Verificación de denegación de servicio (DoS) en gRPC Java
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Auditoría de exposición de métricas en Spring Boot Actuator y Micrometer
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Auditoría de bloqueos distribuidos e inyección de comandos en Redis
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Auditoría de filtros de serialización en Apache Dubbo y Hessian2
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. Auditoría de revocación de tokens de HashiCorp Vault y fugas de texto sin formato
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Auditoría de inyección CQL de Cassandra y ScyllaDB y ALLOW FILTERING
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Auditoría de secuestro de sesiones de Apache Shiro y Spring Security
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Auditoría de descubrimiento de servicios Netflix Eureka y Spring Cloud Consul
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Auditoría de seguridad de disyuntor Resilience4j y Hystrix
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Auditoría de seguridad de plantillas Apache Velocity y FreeMarker
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Auditoría de seguridad de rutas y cabeceras en Apache Camel y Spring Integration
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Verificación de tokens OIDC en Micronaut Security y Keycloak
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Auditoría de inyección de consultas Lucene en Apache Solr y Elasticsearch
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Auditoría de manipulación de estado e inyección de señales en flujos Temporal y Camunda BPMN
const workflowAuditor = new WorkflowSecurityAuditor();
const workflowFindings = workflowAuditor.auditFile('./src/OrderWorkflow.java');
workflowAuditor.exportWorkflowReport(workflowFindings, './workflow-audit.json');

// 48. Verificación de ejecución remota de código en Apache Ignite y Hazelcast IMDG
const imdgVerifier = new ImdgSecurityVerifier();
const imdgFindings = imdgVerifier.auditFile('./src/IgniteClusterConfig.java');
imdgVerifier.exportImdgReport(imdgFindings, './imdg-audit.json');

// 49. Auditoría de inyección de consultas de grafos en Neo4j y Apache TinkerPop Gremlin
const graphAuditor = new GraphSecurityAuditor();
const graphFindings = graphAuditor.auditFile('./src/GraphRepository.java');
graphAuditor.exportGraphReport(graphFindings, './graph-audit.json');

// 50. Auditoría de rutas y contrabando de cabeceras en Envoy y Spring Cloud Gateway
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 51. Auditoría de fallbacks, mamparos y reintentos en MicroProfile Fault Tolerance
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 52. Auditoría de inyección OQL, JMX, TLS y bloqueos distribuidos en Apache Geode y GemFire
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 53. Auditoría de instrumentación de bytecode y fugas de telemetría en Apache Pinpoint y SkyWalking APM
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 54. Auditoría de inyección de propiedades de sesión y seguridad de memoria de consultas en Presto y Trino
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 55. Auditoría de inyección de tópicos y seguridad de broker en clientes MQTT Eclipse Mosquitto y HiveMQ
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');

```

---

## Verificación y Suite de Pruebas

Todos los algoritmos, analizadores sintácticos AST, reglas de seguridad, grupos de subprocesos, analizadores de monorepositorios, auditores de Android, grafos de microservicios, generadores de fuzzing, motores de caché distribuida, sintetizadores de PoCs, generadores de políticas eBPF, atestaciones VEX, verificadores de sandbox WASM, analizadores de hilos virtuales Loom, refactorizadores OpenRewrite, verificadores de seguridad nativa GraalVM / Panama FFM, auditores de modelos AI/ML, validadores de migración PQC NIST FIPS, firewalls de dependencias, verificadores de caché AOT Project Leyden, verificadores de flujos reactivos, auditores de claves HSM PKCS#11, verificadores de cargas Zero-Trust SPIFFE/SPIRE, detectores de fugas Netty ByteBuf, auditores de aislamiento Polyglot GraalVM, auditores de trazabilidad distribuida OpenTelemetry, auditores de Kerberos GSS-API, verificadores de integridad de proveedores JCA, verificadores de eventos JFR, auditores de vinculación de tokens DPoP de OAuth 2.1, verificadores de puesta a cero de secretos estáticos, verificadores criptográficos OpenPGP, auditores de seguridad en límites JNI, verificadores de obsolescencia de SecurityManager, auditores HTTP/2 Rapid Reset, verificadores de bombas de parser Jakarta JSON, auditores de credenciales Cloud SDK, verificadores de profundidad GraphQL, auditores SQL reactivos R2DBC, inspectores de trazas distribuidas B3, auditores de enrutamiento de mensajes Apache Pulsar y RabbitMQ AMQP, verificadores de manipulación de Java KeyStore PKCS#12, verificadores de recursión de mensajes ilimitada en gRPC Java, verificadores de revocación de tokens y fugas transit en HashiCorp Vault, auditores de inyección CQL en Apache Cassandra y ScyllaDB, verificadores de secuestro de sesiones en Apache Shiro, verificadores de manipulación del descubrimiento de servicios en Netflix Eureka y Consul, auditores de fallbacks en disyuntores Resilience4j e Hystrix, verificadores de sandboxing de plantillas Apache Velocity y FreeMarker, auditores de inyección dinámica de rutas en Apache Camel y Spring Integration, verificadores de tokens OIDC en Micronaut Security y Keycloak, verificadores de inyección de consultas Lucene en Apache Solr y Elasticsearch, verificadores de manipulación de estado en flujos Temporal y Camunda BPMN, verificadores de ejecución remota en Apache Ignite y Hazelcast IMDG, verificadores de inyección de consultas de grafos en Neo4j y Apache TinkerPop Gremlin, verificadores de deserialización de almacenes de estado en Apache Flink y Spark Streaming, verificadores de ACLs de objetos en MinIO y AWS S3, verificadores de colas DLQ en Apache Pulsar y RabbitMQ, auditores de Envoy y Spring Cloud Gateway, verificadores de MicroProfile Fault Tolerance, auditores de caché en Apache Geode y GemFire, auditores de Apache Kafka Streams y Debezium CDC, auditores de Spring y Jakarta Batch, auditores de Apache Iceberg y Delta Lakehouse, auditores de DAG en Apache Airflow y Dagster, auditores OLAP en Apache Druid y ClickHouse, auditores de tokenizadores en OpenSearch y Lucene, auditores APM en Apache Pinpoint y SkyWalking, verificadores del motor de consultas Presto y Trino, y verificadores de clientes MQTT Eclipse Mosquitto y HiveMQ se verifican mecánicamente a través de 777 pruebas en el ejecutor de pruebas nativo de Node.js (`node:test`):

```bash
npm test
```

La suite cubre:
- Auditor de Instrumentación de Bytecode e Inyección de Clases en Agentes APM Apache Pinpoint y SkyWalking (`ApmSecurityAuditor`, inyección dinámica de bytecode bootstrap sin validar en ByteBuddy/`ClassFileTransformer` `APM-SEC-001`, ausencia de comprobación de firma criptográfica en JARs de agentes Java adjuntados `APM-SEC-002`, cabeceras HTTP y parámetros SQL sin enmascarar en spans de trazas `APM-SEC-003`, y endpoints de colectores gRPC/REST sin autenticación `APM-SEC-004`).
- Verificador de Inyección de Propiedades de Sesión y Escape de Catálogos en Presto y Trino (`TrinoSecurityVerifier`, inyección de propiedades de sesión sin validar evadiendo autorización de catálogo `TRINO-SEC-001`, interpolación cruda de cadenas de catálogo/esquema SQL `TRINO-SEC-002`, endpoints HTTP del coordinador nativo sin autenticación `TRINO-SEC-003`, y volcado a disco sin límite de memoria de consulta provocando OOM en clúster `TRINO-SEC-004`).
- Verificador de Secuestro de Sesión de Broker e Inyección de Carga Útil en Clientes MQTT Eclipse Mosquitto y HiveMQ (`MqttSecurityVerifier`, inyección dinámica de filtros de tópicos MQTT y comodines sin validar `MQTT-SEC-001`, agotamiento de memoria de cola offline persistente mediante `cleanSession=false` `MQTT-SEC-002`, conexiones de broker en texto plano `tcp://` puerto 1883 sin cifrar `MQTT-SEC-003`, y ausencia de firma o autenticación de carga útil en brokers multinquilino `MQTT-SEC-004`).
- Auditores de Inyección DAG en Apache Airflow y Dagster, Concatenación SQL OLAP en Druid y ClickHouse, y ReDoS en Tokenizadores Personalizados de OpenSearch y Lucene (`DagSecurityAuditor`, `DAG-SEC-001`..`004`; `OlapSecurityAuditor`, `OLAP-SEC-001`..`004`; `TokenizerSecurityAuditor`, `SEARCH-SEC-005`..`008`).
- Auditor de inyección de filtros de rutas y contrabando de cabeceras en Envoy y Spring Cloud Gateway (`GatewaySecurityAuditor`, inyección dinámica de URI y reescritura de Envoy `GATEWAY-SEC-001`, contrabando de cabeceras HTTP hop-by-hop y `X-Forwarded-*` no confiable `GATEWAY-SEC-002`, ausencia de filtros `RequestRateLimiter` `GATEWAY-SEC-003`, CORS comodín con credenciales y reflexión de origin `GATEWAY-SEC-004`).
- Verificador de tiempos de espera, fugas en fallbacks y mamparos en Quarkus y Helidon MicroProfile Fault Tolerance (`FaultToleranceVerifier`, destinos `@Fallback` faltantes y fuga de excepciones sin procesar `FAULT-SEC-001`, colas de espera de mamparos sin límite `FAULT-SEC-002`, bucles infinitos de `@Retry` y omisión de `abortOn` en autenticación `FAULT-SEC-003`, inyección de cardinalidad en disyuntores dinámicos y métricas `FAULT-SEC-004`).
- Auditor de desalojo de bloqueos distribuidos e inyección en caché OQL de Apache Geode y GemFire (`GeodeSecurityAuditor`, inyección OQL por concatenación directa `GEODE-SEC-001`, exposición de consola de gestión JMX sin autenticación `GEODE-SEC-002`, ausencia de cifrado SSL/TLS entre locators y servidores `GEODE-SEC-003`, arrendamientos de bloqueos distribuidos sin límite `GEODE-SEC-004`).
- Auditor de deserialización del almacén de estado y manipulación de puntos de control de Apache Flink y Spark Streaming (`StreamSecurityAuditor`, serialización Kryo/Java insegura `STREAM-SEC-001`, puntos de control sin cifrar `STREAM-SEC-002`, inyección en migración de esquemas `STREAM-SEC-003`, DoS de memoria nativa RocksDB `STREAM-SEC-004`).
- Auditor de exfiltración de URL prefirmadas y ACLs de objeto inseguras en MinIO y AWS S3 Java SDK (`S3SecurityAuditor`, expiración de URL excesiva `S3-SEC-001`, ACLs canned públicas `S3-SEC-002`, falta de cifrado SSE obligatorio `S3-SEC-003`, recorrido de rutas en clave de objeto `S3-SEC-004`).
- Verificador de bucles de poison pill y tormentas de reproducción en Dead Letter Queue (DLQ) de Apache Pulsar y RabbitMQ (`QueueSecurityVerifier`, bucles infinitos de reenvío `QUEUE-SEC-001`, falta de límites de retención en DLQ `QUEUE-SEC-002`, tormentas de reproducción sin deduplicación `QUEUE-SEC-003`, reenvío de cargas sensibles en texto plano `QUEUE-SEC-004`).
- Auditor de Manipulación de Estado y Señales en Flujos de Trabajo Temporal y Camunda BPMN (`WorkflowSecurityAuditor`, inyección dinámica de señales/consultas `WORKFLOW-SEC-001`, transporte de clúster sin autenticar `WORKFLOW-SEC-002`, DoS por bucle de cardinalidad en historial `WORKFLOW-SEC-003`, deserialización no confiable de DataConverter `WORKFLOW-SEC-004`).
- Verificador de Ejecución Remota de Código y Caché en Texto Claro en Apache Ignite y Hazelcast IMDG (`ImdgSecurityVerifier`, RCE por carga de clases entre pares insegura `IMDG-SEC-001`, falta de TLS en tránsito `IMDG-SEC-002`, credenciales de clúster codificadas `IMDG-SEC-003`, consola de gestión sin autenticar `IMDG-SEC-004`).
- Auditor de Inyección de Consultas de Grafos y Bombas de Recorrido en Neo4j y Apache TinkerPop Gremlin (`GraphSecurityAuditor`, inyección cruda en Cypher y Gremlin `GRAPH-SEC-001`, DoS por profundidad de recorrido ilimitada `GRAPH-SEC-002`, ausencia de cifrado TLS Bolt `GRAPH-SEC-003`, procedimientos APOC sin restricciones `GRAPH-SEC-004`).
- Auditor de Inyección Dinámica de Rutas y Manipulación de Cabeceras en Apache Camel y Spring Integration (`CamelSecurityAuditor`, inyección dinámica de rutas `CAMEL-SEC-001`, manipulación de cabeceras de hoja de ruta `CAMEL-SEC-002`, deserialización insegura al desserializar `CAMEL-SEC-003`, endpoints de broker en texto claro `CAMEL-SEC-004`).
- Verificador de Exfiltración de Tokens OIDC y Ataques de Reproducción en Micronaut Security y Keycloak (`OidcSecurityVerifier`, evasión de expiración por desvío de reloj `OIDC-SEC-001`, aceptación de algoritmo JWS 'none' `OIDC-SEC-002`, rotación insegura de tokens de refresco `OIDC-SEC-003`, allow-origin CORS permisivo en callbacks `OIDC-SEC-004`).
- Verificador de Inyección de Consultas Lucene y RCE por Script Score en Apache Solr y Elasticsearch (`SearchSecurityVerifier`, inyección cruda de sintaxis Lucene `SOLR-SEC-001`, RCE dinámico por script score Painless `SOLR-SEC-002`, DoS de memoria por paginación profunda sin límite `SOLR-SEC-003`, transporte del clúster de búsqueda en texto claro `SOLR-SEC-004`).
- Verificador de Manipulación del Registro de Descubrimiento de Servicios y MitM en Netflix Eureka y Spring Cloud Consul (`EurekaSecurityVerifier`, URLs defaultZone del registro sin autenticar `EUREKA-SEC-001`, latidos HTTP en texto claro y falta de mTLS `EUREKA-SEC-002`, envenenamiento de enrutamiento por inyección de metadatos de instancia `EUREKA-SEC-003`, búsquedas DNS SRV sin validar con envenenamiento de caché `EUREKA-SEC-004`).
- Auditor de Inyección en Fallbacks y Saturación de Pools de Hilos en Disyuntores Resilience4j e Hystrix (`ResilienceSecurityAuditor`, supresión silenciosa de excepciones evadiendo autorización `RESIL-SEC-001`, capacidad ilimitada de cola en pool de hilos bulkhead `RESIL-SEC-002`, entrada de usuario dinámica en etiquetas métricas `RESIL-SEC-003`, falta de jitter aleatorizado causando efecto estampida en reintentos `RESIL-SEC-004`).
- Verificador de Sandboxing e Inyección de Expresiones en Motores de Plantillas Apache Velocity y FreeMarker (`TemplateSecurityVerifier`, inyección de plantillas en servidor por evaluación dinámica `TEMPLATE-SEC-001`, ejecución por reflexión insegura TemplateClassResolver `TEMPLATE-SEC-002`, recorrido de rutas en cargador de recursos de archivo `TEMPLATE-SEC-003`, XSS persistente por política de auto-escape desactivada `TEMPLATE-SEC-004`).
- Verificador de Revocación de Tokens y Fugas en Texto Claro en HashiCorp Vault Java Driver y Motor Transit (`VaultSecurityVerifier`, tokens raíz/administrador codificados `VAULT-SEC-001`, ausencia de listener de renovación de arrendamiento `VAULT-SEC-002`, registro en claro de operaciones transit `VAULT-SEC-003`, verificación SSL deshabilitada `VAULT-SEC-004`).
- Auditor de Inyección CQL y Escaneos de Rango de Clave de Partición sin Límites en Apache Cassandra y ScyllaDB (`CassandraSecurityAuditor`, inyección CQL dinámica en sentencias `CASS-SEC-001`, escaneos de clúster completo con ALLOW FILTERING `CASS-SEC-002`, ausencia de TLS cliente-a-nodo `CASS-SEC-003`, agotamiento de memoria en conjuntos de resultados sin paginar `CASS-SEC-004`).
- Verificador de Secuestro de Sesiones y Deserialización RememberMe en Apache Shiro y Spring Security (`ShiroSecurityVerifier`, claves de cifrado AES RememberMe predeterminadas o codificadas `SHIRO-SEC-001`, vulnerabilidades de fijación de sesión `SHIRO-SEC-002`, evasión por recorrido de rutas URL `SHIRO-SEC-003`, banderas de cookie inseguras `SHIRO-SEC-004`).
- Auditor de Exposición de Métricas Prometheus y Exfiltración de Volcados de Heap en Spring Boot Actuator y Micrometer (`ActuatorSecurityAuditor`, exposición irrestricta de volcados de heap `ACTUATOR-SEC-001`, endpoints actuator sin autenticar `ACTUATOR-SEC-002`, fuga de propiedades de entorno sensibles `ACTUATOR-SEC-003`, DoS por explosión de cardinalidad de métricas `ACTUATOR-SEC-004`).
- Verificador de Condiciones de Carrera en Bloqueos Distribuidos Reactivos e Inyección de Comandos en Redis / Lettuce y Redisson (`RedisSecurityVerifier`, inyección cruda de comandos `REDIS-SEC-001`, carrera por expiración de arrendamiento de bloqueo distribuido `REDIS-SEC-002`, transporte en texto plano sin SSL `REDIS-SEC-003`, DoS de búfer reactivo `REDIS-SEC-004`).
- Verificador de Ejecución Remota de Código y Filtros de Serialización en Apache Dubbo y Hessian2 RPC (`DubboSecurityVerifier`, ausencia de filtro de serialización `DUBBO-SEC-001`, interfaces QOS/telnet externas expuestas `DUBBO-SEC-002`, reflexión en invocación genérica `DUBBO-SEC-003`, coordinación de registro en texto plano `DUBBO-SEC-004`).
- Auditor de Enrutamiento de Mensajes Apache Pulsar y RabbitMQ AMQP e Inyección en DLQ (`AmqpSecurityAuditor`, inyección dinámica de routing key `AMQP-SEC-001`, bucles de poison pill en DLQ `AMQP-SEC-002`, cargas sensibles no cifradas `AMQP-SEC-003`, conexiones en texto plano `AMQP-SEC-004`).
- Verificador de Manipulación Criptográfica KeyStore (JKS) y PKCS#12 (`KeystoreSecurityVerifier`, algoritmos PBE/MD5 débiles `KEYSTORE-SEC-001`, manipulación de formato de archivo JKS `KEYSTORE-SEC-002`, contraseñas de KeyStore codificadas `KEYSTORE-SEC-003`, exposición heap de PasswordProtection `KEYSTORE-SEC-004`).
- Verificador de Denegación de Servicio (DoS) por Recursión Infinita y Reflexión en gRPC Java (`GrpcSecurityVerifier`, DoS por tamaño de mensaje no acotado `GRPC-SEC-001`, reflexión de servidor en producción `GRPC-SEC-002`, falta de timeouts/deadlines `GRPC-SEC-003`, credenciales de llamada faltantes `GRPC-SEC-004`).
- Auditor de Profundidad de Consultas GraphQL (`GraphqlSecurityAuditor`, DoS por consultas profundas `GRAPHQL-SEC-001`, introspección en producción `GRAPHQL-SEC-002`, fragmentos cíclicos `GRAPHQL-SEC-003`, falta de autorización `GRAPHQL-SEC-004`).
- Verificador de Inyección SQL Reactiva y Agotamiento de Pool R2DBC (`R2dbcSecurityVerifier`, SQLi en DatabaseClient `R2DBC-SEC-001`, DoS por cursores no regulados `R2DBC-SEC-002`, pool no acotado `R2DBC-SEC-003`, fallo de rollback `R2DBC-SEC-004`).
- Verificador de Inyección de Trazas Zipkin y Jaeger B3 (`B3TraceVerifier`, inyección CRLF en cabeceras B3 `B3-SEC-001`, falsificación de logs en MDC `B3-SEC-002`, transporte en texto claro `B3-SEC-003`, suplantación de cabeceras B3 `B3-SEC-004`).
- Auditor de Java HTTP/2 & HTTP/3 Rapid Reset y DoS de multiplexación de flujos (`Http2SecurityAuditor`, inundación Rapid Reset `H2-SEC-001`, flujos concurrentes ilimitados `H2-SEC-002`, bombas de descompresión HPACK `H2-SEC-003`, inundación de tramas CONTINUATION `H2-SEC-004`).
- Verificador de Jakarta JSON Processing (JSON-P) & JSON-B con recursión infinita y bombas de parser (`JsonParserAuditor`, agotamiento de pila JVM `JSON-SEC-001`, falta de StreamReadConstraints `JSON-SEC-002`, RCE por tipado polimórfico inseguro `JSON-SEC-003`, agotamiento de CPU por BigDecimal `JSON-SEC-004`).
- Auditor de credenciales en la nube AWS SDK v2 & Azure Identity IMDSv1 SSRF y secuestro de sesión STS (`CloudCredentialAuditor`, retorno a EC2 IMDSv1 `CLOUD-SEC-001`, falta de externalId en AssumeRole `CLOUD-SEC-002`, persistencia estática de token temporal `CLOUD-SEC-003`, cadenas de credenciales permisivas `CLOUD-SEC-004`).
- Verificador Criptográfico de Firma y Blindaje Separado OpenPGP Bouncy Castle (`OpenPgpVerifier`, expiración y revocación de subclaves de firma sin verificar `PGP-SEC-001`, algoritmos de resumen débiles MD5/SHA-1 `PGP-SEC-002`, falta de verificación de integridad del llavero y validación de huella `PGP-SEC-003`, contrabando en flujos ASCII armored sin comprobar `PGP-SEC-004`).
- Auditor de Saneamiento de Fronteras y Seguridad de Punteros en Java Native Interface (JNI) (`JniBoundaryAuditor`, aritmética de desplazamiento/longitud de matriz sin validar en frontera nativa `JNI-SEC-001`, omisión de liberación de búfer crítico JNI `JNI-SEC-002`, estado de excepción JNI sin comprobar antes de retornar `JNI-SEC-003`, carga de bibliotecas compartidas nativas no confiables `JNI-SEC-004`).
- Verificador de Obsolescencia de Java Security Manager y Arquitectura Moderna Libre de SM (`SecurityManagerAuditor`, invocación obsoleta de Java Security Manager y AccessController `SM-MIG-001`, escalada de privilegios y evasión permisiva en SecurityManager personalizado `SM-SEC-002`, dependencia de SecurityManager en proceso sin sandboxing de contenedor OS `SM-SEC-003`, generación sintetizada de recetas de modernización OpenRewrite `SM-SEC-004`).
- Verificador de eventos personalizados y fugas de telemetría sensible de Java Flight Recorder (JFR) (`JfrEventAuditor`, fugas de telemetría `JFR-SEC-001`, DoS por búfer ilimitado `JFR-SEC-002`, disparadores JMX no autenticados `JFR-SEC-003`, perfiles JFC inseguros `JFR-SEC-004`).
- Auditor de vinculación de tokens DPoP y prueba de posesión Mutual-TLS (MTLS PoP) para OIDC / OAuth 2.1 Empresarial (`DpopMtlsAuditor`, tokens no vinculados `OAUTH-SEC-001`, vulnerabilidades de replay DPoP `OAUTH-SEC-002`, inyección de código de autorización y PKCE inseguro `OAUTH-SEC-003`, flujo inseguro de credenciales `OAUTH-SEC-004`).
- Verificador de seguridad de puesta a cero de secretos estáticos (Zeroization) y barrido de memoria del heap nativo de la JVM (`SecretZeroizationVerifier`, secretos inmutables en String `ZERO-SEC-001`, omisión de Arrays.fill en bloques finally `ZERO-SEC-002`, matrices estáticas persistentes `ZERO-SEC-003`, fugas por conversión a String o registro en logs `ZERO-SEC-004`).
- Correlador de contaminación de trazabilidad distribuida W3C TraceContext y Baggage (`DistributedTraceAuditor`, inyección de cabeceras Baggage sin escapar `TRACE-SEC-001`, DoS por memoria desbordada en atributos span `TRACE-SEC-002`, fuga de credenciales sensibles `TRACE-SEC-003`, falsificación upstream de traceparent `TRACE-SEC-004`).
- Auditor de reproducción de tickets Enterprise Kerberos / SPNEGO y credenciales GSS-API (`KerberosGssAuditor`, caché de replay desactivada `KERB-SEC-001`, falta de autenticación mutua `KERB-SEC-002`, delegación irrestricta de credenciales `KERB-SEC-003`, cifrado débil y vida excesiva en krb5.conf `KERB-SEC-004`).
- Verificador de integridad de proveedores personalizados de Java Cryptography Architecture (JCA) (`JcaProviderVerifier`, secuestro de posición 1 de proveedores `JCA-SEC-001`, omisión de firma de código JAR / certificados CodeSource `JCA-SEC-002`, canales laterales de tiempo en motores SPI `JCA-SEC-003`, generación insegura de IV/Nonce `JCA-SEC-004`).
- Verificador de identidad de cargas Zero-Trust SPIFFE/SPIRE y mTLS SAN (`SpiffeWorkloadVerifier`, omisión de SPIFFE ID `SPIFFE-SEC-001`, almacenamiento estático de SVID sin rotación dinámica `SPIFFE-SEC-002`, evasión de audiencia en JWT-SVID `SPIFFE-SEC-003`, caída a texto claro `SPIFFE-SEC-004`).
- Detector de fugas off-heap Netty ByteBuf y perfilador de memoria (`NettyLeakDetector`, buffers entrantes no liberados `NETTY-SEC-001`, desactivación de niveles en producción `NETTY-SEC-002`, asignación directa en bucles `NETTY-SEC-003`, doble liberación o Use-After-Free `NETTY-SEC-004`).
- Auditor de aislamiento de contexto Polyglot en GraalVM Substrate VM (`PolyglotIsolationAuditor`, reflexión irrestricta con HostAccess.ALL `POLY-SEC-001`, privilegios excesivos allowAllAccess/allowNativeAccess `POLY-SEC-002`, ausencia de cuotas y timeouts `POLY-SEC-003`, inyección de objetos Java privilegiados `POLY-SEC-004`).
- Preinicialización y caché AOT Java 25 (`AotCacheVerifier`, credenciales fijas en heap nativo `AOT-SEC-001`, PRNG y semillas preinicializadas `AOT-SEC-002`, captura de estado dinámico del host `AOT-SEC-003`, configuración AOT insegura `AOT-SEC-004`).
- Verificador de flujos reactivos de seguridad Jakarta REST & MicroProfile (`ReactiveStreamVerifier`, DoS por flujos reactivos sin contrapresión `REAC-SEC-001`, fugas de contexto de seguridad entre hilos `REAC-SEC-002`, supresión silenciosa de errores `REAC-SEC-003`, ingesta no limitada `REAC-SEC-004`).
- Auditor de ciclo de vida de claves HSM y SunPKCS11 (`HsmKeyAuditor`, PINs en texto plano `HSM-SEC-001`, sesiones no cerradas o concurrentes `HSM-SEC-002`, desactivación FIPS y atributos extractables `HSM-SEC-003`, caídas a software `HSM-SEC-004`).
- Hilos virtuales Java 21 Project Loom (`VirtualThreadAnalyzer`, carrier pinning en `synchronized` `LOOM-SEC-001`, fugas de contexto en `ThreadLocal` `LOOM-SEC-002`, riesgos de cancelación cooperativa en `StructuredTaskScope` `LOOM-SEC-003`, condiciones de carrera `LOOM-SEC-004`).
- Recetas autónomas de seguridad OpenRewrite (`RecipeRunner`, `SECURITY_RECIPES`, migración Jakarta EE, Spring Security 6, modernización criptográfica MD5/DES a SHA-256/AES-GCM, registros parametrizados, OWASP XXE, simulación Dry-Run y remediación in situ).
- Memoria nativa y seguridad GraalVM (`NativeMemoryAuditor`, GraalVM `reflect-config.json` `GRAAL-SEC-001`, Panama FFM `FFM-SEC-001`, UAF `FFM-SEC-002`, JNI `JNI-SEC-001`).
- Atestación Criptográfica VEX (`VexAttestation`, CycloneDX v1.5, SPDX v3.0 JSON-LD, in-toto v1.0 Statement, DSSE PAE, firmas Ed25519 y ECDSA P-256).
- Verificación de Políticas de Runtime WebAssembly (`WasmPolicyAuditor`, decodificación LEB128, inspección de secciones WASM, límites de memoria lineal, políticas WASI).
- Bot Autónomo de Revisión de Pull Requests en CI/CD (`PrReviewer`, `PrDiffParser`, `PrReviewEngine`, particionamiento de vulnerabilidades nuevas frente a preexistentes, comentarios de revisión en GitHub).
- Caché Distribuida CI (`DistributedCache`, `LocalCacheAdapter`, `HttpCacheAdapter`, cálculo de firmas AWS SigV4 HMAC-SHA256 con `S3CacheAdapter`).
- Verificación Automatizada de Exploits y Sintetizador de PoCs (`PoCSynthesizer`, `ConstraintSolver`, comandos curl, peticiones HTTP RFC 7230, scripts Python, test harnesses JUnit 5).
- Observabilidad de Kernel en Tiempo de Ejecución con eBPF (`EbpfPolicyGenerator`, sondas de llamadas al sistema, bpftrace con filtrado JVM, manifiestos Tetragon Kubernetes CRD, código C libbpf).
- Tokenización léxica (escapes Unicode, bloques de texto, separadores numéricos, anotaciones).
- Analizador sintáctico Pratt para Java 8-21+ (records, clases selladas, pattern matching instanceof, try-with-resources, lambdas).
- Analizador sintáctico Pratt para Kotlin 1.9/2.0+ (clases, companion objects, funciones de extensión, lambdas, plantillas de cadenas).
- Auditor estático de seguridad para Android (`ManifestAuditor`, componentes exportados, deeplinks autoVerify, flags de depuración).
- Reglas de seguridad AST para Android (`AndroidSecurityRules`, interfaces WebView, acceso universal a archivos, bypass SSL, PendingIntent mutable).
- Trazado de microservicios distribuidos y grafo de llamadas en red (`MicroserviceTracer`, `DistributedCallGraph`, Feign, gRPC, Kafka).
- Generador de semillas de fuzzing DAST y test harnesses Jazzer (`FuzzSeedGenerator`).
- Grupo de subprocesos Worker Pool multihilo (`WorkerPool`, `scan_worker.mjs`, límites de cola, tolerancia a errores, cero subprocesos zombi).
- Grafo de contaminación entre módulos en monorepositorios (`MonorepoGraph`, Maven `<modules>`, Gradle `include`).
- Flujo de avisos en tiempo real OSV v1 (`AdvisoryStream`, verificación SHA-256, coincidencia de intervalos de versiones).
- Almacén de supresión de línea base SARIF (`SuppressionStore`, coincidencia resiliente de lineHash SHA-256, expiración).
- Análisis de frameworks (Spring Boot, Quarkus RESTEasy, Micronaut, grafo de inyección CDI).
- Motor de flujo de datos de contaminación interprocedimental (valores de retorno, cadenas StringBuilder, neutralización por sanitizadores).
- Detección de cadenas de gadgets de deserialización (Commons-Beanutils, ROME, Groovy).
- 12 accesorios de prueba vulnerables (100% de tasa de detección de verdaderos positivos).
- 12 accesorios de prueba saneados (0% de tasa de falsos positivos).
- Generador automatizado de parches de remediación (SQLi, SpEL, XXE, Criptografía Débil).
- Ciclo de vida del demonio Language Server Protocol (LSP), diagnósticos en tiempo real y quick-fixes.
- Adherencia a las fórmulas matemáticas del estándar FIRST CVSS v3.1.
- Análisis SCA multimanifiesto (`pom.xml` recursivo, `build.gradle`, `gradle.lockfile`).

---

## Licencia

MIT © 2026 WebSec-Nexus / Matteo Valenti. Consulte [LICENSE](../../LICENSE-MIT) para más detalles.
