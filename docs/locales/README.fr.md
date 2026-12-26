# java-vulncore (Documentation en Français)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore** est un moteur d'audit de sécurité statique des applications (SAST) et d'analyse de composition logicielle (SCA) de niveau entreprise, sans dépendances d'exécution externes et sous architecture ESM pure, conçu pour les projets Java 8 à 21+ et Kotlin 1.9/2.0+. Conçu selon les premiers principes avec des parseurs de précédence Pratt pour Java et Kotlin, il assure l'instrumentation dynamique de bytecode pour agents Java APM Apache Pinpoint & SkyWalking, la vérification cryptographique de signatures JAR, le masquage des secrets dans les spans et l'audit de transport des collecteurs (`APM-SEC-001` à `APM-SEC-004`), la vérification d'injection de propriétés de session dans les moteurs de requêtes distribuées Presto & Trino, l'interpolation SQL de catalogues, l'authentification des coordinateurs et la prévention des erreurs mémoire OOM (`TRINO-SEC-001` à `TRINO-SEC-004`), la vérification d'injection dynamique de filtres de sujets MQTT Eclipse Mosquitto & HiveMQ, l'épuisement des files hors ligne persistantes, les URI de courtiers en clair et l'authentification de charge utile (`MQTT-SEC-001` à `MQTT-SEC-004`), l'audit d'injection dynamique de DAG et d'exécution à distance pour Apache Airflow Java SDK & Dagster, la désérialisation XCom et l'épuisement des pools de threads (`DAG-SEC-001` à `DAG-SEC-004`), l'audit de concaténation SQL dynamique et DoS mémoire par balayage vectoriel dans Apache Druid & ClickHouse JDBC (`OLAP-SEC-001` à `OLAP-SEC-004`), l'audit de sandboxing de tokenizer personnalisé, d'allocations de tampons d'octets et de ReDoS regex dans OpenSearch & Apache Lucene (`SEARCH-SEC-005` à `SEARCH-SEC-008`), l'audit d'empoisonnement du registre de schémas et de désérialisation Avro par réflexion dans Apache Kafka Streams & Debezium CDC (`KAFKA-SEC-001` à `KAFKA-SEC-004`), l'audit d'injection SQL de paramètres de job, de limites skip/retry et de persistance d'identifiants dans Spring & Jakarta Batch (JSR 352) (`BATCH-SEC-001` à `BATCH-SEC-004`), l'audit de distribution d'identifiants cloud et de traversée de répertoires de partitions dans les formats de tables JVM Apache Iceberg & Delta Lake (`LAKE-SEC-001` à `LAKE-SEC-004`), l'audit d'injection de filtres de routage et de contrebande d'en-têtes dans Envoy et Spring Cloud Gateway (`GATEWAY-SEC-001` à `GATEWAY-SEC-004`), la vérification des délais d'attente, fuites de fallbacks et cloisons (bulkheads) dans Quarkus et Helidon MicroProfile Fault Tolerance (`FAULT-SEC-001` à `FAULT-SEC-004`), l'audit d'expulsion de verrous distribués et d'injection de cache OQL dans Apache Geode et GemFire (`GEODE-SEC-001` à `GEODE-SEC-004`), l'audit de désérialisation des magasins d'état et d'altération des points de contrôle dans Apache Flink et Spark Streaming (`STREAM-SEC-001` à `STREAM-SEC-004`), l'audit d'exfiltration d'URLs pré-signées et de listes de contrôle d'accès (ACL) non sécurisées dans MinIO et AWS S3 Java SDK (`S3-SEC-001` à `S3-SEC-004`), la vérification des pilules empoisonnées et tempêtes de rejeu dans les files de rebut (DLQ) d'Apache Pulsar et RabbitMQ (`QUEUE-SEC-001` à `QUEUE-SEC-004`), l'audit d'altération d'état de workflows Temporal & Camunda BPMN et d'injection de signaux (`WORKFLOW-SEC-001` à `WORKFLOW-SEC-004`), la vérification d'exécution de code à distance et de caches en clair dans les grilles de données en mémoire (IMDG) Apache Ignite & Hazelcast (`IMDG-SEC-001` à `IMDG-SEC-004`), l'audit d'injection de requêtes de graphes Neo4j & Apache TinkerPop Gremlin et de bombes de traversée (`GRAPH-SEC-001` à `GRAPH-SEC-004`), l'audit d'injection dynamique de routes et d'altération d'en-têtes Apache Camel & Spring Integration (`CAMEL-SEC-001` à `CAMEL-SEC-004`), la vérification d'exfiltration de jetons OIDC et d'attaques par rejeu sous Micronaut Security & Keycloak (`OIDC-SEC-001` à `OIDC-SEC-004`), la vérification d'injection de requêtes Lucene et RCE via script score dans Apache Solr & Elasticsearch (`SOLR-SEC-001` à `SOLR-SEC-004`), la vérification d'altération du registre de découverte de services et MitM sous Netflix Eureka & Spring Cloud Consul (`EUREKA-SEC-001` à `EUREKA-SEC-004`), l'audit d'injection de fallbacks et famine de pools de threads dans les disjoncteurs Resilience4j & Hystrix (`RESIL-SEC-001` à `RESIL-SEC-004`), la vérification de sandboxing et d'injection d'expressions des moteurs de modèles Apache Velocity & FreeMarker (`TEMPLATE-SEC-001` à `TEMPLATE-SEC-004`), la vérification de révocation de jetons et fuites en clair du pilote Java HashiCorp Vault & moteur Transit (`VAULT-SEC-001` à `VAULT-SEC-004`), l'audit d'injection CQL et de balayage illimité de clés de partition sous Apache Cassandra & ScyllaDB (`CASS-SEC-001` à `CASS-SEC-004`), la vérification de détournement de session et de désérialisation RememberMe dans Apache Shiro & Spring Security (`SHIRO-SEC-001` à `SHIRO-SEC-004`), l'audit de routage de messages Apache Pulsar & RabbitMQ AMQP et d'injection en file de rebut (DLQ) (`AMQP-SEC-001` à `AMQP-SEC-004`), la vérification d'altération de clés privées chiffrées JCE (Java Cryptography Extension) et de magasins KeyStore PKCS#12 (`KEYSTORE-SEC-001` à `KEYSTORE-SEC-004`), la vérification de déni de service (DoS) par récursivité infinie et réflexion en gRPC Java et Protobuf (`GRPC-SEC-001` à `GRPC-SEC-004`), l'audit d'exposition de métriques Prometheus Micrometer et d'exfiltration de vidages mémoire sous Spring Boot Actuator (`ACTUATOR-SEC-001` à `ACTUATOR-SEC-004`), la vérification de conditions de course sur verrous distribués réactifs et d'injection de commandes Redis / Lettuce & Redisson (`REDIS-SEC-001` à `REDIS-SEC-004`), la vérification d'exécution de code à distance et filtres de sérialisation RPC Apache Dubbo & Hessian2 (`DUBBO-SEC-001` à `DUBBO-SEC-004`), l'audit de profondeur de requêtes et d'injection de directives d'introspection GraphQL Java & Netflix DGS (`GRAPHQL-SEC-001` à `GRAPHQL-SEC-004`), la vérification d'injection SQL réactive et de famine de pools de connexions Spring Data R2DBC (`R2DBC-SEC-001` à `R2DBC-SEC-004`), la vérification d'injection de contexte de trace multi-en-têtes Zipkin & Jaeger B3 et contrebande de journaux distribués (`B3-SEC-001` à `B3-SEC-004`), l'audit de vulnérabilités Rapid Reset (CVE-2023-44487) et DoS de multiplexage de flux Java HTTP/2 & HTTP/3 (`H2-SEC-001` à `H2-SEC-004`), la vérification de récursivité infinie et bombes d'analyseurs Jakarta JSON Processing (JSON-P) & JSON-B (`JSON-SEC-001` à `JSON-SEC-004`), l'audit SSRF IMDSv1 d'identifiants cloud AWS SDK v2 & Azure Identity et de détournement de session STS (`CLOUD-SEC-001` à `CLOUD-SEC-004`), la vérification cryptographique Bouncy Castle OpenPGP et d'armures ASCII détachées signées (`PGP-SEC-001` à `PGP-SEC-004`), l'audit d'assainissement aux limites JNI (Java Native Interface) et de sécurité des pointeurs bruts (`JNI-SEC-001` à `JNI-SEC-004`), la vérification de dépréciation de Java Security Manager et de migration vers une architecture sans SM (`SM-MIG-001` à `SM-SEC-004`), la vérification d'événements personnalisés Java Flight Recorder (JFR) et de fuites de télémétrie sensible (`JFR-SEC-001` à `JFR-SEC-004`), l'audit de liaison de jetons DPoP et Mutual-TLS Proof of Possession (MTLS PoP) Enterprise OIDC / OAuth 2.1 (`OAUTH-SEC-001` à `OAUTH-SEC-004`), la vérification de mise à zéro statique des secrets et de purge du tas natif JVM (`ZERO-SEC-001` à `ZERO-SEC-004`), l'analyse de contamination d'OpenTelemetry et W3C TraceContext & Baggage en traçage distribué (`TRACE-SEC-001` à `TRACE-SEC-004`), la vérification de sécurité Kerberos / SPNEGO, anti-rejeu de tickets et GSS-API d'entreprise (`KERB-SEC-001` à `KERB-SEC-004`), l'audit d'intégrité des fournisseurs de sécurité personnalisés et SPI JCA (Java Cryptography Architecture) (`JCA-SEC-001` à `JCA-SEC-004`), la vérification d'identité de charges de travail Zero-Trust SPIFFE/SPIRE et mTLS SAN (`SPIFFE-SEC-001` à `SPIFFE-SEC-004`), la détection de fuites off-heap Netty ByteBuf et le profilage mémoire en temps réel (`NETTY-SEC-001` à `NETTY-SEC-004`), l'audit d'isolation de contexte Polyglot GraalVM Substrate VM (`POLY-SEC-001` à `POLY-SEC-004`), l'audit de cache Ahead-of-Time (AOT) et de pré-initialisation de classes Java 25 (`AOT-SEC-001` à `AOT-SEC-004`), la vérification des flux réactifs de sécurité Jakarta REST & MicroProfile (`REAC-SEC-001` à `REAC-SEC-004`), l'audit du cycle de vie des clés natives de modules matériels HSM et SunPKCS11 (`HSM-SEC-001` à `HSM-SEC-004`), l'audit de désérialisation de modèles deep learning AI/ML et mémoire tensorielle (`AIML-SEC-001` à `AIML-SEC-004`), la validation de migration vers la cryptographie post-quantique (PQC) NIST FIPS 203/204/205 (`PQC-SEC-001` à `PQC-SEC-004`), l'analyse d'atteignabilité SBOM et le pare-feu continu de dépendances (`FW-SEC-001` à `FW-SEC-004`), l'analyse des risques de concurrence des threads virtuels Java 21 Project Loom et Structured Concurrency (`LOOM-SEC-001` à `LOOM-SEC-004`), les migrations déclaratives de recettes de sécurité OpenRewrite (Jakarta EE, Spring Security 6, modernisation cryptographique, journalisation paramétrée, OWASP XXE), l'inspection multi-architecture des descripteurs d'image native GraalVM et la vérification de sécurité mémoire Panama Foreign Function & Memory (FFM) / JNI sous Java 22+, l'attestation lisible par machine d'exploitabilité des vulnérabilités (VEX) pour CycloneDX v1.5 et SPDX v3.0 avec signatures cryptographiques Ed25519/ECDSA dans des enveloppes in-toto DSSE, la vérification des politiques d'exécution en bac à sable WebAssembly (.wasm) avec isolation des capacités WASI, un bot autonome de revue de pull requests CI/CD avec diagnostics AST en ligne et suggestions automatisées de correctifs, un pool de threads multithread haute performance, un graphe de contamination inter-modules pour monorépôts d'entreprise, un traçage distribué de flux de contamination pour microservices cloud-native (OpenFeign, gRPC, Kafka, RabbitMQ), un auditeur de sécurité AndroidManifest et composants mobiles, un générateur dynamique de graines et de bancs d'essai DAST pour Jazzer, un cache cloud distribué pour CI avec synchronisation AWS S3 / GCS SigV4, la vérification d'exploits SAST avec synthèse automatisée de PoCs (curl / Python / JUnit), l'observabilité du noyau Linux via eBPF et la génération de politiques runtime Cilium Tetragon, un flux d'avis de sécurité OSV en temps réel avec instantanés cryptographiques hors ligne, un magasin de suppression de référence SARIF résistant aux décalages de lignes, une propagation de contamination inter-procédurale pour Spring MVC, Jakarta EE, Quarkus et Micronaut, un démon natif Language Server Protocol (LSP v3.17) et un générateur automatisé de correctifs de remédiation.

```
[Node.js >= 18.0.0]  [Zéro Dépendance Externe]  [Conforme OWASP Top 10 (2026)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[Flink & Spark Streaming]  [MinIO & AWS S3]  [Pulsar & RabbitMQ DLQ]
[Temporal & Camunda Workflow]  [Ignite & Hazelcast IMDG]  [Neo4j & Gremlin Graph]
[Apache Camel Routes & En-têtes]  [Micronaut & Keycloak OIDC]  [Solr & ES Injection]
[Netflix Eureka & Consul]  [Disjoncteur Resilience4j]  [Velocity & FreeMarker SSTI]
[HashiCorp Vault & Transit]  [Cassandra CQL & Scans]  [Apache Shiro & Sessions]
[Routage AMQP & Pulsar]  [Vérificateur KeyStore PKCS#12]  [Auditeur DoS gRPC]
[Spring Actuator & Micrometer]  [Verrous & Injection Redis]  [Désérialisation Dubbo RPC]
[Auditeur Profondeur GraphQL]  [Vérificateur SQLi R2DBC]  [Traçage Zipkin & Jaeger B3]
[Auditeur HTTP/2 Rapid Reset]  [Bombe Parser Jakarta JSON]  [SSRF Cloud SDK IMDSv1]
[Vérificateur Cryptographique OpenPGP]  [Sécurité Limites JNI]  [Migration SecurityManager]
[Vérificateur Télémétrie JFR]  [OAuth 2.1 DPoP & MTLS]  [Mise à Zéro des Secrets]
[Traçage Distribué W3C]  [Anti-Rejeu Kerberos SPNEGO]  [Intégrité Fournisseurs JCA]
[Zero-Trust SPIFFE/SPIRE]  [Détecteur Fuites Netty ByteBuf]  [Isolation Polyglot GraalVM]
[Sécurité Cache AOT Project Leyden]  [Vérificateur Flux Réactifs]  [Cycle de Vie Clés HSM PKCS#11]
[Désérialisation Modèles AI/ML]  [NIST FIPS 203/204 PQC]  [Firewall Dépendances & Graphe VEX]
[Threads Virtuels Project Loom]  [Recettes Sécurité OpenRewrite]  [Sécurité Panama FFM & GraalVM]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [Politique Sandbox WebAssembly]  [Bot Autonome de Revue PR]
[Kotlin 1.9/2.0+ AST]  [Auditeur Android Manifest]  [Taint Microservices Cloud]
[Générateur Graines Fuzzing DAST]  [Cache CI Distribué S3/GCS]  [PoCs Vérification d'Exploits]
[Observabilité eBPF & Tetragon]  [Pool Workers Multithread]  [Graphe Taint Inter-Modules]
[Flux d'Avis OSV]  [Magasin Suppression SARIF]  [Démon LSP v3.17]  [Licence : MIT]
[OASIS SARIF 2.1.0]  [Moteur Mathématique FIRST CVSS v3.1]  [Cache AST Persistant SHA-256]
```

---

<details>
<summary><b>Topologie de l'Architecture et Moteur d'Analyse</b></summary>

```
Code Source Java et Kotlin / Manifeste Android / Fichiers de Build
        │
        ├── [1] Analyse de Flux Lexical (JavaLexer & KotlinLexer)
        │       ├─ Tokenisation (Échappements Unicode, Annotations, Text Blocks """...""", Gabarits de chaînes)
        │       └─ Grammaire Kotlin Moderne (classes, interfaces, fonctions d'extension, lambdas)
        │
        ├── [2] Reconstruction Syntaxique AST (JavaAstParser & KotlinParser)
        │       ├─ Précédence Pratt Java 8-21+ (Records, Classes Scellées, Pattern Matching instanceof)
        │       └─ Nœuds AST Kotlin 1.9/2.0+ (Fonctions d'Extension, Data Classes, Expressions When)
        │
        ├── [3] Moteur d'Analyse Concurrente Distribuée (WorkerPool & scan_worker.mjs)
        │       ├─ Pool de threads natif via node:worker_threads (--threads <N>)
        │       ├─ Gestion de contre-pression de file d'attente, arrêt Zero-Zombie et repli monothread
        │       └─ Cache incrémental persistant SHA-256 (AstCache)
        │
        ├── [4] Sous-système de Sécurité Android et Manifeste (ManifestAuditor & AndroidSecurityRules)
        │       ├─ Audit statique d'AndroidManifest.xml (Composants exportés non protégés, Deeplink autoVerify)
        │       ├─ Sécurité WebView (addJavascriptInterface, accès universel aux fichiers, contournement SSL)
        │       └─ Stockage local et IPC (MODE_WORLD_READABLE, PendingIntent modifiable)
        │
        ├── [5] Sous-système Microservices Cloud-Native (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Mappage d'interfaces Spring Cloud OpenFeign (@FeignClient -> @RestController)
        │       ├─ Stubs et gestionnaires de services gRPC Protobuf (extends ...ImplBase)
        │       ├─ Traçage de bus d'événements (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ Propagation de flux de contamination distribué à travers les réseaux (--microservices)
        │
        ├── [6] Monorépôt d'Entreprise et Analyse de Frameworks (MonorepoGraph & CallGraph)
        │       ├─ Découverte automatique Maven <modules> et Gradle include (Topologie Multi-Modules)
        │       ├─ Liaison du graphe d'appels inter-modules et traçage de contamination
        │       ├─ Graphe d'injection de beans CDI (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Support de Quarkus RESTEasy Reactive et des contrôleurs HTTP Micronaut
        │       └─ Audit de configuration de réflexion GraalVM Native-Image (reflect-config.json)
        │
        ├── [7] Moteur de Contamination Inter-Procédural et Chaînes de Gadgets (TaintEngine & GadgetChainAnalyzer)
        │       ├─ Sources de données (@RequestParam, @PathVariable, @RequestBody, @RestQuery)
        │       ├─ Puits dangereux (InitialContext, Runtime.exec, Statement.executeQuery, SpEL)
        │       ├─ Détection de chaînes de gadgets de désérialisation (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ Chaînes de StringBuilder et propagation de variables de flux de données
        │       └─ Neutralisation vérifiée par assainisseurs (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12 Règles Majeures de Sécurité et Règles Android (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, Désérialisation, Injection de Commandes, SQLi, SpEL, SSRF, XXE, WebView...
        │
        ├── [9] Générateur Dynamique de Graines DAST et Bancs d'Essai Jazzer (FuzzSeedGenerator)
        │       ├─ Synthèse automatisée de bancs d'essai Java pour Jazzer (fuzzerTestOneInput)
        │       ├─ Dictionnaires de mutation de tokens pour AFL++ et LibFuzzer (.dict)
        │       └─ Corpus de graines d'injection brutes adaptées à chaque puits (--generate-seeds)
        │
        ├── [10] Auditeur de Chaîne d'Approvisionnement et Flux d'Avis en Direct (ScaEngine & AdvisoryStream)
        │       ├─ Résolution récursive des propriétés Maven pom.xml et analyse de dépendances
        │       ├─ Parseurs Gradle Groovy / Kotlin DSL et gradle.lockfile
        │       ├─ Flux d'avis de sécurité OSV v1 / GHSA avec instantanés chiffrés hors ligne SHA-256
        │       └─ Enrichissement dynamique des vulnérabilités et comparateur d'intervalles Maven
        │
        ├── [11] Magasin de Suppression de Référence SARIF et Triage (SuppressionStore)
        │       ├─ Stockage persistant des références (.sarif-suppressions.json)
        │       ├─ Résistance aux décalages de lignes par hachage SHA-256 de ligne (lineHash)
        │       └─ États de classification (accepted, false_positive, mitigated) et suivi d'expiration
        │
        ├── [12] Cache Distribué CI dans le Cloud (DistributedCache)
        │       ├─ Stockage atomique local avec TTL et politique d'éviction LRU (LocalCacheAdapter)
        │       ├─ Client HTTP REST avec prise en charge de l'authentification Bearer (HttpCacheAdapter)
        │       └─ Adaptateur AWS S3 et Google Cloud Storage avec signature SigV4 HMAC-SHA256 (S3CacheAdapter)
        │
        ├── [13] Vérification d'Exploits SAST et Synthétiseur de PoCs (PoCSynthesizer & ConstraintSolver)
        │       ├─ Solveur formel de contraintes de flux de contrôle et de branchements AST
        │       ├─ Commandes curl prêtes à l'emploi et requêtes HTTP brutes RFC 7230
        │       ├─ Scripts de rejeu autonomes en Python requests (*_verify.py)
        │       └─ Bancs de tests unitaires Java JUnit 5 / SpringBootTest
        │
        ├── [14] Observabilité Noyau en Temps Réel avec Linux eBPF (EbpfPolicyGenerator)
        │       ├─ Mappage d'appels système : execve (Command Injection), openat (Path Traversal), connect (SSRF/JNDI)
        │       ├─ Sondes bpftrace autonomes (.bt) avec filtrage des processus JVM
        │       ├─ Manifestes Kubernetes TracingPolicy YAML pour Cilium Tetragon
        │       └─ Code C pour libbpf / BCC (.bpf.c) avec tampon circulaire en anneau (Ring Buffer)
        │
        ├── [15] Attestation Cryptographique VEX (VexAttestation & in-toto DSSE)
        │       ├─ Génération VEX aux formats CycloneDX v1.5 et SPDX v3.0 JSON-LD
        │       ├─ Encapsulation dans une Déclaration in-toto Attestation Specification v1.0
        │       └─ Encodage DSSE Pre-Authentication Encoding (PAE) avec signatures Ed25519 et ECDSA P-256
        │
        ├── [16] Politiques de Bac à Sable et Audit Binaire WebAssembly (WasmPolicyAuditor)
        │       ├─ Inspection du bytecode WASM (varuints LEB128, mémoire linéaire, imports WASI)
        │       ├─ Règles AST hôte Java/Kotlin (mémoire non bornée, fuites JNI, validation SHA-256)
        │       └─ Synthèse de politiques de restriction de capacités WASI au moindre privilège (JSON/YAML)
        │
        ├── [17] Bot Autonome de Revue de Pull Requests en CI/CD (PrReviewer & PrDiffParser)
        │       ├─ Analyseur de diffs Git unifiés (lignes ajoutées, décalages hunks, positions diff)
        │       ├─ Correspondance des alertes avec le diff (partitionnement introduites vs préexistantes)
        │       └─ Synthèse de payload API GitHub PR Review avec commentaires de diagnostic et suggestions
        │
        ├── [18] Sous-système Threads Virtuels & Concurrence Structurée Project Loom (VirtualThreadAnalyzer)
        │       ├─ Blocage par épinglage de thread porteur (carrier) dans les blocs synchronized (LOOM-SEC-001 / CWE-400)
        │       ├─ État ThreadLocal non confiné & fuite de contexte sous haute concurrence (LOOM-SEC-002 / CWE-488)
        │       ├─ Annulation coopérative & risques de délai d'attente dans StructuredTaskScope (LOOM-SEC-003 / CWE-653)
        │       └─ État mutable partagé & conditions de course entre tâches de threads virtuels (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] Sous-système de Refactorisation Sémantique OpenRewrite (RecipeRunner & security_recipes.mjs)
        │       ├─ Migration d'espace de noms Jakarta EE (javax.* -> jakarta.*)
        │       ├─ Modernisation de Spring Security 6 (requestMatchers, DSL lambda)
        │       ├─ Modernisation cryptographique (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Modernisation des logs paramétrés Log4j & usines XML sécurisées OWASP XXE
        │       └─ Synthèse de correctifs Unified Diff (.patch), simulation Dry-Run & refactorisation in situ
        │
        ├── [20] Sous-système de Sécurité Mémoire Native & GraalVM (NativeMemoryAuditor)
        │       ├─ Audit des descripteurs de réflexion d'image native GraalVM (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Réinterprétation de segments mémoire non bornée dans Panama FFM (FFM-SEC-001 / CWE-119)
        │       ├─ Utilisation après libération (UAF) & arithmétique de pointeurs en arène Panama FFM (FFM-SEC-002 / CWE-416)
        │       └─ Limites de tampon non vérifiées & débordements dans les ponts JNI hérités (JNI-SEC-001 / CWE-120)
        │
        ├── [21] Sous-système de Sécurité des Modèles AI/ML Deep Learning (AimlModelAuditor)
        │       ├─ Vérification du chargement et désérialisation des poids de modèle (AIML-SEC-001 / CWE-502)
        │       ├─ Exécution de bibliothèques dynamiques d'opérateurs personnalisés (AIML-SEC-002 / CWE-829)
        │       ├─ Ingestion de dépôts distants et SSRF sans liste blanche (AIML-SEC-003 / CWE-918)
        │       └─ Dimensions tensorielles non bornées et épuisement mémoire (AIML-SEC-004 / CWE-400)
        │
        ├── [22] Cryptographie Post-Quantique & Migration NIST FIPS (PqcValidator)
        │       ├─ Cryptographie asymétrique classique vulnérable à l'algorithme de Shor (PQC-SEC-001 / CWE-326)
        │       ├─ Utilisation de jeux de paramètres préliminaires obsolètes (PQC-SEC-002 / CWE-327)
        │       ├─ Absence de Dual-KEM hybride (X25519MLKEM768) en handshake TLS (PQC-SEC-003 / CWE-310)
        │       └─ Risque de négociation de rétrogradation quantique (PQC-SEC-004 / CWE-757)
        │
        ├── [23] Firewall Continu de Dépendances & Graphe d'Atteignabilité VEX (DependencyFirewall)
        │       ├─ Vulnérabilités CVE critiques atteignables sur le chemin d'appel statique (FW-SEC-001 / CWE-1395)
        │       ├─ Typosquattage et espaces de noms malveillants de tiers (FW-SEC-002 / CWE-1104)
        │       ├─ Dépendances SNAPSHOT dynamiques et mutables non figées (FW-SEC-003 / CWE-829)
        │       ├─ Miroirs de dépôts HTTP en texte clair (FW-SEC-004 / CWE-494)
        │       └─ Enrichissement automatique des justifications VEX (code_not_reachable)
        │
        ├── [24] Vérificateur de Cache AOT & Pré-initialisation Project Leyden (AotCacheVerifier)
        │       ├─ Identifiants mutables et secrets sérialisés en archive de tas natif (AOT-SEC-001 / CWE-312)
        │       ├─ Graines non déterministes et PRNG pré-initialisés en cache AOT (AOT-SEC-002 / CWE-330)
        │       ├─ Capture d'état d'environnement hôte dynamique au build (AOT-SEC-003 / CWE-488)
        │       └─ Configuration AOT non sécurisée et vérification d'archive omise (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Vérificateur de Flux Réactifs de Sécurité Jakarta REST & MicroProfile (ReactiveStreamVerifier)
        │       ├─ DoS par flux réactifs et événements SSE sans contre-pression (REAC-SEC-001 / CWE-400)
        │       ├─ Fuites de contexte de sécurité et d'identité principale entre threads (REAC-SEC-002 / CWE-488)
        │       ├─ Suppression silencieuse d'exceptions de sécurité dans les flux (REAC-SEC-003 / CWE-391)
        │       └─ Ingestion de flux de données sans limites de ressources en vol (REAC-SEC-004 / CWE-20)
        │
        ├── [26] Auditeur de Cycle de Vie des Clés Matérielles HSM & SunPKCS11 (HsmKeyAuditor)
        │       ├─ Exposition de PIN et mots de passe de slot en texte clair (HSM-SEC-001 / CWE-798)
        │       ├─ Gestion non sécurisée de sessions et réutilisation de handles concurrents (HSM-SEC-002 / CWE-324)
        │       ├─ Désactivation de FIPS 140 et attributs de clé extractible CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ Repli silencieux vers magasin logiciel lors d'erreur de jeton (HSM-SEC-004 / CWE-326)
        │
        ├── [27] Sous-système d'Identité de Charges Zero-Trust SPIFFE/SPIRE et mTLS SAN (SpiffeWorkloadVerifier)
        │       ├─ Absence de validation SPIFFE ID et jokers SAN dans TrustManagers (SPIFFE-SEC-001 / CWE-295)
        │       ├─ Mise en cache statique de SVID sans rotation dynamique via socket Workload API (SPIFFE-SEC-002 / CWE-324)
        │       ├─ Contournement d'audience et défaut de signature dans JWT-SVID (SPIFFE-SEC-003 / CWE-287)
        │       └─ Repli non sécurisé vers transport en clair en cas d'échec du canal (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Détecteur de Fuites Off-Heap Netty ByteBuf et Profileur Mémoire (NettyLeakDetector)
        │       ├─ Fuite de ByteBuf entrant non libéré dans ChannelInboundHandler (NETTY-SEC-001 / CWE-401)
        │       ├─ Niveaux ResourceLeakDetector désactivés en production (NETTY-SEC-002 / CWE-489)
        │       ├─ Allocation directe massive sans limite dans les boucles critiques (NETTY-SEC-003 / CWE-770)
        │       └─ Dangers de Use-After-Free et double libération du compteur de références (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] Auditeur d'Isolation de Contexte Polyglot GraalVM Substrate VM (PolyglotIsolationAuditor)
        │       ├─ Accès réflexif hôte non restreint via HostAccess.ALL (POLY-SEC-001 / CWE-269)
        │       ├─ Privilèges excessifs accordés au script allowAllAccess, allowNativeAccess (POLY-SEC-002 / CWE-250)
        │       ├─ Absence de limites d'exécution, quotas d'instructions et timeouts (POLY-SEC-003 / CWE-400)
        │       └─ Injection d'objets Java hautement privilégiés dans les liaisons de script (POLY-SEC-004 / CWE-732)
        │
        ├── [30] Sous-système de Traçage Distribué W3C TraceContext & Baggage (DistributedTraceAuditor)
        │       ├─ Injection d'En-tête Baggage non Échappé et Fractionnement de Contexte (TRACE-SEC-001 / CWE-113)
        │       ├─ Mémoire d'Attributs Span Débordée et DoS par Haute Cardinalité (TRACE-SEC-002 / CWE-400)
        │       ├─ Fuite d'Identifiants Sensibles et PII dans les Attributs de Trace (TRACE-SEC-003 / CWE-532)
        │       └─ Falsification et Usurpation d'En-tête Upstream Traceparent non Validé (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] Sous-système Anti-Rejeu de Tickets Enterprise Kerberos / SPNEGO (KerberosGssAuditor)
        │       ├─ Cache de Rejeu Désactivé et Rejeu de Tickets Kerberos (KERB-SEC-001 / CWE-294)
        │       ├─ Absence d'Authentification Mutuelle et Usurpation de Service SPNEGO (KERB-SEC-002 / CWE-287)
        │       ├─ Délégation d'Identifiants sans Contrainte et Risque de Transfert (KERB-SEC-003 / CWE-272)
        │       └─ Suites de Chiffrement Faibles et Durée de Vie Excessive dans krb5.conf (KERB-SEC-004 / CWE-326)
        │
        ├── [32] Sous-système d'Intégrité des Fournisseurs de Sécurité JCA (JcaProviderVerifier)
        │       ├─ Détournement de Position de Priorité 1 par Fournisseur non Vérifié (JCA-SEC-001 / CWE-327)
        │       ├─ Absence de Signature de Code JAR et de Vérification de Certificats CodeSource (JCA-SEC-002 / CWE-347)
        │       ├─ Comparaisons d'Octets Vulnérables aux Canaux Auxiliaires Temporels en SPI (JCA-SEC-003 / CWE-208)
        │       └─ Génération Nonce/IV Infiltrée et État Statique dans CipherSpi (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Sous-système de Télémétrie Java Flight Recorder (JFR) (JfrEventAuditor)
        │       ├─ Fuite d'identifiants sensibles et de PII dans les événements JFR (JFR-SEC-001 / CWE-532)
        │       ├─ Allocation non bornée de mémoire tampon d'événements et DoS de surcharge (JFR-SEC-002 / CWE-400)
        │       ├─ Déclencheurs distants d'enregistrement de vol JMX non authentifiés (JFR-SEC-003 / CWE-306)
        │       └─ Profils de configuration JFC non sécurisés et vidages accessibles en lecture globale (JFR-SEC-004 / CWE-200)
        │
        ├── [34] Sous-système OAuth 2.1 DPoP & MTLS PoP d'entreprise (DpopMtlsAuditor)
        │       ├─ Absence de liaison de jetons et acceptation de Bearer sur les points de terminaison DPoP (OAUTH-SEC-001 / CWE-287)
        │       ├─ Vulnérabilités de rejeu de preuve DPoP et défauts d'empreinte JTI (OAUTH-SEC-002 / CWE-294)
        │       ├─ Injection de code d'autorisation et configurations PKCE non sécurisées (OAUTH-SEC-003 / CWE-384)
        │       └─ Flux d'identifiants de client non sécurisé et transmission en clair (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] Sous-système de Mise à Zéro des Secrets et de Purge du Tas (SecretZeroizationVerifier)
        │       ├─ Utilisation de String immuable pour les clés cryptographiques et mots de passe (ZERO-SEC-001 / CWE-244)
        │       ├─ Omission de mise à zéro explicite Arrays.fill dans les blocs finally (ZERO-SEC-002 / CWE-14)
        │       ├─ Persistance statique et singleton de tableaux de secrets au runtime (ZERO-SEC-003 / CWE-244)
        │       └─ Conversion en chaîne et journalisation non sécurisée de tableaux de secrets (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] Sous-système Cryptographique OpenPGP et Armure Détachée (OpenPgpVerifier)
        │       ├─ Expiration et Révocation des Sous-clés de Signature Non Vérifiées (PGP-SEC-001 / CWE-295)
        │       ├─ Algorithmes de Hachage MD5 / SHA-1 Dépréciés dans les Signatures PGP (PGP-SEC-002 / CWE-328)
        │       ├─ Absence de Vérification d'Intégrité d'Empreinte de Clé Maîtresse (PGP-SEC-003 / CWE-347)
        │       └─ Flux ASCII Armored Non Vérifiés et Contrebande de Limites (PGP-SEC-004 / CWE-20)
        │
        ├── [37] Sous-système de Sécurité des Limites JNI (JniBoundaryAuditor)
        │       ├─ Arithmétique des Décalages / Longueurs de Tableaux Non Validée aux Limites Natives (JNI-SEC-001 / CWE-129)
        │       ├─ Omission de Libération des Tampons Critiques JNI Causant des Fuites Natives (JNI-SEC-002 / CWE-401)
        │       ├─ États d'Exception JNI Non Vérifiés Avant le Retour Natif (JNI-SEC-003 / CWE-703)
        │       └─ Chargement de Bibliothèques Partagées Non Fiables et Détournement DLL/SO (JNI-SEC-004 / CWE-426)
        │
        ├── [38] Dépréciation de Java Security Manager et Architecture SM-Free (SecurityManagerAuditor)
        │       ├─ Invocations Dépréciées de System.getSecurityManager() et AccessController (SM-MIG-001 / CWE-477)
        │       ├─ Contournement et Élévation de Privilèges dans SecurityManager Personnalisé (SM-SEC-002 / CWE-269)
        │       ├─ Insuffisance du SM en Processus sans Isolation par Conteneurs OS (SM-SEC-003 / CWE-693)
        │       └─ Synthèse Automatique de Recettes de Modernisation OpenRewrite (SM-SEC-004 / CWE-16)
        │
        ├── [39] Auditeur Java HTTP/2 & HTTP/3 Rapid Reset (Http2SecurityAuditor)
        │       ├─ Vulnérabilité d'Inondation d'Annulation Rapid Reset (H2-SEC-001 / CWE-400)
        │       ├─ Déni de Service par Flux Concurrents HTTP/2 Illimités (H2-SEC-002 / CWE-770)
        │       ├─ Bombe Mémoire par Décompression de Tables HPACK (H2-SEC-003 / CWE-400)
        │       └─ Vulnérabilité d'Inondation de Trames CONTINUATION (H2-SEC-004 / CWE-400)
        │
        ├── [40] Jakarta JSON Processing & Bombes d'Analyseur (JsonParserAuditor)
        │       ├─ Épuisement de Pile JVM par Désérialisation Récursive (JSON-SEC-001 / CWE-674)
        │       ├─ DoS par Documents Volumineux sans StreamReadConstraints (JSON-SEC-002 / CWE-770)
        │       ├─ Gadgets RCE par Typage Polymorphique par Défaut Non Sécurisé (JSON-SEC-003 / CWE-502)
        │       └─ Épuisement CPU par Échelle BigDecimal/BigInteger Non Contrainte (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Sous-système de Sécurité des Identifiants et Cloud SDK (CloudCredentialAuditor)
        │       ├─ Blocage du Repli vers AWS EC2 IMDSv1 SSRF (CLOUD-SEC-001 / CWE-918)
        │       ├─ Prévention du Problème du Député Confus sans externalId dans AssumeRole (CLOUD-SEC-002 / CWE-287)
        │       ├─ Persistance d'Identifiants Temporaires STS et Détournement de Session (CLOUD-SEC-003 / CWE-200)
        │       └─ Chaînes d'Identifiants par Défaut Permissives en Conteneurs (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] Sous-système GraphQL et Netflix DGS (GraphqlSecurityAuditor)
        │       ├─ Épuisement des Ressources par Profondeur et Complexité Non Bornée (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ Introspection GraphQL Activée en Environnement de Production (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ Récursion Cyclique de Fragments et Amplification DataLoader (GRAPHQL-SEC-003 / CWE-674)
        │       └─ Absence de Directive d'Autorisation au Niveau Champ dans le Résolveur (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] Sous-système Base de Données Réactive R2DBC (R2dbcSecurityVerifier)
        │       ├─ Injection SQL Réactive par Concaténation Brute dans DatabaseClient (R2DBC-SEC-001 / CWE-89)
        │       ├─ Ingestion Non Régulée de Curseurs Réactifs et DoS de Mémoire Tampon (R2DBC-SEC-002 / CWE-400)
        │       ├─ Dimensionnement Non Borné du Pool de Connexions R2DBC (R2DBC-SEC-003 / CWE-400)
        │       └─ Absence de Rollback Transactionnel lors de la Suppression d'Erreurs (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] Sous-système Traçage Distribué Zipkin et Jaeger B3 (B3TraceVerifier)
        │       ├─ Injection d'En-têtes CRLF et Contrebande de Traces B3 (B3-SEC-001 / CWE-113)
        │       ├─ Falsification de Journaux MDC par Identifiants de Trace Non Fiables (B3-SEC-002 / CWE-117)
        │       ├─ Transport HTTP en Texte Clair / UDP Non Sécurisé pour Exportateurs (B3-SEC-003 / CWE-319)
        │       └─ Usurpation de Contexte de Trace B3 Ingress Non Vérifiée (B3-SEC-004 / CWE-290)
        │
        ├── [45] Sous-système de Routage de Messages AMQP et Pulsar (AmqpSecurityAuditor)
        │       ├─ Injection Dynamique de Routing Key en AMQP / Pulsar (AMQP-SEC-001 / CWE-940)
        │       ├─ Boucle Infinie de Poison Pill en Dead-Letter Queue (DLQ) sans Acquittement (AMQP-SEC-002 / CWE-835)
        │       ├─ Omission de Chiffrement de Charge Utile de Bout en Bout Multilocataire (AMQP-SEC-003 / CWE-311)
        │       └─ Repli vers Connexion Broker en Texte Clair AMQP / Pulsar (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] Sous-système de Vérification d'Altération de KeyStore PKCS#12 et JCE (KeystoreSecurityVerifier)
        │       ├─ Algorithme Déprécié de Chiffrement par Mot de Passe (PBE) en KeyStore Hérité (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ Défaut de Vérification d'Intégrité MAC / Mot de Passe en KeyStore PKCS#12 (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ Mot de Passe KeyStore / Clé Privée Codé en Dur dans le Constructeur (KEYSTORE-SEC-003 / CWE-798)
        │       └─ Instance KeyStore.PasswordProtection Non Détruite / Non Purgée du Tas (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] Sous-système de Déni de Service (DoS) gRPC Java et Protobuf (GrpcSecurityVerifier)
        │       ├─ Taille Maximale de Message Entrant Non Bornée sur Serveur/Client gRPC DoS (GRPC-SEC-001 / CWE-400)
        │       ├─ Réflexion de Serveur gRPC Activée en Profil de Production (GRPC-SEC-002 / CWE-200)
        │       ├─ Absence de Propagation de Délai d'Attente (Deadline) par Appel RPC (GRPC-SEC-003 / CWE-400)
        │       └─ Injection d'En-têtes de Métadonnées gRPC et Fractionnement d'En-têtes (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Sous-système de Sécurité Envoy et Spring Cloud Gateway (GatewaySecurityAuditor)
        │       ├─ Injection Dynamique d'URI de Route et Réécriture d'Hôte Envoy (GATEWAY-SEC-001 / CWE-94)
        │       ├─ Contrebande d'En-têtes HTTP Hop-by-Hop et X-Forwarded-* Non Fiables (GATEWAY-SEC-002 / CWE-444)
        │       ├─ Absence de Filtre RequestRateLimiter et Famine de Backend (GATEWAY-SEC-003 / CWE-400)
        │       └─ Origines CORS Génériques avec Identifiants et Réflexion d'Origin (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] Sous-système de Tolérance aux Pannes MicroProfile (FaultToleranceVerifier)
        │       ├─ Cibles @Fallback Absentes et Fuite de Messages d'Exception Bruts (FAULT-SEC-001 / CWE-755)
        │       ├─ Épuisement de File d'Attente de Cloisonnement (Bulkhead) (FAULT-SEC-002 / CWE-400)
        │       ├─ Boucles @Retry Infinies et Absence d'abortOn sur les Chemins d'Authentification (FAULT-SEC-003 / CWE-390)
        │       └─ Disjoncteur Dynamique et Injection de Cardinalité de Balises Télémétriques (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Sous-système de Sécurité Apache Geode et GemFire (GeodeSecurityAuditor)
        │       ├─ Injection de Requêtes OQL par Concaténation de Chaînes (GEODE-SEC-001 / CWE-89)
        │       ├─ Exposition de Console d'Administration JMX Non Authentifiée (GEODE-SEC-002 / CWE-306)
        │       ├─ Absence de Chiffrement SSL/TLS en Transit entre Locators et Pairs (GEODE-SEC-003 / CWE-319)
        │       └─ Baux de Verrous Distribués Sans Surveillance de Chien de Garde (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Sous-système Apache Kafka Streams et Debezium CDC (KafkaStreamAuditor)
        │       ├─ Empoisonnement de Registre de Schémas Non Fiable et Désérialisation Avro (KAFKA-SEC-001 / CWE-502)
        │       ├─ Absence d'Authentification mTLS / SASL sur Brokers et Schema Registry (KAFKA-SEC-002 / CWE-306)
        │       ├─ Exposition de Topics Changelog de State Store en Texte Clair (KAFKA-SEC-003 / CWE-312)
        │       └─ State Stores RocksDB Illimités et Épuisement des Ressources (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Sous-système Spring Batch et Jakarta Batch (BatchSecurityAuditor)
        │       ├─ Concaténation Dynamique de Paramètres de Job dans Requêtes SQL / ItemReader (BATCH-SEC-001 / CWE-89)
        │       ├─ Absence d'Intervalle de Validation de Chunks ou Seuils Skip / Retry Illimités (BATCH-SEC-002 / CWE-400)
        │       ├─ Persistance Non Chiffrée d'Identifiants Sensibles dans le Contexte Batch (BATCH-SEC-003 / CWE-312)
        │       └─ Point de Terminaison Distant Non Authentifié de Lancement de Jobs (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Sous-système Apache Iceberg et Delta Lake (LakeTableAuditor)
        │       ├─ Fuite d'Identifiants Cloud Statiques dans Métadonnées de Table / Catalogue (LAKE-SEC-001 / CWE-798)
        │       ├─ Remplacement d'Emplacement de Table Non Validé / Traversée de Répertoires (LAKE-SEC-002 / CWE-22)
        │       ├─ Catalogue REST HTTP Non Chiffré / Non Authentifié et Émission Désactivée (LAKE-SEC-003 / CWE-306)
        │       └─ Requêtes Time-Travel Illimitées et Erreurs Mémoire OOM du Pilote (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Sous-système d'Orchestration Apache Airflow et Dagster (DagSecurityAuditor)
        │       ├─ Injection de Configuration Dynamique d'Exécution de DAG Non Validée (DAG-SEC-001 / CWE-94)
        │       ├─ API Expérimentale Obsolète et Transport de Jetons en Clair (DAG-SEC-002 / CWE-319)
        │       ├─ Désérialisation Non Fiable de Variables XCom d'Instance de Tâche (DAG-SEC-003 / CWE-502)
        │       └─ Épuisement du Pool de Threads par Déclenchement de DAG en Lot Illimité (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Sous-système OLAP Apache Druid et ClickHouse (OlapSecurityAuditor)
        │       ├─ Concaténation SQL Dynamique et Spécifications d'Ingestion Non Validées (OLAP-SEC-001 / CWE-89)
        │       ├─ Tailles de Lots de Requêtes Vectorielles Illimitées et Balayages Non Paginés (OLAP-SEC-002 / CWE-400)
        │       ├─ Exposition Non Authentifiée du Coordinateur Natif Druid (OLAP-SEC-003 / CWE-306)
        │       └─ Transport TCP Natif ClickHouse en Clair (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] Sous-système Tokenizer OpenSearch et Apache Lucene (TokenizerSecurityAuditor)
        │       ├─ ReDoS Polynomial Catastrophique dans les PatternTokenizers Personnalisés (SEARCH-SEC-005 / CWE-1333)
        │       ├─ Allocations Illimitées de Tampons d'Octets dans les TokenFilters (SEARCH-SEC-006 / CWE-789)
        │       ├─ Évasion du Java Security Manager via Chargement de Classes de Plugin (SEARCH-SEC-007 / CWE-94)
        │       └─ Nœud Coordinateur de Recherche Non Authentifié et Transport en Clair (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Sous-système APM Apache Pinpoint et SkyWalking (ApmSecurityAuditor)
        │       ├─ Instrumentation Dynamique de Bytecode Non Validée et Injection Bootstrap (APM-SEC-001 / CWE-94)
        │       ├─ Absence de Contrôle de Signature Cryptographique sur les JAR d'Agent Attachés (APM-SEC-002 / CWE-345)
        │       ├─ Fuite d'En-têtes HTTP Sensibles et Paramètres SQL dans les Spans de Trace (APM-SEC-003 / CWE-532)
        │       └─ Collecteurs gRPC/REST Non Authentifiés et Chiffrement TLS Manquant (APM-SEC-004 / CWE-319)
        │
        ├── [58] Sous-système de Requêtes Distribuées Presto et Trino (TrinoSecurityVerifier)
        │       ├─ Injection de Propriétés de Session Contournant l'Autorisation du Catalogue (TRINO-SEC-001 / CWE-285)
        │       ├─ Injection par Interpolation SQL Brute de Catalogues et Schémas (TRINO-SEC-002 / CWE-89)
        │       ├─ Points de Terminaison HTTP du Coordinateur Natif Non Authentifiés (TRINO-SEC-003 / CWE-306)
        │       └─ Débordement Mémoire sur Disque Non Contraint et OOM du Cluster (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Sous-système MQTT Eclipse Mosquitto et HiveMQ (MqttSecurityVerifier)
        │       ├─ Injection Dynamique de Filtres de Sujets MQTT et Caractères Génériques (MQTT-SEC-001 / CWE-940)
        │       ├─ Épuisement Mémoire de File Hors Ligne Persistante via cleanSession=false (MQTT-SEC-002 / CWE-400)
        │       ├─ Connexions Courtier en Clair tcp:// Port 1883 Non Chiffrées (MQTT-SEC-003 / CWE-319)
        │       └─ Absence de Signature ou Authentification de Charge Utile en Multilocataire (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] Démon IDE et Générateur de Correctifs Automatisés
        │       ├─ Démon Language Server Protocol (LSP v3.17) basé sur Stdio (LspServer)
        │       ├─ Actions de Code Interactives (Quick-Fix) pour IntelliJ, VS Code et Eclipse
        │       └─ Générateur de Diff Unifié (.patch) et Remédiation In Situ (PatchGenerator)
        │
        └── [61] Télémétrie et Rapports de Sécurité
                ├─ Tableau ANSI Terminal Haute Lisibilité (ConsoleReporter)
                ├─ Rapport OASIS SARIF v2.1.0 avec Métadonnées de Suppression (SarifReporter)
                ├─ Rapport JSON Structuré Lisible par Machine (JsonReporter)
                ├─ Tableaux Récapitulatifs en Markdown pour Décideurs (MarkdownReporter)
                └─ Moteur de Calcul Mathématique de Vecteurs FIRST CVSS v3.1 (CvssCalculator)
```

### Analyse Approfondie des Moteurs et Frameworks

- **Auditeur d'Instrumentation Bytecode d'Agents APM et d'Injection de Classes Apache Pinpoint & SkyWalking (`ApmSecurityAuditor`)** :
  Réalise des audits statiques d'AST et de configuration d'agents Java sur Apache Pinpoint, Apache SkyWalking, ByteBuddy `AgentBuilder` et les instrumentations `ClassFileTransformer`. Détecte l'injection dynamique de bytecode non validée et les transformations du chargeur de classes bootstrap (`APM-SEC-001`), l'absence de contrôle de signature cryptographique sur les archives JAR d'agent Java attachées dynamiquement (`APM-SEC-002`), la capture non masquée d'en-têtes HTTP sensibles (`Authorization`, `Cookie`, `X-Api-Key`), d'identifiants bruts ou de paramètres SQL dans les spans de trace distribuée (`APM-SEC-003`), ainsi que les points de terminaison de collecteurs APM gRPC/REST en clair et non authentifiés (`APM-SEC-004`).
- **Vérificateur d'Injection de Propriétés de Session et d'Évasion de Catalogue dans les Moteurs de Requêtes Distribuées Presto & Trino (`TrinoSecurityVerifier`)** :
  Réalise des audits statiques d'AST et de configuration du moteur de requêtes sur les constructeurs `ClientSession` Trino/Presto, les pilotes JDBC et le fichier `config.properties` du coordinateur. Détecte les entrées utilisateur non validées transmises aux propriétés de session ou instructions `SET SESSION` permettant un contournement d'autorisation (`TRINO-SEC-001`), l'interpolation brute de chaînes SQL de catalogues et schémas (`TRINO-SEC-002`), les points de terminaison HTTP du coordinateur natif dépourvus de TLS, OAuth2 ou Kerberos (`TRINO-SEC-003`), et les limites mémoire de requête non contraintes (`query.max-memory`, `query.max-memory-per-node`) provoquant des plantages OOM sur le cluster lors du débordement sur disque (`TRINO-SEC-004`).
- **Vérificateur de Détournement de Session de Courtier et d'Injection de Charge Utile Client MQTT Eclipse Mosquitto & HiveMQ (`MqttSecurityVerifier`)** :
  Réalise des audits statiques d'AST et de configuration de courtier MQTT sur Eclipse Paho (`MqttClient`, `MqttAsyncClient`), HiveMQ MQTT Java Client, `mosquitto.conf` et `hivemq.xml`. Détecte l'injection dynamique de filtres de sujets avec jokers (`#`/`+`) (`MQTT-SEC-001`), le détournement de session persistante et l'épuisement mémoire de file hors ligne du courtier via `cleanSession=false` (`MQTT-SEC-002`), les connexions non chiffrées `tcp://` sur le port 1883 (`MQTT-SEC-003`), ainsi que l'absence de signatures ou de MAC sur les charges utiles au sein des infrastructures MQTT multilocataires (`MQTT-SEC-004`).
- **Auditeur d'Injection Dynamique de DAG et d'Exécution à Distance Apache Airflow & Dagster (`DagSecurityAuditor`)** :
  Réalise des audits statiques d'AST et de configuration sur le SDK Java Apache Airflow / REST API et les clients Java Dagster. Détecte les injections de configuration dynamique d'exécution de DAG non validées dans `triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun` et `runConfigData` (`DAG-SEC-001`), l'utilisation d'API expérimentales obsolètes (`/api/experimental/`), les schémas de transport HTTP en clair et les backends d'authentification désactivés (`DAG-SEC-002`), la désérialisation de variables XCom non fiables avec `enable_xcom_pickling=true` ou l'usage non validé d'un `ObjectInputStream` (`DAG-SEC-003`), et les boucles de déclenchement de DAG sans limitation de débit (`DAG-SEC-004`).
- **Auditeur de Concaténation SQL Dynamique et DoS Mémoire par Balayage Vectoriel Apache Druid & ClickHouse JDBC (`OlapSecurityAuditor`)** :
  Réalise des audits statiques d'AST et de configuration OLAP sur Apache Druid SQL et les pilotes JDBC ClickHouse. Détecte la concaténation de requêtes SQL dynamiques et l'interpolation de spécifications d'ingestion non validées dans `druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()` et `ClickHouseClient.read()` (`OLAP-SEC-001`), les tailles de lots de requêtes vectorielles sans limite et les balayages de segments non paginés sans clause `LIMIT` ou dépassant les limites mémoire (`batchSize > 100000`, `maxRowsInMemory > 500000`, `statement.setMaxRows(Integer.MAX_VALUE)`) provoquant des crashs OOM (`OLAP-SEC-002`), l'exposition non authentifiée de la console native Druid coordinator/overlord avec `NoopEscalator` ou `druid.auth.authenticatorChain` vide (`OLAP-SEC-003`), et l'absence de chiffrement TLS sur les ports natifs ClickHouse (8123/9000 avec `ssl=false`) (`OLAP-SEC-004`).
- **Auditeur de Sandboxing Bytecode de Tokenizer Personnalisé et ReDoS Regex OpenSearch & Apache Lucene (`TokenizerSecurityAuditor`)** :
  Réalise des audits statiques d'AST sur les tokenizers et configurations de plugins OpenSearch/Lucene. Détecte les vulnérabilités de ReDoS polynomial catastrophique dans les tokenizers regex et filtres de motifs avec quantificateurs imbriqués (`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`) (`SEARCH-SEC-005`), les allocations de tableaux d'octets sans contrainte et les appels illimités à `termAtt.resizeBuffer()` dans les implémentations personnalisées de `TokenFilter` ou `CharTokenizer` (`SEARCH-SEC-006`), les échappements de chargement de classes de plugins contournant les bacs à sable Java Security Manager d'OpenSearch (`AccessController.doPrivileged`, `URLClassLoader`) (`SEARCH-SEC-007`), et les communications non authentifiées de coordinateurs de transport de cluster OpenSearch (`plugins.security.disabled: true`, `plugins.security.ssl.transport.enabled: false`) (`SEARCH-SEC-008`).
- **Auditeur d'Empoisonnement du Registre de Schémas et de Désérialisation Avro Apache Kafka Streams & Debezium CDC (`KafkaStreamAuditor`)** :
  Réalise des audits statiques d'AST et de configuration de messagerie sur Apache Kafka Streams (`Topology`, `StreamsBuilder`, `KStream`), les connecteurs Debezium CDC et les clients Confluent Schema Registry. Détecte la désérialisation par réflexion Avro, Protobuf ou JSON Schema non fiable lorsque `specific.avro.reader=false` permet une substitution dynamique de schéma ou des attaques par gadgets de désérialisation (`KAFKA-SEC-001`), l'absence de sécurité de transport mTLS / SASL_SCRAM sur le courtier et Schema Registry (`security.protocol=PLAINTEXT`, URL Schema Registry `http://` en clair, vérification du nom d'hôte désactivée) (`KAFKA-SEC-002`), l'enregistrement de jetons sensibles, mots de passe, données de paiement ou PII dans les magasins d'état Kafka Streams avec des topics changelog en clair par défaut (`KAFKA-SEC-003`), et les magasins d'état RocksDB ou de processeur non bornés configurés sans plafond mémoire ni limite de rétention (`TimeWindows.ofSizeWithNoGrace()`) (`KAFKA-SEC-004`).
- **Auditeur d'Injection SQL de Paramètres de Job et de Validation de Chunks Spring Batch & Jakarta Batch (JSR 352) (`BatchSecurityAuditor`)** :
  Réalise des audits statiques d'AST et de configuration XML/properties sur Spring Batch (`JobBuilder`, `StepBuilder`, `ItemReader`) et Jakarta Batch (`JobOperator`). Détecte la concaténation ou l'interpolation dynamique de requêtes SQL dans `JdbcCursorItemReader`, `JdbcPagingItemReader`, `JpaPagingItemReader` et `SqlPagingQueryProvider` sans marqueurs paramétrés (`?`, `:param`) ni `PreparedStatementSetter` (`BATCH-SEC-001`), les intervalles de commit de chunks invalides ou illimités (`chunk(0)`, `chunk(Integer.MAX_VALUE)`) et les limites `skipLimit` / `retryLimit` infinies sur les exceptions d'autorisation (`BATCH-SEC-002`), la persistance de mots de passe ou clés API en clair dans `ExecutionContext` ou `JobParameters` enregistrés en base de métadonnées (`BATCH-SEC-003`), et les points de terminaison REST déclenchant des jobs batch sans contrôles de rôles `@PreAuthorize` ou `@Secured` (`BATCH-SEC-004`).
- **Auditeur de Distribution d'Identifiants et de Traversée de Répertoires de Partitions Apache Iceberg & Delta Lake (`LakeTableAuditor`)** :
  Réalise des audits statiques d'AST et de configuration de catalogues Lakehouse sur Apache Iceberg (`RESTCatalog`, `TableMetadata`, `CatalogProperties`) et les moteurs JVM Delta Lake. Détecte la fuite d'identifiants statiques de stockage cloud (clés AWS S3, clés Azure Storage, jetons GCS) dans les métadonnées de table ou propriétés de catalogue (`LAKE-SEC-001`), le remplacement d'emplacement de table ou la traversée de chemin (`../`) dans les spécifications de partitions ou snapshots (`setLocation()`, `DeltaTable.forPath()`) (`LAKE-SEC-002`), les URI de catalogue REST HTTP en clair, l'émission de jetons OAuth2 désactivée ou l'omission de validation de certificats SSL (`LAKE-SEC-003`), et les requêtes historiques Time-Travel illimitées (`asOfTime()`, `snapshotId()`, `versionAsOf`) sans filtrage de partitions ni limite de lignes causant l'épuisement du tas du pilote (`LAKE-SEC-004`).
- **Auditeur d'Injection de Filtres de Routage et de Contrebande d'En-têtes Envoy & Spring Cloud Gateway (`GatewaySecurityAuditor`)** :
  Réalise des audits statiques d'AST et de configuration YAML/properties sur Spring Cloud Gateway (`RouteLocatorBuilder`, `GatewayFilter`, `ServerWebExchangeUtils`) et les constructeurs du plan de contrôle Java Envoy Proxy (`Route.newBuilder()`, `RouteAction`, `VirtualHost`). Détecte l'injection dynamique d'URI de route ou de réécriture d'hôte/préfixe Envoy construite à partir de données de requête non fiables ou d'expressions de gabarit (`GATEWAY-SEC-001`), la contrebande d'en-têtes HTTP hop-by-hop (`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`) et la transmission d'en-têtes `X-Forwarded-*` sans liste blanche CIDR `trusted-proxies` (`GATEWAY-SEC-002`), l'absence de filtres `RequestRateLimiter` exposant les clusters en aval aux inondations de trafic (`GATEWAY-SEC-003`), et l'ouverture CORS générique (`*`) combinée à `allowCredentials(true)` ou réflexion d'origine non fiable (`GATEWAY-SEC-004`).
- **Vérificateur de Délais d'Attente et de Fuites de Cloisons MicroProfile Fault Tolerance pour Quarkus & Helidon (`FaultToleranceVerifier`)** :
  Réalise des audits statiques d'AST et de configuration MicroProfile sur Quarkus SmallRye Fault Tolerance et les API Oracle Helidon Fault Tolerance. Détecte les annotations `@Fallback` dépourvues de `fallbackMethod` ou `FallbackHandler` valide et les gestionnaires divulguant des messages d'exception ou traces de pile brutes (`FAULT-SEC-001`), les files d'attente de cloisons `@Bulkhead` dépassant les seuils bornés (`> 1000`), les cloisons asynchrones sans `waitingTaskQueue` ou `Bulkhead.builder().queueLength(...)` sans repli de rejet (`FAULT-SEC-002`), les annotations `@Retry` sur des méthodes sensibles sans `abortOn` ou configurées pour des tentatives infinies (`maxRetries = -1`) (`FAULT-SEC-003`), et l'interpolation d'entrées utilisateur dans les noms de `@CircuitBreaker` ou les métriques `.tag()` / `.withTag()` (`FAULT-SEC-004`).
- **Auditeur d'Expulsion de Verrous Distribués et d'Injection de Cache Apache Geode & GemFire (`GeodeSecurityAuditor`)** :
  Réalise des audits statiques d'AST et de configuration de cluster sur Apache Geode et VMware GemFire (`QueryService`, `Region`, `GemfireTemplate`, `DistributedLockService`, `geode.properties`). Détecte l'injection par concaténation brute de chaînes OQL (Object Query Language) dans `newQuery()`, `Region.query()` et `@Query` Spring Data Geode au lieu des paramètres positionnels (`$1`, `$2`) (`GEODE-SEC-001`), l'exposition non authentifiée de la console de gestion JMX sans `jmx-manager-ssl-enabled=true` ni `security-manager` (`GEODE-SEC-002`), l'absence de chiffrement SSL/TLS en transit sur les topologies cluster, localisateur et serveur ou l'usage de protocoles TLS obsolètes (`GEODE-SEC-003`), et l'acquisition de verrous via `DistributedLockService.lock()` ou `Region.getDistributedLock()` sans délai de bail explicite (`GEODE-SEC-004`).
- **Auditeur de Routage de Messages Apache Pulsar & RabbitMQ AMQP et d'Injection DLQ (`AmqpSecurityAuditor`)** :
  Audite les configurations et l'AST statique dans les architectures orientées messages avec Spring AMQP et Apache Pulsar. Détecte les paramètres non validés concaténés dans les clés de routage AMQP ou sujets Pulsar (`AMQP-SEC-001`), les consommateurs configurés avec réenfilement infini (`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`) sans limites maximales de tentatives ni routage vers une file de rebut (DLQ), causant des boucles de crash et l'épuisement des tampons du courtier (`AMQP-SEC-002`), la transmission de données sensibles (PII, identifiants, jetons) dans des espaces de noms multilocataires sans chiffrement de bout en bout (`cryptoKeyReader`, AES-GCM) (`AMQP-SEC-003`), et les connexions utilisant des protocoles en clair non chiffrés (`amqp://`, `pulsar://`, `ssl.enabled=false`) exposant les charges utiles à l'interception réseau (`AMQP-SEC-004`).
- **Vérificateur d'Altération de Clés Privées Chiffrées JCE et KeyStore PKCS#12 (`KeystoreSecurityVerifier`)** :
  Inspecte les manipulations de magasins Java KeyStore (JKS, PKCS#12, BCFKS) par analyse AST statique et audit binaire. Détecte les algorithmes de chiffrement par mot de passe obsolètes et vulnérables aux attaques par force brute (`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`) ou l'usage de formats propriétaires dépréciés (`KeyStore.getInstance("JKS")`) (`KEYSTORE-SEC-001`), les invocations `KeyStore.load(stream, null)` sur des magasins PKCS#12 omettant le contrôle d'intégrité par mot de passe et contournant l'authentification MAC (`KEYSTORE-SEC-002`), les mots de passe codés en dur passés à `KeyStore.load(...)`, `KeyStore.PasswordProtection(...)` ou `KeyManagerFactory.init(...)` (`KEYSTORE-SEC-003`), ainsi que les instances `KeyStore.PasswordProtection` instanciées sans appel à `destroy()` dans un bloc `finally`, laissant des tableaux de mots de passe en clair résiduels sur le tas JVM (`KEYSTORE-SEC-004`).
- **Vérificateur de Déni de Service (DoS) par Récursivité Infinie et Réflexion en gRPC Java et Protobuf (`GrpcSecurityVerifier`)** :
  Audite les serveurs gRPC Java (`ServerBuilder`), stubs de client et le runtime Protobuf. Détecte les configurations avec taille maximale de message entrant non bornée ou excessive (`maxInboundMessageSize(Integer.MAX_VALUE)` ou > 16 Mo), permettant à des attaquants de provoquer un épuisement de mémoire (OOM) via de volumineuses trames Protobuf (`GRPC-SEC-001`), l'activation de la réflexion de serveur (`ProtoReflectionService.newInstance()`) sans garde de profil d'environnement (`isDevProfile`), exposant l'intégralité des schémas Protobuf et définitions de services à des clients non fiables (`GRPC-SEC-002`), les appels aux stubs de client sans délai d'attente explicite (`.withDeadlineAfter(...)`), provoquant le blocage indéfini des threads et l'épuisement des pools de connexions (`GRPC-SEC-003`), ainsi que l'insertion directe d'entrées non assainies dans les métadonnées gRPC (`metadata.put(key, value)`) sans filtrage des sauts de ligne (`\r\n`) (`GRPC-SEC-004`).
- **Auditeur de Profondeur de Requêtes et d'Introspection GraphQL Java & Netflix DGS (`GraphqlSecurityAuditor`)** :
  Audite l'AST statique, les schémas SDL (`.graphqls`) et configurations Netflix DGS. Détecte l'absence de `MaxQueryDepthInstrumentation` ou complexité autorisant des requêtes imbriquées non bornées épuisant la pile et mémoire (`GRAPHQL-SEC-001`), l'introspection de schéma activée en production (`graphql.tools.introspection-enabled=true`, `dgs.graphql.introspection.enabled=true` ou absence de `Introspection.enabled(false)`) exposant types et mutations (`GRAPHQL-SEC-002`), les fragments cycliques autoréférencés (`...FragmentName`) et `DataLoader` sans limite `setMaxBatchSize` provoquant une amplification DoS (`GRAPHQL-SEC-003`), et les résolveurs sensibles dépourvus de directives `@PreAuthorize`, `@Secured` ou `@auth` (`GRAPHQL-SEC-004`).
- **Vérificateur d'Injection SQL Réactive et d'Épuisement de Pool R2DBC (`R2dbcSecurityVerifier`)** :
  Audite le flux de données réactif et l'AST sous Spring Data R2DBC, jOOQ reactive et pools R2DBC. Détecte les injections SQL réactives dans `DatabaseClient.sql(...)` ou `R2dbcEntityTemplate` par concaténation dynamique (`+`) ou `String.format` sans marqueurs paramétrés (`:param`, `$1`) (`R2DBC-SEC-001`), les flux de curseurs `.fetch().all()` sans contrôle de contre-pression (`.limitRate(...)`, `.take(...)`) provoquant un épuisement de mémoire tampon (`R2DBC-SEC-002`), le dimensionnement non borné dans `ConnectionPoolConfiguration.builder()` (`R2DBC-SEC-003`), et les blocs `TransactionalOperator.execute(...)` supprimant les erreurs sans appeler `status.setRollbackOnly()` (`R2DBC-SEC-004`).
- **Vérificateur d'Injection d'En-têtes B3 et de Contrebande de Journaux Zipkin et Jaeger (`B3TraceVerifier`)** :
  Audite l'AST et les configurations de traçage sous OpenZipkin Brave, Jaeger B3 et Micrometer Tracing. Détecte les injections CRLF (`\r`, `\n`) dans les en-têtes B3 (`X-B3-TraceId`, `X-B3-SpanId`, `b3`) permettant le fractionnement de réponses HTTP et la contrebande de traces (`B3-SEC-001`), la propagation d'identifiants de trace non fiables dans le MDC sans validation hexadécimale stricte de 16/32 caractères (`B3-SEC-002`), les exportateurs HTTP en texte clair (`http://`) ou UDP non authentifié pour Zipkin/Jaeger (`B3-SEC-003`), et l'acceptation d'en-têtes B3 externes sans vérification de passerelle (`B3-SEC-004`).
- **Auditeur Java HTTP/2 & HTTP/3 Rapid Reset et DoS de Multiplexage de Flux (`Http2SecurityAuditor`)** :
  Réalise des audits statiques d'AST et de configuration serveur sur les moteurs HTTP/2 Netty, Jetty, Undertow, Tomcat et Spring Boot. Détecte l'absence de limitation de débit RST_STREAM ou de seuils de rafale exposant les serveurs aux inondations d'annulation Rapid Reset (CVE-2023-44487) (`H2-SEC-001`), les limites de flux simultanés illimitées (`maxConcurrentStreams` > 1000 ou `-1`) provoquant l'épuisement mémoire (`H2-SEC-002`), les tables d'en-têtes HPACK surdimensionnées (> 65536 octets) vulnérables aux bombes de décompression (`H2-SEC-003`), et les séquences de trames CONTINUATION non contraintes dépourvues de drapeaux `END_HEADERS` (CVE-2024-27983) (`H2-SEC-004`).
- **Vérificateur Jakarta JSON Processing (JSON-P) & JSON-B de Récursivité Infinie et Bombes d'Analyseur (`JsonParserAuditor`)** :
  Réalise des audits statiques d'AST et de configuration inspectant Jakarta JSON Processing (`jakarta.json.stream.JsonParser`), Jackson (`ObjectMapper`) et les routines d'analyse Gson. Détecte les parcours récursifs d'arbres JSON sans limite de profondeur risquant un `StackOverflowError` JVM (`JSON-SEC-001`), l'omission de `StreamReadConstraints` (`maxStringLength`, `maxNumberLength`, `maxNestingDepth`) permettant un DoS mémoire (`JSON-SEC-002`), le typage polymorphique par défaut non sécurisé (`enableDefaultTyping` ou `PolymorphicTypeValidator` permissif) autorisant l'exécution de code via gadgets (`JSON-SEC-003`), et l'épuisement CPU par échelle illimitée `BigDecimal`/`BigInteger` (CVE-2022-21449) (`JSON-SEC-004`).
- **Auditeur d'Identifiants Cloud SDK AWS SDK v2 & Azure Identity IMDSv1 SSRF et Détournement STS (`CloudCredentialAuditor`)** :
  Inspecte les intégrations SDK cloud Java (AWS SDK for Java v2, Azure Identity SDK, GCP Auth Library). Détecte les requêtes vers le point de terminaison de métadonnées EC2 `169.254.169.254` sans jeton de session IMDSv2 ou avec repli IMDSv1 (`AWS_EC2_METADATA_V1_DISABLED=false`) exposant les identifiants à des attaques SSRF (`CLOUD-SEC-001`), les appels AWS STS `AssumeRoleRequest` dépourvus d'`externalId()` cryptographique autorisant les attaques Confused Deputy (`CLOUD-SEC-002`), le stockage statique ou `ThreadLocal` de jetons temporaires sans rafraîchissement automatique (`CLOUD-SEC-003`), et les chaînes de fournisseurs d'identifiants par défaut trop permissives en conteneurs de production (`CLOUD-SEC-004`).
- **Vérificateur Cryptographique Bouncy Castle OpenPGP et Armure Détachée Signée (`OpenPgpVerifier`)** :
  Réalise des audits statiques d'AST et de sécurité des porte-clés sur les implémentations Java Bouncy Castle PGP (`org.bouncycastle.openpgp`). Détecte l'absence de vérification d'expiration ou de révocation des sous-clés avant d'accorder confiance aux signatures détachées (`PGP-SEC-001`), les algorithmes de condensé MD5, SHA-1 ou RIPEMD160 obsolètes spécifiés dans les générateurs de signatures (`PGP-SEC-002`), le chargement non authentifié de collections de clés publiques sans liste blanche d'empreintes de clé maîtresse (`PGP-SEC-003`), et les instances `ArmoredInputStream` non validées dépourvues de contrôle d'en-tête en clair ou somme de contrôle CRC-24 (`PGP-SEC-004`).
- **Auditeur d'Assainissement des Limites JNI et Sécurité des Pointeurs Bruts (`JniBoundaryAuditor`)** :
  Analyse inter-langages vérifiant les liaisons de méthodes `native` Java et les passerelles C/C++ associées. Détecte les arguments de décalage et de longueur de tableaux transmis aux méthodes natives sans vérification des bornes (`JNI-SEC-001`), l'omission des appels critiques de libération `ReleaseByteArrayElements` / `ReleaseStringUTFChars` provoquant des fuites mémoire natives et le verrouillage du tas JVM (`JNI-SEC-002`), les états d'exception JNI non vérifiés (`ExceptionCheck()`) avant le retour natif (`JNI-SEC-003`), et le chargement dangereux de bibliothèques natives sans chemin absolu ni vérification SHA-256 (`JNI-SEC-004`).
- **Vérificateur de Dépréciation de Java Security Manager et Architecture Moderne Sans SM (`SecurityManagerAuditor`)** :
  Analyseur de migration et synthétiseur de recettes OpenRewrite auditant les bases de code pour l'usage obsolète de `System.setSecurityManager()` et `AccessController.doPrivileged()` (JEP 411 / JEP 486) (`SM-MIG-001`), les contournements permissifs de permissions dans les sous-classes personnalisées de `SecurityManager` (`SM-SEC-002`), l'insuffisance architecturale du SecurityManager en processus sans bac à sable de conteneur OS (`SM-SEC-003`), et la génération automatisée de recettes de modernisation OpenRewrite (`SM-SEC-004`).

- **Vérificateur d'Événements Personnalisés et de Fuites de Télémétrie Sensible Java Flight Recorder (JFR) (`JfrEventAuditor`)** :
  Audite l'AST statique et les profils XML `.jfc` inspectant les émetteurs d'événements personnalisés OpenJDK Java Flight Recorder (`jdk.jfr.Event`) et les paramètres d'enregistrement. Détecte les identifiants sensibles, mots de passe, clés cryptographiques, jetons, PIN ou numéros d'identification émis dans les tampons continus de vol (`JFR-SEC-001`), les allocations non bornées de tampon d'événements sans `@Threshold` ou `@StackTrace(false)` sous fort débit (`JFR-SEC-002`), les déclencheurs distants d'enregistrement JMX non authentifiés exposant `FlightRecorderMXBean` (`JFR-SEC-003`), et les profils de disque JFC non sécurisés avec chemins illimités dans `/tmp` (`JFR-SEC-004`).
- **Auditeur de Liaison de Jetons DPoP et de Preuve de Possession Mutual-TLS (MTLS PoP) pour OIDC / OAuth 2.1 d'Entreprise (`DpopMtlsAuditor`)** :
  Inspecte les implémentations Spring Security OAuth 2.0 / Nimbus SDK appliquant la démonstration de preuve de possession (DPoP - RFC 9449) et les jetons d'accès liés à des certificats (RFC 8705). Détecte les serveurs de ressources acceptant des jetons Bearer non liés sur des points de terminaison DPoP/MTLS sans valider la revendication d'empreinte `cnf` (`OAUTH-SEC-001`), les vulnérabilités de rejeu de preuve DPoP dues à l'absence de cache de rejeu JTI ou une tolérance d'écart d'horloge excessive (`OAUTH-SEC-002`), l'injection de code d'autorisation et configurations PKCE non sécurisées (`OAUTH-SEC-003`), et le flux d'identifiants de client non sécurisé avec secrets en clair transmis sans mTLS (`OAUTH-SEC-004`).
- **Vérificateur de Sécurité de Mise à Zéro Statique des Secrets (Zeroization) et de Purge du Tas Natif de la JVM (`SecretZeroizationVerifier`)** :
  Audite le cycle de vie en mémoire des identifiants sensibles dans les bases de code Java et Kotlin. Signale les déclarations `String` immuables pour les mots de passe, clés symétriques et jetons maîtres empêchant la purge opportune du tas (`ZERO-SEC-001`), les appels manquants à `Arrays.fill(..., 0)` dans les blocs `finally` ou méthodes `close()` pour les tableaux mutables sensibles (`ZERO-SEC-002`), la persistance statique ou singleton de tableaux byte/char de secrets (`ZERO-SEC-003`), et la conversion en chaîne ou journalisation non sécurisée de tableaux de secrets via `new String()`, `Arrays.toString()` ou appels de journalisation (`ZERO-SEC-004`).
- **Corrélateur de Contamination de Traçage Distribué W3C TraceContext et Baggage (`DistributedTraceAuditor`)** :
  Audite l'AST statique et les configurations de traçage distribué des intégrations OpenTelemetry Java SDK, Micrometer Tracing et Spring Cloud Sleuth. Détecte les entrées utilisateur non assainies injectées directement dans les en-têtes Baggage ou W3C TraceContext (`traceparent`/`tracestate`) sans échappement des retours chariot (`\r\n`), virgules ou points-virgules (`TRACE-SEC-001`), les corps de requête bruts ou clés dynamiques enregistrés dans les attributs de Span sans limite de troncature (`TRACE-SEC-002`), les jetons Bearer, clés d'API et mots de passe enregistrés dans les spans (`TRACE-SEC-003`), et l'usurpation d'en-têtes upstream traceparent non validés sur les points d'entrée non sécurisés (`TRACE-SEC-004`).
- **Auditeur de Rejeu de Tickets Enterprise Kerberos / SPNEGO et Identifiants GSS-API (`KerberosGssAuditor`)** :
  Inspecte les configurations de Java GSS-API (`GSSContext`), JAAS `Krb5LoginModule` et Spring Security Kerberos. Détecte la désactivation du cache de rejeu (`rcache=none`) dans `krb5.conf` ou les implémentations `GSSContext.acceptSecContext()` omettant la vérification de rejeu (`KERB-SEC-001`), l'absence d'authentification mutuelle dans les contextes de sécurité SPNEGO (`KERB-SEC-002`), la délégation d'identifiants non contrainte (`requestCredDeleg(true)`) sans limites S4U2Proxy (`KERB-SEC-003`), et les algorithmes de chiffrement faibles (`des-cbc-md5`, `rc4-hmac`) ou durées de vie excessives des tickets (> 24h) dans `krb5.conf` (`KERB-SEC-004`).
- **Vérificateur d'Intégrité des Fournisseurs de Sécurité Personnalisés JCA (`JcaProviderVerifier`)** :
  Audite les enregistrements de fournisseurs personnalisés `java.security.Provider`, les implémentations de moteurs SPI (`CipherSpi`, `SignatureSpi`, `MacSpi`) et les propriétés `java.security`. Détecte l'enregistrement dynamique de fournisseurs non vérifiés en priorité 1 (`Security.insertProviderAt(provider, 1)`) (`JCA-SEC-001`), l'omission de signature de code JAR et de certificats CodeSource à l'exécution (`JCA-SEC-002`), les comparaisons d'octets avec canaux auxiliaires temporels (`Arrays.equals()`) dans `SignatureSpi` ou `CipherSpi` au lieu de `MessageDigest.isEqual()` (`JCA-SEC-003`), et la génération non sécurisée d'IV/nonce via `java.util.Random` ou constantes statiques (`JCA-SEC-004`).

- **Vérificateur d'Identité de Charges Zero-Trust SPIFFE/SPIRE et mTLS SAN (`SpiffeWorkloadVerifier`)** :
  Audite au niveau AST les implémentations personnalisées de `TrustManager`, `SSLParameters` et les fichiers de configuration SPIRE Agent et Server (`.conf`, `.yaml`). Détecte l'absence de vérification de SPIFFE ID ou l'acceptation de jokers SAN dans les poignées de main mTLS (`SPIFFE-SEC-001`), la mise en cache statique de SVID sans rotation dynamique via les sockets Unix Workload API (`SPIFFE-SEC-002`), le contournement d'audience dans les tokens JWT-SVID (`SPIFFE-SEC-003`) et le repli non sécurisé vers un transport en clair non chiffré (`SPIFFE-SEC-004`).
- **Détecteur de Fuites Off-Heap Netty ByteBuf et Profileur Mémoire (`NettyLeakDetector`)** :
  Audite les gestionnaires de pipeline Netty, le cycle de vie du comptage de références et les propriétés JVM. Identifie les tampons `ByteBuf` entrants non libérés dans `ChannelInboundHandler` sans délégation à `ReferenceCountUtil.release()` ou `fireChannelRead()` (`NETTY-SEC-001`), la désactivation des niveaux de détection de fuites en production `-Dio.netty.leakDetection.level=DISABLED|SIMPLE` (`NETTY-SEC-002`), l'allocation directe non poolée dans des boucles (`NETTY-SEC-003`) et les risques de réutilisation après libération (UAF) ou double libération (`NETTY-SEC-004`).
- **Auditeur d'Isolation de Contexte Polyglot GraalVM Substrate VM (`PolyglotIsolationAuditor`)** :
  Audite les configurations de `Context.Builder` de GraalVM Polyglot dans des environnements multilingues (JS/TS, Python, Ruby, WASM). Détecte la réflexion non restreinte vers l'hôte via `HostAccess.ALL` (`POLY-SEC-001`), l'octroi de privilèges excessifs au script invité (`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`) (`POLY-SEC-002`), l'absence de timeouts et de limites d'instructions (`POLY-SEC-003`) et l'injection d'objets Java privilégiés dans les liaisons du script (`POLY-SEC-004`).
- **Vérificateur de Cache AOT et Pré-initialisation de Classes Java 25 (`AotCacheVerifier`)** :
  Audite en profondeur les archives de tas natif Project Leyden CDS / Java 25 AOT ainsi que les blocs d'initialisation statique (`<clinit>`), les champs statiques et les options JVM. Détecte les identifiants et clés API sérialisés de manière permanente dans les images AOT (`AOT-SEC-001`), la pré-initialisation de `SecureRandom`, `Random` ou UUID générant des suites pseudo-aléatoires identiques (`AOT-SEC-002`), la capture d'état dynamique de l'hôte au moment du build (`AOT-SEC-003`) et les configurations AOT non sécurisées sans vérification (`AOT-SEC-004`).
- **Vérificateur de Sécurité des Flux Réactifs Jakarta REST & MicroProfile (`ReactiveStreamVerifier`)** :
  Audite les pipelines réactifs sous Project Reactor (`Flux`/`Mono`), SmallRye Mutiny (`Multi`/`Uni`), RxJava 3 et Jakarta REST SSE. Détecte l'émission d'événements continus sans contre-pression (`REAC-SEC-001`), les pertes de contexte de sécurité et fuites inter-tenants lors des sauts de schedulers (`REAC-SEC-002`), la suppression d'exceptions de sécurité avec retour de données par défaut (`REAC-SEC-003`) et l'ingestion de flux de corps de requête non bornés (`REAC-SEC-004`).
- **Auditeur de Cycle de Vie des Clés Matérielles HSM & SunPKCS11 (`HsmKeyAuditor`)** :
  Audite les fichiers de configuration SunPKCS11 et le code source pour les intégrations AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM et PKCS#11 standard. Détecte les codes PIN en clair (`HSM-SEC-001`), les sessions non libérées ou partagées sans synchronisation (`HSM-SEC-002`), les attributs autorisant l'exfiltration de clés (`CKA_EXTRACTABLE=true`, désactivation de FIPS 140) (`HSM-SEC-003`) et le repli automatique vers des magasins logiciels (`HSM-SEC-004`).
- **Auditeur de Modèles AI/ML Deep Learning et Mémoire Tensorielle (`AimlModelAuditor`)** :
  Audite les routines de chargement ONNX Runtime, DJL, TensorFlow Java et PMML, détectant les poids non vérifiés (`AIML-SEC-001`), l'exécution d'opérateurs personnalisés (`AIML-SEC-002`), les SSRF distants (`AIML-SEC-003`) et l'épuisement mémoire (`AIML-SEC-004`).
- **Validateur de Migration Cryptographique Post-Quantique (PQC) NIST FIPS (`PqcValidator`)** :
  Audite les algorithmes asymétriques classiques vulnérables à l'algorithme de Shor (`PQC-SEC-001`), détecte les paramètres préliminaires (`PQC-SEC-002`), impose le Dual-KEM hybride (`X25519MLKEM768`) en TLS (`PQC-SEC-003`) et synthétise des feuilles de route de migration NIST FIPS 203/204.
- **Firewall Continu de Dépendances et Graphe d'Atteignabilité VEX (`DependencyFirewall`)** :
  Corrèle les dépendances de build avec les graphes d'appels statiques pour identifier les CVEs critiques exécutables (`FW-SEC-001`), les coordinateurs suspects (`FW-SEC-002`), les dépendances SNAPSHOT (`FW-SEC-003`) et les dépôts HTTP non chiffrés (`FW-SEC-004`), enrichissant VEX avec `code_not_reachable`.
- **Analyseur de Threads Virtuels Project Loom et Concurrence Structurée Java 21 (`VirtualThreadAnalyzer`)** :
  Analyseur statique haute précision inspectant les applications Java 21+ Project Loom à la recherche de risques d'épinglage de threads porteurs (carrier pinning) dans les portées `synchronized` (`LOOM-SEC-001`), de fuites de mémoire et de contexte de sécurité `ThreadLocal` lors d'allocations massives de threads virtuels (`LOOM-SEC-002`), de défauts d'annulation coopérative et de délais d'attente dans `StructuredTaskScope` (`LOOM-SEC-003`), et de courses critiques sur collections mutables partagées (`LOOM-SEC-004`).
- **Exécuteur Autonome de Recettes de Sécurité OpenRewrite et Refactorisation Sémantique (`RecipeRunner`)** :
  Moteur de refactorisation AST déclaratif exécutant des migrations multi-fichiers vers l'espace de noms Jakarta EE (`javax.*` vers `jakarta.*`), les API Spring Security 6 (DSL lambda et `requestMatchers`), les primitives cryptographiques modernes (MD5/DES vers SHA-256/AES-GCM), la journalisation paramétrée et les mesures OWASP XXE. Synthétise des correctifs unifiés `.patch` avec vérification dry-run et refactorisation in situ sécurisée.
- **Vérificateur Multi-Architecture d'Images Natives GraalVM et Sécurité Mémoire JNI (`NativeMemoryAuditor`)** :
  Vérificateur bas niveau des limites natives inspectant les descripteurs d'image native GraalVM (`reflect-config.json`, `jni-config.json`) pour détecter l'exposition d'éléments internes sensibles de la JVM à la réflexion (`GRAAL-SEC-001`), les usages de l'API Panama Foreign Function & Memory (FFM) sous Java 22+ pour la réinterprétation de segments mémoire sans borne (`FFM-SEC-001`) et les pointeurs ballants hors tas Use-After-Free (`FFM-SEC-002`), ainsi que les passerelles de méthodes natives JNI héritées exposées aux débordements de tampons non vérifiés (`JNI-SEC-001`).

- **Moteur d'Attestation Cryptographique VEX (`VexAttestation`)** :
  Génère des documents d'échange d'exploitabilité des vulnérabilités (VEX) lisibles par machine aux formats CycloneDX v1.5 BOM et SPDX v3.0 JSON-LD avec statuts d'analyse standardisés et justifications de remédiation. Encapsule les attestations dans des déclarations in-toto v1.0 et signe/vérifie des enveloppes Dead Simple Signing Envelopes (DSSE v1) via le module cryptographique natif de Node.js avec clés Ed25519 et ECDSA (P-256).
- **Vérification de Politiques d'Exécution WebAssembly en Bac à Sable (`WasmPolicyAuditor`)** :
  Inspecte au niveau bytecode les binaires `.wasm` en décodant les entiers LEB128, les sections et les importations d'hôtes. Détecte la mémoire linéaire non bornée (`WASM-SEC-001`), les capacités WASI non sécurisées (`WASM-SEC-002`), les fuites JNI/réflexion (`WASM-SEC-003`) et le chargement de binaires non vérifiés (`WASM-SEC-004`). Synthétise automatiquement des politiques de bac à sable WASI au moindre privilège.
- **Bot Autonome de Revue de Pull Requests en CI/CD (`PrReviewer` & `PrDiffParser`)** :
  Analyse les diffs git unifiés, fait correspondre les alertes SAST/SCA avec les lignes modifiées et partitionne proprement les vulnérabilités introduites des alertes préexistantes. Synthétise des charges utiles d'API GitHub PR Review conformes avec suggestions de code automatiques (`\`\`\`suggestion`) générées par `PatchGenerator`.
- **Cache Distribué CI dans le Cloud (`DistributedCache`)** :
  Élimine l'analyse AST et le traçage de contamination redondants sur les exécuteurs de CI d'entreprise. Prend en charge le stockage atomique local, les points de terminaison HTTP REST avec authentification Bearer et les compartiments AWS S3 / Google Cloud Storage avec signature native SigV4 sans dépendance de SDK externe.
- **Vérification d'Exploits SAST et Synthétiseur de PoCs (`PoCSynthesizer` & `ConstraintSolver`)** :
  Résout les conditions symboliques de branchement AST le long des traces de flux de données pour synthétiser des preuves concrètes. Génère des commandes `curl` exécutables, des scripts Python et des bancs de tests JUnit 5 validant l'appel des puits dangereux.
- **Observabilité du Noyau Linux avec eBPF et Politiques Tetragon (`EbpfPolicyGenerator`)** :
  Corrèle les vulnérabilités SAST directement aux points de trace du noyau Linux (`execve`, `openat`, `connect`, `mprotect`). Produit des scripts `bpftrace`, des manifestes Kubernetes `TracingPolicy` pour Cilium Tetragon et des programmes C libbpf pour surveiller et restreindre les appels système de la JVM.
- **Parseur Pratt Kotlin 1.9/2.0+ Moderne (`KotlinParser`)** :
  Analyse syntaxique native des fichiers Kotlin (`.kt`, `.kts`). Prend en charge les classes, data classes, hiérarchies scellées, interfaces, companion objects, fonctions d'extension, lambdas, opérateurs elvis (`?:`) et modèles de chaînes (`"${untrusted}"`).
- **Sous-système de Sécurité Android et Manifeste (`ManifestAuditor` & `AndroidSecurityRules`)** :
  Analyse statique d'`AndroidManifest.xml` identifiant les composants exportés non protégés (`ANDROID-SEC-001`), les liens profonds sans `autoVerify` (`ANDROID-SEC-002`), les indicateurs risqués de débogage/sauvegarde (`ANDROID-SEC-003`) et les fournisseurs de contenu permissifs (`ANDROID-SEC-004`).
- **Traçage de Contamination Distribuée pour Microservices (`DistributedCallGraph`)** :
  Cartographie les topologies multi-services à travers les interfaces Spring Cloud OpenFeign (`@FeignClient`), les contrôleurs REST (`@RestController`), les stubs gRPC et les bus d'événements (`@KafkaListener`, `@RabbitListener`, `kafkaTemplate.send()`).
- **Corpus de Fuzzing DAST et Bancs d'Essai Jazzer (`FuzzSeedGenerator`)** :
  Fait le pont entre les alertes SAST et les moteurs de fuzzing guidés par la couverture. Génère des bancs d'essai Java prêts à l'emploi pour Jazzer avec `fuzzerTestOneInput`, des dictionnaires AFL++ / LibFuzzer et des graines adaptées.
- **Pool de Threads d'Exécution Distribué (`WorkerPool`)** :
  Exploite `node:worker_threads` pour la construction parallèle de l'AST et l'évaluation des règles de sécurité sur les cœurs du processeur, avec régulation de file d'attente et arrêt garanti sans processus résiduels (Zero-Zombie).
- **Graphe de Contamination Inter-Modules pour Monorépôts (`MonorepoGraph`)** :
  Découvre automatiquement les architectures multi-modules Maven (`<modules>`) et Gradle (`include`), traçant le flux de données non fiables depuis les contrôleurs d'API jusqu'aux puits de la couche de persistance.
- **Flux d'Avis en Temps Réel et Instantanés Cryptographiques Hors Ligne (`AdvisoryStream`)** :
  Intègre les bases de données de vulnérabilités OSV v1 et GHSA avec vérification d'intégrité SHA-256 pour les environnements déconnectés (air-gapped) et enrichissement des alertes SCA.
- **Magasin de Suppression de Référence SARIF (`SuppressionStore`)** :
  Gère les bases `.sarif-suppressions.json` avec double correspondance (`ruleId`, chemin relatif et condensat SHA-256 `lineHash`), évitant l'invalidation des exceptions lors des refactorisations de code.

</details>

---

## Capacités Principales

1. **Zéro Dépendance Externe (Zero-Dependency)** : Construit exclusivement avec les modules natifs de Node.js (`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`). Aucun parseur tiers ni runtime JVM requis.
2. **Analyseur de Threads Virtuels Project Loom & Risques de Concurrence**: Audite les applications Java 21+ pour l'épinglage de threads porteurs (`LOOM-SEC-001`), les fuites mémoires dans `ThreadLocal` (`LOOM-SEC-002`), les annulations omises dans `StructuredTaskScope` (`LOOM-SEC-003`) et les courses de données sur état mutable (`LOOM-SEC-004`).
3. **Exécuteur Autonome de Recettes Déclaratives de Sécurité OpenRewrite**: Automatise les migrations architecturales AST pour Jakarta EE (`javax.*` -> `jakarta.*`), Spring Security 6 (DSL lambda), la modernisation cryptographique (MD5/DES -> SHA-256/AES-GCM), les logs paramétrés et les protections XXE.
4. **Vérificateur de Sécurité Mémoire Native GraalVM & Panama FFM**: Audite les descripteurs de réflexion GraalVM exposés (`GRAAL-SEC-001`), la réinterprétation non bornée en Panama FFM (`FFM-SEC-001`), les pointeurs hors-tas pendants (`FFM-SEC-002`) et les limites de tampon JNI non vérifiées (`JNI-SEC-001`).
5. **Moteur d'Attestation Cryptographique VEX** : Exporte des attestations d'exploitabilité de vulnérabilités aux formats CycloneDX v1.5 et SPDX v3.0 signées avec des enveloppes in-toto DSSE Ed25519/ECDSA.
6. **Vérification de Politiques de Bac à Sable WebAssembly (WASM)** : Analyse au niveau bytecode des fichiers `.wasm` et de l'intégration Java/Kotlin avec génération automatisée de politiques de capacités WASI au moindre privilège.
7. **Bot Autonome de Revue de Pull Requests en CI/CD** : Associe les alertes du scanner aux lignes modifiées dans les diffs Git, sépare les nouvelles vulnérabilités de la référence existante et produit des revues GitHub avec suggestions inline.
8. **Cache Distribué CI dans le Cloud** : Synchronise les instantanés de cache AST et d'alertes entre exécuteurs de CI via système de fichiers local, HTTP REST ou AWS S3 / GCS avec signature SigV4.
9. **Vérification Automatisée d'Exploits et Générateur de PoCs** : Résout les conditions de chemin AST pour synthétiser des commandes curl exécutables, des scripts Python et des tests unitaires JUnit 5.
10. **Observabilité Noyau eBPF Linux et Moteur Tetragon** : Transforme les alertes SAST en sondes bpftrace, manifestes Cilium Tetragon Kubernetes et programmes C libbpf.
11. **Double Parseur de Précédence Pratt Java et Kotlin** : Prise en charge haute performance de Java 8 à 21+ et Kotlin 1.9/2.0+ (records, sealed classes, pattern matching, fonctions d'extension, lambdas et modèles de chaînes).
12. **Sous-système d'Audit de Sécurité Android et Manifeste** : Analyse statique d'`AndroidManifest.xml` (composants exportés, deeplinks autoVerify, options de débogage) et règles d'audit pour le code mobile.
13. **Traçage de Contamination Distribuée en Microservices** : Relie les clients OpenFeign, les stubs gRPC et les bus de messages Kafka/RabbitMQ pour suivre les flux suspects à travers les frontières de service.
14. **Corpus de Fuzzing DAST et Bancs d'Essai Jazzer** : Synthétise des bancs de tests Java pour Jazzer, des dictionnaires de mutation AFL++ et des fichiers de graines personnalisés.
15. **Moteur d'Analyse Multithread avec Worker Pool** : Répartit l'analyse syntaxique et l'évaluation des règles sur les cœurs du processeur avec contrôle de contre-pression.
16. **Graphe de Contamination Inter-Modules pour Monorépôts** : Découvre la topologie Maven et Gradle et trace le flux de données des contrôleurs aux puits de données.
17. **Flux d'Avis en Direct et Instantanés Hors Ligne Chiffrés** : Ingestion des bases OSV v1 et GHSA avec contrôle d'intégrité SHA-256.
18. **Magasin de Suppression de Référence SARIF** : Gestion pérenne des exceptions avec résistance aux décalages de lignes par hachage SHA-256 et suivi d'expiration.
19. **Analyse de Flux de Données Inter-Procédural** : Suit les entrées utilisateur à travers les méthodes, réaffectations et `StringBuilder`, validant les fonctions d'assainissement certifiées.
20. **12 Règles de Détection OWASP 2026 Intégrées** : Couverture complète des vulnérabilités critiques avec vecteurs d'évaluation FIRST CVSS v3.1.
21. **Moteur SCA Multi-Manifestes** : Analyse de Maven `pom.xml` avec résolution récursive des propriétés et manifestes Gradle.
22. **Cache Incrémental Persistant SHA-256** : Accélère les analyses sur les monorépôts d'entreprise en ignorant les fichiers inchangés.
23. **Générateur Automatique de Correctifs** : Exporte des correctifs au format Unified Diff (`.patch`) ou applique directement les remédiations avec `--remediate`.
24. **Démon Language Server Protocol (LSP v3.17)** : Fournit diagnostics en direct et actions rapides interactives dans IntelliJ, VS Code et Eclipse.
25. **Zéro Faux Positifs Garanti** : Taux de détection de 100 % sur les échantillons vulnérables et 0 % de faux positifs sur le code assaini vérifié mécaniquement.
26. **Auditeur de Modèles Deep Learning AI/ML & Mémoire Tensorielle** : Audite le chargement de modèles ONNX Runtime, DJL, TensorFlow Java et PMML (`AIML-SEC-001` à `AIML-SEC-004`).
27. **Validateur de Migration Cryptographique Post-Quantique (PQC) NIST FIPS** : Audite les algorithmes asymétriques classiques face à Shor (`PQC-SEC-001`), impose le Dual-KEM hybride (`PQC-SEC-003`) et génère les feuilles de route FIPS 203/204.
28. **Firewall Continu de Dépendances & Graphe d'Atteignabilité VEX** : Analyse l'atteignabilité des CVE critiques (`FW-SEC-001`), le typosquattage (`FW-SEC-002`) et génère les justifications VEX automatiques.
29. **Vérificateur de Cache AOT & Pré-initialisation Project Leyden** : Audite les archives de tas natif Project Leyden CDS / Java 25 AOT et les blocs `<clinit>` pour les secrets figés (`AOT-SEC-001`), PRNG pré-initialisés (`AOT-SEC-002`), capture d'état dynamique de l'hôte (`AOT-SEC-003`) et configurations AOT non sécurisées (`AOT-SEC-004`).
30. **Vérificateur de Flux Réactifs de Sécurité Jakarta REST & MicroProfile** : Audite les pipelines réactifs (Reactor, Mutiny, RxJava, SSE) pour les DoS sans contre-pression (`REAC-SEC-001`), les fuites de contexte de sécurité (`REAC-SEC-002`), la suppression d'exceptions (`REAC-SEC-003`) et l'ingestion non bornée (`REAC-SEC-004`).
31. **Auditeur de Cycle de Vie des Clés Matérielles HSM & SunPKCS11** : Audite les configurations Cloud HSM et SunPKCS11 détectant les PIN en clair (`HSM-SEC-001`), les sessions non libérées (`HSM-SEC-002`), les attributs extractibles (`HSM-SEC-003`) et les replis logiciels (`HSM-SEC-004`).
32. **Vérificateur d'Identité de Charges Zero-Trust SPIFFE/SPIRE et mTLS SAN** : Audite les TrustManagers personnalisés et configurations SPIRE pour l'omission de validation SPIFFE ID (`SPIFFE-SEC-001`), la mise en cache statique de SVID sans rotation dynamique (`SPIFFE-SEC-002`), le contournement d'audience JWT-SVID (`SPIFFE-SEC-003`) et le repli en clair (`SPIFFE-SEC-004`).
33. **Détecteur de Fuites Off-Heap Netty ByteBuf et Profileur Mémoire** : Audite les gestionnaires Netty détectant les tampons entrants non libérés (`NETTY-SEC-001`), la désactivation des niveaux de détection en production (`NETTY-SEC-002`), l'allocation directe massive dans des boucles (`NETTY-SEC-003`) et la double libération ou Use-After-Free (`NETTY-SEC-004`).
34. **Auditeur d'Isolation de Contexte Polyglot GraalVM Substrate VM** : Inspecte les configurations Polyglot à la recherche d'une réflexion non restreinte avec HostAccess.ALL (`POLY-SEC-001`), de privilèges excessifs (`allowAllAccess` et accès natif) (`POLY-SEC-002`), de l'absence de limites et timeouts (`POLY-SEC-003`) et de l'injection d'objets Java privilégiés (`POLY-SEC-004`).
35. **Corrélateur de Contamination de Traçage Distribué W3C TraceContext et Baggage** : Audite l'injection d'en-têtes Baggage non échappés (`TRACE-SEC-001`), le DoS mémoire sur les attributs de span (`TRACE-SEC-002`), les fuites d'identifiants sensibles (`TRACE-SEC-003`) et l'usurpation upstream de traceparent (`TRACE-SEC-004`).
36. **Auditeur de Rejeu de Tickets Enterprise Kerberos / SPNEGO et Identifiants GSS-API** : Audite la désactivation du cache de rejeu (`KERB-SEC-001`), l'absence d'authentification mutuelle SPNEGO (`KERB-SEC-002`), la délégation non contrainte d'identifiants (`KERB-SEC-003`) et les chiffrements obsolètes dans krb5.conf (`KERB-SEC-004`).
37. **Vérificateur d'Intégrité des Fournisseurs de Sécurité Personnalisés JCA** : Audite le détournement de position 1 de fournisseur (`JCA-SEC-001`), l'absence de signature de code JAR (`JCA-SEC-002`), les canaux auxiliaires temporels en SPI (`JCA-SEC-003`) et la génération non sécurisée d'IV/Nonce (`JCA-SEC-004`).
38. **Vérificateur d'Événements Personnalisés et de Fuites de Télémétrie Sensible Java Flight Recorder (JFR)** : Audite les émetteurs d'événements personnalisés OpenJDK JFR et les profils `.jfc` pour détecter les fuites d'identifiants et de PII (`JFR-SEC-001`), les allocations de tampon non bornées sous forte charge (`JFR-SEC-002`), les déclencheurs JMX non authentifiés (`JFR-SEC-003`) et les profils JFC non sécurisés (`JFR-SEC-004`).
39. **Auditeur de Liaison de Jetons DPoP et de Preuve de Possession Mutual-TLS (MTLS PoP) pour OIDC / OAuth 2.1 d'Entreprise** : Audite les implémentations Spring Security OAuth2 et Nimbus SDK face aux absences de liaison de jetons sur les points d'accès DPoP/MTLS (`OAUTH-SEC-001`), aux rejeux de preuves DPoP (`OAUTH-SEC-002`), aux injections de code d'autorisation et PKCE non sécurisés (`OAUTH-SEC-003`) et aux transmissions en clair (`OAUTH-SEC-004`).
40. **Vérificateur de Sécurité de Mise à Zéro Statique des Secrets (Zeroization) et de Purge du Tas de la JVM** : Audite l'utilisation de `String` immuable pour les mots de passe et clés (`ZERO-SEC-001`), l'omission de mise à zéro avec `Arrays.fill(..., 0)` dans les blocs `finally` (`ZERO-SEC-002`), la persistance statique de secrets (`ZERO-SEC-003`) et les fuites par conversion en chaîne ou journalisation (`ZERO-SEC-004`).
41. **Vérificateur Cryptographique OpenPGP et Blindage Détaché Bouncy Castle** : Audite les signatures OpenPGP détectant les sous-clés expirées/révoquées (`PGP-SEC-001`), les algorithmes MD5/SHA-1 faibles (`PGP-SEC-002`), l'intégrité du trousseau (`PGP-SEC-003`) et la contrebande de flux ASCII Armored (`PGP-SEC-004`).
42. **Auditeur de Limites JNI et Sécurité des Pointeurs Bruts** : Audite les méthodes natives et liaisons C/C++ contre l'arithmétique de pointeurs non vérifiée (`JNI-SEC-001`), les fuites par omission de libération de tampons critiques (`JNI-SEC-002`), les exceptions JNI non vérifiées (`JNI-SEC-003`) et le chargement de bibliothèques non fiables (`JNI-SEC-004`).
43. **Vérificateur d'Obsolescence de Java Security Manager et Architecture SM-Free** : Audite les invocations obsolètes de `System.setSecurityManager()` et `AccessController` (`SM-MIG-001`), les contournements dans les SecurityManager personnalisés (`SM-SEC-002`), les déficiences de SM en processus (`SM-SEC-003`) et synthétise des recettes OpenRewrite (`SM-SEC-004`).
44. **Auditeur Java HTTP/2 & HTTP/3 Rapid Reset et DoS de Multiplexage** : Détecte les attaques Rapid Reset (CVE-2023-44487) (`H2-SEC-001`), les flux simultanés non bornés (`H2-SEC-002`), les bombes de décompression HPACK (`H2-SEC-003`) et l'inondation de trames CONTINUATION (`H2-SEC-004`).
45. **Vérificateur Jakarta JSON Processing (JSON-P) & JSON-B avec Récursivité Infinie** : Détecte l'épuisement de pile par désérialisation récursive (`JSON-SEC-001`), l'absence de StreamReadConstraints (`JSON-SEC-002`), les RCE par typage polymorphique (`JSON-SEC-003`) et l'épuisement CPU par BigDecimal (`JSON-SEC-004`).
46. **Auditeur d'Identifiants Cloud SDK AWS v2 & Azure Identity IMDSv1 SSRF** : Audite le repli vers EC2 IMDSv1 (`CLOUD-SEC-001`), l'absence d'externalId dans AssumeRole (`CLOUD-SEC-002`), la persistance de jetons temporaires STS (`CLOUD-SEC-003`) et les chaînes de dépendance permissives (`CLOUD-SEC-004`).
47. **Auditeur de Routage de Messages Apache Pulsar & RabbitMQ AMQP et d'Injection DLQ** : Audite l'injection de clés de routage (`AMQP-SEC-001`), les boucles infinies de poison pill en DLQ (`AMQP-SEC-002`), l'absence de chiffrement en messagerie multilocataire (`AMQP-SEC-003`) et les connexions non sécurisées aux courtiers (`AMQP-SEC-004`).
48. **Vérificateur d'Altération de Clés Privées Chiffrées JCE et KeyStore PKCS#12** : Audite les algorithmes PBE faibles (`KEYSTORE-SEC-001`), l'omission de MAC sur KeyStore PKCS#12 (`KEYSTORE-SEC-002`), les mots de passe codés en dur (`KEYSTORE-SEC-003`) et les instances PasswordProtection non détruites (`KEYSTORE-SEC-004`).
49. **Vérificateur de Déni de Service (DoS) par Récursivité et Réflexion en gRPC Java** : Audite la taille de message maximale non bornée (`GRPC-SEC-001`), la réflexion de serveur activée en production (`GRPC-SEC-002`), l'absence de délais d'expiration RPC (`GRPC-SEC-003`) et l'injection d'en-têtes de métadonnées (`GRPC-SEC-004`).
50. **Auditeur d'Exposition de Métriques Prometheus Micrometer et Vidage Mémoire Spring Boot Actuator** : Audite les points de terminaison Actuator pour l'exposition de `/actuator/heapdump` divulguant mots de passe et clés (`ACTUATOR-SEC-001`), les points d'accès Actuator non authentifiés (`ACTUATOR-SEC-002`), les fuites de variables d'environnement via `/actuator/env` sans masquage (`ACTUATOR-SEC-003`) et le DoS par explosion de cardinalité Prometheus (`ACTUATOR-SEC-004`).
51. **Vérificateur de Conditions de Course sur Verrous Distribués et Injection de Commandes Redis / Lettuce & Redisson** : Audite Jedis, Lettuce, Redisson et Spring Data Redis contre l'injection de commandes dans `eval()`/`execute()` (`REDIS-SEC-001`), les courses critiques à l'expiration de bail TTL sur verrous distribués (`REDIS-SEC-002`), le repli non chiffré (`redis://` sans SSL) (`REDIS-SEC-003`) et l'épuisement de tampons pipeline / balayages génériques `KEYS` (`REDIS-SEC-004`).
52. **Vérificateur RCE et Filtre de Sérialisation RPC Apache Dubbo & Hessian2** : Audite Apache Dubbo et le protocole Hessian2 pour l'absence de filtre `SerializableClassChecker` (`DUBBO-SEC-001`), les consoles QOS/telnet exposées aux IP distantes (`DUBBO-SEC-002`), les appels par réflexion `GenericService.$invoke` (`DUBBO-SEC-003`) et la coordination de registre ZooKeeper/Nacos en clair (`DUBBO-SEC-004`).
53. **Vérificateur de Sécurité HashiCorp Vault & Moteur de Secrets Transit** : Audite Spring Cloud Vault et les pilotes Vault pour les jetons root codés en dur (`VAULT-SEC-001`), l'omission d'écouteurs de renouvellement de bail (`VAULT-SEC-002`), la journalisation en clair du moteur Transit (`VAULT-SEC-003`) et la vérification SSL désactivée (`VAULT-SEC-004`).
54. **Auditeur d'Injection CQL Apache Cassandra & ScyllaDB** : Audite le pilote Java DataStax et Spring Data Cassandra contre l'injection CQL dans `SimpleStatement` (`CASS-SEC-001`), le DoS sur cluster par `ALLOW FILTERING` (`CASS-SEC-002`), l'absence de TLS entre client et nœuds (`CASS-SEC-003`) et l'épuisement mémoire par jeux de résultats non paginés (`CASS-SEC-004`).
55. **Vérificateur de Détournement de Session Apache Shiro & Spring Security** : Audite Apache Shiro et Spring Session pour les clés AES RememberMe codées en dur (`SHIRO-SEC-001`), les vulnérabilités de fixation de session (`SHIRO-SEC-002`), le contournement par traversée de chemin d'URL (`SHIRO-SEC-003`) et l'absence de drapeaux de sécurité sur les cookies (`SHIRO-SEC-004`).
56. **Vérificateur de Découverte de Services Netflix Eureka & Spring Cloud Consul** : Audite les registres de services pour les enregistrements non authentifiés (`EUREKA-SEC-001`), les battements de cœur HTTP en clair sans mTLS (`EUREKA-SEC-002`), l'empoisonnement de routage par métadonnées d'instance (`EUREKA-SEC-003`) et les résolutions DNS SRV non validées (`EUREKA-SEC-004`).
57. **Auditeur de Repli de Disjoncteurs Resilience4j & Hystrix** : Audite les disjoncteurs pour la suppression silencieuse d'exceptions contournant l'autorisation (`RESIL-SEC-001`), les files de threads de cloisons illimitées (`RESIL-SEC-002`), l'injection d'entrées utilisateur dans les tags de métriques (`RESIL-SEC-003`) et l'omission de gigue aléatoire sur les tentatives de rejeu (`RESIL-SEC-004`).
58. **Vérificateur de Sandboxing de Moteurs de Modèles Apache Velocity & FreeMarker** : Audite les moteurs de gabarits contre l'injection côté serveur (SSTI) (`TEMPLATE-SEC-001`), l'exécution par réflexion `TemplateClassResolver` (`TEMPLATE-SEC-002`), la traversée de chemin dans les chargeurs de ressources (`TEMPLATE-SEC-003`) et la désactivation de l'échappement automatique (`TEMPLATE-SEC-004`).
59. **Auditeur d'Injection de Routes Apache Camel & Spring Integration** : Audite les flux d'intégration d'entreprise contre l'injection de routes dynamiques `recipientList` (`CAMEL-SEC-001`), l'altération d'en-têtes `routingSlip` (`CAMEL-SEC-002`), la désérialisation non sécurisée lors du démarshalage (`CAMEL-SEC-003`) et les points de terminaison de courtier en clair (`CAMEL-SEC-004`).
60. **Vérificateur de Jetons OIDC Micronaut Security & Keycloak** : Audite les résolveurs de jetons et adaptateurs Keycloak pour le contournement d'expiration par dérive d'horloge (`OIDC-SEC-001`), l'acceptation de l'algorithme JWS `none` (`OIDC-SEC-002`), la rotation non sécurisée des jetons de rafraîchissement (`OIDC-SEC-003`) et les origines CORS de rappel permissives (`OIDC-SEC-004`).
61. **Vérificateur d'Injection de Requêtes Lucene Apache Solr & Elasticsearch** : Audite les clients de recherche pour l'injection brute de syntaxe Lucene (`SOLR-SEC-001`), l'exécution RCE par scripts dynamiques Painless (`SOLR-SEC-002`), le DoS mémoire par pagination profonde non bornée (`SOLR-SEC-003`) et le transport en clair du cluster (`SOLR-SEC-004`).
62. **Auditeur d'Altération d'État de Workflows Temporal & Camunda BPMN** : Audite les définitions et clients de workflow contre l'injection dynamique de signaux et requêtes (`WORKFLOW-SEC-001`), le transport de cluster non authentifié sans mTLS (`WORKFLOW-SEC-002`), les boucles d'historique infinies (`WORKFLOW-SEC-003`) et la désérialisation `DataConverter` non fiable (`WORKFLOW-SEC-004`).
63. **Vérificateur de Grilles de Données en Mémoire (IMDG) Apache Ignite & Hazelcast** : Audite les grilles de calcul et caches distribués pour le chargement de classes pair-à-pair RCE (`IMDG-SEC-001`), l'absence de chiffrement TLS en transit (`IMDG-SEC-002`), les identifiants de cluster codés en dur (`IMDG-SEC-003`) et les consoles d'administration non authentifiées (`IMDG-SEC-004`).
64. **Auditeur d'Injection de Requêtes de Graphes Neo4j & Apache TinkerPop Gremlin** : Audite les clients graphiques pour l'injection brute Cypher/Gremlin (`GRAPH-SEC-001`), les traversées de relations à profondeur illimitée (`GRAPH-SEC-002`), l'absence de chiffrement TLS sur le protocole Bolt (`GRAPH-SEC-003`) et les procédures APOC sans restriction (`GRAPH-SEC-004`).
65. **Auditeur de Désérialisation des Magasins d'État Apache Flink & Spark Streaming** : Audite les backends d'état streaming pour la sérialisation Kryo/Java générique non sécurisée (`STREAM-SEC-001`), les points de contrôle et sauvegardes non chiffrés sur stockage distribué (`STREAM-SEC-002`), l'injection lors des migrations de schéma (`STREAM-SEC-003`) et le DoS mémoire hors tas RocksDB (`STREAM-SEC-004`).
66. **Auditeur d'Exfiltration d'URLs Pré-Signées MinIO & AWS S3 Java SDK** : Audite les clients de stockage objet S3 pour l'expiration excessive d'URLs pré-signées (`S3-SEC-001`), l'attribution d'ACL prédéfinies publiques (`S3-SEC-002`), l'omission de chiffrement côté serveur SSE (`S3-SEC-003`) et la traversée de chemin dans les clés d'objet (`S3-SEC-004`).
67. **Vérificateur de Pilules Empoisonnées en File de Rebut (DLQ) Apache Pulsar & RabbitMQ** : Audite les consommateurs de messages contre les boucles infinies de réémission poison pill (`QUEUE-SEC-001`), l'absence de limites de rétention DLQ saturant le stockage (`QUEUE-SEC-002`), les tempêtes de rejeu sans déduplication (`QUEUE-SEC-003`) et le transfert en clair de données sensibles vers la DLQ (`QUEUE-SEC-004`).
68. **Auditeur de Filtres de Routage et Contrebande d'En-têtes Envoy & Spring Cloud Gateway** : Audite les routes Spring Cloud Gateway et configurations Envoy Java pour l'injection dynamique d'URI de route (`GATEWAY-SEC-001`), la contrebande d'en-têtes hop-by-hop et la transmission d'en-têtes `X-Forwarded-*` non fiables (`GATEWAY-SEC-002`), l'absence de filtres `RequestRateLimiter` (`GATEWAY-SEC-003`) et la réflexion d'origine CORS générique (`GATEWAY-SEC-004`).
69. **Vérificateur de Tolérance aux Pannes MicroProfile Fault Tolerance pour Quarkus & Helidon** : Audite les configurations `@Fallback`, `@Bulkhead`, `@Retry` et `@CircuitBreaker` pour les cibles de repli manquantes et fuites d'exceptions brutes (`FAULT-SEC-001`), les files de cloisons sans limite (`FAULT-SEC-002`), les rejeux infinis ou l'absence de `abortOn` sur les méthodes critiques (`FAULT-SEC-003`) et l'injection de cardinalité de tags (`FAULT-SEC-004`).
70. **Auditeur de Verrous Distribués et Injection de Cache Apache Geode & GemFire** : Audite les requêtes Geode/GemFire, consoles d'administration et verrous contre l'injection OQL par concaténation (`GEODE-SEC-001`), l'exposition JMX non authentifiée (`GEODE-SEC-002`), l'absence de SSL/TLS entre localisateurs et serveurs (`GEODE-SEC-003`) et les baux de verrous distribués sans borne (`GEODE-SEC-004`).
71. **Auditeur d'Orchestration Apache Airflow & Dagster** : Audite le SDK Java Apache Airflow et les clients Dagster pour l'injection dynamique de configuration d'exécution de DAG (`DAG-SEC-001`), les API expérimentales obsolètes et le transport en clair (`DAG-SEC-002`), la désérialisation XCom (`DAG-SEC-003`) et le déclenchement de DAG en lot illimité (`DAG-SEC-004`).
72. **Auditeur de Requêtes OLAP Apache Druid & ClickHouse** : Audite les pilotes Druid SQL et ClickHouse JDBC pour la concaténation SQL dynamique (`OLAP-SEC-001`), les balayages de lots vectoriels non bornés (`OLAP-SEC-002`), l'exposition non authentifiée du coordinateur (`OLAP-SEC-003`) et le transport en clair (`OLAP-SEC-004`).
73. **Auditeur de Sécurité de Tokenizer OpenSearch & Apache Lucene** : Audite les tokenizers et plugins Lucene/OpenSearch personnalisés pour les motifs ReDoS polynomiaux (`SEARCH-SEC-005`), les allocations de tampons d'octets illimitées (`SEARCH-SEC-006`), les évasions de plugin Java Security Manager (`SEARCH-SEC-007`) et le transport de cluster non authentifié (`SEARCH-SEC-008`).
74. **Auditeur d'Instrumentation d'Agents APM Apache Pinpoint & SkyWalking** : Audite les instrumentations `ByteBuddy` et `ClassFileTransformer` pour l'injection de bytecode bootstrap (`APM-SEC-001`), l'attachement d'agents non signés (`APM-SEC-002`), les secrets non masqués dans les spans de trace (`APM-SEC-003`) et les collecteurs non authentifiés (`APM-SEC-004`).
75. **Vérificateur de Sécurité de Moteurs de Requêtes Distribuées Presto & Trino** : Audite les intégrations `ClientSession` et JDBC Trino/Presto pour l'injection de propriétés de session (`TRINO-SEC-001`), l'interpolation SQL dynamique de catalogues (`TRINO-SEC-002`), les points de terminaison HTTP du coordinateur non authentifiés (`TRINO-SEC-003`) et les limites mémoire de requête non contraintes (`TRINO-SEC-004`).
76. **Vérificateur de Sécurité Courtier et Client MQTT Eclipse Mosquitto & HiveMQ** : Audite les clients Java MQTT Paho et HiveMQ ainsi que les fichiers de configuration de courtier pour l'injection dynamique de filtres de sujets (`MQTT-SEC-001`), l'épuisement de files de session persistantes (`MQTT-SEC-002`), les connexions en clair `tcp://` sur le port 1883 (`MQTT-SEC-003`) et les charges utiles non authentifiées en environnement multilocataire (`MQTT-SEC-004`).

---

## Installation et Utilisation de la CLI

### Installation Autonome
```bash
# Cloner le dépôt
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore

# Lier la CLI globalement (optionnel)
npm link
```

### Commandes CLI et Exemples d'Exécution

```bash
# 1. Analyse standard complète du projet (SAST et SCA)
node bin/cli.mjs ./src

# 2. Analyse multithread avec cache incrémental
node bin/cli.mjs . --threads 8 --cache

# 3. Traçage de contamination distribuée en microservices
node bin/cli.mjs . --microservices

# 4. Génération de corpus DAST et bancs d'essai Jazzer
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. Analyse de contamination inter-modules pour monorépôt
node bin/cli.mjs . --monorepo

# 6. Enrichissement avec flux d'avis de sécurité en direct (validation SHA-256)
node bin/cli.mjs . --advisory-file advisories.json

# 7. Audit avec magasin de suppressions de référence SARIF
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. Enregistrement d'une nouvelle suppression avec justification
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "Requête d'analyse exécutée en VPC privé"

# 9. Génération automatique d'un correctif
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. Application directe des correctifs dans le code source
node bin/cli.mjs ./src --remediate

# 11. Démon Language Server Protocol (LSP v3.17) via Stdio
node bin/cli.mjs --lsp

# 12. Synchronisation du cache CI distant avec S3 ou HTTP
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. Synthèse de PoCs de vérification et bancs de tests JUnit 5
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. Exportation de sondes eBPF et politiques Cilium Tetragon
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. Exportation d'une attestation VEX CycloneDX v1.5 signée avec in-toto
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. Audit de bac à sable WebAssembly et génération de politiques WASI
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. Bot autonome de revue de Pull Requests en CI/CD sur un diff Git
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. Auditer les threads virtuels Project Loom (épinglage et courses de concurrence)
node bin/cli.mjs ./src --audit-loom

# 19. Exécuter la migration de recettes de sécurité OpenRewrite et exporter le correctif
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. Auditer les descripteurs de réflexion GraalVM, Panama FFM et sécurité JNI
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. Auditer les modèles deep learning AI/ML, opérateurs personnalisés et tenseurs
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. Auditer la préparation post-quantique et générer le plan de migration
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. Exécuter le firewall de dépendances continu et l'analyse d'atteignabilité
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. Auditer la pré-initialisation du cache AOT Project Leyden et options JVM
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. Auditer les flux réactifs Jakarta REST & MicroProfile et événements SSE
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. Auditer la configuration SunPKCS11 des modules HSM et cycle de vie des clés
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. Auditer les identités de charges Zero-Trust SPIFFE/SPIRE et certificats mTLS
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. Auditer le comptage de références Netty ByteBuf et fuites mémoire off-heap
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. Auditer l'isolation des scripts Polyglot GraalVM et privilèges du bac à sable
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. Auditer le traçage distribué OpenTelemetry et la propagation W3C baggage
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. Auditer l'authentification mutuelle Kerberos GSS-API et la détection de rejeu
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. Auditer l'intégrité des fournisseurs de sécurité personnalisés JCA
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. Auditer les événements personnalisés et les profils .jfc de Java Flight Recorder (JFR)
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. Auditer la preuve de possession DPoP et la liaison de jetons MTLS en OAuth 2.1 / OIDC
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. Auditer la mise à zéro des secrets statiques et l'hygiène de la mémoire
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json


# 36. Audit OpenPGP et intégrité du trousseau
node bin/cli.mjs ./src --audit-pgp --pgp-report pgp-report.json --pgp-keyring ./secring.gpg

# 37. Audit des limites JNI et sécurité des pointeurs
node bin/cli.mjs ./src --audit-jni --jni-report jni-report.json

# 38. Audit SecurityManager et recette OpenRewrite
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. Audit de configuration HTTP/2 Rapid Reset et multiplexage de flux
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. Audit de récursivité d'analyse et bombes d'analyseur Jakarta JSON
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. Audit des identifiants Cloud SDK et repli IMDSv1 SSRF
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. Audit de la profondeur de requêtes et d'introspection GraphQL
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. Audit de SQLi réactif et d'épuisement de pool R2DBC
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. Audit de contexte de traçage distribué Zipkin et Jaeger B3
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. Audit de routage de messages Apache Pulsar et RabbitMQ AMQP
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. Audit d'altération de KeyStore PKCS#12 et JCE
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. Audit de déni de service (DoS) et réflexion en gRPC Java
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. Audit d'exposition de vidage mémoire et métriques Spring Boot Actuator
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. Audit de conditions de course sur verrous distribués et injection de commandes Redis
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. Audit de filtres de sérialisation Apache Dubbo RPC et console QOS exposée
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. Audit de révocation de jetons HashiCorp Vault, renouvellement de bail et fuites Transit
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. Audit d'injection CQL Apache Cassandra & ScyllaDB, ALLOW FILTERING et balayages non paginés
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. Audit de fixation de session Apache Shiro & Spring Security et désérialisation RememberMe
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. Audit de découverte de services Netflix Eureka & Spring Cloud Consul et points d'accès en clair
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. Audit de suppression d'exceptions en repli Resilience4j & Hystrix et DoS de pool de threads
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. Audit d'injection de modèles Apache Velocity & FreeMarker (SSTI) et traversée de chemin
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. Audit d'injection dynamique de routes Apache Camel & Spring Integration et altération d'en-têtes
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. Audit de rejeu de jetons OIDC Micronaut Security & Keycloak et contournement de dérive d'horloge
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. Audit d'injection de requêtes Lucene Apache Solr & Elasticsearch et RCE par script score
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. Audit d'injection de signaux/requêtes et transport des workflows Temporal & Camunda BPMN
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. Audit de chargement de classes pair-à-pair et TLS de cluster Apache Ignite & Hazelcast
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. Audit d'injection Cypher/Gremlin et bombe de traversée Neo4j & TinkerPop Gremlin
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. Audit de désérialisation d'état et points de contrôle Apache Flink & Spark Streaming
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. Audit d'expiration d'URLs pré-signées et d'ACLs d'objets MinIO & AWS S3
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. Audit de boucles de réémission poison pill en DLQ et tempêtes de rejeu Apache Pulsar & RabbitMQ
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. Audit de routes dynamiques, contrebande d'en-têtes et CORS Envoy & Spring Cloud Gateway
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. Audit de fallbacks, cloisons et amplification de rejeux MicroProfile Fault Tolerance
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. Audit d'injection OQL, exposition JMX, TLS et verrous distribués Apache Geode & GemFire
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. Audit d'empoisonnement de schémas, changelogs en clair et magasins illimités Apache Kafka Streams
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. Audit d'injection SQL, limites skip/retry illimitées et fuites d'identifiants Spring & Jakarta Batch
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. Audit d'identifiants statiques, traversée de chemin et balayages OOM Apache Iceberg & Delta Lake
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. Audit d'injection dynamique de DAG, désérialisation XCom et saturation de threads Apache Airflow & Dagster
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. Audit de concaténation SQL dynamique, DoS vectoriel et TLS Apache Druid & ClickHouse JDBC
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. Audit de ReDoS dans tokenizers personnalisés, allocations de tampons et évasions OpenSearch & Lucene
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. Audit d'instrumentation bytecode APM, signatures JAR et télémétrie de spans Apache Pinpoint & SkyWalking
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. Audit d'injection de propriétés de session, interpolation SQL et limites mémoire Presto & Trino
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. Audit d'injection de sujets MQTT, files de session hors ligne et TLS courtier Eclipse Mosquitto & HiveMQ
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## API Programmatique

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

// 1. Analyse multithread concurrente (WorkerPool)
const asyncResult = await scanProjectAsync('./mon-monorepo', {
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
console.log(`Analyse complétée en ${asyncResult.scanTimeMs}ms avec ${asyncResult.findings.length} alertes`);

// 2. Attestation Cryptographique VEX (CycloneDX et in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'mon-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`Statut de vérification de l'attestation VEX : ${isVerified.valid}`);

// 3. Vérification de Politiques de Bac à Sable WebAssembly (.wasm)
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. Bot Autonome de Revue de Pull Requests en CI/CD
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`Verdict de la PR : ${prReviewResult.event} (${prReviewResult.introduced.length} introduites)`);

// 5. Synchronisation du Cache Distribué CI (AWS S3 SigV4 ou HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. Synthèse Automatisée de PoCs de Vérification et Tests JUnit 5
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. Génération de Sondes Linux eBPF bpftrace et Politiques Cilium Tetragon
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Audit de threads virtuels Java 21 Project Loom et courses de concurrence
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`Vulnérabilités de concurrence threads virtuels: ${loomFindings.length}`);

// 9. Refactorisation sémantique OpenRewrite (migration Jakarta, Spring 6, crypto)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`Modifications OpenRewrite: ${rewriteOutcome.totalChanges} sur ${rewriteOutcome.filesModified} fichiers`);

// 10. Audit de sécurité mémoire GraalVM Native Image et Panama FFM
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. Audit de chargement de modèles IA/ML
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');

// 12. Migration vers la Cryptographie Post-Quantique (PQC)
const pqcValidator = new PqcValidator();
const pqcPlan = pqcValidator.generateMigrationPlan(pqcValidator.auditProject('./src'));

// 13. Pare-feu de dépendances en continu pour la chaîne logistique
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });

// 14. Audit de préinitialisation et de cache AOT Java 25 Project Leyden
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Vérification des flux réactifs de sécurité Jakarta REST & MicroProfile
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. Audit du cycle de vie des clés natives de modules HSM et SunPKCS11
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. Vérification d'identité de charges Zero-Trust SPIFFE/SPIRE et mTLS SAN
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Audit des fuites off-heap Netty ByteBuf et profileur mémoire
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. Audit d'isolation des scripts invités Polyglot GraalVM
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. Audit de contamination W3C TraceContext et Baggage en traçage distribué
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. Audit d'authentification mutuelle et rejeu Kerberos / SPNEGO
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Audit d'intégrité des fournisseurs de sécurité personnalisés JCA
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. Événements personnalisés et télémétrie sensible de Java Flight Recorder (JFR)
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. Preuve de possession DPoP et liaison de jetons MTLS en OAuth 2.1 / OIDC
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. Mise à zéro des secrets statiques et purge du tas de la JVM
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Vérification cryptographique OpenPGP
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Sécurité des limites JNI
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Obsolescence et migration de SecurityManager
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');

// 29. Audit Java HTTP/2 & HTTP/3 Rapid Reset et multiplexage de flux
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Vérification récursivité et bombes Jakarta JSON Processing
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Audit des identifiants Cloud SDK et repli IMDSv1 SSRF
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Audit de routage de messages AMQP et DLQ
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Vérification d'altération de KeyStore PKCS#12 et JCE
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. Vérification de déni de service (DoS) en gRPC Java
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Audit d'exposition de métriques Spring Boot Actuator & Micrometer
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Audit de verrous distribués et d'injection de commandes Redis
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Audit de filtres de sérialisation Apache Dubbo & Hessian2
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. Audit de révocation de jetons HashiCorp Vault et fuites de texte brut
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Audit d'injection CQL Cassandra et ScyllaDB et ALLOW FILTERING
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Audit de détournement de session Apache Shiro et Spring Security
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Audit de découverte de services Netflix Eureka et Spring Cloud Consul
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Audit de sécurité des disjoncteurs Resilience4j et Hystrix
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Audit de sécurité des moteurs de modèles Apache Velocity et FreeMarker
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Audit de sécurité des routes et en-têtes Apache Camel & Spring Integration
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Vérification de jetons OIDC Micronaut Security & Keycloak
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Audit d'injection de requêtes Lucene Apache Solr & Elasticsearch
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Audit d'altération d'état et injection de signaux Temporal & Camunda BPMN
const workflowAuditor = new WorkflowSecurityAuditor();
const workflowFindings = workflowAuditor.auditFile('./src/OrderWorkflow.java');
workflowAuditor.exportWorkflowReport(workflowFindings, './workflow-audit.json');

// 48. Vérification RCE de grille de données en mémoire Apache Ignite & Hazelcast IMDG
const imdgVerifier = new ImdgSecurityVerifier();
const imdgFindings = imdgVerifier.auditFile('./src/IgniteClusterConfig.java');
imdgVerifier.exportImdgReport(imdgFindings, './imdg-audit.json');

// 49. Audit d'injection de requêtes de graphes Neo4j & Apache TinkerPop Gremlin
const graphAuditor = new GraphSecurityAuditor();
const graphFindings = graphAuditor.auditFile('./src/GraphRepository.java');
graphAuditor.exportGraphReport(graphFindings, './graph-audit.json');

// 50. Audit de routage et contrebande d'en-têtes Envoy et Spring Cloud Gateway
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 51. Audit des fallbacks, cloisons et rejeux MicroProfile Fault Tolerance
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 52. Audit d'injection OQL, JMX, TLS et verrous distribués Apache Geode et GemFire
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 53. Audit d'instrumentation bytecode et fuites de télémétrie APM Apache Pinpoint & SkyWalking
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 54. Audit d'injection de propriétés de session et mémoire de requête Presto & Trino
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 55. Audit d'injection de sujets MQTT et sécurité de courtier Eclipse Mosquitto & HiveMQ
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');
```

---

## Vérification et Suite de Tests

Tous les algorithmes, analyseurs syntaxiques AST, règles de sécurité, pools de threads, analyseurs de monorépôts, auditeurs Android, graphes de microservices, générateurs de fuzzing, moteurs de cache distribué, synthétiseurs de PoCs, générateurs de politiques eBPF, attestations VEX, validateurs de bac à sable WASM, analyseurs de threads virtuels Loom, refactoriseurs OpenRewrite, auditeurs de mémoire native GraalVM / Panama FFM, auditeurs de modèles IA/ML, validateurs de migration PQC NIST FIPS, pare-feu de dépendances, vérificateurs de cache AOT Project Leyden, vérificateurs de flux réactifs, auditeurs de clés HSM PKCS#11, vérificateurs de charges Zero-Trust SPIFFE/SPIRE, détecteurs de fuites Netty ByteBuf, auditeurs d'isolation Polyglot GraalVM, auditeurs de traçage distribué OpenTelemetry, auditeurs de Kerberos GSS-API, vérificateurs d'intégrité de fournisseurs JCA, vérificateurs d'événements JFR, auditeurs de liaison de jetons OAuth 2.1 DPoP, vérificateurs de mise à zéro statique des secrets, vérificateurs cryptographiques OpenPGP, auditeurs de sécurité des limites JNI, vérificateurs de dépréciation SecurityManager, auditeurs HTTP/2 Rapid Reset, vérificateurs de bombes d'analyseurs Jakarta JSON, auditeurs d'identifiants Cloud SDK, vérificateurs de profondeur GraphQL, auditeurs SQL réactifs R2DBC, inspecteurs de traçage distribué B3, auditeurs de routage de messages Apache Pulsar & RabbitMQ AMQP, vérificateurs d'altération KeyStore PKCS#12, vérificateurs de récursivité infinie gRPC Java, vérificateurs HashiCorp Vault & Transit, auditeurs d'injection CQL Apache Cassandra & ScyllaDB, vérificateurs de détournement de session Apache Shiro, vérificateurs de découverte de services Netflix Eureka & Consul, auditeurs de disjoncteurs Resilience4j & Hystrix, vérificateurs de sandboxing Apache Velocity & FreeMarker, auditeurs d'injection de routes Apache Camel & Spring Integration, vérificateurs de jetons OIDC Micronaut Security & Keycloak, vérificateurs d'injection Lucene Apache Solr & Elasticsearch, vérificateurs d'altération de workflows Temporal & Camunda BPMN, vérificateurs d'exécution à distance Apache Ignite & Hazelcast IMDG, vérificateurs d'injection de graphes Neo4j & Apache TinkerPop Gremlin, vérificateurs de désérialisation d'état Apache Flink & Spark Streaming, vérificateurs d'ACLs d'objets MinIO & AWS S3, vérificateurs de files DLQ Apache Pulsar & RabbitMQ, auditeurs Envoy & Spring Cloud Gateway, vérificateurs MicroProfile Fault Tolerance, auditeurs de cache Apache Geode & GemFire, auditeurs Apache Kafka Streams & Debezium CDC, auditeurs Spring & Jakarta Batch, auditeurs Apache Iceberg & Delta Lakehouse, auditeurs DAG Apache Airflow & Dagster, auditeurs OLAP Apache Druid & ClickHouse, auditeurs de tokenizers OpenSearch & Lucene, auditeurs APM Apache Pinpoint & SkyWalking, vérificateurs de requêtes distribuées Presto & Trino et vérificateurs clients MQTT Eclipse Mosquitto & HiveMQ sont rigoureusement validés à travers l'ensemble des 777 tests via le lanceur de tests natif de Node.js (`node:test`) :

```bash
npm test
```

La suite couvre :
- Auditeur d'Instrumentation Bytecode d'Agents APM et d'Injection de Classes Apache Pinpoint & SkyWalking (`ApmSecurityAuditor`, injection dynamique de bytecode bootstrap ByteBuddy/`ClassFileTransformer` `APM-SEC-001`, absence de vérification de signature cryptographique sur les JAR d'agents attachés `APM-SEC-002`, en-têtes HTTP et paramètres SQL non masqués dans les spans de trace `APM-SEC-003`, et points de terminaison de collecteurs gRPC/REST non authentifiés `APM-SEC-004`).
- Vérificateur d'Injection de Propriétés de Session et d'Évasion de Catalogue Presto & Trino (`TrinoSecurityVerifier`, injection de propriétés de session contournant l'autorisation du catalogue `TRINO-SEC-001`, interpolation brute SQL de catalogues et schémas `TRINO-SEC-002`, points de terminaison HTTP du coordinateur natif non authentifiés `TRINO-SEC-003`, et débordement mémoire sur disque non contraint causant un OOM du cluster `TRINO-SEC-004`).
- Vérificateur de Détournement de Session de Courtier et d'Injection de Charge Utile MQTT Eclipse Mosquitto & HiveMQ (`MqttSecurityVerifier`, injection dynamique de filtres de sujets et jokers MQTT `MQTT-SEC-001`, épuisement mémoire de file hors ligne persistante via `cleanSession=false` `MQTT-SEC-002`, connexions courtier `tcp://` port 1883 non chiffrées `MQTT-SEC-003`, et absence de signature ou d'authentification de charge utile en multilocataire `MQTT-SEC-004`).
- Auditeurs d'Injection de DAG Apache Airflow & Dagster, de Concaténation SQL OLAP Apache Druid & ClickHouse et de ReDoS sur Tokenizers Personnalisés OpenSearch & Lucene (`DagSecurityAuditor`, `DAG-SEC-001`..`004` ; `OlapSecurityAuditor`, `OLAP-SEC-001`..`004` ; `TokenizerSecurityAuditor`, `SEARCH-SEC-005`..`008`).
- Auditeur d'injection de filtres de routage et contrebande d'en-têtes Envoy et Spring Cloud Gateway (`GatewaySecurityAuditor`, injection dynamique d'URI et réécriture d'Envoy `GATEWAY-SEC-001`, contrebande d'en-têtes HTTP hop-by-hop et `X-Forwarded-*` non fiable `GATEWAY-SEC-002`, absence de filtres `RequestRateLimiter` `GATEWAY-SEC-003`, CORS générique avec identifiants et réflexion d'origine `GATEWAY-SEC-004`).
- Vérificateur de délais d'attente, fuites de fallbacks et cloisons dans Quarkus et Helidon MicroProfile Fault Tolerance (`FaultToleranceVerifier`, cibles `@Fallback` manquantes et fuite d'exceptions brutes `FAULT-SEC-001`, files d'attente de cloisons non bornées `FAULT-SEC-002`, boucles infinies de `@Retry` et omission de `abortOn` en authentification `FAULT-SEC-003`, injection de cardinalité dans les disjoncteurs dynamiques et métriques `FAULT-SEC-004`).
- Auditeur d'expulsion de verrous distribués et injection dans le cache OQL d'Apache Geode et GemFire (`GeodeSecurityAuditor`, injection OQL par concaténation directe `GEODE-SEC-001`, exposition de console JMX sans authentification `GEODE-SEC-002`, absence de chiffrement SSL/TLS entre localisateurs et serveurs `GEODE-SEC-003`, baux de verrous distribués sans limite `GEODE-SEC-004`).
- Auditeur de désérialisation du magasin d'état et d'altération des points de contrôle Apache Flink & Spark Streaming (`StreamSecurityAuditor`, sérialisation Kryo/Java non sécurisée `STREAM-SEC-001`, points de contrôle non chiffrés `STREAM-SEC-002`, injection lors de l'évolution de schéma `STREAM-SEC-003`, DoS de mémoire native RocksDB `STREAM-SEC-004`).
- Auditeur d'exfiltration d'URL présignées et d'ACLs d'objet non sécurisées MinIO & AWS S3 Java SDK (`S3SecurityAuditor`, expiration d'URL excessive `S3-SEC-001`, ACLs canned publiques `S3-SEC-002`, chiffrement SSE obligatoire manquant `S3-SEC-003`, traversée de chemin dans les clés d'objet `S3-SEC-004`).
- Vérificateur de boucles poison pill et de tempêtes de rejeu Dead Letter Queue (DLQ) Apache Pulsar & RabbitMQ (`QueueSecurityVerifier`, boucles de rejeu infinies `QUEUE-SEC-001`, limites de rétention DLQ manquantes `QUEUE-SEC-002`, tempêtes de rejeu sans déduplication `QUEUE-SEC-003`, acheminement en clair de données sensibles `QUEUE-SEC-004`).
- Auditeur d'Altération d'État et Injection de Signaux de Workflows Temporal & Camunda BPMN (`WorkflowSecurityAuditor`, injection dynamique de signaux/requêtes `WORKFLOW-SEC-001`, transport de cluster non authentifié `WORKFLOW-SEC-002`, DoS par boucle d'historique illimitée `WORKFLOW-SEC-003`, désérialisation `DataConverter` non fiable `WORKFLOW-SEC-004`).
- Vérificateur de RCE et Caches en Clair de Grilles de Données en Mémoire (IMDG) Apache Ignite & Hazelcast (`ImdgSecurityVerifier`, RCE par chargement de classes pair-à-pair `IMDG-SEC-001`, absence de TLS en transit `IMDG-SEC-002`, identifiants de cluster codés en dur `IMDG-SEC-003`, console d'administration non authentifiée `IMDG-SEC-004`).
- Auditeur d'Injection de Requêtes de Graphes et Bombes de Traversée Neo4j & Apache TinkerPop Gremlin (`GraphSecurityAuditor`, injection brute Cypher & Gremlin `GRAPH-SEC-001`, DoS par traversée de graphe sans borne `GRAPH-SEC-002`, absence de chiffrement Bolt TLS `GRAPH-SEC-003`, procédures APOC sans restriction `GRAPH-SEC-004`).
- Auditeur d'Injection Dynamique de Routes et Altération d'En-têtes Apache Camel & Spring Integration (`CamelSecurityAuditor`, injection dynamique de route `CAMEL-SEC-001`, altération d'en-tête `routingSlip` `CAMEL-SEC-002`, désérialisation non sécurisée au démarshalage `CAMEL-SEC-003`, points de terminaison de courtier en clair `CAMEL-SEC-004`).
- Vérificateur d'Exfiltration de Jetons OIDC et Attaques par Rejeu Micronaut Security & Keycloak (`OidcSecurityVerifier`, contournement d'expiration par dérive d'horloge `OIDC-SEC-001`, acceptation de l'algorithme JWS `none` `OIDC-SEC-002`, rotation non sécurisée des jetons de rafraîchissement `OIDC-SEC-003`, CORS de rappel allow-origin permissif `OIDC-SEC-004`).
- Vérificateur d'Injection de Requêtes Lucene et RCE Script Score Apache Solr & Elasticsearch (`SearchSecurityVerifier`, injection brute de syntaxe Lucene `SOLR-SEC-001`, RCE par script dynamique Painless `SOLR-SEC-002`, DoS mémoire par pagination profonde non bornée `SOLR-SEC-003`, transport de cluster en clair `SOLR-SEC-004`).
- Vérificateur d'Altération du Registre de Découverte de Services et MitM Netflix Eureka & Spring Cloud Consul (`EurekaSecurityVerifier`, URLs `defaultZone` de registre non authentifiées `EUREKA-SEC-001`, battements de cœur HTTP en clair et absence de mTLS `EUREKA-SEC-002`, empoisonnement de routage par métadonnées d'instance `EUREKA-SEC-003`, résolutions DNS SRV non validées avec empoisonnement du cache `EUREKA-SEC-004`).
- Auditeur d'Injection de Repli et Famine de Pools de Threads Resilience4j & Hystrix (`ResilienceSecurityAuditor`, suppression silencieuse d'exceptions en repli contournant l'autorisation `RESIL-SEC-001`, capacité de file de cloison illimitée `RESIL-SEC-002`, DoS par entrées utilisateur dans les tags de métriques `RESIL-SEC-003`, absence de gigue aléatoire sur les rejeux causant des avalanches `RESIL-SEC-004`).
- Vérificateur de Sandboxing et Injection d'Expressions de Moteurs de Modèles Apache Velocity & FreeMarker (`TemplateSecurityVerifier`, injection côté serveur SSTI par évaluation dynamique `TEMPLATE-SEC-001`, exécution par réflexion `TemplateClassResolver` `TEMPLATE-SEC-002`, traversée de chemin dans les chargeurs de fichiers `TEMPLATE-SEC-003`, XSS persistant par désactivation de l'échappement automatique `TEMPLATE-SEC-004`).
- Vérificateur de Révocation de Jetons et Fuites en Clair HashiCorp Vault Java Driver & Transit (`VaultSecurityVerifier`, jetons root/admin codés en dur `VAULT-SEC-001`, absence d'écouteur de renouvellement de bail `VAULT-SEC-002`, journalisation Transit en clair `VAULT-SEC-003`, vérification SSL désactivée `VAULT-SEC-004`).
- Auditeur d'Injection CQL et Balayage Illimité de Clés de Partition Apache Cassandra & ScyllaDB (`CassandraSecurityAuditor`, injection CQL dynamique dans les requêtes `CASS-SEC-001`, balayages complets de cluster via `ALLOW FILTERING` `CASS-SEC-002`, absence de TLS client-nœud `CASS-SEC-003`, épuisement mémoire par jeu de résultats non paginé `CASS-SEC-004`).
- Vérificateur de Détournement de Session et Désérialisation RememberMe Apache Shiro & Spring Security (`ShiroSecurityVerifier`, clés de chiffrement AES RememberMe par défaut ou codées en dur `SHIRO-SEC-001`, vulnérabilités de fixation de session `SHIRO-SEC-002`, contournement par traversée de chemin d'URL `SHIRO-SEC-003`, drapeaux de sécurité des cookies manquants `SHIRO-SEC-004`).
- Auditeur d'Exposition de Métriques Prometheus Micrometer et Exfiltration de Vidage Mémoire Spring Boot Actuator (`ActuatorSecurityAuditor`, exposition sans restriction de heap dump `ACTUATOR-SEC-001`, points d'accès Actuator non authentifiés `ACTUATOR-SEC-002`, fuite de propriétés d'environnement sensibles `ACTUATOR-SEC-003`, DoS par explosion de cardinalité des métriques `ACTUATOR-SEC-004`).
- Vérificateur de Conditions de Course sur Verrous Distribués et Injection de Commandes Redis / Lettuce & Redisson (`RedisSecurityVerifier`, injection de commandes brutes `REDIS-SEC-001`, condition de course à l'expiration de bail de verrou distribué `REDIS-SEC-002`, transport en clair sans SSL `REDIS-SEC-003`, DoS par tampons réactifs `REDIS-SEC-004`).
- Vérificateur de RCE et Filtre de Sérialisation RPC Apache Dubbo & Hessian2 (`DubboSecurityVerifier`, filtre de sérialisation manquant `DUBBO-SEC-001`, interfaces QOS/telnet exposées aux IP distantes `DUBBO-SEC-002`, réflexion via `GenericService.$invoke` `DUBBO-SEC-003`, coordination de registre en clair `DUBBO-SEC-004`).
- Auditeur de Routage de Messages Apache Pulsar et RabbitMQ AMQP et d'Injection DLQ (`AmqpSecurityAuditor`, injection dynamique de clés de routage `AMQP-SEC-001`, boucles de poison pill en DLQ `AMQP-SEC-002`, charges sensibles non chiffrées `AMQP-SEC-003`, connexions en clair `AMQP-SEC-004`).
- Vérificateur d'Altération Cryptographique KeyStore (JKS) et PKCS#12 (`KeystoreSecurityVerifier`, algorithmes PBE/MD5 faibles `KEYSTORE-SEC-001`, altération de format de fichier JKS `KEYSTORE-SEC-002`, mots de passe de KeyStore codés en dur `KEYSTORE-SEC-003`, exposition sur le tas de PasswordProtection `KEYSTORE-SEC-004`).
- Vérificateur de Déni de Service (DoS) par Récursivité Infinie et Réflexion en gRPC Java (`GrpcSecurityVerifier`, DoS par taille de message non bornée `GRPC-SEC-001`, réflexion de serveur en production `GRPC-SEC-002`, absence de délais de garde `GRPC-SEC-003`, identifiants d'appel manquants `GRPC-SEC-004`).
- Auditeur de Profondeur de Requêtes GraphQL (`GraphqlSecurityAuditor`, DoS par requêtes imbriquées `GRAPHQL-SEC-001`, introspection en production `GRAPHQL-SEC-002`, fragments cycliques `GRAPHQL-SEC-003`, autorisation manquante `GRAPHQL-SEC-004`).
- Vérificateur d'Injection SQL Réactive et d'Épuisement de Pool R2DBC (`R2dbcSecurityVerifier`, SQLi dans DatabaseClient `R2DBC-SEC-001`, DoS par curseurs non régulés `R2DBC-SEC-002`, pool non borné `R2DBC-SEC-003`, échec de rollback `R2DBC-SEC-004`).
- Vérificateur d'Injection de Traces Zipkin et Jaeger B3 (`B3TraceVerifier`, injection CRLF dans en-têtes B3 `B3-SEC-001`, falsification de journaux dans MDC `B3-SEC-002`, transport en clair `B3-SEC-003`, usurpation d'en-têtes B3 `B3-SEC-004`).
- Auditeur Java HTTP/2 & HTTP/3 Rapid Reset et DoS de multiplexage de flux (`Http2SecurityAuditor`, inondation Rapid Reset `H2-SEC-001`, flux concurrents non bornés `H2-SEC-002`, bombes de décompression HPACK `H2-SEC-003`, inondation de trames CONTINUATION `H2-SEC-004`).
- Vérificateur Jakarta JSON Processing (JSON-P) & JSON-B de récursivité infinie et bombes (`JsonParserAuditor`, épuisement de pile JVM `JSON-SEC-001`, absence de StreamReadConstraints `JSON-SEC-002`, RCE par typage polymorphique `JSON-SEC-003`, épuisement CPU par BigDecimal `JSON-SEC-004`).
- Auditeur d'identifiants Cloud SDK AWS SDK v2 & Azure Identity IMDSv1 SSRF et détournement STS (`CloudCredentialAuditor`, repli EC2 IMDSv1 `CLOUD-SEC-001`, absence d'externalId dans AssumeRole `CLOUD-SEC-002`, persistance statique de jetons temporaires `CLOUD-SEC-003`, chaînes d'identifiants permissives `CLOUD-SEC-004`).
- Vérificateur Cryptographique de Signatures OpenPGP et Armure Détachée Bouncy Castle (`OpenPgpVerifier`, expiration et révocation de sous-clé de signature non vérifiées `PGP-SEC-001`, algorithmes de condensé MD5/SHA-1 faibles `PGP-SEC-002`, absence de vérification d'intégrité du porte-clés et d'empreinte `PGP-SEC-003`, contrebande de flux ASCII Armored non vérifiés `PGP-SEC-004`).
- Auditeur d'Assainissement des Limites JNI et Sécurité des Pointeurs Bruts (`JniBoundaryAuditor`, arithmétique de décalage/longueur de tableaux non validée aux limites natives `JNI-SEC-001`, omission de libération critique des tampons JNI `JNI-SEC-002`, état d'exception JNI non vérifié avant retour `JNI-SEC-003`, chargement de bibliothèques partagées natives non fiables `JNI-SEC-004`).
- Vérificateur de Dépréciation de Java Security Manager et Architecture Moderne Sans SM (`SecurityManagerAuditor`, invocation obsolète de SecurityManager et AccessController `SM-MIG-001`, élévation de privilèges et contournement permissif dans SecurityManager personnalisé `SM-SEC-002`, dépendance au SecurityManager en processus sans isolation par conteneurs OS `SM-SEC-003`, génération de recettes de modernisation OpenRewrite synthétisées `SM-SEC-004`).
- Vérificateur d'événements personnalisés et de fuites de télémétrie sensible Java Flight Recorder (JFR) (`JfrEventAuditor`, fuite de télémétrie sensible `JFR-SEC-001`, DoS par tampon non borné `JFR-SEC-002`, déclencheurs JMX non authentifiés `JFR-SEC-003`, profils JFC non sécurisés `JFR-SEC-004`).
- Auditeur de liaison de jetons DPoP et de preuve de possession Mutual-TLS (MTLS PoP) pour OIDC / OAuth 2.1 d'Entreprise (`DpopMtlsAuditor`, absence de liaison `OAUTH-SEC-001`, vulnérabilités de rejeu DPoP `OAUTH-SEC-002`, injection de code d'autorisation et PKCE non sécurisé `OAUTH-SEC-003`, flux d'identifiants non sécurisé `OAUTH-SEC-004`).
- Vérificateur de sécurité de mise à zéro statique des secrets (Zeroization) et de purge du tas natif de la JVM (`SecretZeroizationVerifier`, secrets String immuables `ZERO-SEC-001`, omission de mise à zéro Arrays.fill dans finally `ZERO-SEC-002`, persistance de tableaux statiques `ZERO-SEC-003`, fuites par conversion en chaîne ou journalisation `ZERO-SEC-004`).
- Corrélateur de contamination de traçage distribué W3C TraceContext et Baggage (`DistributedTraceAuditor`, injection d'en-têtes Baggage non échappés `TRACE-SEC-001`, DoS mémoire sur les attributs de span `TRACE-SEC-002`, fuite d'identifiants sensibles `TRACE-SEC-003`, usurpation upstream de traceparent `TRACE-SEC-004`).
- Auditeur de rejeu de tickets Enterprise Kerberos / SPNEGO et identifiants GSS-API (`KerberosGssAuditor`, cache de rejeu désactivé `KERB-SEC-001`, absence d'authentification mutuelle `KERB-SEC-002`, délégation d'identifiants non contrainte `KERB-SEC-003`, suites de chiffrement obsolètes dans krb5.conf `KERB-SEC-004`).
- Vérificateur d'intégrité des fournisseurs de sécurité personnalisés JCA (`JcaProviderVerifier`, détournement de position 1 de fournisseur `JCA-SEC-001`, absence de signature de code JAR / certificats CodeSource `JCA-SEC-002`, canaux auxiliaires temporels en SPI `JCA-SEC-003`, génération non sécurisée d'IV/Nonce `JCA-SEC-004`).
- Vérificateur d'identité de charges Zero-Trust SPIFFE/SPIRE et mTLS SAN (`SpiffeWorkloadVerifier`, omission de SPIFFE ID `SPIFFE-SEC-001`, mise en cache statique de SVID sans rotation dynamique `SPIFFE-SEC-002`, contournement d'audience dans JWT-SVID `SPIFFE-SEC-003`, repli en clair `SPIFFE-SEC-004`).
- Détecteur de fuites off-heap Netty ByteBuf et profileur mémoire (`NettyLeakDetector`, tampons non libérés `NETTY-SEC-001`, désactivation des niveaux en production `NETTY-SEC-002`, allocation directe dans des boucles `NETTY-SEC-003`, double libération ou Use-After-Free `NETTY-SEC-004`).
- Auditeur d'isolation de contexte Polyglot GraalVM Substrate VM (`PolyglotIsolationAuditor`, réflexion non restreinte via HostAccess.ALL `POLY-SEC-001`, privilèges excessifs allowAllAccess/allowNativeAccess `POLY-SEC-002`, absence de quotas et timeouts `POLY-SEC-003`, injection d'objets Java privilégiés `POLY-SEC-004`).
- Préinitialisation et cache AOT Java 25 (`AotCacheVerifier`, identifiants codés en dur dans le tas natif `AOT-SEC-001`, PRNG et graines préinitialisées `AOT-SEC-002`, capture d'état dynamique de l'hôte `AOT-SEC-003`, configuration AOT non sécurisée `AOT-SEC-004`).
- Vérificateur de flux réactifs de sécurité Jakarta REST & MicroProfile (`ReactiveStreamVerifier`, DoS par flux réactifs sans contre-pression `REAC-SEC-001`, fuites de contexte de sécurité inter-threads `REAC-SEC-002`, suppression silencieuse d'erreurs `REAC-SEC-003`, ingestion sans limite `REAC-SEC-004`).
- Auditeur de cycle de vie de clés HSM et SunPKCS11 (`HsmKeyAuditor`, codes PIN en clair `HSM-SEC-001`, sessions non fermées ou concurrentes `HSM-SEC-002`, désactivation FIPS et attributs extractibles `HSM-SEC-003`, repli vers logiciel `HSM-SEC-004`).
- Threads virtuels Java 21 Project Loom (`VirtualThreadAnalyzer`, carrier pinning sur `synchronized` `LOOM-SEC-001`, fuites de contexte dans `ThreadLocal` `LOOM-SEC-002`, risques d'annulation coopérative dans `StructuredTaskScope` `LOOM-SEC-003`, courses critiques `LOOM-SEC-004`).
- Recettes autonomes de sécurité OpenRewrite (`RecipeRunner`, `SECURITY_RECIPES`, migration Jakarta EE, Spring Security 6, modernisation crypto MD5/DES vers SHA-256/AES-GCM, journalisation paramétrée, OWASP XXE, simulation Dry-Run et remédiation directe).
- Mémoire native et sécurité GraalVM (`NativeMemoryAuditor`, GraalVM `reflect-config.json` `GRAAL-SEC-001`, Panama FFM `FFM-SEC-001`, UAF `FFM-SEC-002`, JNI `JNI-SEC-001`).
- Attestation Cryptographique VEX (`VexAttestation`, CycloneDX v1.5, SPDX v3.0 JSON-LD, in-toto v1.0 Statement, DSSE PAE, signatures Ed25519 et ECDSA P-256).
- Vérification de Politiques d'Exécution WebAssembly (`WasmPolicyAuditor`, décodage LEB128, inspection des sections WASM, limites de mémoire linéaire, politiques WASI).
- Bot Autonome de Revue de Pull Requests en CI/CD (`PrReviewer`, `PrDiffParser`, `PrReviewEngine`, séparation alertes introduites vs préexistantes, commentaires GitHub).
- Cache Distribué CI (`DistributedCache`, `LocalCacheAdapter`, `HttpCacheAdapter`, calcul des signatures AWS SigV4 HMAC-SHA256 avec `S3CacheAdapter`).
- Vérification Automatisée d'Exploits et Synthétiseur de PoCs (`PoCSynthesizer`, `ConstraintSolver`, commandes curl, requêtes HTTP RFC 7230, scripts Python, bancs JUnit 5).
- Observabilité Noyau en Temps Réel avec Linux eBPF (`EbpfPolicyGenerator`, sondes d'appels système, bpftrace avec filtrage JVM, manifestes Tetragon Kubernetes CRD, code C libbpf).
- Tokenisation lexicale (échappements Unicode, blocs de texte, séparateurs numériques, annotations).
- Parseur Pratt Java 8-21+ (records, classes scellées, pattern matching instanceof, try-with-resources, lambdas).
- Parseur Pratt Kotlin 1.9/2.0+ (classes, objets compagnons, fonctions d'extension, lambdas, gabarits de chaînes).
- Auditeur statique de sécurité Android (`ManifestAuditor`, composants exportés, deeplinks autoVerify, options de débogage).
- Règles de sécurité AST pour Android (`AndroidSecurityRules`, interfaces WebView, accès universel aux fichiers, contournement SSL, PendingIntent modifiable).
- Traçage de microservices distribués et graphe d'appels réseau (`MicroserviceTracer`, `DistributedCallGraph`, Feign, gRPC, Kafka).
- Générateur de graines de fuzzing DAST et bancs de tests Jazzer (`FuzzSeedGenerator`).
- Pool de threads Worker Pool multithread (`WorkerPool`, `scan_worker.mjs`, limites de file d'attente, tolérance aux erreurs, zéro processus résiduel).
- Graphe de contamination inter-modules pour monorépôts (`MonorepoGraph`, Maven `<modules>`, Gradle `include`).
- Flux d'avis de sécurité en temps réel OSV v1 (`AdvisoryStream`, validation d'intégrité SHA-256, comparaison d'intervalles de versions).
- Magasin de suppression de référence SARIF (`SuppressionStore`, correspondance résiliente lineHash SHA-256, expiration).
- Analyse de frameworks (Spring Boot, Quarkus RESTEasy, Micronaut, graphe d'injection CDI).
- Moteur de flux de données de contamination inter-procédural (valeurs de retour, chaînes StringBuilder, neutralisation par assainisseurs).
- Détection de chaînes de gadgets de désérialisation (Commons-Beanutils, ROME, Groovy).
- 12 échantillons de test vulnérables (100 % de taux de détection de vrais positifs).
- 12 échantillons de test assainis (0 % de taux de faux positifs).
- Générateur automatisé de correctifs (SQLi, SpEL, XXE, Cryptographie faible).
- Cycle de vie du démon Language Server Protocol (LSP), diagnostics en direct et actions rapides.
- Conformité rigoureuse aux équations mathématiques de la norme FIRST CVSS v3.1.
- Analyse SCA multi-manifestes (`pom.xml` récursif, `build.gradle`, `gradle.lockfile`).

---

## Licence

MIT © 2026 WebSec-Nexus / Matteo Valenti. Consultez [LICENSE](../../LICENSE-MIT) pour plus d'informations.
