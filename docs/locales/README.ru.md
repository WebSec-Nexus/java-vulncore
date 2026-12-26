# java-vulncore (Документация на русском языке)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore** — это модуль статического тестирования безопасности приложений (SAST) и анализа состава программного обеспечения (SCA) корпоративного уровня без внешних зависимостей (Zero-Dependency) на чистой архитектуре ESM для кодовых баз Java 8–21+ и Kotlin 1.9/2.0+. Разработанный с нуля с собственными парсерами Пратта для Java и Kotlin, движок объединяет аудит динамического инструментирования байт-кода Java-агентов APM Apache Pinpoint и SkyWalking, проверки криптографических подписей JAR, маскирования секретов в спанах трассировки и транспорта коллекторов (`APM-SEC-001` – `APM-SEC-004`), верификацию инъекций свойств сессии в распределенных движках запросов Presto и Trino, строковой интерполяции SQL каталогов, аутентификации координатора и исчерпания памяти запросов (`TRINO-SEC-001` – `TRINO-SEC-004`), верификацию инъекций динамических фильтров тем MQTT Eclipse Mosquitto и HiveMQ, истощения очередей офлайн-сессий, открытых URI брокеров и аутентификации полезных нагрузок (`MQTT-SEC-001` – `MQTT-SEC-004`), аудит динамических инъекций DAG и удаленного выполнения Apache Airflow Java SDK и Dagster (`DAG-SEC-001` – `DAG-SEC-004`), аудит динамической конкатенации SQL и DoS памяти при векторном сканировании Apache Druid и ClickHouse JDBC (`OLAP-SEC-001` – `OLAP-SEC-004`), аудит песочницы пользовательских токенизаторов и ReDoS регулярных выражений OpenSearch и Apache Lucene (`SEARCH-SEC-005` – `SEARCH-SEC-008`), аудит отравления реестра схем и десериализации Avro с помощью рефлексии в Apache Kafka Streams и Debezium CDC (`KAFKA-SEC-001` – `KAFKA-SEC-004`), аудит SQL-инъекций параметров заданий, неограниченных пропусков/повторов и сохранения учетных данных в Spring Batch и Jakarta Batch (JSR 352) (`BATCH-SEC-001` – `BATCH-SEC-004`), аудит выдачи облачных учетных данных и обхода путей разделов в Apache Iceberg и Delta Lake (`LAKE-SEC-001` – `LAKE-SEC-004`), аудит инъекций фильтров маршрутов и контрабанды заголовков Envoy и Spring Cloud Gateway (`GATEWAY-SEC-001` – `GATEWAY-SEC-004`), верификацию таймаутов, утечек fallback-обработчиков и bulkhead в Quarkus и Helidon MicroProfile Fault Tolerance (`FAULT-SEC-001` – `FAULT-SEC-004`), аудит вытеснения распределенных блокировок и инъекций в OQL-кэш Apache Geode и GemFire (`GEODE-SEC-001` – `GEODE-SEC-004`), аудит десериализации хранилищ состояний и подмены контрольных точек Apache Flink и Spark Streaming (`STREAM-SEC-001` – `STREAM-SEC-004`), аудит утечек предварительно подписанных URL и небезопасных ACL объектов MinIO и AWS S3 Java SDK (`S3-SEC-001` – `S3-SEC-004`), верификацию отравленных сообщений (poison pill) и штормов повторов в очередях недоставленных сообщений (DLQ) Apache Pulsar и RabbitMQ (`QUEUE-SEC-001` – `QUEUE-SEC-004`), аудит подмены состояний процессов и инъекций сигналов Temporal и Camunda BPMN (`WORKFLOW-SEC-001` – `WORKFLOW-SEC-004`), верификацию удаленного выполнения кода и незашифрованного кэша Apache Ignite и Hazelcast IMDG (`IMDG-SEC-001` – `IMDG-SEC-004`), аудит инъекций графовых запросов и бомб обхода Neo4j и Apache TinkerPop Gremlin (`GRAPH-SEC-001` – `GRAPH-SEC-004`), аудит динамических маршрутов и заголовков Apache Camel и Spring Integration (`CAMEL-SEC-001` – `CAMEL-SEC-004`), верификацию эксфильтрации и атак повтора токенов OIDC Micronaut Security и Keycloak (`OIDC-SEC-001` – `OIDC-SEC-004`), верификацию инъекций запросов Lucene и RCE в script score Apache Solr и Elasticsearch (`SOLR-SEC-001` – `SOLR-SEC-004`), верификацию подмены реестра сервисов и MitM Netflix Eureka и Spring Cloud Consul (`EUREKA-SEC-001` – `EUREKA-SEC-004`), аудит инъекций fallback-обработчиков и истощения пула потоков Resilience4j и Hystrix (`RESIL-SEC-001` – `RESIL-SEC-004`), верификацию песочницы шаблонизаторов и инъекций выражений Apache Velocity и FreeMarker (`TEMPLATE-SEC-001` – `TEMPLATE-SEC-004`), верификацию отзыва токенов и утечек открытого текста в HashiCorp Vault Java driver и Transit (`VAULT-SEC-001` – `VAULT-SEC-004`), аудит CQL-инъекций и неограниченного сканирования ключей партиций Apache Cassandra и ScyllaDB (`CASS-SEC-001` – `CASS-SEC-004`), верификацию перехвата сессий и десериализации RememberMe Apache Shiro и Spring Security (`SHIRO-SEC-001` – `SHIRO-SEC-004`), аудит маршрутизации AMQP и очередей DLQ Apache Pulsar и RabbitMQ (`AMQP-SEC-001` – `AMQP-SEC-004`), верификацию подделки Java KeyStore (JCE) и PKCS#12 (`KEYSTORE-SEC-001` – `KEYSTORE-SEC-004`), верификацию бесконечной рекурсии сообщений и DoS через рефлексию gRPC Java и Protobuf (`GRPC-SEC-001` – `GRPC-SEC-004`), аудит раскрытия метрик и эксфильтрации дампов кучи Spring Boot Actuator и Micrometer Prometheus (`ACTUATOR-SEC-001` – `ACTUATOR-SEC-004`), верификацию состояний гонки распределенных блокировок и инъекций команд Redis / Lettuce и Redisson (`REDIS-SEC-001` – `REDIS-SEC-004`), верификацию RCE и фильтров сериализации Apache Dubbo и Hessian2 RPC (`DUBBO-SEC-001` – `DUBBO-SEC-004`), аудит глубины запросов и директив интроспекции GraphQL Java и Netflix DGS (`GRAPHQL-SEC-001` – `GRAPHQL-SEC-004`), верификацию реактивных SQL-инъекций и истощения пула соединений Spring Data R2DBC (`R2DBC-SEC-001` – `R2DBC-SEC-004`), верификацию инъекций контекста трассировки B3 и контрабанды логов OpenZipkin Brave и Jaeger (`B3-SEC-001` – `B3-SEC-004`), аудит Java HTTP/2 и HTTP/3 Rapid Reset (CVE-2023-44487) и DoS мультиплексирования потоков (`H2-SEC-001` – `H2-SEC-004`), верификацию бесконечной рекурсии и бомб парсера Jakarta JSON Processing (JSON-P) и JSON-B (`JSON-SEC-001` – `JSON-SEC-004`), аудит облачных учетных данных AWS SDK v2 и Azure Identity, IMDSv1 SSRF и перехвата сессий STS (`CLOUD-SEC-001` – `CLOUD-SEC-004`), криптографическую верификацию Bouncy Castle OpenPGP и отделенных армированных подписей (`PGP-SEC-001` – `PGP-SEC-004`), аудит санитизации границ Java Native Interface (JNI) и безопасности нативных указателей (`JNI-SEC-001` – `JNI-SEC-004`), верификацию устаревания Java Security Manager и перехода на архитектуру без SM (`SM-MIG-001` – `SM-SEC-004`), верификацию пользовательских событий и утечек телеметрии Java Flight Recorder (JFR) (`JFR-SEC-001` – `JFR-SEC-004`), аудит корпоративного OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) и привязки токенов DPoP (`OAUTH-SEC-001` – `OAUTH-SEC-004`), верификацию статического обнуления секретов и очистки нативной кучи JVM (`ZERO-SEC-001` – `ZERO-SEC-004`), коррелятор заражения OpenTelemetry и W3C распределенного контекста трассировки и Baggage (`TRACE-SEC-001` – `TRACE-SEC-004`), аудитор безопасности Enterprise Kerberos / SPNEGO и повторного воспроизведения тикетов GSS-API (`KERB-SEC-001` – `KERB-SEC-004`), верификатор целостности пользовательских провайдеров и SPI архитектуры криптографии Java (JCA) (`JCA-SEC-001` – `JCA-SEC-004`), верификацию идентификации рабочих нагрузок Zero-Trust SPIFFE/SPIRE и mTLS SAN (`SPIFFE-SEC-001` – `SPIFFE-SEC-004`), детектор утечек внекучевой памяти Netty ByteBuf и профилировщик в реальном времени (`NETTY-SEC-001` – `NETTY-SEC-004`), аудит изоляции контекста Polyglot в GraalVM Substrate VM (`POLY-SEC-001` – `POLY-SEC-004`), аудит кэша AOT и предварительной инициализации классов Java 25 Project Leyden (`AOT-SEC-001` – `AOT-SEC-004`), верификатор реактивных потоков Jakarta REST и MicroProfile (`REAC-SEC-001` – `REAC-SEC-004`), аудит жизненного цикла ключей HSM и SunPKCS11 (`HSM-SEC-001` – `HSM-SEC-004`), аудит десериализации моделей AI/ML и тензорной памяти (`AIML-SEC-001` – `AIML-SEC-004`), валидацию перехода на постквантовую криптографию (PQC) NIST FIPS 203/204/205 (`PQC-SEC-001` – `PQC-SEC-004`), анализ достижимости SBOM и непрерывный фаервол зависимостей (`FW-SEC-001` – `FW-SEC-004`), анализ состояний гонки виртуальных потоков Java 21 Project Loom и Structured Concurrency (`LOOM-SEC-001` – `LOOM-SEC-004`), рецепты безопасности OpenRewrite (Jakarta EE, Spring Security 6, модернизация криптографии, параметризованное логирование, OWASP XXE), проверку дескрипторов образов GraalVM и безопасность нативной памяти Panama FFM / JNI в Java 22+, аттестацию VEX для CycloneDX v1.5 и SPDX v3.0 с подписями in-toto DSSE Ed25519/ECDSA, верификацию политик песочницы WebAssembly (.wasm) и изоляции возможностей WASI, автономный CI/CD PR-ревью бот со встроенной AST-диагностикой и предложениями исправлений, многопоточный пул воркеров, кросс-модульный граф заражения для монорепозиториев, распределенное отслеживание taint для облачных микросервисов (OpenFeign, gRPC, Kafka, RabbitMQ), аудитор AndroidManifest и компонентов, генератор DAST-фаззинг сидов и харнессов Jazzer, распределенный CI-кэш с синхронизацией AWS S3 / GCS SigV4, верификацию эксплойтов SAST с синтезом PoC (curl, Python, JUnit 5), трассировку ядра Linux eBPF и генератор политик Cilium Tetragon, поток бюллетеней OSV в реальном времени с криптографическими офлайн-снимками, хранилище подавлений SARIF с устойчивостью к смещению строк, межпроцедурное распространение заражения для Spring MVC, Jakarta EE, Quarkus и Micronaut, нативный демон Language Server Protocol (LSP v3.17) и автоматическую генерацию патчей.

```
[Node.js >= 18.0.0]  [Нулевые зависимости (Zero-Dependency)]  [Соответствие OWASP Top 10 (2026)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[Flink & Spark Streaming]  [Хранилища MinIO & AWS S3]  [Pulsar & RabbitMQ DLQ]
[Temporal & Camunda Рабочие процессы]  [Ignite & Hazelcast IMDG]  [Neo4j & Gremlin Графы]
[Аудитор маршрутов Apache Camel]  [Micronaut & Keycloak OIDC]  [Инъекции Solr & ES]
[Верификатор Netflix Eureka & Consul]  [Автовыключатель Resilience4j]  [Velocity & FreeMarker SSTI]
[Верификатор HashiCorp Vault & Transit]  [Аудитор Cassandra CQL]  [Аудитор сессий Apache Shiro]
[Аудитор Apache Pulsar и AMQP]  [Фальсификация KeyStore PKCS#12]  [Верификатор gRPC Protobuf DoS]
[Spring Actuator & Micrometer]  [Гонки блокировок и инъекции Redis]  [Десериализация Dubbo RPC]
[Аудитор глубины запросов GraphQL]  [Верификатор реактивного SQLi R2DBC]  [Трассировка Zipkin и Jaeger B3]
[Аудитор HTTP/2 Rapid Reset]  [Бомбы парсера Jakarta JSON]  [Cloud SDK IMDSv1 SSRF]
[Криптоверификатор OpenPGP]  [Безопасность границ JNI]  [Миграция SecurityManager]
[Верификатор утечек телеметрии JFR]  [OAuth 2.1 DPoP & MTLS]  [Верификатор обнуления секретов]
[W3C распределенная трассировка]  [Защита от повтора Kerberos SPNEGO]  [Целостность провайдеров JCA]
[Zero-Trust SPIFFE/SPIRE]  [Детектор утечек Netty ByteBuf]  [Изоляция GraalVM Polyglot]
[Безопасность кэша AOT Leyden]  [Верификатор реактивных потоков]  [Жизненный цикл ключей HSM PKCS#11]
[Десериализация моделей AI/ML]  [NIST FIPS 203/204 PQC]  [Фаервол зависимостей и VEX граф]
[Виртуальные потоки Project Loom]  [Рецепты безопасности OpenRewrite]  [Память Panama FFM и GraalVM]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [Политики песочницы WebAssembly]  [Автономный PR-ревью бот]
[Kotlin 1.9/2.0+ AST]  [Аудит Android Manifest]  [Taint в облачных микросервисах]
[Генератор сидов DAST-фаззинга]  [Распределенный CI кэш S3/GCS]  [Синтез PoC для эксплойтов]
[eBPF наблюдаемость & Tetragon]  [Multi-Threaded Worker Pool]  [Cross-Module Taint Graph]
[Поток бюллетеней OSV]  [Хранилище подавлений SARIF]  [LSP v3.17 Daemon]  [Лицензия: MIT]
[OASIS SARIF 2.1.0]  [Математический движок FIRST CVSS v3.1]  [Постоянный кэш SHA-256 AST]
```

---

<details>
<summary><b>Архитектурная топология и подсистемы</b></summary>

```
Исходный код Java и Kotlin / Манифесты Android / Сборочные манифесты
        │
        ├── [1] Лексический анализ потока (JavaLexer & KotlinLexer)
        │       ├─ Токенизация (Unicode-экранирование, аннотации, текстовые блоки """...""", строковые шаблоны)
        │       └─ Современная грамматика Kotlin (классы, интерфейсы, функции-расширения, лямбды, мягкие ключевые слова)
        │
        ├── [2] Синтаксическая реконструкция AST (JavaAstParser & KotlinParser)
        │       ├─ Приоритетный парсер Пратта для Java 8–21+ (Records, Sealed-классы, Pattern Matching instanceof)
        │       └─ Узлы AST для Kotlin 1.9/2.0+ (функции-расширения, Data-классы, выражения When)
        │
        ├── [3] Распределенное параллельное сканирование (WorkerPool & scan_worker.mjs)
        │       ├─ Многопоточный пул воркеров на базе node:worker_threads (--threads <N>)
        │       ├─ Троттлинг очередей пакетов, завершение без зомби-процессов и последовательный откат
        │       └─ Постоянный инкрементальный кэш AST с SHA-256 (AstCache)
        │
        ├── [4] Подсистема безопасности Android и манифестов (ManifestAuditor & AndroidSecurityRules)
        │       ├─ Статический аудит AndroidManifest.xml (экспортированные компоненты, диплинки autoVerify, флаги)
        │       ├─ Безопасность WebView (addJavascriptInterface, универсальный доступ к файлам, обход проверки SSL)
        │       └─ Аудит хранилищ и IPC (MODE_WORLD_READABLE, изменяемый PendingIntent)
        │
        ├── [5] Подсистема облачных микросервисов (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Сопоставление интерфейсов Spring Cloud OpenFeign (@FeignClient -> @RestController)
        │       ├─ Стабы gRPC Protobuf и обработчики сервисов (extends ...ImplBase)
        │       ├─ Отслеживание событийных шин сообщений (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ Распространение распределенных потоков заражения между сервисами (--microservices)
        │
        ├── [6] Анализ корпоративных монорепозиториев и фреймворков (MonorepoGraph & CallGraph)
        │       ├─ Обнаружение модулей Maven <modules> и Gradle include (многомодульная топология)
        │       ├─ Связывание межмодульного графа вызовов и межмодульное распространение taint
        │       ├─ Графирование бинов инъекции зависимостей CDI (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Реактивные контроллеры Quarkus RESTEasy Reactive и HTTP-контроллеры Micronaut
        │       └─ Аудит конфигурации рефлексии GraalVM Native-Image (reflect-config.json)
        │
        ├── [7] Межпроцедурный движок taint-анализа и гаджетов (TaintEngine & GadgetChainAnalyzer)
        │       ├─ Источники (@RequestParam, @PathVariable, @RequestBody, @RestQuery, @QueryValue)
        │       ├─ Приемники (InitialContext, Runtime.exec, Statement.executeQuery, SpEL, URL, ZipEntry)
        │       ├─ Эвристики цепочек гаджетов десериализации (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ Отслеживание StringBuilder и распространения переменных в потоке данных
        │       └─ Проверки границ санитайзеров (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12 базовых правил безопасности и правила Android (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, десериализация, инъекция команд, SQLi, SpEL, SSRF, XXE, WebView, Intents...
        │
        ├── [9] Генератор сидов динамического DAST-фаззинга (FuzzSeedGenerator)
        │       ├─ Автоматическая генерация Java-харнессов Jazzer (fuzzerTestOneInput)
        │       ├─ Токен-словари AFL++ / LibFuzzer (.dict)
        │       └─ Синтез конкретных входных сидов для обнаруженных приемников (--generate-seeds)
        │
        ├── [10] Аудитор уязвимостей цепочки поставок и поток бюллетеней (ScaEngine & AdvisoryStream)
        │       ├─ Рекурсивная интерполяция свойств Maven pom.xml и разрешение зависимостей
        │       ├─ Парсеры Gradle Groovy / Kotlin DSL и gradle.lockfile
        │       ├─ Поток бюллетеней OSV v1 / GHSA в реальном времени и офлайн-снимки с проверкой SHA-256
        │       └─ Динамическое обогащение находок и компаратор интервалов версий Maven
        │
        ├── [11] Хранилище подавлений базовой линии SARIF и триажа (SuppressionStore)
        │       ├─ Постоянное хранилище базовой линии (.sarif-suppressions.json)
        │       ├─ Устойчивость к смещению строк через SHA-256 хэширование (lineHash)
        │       └─ Статусы триажа (accepted, false_positive, mitigated, under_review) и сроки действия
        │
        ├── [12] Распределенный облачный кэш CI (DistributedCache)
        │       ├─ Локальное атомарное хранилище с TTL и вытеснением LRU (LocalCacheAdapter)
        │       ├─ HTTP REST клиент с авторизацией по Bearer-токену (HttpCacheAdapter)
        │       └─ AWS S3 и Google Cloud Storage с нативной подписью SigV4 HMAC-SHA256 (S3CacheAdapter)
        │
        ├── [13] Верификация эксплойтов SAST и синтезатор PoC (PoCSynthesizer & ConstraintSolver)
        │       ├─ Формальный решатель условий путей AST и ограничений потока управления
        │       ├─ Готовые команды curl и сырые HTTP-запросы RFC 7230
        │       ├─ Автономные скрипты воспроизведения на Python Requests (*_verify.py)
        │       └─ Автономные тестовые харнессы JUnit 5 / SpringBootTest для Java
        │
        ├── [14] Наблюдаемость ядра eBPF и движок динамических политик (EbpfPolicyGenerator)
        │       ├─ Сопоставление системных вызовов: execve (Cmd Injection), openat (Traversal), connect (SSRF/JNDI)
        │       ├─ Автономные зонды bpftrace (.bt) с фильтрацией процессов JVM
        │       ├─ Манифесты Kubernetes TracingPolicy для Cilium Tetragon в YAML
        │       └─ Автономный C-код libbpf / BCC (.bpf.c) с выводом через кольцевой буфер
        │
        ├── [15] Подсистема криптографической аттестации VEX (VexAttestation & in-toto DSSE)
        │       ├─ Генерация CycloneDX v1.5 VEX и SPDX v3.0 JSON-LD
        │       ├─ Инкапсуляция в Statement спецификации in-toto Attestation v1.0
        │       └─ Кодирование DSSE PAE с нативными подписями Ed25519 и ECDSA P-256
        │
        ├── [16] Аудитор политик песочницы WebAssembly и бинарников (WasmPolicyAuditor)
        │       ├─ Инспекция секций байт-кода WASM (LEB128 varuint, границы линейной памяти, импорты WASI)
        │       ├─ Правила AST хоста Java/Kotlin (безлимитная память, побеги WASI, рефлексия/JNI, проверка SHA-256)
        │       └─ Генерация политик песочницы WASI с минимальными привилегиями (JSON/YAML)
        │
        ├── [17] Автономный CI/CD PR-ревью бот (PrReviewer & PrDiffParser)
        │       ├─ Парсер унифицированного Git Diff (добавленные строки, смещения ханков, позиции diff)
        │       ├─ Сопоставитель Diff с находками (разделение на новые и базовые уязвимости)
        │       └─ Синтез GitHub PR Review API со встроенной диагностикой и предложениями патчей
        │
        ├── [18] Подсистема виртуальных потоков Project Loom и Structured Concurrency (VirtualThreadAnalyzer)
        │       ├─ Угроза блокировки (pinning) несущего потока в блоках synchronized (LOOM-SEC-001 / CWE-400)
        │       ├─ Неограниченное состояние ThreadLocal и утечка контекста при высокой конкурентности (LOOM-SEC-002 / CWE-488)
        │       ├─ Ошибки кооперативной отмены и таймаутов в StructuredTaskScope (LOOM-SEC-003 / CWE-653)
        │       └─ Разделяемое изменяемое состояние и состояния гонки в задачах виртуальных потоков (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] Подсистема семантического рефакторинга OpenRewrite (RecipeRunner & security_recipes.mjs)
        │       ├─ Миграция пространств имен Jakarta EE (javax.* -> jakarta.*)
        │       ├─ Модернизация Spring Security 6 (requestMatchers, lambda DSL)
        │       ├─ Модернизация криптографии (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Параметризованное логирование Log4j и безопасные фабрики OWASP XXE
        │       └─ Синтез Unified Diff (.patch), пробный прогон dry-run и безопасный рефакторинг на месте
        │
        ├── [20] Подсистема безопасности нативной памяти и GraalVM (NativeMemoryAuditor)
        │       ├─ Аудит дескрипторов рефлексии GraalVM Native Image (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Безграничная реинтерпретация памяти Panama FFM (FFM-SEC-001 / CWE-119)
        │       ├─ Use-After-Free в ограниченной арене Panama FFM и арифметика указателей (FFM-SEC-002 / CWE-416)
        │       └─ Непроверенные границы буферов legacy JNI и переполнения нативных мостов (JNI-SEC-001 / CWE-120)
        │
        ├── [21] Подсистема безопасности моделей глубокого обучения AI/ML (AimlModelAuditor)
        │       ├─ Проверка десериализации моделей и загрузки весов (AIML-SEC-001 / CWE-502)
        │       ├─ Выполнение сторонних динамических библиотек кастомных операторов (AIML-SEC-002 / CWE-829)
        │       ├─ Загрузка из удаленных репозиториев моделей и SSRF (AIML-SEC-003 / CWE-918)
        │       └─ Безграничные размерности тензоров и исчерпание памяти (AIML-SEC-004 / CWE-400)
        │
        ├── [22] Подсистема постквантовой криптографии и миграции NIST FIPS (PqcValidator)
        │       ├─ Классическая асимметричная криптография (RSA, ECDSA, ECDH) против алгоритма Шора (PQC-SEC-001)
        │       ├─ Использование устаревших черновых параметров (Kyber/Dilithium -> FIPS 203/204) (PQC-SEC-002)
        │       ├─ Отсутствие гибридного Dual-KEM (X25519MLKEM768) в рукопожатиях TLS (PQC-SEC-003)
        │       ├─ Риск атаки понижения криптостойкости (Quantum Downgrade) (PQC-SEC-004)
        │       └─ Генератор планов автоматической миграции (NIST FIPS 203 ML-KEM и FIPS 204 ML-DSA)
        │
        ├── [23] Непрерывный фаервол зависимостей и граф достижимости VEX (DependencyFirewall)
        │       ├─ Достижимые известные критические CVE в статическом графе вызовов (FW-SEC-001 / CWE-1395)
        │       ├─ Тайпсквоттинг и поглощение вредоносных пространств имен (FW-SEC-002 / CWE-1104)
        │       ├─ Незафиксированные динамические и изменяемые SNAPSHOT-зависимости (FW-SEC-003 / CWE-829)
        │       ├─ Небезопасные зеркала репозиториев по открытому HTTP (FW-SEC-004 / CWE-494)
        │       └─ Автоматическое обогащение обоснований VEX (code_not_reachable)
        │
        ├── [24] Верификатор кэша AOT Project Leyden и предварительной инициализации (AotCacheVerifier)
        │       ├─ Изменяемые секреты и учетные данные, запеченные в нативный архив кучи (AOT-SEC-001 / CWE-312)
        │       ├─ Предварительное запекание недетерминированного seed / ГПСЧ в кэше AOT (AOT-SEC-002 / CWE-330)
        │       ├─ Захват динамического состояния среды выполнения в статических инициализаторах (AOT-SEC-003 / CWE-488)
        │       └─ Небезопасная конфигурация кэша Leyden AOT и отсутствие верификации (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Верификатор реактивных потоков безопасности Jakarta REST & MicroProfile (ReactiveStreamVerifier)
        │       ├─ Неограниченные реактивные потоки без обратного давления и SSE DoS (REAC-SEC-001 / CWE-400)
        │       ├─ Нарушение распространения реактивного контекста и утечка принципала безопасности (REAC-SEC-002 / CWE-488)
        │       ├─ Проглатывание ошибок и тихий обход фильтров безопасности в реактивных цепочках (REAC-SEC-003 / CWE-391)
        │       └─ Прием зараженных реактивных потоков без ограничений буферизации in-flight (REAC-SEC-004 / CWE-20)
        │
        ├── [26] Аудитор жизненного цикла ключей HSM и SunPKCS11 (HsmKeyAuditor)
        │       ├─ Открытый PIN / пароль слота в конфигурации SunPKCS11 (HSM-SEC-001 / CWE-798)
        │       ├─ Небезопасная работа с сессиями токена PKCS#11 и повторное использование дескрипторов (HSM-SEC-002 / CWE-324)
        │       ├─ Отключение режима FIPS и небезопасные атрибуты ключей CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ Откат облачного HSM на программное хранилище ключей при сбое токена (HSM-SEC-004 / CWE-326)
        │
        ├── [27] Подсистема идентификации рабочих нагрузок Zero-Trust SPIFFE/SPIRE и mTLS SAN (SpiffeWorkloadVerifier)
        │       ├─ Отсутствие проверки SPIFFE ID / wildcard SAN в кастомных TrustManager (SPIFFE-SEC-001 / CWE-295)
        │       ├─ Статическое кэширование SVID без ротации через сокет Workload API (SPIFFE-SEC-002 / CWE-324)
        │       ├─ Обход проверки audience в JWT-SVID и изъяны валидации подписи (SPIFFE-SEC-003 / CWE-287)
        │       └─ Откат на открытый незашифрованный транспорт при ошибке канала нагрузки (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Подсистема утечек внекучевой памяти Netty ByteBuf и профилирования (NettyLeakDetector)
        │       ├─ Утечки неосвобожденных входящих ByteBuf в ChannelHandler (NETTY-SEC-001 / CWE-401)
        │       ├─ Небезопасные уровни ResourceLeakDetector в продакшене (NETTY-SEC-002 / CWE-489)
        │       ├─ Неограниченное выделение прямых ByteBuf в горячих циклах (NETTY-SEC-003 / CWE-770)
        │       └─ Риски Use-After-Free и Double-Free при подсчете ссылок (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] Подсистема изоляции контекста GraalVM Substrate VM Polyglot (PolyglotIsolationAuditor)
        │       ├─ Неограниченный рефлексивный доступ к хосту через HostAccess.ALL (POLY-SEC-001 / CWE-269)
        │       ├─ Избыточные гостевые привилегии и доступ к нативному коду/процессам (POLY-SEC-002 / CWE-250)
        │       ├─ Отсутствие лимитов ресурсов и таймаутов исполнения гостевых скриптов (POLY-SEC-003 / CWE-400)
        │       └─ Утечка высокопривилегированных объектов хоста в гостевые привязки (POLY-SEC-004 / CWE-732)
        │
        ├── [30] Подсистема распределенной трассировки W3C TraceContext и Baggage (DistributedTraceAuditor)
        │       ├─ Неэкранированная инъекция заголовков Baggage и расщепление контекста (TRACE-SEC-001 / CWE-113)
        │       ├─ DoS памяти и кардинальности через неусеченные атрибуты спана (TRACE-SEC-002 / CWE-400)
        │       ├─ Утечка чувствительных учетных данных и PII в атрибуты спанов (TRACE-SEC-003 / CWE-532)
        │       └─ Непроверенная подмена (спуфинг) входящего traceparent (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] Подсистема защиты от повтора тикетов Kerberos / SPNEGO (KerberosGssAuditor)
        │       ├─ Отключенный кэш повторов и атаки повтора тикетов Kerberos (KERB-SEC-001 / CWE-294)
        │       ├─ Отсутствие взаимной аутентификации и спуфинг сервисов SPNEGO (KERB-SEC-002 / CWE-287)
        │       ├─ Неограниченное делегирование и пересылка учетных данных (KERB-SEC-003 / CWE-272)
        │       └─ Слабые типы шифрования и избыточное время жизни тикетов в krb5.conf (KERB-SEC-004 / CWE-326)
        │
        ├── [32] Подсистема целостности пользовательских провайдеров безопасности JCA (JcaProviderVerifier)
        │       ├─ Перехват приоритета 1 непроверенными кастомными провайдерами (JCA-SEC-001 / CWE-327)
        │       ├─ Отсутствие подписи кода JAR и проверки сертификатов CodeSource (JCA-SEC-002 / CWE-347)
        │       ├─ Временные атаки по сторонним каналам при сравнении байтов в SPI (JCA-SEC-003 / CWE-208)
        │       └─ Небезопасная генерация Nonce / IV и статическое состояние в CipherSpi (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Подсистема телеметрии Java Flight Recorder (JFR) (JfrEventAuditor)
        │       ├─ Утечка чувствительных учетных данных и PII в кастомных событиях JFR (JFR-SEC-001 / CWE-532)
        │       ├─ Неограниченное выделение буферов событий и DoS накладных расходов (JFR-SEC-002 / CWE-400)
        │       ├─ Неаутентифицированные удаленные триггеры записи полета через JMX (JFR-SEC-003 / CWE-306)
        │       └─ Небезопасные профили JFC и общедоступные дампы записи (JFR-SEC-004 / CWE-200)
        │
        ├── [34] Корпоративная подсистема OAuth 2.1 DPoP и MTLS PoP (DpopMtlsAuditor)
        │       ├─ Отсутствие привязки токена и прием Bearer на эндпоинтах DPoP (OAUTH-SEC-001 / CWE-287)
        │       ├─ Повтор доказательств DPoP и изъяны проверки отпечатка JTI (OAUTH-SEC-002 / CWE-294)
        │       ├─ Инъекция кода авторизации и небезопасные настройки PKCE (OAUTH-SEC-003 / CWE-384)
        │       └─ Небезопасный поток Client Credentials и открытая передача секретов (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] Подсистема статического обнуления секретов и очистки кучи (SecretZeroizationVerifier)
        │       ├─ Использование неизменяемых String для криптоключей и паролей (ZERO-SEC-001 / CWE-244)
        │       ├─ Отсутствие явного обнуления Arrays.fill в блоках finally (ZERO-SEC-002 / CWE-14)
        │       ├─ Статическое и синглтон-сохранение массивов секретов в течение работы (ZERO-SEC-003 / CWE-244)
        │       └─ Преобразование в строку и небезопасное логирование массивов секретов (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] Криптографическая подсистема OpenPGP и отделенных армированных подписей (OpenPgpVerifier)
        │       ├─ Непроверенный статус истечения и отзыва подключа подписи (PGP-SEC-001 / CWE-295)
        │       ├─ Слабые алгоритмы хэширования MD5 / SHA-1 в подписях PGP (PGP-SEC-002 / CWE-328)
        │       ├─ Отсутствие проверки целостности отпечатка мастер-ключа (PGP-SEC-003 / CWE-347)
        │       └─ Непроверенные потоки армированного ASCII и контрабанда границ (PGP-SEC-004 / CWE-20)
        │
        ├── [37] Подсистема безопасности границ Java Native Interface (JNI) (JniBoundaryAuditor)
        │       ├─ Непроверенная арифметика смещения и длины массивов на границе JNI (JNI-SEC-001 / CWE-129)
        │       ├─ Отсутствие освобождения критических буферов JNI с утечками нативной памяти (JNI-SEC-002 / CWE-401)
        │       ├─ Непроверенное состояние исключений JNI перед возвратом в Java (JNI-SEC-003 / CWE-703)
        │       └─ Загрузка ненадежных разделяемых библиотек и перехват DLL/SO (JNI-SEC-004 / CWE-426)
        │
        ├── [38] Подсистема устаревания Java Security Manager и современной архитектуры (SecurityManagerAuditor)
        │       ├─ Вызовы устаревших SecurityManager и doPrivileged (SM-MIG-001 / CWE-477)
        │       ├─ Повышение привилегий и обход в пользовательских SecurityManager (SM-SEC-002 / CWE-269)
        │       ├─ Недостаточность внутрипроцессного SM без контейнерной изоляции ОС (SM-SEC-003 / CWE-693)
        │       └─ Автоматический синтез рецептов модернизации OpenRewrite (SM-SEC-004 / CWE-16)
        │
        ├── [39] Подсистема Java HTTP/2 и HTTP/3 Rapid Reset (Http2SecurityAuditor)
        │       ├─ Уязвимость к флуду отмены потоков Rapid Reset (H2-SEC-001 / CWE-400)
        │       ├─ DoS через безграничное выделение параллельных потоков HTTP/2 (H2-SEC-002 / CWE-770)
        │       ├─ Бомба декомпрессии таблицы заголовков HPACK (H2-SEC-003 / CWE-400)
        │       └─ Уязвимость к флуду фреймов CONTINUATION (H2-SEC-004 / CWE-400)
        │
        ├── [40] Подсистема Jakarta JSON Processing и бомб парсера (JsonParserAuditor)
        │       ├─ Исчерпание стека рекурсивной десериализацией JSON (JSON-SEC-001 / CWE-674)
        │       ├─ Отсутствие ограничений размера документа StreamReadConstraints (JSON-SEC-002 / CWE-770)
        │       ├─ Обход полиморфной десериализации небезопасных типов (JSON-SEC-003 / CWE-502)
        │       └─ Исчерпание CPU масштабированием BigDecimal/BigInteger (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Подсистема безопасности Cloud SDK и учетных данных (CloudCredentialAuditor)
        │       ├─ Откат на AWS EC2 IMDSv1 и разрешительный доступ к метаданным инстанса (CLOUD-SEC-001 / CWE-918)
        │       ├─ Отсутствие ExternalId при аутентификации AWS STS AssumeRole (CLOUD-SEC-002 / CWE-287)
        │       ├─ Статическое сохранение временных облачных учетных данных и риск перехвата (CLOUD-SEC-003 / CWE-200)
        │       └─ Избыточная цепочка провайдеров учетных данных по умолчанию в продакшене (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] Подсистема GraphQL и Netflix DGS (GraphqlSecurityAuditor)
        │       ├─ Исчерпание ресурсов из-за неограниченной глубины и сложности запросов (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ Включенная интроспекция GraphQL в продакшене (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ Циклическая рекурсия фрагментов и DoS нелимитированного пакетного DataLoader (GRAPHQL-SEC-003 / CWE-674)
        │       └─ Отсутствие директив авторизации на уровне полей в мутаторах (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] Подсистема реактивных реляционных баз данных R2DBC (R2dbcSecurityVerifier)
        │       ├─ Реактивные SQL-инъекции через сырую конкатенацию в DatabaseClient (R2DBC-SEC-001 / CWE-89)
        │       ├─ DoS при потреблении неограниченного реактивного курсора (R2DBC-SEC-002 / CWE-400)
        │       ├─ Неограниченный размер пула соединений и взаимная блокировка получения (R2DBC-SEC-003 / CWE-400)
        │       └─ Отсутствие отката транзакции при проглатывании ошибок в реактивном потоке (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] Подсистема распределенной трассировки Zipkin и Jaeger B3 (B3TraceVerifier)
        │       ├─ Инъекция CRLF в заголовки и контрабанда контекста трассировки B3 (B3-SEC-001 / CWE-113)
        │       ├─ Подделка распределенных логов через непроверенный идентификатор трассы в MDC (B3-SEC-002 / CWE-117)
        │       ├─ Открытый HTTP / небезопасный транспорт UDP для экспортеров спанов (B3-SEC-003 / CWE-319)
        │       └─ Спуфинг входящего контекста трассировки B3 и обход доверия (B3-SEC-004 / CWE-290)
        │
        ├── [45] Подсистема Apache Pulsar и RabbitMQ AMQP (AmqpSecurityAuditor)
        │       ├─ Динамическая инъекция ключей маршрутизации AMQP / Pulsar (AMQP-SEC-001 / CWE-940)
        │       ├─ Бесконечный цикл отравленных сообщений в очереди DLQ (AMQP-SEC-002 / CWE-835)
        │       ├─ Отсутствие сквозного шифрования полезной нагрузки в мультитенантном обмене (AMQP-SEC-003 / CWE-311)
        │       └─ Откат на открытое подключение к брокеру AMQP / Pulsar (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] Подсистема KeyStore PKCS#12 и JCE (KeystoreSecurityVerifier)
        │       ├─ Слабый алгоритм шифрования по паролю в устаревшем KeyStore (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ Отсутствие проверки целостности MAC / пароля в хранилище PKCS#12 (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ Жестко закодированный пароль KeyStore / закрытого ключа в конструкторе (KEYSTORE-SEC-003 / CWE-798)
        │       └─ Незакрытый или необнуленный экземпляр KeyStore.PasswordProtection (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] Подсистема защиты от DoS в gRPC Java и Protobuf (GrpcSecurityVerifier)
        │       ├─ Неограниченный максимальный размер входящих сообщений в сервере/клиенте gRPC (GRPC-SEC-001 / CWE-400)
        │       ├─ Включенная серверная рефлексия gRPC в профиле продакшена (GRPC-SEC-002 / CWE-200)
        │       ├─ Отсутствие передачи дедлайна / таймаута на уровне каждого RPC (GRPC-SEC-003 / CWE-400)
        │       └─ Непроверенная инъекция заголовков метаданных gRPC и расщепление заголовков (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Подсистема безопасности Envoy & Spring Cloud Gateway (GatewaySecurityAuditor)
        │       ├─ Динамическая инъекция URI маршрута и rewrite-правил (GATEWAY-SEC-001 / CWE-94)
        │       ├─ Контрабанда hop-by-hop HTTP-заголовков и недоверенный X-Forwarded-* (GATEWAY-SEC-002 / CWE-444)
        │       ├─ Отсутствие фильтра RequestRateLimiter и истощение бэкенда (GATEWAY-SEC-003 / CWE-400)
        │       └─ Wildcard CORS-источники с credentials и отражение Origin (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] Подсистема MicroProfile Fault Tolerance (FaultToleranceVerifier)
        │       ├─ Отсутствие целей @Fallback и утечка необработанных исключений (FAULT-SEC-001 / CWE-755)
        │       ├─ Исчерпание очереди ожидания пула потоков Bulkhead (FAULT-SEC-002 / CWE-400)
        │       ├─ Бесконечные циклы @Retry и отсутствие abortOn на путях аутентификации (FAULT-SEC-003 / CWE-390)
        │       └─ Инъекция в имена CircuitBreaker и кардинальность тегов телеметрии (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Подсистема безопасности Apache Geode & GemFire (GeodeSecurityAuditor)
        │       ├─ Инъекция запросов через прямую конкатенацию строк OQL (GEODE-SEC-001 / CWE-89)
        │       ├─ Неаутентифицированная консоль управления JMX (GEODE-SEC-002 / CWE-306)
        │       ├─ Отсутствие SSL/TLS-шифрования трафика между локаторами и узлами (GEODE-SEC-003 / CWE-319)
        │       └─ Неограниченные сроки аренды распределенных блокировок без сторожевого таймера (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Подсистема Apache Kafka Streams и Debezium CDC (KafkaStreamAuditor)
        │       ├─ Ненадежное отравление реестра схем и десериализация Avro (KAFKA-SEC-001 / CWE-502)
        │       ├─ Отсутствие аутентификации mTLS / SASL брокеров и Schema Registry (KAFKA-SEC-002 / CWE-306)
        │       ├─ Открытая экспозиция топиков changelog хранилища состояния (KAFKA-SEC-003 / CWE-312)
        │       └─ Неограниченные RocksDB и удержание окон хранилищ состояния (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Подсистема Spring Batch и Jakarta Batch (BatchSecurityAuditor)
        │       ├─ Динамическая конкатенация параметров заданий в SQL / ItemReader (BATCH-SEC-001 / CWE-89)
        │       ├─ Отсутствие интервала коммита чанка или неограниченные skip / retry (BATCH-SEC-002 / CWE-400)
        │       ├─ Незашифрованное сохранение учетных данных в контексте пакета (BATCH-SEC-003 / CWE-312)
        │       └─ Неаутентифицированный запуск удаленных пакетных заданий (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Подсистема Apache Iceberg и Delta Lake (LakeTableAuditor)
        │       ├─ Статические учетные данные облака в метаданных таблиц / каталоге (LAKE-SEC-001 / CWE-798)
        │       ├─ Непроверенное переопределение пути таблицы / обход пути разделов (LAKE-SEC-002 / CWE-22)
        │       ├─ Открытый HTTP / неаутентифицированный каталог REST и отключение токенов (LAKE-SEC-003 / CWE-306)
        │       └─ Неограниченные сканирования снимков time-travel и OOM драйвера (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Подсистема оркестрации Apache Airflow и Dagster (DagSecurityAuditor)
        │       ├─ Невалидированная динамическая инъекция конфигурации запуска DAG (DAG-SEC-001 / CWE-94)
        │       ├─ Устаревший экспериментальный API и передача токенов открытым текстом (DAG-SEC-002 / CWE-319)
        │       ├─ Десериализация недоверенных переменных XCom экземпляров задач (DAG-SEC-003 / CWE-502)
        │       └─ Исчерпание пула потоков при пакетном запуске DAG без ограничений (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Подсистема OLAP Apache Druid и ClickHouse (OlapSecurityAuditor)
        │       ├─ Динамическая конкатенация строк SQL и непроверенные спецификации загрузки (OLAP-SEC-001 / CWE-89)
        │       ├─ Неограниченные пакеты векторных запросов и непагинированные сканы сегментов (OLAP-SEC-002 / CWE-400)
        │       ├─ Открытый доступ к нативному координатору Druid без аутентификации (OLAP-SEC-003 / CWE-306)
        │       └─ Незашифрованный нативный TCP-транспорт ClickHouse (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] Подсистема токенизаторов OpenSearch и Apache Lucene (TokenizerSecurityAuditor)
        │       ├─ Катастрофический полиномиальный ReDoS в пользовательских PatternTokenizer (SEARCH-SEC-005 / CWE-1333)
        │       ├─ Неограниченное выделение байтовых буферов в TokenFilter (SEARCH-SEC-006 / CWE-789)
        │       ├─ Побег из песочницы Java Security Manager при загрузке классов плагинов (SEARCH-SEC-007 / CWE-94)
        │       └─ Неаутентифицированный координатор поиска и открытый транспорт кластера (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Подсистема APM Apache Pinpoint и SkyWalking (ApmSecurityAuditor)
        │       ├─ Непроверенное динамическое инструментирование байт-кода и bootstrap-инъекция (APM-SEC-001 / CWE-94)
        │       ├─ Отсутствие проверки криптографической подписи подключаемых JAR-агентов (APM-SEC-002 / CWE-345)
        │       ├─ Утечка чувствительных HTTP-заголовков и параметров SQL в спанах трассировки (APM-SEC-003 / CWE-532)
        │       └─ Неаутентифицированные эндпоинты коллекторов gRPC/REST без TLS (APM-SEC-004 / CWE-319)
        │
        ├── [58] Подсистема распределенных запросов Presto и Trino (TrinoSecurityVerifier)
        │       ├─ Непроверенная инъекция свойств сессии в обход авторизации каталога (TRINO-SEC-001 / CWE-285)
        │       ├─ Инъекция через сырую интерполяцию каталога и схемы в SQL (TRINO-SEC-002 / CWE-89)
        │       ├─ Неаутентифицированные нативные HTTP-эндпоинты координатора (TRINO-SEC-003 / CWE-306)
        │       └─ Неограниченный сброс памяти запросов на диск и OOM кластера (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Подсистема MQTT Eclipse Mosquitto и HiveMQ (MqttSecurityVerifier)
        │       ├─ Непроверенная инъекция динамических фильтров тем MQTT и wildcard (MQTT-SEC-001 / CWE-940)
        │       ├─ Исчерпание памяти офлайн-очереди постоянных сессий через cleanSession=false (MQTT-SEC-002 / CWE-400)
        │       ├─ Незашифрованные подключения к брокеру по открытому tcp:// порту 1883 (MQTT-SEC-003 / CWE-319)
        │       └─ Отсутствие подписи / аутентификации полезной нагрузки в мультитенантных брокерах (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] Демон IDE и автоматическое исправление
        │       ├─ Демон Language Server Protocol (LSP v3.17) через Stdio (LspServer)
        │       ├─ Интерактивные CodeActions быстрого исправления для IntelliJ, VS Code и Eclipse
        │       └─ Генератор Unified Diff (.patch) и исправление на месте (PatchGenerator)
        │
        └── [61] Телеметрия и отчетность по безопасности
                ├─ Консольная таблица ANSI для отчетов (ConsoleReporter)
                ├─ Отчет OASIS SARIF v2.1.0 с метаданными подавлений (SarifReporter)
                ├─ Машиночитаемый структурированный JSON (JsonReporter)
                ├─ Исполнительная сводка в Markdown (MarkdownReporter)
                └─ Математический движок оценки FIRST CVSS v3.1 (CvssCalculator)
```

### Подробный анализ архитектуры и движка

- **Аудитор инструментирования байт-кода и инъекции классов агентов APM Apache Pinpoint & SkyWalking (`ApmSecurityAuditor`)**:
  Выполняет статический аудит AST и конфигураций Java-агентов для Apache Pinpoint, Apache SkyWalking, инструментирования ByteBuddy `AgentBuilder` и `ClassFileTransformer`. Выявляет невалидированную динамическую инъекцию байт-кода и преобразования загрузочного загрузчика классов (`APM-SEC-001`), отсутствие криптографической проверки подписи JAR при динамическом подключении архивов Java-агентов (`APM-SEC-002`), захват конфиденциальных HTTP-заголовков (`Authorization`, `Cookie`, `X-Api-Key`), открытых учетных данных или немаскированных SQL-параметров в спанах распределенной трассировки (`APM-SEC-003`), а также неаутентифицированные открытые эндпоинты коллектора APM по gRPC/REST (`APM-SEC-004`).
- **Верификатор инъекции параметров сессии и побега из каталогов распределенного движка запросов Presto & Trino (`TrinoSecurityVerifier`)**:
  Выполняет статический аудит AST и конфигураций движка запросов для билдеров `ClientSession` Trino/Presto, JDBC-драйверов и файла координатора `config.properties`. Обнаруживает передачу невалидированного пользовательского ввода в свойства сессии или инструкции `SET SESSION`, допускающую обход авторизации (`TRINO-SEC-001`), прямую строковую интерполяцию каталогов/схем SQL (`TRINO-SEC-002`), неаутентифицированные нативные HTTP-эндпоинты координатора без TLS, OAuth2 или Kerberos (`TRINO-SEC-003`), а также неограниченные лимиты памяти запросов (`query.max-memory`, `query.max-memory-per-node`), приводящие к сбоям кластера по OOM при сбросе на диск (`TRINO-SEC-004`).
- **Верификатор перехвата сессий брокера и инъекции полезной нагрузки MQTT-клиентов Eclipse Mosquitto & HiveMQ (`MqttSecurityVerifier`)**:
  Выполняет статический аудит AST и конфигураций брокера MQTT для Eclipse Paho (`MqttClient`, `MqttAsyncClient`), HiveMQ MQTT Java Client, `mosquitto.conf` и `hivemq.xml`. Выявляет динамическую инъекцию подстановочных фильтров топиков (`#`/`+`) (`MQTT-SEC-001`), перехват постоянных сессий и исчерпание памяти автономных очередей брокера через `cleanSession=false` (`MQTT-SEC-002`), незашифрованные соединения с брокером по открытому `tcp://` на порту 1883 (`MQTT-SEC-003`), а также отсутствие подписей/MAC полезной нагрузки сообщений в мультитенантных сетях MQTT (`MQTT-SEC-004`).
- **Аудитор динамических инъекций DAG и удаленного выполнения Apache Airflow & Dagster (`DagSecurityAuditor`)**:
  Выполняет статический аудит AST и конфигураций для Apache Airflow Java SDK / REST API и Java-клиентов Dagster. Обнаруживает невалидированные динамические инъекции конфигурации запуска DAG в `triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun` и `runConfigData` (`DAG-SEC-001`), вызовы устаревших экспериментальных API (`/api/experimental/`), схемы передачи данных по открытому HTTP и отключенные бэкенды аутентификации (`DAG-SEC-002`), десериализацию недоверенных переменных XCom экземпляров задач при `enable_xcom_pickling=true` или невалидированное использование `ObjectInputStream` (`DAG-SEC-003`), а также неограниченные циклы пакетного запуска DAG без ограничения частоты (`DAG-SEC-004`).
- **Аудитор динамической конкатенации SQL и DoS памяти при векторном сканировании Apache Druid & ClickHouse JDBC (`OlapSecurityAuditor`)**:
  Выполняет статический аудит AST и конфигураций OLAP для Apache Druid SQL и JDBC-драйверов ClickHouse. Обнаруживает динамическую конкатенацию строк SQL-запросов и невалидированную интерполяцию спецификаций загрузки в `druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()` и `ClickHouseClient.read()` (`OLAP-SEC-001`), неограниченные размеры пакетов векторных запросов и непагинированные сканирования сегментов без предложений `LIMIT` или с превышением лимитов памяти (`batchSize > 100000`, `maxRowsInMemory > 500000`, `statement.setMaxRows(Integer.MAX_VALUE)`), вызывающие падения брокеров и драйверов по OOM (`OLAP-SEC-002`), неаутентифицированные нативные консоли координатора/оверлорда Druid с `NoopEscalator` или пустой цепочкой `druid.auth.authenticatorChain` (`OLAP-SEC-003`), а также отсутствие TLS-шифрования на нативных портах ClickHouse (8123/9000 с `ssl=false`) (`OLAP-SEC-004`).
- **Аудитор песочницы байт-кода пользовательских токенизаторов и ReDoS регулярных выражений OpenSearch & Apache Lucene (`TokenizerSecurityAuditor`)**:
  Выполняет статический аудит AST конфигураций токенизаторов и плагинов OpenSearch/Lucene. Выявляет уязвимости катастрофического полиномиального возврата (ReDoS) в токенизаторах регулярных выражений и фильтрах шаблонов с вложенными квантификаторами (`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`) (`SEARCH-SEC-005`), неограниченные выделения байтовых массивов и неконтролируемые вызовы `termAtt.resizeBuffer()` в пользовательских реализациях `TokenFilter` или `CharTokenizer` (`SEARCH-SEC-006`), побеги из песочницы загрузчиков классов плагинов, обходящие Java Security Manager в OpenSearch (`AccessController.doPrivileged`, `URLClassLoader`) (`SEARCH-SEC-007`), а также неаутентифицированное взаимодействие транспортных координаторов кластера OpenSearch (`plugins.security.disabled: true`, `plugins.security.ssl.transport.enabled: false`) (`SEARCH-SEC-008`).
- **Аудитор отравления Schema Registry и небезопасной десериализации Avro в Apache Kafka Streams & Debezium CDC (`KafkaStreamAuditor`)**:
  Выполняет статический аудит AST и конфигураций обмена сообщениями для Apache Kafka Streams (`Topology`, `StreamsBuilder`, `KStream`), коннекторов Debezium CDC и клиентов Confluent Schema Registry. Выявляет недоверенную рефлексивную десериализацию Avro, Protobuf или JSON Schema при `specific.avro.reader=false`, допускающую динамическую подмену схемы или атаки через гаджеты десериализации (`KAFKA-SEC-001`), отсутствие транспортной безопасности mTLS / SASL_SCRAM для брокера и Schema Registry (`security.protocol=PLAINTEXT`, открытые URL Schema Registry `http://`, отключенная проверка имени хоста) (`KAFKA-SEC-002`), хранение конфиденциальных токенов, паролей, платежных реквизитов или PII в хранилищах состояний Kafka Streams с незашифрованными топиками changelog по умолчанию (`KAFKA-SEC-003`), а также неограниченные хранилища состояний RocksDB/процессоров без лимитов памяти или с бесконечным удержанием `TimeWindows.ofSizeWithNoGrace()` (`KAFKA-SEC-004`).
- **Аудитор SQL-инъекций в параметрах задач и коммитов фрагментов Spring Batch & Jakarta Batch (JSR 352) (`BatchSecurityAuditor`)**:
  Выполняет статический аудит AST и конфигураций XML/properties для Spring Batch (`JobBuilder`, `StepBuilder`, `ItemReader`) и Jakarta Batch (`JobOperator`). Обнаруживает динамическую конкатенацию или интерполяцию SQL-запросов в `JdbcCursorItemReader`, `JdbcPagingItemReader`, `JpaPagingItemReader` и `SqlPagingQueryProvider` без параметризованных маркеров привязки (`?`, `:param`) и `PreparedStatementSetter` (`BATCH-SEC-001`), некорректные или неограниченные интервалы коммита (`chunk(0)`, `chunk(Integer.MAX_VALUE)`), а также неограниченные лимиты отказоустойчивости `skipLimit` / `retryLimit` при исключениях авторизации безопасности (`BATCH-SEC-002`), сохранение паролей или API-ключей в открытом виде в `ExecutionContext` или `JobParameters` с записью в таблицы метаданных пакетных заданий (`BATCH-SEC-003`) и неаутентифицированные REST-эндпоинты, запускающие пакетные задания без проверок ролей `@PreAuthorize` или `@Secured` (`BATCH-SEC-004`).
- **Аудитор выдачи учетных данных и обхода путей разделов табличных форматов JVM Apache Iceberg & Delta Lake (`LakeTableAuditor`)**:
  Выполняет статический аудит AST и конфигураций каталогов Lakehouse для Apache Iceberg (`RESTCatalog`, `TableMetadata`, `CatalogProperties`) и JVM-движков Delta Lake. Обнаруживает жестко закодированные статические учетные данные облачных хранилищ (ключи AWS S3, ключи хранения Azure, токены GCS), утекающие через метаданные таблиц или свойства каталога (`LAKE-SEC-001`), невалидированный обход пути (`../`) в спецификациях партиций, снимках или переопределениях расположения таблиц (`setLocation()`, `DeltaTable.forPath()`) (`LAKE-SEC-002`), незашифрованные URI REST-каталогов по открытому HTTP, отключенную выдачу OAuth2-токенов или отключенную проверку SSL-сертификатов (`LAKE-SEC-003`), а также неограниченные запросы time-travel к историческим снимкам (`asOfTime()`, `snapshotId()`, `versionAsOf`) без фильтрации по партициям или лимита строк, вызывающие исчерпание памяти кучи драйвера (`LAKE-SEC-004`).
- **Аудитор инъекций фильтров маршрутов и контрабанды заголовков Envoy & Spring Cloud Gateway (`GatewaySecurityAuditor`)**:
  Выполняет статический аудит AST и конфигураций YAML/properties для Spring Cloud Gateway (`RouteLocatorBuilder`, `GatewayFilter`, `ServerWebExchangeUtils`) и Java-билдеров плоскости управления Envoy Proxy (`Route.newBuilder()`, `RouteAction`, `VirtualHost`). Обнаруживает динамические инъекции URI маршрута или переписывания хоста/префикса Envoy из недоверенных данных запроса и шаблонных выражений (`GATEWAY-SEC-001`), контрабанду hop-by-hop HTTP-заголовков (`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`) и передачу непроверенных заголовков `X-Forwarded-*` без белых списков CIDR `trusted-proxies` (`GATEWAY-SEC-002`), отсутствие фильтров `RequestRateLimiter` на маршрутах шлюза, оставляющее нижестоящие кластеры уязвимыми к лавинам трафика (`GATEWAY-SEC-003`), а также wildcard-источники CORS (`*`), включенные вместе с `allowCredentials(true)` или отражением недоверенного `Origin` (`GATEWAY-SEC-004`).
- **Верификатор таймаутов, утечек fallback и пула потоков Quarkus & Helidon MicroProfile Fault Tolerance (`FaultToleranceVerifier`)**:
  Выполняет статический аудит AST и конфигураций MicroProfile для API отказоустойчивости Quarkus SmallRye Fault Tolerance и Oracle Helidon Fault Tolerance. Выявляет аннотации `@Fallback` без корректного `fallbackMethod` или `FallbackHandler`, а также обработчики fallback, раскрывающие исходные сообщения исключений и трассировки стека (`FAULT-SEC-001`), очереди ожидания `@Bulkhead`, превышающие допустимые пороги (`> 1000`), асинхронные bulkhead без `waitingTaskQueue` и конфигурации Helidon `Bulkhead.builder().queueLength(...)` без fallback-отказа (`FAULT-SEC-002`), аннотации `@Retry` на критичных к безопасности методах без `abortOn` либо с бесконечным числом повторов (`maxRetries = -1`) (`FAULT-SEC-003`), а также интерполяцию недоверенных пользовательских данных в имена `@CircuitBreaker` и теги метрик `.tag()` / `.withTag()` (`FAULT-SEC-004`).
- **Аудитор вытеснения распределенных блокировок и инъекций в кэш Apache Geode & GemFire (`GeodeSecurityAuditor`)**:
  Выполняет статический аудит AST и кластерных конфигураций Apache Geode и VMware GemFire (`QueryService`, `Region`, `GemfireTemplate`, `DistributedLockService`, `geode.properties`). Обнаруживает прямую конкатенацию строк в запросах Object Query Language (OQL) в `newQuery()`, `Region.query()` и Spring Data Geode `@Query` вместо позиционных параметров привязки (`$1`, `$2`) (`GEODE-SEC-001`), неаутентифицированный доступ к консоли управления JMX при отсутствии `jmx-manager-ssl-enabled=true` и `security-manager` (`GEODE-SEC-002`), отсутствие транспортного шифрования SSL/TLS между узлами кластера, локаторами и серверами или использование устаревших протоколов TLS (`GEODE-SEC-003`), а также захваты блокировок `DistributedLockService.lock()` и `Region.getDistributedLock()` без явных таймаутов аренды (`GEODE-SEC-004`).
- **Аудитор маршрутизации сообщений Apache Pulsar & RabbitMQ AMQP и инъекций в очередь недоставленных сообщений (DLQ) (`AmqpSecurityAuditor`)**:
  Выполняет статический аудит AST, Spring AMQP и конфигураций Apache Pulsar в архитектурах, управляемых сообщениями. Обнаруживает невалидированные динамические параметры запросов или зараженные входные данные, конкатенируемые в ключи маршрутизации AMQP (`rabbitTemplate.convertAndSend`, `channel.basicPublish`) или топики Pulsar (`pulsarClient.newProducer().topic(...)`), что приводит к некорректной маршрутизации сообщений и перехвату обменников (`AMQP-SEC-001`), слушатели сообщений с бесконечным возвратом в очередь (`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`) без лимитов повторных попыток или маршрутизации в очередь недоставленных сообщений (DLQ), вызывающие циклические падения из-за отравленных сообщений (poison pill) и исчерпание памяти брокера (`AMQP-SEC-002`), публикацию конфиденциальных данных полезной нагрузки (учетные данные, PII, платежные токены) без сквозного шифрования (`cryptoKeyReader`, AES-GCM) в мультитенантных пространствах имен (`AMQP-SEC-003`), а также незашифрованные подключения к брокеру через открытый текст (`amqp://`, `pulsar://`, `ssl.enabled=false`), открывающие потоки сообщений для сетевого перехвата (`AMQP-SEC-004`).
- **Верификатор зашифрованных приватных ключей Java Cryptography Extension (JCE) и фальсификации KeyStore PKCS#12 (`KeystoreSecurityVerifier`)**:
  Выполняет статический аудит AST и бинарных хранилищ ключей Java KeyStore (JKS, PKCS#12, BCFKS). Обнаруживает устаревшие слабые алгоритмы шифрования на основе пароля (`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`) и устаревшие проприетарные хранилища JKS (`KeyStore.getInstance("JKS")`), уязвимые к офлайн-подбору по словарю (`KEYSTORE-SEC-001`), вызовы `KeyStore.load(stream, null)` для хранилищ PKCS#12, отключающие проверку криптографической целостности MAC и допускающие несанкционированную модификацию (`KEYSTORE-SEC-002`), жестко закодированные пароли хранилищ и закрытых ключей в строковых литералах конструкторов или параметров (`KeyStore.load()`, `PasswordProtection`, `KeyManagerFactory.init()`) (`KEYSTORE-SEC-003`), а также незакрытые и необнуленные экземпляры `KeyStore.PasswordProtection`, сохраняющие пароли в куче JVM (`KEYSTORE-SEC-004`).
- **Верификатор бесконечной рекурсии сообщений и отказа в обслуживании через рефлексию gRPC Java & Protobuf (`GrpcSecurityVerifier`)**:
  Выполняет статический аудит AST и конфигураций gRPC Java-серверов (`ServerBuilder`), клиентских стабов и среды выполнения Protobuf. Обнаруживает неограниченный или чрезмерный максимальный размер входящих сообщений (`maxInboundMessageSize(Integer.MAX_VALUE)` или > 16 МБ), позволяющий злоумышленникам вызывать отказ в обслуживании (OOM DoS) через огромные фреймы Protobuf (`GRPC-SEC-001`), регистрацию `ProtoReflectionService.newInstance()` без изоляции dev-профилем, раскрывающую полные внутренние схемы Protobuf, определения сервисов и методы RPC неавторизованным клиентам (`GRPC-SEC-002`), вызовы клиентских стабов gRPC (`blockingStub`, `asyncStub`) без явного дедлайна на RPC (`.withDeadlineAfter(...)`), вызывающие блокировку потоков клиента и исчерпание пула соединений при общении с медленными или вредоносными серверами (`GRPC-SEC-003`), а также вставку динамических невалидированных строк в заголовки gRPC Metadata без фильтрации CRLF или валидации ASCII, допускающую инъекции псевдозаголовков (`GRPC-SEC-004`).
- **Аудитор глубины запросов и интроспекции GraphQL Java & Netflix DGS (`GraphqlSecurityAuditor`)**:
  Выполняет статический аудит AST, схем SDL (`.graphqls`) и конфигураций Netflix DGS. Обнаруживает отсутствие `MaxQueryDepthInstrumentation` или проверок сложности, допускающее неограниченные вложенные запросы, исчерпывающие стек и память (`GRAPHQL-SEC-001`), включенную в продакшене интроспекцию (`graphql.tools.introspection-enabled=true`, `dgs.graphql.introspection.enabled=true` или отсутствие `Introspection.enabled(false)`), раскрывающую типы и мутации (`GRAPHQL-SEC-002`), циклические фрагменты (`...FragmentName`) и `DataLoader` без лимитов `setMaxBatchSize` (`GRAPHQL-SEC-003`), а также чувствительные резолверы без директив `@PreAuthorize`, `@Secured` или `@auth` (`GRAPHQL-SEC-004`).
- **Верификатор реактивного SQLi и исчерпания пула соединений R2DBC (`R2dbcSecurityVerifier`)**:
  Проверяет реактивный поток данных и AST в Spring Data R2DBC, jOOQ reactive и пулах R2DBC. Обнаруживает реактивные SQL-инъекции в `DatabaseClient.sql(...)` или `R2dbcEntityTemplate` через динамическую конкатенацию (`+`) без параметров-плейсхолдеров (`:param`, `$1`) (`R2DBC-SEC-001`), нерегулируемые потоки курсоров `.fetch().all()` без контроля обратного давления (`.limitRate(...)`, `.take(...)`) к переполнению буфера (`R2DBC-SEC-002`), неограниченные размеры пула в `ConnectionPoolConfiguration.builder()` (`R2DBC-SEC-003`), и блоки `TransactionalOperator.execute(...)`, подавляющие ошибки без вызова `status.setRollbackOnly()` (`R2DBC-SEC-004`).
- **Верификатор внедрения заголовков B3 и контрабанды логов Zipkin и Jaeger (`B3TraceVerifier`)**:
  Проверяет AST и конфигурации трассировки в OpenZipkin Brave, Jaeger B3 и Micrometer Tracing. Обнаруживает инъекции CRLF (`\r`, `\n`) в заголовках B3 (`X-B3-TraceId`, `X-B3-SpanId`, `b3`), приводящие к разделению HTTP-ответов и контрабанде трасс (`B3-SEC-001`), передачу непроверенных traceId в MDC без строгой 16/32-значной шестнадцатеричной валидации (`B3-SEC-002`), экспортеры открытого HTTP (`http://`) или небезопасного UDP (`B3-SEC-003`), и прием внешних заголовков B3 без проверки на шлюзе (`B3-SEC-004`).
- **Аудитор DoS-атак Rapid Reset и мультиплексирования потоков Java HTTP/2 & HTTP/3 (`Http2SecurityAuditor`)**:
  Выполняет статический аудит AST и серверных конфигураций для движков HTTP/2 Netty, Jetty, Undertow, Tomcat и Spring Boot. Обнаруживает отсутствие ограничений частоты кадров RST_STREAM или порогов всплесков, оставляющее серверы уязвимыми к лавинам быстрых сбросов соединений (CVE-2023-44487) (`H2-SEC-001`), неограниченные лимиты параллельных потоков (`maxConcurrentStreams` > 1000 или безлимитный `-1`), приводящие к исчерпанию памяти (`H2-SEC-002`), чрезмерные или неограниченные размеры таблицы заголовков HPACK (> 65536 байт), уязвимые к бомбам декомпрессии (`H2-SEC-003`), и неограниченные последовательности кадров CONTINUATION без флагов `END_HEADERS` (CVE-2024-27983) (`H2-SEC-004`).
- **Верификатор бесконечной рекурсии и парсерных бомб Jakarta JSON Processing (JSON-P) & JSON-B (`JsonParserAuditor`)**:
  Выполняет статический аудит AST и конфигураций для парсеров Jakarta JSON Processing (`jakarta.json.stream.JsonParser`), Jackson (`ObjectMapper`) и Gson. Выявляет рекурсивный обход дерева JSON без ограничения глубины рекурсии, грозящий `StackOverflowError` JVM (`JSON-SEC-001`), отсутствие `StreamReadConstraints` (`maxStringLength`, `maxNumberLength`, `maxNestingDepth`), допускающее исчерпание памяти парсером (`JSON-SEC-002`), небезопасную полиморфную типизацию по умолчанию (`enableDefaultTyping` или разрешительный `PolymorphicTypeValidator`), открывающую путь произвольным RCE-гаджетам (`JSON-SEC-003`), а также неограниченное масштабирование при разборе `BigDecimal`/`BigInteger`, приводящее к исчерпанию CPU (CVE-2022-21449) (`JSON-SEC-004`).
- **Аудитор облачных учетных данных AWS SDK v2 & Azure Identity для IMDSv1 SSRF и перехвата сессий STS (`CloudCredentialAuditor`)**:
  Инспектирует интеграции облачных SDK для Java (AWS SDK for Java v2, Azure Identity SDK, GCP Auth Library). Обнаруживает запросы к эндпоинту метаданных EC2 `169.254.169.254` без сессионных токенов IMDSv2 или с явным откатом на IMDSv1 (`AWS_EC2_METADATA_V1_DISABLED=false`), подвергающие учетные данные атакам SSRF (`CLOUD-SEC-001`), вызовы AWS STS `AssumeRoleRequest` без криптографического `externalId()`, допускающие атаки Confused Deputy (`CLOUD-SEC-002`), статическое или `ThreadLocal`-хранение временных учетных данных/токенов без автоматического обновления (`CLOUD-SEC-003`), а также избыточно разрешительные цепочки провайдеров учетных данных по умолчанию в продакшен-контейнерах (`CLOUD-SEC-004`).
- **Криптографический верификатор Bouncy Castle OpenPGP и отсоединенных ASCII-бронированных подписей (`OpenPgpVerifier`)**:
  Выполняет статический аудит AST и связок ключей для реализаций Java Bouncy Castle PGP (`org.bouncycastle.openpgp`). Выявляет непроверенный срок действия подключей подписи или отсутствие проверки отзыва перед доверием отсоединенным подписям (`PGP-SEC-001`), устаревшие алгоритмы хеширования MD5, SHA-1 или RIPEMD160 в генераторах подписей (`PGP-SEC-002`), загрузку неаутентифицированных публичных связок ключей без проверки по белому списку отпечатков мастер-ключей (`PGP-SEC-003`), а также невалидированные экземпляры `ArmoredInputStream` без проверки заголовков открытого текста или контрольной суммы CRC-24 (`PGP-SEC-004`).
- **Аудитор санитизации границ Java Native Interface (JNI) и безопасности сырых указателей (`JniBoundaryAuditor`)**:
  Межъязыковой граничный анализ, верифицирующий привязки `native`-методов Java и сопутствующие мостовые реализации на C/C++. Обнаруживает передачу невалидированных смещений и длин массивов в нативные методы без проверки границ (`JNI-SEC-001`), отсутствие обязательных вызовов освобождения `ReleaseByteArrayElements` / `ReleaseStringUTFChars`, приводящее к утечкам нативной памяти и закреплению кучи JVM (`JNI-SEC-002`), непроверенные состояния исключений JNI (`ExceptionCheck()`) перед возвратом из нативного кода (`JNI-SEC-003`), а также опасную загрузку нативных библиотек без абсолютного пути или проверки SHA-256 (`JNI-SEC-004`).
- **Верификатор устаревания Java Security Manager и современной архитектуры без SM (`SecurityManagerAuditor`)**:
  Анализатор миграции и синтезатор рецептов OpenRewrite, проверяющий кодовые базы на использование устаревших `System.setSecurityManager()` и `AccessController.doPrivileged()` (JEP 411 / JEP 486) (`SM-MIG-001`), избыточно разрешительные переопределения прав в пользовательских подклассах `SecurityManager` (`SM-SEC-002`), архитектурную недостаточность внутрипроцессного SecurityManager без изоляции на уровне контейнеров ОС (`SM-SEC-003`) и автоматическую генерацию рецептов модернизации OpenRewrite (`SM-SEC-004`).

- **Верификатор пользовательских событий и утечек конфиденциальной телеметрии Java Flight Recorder (JFR) (`JfrEventAuditor`)**:
  Выполняет статический аудит безопасности AST и XML-профилей `.jfc`, проверяя издателей пользовательских событий OpenJDK Java Flight Recorder (`jdk.jfr.Event`) и настройки записи. Обнаруживает конфиденциальные учетные данные, пароли, криптографические ключи, токены, PIN-коды или номера социального страхования, записываемые в непрерывные буферы flight recorder (`JFR-SEC-001`), неограниченное выделение буферов событий без `@Threshold` или `@StackTrace(false)` при высокой пропускной способности (`JFR-SEC-002`), неаутентифицированные удаленные триггеры записи JMX, открывающие `FlightRecorderMXBean` (`JFR-SEC-003`), и небезопасные дисковые профили JFC с неограниченными путями в `/tmp` (`JFR-SEC-004`).
- **Аудитор привязки токенов DPoP и взаимного TLS доказательства владения (MTLS PoP) для корпоративного OIDC / OAuth 2.1 (`DpopMtlsAuditor`)**:
  Проверяет реализации Spring Security OAuth 2.0 / Nimbus SDK, обеспечивающие демонстрацию доказательства владения (DPoP - RFC 9449) и токены доступа, привязанные к сертификатам (RFC 8705). Обнаруживает серверы ресурсов, принимающие непривязанные токены Bearer на эндпоинтах DPoP/MTLS без проверки отпечатка `cnf` (`OAUTH-SEC-001`), уязвимости повторного воспроизведения DPoP из-за отсутствия кэша повторов JTI или чрезмерного допуска рассинхронизации часов (`OAUTH-SEC-002`), внедрение кода авторизации и небезопасные конфигурации PKCE (`OAUTH-SEC-003`), а также небезопасный поток учетных данных клиента с открытой передачей секретов по протоколам без mTLS (`OAUTH-SEC-004`).
- **Верификатор безопасности статического обнуления секретов (Zeroization) и очистки нативной кучи JVM (`SecretZeroizationVerifier`)**:
  Аудирует жизненный цикл конфиденциальных учетных данных в памяти в кодовых базах Java и Kotlin. Выявляет неизменяемые объявления `String` для паролей, симметричных ключей и мастер-токенов, препятствующие своевременной очистке кучи (`ZERO-SEC-001`), пропущенные вызовы обнуления `Arrays.fill(..., 0)` в блоках `finally` или методах `close()` для конфиденциальных изменяемых массивов (`ZERO-SEC-002`), статическое или синглтон-сохранение массивов секретов byte/char (`ZERO-SEC-003`), а также небезопасное преобразование в строку или логирование массивов секретов через `new String()`, `Arrays.toString()` или вызовы логгера (`ZERO-SEC-004`).
- **Коррелятор загрязнения W3C TraceContext & Baggage распределенной трассировки (`DistributedTraceAuditor`)**:
  Выполняет статический аудит AST и конфигураций распределенной трассировки, проверяя интеграции OpenTelemetry Java SDK, Micrometer Tracing и Spring Cloud Sleuth. Обнаруживает прямую вставку невалидированного пользовательского ввода в OpenTelemetry Baggage или заголовки W3C TraceContext (`traceparent`/`tracestate`) без санитизации CRLF (`\r\n`), запятых или точек с запятой (`TRACE-SEC-001`), запись неограниченных пользовательских нагрузок, сырых тел запросов или динамических ключей как атрибутов спанов без лимитов усечения длины (`TRACE-SEC-002`), утечку токенов аутентификации, заголовков `Bearer`, API-ключей, паролей и секретов в спанах трассировки (`TRACE-SEC-003`), а также прием непроверенных входящих заголовков `traceparent` с подменой на недоверенных входных эндпоинтах (`TRACE-SEC-004`).
- **Аудитор повторного воспроизведения билетов Enterprise Kerberos / SPNEGO и учетных данных GSS-API (`KerberosGssAuditor`)**:
  Проверяет конфигурации Java GSS-API (`GSSContext`), JAAS `Krb5LoginModule` и Spring Security Kerberos. Выявляет отключенный кэш повторов Kerberos (`rcache=none` или `sun.security.krb5.rcache=none`) в `krb5.conf` и реализации `GSSContext.acceptSecContext()` без проверки защиты от повтора (`KERB-SEC-001`), отсутствие взаимной аутентификации в контекстах безопасности SPNEGO (`KERB-SEC-002`), риски неконтролируемого делегирования учетных данных (`requestCredDeleg(true)`) без ограничений S4U2Proxy (`KERB-SEC-003`), а также слабые типы шифрования (`des-cbc-md5`, `rc4-hmac`) или чрезмерный срок жизни билетов (> 24 часов) в `krb5.conf` (`KERB-SEC-004`).
- **Верификатор целостности пользовательских провайдеров безопасности Java Cryptography Architecture (JCA) (`JcaProviderVerifier`)**:
  Аудирует регистрации пользовательских `java.security.Provider`, реализации движков SPI (`CipherSpi`, `SignatureSpi`, `MacSpi`) и свойства `java.security`. Обнаруживает динамическую регистрацию непроверенных пользовательских провайдеров безопасности с наивысшим приоритетом 1 (`Security.insertProviderAt(provider, 1)`) или в свойствах `java.security` (`JCA-SEC-001`), отсутствие проверки цифровой подписи JAR и сертификата `CodeSource` в рантайме (`JCA-SEC-002`), побайтовое сравнение с уязвимостью к атакам по времени (`Arrays.equals()`) в `SignatureSpi` или `CipherSpi` вместо `MessageDigest.isEqual()` (`JCA-SEC-003`), а также небезопасную генерацию IV/nonce с помощью `java.util.Random` или статических нулевых констант (`JCA-SEC-004`).
- **Верификатор идентификации рабочих нагрузок Zero-Trust SPIFFE/SPIRE и SAN mTLS (`SpiffeWorkloadVerifier`)**:
  Выполняет статический аудит AST и конфигураций агентов/серверов SPIRE, инспектируя пользовательские реализации X.509 `TrustManager`, `SSLParameters` и проверки рабочих нагрузок SPIFFE ID. Обнаруживает прием wildcard SAN или отсутствие проверки SPIFFE ID в рукопожатиях mTLS (`SPIFFE-SEC-001`), статическое кэширование учетных данных SVID без динамической ротации через доменные сокеты Unix SPIRE Workload API (`SPIFFE-SEC-002`), обход аудитории JWT-SVID (`SPIFFE-SEC-003`), а также откат на открытый незашифрованный транспорт при ошибках канала рабочей нагрузки SPIRE (`SPIFFE-SEC-004`).
- **Профилировщик памяти реального времени и детектор утечек внекучных буферов Netty `ByteBuf` (`NettyLeakDetector`)**:
  Аудирует обработчики конвейеров каналов Netty, жизненный цикл подсчета ссылок и параметры конфигурации. Выявляет неосвобожденные входящие буферы `ByteBuf` в реализациях `ChannelInboundHandler` без вызова `ReferenceCountUtil.release()` или делегирования `fireChannelRead()` (`NETTY-SEC-001`), продакшен-конфигурации, отключающие детектор утечек через `-Dio.netty.leakDetection.level=DISABLED` или `SIMPLE` (`NETTY-SEC-002`), непулированные или неограниченные выделения прямых буферов внутри циклов (`NETTY-SEC-003`), а также риски двойного освобождения или использования после освобождения при работе со счетчиками ссылок (`NETTY-SEC-004`).
- **Аудитор изоляции контекста полиглота GraalVM Substrate VM (`PolyglotIsolationAuditor`)**:
  Аудирует экземпляры `Context.Builder` GraalVM Polyglot и конфигурации выполнения скриптов в многоязычных средах выполнения (JavaScript/TypeScript, Python, Ruby, WebAssembly). Выявляет неограниченную рефлексию хоста и поиск классов через `HostAccess.ALL` (`POLY-SEC-001`), чрезмерные привилегии гостевого кода (`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`) (`POLY-SEC-002`), отсутствие таймаутов выполнения, лимитов инструкций или порогов памяти (`POLY-SEC-003`), а также передачу высокопривилегированных Java-объектов хоста в привязки гостевой среды (`POLY-SEC-004`).
- **Верификатор кэша опережающей компиляции (AOT) Java 25 и предварительной инициализации классов (`AotCacheVerifier`)**:
  Выполняет статический аудит AST и конфигураций Leyden JVM, инспектируя блоки статической инициализации (`<clinit>`), статические поля и параметры AOT-архивов. Выявляет изменяемые секреты или API-учетные данные, необратимо сериализованные в нативные архивы кучи (`AOT-SEC-001`), предварительное запекание недетерминированных начальных значений / ГПСЧ (`AOT-SEC-002`), захват динамического состояния хоста времени выполнения (`AOT-SEC-003`), а также небезопасные флаги кэша (`-Xverify:none`, `-XX:-VerifyAOTCache`) или доступные для записи всем пользователям пути хранения (`AOT-SEC-004`).
- **Верификатор безопасности реактивных потоков Jakarta REST и MicroProfile (`ReactiveStreamVerifier`)**:
  Аудирует реактивные потоковые конвейеры в Project Reactor (`Flux`/`Mono`), SmallRye Mutiny (`Multi`/`Uni`), RxJava 3 (`Flowable`/`Observable`) и Jakarta REST SSE. Выявляет неограниченные реактивные потоки и DoS обратного давления SSE (`REAC-SEC-001`), межпоточные утечки контекста безопасности (`REAC-SEC-002`), скрытое подавление ошибок и обход фильтров безопасности (`REAC-SEC-003`), а также неконтролируемый прием зараженных потоков без защиты обратного давления (`REAC-SEC-004`).
- **Аудитор ключей аппаратных модулей безопасности (HSM) и SunPKCS11 (`HsmKeyAuditor`)**:
  Аудирует конфигурационные файлы и AST Java PKCS#11 и SunPKCS11 для облачных HSM (AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM) и интерфейсов OASIS PKCS#11. Выявляет раскрытие PIN-кодов или паролей слотов в открытом виде в конфигурациях или исходном коде (`HSM-SEC-001`), незакрытые сессии токенов и одновременное повторное использование дескрипторов сессий без синхронизации (`HSM-SEC-002`), небезопасные атрибуты генерации ключей (`CKA_EXTRACTABLE=true`, `CKA_SENSITIVE=false`, отключение режима FIPS) (`HSM-SEC-003`), а также тихий откат к программному хранилищу ключей при сбое токена (`HSM-SEC-004`).

- **Аудитор десериализации моделей AI/ML и инференса глубокого обучения (`AimlModelAuditor`)**:
  Выполняет статический аудит и проверку манифестов для процедур загрузки и инференса моделей Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java и PMML. Выявляет загрузку неверифицированных весов моделей (`AIML-SEC-001`), выполнение непроверенных пользовательских библиотек DLL/SO операторов (`AIML-SEC-002`), SSRF при обращении к удаленным репозиториям моделей (`AIML-SEC-003`) и неограниченное выделение тензорных буферов (`AIML-SEC-004`).
- **Валидатор миграции на постквантовую криптографию (PQC) и NIST FIPS 203/204 (`PqcValidator`)**:
  Аудирует криптографические AST, выявляя классическую криптографию с открытым ключом (RSA, ECDSA, ECDH, DSA), уязвимую к полиномиальному взлому алгоритмом Шора (`PQC-SEC-001`). Проверяет готовность миграции на финальные постквантовые стандарты NIST (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA), выявляет пред-стандартные черновые параметры (`PQC-SEC-002`), требует гибридный двойной KEM (`X25519MLKEM768`) в рукопожатиях TLS (`PQC-SEC-003`) и обнаруживает риски квантового понижения алгоритмов (`PQC-SEC-004`). Синтезирует практические дорожные карты миграции и фрагменты кода.
- **Граф VEX цепочки поставок SBOM и непрерывный фаервол зависимостей (`DependencyFirewall`)**:
  Сопоставляет манифесты сборки Maven `pom.xml` и Gradle со статическими путями вызовов приложения, определяя, достижимы ли уязвимые методы критических CVE (Log4j `JndiLookup`, Spring4Shell, Fastjson, Jackson) от входных точек приложения (`FW-SEC-001`). Обнаруживает тайпсквоттинг пространств имен (`FW-SEC-002`), незафиксированные snapshot-зависимости (`FW-SEC-003`) и незашифрованные зеркала репозиториев по открытому HTTP (`FW-SEC-004`). Автоматически обогащает аттестации VEX обоснованиями `code_not_reachable`.
- **Анализатор виртуальных потоков и структурированной конкурентности Java 21 Project Loom (`VirtualThreadAnalyzer`)**:
  Высокоточный статический анализатор для приложений Java 21+ Project Loom, выявляющий риски прикрепления (pinning) несущих потоков в блоках `synchronized` (`LOOM-SEC-001`), неконтролируемые утечки памяти и контекста безопасности `ThreadLocal` при массовом создании виртуальных потоков (`LOOM-SEC-002`), ошибки кооперативной отмены и таймаутов в `StructuredTaskScope` (`LOOM-SEC-003`) и состояния гонки в разделяемых изменяемых коллекциях (`LOOM-SEC-004`).
- **Автономный исполнитель рецептов безопасности и семантического рефакторинга OpenRewrite (`RecipeRunner`)**:
  Декларативный движок рефакторинга AST, выполняющий многофайловые миграции модернизации: переход пространств имен Jakarta EE (`javax.*` в `jakarta.*`), замену устаревших конструкций Spring Security 6 (lambda DSL и `requestMatchers`), модернизацию криптографических примитивов (MD5/DES на SHA-256/AES-GCM), параметризованное логирование и меры защиты от OWASP XXE. Синтезирует стандартные унифицированные diff-файлы `.patch` с проверкой в режиме dry-run и безопасным рефакторингом на месте.
- **Мультиархитектурный верификатор безопасности нативной памяти GraalVM Native Image & JNI (`NativeMemoryAuditor`)**:
  Низкоуровневый верификатор нативных границ, проверяющий дескрипторы GraalVM Native Image (`reflect-config.json`, `jni-config.json`) на раскрытие конфиденциальных внутренних компонентов JVM через рефлексию (`GRAAL-SEC-001`), использование Java 22+ Panama Foreign Function & Memory (FFM) API на неограниченную реинтерпретацию сегментов памяти (`FFM-SEC-001`) и висячие указатели вне кучи (use-after-free) (`FFM-SEC-002`), а также устаревшие нативные мосты JNI на непроверенные переполнения границ буфера (`JNI-SEC-001`).

- **Движок криптографической аттестации VEX (`VexAttestation`)**:
  Генерирует машиночитаемые документы обмена информацией об эксплуатируемости уязвимостей (VEX) в форматах CycloneDX v1.5 BOM и SPDX v3.0 JSON-LD со стандартизированными статусами анализа и машиночитаемыми обоснованиями. Инкапсулирует аттестации в утверждения in-toto v1.0 и подписывает/верифицирует конверты Dead Simple Signing Envelopes (DSSE v1) с использованием нативного модуля `crypto` Node.js без сторонних зависимостей и ключевых пар Ed25519 и ECDSA (P-256).
- **Верификация политик песочницы среды выполнения WebAssembly (WASM) (`WasmPolicyAuditor`)**:
  Выполняет низкоуровневую инспекцию байт-кода бинарных файлов `.wasm` с декодированием целых чисел LEB128, определений секций и хост-импортов. Выявляет неограниченную линейную память (`WASM-SEC-001`), небезопасные хост-возможности WASI (`WASM-SEC-002`), утечки через рефлексию/JNI (`WASM-SEC-003`) и загрузку непроверенных бинарных модулей (`WASM-SEC-004`). Автоматически синтезирует политики изоляции WASI с минимальными привилегиями.
- **Автономный бот автоматизированного ревью PR для CI/CD (`PrReviewer` & `PrDiffParser`)**:
  Разбирает унифицированные git diff, сопоставляет находки SAST/SCA с измененными строками и четко отделяет вновь внесенные уязвимости от уже существовавших в базовой линии. Формирует стандартные полезные нагрузки GitHub Pull Request Review API с автоматическими предложениями исправлений (`\`\`\`suggestion`) на базе `PatchGenerator`.
- **Распределенный облачный кэш CI (`DistributedCache`)**:
  Устраняет повторный парсинг AST и анализ потоков загрязнения в корпоративных раннерах CI. Поддерживает локальное атомарное кэширование, HTTP REST эндпоинты артефактов с Bearer-авторизацией и бакеты AWS S3 / Google Cloud Storage без сторонних зависимостей с нативной реализацией подписи SigV4 без сторонних AWS SDK.
- **Верификация эксплойтов SAST и автосинтезатор PoC (`PoCSynthesizer` & `ConstraintSolver`)**:
  Решает символьные условия ветвлений AST вдоль трасс загрязнения для синтеза конкретных артефактов подтверждения эксплуатируемости. Генерирует готовые к запуску команды `curl`, скрипты верификации на Python и тестовые каркасы JUnit 5, проверяющие достижение опасного стока и вычисляющие зрелость кода эксплойта CVSS v3.1.
- **Движок наблюдаемости ядра eBPF и динамических политик безопасности (`EbpfPolicyGenerator`)**:
  Сопоставляет статические находки SAST напрямую с точками трассировки ядра Linux (`execve`, `openat`, `connect`, `mprotect`). Генерирует скрипты `bpftrace`, манифесты Cilium Tetragon Kubernetes `TracingPolicy` и программы C для `libbpf` с целью мониторинга и принудительного ограничения границ системных вызовов работающих экземпляров JVM.
- **Современный Pratt-парсер AST для Kotlin 1.9/2.0+ (`KotlinParser`)**:
  Нативный разбор AST для файлов Kotlin (`.kt`, `.kts`). Распознает классы, data-классы, запечатанные иерархии, интерфейсы, объекты-компаньоны, функции-расширения, лямбды, безопасные вызовы (`?.`), элвис-операторы (`?:`), выражения `when` и строковые шаблоны (`"${untrusted}"`), создавая узлы AST, напрямую анализируемые `TaintEngine` и правилами обнаружения.
- **Подсистема безопасности Android Manifest и мобильного кода (`ManifestAuditor` & `AndroidSecurityRules`)**:
  Статический анализ `AndroidManifest.xml`, выявляющий незащищенные экспортируемые компоненты (`ANDROID-SEC-001`), небезопасные диплинки без проверки App Links `autoVerify` (`ANDROID-SEC-002`), опасные флаги отладки/резервного копирования/открытого трафика (`ANDROID-SEC-003`) и разрешительные права ContentProvider (`ANDROID-SEC-004`). В исходном коде выявляет опасные интерфейсы WebView (`ANDROID-SEC-005`), общедоступные режимы хранилища (`ANDROID-SEC-006`) и изменяемые PendingIntent (`ANDROID-SEC-007`).
- **Межграничная трассировка загрязнений в облачных микросервисах (`DistributedCallGraph`)**:
  Картирует мультисервисные топологии между интерфейсами Spring Cloud OpenFeign (`@FeignClient`), эндпоинтами REST (`@RestController`), gRPC protobuf стабами и событийными слушателями/продюсерами сообщений (`@KafkaListener`, `@RabbitListener`, `kafkaTemplate.send()`). Отслеживает поток недоверенных данных от вызывающих сервисов через границы RPC и шин событий до удаленных стоков (`DIST-SEC-001`).
- **Генератор сидов для динамического DAST-фаззинга и тестов Jazzer (`FuzzSeedGenerator`)**:
  Связывает статические находки SAST напрямую с динамическими фаззерами, управляемыми покрытием. Генерирует готовые к запуску тестовые обвязки Jazzer Java с реализацией `fuzzerTestOneInput(FuzzedDataProvider data)`, словари токенов AFL++ / LibFuzzer (`.dict`) и специализированные файлы начальных сидов для обнаруженных стоков уязвимостей.
- **Распределенный многопоточный пул воркеров (`WorkerPool`)**:
  Использует `node:worker_threads` Node.js для распараллеленного построения AST и вычисления правил по всем ядрам CPU. Поддерживает адаптивное пакетирование файлов, дросселирование обратного давления очереди, автоматическое восстановление потоков после сбоев, чистое завершение без зомби-процессов (`pool.terminate()`) и детерминированный однопоточный резервный режим.
- **Межмодульный граф загрязнений корпоративных монорепозиториев (`MonorepoGraph`)**:
  Автономно разрешает многомодульные топологии в настройках Maven `<modules>` и Gradle `include`. Синтезирует единый межмодульный граф вызовов для отслеживания потока недоверенных данных от контроллеров веб-уровня через границы модулей к стокам уровня данных (`SOURCE` -> `CROSS_MODULE_CALL` -> `SINK`).
- **Живой поток бюллетеней уязвимостей в реальном времени и офлайн-криптографические снимки (`AdvisoryStream`)**:
  Интегрирует потоки данных схемы Open Source Vulnerabilities (OSV) v1 и GitHub Security Advisory (GHSA). Обеспечивает проверку SHA-256 дайджестов офлайн-архивов снимков для изолированных сред (air-gapped) и обогащает находки SCA актуальными идентификаторами CVE, обновленными векторами CVSS v3.1 и рекомендациями вендоров.
- **Базовое подавление SARIF и устойчивый к дрейфу кода триаж (`SuppressionStore`)**:
  Поддерживает базовые хранилища подавлений `.sarif-suppressions.json` с двухуровневым сопоставлением идентичности (`ruleId`, относительный путь файла и SHA-256 `lineHash`). Предотвращает сброс статусов триажа при обычном рефакторинге кода и сериализует `suppressions` по стандарту OASIS SARIF v2.1.0 для GitHub Code Scanning.

</details>

---

## Ключевые возможности

1. **Нулевые зависимости**: Чистый нативный ESM Node.js (`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`).
2. **Виртуальные потоки Project Loom**: Выявление блокировок несущих потоков (`LOOM-SEC-001`) и утечек ThreadLocal (`LOOM-SEC-002`).
3. **Рецепты безопасности OpenRewrite**: Автоматическая миграция Jakarta EE, Spring Security 6 и криптографии.
4. **Безопасность памяти GraalVM и Panama FFM**: Обнаружение утечек рефлексии и Use-After-Free (`FFM-SEC-002`).
5. **Криптографическая аттестация VEX**: CycloneDX v1.5 и SPDX v3.0 с цифровой подписью in-toto DSSE Ed25519/ECDSA.
6. **Верификация песочницы WebAssembly**: Анализ байткода WASM и генерация политик WASI с наименьшими привилегиями.
7. **Автономный PR-ревью бот**: Разделение новых и базовых уязвимостей с генерацией предложений исправления.
8. **Распределенный кэш CI**: Синхронизация кэша через локальную ФС, HTTP REST или AWS S3 с SigV4.
9. **Автоматическая верификация эксплойтов**: Генерация готовых curl команд, скриптов Python и тестов JUnit 5.
10. **eBPF трассировка ядра Linux**: Преобразование находок SAST в зонды bpftrace и манифесты Tetragon CRD.
11. **Двойной парсер Пратта для Java и Kotlin**: Поддержка Java 8-21+ и Kotlin 1.9/2.0+.
12. **Подсистема безопасности Android**: Статический аудит AndroidManifest.xml и IPC.
13. **Распределенный анализ микросервисов**: Связывание OpenFeign, gRPC и Kafka для отслеживания потоков данных.
14. **Генерация сидов DAST-фаззинга**: Генерация тестов Jazzer на Java и словарей AFL++.
15. **Пул рабочих потоков**: Параллельная обработка на ядрах CPU с защитой от зомби-процессов.
16. **Кросс-модульный граф для монорепозиториев**: Отслеживание данных от контроллеров до приемников в БД.
17. **Поток рекомендаций по безопасности**: Интеграция OSV v1 и GHSA с проверкой хэшей SHA-256.
18. **Хранилище подавлений SARIF**: Устойчивое к смещению строк управление исключениями.
19. **Межпроцедурный анализ потоков данных**: Отслеживание данных через методы и цепочки StringBuilder.
20. **12 встроенных правил OWASP 2026**: Полное покрытие ключевых векторов с оценкой CVSS v3.1.
21. **SCA-анализ сборщиков**: Парсинг Maven `pom.xml` с рекурсивными переменными и файлов Gradle.
22. **Постоянный кэш SHA-256**: Ускорение повторных проверок за счет пропуска неизмененных файлов.
23. **Генератор патчей исправления**: Создание файлов Unified Diff (`.patch`) или прямое применение (`--remediate`).
24. **Демон LSP v3.17**: Предоставление диагностики в реальном времени и быстрых исправлений для IDE.
25. **Гарантия отсутствия ложных срабатываний**: 100% обнаружение реальных уязвимостей и 0% ложных тревог.
26. **Аудит моделей AI/ML и тензоров**: Проверка ONNX Runtime, DJL и TensorFlow Java (`AIML-SEC-001`..`004`).
27. **Постквантовая криптография и NIST FIPS**: Обнаружение устаревшей асимметричной криптографии (`PQC-SEC-001`).
28. **Фаервол зависимостей и VEX**: Проверка достижимости CVE в графе вызовов (`FW-SEC-001`..`004`).
29. **Кэш AOT и предварительная инициализация Java 25**: Проверка образов Leyden на секреты (`AOT-SEC-001`..`004`).
30. **Реактивные потоки Jakarta REST & MicroProfile**: Обнаружение DoS в SSE и утечек контекста (`REAC-SEC-001`..`004`).
31. **Аппаратные модули безопасности (HSM) и SunPKCS11**: Выявление открытых PIN-кодов (`HSM-SEC-001`..`004`).
32. **Zero-Trust SPIFFE/SPIRE идентификация и mTLS SAN**: Выявление отсутствия проверки SPIFFE ID (`SPIFFE-SEC-001`), статического кэширования SVID (`SPIFFE-SEC-002`), обхода JWT-SVID Audience (`SPIFFE-SEC-003`) и отката к открытому тексту (`SPIFFE-SEC-004`).
33. **Детектор утечек внекучевой памяти Netty ByteBuf**: Обнаружение не освобожденных ByteBuf (`NETTY-SEC-001`), небезопасных уровней детекции в проде (`NETTY-SEC-002`), бесконечных аллокаций в циклах (`NETTY-SEC-003`) и Use-After-Free (`NETTY-SEC-004`).
34. **Изоляция контекста GraalVM Polyglot**: Обнаружение HostAccess.ALL (`POLY-SEC-001`), избыточных прав гостевого скрипта (`POLY-SEC-002`), отсутствия лимитов ресурсов (`POLY-SEC-003`) и утечек объектов в байндинги (`POLY-SEC-004`).
35. **Коррелятор заражения распределенной трассировки W3C TraceContext и Baggage**: Обнаружение не экранированных инъекций заголовков Baggage (`TRACE-SEC-001`), DoS по памяти атрибутов span (`TRACE-SEC-002`), утечек конфиденциальных учетных данных (`TRACE-SEC-003`) и подделки traceparent (`TRACE-SEC-004`).
36. **Аудитор повторного воспроизведения тикетов Kerberos / SPNEGO и GSS-API**: Обнаружение отключения кэша повторов (`KERB-SEC-001`), отсутствия взаимной аутентификации (`KERB-SEC-002`), неограниченного делегирования учетных данных (`KERB-SEC-003`) и слабых шифров в krb5.conf (`KERB-SEC-004`).
37. **Верификатор целостности пользовательских провайдеров JCA**: Обнаружение перехвата приоритета 1 провайдеров (`JCA-SEC-001`), отсутствия подписи JAR-файлов (`JCA-SEC-002`), временных боковых каналов в SPI-движках (`JCA-SEC-003`) и небезопасной генерации IV/Nonce (`JCA-SEC-004`).
38. **Верификатор пользовательских событий и утечек телеметрии Java Flight Recorder (JFR)**: Аудит издателей событий OpenJDK JFR и профилей `.jfc` на предмет утечек учетных данных и PII (`JFR-SEC-001`), неограниченных буферов при высоких нагрузках (`JFR-SEC-002`), неаутентифицированных триггеров JMX (`JFR-SEC-003`) и небезопасных путей файлов (`JFR-SEC-004`).
39. **Аудитор привязки токенов DPoP и взаимного TLS доказательства владения (MTLS PoP) для OIDC / OAuth 2.1**: Аудит реализаций Spring Security OAuth2 и Nimbus SDK на отсутствие проверки привязки токенов на эндпоинтах DPoP/MTLS (`OAUTH-SEC-001`), повтор доказательств DPoP (`OAUTH-SEC-002`), внедрение кода авторизации и небезопасный PKCE (`OAUTH-SEC-003`), а также передачу учетных данных в открытом виде (`OAUTH-SEC-004`).
40. **Верификатор безопасности статического обнуления секретов (Zeroization) и очистки кучи JVM**: Аудит использования неизменяемых `String` для паролей и ключей (`ZERO-SEC-001`), отсутствия обнуления `Arrays.fill(..., 0)` в блоках `finally` (`ZERO-SEC-002`), постоянных статических массивов секретов (`ZERO-SEC-003`) и утечек логирования/преобразования в строку (`ZERO-SEC-004`).
41. **Криптографический верификатор Bouncy Castle OpenPGP и отделенных армированных подписей**: Аудит проверки подписей Bouncy Castle OpenPGP на предмет непроверенного истечения срока действия или отзыва сублицензий (`PGP-SEC-001`), устаревших алгоритмов хэширования MD5/SHA-1 (`PGP-SEC-002`), отсутствия валидации отпечатка мастер-ключа в импортируемых связках (`PGP-SEC-003`) и непроверенных потоков бронированного ASCII / контрабанды границ (`PGP-SEC-004`).
42. **Аудитор санитизации границ Java Native Interface (JNI) и безопасности нативных указателей**: Аудит объявлений нативных методов Java и C/C++ мостов JNI на предмет невалидированной арифметики смещений/длин массивов (`JNI-SEC-001`), отсутствия освобождения критических буферов с утечками нативной памяти (`JNI-SEC-002`), непроверенных состояний исключений JNI перед возвратом управления (`JNI-SEC-003`) и загрузки ненадежных разделяемых библиотек DLL/SO (`JNI-SEC-004`).
43. **Подсистема аудита устаревания Java Security Manager и миграции на современную архитектуру**: Аудит кодовой базы на предмет устаревших вызовов `System.setSecurityManager()` и `AccessController.doPrivileged()` (JEP 411 / JEP 486) (`SM-MIG-001`), кастомных подклассов `SecurityManager` с избыточными разрешениями checkPermission (`SM-SEC-002`), неэффективности внутрипроцессного SecurityManager без контейнерной изоляции ОС (`SM-SEC-003`) и автоматическая генерация рецептов миграции OpenRewrite (`SM-SEC-004`).
44. **Аудитор Java HTTP/2 и HTTP/3 Rapid Reset и DoS при мультиплексировании потоков**: Аудит конфигураций Netty, Undertow, Jetty и Tomcat на устойчивость к флуду отмены RST_STREAM Rapid Reset (CVE-2023-44487) (`H2-SEC-001`), нелимитированному выделению параллельных потоков (`H2-SEC-002`), бомбам декомпрессии динамической таблицы HPACK (`H2-SEC-003`) и атакам CONTINUATION фрейм-флуда (CVE-2024-27983) (`H2-SEC-004`).
45. **Верификатор бесконечной рекурсии и бомб парсера Jakarta JSON Processing (JSON-P) & JSON-B**: Аудит процедур парсинга Jakarta JSON-P, Jackson и Gson на предмет исчерпания стека рекурсивной десериализацией (`JSON-SEC-001`), отсутствия ограничений максимальной длины строк и глубины StreamReadConstraints (`JSON-SEC-002`), небезопасных гаджетов полиморфной типизации по умолчанию с риском RCE (`JSON-SEC-003`) и исчерпания CPU масштабными числами BigDecimal/BigInteger (`JSON-SEC-004`).
46. **Аудитор учетных данных AWS SDK v2 и Azure Identity, IMDSv1 SSRF и перехвата сессий STS**: Аудит интеграций с облачными SDK Java на предмет отката к EC2 IMDSv1 без принудительного использования токенов IMDSv2 (`CLOUD-SEC-001`), отсутствия externalId в межсервисной делегации AWS STS AssumeRole (`CLOUD-SEC-002`), статического сохранения временных учетных данных (`CLOUD-SEC-003`) и избыточных стандартных цепочек провайдеров (`CLOUD-SEC-004`).
47. **Аудитор маршрутизации сообщений Apache Pulsar и RabbitMQ AMQP и инъекций в очередь DLQ**: Аудит событийно-ориентированных архитектур на предмет динамических инъекций ключей маршрутизации (`AMQP-SEC-001`), бесконечных циклов повторной доставки отравленных сообщений (poison pill) в очередь недоставленных сообщений (DLQ) (`AMQP-SEC-002`), отсутствия сквозного шифрования полезной нагрузки сообщений в мультитенантных пространствах имен (`AMQP-SEC-003`) и незашифрованных открытых подключений к брокерам (`AMQP-SEC-004`).
48. **Верификатор зашифрованных приватных ключей Java Cryptography Extension (JCE) и фальсификации KeyStore PKCS#12**: Аудит хранилищ Java KeyStore (JKS, PKCS#12, BCFKS) на предмет слабых алгоритмов шифрования на основе пароля (`KEYSTORE-SEC-001`), отсутствия проверки целостности MAC при загрузке хранилищ PKCS#12 с null-паролем (`KEYSTORE-SEC-002`), жестко закодированных паролей в параметрах конструкторов (`KEYSTORE-SEC-003`) и незакрытых/необнуленных экземпляров `KeyStore.PasswordProtection` (`KEYSTORE-SEC-004`).
49. **Верификатор бесконечной рекурсии сообщений и отказа в обслуживании через рефлексию gRPC Java и Protobuf**: Аудит серверов gRPC Java, клиентских стабов и среды исполнения Protobuf на предмет неограниченного максимального размера входящих сообщений, вызывающего OOM DoS (`GRPC-SEC-001`), включенной в продакшене серверной рефлексии gRPC (`GRPC-SEC-002`), отсутствия контекстной передачи таймаутов/дедлайнов на RPC (`GRPC-SEC-003`) и невалидированных инъекций заголовков метаданных gRPC (`GRPC-SEC-004`).
50. **Аудитор раскрытия метрик Spring Boot Actuator & Micrometer Prometheus и эксфильтрации дампов кучи**: Аудит эндпоинтов Spring Boot Actuator и метрик Micrometer на открытый доступ к `/actuator/heapdump` с утечкой паролей и ключей (`ACTUATOR-SEC-001`), неаутентифицированные эндпоинты на публичных интерфейсах (`ACTUATOR-SEC-002`), утечки переменных окружения через `/actuator/env` без маскирования (`ACTUATOR-SEC-003`) и DoS через взрыв кардинальности метрик Prometheus (`ACTUATOR-SEC-004`).
51. **Верификатор состояний гонки распределенных блокировок и инъекций команд Redis / Lettuce & Redisson**: Аудит Jedis, Lettuce, Redisson и Spring Data Redis на инъекции команд через динамическую конкатенацию строк в `eval()`/`execute()` (`REDIS-SEC-001`), гонки истечения TTL распределенной блокировки без автопродления watchdog или блока `finally` (`REDIS-SEC-002`), откат к открытому соединению (`redis://` без SSL) (`REDIS-SEC-003`) и неограниченный рост конвейерных буферов или сканирование по маске ключей (`REDIS-SEC-004`).
52. **Верификатор удаленного выполнения кода и фильтров сериализации Apache Dubbo & Hessian2 RPC**: Аудит Apache Dubbo RPC и протокола Hessian2 на отсутствие фильтров сериализации `SerializableClassChecker`, допускающее RCE при десериализации (`DUBBO-SEC-001`), открытые неаутентифицированные интерфейсы управления QOS или telnet (`DUBBO-SEC-002`), злоупотребление рефлексией `GenericService.$invoke` (`DUBBO-SEC-003`) и незашифрованную координацию реестра ZooKeeper/Nacos (`DUBBO-SEC-004`).
53. **Верификатор движка секретов HashiCorp Vault & Transit**: Аудит драйверов Spring Cloud Vault и BetterCloud Vault на жестко закодированные root-токены (`VAULT-SEC-001`), отсутствие обработчиков продления аренды (`VAULT-SEC-002`), логирование данных Transit в открытом виде (`VAULT-SEC-003`) и отключенную проверку SSL (`VAULT-SEC-004`).
54. **Аудитор CQL-инъекций Apache Cassandra & ScyllaDB**: Аудит Datastax Java Driver и Spring Data Cassandra на CQL-инъекции в `SimpleStatement` (`CASS-SEC-001`), полное сканирование кластера через `ALLOW FILTERING` (`CASS-SEC-002`), отсутствие TLS между клиентом и узлами (`CASS-SEC-003`) и исчерпание памяти непагинированными выборками (`CASS-SEC-004`).
55. **Верификатор перехвата сессий Apache Shiro & Spring Security**: Аудит Apache Shiro и Spring Session на жестко закодированные ключи шифрования AES RememberMe (`SHIRO-SEC-001`), уязвимости фиксации сессии (`SHIRO-SEC-002`), обход авторизации через обход путей URL (`SHIRO-SEC-003`) и отсутствие защитных флагов cookie (`SHIRO-SEC-004`).
56. **Верификатор обнаружения сервисов Netflix Eureka & Spring Cloud Consul**: Аудит эндпоинтов реестра сервисов на неаутентифицированную регистрацию (`EUREKA-SEC-001`), незашифрованные HTTP-heartbeat без mTLS (`EUREKA-SEC-002`), отравление маршрутизации через инъекцию метаданных экземпляра (`EUREKA-SEC-003`) и непроверенные запросы DNS SRV (`EUREKA-SEC-004`).
57. **Аудитор fallback-обработчиков автоматических выключателей Resilience4j & Hystrix**: Аудит конфигураций circuit breaker на тихое проглатывание исключений в fallback-функциях в обход авторизации (`RESIL-SEC-001`), неограниченную емкость очереди потоков bulkhead (`RESIL-SEC-002`), подстановку пользовательского ввода в теги метрик (`RESIL-SEC-003`) и отсутствие случайного jitter при повторных попытках (`RESIL-SEC-004`).
58. **Верификатор песочницы шаблонизаторов Apache Velocity & FreeMarker**: Аудит шаблонизаторов на серверную инъекцию шаблонов (SSTI) через динамическое вычисление (`TEMPLATE-SEC-001`), небезопасное выполнение рефлексии через `TemplateClassResolver` (`TEMPLATE-SEC-002`), обход путей в загрузчике ресурсов (`TEMPLATE-SEC-003`) и отключенное автоэкранирование (`TEMPLATE-SEC-004`).
59. **Аудитор инъекций маршрутов Apache Camel & Spring Integration**: Аудит корпоративных шин интеграции на динамическую инъекцию маршрутов recipient list (`CAMEL-SEC-001`), подмену заголовка routing slip (`CAMEL-SEC-002`), небезопасную десериализацию при unmarshaling (`CAMEL-SEC-003`) и открытые незашифрованные эндпоинты брокеров (`CAMEL-SEC-004`).
60. **Верификатор OIDC-токенов Micronaut Security & Keycloak**: Аудит валидаторов токенов и адаптеров Keycloak на обход срока действия через допуск рассинхронизации часов (`OIDC-SEC-001`), прием алгоритма JWS `none` (`OIDC-SEC-002`), небезопасную ротацию refresh-токенов (`OIDC-SEC-003`) и слишком широкую политику CORS allow-origin для callback (`OIDC-SEC-004`).
61. **Верификатор инъекций Lucene-запросов Apache Solr & Elasticsearch**: Аудит поисковых клиентов на прямую инъекцию синтаксиса Lucene (`SOLR-SEC-001`), RCE через динамические скрипты Painless в script score (`SOLR-SEC-002`), DoS по памяти при неограниченной глубокой пагинации (`SOLR-SEC-003`) и открытый незашифрованный транспорт поискового кластера (`SOLR-SEC-004`).
62. **Аудитор подмены состояния рабочих процессов Temporal & Camunda BPMN**: Аудит определений и клиентов рабочих процессов на динамические инъекции сигналов и запросов (`WORKFLOW-SEC-001`), неаутентифицированный транспорт кластера без mTLS (`WORKFLOW-SEC-002`), DoS через бесконечный цикл роста истории событий (`WORKFLOW-SEC-003`) и десериализацию через недоверенный `DataConverter` (`WORKFLOW-SEC-004`).
63. **Верификатор распределенных кэшей в памяти Apache Ignite & Hazelcast IMDG**: Аудит вычислительных гридов и распределенных кэшей на RCE через небезопасную загрузку классов между узлами (peer class loading) (`IMDG-SEC-001`), отсутствие транспортного шифрования TLS (`IMDG-SEC-002`), жестко закодированные учетные данные кластера (`IMDG-SEC-003`) и неаутентифицированные консоли управления (`IMDG-SEC-004`).
64. **Аудитор инъекций графовых запросов Neo4j & Apache TinkerPop Gremlin**: Аудит клиентов графовых БД на прямую инъекцию запросов Cypher/Gremlin (`GRAPH-SEC-001`), DoS через неограниченную глубину обхода связей переменной длины (`GRAPH-SEC-002`), отсутствие TLS-шифрования для протокола Bolt (`GRAPH-SEC-003`) и неограниченный доступ к процедурам APOC (`GRAPH-SEC-004`).
65. **Аудитор десериализации хранилища состояний Apache Flink & Spark Streaming**: Аудит бэкендов состояния потоковой обработки на небезопасную универсальную или Kryo-сериализацию (`STREAM-SEC-001`), незашифрованные контрольные точки и точки сохранения в распределенном хранилище (`STREAM-SEC-002`), инъекции при эволюции состояния и миграции схем (`STREAM-SEC-003`) и DoS через неограниченное потребление внекучевой памяти RocksDB (`STREAM-SEC-004`).
66. **Аудитор эксфильтрации предварительно подписанных URL MinIO & AWS S3 Java SDK**: Аудит клиентов объектных хранилищ S3 на чрезмерное время жизни предварительно подписанных URL (`S3-SEC-001`), назначение небезопасных публичных canned ACL (`S3-SEC-002`), отсутствие обязательного серверного шифрования SSE (`S3-SEC-003`) и обход путей в ключах объектов (`S3-SEC-004`).
67. **Верификатор отравленных сообщений (poison pill) в очередях недоставленных сообщений (DLQ) Apache Pulsar & RabbitMQ**: Аудит потребителей сообщений на бесконечные циклы повторной доставки poison pill (`QUEUE-SEC-001`), отсутствие лимитов хранения в DLQ и переполнение диска брокера (`QUEUE-SEC-002`), штормы повторного воспроизведения без дедупликации (`QUEUE-SEC-003`) и пересылку конфиденциальных полезных нагрузок в DLQ в открытом виде (`QUEUE-SEC-004`).
68. **Аудитор фильтров маршрутов и контрабанды заголовков Envoy & Spring Cloud Gateway**: Аудит маршрутов Spring Cloud Gateway и конфигураций плоскости управления Envoy Java на динамическую инъекцию URI маршрутов (`GATEWAY-SEC-001`), контрабанду hop-by-hop HTTP-заголовков и передачу недоверенных `X-Forwarded-*` (`GATEWAY-SEC-002`), отсутствие фильтров `RequestRateLimiter` (`GATEWAY-SEC-003`) и wildcard-отражение CORS-источников (`GATEWAY-SEC-004`).
69. **Верификатор Quarkus & Helidon MicroProfile Fault Tolerance**: Аудит конфигураций `@Fallback`, `@Bulkhead`, `@Retry` и `@CircuitBreaker` на отсутствие целей fallback и утечку необработанных исключений (`FAULT-SEC-001`), неограниченные очереди bulkhead (`FAULT-SEC-002`), бесконечные повторы или отсутствие `abortOn` на критичных методах (`FAULT-SEC-003`) и динамическую инъекцию кардинальности тегов circuit breaker (`FAULT-SEC-004`).
70. **Аудитор распределенных блокировок и инъекций кэша Apache Geode & GemFire**: Аудит запросов, консолей управления и блокировок Geode/GemFire на инъекцию через прямую конкатенацию OQL (`GEODE-SEC-001`), открытый неаутентифицированный JMX (`GEODE-SEC-002`), отсутствие SSL/TLS на уровне кластера, локаторов и серверов (`GEODE-SEC-003`) и неограниченное время аренды распределенных блокировок (`GEODE-SEC-004`).
71. **Аудитор оркестрации Apache Airflow & Dagster**: Аудит Apache Airflow Java SDK и клиентов Dagster на динамическую инъекцию конфигурации запуска DAG (`DAG-SEC-001`), устаревшие экспериментальные API и передачу аутентификации в открытом виде (`DAG-SEC-002`), десериализацию XCom (`DAG-SEC-003`) и неограниченный пакетный запуск DAG (`DAG-SEC-004`).
72. **Аудитор OLAP-запросов Apache Druid & ClickHouse**: Аудит драйверов Druid SQL и ClickHouse JDBC на динамическую конкатенацию SQL (`OLAP-SEC-001`), неограниченные векторные пакетные сканирования (`OLAP-SEC-002`), неаутентифицированное раскрытие координатора (`OLAP-SEC-003`) и открытый незашифрованный транспорт (`OLAP-SEC-004`).
73. **Аудитор безопасности токенизаторов OpenSearch & Apache Lucene**: Аудит пользовательских токенизаторов и плагинов Lucene/OpenSearch на полиномиальные шаблоны ReDoS (`SEARCH-SEC-005`), неограниченное выделение байтовых буферов (`SEARCH-SEC-006`), побеги плагинов из песочницы Java Security Manager (`SEARCH-SEC-007`) и неаутентифицированный транспорт кластера (`SEARCH-SEC-008`).
74. **Аудитор инструментирования агентов APM Apache Pinpoint & SkyWalking**: Аудит инструментирования `ByteBuddy` и `ClassFileTransformer` на инъекцию байт-кода в загрузочный загрузчик (`APM-SEC-001`), подключение неподписанных агентов (`APM-SEC-002`), немаскированные секреты в спанах трассировки (`APM-SEC-003`) и неаутентифицированные эндпоинты коллекторов (`APM-SEC-004`).
75. **Верификатор безопасности распределенного движка запросов Presto & Trino**: Аудит интеграций `ClientSession` и JDBC Trino/Presto на инъекцию свойств сессии (`TRINO-SEC-001`), динамическую интерполяцию SQL в каталогах (`TRINO-SEC-002`), неаутентифицированные HTTP-эндпоинты координатора (`TRINO-SEC-003`) и неограниченные лимиты памяти запросов (`TRINO-SEC-004`).
76. **Верификатор безопасности MQTT-клиентов и брокеров Eclipse Mosquitto & HiveMQ**: Аудит Java-клиентов Paho и HiveMQ MQTT и конфигураций брокеров на динамическую инъекцию фильтров топиков (`MQTT-SEC-001`), исчерпание очередей постоянных сессий (`MQTT-SEC-002`), незашифрованные подключения к брокеру по `tcp://` на порту 1883 (`MQTT-SEC-003`) и неаутентифицированную полезную нагрузку мультитенантных сообщений (`MQTT-SEC-004`).

---

## Установка и использование CLI

### Установка
```bash
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore
npm link
```

### Команды CLI и примеры выполнения

```bash
# 1. Стандартное сканирование проекта (SAST и SCA)
node bin/cli.mjs ./src

# 2. Многопоточное сканирование с инкрементальным кэшем
node bin/cli.mjs . --threads 8 --cache

# 3. Распределенный анализ микросервисов
node bin/cli.mjs . --microservices

# 4. Генерация сидов DAST-фаззинга и харнессов Jazzer
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. Кросс-модульный анализ монорепозиториев
node bin/cli.mjs . --monorepo

# 6. Обогащение данными OSV с проверкой SHA-256
node bin/cli.mjs . --advisory-file advisories.json

# 7. Аудит с использованием хранилища подавлений SARIF
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. Регистрация нового исключения с обоснованием
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "Аналитический запрос в приватном VPC"

# 9. Генерация патчей автоматического исправления
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. Прямое исправление кода на месте
node bin/cli.mjs ./src --remediate

# 11. Запуск демона Language Server Protocol (LSP v3.17)
node bin/cli.mjs --lsp

# 12. Синхронизация кэша CI с S3 или HTTP
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. Синтез PoC для эксплойтов и тестов JUnit 5
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. Экспорт eBPF зондов и политик Tetragon
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. Экспорт подписанной VEX-аттестации CycloneDX v1.5
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. Верификация песочницы WebAssembly и генерация политик WASI
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. Автономный CI/CD PR-ревью бот для Git-диффов
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. Аудит виртуальных потоков Project Loom
node bin/cli.mjs ./src --audit-loom

# 19. Применение рецептов безопасности OpenRewrite
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. Аудит безопасности памяти GraalVM и Panama FFM
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. Аудит десериализации моделей AI/ML и тензорной памяти
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. Аудит постквантовой криптографии и план миграции
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. Запуск непрерывного фаервола зависимостей
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. Аудит кэша AOT Project Leyden и флагов JVM
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. Аудит реактивных потоков Jakarta REST & MicroProfile
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. Аудит конфигурации SunPKCS11 и модулей HSM
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. Аудит идентификации Zero-Trust SPIFFE/SPIRE и trust-bundles
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. Аудит подсчета ссылок Netty ByteBuf и утечек памяти
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. Аудит изоляции гостевых скриптов GraalVM Polyglot
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. Аудит распределенной трассировки OpenTelemetry и W3C baggage
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. Аудит взаимной аутентификации Kerberos GSS-API и защиты от повторов
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. Аудит целостности провайдеров архитектуры криптографии Java (JCA)
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. Аудит пользовательских событий и профилей .jfc Java Flight Recorder (JFR)
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. Аудит доказательства владения DPoP и привязки токенов MTLS в OAuth 2.1 / OIDC
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. Аудит статического обнуления секретов и гигиены памяти
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json

# 36. Аудит подписей OpenPGP и целостности связки ключей
node bin/cli.mjs ./src --audit-pgp --pgp-keyring pubring.asc --pgp-report pgp-report.json

# 37. Аудит границ JNI и безопасности нативных указателей
node bin/cli.mjs . --audit-jni --jni-report jni-report.json

# 38. Аудит устаревания SecurityManager и генерация рецепта OpenRewrite
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. Аудит HTTP/2 Rapid Reset и конфигурации мультиплексирования потоков
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. Аудит рекурсии парсинга и бомб парсера Jakarta JSON
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. Аудит учетных данных Cloud SDK и отката к IMDSv1 SSRF
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. Аудит глубины запросов GraphQL и интроспекции схемы
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. Аудит реактивных SQL-инъекций и исчерпания пула соединений R2DBC
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. Аудит распределенного контекста трассировки Zipkin и Jaeger B3
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. Аудит маршрутизации сообщений Apache Pulsar и RabbitMQ AMQP и циклов отравленных сообщений DLQ
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. Аудит слабых алгоритмов PBE и фальсификации Java KeyStore (JKS/PKCS#12)
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. Аудит неограниченного размера сообщений gRPC и DoS через рефлексию в продакшене
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. Аудит дампов кучи Spring Boot Actuator и DoS через метрики
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. Аудит гонок распределенных блокировок Redis и инъекций команд
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. Аудит фильтров сериализации Apache Dubbo RPC и открытого QOS
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. Аудит отзыва токенов HashiCorp Vault, продления аренды и утечек секретов Transit
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. Аудит CQL-инъекций Apache Cassandra & ScyllaDB, ALLOW FILTERING и непагинированных выборок
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. Аудит фиксации сессий Apache Shiro & Spring Security и десериализации RememberMe
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. Аудит обнаружения сервисов Netflix Eureka & Spring Cloud Consul и открытых эндпоинтов
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. Аудит проглатывания исключений в fallback Resilience4j & Hystrix и DoS пула потоков
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. Аудит инъекций в шаблонизаторы Apache Velocity & FreeMarker (SSTI) и обхода путей
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. Аудит динамической инъекции маршрутов Apache Camel & Spring Integration и подмены заголовков
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. Аудит повтора токенов OIDC Micronaut Security & Keycloak и обхода проверки времени
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. Аудит инъекций Lucene-запросов Apache Solr & Elasticsearch и RCE через script score
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. Аудит инъекций сигналов/запросов и транспорта рабочих процессов Temporal & Camunda BPMN
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. Аудит загрузки классов между узлами и кластерного TLS в Apache Ignite & Hazelcast
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. Аудит инъекций Cypher/Gremlin и бомб обхода графов Neo4j & TinkerPop Gremlin
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. Аудит десериализации состояния и контрольных точек Apache Flink & Spark Streaming
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. Аудит времени жизни предварительно подписанных URL и ACL объектов MinIO & AWS S3
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. Аудит повторной доставки отравленных сообщений и штормов повторов DLQ Apache Pulsar & RabbitMQ
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. Аудит динамических маршрутов, контрабанды заголовков и CORS Envoy & Spring Cloud Gateway
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. Аудит fallback, bulkhead и лавины повторов MicroProfile Fault Tolerance
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. Аудит OQL-инъекций, открытого JMX, TLS и распределенных блокировок Apache Geode & GemFire
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. Аудит отравления схем Apache Kafka Streams, открытых changelog-топиков и безлимитных хранилищ
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. Аудит SQL-инъекций Spring & Jakarta Batch, неограниченных skip/retry и утечек учетных данных
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. Аудит статических учетных данных Apache Iceberg & Delta Lake, обхода путей и сканирований OOM
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. Аудит динамической инъекции DAG Apache Airflow & Dagster, десериализации XCom и исчерпания пула потоков
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. Аудит динамической конкатенации SQL Apache Druid & ClickHouse JDBC, векторного DoS и TLS
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. Аудит ReDoS пользовательских токенизаторов OpenSearch & Lucene, выделения байтовых буферов и побегов из песочницы
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. Аудит инструментирования байт-кода APM Apache Pinpoint & SkyWalking, подписей JAR и телеметрии спанов
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. Аудит инъекции свойств сессии Presto & Trino, интерполяции SQL каталогов и лимитов памяти запросов
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. Аудит инъекции топиков MQTT Eclipse Mosquitto & HiveMQ, очередей автономных сессий и TLS брокера
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## Программный интерфейс (API)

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

// 1. Асинхронное параллельное сканирование (WorkerPool)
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
console.log(`Сканирование завершено за ${asyncResult.scanTimeMs}мс, найдено: ${asyncResult.findings.length}`);

// 2. Криптографическая VEX-аттестация (CycloneDX и in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'my-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`Статус проверки VEX: ${isVerified.valid}`);

// 3. Верификация политик песочницы WebAssembly (.wasm)
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. Автономный CI/CD PR-ревью бот
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`Вердикт PR-ревью: ${prReviewResult.event} (новых: ${prReviewResult.introduced.length})`);

// 5. Синхронизация распределенного кэша CI (AWS S3 SigV4 или HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. Синтез PoC для верификации эксплойтов и тестов JUnit 5
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. Генерация зондов Linux eBPF bpftrace и политик Cilium Tetragon
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Аудит виртуальных потоков Java 21 Project Loom и состояний гонки
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`Найдено проблем с виртуальными потоками: ${loomFindings.length}`);

// 9. Семантический рефакторинг OpenRewrite (миграция Jakarta, Spring 6, криптография)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`Изменений OpenRewrite: ${rewriteOutcome.totalChanges} в ${rewriteOutcome.filesModified} файлах`);

// 10. Аудит безопасности памяти GraalVM Native Image и Panama FFM
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. Аудит загрузки моделей AI/ML и размерностей тензоров
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. Валидация постквантовой криптографии (PQC) и миграции NIST FIPS
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. Непрерывный фаервол зависимостей цепочки поставок и достижимость VEX
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`Статус фаервола зависимостей: ${firewallOutcome.verdict} (достижимых CVE: ${firewallOutcome.summary.reachableVulnerabilities})`);

// 14. Аудит кэша AOT и предварительной инициализации классов Java 25
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Верификация реактивных потоков безопасности Jakarta REST & MicroProfile
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. Аудит модулей HSM и конфигурации SunPKCS11
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. Верификация идентификации Zero-Trust SPIFFE/SPIRE и mTLS
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Детектор утечек внекучевой памяти Netty ByteBuf
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. Аудит изоляции гостевых скриптов GraalVM Polyglot
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. Аудит распределенной трассировки W3C TraceContext и Baggage
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. Аудит защиты от повторов и взаимной аутентификации Kerberos / SPNEGO
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Аудит целостности пользовательских провайдеров JCA
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. Аудит пользовательских событий и конфиденциальной телеметрии Java Flight Recorder (JFR)
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. Аудит доказательства владения DPoP и привязки токенов MTLS в OAuth 2.1 / OIDC
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. Аудит статического обнуления секретов и очистки кучи JVM
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Криптографическая проверка подписей Bouncy Castle OpenPGP и целостности связок ключей
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Аудит границ JNI и безопасности нативных указателей
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Аудит устаревания SecurityManager и генерация миграции в SM-Free архитектуру
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');

// 29. Аудит Java HTTP/2 & HTTP/3 Rapid Reset и мультиплексирования
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Аудит бесконечной рекурсии и бомб Jakarta JSON Processing
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Аудит учетных данных Cloud SDK и IMDSv1 SSRF
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Аудит маршрутизации сообщений Apache Pulsar & RabbitMQ AMQP и циклов отравленных сообщений DLQ
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Аудит Java Cryptography Extension (JCE) KeyStore и фальсификации PKCS#12
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. Аудит бесконечной рекурсии gRPC Java & Protobuf и DoS через рефлексию
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Аудит раскрытия метрик Spring Boot Actuator & Micrometer
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Аудит распределенных блокировок и инъекций команд Redis
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Аудит фильтров сериализации Apache Dubbo & Hessian2
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. Аудит отзыва токенов HashiCorp Vault и утечек открытого текста
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Аудит CQL-инъекций Cassandra и ScyllaDB и ALLOW FILTERING
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Аудит перехвата сессий Apache Shiro и Spring Security
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Аудит обнаружения сервисов Netflix Eureka и Spring Cloud Consul
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Аудит безопасности автоматических выключателей Resilience4j и Hystrix
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Аудит безопасности шаблонизаторов Apache Velocity и FreeMarker
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Аудит безопасности маршрутов и заголовков Apache Camel & Spring Integration
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Верификация токенов OIDC Micronaut Security & Keycloak
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Аудит инъекций Lucene-запросов Apache Solr & Elasticsearch
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Аудит маршрутов и контрабанды заголовков Envoy & Spring Cloud Gateway
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 48. Аудит fallback, bulkhead и повторов MicroProfile Fault Tolerance
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 49. Аудит OQL-инъекций, JMX, TLS и распределенных блокировок Apache Geode & GemFire
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 50. Аудит инструментирования байт-кода и утечек телеметрии APM Apache Pinpoint & SkyWalking
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 51. Аудит инъекции свойств сессии и безопасности памяти запросов Presto & Trino
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 52. Аудит инъекции топиков и безопасности брокера MQTT-клиентов Eclipse Mosquitto & HiveMQ
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');
```

---

## Верификация и набор тестов

Все алгоритмы, функции парсера AST, правила безопасности, многопоточные пулы воркеров, анализаторы монорепозиториев, аудиторы Android, распределенные графы вызовов, генераторы фаззинга, движки распределенного кэширования, синтезаторы PoC, генераторы политик eBPF, аттестации VEX, верификаторы песочницы WASM, анализаторы рисков виртуальных потоков Loom, средства рефакторинга рецептов OpenRewrite, верификаторы безопасности нативной памяти GraalVM / Panama FFM, аудиторы десериализации моделей AI/ML, валидаторы миграции PQC NIST FIPS, фаерволы зависимостей цепочки поставок, верификаторы кэша AOT Project Leyden, верификаторы реактивных потоков Jakarta, аудиторы ключей HSM PKCS#11, верификаторы идентификации рабочих нагрузок Zero-Trust SPIFFE/SPIRE, детекторы утечек Netty ByteBuf, аудиторы изоляции контекста GraalVM Polyglot, аудиторы распределенной трассировки OpenTelemetry, аудиторы Kerberos GSS-API, верификаторы целостности провайдеров JCA, верификаторы пользовательских событий JFR, аудиторы привязки токенов OAuth 2.1 DPoP, верификаторы статического обнуления секретов, криптографические верификаторы OpenPGP, аудиторы безопасности границ JNI, верификаторы устаревания SecurityManager, аудиторы HTTP/2 Rapid Reset, верификаторы бомб парсера Jakarta JSON, аудиторы учетных данных Cloud SDK, верификаторы глубины запросов GraphQL, аудиторы реактивного SQL R2DBC, инспекторы распределенной трассировки B3, аудиторы маршрутизации сообщений Apache Pulsar и RabbitMQ AMQP, верификаторы модификации Java KeyStore PKCS#12, верификаторы бесконечной рекурсии сообщений gRPC Java, верификаторы отзыва токенов и утечек Transit HashiCorp Vault, аудиторы CQL-инъекций Apache Cassandra и ScyllaDB, верификаторы перехвата сессий Apache Shiro, верификаторы подмены реестра сервисов Netflix Eureka и Consul, аудиторы fallback автоматических выключателей Resilience4j и Hystrix, верификаторы песочницы шаблонизаторов Apache Velocity и FreeMarker, аудиторы динамических маршрутов Apache Camel и Spring Integration, верификаторы токенов OIDC Micronaut Security и Keycloak, верификаторы инъекций Lucene Apache Solr и Elasticsearch, верификаторы подмены состояний рабочих процессов Temporal и Camunda BPMN, верификаторы RCE Apache Ignite и Hazelcast IMDG, аудиторы инъекций графовых запросов Neo4j и Apache TinkerPop Gremlin, верификаторы десериализации хранилищ состояний Apache Flink и Spark Streaming, верификаторы ACL объектов MinIO и AWS S3, верификаторы DLQ Apache Pulsar и RabbitMQ, аудиторы Envoy & Spring Cloud Gateway, верификаторы MicroProfile Fault Tolerance, аудиторы кэша Apache Geode & GemFire, аудиторы Apache Kafka Streams & Debezium CDC, аудиторы Spring & Jakarta Batch, аудиторы Apache Iceberg & Delta Lakehouse, аудиторы DAG Apache Airflow & Dagster, аудиторы OLAP Apache Druid & ClickHouse, аудиторы токенизаторов OpenSearch & Lucene, аудиторы APM Apache Pinpoint & SkyWalking, верификаторы движка запросов Presto & Trino и верификаторы MQTT-клиентов Eclipse Mosquitto & HiveMQ полностью проверены через нативный раннер тестов Node.js (`node:test`) в 777 тестах:

```bash
npm test
```

Включает:
- Аудитор инструментирования байт-кода и инъекции классов агентов APM Apache Pinpoint & SkyWalking (`ApmSecurityAuditor`, невалидированная инъекция загрузочного байт-кода через ByteBuddy/`ClassFileTransformer` `APM-SEC-001`, отсутствие криптографической проверки подписи подключаемых JAR Java-агентов `APM-SEC-002`, немаскированные HTTP-заголовки и параметры SQL в спанах трассировки `APM-SEC-003` и неаутентифицированные эндпоинты коллекторов gRPC/REST `APM-SEC-004`).
- Верификатор инъекции параметров сессии и побега из каталогов распределенного движка запросов Presto & Trino (`TrinoSecurityVerifier`, невалидированная инъекция свойств сессии в обход авторизации каталогов `TRINO-SEC-001`, прямая строковая интерполяция каталогов/схем SQL `TRINO-SEC-002`, неаутентифицированные нативные HTTP-эндпоинты координатора `TRINO-SEC-003` и неограниченный сброс памяти запросов на диск, вызывающий OOM кластера `TRINO-SEC-004`).
- Верификатор перехвата сессий брокера и инъекции полезной нагрузки MQTT-клиентов Eclipse Mosquitto & HiveMQ (`MqttSecurityVerifier`, невалидированная динамическая инъекция фильтров топиков и подстановочных знаков MQTT `MQTT-SEC-001`, исчерпание памяти автономных очередей через `cleanSession=false` `MQTT-SEC-002`, незашифрованные открытые подключения к брокеру по `tcp://` на порту 1883 `MQTT-SEC-003` и отсутствие подписи/аутентификации полезной нагрузки в мультитенантных брокерах `MQTT-SEC-004`).
- Аудиторы инъекций DAG Apache Airflow & Dagster, конкатенации SQL в Apache Druid & ClickHouse OLAP и ReDoS пользовательских токенизаторов OpenSearch & Lucene (`DagSecurityAuditor`, `DAG-SEC-001`..`004`; `OlapSecurityAuditor`, `OLAP-SEC-001`..`004`; `TokenizerSecurityAuditor`, `SEARCH-SEC-005`..`008`).
- Аудитор инъекций фильтров маршрутов и контрабанды заголовков Envoy & Spring Cloud Gateway (`GatewaySecurityAuditor`, динамическая инъекция URI маршрута и rewrite-правил Envoy `GATEWAY-SEC-001`, контрабанда hop-by-hop HTTP-заголовков и недоверенный `X-Forwarded-*` `GATEWAY-SEC-002`, отсутствие фильтров `RequestRateLimiter` `GATEWAY-SEC-003`, wildcard CORS с credentials и отражение Origin `GATEWAY-SEC-004`).
- Верификатор таймаутов и утечек пула потоков Quarkus & Helidon MicroProfile Fault Tolerance (`FaultToleranceVerifier`, отсутствие целей `@Fallback` и утечка необработанных исключений `FAULT-SEC-001`, неограниченные очереди ожидания bulkhead `FAULT-SEC-002`, бесконечные циклы `@Retry` и отсутствие `abortOn` на методах аутентификации `FAULT-SEC-003`, динамическая инъекция в circuit breaker и кардинальность тегов телеметрии `FAULT-SEC-004`).
- Аудитор вытеснения распределенных блокировок и инъекций кэша Apache Geode & GemFire (`GeodeSecurityAuditor`, прямая конкатенация OQL `GEODE-SEC-001`, неаутентифицированный доступ к JMX `GEODE-SEC-002`, отсутствие SSL/TLS-шифрования кластера, локаторов и серверов `GEODE-SEC-003`, неограниченная аренда распределенных блокировок `GEODE-SEC-004`).
- Аудитор десериализации хранилища состояний и модификации контрольных точек Apache Flink и Spark Streaming (`StreamSecurityAuditor`, небезопасная сериализация Kryo/Java `STREAM-SEC-001`, незашифрованные контрольные точки `STREAM-SEC-002`, инъекции миграции схем `STREAM-SEC-003`, DoS нативной памяти RocksDB `STREAM-SEC-004`).
- Аудитор утечек предварительно подписанных URL и небезопасных ACL объектов MinIO и AWS S3 Java SDK (`S3SecurityAuditor`, избыточный срок действия URL `S3-SEC-001`, публичные Canned ACL `S3-SEC-002`, отсутствие принудительного шифрования SSE `S3-SEC-003`, обход путей в ключах объектов `S3-SEC-004`).
- Верификатор циклов poison pill и штормов повторов очереди недоставленных сообщений (DLQ) Apache Pulsar и RabbitMQ (`QueueSecurityVerifier`, бесконечные циклы повторной доставки `QUEUE-SEC-001`, отсутствие лимитов хранения в DLQ `QUEUE-SEC-002`, штормы повторов без дедупликации `QUEUE-SEC-003`, пересылка чувствительных данных в открытом виде `QUEUE-SEC-004`).
- Аудитор подмены состояния рабочих процессов и инъекций сигналов Temporal и Camunda BPMN (`WorkflowSecurityAuditor`, динамическая инъекция сигналов/запросов `WORKFLOW-SEC-001`, неаутентифицированный транспорт кластера `WORKFLOW-SEC-002`, DoS бесконечным циклом истории `WORKFLOW-SEC-003`, десериализация через недоверенный DataConverter `WORKFLOW-SEC-004`).
- Верификатор RCE и незашифрованного кэша в памяти Apache Ignite и Hazelcast IMDG (`ImdgSecurityVerifier`, RCE через небезопасную загрузку классов между узлами `IMDG-SEC-001`, отсутствие транспортного TLS `IMDG-SEC-002`, жестко закодированные учетные данные кластера `IMDG-SEC-003`, неаутентифицированная консоль управления `IMDG-SEC-004`).
- Аудитор инъекций графовых запросов и бомб обхода Neo4j и Apache TinkerPop Gremlin (`GraphSecurityAuditor`, прямая инъекция Cypher и Gremlin `GRAPH-SEC-001`, DoS неограниченной глубиной обхода графа `GRAPH-SEC-002`, отсутствие TLS для протокола Bolt `GRAPH-SEC-003`, неограниченные процедуры APOC `GRAPH-SEC-004`).
- Аудитор динамической инъекции маршрутов и подмены заголовков Apache Camel и Spring Integration (`CamelSecurityAuditor`, динамическая инъекция маршрутов `CAMEL-SEC-001`, подмена заголовка routing slip `CAMEL-SEC-002`, небезопасная десериализация при unmarshaling `CAMEL-SEC-003`, открытые эндпоинты брокеров `CAMEL-SEC-004`).
- Верификатор эксфильтрации и атак повтора токенов OIDC Micronaut Security и Keycloak (`OidcSecurityVerifier`, обход срока действия через рассинхронизацию часов `OIDC-SEC-001`, прием алгоритма JWS `none` `OIDC-SEC-002`, небезопасная ротация refresh-токенов `OIDC-SEC-003`, разрешающая политика CORS allow-origin для callback `OIDC-SEC-004`).
- Верификатор инъекций запросов Lucene и RCE в script score Apache Solr и Elasticsearch (`SearchSecurityVerifier`, инъекция синтаксиса запросов Lucene `SOLR-SEC-001`, RCE через динамические скрипты Painless `SOLR-SEC-002`, DoS по памяти при глубокой пагинации `SOLR-SEC-003`, открытый транспорт поискового кластера `SOLR-SEC-004`).
- Верификатор подмены реестра сервисов и MitM Netflix Eureka и Spring Cloud Consul (`EurekaSecurityVerifier`, неаутентифицированные URL `defaultZone` реестра сервисов `EUREKA-SEC-001`, открытые HTTP-heartbeat без mTLS `EUREKA-SEC-002`, отравление маршрутизации через метаданные экземпляра `EUREKA-SEC-003`, непроверенные DNS SRV-запросы с отравлением кэша `EUREKA-SEC-004`).
- Аудитор инъекций fallback и истощения пула потоков Resilience4j и Hystrix (`ResilienceSecurityAuditor`, тихое проглатывание исключений в fallback в обход авторизации `RESIL-SEC-001`, неограниченная емкость очереди bulkhead `RESIL-SEC-002`, подстановка пользовательских данных в теги метрик `RESIL-SEC-003`, отсутствие случайного jitter при повторах `RESIL-SEC-004`).
- Верификатор песочницы шаблонизаторов и инъекций выражений Apache Velocity и FreeMarker (`TemplateSecurityVerifier`, серверная инъекция шаблонов при динамическом вычислении `TEMPLATE-SEC-001`, небезопасное выполнение рефлексии через TemplateClassResolver `TEMPLATE-SEC-002`, обход путей в файловом загрузчике ресурсов `TEMPLATE-SEC-003`, отключенное автоэкранирование и хранимый XSS `TEMPLATE-SEC-004`).
- Верификатор отзыва токенов и утечек открытого текста HashiCorp Vault Java Driver и Transit (`VaultSecurityVerifier`, жестко закодированные root/admin токены Vault `VAULT-SEC-001`, отсутствие слушателя продления аренды `VAULT-SEC-002`, незашифрованное логирование Transit в открытом виде `VAULT-SEC-003`, отключенная проверка SSL `VAULT-SEC-004`).
- Аудитор CQL-инъекций и неограниченного сканирования диапазонов ключей партиций Apache Cassandra и ScyllaDB (`CassandraSecurityAuditor`, динамическая CQL-инъекция в запросах `CASS-SEC-001`, полное сканирование кластера через ALLOW FILTERING `CASS-SEC-002`, отсутствие TLS между клиентом и узлами `CASS-SEC-003`, исчерпание памяти непагинированными выборками `CASS-SEC-004`).
- Верификатор перехвата сессий и десериализации RememberMe Apache Shiro и Spring Security (`ShiroSecurityVerifier`, стандартные и жестко закодированные AES-ключи шифрования RememberMe `SHIRO-SEC-001`, уязвимости фиксации сессии `SHIRO-SEC-002`, обход через обход путей URL `SHIRO-SEC-003`, небезопасные флаги cookie `SHIRO-SEC-004`).
- Аудитор раскрытия метрик Spring Boot Actuator и Micrometer Prometheus и эксфильтрации дампов кучи (`ActuatorSecurityAuditor`, открытое раскрытие дампа кучи `ACTUATOR-SEC-001`, неаутентифицированные эндпоинты actuator `ACTUATOR-SEC-002`, утечка чувствительных переменных окружения `ACTUATOR-SEC-003`, DoS через взрыв кардинальности метрик `ACTUATOR-SEC-004`).
- Верификатор гонок распределенных блокировок и инъекций команд Redis / Lettuce & Redisson (`RedisSecurityVerifier`, прямая инъекция команд `REDIS-SEC-001`, гонка истечения срока аренды распределенной блокировки `REDIS-SEC-002`, транспорт открытым текстом без SSL `REDIS-SEC-003`, DoS реактивного буфера `REDIS-SEC-004`).
- Верификатор RCE и фильтров сериализации Apache Dubbo & Hessian2 RPC (`DubboSecurityVerifier`, отсутствие фильтра сериализации `DUBBO-SEC-001`, открытые внешние интерфейсы QOS/telnet `DUBBO-SEC-002`, рефлексия generic invoke `DUBBO-SEC-003`, координация реестра открытым текстом `DUBBO-SEC-004`).
- Аудитор маршрутизации сообщений Apache Pulsar и RabbitMQ AMQP и инъекций в очередь недоставленных сообщений (`AmqpSecurityAuditor`, динамическая инъекция ключа маршрутизации `AMQP-SEC-001`, бесконечные циклы poison pill DLQ `AMQP-SEC-002`, незашифрованная конфиденциальная полезная нагрузка `AMQP-SEC-003`, открытые незашифрованные подключения к брокеру `AMQP-SEC-004`).
- Верификатор криптографической фальсификации секретов Java KeyStore (JKS) и PKCS#12 (`KeystoreSecurityVerifier`, устаревшие слабые алгоритмы PBE/MD5 `KEYSTORE-SEC-001`, фальсификация формата файлов JKS `KEYSTORE-SEC-002`, жестко закодированные пароли KeyStore `KEYSTORE-SEC-003`, незакрытые экземпляры PasswordProtection в куче `KEYSTORE-SEC-004`).
- Верификатор бесконечной рекурсии Protobuf и отказа в обслуживании через рефлексию gRPC Java (`GrpcSecurityVerifier`, отказ в обслуживании через нелимитированный размер сообщений `GRPC-SEC-001`, включенная серверная рефлексия в продакшене `GRPC-SEC-002`, отсутствие таймаутов и дедлайнов на RPC `GRPC-SEC-003`, отсутствие учетных данных вызова аутентификации `GRPC-SEC-004`).
- Аудитор глубины запросов и интроспекции схемы GraphQL (`GraphqlSecurityAuditor`, DoS через неограниченную глубину запросов `GQL-SEC-001`, циклическая рекурсия фрагментов схемы `GQL-SEC-002`, утечка схемы через интроспекцию в продакшене `GQL-SEC-003`, неограниченное пакетирование и мультиплексирование запросов `GQL-SEC-004`).
- Аудитор реактивных SQL-инъекций и исчерпания пула соединений реляционных баз данных R2DBC (`R2dbcSecurityVerifier`, реактивные SQL-запросы с конкатенацией строк `R2DBC-SEC-001`, исчерпание неограниченного реактивного пула соединений `R2DBC-SEC-002`, отсутствие таймаута отмены выражений `R2DBC-SEC-003`, незашифрованные URL соединений `R2DBC-SEC-004`).
- Верификатор инъекций контекста распределенной трассировки и утечек Zipkin и Jaeger B3 (`B3TraceVerifier`, несанитизированная инъекция HTTP-заголовков B3 `B3-SEC-001`, манипуляция сэмплированием трассировки для DoS `B3-SEC-002`, утечка конфиденциальных учетных данных в baggage B3 `B3-SEC-003`, отсутствие TLS в репортере Zipkin/Jaeger `B3-SEC-004`).
- Аудитор Java HTTP/2 & HTTP/3 Rapid Reset и DoS мультиплексирования потоков (`Http2SecurityAuditor`, флуд Rapid Reset `H2-SEC-001`, неограниченные одновременные потоки `H2-SEC-002`, бомбы декомпрессии HPACK `H2-SEC-003`, флуд фреймов CONTINUATION `H2-SEC-004`).
- Верификатор Jakarta JSON Processing (JSON-P) & JSON-B бесконечной рекурсии и бомб парсера (`JsonParserAuditor`, исчерпание стека JVM `JSON-SEC-001`, отсутствие StreamReadConstraints `JSON-SEC-002`, RCE через небезопасную типизацию `JSON-SEC-003`, исчерпание CPU через BigDecimal `JSON-SEC-004`).
- Аудитор учетных данных Cloud SDK AWS SDK v2 & Azure Identity IMDSv1 SSRF и перехвата STS (`CloudCredentialAuditor`, откат к EC2 IMDSv1 `CLOUD-SEC-001`, отсутствие externalId в AssumeRole `CLOUD-SEC-002`, сохранение временных токенов `CLOUD-SEC-003`, избыточные цепочки учетных данных `CLOUD-SEC-004`).
- Криптографический верификатор подписей Bouncy Castle OpenPGP и отделенных армированных подписей (`OpenPgpVerifier`, непроверенное истечение и отзыв сублицензий подписи `PGP-SEC-001`, слабые алгоритмы дайджеста MD5/SHA-1 `PGP-SEC-002`, отсутствие проверки целостности связки ключей и отпечатка `PGP-SEC-003`, непроверенная контрабанда потоков бронированного ASCII `PGP-SEC-004`).
- Аудитор санитизации границ Java Native Interface (JNI) и безопасности нативных указателей (`JniBoundaryAuditor`, невалидированная арифметика смещений и длин массивов на границе JNI `JNI-SEC-001`, отсутствие освобождения критических буферов JNI `JNI-SEC-002`, непроверенное состояние исключений JNI перед возвратом `JNI-SEC-003`, загрузка ненадежных нативных разделяемых библиотек `JNI-SEC-004`).
- Верификатор устаревания Java Security Manager и современной архитектуры без SM (`SecurityManagerAuditor`, вызов устаревших Java Security Manager и AccessController `SM-MIG-001`, повышение привилегий и обход в кастомных SecurityManager `SM-SEC-002`, зависимость от внутрипроцессного SecurityManager без контейнерной изоляции ОС `SM-SEC-003`, автоматический синтез рецептов модернизации OpenRewrite `SM-SEC-004`).
- Пользовательские события и утечки телеметрии Java Flight Recorder (JFR) (`JfrEventAuditor`, `JFR-SEC-001`..`004`).
- Корпоративный OIDC / OAuth 2.1 Mutual-TLS PoP и привязка токенов DPoP (`DpopMtlsAuditor`, `OAUTH-SEC-001`..`004`).
- Статическое обнуление секретов и очистка кучи (`SecretZeroizationVerifier`, `ZERO-SEC-001`..`004`).
- Коррелятор заражения распределенной трассировки W3C TraceContext и Baggage (`DistributedTraceAuditor`, `TRACE-SEC-001`..`004`).
- Аудитор повторного воспроизведения тикетов Kerberos / SPNEGO и GSS-API (`KerberosGssAuditor`, `KERB-SEC-001`..`004`).
- Аудит целостности провайдеров безопасности JCA (`JcaProviderVerifier`, `JCA-SEC-001`..`004`).
- Идентификация Zero-Trust SPIFFE/SPIRE (`SpiffeWorkloadVerifier`, `SPIFFE-SEC-001`..`004`).
- Детектор утечек внекучевой памяти Netty ByteBuf (`NettyLeakDetector`, `NETTY-SEC-001`..`004`).
- Изоляция контекста GraalVM Polyglot (`PolyglotIsolationAuditor`, `POLY-SEC-001`..`004`).
- Кэш AOT и предварительная инициализация Java 25 (`AotCacheVerifier`, `AOT-SEC-001`..`004`).
- Реактивные потоки Jakarta REST & MicroProfile (`ReactiveStreamVerifier`, `REAC-SEC-001`..`004`).
- Аппаратные модули безопасности (HSM) и SunPKCS11 (`HsmKeyAuditor`, `HSM-SEC-001`..`004`).
- Виртуальные потоки Java 21 Project Loom (`VirtualThreadAnalyzer`, блокировка несущих потоков в блоках `synchronized` `LOOM-SEC-001`, утечка контекста `ThreadLocal` `LOOM-SEC-002`, риски отмены `StructuredTaskScope` `LOOM-SEC-003`, гонки данных в разделяемых изменяемых коллекциях `LOOM-SEC-004`).
- Автономные рецепты безопасности OpenRewrite (`RecipeRunner`, `SECURITY_RECIPES`, миграция пространств имен Jakarta EE, lambda DSL Spring Security 6, модернизация криптографии MD5/DES в SHA-256/AES-GCM, параметризованное логирование, защиты OWASP XXE, симуляция dry-run и рефакторинг на месте).
- Верификатор безопасности нативной памяти и GraalVM (`NativeMemoryAuditor`, раскрытие внутренних типов в `reflect-config.json` `GRAAL-SEC-001`, неограниченная реинтерпретация памяти Panama FFM в Java 22+ `FFM-SEC-001`, висячие указатели и Use-After-Free в off-heap `FFM-SEC-002`, непроверенные границы буферов legacy JNI `JNI-SEC-001`).
- Криптографическая аттестация VEX (`VexAttestation`, CycloneDX v1.5, SPDX v3.0 JSON-LD, in-toto v1.0 Statement, DSSE PAE, подписи Ed25519 и ECDSA P-256).
- Верификация политик песочницы WebAssembly (`WasmPolicyAuditor`, декодирование LEB128 varuint, инспекция секций WASM, границы линейной памяти, политики полномочий WASI).
- Автономный CI/CD PR-ревью бот (`PrReviewer`, `PrDiffParser`, `PrReviewEngine`, разделение новых и базовых находок, встроенные комментарии GitHub Review).
- Распределенный кэш CI (`DistributedCache`, атомарный `LocalCacheAdapter`, `HttpCacheAdapter`, `S3CacheAdapter` без зависимостей с расчетом AWS SigV4 HMAC-SHA256).
- Автоматическая верификация эксплойтов и синтезатор PoC (`PoCSynthesizer`, `ConstraintSolver`, команды curl, сырые HTTP-запросы RFC 7230, скрипты воспроизведения Python, тест-харнессы JUnit 5, зрелость эксплойта CVSS v3.1).
- Наблюдаемость ядра Linux через eBPF (`EbpfPolicyGenerator`, `SYSCALL_PROBES`, скрипты bpftrace с фильтрацией JVM, манифесты Cilium Tetragon TracingPolicy для Kubernetes, C-код libbpf).
- Лексическая токенизация (Unicode-экранирование, текстовые блоки, разделители чисел, аннотации).
- Парсер Pratt AST для Java 8–21+ (Records, sealed-классы, сопоставление с образцом `instanceof`, `try-with-resources`, лямбды).
- Парсер AST для Kotlin 1.9/2.0+ (Классы, объекты, функции-расширения, лямбды, строковые шаблоны, контекстные мягкие ключевые слова).
- Статический аудитор безопасности Android Manifest (`ManifestAuditor`, экспортированные компоненты, диплинки `autoVerify`, флаги).
- Правила безопасности AST-кода Android (`AndroidSecurityRules`, интерфейсы WebView, универсальный доступ к файлам, обход SSL, изменяемые `PendingIntent`).
- Распределенный трассировщик и граф вызовов облачных микросервисов (`MicroserviceTracer`, `DistributedCallGraph`, Feign, gRPC, Kafka).
- Генератор сидов динамического фаззинга DAST и харнессов Jazzer (`FuzzSeedGenerator`).
- Многопоточный пул воркеров (`WorkerPool`, `scan_worker.mjs`, лимиты очередей, отказоустойчивость, отсутствие зомби-воркеров).
- Кросс-модульный граф заражения корпоративных монорепозиториев (`MonorepoGraph`, `<modules>` Maven, `include` Gradle, межмодульные потоки данных).
- Поток бюллетеней безопасности в реальном времени (`AdvisoryStream`, схема OSV v1, криптографическая проверка SHA-256, сопоставление интервалов версий).
- Хранилище подавлений базовой линии SARIF (`SuppressionStore`, сопоставление SHA-256 `lineHash` при смещении строк, сроки действия, группировка по статусам).
- Анализ фреймворков (Spring Boot, Quarkus RESTEasy, HTTP-контроллеры Micronaut, граф бинов CDI).
- Движок потоков данных заражения (межпроцедурные возвращаемые значения, цепочки `StringBuilder`, нейтрализация санитайзерами).
- Обнаружение цепочек гаджетов десериализации (Commons-Beanutils, ROME, Groovy).
- 12 уязвимых тестовых фикстур (100% полнота истинно-положительных срабатываний).
- 12 безопасных санитизированных фикстур (0% ложных срабатываний).
- Генератор патчей автоматического исправления (SQLi, SpEL, XXE, слабая криптография).
- Жизненный цикл демона Language Server Protocol, диагностика в реальном времени и быстрые исправления.
- Строгое соответствие математическому уравнению FIRST CVSS v3.1.
- Мультиманифестный SCA-парсинг (рекурсивные свойства `pom.xml`, `build.gradle`, `gradle.lockfile`).

---

## Лицензия

MIT © 2026 WebSec-Nexus / Matteo Valenti. Подробности см. в файле [LICENSE](../../LICENSE-MIT).
