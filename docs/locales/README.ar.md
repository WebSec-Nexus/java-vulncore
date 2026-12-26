# java-vulncore (التوثيق باللغة العربية)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore** هو محرك تدقيق واختبار أمان التطبيقات الثابت (SAST) وتحليل تكوين البرمجيات (SCA) على مستوى المؤسسات، بدون أي تبعيات تشغيل خارجية (Zero-Dependency) وبمعمارية ESM نقية لقواعد كود Java 8 حتى 21+ و Kotlin 1.9/2.0+. بُني من المبادئ الهندسية الأولى باستخدام محللات Pratt النحوية المخصصة لـ Java و Kotlin، ويشمل تدقيق التعديل البرمجي الديناميكي للبايت كود في وكلاء Apache Pinpoint و SkyWalking APM، والتحقق من التوقيع التشفيري لأرشيفات JAR، وإخفاء الأسرار في نطاقات التتبع، وتدقيق نقل المجمّع (`APM-SEC-001` إلى `APM-SEC-004`)، والتحقق من حقن خصائص الجلسة في محركات الاستعلام الموزعة Presto و Trino، وتضمين SQL للفهارس، ومصادقة المنسّق، ونفاد ذاكرة الاستعلامات (`TRINO-SEC-001` إلى `TRINO-SEC-004`)، والتحقق من حقن مرشحات الموضوعات الديناميكية في عملاء Eclipse Mosquitto و HiveMQ MQTT، واستنزاف طوابير الجلسات غير المتصلة الدائمة، وعناوين الوسطاء غير المشفرة، ومصادقة الحمولات (`MQTT-SEC-001` إلى `MQTT-SEC-004`)، وتدقيق حقن DAG الديناميكي والتنفيذ عن بُعد في Apache Airflow و Dagster (`DAG-SEC-001` إلى `DAG-SEC-004`)، وتدقيق ربط SQL الديناميكي وهجمات حجب الخدمة للذاكرة عبر المسح المتجهي في Apache Druid و ClickHouse JDBC (`OLAP-SEC-001` إلى `OLAP-SEC-004`)، وتدقيق عزل محلل النصوص البرمجي و ReDoS للتعبيرات النمطية في OpenSearch و Apache Lucene (`SEARCH-SEC-005` إلى `SEARCH-SEC-008`)، وتدقيق تسميم سجل المخططات وإلغاء التسلسل Avro في Apache Kafka Streams و Debezium CDC (`KAFKA-SEC-001` إلى `KAFKA-SEC-004`)، وتدقيق حقن SQL في معلمات المهام وتثبيت الدفعات في Spring Batch و Jakarta Batch (JSR 352) (`BATCH-SEC-001` إلى `BATCH-SEC-004`)، وتدقيق إصدار بيانات الاعتماد السحابية وتخطي مسار الأقسام في Apache Iceberg و Delta Lake (`LAKE-SEC-001` إلى `LAKE-SEC-004`)، وتدقيق حقن مرشحات التوجيه وتهريب الترويسات في Envoy و Spring Cloud Gateway (`GATEWAY-SEC-001` حتى `GATEWAY-SEC-004`)، والتحقق من مهلات الانتظار وتسريبات آلية الاسترجاع (Fallback) وحواجز العزل (Bulkhead) في Quarkus و Helidon MicroProfile Fault Tolerance (`FAULT-SEC-001` حتى `FAULT-SEC-004`)، وتدقيق طرد الأقفال الموزعة وحقن استعلامات OQL للذاكرة المؤقتة في Apache Geode و GemFire (`GEODE-SEC-001` حتى `GEODE-SEC-004`)، وتدقيق إلغاء تسلسل مخزن الحالة والعبث بنقاط التحقق في Apache Flink و Spark Streaming (`STREAM-SEC-001` حتى `STREAM-SEC-004`)، وتدقيق تسريب عناوين URL الموقعة مسبقًا وقوائم التحكم في الوصول غير الآمنة في MinIO و AWS S3 Java SDK (`S3-SEC-001` حتى `S3-SEC-004`)، والتحقق من الحبوب السامة (Poison Pill) وعواصف إعادة التشغيل في طوابير الرسائل الميتة (DLQ) لـ Apache Pulsar و RabbitMQ (`QUEUE-SEC-001` حتى `QUEUE-SEC-004`)، وتدقيق التلاعب بحالة سير العمل وحقن الإشارات في Temporal و Camunda BPMN (`WORKFLOW-SEC-001` حتى `WORKFLOW-SEC-004`)، والتحقق من تنفيذ التعليمات البرمجية عن بُعد والذاكرة المؤقتة غير المشفرة في شبكات البيانات Apache Ignite و Hazelcast IMDG (`IMDG-SEC-001` حتى `IMDG-SEC-004`)، وتدقيق حقن استعلامات الرسوم البيانية واجتياز المسارات اللانهائي في Neo4j و Apache TinkerPop Gremlin (`GRAPH-SEC-001` حتى `GRAPH-SEC-004`)، وتدقيق حقن المسارات الديناميكية والتلاعب بالترويسات في Apache Camel و Spring Integration (`CAMEL-SEC-001` حتى `CAMEL-SEC-004`)، والتحقق من تسريب رموز OIDC وهجمات إعادة التشغيل في Micronaut Security و Keycloak (`OIDC-SEC-001` حتى `OIDC-SEC-004`)، والتحقق من حقن استعلامات Lucene وتنفيذ التعليمات البرمجية عبر نصوص Painless في Apache Solr و Elasticsearch (`SOLR-SEC-001` حتى `SOLR-SEC-004`)، والتحقق من التلاعب بسجل اكتشاف الخدمات وهجمات MitM في Netflix Eureka و Spring Cloud Consul (`EUREKA-SEC-001` حتى `EUREKA-SEC-004`)، وتدقيق حقن الاسترجاع واستنزاف مجمعات الخيوط في قواطع الدائرة Resilience4j و Hystrix (`RESIL-SEC-001` حتى `RESIL-SEC-004`)، والتحقق من عزل محركات القوالب وحقن التعبيرات في Apache Velocity و FreeMarker (`TEMPLATE-SEC-001` حتى `TEMPLATE-SEC-004`)، والتحقق من إبطال الرموز وتسريبات النص الصريح في محرك HashiCorp Vault Java driver و Transit (`VAULT-SEC-001` حتى `VAULT-SEC-004`)، وتدقيق حقن CQL والمسح غير المقيد لمفاتيح الأقسام في Apache Cassandra و ScyllaDB (`CASS-SEC-001` حتى `CASS-SEC-004`)، والتحقق من اختطاف الجلسات وإلغاء تسلسل RememberMe في Apache Shiro و Spring Security (`SHIRO-SEC-001` حتى `SHIRO-SEC-004`)، وتدقيق توجيه رسائل AMQP وطوابير الرسائل الميتة في Apache Pulsar و RabbitMQ (`AMQP-SEC-001` حتى `AMQP-SEC-004`)، والتحقق من العبث بمستودعات المفاتيح Java KeyStore (JCE) و PKCS#12 (`KEYSTORE-SEC-001` حتى `KEYSTORE-SEC-004`)، والتحقق من التكرار اللانهائي للرسائل وهجمات حرمان الخدمة عبر الانعكاس في gRPC Java و Protobuf (`GRPC-SEC-001` حتى `GRPC-SEC-004`)، وتدقيق انكشاف مقاييس Prometheus واستخراج تفريغ الذاكرة في Spring Boot Actuator و Micrometer (`ACTUATOR-SEC-001` حتى `ACTUATOR-SEC-004`)، والتحقق من حالات السباق في الأقفال الموزعة وحقن الأوامر في Redis / Lettuce و Redisson (`REDIS-SEC-001` حتى `REDIS-SEC-004`)، والتحقق من تنفيذ التعليمات البرمجية عن بُعد ومرشحات التسلسل في Apache Dubbo و Hessian2 RPC (`DUBBO-SEC-001` حتى `DUBBO-SEC-004`)، وتدقيق عمق الاستعلامات وتوجيهات الاستبطان في GraphQL Java و Netflix DGS (`GRAPHQL-SEC-001` حتى `GRAPHQL-SEC-004`)، والتحقق من حقن SQL التفاعلي واستنفاد حوض الاتصالات في Spring Data R2DBC (`R2DBC-SEC-001` حتى `R2DBC-SEC-004`)، والتحقق من حقن سياق التتبع متعدد الترويسات B3 وتهريب السجلات في OpenZipkin Brave و Jaeger (`B3-SEC-001` حتى `B3-SEC-004`)، وتدقيق هجمات Rapid Reset على Java HTTP/2 و HTTP/3 (CVE-2023-44487) ومضاعفة التدفقات (`H2-SEC-001` حتى `H2-SEC-004`)، والتحقق من التكرار اللانهائي وقنابل المحلل في Jakarta JSON Processing (JSON-P) و JSON-B (`JSON-SEC-001` حتى `JSON-SEC-004`)، وتدقيق بيانات اعتماد السحابة وهجمات IMDSv1 SSRF واختطاف جلسات STS في AWS SDK v2 و Azure Identity (`CLOUD-SEC-001` حتى `CLOUD-SEC-004`)، والتحقق التشفيري من توقيعات Bouncy Castle OpenPGP المنفصلة (`PGP-SEC-001` حتى `PGP-SEC-004`)، وتدقيق تعقيم حدود واجهة Java الأصلية (JNI) وسلامة المؤشرات الخام (`JNI-SEC-001` حتى `JNI-SEC-004`)، والتحقق من إهمال Java Security Manager والانتقال إلى البنية الخالية من SM (`SM-MIG-001` حتى `SM-SEC-004`)، ومدقق أحداث OpenJDK Java Flight Recorder (JFR) المخصصة وتسريبات القياس عن بعد الحساسة (`JFR-SEC-001` حتى `JFR-SEC-004`)، ومدقق إثبات الحيازة عبر TLS المتبادل (MTLS PoP) وربط رموز DPoP لمؤسسات OIDC / OAuth 2.1 (`OAUTH-SEC-001` حتى `OAUTH-SEC-004`)، ومدقق أمان تصفير الأسرار الثابتة وتطهير كومة ذاكرة JVM الأصلية (`ZERO-SEC-001` حتى `ZERO-SEC-004`)، ومحلل تلوث سياق التتبع الموزع W3C TraceContext و Baggage لـ OpenTelemetry (`TRACE-SEC-001` حتى `TRACE-SEC-004`)، ومدقق أمان إعادة تشغيل تذاكر Enterprise Kerberos / SPNEGO واعتمادات GSS-API (`KERB-SEC-001` حتى `KERB-SEC-004`)، ومحقق تكامل موفري الأمان المخصصين وواجهات SPI لهندسة تشفير Java (JCA) (`JCA-SEC-001` حتى `JCA-SEC-004`)، والتحقق من هوية أعباء عمل Zero-Trust SPIFFE/SPIRE و mTLS SAN (`SPIFFE-SEC-001` حتى `SPIFFE-SEC-004`)، وكاشف تسريبات ذاكرة Netty ByteBuf خارج الذاكرة المكدسة (`NETTY-SEC-001` حتى `NETTY-SEC-004`)، وتدقيق عزل بيئة GraalVM Substrate VM Polyglot (`POLY-SEC-001` حتى `POLY-SEC-004`)، وتدقيق التخزين المؤقت المسبق AOT في Java 25 Project Leyden (`AOT-SEC-001` حتى `AOT-SEC-004`)، والتحقق من تدفقات الأمان التفاعلية لـ Jakarta REST و MicroProfile (`REAC-SEC-001` حتى `REAC-SEC-004`)، وتدقيق دورة حياة مفاتيح وحدات أمان الأجهزة (HSM) و SunPKCS11 (`HSM-SEC-001` حتى `HSM-SEC-004`)، وتدقيق إلغاء تسلسل نماذج الذكاء الاصطناعي AI/ML والذاكرة الممتدة (`AIML-SEC-001` حتى `AIML-SEC-004`)، والتحقق من التشفير ما بعد الكم (PQC) وفقًا لـ NIST FIPS 203/204/205 (`PQC-SEC-001` حتى `PQC-SEC-004`)، وجدار حماية التبعيات المستمر وتحليل إمكانية الوصول SBOM (`FW-SEC-001` حتى `FW-SEC-004`)، وتحليل سباق خيوط Project Loom الافتراضية والتزامن المهيكل (`LOOM-SEC-001` حتى `LOOM-SEC-004`)، ووصفات الأمان التلقائية في OpenRewrite (Jakarta EE و Spring Security 6 وتحديث التشفير والتسجيل ذي المعاملات و OWASP XXE)، وفحص واصفات صور GraalVM الأصلية وأمان ذاكرة Panama FFM / JNI في Java 22+، وشهادات VEX لـ CycloneDX v1.5 و SPDX v3.0 مع توقيعات in-toto DSSE Ed25519/ECDSA المشفرة، وتدقيق بيئة WebAssembly (.wasm) المعزولة وعزل قدرات WASI، وبوت مراجعة طلبات السحب CI/CD التلقائي مع تشخيص AST المضمن واقتراحات الإصلاح، ومجمع خيوط العمل متعدد الخيوط، ورسم بياني للتلوث عبر الوحدات في المستودعات الموحدة، وتتبع تدفق البيانات الملوثة للخدمات المصغرة السحابية (OpenFeign و gRPC و Kafka و RabbitMQ)، وتدقيق أمان AndroidManifest والمكونات، ومولد بذور DAST الفوضوي وحزم اختبار Jazzer، ومزامنة التخزين المؤقت CI السحابي S3/GCS SigV4، والتحقق من استغلال SAST مع توليد إثبات المفهوم PoC تلقائيًا (`curl` و Python و JUnit 5)، ومراقبة نواة Linux عبر eBPF وتوليد سياسات Cilium Tetragon، وتدفق إرشادات OSV المباشر مع اللقطات المشفرة دون اتصال، ومخزن استثناءات SARIF المقاوم لانزياح الأسطر، وانتشار التلوث بين الإجراءات لـ Spring MVC و Jakarta EE و Quarkus و Micronaut، وخادم بروتوكول اللغة (LSP v3.17)، ومولد حزم الإصلاح التلقائي.

```
[Node.js >= 18.0.0]  [بدون تبعيات خارجية (Zero-Dependency)]  [مطابق لـ OWASP Top 10 (2026)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[Flink & Spark Streaming]  [تخزين MinIO & AWS S3]  [طوابير Pulsar & RabbitMQ DLQ]
[Temporal & Camunda سير العمل]  [Ignite & Hazelcast IMDG]  [Neo4j & Gremlin رسم بياني]
[مدقق مسارات وترويسات Apache Camel]  [Micronaut & Keycloak OIDC]  [حقن استعلامات Solr & ES]
[محقق Netflix Eureka & Consul]  [قاطع الدائرة Resilience4j]  [حقن قوالب Velocity & FreeMarker]
[محقق HashiCorp Vault & Transit]  [مدقق استعلامات Cassandra CQL]  [مدقق جلسات Apache Shiro]
[مدقق Apache Pulsar و AMQP]  [كشف تلاعب KeyStore PKCS#12]  [مدقق هجمات gRPC Protobuf DoS]
[Spring Actuator & Micrometer]  [سباق أقفال وحقن Redis]  [إلغاء تسلسل Dubbo RPC]
[مدقق عمق استعلامات GraphQL]  [مدقق حقن R2DBC التفاعلي]  [تتبع Zipkin و Jaeger B3]
[مدقق HTTP/2 Rapid Reset]  [قنابل محلل Jakarta JSON]  [Cloud SDK IMDSv1 SSRF]
[محقق التشفير OpenPGP]  [سلامة حدود JNI]  [ترحيل SecurityManager]
[مدقق تسريبات القياس JFR]  [OAuth 2.1 DPoP و MTLS]  [مدقق تصفير الأسرار]
[تتبع موزع W3C]  [منع إعادة تشغيل Kerberos SPNEGO]  [تكامل موفري JCA]
[Zero-Trust SPIFFE/SPIRE]  [كاشف تسريب Netty ByteBuf]  [عزل GraalVM Polyglot]
[أمان تخزين AOT مؤقت Leyden]  [مدقق التدفقات التفاعلية]  [دورة حياة مفاتيح HSM PKCS#11]
[إلغاء تسلسل نماذج AI/ML]  [NIST FIPS 203/204 PQC]  [جدار حماية التبعيات ورسم VEX]
[خيوط Project Loom الافتراضية]  [وصفات أمان OpenRewrite]  [أمان ذاكرة Panama FFM و GraalVM]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [سياسة WebAssembly المعزولة]  [بوت مراجعة طلبات السحب PR]
[Kotlin 1.9/2.0+ AST]  [تدقيق Android Manifest]  [تتبع التلوث في الخدمات السحابية]
[مولد بذور اختبار DAST]  [تخزين مؤقت موزع S3/GCS]  [توليد PoC لإثبات الاستغلال]
[مراقبة نواة eBPF & Tetragon]  [Multi-Threaded Worker Pool]  [Cross-Module Taint Graph]
[تدفق نصائح الأمان OSV]  [مخزن استثناءات SARIF]  [LSP v3.17 Daemon]  [الترخيص: MIT]
[OASIS SARIF 2.1.0]  [محرك حساب FIRST CVSS v3.1]  [تخزين مؤقت دائم SHA-256 AST]
```

---

<details>
<summary><b>طوبولوجيا البنية الهندسية ومحرك النظام</b></summary>

```
كود مصدري Java و Kotlin / ملفات Android Manifest / ملفات البناء
        │
        ├── [1] التحليل المعجمي للتدفق (JavaLexer & KotlinLexer)
        │       ├─ التقسيم الرمزي (هروب Unicode، التعليقات التوضيحية، الكتل النصية """..."""، قوالب السلاسل النصية)
        │       └─ قواعد Kotlin الحديثة (الفئات، الواجهات، دوال التمديد، تعبيرات lambda، الكلمات المفتاحية السياقية)
        │
        ├── [2] إعادة البناء النحوي لـ AST (JavaAstParser & KotlinParser)
        │       ├─ محلل أولوية Pratt لـ Java 8–21+ (السجلات، الفئات المغلقة، مطابقة الأنماط instanceof)
        │       └─ عقد AST لـ Kotlin 1.9/2.0+ (دوال التمديد، فئات البيانات، تعبيرات When)
        │
        ├── [3] المسح المتزامن الموزع (WorkerPool & scan_worker.mjs)
        │       ├─ مجمع خيوط العمل متعدد الخيوط عبر node:worker_threads (--threads <N>)
        │       ├─ تنظيم طابور الدفعات، الإنهاء الخالي من العمليات المعلقة والتراجع التسلسلي
        │       └─ ذاكرة تخزين مؤقت تزايدية دائمة لـ AST بتجزئة SHA-256 (AstCache)
        │
        ├── [4] النظام الفرعي لأمان Android والواصفات (ManifestAuditor & AndroidSecurityRules)
        │       ├─ التدقيق الثابت لملف AndroidManifest.xml (المكونات المصدرة، الروابط العميقة autoVerify، الأعلام)
        │       ├─ أمان WebView (addJavascriptInterface، الوصول الشامل للملفات، تجاوز التحقق من SSL)
        │       └─ تدقيق التخزين والاتصال بين العمليات IPC (MODE_WORLD_READABLE، كائنات PendingIntent القابلة للتعديل)
        │
        ├── [5] النظام الفرعي للخدمات المصغرة السحابية (MicroserviceTracer & DistributedCallGraph)
        │       ├─ ربط واجهات Spring Cloud OpenFeign (@FeignClient -> @RestController)
        │       ├─ قوالب gRPC Protobuf ومعالجات الخدمات (extends ...ImplBase)
        │       ├─ تتبع ناقلات الرسائل المدفوعة بالأحداث (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ انتشار تدفق البيانات الملوثة الموزع عبر الخدمات (--microservices)
        │
        ├── [6] تحليل المستودعات الموحدة للمؤسسات وأطر العمل (MonorepoGraph & CallGraph)
        │       ├─ اكتشاف وحدات Maven <modules> و Gradle include (طوبولوجيا متعددة الوحدات)
        │       ├─ ربط رسم الاستدعاء عبر الوحدات وانتشار التلوث بين الوحدات
        │       ├─ رسم بياني لحزم حقن التبعيات CDI (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ وحدات تحكم Quarkus RESTEasy Reactive و Micronaut HTTP
        │       └─ تدقيق تكوين الانعكاس لصور GraalVM الأصلية (reflect-config.json)
        │
        ├── [7] محرك تحليل التلوث بين الإجراءات وسلاسل الأدوات (TaintEngine & GadgetChainAnalyzer)
        │       ├─ المصادر (@RequestParam, @PathVariable, @RequestBody, @RestQuery, @QueryValue)
        │       ├─ المصبات الحساسة (InitialContext, Runtime.exec, Statement.executeQuery, SpEL, URL, ZipEntry)
        │       ├─ استدلالات سلاسل أدوات إلغاء التسلسل (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ تتبع StringBuilder وانتشار متغيرات تدفق البيانات
        │       └─ فحوصات حدود التعقيم (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12 قاعدة أمان أساسية وقواعد Android (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell، إلغاء التسلسل، حقن الأوامر، SQLi، SpEL، SSRF، XXE، WebView، Intents...
        │
        ├── [9] مولد بذور اختبار DAST الفوضوي (FuzzSeedGenerator)
        │       ├─ توليد حزم اختبار Java الآلية لـ Jazzer (fuzzerTestOneInput)
        │       ├─ قواميس رموز AFL++ / LibFuzzer (.dict)
        │       └─ تخليق حمولات بذور الإدخال المخصصة للمصبات المكتشفة (--generate-seeds)
        │
        ├── [10] مدقق ثغرات سلسلة التوريد وتدفق الإرشادات المباشر (ScaEngine & AdvisoryStream)
        │       ├─ استبدال خصائص Maven pom.xml العودي وحل التبعيات
        │       ├─ محللات Gradle Groovy / Kotlin DSL و gradle.lockfile
        │       ├─ تدفق إرشادات OSV v1 / GHSA المباشر واللقطات التشفيرية دون اتصال بتجزئة SHA-256
        │       └─ الإثراء الديناميكي للنتائج ومقارن نطاقات إصدارات Maven
        │
        ├── [11] مخزن استثناءات الخط الأساسي SARIF والفرز (SuppressionStore)
        │       ├─ تخزين دائم للخط الأساسي (.sarif-suppressions.json)
        │       ├─ مقاومة انزياح المواقع عبر تجزئة الأسطر SHA-256 (lineHash)
        │       └─ حالات الفرز (accepted, false_positive, mitigated, under_review) وتواريخ الانتهاء
        │
        ├── [12] التخزين المؤقت السحابي الموزع لـ CI (DistributedCache)
        │       ├─ تخزين ذري محلي مع انتهاء الصلاحية TTL وطرد LRU (LocalCacheAdapter)
        │       ├─ عميل نقاط نهاية HTTP REST مع تفويض Bearer Token (HttpCacheAdapter)
        │       └─ AWS S3 و Google Cloud Storage مع توقيع SigV4 HMAC-SHA256 الأصلي (S3CacheAdapter)
        │
        ├── [13] التحقق من استغلال SAST ومولد إثبات المفهوم PoC (PoCSynthesizer & ConstraintSolver)
        │       ├─ محلل شروط مسار AST وقيود تدفق التحكم الرسمي
        │       ├─ أوامر curl الجاهزة للتشغيل وطلبات HTTP الخام وفق RFC 7230
        │       ├─ سكريبتات إعادة تشغيل مستقلة بلغة Python Requests (*_verify.py)
        │       └─ حزم اختبار استغلال JUnit 5 / SpringBootTest مستقلة لـ Java
        │
        ├── [14] مراقبة نواة Linux عبر eBPF ومحرك السياسات الديناميكية (EbpfPolicyGenerator)
        │       ├─ تعيين استدعاءات النظام: execve (حقن الأوامر)، openat (تخطي المسار)، connect (SSRF/JNDI)
        │       ├─ مجسات bpftrace مستقلة (.bt) مع تصفية عمليات JVM
        │       ├─ ملفات تعريف Cilium Tetragon Kubernetes TracingPolicy بصيغة YAML
        │       └─ كود C مستقل لـ libbpf / BCC (.bpf.c) مع مخرجات المخزن الحلقي
        │
        ├── [15] النظام الفرعي لتوثيق VEX المشفر (VexAttestation & in-toto DSSE)
        │       ├─ توليد CycloneDX v1.5 VEX و SPDX v3.0 JSON-LD
        │       ├─ تغليف بيانات in-toto Attestation Specification v1.0
        │       └─ ترميز DSSE PAE مع تواقيع Ed25519 و ECDSA P-256 الأصلية
        │
        ├── [16] مدقق سياسات بيئة WebAssembly المعزولة والثنائيات (WasmPolicyAuditor)
        │       ├─ فحص أقسام بايت كود WASM (أعداد LEB128، حدود الذاكرة الخطية، استيرادات WASI)
        │       ├─ قواعد AST لمضيف Java/Kotlin (ذاكرة غير مقيدة، هروب WASI، انعكاس/JNI، تحقق SHA-256)
        │       └─ توليد سياسات عزل قدرات WASI بأقل صلاحيات (JSON/YAML)
        │
        ├── [17] بوت مراجعة طلبات السحب CI/CD المستقل (PrReviewer & PrDiffParser)
        │       ├─ محلل فروقات Git الموحدة (الأسطر المضافة، إزاحات الكتل، مواضع الفروقات)
        │       ├─ مطابق الفروقات بالنتائج (فصل الثغرات المستحدثة عن الخط الأساسي السابق)
        │       └─ توليد مراجعات GitHub PR Review API مع تعليقات تشخيصية مضمنة واقتراحات الرقع
        │
        ├── [18] النظام الفرعي لخيوط Project Loom الافتراضية والتزامن المهيكل (VirtualThreadAnalyzer)
        │       ├─ مخاطر تثبيت الخيط الناقل في نطاقات synchronized (LOOM-SEC-001 / CWE-400)
        │       ├─ حالة ThreadLocal غير المقيدة وتسريب السياق تحت التزامن العالي (LOOM-SEC-002 / CWE-488)
        │       ├─ مخاطر الإلغاء التعاوني والمهل الزمنية في StructuredTaskScope (LOOM-SEC-003 / CWE-653)
        │       └─ الحالة المشتركة القابلة للتعديل وسباقات البيانات عبر مهام الخيوط الافتراضية (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] النظام الفرعي لإعادة الهيكلة الدلالية OpenRewrite (RecipeRunner & security_recipes.mjs)
        │       ├─ هجرة مساحات أسماء Jakarta EE (javax.* -> jakarta.*)
        │       ├─ تحديث Spring Security 6 (requestMatchers, lambda DSL)
        │       ├─ تحديث التشفير (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ تحديث التسجيل ذي المعاملات Log4j ومصانع OWASP XXE الآمنة
        │       └─ توليد Unified Diff (.patch)، التشغيل التجريبي dry-run وإعادة الهيكلة الآمنة في الموضع
        │
        ├── [20] النظام الفرعي لأمان الذاكرة الأصلية و GraalVM (NativeMemoryAuditor)
        │       ├─ تدقيق واصفات الانعكاس لصور GraalVM الأصلية (reflect-config.json / GRAAL-SEC-001)
        │       ├─ إعادة التفسير غير المقيد للذاكرة في Panama FFM (FFM-SEC-001 / CWE-119)
        │       ├─ الاستخدام بعد التحرير في نطاقات Panama FFM المقيدة وحساب المؤشرات (FFM-SEC-002 / CWE-416)
        │       └─ حدود المخازن المؤقتة غير المفحوصة في JNI القديم وتجاوز سعة الجسور الأصلية (JNI-SEC-001 / CWE-120)
        │
        ├── [21] النظام الفرعي لأمان نماذج التعلم العميق AI/ML (AimlModelAuditor)
        │       ├─ التحقق من إلغاء تسلسل النماذج وتحميل الأوزان (AIML-SEC-001 / CWE-502)
        │       ├─ تنفيذ المكتبات الديناميكية للمشغلات المخصصة (AIML-SEC-002 / CWE-829)
        │       ├─ جلب مستودعات النماذج عن بُعد وهجمات SSRF (AIML-SEC-003 / CWE-918)
        │       └─ أبعاد المصفوفات غير المقيدة واستنفاد الذاكرة (AIML-SEC-004 / CWE-400)
        │
        ├── [22] النظام الفرعي للتشفير ما بعد الكم وهجرة NIST FIPS (PqcValidator)
        │       ├─ التشفير الكلاسيكي غير المتماثل للمفاتيح العامة (RSA, ECDSA, ECDH) أمام خوارزمية Shor (PQC-SEC-001)
        │       ├─ استخدام معاملات المسودات ما قبل المعيارية (Kyber/Dilithium -> FIPS 203/204) (PQC-SEC-002)
        │       ├─ غياب آلية Dual-KEM الهجينة (X25519MLKEM768) في مصافحات TLS (PQC-SEC-003)
        │       ├─ مخاطر التفاوض على هجمات التخفيض الكمي (PQC-SEC-004)
        │       └─ مولد خطة الهجرة التلقائية (NIST FIPS 203 ML-KEM و FIPS 204 ML-DSA)
        │
        ├── [23] جدار حماية التبعيات المستمر ورسم إمكانية الوصول VEX (DependencyFirewall)
        │       ├─ ثغرات CVE الحرجة المعروفة القابلة للوصول في مسار الاستدعاء الثابت (FW-SEC-001 / CWE-1395)
        │       ├─ استغلال التشابه اللفظي للأسماء وحزم الأسماء الخبيثة (FW-SEC-002 / CWE-1104)
        │       ├─ تبعيات SNAPSHOT الديناميكية غير المثبتة والقابلة للتغيير (FW-SEC-003 / CWE-829)
        │       ├─ مرايا المستودعات غير الآمنة عبر HTTP بالنص الصريح (FW-SEC-004 / CWE-494)
        │       └─ إثراء مبررات VEX تلقائيًا بحالة (code_not_reachable)
        │
        ├── [24] مدقق التخزين المؤقت المسبق AOT في Project Leyden والتهيئة المسبقة (AotCacheVerifier)
        │       ├─ الأسرار القابلة للتعديل وبيانات الاعتماد المحفوظة في أرشيف الكومة الأصلي (AOT-SEC-001 / CWE-312)
        │       ├─ التهيئة المسبقة لبذور العشوائية غير الحتمية / PRNG في ذاكرة AOT (AOT-SEC-002 / CWE-330)
        │       ├─ التقاط حالة بيئة التشغيل الديناميكية في المهيئات الثابتة (AOT-SEC-003 / CWE-488)
        │       └─ تكوين ذاكرة Leyden AOT غير الآمن وغياب التحقق (AOT-SEC-004 / CWE-284)
        │
        ├── [25] مدقق تدفقات الأمان التفاعلية لـ Jakarta REST و MicroProfile (ReactiveStreamVerifier)
        │       ├─ التدفقات التفاعلية غير المقيدة / دون ضغط عكسي وهجمات SSE DoS (REAC-SEC-001 / CWE-400)
        │       ├─ انتشار السياق التفاعلي وتسريب هوية الأمان الأساسية (REAC-SEC-002 / CWE-488)
        │       ├─ ابتلاع الأخطاء التفاعلية والتجاوز الصامت لمرشحات الأمان (REAC-SEC-003 / CWE-391)
        │       └─ استقبال تدفقات ملوثة تفاعلية دون حدود للبيانات قيد المعالجة (REAC-SEC-004 / CWE-20)
        │
        ├── [26] مدقق دورة حياة المفاتيح الأصلية لوحدات HSM و SunPKCS11 (HsmKeyAuditor)
        │       ├─ انكشاف رقم PIN / كلمة مرور الفتحة بالنص الصريح في تكوين SunPKCS11 (HSM-SEC-001 / CWE-798)
        │       ├─ معالجة جلسات رموز PKCS#11 غير الآمنة وإعادة استخدام المقابض (HSM-SEC-002 / CWE-324)
        │       ├─ تعطيل وضع FIPS / خصائص المفاتيح غير الآمنة CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ تراجع Cloud HSM إلى مستودع مفاتيح برمجي عند فشل الرمز المادي (HSM-SEC-004 / CWE-326)
        │
        ├── [27] النظام الفرعي لهوية أعباء العمل Zero-Trust SPIFFE/SPIRE و mTLS SAN (SpiffeWorkloadVerifier)
        │       ├─ غياب SPIFFE ID / قبول SAN الشامل في TrustManagers المخصصة (SPIFFE-SEC-001 / CWE-295)
        │       ├─ تخزين بيانات اعتماد SVID مؤقتًا بشكل ثابت دون تدوير عبر مقبس Workload API (SPIFFE-SEC-002 / CWE-324)
        │       ├─ تجاوز فحص الجمهور في JWT-SVID وثغرات التحقق من التوقيع (SPIFFE-SEC-003 / CWE-287)
        │       └─ التراجع إلى النقل بالنص الصريح عند فشل قناة أعباء العمل (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] النظام الفرعي لتسريبات Netty ByteBuf خارج الكومة ومحلل الذاكرة (NettyLeakDetector)
        │       ├─ تسريبات مخازن ByteBuf الواردة غير المحررة في ChannelHandler (NETTY-SEC-001 / CWE-401)
        │       ├─ مستويات ResourceLeakDetector غير الآمنة في بيئة الإنتاج (NETTY-SEC-002 / CWE-489)
        │       ├─ التخصيص غير المقيد لمخازن ByteBuf المباشرة داخل الحلقات الساخنة (NETTY-SEC-003 / CWE-770)
        │       └─ مخاطر الاستخدام بعد التحرير والتحرير المزدوج في عد المراجع (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] النظام الفرعي لعزل سياق GraalVM Substrate VM Polyglot (PolyglotIsolationAuditor)
        │       ├─ الوصول الانعكاسي غير المقيد للمضيف عبر HostAccess.ALL (POLY-SEC-001 / CWE-269)
        │       ├─ صلاحيات الضيف المفرطة والوصول إلى الكود الأصلي والعمليات (POLY-SEC-002 / CWE-250)
        │       ├─ غياب قيود الموارد ومهل التنفيذ على سكريبتات الضيف (POLY-SEC-003 / CWE-400)
        │       └─ تسريب كائنات المضيف عالية الامتياز إلى روابط الضيف (POLY-SEC-004 / CWE-732)
        │
        ├── [30] النظام الفرعي للتتبع الموزع W3C TraceContext و Baggage (DistributedTraceAuditor)
        │       ├─ حقن ترويسات Baggage غير المعقمة وتقسيم السياق (TRACE-SEC-001 / CWE-113)
        │       ├─ هجمات DoS لـ ذاكرة وتعددية وسوم السمات غير المقتطعة (TRACE-SEC-002 / CWE-400)
        │       ├─ تسريب بيانات الاعتماد الحساسة ومعلومات PII في سمات النطاقات (TRACE-SEC-003 / CWE-532)
        │       └─ انتحال وتزوير traceparent الوارد دون تحقق (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] النظام الفرعي لمنع إعادة تشغيل تذاكر Kerberos / SPNEGO (KerberosGssAuditor)
        │       ├─ تعطيل ذاكرة التخزين المؤقت للإعادة وإعادة تشغيل تذاكر Kerberos (KERB-SEC-001 / CWE-294)
        │       ├─ غياب المصادقة المتبادلة وانتحال خدمات SPNEGO (KERB-SEC-002 / CWE-287)
        │       ├─ مخاطر تفويض وتمرير بيانات الاعتماد غير المقيدة (KERB-SEC-003 / CWE-272)
        │       └─ خوارزميات التشفير الضعيفة والمدد المفرطة لصلاحية التذاكر في krb5.conf (KERB-SEC-004 / CWE-326)
        │
        ├── [32] النظام الفرعي لسلامة موفري أمان JCA المخصصين (JcaProviderVerifier)
        │       ├─ اختطاف المرتبة الأولى عبر موفري أمان مخصصين غير موثقين (JCA-SEC-001 / CWE-327)
        │       ├─ غياب توقيع كود JAR وفحوصات شهادة CodeSource (JCA-SEC-002 / CWE-347)
        │       ├─ مقارنة البايتات المعرضة لقنوات التوقيت الجانبية في محركات SPI (JCA-SEC-003 / CWE-208)
        │       └─ توليد غير آمن لـ Nonce / IV وحالة ثابتة في CipherSpi (JCA-SEC-004 / CWE-330)
        │
        ├── [33] النظام الفرعي للقياس عن بعد لـ Java Flight Recorder (JFR) (JfrEventAuditor)
        │       ├─ تسريب بيانات الاعتماد الحساسة و PII في أحداث JFR المخصصة (JFR-SEC-001 / CWE-532)
        │       ├─ تخصيص مخازن الأحداث غير المقيدة وهجمات DoS للأداء (JFR-SEC-002 / CWE-400)
        │       ├─ مشغلات تسجيل الرحلة عبر JMX عن بُعد غير المصادق عليها (JFR-SEC-003 / CWE-306)
        │       └─ ملفات تكوين JFC غير الآمنة وتفريغ البيانات القابل للقراءة للجميع (JFR-SEC-004 / CWE-200)
        │
        ├── [34] النظام الفرعي لـ OAuth 2.1 DPoP و MTLS PoP للمؤسسات (DpopMtlsAuditor)
        │       ├─ غياب ربط الرمز وقبول Bearer في نقاط نهاية DPoP (OAUTH-SEC-001 / CWE-287)
        │       ├─ ثغرات إعادة إثبات DPoP وعيوب فحص بصمة JTI (OAUTH-SEC-002 / CWE-294)
        │       ├─ حقن رمز التفويض وتكوينات PKCE غير الآمنة (OAUTH-SEC-003 / CWE-384)
        │       └─ تدفق بيانات اعتماد العميل غير الآمن والنقل غير المشفر (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] النظام الفرعي لتصفير الأسرار الثابتة وتطهير الكومة (SecretZeroizationVerifier)
        │       ├─ استخدام String غير القابل للتعديل لمفاتيح التشفير وكلمات المرور (ZERO-SEC-001 / CWE-244)
        │       ├─ غياب التصفير الصريح عبر Arrays.fill في كتل finally (ZERO-SEC-002 / CWE-14)
        │       ├─ استمرار بقاء مصفوفات الأسرار الثابتة والمفردة طوال وقت التشغيل (ZERO-SEC-003 / CWE-244)
        │       └─ التحويل لسلاسل نصية والتسجيل غير الآمن لمصفوفات الأسرار (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] النظام الفرعي للتشفير OpenPGP والتوقيعات المنفصلة المدرعة (OpenPgpVerifier)
        │       ├─ حالة انتهاء صلاحية المفاتيح الفرعية للتوقيع وإلغائها دون تحقق (PGP-SEC-001 / CWE-295)
        │       ├─ خوارزميات التجزئة الضعيفة MD5 / SHA-1 في تواقيع PGP (PGP-SEC-002 / CWE-328)
        │       ├─ غياب التحقق من سلامة بصمة المفتاح الرئيسي (PGP-SEC-003 / CWE-347)
        │       └─ تدفقات نصوص ASCII المدرعة غير المفحوصة وتهريب الحدود (PGP-SEC-004 / CWE-20)
        │
        ├── [37] النظام الفرعي لأمان حدود واجهة Java الأصلية (JNI) (JniBoundaryAuditor)
        │       ├─ حسابات الإزاحة والطول غير المتحقق منها في حدود JNI (JNI-SEC-001 / CWE-129)
        │       ├─ غياب تحرير المخازن المؤقتة الحرجة لـ JNI المسبب لتسريبات الذاكرة الأصلية (JNI-SEC-002 / CWE-401)
        │       ├─ حالة استثناء JNI غير المفحوصة قبل العودة للوضع المدار (JNI-SEC-003 / CWE-703)
        │       └─ تحميل المكتبات المشتركة غير الموثوقة واختطاف DLL/SO (JNI-SEC-004 / CWE-426)
        │
        ├── [38] النظام الفرعي لإهمال Java Security Manager والبنية الحديثة (SecurityManagerAuditor)
        │       ├─ استدعاءات SecurityManager و doPrivileged المهملة (SM-MIG-001 / CWE-477)
        │       ├─ تصعيد الامتيازات والتجاوز في SecurityManager المخصص (SM-SEC-002 / CWE-269)
        │       ├─ قصور SM الداخلي دون عزل حاويات نظام التشغيل (SM-SEC-003 / CWE-693)
        │       └─ توليد وصفات التحديث المؤتمتة لـ OpenRewrite (SM-SEC-004 / CWE-16)
        │
        ├── [39] النظام الفرعي لـ Java HTTP/2 و HTTP/3 Rapid Reset (Http2SecurityAuditor)
        │       ├─ ثغرة فيضان إلغاء التدفقات Rapid Reset (H2-SEC-001 / CWE-400)
        │       ├─ هجمات DoS عبر تخصيص تدفقات HTTP/2 المتزامنة دون قيود (H2-SEC-002 / CWE-770)
        │       ├─ قنبلة ذاكرة فك ضغط جدول ترويسات HPACK (H2-SEC-003 / CWE-400)
        │       └─ ثغرة فيضان إطارات CONTINUATION (H2-SEC-004 / CWE-400)
        │
        ├── [40] النظام الفرعي لمعالجة Jakarta JSON وقنابل المحلل (JsonParserAuditor)
        │       ├─ استنزاف المكدس عبر إلغاء التسلسل المتكرر غير المقيد لـ JSON (JSON-SEC-001 / CWE-674)
        │       ├─ غياب حدود حجم المستند في StreamReadConstraints (JSON-SEC-002 / CWE-770)
        │       ├─ تجاوز إلغاء تسلسل الأنواع متعددة الأشكال غير الآمن (JSON-SEC-003 / CWE-502)
        │       └─ استنزاف المعالج عبر مقاييس BigDecimal/BigInteger غير المقيدة (JSON-SEC-004 / CWE-400)
        │
        ├── [41] النظام الفرعي لأمان Cloud SDK وبيانات الاعتماد (CloudCredentialAuditor)
        │       ├─ التراجع إلى AWS EC2 IMDSv1 والوصول المتساهل لبيانات تعريف المثيل (CLOUD-SEC-001 / CWE-918)
        │       ├─ غياب ExternalId في مصادقة AWS STS AssumeRole (CLOUD-SEC-002 / CWE-287)
        │       ├─ استمرار بيانات الاعتماد السحابية المؤقتة الثابتة ومخاطر الاختطاف (CLOUD-SEC-003 / CWE-200)
        │       └─ سلسلة موفري بيانات الاعتماد الافتراضية المتساهلة في الإنتاج (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] النظام الفرعي لـ GraphQL و Netflix DGS (GraphqlSecurityAuditor)
        │       ├─ استنفاد الموارد عبر عمق وتعقيد الاستعلام غير المقيد (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ تمكين استبطان GraphQL في بيئة الإنتاج (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ التكرار الدائري للأجزاء وهجمات DoS لدفعات DataLoader غير المقيدة (GRAPHQL-SEC-003 / CWE-674)
        │       └─ غياب توجيه تفويض مستوى الحقل في المعدّلات (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] النظام الفرعي لقواعد البيانات العلائقية التفاعلية R2DBC (R2dbcSecurityVerifier)
        │       ├─ حقن SQL التفاعلي عبر الدمج الخام في DatabaseClient (R2DBC-SEC-001 / CWE-89)
        │       ├─ هجمات DoS عبر استقبال تدفق المؤشر التفاعلي غير المقيد (R2DBC-SEC-002 / CWE-400)
        │       ├─ تحجيم حوض الاتصال غير المقيد والجمود أثناء الاستحواذ (R2DBC-SEC-003 / CWE-400)
        │       └─ غياب التراجع عن المعاملة عند ابتلاع الأخطاء التفاعلية (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] النظام الفرعي للتتبع الموزع Zipkin و Jaeger B3 (B3TraceVerifier)
        │       ├─ حقن ترويسات CRLF وتهريب سياق التتبع في B3 (B3-SEC-001 / CWE-113)
        │       ├─ تزوير السجلات الموزعة عبر معرف تتبع غير موثوق في MDC (B3-SEC-002 / CWE-117)
        │       ├─ نقل HTTP بالنص الصريح / UDP غير الآمن لمصدّري النطاقات (B3-SEC-003 / CWE-319)
        │       └─ انتحال سياق تتبع B3 الوارد وتجاوز الثقة (B3-SEC-004 / CWE-290)
        │
        ├── [45] النظام الفرعي لـ Apache Pulsar و RabbitMQ AMQP (AmqpSecurityAuditor)
        │       ├─ حقن مفتاح التوجيه الديناميكي في AMQP / Pulsar (AMQP-SEC-001 / CWE-940)
        │       ├─ حلقة الحبوب السامة اللانهائية في طابور الرسائل الميتة غير المؤكد (AMQP-SEC-002 / CWE-835)
        │       ├─ غياب التشفير الشامل للحمولة في المراسلة متعددة المستأجرين (AMQP-SEC-003 / CWE-311)
        │       └─ التراجع إلى اتصال وسيط AMQP / Pulsar بالنص الصريح (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] النظام الفرعي لـ KeyStore PKCS#12 و JCE (KeystoreSecurityVerifier)
        │       ├─ خوارزمية تشفير ضعيفة معتمدة على كلمة المرور في KeyStore القديم (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ غياب التحقق من سلامة MAC / كلمة المرور في مخزن PKCS#12 (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ كلمة مرور KeyStore / المفتاح الخاص المضمنة ثابتة في المُنشئ (KEYSTORE-SEC-003 / CWE-798)
        │       └─ مثيل KeyStore.PasswordProtection غير المغلق أو غير المصفّر (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] النظام الفرعي لحرمان الخدمة DoS في gRPC Java و Protobuf (GrpcSecurityVerifier)
        │       ├─ الحجم الأقصى غير المقيد للرسائل الواردة في خادم/عميل gRPC (GRPC-SEC-001 / CWE-400)
        │       ├─ تمكين انعكاس خادم gRPC في ملف تعريف الإنتاج (GRPC-SEC-002 / CWE-200)
        │       ├─ غياب انتشار سياق المهلة / الموعد النهائي لكل استدعاء RPC (GRPC-SEC-003 / CWE-400)
        │       └─ حقن ترويسات بيانات gRPC الوصفية غير المتحقق منها وتقسيم الترويسات (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] النظام الفرعي لأمان Envoy و Spring Cloud Gateway (GatewaySecurityAuditor)
        │       ├─ حقن عناوين URI الديناميكية للمسارات وقواعد إعادة الكتابة (GATEWAY-SEC-001 / CWE-94)
        │       ├─ تهريب ترويسات HTTP بين القفزات (Hop-by-Hop) و X-Forwarded-* غير الموثوقة (GATEWAY-SEC-002 / CWE-444)
        │       ├─ غياب مرشح RequestRateLimiter واستنزاف الخوادم الخلفية (GATEWAY-SEC-003 / CWE-400)
        │       └─ مصادر CORS الشاملة مع الاعتمادات وعكس ترويسة Origin (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] النظام الفرعي لـ MicroProfile Fault Tolerance (FaultToleranceVerifier)
        │       ├─ غياب أهداف @Fallback وتسريب الاستثناءات الخام (FAULT-SEC-001 / CWE-755)
        │       ├─ استنفاد طابور انتظار حواجز العزل Bulkhead لمجمعات الخيوط (FAULT-SEC-002 / CWE-400)
        │       ├─ حلقات @Retry اللانهائية وغياب abortOn في مسارات المصادقة (FAULT-SEC-003 / CWE-390)
        │       └─ حقن أسماء CircuitBreaker وتضخم تعددية وسوم القياس عن بعد (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] النظام الفرعي لأمان Apache Geode و GemFire (GeodeSecurityAuditor)
        │       ├─ حقن استعلامات OQL عبر الدمج النصي المباشر (GEODE-SEC-001 / CWE-89)
        │       ├─ انكشاف وحدة إدارة JMX بدون مصادقة (GEODE-SEC-002 / CWE-306)
        │       ├─ غياب تشفير SSL/TLS أثناء النقل بين المحددات والأقران (GEODE-SEC-003 / CWE-319)
        │       └─ عقود إيجار الأقفال الموزعة غير المقيدة بدون مؤقت مراقبة (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] النظام الفرعي لـ Apache Kafka Streams و Debezium CDC (KafkaStreamAuditor)
        │       ├─ تسميم سجل المخططات غير الموثوق وإلغاء التسلسل Avro (KAFKA-SEC-001 / CWE-502)
        │       ├─ غياب مصادقة mTLS / SASL على الوسطاء وسجل المخططات (KAFKA-SEC-002 / CWE-306)
        │       ├─ انكشاف موضوعات changelog لمخزن الحالة كنص عادي (KAFKA-SEC-003 / CWE-312)
        │       └─ استنزاف موارد مخازن حالة RocksDB والاحتفاظ بالنوافذ (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] النظام الفرعي لـ Spring Batch و Jakarta Batch (BatchSecurityAuditor)
        │       ├─ الربط الديناميكي لمعلمات المهام في استعلامات SQL / ItemReader (BATCH-SEC-001 / CWE-89)
        │       ├─ غياب فترات تثبيت الدفعات أو حدود skip / retry غير المحدودة (BATCH-SEC-002 / CWE-400)
        │       ├─ استمرار بيانات الاعتماد غير المشفرة في سياق التنفيذ (BATCH-SEC-003 / CWE-312)
        │       └─ نقاط نهاية تشغيل مهام الدفعات عن بعد غير المصادق عليها (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] النظام الفرعي لـ Apache Iceberg و Delta Lake (LakeTableAuditor)
        │       ├─ تسريب بيانات الاعتماد السحابية الثابتة في بيانات تعريف الجدول (LAKE-SEC-001 / CWE-798)
        │       ├─ تجاوز موقع الجدول غير المعتمد / تخطي مسار الأقسام (LAKE-SEC-002 / CWE-22)
        │       ├─ فهارس HTTP REST غير المشفرة وتعطيل إصدار الرموز (LAKE-SEC-003 / CWE-306)
        │       └─ استعلامات السفر عبر الزمن غير المقيدة ونفاد ذاكرة المشغل OOM (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] النظام الفرعي لتنسيق Apache Airflow و Dagster (DagSecurityAuditor)
        │       ├─ حقن تكوين تشغيل DAG الديناميكي غير المتحقق منه (DAG-SEC-001 / CWE-94)
        │       ├─ واجهات API التجريبية المهملة ونقل الرموز بالنص الصريح (DAG-SEC-002 / CWE-319)
        │       ├─ إلغاء تسلسل متغيرات XCom غير الموثوقة في مثيلات المهام (DAG-SEC-003 / CWE-502)
        │       └─ استنفاد مجمع خيوط إطلاق دفعات DAG غير المقيدة (DAG-SEC-004 / CWE-400)
        │
        ├── [55] النظام الفرعي لـ OLAP في Apache Druid و ClickHouse (OlapSecurityAuditor)
        │       ├─ ربط سلاسل SQL الديناميكية ومواصفات الإدخال غير المتحقق منها (OLAP-SEC-001 / CWE-89)
        │       ├─ أحجام دفعات الاستعلامات المتجهية غير المحدودة ومسح الشرائح غير المقسم (OLAP-SEC-002 / CWE-400)
        │       ├─ انكشاف منسق Druid الأصلي غير المصادق عليه (OLAP-SEC-003 / CWE-306)
        │       └─ نقل ClickHouse الأصلي عبر TCP بالنص الصريح (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] النظام الفرعي لمحللات النصوص OpenSearch و Apache Lucene (TokenizerSecurityAuditor)
        │       ├─ ثغرات ReDoS التراجعية الكارثية متعددة الحدود في PatternTokenizers المخصصة (SEARCH-SEC-005 / CWE-1333)
        │       ├─ تخصيصات مخازن مصفوفات البايت غير المقيدة في TokenFilters (SEARCH-SEC-006 / CWE-789)
        │       ├─ هروب تحميل فئات الملحقات المخصصة من Java Security Manager (SEARCH-SEC-007 / CWE-94)
        │       └─ عقدة منسق البحث غير المصادق عليها والنقل غير المشفر (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] النظام الفرعي لمراقبة الأداء APM في Apache Pinpoint و SkyWalking (ApmSecurityAuditor)
        │       ├─ التعديل الديناميكي غير المتحقق منه للبايت كود والحقن في Bootstrap (APM-SEC-001 / CWE-94)
        │       ├─ غياب التحقق من التوقيع التشفيري لأرشيفات وكلاء JAR المرفقة (APM-SEC-002 / CWE-345)
        │       ├─ تسريب ترويسات HTTP الحساسة ومعاملات SQL في نطاقات التتبع (APM-SEC-003 / CWE-532)
        │       └─ نقاط نهاية المجمّع gRPC/REST غير المصادق عليها وغياب TLS (APM-SEC-004 / CWE-319)
        │
        ├── [58] النظام الفرعي للاستعلام الموزع Presto و Trino (TrinoSecurityVerifier)
        │       ├─ حقن خصائص الجلسة غير المتحقق منه متجاوزًا تفويض الفهرس (TRINO-SEC-001 / CWE-285)
        │       ├─ حقن التضمين النصي لـ SQL للفهرس والمخطط الخام (TRINO-SEC-002 / CWE-89)
        │       ├─ نقاط نهاية HTTP الأصلية للمنسق غير المصادق عليها (TRINO-SEC-003 / CWE-306)
        │       └─ نفاد ذاكرة العنقود OOM عبر تفريغ ذاكرة الاستعلام إلى القرص دون قيود (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] النظام الفرعي لبروتوكول MQTT في Eclipse Mosquitto و HiveMQ (MqttSecurityVerifier)
        │       ├─ حقن مرشحات موضوعات MQTT الديناميكية والرموز البديلة غير المتحقق منها (MQTT-SEC-001 / CWE-940)
        │       ├─ استنزاف ذاكرة طابور الجلسات غير المتصلة الدائمة عبر cleanSession=false (MQTT-SEC-002 / CWE-400)
        │       ├─ اتصالات الوسيط غير المشفرة بالنص الصريح عبر tcp:// والمنفذ 1883 (MQTT-SEC-003 / CWE-319)
        │       └─ غياب توقيع / مصادقة الحمولة في الوسطاء متعددي المستأجرين (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] خادم IDE والإصلاح التلقائي
        │       ├─ خادم بروتوكول اللغة (LSP v3.17) عبر Stdio (LspServer)
        │       ├─ إجراءات الإصلاح السريع التفاعلية لـ IntelliJ و VS Code و Eclipse
        │       └─ مولد الفروقات الموحدة (.patch) والإصلاح في الموضع (PatchGenerator)
        │
        └── [61] القياس عن بعد والتقارير الأمنية
                ├─ جدول ANSI تنفيذي للطرفية (ConsoleReporter)
                ├─ تقارير OASIS SARIF v2.1.0 مع بيانات القمع الوصفية (SarifReporter)
                ├─ تقارير JSON منظمة قابلة للقراءة آليًا (JsonReporter)
                ├─ ملخص تنفيذي بصيغة Markdown (MarkdownReporter)
                └─ محرك حساب درجات FIRST CVSS v3.1 الرياضي (CvssCalculator)
```

### تحليل تفصيلي للمحرك والبنية الهندسية

- **مدقق أدوات البايت كود وحقن الفئات لوكلاء APM في Apache Pinpoint & SkyWalking (`ApmSecurityAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات وكلاء Java عبر Apache Pinpoint و Apache SkyWalking وأدوات ByteBuddy `AgentBuilder` و `ClassFileTransformer`. يكتشف حقن البايت كود الديناميكي غير المتحقق منه وتحويلات محمل فئات التمهيد (`APM-SEC-001`)، وغياب فحوصات التوقيع التشفيري لملفات JAR عند إرفاق أرشيفات وكلاء Java ديناميكيًا (`APM-SEC-002`)، والتقاط ترويسات HTTP الحساسة (`Authorization` و `Cookie` و `X-Api-Key`) أو بيانات الاعتماد الخام أو معاملات SQL غير المقنّعة داخل نطاقات التتبع الموزع (`APM-SEC-003`)، ونقاط نهاية مجمّع APM غير المصادق عليها عبر gRPC/REST بالنص الصريح (`APM-SEC-004`).
- **محقق حقن خصائص الجلسة والهروب من الفهارس لمحرك الاستعلام الموزع Presto & Trino (`TrinoSecurityVerifier`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات محرك الاستعلام عبر منشئي `ClientSession` في Trino/Presto وبرامج تشغيل JDBC وملف `config.properties` للمنسق. يكتشف تمرير مدخلات المستخدم غير المصادق عليها إلى خصائص الجلسة أو عبارات `SET SESSION` مما يتيح تجاوز التفويض (`TRINO-SEC-001`)، واستيفاء سلاسل فهارس ومخططات SQL الخام (`TRINO-SEC-002`)، ونقاط نهاية HTTP الأصلية للمنسق غير المصادق عليها التي تفتقر إلى TLS أو OAuth2 أو Kerberos (`TRINO-SEC-003`)، وحدود ذاكرة الاستعلام غير المقيدة (`query.max-memory` و `query.max-memory-per-node`) التي تسبب انهيارات OOM شاملة للعنقود عند التفريغ للقرص (`TRINO-SEC-004`).
- **محقق اختطاف جلسات الوسيط وحقن الحمولات لعملاء MQTT في Eclipse Mosquitto & HiveMQ (`MqttSecurityVerifier`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات وسطاء MQTT عبر Eclipse Paho (`MqttClient` و `MqttAsyncClient`) و HiveMQ MQTT Java Client وملفات `mosquitto.conf` و `hivemq.xml`. يكتشف الحقن الديناميكي لمرشحات الموضوعات ذات أحرف البدل (`#`/`+`) (`MQTT-SEC-001`)، واختطاف الجلسات الدائمة واستنزاف ذاكرة طوابير عدم الاتصال بالوسيط عبر `cleanSession=false` (`MQTT-SEC-002`)، واتصالات الوسيط غير المشفرة بالنص الصريح عبر `tcp://` على المنفذ 1883 (`MQTT-SEC-003`)، وغياب التوقيعات أو رموز مصادقة الرسائل MAC لحمولات الرسائل عبر شبكات MQTT متعددة المستأجرين (`MQTT-SEC-004`).
- **مدقق حقن DAG الديناميكي والتنفيذ عن بُعد في Apache Airflow & Dagster (`DagSecurityAuditor`)**:
  يقوم بإجراء تدقيق أمان لـ AST الثابت والتكوينات عبر واجهات برمجة تطبيقات Apache Airflow Java SDK / REST API وعملاء Dagster Java. يكتشف حقن تكوين تشغيل DAG الديناميكي غير المصادق عليه في `triggerDagRun` و `createDagRun` و `DagRun.conf` و `executeRun` و `runConfigData` (`DAG-SEC-001`)، واستخدام واجهات برمجة التطبيقات التجريبية المهملة (`/api/experimental/`)، ومخططات نقل بروتوكول HTTP غير المشفرة وخلفيات المصادقة المعطلة (`DAG-SEC-002`)، وإلغاء تسلسل متغيرات XCom غير الموثوقة مع `enable_xcom_pickling=true` أو استهلاك `ObjectInputStream` غير المدقق (`DAG-SEC-003`)، وحلقات إطلاق دفعات DAG غير المقيدة دون تحديد للمعدل (`DAG-SEC-004`).
- **مدقق ربط SQL الديناميكي وهجمات DoS للذاكرة عبر المسح المتجهي في Apache Druid & ClickHouse JDBC (`OlapSecurityAuditor`)**:
  يقوم بإجراء تدقيق أمان لـ AST الثابت وتكوينات OLAP لمحركات Apache Druid SQL وبرامج تشغيل ClickHouse JDBC. يكتشف ربط سلاسل استعلامات SQL الديناميكية واستيفاء مواصفات الإدخال غير المصادق عليها في `druidClient.query()` و `SqlQuerySpec` و `ClickHouseStatement.executeQuery()` و `ClickHouseClient.read()` (`OLAP-SEC-001`)، وأحجام دفعات الاستعلامات المتجهية غير المحدودة والمسح غير المقسم للشرائح الذي يفتقر لعبارات `LIMIT` أو يتجاوز حدود الذاكرة (`batchSize > 100000` و `maxRowsInMemory > 500000` و `statement.setMaxRows(Integer.MAX_VALUE)`) مسببًا انهيارات نفاد الذاكرة OOM (`OLAP-SEC-002`)، ووحدات تحكم Druid coordinator/overlord الأصلية غير المصادق عليها مع `NoopEscalator` أو سلاسل مصادقة فارغة (`OLAP-SEC-003`)، وغياب تشفير TLS على منافذ ClickHouse الأصلية (8123/9000 مع `ssl=false`) (`OLAP-SEC-004`).
- **مدقق عزل محلل النصوص البرمجي و ReDoS للتعبيرات النمطية في OpenSearch & Apache Lucene (`TokenizerSecurityAuditor`)**:
  يقوم بإجراء تدقيق أمان لـ AST الثابت لمحللات نصوص OpenSearch/Lucene وتكوينات الملحقات. يكتشف ثغرات ReDoS التراجعية الكارثية في محللات التعبيرات النمطية ومرشحات الأنماط ذات المحددات المتداخلة (`(a+)+` و `([a-zA-Z]+)*` و `(x|y+)+`) (`SEARCH-SEC-005`)، وتخصيصات مصفوفات البايت غير المقيدة واستدعاءات `termAtt.resizeBuffer()` غير المحدودة في تطبيقات `TokenFilter` أو `CharTokenizer` المخصصة (`SEARCH-SEC-006`)، والهروب من بيئة عزل تحميل فئات الملحقات المخصصة متجاوزًا حواجز أمان OpenSearch Java Security Manager (`AccessController.doPrivileged` و `URLClassLoader`) (`SEARCH-SEC-007`)، والاتصالات غير المصادق عليها لمنسقي نقل مجموعات OpenSearch (`plugins.security.disabled: true` و `plugins.security.ssl.transport.enabled: false`) (`SEARCH-SEC-008`).
- **مدقق تسميم Schema Registry وإلغاء تسلسل Avro غير الآمن في Apache Kafka Streams & Debezium CDC (`KafkaStreamAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات المراسلة عبر Apache Kafka Streams (`Topology` و `StreamsBuilder` و `KStream`) وموصلات Debezium CDC وعملاء Confluent Schema Registry. يكتشف إلغاء التسلسل الانعكاسي غير الموثوق لـ Avro أو Protobuf أو JSON Schema عند ضبط `specific.avro.reader=false` بما يسمح باستبدال المخططات ديناميكيًا أو هجمات أدوات إلغاء التسلسل (`KAFKA-SEC-001`)، وغياب أمان النقل عبر mTLS / SASL_SCRAM للوسيط و Schema Registry (`security.protocol=PLAINTEXT` وروابط Schema Registry غير المشفرة `http://` وتعطيل التحقق من اسم المضيف) (`KAFKA-SEC-002`)، وتخزين الرموز الحساسة أو كلمات المرور أو بيانات الدفع أو معلومات الهوية الشخصية PII داخل مخازن حالة Kafka Streams مع موضوعات changelog النصية الافتراضية (`KAFKA-SEC-003`)، ومخازن حالة RocksDB/المعالج غير المقيدة بحدود ذاكرة أو مع احتفاظ غير محدود عبر `TimeWindows.ofSizeWithNoGrace()` (`KAFKA-SEC-004`).
- **مدقق حقن SQL في معاملات المهام والالتزامات الجزئية في Spring Batch & Jakarta Batch (JSR 352) (`BatchSecurityAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات XML/properties عبر Spring Batch (`JobBuilder` و `StepBuilder` و `ItemReader`) و Jakarta Batch (`JobOperator`). يكتشف دمج سلاسل استعلامات SQL الديناميكية أو استيفائها في `JdbcCursorItemReader` و `JdbcPagingItemReader` و `JpaPagingItemReader` و `SqlPagingQueryProvider` مع غياب علامات الربط المعلمية (`?` و `:param`) و `PreparedStatementSetter` (`BATCH-SEC-001`)، وفترات التزام الدفعات غير الصالحة أو غير المقيدة (`chunk(0)` و `chunk(Integer.MAX_VALUE)`) وحدود التخطي/إعادة المحاولة `skipLimit` / `retryLimit` غير المقيدة عند استثناءات التفويض الأمني (`BATCH-SEC-002`)، وحفظ كلمات المرور أو مفاتيح API بالنص الصريح داخل `ExecutionContext` أو `JobParameters` وتخزينها في جداول بيانات الدفعات الوصفية (`BATCH-SEC-003`)، ونقاط نهاية REST غير المصادق عليها التي تشغّل مهام الدفعات دون فحوصات الأدوار `@PreAuthorize` أو `@Secured` (`BATCH-SEC-004`).
- **مدقق تمرير بيانات الاعتماد واجتياز مسارات الأقسام لتنسيقات جداول JVM في Apache Iceberg & Delta Lake (`LakeTableAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات فهارس Lakehouse عبر Apache Iceberg (`RESTCatalog` و `TableMetadata` و `CatalogProperties`) ومحركات Delta Lake لـ JVM. يكتشف تسريب بيانات اعتماد التخزين السحابي الثابتة المضمنة (مفاتيح AWS S3 ومفاتيح تخزين Azure ورموز GCS) في البيانات الوصفية للجداول أو خصائص الفهرس (`LAKE-SEC-001`)، واجتياز المسارات غير المتحقق منه (`../`) في مواصفات الأقسام أو اللقطات أو تجاوزات مواقع الجداول (`setLocation()` و `DeltaTable.forPath()`) (`LAKE-SEC-002`)، وعناوين URI النصية غير المشفرة لفهارس REST عبر HTTP أو تعطيل تمرير رموز OAuth2 أو تعطيل التحقق من شهادات SSL (`LAKE-SEC-003`)، واستعلامات السفر عبر الزمن للقطات التاريخية غير المقيدة (`asOfTime()` و `snapshotId()` و `versionAsOf`) دون تصفية الأقسام أو حدود الصفوف مما يسبب استنزاف كومة ذاكرة المحرك (`LAKE-SEC-004`).
- **مدقق حقن مرشحات التوجيه وتهريب الترويسات في Envoy & Spring Cloud Gateway (`GatewaySecurityAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST وملفات تكوين YAML/properties عبر Spring Cloud Gateway (`RouteLocatorBuilder` و `GatewayFilter` و `ServerWebExchangeUtils`) ومنشئي مستوى التحكم في Envoy Proxy لـ Java (`Route.newBuilder()` و `RouteAction` و `VirtualHost`). يكتشف حقن عناوين URI الديناميكية للمسارات أو إعادة كتابة المضيف والبادئة في Envoy المكونة من بيانات طلب غير موثوقة أو تعبيرات القوالب (`GATEWAY-SEC-001`)، وتهريب ترويسات HTTP بين القفزات (`Connection` و `Transfer-Encoding` و `Upgrade` و `TE` و `Keep-Alive` و `Proxy-Authorization`) وتمرير ترويسات `X-Forwarded-*` غير الموثوقة دون قوائم سماح CIDR في `trusted-proxies` (`GATEWAY-SEC-002`)، وغياب مرشحات `RequestRateLimiter` في مسارات البوابة مما يعرّض العناقيد الخلفية لفيضانات حركة المرور (`GATEWAY-SEC-003`)، وتفعيل مصادر CORS الشاملة (`*`) بالتزامن مع `allowCredentials(true)` أو عكس ترويسة `Origin` غير الموثوقة (`GATEWAY-SEC-004`).
- **محقق مهلات الانتظار وتسريبات آلية الاسترجاع وحواجز العزل في Quarkus & Helidon MicroProfile Fault Tolerance (`FaultToleranceVerifier`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات MicroProfile عبر واجهات برمجة تطبيقات التسامح مع الأخطاء في Quarkus SmallRye Fault Tolerance و Oracle Helidon Fault Tolerance. يكتشف تعليقات `@Fallback` التي تفتقر إلى `fallbackMethod` أو `FallbackHandler` صالح وم handlers الاسترجاع التي تسرّب رسائل الاستثناءات الخام أو تتبعات المكدس (`FAULT-SEC-001`)، وطوابير انتظار `@Bulkhead` التي تتجاوز الحدود المقيدة (`> 1000`) أو حواجز العزل غير المتزامنة التي تفتقر إلى `waitingTaskQueue` أو تكوينات Helidon `Bulkhead.builder().queueLength(...)` دون آلية استرجاع للرفض (`FAULT-SEC-002`)، وتعليقات `@Retry` على الطرق الحساسة أمنيًا التي تفتقر إلى `abortOn` أو المضبوطة بعدد إعادة محاولات لانهائي أو مفرط (`maxRetries = -1`) (`FAULT-SEC-003`)، وإقحام مدخلات الطلبات غير الموثوقة في أسماء `@CircuitBreaker` أو وسوم مقاييس القياس `.tag()` / `.withTag()` (`FAULT-SEC-004`).
- **مدقق طرد الأقفال الموزعة وحقن ذاكرة التخزين المؤقت في Apache Geode & GemFire (`GeodeSecurityAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات العناقيد عبر Apache Geode و VMware GemFire (`QueryService` و `Region` و `GemfireTemplate` و `DistributedLockService` و `geode.properties`). يكتشف حقن لغة استعلام الكائنات (OQL) بالدمج النصي المباشر في `newQuery()` و `Region.query()` و Spring Data Geode `@Query` بدلًا من معاملات الربط الموضعية (`$1` و `$2`) (`GEODE-SEC-001`)، وانكشاف وحدة إدارة JMX غير المصادق عليها التي تفتقر إلى `jmx-manager-ssl-enabled=true` و `security-manager` (`GEODE-SEC-002`)، وغياب تشفير SSL/TLS أثناء النقل عبر طبولوجيا العنقود والمحدد والخادم أو استخدام بروتوكولات TLS مهملة (`GEODE-SEC-003`)، وعمليات استحواذ الأقفال عبر `DistributedLockService.lock()` أو `Region.getDistributedLock()` التي تفتقر إلى مهلات إيجار صريحة (`GEODE-SEC-004`).
- **مدقق توجيه رسائل Apache Pulsar & RabbitMQ AMQP وحقن طوابير الرسائل الميتة (DLQ) (`AmqpSecurityAuditor`)**:
  يقوم بإجراء تدقيق أمان لـ AST الثابت وتكوينات Spring AMQP و Apache Pulsar في البنى المعتمدة على الرسائل. يكتشف معلمات الطلبات الديناميكية غير الموثوقة أو المدخلات الملوثة المدمجة في مفاتيح توجيه AMQP (`rabbitTemplate.convertAndSend`, `channel.basicPublish`) أو موضوعات Pulsar (`pulsarClient.newProducer().topic(...)`) مما يتيح التوجيه الخاطئ للرسائل واختطاف المقاسم (`AMQP-SEC-001`)، ومستمعي الرسائل المكونين مع إعادة الاصطفاف اللانهائي (`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`) دون حدود قصوى للمحاولات أو توجيه لطوابير الرسائل الميتة (DLQ) مما يسبب حلقات انهيار الحبوب السامة (Poison Pill) واستنزاف ذاكرة الوسيط (`AMQP-SEC-002`)، وحمولة البيانات الحساسة (بيانات الاعتماد، معلومات الهوية الشخصية، رموز الدفع) المنشورة دون تشفير شامل متكامل (`cryptoKeyReader`, AES-GCM) في مساحات الأسماء متعددة المستأجرين (`AMQP-SEC-003`)، وعناوين اتصال وسيط الرسائل غير المشفرة بالنص الصريح (`amqp://`, `pulsar://`, `ssl.enabled=false`) مما يعرض تدفقات الرسائل للاعتراض الشبكي (`AMQP-SEC-004`).
- **مدقق المفاتيح الخاصة المشفرة لملحق تشفير Java (JCE) والعبث بمستودع المفاتيح PKCS#12 (`KeystoreSecurityVerifier`)**:
  يقوم بإجراء تدقيق أمان لـ AST الثابت والملفات الثنائية لمستودعات مفاتيح Java (JKS و PKCS#12 و BCFKS). يكتشف خوارزميات التشفير القديمة والضعيفة المعتمدة على كلمات المرور (`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`) أو مستودعات JKS المملوكة المهملة (`KeyStore.getInstance("JKS")`) المعرضة لهجمات القوة الغاشمة دون اتصال (`KEYSTORE-SEC-001`)، واستدعاءات `KeyStore.load(stream, null)` على مستودعات PKCS#12 التي تتجاوز فحوصات سلامة MAC المشفرة وتسمح بالعبث دون مصادقة (`KEYSTORE-SEC-002`)، وكلمات مرور مستودع المفاتيح والمفاتيح الخاصة المضمنة كنصوص ثابتة في وسائط المُنشئ (`KeyStore.load()`, `PasswordProtection`, `KeyManagerFactory.init()`) (`KEYSTORE-SEC-003`)، وكائنات `KeyStore.PasswordProtection` غير المغلقة أو غير المصفّرة التي تحتفظ بكلمات المرور الحساسة في كومة ذاكرة JVM (`KEYSTORE-SEC-004`).
- **مدقق التكرار اللانهائي للرسائل وهجمات حرمان الخدمة عبر الانعكاس في gRPC Java و Protobuf (`GrpcSecurityVerifier`)**:
  يقوم بإجراء تدقيق أمان لـ AST الثابت وتكوينات خوادم gRPC Java (`ServerBuilder`) وواجهات العملاء وبيئة تشغيل Protobuf. يكتشف الحجم الأقصى غير المقيد أو المفرط للرسائل الواردة (`maxInboundMessageSize(Integer.MAX_VALUE)` أو أكبر من 16 ميغابايت) مما يمكّن المهاجمين من إحداث حرمان الخدمة عبر نفاد الذاكرة (OOM DoS) بواسطة إطارات Protobuf الضخمة (`GRPC-SEC-001`)، وتسجيل خدمة `ProtoReflectionService.newInstance()` دون حماية ملفات تعريف التطوير كاشفًا كامل مخططات Protobuf الداخلية وتعريفات الخدمات وطرق RPC للعملاء غير الموثوقين (`GRPC-SEC-002`)، واستدعاءات واجهات عملاء gRPC (`blockingStub`, `asyncStub`) دون مهلة زمنية صريحة محددة لكل استدعاء (`.withDeadlineAfter(...)`) مما يسبب استنزاف خيوط العميل واستنفاد حوض الاتصالات مع الخوادم البطيئة أو الخبيثة (`GRPC-SEC-003`)، وحقن السلاسل النصية الديناميكية غير الموثوقة في ترويسات بيانات gRPC الوصفية دون تعقيم CRLF أو التحقق من ASCII مما يتيح حقن الترويسات الزائفة (`GRPC-SEC-004`).
- **مدقق عمق استعلام واستبطان GraphQL Java & Netflix DGS (`GraphqlSecurityAuditor`)**:
  يقوم بتدقيق AST الثابت ومخططات SDL (`.graphqls`) وتكوينات Netflix DGS. يكتشف غياب `MaxQueryDepthInstrumentation` أو قيود التعقيد التي تسمح باستعلامات متداخلة غير محدودة تستنزف الذاكرة (`GRAPHQL-SEC-001`)، والاستبطان الممكن في الإنتاج (`graphql.tools.introspection-enabled=true`) كاشفًا الأنواع والتعديلات (`GRAPHQL-SEC-002`)، والأجزاء الدائرية (`...FragmentName`) و `DataLoader` غير المقيد مما يسبب تضخيم DoS (`GRAPHQL-SEC-003`)، والمحللات الحساسة التي تفتقر لتوجيهات التفويض (`GRAPHQL-SEC-004`).
- **مدقق حقن SQL التفاعلي واستنفاد الحوض R2DBC (`R2dbcSecurityVerifier`)**:
  يقوم بتدقيق تدفق البيانات التفاعلية في Spring Data R2DBC و jOOQ reactive وأحواض R2DBC. يكتشف حقن SQL التفاعلي في `DatabaseClient.sql(...)` عبر الدمج النصي الديناميكي (`+`) دون معلمات (`:param`, `$1`) (`R2DBC-SEC-001`)، وتدفقات المؤشرات غير المقيدة دون تحكم بالضغط العكسي مما يستنزف الذاكرة (`R2DBC-SEC-002`)، والحجم غير المقيد لأحواض الاتصال (`R2DBC-SEC-003`)، والمعاملات التي تتجاهل الأخطاء دون تراجع (`R2DBC-SEC-004`).
- **مدقق حقن ترويسات B3 وتهريب السجلات في Zipkin و Jaeger (`B3TraceVerifier`)**:
  يقوم بتدقيق AST وتكوينات التتبع في OpenZipkin Brave و Jaeger B3 و Micrometer Tracing. يكتشف حقن CRLF (`\r`, `\n`) في ترويسات B3 مما يتيح تقسيم الاستجابة وتهريب التتبع (`B3-SEC-001`)، ونقل معرفات التتبع غير الموثوقة إلى MDC دون تحقق صارم (`B3-SEC-002`)، والمصدرين الذين يستخدمون بروتوكول HTTP غير المشفر أو UDP غير الآمن (`B3-SEC-003`)، وقبول ترويسات B3 الخارجية دون فحص البوابة (`B3-SEC-004`).
- **مدقق هجمات Rapid Reset وتعدد إرسال التدفقات لـ HTTP/2 و HTTP/3 في Java (`Http2SecurityAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات الخوادم عبر محركات HTTP/2 في Netty و Jetty و Undertow و Tomcat و Spring Boot. يكتشف غياب حدود معدل إطارات RST_STREAM أو عتبات الذروة مما يعرّض الخوادم لفيضانات الإلغاء السريع (CVE-2023-44487) (`H2-SEC-001`)، والحدود غير المقيدة للتدفقات المتزامنة (`maxConcurrentStreams` > 1000 أو `-1` غير مقيد) المؤدية لاستنفاد الذاكرة (`H2-SEC-002`)، وأحجام جدول ترويسات HPACK المفرطة أو غير المقيدة (> 65536 بايت) المعرضة لقنابل فك الضغط (`H2-SEC-003`)، وتسلسلات إطارات CONTINUATION غير المقيدة التي تفتقر إلى أعلام `END_HEADERS` (CVE-2024-27983) (`H2-SEC-004`).
- **محقق التكرار اللانهائي وقنابل المحللات في Jakarta JSON Processing (JSON-P) و JSON-B (`JsonParserAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST والتكوينات لفحص إجراءات محللات Jakarta JSON Processing (`jakarta.json.stream.JsonParser`) و Jackson (`ObjectMapper`) و Gson. يكتشف اجتياز شجرة JSON العودي الذي يفتقر إلى حدود عمق العودية مما يهدد بحدوث `StackOverflowError` في JVM (`JSON-SEC-001`)، وغياب قيود `StreamReadConstraints` (`maxStringLength` و `maxNumberLength` و `maxNestingDepth`) مما يسمح بهجمات DoS لذاكرة المحلل (`JSON-SEC-002`)، والكتابة الافتراضية متعددة الأشكال غير الآمنة (`enableDefaultTyping` أو `PolymorphicTypeValidator` المتساهل) التي تتيح تنفيذ التعليمات البرمجية عن بُعد RCE عبر أدوات الكائنات (`JSON-SEC-003`)، واستنزاف المعالج عبر تحليل مقياس `BigDecimal`/`BigInteger` غير المقيد (CVE-2022-21449) (`JSON-SEC-004`).
- **مدقق بيانات الاعتماد السحابية وثغرات IMDSv1 SSRF واختطاف جلسات STS في AWS SDK v2 & Azure Identity (`CloudCredentialAuditor`)**:
  يفحص تكاملات حزم تطوير البرمجيات السحابية لـ Java (AWS SDK for Java v2 و Azure Identity SDK ومكتبة GCP Auth). يكتشف الاستعلامات الموجهة إلى نقطة نهاية بيانات تعريف EC2 `169.254.169.254` دون رموز جلسة IMDSv2 أو مع التراجع الصريح إلى IMDSv1 (`AWS_EC2_METADATA_V1_DISABLED=false`) مما يعرّض بيانات الاعتماد لثغرات SSRF (`CLOUD-SEC-001`)، واستدعاءات AWS STS `AssumeRoleRequest` التي تفتقر إلى `externalId()` التشفيري مما يسمح بهجمات Confused Deputy (`CLOUD-SEC-002`)، والتخزين الثابت أو في `ThreadLocal` لبيانات الاعتماد/الرموز المؤقتة دون تحديث تلقائي (`CLOUD-SEC-003`)، وسلاسل مزودي بيانات الاعتماد الافتراضية المتساهلة في أعباء عمل حاويات الإنتاج (`CLOUD-SEC-004`).
- **المحقق التشفيري لـ Bouncy Castle OpenPGP والتوقيعات المصفحة المنفصلة (`OpenPgpVerifier`)**:
  يجري تدقيقًا ثابتًا لـ AST وأمان حلقات المفاتيح لفحص تطبيقات Java Bouncy Castle PGP (`org.bouncycastle.openpgp`). يكتشف عدم التحقق من انتهاء صلاحية المفاتيح الفرعية للتوقيع أو غياب فحوصات الإلغاء قبل الوثوق بالتوقيعات المنفصلة (`PGP-SEC-001`)، وخوارزميات التلخيص المهملة MD5 أو SHA-1 أو RIPEMD160 المحددة في مولدات التوقيع (`PGP-SEC-002`)، وتحميل مجموعات حلقات المفاتيح العامة غير المصادق عليها دون التحقق من القائمة البيضاء لبصمات المفاتيح الرئيسية (`PGP-SEC-003`)، ومثيلات `ArmoredInputStream` غير المتحقق منها التي تفتقر إلى ترويسة النص الصريح أو فحص المجموع الاختباري CRC-24 (`PGP-SEC-004`).
- **مدقق تعقيم حدود واجهة Java الأصلية (JNI) وأمان المؤشرات الخام (`JniBoundaryAuditor`)**:
  تحليل أمني عابر للغات يتحقق من ارتباطات طرق Java `native` وتطبيقات الجسر المرافقة بلغة C/C++. يكتشف وسيطات إزاحة المصفوفة والطول غير المتحقق منها الممررة إلى الطرق الأصلية دون فحوصات الحدود (`JNI-SEC-001`)، وغياب استدعاءات التحرير الحرجة `ReleaseByteArrayElements` / `ReleaseStringUTFChars` المسبب لتسريبات الذاكرة الأصلية وتثبيت كومة JVM (`JNI-SEC-002`)، وحالات استثناءات JNI غير المفحوصة (`ExceptionCheck()`) قبل العودة من الكود الأصلي (`JNI-SEC-003`)، وتحميل المكتبات الأصلية الخطير دون مسار مطلق أو التحقق من SHA-256 (`JNI-SEC-004`).
- **محقق إهمال Java Security Manager والبنية الحديثة الخالية من SM (`SecurityManagerAuditor`)**:
  محلل ترحيل ومولّد وصفات OpenRewrite يدقق قواعد الكود لرصد استخدامات `System.setSecurityManager()` و `AccessController.doPrivileged()` المهملة (JEP 411 / JEP 486) (`SM-MIG-001`)، وتجاوزات الأذونات المتساهلة في الفئات الفرعية المخصصة لـ `SecurityManager` (`SM-SEC-002`)، والقصور المعماري لـ SecurityManager داخل العملية دون عزل حاويات نظام التشغيل (`SM-SEC-003`)، والتوليد التلقائي لوصفات التحديث OpenRewrite (`SM-SEC-004`).

- **مدقق أحداث Java Flight Recorder (JFR) المخصصة وتسريبات القياس عن بعد الحساسة (`JfrEventAuditor`)**:
  يقوم بإجراء تدقيق أمان لـ AST الثابت وملفات تعريف `.jfc` XML لفحص ناشري الأحداث المخصصة لـ OpenJDK Java Flight Recorder (`jdk.jfr.Event`) وإعدادات التسجيل. يكتشف بيانات الاعتماد الحساسة وكلمات المرور والمفاتيح المشفرة والرموز وأرقام التعريف الشخصية أو أرقام الضمان الاجتماعي المنبعثة في مخازن تسجيل الطيران المستمرة (`JFR-SEC-001`)، وتخصيصات مخازن الأحداث غير المقيدة التي تفتقر إلى `@Threshold` أو `@StackTrace(false)` تحت معدلات النقل العالية (`JFR-SEC-002`)، ومشغلات تسجيل رحلة JMX عن بعد غير الموثقة التي تكشف `FlightRecorderMXBean` (`JFR-SEC-003`)، وملفات تعريف أقراص JFC غير الآمنة ذات مسارات الملفات غير المقيدة في `/tmp` (`JFR-SEC-004`).
- **مدقق ربط رموز DPoP وإثبات الحيازة عبر TLS المتبادل (MTLS PoP) لـ OIDC / OAuth 2.1 للمؤسسات (`DpopMtlsAuditor`)**:
  يفحص تطبيقات Spring Security OAuth 2.0 / Nimbus SDK التي تفرض إثبات الحيازة (DPoP - RFC 9449) ورموز الوصول المرتبطة بالشهادة (RFC 8705). يكتشف خوادم الموارد التي تقبل رموز Bearer غير المرتبطة على نقاط نهاية DPoP/MTLS دون التحقق من مطالبة بصمة `cnf` (`OAUTH-SEC-001`)، وثغرات إعادة إثبات DPoP بسبب غياب ذاكرة التخزين المؤقت للإعادة JTI أو التسامح المفرط مع انحراف الساعة (`OAUTH-SEC-002`)، وحقن رمز التفويض وتكوينات PKCE غير الآمنة (`OAUTH-SEC-003`)، وتدفق بيانات اعتماد العميل غير الآمن مع الأسرار النصية المنقولة عبر نقاط نهاية غير mTLS (`OAUTH-SEC-004`).
- **مدقق أمان تصفير الأسرار الثابتة (Zeroization) وتطهير الذاكرة كومة JVM الأصلية (`SecretZeroizationVerifier`)**:
  يدقق دورة حياة بيانات الاعتماد الحساسة في الذاكرة عبر قواعد كود Java و Kotlin. يضع علامة على تصريحات `String` غير القابلة للتغيير لكلمات المرور والمفاتيح المتماثلة والرموز الرئيسية التي تمنع مسح الذاكرة في الوقت المناسب (`ZERO-SEC-001`)، ومكالمات التصفير المفقودة `Arrays.fill(..., 0)` في كتل `finally` أو طرق `close()` للمصفوفات الحساسة القابلة للتعديل (`ZERO-SEC-002`)، وبقاء مصفوفات بايت/محارف الأسرار الثابتة أو الأحادية طوال وقت التشغيل (`ZERO-SEC-003`)، وتحويل السلاسل النصية أو التسجيل غير الآمن لمصفوفات الأسرار عبر `new String()` أو `Arrays.toString()` أو استدعاءات المسجل (`ZERO-SEC-004`).
- **مُرابط تلوث W3C TraceContext و Baggage للتتبع الموزع (`DistributedTraceAuditor`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات التتبع الموزع لفحص تكاملات OpenTelemetry Java SDK و Micrometer Tracing و Spring Cloud Sleuth. يكتشف مدخلات المستخدم غير المتحقق منها المحقونة مباشرة في OpenTelemetry Baggage أو ترويسات W3C TraceContext (`traceparent`/`tracestate`) دون تعقيم محارف CRLF (`\r\n`) أو الفواصل أو الفواصل المنقوطة (`TRACE-SEC-001`)، وحمولات المستخدم غير المقيدة أو أجسام الطلبات الخام أو المفاتيح الديناميكية المسجلة كسمات للنطاق دون حدود بتر للطول (`TRACE-SEC-002`)، ورموز المصادقة الحساسة وترويسات `Bearer` ومفاتيح API وكلمات المرور والأسرار الخاصة المسجلة في نطاقات التتبع (`TRACE-SEC-003`)، وانتحال ترويسة `traceparent` الواردة غير المتحقق منها على نقاط الدخول غير الموثوقة (`TRACE-SEC-004`).
- **مدقق إعادة تشغيل تذاكر Kerberos / SPNEGO للمؤسسات وبيانات اعتماد GSS-API (`KerberosGssAuditor`)**:
  يفحص تكوينات Java GSS-API (`GSSContext`) و JAAS `Krb5LoginModule` و Spring Security Kerberos. يكتشف تعطيل ذاكرة التخزين المؤقت لإعادة التشغيل في Kerberos (`rcache=none` أو `sun.security.krb5.rcache=none`) في `krb5.conf` أو تطبيقات `GSSContext.acceptSecContext()` التي تهمل التحقق من كشف إعادة التشغيل (`KERB-SEC-001`)، وغياب المصادقة المتبادلة في سياقات أمان SPNEGO (`KERB-SEC-002`)، ومخاطر تفويض بيانات الاعتماد غير المقيد (`requestCredDeleg(true)`) دون قيود S4U2Proxy (`KERB-SEC-003`)، وأنواع التشفير الضعيفة (`des-cbc-md5` و `rc4-hmac`) أو فترات صلاحية التذاكر المفرطة (> 24 ساعة) في `krb5.conf` (`KERB-SEC-004`).
- **محقق سلامة مزودي الأمان المخصصين في بنية تشفير Java (JCA) (`JcaProviderVerifier`)**:
  يدقق تسجيلات `java.security.Provider` المخصصة وتطبيقات محركات SPI (`CipherSpi` و `SignatureSpi` و `MacSpi`) وخصائص `java.security`. يكتشف التسجيل الديناميكي لمزودي أمان مخصصين غير متحقق منهم في موقع الأولوية 1 (`Security.insertProviderAt(provider, 1)`) أو في خصائص `java.security` (`JCA-SEC-001`)، وغياب التحقق من توقيع كود ملف JAR وشهادة `CodeSource` أثناء التشغيل (`JCA-SEC-002`)، ومقارنات البايتات المعرضة لهجمات القناة الجانبية للزمن (`Arrays.equals()`) في `SignatureSpi` أو `CipherSpi` بدلًا من `MessageDigest.isEqual()` (`JCA-SEC-003`)، وتوليد IV/nonce غير الآمن باستخدام `java.util.Random` أو ثوابت صفرية ثابتة (`JCA-SEC-004`).
- **محقق هوية أعباء العمل المعدومة الثقة SPIFFE/SPIRE و SAN لـ mTLS (`SpiffeWorkloadVerifier`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات وكيل وخادم SPIRE لفحص تطبيقات X.509 `TrustManager` المخصصة و `SSLParameters` وعمليات التحقق من أعباء عمل SPIFFE ID. يكتشف قبول SAN الشامل أو غياب التحقق من SPIFFE ID في مصافحات mTLS (`SPIFFE-SEC-001`)، والتخزين المؤقت الثابت لبيانات اعتماد SVID دون تدوير ديناميكي عبر مآخذ نطاق Unix لواجهة برمجة تطبيقات SPIRE Workload (`SPIFFE-SEC-002`)، وتجاوز الجمهور المستهدف لـ JWT-SVID (`SPIFFE-SEC-003`)، والتراجع إلى النقل بالنص الصريح عند أخطاء قناة عبء عمل SPIRE (`SPIFFE-SEC-004`).
- **محلل الذاكرة في الوقت الفعلي وكاشف تسريبات المخازن المؤقتة خارج الكومة Netty `ByteBuf` (`NettyLeakDetector`)**:
  يدقق معالجات خطوط أنابيب قنوات Netty ودورات حياة عدّ المراجع وخصائص التكوين. يضع علامة على مخازن `ByteBuf` الواردة غير المحررة في تطبيقات `ChannelInboundHandler` التي تفتقر إلى `ReferenceCountUtil.release()` أو تفويض `fireChannelRead()` (`NETTY-SEC-001`)، وبيئات الإنتاج التي تعطل كشف التسريبات عبر `-Dio.netty.leakDetection.level=DISABLED` أو `SIMPLE` (`NETTY-SEC-002`)، وتخصيصات المخازن المؤقتة المباشرة غير المجمعة أو غير المقيدة داخل الحلقات (`NETTY-SEC-003`)، ومخاطر التحرير المزدوج أو الاستخدام بعد التحرير في عدّ المراجع (`NETTY-SEC-004`).
- **مدقق عزل سياق اللغات المتعددة في GraalVM Substrate VM (`PolyglotIsolationAuditor`)**:
  يدقق مثيلات `Context.Builder` في GraalVM Polyglot وتكوينات تقييم السكربتات عبر بيئات التشغيل متعددة اللغات (JavaScript/TypeScript و Python و Ruby و WebAssembly). يكتشف الانعكاس غير المقيد للمضيف والبحث عن الفئات عبر `HostAccess.ALL` (`POLY-SEC-001`)، وأذونات الضيف المفرطة (`allowAllAccess(true)` و `allowNativeAccess(true)` و `allowCreateProcess(true)` و `allowIO(IOAccess.ALL)`) (`POLY-SEC-002`)، وغياب مهلات التنفيذ أو حدود التعليمات أو عتبات الذاكرة (`POLY-SEC-003`)، وحقن كائنات Java المضيفة عالية الامتياز في ارتباطات الضيف (`POLY-SEC-004`).
- **محقق ذاكرة التخزين المؤقت للترجمة المسبقة (AOT) في Java 25 والتهيئة المسبقة للفئات (`AotCacheVerifier`)**:
  يجري تدقيقًا ثابتًا لـ AST وتكوينات Leyden JVM لفحص كتل التهيئة الثابتة (`<clinit>`) والحقول الثابتة ومعاملات أرشيف AOT. يكتشف الأسرار القابلة للتعديل أو بيانات اعتماد API المسلسلة بشكل دائم في أرشيفات الكومة الأصلية (`AOT-SEC-001`)، والتهيئة المسبقة للبذور غير الحتمية / PRNG (`AOT-SEC-002`)، والتقاط حالة المضيف الديناميكية وقت التشغيل (`AOT-SEC-003`)، وأعلام ذاكرة التخزين المؤقت غير الآمنة (`-Xverify:none` و `-XX:-VerifyAOTCache`) أو مسارات التخزين القابلة للكتابة للجميع (`AOT-SEC-004`).
- **محقق أمان التدفقات التفاعلية لـ Jakarta REST و MicroProfile (`ReactiveStreamVerifier`)**:
  يدقق خطوط أنابيب البث التفاعلية عبر Project Reactor (`Flux`/`Mono`) و SmallRye Mutiny (`Multi`/`Uni`) و RxJava 3 (`Flowable`/`Observable`) و Jakarta REST SSE. يضع علامة على التدفقات التفاعلية غير المقيدة وهجمات DoS للضغط العكسي في SSE (`REAC-SEC-001`)، وتسريبات نشر سياق الأمان التفاعلي عبر الخيوط (`REAC-SEC-002`)، وابتلاع الأخطاء التفاعلية بصمت وتجاوز مرشحات الأمان (`REAC-SEC-003`)، واستهلاك التدفقات الملوثة غير المقيسة دون حواجز الضغط العكسي (`REAC-SEC-004`).
- **مدقق مفاتيح وحدات أمان الأجهزة (HSM) و SunPKCS11 (`HsmKeyAuditor`)**:
  يدقق ملفات تكوين و AST لـ Java PKCS#11 و SunPKCS11 عبر وحدات HSM السحابية (AWS CloudHSM و Google Cloud HSM و Azure Key Vault Managed HSM) وواجهات OASIS PKCS#11. يكتشف انكشاف رمز PIN أو كلمة مرور الفتحة بالنص الصريح في التكوينات أو الكود المصدري (`HSM-SEC-001`)، وجلسات الرموز غير المغلقة وإعادة استخدام مقابض الجلسات المتزامنة دون مزامنة (`HSM-SEC-002`)، وسمات توليد المفاتيح غير الآمنة (`CKA_EXTRACTABLE=true` و `CKA_SENSITIVE=false` وتعطيل وضع FIPS) (`HSM-SEC-003`)، والتراجع الصامت إلى مستودع المفاتيح البرمجي عند فشل الرمز المادي (`HSM-SEC-004`).

- **مدقق إلغاء تسلسل نماذج الذكاء الاصطناعي والتعلم العميق والاستدلال (`AimlModelAuditor`)**:
  يجري تدقيقًا أمنيًا ثابتًا ولبيانات الحزم على إجراءات تحميل واستدلال النماذج في Java ONNX Runtime و Deep Java Library (DJL) و TensorFlow Java و PMML. يضع علامة على تحميل أوزان النماذج غير المتحقق منها (`AIML-SEC-001`)، وتنفيذ مكتبات DLL/SO المخصصة للمشغلات غير المتحقق منها (`AIML-SEC-002`)، وثغرات SSRF لمستودعات النماذج البعيدة (`AIML-SEC-003`)، وتخصيصات مخازن الموترات المؤقتة غير المقيدة (`AIML-SEC-004`).
- **مصدّق الترحيل إلى التشفير ما بعد الكمومي (PQC) ومعايير NIST FIPS 203/204 (`PqcValidator`)**:
  يدقق AST التشفيري كاشفًا التشفير الكلاسيكي بالمفتاح العام (RSA و ECDSA و ECDH و DSA) المعرض للكسر بزمن متعدد الحدود تحت خوارزمية شور (`PQC-SEC-001`). يتحقق من جاهزية الترحيل إلى معايير NIST النهائية ما بعد الكمومية (FIPS 203 ML-KEM و FIPS 204 ML-DSA و FIPS 205 SLH-DSA)، ويحدد معاملات المسودات السابقة للمعايير (`PQC-SEC-002`)، ويفرض تبادل المفاتيح الهجين المزدوج (`X25519MLKEM768`) في مصافحات TLS (`PQC-SEC-003`)، ويكتشف مخاطر الرجوع الكمي إلى خوارزميات أضعف (`PQC-SEC-004`). يولّد خرائط طريق عملية للترحيل ومقتطفات كود جاهزة.
- **جدار حماية التبعيات المستمر ورسم بياني لـ SBOM VEX لسلسلة التوريد (`DependencyFirewall`)**:
  يربط بيانات بناء Maven `pom.xml` و Gradle بمسارات الاستدعاء الثابتة للتطبيق لتحديد ما إذا كانت الطرق المعرضة لثغرات CVE عالية الخطورة (مثل Log4j `JndiLookup` و Spring4Shell و Fastjson و Jackson) قابلة للاستدعاء فعليًا عبر نقاط دخول التطبيق (`FW-SEC-001`). يكتشف مساحات الأسماء المنتحلة بالإملاء المشابه (`FW-SEC-002`)، والتبعيات غير المثبتة (`SNAPSHOT`) (`FW-SEC-003`)، ومرايا المستودعات عبر بروتوكول HTTP بالنص الصريح (`FW-SEC-004`). يثري إفادات VEX تلقائيًا بتبريرات `code_not_reachable`.
- **محلل الخيوط الافتراضية والتزامن المهيكل في Java 21 Project Loom (`VirtualThreadAnalyzer`)**:
  محلل ثابت عالي الدقة يدقق تطبيقات Java 21+ Project Loom لرصد مخاطر تثبيت الخيوط الناقلة داخل نطاقات `synchronized` (`LOOM-SEC-001`)، وتسريبات الذاكرة وسياق الأمان في `ThreadLocal` غير المقيدة عند التخصيص المكثف للخيوط الافتراضية (`LOOM-SEC-002`)، وعيوب الإلغاء التعاوني ومهلات الانتظار في `StructuredTaskScope` (`LOOM-SEC-003`)، ومخاطر سباق البيانات في المجموعات المشتركة القابلة للتعديل (`LOOM-SEC-004`).
- **منفذ وصفات الأمان التلقائية وإعادة الهيكلة الدلالية لـ OpenRewrite (`RecipeRunner`)**:
  محرك إعادة هيكلة تصريحي لـ AST ينفذ عمليات ترحيل تحديثية متعددة الملفات عبر انتقالات مساحات أسماء Jakarta EE (من `javax.*` إلى `jakarta.*`)، وإهمالات Spring Security 6 (lambda DSL و `requestMatchers`)، وتحديث بدائيات التشفير (من MD5/DES إلى SHA-256/AES-GCM)، والتسجيل المعلمي للوقائع، وتخفيفات OWASP XXE. يولّد ملفات فروق موحدة قياسية `.patch` مع تحقق التجربة الجافة وإعادة هيكلة آمنة في نفس الموضع.
- **محقق أمان الذاكرة الأصلية لـ GraalVM Native Image و JNI متعدد المعماريات (`NativeMemoryAuditor`)**:
  محقق حدود أصلية منخفض المستوى يفحص واصفات GraalVM Native Image (`reflect-config.json` و `jni-config.json`) بحثًا عن كشف مكونات JVM الحساسة للانعكاس (`GRAAL-SEC-001`)، واستخدامات واجهة Java 22+ Panama Foreign Function & Memory (FFM) بحثًا عن إعادة تفسير مقاطع الذاكرة غير المقيدة (`FFM-SEC-001`) ومخاطر المؤشرات المعلقة بعد التحرير خارج الكومة (`FFM-SEC-002`)، وجسور الطرق الأصلية القديمة JNI بحثًا عن تجاوزات حدود المخازن المؤقتة غير المفحوصة (`JNI-SEC-001`).

- **محرك الإفادات التشفيرية VEX (`VexAttestation`)**:
  يولّد وثائق تبادل قابلية استغلال الثغرات المقروءة آليًا (VEX) بتنسيقي CycloneDX v1.5 BOM و SPDX v3.0 JSON-LD مع حالات تحليل معيارية وتبريرات مقروءة آليًا. يغلّف الإفادات في بيانات in-toto v1.0 Statements ويوقّع/يتحقق من أظرف Dead Simple Signing Envelopes (DSSE v1) باستخدام وحدة `crypto` الأصلية في Node.js دون تبعيات خارجية عبر أزواج مفاتيح Ed25519 و ECDSA (P-256).
- **التحقق من سياسات بيئة عزل التشغيل في WebAssembly (WASM) (`WasmPolicyAuditor`)**:
  يجري فحصًا منخفض المستوى للبايت كود لملفات `.wasm` الثنائية مع فك ترميز أعداد LEB128 الصحيحة وتعريفات الأقسام واستيرادات المضيف. يكتشف الذاكرة الخطية غير المقيدة (`WASM-SEC-001`)، وقدرات مضيف WASI غير الآمنة (`WASM-SEC-002`)، وتسريبات الانعكاس/JNI (`WASM-SEC-003`)، وعمليات تحميل الملفات الثنائية غير المتحقق منها (`WASM-SEC-004`). يولّد تلقائيًا سياسات عزل قدرات WASI بأقل قدر من الامتيازات.
- **روبوت مراجعة طلبات السحب (PR) التلقائية في CI/CD (`PrReviewer` & `PrDiffParser`)**:
  يحلل فروق git الموحدة، ويطابق نتائج SAST/SCA مقابل الأسطر المعدلة، ويفصل بوضوح الثغرات المُدخلة حديثًا عن النتائج الأساسية الموجودة مسبقًا. يولّد حمولات GitHub Pull Request Review API القياسية مع اقتراحات معالجة تلقائية (`\`\`\`suggestion`) مدعومة بمحرك `PatchGenerator`.
- **ذاكرة التخزين المؤقت السحابية الموزعة في CI (`DistributedCache`)**:
  يلغي تكرار تحليل AST وتتبع التلوث في مشغلات CI المؤسسية. يدعم التخزين المؤقت الذري المحلي، ونقاط نهاية عناصر HTTP REST مع مصادقة Bearer، وحاويات AWS S3 / Google Cloud Storage دون تبعيات خارجية عبر تنفيذ توقيع SigV4 محليًا دون حزم AWS SDK خارجية.
- **التحقق من استغلال SAST ومولّد إثبات المفهوم التلقائي PoC (`PoCSynthesizer` & `ConstraintSolver`)**:
  يحل شروط التفرع الرمزية لـ AST على طول مسارات التلوث لتوليد أصول ملموسة للتحقق من الاستغلال. يولّد أوامر `curl` جاهزة للتشغيل، وسكربتات تحقق بلغة Python، وأطقم اختبارات JUnit 5 تتحقق من الوصول إلى المصب الخطر وتحسب نضج كود الاستغلال وفق CVSS v3.1.
- **محرك قابلية مراقبة نواة Linux عبر eBPF والسياسات الأمنية الديناميكية (`EbpfPolicyGenerator`)**:
  يربط نتائج SAST الثابتة مباشرة بنقاط تتبع نواة Linux (`execve` و `openat` و `connect` و `mprotect`). يولّد سكربتات `bpftrace` وبيانات Cilium Tetragon Kubernetes `TracingPolicy` وبرامج C لـ libbpf لمراقبة وفرض حدود استدعاءات النظام وقت التشغيل لمثيلات JVM العاملة.
- **محلل AST بتقنية Pratt لـ Kotlin الحديثة 1.9/2.0+ (`KotlinParser`)**:
  تحليل AST أصلي لملفات Kotlin (`.kt` و `.kts`). يتعرف على الفئات وفئات البيانات والهياكل المختومة والواجهات والكائنات المرافقة ودوال التوسيع وتعبيرات لامدا والاستدعاءات الآمنة (`?.`) ومعاملات إلفيس (`?:`) وتعبيرات `when` وقوالب السلاسل النصية (`"${untrusted}"`)، منشئًا عقد AST قابلة للتحليل مباشرة بواسطة `TaintEngine` وقواعد الكشف.
- **النظام الفرعي لأمان Android Manifest وكود الجوال (`ManifestAuditor` & `AndroidSecurityRules`)**:
  تحليل ثابت لملف `AndroidManifest.xml` يحدد المكونات المصدرة غير المحمية (`ANDROID-SEC-001`)، والروابط العميقة غير الآمنة التي تفتقر إلى تحقق App Links `autoVerify` (`ANDROID-SEC-002`)، وأعلام التشغيل الخطرة للتصحيح/النسخ الاحتياطي/النص الصريح (`ANDROID-SEC-003`)، وأذونات ContentProvider المتساهلة (`ANDROID-SEC-004`). وفي الكود يكتشف واجهات WebView عالية الخطورة (`ANDROID-SEC-005`)، وأوضاع التخزين المقروءة للجميع (`ANDROID-SEC-006`)، وكائنات PendingIntent القابلة للتعديل (`ANDROID-SEC-007`).
- **تتبع التلوث العابر للحدود في الخدمات المصغرة السحابية (`DistributedCallGraph`)**:
  يرسم خرائط الطبولوجيا متعددة الخدمات عبر واجهات Spring Cloud OpenFeign (`@FeignClient`) ونقاط نهاية REST (`@RestController`) وواجهات gRPC protobuf ومستمعي ومنتجي الرسائل المعتمدين على الأحداث (`@KafkaListener` و `@RabbitListener` و `kafkaTemplate.send()`). يتتبع تدفق البيانات غير الموثوقة القادم من المستدعين في المنبع عبر حدود RPC وحافلات الأحداث وصولًا إلى المصبات البعيدة في المصب (`DIST-SEC-001`).
- **مولّد بذور الاختبار العشوائي الدلالي DAST وأطقم Jazzer (`FuzzSeedGenerator`)**:
  يربط نتائج SAST الثابتة مباشرة بأدوات الاختبار العشوائي الموجهة بالتغطية. يولّد أطقم اختبارات Jazzer Java جاهزة للتشغيل تنفذ `fuzzerTestOneInput(FuzzedDataProvider data)`، وقواميس رموز AFL++ / LibFuzzer (`.dict`)، وملفات بذور مخصصة لمصبات الثغرات المكتشفة.
- **مجمع العاملين متعدد الخيوط الموزع (`WorkerPool`)**:
  يستثمر وحدة `node:worker_threads` في Node.js لبناء AST وتقييم القواعد بالتوازي عبر أنوية المعالج. يتميز بتجميع الملفات التكيفي، وتنظيم الضغط العكسي للطابور، والتعافي التلقائي من انهيار الخيوط، والإنهاء النظيف دون عمليات عالقة (`pool.terminate()`)، مع وضع احتياطي حتمي أحادي الخيط.
- **رسم بياني للتلوث العابر للوحدات في المستودعات الأحادية المؤسسية (`MonorepoGraph`)**:
  يحسم تلقائيًا الطبولوجيا متعددة الوحدات عبر إعدادات Maven `<modules>` و Gradle `include`. يولّد رسمًا بيانيًا موحدًا للاستدعاءات العابرة للوحدات لتتبع تدفق البيانات غير الموثوقة انطلاقًا من وحدات التحكم في طبقة الويب عبر حدود الوحدات وصولًا إلى مصبات طبقة البيانات (`SOURCE` -> `CROSS_MODULE_CALL` -> `SINK`).
- **تدفق التحذيرات الفوري واللقطات التشفيرية دون اتصال (`AdvisoryStream`)**:
  يدمج خلاصات ثغرات المصدر المفتوح وفق مخطط OSV v1 و GitHub Security Advisory (GHSA). يفرض التحقق من خلاصة SHA-256 على أرشيفات اللقطات دون اتصال للبيئات المعزولة عن الشبكة، ويثري نتائج SCA بمعرفات CVE الحية ومتجهات CVSS v3.1 المحدثة وإجراءات التخفيف من البائعين.
- **كبت خط الأساس في SARIF والفرز المقاوم لانحراف الكود (`SuppressionStore`)**:
  يحافظ على مخازن خط الأساس `.sarif-suppressions.json` بمطابقة هوية ثنائية الطبقة (`ruleId` ومسار الملف النسبي وتجزئة السطر SHA-256 `lineHash`). يمنع إبطال قرارات الفرز أثناء إعادة هيكلة الكود المعتادة، ويسلسل بيانات `suppressions` المتوافقة مع معيار OASIS SARIF v2.1.0 لـ GitHub Code Scanning.

</details>

---

## القدرات الأساسية

1. **انعدام التبعيات الخارجية**: يعتمد كليًا على وحدات Node.js القياسية (`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`).
2. **تحليل خيوط Project Loom الافتراضية**: كشف تثبيت الخيوط الناقلة (`LOOM-SEC-001`) وتسريبات ThreadLocal (`LOOM-SEC-002`).
3. **وصفات أمان OpenRewrite التلقائية**: هجرة Jakarta EE و Spring Security 6 وتحديث التشفير.
4. **أمان ذاكرة GraalVM و Panama FFM**: كشف تسريبات الانعكاس و Use-After-Free في الذاكرة المباشرة (`FFM-SEC-002`).
5. **شهادات VEX المشفرة**: تصدير بتنسيقات CycloneDX و SPDX مع توقيعات in-toto DSSE الرقمية.
6. **التحقق من بيئة WebAssembly المعزولة**: فحص بايت كود WASM وتوليد سياسات قدرات WASI.
7. **بوت مراجعة طلبات السحب CI/CD المستقل**: فصل النتائج الجديدة عن الأساسية مع اقتراحات الحلول.
8. **التخزين المؤقت الموزع لـ CI**: مزامنة التخزين المؤقت عبر نظام الملفات المحلي، HTTP REST أو AWS S3.
9. **التحقق التلقائي من الاستغلال**: توليد أوامر curl، وسكريبتات Python، واختبارات JUnit 5 جاهزة للتشغيل.
10. **مراقبة نواة Linux عبر eBPF**: ترجمة نتائج الفحص إلى مجسات bpftrace وسياسات Tetragon.
11. **محلل Pratt المزدوج لـ Java و Kotlin**: دعم متكامل لـ Java 8-21+ و Kotlin 1.9/2.0+.
12. **النظام الفرعي لأمان Android**: تدقيق شامل لـ AndroidManifest.xml وأمان IPC و WebView.
13. **تتبع التلوث الموزع للخدمات المصغرة**: ربط OpenFeign و gRPC و Kafka لتتبع تدفق البيانات.
14. **توليد بذور اختبار DAST الفوضوي**: إنتاج حزم اختبار Jazzer وقواميس AFL++.
15. **مجمع خيوط معالجة متعدد**: فحص متوازٍ عبر أنوية المعالج مع ضمان عدم وجود عمليات معلقة.
16. **رسم بياني لتتبع التلوث في Monorepo**: تتبع تدفق البيانات عبر حدود الوحدات البرمجية.
17. **تدفق نصائح الأمان المباشر OSV**: دمج قواعد بيانات OSV و GHSA مع التحقق من تجزئة SHA-256.
18. **مخزن استثناءات SARIF المقاوم لانزياح الأسطر**: إدارة متينة للاستثناءات المقبولة مع تتبع الصلاحية.
19. **تحليل تدفق البيانات بين الإجراءات**: تتبع المدخلات عبر استدعاءات الدوال مع احترام دوال التنظيف.
20. **12 قاعدة أمان مدمجة لـ OWASP 2026**: تغطية شاملة مع تقييم درجات CVSS v3.1.
21. **محرك تحليل تكوين البرمجيات متعدد المنشورات**: فحص Maven `pom.xml` وملفات Gradle.
22. **تخزين مؤقت دائم بتقنية SHA-256**: تسريع عمليات الفحص اللاحقة بتخطي الملفات غير المعدلة.
23. **توليد رقع الإصلاح التلقائية**: تصدير ملفات Unified Diff (`.patch`) أو تطبيقها مباشرة (`--remediate`).
24. **خادم بروتوكول اللغة (LSP v3.17)**: تشخيص فوري وإصلاحات سريعة لبيئات التطوير المتكاملة.
25. **ضمان التخلص من الإيجابيات الكاذبة**: نسبة كشف 100% على العينات الضعيفة و 0% إنذارات كاذبة.
26. **تدقيق نماذج الذكاء الاصطناعي AI/ML**: فحص ONNX Runtime و DJL و TensorFlow (`AIML-SEC-001`..`004`).
27. **التشفير ما بعد الكم وهجرة NIST FIPS**: كشف التشفير الكلاسيكي وتوليد خطط التحول إلى FIPS 203/204.
28. **جدار حماية التبعيات ورسم إمكانية الوصول VEX**: تقييم إمكانية استدعاء ثغرات CVE في مسار التنفيذ (`FW-SEC-001`..`004`).
29. **تدقيق التخزين المؤقت المسبق AOT لـ Java 25**: فحص أرشيفات Leyden CDS لمنع تسريب المفاتيح (`AOT-SEC-001`..`004`).
30. **تدفقات Jakarta REST & MicroProfile التفاعلية**: كشف حجب الخدمة في SSE وتسريب السياق (`REAC-SEC-001`..`004`).
31. **أجهزة أمان الأجهزة (HSM) و SunPKCS11**: كشف كلمات مرور PIN المكشوفة (`HSM-SEC-001`..`004`).
32. **التحقق من هوية أعباء العمل Zero-Trust SPIFFE/SPIRE و mTLS**: كشف غياب التحقق من SPIFFE ID (`SPIFFE-SEC-001`) والتخزين المؤقت الثابت (`SPIFFE-SEC-002`) وتجاوز الجمهور (`SPIFFE-SEC-003`) والرجوع للنص العادي (`SPIFFE-SEC-004`).
33. **كاشف تسريبات ذاكرة Netty ByteBuf ومحلل الأداء**: كشف عدم تحرير ByteBuf (`NETTY-SEC-001`) والمستويات غير الآمنة (`NETTY-SEC-002`) والتخصيص المباشر داخل الحلقات (`NETTY-SEC-003`) واستخدام بعد التحرير (`NETTY-SEC-004`).
34. **عزل بيئة GraalVM Polyglot للبرامج النصية**: كشف HostAccess.ALL (`POLY-SEC-001`) والصلاحيات المفرطة (`POLY-SEC-002`) وغياب قيود الموارد (`POLY-SEC-003`) وحقن الكائنات الحساسة (`POLY-SEC-004`).
35. **محلل تلوث سياق التتبع الموزع W3C TraceContext و Baggage**: كشف حقن ترويسات Baggage غير المعقمة (`TRACE-SEC-001`)، وهجمات DoS بذاكرة صفات span (`TRACE-SEC-002`)، وتسريب بيانات الاعتماد الحساسة (`TRACE-SEC-003`)، وتزوير traceparent (`TRACE-SEC-004`).
36. **مدقق إعادة تشغيل تذاكر Kerberos / SPNEGO واعتمادات GSS-API**: كشف تعطيل ذاكرة التخزين المؤقت للإعادة (`KERB-SEC-001`)، وغياب المصادقة المتبادلة (`KERB-SEC-002`)، والتفويض غير المقيد للاعتمادات (`KERB-SEC-003`)، والأنواع المشفرة الضعيفة في krb5.conf (`KERB-SEC-004`).
37. **مدقق تكامل موفري أمان هندسة تشفير Java (JCA)**: كشف اختطاف موفري الأمان في المرتبة الأولى (`JCA-SEC-001`)، وغياب توقيع ملفات JAR (`JCA-SEC-002`)، والقنوات الجانبية الزمنية في محركات SPI (`JCA-SEC-003`)، والتوليد غير الآمن لـ IV/Nonce (`JCA-SEC-004`).
38. **مدقق أحداث Java Flight Recorder (JFR) المخصصة وتسريبات القياس عن بعد**: فحص ناشري أحداث OpenJDK JFR وملفات `.jfc` لكشف تسريبات الاعتمادات وبيانات الهوية الشخصية (`JFR-SEC-001`)، وتخصيصات مخازن الأحداث غير المقيدة (`JFR-SEC-002`)، ومشغلات JMX غير الموثقة (`JFR-SEC-003`)، ومسارات الملفات غير الآمنة (`JFR-SEC-004`).
39. **مدقق ربط رموز DPoP وإثبات الحيازة عبر TLS المتبادل (MTLS PoP) لـ OIDC / OAuth 2.1 للمؤسسات**: تدقيق تطبيقات Spring Security OAuth2 و Nimbus SDK لغياب التحقق من ربط الرموز في نقاط نهاية DPoP/MTLS (`OAUTH-SEC-001`)، وثغرات إعادة إثبات DPoP (`OAUTH-SEC-002`)، وحقن رمز التفويض وتكوين PKCE غير الآمن (`OAUTH-SEC-003`)، وتدفق الاعتمادات غير الآمن (`OAUTH-SEC-004`).
40. **مدقق أمان تصفير الأسرار الثابتة (Zeroization) وتطهير الذاكرة كومة JVM**: تدقيق استخدام `String` غير القابل للتغيير لكلمات المرور والمفاتيح (`ZERO-SEC-001`)، وتجاوز التصفير عبر `Arrays.fill(..., 0)` في كتل `finally` (`ZERO-SEC-002`)، وبقاء مصفوفات الأسرار الثابتة (`ZERO-SEC-003`)، وتسريبات السجلات والتحويل لسلاسل نصية (`ZERO-SEC-004`).
41. **مدقق التشفير والتوقيعات المنفصلة Bouncy Castle OpenPGP**: تدقيق التحقق من توقيعات Bouncy Castle OpenPGP لكشف انتهاء صلاحية المفاتيح الفرعية أو إلغائها دون تحقق (`PGP-SEC-001`)، وخوارزميات التجزئة المهملة MD5/SHA-1 (`PGP-SEC-002`)، وغياب التحقق من بصمة المفتاح الرئيسي في حلقات المفاتيح المستوردة (`PGP-SEC-003`)، وتدفقات نصوص ASCII المدرعة غير المفحوصة وتهريب الحدود (`PGP-SEC-004`).
42. **مدقق تعقيم حدود واجهة Java الأصلية (JNI) وأمان المؤشرات الخام**: تدقيق إعلانات دوال Java الأصلية وتطبيقات جسور C/C++ لـ JNI لكشف أخطاء حساب حدود الإزاحة والطول في المصفوفات دون تحقق (`JNI-SEC-001`)، وإغفال تحرير المخازن المؤقتة الحرجة مما يسبب تسريبات الذاكرة الأصلية (`JNI-SEC-002`)، وحالات استثناءات JNI غير المفحوصة قبل العودة (`JNI-SEC-003`)، وتحميل المكتبات المشتركة DLL/SO غير الموثوقة (`JNI-SEC-004`).
43. **النظام الفرعي لتدقيق إهمال Java Security Manager والانتقال إلى البنية الحديثة**: تدقيق الشيفرة البرمجية لاستخدام `System.setSecurityManager()` و `AccessController.doPrivileged()` المهملة (JEP 411 / JEP 486) (`SM-MIG-001`)، وفئات `SecurityManager` المخصصة ذات التحقق المتساهل (`SM-SEC-002`)، وقصور SecurityManager الداخلي دون عزل حاويات نظام التشغيل (`SM-SEC-003`)، وتوليد وصفات التحديث المؤتمتة لـ OpenRewrite (`SM-SEC-004`).
44. **مدقق Java HTTP/2 & HTTP/3 Rapid Reset وهجمات حرمان الخدمة لمضاعفة التدفقات**: تدقيق تكوينات Netty و Undertow و Jetty و Tomcat لحماية تدفقات إلغاء RST_STREAM السريعة (CVE-2023-44487) (`H2-SEC-001`)، وتخصيصات التدفقات المتزامنة غير المقيدة (`H2-SEC-002`)، وقنابل فك ضغط جدول ترويسات HPACK الديناميكي (`H2-SEC-003`)، وهجمات فيضان إطارات CONTINUATION (CVE-2024-27983) (`H2-SEC-004`).
45. **مدقق التكرار اللانهائي وقنابل التحليل في معالجة Jakarta JSON (JSON-P) & JSON-B**: تدقيق إجراءات التحليل في Jakarta JSON-P و Jackson و Gson لكشف استنزاف مكدس إلغاء التسلسل المتكرر (`JSON-SEC-001`)، وغياب قيود الحد الأقصى لطول السلاسل والعمق في StreamReadConstraints (`JSON-SEC-002`)، وأدوات الكتابة الافتراضية متعددة الأشكال غير الآمنة المؤدية لتنفيذ التعليمات البرمجية عن بُعد (`JSON-SEC-003`)، واستنزاف المعالج عبر مقاييس BigDecimal/BigInteger غير المقيدة (`JSON-SEC-004`).
46. **مدقق بيانات اعتماد AWS SDK v2 و Azure Identity وهجمات IMDSv1 SSRF واختطاف جلسات STS**: تدقيق تكامل حزم SDK السحابية لـ Java لكشف التراجع إلى EC2 IMDSv1 دون فرض رموز IMDSv2 (`CLOUD-SEC-001`)، وغياب externalId في تفويض الحسابات عبر AWS STS AssumeRole (`CLOUD-SEC-002`)، وبقاء بيانات الاعتماد المؤقتة الثابتة (`CLOUD-SEC-003`)، وسلاسل موفري بيانات الاعتماد الافتراضية المتساهلة (`CLOUD-SEC-004`).
47. **مدقق توجيه رسائل Apache Pulsar و RabbitMQ AMQP وحقن طوابير الرسائل الميتة (DLQ)**: تدقيق البنى المعتمدة على الرسائل لكشف حقن مفاتيح التوجيه الديناميكية (`AMQP-SEC-001`)، وحلقات إعادة التسليم اللانهائية للحبوب السامة في طوابير الرسائل الميتة (DLQ) (`AMQP-SEC-002`)، وغياب التشفير الشامل لحمولة الرسائل في مساحات الأسماء متعددة المستأجرين (`AMQP-SEC-003`)، والتراجع غير المشفر للاتصال بالوسيط عبر النص الصريح (`AMQP-SEC-004`).
48. **مدقق المفاتيح الخاصة المشفرة لملحق تشفير Java (JCE) والعبث بمستودع المفاتيح PKCS#12**: تدقيق مستودعات Java KeyStore (JKS و PKCS#12 و BCFKS) لكشف خوارزميات التشفير الضعيفة المعتمدة على كلمات المرور (`KEYSTORE-SEC-001`)، وغياب التحقق من سلامة MAC عند تحميل مستودعات PKCS#12 بكلمة مرور فارغة (`KEYSTORE-SEC-002`)، وكلمات المرور المضمنة في وسائط المنشئ (`KEYSTORE-SEC-003`)، ومثيلات `KeyStore.PasswordProtection` غير المغلقة أو غير المصفّرة (`KEYSTORE-SEC-004`).
49. **مدقق التكرار اللانهائي للرسائل وهجمات حرمان الخدمة عبر الانعكاس في gRPC Java و Protobuf**: تدقيق خوادم gRPC Java وواجهات العملاء وبيئة تشغيل Protobuf لكشف الحجم الأقصى غير المقيد للرسائل الواردة المسبب لحرمان الخدمة بنفاد الذاكرة (`GRPC-SEC-001`)، وتمكين انعكاس خادم gRPC في ملفات تعريف الإنتاج (`GRPC-SEC-002`)، وغياب مهلة الموعد النهائي لكل استدعاء RPC في سياق النقل (`GRPC-SEC-003`)، وحقن ترويسات بيانات gRPC الوصفية غير الصالحة (`GRPC-SEC-004`).
50. **مدقق انكشاف مقاييس Prometheus واستخراج تفريغ الذاكرة في Spring Boot Actuator & Micrometer**: تدقيق نقاط نهاية Spring Boot Actuator ومقاييس Micrometer لكشف انكشاف `/actuator/heapdump` غير المقيد الذي يسرّب كلمات المرور والمفاتيح (`ACTUATOR-SEC-001`)، ونقاط النهاية غير المصادق عليها على الواجهات العامة (`ACTUATOR-SEC-002`)، وتسريب متغيرات البيئة الحساسة عبر `/actuator/env` دون إخفاء القيم (`ACTUATOR-SEC-003`)، وهجمات DoS بتفجير تعددية وسوم Prometheus (`ACTUATOR-SEC-004`).
51. **محقق حالات السباق للأقفال الموزعة وحقن الأوامر في Redis / Lettuce & Redisson**: تدقيق عملاء Jedis و Lettuce و Redisson و Spring Data Redis لكشف حقن الأوامر عبر الدمج النصي في `eval()`/`execute()` (`REDIS-SEC-001`)، ومخاطر سباق انتهاء مهلة TTL للأقفال الموزعة دون تجديد تلقائي أو كتل `finally` (`REDIS-SEC-002`)، والتراجع إلى النقل بالنص الصريح (`redis://` بدون SSL) (`REDIS-SEC-003`)، وتضخم مخازن خطوط أنابيب Redis التفاعلية أو مسح المفاتيح الشامل (`REDIS-SEC-004`).
52. **محقق تنفيذ التعليمات البرمجية عن بُعد ومرشحات التسلسل في Apache Dubbo & Hessian2 RPC**: تدقيق إطار عمل Apache Dubbo RPC وبروتوكول Hessian2 لكشف غياب مرشحات التسلسل `SerializableClassChecker` المسببة لـ RCE (`DUBBO-SEC-001`)، وانكشاف واجهات إدارة QOS أو telnet غير المصادق عليها لحركة المرور الخارجية (`DUBBO-SEC-002`)، والتلاعب بالانعكاس العام عبر `GenericService.$invoke` (`DUBBO-SEC-003`)، وتنسيق سجل ZooKeeper/Nacos غير المشفر (`DUBBO-SEC-004`).
53. **محقق محرك أسرار HashiCorp Vault & Transit**: تدقيق برامج تشغيل Spring Cloud Vault و BetterCloud Vault لكشف رموز الجذر الثابتة (`VAULT-SEC-001`)، وغياب مستمعي تجديد عقود الإيجار (`VAULT-SEC-002`)، وتسجيل بيانات Transit بالنص الصريح (`VAULT-SEC-003`)، وتعطيل التحقق من SSL (`VAULT-SEC-004`).
54. **مدقق حقن CQL في Apache Cassandra & ScyllaDB**: تدقيق Datastax Java Driver و Spring Data Cassandra لكشف حقن CQL في `SimpleStatement` (`CASS-SEC-001`)، وعمليات مسح العنقود الكاملة عبر `ALLOW FILTERING` المسببة لـ DoS (`CASS-SEC-002`)، وغياب تشفير TLS للعقد (`CASS-SEC-003`)، واستنفاد الذاكرة عبر مجموعات النتائج غير المقسمة إلى صفحات (`CASS-SEC-004`).
55. **محقق اختطاف الجلسات في Apache Shiro & Spring Security**: تدقيق Apache Shiro و Spring Session لكشف مفاتيح تشفير AES RememberMe الثابتة (`SHIRO-SEC-001`)، وثغرات تثبيت الجلسة (`SHIRO-SEC-002`)، وتجاوز الصلاحيات عبر اجتياز مسار URL (`SHIRO-SEC-003`)، وغياب أعلام أمان ملفات تعريف الارتباط (`SHIRO-SEC-004`).
56. **محقق اكتشاف الخدمات في Netflix Eureka & Spring Cloud Consul**: تدقيق نقاط نهاية سجل الخدمات لكشف التسجيل غير المصادق عليه (`EUREKA-SEC-001`)، ونبضات HTTP بالنص الصريح دون mTLS (`EUREKA-SEC-002`)، وتسميم التوجيه عبر حقن البيانات الوصفية للمثيلات (`EUREKA-SEC-003`)، وعمليات بحث DNS SRV غير المتحقق منها (`EUREKA-SEC-004`).
57. **مدقق آليات الاسترجاع لقواطع الدائرة Resilience4j & Hystrix**: تدقيق تكوينات قاطع الدائرة لكشف ابتلاع استثناءات الاسترجاع الصامت الذي يتجاوز التفويض (`RESIL-SEC-001`)، وسعة طابور مجمع الخيوط غير المقيدة في bulkhead (`RESIL-SEC-002`)، وإقحام مدخلات المستخدم في وسوم المقاييس (`RESIL-SEC-003`)، وغياب التشتيت العشوائي jitter عند إعادة المحاولة (`RESIL-SEC-004`).
58. **محقق عزل محركات القوالب Apache Velocity & FreeMarker**: تدقيق محركات القوالب لكشف حقن القوالب من جانب الخادم (SSTI) عبر التقييم الديناميكي (`TEMPLATE-SEC-001`)، وتنفيذ الانعكاس غير الآمن عبر `TemplateClassResolver` (`TEMPLATE-SEC-002`)، واجتياز المسار في محمل الموارد (`TEMPLATE-SEC-003`)، وتعطيل الهروب التلقائي (`TEMPLATE-SEC-004`).
59. **مدقق حقن مسارات Apache Camel & Spring Integration**: تدقيق تدفقات تكامل المؤسسات لكشف حقن مسارات قائمة المستلمين الديناميكية (`CAMEL-SEC-001`)، والتلاعب بترويسة routing slip (`CAMEL-SEC-002`)، وإلغاء التسلسل غير الآمن عند unmarshaling (`CAMEL-SEC-003`)، ونقاط نهاية الوسطاء غير المشفرة (`CAMEL-SEC-004`).
60. **محقق رموز OIDC في Micronaut Security & Keycloak**: تدقيق محللات الرموز ومحولات Keycloak لكشف تجاوز انتهاء صلاحية الرمز عبر انحراف الساعة (`OIDC-SEC-001`)، وقبول خوارزمية JWS `'none'` (`OIDC-SEC-002`)، والتدوير غير الآمن لرموز التحديث (`OIDC-SEC-003`)، وسياسة CORS المتساهلة لعناوين الاستدعاء (`OIDC-SEC-004`).
61. **محقق حقن استعلامات Lucene في Apache Solr & Elasticsearch**: تدقيق عملاء البحث لكشف حقن صياغة استعلامات Lucene الخام (`SOLR-SEC-001`)، وتنفيذ التعليمات البرمجية عن بُعد عبر نصوص Painless الديناميكية (`SOLR-SEC-002`)، وهجمات DoS بذاكرة الترقيم العميق غير المقيد (`SOLR-SEC-003`)، ونقل عنقود البحث بالنص الصريح (`SOLR-SEC-004`).
62. **مدقق التلاعب بحالة سير العمل في Temporal & Camunda BPMN**: تدقيق تعريفات وعملاء سير العمل لكشف حقن الإشارات والاستعلامات الديناميكية (`WORKFLOW-SEC-001`)، ونقل العنقود غير المصادق عليه دون mTLS (`WORKFLOW-SEC-002`)، وهجمات DoS عبر حلقات سجل الأحداث غير المقيدة (`WORKFLOW-SEC-003`)، وإلغاء التسلسل عبر DataConverter غير موثوق (`WORKFLOW-SEC-004`).
63. **محقق شبكة البيانات في الذاكرة Apache Ignite & Hazelcast IMDG**: تدقيق شبكات الحوسبة والذاكرة المؤقتة الموزعة لكشف RCE عبر تحميل الفئات بين الأقران غير الآمن (`IMDG-SEC-001`)، وغياب تشفير TLS أثناء النقل (`IMDG-SEC-002`)، وبيانات اعتماد العنقود الثابتة (`IMDG-SEC-003`)، ووحدات التحكم الإدارية غير المصادق عليها (`IMDG-SEC-004`).
64. **مدقق حقن استعلامات الرسوم البيانية Neo4j & Apache TinkerPop Gremlin**: تدقيق عملاء قواعد البيانات الرسومية لكشف حقن استعلامات Cypher/Gremlin الخام (`GRAPH-SEC-001`)، وهجمات DoS عبر عمق اجتياز العلاقات غير المقيد (`GRAPH-SEC-002`)، وغياب تشفير TLS لبروتوكول Bolt (`GRAPH-SEC-003`)، وإجراءات APOC غير المقيدة (`GRAPH-SEC-004`).
65. **مدقق إلغاء تسلسل مخزن الحالة في Apache Flink & Spark Streaming**: تدقيق الواجهات الخلفية لحالة التدفق لكشف التسلسل العام أو Kryo غير الآمن (`STREAM-SEC-001`)، ونقاط التحقق والحفظ غير المشفرة في التخزين الموزع (`STREAM-SEC-002`)، وحقن تطور الحالة وترحيل المخطط (`STREAM-SEC-003`)، وهجمات DoS عبر استهلاك ذاكرة RocksDB الأصلية غير المقيد (`STREAM-SEC-004`).
66. **مدقق تسريب عناوين URL الموقعة مسبقًا في MinIO & AWS S3 Java SDK**: تدقيق عملاء تخزين الكائنات S3 لكشف فترات الصلاحية المفرطة لعناوين URL الموقعة مسبقًا (`S3-SEC-001`)، وتعيينات canned ACL العامة غير الآمنة (`S3-SEC-002`)، وغياب فرض التشفير من جانب الخادم (`S3-SEC-003`)، واجتياز مسار مفاتيح الكائنات (`S3-SEC-004`).
67. **محقق الحبوب السامة في طوابير الرسائل الميتة (DLQ) لـ Apache Pulsar & RabbitMQ**: تدقيق مستهلكي الرسائل لكشف حلقات إعادة تسليم الحبوب السامة اللانهائية (`QUEUE-SEC-001`)، وغياب حدود الاحتفاظ في DLQ واستنفاد تخزين الوسيط (`QUEUE-SEC-002`)، وعواصف إعادة التشغيل دون إزالة التكرار (`QUEUE-SEC-003`)، وإعادة توجيه الحمولات الحساسة غير المشفرة إلى DLQ (`QUEUE-SEC-004`).
68. **مدقق مرشحات التوجيه وتهريب الترويسات في Envoy & Spring Cloud Gateway**: تدقيق مسارات Spring Cloud Gateway وتكوينات مستوى التحكم Envoy Java لكشف حقن URI الديناميكية للمسارات (`GATEWAY-SEC-001`)، وتهريب ترويسات HTTP بين القفزات وتمرير `X-Forwarded-*` غير الموثوقة (`GATEWAY-SEC-002`)، وغياب مرشحات `RequestRateLimiter` (`GATEWAY-SEC-003`)، وعكس مصادر CORS الشاملة (`GATEWAY-SEC-004`).
69. **محقق Quarkus & Helidon MicroProfile Fault Tolerance**: تدقيق تكوينات `@Fallback` و `@Bulkhead` و `@Retry` و `@CircuitBreaker` لكشف غياب أهداف الاسترجاع وتسريب الاستثناءات الخام (`FAULT-SEC-001`)، وطوابير bulkhead غير المقيدة (`FAULT-SEC-002`)، وإعادات المحاولة اللانهائية أو غياب `abortOn` في الطرق الحساسة أمنيًا (`FAULT-SEC-003`)، وحقن تعددية وسوم قواطع الدائرة (`FAULT-SEC-004`).
70. **مدقق الأقفال الموزعة وحقن الذاكرة المؤقتة في Apache Geode & GemFire**: تدقيق استعلامات Geode/GemFire ووحدات الإدارة والأقفال لكشف حقن الدمج النصي في OQL (`GEODE-SEC-001`)، وانكشاف JMX غير المصادق عليه (`GEODE-SEC-002`)، وغياب تشفير SSL/TLS للعنقود والمحدد والخادم (`GEODE-SEC-003`)، وعقود إيجار الأقفال الموزعة غير المقيدة (`GEODE-SEC-004`).
71. **مدقق تنسيق سير العمل في Apache Airflow & Dagster**: تدقيق Apache Airflow Java SDK وعملاء Dagster لكشف حقن تكوين تشغيل DAG الديناميكي (`DAG-SEC-001`)، وواجهات برمجة التطبيقات التجريبية المهملة ونقل المصادقة بالنص الصريح (`DAG-SEC-002`)، وإلغاء تسلسل XCom (`DAG-SEC-003`)، وإطلاق دفعات DAG غير المقيدة (`DAG-SEC-004`).
72. **مدقق استعلامات OLAP في Apache Druid & ClickHouse**: تدقيق محرك Druid SQL وبرامج تشغيل ClickHouse JDBC لكشف دمج SQL الديناميكي (`OLAP-SEC-001`)، ومسح الدفعات المتجهية غير المقيد (`OLAP-SEC-002`)، وانكشاف المنسق غير المصادق عليه (`OLAP-SEC-003`)، والنقل بالنص الصريح (`OLAP-SEC-004`).
73. **مدقق أمان محلل النصوص في OpenSearch & Apache Lucene**: تدقيق محللات النصوص والملحقات المخصصة في Lucene/OpenSearch لكشف أنماط ReDoS متعددة الحدود (`SEARCH-SEC-005`)، وتخصيصات مخازن مصفوفات البايت غير المقيدة (`SEARCH-SEC-006`)، وهروب ملحقات Java Security Manager (`SEARCH-SEC-007`)، ونقل العنقود غير المصادق عليه (`SEARCH-SEC-008`).
74. **مدقق أدوات وكلاء APM في Apache Pinpoint & SkyWalking**: تدقيق أدوات `ByteBuddy` و `ClassFileTransformer` لكشف حقن بايت كود التمهيد (`APM-SEC-001`)، وإرفاق الوكلاء غير الموقعين (`APM-SEC-002`)، والأسرار غير المقنّعة في نطاقات التتبع (`APM-SEC-003`)، ونقاط نهاية المجمّع غير المصادق عليها (`APM-SEC-004`).
75. **محقق أمان محرك الاستعلام الموزع Presto & Trino**: تدقيق تكاملات `ClientSession` و JDBC في Trino/Presto لكشف حقن خصائص الجلسة (`TRINO-SEC-001`)، واستيفاء SQL الديناميكي في الفهارس (`TRINO-SEC-002`)، ونقاط نهاية HTTP للمنسق غير المصادق عليها (`TRINO-SEC-003`)، وحدود ذاكرة الاستعلام غير المقيدة (`TRINO-SEC-004`).
76. **محقق أمان عملاء ووسطاء MQTT في Eclipse Mosquitto & HiveMQ**: تدقيق عملاء Java ووسطاء MQTT في Paho و HiveMQ لكشف الحقن الديناميكي لمرشحات الموضوعات (`MQTT-SEC-001`)، واستنزاف طوابير الجلسات الدائمة (`MQTT-SEC-002`)، واتصالات الوسيط بالنص الصريح عبر `tcp://` على المنفذ 1883 (`MQTT-SEC-003`)، وحمولات الرسائل متعددة المستأجرين غير المصادق عليها (`MQTT-SEC-004`).

---

## التثبيت واستخدام سطر الأوامر (CLI)

### التثبيت المستقل
```bash
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore
npm link
```

### أوامر CLI وأمثلة التنفيذ

```bash
# 1. مسح شامل قياسي للمشروع (SAST و SCA)
node bin/cli.mjs ./src

# 2. فحص متعدد الخيوط مع تفعيل التخزين المؤقت
node bin/cli.mjs . --threads 8 --cache

# 3. تتبع التلوث الموزع للخدمات المصغرة
node bin/cli.mjs . --microservices

# 4. توليد بذور اختبار DAST وحزم Jazzer للثغرات المكتشفة
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. تحليل التلوث عبر الوحدات البرمجية في Monorepo
node bin/cli.mjs . --monorepo

# 6. إثراء الفحص بتدفق نصائح الأمان OSV المباشر
node bin/cli.mjs . --advisory-file advisories.json

# 7. التدقيق باستخدام مخزن استثناءات SARIF
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. تسجيل استثناء جديد مع توثيق السبب
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "استعلام تحليلي داخل VPC خاص"

# 9. توليد رقع الإصلاح التلقائية
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. تطبيق رقع الإصلاح مباشرة على الملفات
node bin/cli.mjs ./src --remediate

# 11. تشغيل خادم بروتوكول اللغة (LSP v3.17)
node bin/cli.mjs --lsp

# 12. مزامنة التخزين المؤقت لـ CI مع S3 أو HTTP
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. تخليق PoC لإثبات الثغرات واختبارات JUnit 5
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. تصدير مجسات eBPF وسياسات Tetragon الأمنية
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. تصدير شهادة VEX موثقة رقميًا لـ CycloneDX v1.5
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. فحص بيئة WebAssembly المعزولة وتوليد سياسات WASI
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. تشغيل بوت مراجعة طلبات السحب CI/CD على الفروقات
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. تدقيق خيوط Project Loom الافتراضية
node bin/cli.mjs ./src --audit-loom

# 19. تنفيذ وصفات أمان OpenRewrite وتصدير الرقعة
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. تدقيق أمان ذاكرة GraalVM و Panama FFM
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. تدقيق نماذج الذكاء الاصطناعي AI/ML والذاكرة
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. تدقيق التشفير ما بعد الكم وإنشاء خطة الهجرة
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. تشغيل جدار حماية التبعيات المستمر
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. تدقيق التخزين المؤقت المسبق AOT في Java 25
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. تدقيق تدفقات Jakarta REST & MicroProfile التفاعلية
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. تدقيق تكوين وحدات HSM و SunPKCS11
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. تدقيق هويات أعباء العمل Zero-Trust SPIFFE/SPIRE
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. تدقيق عداد مراجع Netty ByteBuf وتسريبات الذاكرة
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. تدقيق عزل بيئة GraalVM Polyglot للبرامج النصية
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. تدقيق التتبع الموزع لـ OpenTelemetry وانتشار W3C baggage
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. تدقيق المصادقة المتبادلة Kerberos GSS-API وكشف إعادة تشغيل التذاكر
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. تدقيق تكامل موفري أمان هندسة تشفير Java (JCA)
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. تدقيق الأحداث المخصصة وملفات .jfc لـ Java Flight Recorder (JFR)
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. تدقيق إثبات الحيازة DPoP وربط رموز MTLS في OAuth 2.1 / OIDC
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. تدقيق تصفير الأسرار الثابتة ونظافة الذاكرة
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json

# 36. تدقيق تواقيع OpenPGP وسلامة سلسلة المفاتيح
node bin/cli.mjs ./src --audit-pgp --pgp-keyring pubring.asc --pgp-report pgp-report.json

# 37. تدقيق حدود JNI وأمان المؤشرات الأصلية
node bin/cli.mjs . --audit-jni --jni-report jni-report.json

# 38. تدقيق إهمال SecurityManager وتوليد وصفة OpenRewrite
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. تدقيق تكوينات HTTP/2 Rapid Reset ومضاعفة التدفقات
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. تدقيق التكرار وقنابل التحليل في Jakarta JSON
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. تدقيق بيانات اعتماد Cloud SDK والتراجع إلى IMDSv1 SSRF
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. تدقيق عمق استعلامات GraphQL واستبطان المخطط
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. تدقيق حقن SQL التفاعلي واستنفاد حوض الاتصالات في R2DBC
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. تدقيق سياق التتبع الموزع Zipkin و Jaeger B3
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. تدقيق توجيه رسائل Apache Pulsar و RabbitMQ AMQP وحلقات الحبوب السامة في DLQ
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. تدقيق خوارزميات PBE الضعيفة والعبث بمستودع مفاتيح Java (JKS/PKCS#12)
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. تدقيق حجم رسائل gRPC غير المقيد وحرمان الخدمة عبر الانعكاس في بيئة الإنتاج
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. تدقيق تفريغ ذاكرة Spring Boot Actuator وهجمات DoS للمقاييس
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. تدقيق حالات سباق الأقفال الموزعة وحقن الأوامر في Redis
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. تدقيق مرشحات تسلسل Apache Dubbo RPC وانكشاف QOS
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. تدقيق إبطال رموز HashiCorp Vault وتجديد الإيجار وتسريبات Transit
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. تدقيق حقن CQL و ALLOW FILTERING والمسح غير المقيد في Apache Cassandra & ScyllaDB
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. تدقيق تثبيت الجلسة وإلغاء تسلسل RememberMe في Apache Shiro & Spring Security
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. تدقيق اكتشاف خدمات Netflix Eureka & Spring Cloud Consul ونقاط النهاية غير المشفرة
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. تدقيق ابتلاع الاستثناءات في الاسترجاع وهجمات DoS لمجمعات الخيوط في Resilience4j & Hystrix
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. تدقيق حقن القوالب (SSTI) واجتياز المسار في Apache Velocity & FreeMarker
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. تدقيق حقن المسارات الديناميكية والتلاعب بالترويسات في Apache Camel & Spring Integration
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. تدقيق إعادة تشغيل رموز OIDC وتجاوز انحراف الساعة في Micronaut Security & Keycloak
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. تدقيق حقن استعلامات Lucene وتنفيذ Painless عن بُعد في Apache Solr & Elasticsearch
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. تدقيق حقن الإشارات والاستعلامات والنقل في سير عمل Temporal & Camunda BPMN
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. تدقيق تحميل فئات الأقران وتشفير TLS للعنقود في Apache Ignite & Hazelcast
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. تدقيق حقن Cypher/Gremlin وقنابل الاجتياز في Neo4j & TinkerPop Gremlin
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. تدقيق إلغاء تسلسل الحالة ونقاط التحقق في Apache Flink & Spark Streaming
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. تدقيق صلاحية عناوين URL الموقعة مسبقًا وقوائم ACL للكائنات في MinIO & AWS S3
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. تدقيق إعادة تسليم الحبوب السامة وعواصف إعادة التشغيل في DLQ لـ Apache Pulsar & RabbitMQ
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. تدقيق المسارات الديناميكية وتهريب الترويسات و CORS في Envoy & Spring Cloud Gateway
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. تدقيق الاسترجاع وحواجز العزل وتضخم إعادة المحاولة في MicroProfile Fault Tolerance
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. تدقيق حقن OQL وانكشاف JMX وتشفير TLS والأقفال الموزعة في Apache Geode & GemFire
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. تدقيق تسميم مخططات Apache Kafka Streams وسجلات changelog النصية والمخازن غير المقيدة
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. تدقيق حقن SQL في Spring & Jakarta Batch والتخطي/إعادة المحاولة غير المقيدة وتسريبات الاعتماد
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. تدقيق بيانات الاعتماد الثابتة واجتياز المسارات واستنزاف الذاكرة OOM في Apache Iceberg & Delta Lake
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. تدقيق حقن DAG الديناميكي وإلغاء تسلسل XCom واستنفاد مجمعات الخيوط في Apache Airflow & Dagster
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. تدقيق دمج SQL الديناميكي وهجمات المسح المتجهي وتشفير TLS في Apache Druid & ClickHouse JDBC
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. تدقيق ReDoS لمحللات النصوص المخصصة وتخصيص مخازن البايت والهروب من العزل في OpenSearch & Lucene
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. تدقيق أدوات البايت كود لوكلاء APM وتواقيع JAR وقياس النطاقات عن بُعد في Apache Pinpoint & SkyWalking
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. تدقيق حقن خصائص الجلسة واستيفاء SQL في الفهارس وحدود ذاكرة الاستعلام في Presto & Trino
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. تدقيق حقن موضوعات MQTT وطوابير الجلسات غير المتصلة وتشفير TLS للوسيط في Eclipse Mosquitto & HiveMQ
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## واجهة برمجة التطبيقات (API)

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

// 1. فحص متوازٍ عبر خيوط متعددة (WorkerPool)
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
console.log(`تم الفحص خلال ${asyncResult.scanTimeMs} ملي ثانية، النتائج: ${asyncResult.findings.length}`);

// 2. توثيق VEX المشفر (CycloneDX و in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'my-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`حالة توثيق VEX: ${isVerified.valid}`);

// 3. التحقق من سياسة بيئة تشغيل WebAssembly (.wasm) المعزولة
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. بوت مراجعة طلبات السحب CI/CD المستقل
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`حكم مراجعة PR: ${prReviewResult.event} (المستحدثة: ${prReviewResult.introduced.length})`);

// 5. مزامنة التخزين المؤقت الموزع لـ CI (AWS S3 SigV4 أو HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. توليد إثبات المفهوم PoC للاستغلال وحزم اختبار JUnit 5
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. توليد مجسات Linux eBPF bpftrace وسياسات Cilium Tetragon
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. تدقيق خيوط Project Loom الافتراضية ومخاطر التزامن في Java 21
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`نتائج تزامن الخيوط الافتراضية: ${loomFindings.length}`);

// 9. إعادة الهيكلة الدلالية OpenRewrite (هجرة Jakarta و Spring 6 والتشفير)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`تعديلات OpenRewrite: ${rewriteOutcome.totalChanges} عبر ${rewriteOutcome.filesModified} ملفات`);

// 10. تدقيق أمان ذاكرة GraalVM Native Image و Panama FFM
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. تدقيق تحميل نماذج الذكاء الاصطناعي AI/ML وأبعاد المصفوفات
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. التحقق من التشفير ما بعد الكم (PQC) وهجرة NIST FIPS
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. جدار حماية التبعيات المستمر وتحليل إمكانية الوصول VEX
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`حالة جدار حماية التبعيات: ${firewallOutcome.verdict} (ثغرات CVE قابلة للوصول: ${firewallOutcome.summary.reachableVulnerabilities})`);

// 14. تدقيق التخزين المؤقت المسبق AOT وتهيئة الفئات في Java 25
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. التحقق من تدفقات الأمان التفاعلية في Jakarta REST & MicroProfile
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. تدقيق وحدات HSM وتكوين SunPKCS11
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. التحقق من هوية أعباء العمل Zero-Trust SPIFFE/SPIRE و mTLS
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. كاشف تسريبات ذاكرة Netty ByteBuf ومحلل الأداء
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. تدقيق عزل بيئة GraalVM Polyglot للبرامج النصية
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. تدقيق سياق التتبع الموزع W3C TraceContext و Baggage
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. تدقيق المصادقة المتبادلة وإعادة التشغيل في Kerberos / SPNEGO
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. تدقيق تكامل موفري أمان هندسة تشفير Java (JCA)
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. تدقيق الأحداث المخصصة والقياس عن بعد الحساس لـ Java Flight Recorder (JFR)
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. تدقيق إثبات الحيازة DPoP وربط رموز MTLS في OAuth 2.1 / OIDC
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. تدقيق تصفير الأسرار الثابتة وتطهير ذاكرة JVM
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. التحقق التشفيري من توقيعات Bouncy Castle OpenPGP وسلامة سلسلة المفاتيح
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. تدقيق حدود واجهة JNI وسلامة المؤشرات الخام
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. تدقيق إهمال SecurityManager والانتقال إلى البنية الحديثة الخالية من SM
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');

// 29. تدقيق Java HTTP/2 & HTTP/3 Rapid Reset ومضاعفة التدفقات
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. تدقيق التكرار وقنابل التحليل في Jakarta JSON Processing
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. تدقيق بيانات اعتماد Cloud SDK و IMDSv1 SSRF
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. تدقيق توجيه رسائل Apache Pulsar & RabbitMQ AMQP وحلقات الحبوب السامة في DLQ
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. تدقيق مستودع مفاتيح Java Cryptography Extension (JCE) KeyStore و PKCS#12
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. تدقيق التكرار اللانهائي وهجمات DoS عبر الانعكاس في gRPC Java & Protobuf
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. تدقيق انكشاف مقاييس Spring Boot Actuator & Micrometer
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. تدقيق الأقفال الموزعة وحقن الأوامر في Redis
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. تدقيق مرشحات تسلسل Apache Dubbo & Hessian2
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. تدقيق إبطال رموز HashiCorp Vault وتسريبات النص الصريح
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. تدقيق حقن Cassandra & ScyllaDB CQL و ALLOW FILTERING
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. تدقيق اختطاف جلسات Apache Shiro & Spring Security
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. تدقيق أمان اكتشاف خدمات Netflix Eureka و Spring Cloud Consul
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. تدقيق أمان قاطع الدائرة Resilience4j و Hystrix
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. تدقيق أمان محرك القوالب Apache Velocity و FreeMarker
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. تدقيق أمان المسارات والترويسات في Apache Camel & Spring Integration
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. التحقق من رموز OIDC في Micronaut Security & Keycloak
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. تدقيق حقن استعلامات Lucene في Apache Solr & Elasticsearch
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. تدقيق المسارات وتهريب الترويسات في Envoy & Spring Cloud Gateway
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 48. تدقيق الاسترجاع وحواجز العزل وإعادة المحاولة في MicroProfile Fault Tolerance
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 49. تدقيق حقن OQL و JMX و TLS والأقفال الموزعة في Apache Geode & GemFire
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 50. تدقيق أدوات البايت كود وتسريبات القياس عن بُعد لوكلاء APM في Apache Pinpoint & SkyWalking
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 51. تدقيق حقن خصائص الجلسة وأمان ذاكرة الاستعلام في Presto & Trino
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 52. تدقيق حقن موضوعات MQTT وأمان الوسيط لعملاء Eclipse Mosquitto & HiveMQ
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');
```

---

## التحقق ومجموعة الاختبارات

تم التحقق من كافة الخوارزميات وميزات محلل AST وقواعد الأمان ومجمعات خيوط العمل متعددة الخيوط ومحللات المستودعات الموحدة ومدققي Android ورسوم الاتصال الموزعة ومولدات الفحص العشوائي ومحركات التخزين المؤقت الموزعة ومولدي PoC ومولدي سياسات eBPF وشهادات VEX ومدققي بيئة WASM المعزولة ومحللي مخاطر خيوط Loom ومحدثي وصفات OpenRewrite ومدققي أمان ذاكرة GraalVM / Panama FFM الأصلية ومدققي إلغاء تسلسل نماذج AI/ML ومحققي انتقال PQC NIST FIPS وجدران حماية تبعيات سلسلة التوريد ومدققي تخزين AOT مؤقت Leyden ومدققي تدفقات Jakarta التفاعلية ومدققي مفاتيح HSM PKCS#11 ومدققي أعباء العمل Zero-Trust SPIFFE/SPIRE وكواشف تسريب Netty ByteBuf ومدققي عزل بيئة GraalVM Polyglot ومدققي التتبع الموزع OpenTelemetry ومدققي Kerberos GSS-API ومحققي تكامل موفري JCA ومدققي أحداث JFR المخصصة ومدققي ربط رموز OAuth 2.1 DPoP ومدققي تصفير الأسرار الثابتة ومدققي تشفير OpenPGP ومدققي أمان حدود JNI ومدققي إهمال SecurityManager ومدققي HTTP/2 Rapid Reset ومدققي قنابل محلل Jakarta JSON ومدققي اعتمادات Cloud SDK ومدققي عمق استعلامات GraphQL ومدققي SQL التفاعلي لـ R2DBC ومدققي تتبع B3 الموزع ومدققي توجيه رسائل Apache Pulsar و RabbitMQ AMQP ومدققي التلاعب بمستودع مفاتيح Java PKCS#12 ومدققي تكرار رسائل gRPC Java غير المقيد ومحققي إبطال رموز HashiCorp Vault وتسريبات Transit ومدققي حقن CQL في Apache Cassandra و ScyllaDB ومحققي اختطاف جلسات Apache Shiro ومحققي التلاعب باكتشاف خدمات Netflix Eureka و Consul ومدققي الاسترجاع لقواطع الدائرة Resilience4j و Hystrix ومحققي عزل محركات القوالب Apache Velocity و FreeMarker ومدققي حقن المسارات الديناميكية في Apache Camel و Spring Integration ومحققي رموز OIDC في Micronaut Security و Keycloak ومدققي حقن Lucene في Apache Solr و Elasticsearch ومدققي التلاعب بحالة سير عمل Temporal و Camunda BPMN ومحققي تنفيذ التعليمات البرمجية في Apache Ignite و Hazelcast IMDG ومدققي حقن استعلامات الرسوم البيانية Neo4j و Apache TinkerPop Gremlin ومدققي إلغاء تسلسل مخزن الحالة في Apache Flink و Spark Streaming ومدققي قوائم ACL للكائنات في MinIO و AWS S3 ومدققي طوابير DLQ في Apache Pulsar و RabbitMQ ومدققي Envoy & Spring Cloud Gateway ومحققي MicroProfile Fault Tolerance ومدققي ذاكرة التخزين المؤقت Apache Geode & GemFire ومدققي Apache Kafka Streams & Debezium CDC ومدققي Spring & Jakarta Batch ومدققي Apache Iceberg & Delta Lakehouse ومدققي DAG في Apache Airflow & Dagster ومدققي OLAP في Apache Druid & ClickHouse ومدققي محللات النصوص في OpenSearch & Lucene ومدققي APM في Apache Pinpoint & SkyWalking ومحققي محرك الاستعلام Presto & Trino ومحققي عملاء MQTT في Eclipse Mosquitto & HiveMQ عبر مشغل اختبار Node.js الأصلي (`node:test`) عبر 777 اختبارًا:

```bash
npm test
```

يغطي:
- مدقق أدوات البايت كود وحقن الفئات لوكلاء APM في Apache Pinpoint & SkyWalking (`ApmSecurityAuditor`، وحقن بايت كود التمهيد غير المتحقق منه عبر ByteBuddy/`ClassFileTransformer` `APM-SEC-001`، وغياب التحقق من التوقيع التشفيري لأرشيفات JAR المرفقة لوكلاء Java `APM-SEC-002`، وترويسات HTTP ومعاملات SQL غير المقنّعة في نطاقات التتبع `APM-SEC-003`، ونقاط نهاية مجمّع gRPC/REST غير المصادق عليها `APM-SEC-004`).
- محقق حقن خصائص الجلسة والهروب من الفهارس لمحرك الاستعلام الموزع Presto & Trino (`TrinoSecurityVerifier`، وحقن خصائص الجلسة غير المتحقق منه المتجاوز لتفويض الفهارس `TRINO-SEC-001`، واستيفاء سلاسل فهارس ومخططات SQL الخام `TRINO-SEC-002`، ونقاط نهاية HTTP للمنسق غير المصادق عليها `TRINO-SEC-003`، وتفريغ ذاكرة الاستعلامات غير المقيد المسبب لانهيارات OOM للعنقود `TRINO-SEC-004`).
- محقق اختطاف جلسات الوسيط وحقن الحمولات لعملاء MQTT في Eclipse Mosquitto & HiveMQ (`MqttSecurityVerifier`، والحقن الديناميكي غير المتحقق منه لمرشحات الموضوعات وأحرف البدل `MQTT-SEC-001`، واستنزاف ذاكرة طوابير عدم الاتصال الدائمة عبر `cleanSession=false` `MQTT-SEC-002`، واتصالات الوسيط بالنص الصريح عبر `tcp://` على المنفذ 1883 `MQTT-SEC-003`، وغياب التوقيع/المصادقة للحمولات في الوسطاء متعددي المستأجرين `MQTT-SEC-004`).
- مدققي حقن DAG في Apache Airflow & Dagster ودمج SQL في Apache Druid & ClickHouse OLAP و ReDoS لمحللات النصوص المخصصة في OpenSearch & Lucene (`DagSecurityAuditor`، `DAG-SEC-001`..`004`؛ `OlapSecurityAuditor`، `OLAP-SEC-001`..`004`؛ `TokenizerSecurityAuditor`، `SEARCH-SEC-005`..`008`).
- مدقق حقن مرشحات التوجيه وتهريب الترويسات في Envoy & Spring Cloud Gateway (`GatewaySecurityAuditor`، وحقن URI الديناميكية للمسارات وإعادة كتابة Envoy `GATEWAY-SEC-001`، وتهريب ترويسات HTTP بين القفزات وترويسات `X-Forwarded-*` غير الموثوقة `GATEWAY-SEC-002`، وغياب مرشحات `RequestRateLimiter` `GATEWAY-SEC-003`، ومصادر CORS الشاملة مع الاعتمادات وعكس الأصل `GATEWAY-SEC-004`).
- محقق مهلات الانتظار وتسريبات حواجز العزل للخيوط في Quarkus & Helidon MicroProfile Fault Tolerance (`FaultToleranceVerifier`، وغياب أهداف `@Fallback` وتسريب الاستثناءات الخام `FAULT-SEC-001`، وطوابير انتظار bulkhead غير المقيدة `FAULT-SEC-002`، وحلقات `@Retry` اللانهائية وغياب `abortOn` في طرق المصادقة `FAULT-SEC-003`، وحقن تعددية وسوم قواطع الدائرة والقياس عن بعد `FAULT-SEC-004`).
- مدقق طرد الأقفال الموزعة وحقن الذاكرة المؤقتة في Apache Geode & GemFire (`GeodeSecurityAuditor`، وحقن الدمج النصي في OQL `GEODE-SEC-001`، وانكشاف إدارة JMX غير المصادق عليها `GEODE-SEC-002`، وغياب تشفير SSL/TLS للعنقود والمحدد والخادم `GEODE-SEC-003`، وعقود إيجار الأقفال الموزعة غير المقيدة `GEODE-SEC-004`).
- مدقق إلغاء تسلسل مخزن الحالة والعبث بنقاط التحقق في Apache Flink و Spark Streaming (`StreamSecurityAuditor`، والتسلسل غير الآمن Kryo/Java `STREAM-SEC-001`، ونقاط التحقق غير المشفرة `STREAM-SEC-002`، وحقن ترقية المخطط `STREAM-SEC-003`، وهجمات DoS بذاكرة RocksDB `STREAM-SEC-004`).
- مدقق تسريب عناوين URL الموقعة مسبقًا وقوائم التحكم في الوصول غير الآمنة في MinIO و AWS S3 Java SDK (`S3SecurityAuditor`، وانتهاء صلاحية presigned المفرطة `S3-SEC-001`، وقوائم canned ACL العامة `S3-SEC-002`، وغياب التشفير من جانب الخادم SSE `S3-SEC-003`، واجتياز مسار مفتاح الكائن `S3-SEC-004`).
- محقق حلقات الحبوب السامة وعواصف إعادة التشغيل في طوابير الرسائل الميتة (DLQ) لـ Apache Pulsar و RabbitMQ (`QueueSecurityVerifier`، وحلقات إعادة التسليم اللانهائية `QUEUE-SEC-001`، وغياب حدود الاحتفاظ في DLQ `QUEUE-SEC-002`، وعواصف إعادة التشغيل بدون إزالة التكرار `QUEUE-SEC-003`، وإرسال البيانات الحساسة غير المشفرة `QUEUE-SEC-004`).
- مدقق التلاعب بحالة سير العمل وحقن الإشارات في Temporal و Camunda BPMN (`WorkflowSecurityAuditor`، وحقن الإشارات والاستعلامات الديناميكية `WORKFLOW-SEC-001`، ونقل العنقود غير المصادق عليه `WORKFLOW-SEC-002`، وحلقات سجل الأحداث غير المقيدة المسببة لـ DoS `WORKFLOW-SEC-003`، وإلغاء التسلسل عبر DataConverter غير موثوق `WORKFLOW-SEC-004`).
- محقق تنفيذ التعليمات البرمجية عن بُعد والذاكرة المؤقتة بالنص الصريح في Apache Ignite و Hazelcast IMDG (`ImdgSecurityVerifier`، و RCE عبر تحميل الفئات بين الأقران غير الآمن `IMDG-SEC-001`، وغياب تشفير TLS أثناء النقل `IMDG-SEC-002`، وبيانات اعتماد العنقود الثابتة `IMDG-SEC-003`، ووحدة التحكم الإدارية غير المصادق عليها `IMDG-SEC-004`).
- مدقق حقن استعلامات الرسوم البيانية وقنابل الاجتياز في Neo4j و Apache TinkerPop Gremlin (`GraphSecurityAuditor`، وحقن Cypher و Gremlin الخام `GRAPH-SEC-001`، وهجمات DoS بعمق اجتياز الرسم البياني غير المقيد `GRAPH-SEC-002`، وغياب تشفير Bolt TLS `GRAPH-SEC-003`، وإجراءات APOC غير المقيدة `GRAPH-SEC-004`).
- مدقق حقن المسارات الديناميكية لنقاط النهاية والتلاعب بالترويسات في Apache Camel و Spring Integration (`CamelSecurityAuditor`، وحقن المسارات الديناميكية `CAMEL-SEC-001`، والتلاعب بترويسة routing slip `CAMEL-SEC-002`، وإلغاء التسلسل غير الآمن عند unmarshaling `CAMEL-SEC-003`، ونقاط نهاية الوسطاء بالنص الصريح `CAMEL-SEC-004`).
- محقق تسريب رموز OIDC وهجمات إعادة التشغيل في Micronaut Security و Keycloak (`OidcSecurityVerifier`، وتجاوز انتهاء صلاحية الرمز عبر انحراف الساعة `OIDC-SEC-001`، وقبول خوارزمية JWS `'none'` `OIDC-SEC-002`، والتدوير غير الآمن لرموز التحديث `OIDC-SEC-003`، وسياسة CORS المتساهلة لعناوين الاستدعاء `OIDC-SEC-004`).
- محقق حقن استعلامات Lucene وتنفيذ Painless عن بُعد في Apache Solr و Elasticsearch (`SearchSecurityVerifier`، وحقن صياغة استعلامات Lucene الخام `SOLR-SEC-001`، و RCE عبر نصوص Painless الديناميكية `SOLR-SEC-002`، وهجمات DoS بذاكرة الترقيم العميق غير المقيد `SOLR-SEC-003`، ونقل عنقود البحث بالنص الصريح `SOLR-SEC-004`).
- محقق التلاعب بسجل اكتشاف الخدمات وهجمات MitM في Netflix Eureka و Spring Cloud Consul (`EurekaSecurityVerifier`، وعناوين `defaultZone` غير المصادق عليها لسجل الخدمات `EUREKA-SEC-001`، ونبضات HTTP بالنص الصريح وغياب mTLS `EUREKA-SEC-002`، وتسميم التوجيه عبر حقن البيانات الوصفية للمثيلات `EUREKA-SEC-003`، وعمليات بحث DNS SRV غير المتحقق منها وتسميم التخزين المؤقت `EUREKA-SEC-004`).
- مدقق حقن الاسترجاع واستنزاف مجمع الخيوط في Resilience4j و Hystrix (`ResilienceSecurityAuditor`، وابتلاع استثناءات الاسترجاع الصامت الذي يتجاوز التفويض `RESIL-SEC-001`، وسعة طابور مجمع الخيوط غير المقيدة في bulkhead `RESIL-SEC-002`، ومدخلات المستخدم في وسوم مقاييس قواطع الدائرة `RESIL-SEC-003`، وغياب التشتيت العشوائي jitter في إعادة المحاولة `RESIL-SEC-004`).
- محقق عزل محركات القوالب وحقن التعبيرات في Apache Velocity و FreeMarker (`TemplateSecurityVerifier`، وحقن القوالب من جانب الخادم عبر التقييم الديناميكي `TEMPLATE-SEC-001`، وتنفيذ الانعكاس غير الآمن عبر TemplateClassResolver `TEMPLATE-SEC-002`، واجتياز المسار في محمل الموارد النصية `TEMPLATE-SEC-003`، وتعطيل سياسة الهروب التلقائي وثغرات XSS المخزنة `TEMPLATE-SEC-004`).
- محقق إبطال الرموز وتسريبات النص الصريح في HashiCorp Vault Java Driver و Transit (`VaultSecurityVerifier`، ورموز الجذر والإدارة الثابتة في Vault `VAULT-SEC-001`، وغياب مستمع دورة حياة تجديد الإيجار `VAULT-SEC-002`، وتسجيل بيانات Transit غير المشفرة بالنص الصريح `VAULT-SEC-003`، وتعطيل التحقق من SSL `VAULT-SEC-004`).
- مدقق حقن CQL والمسح غير المقيد لنطاق مفاتيح الأقسام في Apache Cassandra و ScyllaDB (`CassandraSecurityAuditor`، وحقن CQL الديناميكي في العبارات `CASS-SEC-001`، وعمليات المسح الكاملة للعنقود عبر ALLOW FILTERING `CASS-SEC-002`، وغياب TLS بين العميل والعقدة `CASS-SEC-003`، واستنفاد الذاكرة عبر مجموعات النتائج غير المقسمة إلى صفحات `CASS-SEC-004`).
- محقق اختطاف الجلسات وإلغاء تسلسل RememberMe في Apache Shiro و Spring Security (`ShiroSecurityVerifier`، ومفاتيح تشفير AES RememberMe الافتراضية والثابتة `SHIRO-SEC-001`، وثغرات تثبيت الجلسة `SHIRO-SEC-002`، وتجاوز الصلاحيات عبر اجتياز مسار URL `SHIRO-SEC-003`، وأعلام ملفات تعريف الارتباط غير الآمنة `SHIRO-SEC-004`).
- مدقق انكشاف مقاييس Spring Boot Actuator و Micrometer Prometheus واستخراج تفريغ الذاكرة (`ActuatorSecurityAuditor`، وانكشاف تفريغ الذاكرة غير المقيد `ACTUATOR-SEC-001`، ونقاط نهاية actuator غير المصادق عليها `ACTUATOR-SEC-002`، وتسريب خصائص البيئة الحساسة `ACTUATOR-SEC-003`، وهجمات DoS بتفجير تعددية المقاييس `ACTUATOR-SEC-004`).
- محقق حالات السباق للأقفال الموزعة وحقن الأوامر في Redis / Lettuce و Redisson (`RedisSecurityVerifier`، وحقن الأوامر المباشر `REDIS-SEC-001`، وسباق انتهاء عقد إيجار القفل الموزع `REDIS-SEC-002`، والنقل بالنص الصريح دون SSL `REDIS-SEC-003`، وهجمات DoS لمخازن التدفق التفاعلي `REDIS-SEC-004`).
- محقق تنفيذ التعليمات البرمجية عن بُعد ومرشحات التسلسل في Apache Dubbo و Hessian2 RPC (`DubboSecurityVerifier`، وغياب مرشح التسلسل `DUBBO-SEC-001`، وانكشاف واجهات QOS/telnet الخارجية `DUBBO-SEC-002`، وانعكاس الاستدعاء العام `DUBBO-SEC-003`، وتنسيق السجل بالنص الصريح `DUBBO-SEC-004`).
- مدقق توجيه رسائل Apache Pulsar و RabbitMQ AMQP وحقن طوابير الرسائل الميتة (`AmqpSecurityAuditor`، وحقن مفتاح التوجيه الديناميكي `AMQP-SEC-001`، وحلقات الحبوب السامة في DLQ `AMQP-SEC-002`، وحمولة الرسائل الحساسة غير المشفرة `AMQP-SEC-003`، واتصالات الوسيط غير المشفرة بالنص الصريح `AMQP-SEC-004`).
- مدقق التلاعب بالأسرار المشفرة في Java KeyStore (JKS) و PKCS#12 (`KeystoreSecurityVerifier`، وخوارزميات PBE/MD5 الضعيفة القديمة `KEYSTORE-SEC-001`، والعبث بتنسيق ملفات JKS القديمة `KEYSTORE-SEC-002`، وكلمات مرور KeyStore الثابتة `KEYSTORE-SEC-003`، ومثيلات PasswordProtection غير المغلقة في الذاكرة `KEYSTORE-SEC-004`).
- مدقق التكرار اللانهائي لرسائل Protobuf وحرمان الخدمة عبر الانعكاس في gRPC Java (`GrpcSecurityVerifier`، وهجمات DoS بحجم الرسائل غير المقيد `GRPC-SEC-001`، وانعكاس الخادم الممكن في الإنتاج `GRPC-SEC-002`، وغياب مهلة الموعد النهائي لاتصالات RPC `GRPC-SEC-003`، وغياب اعتمادات استدعاء المصادقة `GRPC-SEC-004`).
- مدقق عمق استعلامات GraphQL واستبطان المخطط (`GraphqlSecurityAuditor`، وهجمات DoS بعمق الاستعلام غير المقيد `GQL-SEC-001`، والتكرار الدائري لأجزاء المخطط `GQL-SEC-002`، وتسريب استبطان المخطط في الإنتاج `GQL-SEC-003`، وتجميع ومضاعفة الاستعلامات غير المقيدة `GQL-SEC-004`).
- مدقق حقن SQL التفاعلي واستنفاد الحوض لقواعد البيانات التفاعلية R2DBC (`R2dbcSecurityVerifier`، واستعلامات SQL التفاعلية المدمجة نصيًا `R2DBC-SEC-001`، واستنفاد حوض الاتصالات التفاعلي غير المقيد `R2DBC-SEC-002`، وغياب مهلة إلغاء العبارات `R2DBC-SEC-003`، وعناوين URL للاتصال غير المشفرة `R2DBC-SEC-004`).
- مدقق حقن سياق التتبع الموزع وتسريبات Zipkin و Jaeger B3 (`B3TraceVerifier`، وحقن ترويسات B3 HTTP غير المعقمة `B3-SEC-001`، والتلاعب بعينات التتبع لإحداث DoS `B3-SEC-002`، وتسريب الاعتمادات الحساسة في B3 baggage `B3-SEC-003`، وغياب التشفير عبر TLS في مبلّغ Zipkin/Jaeger `B3-SEC-004`).
- مدقق Java HTTP/2 & HTTP/3 Rapid Reset وهجمات حجب الخدمة عبر مضاعفة التدفقات (`Http2SecurityAuditor`، فيضان Rapid Reset `H2-SEC-001`، تدفقات متزامنة غير مقيدة `H2-SEC-002`، قنابل فك ضغط HPACK `H2-SEC-003`، فيضان إطارات CONTINUATION `H2-SEC-004`).
- مدقق التكرار اللانهائي وقنابل التحليل في Jakarta JSON Processing (JSON-P) & JSON-B (`JsonParserAuditor`، استنزاف مكدس JVM `JSON-SEC-001`، غياب StreamReadConstraints `JSON-SEC-002`، تنفيذ التعليمات البرمجية RCE عبر الكتابة المتعددة الأشكال `JSON-SEC-003`، استنزاف وحدة المعالجة المركزية عبر BigDecimal `JSON-SEC-004`).
- مدقق بيانات اعتماد السحابة AWS SDK v2 & Azure Identity IMDSv1 SSRF واختطاف جلسات STS (`CloudCredentialAuditor`، التراجع إلى EC2 IMDSv1 `CLOUD-SEC-001`، غياب externalId في AssumeRole `CLOUD-SEC-002`، استمرار الرموز المؤقتة الثابتة `CLOUD-SEC-003`، سلاسل الاعتماد الافتراضية المفرطة `CLOUD-SEC-004`).
- محقق توقيعات Bouncy Castle OpenPGP والتشفير المنفصل المدرع (`OpenPgpVerifier`، انتهاء صلاحية المفاتيح الفرعية للتوقيع وإلغاؤها دون تحقق `PGP-SEC-001`، خوارزميات التجزئة الضعيفة MD5/SHA-1 `PGP-SEC-002`، غياب التحقق من سلامة سلسلة المفاتيح والبصمة `PGP-SEC-003`، تهريب تدفقات نصوص ASCII المدرعة غير المفحوصة `PGP-SEC-004`).
- مدقق تعقيم حدود واجهة Java الأصلية (JNI) وسلامة المؤشرات الخام (`JniBoundaryAuditor`، حسابات الإزاحة والطول غير المتحقق منها في حدود JNI `JNI-SEC-001`، غياب تحرير المخازن المؤقتة الحرجة لـ JNI `JNI-SEC-002`، حالات استثناءات JNI غير المفحوصة قبل العودة `JNI-SEC-003`، تحميل المكتبات المشتركة الأصلية غير الموثوقة `JNI-SEC-004`).
- محقق إهمال Java Security Manager والبنية الحديثة الخالية من SM (`SecurityManagerAuditor`، استدعاء Java Security Manager و AccessController المهملين `SM-MIG-001`، تصعيد الامتيازات والتجاوز المتساهل في SecurityManager المخصص `SM-SEC-002`، الاعتماد على SecurityManager الداخلي دون عزل حاويات نظام التشغيل `SM-SEC-003`، توليد وصفات التحديث المؤتمتة لـ OpenRewrite `SM-SEC-004`).
- أحداث Java Flight Recorder (JFR) المخصصة وتسريبات القياس عن بعد (`JfrEventAuditor`, `JFR-SEC-001`..`004`).
- إثبات الحيازة عبر TLS المتبادل وربط رموز DPoP في Enterprise OIDC / OAuth 2.1 (`DpopMtlsAuditor`, `OAUTH-SEC-001`..`004`).
- تصفير الأسرار الثابتة وتطهير كومة الذاكرة (`SecretZeroizationVerifier`, `ZERO-SEC-001`..`004`).
- محلل تلوث سياق التتبع الموزع W3C TraceContext و Baggage (`DistributedTraceAuditor`, `TRACE-SEC-001`..`004`).
- مدقق إعادة تشغيل تذاكر Kerberos / SPNEGO واعتمادات GSS-API (`KerberosGssAuditor`, `KERB-SEC-001`..`004`).
- محقق تكامل موفري أمان هندسة تشفير Java (JCA) (`JcaProviderVerifier`, `JCA-SEC-001`..`004`).
- هوية أعباء عمل Zero-Trust SPIFFE/SPIRE (`SpiffeWorkloadVerifier`, `SPIFFE-SEC-001`..`004`).
- كاشف تسريبات Netty ByteBuf خارج الذاكرة المكدسة (`NettyLeakDetector`, `NETTY-SEC-001`..`004`).
- عزل بيئة GraalVM Polyglot للبرامج (`PolyglotIsolationAuditor`, `POLY-SEC-001`..`004`).
- التخزين المؤقت المسبق AOT في Java 25 (`AotCacheVerifier`, `AOT-SEC-001`..`004`).
- تدفقات Jakarta REST & MicroProfile التفاعلية (`ReactiveStreamVerifier`, `REAC-SEC-001`..`004`).
- وحدات أمان الأجهزة (HSM) و SunPKCS11 (`HsmKeyAuditor`, `HSM-SEC-001`..`004`).
- خيوط Project Loom الافتراضية في Java 21 (`VirtualThreadAnalyzer`، تثبيت الخيوط الناقلة في نطاقات `synchronized` `LOOM-SEC-001`، تسريب سياق `ThreadLocal` غير المقيد `LOOM-SEC-002`، مخاطر الإلغاء التعاوني في `StructuredTaskScope` `LOOM-SEC-003`، سباقات البيانات في المجموعات القابلة للتعديل المشتركة `LOOM-SEC-004`).
- وصفات الأمان التلقائية في OpenRewrite (`RecipeRunner`، `SECURITY_RECIPES`، ترحيل مساحات أسماء Jakarta EE، صياغة lambda DSL لـ Spring Security 6، تحديث التشفير من MD5/DES إلى SHA-256/AES-GCM، التسجيل ذو المعاملات، تخفيف مخاطر OWASP XXE، التشغيل التجريبي المحاكي وإعادة الهيكلة في الموضع).
- محقق أمان الذاكرة الأصلية و GraalVM (`NativeMemoryAuditor`، انكشاف العناصر الداخلية الحساسة في `reflect-config.json` لـ GraalVM `GRAAL-SEC-001`، إعادة تفسير الذاكرة غير المقيدة في Panama FFM لـ Java 22+ `FFM-SEC-001`، الاستخدام بعد التحرير لمؤشرات خارج الكومة `FFM-SEC-002`، انكشاف حدود المخازن المؤقتة غير المفحوصة في JNI القديم `JNI-SEC-001`).
- توثيق VEX المشفر (`VexAttestation`، CycloneDX v1.5، SPDX v3.0 JSON-LD، بيان in-toto v1.0، تغليف DSSE PAE، توقيعات Ed25519 و ECDSA P-256).
- التحقق من سياسة بيئة تشغيل WebAssembly المعزولة (`WasmPolicyAuditor`، فك ترميز LEB128 varuint، فحص أقسام WASM، حدود الذاكرة الخطية، سياسات قدرات WASI).
- بوت مراجعة طلبات السحب CI/CD التلقائي (`PrReviewer`، `PrDiffParser`، `PrReviewEngine`، فصل الثغرات المستحدثة عن الأساسية، تعليقات مراجعة GitHub المضمنة).
- التخزين المؤقت الموزع لـ CI (`DistributedCache`، محول `LocalCacheAdapter` الذري، `HttpCacheAdapter`، محول `S3CacheAdapter` الخالي من التبعيات بحسابات AWS SigV4 HMAC-SHA256).
- التحقق التلقائي من الاستغلال وتوليد إثبات المفهوم PoC (`PoCSynthesizer`، `ConstraintSolver`، أوامر curl، طلبات HTTP الخام RFC 7230، سكريبتات إعادة التشغيل Python، حزم اختبار JUnit 5، نضج شيفرة الاستغلال CVSS v3.1).
- مراقبة نواة Linux عبر eBPF (`EbpfPolicyGenerator`، `SYSCALL_PROBES`، سكريبتات bpftrace مع تصفية JVM، موارد Kubernetes Cilium Tetragon TracingPolicy، كود libbpf بلغة C).
- التقسيم المعجمي إلى رموز (هروب Unicode، الكتل النصية، فواصل الأرقام، التعليقات التوضيحية).
- محلل AST بطريقة Pratt لـ Java 8–21+ (السجلات Records، الفئات المغلقة sealed، مطابقة الأنماط `instanceof`، كتل `try-with-resources`، تعبيرات lambda).
- محلل AST لـ Kotlin 1.9/2.0+ (الفئات، الكائنات، دوال التمديد، تعبيرات lambda، قوالب السلاسل النصية، الكلمات المفتاحية السياقية).
- مدقق الأمان الثابت لـ Android Manifest (`ManifestAuditor`، المكونات المصدرة، الروابط العميقة `autoVerify`، الأعلام).
- قواعد أمان شيفرة AST لـ Android (`AndroidSecurityRules`، واجهات WebView، الوصول الشامل للملفات، تجاوز SSL، كائنات `PendingIntent` القابلة للتعديل).
- المتتبع الموزع ورسم الاتصال الموزع للخدمات المصغرة السحابية (`MicroserviceTracer`، `DistributedCallGraph`، Feign، gRPC، Kafka).
- مولد بذور اختبار DAST الديناميكي وحزم Jazzer (`FuzzSeedGenerator`).
- مجمع خيوط العمل متعدد الخيوط (`WorkerPool`، `scan_worker.mjs`، حدود الطابور، تحمل الأخطاء، عدم ترك عمليات معلقة).
- الرسم البياني لتتبع التلوث عبر الوحدات في المستودعات الموحدة للمؤسسات (`MonorepoGraph`، `<modules>` في Maven، `include` في Gradle، تدفقات البيانات بين الوحدات).
- تدفق نصائح الأمان المباشر (`AdvisoryStream`، مخطط OSV v1، التحقق التشفيري SHA-256، مطابقة فترات الإصدارات).
- مخزن قمع الخط الأساسي SARIF (`SuppressionStore`، مطابقة SHA-256 `lineHash` عند انزياح الأسطر، الصلاحية، تقسيم الحالات).
- تحليل أطر العمل (Spring Boot، Quarkus RESTEasy، وحدات تحكم Micronaut HTTP، رسم بياني لـ CDI beans).
- محرك تدفق البيانات الملوثة (قيم الإرجاع بين الإجراءات، سلاسل `StringBuilder`، تحييد دوال التعقيم).
- كشف سلاسل أدوات إلغاء التسلسل (Commons-Beanutils، ROME، Groovy).
- 12 عينة اختبار ضعيفة (نسبة استدعاء إيجابي حقيقي 100%).
- 12 عينة اختبار معقمة (نسبة إيجابيات كاذبة 0%).
- مولد رقع الإصلاح التلقائية (SQLi، SpEL، XXE، التشفير الضعيف).
- دورة حياة خادم بروتوكول اللغة (LSP)، التشخيص الفوري، والإصلاحات السريعة.
- الالتزام الدقيق بالمعادلة الرياضية لـ FIRST CVSS v3.1.
- تحليل تكوين البرمجيات متعدد المنشورات (خصائص `pom.xml` العودية، `build.gradle`، `gradle.lockfile`).

---

## الترخيص

MIT © 2026 WebSec-Nexus / Matteo Valenti. راجع [LICENSE](../../LICENSE-MIT) لمزيد من التفاصيل.
