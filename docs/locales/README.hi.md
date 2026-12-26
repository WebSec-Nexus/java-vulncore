# java-vulncore (हिन्दी दस्तावेज़ीकरण)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore** Java 8 से 21+ और Kotlin 1.9/2.0+ कोडबेस के लिए शून्य बाहरी रनटाइम निर्भरता (Zero-Dependency) और शुद्ध ESM आर्किटेक्चर पर आधारित एक एंटरप्राइज-ग्रेड स्टेटिक एप्लिकेशन सिक्योरिटी टेस्टिंग (SAST) और सॉफ्टवेयर कंपोजिशन एनालिसिस (SCA) ऑडिट इंजन है। प्रथम सिद्धांतों (First-Principles) से निर्मित कस्टम Pratt पार्सर के साथ, यह इंजन Apache Pinpoint और SkyWalking APM Java एजेंट के डायनामिक बाइटकोड इंस्ट्रूमेंटेशन, JAR हस्ताक्षर सत्यापन, ट्रेस स्पैन सीक्रेट मास्किंग और कलेक्टर ट्रांसपोर्ट ऑडिटिंग (`APM-SEC-001` से `APM-SEC-004`), Presto और Trino वितरित क्वेरी सेशन प्रॉपर्टी इंजेक्शन, कैटलॉग SQL इंटरपोलेशन, कोऑर्डिनेटर प्रमाणीकरण और क्वेरी मेमोरी OOM सत्यापन (`TRINO-SEC-001` से `TRINO-SEC-004`), Eclipse Mosquitto और HiveMQ MQTT डायनामिक टॉपिक फ़िल्टर इंजेक्शन, स्थायी ऑफ़लाइन कतार थकावट, प्लेनटेक्स्ट ब्रोकर URI और पेलोड प्रमाणीकरण सत्यापन (`MQTT-SEC-001` से `MQTT-SEC-004`), Apache Airflow Java SDK और Dagster ट्रिगर डायनामिक DAG रन कॉन्फ़िगरेशन इंजेक्शन, XCom डिसेरिएलाइज़ेशन और थ्रेड पूल थकावट ऑडिटिंग (`DAG-SEC-001` से `DAG-SEC-004`), Apache Druid और ClickHouse JDBC डायनामिक SQL संयोजन, वेक्टर स्कैन मेमोरी DoS और TLS ऑडिटिंग (`OLAP-SEC-001` से `OLAP-SEC-004`), OpenSearch और Apache Lucene कस्टम टोकनाइज़र बाइटकोड सैंडबॉक्सिंग, बाइट बफ़र आवंटन और रेगेक्स ReDoS ऑडिटिंग (`SEARCH-SEC-005` से `SEARCH-SEC-008`), Apache Kafka Streams और Debezium CDC स्कीमा रजिस्ट्री पॉइज़निंग और Avro रिफ्लेक्शन डिसेरिएलाइज़ेशन ऑडिटिंग (`KAFKA-SEC-001` से `KAFKA-SEC-004`), Spring और Jakarta Batch (JSR 352) जॉब पैरामीटर SQL इंजेक्शन, असीमित skip/retry और क्रेडेंशियल दृढ़ता ऑडिटिंग (`BATCH-SEC-001` से `BATCH-SEC-004`), Apache Iceberg और Delta Lake JVM टेबल प्रारूप क्लाउड क्रेडेंशियल वेंडिंग और विभाजन पथ ट्रैवर्सल ऑडिटिंग (`LAKE-SEC-001` से `LAKE-SEC-004`), Envoy और Spring Cloud Gateway रूट फ़िल्टर इंजेक्शन और हेडर स्मगलिंग ऑडिटिंग (`GATEWAY-SEC-001` से `GATEWAY-SEC-004`), Quarkus और Helidon MicroProfile Fault Tolerance टाइमआउट, फ़ॉलबैक रिसाव और बल्कहेड सत्यापन (`FAULT-SEC-001` से `FAULT-SEC-004`), Apache Geode और GemFire वितरित लॉक निष्कासन और OQL कैश इंजेक्शन ऑडिटिंग (`GEODE-SEC-001` से `GEODE-SEC-004`), Apache Flink और Spark Streaming स्टेट स्टोर डिसेरिएलाइज़ेशन और चेकपॉइंट छेड़छाड़ ऑडिटिंग (`STREAM-SEC-001` से `STREAM-SEC-004`), MinIO और AWS S3 Java SDK प्री-साइन्ड URL एक्सफ़िल्ट्रेशन और असुरक्षित ऑब्जेक्ट ACL ऑडिटिंग (`S3-SEC-001` से `S3-SEC-004`), Apache Pulsar और RabbitMQ डेड लेटर क्यू (DLQ) पॉइज़न पिल और रीप्ले स्टॉर्म सत्यापन (`QUEUE-SEC-001` से `QUEUE-SEC-004`), Temporal और Camunda BPMN कार्यप्रवाह स्थिति छेड़छाड़ और सिग्नल इंजेक्शन ऑडिटिंग (`WORKFLOW-SEC-001` से `WORKFLOW-SEC-004`), Apache Ignite और Hazelcast इन-मेमोरी डेटा ग्रिड (IMDG) रिमोट कोड निष्पादन और प्लेनटेक्स्ट कैश सत्यापन (`IMDG-SEC-001` से `IMDG-SEC-004`), Neo4j और Apache TinkerPop Gremlin ग्राफ़ क्वेरी इंजेक्शन और ट्रैवर्सल बम ऑडिटिंग (`GRAPH-SEC-001` से `GRAPH-SEC-004`), Apache Camel और Spring Integration डायनामिक रूट इंजेक्शन और हेडर छेड़छाड़ ऑडिटिंग (`CAMEL-SEC-001` से `CAMEL-SEC-004`), Micronaut Security और Keycloak OIDC टोकन एक्सफ़िल्ट्रेशन और रीप्ले हमला सत्यापन (`OIDC-SEC-001` से `OIDC-SEC-004`), Apache Solr और Elasticsearch Lucene क्वेरी इंजेक्शन और स्क्रिप्ट स्कोर RCE सत्यापन (`SOLR-SEC-001` से `SOLR-SEC-004`), Netflix Eureka और Spring Cloud Consul सेवा खोज रजिस्ट्री छेड़छाड़ और MitM सत्यापन (`EUREKA-SEC-001` से `EUREKA-SEC-004`), Resilience4j और Hystrix सर्किट ब्रेकर फ़ॉलबैक इंजेक्शन और थ्रेड पूल भुखमरी ऑडिटिंग (`RESIL-SEC-001` से `RESIL-SEC-004`), Apache Velocity और FreeMarker टेम्पलेट इंजन सैंडबॉक्सिंग और एक्सप्रेशन इंजेक्शन सत्यापन (`TEMPLATE-SEC-001` से `TEMPLATE-SEC-004`), HashiCorp Vault Java ड्राइवर और Transit सीक्रेट इंजन टोकन निरस्तीकरण और सादा पाठ रिसाव सत्यापन (`VAULT-SEC-001` से `VAULT-SEC-004`), Apache Cassandra और ScyllaDB CQL इंजेक्शन और असीमित विभाजन कुंजी रेंज स्कैन ऑडिटिंग (`CASS-SEC-001` से `CASS-SEC-004`), Apache Shiro और Spring Security सत्र अपहरण और RememberMe डिसेरिएलाइज़ेशन सत्यापन (`SHIRO-SEC-001` से `SHIRO-SEC-004`), Apache Pulsar और RabbitMQ AMQP संदेश रूटिंग और डेड लेटर क्यू इंजेक्शन ऑडिटिंग (`AMQP-SEC-001` से `AMQP-SEC-004`), Java Cryptography Extension (JCE) KeyStore और PKCS#12 छेड़छाड़ सत्यापन (`KEYSTORE-SEC-001` से `KEYSTORE-SEC-004`), gRPC Java और Protobuf अनंत संदेश पुनरावृत्ति और रिफ्लेक्शन सेवा से इनकार (DoS) सत्यापन (`GRPC-SEC-001` से `GRPC-SEC-004`), Spring Boot Actuator और Micrometer Prometheus मेट्रिक्स एक्सपोज़र और हीप डंप एक्सफ़िल्ट्रेशन ऑडिटिंग (`ACTUATOR-SEC-001` से `ACTUATOR-SEC-004`), Redis / Lettuce और Redisson रिएक्टिव वितरित लॉक रेस कंडीशन और कमांड इंजेक्शन सत्यापन (`REDIS-SEC-001` से `REDIS-SEC-004`), Apache Dubbo और Hessian2 RPC रिमोट कोड निष्पादन और सीरियलाइज़ेशन फ़िल्टर सत्यापन (`DUBBO-SEC-001` से `DUBBO-SEC-004`), GraphQL Java और Netflix DGS क्वेरी गहराई और आत्मनिरीक्षण निर्देश इंजेक्शन ऑडिटिंग (`GRAPHQL-SEC-001` से `GRAPHQL-SEC-004`), Spring Data R2DBC और रिएक्टिव रिलेशनल डेटाबेस SQL इंजेक्शन और कनेक्शन पूल भुखमरी सत्यापन (`R2DBC-SEC-001` से `R2DBC-SEC-004`), OpenZipkin Brave और Jaeger B3 मल्टी-हेडर ट्रेस संदर्भ इंजेक्शन और वितरित लॉग स्मगलिंग सत्यापन (`B3-SEC-001` से `B3-SEC-004`), Java HTTP/2 और HTTP/3 Rapid Reset (CVE-2023-44487) और स्ट्रीम मल्टीप्लेक्सिंग DoS ऑडिटिंग (`H2-SEC-001` से `H2-SEC-004`), Jakarta JSON Processing (JSON-P) और JSON-B अनंत पुनरावृत्ति और पार्सर बम सत्यापन (`JSON-SEC-001` से `JSON-SEC-004`), AWS SDK v2 और Azure Identity क्लाउड क्रेडेंशियल IMDSv1 SSRF और STS सत्र अपहरण ऑडिटिंग (`CLOUD-SEC-001` से `CLOUD-SEC-004`), Bouncy Castle OpenPGP और हस्ताक्षरित आर्मर क्रिप्टोग्राफ़िक सत्यापन (`PGP-SEC-001` से `PGP-SEC-004`), Java Native Interface (JNI) सीमा स्वच्छता और कच्चे पॉइंटर सुरक्षा ऑडिटिंग (`JNI-SEC-001` से `JNI-SEC-004`), Java Security Manager अप्रचलन और आधुनिक SM-मुक्त वास्तुकला सत्यापन (`SM-MIG-001` से `SM-SEC-004`), Java Flight Recorder (JFR) कस्टम इवेंट और संवेदनशील टेलीमेट्री रिसाव सत्यापन (`JFR-SEC-001` से `JFR-SEC-004`), एंटरप्राइज OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) और DPoP टोकन बाइंडिंग ऑडिटिंग (`OAUTH-SEC-001` से `OAUTH-SEC-004`), स्टेटिक सीक्रेट ज़ीरोइज़ेशन और JVM नेटिव हीप स्केवेंजिंग सुरक्षा सत्यापन (`ZERO-SEC-001` से `ZERO-SEC-004`), OpenTelemetry और W3C वितरित ट्रेस संदर्भ और Baggage Taint विश्लेषण (`TRACE-SEC-001` से `TRACE-SEC-004`), एंटरप्राइज Kerberos / SPNEGO टिकट रीप्ले और GSS-API सुरक्षा सत्यापन (`KERB-SEC-001` से `KERB-SEC-004`), Java Cryptography Architecture (JCA) कस्टम प्रदाता पंजीकरण और SPI अखंडता ऑडिटिंग (`JCA-SEC-001` से `JCA-SEC-004`), Zero-Trust SPIFFE/SPIRE वर्कलोड पहचान और mTLS SAN सत्यापन (`SPIFFE-SEC-001` से `SPIFFE-SEC-004`), रीयल-टाइम मेमोरी प्रोफाइलर और ऑफ-हीप Netty ByteBuf लीक डिटेक्शन (`NETTY-SEC-001` से `NETTY-SEC-004`), GraalVM Substrate VM Polyglot संदर्भ अलगाव ऑडिटिंग (`POLY-SEC-001` से `POLY-SEC-004`), Java 25 Ahead-of-Time (AOT) कैश और क्लास प्री-इनिशियलाइज़ेशन ऑडिटिंग (`AOT-SEC-001` से `AOT-SEC-004`), Jakarta REST और MicroProfile रिएक्टिव सुरक्षा स्ट्रीम सत्यापन (`REAC-SEC-001` से `REAC-SEC-004`), हार्डवेयर सुरक्षा मॉड्यूल (HSM) और SunPKCS11 नेटिव कुंजी जीवनचक्र ऑडिटिंग (`HSM-SEC-001` से `HSM-SEC-004`), AI/ML डीप लर्निंग मॉडल डिसेरिएलाइज़ेशन और टेंसर मेमोरी ऑडिटिंग (`AIML-SEC-001` से `AIML-SEC-004`), पोस्ट-क्वांटम क्रिप्टोग्राफी (PQC) और NIST FIPS 203/204/205 माइग्रेशन सत्यापन (`PQC-SEC-001` से `PQC-SEC-004`), आपूर्ति श्रृंखला SBOM पहुंच योग्यता विश्लेषण और निरंतर निर्भरता फ़ायरवॉल (`FW-SEC-001` से `FW-SEC-004`), Java 21 Project Loom वर्चुअल थ्रेड्स और Structured Concurrency रेस हैज़र्ड विश्लेषण (`LOOM-SEC-001` से `LOOM-SEC-004`), OpenRewrite स्वचालित घोषणात्मक सुरक्षा रेसिपी प्रवासन (Jakarta EE, Spring Security 6, क्रिप्टो आधुनिकीकरण, पैरामीटरीकृत लॉगिंग, OWASP XXE), मल्टी-आर्किटेक्चर GraalVM नेटिव इमेज डिस्क्रिप्टर निरीक्षण और Java 22+ Panama Foreign Function & Memory (FFM) / JNI मेमोरी सुरक्षा सत्यापन, Ed25519/ECDSA in-toto DSSE क्रिप्टोग्राफ़िक हस्ताक्षर के साथ CycloneDX v1.5 और SPDX v3.0 के लिए VEX सत्यापन, WebAssembly (.wasm) सैंडबॉक्स रनटाइम नीति सत्यापन और WASI क्षमता अलगाव, इनलाइन AST डायग्नोस्टिक्स और स्वचालित सुधार सुझावों वाला स्वायत्त CI/CD PR समीक्षा बॉट, उच्च-प्रदर्शन मल्टी-थ्रेडेड वर्कर पूल, एंटरप्राइज मोनोरिपो क्रॉस-मॉड्यूल taint ग्राफ़, क्लाउड-नेटिव माइक्रोसर्विसेज वितरित taint ट्रेसिंग (OpenFeign, gRPC, Kafka, RabbitMQ), Android Manifest और घटक सुरक्षा लेखापरीक्षक, डायनामिक DAST फ़ज़िंग सीड और Jazzer हार्नेस जनरेटर, AWS S3 / GCS SigV4 सिंक्रोनाइज़ेशन के साथ वितरित CI कैश, स्वचालित curl / Python / JUnit PoC संश्लेषण के साथ SAST शोषण सत्यापन, Linux eBPF कर्नेल ऑब्जर्वेबिलिटी और Cilium Tetragon रनटाइम नीति जनरेटर, क्रिप्टोग्राफ़िक ऑफ़लाइन स्नैपशॉट के साथ रीयल-टाइम OSV लाइव सलाह स्ट्रीम, लोकेशन ड्रिफ्ट प्रतिरोधी SARIF बेसलाइन दमन ट्राइएज स्टोर, Spring MVC, Jakarta EE, Quarkus और Micronaut के लिए इंटर-प्रोसीजरल taint प्रसार, नेटिव Language Server Protocol (LSP v3.17) डेमन, और स्वचालित रिमेडिएशन पैच जनरेशन प्रदान करता है।

```
[Node.js >= 18.0.0]  [शून्य बाहरी निर्भरता (Zero-Dependency)]  [OWASP Top 10 (2026 अनुपालन)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[Flink & Spark Streaming]  [MinIO & AWS S3 भंडारण]  [Pulsar & RabbitMQ DLQ]
[Temporal & Camunda कार्यप्रवाह]  [Ignite & Hazelcast IMDG]  [Neo4j & Gremlin ग्राफ़]
[Apache Camel रूट व हेडर ऑडिटर]  [Micronaut & Keycloak OIDC]  [Solr & ES इंजेक्शन]
[Netflix Eureka & Consul सत्यापनकर्ता]  [Resilience4j सर्किट ब्रेकर]  [Velocity & FreeMarker SSTI]
[HashiCorp Vault & Transit सत्यापनकर्ता]  [Cassandra CQL और स्कैन ऑडिटर]  [Apache Shiro और सत्र ऑडिटर]
[AMQP व Pulsar संदेश रूटिंग]  [KeyStore PKCS#12 सत्यापनकर्ता]  [gRPC DoS निरीक्षक]
[Spring Actuator & Micrometer]  [Redis लॉक रेस और इंजेक्शन]  [Dubbo RPC डिसेरिएलाइज़ेशन]
[GraphQL क्वेरी गहराई लेखापरीक्षक]  [R2DBC रिएक्टिव SQLi सत्यापनकर्ता]  [Zipkin और Jaeger B3 ट्रेसिंग]
[HTTP/2 Rapid Reset लेखापरीक्षक]  [Jakarta JSON पार्सर बम]  [Cloud SDK IMDSv1 SSRF]
[OpenPGP क्रिप्टोग्राफ़िक सत्यापनकर्ता]  [JNI सीमा सुरक्षा]  [SecurityManager माइग्रेशन]
[JFR टेलीमेट्री लीक सत्यापनकर्ता]  [OAuth 2.1 DPoP व MTLS]  [सीक्रेट ज़ीरोइज़ेशन सत्यापनकर्ता]
[W3C वितरित ट्रेसिंग]  [Kerberos SPNEGO रीप्ले]  [JCA प्रदाता अखंडता]
[Zero-Trust SPIFFE/SPIRE]  [Netty ByteBuf लीक डिटेक्टर]  [GraalVM Polyglot अलगाव]
[Project Leyden AOT कैश सुरक्षा]  [रिएक्टिव स्ट्रीम सत्यापनकर्ता]  [HSM PKCS#11 कुंजी जीवनचक्र]
[AI/ML मॉडल डिसेरिएलाइज़ेशन]  [NIST FIPS 203/204 PQC]  [निर्भरता फ़ायरवॉल और VEX ग्राफ़]
[Project Loom वर्चुअल थ्रेड्स]  [OpenRewrite सुरक्षा रेसिपी]  [Panama FFM और GraalVM सुरक्षा]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [WebAssembly सैंडबॉक्स नीति]  [स्वायत्त PR समीक्षा बॉट]
[Kotlin 1.9/2.0+ AST]  [Android Manifest ऑडिट]  [क्लाउड माइक्रोसर्विसेज Taint]
[DAST फ़ज़िंग सीड जनरेटर]  [वितरित CI S3/GCS कैश]  [शोषण सत्यापन PoCs]
[eBPF रनटाइम ऑब्जर्वेबिलिटी & Tetragon]  [Multi-Threaded Worker Pool]  [Cross-Module Taint Graph]
[OSV सुरक्षा सलाह स्ट्रीम]  [SARIF बेसलाइन और ट्राइएज स्टोर]  [LSP v3.17 डेमन]  [लाइसेंस: MIT]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 गणितीय इंजन]  [स्थायी SHA-256 AST कैश]
```

---

<details>
<summary><b>आर्किटेक्चर टोपोलॉजी और सबसिस्टम</b></summary>

```
Java और Kotlin सोर्स कोड / Android Manifest / बिल्ड मैनिफ़ेस्ट
        │
        ├── [1] लेक्सिकल स्ट्रीम विश्लेषण (JavaLexer & KotlinLexer)
        │       ├─ टोकनाइज़ेशन (यूनिकोड एस्केप्स, एनोटेशन, टेक्स्ट ब्लॉक """...""", स्ट्रिंग टेम्पलेट)
        │       └─ आधुनिक Kotlin व्याकरण (क्लास, इंटरफ़ेस, एक्सटेंशन फ़ंक्शन, लैम्ब्डा, सॉफ्ट कीवर्ड)
        │
        ├── [2] AST सिंटैक्टिक पुनर्निर्माण (JavaAstParser & KotlinParser)
        │       ├─ Java 8–21+ Pratt प्रेसीडेंस पार्सर (Records, Sealed क्लास, पैटर्न मैचिंग instanceof)
        │       └─ Kotlin 1.9/2.0+ AST नोड्स (एक्सटेंशन फ़ंक्शन, डेटा क्लास, When एक्सप्रेशन)
        │
        ├── [3] वितरित समवर्ती स्कैनिंग (WorkerPool & scan_worker.mjs)
        │       ├─ node:worker_threads के माध्यम से मल्टी-थ्रेडेड वर्कर पूल (--threads <N>)
        │       ├─ बैच कतार थ्रॉटलिंग, शून्य-ज़ोंबी प्रक्रिया समाप्ति और अनुक्रमिक फ़ॉलबैक
        │       └─ स्थायी SHA-256 AST इंक्रीमेंटल कैश (AstCache)
        │
        ├── [4] Android सुरक्षा और मैनिफ़ेस्ट उपप्रणाली (ManifestAuditor & AndroidSecurityRules)
        │       ├─ AndroidManifest.xml स्टेटिक ऑडिट (एक्सपोर्ट किए गए घटक, डीपलिंक autoVerify, फ़्लैग्स)
        │       ├─ WebView सुरक्षा (addJavascriptInterface, सार्वभौमिक फ़ाइल एक्सेस, SSL सत्यापन बाईपास)
        │       └─ स्टोरेज व IPC ऑडिट (MODE_WORLD_READABLE, म्यूटेबल PendingIntent)
        │
        ├── [5] क्लाउड-नेटिव माइक्रोसर्विसेज उपप्रणाली (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Spring Cloud OpenFeign इंटरफ़ेस मैपिंग (@FeignClient -> @RestController)
        │       ├─ gRPC Protobuf स्टब्स व सेवा हैंडलर (extends ...ImplBase)
        │       ├─ इवेंट-संचालित संदेश बस ट्रैकिंग (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ क्रॉस-सर्विस वितरित taint प्रवाह प्रसार (--microservices)
        │
        ├── [6] एंटरप्राइज मोनोरिपो और फ्रेमवर्क विश्लेषण (MonorepoGraph & CallGraph)
        │       ├─ Maven <modules> और Gradle include खोज (मल्टी-मॉड्यूल टोपोलॉजी)
        │       ├─ क्रॉस-मॉड्यूल कॉल ग्राफ़ लिंकेज और अंतर-मॉड्यूल taint प्रसार
        │       ├─ CDI इंजेक्शन बीन ग्राफ़िंग (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Quarkus RESTEasy Reactive और Micronaut HTTP कंट्रोलर
        │       └─ GraalVM Native-Image रिफ्लेक्शन कॉन्फ़िगरेशन ऑडिट (reflect-config.json)
        │
        ├── [7] इंटर-प्रोसीजरल Taint और गैजेट इंजन (TaintEngine & GadgetChainAnalyzer)
        │       ├─ स्रोत (@RequestParam, @PathVariable, @RequestBody, @RestQuery, @QueryValue)
        │       ├─ सिंक (InitialContext, Runtime.exec, Statement.executeQuery, SpEL, URL, ZipEntry)
        │       ├─ डिसेरिएलाइज़ेशन गैजेट चेन ह्यूरिस्टिक्स (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ StringBuilder व डेटा-प्रवाह वेरिएबल प्रसार ट्रैकिंग
        │       └─ सैनिटाइज़र सीमा जांच (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12 मुख्य सुरक्षा नियम और Android नियम (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, डिसेरिएलाइज़ेशन, कमांड इंजेक्शन, SQLi, SpEL, SSRF, XXE, WebView, Intents...
        │
        ├── [9] डायनामिक DAST फ़ज़िंग सीड जनरेटर (FuzzSeedGenerator)
        │       ├─ स्वचालित Jazzer Java टेस्ट हार्नेस जनरेशन (fuzzerTestOneInput)
        │       ├─ AFL++ / LibFuzzer टोकन शब्दकोश (.dict)
        │       └─ पहचाने गए सिंक पर ठोस सीड पेलोड संश्लेषण (--generate-seeds)
        │
        ├── [10] आपूर्ति श्रृंखला भेद्यता लेखापरीक्षक और लाइव सलाह स्ट्रीम (ScaEngine & AdvisoryStream)
        │       ├─ Maven pom.xml पुनरावर्ती प्रॉपर्टी इंटरपोलेशन और निर्भरता समाधान
        │       ├─ Gradle Groovy / Kotlin DSL और gradle.lockfile पार्सर
        │       ├─ लाइव OSV v1 / GHSA सलाह स्ट्रीम और SHA-256 क्रिप्टोग्राफ़िक ऑफ़लाइन स्नैपशॉट
        │       └─ गतिशील निष्कर्ष संवर्धन और Maven संस्करण अंतराल तुलनाकर्ता
        │
        ├── [11] SARIF बेसलाइन दमन और ट्राइएज स्टोर (SuppressionStore)
        │       ├─ स्थायी बेसलाइन भंडारण (.sarif-suppressions.json)
        │       ├─ SHA-256 लाइन हैशिंग (lineHash) द्वारा लोकेशन ड्रिफ्ट प्रतिरोधकता
        │       └─ ट्राइएज स्थिति (accepted, false_positive, mitigated, under_review) और समाप्ति ट्रैकिंग
        │
        ├── [12] वितरित CI क्लाउड कैश (DistributedCache)
        │       ├─ TTL और LRU निष्कासन के साथ स्थानीय परमाणु भंडारण (LocalCacheAdapter)
        │       ├─ Bearer टोकन प्रमाणीकरण के साथ HTTP REST एंडपॉइंट क्लाइंट (HttpCacheAdapter)
        │       └─ मूल SigV4 HMAC-SHA256 हस्ताक्षर के साथ AWS S3 और Google Cloud Storage (S3CacheAdapter)
        │
        ├── [13] SAST शोषण सत्यापन और ऑटो-PoC सिंथेसाइज़र (PoCSynthesizer & ConstraintSolver)
        │       ├─ औपचारिक AST पथ स्थिति और नियंत्रण-प्रवाह बाधा सॉल्वर
        │       ├─ चलने के लिए तैयार curl कमांड और कच्चे RFC 7230 HTTP वायर अनुरोध
        │       ├─ स्टैंडअलोन Python Requests रीप्ले स्क्रिप्ट (*_verify.py)
        │       └─ आत्मनिर्भर JUnit 5 / SpringBootTest Java शोषण परीक्षण हार्नेस
        │
        ├── [14] eBPF रनटाइम कर्नेल ऑब्जर्वेबिलिटी और डायनामिक नीति इंजन (EbpfPolicyGenerator)
        │       ├─ Syscall मैपिंग: execve (Cmd इंजेक्शन), openat (ट्रैवर्सल), connect (SSRF/JNDI)
        │       ├─ JVM प्रक्रिया फ़िल्टरिंग के साथ स्टैंडअलोन bpftrace प्रोब्स (.bt)
        │       ├─ Cilium Tetragon Kubernetes TracingPolicy YAML मैनिफ़ेस्ट
        │       └─ रिंग बफ़र आउटपुट के साथ स्टैंडअलोन libbpf / BCC C कोड (.bpf.c)
        │
        ├── [15] क्रिप्टोग्राफ़िक VEX सत्यापन उपप्रणाली (VexAttestation & in-toto DSSE)
        │       ├─ CycloneDX v1.5 VEX और SPDX v3.0 JSON-LD जनरेशन
        │       ├─ in-toto Attestation Specification v1.0 Statement एनकैप्सुलेशन
        │       └─ मूल Ed25519 और ECDSA P-256 हस्ताक्षरों के साथ DSSE Pre-Authentication Encoding (PAE)
        │
        ├── [16] WebAssembly सैंडबॉक्स नीति और बाइनरी लेखापरीक्षक (WasmPolicyAuditor)
        │       ├─ WASM बाइटकोड अनुभाग निरीक्षण (LEB128 varuints, लीनियर मेमोरी सीमाएं, WASI आयात)
        │       ├─ Java/Kotlin होस्ट AST नियम (असीमित मेमोरी, WASI पलायन, रिफ्लेक्शन/JNI रिसाव, SHA-256 जांच)
        │       └─ न्यूनतम-विशेषाधिकार WASI क्षमता सैंडबॉक्सिंग नीति निर्माण (JSON/YAML)
        │
        ├── [17] स्वायत्त CI/CD PR समीक्षा बॉट (PrReviewer & PrDiffParser)
        │       ├─ यूनिफाइड Git Diff पार्सर (जोड़ी गई पंक्तियां, हंक ऑफ़सेट, डिफ़ स्थिति)
        │       ├─ Diff-to-Findings मिलानकर्ता (नए बनाम पूर्व-मौजूदा बेसलाइन विभाजन)
        │       └─ इनलाइन डायग्नोस्टिक टिप्पणियों और पैच सुझावों के साथ GitHub PR Review API संश्लेषण
        │
        ├── [18] Project Loom वर्चुअल थ्रेड्स और Structured Concurrency उपप्रणाली (VirtualThreadAnalyzer)
        │       ├─ Synchronized स्कोप में पिन किए गए कैरियर थ्रेड ब्लॉकिंग जोखिम (LOOM-SEC-001 / CWE-400)
        │       ├─ उच्च समवर्तीता के तहत अनियंत्रित ThreadLocal स्थिति और संदर्भ रिसाव (LOOM-SEC-002 / CWE-488)
        │       ├─ StructuredTaskScope सहकारी रद्दीकरण और टाइमआउट जोखिम (LOOM-SEC-003 / CWE-653)
        │       └─ वर्चुअल थ्रेड कार्यों में साझा म्यूटेबल स्थिति व रेस जोखिम (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] OpenRewrite सिमेंटिक रिफैक्टरिंग उपप्रणाली (RecipeRunner & security_recipes.mjs)
        │       ├─ Jakarta EE नेमस्पेस माइग्रेशन (javax.* -> jakarta.*)
        │       ├─ Spring Security 6 आधुनिकीकरण (requestMatchers, lambda DSL)
        │       ├─ क्रिप्टोग्राफ़िक आधुनिकीकरण (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Log4j पैरामीटरीकृत लॉगिंग आधुनिकीकरण व OWASP XXE सुरक्षित फ़ैक्टरियां
        │       └─ Unified Diff (.patch) संश्लेषण, सिम्युलेटेड ड्राई-रन व सुरक्षित इन-प्लेस रिफैक्टरिंग
        │
        ├── [20] नेटिव मेमोरी और GraalVM सुरक्षा उपप्रणाली (NativeMemoryAuditor)
        │       ├─ GraalVM नेटिव इमेज रिफ्लेक्शन डिस्क्रिप्टर ऑडिट (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Panama Foreign Function & Memory (FFM) असीमित पुनर्व्याख्या (FFM-SEC-001 / CWE-119)
        │       ├─ Panama FFM सीमित क्षेत्र Use-After-Free और पॉइंटर अंकगणित (FFM-SEC-002 / CWE-416)
        │       └─ लेगेसी JNI अनियंत्रित बफ़र सीमाएं व नेटिव ब्रिज ओवरफ़्लो (JNI-SEC-001 / CWE-120)
        │
        ├── [21] AI/ML डीप लर्निंग मॉडल सुरक्षा उपप्रणाली (AimlModelAuditor)
        │       ├─ मॉडल डिसेरिएलाइज़ेशन और वेट्स लोडिंग सत्यापन (AIML-SEC-001 / CWE-502)
        │       ├─ कस्टम ऑपरेटर डायनामिक लाइब्रेरी निष्पादन (AIML-SEC-002 / CWE-829)
        │       ├─ रिमोट मॉडल रिपोजिटरी अंतर्ग्रहण और SSRF (AIML-SEC-003 / CWE-918)
        │       └─ असीमित टेंसर आयाम और मेमोरी थकावट (AIML-SEC-004 / CWE-400)
        │
        ├── [22] पोस्ट-क्वांटम क्रिप्टोग्राफी और NIST FIPS माइग्रेशन उपप्रणाली (PqcValidator)
        │       ├─ शोर एल्गोरिदम बनाम क्लासिकल असममित सार्वजनिक-कुंजी क्रिप्टो (RSA, ECDSA, ECDH) (PQC-SEC-001)
        │       ├─ पूर्व-मानक ड्राफ्ट पैरामीटर उपयोग (Kyber/Dilithium -> FIPS 203/204) (PQC-SEC-002)
        │       ├─ TLS हैंडशेक में हाइब्रिड Dual-KEM (X25519MLKEM768) का अभाव (PQC-SEC-003)
        │       ├─ क्वांटम डाउनग्रेड हमला वार्ता जोखिम (PQC-SEC-004)
        │       └─ स्वचालित माइग्रेशन योजना जनरेटर (NIST FIPS 203 ML-KEM और FIPS 204 ML-DSA)
        │
        ├── [23] निरंतर निर्भरता फ़ायरवॉल और VEX पहुंच ग्राफ़ (DependencyFirewall)
        │       ├─ स्टेटिक कॉल पथ में पहुंच योग्य ज्ञात महत्वपूर्ण CVE (FW-SEC-001 / CWE-1395)
        │       ├─ टाइपोस्क्वैटिंग और दुर्भावनापूर्ण नेमस्पेस अंतर्ग्रहण (FW-SEC-002 / CWE-1104)
        │       ├─ अनपिन की गई डायनामिक और म्यूटेबल Snapshot निर्भरताएं (FW-SEC-003 / CWE-829)
        │       ├─ असुरक्षित प्लेनटेक्स्ट HTTP रिपोजिटरी मिरर (FW-SEC-004 / CWE-494)
        │       └─ स्वचालित VEX औचित्य संवर्धन (code_not_reachable)
        │
        ├── [24] Project Leyden AOT कैश और प्री-इनिशियलाइज़ेशन सत्यापनकर्ता (AotCacheVerifier)
        │       ├─ नेटिव हीप आर्काइव में बेक किए गए म्यूटेबल सीक्रेट्स और क्रेडेंशियल (AOT-SEC-001 / CWE-312)
        │       ├─ AOT कैश में गैर-नियतात्मक सीड / PRNG प्री-बेकिंग (AOT-SEC-002 / CWE-330)
        │       ├─ स्टेटिक इनिशियलाइज़र में गतिशील रनटाइम पर्यावरण स्थिति कैप्चर (AOT-SEC-003 / CWE-488)
        │       └─ असुरक्षित Leyden AOT कैश कॉन्फ़िगरेशन व सत्यापन का अभाव (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Jakarta REST और MicroProfile रिएक्टिव सुरक्षा स्ट्रीम सत्यापनकर्ता (ReactiveStreamVerifier)
        │       ├─ असीमित / बिना बैकप्रेशर वाले रिएक्टिव स्ट्रीम व SSE DoS (REAC-SEC-001 / CWE-400)
        │       ├─ रिएक्टिव संदर्भ प्रसार और सुरक्षा प्रिंसिपल रिसाव (REAC-SEC-002 / CWE-488)
        │       ├─ रिएक्टिव त्रुटि निगलना और मूक सुरक्षा फ़िल्टर बाईपास (REAC-SEC-003 / CWE-391)
        │       └─ इन-फ़्लाइट सीमाओं के बिना रिएक्टिव दूषित स्ट्रीम अंतर्ग्रहण (REAC-SEC-004 / CWE-20)
        │
        ├── [26] हार्डवेयर सुरक्षा मॉड्यूल (HSM) और SunPKCS11 कुंजी जीवनचक्र लेखापरीक्षक (HsmKeyAuditor)
        │       ├─ SunPKCS11 कॉन्फ़िगरेशन में प्लेनटेक्स्ट PIN / स्लॉट पासवर्ड एक्सपोज़र (HSM-SEC-001 / CWE-798)
        │       ├─ असुरक्षित PKCS#11 टोकन सेशन हैंडलिंग व हैंडल पुन: उपयोग (HSM-SEC-002 / CWE-324)
        │       ├─ FIPS मोड अक्षम करना / असुरक्षित कुंजी विशेषताएं CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ टोकन विफलता पर सॉफ्टवेयर कीस्टोर पर Cloud HSM फ़ॉलबैक (HSM-SEC-004 / CWE-326)
        │
        ├── [27] Zero-Trust SPIFFE/SPIRE वर्कलोड पहचान और mTLS SAN उपप्रणाली (SpiffeWorkloadVerifier)
        │       ├─ कस्टम TrustManagers में SPIFFE ID / वाइल्डकार्ड SAN का अभाव (SPIFFE-SEC-001 / CWE-295)
        │       ├─ Workload API सॉकेट रोटेशन के बिना स्थिर SVID क्रेडेंशियल कैशिंग (SPIFFE-SEC-002 / CWE-324)
        │       ├─ JWT-SVID ऑडियंस बाईपास और हस्ताक्षर सत्यापन खामियां (SPIFFE-SEC-003 / CWE-287)
        │       └─ वर्कलोड चैनल विफलता पर प्लेनटेक्स्ट ट्रांसपोर्ट फ़ॉलबैक (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Netty ByteBuf ऑफ-हीप लीक और मेमोरी प्रोफाइलर उपप्रणाली (NettyLeakDetector)
        │       ├─ ChannelHandler में अनरिलीज़्ड इनकमिंग ByteBuf लीक (NETTY-SEC-001 / CWE-401)
        │       ├─ उत्पादन में असुरक्षित ResourceLeakDetector स्तर (NETTY-SEC-002 / CWE-489)
        │       ├─ हॉट लूप्स में असीमित डायरेक्ट ByteBuf आवंटन (NETTY-SEC-003 / CWE-770)
        │       └─ संदर्भ गणना में Use-After-Free और Double-Free जोखिम (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] GraalVM Substrate VM Polyglot संदर्भ अलगाव उपप्रणाली (PolyglotIsolationAuditor)
        │       ├─ HostAccess.ALL के माध्यम से अनियंत्रित होस्ट रिफ्लेक्शन पहुंच (POLY-SEC-001 / CWE-269)
        │       ├─ अत्यधिक गेस्ट विशेषाधिकार और नेटिव/प्रक्रिया पहुंच (POLY-SEC-002 / CWE-250)
        │       ├─ गेस्ट स्क्रिप्ट्स पर संसाधन सीमा और निष्पादन टाइमआउट का अभाव (POLY-SEC-003 / CWE-400)
        │       └─ गेस्ट बाइंडिंग्स में उच्च-विशेषाधिकार होस्ट ऑब्जेक्ट रिसाव (POLY-SEC-004 / CWE-732)
        │
        ├── [30] वितरित ट्रेसिंग W3C TraceContext और Baggage उपप्रणाली (DistributedTraceAuditor)
        │       ├─ अनएस्केप्ड Baggage हेडर इंजेक्शन और संदर्भ विभाजन (TRACE-SEC-001 / CWE-113)
        │       ├─ अनट्रंकेटेड स्पैन विशेषता मेमोरी और कार्डिनैलिटी DoS (TRACE-SEC-002 / CWE-400)
        │       ├─ स्पैन विशेषताओं में संवेदनशील क्रेडेंशियल और PII रिसाव (TRACE-SEC-003 / CWE-532)
        │       └─ असत्यापित अपस्ट्रीम Traceparent स्पूफिंग और जालसाजी (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] एंटरप्राइज Kerberos / SPNEGO टिकट रीप्ले उपप्रणाली (KerberosGssAuditor)
        │       ├─ अक्षम रीप्ले कैश और Kerberos टिकट रीप्ले (KERB-SEC-001 / CWE-294)
        │       ├─ पारस्परिक प्रमाणीकरण का अभाव और SPNEGO सेवा स्पूफिंग (KERB-SEC-002 / CWE-287)
        │       ├─ अनियंत्रित क्रेडेंशियल प्रतिनिधिमंडल और अग्रेषण जोखिम (KERB-SEC-003 / CWE-272)
        │       └─ krb5.conf में कमजोर एन्क्रिप्शन प्रकार और अत्यधिक टिकट जीवनकाल (KERB-SEC-004 / CWE-326)
        │
        ├── [32] JCA कस्टम सुरक्षा प्रदाता अखंडता उपप्रणाली (JcaProviderVerifier)
        │       ├─ असत्यापित कस्टम प्रदाता स्थिति 1 अपहरण (JCA-SEC-001 / CWE-327)
        │       ├─ JAR कोड हस्ताक्षर और CodeSource प्रमाणपत्र जांच का अभाव (JCA-SEC-002 / CWE-347)
        │       ├─ SPI इंजनों में टाइमिंग साइड-चैनल बाइट तुलना (JCA-SEC-003 / CWE-208)
        │       └─ CipherSpi में असुरक्षित Nonce / IV जनरेशन और स्थिर स्थिति (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Java Flight Recorder (JFR) टेलीमेट्री उपप्रणाली (JfrEventAuditor)
        │       ├─ JFR कस्टम इवेंट्स में संवेदनशील क्रेडेंशियल और PII रिसाव (JFR-SEC-001 / CWE-532)
        │       ├─ असीमित इवेंट बफ़र आवंटन और ओवरहेड DoS (JFR-SEC-002 / CWE-400)
        │       ├─ अनधिकृत JMX फ़्लाइट रिकॉर्डिंग रिमोट ट्रिगर (JFR-SEC-003 / CWE-306)
        │       └─ असुरक्षित JFC कॉन्फ़िगरेशन प्रोफाइल और विश्व-पठनीय डंप (JFR-SEC-004 / CWE-200)
        │
        ├── [34] एंटरप्राइज OAuth 2.1 DPoP और MTLS PoP उपप्रणाली (DpopMtlsAuditor)
        │       ├─ DPoP एंडपॉइंट्स पर टोकन बाइंडिंग का अभाव और Bearer स्वीकृति (OAUTH-SEC-001 / CWE-287)
        │       ├─ DPoP प्रूफ रीप्ले कमजोरियां और JTI थंबप्रिंट खामियां (OAUTH-SEC-002 / CWE-294)
        │       ├─ ऑथराइजेशन कोड इंजेक्शन और असुरक्षित PKCE कॉन्फ़िगरेशन (OAUTH-SEC-003 / CWE-384)
        │       └─ असुरक्षित क्लाइंट क्रेडेंशियल्स प्रवाह व अनएन्क्रिप्टेड ट्रांसमिशन (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] स्टेटिक सीक्रेट ज़ीरोइज़ेशन और हीप स्केवेंजिंग उपप्रणाली (SecretZeroizationVerifier)
        │       ├─ क्रिप्टोग्राफ़िक कुंजियों और पासवर्ड के लिए अपरिवर्तनीय String उपयोग (ZERO-SEC-001 / CWE-244)
        │       ├─ Finally ब्लॉक में स्पष्ट Arrays.fill ज़ीरोइज़ेशन का अभाव (ZERO-SEC-002 / CWE-14)
        │       ├─ रनटाइम के दौरान स्टेटिक और सिंगलटन सीक्रेट एरे स्थायित्व (ZERO-SEC-003 / CWE-244)
        │       └─ ज़ीरोइज़ेबल सीक्रेट एरे का स्ट्रिंग रूपांतरण और असुरक्षित लॉगिंग (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] OpenPGP और हस्ताक्षरित अलग आर्मर क्रिप्टोग्राफ़िक उपप्रणाली (OpenPgpVerifier)
        │       ├─ असत्यापित हस्ताक्षर सब-की समाप्ति और निरसन स्थिति (PGP-SEC-001 / CWE-295)
        │       ├─ PGP हस्ताक्षरों में कमजोर MD5 / SHA-1 डाइजेस्ट एल्गोरिदम (PGP-SEC-002 / CWE-328)
        │       ├─ मास्टर कुंजी फ़िंगरप्रिंट अखंडता सत्यापन का अभाव (PGP-SEC-003 / CWE-347)
        │       └─ अनियंत्रित आर्मर्ड ASCII स्ट्रीम और सीमा तस्करी (PGP-SEC-004 / CWE-20)
        │
        ├── [37] Java Native Interface (JNI) सीमा सुरक्षा उपप्रणाली (JniBoundaryAuditor)
        │       ├─ नेटिव सीमा में असत्यापित सरणी ऑफ़सेट / लंबाई गणित (JNI-SEC-001 / CWE-129)
        │       ├─ नेटिव लीक पैदा करने वाले JNI महत्वपूर्ण बफ़र रिलीज़ का अभाव (JNI-SEC-002 / CWE-401)
        │       ├─ नेटिव वापसी से पहले अनियंत्रित JNI अपवाद स्थिति (JNI-SEC-003 / CWE-703)
        │       └─ अविश्वसनीय शेयर्ड लाइब्रेरी लोडिंग और DLL/SO अपहरण (JNI-SEC-004 / CWE-426)
        │
        ├── [38] Java Security Manager अप्रचलन और आधुनिक वास्तुकला उपप्रणाली (SecurityManagerAuditor)
        │       ├─ अप्रचलित SecurityManager और doPrivileged आह्वान (SM-MIG-001 / CWE-477)
        │       ├─ कस्टम SecurityManager में विशेषाधिकार वृद्धि और बाईपास (SM-SEC-002 / CWE-269)
        │       ├─ OS कंटेनर सैंडबॉक्सिंग के बिना इन-प्रोसेस SM की कमी (SM-SEC-003 / CWE-693)
        │       └─ संश्लेषित OpenRewrite आधुनिकीकरण रेसिपी जनरेशन (SM-SEC-004 / CWE-16)
        │
        ├── [39] Java HTTP/2 और HTTP/3 Rapid Reset उपप्रणाली (Http2SecurityAuditor)
        │       ├─ Rapid Reset स्ट्रीम रद्दीकरण बाढ़ भेद्यता (H2-SEC-001 / CWE-400)
        │       ├─ असीमित HTTP/2 समवर्ती स्ट्रीम आवंटन DoS (H2-SEC-002 / CWE-770)
        │       ├─ HPACK हेडर तालिका डीकंप्रेशन मेमोरी बम (H2-SEC-003 / CWE-400)
        │       └─ CONTINUATION फ्रेम बाढ़ भेद्यता (H2-SEC-004 / CWE-400)
        │
        ├── [40] Jakarta JSON Processing और पार्सर बम उपप्रणाली (JsonParserAuditor)
        │       ├─ असीमित पुनरावर्ती JSON डिसेरिएलाइज़ेशन स्टैक थकावट (JSON-SEC-001 / CWE-674)
        │       ├─ StreamReadConstraints दस्तावेज़ आकार सीमाओं का अभाव (JSON-SEC-002 / CWE-770)
        │       ├─ असुरक्षित बहुरूपी प्रकार डिसेरिएलाइज़ेशन बाईपास (JSON-SEC-003 / CWE-502)
        │       └─ अनियंत्रित BigDecimal/BigInteger स्केल CPU थकावट (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Cloud SDK और क्रेडेंशियल सुरक्षा उपप्रणाली (CloudCredentialAuditor)
        │       ├─ AWS EC2 IMDSv1 फ़ॉलबैक और अनुमेय इंस्टेंस मेटाडेटा पहुंच (CLOUD-SEC-001 / CWE-918)
        │       ├─ AWS STS AssumeRole प्रमाणीकरण में ExternalId का अभाव (CLOUD-SEC-002 / CWE-287)
        │       ├─ स्थिर अस्थायी क्लाउड क्रेडेंशियल दृढ़ता और अपहरण जोखिम (CLOUD-SEC-003 / CWE-200)
        │       └─ उत्पादन में अनुमेय डिफ़ॉल्ट क्रेडेंशियल प्रदाता श्रृंखला (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] GraphQL और Netflix DGS उपप्रणाली (GraphqlSecurityAuditor)
        │       ├─ असीमित क्वेरी गहराई और जटिलता संसाधन थकावट (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ उत्पादन में सक्षम GraphQL आत्मनिरीक्षण (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ चक्रीय खंड पुनरावृत्ति और असीमित बैच DataLoader DoS (GRAPHQL-SEC-003 / CWE-674)
        │       └─ म्यूटेटर में फ़ील्ड-स्तरीय प्राधिकरण निर्देश का अभाव (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] R2DBC रिएक्टिव रिलेशनल डेटाबेस उपप्रणाली (R2dbcSecurityVerifier)
        │       ├─ DatabaseClient में कच्चे संयोजन के माध्यम से रिएक्टिव SQL इंजेक्शन (R2DBC-SEC-001 / CWE-89)
        │       ├─ असीमित रिएक्टिव कर्सर स्ट्रीम अंतर्ग्रहण DoS (R2DBC-SEC-002 / CWE-400)
        │       ├─ अनियंत्रित कनेक्शन पूल साइज़िंग और अधिग्रहण डेडलॉक (R2DBC-SEC-003 / CWE-400)
        │       └─ रिएक्टिव त्रुटि निगलने पर लेन-देन रोलबैक का अभाव (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] Zipkin और Jaeger B3 वितरित ट्रेसिंग उपप्रणाली (B3TraceVerifier)
        │       ├─ B3 में CRLF हेडर इंजेक्शन और ट्रेस संदर्भ स्मगलिंग (B3-SEC-001 / CWE-113)
        │       ├─ MDC में अविश्वासित ट्रेस पहचानकर्ता के माध्यम से वितरित लॉग जालसाजी (B3-SEC-002 / CWE-117)
        │       ├─ स्पैन एक्सपोर्टर्स के लिए प्लेनटेक्स्ट HTTP / असुरक्षित UDP ट्रांसपोर्ट (B3-SEC-003 / CWE-319)
        │       └─ असत्यापित प्रवेश B3 ट्रेस संदर्भ स्पूफिंग और विश्वास बाईपास (B3-SEC-004 / CWE-290)
        │
        ├── [45] Apache Pulsar और RabbitMQ AMQP उपप्रणाली (AmqpSecurityAuditor)
        │       ├─ गतिशील AMQP / Pulsar रूटिंग कुंजी इंजेक्शन (AMQP-SEC-001 / CWE-940)
        │       ├─ अनधिकृत डेड-लेटर कतार (DLQ) अनंत पॉइज़न पिल लूप (AMQP-SEC-002 / CWE-835)
        │       ├─ बहु-किरायेदार संदेश में एंड-टू-एंड पेलोड एन्क्रिप्शन का अभाव (AMQP-SEC-003 / CWE-311)
        │       └─ प्लेनटेक्स्ट AMQP / Pulsar ब्रोकर एंडपॉइंट कनेक्शन फ़ॉलबैक (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] KeyStore PKCS#12 और JCE उपप्रणाली (KeystoreSecurityVerifier)
        │       ├─ लेगेसी KeyStore में कमजोर पासवर्ड-आधारित एन्क्रिप्शन एल्गोरिदम (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ PKCS#12 KeyStore पर MAC अखंडता / पासवर्ड सत्यापन का अभाव (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ कंस्ट्रक्टर में हार्डकोडेड KeyStore / निजी कुंजी पासवर्ड (KEYSTORE-SEC-003 / CWE-798)
        │       └─ खुला या अनज़ीरो किया गया KeyStore.PasswordProtection इंस्टेंस (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] gRPC Java और Protobuf सेवा से इनकार (DoS) उपप्रणाली (GrpcSecurityVerifier)
        │       ├─ gRPC सर्वर/क्लाइंट में अप्रतिबंधित अधिकतम इनबाउंड संदेश आकार (GRPC-SEC-001 / CWE-400)
        │       ├─ उत्पादन प्रोफ़ाइल में सक्षम gRPC सर्वर रिफ्लेक्शन (GRPC-SEC-002 / CWE-200)
        │       ├─ प्रति-RPC समय सीमा / टाइमआउट संदर्भ प्रसार का अभाव (GRPC-SEC-003 / CWE-400)
        │       └─ असत्यापित gRPC मेटाडेटा हेडर इंजेक्शन और हेडर विभाजन (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Envoy और Spring Cloud Gateway सुरक्षा उपप्रणाली (GatewaySecurityAuditor)
        │       ├─ गतिशील रूट URI और Envoy पुनर्लेखन इंजेक्शन (GATEWAY-SEC-001 / CWE-94)
        │       ├─ HTTP Hop-by-Hop हेडर स्मगलिंग और अविश्वसनीय X-Forwarded-* (GATEWAY-SEC-002 / CWE-444)
        │       ├─ RequestRateLimiter फ़िल्टर का अभाव और बैकएंड भुखमरी (GATEWAY-SEC-003 / CWE-400)
        │       └─ क्रेडेंशियल्स के साथ वाइल्डकार्ड CORS और Origin प्रतिबिंब (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] MicroProfile Fault Tolerance उपप्रणाली (FaultToleranceVerifier)
        │       ├─ @Fallback लक्ष्यों का अभाव और कच्ची त्रुटि रिसाव (FAULT-SEC-001 / CWE-755)
        │       ├─ थ्रेड पूल बल्कहेड प्रतीक्षा कतार थकावट (FAULT-SEC-002 / CWE-400)
        │       ├─ अनंत @Retry लूप्स और ऑथ पथों पर abortOn का अभाव (FAULT-SEC-003 / CWE-390)
        │       └─ गतिशील सर्किट ब्रेकर और टेलीमेट्री टैग कार्डिनैलिटी इंजेक्शन (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Apache Geode और GemFire सुरक्षा उपप्रणाली (GeodeSecurityAuditor)
        │       ├─ स्ट्रिंग कॉनकेटनेशन OQL क्वेरी इंजेक्शन (GEODE-SEC-001 / CWE-89)
        │       ├─ अनधिकृत JMX प्रबंधन कंसोल एक्सपोज़र (GEODE-SEC-002 / CWE-306)
        │       ├─ इन-ट्रांज़िट SSL/TLS एन्क्रिप्शन का अभाव (GEODE-SEC-003 / CWE-319)
        │       └─ बिना वॉचडॉग के असीमित वितरित लॉक लीज़ (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Apache Kafka Streams और Debezium CDC उपप्रणाली (KafkaStreamAuditor)
        │       ├─ अविश्वसनीय स्कीमा रजिस्ट्री पॉइज़निंग और Avro डिसेरिएलाइज़ेशन (KAFKA-SEC-001 / CWE-502)
        │       ├─ ब्रोकर्स और स्कीमा रजिस्ट्री mTLS / SASL प्रमाणीकरण का अभाव (KAFKA-SEC-002 / CWE-306)
        │       ├─ प्लेनटेक्स्ट स्टेट स्टोर चेंजलॉग टॉपिक एक्सपोज़र (KAFKA-SEC-003 / CWE-312)
        │       └─ असीमित RocksDB और विंडो प्रतिधारण संसाधन थकावट (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Spring Batch और Jakarta Batch उपप्रणाली (BatchSecurityAuditor)
        │       ├─ SQL / ItemReader क्वेरीज़ में गतिशील जॉब पैरामीटर कॉनकेटनेशन (BATCH-SEC-001 / CWE-89)
        │       ├─ चंक कमिट अंतराल का अभाव या असीमित skip / retry सीमाएं (BATCH-SEC-002 / CWE-400)
        │       ├─ बैच निष्पादन संदर्भ में अनएन्क्रिप्टेड क्रेडेंशियल्स दृढ़ता (BATCH-SEC-003 / CWE-312)
        │       └─ अनधिकृत रिमोट बैच जॉब लॉन्च एंडपॉइंट (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Apache Iceberg और Delta Lake उपप्रणाली (LakeTableAuditor)
        │       ├─ टेबल मेटाडेटा / कैटलॉग गुणों में स्टेटिक क्लाउड स्टोरेज क्रेडेंशियल रिसाव (LAKE-SEC-001 / CWE-798)
        │       ├─ अप्रमाणित टेबल स्थान ओवरराइड / विभाजन पथ ट्रैवर्सल (LAKE-SEC-002 / CWE-22)
        │       ├─ अनएन्क्रिप्टेड HTTP / अनधिकृत REST कैटलॉग और टोकन वेंडिंग अक्षम (LAKE-SEC-003 / CWE-306)
        │       └─ असीमित टाइम-ट्रैवल स्नैपशॉट स्कैन और ड्राइवर OOM (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Apache Airflow और Dagster ऑर्केस्ट्रेशन उपप्रणाली (DagSecurityAuditor)
        │       ├─ असत्यापित डायनामिक DAG रन कॉन्फ़िगरेशन इंजेक्शन (DAG-SEC-001 / CWE-94)
        │       ├─ अप्रचलित प्रायोगिक API और प्लेनटेक्स्ट टोकन ट्रांसपोर्ट (DAG-SEC-002 / CWE-319)
        │       ├─ अविश्वासित टास्क इंस्टेंस XCom वेरिएबल डिसेरिएलाइज़ेशन (DAG-SEC-003 / CWE-502)
        │       └─ असीमित बैच DAG ट्रिगर थ्रेड पूल थकावट (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Apache Druid और ClickHouse OLAP उपप्रणाली (OlapSecurityAuditor)
        │       ├─ डायनामिक SQL स्ट्रिंग कॉनकेटनेशन और असत्यापित अंतर्ग्रहण विनिर्देश (OLAP-SEC-001 / CWE-89)
        │       ├─ असीमित वेक्टर क्वेरी बैच आकार और गैर-पेज्ड सेगमेंट स्कैन (OLAP-SEC-002 / CWE-400)
        │       ├─ अप्रमाणित नेटिव Druid कोऑर्डिनेटर एक्सपोज़र (OLAP-SEC-003 / CWE-306)
        │       └─ प्लेनटेक्स्ट ClickHouse नेटिव TCP ट्रांसपोर्ट (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] OpenSearch और Apache Lucene टोकनाइज़र उपप्रणाली (TokenizerSecurityAuditor)
        │       ├─ कस्टम PatternTokenizers में प्रलयकारी बैकट्रैकिंग बहुपद ReDoS (SEARCH-SEC-005 / CWE-1333)
        │       ├─ TokenFilters में अनियंत्रित बाइट एरे बफ़र आवंटन (SEARCH-SEC-006 / CWE-789)
        │       ├─ कस्टम प्लगइन क्लासलोडिंग Java Security Manager पलायन (SEARCH-SEC-007 / CWE-94)
        │       └─ अप्रमाणित खोज समन्वयक नोड और प्लेनटेक्स्ट ट्रांसपोर्ट (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Apache Pinpoint और SkyWalking APM उपप्रणाली (ApmSecurityAuditor)
        │       ├─ असत्यापित डायनामिक बाइटकोड इंस्ट्रूमेंटेशन और बूटस्ट्रैप इंजेक्शन (APM-SEC-001 / CWE-94)
        │       ├─ संलग्न एजेंट JAR पर क्रिप्टोग्राफ़िक हस्ताक्षर जांच का अभाव (APM-SEC-002 / CWE-345)
        │       ├─ ट्रेस स्पैन में संवेदनशील HTTP हेडर और SQL पैरामीटर रिसाव (APM-SEC-003 / CWE-532)
        │       └─ अप्रमाणित gRPC/REST कलेक्टर एंडपॉइंट्स और TLS का अभाव (APM-SEC-004 / CWE-319)
        │
        ├── [58] Presto और Trino वितरित क्वेरी उपप्रणाली (TrinoSecurityVerifier)
        │       ├─ कैटलॉग प्राधिकरण को दरकिनार करने वाला असत्यापित सेशन प्रॉपर्टी इंजेक्शन (TRINO-SEC-001 / CWE-285)
        │       ├─ कच्ची SQL कैटलॉग और स्कीमा स्ट्रिंग इंटरपोलेशन इंजेक्शन (TRINO-SEC-002 / CWE-89)
        │       ├─ अप्रमाणित नेटिव कोऑर्डिनेटर HTTP एंडपॉइंट्स (TRINO-SEC-003 / CWE-306)
        │       └─ अनियंत्रित क्वेरी मेमोरी स्पिल-टू-डिस्क से क्लस्टर OOM (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Eclipse Mosquitto और HiveMQ MQTT उपप्रणाली (MqttSecurityVerifier)
        │       ├─ असत्यापित डायनामिक MQTT टॉपिक फ़िल्टर और वाइल्डकार्ड इंजेक्शन (MQTT-SEC-001 / CWE-940)
        │       ├─ cleanSession=false के माध्यम से स्थायी ऑफ़लाइन कतार मेमोरी थकावट (MQTT-SEC-002 / CWE-400)
        │       ├─ अनएन्क्रिप्टेड प्लेनटेक्स्ट tcp:// पोर्ट 1883 ब्रोकर कनेक्शन (MQTT-SEC-003 / CWE-319)
        │       └─ मल्टी-टेनेंट ब्रोकर्स में पेलोड हस्ताक्षर / प्रमाणीकरण का अभाव (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] IDE डेमन और स्वचालित रिमेडिएशन
        │       ├─ Stdio के माध्यम से Language Server Protocol (LSP v3.17) डेमन (LspServer)
        │       ├─ IntelliJ, VS Code और Eclipse के लिए इंटरएक्टिव Quick-Fix CodeActions
        │       └─ Unified Diff (.patch) जनरेटर और इन-प्लेस रिमेडिएशन (PatchGenerator)
        │
        └── [61] टेलीमेट्री और सुरक्षा रिपोर्टिंग
                ├─ कार्यकारी टर्मिनल ANSI तालिका (ConsoleReporter)
                ├─ दमन मेटाडेटा के साथ OASIS SARIF v2.1.0 (SarifReporter)
                ├─ मशीन-पठनीय संरचित JSON (JsonReporter)
                ├─ कार्यकारी Markdown सारांश (MarkdownReporter)
                └─ FIRST CVSS v3.1 गणितीय स्कोरिंग वेक्टर (CvssCalculator)
```

### गहन इंजन और आर्किटेक्चर विश्लेषण

- **Apache Pinpoint & SkyWalking APM एजेंट बाइटकोड इंस्ट्रूमेंटेशन और क्लास इंजेक्शन लेखापरीक्षक (`ApmSecurityAuditor`)**:
  Apache Pinpoint, Apache SkyWalking, ByteBuddy `AgentBuilder`, और `ClassFileTransformer` इंस्ट्रूमेंटेशन में स्टेटिक AST और Java एजेंट कॉन्फ़िगरेशन ऑडिट करता है। असत्यापित डायनामिक बाइटकोड इंजेक्शन और बूटस्ट्रैप क्लासलोडर रूपांतरण (`APM-SEC-001`), डायनामिक रूप से संलग्न Java एजेंट आर्काइव पर क्रिप्टोग्राफ़िक JAR हस्ताक्षर जांच का अभाव (`APM-SEC-002`), वितरित ट्रेस स्पैन में कैप्चर किए गए संवेदनशील HTTP हेडर (`Authorization`, `Cookie`, `X-Api-Key`), कच्चे क्रेडेंशियल या अनमास्क्ड SQL पैरामीटर (`APM-SEC-003`), और अप्रमाणित प्लेनटेक्स्ट gRPC/REST APM कलेक्टर एंडपॉइंट्स (`APM-SEC-004`) का पता लगाता है।
- **Presto & Trino वितरित क्वेरी इंजन सत्र प्रॉपर्टी इंजेक्शन और कैटलॉग पलायन सत्यापनकर्ता (`TrinoSecurityVerifier`)**:
  Trino/Presto `ClientSession` बिल्डर्स, JDBC ड्राइवरों और समन्वयक `config.properties` में स्टेटिक AST और क्वेरी इंजन कॉन्फ़िगरेशन ऑडिट करता है। प्राधिकरण बाईपास को सक्षम करने वाले सत्र गुणों या `SET SESSION` कथनों में पारित असत्यापित उपयोगकर्ता इनपुट (`TRINO-SEC-001`), कच्चे SQL कैटलॉग/स्कीमा स्ट्रिंग इंटरपोलेशन (`TRINO-SEC-002`), TLS, OAuth2 या Kerberos से रहित अप्रमाणित नेटिव समन्वयक HTTP एंडपॉइंट्स (`TRINO-SEC-003`), और डिस्क-स्पिल से क्लस्टर-व्यापी OOM क्रैश पैदा करने वाली असीमित क्वेरी मेमोरी सीमाओं (`query.max-memory`, `query.max-memory-per-node`) (`TRINO-SEC-004`) का पता लगाता है।
- **Eclipse Mosquitto & HiveMQ MQTT क्लाइंट ब्रोकर सत्र अपहरण और पेलोड इंजेक्शन सत्यापनकर्ता (`MqttSecurityVerifier`)**:
  Eclipse Paho (`MqttClient`, `MqttAsyncClient`), HiveMQ MQTT Java क्लाइंट, `mosquitto.conf`, और `hivemq.xml` में स्टेटिक AST और MQTT ब्रोकर कॉन्फ़िगरेशन ऑडिट करता है। डायनामिक वाइल्डकार्ड (`#`/`+`) विषय फ़िल्टर इंजेक्शन (`MQTT-SEC-001`), `cleanSession=false` के माध्यम से स्थायी सत्र अपहरण और ब्रोकर ऑफ़लाइन क्यू मेमोरी क्षय (`MQTT-SEC-002`), अनएन्क्रिप्टेड प्लेनटेक्स्ट `tcp://` पोर्ट 1883 ब्रोकर कनेक्शन (`MQTT-SEC-003`), और मल्टी-टेनेंट MQTT फ़ैब्रिक में संदेश पेलोड हस्ताक्षर/MAC के अभाव (`MQTT-SEC-004`) का पता लगाता है।
- **Apache Airflow Java Client & Dagster ट्रिगर डायनामिक DAG इंजेक्शन और रिमोट निष्पादन लेखापरीक्षक (`DagSecurityAuditor`)**:
  Apache Airflow Java SDK / REST API और Dagster Java क्लाइंट्स में स्टेटिक AST और कॉन्फ़िगरेशन ऑडिट करता है। `triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun` और `runConfigData` में असत्यापित डायनामिक DAG रन कॉन्फ़िगरेशन इंजेक्शन (`DAG-SEC-001`), अप्रचलित प्रायोगिक API कॉल (`/api/experimental/`), प्लेनटेक्स्ट HTTP ट्रांसपोर्ट और अक्षम प्रमाणीकरण बैकएंड (`DAG-SEC-002`), `enable_xcom_pickling=true` या असत्यापित `ObjectInputStream` खपत के साथ अविश्वासित XCom वेरिएबल डिसेरिएलाइज़ेशन (`DAG-SEC-003`), और बिना दर सीमा के असीमित बैच DAG ट्रिगर लूप (`DAG-SEC-004`) का सटीक पता लगाता है।
- **Apache Druid & ClickHouse JDBC डायनामिक SQL संयोजन और वेक्टर स्कैन मेमोरी DoS लेखापरीक्षक (`OlapSecurityAuditor`)**:
  Apache Druid SQL और ClickHouse JDBC ड्राइवरों में स्टेटिक AST और OLAP कॉन्फ़िगरेशन ऑडिट करता है। `druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()` और `ClickHouseClient.read()` में डायनामिक SQL क्वेरी स्ट्रिंग संयोजन (`OLAP-SEC-001`), बिना `LIMIT` क्लॉज या मेमोरी सीमा पार करने वाले असीमित वेक्टर क्वेरी बैच आकार और गैर-पेज्ड सेगमेंट स्कैन (`batchSize > 100000`, `maxRowsInMemory > 500000`, `statement.setMaxRows(Integer.MAX_VALUE)`) से OOM क्रैश (`OLAP-SEC-002`), `NoopEscalator` या खाली प्रमाणीकरण श्रृंखला वाले अप्रमाणित नेटिव Druid कंसोल (`OLAP-SEC-003`), और ClickHouse नेटिव पोर्ट्स पर TLS एन्क्रिप्शन का अभाव (`OLAP-SEC-004`) का पता लगाता है।
- **OpenSearch & Apache Lucene कस्टम टोकनाइज़र बाइटकोड सैंडबॉक्सिंग और Regex ReDoS लेखापरीक्षक (`TokenizerSecurityAuditor`)**:
  OpenSearch/Lucene टोकनाइज़र और प्लगइन कॉन्फ़िगरेशन में स्टेटिक AST ऑडिट करता है। नेस्टेड क्वांटिफ़ायर (`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`) के साथ रेगेक्स टोकनाइज़र में प्रलयकारी बैकट्रैकिंग ReDoS कमजोरियां (`SEARCH-SEC-005`), कस्टम `TokenFilter` या `CharTokenizer` में अप्रतिबंधित बाइट सरणी आवंटन और असीमित `termAtt.resizeBuffer()` (`SEARCH-SEC-006`), OpenSearch Java Security Manager सैंडबॉक्स को दरकिनार करने वाले कस्टम प्लगइन क्लासलोडिंग पलायन (`AccessController.doPrivileged`, `URLClassLoader`) (`SEARCH-SEC-007`), और अप्रमाणित OpenSearch क्लस्टर ट्रांसपोर्ट समन्वयक संचार (`plugins.security.disabled: true`, `plugins.security.ssl.transport.enabled: false`) (`SEARCH-SEC-008`) का सटीक पता लगाता है।
- **Apache Kafka Streams & Debezium CDC स्कीमा रजिस्ट्री पॉइज़निंग और Avro डिसेरिएलाइज़ेशन लेखापरीक्षक (`KafkaStreamAuditor`)**:
  Apache Kafka Streams (`Topology`, `StreamsBuilder`, `KStream`), Debezium CDC कनेक्टर्स और Confluent Schema Registry क्लाइंट्स में स्टेटिक AST और मैसेजिंग कॉन्फ़िगरेशन ऑडिट करता है। अविश्वासित Avro, Protobuf या JSON स्कीमा रिफ्लेक्शन डिसेरिएलाइज़ेशन जहां `specific.avro.reader=false` डायनामिक स्कीमा प्रतिस्थापन या डिसेरिएलाइज़ेशन गैजेट हमलों की अनुमति देता है (`KAFKA-SEC-001`), ब्रोकर और स्कीमा रजिस्ट्री mTLS / SASL_SCRAM ट्रांसपोर्ट सुरक्षा का अभाव (`security.protocol=PLAINTEXT`, प्लेनटेक्स्ट `http://` स्कीमा रजिस्ट्री URL, अक्षम होस्टनाम सत्यापन) (`KAFKA-SEC-002`), डिफ़ॉल्ट प्लेनटेक्स्ट चेंजलॉग विषयों के साथ Kafka Streams स्टेट स्टोर्स में संग्रहीत संवेदनशील टोकन, पासवर्ड, भुगतान विवरण या PII (`KAFKA-SEC-003`), और बिना मेमोरी कैप या असीमित `TimeWindows.ofSizeWithNoGrace()` अवधारण वाले RocksDB/प्रोसेसर स्टेट स्टोर्स (`KAFKA-SEC-004`) का पता लगाता है।
- **Spring Batch & Jakarta Batch (JSR 352) जॉब पैरामीटर SQL इंजेक्शन और चंक कमिट लेखापरीक्षक (`BatchSecurityAuditor`)**:
  Spring Batch (`JobBuilder`, `StepBuilder`, `ItemReader`) और Jakarta Batch (`JobOperator`) में स्टेटिक AST और XML/properties कॉन्फ़िगरेशन ऑडिट करता है। पैरामीटरयुक्त बाइंड मार्करों (`?`, `:param`) और `PreparedStatementSetter` के बिना `JdbcCursorItemReader`, `JdbcPagingItemReader`, `JpaPagingItemReader`, और `SqlPagingQueryProvider` में डायनामिक SQL क्वेरी स्ट्रिंग संयोजन या इंटरपोलेशन (`BATCH-SEC-001`), अमान्य या असीमित चंक कमिट अंतराल (`chunk(0)`, `chunk(Integer.MAX_VALUE)`) और सुरक्षा प्राधिकरण अपवादों पर असीमित `skipLimit` / `retryLimit` (`BATCH-SEC-002`), बैच मेटाडेटा तालिकाओं में सहेजे गए `ExecutionContext` या `JobParameters` में संग्रहीत संवेदनशील प्लेनटेक्स्ट पासवर्ड या API कुंजियां (`BATCH-SEC-003`), और `@PreAuthorize` या `@Secured` भूमिका जांच के बिना बैच जॉब निष्पादन ट्रिगर करने वाले अप्रमाणित REST कंट्रोलर एंडपॉइंट्स (`BATCH-SEC-004`) का पता लगाता है।
- **Apache Iceberg & Delta Lake JVM टेबल फ़ॉर्मेट क्रेडेंशियल वेंडिंग और विभाजन पथ ट्रैवर्सल लेखापरीक्षक (`LakeTableAuditor`)**:
  Apache Iceberg (`RESTCatalog`, `TableMetadata`, `CatalogProperties`) और Delta Lake JVM इंजनों में स्टेटिक AST और लेकहाउस कैटलॉग कॉन्फ़िगरेशन ऑडिट करता है। टेबल मेटाडेटा या कैटलॉग गुणों में लीक हुए हार्डकोडेड स्टेटिक क्लाउड स्टोरेज क्रेडेंशियल (AWS S3 कुंजियां, Azure स्टोरेज कुंजियां, GCS टोकन) (`LAKE-SEC-001`), टेबल लोकेशन ओवरराइड (`setLocation()`, `DeltaTable.forPath()`) में असत्यापित विभाजन स्पेक या स्नैपशॉट पथ ट्रैवर्सल (`../`) (`LAKE-SEC-002`), अनएन्क्रिप्टेड प्लेनटेक्स्ट HTTP REST कैटलॉग URI, अक्षम OAuth2 टोकन वेंडिंग या अक्षम SSL प्रमाणपत्र सत्यापन (`LAKE-SEC-003`), और विभाजन फ़िल्टरिंग या पंक्ति सीमाओं के बिना असीमित टाइम-ट्रैवल / ऐतिहासिक स्नैपशॉट क्वेरी (`asOfTime()`, `snapshotId()`, `versionAsOf`) जिससे ड्राइवर हीप समाप्त हो जाता है (`LAKE-SEC-004`) का पता लगाता है।
- **Envoy & Spring Cloud Gateway रूट फ़िल्टर इंजेक्शन और हेडर स्मगलिंग लेखापरीक्षक (`GatewaySecurityAuditor`)**:
  Spring Cloud Gateway (`RouteLocatorBuilder`, `GatewayFilter`, `ServerWebExchangeUtils`) और Envoy Proxy Java नियंत्रण-तल बिल्डर्स (`Route.newBuilder()`, `RouteAction`, `VirtualHost`) में स्टेटिक AST और YAML/properties कॉन्फ़िगरेशन ऑडिट करता है। अविश्वासित अनुरोध डेटा या टेम्पलेट अभिव्यक्तियों से निर्मित डायनामिक रूट URI या Envoy होस्ट/उपसर्ग रीराइट इंजेक्शन (`GATEWAY-SEC-001`), HTTP हॉप-बाय-हॉप हेडर स्मगलिंग (`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`) और `trusted-proxies` CIDR अनुमत सूचियों के बिना अविश्वासित `X-Forwarded-*` फ़ॉरवर्डिंग (`GATEWAY-SEC-002`), डाउनस्ट्रीम क्लस्टरों को ट्रैफ़िक बाढ़ के प्रति संवेदनशील छोड़ने वाले गेटवे रूट्स पर `RequestRateLimiter` फ़िल्टर का अभाव (`GATEWAY-SEC-003`), और `allowCredentials(true)` या अविश्वासित `Origin` परावर्तन के साथ सक्षम वाइल्डकार्ड CORS इनग्रेस (`*`) (`GATEWAY-SEC-004`) का पता लगाता है।
- **Quarkus & Helidon MicroProfile Fault Tolerance टाइमआउट और थ्रेड बल्कहेड लीक सत्यापनकर्ता (`FaultToleranceVerifier`)**:
  Quarkus SmallRye Fault Tolerance और Oracle Helidon Fault Tolerance APIs में स्टेटिक AST और MicroProfile कॉन्फ़िगरेशन ऑडिट करता है। वैध `fallbackMethod` या `FallbackHandler` से रहित `@Fallback` एनोटेशन और कच्चे अपवाद संदेश या स्टैक ट्रेस लीक करने वाले फ़ॉलबैक हैंडलर (`FAULT-SEC-001`), सीमित सीमाओं (`> 1000`) से अधिक `@Bulkhead` प्रतीक्षा कतारें, `waitingTaskQueue` से रहित एसिंक्रोनस बल्कहेड या अस्वीकृति फ़ॉलबैक के बिना Helidon `Bulkhead.builder().queueLength(...)` कॉन्फ़िगरेशन (`FAULT-SEC-002`), सुरक्षा-संवेदनशील विधियों पर `abortOn` से रहित या अनंत/अत्यधिक पुनरावृत्तियों (`maxRetries = -1`) के साथ कॉन्फ़िगर `@Retry` एनोटेशन (`FAULT-SEC-003`), और `@CircuitBreaker` नामों या टेलीमेट्री `.tag()` / `.withTag()` मेट्रिक्स में इंटरपोलेटेड अविश्वासित अनुरोध इनपुट (`FAULT-SEC-004`) का पता लगाता है।
- **Apache Geode & GemFire वितरित लॉक बेदखली और कैश इंजेक्शन लेखापरीक्षक (`GeodeSecurityAuditor`)**:
  Apache Geode और VMware GemFire (`QueryService`, `Region`, `GemfireTemplate`, `DistributedLockService`, `geode.properties`) में स्टेटिक AST और क्लस्टर कॉन्फ़िगरेशन ऑडिट करता है। स्थितीय बाइंड पैरामीटर (`$1`, `$2`) के बजाय `newQuery()`, `Region.query()` और Spring Data Geode `@Query` में कच्चे Object Query Language (OQL) स्ट्रिंग संयोजन इंजेक्शन (`GEODE-SEC-001`), `jmx-manager-ssl-enabled=true` और `security-manager` से रहित अप्रमाणित JMX प्रबंधन कंसोल एक्सपोज़र (`GEODE-SEC-002`), क्लस्टर, लोकेटर और सर्वर टोपोलॉजी में ट्रांज़िट SSL/TLS एन्क्रिप्शन का अभाव या अप्रचलित TLS प्रोटोकॉल (`GEODE-SEC-003`), और स्पष्ट लीज़ टाइमआउट के बिना `DistributedLockService.lock()` या `Region.getDistributedLock()` अधिग्रहण (`GEODE-SEC-004`) का पता लगाता है।
- **Apache Pulsar & RabbitMQ AMQP संदेश रूटिंग और डेड लेटर क्यू (DLQ) इंजेक्शन लेखापरीक्षक (`AmqpSecurityAuditor`)**:
  संदेश-संचालित आर्किटेक्चर में स्थिर AST, Spring AMQP और Apache Pulsar कॉन्फ़िगरेशन का ऑडिट करता है। गतिशील असत्यापित अनुरोध पैरामीटर या दूषित इनपुट AMQP रूटिंग कुंजियों (`rabbitTemplate.convertAndSend`, `channel.basicPublish`) या Pulsar विषयों (`pulsarClient.newProducer().topic(...)`) में संयोजित होने से गलत रूटिंग और एक्सचेंज अपहरण (`AMQP-SEC-001`), अधिकतम पुनरावृत्ति सीमा या डेड-लेटर क्यू (DLQ) रूटिंग के बिना अनंत पुन: कतारबद्धता (`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`) से पॉइज़न पिल क्रैश लूप और ब्रोकर मेमोरी भुखमरी (`AMQP-SEC-002`), बहु-किरायेदार नेमस्पेस में एंड-टू-एंड एन्क्रिप्शन (`cryptoKeyReader`, AES-GCM) के बिना संवेदनशील पेलोड (क्रेडेंशियल, PII, भुगतान टोकन) का प्रकाशन (`AMQP-SEC-003`), और असुरक्षित प्लेनटेक्स्ट ब्रोकर कनेक्शन URL (`amqp://`, `pulsar://`, `ssl.enabled=false`) से नेटवर्क अवरोधन (`AMQP-SEC-004`) का सटीक पता लगाता है।
- **Java Cryptography Extension (JCE) एन्क्रिप्टेड निजी कुंजी और KeyStore PKCS#12 छेड़छाड़ सत्यापनकर्ता (`KeystoreSecurityVerifier`)**:
  Java KeyStore (JKS, PKCS#12, BCFKS) संचालन का निरीक्षण करते हुए स्थिर AST और कीस्टोर बाइनरी सुरक्षा ऑडिट करता है। ऑफ़लाइन ब्रूट-फ़ोर्स हमलों के प्रति संवेदनशील पुरानी कमजोर पासवर्ड-आधारित एन्क्रिप्शन एल्गोरिदम (`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`) या अप्रचलित JKS कीस्टोर (`KeyStore.getInstance("JKS")`) (`KEYSTORE-SEC-001`), PKCS#12 कीस्टोर पर `KeyStore.load(stream, null)` द्वारा क्रिप्टोग्राफ़िक MAC अखंडता जांच को दरकिनार कर अनधिकृत छेड़छाड़ की अनुमति (`KEYSTORE-SEC-002`), कंस्ट्रक्टर पैरामीटर में स्ट्रिंग लिटरल्स के रूप में हार्डकोडेड कीस्टोर और निजी कुंजी पासवर्ड (`KeyStore.load()`, `PasswordProtection`, `KeyManagerFactory.init()`) (`KEYSTORE-SEC-003`), और बंद या ज़ीरो न किए गए `KeyStore.PasswordProtection` उदाहरणों द्वारा JVM हीप पर संवेदनशील पासवर्ड बनाए रखने (`KEYSTORE-SEC-004`) को चिह्नित करता है।
- **gRPC Java & Protobuf अनंत संदेश पुनरावृत्ति और रिफ्लेक्शन सेवा से इनकार (DoS) सत्यापनकर्ता (`GrpcSecurityVerifier`)**:
  gRPC Java सर्वर (`ServerBuilder`), क्लाइंट स्टब्स और Protobuf रनटाइम का निरीक्षण करने वाले स्थिर AST और कॉन्फ़िगरेशन ऑडिट करता है। अप्रतिबंधित या अत्यधिक अधिकतम इनबाउंड संदेश आकार (`maxInboundMessageSize(Integer.MAX_VALUE)` या > 16MB) से बड़े Protobuf फ्रेम के माध्यम से आउट-ऑफ-मेमोरी (OOM) सेवा से इनकार (`GRPC-SEC-001`), विकास प्रोफ़ाइल गार्ड के बिना पंजीकृत `ProtoReflectionService.newInstance()` द्वारा अविश्वसनीय क्लाइंट्स को पूर्ण आंतरिक Protobuf स्कीमा, सेवा परिभाषाएं और RPC विधियां उजागर होना (`GRPC-SEC-002`), स्पष्ट प्रति-RPC समय-सीमा (`.withDeadlineAfter(...)`) के बिना लागू gRPC क्लाइंट स्टब कॉल (`blockingStub`, `asyncStub`) से धीमे या दुर्भावनापूर्ण सर्वर पर क्लाइंट थ्रेड और कनेक्शन पूल भुखमरी (`GRPC-SEC-003`), और CRLF सैनिटाइजेशन या ASCII सत्यापन के बिना gRPC मेटाडेटा हेडर में अप्रमाणित स्ट्रिंग्स से छद्म-हेडर इंजेक्शन (`GRPC-SEC-004`) का सटीक पता लगाता है।
- **GraphQL Java & Netflix DGS क्वेरी गहराई और स्कीमा आत्मनिरीक्षण लेखापरीक्षक (`GraphqlSecurityAuditor`)**:
  GraphQL Java और Netflix DGS घटकों के स्थिर AST, स्कीमा SDL (`.graphqls`), और DGS कॉन्फ़िगरेशन का ऑडिट करता है। थ्रेड स्टैक और मेमोरी को समाप्त करने वाली असीमित नेस्टेड क्वेरी की अनुमति देने वाले `MaxQueryDepthInstrumentation` या जटिलता जांच के अभाव (`GRAPHQL-SEC-001`), उत्पादन में स्कीमा आत्मनिरीक्षण सक्षम होने (`graphql.tools.introspection-enabled=true`) से प्रकार और म्यूटेशन उजागर होने (`GRAPHQL-SEC-002`), चक्रीय खंड (`...FragmentName`) और असीमित `DataLoader` से DoS प्रवर्धन (`GRAPHQL-SEC-003`), और संवेदनशील रिज़ॉल्वर में प्राधिकरण निर्देश के अभाव (`GRAPHQL-SEC-004`) का सटीक पता लगाता है।
- **R2DBC रिएक्टिव रिलेशनल डेटाबेस SQLi और पूल क्षय सत्यापनकर्ता (`R2dbcSecurityVerifier`)**:
  Spring Data R2DBC, jOOQ reactive, और R2DBC कनेक्शन पूल में स्थिर AST और रिएक्टिव डेटा प्रवाह का ऑडिट करता है। `DatabaseClient.sql(...)` में पैरामीटर बाइंड के बिना स्ट्रिंग संयोजन (`+`) से रिएक्टिव SQLi (`R2DBC-SEC-001`), बिना बैकप्रेशर `.fetch().all()` कर्सर से बफर क्षय (`R2DBC-SEC-002`), असीमित `ConnectionPoolConfiguration.builder()` साइज़िंग (`R2DBC-SEC-003`), और `TransactionalOperator.execute(...)` में त्रुटि निगलने पर रोलबैक के अभाव (`R2DBC-SEC-004`) को सटीक रूप से चिह्नित करता है।
- **Zipkin & Jaeger B3 ट्रेस संदर्भ इंजेक्शन और वितरित लॉग तस्करी सत्यापनकर्ता (`B3TraceVerifier`)**:
  OpenZipkin Brave, Jaeger B3, और Micrometer Tracing में AST और ट्रेसिंग कॉन्फ़िगरेशन का ऑडिट करता है। B3 हेडर में CRLF (`\r`, `\n`) इंजेक्शन से HTTP रिस्पॉन्स स्प्लिटिंग (`B3-SEC-001`), सख्त 16/32 हेक्स सत्यापन के बिना MDC में अप्रमाणित ट्रेस पहचानकर्ता से लॉग जालसाजी (`B3-SEC-002`), सादे HTTP (`http://`) या असुरक्षित UDP स्पैन एक्सपोर्टर (`B3-SEC-003`), और गेटवे सत्यापन के बिना बाहरी B3 हेडर स्वीकार करने (`B3-SEC-004`) का सटीक पता लगाता है।
- **Java HTTP/2 & HTTP/3 Rapid Reset और स्ट्रीम मल्टीप्लेक्सिंग DoS लेखापरीक्षक (`Http2SecurityAuditor`)**:
  Netty, Jetty, Undertow, Tomcat, और Spring Boot HTTP/2 इंजनों में स्टेटिक AST और सर्वर कॉन्फ़िगरेशन ऑडिट करता है। सर्वरों को रैपिड रीसेट कैंसिलेशन बाढ़ (CVE-2023-44487) के प्रति संवेदनशील छोड़ने वाले `RST_STREAM` दर सीमा या बर्स्ट थ्रेशोल्ड के अभाव (`H2-SEC-001`), मेमोरी क्षय पैदा करने वाली असीमित समवर्ती स्ट्रीम सीमाओं (`maxConcurrentStreams` > 1000 या असीमित `-1`) (`H2-SEC-002`), डीकंप्रेशन बम के प्रति संवेदनशील अत्यधिक या असीमित HPACK हेडर तालिका आकार (> 65536 बाइट्स) (`H2-SEC-003`), और `END_HEADERS` फ़्लैग से रहित असीमित CONTINUATION फ़्रेम अनुक्रम (CVE-2024-27983) (`H2-SEC-004`) का पता लगाता है।
- **Jakarta JSON Processing (JSON-P) और JSON-B अनंत पुनरावृत्ति और पार्सर बम सत्यापनकर्ता (`JsonParserAuditor`)**:
  Jakarta JSON Processing (`jakarta.json.stream.JsonParser`), Jackson (`ObjectMapper`), और Gson पार्सर रूटीन में स्टेटिक AST और कॉन्फ़िगरेशन ऑडिट करता है। JVM `StackOverflowError` का जोखिम पैदा करने वाले पुनरावृत्ति गहराई सीमा रहित JSON ट्री ट्रैवर्सल (`JSON-SEC-001`), पार्सर मेमोरी DoS की अनुमति देने वाले `StreamReadConstraints` (`maxStringLength`, `maxNumberLength`, `maxNestingDepth`) के अभाव (`JSON-SEC-002`), मनमाने गैजेट RCE को सक्षम करने वाली असुरक्षित पॉलीमॉर्फिक डिफ़ॉल्ट टाइपिंग (`enableDefaultTyping` या उदार `PolymorphicTypeValidator`) (`JSON-SEC-003`), और असीमित `BigDecimal`/`BigInteger` स्केल पार्सिंग से CPU क्षय (CVE-2022-21449) (`JSON-SEC-004`) का पता लगाता है।
- **AWS SDK v2 & Azure Identity क्लाउड क्रेडेंशियल IMDSv1 SSRF और STS सत्र अपहरण लेखापरीक्षक (`CloudCredentialAuditor`)**:
  Java क्लाउड SDK एकीकरणों (AWS SDK for Java v2, Azure Identity SDK, GCP Auth Library) का निरीक्षण करता है। IMDSv2 सत्र टोकन के बिना या स्पष्ट IMDSv1 फ़ॉलबैक (`AWS_EC2_METADATA_V1_DISABLED=false`) के साथ EC2 मेटाडेटा एंडपॉइंट `169.254.169.254` पर प्रश्नों से क्रेडेंशियल SSRF जोखिम (`CLOUD-SEC-001`), Confused Deputy हमलों को सक्षम करने वाले क्रिप्टोग्राफ़िक `externalId()` से रहित AWS STS `AssumeRoleRequest` कॉल (`CLOUD-SEC-002`), स्वचालित रिफ़्रेश के बिना अस्थायी क्रेडेंशियल्स/टोकन के स्टेटिक या `ThreadLocal` भंडारण (`CLOUD-SEC-003`), और उत्पादन कंटेनर वर्कलोड में उदार डिफ़ॉल्ट क्रेडेंशियल प्रदाता श्रृंखलाओं (`CLOUD-SEC-004`) का पता लगाता है।
- **Bouncy Castle OpenPGP और हस्ताक्षरित पृथक आर्मर क्रिप्टोग्राफ़िक सत्यापनकर्ता (`OpenPgpVerifier`)**:
  Java Bouncy Castle PGP (`org.bouncycastle.openpgp`) कार्यान्वयन का निरीक्षण करते हुए स्टेटिक AST और कीरिंग सुरक्षा ऑडिट करता है। पृथक हस्ताक्षरों पर भरोसा करने से पहले असत्यापित हस्ताक्षर सबकी समाप्ति या निरसन जांच का अभाव (`PGP-SEC-001`), हस्ताक्षर जनरेटर में निर्दिष्ट अप्रचलित MD5, SHA-1, या RIPEMD160 डाइजेस्ट एल्गोरिदम (`PGP-SEC-002`), मास्टर कुंजी फ़िंगरप्रिंट अनुमत सूची सत्यापन के बिना अप्रमाणित सार्वजनिक कीरिंग लोडिंग (`PGP-SEC-003`), और क्लियरटेक्स्ट हेडर या CRC-24 चेकसम सत्यापन रहित असत्यापित `ArmoredInputStream` उदाहरणों (`PGP-SEC-004`) का पता लगाता है।
- **Java Native Interface (JNI) सीमा सैनिटाइज़ेशन और रॉ पॉइंटर सुरक्षा लेखापरीक्षक (`JniBoundaryAuditor`)**:
  Java `native` विधि बाइंडिंग और साथी C/C++ ब्रिज कार्यान्वयन को सत्यापित करने वाला क्रॉस-लैंग्वेज सीमा विश्लेषण। सीमा जांच के बिना नेटिव विधियों में पारित असत्यापित एरे ऑफ़सेट और लंबाई तर्क (`JNI-SEC-001`), नेटिव मेमोरी लीक और JVM हीप पिनिंग पैदा करने वाले `ReleaseByteArrayElements` / `ReleaseStringUTFChars` क्रिटिकल रिलीज़ कॉल का अभाव (`JNI-SEC-002`), नेटिव वापसी से पहले अनचेक्ड JNI अपवाद स्थितियाँ (`ExceptionCheck()`) (`JNI-SEC-003`), और पूर्ण पथ या SHA-256 सत्यापन के बिना खतरनाक नेटिव लाइब्रेरी लोडिंग (`JNI-SEC-004`) का पता लगाता है।
- **Java Security Manager पदावनति और आधुनिक SM-मुक्त आर्किटेक्चर सत्यापनकर्ता (`SecurityManagerAuditor`)**:
  अप्रचलित `System.setSecurityManager()` और `AccessController.doPrivileged()` उपयोग (JEP 411 / JEP 486) के लिए कोडबेस का ऑडिट करने वाला माइग्रेशन विश्लेषक और OpenRewrite रेसिपी सिंथेसाइज़र (`SM-MIG-001`), कस्टम `SecurityManager` उपवर्गों में उदार अनुमति ओवरराइड (`SM-SEC-002`), OS कंटेनर सैंडबॉक्सिंग के बिना इन-प्रोसेस SecurityManager की आर्किटेक्चरल कमी (`SM-SEC-003`), और OpenRewrite आधुनिकीकरण व्यंजनों का स्वचालित निर्माण (`SM-SEC-004`)।

- **Java Flight Recorder (JFR) कस्टम इवेंट और संवेदनशील टेलीमेट्री लीक सत्यापनकर्ता (`JfrEventAuditor`)**:
  OpenJDK Java Flight Recorder (`jdk.jfr.Event`) कस्टम इवेंट पब्लिशर्स और रिकॉर्डिंग सेटिंग्स का निरीक्षण करने वाले स्टेटिक AST और `.jfc` XML प्रोफाइल सुरक्षा ऑडिट करता है। निरंतर फ्लाइट रिकॉर्डर बफ़र्स में उत्सर्जित संवेदनशील क्रेडेंशियल्स, पासवर्ड, क्रिप्टोग्राफिक कुंजियों, टोकन, पिन या सामाजिक सुरक्षा नंबरों (`JFR-SEC-001`), उच्च थ्रूपुट के तहत `@Threshold` या `@StackTrace(false)` के अभाव में असीमित इवेंट बफ़र आवंटन DoS (`JFR-SEC-002`), `FlightRecorderMXBean` को उजागर करने वाले अनधिकृत JMX फ्लाइट रिकॉर्डिंग रिमोट ट्रिगर (`JFR-SEC-003`), और `/tmp` में अप्रतिबंधित फ़ाइल पथों वाले असुरक्षित JFC डिस्क प्रोफाइल (`JFR-SEC-004`) का सटीक पता लगाता है।
- **एंटरप्राइज OIDC / OAuth 2.1 म्युचुअल-TLS प्रूफ ऑफ पजेशन (MTLS PoP) और DPoP टोकन बाइंडिंग ऑडिटर (`DpopMtlsAuditor`)**:
  प्रूफ-ऑफ-पजेशन (DPoP - RFC 9449) और सर्टिफिकेट-बाउंड एक्सेस टोकन (RFC 8705) को लागू करने वाले Spring Security OAuth 2.0 / Nimbus SDK कार्यान्वयन का ऑडिट करता है। `cnf` थंबप्रिंट दावे को मान्य किए बिना DPoP/MTLS एंडपॉइंट्स पर अनबाउंड Bearer टोकन स्वीकार करने वाले रिसोर्स सर्वर (`OAUTH-SEC-001`), JTI रीप्ले कैश की कमी या अत्यधिक क्लॉक स्केव सहिष्णुता के कारण DPoP प्रूफ रीप्ले कमजोरियों (`OAUTH-SEC-002`), ऑथराइजेशन कोड इंजेक्शन और असुरक्षित PKCE कॉन्फ़िगरेशन (`OAUTH-SEC-003`), और गैर-mTLS एंडपॉइंट्स पर प्लेनटेक्स्ट सीक्रेट्स के साथ असुरक्षित क्लाइंट क्रेडेंशियल्स फ्लो (`OAUTH-SEC-004`) का सटीक पता लगाता है।
- **स्टेटिक सीक्रेट ज़ीरोइज़ेशन (Zeroization) और JVM नेटिव हीप स्केवेंजिंग सुरक्षा सत्यापनकर्ता (`SecretZeroizationVerifier`)**:
  Java और Kotlin कोडबेस में संवेदनशील क्रेडेंशियल्स के मेमोरी जीवनचक्र का ऑडिट करता है। पासवर्ड, सममित कुंजियों और मास्टर टोकन के लिए अपरिवर्तनीय `String` घोषणाओं को चिह्नित करता है जो समय पर हीप सफाई को रोकते हैं (`ZERO-SEC-001`), संवेदनशील परिवर्तनीय एरे के लिए `finally` ब्लॉक या `close()` विधियों में स्पष्ट `Arrays.fill(..., 0)` ज़ीरोइज़ेशन कॉल का अभाव (`ZERO-SEC-002`), रनटाइम के दौरान सीक्रेट बाइट/चार एरे का स्टेटिक या सिंगलटन बने रहना (`ZERO-SEC-003`), और `new String()`, `Arrays.toString()` या लॉगर कॉल के माध्यम से सीक्रेट एरे का असुरक्षित स्ट्रिंग रूपांतरण या लॉगिंग लीकेज (`ZERO-SEC-004`) का सटीक पता लगाता है।
- **वितरित ट्रेसिंग W3C TraceContext & Baggage टैंट सहसंबंधक (`DistributedTraceAuditor`)**:
  OpenTelemetry Java SDK, Micrometer Tracing, और Spring Cloud Sleuth एकीकरणों का निरीक्षण करते हुए स्टेटिक AST और वितरित ट्रेसिंग कॉन्फ़िगरेशन ऑडिट करता है। CRLF (`\r\n`), अल्पविराम या अर्धविराम सैनिटाइज़ेशन के बिना OpenTelemetry Baggage या W3C TraceContext हेडर (`traceparent`/`tracestate`) में सीधे इंजेक्ट किए गए असत्यापित उपयोगकर्ता इनपुट (`TRACE-SEC-001`), लंबाई कटौती सीमा के बिना स्पैन विशेषताओं के रूप में दर्ज असीमित उपयोगकर्ता पेलोड, कच्चे अनुरोध निकाय या डायनामिक कुंजियाँ (`TRACE-SEC-002`), ट्रेस स्पैन में दर्ज संवेदनशील प्रमाणीकरण टोकन, `Bearer` हेडर, API कुंजियाँ, पासवर्ड और निजी रहस्य (`TRACE-SEC-003`), और अविश्वसनीय इनग्रेस एंडपॉइंट्स पर असत्यापित अपस्ट्रीम `traceparent` स्पूफ़िंग (`TRACE-SEC-004`) का पता लगाता है।
- **एंटरप्राइज Kerberos / SPNEGO टिकट रीप्ले और GSS-API क्रेडेंशियल लेखापरीक्षक (`KerberosGssAuditor`)**:
  Java GSS-API (`GSSContext`), JAAS `Krb5LoginModule`, और Spring Security Kerberos कॉन्फ़िगरेशन का निरीक्षण करता है। `krb5.conf` में अक्षम Kerberos रीप्ले कैश (`rcache=none` या `sun.security.krb5.rcache=none`) या रीप्ले जांच छोड़ने वाले `GSSContext.acceptSecContext()` कार्यान्वयन (`KERB-SEC-001`), SPNEGO सुरक्षा संदर्भों में पारस्परिक प्रमाणीकरण का अभाव (`KERB-SEC-002`), S4U2Proxy सीमाओं से रहित अनियंत्रित क्रेडेंशियल प्रतिनिधिमंडल जोखिम (`requestCredDeleg(true)`) (`KERB-SEC-003`), और `krb5.conf` में कमजोर एन्क्रिप्शन प्रकार (`des-cbc-md5`, `rc4-hmac`) या अत्यधिक टिकट जीवनकाल (> 24 घंटे) (`KERB-SEC-004`) का पता लगाता है।
- **Java Cryptography Architecture (JCA) कस्टम सुरक्षा प्रदाता अखंडता सत्यापनकर्ता (`JcaProviderVerifier`)**:
  कस्टम `java.security.Provider` पंजीकरण, SPI इंजन कार्यान्वयन (`CipherSpi`, `SignatureSpi`, `MacSpi`), और `java.security` गुणों का ऑडिट करता है। प्राथमिकता स्थान 1 पर (`Security.insertProviderAt(provider, 1)`) या `java.security` गुणों में असत्यापित कस्टम सुरक्षा प्रदाताओं का डायनामिक पंजीकरण (`JCA-SEC-001`), रनटाइम JAR कोड हस्ताक्षर और CodeSource प्रमाणपत्र सत्यापन का अभाव (`JCA-SEC-002`), `MessageDigest.isEqual()` के बजाय `SignatureSpi` या `CipherSpi` में टाइमिंग साइड-चैनल बाइट तुलना (`Arrays.equals()`) (`JCA-SEC-003`), और `java.util.Random` या स्टेटिक ऑल-ज़ीरो स्थिरांक का उपयोग कर असुरक्षित IV/nonce निर्माण (`JCA-SEC-004`) का पता लगाता है।
- **ज़ीरो-ट्रस्ट SPIFFE/SPIRE वर्कलोड पहचान और mTLS SAN सत्यापनकर्ता (`SpiffeWorkloadVerifier`)**:
  कस्टम X.509 `TrustManager` कार्यान्वयन, `SSLParameters`, और SPIFFE ID वर्कलोड सत्यापनों का निरीक्षण करते हुए स्टेटिक AST और SPIRE एजेंट/सर्वर कॉन्फ़िगरेशन ऑडिट करता है। mTLS हैंडशेक में वाइल्डकार्ड SAN स्वीकृति या SPIFFE ID सत्यापन का अभाव (`SPIFFE-SEC-001`), SPIRE Workload API Unix डोमेन सॉकेट के माध्यम से डायनामिक रोटेशन रहित स्टेटिक SVID क्रेडेंशियल कैशिंग (`SPIFFE-SEC-002`), JWT-SVID ऑडियंस बाईपास (`SPIFFE-SEC-003`), और SPIRE वर्कलोड चैनल त्रुटियों पर प्लेनटेक्स्ट ट्रांसपोर्ट फ़ॉलबैक (`SPIFFE-SEC-004`) का पता लगाता है।
- **रियल-टाइम मेमोरी प्रोफाइलर और ऑफ़-हीप Netty `ByteBuf` लीक डिटेक्टर (`NettyLeakDetector`)**:
  Netty चैनल पाइपलाइन हैंडलर, संदर्भ गणना जीवनचक्र और कॉन्फ़िगरेशन गुणों का ऑडिट करता है। `ReferenceCountUtil.release()` या `fireChannelRead()` डेलिगेशन से रहित `ChannelInboundHandler` कार्यान्वयन में अनरिलीज़्ड इनकमिंग `ByteBuf` बफ़र (`NETTY-SEC-001`), `-Dio.netty.leakDetection.level=DISABLED` या `SIMPLE` के माध्यम से लीक पहचान अक्षम करने वाले उत्पादन वातावरण (`NETTY-SEC-002`), लूप के भीतर अनपूल्ड या असीमित डायरेक्ट बफ़र आवंटन (`NETTY-SEC-003`), और डबल-फ़्री या यूज़-आफ्टर-फ़्री संदर्भ गणना जोखिम (`NETTY-SEC-004`) को चिह्नित करता है।
- **GraalVM Substrate VM पॉलीग्लॉट संदर्भ अलगाव लेखापरीक्षक (`PolyglotIsolationAuditor`)**:
  बहु-भाषा रनटाइम (JavaScript/TypeScript, Python, Ruby, WebAssembly) में GraalVM Polyglot `Context.Builder` उदाहरणों और स्क्रिप्ट मूल्यांकन कॉन्फ़िगरेशन का ऑडिट करता है। `HostAccess.ALL` के माध्यम से अप्रतिबंधित होस्ट रिफ्लेक्शन और क्लास लुकअप (`POLY-SEC-001`), अत्यधिक अतिथि अनुमतियाँ (`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`) (`POLY-SEC-002`), निष्पादन समय-सीमा, कथन सीमा या मेमोरी थ्रेशोल्ड का अभाव (`POLY-SEC-003`), और अतिथि बाइंडिंग में इंजेक्ट किए गए उच्च-विशेषाधिकार प्राप्त होस्ट Java ऑब्जेक्ट्स (`POLY-SEC-004`) का पता लगाता है।
- **Java 25 अहेड-ऑफ़-टाइम (AOT) कैश और क्लास प्री-इनिशियलाइज़ेशन सत्यापनकर्ता (`AotCacheVerifier`)**:
  स्टेटिक इनिशियलाइज़ेशन ब्लॉक (`<clinit>`), स्टेटिक फ़ील्ड्स और AOT आर्काइव पैरामीटर का निरीक्षण करते हुए स्टेटिक AST और Leyden JVM कॉन्फ़िगरेशन ऑडिट करता है। नेटिव हीप आर्काइव में स्थायी रूप से सीरियलाइज़ किए गए परिवर्तनीय रहस्य या API क्रेडेंशियल (`AOT-SEC-001`), गैर-नियतात्मक सीड / PRNG प्री-बेकिंग (`AOT-SEC-002`), डायनामिक रनटाइम होस्ट स्थिति कैप्चर (`AOT-SEC-003`), और असुरक्षित कैश फ़्लैग (`-Xverify:none`, `-XX:-VerifyAOTCache`) या सभी के लिए लिखने योग्य भंडारण पथ (`AOT-SEC-004`) का पता लगाता है।
- **Jakarta REST & MicroProfile रिएक्टिव सुरक्षा स्ट्रीम सत्यापनकर्ता (`ReactiveStreamVerifier`)**:
  Project Reactor (`Flux`/`Mono`), SmallRye Mutiny (`Multi`/`Uni`), RxJava 3 (`Flowable`/`Observable`), और Jakarta REST SSE में रिएक्टिव स्ट्रीमिंग पाइपलाइनों का ऑडिट करता है। असीमित रिएक्टिव स्ट्रीम और SSE बैकप्रेशर DoS (`REAC-SEC-001`), क्रॉस-थ्रेड रिएक्टिव सुरक्षा संदर्भ प्रसार लीक (`REAC-SEC-002`), मौन रिएक्टिव त्रुटि निगलना और सुरक्षा फ़िल्टर बाईपास (`REAC-SEC-003`), और बैकप्रेशर गार्ड के बिना अनियंत्रित दूषित स्ट्रीम अंतर्ग्रहण (`REAC-SEC-004`) को चिह्नित करता है।
- **हार्डवेयर सुरक्षा मॉड्यूल (HSM) और SunPKCS11 कुंजी लेखापरीक्षक (`HsmKeyAuditor`)**:
  क्लाउड HSM (AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM) और OASIS PKCS#11 इंटरफ़ेस में Java PKCS#11 और SunPKCS11 कॉन्फ़िगरेशन फ़ाइलों और AST का ऑडिट करता है। कॉन्फ़िगरेशन या स्रोत कोड में प्लेनटेक्स्ट PIN / स्लॉट पासवर्ड एक्सपोज़र (`HSM-SEC-001`), अनक्लोज्ड टोकन सत्र और सिंक्रनाइज़ेशन के बिना समवर्ती सत्र हैंडल पुन: उपयोग (`HSM-SEC-002`), असुरक्षित कुंजी निर्माण विशेषताएँ (`CKA_EXTRACTABLE=true`, `CKA_SENSITIVE=false`, FIPS मोड अक्षम करना) (`HSM-SEC-003`), और टोकन विफलता पर साइलेंट सॉफ़्टवेयर कीस्टोर फ़ॉलबैक (`HSM-SEC-004`) का पता लगाता है।

- **AI/ML मॉडल डिसेरिएलाइज़ेशन और डीप लर्निंग इंफ़रेंसिंग लेखापरीक्षक (`AimlModelAuditor`)**:
  Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java, और PMML मॉडल लोडिंग और इंफ़रेंसिंग रूटीन का स्टेटिक और मेनिफेस्ट सुरक्षा ऑडिट करता है। असत्यापित मॉडल वेट्स लोडिंग (`AIML-SEC-001`), असत्यापित कस्टम ऑपरेटर DLL/SO निष्पादन (`AIML-SEC-002`), रिमोट मॉडल रिपॉजिटरी SSRF (`AIML-SEC-003`), और असीमित टेंसर बफ़र आवंटन (`AIML-SEC-004`) को चिह्नित करता है।
- **पोस्ट-क्वांटम क्रिप्टोग्राफ़ी (PQC) और NIST FIPS 203/204 माइग्रेशन सत्यापनकर्ता (`PqcValidator`)**:
  शोर (Shor) के एल्गोरिदम के तहत बहुपद-समय समझौते के प्रति संवेदनशील क्लासिकल पब्लिक-की क्रिप्टोग्राफ़ी (RSA, ECDSA, ECDH, DSA) का पता लगाने के लिए क्रिप्टोग्राफ़िक AST का ऑडिट करता है (`PQC-SEC-001`)। अंतिम रूप दिए गए NIST पोस्ट-क्वांटम मानकों (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) के लिए माइग्रेशन तत्परता को सत्यापित करता है, मानक-पूर्व ड्राफ्ट पैरामीटर की पहचान करता है (`PQC-SEC-002`), TLS हैंडशेक में हाइब्रिड डुअल-KEM (`X25519MLKEM768`) लागू करता है (`PQC-SEC-003`), और क्वांटम डाउनग्रेड जोखिमों का पता लगाता है (`PQC-SEC-004`)। व्यावहारिक माइग्रेशन रोडमैप और कोड स्निपेट्स संश्लेषित करता है।
- **आपूर्ति श्रृंखला SBOM VEX ग्राफ़ और सतत निर्भरता फ़ायरवॉल (`DependencyFirewall`)**:
  यह निर्धारित करने के लिए Maven `pom.xml` और Gradle बिल्ड मेनिफेस्ट को स्टेटिक एप्लिकेशन कॉल-पाथ के साथ सहसंबंधित करता है कि उच्च-गंभीरता वाले CVE संवेदनशील तरीके (Log4j `JndiLookup`, Spring4Shell, Fastjson, Jackson) एप्लिकेशन एंट्री पॉइंट्स के साथ सक्रिय रूप से आह्वान योग्य हैं या नहीं (`FW-SEC-001`)। टाइपोस्क्वाटिंग नेमस्पेस (`FW-SEC-002`), अनपिन्ड स्नैपशॉट निर्भरताओं (`FW-SEC-003`), और प्लेनटेक्स्ट HTTP रिपॉजिटरी मिरर (`FW-SEC-004`) का पता लगाता है। `code_not_reachable` औचित्य के साथ स्वचालित रूप से VEX सत्यापन समृद्ध करता है।
- **Java 21 Project Loom वर्चुअल थ्रेड्स और संरचित समवर्ती विश्लेषक (`VirtualThreadAnalyzer`)**:
  `synchronized` स्कोप में कैरियर थ्रेड पिनिंग जोखिमों (`LOOM-SEC-001`), विशाल वर्चुअल थ्रेड आवंटन के तहत अनियंत्रित `ThreadLocal` मेमोरी और सुरक्षा संदर्भ रिसाव (`LOOM-SEC-002`), `StructuredTaskScope` में सहकारी रद्दीकरण और टाइमआउट दोषों (`LOOM-SEC-003`), और साझा परिवर्तनीय संग्रह डेटा रेस जोखिमों (`LOOM-SEC-004`) के लिए Java 21+ Project Loom अनुप्रयोगों का उच्च-सटीक स्टेटिक ऑडिट करता है।
- **OpenRewrite स्वायत्त सुरक्षा रेसिपी रनर और अर्थपूर्ण रीफैक्टरिंग (`RecipeRunner`)**:
  Jakarta EE नेमस्पेस ट्रांजिशन (`javax.*` से `jakarta.*`), Spring Security 6 पदावनति (lambda DSL और `requestMatchers`), क्रिप्टोग्राफ़िक प्रिमिटिव आधुनिकीकरण (MD5/DES से SHA-256/AES-GCM), पैरामीटरयुक्त लॉगिंग, और OWASP XXE शमन में बहु-फ़ाइल आधुनिकीकरण माइग्रेशन निष्पादित करने वाला घोषणात्मक AST रीफैक्टरिंग इंजन। ड्राई-रन सत्यापन और सुरक्षित इन-प्लेस रीफैक्टरिंग के साथ मानक `.patch` एकीकृत diffs संश्लेषित करता है।
- **बहु-आर्किटेक्चर GraalVM नेटिव इमेज और JNI मेमोरी सुरक्षा सत्यापनकर्ता (`NativeMemoryAuditor`)**:
  रिफ्लेक्शन के लिए उजागर संवेदनशील JVM आंतरिक भागों (`GRAAL-SEC-001`) हेतु GraalVM नेटिव इमेज विवरणक (`reflect-config.json`, `jni-config.json`), असीमित मेमोरी सेगमेंट पुनर्व्याख्या (`FFM-SEC-001`) और ऑफ़-हीप डैंगलिंग पॉइंटर यूज़-आफ्टर-फ़्री जोखिमों (`FFM-SEC-002`) हेतु Java 22+ Panama Foreign Function & Memory (FFM) API उपयोग, और अनचेक्ड बफ़र सीमा ओवरफ़्लो (`JNI-SEC-001`) हेतु विरासती JNI नेटिव विधि ब्रिज का निरीक्षण करने वाला निम्न-स्तरीय नेटिव सीमा सत्यापनकर्ता।

- **क्रिप्टोग्राफ़िक VEX अनुप्रमाणन इंजन (`VexAttestation`)**:
  मानकीकृत विश्लेषण स्थितियों और मशीन औचित्य के साथ CycloneDX v1.5 BOM और SPDX v3.0 JSON-LD प्रारूपों में मशीन-पठनीय भेद्यता शोषण योग्यता विनिमय (VEX) दस्तावेज़ उत्पन्न करता है। अनुप्रमाणन को in-toto v1.0 कथनों में समाहित करता है और Ed25519 तथा ECDSA (P-256) कीपेयर्स के साथ शून्य-निर्भरता Node.js नेटिव `crypto` का उपयोग करके Dead Simple Signing Envelopes (DSSE v1) पर हस्ताक्षर/सत्यापन करता है।
- **WebAssembly (WASM) सैंडबॉक्स रनटाइम नीति सत्यापन (`WasmPolicyAuditor`)**:
  LEB128 पूर्णांकों, अनुभाग परिभाषाओं और होस्ट आयातों को डिकोड करते हुए `.wasm` बाइनरीज़ का निम्न-स्तरीय बाइटकोड निरीक्षण करता है। असीमित रैखिक मेमोरी (`WASM-SEC-001`), असुरक्षित WASI होस्ट क्षमताओं (`WASM-SEC-002`), रिफ्लेक्शन/JNI लीक (`WASM-SEC-003`), और असत्यापित बाइनरी लोड (`WASM-SEC-004`) का पता लगाता है। न्यूनतम-विशेषाधिकार वाली WASI क्षमता सैंडबॉक्सिंग नीतियाँ स्वचालित रूप से संश्लेषित करता है।
- **स्वायत्त CI/CD स्वचालित PR समीक्षा बॉट (`PrReviewer` & `PrDiffParser`)**:
  एकीकृत git diffs को पार्स करता है, संशोधित पंक्तियों के विरुद्ध SAST/SCA निष्कर्षों का मिलान करता है, और पहले से मौजूद बेसलाइन निष्कर्षों से नए शामिल कमजोरियों को स्पष्ट रूप से अलग करता है। `PatchGenerator` द्वारा संचालित स्वचालित उपचार सुझावों (`\`\`\`suggestion`) के साथ मानक GitHub Pull Request Review API पेलोड संश्लेषित करता है।
- **वितरित CI क्लाउड कैश (`DistributedCache`)**:
  एंटरप्राइज CI रनर्स में अनावश्यक AST पार्सिंग और टैंट ट्रैकिंग को समाप्त करता है। तृतीय-पक्ष AWS SDK के बिना नेटिव SigV4 हस्ताक्षर लागू करते हुए स्थानीय परमाणु कैशिंग, Bearer प्रमाणीकरण वाले HTTP REST आर्टिफैक्ट एंडपॉइंट्स और शून्य-निर्भरता AWS S3 / Google Cloud Storage बकेट्स का समर्थन करता है।
- **SAST शोषण सत्यापन और ऑटो-PoC सिंथेसाइज़र (`PoCSynthesizer` & `ConstraintSolver`)**:
  ठोस शोषण सत्यापन संपत्तियां संश्लेषित करने के लिए टैंट ट्रेस के साथ प्रतीकात्मक AST शाखा स्थितियों को हल करता है। खतरनाक सिंक आह्वान पर जोर देने और CVSS v3.1 शोषण कोड परिपक्वता की गणना करने वाले चलाने के लिए तैयार `curl` कमांड, Python सत्यापन स्क्रिप्ट और JUnit 5 टेस्ट हार्नेस उत्पन्न करता है।
- **eBPF रनटाइम कर्नेल अवलोकनशीलता और डायनामिक सुरक्षा नीति इंजन (`EbpfPolicyGenerator`)**:
  स्टेटिक SAST निष्कर्षों को सीधे Linux कर्नेल ट्रेसपॉइंट्स (`execve`, `openat`, `connect`, `mprotect`) से सहसंबंधित करता है। चल रहे JVM उदाहरणों के लिए रनटाइम syscall सीमाओं की निगरानी और प्रवर्तन करने हेतु `bpftrace` स्क्रिप्ट, Cilium Tetragon Kubernetes `TracingPolicy` मेनिफेस्ट और libbpf C प्रोग्राम उत्पन्न करता है।
- **आधुनिक Kotlin 1.9/2.0+ Pratt AST पार्सर (`KotlinParser`)**:
  Kotlin फ़ाइलों (`.kt`, `.kts`) के लिए नेटिव AST पार्सिंग। क्लासेस, डेटा क्लासेस, सील्ड पदानुक्रम, इंटरफ़ेस, कंपैनियन ऑब्जेक्ट्स, एक्सटेंशन फ़ंक्शंस, लैम्ब्डा, सेफ़ कॉल्स (`?.`), एल्विस ऑपरेटर (`?:`), when एक्सप्रेशन और स्ट्रिंग टेम्पलेट्स (`"${untrusted}"`) को पहचानता है, तथा सीधे `TaintEngine` और डिटेक्शन नियमों द्वारा विश्लेषणीय AST नोड्स बनाता है।
- **Android Manifest और मोबाइल कोड सुरक्षा उपप्रणाली (`ManifestAuditor` & `AndroidSecurityRules`)**:
  असुरक्षित निर्यात किए गए घटकों (`ANDROID-SEC-001`), App Links `autoVerify` रहित असुरक्षित डीपलिंक (`ANDROID-SEC-002`), खतरनाक डिबग/बैकअप/क्लियरटेक्स्ट रनटाइम फ़्लैग (`ANDROID-SEC-003`), और उदार ContentProvider अनुमतियों (`ANDROID-SEC-004`) की पहचान करने वाला `AndroidManifest.xml` का स्टेटिक विश्लेषण। कोड में उच्च-जोखिम WebView इंटरफ़ेस (`ANDROID-SEC-005`), विश्व-पठनीय भंडारण मोड (`ANDROID-SEC-006`), और परिवर्तनीय PendingIntents (`ANDROID-SEC-007`) का पता लगाता है।
- **क्लाउड-नेटिव माइक्रोसर्विसेज क्रॉस-बाउंड्री टैंट ट्रेसिंग (`DistributedCallGraph`)**:
  Spring Cloud OpenFeign इंटरफ़ेस (`@FeignClient`), REST एंडपॉइंट्स (`@RestController`), gRPC प्रोटोबफ़ स्टब्स, और इवेंट-संचालित संदेश श्रोताओं/उत्पादकों (`@KafkaListener`, `@RabbitListener`, `kafkaTemplate.send()`) में बहु-सेवा टोपोलॉजी मैप करता है। RPC और इवेंट बस सीमाओं के पार अपस्ट्रीम कॉलर्स से उत्पन्न होने वाले अविश्वासित डेटा प्रवाह को रिमोट डाउनस्ट्रीम सिंक में ट्रेस करता है (`DIST-SEC-001`)।
- **डायनामिक DAST फ़ज़िंग सीड और Jazzer हार्नेस जनरेटर (`FuzzSeedGenerator`)**:
  स्टेटिक SAST निष्कर्षों को सीधे डायनामिक कवरेज-निर्देशित फ़ज़र्स से जोड़ता है। ज्ञात भेद्यता सिंक के लिए `fuzzerTestOneInput(FuzzedDataProvider data)` लागू करने वाले चलाने के लिए तैयार Jazzer Java टेस्ट हार्नेस, AFL++ / LibFuzzer टोकन शब्दकोश (`.dict`), और अनुकूलित सीड पेलोड फ़ाइलें उत्पन्न करता है।
- **वितरित मल्टी-थ्रेडेड वर्कर पूल (`WorkerPool`)**:
  CPU कोर पर समानांतर AST निर्माण और नियम मूल्यांकन के लिए Node.js `node:worker_threads` का उपयोग करता है। इसमें अनुकूली फ़ाइल बैचिंग, क्यू बैकप्रेशर थ्रॉटलिंग, स्वचालित थ्रेड क्रैश रिकवरी, ज़ीरो-ज़ॉम्बी टियरडाउन (`pool.terminate()`), और नियतात्मक सिंगल-थ्रेडेड फ़ॉलबैक शामिल हैं।
- **एंटरप्राइज मोनोरेपो क्रॉस-मॉड्यूल टैंट ग्राफ़ (`MonorepoGraph`)**:
  Maven `<modules>` और Gradle `include` सेटिंग्स में बहु-मॉड्यूल टोपोलॉजी को स्वायत्त रूप से हल करता है। वेब-टियर कंट्रोलर से उत्पन्न होने वाले अविश्वासित डेटा प्रवाह को मॉड्यूल सीमाओं के पार डेटा-टियर सिंक (`SOURCE` -> `CROSS_MODULE_CALL` -> `SINK`) तक ट्रैक करने के लिए एकीकृत क्रॉस-मॉड्यूल कॉल ग्राफ़ संश्लेषित करता है।
- **रियल-टाइम लाइव एडवाइज़री स्ट्रीम और ऑफ़लाइन क्रिप्टोग्राफ़िक स्नैपशॉट (`AdvisoryStream`)**:
  Open Source Vulnerabilities (OSV) v1 स्कीमा और GitHub Security Advisory (GHSA) फ़ीड्स को एकीकृत करता है। एयर-गैप्ड वातावरण के लिए ऑफ़लाइन स्नैपशॉट आर्काइव पर SHA-256 डाइजेस्ट सत्यापन लागू करता है और लाइव CVE पहचानकर्ता, अपग्रेडेड CVSS v3.1 वेक्टर तथा विक्रेता शमन के साथ SCA निष्कर्षों को समृद्ध करता है।
- **SARIF बेसलाइन दमन और ड्रिफ्ट-लचीला ट्राइएज (`SuppressionStore`)**:
  दोहरी-परत पहचान मिलान (`ruleId`, सापेक्ष फ़ाइल पथ और SHA-256 `lineHash`) के साथ `.sarif-suppressions.json` बेसलाइन स्टोर बनाए रखता है। सामान्य कोड रीफैक्टरिंग के दौरान ट्राइएज अमान्यता को रोकता है और GitHub Code Scanning के लिए मानक-अनुरूप OASIS SARIF v2.1.0 `suppressions` को सीरियलाइज़ करता है।

</details>

---

## प्रमुख क्षमताएं

1. **शून्य रनटाइम निर्भरताएं**: मानक Node.js नेटिव प्रिमिटिव्स (`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`)।
2. **Project Loom वर्चुअल थ्रेड्स विश्लेषण**: कैरियर थ्रेड ब्लॉकिंग (`LOOM-SEC-001`) और ThreadLocal लीक (`LOOM-SEC-002`) की पहचान।
3. **OpenRewrite स्वायत्त सुरक्षा रेसिपी**: Jakarta EE, Spring Security 6 और क्रिप्टोग्राफी का स्वचालित आधुनिकीकरण।
4. **GraalVM और Panama FFM मेमोरी सुरक्षा**: रिफ्लेक्शन लीक और ऑफ-हीप Use-After-Free (`FFM-SEC-002`) की पहचान।
5. **क्रिप्टोग्राफ़िक VEX सत्यापन**: CycloneDX v1.5 और SPDX v3.0 के साथ in-toto DSSE Ed25519/ECDSA हस्ताक्षर।
6. **WebAssembly सैंडबॉक्स सत्यापन**: WASM बाइटकोड विश्लेषण और न्यूनतम-विशेषाधिकार WASI नीतियां।
7. **स्वायत्त PR समीक्षा बॉट**: नई और बेसलाइन कमजोरियों का स्पष्ट विभाजन और इनलाइन पैच सुझाव।
8. **वितरित CI कैश**: स्थानीय फाइलसिस्टम, HTTP REST या AWS S3 SigV4 के माध्यम से कैश सिंक्रोनाइज़ेशन।
9. **स्वचालित शोषण सत्यापन**: निष्पादन योग्य curl कमांड, Python स्क्रिप्ट और JUnit 5 टेस्ट का निर्माण।
10. **Linux eBPF कर्नेल ऑब्जर्वेबिलिटी**: SAST निष्कर्षों को bpftrace और Cilium Tetragon नीतियों में अनुवाद।
11. **Java और Kotlin Pratt पार्सर**: Java 8-21+ और Kotlin 1.9/2.0+ का उच्च-प्रदर्शन सिंटैक्स विश्लेषण।
12. **Android सुरक्षा और मैनिफ़ेस्ट सबसिस्टम**: AndroidManifest.xml और IPC का व्यापक ऑडिट।
13. **वितरित माइक्रोसर्विसेज Taint ट्रैकिंग**: OpenFeign, gRPC और Kafka सीमाओं के पार डेटा प्रवाह ट्रैकिंग।
14. **DAST फ़ज़िंग सीड जनरेशन**: Jazzer Java टेस्ट हार्नेस और AFL++ डिक्शनरी जनरेशन।
15. **मल्टी-थ्रेडेड वर्कर पूल**: शून्य-ज़ोंबी प्रक्रिया गारंटी के साथ CPU कोर पर समानांतर निष्पादन।
16. **मोनोरिपो क्रॉस-मॉड्यूल Taint ग्राफ़**: मॉड्यूल सीमाओं के पार डेटा प्रवाह का पता लगाना।
17. **लाइव सुरक्षा सलाह स्ट्रीम**: SHA-256 अखंडता सत्यापन के साथ OSV और GHSA इंटीग्रेशन।
18. **SARIF बेसलाइन स्टोर**: लाइन-शिफ्ट प्रतिरोधी बेसलाइन प्रबंधन और समाप्ति ट्रैकिंग।
19. **इंटर-प्रोसीजरल डेटा प्रवाह विश्लेषण**: मेथड कॉल और StringBuilder के माध्यम से डेटा ट्रैकिंग।
20. **12 अंतर्निहित OWASP 2026 नियम**: CVSS v3.1 स्कोरिंग के साथ व्यापक कवरेज।
21. **मल्टी-मैनिफ़ेस्ट SCA इंजन**: Maven `pom.xml` और Gradle बिल्ड फ़ाइलों का विश्लेषण।
22. **स्थायी SHA-256 कैश**: अपरिवर्तित फ़ाइलों को छोड़कर सेकंड से भी कम समय में स्कैन।
23. **स्वचालित रिमेडिएशन पैच जनरेटर**: Unified Diff (`.patch`) फ़ाइलें निर्यात या सीधे `--remediate` द्वारा लागू।
24. **Language Server Protocol (LSP v3.17) डेमन**: IDEs के लिए रीयल-टाइम डायग्नोस्टिक्स और त्वरित सुधार।
25. **शून्य गलत-सकारात्मक परिणाम**: ज्ञात कमजोरियों पर 100% पहचान दर और सुरक्षित कोड पर 0% झूठी चेतावनी।
26. **AI/ML मॉडल ऑडिट**: ONNX Runtime, DJL और TensorFlow Java का सुरक्षा ऑडिट (`AIML-SEC-001`..`004`)।
27. **पोस्ट-क्वांटम क्रिप्टोग्राफी और NIST FIPS**: क्लासिकल असममित क्रिप्टोग्राफी की पहचान और FIPS 203/204 रोडमैप।
28. **आपूर्ति श्रृंखला निर्भरता फ़ायरवॉल**: कॉल-ग्राफ़ में ज्ञात CVEs की पहुंच योग्यता का मूल्यांकन (`FW-SEC-001`..`004`)।
29. **Java 25 AOT कैश और प्री-इनिशियलाइज़ेशन**: Leyden CDS अभिलेखागार में सीक्रेट्स का ऑडिट (`AOT-SEC-001`..`004`)।
30. **Jakarta REST & MicroProfile रिएक्टिव स्ट्रीम्स**: असीमित SSE स्ट्रीम्स और संदर्भ लीक की पहचान (`REAC-SEC-001`..`004`)।
31. **हार्डवेयर सुरक्षा मॉड्यूल (HSM) और SunPKCS11**: प्लेनटेक्स्ट पिन और असुरक्षित सेशन की पहचान (`HSM-SEC-001`..`004`)।
32. **Zero-Trust SPIFFE/SPIRE वर्कलोड पहचान और mTLS**: SPIFFE ID सत्यापन की कमी (`SPIFFE-SEC-001`), स्थिर SVID कैशिंग (`SPIFFE-SEC-002`), JWT-SVID ऑडियंस बाईपास (`SPIFFE-SEC-003`) और प्लेनटेक्स्ट फ़ॉलबैक (`SPIFFE-SEC-004`) की पहचान।
33. **Netty ByteBuf ऑफ-हीप मेमोरी लीक डिटेक्टर**: अनरिलीज़्ड ByteBuf (`NETTY-SEC-001`), प्रोडक्शन में असुरक्षित लीक डिटेक्शन स्तर (`NETTY-SEC-002`), लूप्स में असीमित डायरेक्ट मेमोरी आवंटन (`NETTY-SEC-003`) और Use-After-Free (`NETTY-SEC-004`) की पहचान।
34. **GraalVM Substrate VM Polyglot अलगाव ऑडिट**: HostAccess.ALL (`POLY-SEC-001`), अत्यधिक गेस्ट विशेषाधिकार (`POLY-SEC-002`), संसाधन सीमा की कमी (`POLY-SEC-003`) और बाइंडिंग्स में ऑब्जेक्ट लीक (`POLY-SEC-004`) की पहचान।
35. **वितरित ट्रेसिंग W3C TraceContext और Baggage Taint सहसंबंध विश्लेषक**: अनएस्केप्ड Baggage हेडर इंजेक्शन (`TRACE-SEC-001`), स्पैन विशेषता मेमोरी DoS (`TRACE-SEC-002`), संवेदनशील क्रेडेंशियल लीक (`TRACE-SEC-003`) और जाली traceparent (`TRACE-SEC-004`) की पहचान।
36. **एंटरप्राइज Kerberos / SPNEGO टिकट रीप्ले और GSS-API सुरक्षा लेखा परीक्षक**: रीप्ले कैश निष्क्रियता (`KERB-SEC-001`), पारस्परिक प्रमाणीकरण की कमी (`KERB-SEC-002`), अप्रतिबंधित क्रेडेंशियल प्रतिनिधिमंडल (`KERB-SEC-003`) और krb5.conf में कमजोर एन्क्रिप्शन (`KERB-SEC-004`) की पहचान।
37. **JCA कस्टम सुरक्षा प्रदाता अखंडता सत्यापनकर्ता**: स्थिति 1 प्रदाता अपहरण (`JCA-SEC-001`), JAR हस्ताक्षर का अभाव (`JCA-SEC-002`), SPI इंजनों में समय-आधारित साइड चैनल (`JCA-SEC-003`) और असुरक्षित IV/Nonce जनरेशन (`JCA-SEC-004`) की पहचान।
38. **Java Flight Recorder (JFR) कस्टम इवेंट और संवेदनशील टेलीमेट्री लीक सत्यापनकर्ता**: OpenJDK JFR कस्टम इवेंट पब्लिशर्स और `.jfc` प्रोफाइल का ऑडिट, संवेदनशील क्रेडेंशियल्स और PII लीकेज (`JFR-SEC-001`), असीमित बफ़र आवंटन (`JFR-SEC-002`), अनधिकृत JMX ट्रिगर (`JFR-SEC-003`) और असुरक्षित JFC पथ (`JFR-SEC-004`) की पहचान।
39. **एंटरप्राइज OIDC / OAuth 2.1 म्युचुअल-TLS प्रूफ ऑफ पजेशन (MTLS PoP) और DPoP टोकन बाइंडिंग ऑडिटर**: Spring Security OAuth2 और Nimbus SDK कार्यान्वयन में DPoP/MTLS एंडपॉइंट्स पर टोकन बाइंडिंग सत्यापन की कमी (`OAUTH-SEC-001`), DPoP प्रूफ रीप्ले कमजोरियां (`OAUTH-SEC-002`), कोड इंजेक्शन और असुरक्षित PKCE (`OAUTH-SEC-003`) और प्लेनटेक्स्ट ट्रांसमिशन (`OAUTH-SEC-004`) का ऑडिट।
40. **स्टेटिक सीक्रेट ज़ीरोइज़ेशन और JVM नेटिव हीप स्केवेंजिंग सुरक्षा सत्यापनकर्ता**: पासवर्ड और कुंजियों के लिए अपरिवर्तनीय `String` का उपयोग (`ZERO-SEC-001`), `finally` ब्लॉक में `Arrays.fill(..., 0)` ज़ीरोइज़ेशन का अभाव (`ZERO-SEC-002`), स्टेटिक सीक्रेट एरे स्थायित्व (`ZERO-SEC-003`) और असुरक्षित स्ट्रिंग रूपांतरण/लॉगिंग लीकेज (`ZERO-SEC-004`) का ऑडिट।
41. **Bouncy Castle OpenPGP हस्ताक्षर और अलग आर्मर क्रिप्टोग्राफ़िक सत्यापनकर्ता**: असत्यापित सब-की समाप्ति या निरसन (`PGP-SEC-001`), अप्रचलित MD5/SHA-1 डाइजेस्ट एल्गोरिदम (`PGP-SEC-002`), आयातित कीरिंग पर मास्टर कुंजी फ़िंगरप्रिंट सत्यापन का अभाव (`PGP-SEC-003`) और अनियंत्रित आर्मर्ड ASCII स्ट्रीम / सीमा तस्करी (`PGP-SEC-004`) का ऑडिट।
42. **Java Native Interface (JNI) सीमा स्वच्छता और रॉ पॉइंटर सुरक्षा लेखापरीक्षक**: असत्यापित सरणी ऑफ़सेट/लंबाई सीमा अंकगणित (`JNI-SEC-001`), महत्वपूर्ण बफ़र रिलीज़ के अभाव से मेमोरी लीक (`JNI-SEC-002`), वापसी से पहले अनियंत्रित JNI अपवाद स्थितियां (`JNI-SEC-003`) और अविश्वसनीय DLL/SO शेयर्ड लाइब्रेरी लोडिंग (`JNI-SEC-004`) का ऑडिट।
43. **Java Security Manager अप्रचलन और आधुनिक वास्तुकला प्रवासन उपप्रणाली**: अप्रचलित `System.setSecurityManager()` और `AccessController.doPrivileged()` उपयोग (JEP 411 / JEP 486) (`SM-MIG-001`), अनुमति देने वाले checkPermission वाले कस्टम `SecurityManager` उपवर्ग (`SM-SEC-002`), ओएस कंटेनर सैंडबॉक्सिंग के बिना इन-प्रोसेस सुरक्षा प्रबंधक की कमी (`SM-SEC-003`) और OpenRewrite आधुनिकीकरण रेसिपी संश्लेषण (`SM-SEC-004`)।
44. **Java HTTP/2 और HTTP/3 Rapid Reset और स्ट्रीम मल्टीप्लेक्सिंग DoS लेखापरीक्षक**: RST_STREAM रैपिड रीसेट रद्दीकरण बाढ़ (CVE-2023-44487) (`H2-SEC-001`), असीमित समवर्ती धारा आवंटन (`H2-SEC-002`), HPACK गतिशील हेडर तालिका डीकंप्रेशन बम (`H2-SEC-003`) और CONTINUATION फ्रेम बाढ़ हमलों (CVE-2024-27983) (`H2-SEC-004`) के लिए Netty, Undertow, Jetty और Tomcat का ऑडिट।
45. **Jakarta JSON Processing (JSON-P) & JSON-B अनंत पुनरावृत्ति और पार्सर बम सत्यापनकर्ता**: असीमित पुनरावर्ती डिसेरिएलाइज़ेशन स्टैक थकावट (`JSON-SEC-001`), गायब StreamReadConstraints अधिकतम स्ट्रिंग/गहराई बाधाएं (`JSON-SEC-002`), असुरक्षित बहुरूपी डिफ़ॉल्ट टाइपिंग RCE गैजेट्स (`JSON-SEC-003`) और अप्रतिबंधित BigDecimal/BigInteger स्केल CPU थकावट (`JSON-SEC-004`) का ऑडिट।
46. **AWS SDK v2 और Azure Identity क्लाउड क्रेडेंशियल IMDSv1 SSRF और STS सत्र अपहरण लेखापरीक्षक**: IMDSv2 टोकन प्रवर्तन के बिना EC2 IMDSv1 SSRF फॉलबैक (`CLOUD-SEC-001`), AWS STS AssumeRole क्रॉस-खाता प्रतिनिधिमंडल में गायब externalId (`CLOUD-SEC-002`), स्थिर अस्थायी क्रेडेंशियल स्थायित्व (`CLOUD-SEC-003`) और अनुमेय डिफ़ॉल्ट क्रेडेंशियल प्रदाता श्रृंखलाएं (`CLOUD-SEC-004`) का ऑडिट।
47. **Apache Pulsar और RabbitMQ AMQP संदेश रूटिंग और DLQ इंजेक्शन लेखापरीक्षक**: संदेश-संचालित आर्किटेक्चर में डायनामिक रूटिंग कुंजी इंजेक्शन (`AMQP-SEC-001`), डेड-लेटर कतार (DLQ) में अनंत पॉइज़न पिल पुनः वितरण लूप (`AMQP-SEC-002`), मल्टी-टेनेंट नेमस्पेस में एंड-टू-एंड पेलोड एन्क्रिप्शन का अभाव (`AMQP-SEC-003`), और असत्यापित प्लेनटेक्स्ट ब्रोकर कनेक्शन फॉलबैक (`AMQP-SEC-004`) का ऑडिट।
48. **Java Cryptography Extension (JCE) एन्क्रिप्टेड निजी कुंजी और KeyStore PKCS#12 छेड़छाड़ सत्यापनकर्ता**: कमजोर पासवर्ड-आधारित एन्क्रिप्शन एल्गोरिदम (`KEYSTORE-SEC-001`), रिक्त पासवर्ड के साथ लोड किए गए PKCS#12 कीस्टोर पर गायब MAC अखंडता सत्यापन (`KEYSTORE-SEC-002`), कंस्ट्रक्टर में हार्डकोडेड पासवर्ड (`KEYSTORE-SEC-003`), और खुले या अनज़ीरो किए गए `KeyStore.PasswordProtection` इंस्टेंस (`KEYSTORE-SEC-004`) का ऑडिट।
49. **gRPC Java और Protobuf अनंत संदेश पुनरावृत्ति और रिफ्लेक्शन DoS सत्यापनकर्ता**: OOM DoS पैदा करने वाले असीमित अधिकतम इनबाउंड संदेश आकार (`GRPC-SEC-001`), उत्पादन प्रोफाइल में सक्षम सर्वर रिफ्लेक्शन (`GRPC-SEC-002`), गायब प्रति-RPC समय सीमा / टाइमआउट संदर्भ प्रसार (`GRPC-SEC-003`), और अप्रमाणित gRPC मेटाडेटा हेडर इंजेक्शन (`GRPC-SEC-004`) का ऑडिट।
50. **Spring Boot Actuator & Micrometer Prometheus मेट्रिक्स एक्सपोज़र और हीप डंप एक्सफिल्ट्रेशन लेखापरीक्षक**: पासवर्ड/कुंजियाँ लीक करने वाले अप्रतिबंधित `/actuator/heapdump` एक्सपोज़र (`ACTUATOR-SEC-001`), सार्वजनिक वेब इंटरफ़ेस पर अप्रमाणित एक्ट्यूएटर एंडपॉइंट्स (`ACTUATOR-SEC-002`), कुंजी मास्किंग के बिना `/actuator/env` के माध्यम से संवेदनशील पर्यावरण गुण रिसाव (`ACTUATOR-SEC-003`), और असीमित उपयोगकर्ता/IP टैग के माध्यम से Prometheus मेट्रिक्स कार्डिनैलिटी विस्फोट DoS (`ACTUATOR-SEC-004`) के लिए Spring Boot Actuator एंडपॉइंट्स और Micrometer मेट्रिक्स का ऑडिट।
51. **Redis / Lettuce & Redisson रिएक्टिव वितरित लॉक रेस कंडीशन और कमांड इंजेक्शन सत्यापनकर्ता**: `eval()`/`execute()` में डायनामिक स्ट्रिंग संयोजन के माध्यम से कमांड इंजेक्शन (`REDIS-SEC-001`), वॉचडॉग ऑटो-नवीनीकरण या `finally` ब्लॉक रहित वितरित लॉक TTL लीज़ समाप्ति रेस जोखिम (`REDIS-SEC-002`), प्लेनटेक्स्ट ट्रांसपोर्ट एन्क्रिप्शन फ़ॉलबैक (SSL के बिना `redis://`) (`REDIS-SEC-003`), और असीमित रिएक्टिव Redis पाइपलाइन बफ़र वृद्धि / वाइल्डकार्ड कुंजी स्कैन (`REDIS-SEC-004`) के लिए Jedis, Lettuce, Redisson, और Spring Data Redis का ऑडिट।
52. **Apache Dubbo & Hessian2 RPC रिमोट कोड निष्पादन और सीरियलाइज़ेशन फ़िल्टर सत्यापनकर्ता**: डिसेरिएलाइज़ेशन RCE की अनुमति देने वाले गायब `SerializableClassChecker` सीरियलाइज़ेशन फ़िल्टर (`DUBBO-SEC-001`), विदेशी IP ट्रैफ़िक स्वीकार करने वाले उजागर अप्रमाणित QOS या टेलनेट प्रबंधन इंटरफ़ेस (`DUBBO-SEC-002`), जेनेरिक रिफ्लेक्शन इनवोक (`GenericService.$invoke`) गैजेट हेरफेर (`DUBBO-SEC-003`), और प्लेनटेक्स्ट अप्रमाणित ZooKeeper/Nacos रजिस्ट्री समन्वय (`DUBBO-SEC-004`) के लिए Apache Dubbo RPC फ़्रेमवर्क और Hessian2 प्रोटोकॉल का ऑडिट।
53. **HashiCorp Vault & Transit सीक्रेट इंजन सत्यापनकर्ता**: हार्डकोडेड रूट टोकन (`VAULT-SEC-001`), गायब लीज़ नवीनीकरण श्रोता (`VAULT-SEC-002`), प्लेनटेक्स्ट ट्रांज़िट लॉगिंग (`VAULT-SEC-003`), और अक्षम SSL सत्यापन (`VAULT-SEC-004`) के लिए Spring Cloud Vault और BetterCloud Vault ड्राइवरों का ऑडिट।
54. **Apache Cassandra & ScyllaDB CQL इंजेक्शन लेखापरीक्षक**: `SimpleStatement` में CQL इंजेक्शन (`CASS-SEC-001`), `ALLOW FILTERING` पूर्ण-क्लस्टर DoS (`CASS-SEC-002`), गायब नोड TLS (`CASS-SEC-003`), और अनपेज्ड परिणाम सेट मेमोरी क्षय (`CASS-SEC-004`) के लिए Datastax Java ड्राइवर और Spring Data Cassandra का ऑडिट।
55. **Apache Shiro & Spring Security सत्र अपहरण सत्यापनकर्ता**: हार्डकोडेड AES RememberMe सिफ़र कुंजियों (`SHIRO-SEC-001`), सत्र स्थिरीकरण कमजोरियों (`SHIRO-SEC-002`), URL पथ ट्रैवर्सल बाईपास (`SHIRO-SEC-003`), और गायब कुकी सुरक्षा फ़्लैग (`SHIRO-SEC-004`) के लिए Apache Shiro और Spring Session का ऑडिट।
56. **Netflix Eureka & Spring Cloud Consul सेवा खोज सत्यापनकर्ता**: अप्रमाणित पंजीकरण (`EUREKA-SEC-001`), mTLS रहित क्लियरटेक्स्ट HTTP हार्टबीट (`EUREKA-SEC-002`), इंस्टेंस मेटाडेटा इंजेक्शन रूटिंग पॉइज़निंग (`EUREKA-SEC-003`), और असत्यापित DNS SRV लुकअप (`EUREKA-SEC-004`) के लिए सेवा रजिस्ट्री एंडपॉइंट्स का ऑडिट।
57. **Resilience4j & Hystrix सर्किट ब्रेकर फ़ॉलबैक लेखापरीक्षक**: प्राधिकरण को दरकिनार करने वाले मौन फ़ॉलबैक अपवाद निगलने (`RESIL-SEC-001`), असीमित बल्कहेड थ्रेड पूल कतार क्षमता (`RESIL-SEC-002`), मेट्रिक टैग में डायनामिक उपयोगकर्ता इनपुट (`RESIL-SEC-003`), और गायब पुनरावृत्ति यादृच्छिक जिटर (`RESIL-SEC-004`) के लिए सर्किट ब्रेकर कॉन्फ़िगरेशन का ऑडिट।
58. **Apache Velocity & FreeMarker टेम्पलेट सैंडबॉक्सिंग सत्यापनकर्ता**: डायनामिक मूल्यांकन के माध्यम से सर्वर-साइड टेम्पलेट इंजेक्शन (SSTI) (`TEMPLATE-SEC-001`), असुरक्षित `TemplateClassResolver` रिफ्लेक्शन निष्पादन (`TEMPLATE-SEC-002`), संसाधन लोडर पथ ट्रैवर्सल (`TEMPLATE-SEC-003`), और अक्षम ऑटो-एस्केपिंग (`TEMPLATE-SEC-004`) के लिए टेम्पलेट इंजनों का ऑडिट।
59. **Apache Camel & Spring Integration रूट इंजेक्शन लेखापरीक्षक**: डायनामिक प्राप्तकर्ता सूची रूट इंजेक्शन (`CAMEL-SEC-001`), रूटिंग स्लिप हेडर छेड़छाड़ (`CAMEL-SEC-002`), असुरक्षित अनमार्शलिंग डिसेरिएलाइज़ेशन (`CAMEL-SEC-003`), और प्लेनटेक्स्ट ब्रोकर एंडपॉइंट्स (`CAMEL-SEC-004`) के लिए एंटरप्राइज एकीकरण प्रवाह का ऑडिट।
60. **Micronaut Security & Keycloak OIDC टोकन सत्यापनकर्ता**: टोकन समाप्ति क्लॉक स्क्यू बाईपास (`OIDC-SEC-001`), JWS `'none'` एल्गोरिदम स्वीकृति (`OIDC-SEC-002`), असुरक्षित रिफ़्रेश टोकन रोटेशन (`OIDC-SEC-003`), और उदार कॉलबैक CORS allow-origin (`OIDC-SEC-004`) के लिए टोकन रिज़ॉल्वर और Keycloak एडॉप्टर का ऑडिट।
61. **Apache Solr & Elasticsearch Lucene क्वेरी इंजेक्शन सत्यापनकर्ता**: कच्चे Lucene क्वेरी इंजेक्शन (`SOLR-SEC-001`), डायनामिक Painless स्क्रिप्ट स्कोर RCE (`SOLR-SEC-002`), असीमित गहरे पेजिनेशन मेमोरी DoS (`SOLR-SEC-003`), और क्लियरटेक्स्ट खोज क्लस्टर ट्रांसपोर्ट (`SOLR-SEC-004`) के लिए खोज क्लाइंट्स का ऑडिट।
62. **Temporal & Camunda BPMN कार्यप्रवाह स्थिति छेड़छाड़ लेखापरीक्षक**: डायनामिक सिग्नल/क्वेरी इंजेक्शन (`WORKFLOW-SEC-001`), mTLS रहित अप्रमाणित क्लस्टर ट्रांसपोर्ट (`WORKFLOW-SEC-002`), असीमित इतिहास इवेंट कार्डिनैलिटी लूप DoS (`WORKFLOW-SEC-003`), और अविश्वासित DataConverter डिसेरिएलाइज़ेशन (`WORKFLOW-SEC-004`) के लिए कार्यप्रवाह परिभाषाओं और निष्पादन क्लाइंट्स का ऑडिट।
63. **Apache Ignite & Hazelcast इन-मेमोरी डेटा ग्रिड (IMDG) सत्यापनकर्ता**: असुरक्षित पीयर क्लास लोडिंग RCE (`IMDG-SEC-001`), ट्रांज़िट TLS एन्क्रिप्शन का अभाव (`IMDG-SEC-002`), हार्डकोडेड क्लस्टर क्रेडेंशियल (`IMDG-SEC-003`), और अप्रमाणित प्रबंधन कंसोल (`IMDG-SEC-004`) के लिए कंप्यूट ग्रिड और वितरित कैश का ऑडिट।
64. **Neo4j & Apache TinkerPop Gremlin ग्राफ़ क्वेरी इंजेक्शन लेखापरीक्षक**: कच्चे Cypher/Gremlin क्वेरी इंजेक्शन (`GRAPH-SEC-001`), असीमित परिवर्तनीय-लंबाई संबंध ट्रैवर्सल गहराई DoS (`GRAPH-SEC-002`), गायब Bolt प्रोटोकॉल TLS एन्क्रिप्शन (`GRAPH-SEC-003`), और अप्रतिबंधित APOC प्रक्रियाओं (`GRAPH-SEC-004`) के लिए ग्राफ़ डेटाबेस क्लाइंट्स का ऑडिट।
65. **Apache Flink & Spark Streaming स्टेट स्टोर डिसेरिएलाइज़ेशन लेखापरीक्षक**: असुरक्षित जेनेरिक/Kryo सीरियलाइज़ेशन (`STREAM-SEC-001`), वितरित भंडारण में अनएन्क्रिप्टेड स्टेट स्टोर चेकपॉइंट और सेवपॉइंट (`STREAM-SEC-002`), असत्यापित स्टेट विकास और स्कीमा माइग्रेशन इंजेक्शन (`STREAM-SEC-003`), और असीमित RocksDB नेटिव ऑफ़-हीप मेमोरी खपत DoS (`STREAM-SEC-004`) के लिए स्ट्रीमिंग स्टेट बैकएंड का ऑडिट।
66. **MinIO & AWS S3 Java SDK प्रीसाइंड URL एक्सफिल्ट्रेशन लेखापरीक्षक**: अत्यधिक प्रीसाइंड URL समाप्ति जीवनकाल (`S3-SEC-001`), असुरक्षित सार्वजनिक कैन्ड ACL असाइनमेंट (`S3-SEC-002`), गायब सर्वर-साइड एन्क्रिप्शन प्रवर्तन (`S3-SEC-003`), और असत्यापित ऑब्जेक्ट कुंजी पथ ट्रैवर्सल (`S3-SEC-004`) के लिए S3 ऑब्जेक्ट स्टोरेज क्लाइंट्स का ऑडिट।
67. **Apache Pulsar & RabbitMQ डेड लेटर क्यू (DLQ) पॉइज़न पिल सत्यापनकर्ता**: पॉइज़न पिल अनंत रीडिलीवरी लूप (`QUEUE-SEC-001`), गायब DLQ अवधारण सीमा और ब्रोकर भंडारण क्षय (`QUEUE-SEC-002`), डिडुप्लीकेशन रहित संदेश रीप्ले स्टॉर्म (`QUEUE-SEC-003`), और डेड लेटर क्यू में अनएन्क्रिप्टेड संवेदनशील पेलोड अग्रेषण (`QUEUE-SEC-004`) के लिए संदेश उपभोक्ताओं का ऑडिट।
68. **Envoy & Spring Cloud Gateway रूट फ़िल्टर और हेडर स्मगलिंग लेखापरीक्षक**: डायनामिक रूट URI इंजेक्शन (`GATEWAY-SEC-001`), HTTP हॉप-बाय-हॉप हेडर स्मगलिंग और अविश्वासित `X-Forwarded-*` फ़ॉरवर्डिंग (`GATEWAY-SEC-002`), `RequestRateLimiter` फ़िल्टर का अभाव (`GATEWAY-SEC-003`), और वाइल्डकार्ड CORS मूल परावर्तन (`GATEWAY-SEC-004`) के लिए Spring Cloud Gateway रूट्स और Envoy Java नियंत्रण-तल कॉन्फ़िगरेशन का ऑडिट।
69. **Quarkus & Helidon MicroProfile Fault Tolerance सत्यापनकर्ता**: गायब फ़ॉलबैक लक्ष्य और कच्चे अपवाद रिसाव (`FAULT-SEC-001`), असीमित बल्कहेड कतारें (`FAULT-SEC-002`), सुरक्षा विधियों पर अनंत पुनरावृत्तियाँ या गायब `abortOn` (`FAULT-SEC-003`), और डायनामिक सर्किट ब्रेकर टैग कार्डिनैलिटी इंजेक्शन (`FAULT-SEC-004`) के लिए `@Fallback`, `@Bulkhead`, `@Retry`, और `@CircuitBreaker` कॉन्फ़िगरेशन का ऑडिट।
70. **Apache Geode & GemFire वितरित लॉक और कैश इंजेक्शन लेखापरीक्षक**: कच्चे OQL संयोजन इंजेक्शन (`GEODE-SEC-001`), अप्रमाणित JMX एक्सपोज़र (`GEODE-SEC-002`), गायब क्लस्टर/लोकेटर/सर्वर SSL/TLS (`GEODE-SEC-003`), और असीमित वितरित लॉक लीज़ (`GEODE-SEC-004`) के लिए Geode/GemFire क्वेरी, प्रबंधन कंसोल और लॉक का ऑडिट।
71. **Apache Airflow & Dagster ऑर्केस्ट्रेशन लेखापरीक्षक**: डायनामिक DAG रन कॉन्फ़िगरेशन इंजेक्शन (`DAG-SEC-001`), अप्रचलित प्रायोगिक API और क्लियरटेक्स्ट प्रमाणीकरण ट्रांसपोर्ट (`DAG-SEC-002`), XCom डिसेरिएलाइज़ेशन (`DAG-SEC-003`), और असीमित बैच DAG ट्रिगर्स (`DAG-SEC-004`) के लिए Apache Airflow Java SDK और Dagster क्लाइंट्स का ऑडिट।
72. **Apache Druid & ClickHouse OLAP क्वेरी लेखापरीक्षक**: डायनामिक SQL संयोजन (`OLAP-SEC-001`), असीमित वेक्टर बैच स्कैन (`OLAP-SEC-002`), अप्रमाणित समन्वयक एक्सपोज़र (`OLAP-SEC-003`), और क्लियरटेक्स्ट ट्रांसपोर्ट (`OLAP-SEC-004`) के लिए Druid SQL और ClickHouse JDBC ड्राइवरों का ऑडिट।
73. **OpenSearch & Apache Lucene टोकनाइज़र सुरक्षा लेखापरीक्षक**: बहुपद ReDoS पैटर्न (`SEARCH-SEC-005`), असीमित बाइट एरे बफ़र आवंटन (`SEARCH-SEC-006`), Java Security Manager प्लगइन पलायन (`SEARCH-SEC-007`), और अप्रमाणित क्लस्टर ट्रांसपोर्ट (`SEARCH-SEC-008`) के लिए कस्टम Lucene/OpenSearch टोकनाइज़र और प्लगइन्स का ऑडिट।
74. **Apache Pinpoint & SkyWalking APM एजेंट इंस्ट्रूमेंटेशन लेखापरीक्षक**: बूटस्ट्रैप बाइटकोड इंजेक्शन (`APM-SEC-001`), अहस्ताक्षरित एजेंट अटैचमेंट (`APM-SEC-002`), अनमास्क्ड ट्रेस स्पैन सीक्रेट्स (`APM-SEC-003`), और अप्रमाणित कलेक्टर एंडपॉइंट्स (`APM-SEC-004`) के लिए `ByteBuddy` और `ClassFileTransformer` इंस्ट्रूमेंटेशन का ऑडिट।
75. **Presto & Trino वितरित क्वेरी इंजन सुरक्षा सत्यापनकर्ता**: सत्र प्रॉपर्टी इंजेक्शन (`TRINO-SEC-001`), डायनामिक कैटलॉग SQL इंटरपोलेशन (`TRINO-SEC-002`), अप्रमाणित समन्वयक HTTP एंडपॉइंट्स (`TRINO-SEC-003`), और असीमित क्वेरी मेमोरी सीमाओं (`TRINO-SEC-004`) के लिए Trino/Presto `ClientSession` और JDBC एकीकरण का ऑडिट।
76. **Eclipse Mosquitto & HiveMQ MQTT क्लाइंट ब्रोकर सुरक्षा सत्यापनकर्ता**: डायनामिक विषय फ़िल्टर इंजेक्शन (`MQTT-SEC-001`), स्थायी सत्र कतार क्षय (`MQTT-SEC-002`), प्लेनटेक्स्ट `tcp://` पोर्ट 1883 ब्रोकर कनेक्शन (`MQTT-SEC-003`), और अप्रमाणित मल्टी-टेनेंट संदेश पेलोड (`MQTT-SEC-004`) के लिए Paho और HiveMQ Java MQTT क्लाइंट्स और ब्रोकर कॉन्फ़िगरेशन का ऑडिट।

---

## इंस्टालेशन और CLI उपयोग

### स्टैंडअलोन निष्पादन योग्य
```bash
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore
npm link
```

### CLI कमांड और निष्पादन उदाहरण

```bash
# 1. मानक पूर्ण-परियोजना SAST और SCA स्कैन
node bin/cli.mjs ./src

# 2. मल्टी-थ्रेडेड वर्कर पूल स्कैन इंक्रीमेंटल कैशिंग के साथ
node bin/cli.mjs . --threads 8 --cache

# 3. क्लाउड-नेटिव माइक्रोसर्विसेज वितरित taint ट्रैकिंग
node bin/cli.mjs . --microservices

# 4. पहचानी गई कमजोरियों के लिए DAST फ़ज़िंग सीड और Jazzer हार्नेस तैयार करें
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. एंटरप्राइज मोनोरिपो क्रॉस-मॉड्यूल Taint विश्लेषण
node bin/cli.mjs . --monorepo

# 6. लाइव सुरक्षा सलाह स्ट्रीम संवर्धन
node bin/cli.mjs . --advisory-file advisories.json

# 7. SARIF बेसलाइन सेपरेशन स्टोर के साथ ऑडिट
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. कारण सहित नया अपवाद पंजीकृत करें
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "निजी वीपीसी में विश्लेषणात्मक क्वेरी"

# 9. स्वचालित रिमेडिएशन पैच जनरेशन
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. सीधे फ़ाइल में स्वचालित सुधार लागू करें
node bin/cli.mjs ./src --remediate

# 11. Language Server Protocol (LSP v3.17) डेमन चलाएं
node bin/cli.mjs --lsp

# 12. रिमोट CI कैश सिंक्रोनाइज़ेशन S3 या HTTP के साथ
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. शोषण सत्यापन PoCs और JUnit 5 परीक्षण तैयार करें
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. Linux eBPF ट्रेस्पॉइंट्स और Tetragon नीतियां निर्यात करें
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. हस्ताक्षरित CycloneDX v1.5 VEX दस्तावेज़ निर्यात करें
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. WebAssembly सैंडबॉक्स रनटाइम सत्यापन और WASI नीति संश्लेषण
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. Git diff के विरुद्ध स्वायत्त CI/CD PR समीक्षा बॉट
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. Project Loom वर्चुअल थ्रेड्स का ऑडिट
node bin/cli.mjs ./src --audit-loom

# 19. OpenRewrite सुरक्षा रेसिपी निष्पादित करें और पैच निर्यात करें
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. GraalVM और Panama FFM मेमोरी सुरक्षा का ऑडिट
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. AI/ML डीप लर्निंग मॉडल और टेंसर मेमोरी ऑडिट
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. पोस्ट-क्वांटम क्रिप्टोग्राफी ऑडिट और माइग्रेशन योजना
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. निरंतर आपूर्ति श्रृंखला निर्भरता फ़ायरवॉल चलाएं
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. Java 25 AOT कैश प्री-इनिशियलाइज़ेशन का ऑडिट
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. Jakarta REST & MicroProfile रिएक्टिव स्ट्रीम्स का ऑडिट
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. हार्डवेयर सुरक्षा मॉड्यूल (HSM) SunPKCS11 विन्यास का ऑडिट
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. Zero-Trust SPIFFE/SPIRE वर्कलोड पहचान और mTLS ऑडिट
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. Netty ByteBuf संदर्भ गणना और ऑफ-हीप मेमोरी लीक ऑडिट
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. GraalVM Polyglot गेस्ट स्क्रिप्ट अलगाव और सैंडबॉक्स विशेषाधिकार ऑडिट
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. OpenTelemetry वितरित ट्रेसिंग और W3C baggage प्रसार ऑडिट
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. Kerberos GSS-API पारस्परिक प्रमाणीकरण और टिकट रीप्ले पहचान ऑडिट
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. Java Cryptography Architecture (JCA) कस्टम सुरक्षा प्रदाता अखंडता ऑडिट
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. Java Flight Recorder (JFR) कस्टम इवेंट्स और .jfc प्रोफाइल का ऑडिट
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. OAuth 2.1 / OIDC DPoP प्रूफ ऑफ पजेशन और MTLS टोकन बाइंडिंग का ऑडिट
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. स्टेटिक सीक्रेट ज़ीरोइज़ेशन और मेमोरी स्वच्छता का ऑडिट
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json
# 36. OpenPGP हस्ताक्षर और कीरिंग अखंडता ऑडिट
node bin/cli.mjs ./src --audit-pgp --pgp-keyring pubring.asc --pgp-report pgp-report.json

# 37. JNI सीमा और मूल पॉइंटर सुरक्षा ऑडिट
node bin/cli.mjs . --audit-jni --jni-report jni-report.json

# 38. SecurityManager अप्रचलन ऑडिट और OpenRewrite माइग्रेशन रेसिपी
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. HTTP/2 Rapid Reset और स्ट्रीम मल्टीप्लेक्सिंग ऑडिट
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. Jakarta JSON पार्सिंग रिकर्सन और पार्सर बम ऑडिट
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. Cloud SDK क्रेडेंशियल और IMDSv1 SSRF फॉलबैक ऑडिट
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. GraphQL क्वेरी गहराई और स्कीमा आत्मनिरीक्षण ऑडिट
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. R2DBC रिएक्टिव डेटाबेस SQLi और पूल भुखमरी ऑडिट
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. Zipkin और Jaeger B3 वितरित ट्रेस संदर्भ ऑडिट
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. Apache Pulsar और RabbitMQ AMQP संदेश रूटिंग और DLQ पॉइज़न पिल लूप्स ऑडिट
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. Java KeyStore (JKS/PKCS#12) कमजोर PBE एल्गोरिदम और छेड़छाड़ ऑडिट
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. gRPC अप्रतिबंधित संदेश आकार और उत्पादन सर्वर रिफ्लेक्शन DoS ऑडिट
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. Spring Boot Actuator हीप डंप और मेट्रिक्स DoS ऑडिट
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. Redis वितरित लॉक रेस कंडीशन और कमांड इंजेक्शन ऑडिट
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. Apache Dubbo RPC सीरियलाइज़ेशन फ़िल्टर और उजागर QOS ऑडिट
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. HashiCorp Vault टोकन निरसन, लीज़ नवीनीकरण और ट्रांज़िट सीक्रेट लीक ऑडिट
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. Apache Cassandra & ScyllaDB CQL इंजेक्शन, ALLOW FILTERING और अनपेज्ड स्कैन ऑडिट
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. Apache Shiro & Spring Security सत्र स्थिरीकरण और RememberMe डिसेरिएलाइज़ेशन ऑडिट
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. Netflix Eureka & Spring Cloud Consul सेवा खोज और क्लियरटेक्स्ट एंडपॉइंट ऑडिट
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. Resilience4j & Hystrix सर्किट ब्रेकर फ़ॉलबैक अपवाद निगलने और थ्रेड पूल DoS ऑडिट
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. Apache Velocity & FreeMarker टेम्पलेट इंजेक्शन (SSTI) और पथ ट्रैवर्सल ऑडिट
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. Apache Camel & Spring Integration डायनामिक रूट इंजेक्शन और हेडर छेड़छाड़ ऑडिट
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. Micronaut Security & Keycloak OIDC टोकन रीप्ले और क्लॉक स्क्यू बाईपास ऑडिट
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. Apache Solr & Elasticsearch Lucene क्वेरी इंजेक्शन और स्क्रिप्ट स्कोर RCE ऑडिट
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. Temporal & Camunda BPMN कार्यप्रवाह सिग्नल/क्वेरी इंजेक्शन और ट्रांसपोर्ट ऑडिट
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. Apache Ignite & Hazelcast पीयर क्लास लोडिंग और क्लस्टर TLS ऑडिट
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. Neo4j & TinkerPop Gremlin Cypher/Gremlin इंजेक्शन और ट्रैवर्सल बम ऑडिट
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. Apache Flink & Spark Streaming स्टेट डिसेरिएलाइज़ेशन और चेकपॉइंट ऑडिट
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. MinIO & AWS S3 प्रीसाइंड URL समाप्ति और ऑब्जेक्ट ACL ऑडिट
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. Apache Pulsar & RabbitMQ DLQ पॉइज़न पिल रीडिलीवरी और रीप्ले स्टॉर्म ऑडिट
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. Envoy & Spring Cloud Gateway डायनामिक रूट्स, हेडर स्मगलिंग और CORS ऑडिट
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. MicroProfile Fault Tolerance फ़ॉलबैक, बल्कहेड और पुनरावृत्ति प्रवर्धन ऑडिट
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. Apache Geode & GemFire OQL इंजेक्शन, JMX एक्सपोज़र, TLS और वितरित लॉक ऑडिट
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. Apache Kafka Streams स्कीमा पॉइज़निंग, प्लेनटेक्स्ट चेंजलॉग और असीमित स्टोर्स ऑडिट
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. Spring & Jakarta Batch SQL इंजेक्शन, असीमित skip/retry और क्रेडेंशियल लीक ऑडिट
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. Apache Iceberg & Delta Lake स्टेटिक क्रेडेंशियल, पथ ट्रैवर्सल और OOM स्कैन ऑडिट
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. Apache Airflow & Dagster डायनामिक DAG इंजेक्शन, XCom डिसेरिएलाइज़ेशन और थ्रेड पूल क्षय ऑडिट
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. Apache Druid & ClickHouse JDBC डायनामिक SQL संयोजन, वेक्टर स्कैन DoS और TLS ऑडिट
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. OpenSearch & Lucene कस्टम टोकनाइज़र ReDoS, बाइट बफ़र आवंटन और सैंडबॉक्स पलायन ऑडिट
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. Apache Pinpoint & SkyWalking APM बाइटकोड इंस्ट्रूमेंटेशन, JAR हस्ताक्षर और स्पैन टेलीमेट्री ऑडिट
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. Presto & Trino सत्र प्रॉपर्टी इंजेक्शन, कैटलॉग SQL इंटरपोलेशन और क्वेरी मेमोरी सीमा ऑडिट
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. Eclipse Mosquitto & HiveMQ MQTT विषय इंजेक्शन, ऑफ़लाइन सत्र कतार और ब्रोकर TLS ऑडिट
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## प्रोग्रामेटिक API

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

// 1. मल्टी-थ्रेडेड एसिंक्रोनस समानांतर स्कैन (WorkerPool)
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
console.log(`स्कैन ${asyncResult.scanTimeMs}ms में पूरा हुआ, ${asyncResult.findings.length} निष्कर्ष पाए गए`);

// 2. क्रिप्टोग्राफ़िक VEX सत्यापन (CycloneDX और in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'my-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`VEX सत्यापन स्थिति: ${isVerified.valid}`);

// 3. WebAssembly (.wasm) सैंडबॉक्स रनटाइम नीति सत्यापन
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. स्वायत्त CI/CD PR समीक्षा बॉट
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`PR समीक्षा निर्णय: ${prReviewResult.event} (${prReviewResult.introduced.length} नए निष्कर्ष)`);

// 5. वितरित CI कैश सिंक्रनाइज़ेशन (AWS S3 SigV4 या HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. स्वचालित शोषण सत्यापन PoC और JUnit 5 टेस्ट हार्नेस संश्लेषण
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. Linux eBPF bpftrace प्रोब और Cilium Tetragon नीतियाँ जनरेट करें
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Java 21 Project Loom वर्चुअल थ्रेड्स और समवर्ती रेस जोखिम ऑडिट
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`वर्चुअल थ्रेड समवर्ती निष्कर्ष: ${loomFindings.length}`);

// 9. OpenRewrite अर्थपूर्ण रीफैक्टरिंग (Jakarta माइग्रेशन, Spring 6, क्रिप्टो)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`OpenRewrite संशोधन: ${rewriteOutcome.filesModified} फ़ाइलों में ${rewriteOutcome.totalChanges} बदलाव`);

// 10. GraalVM नेटिव इमेज और Panama FFM मेमोरी सुरक्षा ऑडिट
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. AI/ML डीप लर्निंग मॉडल लोडिंग और टेंसर आयाम ऑडिट
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. पोस्ट-क्वांटम क्रिप्टोग्राफ़ी (PQC) और NIST FIPS माइग्रेशन सत्यापनकर्ता
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. आपूर्ति श्रृंखला सतत निर्भरता फ़ायरवॉल और VEX रीचेबिलिटी
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`निर्भरता फ़ायरवॉल स्थिति: ${firewallOutcome.verdict} (${firewallOutcome.summary.reachableVulnerabilities} रीचेबल CVEs)`);

// 14. Java 25 अहेड-ऑफ़-टाइम (AOT) कैश और क्लास प्री-इनिशियलाइज़ेशन ऑडिट
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Jakarta REST और MicroProfile रिएक्टिव सुरक्षा स्ट्रीम सत्यापन
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. HSM मॉड्यूल और SunPKCS11 विन्यास ऑडिट
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. Zero-Trust SPIFFE/SPIRE वर्कलोड पहचान और mTLS सत्यापन
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Netty ByteBuf ऑफ-हीप मेमोरी लीक डिटेक्टर
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. GraalVM Substrate VM Polyglot अलगाव ऑडिट
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. W3C TraceContext और Baggage Taint वितरित ट्रेसिंग ऑडिट
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. एंटरप्राइज Kerberos / SPNEGO रीप्ले और पारस्परिक प्रमाणीकरण
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Java Cryptography Architecture (JCA) कस्टम प्रदाता अखंडता ऑडिट
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. Java Flight Recorder (JFR) कस्टम इवेंट और संवेदनशील टेलीमेट्री ऑडिट
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. OAuth 2.1 / OIDC DPoP प्रूफ ऑफ पजेशन और MTLS टोकन बाइंडिंग ऑडिट
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. स्टेटिक सीक्रेट ज़ीरोइज़ेशन और JVM नेटिव हीप स्केवेंजिंग ऑडिट
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Bouncy Castle OpenPGP हस्ताक्षर और कीरिंग अखंडता ऑडिट
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Java Native Interface (JNI) सीमा और रॉ पॉइंटर सुरक्षा ऑडिट
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Java Security Manager अप्रचलन और आधुनिक SM-मुक्त माइग्रेशन
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');

// 29. Java HTTP/2 & HTTP/3 Rapid Reset और स्ट्रीम मल्टीप्लेक्सिंग ऑडिट
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Jakarta JSON Processing अनंत रिकर्सन और पार्सर बम ऑडिट
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Cloud SDK क्रेडेंशियल और IMDSv1 SSRF ऑडिट
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Apache Pulsar & RabbitMQ AMQP संदेश रूटिंग और पॉइज़न पिल DLQ ऑडिट
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Java Cryptography Extension (JCE) KeyStore और PKCS#12 छेड़छाड़ ऑडिट
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. gRPC Java & Protobuf अनंत पुनरावृत्ति और रिफ्लेक्शन DoS ऑडिट
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Spring Boot Actuator और Micrometer मेट्रिक्स एक्सपोज़र ऑडिट
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Redis वितरित लॉक और कमांड इंजेक्शन ऑडिट
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Apache Dubbo & Hessian2 सीरियलाइज़ेशन फ़िल्टर ऑडिट
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. HashiCorp Vault टोकन निरस्तीकरण और सादा पाठ लीक ऑडिट
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Cassandra & ScyllaDB CQL इंजेक्शन और ALLOW FILTERING ऑडिट
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Apache Shiro & Spring Security सत्र अपहरण ऑडिट
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Netflix Eureka और Spring Cloud Consul सेवा खोज सुरक्षा ऑडिट
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Resilience4j और Hystrix सर्किट ब्रेकर सुरक्षा ऑडिट
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Apache Velocity और FreeMarker टेम्पलेट सुरक्षा ऑडिट
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Apache Camel & Spring Integration रूट और हेडर सुरक्षा ऑडिट
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Micronaut Security & Keycloak OIDC टोकन सत्यापन
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Apache Solr & Elasticsearch Lucene क्वेरी इंजेक्शन ऑडिट
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Envoy और Spring Cloud Gateway रूट और हेडर स्मगलिंग ऑडिट
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 48. MicroProfile Fault Tolerance फ़ॉलबैक, बल्कहेड और पुनः प्रयास ऑडिट
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 49. Apache Geode और GemFire OQL इंजेक्शन, JMX, TLS और वितरित लॉक ऑडिट
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 50. Apache Pinpoint & SkyWalking APM बाइटकोड इंस्ट्रूमेंटेशन और टेलीमेट्री लीक ऑडिट
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 51. Presto & Trino सत्र प्रॉपर्टी इंजेक्शन और क्वेरी मेमोरी सुरक्षा ऑडिट
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 52. Eclipse Mosquitto & HiveMQ MQTT क्लाइंट विषय इंजेक्शन और ब्रोकर सुरक्षा ऑडिट
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');
```

---

## सत्यापन और टेस्ट सुइट

सभी एल्गोरिदम, AST पार्सर सुविधाएं, सुरक्षा नियम, मल्टी-थ्रेडेड वर्कर पूल, मोनोरिपो विश्लेषक, Android ऑडिटर्स, वितरित कॉल ग्राफ़, फ़ज़िंग जनरेटर, वितरित कैश इंजन, PoC सिंथेसाइज़र, eBPF नीति जनरेटर, VEX सत्यापन, WASM सैंडबॉक्स सत्यापनकर्ता, Loom वर्चुअल थ्रेड हैज़र्ड विश्लेषक, OpenRewrite रेसिपी रिफैक्टरर, GraalVM / Panama FFM नेटिव मेमोरी सुरक्षा सत्यापनकर्ता, AI/ML मॉडल डिसेरिएलाइज़ेशन ऑडिटर्स, PQC NIST FIPS प्रवासन सत्यापनकर्ता, आपूर्ति श्रृंखला निर्भरता फ़ायरवॉल, Project Leyden AOT कैश सत्यापनकर्ता, Jakarta रिएक्टिव स्ट्रीम सत्यापनकर्ता, HSM PKCS#11 कुंजी ऑडिटर्स, Zero-Trust SPIFFE/SPIRE वर्कलोड सत्यापनकर्ता, Netty ByteBuf लीक डिटेक्टर, GraalVM Polyglot संदर्भ अलगाव ऑडिटर्स, OpenTelemetry वितरित ट्रेसिंग ऑडिटर्स, Kerberos GSS-API ऑडिटर्स, JCA प्रदाता अखंडता सत्यापनकर्ता, JFR कस्टम इवेंट सत्यापनकर्ता, OAuth 2.1 DPoP टोकन बाइंडिंग ऑडिटर्स, स्टेटिक सीक्रेट ज़ीरोइज़ेशन सत्यापनकर्ता, OpenPGP क्रिप्टोग्राफ़िक सत्यापनकर्ता, JNI सीमा सुरक्षा ऑडिटर्स, SecurityManager अप्रचलन सत्यापनकर्ता, HTTP/2 रैपिड रीसेट ऑडिटर्स, Jakarta JSON पार्सर बम सत्यापनकर्ता, Cloud SDK क्रेडेंशियल ऑडिटर्स, GraphQL गहराई सत्यापनकर्ता, R2DBC रिएक्टिव SQL ऑडिटर्स, B3 वितरित ट्रेस निरीक्षक, Apache Pulsar और RabbitMQ AMQP संदेश रूटिंग ऑडिटर्स, Java KeyStore PKCS#12 छेड़छाड़ सत्यापनकर्ता, और gRPC Java असीमित संदेश पुनरावृत्ति सत्यापनकर्ता, HashiCorp Vault टोकन निरस्तीकरण और ट्रांज़िट लीक सत्यापनकर्ता, Apache Cassandra और ScyllaDB CQL इंजेक्शन ऑडिटर्स, Apache Shiro सत्र अपहरण सत्यापनकर्ता, Netflix Eureka और Consul सेवा खोज छेड़छाड़ सत्यापनकर्ता, Resilience4j और Hystrix सर्किट ब्रेकर फ़ॉलबैक ऑडिटर्स, Apache Velocity और FreeMarker टेम्पलेट इंजन सैंडबॉक्सिंग सत्यापनकर्ता, Apache Camel और Spring Integration डायनामिक रूट इंजेक्शन ऑडिटर्स, Micronaut Security और Keycloak OIDC टोकन सत्यापनकर्ता, Apache Solr और Elasticsearch Lucene क्वेरी इंजेक्शन सत्यापनकर्ता, Temporal और Camunda BPMN कार्यप्रवाह स्थिति छेड़छाड़ सत्यापनकर्ता, Apache Ignite और Hazelcast IMDG रिमोट कोड निष्पादन सत्यापनकर्ता, Neo4j और Apache TinkerPop Gremlin ग्राफ़ क्वेरी इंजेक्शन सत्यापनकर्ता, Apache Flink और Spark Streaming स्टेट स्टोर डिसेरिएलाइज़ेशन सत्यापनकर्ता, MinIO और AWS S3 ऑब्जेक्ट ACL सत्यापनकर्ता, Apache Pulsar और RabbitMQ DLQ सत्यापनकर्ता, Envoy & Spring Cloud Gateway ऑडिटर्स, MicroProfile Fault Tolerance सत्यापनकर्ता, Apache Geode & GemFire कैश ऑडिटर्स, Apache Kafka Streams & Debezium CDC ऑडिटर्स, Spring & Jakarta Batch ऑडिटर्स, Apache Iceberg & Delta Lakehouse ऑडिटर्स, Apache Airflow & Dagster DAG ऑडिटर्स, Apache Druid & ClickHouse OLAP ऑडिटर्स, OpenSearch & Lucene टोकनाइज़र ऑडिटर्स, Apache Pinpoint & SkyWalking APM ऑडिटर्स, Presto & Trino क्वेरी इंजन सत्यापनकर्ता, और Eclipse Mosquitto & HiveMQ MQTT क्लाइंट सत्यापनकर्ता 777 परीक्षणों में नेटिव Node.js टेस्ट रनर (`node:test`) के माध्यम से पूरी तरह सत्यापित हैं:

```bash
npm test
```

शामिल हैं:
- Apache Pinpoint & SkyWalking APM एजेंट बाइटकोड इंस्ट्रूमेंटेशन और क्लास इंजेक्शन लेखापरीक्षक (`ApmSecurityAuditor`, असत्यापित ByteBuddy/`ClassFileTransformer` बूटस्ट्रैप बाइटकोड इंजेक्शन `APM-SEC-001`, संलग्न Java एजेंट JAR पर क्रिप्टोग्राफ़िक हस्ताक्षर जांच का अभाव `APM-SEC-002`, ट्रेस स्पैन में अनमास्क्ड HTTP हेडर और SQL पैरामीटर `APM-SEC-003`, और अप्रमाणित gRPC/REST कलेक्टर एंडपॉइंट्स `APM-SEC-004`)।
- Presto & Trino वितरित क्वेरी इंजन सत्र प्रॉपर्टी इंजेक्शन और कैटलॉग पलायन सत्यापनकर्ता (`TrinoSecurityVerifier`, कैटलॉग प्राधिकरण को दरकिनार करने वाला असत्यापित सत्र प्रॉपर्टी इंजेक्शन `TRINO-SEC-001`, कच्चे SQL कैटलॉग/स्कीमा स्ट्रिंग इंटरपोलेशन `TRINO-SEC-002`, अप्रमाणित नेटिव समन्वयक HTTP एंडपॉइंट्स `TRINO-SEC-003`, और असीमित क्वेरी मेमोरी डिस्क-स्पिल से क्लस्टर OOM `TRINO-SEC-004`)।
- Eclipse Mosquitto & HiveMQ MQTT क्लाइंट ब्रोकर सत्र अपहरण और पेलोड इंजेक्शन सत्यापनकर्ता (`MqttSecurityVerifier`, असत्यापित डायनामिक MQTT विषय फ़िल्टर और वाइल्डकार्ड इंजेक्शन `MQTT-SEC-001`, `cleanSession=false` के माध्यम से स्थायी ऑफ़लाइन कतार मेमोरी क्षय `MQTT-SEC-002`, अनएन्क्रिप्टेड प्लेनटेक्स्ट `tcp://` पोर्ट 1883 ब्रोकर कनेक्शन `MQTT-SEC-003`, और मल्टी-टेनेंट ब्रोकर में पेलोड हस्ताक्षर/प्रमाणीकरण का अभाव `MQTT-SEC-004`)।
- Apache Airflow & Dagster DAG इंजेक्शन, Druid & ClickHouse OLAP SQL संयोजन, और OpenSearch & Lucene कस्टम टोकनाइज़र ReDoS लेखापरीक्षक (`DagSecurityAuditor`, `DAG-SEC-001`..`004`; `OlapSecurityAuditor`, `OLAP-SEC-001`..`004`; `TokenizerSecurityAuditor`, `SEARCH-SEC-005`..`008`)।
- Envoy और Spring Cloud Gateway रूट फ़िल्टर इंजेक्शन और हेडर स्मगलिंग लेखापरीक्षक (`GatewaySecurityAuditor`, डायनामिक रूट URI और Envoy रीराइट इंजेक्शन `GATEWAY-SEC-001`, HTTP हॉप-बाय-हॉप हेडर स्मगलिंग और अविश्वसनीय `X-Forwarded-*` `GATEWAY-SEC-002`, गायब `RequestRateLimiter` फ़िल्टर `GATEWAY-SEC-003`, क्रेडेंशियल्स के साथ वाइल्डकार्ड CORS और ओरिजिन रिफ्लेक्शन `GATEWAY-SEC-004`)।
- Quarkus और Helidon MicroProfile Fault Tolerance टाइमआउट और थ्रेड बल्कहेड लीक सत्यापनकर्ता (`FaultToleranceVerifier`, गायब `@Fallback` लक्ष्य और कच्चा अपवाद रिसाव `FAULT-SEC-001`, असीमित बल्कहेड प्रतीक्षा कतारें `FAULT-SEC-002`, अनंत `@Retry` लूप और प्रमाणीकरण विधियों पर गायब `abortOn` `FAULT-SEC-003`, डायनामिक सर्किट ब्रेकर और टेलीमेट्री टैग कार्डिनैलिटी इंजेक्शन `FAULT-SEC-004`)।
- Apache Geode और GemFire वितरित लॉक निष्कासन और कैश इंजेक्शन लेखापरीक्षक (`GeodeSecurityAuditor`, कच्चा OQL स्ट्रिंग संयोजन इंजेक्शन `GEODE-SEC-001`, अप्रमाणित JMX प्रबंधन एक्सपोज़र `GEODE-SEC-002`, क्लस्टर/लोकेटर/सर्वर के बीच SSL/TLS एन्क्रिप्शन का अभाव `GEODE-SEC-003`, बिना सीमा वाले वितरित लॉक पट्टे `GEODE-SEC-004`)।
- Apache Flink और Spark Streaming स्टेट स्टोर डिसेरिएलाइज़ेशन और चेकपॉइंट छेड़छाड़ लेखापरीक्षक (`StreamSecurityAuditor`, असुरक्षित Kryo/Java सीरिएलाइज़ेशन `STREAM-SEC-001`, अनएन्क्रिप्टेड चेकपॉइंट्स `STREAM-SEC-002`, स्कीमा माइग्रेशन इंजेक्शन `STREAM-SEC-003`, असीमित RocksDB नेटिव मेमोरी DoS `STREAM-SEC-004`)।
- MinIO और AWS S3 Java SDK प्री-साइन्ड URL एक्सफ़िल्ट्रेशन और असुरक्षित ऑब्जेक्ट ACL लेखापरीक्षक (`S3SecurityAuditor`, अत्यधिक presigned URL समाप्ति `S3-SEC-001`, सार्वजनिक Canned ACL `S3-SEC-002`, गायब सर्वर-साइड एन्क्रिप्शन `S3-SEC-003`, ऑब्जेक्ट कुंजी पथ ट्रैवर्सल `S3-SEC-004`)।
- Apache Pulsar और RabbitMQ डेड लेटर कतार (DLQ) पॉइज़न पिल और रीप्ले स्टॉर्म सत्यापनकर्ता (`QueueSecurityVerifier`, पॉइज़न पिल अनंत पुनर्वितरण लूप `QUEUE-SEC-001`, गायब DLQ प्रतिधारण सीमाएं `QUEUE-SEC-002`, बिना डिडुप्लिकेशिन रीप्ले स्टॉर्म `QUEUE-SEC-003`, अनएन्क्रिप्टेड संवेदनशील पेलोड अग्रेषण `QUEUE-SEC-004`)।
- Temporal और Camunda BPMN कार्यप्रवाह स्थिति छेड़छाड़ और सिग्नल इंजेक्शन लेखापरीक्षक (`WorkflowSecurityAuditor`, डायनामिक सिग्नल/क्वेरी इंजेक्शन `WORKFLOW-SEC-001`, अप्रमाणित क्लस्टर ट्रांसपोर्ट `WORKFLOW-SEC-002`, असीमित इतिहास कार्डिनैलिटी लूप DoS `WORKFLOW-SEC-003`, अविश्वासित DataConverter डिसेरिएलाइज़ेशन `WORKFLOW-SEC-004`)।
- Apache Ignite और Hazelcast इन-मेमोरी डेटा ग्रिड (IMDG) रिमोट कोड निष्पादन और क्लियरटेक्स्ट कैश सत्यापनकर्ता (`ImdgSecurityVerifier`, असुरक्षित पीयर क्लास लोडिंग RCE `IMDG-SEC-001`, ट्रांज़िट TLS का अभाव `IMDG-SEC-002`, हार्डकोडेड क्लस्टर क्रेडेंशियल `IMDG-SEC-003`, अप्रमाणित प्रबंधन कंसोल `IMDG-SEC-004`)।
- Neo4j और Apache TinkerPop Gremlin ग्राफ़ क्वेरी इंजेक्शन और ट्रैवर्सल बम लेखापरीक्षक (`GraphSecurityAuditor`, कच्चा Cypher और Gremlin इंजेक्शन `GRAPH-SEC-001`, असीमित ग्राफ़ ट्रैवर्सल गहराई DoS `GRAPH-SEC-002`, गायब Bolt TLS एन्क्रिप्शन `GRAPH-SEC-003`, अप्रतिबंधित APOC प्रक्रियाएँ `GRAPH-SEC-004`)।
- Apache Camel और Spring Integration डायनामिक एंडपॉइंट रूट इंजेक्शन और हेडर छेड़छाड़ लेखापरीक्षक (`CamelSecurityAuditor`, डायनामिक रूट इंजेक्शन `CAMEL-SEC-001`, रूटिंग स्लिप हेडर छेड़छाड़ `CAMEL-SEC-002`, असुरक्षित अनमार्शलिंग डिसेरिएलाइज़ेशन `CAMEL-SEC-003`, प्लेनटेक्स्ट ब्रोकर एंडपॉइंट्स `CAMEL-SEC-004`)।
- Micronaut Security और Keycloak OIDC टोकन एक्सफ़िल्ट्रेशन और रीप्ले हमला सत्यापनकर्ता (`OidcSecurityVerifier`, टोकन समाप्ति क्लॉक स्क्यू बाईपास `OIDC-SEC-001`, JWS `'none'` एल्गोरिदम स्वीकृति `OIDC-SEC-002`, असुरक्षित रिफ़्रेश टोकन रोटेशन `OIDC-SEC-003`, उदार कॉलबैक CORS allow-origin `OIDC-SEC-004`)।
- Apache Solr और Elasticsearch Lucene क्वेरी इंजेक्शन और स्क्रिप्ट स्कोर RCE सत्यापनकर्ता (`SearchSecurityVerifier`, कच्चा Lucene क्वेरी सिंटैक्स इंजेक्शन `SOLR-SEC-001`, डायनामिक Painless स्क्रिप्ट स्कोर RCE `SOLR-SEC-002`, असीमित गहरे पेजिनेशन मेमोरी DoS `SOLR-SEC-003`, क्लियरटेक्स्ट खोज क्लस्टर ट्रांसपोर्ट `SOLR-SEC-004`)।
- Netflix Eureka और Spring Cloud Consul सेवा खोज रजिस्ट्री छेड़छाड़ और MitM सत्यापनकर्ता (`EurekaSecurityVerifier`, अप्रमाणित सेवा रजिस्ट्री `defaultZone` URL `EUREKA-SEC-001`, क्लियरटेक्स्ट HTTP हार्टबीट और गायब mTLS `EUREKA-SEC-002`, इंस्टेंस मेटाडेटा इंजेक्शन रूटिंग पॉइज़निंग `EUREKA-SEC-003`, कैश पॉइज़निंग के साथ असत्यापित DNS SRV लुकअप `EUREKA-SEC-004`)।
- Resilience4j और Hystrix सर्किट ब्रेकर फ़ॉलबैक इंजेक्शन और थ्रेड पूल भुखमरी लेखापरीक्षक (`ResilienceSecurityAuditor`, प्राधिकरण को दरकिनार करने वाला मौन फ़ॉलबैक अपवाद निगलना `RESIL-SEC-001`, असीमित बल्कहेड थ्रेड पूल कतार क्षमता `RESIL-SEC-002`, सर्किट ब्रेकर मेट्रिक टैग में डायनामिक उपयोगकर्ता इनपुट DoS `RESIL-SEC-003`, गायब पुनरावृत्ति यादृच्छिक जिटर थंडरिंग हर्ड `RESIL-SEC-004`)।
- Apache Velocity और FreeMarker टेम्पलेट इंजन सैंडबॉक्सिंग और अभिव्यक्ति इंजेक्शन सत्यापनकर्ता (`TemplateSecurityVerifier`, डायनामिक मूल्यांकन के माध्यम से सर्वर-साइड टेम्पलेट इंजेक्शन `TEMPLATE-SEC-001`, असुरक्षित `TemplateClassResolver` रिफ्लेक्शन निष्पादन `TEMPLATE-SEC-002`, अप्रतिबंधित फ़ाइल संसाधन लोडर पथ ट्रैवर्सल `TEMPLATE-SEC-003`, अक्षम ऑटो-एस्केपिंग नीति स्थायी XSS `TEMPLATE-SEC-004`)।
- HashiCorp Vault Java ड्राइवर और Transit सीक्रेट इंजन टोकन निरस्तीकरण और प्लेनटेक्स्ट लीक सत्यापनकर्ता (`VaultSecurityVerifier`, हार्डकोडेड Vault रूट/एडमिन टोकन `VAULT-SEC-001`, गायब लीज़ नवीनीकरण जीवनचक्र श्रोता `VAULT-SEC-002`, अनएन्क्रिप्टेड प्लेनटेक्स्ट ट्रांज़िट लॉगिंग `VAULT-SEC-003`, अक्षम SSL सत्यापन `VAULT-SEC-004`)।
- Apache Cassandra और ScyllaDB CQL इंजेक्शन और असीमित विभाजन कुंजी श्रेणी स्कैन लेखापरीक्षक (`CassandraSecurityAuditor`, कथनों में डायनामिक CQL इंजेक्शन `CASS-SEC-001`, `ALLOW FILTERING` पूर्ण-क्लस्टर स्कैन `CASS-SEC-002`, गायब क्लाइंट-टू-नोड TLS `CASS-SEC-003`, अनपेज्ड परिणाम सेट मेमोरी क्षय `CASS-SEC-004`)।
- Apache Shiro और Spring Security सत्र अपहरण और RememberMe डिसेरिएलाइज़ेशन सत्यापनकर्ता (`ShiroSecurityVerifier`, डिफ़ॉल्ट/हार्डकोडेड AES RememberMe सिफ़र कुंजियाँ `SHIRO-SEC-001`, सत्र स्थिरीकरण कमजोरियाँ `SHIRO-SEC-002`, URL पथ ट्रैवर्सल बाईपास `SHIRO-SEC-003`, असुरक्षित कुकी फ़्लैग `SHIRO-SEC-004`)।
- Spring Boot Actuator और Micrometer Prometheus मेट्रिक्स एक्सपोज़र और हीप डंप एक्सफ़िल्ट्रेशन लेखापरीक्षक (`ActuatorSecurityAuditor`, अप्रतिबंधित हीप डंप एक्सपोज़र `ACTUATOR-SEC-001`, अप्रमाणित एक्ट्यूएटर एंडपॉइंट्स `ACTUATOR-SEC-002`, संवेदनशील पर्यावरण गुण रिसाव `ACTUATOR-SEC-003`, मेट्रिक्स कार्डिनैलिटी विस्फोट DoS `ACTUATOR-SEC-004`)।
- Redis / Lettuce और Redisson रिएक्टिव वितरित लॉक रेस कंडीशन और कमांड इंजेक्शन सत्यापनकर्ता (`RedisSecurityVerifier`, कच्चा कमांड इंजेक्शन `REDIS-SEC-001`, वितरित लॉक लीज़ समाप्ति रेस `REDIS-SEC-002`, SSL के बिना प्लेनटेक्स्ट ट्रांसपोर्ट `REDIS-SEC-003`, रिएक्टिव बफ़र DoS `REDIS-SEC-004`)।
- Apache Dubbo और Hessian2 RPC रिमोट कोड निष्पादन और सीरियलाइज़ेशन फ़िल्टर सत्यापनकर्ता (`DubboSecurityVerifier`, गायब सीरियलाइज़ेशन फ़िल्टर `DUBBO-SEC-001`, उजागर विदेशी QOS/टेलनेट इंटरफ़ेस `DUBBO-SEC-002`, जेनेरिक इनवोक रिफ्लेक्शन `DUBBO-SEC-003`, प्लेनटेक्स्ट रजिस्ट्री समन्वय `DUBBO-SEC-004`)।
- Apache Pulsar और RabbitMQ AMQP संदेश रूटिंग और पॉइज़न पिल DLQ इंजेक्शन लेखापरीक्षक (`AmqpSecurityAuditor`, गतिशील रूटिंग कुंजी इंजेक्शन `AMQP-SEC-001`, पॉइज़न पिल DLQ लूप `AMQP-SEC-002`, अनएन्क्रिप्टेड संवेदनशील संदेश पेलोड `AMQP-SEC-003`, प्लेनटेक्स्ट ब्रोकर कनेक्शन `AMQP-SEC-004`)।
- Java KeyStore (JKS) और PKCS#12 क्रिप्टोग्राफ़िक सीक्रेट छेड़छाड़ सत्यापनकर्ता (`KeystoreSecurityVerifier`, पुरानी कमजोर PBE/MD5 एल्गोरिदम `KEYSTORE-SEC-001`, पुरानी JKS फ़ाइल प्रारूप छेड़छाड़ `KEYSTORE-SEC-002`, हार्डकोडेड कीस्टोर पासवर्ड `KEYSTORE-SEC-003`, हीप पर खुले PasswordProtection इंस्टेंस `KEYSTORE-SEC-004`)।
- gRPC Java और Protobuf अनंत पुनरावृत्ति और उत्पादन रिफ्लेक्शन सेवा से इनकार (DoS) सत्यापनकर्ता (`GrpcSecurityVerifier`, असीमित संदेश आकार DoS `GRPC-SEC-001`, उत्पादन सर्वर रिफ्लेक्शन `GRPC-SEC-002`, गायब चैनल कीपअलाइव/निष्क्रिय टाइमआउट `GRPC-SEC-003`, गायब प्रमाणीकरण कॉल क्रेडेंशियल्स `GRPC-SEC-004`)।
- GraphQL क्वेरी गहराई और स्कीमा आत्मनिरीक्षण लेखापरीक्षक (`GraphqlSecurityAuditor`, असीमित क्वेरी गहराई DoS `GQL-SEC-001`, चक्रीय स्कीमा खंड पुनरावृत्ति `GQL-SEC-002`, उत्पादन स्कीमा आत्मनिरीक्षण लीक `GQL-SEC-003`, असीमित बैचिंग / क्वेरी मल्टीप्लेक्सिंग `GQL-SEC-004`)।
- R2DBC रिएक्टिव रिलेशनल डेटाबेस SQL इंजेक्शन और पूल भुखमरी लेखापरीक्षक (`R2dbcSecurityVerifier`, स्ट्रिंग संयोजन वाले रिएक्टिव SQL प्रश्न `R2DBC-SEC-001`, असीमित रिएक्टिव कनेक्शन पूल क्षय `R2DBC-SEC-002`, गायब स्टेटमेंट रद्दीकरण टाइमआउट `R2DBC-SEC-003`, अनएन्क्रिप्टेड कनेक्शन URL `R2DBC-SEC-004`)।
- Zipkin और Jaeger B3 वितरित ट्रेस संदर्भ इंजेक्शन और लीक सत्यापनकर्ता (`B3TraceVerifier`, असैनिटाइज़्ड B3 HTTP हेडर इंजेक्शन `B3-SEC-001`, ट्रेस सैंपलिंग हेरफेर DoS `B3-SEC-002`, B3 बैगेज में संवेदनशील क्रेडेंशियल लीकेज `B3-SEC-003`, Zipkin/Jaeger रिपोर्टर में TLS का अभाव `B3-SEC-004`)।
- Java HTTP/2 & HTTP/3 Rapid Reset और स्ट्रीम मल्टीप्लेक्सिंग DoS लेखापरीक्षक (`Http2SecurityAuditor`, रैपिड रीसेट फ्लड `H2-SEC-001`, असीमित समवर्ती धाराएं `H2-SEC-002`, HPACK डीकंप्रेशन बम `H2-SEC-003`, CONTINUATION फ्रेम फ्लड `H2-SEC-004`).
- Jakarta JSON Processing (JSON-P) & JSON-B अनंत रिकर्सन और पार्सर बम सत्यापनकर्ता (`JsonParserAuditor`, JVM स्टैक थकावट `JSON-SEC-001`, गायब StreamReadConstraints `JSON-SEC-002`, असुरक्षित बहुरूपी टाइपिंग RCE `JSON-SEC-003`, BigDecimal सीपीयू थकावट `JSON-SEC-004`).
- AWS SDK v2 & Azure Identity क्लाउड क्रेडेंशियल IMDSv1 SSRF और STS सत्र अपहरण लेखापरीक्षक (`CloudCredentialAuditor`, EC2 IMDSv1 SSRF फॉलबैक `CLOUD-SEC-001`, AssumeRole में गायब externalId `CLOUD-SEC-002`, स्थिर अस्थायी टोकन दृढ़ता `CLOUD-SEC-003`, अनुमेय डिफ़ॉल्ट क्रेडेंशियल श्रृंखला `CLOUD-SEC-004`).
- Bouncy Castle OpenPGP हस्ताक्षर और पृथक आर्मर क्रिप्टोग्राफ़िक सत्यापनकर्ता (`OpenPgpVerifier`, असत्यापित हस्ताक्षर सबकी समाप्ति और निरसन `PGP-SEC-001`, कमजोर MD5/SHA-1 डाइजेस्ट एल्गोरिदम `PGP-SEC-002`, गायब कीरिंग अखंडता और फ़िंगरप्रिंट सत्यापन `PGP-SEC-003`, अनचेक्ड आर्मर्ड ASCII स्ट्रीम स्मगलिंग `PGP-SEC-004`).
- Java Native Interface (JNI) सीमा सैनिटाइज़ेशन और रॉ पॉइंटर सुरक्षा लेखापरीक्षक (`JniBoundaryAuditor`, नेटिव सीमा में असत्यापित एरे ऑफ़सेट/लंबाई अंकगणित `JNI-SEC-001`, गायब JNI क्रिटिकल बफ़र रिलीज़ `JNI-SEC-002`, वापसी से पहले अनचेक्ड JNI अपवाद स्थिति `JNI-SEC-003`, अविश्वासित नेटिव शेयर्ड लाइब्रेरी लोडिंग `JNI-SEC-004`).
- Java Security Manager पदावनति और आधुनिक SM-मुक्त आर्किटेक्चर सत्यापनकर्ता (`SecurityManagerAuditor`, अप्रचलित Java Security Manager और `AccessController` आह्वान `SM-MIG-001`, कस्टम `SecurityManager` में विशेषाधिकार वृद्धि और उदार बाईपास `SM-SEC-002`, OS कंटेनर सैंडबॉक्सिंग के बिना इन-प्रोसेस SecurityManager पर निर्भरता `SM-SEC-003`, संश्लेषित OpenRewrite आधुनिकीकरण रेसिपी जनरेशन `SM-SEC-004`).
- Java Flight Recorder (JFR) कस्टम इवेंट और संवेदनशील टेलीमेट्री लीक (`JfrEventAuditor`, `JFR-SEC-001`..`004`)।
- एंटरप्राइज OIDC / OAuth 2.1 Mutual-TLS PoP और DPoP टोकन बाइंडिंग (`DpopMtlsAuditor`, `OAUTH-SEC-001`..`004`)।
- स्टेटिक सीक्रेट ज़ीरोइज़ेशन और हीप स्केवेंजिंग (`SecretZeroizationVerifier`, `ZERO-SEC-001`..`004`)।
- वितरित ट्रेसिंग W3C TraceContext और Baggage Taint (`DistributedTraceAuditor`, `TRACE-SEC-001`..`004`)।
- एंटरप्राइज Kerberos / SPNEGO टिकट रीप्ले और GSS-API (`KerberosGssAuditor`, `KERB-SEC-001`..`004`)।
- JCA कस्टम सुरक्षा प्रदाता अखंडता सत्यापन (`JcaProviderVerifier`, `JCA-SEC-001`..`004`)।
- Zero-Trust SPIFFE/SPIRE वर्कलोड पहचान (`SpiffeWorkloadVerifier`, `SPIFFE-SEC-001`..`004`)।
- Netty ByteBuf ऑफ-हीप मेमोरी लीक डिटेक्टर (`NettyLeakDetector`, `NETTY-SEC-001`..`004`)।
- GraalVM Polyglot संदर्भ अलगाव (`PolyglotIsolationAuditor`, `POLY-SEC-001`..`004`)।
- Java 25 Ahead-of-Time (AOT) कैश और प्री-इनिशियलाइज़ेशन (`AotCacheVerifier`, `AOT-SEC-001`..`004`)।
- Jakarta REST & MicroProfile रिएक्टिव स्ट्रीम्स (`ReactiveStreamVerifier`, `REAC-SEC-001`..`004`)।
- हार्डवेयर सुरक्षा मॉड्यूल (HSM) और SunPKCS11 (`HsmKeyAuditor`, `HSM-SEC-001`..`004`)।
- Java 21 Project Loom वर्चुअल थ्रेड्स (`VirtualThreadAnalyzer`, `synchronized` स्कोप में कैरियर थ्रेड पिनिंग `LOOM-SEC-001`, अनियंत्रित `ThreadLocal` संदर्भ रिसाव `LOOM-SEC-002`, `StructuredTaskScope` सहकारी रद्दीकरण जोखिम `LOOM-SEC-003`, साझा परिवर्तनीय संग्रह डेटा रेस जोखिम `LOOM-SEC-004`)।
- OpenRewrite स्वायत्त सुरक्षा व्यंजन (`RecipeRunner`, `SECURITY_RECIPES`, Jakarta EE नेमस्पेस माइग्रेशन, Spring Security 6 lambda DSL, क्रिप्टोग्राफ़िक आधुनिकीकरण MD5/DES से SHA-256/AES-GCM, पैरामीटरयुक्त लॉगिंग, OWASP XXE शमन, सिम्युलेटेड ड्राई-रन और इन-प्लेस रीफैक्टरिंग)।
- नेटिव मेमोरी और GraalVM सुरक्षा सत्यापनकर्ता (`NativeMemoryAuditor`, GraalVM `reflect-config.json` संवेदनशील आंतरिक एक्सपोज़र `GRAAL-SEC-001`, Java 22+ Panama FFM असीमित मेमोरी पुनर्व्याख्या `FFM-SEC-001`, ऑफ़-हीप डैंगलिंग पॉइंटर यूज़-आफ्टर-फ़्री `FFM-SEC-002`, विरासती JNI अनचेक्ड बफ़र सीमा एक्सपोज़र `JNI-SEC-001`)।
- क्रिप्टोग्राफ़िक VEX अनुप्रमाणन (`VexAttestation`, CycloneDX v1.5, SPDX v3.0 JSON-LD, in-toto v1.0 कथन, DSSE PAE, Ed25519 और ECDSA P-256 हस्ताक्षर)।
- WebAssembly सैंडबॉक्स रनटाइम नीति सत्यापन (`WasmPolicyAuditor`, LEB128 varuint डिकोडिंग, WASM अनुभाग निरीक्षण, रैखिक मेमोरी सीमाएँ, WASI क्षमता नीतियाँ)।
- स्वायत्त CI/CD स्वचालित PR समीक्षा बॉट (`PrReviewer`, `PrDiffParser`, `PrReviewEngine`, नए बनाम बेसलाइन विभाजन, इनलाइन GitHub समीक्षा टिप्पणियाँ)।
- वितरित CI कैश (`DistributedCache`, परमाणु `LocalCacheAdapter`, `HttpCacheAdapter`, शून्य-निर्भरता `S3CacheAdapter` AWS SigV4 HMAC-SHA256 गणना)।
- स्वचालित शोषण सत्यापन और PoC सिंथेसाइज़र (`PoCSynthesizer`, `ConstraintSolver`, curl कमांड, कच्चे RFC 7230 HTTP अनुरोध, Python रीप्ले स्क्रिप्ट, JUnit 5 टेस्ट हार्नेस, CVSS v3.1 शोषण परिपक्वता)।
- Linux eBPF रनटाइम कर्नेल अवलोकनशीलता (`EbpfPolicyGenerator`, `SYSCALL_PROBES`, JVM फ़िल्टरिंग के साथ bpftrace स्क्रिप्ट, Cilium Tetragon TracingPolicy Kubernetes CRDs, libbpf C कोड)।
- लेक्सर टोकनाइज़ेशन (Unicode एस्केप, टेक्स्ट ब्लॉक, संख्यात्मक विभाजक, एनोटेशन)।
- Java 8–21+ Pratt AST पार्सर (Records, sealed क्लासेस, पैटर्न मैचिंग `instanceof`, `try-with-resources`, लैम्ब्डा)।
- Kotlin 1.9/2.0+ AST पार्सर (क्लासेस, ऑब्जेक्ट्स, एक्सटेंशन फ़ंक्शंस, लैम्ब्डा, स्ट्रिंग टेम्पलेट्स, प्रासंगिक सॉफ्ट कीवर्ड)।
- Android Manifest स्टेटिक सुरक्षा लेखापरीक्षक (`ManifestAuditor`, निर्यातित घटक, डीपलिंक `autoVerify`, फ़्लैग)।
- Android AST कोड सुरक्षा नियम (`AndroidSecurityRules`, WebView इंटरफ़ेस, सार्वभौमिक फ़ाइल एक्सेस, SSL बाईपास, परिवर्तनीय PendingIntents)।
- क्लाउड-नेटिव माइक्रोसर्विसेज वितरित ट्रेसर और वितरित कॉल ग्राफ़ (`MicroserviceTracer`, `DistributedCallGraph`, Feign, gRPC, Kafka)।
- डायनामिक DAST फ़ज़िंग सीड और Jazzer हार्नेस जनरेटर (`FuzzSeedGenerator`)।
- मल्टी-थ्रेडेड वर्कर पूल (`WorkerPool`, `scan_worker.mjs`, कतार सीमाएँ, त्रुटि सहनशीलता, ज़ीरो ज़ॉम्बी वर्कर्स)।
- एंटरप्राइज मोनोरेपो क्रॉस-मॉड्यूल टैंट ग्राफ़ (`MonorepoGraph`, Maven `<modules>`, Gradle `include`, अंतर-मॉड्यूल डेटा प्रवाह)।
- रियल-टाइम लाइव एडवाइज़री स्ट्रीम (`AdvisoryStream`, OSV v1 स्कीमा, SHA-256 क्रिप्टोग्राफ़िक सत्यापन, संस्करण अंतराल मिलान)।
- SARIF बेसलाइन दमन स्टोर (`SuppressionStore`, SHA-256 `lineHash` ड्रिफ्ट मिलान, समाप्ति, स्थिति विभाजन)।
- फ़्रेमवर्क विश्लेषण (Spring Boot, Quarkus RESTEasy, Micronaut HTTP कंट्रोलर, CDI बीन ग्राफ़)।
- टैंट डेटा-फ़्लो इंजन (अंतर-प्रक्रियात्मक रिटर्न मान, StringBuilder श्रृंखलाएँ, सैनिटाइज़र निष्प्रभावन)।
- डिसेरिएलाइज़ेशन गैजेट श्रृंखला का पता लगाना (Commons-Beanutils, ROME, Groovy)।
- 12 संवेदनशील फ़िक्स्चर (100% ट्रू-पॉज़िटिव रिकॉल)।
- 12 सैनिटाइज़्ड फ़िक्स्चर (0% फ़ॉल्स-पॉज़िटिव दर)।
- स्वचालित उपचार पैच जनरेटर (SQLi, SpEL, XXE, कमजोर क्रिप्टो)।
- Language Server Protocol डेमन जीवनचक्र, रियल-टाइम डायग्नोस्टिक्स और त्वरित सुधार।
- FIRST CVSS v3.1 गणितीय समीकरण अनुपालन।
- मल्टी-मेनिफेस्ट SCA पार्सिंग (`pom.xml` पुनरावर्ती गुण, `build.gradle`, `gradle.lockfile`)।

---

## लाइसेंस

MIT © 2026 WebSec-Nexus / Matteo Valenti. अधिक विवरण के लिए [LICENSE](../../LICENSE-MIT) देखें।
