# java-vulncore (한국어 문서)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore**는 외부 런타임 의존성 제로(Zero-Dependency)의 순수 ESM 기반 Java 8 ~ 21+ 및 Kotlin 1.9/2.0+ 정적 애플리케이션 보안 테스팅(SAST) 및 소프트웨어 공급망 분석(SCA) 감사 엔진입니다. 제1원리(First-Principles) 기반의 순수 Pratt AST 파서, Apache Pinpoint & SkyWalking APM Java 에이전트 동적 바이트코드 계측·JAR 서명 검증·스팬 시크릿 마스킹 및 콜렉터 전송 감사(`APM-SEC-001` ~ `APM-SEC-004`), Presto & Trino 분산 쿼리 세션 프로퍼티 인젝션·카탈로그 SQL 보간·코디네이터 인증 및 쿼리 메모리 OOM 검증(`TRINO-SEC-001` ~ `TRINO-SEC-004`), Eclipse Mosquitto & HiveMQ MQTT 동적 토픽 필터 인젝션·영구 오프라인 큐 고갈·평문 브로커 URI 및 페이로드 인증 검증(`MQTT-SEC-001` ~ `MQTT-SEC-004`), Apache Airflow Java SDK & Dagster Trigger 동적 DAG 실행 설정 인젝션, XCom 역직렬화 및 스레드 풀 고갈 감사(`DAG-SEC-001` ~ `DAG-SEC-004`), Apache Druid & ClickHouse JDBC 동적 SQL 쿼리 연결, 벡터 스캔 메모리 DoS 및 TLS 감사(`OLAP-SEC-001` ~ `OLAP-SEC-004`), OpenSearch & Apache Lucene 커스텀 토크나이저 바이트코드 샌드박싱, 바이트 버퍼 할당 및 정규식 ReDoS 감사(`SEARCH-SEC-005` ~ `SEARCH-SEC-008`), Apache Kafka Streams & Debezium CDC 스키마 레지스트리 오염 및 Avro 리플렉션 역직렬화 감사(`KAFKA-SEC-001` ~ `KAFKA-SEC-004`), Spring & Jakarta Batch (JSR 352) 작업 파라미터 SQL 인젝션, 비제한 skip/retry 및 크리덴셜 영속화 감사(`BATCH-SEC-001` ~ `BATCH-SEC-004`), Apache Iceberg & Delta Lake JVM 테이블 포맷 클라우드 크리덴셜 벤딩 및 파티션 경로 조작 감사(`LAKE-SEC-001` ~ `LAKE-SEC-004`), Envoy & Spring Cloud Gateway 라우트 필터 인젝션 및 헤더 스머글링 감사(`GATEWAY-SEC-001` ~ `GATEWAY-SEC-004`), Quarkus & Helidon MicroProfile Fault Tolerance 타임아웃·폴백 유출·벌크헤드 검증(`FAULT-SEC-001` ~ `FAULT-SEC-004`), Apache Geode & GemFire 분산 락 만료 및 OQL 캐시 인젝션 감사(`GEODE-SEC-001` ~ `GEODE-SEC-004`), Apache Flink & Spark Streaming 상태 저장소 역직렬화 및 체크포인트 변조 감사(`STREAM-SEC-001` ~ `STREAM-SEC-004`), MinIO & AWS S3 Java SDK 사전 서명 URL 유출 및 비보안 객체 ACL 감사(`S3-SEC-001` ~ `S3-SEC-004`), Apache Pulsar & RabbitMQ 데드 레터 큐(DLQ) 포이즌 필 및 재생 폭풍 검증(`QUEUE-SEC-001` ~ `QUEUE-SEC-004`), Temporal & Camunda BPMN 워크플로우 상태 변조 및 시그널 인젝션 감사(`WORKFLOW-SEC-001` ~ `WORKFLOW-SEC-004`), Apache Ignite & Hazelcast 인메모리 데이터 그리드(IMDG) 원격 코드 실행 및 평문 캐시 검증(`IMDG-SEC-001` ~ `IMDG-SEC-004`), Neo4j & Apache TinkerPop Gremlin 그래프 쿼리 인젝션 및 탐색 폭탄 감사(`GRAPH-SEC-001` ~ `GRAPH-SEC-004`), Apache Camel & Spring Integration 동적 라우트 인젝션 및 헤더 변조 감사(`CAMEL-SEC-001` ~ `CAMEL-SEC-004`), Micronaut Security & Keycloak OIDC 토큰 탈취 및 재전송 공격 검증(`OIDC-SEC-001` ~ `OIDC-SEC-004`), Apache Solr & Elasticsearch Lucene 쿼리 인젝션 및 스크립트 스코어 RCE 검증(`SOLR-SEC-001` ~ `SOLR-SEC-004`), Netflix Eureka & Spring Cloud Consul 서비스 디스커버리 레지스트리 변조 및 MitM 검증(`EUREKA-SEC-001` ~ `EUREKA-SEC-004`), Resilience4j & Hystrix 서킷 브레이커 폴백 인젝션 및 스레드 풀 고갈 감사(`RESIL-SEC-001` ~ `RESIL-SEC-004`), Apache Velocity & FreeMarker 템플릿 엔진 샌드박싱 및 표현식 인젝션 검증(`TEMPLATE-SEC-001` ~ `TEMPLATE-SEC-004`), HashiCorp Vault Java 드라이버 & Transit 시크릿 엔진 토큰 해지 및 평문 누출 검증(`VAULT-SEC-001` ~ `VAULT-SEC-004`), Apache Cassandra & ScyllaDB CQL 인젝션 및 비제한 파티션 키 범위 스캔 감사(`CASS-SEC-001` ~ `CASS-SEC-004`), Apache Shiro & Spring Security 세션 하이재킹 및 RememberMe 역직렬화 검증(`SHIRO-SEC-001` ~ `SHIRO-SEC-004`), Apache Pulsar & RabbitMQ AMQP 메시지 라우팅 및 데드 레터 큐(DLQ) 포이즌 필 인젝션 감사(`AMQP-SEC-001` ~ `AMQP-SEC-004`), Java Cryptography Extension (JCE) KeyStore PKCS#12 암호화 개인키 변조 검증(`KEYSTORE-SEC-001` ~ `KEYSTORE-SEC-004`), gRPC Java & Protobuf 무한 메시지 재귀 및 리플렉션 DoS 검증(`GRPC-SEC-001` ~ `GRPC-SEC-004`), Spring Boot Actuator & Micrometer Prometheus 메트릭 노출 및 힙 덤프 탈취 감사(`ACTUATOR-SEC-001` ~ `ACTUATOR-SEC-004`), Redis / Lettuce & Redisson 리액티브 분산 락 레이스 컨디션 및 커맨드 인젝션 검증(`REDIS-SEC-001` ~ `REDIS-SEC-004`), Apache Dubbo & Hessian2 RPC 원격 코드 실행 및 역직렬화 필터 검증(`DUBBO-SEC-001` ~ `DUBBO-SEC-004`), GraphQL Java & Netflix DGS 쿼리 깊이 및 스키마 인트로스펙션 디렉티브 인젝션 감사(`GRAPHQL-SEC-001` ~ `GRAPHQL-SEC-004`), Spring Data R2DBC & 리액티브 관계형 데이터베이스 SQL 인젝션 및 커넥션 풀 고갈 검증(`R2DBC-SEC-001` ~ `R2DBC-SEC-004`), OpenZipkin Brave & Jaeger B3 멀티 헤더 추적 컨텍스트 인젝션 및 분산 로그 스머글링 검증(`B3-SEC-001` ~ `B3-SEC-004`), Java HTTP/2 & HTTP/3 Rapid Reset(CVE-2023-44487) 및 스트림 다중화 DoS 감사기(`H2-SEC-001` ~ `H2-SEC-004`), Jakarta JSON Processing(JSON-P) & JSON-B 무한 재귀 및 파서 폭탄 검증기(`JSON-SEC-001` ~ `JSON-SEC-004`), AWS SDK v2 & Azure Identity 클라우드 크리덴셜 IMDSv1 SSRF 및 STS 세션 탈취 감사기(`CLOUD-SEC-001` ~ `CLOUD-SEC-004`), Bouncy Castle OpenPGP 서명 및 Detached Armor 암호화 검증기(`PGP-SEC-001` ~ `PGP-SEC-004`), Java Native Interface (JNI) 경계 정제 및 원시 포인터 안전성 감사기(`JNI-SEC-001` ~ `JNI-SEC-004`), Java Security Manager 지원 중단 및 현대적 SM-Free 아키텍처 검증기(`SM-MIG-001` ~ `SM-SEC-004`), OpenJDK Java Flight Recorder (JFR) 커스텀 이벤트 및 민감 텔레메트리 누수 검증기(`JFR-SEC-001` ~ `JFR-SEC-004`), 엔터프라이즈 OIDC / OAuth 2.1 상호 TLS 소유 증명(MTLS PoP) 및 DPoP 토큰 바인딩 감사기(`OAUTH-SEC-001` ~ `OAUTH-SEC-004`), 정적 시크릿 제로화(Zeroization) 및 JVM 네이티브 힙 스캐빈징 보안 검증기(`ZERO-SEC-001` ~ `ZERO-SEC-004`), OpenTelemetry 및 W3C 분산 추적 TraceContext 및 Baggage 오염 상관 분석기(`TRACE-SEC-001` ~ `TRACE-SEC-004`), 엔터프라이즈 Kerberos / SPNEGO 티켓 재생 및 GSS-API 보안 검증기(`KERB-SEC-001` ~ `KERB-SEC-004`), Java Cryptography Architecture (JCA) 커스텀 프로바이더 등록 및 SPI 무결성 감사기(`JCA-SEC-001` ~ `JCA-SEC-004`), 제로 트러스트 SPIFFE/SPIRE 워크로드 신원 및 mTLS SAN 검증기(`SPIFFE-SEC-001` ~ `SPIFFE-SEC-004`), 실시간 메모리 프로파일러 및 Netty Direct ByteBuf 오프힙 누수 탐지기(`NETTY-SEC-001` ~ `NETTY-SEC-004`), GraalVM Substrate VM Polyglot 게스트 스크립트 격리 및 샌드박스 감사기(`POLY-SEC-001` ~ `POLY-SEC-004`), Java 25 Ahead-of-Time (AOT) 캐시 및 클래스 사전 초기화 감사(`AOT-SEC-001` ~ `AOT-SEC-004`), Jakarta REST & MicroProfile 리액티브 보안 스트림 검증기(`REAC-SEC-001` ~ `REAC-SEC-004`), 하드웨어 보안 모듈(HSM) 및 SunPKCS11 네이티브 키 라이프사이클 감사기(`HSM-SEC-001` ~ `HSM-SEC-004`), AI/ML 딥러닝 모델 역직렬화 및 텐서 메모리 감사(`AIML-SEC-001` ~ `AIML-SEC-004`), 포스트 퀀텀 암호화(PQC) 및 NIST FIPS 203/204/205 마이그레이션 검증기(`PQC-SEC-001` ~ `PQC-SEC-004`), 공급망 SBOM 호출 도달성 분석 및 지속적 의존성 방화벽(`FW-SEC-001` ~ `FW-SEC-004`), Java 21 Project Loom 가상 스레드 및 구조적 동시성(Structured Concurrency) 데이터 레이스 위험 분석기(`LOOM-SEC-001` ~ `LOOM-SEC-004`), OpenRewrite 자율형 선언적 보안 레시피 마이그레이션(Jakarta EE 네임스페이스, Spring Security 6, 최신 암호화, 파라미터화 로깅, OWASP XXE), 멀티 아키텍처 GraalVM 네이티브 이미지 디스크립터 검사 및 Java 22+ Panama Foreign Function & Memory (FFM) / JNI 메모리 안전성 검증기, CycloneDX v1.5 및 SPDX v3.0 규격을 지원하고 in-toto DSSE Ed25519/ECDSA 암호화 전자서명을 탑재한 기계 판독형 VEX 증명 엔진, WebAssembly(.wasm) 런타임 샌드박스 정책 검증 및 WASI 시스템 콜 격리 분석기, 인라인 진단과 자동 패치 제안을 지원하는 자율형 CI/CD PR 리뷰 봇, 안드로이드 매니페스트 및 컴포넌트 보안 분석기, 클라우드 네이티브 마이크로서비스 분산 오염 추적기(OpenFeign, gRPC, Kafka, RabbitMQ), 동적 DAST 퍼징 시드 및 Jazzer 하네스 합성기, AWS S3 / GCS SigV4 분산 CI 클라우드 캐시, SAST 익스플로잇 검증 및 자동 PoC 합성기(curl, Python, JUnit 5), Linux eBPF 커널 관측성 및 Cilium Tetragon 런타임 보안 정책 엔진, 고성능 멀티스레드 워커 풀 스캐닝 엔진, 대규모 엔터프라이즈 모노레포 크로스 모듈 오염(Taint) 그래프, 오프라인 암호화 스냅샷을 지원하는 실시간 OSV 보안 권고 스트림, 코드 변경에 강건한 위치 드리프트 내성 SARIF 베이스라인 예외 처리 및 트리아지 스토어, Spring MVC·Jakarta EE·Quarkus·Micronaut 프로시저 간 오염 전파 추적 엔진, 네이티브 Language Server Protocol(LSP v3.17) 데몬, 그리고 자동 보안 패치 생성기를 통합 탑재하고 있습니다.

```
[Node.js >= 18.0.0]  [Zero External Dependencies]  [OWASP Top 10 (2026 Compliant)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[Flink & Spark 스트리밍 보안]  [MinIO & AWS S3 객체 스토리지]  [Pulsar & RabbitMQ DLQ]
[Temporal & Camunda 워크플로우]  [Ignite & Hazelcast IMDG]  [Neo4j & Gremlin 그래프]
[Apache Camel 라우트 & 헤더 감사기]  [Micronaut & Keycloak OIDC]  [Solr & ES 쿼리 인젝션]
[Netflix Eureka & Consul 검증기]  [Resilience4j 서킷 브레이커]  [Velocity & FreeMarker SSTI]
[HashiCorp Vault & Transit 검증기]  [Cassandra CQL & 스캔 감사기]  [Apache Shiro & 세션 감사기]
[AMQP & Pulsar 메시지 라우팅]  [KeyStore PKCS#12 검증기]  [gRPC DoS 감사기]
[Spring Actuator & Micrometer]  [Redis 락 레이스 & 인젝션]  [Dubbo RPC 역직렬화]
[GraphQL 쿼리 깊이 감사기]  [R2DBC 리액티브 SQLi 검증기]  [Zipkin & Jaeger B3 추적]
[HTTP/2 Rapid Reset 감사기]  [Jakarta JSON 파서 폭탄]  [Cloud SDK IMDSv1 SSRF]
[Bouncy Castle OpenPGP 검증기]  [JNI 경계 안전성]  [SecurityManager 마이그레이션]
[JFR 텔레메트리 누수 검증기]  [OAuth 2.1 DPoP & MTLS]  [시크릿 제로화 검증기]
[W3C 분산 추적 & Baggage]  [Kerberos SPNEGO 재생 방지]  [JCA 프로바이더 무결성]
[Zero-Trust SPIFFE/SPIRE]  [Netty ByteBuf 누수 탐지기]  [GraalVM Polyglot 격리]
[Project Leyden AOT 캐시 보안]  [리액티브 스트림 검증기]  [HSM PKCS#11 키 수명주기]
[AI/ML 모델 역직렬화]  [NIST FIPS 203/204 PQC]  [의존성 방화벽 & VEX 그래프]
[Project Loom 가상 스레드]  [OpenRewrite 보안 레시피]  [Panama FFM & GraalVM 안전성]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [WebAssembly 샌드박스 정책]  [자율형 PR 리뷰 봇]
[Kotlin 1.9/2.0+ AST]  [안드로이드 매니페스트 감사]  [클라우드 마이크로서비스 오염 추적]
[DAST 퍼징 시드 생성기]  [분산 CI S3/GCS 캐시]  [익스플로잇 검증 PoC 합성기]
[eBPF 런타임 관측성 & Tetragon]  [멀티스레드 워커 풀]  [크로스 모듈 오염 그래프]
[OSV 실시간 권고 스트림]  [SARIF 베이스라인 스토어]  [LSP v3.17 데몬]  [License: MIT]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 Math Engine]  [영구 SHA-256 AST 증분 캐시]
```

---

<details>
<summary><b>아키텍처 토폴로지 및 프레임워크 엔진</b></summary>

```
Java 및 Kotlin 소스 코드 / 안드로이드 매니페스트 / 빌드 매니페스트
        │
        ├── [1] 어휘 스트림 분석 (JavaLexer & KotlinLexer)
        │       ├─ 토큰화 (유니코드 이스케이프, 어노테이션, 텍스트 블록 """...""", 문자열 템플릿)
        │       └─ 모던 Kotlin 문법 (클래스, 인터페이스, 확장 함수, 람다, 소프트 키워드)
        │
        ├── [2] AST 구문 트리 재구성 (JavaAstParser & KotlinParser)
        │       ├─ Java 8-21+ Pratt 우선순위 파서 (레코드, 봉인 클래스, 패턴 매칭 instanceof)
        │       └─ Kotlin 1.9/2.0+ AST 노드 (확장 함수, 데이터 클래스, When 표현식)
        │
        ├── [3] 분산 병렬 스캐닝 엔진 (WorkerPool & scan_worker.mjs)
        │       ├─ node:worker_threads 기반 멀티스레드 워커 풀 (--threads <N>)
        │       ├─ 큐 배압 스로틀링, Zero-Zombie 프로세스 종료 및 단일 스레드 폴백
        │       └─ 영구 SHA-256 AST 증분 캐시 (AstCache)
        │
        ├── [4] 안드로이드 보안 및 매니페스트 분석 서브시스템 (ManifestAuditor & AndroidSecurityRules)
        │       ├─ AndroidManifest.xml 정적 감사 (미보호 노출 컴포넌트, 딥링크 autoVerify, 플래그)
        │       ├─ WebView 보안 감사 (addJavascriptInterface, 파일 스키마 교차 접근, SSL 검증 우회)
        │       └─ 로컬 스토리지 및 IPC 감사 (MODE_WORLD_READABLE, 변경 가능한 PendingIntent)
        │
        ├── [5] 클라우드 네이티브 마이크로서비스 서브시스템 (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Spring Cloud OpenFeign 인터페이스 매핑 (@FeignClient -> @RestController)
        │       ├─ gRPC Protobuf 스텁 및 서비스 핸들러 (extends ...ImplBase)
        │       ├─ 이벤트 기반 메시지 버스 추적 (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ 서비스 경계 간 분산 오염 흐름 추적 (--microservices)
        │
        ├── [6] 엔터프라이즈 모노레포 및 프레임워크 분석 (MonorepoGraph & CallGraph)
        │       ├─ Maven <modules> 및 Gradle include 멀티 모듈 구조 탐색
        │       ├─ 크로스 모듈 호출 그래프 연결 및 모듈 간 오염 전파 추적
        │       ├─ CDI 의존성 주입 빈 그래프 매핑 (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Quarkus RESTEasy Reactive 및 Micronaut HTTP 컨트롤러
        │       └─ GraalVM Native-Image 리플렉션 설정 파일 감사 (reflect-config.json)
        │
        ├── [7] 프로시저 간 오염 흐름 및 가젯 체인 엔진 (TaintEngine & GadgetChainAnalyzer)
        │       ├─ 소스 (@RequestParam, @PathVariable, @RequestBody, @RestQuery, @QueryValue)
        │       ├─ 싱크 (InitialContext, Runtime.exec, Statement.executeQuery, SpEL, URL, ZipEntry)
        │       ├─ 역직렬화 가젯 체인 휴리스틱 (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ StringBuilder 및 데이터 흐름 변수 전파 추적
        │       └─ 새니타이저 경계 검증 (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12개 핵심 보안 규칙 및 모바일 규칙 (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, 역직렬화, 명령 삽입, SQLi, SpEL, SSRF, XXE, WebView, Intent...
        │
        ├── [9] 동적 DAST 퍼징 시드 생성기 (FuzzSeedGenerator)
        │       ├─ 자동화된 Jazzer Java 테스트 하네스 생성 (fuzzerTestOneInput)
        │       ├─ AFL++ / LibFuzzer 토큰 딕셔너리 (.dict)
        │       └─ 탐지된 싱크별 맞춤형 시드 바이트 파일 합성 (--generate-seeds)
        │
        ├── [10] 공급망 취약점 분석 및 실시간 보안 권고 스트림 (ScaEngine & AdvisoryStream)
        │       ├─ Maven pom.xml 재귀적 프로퍼티 치환 및 의존성 분석
        │       ├─ Gradle Groovy / Kotlin DSL 및 gradle.lockfile 파서
        │       ├─ 실시간 OSV v1 / GHSA 권고 스트림 및 SHA-256 오프라인 암호화 스냅샷
        │       └─ 동적 취약점 정보 보강 및 Maven 버전 구간 비교기
        │
        ├── [11] SARIF 베이스라인 트리아지 스토어 (SuppressionStore)
        │       ├─ 영구 베이스라인 저장소 (.sarif-suppressions.json)
        │       ├─ SHA-256 라인 해시(lineHash) 기반 코드 드리프트 방어
        │       └─ 트리아지 상태 관리 (accepted, false_positive, mitigated) 및 만료일 추적
        │
        ├── [12] 분산 CI 클라우드 캐시 (DistributedCache)
        │       ├─ TTL 및 LRU 방출을 지원하는 로컬 원자적 파일시스템 캐시 (LocalCacheAdapter)
        │       ├─ Bearer 토큰 인증 지원 HTTP REST 엔드포인트 클라이언트 (HttpCacheAdapter)
        │       └─ 무외부 의존성 AWS SigV4 HMAC-SHA256 서명 기반 AWS S3 & GCS (S3CacheAdapter)
        │
        ├── [13] SAST 익스플로잇 검증 및 자동 PoC 합성기 (PoCSynthesizer & ConstraintSolver)
        │       ├─ 기호적 AST 경로 조건 및 제어 흐름 제약식 해석기
        │       ├─ 즉시 실행 가능한 curl 명령어 및 원시 RFC 7230 HTTP 요청 페이로드
        │       ├─ 독립 실행형 Python Requests 재현 스크립트 (*_verify.py)
        │       └─ JUnit 5 / SpringBootTest 자바 공격 재현 테스트 하네스
        │
        ├── [14] eBPF 런타임 커널 관측성 및 동적 정책 엔진 (EbpfPolicyGenerator)
        │       ├─ 시스템 콜 매핑: execve (명령 삽입), openat (경로 순회), connect (SSRF/JNDI)
        │       ├─ JVM 프로세스 필터링이 적용된 단독형 bpftrace 프로브 (.bt)
        │       ├─ Cilium Tetragon Kubernetes TracingPolicy YAML 매니페스트
        │       └─ 링 버퍼 기반 단독형 libbpf / BCC C 코드 (.bpf.c)
        │
        ├── [15] 암호화 VEX 증명 서브시스템 (VexAttestation & in-toto DSSE)
        │       ├─ CycloneDX v1.5 VEX 및 SPDX v3.0 JSON-LD 규격 생성
        │       ├─ in-toto 증명 규격 v1.0 Statement 캡슐화
        │       └─ Node.js 내장 Ed25519 및 ECDSA P-256 서명 기반 DSSE PAE 엔벨로프
        │
        ├── [16] WebAssembly 샌드박스 정책 및 바이너리 감사 서브시스템 (WasmPolicyAuditor)
        │       ├─ WASM 바이트코드 섹션 파싱 (LEB128 정수, 선형 메모리 경계, WASI 시스템 콜)
        │       ├─ Java/Kotlin 호스트 AST 규칙 (무제한 메모리, WASI 탈출, 리플렉션/JNI 노출, SHA-256 검증)
        │       └─ 최소 권한 WASI 기능 격리 샌드박스 정책 생성 (JSON/YAML)
        │
        ├── [17] 자율형 CI/CD PR 리뷰 봇 서브시스템 (PrReviewer & PrDiffParser)
        │       ├─ 유니파이드 Git Diff 파서 (수정 라인, 헝크 오프셋, Diff 위치 매핑)
        │       ├─ Diff-to-Findings 매칭기 (신규 도입 취약점 vs 기존 베이스라인 분할)
        │       └─ 인라인 진단 주석 및 PatchGenerator 기반 자동 패치 제안 코드 합성
        │
        ├── [18] Project Loom 가상 스레드 및 구조적 동시성 서브시스템 (VirtualThreadAnalyzer)
        │       ├─ 동기화 블록 내 캐리어 스레드 핀 현상 (LOOM-SEC-001 / CWE-400)
        │       ├─ 대규모 가상 스레드 할당 환경의 ThreadLocal 상태 격리 누수 (LOOM-SEC-002 / CWE-488)
        │       ├─ StructuredTaskScope 협력적 취소 및 타임아웃 위험 (LOOM-SEC-003 / CWE-653)
        │       └─ 가상 스레드 태스크 간 공유 가변 컬렉션 데이터 레이스 (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] OpenRewrite 선언적 보안 레시피 리팩터링 서브시스템 (RecipeRunner & security_recipes.mjs)
        │       ├─ Jakarta EE 네임스페이스 마이그레이션 (javax.* -> jakarta.*)
        │       ├─ Spring Security 6 현대화 (requestMatchers, 람다 DSL)
        │       ├─ 암호화 알고리즘 현대화 (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Log4j 파라미터화 로깅 현대화 및 OWASP XXE 안전한 팩토리
        │       └─ Unified Diff (.patch) 합성, 시뮬레이션 Dry-Run 및 안전한 인플레이스 리팩터링
        │
        ├── [20] 네이티브 메모리 및 GraalVM 안전성 서브시스템 (NativeMemoryAuditor)
        │       ├─ GraalVM 네이티브 이미지 리플렉션 디스크립터 감사 (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Panama Foreign Function & Memory (FFM) 무제한 세그먼트 재해석 (FFM-SEC-001 / CWE-119)
        │       ├─ Panama FFM 격리된 Arena Use-After-Free 및 원시 포인터 연산 (FFM-SEC-002 / CWE-416)
        │       └─ 레거시 JNI 무검증 버퍼 경계 및 네이티브 브릿지 오버플로우 (JNI-SEC-001 / CWE-120)
        │
        ├── [21] AI/ML 딥러닝 모델 보안 하위 시스템 (AimlModelAuditor)
        │       ├─ 모델 가중치 역직렬화 로딩 무결성 검증 (AIML-SEC-001 / CWE-502)
        │       ├─ 미검증 커스텀 연산자 DLL/SO 네이티브 실행 탐지 (AIML-SEC-002 / CWE-829)
        │       ├─ 원격 모델 저장소 인제스천 및 SSRF (AIML-SEC-003 / CWE-918)
        │       └─ 비제한 텐서 차원 및 네이티브 메모리 고갈 방지 (AIML-SEC-004 / CWE-400)
        │
        ├── [22] 포스트 퀀텀 암호화 및 NIST FIPS 마이그레이션 하위 시스템 (PqcValidator)
        │       ├─ 쇼어 알고리즘 취약 고전 비대칭 공개키 암호(RSA, ECDSA, ECDH) 탐지 (PQC-SEC-001)
        │       ├─ 표준화 이전 드래프트 파라미터 식별 (Kyber/Dilithium -> FIPS 203/204) (PQC-SEC-002)
        │       ├─ TLS 핸드셰이크 내 하이브리드 Dual-KEM(X25519MLKEM768) 부재 탐지 (PQC-SEC-003)
        │       ├─ 양자 다운그레이드 공격 협상 취약점 탐지 (PQC-SEC-004)
        │       └─ NIST FIPS 203 ML-KEM 및 FIPS 204 ML-DSA 마이그레이션 로드맵 자동 합성
        │
        ├── [23] 지속적 의존성 방화벽 및 VEX 도달성 그래프 하위 시스템 (DependencyFirewall)
        │       ├─ 정적 호출 경로 상 도달 가능한 알려진 치명적 CVE 탐지 (FW-SEC-001 / CWE-1395)
        │       ├─ 타이포스쿼팅 및 악성 의존성 네임스페이스 수집 탐지 (FW-SEC-002 / CWE-1104)
        │       ├─ 릴리스 빌드 내 동적 범위 및 변경 가능한 SNAPSHOT 의존성 탐지 (FW-SEC-003 / CWE-829)
        │       ├─ 일반 텍스트 HTTP 리포지토리 미러 탐지 (FW-SEC-004 / CWE-494)
        │       └─ VEX 도달 불가(code_not_reachable) 근거 자동 보강
        │
        ├── [24] Project Leyden AOT 캐시 및 클래스 사전 초기화 검증기 (AotCacheVerifier)
        │       ├─ 네이티브 힙 아카이브 내 가변 시크릿/인증정보 영구 베이킹 탐지 (AOT-SEC-001 / CWE-312)
        │       ├─ AOT 캐시 내 비결정론적 시드 및 PRNG 사전 베이킹 탐지 (AOT-SEC-002 / CWE-330)
        │       ├─ 정적 초기화 블록 내 동적 런타임 호스트 상태 캡처 탐지 (AOT-SEC-003 / CWE-488)
        │       └─ 비보안 Leyden AOT 캐시 설정 및 아카이브 검증 비활성화 탐지 (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Jakarta REST & MicroProfile 리액티브 보안 스트림 검증기 (ReactiveStreamVerifier)
        │       ├─ 무제한/비배압 리액티브 스트림 및 SSE DoS 탐지 (REAC-SEC-001 / CWE-400)
        │       ├─ 리액티브 컨텍스트 전파 누락 및 보안 주체 정보 누수 탐지 (REAC-SEC-002 / CWE-488)
        │       ├─ 리액티브 오류 무시(Swallowing) 및 보안 필터 우회 탐지 (REAC-SEC-003 / CWE-391)
        │       └─ 인플라이트 리소스 가드 없는 오염된 스트림 수집 탐지 (REAC-SEC-004 / CWE-20)
        │
        ├── [26] 하드웨어 보안 모듈(HSM) 및 SunPKCS11 네이티브 키 수명주기 감사기 (HsmKeyAuditor)
        │       ├─ SunPKCS11 설정 및 소스코드 내 평문 PIN/슬롯 암호 노출 탐지 (HSM-SEC-001 / CWE-798)
        │       ├─ 비보안 PKCS#11 토큰 세션 처리 및 동시 세션 핸들 재사용 탐지 (HSM-SEC-002 / CWE-324)
        │       ├─ FIPS 모드 비활성화 및 비보안 키 생성 속성 CKA_EXTRACTABLE 탐지 (HSM-SEC-003 / CWE-327)
        │       └─ 토큰 장애 시 소프트웨어 키스토어로의 비보안 폴백 탐지 (HSM-SEC-004 / CWE-326)
        │
        ├── [27] 제로 트러스트 SPIFFE/SPIRE 워크로드 신원 및 mTLS SAN 검증기 (SpiffeWorkloadVerifier)
        │       ├─ 커스텀 TrustManager 내 SPIFFE ID 검증 누락 및 와일드카드 SAN 수용 (SPIFFE-SEC-001 / CWE-295)
        │       ├─ Workload API 소켓 동적 회전 누락 정적 SVID 인증정보 캐싱 (SPIFFE-SEC-002 / CWE-324)
        │       ├─ JWT-SVID Audience 검증 우회 및 서명 무결성 결함 (SPIFFE-SEC-003 / CWE-287)
        │       └─ SPIRE 워크로드 채널 장애 시 일반 텍스트 전송 비보안 폴백 (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Netty Direct ByteBuf 오프힙 누수 및 실시간 메모리 프로파일러 (NettyLeakDetector)
        │       ├─ ChannelInboundHandler 내 수신 ByteBuf 해제 누락 메모리 누수 (NETTY-SEC-001 / CWE-401)
        │       ├─ 프로덕션 환경 내 비보안 ResourceLeakDetector 레벨 비활성화 (NETTY-SEC-002 / CWE-489)
        │       ├─ 핫 루프 내 제한 없는 Direct ByteBuf 할당 및 메모리 고갈 (NETTY-SEC-003 / CWE-770)
        │       └─ 참조 카운팅 Use-After-Free 및 Double-Free 위험 탐지 (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] GraalVM Substrate VM Polyglot 게스트 스크립트 격리 감사기 (PolyglotIsolationAuditor)
        │       ├─ HostAccess.ALL 기반 제한 없는 호스트 리플렉션 및 클래스 노출 (POLY-SEC-001 / CWE-269)
        │       ├─ 과도한 게스트 권한 allowAllAccess, allowNativeAccess, allowCreateProcess (POLY-SEC-002 / CWE-250)
        │       ├─ 게스트 스크립트 실행 타임아웃 및 구문 실행 한계선 누락 DoS (POLY-SEC-003 / CWE-400)
        │       └─ 스크립트 바인딩 내 고권한 Java 호스트 객체 무제한 주입 (POLY-SEC-004 / CWE-732)
        │
        ├── [30] 분산 추적 W3C TraceContext 및 Baggage 서브시스템 (DistributedTraceAuditor)
        │       ├─ 미이스케이프 Baggage 헤더 주입 및 컨텍스트 분할 (TRACE-SEC-001 / CWE-113)
        │       ├─ 비제한 Span 속성 메모리 및 카디널리티 DoS (TRACE-SEC-002 / CWE-400)
        │       ├─ 민감 인증정보 및 PII의 Span 속성 유출 (TRACE-SEC-003 / CWE-532)
        │       └─ 미검증 업스트림 Traceparent 스푸핑 및 위조 (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] 엔터프라이즈 Kerberos / SPNEGO 티켓 재생 방지 서브시스템 (KerberosGssAuditor)
        │       ├─ 재생 캐시 비활성화 및 Kerberos 티켓 재생 (KERB-SEC-001 / CWE-294)
        │       ├─ 상호 인증 누락 및 SPNEGO 서비스 스푸핑 (KERB-SEC-002 / CWE-287)
        │       ├─ 무제한 크리덴셜 위임 및 포워딩 위험 (KERB-SEC-003 / CWE-272)
        │       └─ 취약한 암호화 타입 및 krb5.conf 내 과도한 티켓 수명 (KERB-SEC-004 / CWE-326)
        │
        ├── [32] JCA 커스텀 보안 프로바이더 무결성 서브시스템 (JcaProviderVerifier)
        │       ├─ 미검증 커스텀 프로바이더 1순위 탈취 등록 (JCA-SEC-001 / CWE-327)
        │       ├─ 런타임 JAR 코드 서명 및 CodeSource 인증서 검증 누락 (JCA-SEC-002 / CWE-347)
        │       ├─ SPI 엔진 내 타이밍 사이드채널 바이트 비교 (JCA-SEC-003 / CWE-208)
        │       └─ CipherSpi 내 비보안 Nonce/IV 생성 및 정적 상태 (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Java Flight Recorder (JFR) 텔레메트리 서브시스템 (JfrEventAuditor)
        │       ├─ JFR 커스텀 이벤트 내 민감 인증정보 및 PII 유출 (JFR-SEC-001 / CWE-532)
        │       ├─ 비제한 이벤트 버퍼 할당 및 오버헤드 DoS (JFR-SEC-002 / CWE-400)
        │       ├─ 비인증 JMX Flight Recording 원격 트리거 (JFR-SEC-003 / CWE-306)
        │       └─ 비보안 JFC 설정 프로파일 및 전역 읽기 가능 덤프 파일 (JFR-SEC-004 / CWE-200)
        │
        ├── [34] 엔터프라이즈 OAuth 2.1 DPoP 및 MTLS PoP 서브시스템 (DpopMtlsAuditor)
        │       ├─ DPoP 엔드포인트 내 토큰 바인딩 누락 및 Bearer 수용 (OAUTH-SEC-001 / CWE-287)
        │       ├─ DPoP 증명 재생 취약점 및 JTI 지문 결함 (OAUTH-SEC-002 / CWE-294)
        │       ├─ 인가 코드 주입 및 비보안 PKCE 구성 (OAUTH-SEC-003 / CWE-384)
        │       └─ 비보안 Client Credentials 플로우 및 평문 전송 (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] 정적 시크릿 제로화 및 힙 스캐빈징 서브시스템 (SecretZeroizationVerifier)
        │       ├─ 암호화 키 및 비밀번호에 불변 String 사용 (ZERO-SEC-001 / CWE-244)
        │       ├─ finally 블록 내 명시적 Arrays.fill 제로화 누락 (ZERO-SEC-002 / CWE-14)
        │       ├─ 런타임 전반에 걸친 정적 및 싱글톤 시크릿 배열 지속성 (ZERO-SEC-003 / CWE-244)
        │       └─ 제로화 가능한 시크릿 배열의 문자열 변환 및 비안전 로깅 (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] Bouncy Castle OpenPGP 서명 및 Detached Armor 암호화 검증기 (OpenPgpVerifier)
        │       ├─ RFC 4880 키링 무결성 및 아머드 ASCII 패킷 경계 밀수 탐지
        │       └─ 서명 서브키 만료/폐기 상태 검증 누락 및 취약 다이제스트(MD5/SHA-1) 차단
        │
        ├── [37] Java Native Interface (JNI) 경계 안전성 감사기 (JniBoundaryAuditor)
        │       ├─ 네이티브 경계 포인터 산술 오프셋/길이 수학 검증 및 메모리 누수 방지 (Get/Release)
        │       └─ 미검증 JNI 예외 상태 및 신뢰할 수 없는 동적 라이브러리(DLL/SO) 하이재킹 차단
        │
        ├── [38] Java Security Manager 지원 중단 및 SM-Free 아키텍처 검증기 (SecurityManagerAuditor)
        │       ├─ 지원 중단된 System.getSecurityManager() 및 AccessController 호출 탐지 (JEP 411/486)
        │       ├─ 커스텀 SecurityManager 관용적 우회 로직 및 권한 상승 차단
        │       ├─ OS 컨테이너 샌드박싱 없는 인프로세스 SM 의존의 결함 차단
        │       └─ OpenRewrite 선언적 현대화 레시피 자동 합성 (YAML)
        │
        ├── [39] Java HTTP/2 & HTTP/3 Rapid Reset 감사기 (Http2SecurityAuditor)
        │       ├─ Rapid Reset 스트림 취소 플러드 취약점 차단 (H2-SEC-001 / CWE-400)
        │       ├─ 비제한 HTTP/2 동시 스트림 할당 DoS 방어 (H2-SEC-002 / CWE-770)
        │       ├─ HPACK 헤더 테이블 압축 해제 메모리 폭탄 방어 (H2-SEC-003 / CWE-400)
        │       └─ CONTINUATION 프레임 플러드 취약점 차단 (H2-SEC-004 / CWE-400)
        │
        ├── [40] Jakarta JSON Processing & 파서 폭탄 서브시스템 (JsonParserAuditor)
        │       ├─ 비제한 재귀 JSON 역직렬화 스택 고갈 차단 (JSON-SEC-001 / CWE-674)
        │       ├─ StreamReadConstraints 문서 크기 및 토큰 한계선 누락 방어 (JSON-SEC-002 / CWE-770)
        │       ├─ 안전하지 않은 다형성 기본 타이핑 RCE 가젯 차단 (JSON-SEC-003 / CWE-502)
        │       └─ 비제한 BigDecimal/BigInteger 스케일 CPU 고갈 방어 (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Cloud SDK 및 크리덴셜 보안 서브시스템 (CloudCredentialAuditor)
        │       ├─ AWS EC2 IMDSv1 폴백 및 인스턴스 메타데이터 무단 접근 차단 (CLOUD-SEC-001 / CWE-918)
        │       ├─ AWS STS AssumeRole ExternalId 누락 혼동된 대리인 방어 (CLOUD-SEC-002 / CWE-287)
        │       ├─ 정적 임시 클라우드 크리덴셜 지속성 및 세션 탈취 방어 (CLOUD-SEC-003 / CWE-200)
        │       └─ 프로덕션 환경의 관용적 기본 크리덴셜 체인 방어 (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] GraphQL & Netflix DGS 서브시스템 (GraphqlSecurityAuditor)
        │       ├─ 비제한 쿼리 깊이 및 복잡도 리소스 고갈 차단 (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ 프로덕션 환경의 GraphQL 인트로스펙션 노출 차단 (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ 순환 프래그먼트 재귀 및 비제한 배치 DataLoader DoS 차단 (GRAPHQL-SEC-003 / CWE-674)
        │       └─ 뮤테이터 필드 레벨 인가 디렉티브 누락 방어 (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] R2DBC 리액티브 관계형 데이터베이스 서브시스템 (R2dbcSecurityVerifier)
        │       ├─ DatabaseClient 원시 연결을 통한 리액티브 SQL 인젝션 차단 (R2DBC-SEC-001 / CWE-89)
        │       ├─ 비제한 리액티브 커서 스트림 수집 DoS 방어 (R2DBC-SEC-002 / CWE-400)
        │       ├─ 비제한 커넥션 풀 사이징 및 획득 데드락 방어 (R2DBC-SEC-003 / CWE-400)
        │       └─ 리액티브 에러 삼킴으로 인한 트랜잭션 롤백 누락 방어 (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] Zipkin & Jaeger B3 분산 추적 서브시스템 (B3TraceVerifier)
        │       ├─ B3 헤더 CRLF 인젝션 및 추적 컨텍스트 밀수 차단 (B3-SEC-001 / CWE-113)
        │       ├─ MDC 내 미검증 추적 식별자를 통한 분산 로그 위조 방어 (B3-SEC-002 / CWE-117)
        │       ├─ 스팬 익스포터의 평문 HTTP / 비보안 UDP 전송 차단 (B3-SEC-003 / CWE-319)
        │       └─ 미검증 인그레스 B3 추적 컨텍스트 스푸핑 및 신뢰 우회 차단 (B3-SEC-004 / CWE-290)
        │
        ├── [45] Apache Pulsar & RabbitMQ AMQP 서브시스템 (AmqpSecurityAuditor)
        │       ├─ 동적 AMQP / Pulsar 라우팅 키 인젝션 차단 (AMQP-SEC-001 / CWE-940)
        │       ├─ 미확인 데드 레터 큐(DLQ) 무한 포이즌 필 루프 방어 (AMQP-SEC-002 / CWE-835)
        │       ├─ 멀티 테넌트 메시징의 종단간 페이로드 암호화 누락 방어 (AMQP-SEC-003 / CWE-311)
        │       └─ 평문 AMQP / Pulsar 브로커 엔드포인트 연결 폴백 차단 (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] KeyStore PKCS#12 & JCE 서브시스템 (KeystoreSecurityVerifier)
        │       ├─ 레거시 KeyStore의 취약한 패스워드 기반 암호화(PBE) 알고리즘 차단 (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ PKCS#12 KeyStore 무결성 MAC / 패스워드 검증 누락 차단 (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ 생성자 내 하드코딩된 KeyStore / 개인키 패스워드 차단 (KEYSTORE-SEC-003 / CWE-798)
        │       └─ 미해제 / 미제로화 KeyStore.PasswordProtection 인스턴스 힙 잔류 방어 (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] gRPC Java & Protobuf 서비스 거부(DoS) 서브시스템 (GrpcSecurityVerifier)
        │       ├─ gRPC 서버/클라이언트의 비제한 최대 수신 메시지 크기 DoS 방어 (GRPC-SEC-001 / CWE-400)
        │       ├─ 프로덕션 프로파일의 gRPC 서버 리플렉션 노출 차단 (GRPC-SEC-002 / CWE-200)
        │       ├─ RPC별 데드라인 / 타임아웃 컨텍스트 전파 누락 방어 (GRPC-SEC-003 / CWE-400)
        │       └─ 미검증 gRPC 메타데이터 헤더 인젝션 및 분할 공격 차단 (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Envoy & Spring Cloud Gateway 보안 서브시스템 (GatewaySecurityAuditor)
        │       ├─ 동적 게이트웨이 라우트 URI 및 리라이트 인젝션 차단 (GATEWAY-SEC-001 / CWE-94)
        │       ├─ HTTP Hop-by-Hop 헤더 스머글링 및 미검증 X-Forwarded-* 차단 (GATEWAY-SEC-002 / CWE-444)
        │       ├─ RequestRateLimiter 필터 누락으로 인한 백엔드 고갈 방어 (GATEWAY-SEC-003 / CWE-400)
        │       └─ 자격 증명 허용 와일드카드 CORS 및 Origin 반사 차단 (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] MicroProfile Fault Tolerance 서브시스템 (FaultToleranceVerifier)
        │       ├─ @Fallback 대상 누락 및 원시 예외 정보 노출 차단 (FAULT-SEC-001 / CWE-755)
        │       ├─ 스레드 풀 벌크헤드 대기 큐 고갈 방어 (FAULT-SEC-002 / CWE-400)
        │       ├─ 무한 @Retry 루프 및 인증 경로 abortOn 누락 차단 (FAULT-SEC-003 / CWE-390)
        │       └─ 동적 서킷 브레이커 및 텔레메트리 태그 카디널리티 인젝션 방어 (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Apache Geode & GemFire 보안 서브시스템 (GeodeSecurityAuditor)
        │       ├─ 원시 OQL 문자열 연결 쿼리 인젝션 차단 (GEODE-SEC-001 / CWE-89)
        │       ├─ 비인증 JMX 관리 콘솔 노출 차단 (GEODE-SEC-002 / CWE-306)
        │       ├─ 로케이터 및 피어 간 전송 계층 SSL/TLS 암호화 누락 방어 (GEODE-SEC-003 / CWE-319)
        │       └─ 워치독 없는 무제한 분산 락 리스(Lease) 방어 (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Apache Kafka Streams & Debezium CDC 서브시스템 (KafkaStreamAuditor)
        │       ├─ 신뢰할 수 없는 스키마 레지스트리 오염 및 Avro 역직렬화 방어 (KAFKA-SEC-001 / CWE-502)
        │       ├─ 브로커 및 스키마 레지스트리 mTLS / SASL 인증 누락 방어 (KAFKA-SEC-002 / CWE-306)
        │       ├─ 민감 상태 저장소 평문 변경로그(Changelog) 노출 차단 (KAFKA-SEC-003 / CWE-312)
        │       └─ 무제한 RocksDB 및 윈도우 보존 상태 저장소 고갈 방어 (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Spring Batch & Jakarta Batch 서브시스템 (BatchSecurityAuditor)
        │       ├─ ItemReader 쿼리 내 동적 작업 파라미터 SQL 인젝션 차단 (BATCH-SEC-001 / CWE-89)
        │       ├─ 청크 커밋 간격 누락 및 비제한 skip/retry 한도 방어 (BATCH-SEC-002 / CWE-400)
        │       ├─ 배치 실행 컨텍스트 내 평문 민감 크리덴셜 영속화 방어 (BATCH-SEC-003 / CWE-312)
        │       └─ 비인증 원격 배치 작업 실행 엔드포인트 차단 (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Apache Iceberg & Delta Lake 서브시스템 (LakeTableAuditor)
        │       ├─ 테이블 메타데이터 및 카탈로그 내 정적 클라우드 크리덴셜 누출 차단 (LAKE-SEC-001 / CWE-798)
        │       ├─ 검증되지 않은 테이블 위치 오버라이드 및 파티션 경로 조작 방어 (LAKE-SEC-002 / CWE-22)
        │       ├─ 평문 HTTP / 비인증 REST 카탈로그 및 토큰 벤딩 비활성화 방어 (LAKE-SEC-003 / CWE-306)
        │       └─ 제약 없는 스냅샷 타임트래블 스캔 및 메타데이터 보존 정책 부재 방어 (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Apache Airflow & Dagster 오케스트레이션 서브시스템 (DagSecurityAuditor)
        │       ├─ 검증되지 않은 동적 DAG 실행 설정 인젝션 차단 (DAG-SEC-001 / CWE-94)
        │       ├─ 지원 종료 실험적 API 및 평문 토큰 전송 방어 (DAG-SEC-002 / CWE-319)
        │       ├─ 신뢰할 수 없는 태스크 인스턴스 XCom 변수 역직렬화 차단 (DAG-SEC-003 / CWE-502)
        │       └─ 무제한 배치 DAG 트리거 스레드 풀 고갈 방어 (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Apache Druid & ClickHouse OLAP 서브시스템 (OlapSecurityAuditor)
        │       ├─ 동적 SQL 문자열 연결 및 미검증 수집 스펙 차단 (OLAP-SEC-001 / CWE-89)
        │       ├─ 비제한 벡터 쿼리 배치 크기 및 비페이징 세그먼트 스캔 방어 (OLAP-SEC-002 / CWE-400)
        │       ├─ 비인증 네이티브 Druid 코디네이터 콘솔 노출 차단 (OLAP-SEC-003 / CWE-306)
        │       └─ 평문 ClickHouse 네이티브 TCP 전송 암호화 누락 방어 (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] OpenSearch & Apache Lucene 토크나이저 서브시스템 (TokenizerSecurityAuditor)
        │       ├─ 커스텀 PatternTokenizer 내 지수적 역추적 다항식 ReDoS 탐지 (SEARCH-SEC-005 / CWE-1333)
        │       ├─ TokenFilter 내 제약 없는 바이트 배열 버퍼 할당 차단 (SEARCH-SEC-006 / CWE-789)
        │       ├─ 커스텀 플러그인 클래스로딩 Java Security Manager 탈출 차단 (SEARCH-SEC-007 / CWE-94)
        │       └─ 비인증 검색 코디네이터 노드 및 평문 클러스터 전송 방어 (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Apache Pinpoint & SkyWalking APM 서브시스템 (ApmSecurityAuditor)
        │       ├─ 미검증 동적 바이트코드 계측 및 부트스트랩 클래스 주입 차단 (APM-SEC-001 / CWE-94)
        │       ├─ 동적 연결 에이전트 JAR 암호화 서명 검증 누락 탐지 (APM-SEC-002 / CWE-345)
        │       ├─ 분산 트레이스 스팬 내 민감 HTTP 헤더 및 SQL 파라미터 노출 차단 (APM-SEC-003 / CWE-532)
        │       └─ TLS 누락 비인증 gRPC/REST APM 콜렉터 엔드포인트 탐지 (APM-SEC-004 / CWE-319)
        │
        ├── [58] Presto & Trino 분산 쿼리 서브시스템 (TrinoSecurityVerifier)
        │       ├─ 카탈로그 인가를 우회하는 미검증 세션 프로퍼티 인젝션 차단 (TRINO-SEC-001 / CWE-285)
        │       ├─ 원시 SQL 카탈로그 및 스키마 문자열 보간 인젝션 차단 (TRINO-SEC-002 / CWE-89)
        │       ├─ 비인증 네이티브 코디네이터 HTTP 엔드포인트 노출 탐지 (TRINO-SEC-003 / CWE-306)
        │       └─ 무제한 쿼리 메모리 디스크 스필(Spill-to-Disk) 클러스터 OOM 방어 (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Eclipse Mosquitto & HiveMQ MQTT 서브시스템 (MqttSecurityVerifier)
        │       ├─ 미검증 동적 MQTT 토픽 필터 및 와일드카드 인젝션 차단 (MQTT-SEC-001 / CWE-940)
        │       ├─ cleanSession=false 기반 영구 오프라인 큐 메모리 고갈 방어 (MQTT-SEC-002 / CWE-400)
        │       ├─ 비암호화 평문 tcp:// 1883 포트 브로커 연결 탐지 (MQTT-SEC-003 / CWE-319)
        │       └─ 멀티 테넌트 브로커 페이로드 서명 및 인증 누락 탐지 (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] IDE 데몬 및 자동 보안 패치 생성기
        │       ├─ Stdio 기반 Language Server Protocol (LSP v3.17) 데몬 (LspServer)
        │       ├─ IntelliJ, VS Code, Eclipse용 대화형 Quick-Fix CodeAction
        │       └─ Unified Diff (.patch) 생성기 및 인플레이스 자동 패치 (PatchGenerator)
        │
        └── [61] 텔레메트리 및 보안 리포팅 서브시스템
                ├─ 고대비 터미널 ANSI 테이블 (ConsoleReporter)
                ├─ 억제 메타데이터를 포함한 OASIS SARIF v2.1.0 리포트 (SarifReporter)
                ├─ 기계 판독형 구조화 JSON 리포트 (JsonReporter)
                ├─ 경영진 요약용 마크다운 테이블 (MarkdownReporter)
                └─ FIRST CVSS v3.1 수학 공식 점수화 엔진 (CvssCalculator)
```

### 심층 엔진 아키텍처 상세 분석

- **Apache Pinpoint & SkyWalking APM 에이전트 바이트코드 계측 및 클래스 인젝션 감사기 (`ApmSecurityAuditor`)**:
  Apache Pinpoint, Apache SkyWalking, ByteBuddy `AgentBuilder` 및 `ClassFileTransformer` 계측 전반의 정적 AST와 Java 에이전트 구성을 감사합니다. 검증되지 않은 동적 바이트코드 주입 및 부트스트랩 클래스로더 변환(`APM-SEC-001`), 동적으로 부착되는 Java 에이전트 아카이브의 암호화 JAR 서명 검증 누락(`APM-SEC-002`), 분산 트레이스 스팬에 수집되는 민감 HTTP 헤더(`Authorization`, `Cookie`, `X-Api-Key`)·원시 자격증명·마스킹되지 않은 SQL 파라미터 노출(`APM-SEC-003`), 그리고 비인증 평문 gRPC/REST APM 콜렉터 엔드포인트(`APM-SEC-004`)를 정밀 탐지합니다.
- **Presto & Trino 분산 쿼리 엔진 세션 프로퍼티 인젝션 및 카탈로그 우회 검증기 (`TrinoSecurityVerifier`)**:
  Trino/Presto `ClientSession` 빌더, JDBC 드라이버 및 코디네이터 `config.properties` 전반의 정적 AST와 쿼리 엔진 구성을 감사합니다. 인가 정책 우회를 초래하는 세션 프로퍼티나 `SET SESSION` 문으로 전달되는 미검증 사용자 입력(`TRINO-SEC-001`), 원시 SQL 카탈로그/스키마 문자열 보간(`TRINO-SEC-002`), TLS·OAuth2 또는 Kerberos가 누락된 비인증 네이티브 코디네이터 HTTP 엔드포인트(`TRINO-SEC-003`), 그리고 클러스터 전체의 디스크 스필 OOM 장애를 유발하는 비제한 쿼리 메모리 한도(`query.max-memory`, `query.max-memory-per-node`)(`TRINO-SEC-004`)를 탐지합니다.
- **Eclipse Mosquitto & HiveMQ MQTT 클라이언트 브로커 세션 하이재킹 및 페이로드 인젝션 검증기 (`MqttSecurityVerifier`)**:
  Eclipse Paho(`MqttClient`, `MqttAsyncClient`), HiveMQ MQTT Java 클라이언트, `mosquitto.conf` 및 `hivemq.xml` 전반의 정적 AST와 MQTT 브로커 구성을 감사합니다. 동적 와일드카드(`#`/`+`) 토픽 필터 인젝션(`MQTT-SEC-001`), `cleanSession=false` 설정으로 인한 영구 세션 하이재킹 및 브로커 오프라인 큐 메모리 고갈(`MQTT-SEC-002`), 비암호화 평문 `tcp://` 1883 포트 브로커 연결(`MQTT-SEC-003`), 그리고 멀티 테넌트 MQTT 패브릭에서의 메시지 페이로드 서명/MAC 누락(`MQTT-SEC-004`)을 정밀 플래그합니다.
- **Apache Airflow Java Client & Dagster 트리거 동적 DAG 인젝션 및 원격 실행 감사기 (`DagSecurityAuditor`)**:
  Apache Airflow Java SDK / REST API 및 Dagster Java 클라이언트 전반의 정적 AST 및 설정을 감사합니다. `triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun`, `runConfigData` 내에서 검증되지 않은 동적 DAG 실행 설정 인젝션(`DAG-SEC-001`), 레거시 실험적 API 사용(`/api/experimental/`), Airflow API 엔드포인트의 평문 HTTP 전송 및 인증 백엔드 비활성화(`DAG-SEC-002`), `enable_xcom_pickling=true` 또는 검증되지 않은 `ObjectInputStream` 소비를 통한 신뢰할 수 없는 태스크 인스턴스 XCom 변수 역직렬화(`DAG-SEC-003`), 그리고 속도 제한 없는 무제한 배치 DAG 트리거 루프로 인한 리소스 고갈(`DAG-SEC-004`)을 정밀 탐지합니다.
- **Apache Druid & ClickHouse JDBC 동적 SQL 연결 및 벡터 스캔 메모리 DoS 감사기 (`OlapSecurityAuditor`)**:
  Apache Druid SQL 및 ClickHouse JDBC 드라이버 전반의 정적 AST 및 OLAP 설정을 감사합니다. `druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()`, `ClickHouseClient.read()` 내의 동적 SQL 쿼리 문자열 연결 및 검증되지 않은 수집 스펙 보간(`OLAP-SEC-001`), `LIMIT` 절이 누락되었거나 메모리 한도를 초과하는 비제한 벡터 쿼리 배치 크기 및 비페이징 세그먼트 스캔(`batchSize > 100000`, `maxRowsInMemory > 500000`, `statement.setMaxRows(Integer.MAX_VALUE)`)으로 인한 브로커 및 드라이버 OOM 크래시(`OLAP-SEC-002`), `NoopEscalator` 또는 비어 있는 `druid.auth.authenticatorChain`으로 노출된 비인증 네이티브 Druid 코디네이터/오버로드 콘솔(`OLAP-SEC-003`), 그리고 ClickHouse 네이티브 포트(8123/9000 with `ssl=false`)의 TLS 암호화 누락(`OLAP-SEC-004`)을 감지합니다.
- **OpenSearch & Apache Lucene 커스텀 토크나이저 바이트코드 샌드박싱 및 정규식 ReDoS 감사기 (`TokenizerSecurityAuditor`)**:
  OpenSearch/Lucene 토크나이저 및 플러그인 설정 전반의 정적 AST를 감사합니다. 중첩 수량자(`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`)가 포함된 정규식 토크나이저 및 패턴 필터의 치명적 백트래킹 ReDoS 취약점(`SEARCH-SEC-005`), 커스텀 `TokenFilter` 또는 `CharTokenizer` 구현 내의 제약 없는 바이트 배열 할당 및 무제한 `termAtt.resizeBuffer()`(`SEARCH-SEC-006`), OpenSearch Java Security Manager 샌드박스를 우회하는 커스텀 플러그인 클래스로딩 탈출(`AccessController.doPrivileged`, `URLClassLoader`)(`SEARCH-SEC-007`), 그리고 비인증 OpenSearch 클러스터 전송 코디네이터 통신(`plugins.security.disabled: true`, `plugins.security.ssl.transport.enabled: false`)(`SEARCH-SEC-008`)을 정밀 탐지합니다.
- **Apache Kafka Streams & Debezium CDC 스키마 레지스트리 오염 및 Avro 역직렬화 감사기 (`KafkaStreamAuditor`)**:
  Apache Kafka Streams(`Topology`, `StreamsBuilder`, `KStream`), Debezium CDC 커넥터 및 Confluent Schema Registry 클라이언트 전반의 정적 AST 및 메시징 구성을 감사합니다. `specific.avro.reader=false` 설정으로 인해 동적 스키마 변조 또는 역직렬화 가젯 공격을 허용하는 Avro/Protobuf/JSON Schema 리플렉션 역직렬화 취약점(`KAFKA-SEC-001`), 브로커 및 스키마 레지스트리 mTLS / SASL_SCRAM 전송 보안 누락(`security.protocol=PLAINTEXT`, 평문 `http://` 스키마 레지스트리 URL, 호스트명 검증 비활성화)(`KAFKA-SEC-002`), 기본 평문 변경로그(Changelog) 토픽으로 설정된 상태 저장소 내 민감 토큰·비밀번호·결제정보·PII 저장(`KAFKA-SEC-003`), 그리고 메모리 상한선이나 명시적 그레이스 기간 없는 `TimeWindows.ofSizeWithNoGrace()`로 인한 RocksDB/프로세서 상태 저장소 디스크 및 메모리 고갈(`KAFKA-SEC-004`)을 정밀 탐지합니다.
- **Spring Batch & Jakarta Batch (JSR 352) 작업 파라미터 SQL 인젝션 및 청크 커밋 감사기 (`BatchSecurityAuditor`)**:
  Spring Batch(`JobBuilder`, `StepBuilder`, `ItemReader`) 및 Jakarta Batch(`JobOperator`) 전반의 정적 AST 및 XML/properties 구성을 감사합니다. `JdbcCursorItemReader`, `JdbcPagingItemReader`, `JpaPagingItemReader`, `SqlPagingQueryProvider` 내에서 파라미터 바인드 마커(`?`, `:param`) 및 `PreparedStatementSetter` 없이 동적 문자열 연결로 SQL 쿼리를 구성하는 인젝션 취약점(`BATCH-SEC-001`), 부적절하거나 무제한인 청크 커밋 간격(`chunk(0)`, `chunk(Integer.MAX_VALUE)`), 보안 인증 예외에 대한 무제한 skip/retry 정책(`BATCH-SEC-002`), `ExecutionContext` 또는 `JobParameters`에 평문으로 저장되어 배치 메타데이터 테이블에 기록되는 민감 크리덴셜 영속화(`BATCH-SEC-003`), 그리고 `@PreAuthorize`나 `@Secured` 역할 검증 없이 노출된 비인증 원격 배치 작업 트리거 엔드포인트(`BATCH-SEC-004`)를 정밀 플래그합니다.
- **Apache Iceberg & Delta Lake JVM 테이블 포맷 크리덴셜 벤딩 및 파티션 경로 조작 감사기 (`LakeTableAuditor`)**:
  Apache Iceberg(`RESTCatalog`, `TableMetadata`, `CatalogProperties`) 및 Delta Lake JVM 엔진 전반의 정적 AST 및 레이크하우스 카탈로그 구성을 감사합니다. 테이블 메타데이터나 카탈로그 속성에 하드코딩된 정적 클라우드 스토리지 자격증명(AWS S3 키, Azure 스토리지 키, GCS 토큰) 누출(`LAKE-SEC-001`), 테이블 위치 재정의(`setLocation()`, `DeltaTable.forPath()`) 또는 파티션 경로 내 검증되지 않은 경로 순회(`../`) 조작(`LAKE-SEC-002`), 평문 HTTP REST 카탈로그 URI, 비활성화된 OAuth2 토큰 벤딩 또는 비활성화된 SSL 인증서 검증(`LAKE-SEC-003`), 그리고 파티션 필터나 행 제한 없이 호출되어 드라이버 OOM을 초래하는 비제한 스냅샷 타임트래블 쿼리(`asOfTime()`, `snapshotId()`, `versionAsOf`)(`LAKE-SEC-004`)를 정밀 탐지합니다.
- **Envoy & Spring Cloud Gateway 라우트 필터 인젝션 및 헤더 스머글링 감사기 (`GatewaySecurityAuditor`)**:
  Spring Cloud Gateway(`RouteLocatorBuilder`, `GatewayFilter`, `ServerWebExchangeUtils`) 및 Envoy Proxy Java 컨트롤 플레인 빌더(`Route.newBuilder()`, `RouteAction`, `VirtualHost`) 전반의 정적 AST와 YAML/properties 구성을 감사합니다. 신뢰할 수 없는 요청 데이터나 템플릿 표현식으로 동적 라우트 URI 또는 Envoy 호스트/프리픽스 리라이트를 구성하는 인젝션 취약점(`GATEWAY-SEC-001`), HTTP Hop-by-Hop 헤더(`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`) 스머글링 및 `trusted-proxies` CIDR 허용 목록 없는 미검증 `X-Forwarded-*` 포워딩(`GATEWAY-SEC-002`), 게이트웨이 라우트 내 `RequestRateLimiter` 필터 누락으로 하위 클러스터를 트래픽 폭주에 노출시키는 취약점(`GATEWAY-SEC-003`), 그리고 `allowCredentials(true)`와 함께 설정된 와일드카드 CORS(`*`) 또는 신뢰할 수 없는 `Origin` 반사(`GATEWAY-SEC-004`)를 정밀 탐지합니다.
- **Quarkus & Helidon MicroProfile Fault Tolerance 타임아웃 및 스레드 벌크헤드 누수 검증기 (`FaultToleranceVerifier`)**:
  Quarkus SmallRye Fault Tolerance 및 Oracle Helidon Fault Tolerance API 전반의 정적 AST와 MicroProfile 구성을 감사합니다. 유효한 `fallbackMethod`나 `FallbackHandler`가 누락된 `@Fallback` 어노테이션 및 원시 예외 메시지나 스택 트레이스를 유출하는 폴백 핸들러(`FAULT-SEC-001`), 상한선(`> 1000`)을 초과하는 `@Bulkhead` 대기 큐, `waitingTaskQueue`가 누락된 비동기 벌크헤드, 거부 폴백이 없는 Helidon `Bulkhead.builder().queueLength(...)` 구성(`FAULT-SEC-002`), 보안에 민감한 메서드에서 `abortOn`이 누락되거나 무한/과도한 재시도(`maxRetries = -1`)로 설정된 `@Retry` 어노테이션(`FAULT-SEC-003`), 그리고 `@CircuitBreaker` 이름이나 텔레메트리 `.tag()` / `.withTag()` 메트릭에 신뢰할 수 없는 요청 입력을 보간하는 카디널리티 인젝션(`FAULT-SEC-004`)을 정밀 플래그합니다.
- **Apache Geode & GemFire 분산 락 만료 및 캐시 인젝션 감사기 (`GeodeSecurityAuditor`)**:
  Apache Geode 및 VMware GemFire(`QueryService`, `Region`, `GemfireTemplate`, `DistributedLockService`, `geode.properties`) 전반의 정적 AST와 클러스터 구성을 감사합니다. `newQuery()`, `Region.query()`, Spring Data Geode `@Query`에서 위치 바인드 파라미터(`$1`, `$2`) 대신 원시 문자열 연결로 객체 쿼리 언어(OQL)를 구성하는 인젝션(`GEODE-SEC-001`), `jmx-manager-ssl-enabled=true` 및 `security-manager`가 누락된 비인증 JMX 관리 콘솔 노출(`GEODE-SEC-002`), 클러스터·로케이터·서버 토폴로지 간 전송 중 SSL/TLS 암호화 누락 또는 취약한 레거시 TLS 프로토콜 사용(`GEODE-SEC-003`), 그리고 명시적인 리스(Lease) 타임아웃 없이 호출되는 `DistributedLockService.lock()` 또는 `Region.getDistributedLock()` 분산 락 획득(`GEODE-SEC-004`)을 정밀 탐지합니다.
- **Apache Pulsar & RabbitMQ AMQP 메시지 라우팅 및 데드 레터 큐(DLQ) 인젝션 감사기 (`AmqpSecurityAuditor`)**:
  메시지 구동 아키텍처 전반의 정적 AST, Spring AMQP 및 Apache Pulsar 구성을 감사합니다. AMQP 라우팅 키(`rabbitTemplate.convertAndSend`, `channel.basicPublish`) 또는 Pulsar 토픽(`pulsarClient.newProducer().topic(...)`)에 검증되지 않은 동적 요청 파라미터나 오염된 입력을 직접 연결하여 메시지 오라우팅 및 익스체인지 하이재킹을 유발하는 취약점(`AMQP-SEC-001`), 최대 재시도 한도나 데드 레터 큐(DLQ) 라우팅 없이 무한 재큐(`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`)로 구성되어 포이즌 필 충돌 루프 및 브로커 메모리 고갈을 초래하는 리스너(`AMQP-SEC-002`), 멀티 테넌트 네임스페이스에서 종단간 암호화(`cryptoKeyReader`, AES-GCM) 없이 민감 데이터(인증정보, PII, 결제 토큰)를 발행하는 페이로드 누출(`AMQP-SEC-003`), 메시지 스트림을 네트워크 도청에 노출시키는 비암호화 평문 브로커 연결 URL(`amqp://`, `pulsar://`, `ssl.enabled=false`)(`AMQP-SEC-004`)을 정밀 탐지합니다.
- **Java Cryptography Extension (JCE) 암호화 개인키 및 KeyStore PKCS#12 변조 검증기 (`KeystoreSecurityVerifier`)**:
  Java KeyStore(JKS, PKCS#12, BCFKS) 연산을 검사하는 정적 AST 및 키스토어 바이너리 감사를 수행합니다. 오프라인 무차별 대입 공격에 취약한 레거시 PBE 알고리즘(`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`) 또는 지원 중단된 전용 JKS 키스토어(`KeyStore.getInstance("JKS")`)(`KEYSTORE-SEC-001`), 암호화 MAC 무결성 검증을 우회하여 비인증 변조를 허용하는 PKCS#12 키스토어 대상의 `KeyStore.load(stream, null)` 호출(`KEYSTORE-SEC-002`), `KeyStore.load()`, `PasswordProtection`, `KeyManagerFactory.init()` 등에 문자열 리터럴로 직접 전달된 하드코딩된 키스토어 및 개인키 패스워드(`KEYSTORE-SEC-003`), `finally` 블록에서 `destroy()`를 호출하지 않아 평문 자격 증명이 힙 메모리에 영구 잔류하는 `KeyStore.PasswordProtection` 인스턴스(`KEYSTORE-SEC-004`)를 정밀 플래그합니다.
- **gRPC Java & Protobuf 무한 메시지 재귀 및 리플렉션 서비스 거부(DoS) 검증기 (`GrpcSecurityVerifier`)**:
  gRPC Java 서버(`ServerBuilder`), 클라이언트 스텁 및 Protobuf 런타임을 검사하는 정적 AST 및 설정을 감사합니다. 거대 Protobuf 프레임을 통해 OOM 서비스 거부를 유발할 수 있는 비제한 또는 과도한 최대 인바운드 메시지 크기 설정(`maxInboundMessageSize(Integer.MAX_VALUE)` 또는 16MB 초과)(`GRPC-SEC-001`), 개발 프로파일 가드 없이 등록되어 신뢰할 수 없는 클라이언트에 전체 내부 Protobuf 스키마, 서비스 정의, RPC 메서드를 노출하는 `ProtoReflectionService.newInstance()`(`GRPC-SEC-002`), 명시적인 RPC별 데드라인(`.withDeadlineAfter(...)`) 없이 호출되어 응답 지연이나 악의적인 서버에 의해 클라이언트 스레드 고갈 및 커넥션 풀 고갈을 초래하는 gRPC 클라이언트 스텁 호출(`blockingStub`, `asyncStub`)(`GRPC-SEC-003`), CRLF 정제나 ASCII 검증 없이 gRPC Metadata 헤더에 동적 문자열을 삽입하여 의사 헤더 인젝션을 허용하는 취약점(`GRPC-SEC-004`)을 정밀 탐지합니다.
- **GraphQL Java & Netflix DGS 쿼리 깊이 및 인트로스펙션 디렉티브 인젝션 감사기 (`GraphqlSecurityAuditor`)**:
  GraphQL Java 및 Netflix DGS 컴포넌트 전반의 정적 AST, 스키마, DGS 프레임워크 구성을 감사합니다. 서버 스레드 스택 및 메모리 리소스를 고갈시키는 무제한 중첩 쿼리를 허용하는 `MaxQueryDepthInstrumentation` 또는 `MaxQueryComplexityInstrumentation` 누락(`GRAPHQL-SEC-001`), 비인증 공격자에게 전체 타입과 뮤테이션을 노출하는 프로덕션 환경의 명시적 스키마 인트로스펙션 활성화(`graphql.tools.introspection-enabled=true`, `dgs.graphql.introspection.enabled=true` 또는 `Introspection.enabled(false)` 누락)(`GRAPHQL-SEC-002`), 자기 참조 순환 프래그먼트 스프레드(`...FragmentName`) 및 `setMaxBatchSize` 제한 없는 무제한 `DataLoader` 배치 페칭으로 인한 쿼리 증폭 DoS(`GRAPHQL-SEC-003`), `@PreAuthorize`, `@Secured`, 스키마 `@auth` 디렉티브가 누락된 민감 뮤테이터 또는 쿼리 리졸버(`@DgsMutation`, `@DgsQuery`, `@DgsData`)(`GRAPHQL-SEC-004`)를 정밀 탐지합니다.
- **R2DBC & 리액티브 관계형 데이터베이스 SQL 인젝션 및 커넥션 풀 고갈 검증기 (`R2dbcSecurityVerifier`)**:
  Spring Data R2DBC, jOOQ reactive, R2DBC 커넥션 풀 전반의 정적 AST 및 리액티브 데이터 흐름을 감사합니다. 파라미터화된 바인드 마커(`:param`, `$1`) 없이 동적 문자열 연결(`+`) 또는 `String.format`으로 쿼리를 생성하는 `DatabaseClient.sql(...)` 또는 `R2dbcEntityTemplate` 내 리액티브 SQL 인젝션 취약점(`R2DBC-SEC-001`), `limitRate()` 또는 `.take()` 배압(Backpressure) 조절 없이 거대 결과 집합을 메모리로 직접 스트리밍하여 JVM 힙 메모리를 고갈시키는 비제한 `.fetch().all()` 커서 스트림(`R2DBC-SEC-002`), 비제한 최대 커넥션 풀 크기(`maxSize > 50`) 또는 커넥션 획득 타임아웃(`maxAcquireTime`) 누락으로 인한 풀 고갈 및 리액티브 스케줄러 데드락(`R2DBC-SEC-003`), `TransactionalOperator.execute()` 내에서 예외를 catch하여 빈 Mono를 반환함으로써 트랜잭션 롤백을 방해하고 데이터 일관성을 훼손하는 리액티브 에러 삼킴(`R2DBC-SEC-004`)을 정밀 플래그합니다.
- **Zipkin & Jaeger B3 멀티 헤더 추적 컨텍스트 인젝션 및 분산 로그 스머글링 검증기 (`B3TraceVerifier`)**:
  OpenZipkin Brave, Jaeger B3 전파기 및 Spring Cloud Sleuth/Micrometer Tracing B3 코덱 전반의 정적 AST 및 헤더 처리를 감사합니다. 개행 문자(`\r\n`) 정제 없이 `X-B3-TraceId`, `X-B3-SpanId` 또는 단일 `b3` 헤더로 오염된 입력을 직접 전파하여 HTTP 응답 분할 및 스팬 하이재킹을 유발하는 CRLF 헤더 인젝션(`B3-SEC-001`), 개행 문자 검증 없이 사용자 제공 B3 헤더를 MDC(Mapped Diagnostic Context)에 기록하여 스플렁크/ELK 검색 쿼리를 조작하는 분산 로그 위조(`B3-SEC-002`), 민감 트레이스 스팬을 외부 수집기에 평문으로 전송하는 비보안 전송 프로토콜(`http://`, 평문 UDP)(`B3-SEC-003`), 에지 게이트웨이 인증 또는 유효성 검증 없이 신뢰할 수 없는 외부 B3 트레이스 컨텍스트를 맹목적으로 신뢰하여 내부 마이크로서비스로 전파하는 신뢰 경계 우회(`B3-SEC-004`)를 정밀 탐지합니다.
- **Java HTTP/2 & HTTP/3 Rapid Reset 및 스트림 다중화 DoS 감사기 (`Http2SecurityAuditor`)**:
  Netty, Jetty, Undertow, Tomcat 및 Spring Boot HTTP/2 서버 구현체와 설정 파일을 정적 감사하여, RST_STREAM 속도 제한 누락으로 인한 Rapid Reset 취약점(CVE-2023-44487)(`H2-SEC-001`), 비제한 동시 스트림(`maxConcurrentStreams` > 1000 또는 `-1`)으로 인한 메모리 고갈(`H2-SEC-002`), 비정상적인 HPACK 동적 헤더 테이블 크기(> 65536 바이트) 압축 해제 폭탄(`H2-SEC-003`), `END_HEADERS` 플래그 없는 CONTINUATION 프레임 연속 전송 공격(CVE-2024-27983)(`H2-SEC-004`)을 정밀 탐지합니다.
- **Jakarta JSON Processing (JSON-P) & JSON-B 무한 재귀 및 파서 폭탄 검증기 (`JsonParserAuditor`)**:
  Jakarta JSON-P(`jakarta.json.stream.JsonParser`), Jackson(`ObjectMapper`), Gson 파서 루틴을 정적 감사하여, 재귀 깊이 제한 없는 트리 순회로 인한 JVM `StackOverflowError`(`JSON-SEC-001`), `StreamReadConstraints` 부재로 인한 거대 문자열/문서 파서 메모리 DoS(`JSON-SEC-002`), 안전하지 않은 다형성 타이핑(`enableDefaultTyping` 및 허용적 타입 검증기)으로 인한 임의 가젯 RCE(`JSON-SEC-003`), `BigDecimal`/`BigInteger` 파싱 스케일 제약 누락으로 인한 CPU 알고리즘 고갈(CVE-2022-21449)(`JSON-SEC-004`)을 정밀 플래그합니다.
- **AWS SDK v2 & Azure Identity 클라우드 크리덴셜 IMDSv1 SSRF 및 STS 세션 탈취 감사기 (`CloudCredentialAuditor`)**:
  Java 클라우드 SDK(AWS SDK v2, Azure Identity, GCP Auth) 연동을 정밀 감사합니다. IMDSv2 토큰 획득 없는 EC2 메타데이터 IP(`169.254.169.254`) 조회 및 IMDSv1 허용(`AWS_EC2_METADATA_V1_DISABLED=false`)으로 인한 크리덴셜 SSRF 탈취(`CLOUD-SEC-001`), AWS STS `AssumeRoleRequest` 시 `externalId()` 누락으로 인한 Confused Deputy 공격(`CLOUD-SEC-002`), 단기 STS 토큰 및 AccessToken의 정적 또는 ThreadLocal 보관(`CLOUD-SEC-003`), 컨테이너 환경에서 로컬 개발 도구 인증정보로 폴백되는 관용적 기본 크리덴셜 체인(`CLOUD-SEC-004`)을 정밀 탐지합니다.
- **Bouncy Castle OpenPGP 서명 및 Detached Armor 암호화 검증기 (`OpenPgpVerifier`)**:
  Java Bouncy Castle PGP(`org.bouncycastle.openpgp`) 구현체를 정적 AST 및 키링 보안 감사를 통해 검사합니다. Detached 서명 신뢰 전 서명 서브키의 만료 및 폐기 상태 검증 누락(`PGP-SEC-001`), 서명 생성기에 지정된 MD5, SHA-1 등 취약하거나 사용 중단된 다이제스트 알고리즘(`PGP-SEC-002`), 마스터 키 지문 허용 목록 검증 없는 공개 키링 컬렉션 로딩(`PGP-SEC-003`), 평문 헤더 및 CRC-24 체크섬 검증이 누락된 `ArmoredInputStream` 패킷 밀수(`PGP-SEC-004`)를 정밀 탐지합니다.
- **Java Native Interface (JNI) 경계 안전성 감사기 (`JniBoundaryAuditor`)**:
  Java `native` 메서드 바인딩과 동반 C/C++ 브리지 구현체 간의 교차 언어 경계를 분석합니다. 경계 검사 없이 네이티브 메서드로 전달되는 미검증 배열 오프셋 및 길이 산술 연산(`JNI-SEC-001`), 네이티브 메모리 누수 및 JVM 힙 핀을 유발하는 `ReleaseByteArrayElements` / `ReleaseStringUTFChars` 크리티컬 릴리스 호출 누락(`JNI-SEC-002`), 네이티브 반환 직전의 미검사 JNI 예외 상태(`ExceptionCheck()`)(`JNI-SEC-003`), 절대 경로 또는 SHA-256 검증 없는 위험한 네이티브 공유 라이브러리 로딩(`JNI-SEC-004`)을 정밀 플래그합니다.
- **Java Security Manager 지원 중단 및 SM-Free 아키텍처 검증기 (`SecurityManagerAuditor`)**:
  JEP 411 / JEP 486에 따라 지원 중단된 `System.setSecurityManager()` 및 `AccessController.doPrivileged()` 레거시 호출(`SM-MIG-001`), 커스텀 `SecurityManager` 서브클래스의 관용적 권한 우회(`SM-SEC-002`), OS 컨테이너 샌드박싱 없는 인프로세스 SecurityManager 의존의 구조적 결함(`SM-SEC-003`)을 정밀 감사하고, OpenRewrite 마이그레이션 레시피를 자동으로 합성(`SM-SEC-004`)합니다.

- **Java Flight Recorder (JFR) 커스텀 이벤트 및 민감 텔레메트리 누수 검증기 (`JfrEventAuditor`)**:
  OpenJDK Java Flight Recorder(`jdk.jfr.Event`) 커스텀 이벤트 발행자 및 레코딩 설정을 검사하는 정적 AST 및 `.jfc` XML 프로파일 보안 감사를 수행합니다. 연속 비행 기록기 버퍼로 방출되는 민감 자격 증명, 비밀번호, 암호화 키, 토큰, PIN 또는 주민등록번호(`JFR-SEC-001`), 높은 처리량 환경에서 `@Threshold` 또는 `@StackTrace(false)`가 누락된 비제한 이벤트 버퍼 할당(`JFR-SEC-002`), `FlightRecorderMXBean`을 노출하는 비인증 JMX 비행 기록 원격 트리거(`JFR-SEC-003`), `/tmp` 디렉터리 내 무제한 파일 경로를 가진 비보안 JFC 디스크 프로파일(`JFR-SEC-004`)을 정밀 탐지합니다.
- **엔터프라이즈 OIDC / OAuth 2.1 상호 TLS 소유 증명(MTLS PoP) 및 DPoP 토큰 바인딩 감사기 (`DpopMtlsAuditor`)**:
  소유 증명 시연(DPoP - RFC 9449) 및 인증서 바인딩 액세스 토큰(RFC 8705)을 적용하는 Spring Security OAuth 2.0 / Nimbus SDK 구현체를 감사합니다. `cnf` 지문 클레임 검증 없이 DPoP/MTLS 엔드포인트에서 비바인딩 Bearer 토큰을 수용하는 리소스 서버(`OAUTH-SEC-001`), JTI 재생 캐시 누락 또는 과도한 클럭 스큐 허용으로 인한 DPoP 증명 재생 취약점(`OAUTH-SEC-002`), 인가 코드 주입 및 비보안 PKCE 구성(`OAUTH-SEC-003`), 비-mTLS 엔드포인트를 통한 평문 자격 증명의 비보안 클라이언트 자격 증명 플로우(`OAUTH-SEC-004`)를 정밀 탐지합니다.
- **정적 시크릿 제로화 및 JVM 네이티브 힙 스캐빈징 보안 검증기 (`SecretZeroizationVerifier`)**:
  Java 및 Kotlin 코드베이스에서 민감 자격 증명의 메모리 라이프사이클을 감사합니다. 적시 힙 소거를 방해하는 비밀번호, 대칭키, 마스터 토큰에 대한 불변 `String` 선언(`ZERO-SEC-001`), 민감 가변 배열에 대한 `finally` 블록 또는 `close()` 메서드 내 `Arrays.fill(..., 0)` 제로화 호출 누락(`ZERO-SEC-002`), 시크릿 byte/char 배열의 정적 또는 싱글톤 지속성(`ZERO-SEC-003`), `new String()`, `Arrays.toString()` 또는 로거 호출을 통한 시크릿 배열의 안전하지 않은 문자열화 또는 로깅(`ZERO-SEC-004`)을 정밀 플래그합니다.
- **분산 추적 W3C TraceContext 및 Baggage 오염 상관 분석기 (`DistributedTraceAuditor`)**:
  OpenTelemetry Java SDK, Micrometer Tracing, Spring Cloud Sleuth 연동에 대한 정적 AST 및 분산 추적 구성을 감사합니다. 줄바꿈(`\r\n`), 콤마, 세미콜론 검증 없이 OpenTelemetry Baggage 또는 W3C TraceContext 헤더(`traceparent`/`tracestate`)에 사용자 입력을 직접 주입하는 헤더 분할 공격(`TRACE-SEC-001`), 길이 제한 없이 원시 요청 본문이나 동적 사용자 키를 Span 속성으로 기록하는 카디널리티 DoS(`TRACE-SEC-002`), Bearer 토큰, API 키, 비밀번호 등 민감 인증정보의 추적 Span 기록(`TRACE-SEC-003`), 신뢰할 수 없는 인그레스 엔드포인트에서의 미검증 traceparent 스푸핑(`TRACE-SEC-004`)을 정밀 탐지합니다.
- **엔터프라이즈 Kerberos / SPNEGO 티켓 재생 및 GSS-API 크리덴셜 감사기 (`KerberosGssAuditor`)**:
  Java GSS-API(`GSSContext`), JAAS `Krb5LoginModule`, Spring Security Kerberos 설정을 감사합니다. `krb5.conf` 내 재생 캐시 비활성화(`rcache=none`) 및 `GSSContext.acceptSecContext()`의 재생 검증 누락(`KERB-SEC-001`), SPNEGO 보안 컨텍스트 내 상호 인증 누락(`KERB-SEC-002`), S4U2Proxy 제약 없는 무제한 크리덴셜 위임(`requestCredDeleg(true)`)(`KERB-SEC-003`), `krb5.conf` 내 취약한 레거시 암호화 스위트(`des-cbc-md5`, `rc4-hmac`) 및 과도한 티켓 수명(> 24시간)(`KERB-SEC-004`)을 정밀 감사합니다.
- **Java Cryptography Architecture (JCA) 커스텀 프로바이더 등록 및 SPI 무결성 검증기 (`JcaProviderVerifier`)**:
  커스텀 `java.security.Provider` 등록, SPI 엔진 구현체(`CipherSpi`, `SignatureSpi`, `MacSpi`), `java.security` 프로퍼티를 감사합니다. 검증되지 않은 커스텀 프로바이더의 1순위 하이재킹 등록(`Security.insertProviderAt(provider, 1)`)(`JCA-SEC-001`), 런타임 JAR 코드 서명 및 CodeSource 인증서 검증 누락(`JCA-SEC-002`), `SignatureSpi` 또는 `CipherSpi` 내 `MessageDigest.isEqual()` 대신 취약한 `Arrays.equals()`를 사용하는 타이밍 부채널(`JCA-SEC-003`), `java.util.Random` 또는 정적 제로 상수를 사용하는 비보안 Nonce/IV 생성(`JCA-SEC-004`)을 정밀 탐지합니다.

- **제로 트러스트 SPIFFE/SPIRE 워크로드 신원 및 mTLS SAN 검증기 (`SpiffeWorkloadVerifier`)**:
  커스텀 X.509 `TrustManager` 구현체, `SSLParameters`, SPIFFE ID 워크로드 유효성 검사 루틴 및 SPIRE 에이전트/서버 구성 파일(`.conf`, `.yaml`)을 정적 감사합니다. mTLS 핸드셰이크 시 SPIFFE ID 검증 누락 및 와일드카드 SAN 무조건 수용(`SPIFFE-SEC-001`), SPIRE Workload API 유닉스 도메인 소켓을 통한 동적 회전 없는 정적 SVID 인증서 캐싱(`SPIFFE-SEC-002`), JWT-SVID Audience 검증 누락 및 서명 무결성 우회(`SPIFFE-SEC-003`), 워크로드 통신 실패 시 비암호화 일반 텍스트 전송으로의 비보안 폴백(`SPIFFE-SEC-004`)을 정밀 탐지합니다.
- **Netty Direct ByteBuf 오프힙 누수 및 실시간 메모리 프로파일러 (`NettyLeakDetector`)**:
  Netty 채널 파이프라인 핸들러, 참조 카운팅 라이프사이클 및 시스템 프로퍼티 구성을 감사합니다. `ChannelInboundHandler` 구현체에서 `ReferenceCountUtil.release()` 호출이나 `fireChannelRead()` 전달 없이 수신 `ByteBuf`를 유실하는 오프힙 누수(`NETTY-SEC-001`), 프로덕션 환경에서 누수 탐지 레벨을 끄거나 단순화하는 `-Dio.netty.leakDetection.level=DISABLED|SIMPLE` 설정(`NETTY-SEC-002`), 반복문 내부에서 풀링되지 않은 대용량 Direct ByteBuf를 무제한 할당하는 메모리 고갈(`NETTY-SEC-003`), 참조 카운트가 0이 된 버퍼의 재사용(Use-After-Free) 및 이중 해제(Double-Free)(`NETTY-SEC-004`)를 정밀 탐지합니다.
- **GraalVM Substrate VM Polyglot 게스트 스크립트 격리 감사기 (`PolyglotIsolationAuditor`)**:
  다국어 스크립트 런타임(JavaScript/TypeScript, Python, Ruby, WebAssembly) 환경의 GraalVM Polyglot `Context.Builder` 및 스크립트 실행 구성을 정밀 감사합니다. `HostAccess.ALL`을 통한 무제한 호스트 리플렉션 및 내부 클래스 임의 접근(`POLY-SEC-001`), 과도한 게스트 권한 부여(`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`)(`POLY-SEC-002`), 스크립트 실행 타임아웃, 명령문 수 제한 및 메모리 한계선 누락으로 인한 리소스 고갈 DoS(`POLY-SEC-003`), 게스트 스크립트 바인딩 컨텍스트에 고권한 Java 호스트 객체 직접 주입(`POLY-SEC-004`)을 정밀 탐지합니다.
- **Java 25 Ahead-of-Time (AOT) 캐시 및 클래스 사전 초기화 검증기 (`AotCacheVerifier`)**:
  Project Leyden CDS 및 Java 25 AOT 힙 아카이브와 정적 초기화 블록(`<clinit>`), 정적 필드, JVM 설정 옵션을 정밀 분석합니다. 네이티브 힙 아카이브에 영구 직렬화되는 가변 시크릿 및 API 인증정보(`AOT-SEC-001`), 부팅 시 동일한 의사난수 수열을 유발하는 비결정론적 시드/PRNG 사전 베이킹(`AOT-SEC-002`), 빌드 시점 호스트 환경 상태 캡처(`AOT-SEC-003`), 바이트코드 검증 비활성화(`-Xverify:none`, `-XX:-VerifyAOTCache`) 및 전역 쓰기 가능한 아카이브 경로(`AOT-SEC-004`)를 정밀 탐지합니다.
- **Jakarta REST & MicroProfile 리액티브 보안 스트림 검증기 (`ReactiveStreamVerifier`)**:
  Project Reactor(`Flux`/`Mono`), SmallRye Mutiny(`Multi`/`Uni`), RxJava 3(`Flowable`/`Observable`), Jakarta REST SSE 전반의 리액티브 스트리밍 파이프라인을 감사합니다. 배압 연산자 없는 무제한 SSE 스트림 DoS(`REAC-SEC-001`), 스케줄러 스레드 전환 시 보안 주체 컨텍스트 유실 및 테넌트 간 누수(`REAC-SEC-002`), 보안 예외를 삼켜버리는 비정상 복구 연산자(`REAC-SEC-003`), 상한선 없는 오염된 요청 본문 스트림 수집(`REAC-SEC-004`)을 정밀 탐지합니다.
- **하드웨어 보안 모듈(HSM) 및 SunPKCS11 네이티브 키 수명주기 감사기 (`HsmKeyAuditor`)**:
  SunPKCS11 구성 파일 및 Java/Kotlin 소스코드를 검사하여 AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM 등 클라우드 HSM 및 OASIS PKCS#11 v2.40/v3.0 연동의 보안을 감사합니다. 구성 파일 내 평문 PIN 및 슬롯 암호 노출(`HSM-SEC-001`), 동기화 없는 토큰 세션 핸들 공유 및 세션 누수(`HSM-SEC-002`), FIPS 140 비활성화 및 개인키 외부 추출 허용 속성(`CKA_EXTRACTABLE=true`, `CKA_SENSITIVE=false`)(`HSM-SEC-003`), 하드웨어 토큰 장애 시 소프트웨어 키스토어로의 자동 폴백(`HSM-SEC-004`)을 정밀 감사합니다.

- **AI/ML 딥러닝 모델 역직렬화 및 텐서 메모리 감사기 (`AimlModelAuditor`)**:
  Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java, PMML 모델 로딩 및 추론 파이프라인의 정적 및 매니페스트 보안을 전수 감사합니다. 암호화 SHA-256 해시 검증 없는 모델 가중치 로딩(`AIML-SEC-001`), 미검증 커스텀 연산자 DLL/SO 임의 네이티브 코드 실행(`AIML-SEC-002`), 도메인 허용목록 없는 원격 모델 저장소 SSRF 인제스천(`AIML-SEC-003`), 상한선 없는 텐서 차원 할당으로 인한 네이티브 메모리 고갈(`AIML-SEC-004`)을 정밀 탐지합니다.
- **포스트 퀀텀 암호화 (PQC) 및 NIST FIPS 203/204 마이그레이션 검증기 (`PqcValidator`)**:
  쇼어(Shor) 알고리즘으로 양자 컴퓨터에서 다항 시간 내 해독 가능한 고전 비대칭 공개키 암호화(RSA, ECDSA, ECDH, DSA)를 탐지(`PQC-SEC-001`)하고, NIST 최종 표준(FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA)으로의 마이그레이션을 지원합니다. 표준화 이전 드래프트 파라미터(`PQC-SEC-002`), TLS 핸드셰이크 내 하이브리드 Dual-KEM(`X25519MLKEM768`) 부재(`PQC-SEC-003`), 고전 암호로의 비보안 다운그레이드 협상 취약점(`PQC-SEC-004`)을 감사합니다.
- **공급망 SBOM VEX 그래프 및 지속적 의존성 방화벽 (`DependencyFirewall`)**:
  Maven `pom.xml` 및 Gradle 의존성 트리와 애플리케이션 정적 호출 그래프를 대조하여 Log4j `JndiLookup`, Spring4Shell, Fastjson 등 치명적 CVE의 취약 메서드가 실제 진입점에서 호출 가능한지 도달성을 분석(`FW-SEC-001`)합니다. 타이포스쿼팅 네임스페이스(`FW-SEC-002`), 비고정 동적 SNAPSHOT 의존성(`FW-SEC-003`), 일반 텍스트 HTTP 리포지토리 미러(`FW-SEC-004`)를 차단하며, 도달 불가 의존성에 대해 표준 VEX `code_not_reachable` 정당화 근거를 자동 보강합니다.
- **Java 21 Project Loom 가상 스레드 및 구조적 동시성 분석기 (`VirtualThreadAnalyzer`)**:
  Java 21+ Project Loom 애플리케이션을 정밀 정적 분석하여 synchronized 블록 내 캐리어 스레드 핀(Pinning) 위험(`LOOM-SEC-001`), 대규모 가상 스레드 생성 시 제한되지 않은 ThreadLocal 메모리 및 보안 컨텍스트 누수(`LOOM-SEC-002`), StructuredTaskScope 협력적 취소 및 타임아웃 결함(`LOOM-SEC-003`), 공유 가변 컬렉션 데이터 레이스 위험(`LOOM-SEC-004`)을 탐지합니다.
- **OpenRewrite 자율형 보안 레시피 러너 및 의미론적 리팩터링 (`RecipeRunner`)**:
  선언적 AST 변환 엔진을 통해 Jakarta EE 네임스페이스 전환(`javax.*`에서 `jakarta.*`), Spring Security 6 람다 DSL 및 requestMatchers 마이그레이션, 레거시 암호화(MD5/DES)를 최신 알고리즘(SHA-256/AES-GCM)으로 현대화, 파라미터화 로깅 및 OWASP XXE 안전 팩토리를 자동 적용합니다. 표준 .patch 유니파이드 diff 출력, 시뮬레이션 검증 및 안전한 인플레이스 수정을 지원합니다.
- **멀티 아키텍처 GraalVM 네이티브 이미지 및 JNI 메모리 안전성 검증기 (`NativeMemoryAuditor`)**:
  GraalVM 네이티브 이미지 설정(`reflect-config.json`, `jni-config.json`)의 민감한 JVM 내부 타입 노출(`GRAAL-SEC-001`), Java 22+ Panama Foreign Function & Memory (FFM) API의 무제한 메모리 재해석(`FFM-SEC-001`) 및 오프힙 댕글링 포인터 Use-After-Free 위험(`FFM-SEC-002`), 레거시 JNI 브릿지의 버퍼 경계 검증 누락(`JNI-SEC-001`)을 정밀 감사합니다.
- **암호화 VEX 증명 엔진 (`VexAttestation`)**:
  CycloneDX v1.5 BOM 및 SPDX v3.0 JSON-LD 표준 규격의 기계 판독형 취약점 활용성 교환(VEX) 문서를 생성합니다. 표준화된 분석 상태(`affected`, `not_affected`, `fixed`) 및 정당한 사유(`code_not_present`, `code_not_reachable`, `protected_at_perimeter`)를 기록하며, in-toto Statement v1.0 및 DSSE PAE(Pre-Authentication Encoding) 엔벨로프로 캡슐화한 뒤 Node.js 내장 `crypto` 모듈을 통해 Ed25519 또는 ECDSA P-256 비대칭키로 전자서명 및 무결성을 기계적으로 검증합니다.
- **WebAssembly (WASM) 샌드박스 런타임 정책 검증기 (`WasmPolicyAuditor`)**:
  `.wasm` 바이너리의 매직 넘버, 버전, LEB128 가변 바이트 정수, 섹션 구조를 저수준에서 직접 구문 분석합니다. 상한선 없는 선형 메모리 할당(`WASM-SEC-001`), 권한 없는 WASI 호스트 시스템 콜 호출(`WASM-SEC-002`), WASM 호스트 함수를 통한 JVM 리플렉션/JNI 탈출(`WASM-SEC-003`), SHA-256 검증 없는 바이트코드 로딩(`WASM-SEC-004`)을 정밀 탐지하며, 최소 권한 원칙에 기반한 WASI 샌드박스 정책 매니페스트(JSON/YAML)를 자동 합성합니다.
- **자율형 CI/CD PR 리뷰 봇 (`PrReviewer` & `PrDiffParser`)**:
  유니파이드 Git Diff를 해석하여 이번 PR에서 변경된 라인 번호와 헝크를 추출합니다. SAST/SCA 탐지 결과를 이번 PR에서 새롭게 도입된 취약점(Introduced)과 기존 코드베이스에 존재하던 베이스라인(Pre-existing)으로 명확히 분할 판별하며, GitHub Pull Request Review API 규격의 인라인 진단 주석과 `PatchGenerator` 연계 자동 패치 제안(`\`\`\`suggestion`)을 포함한 종합 리뷰 보고서를 출력합니다.
- **분산 CI 클라우드 캐시 (`DistributedCache`)**:
  대규모 CI 환경에서 중복 AST 파싱 및 오염 분석 비용을 제거합니다. 로컬 원자적 캐싱, Bearer 인증 지원 HTTP REST 엔드포인트, 외부 AWS SDK 없는 순수 네이티브 SigV4 서명 기반 AWS S3 및 Google Cloud Storage 어댑터를 지원합니다.
- **SAST 익스플로잇 검증 및 자동 PoC 합성기 (`PoCSynthesizer` & `ConstraintSolver`)**:
  오염 경로 상의 기호적 AST 분기 조건(문자열 접두/접미사, 길이 제한)을 해석하여 실제 취약점 검증에 필요한 자산을 합성합니다. 즉시 실행 가능한 `curl` 명령어, Python 검증 스크립트, JUnit 5 테스트 하네스를 생성하며 CVSS v3.1 Exploit Code Maturity 벡터를 계산합니다.
- **eBPF 런타임 커널 관측성 및 동적 정책 엔진 (`EbpfPolicyGenerator`)**:
  정적 SAST 탐지 결과를 Linux 커널 트레이스포인트(`execve`, `openat`, `connect`, `mprotect`)에 직결 매핑합니다. `bpftrace` 스크립트, Cilium Tetragon Kubernetes `TracingPolicy` 매니페스트, libbpf C 소스코드를 자동 생성하여 JVM 런타임의 시스템 콜 경계를 모니터링하고 제어합니다.
- **모던 Kotlin 1.9/2.0+ Pratt AST 파서 (`KotlinParser`)**:
  Kotlin 파일(`.kt`, `.kts`)을 네이티브로 파싱합니다. 클래스, 데이터 클래스, 실드 계층, 확장 함수, 람다, 세이프콜(`?.`), 엘비스 연산자(`?:`), when 표현식, 문자열 템플릿(`${...}`)을 완벽하게 해석하여 `TaintEngine`과 보안 규칙에서 바로 분석 가능한 AST 노드를 생성합니다.
- **안드로이드 매니페스트 및 모바일 보안 서브시스템 (`ManifestAuditor` & `AndroidSecurityRules`)**:
  `AndroidManifest.xml` 정적 분석을 통해 미보호 컴포넌트(`ANDROID-SEC-001`), App Links 소유권 미검증 딥링크(`ANDROID-SEC-002`), 위험한 런타임 플래그(`ANDROID-SEC-003`), 광범위한 ContentProvider 권한(`ANDROID-SEC-004`)을 감사합니다. 코드 레벨에서는 고위험 WebView 인터페이스(`ANDROID-SEC-005`), 전역 읽기 가능 스토리지(`ANDROID-SEC-006`), 변경 가능한 PendingIntent(`ANDROID-SEC-007`)를 정밀 탐지합니다.
- **클라우드 네이티브 마이크로서비스 크로스 오염 추적기 (`DistributedCallGraph`)**:
  Spring Cloud OpenFeign 인터페이스(`@FeignClient`), REST 엔드포인트(`@RestController`), gRPC Protobuf 스텁, 이벤트 기반 메시지 리스너/프로듀서(`@KafkaListener`, `@RabbitListener`, `kafkaTemplate.send()`)를 인덱싱하고 RPC 및 이벤트 버스 경계를 넘어 전파되는 원격 오염 흐름을 추적합니다(`DIST-SEC-001`).
- **동적 DAST 퍼징 시드 및 Jazzer 하네스 합성기 (`FuzzSeedGenerator`)**:
  정적 SAST 분석 결과를 동적 커버리지 유도 퍼징과 연결합니다. `fuzzerTestOneInput(FuzzedDataProvider data)`를 구현하는 즉시 실행 가능한 Jazzer Java 테스트 하네스, AFL++ / LibFuzzer 토큰 딕셔너리(`.dict`), 탐지된 취약점 싱크별 맞춤형 시드 바이트 파일을 자동 합성합니다.
- **분산 멀티스레드 워커 풀 (`WorkerPool`)**:
  Node.js 네이티브 `worker_threads`를 활용하여 복수 CPU 코어에 AST 구축 및 규칙 평가를 분산 실행합니다. 큐 역압 스로틀링, 작업 시간 초과 처리, 좀비 프로세스 방지 종료(`pool.terminate()`), 단일 스레드 자동 폴백을 완벽하게 지원합니다.
- **엔터프라이즈 모노레포 크로스 모듈 오염 그래프 (`MonorepoGraph`)**:
  Maven `<modules>` 및 Gradle `include` 멀티 모듈 구조를 자동 탐색하여 통합 크로스 모듈 호출 그래프를 구축하고, 웹 계층 컨트롤러에서 데이터 계층 위험 싱크로 이어지는 모듈 경계 횡단 오염 흐름(`SOURCE` -> `CROSS_MODULE_CALL` -> `SINK`)을 추적합니다.
- **실시간 보안 권고 스트림 및 암호화 오프라인 스냅샷 (`AdvisoryStream`)**:
  OSV v1 및 GHSA 취약점 피드를 수집하고, 망분리 폐쇄망 환경을 위한 SHA-256 무결성 검증 오프라인 스냅샷을 생성 및 복원하며, SCA 취약점에 최신 CVE 별칭과 보정된 CVSS v3.1 벡터를 주입합니다.
- **SARIF 베이스라인 트리아지 스토어 (`SuppressionStore`)**:
  규칙 ID, 파일 경로, SHA-256 `lineHash`를 결합하여 코드 수정 시에도 감사 예외 설정이 유실되지 않는 강건한 베이스라인 스토어를 유지하며, GitHub Code Scanning과 완벽하게 호환되는 OASIS SARIF v2.1.0 `suppressions` 객체를 출력합니다.

</details>

---

## 핵심 엔지니어링 역량

1. **외부 런타임 의존성 제로(Zero-Dependency)**: Node.js 내장 표준 라이브러리(`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`)만 사용합니다.
2. **Project Loom 가상 스레드 및 동시성 데이터 레이스 위험 분석기**: Java 21+ synchronized 블록의 캐리어 스레드 핀(`LOOM-SEC-001`), 무제한 ThreadLocal 메모리 누수(`LOOM-SEC-002`), StructuredTaskScope 취소 누락(`LOOM-SEC-003`), 공유 가변 상태 데이터 레이스(`LOOM-SEC-004`)를 감사합니다.
3. **OpenRewrite 자율형 선언적 보안 레시피 러너**: Jakarta EE(`javax.*` -> `jakarta.*`), Spring Security 6(람다 DSL), 레거시 암호화 현대화(MD5/DES -> SHA-256/AES-GCM), 파라미터화 로깅, OWASP XXE 안전 팩토리 리팩터링을 자동 실행합니다.
4. **GraalVM 네이티브 이미지 및 Panama FFM 메모리 안전성 검증기**: GraalVM 리플렉션 디스크립터 민감 정보 노출(`GRAAL-SEC-001`), Java 22+ Panama FFM 무제한 메모리 재해석(`FFM-SEC-001`) 및 Use-After-Free(`FFM-SEC-002`), JNI 버퍼 경계 미검증(`JNI-SEC-001`)을 감사합니다.
5. **암호화 VEX 증명 엔진**: CycloneDX v1.5 및 SPDX v3.0 규격을 준수하고 in-toto DSSE Ed25519/ECDSA 전자서명을 지원합니다.
6. **WebAssembly 샌드박스 정책 검증**: `.wasm` 바이너리 및 Java/Kotlin 호스트 AST를 전수 검사하고 최소 권한 WASI 정책을 합성합니다.
7. **자율형 CI/CD PR 리뷰 봇**: Git diff 변경 라인을 분석하여 신규 취약점을 판별하고 인라인 자동 패치 제안을 생성합니다.
8. **분산 CI 클라우드 캐시**: 로컬 파일시스템, HTTP REST, 무외부 의존성 AWS S3 / GCS SigV4 서명을 지원하여 CI 러너 간 캐시를 동기화합니다.
9. **자동화된 익스플로잇 검증 및 PoC 합성기**: AST 경로 조건을 해석하여 즉시 실행 가능한 curl, Python 스크립트, JUnit 5 테스트 하네스를 자동 생성합니다.
10. **Linux eBPF 관측성 및 Tetragon 보안 정책 엔진**: SAST 결과를 bpftrace 프로브, Cilium Tetragon Kubernetes TracingPolicy YAML, libbpf C 코드로 번역합니다.
11. **Java 및 Kotlin 듀얼 Pratt AST 파서**: Java 8~21+ 레코드, 패턴 매칭 및 Kotlin 1.9/2.0+ 확장 함수, 람다, 문자열 템플릿을 고속으로 구문 분석합니다.
12. **안드로이드 보안 및 매니페스트 감사 서브시스템**: `AndroidManifest.xml` 노출 컴포넌트, 딥링크, WebView 브릿지, 공용 스토리지, PendingIntent를 전수 감사합니다.
13. **클라우드 네이티브 마이크로서비스 분산 오염 추적**: OpenFeign, gRPC, Kafka/RabbitMQ 메시지 버스를 연결하여 서비스 경계를 넘는 분산 오염 흐름을 탐지합니다.
14. **동적 DAST 퍼징 코퍼스 및 Jazzer 하네스 합성**: SAST 탐지 결과에 맞춰 바로 실행 가능한 Jazzer 하네스, AFL++ 딕셔너리, 시드 바이트 파일을 자동 생성합니다.
15. **멀티스레드 워커 풀 스캐닝 엔진**: CPU 코어 수에 맞추어 AST 파싱과 규칙 평가를 병렬 처리하는 네이티브 워커 풀을 제공합니다.
16. **엔터프라이즈 모노레포 크로스 모듈 오염 그래프**: 모듈 간 경계를 넘어 호출되는 컨트롤러-싱크 데이터 흐름을 정밀 추적합니다.
17. **실시간 권고 스트림 및 오프라인 암호화 스냅샷**: OSV v1 및 GHSA 데이터를 수집하고 SHA-256 무결성이 검증된 오프라인 스냅샷으로 SCA 분석을 보강합니다.
18. **SARIF 베이스라인 트리아지 스토어**: SHA-256 라인 해시 기반 위치 드리프트 방어 및 만료일 추적을 지원하는 베이스라인 스토어를 제공합니다.
19. **정밀 프로시저 간 오염 흐름 분석**: 메서드 호출, 변수 재할당, `StringBuilder` 체인을 추적하고 정당한 새니타이저에 의한 무력화를 정확히 판별합니다.
20. **12개 내장 보안 규칙**: OWASP Top 10(2026 개정판) 및 주요 CWE 분류를 완벽히 커버하며 FIRST CVSS v3.1 벡터를 도출합니다.
21. **다중 매니페스트 SCA 엔진**: Maven `pom.xml` 재귀적 프로퍼티 치환 및 Gradle Groovy/Kotlin 매니페스트를 정확하게 파싱합니다.
22. **영구 SHA-256 증분 캐시**: 코드 수정이 없는 파일의 재파싱을 건너뛰어 대규모 엔터프라이즈 프로젝트에서 서브초 단위 스캔을 보장합니다.
23. **자동화된 보안 패치 생성기**: 취약점에 대한 보안 대안 코드를 Unified Diff(`.patch`)로 생성하거나 소스코드에 직접 인플레이스 패치합니다.
24. **Language Server Protocol (LSP v3.17) 데몬**: IntelliJ, VS Code, Eclipse 등의 IDE에 실시간 진단 및 퀵픽스를 제공합니다.
25. **엄격한 오탐(False Positive) 제로화**: 취약한 코드에서는 100% 탐지율을, 안전하게 처리된 코드에서는 0%의 오탐율을 입증했습니다.
26. **AI/ML 딥러닝 모델 역직렬화 및 텐서 메모리 감사**: Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java, PMML 모델 가중치 무결성 검증(`AIML-SEC-001`), 커스텀 연산자 DLL/SO 실행(`AIML-SEC-002`), 원격 모델 저장소 SSRF(`AIML-SEC-003`), 비제한 텐서 메모리 할당(`AIML-SEC-004`)을 감사합니다.
27. **포스트 퀀텀 암호화 (PQC) 및 NIST FIPS 마이그레이션 검증**: 쇼어 알고리즘에 취약한 고전 공개키 암호(RSA, ECDSA, ECDH)를 탐지(`PQC-SEC-001`)하고, 드래프트 파라미터(`PQC-SEC-002`), TLS 하이브리드 Dual-KEM(`X25519MLKEM768`) 부재(`PQC-SEC-003`), 양자 다운그레이드 위험(`PQC-SEC-004`)을 검증하여 FIPS 203/204 전환 계획을 자동 생성합니다.
28. **공급망 지속적 의존성 방화벽 및 VEX 도달성 분석**: 빌드 매니페스트 의존성과 정적 호출 그래프를 대조하여 치명적 CVE의 실제 실행 도달성을 판별(`FW-SEC-001`)하고, 타이포스쿼팅 네임스페이스(`FW-SEC-002`), 비고정 SNAPSHOT 의존성(`FW-SEC-003`), 평문 HTTP 리포지토리(`FW-SEC-004`)를 차단하며 도달 불가 컴포넌트에 대한 표준 VEX 정당화 근거를 자동 합성합니다.
29. **Java 25 Ahead-of-Time (AOT) 캐시 및 클래스 사전 초기화 검증기**: Project Leyden CDS / Java 25 AOT 힙 아카이브 및 정적 초기화 블록(`<clinit>`)의 가변 시크릿 영구 베이킹(`AOT-SEC-001`), PRNG 시드 사전 베이킹(`AOT-SEC-002`), 빌드 시점 호스트 상태 캡처(`AOT-SEC-003`), 비보안 Leyden 설정 및 아카이브 검증 생략(`AOT-SEC-004`)을 정밀 감사합니다.
30. **Jakarta REST & MicroProfile 리액티브 보안 스트림 검증기**: Project Reactor, SmallRye Mutiny, RxJava 3, Jakarta REST SSE 파이프라인의 무제한 SSE 스트림 DoS(`REAC-SEC-001`), 스레드 전환 시 보안 컨텍스트 유실 및 테넌트 누수(`REAC-SEC-002`), 보안 예외 무시 오류 삼킴(`REAC-SEC-003`), 인플라이트 리소스 가드 없는 오염된 스트림 수집(`REAC-SEC-004`)을 감사합니다.
31. **하드웨어 보안 모듈(HSM) 및 SunPKCS11 네이티브 키 수명주기 감사기**: Cloud HSM(AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM) 및 SunPKCS11 설정/코드의 평문 PIN 노출(`HSM-SEC-001`), 비보안 토큰 세션 처리(`HSM-SEC-002`), 개인키 추출 허용 속성(`CKA_EXTRACTABLE=true`, FIPS 비활성화)(`HSM-SEC-003`), 토큰 장애 시 소프트웨어 키스토어로의 비보안 폴백(`HSM-SEC-004`)을 감사합니다.
32. **제로 트러스트 SPIFFE/SPIRE 워크로드 신원 및 mTLS SAN 검증기**: 커스텀 X.509 TrustManager 및 SPIRE 구성 파일 내 SPIFFE ID 검증 누락(`SPIFFE-SEC-001`), Workload API 동적 소켓 회전 없는 정적 SVID 캐싱(`SPIFFE-SEC-002`), JWT-SVID Audience 우회(`SPIFFE-SEC-003`), 평문 전송 비보안 폴백(`SPIFFE-SEC-004`)을 정밀 감사합니다.
33. **Netty Direct ByteBuf 오프힙 누수 및 실시간 메모리 프로파일러**: Netty 채널 핸들러의 수신 ByteBuf 해제 누락(`NETTY-SEC-001`), 프로덕션 환경 내 비보안 누수 탐지 레벨(`NETTY-SEC-002`), 핫 루프 내 무제한 Direct ByteBuf 할당(`NETTY-SEC-003`), Use-After-Free 및 Double-Free 참조 카운팅 결함(`NETTY-SEC-004`)을 감사합니다.
34. **GraalVM Substrate VM Polyglot 게스트 스크립트 격리 감사기**: 다국어 Polyglot 컨텍스트의 HostAccess.ALL 기반 무제한 호스트 리플렉션(`POLY-SEC-001`), 과도한 게스트 시스템 권한(`allowAllAccess`, `allowNativeAccess` 등)(`POLY-SEC-002`), 리소스 한계선 및 타임아웃 부재(`POLY-SEC-003`), 고권한 Java 객체의 스크립트 바인딩 주입(`POLY-SEC-004`)을 정밀 감사합니다.
35. **분산 추적 W3C TraceContext 및 Baggage 오염 상관 분석기**: OpenTelemetry 및 W3C 분산 추적 전파 시 미이스케이프 Baggage 헤더 주입(`TRACE-SEC-001`), 비제한 Span 속성 메모리 DoS(`TRACE-SEC-002`), 민감 인증정보 및 PII의 Span 속성 유출(`TRACE-SEC-003`), 미검증 업스트림 Traceparent 스푸핑(`TRACE-SEC-004`)을 감사합니다.
36. **엔터프라이즈 Kerberos / SPNEGO 티켓 재생 및 GSS-API 크리덴셜 감사기**: Java GSS-API, JAAS, Spring Security Kerberos 환경의 재생 캐시 비활성화(`KERB-SEC-001`), SPNEGO 상호 인증 누락(`KERB-SEC-002`), 무제한 크리덴셜 위임(`KERB-SEC-003`), krb5.conf 내 취약 암호화 및 과도한 티켓 수명(`KERB-SEC-004`)을 감사합니다.
37. **Java Cryptography Architecture (JCA) 커스텀 프로바이더 등록 및 SPI 무결성 검증기**: 커스텀 Provider의 1순위 하이재킹 등록(`JCA-SEC-001`), 런타임 JAR 코드 서명 및 CodeSource 인증서 검증 누락(`JCA-SEC-002`), SPI 바이트 비교 타이밍 부채널(`JCA-SEC-003`), CipherSpi 내 비보안 Nonce/IV 생성(`JCA-SEC-004`)을 정밀 감사합니다.
38. **Java Flight Recorder (JFR) 커스텀 이벤트 및 민감 텔레메트리 누수 검증기**: OpenJDK JFR 커스텀 이벤트 발행자 및 `.jfc` 프로파일을 검사하여 민감 인증정보 및 PII 방출(`JFR-SEC-001`), 높은 처리량 하의 비제한 이벤트 버퍼 할당(`JFR-SEC-002`), 비인증 JMX 레코딩 트리거(`JFR-SEC-003`), 비보안 JFC 파일 경로(`JFR-SEC-004`)를 감사합니다.
39. **엔터프라이즈 OIDC / OAuth 2.1 상호 TLS 소유 증명(MTLS PoP) 및 DPoP 토큰 바인딩 감사기**: Spring Security OAuth2 및 Nimbus SDK 구현체에서 DPoP/MTLS 엔드포인트 토큰 바인딩 검증 누락(`OAUTH-SEC-001`), DPoP 증명 재생 취약점(`OAUTH-SEC-002`), 인가 코드 주입 및 비보안 PKCE(`OAUTH-SEC-003`), 비보안 클라이언트 자격 증명 전송(`OAUTH-SEC-004`)을 정밀 감사합니다.
40. **정적 시크릿 제로화 및 JVM 네이티브 힙 스캐빈징 보안 검증기**: 비밀번호 및 암호화 키에 대한 불변 `String` 사용(`ZERO-SEC-001`), `finally` 블록 내 `Arrays.fill(..., 0)` 제로화 누락(`ZERO-SEC-002`), 정적 시크릿 배열 지속성(`ZERO-SEC-003`), 안전하지 않은 문자열화 및 로깅 유출(`ZERO-SEC-004`)을 정밀 검증합니다.
41. **Bouncy Castle OpenPGP 서명 및 Detached Armor 암호화 검증기**: OpenPGP 서명 검증 시 서브키 만료/폐기 상태 검증 누락(`PGP-SEC-001`), 취약한 MD5/SHA-1 다이제스트(`PGP-SEC-002`), 가져온 키링의 마스터 키 지문 검증 누락(`PGP-SEC-003`), 비검증 아머드 ASCII 스트림 패킷 밀수(`PGP-SEC-004`)를 감사합니다.
42. **Java Native Interface (JNI) 경계 정제 및 원시 포인터 안전성 감사기**: Java 네이티브 메서드 및 C/C++ 브리지의 미검증 배열 오프셋/길이 산술(`JNI-SEC-001`), 크리티컬 버퍼 해제 누락 메모리 누수(`JNI-SEC-002`), 미검사 JNI 예외 상태(`JNI-SEC-003`), 신뢰할 수 없는 동적 라이브러리 로딩(`JNI-SEC-004`)을 감사합니다.
43. **Java Security Manager 지원 중단 및 현대적 SM-Free 아키텍처 검증기**: `System.setSecurityManager()` 및 `AccessController.doPrivileged()` 레거시 호출(`SM-MIG-001`), 커스텀 SecurityManager 관용적 우회(`SM-SEC-002`), 인프로세스 SM 의존의 구조적 결함(`SM-SEC-003`), OpenRewrite 현대화 레시피 합성(`SM-SEC-004`)을 감사합니다.
44. **Java HTTP/2 & HTTP/3 Rapid Reset 및 스트림 다중화 DoS 감사기**: Netty, Undertow, Jetty, Tomcat의 RST_STREAM 속도 제한 누락 Rapid Reset 취약점(CVE-2023-44487)(`H2-SEC-001`), 비제한 동시 스트림(`H2-SEC-002`), HPACK 압축 해제 메모리 폭탄(`H2-SEC-003`), CONTINUATION 프레임 플러드 공격(CVE-2024-27983)(`H2-SEC-004`)을 감사합니다.
45. **Jakarta JSON Processing (JSON-P) & JSON-B 무한 재귀 및 파서 폭탄 검증기**: 재귀 깊이 제한 없는 트리 순회 스택 고갈(`JSON-SEC-001`), StreamReadConstraints 부재 문서 크기 DoS(`JSON-SEC-002`), 안전하지 않은 다형성 기본 타이핑 RCE(`JSON-SEC-003`), BigDecimal/BigInteger 스케일 CPU 고갈(CVE-2022-21449)(`JSON-SEC-004`)을 감사합니다.
46. **AWS SDK v2 & Azure Identity 클라우드 크리덴셜 IMDSv1 SSRF 및 STS 세션 탈취 감사기**: IMDSv2 토큰 획득 없는 EC2 메타데이터 IP 조회 SSRF(`CLOUD-SEC-001`), AssumeRole 시 externalId 누락 혼동된 대리인 취약점(`CLOUD-SEC-002`), 단기 토큰의 정적 보관(`CLOUD-SEC-003`), 관용적 기본 크리덴셜 체인(`CLOUD-SEC-004`)을 감사합니다.
47. **Apache Pulsar & RabbitMQ AMQP 메시지 라우팅 및 DLQ 인젝션 감사기**: 메시지 구동 아키텍처 대상의 동적 라우팅 키 인젝션(`AMQP-SEC-001`), 미확인 데드 레터 큐(DLQ) 무한 포이즌 필 재전송 루프(`AMQP-SEC-002`), 멀티 테넌트 네임스페이스 내 종단간 페이로드 암호화/서명 누락(`AMQP-SEC-003`), 비인증 평문 브로커 엔드포인트 연결 폴백(`AMQP-SEC-004`)을 감사합니다.
48. **Java Cryptography Extension (JCE) 암호화 개인키 및 KeyStore PKCS#12 변조 검증기**: Java KeyStore(JKS, PKCS#12, BCFKS) 대상의 취약한 패스워드 기반 암호화(PBE) 알고리즘(`KEYSTORE-SEC-001`), null 패스워드로 로드된 PKCS#12 키스토어의 무결성 MAC 검증 누락(`KEYSTORE-SEC-002`), 생성자 파라미터 내 하드코딩된 키스토어 패스워드(`KEYSTORE-SEC-003`), 미해제/미제로화 `KeyStore.PasswordProtection` 인스턴스(`KEYSTORE-SEC-004`)를 감사합니다.
49. **gRPC Java & Protobuf 무한 메시지 재귀 및 리플렉션 서비스 거부(DoS) 검증기**: gRPC Java 서버, 클라이언트 스텁, Protobuf 런타임 대상의 비제한 최대 수신 메시지 크기 OOM DoS(`GRPC-SEC-001`), 프로덕션 프로파일 내 gRPC 서버 리플렉션 활성화(`GRPC-SEC-002`), RPC별 데드라인/타임아웃 컨텍스트 전파 누락(`GRPC-SEC-003`), 미검증 gRPC 메타데이터 헤더 인젝션(`GRPC-SEC-004`)을 감사합니다.
50. **Spring Boot Actuator & Micrometer Prometheus 메트릭 노출 및 힙 덤프 탈취 감사기**: Spring Boot Actuator `/actuator/heapdump` 비제한 노출(`ACTUATOR-SEC-001`), 공용 웹 인터페이스 상의 비인증 액추에이터 엔드포인트(`ACTUATOR-SEC-002`), 민감 환경 변수 및 configprops 유출(`ACTUATOR-SEC-003`), 미제한 사용자/IP 태그 기반 Prometheus 메트릭 카디널리티 폭발 DoS(`ACTUATOR-SEC-004`)를 감사합니다.
51. **Redis / Lettuce & Redisson 리액티브 분산 락 레이스 컨디션 및 커맨드 인젝션 검증기**: `eval()` 및 `execute()` 내 동적 문자열 연결 Redis 커맨드 인젝션(`REDIS-SEC-001`), Watchdog 자동 연장 누락 또는 finally 블록 없는 분산 락 TTL 만료 레이스 컨디션(`REDIS-SEC-002`), SSL 미적용 평문 연결(`REDIS-SEC-003`), 리액티브 파이프라인 무제한 키 스캔 버퍼 DoS(`REDIS-SEC-004`)를 감사합니다.
52. **Apache Dubbo & Hessian2 RPC 원격 코드 실행 및 역직렬화 필터 검증기**: JEP 290 및 `SerializableClassChecker` 역직렬화 화이트리스트 누락(`DUBBO-SEC-001`), 외부 IP에 노출된 비인증 QOS 및 텔넷 관리 인터페이스(`DUBBO-SEC-002`), 제네릭 서비스 동적 리플렉션 호출(`$invoke`) 취약점(`DUBBO-SEC-003`), 비인증 평문 ZooKeeper/Nacos 레지스트리 연결(`DUBBO-SEC-004`)을 감사합니다.
53. **HashiCorp Vault & Transit 시크릿 엔진 검증기**: Spring Cloud Vault 및 BetterCloud Vault 드라이버의 하드코딩된 루트 토큰(`VAULT-SEC-001`), 리스 갱신 리스너 누락(`VAULT-SEC-002`), 평문 트랜짓 로깅(`VAULT-SEC-003`), SSL 인증서 검증 비활성화(`VAULT-SEC-004`)를 감사합니다.
54. **Apache Cassandra & ScyllaDB CQL 인젝션 감사기**: DataStax Java 드라이버 및 Spring Data Cassandra의 `SimpleStatement` 내 CQL 인젝션(`CASS-SEC-001`), `ALLOW FILTERING` 전체 클러스터 스캔 DoS(`CASS-SEC-002`), 노드 간 TLS 누락(`CASS-SEC-003`), 비페이징 결과 집합 메모리 고갈(`CASS-SEC-004`)을 감사합니다.
55. **Apache Shiro & Spring Security 세션 하이재킹 검증기**: Apache Shiro 및 Spring Session의 하드코딩된 AES RememberMe 암호화 키(`SHIRO-SEC-001`), 세션 고정화 취약점(`SHIRO-SEC-002`), URL 경로 순회 우회(`SHIRO-SEC-003`), 쿠키 보안 플래그 누락(`SHIRO-SEC-004`)을 감사합니다.
56. **Netflix Eureka & Spring Cloud Consul 서비스 디스커버리 검증기**: 서비스 레지스트리 엔드포인트의 비인증 등록(`EUREKA-SEC-001`), mTLS 누락 평문 HTTP 하트비트(`EUREKA-SEC-002`), 인스턴스 메타데이터 인젝션 라우팅 변조(`EUREKA-SEC-003`), 미검증 DNS SRV 조회(`EUREKA-SEC-004`)를 감사합니다.
57. **Resilience4j & Hystrix 서킷 브레이커 폴백 감사기**: 서킷 브레이커 구성의 인가 우회 무음 폴백 예외 삼킴(`RESIL-SEC-001`), 무제한 벌크헤드 스레드 풀 큐 용량(`RESIL-SEC-002`), 메트릭 태그 내 동적 사용자 입력 주입(`RESIL-SEC-003`), 재시도 무작위 지터 누락(`RESIL-SEC-004`)을 감사합니다.
58. **Apache Velocity & FreeMarker 템플릿 샌드박싱 검증기**: 템플릿 엔진의 동적 평가를 통한 서버 측 템플릿 인젝션(SSTI)(`TEMPLATE-SEC-001`), 안전하지 않은 `TemplateClassResolver` 리플렉션 실행(`TEMPLATE-SEC-002`), 리소스 로더 경로 순회(`TEMPLATE-SEC-003`), 자동 이스케이프 비활성화(`TEMPLATE-SEC-004`)를 감사합니다.
59. **Apache Camel & Spring Integration 라우트 인젝션 감사기**: 엔터프라이즈 통합 플로우의 동적 수신자 목록(Recipient List) 라우트 인젝션(`CAMEL-SEC-001`), 라우팅 슬립 헤더 변조(`CAMEL-SEC-002`), 안전하지 않은 언마샬링 역직렬화(`CAMEL-SEC-003`), 평문 브로커 엔드포인트(`CAMEL-SEC-004`)를 감사합니다.
60. **Micronaut Security & Keycloak OIDC 토큰 검증기**: 토큰 리졸버 및 Keycloak 어댑터의 토큰 만료 클럭 스큐 우회(`OIDC-SEC-001`), JWS `'none'` 알고리즘 수용(`OIDC-SEC-002`), 비보안 리프레시 토큰 회전(`OIDC-SEC-003`), 과도하게 허용적인 콜백 CORS `allow-origin`(`OIDC-SEC-004`)을 감사합니다.
61. **Apache Solr & Elasticsearch Lucene 쿼리 인젝션 검증기**: 검색 클라이언트의 원시 Lucene 쿼리 인젝션(`SOLR-SEC-001`), 동적 Painless 스크립트 스코어 RCE(`SOLR-SEC-002`), 무제한 심층 페이징 메모리 DoS(`SOLR-SEC-003`), 평문 검색 클러스터 전송(`SOLR-SEC-004`)을 감사합니다.
62. **Temporal & Camunda BPMN 워크플로우 상태 변조 감사기**: 워크플로우 정의 및 실행 클라이언트의 동적 시그널/쿼리 인젝션(`WORKFLOW-SEC-001`), mTLS가 누락된 비인증 클러스터 전송(`WORKFLOW-SEC-002`), 무제한 히스토리 이벤트 카디널리티 루프 DoS(`WORKFLOW-SEC-003`), 신뢰할 수 없는 `DataConverter` 역직렬화(`WORKFLOW-SEC-004`)를 감사합니다.
63. **Apache Ignite & Hazelcast 인메모리 데이터 그리드(IMDG) 검증기**: 컴퓨트 그리드 및 분산 캐시의 비보안 피어 클래스 로딩 RCE(`IMDG-SEC-001`), 전송 중 TLS 암호화 누락(`IMDG-SEC-002`), 하드코딩된 클러스터 자격 증명(`IMDG-SEC-003`), 비인증 관리 콘솔 노출(`IMDG-SEC-004`)을 감사합니다.
64. **Neo4j & Apache TinkerPop Gremlin 그래프 쿼리 인젝션 감사기**: 그래프 데이터베이스 클라이언트의 원시 Cypher/Gremlin 쿼리 인젝션(`GRAPH-SEC-001`), 무제한 가변 길이 관계 탐색 깊이 DoS(`GRAPH-SEC-002`), Bolt 프로토콜 TLS 암호화 누락(`GRAPH-SEC-003`), 제한 없는 APOC 프로시저 호출(`GRAPH-SEC-004`)을 감사합니다.
65. **Apache Flink & Spark Streaming 상태 저장소 역직렬화 감사기**: 스트리밍 상태 백엔드의 비보안 범용/Kryo 직렬화(`STREAM-SEC-001`), 분산 스토리지 내 비암호화 상태 체크포인트 및 세이브포인트(`STREAM-SEC-002`), 미검증 상태 진화 및 스키마 마이그레이션 인젝션(`STREAM-SEC-003`), 무제한 RocksDB 네이티브 오프힙 메모리 소모 DoS(`STREAM-SEC-004`)를 감사합니다.
66. **MinIO & AWS S3 Java SDK 사전 서명 URL 유출 감사기**: S3 객체 스토리지 클라이언트의 과도한 사전 서명 URL 만료 수명(`S3-SEC-001`), 비보안 퍼블릭 Canned ACL 할당(`S3-SEC-002`), 서버 측 암호화(SSE) 강제 누락(`S3-SEC-003`), 미검증 객체 키 경로 순회(`S3-SEC-004`)를 감사합니다.
67. **Apache Pulsar & RabbitMQ 데드 레터 큐(DLQ) 포이즌 필 검증기**: 메시지 컨슈머의 포이즌 필 무한 재전송 루프(`QUEUE-SEC-001`), DLQ 보존 한계 누락 및 브로커 스토리지 고갈(`QUEUE-SEC-002`), 중복 제거 없는 메시지 재생 폭풍(`QUEUE-SEC-003`), 데드 레터 큐로의 비암호화 민감 페이로드 전달(`QUEUE-SEC-004`)을 감사합니다.
68. **Envoy & Spring Cloud Gateway 라우트 필터 및 헤더 스머글링 감사기**: Spring Cloud Gateway 라우트 및 Envoy Java 컨트롤 플레인 구성의 동적 라우트 URI 인젝션(`GATEWAY-SEC-001`), HTTP Hop-by-Hop 헤더 스머글링 및 미검증 `X-Forwarded-*` 전달(`GATEWAY-SEC-002`), `RequestRateLimiter` 필터 누락(`GATEWAY-SEC-003`), 와일드카드 CORS Origin 반사(`GATEWAY-SEC-004`)를 감사합니다.
69. **Quarkus & Helidon MicroProfile Fault Tolerance 검증기**: `@Fallback`, `@Bulkhead`, `@Retry`, `@CircuitBreaker` 구성의 폴백 대상 누락 및 원시 예외 유출(`FAULT-SEC-001`), 무제한 벌크헤드 큐(`FAULT-SEC-002`), 보안 메서드의 무한 재시도 또는 `abortOn` 누락(`FAULT-SEC-003`), 동적 서킷 브레이커 태그 카디널리티 인젝션(`FAULT-SEC-004`)을 감사합니다.
70. **Apache Geode & GemFire 분산 락 및 캐시 인젝션 감사기**: Geode/GemFire 쿼리, 관리 콘솔 및 분산 락의 원시 OQL 연결 인젝션(`GEODE-SEC-001`), 비인증 JMX 노출(`GEODE-SEC-002`), 클러스터/로케이터/서버 SSL/TLS 누락(`GEODE-SEC-003`), 무제한 분산 락 리스(`GEODE-SEC-004`)를 감사합니다.
71. **Apache Airflow & Dagster 오케스트레이션 감사기**: Apache Airflow Java SDK 및 Dagster 클라이언트의 동적 DAG 실행 설정 인젝션(`DAG-SEC-001`), 지원 종료 실험적 API 및 평문 인증 전송(`DAG-SEC-002`), XCom 역직렬화(`DAG-SEC-003`), 무제한 배치 DAG 트리거(`DAG-SEC-004`)를 감사합니다.
72. **Apache Druid & ClickHouse OLAP 쿼리 감사기**: Druid SQL 및 ClickHouse JDBC 드라이버의 동적 SQL 연결(`OLAP-SEC-001`), 비제한 벡터 배치 스캔(`OLAP-SEC-002`), 비인증 코디네이터 노출(`OLAP-SEC-003`), 평문 전송(`OLAP-SEC-004`)을 감사합니다.
73. **OpenSearch & Apache Lucene 토크나이저 보안 감사기**: 커스텀 Lucene/OpenSearch 토크나이저 및 플러그인의 다항식 ReDoS 패턴(`SEARCH-SEC-005`), 제약 없는 바이트 배열 버퍼 할당(`SEARCH-SEC-006`), Java Security Manager 플러그인 탈출(`SEARCH-SEC-007`), 비인증 클러스터 전송(`SEARCH-SEC-008`)을 감사합니다.
74. **Apache Pinpoint & SkyWalking APM 에이전트 계측 감사기**: `ByteBuddy` 및 `ClassFileTransformer` 계측의 부트스트랩 바이트코드 주입(`APM-SEC-001`), 미서명 에이전트 연결(`APM-SEC-002`), 마스킹되지 않은 트레이스 스팬 시크릿 노출(`APM-SEC-003`), 비인증 콜렉터 엔드포인트(`APM-SEC-004`)를 감사합니다.
75. **Presto & Trino 분산 쿼리 엔진 보안 검증기**: Trino/Presto `ClientSession` 및 JDBC 연동의 세션 프로퍼티 인젝션(`TRINO-SEC-001`), 동적 카탈로그 SQL 보간(`TRINO-SEC-002`), 비인증 코디네이터 HTTP 엔드포인트(`TRINO-SEC-003`), 비제한 쿼리 메모리 한도(`TRINO-SEC-004`)를 검증합니다.
76. **Eclipse Mosquitto & HiveMQ MQTT 클라이언트 브로커 보안 검증기**: Paho 및 HiveMQ Java MQTT 클라이언트와 브로커 설정의 동적 토픽 필터 인젝션(`MQTT-SEC-001`), 영구 세션 큐 고갈(`MQTT-SEC-002`), 평문 `tcp://` 1883 포트 브로커 연결(`MQTT-SEC-003`), 비인증 멀티 테넌트 메시지 페이로드(`MQTT-SEC-004`)를 검증합니다.

---

## 설치 및 CLI 사용법

### 독립 실행형 CLI 설치
```bash
# 리포지토리 복제
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore

# 전역 링크 (선택 사항)
npm link
```

### CLI 명령어 및 실행 예시

```bash
# 1. 표준 전체 프로젝트 SAST & SCA 스캔
node bin/cli.mjs ./src

# 2. 멀티스레드 워커 풀 병렬 스캔 및 증분 캐시 활성화
node bin/cli.mjs . --threads 8 --cache

# 3. 클라우드 네이티브 마이크로서비스 분산 오염 추적
node bin/cli.mjs . --microservices

# 4. 탐지된 취약점 대상 DAST 퍼징 코퍼스 및 Jazzer 하네스 자동 합성
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. 엔터프라이즈 모노레포 크로스 모듈 오염 분석
node bin/cli.mjs . --monorepo

# 6. 실시간 취약점 권고 스트림 보강 (오프라인 무결성 검증 포함)
node bin/cli.mjs . --advisory-file advisories.json

# 7. SARIF 베이스라인 트리아지 스토어를 적용한 스캔
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. 사유를 포함한 신규 예외 등록
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "사설 VPC 내부의 분석용 배치 쿼리"

# 9. 자동 보안 패치 Unified Diff 파일 생성
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. 소스코드 직접 인플레이스 보안 패치 적용
node bin/cli.mjs ./src --remediate

# 11. Stdio 기반 Language Server Protocol (LSP) 데몬 실행
node bin/cli.mjs --lsp

# 12. S3 / HTTP 연동 원격 CI 캐시 풀 & 푸시
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. 취약점 익스플로잇 PoC 및 검증 테스트 케이스 자동 합성
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. Linux eBPF 트레이스포인트 프로브 및 Tetragon 보안 정책 추출
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. 전자서명된 in-toto CycloneDX v1.5 VEX 증명서 출력
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. WebAssembly 샌드박스 런타임 검증 및 WASI 정책 합성
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. Git diff 대상 자율형 CI/CD PR 리뷰 봇 실행
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. Project Loom 가상 스레드 캐리어 스레드 핀 및 데이터 레이스 감사
node bin/cli.mjs ./src --audit-loom

# 19. OpenRewrite 보안 레시피 마이그레이션 실행 및 패치 파일 추출
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. GraalVM 리플렉션 설정, Panama FFM 및 JNI 메모리 안전성 감사
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. AI/ML 딥러닝 모델 로딩, 커스텀 연산자 및 텐서 메모리 감사
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. 포스트 퀀텀 암호화 준비도 감사 및 마이그레이션 계획서 생성
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. 공급망 지속적 의존성 방화벽 및 호출 도달성 분석 실행
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. Project Leyden AOT 캐시 사전 초기화 및 JVM 플래그 감사
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. Jakarta REST & MicroProfile 리액티브 스트림 및 SSE 엔드포인트 감사
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. 하드웨어 보안 모듈(HSM) SunPKCS11 설정 및 키 수명주기 감사
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. 제로 트러스트 SPIFFE/SPIRE 워크로드 신원 및 mTLS SAN 감사
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. Netty ByteBuf 참조 카운팅 및 오프힙 메모리 누수 감사
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. GraalVM Polyglot 게스트 스크립트 격리 및 샌드박스 권한 감사
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. OpenTelemetry 분산 추적 및 W3C baggage 전파 보안 감사
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. Kerberos GSS-API 상호 인증 및 티켓 재생 탐지 감사
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. Java Cryptography Architecture (JCA) 커스텀 프로바이더 무결성 감사
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. Java Flight Recorder (JFR) 커스텀 이벤트 및 .jfc 프로파일 감사
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. OAuth 2.1 / OIDC DPoP 소유 증명 및 MTLS 토큰 바인딩 감사
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. 정적 시크릿 제로화 및 메모리 위생 상태 감사
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json

# 36. Bouncy Castle OpenPGP 서명 및 키링 무결성 감사
node bin/cli.mjs ./src --audit-pgp --pgp-report pgp-report.json --pgp-keyring ./secring.gpg

# 37. Java Native Interface (JNI) 경계 및 원시 포인터 메모리 안전성 감사
node bin/cli.mjs ./src --audit-jni --jni-report jni-report.json

# 38. SecurityManager 사용 중단 감사 및 OpenRewrite 마이그레이션 레시피 생성
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. HTTP/2 Rapid Reset 및 스트림 다중화 설정 감사
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. Jakarta JSON 파싱 재귀 및 파서 폭탄 감사
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. Cloud SDK 크리덴셜 및 IMDSv1 SSRF 폴백 감사
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. GraphQL 쿼리 깊이 및 스키마 인트로스펙션 감사
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. R2DBC 리액티브 데이터베이스 SQLi 및 풀 고갈 감사
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. Zipkin & Jaeger B3 분산 추적 컨텍스트 감사
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. Apache Pulsar & RabbitMQ AMQP 메시지 라우팅 및 DLQ 포이즌 필 루프 감사
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. Java KeyStore (JKS/PKCS#12) 취약 PBE 알고리즘 및 변조 감사
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. gRPC 비제한 메시지 크기 및 프로덕션 서버 리플렉션 DoS 감사
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. Spring Boot Actuator 힙 덤프 및 메트릭 DoS 감사
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. Redis 분산 락 레이스 컨디션 및 커맨드 인젝션 감사
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. Apache Dubbo RPC 역직렬화 필터 및 노출된 QOS 감사
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. HashiCorp Vault 토큰 해지, 리스 갱신 및 트랜짓 시크릿 누출 감사
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. Apache Cassandra & ScyllaDB CQL 인젝션, ALLOW FILTERING 및 비페이징 스캔 감사
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. Apache Shiro & Spring Security 세션 고정화 및 RememberMe 역직렬화 감사
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. Netflix Eureka 및 Spring Cloud Consul 서비스 디스커버리 및 평문 엔드포인트 감사
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. Resilience4j 및 Hystrix 서킷 브레이커 폴백 예외 삼킴 및 스레드 풀 DoS 감사
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. Apache Velocity 및 FreeMarker 템플릿 인젝션(SSTI) 및 경로 순회 감사
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. Apache Camel & Spring Integration 동적 라우트 인젝션 및 헤더 변조 감사
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. Micronaut Security & Keycloak OIDC 토큰 재생 및 클럭 스큐 우회 감사
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. Apache Solr & Elasticsearch Lucene 쿼리 인젝션 및 스크립트 스코어 RCE 감사
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. Temporal & Camunda BPMN 워크플로우 시그널/쿼리 인젝션 및 전송 보안 감사
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. Apache Ignite & Hazelcast 피어 클래스 로딩 및 클러스터 TLS 감사
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. Neo4j & TinkerPop Gremlin Cypher/Gremlin 인젝션 및 탐색 폭탄 감사
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. Apache Flink & Spark Streaming 상태 역직렬화 및 체크포인트 감사
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. MinIO & AWS S3 사전 서명 URL 만료 및 객체 ACL 감사
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. Apache Pulsar & RabbitMQ DLQ 포이즌 필 재전송 및 재생 폭풍 감사
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. Envoy & Spring Cloud Gateway 동적 라우트, 헤더 스머글링 및 CORS 감사
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. MicroProfile Fault Tolerance 폴백, 벌크헤드 및 재시도 증폭 감사
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. Apache Geode & GemFire OQL 인젝션, JMX 노출, TLS 및 분산 락 감사
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. Apache Kafka Streams 스키마 오염, 평문 변경로그 및 무제한 상태 저장소 감사
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. Spring & Jakarta Batch SQL 인젝션, 무제한 skip/retry 및 크리덴셜 누출 감사
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. Apache Iceberg & Delta Lake 정적 크리덴셜, 경로 조작 및 OOM 스냅샷 스캔 감사
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. Apache Airflow & Dagster 동적 DAG 인젝션, XCom 역직렬화 및 스레드 풀 고갈 감사
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. Apache Druid & ClickHouse JDBC 동적 SQL 연결, 벡터 스캔 DoS 및 TLS 감사
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. OpenSearch & Lucene 커스텀 토크나이저 ReDoS, 바이트 버퍼 할당 및 샌드박스 탈출 감사
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. Apache Pinpoint & SkyWalking APM 바이트코드 계측, JAR 서명 및 스팬 텔레메트리 감사
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. Presto & Trino 세션 프로퍼티 인젝션, 카탈로그 SQL 보간 및 쿼리 메모리 한도 감사
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. Eclipse Mosquitto & HiveMQ MQTT 토픽 인젝션, 오프라인 세션 큐 및 브로커 TLS 감사
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## 프로그래밍 방식 API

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

// 1. 멀티스레드 비동기 병렬 스캔 (WorkerPool)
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
console.log(`스캔 완료: 소요 시간 ${asyncResult.scanTimeMs}ms, 탐지 건수 ${asyncResult.findings.length}개`);

// 2. 암호화 VEX 증명서 생성 및 검증 (CycloneDX & in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'my-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`VEX 전자서명 검증 상태: ${isVerified.valid}`);

// 3. WebAssembly (.wasm) 샌드박스 런타임 정책 검증
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. 자율형 CI/CD PR 리뷰 봇
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`PR 리뷰 판정: ${prReviewResult.event} (신규 도입: ${prReviewResult.introduced.length}개)`);

// 5. 분산 CI 캐시 동기화 (AWS S3 SigV4 또는 HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. 자동화된 익스플로잇 PoC 및 JUnit 5 테스트 하네스 합성
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. Linux eBPF bpftrace 프로브 및 Cilium Tetragon 정책 생성
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Java 21 Project Loom 가상 스레드 및 동시성 데이터 레이스 감사
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`가상 스레드 동시성 탐지 건수: ${loomFindings.length}개`);

// 9. OpenRewrite 의미론적 리팩터링 (Jakarta 마이그레이션, Spring 6, 최신 암호화)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`OpenRewrite 수정: ${rewriteOutcome.totalChanges}건 (${rewriteOutcome.filesModified}개 파일)`);

// 10. GraalVM 네이티브 이미지 및 Panama FFM 메모리 안전성 감사
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. AI/ML 딥러닝 모델 로딩 및 텐서 메모리 감사
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. 포스트 퀀텀 암호화 (PQC) 및 NIST FIPS 마이그레이션 검증
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. 공급망 지속적 의존성 방화벽 및 VEX 호출 도달성 분석
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`의존성 방화벽 판정: ${firewallOutcome.verdict} (도달 가능한 CVE: ${firewallOutcome.summary.reachableVulnerabilities}건)`);

// 14. Java 25 Ahead-of-Time (AOT) 캐시 및 클래스 사전 초기화 감사
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Jakarta REST & MicroProfile 리액티브 보안 스트림 검증
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. 하드웨어 보안 모듈(HSM) 및 SunPKCS11 네이티브 키 수명주기 감사
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. 제로 트러스트 SPIFFE/SPIRE 워크로드 신원 및 mTLS SAN 검증
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Netty ByteBuf 오프힙 누수 및 실시간 메모리 프로파일러 감사
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. GraalVM Substrate VM Polyglot 게스트 스크립트 격리 감사
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. 분산 추적 W3C TraceContext 및 Baggage 오염 감사
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. 엔터프라이즈 Kerberos / SPNEGO 재생 및 상호 인증 감사
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Java Cryptography Architecture (JCA) 커스텀 프로바이더 무결성 감사
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. Java Flight Recorder (JFR) 커스텀 이벤트 및 민감 텔레메트리 감사
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. OAuth 2.1 / OIDC DPoP 소유 증명 및 MTLS 토큰 바인딩 감사
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. 정적 시크릿 제로화 및 JVM 네이티브 힙 스캐빈징 감사
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Bouncy Castle OpenPGP 서명 및 키링 무결성 감사
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Java Native Interface (JNI) 경계 및 원시 포인터 안전성 감사
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Java Security Manager 지원 중단 및 SM-Free 마이그레이션
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');

// 29. Java HTTP/2 & HTTP/3 Rapid Reset 및 스트림 다중화 감사
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Jakarta JSON Processing 무한 재귀 및 파서 폭탄 감사
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Cloud SDK 크리덴셜 및 IMDSv1 SSRF 감사
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Apache Pulsar & RabbitMQ AMQP 메시지 라우팅 및 포이즌 필 DLQ 감사
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Java Cryptography Extension (JCE) KeyStore & PKCS#12 변조 감사
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. gRPC Java & Protobuf 무한 재귀 및 리플렉션 DoS 감사
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Spring Boot Actuator & Micrometer 메트릭 노출 감사
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Redis 분산 락 및 커맨드 인젝션 감사
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Apache Dubbo & Hessian2 역직렬화 필터 감사
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. HashiCorp Vault 토큰 해지 및 평문 누출 감사
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Cassandra & ScyllaDB CQL 인젝션 및 ALLOW FILTERING 감사
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Apache Shiro & Spring Security 세션 하이재킹 감사
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Netflix Eureka 및 Spring Cloud Consul 서비스 디스커버리 감사
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Resilience4j 및 Hystrix 서킷 브레이커 보안 감사
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Apache Velocity 및 FreeMarker 템플릿 보안 감사
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Apache Camel 및 Spring Integration 라우트 및 헤더 보안 감사
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Micronaut Security 및 Keycloak OIDC 토큰 검증
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Apache Solr 및 Elasticsearch Lucene 쿼리 인젝션 감사
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Envoy & Spring Cloud Gateway 라우트 및 헤더 스머글링 감사
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 48. MicroProfile Fault Tolerance 폴백, 벌크헤드 및 재시도 감사
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 49. Apache Geode & GemFire OQL 인젝션, JMX, TLS 및 분산 락 감사
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 50. Apache Pinpoint & SkyWalking APM 바이트코드 계측 및 텔레메트리 유출 감사
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 51. Presto & Trino 세션 프로퍼티 인젝션 및 쿼리 메모리 보안 감사
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 52. Eclipse Mosquitto & HiveMQ MQTT 클라이언트 토픽 인젝션 및 브로커 보안 감사
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');
```

---

## 검증 및 테스트 스위트

모든 알고리즘, AST 파서, 보안 규칙, 멀티스레드 워커 풀, 모노레포 분석기, 안드로이드 감사기, 분산 호출 그래프, 퍼징 생성기, 분산 캐시 엔진, PoC 합성기, eBPF 정책 생성기, VEX 증명서, WASM 샌드박스 검증기, Loom 가상 스레드 위험 분석기, OpenRewrite 레시피 리팩터러, GraalVM / Panama FFM 네이티브 메모리 안전성 검증기, AI/ML 모델 역직렬화 감사기, PQC NIST FIPS 마이그레이션 검증기, 공급망 의존성 방화벽, Project Leyden AOT 캐시 검증기, Jakarta 리액티브 스트림 검증기, HSM PKCS#11 키 감사기, 제로 트러스트 SPIFFE/SPIRE 워크로드 검증기, Netty ByteBuf 누수 탐지기, GraalVM 다국어 컨텍스트 격리 감사기, OpenTelemetry 분산 추적 감사기, Kerberos GSS-API 감사기, JCA 프로바이더 무결성 검증기, JFR 커스텀 이벤트 검증기, OAuth 2.1 DPoP 토큰 바인딩 감사기, 정적 시크릿 제로화 검증기, OpenPGP 암호화 검증기, JNI 경계 안전성 감사기, SecurityManager 지원 중단 검증기, HTTP/2 Rapid Reset 감사기, Jakarta JSON 파서 폭탄 검증기, Cloud SDK 크리덴셜 감사기, GraphQL 깊이 검증기, R2DBC 리액티브 SQL 감사기, B3 분산 추적 검사기, Apache Pulsar & RabbitMQ AMQP 메시지 라우팅 감사기, Java KeyStore PKCS#12 변조 검증기, gRPC Java 비제한 메시지 재귀 검증기, HashiCorp Vault 토큰 해지 및 트랜짓 누출 검증기, Apache Cassandra & ScyllaDB CQL 인젝션 감사기, Apache Shiro 세션 하이재킹 검증기, Netflix Eureka & Consul 서비스 디스커버리 변조 검증기, Resilience4j & Hystrix 서킷 브레이커 폴백 감사기, Apache Velocity & FreeMarker 템플릿 엔진 샌드박싱 검증기, Apache Camel & Spring Integration 동적 라우트 인젝션 감사기, Micronaut Security & Keycloak OIDC 토큰 검증기, Apache Solr & Elasticsearch Lucene 쿼리 인젝션 검증기, Temporal & Camunda BPMN 워크플로우 상태 변조 검증기, Apache Ignite & Hazelcast IMDG 원격 코드 실행 검증기, Neo4j & Apache TinkerPop Gremlin 그래프 쿼리 인젝션 검증기, Apache Flink & Spark Streaming 상태 저장소 역직렬화 검증기, MinIO & AWS S3 객체 ACL 검증기, Apache Pulsar & RabbitMQ DLQ 검증기, Envoy & Spring Cloud Gateway 감사기, MicroProfile Fault Tolerance 검증기, Apache Geode & GemFire 캐시 감사기, Apache Kafka Streams & Debezium CDC 감사기, Spring & Jakarta Batch 감사기, Apache Iceberg & Delta Lakehouse 감사기, Apache Airflow & Dagster DAG 감사기, Apache Druid & ClickHouse OLAP 감사기, OpenSearch & Lucene 토크나이저 감사기, Apache Pinpoint & SkyWalking APM 감사기, Presto & Trino 쿼리 엔진 검증기, 그리고 Eclipse Mosquitto & HiveMQ MQTT 클라이언트 검증기는 네이티브 Node.js 테스트 러너(`node:test`)를 통해 총 777개의 테스트에서 전수 검증됩니다:

```bash
npm test
```

검증 범위:
- Apache Pinpoint & SkyWalking APM 에이전트 바이트코드 계측 및 클래스 인젝션 감사기 (`ApmSecurityAuditor`, 미검증 ByteBuddy/`ClassFileTransformer` 부트스트랩 바이트코드 주입 `APM-SEC-001`, 연결된 Java 에이전트 JAR 암호화 서명 검증 누락 `APM-SEC-002`, 트레이스 스팬 내 비마스킹 HTTP 헤더 및 SQL 파라미터 노출 `APM-SEC-003`, 비인증 gRPC/REST 콜렉터 엔드포인트 `APM-SEC-004`).
- Presto & Trino 분산 쿼리 엔진 세션 프로퍼티 인젝션 및 카탈로그 우회 검증기 (`TrinoSecurityVerifier`, 카탈로그 인가를 우회하는 미검증 세션 프로퍼티 인젝션 `TRINO-SEC-001`, 원시 SQL 카탈로그/스키마 문자열 보간 `TRINO-SEC-002`, 비인증 네이티브 코디네이터 HTTP 엔드포인트 `TRINO-SEC-003`, 비제한 쿼리 메모리 디스크 스필 클러스터 OOM `TRINO-SEC-004`).
- Eclipse Mosquitto & HiveMQ MQTT 클라이언트 브로커 세션 하이재킹 및 페이로드 인젝션 검증기 (`MqttSecurityVerifier`, 미검증 동적 MQTT 토픽 필터 및 와일드카드 인젝션 `MQTT-SEC-001`, `cleanSession=false` 기반 영구 오프라인 큐 메모리 고갈 `MQTT-SEC-002`, 비암호화 평문 `tcp://` 1883 포트 브로커 연결 `MQTT-SEC-003`, 멀티 테넌트 브로커 내 페이로드 서명/인증 누락 `MQTT-SEC-004`).
- Apache Airflow & Dagster DAG 인젝션, Druid & ClickHouse OLAP SQL 연결, OpenSearch & Lucene 커스텀 토크나이저 ReDoS 감사기 (`DagSecurityAuditor`, `DAG-SEC-001`..`004`; `OlapSecurityAuditor`, `OLAP-SEC-001`..`004`; `TokenizerSecurityAuditor`, `SEARCH-SEC-005`..`008`).
- Envoy & Spring Cloud Gateway 라우트 필터 인젝션 및 헤더 스머글링 감사기 (`GatewaySecurityAuditor`, 동적 라우트 URI 및 Envoy 리라이트 인젝션 `GATEWAY-SEC-001`, HTTP Hop-by-Hop 헤더 스머글링 및 미검증 `X-Forwarded-*` `GATEWAY-SEC-002`, `RequestRateLimiter` 필터 누락 `GATEWAY-SEC-003`, 자격 증명 허용 와일드카드 CORS 및 Origin 반사 `GATEWAY-SEC-004`).
- Quarkus & Helidon MicroProfile Fault Tolerance 타임아웃 및 스레드 벌크헤드 누수 검증기 (`FaultToleranceVerifier`, `@Fallback` 대상 누락 및 원시 예외 유출 `FAULT-SEC-001`, 무제한 벌크헤드 대기 큐 `FAULT-SEC-002`, 무한 `@Retry` 루프 및 인증 메서드 `abortOn` 누락 `FAULT-SEC-003`, 동적 서킷 브레이커 및 텔레메트리 태그 카디널리티 인젝션 `FAULT-SEC-004`).
- Apache Geode & GemFire 분산 락 만료 및 캐시 인젝션 감사기 (`GeodeSecurityAuditor`, 원시 OQL 문자열 연결 인젝션 `GEODE-SEC-001`, 비인증 JMX 관리 노출 `GEODE-SEC-002`, 클러스터/로케이터/서버 SSL/TLS 암호화 누락 `GEODE-SEC-003`, 무제한 분산 락 리스 `GEODE-SEC-004`).
- Apache Flink & Spark Streaming 상태 저장소 역직렬화 및 체크포인트 변조 감사기 (`StreamSecurityAuditor`, 불안전한 Kryo/Java 직렬화 `STREAM-SEC-001`, 비암호화 체크포인트 `STREAM-SEC-002`, 스키마 마이그레이션 주입 `STREAM-SEC-003`, 비제한 RocksDB 메모리 DoS `STREAM-SEC-004`).
- MinIO & AWS S3 Java SDK 사전 서명 URL 유출 및 비보안 객체 ACL 감사기 (`S3SecurityAuditor`, 과도한 presigned 만료 `S3-SEC-001`, 공개 canned ACL `S3-SEC-002`, 서버사이드 암호화 누락 `S3-SEC-003`, 객체 키 경로 탐색 `S3-SEC-004`).
- Apache Pulsar & RabbitMQ 데드 레터 큐(DLQ) 포이즌 필 및 재생 폭풍 검증기 (`QueueSecurityVerifier`, 포이즌 필 무한 재전송 `QUEUE-SEC-001`, DLQ 보존 기한 누락 `QUEUE-SEC-002`, 재생 폭풍 중복 제거 부재 `QUEUE-SEC-003`, 평문 민감 페이로드 전송 `QUEUE-SEC-004`).
- Temporal & Camunda BPMN 워크플로우 상태 변조 및 시그널 인젝션 감사기 (`WorkflowSecurityAuditor`, 동적 시그널/쿼리 인젝션 `WORKFLOW-SEC-001`, 비인증 클러스터 전송 `WORKFLOW-SEC-002`, 무제한 히스토리 카디널리티 루프 DoS `WORKFLOW-SEC-003`, 신뢰할 수 없는 `DataConverter` 역직렬화 `WORKFLOW-SEC-004`).
- Apache Ignite & Hazelcast 인메모리 데이터 그리드(IMDG) 원격 코드 실행 및 평문 캐시 검증기 (`ImdgSecurityVerifier`, 비보안 피어 클래스 로딩 RCE `IMDG-SEC-001`, 전송 중 TLS 누락 `IMDG-SEC-002`, 하드코딩된 클러스터 자격 증명 `IMDG-SEC-003`, 비인증 관리 콘솔 `IMDG-SEC-004`).
- Neo4j & Apache TinkerPop Gremlin 그래프 쿼리 인젝션 및 탐색 폭탄 감사기 (`GraphSecurityAuditor`, 원시 Cypher 및 Gremlin 인젝션 `GRAPH-SEC-001`, 무제한 그래프 탐색 깊이 DoS `GRAPH-SEC-002`, Bolt TLS 암호화 누락 `GRAPH-SEC-003`, 무제한 APOC 프로시저 `GRAPH-SEC-004`).
- Apache Camel & Spring Integration 동적 엔드포인트 라우트 인젝션 및 헤더 변조 감사기 (`CamelSecurityAuditor`, 동적 라우트 인젝션 `CAMEL-SEC-001`, 라우팅 슬립 헤더 변조 `CAMEL-SEC-002`, 안전하지 않은 언마샬링 역직렬화 `CAMEL-SEC-003`, 평문 브로커 엔드포인트 `CAMEL-SEC-004`).
- Micronaut Security & Keycloak OIDC 토큰 탈취 및 재생 공격 검증기 (`OidcSecurityVerifier`, 토큰 만료 클럭 스큐 우회 `OIDC-SEC-001`, JWS 'none' 알고리즘 수용 `OIDC-SEC-002`, 비보안 리프레시 토큰 회전 `OIDC-SEC-003`, 과도하게 허용적인 콜백 CORS `allow-origin` `OIDC-SEC-004`).
- Apache Solr & Elasticsearch Lucene 쿼리 인젝션 및 스크립트 스코어 RCE 검증기 (`SearchSecurityVerifier`, 원시 Lucene 쿼리 구문 인젝션 `SOLR-SEC-001`, 동적 Painless 스크립트 스코어 RCE `SOLR-SEC-002`, 무제한 심층 페이징 메모리 DoS `SOLR-SEC-003`, 평문 검색 클러스터 전송 `SOLR-SEC-004`).
- Netflix Eureka & Spring Cloud Consul 서비스 디스커버리 레지스트리 변조 및 MitM 검증기 (`EurekaSecurityVerifier`, 비인증 서비스 레지스트리 `defaultZone` URL `EUREKA-SEC-001`, 평문 HTTP 하트비트 및 mTLS 누락 `EUREKA-SEC-002`, 인스턴스 메타데이터 인젝션 라우팅 변조 `EUREKA-SEC-003`, 캐시 포이즈닝에 취약한 미검증 DNS SRV 조회 `EUREKA-SEC-004`).
- Resilience4j & Hystrix 서킷 브레이커 폴백 인젝션 및 스레드 풀 고갈 감사기 (`ResilienceSecurityAuditor`, 인가를 우회하는 무음 폴백 예외 삼킴 `RESIL-SEC-001`, 무제한 벌크헤드 스레드 풀 큐 용량 `RESIL-SEC-002`, 서킷 브레이커 메트릭 태그 내 동적 사용자 입력 DoS `RESIL-SEC-003`, 썬더링 허드(Thundering Herd)를 유발하는 재시도 무작위 지터 누락 `RESIL-SEC-004`).
- Apache Velocity & FreeMarker 템플릿 엔진 샌드박싱 및 표현식 인젝션 검증기 (`TemplateSecurityVerifier`, 동적 평가를 통한 서버 측 템플릿 인젝션 `TEMPLATE-SEC-001`, 안전하지 않은 `TemplateClassResolver` 리플렉션 실행 `TEMPLATE-SEC-002`, 무제한 파일 리소스 로더 경로 순회 `TEMPLATE-SEC-003`, 영구 XSS를 유발하는 자동 이스케이프 정책 비활성화 `TEMPLATE-SEC-004`).
- HashiCorp Vault Java 드라이버 & Transit 시크릿 엔진 토큰 해지 및 평문 누출 검증기 (`VaultSecurityVerifier`, 하드코딩된 Vault 루트/관리자 토큰 `VAULT-SEC-001`, 리스 갱신 수명주기 리스너 누락 `VAULT-SEC-002`, 비암호화 평문 트랜짓 로깅 `VAULT-SEC-003`, SSL 검증 비활성화 `VAULT-SEC-004`).
- Apache Cassandra & ScyllaDB CQL 인젝션 및 무제한 파티션 키 범위 스캔 감사기 (`CassandraSecurityAuditor`, 구문 내 동적 CQL 인젝션 `CASS-SEC-001`, `ALLOW FILTERING` 전체 클러스터 스캔 `CASS-SEC-002`, 클라이언트-노드 TLS 누락 `CASS-SEC-003`, 비페이징 결과 집합 메모리 고갈 `CASS-SEC-004`).
- Apache Shiro & Spring Security 세션 하이재킹 및 RememberMe 역직렬화 검증기 (`ShiroSecurityVerifier`, 기본/하드코딩된 AES RememberMe 암호화 키 `SHIRO-SEC-001`, 세션 고정화 취약점 `SHIRO-SEC-002`, URL 경로 순회 우회 `SHIRO-SEC-003`, 비보안 쿠키 플래그 `SHIRO-SEC-004`).
- Spring Boot Actuator & Micrometer Prometheus 메트릭 노출 및 힙 덤프 탈취 감사기 (`ActuatorSecurityAuditor`, 비제한 힙 덤프 노출 `ACTUATOR-SEC-001`, 공용 인터페이스 비인증 엔드포인트 `ACTUATOR-SEC-002`, 환경 변수 유출 `ACTUATOR-SEC-003`, 메트릭 카디널리티 DoS `ACTUATOR-SEC-004`).
- Redis / Lettuce & Redisson 리액티브 분산 락 레이스 컨디션 및 커맨드 인젝션 검증기 (`RedisSecurityVerifier`, 동적 커맨드 인젝션 `REDIS-SEC-001`, 분산 락 만료 레이스 `REDIS-SEC-002`, SSL 미적용 평문 `REDIS-SEC-003`, 리액티브 버퍼 DoS `REDIS-SEC-004`).
- Apache Dubbo & Hessian2 RPC 원격 코드 실행 및 역직렬화 필터 검증기 (`DubboSecurityVerifier`, 역직렬화 필터 누락 `DUBBO-SEC-001`, 노출된 QOS 인터페이스 `DUBBO-SEC-002`, 제네릭 서비스 동적 리플렉션 `DUBBO-SEC-003`, 평문 레지스트리 `DUBBO-SEC-004`).
- Apache Pulsar & RabbitMQ AMQP 메시지 라우팅 및 포이즌 필 DLQ 인젝션 감사기 (`AmqpSecurityAuditor`, 동적 라우팅 키 인젝션 `AMQP-SEC-001`, 포이즌 필 DLQ 루프 `AMQP-SEC-002`, 암호화되지 않은 민감 메시지 페이로드 `AMQP-SEC-003`, 평문 브로커 연결 `AMQP-SEC-004`).
- Java KeyStore (JKS) & PKCS#12 암호화 시크릿 변조 검증기 (`KeystoreSecurityVerifier`, 레거시 취약 PBE/MD5 알고리즘 `KEYSTORE-SEC-001`, 레거시 JKS 파일 형식 변조 `KEYSTORE-SEC-002`, 하드코딩된 KeyStore 비밀번호 `KEYSTORE-SEC-003`, 미해제 PasswordProtection 힙 노출 `KEYSTORE-SEC-004`).
- gRPC Java & Protobuf 무한 재귀 및 프로덕션 리플렉션 서비스 거부(DoS) 검증기 (`GrpcSecurityVerifier`, 비제한 메시지 크기 DoS `GRPC-SEC-001`, 프로덕션 서버 리플렉션 `GRPC-SEC-002`, 채널 킵얼라이브/유휴 타임아웃 누락 `GRPC-SEC-003`, 인증 호출 자격증명 누락 `GRPC-SEC-004`).
- GraphQL 쿼리 깊이 및 스키마 인트로스펙션 감사기 (`GraphqlSecurityAuditor`, 비제한 쿼리 깊이 DoS `GQL-SEC-001`, 순환 스키마 프래그먼트 재귀 `GQL-SEC-002`, 프로덕션 스키마 인트로스펙션 누출 `GQL-SEC-003`, 비제한 배치 / 쿼리 다중화 `GQL-SEC-004`).
- R2DBC 리액티브 관계형 데이터베이스 SQL 인젝션 및 풀 고갈 감사기 (`R2dbcSecurityVerifier`, 리액티브 문자열 연결 SQL 쿼리 `R2DBC-SEC-001`, 비제한 리액티브 커넥션 풀 고갈 `R2DBC-SEC-002`, 문 취소 타임아웃 누락 `R2DBC-SEC-003`, 비암호화 연결 URL `R2DBC-SEC-004`).
- Zipkin & Jaeger B3 분산 추적 컨텍스트 인젝션 및 누출 검증기 (`B3TraceVerifier`, 미정제 B3 HTTP 헤더 인젝션 `B3-SEC-001`, 추적 샘플링 조작 DoS `B3-SEC-002`, B3 baggage 내 민감 자격증명 누출 `B3-SEC-003`, Zipkin/Jaeger 리포터 내 TLS 누락 `B3-SEC-004`).
- Java HTTP/2 & HTTP/3 Rapid Reset 및 스트림 다중화 DoS 감사기 (`Http2SecurityAuditor`, RST_STREAM Rapid Reset 플러드 `H2-SEC-001`, 비제한 동시 스트림 `H2-SEC-002`, HPACK 압축 해제 폭탄 `H2-SEC-003`, CONTINUATION 프레임 플러드 공격 `H2-SEC-004`).
- Jakarta JSON Processing (JSON-P) & JSON-B 무한 재귀 및 파서 폭탄 검증기 (`JsonParserAuditor`, 재귀 역직렬화 스택 고갈 `JSON-SEC-001`, StreamReadConstraints 누락 `JSON-SEC-002`, 다형성 기본 타이핑 RCE `JSON-SEC-003`, BigDecimal 스케일 CPU 고갈 `JSON-SEC-004`).
- AWS SDK v2 & Azure Identity 클라우드 크리덴셜 IMDSv1 SSRF 및 STS 세션 탈취 감사기 (`CloudCredentialAuditor`, EC2 IMDSv1 SSRF 폴백 `CLOUD-SEC-001`, AssumeRole 시 externalId 누락 `CLOUD-SEC-002`, 정적 임시 토큰 지속성 `CLOUD-SEC-003`, 관용적 기본 크리덴셜 체인 `CLOUD-SEC-004`).
- Bouncy Castle OpenPGP 서명 및 Detached Armor 암호화 검증기 (`OpenPgpVerifier`, 미검증 서브키 만료 및 폐기 상태 `PGP-SEC-001`, 취약 MD5/SHA-1 다이제스트 `PGP-SEC-002`, 키링 무결성 및 지문 검증 누락 `PGP-SEC-003`, 미검사 아머드 ASCII 스트림 밀수 `PGP-SEC-004`).
- Java Native Interface (JNI) 경계 정제 및 원시 포인터 안전성 감사기 (`JniBoundaryAuditor`, 네이티브 경계 내 미검증 배열 오프셋/길이 산술 `JNI-SEC-001`, JNI 크리티컬 버퍼 해제 누락 `JNI-SEC-002`, 반환 전 미검사 JNI 예외 상태 `JNI-SEC-003`, 신뢰할 수 없는 네이티브 공유 라이브러리 로딩 `JNI-SEC-004`).
- Java Security Manager 지원 중단 및 현대적 SM-Free 아키텍처 검증기 (`SecurityManagerAuditor`, 지원 중단된 Java Security Manager 및 AccessController 호출 `SM-MIG-001`, 커스텀 SecurityManager 내 권한 상승 및 허용적 우회 `SM-SEC-002`, OS 컨테이너 샌드박싱 없는 인프로세스 SecurityManager 의존 `SM-SEC-003`, 자동 합성된 OpenRewrite 현대화 레시피 생성 `SM-SEC-004`).
- Java Flight Recorder (JFR) 커스텀 이벤트 및 민감 텔레메트리 누수 검증기 (`JfrEventAuditor`, 민감 텔레메트리 유출 `JFR-SEC-001`, 비제한 이벤트 버퍼 DoS `JFR-SEC-002`, 비인증 JMX 레코딩 트리거 `JFR-SEC-003`, 비보안 JFC 프로파일 `JFR-SEC-004`).
- 엔터프라이즈 OIDC / OAuth 2.1 상호 TLS 소유 증명(MTLS PoP) 및 DPoP 토큰 바인딩 감사기 (`DpopMtlsAuditor`, 토큰 바인딩 누락 `OAUTH-SEC-001`, DPoP 증명 재생 취약점 `OAUTH-SEC-002`, 인가 코드 주입 및 비보안 PKCE `OAUTH-SEC-003`, 비보안 클라이언트 자격 증명 플로우 `OAUTH-SEC-004`).
- 정적 시크릿 제로화 및 JVM 네이티브 힙 스캐빈징 보안 검증기 (`SecretZeroizationVerifier`, 불변 String 시크릿 `ZERO-SEC-001`, finally 블록 내 Arrays.fill 제로화 누락 `ZERO-SEC-002`, 지속적 정적 시크릿 배열 `ZERO-SEC-003`, 시크릿 문자열화 유출 `ZERO-SEC-004`).
- 분산 추적 W3C TraceContext 및 Baggage 오염 상관 분석기 (`DistributedTraceAuditor`, 미이스케이프 Baggage 주입 `TRACE-SEC-001`, 비제한 Span 속성 메모리 DoS `TRACE-SEC-002`, 민감 인증정보 유출 `TRACE-SEC-003`, 미검증 Traceparent 스푸핑 `TRACE-SEC-004`).
- 엔터프라이즈 Kerberos / SPNEGO 티켓 재생 및 GSS-API 크리덴셜 감사기 (`KerberosGssAuditor`, 재생 캐시 비활성화 `KERB-SEC-001`, 상호 인증 누락 `KERB-SEC-002`, 무제한 크리덴셜 위임 `KERB-SEC-003`, krb5.conf 내 취약 암호화 및 과도한 티켓 수명 `KERB-SEC-004`).
- Java Cryptography Architecture (JCA) 커스텀 보안 프로바이더 무결성 검증기 (`JcaProviderVerifier`, 1순위 프로바이더 하이재킹 `JCA-SEC-001`, 런타임 JAR 코드 서명 / CodeSource 인증서 검증 누락 `JCA-SEC-002`, SPI 바이트 비교 타이밍 부채널 `JCA-SEC-003`, 비보안 IV/Nonce 생성 `JCA-SEC-004`).
- 제로 트러스트 SPIFFE/SPIRE 워크로드 신원 및 mTLS SAN 검증기 (`SpiffeWorkloadVerifier`, SPIFFE ID 검증 누락 `SPIFFE-SEC-001`, 정적 SVID 캐싱 및 동적 회전 부재 `SPIFFE-SEC-002`, JWT-SVID Audience 우회 `SPIFFE-SEC-003`, 일반 텍스트 전송 폴백 `SPIFFE-SEC-004`).
- Netty Direct ByteBuf 오프힙 누수 및 실시간 메모리 프로파일러 (`NettyLeakDetector`, 미해제 수신 ByteBuf 누수 `NETTY-SEC-001`, 프로덕션 환경 내 비보안 누수 탐지 레벨 `NETTY-SEC-002`, 핫 루프 내 무제한 Direct ByteBuf 할당 `NETTY-SEC-003`, Use-After-Free 및 Double-Free 참조 카운팅 결함 `NETTY-SEC-004`).
- GraalVM Substrate VM Polyglot 게스트 스크립트 격리 감사기 (`PolyglotIsolationAuditor`, HostAccess.ALL 기반 제한 없는 호스트 리플렉션 `POLY-SEC-001`, 과도한 게스트 시스템 권한 allowAllAccess/allowNativeAccess `POLY-SEC-002`, 리소스 한계선 및 타임아웃 부재 `POLY-SEC-003`, 고권한 Java 객체 바인딩 주입 `POLY-SEC-004`).
- Java 25 Ahead-of-Time (AOT) 캐시 및 사전 초기화 (`AotCacheVerifier`, 네이티브 힙 아카이브 내 가변 시크릿 영구 베이킹 `AOT-SEC-001`, PRNG 및 UUID 시드 사전 베이킹 `AOT-SEC-002`, 동적 런타임 호스트 상태 캡처 `AOT-SEC-003`, 비보안 Leyden AOT 캐시 설정 및 아카이브 검증 생략 `AOT-SEC-004`).
- Jakarta REST & MicroProfile 리액티브 보안 스트림 검증기 (`ReactiveStreamVerifier`, 무제한 리액티브 스트림 및 SSE 백압 DoS `REAC-SEC-001`, 스레드 전환 시 보안 컨텍스트 누수 `REAC-SEC-002`, 보안 예외 무시 오류 삼킴 `REAC-SEC-003`, 인플라이트 리소스 가드 없는 오염된 스트림 수집 `REAC-SEC-004`).
- 하드웨어 보안 모듈(HSM) 및 SunPKCS11 네이티브 키 수명주기 감사기 (`HsmKeyAuditor`, 구성 및 소스 내 평문 PIN 노출 `HSM-SEC-001`, 비보안 토큰 세션 처리 및 핸들 재사용 `HSM-SEC-002`, FIPS 모드 비활성화 및 비보안 키 속성 `HSM-SEC-003`, 토큰 장애 시 소프트웨어 키스토어 비보안 폴백 `HSM-SEC-004`).
- Java 21 Project Loom 가상 스레드 (`VirtualThreadAnalyzer`, synchronized 블록 내 캐리어 스레드 핀 `LOOM-SEC-001`, 무제한 `ThreadLocal` 컨텍스트 누수 `LOOM-SEC-002`, `StructuredTaskScope` 협력적 취소 결함 `LOOM-SEC-003`, 공유 가변 컬렉션 데이터 레이스 `LOOM-SEC-004`).
- OpenRewrite 자율형 보안 레시피 (`RecipeRunner`, `SECURITY_RECIPES`, Jakarta EE 네임스페이스 마이그레이션, Spring Security 6 람다 DSL, 암호화 현대화 MD5/DES에서 SHA-256/AES-GCM, 파라미터화 로깅, OWASP XXE 안전 팩토리, 시뮬레이션 Dry-Run 및 인플레이스 리팩터링).
- 네이티브 메모리 및 GraalVM 안전성 검증기 (`NativeMemoryAuditor`, GraalVM `reflect-config.json` 내부 타입 노출 `GRAAL-SEC-001`, Java 22+ Panama FFM 무제한 메모리 재해석 `FFM-SEC-001`, 오프힙 댕글링 포인터 Use-After-Free `FFM-SEC-002`, 레거시 JNI 무검증 버퍼 경계 노출 `JNI-SEC-001`).
- 암호화 VEX 증명 (`VexAttestation`, CycloneDX v1.5, SPDX v3.0 JSON-LD, in-toto v1.0 Statement, DSSE PAE, Ed25519 및 ECDSA P-256 서명/검증).
- WebAssembly 샌드박스 런타임 정책 검증 (`WasmPolicyAuditor`, LEB128 가변 바이트 정수 파싱, WASM 섹션 감사, 선형 메모리 상한선 검증, WASI 기능 격리 정책 합성).
- 자율형 CI/CD PR 리뷰 봇 (`PrReviewer`, `PrDiffParser`, `PrReviewEngine`, 신규 vs 기존 베이스라인 분할 판별, 인라인 GitHub 리뷰 코멘트 및 자동 패치 제안).
- 분산 CI 캐시 (`DistributedCache`, 원자적 `LocalCacheAdapter`, `HttpCacheAdapter`, 무외부 의존성 `S3CacheAdapter` AWS SigV4 HMAC-SHA256 연산).
- SAST 익스플로잇 검증 및 자동 PoC 합성기 (`PoCSynthesizer`, `ConstraintSolver`, curl 명령어, 원시 RFC 7230 HTTP 요청, Python 재현 스크립트, JUnit 5 테스트 하네스, CVSS v3.1 exploit maturity).
- Linux eBPF 런타임 커널 관측성 (`EbpfPolicyGenerator`, `SYSCALL_PROBES`, JVM 필터링 bpftrace 스크립트, Cilium Tetragon TracingPolicy CRD, libbpf C 코드).
- 렉서 토큰화 (유니코드 이스케이프, 텍스트 블록, 숫자 구분 기호, 어노테이션).
- Java 8-21+ Pratt AST 파서 (레코드, 봉인 클래스, 패턴 매칭 instanceof, try-with-resources, 람다).
- Kotlin 1.9/2.0+ AST 파서 (클래스, 오브젝트, 확장 함수, 람다, 문자열 템플릿, 컨텍스트 소프트 키워드).
- 안드로이드 매니페스트 정적 보안 분석기 (`ManifestAuditor`, 컴포넌트 노출, 딥링크 autoVerify, 플래그 감사).
- 안드로이드 AST 코드 보안 규칙 (`AndroidSecurityRules`, WebView 브릿지, 공용 스토리지, 변경 가능한 PendingIntent).
- 클라우드 네이티브 마이크로서비스 분산 추적기 및 분산 호출 그래프 (`MicroserviceTracer`, `DistributedCallGraph`, Feign, gRPC, Kafka).
- 동적 DAST 퍼징 시드 및 Jazzer 하네스 합성기 (`FuzzSeedGenerator`).
- 멀티스레드 워커 풀 (`WorkerPool`, `scan_worker.mjs`, 큐 제한, 오류 허용, 좀비 프로세스 방지).
- 엔터프라이즈 모노레포 크로스 모듈 오염 그래프 (`MonorepoGraph`, Maven `<modules>`, Gradle `include`, 모듈 간 데이터 흐름).
- 실시간 보안 권고 스트림 (`AdvisoryStream`, OSV v1 스키마, SHA-256 암호화 검증, 버전 구간 매칭).
- SARIF 베이스라인 트리아지 스토어 (`SuppressionStore`, SHA-256 lineHash 드리프트 방어, 만료일 관리).
- 프레임워크 분석 (Spring Boot, Quarkus RESTEasy, Micronaut HTTP 컨트롤러, CDI 빈 그래프).
- 프로시저 간 오염 데이터 흐름 엔진 (반환값 오염, StringBuilder 체인, 새니타이저 무력화).
- 역직렬화 가젯 체인 탐지 (Commons-Beanutils, ROME, Groovy).
- 12개 취약한 테스트 픽스처 (100% 진양성 탐지율).
- 12개 안전한 테스트 픽스처 (0% 오탐율).
- 자동 보안 패치 생성기 (SQLi, SpEL, XXE, 취약한 암호화 알고리즘).
- Language Server Protocol 데몬 생명주기, 실시간 진단 및 퀵픽스.
- FIRST CVSS v3.1 수학 공식 완벽 준수.
- 다중 매니페스트 SCA 파싱 (`pom.xml` 재귀적 프로퍼티, `build.gradle`, `gradle.lockfile`).

---

## 라이선스

MIT © 2026 WebSec-Nexus / Matteo Valenti. 라이선스 전문은 [LICENSE](./LICENSE-MIT)를 참고하십시오.
