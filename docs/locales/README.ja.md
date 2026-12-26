# java-vulncore (日本語ドキュメント)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore** は、Java 8〜21+ および Kotlin 1.9/2.0+ を対象とした、外部ランタイム依存ゼロ（Zero-Dependency）かつ純粋なESMアーキテクチャで構築されたエンタープライズグレードの静的アプリケーションセキュリティテスト（SAST）およびソフトウェア構成分析（SCA）監査エンジンです。第一原理（First-Principles）に基づき独自設計されたPratt構文解析パーサーを搭載し、Apache Pinpoint & SkyWalking APM Java エージェントの動的バイトコード計装・JAR署名検証・スパンシークレットマスキングおよびコレクタ通信監査（`APM-SEC-001`〜`APM-SEC-004`）、Presto & Trino 分散クエリセッションプロパティインジェクション・カタログSQL補間・コーディネータ認証およびクエリメモリOOM検証（`TRINO-SEC-001`〜`TRINO-SEC-004`）、Eclipse Mosquitto & HiveMQ MQTT 動的トピックフィルタインジェクション・永続オフラインキュー枯渇・平文ブローカーURIおよびペイロード認証検証（`MQTT-SEC-001`〜`MQTT-SEC-004`）、Apache Airflow & Dagster 動的DAGインジェクションおよびリモート実行監査（`DAG-SEC-001`〜`DAG-SEC-004`）、Apache Druid & ClickHouse JDBC 動的SQL連結およびベクトルスキャンメモリDoS監査（`OLAP-SEC-001`〜`OLAP-SEC-004`）、OpenSearch & Apache Lucene カスタムトクナイザーサンドボックス化および正規表現ReDoS監査（`SEARCH-SEC-005`〜`SEARCH-SEC-008`）、Apache Kafka Streams & Debezium CDC スキーマレジストリ汚染および Avro リフレクションデシリアライズ監査（`KAFKA-SEC-001`〜`KAFKA-SEC-004`）、Spring & Jakarta Batch (JSR 352) ジョブパラメータ SQL インジェクション、非制限 skip/retry およびクレデンシャル永続化監査（`BATCH-SEC-001`〜`BATCH-SEC-004`）、Apache Iceberg & Delta Lake JVM テーブルフォーマットのクラウドクレデンシャルベンディングおよびパーティションパストラバーサル監査（`LAKE-SEC-001`〜`LAKE-SEC-004`）、Envoy & Spring Cloud Gateway ルートフィルターインジェクションおよびヘッダースマグリング監査（`GATEWAY-SEC-001`〜`GATEWAY-SEC-004`）、Quarkus & Helidon MicroProfile Fault Tolerance タイムアウト・フォールバック漏洩・バルクヘッド検証（`FAULT-SEC-001`〜`FAULT-SEC-004`）、Apache Geode & GemFire 分散ロックリース期限切れおよび OQL キャッシュインジェクション監査（`GEODE-SEC-001`〜`GEODE-SEC-004`）、Apache Flink & Spark Streaming ステートストアデシリアライズおよびチェックポイント改ざん監査（`STREAM-SEC-001`〜`STREAM-SEC-004`）、MinIO & AWS S3 Java SDK 署名付きURL流出および不安全なオブジェクトACL監査（`S3-SEC-001`〜`S3-SEC-004`）、Apache Pulsar & RabbitMQ デッドレターキュー（DLQ）ポイズンピルおよびリプレイストーム検証（`QUEUE-SEC-001`〜`QUEUE-SEC-004`）、Temporal & Camunda BPMN ワークフロー状態改ざんおよびシグナルインジェクション監査（`WORKFLOW-SEC-001`〜`WORKFLOW-SEC-004`）、Apache Ignite & Hazelcast インメモリデータグリッド（IMDG）リモートコード実行および平文キャッシュ検証（`IMDG-SEC-001`〜`IMDG-SEC-004`）、Neo4j & Apache TinkerPop Gremlin グラフクエリインジェクションおよびトラバーサル爆弾監査（`GRAPH-SEC-001`〜`GRAPH-SEC-004`）、Apache Camel & Spring Integration 動的ルートインジェクションおよびヘッダー改ざん監査（`CAMEL-SEC-001`〜`CAMEL-SEC-004`）、Micronaut Security & Keycloak OIDC トークン流出およびリプレイ攻撃検証（`OIDC-SEC-001`〜`OIDC-SEC-004`）、Apache Solr & Elasticsearch Lucene クエリインジェクションおよびスクリプトスコア RCE 検証（`SOLR-SEC-001`〜`SOLR-SEC-004`）、Netflix Eureka & Spring Cloud Consul サービスディスカバリレジストリ改ざんおよび中間者攻撃（MitM）検証（`EUREKA-SEC-001`〜`EUREKA-SEC-004`）、Resilience4j & Hystrix サーキットブレーカーフォールバック注入およびスレッドプール枯渇監査（`RESIL-SEC-001`〜`RESIL-SEC-004`）、Apache Velocity & FreeMarker テンプレートエンジンサンドボックス化および式インジェクション検証（`TEMPLATE-SEC-001`〜`TEMPLATE-SEC-004`）、HashiCorp Vault Java ドライバーおよび Transit シークレットエンジンのトークン失効・平文漏洩検証（`VAULT-SEC-001`〜`VAULT-SEC-004`）、Apache Cassandra & ScyllaDB CQL インジェクションおよび非制限パーティションキースキャン監査（`CASS-SEC-001`〜`CASS-SEC-004`）、Apache Shiro & Spring Security セッションハイジャックおよび RememberMe デシリアライズ検証（`SHIRO-SEC-001`〜`SHIRO-SEC-004`）、Apache Pulsar & RabbitMQ AMQP メッセージルーティングおよびデッドレターキュー注入監査（`AMQP-SEC-001`〜`AMQP-SEC-004`）、Java Cryptography Extension (JCE) KeyStore & PKCS#12 改ざん検証（`KEYSTORE-SEC-001`〜`KEYSTORE-SEC-004`）、gRPC Java & Protobuf 無限メッセージ再帰およびリフレクション DoS 検証（`GRPC-SEC-001`〜`GRPC-SEC-004`）、Spring Boot Actuator & Micrometer Prometheus メトリクス公開およびヒープダンプ流出監査（`ACTUATOR-SEC-001`〜`ACTUATOR-SEC-004`）、Redis / Lettuce & Redisson リアクティブ分散ロック競合状態およびコマンドインジェクション検証（`REDIS-SEC-001`〜`REDIS-SEC-004`）、Apache Dubbo & Hessian2 RPC リモートコード実行およびシリアライズフィルタ検証（`DUBBO-SEC-001`〜`DUBBO-SEC-004`）、GraphQL Java & Netflix DGS クエリ深度およびスキーマイントロスペクションディレクティブインジェクション監査（`GRAPHQL-SEC-001`〜`GRAPHQL-SEC-004`）、Spring Data R2DBC & リアクティブ関係データベース SQL インジェクションおよびコネクションプール枯渇検証（`R2DBC-SEC-001`〜`R2DBC-SEC-004`）、OpenZipkin Brave & Jaeger B3 マルチヘッダートレースコンテキストインジェクションおよび分散ログスマグリング検証（`B3-SEC-001`〜`B3-SEC-004`）、Java HTTP/2 & HTTP/3 Rapid Reset（CVE-2023-44487）およびストリーム多重化 DoS 監査（`H2-SEC-001`〜`H2-SEC-004`）、Jakarta JSON Processing (JSON-P) & JSON-B 無限再帰およびパーサー爆弾検証（`JSON-SEC-001`〜`JSON-SEC-004`）、AWS SDK v2 & Azure Identity クラウド認証情報 IMDSv1 SSRF および STS セッションハイジャック監査（`CLOUD-SEC-001`〜`CLOUD-SEC-004`）、Bouncy Castle OpenPGP 署名および Detached Armor 暗号検証（`PGP-SEC-001`〜`PGP-SEC-004`）、Java Native Interface (JNI) 境界サニタイズおよび生ポインタ安全性監査（`JNI-SEC-001`〜`JNI-SEC-004`）、Java Security Manager 非推奨化およびモダン SM-Free アーキテクチャ検証（`SM-MIG-001`〜`SM-SEC-004`）、OpenJDK Java Flight Recorder (JFR) カスタムイベントおよび機密テレメトリ漏洩検証器（`JFR-SEC-001`〜`JFR-SEC-004`）、エンタープライズ OIDC / OAuth 2.1 相互TLS所持証明 (MTLS PoP) および DPoP トークンバインディング監査器（`OAUTH-SEC-001`〜`OAUTH-SEC-004`）、静的シークレットゼロ化 (Zeroization) および JVM ネイティブヒープスカベンジングセキュリティ検証器（`ZERO-SEC-001`〜`ZERO-SEC-004`）、OpenTelemetry & W3C 分散トレース TraceContext および Baggage 汚染相関分析器（`TRACE-SEC-001`〜`TRACE-SEC-004`）、エンタープライズ Kerberos / SPNEGO チケットリプレイおよび GSS-API セキュリティ検証器（`KERB-SEC-001`〜`KERB-SEC-004`）、Java Cryptography Architecture (JCA) カスタムセキュリティプロバイダー登録および SPI 完全性監査器（`JCA-SEC-001`〜`JCA-SEC-004`）、ゼロトラスト SPIFFE/SPIRE ワークロードID & mTLS SAN 検証器（`SPIFFE-SEC-001`〜`SPIFFE-SEC-004`）、Netty Direct ByteBuf オフヒープメモリリーク検出器 & リアルタイムプロファイラー（`NETTY-SEC-001`〜`NETTY-SEC-004`）、GraalVM Substrate VM Polyglot ゲストスクリプト隔離監査器（`POLY-SEC-001`〜`POLY-SEC-004`）、Java 25 Ahead-of-Time (AOT) キャッシュおよびクラス事前初期化監査（`AOT-SEC-001`〜`AOT-SEC-004`）、Jakarta REST & MicroProfile リアクティブセキュリティストリーム検証器（`REAC-SEC-001`〜`REAC-SEC-004`）、ハードウェアセキュリティモジュール (HSM) および SunPKCS11 ネイティブ鍵ライフサイクル監査器（`HSM-SEC-001`〜`HSM-SEC-004`）、AI/ML 深層学習モデルデシリアライズおよびテンソルメモリ監査（`AIML-SEC-001`〜`AIML-SEC-004`）、ポスト量子暗号（PQC）および NIST FIPS 203/204/205 移行検証器（`PQC-SEC-001`〜`PQC-SEC-004`）、サプライチェーン SBOM 到達性解析および継続的依存関係ファイアウォール（`FW-SEC-001`〜`FW-SEC-004`）、Java 21 Project Loom 仮想スレッドおよび構造化並行性（Structured Concurrency）データ競合ハザード解析（`LOOM-SEC-001`〜`LOOM-SEC-004`）、OpenRewrite 自律型宣言的セキュリティレシピ移行（Jakarta EE名前空間、Spring Security 6、暗号近代化、パラメータ化ロギング、OWASP XXE）、マルチアーキテクチャ GraalVM ネイティブイメージ記述子検査および Java 22+ Panama Foreign Function & Memory (FFM) / JNI メモリ安全性検証器、CycloneDX v1.5およびSPDX v3.0形式の脆弱性悪用可能性交換（VEX）証明書生成とin-toto DSSE Ed25519/ECDSA P-256暗号署名、WebAssembly (.wasm) サンドボックス実行時ポリシー検証と最小権限WASI機能隔離、インラインAST診断および自動修正提案を備えた自律型CI/CD Pull Requestレビューボット、高性能マルチスレッドワーカープール、エンタープライズモノレポ対応のモジュール間テイントグラフ、クラウドネイティブマイクロサービス分散テイント追跡（OpenFeign, gRPC, Kafka, RabbitMQ）、Android Manifestおよびモバイルコンポーネントセキュリティ監査、動的DASTファジングシードおよびJazzerハーネス生成器、AWS S3 / GCS SigV4対応の分散CIキャッシュ、SASTエクスプロイト検証およびPoC自動合成器（curl, Python, JUnit 5）、eBPF Linuxカーネル観測性およびCilium Tetragon動的ポリシーエンジン、SHA-256オフライン暗号化スナップショット付きリアルタイムOSVアドバイザリストリーム、行ずれ耐性を持つSARIFベースライン抑制トリアージストア、Spring MVC・Jakarta EE・Quarkus・Micronaut をカバーする手続き間テイント伝播解析、ネイティブLanguage Server Protocol（LSP v3.17）デーモン、自動修復パッチ生成機能を備えています。

```
[Node.js >= 18.0.0]  [外部依存ゼロ (Zero-Dependency)]  [OWASP Top 10 (2026準拠)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[Flink & Spark ストリーミング]  [MinIO & AWS S3 ストレージ]  [Pulsar & RabbitMQ DLQ]
[Temporal & Camunda ワークフロー]  [Ignite & Hazelcast IMDG]  [Neo4j & Gremlin グラフ]
[Apache Camel ルート＆ヘッダー監査]  [Micronaut & Keycloak OIDC]  [Solr & ES クエリインジェクション]
[Netflix Eureka & Consul検証機能]  [Resilience4jサーキットブレーカー]  [Velocity & FreeMarker SSTI]
[HashiCorp Vault & Transit 検証]  [Cassandra CQL & スキャン監査]  [Apache Shiro & セッション監査]
[AMQP & Pulsar メッセージルーティング]  [KeyStore PKCS#12 検証器]  [gRPC DoS 監査器]
[Spring Actuator & Micrometer]  [Redis ロック競合 & インジェクション]  [Dubbo RPC デシリアライズ]
[GraphQL クエリ深度監査器]  [R2DBC リアクティブ SQLi 検証器]  [Zipkin & Jaeger B3 トレース]
[HTTP/2 Rapid Reset 監査器]  [Jakarta JSON パーサー爆弾]  [Cloud SDK IMDSv1 SSRF]
[OpenPGP 暗号検証器]  [JNI 境界安全性]  [SecurityManager 移行]
[JFR テレメトリ漏洩検証器]  [OAuth 2.1 DPoP & MTLS]  [シークレットゼロ化検証器]
[W3C 分散トレーシング]  [Kerberos SPNEGO 再生防止]  [JCA プロバイダー完全性]
[Zero-Trust SPIFFE/SPIRE]  [Netty ByteBuf リーク検出器]  [GraalVM Polyglot 隔離]
[Project Leyden AOT キャッシュセキュリティ]  [リアクティブストリーム検証器]  [HSM PKCS#11 鍵ライフサイクル]
[AI/MLモデルデシリアライズ]  [NIST FIPS 203/204 PQC]  [依存関係ファイアウォール & VEX]
[Project Loom 仮想スレッド]  [OpenRewrite セキュリティレシピ]  [Panama FFM & GraalVM メモリ安全性]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [WebAssemblyサンドボックスポリシー]  [自律型PRレビューボット]
[Kotlin 1.9/2.0+ AST]  [Androidマニフェスト監査]  [クラウドマイクロサービス分散テイント]
[動的DASTファジングシード]  [分散CI S3/GCSキャッシュ]  [エクスプロイト検証PoC合成]
[eBPFカーネル観測性 & Tetragon]  [Multi-Threaded Worker Pool]  [Cross-Module Taint Graph]
[OSV Advisory Stream]  [SARIF Baseline & Triage Store]  [LSP v3.17 Daemon]  [ライセンス: MIT]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 Math Engine]  [永続的SHA-256 ASTキャッシュ]
```

---

<details>
<summary><b>アーキテクチャトポロジーおよびフレームワークエンジン</b></summary>

```
Java & Kotlinソースコード / Androidマニフェスト / ビルドマニフェスト (pom.xml, build.gradle)
        │
        ├── [1] 字句ストリーム解析 (JavaLexer & KotlinLexer)
        │       ├─ トークン化 (Unicodeエスケープ、アノテーション、テキストブロック """..."""、文字列テンプレート)
        │       └─ 最新Kotlin文法解析 (クラス、インターフェース、拡張関数、ラムダ式、ソフトキーワード)
        │
        ├── [2] AST構文木再構築 (JavaAstParser & KotlinParser)
        │       ├─ Java 8-21+ Pratt優先順位パーサー (Records, Sealed Classes, Pattern Matching instanceof)
        │       └─ Kotlin 1.9/2.0+ ASTノード (拡張関数、データクラス、When式、Null安全演算子)
        │
        ├── [3] 分散並列スキャンエンジン (WorkerPool & scan_worker.mjs)
        │       ├─ node:worker_threadsベースのマルチスレッドワーカープール (--threads <N>)
        │       ├─ キュー背圧制御、ゾンビプロセス防止 (Zero-Zombie)、シングルスレッド自動フォールバック
        │       └─ 永続的SHA-256 AST増分キャッシュ (AstCache)
        │
        ├── [4] Androidセキュリティ & マニフェストサブシステム (ManifestAuditor & AndroidSecurityRules)
        │       ├─ AndroidManifest.xml静的監査 (公開コンポーネント、Deeplink autoVerify、危険フラグ)
        │       ├─ WebViewセキュリティ (addJavascriptInterface、ファイルアクセス許可、SSL検証バイパス)
        │       └─ ストレージ & IPC監査 (MODE_WORLD_READABLE、可変PendingIntent)
        │
        ├── [5] クラウドネイティブマイクロサービスサブシステム (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Spring Cloud OpenFeignインターフェースマッピング (@FeignClient -> @RestController)
        │       ├─ gRPC Protobufスタブおよびサービスハンドラー (extends ...ImplBase)
        │       ├─ イベントバス追跡 (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ サービス境界を越える分散テイント伝播 (--microservices)
        │
        ├── [6] エンタープライズモノレポ & フレームワーク解析 (MonorepoGraph & CallGraph)
        │       ├─ Maven <modules> および Gradle include 自動トポロジー検出
        │       ├─ モジュール間コールグラフ結合とテイント伝播追跡
        │       ├─ CDIインジェクションビーングラフ (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Quarkus RESTEasy Reactive および Micronaut HTTPコントローラー
        │       └─ GraalVM Native-Imageリフレクション設定監査 (reflect-config.json)
        │
        ├── [7] 手続き間テイント & ガジェットチェーンエンジン (TaintEngine & GadgetChainAnalyzer)
        │       ├─ 入力ソース (@RequestParam, @PathVariable, @RequestBody, @RestQuery)
        │       ├─ 危険なシンク (InitialContext, Runtime.exec, Statement.executeQuery, SpEL)
        │       ├─ デシリアライゼーションガジェットチェーン検知 (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ StringBuilderチェーンおよびデータフロー変数伝播
        │       └─ 検証済みサニタイザーによる中和評価 (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12大セキュリティルール & Androidセキュリティルール (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, デシリアライゼーション, コマンドインジェクション, SQLi, SpEL, SSRF, XXE, WebView...
        │
        ├── [9] 動的DASTファジングシード生成器 (FuzzSeedGenerator)
        │       ├─ Jazzer Javaテストハーネス自動合成 (fuzzerTestOneInput)
        │       ├─ AFL++ / LibFuzzerトークンディクショナリ (.dict)
        │       └─ 検出シンク別カスタムバイト注入シードコーパス生成 (--generate-seeds)
        │
        ├── [10] サプライチェーンセキュリティ & リアルタイムアドバイザリストリーム (ScaEngine & AdvisoryStream)
        │       ├─ Maven pom.xml 再帰的プロパティ展開および依存関係解決
        │       ├─ Gradle Groovy / Kotlin DSL および gradle.lockfile パーサー
        │       ├─ リアルタイムOSV v1 / GHSAストリームとSHA-256オフライン暗号スナップショット
        │       └─ 検出結果の動的エンリッチメントとMavenバージョン範囲コンパレータ
        │
        ├── [11] SARIFベースライン抑制 & トリアージストア (SuppressionStore)
        │       ├─ 永続的ベースライン保存 (.sarif-suppressions.json)
        │       ├─ SHA-256行ハッシュによるコード行移動耐性 (lineHash)
        │       └─ トリアージ状態管理 (accepted, false_positive, mitigated) と有効期限追跡
        │
        ├── [12] 分散CIクラウドキャッシュ (DistributedCache)
        │       ├─ TTLおよびLRU退去ポリシーを備えたローカルアトミックストレージ (LocalCacheAdapter)
        │       ├─ Bearer認証対応HTTP RESTクライアント (HttpCacheAdapter)
        │       └─ ネイティブSigV4 HMAC-SHA256署名付きAWS S3 / GCSアダプター (S3CacheAdapter)
        │
        ├── [13] SASTエクスプロイト検証 & 自動PoC合成器 (PoCSynthesizer & ConstraintSolver)
        │       ├─ ASTパス条件および制御フロー制約ソルバー
        │       ├─ 即座に実行可能なcurlコマンドおよびRFC 7230生HTTPリクエスト
        │       ├─ Python requests再生検証スクリプト (*_verify.py)
        │       └─ 自己完結型Java JUnit 5 / SpringBootTestエクスプロイトテストハーネス
        │
        ├── [14] Linux eBPFカーネル観測性 & Tetragonポリシー (EbpfPolicyGenerator)
        │       ├─ システムコールマッピング: execve (コマンド実行), openat (パストラバーサル), connect (SSRF/JNDI)
        │       ├─ JVMプロセスフィルタリング付きスタンドアロンbpftraceプローブ (.bt)
        │       ├─ Cilium Tetragon Kubernetes TracingPolicy YAMLマニフェスト
        │       └─ リングバッファ対応libbpf / BCC C言語プローブ (.bpf.c)
        │
        ├── [15] 暗号化VEX証明サブシステム (VexAttestation & in-toto DSSE)
        │       ├─ CycloneDX v1.5 VEX & SPDX v3.0 JSON-LD 仕様準拠
        │       ├─ in-toto 証明仕様 v1.0 Statement 構造カプセル化
        │       └─ Node.js標準Ed25519およびECDSA P-256署名付きDSSE PAEエンベロープ
        │
        ├── [16] WebAssemblyサンドボックスポリシーおよびバイナリ監査 (WasmPolicyAuditor)
        │       ├─ WASMバイトコードセクション検査 (LEB128整数、線形メモリ制限、WASIインポート)
        │       ├─ Java/KotlinホストAST規則 (無制限メモリ、WASIエスケープ、リフレクション漏洩、SHA-256検証)
        │       └─ 最小権限WASI機能隔離サンドボックスポリシー生成 (JSON/YAML)
        │
        ├── [17] 自律型CI/CD PRレビューボット (PrReviewer & PrDiffParser)
        │       ├─ Unified Git Diffパーサー (変更行、ハンクオフセット、差分位置マッピング)
        │       ├─ 差分と検出結果のマッチング (新規導入脆弱性とベースラインの分離)
        │       └─ インライン診断コメントおよび自動修正パッチ提案付きGitHub PRレビュー合成
        │
        ├── [18] Project Loom 仮想スレッド & 構造化並行性サブシステム (VirtualThreadAnalyzer)
        │       ├─ synchronized スコープにおけるキャリアスレッド固定化（ピン留め）ハザード (LOOM-SEC-001 / CWE-400)
        │       ├─ 高並行環境における非制限 ThreadLocal 状態 & コンテキスト漏洩 (LOOM-SEC-002 / CWE-488)
        │       ├─ StructuredTaskScope 協調的キャンセル & タイムアウトハザード (LOOM-SEC-003 / CWE-653)
        │       └─ 仮想スレッドタスク間での共有可変コレクション競合ハザード (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] OpenRewrite 意味論的リファクタリングサブシステム (RecipeRunner & security_recipes.mjs)
        │       ├─ Jakarta EE 名前空間移行 (javax.* -> jakarta.*)
        │       ├─ Spring Security 6 近代化 (requestMatchers, ラムダ DSL)
        │       ├─ 暗号アルゴリズム近代化 (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Log4j パラメータ化ロギング近代化 & OWASP XXE セキュアファクトリ
        │       └─ Unified Diff (.patch) 合成、シミュレーション Dry-Run & 安全なインプレース修正
        │
        ├── [20] ネイティブメモリ & GraalVM 安全性サブシステム (NativeMemoryAuditor)
        │       ├─ GraalVM ネイティブイメージリフレクション記述子監査 (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Panama Foreign Function & Memory (FFM) 無制限セグメント再解釈 (FFM-SEC-001 / CWE-119)
        │       ├─ Panama FFM 限定 Arena Use-After-Free & ポインタ演算ハザード (FFM-SEC-002 / CWE-416)
        │       └─ レガシー JNI 未検証バッファ境界 & ネイティブブリッジオーバーフロー (JNI-SEC-001 / CWE-120)
        │
        ├── [21] AI/ML 深層学習モデルセキュリティサブシステム (AimlModelAuditor)
        │       ├─ モデルデシリアライズ & 重みロード検証 (AIML-SEC-001 / CWE-502)
        │       ├─ カスタム演算子ダイナミックライブラリ実行 (AIML-SEC-002 / CWE-829)
        │       ├─ リモートモデルリポジトリ取得 & SSRF (AIML-SEC-003 / CWE-918)
        │       └─ 上限なしテンソル次元 & メモリ枯渇 (AIML-SEC-004 / CWE-400)
        │
        ├── [22] ポスト量子暗号 & NIST FIPS 移行サブシステム (PqcValidator)
        │       ├─ 古典非対称公開鍵暗号 vs ショアのアルゴリズム (PQC-SEC-001 / CWE-326)
        │       ├─ 標準化前ドラフトパラメータ使用 (PQC-SEC-002 / CWE-327)
        │       ├─ TLS ハンドシェイクにおけるハイブリッド Dual-KEM の欠如 (PQC-SEC-003 / CWE-310)
        │       └─ 量子ダウングレード攻撃交渉ハザード (PQC-SEC-004 / CWE-757)
        │
        ├── [23] 継続的依存関係ファイアウォール & VEX 到達性グラフ (DependencyFirewall)
        │       ├─ 静的コールパス上の到達可能重大 CVE (FW-SEC-001 / CWE-1395)
        │       ├─ タイポスクワッティング & 悪意ある名前空間 (FW-SEC-002 / CWE-1104)
        │       ├─ 未固定動的・可変 SNAPSHOT 依存関係 (FW-SEC-003 / CWE-829)
        │       ├─ 平文 HTTP リポジトリミラー (FW-SEC-004 / CWE-494)
        │       └─ VEX 正当化理由自動補正 (code_not_reachable)
        │
        ├── [24] Project Leyden AOT キャッシュ & 事前初期化検証器 (AotCacheVerifier)
        │       ├─ ネイティブヒープアーカイブ内可変秘密・認証情報固定 (AOT-SEC-001 / CWE-312)
        │       ├─ AOT キャッシュ内非決定論的シード / PRNG 事前生成 (AOT-SEC-002 / CWE-330)
        │       ├─ 静的初期化子での動的ホスト環境状態キャプチャ (AOT-SEC-003 / CWE-488)
        │       └─ 不安全な Leyden AOT 設定 & キャッシュ検証無効化 (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Jakarta REST & MicroProfile リアクティブストリーム検証器 (ReactiveStreamVerifier)
        │       ├─ 無制限リアクティブストリーム & SSE 背圧なし DoS (REAC-SEC-001 / CWE-400)
        │       ├─ リアクティブコンテキスト伝播漏れ & プリンシパル消失 (REAC-SEC-002 / CWE-488)
        │       ├─ リアクティブエラー揉み消し & セキュリティバイパス (REAC-SEC-003 / CWE-391)
        │       └─ インフライト制限なしの汚染ストリーム取り込み (REAC-SEC-004 / CWE-20)
        │
        ├── [26] ハードウェアセキュリティモジュール (HSM) & SunPKCS11 鍵監査器 (HsmKeyAuditor)
        │       ├─ SunPKCS11 設定およびコード内の平文 PIN 露出 (HSM-SEC-001 / CWE-798)
        │       ├─ 不安全な PKCS#11 セッション処理 & ハンドル再利用 (HSM-SEC-002 / CWE-324)
        │       ├─ FIPS モード無効化 & 鍵抽出可能属性 CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ トークン障害時のソフトウェアキーストア自動フォールバック (HSM-SEC-004 / CWE-326)
        │
        ├── [27] ゼロトラスト SPIFFE/SPIRE ワークロードID & mTLS SAN 検証器 (SpiffeWorkloadVerifier)
        │       ├─ カスタム TrustManager 内 SPIFFE ID 検証漏れ & ワイルドカード SAN (SPIFFE-SEC-001 / CWE-295)
        │       ├─ Workload API ソケット動的ローテーションなしの静的 SVID キャッシュ (SPIFFE-SEC-002 / CWE-324)
        │       ├─ JWT-SVID Audience 検証バイパス & 署名検証欠陥 (SPIFFE-SEC-003 / CWE-287)
        │       └─ ワークロード通信障害時の平文フォールバック (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Netty Direct ByteBuf オフヒープメモリリーク & プロファイラー (NettyLeakDetector)
        │       ├─ ChannelInboundHandler 内受信 ByteBuf 解放漏れ (NETTY-SEC-001 / CWE-401)
        │       ├─ 本番環境での危険な ResourceLeakDetector レベル無効化 (NETTY-SEC-002 / CWE-489)
        │       ├─ ホットループ内での無制限 Direct ByteBuf 割り当て (NETTY-SEC-003 / CWE-770)
        │       └─ 参照カウント Use-After-Free & Double-Free ハザード (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] GraalVM Substrate VM Polyglot ゲストスクリプト隔離監査器 (PolyglotIsolationAuditor)
        │       ├─ HostAccess.ALL による無制限ホストリフレクション・クラス公開 (POLY-SEC-001 / CWE-269)
        │       ├─ 過剰なゲスト権限 allowAllAccess, allowNativeAccess, allowCreateProcess (POLY-SEC-002 / CWE-250)
        │       ├─ スクリプト実行タイムアウト・文数制限・リソース制約の欠如 (POLY-SEC-003 / CWE-400)
        │       └─ スクリプトバインディングへの高特権 Java オブジェクト直接注入 (POLY-SEC-004 / CWE-732)
        │
        ├── [30] 分散トレーシング W3C TraceContext & Baggage サブシステム (DistributedTraceAuditor)
        │       ├─ エスケープなし Baggage ヘッダー注入 & コンテキスト分割 (TRACE-SEC-001 / CWE-113)
        │       ├─ 未切り捨て Span 属性メモリ & カーディナリティ DoS (TRACE-SEC-002 / CWE-400)
        │       ├─ 認証情報 & PII の Span 属性漏洩 (TRACE-SEC-003 / CWE-532)
        │       └─ 未検証アップストリーム Traceparent なりすまし (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] エンタープライズ Kerberos / SPNEGO チケットリプレイ防止サブシステム (KerberosGssAuditor)
        │       ├─ リプレイキャッシュ無効化 & Kerberos チケットリプレイ (KERB-SEC-001 / CWE-294)
        │       ├─ 相互認証欠如 & SPNEGO サービスなりすまし (KERB-SEC-002 / CWE-287)
        │       ├─ 制約なきクレデンシャル委任 & 転送ハザード (KERB-SEC-003 / CWE-272)
        │       └─ 脆弱な暗号化スイート & krb5.conf 内過剰チケット有効期間 (KERB-SEC-004 / CWE-326)
        │
        ├── [32] JCA カスタムプロバイダー完全性検証サブシステム (JcaProviderVerifier)
        │       ├─ 未検証カスタムプロバイダー最優先 (位置1) ハイジャック (JCA-SEC-001 / CWE-327)
        │       ├─ JAR コード署名 & CodeSource 証明書検証欠如 (JCA-SEC-002 / CWE-347)
        │       ├─ SPI エンジン内タイミングサイドチャネルバイト比較 (JCA-SEC-003 / CWE-208)
        │       └─ CipherSpi 内不安全な Nonce/IV 生成 & 静的状態 (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Java Flight Recorder (JFR) テレメトリサブシステム (JfrEventAuditor)
        │       ├─ JFRカスタムイベントにおける機密認証情報およびPIIの漏洩 (JFR-SEC-001 / CWE-532)
        │       ├─ 無制限イベントバッファ割り当ておよびオーバーヘッドDoS (JFR-SEC-002 / CWE-400)
        │       ├─ 未認証JMXフライトレコーディングのリモートトリガー (JFR-SEC-003 / CWE-306)
        │       └─ 安全でないJFC設定プロファイルおよび全体読み取り可能ダンプ (JFR-SEC-004 / CWE-200)
        │
        ├── [34] エンタープライズ OAuth 2.1 DPoP & MTLS PoP サブシステム (DpopMtlsAuditor)
        │       ├─ DPoPエンドポイントでのトークンバインディング欠落およびBearer受容 (OAUTH-SEC-001 / CWE-287)
        │       ├─ DPoP証明リプレイ脆弱性およびJTIフィンガープリント不備 (OAUTH-SEC-002 / CWE-294)
        │       ├─ 認可コードインジェクションおよび安全でないPKCE構成 (OAUTH-SEC-003 / CWE-384)
        │       └─ 安全でないClient Credentialsフローおよび平文送信 (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] 静的シークレットゼロ化およびヒープスカベンジングサブシステム (SecretZeroizationVerifier)
        │       ├─ 暗号鍵およびパスワードに対する不変Stringの使用 (ZERO-SEC-001 / CWE-244)
        │       ├─ finallyブロックにおける明示的なArrays.fillゼロ化の欠落 (ZERO-SEC-002 / CWE-14)
        │       ├─ 実行時全体にわたる静的およびシングルトンシークレット配列の残存 (ZERO-SEC-003 / CWE-244)
        │       └─ ゼロ化可能なシークレット配列の安全でない文字列化およびログ出力 (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] Bouncy Castle OpenPGP 署名および Detached Armor 暗号検証器 (OpenPgpVerifier)
        │       ├─ RFC 4880 キーリング完全性およびアーマード ASCII パケット境界密輸検出
        │       └─ 署名サブキーの有効期限/失効状態検証欠落および非推奨ダイジェスト (MD5/SHA-1) 遮断
        │
        ├── [37] Java Native Interface (JNI) 境界安全性監査器 (JniBoundaryAuditor)
        │       ├─ ネイティブ境界ポインタ演算オフセット/長さ数学検証およびメモリリーク防止 (Get/Release)
        │       └─ 未検証 JNI 例外状態および非信頼動的ライブラリ (DLL/SO) ハイジャック遮断
        │
        ├── [38] Java Security Manager 非推奨化およびモダン SM-Free 移行検証器 (SecurityManagerAuditor)
        │       ├─ 非推奨 System.getSecurityManager() および AccessController 呼び出し検出 (JEP 411/486)
        │       ├─ カスタム SecurityManager 権限昇格バイパス遮断
        │       ├─ OS コンテナサンドボックスなしのインプロセス SM 依存遮断
        │       └─ OpenRewrite 宣言的近代化レシピ自動合成 (YAML)
        │
        ├── [39] Java HTTP/2 & HTTP/3 Rapid Reset 監査器 (Http2SecurityAuditor)
        │       ├─ Rapid Reset ストリーム取消フラッド脆弱性遮断 (H2-SEC-001 / CWE-400)
        │       ├─ 無制限 HTTP/2 並行ストリーム割り当て DoS 防御 (H2-SEC-002 / CWE-770)
        │       ├─ HPACK ヘッダーテーブル展開メモリ爆弾防御 (H2-SEC-003 / CWE-400)
        │       └─ CONTINUATION フレームフラッド脆弱性遮断 (H2-SEC-004 / CWE-400)
        │
        ├── [40] Jakarta JSON Processing & パーサー爆弾検証器 (JsonParserAuditor)
        │       ├─ 再帰的逆シリアライズ JVM スタック枯渇遮断 (JSON-SEC-001 / CWE-674)
        │       ├─ StreamReadConstraints 欠落による巨大ドキュメント DoS 防御 (JSON-SEC-002 / CWE-770)
        │       ├─ 脆弱な多相的デフォルトタイピング RCE 防御 (JSON-SEC-003 / CWE-502)
        │       └─ BigDecimal/BigInteger 精度非制限アルゴリズム DoS 防御 (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Cloud SDK 認証情報 & IMDSv1 SSRF 監査器 (CloudCredentialAuditor)
        │       ├─ AWS EC2 IMDSv1 フォールバック遮断 (CLOUD-SEC-001 / CWE-918)
        │       ├─ AssumeRole 時 externalId 欠落による Confused Deputy 防御 (CLOUD-SEC-002 / CWE-287)
        │       ├─ 静的一時 STS トークン永続化遮断 (CLOUD-SEC-003 / CWE-200)
        │       └─ 本番コンテナでの寛容なデフォルトクレデンシャルチェーン遮断 (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] GraphQL Java & Netflix DGS クエリセキュリティサブシステム (GraphqlSecurityAuditor)
        │       ├─ MaxQueryDepthInstrumentation / 複雑度欠落による無制限クエリ DoS (GRAPHQL-SEC-001)
        │       ├─ 本番環境でのスキーマイントロスペクション露出 (GRAPHQL-SEC-002)
        │       ├─ 循環フラグメントスプレッドおよび DataLoader バッチ増幅 (GRAPHQL-SEC-003)
        │       └─ 機密リゾルバー認可アノテーション欠落 (GRAPHQL-SEC-004)
        │
        ├── [43] R2DBC リアクティブデータベースセキュリティサブシステム (R2dbcSecurityVerifier)
        │       ├─ DatabaseClient.sql 文字列連結によるリアクティブ SQLi (R2DBC-SEC-001)
        │       ├─ limitRate/take 欠落による無制限 fetch().all() バッファ枯渇 (R2DBC-SEC-002)
        │       ├─ ConnectionPoolConfiguration 無制限サイジング & タイムアウト欠落 (R2DBC-SEC-003)
        │       └─ TransactionalOperator エラー握りつぶし & ロールバック欠落の部分コミット (R2DBC-SEC-004)
        │
        ├── [44] Zipkin & Jaeger B3 分散トレースセキュリティサブシステム (B3TraceVerifier)
        │       ├─ B3 伝播ヘッダー CRLF インジェクションおよび応答分割 (B3-SEC-001)
        │       ├─ MDC フォーマット検証欠落によるログ偽造および改行注入 (B3-SEC-002)
        │       ├─ 平文 HTTP / UDP スパンコレクター盗聴 (B3-SEC-003)
        │       └─ ゲートウェイエッジ検証なしの外部 B3 ヘッダー受容 (B3-SEC-004)
        │
        ├── [45] Apache Pulsar & RabbitMQ AMQP メッセージルーティングサブシステム (AmqpSecurityAuditor)
        │       ├─ 動的 AMQP / Pulsar ルーティングキーインジェクション遮断 (AMQP-SEC-001 / CWE-940)
        │       ├─ 未確認デッドレターキュー (DLQ) 無限ポイズンピルループ防御 (AMQP-SEC-002 / CWE-835)
        │       ├─ マルチテナント名前空間内のエンドツーエンドペイロード暗号化欠落防御 (AMQP-SEC-003 / CWE-311)
        │       └─ 平文 AMQP / Pulsar ブローカー接続フォールバック遮断 (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] KeyStore PKCS#12 & JCE 暗号化秘密鍵改ざん検証サブシステム (KeystoreSecurityVerifier)
        │       ├─ レガシー KeyStore の脆弱な PBE 暗号化アルゴリズム遮断 (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ PKCS#12 KeyStore 完全性 MAC / パスワード検証欠落遮断 (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ コンストラクタ内のハードコードされた KeyStore パスワード遮断 (KEYSTORE-SEC-003 / CWE-798)
        │       └─ 未解放 / 未ゼロ化 PasswordProtection インスタンスヒープ残留防御 (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] gRPC Java & Protobuf サービス拒否 (DoS) サブシステム (GrpcSecurityVerifier)
        │       ├─ gRPC サーバー/クライアントの無制限最大受信メッセージサイズ DoS 防御 (GRPC-SEC-001 / CWE-400)
        │       ├─ プロダクションプロファイルでの gRPC サーバーリフレクション露出遮断 (GRPC-SEC-002 / CWE-200)
        │       ├─ RPC ごとのデッドライン / タイムアウトコンテキスト伝播欠落防御 (GRPC-SEC-003 / CWE-400)
        │       └─ 未検証 gRPC メタデータヘッダーインジェクション遮断 (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Envoy & Spring Cloud Gateway セキュリティサブシステム (GatewaySecurityAuditor)
        │       ├─ 動的ゲートウェイルートURI & リライトインジェクション (GATEWAY-SEC-001 / CWE-94)
        │       ├─ HTTP Hop-by-Hop ヘッダースマグリング & 未信頼 X-Forwarded-* (GATEWAY-SEC-002 / CWE-444)
        │       ├─ RequestRateLimiter フィルター欠落 & バックエンド枯渇 (GATEWAY-SEC-003 / CWE-400)
        │       └─ 認証情報付きワイルドカード CORS & Origin リフレクション (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] MicroProfile Fault Tolerance サブシステム (FaultToleranceVerifier)
        │       ├─ @Fallback ターゲット欠落 & 生の例外情報漏洩 (FAULT-SEC-001 / CWE-755)
        │       ├─ スレッドプール Bulkhead 待機キュー枯渇 (FAULT-SEC-002 / CWE-400)
        │       ├─ 無限 @Retry ループ & 認証パスの abortOn 欠落 (FAULT-SEC-003 / CWE-390)
        │       └─ 動的サーキットブレーカー & テレメトリタグ基数爆発インジェクション (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Apache Geode & GemFire セキュリティサブシステム (GeodeSecurityAuditor)
        │       ├─ 生の OQL 文字列連結クエリインジェクション (GEODE-SEC-001 / CWE-89)
        │       ├─ 未認証 JMX 管理コンソール露出 (GEODE-SEC-002 / CWE-306)
        │       ├─ Locator / Peer 間の転送中 SSL/TLS 暗号化欠落 (GEODE-SEC-003 / CWE-319)
        │       └─ ウォッチドッグなしの非制限分散ロックリース (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Apache Kafka Streams & Debezium CDC サブシステム (KafkaStreamAuditor)
        │       ├─ 未信頼スキーマレジストリ汚染 & Avro デシリアライズ (KAFKA-SEC-001 / CWE-502)
        │       ├─ ブローカー & スキーマレジストリ mTLS / SASL 認証欠落 (KAFKA-SEC-002 / CWE-306)
        │       ├─ 平文ステートストア変更ログトピック露出 (KAFKA-SEC-003 / CWE-312)
        │       └─ 無制限 RocksDB & ウィンドウ保持ステートストアリソース枯渇 (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Spring Batch & Jakarta Batch サブシステム (BatchSecurityAuditor)
        │       ├─ SQL / ItemReader クエリ内の動的ジョブパラメータ連結 (BATCH-SEC-001 / CWE-89)
        │       ├─ チャンクコミット間隔欠落または無制限 skip / retry リミット (BATCH-SEC-002 / CWE-400)
        │       ├─ バッチ実行コンテキスト内の未暗号化機密認証情報永続化 (BATCH-SEC-003 / CWE-312)
        │       └─ 未認証リモートバッチジョブ起動エンドポイント (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Apache Iceberg & Delta Lake サブシステム (LakeTableAuditor)
        │       ├─ テーブルメタデータ / カタログプロパティ内の静的クラウドストレージ認証情報漏洩 (LAKE-SEC-001 / CWE-798)
        │       ├─ 未検証テーブルロケーション上書き / パーティションスペックパストラバーサル (LAKE-SEC-002 / CWE-22)
        │       ├─ 平文 HTTP / 未認証 REST カタログ & トークンベンディング無効化 (LAKE-SEC-003 / CWE-306)
        │       └─ 非制限スナップショットタイムトラベルスキャン & メタデータ保持欠落 (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Apache Airflow & Dagster オーケストレーションサブシステム (DagSecurityAuditor)
        │       ├─ 未検証の動的 DAG 実行設定インジェクション (DAG-SEC-001 / CWE-94)
        │       ├─ 非推奨の実験的 API および平文トークン通信 (DAG-SEC-002 / CWE-319)
        │       ├─ 非信頼タスクインスタンス XCom 変数のデシリアライズ (DAG-SEC-003 / CWE-502)
        │       └─ 無制限バッチ DAG トリガースレッドプール枯渇 (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Apache Druid & ClickHouse OLAP サブシステム (OlapSecurityAuditor)
        │       ├─ 動的 SQL 文字列連結および未検証インジェスチョンスペック (OLAP-SEC-001 / CWE-89)
        │       ├─ 無制限ベクトルクエリバッチサイズおよび非ページングセグメントスキャン (OLAP-SEC-002 / CWE-400)
        │       ├─ 未認証ネイティブ Druid コーディネータ露出 (OLAP-SEC-003 / CWE-306)
        │       └─ 平文 ClickHouse ネイティブ TCP トランスポート (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] OpenSearch & Apache Lucene トクナイザーサブシステム (TokenizerSecurityAuditor)
        │       ├─ カスタム PatternTokenizer における壊滅的バックトラック多項式 ReDoS (SEARCH-SEC-005 / CWE-1333)
        │       ├─ TokenFilter における無制限バイト配列バッファ割り当て (SEARCH-SEC-006 / CWE-789)
        │       ├─ カスタムプラグインクラスローディングによる Java Security Manager 迂回 (SEARCH-SEC-007 / CWE-94)
        │       └─ 未認証検索コーディネータノードおよび平文通信 (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Apache Pinpoint & SkyWalking APM サブシステム (ApmSecurityAuditor)
        │       ├─ 未検証の動的バイトコード計装およびブートストラップクラス注入 (APM-SEC-001 / CWE-94)
        │       ├─ 接続されたエージェント JAR の暗号学的署名検証欠落 (APM-SEC-002 / CWE-345)
        │       ├─ 分散トレーススパン内の機密 HTTP ヘッダーおよび SQL パラメータ漏洩 (APM-SEC-003 / CWE-532)
        │       └─ TLS 欠落・未認証 gRPC/REST コレクタエンドポイント (APM-SEC-004 / CWE-319)
        │
        ├── [58] Presto & Trino 分散クエリサブシステム (TrinoSecurityVerifier)
        │       ├─ カタログ認可を迂回する未検証セッションプロパティインジェクション (TRINO-SEC-001 / CWE-285)
        │       ├─ 生の SQL カタログおよびスキーマ文字列補間インジェクション (TRINO-SEC-002 / CWE-89)
        │       ├─ 未認証ネイティブコーディネータ HTTP エンドポイント露出 (TRINO-SEC-003 / CWE-306)
        │       └─ 無制限クエリメモリ Spill-to-Disk によるクラスタ OOM (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Eclipse Mosquitto & HiveMQ MQTT サブシステム (MqttSecurityVerifier)
        │       ├─ 未検証の動的 MQTT トピックフィルタおよびワイルドカードインジェクション (MQTT-SEC-001 / CWE-940)
        │       ├─ cleanSession=false による永続オフラインキューメモリ枯渇 (MQTT-SEC-002 / CWE-400)
        │       ├─ 非暗号化平文 tcp:// ポート 1883 ブローカー接続 (MQTT-SEC-003 / CWE-319)
        │       └─ マルチテナントブローカーにおけるペイロード署名・認証欠落 (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] IDE デーモンおよび自動修正サブシステム
        │       ├─ StdioベースのLanguage Server Protocol (LSP v3.17) デーモン (LspServer)
        │       ├─ IntelliJ、VS Code、Eclipse用の対話型クイックフィックス (Quick-Fix) CodeActions
        │       └─ 標準Unified Diff (.patch) 生成器およびインプレース修正 (PatchGenerator)
        │
        └── [61] テレメトリおよびセキュリティレポーティング
                ├─ 高コントラストターミナルANSIテーブル (ConsoleReporter)
                ├─ 抑制メタデータを含むOASIS SARIF v2.1.0 (SarifReporter)
                ├─ 機械可読な構造化JSONレポート (JsonReporter)
                ├─ エグゼクティブ向けMarkdownサマリー表 (MarkdownReporter)
                └─ FIRST CVSS v3.1数学的スコアリングベクトル (CvssCalculator)
```

### アーキテクチャおよびエンジンの詳細分析

- **Apache Pinpoint & SkyWalking APM エージェントバイトコード計装およびクラス注入監査器 (`ApmSecurityAuditor`)**:
  Apache Pinpoint、Apache SkyWalking、ByteBuddy `AgentBuilder` および `ClassFileTransformer` 計装全般にわたる静的 AST と Java エージェント構成を監査します。未検証の動的バイトコード注入およびブートストラップクラスローダー変換（`APM-SEC-001`）、動的にアタッチされる Java エージェントアーカイブの暗号学的 JAR 署名チェック欠落（`APM-SEC-002`）、分散トレーススパンに記録される機密 HTTP ヘッダー（`Authorization`, `Cookie`, `X-Api-Key`）・生認証情報・マスクされていない SQL パラメータの露出（`APM-SEC-003`）、および未認証・平文の gRPC/REST APM コレクタエンドポイント（`APM-SEC-004`）を検出します。
- **Presto & Trino 分散クエリエンジンセッションプロパティインジェクションおよびカタログ迂回検証器 (`TrinoSecurityVerifier`)**:
  Trino/Presto `ClientSession` ビルダー、JDBC ドライバーおよびコーディネータ `config.properties` 全般の静的 AST とクエリエンジン設定を監査します。認可迂回につながるセッションプロパティや `SET SESSION` 文への未検証ユーザー入力（`TRINO-SEC-001`）、生の SQL カタログ／スキーマ文字列補間（`TRINO-SEC-002`）、TLS・OAuth2 または Kerberos を欠く未認証ネイティブコーディネータ HTTP エンドポイント（`TRINO-SEC-003`）、およびクラスタ全体のディスクスピル OOM クラッシュを引き起こす無制限クエリメモリ上限（`query.max-memory`, `query.max-memory-per-node`）（`TRINO-SEC-004`）を検出します。
- **Eclipse Mosquitto & HiveMQ MQTT クライアントブローカーセッションハイジャックおよびペイロードインジェクション検証器 (`MqttSecurityVerifier`)**:
  Eclipse Paho（`MqttClient`, `MqttAsyncClient`）、HiveMQ MQTT Java クライアント、`mosquitto.conf` および `hivemq.xml` 全般の静的 AST と MQTT ブローカー構成を監査します。動的ワイルドカード（`#`/`+`）トピックフィルタインジェクション（`MQTT-SEC-001`）、`cleanSession=false` による永続セッションハイジャックおよびブローカーオフラインキューメモリ枯渇（`MQTT-SEC-002`）、非暗号化平文 `tcp://` ポート 1883 ブローカー接続（`MQTT-SEC-003`）、およびマルチテナント MQTT ファブリックでのメッセージペイロード署名／MAC 欠落（`MQTT-SEC-004`）を精密に検出します。
- **Apache Airflow Java Client & Dagster トリガー動的DAGインジェクションおよびリモート実行監査器 (`DagSecurityAuditor`)**:
  Apache Airflow Java SDK / REST API および Dagster Java クライアント全般の静的 AST および設定を監査します。`triggerDagRun`, `createDagRun`, `DagRun.conf`, `executeRun`, `runConfigData` における未検証の動的 DAG 実行設定インジェクション（`DAG-SEC-001`）、非推奨の実験的 API 使用（`/api/experimental/`）、Airflow API エンドポイントの平文 HTTP 通信および無効化された認証バックエンド（`DAG-SEC-002`）、`enable_xcom_pickling=true` や未検証の `ObjectInputStream` による信頼できないタスクインスタンス XCom 変数のデシリアライズ（`DAG-SEC-003`）、レート制限のない無制限バッチ DAG トリガーループによるリソース枯渇（`DAG-SEC-004`）を検出します。
- **Apache Druid & ClickHouse JDBC 動的SQL連結およびベクトルスキャンメモリDoS監査器 (`OlapSecurityAuditor`)**:
  Apache Druid SQL および ClickHouse JDBC ドライバー全般の静的 AST および OLAP 設定を監査します。`druidClient.query()`, `SqlQuerySpec`, `ClickHouseStatement.executeQuery()`, `ClickHouseClient.read()` における動的 SQL 連結および未検証インジェスチョンスペック挿入（`OLAP-SEC-001`）、`LIMIT` 句の欠落やメモリ境界超過（`batchSize > 100000`, `maxRowsInMemory > 500000`, `statement.setMaxRows(Integer.MAX_VALUE)`）による無制限ベクトルクエリおよびセグメントスキャンによるブローカー／ドライバー OOM クラッシュ（`OLAP-SEC-002`）、`NoopEscalator` または空の `druid.auth.authenticatorChain` による未認証ネイティブ Druid コーディネーター／オーバーロードコンソール露出（`OLAP-SEC-003`）、ClickHouse ネイティブポート（8123/9000 with `ssl=false`）での TLS 暗号化欠落（`OLAP-SEC-004`）を検出します。
- **OpenSearch & Apache Lucene カスタムトクナイザーバイトコードサンドボックス化および正規表現ReDoS監査器 (`TokenizerSecurityAuditor`)**:
  OpenSearch/Lucene トクナイザーおよびプラグイン設定全般の静的 AST を監査します。ネストされた量指定子（`(a+)+`, `([a-zA-Z]+)*`, `(x|y+)+`）を持つ正規表現トクナイザーやパターンフィルターにおける破滅的バックトラッキング ReDoS 脆弱性（`SEARCH-SEC-005`）、カスタム `TokenFilter` や `CharTokenizer` 実装における無制限のバイト配列割り当ておよび境界なし `termAtt.resizeBuffer()`（`SEARCH-SEC-006`）、OpenSearch Java Security Manager サンドボックスを迂回するカスタムプラグインクラスローディングエスケープ（`AccessController.doPrivileged`, `URLClassLoader`）（`SEARCH-SEC-007`）、未認証 OpenSearch クラスタトランスポートコーディネーター通信（`plugins.security.disabled: true`, `plugins.security.ssl.transport.enabled: false`）（`SEARCH-SEC-008`）を検出します。
- **Apache Kafka Streams & Debezium CDC スキーマレジストリ汚染および Avro デシリアライズ監査器 (`KafkaStreamAuditor`)**:
  Apache Kafka Streams（`Topology`, `StreamsBuilder`, `KStream`）、Debezium CDC コネクタおよび Confluent Schema Registry クライアント全般の静的 AST とメッセージング構成を監査します。`specific.avro.reader=false` 設定により動的スキーマ差し替えやデシリアライズガジェット攻撃を許容する Avro/Protobuf/JSON Schema リフレクションデシリアライズ（`KAFKA-SEC-001`）、ブローカーおよびスキーマレジストリ mTLS / SASL_SCRAM トランスポートセキュリティ欠落（`security.protocol=PLAINTEXT`、平文 `http://` レジストリ URL、ホスト名検証無効化）（`KAFKA-SEC-002`）、デフォルトの平文変更ログトピックに保存されるステートストア内の機密トークン・パスワード・決済情報・PII（`KAFKA-SEC-003`）、およびメモリ上限や適切なグレース期間を欠く `TimeWindows.ofSizeWithNoGrace()` による RocksDB／プロセッサステートストアのディスク・メモリ枯渇（`KAFKA-SEC-004`）を検出します。
- **Spring Batch & Jakarta Batch (JSR 352) ジョブパラメータ SQL インジェクションおよびチャンクコミット監査器 (`BatchSecurityAuditor`)**:
  Spring Batch（`JobBuilder`, `StepBuilder`, `ItemReader`）および Jakarta Batch（`JobOperator`）全般の静的 AST と XML/properties 構成を監査します。`JdbcCursorItemReader`、`JdbcPagingItemReader`、`JpaPagingItemReader`、`SqlPagingQueryProvider` においてバインドマーカー（`?`, `:param`）や `PreparedStatementSetter` を用いず動的文字列連結で SQL を組み立てるインジェクション脆弱性（`BATCH-SEC-001`）、不正または無制限のチャンクコミット間隔（`chunk(0)`, `chunk(Integer.MAX_VALUE)`）および認可例外に対する無制限 `skipLimit`/`retryLimit`（`BATCH-SEC-002`）、`ExecutionContext` や `JobParameters` に平文のまま保存されバッチメタデータテーブルへ永続化される機密認証情報（`BATCH-SEC-003`）、および `@PreAuthorize` や `@Secured` ロール検査なしに公開されたリモートバッチ起動エンドポイント（`BATCH-SEC-004`）を検出します。
- **Apache Iceberg & Delta Lake JVM テーブルフォーマット認証情報ベンディングおよびパーティションパストラバーサル監査器 (`LakeTableAuditor`)**:
  Apache Iceberg（`RESTCatalog`, `TableMetadata`, `CatalogProperties`）および Delta Lake JVM エンジン全般の静的 AST とレイクハウスカタログ構成を監査します。テーブルメタデータやカタログプロパティにハードコードされた静的クラウドストレージ認証情報（AWS S3 キー、Azure ストレージキー、GCS トークン）の漏洩（`LAKE-SEC-001`）、テーブルロケーション上書き（`setLocation()`, `DeltaTable.forPath()`）やパーティションスペックにおける未検証パストラバーサル（`../`）（`LAKE-SEC-002`）、平文 HTTP REST カタログ URI、無効化された OAuth2 トークンベンディング、または SSL 証明書検証無効化（`LAKE-SEC-003`）、およびパーティションフィルタや行数制限を欠きドライバーヒープ枯渇を引き起こす無制限タイムトラベルスキャン（`asOfTime()`, `snapshotId()`, `versionAsOf`）（`LAKE-SEC-004`）を検出します。
- **Envoy & Spring Cloud Gateway ルートフィルターインジェクションおよびヘッダースマグリング監査器 (`GatewaySecurityAuditor`)**:
  Spring Cloud Gateway（`RouteLocatorBuilder`, `GatewayFilter`, `ServerWebExchangeUtils`）および Envoy Proxy Java コントロールプレーンビルダー（`Route.newBuilder()`, `RouteAction`, `VirtualHost`）全般の静的 AST と YAML/properties 構成を監査します。非信頼リクエストデータやテンプレート式から生成される動的ルート URI および Envoy ホスト／プレフィックス書き換えインジェクション（`GATEWAY-SEC-001`）、HTTP Hop-by-Hop ヘッダー（`Connection`, `Transfer-Encoding`, `Upgrade`, `TE`, `Keep-Alive`, `Proxy-Authorization`）スマグリングおよび `trusted-proxies` CIDR 許可リストを欠く未検証 `X-Forwarded-*` 転送（`GATEWAY-SEC-002`）、ゲートウェイルートにおける `RequestRateLimiter` フィルター欠落（`GATEWAY-SEC-003`）、および `allowCredentials(true)` と併用されたワイルドカード CORS（`*`）または任意の `Origin` 反射（`GATEWAY-SEC-004`）を検出します。
- **Quarkus & Helidon MicroProfile Fault Tolerance タイムアウトおよびスレッドバルクヘッドリーク検証器 (`FaultToleranceVerifier`)**:
  Quarkus SmallRye Fault Tolerance および Oracle Helidon Fault Tolerance API 全般の静的 AST と MicroProfile 構成を監査します。有効な `fallbackMethod` や `FallbackHandler` を欠く `@Fallback` アノテーションおよび生の例外メッセージ／スタックトレースを漏洩するフォールバックハンドラ（`FAULT-SEC-001`）、上限（`> 1000`）を超える `@Bulkhead` 待機キュー、`waitingTaskQueue` を欠く非同期バルクヘッド、拒否フォールバックのない Helidon `Bulkhead.builder().queueLength(...)` 構成（`FAULT-SEC-002`）、セキュリティ重要メソッドで `abortOn` を欠くか無限／過剰リトライ（`maxRetries = -1`）に設定された `@Retry` アノテーション（`FAULT-SEC-003`）、および `@CircuitBreaker` 名やテレメトリ `.tag()` / `.withTag()` メトリクスへ非信頼リクエスト入力を補間するインジェクション（`FAULT-SEC-004`）を検出します。
- **Apache Geode & GemFire 分散ロックエビクションおよびキャッシュインジェクション監査器 (`GeodeSecurityAuditor`)**:
  Apache Geode および VMware GemFire（`QueryService`, `Region`, `GemfireTemplate`, `DistributedLockService`, `geode.properties`）全般の静的 AST とクラスタ構成を監査します。`newQuery()`、`Region.query()`、Spring Data Geode `@Query` において位置バインドパラメータ（`$1`, `$2`）の代わりに生の文字列連結で OQL（Object Query Language）を組み立てるインジェクション（`GEODE-SEC-001`）、`jmx-manager-ssl-enabled=true` および `security-manager` を欠く未認証 JMX 管理コンソール露出（`GEODE-SEC-002`）、クラスタ・ロケーター・サーバー間通信における SSL/TLS 暗号化欠落または非推奨 TLS プロトコル使用（`GEODE-SEC-003`）、および明示的なリース期限を指定しない `DistributedLockService.lock()` や `Region.getDistributedLock()` の無制限分散ロック取得（`GEODE-SEC-004`）を検出します。
- **Apache Pulsar & RabbitMQ AMQP メッセージルーティングおよび DLQ インジェクション監査器 (`AmqpSecurityAuditor`)**:
  メッセージ駆動型アーキテクチャ全体の静的 AST、Spring AMQP および Apache Pulsar 構成を監査します。AMQP ルーティングキー（`rabbitTemplate.convertAndSend`, `channel.basicPublish`）または Pulsar トピック（`pulsarClient.newProducer().topic(...)`）に未検証の動的パラメータを連結してメッセージ誤ルーティングを招く脆弱性（`AMQP-SEC-001`）、最大再試行制限や DLQ ルーティングなしの無限再キュー（`requeue = true`, `channel.basicNack(..., false, true)`）によるポイズンピルクラッシュループ（`AMQP-SEC-002`）、マルチテナント名前空間でエンドツーエンド暗号化（`cryptoKeyReader`, AES-GCM）なしの機密ペイロード送信（`AMQP-SEC-003`）、暗号化なしの平文ブローカー接続（`amqp://`, `pulsar://`）（`AMQP-SEC-004`）を検出します。
- **Java Cryptography Extension (JCE) 暗号化秘密鍵および KeyStore PKCS#12 改ざん検証器 (`KeystoreSecurityVerifier`)**:
  Java KeyStore（JKS, PKCS#12, BCFKS）操作を検査する静的 AST およびバイナリキーストア監査を実行します。脆弱なレガシー PBE アルゴリズム（`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`）または非推奨 JKS キーストア（`KEYSTORE-SEC-001`）、暗号 MAC 完全性検証を迂回する `KeyStore.load(stream, null)` 呼び出し（`KEYSTORE-SEC-002`）、コンストラクタやコード内にハードコードされたキーストアおよび秘密鍵パスワード（`KEYSTORE-SEC-003`）、`finally` ブロックで `destroy()` が呼ばれずヒープに平文パスワードが残存する `KeyStore.PasswordProtection`（`KEYSTORE-SEC-004`）を検出します。
- **gRPC Java & Protobuf 無限メッセージ再帰およびリフレクション DoS 検証器 (`GrpcSecurityVerifier`)**:
  gRPC Java サーバー（`ServerBuilder`）、クライアントスタブ、Protobuf ランタイムを検査する静的 AST および設定監査を実行します。巨大フレームによる OOM DoS を引き起こす無制限または過大な最大受信メッセージサイズ（`maxInboundMessageSize(Integer.MAX_VALUE)` または > 16MB）（`GRPC-SEC-001`）、開発環境ガードなしで本番登録され内部 Protobuf スキーマを全露出する `ProtoReflectionService.newInstance()`（`GRPC-SEC-002`）、明示的なデッドライン（`.withDeadlineAfter(...)`）なしで呼び出されるクライアントスタブによるスレッド枯渇（`GRPC-SEC-003`）、CRLF 除去や ASCII 検証なしの gRPC メタデータヘッダーインジェクション（`GRPC-SEC-004`）を検出します。
- **GraphQL Java & Netflix DGS クエリ深度およびイントロスペクションディレクティブインジェクション監査器 (`GraphqlSecurityAuditor`)**:
  GraphQL Java および Netflix DGS コンポーネント全体の静的 AST、スキーマ、DGS フレームワーク構成を監査します。サーバーのスレッドスタックやメモリを枯渇させる無制限のネストクエリを許す `MaxQueryDepthInstrumentation` / `MaxQueryComplexityInstrumentation` の欠落（`GRAPHQL-SEC-001`）、本番構成で明示的に有効化されたスキーマイントロスペクションによる型・ミューテーション情報の露出（`GRAPHQL-SEC-002`）、自己参照型の循環フラグメント展開（`...FragmentName`）や `setMaxBatchSize` 制限のない `DataLoader` による増幅 DoS（`GRAPHQL-SEC-003`）、および機密ミューテーション／クエリリゾルバー（`@DgsMutation`, `@DgsQuery`, `@DgsData`）における `@PreAuthorize`, `@Secured`, スキーマ `@auth` ディレクティブの欠落（`GRAPHQL-SEC-004`）を検出します。
- **R2DBC & リアクティブ関係データベース SQL インジェクションおよびコネクションプール枯渇検証器 (`R2dbcSecurityVerifier`)**:
  Spring Data R2DBC、jOOQ reactive、R2DBC コネクションプール全体の静的 AST およびリアクティブデータフローを監査します。`DatabaseClient.sql(...)` や `R2dbcEntityTemplate` でバインドマーカー（`:param`, `$1`）を使わず文字列連結（`+`）や `String.format` で構築されたリアクティブ SQL インジェクション（`R2DBC-SEC-001`）、`.limitRate(...)` や `.take(...)` による背圧制御なしに返却・消費されヒープ/オフヒープを枯渇させる `.fetch().all()` カーソルストリーム（`R2DBC-SEC-002`）、無制限またはタイムアウト欠落の `ConnectionPoolConfiguration.builder()` によるイベントループデッドロック（`R2DBC-SEC-003`）、および `TransactionalOperator.execute(...)` 内で `status.setRollbackOnly()` を呼ばずにエラーを握りつぶす部分コミット（`R2DBC-SEC-004`）を検出します。
- **Zipkin & Jaeger B3 マルチヘッダートレースコンテキスト注入および分散ログスマグリング検証器 (`B3TraceVerifier`)**:
  OpenZipkin Brave、Jaeger B3、Micrometer Tracing 全体の静的 AST および分散トレーシング構成を監査します。CRLF（`\r`, `\n`）サニタイズなしで B3 伝播ヘッダー（`X-B3-TraceId`, `X-B3-SpanId`, `b3`）に注入され HTTP 応答分割やトレーススマグリングを招く脆弱性（`B3-SEC-001`）、厳密な16/32文字の16進形式検証（`^[0-9a-fA-F]{16,32}$`）なしに MDC（`MDC.put("traceId", ...)`）へ伝播されるログ偽造（`B3-SEC-002`）、平文 HTTP（`http://`）や未認証 UDP によるスパンコレクター通信の盗聴リスク（`B3-SEC-003`）、およびゲートウェイエッジ検証なしで外部入力 B3 ヘッダーを受容するカスタム `TraceContext.Extractor`（`B3-SEC-004`）を検出します。
- **Java HTTP/2 & HTTP/3 Rapid Reset およびストリーム多重化 DoS 監査器 (`Http2SecurityAuditor`)**:
  Netty、Jetty、Undertow、Tomcat、Spring Boot HTTP/2 エンジン全体の静的 AST およびサーバー設定を監査します。RST_STREAM レート制限やバースト閾値の欠如による Rapid Reset キャンセルフラッド（CVE-2023-44487）（`H2-SEC-001`）、無制限の同時ストリーム上限（`maxConcurrentStreams` > 1000 または `-1`）によるメモリ枯渇（`H2-SEC-002`）、圧縮爆弾の標的となる過大な HPACK ヘッダーテーブルサイズ（> 65536 バイト）（`H2-SEC-003`）、および `END_HEADERS` フラグを欠く連続 CONTINUATION フレーム攻撃（CVE-2024-27983）（`H2-SEC-004`）を検出します。
- **Jakarta JSON Processing (JSON-P) & JSON-B 無限再帰およびパーサー爆弾検証器 (`JsonParserAuditor`)**:
  Jakarta JSON Processing（`jakarta.json.stream.JsonParser`）、Jackson（`ObjectMapper`）、Gson パーサールーチンを検査する静的 AST および設定監査を実行します。再帰深度制限のない JSON ツリー走査による JVM `StackOverflowError`（`JSON-SEC-001`）、`StreamReadConstraints`（`maxStringLength`, `maxNumberLength`, `maxNestingDepth`）欠落によるパーサーメモリ DoS（`JSON-SEC-002`）、任意ガジェット RCE を許す安全でない多相的デフォルトタイピング（`enableDefaultTyping` や寛容な `PolymorphicTypeValidator`）（`JSON-SEC-003`）、および `BigDecimal`/`BigInteger` スケール制限なしによる CPU 枯渇（CVE-2022-21449）（`JSON-SEC-004`）を検出します。
- **AWS SDK v2 & Azure Identity クラウド認証情報 IMDSv1 SSRF および STS セッション乗っ取り監査器 (`CloudCredentialAuditor`)**:
  Java クラウド SDK 統合（AWS SDK for Java v2, Azure Identity SDK, GCP Auth Library）を検査します。IMDSv2 セッショントークンなしの EC2 メタデータエンドポイント `169.254.169.254` クエリや IMDSv1 フォールバック許可（`AWS_EC2_METADATA_V1_DISABLED=false`）による SSRF（`CLOUD-SEC-001`）、暗号学的 `externalId()` を欠く AWS STS `AssumeRoleRequest` による Confused Deputy 攻撃（`CLOUD-SEC-002`）、自動リフレッシュなしの一時認証情報の静的または `ThreadLocal` 保持（`CLOUD-SEC-003`）、および本番コンテナ環境での寛容なデフォルト認証情報プロバイダーチェーン（`CLOUD-SEC-004`）を検出します。
- **Bouncy Castle OpenPGP 署名および Detached Armor 暗号検証器 (`OpenPgpVerifier`)**:
  Java Bouncy Castle PGP（`org.bouncycastle.openpgp`）実装に対する静的 AST およびキーリングセキュリティ監査を実行します。デタッチド署名の信頼前に署名サブキーの有効期限や失効確認を省略する処理（`PGP-SEC-001`）、MD5・SHA-1・RIPEMD160 といった非推奨ダイジェストアルゴリズムの指定（`PGP-SEC-002`）、マスター鍵フィンガープリント許可リスト検証なしの公開キーリング読み込み（`PGP-SEC-003`）、およびクリアテキストヘッダーや CRC-24 チェックサム検証を欠く `ArmoredInputStream`（`PGP-SEC-004`）を検出します。
- **Java Native Interface (JNI) 境界サニタイズおよび生ポインタ安全性監査器 (`JniBoundaryAuditor`)**:
  Java `native` メソッドバインディングと随伴する C/C++ ブリッジ実装間のクロス言語境界を解析します。境界チェックなしでネイティブメソッドへ渡される未検証配列オフセットおよび長さ引数（`JNI-SEC-001`）、ネイティブメモリリークと JVM ヒープピン留めを引き起こす `ReleaseByteArrayElements` / `ReleaseStringUTFChars` 解放呼び出しの欠落（`JNI-SEC-002`）、ネイティブ復帰前の未検査 JNI 例外状態（`ExceptionCheck()`）（`JNI-SEC-003`）、および絶対パスや SHA-256 検証なしの危険なネイティブライブラリ読み込み（`JNI-SEC-004`）を検出します。
- **Java Security Manager 非推奨化およびモダン SM-Free アーキテクチャ検証器 (`SecurityManagerAuditor`)**:
  非推奨となった `System.setSecurityManager()` および `AccessController.doPrivileged()` の使用箇所（JEP 411 / JEP 486）を監査する移行アナライザー兼 OpenRewrite レシピ合成器です（`SM-MIG-001`）。カスタム `SecurityManager` サブクラスにおける寛容な権限オーバーライド（`SM-SEC-002`）、OS コンテナサンドボックスを伴わないインプロセス SecurityManager 依存の構造的欠陥（`SM-SEC-003`）を特定し、OpenRewrite 近代化レシピを自動生成（`SM-SEC-004`）します。

- **Java Flight Recorder (JFR) カスタムイベントおよび機密テレメトリ漏洩検証器 (`JfrEventAuditor`)**:
  OpenJDK Java Flight Recorder（`jdk.jfr.Event`）のカスタムイベントパブリッシャーおよび記録設定を検査する静的 AST および `.jfc` XML プロファイルセキュリティ監査を実行します。フライトレコーダーバッファへ継続出力される機密認証情報、パスワード、暗号鍵、トークン、PIN、マイナンバー等の漏洩（`JFR-SEC-001`）、高スループット環境下で `@Threshold` や `@StackTrace(false)` を欠く無制限イベントバッファ割り当て（`JFR-SEC-002`）、`FlightRecorderMXBean` を公開する未認証 JMX フライトレコーディングのリモートトリガー（`JFR-SEC-003`）、`/tmp` 内の無制限ファイルパスを許可する安全でない JFC ディスクプロファイル（`JFR-SEC-004`）を高精度に検出します。
- **エンタープライズ OIDC / OAuth 2.1 相互TLS所持証明 (MTLS PoP) および DPoP トークンバインディング監査器 (`DpopMtlsAuditor`)**:
  所持証明の実証（DPoP - RFC 9449）および証明書バインド型アクセストークン（RFC 8705）を適用する Spring Security OAuth 2.0 / Nimbus SDK 実装を監査します。`cnf` 指紋クレームを検証せず DPoP/MTLS エンドポイントで非バインド Bearer トークンを受け入れるリソースサーバー（`OAUTH-SEC-001`）、JTI リプレイキャッシュの欠落や過剰なクロックスキュー許容による DPoP 証明リプレイ脆弱性（`OAUTH-SEC-002`）、認可コードインジェクションおよび不安全な PKCE 構成（`OAUTH-SEC-003`）、非 mTLS エンドポイントを介した平文クレデンシャルによる不安全なクライアント認証情報フロー（`OAUTH-SEC-004`）を高精度に検出します。
- **静的シークレットゼロ化 (Zeroization) および JVM ネイティブヒープスカベンジングセキュリティ検証器 (`SecretZeroizationVerifier`)**:
  Java および Kotlin コードベースにおける機密認証情報のメモリライフサイクルを監査します。タイムリーなヒープ消去を妨げるパスワード、対称鍵、マスタートークンへの不変 `String` 宣言（`ZERO-SEC-001`）、機密可変配列に対する `finally` ブロックまたは `close()` メソッド内での `Arrays.fill(..., 0)` ゼロ化呼び出しの欠落（`ZERO-SEC-002`）、シークレット byte/char 配列の静的またはシングルトン保持（`ZERO-SEC-003`）、`new String()`、`Arrays.toString()`、ロガー呼び出しを介したシークレット配列の不安全な文字列化およびログ出力（`ZERO-SEC-004`）を精密にフラグ付けします。
- **分散トレーシング W3C TraceContext & Baggage 汚染相関分析器 (`DistributedTraceAuditor`)**:
  OpenTelemetry Java SDK、Micrometer Tracing、Spring Cloud Sleuth の統合に対する静的 AST および分散トレーシング構成を監査します。改行（`\r\n`）、カンマ、セミコロンのサニタイズなしに OpenTelemetry Baggage または W3C TraceContext ヘッダー（`traceparent`/`tracestate`）へユーザー入力を直接注入するヘッダー分割攻撃（`TRACE-SEC-001`）、長さ制限なしに生のリクエスト本文や動的ユーザーキーを Span 属性として記録するカーディナリティ DoS（`TRACE-SEC-002`）、Bearer トークン、API キー、パスワードなどの機密認証情報の Span 記録（`TRACE-SEC-003`）、未検証のアップストリーム traceparent なりすまし（`TRACE-SEC-004`）を高精度に検出します。
- **エンタープライズ Kerberos / SPNEGO チケットリプレイ & GSS-API クレデンシャル監査器 (`KerberosGssAuditor`)**:
  Java GSS-API（`GSSContext`）、JAAS `Krb5LoginModule`、Spring Security Kerberos 構成を監査します。`krb5.conf` 内のリプレイキャッシュ無効化（`rcache=none`）および `GSSContext.acceptSecContext()` でのリプレイ検出検証欠如（`KERB-SEC-001`）、SPNEGO セキュリティコンテキストでの相互認証欠如（`KERB-SEC-002`）、S4U2Proxy 制約のない無制限クレデンシャル委任（`requestCredDeleg(true)`）（`KERB-SEC-003`）、`krb5.conf` 内の脆弱な暗号化スイート（`des-cbc-md5`, `rc4-hmac`）や過剰なチケット有効期間（> 24時間）（`KERB-SEC-004`）を精密に監査します。
- **Java Cryptography Architecture (JCA) カスタムプロバイダー完全性検証器 (`JcaProviderVerifier`)**:
  カスタム `java.security.Provider` 登録、SPI エンジン実装（`CipherSpi`, `SignatureSpi`, `MacSpi`）、`java.security` プロパティを監査します。未検証のカスタムセキュリティプロバイダーを優先度 1 位（`Security.insertProviderAt(provider, 1)`）で動的登録するハイジャック（`JCA-SEC-001`）、実行時 JAR コード署名および CodeSource 証明書検証の欠如（`JCA-SEC-002`）、`SignatureSpi` や `CipherSpi` での `MessageDigest.isEqual()` 代替の `Arrays.equals()` によるタイミングサイドチャネル（`JCA-SEC-003`）、`java.util.Random` や固定ゼロ定数による不安全な IV/Nonce 生成（`JCA-SEC-004`）を検出します。

- **ゼロトラスト SPIFFE/SPIRE ワークロードID & mTLS SAN 検証器 (`SpiffeWorkloadVerifier`)**:
  カスタム X.509 `TrustManager` 実装、`SSLParameters`、SPIFFE ID 検証ルーチンおよび SPIRE エージェント/サーバー設定ファイル（`.conf`, `.yaml`）を静的監査します。mTLS ハンドシェイクでの SPIFFE ID 検証漏れやワイルドカード SAN 受容（`SPIFFE-SEC-001`）、SPIRE Workload API ソケットによる動的ローテーションのない静的 SVID キャッシュ（`SPIFFE-SEC-002`）、JWT-SVID Audience 検証欠如（`SPIFFE-SEC-003`）、ワークロード接続障害時の暗号化なし平文フォールバック（`SPIFFE-SEC-004`）を検出します。
- **Netty Direct ByteBuf オフヒープメモリリーク & プロファイラー (`NettyLeakDetector`)**:
  Netty チャネルパイプラインハンドラー、参照カウントライフサイクル、JVM 設定を監査します。`ChannelInboundHandler` における `ReferenceCountUtil.release()` や `fireChannelRead()` 委譲漏れによるダイレクトバッファ解放漏れ（`NETTY-SEC-001`）、本番環境でのリーク検出無効化 `-Dio.netty.leakDetection.level=DISABLED|SIMPLE`（`NETTY-SEC-002`）、ループ内での無制限な直接バッファ割り当て（`NETTY-SEC-003`）、参照カウント解放後使用（Use-After-Free）および二重解放（Double-Free）（`NETTY-SEC-004`）を検出します。
- **GraalVM Substrate VM Polyglot ゲストスクリプト隔離監査器 (`PolyglotIsolationAuditor`)**:
  多言語スクリプト実行環境（JS/TS, Python, Ruby, WASM）における GraalVM Polyglot `Context.Builder` 設定を監査します。`HostAccess.ALL` による無制限ホストリフレクション（`POLY-SEC-001`）、過剰なゲスト特権付与（`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`）（`POLY-SEC-002`）、スクリプト実行タイムアウト・命令文制限の欠如による DoS（`POLY-SEC-003`）、ゲストスクリプトバインディングへの高特権 Java ホストオブジェクト直接注入（`POLY-SEC-004`）を検出します。
- **Java 25 Ahead-of-Time (AOT) キャッシュ & クラス事前初期化検証器 (`AotCacheVerifier`)**:
  Project Leyden CDS / Java 25 AOT ヒープアーカイブおよび静的初期化ブロック（`<clinit>`）、静的フィールド、JVM AOT オプションを監査します。ネイティブヒープアーカイブに永久直列化される可変シークレットや API 認証情報（`AOT-SEC-001`）、起動プロセス間で同一の疑似乱数列を生じる PRNG / シード事前ベイク（`AOT-SEC-002`）、ビルド環境のホスト状態固定（`AOT-SEC-003`）、バイトコード検証無効化（`-Xverify:none`）や検証省略（`-XX:-VerifyAOTCache`）（`AOT-SEC-004`）を検出します。
- **Jakarta REST & MicroProfile リアクティブセキュリティストリーム検証器 (`ReactiveStreamVerifier`)**:
  Project Reactor (`Flux`/`Mono`)、SmallRye Mutiny (`Multi`/`Uni`)、RxJava 3、Jakarta REST SSE エンドポイントのパイプラインを監査します。背圧機構を欠いた無限 SSE ストリーム DoS（`REAC-SEC-001`）、スレッド切替時のセキュリティコンテキスト消失・テナント間漏洩（`REAC-SEC-002`）、認証認可例外を捕捉して正常値を返す危険なフォールバック（`REAC-SEC-003`）、容量制限のないストリーム取り込み（`REAC-SEC-004`）を検出します。
- **ハードウェアセキュリティモジュール (HSM) & SunPKCS11 ネイティブ鍵ライフサイクル監査器 (`HsmKeyAuditor`)**:
  SunPKCS11 設定ファイルおよびソースコードを監査し、AWS CloudHSM、Google Cloud HSM、Azure Key Vault Managed HSM 等のクラウド HSM や OASIS PKCS#11 連携における平文 PIN / パスワード露出（`HSM-SEC-001`）、セッション未解放および並行ハンドル再利用（`HSM-SEC-002`）、FIPS 140 無効化や秘密鍵抽出可能属性（`CKA_EXTRACTABLE=true`）（`HSM-SEC-003`）、トークン異常時のソフトウェアキーストアへの暗黙フォールバック（`HSM-SEC-004`）を検出します。
- **AI/ML深層学習モデルデシリアライズ & テンソルメモリ監査器 (`AimlModelAuditor`)**:
  Java ONNX Runtime, Deep Java Library (DJL), TensorFlow Java, PMMLモデルのロードおよび推論パイプラインを静的・マニフェスト両面から全数監査します。暗号学的SHA-256ダイジェスト検証のない重みロード(`AIML-SEC-001`)、未検証カスタム演算子DLL/SOによる任意のネイティブコード実行(`AIML-SEC-002`)、ドメイン許可リストのないリモートモデルSSRF取得(`AIML-SEC-003`)、上限のないテンソル次元割り当てによるJVM強制終了(`AIML-SEC-004`)を検出します。
- **ポスト量子暗号 (PQC) & NIST FIPS 203/204移行検証器 (`PqcValidator`)**:
  ショアのアルゴリズムにより量子計算機上で多項式時間内に解読可能な古典非対称公開鍵暗号(RSA, ECDSA, ECDH, DSA)を特定(`PQC-SEC-001`)し、NIST最終標準(FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA)への安全な移行を支援します。ドラフトパラメータの残存(`PQC-SEC-002`)、TLSにおけるハイブリッドDual-KEM(`X25519MLKEM768`)の欠如(`PQC-SEC-003`)、古典暗号への非保護ダウングレード交渉(`PQC-SEC-004`)を検出し、コード移行計画を自動出力します。
- **サプライチェーンSBOM VEXグラフ & 継続的依存関係ファイアウォール (`DependencyFirewall`)**:
  ビルドマニフェストの依存関係と静的コールグラフを照合し、Log4j `JndiLookup`、Spring4Shell、Fastjsonなどの重大CVE脆弱性メソッドがアプリケーションのエントリポイントから実際に到達可能かを検証(`FW-SEC-001`)します。タイポスクワッティング(`FW-SEC-002`)、未固定SNAPSHOT依存(`FW-SEC-003`)、平文HTTPリポジトリ(`FW-SEC-004`)をブロックし、到達不能な依存関係に対して標準VEX `code_not_reachable` 正当化理由を自動付与します。
- **Java 21 Project Loom 仮想スレッド & 構造化並行性アナライザー (`VirtualThreadAnalyzer`)**:
  Java 21+ Project Loom アプリケーションを高精度に静的解析し、`synchronized` スコープでのキャリアスレッド固定化ハザード（`LOOM-SEC-001`）、大規模仮想スレッド割り当て時の非制限 `ThreadLocal` メモリ・セキュリティコンテキスト漏洩（`LOOM-SEC-002`）、`StructuredTaskScope` の協調的キャンセルおよびタイムアウト欠陥（`LOOM-SEC-003`）、共有可変コレクションのデータ競合ハザード（`LOOM-SEC-004`）を検出します。
- **OpenRewrite 自律型セキュリティレシピランナー & 意味論的リファクタリング (`RecipeRunner`)**:
  宣言的 AST 変換エンジンにより、Jakarta EE 名前空間移行（`javax.*` から `jakarta.*`)、Spring Security 6 のラムダ DSL および `requestMatchers` への移行、レガシー暗号（MD5/DES）から最新規格（SHA-256/AES-GCM）への近代化、パラメータ化ロギング、OWASP XXE 対策セキュアファクトリを安全に適用します。標準的な `.patch` 差分出力、シミュレーション検証、インプレース修正をサポートします。
- **マルチアーキテクチャ GraalVM ネイティブイメージ & JNI メモリ安全性検証器 (`NativeMemoryAuditor`)**:
  GraalVM ネイティブイメージ記述子（`reflect-config.json`, `jni-config.json`）における機密な JVM 内部構造のリフレクション公開（`GRAAL-SEC-001`）、Java 22+ Panama Foreign Function & Memory (FFM) API による無制限メモリ再解釈（`FFM-SEC-001`）および解放後使用（Use-After-Free）ハザード（`FFM-SEC-002`）、レガシー JNI ブリッジにおけるバッファ境界検証漏れ（`JNI-SEC-001`）を低レベルで監査します。
- **暗号化VEX証明エンジン (`VexAttestation`)**:
  CycloneDX v1.5 BOMおよびSPDX v3.0 JSON-LD形式で機械可読な脆弱性悪用可能性交換（VEX）文書を生成します。標準化された分析ステータスと正当化理由を付与し、in-toto v1.0 Statementにカプセル化。Node.js標準の`crypto`モジュールを使用してEd25519およびECDSA（P-256）鍵ペアによるDSSE（Dead Simple Signing Envelope）署名と検証を実行します。
- **WebAssembly (WASM) サンドボックス実行時ポリシー検証 (`WasmPolicyAuditor`)**:
  `.wasm`バイナリのバイトコードをLEB128整数、セクション定義、ホストインポートレベルで検査。無制限の線形メモリ割り当て（`WASM-SEC-001`）、危険なWASIホスト機能（`WASM-SEC-002`）、リフレクション/JNI漏洩（`WASM-SEC-003`）、未検証バイナリ読み込み（`WASM-SEC-004`）を検出し、最小権限WASIサンドボックスポリシーを自動合成します。
- **自律型CI/CD PRレビューボット (`PrReviewer` & `PrDiffParser`)**:
  Unified Git差分をパースし、SAST/SCA検出結果を変更行と照合して新規導入された脆弱性と既存のベースラインを精密に分離します。GitHub Pull Request Review API準拠のペイロードを生成し、`PatchGenerator`によるインライン自動修正提案（`\`\`\`suggestion`）を自動付与します。
- **分散CIクラウドキャッシュ (`DistributedCache`)**:
  CI環境における重複AST解析とテイント追跡を削減します。ローカルストレージ、HTTP RESTエンドポイント、サードパーティSDK不要のネイティブSigV4署名付きAWS S3 / Google Cloud Storageバケットをサポートします。
- **SASTエクスプロイト検証およびPoC自動合成器 (`PoCSynthesizer` & `ConstraintSolver`)**:
  テイントパスに沿ったAST分岐条件をシンボリックに解決し、即座に実行可能なcurlコマンド、Python検証スクリプト、JUnit 5テストハーネスを自動合成して危険なシンクへの到達可能性を実証します。
- **Linux eBPFカーネル観測性およびTetragon動的ポリシー (`EbpfPolicyGenerator`)**:
  SAST検出結果をLinuxカーネルトレースポイント（`execve`, `openat`, `connect`, `mprotect`）に直接マッピングし、`bpftrace`スクリプト、Cilium Tetragon Kubernetes `TracingPolicy`マニフェスト、libbpf C言語プログラムを出力します。
- **Kotlin 1.9/2.0+ Pratt構文解析パーサー (`KotlinParser`)**:
  Kotlinファイル（`.kt`, `.kts`）をネイティブにパース。クラス、データクラス、Sealedクラス、拡張関数、ラムダ式、Null安全演算子、文字列テンプレートを正確に解析します。
- **Androidマニフェストおよびモバイルセキュリティ監査 (`ManifestAuditor` & `AndroidSecurityRules`)**:
  `AndroidManifest.xml`の静的解析により、未保護公開コンポーネント（`ANDROID-SEC-001`）、未検証ディープリンク（`ANDROID-SEC-002`）、デバッグフラグ（`ANDROID-SEC-003`）を検出し、WebViewの危険なブリッジや可変PendingIntentを特定します。
- **クラウドネイティブマイクロサービス分散テイント追跡 (`DistributedCallGraph`)**:
  Spring Cloud OpenFeign、RESTコントローラー、gRPCスタブ、Kafka/RabbitMQイベントバスにわたるマルチサービストポロジーをマッピングし、ネットワーク境界を越えるデータフローを追跡します。
- **動的DASTファジングシード生成器 (`FuzzSeedGenerator`)**:
  静的解析結果をカバレッジガイド型ファザーに連携し、Jazzer用Javaテストハーネス、AFL++ / LibFuzzer用辞書、シンク別バイト注入シードを生成します。
- **マルチスレッドワーカープール (`WorkerPool`)**:
  `node:worker_threads`を活用してCPUコア全体でAST構築とルール評価を並行処理し、キュー背圧制御とゾンビプロセスの完全排除を保証します。
- **エンタープライズモノレポクロスモジュールテイント解析 (`MonorepoGraph`)**:
  Maven `<modules>`およびGradle `include`を自動解決し、Web層コントローラーからDBシンクまでのモジュール間データフローを追跡します。
- **リアルタイムアドバイザリストリームおよびオフライン暗号スナップショット (`AdvisoryStream`)**:
  OSV v1およびGHSAデータベースを統合し、エアギャップ環境向けにSHA-256整合性検証付きオフラインスナップショットを提供します。
- **SARIFベースライン抑制ストア (`SuppressionStore`)**:
  `.sarif-suppressions.json`ストアを行ハッシュ（SHA-256 `lineHash`）で管理し、コードリファクタリングに伴う行ずれでもトリアージ状態を維持します。

</details>

---

## 主要な機能

1. **外部ランタイム依存ゼロ（Zero-Dependency）**: Node.js標準モジュール（`node:fs`, `node:path`, `node:crypto`, `node:worker_threads`）のみで動作し、追加の外部ライブラリやJVMは不要です。
2. **Project Loom 仮想スレッド & 並行性競合ハザードアナライザー**: Java 21+ `synchronized` スコープでのキャリアスレッド固定化（`LOOM-SEC-001`）、無制限 `ThreadLocal` メモリ漏洩（`LOOM-SEC-002`）、`StructuredTaskScope` キャンセル欠陥（`LOOM-SEC-003`）、共有可変状態のデータ競合（`LOOM-SEC-004`）を検出します。
3. **OpenRewrite 自律型宣言的セキュリティレシピランナー**: Jakarta EE（`javax.*` -> `jakarta.*`)、Spring Security 6（ラムダ DSL）、暗号近代化（MD5/DES -> SHA-256/AES-GCM）、パラメータ化ロギング、OWASP XXE 対策セキュアファクトリのリファクタリングを自動実行します。
4. **GraalVM ネイティブイメージ & Panama FFM メモリ安全性検証器**: GraalVM リフレクション記述子の内部型公開（`GRAAL-SEC-001`）、Java 22+ Panama FFM 無制限メモリ再解釈（`FFM-SEC-001`）および解放後使用（`FFM-SEC-002`）、JNI バッファ境界未検証（`JNI-SEC-001`）を監査します。
5. **暗号化VEX証明エンジン**: CycloneDX v1.5およびSPDX v3.0形式をサポートし、Ed25519/ECDSA署名付きin-toto DSSEエンベロープを生成します。
6. **WebAssemblyサンドボックスポリシー検証**: `.wasm`バイナリのメモリ上限・WASIシステムコール検査および最小権限ポリシー合成を行います。
7. **自律型CI/CD PRレビューボット**: Git差分の変更行を精密照合し、新規導入脆弱性の特定とインライン自動修正パッチ提案を行います。
8. **分散CIクラウドキャッシュ**: ローカルファイルシステム、HTTP REST、ネイティブSigV4署名によるAWS S3 / GCSに対応し、CIランナー間のキャッシュを同期します。
9. **自動エクスプロイト検証およびPoC合成器**: ASTパス制約を解決し、curlコマンド、Python検証スクリプト、JUnit 5テストハーネスを自動合成します。
10. **Linux eBPF観測性およびTetragonポリシーエンジン**: SAST結果をbpftraceスクリプト、Cilium Tetragon Kubernetes TracingPolicy、libbpf Cプローブに変換します。
11. **Java & Kotlin両対応のPratt構文解析パーサー**: Java 8〜21+のレコードやパターンマッチングに加え、Kotlin 1.9/2.0+の拡張関数、ラムダ、文字列テンプレートを高速パースします。
12. **Androidセキュリティおよびマニフェスト監査**: `AndroidManifest.xml`のコンポーネント公開設定、未検証ディープリンク、危険な実行フラグ、WebView・PendingIntentの脆弱性を自動検出します。
13. **クラウドネイティブマイクロサービス分散テイント追跡**: OpenFeign、gRPC、Kafka/RabbitMQを経由するマイクロサービス間の分散データフローを追跡します。
14. **動的DASTファジングコーパスおよびJazzerハーネス合成**: 静的SASTで検出したテイントパスを検証するためのJazzerテストハーネス、AFL++辞書、シード入力を自動生成します。
15. **マルチスレッドワーカープールスキャンエンジン**: CPUコア数に応じた並列処理により、大規模なエンタープライズモノレポを高速スキャンします。
16. **エンタープライズモノレポクロスモジュールテイント解析**: Maven `<modules>`およびGradle `include`全体の呼び出し関係とテイント伝播を追跡します。
17. **リアルタイムOSV脆弱性ストリームおよびオフライン暗号化スナップショット**: 最新の脆弱性データベースを統合し、エアギャップ環境向けのSHA-256整合性検証付きスナップショットを提供します。
18. **SARIFベースライン抑制ストア**: SHA-256行ハッシュによるコード行ドリフト耐性と有効期限追跡を備えたトリアージストアを内蔵しています。
19. **高精度なプロシージャ間データフロー解析**: 戻り値追跡、`StringBuilder`蓄積、検証済みサニタイザーによる中和処理を正確に評価します。
20. **12大OWASP 2026セキュリティルール内蔵**: Log4Shell、安全でないデシリアライゼーション、OSコマンドインジェクション、SQLi、SpEL、SSRF、XXEなどを網羅します。
21. **多形式マニフェストSCAエンジン**: Maven `pom.xml`の再帰的プロパティ展開とGradleマニフェストを正確にパースします。
22. **永続的SHA-256増分キャッシュ**: 変更のないファイルを暗号化ハッシュでスキップし、サブ秒単位の増分スキャンを実現します。
23. **自動修復パッチおよびUnified Diff生成**: 発見された脆弱性に対して検証済みの修正パッチ（`.patch`）を生成し、`--remediate`で直接適用できます。
24. **Language Server Protocol（LSP v3.17）デーモン**: エディタと連携したリアルタイム診断とワンクリックでのクイックフィックスを提供します。
25. **厳格な偽陽性ゼロ化**: 脆弱なコードでは100%の検出率を、サニタイズされた安全なコードでは0%の偽陽性率を実証しています。
26. **AI/ML深層学習モデルデシリアライズ & テンソルメモリ監査**: Java ONNX Runtime, DJL, TensorFlow Java, PMMLモデル重み完全性検証(`AIML-SEC-001`)、カスタム演算子実行(`AIML-SEC-002`)、リモートモデルSSRF(`AIML-SEC-003`)、非制限テンソル割り当て(`AIML-SEC-004`)を監査します。
27. **ポスト量子暗号 (PQC) & NIST FIPS移行検証**: ショアのアルゴリズムに脆弱な古典公開鍵暗号を検出し(`PQC-SEC-001`)、ドラフトパラメータ(`PQC-SEC-002`)、TLSハイブリッドDual-KEM欠如(`PQC-SEC-003`)、ダウングレードハザード(`PQC-SEC-004`)を検証してFIPS 203/204移行計画を自動生成します。
28. **サプライチェーン継続的依存関係ファイアウォール & VEX到達性検証**: マニフェスト依存関係と静的コールパスを照合して重大CVEの実行到達性を判定(`FW-SEC-001`)し、タイポスクワッティング(`FW-SEC-002`)、SNAPSHOT依存(`FW-SEC-003`)、平文HTTP(`FW-SEC-004`)をブロックしてVEX正当化理由を自動合成します。
29. **Java 25 Ahead-of-Time (AOT) キャッシュ & クラス事前初期化検証器**: Project Leyden CDS / Java 25 AOT ヒープアーカイブおよび静的初期化ブロック（`<clinit>`）における可変シークレット固定（`AOT-SEC-001`）、PRNG シード事前ベイク（`AOT-SEC-002`）、ビルド時ホスト環境キャプチャ（`AOT-SEC-003`）、不安全な Leyden 設定（`AOT-SEC-004`）を監査します。
30. **Jakarta REST & MicroProfile リアクティブセキュリティストリーム検証器**: リアクティブストリーミングパイプライン（Project Reactor, SmallRye Mutiny, RxJava 3, Jakarta REST SSE）における背圧なし無制限 SSE DoS（`REAC-SEC-001`）、コンテキスト伝播漏れ（`REAC-SEC-002`）、エラー揉み消し（`REAC-SEC-003`）、未制限ストリーム取り込み（`REAC-SEC-004`）を検出します。
31. **ハードウェアセキュリティモジュール (HSM) & SunPKCS11 鍵ライフサイクル監査器**: クラウド HSM（AWS CloudHSM, Google Cloud HSM, Azure Key Vault Managed HSM）および SunPKCS11 設定 / コードの平文 PIN（`HSM-SEC-001`）、セッション未解放（`HSM-SEC-002`）、鍵抽出可能属性（`CKA_EXTRACTABLE=true`）（`HSM-SEC-003`）、トークン障害時のソフトウェアキーストアフォールバック（`HSM-SEC-004`）を監査します。
32. **ゼロトラスト SPIFFE/SPIRE ワークロードID & mTLS SAN 検証器**: カスタム TrustManager および SPIRE 設定ファイル内の SPIFFE ID 検証漏れ（`SPIFFE-SEC-001`）、動的ローテーションなしの静的 SVID キャッシュ（`SPIFFE-SEC-002`）、JWT-SVID Audience バイパス（`SPIFFE-SEC-003`）、平文フォールバック（`SPIFFE-SEC-004`）を検出します。
33. **Netty Direct ByteBuf オフヒープメモリリーク検出器 & プロファイラー**: Netty チャネルハンドラーの受信 ByteBuf 解放漏れ（`NETTY-SEC-001`）、本番環境でのリーク検出無効化設定（`NETTY-SEC-002`）、ホットループ内での無制限直接バッファ割り当て（`NETTY-SEC-003`）、参照カウント Use-After-Free / Double-Free（`NETTY-SEC-004`）を検出します。
34. **GraalVM Substrate VM Polyglot ゲストスクリプト隔離監査器**: 多言語 Polyglot コンテキストにおける HostAccess.ALL による無制限ホストリフレクション（`POLY-SEC-001`）、過剰なゲスト権限（`allowAllAccess`, `allowNativeAccess` 等）（`POLY-SEC-002`）、リソース制限およびタイムアウト欠如（`POLY-SEC-003`）、高特権 Java オブジェクトのスクリプトバインディング注入（`POLY-SEC-004`）を検出します。
35. **分散トレーシング W3C TraceContext & Baggage 汚染相関分析器**: OpenTelemetry および W3C 分散トレース伝播における未エスケープ Baggage ヘッダー注入（`TRACE-SEC-001`）、未切り捨て Span 属性メモリ DoS（`TRACE-SEC-002`）、認証情報および PII の Span 属性漏洩（`TRACE-SEC-003`）、未検証アップストリーム traceparent なりすまし（`TRACE-SEC-004`）を監査します。
36. **エンタープライズ Kerberos / SPNEGO チケットリプレイ & GSS-API クレデンシャル監査器**: Java GSS-API、JAAS、Spring Security Kerberos におけるリプレイキャッシュ無効化（`KERB-SEC-001`）、相互認証欠如（`KERB-SEC-002`）、無制限クレデンシャル委任（`KERB-SEC-003`）、krb5.conf 内の脆弱な暗号化および過剰チケット有効期間（`KERB-SEC-004`）を監査します。
37. **Java Cryptography Architecture (JCA) カスタムプロバイダー完全性検証器**: カスタムプロバイダーの位置 1 ハイジャック（`JCA-SEC-001`）、JAR コード署名検証欠如（`JCA-SEC-002`）、SPI バイト比較タイミングサイドチャネル（`JCA-SEC-003`）、CipherSpi 内の不安全な IV/Nonce 生成（`JCA-SEC-004`）を精密に監査します。
38. **Java Flight Recorder (JFR) カスタムイベントおよび機密テレメトリ漏洩検証器**: OpenJDK JFR カスタムイベントパブリッシャーおよび `.jfc` プロファイルを検査し、機密認証情報および PII 漏洩（`JFR-SEC-001`）、高スループット下の無制限イベントバッファ割り当て（`JFR-SEC-002`）、未認証 JMX レコーディングトリガー（`JFR-SEC-003`）、不安全な JFC ファイルパス（`JFR-SEC-004`）を監査します。
39. **エンタープライズ OIDC / OAuth 2.1 相互TLS所持証明 (MTLS PoP) および DPoP トークンバインディング監査器**: Spring Security OAuth2 および Nimbus SDK 実装において、DPoP/MTLS エンドポイントでのトークンバインディング検証欠落（`OAUTH-SEC-001`）、DPoP 証明リプレイ脆弱性（`OAUTH-SEC-002`）、認可コードインジェクションおよび不安全な PKCE（`OAUTH-SEC-003`）、不安全なクライアントクレデンシャル送信（`OAUTH-SEC-004`）を厳格に監査します。
40. **静的シークレットゼロ化 (Zeroization) および JVM ネイティブヒープスカベンジングセキュリティ検証器**: パスワードおよび暗号鍵に対する不変 `String` 使用（`ZERO-SEC-001`）、`finally` ブロック内での `Arrays.fill(..., 0)` ゼロ化欠落（`ZERO-SEC-002`）、静的シークレット配列の残存（`ZERO-SEC-003`）、不安全な文字列化およびログ漏洩（`ZERO-SEC-004`）を精密に検証します。
41. **Bouncy Castle OpenPGP 署名および Detached Armor 暗号化検証器**: OpenPGP 署名検証におけるサブキー有効期限検証欠落（`PGP-SEC-001`）、脆弱な MD5/SHA-1 ダイジェスト（`PGP-SEC-002`）、キーリング完全性および指紋検証欠落（`PGP-SEC-003`）、未検査 Armored ASCII ストリーム（`PGP-SEC-004`）を監査します。
42. **Java Native Interface (JNI) 境界安全性および生ポインタ監査器**: Java ネイティブメソッドおよび C/C++ ブリッジにおける未検証配列オフセット/長さ演算（`JNI-SEC-001`）、クリティカルバッファ解放欠落によるメモリリーク（`JNI-SEC-002`）、未検査 JNI 例外状態（`JNI-SEC-003`）、非信頼共有ライブラリ読み込み（`JNI-SEC-004`）を監査します。
43. **Java Security Manager 非推奨化およびモダン SM-Free アーキテクチャ検証器**: 非推奨 `System.setSecurityManager()` および `AccessController.doPrivileged()` 呼び出し（`SM-MIG-001`）、カスタム SecurityManager の特権昇格迂回（`SM-SEC-002`）、インプロセス SM の構造的欠陥（`SM-SEC-003`）、自動 OpenRewrite 移行レシピ生成（`SM-SEC-004`）を監査します。
44. **Java HTTP/2 & HTTP/3 Rapid Reset およびストリーム多重化 DoS 監査器**: Rapid Reset ストリーム取消フラッド（CVE-2023-44487）（`H2-SEC-001`）、無制限並行ストリーム（`H2-SEC-002`）、HPACK 展開メモリ爆弾（`H2-SEC-003`）、CONTINUATION フレームフラッド（`H2-SEC-004`）を検出します。
45. **Jakarta JSON Processing (JSON-P) & JSON-B 無限再帰およびパーサー爆弾検証器**: 再帰逆シリアライズスタック枯渇（`JSON-SEC-001`）、StreamReadConstraints 欠落（`JSON-SEC-002`）、多相的デフォルトタイピング RCE（`JSON-SEC-003`）、BigDecimal/BigInteger 精度非制限 DoS（`JSON-SEC-004`）を検出します。
46. **AWS SDK v2 & Azure Identity クラウド認証情報 IMDSv1 SSRF および STS セッション乗っ取り監査器**: EC2 IMDSv1 SSRF フォールバック（`CLOUD-SEC-001`）、AssumeRole 時 externalId 欠落による Confused Deputy（`CLOUD-SEC-002`）、静的一時トークン持続性（`CLOUD-SEC-003`）、過剰に寛容なデフォルト認証情報チェーン（`CLOUD-SEC-004`）を検出します。
47. **Apache Pulsar & RabbitMQ AMQP メッセージルーティングおよび DLQ インジェクション監査器**: 動的ルーティングキーインジェクション（`AMQP-SEC-001`）、未確認 DLQ 無限ポイズンピル再配信ループ（`AMQP-SEC-002`）、マルチテナント名前空間内のエンドツーエンド暗号化欠落（`AMQP-SEC-003`）、平文ブローカー接続フォールバック（`AMQP-SEC-004`）を監査します。
48. **Java Cryptography Extension (JCE) 暗号化秘密鍵および KeyStore PKCS#12 改ざん検証器**: 脆弱な PBE 暗号化アルゴリズム（`KEYSTORE-SEC-001`）、null パスワードでロードされた PKCS#12 の完全性 MAC 検証欠落（`KEYSTORE-SEC-002`）、ハードコードされたキーストアパスワード（`KEYSTORE-SEC-003`）、未解放 PasswordProtection インスタンス（`KEYSTORE-SEC-004`）を監査します。
49. **gRPC Java & Protobuf 無限メッセージ再帰およびリフレクション DoS 検証器**: 無制限最大受信メッセージサイズによる OOM DoS（`GRPC-SEC-001`）、本番プロファイルでのサーバーリフレクション有効化（`GRPC-SEC-002`）、RPC ごとのデッドライン伝播欠落（`GRPC-SEC-003`）、未検証 gRPC メタデータヘッダーインジェクション（`GRPC-SEC-004`）を監査します。
50. **Spring Boot Actuator & Micrometer Prometheus メトリクス公開およびヒープダンプ流出監査器**: Spring Boot Actuator エンドポイントと Micrometer メトリクスにおける無制限 `/actuator/heapdump` 公開によるパスワード・鍵漏洩（`ACTUATOR-SEC-001`）、公開インターフェースでの未認証 Actuator エンドポイント（`ACTUATOR-SEC-002`）、`/actuator/env` でのマスクなし機密環境変数露出（`ACTUATOR-SEC-003`）、無制限ユーザー／IP タグによる Prometheus メトリクスカーディナリティ爆発 DoS（`ACTUATOR-SEC-004`）を監査します。
51. **Redis / Lettuce & Redisson リアクティブ分散ロック競合状態およびコマンドインジェクション検証器**: Jedis、Lettuce、Redisson、Spring Data Redis における `eval()`/`execute()` の動的文字列連結によるコマンドインジェクション（`REDIS-SEC-001`）、ウォッチドッグ自動延長や `finally` ブロックを欠く分散ロック TTL 期限切れ競合ハザード（`REDIS-SEC-002`）、SSL なしの平文接続フォールバック（`REDIS-SEC-003`）、リアクティブパイプラインバッファ無制限増加およびワイルドカードキースキャン（`REDIS-SEC-004`）を監査します。
52. **Apache Dubbo & Hessian2 RPC リモートコード実行およびシリアライズフィルタ検証器**: Apache Dubbo RPC および Hessian2 プロトコルにおける `SerializableClassChecker` フィルタ欠落によるデシリアライズ RCE（`DUBBO-SEC-001`）、外部 IP からの接続を受け付ける未認証 QOS・Telnet 管理インターフェース露出（`DUBBO-SEC-002`）、汎用リフレクション呼び出し（`GenericService.$invoke`）ガジェット操作（`DUBBO-SEC-003`）、平文かつ未認証の ZooKeeper/Nacos レジストリ連携（`DUBBO-SEC-004`）を監査します。
53. **HashiCorp Vault & Transit シークレットエンジン検証器**: Spring Cloud Vault および BetterCloud Vault ドライバーにおけるハードコードされたルートトークン（`VAULT-SEC-001`）、リース更新リスナーの欠落（`VAULT-SEC-002`）、平文トランジットロギング（`VAULT-SEC-003`）、SSL 証明書検証の無効化（`VAULT-SEC-004`）を監査します。
54. **Apache Cassandra & ScyllaDB CQL インジェクション監査器**: DataStax Java ドライバーおよび Spring Data Cassandra における `SimpleStatement` 内の CQL インジェクション（`CASS-SEC-001`）、`ALLOW FILTERING` による全クラスタ走査 DoS（`CASS-SEC-002`）、ノード間 TLS 暗号化の欠落（`CASS-SEC-003`）、非ページネーション結果セットによるメモリ枯渇（`CASS-SEC-004`）を監査します。
55. **Apache Shiro & Spring Security セッションハイジャック検証器**: Apache Shiro および Spring Session におけるハードコードされた AES RememberMe 暗号鍵（`SHIRO-SEC-001`）、セッション固定化脆弱性（`SHIRO-SEC-002`）、URL パストラバーサル迂回（`SHIRO-SEC-003`）、Cookie セキュリティフラグ欠落（`SHIRO-SEC-004`）を監査します。
56. **Netflix Eureka & Spring Cloud Consul サービスディスカバリ検証器**: サービスレジストリエンドポイントにおける未認証登録（`EUREKA-SEC-001`）、mTLS を欠く平文 HTTP ハートビート（`EUREKA-SEC-002`）、インスタンスメタデータ注入によるルーティングポイズニング（`EUREKA-SEC-003`）、未検証 DNS SRV ルックアップ（`EUREKA-SEC-004`）を監査します。
57. **Resilience4j & Hystrix サーキットブレーカーフォールバック監査器**: サーキットブレーカー構成における認可チェックを迂回するサイレントフォールバック例外握りつぶし（`RESIL-SEC-001`）、無制限バルクヘッドスレッドプールキュー容量（`RESIL-SEC-002`）、メトリクスタグへの動的ユーザー入力注入（`RESIL-SEC-003`）、リトライ時のランダムジッター欠落（`RESIL-SEC-004`）を監査します。
58. **Apache Velocity & FreeMarker テンプレートサンドボックス検証器**: テンプレートエンジンにおける動的評価を介したサーバーサイドテンプレートインジェクション（SSTI）（`TEMPLATE-SEC-001`）、安全でない `TemplateClassResolver` リフレクション実行（`TEMPLATE-SEC-002`）、リソースローダーパストラバーサル（`TEMPLATE-SEC-003`）、自動エスケープ無効化（`TEMPLATE-SEC-004`）を監査します。
59. **Apache Camel & Spring Integration ルートインジェクション監査器**: エンタープライズ統合フローにおける動的 Recipient List ルートインジェクション（`CAMEL-SEC-001`）、ルーティングスリップヘッダー改ざん（`CAMEL-SEC-002`）、安全でないアンマーシャリングデシリアライズ（`CAMEL-SEC-003`）、平文ブローカーエンドポイント（`CAMEL-SEC-004`）を監査します。
60. **Micronaut Security & Keycloak OIDC トークン検証器**: トークンリゾルバーおよび Keycloak アダプターにおけるトークン有効期限クロックスキューバイパス（`OIDC-SEC-001`）、JWS `'none'` アルゴリズム受容（`OIDC-SEC-002`）、安全でないリフレッシュトークンローテーション（`OIDC-SEC-003`）、過剰に寛容なコールバック CORS `allow-origin`（`OIDC-SEC-004`）を監査します。
61. **Apache Solr & Elasticsearch Lucene クエリインジェクション検証器**: 検索クライアントにおける生の Lucene クエリインジェクション（`SOLR-SEC-001`）、動的 Painless スクリプトスコア RCE（`SOLR-SEC-002`）、無制限ディープページネーションメモリ DoS（`SOLR-SEC-003`）、平文検索クラスタ通信（`SOLR-SEC-004`）を監査します。
62. **Temporal & Camunda BPMN ワークフロー状態改ざん監査器**: ワークフロー定義および実行クライアントにおける動的シグナル／クエリインジェクション（`WORKFLOW-SEC-001`）、mTLS を欠く未認証クラスタ通信（`WORKFLOW-SEC-002`）、無制限履歴イベントカーディナリティループ DoS（`WORKFLOW-SEC-003`）、非信頼 `DataConverter` デシリアライズ（`WORKFLOW-SEC-004`）を監査します。
63. **Apache Ignite & Hazelcast インメモリデータグリッド（IMDG）検証器**: コンピュートグリッドおよび分散キャッシュにおける不安全なピア・クラスローディング RCE（`IMDG-SEC-001`）、転送時 TLS 暗号化の欠落（`IMDG-SEC-002`）、ハードコードされたクラスタ認証情報（`IMDG-SEC-003`）、未認証管理コンソール公開（`IMDG-SEC-004`）を監査します。
64. **Neo4j & Apache TinkerPop Gremlin グラフクエリインジェクション監査器**: グラフデータベースクライアントにおける生の Cypher/Gremlin クエリインジェクション（`GRAPH-SEC-001`）、無制限可変長リレーションシップ探索深度 DoS（`GRAPH-SEC-002`）、Bolt プロトコル TLS 暗号化欠落（`GRAPH-SEC-003`）、無制限 APOC プロシージャ呼び出し（`GRAPH-SEC-004`）を監査します。
65. **Apache Flink & Spark Streaming ステートストアデシリアライズ監査器**: ストリーミング状態バックエンドにおける不安全な汎用/Kryo シリアライズ（`STREAM-SEC-001`）、分散ストレージ上の非暗号化チェックポイントおよびセーブポイント（`STREAM-SEC-002`）、未検証の状態進化およびスキーマ移行インジェクション（`STREAM-SEC-003`）、無制限 RocksDB ネイティブオフヒープメモリ消費 DoS（`STREAM-SEC-004`）を監査します。
66. **MinIO & AWS S3 Java SDK 署名付きURL流出監査器**: S3 オブジェクトストレージクライアントにおける過度な署名付きURL有効期限（`S3-SEC-001`）、不安全な公開 Canned ACL 割り当て（`S3-SEC-002`）、サーバーサイド暗号化強制の欠落（`S3-SEC-003`）、未検証オブジェクトキーパストラバーサル（`S3-SEC-004`）を監査します。
67. **Apache Pulsar & RabbitMQ デッドレターキュー（DLQ）ポイズンピル検証器**: メッセージコンシューマーにおけるポイズンピル無限再配信ループ（`QUEUE-SEC-001`）、DLQ 保持制限欠落およびブローカーストレージ枯渇（`QUEUE-SEC-002`）、重複排除なしのリプレイストーム（`QUEUE-SEC-003`）、デッドレターキューへの非暗号化機密ペイロード転送（`QUEUE-SEC-004`）を監査します。
68. **Envoy & Spring Cloud Gateway ルートフィルターおよびヘッダースマグリング監査器**: Spring Cloud Gateway ルートおよび Envoy Java コントロールプレーン構成における動的ルート URI インジェクション（`GATEWAY-SEC-001`）、HTTP Hop-by-Hop ヘッダースマグリングおよび未検証 `X-Forwarded-*` 転送（`GATEWAY-SEC-002`）、`RequestRateLimiter` フィルターの欠落（`GATEWAY-SEC-003`）、ワイルドカード CORS Origin 反射（`GATEWAY-SEC-004`）を監査します。
69. **Quarkus & Helidon MicroProfile Fault Tolerance 検証器**: `@Fallback`, `@Bulkhead`, `@Retry`, `@CircuitBreaker` 構成におけるフォールバックターゲット欠落および生例外漏洩（`FAULT-SEC-001`）、無制限バルクヘッドキュー（`FAULT-SEC-002`）、セキュリティメソッドにおける無限リトライまたは `abortOn` 欠落（`FAULT-SEC-003`）、動的サーキットブレーカータグカーディナリティ注入（`FAULT-SEC-004`）を監査します。
70. **Apache Geode & GemFire 分散ロックおよびキャッシュインジェクション監査器**: Geode/GemFire クエリ、管理コンソール、分散ロックにおける生の OQL 連結インジェクション（`GEODE-SEC-001`）、未認証 JMX 露出（`GEODE-SEC-002`）、クラスタ・ロケーター・サーバー SSL/TLS 欠落（`GEODE-SEC-003`）、無制限分散ロックリース（`GEODE-SEC-004`）を監査します。
71. **Apache Airflow & Dagster オーケストレーション監査器**: Apache Airflow Java SDK および Dagster クライアントにおける動的 DAG 実行設定インジェクション（`DAG-SEC-001`）、非推奨の実験的 API および平文認証通信（`DAG-SEC-002`）、XCom デシリアライズ（`DAG-SEC-003`）、無制限バッチ DAG トリガー（`DAG-SEC-004`）を監査します。
72. **Apache Druid & ClickHouse OLAP クエリ監査器**: Druid SQL および ClickHouse JDBC ドライバーにおける動的 SQL 連結（`OLAP-SEC-001`）、無制限ベクトルバッチスキャン（`OLAP-SEC-002`）、未認証コーディネータ露出（`OLAP-SEC-003`）、平文トランスポート（`OLAP-SEC-004`）を監査します。
73. **OpenSearch & Apache Lucene トクナイザーセキュリティ監査器**: カスタム Lucene/OpenSearch トクナイザーおよびプラグインにおける多項式 ReDoS パターン（`SEARCH-SEC-005`）、無制限バイト配列バッファ割り当て（`SEARCH-SEC-006`）、Java Security Manager プラグイン迂回（`SEARCH-SEC-007`）、未認証クラスタ通信（`SEARCH-SEC-008`）を監査します。
74. **Apache Pinpoint & SkyWalking APM エージェント計装監査器**: `ByteBuddy` および `ClassFileTransformer` 計装におけるブートストラップバイトコード注入（`APM-SEC-001`）、未署名エージェントアタッチ（`APM-SEC-002`）、未マスクのトレーススパン機密情報漏洩（`APM-SEC-003`）、未認証コレクタエンドポイント（`APM-SEC-004`）を監査します。
75. **Presto & Trino 分散クエリエンジンセキュリティ検証器**: Trino/Presto `ClientSession` および JDBC 統合におけるセッションプロパティインジェクション（`TRINO-SEC-001`）、動的カタログ SQL 補間（`TRINO-SEC-002`）、未認証コーディネータ HTTP エンドポイント（`TRINO-SEC-003`）、無制限クエリメモリ上限（`TRINO-SEC-004`）を検証します。
76. **Eclipse Mosquitto & HiveMQ MQTT クライアントブローカーセキュリティ検証器**: Paho および HiveMQ Java MQTT クライアント・ブローカー構成における動的トピックフィルタインジェクション（`MQTT-SEC-001`）、永続セッションキュー枯渇（`MQTT-SEC-002`）、平文 `tcp://` ポート 1883 ブローカー接続（`MQTT-SEC-003`）、未認証マルチテナントメッセージペイロード（`MQTT-SEC-004`）を検証します。

---

## インストールとCLI実行例

### スタンドアロンインストール
```bash
# リポジトリのクローン
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore

# CLIをグローバルにリンク (オプション)
npm link
```

### CLIコマンドおよび実行例

```bash
# 1. プロジェクト全体の標準SASTおよびSCAスキャン
node bin/cli.mjs ./src

# 2. マルチスレッド並列スキャンと増分キャッシュ
node bin/cli.mjs . --threads 8 --cache

# 3. クラウドネイティブマイクロサービス分散テイント追跡
node bin/cli.mjs . --microservices

# 4. DASTファジングシードおよびJazzerハーネス生成
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. エンタープライズモノレポクロスモジュール解析
node bin/cli.mjs . --monorepo

# 6. リアルタイムアドバイザリストリーム適用 (SHA-256検証付き)
node bin/cli.mjs . --advisory-file advisories.json

# 7. SARIFベースライン抑制ストアによる監査
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. 正当化理由を付与した新規例外の登録
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "内部プライベートVPC内のバッチクエリ"

# 9. 自動修正パッチ生成 (.patch)
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. ソースコードのインプレース直接修復
node bin/cli.mjs ./src --remediate

# 11. StdioベースのLanguage Server Protocol (LSP v3.17) デーモン
node bin/cli.mjs --lsp

# 12. S3またはHTTPを使用した分散CIキャッシュ同期
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. エクスプロイトPoCおよびJUnit 5検証テストハーネス合成
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. Linux eBPFプローブおよびCilium Tetragonポリシー出力
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. in-toto署名付きCycloneDX v1.5 VEX証明書のエクスポート
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. WebAssemblyサンドボックス実行時監査およびWASIポリシー合成
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. Git diffに基づく自律型CI/CD PRレビューボット
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. Project Loom 仮想スレッドのキャリア固定化およびデータ競合監査
node bin/cli.mjs ./src --audit-loom

# 19. OpenRewrite セキュリティレシピ移行の実行およびパッチ出力
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. GraalVM リフレクション記述子、Panama FFM および JNI メモリ安全性監査
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. AI/ML深層学習モデルロード、カスタム演算子およびテンソルメモリ監査
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. ポスト量子暗号準備度監査および移行計画書生成
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. サプライチェーン継続的依存関係ファイアウォールおよび呼び出し到達性分析
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. Project Leyden AOT キャッシュ事前初期化および JVM フラグ監査
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. Jakarta REST & MicroProfile リアクティブストリームおよび SSE エンドポイント監査
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. ハードウェアセキュリティモジュール (HSM) SunPKCS11 設定および鍵ライフサイクル監査
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. ゼロトラスト SPIFFE/SPIRE ワークロードIDおよび mTLS SAN 監査
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. Netty ByteBuf 参照カウントおよびオフヒープメモリリーク監査
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. GraalVM Polyglot ゲストスクリプト隔離およびサンドボックス権限監査
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. OpenTelemetry 分散トレースおよび W3C baggage 伝播セキュリティ監査
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. Kerberos GSS-API 相互認証およびチケットリプレイ検出監査
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. Java Cryptography Architecture (JCA) カスタムプロバイダー完全性監査
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. Java Flight Recorder (JFR) カスタムイベントおよび .jfc プロファイル監査
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. OAuth 2.1 / OIDC DPoP 所持証明および MTLS トークンバインディング監査
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. 静的シークレットゼロ化およびメモリ衛生状態監査
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json

# 36. Bouncy Castle OpenPGP 署名およびキーリング完全性監査
node bin/cli.mjs ./src --audit-pgp --pgp-report pgp-report.json --pgp-keyring ./secring.gpg

# 37. Java Native Interface (JNI) 境界および生ポインタ安全性監査
node bin/cli.mjs ./src --audit-jni --jni-report jni-report.json

# 38. SecurityManager 非推奨化監査および OpenRewrite 移行レシピ生成
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate

# 39. HTTP/2 Rapid Reset およびストリーム多重化設定監査
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. Jakarta JSON パース再帰およびパーサー爆弾監査
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. Cloud SDK クレデンシャルおよび IMDSv1 SSRF フォールバック監査
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. GraphQL クエリ深度およびスキーマイントロスペクション監査
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. R2DBC リアクティブデータベース SQLi およびプール枯渇監査
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. Zipkin & Jaeger B3 分散トレースコンテキスト監査
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. Apache Pulsar & RabbitMQ AMQP メッセージルーティングおよび DLQ ポイズンピルループ監査
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. Java Cryptography Extension (JCE) KeyStore & PKCS#12 改ざん監査
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. gRPC 無制限メッセージサイズおよび本番サーバーリフレクション DoS 監査
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. Spring Boot Actuator ヒープダンプおよびメトリクス DoS 監査
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. Redis 分散ロック競合状態およびコマンドインジェクション監査
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. Apache Dubbo RPC シリアライゼーションフィルタおよび露出 QOS 監査
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. HashiCorp Vault トークン失効、リース更新およびトランジット秘密漏洩監査
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. Apache Cassandra & ScyllaDB CQL インジェクション、ALLOW FILTERING および非ページネーション監査
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. Apache Shiro & Spring Security セッション固定化および RememberMe デシリアライズ監査
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. Netflix Eureka & Spring Cloud Consul サービスディスカバリおよび平文エンドポイント監査
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. Resilience4j & Hystrix サーキットブレーカーフォールバック例外握りつぶしおよびスレッドプール DoS 監査
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. Apache Velocity & FreeMarker テンプレートインジェクション（SSTI）およびパストラバーサル監査
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. Apache Camel & Spring Integration 動的ルートインジェクションおよびヘッダー改ざん監査
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. Micronaut Security & Keycloak OIDC トークンリプレイおよびクロックスキューバイパス監査
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. Apache Solr & Elasticsearch Lucene クエリインジェクションおよびスクリプトスコア RCE 監査
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. Temporal & Camunda BPMN ワークフロー監査
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. Apache Ignite & Hazelcast IMDG 監査
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. Neo4j & TinkerPop Gremlin Cypher/Gremlin インジェクションおよびトラバーサル爆弾監査
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json

# 63. Apache Flink & Spark Streaming ステートデシリアライズおよびチェックポイント監査
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. MinIO & AWS S3 署名付きURL有効期限およびオブジェクトACL監査
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. Apache Pulsar & RabbitMQ DLQ ポイズンピル再配信およびリプレイストーム監査
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. Envoy & Spring Cloud Gateway 動的ルート、ヘッダースマグリングおよびCORS監査
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. MicroProfile Fault Tolerance フォールバック、バルクヘッドおよびリトライ増幅監査
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. Apache Geode & GemFire OQL インジェクション、JMX露出、TLSおよび分散ロック監査
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json
# 69. Apache Kafka Streams スキーマ汚染、平文変更ログおよび無制限ステートストア監査
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. Spring & Jakarta Batch SQL インジェクション、無制限 skip/retry および認証情報漏洩監査
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. Apache Iceberg & Delta Lake 静的認証情報、パストラバーサルおよび OOM スキャン監査
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. Apache Airflow & Dagster 動的DAGインジェクション、XComデシリアライズおよびスレッドプール枯渇監査
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. Apache Druid & ClickHouse JDBC 動的SQL連結、ベクトルスキャンDoSおよびTLS監査
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. OpenSearch & Lucene カスタムトクナイザーReDoS、バイトバッファ割り当ておよびサンドボックス脱出監査
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. Apache Pinpoint & SkyWalking APM バイトコード計装、JAR署名およびスパンテレメトリ監査
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. Presto & Trino セッションプロパティインジェクション、カタログSQL補間およびクエリメモリ上限監査
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. Eclipse Mosquitto & HiveMQ MQTT トピックインジェクション、オフラインセッションキューおよびブローカーTLS監査
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## プログラマティックAPI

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

// 1. 並列マルチスレッドスキャン (WorkerPool)
const asyncResult = await scanProjectAsync('./my-monorepo', {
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
console.log(`スキャン完了: ${asyncResult.scanTimeMs}ms (${asyncResult.findings.length} 件の指摘)`);

// 2. 暗号化VEX証明書生成 (CycloneDX & in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'my-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`VEX証明書検証結果: ${isVerified.valid}`);

// 3. WebAssembly (.wasm) サンドボックス実行時ポリシー検証
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. 自律型CI/CD PRレビューボット
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`PRレビュー結果: ${prReviewResult.event} (新規導入: ${prReviewResult.introduced.length}件)`);

// 5. 分散CIキャッシュ同期 (AWS S3 SigV4 または HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. エクスプロイトPoCおよびJUnit 5テストハーネス自動合成
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. Linux eBPF bpftraceプローブおよびCilium Tetragonポリシー生成
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Java 21 Project Loom 仮想スレッド & 並行性データ競合監査
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`仮想スレッド並行性検出数: ${loomFindings.length}`);

// 9. OpenRewrite 意味論的リファクタリング (Jakarta 移行、Spring 6、暗号近代化)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`OpenRewrite 修正件数: ${rewriteOutcome.totalChanges} (${rewriteOutcome.filesModified} ファイル)`);

// 10. GraalVM ネイティブイメージ & Panama FFM メモリ安全性監査
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. AI/ML深層学習モデルロードおよびテンソルメモリ監査
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. ポスト量子暗号 (PQC) & NIST FIPS移行検証
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. サプライチェーン継続的依存関係ファイアウォール & VEX到達性検証
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`依存関係ファイアウォール判定: ${firewallOutcome.verdict} (到達可能CVE: ${firewallOutcome.summary.reachableVulnerabilities}件)`);

// 14. Java 25 Ahead-of-Time (AOT) キャッシュ & クラス事前初期化監査
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Jakarta REST & MicroProfile リアクティブストリーム検証
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. ハードウェアセキュリティモジュール (HSM) & SunPKCS11 鍵ライフサイクル監査
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. ゼロトラスト SPIFFE/SPIRE ワークロードID & mTLS SAN 検証
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Netty ByteBuf オフヒープメモリリーク & プロファイラー監査
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. GraalVM Substrate VM Polyglot ゲストスクリプト隔離監査
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. 分散トレーシング W3C TraceContext & Baggage 汚染監査
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. エンタープライズ Kerberos / SPNEGO リプレイ & 相互認証監査
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Java Cryptography Architecture (JCA) カスタムプロバイダー完全性監査
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. Java Flight Recorder (JFR) カスタムイベントおよび機密テレメトリ監査
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. OAuth 2.1 / OIDC DPoP 所持証明および MTLS トークンバインディング監査
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. 静的シークレットゼロ化および JVM ネイティブヒープスカベンジング監査
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Bouncy Castle OpenPGP 署名およびキーリング完全性監査
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Java Native Interface (JNI) 境界および生ポインタ安全性監査
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Java Security Manager 非推奨化およびモダン SM-Free 移行
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');
// 29. Java HTTP/2 & HTTP/3 Rapid Reset およびストリーム多重化監査
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Jakarta JSON Processing 無限再帰およびパーサー爆弾監査
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Cloud SDK クレデンシャルおよび IMDSv1 SSRF 監査
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Apache Pulsar & RabbitMQ AMQP メッセージルーティング監査
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Java Cryptography Extension (JCE) KeyStore & PKCS#12 改ざん監査
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. gRPC Java & Protobuf 無限再帰およびリフレクション DoS 監査
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Spring Boot Actuator & Micrometer メトリクス露出監査
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Redis 分散ロックおよびコマンドインジェクション監査
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Apache Dubbo & Hessian2 シリアライゼーションフィルタ監査
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. HashiCorp Vault トークン失効およびプレーンテキスト漏洩監査
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Cassandra & ScyllaDB CQL インジェクションおよび ALLOW FILTERING 監査
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Apache Shiro & Spring Security セッションハイジャック監査
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Netflix Eureka & Spring Cloud Consul サービスディスカバリ監査
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Resilience4j & Hystrix サーキットブレーカーセキュリティ監査
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Apache Velocity & FreeMarker テンプレートセキュリティ監査
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Apache Camel & Spring Integration ルートおよびヘッダーセキュリティ監査
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Micronaut Security & Keycloak OIDC トークン検証
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Apache Solr & Elasticsearch Lucene クエリインジェクション監査
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Envoy & Spring Cloud Gateway ルートおよびヘッダースマグリング監査
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 48. MicroProfile Fault Tolerance フォールバック、バルクヘッドおよび再試行監査
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 49. Apache Geode & GemFire OQL インジェクション、JMX、TLS および分散ロック監査
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 50. Apache Pinpoint & SkyWalking APM バイトコード計装およびテレメトリ漏洩監査
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 51. Presto & Trino セッションプロパティインジェクションおよびクエリメモリセキュリティ監査
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 52. Eclipse Mosquitto & HiveMQ MQTT クライアントトピックインジェクションおよびブローカーセキュリティ監査
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');
```

---

## 検証およびテストスイート

すべてのアルゴリズム、ASTパーサー機能、セキュリティルール、マルチスレッドワーカープール、モノレポ解析器、Android監査器、分散呼び出しグラフ、ファジングジェネレーター、分散キャッシュエンジン、PoCシンセサイザー、eBPFポリシージェネレーター、VEXアテスト、WASMサンドボックス検証器、Loom仮想スレッドハザードアナライザー、OpenRewriteレシピリファクタラー、GraalVM / Panama FFMネイティブメモリ安全性検証器、AI/MLモデルデシリアライズ監査器、PQC NIST FIPS移行バリデーター、サプライチェーン依存関係ファイアウォール、Project Leyden AOTキャッシュ検証器、Jakartaリアクティブストリーム検証器、HSM PKCS#11鍵監査器、ゼロトラストSPIFFE/SPIREワークロード検証器、Netty ByteBufリーク検出器、GraalVM Polyglotコンテキスト隔離監査器、OpenTelemetry分散トレース監査器、Kerberos GSS-API監査器、JCAプロバイダー完全性検証器、JFRカスタムイベント検証器、OAuth 2.1 DPoPトークンバインディング監査器、静的シークレットゼロ化検証器、OpenPGP暗号検証器、JNI境界安全性監査器、SecurityManager非推奨検証器、HTTP/2 Rapid Reset監査器、Jakarta JSONパーサー爆弾検証器、Cloud SDK認証情報監査器、GraphQL深度検証器、R2DBCリアクティブSQL監査器、B3分散トレース検証器、Apache Pulsar & RabbitMQ AMQPメッセージルーティング監査器、Java KeyStore PKCS#12改ざん検証器、gRPC Java無制限メッセージ再帰検証器、HashiCorp Vaultトークン失効・トランジット漏洩検証器、Apache Cassandra & ScyllaDB CQLインジェクション監査器、Apache Shiroセッションハイジャック検証器、Netflix Eureka & Consulサービスディスカバリ改ざん検証器、Resilience4j & Hystrixサーキットブレーカーフォールバック監査器、Apache Velocity & FreeMarkerテンプレートエンジンサンドボックス検証器、Apache Camel & Spring Integration動的ルートインジェクション監査器、Micronaut Security & Keycloak OIDCトークン検証器、Apache Solr & Elasticsearch Luceneクエリインジェクション検証器、Temporal & Camunda BPMNワークフロー状態改ざん検証器、Apache Ignite & Hazelcast IMDGリモートコード実行検証器、Neo4j & Apache TinkerPop Gremlinグラフクエリインジェクション検証器、Apache Flink & Spark Streaming状態ストア逆シリアライズ検証器、MinIO & AWS S3オブジェクトACL検証器、Apache Pulsar & RabbitMQ DLQ検証器、Envoy & Spring Cloud Gateway監査器、MicroProfile Fault Tolerance検証器、Apache Geode & GemFireキャッシュ監査器、Apache Kafka Streams & Debezium CDC監査器、Spring & Jakarta Batch監査器、Apache Iceberg & Delta Lakehouse監査器、Apache Airflow & Dagster DAG監査器、Apache Druid & ClickHouse OLAP監査器、OpenSearch & Luceneトークナイザー監査器、Apache Pinpoint & SkyWalking APM監査器、Presto & Trinoクエリエンジン検証器、およびEclipse Mosquitto & HiveMQ MQTTクライアント検証器は、Node.jsネイティブテストランナー（`node:test`）を通じて 777 個のテストすべてで完全に検証されています:

```bash
npm test
```

検証対象一覧：
- Apache Pinpoint & SkyWalking APM エージェントバイトコード計装およびクラスインジェクション監査器 (`ApmSecurityAuditor`、未検証の ByteBuddy/`ClassFileTransformer` ブートストラップバイトコードインジェクション `APM-SEC-001`、アタッチ対象 Java エージェント JAR の暗号署名検証欠如 `APM-SEC-002`、トレーススパン内の未マスク HTTP ヘッダーおよび SQL パラメータ露出 `APM-SEC-003`、無認証 gRPC/REST コレクターエンドポイント `APM-SEC-004`)。
- Presto & Trino 分散クエリエンジンセッションプロパティインジェクションおよびカタログエスケープ検証器 (`TrinoSecurityVerifier`、カタログ認可をバイパスする未検証セッションプロパティインジェクション `TRINO-SEC-001`、カタログ／スキーマ文字列の直接連結による生 SQL インジェクション `TRINO-SEC-002`、無認証ネイティブコーディネーター HTTP エンドポイント `TRINO-SEC-003`、無制限クエリメモリおよびディスクスピルによるクラスター OOM `TRINO-SEC-004`)。
- Eclipse Mosquitto & HiveMQ MQTT クライアントブローカーセッションハイジャックおよびペイロードインジェクション検証器 (`MqttSecurityVerifier`、未検証動的 MQTT トピックフィルターおよびワイルドカードインジェクション `MQTT-SEC-001`、`cleanSession=false` による永続オフラインキューメモリ枯渇 DoS `MQTT-SEC-002`、平文 `tcp://` ポート 1883 ブローカー接続 `MQTT-SEC-003`、マルチテナントブローカーにおけるペイロード署名／認証欠如 `MQTT-SEC-004`)。
- Apache Airflow & Dagster DAG インジェクション、Druid & ClickHouse OLAP SQL 連結、および OpenSearch & Lucene カスタムトークナイザー ReDoS 監査器 (`DagSecurityAuditor`、`DAG-SEC-001`..`004`; `OlapSecurityAuditor`、`OLAP-SEC-001`..`004`; `TokenizerSecurityAuditor`、`SEARCH-SEC-005`..`008`)。
- Envoy & Spring Cloud Gateway ルートフィルターインジェクションおよびヘッダースマグリング監査器 (`GatewaySecurityAuditor`、動的ルート URI および Envoy リライトインジェクション `GATEWAY-SEC-001`、HTTP Hop-by-Hop ヘッダースマグリングおよび未検証 `X-Forwarded-*` `GATEWAY-SEC-002`、`RequestRateLimiter` フィルター欠落 `GATEWAY-SEC-003`、認証情報許可ワイルドカード CORS および Origin 反射 `GATEWAY-SEC-004`)。
- Quarkus & Helidon MicroProfile Fault Tolerance タイムアウトおよびスレッドバルクヘッドリーク検証器 (`FaultToleranceVerifier`、`@Fallback` ターゲット欠落および生例外流出 `FAULT-SEC-001`、無制限バルクヘッド待機キュー `FAULT-SEC-002`、無限 `@Retry` ループおよび認証メソッド `abortOn` 欠落 `FAULT-SEC-003`、動的サーキットブレーカーおよびテレメトリタグカーディナリティインジェクション `FAULT-SEC-004`)。
- Apache Geode & GemFire 分散ロックエビクションおよびキャッシュインジェクション監査器 (`GeodeSecurityAuditor`、生の OQL 文字列連結インジェクション `GEODE-SEC-001`、未認証 JMX 管理コンソール露出 `GEODE-SEC-002`、クラスタ/ロケータ/サーバー間 SSL/TLS 暗号化欠落 `GEODE-SEC-003`、監視なし無制限分散ロックリース `GEODE-SEC-004`)。
- Apache Flink & Spark Streaming 状態ストア逆シリアライズおよびチェックポイント改ざん監査器 (`StreamSecurityAuditor`、安全でない Kryo/Java シリアライズ `STREAM-SEC-001`、暗号化されていないチェックポイント `STREAM-SEC-002`、スキーマ移行インジェクション `STREAM-SEC-003`、無制限 RocksDB メモリ DoS `STREAM-SEC-004`)。
- MinIO & AWS S3 Java SDK 事前署名 URL 流出および安全でないオブジェクト ACL 監査器 (`S3SecurityAuditor`、過度な有効期限 `S3-SEC-001`、公開 Canned ACL `S3-SEC-002`、SSE 暗号化強制欠落 `S3-SEC-003`、オブジェクトキーパス走査 `S3-SEC-004`)。
- Apache Pulsar & RabbitMQ デッドレターキュー (DLQ) ポイズンピルおよびリプレイストーム検証器 (`QueueSecurityVerifier`、ポイズンピル無限再送ループ `QUEUE-SEC-001`、DLQ 保持制限欠落 `QUEUE-SEC-002`、重複排除なしリプレイストーム `QUEUE-SEC-003`、平文ペイロード転送 `QUEUE-SEC-004`)。
- Temporal & Camunda BPMN ワークフロー状態改ざんおよびシグナルインジェクション監査器 (`WorkflowSecurityAuditor`、動的シグナル／クエリインジェクション `WORKFLOW-SEC-001`、無認証クラスター通信 `WORKFLOW-SEC-002`、無制限履歴カーディナリティループ DoS `WORKFLOW-SEC-003`、信頼できない DataConverter デシリアライズ `WORKFLOW-SEC-004`)。
- Apache Ignite & Hazelcast インメモリデータグリッド (IMDG) リモートコード実行および平文キャッシュ検証器 (`ImdgSecurityVerifier`、安全でないピアクラスローディング RCE `IMDG-SEC-001`、通信経路 TLS 欠如 `IMDG-SEC-002`、ハードコードされたクラスター認証情報 `IMDG-SEC-003`、無認証管理コンソール `IMDG-SEC-004`)。
- Neo4j & Apache TinkerPop Gremlin グラフクエリインジェクションおよびトラバーサル爆弾監査器 (`GraphSecurityAuditor`、生の Cypher および Gremlin インジェクション `GRAPH-SEC-001`、無制限グラフ走査深度 DoS `GRAPH-SEC-002`、Bolt TLS 暗号化欠如 `GRAPH-SEC-003`、無制限 APOC プロシージャ実行 `GRAPH-SEC-004`)。
- Apache Camel & Spring Integration 動的エンドポイントルートインジェクションおよびヘッダー改ざん監査器 (`CamelSecurityAuditor`、動的ルートインジェクション `CAMEL-SEC-001`、Routing Slip ヘッダー改ざん `CAMEL-SEC-002`、安全でないアンマーシャリング逆シリアライズ `CAMEL-SEC-003`、平文ブローカーエンドポイント `CAMEL-SEC-004`)。
- Micronaut Security & Keycloak OIDC トークン流出およびリプレイ攻撃検証器 (`OidcSecurityVerifier`、トークン有効期限クロックスキュー回避 `OIDC-SEC-001`、JWS `none` アルゴリズム受理 `OIDC-SEC-002`、安全でないリフレッシュトークンローテーション `OIDC-SEC-003`、寛容なコールバック CORS allow-origin `OIDC-SEC-004`)。
- Apache Solr & Elasticsearch Lucene クエリインジェクションおよび Script Score RCE 検証器 (`SearchSecurityVerifier`、生 Lucene クエリ構文インジェクション `SOLR-SEC-001`、動的 Painless スクリプトスコア RCE `SOLR-SEC-002`、無制限深いページネーションメモリ DoS `SOLR-SEC-003`、平文検索クラスター通信 `SOLR-SEC-004`)。
- Netflix Eureka & Spring Cloud Consul サービスディスカバリレジストリ改ざんおよび MitM 検証器 (`EurekaSecurityVerifier`、無認証サービスレジストリ `defaultZone` URL `EUREKA-SEC-001`、平文 HTTP ハートビートおよび mTLS 欠如 `EUREKA-SEC-002`、インスタンスメタデータ注入によるルーティング汚染 `EUREKA-SEC-003`、キャッシュポイズニングを伴う未検証 DNS SRV ルックアップ `EUREKA-SEC-004`)。
- Resilience4j & Hystrix サーキットブレーカーフォールバック注入およびスレッドプール枯渇監査器 (`ResilienceSecurityAuditor`、認可を迂回するサイレントフォールバック例外握りつぶし `RESIL-SEC-001`、無制限バルクヘッドスレッドプールキュー容量 `RESIL-SEC-002`、サーキットブレーカーメトリクスタグへの動的ユーザー入力注入 DoS `RESIL-SEC-003`、ランダム化ジッター欠如によるリトライ Thundering Herd `RESIL-SEC-004`)。
- Apache Velocity & FreeMarker テンプレートエンジンサンドボックスおよび式インジェクション検証器 (`TemplateSecurityVerifier`、動的評価経由のサーバーサイドテンプレートインジェクション `TEMPLATE-SEC-001`、安全でない `TemplateClassResolver` リフレクション実行 `TEMPLATE-SEC-002`、無制限ファイルリソースローダーパストラバーサル `TEMPLATE-SEC-003`、自動エスケープ無効化による持続的 XSS `TEMPLATE-SEC-004`)。
- HashiCorp Vault Java Driver & Transit Secret Engine トークン失効および平文漏洩検証器 (`VaultSecurityVerifier`、ハードコードされた Vault ルート／管理者トークン `VAULT-SEC-001`、リース更新ライフサイクルリスナー欠如 `VAULT-SEC-002`、未暗号化平文トランジットログ出力 `VAULT-SEC-003`、SSL 証明書検証無効化 `VAULT-SEC-004`)。
- Apache Cassandra & ScyllaDB CQL インジェクションおよび無制限パーティションキー範囲スキャン監査器 (`CassandraSecurityAuditor`、ステートメント内動的 CQL インジェクション `CASS-SEC-001`、`ALLOW FILTERING` 全クラスタースキャン `CASS-SEC-002`、クライアント・ノード間 TLS 欠如 `CASS-SEC-003`、ページングなし結果セットによるメモリ枯渇 `CASS-SEC-004`)。
- Apache Shiro & Spring Security セッションハイジャックおよび RememberMe デシリアライズ検証器 (`ShiroSecurityVerifier`、デフォルト／ハードコードされた AES RememberMe 暗号鍵 `SHIRO-SEC-001`、セッション固定化脆弱性 `SHIRO-SEC-002`、URL パストラバーサル回避 `SHIRO-SEC-003`、安全でない Cookie フラグ `SHIRO-SEC-004`)。
- Spring Boot Actuator & Micrometer Prometheus メトリクス露出およびヒープダンプ流出監査器 (`ActuatorSecurityAuditor`、無制限ヒープダンプ公開 `ACTUATOR-SEC-001`、無認証 Actuator エンドポイント `ACTUATOR-SEC-002`、機密環境プロパティ漏洩 `ACTUATOR-SEC-003`、メトリクスカーディナリティ爆発 DoS `ACTUATOR-SEC-004`)。
- Redis / Lettuce & Redisson リアクティブ分散ロック競合状態およびコマンドインジェクション検証器 (`RedisSecurityVerifier`、生コマンドインジェクション `REDIS-SEC-001`、分散ロックリース期限切れ競合状態 `REDIS-SEC-002`、SSL なしの平文通信 `REDIS-SEC-003`、リアクティブバッファ枯渇 DoS `REDIS-SEC-004`)。
- Apache Dubbo & Hessian2 RPC リモートコード実行およびシリアライズフィルター検証器 (`DubboSecurityVerifier`、シリアライズフィルター欠如 `DUBBO-SEC-001`、外部公開 QOS/Telnet 管理インターフェース `DUBBO-SEC-002`、Generic Invoke リフレクション実行 `DUBBO-SEC-003`、平文レジストリ連携 `DUBBO-SEC-004`)。
- Apache Pulsar & RabbitMQ AMQP メッセージルーティングおよびポイズンピル DLQ インジェクション監査器 (`AmqpSecurityAuditor`、動的ルーティングキーインジェクション `AMQP-SEC-001`、ポイズンピル DLQ ループ `AMQP-SEC-002`、未暗号化機密メッセージペイロード `AMQP-SEC-003`、平文ブローカー接続 `AMQP-SEC-004`)。
- Java KeyStore (JKS) & PKCS#12 暗号化シークレット改ざん検証器 (`KeystoreSecurityVerifier`、レガシー脆弱 PBE/MD5 アルゴリズム `KEYSTORE-SEC-001`、レガシー JKS ファイル形式改ざん `KEYSTORE-SEC-002`、ハードコードされた KeyStore パスワード `KEYSTORE-SEC-003`、未解放 PasswordProtection ヒープ露出 `KEYSTORE-SEC-004`)。
- gRPC Java & Protobuf 無限再帰および本番リフレクションサービス拒否 (DoS) 検証器 (`GrpcSecurityVerifier`、無制限メッセージサイズ DoS `GRPC-SEC-001`、本番サーバーリフレクション `GRPC-SEC-002`、チャネルキープアライブ／アイドルタイムアウト欠落 `GRPC-SEC-003`、認証呼び出しクレデンシャル欠落 `GRPC-SEC-004`)。
- GraphQL Java & Netflix DGS クエリ深度監査器 (`GraphqlSecurityAuditor`、無制限クエリ深度 DoS `GRAPHQL-SEC-001`、本番イントロスペクション露出 `GRAPHQL-SEC-002`、循環フラグメント DoS `GRAPHQL-SEC-003`、フィールド認可欠落 `GRAPHQL-SEC-004`)。
- R2DBC & リアクティブデータベース SQL インジェクションおよびプール枯渇検証器 (`R2dbcSecurityVerifier`、DatabaseClient SQLi `R2DBC-SEC-001`、無制限カーソルストリーム DoS `R2DBC-SEC-002`、無制限接続プール `R2DBC-SEC-003`、トランザクションロールバック欠落 `R2DBC-SEC-004`)。
- Zipkin & Jaeger B3 分散トレースコンテキスト注入およびログスマグリング検証器 (`B3TraceVerifier`、CRLF ヘッダーインジェクション `B3-SEC-001`、MDC 未検証ログ偽造 `B3-SEC-002`、平文トランスポート盗聴 `B3-SEC-003`、外部 B3 ヘッダースプーフィング `B3-SEC-004`)。
- Java HTTP/2 & HTTP/3 Rapid Reset およびストリーム多重化 DoS 監査器（`Http2SecurityAuditor`、RST_STREAM Rapid Reset フラッド `H2-SEC-001`、無制限並行ストリーム `H2-SEC-002`、HPACK 展開爆弾 `H2-SEC-003`、CONTINUATION フレームフラッド `H2-SEC-004`）。
- Jakarta JSON Processing (JSON-P) & JSON-B 無限再帰およびパーサー爆弾検証器（`JsonParserAuditor`、再帰逆シリアライズスタック枯渇 `JSON-SEC-001`、StreamReadConstraints 欠落 `JSON-SEC-002`、多相的デフォルトタイピング RCE `JSON-SEC-003`、BigDecimal スケール CPU 枯渇 `JSON-SEC-004`）。
- AWS SDK v2 & Azure Identity クラウド認証情報 IMDSv1 SSRF および STS セッション乗っ取り監査器（`CloudCredentialAuditor`、EC2 IMDSv1 SSRF フォールバック `CLOUD-SEC-001`、AssumeRole 時 externalId 欠落 `CLOUD-SEC-002`、静的一時トークン持続性 `CLOUD-SEC-003`、寛容なデフォルト認証情報チェーン `CLOUD-SEC-004`）。
- Bouncy Castle OpenPGP 署名および Detached Armor 暗号化検証器 (`OpenPgpVerifier`、未検証サブキー有効期限および失効状態 `PGP-SEC-001`、脆弱な MD5/SHA-1 ダイジェスト `PGP-SEC-002`、キーリング完全性および指紋検証欠落 `PGP-SEC-003`、未検査 Armored ASCII ストリームスマグリング `PGP-SEC-004`)。
- Java Native Interface (JNI) 境界安全性監査器 (`JniBoundaryAuditor`、ネイティブ境界内の未検証配列オフセット／長さ演算 `JNI-SEC-001`、JNI クリティカルバッファ解放欠落 `JNI-SEC-002`、復帰前未検査 JNI 例外状態 `JNI-SEC-003`、信頼できないネイティブ共有ライブラリ読み込み `JNI-SEC-004`)。
- Java Security Manager 非推奨および SM-Free アーキテクチャ検証器 (`SecurityManagerAuditor`、非推奨 Java Security Manager および AccessController 呼び出し `SM-MIG-001`、カスタム SecurityManager 内の特権昇格および寛容な迂回 `SM-SEC-002`、OS コンテナサンドボックスなしのインプロセス SecurityManager 依存 `SM-SEC-003`、自動合成された OpenRewrite 移行レシピ生成 `SM-SEC-004`)。
- Java Flight Recorder (JFR) カスタムイベントおよび機密テレメトリ漏洩検証器 (`JfrEventAuditor`、機密テレメトリ漏洩 `JFR-SEC-001`、無制限イベントバッファ DoS `JFR-SEC-002`、無認証 JMX フライト記録トリガー `JFR-SEC-003`、安全でない JFC プロファイル `JFR-SEC-004`)。
- エンタープライズ OIDC / OAuth 2.1 Mutual-TLS Proof of Possession (MTLS PoP) および DPoP トークンバインディング監査器 (`DpopMtlsAuditor`、トークンバインディング欠如 `OAUTH-SEC-001`、DPoP 証明リプレイ脆弱性 `OAUTH-SEC-002`、認可コードインジェクションおよび安全でない PKCE `OAUTH-SEC-003`、安全でないクライアントクレデンシャルフロー `OAUTH-SEC-004`)。
- 静的シークレットゼロ化および JVM ネイティブヒープスキャン対策検証器 (`SecretZeroizationVerifier`、不変 String シークレット保持 `ZERO-SEC-001`、`finally` ブロック内 `Arrays.fill` ゼロ化欠如 `ZERO-SEC-002`、永続的静的シークレット配列 `ZERO-SEC-003`、シークレット文字列化によるログ漏洩 `ZERO-SEC-004`)。
- 分散トレーシング W3C TraceContext および Baggage 汚染相関アナライザー (`DistributedTraceAuditor`、未エスケープ Baggage インジェクション `TRACE-SEC-001`、未切り捨てスパン属性メモリ DoS `TRACE-SEC-002`、機密認証情報漏洩 `TRACE-SEC-003`、未検証 `traceparent` スプーフィング `TRACE-SEC-004`)。
- エンタープライズ Kerberos / SPNEGO チケットリプレイおよび GSS-API 認証情報監査器 (`KerberosGssAuditor`、リプレイキャッシュ無効化 `KERB-SEC-001`、相互認証欠如 `KERB-SEC-002`、無制限クレデンシャル委任 `KERB-SEC-003`、`krb5.conf` 内の脆弱な暗号タイプおよび過度なチケット有効期限 `KERB-SEC-004`)。
- Java Cryptography Architecture (JCA) カスタムセキュリティプロバイダー完全性検証器 (`JcaProviderVerifier`、位置 1 プロバイダー乗っ取り `JCA-SEC-001`、JAR コード署名 / `CodeSource` 証明書欠如 `JCA-SEC-002`、SPI バイト比較におけるタイミングサイドチャネル `JCA-SEC-003`、安全でない IV/Nonce 生成 `JCA-SEC-004`)。
- ゼロトラスト SPIFFE/SPIRE ワークロードアイデンティティおよび mTLS SAN 検証器 (`SpiffeWorkloadVerifier`、SPIFFE ID 検証欠如 `SPIFFE-SEC-001`、動的ローテーションを欠く静的 SVID クレデンシャルキャッシュ `SPIFFE-SEC-002`、JWT-SVID オーディエンス検証回避 `SPIFFE-SEC-003`、平文フォールバック `SPIFFE-SEC-004`)。
- リアルタイムメモリプロファイラーおよびオフヒープ Netty ByteBuf リーク検出器 (`NettyLeakDetector`、未解放受信 ByteBuf `NETTY-SEC-001`、本番環境での無効化または `SIMPLE` リーク検出レベル `NETTY-SEC-002`、ループ内の無制限ダイレクトバッファ割り当て `NETTY-SEC-003`、Use-After-Free および Double-Free ハザード `NETTY-SEC-004`)。
- GraalVM Substrate VM Polyglot コンテキスト隔離監査器 (`PolyglotIsolationAuditor`、`HostAccess.ALL` 経由の無制限ホストリフレクション `POLY-SEC-001`、過剰なゲスト権限 `allowAllAccess`/`allowNativeAccess` `POLY-SEC-002`、リソース制限およびステートメント実行制限欠如 `POLY-SEC-003`、スクリプトバインディングへの高権限 Java オブジェクト注入 `POLY-SEC-004`)。
- Java 25 Ahead-of-Time (AOT) キャッシュおよび事前初期化検証器 (`AotCacheVerifier`、ネイティブヒープアーカイブ内にキャッシュされた可変シークレットおよび認証情報 `AOT-SEC-001`、PRNG および UUID シード事前焼き込み `AOT-SEC-002`、動的実行時環境状態キャプチャ `AOT-SEC-003`、安全でない Leyden AOT キャッシュ設定および検証欠如 `AOT-SEC-004`)。
- Jakarta REST & MicroProfile リアクティブセキュリティストリーム検証器 (`ReactiveStreamVerifier`、無制限リアクティブストリームおよび SSE バックプレッシャー DoS `REAC-SEC-001`、スレッド横断セキュリティコンテキスト伝播漏洩 `REAC-SEC-002`、サイレントリアクティブエラー握りつぶしおよびフィルター回避 `REAC-SEC-003`、未計量汚染ストリーム取り込み `REAC-SEC-004`)。
- ハードウェアセキュリティモジュール (HSM) & SunPKCS11 ネイティブ鍵ライフサイクル監査器 (`HsmKeyAuditor`、平文 PIN / スロットパスワード露出 `HSM-SEC-001`、未クローズトークンセッションおよび並行ハンドル再利用 `HSM-SEC-002`、FIPS モード無効化および安全でない鍵生成属性 `HSM-SEC-003`、トークン障害時のサイレントソフトウェアキーストアフォールバック `HSM-SEC-004`)。
- Java 21 Project Loom 仮想スレッドハザード解析器 (`VirtualThreadAnalyzer`、`synchronized` スコープ内でのキャリアスレッドピン留め `LOOM-SEC-001`、無制限 `ThreadLocal` コンテキスト漏洩 `LOOM-SEC-002`、`StructuredTaskScope` 協調キャンセルハザード `LOOM-SEC-003`、共有可変コレクションデータ競合ハザード `LOOM-SEC-004`)。
- OpenRewrite 自律セキュリティレシピ (`RecipeRunner`、`SECURITY_RECIPES`、Jakarta EE 名前空間移行、Spring Security 6 Lambda DSL、MD5/DES から SHA-256/AES-GCM への暗号モダナイゼーション、パラメータ化ロギング、OWASP XXE 緩和策、ドライランシミュレーションおよびインプレースリファクタリング)。
- ネイティブメモリおよび GraalVM 安全性検証器 (`NativeMemoryAuditor`、GraalVM `reflect-config.json` 機密内部構造露出 `GRAAL-SEC-001`、Java 22+ Panama FFM 無制限メモリ再解釈 `FFM-SEC-001`、オフヒープダングリングポインタ Use-After-Free `FFM-SEC-002`、レガシー JNI 未検査バッファ境界露出 `JNI-SEC-001`)。
- 暗号化 VEX アテステーション (`VexAttestation`、CycloneDX v1.5、SPDX v3.0 JSON-LD、in-toto v1.0 Statement、DSSE PAE、Ed25519 および ECDSA P-256 署名)。
- WebAssembly サンドボックスランタイムポリシー検証 (`WasmPolicyAuditor`、LEB128 varuint デコード、WASM セクション検査、線形メモリ境界、WASI ケイパビリティポリシー)。
- 自律型 CI/CD 自動 PR レビューボット (`PrReviewer`、`PrDiffParser`、`PrReviewEngine`、新規混入 vs ベースライン分割、GitHub インラインレビューコメント生成)。
- 分散 CI キャッシュ (`DistributedCache`、アトミック `LocalCacheAdapter`、`HttpCacheAdapter`、ゼロ依存 `S3CacheAdapter` AWS SigV4 HMAC-SHA256 署名計算)。
- 自動エクスプロイト検証および PoC シンセサイザー (`PoCSynthesizer`、`ConstraintSolver`、`curl` コマンド、生 RFC 7230 HTTP リクエスト、Python リプレイスクリプト、JUnit 5 テストハーネス、CVSS v3.1 エクスプロイト成熟度)。
- Linux eBPF ランタイムカーネル可観測性 (`EbpfPolicyGenerator`、`SYSCALL_PROBES`、JVM フィルタリング付き `bpftrace` スクリプト、Cilium Tetragon `TracingPolicy` Kubernetes CRD、libbpf C コード)。
- レキサー字句解析（Unicode エスケープ、テキストブロック、数値セパレーター、アノテーション）。
- Java 8–21+ Pratt AST パーサー（Record、Sealed クラス、パターンマッチング `instanceof`、try-with-resources、ラムダ式）。
- Kotlin 1.9/2.0+ AST パーサー（クラス、object、拡張関数、ラムダ、文字列テンプレート、コンテキスト依存ソフトキーワード）。
- Android Manifest 静的セキュリティ監査器 (`ManifestAuditor`、公開コンポーネント、ディープリンク `autoVerify`、危険フラグ)。
- Android AST コードセキュリティルール (`AndroidSecurityRules`、WebView インターフェース、ユニバーサルファイルアクセス、SSL バイパス、可変 `PendingIntent`)。
- クラウドネイティブマイクロサービス分散トレーサーおよび分散呼び出しグラフ (`MicroserviceTracer`、`DistributedCallGraph`、Feign、gRPC、Kafka)。
- 動的 DAST ファジングシードおよび Jazzer ハーネスジェネレーター (`FuzzSeedGenerator`)。
- マルチスレッドワーカープール (`WorkerPool`、`scan_worker.mjs`、キュー上限、障害耐性、ゼロゾンビワーカー)。
- エンタープライズモノレポ横断モジュール汚染グラフ (`MonorepoGraph`、Maven `<modules>`、Gradle `include`、モジュール間データフロー)。
- リアルタイムライブ脆弱性アドバイザリストリーム (`AdvisoryStream`、OSV v1 スキーマ、SHA-256 暗号学的検証、バージョン区間マッチング)。
- SARIF ベースライン抑制ストア (`SuppressionStore`、SHA-256 `lineHash` ドリフトマッチング、有効期限、ステータス分割)。
- フレームワーク解析（Spring Boot、Quarkus RESTEasy、Micronaut HTTP コントローラー、CDI Bean グラフ）。
- 汚染データフロー解析エンジン（プロシージャ間戻り値伝播、`StringBuilder` チェーン、サニタイザー無害化検証）。
- デシリアライズガジェットチェーン検出（Commons-Beanutils、ROME、Groovy）。
- 12 種の脆弱フィクスチャ（100% 真陽性再現率）。
- 12 種のサニタイズ済みフィクスチャ（0% 偽陽性率）。
- 自動修復パッチジェネレーター（SQLi、SpEL、XXE、脆弱暗号）。
- Language Server Protocol デーモンライフサイクル、リアルタイム診断、およびクイックフィックス。
- FIRST CVSS v3.1 数学計算式準拠。
- マルチマニフェスト SCA 解析（`pom.xml` 再帰プロパティ、`build.gradle`、`gradle.lockfile`）。

---

## ライセンス

MIT © 2026 WebSec-Nexus / Matteo Valenti。詳細は [LICENSE](./LICENSE-MIT) をご参照ください。
