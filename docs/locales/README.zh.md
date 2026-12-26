# java-vulncore (简体中文文档)

| [KR 한국어](./README.ko.md) | [US English](../../README.md) | [JP 日本語](./README.ja.md) | [CN 简体中文](./README.zh.md) | [ES Español](./README.es.md) |
| :---: | :---: | :---: | :---: | :---: |
| [FR Français](./README.fr.md) | [DE Deutsch](./README.de.md) | [RU Русский](./README.ru.md) | [SA العربية](./README.ar.md) | [IN हिन्दी](./README.hi.md) |

---

**java-vulncore** 是一款面向 Java 8 至 21+ 和 Kotlin 1.9/2.0+ 代码库的企业级、零外部运行时依赖（Zero-Dependency）、纯 ESM 架构的静态应用程序安全测试（SAST）与软件成分分析（SCA）审计引擎。该引擎严格基于第一性原理构建，内置自主研发的 Pratt 优先级语法解析器，支持 Apache Pinpoint & SkyWalking APM Java 探针动态字节码插桩、JAR 签名校验、链路 Span 敏感信息脱敏与采集器传输审计（`APM-SEC-001` 至 `APM-SEC-004`）、Presto & Trino 分布式查询会话属性注入、目录 SQL 拼接、Coordinator 认证与查询内存 OOM 验证（`TRINO-SEC-001` 至 `TRINO-SEC-004`）、Eclipse Mosquitto & HiveMQ MQTT 动态主题过滤器注入、持久离线队列耗尽、明文代理 URI 与有效载荷认证验证（`MQTT-SEC-001` 至 `MQTT-SEC-004`）、Apache Airflow & Dagster 动态DAG注入与远程执行审计（`DAG-SEC-001` 至 `DAG-SEC-004`）、Apache Druid & ClickHouse JDBC 动态SQL拼接与向量扫描内存DoS审计（`OLAP-SEC-001` 至 `OLAP-SEC-004`）、OpenSearch & Apache Lucene 自定义分词器沙箱与正则ReDoS审计（`SEARCH-SEC-005` 至 `SEARCH-SEC-008`）、Envoy 与 Spring Cloud Gateway 路由过滤器注入与 HTTP 请求头走私审计（`GATEWAY-SEC-001` 至 `GATEWAY-SEC-004`）、Quarkus 与 Helidon MicroProfile Fault Tolerance 超时、Fallback 异常泄露与 Bulkhead 隔离舱验证（`FAULT-SEC-001` 至 `FAULT-SEC-004`）、Apache Geode 与 GemFire 分布式锁租约过期与 OQL 缓存注入审计（`GEODE-SEC-001` 至 `GEODE-SEC-004`）、Apache Flink & Spark Streaming 状态存储反序列化与检查点篡改审计（`STREAM-SEC-001` 至 `STREAM-SEC-004`）、MinIO & AWS S3 Java SDK 预签名 URL 泄露与不安全对象 ACL 审计（`S3-SEC-001` 至 `S3-SEC-004`）、Apache Pulsar & RabbitMQ 死信队列 (DLQ) 毒丸与重放风暴验证（`QUEUE-SEC-001` 至 `QUEUE-SEC-004`）、Temporal & Camunda BPMN 工作流状态篡改与信号注入审计（`WORKFLOW-SEC-001` 至 `WORKFLOW-SEC-004`）、Apache Ignite & Hazelcast 内存数据网格 (IMDG) 远程代码执行与明文缓存验证（`IMDG-SEC-001` 至 `IMDG-SEC-004`）、Neo4j & Apache TinkerPop Gremlin 图查询注入与遍历炸弹审计（`GRAPH-SEC-001` 至 `GRAPH-SEC-004`）、Apache Camel & Spring Integration 动态路由注入与请求头篡改审计（`CAMEL-SEC-001` 至 `CAMEL-SEC-004`）、Micronaut Security & Keycloak OIDC 令牌泄露与重放攻击验证（`OIDC-SEC-001` 至 `OIDC-SEC-004`）、Apache Solr & Elasticsearch Lucene 查询注入与脚本评分 RCE 验证（`SOLR-SEC-001` 至 `SOLR-SEC-004`）、Netflix Eureka & Spring Cloud Consul 服务发现注册表篡改与 MitM 验证（`EUREKA-SEC-001` 至 `EUREKA-SEC-004`）、Resilience4j & Hystrix 断路器降级注入与线程池耗尽审计（`RESIL-SEC-001` 至 `RESIL-SEC-004`）、Apache Velocity & FreeMarker 模板引擎沙箱逃逸与表达式注入验证（`TEMPLATE-SEC-001` 至 `TEMPLATE-SEC-004`）、HashiCorp Vault Java 驱动与 Transit 密钥引擎令牌吊销与明文泄露验证（`VAULT-SEC-001` 至 `VAULT-SEC-004`）、Apache Cassandra & ScyllaDB CQL 注入与无界分区扫描审计（`CASS-SEC-001` 至 `CASS-SEC-004`）、Apache Shiro & Spring Security 会话劫持与 RememberMe 反序列化验证（`SHIRO-SEC-001` 至 `SHIRO-SEC-004`）、GraphQL Java & Netflix DGS 查询深度与模式自省指令注入审计（`GRAPHQL-SEC-001` 至 `GRAPHQL-SEC-004`）、Spring Data R2DBC & 响应式关系型数据库 SQL 注入与连接池耗尽验证（`R2DBC-SEC-001` 至 `R2DBC-SEC-004`）、OpenZipkin Brave & Jaeger B3 多头追踪上下文注入与分布式日志走私验证（`B3-SEC-001` 至 `B3-SEC-004`）、Apache Pulsar & RabbitMQ AMQP 消息路由与死信队列 (DLQ) 毒丸注入审计（`AMQP-SEC-001` 至 `AMQP-SEC-004`）、Java 加密扩展 (JCE) KeyStore PKCS#12 加密私钥篡改验证（`KEYSTORE-SEC-001` 至 `KEYSTORE-SEC-004`）、gRPC Java & Protobuf 无限消息递归与反射拒绝服务 (DoS) 验证（`GRPC-SEC-001` 至 `GRPC-SEC-004`）、OpenJDK Java Flight Recorder (JFR) 自定义事件与敏感遥测泄漏验证器（`JFR-SEC-001` 至 `JFR-SEC-004`）、企业级 OIDC / OAuth 2.1 双向 TLS 所有权证明 (MTLS PoP) 与 DPoP 令牌绑定审计器（`OAUTH-SEC-001` 至 `OAUTH-SEC-004`）、静态密钥零化 (Zeroization) 与 JVM 原生堆内存回收安全验证器（`ZERO-SEC-001` 至 `ZERO-SEC-004`）、OpenTelemetry 与 W3C 分布式追踪 TraceContext 与 Baggage 污点关联分析器（`TRACE-SEC-001` 至 `TRACE-SEC-004`）、企业级 Kerberos / SPNEGO 票据重放与 GSS-API 凭据安全审计器（`KERB-SEC-001` 至 `KERB-SEC-004`）、Java 密码学体系 (JCA) 自定义安全提供商注册与 SPI 完整性验证器（`JCA-SEC-001` 至 `JCA-SEC-004`）、零信任 SPIFFE/SPIRE 工作负载身份与 mTLS SAN 验证器（`SPIFFE-SEC-001` 至 `SPIFFE-SEC-004`）、实时内存性能分析与 Netty Direct ByteBuf 堆外内存泄漏检测器（`NETTY-SEC-001` 至 `NETTY-SEC-004`）、GraalVM Substrate VM Polyglot 访客脚本隔离审计器（`POLY-SEC-001` 至 `POLY-SEC-004`）、Java 25 Ahead-of-Time (AOT) 缓存与类预初始化审计（`AOT-SEC-001` 至 `AOT-SEC-004`）、Jakarta REST & MicroProfile 响应式安全流验证器（`REAC-SEC-001` 至 `REAC-SEC-004`）、硬件安全模块 (HSM) 与 SunPKCS11 原生密钥生命周期审计器（`HSM-SEC-001` 至 `HSM-SEC-004`）、AI/ML 深度学习模型反序列化与张量内存审计（`AIML-SEC-001` 至 `AIML-SEC-004`）、后量子密码学（PQC）与 NIST FIPS 203/204/205 迁移验证（`PQC-SEC-001` 至 `PQC-SEC-004`）、供应链 SBOM 漏洞可达性分析与持续依赖项防火墙（`FW-SEC-001` 至 `FW-SEC-004`）、Java 21 Project Loom 虚拟线程与结构化并发竞态隐患分析（`LOOM-SEC-001` 至 `LOOM-SEC-004`）、OpenRewrite 自主声明式安全配方迁移（Jakarta EE、Spring Security 6、加密算法升级、参数化日志、OWASP XXE）、多架构 GraalVM 原生镜像与 Java 22+ Panama FFM / JNI 内存安全验证、支持 CycloneDX v1.5 与 SPDX v3.0 机器可读漏洞可利用性交换（VEX）认证并在 in-toto DSSE 信封中提供原生的 Ed25519 与 ECDSA P-256 加密签名；集成 WebAssembly (.wasm) 沙箱运行时策略验证与最小权限 WASI 能力隔离；提供具备行内 AST 诊断与自动化修复建议的自主 CI/CD Pull Request 审查机器人；拥有高性能多线程工作线程池、企业级 Monorepo 跨模块污点图谱、云原生微服务分布式污点追踪（OpenFeign、gRPC、Kafka、RabbitMQ）、Android Manifest 与移动组件安全审计器、动态 DAST 模糊测试种子及 Jazzer 测试套件生成器、支持 AWS S3 / GCS SigV4 同步的分布式 CI 云端缓存、基于符号求解的 SAST 漏洞利用验证与自动 PoC 合成器（curl、Python、JUnit 5）、Linux eBPF 内核可观测性与 Cilium Tetragon 动态安全策略引擎、具备 SHA-256 离线加密快照的实时 OSV 漏洞公告流、抗行漂移的 SARIF 基线抑制与分类存储库、覆盖 Spring MVC、Jakarta EE、Quarkus 与 Micronaut 的过程间污点传播分析器、原生语言服务器协议（LSP v3.17）守护进程、Apache Kafka Streams 与 Debezium CDC 模式注册表投毒及 Avro 反序列化审计（`KAFKA-SEC-001` 至 `KAFKA-SEC-004`）、Jakarta Batch (JSR 352) 与 Spring Batch 作业参数 SQL 注入及分块提交审计（`BATCH-SEC-001` 至 `BATCH-SEC-004`）、Apache Iceberg 与 Delta Lake JVM 表格式凭据下发及分区路径遍历审计（`LAKE-SEC-001` 至 `LAKE-SEC-004`）以及自动化修复补丁生成器。

```
[Node.js >= 18.0.0]  [零外部依赖 (Zero-Dependency)]  [符合 OWASP Top 10 (2026)]
[Airflow & Dagster DAGs]  [Druid & ClickHouse OLAP]  [OpenSearch & Lucene Tokenizer]
[Pinpoint & SkyWalking APM]  [Presto & Trino SQL]  [Mosquitto & HiveMQ MQTT]
[Kafka Streams & CDC]  [Spring & Jakarta Batch]  [Iceberg & Delta Lake]
[Envoy & Cloud Gateway]  [MicroProfile Fault Tolerance]  [Apache Geode & GemFire]
[AMQP & Pulsar 消息路由审计器]  [KeyStore PKCS#12 验证器]  [gRPC DoS 审计器]
[GraphQL 查询深度审计器]  [R2DBC 响应式SQLi验证器]  [Zipkin & Jaeger B3 追踪]
[HTTP/2 Rapid Reset 审计器]  [Jakarta JSON 解析器炸弹]  [Cloud SDK IMDSv1 SSRF]
[JFR 遥测泄漏验证器]  [OAuth 2.1 DPoP & MTLS]  [密钥零化安全验证器]
[W3C 分布式追踪]  [Kerberos SPNEGO 防重放]  [JCA 提供商完整性]
[Zero-Trust SPIFFE/SPIRE]  [Netty ByteBuf 泄漏检测器]  [GraalVM Polyglot 隔离]
[Project Leyden AOT 缓存安全]  [响应式流验证器]  [HSM PKCS#11 密钥生命周期]
[AI/ML模型反序列化]  [NIST FIPS 203/204 PQC]  [依赖项防火墙与VEX图]
[Project Loom 虚拟线程]  [OpenRewrite 安全配方]  [Panama FFM 与 GraalVM 内存安全]
[CycloneDX v1.5 / SPDX v3.0 VEX]  [WebAssembly 沙箱策略]  [自主 PR 审查机器人]
[Kotlin 1.9/2.0+ AST]  [Android Manifest 审计]  [云原生微服务分布式污点]
[动态 DAST 模糊测试种子]  [分布式 CI S3/GCS 缓存]  [漏洞验证 PoC 合成]
[eBPF 内核可观测性 & Tetragon]  [Multi-Threaded Worker Pool]  [Cross-Module Taint Graph]
[OSV Advisory Stream]  [SARIF Baseline & Triage Store]  [LSP v3.17 Daemon]  [许可证: MIT]
[OASIS SARIF 2.1.0]  [FIRST CVSS v3.1 Math Engine]  [持久化 SHA-256 AST 缓存]
```

---

<details>
<summary><b>架构拓扑与引擎构成</b></summary>

```
Java 与 Kotlin 源代码 / Android 清单文件 / 构建清单 (pom.xml, build.gradle)
        │
        ├── [1] 词法流分析 (JavaLexer & KotlinLexer)
        │       ├─ 词法单元提取 (Unicode 转义、注解、文本块 """..."""、字符串模板)
        │       └─ 现代 Kotlin 语法规则 (类、接口、扩展函数、Lambda 表达式、软关键字)
        │
        ├── [2] AST 抽象语法树重构 (JavaAstParser & KotlinParser)
        │       ├─ Java 8-21+ Pratt 优先级分析器 (Records, 密封类, 模式匹配 instanceof)
        │       └─ Kotlin 1.9/2.0+ AST 节点 (扩展函数、数据类、When 表达式、空安全操作符)
        │
        ├── [3] 分布式并发扫描引擎 (WorkerPool & scan_worker.mjs)
        │       ├─ 基于 node:worker_threads 的多线程工作池 (--threads <N>)
        │       ├─ 队列背压控制、零僵尸进程终结保障 (Zero-Zombie) 与单线程自动回退
        │       └─ 持久化 SHA-256 AST 增量缓存 (AstCache)
        │
        ├── [4] Android 安全与清单子系统 (ManifestAuditor & AndroidSecurityRules)
        │       ├─ AndroidManifest.xml 静态审计 (导出组件、Deeplink autoVerify、调试危险标志)
        │       ├─ WebView 安全检测 (addJavascriptInterface、全局文件访问、SSL 校验绕过)
        │       └─ 存储与 IPC 审计 (MODE_WORLD_READABLE、可变 PendingIntent)
        │
        ├── [5] 云原生微服务子系统 (MicroserviceTracer & DistributedCallGraph)
        │       ├─ Spring Cloud OpenFeign 接口映射 (@FeignClient -> @RestController)
        │       ├─ gRPC Protobuf 桩与服务处理程序 (extends ...ImplBase)
        │       ├─ 消息总线事件流追踪 (@KafkaListener, @RabbitListener, kafkaTemplate.send)
        │       └─ 跨网络边界的分布式污点传播 (--microservices)
        │
        ├── [6] 企业级 Monorepo 与框架分析 (MonorepoGraph & CallGraph)
        │       ├─ 自动识别 Maven <modules> 与 Gradle include (多模块拓扑)
        │       ├─ 跨模块调用图链接与模块间污点流转追踪
        │       ├─ CDI 依赖注入 Bean 图谱分析 (@Inject, @ApplicationScoped, @Singleton)
        │       ├─ Quarkus RESTEasy Reactive 与 Micronaut HTTP 控制器支持
        │       └─ GraalVM Native-Image 反射配置审计 (reflect-config.json)
        │
        ├── [7] 过程间污点追踪与反序列化利用链引擎 (TaintEngine & GadgetChainAnalyzer)
        │       ├─ 污点源输入 (@RequestParam, @PathVariable, @RequestBody, @RestQuery)
        │       ├─ 危险汇聚点 (InitialContext, Runtime.exec, Statement.executeQuery, SpEL)
        │       ├─ 反序列化 Gadget 利用链启发式检测 (BeanComparator, ToStringBean, ConvertedClosure)
        │       ├─ StringBuilder 拼接与数据流变量传播
        │       └─ 净化器有效边界校验 (getCanonicalPath + startsWith, Integer.parseInt)
        │
        ├── [8] 12 大核心安全规则与 Android 安全规则 (RuleManager & AndroidSecurityRules)
        │       └─ Log4Shell, 反序列化, 命令注入, SQLi, SpEL, SSRF, XXE, WebView...
        │
        ├── [9] 动态 DAST 模糊测试种子生成器 (FuzzSeedGenerator)
        │       ├─ 自动化合成 Jazzer Java 测试用例 (fuzzerTestOneInput)
        │       ├─ AFL++ / LibFuzzer 标记字典 (.dict)
        │       └─ 针对各危险汇聚点定制的字节注入种子语料库 (--generate-seeds)
        │
        ├── [10] 软件供应链安全审计与实时公告流 (ScaEngine & AdvisoryStream)
        │       ├─ Maven pom.xml 递归属性插值解析与依赖树构建
        │       ├─ Gradle Groovy / Kotlin DSL 与 gradle.lockfile 解析器
        │       ├─ 实时 OSV v1 / GHSA 漏洞流与 SHA-256 离线加密快照
        │       └─ 动态漏洞信息补充与 Maven 版本区间对比
        │
        ├── [11] SARIF 基线抑制与分类管理 (SuppressionStore)
        │       ├─ 持久化基线存储 (.sarif-suppressions.json)
        │       ├─ 基于代码行 SHA-256 哈希的行漂移抵御 (lineHash)
        │       └─ 分类状态 (accepted, false_positive, mitigated) 与有效期跟踪
        │
        ├── [12] 分布式 CI 云端缓存 (DistributedCache)
        │       ├─ 具备 TTL 和 LRU 淘汰策略的本地原子化存储 (LocalCacheAdapter)
        │       ├─ 支持 Bearer 认证的 HTTP REST 客户端 (HttpCacheAdapter)
        │       └─ 具备原生 SigV4 HMAC-SHA256 签名的 AWS S3 / GCS 适配器 (S3CacheAdapter)
        │
        ├── [13] SAST 漏洞利用验证与自动 PoC 合成器 (PoCSynthesizer & ConstraintSolver)
        │       ├─ 形式化 AST 路径条件与控制流约束求解
        │       ├─ 即开即用的 curl 命令与 RFC 7230 原始 HTTP 请求报文
        │       ├─ 独立的 Python requests 验证复现脚本 (*_verify.py)
        │       └─ 自包含的 Java JUnit 5 / SpringBootTest 攻击测试用例
        │
        ├── [14] Linux eBPF 内核实时可观测性与 Tetragon 策略 (EbpfPolicyGenerator)
        │       ├─ 系统调用映射: execve (命令执行), openat (路径遍历), connect (SSRF/JNDI)
        │       ├─ 带有 JVM 进程过滤的独立 bpftrace 探测脚本 (.bt)
        │       ├─ Cilium Tetragon Kubernetes TracingPolicy YAML 清单
        │       └─ 带有 Ring Buffer 输出的 libbpf / BCC C 代码 (.bpf.c)
        │
        ├── [15] 加密 VEX 认证子系统 (VexAttestation & in-toto DSSE)
        │       ├─ CycloneDX v1.5 VEX 与 SPDX v3.0 JSON-LD 格式生成
        │       ├─ in-toto Attestation Specification v1.0 Statement 规范封装
        │       └─ DSSE Pre-Authentication Encoding (PAE) 与原生 Ed25519 / ECDSA P-256 签名
        │
        ├── [16] WebAssembly 沙箱策略与二进制审计 (WasmPolicyAuditor)
        │       ├─ WASM 字节码节检查 (LEB128 变长整数、线性内存边界、WASI 导入)
        │       ├─ Java/Kotlin 宿主 AST 规则 (无界内存、WASI 逃逸、JNI 泄漏、SHA-256 校验)
        │       └─ 最小权限 WASI 能力沙箱策略生成 (JSON/YAML)
        │
        ├── [17] 自主 CI/CD Pull Request 审查机器人 (PrReviewer & PrDiffParser)
        │       ├─ Unified Git Diff 解析器 (新增行、Hunk 偏移量、Diff 位置映射)
        │       ├─ 漏洞发现与 Diff 关联匹配 (新增引入漏洞与既有基线清晰隔离)
        │       └─ GitHub PR Review API 载荷合成，支持行内诊断评论与代码补丁建议
        │
        ├── [18] Project Loom 虚拟线程与结构化并发分析 (VirtualThreadAnalyzer)
        │       ├─ Synchronized 作用域中的载体线程固定阻断隐患 (LOOM-SEC-001 / CWE-400)
        │       ├─ 高并发虚拟线程场景下的未受限 ThreadLocal 内存与上下文泄漏 (LOOM-SEC-002 / CWE-488)
        │       ├─ StructuredTaskScope 协作式取消与超时处理缺陷 (LOOM-SEC-003 / CWE-653)
        │       └─ 跨虚拟线程共享可变集合的数据竞争隐患 (LOOM-SEC-004 / CWE-362)
        │
        ├── [19] OpenRewrite 声明式安全配方与语义重构子系统 (RecipeRunner)
        │       ├─ Jakarta EE 命名空间迁移 (javax.* -> jakarta.*)
        │       ├─ Spring Security 6 现代化重构 (requestMatchers, Lambda DSL)
        │       ├─ 密码学现代化升级 (MD5/DES -> SHA-256/AES-GCM, SecureRandom)
        │       ├─ Log4j 参数化日志防注入与 OWASP XXE 安全工厂配置
        │       └─ Unified Diff (.patch) 补丁生成、模拟预演与源码就地安全重构
        │
        ├── [20] 原生内存与 GraalVM 安全审计子系统 (NativeMemoryAuditor)
        │       ├─ GraalVM 原生镜像反射描述符安全审计 (reflect-config.json / GRAAL-SEC-001)
        │       ├─ Panama Foreign Function & Memory (FFM) 无界内存重解释 (FFM-SEC-001 / CWE-119)
        │       ├─ Panama FFM 受限 Arena 释放后使用 (UAF) 与指针算术隐患 (FFM-SEC-002 / CWE-416)
        │       └─ 传统 JNI 原生方法未校验缓冲区边界溢出 (JNI-SEC-001 / CWE-120)
        │
        ├── [21] AI/ML 深度学习模型安全审计子系统 (AimlModelAuditor)
        │       ├─ 模型反序列化与权重加载完整性验证 (AIML-SEC-001 / CWE-502)
        │       ├─ 未经验证的自定义算子动态链接库执行 (AIML-SEC-002 / CWE-829)
        │       ├─ 远程模型仓库拉取与 SSRF 风险 (AIML-SEC-003 / CWE-918)
        │       └─ 无界张量维度与宿主原生内存耗尽 (AIML-SEC-004 / CWE-400)
        │
        ├── [22] 后量子密码学与 NIST FIPS 迁移验证子系统 (PqcValidator)
        │       ├─ 易受 Shor 算法攻破的经典非对称公钥密码检测 (PQC-SEC-001 / CWE-326)
        │       ├─ 遗留非正式草案参数集使用审计 (PQC-SEC-002 / CWE-327)
        │       ├─ TLS 握手缺少混合后量子 Dual-KEM (X25519MLKEM768) (PQC-SEC-003 / CWE-310)
        │       └─ 量子降级握手协商隐患 (PQC-SEC-004 / CWE-757)
        │
        ├── [23] 供应链持续依赖项防火墙与 VEX 可达性图谱 (DependencyFirewall)
        │       ├─ 静态调用路径上的已知高危 CVE 依赖可达性审计 (FW-SEC-001 / CWE-1395)
        │       ├─ 命名空间仿冒与恶意依赖项混淆 (FW-SEC-002 / CWE-1104)
        │       ├─ 生产构建中的未锁定动态范围与可变 SNAPSHOT 依赖 (FW-SEC-003 / CWE-829)
        │       ├─ 明文 HTTP 依赖仓库镜像 (FW-SEC-004 / CWE-494)
        │       └─ 自动化 VEX 不可达正当理由补充 (code_not_reachable)
        │
        ├── [24] Project Leyden AOT 缓存与预初始化验证器 (AotCacheVerifier)
        │       ├─ 原生堆归档中永久固化可变凭据与密钥 (AOT-SEC-001 / CWE-312)
        │       ├─ AOT 缓存中非确定性随机种子与 PRNG 预固化 (AOT-SEC-002 / CWE-330)
        │       ├─ 静态初始化块中捕获构建期动态运行时主机状态 (AOT-SEC-003 / CWE-488)
        │       └─ 不安全的 Leyden AOT 配置与未验证缓存加载 (AOT-SEC-004 / CWE-284)
        │
        ├── [25] Jakarta REST & MicroProfile 响应式安全流验证器 (ReactiveStreamVerifier)
        │       ├─ 无背压响应式流与 SSE 拒绝服务 (REAC-SEC-001 / CWE-400)
        │       ├─ 跨线程调度器执行导致的响应式安全上下文丢失与租户泄露 (REAC-SEC-002 / CWE-488)
        │       ├─ 响应式异常吞噬与安全过滤器绕过 (REAC-SEC-003 / CWE-391)
        │       └─ 缺少在途限流守卫的污染数据流摄取 (REAC-SEC-004 / CWE-20)
        │
        ├── [26] 硬件安全模块 (HSM) 与 SunPKCS11 原生密钥生命周期审计器 (HsmKeyAuditor)
        │       ├─ SunPKCS11 配置与源码中硬编码明文 PIN 与槽位密码 (HSM-SEC-001 / CWE-798)
        │       ├─ 不安全的 PKCS#11 令牌会话管理与跨线程会话句柄复用 (HSM-SEC-002 / CWE-324)
        │       ├─ 禁用 FIPS 模式与不安全的密钥导出属性 CKA_EXTRACTABLE (HSM-SEC-003 / CWE-327)
        │       └─ 令牌故障时静默降级回退至软件密钥库 (HSM-SEC-004 / CWE-326)
        │
        ├── [27] 零信任 SPIFFE/SPIRE 工作负载身份与 mTLS SAN 验证器 (SpiffeWorkloadVerifier)
        │       ├─ 自定义 TrustManager 缺少 SPIFFE ID 校验与通配符 SAN 滥用 (SPIFFE-SEC-001 / CWE-295)
        │       ├─ 静态缓存 SVID 缺少 Workload API 套接字动态证书轮换 (SPIFFE-SEC-002 / CWE-324)
        │       ├─ JWT-SVID 受众 (Audience) 校验绕过与签名缺陷 (SPIFFE-SEC-003 / CWE-287)
        │       └─ 工作负载连接故障时静默降级至明文传输 (SPIFFE-SEC-004 / CWE-319)
        │
        ├── [28] Netty Direct ByteBuf 堆外内存泄漏检测与实时性能分析 (NettyLeakDetector)
        │       ├─ ChannelInboundHandler 未释放入站 ByteBuf 内存泄漏 (NETTY-SEC-001 / CWE-401)
        │       ├─ 生产环境中不安全的 ResourceLeakDetector 禁用或简化 (NETTY-SEC-002 / CWE-489)
        │       ├─ 热点循环中无限制分配直接缓冲区直接导致内存耗尽 (NETTY-SEC-003 / CWE-770)
        │       └─ 引用计数释放后使用 (UAF) 与二次释放 (Double-Free) (NETTY-SEC-004 / CWE-416)
        │
        ├── [29] GraalVM Substrate VM Polyglot 访客脚本沙箱隔离审计器 (PolyglotIsolationAuditor)
        │       ├─ HostAccess.ALL 导致不受限制的主机反射与类访问 (POLY-SEC-001 / CWE-269)
        │       ├─ 过度授权访客脚本 allowAllAccess, allowNativeAccess, allowCreateProcess (POLY-SEC-002 / CWE-250)
        │       ├─ 缺少语句执行上限与超时约束导致的资源耗尽 DoS (POLY-SEC-003 / CWE-400)
        │       └─ 向脚本执行绑定注入高特权 Java 主机对象 (POLY-SEC-004 / CWE-732)
        │
        ├── [30] 分布式追踪 W3C TraceContext 与 Baggage 子系统 (DistributedTraceAuditor)
        │       ├─ 未转义 Baggage 请求头注入与上下文切分 (TRACE-SEC-001 / CWE-113)
        │       ├─ 未截断 Span 属性内存暴涨与高基数 DoS (TRACE-SEC-002 / CWE-400)
        │       ├─ 敏感凭据与 PII 泄漏至 Span 跟踪属性 (TRACE-SEC-003 / CWE-532)
        │       └─ 未经校验的上游 Traceparent 伪造与欺骗 (TRACE-SEC-004 / CWE-290)
        │
        ├── [31] 企业级 Kerberos / SPNEGO 票据重放防御子系统 (KerberosGssAuditor)
        │       ├─ 禁用重放缓存与 Kerberos 票据重放 (KERB-SEC-001 / CWE-294)
        │       ├─ 缺少双向相互认证与 SPNEGO 服务仿冒 (KERB-SEC-002 / CWE-287)
        │       ├─ 无约束凭据委托与转发风险 (KERB-SEC-003 / CWE-272)
        │       └─ 弱加密算法与 krb5.conf 中过长的票据生存期 (KERB-SEC-004 / CWE-326)
        │
        ├── [32] JCA 自定义安全提供商完整性子系统 (JcaProviderVerifier)
        │       ├─ 未经验证的自定义提供商优先级第 1 位劫持 (JCA-SEC-001 / CWE-327)
        │       ├─ 缺少运行时 JAR 代码签名与 CodeSource 证书校验 (JCA-SEC-002 / CWE-347)
        │       ├─ SPI 引擎字节比较中的时序侧信道漏洞 (JCA-SEC-003 / CWE-208)
        │       └─ CipherSpi 中不安全的 Nonce/IV 生成与静态状态 (JCA-SEC-004 / CWE-330)
        │
        ├── [33] Java Flight Recorder (JFR) 遥测子系统 (JfrEventAuditor)
        │       ├─ JFR 自定义事件中敏感凭据与 PII 泄漏 (JFR-SEC-001 / CWE-532)
        │       ├─ 无界事件缓冲区分配与开销 DoS (JFR-SEC-002 / CWE-400)
        │       ├─ 未认证 JMX 飞行记录远程触发风险 (JFR-SEC-003 / CWE-306)
        │       └─ 不安全的 JFC 配置配置文件与全局可读转储文件 (JFR-SEC-004 / CWE-200)
        │
        ├── [34] 企业级 OAuth 2.1 DPoP 与 MTLS PoP 子系统 (DpopMtlsAuditor)
        │       ├─ DPoP 端点缺少令牌绑定并接受未绑定 Bearer 令牌 (OAUTH-SEC-001 / CWE-287)
        │       ├─ DPoP 证明重放漏洞与 JTI 指纹校验缺陷 (OAUTH-SEC-002 / CWE-294)
        │       ├─ 授权码注入与不安全的 PKCE 配置 (OAUTH-SEC-003 / CWE-384)
        │       └─ 不安全的客户端凭据流与明文传输 (OAUTH-SEC-004 / CWE-522)
        │
        ├── [35] 静态密钥零化与原生堆回收子系统 (SecretZeroizationVerifier)
        │       ├─ 密码与加密密钥使用不可变 String 类型 (ZERO-SEC-001 / CWE-244)
        │       ├─ finally 块中缺失显式 Arrays.fill 零化擦除 (ZERO-SEC-002 / CWE-14)
        │       ├─ 静态与单例敏感数组在运行时持续常驻 (ZERO-SEC-003 / CWE-244)
        │       └─ 可零化敏感数组的不安全字符串化与日志记录泄漏 (ZERO-SEC-004 / CWE-316)
        │
        ├── [36] Bouncy Castle OpenPGP 签名与分离式铠装加密验证器 (OpenPgpVerifier)
        │       ├─ RFC 4880 密钥环完整性与铠装 ASCII 数据包边界走私检测
        │       └─ 签名子密钥过期/吊销状态验证缺失及废弃摘要 (MD5/SHA-1) 拦截
        │
        ├── [37] Java Native Interface (JNI) 边界安全审计器 (JniBoundaryAuditor)
        │       ├─ 原生边界指针算术偏移/长度校验与内存泄漏防护 (Get/Release)
        │       └─ 未校验 JNI 异常状态与不受信任动态库 (DLL/SO) 劫持拦截
        │
        ├── [38] Java Security Manager 废弃与现代化 SM-Free 架构验证器 (SecurityManagerAuditor)
        │       ├─ 已废弃 System.getSecurityManager() 与 AccessController 调用检测 (JEP 411/486)
        │       ├─ 自定义 SecurityManager 越权提权逻辑拦截
        │       ├─ 无 OS 容器沙箱的进程内 SM 依赖拦截
        │       └─ OpenRewrite 声明式现代化配方自动生成 (YAML)
        │
        ├── [39] Java HTTP/2 & HTTP/3 Rapid Reset 审计器 (Http2SecurityAuditor)
        │       ├─ Rapid Reset 流取消洪泛漏洞防御 (H2-SEC-001 / CWE-400)
        │       ├─ 无界 HTTP/2 并发流分配 DoS 防御 (H2-SEC-002 / CWE-770)
        │       ├─ HPACK 头部动态表解压内存炸弹防御 (H2-SEC-003 / CWE-400)
        │       └─ CONTINUATION 帧洪泛漏洞拦截 (H2-SEC-004 / CWE-400)
        │
        ├── [40] Jakarta JSON Processing & 解析器炸弹验证器 (JsonParserAuditor)
        │       ├─ 递归反序列化 JVM 栈耗尽 StackOverflowError 防御 (JSON-SEC-001 / CWE-674)
        │       ├─ StreamReadConstraints 缺失导致的大文档 DoS 防御 (JSON-SEC-002 / CWE-770)
        │       ├─ 不安全多态默认类型化 RCE Gadget 拦截 (JSON-SEC-003 / CWE-502)
        │       └─ BigDecimal/BigInteger 无约束算法 DoS 防御 (JSON-SEC-004 / CWE-400)
        │
        ├── [41] Cloud SDK 凭据与 IMDSv1 SSRF 审计器 (CloudCredentialAuditor)
        │       ├─ AWS EC2 IMDSv1 SSRF 回退拦截 (CLOUD-SEC-001 / CWE-918)
        │       ├─ AssumeRole 缺少 externalId 混淆代理防御 (CLOUD-SEC-002 / CWE-287)
        │       ├─ 静态临时 STS 凭据常驻与会话劫持拦截 (CLOUD-SEC-003 / CWE-200)
        │       └─ 生产环境宽泛默认凭据链拦截 (CLOUD-SEC-004 / CWE-285)
        │
        ├── [42] GraphQL 查询深度与模式自省指令注入审计器 (GraphqlSecurityAuditor)
        │       ├─ 无限制查询深度与复杂度 DoS 资源耗尽 (GRAPHQL-SEC-001 / CWE-400)
        │       ├─ 生产环境开启模式自省 (Introspection) 泄漏 (GRAPHQL-SEC-002 / CWE-200)
        │       ├─ 循环片段递归与无界 DataLoader 批量查询放大 DoS (GRAPHQL-SEC-003 / CWE-674)
        │       └─ 字段级授权指令缺失安全旁路 (GRAPHQL-SEC-004 / CWE-285)
        │
        ├── [43] R2DBC 响应式关系型数据库 SQL 注入与连接池耗尽验证器 (R2dbcSecurityVerifier)
        │       ├─ DatabaseClient.sql 动态字符串拼接响应式 SQL 注入 (R2DBC-SEC-001 / CWE-89)
        │       ├─ 缺乏背压控制的游标结果集无界流式传输 DoS (R2DBC-SEC-002 / CWE-400)
        │       ├─ 响应式连接池大小无界与获取超时缺失 (R2DBC-SEC-003 / CWE-400)
        │       └─ 吞噬异常导致事务回滚失效破坏数据一致性 (R2DBC-SEC-004 / CWE-460)
        │
        ├── [44] Zipkin & Jaeger B3 多头追踪上下文注入与日志走私验证器 (B3TraceVerifier)
        │       ├─ B3 传播头 CRLF 换行注入与响应分割 (B3-SEC-001 / CWE-113)
        │       ├─ MDC 日志伪造与不可信追踪标识符记录 (B3-SEC-002 / CWE-117)
        │       ├─ 明文 HTTP / UDP 跨节点跨服务跨网段传输监听 (B3-SEC-003 / CWE-319)
        │       └─ 边缘网关缺失校验盲目信任外部 B3 上下文 (B3-SEC-004 / CWE-290)
        │
        ├── [45] Apache Pulsar & RabbitMQ AMQP 消息路由与死信队列审计器 (AmqpSecurityAuditor)
        │       ├─ 动态 AMQP / Pulsar 路由键注入与消息误路由 (AMQP-SEC-001 / CWE-940)
        │       ├─ 未确认死信队列 (DLQ) 无限毒丸重投递崩溃循环 (AMQP-SEC-002 / CWE-835)
        │       ├─ 多租户消息命名空间端到端有效载荷加密缺失 (AMQP-SEC-003 / CWE-311)
        │       └─ 明文 AMQP / Pulsar 代理端点连接降级回退 (AMQP-SEC-004 / CWE-319)
        │
        ├── [46] KeyStore PKCS#12 & JCE 加密私钥篡改验证器 (KeystoreSecurityVerifier)
        │       ├─ 遗留 KeyStore 中弱基于口令加密 (PBE) 算法 (KEYSTORE-SEC-001 / CWE-327)
        │       ├─ PKCS#12 KeyStore 完整性 MAC / 口令校验缺失 (KEYSTORE-SEC-002 / CWE-353)
        │       ├─ 构造函数或源码中硬编码 KeyStore / 私钥口令 (KEYSTORE-SEC-003 / CWE-798)
        │       └─ 未释放 / 未零化 KeyStore.PasswordProtection 实例常驻堆 (KEYSTORE-SEC-004 / CWE-404)
        │
        ├── [47] gRPC Java & Protobuf 无限消息递归与拒绝服务 (DoS) 验证器 (GrpcSecurityVerifier)
        │       ├─ gRPC 服务端/客户端无界最大入站消息大小 DoS (GRPC-SEC-001 / CWE-400)
        │       ├─ 生产环境开启 gRPC 服务端反射 (Server Reflection) (GRPC-SEC-002 / CWE-200)
        │       ├─ 缺少逐 RPC 截止时间 (Deadline) / 超时上下文传递 (GRPC-SEC-003 / CWE-400)
        │       └─ 未经校验的 gRPC Metadata 元数据头注入与分割 (GRPC-SEC-004 / CWE-113)
        │
        ├── [48] Envoy 与 Spring Cloud Gateway 安全子系统 (GatewaySecurityAuditor)
        │       ├─ 动态路由 URI 与 Envoy 重写注入 (GATEWAY-SEC-001 / CWE-94)
        │       ├─ HTTP 逐跳请求头走私与非受信 X-Forwarded-* (GATEWAY-SEC-002 / CWE-444)
        │       ├─ 缺失 RequestRateLimiter 过滤器与后端资源耗尽 (GATEWAY-SEC-003 / CWE-400)
        │       └─ 凭据允许的通配符 CORS 跨域与 Origin 反射 (GATEWAY-SEC-004 / CWE-942)
        │
        ├── [49] MicroProfile Fault Tolerance 容错子系统 (FaultToleranceVerifier)
        │       ├─ 缺失 @Fallback 目标与原始异常堆栈泄露 (FAULT-SEC-001 / CWE-755)
        │       ├─ 线程池 Bulkhead 等待队列耗尽 (FAULT-SEC-002 / CWE-400)
        │       ├─ 无限 @Retry 重试循环与鉴权路径缺失 abortOn (FAULT-SEC-003 / CWE-390)
        │       └─ 动态断路器与遥测指标基数爆炸注入 (FAULT-SEC-004 / CWE-117)
        │
        ├── [50] Apache Geode 与 GemFire 缓存安全子系统 (GeodeSecurityAuditor)
        │       ├─ 原始 OQL 字符串拼接查询注入 (GEODE-SEC-001 / CWE-89)
        │       ├─ 未授权 JMX 管理控制台暴露 (GEODE-SEC-002 / CWE-306)
        │       ├─ 节点与 Locator 间传输层缺失 SSL/TLS 加密 (GEODE-SEC-003 / CWE-319)
        │       └─ 无监视狗看门狗的无限制分布式锁租约 (GEODE-SEC-004 / CWE-667)
        │
        ├── [51] Apache Kafka Streams 与 Debezium CDC 审计子系统 (KafkaStreamAuditor)
        │       ├─ 非信任模式注册表投毒与 Avro 反序列化 (KAFKA-SEC-001 / CWE-502)
        │       ├─ 代理与 Schema Registry 缺失 mTLS / SASL 传输加密 (KAFKA-SEC-002 / CWE-306)
        │       ├─ 明文状态存储变更日志主题暴露 (KAFKA-SEC-003 / CWE-312)
        │       └─ 无上限 RocksDB 与窗口保留状态存储资源耗尽 (KAFKA-SEC-004 / CWE-400)
        │
        ├── [52] Spring Batch 与 Jakarta Batch 审计子系统 (BatchSecurityAuditor)
        │       ├─ SQL 与 ItemReader 动态作业参数拼接注入 (BATCH-SEC-001 / CWE-89)
        │       ├─ 缺失分块提交间隔或无上限 skip/retry 重试 (BATCH-SEC-002 / CWE-400)
        │       ├─ 批处理执行上下文中未加密凭据持久化 (BATCH-SEC-003 / CWE-312)
        │       └─ 未经身份验证的远程批处理作业触发端点 (BATCH-SEC-004 / CWE-306)
        │
        ├── [53] Apache Iceberg 与 Delta Lake 数据湖表格式审计子系统 (LakeTableAuditor)
        │       ├─ 表元数据与目录属性中的静态云存储凭据泄露 (LAKE-SEC-001 / CWE-798)
        │       ├─ 未校验表位置重写与分区规范路径遍历 (LAKE-SEC-002 / CWE-22)
        │       ├─ 明文 HTTP 与未经身份验证的 REST 目录及禁用令牌下发 (LAKE-SEC-003 / CWE-306)
        │       └─ 无约束快照时间旅行全表扫描与元数据膨胀 (LAKE-SEC-004 / CWE-400)
        │
        ├── [54] Apache Airflow & Dagster 编排调度子系统 (DagSecurityAuditor)
        │       ├─ 未校验的动态 DAG 运行配置注入 (DAG-SEC-001 / CWE-94)
        │       ├─ 已废弃的实验性 API 与明文令牌传输 (DAG-SEC-002 / CWE-319)
        │       ├─ 不受信任的任务实例 XCom 变量反序列化 (DAG-SEC-003 / CWE-502)
        │       └─ 无界批量 DAG 触发线程池耗尽 (DAG-SEC-004 / CWE-400)
        │
        ├── [55] Apache Druid & ClickHouse OLAP 子系统 (OlapSecurityAuditor)
        │       ├─ 动态 SQL 字符串拼接与未校验的摄取规范 (OLAP-SEC-001 / CWE-89)
        │       ├─ 无界向量查询批次大小与非分页分段扫描 (OLAP-SEC-002 / CWE-400)
        │       ├─ 未认证的原生 Druid Coordinator 暴露 (OLAP-SEC-003 / CWE-306)
        │       └─ ClickHouse 原生 TCP 明文传输 (OLAP-SEC-004 / CWE-319)
        │
        ├── [56] OpenSearch & Apache Lucene 分词器子系统 (TokenizerSecurityAuditor)
        │       ├─ 自定义 PatternTokenizer 灾难性回溯多项式 ReDoS (SEARCH-SEC-005 / CWE-1333)
        │       ├─ TokenFilter 无约束字节数组缓冲区分配 (SEARCH-SEC-006 / CWE-789)
        │       ├─ 自定义插件类加载绕过 Java Security Manager 沙箱 (SEARCH-SEC-007 / CWE-94)
        │       └─ 未认证检索协调节点与明文集群传输 (SEARCH-SEC-008 / CWE-319)
        │
        ├── [57] Apache Pinpoint & SkyWalking APM 子系统 (ApmSecurityAuditor)
        │       ├─ 未校验动态字节码插桩与引导类加载器注入 (APM-SEC-001 / CWE-94)
        │       ├─ 动态挂载探针 JAR 缺少密码学签名校验 (APM-SEC-002 / CWE-345)
        │       ├─ 追踪 Span 内敏感 HTTP 请求头与 SQL 参数泄漏 (APM-SEC-003 / CWE-532)
        │       └─ 未认证 gRPC/REST 采集器端点与 TLS 缺失 (APM-SEC-004 / CWE-319)
        │
        ├── [58] Presto & Trino 分布式查询子系统 (TrinoSecurityVerifier)
        │       ├─ 绕过目录授权校验的未验证会话属性注入 (TRINO-SEC-001 / CWE-285)
        │       ├─ 原始 SQL 目录与模式名字符串插值注入 (TRINO-SEC-002 / CWE-89)
        │       ├─ 未认证原生 Coordinator HTTP 端点暴露 (TRINO-SEC-003 / CWE-306)
        │       └─ 无约束查询内存溢写磁盘引发集群 OOM (TRINO-SEC-004 / CWE-400)
        │
        ├── [59] Eclipse Mosquitto & HiveMQ MQTT 子系统 (MqttSecurityVerifier)
        │       ├─ 未校验动态 MQTT 主题过滤器与通配符注入 (MQTT-SEC-001 / CWE-940)
        │       ├─ 通过 cleanSession=false 导致的持久离线队列内存耗尽 (MQTT-SEC-002 / CWE-400)
        │       ├─ 基于 tcp:// 1883 端口的明文未加密代理连接 (MQTT-SEC-003 / CWE-319)
        │       └─ 多租户代理场景下缺少有效载荷签名与认证 (MQTT-SEC-004 / CWE-345)
        │
        ├── [60] IDE 守护进程与自动化修复
        │       ├─ 基于 Stdio 的 Language Server Protocol (LSP v3.17) 守护进程 (LspServer)
        │       ├─ 面向 IntelliJ、VS Code 与 Eclipse 的交互式快速修复 (Quick-Fix CodeActions)
        │       └─ 标准 Unified Diff (.patch) 生成器与源码就地修复 (PatchGenerator)
        │
        └── [61] 遥测分析与安全报告
                ├─ 终端高对比度 ANSI 表格 (ConsoleReporter)
                ├─ 包含抑制元数据的 OASIS SARIF v2.1.0 报告 (SarifReporter)
                ├─ 机器可读的结构化 JSON 报告 (JsonReporter)
                ├─ 面向管理层的 Markdown 汇总表格 (MarkdownReporter)
                └─ FIRST CVSS v3.1 评分向量数学计算引擎 (CvssCalculator)
```

### 深度框架与引擎架构剖析

- **Apache Pinpoint & SkyWalking APM 探针字节码插桩与类注入审计器 (`ApmSecurityAuditor`)**:
  对 Apache Pinpoint、Apache SkyWalking、ByteBuddy `AgentBuilder` 与 `ClassFileTransformer` 插桩逻辑执行静态 AST 与 Java 探针配置审计。精准检出未校验动态字节码注入与引导类加载器（Bootstrap ClassLoader）转换（`APM-SEC-001`）、动态挂载 Java 探针 JAR 包缺失密码学签名校验（`APM-SEC-002`）、在分布式追踪 Span 中直接捕获敏感 HTTP 请求头（`Authorization`、`Cookie`、`X-Api-Key`）、原始凭据或未脱敏 SQL 参数（`APM-SEC-003`），以及暴露明文且未认证的 gRPC/REST APM 采集器端点（`APM-SEC-004`）。
- **Presto & Trino 分布式查询引擎会话属性注入与目录逃逸验证器 (`TrinoSecurityVerifier`)**:
  对 Trino/Presto `ClientSession` 构建器、JDBC 驱动与协调器 `config.properties` 执行静态 AST 与查询引擎配置审计。精准检出将未校验用户输入传入会话属性或 `SET SESSION` 语句从而绕过目录级访问授权（`TRINO-SEC-001`）、原始 SQL 目录与模式名字符串插值注入（`TRINO-SEC-002`）、缺乏 TLS/OAuth2/Kerberos 保护的未认证原生 Coordinator HTTP 端点（`TRINO-SEC-003`），以及未限制查询内存上限（`query.max-memory`、`query.max-memory-per-node`）导致的集群级磁盘溢写 OOM 崩溃（`TRINO-SEC-004`）。
- **Eclipse Mosquitto & HiveMQ MQTT 客户端代理会话劫持与载荷注入验证器 (`MqttSecurityVerifier`)**:
  对 Eclipse Paho（`MqttClient`、`MqttAsyncClient`）、HiveMQ MQTT Java 客户端、`mosquitto.conf` 与 `hivemq.xml` 执行静态 AST 与代理配置审计。精准检出动态通配符（`#`/`+`）主题过滤器注入（`MQTT-SEC-001`）、通过 `cleanSession=false` 引发的持久会话劫持与代理离线队列内存耗尽（`MQTT-SEC-002`）、采用明文 `tcp://` 1883 端口的非加密代理连接（`MQTT-SEC-003`），以及多租户 MQTT 网络中缺乏消息载荷签名或 MAC 认证的隐患（`MQTT-SEC-004`）。
- **Apache Airflow Java Client & Dagster 触发器动态 DAG 注入与远程执行审计器 (`DagSecurityAuditor`)**:
  对 Apache Airflow Java SDK / REST API 与 Dagster Java 客户端进行全面的静态 AST 与配置审计。精准检测在 `triggerDagRun`、`createDagRun`、`DagRun.conf`、`executeRun` 与 `runConfigData` 中未校验的动态 DAG 运行配置注入（`DAG-SEC-001`）、已废弃的实验性 API 调用（`/api/experimental/`）、Airflow API 端点的明文 HTTP 传输及被禁用的认证后端（`DAG-SEC-002`）、因 `enable_xcom_pickling=true` 或未经验证的 `ObjectInputStream` 反序列化导致的不受信任任务实例 XCom 变量反序列化（`DAG-SEC-003`），以及缺乏速率限制的无界批量 DAG 触发循环导致的资源耗尽（`DAG-SEC-004`）。
- **Apache Druid & ClickHouse JDBC 动态 SQL 拼接与向量扫描内存 DoS 审计器 (`OlapSecurityAuditor`)**:
  对 Apache Druid SQL 与 ClickHouse JDBC 驱动执行静态 AST 与 OLAP 配置审计。精准检测 `druidClient.query()`、`SqlQuerySpec`、`ClickHouseStatement.executeQuery()` 与 `ClickHouseClient.read()` 中的动态 SQL 字符串拼接与未经验证的摄取规范插值（`OLAP-SEC-001`）、缺乏 `LIMIT` 子句或超出内存边界的无界向量查询批次大小与非分页分段扫描（`batchSize > 100000`、`maxRowsInMemory > 500000`、`statement.setMaxRows(Integer.MAX_VALUE)`）引发的 Broker 与驱动 OOM 崩溃（`OLAP-SEC-002`）、配置 `NoopEscalator` 或空 `druid.auth.authenticatorChain` 暴露的未认证原生 Druid Coordinator/Overlord 控制台（`OLAP-SEC-003`），以及 ClickHouse 原生端口（8123/9000 且 `ssl=false`）缺失 TLS 加密（`OLAP-SEC-004`）。
- **OpenSearch & Apache Lucene 自定义分词器字节码沙箱与正则 ReDoS 审计器 (`TokenizerSecurityAuditor`)**:
  对 OpenSearch/Lucene 分词器与插件配置进行静态 AST 审计。精准检测正则表达式分词器与模式过滤器中带有嵌套量词（`(a+)+`、`([a-zA-Z]+)*`、`(x|y+)+`）的灾难性回溯多项式 ReDoS 漏洞（`SEARCH-SEC-005`）、自定义 `TokenFilter` 或 `CharTokenizer` 实现中无约束的字节数组分配与无界 `termAtt.resizeBuffer()`（`SEARCH-SEC-006`）、绕过 OpenSearch Java Security Manager 沙箱的自定义插件类加载逃逸（`AccessController.doPrivileged`、`URLClassLoader`）（`SEARCH-SEC-007`），以及未认证的 OpenSearch 集群传输协调节点通信（`plugins.security.disabled: true`、`plugins.security.ssl.transport.enabled: false`）（`SEARCH-SEC-008`）。
- **Apache Kafka Streams & Debezium CDC Schema Registry 投毒与 Avro 反序列化审计器 (`KafkaStreamAuditor`)**:
  对 Apache Kafka Streams（`Topology`、`StreamsBuilder`、`KStream`）、Debezium CDC 连接器与 Confluent Schema Registry 客户端进行静态 AST 与消息配置审计。精准检出在启用 `specific.avro.reader=false` 情况下允许动态 Schema 替换与反序列化 Gadget 攻击的非受信任 Avro、Protobuf 或 JSON Schema 反射反序列化（`KAFKA-SEC-001`）、代理节点与 Schema Registry 缺失 mTLS / SASL_SCRAM 传输安全（`security.protocol=PLAINTEXT`、明文 `http://` Schema Registry 地址及禁用主机名校验）（`KAFKA-SEC-002`）、将敏感令牌、密码、支付信息或 PII 存储于默认明文 changelog 主题的 Kafka Streams 状态存储（`KAFKA-SEC-003`），以及未设置内存上限或采用无界 `TimeWindows.ofSizeWithNoGrace()` 保留期的无界 RocksDB/处理器状态存储（`KAFKA-SEC-004`）。
- **Spring Batch & Jakarta Batch (JSR 352) 作业参数 SQL 注入与 Chunk 提交审计器 (`BatchSecurityAuditor`)**:
  对 Spring Batch（`JobBuilder`、`StepBuilder`、`ItemReader`）与 Jakarta Batch（`JobOperator`）执行静态 AST 与 XML/properties 配置审计。精准检出在 `JdbcCursorItemReader`、`JdbcPagingItemReader`、`JpaPagingItemReader` 与 `SqlPagingQueryProvider` 中缺乏参数化绑定占位符（`?`、`:param`）和 `PreparedStatementSetter` 的动态 SQL 字符串拼接注入（`BATCH-SEC-001`）、无效或无界 Chunk 提交间隔（`chunk(0)`、`chunk(Integer.MAX_VALUE)`）以及对安全授权异常配置无界容错 `skipLimit`/`retryLimit`（`BATCH-SEC-002`）、将明文敏感密码或 API 密钥写入 `ExecutionContext` 或 `JobParameters` 进而持久化至批处理元数据表（`BATCH-SEC-003`），以及缺少 `@PreAuthorize` 或 `@Secured` 角色校验的未认证批量作业触发 REST 端点（`BATCH-SEC-004`）。
- **Apache Iceberg & Delta Lake JVM 表格式凭据分发与分区路径遍历审计器 (`LakeTableAuditor`)**:
  对 Apache Iceberg（`RESTCatalog`、`TableMetadata`、`CatalogProperties`）与 Delta Lake JVM 引擎执行静态 AST 与湖仓 Catalog 配置审计。精准检出在表元数据或目录属性中泄露静态云存储凭据（AWS S3 密钥、Azure 存储密钥、GCS 令牌）（`LAKE-SEC-001`）、表路径覆盖（`setLocation()`、`DeltaTable.forPath()`）中未校验的分区规范与快照路径遍历（`../`）（`LAKE-SEC-002`）、明文 HTTP REST Catalog URI、禁用 OAuth2 令牌分发或关闭 SSL 证书校验（`LAKE-SEC-003`），以及缺乏分区过滤或行数上限导致驱动端堆内存耗尽的无约束时间旅行/历史快照查询（`asOfTime()`、`snapshotId()`、`versionAsOf`）（`LAKE-SEC-004`）。
- **Envoy & Spring Cloud Gateway 路由过滤器注入与请求头走私审计器 (`GatewaySecurityAuditor`)**:
  对 Spring Cloud Gateway（`RouteLocatorBuilder`、`GatewayFilter`、`ServerWebExchangeUtils`）与 Envoy Proxy Java 控制面构建器（`Route.newBuilder()`、`RouteAction`、`VirtualHost`）执行静态 AST 与 YAML/properties 配置审计。精准检出由不受信任请求数据或模板表达式构造的动态路由 URI 与 Envoy 主机/前缀重写注入（`GATEWAY-SEC-001`）、HTTP Hop-by-Hop 请求头走私（`Connection`、`Transfer-Encoding`、`Upgrade`、`TE`、`Keep-Alive`、`Proxy-Authorization`）以及未受 `trusted-proxies` CIDR 白名单约束的非受信 `X-Forwarded-*` 转发（`GATEWAY-SEC-002`）、网关路由缺少 `RequestRateLimiter` 限流过滤器导致下游集群易受流量洪泛冲击（`GATEWAY-SEC-003`），以及将通配符 CORS 入口（`*`）与 `allowCredentials(true)` 并用或存在不可信 `Origin` 反射漏洞（`GATEWAY-SEC-004`）。
- **Quarkus & Helidon MicroProfile Fault Tolerance 超时与线程 Bulkhead 泄露验证器 (`FaultToleranceVerifier`)**:
  对 Quarkus SmallRye Fault Tolerance 与 Oracle Helidon Fault Tolerance API 执行静态 AST 与配置审计。精准检出缺少有效 `fallbackMethod` 或 `FallbackHandler` 的 `@Fallback` 注解以及泄露原始异常信息或堆栈跟踪的降级处理器（`FAULT-SEC-001`）、`@Bulkhead` 等待队列超过有界阈值（`> 1000`）、异步隔离舱缺少 `waitingTaskQueue` 或 Helidon `Bulkhead.builder().queueLength(...)` 缺少拒绝回退（`FAULT-SEC-002`）、安全敏感方法上的 `@Retry` 缺少 `abortOn` 配置或设为无限/过高重试次数（`maxRetries = -1`）（`FAULT-SEC-003`），以及将不受信任请求输入插值进 `@CircuitBreaker` 名称或遥测 `.tag()` / `.withTag()` 指标标签导致的基数注入（`FAULT-SEC-004`）。
- **Apache Geode & GemFire 分布式锁驱逐与缓存注入审计器 (`GeodeSecurityAuditor`)**:
  对 Apache Geode 与 VMware GemFire（`QueryService`、`Region`、`GemfireTemplate`、`DistributedLockService`、`geode.properties`）执行静态 AST 与集群配置审计。精准检出在 `newQuery()`、`Region.query()` 与 Spring Data Geode `@Query` 中未使用位置绑定参数（`$1`、`$2`）而直接采用字符串拼接的原始对象查询语言（OQL）注入（`GEODE-SEC-001`）、缺少 `jmx-manager-ssl-enabled=true` 与 `security-manager` 的未认证 JMX 管理控制台暴露（`GEODE-SEC-002`）、跨集群/Locator/Server 拓扑缺少传输层 SSL/TLS 加密或使用已废弃 TLS 协议（`GEODE-SEC-003`），以及缺乏显式租约超时的无约束 `DistributedLockService.lock()` 与 `Region.getDistributedLock()` 调用（`GEODE-SEC-004`）。
- **Apache Pulsar 与 RabbitMQ AMQP 消息路由与死信队列 (DLQ) 毒丸注入审计器 (`AmqpSecurityAuditor`)**:
  静态审计消息驱动型架构中的 Spring AMQP 和 Apache Pulsar 配置与代码。检测动态未校验请求参数拼接进 AMQP 路由键或 Pulsar 主题引发的消息误路由与交换机劫持漏洞（`AMQP-SEC-001`）、未配置最大重试次数或死信队列（DLQ）而设置无限重入队（`requeue = true`, `channel.basicNack(..., false, true)`, `defaultRequeueRejected=true`）导致的毒丸崩溃循环与代理缓冲区耗尽（`AMQP-SEC-002`）、多租户命名空间中传输敏感数据（PII、凭据、支付令牌）未启用端到端有效载荷加密（`cryptoKeyReader`, AES-GCM）（`AMQP-SEC-003`），以及使用未加密明文协议（`amqp://`, `pulsar://`, `ssl.enabled=false`）暴露有效载荷与凭据于网络嗅探的连接配置（`AMQP-SEC-004`）。
- **Java 加密扩展 (JCE) KeyStore PKCS#12 加密私钥篡改验证器 (`KeystoreSecurityVerifier`)**:
  通过静态 AST 分析与密钥库二进制文件检查，审计 Java KeyStore（JKS, PKCS#12, BCFKS）操作。精准检出易受离线暴力破解的遗留基于口令加密（PBE）算法（`PBEWithMD5AndDES`, `PBEWithSHA1AndRC2_40`）或已废弃的专有 JKS 格式（`KeyStore.getInstance("JKS")`）（`KEYSTORE-SEC-001`）、对 PKCS#12 密钥库调用 `KeyStore.load(stream, null)` 或缺少口令完整性校验绕过密码学 MAC 认证并允许未授权篡改或静默证书替换的漏洞（`KEYSTORE-SEC-002`）、将明文口令硬编码为字符串字面量传入 `KeyStore.load(...)`、`PasswordProtection` 或 `KeyManagerFactory.init(...)`（`KEYSTORE-SEC-003`），以及在实例化 `KeyStore.PasswordProtection` 后未在 `finally` 块中调用 `destroy()` 导致敏感明文口令数组常驻堆内存的资源泄漏（`KEYSTORE-SEC-004`）。
- **gRPC Java & Protobuf 无限消息递归与反射拒绝服务 (DoS) 验证器 (`GrpcSecurityVerifier`)**:
  静态审计 gRPC Java 服务端（`ServerBuilder`）、客户端 Stub 与 Protobuf 运行时。检测在 `ServerBuilder` 或 `ManagedChannelBuilder` 中配置无限制或过大的最大入站消息（`maxInboundMessageSize(Integer.MAX_VALUE)` 或 > 16MB）导致攻击者利用超大 Protobuf 帧触发内存耗尽（OOM）DoS（`GRPC-SEC-001`）、在生产环境中注册 `ProtoReflectionService.newInstance()` 且缺少环境隔离保护暴露完整内部 Protobuf 模式与服务定义（`GRPC-SEC-002`）、调用 gRPC 客户端存根（`blockingStub`, `asyncStub`）未显式配置截止时间（`.withDeadlineAfter(...)`）导致慢速或恶意服务端挂起客户端线程并耗尽连接池（`GRPC-SEC-003`），以及直接将未过滤换行（`\r\n`）的不受信任输入写入 gRPC Metadata 元数据头（`metadata.put(key, value)`）引起的伪头注入与 HTTP/2 分割（`GRPC-SEC-004`）。
- **GraphQL Java & Netflix DGS 查询深度与模式自省指令注入审计器 (`GraphqlSecurityAuditor`)**:
  全方位静态审计 GraphQL Java 与 Netflix DGS 组件中的 AST、模式文件（`.graphqls`）与框架配置。精准检出因缺少 `MaxQueryDepthInstrumentation` 或 `MaxQueryComplexityInstrumentation` 导致的深度嵌套查询资源耗尽 DoS（`GRAPHQL-SEC-001`）、生产环境中显式启用模式自省（`graphql.tools.introspection-enabled=true`、`dgs.graphql.introspection.enabled=true` 或缺少 `Introspection.enabled(false)`）向未认证攻击者暴露全部类型与变更操作（`GRAPHQL-SEC-002`）、自引用循环片段展开（`...FragmentName`）与缺少 `setMaxBatchSize` 的无界 `DataLoader` 批量查询放大 DoS（`GRAPHQL-SEC-003`），以及缺少 `@PreAuthorize`、`@Secured` 或模式 `@auth` 指令的敏感变更器与查询解析器（`GRAPHQL-SEC-004`）。
- **R2DBC 响应式关系型数据库 SQL 注入与连接池耗尽验证器 (`R2dbcSecurityVerifier`)**:
  静态审计 Spring Data R2DBC、jOOQ reactive 及 R2DBC 连接池的响应式数据流。检测在 `DatabaseClient.sql(...)` 或 `R2dbcEntityTemplate` 中通过动态字符串拼接（`+`）或 `String.format` 构造查询且未使用参数化绑定标记（`:param`, `$1`）的响应式 SQL 注入（`R2DBC-SEC-001`）、缺少背压控制操作符（`.limitRate()`、`.take()`）的无界 `.fetch().all()` 游标数据流耗尽 JVM 堆内存（`R2DBC-SEC-002`）、无界最大连接池大小（`maxSize > 50`）或缺少获取超时导致的响应式调度器死锁（`R2DBC-SEC-003`），以及在 `TransactionalOperator.execute()` 内部捕获异常并返回空 Mono 从而阻止事务正常回滚破坏数据一致性的错误吞噬（`R2DBC-SEC-004`）。
- **Zipkin & Jaeger B3 多头追踪上下文注入与日志走私验证器 (`B3TraceVerifier`)**:
  静态审计 OpenZipkin Brave、Jaeger B3 传播器与 Spring Cloud Sleuth / Micrometer Tracing B3 编解码器。检测直接将污染输入传播至 `X-B3-TraceId`、`X-B3-SpanId` 或单头 `b3` 且未清洗换行符（`\r\n`）导致的 HTTP 响应分割与 Span 劫持（`B3-SEC-001`）、将用户提供的未经验证追踪头写入 MDC（Mapped Diagnostic Context）伪造分布式日志破坏 SIEM 审计（`B3-SEC-002`）、通过明文协议（`http://`、明文 UDP）向外部收集器发送敏感追踪数据（`B3-SEC-003`），以及在网关边缘未经验证直接盲目信任并传播不可信外部 B3 追踪上下文的信任边界旁路（`B3-SEC-004`）。
- **Java HTTP/2 & HTTP/3 Rapid Reset 与流多路复用 DoS 审计器 (`Http2SecurityAuditor`)**:
  对 Netty、Jetty、Undertow、Tomcat 与 Spring Boot HTTP/2 引擎执行静态 AST 与服务器配置审计。精准检出缺少 `RST_STREAM` 速率限制或突发阈值导致的 Rapid Reset 取消洪泛攻击（CVE-2023-44487）（`H2-SEC-001`）、无界或过高的并发流上限（`maxConcurrentStreams` > 1000 或无限制 `-1`）引起的内存耗尽（`H2-SEC-002`）、超出限制或无界的 HPACK 头部表大小（> 65536 字节）引发的解压炸弹（`H2-SEC-003`），以及缺少 `END_HEADERS` 标志约束的 `CONTINUATION` 帧洪泛攻击（CVE-2024-27983）（`H2-SEC-004`）。
- **Jakarta JSON Processing (JSON-P) & JSON-B 无限递归与解析器炸弹验证器 (`JsonParserAuditor`)**:
  审计 Jakarta JSON Processing（`jakarta.json.stream.JsonParser`）、Jackson（`ObjectMapper`）与 Gson 解析器实现。精准检出缺少递归深度限制的 JSON 树遍历导致的 JVM `StackOverflowError`（`JSON-SEC-001`）、缺失 `StreamReadConstraints`（`maxStringLength`、`maxNumberLength`、`maxNestingDepth`）引发的解析器内存 DoS（`JSON-SEC-002`）、开启不安全多态默认类型（`enableDefaultTyping` 或宽泛 `PolymorphicTypeValidator`）导致的任意 Gadget RCE（`JSON-SEC-003`），以及无约束 `BigDecimal`/`BigInteger` 精度解析引起的 CPU 耗尽（CVE-2022-21449）（`JSON-SEC-004`）。
- **AWS SDK v2 & Azure Identity 云凭据 IMDSv1 SSRF 与 STS 会话劫持审计器 (`CloudCredentialAuditor`)**:
  审计 Java 云 SDK 集成（AWS SDK for Java v2、Azure Identity SDK、GCP Auth Library）。精准检出未强制 IMDSv2 会话令牌或显式开启 IMDSv1 回退（`AWS_EC2_METADATA_V1_DISABLED=false`）访问 EC2 元数据端点 `169.254.169.254` 导致的 SSRF 凭据泄露（`CLOUD-SEC-001`）、AWS STS `AssumeRoleRequest` 调用缺少加密级 `externalId()` 引发的混淆代理人攻击（`CLOUD-SEC-002`）、缺少自动刷新机制的静态或 `ThreadLocal` 持久化临时令牌（`CLOUD-SEC-003`），以及生产容器工作负载中使用的宽泛默认凭据提供链（`CLOUD-SEC-004`）。
- **Bouncy Castle OpenPGP 签名与分离式 Armor 加密验证器 (`OpenPgpVerifier`)**:
  对 Java Bouncy Castle PGP（`org.bouncycastle.openpgp`）实现执行静态 AST 与密钥环安全审计。精准检出信任分离签名之前未校验签名子密钥过期或吊销状态（`PGP-SEC-001`）、在签名生成器中指定已废弃的 MD5、SHA-1 或 RIPEMD160 摘要算法（`PGP-SEC-002`）、加载未认证公钥环集合时缺少主密钥指纹白名单校验（`PGP-SEC-003`），以及缺少明文头部或 CRC-24 校验和验证的未校验 `ArmoredInputStream` 实例（`PGP-SEC-004`）。
- **Java Native Interface (JNI) 边界净化与原始指针安全性审计器 (`JniBoundaryAuditor`)**:
  开展跨语言边界分析，全面验证 Java `native` 方法绑定及配套 C/C++ 桥接实现。精准检出向原生方法传递未经边界校验的数组偏移量与长度参数（`JNI-SEC-001`）、缺少 `ReleaseByteArrayElements` / `ReleaseStringUTFChars` 关键释放调用导致的原生内存泄漏与 JVM 堆固定（`JNI-SEC-002`）、原生函数返回前未检查 JNI 异常状态（`ExceptionCheck()`）（`JNI-SEC-003`），以及缺少绝对路径或 SHA-256 完整性校验的危险原生共享库加载（`JNI-SEC-004`）。
- **Java Security Manager 弃用迁移与现代化无 SM 架构验证器 (`SecurityManagerAuditor`)**:
  集成迁移分析器与 OpenRewrite 配方合成器，审计代码库中已废弃的 `System.setSecurityManager()` 与 `AccessController.doPrivileged()` 调用（JEP 411 / JEP 486）（`SM-MIG-001`）、自定义 `SecurityManager` 子类中的宽泛权限覆盖（`SM-SEC-002`）、在缺乏 OS 容器沙箱隔离下过度依赖进程内 SecurityManager 的架构缺陷（`SM-SEC-003`），并自动生成面向现代安全架构的 OpenRewrite 升级迁移配方（`SM-SEC-004`）。
- **Java Flight Recorder (JFR) 自定义事件与敏感遥测泄漏验证器 (`JfrEventAuditor`)**:
  执行静态 AST 与 `.jfc` XML 配置文件安全审计，深度检查 OpenJDK Java Flight Recorder（`jdk.jfr.Event`）自定义事件发布者与记录配置。检测持续输出至飞行记录器缓冲区的敏感凭据、密码、加密密钥、令牌、PIN 码或身份证号等 PII 泄漏（`JFR-SEC-001`）、高吞吐环境下缺少 `@Threshold` 或 `@StackTrace(false)` 的无界事件缓冲区分配 DoS（`JFR-SEC-002`）、暴露 `FlightRecorderMXBean` 的未认证 JMX 飞行记录远程触发（`JFR-SEC-003`），以及在 `/tmp` 中包含无限制文件路径的不安全 JFC 磁盘配置文件（`JFR-SEC-004`）。
- **企业级 OIDC / OAuth 2.1 双向 TLS 所有权证明 (MTLS PoP) 与 DPoP 令牌绑定审计器 (`DpopMtlsAuditor`)**:
  审计强制实施所有权证明演示（DPoP - RFC 9449）与证书绑定访问令牌（RFC 8705）的 Spring Security OAuth 2.0 / Nimbus SDK 实现。精准检测在 DPoP/MTLS 端点上接受未绑定 Bearer 令牌且未校验 `cnf` 证书指纹声明的资源服务器（`OAUTH-SEC-001`）、因缺少 JTI 重放缓存或时钟偏差容限过大引起的 DPoP 证明重放漏洞（`OAUTH-SEC-002`）、授权码注入与不安全的 PKCE 配置（`OAUTH-SEC-003`），以及在非 mTLS 端点上以明文传输密码的不安全客户端凭据流（`OAUTH-SEC-004`）。
- **静态密钥零化 (Zeroization) 与 JVM 原生堆内存回收安全验证器 (`SecretZeroizationVerifier`)**:
  审计 Java 与 Kotlin 代码库中敏感凭据的内存生命周期。对阻碍堆内存及时擦除的密码、对称密钥、主令牌使用不可变 `String` 声明进行告警（`ZERO-SEC-001`）、检测针对敏感可变数组在 `finally` 块或 `close()` 方法中缺少显式 `Arrays.fill(..., 0)` 零化擦除调用（`ZERO-SEC-002`）、敏感 byte/char 数组以静态或单例形式在运行时持续常驻（`ZERO-SEC-003`），以及通过 `new String()`、`Arrays.toString()` 或 Logger 调用导致敏感数组不安全字符串化与日志记录泄漏（`ZERO-SEC-004`）。
- **分布式追踪 W3C TraceContext 与 Baggage 污点关联分析器 (`DistributedTraceAuditor`)**:
  对 OpenTelemetry Java SDK、Micrometer Tracing 及 Spring Cloud Sleuth 深度集成进行静态 AST 与分布式追踪配置审计。精准检测未经清洗的用户输入直接注入 OpenTelemetry Baggage 或 W3C TraceContext 头（`traceparent`/`tracestate`）而未对换行（`\r\n`）、逗号、分号进行转义的头部分割攻击（`TRACE-SEC-001`）、无长度限制将原始请求体或动态用户键记录为 Span 属性的高基数 DoS（`TRACE-SEC-002`）、Bearer 令牌、API 密钥、密码等敏感凭据被记录到分布式 Span 中（`TRACE-SEC-003`），以及非可信入口端点未经验证的上游 traceparent 伪造（`TRACE-SEC-004`）。
- **企业级 Kerberos / SPNEGO 票据重放与 GSS-API 凭据安全审计器 (`KerberosGssAuditor`)**:
  深入审计 Java GSS-API（`GSSContext`）、JAAS `Krb5LoginModule` 与 Spring Security Kerberos 配置。检测 `krb5.conf` 中禁用重放缓存（`rcache=none`）或 `GSSContext.acceptSecContext()` 缺少重放检验（`KERB-SEC-001`）、SPNEGO 安全上下文中缺少双向相互认证（`KERB-SEC-002`）、缺乏 S4U2Proxy 约束的无限制凭据委托（`requestCredDeleg(true)`）（`KERB-SEC-003`），以及 `krb5.conf` 中配置的弱加密类型（`des-cbc-md5`, `rc4-hmac`）与超长票据生命周期（> 24 小时）（`KERB-SEC-004`）。
- **Java 密码学体系 (JCA) 自定义安全提供商注册与 SPI 完整性验证器 (`JcaProviderVerifier`)**:
  审计自定义 `java.security.Provider` 注册、SPI 引擎实现（`CipherSpi`、`SignatureSpi`、`MacSpi`）与 `java.security` 属性。检测未经验证的自定义提供商以优先级第 1 位动态注册（`Security.insertProviderAt(provider, 1)`）（`JCA-SEC-001`）、缺少运行时 JAR 代码签名与 CodeSource 证书验证（`JCA-SEC-002`）、`SignatureSpi` 或 `CipherSpi` 中使用存在时序侧信道的 `Arrays.equals()` 代替 `MessageDigest.isEqual()`（`JCA-SEC-003`），以及在 IV/Nonce 生成中使用 `java.util.Random` 或静态全零常量（`JCA-SEC-004`）。

- **零信任 SPIFFE/SPIRE 工作负载身份与 mTLS SAN 验证器 (`SpiffeWorkloadVerifier`)**:
  静态审计自定义 X.509 `TrustManager` 实现、`SSLParameters`、SPIFFE ID 验证逻辑以及 SPIRE Agent/Server 配置文件（`.conf`, `.yaml`）。精准检测 mTLS 握手时缺少 SPIFFE ID 校验或盲目接受通配符 SAN（`SPIFFE-SEC-001`）、静态缓存 SVID 且未通过 SPIRE Workload API Unix 域套接字进行动态证书轮换（`SPIFFE-SEC-002`）、JWT-SVID 受众（Audience）校验绕过与签名验证漏洞（`SPIFFE-SEC-003`），以及工作负载通道异常时静默回退至明文通信（`SPIFFE-SEC-004`）。
- **Netty Direct ByteBuf 堆外内存泄漏检测与实时性能分析 (`NettyLeakDetector`)**:
  深入审计 Netty 通道流水线处理器、引用计数生命周期及 JVM 属性配置。检测 `ChannelInboundHandler` 中因未调用 `ReferenceCountUtil.release()` 或未通过 `fireChannelRead()` 向下传递导致的入站 `ByteBuf` 堆外泄漏（`NETTY-SEC-001`）、生产环境通过 `-Dio.netty.leakDetection.level=DISABLED|SIMPLE` 关闭或弱化泄漏检测（`NETTY-SEC-002`）、紧密循环中未池化直接缓冲区的无界分配（`NETTY-SEC-003`），以及引用计数释放后使用（UAF）和二次释放（Double-Free）（`NETTY-SEC-004`）。
- **GraalVM Substrate VM Polyglot 访客脚本沙箱隔离审计器 (`PolyglotIsolationAuditor`)**:
  审计多语言运行时环境（JavaScript/TypeScript, Python, Ruby, WebAssembly）中 GraalVM Polyglot `Context.Builder` 与脚本求值配置。检测基于 `HostAccess.ALL` 开启的非受限主机反射及内部类加载（`POLY-SEC-001`）、向访客脚本授予过度特权（`allowAllAccess(true)`, `allowNativeAccess(true)`, `allowCreateProcess(true)`, `allowIO(IOAccess.ALL)`）（`POLY-SEC-002`）、缺少脚本执行超时与语句执行上限导致的拒绝服务（`POLY-SEC-003`），以及直接向脚本上下文注入高特权 Java 主机对象（`POLY-SEC-004`）。
- **Java 25 Ahead-of-Time (AOT) 缓存与类预初始化验证器 (`AotCacheVerifier`)**:
  深入审计 Project Leyden CDS / Java 25 AOT 原生堆归档及静态初始化块（`<clinit>`）、静态字段和 JVM AOT 配置选项。精准检测被永久序列化进原生堆镜像的敏感凭据与 API 密钥（`AOT-SEC-001`）、导致所有启动进程产生完全相同随机数序列的 PRNG / 种子预固化（`AOT-SEC-002`）、将构建期环境变量与主机属性固化进缓存的动态状态捕获（`AOT-SEC-003`），以及禁用字节码验证（`-Xverify:none`）或全局可写缓存路径的不安全 Leyden 配置（`AOT-SEC-004`）。
- **Jakarta REST & MicroProfile 响应式安全流验证器 (`ReactiveStreamVerifier`)**:
  审计跨越 Project Reactor (`Flux`/`Mono`)、SmallRye Mutiny (`Multi`/`Uni`)、RxJava 3 与 Jakarta REST SSE 的响应式流水线。检测缺乏背压操作符导致的无界 SSE 拒绝服务（`REAC-SEC-001`）、跨调度器线程跳转时因未传递安全上下文引起的权限主体丢失与跨租户数据串扰（`REAC-SEC-002`）、捕获鉴权异常并返回默认放行载荷的错误吞噬恢复操作符（`REAC-SEC-003`），以及无在途容量与超时防护的原始请求体数据流消费（`REAC-SEC-004`）。
- **硬件安全模块 (HSM) 与 SunPKCS11 原生密钥生命周期审计器 (`HsmKeyAuditor`)**:
  审计 SunPKCS11 配置文件与源码，覆盖 AWS CloudHSM、Google Cloud HSM、Azure Key Vault Managed HSM 等云端 HSM 及 OASIS PKCS#11 接口。检测配置文件或 Java 源码中泄露的明文 PIN / 槽位口令（`HSM-SEC-001`）、未显式关闭会话或跨并发线程无同步复用会话句柄（`HSM-SEC-002`）、禁用 FIPS 140 模式或设置允许私钥出界的危险属性（`CKA_EXTRACTABLE=true`）（`HSM-SEC-003`），以及令牌出错时静默回退至软件密钥库的削弱安全机制行为（`HSM-SEC-004`）。
- **AI/ML深度学习模型反序列化与张量内存审计器 (`AimlModelAuditor`)**:
  全方位静态审计Java ONNX Runtime、Deep Java Library (DJL)、TensorFlow Java与PMML模型加载流程。精准检测缺乏SHA-256数字摘要验证的权重加载(`AIML-SEC-001`)、未经验证的自定义算子DLL/SO原生代码执行(`AIML-SEC-002`)、无白名单保护的远程模型仓库SSRF拉取(`AIML-SEC-003`)，以及无边界张量内存分配导致的JVM崩溃(`AIML-SEC-004`)。
- **后量子密码学 (PQC) 与NIST FIPS 203/204迁移验证器 (`PqcValidator`)**:
  识别易受量子计算机Shor算法快速破解的经典非对称公钥密码体制(RSA, ECDSA, ECDH, DSA)(`PQC-SEC-001`)，引导向NIST正式标准(FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA)平滑迁移。检测遗留草案参数(`PQC-SEC-002`)、TLS缺少混合Dual-KEM(`X25519MLKEM768`)(`PQC-SEC-003`)以及量子降级协商风险(`PQC-SEC-004`)。
- **供应链SBOM VEX图与持续依赖项防火墙 (`DependencyFirewall`)**:
  关联Maven/Gradle构建依赖项与应用静态调用图，验证Log4j `JndiLookup`、Spring4Shell等高危漏洞方法是否真正可被调用(`FW-SEC-001`)。拦截命名空间仿冒(`FW-SEC-002`)、未锁定SNAPSHOT依赖(`FW-SEC-003`)与明文HTTP仓库(`FW-SEC-004`)，对不可达依赖项自动补全VEX `code_not_reachable` 正当理由。
- **Java 21 Project Loom 虚拟线程与结构化并发分析器 (`VirtualThreadAnalyzer`)**:
  静态深入审计 Java 21+ Project Loom 应用程序，检测在 `synchronized` 代码块中引发的载体线程固定（Pinning）阻断隐患（`LOOM-SEC-001`）、大规模虚拟线程创建中因未隔离 `ThreadLocal` 引起的内存和权限上下文泄漏（`LOOM-SEC-002`）、`StructuredTaskScope` 协作式取消及超时逻辑缺陷（`LOOM-SEC-003`），以及跨虚拟线程共享可变集合的数据竞争隐患（`LOOM-SEC-004`）。
- **OpenRewrite 自主声明式安全配方运行器与语义重构 (`RecipeRunner`)**:
  通过声明式 AST 规则引擎执行跨文件现代化架构迁移：支持 Jakarta EE 命名空间迁移（`javax.*` 升级至 `jakarta.*`)、Spring Security 6 Lambda DSL 与 `requestMatchers` 重构、废弃弱加密算法（MD5/DES）升级至现代安全标准（SHA-256/AES-GCM）、参数化防注入日志和 OWASP XXE 安全 XML 工厂配置。支持生成标准 `.patch` 差分、模拟预演验证及源码直接替换。
- **多架构 GraalVM 原生镜像与 JNI 内存安全验证器 (`NativeMemoryAuditor`)**:
  针对 GraalVM 原生镜像配置文件（`reflect-config.json`, `jni-config.json`）审计暴露的敏感内部类（`GRAAL-SEC-001`）、Java 22+ Panama Foreign Function & Memory (FFM) API 中的无限制内存段重新解释（`FFM-SEC-001`）与堆外悬垂指针释放后使用（UAF）风险（`FFM-SEC-002`），以及传统 JNI 原生方法桥接中的缓冲区边界校验缺失（`JNI-SEC-001`）。
- **加密 VEX 认证引擎 (`VexAttestation`)**:
  生成 CycloneDX v1.5 BOM 和 SPDX v3.0 JSON-LD 格式的机器可读漏洞可利用性交换（VEX）文档，包含标准化的分析状态与缓解正当理由。将认证封装在 in-toto v1.0 声明中，并利用 Node.js 原生 `crypto` 模块通过 Ed25519 和 ECDSA (P-256) 密钥对 Dead Simple Signing Envelopes (DSSE v1) 执行数字签名与验证。
- **WebAssembly (WASM) 沙箱运行时策略验证 (`WasmPolicyAuditor`)**:
  在字节码级别深入分析 `.wasm` 二进制文件，解码 LEB128 整数、节定义与宿主导入项。自动检测无界线性内存分配（`WASM-SEC-001`）、不安全的 WASI 宿主能力（`WASM-SEC-002`）、反射与 JNI 泄漏（`WASM-SEC-003`）以及未校验二进制加载（`WASM-SEC-004`），并自动生成最小权限 WASI 沙箱隔离策略。
- **自主 CI/CD PR 审查机器人 (`PrReviewer` & `PrDiffParser`)**:
  解析统一 Git 差异（Unified Diff），将 SAST/SCA 扫描结果与修改的代码行进行精确对齐，彻底隔离新引入的漏洞与既有的历史基线。合成标准的 GitHub Pull Request Review API 请求载荷，并通过 `PatchGenerator` 提供行内代码修复建议（`\`\`\`suggestion`）。
- **分布式 CI 云端缓存 (`DistributedCache`)**:
  消除企业级 CI 运行器中的重复 AST 解析与污点分析开销。支持本地原子存储、带 Bearer 令牌认证的 HTTP REST 端点，以及具备原生 SigV4 签名的 AWS S3 / Google Cloud Storage 存储桶，完全无需第三方 SDK。
- **SAST 漏洞利用验证与自动 PoC 合成器 (`PoCSynthesizer` & `ConstraintSolver`)**:
  沿着污点追踪路径符号化求解 AST 分支条件，自动合成可实际执行的漏洞证明资产。生成即开即用的 `curl` 命令、Python 验证脚本和 JUnit 5 测试用例，直接证明危险汇聚点的可触发性。
- **Linux eBPF 内核可观测性与 Tetragon 策略引擎 (`EbpfPolicyGenerator`)**:
  将 SAST 发现与 Linux 内核跟踪点（`execve`、`openat`、`connect`、`mprotect`）直接关联。生成 `bpftrace` 脚本、Cilium Tetragon Kubernetes `TracingPolicy` 清单和 libbpf C 程序，用于在运行时监控和限制 JVM 实例的系统调用。
- **现代 Kotlin 1.9/2.0+ Pratt 优先级语法分析器 (`KotlinParser`)**:
  提供原生 Kotlin 文件（`.kt`、`.kts`）语法解析能力。完全识别类、数据类、密封类、接口、伴生对象、扩展函数、Lambda 表达式、Elvis 操作符（`?:`）及字符串模板（`"${untrusted}"`）。
- **Android Manifest 与移动端安全子系统 (`ManifestAuditor` & `AndroidSecurityRules`)**:
  静态审查 `AndroidManifest.xml` 中的未保护导出组件（`ANDROID-SEC-001`）、缺少 `autoVerify` 的危险 DeepLink（`ANDROID-SEC-002`）以及调试与备份标志（`ANDROID-SEC-003`），同时审计 WebView 接口与可变 PendingIntent。
- **云原生微服务跨边界污点追踪 (`DistributedCallGraph`)**:
  全面映射跨越 Spring Cloud OpenFeign 客户端、REST 端点、gRPC 桩代码和 Kafka/RabbitMQ 消息总线的微服务拓扑，追踪跨越网络边界的数据流转。
- **动态 DAST 模糊测试种子与 Jazzer 测试套件生成器 (`FuzzSeedGenerator`)**:
  将静态 SAST 发现无缝衔接至覆盖率引导的模糊测试器中。生成实现 `fuzzerTestOneInput` 的 Jazzer 测试用例、AFL++ / LibFuzzer 字典以及定制的字节注入种子文件。
- **分布式多线程工作池 (`WorkerPool`)**:
  调用 `node:worker_threads` 在多核 CPU 上并行化构建 AST 与评估规则，具备队列背压限制、容错恢复以及零僵尸进程保障。
- **企业级 Monorepo 跨模块污点图谱 (`MonorepoGraph`)**:
  自动解析 Maven `<modules>` 与 Gradle `include` 结构，追踪非受信数据从前端控制器流向持久化数据汇聚点的完整链条。
- **实时漏洞公告流与离线加密快照 (`AdvisoryStream`)**:
  集成 OSV v1 与 GHSA 漏洞数据库，支持离线环境下的 SHA-256 校验快照，为 SCA 结果提供实时的 CVE 编号与版本比对。
- **SARIF 基线抑制与代码行漂移容忍 (`SuppressionStore`)**:
  管理 `.sarif-suppressions.json` 基线库，采用行哈希（SHA-256 `lineHash`）双重身份匹配，杜绝因日常代码重构导致的误报复发。

</details>

---

## 核心功能

1. **零外部运行时依赖（Zero-Dependency）**: 纯标准 ESM 架构，仅使用 Node.js 原生模块（`node:fs`、`node:path`、`node:crypto`、`node:worker_threads`），无需额外依赖或 JVM 环境。
2. **Project Loom 虚拟线程与并发竞争隐患分析器**: 审计 Java 21+ `synchronized` 作用域载体线程固定（`LOOM-SEC-001`）、非受限 `ThreadLocal` 内存泄漏（`LOOM-SEC-002`）、`StructuredTaskScope` 取消失效（`LOOM-SEC-003`）以及共享可变状态数据竞争（`LOOM-SEC-004`）。
3. **OpenRewrite 自主声明式安全配方运行器**: 自动化执行 Jakarta EE（`javax.*` -> `jakarta.*`)、Spring Security 6（Lambda DSL）、密码学升级（MD5/DES -> SHA-256/AES-GCM）、参数化日志与 OWASP XXE 防护的语义重构。
4. **GraalVM 原生镜像与 Panama FFM 内存安全验证器**: 审计 GraalVM 反射配置敏感类泄露（`GRAAL-SEC-001`）、Java 22+ Panama FFM 无边界内存重新解释（`FFM-SEC-001`）与释放后使用风险（`FFM-SEC-002`）以及 JNI 缓冲区边界漏洞（`JNI-SEC-001`）。
5. **加密 VEX 认证引擎**: 支持生成 CycloneDX v1.5 与 SPDX v3.0 机器可读漏洞可利用性文档，并附带 in-toto DSSE Ed25519/ECDSA 数字签名。
6. **WebAssembly 沙箱策略审计**: 字节码级分析 `.wasm` 文件与 Java/Kotlin 宿主集成，自动合成最小权限 WASI 能力策略。
7. **自主 CI/CD PR 审查机器人**: 精确关联 Git diff 变更行，有效区分新增漏洞与既有历史基线，并自动发表带行内代码修复建议的 GitHub PR 审查。
8. **分布式 CI 云端缓存**: 通过本地文件系统、HTTP REST 或具备 SigV4 签名的 AWS S3 / GCS 在 CI 节点间高速同步缓存。
9. **自动化漏洞利用验证与 PoC 合成**: 形式化求解 AST 分支路径，自动生成 curl 命令、Python 脚本以及 JUnit 5 测试用例。
10. **Linux eBPF 可观测性与 Tetragon 策略**: 将 SAST 结果转化为 bpftrace 探测脚本、Cilium Tetragon Kubernetes 清单和 libbpf C 代码。
11. **Java 与 Kotlin 双 Pratt 语法分析器**: 高性能解析 Java 8 至 21+（Records、密封类、模式匹配）与 Kotlin 1.9/2.0+（扩展函数、Lambda、字符串模板）。
12. **Android 安全与 Manifest 审计子系统**: 静态扫描 `AndroidManifest.xml` 导出组件、DeepLink、调试标志，并审计 WebView 与 PendingIntent。
13. **云原生微服务分布式污点追踪**: 串联 OpenFeign、gRPC 与 Kafka/RabbitMQ，追踪跨越网络与进程边界的敏感数据流。
14. **动态 DAST 模糊测试种子与 Jazzer 测试套件**: 自动生成 Jazzer Java 测试用例、AFL++ 词典与目标输入种子。
15. **多线程工作池扫描引擎**: 根据 CPU 核心数自动并发处理 AST 构建与规则检测，具备背压控制与单线程回退。
16. **Monorepo 跨模块污点图谱**: 自动识别 Maven 与 Gradle 拓扑，跨模块追踪从控制器到数据库的数据流。
17. **实时漏洞流与离线加密快照**: 接入 OSV v1 与 GHSA 数据库，并提供 SHA-256 完整性验证的离线快照。
18. **SARIF 基线抑制与分类管理**: 通过 SHA-256 行哈希抵御代码修改造成的行偏移，并支持过期时间追踪。
19. **过程间数据流深度追踪**: 跨方法调用、变量重赋值与 `StringBuilder` 追踪污点，并准确识别标准净化器。
20. **内置 12 大安全规则**: 完整覆盖 OWASP Top 10（2026 最新标准）并提供 FIRST CVSS v3.1 评分向量。
21. **多清单 SCA 分析**: 支持 Maven `pom.xml` 递归属性插值解析与 Gradle 清单扫描。
22. **持久化 SHA-256 增量缓存**: 通过加密哈希智能跳过未变更文件，实现企业级仓库亚秒级二次扫描。
23. **自动化修复补丁生成**: 导出 Unified Diff (`.patch`) 补丁文件，或通过 `--remediate` 直接在源码中应用修复。
24. **语言服务器协议守护进程（LSP v3.17）**: 为 IntelliJ、VS Code 和 Eclipse 提供实时诊断与一键快速修复。
25. **严格零误报保证**: 易受攻击的测试用例检出率达到100%，标准化安全代码误报率为0%。
26. **AI/ML模型反序列化与张量内存审计**: 审计ONNX Runtime、DJL、TensorFlow Java权重完整性(`AIML-SEC-001`)、自定义算子执行(`AIML-SEC-002`)、远程仓库SSRF(`AIML-SEC-003`)与无界张量分配(`AIML-SEC-004`)。
27. **后量子密码学与NIST FIPS迁移验证**: 检测易受Shor算法破解的经典公钥密码(`PQC-SEC-001`)、草案参数(`PQC-SEC-002`)、TLS缺乏混合Dual-KEM(`PQC-SEC-003`)与降级风险(`PQC-SEC-004`)，自动生成迁移路线。
28. **供应链持续依赖项防火墙与VEX可达性图**: 结合调用路径分析高危CVE可达性(`FW-SEC-001`)，拦截命名空间仿冒(`FW-SEC-002`)、SNAPSHOT依赖(`FW-SEC-003`)与明文HTTP仓库(`FW-SEC-004`)，自动生成VEX论证。
29. **Java 25 Ahead-of-Time (AOT) 缓存与类预初始化验证器**: 深入审计 Project Leyden CDS / Java 25 AOT 原生堆归档及静态初始化块（`<clinit>`）中的永久凭据固化（`AOT-SEC-001`）、PRNG 随机种子预固化（`AOT-SEC-002`）、动态运行时主机状态捕获（`AOT-SEC-003`）与不安全的 Leyden 配置（`AOT-SEC-004`）。
30. **Jakarta REST & MicroProfile 响应式安全流验证器**: 审计响应式流管道（Project Reactor、SmallRye Mutiny、RxJava 3、Jakarta REST SSE）中的无背压 SSE 拒绝服务（`REAC-SEC-001`）、跨线程调度器安全上下文泄漏（`REAC-SEC-002`）、异常吞噬安全绕过（`REAC-SEC-003`）与无限制流摄取（`REAC-SEC-004`）。
31. **硬件安全模块 (HSM) 与 SunPKCS11 原生密钥生命周期审计器**: 审计云端 HSM（AWS CloudHSM、Google Cloud HSM、Azure Key Vault Managed HSM）及 SunPKCS11 配置与代码中的明文 PIN（`HSM-SEC-001`）、未闭合会话管理（`HSM-SEC-002`）、危险密钥导出属性（`CKA_EXTRACTABLE=true`）（`HSM-SEC-003`）与软件密钥库回退（`HSM-SEC-004`）。
32. **零信任 SPIFFE/SPIRE 工作负载身份与 mTLS SAN 验证器**: 审计自定义 TrustManager 与 SPIRE 配置中 SPIFFE ID 校验缺失（`SPIFFE-SEC-001`）、缺少动态轮换的静态 SVID 缓存（`SPIFFE-SEC-002`）、JWT-SVID 受众校验绕过（`SPIFFE-SEC-003`）与明文回退隐患（`SPIFFE-SEC-004`）。
33. **Netty Direct ByteBuf 堆外内存泄漏检测与实时性能分析**: 审计 Netty 通道处理器未释放的直接内存缓冲区（`NETTY-SEC-001`）、生产环境危险禁用泄漏检测（`NETTY-SEC-002`）、热点循环中无界分配直接缓冲区（`NETTY-SEC-003`）与引用计数二次释放隐患（`NETTY-SEC-004`）。
34. **GraalVM Substrate VM Polyglot 访客脚本沙箱隔离审计器**: 审计多语言 Polyglot 上下文中基于 HostAccess.ALL 开放的非受限反射（`POLY-SEC-001`）、过度授权访客系统调用与原生执行（`allowAllAccess` 等）（`POLY-SEC-002`）、缺少超时约束与语句上限（`POLY-SEC-003`）及高特权 Java 对象绑定注入（`POLY-SEC-004`）。
35. **分布式追踪 W3C TraceContext 与 Baggage 污点关联分析器**: 审计 OpenTelemetry 与 W3C 分布式上下文传播中的未转义 Baggage 头注入（`TRACE-SEC-001`）、未截断 Span 属性内存 DoS（`TRACE-SEC-002`）、敏感凭据与 PII 泄漏至 Span 跟踪属性（`TRACE-SEC-003`），以及未校验的上游 traceparent 伪造（`TRACE-SEC-004`）。
36. **企业级 Kerberos / SPNEGO 票据重放与 GSS-API 凭据安全审计器**: 审计 Java GSS-API、JAAS 与 Spring Security Kerberos 中的重放缓存禁用（`KERB-SEC-001`）、双向相互认证缺失（`KERB-SEC-002`）、无约束凭据委托（`KERB-SEC-003`），以及 krb5.conf 中的弱加密类型与超长票据生存期（`KERB-SEC-004`）。
37. **Java 密码学体系 (JCA) 自定义安全提供商注册与 SPI 完整性验证器**: 审计自定义 Provider 第 1 优先级劫持（`JCA-SEC-001`）、缺少 JAR 代码签名与证书验证（`JCA-SEC-002`）、SPI 字节比较时序侧信道（`JCA-SEC-003`），以及 CipherSpi 中不安全的 Nonce/IV 生成（`JCA-SEC-004`）。
38. **Java Flight Recorder (JFR) 自定义事件与敏感遥测泄漏验证器**: 审计 OpenJDK JFR 自定义事件发布者与 `.jfc` 配置文件，检测敏感凭据与 PII 泄漏（`JFR-SEC-001`）、高吞吐环境下无界事件缓冲区分配（`JFR-SEC-002`）、未认证 JMX 飞行记录触发（`JFR-SEC-003`）以及不安全 JFC 路径（`JFR-SEC-004`）。
39. **企业级 OIDC / OAuth 2.1 双向 TLS 所有权证明 (MTLS PoP) 与 DPoP 令牌绑定审计器**: 深度审计 Spring Security OAuth2 与 Nimbus SDK 实现，检测 DPoP/MTLS 端点缺失令牌绑定校验（`OAUTH-SEC-001`）、DPoP 证明重放漏洞（`OAUTH-SEC-002`）、授权码注入与不安全 PKCE 配置（`OAUTH-SEC-003`）以及客户端凭据明文传输（`OAUTH-SEC-004`）。
40. **静态密钥零化 (Zeroization) 与 JVM 原生堆内存回收安全验证器**: 审计对口令、密钥使用不可变 `String` 声明（`ZERO-SEC-001`）、`finally` 块中遗漏 `Arrays.fill(..., 0)` 显式擦除（`ZERO-SEC-002`）、静态密钥数组常驻（`ZERO-SEC-003`），以及通过字符串化或日志打印导致密钥泄漏（`ZERO-SEC-004`）。
41. **Bouncy Castle OpenPGP 签名与分离式铠装加密验证器**: 审计 OpenPGP 签名验证中子密钥过期与撤销状态验证缺失（`PGP-SEC-001`）、弱 MD5/SHA-1 摘要算法（`PGP-SEC-002`）、密钥环完整性与指纹白名单缺失（`PGP-SEC-003`），以及未经验证的 Armored ASCII 流走私（`PGP-SEC-004`）。
42. **Java Native Interface (JNI) 边界安全与裸指针审计器**: 审计 Java 原生方法与 C/C++ 桥接中的未校验指针算术（`JNI-SEC-001`）、关键缓冲区未释放内存泄漏（`JNI-SEC-002`）、未检查 JNI 异常状态（`JNI-SEC-003`），以及不受信任原生共享库加载（`JNI-SEC-004`）。
43. **Java Security Manager 废弃与现代化 SM-Free 架构验证器**: 审计已废弃的 `System.setSecurityManager()` 与 `AccessController` 调用（`SM-MIG-001`）、自定义 SecurityManager 中的权限提升绕过（`SM-SEC-002`）、无 OS 容器沙箱的进程内 SM 架构缺陷（`SM-SEC-003`），并自动合成 OpenRewrite 迁移配方（`SM-SEC-004`）。
44. **Java HTTP/2 & HTTP/3 Rapid Reset 与流多路复用 DoS 审计器**: 检出 Rapid Reset 重置洪泛（CVE-2023-44487）（`H2-SEC-001`）、无界并发流（`H2-SEC-002`）、HPACK 解压炸弹（`H2-SEC-003`），以及 CONTINUATION 帧洪泛攻击（`H2-SEC-004`）。
45. **Jakarta JSON Processing (JSON-P) & JSON-B 无限递归与解析器炸弹验证器**: 检出递归反序列化栈耗尽（`JSON-SEC-001`）、StreamReadConstraints 缺失（`JSON-SEC-002`）、多态默认类型化 RCE（`JSON-SEC-003`），以及 BigDecimal 精度无限制 CPU 耗尽（`JSON-SEC-004`）。
46. **AWS SDK v2 & Azure Identity 云凭据 IMDSv1 SSRF 与 STS 会话劫持审计器**: 检出 EC2 IMDSv1 SSRF 回退（`CLOUD-SEC-001`）、AssumeRole 缺少 externalId 混淆代理（`CLOUD-SEC-002`）、静态临时凭据常驻（`CLOUD-SEC-003`），以及宽泛的默认凭据提供者链（`CLOUD-SEC-004`）。
47. **Apache Pulsar & RabbitMQ AMQP 消息路由与死信队列注入审计器**: 检出动态路由键注入（`AMQP-SEC-001`）、未确认死信队列（DLQ）无限毒丸重投递循环（`AMQP-SEC-002`）、多租户命名空间端到端加密缺失（`AMQP-SEC-003`），以及明文代理连接回退（`AMQP-SEC-004`）。
48. **Java 加密扩展 (JCE) 加密私钥与 KeyStore PKCS#12 篡改验证器**: 检出遗留弱 PBE 算法（`KEYSTORE-SEC-001`）、空口令加载 PKCS#12 缺少 MAC 完整性校验（`KEYSTORE-SEC-002`）、硬编码 KeyStore 口令（`KEYSTORE-SEC-003`），以及未释放的 PasswordProtection 实例（`KEYSTORE-SEC-004`）。
49. **gRPC Java & Protobuf 无限消息递归与反射 DoS 验证器**: 检出无界最大入站消息大小 OOM DoS（`GRPC-SEC-001`）、生产环境启用服务端反射（`GRPC-SEC-002`）、逐 RPC 截止时间传递缺失（`GRPC-SEC-003`），以及未校验的 gRPC 元数据头注入（`GRPC-SEC-004`）。
50. **Spring Boot Actuator & Micrometer Prometheus 指标暴露与堆转储泄露审计器**: 审计 Spring Boot Actuator 端点与 Micrometer 指标，检出导致密码和密钥泄露的无限制 `/actuator/heapdump` 暴露（`ACTUATOR-SEC-001`）、公网 Web 接口上的未认证 Actuator 端点（`ACTUATOR-SEC-002`）、缺少键名脱敏的 `/actuator/env` 敏感环境属性泄露（`ACTUATOR-SEC-003`），以及由无界用户/IP 标签引起的 Prometheus 指标基数爆炸 DoS（`ACTUATOR-SEC-004`）。
51. **Redis / Lettuce & Redisson 响应式分布式锁竞态与命令注入验证器**: 审计 Jedis、Lettuce、Redisson 与 Spring Data Redis 中的动态字符串拼接 `eval()`/`execute()` 命令注入（`REDIS-SEC-001`）、缺少看门狗自动续期或 `finally` 释放块的分布式锁 TTL 租约过期竞态风险（`REDIS-SEC-002`）、未启用 SSL 的明文传输回退（`redis://`）（`REDIS-SEC-003`），以及无约束响应式 Redis 管道缓冲区增长与通配符 `KEYS` 扫描（`REDIS-SEC-004`）。
52. **Apache Dubbo & Hessian2 RPC 远程代码执行与序列化过滤器验证器**: 审计 Apache Dubbo RPC 框架与 Hessian2 协议，检出缺失导致反序列化 RCE 的 `SerializableClassChecker` 序列化过滤器（`DUBBO-SEC-001`）、允许外部 IP 访问的未认证 QOS 或 Telnet 管理接口暴露（`DUBBO-SEC-002`）、泛化反射调用（`GenericService.$invoke`）Gadget 操纵（`DUBBO-SEC-003`），以及未加密且未认证的 ZooKeeper/Nacos 注册中心协同通信（`DUBBO-SEC-004`）。
53. **HashiCorp Vault & Transit 密钥引擎验证器**: 审计 Spring Cloud Vault 与 BetterCloud Vault 驱动，检出硬编码 Root 令牌（`VAULT-SEC-001`）、缺少租约续期监听器（`VAULT-SEC-002`）、明文 Transit 日志泄露（`VAULT-SEC-003`）以及禁用 SSL 证书校验（`VAULT-SEC-004`）。
54. **Apache Cassandra & ScyllaDB CQL 注入审计器**: 审计 DataStax Java Driver 与 Spring Data Cassandra，检出 `SimpleStatement` 中的动态 CQL 注入（`CASS-SEC-001`）、触发全集群扫描的 `ALLOW FILTERING` DoS（`CASS-SEC-002`）、节点通信缺失 TLS（`CASS-SEC-003`）以及未分页结果集引发的内存耗尽（`CASS-SEC-004`）。
55. **Apache Shiro & Spring Security 会话劫持验证器**: 审计 Apache Shiro 与 Spring Session，检出硬编码 AES RememberMe 加密密钥（`SHIRO-SEC-001`）、会话固定漏洞（`SHIRO-SEC-002`）、URL 路径遍历绕过（`SHIRO-SEC-003`）以及缺失 Cookie 安全属性标志（`SHIRO-SEC-004`）。
56. **Netflix Eureka & Spring Cloud Consul 服务发现验证器**: 审计服务注册中心端点配置，检出未认证服务注册（`EUREKA-SEC-001`）、缺少 mTLS 的明文 HTTP 心跳探测（`EUREKA-SEC-002`）、实例元数据注入导致的路由投毒（`EUREKA-SEC-003`）以及未校验的 DNS SRV 查找（`EUREKA-SEC-004`）。
57. **Resilience4j & Hystrix 断路器降级回退审计器**: 审计断路器与容错配置，检出绕过授权校验的静默降级异常吞噬（`RESIL-SEC-001`）、无界隔舱线程池队列容量（`RESIL-SEC-002`）、指标标签中注入动态用户输入（`RESIL-SEC-003`）以及重试缺少随机化抖动（`RESIL-SEC-004`）。
58. **Apache Velocity & FreeMarker 模板引擎沙箱隔离验证器**: 审计模板引擎实现，检出通过动态求值触发的服务端模板注入（SSTI）（`TEMPLATE-SEC-001`）、不安全的 `TemplateClassResolver` 反射执行（`TEMPLATE-SEC-002`）、资源加载器路径遍历（`TEMPLATE-SEC-003`）以及禁用自动 HTML 转义（`TEMPLATE-SEC-004`）。
59. **Apache Camel & Spring Integration 路由注入审计器**: 审计企业集成路由流，检出动态 `recipientList` 路由注入（`CAMEL-SEC-001`）、`RoutingSlip` 请求头篡改（`CAMEL-SEC-002`）、不安全的反序列化解码（`CAMEL-SEC-003`）以及明文消息代理端点（`CAMEL-SEC-004`）。
60. **Micronaut Security & Keycloak OIDC 令牌验证器**: 审计令牌解析器与 Keycloak 适配器，检出令牌过期时间时钟偏差绕过（`OIDC-SEC-001`）、接受 JWS `none` 签名算法（`OIDC-SEC-002`）、不安全的刷新令牌轮换（`OIDC-SEC-003`）以及过于宽泛的回调 CORS Allow-Origin（`OIDC-SEC-004`）。
61. **Apache Solr & Elasticsearch Lucene 查询注入验证器**: 审计搜索客户端，检出原始 Lucene 查询语法注入（`SOLR-SEC-001`）、动态 Painless 脚本评分 RCE（`SOLR-SEC-002`）、无约束深度分页内存 DoS（`SOLR-SEC-003`）以及明文检索集群传输（`SOLR-SEC-004`）。
62. **Temporal & Camunda BPMN 工作流状态篡改审计器**: 审计工作流定义与执行客户端，检出动态信号与查询注入（`WORKFLOW-SEC-001`）、缺少 mTLS 的未认证集群传输（`WORKFLOW-SEC-002`）、无界历史事件基数循环 DoS（`WORKFLOW-SEC-003`）以及不可信 `DataConverter` 反序列化（`WORKFLOW-SEC-004`）。
63. **Apache Ignite & Hazelcast 内存数据网格 (IMDG) 验证器**: 审计计算网格与分布式缓存，检出不安全的对等类加载 RCE（`IMDG-SEC-001`）、缺少传输层 TLS 加密（`IMDG-SEC-002`）、硬编码集群凭据（`IMDG-SEC-003`）以及未认证管理控制台（`IMDG-SEC-004`）。
64. **Neo4j & Apache TinkerPop Gremlin 图查询注入审计器**: 审计图数据库客户端，检出原始 Cypher/Gremlin 查询拼接注入（`GRAPH-SEC-001`）、无界可变长度关系遍历深度 DoS（`GRAPH-SEC-002`）、Bolt 协议缺失 TLS 加密（`GRAPH-SEC-003`）以及无限制 APOC 过程调用（`GRAPH-SEC-004`）。
65. **Apache Flink & Spark Streaming 状态存储反序列化审计器**: 审计流式计算状态后端，检出不安全的通用/Kryo 序列化（`STREAM-SEC-001`）、分布式存储中的未加密状态检查点与保存点（`STREAM-SEC-002`）、未校验的状态演化与模式迁移注入（`STREAM-SEC-003`）以及无界 RocksDB 原生堆外内存消耗 DoS（`STREAM-SEC-004`）。
66. **MinIO & AWS S3 Java SDK 预签名 URL 泄露审计器**: 审计 S3 对象存储客户端，检出预签名 URL 有效期过长（`S3-SEC-001`）、不安全的公开 Canned ACL 权限分配（`S3-SEC-002`）、缺少服务端加密强制策略（`S3-SEC-003`）以及未校验的对象键路径遍历（`S3-SEC-004`）。
67. **Apache Pulsar & RabbitMQ 死信队列 (DLQ) 毒丸循环验证器**: 审计消息消费者实现，检出毒丸消息无限重投递循环（`QUEUE-SEC-001`）、缺失 DLQ 保留期限制导致的代理存储耗尽（`QUEUE-SEC-002`）、缺少去重的消息重放风暴（`QUEUE-SEC-003`）以及向死信队列转发未加密敏感有效载荷（`QUEUE-SEC-004`）。
68. **Envoy & Spring Cloud Gateway 路由过滤器与请求头走私审计器**: 审计 Spring Cloud Gateway 路由与 Envoy Java 控制面配置，检出动态路由 URI 注入（`GATEWAY-SEC-001`）、HTTP Hop-by-Hop 请求头走私与非受信 `X-Forwarded-*` 转发（`GATEWAY-SEC-002`）、缺失 `RequestRateLimiter` 过滤器（`GATEWAY-SEC-003`）以及通配符 CORS 源站反射（`GATEWAY-SEC-004`）。
69. **Quarkus & Helidon MicroProfile Fault Tolerance 验证器**: 审计 `@Fallback`、`@Bulkhead`、`@Retry` 与 `@CircuitBreaker` 配置，检出缺少降级目标与泄露原始异常信息（`FAULT-SEC-001`）、无界隔舱队列（`FAULT-SEC-002`）、安全方法上的无限重试或缺少 `abortOn`（`FAULT-SEC-003`）以及动态断路器标签基数注入（`FAULT-SEC-004`）。
70. **Apache Geode & GemFire 分布式锁与缓存注入审计器**: 审计 Geode/GemFire 查询、管理控制台与分布式锁，检出原始 OQL 拼接注入（`GEODE-SEC-001`）、未认证 JMX 暴露（`GEODE-SEC-002`）、缺失集群/Locator/Server SSL/TLS（`GEODE-SEC-003`）以及无约束分布式锁租约（`GEODE-SEC-004`）。
71. **Apache Airflow & Dagster 编排调度审计器**: 审计 Apache Airflow Java SDK 与 Dagster 客户端，检出动态 DAG 运行配置注入（`DAG-SEC-001`）、已废弃实验性 API 与明文认证传输（`DAG-SEC-002`）、XCom 反序列化（`DAG-SEC-003`）以及无界批量 DAG 触发循环（`DAG-SEC-004`）。
72. **Apache Druid & ClickHouse OLAP 查询审计器**: 审计 Druid SQL 与 ClickHouse JDBC 驱动，检出动态 SQL 字符串拼接（`OLAP-SEC-001`）、无界向量批次扫描（`OLAP-SEC-002`）、未认证 Coordinator 暴露（`OLAP-SEC-003`）以及明文传输配置（`OLAP-SEC-004`）。
73. **OpenSearch & Apache Lucene 分词器安全审计器**: 审计自定义 Lucene/OpenSearch 分词器与插件，检出多项式 ReDoS 正则模式（`SEARCH-SEC-005`）、无约束字节数组缓冲区分配（`SEARCH-SEC-006`）、Java Security Manager 插件沙箱逃逸（`SEARCH-SEC-007`）以及未认证集群节点传输（`SEARCH-SEC-008`）。
74. **Apache Pinpoint & SkyWalking APM 探针插桩审计器**: 审计 `ByteBuddy` 与 `ClassFileTransformer` 插桩实现，检出引导类字节码注入（`APM-SEC-001`）、未签名探针 JAR 挂载（`APM-SEC-002`）、链路 Span 内未脱敏敏感凭据泄露（`APM-SEC-003`）以及未认证采集器端点暴露（`APM-SEC-004`）。
75. **Presto & Trino 分布式查询引擎安全验证器**: 审计 Trino/Presto `ClientSession` 与 JDBC 集成，检出会话属性注入（`TRINO-SEC-001`）、动态目录 SQL 字符串插值（`TRINO-SEC-002`）、未认证 Coordinator HTTP 端点暴露（`TRINO-SEC-003`）以及无约束查询内存上限导致的集群 OOM（`TRINO-SEC-004`）。
76. **Eclipse Mosquitto & HiveMQ MQTT 客户端代理安全验证器**: 审计 Paho 与 HiveMQ Java MQTT 客户端及代理配置，检出动态主题过滤器与通配符注入（`MQTT-SEC-001`）、持久离线会话队列内存耗尽（`MQTT-SEC-002`）、基于明文 `tcp://` 1883 端口的连接（`MQTT-SEC-003`）以及多租户场景下未认证的消息有效载荷（`MQTT-SEC-004`）。

---

## 安装与 CLI 使用

### 独立安装
```bash
# 克隆代码仓库
git clone https://github.com/WebSec-Nexus/java-vulncore.git
cd java-vulncore

# 全局链接 CLI 命令 (可选)
npm link
```

### CLI 命令与执行示例

```bash
# 1. 标准全项目安全扫描 (SAST 与 SCA)
node bin/cli.mjs ./src

# 2. 多线程并发扫描与增量缓存
node bin/cli.mjs . --threads 8 --cache

# 3. 云原生微服务分布式污点追踪
node bin/cli.mjs . --microservices

# 4. 生成 DAST 模糊测试种子与 Jazzer 测试套件
node bin/cli.mjs ./src --generate-seeds ./fuzz-corpus

# 5. 企业级 Monorepo 跨模块污点分析
node bin/cli.mjs . --monorepo

# 6. 使用实时漏洞公告流进行丰富 (含 SHA-256 校验)
node bin/cli.mjs . --advisory-file advisories.json

# 7. 基于 SARIF 基线抑制存储库执行审计
node bin/cli.mjs . --baseline .sarif-suppressions.json --show-suppressed

# 8. 登记新的漏洞抑制例外并记录正当理由
node bin/cli.mjs --suppress "JAVA-SEC-004:src/Dao.java:42" --reason "内部私有 VPC 内的分析批量查询"

# 9. 自动生成代码修复补丁 (.patch)
node bin/cli.mjs ./src --patch -o remediation.patch

# 10. 在源代码中直接应用自动修复
node bin/cli.mjs ./src --remediate

# 11. 启动 Stdio 语言服务器协议 (LSP v3.17) 守护进程
node bin/cli.mjs --lsp

# 12. 与 S3 或 HTTP 端点同步分布式 CI 缓存
node bin/cli.mjs . --cache --cache-remote https://s3.us-east-1.amazonaws.com/my-cache --cache-pull --cache-push

# 13. 合成漏洞验证 PoC 与 JUnit 5 测试用例
node bin/cli.mjs ./src --generate-poc ./audit-pocs

# 14. 导出 Linux eBPF 探测代码与 Cilium Tetragon 策略
node bin/cli.mjs ./src --generate-ebpf ./runtime-ebpf

# 15. 导出带有 in-toto 签名的 CycloneDX v1.5 VEX 认证文档
node bin/cli.mjs . --export-vex cyclonedx --vex-output vex-cyclonedx.json

# 16. WebAssembly 沙箱运行时审计与 WASI 策略生成
node bin/cli.mjs . --audit-wasm --wasm-policy wasi-policy.json

# 17. 基于 Git diff 的自主 CI/CD PR 审查机器人
node bin/cli.mjs . --review-pr --pr-diff pr.diff --pr-output pr-review.json

# 18. 审计 Project Loom 虚拟线程的载体线程固定与数据竞争隐患
node bin/cli.mjs ./src --audit-loom

# 19. 执行 OpenRewrite 安全配方迁移并导出补丁
node bin/cli.mjs ./src --rewrite-recipe jakarta-namespace-migration --rewrite-patch migration.patch

# 20. 审计GraalVM反射配置、Panama FFM与JNI内存安全
node bin/cli.mjs . --audit-native --native-report native-audit.json

# 21. 审计AI/ML模型加载、自定义算子与张量内存安全
node bin/cli.mjs ./src --audit-aiml --aiml-report aiml-report.json

# 22. 审计后量子密码学准备度并生成迁移计划书
node bin/cli.mjs ./src --audit-pqc --pqc-report pqc-report.md --pqc-plan pqc-plan.json

# 23. 运行供应链持续依赖项防火墙与调用可达性分析
node bin/cli.mjs . --dependency-firewall --firewall-report firewall-report.json

# 24. 审计 Project Leyden AOT 缓存预初始化与 JVM 标志
node bin/cli.mjs . --audit-aot --aot-report aot-audit.json --aot-config leyden.cfg

# 25. 审计 Jakarta REST 与 MicroProfile 响应式流及 SSE 端点
node bin/cli.mjs ./src --audit-reactive --reactive-report reactive-audit.md

# 26. 审计硬件安全模块 (HSM) SunPKCS11 配置与密钥生命周期
node bin/cli.mjs . --audit-hsm --hsm-config sunpkcs11.cfg --hsm-report hsm-audit.json

# 27. 审计零信任 SPIFFE/SPIRE 工作负载身份与 mTLS 信任束
node bin/cli.mjs . --audit-spiffe --spiffe-config spire-agent.conf --spiffe-report spiffe-report.json

# 28. 审计 Netty ByteBuf 引用计数与堆外内存泄漏
node bin/cli.mjs ./src --audit-netty --netty-config netty.properties --netty-report netty-report.json

# 29. 审计 GraalVM Polyglot 访客脚本隔离与沙箱权限
node bin/cli.mjs ./src --audit-polyglot --polyglot-config polyglot.properties --polyglot-report polyglot-report.json

# 30. 审计 OpenTelemetry 分布式追踪与 W3C baggage 传播
node bin/cli.mjs ./src --audit-tracing --tracing-config otel.properties --tracing-report tracing-report.json

# 31. 审计 Kerberos GSS-API 双向认证与票据重放检测
node bin/cli.mjs . --audit-kerberos --krb5-config krb5.conf --jaas-config jaas.conf --kerberos-report kerberos-report.json

# 32. 审计 Java 密码学体系 (JCA) 自定义提供商完整性
node bin/cli.mjs ./src --audit-jca --security-properties java.security --jca-report jca-report.json

# 33. 审计 Java Flight Recorder (JFR) 自定义事件与 .jfc 配置文件
node bin/cli.mjs ./src --audit-jfr --jfc-config profile.jfc --jfr-report jfr-report.json

# 34. 审计 OAuth 2.1 / OIDC DPoP 所有权证明与 MTLS 令牌绑定
node bin/cli.mjs ./src --audit-oauth --oauth-config application.yml --oauth-report oauth-report.json

# 35. 审计静态敏感密钥零化与内存安全卫生状态
node bin/cli.mjs ./src --audit-zeroize --zeroize-report zeroize-report.json


# 36. Bouncy Castle OpenPGP 签名与密钥环完整性审计
node bin/cli.mjs ./src --audit-pgp --pgp-report pgp-report.json --pgp-keyring ./secring.gpg

# 37. Java Native Interface (JNI) 边界与裸指针内存安全审计
node bin/cli.mjs ./src --audit-jni --jni-report jni-report.json

# 38. SecurityManager 废弃审计与 OpenRewrite 迁移配方生成
node bin/cli.mjs ./src --audit-sm --sm-report sm-report.json --sm-migrate
# 39. 审计 HTTP/2 Rapid Reset 与流多路复用配置
node bin/cli.mjs ./src --audit-http2 --http2-report http2-report.json

# 40. 审计 Jakarta JSON 解析递归与解析器炸弹
node bin/cli.mjs ./src --audit-json --json-report json-report.json

# 41. 审计 Cloud SDK 凭据与 IMDSv1 SSRF 回退
node bin/cli.mjs ./src --audit-cloud --cloud-report cloud-report.json

# 42. 审计 GraphQL Java & Netflix DGS 查询深度与自省安全
node bin/cli.mjs ./src --audit-graphql --graphql-report graphql-report.json

# 43. 验证 R2DBC 响应式关系型数据库 SQL 注入与连接池
node bin/cli.mjs ./src --audit-r2dbc --r2dbc-report r2dbc-report.json

# 44. 验证 Zipkin & Jaeger B3 分布式追踪上下文注入与走私
node bin/cli.mjs ./src --audit-b3 --b3-report b3-report.json

# 45. 审计 Apache Pulsar & RabbitMQ AMQP 消息路由与死信队列 (DLQ)
node bin/cli.mjs ./src --audit-amqp --amqp-report amqp-report.json

# 46. 验证 Java KeyStore (JKS/PKCS#12) 弱 PBE 算法与私钥篡改
node bin/cli.mjs ./src --audit-keystore --keystore-report keystore-report.json

# 47. 审计 gRPC Java 无界消息大小与生产服务端反射 DoS
node bin/cli.mjs ./src --audit-grpc --grpc-report grpc-report.json

# 48. 审计 Spring Boot Actuator 堆转储暴露与指标基数 DoS
node bin/cli.mjs ./src --audit-actuator --actuator-report actuator-report.json

# 49. 审计 Redis 分布式锁竞态条件与命令注入
node bin/cli.mjs ./src --audit-redis --redis-report redis-report.json

# 50. 审计 Apache Dubbo RPC 序列化过滤器与未授权 QOS 暴露
node bin/cli.mjs ./src --audit-dubbo --dubbo-report dubbo-report.json

# 51. 审计 HashiCorp Vault 令牌撤销、租约续期与 Transit 明文泄露
node bin/cli.mjs ./src --audit-vault --vault-report vault-report.json

# 52. 审计 Apache Cassandra & ScyllaDB CQL 注入、ALLOW FILTERING 与未分页扫描
node bin/cli.mjs ./src --audit-cassandra --cassandra-report cassandra-report.json

# 53. 审计 Apache Shiro & Spring Security 会话固定与 RememberMe 反序列化
node bin/cli.mjs ./src --audit-shiro --shiro-report shiro-report.json

# 54. 审计 Netflix Eureka & Spring Cloud Consul 服务发现篡改与明文端点
node bin/cli.mjs ./src --audit-eureka --eureka-report eureka-report.json

# 55. 审计 Resilience4j & Hystrix 断路器异常吞噬与线程池 DoS
node bin/cli.mjs ./src --audit-resilience --resilience-report resilience-report.json

# 56. 审计 Apache Velocity & FreeMarker 模板注入 (SSTI) 与路径遍历
node bin/cli.mjs ./src --audit-template --template-report template-report.json

# 57. 审计 Apache Camel & Spring Integration 动态路由注入与请求头篡改
node bin/cli.mjs ./src --audit-camel --camel-report camel-report.json

# 58. 审计 Micronaut Security & Keycloak OIDC 令牌重放与时钟偏差绕过
node bin/cli.mjs ./src --audit-oidc --oidc-report oidc-report.json

# 59. 审计 Apache Solr & Elasticsearch Lucene 查询注入与 Script Score RCE
node bin/cli.mjs ./src --audit-search --search-report search-report.json

# 60. 审计 Temporal 与 Camunda BPMN 工作流
node bin/cli.mjs ./src --audit-workflow --workflow-report workflow-report.json

# 61. 审计 Apache Ignite 与 Hazelcast IMDG
node bin/cli.mjs ./src --audit-imdg --imdg-report imdg-report.json

# 62. 审计 Neo4j 与 TinkerPop Gremlin 图查询注入
node bin/cli.mjs ./src --audit-graph --graph-report graph-report.json
# 63. 审计 Apache Flink & Spark Streaming 状态反序列化与检查点安全
node bin/cli.mjs ./src --audit-stream --stream-report stream-report.json

# 64. 审计 MinIO & AWS S3 预签名 URL 有效期与对象 ACL 权限
node bin/cli.mjs ./src --audit-s3 --s3-report s3-report.json

# 65. 审计 Apache Pulsar & RabbitMQ 死信队列 (DLQ) 毒丸重投递与重放风暴
node bin/cli.mjs ./src --audit-queue --queue-report queue-report.json

# 66. 审计 Envoy & Spring Cloud Gateway 动态路由、请求头走私与 CORS 策略
node bin/cli.mjs ./src --audit-gateway --gateway-report gateway-report.json

# 67. 审计 MicroProfile Fault Tolerance 降级回退、线程隔舱与重试放大
node bin/cli.mjs ./src --audit-fault --fault-report fault-report.json

# 68. 审计 Apache Geode & GemFire OQL 注入、JMX 暴露、TLS 与分布式锁
node bin/cli.mjs ./src --audit-geode --geode-report geode-report.json

# 69. 审计 Apache Kafka Streams 模式投毒、明文 Changelog 与无界状态存储
node bin/cli.mjs ./src --audit-kafka --kafka-report kafka-report.json

# 70. 审计 Spring & Jakarta Batch SQL 注入、无界跳过/重试与凭据泄露
node bin/cli.mjs ./src --audit-batch --batch-report batch-report.json

# 71. 审计 Apache Iceberg & Delta Lake 静态云凭据、路径遍历与 OOM 历史查询
node bin/cli.mjs ./src --audit-lake --lake-report lake-report.json

# 72. 审计 Apache Airflow & Dagster 动态 DAG 注入、XCom 反序列化与线程池耗尽
node bin/cli.mjs ./src --audit-dag --dag-report dag-report.json

# 73. 审计 Apache Druid & ClickHouse JDBC 动态 SQL 拼接、向量扫描 DoS 与 TLS 配置
node bin/cli.mjs ./src --audit-olap --olap-report olap-report.json

# 74. 审计 OpenSearch & Lucene 自定义分词器 ReDoS、字节缓冲区分配与沙箱逃逸
node bin/cli.mjs ./src --audit-tokenizer --tokenizer-report tokenizer-report.json

# 75. 审计 Apache Pinpoint & SkyWalking APM 探针字节码插桩、签名校验与采集器传输安全
node bin/cli.mjs ./src --audit-apm --apm-report apm-report.json

# 76. 审计 Presto & Trino 会话属性注入、目录 SQL 拼接与查询内存 OOM 上限
node bin/cli.mjs ./src --audit-trino --trino-report trino-report.json

# 77. 审计 Eclipse Mosquitto & HiveMQ MQTT 主题通配符注入、离线队列耗尽与明文代理连接
node bin/cli.mjs ./src --audit-mqtt --mqtt-report mqtt-report.json
```

---

## 编程接口 API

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

// 1. 并发多线程扫描 (WorkerPool)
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
console.log(`扫描完成，用时 ${asyncResult.scanTimeMs}ms，共检出 ${asyncResult.findings.length} 项漏洞`);

// 2. 加密 VEX 认证 (CycloneDX 与 in-toto DSSE)
const vexSuite = new VexAttestation();
const keys = VexAttestation.generateKeyPair('ed25519');
const attestationEnvelope = vexSuite.createAttestation(asyncResult.findings, {
  format: 'cyclonedx',
  componentName: 'my-microservice',
  privateKey: keys.privateKey,
  keyId: keys.keyId
});
const isVerified = vexSuite.verify(attestationEnvelope, keys.publicKey);
console.log(`VEX 认证验证状态: ${isVerified.valid}`);

// 3. WebAssembly (.wasm) 沙箱运行时策略验证
const wasmAuditor = new WasmPolicyAuditor();
const wasmReport = wasmAuditor.validateWasmBinary('./extensions/plugin.wasm');
const wasiPolicy = wasmAuditor.generateWasiPolicy({ name: 'plugin-sandbox', maxPages: 256 });

// 4. 自主 CI/CD PR 审查机器人
const prReviewer = new PrReviewer();
const prReviewResult = prReviewer.review({
  diffText: gitDiffOutput,
  findings: asyncResult.findings
});
console.log(`PR 审查结论: ${prReviewResult.event} (新引入: ${prReviewResult.introduced.length} 项)`);

// 5. 同步分布式 CI 缓存 (AWS S3 SigV4 或 HTTP REST)
const distCache = new DistributedCache({
  remoteUrl: 'https://s3.us-east-1.amazonaws.com/my-build-cache',
  backend: 's3'
});
const cacheKey = DistributedCache.computeCacheKey({ engineVersion: '2.4.0' });
await distCache.pull(cacheKey, '.java-vulncore-cache.json');

// 6. 自动化合成漏洞利用 PoC 与 JUnit 5 测试用例
const pocGen = new PoCSynthesizer({ targetBaseUrl: 'https://api.corp.local' });
pocGen.exportAllPoCs(asyncResult.findings, './audit-pocs');

// 7. 生成 Linux eBPF bpftrace 探测脚本与 Cilium Tetragon 策略
const ebpfGen = new EbpfPolicyGenerator({ targetProcessName: 'java' });
ebpfGen.exportPolicies(asyncResult.findings, './runtime-ebpf', ['bpftrace', 'tetragon', 'bcc']);

// 8. Java 21 Project Loom 虚拟线程与并发数据竞争审计
const loomAuditor = new VirtualThreadAnalyzer();
const loomFindings = loomAuditor.auditProject('./src');
console.log(`虚拟线程并发风险发现: ${loomFindings.length} 项`);

// 9. OpenRewrite 语义重构 (Jakarta 迁移, Spring 6, 现代密码学)
const rewriteRunner = new RecipeRunner();
const rewriteOutcome = rewriteRunner.runProject('./src', {
  recipes: 'jakarta-namespace-migration',
  dryRun: true,
  outputPatchFile: './migration.patch'
});
console.log(`OpenRewrite 变更: 共 ${rewriteOutcome.totalChanges} 项修改 (涉及 ${rewriteOutcome.filesModified} 个文件)`);

// 10. GraalVM 原生镜像与 Panama FFM 内存安全审计
const nativeAuditor = new NativeMemoryAuditor();
const nativeFindings = nativeAuditor.auditProject('./');
nativeAuditor.exportNativeReport(nativeFindings, './native-audit.json');

// 11. AI/ML模型加载与张量内存审计
const aimlAuditor = new AimlModelAuditor();
const aimlFindings = aimlAuditor.auditProject('./src');
aimlAuditor.exportAimlReport(aimlFindings, './aiml-audit.json');

// 12. 后量子密码学 (PQC) 与NIST FIPS迁移验证
const pqcValidator = new PqcValidator();
const pqcFindings = pqcValidator.auditProject('./src');
const pqcPlan = pqcValidator.generateMigrationPlan(pqcFindings);
pqcValidator.exportPqcReport(pqcFindings, './pqc-audit.md', 'markdown');

// 13. 供应链持续依赖项防火墙与VEX可达性验证
const firewall = new DependencyFirewall();
const firewallOutcome = firewall.evaluateFirewall('./', { maxCritical: 0 });
console.log(`依赖项防火墙状态: ${firewallOutcome.verdict} (可达高危CVE: ${firewallOutcome.summary.reachableVulnerabilities}个)`);

// 14. Java 25 Ahead-of-Time (AOT) 缓存与类预初始化审计
const aotVerifier = new AotCacheVerifier();
const aotFindings = aotVerifier.auditProject('./src');
aotVerifier.exportAotReport(aotFindings, './aot-audit.json');

// 15. Jakarta REST & MicroProfile 响应式安全流验证
const reactiveVerifier = new ReactiveStreamVerifier();
const reactiveFindings = reactiveVerifier.auditProject('./src');
reactiveVerifier.exportReactiveReport(reactiveFindings, './reactive-audit.md', 'markdown');

// 16. 硬件安全模块 (HSM) 与 SunPKCS11 原生密钥生命周期审计
const hsmAuditor = new HsmKeyAuditor();
const hsmFindings = hsmAuditor.auditProject('./', { configPath: './sunpkcs11.cfg' });
hsmAuditor.exportHsmReport(hsmFindings, './hsm-audit.json');

// 17. 零信任 SPIFFE/SPIRE 工作负载身份与 mTLS SAN 验证
const spiffeVerifier = new SpiffeWorkloadVerifier();
const spiffeFindings = spiffeVerifier.auditProject('./src', { configPath: './spire-agent.conf' });
spiffeVerifier.exportSpiffeReport(spiffeFindings, './spiffe-audit.json');

// 18. Netty ByteBuf 堆外内存泄漏检测与实时性能分析
const nettyDetector = new NettyLeakDetector();
const nettyFindings = nettyDetector.auditProject('./src', { configPath: './netty.properties' });
nettyDetector.exportNettyReport(nettyFindings, './netty-audit.json');

// 19. GraalVM Substrate VM Polyglot 访客脚本隔离审计
const polyglotAuditor = new PolyglotIsolationAuditor();
const polyglotFindings = polyglotAuditor.auditProject('./src', { configPath: './polyglot.properties' });
polyglotAuditor.exportPolyglotReport(polyglotFindings, './polyglot-audit.json');

// 20. 分布式追踪 W3C TraceContext 与 Baggage 污点审计
const traceAuditor = new DistributedTraceAuditor();
const traceFindings = traceAuditor.auditFile('./src/TracingService.java');
traceAuditor.exportTraceReport(traceFindings, './tracing-audit.json');

// 21. 企业级 Kerberos / SPNEGO 重放与双向认证审计
const kerbAuditor = new KerberosGssAuditor();
const kerbFindings = kerbAuditor.auditKrb5Conf(fs.readFileSync('./krb5.conf', 'utf8'));
kerbAuditor.exportKerberosReport(kerbFindings, './kerberos-audit.json');

// 22. Java 密码学体系 (JCA) 自定义提供商完整性审计
const jcaVerifier = new JcaProviderVerifier();
const jcaFindings = jcaVerifier.auditSecurityProperties(fs.readFileSync('./java.security', 'utf8'));
jcaVerifier.exportJcaReport(jcaFindings, './jca-audit.json');

// 23. 审计 Java Flight Recorder (JFR) 自定义事件与敏感遥测
const jfrAuditor = new JfrEventAuditor();
const jfrFindings = jfrAuditor.auditSource(fs.readFileSync('./src/OrderEvent.java', 'utf8'), 'OrderEvent.java');
jfrAuditor.exportJfrReport(jfrFindings, './jfr-audit.json');

// 24. 审计 OAuth 2.1 / OIDC DPoP 所有权证明与 MTLS 令牌绑定
const oauthAuditor = new DpopMtlsAuditor();
const oauthFindings = oauthAuditor.auditConfig(fs.readFileSync('./application.yml', 'utf8'), 'application.yml');
oauthAuditor.exportOAuthReport(oauthFindings, './oauth-audit.json');

// 25. 审计静态敏感密钥零化与 JVM 原生堆安全擦除
const zeroVerifier = new SecretZeroizationVerifier();
const zeroFindings = zeroVerifier.auditFile('./src/CryptoKeyManager.java');
zeroVerifier.exportZeroizeReport(zeroFindings, './zeroize-audit.json');

// 26. Bouncy Castle OpenPGP 签名与密钥环完整性审计
const pgpVerifier = new OpenPgpVerifier();
const pgpFindings = pgpVerifier.auditFile('./src/PgpSigner.java');
pgpVerifier.exportPgpReport(pgpFindings, './pgp-audit.json');

// 27. Java Native Interface (JNI) 边界与裸指针内存安全审计
const jniAuditor = new JniBoundaryAuditor();
const jniFindings = jniAuditor.auditFile('./src/NativeCodec.java');
jniAuditor.exportJniReport(jniFindings, './jni-audit.json');

// 28. Java Security Manager 废弃审计与现代化 SM-Free 迁移
const smAuditor = new SecurityManagerAuditor();
const smFindings = smAuditor.auditFile('./src/LegacyManager.java');
const smRecipe = smAuditor.generateMigrationRecipe(smFindings);
smAuditor.exportSmReport(smFindings, './sm-audit.json');
// 29. Java HTTP/2 & HTTP/3 Rapid Reset 与流多路复用审计
const http2Auditor = new Http2SecurityAuditor();
const http2Findings = http2Auditor.auditFile('./src/NettyHttp2Server.java');
http2Auditor.exportHttp2Report(http2Findings, './http2-audit.json');

// 30. Jakarta JSON Processing 无限递归与解析器炸弹审计
const jsonAuditor = new JsonParserAuditor();
const jsonFindings = jsonAuditor.auditFile('./src/JsonService.java');
jsonAuditor.exportJsonReport(jsonFindings, './json-audit.json');

// 31. Cloud SDK 凭据与 IMDSv1 SSRF 审计
const cloudAuditor = new CloudCredentialAuditor();
const cloudFindings = cloudAuditor.auditFile('./src/AwsService.java');
cloudAuditor.exportCloudReport(cloudFindings, './cloud-audit.json');

// 32. Apache Pulsar & RabbitMQ AMQP 消息路由与死信队列审计
const amqpAuditor = new AmqpSecurityAuditor();
const amqpFindings = amqpAuditor.auditFile('./src/MessageProducer.java');
amqpAuditor.exportAmqpReport(amqpFindings, './amqp-audit.json');

// 33. Java 加密扩展 (JCE) KeyStore & PKCS#12 篡改审计
const keystoreVerifier = new KeystoreSecurityVerifier();
const keystoreFindings = keystoreVerifier.auditFile('./src/CryptoConfig.java');
keystoreVerifier.exportKeystoreReport(keystoreFindings, './keystore-audit.json');

// 34. gRPC Java & Protobuf 无限递归与反射 DoS 审计
const grpcVerifier = new GrpcSecurityVerifier();
const grpcFindings = grpcVerifier.auditFile('./src/GrpcServer.java');
grpcVerifier.exportGrpcReport(grpcFindings, './grpc-audit.json');

// 35. Spring Boot Actuator & Micrometer 指标暴露与堆转储审计
const actuatorAuditor = new ActuatorSecurityAuditor();
const actuatorFindings = actuatorAuditor.auditSource(fs.readFileSync('./src/ActuatorConfig.java', 'utf8'), 'ActuatorConfig.java');
actuatorAuditor.exportActuatorReport(actuatorFindings, './actuator-audit.json');

// 36. Redis 分布式锁竞态与命令注入审计
const redisVerifier = new RedisSecurityVerifier();
const redisFindings = redisVerifier.auditSource(fs.readFileSync('./src/RedisService.java', 'utf8'), 'RedisService.java');
redisVerifier.exportRedisReport(redisFindings, './redis-audit.json');

// 37. Apache Dubbo & Hessian2 序列化过滤器审计
const dubboVerifier = new DubboSecurityVerifier();
const dubboFindings = dubboVerifier.auditSource(fs.readFileSync('./src/DubboService.java', 'utf8'), 'DubboService.java');
dubboVerifier.exportDubboReport(dubboFindings, './dubbo-audit.json');

// 38. HashiCorp Vault令牌撤销与明文泄漏审计
const vaultVerifier = new VaultSecurityVerifier();
const vaultFindings = vaultVerifier.auditFile('./src/VaultConfig.java');
vaultVerifier.exportVaultReport(vaultFindings, './vault-audit.json');

// 39. Cassandra与ScyllaDB CQL注入与ALLOW FILTERING审计
const cassAuditor = new CassandraSecurityAuditor();
const cassFindings = cassAuditor.auditFile('./src/UserRepository.java');
cassAuditor.exportCassandraReport(cassFindings, './cassandra-audit.json');

// 40. Apache Shiro与Spring Security会话劫持审计
const shiroVerifier = new ShiroSecurityVerifier();
const shiroFindings = shiroVerifier.auditFile('./src/ShiroConfig.java');
shiroVerifier.exportShiroReport(shiroFindings, './shiro-audit.json');

// 41. Netflix Eureka 与 Spring Cloud Consul 服务发现安全审计
const eurekaVerifier = new EurekaSecurityVerifier();
const eurekaFindings = eurekaVerifier.auditFile('./src/EurekaConfig.java');
eurekaVerifier.exportEurekaReport(eurekaFindings, './eureka-audit.json');

// 42. Resilience4j 与 Hystrix 熔断器安全审计
const resilAuditor = new ResilienceSecurityAuditor();
const resilFindings = resilAuditor.auditFile('./src/OrderService.java');
resilAuditor.exportResilienceReport(resilFindings, './resilience-audit.json');

// 43. Apache Velocity 与 FreeMarker 模板引擎安全审计
const tmplVerifier = new TemplateSecurityVerifier();
const tmplFindings = tmplVerifier.auditFile('./src/TemplateConfig.java');
tmplVerifier.exportTemplateReport(tmplFindings, './template-audit.json');

// 44. Apache Camel & Spring Integration 路由与请求头安全审计
const camelAuditor = new CamelSecurityAuditor();
const camelFindings = camelAuditor.auditFile('./src/CamelRoutes.java');
camelAuditor.exportCamelReport(camelFindings, './camel-audit.json');

// 45. Micronaut Security & Keycloak OIDC 令牌校验审计
const oidcVerifier = new OidcSecurityVerifier();
const oidcFindings = oidcVerifier.auditFile('./src/SecurityConfig.java');
oidcVerifier.exportOidcReport(oidcFindings, './oidc-audit.json');

// 46. Apache Solr & Elasticsearch Lucene 查询注入审计
const searchVerifier = new SearchSecurityVerifier();
const searchFindings = searchVerifier.auditFile('./src/SearchService.java');
searchVerifier.exportSearchReport(searchFindings, './search-audit.json');

// 47. Envoy & Spring Cloud Gateway 路由与请求头走私审计
const gatewayAuditor = new GatewaySecurityAuditor();
const gatewayFindings = gatewayAuditor.auditFile('./src/GatewayConfig.java');
gatewayAuditor.exportGatewayReport(gatewayFindings, './gateway-audit.json');

// 48. MicroProfile Fault Tolerance Fallback、Bulkhead 与重试审计
const faultVerifier = new FaultToleranceVerifier();
const faultFindings = faultVerifier.auditFile('./src/ResilientService.java');
faultVerifier.exportFaultReport(faultFindings, './fault-audit.json');

// 49. Apache Geode 与 GemFire OQL 注入、JMX、TLS 与分布式锁审计
const geodeAuditor = new GeodeSecurityAuditor();
const geodeFindings = geodeAuditor.auditFile('./src/GeodeCacheService.java');
geodeAuditor.exportGeodeReport(geodeFindings, './geode-audit.json');

// 50. Apache Pinpoint & SkyWalking APM 字节码插桩与遥测泄漏审计
const apmAuditor = new ApmSecurityAuditor();
const apmFindings = apmAuditor.auditFile('./src/PinpointPluginTransform.java');
apmAuditor.exportApmReport(apmFindings, './apm-audit.json');

// 51. Presto & Trino 会话属性注入与查询内存安全审计
const trinoVerifier = new TrinoSecurityVerifier();
const trinoFindings = trinoVerifier.auditFile('./src/TrinoQueryExecutor.java');
trinoVerifier.exportTrinoReport(trinoFindings, './trino-audit.json');

// 52. Eclipse Mosquitto & HiveMQ MQTT 客户端主题注入与代理安全审计
const mqttVerifier = new MqttSecurityVerifier();
const mqttFindings = mqttVerifier.auditFile('./src/TelemetryMqttClient.java');
mqttVerifier.exportMqttReport(mqttFindings, './mqtt-audit.json');

```

---

## 验证与测试套件

本系统的所有核心算法、AST 语法分析器、安全检测规则、工作池、Monorepo 分析器、Android 审计器、微服务调用图谱、模糊测试生成器、分布式缓存、PoC 合成器、eBPF 策略生成器、VEX 认证器、WASM 沙箱验证器、Loom 虚拟线程竞态分析器、OpenRewrite 规则重构器、GraalVM / Panama FFM 原生内存安全验证器、AI/ML 模型审计器、PQC 迁移验证器、供应链依赖防火墙、Project Leyden AOT 缓存验证器、Jakarta 响应式流验证器、HSM PKCS#11 密钥审计器、零信任 SPIFFE/SPIRE 工作负载验证器、Netty ByteBuf 泄漏检测器、GraalVM Polyglot 隔离审计器、OpenTelemetry 分布式追踪审计器、Kerberos GSS-API 审计器、JCA 提供商完整性验证器、JFR 自定义事件验证器、OAuth 2.1 DPoP 令牌绑定审计器、静态密钥零化安全验证器、OpenPGP 加密验证器、JNI 边界安全性审计器、SecurityManager 弃用验证器、HTTP/2 Rapid Reset 审计器、Jakarta JSON 解析器炸弹验证器、Cloud SDK 凭据审计器、GraphQL 深度验证器、R2DBC 响应式 SQL 审计器、B3 分布式追踪验证器、Apache Pulsar & RabbitMQ AMQP 消息路由审计器、Java KeyStore PKCS#12 篡改验证器、gRPC Java 无限消息递归验证器、HashiCorp Vault 令牌撤销与明文泄露验证器、Apache Cassandra & ScyllaDB CQL 注入审计器、Apache Shiro 会话劫持验证器、Netflix Eureka & Consul 服务发现篡改验证器、Resilience4j & Hystrix 断路器降级回退审计器、Apache Velocity & FreeMarker 模板沙箱验证器、Apache Camel & Spring Integration 动态路由注入审计器、Micronaut Security & Keycloak OIDC 令牌验证器、Apache Solr & Elasticsearch Lucene 查询注入验证器、Temporal & Camunda BPMN 工作流状态篡改审计器、Apache Ignite & Hazelcast IMDG 远程代码执行验证器、Neo4j & Apache TinkerPop Gremlin 图查询注入审计器、Apache Flink & Spark Streaming 状态存储反序列化审计器、MinIO & AWS S3 对象 ACL 审计器、Apache Pulsar & RabbitMQ DLQ 验证器、Envoy & Spring Cloud Gateway 审计器、MicroProfile Fault Tolerance 验证器、Apache Geode & GemFire 缓存审计器、Apache Kafka Streams & Debezium CDC 审计器、Spring & Jakarta Batch 审计器、Apache Iceberg & Delta Lakehouse 审计器、Apache Airflow & Dagster DAG 审计器、Apache Druid & ClickHouse OLAP 审计器、OpenSearch & Lucene 分词器审计器、Apache Pinpoint & SkyWalking APM 审计器、Presto & Trino 查询引擎验证器以及 Eclipse Mosquitto & HiveMQ MQTT 客户端验证器，均已通过 Node.js 原生测试运行器（`node:test`）在全部 777 项测试中实现 100% 覆盖验证:

```bash
npm test
```

测试范围包含：
- Apache Pinpoint & SkyWalking APM 探针字节码插桩与类注入审计器 (`ApmSecurityAuditor`，未校验 ByteBuddy/`ClassFileTransformer` 引导类字节码注入 `APM-SEC-001`、动态挂载 Java 探针 JAR 缺失密码学签名校验 `APM-SEC-002`、追踪 Span 内泄露未脱敏 HTTP 请求头与 SQL 参数 `APM-SEC-003`、未认证 gRPC/REST 采集器端点暴露 `APM-SEC-004`)。
- Presto & Trino 分布式查询引擎会话属性注入与目录逃逸验证器 (`TrinoSecurityVerifier`，绕过目录授权校验的未验证会话属性注入 `TRINO-SEC-001`、原始 SQL 目录与模式名字符串插值注入 `TRINO-SEC-002`、未认证原生 Coordinator HTTP 端点暴露 `TRINO-SEC-003`、无约束查询内存溢写磁盘引发集群 OOM `TRINO-SEC-004`)。
- Eclipse Mosquitto & HiveMQ MQTT 客户端代理会话劫持与载荷注入验证器 (`MqttSecurityVerifier`，未校验动态 MQTT 主题过滤器与通配符注入 `MQTT-SEC-001`、通过 `cleanSession=false` 引起的持久离线队列内存耗尽 `MQTT-SEC-002`、基于明文 `tcp://` 1883 端口的非加密代理连接 `MQTT-SEC-003`、多租户代理缺少载荷签名与认证 `MQTT-SEC-004`)。
- Apache Airflow & Dagster DAG 注入、Druid & ClickHouse OLAP SQL 拼接及 OpenSearch & Lucene 自定义分词器 ReDoS 审计器 (`DagSecurityAuditor`，`DAG-SEC-001`..`004`；`OlapSecurityAuditor`，`OLAP-SEC-001`..`004`；`TokenizerSecurityAuditor`，`SEARCH-SEC-005`..`008`)。
- Envoy 与 Spring Cloud Gateway 路由过滤器注入与请求头走私审计器 (`GatewaySecurityAuditor`，动态路由 URI 与 Envoy 重写注入 `GATEWAY-SEC-001`、HTTP Hop-by-Hop 请求头走私与非受信 `X-Forwarded-*` `GATEWAY-SEC-002`、缺失 `RequestRateLimiter` 过滤器 `GATEWAY-SEC-003`、允许凭据通配符 CORS 与 Origin 反射 `GATEWAY-SEC-004`)。
- Quarkus 与 Helidon MicroProfile Fault Tolerance 超时与线程 Bulkhead 泄露验证器 (`FaultToleranceVerifier`，缺失 `@Fallback` 目标与原始异常泄露 `FAULT-SEC-001`、无界 Bulkhead 等待队列 `FAULT-SEC-002`、无限 `@Retry` 循环与鉴权方法缺失 `abortOn` `FAULT-SEC-003`、动态断路器与遥测标签基数注入 `FAULT-SEC-004`)。
- Apache Geode 与 GemFire 分布式锁驱逐与缓存注入审计器 (`GeodeSecurityAuditor`，原始 OQL 字符串拼接注入 `GEODE-SEC-001`、未授权 JMX 管理暴露 `GEODE-SEC-002`、集群/Locator/Server 间缺失 SSL/TLS 加密 `GEODE-SEC-003`、无界分布式锁租约 `GEODE-SEC-004`)。
- Apache Flink & Spark Streaming 状态存储反序列化与检查点篡改审计器（`StreamSecurityAuditor`，不安全的 Kryo/Java 序列化 `STREAM-SEC-001`、未加密的检查点 `STREAM-SEC-002`、模式演进注入 `STREAM-SEC-003`、无界 RocksDB 堆外内存 DoS `STREAM-SEC-004`）。
- MinIO & AWS S3 Java SDK 预签名 URL 泄露与不安全对象 ACL 审计器（`S3SecurityAuditor`，预签名超长有效期 `S3-SEC-001`、公开 Canned ACL `S3-SEC-002`、缺少服务端加密强制 `S3-SEC-003`、对象键路径遍历 `S3-SEC-004`）。
- Apache Pulsar & RabbitMQ 死信队列 (DLQ) 毒丸循环与重放风暴验证器（`QueueSecurityVerifier`，毒丸无限重递送 `QUEUE-SEC-001`、缺少 DLQ 保留期限制 `QUEUE-SEC-002`、重放风暴缺少去重 `QUEUE-SEC-003`、明文敏感有效载荷转发 `QUEUE-SEC-004`）。
- Temporal & Camunda BPMN 工作流状态篡改与信号注入审计器（`WorkflowSecurityAuditor`，动态信号/查询注入 `WORKFLOW-SEC-001`、未认证集群传输 `WORKFLOW-SEC-002`、无界历史事件基数循环 DoS `WORKFLOW-SEC-003`、不可信 DataConverter 反序列化 `WORKFLOW-SEC-004`）。
- Apache Ignite & Hazelcast 内存数据网格 (IMDG) 远程代码执行与明文缓存验证器（`ImdgSecurityVerifier`，不安全的对等类加载 RCE `IMDG-SEC-001`、缺少传输层 TLS 加密 `IMDG-SEC-002`、硬编码集群凭据 `IMDG-SEC-003`、未认证管理控制台 `IMDG-SEC-004`）。
- Neo4j & Apache TinkerPop Gremlin 图查询注入与遍历炸弹审计器（`GraphSecurityAuditor`，原始 Cypher 与 Gremlin 拼接注入 `GRAPH-SEC-001`、无界图遍历深度 DoS `GRAPH-SEC-002`、缺少 Bolt TLS 加密 `GRAPH-SEC-003`、无限制 APOC 过程调用 `GRAPH-SEC-004`）。
- Apache Camel & Spring Integration 动态端点路由注入与请求头篡改审计器（`CamelSecurityAuditor`，动态路由注入 `CAMEL-SEC-001`、Routing Slip 请求头篡改 `CAMEL-SEC-002`、不安全的反序列化解码 `CAMEL-SEC-003`、明文消息代理端点 `CAMEL-SEC-004`）。
- Micronaut Security & Keycloak OIDC 令牌泄露与重放攻击验证器（`OidcSecurityVerifier`，令牌过期时间时钟偏差绕过 `OIDC-SEC-001`、接受 JWS `none` 算法 `OIDC-SEC-002`、不安全的刷新令牌轮换 `OIDC-SEC-003`、过于宽泛的回调 CORS Allow-Origin `OIDC-SEC-004`）。
- Apache Solr & Elasticsearch Lucene 查询注入与 Script Score RCE 验证器（`SearchSecurityVerifier`，原始 Lucene 查询语法注入 `SOLR-SEC-001`、动态 Painless 脚本评分 RCE `SOLR-SEC-002`、无约束深度分页内存 DoS `SOLR-SEC-003`、明文搜索集群传输 `SOLR-SEC-004`）。
- Netflix Eureka & Spring Cloud Consul 服务发现注册表篡改与中间人攻击验证器（`EurekaSecurityVerifier`，未认证服务注册表 `defaultZone` URL `EUREKA-SEC-001`、明文 HTTP 心跳与缺失 mTLS `EUREKA-SEC-002`、实例元数据注入导致路由投毒 `EUREKA-SEC-003`、伴随缓存投毒的未校验 DNS SRV 查找 `EUREKA-SEC-004`）。
- Resilience4j & Hystrix 断路器降级回退注入与线程池饥饿审计器（`ResilienceSecurityAuditor`，绕过授权的静默降级异常吞噬 `RESIL-SEC-001`、无界隔舱线程池队列容量 `RESIL-SEC-002`、断路器指标标签中注入动态用户输入引发 DoS `RESIL-SEC-003`、重试缺少随机化抖动引起的惊群效应 `RESIL-SEC-004`）。
- Apache Velocity & FreeMarker 模板引擎沙箱隔离与表达式注入验证器（`TemplateSecurityVerifier`，动态求值导致的服务端模板注入 `TEMPLATE-SEC-001`、不安全的 `TemplateClassResolver` 反射执行 `TEMPLATE-SEC-002`、无限制文件资源加载器路径遍历 `TEMPLATE-SEC-003`、禁用自动转义策略导致的持久性 XSS `TEMPLATE-SEC-004`）。
- HashiCorp Vault Java Driver & Transit 密钥引擎令牌撤销与明文泄露验证器（`VaultSecurityVerifier`，硬编码 Vault Root/管理员令牌 `VAULT-SEC-001`、缺少租约续期生命周期监听器 `VAULT-SEC-002`、未加密明文 Transit 日志记录 `VAULT-SEC-003`、禁用 SSL 证书校验 `VAULT-SEC-004`）。
- Apache Cassandra & ScyllaDB CQL 注入与无界分区键范围扫描审计器（`CassandraSecurityAuditor`，语句中动态 CQL 注入 `CASS-SEC-001`、`ALLOW FILTERING` 全集群扫描 DoS `CASS-SEC-002`、客户端与节点间缺失 TLS `CASS-SEC-003`、未分页结果集导致的内存耗尽 `CASS-SEC-004`）。
- Apache Shiro & Spring Security 会话劫持与 RememberMe 反序列化验证器（`ShiroSecurityVerifier`，默认或硬编码 AES RememberMe 加密密钥 `SHIRO-SEC-001`、会话固定漏洞 `SHIRO-SEC-002`、URL 路径遍历绕过 `SHIRO-SEC-003`、不安全的 Cookie 属性标志 `SHIRO-SEC-004`）。
- Spring Boot Actuator & Micrometer Prometheus 指标暴露与堆转储泄露审计器（`ActuatorSecurityAuditor`，无限制堆转储暴露 `ACTUATOR-SEC-001`、未认证 Actuator 端点 `ACTUATOR-SEC-002`、敏感环境属性泄露 `ACTUATOR-SEC-003`、指标基数爆炸 DoS `ACTUATOR-SEC-004`）。
- Redis / Lettuce & Redisson 响应式分布式锁竞态与命令注入验证器（`RedisSecurityVerifier`，原始命令注入 `REDIS-SEC-001`、分布式锁租约过期竞态 `REDIS-SEC-002`、无 SSL 明文传输 `REDIS-SEC-003`、响应式缓冲区 DoS `REDIS-SEC-004`）。
- Apache Dubbo & Hessian2 RPC 远程代码执行与序列化过滤器验证器（`DubboSecurityVerifier`，缺少序列化过滤器 `DUBBO-SEC-001`、对外暴露未认证 QOS/Telnet 接口 `DUBBO-SEC-002`、泛化调用反射 Gadget 触发 `DUBBO-SEC-003`、明文注册中心协同通信 `DUBBO-SEC-004`）。
- Apache Pulsar & RabbitMQ AMQP 消息路由与死信队列毒丸注入审计器（`AmqpSecurityAuditor`，动态路由键注入 `AMQP-SEC-001`、死信队列毒丸循环 `AMQP-SEC-002`、未加密敏感有效载荷 `AMQP-SEC-003`、明文代理连接 `AMQP-SEC-004`）。
- Java KeyStore (JKS) & PKCS#12 加密私钥篡改验证器（`KeystoreSecurityVerifier`，遗留弱 PBE/MD5 算法 `KEYSTORE-SEC-001`、JKS 文件格式篡改 `KEYSTORE-SEC-002`、硬编码 KeyStore 口令 `KEYSTORE-SEC-003`、未释放 PasswordProtection 堆暴露 `KEYSTORE-SEC-004`）。
- gRPC Java & Protobuf 无限递归与生产环境反射拒绝服务 (DoS) 验证器（`GrpcSecurityVerifier`，无界消息大小 DoS `GRPC-SEC-001`、生产环境服务端反射 `GRPC-SEC-002`、缺少逐 RPC 截止时间 `GRPC-SEC-003`、未校验 gRPC 元数据头注入 `GRPC-SEC-004`）。
- GraphQL 查询深度与模式自省审计器（`GraphqlSecurityAuditor`，无界查询深度 DoS `GRAPHQL-SEC-001`、生产环境模式自省泄漏 `GRAPHQL-SEC-002`、循环片段 DoS `GRAPHQL-SEC-003`、字段授权缺失 `GRAPHQL-SEC-004`）。
- R2DBC 响应式关系型数据库 SQL 注入与连接池耗尽验证器（`R2dbcSecurityVerifier`，DatabaseClient 响应式 SQLi `R2DBC-SEC-001`、无界游标流 DoS `R2DBC-SEC-002`、无界连接池 `R2DBC-SEC-003`、事务回滚缺失 `R2DBC-SEC-004`）。
- Zipkin & Jaeger B3 分布式追踪上下文注入与走私验证器（`B3TraceVerifier`，CRLF 头部注入 `B3-SEC-001`、MDC 未校验日志伪造 `B3-SEC-002`、明文传输监听 `B3-SEC-003`、外部 B3 头部伪造 `B3-SEC-004`）。
- Java HTTP/2 & HTTP/3 Rapid Reset 与流多路复用 DoS 审计器（`Http2SecurityAuditor`，RST_STREAM Rapid Reset 洪泛 `H2-SEC-001`，无界并发流 `H2-SEC-002`，HPACK 动态表解压炸弹 `H2-SEC-003`，CONTINUATION 帧洪泛 `H2-SEC-004`）。
- Jakarta JSON Processing (JSON-P) & JSON-B 无限递归与解析器炸弹验证器（`JsonParserAuditor`，递归反序列化栈耗尽 `JSON-SEC-001`，StreamReadConstraints 缺失 `JSON-SEC-002`，多态默认类型 RCE `JSON-SEC-003`，BigDecimal 精度 CPU 耗尽 `JSON-SEC-004`）。
- AWS SDK v2 & Azure Identity 云凭据 IMDSv1 SSRF 与 STS 会话劫持审计器（`CloudCredentialAuditor`，EC2 IMDSv1 SSRF 回退 `CLOUD-SEC-001`，AssumeRole 缺失 externalId `CLOUD-SEC-002`，静态临时凭据常驻 `CLOUD-SEC-003`，宽泛默认凭据链 `CLOUD-SEC-004`）。
- Bouncy Castle OpenPGP 签名与分离式 Armor 加密验证器（`OpenPgpVerifier`，未校验签名子密钥过期与吊销状态 `PGP-SEC-001`，弱 MD5/SHA-1 摘要算法 `PGP-SEC-002`，缺少密钥环完整性校验与指纹白名单验证 `PGP-SEC-003`，未校验 Armored ASCII 流走私 `PGP-SEC-004`）。
- Java Native Interface (JNI) 边界净化与原始指针安全性审计器（`JniBoundaryAuditor`，原生边界内未校验数组偏移量与长度算术 `JNI-SEC-001`，缺少 JNI 临界缓冲区释放 `JNI-SEC-002`，返回前未检查 JNI 异常状态 `JNI-SEC-003`，加载不可信原生共享库 `JNI-SEC-004`）。
- Java Security Manager 弃用与现代化无 SM 架构验证器（`SecurityManagerAuditor`，已废弃 Java Security Manager 与 AccessController 调用 `SM-MIG-001`，自定义 SecurityManager 权限提升与宽容绕过 `SM-SEC-002`，缺乏 OS 容器沙箱下过度依赖进程内 SecurityManager `SM-SEC-003`，自动合成 OpenRewrite 升级配方生成 `SM-SEC-004`）。
- Java Flight Recorder (JFR) 自定义事件与敏感遥测泄漏验证器 (`JfrEventAuditor`、敏感遥测泄露 `JFR-SEC-001`、无界事件缓冲区 DoS `JFR-SEC-002`、未认证 JMX 飞行记录触发 `JFR-SEC-003`、不安全 JFC 配置文件 `JFR-SEC-004`)。
- 企业级 OIDC / OAuth 2.1 双向 TLS 所有权证明 (MTLS PoP) 与 DPoP 令牌绑定审计器 (`DpopMtlsAuditor`、缺失令牌绑定 `OAUTH-SEC-001`、DPoP 证明重放漏洞 `OAUTH-SEC-002`、授权码注入与不安全 PKCE `OAUTH-SEC-003`、不安全的客户端凭据流 `OAUTH-SEC-004`)。
- 静态密钥零化 (Zeroization) 与 JVM 原生堆内存回收安全验证器 (`SecretZeroizationVerifier`、不可变 String 敏感信息 `ZERO-SEC-001`、finally 块中缺失 Arrays.fill 零化 `ZERO-SEC-002`、常驻静态敏感数组 `ZERO-SEC-003`、敏感数据字符串化泄漏 `ZERO-SEC-004`)。
- 分布式追踪 W3C TraceContext 与 Baggage 污点关联分析器 (`DistributedTraceAuditor`、未转义 Baggage 注入 `TRACE-SEC-001`、未截断 Span 属性内存 DoS `TRACE-SEC-002`、敏感凭据泄露 `TRACE-SEC-003`、未校验 traceparent 伪造 `TRACE-SEC-004`)。
- 企业级 Kerberos / SPNEGO 票据重放与 GSS-API 凭据安全审计器 (`KerberosGssAuditor`、重放缓存禁用 `KERB-SEC-001`、双向相互认证缺失 `KERB-SEC-002`、无约束凭据委托 `KERB-SEC-003`、krb5.conf 弱加密与超长生存期 `KERB-SEC-004`)。
- Java 密码学体系 (JCA) 自定义安全提供商注册与 SPI 完整性验证器 (`JcaProviderVerifier`、第 1 优先级提供商劫持 `JCA-SEC-001`、运行时 JAR 代码签名与证书验证缺失 `JCA-SEC-002`、SPI 字节比较时序侧信道 `JCA-SEC-003`、不安全的 IV/Nonce 生成 `JCA-SEC-004`)。
- 零信任 SPIFFE/SPIRE 工作负载身份与 mTLS SAN 验证器 (`SpiffeWorkloadVerifier`、SPIFFE ID 校验缺失 `SPIFFE-SEC-001`、静态 SVID 证书缓存缺少动态轮换 `SPIFFE-SEC-002`、JWT-SVID 受众校验绕过 `SPIFFE-SEC-003`、明文回退隐患 `SPIFFE-SEC-004`)。
- Netty Direct ByteBuf 堆外内存泄漏检测与性能分析 (`NettyLeakDetector`、入站 ByteBuf 释放遗漏 `NETTY-SEC-001`、生产环境泄漏检测禁用 `NETTY-SEC-002`、循环中无界直接分配 `NETTY-SEC-003`、引用计数二次释放与 UAF `NETTY-SEC-004`)。
- GraalVM Substrate VM Polyglot 访客脚本隔离审计器 (`PolyglotIsolationAuditor`、基于 HostAccess.ALL 的无界反射 `POLY-SEC-001`、过度授权访客系统权限 allowAllAccess/allowNativeAccess `POLY-SEC-002`、缺少超时与语句限制 `POLY-SEC-003`、高特权 Java 对象绑定注入 `POLY-SEC-004`)。
- Java 25 Ahead-of-Time (AOT) 缓存与预初始化 (`AotCacheVerifier`、原生堆归档中永久固化可变凭据 `AOT-SEC-001`、PRNG 与 UUID 随机种子预固化 `AOT-SEC-002`、构建期动态主机状态捕获 `AOT-SEC-003`、不安全的 Leyden AOT 配置 `AOT-SEC-004`)。
- Jakarta REST & MicroProfile 响应式安全流验证器 (`ReactiveStreamVerifier`、无背压响应式流与 SSE 拒绝服务 `REAC-SEC-001`、跨线程安全上下文泄漏 `REAC-SEC-002`、响应式错误吞噬与安全绕过 `REAC-SEC-003`、无限制污染数据流摄取 `REAC-SEC-004`)。
- 硬件安全模块 (HSM) 与 SunPKCS11 原生密钥生命周期审计器 (`HsmKeyAuditor`、SunPKCS11 配置与源码明文 PIN 泄露 `HSM-SEC-001`、不安全的令牌会话管理与跨线程句柄复用 `HSM-SEC-002`、禁用 FIPS 模式与危险导出属性 `HSM-SEC-003`、令牌故障时静默降级软件密钥库 `HSM-SEC-004`)。
- Java 21 Project Loom 虚拟线程 (`VirtualThreadAnalyzer`、`synchronized` 作用域载体固定 `LOOM-SEC-001`、`ThreadLocal` 内存泄露 `LOOM-SEC-002`、`StructuredTaskScope` 取消缺陷 `LOOM-SEC-003`、数据竞争 `LOOM-SEC-004`)。
- OpenRewrite 声明式安全配方 (`RecipeRunner`、`SECURITY_RECIPES`、Jakarta EE 迁移、Spring Security 6 迁移、密码学算法升级、参数化日志、OWASP XXE、模拟 Dry-Run 与源码修复)。
- 原生内存与 GraalVM 内存安全 (`NativeMemoryAuditor`、GraalVM `reflect-config.json` 内部暴露 `GRAAL-SEC-001`、Java 22+ Panama FFM 无界重解释 `FFM-SEC-001`、堆外 UAF `FFM-SEC-002`、JNI 未校验边界 `JNI-SEC-001`)。
- 加密 VEX 认证引擎 (`VexAttestation`、CycloneDX v1.5、SPDX v3.0 JSON-LD、in-toto v1.0 Statement、DSSE PAE 编码、Ed25519 与 ECDSA P-256 签名)。
- WebAssembly 沙箱运行时验证 (`WasmPolicyAuditor`、LEB128 变长整数解码、WASM 节审计、线性内存限制、WASI 权限策略)。
- 自主 CI/CD PR 审查机器人 (`PrReviewer`、`PrDiffParser`、`PrReviewEngine`、新增漏洞与基线严格隔离、GitHub PR 审查评论与建议)。
- 分布式 CI 缓存 (`DistributedCache`、`LocalCacheAdapter`、`HttpCacheAdapter`、`S3CacheAdapter` AWS SigV4 HMAC-SHA256 签名计算)。
- 自动化漏洞验证与 PoC 合成器 (`PoCSynthesizer`、`ConstraintSolver`、curl 命令、RFC 7230 原始 HTTP 请求、Python 验证脚本、JUnit 5 测试用例)。
- Linux eBPF 内核实时可观测性 (`EbpfPolicyGenerator`、系统调用探测、带 JVM 进程过滤的 bpftrace、Tetragon Kubernetes CRD 清单、libbpf C 代码)。
- 词法流单元化（Unicode 转义、文本块、数字分隔符、注解）。
- Java 8-21+ Pratt AST 语法分析器（Records、密封类、模式匹配 instanceof、try-with-resources、Lambda）。
- Kotlin 1.9/2.0+ AST 语法分析器（类、伴生对象、扩展函数、Lambda、字符串模板）。
- Android Manifest 静态安全审计（`ManifestAuditor`、导出组件、autoVerify 深度链接、调试危险标志）。
- Android 代码安全规则（`AndroidSecurityRules`、WebView 接口、文件系统访问、SSL 绕过、可变 PendingIntent）。
- 云原生微服务分布式追踪器与调用图谱（`MicroserviceTracer`、`DistributedCallGraph`、Feign、gRPC、Kafka）。
- DAST 模糊测试种子与 Jazzer 测试用例生成器（`FuzzSeedGenerator`）。
- 多线程工作池（`WorkerPool`、`scan_worker.mjs`、队列深度控制、容错能力、零僵尸进程）。
- Monorepo 跨模块污点图谱（`MonorepoGraph`、Maven `<modules>`、Gradle `include`）。
- 实时漏洞公告流（`AdvisoryStream`、OSV v1 架构、SHA-256 完整性验证、版本区间判定）。
- SARIF 基线抑制存储库（`SuppressionStore`、SHA-256 lineHash 漂移抵御、有效期跟踪）。
- 主流企业框架分析（Spring Boot、Quarkus RESTEasy、Micronaut、CDI 依赖注入图谱）。
- 过程间污点数据流分析引擎（返回值追踪、StringBuilder 链式传递、安全净化器中和判定）。
- 反序列化利用链启发式识别（Commons-Beanutils、ROME、Groovy）。
- 12 个典型脆弱性测试样本（100% 真实检出率）。
- 12 个无害化安全测试样本（0% 误报率）。
- 自动化修复补丁生成器（SQLi、SpEL、XXE、弱加密算法）。
- 语言服务器协议（LSP）生命周期、实时诊断反馈与快速修复功能。
- 严格遵循 FIRST CVSS v3.1 国际数学评分规范。
- 跨生态多清单 SCA 依赖解析（递归 `pom.xml` 属性展开、`build.gradle`、`gradle.lockfile`）。

---

## 许可证

MIT © 2026 WebSec-Nexus / Matteo Valenti。详情请参阅 [LICENSE](./LICENSE-MIT)。
