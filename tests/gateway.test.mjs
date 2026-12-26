import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { GatewaySecurityAuditor, GATEWAY_SECURITY_RULES } from '../src/gateway/gateway_security_auditor.mjs';

function withTempFile(filename, content, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-audit-test-'));
  const filePath = path.join(dir, filename);
  fs.writeFileSync(filePath, content, 'utf8');
  try {
    return fn(filePath);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// GATEWAY-SEC-001: Dynamic Route Injection (Java, Envoy, YAML, Properties, Kotlin)
// ============================================================================

test('GATEWAY-SEC-001 flags dynamic route destination URI constructed from request parameters', () => {
  const auditor = new GatewaySecurityAuditor();
  const javaCode = `
    @Configuration
    public class DynamicGatewayRoute {
      @Bean
      public RouteLocator customRoutes(RouteLocatorBuilder builder, RedisRateLimiter limiter) {
        return builder.routes()
          .route("dynamic_proxy", r -> r.path("/proxy/**")
            .filters(f -> f.stripPrefix(1).requestRateLimiter(c -> c.setRateLimiter(limiter)))
            .uri("https://" + request.getHeader("X-Target-Host")))
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DynamicGatewayRoute.java');
  const f = findings.find(x => x.ruleId === 'GATEWAY-SEC-001');
  assert.ok(f, 'Should flag dynamic URI construction from untrusted header');
  assert.equal(f.severity, 'CRITICAL');
  assert.equal(f.cwe, 'CWE-94');
});

test('GATEWAY-SEC-001 flags String.format URI, variable URI, and GatewayFilter GATEWAY_REQUEST_URL_ATTR dynamic override', () => {
  const auditor = new GatewaySecurityAuditor();
  const javaCode = `
    public class DynamicFilterRoute {
      @Bean
      public RouteLocator formattedRoutes(RouteLocatorBuilder builder, String targetHost, RedisRateLimiter limiter) {
        String destUrl = request.getParameter("dest");
        return builder.routes()
          .route("fmt", r -> r.path("/fmt/**")
            .filters(f -> f.requestRateLimiter(c -> c.setRateLimiter(limiter)))
            .uri(String.format("https://%s/api", targetHost)))
          .route("var", r -> r.path("/var/**")
            .filters(f -> f.requestRateLimiter(c -> c.setRateLimiter(limiter)))
            .uri(destUrl))
          .build();
      }

      public GatewayFilter dynamicRedirectFilter(HttpServletRequest request) {
        return (exchange, chain) -> {
          exchange.getAttributes().put(
            ServerWebExchangeUtils.GATEWAY_REQUEST_URL_ATTR,
            URI.create("https://" + request.getHeader("X-Backend"))
          );
          return chain.filter(exchange);
        };
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'DynamicFilterRoute.java');
  const sec001 = findings.filter(x => x.ruleId === 'GATEWAY-SEC-001');
  assert.equal(sec001.length, 3, 'Should flag String.format URI, tainted variable URI, and dynamic GATEWAY_REQUEST_URL_ATTR');
});

test('GATEWAY-SEC-001 flags Envoy Java control plane dynamic hostRewrite and prefixRewrite', () => {
  const auditor = new GatewaySecurityAuditor();
  const javaCode = `
    public class EnvoyControlPlaneConfig {
      public VirtualHost buildVirtualHost(HttpServletRequest request, String tenantPrefix) {
        return VirtualHost.newBuilder()
          .setName("api-vhost")
          .addDomains("api.internal")
          .addRoutes(Route.newBuilder()
            .setMatch(RouteMatch.newBuilder().setPrefix("/proxy").build())
            .setRoute(RouteAction.newBuilder()
              .setCluster("upstream_cluster")
              .setHostRewriteLiteral(request.getHeader("X-Target-Host"))
              .setPrefixRewrite("/v2/" + tenantPrefix)
              .build())
            .build())
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'EnvoyControlPlaneConfig.java');
  const sec001 = findings.filter(x => x.ruleId === 'GATEWAY-SEC-001');
  assert.ok(sec001.length >= 1, 'Should flag dynamic Envoy hostRewrite/prefixRewrite');
  assert.equal(sec001[0].severity, 'CRITICAL');
});

test('GATEWAY-SEC-001 approves static Spring Cloud Gateway and Envoy routes', () => {
  const auditor = new GatewaySecurityAuditor();
  const javaCode = `
    @Configuration
    public class StaticGatewayRoute {
      @Bean
      public RouteLocator customRoutes(RouteLocatorBuilder builder, RedisRateLimiter rateLimiter) {
        return builder.routes()
          .route("order_service", r -> r.path("/orders/**")
            .filters(f -> f.requestRateLimiter(c -> c.setRateLimiter(rateLimiter)))
            .uri("lb://order-service"))
          .route("payment_service", r -> r.path("/pay/**")
            .filters(f -> f.requestRateLimiter(c -> c.setRateLimiter(rateLimiter)))
            .uri("https://payment.internal"))
          .build();
      }

      public VirtualHost buildStaticEnvoyHost() {
        return VirtualHost.newBuilder()
          .setName("orders-vhost")
          .addDomains("*")
          .addRoutes(Route.newBuilder()
            .setMatch(RouteMatch.newBuilder().setPrefix("/orders").build())
            .setRoute(RouteAction.newBuilder()
              .setCluster("order_cluster")
              .setHostRewriteLiteral("order-service.internal")
              .setPrefixRewrite("/api/v1/orders")
              .build())
            .build())
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'StaticGatewayRoute.java');
  assert.equal(findings.filter(x => x.ruleId === 'GATEWAY-SEC-001').length, 0, 'Static routes must not trigger GATEWAY-SEC-001');
});

test('GATEWAY-SEC-001 flags YAML and properties dynamic URI templates while approving static YAML routes', () => {
  const auditor = new GatewaySecurityAuditor();
  const vulnYaml = `
spring:
  cloud:
    gateway:
      routes:
        - id: dynamic_tpl_route
          uri: https://\${TARGET_HOST}/api
          filters:
            - name: RequestRateLimiter
        - id: spel_route
          uri: http://#{request.headers['X-Dest']}
          filters:
            - name: RequestRateLimiter
  `;
  const yamlFindings = withTempFile('application.yml', vulnYaml, p => auditor.auditConfigFile(p));
  assert.equal(yamlFindings.filter(x => x.ruleId === 'GATEWAY-SEC-001').length, 2);

  const vulnProps = `
spring.cloud.gateway.routes[0].id=dyn_prop
spring.cloud.gateway.routes[0].uri=https://\${user.target}/proxy
spring.cloud.gateway.routes[0].filters[0]=RequestRateLimiter
  `;
  const propFindings = withTempFile('application.properties', vulnProps, p => auditor.auditConfigFile(p));
  assert.equal(propFindings.filter(x => x.ruleId === 'GATEWAY-SEC-001').length, 1);

  const safeYaml = `
spring:
  cloud:
    gateway:
      routes:
        - id: static_order_route
          uri: lb://order-service
          filters:
            - name: RequestRateLimiter
        - id: static_payment_route
          uri: https://payment.internal
          filters:
            - name: RequestRateLimiter
  `;
  const safeFindings = withTempFile('safe-gateway.yml', safeYaml, p => auditor.auditConfigFile(p));
  assert.equal(safeFindings.filter(x => x.ruleId === 'GATEWAY-SEC-001').length, 0);
});

// ============================================================================
// GATEWAY-SEC-002: Hop-by-Hop Header Smuggling & Proxy Forwarding
// ============================================================================

test('GATEWAY-SEC-002 flags unvalidated X-Forwarded-For, X-Forwarded-Host, and X-Real-IP headers from client request', () => {
  const auditor = new GatewaySecurityAuditor();
  const javaCode = `
    public class ProxyFilter {
      public void filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        exchange.getRequest().mutate()
          .setRequestHeader("X-Forwarded-For", request.getHeader("X-Real-IP"))
          .addRequestHeader("X-Forwarded-Host", request.getHeader("Host"))
          .setRequestHeader("X-Real-IP", incomingClientIp)
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'ProxyFilter.java');
  const sec002 = findings.filter(x => x.ruleId === 'GATEWAY-SEC-002');
  assert.equal(sec002.length, 3, 'Should flag untrusted X-Forwarded-For, X-Forwarded-Host, and X-Real-IP forwarding');
  assert.equal(sec002[0].severity, 'HIGH');
  assert.equal(sec002[0].cwe, 'CWE-444');
});

test('GATEWAY-SEC-002 flags hop-by-hop headers, preserveHeader, PreserveHostHeader, and Envoy setUseRemoteAddress(false)', () => {
  const auditor = new GatewaySecurityAuditor();
  const javaCode = `
    @Configuration
    public class SmugglingGatewayConfig {
      @Bean
      public RouteLocator routes(RouteLocatorBuilder builder, RedisRateLimiter limiter) {
        return builder.routes()
          .route("smuggle", r -> r.path("/gw/**")
            .filters(f -> f
              .addRequestHeader("Connection", "keep-alive")
              .setRequestHeader("Transfer-Encoding", "chunked")
              .addRequestHeader("Upgrade", "websocket")
              .setRequestHeader("TE", "trailers")
              .addRequestHeader("Keep-Alive", "timeout=5")
              .setRequestHeader("Proxy-Authorization", "Basic abc")
              .preserveHeader("Connection")
              .preserveHostHeader()
              .requestRateLimiter(c -> c.setRateLimiter(limiter)))
            .uri("lb://backend-service"))
          .build();
      }

      public HttpConnectionManager envoyManager() {
        return HttpConnectionManager.newBuilder()
          .setUseRemoteAddress(BoolValue.of(false))
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'SmugglingGatewayConfig.java');
  const sec002 = findings.filter(x => x.ruleId === 'GATEWAY-SEC-002');
  assert.equal(sec002.length, 9, 'Should flag all 6 hop-by-hop filters, preserveHeader, preserveHostHeader, and Envoy use_remote_address=false');
});

test('GATEWAY-SEC-002 does not flag removeRequestHeader, safe headers containing "te", or trusted Envoy use_remote_address=true', () => {
  const auditor = new GatewaySecurityAuditor();
  const safeJava = `
    @Configuration
    public class HardenedGatewayConfig {
      @Bean
      public RouteLocator routes(RouteLocatorBuilder builder, RedisRateLimiter limiter) {
        return builder.routes()
          .route("hardened", r -> r.path("/api/**")
            .filters(f -> f
              .removeRequestHeader("Connection")
              .removeRequestHeader("Transfer-Encoding")
              .removeRequestHeader("TE")
              .addRequestHeader("X-Authenticated-Tenant", "acme")
              .setRequestHeader("X-Forwarded-For", exchange.getRequest().getRemoteAddress().getAddress().getHostAddress())
              .requestRateLimiter(c -> c.setRateLimiter(limiter)))
            .uri("https://payment.internal"))
          .build();
      }

      public HttpConnectionManager safeEnvoy() {
        return HttpConnectionManager.newBuilder()
          .setUseRemoteAddress(BoolValue.of(true))
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(safeJava, 'HardenedGatewayConfig.java');
  assert.equal(findings.filter(x => x.ruleId === 'GATEWAY-SEC-002').length, 0);
});

test('GATEWAY-SEC-002 flags YAML forwarded.enabled=true without trusted proxies, PreserveHostHeader, and Envoy use_remote_address=false', () => {
  const auditor = new GatewaySecurityAuditor();
  const insecureYaml = `
server:
  forward-headers-strategy: framework
spring:
  cloud:
    gateway:
      forwarded:
        enabled: true
      routes:
        - id: hop_route
          uri: https://backend.internal
          filters:
            - PreserveHostHeader
            - AddRequestHeader=Transfer-Encoding, chunked
            - name: RequestRateLimiter
  `;
  const findings = withTempFile('insecure_gw.yml', insecureYaml, p => auditor.auditConfigFile(p));
  const sec002 = findings.filter(x => x.ruleId === 'GATEWAY-SEC-002');
  assert.equal(sec002.length, 3, 'Should flag forwarded.enabled without trusted-proxies, PreserveHostHeader, and AddRequestHeader=Transfer-Encoding');

  const envoyYaml = `
static_resources:
  listeners:
    - filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                use_remote_address: false
                route_config:
                  virtual_hosts:
                    - name: backend
                      routes:
                        - match:
                            prefix: "/"
                          route:
                            cluster: order_service
  `;
  const envoyFindings = withTempFile('envoy.yaml', envoyYaml, p => auditor.auditConfigFile(p));
  assert.equal(envoyFindings.filter(x => x.ruleId === 'GATEWAY-SEC-002').length, 1);
  assert.equal(envoyFindings.filter(x => x.ruleId === 'GATEWAY-SEC-003').length, 0, 'Envoy routes must not false-positive as Spring Cloud Gateway missing rate limiter');
});

test('GATEWAY-SEC-002 approves YAML forwarded.enabled=true with trusted-proxies and forwarded.enabled=false even with other enabled=true blocks', () => {
  const auditor = new GatewaySecurityAuditor();
  const safeYaml = `
spring:
  cloud:
    gateway:
      forwarded:
        enabled: true
        trusted-proxies: 10\\.0\\.0\\..*
      routes:
        - id: safe_route
          uri: lb://order-service
          filters:
            - RemoveRequestHeader=Connection
            - name: RequestRateLimiter
  `;
  const f1 = withTempFile('safe_trusted.yml', safeYaml, p => auditor.auditConfigFile(p));
  assert.equal(f1.filter(x => x.ruleId === 'GATEWAY-SEC-002').length, 0);

  const disabledForwardedYaml = `
spring:
  cloud:
    gateway:
      forwarded:
        enabled: false
      metrics:
        enabled: true
  `;
  const f2 = withTempFile('disabled_forwarded.yml', disabledForwardedYaml, p => auditor.auditConfigFile(p));
  assert.equal(f2.filter(x => x.ruleId === 'GATEWAY-SEC-002').length, 0);
});

// ============================================================================
// GATEWAY-SEC-003: Missing RequestRateLimiter (Brace-Accurate Method Extraction)
// ============================================================================

test('GATEWAY-SEC-003 flags RouteLocator route without RequestRateLimiter and ignores adjacent protected methods', () => {
  const auditor = new GatewaySecurityAuditor();
  const javaCode = `
    @Configuration
    public class MixedRouteConfig {
      @Bean
      public RouteLocator unprotectedRoutes(RouteLocatorBuilder builder) {
        return builder.routes()
          .route("payment", r -> r.path("/payment/**")
            .uri("https://payment.internal"))
          .build();
      }

      @Bean
      public RouteLocator protectedRoutes(RouteLocatorBuilder builder, RedisRateLimiter limiter) {
        return builder.routes()
          .route("orders", r -> r.path("/orders/**")
            .filters(f -> f.requestRateLimiter(c -> c.setRateLimiter(limiter)))
            .uri("lb://order-service"))
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(javaCode, 'MixedRouteConfig.java');
  const sec003 = findings.filter(x => x.ruleId === 'GATEWAY-SEC-003');
  assert.equal(sec003.length, 1, 'Should flag only unprotectedRoutes and not bleed into protectedRoutes');
  assert.equal(sec003[0].severity, 'HIGH');
  assert.equal(sec003[0].cwe, 'CWE-400');
});

test('GATEWAY-SEC-003 accurately extracts full >20-line RouteLocator method body without false positives', () => {
  const auditor = new GatewaySecurityAuditor();
  const longSafeJava = `
    @Configuration
    public class LongRouteLocatorConfig {
      @Bean
      public RouteLocator longRoutes(RouteLocatorBuilder builder, RedisRateLimiter redisRateLimiter) {
        return builder.routes()
          .route("orders_v2", r -> r
            .path("/api/v2/orders/**")
            .and()
            .method("GET", "POST")
            .and()
            .header("X-Client-Version", "\\\\d+")
            .filters(f -> f
              .stripPrefix(1)
              .addResponseHeader("X-Gateway", "v2")
              .retry(3)
              .circuitBreaker(cb -> cb
                .setName("ordersCb")
                .setFallbackUri("forward:/fallback/orders")
              )
              .setPath("/internal/orders")
              .rewritePath("/api/v2/(?<segment>.*)", "/$\{segment}")
              .requestRateLimiter(c -> c
                .setRateLimiter(redisRateLimiter)
              )
            )
            .uri("lb://order-service")
          )
          .build();
      }
    }
  `;
  const findings = auditor.auditSource(longSafeJava, 'LongRouteLocatorConfig.java');
  assert.equal(findings.filter(x => x.ruleId === 'GATEWAY-SEC-003').length, 0, 'Long >20-line RouteLocator with requestRateLimiter at bottom must be approved');

  // Verify explicit node.endLine is also respected in auditAst
  const linesCount = longSafeJava.split(/\r?\n/).length;
  const mockAstWithEndLine = {
    type: 'CompilationUnit',
    types: [{
      type: 'TypeDeclaration',
      methods: [{
        type: 'MethodDeclaration',
        name: 'longRoutes',
        line: 3,
        endLine: linesCount,
        parameters: []
      }]
    }]
  };
  const endLineFindings = auditor.auditAst(mockAstWithEndLine, 'LongRouteLocatorConfig.java', longSafeJava);
  assert.equal(endLineFindings.filter(x => x.ruleId === 'GATEWAY-SEC-003').length, 0, 'Explicit node.endLine covering requestRateLimiter must be approved');
});

test('GATEWAY-SEC-003 flags application.yml routes without rate limiter and approves routes with rate-limiter', () => {
  const auditor = new GatewaySecurityAuditor();
  const yaml = `
spring:
  cloud:
    gateway:
      routes:
        - id: user_route
          uri: https://users.internal
          predicates:
            - Path=/users/**
        - id: limited_route
          uri: lb://catalog-service
          filters:
            - name: RequestRateLimiter
  `;
  const findings = withTempFile('routes.yml', yaml, p => auditor.auditConfigFile(p));
  const sec003 = findings.filter(x => x.ruleId === 'GATEWAY-SEC-003');
  assert.equal(sec003.length, 1, 'Should flag only user_route missing RequestRateLimiter');
});

// ============================================================================
// GATEWAY-SEC-004: Insecure Gateway CORS & Origin Reflection
// ============================================================================

test('GATEWAY-SEC-004 flags global CORS wildcard + allowCredentials in YAML and approves safe split mappings', () => {
  const auditor = new GatewaySecurityAuditor();
  const insecureCorsYaml = `
spring:
  cloud:
    gateway:
      globalcors:
        cors-configurations:
          '[/**]':
            allowedOrigins:
              - "*"
            allowCredentials: true
  `;
  const vulnFindings = withTempFile('cors_vuln.yml', insecureCorsYaml, p => auditor.auditConfigFile(p));
  const f = vulnFindings.find(x => x.ruleId === 'GATEWAY-SEC-004');
  assert.ok(f, 'Should flag wildcard origin list with allowCredentials: true');
  assert.equal(f.cwe, 'CWE-942');

  const safeSplitYaml = `
spring:
  cloud:
    gateway:
      globalcors:
        cors-configurations:
          '[/public/**]':
            allowedOrigins: "*"
            allowCredentials: false
          '[/admin/**]':
            allowedOrigins: "https://admin.internal"
            allowCredentials: true
  `;
  const safeFindings = withTempFile('cors_safe.yml', safeSplitYaml, p => auditor.auditConfigFile(p));
  assert.equal(safeFindings.filter(x => x.ruleId === 'GATEWAY-SEC-004').length, 0, 'Independent safe CORS mappings must not cross-contaminate');
});

test('GATEWAY-SEC-004 flags Java CORS wildcard + credentials and Origin reflection while approving safe CORS', () => {
  const auditor = new GatewaySecurityAuditor();
  const vulnJava = `
    public class CorsConfig {
      public CorsConfigurationSource corsConfig() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(Arrays.asList("*"));
        config.setAllowCredentials(true);
        return source;
      }

      public CorsConfiguration reflectedCors(HttpServletRequest request) {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.addAllowedOrigin(request.getHeader("Origin"));
        return cfg;
      }

      public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/**")
          .allowedOrigins("*")
          .allowCredentials(true);
      }
    }
  `;
  const findings = auditor.auditSource(vulnJava, 'CorsConfig.java');
  const sec004 = findings.filter(x => x.ruleId === 'GATEWAY-SEC-004');
  assert.equal(sec004.length, 3, 'Should flag wildcard+credentials, Origin reflection, and CorsRegistry wildcard+credentials');

  const safeJava = `
    public class SafeCorsConfig {
      public CorsConfiguration publicCors() {
        CorsConfiguration c = new CorsConfiguration();
        c.setAllowedOrigins(Arrays.asList("*"));
        c.setAllowCredentials(false);
        return c;
      }

      public CorsConfiguration privateCors() {
        CorsConfiguration c = new CorsConfiguration();
        c.setAllowedOrigins(Arrays.asList("https://portal.internal"));
        c.setAllowCredentials(true);
        return c;
      }
    }
  `;
  const safeFindings = auditor.auditSource(safeJava, 'SafeCorsConfig.java');
  assert.equal(safeFindings.filter(x => x.ruleId === 'GATEWAY-SEC-004').length, 0);
});

// ============================================================================
// Kotlin DSL & Property Syntax Coverage
// ============================================================================

test('GatewaySecurityAuditor detects Kotlin dynamic routes, hop-by-hop headers, and CORS while approving safe Kotlin routes', () => {
  const auditor = new GatewaySecurityAuditor();
  const vulnKotlin = `
    @Configuration
    class KotlinGatewayConfig {
      @Bean
      fun routes(builder: RouteLocatorBuilder, request: ServerHttpRequest): RouteLocator {
        return builder.routes()
          .route("dyn") { r ->
            r.path("/api/**")
              .filters { f -> f.addRequestHeader("Connection", "keep-alive") }
              .uri("https://" + request.getHeader("target"))
          }
          .build()
      }

      fun corsConfig(): CorsConfiguration {
        val config = CorsConfiguration()
        config.allowedOrigins = listOf("*")
        config.allowCredentials = true
        return config
      }
    }
  `;
  const findings = auditor.auditSource(vulnKotlin, 'KotlinGatewayConfig.kt');
  assert.ok(findings.some(x => x.ruleId === 'GATEWAY-SEC-001'), 'Should flag Kotlin dynamic URI');
  assert.ok(findings.some(x => x.ruleId === 'GATEWAY-SEC-002'), 'Should flag Kotlin Connection hop-by-hop header');
  assert.ok(findings.some(x => x.ruleId === 'GATEWAY-SEC-003'), 'Should flag Kotlin RouteLocator missing rate limiter');
  assert.ok(findings.some(x => x.ruleId === 'GATEWAY-SEC-004'), 'Should flag Kotlin CORS wildcard + allowCredentials');

  const safeKotlin = `
    @Configuration
    class SafeKotlinGateway {
      @Bean
      fun routes(builder: RouteLocatorBuilder, rateLimiter: RedisRateLimiter): RouteLocator {
        return builder.routes()
          .route("orders") { r ->
            r.path("/orders/**")
              .filters { f -> f.requestRateLimiter { c -> c.setRateLimiter(rateLimiter) } }
              .uri("lb://order-service")
          }
          .build()
      }
    }
  `;
  const safeFindings = auditor.auditSource(safeKotlin, 'SafeKotlinGateway.kt');
  assert.equal(safeFindings.length, 0, 'Safe Kotlin route with RequestRateLimiter and static URI should have 0 findings');

  const ktDslTemplate = `
    @Configuration
    class KotlinDslGateway {
      @Bean
      fun dslRoutes(builder: RouteLocatorBuilder, targetHost: String) = builder.routes {
        route("tpl_route") {
          path("/tpl/**")
          uri("https://\${targetHost}/api")
        }
      }
    }
  `;
  const dslFindings = auditor.auditSource(ktDslTemplate, 'KotlinDslGateway.kt');
  assert.ok(dslFindings.some(x => x.ruleId === 'GATEWAY-SEC-001'), 'Should flag Kotlin DSL string template URI');
  assert.ok(dslFindings.some(x => x.ruleId === 'GATEWAY-SEC-003'), 'Should flag Kotlin DSL route missing rate limiter');
});

test('auditFile dispatches .java, .yml, and .properties files accurately', () => {
  const auditor = new GatewaySecurityAuditor();
  const ymlFindings = withTempFile('gateway.yaml', `
spring:
  cloud:
    gateway:
      routes:
        - id: ok_route
          uri: lb://orders
          filters:
            - rate-limiter
  `, p => auditor.auditFile(p));
  assert.equal(ymlFindings.length, 0, 'route with rate-limiter should have 0 findings via auditFile');

  const javaFindings = withTempFile('BadGateway.java', `
    public class BadGateway {
      public RouteLocator routes(RouteLocatorBuilder builder) {
        return builder.routes().route("r", r -> r.path("/a").uri("https://backend.internal")).build();
      }
    }
  `, p => auditor.auditFile(p));
  assert.equal(javaFindings.filter(x => x.ruleId === 'GATEWAY-SEC-003').length, 1);
  assert.equal(javaFindings.filter(x => x.ruleId === 'GATEWAY-SEC-001').length, 0);
});

// ============================================================================
// Report Export: JSON, Markdown, Summary Schema, Nested Paths & Null outputPath
// ============================================================================

test('exportGatewayReport generates schema-compliant JSON and Markdown reports and handles null/empty outputPath', () => {
  const auditor = new GatewaySecurityAuditor();
  const findings = [
    {
      ruleId: 'GATEWAY-SEC-001',
      cwe: 'CWE-94',
      name: 'Dynamic Gateway Route Definition Injection',
      severity: 'CRITICAL',
      filename: 'GatewayConfig.java',
      line: 12,
      col: 1,
      snippet: 'uri("https://" + request.getHeader("X-Host"))',
      message: 'Dynamic route injection vulnerability.',
      remediation: 'Use static route mapping.'
    },
    {
      ruleId: 'GATEWAY-SEC-002',
      cwe: 'CWE-444',
      name: 'HTTP Hop-by-Hop Header Smuggling & Insecure Proxy Forwarding',
      severity: 'HIGH',
      filename: 'GatewayConfig.java',
      line: 18,
      col: 1,
      snippet: 'addRequestHeader("Connection", "keep-alive")',
      message: 'Hop-by-hop header forwarded.',
      remediation: 'Strip hop-by-hop headers.'
    }
  ];

  // 1. Null and empty outputPath must work cleanly without throwing
  const inMemoryJson = auditor.exportGatewayReport(findings, null, 'json');
  const parsedInMem = JSON.parse(inMemoryJson);
  assert.equal(parsedInMem.subsystem, 'gateway-security-auditor');
  assert.equal(parsedInMem.version, '3.10.0');
  assert.ok(parsedInMem.timestamp);
  assert.equal(parsedInMem.totalFindings, 2);
  assert.equal(parsedInMem.critical, 1);
  assert.equal(parsedInMem.high, 1);
  assert.equal(parsedInMem.summary.totalFindings, 2);
  assert.equal(parsedInMem.summary.critical, 1);
  assert.equal(parsedInMem.summary.high, 1);

  const inMemoryMd = auditor.exportGatewayReport(findings, '', 'markdown');
  assert.ok(inMemoryMd.includes('# Envoy & Spring Cloud Gateway Security Audit Report'));
  assert.ok(inMemoryMd.includes('GATEWAY-SEC-001'));

  // 2. Nested output directories and .md extension auto-detection
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-report-test-'));
  const nestedJson = path.join(tmpRoot, 'nested', 'dir', 'gw_report.json');
  const nestedMd = path.join(tmpRoot, 'nested', 'dir', 'gw_report.md');

  try {
    const jsonOutput = auditor.exportGatewayReport(findings, nestedJson, 'json');
    assert.ok(fs.existsSync(nestedJson), 'Should auto-create nested output directory for JSON');
    const parsed = JSON.parse(jsonOutput);
    assert.equal(parsed.subsystem, 'gateway-security-auditor');
    assert.equal(parsed.totalFindings, 2);
    assert.equal(parsed.summary.totalFindings, 2);
    assert.equal(parsed.critical, 1);
    assert.equal(parsed.high, 1);
    assert.equal(parsed.findings.length, 2);

    // Call with default format ('json') while passing .md outputPath
    const mdOutput = auditor.exportGatewayReport(findings, nestedMd);
    assert.ok(fs.existsSync(nestedMd), 'Should auto-create nested output directory for Markdown');
    assert.ok(mdOutput.includes('# Envoy & Spring Cloud Gateway Security Audit Report'));
    assert.ok(mdOutput.includes('GATEWAY-SEC-001'));
    assert.ok(mdOutput.includes('GATEWAY-SEC-002'));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
