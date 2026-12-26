# Architectural Specification: java-vulncore

**Status**: Production Standard (v1.0.0)  
**Target Environment**: Node.js >= 18.0.0 (ECMAScript Modules)  
**Target Languages**: Java 8 - Java 21+  
**Dependencies**: 0 External Runtime Dependencies

---

## 1. System Philosophy & First Principles

`java-vulncore` provides a rigorous, deterministic SAST & SCA audit harness for enterprise Java ecosystems without relying on JVM runtimes, external daemon processes, or bulky native bindings.

The system is constructed around four zero-overhead invariants:
1. **Zero External Runtime Dependencies**: Entire parsing, AST construction, taint tracking, and SCA evaluation execute exclusively using standard Node.js primitives (`node:fs`, `node:path`, `node:crypto`).
2. **Deterministic Pratt Precedence Parsing**: A customized top-down operator precedence engine resolves nested lambda expressions, generic declarations, modern Java 17+ record syntax, pattern matching `instanceof`, and multiline text blocks with linear token scanning efficiency.
3. **Inter-procedural Java Taint Propagation**: Data taint flows through Spring MVC / Spring Boot controllers, Jakarta EE servlets, method invocations, `StringBuilder` concatenations, and intermediate local variables, while respecting verified boundary checks and sanitizers.
4. **Offline Multi-Manifest Supply Chain Auditing**: Build manifests across Maven (`pom.xml`) and Gradle (`build.gradle`, `build.gradle.kts`, `gradle.lockfile`) are parsed offline, resolving properties and coordinate ranges against a curated high-severity Java CVE catalog.

---

## 2. Core Subsystems

```
┌─────────────────────────────────────────────────────────────┐
│                    java-vulncore CLI & API                  │
└──────────────┬──────────────────────────────┬───────────────┘
               │                              │
    ┌──────────▼────────────┐      ┌──────────▼────────────┐
    │     SAST Subsystem    │      │     SCA Subsystem     │
    └──────────┬────────────┘      └──────────┬────────────┘
               │                              │
     ┌─────────┴─────────┐          ┌─────────┴─────────┐
     │ JavaLexer         │          │ PomParser         │
     │ JavaAstParser     │          │ GradleParser      │
     │ CallGraph         │          │ MavenVersion      │
     │ TaintEngine       │          │ MavenCveCatalog   │
     │ RuleManager (12)  │          │ ScaEngine         │
     └─────────┬─────────┘          └─────────┬─────────┘
               │                              │
               └──────────────┬───────────────┘
                              │
               ┌──────────────▼───────────────┐
               │    Reporting & Telemetry     │
               │   (Console, JSON, SARIF, MD) │
               └──────────────────────────────┘
```

### 2.1. Lexical Stream Analysis (`JavaLexer`)
- **Location**: `src/core/java_lexer.mjs`
- **Responsibilities**:
  - Scans raw Java source files into a linear token stream.
  - Recognizes Java keywords, annotations (`@GetMapping`, `@RequestParam`), numeric separators (`1_000_000L`, `0xCAFEBABE`), unicode escape sequences (`\u0020`), and multiline text blocks (`"""..."""`).
  - Distinguishes operators, method references (`::`), and delimiter pairs.

### 2.2. Pratt Precedence AST Parser (`JavaAstParser`)
- **Location**: `src/core/java_ast_parser.mjs`
- **Responsibilities**:
  - Implements Vaughn Pratt's top-down operator precedence parsing algorithm for Java grammar.
  - Produces structured AST nodes for classes, interfaces, records, enums, methods, constructors, variables, annotations, and control structures.
  - Supports modern Java syntax including `record` declarations, `sealed`/`permits`, pattern matching `instanceof`, try-with-resources, and lambda expressions.
  - Maintains accurate source line and column numbers for all nodes.

### 2.3. Call Graph & Class Hierarchy (`CallGraph`)
- **Location**: `src/core/call_graph.mjs`
- **Responsibilities**:
  - Indexes classes, methods, and member declarations across parsed ASTs.
  - Maps caller-to-callee relationships and tracks call invocation chains.
  - Enables inter-method taint propagation and sink reachability analysis.

### 2.4. Inter-Procedural Taint Engine (`TaintEngine`)
- **Location**: `src/core/taint_engine.mjs`
- **Responsibilities**:
  - Scans method parameters for Spring MVC and Jakarta EE input sources.
  - Propagates taint across variable assignments, method return values, `StringBuilder` appends, and string concatenations.
  - Recognizes sanitizers and boundary checks (e.g. canonical path validation, safe integer parsing).
  - Feeds taint traces to the active security rules for sink evaluation.

### 2.5. Core Rule Suite (`RuleManager` & `src/rules/`)
- **Location**: `src/rules/rule_manager.mjs`
- **Responsibilities**:
  - Dispatches ASTs and taint contexts across 12 OWASP 2026 security rules.
  - Generates standardized findings with CWE references, severity levels, and remediation guidance.
  - Computes exact FIRST CVSS v3.1 base score vectors.

### 2.6. Dependency Vulnerability Auditor (`ScaEngine` & `src/sca/`)
- **Location**: `src/sca/sca_engine.mjs`
- **Responsibilities**:
  - Parses Maven `pom.xml` files with property interpolation and parent coordinate resolution.
  - Parses Gradle `build.gradle` (Groovy), `build.gradle.kts` (Kotlin), and `gradle.lockfile` manifests.
  - Evaluates coordinate versions using Maven release qualifier precedence.
  - Matches dependencies against curated high-severity Java CVEs (Log4Shell, Spring4Shell, Jackson, Fastjson, etc.).

---

## 3. Performance & Memory Guarantees

1. **Deterministic Execution**:
   - Zero JVM startup latency. Runs on Node.js in < 200ms for full repository checks.
2. **Memory Efficiency**:
   - Compact AST node structures without extraneous prototype inheritance overhead.
3. **Execution Isolation**:
   - Designed to run cleanly in zero-network environments and CI runners.
