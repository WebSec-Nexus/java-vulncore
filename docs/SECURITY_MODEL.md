# Formal Security Model & Java Taint Calculus: java-vulncore

**Classification**: High-Assurance Static Data Flow Analysis  
**Specification Version**: 1.0.0

---

## 1. Formal Mathematical Taint Lattice

Data flow analysis in `java-vulncore` models program state as a bounded lattice $\langle \mathcal{L}, \sqsubseteq, \sqcup, \sqcap, \bot, \top \rangle$:

- $\bot$ (Bottom): Untainted data (literals, internal mathematical computations, constants).
- $\mathcal{T}(s, \pi, \Sigma)$: Tainted data originating from Java source $s \in \mathcal{S}$ at source line $\pi \in \mathbb{N}$, propagating through variable chain $\pi$, subjected to a set of sanitizers $\Sigma \subseteq \mathcal{Z}$.
- $\top$ (Top): Undefined or contradictory taint state.

---

## 2. Source-Sink-Sanitizer Calculus

### 2.1. Untrusted Java Input Sources ($\mathcal{S}$)
Any parameter or value originating from untrusted web or external inputs:
- Spring MVC Annotations: `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`.
- Jakarta / Java EE Servlet APIs: `HttpServletRequest.getParameter()`, `getHeader()`, `getInputStream()`, `getReader()`, `getCookies()`.

### 2.2. Dangerous Java Sinks ($\mathcal{K}$)
JVM runtime execution, data access, or reflection points capable of code execution or data compromise:
- JNDI Lookup: `InitialContext.lookup()`, `DirContext.search()`.
- Deserialization: `ObjectInputStream.readObject()`, Jackson polymorphic typing, Fastjson `autoType`.
- Command Execution: `Runtime.getRuntime().exec()`, `ProcessBuilder.command()`.
- SQL Execution: `Statement.executeQuery()`, `JdbcTemplate.query()`, `EntityManager.createQuery()`.
- Expression Evaluation: `SpelExpressionParser.parseExpression()`, OGNL `Ognl.getValue()`.
- Network Sinks: `URL.openStream()`, `HttpURLConnection.connect()`, `HttpClient.send()`, `RestTemplate.getForObject()`.
- Filesystem Sinks: `new File()`, `new FileInputStream()`, `ZipEntry.getName()` target paths.
- XML Parsers: `DocumentBuilderFactory.newDocumentBuilder()`, `SAXParserFactory.newSAXParser()`.

### 2.3. Java Sanitizers and Neutralizers ($\mathcal{Z}$)
Verified transformations neutralizing specific vulnerability classes:
- Path Traversal: Boundary assertions utilizing `getCanonicalPath()`, `toRealPath()`, `normalize()` combined with `startsWith()`.
- Command / SQL: Parameterized calls (`PreparedStatement`, process argument lists without shell wrappers).
- Numeric Conversions: `Integer.parseInt()`, `Long.parseLong()`, `Double.parseDouble()`.
- XML Protection: Feature flags disabling external DTDs (`disallow-doctype-decl`, `external-general-entities`).

---

## 3. Propagation Invariants

1. **Assignment Propagation**:
   $$\text{Type } v = e \implies \tau(v) = \tau(e)$$

2. **Method Return Propagation**:
   $$\text{return } e \implies \tau(\text{method}) = \tau(e)$$

3. **StringBuilder & Concatenation Propagation**:
   $$\tau(sb.\text{append}(e)) \implies \tau(sb) = \tau(sb) \sqcup \tau(e)$$
   $$\tau(e_1 + e_2) = \tau(e_1) \sqcup \tau(e_2)$$

4. **Sanitizer Application**:
   $$\tau(f(e)) = \begin{cases} \tau(e) \setminus \{\kappa\} & \text{if } f \in \mathcal{Z}_\kappa \\ \tau(e) & \text{otherwise} \end{cases}$$

---

## 4. False-Positive Elimination Strategy

To achieve a 0% false-positive rate on sanitized codebases (`tests/fixtures/safe/`):
1. **Sanitization Recognition**: When a variable is verified by a canonicalization boundary check, the taint engine neutralizes the traversal taint.
2. **Context-Aware Evaluator Checking**: Expression evaluation using `SimpleEvaluationContext` in Spring SpEL is recognized as safe and excluded from reporting.
3. **Prepared Statement Parameter Binding**: SQL queries executed via parameterized `PreparedStatement` or placeholder bindings are verified safe.
