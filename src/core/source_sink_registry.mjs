// Role: Java / Spring / Jakarta Source, Sink & Sanitizer Knowledge Base
// Flow: Pre-defined catalogs of untrusted input sources, high-severity execution sinks, and verified sanitizers

export const JavaSources = {
  // Spring MVC, Quarkus RESTEasy Reactive, JAX-RS, and Micronaut parameter annotations
  ANNOTATIONS: new Set([
    // Spring MVC
    'RequestParam',
    'PathVariable',
    'RequestBody',
    'RequestHeader',
    'CookieValue',
    'ModelAttribute',
    'RequestPart',

    // Quarkus RESTEasy Reactive
    'RestQuery',
    'RestPath',
    'RestHeader',
    'RestMatrix',
    'RestCookie',
    'RestForm',

    // Jakarta REST / JAX-RS
    'QueryParam',
    'PathParam',
    'HeaderParam',
    'CookieParam',
    'FormParam',
    'MatrixParam',

    // Micronaut HTTP
    'QueryValue',
    'Header',
    'CookieValue',
    'Body',
    'Part',
    'RequestAttribute'
  ]),

  // Servlet API methods
  SERVLET_REQUEST_METHODS: new Set([
    'getParameter',
    'getParameterValues',
    'getParameterMap',
    'getParameterNames',
    'getHeader',
    'getHeaders',
    'getHeaderNames',
    'getQueryString',
    'getInputStream',
    'getReader',
    'getCookies',
    'getPathInfo',
    'getRequestURI',
    'getRequestURL'
  ]),

  // Standard input / CLI
  STDIN_CALLS: new Set([
    'readLine',
    'read',
    'next',
    'nextLine',
    'readAllBytes',
    'readString'
  ])
};

export const JavaSinks = {
  // JAVA-SEC-001: JNDI & Log4Shell
  JNDI: [
    { targetClass: ['InitialContext', 'Context', 'DirContext'], method: 'lookup' },
    { targetClass: ['InitialDirContext'], method: 'search' },
    { targetClass: ['Logger', 'Log'], method: ['info', 'warn', 'error', 'debug', 'trace', 'fatal'], jndiPattern: true }
  ],

  // JAVA-SEC-002: Insecure Deserialization
  DESERIALIZATION: [
    { targetClass: ['ObjectInputStream', 'ObjectInput'], method: ['readObject', 'readUnshared'] },
    { targetClass: ['XMLDecoder'], method: 'readObject' },
    { targetClass: ['ObjectMapper'], method: ['enableDefaultTyping', 'activateDefaultTyping'] },
    { targetClass: ['JSON'], method: ['parseObject', 'parse'] }, // Fastjson
    { targetClass: ['Yaml'], method: 'load' } // SnakeYAML
  ],

  // JAVA-SEC-003: Command Injection
  COMMAND_EXEC: [
    { targetClass: ['Runtime'], method: 'exec' },
    { targetClass: ['ProcessBuilder'], method: ['command', 'start'], isConstructor: true }
  ],

  // JAVA-SEC-004: SQL Injection
  SQL_EXEC: [
    { targetClass: ['Statement'], method: ['executeQuery', 'executeUpdate', 'execute', 'addBatch'] },
    { targetClass: ['JdbcTemplate'], method: ['query', 'queryForObject', 'queryForList', 'update', 'execute', 'batchUpdate'] },
    { targetClass: ['EntityManager', 'Session'], method: ['createQuery', 'createNativeQuery'] }
  ],

  // JAVA-SEC-005: SpEL & OGNL Injection
  EXPRESSION_EVAL: [
    { targetClass: ['SpelExpressionParser', 'ExpressionParser'], method: 'parseExpression' },
    { targetClass: ['Ognl', 'OgnlUtil'], method: 'getValue' },
    { targetClass: ['MvelUtils', 'MVEL'], method: 'eval' }
  ],

  // JAVA-SEC-006: SSRF
  HTTP_REQUEST: [
    { targetClass: ['URL'], method: ['openConnection', 'openStream'], isConstructor: true },
    { targetClass: ['HttpClient'], method: 'send' },
    { targetClass: ['RestTemplate'], method: ['getForObject', 'getForEntity', 'postForObject', 'postForEntity', 'exchange', 'execute'] },
    { targetClass: ['WebClient'], method: ['create', 'uri'] }
  ],

  // JAVA-SEC-007: Path Traversal & Zip Slip
  FILE_IO: [
    { targetClass: ['File', 'FileInputStream', 'FileOutputStream', 'FileReader', 'FileWriter', 'RandomAccessFile'], isConstructor: true },
    { targetClass: ['Paths'], method: 'get' },
    { targetClass: ['Path'], method: ['of', 'resolve'] },
    { targetClass: ['Files'], method: ['readAllBytes', 'readString', 'lines', 'newInputStream', 'newOutputStream', 'copy', 'write'] }
  ],

  // JAVA-SEC-008: XXE
  XML_PARSER: [
    { targetClass: ['DocumentBuilder'], method: 'parse' },
    { targetClass: ['SAXParser'], method: 'parse' },
    { targetClass: ['XMLReader'], method: 'parse' },
    { targetClass: ['XMLInputFactory'], method: ['createXMLStreamReader', 'createXMLEventReader'] },
    { targetClass: ['Transformer'], method: 'transform' }
  ],

  // JAVA-SEC-012: Open Redirection
  OPEN_REDIRECT: [
    { targetClass: ['HttpServletResponse'], method: 'sendRedirect' },
    { targetClass: ['RedirectView'], isConstructor: true }
  ]
};

export const JavaSanitizers = {
  SQL: new Set([
    'prepareStatement',
    'PreparedStatement',
    'setParameter',
    'setString',
    'setInt',
    'setLong'
  ]),

  PATH: new Set([
    'getCanonicalPath',
    'getCanonicalFile',
    'normalize',
    'toRealPath'
  ]),

  XXE_SAFE_FEATURES: new Set([
    'http://apache.org/xml/features/disallow-doctype-decl',
    'http://xml.org/sax/features/external-general-entities',
    'http://xml.org/sax/features/external-parameter-entities',
    'http://apache.org/xml/features/nonvalidating/load-external-dtd',
    'ACCESS_EXTERNAL_DTD',
    'ACCESS_EXTERNAL_SCHEMA',
    'IS_SUPPORTING_EXTERNAL_ENTITIES',
    'SUPPORT_DTD'
  ]),

  URL_VALIDATION: new Set([
    'isValidUrl',
    'isAllowedHost',
    'validateUrl',
    'whitelist',
    'contains',
    'equals',
    'startsWith'
  ])
};
