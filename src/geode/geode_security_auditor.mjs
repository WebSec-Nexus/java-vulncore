// Role: Apache Geode & GemFire Distributed Lock Eviction & Cache Injection Auditor
// Flow: Inspect Java/Kotlin AST and Geode/GemFire properties -> detect raw OQL injection, unauthenticated JMX management consoles, missing in-transit TLS, and unconstrained distributed lock leases -> generate findings and reports
// Boundary: Pure ESM, zero external dependencies, standard Node.js native libraries (node:fs, node:path)
// Invariant: Exit code 0, no TODO/mock stubs, exhaustive detection covering Apache Geode 1.15+ and VMware GemFire

import fs from 'node:fs';
import path from 'node:path';
import { JavaParser } from '../core/java_ast_parser.mjs';
import { KotlinParser } from '../core/kotlin_parser.mjs';

export const GEODE_SECURITY_RULES = {
  OQL_INJECTION: {
    ruleId: 'GEODE-SEC-001',
    cwe: 'CWE-89',
    name: 'Raw OQL (Object Query Language) String Concatenation Injection',
    severity: 'CRITICAL',
    description: 'Detects Object Query Language (OQL) queries constructed via dynamic string concatenation or interpolation in QueryService.newQuery(), Region.query(), GemfireTemplate.query(), or Spring Data Geode @Query annotations without positional parameter binding ($1, $2), enabling arbitrary cache extraction, unauthorized data tampering, or full in-memory data exfiltration.'
  },
  UNAUTHENTICATED_JMX: {
    ruleId: 'GEODE-SEC-002',
    cwe: 'CWE-306',
    name: 'Unauthenticated Geode JMX Management Console Exposure',
    severity: 'HIGH',
    description: 'Detects Apache Geode / GemFire cluster locator or server configurations (properties or CacheFactory/ServerLauncher/LocatorLauncher) with JMX management enabled without SSL/TLS or security-manager authentication, allowing unauthenticated remote cluster administration, cache eviction, and JMX code execution.'
  },
  MISSING_TLS: {
    ruleId: 'GEODE-SEC-003',
    cwe: 'CWE-319',
    name: 'Missing In-Transit SSL/TLS Encryption Across Cluster Locators & Peers',
    severity: 'HIGH',
    description: 'Detects ssl-enabled-components=none or missing cluster/locator/server transport encryption, locators/cache-server configurations lacking ssl-enabled-components, deprecated ssl-protocols (SSLv3, TLSv1, TLSv1.0, TLSv1.1), or ClientCacheFactory/CacheFactory disabling SSL, leaving inter-node and client-server cache traffic vulnerable to eavesdropping and tampering.'
  },
  UNCONSTRAINED_LOCK_LEASE: {
    ruleId: 'GEODE-SEC-004',
    cwe: 'CWE-667',
    name: 'Unconstrained Distributed Lock Leasing Without Release Watchdog',
    severity: 'HIGH',
    description: 'Detects DistributedLockService.lock() or lockInterruptibly() invoked with indefinite timeout (-1) or missing explicit lease timeout parameter, or Region.getDistributedLock() acquired without a bounded tryLock(timeout, unit), creating distributed deadlock hazards if the lock holding node crashes or partitions.'
  }
};

const GEODE_PROP_CONSTANT_MAP = {
  JMX_MANAGER: 'jmx-manager',
  JMX_MANAGER_SSL_ENABLED: 'jmx-manager-ssl-enabled',
  SECURITY_MANAGER: 'security-manager',
  SECURITY_CLIENT_AUTHENTICATOR: 'security-client-authenticator',
  SECURITY_PEER_AUTHENTICATOR: 'security-peer-authenticator',
  SSL_ENABLED_COMPONENTS: 'ssl-enabled-components',
  SSL_PROTOCOLS: 'ssl-protocols',
  CLUSTER_SSL_ENABLED: 'cluster-ssl-enabled',
  SERVER_SSL_ENABLED: 'server-ssl-enabled',
  LOCATOR_SSL_ENABLED: 'locator-ssl-enabled',
  GATEWAY_SSL_ENABLED: 'gateway-ssl-enabled',
  HTTP_SERVICE_SSL_ENABLED: 'http-service-ssl-enabled',
  SSL_ENABLED: 'ssl-enabled'
};

const NON_GEODE_QUERY_RECEIVERS = new Set([
  'jdbctemplate', 'namedparameterjdbctemplate', 'mongotemplate', 'resttemplate',
  'redistemplate', 'cassandratemplate', 'elasticsearchtemplate', 'solrtemplate',
  'dslcontext', 'dsl', 'entitymanager', 'em', 'webclient', 'httpclient'
]);

const SSL_DISABLE_KEYS = new Set([
  'ssl-enabled', 'cluster-ssl-enabled', 'server-ssl-enabled',
  'locator-ssl-enabled', 'gateway-ssl-enabled'
]);

const SSL_DISABLE_SETTERS = new Set([
  'setsslenabled', 'setclustersslenabled', 'setserversslenabled',
  'setlocatorsslenabled', 'setpoolsslenabled'
]);

const DEPRECATED_SSL_PROTO_REGEX = /(?<![\w.])(sslv2(?:hello)?|sslv3|tlsv1(?:\.0|\.1)?)(?![.\d])/i;

function stripCommentsPreserveLines(source) {
  if (!source) return '';
  return source
    .replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, ' '))
    .replace(/(?<![:/])\/\/[^\n]*/g, '');
}

function getLineNumberFromIndex(text, index) {
  if (index <= 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

function extractStringLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal') {
    if (node.literalType === 'string') return String(node.value ?? '');
    if (!node.literalType && typeof node.value === 'string' && (!node.raw || node.raw.startsWith('"'))) {
      return node.value;
    }
    return null;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const left = extractStringLiteral(node.left);
    const right = extractStringLiteral(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

function extractValueLiteral(node) {
  const str = extractStringLiteral(node);
  if (str !== null) return str;
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal') {
    if (typeof node.value === 'boolean') return String(node.value);
    if (node.literalType === 'boolean') return String(node.value);
  }
  if (node.type === 'Identifier' && (node.name === 'true' || node.name === 'false')) {
    return node.name;
  }
  return null;
}

function extractNumericLiteral(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'UnaryExpression' && node.operator === '-' && node.argument) {
    const inner = extractNumericLiteral(node.argument);
    return inner !== null ? -inner : null;
  }
  if (node.type === 'Literal') {
    if (node.literalType === 'number' || typeof node.value === 'number' || (typeof node.raw === 'string' && /^\d+[lL]?$/.test(node.raw))) {
      const cleaned = String(node.raw ?? node.value).replace(/[lL]$/, '');
      const num = Number(cleaned);
      return Number.isNaN(num) ? null : num;
    }
  }
  if (node.type === 'Identifier' && /^-?\d+[lL]?$/.test(node.name)) {
    const num = Number(node.name.replace(/[lL]$/, ''));
    return Number.isNaN(num) ? null : num;
  }
  return null;
}

function isNegativeOneNode(node, numericVars) {
  const lit = extractNumericLiteral(node);
  if (lit === -1) return true;
  if (node && node.type === 'Identifier' && numericVars && numericVars.get(node.name) === -1) {
    return true;
  }
  return false;
}

function resolveGeodePropKey(node) {
  const lit = extractStringLiteral(node);
  if (lit !== null) return lit.trim().toLowerCase();
  if (!node || typeof node !== 'object') return null;
  let ident = null;
  if (node.type === 'Identifier') ident = node.name;
  else if (node.type === 'MemberSelect') ident = node.property;
  if (ident && GEODE_PROP_CONSTANT_MAP[ident]) {
    return GEODE_PROP_CONSTANT_MAP[ident];
  }
  return null;
}

function getReceiverChainNames(node) {
  const names = [];
  let cur = node;
  let guard = 0;
  while (cur && typeof cur === 'object' && guard++ < 32) {
    if (cur.type === 'Identifier' && cur.name) {
      names.push(cur.name);
      break;
    }
    if (cur.type === 'NewClass' && cur.className) {
      names.push(cur.className);
      break;
    }
    if (cur.type === 'MemberSelect') {
      if (cur.property) names.push(cur.property);
      cur = cur.object;
      continue;
    }
    if (cur.type === 'MethodInvocation') {
      if (cur.methodName) names.push(cur.methodName);
      cur = cur.object;
      continue;
    }
    break;
  }
  return names;
}

function getChainRootVariable(node) {
  let cur = node;
  let guard = 0;
  while (cur && typeof cur === 'object' && guard++ < 32) {
    if (cur.type === 'Identifier') return cur.name;
    if (cur.type === 'NewClass') return null;
    if (cur.type === 'MemberSelect') {
      if (cur.object?.type === 'Identifier' && cur.object.name === 'this') {
        return cur.property;
      }
      cur = cur.object;
      continue;
    }
    if (cur.type === 'MethodInvocation') {
      cur = cur.object;
      continue;
    }
    break;
  }
  return null;
}

function hasDynamicKotlinInterpolation(str) {
  if (!str) return false;
  if (/\$\{(?![0-9]+\})[^}]+\}/.test(str)) return true;
  if (/(?<!\\)\$[a-zA-Z_][a-zA-Z0-9_]*/.test(str)) return true;
  return false;
}

function isDynamicOqlExpression(node, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin) {
  if (!node || typeof node !== 'object') return false;

  if (node.type === 'Literal') {
    if (isKotlin && typeof node.value === 'string' && hasDynamicKotlinInterpolation(node.value)) {
      return true;
    }
    return false;
  }

  if (node.type === 'Identifier') {
    if (isKotlin && /^\d+$/.test(node.name)) return false;
    if (staticLiteralVars && staticLiteralVars.has(node.name)) return false;
    return Boolean(dynamicStringVars && dynamicStringVars.has(node.name));
  }

  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return (
      hasNonLiteralOqlPart(node.left, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin) ||
      hasNonLiteralOqlPart(node.right, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin)
    );
  }

  if (node.type === 'MethodInvocation') {
    const mName = node.methodName || node.name || '';
    const args = node.arguments || [];
    if (mName === 'concat') {
      const argDyn = args.some(a => hasNonLiteralOqlPart(a, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin));
      const objDyn = hasNonLiteralOqlPart(node.object, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin);
      return argDyn || objDyn;
    }
    if (mName === 'format' || mName === 'formatted') {
      return args.length >= 1;
    }
    if (mName === 'toString') {
      const rootVar = getChainRootVariable(node.object);
      if (rootVar && dynamicBuilderVars && dynamicBuilderVars.has(rootVar)) return true;
      const chainNames = getReceiverChainNames(node.object);
      if (chainNames.includes('append') && containsAppendWithNonLiteral(node.object, isKotlin)) return true;
    }
  }

  if (node.type === 'AssignmentExpression') {
    return isDynamicOqlExpression(node.right, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin);
  }

  return false;
}

function hasNonLiteralOqlPart(node, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin) {
  if (!node || typeof node !== 'object') return false;

  if (node.type === 'Literal') {
    if (isKotlin && typeof node.value === 'string' && hasDynamicKotlinInterpolation(node.value)) {
      return true;
    }
    return false;
  }

  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return (
      hasNonLiteralOqlPart(node.left, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin) ||
      hasNonLiteralOqlPart(node.right, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin)
    );
  }

  if (node.type === 'Identifier') {
    if (isKotlin && /^\d+$/.test(node.name)) return false;
    if (staticLiteralVars && staticLiteralVars.has(node.name)) return false;
    return true;
  }

  if (node.type === 'CastExpression' && node.expression) {
    return hasNonLiteralOqlPart(node.expression, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin);
  }

  return true;
}

function containsAppendWithNonLiteral(node, isKotlin) {
  let cur = node;
  let guard = 0;
  while (cur && typeof cur === 'object' && guard++ < 32) {
    if (cur.type === 'MethodInvocation' && cur.methodName === 'append') {
      const args = cur.arguments || [];
      if (args.some(a => hasNonLiteralOqlPart(a, null, null, null, isKotlin))) {
        return true;
      }
    }
    cur = cur.object;
  }
  return false;
}

function evaluateSslEnabledComponents(rawValue, isClientOnly = false) {
  const cleaned = (rawValue || '').trim().replace(/^['"]|['"]$/g, '').toLowerCase();
  if (!cleaned || cleaned === 'none') {
    return {
      vulnerable: true,
      reason: 'ssl-enabled-components is set to none or empty, disabling in-transit TLS.'
    };
  }
  const tokens = new Set(cleaned.split(',').map(s => s.trim()).filter(Boolean));
  if (tokens.has('all')) {
    return { vulnerable: false, reason: '' };
  }
  if (tokens.has('none')) {
    return {
      vulnerable: true,
      reason: 'ssl-enabled-components includes none, disabling in-transit TLS.'
    };
  }
  if (isClientOnly) {
    if (!tokens.has('locator') || !tokens.has('server')) {
      return {
        vulnerable: true,
        reason: 'ClientCacheFactory ssl-enabled-components omits locator or server transport encryption.'
      };
    }
    return { vulnerable: false, reason: '' };
  }
  if (!tokens.has('cluster') || !tokens.has('locator') || !tokens.has('server')) {
    return {
      vulnerable: true,
      reason: 'Geode cluster SSL configuration omits critical components (cluster, locator, or server).'
    };
  }
  return { vulnerable: false, reason: '' };
}

function findBalancedParenEnd(text, openIdx) {
  let depth = 0;
  let inString = false;
  let quoteChar = '';
  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (ch === '\\') {
        i++;
      } else if (ch === quoteChar) {
        inString = false;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = true;
      quoteChar = ch;
    } else if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function hasUnquotedConcatOrInterpolation(argText, isKotlin) {
  let inString = false;
  let quoteChar = '';
  let prevWasEscape = false;
  let nonStringBuf = '';
  for (let i = 0; i < argText.length; i++) {
    const ch = argText[i];
    if (inString) {
      if (prevWasEscape) {
        prevWasEscape = false;
        continue;
      }
      if (ch === '\\') {
        prevWasEscape = true;
        continue;
      }
      if (ch === quoteChar) {
        inString = false;
        continue;
      }
      if (isKotlin && quoteChar === '"' && ch === '$') {
        const rest = argText.slice(i + 1);
        if (/^\{(?![0-9]+\})[^}]+\}/.test(rest) || /^[a-zA-Z_][a-zA-Z0-9_]*/.test(rest)) {
          return true;
        }
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = true;
      quoteChar = ch;
      continue;
    }
    nonStringBuf += ch;
  }
  if (nonStringBuf.includes('+') && /[a-zA-Z_]/.test(nonStringBuf)) {
    return true;
  }
  if (/String\.format\s*\(|\.concat\s*\(|\.formatted\s*\(/i.test(argText)) {
    return true;
  }
  return false;
}

export class GeodeSecurityAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Static AST security audit for Apache Geode & GemFire
   */
  auditAst(ast, filename = 'GeodeCacheService.java', source = '') {
    const findings = [];
    if (!ast && !source) return findings;

    const lines = source ? source.split(/\r?\n/) : [];
    const cleanCode = stripCommentsPreserveLines(source);
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');

    const reportFinding = (rule, line = 1, col = 1, snippet = '', message = '', remediation = '') => {
      const safeLine = line >= 1 ? line : 1;
      if (findings.some(f => f.ruleId === rule.ruleId && f.line === safeLine)) {
        return;
      }
      findings.push({
        ruleId: rule.ruleId,
        cwe: rule.cwe,
        name: rule.name,
        severity: rule.severity,
        filename,
        line: safeLine,
        col,
        snippet: snippet || lines[safeLine - 1]?.trim() || '',
        message,
        remediation
      });
    };

    const hasGeodeFileContext = /\b(Region|QueryService|GemfireTemplate|GemFireCache|DistributedLockService|LockService|CacheFactory|ClientCacheFactory|ServerLauncher|LocatorLauncher|SelectResults|GemfireRepository|org\.apache\.geode|org\.springframework\.data\.gemfire)\b/.test(cleanCode) ||
      /FROM\s+\/[A-Za-z_]/i.test(cleanCode);

    const astVisitedCallLines = new Set();
    const astVisitedAnnLines = new Set();

    if (ast) {
      // Collect parent links and class-level metadata
      const parentMap = new WeakMap();
      const classDlsVars = new Set();
      const classGeodeVars = new Set();
      const classReentrantVars = new Set();
      const classFieldSecuritySetters = new Set();

      const indexTree = (node, parent = null) => {
        if (!node || typeof node !== 'object') return;
        if (parent) parentMap.set(node, parent);

        if (node.type === 'FieldDeclaration' || node.type === 'Parameter' || node.type === 'VariableDeclaration') {
          const typeStr = String(node.fieldType || node.varType || node.paramType || '');
          const name = node.name || '';
          if (name) {
            if (/DistributedLockService|LockService/i.test(typeStr) || /^(?:dls|lockService|distLockService|distributedLockService)$/i.test(name)) {
              classDlsVars.add(name);
            }
            if (/ReentrantLock|ReadWriteLock|StampedLock/i.test(typeStr)) {
              classReentrantVars.add(name);
            }
            if (/Region|GemfireTemplate|GemfireOperations|QueryService|CacheFactory|ClientCacheFactory|ServerLauncher|LocatorLauncher/i.test(typeStr)) {
              classGeodeVars.add(name);
            }
          }
        }

        if (node.type === 'MethodInvocation') {
          const mName = node.methodName || node.name || '';
          const args = node.arguments || [];
          const key = (mName === 'set' || mName === 'setProperty' || mName === 'put') && args.length >= 2
            ? resolveGeodePropKey(args[0])
            : null;
          const val = key && args.length >= 2 ? extractValueLiteral(args[1]) : null;
          if (
            (key && ['security-manager', 'security-client-authenticator', 'security-peer-authenticator'].includes(key) && val !== '' && val?.toLowerCase() !== 'none') ||
            mName === 'setSecurityManager'
          ) {
            const rootVar = getChainRootVariable(node.object) || '__class__';
            classFieldSecuritySetters.add(rootVar);
          }
        }

        for (const k of Object.keys(node)) {
          const v = node[k];
          if (Array.isArray(v)) {
            for (const item of v) {
              if (item && typeof item === 'object') indexTree(item, node);
            }
          } else if (v && typeof v === 'object') {
            indexTree(v, node);
          }
        }
      };
      indexTree(ast);

      const getTopChainNode = (node) => {
        let cur = node;
        let p = parentMap.get(cur);
        while (p && p.type === 'MethodInvocation' && p.object === cur) {
          cur = p;
          p = parentMap.get(cur);
        }
        return cur;
      };

      const collectChainCalls = (chainRoot) => {
        const calls = [];
        let cur = chainRoot;
        let guard = 0;
        while (cur && typeof cur === 'object' && guard++ < 64) {
          if (cur.type === 'MethodInvocation') {
            calls.push(cur);
            cur = cur.object;
          } else {
            break;
          }
        }
        return calls;
      };

      const analyzeScope = (scopeNode) => {
        const dynamicStringVars = new Set();
        const staticLiteralVars = new Set();
        const dynamicBuilderVars = new Set();
        const numericVars = new Map();
        const distLockVars = new Set();
        const localDlsVars = new Set(classDlsVars);
        const localGeodeVars = new Set(classGeodeVars);
        const localReentrantVars = new Set(classReentrantVars);

        const scopeCalls = [];
        const scopeAnnotations = [];

        const collectScopeData = (node) => {
          if (!node || typeof node !== 'object') return;

          if (node !== scopeNode && (node.type === 'MethodDeclaration' || node.type === 'FunctionDeclaration' || node.type === 'ConstructorDeclaration' || node.type === 'StaticInitializer')) {
            return;
          }

          if (Array.isArray(node.annotations)) {
            for (const ann of node.annotations) {
              scopeAnnotations.push({ ann, fallbackLine: node.line || 1 });
            }
          }

          if (node.type === 'Parameter' && node.name) {
            const pType = String(node.paramType || '');
            if (/DistributedLockService|LockService/i.test(pType) || /^(?:dls|lockService|distLockService|distributedLockService)$/i.test(node.name)) {
              localDlsVars.add(node.name);
            }
            if (/ReentrantLock|ReadWriteLock|StampedLock/i.test(pType)) {
              localReentrantVars.add(node.name);
            }
            if (/Region|GemfireTemplate|GemfireOperations|QueryService|CacheFactory|ClientCacheFactory|ServerLauncher|LocatorLauncher/i.test(pType)) {
              localGeodeVars.add(node.name);
            }
          }

          if (node.type === 'VariableDeclaration' || node.type === 'FieldDeclaration') {
            const varName = node.name;
            const varType = String(node.varType || node.fieldType || '');
            const init = node.initializer;
            if (varName) {
              if (/DistributedLockService|LockService/i.test(varType) || /^(?:dls|lockService|distLockService|distributedLockService)$/i.test(varName)) {
                localDlsVars.add(varName);
              }
              if (/ReentrantLock|ReadWriteLock|StampedLock/i.test(varType)) {
                localReentrantVars.add(varName);
              }
              if (/Region|GemfireTemplate|GemfireOperations|QueryService|CacheFactory|ClientCacheFactory|ServerLauncher|LocatorLauncher/i.test(varType)) {
                localGeodeVars.add(varName);
              }
              if (init) {
                const numVal = extractNumericLiteral(init);
                if (numVal !== null) {
                  numericVars.set(varName, numVal);
                }
                const initChain = getReceiverChainNames(init);
                if (initChain.includes('getDistributedLock')) {
                  distLockVars.add(varName);
                }
                if (initChain.includes('getServiceNamed') || initChain.includes('DistributedLockService')) {
                  localDlsVars.add(varName);
                }
                if (/StringBuilder|StringBuffer/.test(varType) || (init.type === 'NewClass' && /StringBuilder|StringBuffer/.test(init.className || ''))) {
                  if (init.arguments?.some(a => hasNonLiteralOqlPart(a, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin))) {
                    dynamicBuilderVars.add(varName);
                  }
                }
                if (isDynamicOqlExpression(init, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin)) {
                  dynamicStringVars.add(varName);
                  staticLiteralVars.delete(varName);
                } else if (extractStringLiteral(init) !== null) {
                  staticLiteralVars.add(varName);
                }
              }
            }
          }

          if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier') {
            const varName = node.left.name;
            if (node.operator === '+=') {
              if (hasNonLiteralOqlPart(node.right, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin)) {
                dynamicStringVars.add(varName);
                staticLiteralVars.delete(varName);
              }
            } else {
              const numVal = extractNumericLiteral(node.right);
              if (numVal !== null) numericVars.set(varName, numVal);
              if (isDynamicOqlExpression(node.right, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin)) {
                dynamicStringVars.add(varName);
                staticLiteralVars.delete(varName);
              }
            }
          }

          if (node.type === 'MethodInvocation') {
            scopeCalls.push(node);
            const mName = node.methodName || node.name || '';
            if (mName === 'append') {
              const rootVar = getChainRootVariable(node.object);
              if (rootVar && (node.arguments || []).some(a => hasNonLiteralOqlPart(a, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin))) {
                dynamicBuilderVars.add(rootVar);
              }
            }
          }

          for (const k of Object.keys(node)) {
            const v = node[k];
            if (Array.isArray(v)) {
              for (const item of v) {
                if (item && typeof item === 'object') collectScopeData(item);
              }
            } else if (v && typeof v === 'object') {
              collectScopeData(v);
            }
          }
        };

        collectScopeData(scopeNode);

        // 1. Check @Query annotations in this scope
        for (const { ann, fallbackLine } of scopeAnnotations) {
          const annName = typeof ann === 'string' ? ann : (ann.name || ann.typeName || '');
          if (annName === 'Query' || annName.endsWith('.Query')) {
            const annLine = ann.line || fallbackLine || 1;
            astVisitedAnnLines.add(annLine);
            const annSnippet = lines[annLine - 1]?.trim() || '@Query(...)';
            const annArgs = ann.arguments || [];
            let isVuln = false;
            for (const arg of annArgs) {
              if (arg && typeof arg === 'object' && arg.type) {
                if (isDynamicOqlExpression(arg, dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin)) {
                  isVuln = true;
                  break;
                }
              } else if (arg && typeof arg.value === 'string') {
                if (hasUnquotedConcatOrInterpolation(arg.value, isKotlin)) {
                  isVuln = true;
                  break;
                }
              }
            }
            if (isVuln) {
              reportFinding(
                GEODE_SECURITY_RULES.OQL_INJECTION,
                annLine,
                ann.col || 1,
                annSnippet,
                'Spring Data Geode @Query annotation constructs OQL query using string concatenation or interpolation.',
                'Use positional bind parameters ($1, $2) in @Query annotations instead of string concatenation.'
              );
            }
          }
        }

        // Pre-compute bounded tryLock and security-manager setters per receiver in scope
        const receiversWithSecurityMgr = new Set();
        const scopeHasAnySecurityMgr = classFieldSecuritySetters.size > 0;
        let scopeHasBoundedTryLock = false;
        const boundedTryLockReceivers = new Set();
        const flaggedDistLockAcquisitionsInScope = new Set();

        for (const call of scopeCalls) {
          const mName = call.methodName || call.name || '';
          const args = call.arguments || [];
          if (mName === 'setSecurityManager') {
            const rootVar = getChainRootVariable(call.object) || '__anon__';
            receiversWithSecurityMgr.add(rootVar);
          }
          if ((mName === 'set' || mName === 'setProperty' || mName === 'put') && args.length >= 2) {
            const propKey = resolveGeodePropKey(args[0]);
            const propVal = extractValueLiteral(args[1]);
            if (
              propKey &&
              ['security-manager', 'security-client-authenticator', 'security-peer-authenticator'].includes(propKey) &&
              propVal !== '' &&
              propVal?.toLowerCase() !== 'none'
            ) {
              const rootVar = getChainRootVariable(call.object) || '__anon__';
              receiversWithSecurityMgr.add(rootVar);
            }
          }
          if (mName === 'tryLock' && args.length >= 2 && !args.some(a => isNegativeOneNode(a, numericVars))) {
            scopeHasBoundedTryLock = true;
            const rootVar = getChainRootVariable(call.object);
            if (rootVar) boundedTryLockReceivers.add(rootVar);
          }
        }

        // 2. Inspect every MethodInvocation in scope
        for (const call of scopeCalls) {
          const mName = call.methodName || call.name || '';
          const args = call.arguments || [];
          const line = call.line || 1;
          const col = call.col || 1;
          astVisitedCallLines.add(line);
          if (args[0]?.line) astVisitedCallLines.add(args[0].line);
          const snippet = lines[line - 1]?.trim() || '';
          const receiverChain = getReceiverChainNames(call.object);
          const receiverVar = getChainRootVariable(call.object);

          // GEODE-SEC-001: OQL Injection in newQuery(), Region.query(), GemfireTemplate.query() / find()
          const isExplicitNonGeode = receiverChain.some(n => NON_GEODE_QUERY_RECEIVERS.has(n.toLowerCase()));
          if (!isExplicitNonGeode) {
            const isGeodeQueryMethod =
              mName === 'newQuery' ||
              (mName === 'query' && (
                hasGeodeFileContext ||
                receiverChain.some(n => localGeodeVars.has(n) || /region|gemfire|geode|cache|template|oql/i.test(n)) ||
                args.length === 1
              )) ||
              ((mName === 'find' || mName === 'findUnique') && receiverChain.some(n => /gemfiretemplate/i.test(n)));

            if (isGeodeQueryMethod && args.length >= 1) {
              if (isDynamicOqlExpression(args[0], dynamicStringVars, dynamicBuilderVars, staticLiteralVars, isKotlin)) {
                reportFinding(
                  GEODE_SECURITY_RULES.OQL_INJECTION,
                  line,
                  col,
                  snippet,
                  `Dynamic OQL query constructed via string concatenation in ${mName}(): ${snippet}.`,
                  'Use parameterized OQL queries with positional bind parameters (e.g. SELECT * FROM /Region WHERE id = $1) and pass parameters to query.execute(args).'
                );
              }
            }
          }

          // GEODE-SEC-002 & GEODE-SEC-003: CacheFactory / ClientCacheFactory / ServerLauncher / LocatorLauncher / Properties
          const isConfigSetter = mName === 'set' || mName === 'setProperty' || mName === 'put';
          if (isConfigSetter && args.length >= 2) {
            const propKey = resolveGeodePropKey(args[0]);
            const propVal = extractValueLiteral(args[1]);
            const isGeodeFactoryChain = receiverChain.some(n =>
              /CacheFactory|ClientCacheFactory|ServerLauncher|LocatorLauncher|Builder|Properties/i.test(n)
            ) || (receiverVar && localGeodeVars.has(receiverVar));

            if (propKey === 'jmx-manager' && propVal?.toLowerCase() === 'true') {
              // Check chain first, then receiver variable across scope, then class field
              const topChain = getTopChainNode(call);
              const chainCalls = collectChainCalls(topChain);
              const chainHasSecMgr = chainCalls.some(c => {
                const cm = c.methodName || c.name || '';
                const ca = c.arguments || [];
                if (cm === 'setSecurityManager') return true;
                if ((cm === 'set' || cm === 'setProperty' || cm === 'put') && ca.length >= 2) {
                  const ck = resolveGeodePropKey(ca[0]);
                  const cv = extractValueLiteral(ca[1]);
                  return ck && ['security-manager', 'security-client-authenticator', 'security-peer-authenticator'].includes(ck) && cv !== '' && cv?.toLowerCase() !== 'none';
                }
                return false;
              });

              const topChainParent = parentMap.get(topChain);
              const assignedChainVar = topChainParent?.type === 'VariableDeclaration'
                ? topChainParent.name
                : (topChainParent?.type === 'AssignmentExpression' && topChainParent.left?.type === 'Identifier' ? topChainParent.left.name : null);

              const varHasSecMgr = Boolean(
                (receiverVar && (receiversWithSecurityMgr.has(receiverVar) || classFieldSecuritySetters.has(receiverVar))) ||
                (assignedChainVar && (receiversWithSecurityMgr.has(assignedChainVar) || classFieldSecuritySetters.has(assignedChainVar)))
              );

              if (!chainHasSecMgr && !varHasSecMgr && (isGeodeFactoryChain || hasGeodeFileContext || propKey === 'jmx-manager')) {
                reportFinding(
                  GEODE_SECURITY_RULES.UNAUTHENTICATED_JMX,
                  line,
                  col,
                  snippet,
                  'Apache Geode JMX management console enabled in Java/Kotlin configuration without security-manager authentication.',
                  'Configure .set("security-manager", "<SecurityManagerClass>") and enforce jmx-manager-ssl-enabled=true.'
                );
              }
            }

            if (propKey === 'ssl-enabled-components' && propVal !== null) {
              const isClientOnly = receiverChain.some(n => /ClientCacheFactory/i.test(n));
              const evalRes = evaluateSslEnabledComponents(propVal, isClientOnly);
              if (evalRes.vulnerable) {
                reportFinding(
                  GEODE_SECURITY_RULES.MISSING_TLS,
                  line,
                  col,
                  snippet,
                  evalRes.reason,
                  'Set ssl-enabled-components=all (or include cluster, locator, and server) to enforce mutual TLS across cluster communications.'
                );
              }
            }

            if (propKey && SSL_DISABLE_KEYS.has(propKey) && propVal?.toLowerCase() === 'false') {
              reportFinding(
                GEODE_SECURITY_RULES.MISSING_TLS,
                line,
                col,
                snippet,
                `Geode TLS/SSL explicitly disabled via ${propKey}=false.`,
                'Enable TLS by configuring ssl-enabled-components=all and removing *-ssl-enabled=false overrides.'
              );
            }

            if (propKey === 'ssl-protocols' && propVal !== null && DEPRECATED_SSL_PROTO_REGEX.test(propVal)) {
              reportFinding(
                GEODE_SECURITY_RULES.MISSING_TLS,
                line,
                col,
                snippet,
                `Geode SSL configured with deprecated TLS/SSL protocol (${propVal}).`,
                'Configure ssl-protocols to TLSv1.3,TLSv1.2.'
              );
            }
          }

          // Direct boolean SSL setter calls e.g. setSslEnabled(false) / setPoolSslEnabled(false)
          if (SSL_DISABLE_SETTERS.has(mName.toLowerCase()) && args.length >= 1) {
            const val = extractValueLiteral(args[0]);
            if (val?.toLowerCase() === 'false') {
              reportFinding(
                GEODE_SECURITY_RULES.MISSING_TLS,
                line,
                col,
                snippet,
                `Geode SSL explicitly disabled via ${mName}(false).`,
                'Enable TLS encryption across all cluster and client pool communications.'
              );
            }
          }

          // GEODE-SEC-004: DistributedLockService.lock / lockInterruptibly & Region.getDistributedLock()
          if (mName === 'lock' || mName === 'lockInterruptibly' || mName === 'tryLock') {
            const isDistLockReceiver =
              (receiverVar && distLockVars.has(receiverVar)) ||
              receiverChain.includes('getDistributedLock');

            const isExplicitReentrant = receiverVar && localReentrantVars.has(receiverVar) && !isDistLockReceiver;
            if (!isExplicitReentrant) {
              if (isDistLockReceiver) {
                if (mName === 'lock' || mName === 'lockInterruptibly') {
                  flaggedDistLockAcquisitionsInScope.add(receiverVar || '__chained__');
                  reportFinding(
                    GEODE_SECURITY_RULES.UNCONSTRAINED_LOCK_LEASE,
                    line,
                    col,
                    snippet,
                    `Distributed lock acquired via ${mName}() without bounded timeout or lease watchdog.`,
                    'Use lock.tryLock(waitTime, TimeUnit.MILLISECONDS) or DistributedLockService.lock(name, waitTime, leaseTime) with finite bounds.'
                  );
                } else if (mName === 'tryLock') {
                  if (args.length === 0 || args.some(a => isNegativeOneNode(a, numericVars))) {
                    flaggedDistLockAcquisitionsInScope.add(receiverVar || '__chained__');
                    reportFinding(
                      GEODE_SECURITY_RULES.UNCONSTRAINED_LOCK_LEASE,
                      line,
                      col,
                      snippet,
                      'Distributed lock tryLock() invoked without a finite bounded timeout.',
                      'Pass explicit finite wait timeout and TimeUnit to tryLock(timeout, unit).'
                    );
                  }
                }
              } else if (mName === 'lock' || mName === 'lockInterruptibly') {
                const isDlsContext =
                  (receiverVar && localDlsVars.has(receiverVar)) ||
                  receiverChain.some(n => localDlsVars.has(n) || /DistributedLockService|LockService|dls|lockService/i.test(n)) ||
                  cleanCode.includes('DistributedLockService') ||
                  cleanCode.includes('LockService');

                if (isDlsContext) {
                  const hasNegOne = args.some(a => isNegativeOneNode(a, numericVars));
                  const missingLease = args.length < 3;
                  if (hasNegOne || missingLease) {
                    reportFinding(
                      GEODE_SECURITY_RULES.UNCONSTRAINED_LOCK_LEASE,
                      line,
                      col,
                      snippet,
                      `DistributedLockService.${mName} called with infinite wait/lease timeout (-1) or missing explicit lease timeout parameter.`,
                      'Always specify explicit finite wait timeout and lease timeout (e.g. dls.lock("key", 5000, 30000)) to prevent distributed cluster deadlocks.'
                    );
                  }
                }
              }
            }
          }
        }

        // Check unguarded getDistributedLock() calls in scope (not chained to bounded tryLock and no bounded tryLock on receiver)
        for (const call of scopeCalls) {
          const mName = call.methodName || call.name || '';
          if (mName !== 'getDistributedLock') continue;
          const topChain = getTopChainNode(call);
          const chainCalls = collectChainCalls(topChain);
          const hasChainedBoundedTryLock = chainCalls.some(c => {
            const cm = c.methodName || c.name || '';
            const ca = c.arguments || [];
            return cm === 'tryLock' && ca.length >= 2 && !ca.some(a => isNegativeOneNode(a, numericVars));
          });
          if (hasChainedBoundedTryLock) continue;

          // Check if assigned to a variable that already had lock()/tryLock() flagged or had bounded tryLock
          const parentNode = parentMap.get(topChain);
          const assignedVar =
            parentNode?.type === 'VariableDeclaration' ? parentNode.name :
            (parentNode?.type === 'AssignmentExpression' && parentNode.left?.type === 'Identifier' ? parentNode.left.name : null);

          if (assignedVar) {
            if (boundedTryLockReceivers.has(assignedVar) || flaggedDistLockAcquisitionsInScope.has(assignedVar)) {
              continue;
            }
          } else {
            if (flaggedDistLockAcquisitionsInScope.has('__chained__') || scopeHasBoundedTryLock) {
              continue;
            }
          }

          const line = call.line || 1;
          reportFinding(
            GEODE_SECURITY_RULES.UNCONSTRAINED_LOCK_LEASE,
            line,
            call.col || 1,
            lines[line - 1]?.trim() || 'getDistributedLock(...)',
            'Region.getDistributedLock() acquired without a bounded tryLock(timeout, unit) timeout guard.',
            'Enforce bounded lock acquisition using tryLock(waitTime, TimeUnit.MILLISECONDS) and always release in a finally block.'
          );
        }
      };

      // Walk AST for MethodDeclaration / FunctionDeclaration / ConstructorDeclaration / StaticInitializer scopes,
      // plus run a top-level fallback scope for any orphaned statements
      const scopeTypes = new Set(['MethodDeclaration', 'FunctionDeclaration', 'ConstructorDeclaration', 'StaticInitializer']);
      const visitedScopes = new Set();

      const walkForScopes = (node) => {
        if (!node || typeof node !== 'object') return;
        if (scopeTypes.has(node.type)) {
          visitedScopes.add(node);
          analyzeScope(node);
          // Also check nested scopes if any (e.g. anonymous classes)
          for (const k of Object.keys(node)) {
            const v = node[k];
            if (Array.isArray(v)) v.forEach(item => { if (item && typeof item === 'object') walkForScopes(item); });
            else if (v && typeof v === 'object') walkForScopes(v);
          }
          return;
        }
        for (const k of Object.keys(node)) {
          const v = node[k];
          if (Array.isArray(v)) v.forEach(item => { if (item && typeof item === 'object') walkForScopes(item); });
          else if (v && typeof v === 'object') walkForScopes(v);
        }
      };
      walkForScopes(ast);

      // Analyze top-level/class-level nodes outside method scopes (e.g. field initializers or class annotations)
      analyzeScope(ast);
    }

    // Fallback source scan for patterns missed due to parser recovery (e.g. complex Kotlin interfaces, parse failure, etc.)
    if (cleanCode) {
      // 1. Fallback OQL injection in .newQuery(...) / .query(...)
      const queryCallRegex = /(?:([a-zA-Z0-9_]+)\s*\.\s*)?(newQuery|query)\s*\(/g;
      let qMatch;
      while ((qMatch = queryCallRegex.exec(cleanCode)) !== null) {
        const line = getLineNumberFromIndex(cleanCode, qMatch.index);
        if (ast && astVisitedCallLines.has(line)) continue;
        const receiver = (qMatch[1] || '').toLowerCase();
        const mName = qMatch[2];
        if (mName === 'query' && NON_GEODE_QUERY_RECEIVERS.has(receiver)) continue;
        const openParen = qMatch.index + qMatch[0].length - 1;
        const closeParen = findBalancedParenEnd(cleanCode, openParen);
        if (closeParen < 0) continue;
        const argSlice = cleanCode.slice(openParen + 1, closeParen);
        if (mName === 'query' && !hasGeodeFileContext && !/region|gemfire|geode|cache|template|oql/i.test(receiver)) {
          if (!/FROM\s+\/[A-Za-z_]/i.test(argSlice) && !/WHERE\b/i.test(argSlice)) continue;
        }
        if (hasUnquotedConcatOrInterpolation(argSlice, isKotlin)) {
          reportFinding(
            GEODE_SECURITY_RULES.OQL_INJECTION,
            line,
            1,
            lines[line - 1]?.trim() || `${mName}(...)`,
            `Dynamic OQL query constructed via string concatenation in ${mName}().`,
            'Use parameterized OQL queries with positional bind parameters (e.g. $1, $2) and pass parameters to query.execute(args).'
          );
        }
      }

      // 2. Fallback @Query(...) annotation
      const annoRegex = /@(?:[a-zA-Z0-9_.]+\.)?Query\s*\(/g;
      let aMatch;
      while ((aMatch = annoRegex.exec(cleanCode)) !== null) {
        const line = getLineNumberFromIndex(cleanCode, aMatch.index);
        if (ast && astVisitedAnnLines.has(line)) continue;
        const openParen = aMatch.index + aMatch[0].length - 1;
        const closeParen = findBalancedParenEnd(cleanCode, openParen);
        if (closeParen < 0) continue;
        const argSlice = cleanCode.slice(openParen + 1, closeParen);
        if (hasUnquotedConcatOrInterpolation(argSlice, isKotlin)) {
          reportFinding(
            GEODE_SECURITY_RULES.OQL_INJECTION,
            line,
            1,
            lines[line - 1]?.trim() || '@Query(...)',
            'Spring Data Geode @Query annotation constructs OQL query using string concatenation.',
            'Use positional bind parameters ($1, $2) in @Query annotations instead of string concatenation.'
          );
        }
      }

      // 3. Fallback CacheFactory/ServerLauncher/LocatorLauncher jmx-manager and ssl-enabled-components (for unparsed/skipped blocks)
      const fileHasSecMgr =
        cleanCode.includes('"security-manager"') ||
        cleanCode.includes('SECURITY_MANAGER') ||
        cleanCode.includes('setSecurityManager') ||
        cleanCode.includes('"security-client-authenticator"') ||
        cleanCode.includes('"security-peer-authenticator"');

      const setJmxRegex = /\.(?:set|setProperty|put)\s*\(\s*"jmx-manager"\s*,\s*"true"\s*\)/gi;
      let jmxMatch;
      while ((jmxMatch = setJmxRegex.exec(cleanCode)) !== null) {
        const line = getLineNumberFromIndex(cleanCode, jmxMatch.index);
        if (ast && astVisitedCallLines.has(line)) continue;
        if (!fileHasSecMgr) {
          reportFinding(
            GEODE_SECURITY_RULES.UNAUTHENTICATED_JMX,
            line,
            1,
            lines[line - 1]?.trim() || jmxMatch[0],
            'Apache Geode JMX management console enabled without security-manager authentication.',
            'Configure .set("security-manager", "<SecurityManagerClass>") and enforce jmx-manager-ssl-enabled=true.'
          );
        }
      }

      const setSslCompRegex = /\.(?:set|setProperty|put)\s*\(\s*"ssl-enabled-components"\s*,\s*"([^"]*)"\s*\)/gi;
      let sslCompMatch;
      while ((sslCompMatch = setSslCompRegex.exec(cleanCode)) !== null) {
        const line = getLineNumberFromIndex(cleanCode, sslCompMatch.index);
        if (ast && astVisitedCallLines.has(line)) continue;
        const val = sslCompMatch[1];
        const isClientOnly = /ClientCacheFactory/.test(cleanCode) && !/\bCacheFactory\b/.test(cleanCode);
        const evalRes = evaluateSslEnabledComponents(val, isClientOnly);
        if (evalRes.vulnerable) {
          reportFinding(
            GEODE_SECURITY_RULES.MISSING_TLS,
            line,
            1,
            lines[line - 1]?.trim() || sslCompMatch[0],
            evalRes.reason,
            'Set ssl-enabled-components=all to enforce mutual TLS across cluster communications.'
          );
        }
      }

      const dlsLockRegex = /\b(?:dls|lockService|distLockService)\s*\.\s*(lock|lockInterruptibly)\s*\(([^)]*)\)/g;
      let lockMatch;
      while ((lockMatch = dlsLockRegex.exec(cleanCode)) !== null) {
        const line = getLineNumberFromIndex(cleanCode, lockMatch.index);
        if (ast && astVisitedCallLines.has(line)) continue;
        const argsStr = lockMatch[2].trim();
        const argParts = argsStr ? argsStr.split(',') : [];
        if (argParts.length < 3 || argParts.some(p => p.trim() === '-1' || p.trim() === '-1L')) {
          reportFinding(
            GEODE_SECURITY_RULES.UNCONSTRAINED_LOCK_LEASE,
            line,
            1,
            lines[line - 1]?.trim() || lockMatch[0],
            `DistributedLockService.${lockMatch[1]} called with infinite timeout (-1) or missing explicit lease timeout parameter.`,
            'Always specify explicit finite wait timeout and lease timeout (e.g. dls.lock("key", 5000, 30000)).'
          );
        }
      }
    }

    return findings;
  }

  /**
   * Direct source audit for Java and Kotlin
   */
  auditSource(source, filename = 'GeodeCacheService.java') {
    const isKotlin = filename.endsWith('.kt') || filename.endsWith('.kts');
    try {
      const ast = isKotlin ? KotlinParser.parse(source, filename) : JavaParser.parse(source, filename);
      return this.auditAst(ast, filename, source);
    } catch {
      return this.auditAst(null, filename, source);
    }
  }

  /**
   * Audit configuration files (gemfire.properties, geode.properties, cache.xml, application.yml)
   */
  auditConfigFile(filePath) {
    const findings = [];
    if (!fs.existsSync(filePath)) return findings;

    const content = fs.readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const relPath = path.basename(filePath);
    const ext = path.extname(filePath).toLowerCase();

    let jmxEnabled = false;
    let jmxLine = 1;
    let jmxSnippet = 'jmx-manager=true';

    let jmxSslEnabled = false;
    let jmxSslExplicitlyFalse = false;
    let hasSecurityManager = false;

    let hasSslEnabledComponents = false;
    let sslComponents = '';
    let sslComponentsLine = 1;
    let sslComponentsSnippet = '';

    let sslProtocols = '';
    let sslProtocolsLine = 1;
    let sslProtocolsSnippet = '';

    let hasLocatorsOrCacheServer = false;
    let topologyLine = 1;
    let topologySnippet = '';

    const disabledSslLines = [];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

      if (ext === '.xml' || trimmed.startsWith('<')) {
        if (/<cache-server\b/i.test(trimmed)) {
          hasLocatorsOrCacheServer = true;
          topologyLine = lineNum;
          topologySnippet = trimmed;
        }
        const xmlPropMatch = trimmed.match(/name\s*=\s*["']([^"']+)["'][^>]*value\s*=\s*["']([^"']*)["']/i);
        if (xmlPropMatch) {
          const xKey = xmlPropMatch[1].trim().toLowerCase();
          const xVal = xmlPropMatch[2].trim();
          if (xKey === 'jmx-manager') {
            jmxEnabled = xVal.toLowerCase() === 'true';
            jmxLine = lineNum;
            jmxSnippet = trimmed;
          } else if (xKey === 'jmx-manager-ssl-enabled') {
            jmxSslEnabled = xVal.toLowerCase() === 'true';
            jmxSslExplicitlyFalse = xVal.toLowerCase() === 'false';
          } else if (xKey === 'security-manager' && xVal && !['none', 'null', 'false'].includes(xVal.toLowerCase())) {
            hasSecurityManager = true;
          } else if (xKey === 'ssl-enabled-components') {
            hasSslEnabledComponents = true;
            sslComponents = xVal;
            sslComponentsLine = lineNum;
            sslComponentsSnippet = trimmed;
          } else if (xKey === 'ssl-protocols') {
            sslProtocols = xVal;
            sslProtocolsLine = lineNum;
            sslProtocolsSnippet = trimmed;
          } else if (xKey === 'locators' || xKey.startsWith('cache-server')) {
            hasLocatorsOrCacheServer = true;
            topologyLine = lineNum;
            topologySnippet = trimmed;
          }
        }
        continue;
      }

      // GEODE-SEC-002: JMX manager checks
      const jmxMatch = trimmed.match(/^(?:[\w.-]*\.)?jmx-manager\s*[:=]\s*(true|false)\b/i);
      if (jmxMatch) {
        jmxEnabled = jmxMatch[1].toLowerCase() === 'true';
        jmxLine = lineNum;
        jmxSnippet = trimmed;
      }

      const jmxSslMatch = trimmed.match(/^(?:[\w.-]*\.)?jmx-manager-ssl-enabled\s*[:=]\s*(true|false)\b/i);
      if (jmxSslMatch) {
        if (jmxSslMatch[1].toLowerCase() === 'true') {
          jmxSslEnabled = true;
          jmxSslExplicitlyFalse = false;
        } else {
          jmxSslEnabled = false;
          jmxSslExplicitlyFalse = true;
        }
      }

      const secMgrMatch = trimmed.match(/^(?:[\w.-]*\.)?security-manager\s*[:=]\s*([^\r\n#]*)/i);
      if (secMgrMatch) {
        const val = secMgrMatch[1].trim().replace(/^['"]|['"]$/g, '');
        if (val && !['none', 'null', 'false'].includes(val.toLowerCase())) {
          hasSecurityManager = true;
        }
      }

      // GEODE-SEC-003: SSL components, protocols, disabled SSL booleans, and cluster topology (locators / cache-server)
      const compMatch = trimmed.match(/^(?:[\w.-]*\.)?ssl-enabled-components\s*[:=]\s*([^\r\n#]*)/i);
      if (compMatch) {
        hasSslEnabledComponents = true;
        sslComponents = compMatch[1].trim().replace(/^['"]|['"]$/g, '');
        sslComponentsLine = lineNum;
        sslComponentsSnippet = trimmed;
      }

      const protoMatch = trimmed.match(/^(?:[\w.-]*\.)?ssl-protocols\s*[:=]\s*([^\r\n#]*)/i);
      if (protoMatch) {
        sslProtocols = protoMatch[1].trim().replace(/^['"]|['"]$/g, '');
        sslProtocolsLine = lineNum;
        sslProtocolsSnippet = trimmed;
      }

      const sslDisabledMatch = trimmed.match(/^(?:[\w.-]*\.)?(ssl-enabled|cluster-ssl-enabled|server-ssl-enabled|locator-ssl-enabled|gateway-ssl-enabled)\s*[:=]\s*false\b/i);
      if (sslDisabledMatch) {
        disabledSslLines.push({ lineNum, snippet: trimmed, key: sslDisabledMatch[1] });
      }

      if (/^(?:[\w.-]*\.)?locators\s*[:=]/i.test(trimmed) || /^(?:[\w.-]*\.)?cache-server(?:[.-][\w-]+)?\s*[:=]/i.test(trimmed)) {
        hasLocatorsOrCacheServer = true;
        topologyLine = lineNum;
        topologySnippet = trimmed;
      }
    }

    // Evaluate GEODE-SEC-002
    const compSet = new Set(sslComponents.toLowerCase().split(',').map(s => s.trim()).filter(Boolean));
    const jmxTlsProtected = jmxSslEnabled || (!jmxSslExplicitlyFalse && (compSet.has('all') || compSet.has('jmx')));
    if (jmxEnabled && (!jmxTlsProtected || !hasSecurityManager)) {
      findings.push({
        ruleId: GEODE_SECURITY_RULES.UNAUTHENTICATED_JMX.ruleId,
        cwe: GEODE_SECURITY_RULES.UNAUTHENTICATED_JMX.cwe,
        name: GEODE_SECURITY_RULES.UNAUTHENTICATED_JMX.name,
        severity: GEODE_SECURITY_RULES.UNAUTHENTICATED_JMX.severity,
        filename: relPath,
        line: jmxLine,
        col: 1,
        snippet: jmxSnippet,
        message: 'Geode JMX management console enabled without SSL or security-manager authentication.',
        remediation: 'Configure jmx-manager-ssl-enabled=true and specify an enterprise security-manager in geode.properties.'
      });
    }

    // Evaluate GEODE-SEC-003: ssl-enabled-components
    if (hasSslEnabledComponents) {
      const evalRes = evaluateSslEnabledComponents(sslComponents, false);
      if (evalRes.vulnerable) {
        findings.push({
          ruleId: GEODE_SECURITY_RULES.MISSING_TLS.ruleId,
          cwe: GEODE_SECURITY_RULES.MISSING_TLS.cwe,
          name: GEODE_SECURITY_RULES.MISSING_TLS.name,
          severity: GEODE_SECURITY_RULES.MISSING_TLS.severity,
          filename: relPath,
          line: sslComponentsLine,
          col: 1,
          snippet: sslComponentsSnippet || `ssl-enabled-components=${sslComponents}`,
          message: evalRes.reason,
          remediation: 'Set ssl-enabled-components=all to enforce mutual TLS across all cluster communications.'
        });
      }
    } else if (hasLocatorsOrCacheServer) {
      findings.push({
        ruleId: GEODE_SECURITY_RULES.MISSING_TLS.ruleId,
        cwe: GEODE_SECURITY_RULES.MISSING_TLS.cwe,
        name: GEODE_SECURITY_RULES.MISSING_TLS.name,
        severity: GEODE_SECURITY_RULES.MISSING_TLS.severity,
        filename: relPath,
        line: topologyLine,
        col: 1,
        snippet: topologySnippet,
        message: 'Geode cluster configures locators or cache-server without ssl-enabled-components in-transit encryption.',
        remediation: 'Set ssl-enabled-components=all and ssl-protocols=TLSv1.3,TLSv1.2 in geode.properties.'
      });
    }

    for (const item of disabledSslLines) {
      findings.push({
        ruleId: GEODE_SECURITY_RULES.MISSING_TLS.ruleId,
        cwe: GEODE_SECURITY_RULES.MISSING_TLS.cwe,
        name: GEODE_SECURITY_RULES.MISSING_TLS.name,
        severity: GEODE_SECURITY_RULES.MISSING_TLS.severity,
        filename: relPath,
        line: item.lineNum,
        col: 1,
        snippet: item.snippet,
        message: `Geode in-transit SSL/TLS disabled via ${item.key}=false.`,
        remediation: 'Remove *-ssl-enabled=false and configure ssl-enabled-components=all.'
      });
    }

    if (sslProtocols && DEPRECATED_SSL_PROTO_REGEX.test(sslProtocols)) {
      findings.push({
        ruleId: GEODE_SECURITY_RULES.MISSING_TLS.ruleId,
        cwe: GEODE_SECURITY_RULES.MISSING_TLS.cwe,
        name: GEODE_SECURITY_RULES.MISSING_TLS.name,
        severity: GEODE_SECURITY_RULES.MISSING_TLS.severity,
        filename: relPath,
        line: sslProtocolsLine,
        col: 1,
        snippet: sslProtocolsSnippet || `ssl-protocols=${sslProtocols}`,
        message: 'Geode cluster SSL configured with deprecated TLS protocol (TLSv1.0/TLSv1.1 or SSLv3).',
        remediation: 'Configure ssl-protocols=TLSv1.3,TLSv1.2 in geode.properties.'
      });
    }

    return findings;
  }

  /**
   * Audit an individual file from disk
   */
  auditFile(filePath) {
    if (!fs.existsSync(filePath)) return [];
    const ext = path.extname(filePath).toLowerCase();
    if (ext === '.java' || ext === '.kt' || ext === '.kts') {
      const src = fs.readFileSync(filePath, 'utf8');
      return this.auditSource(src, path.basename(filePath));
    }
    if (ext === '.properties' || ext === '.xml' || ext === '.conf' || ext === '.yml' || ext === '.yaml') {
      return this.auditConfigFile(filePath);
    }
    return [];
  }

  /**
   * Export structured JSON and Markdown reports
   */
  exportGeodeReport(findings, outputPath, format = 'json') {
    const safeFindings = Array.isArray(findings) ? findings : [];
    const counts = {
      totalFindings: safeFindings.length,
      critical: safeFindings.filter(f => f.severity === 'CRITICAL').length,
      high: safeFindings.filter(f => f.severity === 'HIGH').length,
      medium: safeFindings.filter(f => f.severity === 'MEDIUM').length,
      low: safeFindings.filter(f => f.severity === 'LOW').length
    };

    const report = {
      subsystem: 'geode-security-auditor',
      version: '3.10.0',
      timestamp: new Date().toISOString(),
      ...counts,
      summary: { ...counts },
      findings: safeFindings
    };

    const hasOutputPath = typeof outputPath === 'string' && outputPath.trim().length > 0;
    const normalizedFormat = typeof format === 'string' ? format.trim().toLowerCase() : 'json';
    const isJson = hasOutputPath
      ? (outputPath.toLowerCase().endsWith('.json') || (normalizedFormat === 'json' && !outputPath.toLowerCase().endsWith('.md')))
      : normalizedFormat !== 'markdown' && normalizedFormat !== 'md';

    let content;
    if (isJson) {
      content = JSON.stringify(report, null, 2);
    } else {
      let md = `# Apache Geode & GemFire Security Audit Report\n\n`;
      md += `**Subsystem**: ${report.subsystem} v${report.version}\n`;
      md += `**Generated**: ${report.timestamp}\n\n`;
      md += `## Executive Summary\n\n`;
      md += `- **Total Findings**: ${report.summary.totalFindings}\n`;
      md += `- **Critical**: ${report.summary.critical}\n`;
      md += `- **High**: ${report.summary.high}\n`;
      md += `- **Medium**: ${report.summary.medium}\n`;
      md += `- **Low**: ${report.summary.low}\n\n`;

      md += `## Detailed Findings\n\n`;
      if (safeFindings.length === 0) {
        md += `*No Geode or GemFire vulnerabilities detected.*\n`;
      } else {
        for (const f of safeFindings) {
          const lang = f.filename?.endsWith('.kt') || f.filename?.endsWith('.kts')
            ? 'kotlin'
            : (f.filename?.endsWith('.properties') ? 'properties' : 'java');
          md += `### [${f.severity}] ${f.ruleId}: ${f.name}\n\n`;
          md += `- **File**: \`${f.filename}:${f.line}\`\n`;
          md += `- **CWE**: ${f.cwe}\n`;
          md += `- **Message**: ${f.message}\n`;
          md += `- **Code Snippet**:\n\`\`\`${lang}\n${f.snippet}\n\`\`\`\n`;
          md += `- **Remediation**: ${f.remediation}\n\n`;
        }
      }
      content = md;
    }

    if (hasOutputPath) {
      const dir = path.dirname(outputPath);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(outputPath, content, 'utf8');
    }

    return content;
  }
}
