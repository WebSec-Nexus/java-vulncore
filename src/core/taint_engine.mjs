// Role: Java Inter-Procedural & Intra-Procedural Taint Tracking Engine
// Flow: AST -> Source identification -> Data-flow graph propagation -> Sink reachability analysis -> Sanitization check
// Boundary: Pure JavaScript ESM, zero external dependencies

import { ASTNodeType, JavaParser } from './java_ast_parser.mjs';
import { JavaSources, JavaSanitizers } from './source_sink_registry.mjs';

export class TaintTrace {
  constructor(ruleId, source, sink, steps = [], isSanitized = false, sanitizer = null) {
    this.ruleId = ruleId;
    this.source = source;
    this.sink = sink;
    this.steps = steps;
    this.isSanitized = isSanitized;
    this.sanitizer = sanitizer;
  }
}

export class TaintEngine {
  constructor(compilationUnit) {
    this.ast = compilationUnit;
    this.taintedSymbols = new Map(); // methodName -> Set<symbolName>
    this.sanitizedSymbols = new Map(); // methodName -> Set<symbolName>
    this.variableDefinitions = new Map(); // methodName -> Map<symbolName, exprNode>
    this.methodReturnTainted = new Map(); // methodName -> boolean
  }

  getRootIdentifier(node) {
    let curr = node;
    while (curr && curr.type === ASTNodeType.METHOD_INVOCATION) {
      curr = curr.object;
    }
    return curr?.type === ASTNodeType.IDENTIFIER ? curr.name : null;
  }

  analyzeMethod(methodNode, typeNode = null) {
    const methodName = methodNode.name;
    const taintedVars = new Set();
    const sanitizedVars = new Set();
    const varDefs = new Map();

    const classIsController = (typeNode?.annotations || []).some(a =>
      ['RestController', 'Controller', 'Path', 'Route'].includes(a.name)
    );

    // 1. Identify Parameter Sources
    for (const param of methodNode.parameters || []) {
      let isParamTainted = false;

      // Check annotations: @RequestParam, @PathVariable, @RestQuery, @QueryValue, etc.
      for (const anno of param.annotations || []) {
        if (JavaSources.ANNOTATIONS.has(anno.name)) {
          isParamTainted = true;
          break;
        }
      }

      // If method is an HTTP handler (Spring, Quarkus RESTEasy, JAX-RS, or Micronaut),
      // unannotated string/primitive params are also untrusted web sources
      const isHandlerMethod = (methodNode.annotations || []).some(a =>
        [
          // Spring MVC
          'GetMapping', 'PostMapping', 'RequestMapping', 'PutMapping', 'DeleteMapping', 'PatchMapping',
          // Quarkus / JAX-RS / Jakarta REST
          'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'Path', 'Route', 'RouteFilter',
          // Micronaut HTTP
          'Get', 'Post', 'Put', 'Delete', 'Patch', 'Head', 'Options', 'Filter'
        ].includes(a.name)
      );

      const isControllerHandler = isHandlerMethod || (classIsController && (methodNode.modifiers || []).includes('public'));

      if (isControllerHandler && ['String', 'int', 'long', 'Integer', 'Long', 'CharSequence'].includes(param.paramType)) {
        isParamTainted = true;
      }

      // Servlet parameter
      if (['HttpServletRequest', 'ServletRequest'].includes(param.paramType)) {
        isParamTainted = true;
      }

      if (isParamTainted) {
        taintedVars.add(param.name);
      }
    }

    // 2. Intra-procedural propagation through body
    if (methodNode.body && methodNode.body.statements) {
      this.scanStatements(methodNode.body.statements, taintedVars, sanitizedVars, varDefs, methodName);
    }

    this.taintedSymbols.set(methodName, taintedVars);
    this.sanitizedSymbols.set(methodName, sanitizedVars);
    this.variableDefinitions.set(methodName, varDefs);
  }

  scanStatements(statements, taintedVars, sanitizedVars, varDefs, methodName = '') {
    for (const stmt of statements) {
      if (!stmt) continue;

      // Variable Declaration: Type name = initializer
      if (stmt.type === ASTNodeType.VARIABLE_DECLARATION) {
        varDefs.set(stmt.name, stmt.initializer);
        if (this.isExpressionTainted(stmt.initializer, taintedVars)) {
          if (!this.isExpressionSanitized(stmt.initializer, sanitizedVars)) {
            taintedVars.add(stmt.name);
          } else {
            sanitizedVars.add(stmt.name);
          }
        }
      }

      // Return statement tracking
      if (stmt.type === ASTNodeType.RETURN_STATEMENT && stmt.argument) {
        if (this.isExpressionTainted(stmt.argument, taintedVars)) {
          this.methodReturnTainted.set(methodName, true);
        }
      }

      // Assignment: x = y, x += y
      if (stmt.type === ASTNodeType.EXPRESSION_STATEMENT && stmt.expression) {
        const expr = stmt.expression;

        // Check if expression is an assignment
        if (expr.type === ASTNodeType.ASSIGNMENT_EXPRESSION) {
          const varName = expr.left?.name;
          if (varName) {
            varDefs.set(varName, expr.right);
            if (this.isExpressionTainted(expr.right, taintedVars)) {
              if (!this.isExpressionSanitized(expr.right, sanitizedVars)) {
                taintedVars.add(varName);
              } else {
                sanitizedVars.add(varName);
              }
            }
          }
        }

        // Check StringBuilder.append(...) / ProcessBuilder.command(...) builder chains
        if (expr.type === ASTNodeType.METHOD_INVOCATION) {
          const rootName = this.getRootIdentifier(expr);
          if (rootName) {
            if (['append', 'command'].includes(expr.methodName)) {
              if (expr.arguments && expr.arguments.some(arg => this.isExpressionTainted(arg, taintedVars))) {
                taintedVars.add(rootName);
              }
            }
          }
        }
      }

      // Nested blocks: If / While / For / Try
      if (stmt.type === ASTNodeType.IF_STATEMENT) {
        // Check condition for sanitization / whitelist guard
        if (stmt.condition) {
          this.checkConditionSanitizer(stmt.condition, taintedVars, sanitizedVars, varDefs);
        }
        if (stmt.consequent?.statements) {
          this.scanStatements(stmt.consequent.statements, taintedVars, sanitizedVars, varDefs, methodName);
        }
        if (stmt.alternate?.statements) {
          this.scanStatements(stmt.alternate.statements, taintedVars, sanitizedVars, varDefs, methodName);
        }
      }

      if (stmt.type === ASTNodeType.TRY_STATEMENT) {
        if (stmt.resources) {
          this.scanStatements(stmt.resources, taintedVars, sanitizedVars, varDefs, methodName);
        }
        if (stmt.block?.statements) {
          this.scanStatements(stmt.block.statements, taintedVars, sanitizedVars, varDefs, methodName);
        }
        for (const c of stmt.catchClauses || []) {
          if (c.body?.statements) {
            this.scanStatements(c.body.statements, taintedVars, sanitizedVars, varDefs, methodName);
          }
        }
        if (stmt.finalizer?.statements) {
          this.scanStatements(stmt.finalizer.statements, taintedVars, sanitizedVars, varDefs, methodName);
        }
      }
    }
  }

  isExpressionTainted(expr, taintedVars) {
    if (!expr) return false;

    // Direct variable reference
    if (expr.type === ASTNodeType.IDENTIFIER) {
      return taintedVars.has(expr.name);
    }

    // Binary concatenation: "foo" + tainted
    if (expr.type === ASTNodeType.BINARY_EXPRESSION) {
      return this.isExpressionTainted(expr.left, taintedVars) || this.isExpressionTainted(expr.right, taintedVars);
    }

    // Method invocation: request.getParameter("x")
    if (expr.type === ASTNodeType.METHOD_INVOCATION) {
      if (this.methodReturnTainted.get(expr.methodName)) {
        return true;
      }
      if (JavaSources.SERVLET_REQUEST_METHODS.has(expr.methodName)) {
        return true;
      }
      if (JavaSources.STDIN_CALLS.has(expr.methodName)) {
        return true;
      }
      // String methods like .trim(), .toLowerCase(), .substring() propagate taint
      if (['trim', 'toLowerCase', 'toUpperCase', 'substring', 'replace', 'concat'].includes(expr.methodName)) {
        return this.isExpressionTainted(expr.object, taintedVars) || (expr.arguments || []).some(a => this.isExpressionTainted(a, taintedVars));
      }
      // String.format("%s", tainted)
      if (expr.methodName === 'format' && expr.object?.name === 'String') {
        return (expr.arguments || []).some(a => this.isExpressionTainted(a, taintedVars));
      }
      // Check if any argument is tainted
      return (expr.arguments || []).some(a => this.isExpressionTainted(a, taintedVars));
    }

    // Constructor call: new String(tainted)
    if (expr.type === ASTNodeType.NEW_CLASS) {
      return (expr.arguments || []).some(a => this.isExpressionTainted(a, taintedVars));
    }

    // Cast expression: (String) tainted
    if (expr.type === ASTNodeType.CAST_EXPRESSION) {
      return this.isExpressionTainted(expr.expression, taintedVars);
    }

    return false;
  }

  isExpressionSanitized(expr, sanitizedVars) {
    if (!expr) return false;

    // Check if the expression contains a sanitizing method call
    if (expr.type === ASTNodeType.METHOD_INVOCATION) {
      if (JavaSanitizers.PATH.has(expr.methodName) || JavaSanitizers.URL_VALIDATION.has(expr.methodName)) {
        return true;
      }
    }

    if (expr.type === ASTNodeType.IDENTIFIER && sanitizedVars.has(expr.name)) {
      return true;
    }

    return false;
  }

  checkConditionSanitizer(conditionExpr, taintedVars, sanitizedVars, varDefs) {
    JavaParser.walk(conditionExpr, node => {
      if (node.type === ASTNodeType.METHOD_INVOCATION) {
        if (['startsWith', 'contains', 'equals', 'matches'].includes(node.methodName)) {
          const checkTarget = (targetNode) => {
            if (!targetNode) return;
            if (targetNode.type === ASTNodeType.IDENTIFIER) {
              sanitizedVars.add(targetNode.name);
              const def = varDefs?.get(targetNode.name);
              if (def) {
                JavaParser.walk(def, idNode => {
                  if (idNode.type === ASTNodeType.IDENTIFIER) sanitizedVars.add(idNode.name);
                });
              }
            } else if (targetNode.type === ASTNodeType.METHOD_INVOCATION) {
              checkTarget(targetNode.object);
            }
          };

          checkTarget(node.object);
          for (const arg of node.arguments || []) {
            checkTarget(arg);
          }
        }
      }
    });
  }

  // Cross-file / class level scan
  analyzeAll() {
    // 2-pass propagation to resolve inter-procedural method return taint
    for (let pass = 0; pass < 2; pass++) {
      for (const type of this.ast.types || []) {
        for (const method of type.methods || []) {
          this.analyzeMethod(method, type);
        }
      }
    }
  }

  isVariableTaintedInMethod(methodName, varName) {
    const tainted = this.taintedSymbols.get(methodName);
    return tainted ? tainted.has(varName) : false;
  }

  isVariableSanitizedInMethod(methodName, varName) {
    const sanitized = this.sanitizedSymbols.get(methodName);
    return sanitized ? sanitized.has(varName) : false;
  }
}
