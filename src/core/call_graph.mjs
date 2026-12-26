// Role: Java Call Graph & Class Hierarchy Tracer
// Flow: AST CompilationUnits -> Class Indexing -> Method Invocations -> Call Directed Graph
// Boundary: Pure JavaScript ESM, zero external dependencies

import { ASTNodeType, JavaParser } from './java_ast_parser.mjs';

export class CallGraph {
  constructor() {
    this.classes = new Map(); // className -> TypeDeclaration node
    this.callEdges = new Map(); // caller -> Set<callee>
  }

  addCompilationUnit(ast) {
    if (!ast || !ast.types) return;

    for (const type of ast.types) {
      this.classes.set(type.name, type);
      const pkg = ast.package ? `${ast.package}.` : '';
      this.classes.set(`${pkg}${type.name}`, type);

      for (const method of type.methods || []) {
        const callerKey = `${type.name}.${method.name}`;
        if (!this.callEdges.has(callerKey)) {
          this.callEdges.set(callerKey, new Set());
        }

        // Find invocations within method body
        if (method.body) {
          JavaParser.walk(method.body, node => {
            if (node.type === ASTNodeType.METHOD_INVOCATION) {
              const target = node.object?.name ? `${node.object.name}.${node.methodName}` : node.methodName;
              this.callEdges.get(callerKey).add(target);
            }
          });
        }
      }
    }
  }

  addCall(caller, callee) {
    if (!this.callEdges.has(caller)) {
      this.callEdges.set(caller, new Set());
    }
    this.callEdges.get(caller).add(callee);
  }

  getCallersOf(targetMethodName) {
    const callers = [];
    for (const [caller, callees] of this.callEdges.entries()) {
      for (const callee of callees) {
        if (callee === targetMethodName || callee.endsWith(`.${targetMethodName}`)) {
          callers.push(caller);
          break;
        }
      }
    }
    return callers;
  }

  hasCallPath(fromMethod, toMethod) {
    const visited = new Set();
    const queue = [fromMethod];

    while (queue.length > 0) {
      const current = queue.shift();
      if (current === toMethod) return true;
      if (visited.has(current)) continue;
      visited.add(current);

      const callees = this.callEdges.get(current);
      if (callees) {
        for (const callee of callees) {
          queue.push(callee);
        }
      }
    }

    return false;
  }
}
