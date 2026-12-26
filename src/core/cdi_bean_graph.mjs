// Role: CDI & Micronaut Dependency Injection Bean Graphing Engine
// Flow: Parse AST compilation units -> index beans, scopes & qualifiers -> resolve @Inject dependencies -> bridge call-graph
// Boundary: Pure JavaScript ESM, zero external dependencies

import { ASTNodeType } from './java_ast_parser.mjs';

export const BEAN_SCOPES = new Set([
  // CDI / Jakarta EE / Quarkus
  'ApplicationScoped',
  'RequestScoped',
  'SessionScoped',
  'Singleton',
  'Dependent',
  'ConversationScoped',

  // Micronaut
  'Prototype',
  'Context',
  'Infrastructure',

  // Spring compatibility
  'Service',
  'Component',
  'Repository',
  'RestController',
  'Controller'
]);

export class BeanDefinition {
  constructor(className, scope = 'Dependent', packageName = '', file = '') {
    this.className = className;
    this.scope = scope;
    this.packageName = packageName;
    this.file = file;
    this.injectedFields = []; // { name, type, qualifier }
    this.producerMethods = []; // { name, returnType }
    this.interfaces = [];
    this.superClass = null;
    this.methods = new Map(); // methodName -> methodNode
  }
}

export class CdiBeanGraph {
  constructor() {
    this.beans = new Map(); // className -> BeanDefinition
    this.interfaceToBeans = new Map(); // interfaceName -> Set<className>
  }

  addCompilationUnit(ast) {
    if (!ast || !ast.types) return;

    for (const type of ast.types) {
      if (type.type !== ASTNodeType.TYPE_DECLARATION || (type.kind !== 'class' && type.kind !== 'record')) {
        continue;
      }

      let detectedScope = null;
      for (const anno of type.annotations || []) {
        if (BEAN_SCOPES.has(anno.name)) {
          detectedScope = anno.name;
          break;
        }
      }

      const bean = new BeanDefinition(
        type.name,
        detectedScope || 'Dependent',
        ast.package || '',
        ast.file || ''
      );

      bean.interfaces = [...(type.implements || [])];
      bean.superClass = type.extends || null;

      // Index methods and find producer methods
      for (const method of type.methods || []) {
        bean.methods.set(method.name, method);
        const isProducer = (method.annotations || []).some(a =>
          a.name === 'Produces' || a.name === 'Bean' || a.name === 'Factory'
        );
        if (isProducer) {
          bean.producerMethods.push({
            name: method.name,
            returnType: method.returnType
          });
        }
      }

      // Find injected fields (@Inject / @Autowired)
      for (const field of type.fields || []) {
        const hasInject = (field.annotations || []).some(a =>
          a.name === 'Inject' || a.name === 'Autowired' || a.name === 'Resource'
        );
        if (hasInject) {
          const qualifier = (field.annotations || []).find(a => a.name === 'Named');
          bean.injectedFields.push({
            name: field.name,
            type: field.fieldType,
            qualifier: qualifier?.value || null
          });
        }
      }

      this.beans.set(bean.className, bean);

      // Index implemented interfaces
      for (const iface of bean.interfaces) {
        if (!this.interfaceToBeans.has(iface)) {
          this.interfaceToBeans.set(iface, new Set());
        }
        this.interfaceToBeans.get(iface).add(bean.className);
      }
    }
  }

  getBean(className) {
    return this.beans.get(className) || null;
  }

  getAllBeans() {
    return Array.from(this.beans.values());
  }

  resolveImplementations(typeName) {
    if (this.beans.has(typeName)) {
      return [this.beans.get(typeName)];
    }
    const implNames = this.interfaceToBeans.get(typeName);
    if (!implNames) return [];
    return Array.from(implNames).map(name => this.beans.get(name)).filter(Boolean);
  }

  resolveInjectedTarget(sourceBeanName, fieldName) {
    const bean = this.getBean(sourceBeanName);
    if (!bean) return null;
    const field = bean.injectedFields.find(f => f.name === fieldName);
    if (!field) return null;
    const targets = this.resolveImplementations(field.type);
    return targets.length > 0 ? targets[0] : null;
  }

  enrichCallGraph(callGraph) {
    if (!callGraph) return;

    for (const bean of this.beans.values()) {
      for (const field of bean.injectedFields) {
        const targetBeans = this.resolveImplementations(field.type);
        for (const targetBean of targetBeans) {
          for (const [methodName] of targetBean.methods) {
            // Register potential polymorphic injection dispatch edge
            callGraph.addCall(
              `${bean.className}.${field.name}.${methodName}`,
              `${targetBean.className}.${methodName}`
            );
          }
        }
      }
    }
  }
}
