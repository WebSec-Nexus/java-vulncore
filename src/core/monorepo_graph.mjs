// Role: Enterprise Monorepo Cross-Module Call Graph & Taint Tracer
// Flow: Discover Maven/Gradle modules -> Index ASTs & dependencies per module -> Build cross-module call graph -> Trace cross-module taint flows to sinks
// Boundary: Pure JavaScript ESM, zero external dependencies

import fs from 'node:fs';
import path from 'node:path';
import { ASTNodeType, JavaParser } from './java_ast_parser.mjs';
import { PomParser } from '../sca/pom_parser.mjs';
import { GradleParser } from '../sca/gradle_parser.mjs';
import { JavaSources, JavaSinks, JavaSanitizers } from './source_sink_registry.mjs';
import { CallGraph } from './call_graph.mjs';
import { CdiBeanGraph } from './cdi_bean_graph.mjs';
import { TaintEngine } from './taint_engine.mjs';

export class MonorepoGraph {
  constructor(options = {}) {
    this.rootDir = options.rootDir ? path.resolve(options.rootDir) : null;
    this.modules = new Map(); // moduleName -> module descriptor
    this.classes = new Map(); // FQCN -> class record
    this.simpleClasses = new Map(); // simpleName -> Set of class records
    this.callGraph = new CallGraph();
    this.beanGraph = new CdiBeanGraph();
    this.crossModuleEdges = [];
  }

  // 1. Module Discovery (Maven pom.xml <modules> & Gradle settings.gradle include)
  discoverModules(rootDir = null) {
    if (rootDir) {
      this.rootDir = path.resolve(rootDir);
    }
    if (!this.rootDir || !fs.existsSync(this.rootDir)) {
      return [];
    }

    const discovered = [];
    const seenPaths = new Set();

    // Strategy A: Maven Multi-Module (<modules><module>path</module></modules> in pom.xml)
    const rootPomPath = path.join(this.rootDir, 'pom.xml');
    if (fs.existsSync(rootPomPath)) {
      try {
        const pomContent = fs.readFileSync(rootPomPath, 'utf8').replace(/<!--[\s\S]*?-->/g, '');
        const modulesBlockMatch = pomContent.match(/<modules>([\s\S]*?)<\/modules>/i);
        if (modulesBlockMatch) {
          const modRegex = /<module>([^<]+)<\/module>/gi;
          let m;
          while ((m = modRegex.exec(modulesBlockMatch[1])) !== null) {
            const rawMod = m[1].trim();
            const modDir = path.resolve(this.rootDir, rawMod);
            if (!seenPaths.has(modDir)) {
              seenPaths.add(modDir);
              const subPom = path.join(modDir, 'pom.xml');
              const subGradle = path.join(modDir, 'build.gradle');
              const subGradleKts = path.join(modDir, 'build.gradle.kts');
              let buildFile = null;
              let buildType = 'maven';

              if (fs.existsSync(subPom)) {
                buildFile = subPom;
                buildType = 'maven';
              } else if (fs.existsSync(subGradle)) {
                buildFile = subGradle;
                buildType = 'gradle';
              } else if (fs.existsSync(subGradleKts)) {
                buildFile = subGradleKts;
                buildType = 'gradle';
              }

              discovered.push({
                name: path.basename(rawMod),
                path: modDir,
                relPath: path.relative(this.rootDir, modDir).replace(/\\/g, '/'),
                buildType,
                buildFile
              });
            }
          }
        }
      } catch (err) {
        console.warn(`[MonorepoGraph] Error reading root pom.xml: ${err.message}`);
      }
    }

    // Strategy B: Gradle Multi-Project (include 'sub1', 'sub2' in settings.gradle / settings.gradle.kts)
    const settingsFiles = ['settings.gradle', 'settings.gradle.kts'];
    for (const sf of settingsFiles) {
      const settingsPath = path.join(this.rootDir, sf);
      if (fs.existsSync(settingsPath)) {
        try {
          const content = fs.readFileSync(settingsPath, 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, '');
          const includeRegex = /include\s*\(?([^)\r\n]+)\)?/gi;
          let im;
          while ((im = includeRegex.exec(content)) !== null) {
            const argText = im[1];
            const tokenRegex = /['"]([^'"]+)['"]/g;
            let tm;
            while ((tm = tokenRegex.exec(argText)) !== null) {
              const rawToken = tm[1].trim();
              const subPath = rawToken.replace(/^:/, '').replace(/:/g, '/');
              const modDir = path.resolve(this.rootDir, subPath);
              if (!seenPaths.has(modDir)) {
                seenPaths.add(modDir);
                const subPom = path.join(modDir, 'pom.xml');
                const subGradle = path.join(modDir, 'build.gradle');
                const subGradleKts = path.join(modDir, 'build.gradle.kts');
                let buildFile = null;
                let buildType = 'gradle';

                if (fs.existsSync(subGradle)) {
                  buildFile = subGradle;
                } else if (fs.existsSync(subGradleKts)) {
                  buildFile = subGradleKts;
                } else if (fs.existsSync(subPom)) {
                  buildFile = subPom;
                  buildType = 'maven';
                }

                discovered.push({
                  name: path.basename(subPath),
                  path: modDir,
                  relPath: path.relative(this.rootDir, modDir).replace(/\\/g, '/'),
                  buildType,
                  buildFile
                });
              }
            }
          }
        } catch (err) {
          console.warn(`[MonorepoGraph] Error reading ${sf}: ${err.message}`);
        }
      }
    }

    // Strategy C: Fallback direct subdirectories check
    if (discovered.length === 0) {
      try {
        const entries = fs.readdirSync(this.rootDir, { withFileTypes: true });
        for (const entry of entries) {
          if (entry.isDirectory()) {
            if (['node_modules', '.git', 'target', 'build', '.gradle', '.idea', 'dist'].includes(entry.name)) {
              continue;
            }
            const subDir = path.join(this.rootDir, entry.name);
            const subPom = path.join(subDir, 'pom.xml');
            const subGradle = path.join(subDir, 'build.gradle');
            const subGradleKts = path.join(subDir, 'build.gradle.kts');

            let buildFile = null;
            let buildType = null;
            if (fs.existsSync(subPom)) {
              buildFile = subPom;
              buildType = 'maven';
            } else if (fs.existsSync(subGradle)) {
              buildFile = subGradle;
              buildType = 'gradle';
            } else if (fs.existsSync(subGradleKts)) {
              buildFile = subGradleKts;
              buildType = 'gradle';
            }

            if (buildFile && !seenPaths.has(subDir)) {
              seenPaths.add(subDir);
              discovered.push({
                name: entry.name,
                path: subDir,
                relPath: entry.name,
                buildType,
                buildFile
              });
            }
          }
        }
      } catch (err) {
        console.warn(`[MonorepoGraph] Error scanning subdirectories: ${err.message}`);
      }
    }

    for (const mod of discovered) {
      this.modules.set(mod.name, mod);
      this.modules.set(mod.path, mod);
    }

    return discovered;
  }

  // 2. Module Indexing (Reads build files, dependencies, and parses Java ASTs)
  indexModule(modulePath) {
    let resolvedDir;
    let moduleName;

    if (typeof modulePath === 'object' && modulePath.path) {
      resolvedDir = path.resolve(modulePath.path);
      moduleName = modulePath.name || path.basename(resolvedDir);
    } else {
      resolvedDir = path.isAbsolute(modulePath) ? modulePath : path.resolve(this.rootDir || process.cwd(), modulePath);
      moduleName = path.basename(resolvedDir);
    }

    if (!fs.existsSync(resolvedDir)) {
      throw new Error(`MonorepoGraph: Module directory does not exist: ${resolvedDir}`);
    }

    // Locate build file
    const pomPath = path.join(resolvedDir, 'pom.xml');
    const gradlePath = path.join(resolvedDir, 'build.gradle');
    const gradleKtsPath = path.join(resolvedDir, 'build.gradle.kts');

    let buildFile = null;
    let buildType = 'unknown';
    let dependencies = [];

    if (fs.existsSync(pomPath)) {
      buildFile = pomPath;
      buildType = 'maven';
      try {
        const parsed = PomParser.parse(fs.readFileSync(pomPath, 'utf8'), pomPath);
        dependencies = parsed.dependencies || [];
      } catch (e) {
        // Continue if POM parsing has minor warning
      }
    } else if (fs.existsSync(gradlePath)) {
      buildFile = gradlePath;
      buildType = 'gradle';
      try {
        const parsed = GradleParser.parse(fs.readFileSync(gradlePath, 'utf8'), gradlePath);
        dependencies = parsed.dependencies || [];
      } catch (e) {
        // Continue
      }
    } else if (fs.existsSync(gradleKtsPath)) {
      buildFile = gradleKtsPath;
      buildType = 'gradle';
      try {
        const parsed = GradleParser.parse(fs.readFileSync(gradleKtsPath, 'utf8'), gradleKtsPath);
        dependencies = parsed.dependencies || [];
      } catch (e) {
        // Continue
      }
    }

    const compilationUnits = [];
    const files = new Map();
    const moduleClasses = new Map();

    const scanJavaFiles = (dir) => {
      if (!fs.existsSync(dir)) return;
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!['node_modules', '.git', 'target', 'build', '.gradle', '.idea', 'bin'].includes(entry.name)) {
            scanJavaFiles(fullPath);
          }
        } else if (entry.isFile() && entry.name.endsWith('.java')) {
          try {
            const code = fs.readFileSync(fullPath, 'utf8');
            const relPath = path.relative(this.rootDir || resolvedDir, fullPath).replace(/\\/g, '/');
            const ast = JavaParser.parse(code, relPath);

            this.callGraph.addCompilationUnit(ast);
            this.beanGraph.addCompilationUnit(ast);

            compilationUnits.push(ast);
            files.set(relPath, { code, ast, fullPath });

            for (const type of ast.types || []) {
              const fqcn = ast.package ? `${ast.package}.${type.name}` : type.name;
              const classRecord = {
                module: moduleName,
                modulePath: resolvedDir,
                typeNode: type,
                file: relPath,
                fullPath,
                ast,
                fqcn,
                packageName: ast.package || ''
              };

              moduleClasses.set(type.name, classRecord);
              this.classes.set(fqcn, classRecord);
              this.classes.set(type.name, classRecord);

              if (!this.simpleClasses.has(type.name)) {
                this.simpleClasses.set(type.name, new Set());
              }
              this.simpleClasses.get(type.name).add(classRecord);
            }
          } catch (err) {
            console.warn(`[MonorepoGraph] Error parsing Java file ${fullPath}: ${err.message}`);
          }
        }
      }
    };

    scanJavaFiles(resolvedDir);

    const indexedModule = {
      name: moduleName,
      path: resolvedDir,
      relPath: this.rootDir ? path.relative(this.rootDir, resolvedDir).replace(/\\/g, '/') : moduleName,
      buildType,
      buildFile,
      dependencies,
      compilationUnits,
      files,
      classes: moduleClasses,
      indexed: true
    };

    this.modules.set(moduleName, indexedModule);
    this.modules.set(resolvedDir, indexedModule);

    return indexedModule;
  }

  // Ensure all discovered modules are indexed
  ensureAllModulesIndexed() {
    if (this.modules.size === 0 && this.rootDir) {
      this.discoverModules(this.rootDir);
    }
    for (const [key, mod] of this.modules.entries()) {
      if (typeof key === 'string' && !mod.indexed) {
        this.indexModule(mod);
      }
    }
  }

  // 3. Build Cross-Module Call Graph
  buildCrossModuleCallGraph() {
    this.ensureAllModulesIndexed();
    this.crossModuleEdges = [];

    // Map each indexed module
    for (const [moduleName, moduleInfo] of this.modules.entries()) {
      if (typeof moduleName !== 'string' || !moduleInfo.compilationUnits) continue;

      for (const ast of moduleInfo.compilationUnits) {
        for (const type of ast.types || []) {
          // Collect class fields and map field name -> field type
          const fieldTypeMap = new Map();
          for (const field of type.fields || []) {
            fieldTypeMap.set(field.name, field.fieldType);
          }

          // Injected fields (@Autowired, @Inject, @Resource)
          for (const method of type.methods || []) {
            // Collect local variables within method body
            const localVarTypeMap = new Map();
            if (method.parameters) {
              for (const p of method.parameters) {
                localVarTypeMap.set(p.name, p.paramType);
              }
            }

            if (method.body) {
              JavaParser.walk(method.body, (node) => {
                if (node.type === ASTNodeType.VARIABLE_DECLARATION) {
                  localVarTypeMap.set(node.name, node.varType || node.type);
                }
              });

              // Walk invocations
              JavaParser.walk(method.body, (node) => {
                if (node.type === ASTNodeType.METHOD_INVOCATION) {
                  let targetClassRecord = null;
                  let targetMethodName = node.methodName;

                  // Case 1: Method called on an identifier: orderService.execute(...)
                  if (node.object && node.object.type === ASTNodeType.IDENTIFIER) {
                    const objName = node.object.name;

                    // Check local variable
                    let targetTypeName = localVarTypeMap.get(objName);
                    // Check field
                    if (!targetTypeName) {
                      targetTypeName = fieldTypeMap.get(objName);
                    }
                    // Check static invocation: OrderHelper.execute(...)
                    if (!targetTypeName) {
                      if (this.classes.has(objName)) {
                        targetTypeName = objName;
                      }
                    }

                    if (targetTypeName) {
                      targetClassRecord = this.resolveClass(targetTypeName);
                    }
                  }
                  // Case 2: Method called on member select: this.orderService.execute(...)
                  else if (node.object && node.object.type === ASTNodeType.MEMBER_SELECT) {
                    const memberName = node.object.identifier?.name || node.object.name;
                    let targetTypeName = fieldTypeMap.get(memberName);
                    if (targetTypeName) {
                      targetClassRecord = this.resolveClass(targetTypeName);
                    }
                  }
                  // Case 3: Method called on new class: new OrderService().execute(...)
                  else if (node.object && node.object.type === ASTNodeType.NEW_CLASS) {
                    targetClassRecord = this.resolveClass(node.object.className);
                  }

                  // If resolved target class belongs to a DIFFERENT module, register cross-module edge!
                  if (targetClassRecord && targetClassRecord.module !== moduleName) {
                    let targetMethodNode = null;
                    for (const m of targetClassRecord.typeNode?.methods || []) {
                      if (m.name === targetMethodName) {
                        targetMethodNode = m;
                        break;
                      }
                    }

                    const edge = {
                      callerModule: moduleName,
                      callerClass: type.name,
                      callerMethod: method.name,
                      callerFile: ast.file,
                      callerLine: node.line,
                      calleeModule: targetClassRecord.module,
                      calleeClass: targetClassRecord.typeNode.name,
                      calleeMethod: targetMethodName,
                      calleeFile: targetClassRecord.file,
                      calleeLine: targetMethodNode ? targetMethodNode.line : 1,
                      callNode: node,
                      arguments: node.arguments || [],
                      targetMethodNode,
                      targetClassRecord
                    };

                    this.crossModuleEdges.push(edge);
                  }
                }
              });
            }
          }
        }
      }
    }

    return this.crossModuleEdges;
  }

  resolveClass(typeName) {
    if (!typeName) return null;
    if (this.classes.has(typeName)) {
      return this.classes.get(typeName);
    }
    const simpleMatches = this.simpleClasses.get(typeName);
    if (simpleMatches && simpleMatches.size > 0) {
      return Array.from(simpleMatches)[0];
    }

    // Try resolving through bean graph interfaces
    const beanImpls = this.beanGraph.resolveImplementations(typeName);
    if (beanImpls && beanImpls.length > 0) {
      const implName = beanImpls[0].className;
      return this.resolveClass(implName);
    }

    return null;
  }

  // 4. Trace Cross-Module Taint
  traceCrossModuleTaint(externalTaintEngine = null) {
    this.buildCrossModuleCallGraph();
    const findings = [];

    // Sinks definition catalog
    const SINK_DEFINITIONS = [
      {
        ruleId: 'JAVA-SEC-003',
        name: 'Command Injection',
        cwe: 'CWE-78',
        owasp: 'A03:2026',
        severity: 'CRITICAL',
        matches: (inv) => {
          if (inv.methodName === 'exec') return 'Runtime.getRuntime().exec';
          if (inv.methodName === 'command' || inv.object?.name === 'ProcessBuilder') return 'ProcessBuilder.command';
          return null;
        }
      },
      {
        ruleId: 'JAVA-SEC-004',
        name: 'SQL Injection',
        cwe: 'CWE-89',
        owasp: 'A03:2026',
        severity: 'CRITICAL',
        matches: (inv) => {
          if (['executeQuery', 'executeUpdate', 'execute', 'addBatch'].includes(inv.methodName)) {
            return `Statement.${inv.methodName}`;
          }
          if (['query', 'queryForObject', 'queryForList', 'createNativeQuery', 'createQuery'].includes(inv.methodName)) {
            return `${inv.methodName}`;
          }
          return null;
        }
      },
      {
        ruleId: 'JAVA-SEC-007',
        name: 'Path Traversal',
        cwe: 'CWE-22',
        owasp: 'A01:2026',
        severity: 'HIGH',
        matches: (inv) => {
          if (inv.type === ASTNodeType.NEW_CLASS && ['File', 'FileInputStream', 'FileOutputStream', 'FileReader', 'FileWriter'].includes(inv.className)) {
            return `new ${inv.className}`;
          }
          if (['readAllBytes', 'readString', 'lines', 'newInputStream'].includes(inv.methodName)) {
            return `Files.${inv.methodName}`;
          }
          if (inv.methodName === 'get' && inv.object?.name === 'Paths') return 'Paths.get';
          if (inv.methodName === 'of' && inv.object?.name === 'Path') return 'Path.of';
          return null;
        }
      },
      {
        ruleId: 'JAVA-SEC-006',
        name: 'SSRF',
        cwe: 'CWE-918',
        owasp: 'A10:2026',
        severity: 'HIGH',
        matches: (inv) => {
          if (inv.type === ASTNodeType.NEW_CLASS && inv.className === 'URL') return 'new URL';
          if (['getForObject', 'getForEntity', 'postForObject', 'postForEntity'].includes(inv.methodName)) {
            return `RestTemplate.${inv.methodName}`;
          }
          if (inv.methodName === 'send' && inv.object?.name === 'HttpClient') return 'HttpClient.send';
          return null;
        }
      },
      {
        ruleId: 'JAVA-SEC-005',
        name: 'SpEL Injection',
        cwe: 'CWE-94',
        owasp: 'A03:2026',
        severity: 'HIGH',
        matches: (inv) => {
          if (inv.methodName === 'parseExpression') return 'ExpressionParser.parseExpression';
          return null;
        }
      },
      {
        ruleId: 'JAVA-SEC-001',
        name: 'JNDI Injection',
        cwe: 'CWE-502',
        owasp: 'A03:2026',
        severity: 'CRITICAL',
        matches: (inv) => {
          if (inv.methodName === 'lookup') return 'Context.lookup';
          return null;
        }
      },
      {
        ruleId: 'JAVA-SEC-002',
        name: 'Deserialization',
        cwe: 'CWE-502',
        owasp: 'A08:2026',
        severity: 'CRITICAL',
        matches: (inv) => {
          if (['readObject', 'readUnshared'].includes(inv.methodName)) return 'ObjectInputStream.readObject';
          return null;
        }
      },
      {
        ruleId: 'JAVA-SEC-008',
        name: 'XXE Injection',
        cwe: 'CWE-611',
        owasp: 'A05:2026',
        severity: 'HIGH',
        matches: (inv) => {
          if (inv.methodName === 'parse' && (inv.object?.name === 'DocumentBuilder' || inv.object?.name === 'SAXParser')) {
            return 'DocumentBuilder.parse';
          }
          return null;
        }
      },
      {
        ruleId: 'JAVA-SEC-012',
        name: 'Open Redirect',
        cwe: 'CWE-601',
        owasp: 'A01:2026',
        severity: 'MEDIUM',
        matches: (inv) => {
          if (inv.methodName === 'sendRedirect') return 'HttpServletResponse.sendRedirect';
          return null;
        }
      }
    ];

    // For each cross-module edge, examine taint flowing across boundary
    for (const edge of this.crossModuleEdges) {
      const callerMod = this.modules.get(edge.callerModule);
      if (!callerMod) continue;

      // Find the caller method AST and class
      let callerMethodNode = null;
      let callerClassNode = null;
      for (const ast of callerMod.compilationUnits) {
        if (ast.file === edge.callerFile) {
          for (const t of ast.types || []) {
            if (t.name === edge.callerClass) {
              callerClassNode = t;
              for (const m of t.methods || []) {
                if (m.name === edge.callerMethod) {
                  callerMethodNode = m;
                  break;
                }
              }
            }
          }
        }
      }

      if (!callerMethodNode) continue;

      // 1. Identify tainted parameters in callerMethod
      const taintedVars = new Set();
      const sanitizedVars = new Set();
      let sourceParamName = null;
      let sourceParamNode = null;

      const isControllerClass = (callerClassNode?.annotations || []).some(a =>
        ['RestController', 'Controller', 'Path', 'Route'].includes(a.name)
      );

      for (const param of callerMethodNode.parameters || []) {
        let isParamTainted = false;

        // Check source annotations: @RequestParam, @PathVariable, etc.
        for (const anno of param.annotations || []) {
          if (JavaSources.ANNOTATIONS.has(anno.name)) {
            isParamTainted = true;
            break;
          }
        }

        // Controller method handler public string parameter
        if (!isParamTainted && isControllerClass && (callerMethodNode.modifiers || []).includes('public')) {
          if (['String', 'int', 'long', 'Integer', 'Long', 'CharSequence'].includes(param.paramType)) {
            isParamTainted = true;
          }
        }

        // Servlet parameter
        if (['HttpServletRequest', 'ServletRequest'].includes(param.paramType)) {
          isParamTainted = true;
        }

        // If external taint engine supplied, query it
        if (externalTaintEngine && externalTaintEngine.isVariableTaintedInMethod(callerMethodNode.name, param.name)) {
          isParamTainted = true;
        }

        if (isParamTainted) {
          taintedVars.add(param.name);
          if (!sourceParamName) {
            sourceParamName = param.name;
            sourceParamNode = param;
          }
        }
      }

      if (taintedVars.size === 0) continue;

      // Intra-procedural propagation in caller method up to the call site
      if (callerMethodNode.body && callerMethodNode.body.statements) {
        this.propagateIntraMethodTaint(callerMethodNode.body.statements, taintedVars, sanitizedVars);
      }

      // 2. Check if the cross-module call passes tainted arguments
      const callArgs = edge.arguments;
      let taintedArgIndex = -1;
      let taintedArgExpr = null;

      for (let i = 0; i < callArgs.length; i++) {
        const arg = callArgs[i];
        if (this.isExpressionTainted(arg, taintedVars, sanitizedVars)) {
          taintedArgIndex = i;
          taintedArgExpr = arg;
          break;
        }
      }

      if (taintedArgIndex === -1) continue;

      // 3. Hop into Callee Method in target module
      const targetMethodNode = edge.targetMethodNode;
      if (!targetMethodNode) continue;

      const calleeParam = targetMethodNode.parameters?.[taintedArgIndex];
      if (!calleeParam) continue;

      // In callee method, this parameter is now tainted!
      const calleeTainted = new Set([calleeParam.name]);
      const calleeSanitized = new Set();

      if (targetMethodNode.body && targetMethodNode.body.statements) {
        this.propagateIntraMethodTaint(targetMethodNode.body.statements, calleeTainted, calleeSanitized);
      }

      // 4. Trace if callee method (or internal callees in callee module) reaches a sink
      const detectedSink = this.findReachableSink(targetMethodNode, calleeTainted, calleeSanitized, SINK_DEFINITIONS, edge.targetClassRecord);

      if (detectedSink) {
        const finding = {
          ruleId: detectedSink.definition.ruleId,
          ruleName: `Cross-Module ${detectedSink.definition.name}`,
          severity: detectedSink.definition.severity,
          cwe: detectedSink.definition.cwe,
          owasp: detectedSink.definition.owasp,
          file: edge.callerFile,
          line: edge.callerLine,
          message: `Cross-module tainted data flow from [${edge.callerModule}] ${edge.callerClass}.${edge.callerMethod} to [${edge.calleeModule}] ${edge.calleeClass}.${edge.calleeMethod} reaching sink: ${detectedSink.sinkCall}`,
          source: {
            module: edge.callerModule,
            class: edge.callerClass,
            method: edge.callerMethod,
            parameter: sourceParamName,
            file: edge.callerFile,
            line: sourceParamNode ? sourceParamNode.line : callerMethodNode.line
          },
          sink: {
            module: edge.calleeModule,
            class: edge.calleeClass,
            method: edge.calleeMethod,
            sinkCall: detectedSink.sinkCall,
            file: edge.calleeFile,
            line: detectedSink.node.line,
            snippet: detectedSink.snippet || ''
          },
          hopPoints: [
            {
              hop: 1,
              type: 'SOURCE',
              module: edge.callerModule,
              class: edge.callerClass,
              method: edge.callerMethod,
              file: edge.callerFile,
              line: sourceParamNode ? sourceParamNode.line : callerMethodNode.line,
              description: `Entry point parameter '${sourceParamName}' in module '${edge.callerModule}' received untrusted user input`
            },
            {
              hop: 2,
              type: 'CROSS_MODULE_CALL',
              fromModule: edge.callerModule,
              toModule: edge.calleeModule,
              callerMethod: edge.callerMethod,
              calleeMethod: edge.calleeMethod,
              file: edge.callerFile,
              line: edge.callerLine,
              argument: taintedArgExpr?.name || 'arg',
              description: `Cross-module boundary call passing tainted argument to [${edge.calleeModule}] ${edge.calleeClass}.${edge.calleeMethod}`
            },
            {
              hop: 3,
              type: 'SINK',
              module: edge.calleeModule,
              class: edge.calleeClass,
              method: edge.calleeMethod,
              file: edge.calleeFile,
              line: detectedSink.node.line,
              sink: detectedSink.sinkCall,
              description: `Tainted parameter reached dangerous sink [${detectedSink.sinkCall}] in module '${edge.calleeModule}' without adequate sanitization`
            }
          ],
          trace: `[${edge.callerModule}] ${edge.callerClass}.${edge.callerMethod}(${sourceParamName}) -> [${edge.calleeModule}] ${edge.calleeClass}.${edge.calleeMethod}(${calleeParam.name}) -> ${detectedSink.sinkCall}`
        };

        findings.push(finding);
      }
    }

    return findings;
  }

  propagateIntraMethodTaint(statements, taintedVars, sanitizedVars) {
    for (const stmt of statements || []) {
      if (!stmt) continue;

      if (stmt.type === ASTNodeType.VARIABLE_DECLARATION) {
        if (this.isExpressionTainted(stmt.initializer, taintedVars, sanitizedVars)) {
          taintedVars.add(stmt.name);
        }
      }

      if (stmt.type === ASTNodeType.EXPRESSION_STATEMENT && stmt.expression) {
        const expr = stmt.expression;
        if (expr.type === ASTNodeType.ASSIGNMENT_EXPRESSION && expr.left?.name) {
          if (this.isExpressionTainted(expr.right, taintedVars, sanitizedVars)) {
            taintedVars.add(expr.left.name);
          }
        }
      }

      if (stmt.type === ASTNodeType.IF_STATEMENT) {
        if (stmt.condition) {
          // Check regex or validation guard: if (id.matches(...))
          JavaParser.walk(stmt.condition, (node) => {
            if (node.type === ASTNodeType.METHOD_INVOCATION) {
              if (['matches', 'startsWith', 'contains', 'equals', 'isValid', 'isNumeric'].includes(node.methodName)) {
                if (node.object && node.object.type === ASTNodeType.IDENTIFIER) {
                  sanitizedVars.add(node.object.name);
                }
              }
            }
          });
        }
        if (stmt.consequent?.statements) {
          this.propagateIntraMethodTaint(stmt.consequent.statements, taintedVars, sanitizedVars);
        }
        if (stmt.alternate?.statements) {
          this.propagateIntraMethodTaint(stmt.alternate.statements, taintedVars, sanitizedVars);
        }
      }

      if (stmt.type === ASTNodeType.TRY_STATEMENT) {
        if (stmt.block?.statements) {
          this.propagateIntraMethodTaint(stmt.block.statements, taintedVars, sanitizedVars);
        }
      }
    }
  }

  isExpressionTainted(expr, taintedVars, sanitizedVars) {
    if (!expr) return false;

    if (expr.type === ASTNodeType.IDENTIFIER) {
      if (sanitizedVars.has(expr.name)) return false;
      return taintedVars.has(expr.name);
    }

    if (expr.type === ASTNodeType.BINARY_EXPRESSION) {
      return this.isExpressionTainted(expr.left, taintedVars, sanitizedVars) ||
        this.isExpressionTainted(expr.right, taintedVars, sanitizedVars);
    }

    if (expr.type === ASTNodeType.METHOD_INVOCATION) {
      if (['trim', 'toLowerCase', 'toUpperCase', 'substring', 'replace', 'concat', 'toString'].includes(expr.methodName)) {
        return this.isExpressionTainted(expr.object, taintedVars, sanitizedVars) ||
          (expr.arguments || []).some(a => this.isExpressionTainted(a, taintedVars, sanitizedVars));
      }
      return (expr.arguments || []).some(a => this.isExpressionTainted(a, taintedVars, sanitizedVars));
    }

    if (expr.type === ASTNodeType.NEW_CLASS) {
      return (expr.arguments || []).some(a => this.isExpressionTainted(a, taintedVars, sanitizedVars));
    }

    return false;
  }

  findReachableSink(methodNode, taintedVars, sanitizedVars, sinkDefinitions, classRecord) {
    let matchedSink = null;

    JavaParser.walk(methodNode.body, (node) => {
      if (matchedSink) return;

      if (node.type === ASTNodeType.METHOD_INVOCATION || node.type === ASTNodeType.NEW_CLASS) {
        for (const def of sinkDefinitions) {
          const sinkName = def.matches(node);
          if (sinkName) {
            // Check if any argument is tainted
            const hasTaintedArg = (node.arguments || []).some(arg =>
              this.isExpressionTainted(arg, taintedVars, sanitizedVars)
            );

            if (hasTaintedArg) {
              matchedSink = {
                definition: def,
                sinkCall: sinkName,
                node,
                snippet: `${sinkName}(...)`
              };
              return;
            }
          }
        }
      }
    });

    return matchedSink;
  }
}
