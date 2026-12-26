// Role: Cloud-Native Microservices Interface & Protocol Tracer
// Flow: Discover OpenFeign clients, gRPC stubs, and Kafka/RabbitMQ event listeners -> Extract RPC bindings and taint sources
// Boundary: Pure JavaScript ESM, zero external dependencies

import { ASTNodeType, JavaParser } from '../core/java_ast_parser.mjs';

export const ServiceBindingType = {
  FEIGN_CLIENT: 'FEIGN_CLIENT',
  REST_CONTROLLER: 'REST_CONTROLLER',
  GRPC_SERVICE: 'GRPC_SERVICE',
  GRPC_STUB: 'GRPC_STUB',
  KAFKA_LISTENER: 'KAFKA_LISTENER',
  KAFKA_PRODUCER: 'KAFKA_PRODUCER',
  RABBIT_LISTENER: 'RABBIT_LISTENER',
  RABBIT_PRODUCER: 'RABBIT_PRODUCER'
};

export class MicroserviceTracer {
  constructor() {
    this.feignClients = new Map(); // clientName -> { className, methods: [] }
    this.restEndpoints = new Map(); // path -> { className, methodName, file, line }
    this.grpcServices = new Map(); // serviceName -> { className, methods: [] }
    this.grpcStubs = []; // calls to stub.method(req)
    this.messageListeners = new Map(); // topicOrQueue -> [{ className, methodName, file, line, paramName }]
    this.messageProducers = []; // { topicOrQueue, callerMethod, payloadArg, file, line }
  }

  indexCompilationUnit(ast, serviceName = 'default-service') {
    if (!ast) return;

    for (const type of ast.types || []) {
      const typeAnnotations = type.annotations || [];

      // 1. Spring Cloud OpenFeign: @FeignClient(name = "user-service", url = "...")
      const feignAnno = typeAnnotations.find(a => a.name === 'FeignClient');
      if (feignAnno) {
        const clientTarget = this.extractAnnotationValue(feignAnno, 'name') ||
                             this.extractAnnotationValue(feignAnno, 'value') ||
                             type.name;
        const methods = [];
        for (const m of type.methods || []) {
          const mappingAnno = (m.annotations || []).find(a =>
            ['GetMapping', 'PostMapping', 'PutMapping', 'DeleteMapping', 'RequestMapping'].includes(a.name)
          );
          const path = mappingAnno ? this.extractAnnotationValue(mappingAnno, 'value') || '/' : '/';
          methods.push({
            name: m.name,
            path,
            parameters: (m.parameters || []).map(p => ({
              name: p.name,
              type: p.type || p.paramType,
              annotations: (p.annotations || []).map(a => a.name)
            }))
          });
        }
        this.feignClients.set(type.name, {
          serviceName,
          clientTarget,
          className: type.name,
          file: ast.file,
          methods
        });
      }

      // 2. REST Controllers: @RestController, @Controller
      const isController = typeAnnotations.some(a => ['RestController', 'Controller'].includes(a.name));
      if (isController) {
        const basePathAnno = typeAnnotations.find(a => a.name === 'RequestMapping');
        const basePath = basePathAnno ? (this.extractAnnotationValue(basePathAnno, 'value') || '') : '';

        for (const m of type.methods || []) {
          const mappingAnno = (m.annotations || []).find(a =>
            ['GetMapping', 'PostMapping', 'PutMapping', 'DeleteMapping', 'RequestMapping', 'Path'].includes(a.name)
          );
          if (mappingAnno) {
            const subPath = this.extractAnnotationValue(mappingAnno, 'value') || '';
            const fullPath = this.normalizePath(basePath + '/' + subPath);
            this.restEndpoints.set(fullPath, {
              serviceName,
              className: type.name,
              methodName: m.name,
              file: ast.file,
              line: m.line,
              parameters: (m.parameters || []).map(p => p.name)
            });
          }
        }
      }

      // 3. gRPC Services: extends ...ImplBase or implements BindableService
      const isGrpcService = type.name.endsWith('Impl') ||
                            (type.modifiers && type.modifiers.includes('BindableService')) ||
                            (type.heritage && type.heritage.includes('ImplBase'));
      if (isGrpcService) {
        const grpcMethods = [];
        for (const m of type.methods || []) {
          if (m.parameters?.length >= 1) {
            const reqParam = m.parameters[0];
            grpcMethods.push({
              name: m.name,
              requestType: reqParam.type || reqParam.paramType,
              requestParamName: reqParam.name,
              line: m.line
            });
          }
        }
        this.grpcServices.set(type.name, {
          serviceName,
          className: type.name,
          file: ast.file,
          methods: grpcMethods
        });
      }

      // 4. Message Listeners & Producers in Methods
      for (const m of type.methods || []) {
        // Inspect method annotations for @KafkaListener / @RabbitListener
        const kafkaAnno = (m.annotations || []).find(a => a.name === 'KafkaListener');
        if (kafkaAnno) {
          const topic = this.extractAnnotationValue(kafkaAnno, 'topics') || 'default-topic';
          const param = m.parameters?.[0];
          const paramName = param ? param.name : 'message';
          if (!this.messageListeners.has(topic)) this.messageListeners.set(topic, []);
          this.messageListeners.get(topic).push({
            serviceName,
            topic,
            className: type.name,
            methodName: m.name,
            file: ast.file,
            line: m.line,
            paramName
          });
        }

        const rabbitAnno = (m.annotations || []).find(a => a.name === 'RabbitListener');
        if (rabbitAnno) {
          const queue = this.extractAnnotationValue(rabbitAnno, 'queues') || 'default-queue';
          const param = m.parameters?.[0];
          const paramName = param ? param.name : 'message';
          if (!this.messageListeners.has(queue)) this.messageListeners.set(queue, []);
          this.messageListeners.get(queue).push({
            serviceName,
            topic: queue,
            className: type.name,
            methodName: m.name,
            file: ast.file,
            line: m.line,
            paramName
          });
        }

        // Walk method body for Kafka / Rabbit producer calls
        if (m.body) {
          JavaParser.walk(m.body, node => {
            if (node.type === ASTNodeType.METHOD_INVOCATION) {
              const mName = node.methodName;

              // kafkaTemplate.send("topic", payload)
              if (mName === 'send' && (node.callee?.includes('kafka') || node.object?.name?.toLowerCase().includes('kafka'))) {
                const topicArg = node.arguments?.[0];
                const payloadArg = node.arguments?.[1];
                const topicVal = topicArg?.value || topicArg?.name || 'default-topic';
                this.messageProducers.push({
                  serviceName,
                  protocol: 'KAFKA',
                  topic: String(topicVal).replace(/["']/g, ''),
                  className: type.name,
                  methodName: m.name,
                  payloadArg,
                  file: ast.file,
                  line: node.line
                });
              }

              // rabbitTemplate.convertAndSend("exchange", "routingKey", payload)
              if (mName === 'convertAndSend' && (node.callee?.includes('rabbit') || node.object?.name?.toLowerCase().includes('rabbit'))) {
                const queueArg = node.arguments?.[1] || node.arguments?.[0];
                const payloadArg = node.arguments?.[2] || node.arguments?.[1];
                const queueVal = queueArg?.value || queueArg?.name || 'default-queue';
                this.messageProducers.push({
                  serviceName,
                  protocol: 'RABBITMQ',
                  topic: String(queueVal).replace(/["']/g, ''),
                  className: type.name,
                  methodName: m.name,
                  payloadArg,
                  file: ast.file,
                  line: node.line
                });
              }

              // gRPC Client stub call: stub.methodName(request)
              if (node.callee?.endsWith('Stub') || node.object?.name?.endsWith('Stub')) {
                this.grpcStubs.push({
                  serviceName,
                  stubName: node.object?.name || node.callee,
                  methodName: mName,
                  argument: node.arguments?.[0],
                  callerClass: type.name,
                  callerMethod: m.name,
                  file: ast.file,
                  line: node.line
                });
              }
            }
          });
        }
      }
    }
  }

  extractAnnotationValue(annotation, attrName = 'value') {
    if (!annotation.arguments || annotation.arguments.length === 0) return null;
    for (const arg of annotation.arguments) {
      if (!arg) continue;

      // Handle AST AssignmentExpression: topics = "order-created" or queues = "orders"
      if (arg.type === 'AssignmentExpression') {
        const key = arg.left?.name || arg.left?.value;
        if (key === attrName || (!attrName && key === 'value')) {
          const valNode = arg.right;
          return String(valNode?.value ?? valNode?.name ?? valNode?.raw ?? '').replace(/["']/g, '');
        }
      }

      // Handle AST Literal: @GetMapping("/billing")
      if (arg.type === 'Literal') {
        if (attrName === 'value' || attrName === 'topics' || attrName === 'queues' || attrName === 'name') {
          return String(arg.value ?? arg.raw ?? '').replace(/["']/g, '');
        }
      }

      // Handle plain string representation or fallback
      const valStr = typeof arg === 'string' ? arg : (arg.value !== undefined ? String(arg.value) : '');
      if (valStr.includes('=')) {
        const [k, v] = valStr.split('=').map(s => s.trim().replace(/["']/g, ''));
        if (k === attrName) return v;
      } else if (attrName === 'value' || attrName === 'topics' || attrName === 'queues' || attrName === 'name') {
        if (valStr) return valStr.replace(/["']/g, '');
      }
    }
    return null;
  }

  normalizePath(p) {
    return '/' + p.split('/').filter(Boolean).join('/');
  }
}
