// Role: Java Recursive-Descent Pratt AST Parser
// Flow: Token stream -> AST Nodes (CompilationUnit, TypeDeclaration, MethodDeclaration, Statements, Expressions, Chains)
// Boundary: Pure JavaScript ESM, zero external dependencies

import { JavaLexer, TokenType } from './java_lexer.mjs';

export const ASTNodeType = {
  COMPILATION_UNIT: 'CompilationUnit',
  PACKAGE_DECLARATION: 'PackageDeclaration',
  IMPORT_DECLARATION: 'ImportDeclaration',
  TYPE_DECLARATION: 'TypeDeclaration',
  FIELD_DECLARATION: 'FieldDeclaration',
  METHOD_DECLARATION: 'MethodDeclaration',
  CONSTRUCTOR_DECLARATION: 'ConstructorDeclaration',
  PARAMETER: 'Parameter',
  ANNOTATION: 'Annotation',
  BLOCK_STATEMENT: 'BlockStatement',
  VARIABLE_DECLARATION: 'VariableDeclaration',
  EXPRESSION_STATEMENT: 'ExpressionStatement',
  IF_STATEMENT: 'IfStatement',
  WHILE_STATEMENT: 'WhileStatement',
  FOR_STATEMENT: 'ForStatement',
  TRY_STATEMENT: 'TryStatement',
  CATCH_CLAUSE: 'CatchClause',
  RETURN_STATEMENT: 'ReturnStatement',
  THROW_STATEMENT: 'ThrowStatement',
  METHOD_INVOCATION: 'MethodInvocation',
  NEW_CLASS: 'NewClass',
  NEW_ARRAY: 'NewArray',
  BINARY_EXPRESSION: 'BinaryExpression',
  UNARY_EXPRESSION: 'UnaryExpression',
  MEMBER_SELECT: 'MemberSelect',
  IDENTIFIER: 'Identifier',
  LITERAL: 'Literal',
  LAMBDA: 'Lambda',
  METHOD_REFERENCE: 'MethodReference',
  CAST_EXPRESSION: 'CastExpression',
  ASSIGNMENT_EXPRESSION: 'AssignmentExpression',
  SYNCHRONIZED_STATEMENT: 'SynchronizedStatement',
  STATIC_INITIALIZER: 'StaticInitializer'
};

export class JavaParser {
  constructor(tokens, filename = '<anonymous>') {
    this.tokens = tokens.filter(t => t.type !== TokenType.COMMENT);
    this.filename = filename;
    this.pos = 0;
  }

  static parse(source, filename = '<anonymous>') {
    const lexer = new JavaLexer(source, filename);
    const tokens = lexer.tokenize();
    const parser = new JavaParser(tokens, filename);
    return parser.parseCompilationUnit();
  }

  peek(offset = 0) {
    const idx = this.pos + offset;
    return idx < this.tokens.length ? this.tokens[idx] : this.tokens[this.tokens.length - 1];
  }

  match(...expectedValues) {
    const tok = this.peek();
    if (!tok || tok.type === TokenType.EOF) return false;
    for (const exp of expectedValues) {
      if (tok.value === exp) {
        this.pos++;
        return tok;
      }
    }
    return false;
  }

  matchType(type) {
    const tok = this.peek();
    if (tok && tok.type === type) {
      this.pos++;
      return tok;
    }
    return false;
  }

  expect(val) {
    const tok = this.peek();
    if (tok && tok.value === val) {
      this.pos++;
      return tok;
    }
    return { type: TokenType.PUNCTUATION, value: val, line: tok?.line || 0, col: tok?.col || 0 };
  }

  parseCompilationUnit() {
    const unit = {
      type: ASTNodeType.COMPILATION_UNIT,
      file: this.filename,
      package: null,
      imports: [],
      types: []
    };

    while (this.peek().type !== TokenType.EOF) {
      // Package declaration
      if (this.peek().value === 'package') {
        this.pos++;
        unit.package = this.parseQualifiedName();
        this.match(';');
        continue;
      }

      // Import declaration
      if (this.peek().value === 'import') {
        this.pos++;
        const isStatic = !!this.match('static');
        const name = this.parseQualifiedName(true);
        unit.imports.push({
          type: ASTNodeType.IMPORT_DECLARATION,
          isStatic,
          name,
          line: this.peek().line
        });
        this.match(';');
        continue;
      }

      // Type declaration (class, interface, record, enum)
      const typeDecl = this.parseTypeDeclaration();
      if (typeDecl) {
        unit.types.push(typeDecl);
      } else {
        // Skip unrecognized token to avoid infinite loop
        this.pos++;
      }
    }

    return unit;
  }

  parseQualifiedName(allowWildcard = false) {
    let name = '';
    while (this.peek().type === TokenType.IDENTIFIER || this.peek().type === TokenType.KEYWORD || this.peek().value === '.') {
      name += this.peek().value;
      this.pos++;
      if (allowWildcard && this.peek().value === '*') {
        name += '*';
        this.pos++;
        break;
      }
    }
    return name;
  }

  parseAnnotations() {
    const annotations = [];
    while (this.peek().type === TokenType.ANNOTATION) {
      const tok = this.pos++;
      const anno = {
        type: ASTNodeType.ANNOTATION,
        name: this.tokens[tok].value,
        line: this.tokens[tok].line,
        col: this.tokens[tok].col,
        arguments: []
      };

      if (this.match('(')) {
        while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
          const arg = this.parseExpression();
          if (arg) anno.arguments.push(arg);
          if (!this.match(',')) break;
        }
        this.match(')');
      }
      annotations.push(anno);
    }
    return annotations;
  }

  parseTypeDeclaration() {
    const annotations = this.parseAnnotations();
    const modifiers = this.parseModifiers();

    let kindTok = this.peek();
    let isAnnotationDecl = false;
    if (kindTok.type === TokenType.ANNOTATION && kindTok.value === 'interface') {
      isAnnotationDecl = true;
    } else if (!['class', 'interface', 'record', 'enum', '@interface'].includes(kindTok.value)) {
      return null;
    }
    this.pos++;
    const kind = isAnnotationDecl ? '@interface' : kindTok.value;
    const name = this.peek().type === TokenType.IDENTIFIER ? this.pos++ && this.tokens[this.pos - 1].value : 'Anonymous';

    // Generic type parameters: <T, E extends Foo>
    if (this.match('<')) {
      this.skipBalanced('<', '>');
    }

    let superClass = null;
    if (kind !== 'interface' && this.match('extends')) {
      superClass = this.parseQualifiedName();
      if (this.match('<')) this.skipBalanced('<', '>');
    }

    const interfaces = [];
    if (this.match('implements') || (kind === 'interface' && this.match('extends'))) {
      do {
        interfaces.push(this.parseQualifiedName());
        if (this.match('<')) this.skipBalanced('<', '>');
      } while (this.match(','));
    }

    // Record components: (String name, int age)
    let recordComponents = [];
    if (kind === 'record' && this.match('(')) {
      recordComponents = this.parseParameters();
      this.match(')');
    }

    const body = {
      constants: [],
      fields: [],
      methods: [],
      innerTypes: []
    };

    if (this.match('{')) {
      // For enums, parse enum constants first
      if (kind === 'enum') {
        while (this.peek().value !== ';' && this.peek().value !== '}' && this.peek().type !== TokenType.EOF) {
          const cAnnos = this.parseAnnotations();
          const cTok = this.matchType(TokenType.IDENTIFIER);
          if (!cTok) break;
          const cArgs = [];
          if (this.match('(')) {
            while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
              const arg = this.parseExpression();
              if (arg) cArgs.push(arg);
              if (!this.match(',')) break;
            }
            this.match(')');
          }
          let cBody = null;
          if (this.peek().value === '{') {
            cBody = this.parseBlock();
          }
          body.constants.push({
            name: cTok.value,
            annotations: cAnnos,
            arguments: cArgs,
            body: cBody,
            line: cTok.line
          });
          if (!this.match(',')) break;
        }
        this.match(';');
      }

      while (this.peek().value !== '}' && this.peek().type !== TokenType.EOF) {
        const memberAnno = this.parseAnnotations();
        const memberMods = this.parseModifiers();

        // Inner type
        if (['class', 'interface', 'record', 'enum'].includes(this.peek().value)) {
          this.pos -= memberMods.length; // backtrack modifiers
          const inner = this.parseTypeDeclaration();
          if (inner) body.innerTypes.push(inner);
          continue;
        }

        // Static or instance initializer block: static { ... } or { ... }
        if (this.peek().value === '{') {
          const initLine = this.peek().line;
          const block = this.parseBlock();
          body.methods.push({
            type: memberMods.includes('static') ? ASTNodeType.STATIC_INITIALIZER : 'InstanceInitializer',
            name: memberMods.includes('static') ? '<clinit>' : '<init>',
            modifiers: memberMods,
            annotations: memberAnno,
            body: block,
            line: initLine
          });
          continue;
        }

        // Check if constructor or method or field
        // Type or ReturnType
        const typeToken = this.parseType();

        // Constructor check: typeName matches class name and followed by '('
        if (typeToken === name && this.peek().value === '(') {
          this.match('(');
          const params = this.parseParameters();
          this.match(')');
          if (this.match('throws')) this.parseQualifiedName();
          const ctorBody = this.parseBlock();
          body.methods.push({
            type: ASTNodeType.CONSTRUCTOR_DECLARATION,
            name,
            modifiers: memberMods,
            annotations: memberAnno,
            parameters: params,
            body: ctorBody,
            line: this.peek().line
          });
          continue;
        }

        const memberNameTok = this.matchType(TokenType.IDENTIFIER) || this.matchType(TokenType.KEYWORD);
        const memberName = memberNameTok ? memberNameTok.value : null;

        if (!memberName) {
          this.pos++;
          continue;
        }

        // Method: followed by '('
        if (this.match('(')) {
          const params = this.parseParameters();
          this.match(')');
          if (this.match('throws')) {
            do { this.parseQualifiedName(); } while (this.match(','));
          }
          let methodBody = null;
          if (this.peek().value === '{') {
            methodBody = this.parseBlock();
          } else {
            this.match(';');
          }

          body.methods.push({
            type: ASTNodeType.METHOD_DECLARATION,
            name: memberName,
            returnType: typeToken,
            modifiers: memberMods,
            annotations: memberAnno,
            parameters: params,
            body: methodBody,
            line: memberNameTok.line,
            col: memberNameTok.col
          });
        } else {
          // Field declaration
          let init = null;
          if (this.match('=')) {
            init = this.parseExpression();
          }
          this.match(';');
          body.fields.push({
            type: ASTNodeType.FIELD_DECLARATION,
            name: memberName,
            fieldType: typeToken,
            modifiers: memberMods,
            annotations: memberAnno,
            initializer: init,
            line: memberNameTok.line
          });
        }
      }
      this.match('}');
    }

    return {
      type: ASTNodeType.TYPE_DECLARATION,
      kind,
      name,
      superClass,
      implements: interfaces,
      recordComponents,
      constants: body.constants,
      annotations,
      modifiers,
      fields: body.fields,
      methods: body.methods,
      innerTypes: body.innerTypes,
      line: kindTok.line,
      col: kindTok.col
    };
  }

  parseModifiers() {
    const mods = [];
    const MOD_KEYWORDS = new Set([
      'public', 'private', 'protected', 'static', 'final', 'abstract',
      'synchronized', 'native', 'transient', 'volatile', 'strictfp', 'default'
    ]);
    while (MOD_KEYWORDS.has(this.peek().value)) {
      mods.push(this.advanceToken().value);
    }
    return mods;
  }

  advanceToken() {
    const tok = this.tokens[this.pos];
    this.pos++;
    return tok;
  }

  parseType() {
    let typeName = '';
    const firstTok = this.peek();
    if (!firstTok || (firstTok.type !== TokenType.IDENTIFIER && firstTok.type !== TokenType.KEYWORD)) {
      return '';
    }
    typeName += this.advanceToken().value;
    while (this.peek().value === '.') {
      typeName += this.advanceToken().value; // '.'
      if (this.peek().type === TokenType.IDENTIFIER || this.peek().type === TokenType.KEYWORD) {
        typeName += this.advanceToken().value;
      }
    }
    // Generic args: <String, List<Integer>>
    if (this.peek().value === '<') {
      typeName += '<';
      this.pos++;
      let depth = 1;
      while (depth > 0 && this.peek().type !== TokenType.EOF) {
        if (this.peek().value === '<') depth++;
        if (this.peek().value === '>') depth--;
        typeName += this.advanceToken().value;
      }
    }
    // Array brackets: []
    while (this.peek().value === '[' && this.peek(1).value === ']') {
      this.pos += 2;
      typeName += '[]';
    }
    return typeName;
  }

  parseParameters() {
    const params = [];
    while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
      const annos = this.parseAnnotations();
      const mods = this.parseModifiers();
      let type = this.parseType();
      const varArgs = !!this.match('...');
      const nameTok = this.matchType(TokenType.IDENTIFIER) || this.matchType(TokenType.KEYWORD);
      let name = nameTok ? nameTok.value : null;

      if (!name && type) {
        // In untyped lambdas e.g. (a, b) -> ..., type holds the parameter name
        name = type;
        type = '';
      } else if (!name) {
        name = `arg${params.length}`;
      }

      params.push({
        type: ASTNodeType.PARAMETER,
        annotations: annos,
        modifiers: mods,
        paramType: type + (varArgs ? '...' : ''),
        name,
        line: nameTok?.line || this.peek().line
      });

      if (!this.match(',')) break;
    }
    return params;
  }

  parseBlock() {
    const block = {
      type: ASTNodeType.BLOCK_STATEMENT,
      statements: [],
      line: this.peek().line
    };
    if (!this.match('{')) return block;

    while (this.peek().value !== '}' && this.peek().type !== TokenType.EOF) {
      const stmt = this.parseStatement();
      if (stmt) block.statements.push(stmt);
      else this.pos++;
    }
    this.match('}');
    return block;
  }

  parseStatement() {
    const tok = this.peek();

    // Block
    if (tok.value === '{') return this.parseBlock();

    // Semicolon (empty statement)
    if (this.match(';')) return null;

    // Synchronized statement: synchronized (expr) { ... }
    if (this.match('synchronized')) {
      this.expect('(');
      const lock = this.parseExpression();
      this.expect(')');
      const body = this.parseBlock();
      return {
        type: ASTNodeType.SYNCHRONIZED_STATEMENT,
        lock,
        body,
        line: tok.line,
        col: tok.col
      };
    }

    // If statement
    if (this.match('if')) {
      this.expect('(');
      const condition = this.parseExpression();
      this.expect(')');
      const consequent = this.parseStatement();
      let alternate = null;
      if (this.match('else')) {
        alternate = this.parseStatement();
      }
      return {
        type: ASTNodeType.IF_STATEMENT,
        condition,
        consequent,
        alternate,
        line: tok.line
      };
    }

    // Try statement (including try-with-resources)
    if (this.match('try')) {
      const resources = [];
      if (this.match('(')) {
        while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
          const res = this.parseStatement();
          if (res) resources.push(res);
          this.match(';');
          if (this.peek().value === ')') break;
        }
        this.match(')');
      }
      const block = this.parseBlock();
      const catchClauses = [];
      while (this.match('catch')) {
        this.expect('(');
        const catchParams = this.parseParameters();
        this.expect(')');
        const catchBody = this.parseBlock();
        catchClauses.push({
          type: ASTNodeType.CATCH_CLAUSE,
          parameters: catchParams,
          body: catchBody
        });
      }
      let finalizer = null;
      if (this.match('finally')) {
        finalizer = this.parseBlock();
      }
      return {
        type: ASTNodeType.TRY_STATEMENT,
        resources,
        block,
        catchClauses,
        finalizer,
        line: tok.line
      };
    }

    // Return statement
    if (this.match('return')) {
      let argument = null;
      if (this.peek().value !== ';') {
        argument = this.parseExpression();
      }
      this.match(';');
      return {
        type: ASTNodeType.RETURN_STATEMENT,
        argument,
        line: tok.line
      };
    }

    // Throw statement
    if (this.match('throw')) {
      const argument = this.parseExpression();
      this.match(';');
      return {
        type: ASTNodeType.THROW_STATEMENT,
        argument,
        line: tok.line
      };
    }

    // While statement
    if (this.match('while')) {
      this.expect('(');
      const condition = this.parseExpression();
      this.expect(')');
      const body = this.parseStatement();
      return {
        type: ASTNodeType.WHILE_STATEMENT,
        condition,
        body,
        line: tok.line
      };
    }

    // For statement
    if (this.match('for')) {
      this.expect('(');
      // Enhanced for or traditional for
      const init = [];
      while (this.peek().value !== ';' && this.peek().value !== ':' && this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
        init.push(this.advanceToken().value);
      }
      let forType = 'traditional';
      if (this.match(':')) {
        forType = 'enhanced';
        const iterable = this.parseExpression();
        this.expect(')');
        const body = this.parseStatement();
        return {
          type: ASTNodeType.FOR_STATEMENT,
          forType,
          variable: init.join(' '),
          iterable,
          body,
          line: tok.line
        };
      }
      this.match(';');
      const test = this.peek().value !== ';' ? this.parseExpression() : null;
      this.match(';');
      const update = [];
      while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
        const u = this.parseExpression();
        if (u) update.push(u);
        if (!this.match(',')) {
          if (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
            this.advanceToken();
          }
          break;
        }
      }
      this.match(')');
      const body = this.parseStatement();
      return {
        type: ASTNodeType.FOR_STATEMENT,
        forType,
        init: init.join(' '),
        test,
        update,
        body,
        line: tok.line
      };
    }

    // Variable declaration vs Expression statement
    // Look ahead to see if it's "Type varName = ..." or "varName = ..."
    const savedPos = this.pos;
    const typeStr = this.tryParseType();
    if (typeStr && this.peek().type === TokenType.IDENTIFIER && (this.peek(1).value === '=' || this.peek(1).value === ';' || this.peek(1).value === ',')) {
      const varNameTok = this.advanceToken();
      let init = null;
      if (this.match('=')) {
        init = this.parseExpression();
      }
      this.match(';');
      return {
        type: ASTNodeType.VARIABLE_DECLARATION,
        varType: typeStr,
        name: varNameTok.value,
        initializer: init,
        line: varNameTok.line,
        col: varNameTok.col
      };
    }

    // Otherwise, parse as general expression statement
    this.pos = savedPos;
    const expr = this.parseExpression();
    this.match(';');
    return {
      type: ASTNodeType.EXPRESSION_STATEMENT,
      expression: expr,
      line: tok.line,
      col: tok.col
    };
  }

  tryParseType(allowParenClose = false) {
    const start = this.pos;
    const type = this.parseType();
    if (type.length > 0 && (this.peek().type === TokenType.IDENTIFIER || (allowParenClose && this.peek().value === ')'))) {
      return type;
    }
    this.pos = start;
    return null;
  }

  // Pratt precedence expression parsing
  parseExpression(precedence = 0) {
    let left = this.parsePrefix();
    if (!left) return null;

    while (this.peek().type !== TokenType.EOF) {
      const nextTok = this.peek();
      const nextPrec = this.getInfixPrecedence(nextTok);
      if (nextPrec <= precedence) break;

      left = this.parseInfix(left, nextPrec);
    }

    return left;
  }

  getInfixPrecedence(tok) {
    if (!tok) return 0;
    if (tok.value === '.') return 15;
    if (['++', '--'].includes(tok.value)) return 15;
    if (tok.value === '::') return 14;
    if (tok.value === '(') return 13; // Method call
    if (tok.value === '[') return 13; // Array access
    if (['*', '/', '%'].includes(tok.value)) return 10;
    if (['+', '-'].includes(tok.value)) return 9;
    if (['<<', '>>', '>>>'].includes(tok.value)) return 8;
    if (['<', '<=', '>', '>=', 'instanceof'].includes(tok.value)) return 7;
    if (['==', '!='].includes(tok.value)) return 6;
    if (tok.value === '&') return 5;
    if (tok.value === '^') return 4;
    if (tok.value === '|') return 3;
    if (tok.value === '&&') return 2;
    if (tok.value === '||') return 1;
    if (['=', '+=', '-=', '*=', '/='].includes(tok.value)) return 0.5;
    if (tok.value === '->') return 0.4;
    return 0;
  }

  parsePrefix() {
    const tok = this.peek();
    if (!tok || tok.type === TokenType.EOF) return null;

    // Literals
    if (tok.type === TokenType.STRING) {
      this.pos++;
      return {
        type: ASTNodeType.LITERAL,
        value: tok.value,
        raw: `"${tok.value}"`,
        literalType: 'string',
        isTextBlock: tok.isTextBlock,
        line: tok.line,
        col: tok.col
      };
    }
    if (tok.type === TokenType.CHAR) {
      this.pos++;
      return {
        type: ASTNodeType.LITERAL,
        value: tok.value,
        raw: `'${tok.value}'`,
        literalType: 'char',
        line: tok.line,
        col: tok.col
      };
    }
    if (tok.type === TokenType.NUMBER) {
      this.pos++;
      return {
        type: ASTNodeType.LITERAL,
        value: tok.value,
        raw: tok.value,
        literalType: 'number',
        line: tok.line,
        col: tok.col
      };
    }
    if (tok.value === 'true' || tok.value === 'false') {
      this.pos++;
      return {
        type: ASTNodeType.LITERAL,
        value: tok.value === 'true',
        raw: tok.value,
        literalType: 'boolean',
        line: tok.line,
        col: tok.col
      };
    }
    if (tok.value === 'null') {
      this.pos++;
      return {
        type: ASTNodeType.LITERAL,
        value: null,
        raw: 'null',
        literalType: 'null',
        line: tok.line,
        col: tok.col
      };
    }

    // Array literal initializer: { "a", "b" }
    if (tok.value === '{') {
      this.pos++;
      const elements = [];
      while (this.peek().value !== '}' && this.peek().type !== TokenType.EOF) {
        const elem = this.parseExpression();
        if (elem) elements.push(elem);
        if (!this.match(',')) break;
      }
      this.match('}');
      return {
        type: ASTNodeType.NEW_ARRAY,
        elements,
        line: tok.line,
        col: tok.col
      };
    }

    // New Class / New Array
    if (tok.value === 'new') {
      this.pos++;
      const type = this.parseType();
      if (type.endsWith('[]') || this.match('[')) {
        let sizeExpr = null;
        if (!type.endsWith('[]')) {
          sizeExpr = this.peek().value !== ']' ? this.parseExpression() : null;
          this.match(']');
        }
        const elements = [];
        if (this.match('{')) {
          while (this.peek().value !== '}' && this.peek().type !== TokenType.EOF) {
            const elem = this.parseExpression();
            if (elem) elements.push(elem);
            if (!this.match(',')) break;
          }
          this.match('}');
        }
        return {
          type: ASTNodeType.NEW_ARRAY,
          arrayType: type,
          size: sizeExpr,
          elements,
          line: tok.line,
          col: tok.col
        };
      }
      if (this.match('(')) {
        const args = [];
        while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
          const arg = this.parseExpression();
          if (arg) args.push(arg);
          if (!this.match(',')) break;
        }
        this.match(')');
        return {
          type: ASTNodeType.NEW_CLASS,
          className: type,
          arguments: args,
          line: tok.line,
          col: tok.col
        };
      }
    }

    // Parenthesized expression / Cast / Lambda
    if (tok.value === '(') {
      this.pos++;

      // 1. Zero-argument lambda: () -> ...
      if (this.peek().value === ')' && this.peek(1).value === '->') {
        this.match(')');
        this.match('->');
        const lambdaBody = this.peek().value === '{' ? this.parseBlock() : this.parseExpression(0.4);
        return {
          type: ASTNodeType.LAMBDA,
          parameters: [],
          body: lambdaBody,
          line: tok.line,
          col: tok.col
        };
      }

      // 2. Check if this is a parenthesized lambda parameter list: (a, b) -> ... or (String a, int b) -> ...
      let parenDepth = 1;
      let scanPos = this.pos;
      while (scanPos < this.tokens.length && parenDepth > 0) {
        if (this.tokens[scanPos].value === '(') parenDepth++;
        else if (this.tokens[scanPos].value === ')') parenDepth--;
        scanPos++;
      }
      if (parenDepth === 0 && scanPos < this.tokens.length && this.tokens[scanPos].value === '->') {
        const params = this.parseParameters();
        this.match(')');
        this.match('->');
        const lambdaBody = this.peek().value === '{' ? this.parseBlock() : this.parseExpression(0.4);
        return {
          type: ASTNodeType.LAMBDA,
          parameters: params,
          body: lambdaBody,
          line: tok.line,
          col: tok.col
        };
      }

      // Check cast: (String) expr
      const saved = this.pos;
      const castType = this.tryParseType(true);
      if (castType && this.match(')')) {
        const expr = this.parseExpression(12);
        if (expr) {
          return {
            type: ASTNodeType.CAST_EXPRESSION,
            castType,
            expression: expr,
            line: tok.line,
            col: tok.col
          };
        }
      }
      this.pos = saved;
      const expr = this.parseExpression();
      if (!expr && this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
        this.advanceToken();
      }
      this.expect(')');
      return expr;
    }

    // Unary prefix: !, -, +, ++, --
    if (['!', '-', '+', '++', '--', '~'].includes(tok.value)) {
      this.pos++;
      const operand = this.parseExpression(11);
      return {
        type: ASTNodeType.UNARY_EXPRESSION,
        operator: tok.value,
        argument: operand,
        prefix: true,
        line: tok.line,
        col: tok.col
      };
    }

    // Identifier or Keyword (this, super)
    if (tok.type === TokenType.IDENTIFIER || ['this', 'super'].includes(tok.value)) {
      this.pos++;
      return {
        type: ASTNodeType.IDENTIFIER,
        name: tok.value,
        line: tok.line,
        col: tok.col
      };
    }

    return null;
  }

  parseInfix(left, precedence) {
    const tok = this.advanceToken();

    // Postfix ++, --: left++, left--
    if (['++', '--'].includes(tok.value)) {
      return {
        type: ASTNodeType.UNARY_EXPRESSION,
        operator: tok.value,
        argument: left,
        prefix: false,
        line: tok.line,
        col: tok.col
      };
    }

    // Member select or method invocation: left.right
    if (tok.value === '.') {
      const propTok = this.advanceToken();
      const memberExpr = {
        type: ASTNodeType.MEMBER_SELECT,
        object: left,
        property: propTok ? propTok.value : '',
        line: tok.line,
        col: tok.col
      };

      // If immediately followed by '(', it's a method invocation: left.method(...)
      if (this.peek().value === '(') {
        this.pos++; // Skip '('
        const args = [];
        while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
          const arg = this.parseExpression();
          if (arg) args.push(arg);
          if (!this.match(',')) break;
        }
        this.match(')');
        return {
          type: ASTNodeType.METHOD_INVOCATION,
          object: left,
          methodName: memberExpr.property,
          arguments: args,
          line: tok.line,
          col: tok.col
        };
      }
      return memberExpr;
    }

    // Method reference: left::right
    if (tok.value === '::') {
      const targetTok = this.advanceToken();
      return {
        type: ASTNodeType.METHOD_REFERENCE,
        target: left,
        methodName: targetTok ? targetTok.value : '',
        line: tok.line,
        col: tok.col
      };
    }

    // Direct invocation on left: func(...)
    if (tok.value === '(') {
      const args = [];
      while (this.peek().value !== ')' && this.peek().type !== TokenType.EOF) {
        const arg = this.parseExpression();
        if (arg) args.push(arg);
        if (!this.match(',')) break;
      }
      this.match(')');
      return {
        type: ASTNodeType.METHOD_INVOCATION,
        object: null,
        methodName: left.name || '',
        callee: left,
        arguments: args,
        line: tok.line,
        col: tok.col
      };
    }

    // Assignment: left = right, left += right
    if (['=', '+=', '-=', '*=', '/='].includes(tok.value)) {
      const right = this.parseExpression(precedence - 0.1);
      return {
        type: ASTNodeType.ASSIGNMENT_EXPRESSION,
        operator: tok.value,
        left,
        right,
        line: tok.line,
        col: tok.col
      };
    }

    // Lambda expression: x -> ...
    if (tok.value === '->') {
      const params = left.type === ASTNodeType.IDENTIFIER
        ? [{ type: ASTNodeType.PARAMETER, name: left.name, line: left.line, col: left.col }]
        : (Array.isArray(left.parameters) ? left.parameters : []);
      const body = this.peek().value === '{' ? this.parseBlock() : this.parseExpression(0.4);
      return {
        type: ASTNodeType.LAMBDA,
        parameters: params,
        body,
        line: tok.line,
        col: tok.col
      };
    }

    // Binary expressions: left + right, left && right, left == right
    const right = this.parseExpression(precedence);
    return {
      type: ASTNodeType.BINARY_EXPRESSION,
      operator: tok.value,
      left,
      right,
      line: tok.line,
      col: tok.col
    };
  }

  skipBalanced(openCh, closeCh) {
    let depth = 1;
    while (depth > 0 && this.peek().type !== TokenType.EOF) {
      if (this.peek().value === openCh) depth++;
      if (this.peek().value === closeCh) depth--;
      this.pos++;
    }
  }

  // Traversal helper: Walk AST and call visitor
  static walk(node, visitor) {
    if (!node || typeof node !== 'object') return;

    if (visitor(node) === false) return;

    for (const key of Object.keys(node)) {
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) {
          if (item && typeof item === 'object' && item.type) {
            JavaParser.walk(item, visitor);
          }
        }
      } else if (child && typeof child === 'object' && child.type) {
        JavaParser.walk(child, visitor);
      }
    }
  }

  // Helper: Find all nodes of specific types
  static findAll(ast, ...nodeTypes) {
    const types = new Set(nodeTypes);
    const results = [];
    JavaParser.walk(ast, (node) => {
      if (types.has(node.type)) {
        results.push(node);
      }
    });
    return results;
  }
}
