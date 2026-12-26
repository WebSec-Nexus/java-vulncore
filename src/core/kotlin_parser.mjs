// Role: Kotlin 1.9/2.0 Pure ESM Lexer and AST Parser
// Flow: Source text -> Lexical Tokenization -> Kotlin AST Nodes compatible with java-vulncore TaintEngine
// Boundary: Pure JavaScript ESM, zero external dependencies

import { ASTNodeType } from './java_ast_parser.mjs';

export const KotlinTokenType = {
  KEYWORD: 'KEYWORD',
  IDENTIFIER: 'IDENTIFIER',
  ANNOTATION: 'ANNOTATION',
  STRING: 'STRING',
  STRING_TEMPLATE: 'STRING_TEMPLATE',
  NUMBER: 'NUMBER',
  OPERATOR: 'OPERATOR',
  PUNCTUATION: 'PUNCTUATION',
  COMMENT: 'COMMENT',
  EOF: 'EOF'
};

const KOTLIN_KEYWORDS = new Set([
  'package', 'import', 'class', 'interface', 'fun', 'val', 'var',
  'object', 'companion', 'data', 'sealed', 'open', 'override',
  'private', 'protected', 'public', 'internal', 'abstract', 'final',
  'enum', 'annotation', 'suspend', 'inline', 'infix', 'operator',
  'if', 'else', 'when', 'for', 'while', 'do', 'try', 'catch', 'finally',
  'return', 'throw', 'this', 'super', 'is', 'as', 'in', 'out',
  'typealias', 'true', 'false', 'null', 'constructor', 'init'
]);

export class KotlinLexer {
  constructor(source, filename = '<anonymous>') {
    this.source = source;
    this.filename = filename;
    this.length = source.length;
    this.pos = 0;
    this.line = 1;
    this.col = 1;
  }

  peek(offset = 0) {
    const idx = this.pos + offset;
    return idx < this.length ? this.source[idx] : '';
  }

  advance() {
    if (this.pos >= this.length) return '';
    const ch = this.source[this.pos++];
    if (ch === '\n') {
      this.line++;
      this.col = 1;
    } else {
      this.col++;
    }
    return ch;
  }

  skipWhitespace() {
    while (this.pos < this.length) {
      const ch = this.peek();
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        this.advance();
      } else {
        break;
      }
    }
  }

  tokenize(includeComments = false) {
    const tokens = [];

    while (this.pos < this.length) {
      this.skipWhitespace();
      if (this.pos >= this.length) break;

      const startLine = this.line;
      const startCol = this.col;
      const ch = this.peek();
      const nextCh = this.peek(1);

      // Comments: // or /* ... */
      if (ch === '/' && (nextCh === '/' || nextCh === '*')) {
        const comment = this.readComment();
        if (includeComments) tokens.push(comment);
        continue;
      }

      // Annotations: @Annotation or @file:Annotation or @get:Annotation
      if (ch === '@') {
        tokens.push(this.readAnnotation());
        continue;
      }

      // Triple-quoted multiline string """..."""
      if (ch === '"' && this.peek(1) === '"' && this.peek(2) === '"') {
        tokens.push(this.readTripleString());
        continue;
      }

      // Regular String "..."
      if (ch === '"') {
        tokens.push(this.readString());
        continue;
      }

      // Character literal 'x'
      if (ch === "'") {
        tokens.push(this.readChar());
        continue;
      }

      // Numbers
      if (this.isDigit(ch)) {
        tokens.push(this.readNumber());
        continue;
      }

      // Identifiers / Keywords / Backticked identifiers `val`
      if (this.isIdentStart(ch) || ch === '`') {
        tokens.push(this.readIdentifierOrKeyword());
        continue;
      }

      // Multi-character operators: ?:, ?., ->, ==, !=, <=, >=, &&, ||, ++, --, +=, -=
      if (ch === '?' && nextCh === ':') {
        this.advance(); this.advance();
        tokens.push({ type: KotlinTokenType.OPERATOR, value: '?:', line: startLine, col: startCol });
        continue;
      }
      if (ch === '?' && nextCh === '.') {
        this.advance(); this.advance();
        tokens.push({ type: KotlinTokenType.OPERATOR, value: '?.', line: startLine, col: startCol });
        continue;
      }
      if (ch === '-' && nextCh === '>') {
        this.advance(); this.advance();
        tokens.push({ type: KotlinTokenType.OPERATOR, value: '->', line: startLine, col: startCol });
        continue;
      }
      if ((ch === '=' && nextCh === '=') ||
          (ch === '!' && nextCh === '=') ||
          (ch === '<' && nextCh === '=') ||
          (ch === '>' && nextCh === '=') ||
          (ch === '&' && nextCh === '&') ||
          (ch === '|' && nextCh === '|') ||
          (ch === '+' && nextCh === '=') ||
          (ch === '-' && nextCh === '=') ||
          (ch === '*' && nextCh === '=')) {
        const op = this.advance() + this.advance();
        tokens.push({ type: KotlinTokenType.OPERATOR, value: op, line: startLine, col: startCol });
        continue;
      }

      // Single character operators and punctuation
      const punc = '{}(),;.:?[]';
      if (punc.includes(ch)) {
        this.advance();
        tokens.push({ type: KotlinTokenType.PUNCTUATION, value: ch, line: startLine, col: startCol });
        continue;
      }

      const singleOps = '+-*/%=<>!&|^~';
      if (singleOps.includes(ch)) {
        this.advance();
        tokens.push({ type: KotlinTokenType.OPERATOR, value: ch, line: startLine, col: startCol });
        continue;
      }

      // Catch-all
      this.advance();
      tokens.push({ type: KotlinTokenType.PUNCTUATION, value: ch, line: startLine, col: startCol });
    }

    tokens.push({ type: KotlinTokenType.EOF, value: '<EOF>', line: this.line, col: this.col });
    return tokens;
  }

  isDigit(ch) {
    return ch >= '0' && ch <= '9';
  }

  isIdentStart(ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_';
  }

  isIdentPart(ch) {
    return this.isIdentStart(ch) || this.isDigit(ch);
  }

  readComment() {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // consume '/'
    const next = this.advance(); // consume '/' or '*'
    let val = '/' + next;

    if (next === '/') {
      while (this.pos < this.length && this.peek() !== '\n') {
        val += this.advance();
      }
    } else {
      while (this.pos < this.length) {
        if (this.peek() === '*' && this.peek(1) === '/') {
          val += this.advance() + this.advance();
          break;
        }
        val += this.advance();
      }
    }
    return { type: KotlinTokenType.COMMENT, value: val, line: startLine, col: startCol };
  }

  readAnnotation() {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // consume '@'
    let name = '';

    // Handle site-target like @field:Param or @file:JvmName
    while (this.pos < this.length && (this.isIdentPart(this.peek()) || this.peek() === ':')) {
      name += this.advance();
    }
    return { type: KotlinTokenType.ANNOTATION, value: '@' + name, name: name.includes(':') ? name.split(':')[1] : name, line: startLine, col: startCol };
  }

  readTripleString() {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); this.advance(); this.advance(); // consume """
    let val = '';
    while (this.pos < this.length) {
      if (this.peek() === '"' && this.peek(1) === '"' && this.peek(2) === '"') {
        this.advance(); this.advance(); this.advance();
        break;
      }
      val += this.advance();
    }
    return { type: KotlinTokenType.STRING, value: val, raw: `"""${val}"""`, line: startLine, col: startCol };
  }

  readString() {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // consume opening "
    let val = '';
    let hasTemplate = false;

    while (this.pos < this.length) {
      const ch = this.peek();
      if (ch === '\\') {
        val += this.advance() + this.advance();
      } else if (ch === '$') {
        hasTemplate = true;
        val += this.advance();
      } else if (ch === '"') {
        this.advance();
        break;
      } else {
        val += this.advance();
      }
    }

    return {
      type: hasTemplate ? KotlinTokenType.STRING_TEMPLATE : KotlinTokenType.STRING,
      value: val,
      raw: `"${val}"`,
      line: startLine,
      col: startCol
    };
  }

  readChar() {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // '
    let val = '';
    while (this.pos < this.length && this.peek() !== "'") {
      if (this.peek() === '\\') val += this.advance();
      val += this.advance();
    }
    if (this.peek() === "'") this.advance();
    return { type: KotlinTokenType.STRING, value: val, raw: `'${val}'`, line: startLine, col: startCol };
  }

  readNumber() {
    const startLine = this.line;
    const startCol = this.col;
    let val = '';
    while (this.pos < this.length && (this.isDigit(this.peek()) || this.peek() === '.' || this.peek() === 'L' || this.peek() === 'f')) {
      val += this.advance();
    }
    return { type: KotlinTokenType.NUMBER, value: val, line: startLine, col: startCol };
  }

  readIdentifierOrKeyword() {
    const startLine = this.line;
    const startCol = this.col;

    if (this.peek() === '`') {
      this.advance();
      let val = '';
      while (this.pos < this.length && this.peek() !== '`') {
        val += this.advance();
      }
      if (this.peek() === '`') this.advance();
      return { type: KotlinTokenType.IDENTIFIER, value: val, line: startLine, col: startCol };
    }

    let val = '';
    while (this.pos < this.length && this.isIdentPart(this.peek())) {
      val += this.advance();
    }

    if (KOTLIN_KEYWORDS.has(val)) {
      return { type: KotlinTokenType.KEYWORD, value: val, line: startLine, col: startCol };
    }
    return { type: KotlinTokenType.IDENTIFIER, value: val, line: startLine, col: startCol };
  }
}

export class KotlinParser {
  constructor(tokens, filename = '<anonymous>') {
    this.tokens = tokens.filter(t => t.type !== KotlinTokenType.COMMENT);
    this.filename = filename;
    this.pos = 0;
  }

  static parse(source, filename = '<anonymous>') {
    const lexer = new KotlinLexer(source, filename);
    const tokens = lexer.tokenize();
    const parser = new KotlinParser(tokens, filename);
    return parser.parseCompilationUnit();
  }

  peek(offset = 0) {
    const idx = this.pos + offset;
    return idx < this.tokens.length ? this.tokens[idx] : this.tokens[this.tokens.length - 1];
  }

  match(...expectedValues) {
    const tok = this.peek();
    if (!tok || tok.type === KotlinTokenType.EOF) return false;
    for (const exp of expectedValues) {
      if (tok.value === exp) {
        this.pos++;
        return tok;
      }
    }
    return false;
  }

  consume(expectedValue) {
    const tok = this.peek();
    if (tok && tok.value === expectedValue) {
      this.pos++;
      return tok;
    }
    return null;
  }

  parseCompilationUnit() {
    const unit = {
      type: ASTNodeType.COMPILATION_UNIT,
      file: this.filename,
      packageDeclaration: null,
      imports: [],
      types: []
    };

    const pendingAnnotations = [];

    while (this.pos < this.tokens.length && this.peek().type !== KotlinTokenType.EOF) {
      const tok = this.peek();

      // Collect top-level annotations
      if (tok.type === KotlinTokenType.ANNOTATION) {
        pendingAnnotations.push(this.parseAnnotation());
        continue;
      }

      if (tok.value === 'package') {
        unit.packageDeclaration = this.parsePackage();
        continue;
      }

      if (tok.value === 'import') {
        unit.imports.push(this.parseImport());
        continue;
      }

      // Class / Interface / Object declarations
      if (['class', 'interface', 'object'].includes(tok.value) ||
          (tok.value === 'data' && this.peek(1)?.value === 'class') ||
          (tok.value === 'sealed' && (this.peek(1)?.value === 'class' || this.peek(1)?.value === 'interface')) ||
          (tok.value === 'enum' && this.peek(1)?.value === 'class') ||
          (tok.value === 'open' && this.peek(1)?.value === 'class')) {
        const typeDecl = this.parseTypeDeclaration([...pendingAnnotations]);
        pendingAnnotations.length = 0;
        if (typeDecl) unit.types.push(typeDecl);
        continue;
      }

      // Top-level function
      if (tok.value === 'fun' || (tok.value === 'suspend' && this.peek(1)?.value === 'fun')) {
        const fn = this.parseFunctionDeclaration([...pendingAnnotations]);
        pendingAnnotations.length = 0;
        // Place top-level functions in a synthetic FileKt type declaration
        let topType = unit.types.find(t => t.name.endsWith('Kt'));
        if (!topType) {
          const baseName = this.filename.replace(/^.*[\\/]/, '').replace(/\.(kt|kts)$/, '');
          topType = {
            type: ASTNodeType.TYPE_DECLARATION,
            name: `${baseName}Kt`,
            kind: 'class',
            annotations: [],
            fields: [],
            methods: [],
            line: fn.line,
            col: fn.col
          };
          unit.types.push(topType);
        }
        topType.methods.push(fn);
        continue;
      }

      // Skip semicolon or unhandled tokens
      this.pos++;
    }

    return unit;
  }

  parsePackage() {
    this.consume('package');
    let pkg = '';
    while (this.pos < this.tokens.length) {
      const tok = this.peek();
      if (tok.value === ';' || tok.type === KotlinTokenType.EOF || tok.value === 'import' || tok.type === KotlinTokenType.KEYWORD) break;
      pkg += tok.value;
      this.pos++;
    }
    this.consume(';');
    return { type: ASTNodeType.PACKAGE_DECLARATION, name: pkg };
  }

  parseImport() {
    this.consume('import');
    let imp = '';
    while (this.pos < this.tokens.length) {
      const tok = this.peek();
      if (tok.value === ';' || tok.type === KotlinTokenType.EOF || tok.type === KotlinTokenType.KEYWORD) break;
      imp += tok.value;
      this.pos++;
    }
    this.consume(';');
    return { type: ASTNodeType.IMPORT_DECLARATION, name: imp };
  }

  parseAnnotation() {
    const tok = this.peek();
    this.pos++;
    const name = tok.name || tok.value.replace(/^@/, '');
    const args = [];

    if (this.match('(')) {
      let depth = 1;
      let argVal = '';
      while (this.pos < this.tokens.length && depth > 0) {
        const cur = this.peek();
        if (cur.value === '(') depth++;
        else if (cur.value === ')') {
          depth--;
          if (depth === 0) {
            if (argVal.trim()) args.push({ value: argVal.trim() });
            this.pos++;
            break;
          }
        } else if (cur.value === ',' && depth === 1) {
          if (argVal.trim()) args.push({ value: argVal.trim() });
          argVal = '';
          this.pos++;
          continue;
        }
        argVal += cur.raw || cur.value;
        this.pos++;
      }
    }

    return {
      type: ASTNodeType.ANNOTATION,
      name,
      arguments: args,
      line: tok.line,
      col: tok.col
    };
  }

  parseTypeDeclaration(annotations = []) {
    const startLine = this.peek().line;
    const startCol = this.peek().col;

    // Modifiers: data, sealed, enum, open, abstract, private, etc.
    const modifiers = [];
    while (['data', 'sealed', 'enum', 'open', 'abstract', 'private', 'protected', 'public', 'internal'].includes(this.peek().value)) {
      modifiers.push(this.peek().value);
      this.pos++;
    }

    const kindTok = this.match('class', 'interface', 'object');
    const kind = kindTok ? kindTok.value : 'class';

    const nameTok = this.peek();
    const name = nameTok.type === KotlinTokenType.IDENTIFIER ? nameTok.value : 'AnonymousClass';
    this.pos++;

    const fields = [];
    const methods = [];

    // Primary constructor parameters: class Foo(val bar: String, @RequestParam val baz: String)
    if (this.match('(')) {
      const params = this.parseParameters();
      for (const p of params) {
        fields.push({
          type: ASTNodeType.FIELD_DECLARATION,
          name: p.name,
          varType: p.type,
          annotations: p.annotations,
          line: p.line,
          col: p.col
        });
      }
    }

    // Heritage: : SuperClass, MyInterface
    if (this.match(':')) {
      while (this.pos < this.tokens.length && !['{', ';', 'class', 'fun', 'val', 'var', '<EOF>'].includes(this.peek().value)) {
        this.pos++;
      }
    }

    // Class body: { ... }
    if (this.match('{')) {
      const memberAnnotations = [];
      while (this.pos < this.tokens.length && this.peek().value !== '}') {
        const cur = this.peek();

        if (cur.type === KotlinTokenType.ANNOTATION) {
          memberAnnotations.push(this.parseAnnotation());
          continue;
        }

        // Companion object: companion object { ... }
        if (cur.value === 'companion' && this.peek(1)?.value === 'object') {
          this.pos += 2;
          // parse companion body
          if (this.match('{')) {
            let depth = 1;
            while (this.pos < this.tokens.length && depth > 0) {
              if (this.peek().value === '{') depth++;
              else if (this.peek().value === '}') depth--;
              this.pos++;
            }
          }
          continue;
        }

        // Member function
        if (cur.value === 'fun' || (['override', 'suspend', 'open', 'inline', 'private', 'protected', 'public'].includes(cur.value) && this.peek(1)?.value === 'fun')) {
          const fn = this.parseFunctionDeclaration([...memberAnnotations]);
          memberAnnotations.length = 0;
          methods.push(fn);
          continue;
        }

        // Property: val / var
        if (cur.value === 'val' || cur.value === 'var' ||
            (['override', 'private', 'protected', 'public'].includes(cur.value) && (this.peek(1)?.value === 'val' || this.peek(1)?.value === 'var'))) {
          const fld = this.parsePropertyDeclaration([...memberAnnotations]);
          memberAnnotations.length = 0;
          if (fld) fields.push(fld);
          continue;
        }

        this.pos++;
      }
      this.consume('}');
    }

    return {
      type: ASTNodeType.TYPE_DECLARATION,
      name,
      kind,
      modifiers,
      annotations,
      fields,
      methods,
      line: startLine,
      col: startCol
    };
  }

  parseParameters() {
    const params = [];
    const pendingParamAnnotations = [];

    while (this.pos < this.tokens.length && this.peek().value !== ')') {
      const cur = this.peek();

      if (cur.type === KotlinTokenType.ANNOTATION) {
        pendingParamAnnotations.push(this.parseAnnotation());
        continue;
      }

      if (cur.value === 'val' || cur.value === 'var' || cur.value === 'override') {
        this.pos++;
        continue;
      }

      if (cur.type === KotlinTokenType.IDENTIFIER || (cur.type === KotlinTokenType.KEYWORD && !['val', 'var', 'fun', 'override', 'return'].includes(cur.value))) {
        const paramName = cur.value;
        const pLine = cur.line;
        const pCol = cur.col;
        this.pos++;

        let paramType = 'Any';
        if (this.match(':')) {
          let typeStr = '';
          while (this.pos < this.tokens.length && !',=)'.includes(this.peek().value)) {
            typeStr += this.peek().value;
            this.pos++;
          }
          paramType = typeStr.trim();
        }

        // Default value: = "default"
        if (this.match('=')) {
          let depth = 0;
          while (this.pos < this.tokens.length) {
            const tok = this.peek();
            if (tok.value === '(' || tok.value === '{' || tok.value === '[') depth++;
            else if (tok.value === ')' || tok.value === '}' || tok.value === ']') {
              if (depth === 0) break;
              depth--;
            } else if (tok.value === ',' && depth === 0) break;
            this.pos++;
          }
        }

        params.push({
          type: ASTNodeType.PARAMETER,
          name: paramName,
          paramType,
          annotations: [...pendingParamAnnotations],
          line: pLine,
          col: pCol
        });
        pendingParamAnnotations.length = 0;

        this.consume(',');
        continue;
      }

      this.pos++;
    }

    this.consume(')');
    return params;
  }

  parseFunctionDeclaration(annotations = []) {
    const startLine = this.peek().line;
    const startCol = this.peek().col;

    // Modifiers: override, suspend, inline, open, etc.
    while (['override', 'suspend', 'inline', 'open', 'private', 'protected', 'public', 'internal'].includes(this.peek().value)) {
      this.pos++;
    }

    this.consume('fun');

    // Function name (could be extension fun Foo.bar())
    let fnName = '';
    const nameTok = this.peek();
    if (nameTok.type === KotlinTokenType.IDENTIFIER) {
      fnName = nameTok.value;
      this.pos++;
      if (this.match('.')) {
        const extTok = this.peek();
        if (extTok.type === KotlinTokenType.IDENTIFIER) {
          fnName = `${fnName}.${extTok.value}`;
          this.pos++;
        }
      }
    } else {
      fnName = 'anonymousFun';
    }

    let parameters = [];
    if (this.match('(')) {
      parameters = this.parseParameters();
    }

    let returnType = 'Unit';
    if (this.match(':')) {
      let rType = '';
      while (this.pos < this.tokens.length && !'{=;'.includes(this.peek().value)) {
        rType += this.peek().value;
        this.pos++;
      }
      returnType = rType.trim();
    }

    let body = { type: ASTNodeType.BLOCK_STATEMENT, statements: [] };

    // Single expression body: fun foo() = bar()
    if (this.match('=')) {
      const expr = this.parseExpressionUntil(';', '\n');
      body.statements.push({
        type: ASTNodeType.RETURN_STATEMENT,
        expression: expr,
        line: startLine,
        col: startCol
      });
    } else if (this.match('{')) {
      body = this.parseBlock();
    }

    return {
      type: ASTNodeType.METHOD_DECLARATION,
      name: fnName,
      returnType,
      parameters,
      annotations,
      body,
      line: startLine,
      col: startCol
    };
  }

  parsePropertyDeclaration(annotations = []) {
    const startLine = this.peek().line;
    const startCol = this.peek().col;

    while (['override', 'private', 'protected', 'public', 'internal'].includes(this.peek().value)) {
      this.pos++;
    }

    this.match('val', 'var');
    const nameTok = this.peek();
    const name = nameTok.type === KotlinTokenType.IDENTIFIER ? nameTok.value : 'prop';
    this.pos++;

    let varType = 'Any';
    if (this.match(':')) {
      let vType = '';
      while (this.pos < this.tokens.length && !'=;'.includes(this.peek().value)) {
        vType += this.peek().value;
        this.pos++;
      }
      varType = vType.trim();
    }

    let initializer = null;
    if (this.match('=')) {
      initializer = this.parseExpressionUntil(';');
    }

    this.consume(';');

    return {
      type: ASTNodeType.FIELD_DECLARATION,
      name,
      varType,
      annotations,
      initializer,
      line: startLine,
      col: startCol
    };
  }

  parseBlock() {
    const statements = [];
    while (this.pos < this.tokens.length && this.peek().value !== '}' && this.peek().type !== KotlinTokenType.EOF) {
      const prevPos = this.pos;
      const stmt = this.parseStatement();
      if (stmt) statements.push(stmt);
      if (this.pos === prevPos) {
        this.pos++; // prevent infinite loop
      }
    }
    this.consume('}');
    return { type: ASTNodeType.BLOCK_STATEMENT, statements };
  }

  parseStatement() {
    const tok = this.peek();
    if (!tok || tok.type === KotlinTokenType.EOF || tok.value === '}') return null;

    if (tok.value === ';') {
      this.pos++;
      return null;
    }

    // val / var variable declaration
    if (tok.value === 'val' || tok.value === 'var') {
      return this.parseVariableDeclaration();
    }

    // if statement
    if (tok.value === 'if') {
      return this.parseIfStatement();
    }

    // return statement
    if (tok.value === 'return') {
      this.pos++;
      const expr = this.parseExpressionUntil(';');
      this.consume(';');
      return {
        type: ASTNodeType.RETURN_STATEMENT,
        expression: expr,
        line: tok.line,
        col: tok.col
      };
    }

    // Expression statement or assignment
    const expr = this.parseExpressionUntil(';');
    this.consume(';');
    return {
      type: ASTNodeType.EXPRESSION_STATEMENT,
      expression: expr,
      line: tok.line,
      col: tok.col
    };
  }

  parseVariableDeclaration() {
    const startLine = this.peek().line;
    const startCol = this.peek().col;
    this.pos++; // consume 'val' or 'var'

    const nameTok = this.peek();
    const name = nameTok.type === KotlinTokenType.IDENTIFIER ? nameTok.value : 'v';
    this.pos++;

    let varType = 'Any';
    if (this.match(':')) {
      let vType = '';
      while (this.pos < this.tokens.length && !'=;\n'.includes(this.peek().value) && this.peek().value !== '}') {
        vType += this.peek().value;
        this.pos++;
      }
      varType = vType.trim();
    }

    let initializer = null;
    if (this.match('=')) {
      initializer = this.parseExpressionUntil(';');
    }
    this.consume(';');

    return {
      type: ASTNodeType.VARIABLE_DECLARATION,
      name,
      varType,
      initializer,
      line: startLine,
      col: startCol
    };
  }

  parseIfStatement() {
    const startLine = this.peek().line;
    const startCol = this.peek().col;
    this.consume('if');

    let condition = null;
    if (this.match('(')) {
      condition = this.parseExpressionUntil(')');
      this.consume(')');
    }

    let thenStatement = null;
    if (this.match('{')) {
      thenStatement = this.parseBlock();
    } else {
      thenStatement = this.parseStatement();
    }

    let elseStatement = null;
    if (this.match('else')) {
      if (this.match('{')) {
        elseStatement = this.parseBlock();
      } else {
        elseStatement = this.parseStatement();
      }
    }

    return {
      type: ASTNodeType.IF_STATEMENT,
      condition,
      thenStatement,
      elseStatement,
      line: startLine,
      col: startCol
    };
  }

  parseExpressionUntil(...terminators) {
    const exprTokens = [];
    let depthParen = 0;
    let depthBrace = 0;
    let depthBracket = 0;

    const STATEMENT_STARTERS = new Set([
      'val', 'var', 'fun', 'return', 'if', 'when', 'for', 'while', 'try', 'throw', 'class'
    ]);

    while (this.pos < this.tokens.length) {
      const cur = this.peek();
      if (cur.type === KotlinTokenType.EOF) break;

      // Always terminate at enclosing block brace if we are at top expression depth
      if (depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
        if (cur.value === '}') break;
        if (cur.value === ';' || terminators.includes(cur.value)) break;

        // If we already collected expression tokens, check if next token starts a new statement
        if (exprTokens.length > 0) {
          const lastTok = exprTokens[exprTokens.length - 1];
          const isTrailingOp = ['+', '-', '*', '/', '?:', '?.', '->', ',', '(', '[', '='].includes(lastTok.value);

          // If on a new line and previous token wasn't an operator, or current token is a statement keyword
          if ((cur.line > lastTok.line && !isTrailingOp) || STATEMENT_STARTERS.has(cur.value)) {
            break;
          }
        }
      }

      if (cur.value === '(') depthParen++;
      else if (cur.value === ')') {
        if (depthParen === 0 && terminators.includes(')')) break;
        depthParen--;
      } else if (cur.value === '{') depthBrace++;
      else if (cur.value === '}') {
        if (depthBrace === 0) break;
        depthBrace--;
      } else if (cur.value === '[') depthBracket++;
      else if (cur.value === ']') depthBracket--;

      exprTokens.push(cur);
      this.pos++;
    }

    return this.buildExpressionTree(exprTokens);
  }

  buildExpressionTree(tokens) {
    if (!tokens || tokens.length === 0) return null;

    // Check for binary expression '+' (string concatenation or addition)
    // Find lowest precedence operator at top nesting level
    let parenDepth = 0;
    let plusIdx = -1;
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (t.value === '(' || t.value === '{') parenDepth++;
      else if (t.value === ')' || t.value === '}') parenDepth--;
      else if (parenDepth === 0 && t.value === '+') {
        plusIdx = i; // right-associative search for binary '+'
      }
    }

    if (plusIdx > 0) {
      const leftTokens = tokens.slice(0, plusIdx);
      const rightTokens = tokens.slice(plusIdx + 1);
      return {
        type: ASTNodeType.BINARY_EXPRESSION,
        operator: '+',
        left: this.buildExpressionTree(leftTokens),
        right: this.buildExpressionTree(rightTokens),
        line: tokens[plusIdx].line,
        col: tokens[plusIdx].col
      };
    }

    // Check for Method Invocation: callee.method(args) or method(args)
    // Find last method call in chained calls
    if (tokens.length >= 2 && tokens[tokens.length - 1].value === ')') {
      // Find matching opening '('
      let depth = 0;
      let openParenIdx = -1;
      for (let i = tokens.length - 1; i >= 0; i--) {
        if (tokens[i].value === ')') depth++;
        else if (tokens[i].value === '(') {
          depth--;
          if (depth === 0) {
            openParenIdx = i;
            break;
          }
        }
      }

      if (openParenIdx > 0) {
        const calleeTokens = tokens.slice(0, openParenIdx);
        const argTokens = tokens.slice(openParenIdx + 1, tokens.length - 1);

        // Split args by comma
        const args = [];
        let curArg = [];
        let argParenDepth = 0;
        for (const at of argTokens) {
          if (at.value === '(' || at.value === '{' || at.value === '[') argParenDepth++;
          else if (at.value === ')' || at.value === '}' || at.value === ']') argParenDepth--;
          else if (at.value === ',' && argParenDepth === 0) {
            if (curArg.length > 0) args.push(this.buildExpressionTree(curArg));
            curArg = [];
            continue;
          }
          curArg.push(at);
        }
        if (curArg.length > 0) args.push(this.buildExpressionTree(curArg));

        // Callee: e.g. stmt.executeQuery or executeQuery
        let methodName = '';
        let object = null;
        const lastCalleeTok = calleeTokens[calleeTokens.length - 1];
        if (lastCalleeTok) methodName = lastCalleeTok.value;

        if (calleeTokens.length > 2 && (calleeTokens[calleeTokens.length - 2].value === '.' || calleeTokens[calleeTokens.length - 2].value === '?.')) {
          object = this.buildExpressionTree(calleeTokens.slice(0, calleeTokens.length - 2));
        }

        return {
          type: ASTNodeType.METHOD_INVOCATION,
          object,
          callee: calleeTokens.map(t => t.value).join(''),
          methodName,
          arguments: args,
          line: lastCalleeTok?.line || tokens[0].line,
          col: lastCalleeTok?.col || tokens[0].col
        };
      }
    }

    // String template conversion: "${tainted}" or "$foo"
    if (tokens.length === 1 && tokens[0].type === KotlinTokenType.STRING_TEMPLATE) {
      const t = tokens[0];
      // Convert template to binary expression concatenation if it references identifiers
      const matches = t.value.match(/\$\{?([a-zA-Z0-9_]+)\}?/g);
      if (matches && matches.length > 0) {
        let root = null;
        for (const m of matches) {
          const varName = m.replace(/[\$\{\}]/g, '');
          const identNode = { type: ASTNodeType.IDENTIFIER, name: varName, line: t.line, col: t.col };
          if (!root) {
            root = {
              type: ASTNodeType.BINARY_EXPRESSION,
              operator: '+',
              left: { type: ASTNodeType.LITERAL, value: '', raw: '""', line: t.line, col: t.col },
              right: identNode,
              line: t.line,
              col: t.col
            };
          } else {
            root = {
              type: ASTNodeType.BINARY_EXPRESSION,
              operator: '+',
              left: root,
              right: identNode,
              line: t.line,
              col: t.col
            };
          }
        }
        return root;
      }
    }

    // Literals
    if (tokens.length === 1) {
      const t = tokens[0];
      if (t.type === KotlinTokenType.STRING || t.type === KotlinTokenType.STRING_TEMPLATE) {
        return { type: ASTNodeType.LITERAL, value: t.value, raw: t.raw, line: t.line, col: t.col };
      }
      if (t.type === KotlinTokenType.NUMBER) {
        return { type: ASTNodeType.LITERAL, value: Number(t.value), raw: t.value, line: t.line, col: t.col };
      }
      if (t.type === KotlinTokenType.IDENTIFIER || t.type === KotlinTokenType.KEYWORD) {
        return { type: ASTNodeType.IDENTIFIER, name: t.value, line: t.line, col: t.col };
      }
    }

    // Default identifier sequence
    return {
      type: ASTNodeType.IDENTIFIER,
      name: tokens.map(t => t.value).join(''),
      line: tokens[0].line,
      col: tokens[0].col
    };
  }
}
