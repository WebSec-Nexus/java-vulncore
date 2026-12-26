// Role: Java 17/21 Pure ESM Lexer / Tokenizer
// Flow: Source text -> character scanning -> token stream (Keywords, Annotations, Literals, Identifiers, Operators)
// Boundary: Pure JavaScript ESM, zero external dependencies, handles Unicode escapes and multiline text blocks

export const TokenType = {
  KEYWORD: 'KEYWORD',
  IDENTIFIER: 'IDENTIFIER',
  ANNOTATION: 'ANNOTATION',
  STRING: 'STRING',
  CHAR: 'CHAR',
  NUMBER: 'NUMBER',
  OPERATOR: 'OPERATOR',
  PUNCTUATION: 'PUNCTUATION',
  COMMENT: 'COMMENT',
  EOF: 'EOF'
};

const JAVA_KEYWORDS = new Set([
  'abstract', 'assert', 'boolean', 'break', 'byte', 'case', 'catch', 'char', 'class',
  'const', 'continue', 'default', 'do', 'double', 'else', 'enum', 'extends', 'final',
  'finally', 'float', 'for', 'goto', 'if', 'implements', 'import', 'instanceof', 'int',
  'interface', 'long', 'native', 'new', 'package', 'private', 'protected', 'public',
  'return', 'short', 'static', 'strictfp', 'super', 'switch', 'synchronized', 'this',
  'throw', 'throws', 'transient', 'try', 'void', 'volatile', 'while', 'record', 'yield',
  'var', 'sealed', 'permits', 'non-sealed', 'true', 'false', 'null'
]);

export class JavaLexer {
  constructor(source, filename = '<anonymous>') {
    this.source = source;
    this.filename = filename;
    this.length = source.length;
    this.pos = 0;
    this.line = 1;
    this.col = 1;
  }

  tokenize(includeComments = false) {
    const tokens = [];
    while (this.pos < this.length) {
      this.skipWhitespace();
      if (this.pos >= this.length) break;

      const ch = this.peek();
      const nextCh = this.peek(1);

      // Comments
      if (ch === '/' && (nextCh === '/' || nextCh === '*')) {
        const commentToken = this.readComment();
        if (includeComments) tokens.push(commentToken);
        continue;
      }

      // Annotations: @AnnotationName
      if (ch === '@') {
        tokens.push(this.readAnnotation());
        continue;
      }

      // Strings (Java 15+ Multiline """...""" or single line "...")
      if (ch === '"') {
        tokens.push(this.readString());
        continue;
      }

      // Character literals
      if (ch === "'") {
        tokens.push(this.readChar());
        continue;
      }

      // Numbers (decimal, hex, binary, float, double, scientific, underscores)
      if (this.isDigit(ch) || (ch === '.' && this.isDigit(nextCh))) {
        tokens.push(this.readNumber());
        continue;
      }

      // Identifiers & Keywords
      if (this.isIdentStart(ch)) {
        tokens.push(this.readIdentifier());
        continue;
      }

      // Multi-character operators
      const op = this.matchMultiOp();
      if (op) {
        const startLine = this.line;
        const startCol = this.col;
        this.advance(op.length);
        tokens.push({
          type: TokenType.OPERATOR,
          value: op,
          line: startLine,
          col: startCol,
          file: this.filename
        });
        continue;
      }

      // Single-character punctuation / operator
      const startLine = this.line;
      const startCol = this.col;
      const char = this.advance();
      const isPunct = '(){}[];,.'.includes(char);
      tokens.push({
        type: isPunct ? TokenType.PUNCTUATION : TokenType.OPERATOR,
        value: char,
        line: startLine,
        col: startCol,
        file: this.filename
      });
    }

    tokens.push({
      type: TokenType.EOF,
      value: '',
      line: this.line,
      col: this.col,
      file: this.filename
    });

    return tokens;
  }

  peek(offset = 0) {
    const idx = this.pos + offset;
    return idx < this.length ? this.source[idx] : '\0';
  }

  advance(count = 1) {
    let result = '';
    for (let i = 0; i < count; i++) {
      if (this.pos < this.length) {
        const ch = this.source[this.pos++];
        result += ch;
        if (ch === '\n') {
          this.line++;
          this.col = 1;
        } else {
          this.col++;
        }
      }
    }
    return result;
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

  isDigit(ch) {
    return ch >= '0' && ch <= '9';
  }

  isIdentStart(ch) {
    return (
      (ch >= 'a' && ch <= 'z') ||
      (ch >= 'A' && ch <= 'Z') ||
      ch === '_' ||
      ch === '$' ||
      (ch.charCodeAt(0) > 127 && /[a-zA-Z_$]/.test(ch))
    );
  }

  isIdentPart(ch) {
    return this.isIdentStart(ch) || this.isDigit(ch);
  }

  matchMultiOp() {
    const three = this.peek() + this.peek(1) + this.peek(2);
    if (['>>>', '>>=', '<<=', '...'].includes(three)) return three;

    const two = this.peek() + this.peek(1);
    if ([
      '::', '->', '==', '!=', '<=', '>=', '&&', '||', '++', '--',
      '<<', '>>', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^='
    ].includes(two)) return two;

    return null;
  }

  readComment() {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(2); // Skip // or /*
    const isBlock = this.source[this.pos - 1] === '*';
    let content = '';

    if (isBlock) {
      while (this.pos < this.length) {
        if (this.peek() === '*' && this.peek(1) === '/') {
          this.advance(2);
          break;
        }
        content += this.advance();
      }
    } else {
      while (this.pos < this.length && this.peek() !== '\n') {
        content += this.advance();
      }
    }

    return {
      type: TokenType.COMMENT,
      value: content,
      isBlock,
      line: startLine,
      col: startCol,
      file: this.filename
    };
  }

  readAnnotation() {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // Skip '@'
    let name = '';
    while (this.pos < this.length && (this.isIdentPart(this.peek()) || this.peek() === '.')) {
      name += this.advance();
    }
    return {
      type: TokenType.ANNOTATION,
      value: name,
      line: startLine,
      col: startCol,
      file: this.filename
    };
  }

  readString() {
    const startLine = this.line;
    const startCol = this.col;

    // Check for Text Block """
    if (this.peek() === '"' && this.peek(1) === '"' && this.peek(2) === '"') {
      this.advance(3);
      let content = '';
      while (this.pos < this.length) {
        if (this.peek() === '"' && this.peek(1) === '"' && this.peek(2) === '"') {
          this.advance(3);
          break;
        }
        if (this.peek() === '\\') {
          this.advance();
          content += this.unescapeChar(this.advance());
        } else {
          content += this.advance();
        }
      }
      return {
        type: TokenType.STRING,
        value: content,
        isTextBlock: true,
        line: startLine,
        col: startCol,
        file: this.filename
      };
    }

    // Standard string "..."
    this.advance(); // Skip opening quote
    let content = '';
    while (this.pos < this.length) {
      const ch = this.peek();
      if (ch === '"') {
        this.advance();
        break;
      }
      if (ch === '\n' || ch === '\r') {
        // String literal unclosed on line
        break;
      }
      if (ch === '\\') {
        this.advance();
        content += this.unescapeChar(this.advance());
      } else {
        content += this.advance();
      }
    }

    return {
      type: TokenType.STRING,
      value: content,
      isTextBlock: false,
      line: startLine,
      col: startCol,
      file: this.filename
    };
  }

  readChar() {
    const startLine = this.line;
    const startCol = this.col;
    this.advance(); // Skip '
    let content = '';
    while (this.pos < this.length) {
      const ch = this.peek();
      if (ch === "'") {
        this.advance();
        break;
      }
      if (ch === '\\') {
        this.advance();
        content += this.unescapeChar(this.advance());
      } else {
        content += this.advance();
      }
    }
    return {
      type: TokenType.CHAR,
      value: content,
      line: startLine,
      col: startCol,
      file: this.filename
    };
  }

  unescapeChar(ch) {
    switch (ch) {
      case 'n': return '\n';
      case 'r': return '\r';
      case 't': return '\t';
      case 'b': return '\b';
      case 'f': return '\f';
      case '\\': return '\\';
      case '"': return '"';
      case "'": return "'";
      case 'u': {
        // Unicode escape \uXXXX
        let hex = '';
        for (let i = 0; i < 4; i++) {
          if (this.pos < this.length && /[0-9a-fA-F]/.test(this.peek())) {
            hex += this.advance();
          }
        }
        return String.fromCharCode(parseInt(hex || '0', 16));
      }
      default: return ch;
    }
  }

  readNumber() {
    const startLine = this.line;
    const startCol = this.col;
    let numStr = '';

    // Hex / Binary / Octal check
    if (this.peek() === '0' && (this.peek(1) === 'x' || this.peek(1) === 'X')) {
      numStr += this.advance(2);
      while (this.pos < this.length && (/[0-9a-fA-F_]/.test(this.peek()) || this.peek() === '.' || this.peek() === 'p' || this.peek() === 'P')) {
        numStr += this.advance();
      }
    } else if (this.peek() === '0' && (this.peek(1) === 'b' || this.peek(1) === 'B')) {
      numStr += this.advance(2);
      while (this.pos < this.length && (/[01_]/.test(this.peek()))) {
        numStr += this.advance();
      }
    } else {
      while (this.pos < this.length) {
        const ch = this.peek();
        if (this.isDigit(ch) || ch === '_' || ch === '.') {
          numStr += this.advance();
        } else if ((ch === 'e' || ch === 'E') && (this.peek(1) === '+' || this.peek(1) === '-' || this.isDigit(this.peek(1)))) {
          numStr += this.advance();
          if (this.peek() === '+' || this.peek() === '-') numStr += this.advance();
        } else {
          break;
        }
      }
    }

    // Optional suffix: L, l, F, f, D, d
    if (this.pos < this.length && /[lLfFdD]/.test(this.peek())) {
      numStr += this.advance();
    }

    return {
      type: TokenType.NUMBER,
      value: numStr,
      line: startLine,
      col: startCol,
      file: this.filename
    };
  }

  readIdentifier() {
    const startLine = this.line;
    const startCol = this.col;
    let name = '';
    while (this.pos < this.length && this.isIdentPart(this.peek())) {
      name += this.advance();
    }

    const isKw = JAVA_KEYWORDS.has(name);
    return {
      type: isKw ? TokenType.KEYWORD : TokenType.IDENTIFIER,
      value: name,
      line: startLine,
      col: startCol,
      file: this.filename
    };
  }
}
