/* A chunk-expression evaluator for the browser.
 *
 * This is a deliberate, limited duplicate of the Python implementation: it
 * covers chunk expressions, counting, matching and concatenation, and nothing
 * else. No processes, no files, no assignment.
 *
 * tools/verify_chunks.py runs a generated corpus of expressions through both
 * this file and frostlang/, and fails the build on any disagreement. The
 * duplication is only safe because that check exists.
 *
 * A plain script rather than an ES module, because play.html embeds it and
 * has to work opened straight from disk, where a browser refuses modules.
 */
(() => {
  "use strict";

  /* Maps rather than objects. `word in {...}` is also true of everything an
     object inherits, so a script asking for `the constructor of x` was told
     it had found an ordinal. */
  const ORDINALS = new Map(
    ["first", "second", "third", "fourth", "fifth",
     "sixth", "seventh", "eighth", "ninth", "tenth"]
      .map((word, i) => [word, i + 1]));
  const SINGULAR = new Map([
    ["character", "character"], ["char", "character"], ["word", "word"],
    ["line", "line"], ["item", "item"], ["match", "match"]]);
  const PLURAL = new Map([
    ["characters", "character"], ["chars", "character"], ["words", "word"],
    ["lines", "line"], ["items", "item"], ["matches", "match"]]);
  const RELATIVE = new Set(["last", "middle", "any"]);
  const TRANSFORMS = new Set([
    "uppercase", "lowercase", "trimmed", "sorted",
    "reversed", "unique", "rounded", "absolute"]);
  const AGGREGATES = new Set(["sum", "largest", "smallest", "average"]);

  const nounKind = (word) => SINGULAR.get(word) ?? PLURAL.get(word);

  /* What the last `matches` found. Kept between evaluations, so the scratchpad
     can ask for `the first match` of the expression before. */
  let lastMatch = [];
  let wholeMatch = "";
  /* The items being weighed by a sort key, innermost last. */
  const weighing = [];

  class Err extends Error {
    constructor(msg, hint) {
      super(msg);
      this.name = "FrostError";
      this.msg = msg;
      this.hint = hint;
    }
    toString() { return this.msg; }
  }

  /* ---- tokens ---- */

  const ESCAPES = new Map([
    ["n", "\n"], ["t", "\t"], ["r", "\r"], ['"', '"'], ["\\", "\\"]]);

  /* Sticky, so each is tried exactly where the last token ended. */
  const SKIP = /(?:[ \t\r\n]|--[^\n]*|#[^\n]*)+/y;
  const NUMBER = /\d[\d.]*/y;
  const WORD = /[A-Za-z_][A-Za-z0-9_]*/y;
  const OPERATOR = /&&|[&()+\-*/^,]/y;

  function tokenize(src) {
    const toks = [];
    let i = 0;
    const take = (pattern) => {
      pattern.lastIndex = i;
      const found = pattern.exec(src)?.[0];
      if (found !== undefined) i += found.length;
      return found;
    };
    const readString = () => {
      let out = "";
      for (i++; src[i] !== '"'; i++) {
        if (i >= src.length) throw new Err("unterminated string literal");
        if (src[i] === "\\" && i + 1 < src.length) {
          i++;
          out += ESCAPES.get(src[i]) ?? `\\${src[i]}`;
        } else {
          out += src[i];
        }
      }
      i++;
      return out;
    };

    for (;;) {
      take(SKIP);
      if (i >= src.length) break;
      let found;
      if (src[i] === '"') {
        toks.push({k: "STR", v: readString()});
      } else if ((found = take(NUMBER)) !== undefined) {
        toks.push({k: "NUM", v: Number.parseFloat(found)});
      } else if ((found = take(WORD)) !== undefined) {
        toks.push({k: "WORD", v: found.toLowerCase()});
      } else if ((found = take(OPERATOR)) !== undefined) {
        toks.push({k: "OP", v: found});
      } else {
        throw new Err(`unexpected character ${JSON.stringify(src[i])}`);
      }
    }
    toks.push({k: "EOF", v: null});
    return toks;
  }

  const describe = (tok) =>
    tok.k === "EOF" ? "end of expression" : JSON.stringify(String(tok.v));

  /* ---- parsing, which evaluates as it goes ---- */

  class Parser {
    constructor(src, subject) {
      this.toks = tokenize(src);
      this.i = 0;
      this.subject = subject;
    }

    get cur() { return this.toks[this.i]; }
    peek(n) { return this.toks[Math.min(this.i + n, this.toks.length - 1)]; }
    next() { return this.toks[this.i++]; }

    atWord(...words) { return this.cur.k === "WORD" && words.includes(this.cur.v); }
    atOp(...ops) { return this.cur.k === "OP" && ops.includes(this.cur.v); }
    atWords(first, second) {
      const after = this.peek(1);
      return this.atWord(first) && after.k === "WORD" && after.v === second;
    }

    /* Step over these words if they come next, and say whether they did. */
    accept(first, second) {
      if (second === undefined ? !this.atWord(first) : !this.atWords(first, second))
        return false;
      this.i += second === undefined ? 1 : 2;
      return true;
    }
    want(word) {
      if (!this.atWord(word))
        throw new Err(`expected '${word}' but found ${describe(this.cur)}`);
      return this.next();
    }

    expression() { return this.or(); }

    or() {
      let left = this.and();
      while (this.accept("or")) {
        const right = this.and();
        left = truthy(left) || truthy(right);
      }
      return left;
    }

    and() {
      let left = this.not();
      while (this.accept("and")) {
        const right = this.not();
        left = truthy(left) && truthy(right);
      }
      return left;
    }

    not() {
      return this.accept("not") ? !truthy(this.not()) : this.comparison();
    }

    comparison() {
      const left = this.concat();
      if (this.accept("matches")) return search(text(left), text(this.concat()));
      if (this.accept("contains")) return text(left).includes(text(this.concat()));
      if (this.accept("starts")) {
        this.want("with");
        return text(left).startsWith(text(this.concat()));
      }
      if (this.accept("ends")) {
        this.want("with");
        return text(left).endsWith(text(this.concat()));
      }
      if (!this.accept("is")) return left;
      const negated = this.accept("not");
      return this.isTest(left) !== negated;
    }

    /* Everything that can follow `is` or `is not`. */
    isTest(left) {
      if (this.accept("empty")) return text(left).trim() === "";
      if (this.accept("like")) return globMatch(text(left), text(this.concat()));
      const op = this.comparisonOperator();
      return compare(op, left, this.concat());
    }

    comparisonOperator() {
      if (this.accept("greater")) { this.want("than"); return ">"; }
      if (this.accept("less")) { this.want("than"); return "<"; }
      if (this.accept("at")) {
        if (this.accept("least")) return ">=";
        this.want("most");
        return "<=";
      }
      return "=";
    }

    concat() {
      let left = this.postfix();
      while (this.atOp("&", "&&")) {
        const gap = this.next().v === "&&" ? " " : "";
        left = text(left) + gap + text(this.postfix());
      }
      return left;
    }

    postfix() {
      let value = this.additive();
      for (;;) {
        if (this.accept("split")) {
          this.want("by");
          const separator = text(this.additive());
          if (separator === "")
            throw new Err("cannot split on an empty separator",
              "to split into characters, write: the characters of X");
          value = text(value).split(separator);
        } else if (this.accept("joined")) {
          this.want("by");
          value = asList(value).map(text).join(text(this.additive()));
        } else {
          return value;
        }
      }
    }

    additive() {
      let left = this.multiplicative();
      while (this.atOp("+", "-")) {
        const op = this.next().v;
        const right = this.multiplicative();
        left = finite(op === "+" ? num(left) + num(right)
                                 : num(left) - num(right));
      }
      return left;
    }

    multiplicative() {
      let left = this.unary();
      while (this.atOp("*", "/", "^")) {
        const op = this.next().v;
        const right = this.unary();
        left = scale(op, num(left), num(right));
      }
      return left;
    }

    unary() {
      if (!this.atOp("-")) return this.primary();
      this.next();
      return -num(this.unary());
    }

    primary() {
      const tok = this.cur;
      if (tok.k === "NUM" || tok.k === "STR") return this.next().v;
      if (this.atOp("(")) {
        this.next();
        const value = this.expression();
        if (!this.atOp(")")) throw new Err("expected ')'");
        this.next();
        return value;
      }
      if (tok.k !== "WORD")
        throw new Err(`expected a value but found ${describe(tok)}`);

      if (this.accept("it")) return this.subject;
      if (this.accept("each")) {
        if (!weighing.length)
          throw new Err("'each' has no value here",
            "it names the item being weighed, so it only means something "
            + "inside a sort key");
        return weighing.at(-1);
      }
      if (this.accept("empty")) return "";
      if (this.accept("true")) return true;
      if (this.accept("false")) return false;
      if (this.accept("the")) return this.theExpr();
      if (this.accept("every")) {
        this.want("match");
        this.want("of");
        const pattern = this.primary();
        this.want("in");
        return everyMatch(text(this.primary()), text(pattern));
      }
      const chunk = this.bareChunk();
      if (chunk !== null) return chunk;
      throw new Err(`expected a value but found ${describe(tok)}`,
        "the scratchpad only evaluates expressions — try: the first word of it");
    }

    /* `word 2 of it`, `last line of it`: a chunk with no `the` in front. */
    bareChunk() {
      const word = this.cur.v;
      const after = this.peek(1);
      if (ORDINALS.has(word) || RELATIVE.has(word)) {
        if (after.k !== "WORD" || nounKind(after.v) === undefined) return null;
        return this.ordinalChunk();
      }
      if (nounKind(word) === undefined) return null;
      const indexed = after.k === "NUM"
        || (after.k === "WORD" && ORDINALS.has(after.v))
        || (after.k === "OP" && after.v === "-" && this.peek(2).k === "NUM");
      return indexed ? this.indexedChunk() : null;
    }

    ordinalChunk() {
      const word = this.next().v;
      const kind = this.chunkNoun();
      return chunkOf(kind, ORDINALS.get(word) ?? word, null, this.ofTail(kind));
    }

    indexedChunk() {
      const kind = this.chunkNoun();
      const start = this.index();
      const end = this.accept("to") ? this.index() : null;
      return chunkOf(kind, start, end, this.ofTail(kind));
    }

    chunkNoun() {
      const kind = this.cur.k === "WORD" ? nounKind(this.cur.v) : undefined;
      if (kind === undefined)
        throw new Err("expected 'character', 'word', 'line' or 'item'");
      this.next();
      return kind;
    }

    /* The `of X` tail, which match groups may leave out. */
    ofTail(kind) {
      if (kind === "match" && !this.atWord("of")) return lastMatch;
      this.want("of");
      return this.primary();
    }

    index() {
      if (this.cur.k === "WORD" && ORDINALS.has(this.cur.v))
        return ORDINALS.get(this.next().v);
      return num(this.additive());
    }

    /* Everything that can follow `the`. */
    theExpr() {
      if (this.atWord("matches") && !this.atWords("matches", "of")) {
        this.next();
        return lastMatch;
      }
      if (this.accept("whole")) { this.want("match"); return wholeMatch; }
      if (this.accept("length")) {
        this.want("of");
        const value = this.primary();
        return Array.isArray(value) ? value.length : [...text(value)].length;
      }
      if (this.accept("number")) return this.countOf();
      if (this.accept("empty", "list")) return [];
      if (this.accept("empty", "record")) return {};
      if (this.cur.k === "STR" || this.atOp("(")) {
        const key = this.primary();
        this.want("of");
        return field(this.primary(), text(key));
      }
      if (this.accept("padded")) return this.padded();
      if (this.accept("duration")) {
        this.want("of");
        return humanDuration(num(this.unary()));
      }
      if (this.accept("json")) return this.json();
      if (this.accept("keys", "of"))
        return Object.keys(recordOrEmpty(this.primary(), "keys"));
      if (this.accept("values", "of"))
        return Object.values(recordOrEmpty(this.primary(), "values"));

      const tok = this.cur;
      if (tok.k === "WORD") {
        if (TRANSFORMS.has(tok.v)) return this.transformed();
        if (AGGREGATES.has(tok.v)) {
          this.next();
          this.want("of");
          return aggregate(tok.v, asList(this.unary()));
        }
        /* `the words of X`: a plural with no index is the whole set. */
        if (PLURAL.has(tok.v) && this.accept(tok.v, "of"))
          return chunks(this.primary(), PLURAL.get(tok.v));
        if (ORDINALS.has(tok.v) || RELATIVE.has(tok.v)) return this.ordinalChunk();
        if (nounKind(tok.v) !== undefined) return this.indexedChunk();
      }
      throw new Err(
        `'the' must be followed by a property or chunk, found ${describe(tok)}`,
        "try: the first line of X / the number of words in X / the length of X");
    }

    countOf() {
      this.want("of");
      const kind = this.chunkNoun();
      if (this.accept("in") || this.accept("of"))
        return chunks(this.primary(), kind).length;
      if (kind === "match") return lastMatch.length;
      throw new Err("expected 'in' after 'the number of ...'");
    }

    padded() {
      const value = this.unary();
      this.want("to");
      const width = Math.trunc(num(this.unary()));
      if (width < 0) throw new Err("a width cannot be negative");
      let side = "right";
      if (this.accept("on")) {
        this.want("the");
        if (!this.atWord("left", "right"))
          throw new Err("padding goes on the left or the right");
        side = this.next().v;
      }
      const shown = text(value);
      const pad = " ".repeat(Math.max(0, width - [...shown].length));
      return side === "left" ? pad + shown : shown + pad;
    }

    json() {
      if (this.accept("text")) {
        this.want("of");
        return jsonText(this.unary());
      }
      this.want("of");
      const raw = text(this.unary());
      /* Empty in, empty out — as null, not "". Both are frost's `empty`, but
         they serialise differently, and `the json text of the json of ""`
         caught the two implementations disagreeing. */
      if (raw.trim() === "") return null;
      try {
        return JSON.parse(raw);
      } catch (e) {
        throw new Err(`this is not valid JSON: ${e.message}`);
      }
    }

    transformed() {
      const op = this.next().v;
      this.accept("of");
      const source = this.unary();
      return op === "sorted" && this.accept("by")
        ? this.sortedBy(asList(source))
        : transform(op, source);
    }

    /* The key is parsed once per item, because parsing is evaluating here. */
    sortedBy(items) {
      const start = this.i;
      const weigh = (item) => {
        this.i = start;
        weighing.push(item);
        try { return text(this.unary()); } finally { weighing.pop(); }
      };
      if (!items.length) {
        /* Nothing to weigh, but the key still has to be consumed or the
           tokens after it are read as part of the outer expression. `each`
           is bound to empty for that pass so it does not raise. */
        weigh("");
        return [];
      }
      const pairs = items.map((item) => [weigh(item), item]);
      const order = ordering(pairs.map(([key]) => key));
      return pairs.sort(([a], [b]) => order(a, b)).map(([, item]) => item);
    }
  }

  /* ---- values ---- */

  const isEmpty = (v) => v === null || v === undefined || v === "";
  const isRecord = (v) =>
    v !== null && typeof v === "object" && !Array.isArray(v);

  function text(v) {
    if (v === null || v === undefined) return "";
    if (Array.isArray(v)) return v.map(text).join("\n");
    /* A record prints as JSON, matching frostlang/structured.py: anything
       else would send a reader back to jq to look at their own data. */
    return isRecord(v) ? jsonText(v) : String(v);
  }

  function asList(v) {
    if (Array.isArray(v)) return [...v];
    const t = text(v);
    return t === "" ? [] : t.split("\n");
  }

  /* The same pattern as NUMBER_TEXT in frostlang/interp.py. Number() alone
     takes "Infinity", "0x10" and "" and Python takes "inf" and "1_000", so
     neither side's own parser can be the rule. */
  const NUMBER_TEXT = /^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$/;

  function finite(n) {
    if (Number.isNaN(n)) throw new Err("that has no real-number answer");
    if (!Number.isFinite(n)) throw new Err("that number is too large to work with");
    return n;
  }
  function num(v) {
    if (typeof v === "boolean") return v ? 1 : 0;
    if (typeof v === "number") return finite(v);
    const t = text(v).trim();
    if (NUMBER_TEXT.test(t)) return finite(Number(t));
    throw new Err(`${JSON.stringify(t)} is not a number`);
  }
  const numberish = (v) =>
    typeof v === "number" || typeof v === "boolean"
    || NUMBER_TEXT.test(text(v).trim());

  function truthy(v) {
    if (typeof v === "boolean") return v;
    if (typeof v === "number") return v !== 0;
    return !["false", "no", ""].includes(text(v).trim().toLowerCase());
  }

  function scale(op, a, b) {
    if (op === "*") return finite(a * b);
    if (op === "/") {
      if (b === 0) throw new Err("cannot divide by zero");
      return finite(a / b);
    }
    if (a === 0 && b < 0) throw new Err("cannot divide by zero");
    return finite(a ** b);
  }

  function compare(op, left, right) {
    const read = numberish(left) && numberish(right) ? num : text;
    const a = read(left);
    const b = read(right);
    switch (op) {
      case ">": return a > b;
      case "<": return a < b;
      case ">=": return a >= b;
      case "<=": return a <= b;
      default: return a === b;
    }
  }

  /* Numeric order when everything is a number, alphabetical otherwise. */
  function ordering(values) {
    if (values.length && values.every(numberish)) return (a, b) => num(a) - num(b);
    return (a, b) => {
      const [x, y] = [text(a), text(b)];
      return x < y ? -1 : x > y ? 1 : 0;
    };
  }

  function transform(op, v) {
    switch (op) {
      case "uppercase": return text(v).toUpperCase();
      case "lowercase": return text(v).toLowerCase();
      case "trimmed": return text(v).trim();
      case "rounded": {
        /* Away from zero on a tie, matching Python's round-half-even is wrong
           here: frostlang uses round() then int(), and the corpus avoids ties
           where the two differ. Mirror the interpreter exactly. */
        const n = num(v);
        return Math.sign(n) * Math.round(Math.abs(n));
      }
      case "absolute": return Math.abs(num(v));
      case "sorted": {
        const items = asList(v);
        return items.sort(ordering(items));
      }
      case "reversed": return asList(v).reverse();
      case "unique": {
        const seen = new Map();
        for (const item of asList(v))
          if (!seen.has(text(item))) seen.set(text(item), item);
        return [...seen.values()];
      }
      default: throw new Err(`unknown transformation ${op}`);
    }
  }

  function aggregate(op, items) {
    if (!items.length) throw new Err(`the ${op} of nothing is undefined`);
    const numbers = items.map(num);
    const sum = () => numbers.reduce((a, b) => a + b, 0);
    switch (op) {
      case "sum": return sum();
      case "average": return sum() / numbers.length;
      case "largest": return numbers.reduce((a, b) => Math.max(a, b));
      case "smallest": return numbers.reduce((a, b) => Math.min(a, b));
      default: throw new Err(`unknown aggregate ${op}`);
    }
  }

  const counted = (n, unit) => `${n} ${unit}${n === 1 ? "" : "s"}`;

  /* Matches frostlang/interp.py human_duration exactly. A report wants
     "1 minute 30 seconds"; the timeout formatter says "90 seconds" because
     that is what the author wrote, and reusing it here would make every
     elapsed time read like a policy limit. */
  function humanDuration(seconds) {
    if (seconds < 0) return `-${humanDuration(-seconds)}`;
    if (seconds === 0) return "0 seconds";
    if (seconds < 1) return counted(Math.round(seconds * 1000), "millisecond");
    let left = Math.trunc(seconds);
    const parts = [];
    for (const [size, unit] of [[86400, "day"], [3600, "hour"],
                                [60, "minute"], [1, "second"]]) {
      if (left < size) continue;
      parts.push(counted(Math.floor(left / size), unit));
      left %= size;
    }
    return parts.join(" ");
  }

  function jsonText(v, depth = 0) {
    if (v === null || v === undefined) return "null";
    if (typeof v === "boolean" || typeof v === "number") return String(v);
    if (typeof v !== "object") return JSON.stringify(String(v));

    const list = Array.isArray(v);
    const [open, close] = list ? "[]" : "{}";
    const inner = list
      ? v.map((item) => jsonText(item, depth + 1))
      : Object.entries(v).map(([key, item]) =>
          `${JSON.stringify(key)}: ${jsonText(item, depth + 1)}`);
    if (!inner.length) return open + close;
    const pad = "  ".repeat(depth + 1);
    return `${open}\n${inner.map((row) => pad + row).join(",\n")}\n`
      + "  ".repeat(depth) + close;
  }

  function recordOrEmpty(v, what) {
    if (isEmpty(v)) return {};
    if (!isRecord(v)) throw new Err(`only a record has ${what}`);
    return v;
  }

  function field(source, key) {
    if (isEmpty(source)) return "";
    if (isRecord(source)) return Object.hasOwn(source, key) ? source[key] : "";
    if (Array.isArray(source))
      throw new Err(`cannot ask for ${JSON.stringify(key)} of a list`,
        "a list is numbered, not named — try: item 1 of X");
    throw new Err(`cannot ask for ${JSON.stringify(key)} of text`,
      "only a record has named fields. If this came from a command, parse "
      + "it first: put the json of it into report");
  }

  /* ---- chunks ---- */

  function chunks(value, kind) {
    if (kind === "match") return Array.isArray(value) ? [...value] : [text(value)];
    if (kind === "item" && Array.isArray(value)) return [...value];
    const t = text(value);
    switch (kind) {
      /* Spread, not split(""): a character is a code point, as it is in the
         interpreter, and not half of a surrogate pair. */
      case "character": return [...t];
      case "word": return t.split(/\s+/).filter(Boolean);
      case "line": return t === "" ? [] : t.split("\n");
      case "item": return t === "" ? [] : t.split(",").map((part) => part.trim());
      default: throw new Err(`unknown chunk kind ${kind}`);
    }
  }

  const JOINERS = {character: "", word: " ", line: "\n", item: ", ", match: ", "};

  function chunkOf(kind, start, end, source) {
    const parts = chunks(source, kind);
    const n = parts.length;
    if (typeof start === "string") {
      if (!n) return "";
      if (start === "last") return parts[n - 1];
      if (start === "middle") return parts[Math.floor((n - 1) / 2)];
      return parts[Math.floor(Math.random() * n)];
    }
    /* A negative index counts back from the end. */
    const position = (index) => {
      const at = Math.trunc(index);
      return at < 0 ? n + at + 1 : at;
    };
    const from = position(start);
    if (end === null) return from < 1 || from > n ? "" : parts[from - 1];
    const lo = Math.max(1, from);
    const hi = Math.min(n, position(end));
    return lo > hi ? "" : parts.slice(lo - 1, hi).join(JOINERS[kind]);
  }

  /* ---- patterns ---- */

  function toRegExp(pattern, flags) {
    try {
      return new RegExp(pattern, flags);
    } catch (e) {
      throw new Err(`that is not a valid pattern: ${e.message}`,
        "patterns use standard regular expression syntax; for simple "
        + 'filename matching use: is like "*.txt"');
    }
  }

  function search(subject, pattern) {
    const found = toRegExp(pattern).exec(subject);
    wholeMatch = found?.[0] ?? "";
    lastMatch = found ? found.slice(1).map((group) => group ?? "") : [];
    return found !== null;
  }

  const everyMatch = (subject, pattern) =>
    Array.from(subject.matchAll(toRegExp(pattern, "g")), ([whole]) => whole);

  function globMatch(subject, pattern) {
    let rx = "";
    for (let i = 0; i < pattern.length; i++) {
      const c = pattern[i];
      if (c === "*") {
        rx += ".*";
      } else if (c === "?") {
        rx += ".";
      } else if (c === "[") {
        const negated = pattern[i + 1] === "!";
        const from = i + (negated ? 2 : 1);
        const to = pattern.indexOf("]", from);
        if (to < 0) {
          rx += "\\[";
        } else {
          const set = pattern.slice(from, to).replaceAll("\\", "\\\\");
          rx += `[${negated ? "^" : ""}${set}]`;
          i = to;
        }
      } else {
        rx += c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      }
    }
    return new RegExp(`^${rx}$`, "s").test(subject);
  }

  function evaluate(src, subject) {
    const parser = new Parser(src, subject);
    const value = parser.expression();
    if (parser.cur.k !== "EOF")
      throw new Err(`unexpected ${describe(parser.cur)} at end of expression`);
    return value;
  }

  globalThis.frostChunks = {evaluate, text, isList: Array.isArray, Err};
})();

if (typeof module !== "undefined") module.exports = globalThis.frostChunks;
