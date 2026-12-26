// Role: Maven Version Comparator & Range Evaluator
// Flow: Version string tokenization -> qualifier normalization -> segment comparison -> range evaluator ([1.0, 2.0))
// Boundary: Pure JavaScript ESM, zero external dependencies

const QUALIFIER_RANKS = new Map([
  ['alpha', -5],
  ['a', -5],
  ['beta', -4],
  ['b', -4],
  ['milestone', -3],
  ['m', -3],
  ['rc', -2],
  ['cr', -2],
  ['snapshot', -1],
  ['', 0],
  ['ga', 0],
  ['final', 0],
  ['release', 0],
  ['sp', 1]
]);

export class MavenVersion {
  static parse(versionStr) {
    if (!versionStr || typeof versionStr !== 'string') {
      return { segments: [0], qualifier: '', raw: '' };
    }

    const clean = versionStr.trim();
    // Split on dots, dashes, underscores
    const parts = clean.split(/[-._]/);
    const segments = [];
    let qualifier = '';

    for (const part of parts) {
      if (/^\d+$/.test(part)) {
        segments.push(parseInt(part, 10));
      } else {
        qualifier = part.toLowerCase();
      }
    }

    if (segments.length === 0) segments.push(0);

    return {
      segments,
      qualifier,
      raw: clean
    };
  }

  static getQualifierInfo(qualifierStr) {
    if (!qualifierStr) return { rank: 0, num: 0, raw: '' };
    const q = qualifierStr.toLowerCase();
    if (QUALIFIER_RANKS.has(q)) {
      return { rank: QUALIFIER_RANKS.get(q), num: 0, raw: q };
    }
    const match = q.match(/^([a-z]+)(\d*)$/);
    if (match) {
      const base = match[1];
      const num = match[2] ? parseInt(match[2], 10) : 0;
      if (QUALIFIER_RANKS.has(base)) {
        return { rank: QUALIFIER_RANKS.get(base), num, raw: q };
      }
    }
    return { rank: 0, num: 0, raw: q };
  }

  static compare(v1, v2) {
    const p1 = typeof v1 === 'string' ? MavenVersion.parse(v1) : v1;
    const p2 = typeof v2 === 'string' ? MavenVersion.parse(v2) : v2;

    const maxLen = Math.max(p1.segments.length, p2.segments.length);
    for (let i = 0; i < maxLen; i++) {
      const seg1 = p1.segments[i] ?? 0;
      const seg2 = p2.segments[i] ?? 0;
      if (seg1 > seg2) return 1;
      if (seg1 < seg2) return -1;
    }

    // Compare qualifiers
    const q1 = MavenVersion.getQualifierInfo(p1.qualifier);
    const q2 = MavenVersion.getQualifierInfo(p2.qualifier);

    if (q1.rank > q2.rank) return 1;
    if (q1.rank < q2.rank) return -1;
    if (q1.rank !== 0 && q1.num !== q2.num) {
      return q1.num > q2.num ? 1 : -1;
    }

    const RELEASE_QUALIFIERS = new Set(['', 'ga', 'final', 'release']);
    if (RELEASE_QUALIFIERS.has(p1.qualifier) && RELEASE_QUALIFIERS.has(p2.qualifier)) {
      return 0;
    }

    return p1.qualifier.localeCompare(p2.qualifier);
  }

  // Evaluates standard Maven version ranges like "[1.0, 2.0)", "(, 1.5]", "[2.0,)"
  static satisfies(version, rangeStr) {
    if (!rangeStr || !version) return false;
    const trimmed = rangeStr.trim();

    // Exact version match: "2.7.0"
    if (!trimmed.startsWith('[') && !trimmed.startsWith('(')) {
      return MavenVersion.compare(version, trimmed) === 0;
    }

    // Range format: [lower, upper) or (, upper] or [lower, )
    const match = trimmed.match(/^([\[\(])\s*([^,]*)\s*,\s*([^\]\)]*)\s*([\]\)])$/);
    if (!match) {
      // Single pinned bracket e.g. "[1.2.3]"
      const singleMatch = trimmed.match(/^\[(.*)\]$/);
      if (singleMatch) {
        return MavenVersion.compare(version, singleMatch[1].trim()) === 0;
      }
      return false;
    }

    const [, leftBracket, lowerStr, upperStr, rightBracket] = match;
    const lower = lowerStr.trim();
    const upper = upperStr.trim();

    // Check lower bound
    if (lower) {
      const cmp = MavenVersion.compare(version, lower);
      if (leftBracket === '[' && cmp < 0) return false;
      if (leftBracket === '(' && cmp <= 0) return false;
    }

    // Check upper bound
    if (upper) {
      const cmp = MavenVersion.compare(version, upper);
      if (rightBracket === ']' && cmp > 0) return false;
      if (rightBracket === ')' && cmp >= 0) return false;
    }

    return true;
  }
}
