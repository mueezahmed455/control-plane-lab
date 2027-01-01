export interface RetrievalDoc {
  id: string;
  source: string;
  text: string;
  vector: readonly number[];
}

export interface RetrievalResult {
  id: string;
  source: string;
  text: string;
  score: number;
}

export interface RetrieveOptions {
  minScore?: number;
  topK?: number;
}

export const SAMPLE_CORPUS: readonly RetrievalDoc[] = [
  {
    id: 'doc-policy',
    source: 'spec/policy-gate.md',
    text: 'Deterministic policy gate validates scopes and numeric bounds before tool execution.',
    vector: [0.91, 0.34, 0.12, 0.19],
  },
  {
    id: 'doc-gnn',
    source: 'papers/gnn-edges.md',
    text: 'Neighbourhood aggregation layers detect anomalous multi-hop transaction edges.',
    vector: [0.22, 0.89, 0.41, 0.14],
  },
  {
    id: 'doc-lob',
    source: 'engine/order-book.md',
    text: 'Price-time priority matching with exact integer ticks and zero-sum ledger legs.',
    vector: [0.15, 0.21, 0.93, 0.28],
  },
  {
    id: 'doc-guard',
    source: 'security/input-guard.md',
    text: 'Defensive static screening flags prompt overrides, SSRF literals, and secret leaks.',
    vector: [0.68, 0.18, 0.11, 0.72],
  },
];

function assertFiniteVector(vec: readonly number[], label: string): void {
  if (vec.length === 0) {
    throw new RangeError(`${label} vector must not be empty.`);
  }
  for (let i = 0; i < vec.length; i += 1) {
    if (typeof vec[i] !== 'number' || !Number.isFinite(vec[i])) {
      throw new RangeError(`${label} vector contains non-finite value at index ${i}.`);
    }
  }
}

export function cosineSimilarity(
  a: readonly number[],
  b: readonly number[]
): number {
  assertFiniteVector(a, 'First');
  assertFiniteVector(b, 'Second');
  if (a.length !== b.length) {
    throw new RangeError(
      `Vector dimension mismatch: got ${a.length} and ${b.length}.`
    );
  }

  let dot = 0;
  let normA = 0;
  let normB = 0;

  for (let i = 0; i < a.length; i += 1) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }

  if (normA === 0 || normB === 0) {
    throw new RangeError('Cosine similarity is undefined for a zero-norm vector.');
  }

  const raw = dot / (Math.sqrt(normA) * Math.sqrt(normB));
  return Math.max(-1, Math.min(1, raw));
}

export function retrieve(
  query: readonly number[],
  docs: readonly RetrievalDoc[],
  options: RetrieveOptions = {}
): RetrievalResult[] {
  const minScore = options.minScore ?? 0.7;
  const topK = options.topK ?? docs.length;

  if (!Number.isFinite(minScore) || minScore < -1 || minScore > 1) {
    throw new RangeError(`minScore must be in [-1, 1], got ${minScore}.`);
  }
  if (!Number.isInteger(topK) || topK < 0) {
    throw new RangeError(`topK must be a non-negative integer, got ${topK}.`);
  }

  assertFiniteVector(query, 'Query');

  const results: RetrievalResult[] = [];
  for (const doc of docs) {
    const score = cosineSimilarity(query, doc.vector);
    if (score >= minScore) {
      results.push({ id: doc.id, source: doc.source, text: doc.text, score });
    }
  }

  results.sort((x, y) => {
    if (y.score !== x.score) return y.score - x.score;
    return x.id < y.id ? -1 : x.id > y.id ? 1 : 0;
  });

  return results.slice(0, topK);
}
