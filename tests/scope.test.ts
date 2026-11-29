import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const main = readFileSync(new URL('../src/main.ts', import.meta.url), 'utf8');
const ntt = readFileSync(new URL('../src/ntt.ts', import.meta.url), 'utf8');

describe('student-facing source scope', () => {
  it('separates the multi-trace toy from the cited single-trace pipeline', () => {
    expect(main).toContain('multi-trace CPA intuition');
    expect(main).toContain('does not reproduce that pipeline');
    expect(main).toContain('8-value state, 12 butterflies and 36 synthetic samples');
  });

  it('does not call the generic cyclic transform the FIPS 203 ML-KEM NTT', () => {
    expect(ntt).toContain('Pedagogical cyclic Number Theoretic Transform');
    expect(ntt).toContain('It is not FIPS 203 Algorithms 9–10');
    expect(ntt).not.toContain('Number Theoretic Transform for ML-KEM');
  });

  it('scopes the fault and loop-abort recovery objects', () => {
    expect(main).toContain("not the paper's");
    expect(main).toContain('polytope/LP attack');
    expect(main).toContain('rounding proximity');
    expect(main).toContain('Estimate one toy s₁ polynomial');
    expect(main).toContain('coefficients of one toy s₁ polynomial matched');
    expect(main).toContain('is centered at ½');
    expect(main).toContain('href="#rejection-countermeasure-note"');
    expect(main).toContain('full simulated s₁ polynomial recovery');
    expect(main).toContain("one of ML-DSA-44's four");
    expect(main).not.toContain('physically preventing one of the');
  });

  it('does not claim unsupported countermeasure overheads', () => {
    expect(main).not.toContain('roughly 2–4× runtime');
    expect(main).not.toContain('<td>2–4×</td>');
    expect(main).not.toContain('<td>~0%</td>');
  });
});
