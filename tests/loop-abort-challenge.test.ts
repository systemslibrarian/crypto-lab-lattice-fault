import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import {
  HELPER_LIMIT,
  MAX_ATTEMPTS,
  PUBLIC_FACTS,
  SIGNATURE_BUDGET,
  Z_BOUND,
  createLoopAbortChallenge,
  drawSecret,
  evaluateRecovery,
  explainRecovery,
  readAbortPoint,
  readAnswer,
  signWithLoopAbort,
  type RandomBytes,
} from '../src/challenge/loop-abort';
import { ML_DSA_44, centered } from '../src/loopabort';

/** Values computed with dilithium-py 1.5.1 and exact schoolbook arithmetic, not with the lab or the kit. */
type Signature = {
  name: string;
  abort_after: number;
  rho: string;
  attempts: { kappa: number; challenge_seed: string; z_inf: number; passes: boolean }[];
  c: number[];
  y: number[];
  z: number[];
  random_stream: string;
};
const fixture = JSON.parse(
  readFileSync(new URL('../python/fixtures/loop-abort.json', import.meta.url), 'utf8'),
) as {
  params: Record<string, number>;
  secret: number[];
  signatures: Signature[];
  ring: { c: number[]; c_inverse: number[]; z: number[]; v_equals_c_inverse_times_z: number[]; y0: number; c_times_secret: number[]; not_invertible: number[] };
};

const Q = ML_DSA_44.q;
const SECRET = Int32Array.from(fixture.secret);
const byName = (name: string): Signature => fixture.signatures.find((signature) => signature.name === name)!;

/** Hand out the bytes of one hex string in order, as the game's random source would. */
function stream(hex: string): RandomBytes {
  const bytes = Uint8Array.from(hex.match(/../g)!, (pair) => parseInt(pair, 16));
  let offset = 0;
  return (length) => {
    if (offset + length > bytes.length) throw new Error('the fixed stream ran out');
    offset += length;
    return bytes.slice(offset - length, offset);
  };
}

type Sig = { c: number[]; z: number[] };
const call = async (game: StudentGame<number[]>, name: string, argument: unknown = []): Promise<unknown> =>
  await game.oracles[name]!(argument);

function modPow(base: number, exponent: number): number {
  let result = 1n;
  let b = BigInt(base) % BigInt(Q);
  for (let e = BigInt(exponent); e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % BigInt(Q);
    b = (b * b) % BigInt(Q);
  }
  return Number(result);
}

/** The attack of the worked solution, in TypeScript: one unknown y₀, five guesses. */
async function attack(game: StudentGame<number[]>, abortAfter: number): Promise<number[]> {
  let w: number[] | null = null;
  let z: number[] = [];
  while (!w) {
    const signature = (await call(game, 'sign', abortAfter)) as Sig;
    z = signature.z;
    w = (await call(game, 'ring_inverse', signature.c)) as number[] | null;
  }
  const v = (await call(game, 'ring_mul', [w, z])) as number[];
  const j = w.findIndex((value) => value !== 0);
  const inverse = modPow(w[j]!, Q - 2);
  for (let guess = -2; guess <= 2; guess += 1) {
    const y0 = Number((BigInt(centered(v[j]! - guess) + Q) * BigInt(inverse)) % BigInt(Q));
    const s1 = v.map((value, i) => centered(value - Number((BigInt(y0) * BigInt(w![i]!)) % BigInt(Q))));
    if (s1.every((value) => value >= -2 && value <= 2)) return s1;
  }
  return new Array<number>(256).fill(0);
}

describe('Loop-abort Challenge', () => {
  it('pins the budget, the helper limit and the public facts that info() discloses', async () => {
    expect(SIGNATURE_BUDGET).toBe(8);
    expect(HELPER_LIMIT).toBe(64);
    expect(MAX_ATTEMPTS).toBe(64);
    expect(Z_BOUND).toBe(fixture.params.z_bound);
    const game = createLoopAbortChallenge({ secret: SECRET });
    const facts = await call(game, 'info');
    expect(facts).toEqual({ ...fixture.params, ell: undefined, signatures: 8 });
    expect(facts).toEqual(PUBLIC_FACTS);
    expect(JSON.stringify(facts)).not.toContain(JSON.stringify(fixture.secret).slice(1, 40));
    expect(Object.keys(game.oracles).sort()).toEqual(['info', 'ring_inverse', 'ring_mul', 'sign']);
  });

  it('signs with the lab code exactly as the fixture computed with dilithium-py', () => {
    for (const name of ['abort after 1', 'abort after 3', 'no fault']) {
      const expected = byName(name);
      const signature = signWithLoopAbort(SECRET, expected.abort_after, stream(expected.random_stream));
      expect(Array.from(signature.c), name).toEqual(expected.c);
      expect(Array.from(signature.z), name).toEqual(expected.z);
      expect(signature.kappa).toBe(0);
    }
    // After a fault at m, only the first m coefficients of y can be different from zero.
    for (const name of ['abort after 1', 'abort after 3']) {
      const { y, abort_after: m } = byName(name);
      expect(y.slice(m).every((value) => value === 0)).toBe(true);
      expect(y.slice(0, m).every((value) => value !== 0)).toBe(true);
    }
  });

  it('throws away a signature whose z is too large and signs again with the next κ', () => {
    const expected = byName('first attempt rejected');
    expect(expected.attempts.map((attempt) => attempt.passes)).toEqual([false, true]);
    expect(expected.attempts[0]!.z_inf).toBeGreaterThanOrEqual(Z_BOUND);
    const signature = signWithLoopAbort(SECRET, 1, stream(expected.random_stream));
    expect(signature.kappa).toBe(4);
    expect(Array.from(signature.c)).toEqual(expected.c);
    expect(Array.from(signature.z)).toEqual(expected.z);
    expect(Math.max(...Array.from(signature.z, Math.abs))).toBeLessThan(Z_BOUND);
    // A "secret" with huge coefficients never gives a small z. The signer stops after 64 attempts.
    let challenges = 0;
    const counting: RandomBytes = (length) => {
      if (length === 32) challenges += 1;
      return new Uint8Array(length).fill(challenges);
    };
    expect(() => signWithLoopAbort(new Int32Array(256).fill(4_000_000), 1, counting)).toThrow('The signer threw away every attempt.');
    expect(challenges).toBe(64);
  });

  it('computes the ring product and inverse that the fixture found by elimination', async () => {
    const game = createLoopAbortChallenge({ secret: SECRET });
    const { c, c_inverse, z, v_equals_c_inverse_times_z, y0, c_times_secret, not_invertible } = fixture.ring;
    expect(await call(game, 'ring_inverse', c)).toEqual(c_inverse);
    expect(await call(game, 'ring_mul', [c_inverse, z])).toEqual(v_equals_c_inverse_times_z);
    expect(await call(game, 'ring_mul', [c, fixture.secret])).toEqual(c_times_secret);
    // Any whole number works: it is reduced modulo q first.
    expect(await call(game, 'ring_mul', [c.map((value) => value + 1000 * Q), fixture.secret.map((value) => value - 1000 * Q)])).toEqual(c_times_secret);
    expect(await call(game, 'ring_inverse', not_invertible)).toBeNull();
    // v − y₀·c⁻¹ is s₁: the relation the attack uses.
    expect(v_equals_c_inverse_times_z.map((value, i) => centered(value - y0 * c_inverse[i]!))).toEqual(fixture.secret);
  });

  it('is won by the solution logic in fresh games and lost by the control without a fault', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createLoopAbortChallenge();
      const outcome = await game.finish(game.parseResult(await attack(game, 1)));
      expect(outcome).toMatchObject({ won: true, title: 'Secret polynomial recovered' });

      const control = createLoopAbortChallenge();
      const lost = await control.finish(control.parseResult(await attack(control, 256)));
      expect(lost).toMatchObject({ won: false, title: 'Not the secret polynomial' });
    }
    // Without the guess, c⁻¹z still carries y₀·c⁻¹.
    const game = createLoopAbortChallenge({ secret: SECRET });
    const signature = (await call(game, 'sign', 1)) as Sig;
    const w = (await call(game, 'ring_inverse', signature.c)) as number[];
    const v = (await call(game, 'ring_mul', [w, signature.z])) as number[];
    expect(evaluateRecovery(v.map(centered), SECRET).won).toBe(false);
  });

  it('draws a new secret for every game and new randomness for every signature', async () => {
    const [first, second] = [drawSecret(), drawSecret()];
    expect(Array.from(first)).not.toEqual(Array.from(second));
    for (const secret of [first, second]) {
      expect(secret.every((value) => value >= -2 && value <= 2)).toBe(true);
      for (const value of [-2, -1, 0, 1, 2]) expect(secret.includes(value)).toBe(true);
    }
    // Bytes from 250 to 255 are skipped, so all five values stay equally likely.
    const skips = drawSecret(stream(`${'fa'.repeat(256)}${'00010203040506070809'.repeat(26)}`.slice(0, 1024 * 2)));
    expect(Array.from(skips.slice(0, 10))).toEqual([-2, -1, 0, 1, 2, -2, -1, 0, 1, 2]);

    const game = createLoopAbortChallenge({ secret: SECRET });
    const one = (await call(game, 'sign', 1)) as Sig;
    const two = (await call(game, 'sign', 1)) as Sig;
    expect(one.c).not.toEqual(two.c);
    expect(one.z[0]).not.toBe(two.z[0]);
    // Two games with the same answer: the secret of one game does not win the next.
    const a = createLoopAbortChallenge();
    const b = createLoopAbortChallenge();
    const answer = await attack(a, 1);
    expect((await a.finish(answer)).won).toBe(true);
    expect((await b.finish(answer)).won).toBe(false);
  });

  it('needs every coefficient in range and every coefficient right modulo q, each on its own', () => {
    const conditions = (answer: number[]): unknown => {
      const { inRange, sameModQ, won } = evaluateRecovery(answer, SECRET);
      return { inRange, sameModQ, won };
    };
    const right = fixture.secret.slice();
    expect(conditions(right)).toEqual({ inRange: true, sameModQ: true, won: true });
    // Right modulo q, but not written from −2 to 2.
    const lifted = right.map((value, i) => (i === 7 ? value + Q : value));
    expect(conditions(lifted)).toEqual({ inRange: false, sameModQ: true, won: false });
    const unsigned = right.map((value) => ((value % Q) + Q) % Q);
    expect(conditions(unsigned)).toEqual({ inRange: false, sameModQ: true, won: false });
    // In range, but one coefficient wrong.
    const wrong = right.map((value, i) => (i === 200 ? (value === 2 ? 1 : value + 1) : value));
    expect(conditions(wrong)).toEqual({ inRange: true, sameModQ: false, won: false });
    expect(evaluateRecovery(wrong, SECRET)).toMatchObject({ matching: 255, firstWrong: 200, firstOutside: -1 });
    expect(evaluateRecovery(lifted, SECRET)).toMatchObject({ matching: 256, firstWrong: -1, firstOutside: 7 });
    // 3 is just outside the range.
    const three = right.map((value, i) => (i === 5 ? 3 : value));
    expect(conditions(three)).toEqual({ inRange: false, sameModQ: false, won: false });
    expect(evaluateRecovery(three, SECRET)).toMatchObject({ firstOutside: 5, firstWrong: 5 });
    // Every coefficient wrong and outside: both conditions fail.
    expect(conditions(right.map((value) => value + 5))).toEqual({ inRange: false, sameModQ: false, won: false });
  });

  it('names the first thing that went wrong in plain words', () => {
    const explain = (answer: number[]): string => {
      const { title, detail } = explainRecovery(evaluateRecovery(answer, SECRET), answer);
      return `${title}: ${detail}`;
    };
    expect(explain(fixture.secret)).toBe('Secret polynomial recovered: All 256 coefficients of s₁ are right.');
    const unsigned = fixture.secret.map((value) => ((value % Q) + Q) % Q);
    const first = unsigned.findIndex((value) => value > 2);
    expect(explain(unsigned)).toBe(
      `A coefficient is outside −2 to 2: Every coefficient of s₁ is a whole number from −2 to 2, but position ${first} holds ${unsigned[first]}. Modulo q, a value above q/2 stands for a negative number: subtract q = 8380417 from it.`,
    );
    // Outside and wrong: the range is named first.
    // The advice to subtract q appears only for a number between q/2 and q, where it is right.
    const outside = 'A coefficient is outside −2 to 2: Every coefficient of s₁ is a whole number from −2 to 2, but position 0 holds';
    const advice = ' Modulo q, a value above q/2 stands for a negative number: subtract q = 8380417 from it.';
    for (const [value, says] of [[5, ''], [-5, ''], [4190208, ''], [4190209, advice], [Q - 1, advice], [Q, ''], [3 * Q, '']] as const) {
      expect(explain(new Array<number>(256).fill(value))).toBe(`${outside} ${value}.${says}`);
    }
    const zeros = new Array<number>(256).fill(0);
    const matching = fixture.secret.filter((value) => value === 0).length;
    const firstWrong = fixture.secret.findIndex((value) => value !== 0);
    expect(explain(zeros)).toBe(`Not the secret polynomial: ${matching} of 256 coefficients are right. The first wrong one is at position ${firstWrong}.`);
  });

  it('stops the game on a wrong answer, a wrong argument or too many calls', async () => {
    const game = createLoopAbortChallenge({ secret: SECRET });
    expect(readAnswer(fixture.secret)).toBe(fixture.secret);
    expect(() => readAnswer(new Uint8Array(256))).toThrow(/returned bytes\. Bytes cannot hold negative numbers/);
    for (const wrong of [7, 'secret', null, { s1: fixture.secret }]) {
      expect(() => readAnswer(wrong)).toThrow(/must return s₁ as a list of 256 whole numbers from −2 to 2/);
    }
    expect(() => readAnswer(fixture.secret.slice(1))).toThrow('Your list has 255 items. s₁ has 256 coefficients');
    for (const item of [0.5, true, '1', 2 ** 53, null]) {
      expect(() => readAnswer(fixture.secret.map((value, i) => (i === 9 ? item : value)))).toThrow('The item at index 9 of your list is not a whole number.');
    }
    for (const m of [1, 17, 256]) expect(readAbortPoint(m)).toBe(m);
    for (const m of [0, 257, -1, 1.5, true, '1', [1], [], null]) {
      expect(() => readAbortPoint(m)).toThrow('oracle.sign(m) needs one whole number m from 1 to 256');
    }

    await expect(call(game, 'info', 'please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(call(game, 'info')).rejects.toThrow(/ended/);

    const mul = createLoopAbortChallenge({ secret: SECRET });
    await expect(call(mul, 'ring_mul', fixture.secret)).rejects.toThrow('Call oracle.ring_mul(a, b) with two polynomials. Each polynomial is a list of 256 whole numbers.');
    const short = createLoopAbortChallenge({ secret: SECRET });
    await expect(call(short, 'ring_mul', [fixture.secret, fixture.secret.slice(1)])).rejects.toThrow(/two polynomials\. Each polynomial is a list of 256/);
    const three = createLoopAbortChallenge({ secret: SECRET });
    await expect(call(three, 'ring_mul', [fixture.secret, fixture.secret, fixture.secret])).rejects.toThrow(/with two polynomials/);
    const half = createLoopAbortChallenge({ secret: SECRET });
    await expect(call(half, 'ring_mul', [fixture.secret, fixture.secret.map((v, i) => (i === 3 ? 0.5 : v))])).rejects.toThrow('Item 3 of a polynomial is not a whole number.');
    const inverse = createLoopAbortChallenge({ secret: SECRET });
    await expect(call(inverse, 'ring_inverse', [fixture.secret, fixture.secret])).rejects.toThrow('Call oracle.ring_inverse(a) with one polynomial. Each polynomial is a list of 256 whole numbers.');
    const zero = createLoopAbortChallenge({ secret: SECRET });
    await expect(call(zero, 'sign', 0)).rejects.toThrow(/whole number m from 1 to 256/);

    const busy = createLoopAbortChallenge({ secret: SECRET });
    for (let k = 0; k < SIGNATURE_BUDGET; k += 1) await call(busy, 'sign', 256);
    await expect(call(busy, 'sign', 1)).rejects.toThrow(/allows 8 oracle calls/);
    const chatty = createLoopAbortChallenge({ secret: SECRET });
    for (let k = 0; k < HELPER_LIMIT; k += 1) await call(chatty, 'info');
    await expect(call(chatty, 'ring_inverse', fixture.ring.c)).rejects.toThrow(/at most 64 calls to its public helper/);
  });

  it('records the abort points and the comparison after the game', async () => {
    const game = createLoopAbortChallenge({ secret: SECRET });
    await call(game, 'sign', 3);
    await call(game, 'sign', 1);
    const outcome = await game.finish(game.parseResult(fixture.secret.slice()));
    expect(outcome.record).toEqual({
      exercise: 'loop-abort',
      abort_points: [3, 1],
      all_in_range: true,
      matching_coefficients: 256,
      secret_s1: fixture.secret,
    });
    expect(outcome.queries.map((query) => query.method)).toEqual(['sign', 'sign']);

    const lost = createLoopAbortChallenge({ secret: SECRET });
    const wrong = await lost.finish(lost.parseResult(fixture.secret.map((value, i) => (i === 4 ? value + 7 : value))));
    expect(wrong).toMatchObject({ won: false, record: { abort_points: [], all_in_range: false, matching_coefficients: 255 } });
  });
});
