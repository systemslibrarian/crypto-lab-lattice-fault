/**
 * Challenge game: recover one secret polynomial s₁ from ML-DSA-44 signatures that were made
 * with a loop-abort fault in ExpandMask, the model of Attack 4.
 *
 * Every game draws a new s₁. Every call to oracle.sign(m) signs with it, and the fault stops the
 * ExpandMask loop after m coefficients, so the rest of the mask y keeps the zeros of its buffer.
 * The signer uses the lab's own ExpandMask, SampleInBall and ring product (src/loopabort.ts) and,
 * like a real signer, throws a signature away when ‖z‖∞ ≥ γ₁ − β and tries again. The student
 * receives c and z, never y, the seed of y or s₁, and must return all 256 coefficients of s₁.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { ML_DSA_44, centered, expandMaskPoly, ringInverse, ringMul, sampleInBall } from '../loopabort';

/** Faulty signatures one game hands out. */
export const SIGNATURE_BUDGET = 8;
/** Free calls to info(), ring_mul() and ring_inverse() together, per game. */
export const HELPER_LIMIT = 64;
/** A signature leaves the signer only when every coefficient of z is smaller than γ₁ − β. */
export const Z_BOUND = ML_DSA_44.gamma1 - ML_DSA_44.beta;
/** Attempts per signature before the signer gives up. Even without a fault, one attempt passes about 85% of the time. */
export const MAX_ATTEMPTS = 64;

const N = ML_DSA_44.n;
const Q = ML_DSA_44.q;
const ETA = ML_DSA_44.eta;

/** Everything oracle.info() says. All of it is public. */
export const PUBLIC_FACTS = {
  q: ML_DSA_44.q,
  n: ML_DSA_44.n,
  eta: ML_DSA_44.eta,
  tau: ML_DSA_44.tau,
  gamma1: ML_DSA_44.gamma1,
  beta: ML_DSA_44.beta,
  z_bound: Z_BOUND,
  signatures: SIGNATURE_BUDGET,
} as const;

/** A source of random bytes. Games use the browser's; tests inject fixed bytes. */
export type RandomBytes = (length: number) => Uint8Array;

const browserRandom: RandomBytes = (length) => globalThis.crypto.getRandomValues(new Uint8Array(length));

/** A new s₁: 256 coefficients, each uniform on −η … η. */
export function drawSecret(random: RandomBytes = browserRandom): Int32Array {
  const secret = new Int32Array(N);
  let filled = 0;
  while (filled < N) {
    for (const byte of random(N)) {
      // 250 = 50 · 5, so the bytes that are kept give each of the five values the same chance.
      if (byte >= 250 || filled === N) continue;
      secret[filled] = (byte % 5) - ETA;
      filled += 1;
    }
  }
  return secret;
}

export interface FaultySignature {
  readonly c: Int32Array;
  readonly z: Int32Array;
  /** The ExpandMask counter κ of the attempt that was released. */
  readonly kappa: number;
}

function infinityNorm(poly: Int32Array): number {
  let largest = 0;
  for (const value of poly) largest = Math.max(largest, Math.abs(value));
  return largest;
}

/**
 * One signature from the faulted device. The seed ρ″ of y is new for every signature and never
 * leaves this function. Every attempt draws a new challenge seed (it stands in for c̃, which a real
 * signer hashes from the message and the commitment) and expands y with κ = 4 · attempt.
 */
export function signWithLoopAbort(secret: Int32Array, abortAfter: number, random: RandomBytes = browserRandom): FaultySignature {
  const rho = random(64);
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
    const kappa = attempt * ML_DSA_44.ell;
    const c = sampleInBall(random(ML_DSA_44.lambdaOver4));
    const y = expandMaskPoly(rho, kappa, abortAfter);
    const cs1 = ringMul(c, secret);
    const z = Int32Array.from(y, (value, index) => value + centered(cs1[index]!));
    if (infinityNorm(z) < Z_BOUND) return { c, z, kappa };
  }
  throw new Error('The signer threw away every attempt. Start a fresh game.');
}

export interface RecoveryEvaluation {
  /** Every returned coefficient is from −η to η, as every coefficient of s₁ is. */
  readonly inRange: boolean;
  /** Every returned coefficient equals the secret's coefficient modulo q. */
  readonly sameModQ: boolean;
  readonly won: boolean;
  /** Positions whose value equals the secret's modulo q. */
  readonly matching: number;
  /** The first position outside −η … η, or −1. */
  readonly firstOutside: number;
  /** The first position that differs from the secret modulo q, or −1. */
  readonly firstWrong: number;
}

const modQ = (value: number): number => ((value % Q) + Q) % Q;

/** Compare one answer with the game's s₁ and state each win condition separately. */
export function evaluateRecovery(answer: readonly number[], secret: Int32Array): RecoveryEvaluation {
  const firstOutside = answer.findIndex((value) => value < -ETA || value > ETA);
  let matching = 0;
  let firstWrong = -1;
  for (let index = 0; index < N; index += 1) {
    if (modQ(answer[index]!) === modQ(secret[index]!)) matching += 1;
    else if (firstWrong < 0) firstWrong = index;
  }
  const inRange = firstOutside < 0;
  const sameModQ = matching === N;
  return { inRange, sameModQ, won: inRange && sameModQ, matching, firstOutside, firstWrong };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainRecovery(result: RecoveryEvaluation, answer: readonly number[]): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Secret polynomial recovered',
      detail: `All ${N} coefficients of s₁ are right.`,
    };
  }
  if (!result.inRange) {
    const value = answer[result.firstOutside]!;
    // Only a number between q/2 and q is a negative number that was not written with its minus sign.
    const repair = value > Q / 2 && value < Q ? ` Modulo q, a value above q/2 stands for a negative number: subtract q = ${Q} from it.` : '';
    return {
      title: `A coefficient is outside −${ETA} to ${ETA}`,
      detail: `Every coefficient of s₁ is a whole number from −${ETA} to ${ETA}, but position ${result.firstOutside} holds ${value}.${repair}`,
    };
  }
  return {
    title: 'Not the secret polynomial',
    detail: `${result.matching} of ${N} coefficients are right. The first wrong one is at position ${result.firstWrong}.`,
  };
}

const isWhole = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value);

/** The answer: a list of exactly 256 whole numbers. Anything else is an error, never a loss. */
export function readAnswer(raw: unknown): number[] {
  if (raw instanceof Uint8Array) {
    throw new Error(`recover(oracle) returned bytes. Bytes cannot hold negative numbers: return s₁ as a list of ${N} whole numbers from −${ETA} to ${ETA}.`);
  }
  if (!Array.isArray(raw)) {
    throw new Error(`recover(oracle) must return s₁ as a list of ${N} whole numbers from −${ETA} to ${ETA}, for example [0, -1, 2, ...].`);
  }
  if (raw.length !== N) throw new Error(`Your list has ${raw.length} items. s₁ has ${N} coefficients, so return a list of ${N} whole numbers.`);
  const bad = raw.findIndex((value) => !isWhole(value));
  if (bad >= 0) throw new Error(`The item at index ${bad} of your list is not a whole number.`);
  return raw as number[];
}

/** m for oracle.sign(m): how many coefficients the loop writes before the fault stops it. */
export function readAbortPoint(raw: unknown): number {
  if (!isWhole(raw) || raw < 1 || raw > N) {
    throw new Error(`oracle.sign(m) needs one whole number m from 1 to ${N}: the number of coefficients that ExpandMask writes before the fault stops it.`);
  }
  return raw;
}

function readPolynomial(raw: unknown, usage: string): Int32Array {
  if (!Array.isArray(raw) || raw.length !== N) throw new Error(`${usage} Each polynomial is a list of ${N} whole numbers.`);
  const bad = raw.findIndex((value) => !isWhole(value));
  if (bad >= 0) throw new Error(`${usage} Item ${bad} of a polynomial is not a whole number.`);
  // Reduce first: the ring code works on numbers from 0 to q − 1.
  return Int32Array.from(raw as number[], modQ);
}

const MUL_USAGE = 'Call oracle.ring_mul(a, b) with two polynomials.';
const INVERSE_USAGE = 'Call oracle.ring_inverse(a) with one polynomial.';

export function readTwoPolynomials(raw: unknown): [Int32Array, Int32Array] {
  if (!Array.isArray(raw) || raw.length !== 2) throw new Error(`${MUL_USAGE} Each polynomial is a list of ${N} whole numbers.`);
  return [readPolynomial(raw[0], MUL_USAGE), readPolynomial(raw[1], MUL_USAGE)];
}

export interface LoopAbortOptions {
  /** A fixed s₁ for tests. Real games always draw a new one. */
  readonly secret?: Int32Array;
  /** Fixed random bytes for the signer, for tests. */
  readonly random?: RandomBytes;
}

/** One fresh game for the browser Challenge. */
export function createLoopAbortChallenge(options: LoopAbortOptions = {}): StudentGame<number[]> {
  const random = options.random ?? browserRandom;
  const secret = options.secret ?? drawSecret();
  const abortPoints: number[] = [];

  return createBudgetedGame<number[]>({
    budget: SIGNATURE_BUDGET,
    publicLimit: HELPER_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return { ...PUBLIC_FACTS };
        },
      },
      sign: {
        counted: true,
        run(argument: unknown): WireValue {
          const abortAfter = readAbortPoint(argument);
          const signature = signWithLoopAbort(secret, abortAfter, random);
          abortPoints.push(abortAfter);
          return { c: Array.from(signature.c), z: Array.from(signature.z) };
        },
      },
      ring_mul: {
        counted: false,
        run(argument: unknown): WireValue {
          const [a, b] = readTwoPolynomials(argument);
          return Array.from(ringMul(a, b));
        },
      },
      ring_inverse: {
        counted: false,
        run(argument: unknown): WireValue {
          const inverse = ringInverse(readPolynomial(argument, INVERSE_USAGE));
          return inverse ? Array.from(inverse) : null;
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: number[]): KitJudgement {
      const result = evaluateRecovery(answer, secret);
      return {
        won: result.won,
        ...explainRecovery(result, answer),
        record: {
          exercise: 'loop-abort',
          abort_points: abortPoints.slice(),
          all_in_range: result.inRange,
          matching_coefficients: result.matching,
          secret_s1: Array.from(secret),
        },
      };
    },
  });
}
