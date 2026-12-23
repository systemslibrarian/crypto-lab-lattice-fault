import { addNativeKitNotice } from './native-kit-notice';
import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import loopAbortSolution from '../python/solutions/loop_abort.py?raw';
import loopAbortStarter from '../python/starters/loop_abort.py?raw';
import { HELPER_LIMIT, SIGNATURE_BUDGET, Z_BOUND, createLoopAbortChallenge } from './challenge/loop-abort';
import { ML_DSA_44 } from './loopabort';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const thousands = (value: number): string => value.toLocaleString('en-US');

const API_HINT =
  `def recover(oracle) -> list[int]. oracle.sign(m) returns a dictionary with "c" and "z", two lists of ${ML_DSA_44.n} whole numbers, ` +
  `from a signature made while a fault stops ExpandMask after m coefficients (m from 1 to ${ML_DSA_44.n}). ` +
  'oracle.ring_inverse(a) returns the inverse of a polynomial in the ring, or None when it has none. ' +
  'oracle.ring_mul(a, b) returns the product a·b. Both return a list of numbers from 0 to q\u00a0−\u00a01. oracle.info() returns a dictionary with the public parameters q, n, eta, tau, gamma1, beta, z_bound and signatures.';

const RECOVERY_SUCCESS =
  `Success is the share of fresh games you won. A game counts as won only when all ${ML_DSA_44.n} numbers you return are from −${ML_DSA_44.eta} to ${ML_DSA_44.eta} and each one equals the coefficient of s₁ at the same position, modulo q. The result is about this lab's model of one polynomial, with a fault made in software. It says nothing about a real ML-DSA device.`;

export const loopAbort: StudentExercise<number[]> = {
  id: 'loop-abort',
  label: 'Recover s₁ after a loop-abort fault',
  description:
    'A fault stops the ExpandMask loop early, so most of the mask y stays zero. You choose where the loop stops, and you recover the secret polynomial s₁ from the signature.',
  inputHint:
    `Return s₁ as a list of ${ML_DSA_44.n} whole numbers from −${ML_DSA_44.eta} to ${ML_DSA_44.eta}, from coefficient 0 to coefficient ${ML_DSA_44.n - 1}. Write a negative coefficient as a negative number, for example −1 and not q\u00a0−\u00a01.`,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      `This is one polynomial of ML-DSA-44 signing, as in Attack 4. All arithmetic is in the ring of polynomials modulo q = ${thousands(ML_DSA_44.q)} and x²⁵⁶ + 1. The device computes z = y + c·s₁. The mask y is a secret random polynomial that hides c·s₁. The challenge c is public. It has ${ML_DSA_44.tau} coefficients equal to 1 or −1, and the others are 0. ExpandMask writes the ${ML_DSA_44.n} coefficients of y one at a time into a buffer that starts at zero. Each coefficient of y is from −${thousands(ML_DSA_44.gamma1 - 1)} to ${thousands(ML_DSA_44.gamma1)}. Like a real signer, the device throws z away and signs again when a coefficient of z has absolute value ${thousands(Z_BOUND)} (γ₁\u00a0−\u00a0β) or more.`,
    game:
      `Call oracle.sign(m). The device signs while a fault stops the ExpandMask loop after m coefficients, so positions m to ${ML_DSA_44.n - 1} of y keep their zeros. You receive c and z, but never y. Return all ${ML_DSA_44.n} coefficients of s₁.`,
    budget:
      `You may ask for up to ${SIGNATURE_BUDGET} faulty signatures per game, each with its own m. info(), ring_mul() and ring_inverse() are free, up to ${HELPER_LIMIT} calls together. You get one answer per game.`,
    predict:
      'Before you run anything, answer two questions. How many numbers in y are unknown to you when the loop stops after m coefficients? Every coefficient of s₁ is one of only five numbers: for which m can you find the unknown numbers in y with a few guesses?',
    notes: ['The challenge c has an inverse c⁻¹ in almost every signature. Multiplying z by c⁻¹ gives c⁻¹·z = c⁻¹·y + s₁, the relation shown in Attack 4.'],
    links: [
      {
        href: 'https://doi.org/10.1007/978-3-319-69453-5_8',
        label: 'Espitau, Fouque, Gérard and Tibouchi (SAC 2016): loop-abort faults on lattice-based signatures',
      },
      { href: 'https://doi.org/10.6028/NIST.FIPS.204', label: 'FIPS 204: ML-DSA, the signature standard behind this model' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: loopAbortStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: loopAbortSolution,
    title: 'Stop the loop after one coefficient, then try five values',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'With m = 1, the mask is y = (y₀, 0, 0, …, 0), so y₀ is the only unknown number. Multiply z by w = c⁻¹: v = w·z = y₀·w + s₁. At one position j, s₁[j] = v[j] − y₀·w[j] modulo q, and s₁[j] is one of −2, −1, 0, 1 and 2. So y₀ is one of five numbers. The right one makes all 256 coefficients small. A wrong one leaves numbers spread over the whole range modulo q, so it fails. With m = 2 you need 25 guesses, and every further coefficient multiplies the number of guesses by 5, so guessing is soon too slow. Attack 4 uses lattice reduction instead, which also works for larger m. Without a fault (m = 256), y has 256 unknown numbers and this program finds nothing. Attack 4 describes a countermeasure: a check that the end of y is not all zero. A device with that check would not release these signatures. The device in this game has no such check. The check catches this fault, but it does not prove that the loop wrote all of y.',
  },
  createGame: () => createLoopAbortChallenge(),
};

const RETURN_TYPE =
  `In this lab, <code>recover(oracle)</code> returns a list of ${ML_DSA_44.n} whole numbers from −${ML_DSA_44.eta} to ${ML_DSA_44.eta}: the coefficients of s₁, for example <code>return s1</code>.`;

export function mountLatticeFaultChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [loopAbort],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Choose where a fault stops ExpandMask, then recover the secret polynomial s₁ from the faulty signature.',
    intro:
      'In Attack 4 the page ran a loop-abort attack for you. Now you write the attack yourself in Python and measure how often it works. Your program chooses where the fault stops the loop, receives the signature, and returns the secret polynomial. Attack 4 explains why a mask that is mostly zero helps the attacker.',
    rules:
      `Every game draws a new secret s₁ with ${ML_DSA_44.n} coefficients from −${ML_DSA_44.eta} to ${ML_DSA_44.eta}, and every signature uses a new mask and a new challenge. You win a game when every number in your list is from −${ML_DSA_44.eta} to ${ML_DSA_44.eta} and equals the coefficient of s₁ at the same position, modulo q. An exception, a wrong return type, a broken limit or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new secret. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows the oracle calls of your program: what it sent and what it received. Neither y nor s₁ is ever shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Predict how many numbers in y are unknown after a fault at m = 1, at m = 2 and at m = 256.',
        'Run the starter without changing it. It asks for m = 256, so there is no fault. Explain why this signature does not show you s₁.',
        'Choose an m, write the attack, and compare your measured success with your prediction.',
        'Change your program so that it works with a larger m, for example m = 2. Count the guesses it needs, and measure again.',
        'Name a check on y that would stop this attack, and explain why the device must run it before the signature leaves the device.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to steps 1, 4 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'lattice-fault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'lattice-fault-challenge.json',
    onMount: (mounted) => {
      addNativeKitNotice(mounted);
      // The shared quick reference says that recover() returns bytes. In this lab it returns a list of numbers.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('recover returns bytes')) item.innerHTML = RETURN_TYPE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    },
  });
}
