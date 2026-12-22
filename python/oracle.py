"""The Lattice Fault game: a signing device with a loop-abort fault in ExpandMask.

Every game draws a new secret polynomial s1 with 256 coefficients from -2 to 2. Each call
oracle.sign(m) signs once with it, as ML-DSA-44 does for one polynomial: z = y + c*s1 in the ring
Z_q[x]/(x^256 + 1). The fault stops the ExpandMask loop after m coefficients, so the rest of the
mask y keeps the zeros of its buffer. You receive c and z. Return all 256 coefficients of s1.

This file is a separate Python version of the game on the page. It uses only the Python
standard library: hashlib for SHAKE256, and the NTT for products and inverses in the ring.
"""

import hashlib
import secrets
from collections import namedtuple

EXERCISES = ("loop-abort",)

Q = 8380417          # the modulus q of ML-DSA
N = 256              # coefficients in one polynomial
ETA = 2              # every coefficient of s1 is from -ETA to ETA
TAU = 39             # c has TAU coefficients equal to 1 or -1
GAMMA1 = 1 << 17     # the coefficients of y are from -GAMMA1 + 1 to GAMMA1
BETA = TAU * ETA     # 78
ELL = 4              # polynomials in y for ML-DSA-44: the counter kappa grows by 4 per attempt
ZETA = 1753          # a 512th root of unity modulo q
Z_BOUND = GAMMA1 - BETA

SIGNATURE_BUDGET = 8
HELPER_LIMIT = 64
MAX_ATTEMPTS = 64
PUBLIC_FACTS = {"q": Q, "n": N, "eta": ETA, "tau": TAU, "gamma1": GAMMA1, "beta": BETA, "z_bound": Z_BOUND, "signatures": SIGNATURE_BUDGET}

MUL_USAGE = "Call oracle.ring_mul(a, b) with two polynomials."
INVERSE_USAGE = "Call oracle.ring_inverse(a) with one polynomial."

Signature = namedtuple("Signature", "c z kappa")
Evaluation = namedtuple("Evaluation", "in_range same_mod_q won matching first_outside first_wrong")
Result = namedtuple("Result", "won title detail record")


def centered(x):
    """x modulo q, written as a number from -(q-1)/2 to (q-1)/2."""
    x %= Q
    return x - Q if x > Q // 2 else x


# ---------------------------------------------------------------------------
# The ring Z_q[x]/(x^256 + 1), through the NTT (FIPS 204 Algorithms 41 and 42)
# ---------------------------------------------------------------------------

def _bit_reverse(k):
    return int(f"{k:08b}"[::-1], 2)


ZETAS = [pow(ZETA, _bit_reverse(k), Q) for k in range(N)]


def ntt(poly):
    w = [x % Q for x in poly]
    k, length = 0, 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            k += 1
            zeta = ZETAS[k]
            for j in range(start, start + length):
                t = zeta * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def inverse_ntt(values):
    w = list(values)
    k, length = N, 1
    while length < N:
        for start in range(0, N, 2 * length):
            k -= 1
            zeta = -ZETAS[k] % Q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = zeta * (t - w[j + length]) % Q
        length *= 2
    scale = pow(N, Q - 2, Q)
    return [x * scale % Q for x in w]


def ring_mul(a, b):
    """a * b in the ring, with every coefficient from 0 to q - 1."""
    return inverse_ntt([x * y % Q for x, y in zip(ntt(a), ntt(b))])


def ring_inverse(a):
    """The inverse of a in the ring, or None when a has none."""
    values = ntt(a)
    if any(value == 0 for value in values):
        return None
    return inverse_ntt([pow(value, Q - 2, Q) for value in values])


# ---------------------------------------------------------------------------
# SampleInBall and ExpandMask (FIPS 204), and the faulted signer
# ---------------------------------------------------------------------------

def sample_in_ball(seed):
    """A challenge c with TAU coefficients equal to 1 or -1 and the rest 0."""
    length = 256
    while True:
        stream = hashlib.shake_256(seed).digest(length)
        signs = int.from_bytes(stream[:8], "little")
        c, position = [0] * N, 8
        try:
            for i in range(N - TAU, N):
                j = stream[position]
                position += 1
                while j > i:
                    j = stream[position]
                    position += 1
                c[i] = c[j]
                c[j] = -1 if (signs >> (i + TAU - N)) & 1 else 1
            return c
        except IndexError:
            length *= 2


def expand_mask(rho, kappa, abort_after):
    """One mask polynomial y. The fault stops the loop after abort_after coefficients."""
    stream = int.from_bytes(hashlib.shake_256(rho + kappa.to_bytes(2, "little")).digest(N * 18 // 8), "little")
    y = [0] * N  # the buffer starts at zero
    for i in range(abort_after):
        y[i] = GAMMA1 - ((stream >> (18 * i)) & ((1 << 18) - 1))
    return y


def sign_with_loop_abort(secret, abort_after, random=secrets.token_bytes):
    """One released signature. The seed rho of y stays inside this function."""
    rho = random(64)
    for attempt in range(MAX_ATTEMPTS):
        kappa = ELL * attempt
        c = sample_in_ball(random(32))
        y = expand_mask(rho, kappa, abort_after)
        z = [yi + centered(v) for yi, v in zip(y, ring_mul(c, secret))]
        if max(abs(value) for value in z) < Z_BOUND:  # a correct signer releases only these
            return Signature(c, z, kappa)
    raise RuntimeError("The signer threw away every attempt. Start a fresh game.")


def draw_secret():
    return [secrets.randbelow(2 * ETA + 1) - ETA for _ in range(N)]


# ---------------------------------------------------------------------------
# Reading arguments and answers. Every refusal ends the game as an error.
# ---------------------------------------------------------------------------

def is_whole(value):
    """A whole number, as the page sees it: an int, or a float such as 2.0, up to 2^53 - 1."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) <= 2**53 - 1
    return isinstance(value, float) and value.is_integer() and abs(value) <= 2**53 - 1


def read_answer(raw):
    if isinstance(raw, (bytes, bytearray)):
        raise TypeError(f"recover(oracle) returned bytes. Bytes cannot hold negative numbers: return s₁ as a list of {N} whole numbers from −{ETA} to {ETA}.")
    if not isinstance(raw, (list, tuple)):
        raise TypeError(f"recover(oracle) must return s₁ as a list of {N} whole numbers from −{ETA} to {ETA}, for example [0, -1, 2, ...].")
    if len(raw) != N:
        raise ValueError(f"Your list has {len(raw)} items. s₁ has {N} coefficients, so return a list of {N} whole numbers.")
    for index, value in enumerate(raw):
        if not is_whole(value):
            raise ValueError(f"The item at index {index} of your list is not a whole number.")
    return [int(value) for value in raw]


def read_abort_point(raw):
    if not is_whole(raw) or not 1 <= raw <= N:
        raise ValueError(f"oracle.sign(m) needs one whole number m from 1 to {N}: the number of coefficients that ExpandMask writes before the fault stops it.")
    return int(raw)


def read_polynomial(raw, usage):
    if not isinstance(raw, (list, tuple)) or len(raw) != N:
        raise ValueError(f"{usage} Each polynomial is a list of {N} whole numbers.")
    for index, value in enumerate(raw):
        if not is_whole(value):
            raise ValueError(f"{usage} Item {index} of a polynomial is not a whole number.")
    return [int(value) % Q for value in raw]


def one_argument(arguments):
    """Several arguments arrive as one list, as on the page."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


# ---------------------------------------------------------------------------
# Judging
# ---------------------------------------------------------------------------

def evaluate(answer, secret):
    first_outside = next((i for i, value in enumerate(answer) if not -ETA <= value <= ETA), -1)
    wrong = [i for i in range(N) if (answer[i] - secret[i]) % Q != 0]
    in_range, same_mod_q = first_outside < 0, not wrong
    return Evaluation(in_range, same_mod_q, in_range and same_mod_q, N - len(wrong), first_outside, wrong[0] if wrong else -1)


def explain(result, answer):
    if result.won:
        return "Secret polynomial recovered", f"All {N} coefficients of s₁ are right."
    if not result.in_range:
        value = answer[result.first_outside]
        # Only a number between q/2 and q is a negative number that was not written with its minus sign.
        repair = f" Modulo q, a value above q/2 stands for a negative number: subtract q = {Q} from it." if Q / 2 < value < Q else ""
        return (
            f"A coefficient is outside −{ETA} to {ETA}",
            f"Every coefficient of s₁ is a whole number from −{ETA} to {ETA}, but position {result.first_outside} holds {value}.{repair}",
        )
    return "Not the secret polynomial", f"{result.matching} of {N} coefficients are right. The first wrong one is at position {result.first_wrong}."


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise="loop-abort", secret=None, random=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._secret = list(secret) if secret is not None else draw_secret()
        self._random = random or secrets.token_bytes
        self._signatures = 0
        self._helpers = 0
        self._abort_points = []

    def _count_helper(self):
        self._helpers += 1
        if self._helpers > HELPER_LIMIT:
            raise RuntimeError(f"This game allows at most {HELPER_LIMIT} calls to its public helper oracles.")

    def info(self, *arguments):
        """The public parameters. Free."""
        self._count_helper()
        argument = one_argument(arguments)
        if not (argument is None or (isinstance(argument, (list, tuple)) and not argument)):
            raise ValueError("Call oracle.info() with nothing between the parentheses.")
        return dict(PUBLIC_FACTS)

    def sign(self, *arguments):
        """One signature {"c": ..., "z": ...}; ExpandMask stops after m coefficients. At most 8 per game."""
        self._signatures += 1
        if self._signatures > SIGNATURE_BUDGET:
            raise RuntimeError(
                f"Over budget: this game allows {SIGNATURE_BUDGET} oracle calls, and your program made call number "
                f"{self._signatures} (oracle.sign). The game ends as an error, never a win."
            )
        abort_after = read_abort_point(one_argument(arguments))
        signature = sign_with_loop_abort(self._secret, abort_after, self._random)
        self._abort_points.append(abort_after)
        return {"c": signature.c, "z": signature.z}

    def ring_mul(self, *arguments):
        """a * b in the ring, coefficients from 0 to q - 1. Free."""
        self._count_helper()
        argument = one_argument(arguments)
        if not isinstance(argument, (list, tuple)) or len(argument) != 2:
            raise ValueError(f"{MUL_USAGE} Each polynomial is a list of {N} whole numbers.")
        return ring_mul(read_polynomial(argument[0], MUL_USAGE), read_polynomial(argument[1], MUL_USAGE))

    def ring_inverse(self, *arguments):
        """The inverse of a in the ring, coefficients from 0 to q - 1, or None. Free."""
        self._count_helper()
        return ring_inverse(read_polynomial(one_argument(arguments), INVERSE_USAGE))

    def finish(self, answer):
        answer = read_answer(answer)
        result = evaluate(answer, self._secret)
        title, detail = explain(result, answer)
        record = {
            "exercise": "loop-abort",
            "abort_points": list(self._abort_points),
            "all_in_range": result.in_range,
            "matching_coefficients": result.matching,
            "secret_s1": list(self._secret),
        }
        return Result(result.won, title, detail, record)


def create_game(exercise="loop-abort"):
    return Game(exercise)
