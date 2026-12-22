Q = 8380417
N = 256
ABORT_AFTER = 1  # the fault stops ExpandMask after it has written one coefficient


def centered(x):
    """x modulo q, written as a number from -(q-1)/2 to (q-1)/2."""
    x %= Q
    return x - Q if x > Q // 2 else x


def recover(oracle) -> list[int]:
    # z = y + c*s1. After the fault, y = (y0, 0, 0, ..., 0): only y0 is unknown.
    w = None
    while w is None:  # almost every c has an inverse; if not, ask for another signature
        signature = oracle.sign(ABORT_AFTER)
        c, z = signature["c"], signature["z"]
        w = oracle.ring_inverse(c)

    # Multiply by w = c^-1:  v = w*z = w*y + s1 = y0*w + s1.
    v = oracle.ring_mul(w, z)

    # At one position j:  s1[j] = v[j] - y0*w[j]  (mod q), and s1[j] is from -2 to 2.
    # So y0 is one of five numbers. Only the right one makes all 256 coefficients small.
    j = next(i for i in range(N) if w[i] != 0)
    for guess in range(-2, 3):
        y0 = (v[j] - guess) * pow(w[j], -1, Q) % Q
        s1 = [centered(v[i] - y0 * w[i]) for i in range(N)]
        if all(-2 <= value <= 2 for value in s1):
            return s1
    return [0] * N  # no guess fitted: y had more than one unknown number
