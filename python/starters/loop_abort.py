Q = 8380417  # every coefficient in the ring is a number modulo q
N = 256      # coefficients in one polynomial


def centered(x):
    """x modulo q, written as a number from -(q-1)/2 to (q-1)/2."""
    x %= Q
    return x - Q if x > Q // 2 else x


def recover(oracle) -> list[int]:
    print(oracle.info())

    # One signature with m = 256: the loop writes all 256 coefficients of y, so there is no fault.
    signature = oracle.sign(256)
    c, z = signature["c"], signature["z"]
    print("c, first 8 coefficients:", c[:8])
    print("z, first 8 coefficients:", z[:8])

    # oracle.ring_inverse(c) returns c^-1, and oracle.ring_mul(a, b) returns a*b.
    # TODO: choose where the loop stops (m in oracle.sign(m)) and find s1.
    # Use z = y + c*s1, and that every coefficient of s1 is from -2 to 2.
    # Return all 256 coefficients of s1 as a list of whole numbers from -2 to 2.
    return [0] * N
