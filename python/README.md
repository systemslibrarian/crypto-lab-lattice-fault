# Lattice Fault Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-lattice-fault/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/loop_abort.py` and read it. It asks for one signature without a fault and prints
   part of what it received.
2. Run it. It returns 256 zeros, so it wins no games yet.

   ```sh
   python3 run_game.py starters/loop_abort.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

A signing device holds a secret polynomial s₁: 256 coefficients, each a whole number from −2 to 2.
It signs as ML-DSA-44 does for one polynomial, in the ring of polynomials modulo q = 8,380,417 and
x²⁵⁶ + 1:

    z = y + c·s₁

The mask y is a secret random polynomial that hides c·s₁. The challenge c is public. It has 39
coefficients equal to 1 or −1, and the others are 0. ExpandMask writes the 256 coefficients of y one
at a time into a buffer that starts at zero. Each one is from −131,071 to 131,072. When you call
`oracle.sign(m)`, a fault stops this loop after m coefficients, so positions m to 255 of y keep their
zeros. The device signs anyway and gives you c and z. It never gives you y.

The challenge c has an inverse c⁻¹ in almost every signature. Multiplying z by c⁻¹ gives
c⁻¹·z = c⁻¹·y + s₁, the relation shown in Attack 4 on the page.

| Call | What you get |
| --- | --- |
| `oracle.sign(m)` | `{"c": [...], "z": [...]}`, two lists of 256 whole numbers; m is from 1 to 256 |
| `oracle.ring_inverse(a)` | the inverse of a in the ring: 256 numbers from 0 to q − 1, or `None` when a has no inverse |
| `oracle.ring_mul(a, b)` | a·b in the ring: 256 numbers from 0 to q − 1 |
| `oracle.info()` | a dictionary with the public parameters `q`, `n`, `eta`, `tau`, `gamma1`, `beta`, `z_bound` and `signatures` |

`recover(oracle)` must return s₁ as a list of 256 whole numbers from −2 to 2, from coefficient 0 to
coefficient 255. Write a negative coefficient as a negative number, for example −1 and not q − 1. You
win a game when every number is from −2 to 2 and equals the coefficient of s₁ at the same position,
modulo q.

Each game draws a new s₁. You may ask for up to 8 signatures per game, each with its own m. The other
three calls are free, up to 64 calls together. Like a real signer, the device throws away a
signature when a coefficient of z has absolute value 130,994 (γ₁ − β) or more, and signs again.

An exception, a wrong return type or a broken limit stops the run as an error. It is never counted as
a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the signing device, the fault, the ring arithmetic and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The device here is a classroom model of one polynomial, with the fault made in software. It says
nothing about any real ML-DSA product.
