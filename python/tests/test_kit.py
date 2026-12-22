"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "loop-abort.json").read_text(encoding="utf-8"))
SECRET = FIXTURE["secret"]
SOLUTION = ROOT / "solutions" / "loop_abort.py"
STARTER = ROOT / "starters" / "loop_abort.py"
CONTROL_LINE = "ABORT_AFTER = 1  # the fault stops ExpandMask after it has written one coefficient"


def signature(name):
    return next(case for case in FIXTURE["signatures"] if case["name"] == name)


def stream(hex_text):
    """Hand out the bytes of one hex string in order, as the game's random source would."""
    data, position = bytes.fromhex(hex_text), [0]

    def take(length):
        start = position[0]
        position[0] += length
        if position[0] > len(data):
            raise AssertionError("the fixed stream ran out")
        return data[start:position[0]]

    return take


def control_program():
    source = SOLUTION.read_text(encoding="utf-8")
    assert CONTROL_LINE in source
    return source.replace(CONTROL_LINE, "ABORT_AFTER = 256")


def start_source(source, name="loop_abort.py"):
    code = compile(source, name, "exec")
    namespace = {"__name__": "__student__"}
    exec(code, namespace)
    return namespace["recover"]


class FixtureTests(unittest.TestCase):
    def test_parameters_and_published_shake256_digests(self):
        self.assertEqual(FIXTURE["params"], {**{k: v for k, v in oracle.PUBLIC_FACTS.items() if k != "signatures"}, "ell": oracle.ELL})
        for message, digest in FIXTURE["shake256_published"].items():
            self.assertEqual(hashlib.shake_256(message.encode()).hexdigest(32), digest)

    def test_signatures_are_reproduced_including_a_rejected_attempt(self):
        for case in FIXTURE["signatures"]:
            last = case["attempts"][-1]
            self.assertEqual(oracle.sample_in_ball(bytes.fromhex(last["challenge_seed"])), case["c"], case["name"])
            self.assertEqual(oracle.expand_mask(bytes.fromhex(case["rho"]), last["kappa"], case["abort_after"]), case["y"], case["name"])
            released = oracle.sign_with_loop_abort(SECRET, case["abort_after"], stream(case["random_stream"]))
            self.assertEqual((released.c, released.z, released.kappa), (case["c"], case["z"], last["kappa"]), case["name"])
        rejected = signature("first attempt rejected")
        self.assertEqual([attempt["passes"] for attempt in rejected["attempts"]], [False, True])
        self.assertGreaterEqual(rejected["attempts"][0]["z_inf"], oracle.Z_BOUND)

    def test_the_signer_stops_after_64_attempts(self):
        challenges = []

        def counting(length):
            if length == 32:
                challenges.append(length)
            return bytes([len(challenges)]) * length

        with self.assertRaisesRegex(RuntimeError, "The signer threw away every attempt."):
            oracle.sign_with_loop_abort([4_000_000] * 256, 1, counting)
        self.assertEqual(len(challenges), oracle.MAX_ATTEMPTS)
        self.assertEqual(oracle.MAX_ATTEMPTS, 64)

    def test_ring_product_and_inverse_match_elimination(self):
        ring = FIXTURE["ring"]
        self.assertEqual(oracle.ring_inverse(ring["c"]), ring["c_inverse"])
        self.assertEqual(oracle.ring_mul(ring["c_inverse"], ring["z"]), ring["v_equals_c_inverse_times_z"])
        self.assertEqual(oracle.ring_mul(ring["c"], SECRET), ring["c_times_secret"])
        self.assertIsNone(oracle.ring_inverse(ring["not_invertible"]))
        v, w, y0 = ring["v_equals_c_inverse_times_z"], ring["c_inverse"], ring["y0"]
        self.assertEqual([oracle.centered(a - y0 * b) for a, b in zip(v, w)], SECRET)

    def test_the_fault_leaves_a_zero_tail(self):
        for name in ("abort after 1", "abort after 3"):
            case = signature(name)
            m = case["abort_after"]
            self.assertTrue(all(value == 0 for value in case["y"][m:]))
            self.assertTrue(all(value != 0 for value in case["y"][:m]))


class GameTests(unittest.TestCase):
    def test_info_gives_public_values_only_and_every_game_is_new(self):
        game = oracle.Game(secret=SECRET)
        self.assertEqual(game.info(), oracle.PUBLIC_FACTS)
        self.assertEqual(game.info(None), oracle.PUBLIC_FACTS)
        self.assertEqual(oracle.PUBLIC_FACTS["signatures"], 8)
        first, second = oracle.create_game("loop-abort"), oracle.create_game("loop-abort")
        self.assertNotEqual(first._secret, second._secret)
        self.assertTrue(all(-2 <= value <= 2 for value in first._secret))
        one, two = first.sign(1), first.sign(1)
        self.assertNotEqual(one["c"], two["c"])
        names = sorted(name for name in dir(first) if not name.startswith("_") and callable(getattr(first, name)))
        self.assertEqual(names, ["finish", "info", "ring_inverse", "ring_mul", "sign"])

    def test_each_win_condition_matters_on_its_own(self):
        def judged(answer):
            result = oracle.Game(secret=SECRET).finish(answer)
            evaluation = oracle.evaluate(oracle.read_answer(answer), SECRET)
            return result.won, result.title, evaluation.in_range, evaluation.same_mod_q

        self.assertEqual(judged(SECRET), (True, "Secret polynomial recovered", True, True))
        lifted = [value + oracle.Q if i == 7 else value for i, value in enumerate(SECRET)]
        self.assertEqual(judged(lifted), (False, "A coefficient is outside −2 to 2", False, True))
        wrong = [(1 if value == 2 else value + 1) if i == 200 else value for i, value in enumerate(SECRET)]
        self.assertEqual(judged(wrong), (False, "Not the secret polynomial", True, False))
        self.assertEqual(judged([value + 5 for value in SECRET])[2:], (False, False))

    def test_explanations_match_the_page(self):
        unsigned = [value % oracle.Q for value in SECRET]
        first = next(i for i, value in enumerate(unsigned) if value > 2)
        result = oracle.Game(secret=SECRET).finish(unsigned)
        self.assertEqual(
            result.detail,
            f"Every coefficient of s₁ is a whole number from −2 to 2, but position {first} holds {unsigned[first]}. "
            "Modulo q, a value above q/2 stands for a negative number: subtract q = 8380417 from it.",
        )
        # The advice to subtract q appears only for a number between q/2 and q, where it is right.
        for value, advised in ((5, False), (-5, False), (4190208, False), (4190209, True), (oracle.Q - 1, True), (oracle.Q, False)):
            detail = oracle.Game(secret=SECRET).finish([value] * 256).detail
            self.assertIn(f"position 0 holds {value}.", detail)
            self.assertEqual("subtract q = 8380417" in detail, advised, value)
        zeros = oracle.Game(secret=SECRET).finish([0] * 256)
        matching = SECRET.count(0)
        self.assertEqual(zeros.detail, f"{matching} of 256 coefficients are right. The first wrong one is at position {SECRET.index(next(v for v in SECRET if v))}.")
        self.assertEqual(oracle.Game(secret=SECRET).finish(tuple(SECRET)).detail, "All 256 coefficients of s₁ are right.")

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        for wrong, words in (
            (bytes(256), "Bytes cannot hold negative numbers"),
            (7, "must return s₁ as a list of 256 whole numbers"),
            ({"s1": SECRET}, "must return s₁ as a list of 256 whole numbers"),
            (SECRET[1:], "Your list has 255 items"),
            ([0.5] + SECRET[1:], "The item at index 0 of your list is not a whole number."),
            ([True] + SECRET[1:], "The item at index 0 of your list is not a whole number."),
            ([2.0**53] + SECRET[1:], "The item at index 0 of your list is not a whole number."),
        ):
            with self.assertRaisesRegex((TypeError, ValueError), words):
                oracle.Game(secret=SECRET).finish(wrong)
        self.assertTrue(oracle.Game(secret=SECRET).finish([float(value) for value in SECRET]).won)

        for m in (0, 257, -1, 1.5, True, "1", [1], [], None):
            with self.assertRaisesRegex(ValueError, "whole number m from 1 to 256"):
                oracle.Game(secret=SECRET).sign(m)
        with self.assertRaisesRegex(ValueError, "whole number m from 1 to 256"):
            oracle.Game(secret=SECRET).sign(1, 2)
        self.assertEqual(oracle.Game(secret=SECRET).sign(1.0)["c"].count(0), 256 - oracle.TAU)
        with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
            oracle.Game(secret=SECRET).info("please")
        with self.assertRaisesRegex(ValueError, r"Call oracle.ring_mul\(a, b\) with two polynomials. Each polynomial is a list of 256"):
            oracle.Game(secret=SECRET).ring_mul(SECRET)
        with self.assertRaisesRegex(ValueError, "with two polynomials"):
            oracle.Game(secret=SECRET).ring_mul(SECRET, SECRET, SECRET)
        with self.assertRaisesRegex(ValueError, "Item 3 of a polynomial is not a whole number."):
            oracle.Game(secret=SECRET).ring_mul(SECRET, [0.5 if i == 3 else v for i, v in enumerate(SECRET)])
        with self.assertRaisesRegex(ValueError, r"Call oracle.ring_inverse\(a\) with one polynomial."):
            oracle.Game(secret=SECRET).ring_inverse(SECRET, SECRET)
        self.assertEqual(oracle.Game(secret=SECRET).ring_mul([SECRET, SECRET]), oracle.Game(secret=SECRET).ring_mul(SECRET, SECRET))

        busy = oracle.Game(secret=SECRET)
        for _ in range(oracle.SIGNATURE_BUDGET):
            busy.sign(256)
        with self.assertRaisesRegex(RuntimeError, "allows 8 oracle calls"):
            busy.sign(1)
        chatty = oracle.Game(secret=SECRET)
        for _ in range(oracle.HELPER_LIMIT):
            chatty.info()
        with self.assertRaisesRegex(RuntimeError, "at most 64 calls to its public helper"):
            chatty.ring_inverse(FIXTURE["ring"]["c"])

    def test_the_record_lists_the_abort_points(self):
        game = oracle.Game(secret=SECRET)
        game.sign(3)
        game.sign(1)
        self.assertEqual(game.finish(SECRET).record, {
            "exercise": "loop-abort", "abort_points": [3, 1], "all_in_range": True,
            "matching_coefficients": 256, "secret_s1": SECRET,
        })


class ProgramTests(unittest.TestCase):
    def test_solution_wins_fresh_games_and_the_starter_and_control_do_not(self):
        start = run_game.load_program(SOLUTION)
        for _ in range(3):
            self.assertTrue(run_game.play(start(), "loop-abort").won)
        for source in (STARTER.read_text(encoding="utf-8"), control_program()):
            with contextlib.redirect_stdout(io.StringIO()):  # the starter prints what it received
                result = run_game.play(start_source(source), "loop-abort")
            self.assertEqual((result.won, result.title), (False, "Not the secret polynomial"))

    def test_the_oracle_ends_the_game_on_the_first_broken_rule(self):
        def greedy(oracle_view):
            for _ in range(9):
                try:
                    oracle_view.sign(1)
                except RuntimeError:
                    pass
            return SECRET

        with self.assertRaisesRegex(RuntimeError, "allows 8 oracle calls"):
            run_game.play(greedy, "loop-abort")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for path, line in ((SOLUTION, "loop-abort: 2/2 wins"), (STARTER, "loop-abort: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
