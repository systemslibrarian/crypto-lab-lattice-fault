# crypto-lab-lattice-fault

## What It Is

This browser demo explains implementation attacks against ML-KEM and ML-DSA, the post-quantum asymmetric primitives used for key encapsulation and digital signatures. It shows how power leakage, timing variation, rejection-sampling faults, and a loop-abort fault on nonce generation can expose secret-dependent behavior on hardware even when the underlying math remains secure. It opens with a collapsible **"Zero to lattice in 60 seconds"** on-ramp (what a lattice is, why the secret lives in a polynomial coefficient, and how the NTT breaks multiplication into 128 quadratic products for ML-KEM and 256 scalar products for ML-DSA) plus a 30-second "simplest possible leak" warm-up, so a newcomer has a mental model of the object under attack before the math starts. Each exhibit then opens with a plain-language primer for the load-bearing terms (NTT, butterfly, Hamming weight, side-channel) and an "attacker story", and the four attacks are laid out as an ordered tour (power → fault → timing → loop-abort fault) with progressive disclosure so complexity layers instead of dumping. In Attack 1 the power trace is drawn with the noise-free Hamming-weight signal overlaid, and hovering a sample lights up the exact butterfly card whose Hamming weight produced it. The overlay shows how the simulator builds its synthetic signal from the Hamming weight of each toy intermediate’s unsigned magnitude. It provides no hardware measurement of how power varies with those values. The demo is simulated and educational, and it does not claim a mathematical break of either standard.

After the four attacks, a **Challenge** panel lets students write the loop-abort attack themselves in Python: the program chooses where the fault stops ExpandMask, receives the faulty signature, and must return the secret polynomial s₁. The page measures how many fresh games the program wins.

## When to Use It

- Teaching post-quantum implementation risk. It connects concrete ML-KEM and ML-DSA operations to the side-channel and fault surfaces engineers must still defend.
- Explaining why constant-time and masking countermeasures matter. It lets learners compare leaky and hardened behavior in the same browser session.
- Comparing access assumptions. Power measurements and physical faults can require device access. KyberSlash also reports measuring decapsulation response times from a separate device over a serial link ([§6.2.2](https://kyberslash.cr.yp.to/kyberslash-20250115.pdf)). The result depends on the target build and measurement conditions.
- Do NOT use it for validating a production device. The traces, recoveries, and timing gaps are simplified browser simulations rather than certified lab measurements.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-lattice-fault](https://systemslibrarian.github.io/crypto-lab-lattice-fault/)**

In the demo, you can generate simulated power traces, explore the toy coefficient-correlation exhibit, compare normal and faulted signing behavior, and change the modeled ExpandMask abort point. In Exhibit 1, the starting input and planted coefficient feed an eight-value classroom calculation. The trace chart shows five simulations with different input values. The dashed noise-free signal and the sample readout describe only the first trace. The correlation charts report sample correlations for one coefficient rather than a complete key. Changing the setup clears earlier trace and correlation evidence.

The fixed rejection batch evaluates 300 toy signing attempts. The checked series contains candidates that meet the modeled z bound. The unchecked series can include candidates that would fail that bound. [FIPS 204 Algorithm 7](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=35) retries in the complete signing procedure until all its checks pass.

## What Can Go Wrong

- **NTT arithmetic can leak through power.** Primas, Pessl and Mangard report a single-trace result against their evaluated masked lattice-encryption implementation. Exhibit 1 illustrates correlation across separately generated synthetic traces. It neither runs ML-KEM decapsulation nor measures hardware power.
- **Power leakage during ML-KEM key generation** is a separate case: [Jahandideh, ePrint 2026/2137 (September 22, 2026)](https://eprint.iacr.org/2026/2137) reports a single power trace on optimized `pqm4`/ARM Cortex-M4, combining CBD sign and NTT magnitude leakage to reduce an *estimated* ML-KEM-768 lattice-attack cost. Exhibit 1 instead models power leakage during decapsulation and does not reproduce those measurements.
- **A key-generation fault can persist into decapsulation:** [Kumar et al., *Keyber*, ePrint 2026/2766 (November 4, 2026)](https://eprint.iacr.org/2026/2766) is a preprint reporting full ML-KEM-512 secret-key recovery on ARM Cortex-M4 after one physical overclock fault during key generation, followed by decapsulation queries against the faulty key. The paper also analyzes other parameter sets, but its end-to-end hardware demonstration is for ML-KEM-512. This requires physical fault access and an oracle, not a public-key-only mathematical break. Exhibit 1 models decapsulation power leakage; the browser does not inject or reproduce this fault. Harden key generation as well as decapsulation.
- **Faults in rejection sampling** during ML-DSA signing can leak signing-key information (Exhibit 2).
- **Fault countermeasures depend on the skipped check:** [Meng, ePrint 2026/2567](https://eprint.iacr.org/2026/2567) (preprint; received 20 October, published 21 October 2026) reports implementation experiments where sign-then-verify catches the z-bound-check bypass but misses a second-check skip in the reference implementation. Complementary internal checks and final verification cover the evaluated paths, not all possible faults. Exhibit 2 models the z bound coefficient by coefficient and compares the estimate with one toy s₁ polynomial. Starting a new normal run clears the prior faulted log and estimate. Only one signing or estimate action runs at a time. The real signing key and the evaluated protections have a wider scope. Overhead depends on the implementation; the table does not assign a universal percentage. This is not a mathematical break of ML-DSA.
- **Leakage-assisted ML-DSA cryptanalysis** also has a separate research line: [ElGhamrawy et al., ePrint 2026/2091 (September 22, 2026)](https://eprint.iacr.org/2026/2091) study ILWE with leaked signing information under a noise-free attack model. This is neither Exhibit 2's fault nor evidence of a break without leakage; its signature-count estimates are not the exhibit's simulated results.
- **Timing model and measurements.** Exhibit 3 plots modeled division steps. The fixed-step control assigns three operations to every operand, so its modeled count is flat by construction. Each run updates the histogram and the report compares the class means. These steps describe the model; the chart does not measure CPU cycles. Quoting the overhead of a compiled countermeasure requires measurements of both builds on a named device. [Worked classroom example](https://crypto-lab.systemslibrarian.dev/learn/student-corrections/#lattice-fault)
- **Ordinary signing retries are not fault-injection cost:** [Kwiatkowski, ePrint 2026/2456](https://eprint.iacr.org/2026/2456) (preprint; received 12 October, approved 14 October 2026) gives about **4.36** iterations for ordinary ML-DSA-44 signing, accounting for all four rejection checks. [NIST lists potential FIPS 204 updates](https://csrc.nist.gov/pubs/fips/204/final), not a new final edition. This corrects a performance estimate, not the scheme's security. It does not establish injections per usable faulty signature: fault success and the faulted signer's acceptance require separate analysis. Exhibit 4 checks only the z bound, not all conditions of a complete signer.

- **A loop-abort fault on nonce generation** can interrupt coefficient generation. FIPS 204 Table 1 and Algorithm 34 give four mask polynomials of 256 coefficients each for ML-DSA-44. Exhibit 4 models a single polynomial in a zero-initialized buffer. Only its sampled prefix can contain nonzero coefficients. The attacker never learns `y`: because `c⁻¹z − s₁ ≡ c⁻¹y` is now a combination of only `m` ring elements, the reduced model uses a faulty signature as input to lattice reduction and checks its estimate against the classroom’s single `s₁` polynomial. Even an exact match identifies only that simulated polynomial. The exhibit runs a real LLL over the real ML-DSA-44 ring and discloses on screen which parts are executed and which are modelled. Note that this is *not* about the per-signature randomness `rnd`: `y` is expanded from `ρ″ = H(K ‖ rnd ‖ μ)` using SHAKE256 to produce a 64-byte nonce seed. Even when the optional deterministic variant supplies 32 zero bytes for `rnd`, the private seed `K` is still part of the derivation. FIPS 204 §3.4 cautions that side-channel and fault defenses can be harder to implement with deterministic signing.
- **Loop-abort defenses depend on the fault model.** The zero-suffix check addresses the modeled zero-tail fault. Firmware also needs evidence that nonce expansion completed and that the protections hold on the target.
- **Constant-time coding and masking are separate from mathematical security** — a FIPS-correct implementation can still leak physically without them.

## HIT research update — 13 November 2026

[Nie et al., *HIT: Single-Pass Inference for Single-Trace NTT Side-Channel Attacks*,
ePrint 2026/2865](https://eprint.iacr.org/2026/2865) (11 November 2026; **preprint**,
§§2.1–2.3 and 4) reports physical Cortex-M4 experiments targeting secret forward
NTT inputs during ML-KEM key generation and ML-DSA signing. One target attack
trace follows 20–80 profiling traces from a controlled device. “Single-trace”
does not mean no prior profiling or physical access.

The visible [Attack 1 research note](https://systemslibrarian.github.io/crypto-lab-lattice-fault/#hit-research-note)
distinguishes polynomial recovery, secret-vector recovery and complete
key-recovery/forgery demonstrations. Results for selected implementations do
not establish a mathematical break of either standard or coverage of every
device and parameter set. The browser's decapsulation leakage simulation does
not collect hardware traces or implement HIT. This addition changes teaching
context and sources, not the simulated attack engine.

## Real-World Usage

- Side-channel and fault resistance is a certification concern for **smartcards, secure elements, and HSMs** (Common Criteria, FIPS 140-3).
- **Embedded and IoT PQC deployments** on ARM Cortex-M/A class parts are the exact targets the cited attacks use.
- **Platform-trust and secure-boot modules** adopting ML-KEM/ML-DSA need protections chosen and tested for their device, implementation, and exposure.
- The exhibits illustrate implementation risks studied at CHES 2017 and SAC 2016, in ePrint 2025/195, and in the KyberSlash paper. Each exhibit uses a simplified classroom model.

## How to Run Locally

You need Node.js 24 (24.15 or later) or Node.js 22 (22.22.2 or later). The interface tests do not start on Node 20.

```bash
git clone https://github.com/systemslibrarian/crypto-lab-lattice-fault
cd crypto-lab-lattice-fault
npm install
npm run dev
```

## Challenge: Recover s₁ After a Loop-Abort Fault

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-lattice-fault/#challenge) lets
students write and run Python in the page. It has one exercise, at advanced level, built on the
model of Attack 4: one ML-DSA-44 polynomial, z = y + c·s₁ in the ring modulo q = 8,380,417 and
x²⁵⁶ + 1.

| The program calls | It receives |
| --- | --- |
| `oracle.sign(m)`, m from 1 to 256, up to 8 times per game | `{"c": ..., "z": ...}`: a signature made while a fault stops ExpandMask after m coefficients |
| `oracle.ring_inverse(a)` and `oracle.ring_mul(a, b)`, free | the inverse and the product in the ring, computed by this lab's own NTT code |
| `oracle.info()`, free | the public parameters: `q`, `n`, `eta`, `tau`, `gamma1`, `beta`, `z_bound` and `signatures` |

`recover(oracle)` must return s₁ as a list of 256 whole numbers from −2 to 2. Every game draws a
new s₁, and every signature a new mask and a new challenge. Like a real signer, the device throws
z away and signs again when a coefficient of z has absolute value 130,994 (γ₁ − β) or more. A game
is won only when both of these are true:

1. Every returned number is from −2 to 2.
2. Every returned number equals the coefficient of s₁ at the same position, modulo q.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval.
The worked solution asks for a fault at m = 1, so y has one unknown number y₀. It multiplies z by
c⁻¹ and tries the five values of s₁ at one position, which gives five candidates for y₀; only the
right one makes every coefficient small. It wins every game. The starter (m = 256 and 256 zeros)
wins none, and neither does the same solution with m = 256, because then y has 256 unknown numbers.
A program that guesses wins with probability 5⁻²⁵⁶. An exception, a wrong return type, a broken
limit or a timeout stops the run as an error and is never counted as a win. The result is about
this lab's one-polynomial model with a fault made in software, not about a real ML-DSA device.

The signer uses the same ExpandMask, SampleInBall and ring code as Attack 4, in `src/loopabort.ts`.
The rules of the game are in `src/challenge/loop-abort.ts`. Python runs in the browser with Pyodide,
which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `lattice-fault-python-kit.zip`, which plays the same game on
your own computer. It needs Python 3.10 or newer and nothing else. Run only your own or trusted
Python files. The native runner executes them with your local account’s permissions. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## Build & Verify

```bash
npm test                          # Python kit tests, then the unit tests
npm run build                     # type check and production build
npm run test:a11y                 # browser, claims and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **83 unit tests**, 10 of them for the Challenge.
- **20 tests for the Python kit**, which has its own separate Python version of the signer and
  the ring arithmetic.
- **45 browser tests**. They run real Python in the page, and the accessibility gate checks
  the panel after a finished run and after an error.
- **54 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/loop-abort.json` holds the signatures, the ring inverse and the products that the
page and the kit must both reproduce. They were computed with dilithium-py 1.5.1, a published
FIPS 204 implementation, and with exact schoolbook arithmetic, not with this lab's code.

## What the Exhibits Mirror

The standards themselves — [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) and
[FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), both finalized in 2024 — are not under
attack here. The table identifies the research behind each classroom model. The browser uses
simplified simulations: its power traces are synthetic, and its timing chart compares
modeled operation counts on planted operand classes. These exercises illustrate selected
implementation-risk mechanisms from the papers.

| Exhibit | Real-world basis |
| --- | --- |
| 1 — NTT power analysis | Primas, Pessl & Mangard, *Single-Trace Side-Channel Attacks on Masked Lattice-Based Encryption*, CHES 2017 — [ePrint 2017/594](https://eprint.iacr.org/2017/594) |
| 2 — Rejection-sampling fault | Azevedo-Oliveira, Calle Viera, Cogliati & Goubin, *Finding a polytope: A practical fault attack against Dilithium*, 2025 — [ePrint 2025/195](https://eprint.iacr.org/2025/195) |
| 3 — KyberSlash timing | Bernstein et al., *KyberSlash: Exploiting secret-dependent division timings in Kyber implementations*, TCHES 2025, pp. 209–234 — [journal DOI](https://doi.org/10.46586/tches.v2025.i2.209-234) |
| 4 — Loop-abort fault on the nonce | Espitau, Fouque, Gérard & Tibouchi, *Loop-Abort Faults on Lattice-Based Fiat–Shamir and Hash-and-Sign Signatures*, SAC 2016 — [ePrint 2016/449](https://eprint.iacr.org/2016/449) |
| Challenge — write the loop-abort attack in Python | the fault from the same paper, on one ML-DSA-44 polynomial in this lab's signing model. The worked solution stops the loop after one coefficient and tries five guesses, so it needs no lattice reduction — [doi:10.1007/978-3-319-69453-5_8](https://doi.org/10.1007/978-3-319-69453-5_8) |

The numbers shown in-browser (recovered keys, recovery rates, timing gaps) are produced by the actual
simulation code, which is exercised by the test suite in `tests/` on every CI run. The browser suite in
`e2e/claims.spec.ts` goes further: it drives the real page and re-derives each headline verdict from the
numbers the page itself printed — the CPA winner against the secret on the slider, the accepted/rejected
z-values against the FIPS 204 bound, the recovery rate against its own coefficient count, and the
loop-abort recovery against the planted key — so a verdict that stops matching its own evidence fails CI.

```bash
npm test          # the Python kit tests, then the Vitest suite: simulation logic + UI integration
npm run build     # type-check (tsc) + production build
npm run test:a11y # browser gate (Playwright): on-screen claims + WCAG A/AA scan
```

No environment variables are required.

## Secret-key unpacking leakage research

Linus Backlund and Elena Dubrova, *Non-profiled Single-Trace ML-DSA Secret Key Recovery by Horizontal Distribution Analysis*, [ePrint 2026/2643](https://eprint.iacr.org/2026/2643), sections 4–5 and 7–8, evaluates optimized pqm4 ML-DSA-65 on Cortex-M4. The target is unprotected secret-key unpacking, not the NTT or a nonce-unpacking fault. No profiling clone is needed, but physical power traces from a modified low-noise, 6 MHz target are required.

The October 2026 preprint evaluates 1,000 different-key traces. Its reported 99% recovery at a 2^70 Z_q-operation budget combines empirical classification with estimated enumeration cost; it does not establish that the full computation was executed. This browser simulation does not reproduce the hardware attack or validate proposed masking/shuffling countermeasures.

## Shuffling research update — 28 October 2026

Schupp et al., [Unshuffling Fisher-Yates, ePrint 2026/2658](https://eprint.iacr.org/2026/2658) (received 27 October, approved 28 October 2026), is a preprint reporting a physical power side-channel attack. Leakage from Fisher-Yates permutation generation reveals the shuffled execution order; combining it with shuffled ML-DSA-44 NTT leakage recovers the secret polynomial s1, directly or with remaining coefficients enumerated. A single trace concerns an individual shuffle; the full polynomial-recovery experiment uses multiple measurements. Protect permutation generation as well as the shuffled operations. This is not a mathematical break of ML-DSA.

The countermeasure summary qualifies the shuffling recommendation. This browser simulation does not capture physical traces or reproduce the hardware attack.

## Citation and NTT review — 15 November 2026

Attack 2 glitches away the rejection check, but its real-world basis cited [ePrint 2025/214](https://eprint.iacr.org/2025/214) under the invented title *Key Recovery of CRYSTALS-Dilithium via rejection-sampling side channels*. That paper is Zhou, Wang, Sun and Yu, *Rejected Signatures' Challenges Pose New Challenges: Key Recovery of CRYSTALS-Dilithium via Side-Channel Attacks*, published as IACR TCHES 2025(4):817–847 ([doi:10.46586/tches.v2025.i4.817-847](https://doi.org/10.46586/tches.v2025.i4.817-847), 5 September 2025 — the venue was dropped on 15 November 2026 as unverified and is restored here having resolved that DOI), and it is a **power side-channel** on rejected signatures — single-trace leakage from NTT and response generation, demonstrated on real power consumption from an ARM Cortex-M4. It contains no fault. The matching fault paper is Azevedo-Oliveira, Calle Viera, Cogliati and Goubin, *Finding a polytope: A practical fault attack against Dilithium*, [ePrint 2025/195](https://eprint.iacr.org/2025/195), whose abstract reports that "by physically preventing one of the rejection sampling tests from happening, we obtain two fault attacks against Dilithium" and that an adversary with enough rejected signatures recovers the secret key "in less than half an hour on a desktop computer". Attack 2 and the README table now cite 2025/195; 2025/214 keeps a Further-reading entry under its real title, described as leakage rather than a fault. The unverifiable "IACR TCHES 2025" venue line is gone, including from the Real-World Usage list of reconstructed attacks.

The shared lattice explainer also described the NTT as 256 evaluation points for ML-KEM as well as ML-DSA. Only ML-DSA splits that far: FIPS 204 §2.5 defines `NTT(w) = (w(ζ₀), …, w(ζ₂₅₅))`, since ζ = 1753 is a 512th root of unity modulo q = 8 380 417. ML-KEM has no primitive 512th root of unity modulo q = 3329, so per FIPS 203 §4.3 "the polynomial X^256 + 1 factors into 128 polynomials of degree 2 modulo q", R_q is isomorphic to a direct sum of 128 quadratic extensions, and NTT form is a vector of 128 degree-one residues whose pointwise product multiplies two linear polynomials modulo a quadratic. The paragraph now says both.

The diagram works a public example of [FIPS 203 §4.3.1, Algorithms 11–12](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=36). The first factor is `X² − 17`, so `(1 + 2X)(3 + 4X)` reduces to `139 + 10X` modulo that factor and 3329. The same multiplication rule applies independently to each of the 128 pairs, using its own factor.

`tests/ui.test.ts` gates the prose and diagram against the mounted DOM.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Single-trace power analysis of the NTT.** Robert Primas, Peter Pessl and Stefan Mangard. Single-Trace Side-Channel Attacks on Masked Lattice-Based Encryption. Cryptographic Hardware and Embedded Systems – CHES 2017, pp. 513–533, 2017. [doi:10.1007/978-3-319-66787-4_25](https://doi.org/10.1007/978-3-319-66787-4_25). Attacks a masked implementation of lattice-based encryption through side-channel leakage of its number theoretic transform in a single trace; it is the real-world basis of Attack 1, whose power traces are simulated.
- **Rejection-sampling fault attack on Dilithium.** Paco Azevedo-Oliveira, Andersson Calle Viera, Benoît Cogliati and Louis Goubin. Finding a Polytope: A Practical Fault Attack Against Dilithium. Public-Key Cryptography – PKC 2025, LNCS 15674, pp. 259–283, 2025. [doi:10.1007/978-3-031-91820-9_9](https://doi.org/10.1007/978-3-031-91820-9_9). A fault attack on Dilithium, the scheme standardized as ML-DSA, that targets its rejection sampling to recover the key; it is the real-world basis of Attack 2, whose averaging over unchecked signatures is a simpler analogy rather than the paper's method.
- **KyberSlash timing attack.** Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Anupam Chattopadhyay, Tee Kiah Chia, Matthias J. Kannwischer, Franziskus Kiefer, Thales B. Paiva, Prasanna Ravi and Goutam Tamvada. KyberSlash: Exploiting secret-dependent division timings in Kyber implementations. IACR Transactions on Cryptographic Hardware and Embedded Systems, 2025(2), pp. 209–234, 2025. [doi:10.46586/tches.v2025.i2.209-234](https://doi.org/10.46586/tches.v2025.i2.209-234). Presents two timing vulnerabilities from secret-dependent divisions in Kyber implementations, the reference code among them, and recovers secret keys on a Raspberry Pi 2 and an Arm Cortex-M4; Attack 3 models these divisions as step counts.
- **Original loop-abort fault attack.** Thomas Espitau, Pierre-Alain Fouque, Benoît Gérard and Mehdi Tibouchi. Loop-Abort Faults on Lattice-Based Fiat–Shamir and Hash-and-Sign Signatures. Selected Areas in Cryptography – SAC 2016, pp. 140–158, 2017. [doi:10.1007/978-3-319-69453-5_8](https://doi.org/10.1007/978-3-319-69453-5_8). Recovers the signing key of Fiat–Shamir lattice-based signatures with a fault that ends the loop sampling the mask y early, so its remaining coefficients stay zero; it is the fault of Attack 4 and of the Challenge.
- **Loop-abort attack past its countermeasures.** Vincent Quentin Ulitzsch, Soundes Marzougui, Alexis Bagia, Mehdi Tibouchi and Jean-Pierre Seifert. Loop Aborts Strike Back: Defeating Fault Countermeasures in Lattice Signatures with ILP. IACR Transactions on Cryptographic Hardware and Embedded Systems, 2023(4), pp. 367–392, 2023. [doi:10.46586/tches.v2023.i4.367-392](https://doi.org/10.46586/tches.v2023.i4.367-392). Shows that the countermeasures proposed with the loop-abort attack, sampling y in shuffled order or making sure it is not of low degree, are insufficient, and recovers an equivalent key from 5 faulted signatures of a shuffled Dilithium reference implementation on an Arm Cortex-M4; read it with the countermeasure note of Attack 4, which says that neither check proves that nonce expansion completed.
- **ML-KEM specification.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). The defining KEM algorithm and encoding standard.
- **ML-DSA specification.** National Institute of Standards and Technology (US). Module-lattice-based digital signature standard. 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204). The defining signature algorithm and encoding standard.
- **SHA-3 and SHAKE component functions.** National Institute of Standards and Technology (US). SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions. FIPS 202, 2015. [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202). The hash and extendable-output function standard used by these constructions.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [KyberSlash](https://systemslibrarian.github.io/crypto-lab-kyberslash/)
- [Ciphertext Mirror](https://systemslibrarian.github.io/crypto-lab-ciphertext-mirror/)
- [Dilithium Reject](https://systemslibrarian.github.io/crypto-lab-dilithium-reject/)
- [HQC Timing](https://systemslibrarian.github.io/crypto-lab-hqc-timing/)
- [Broken Trust](https://systemslibrarian.github.io/crypto-lab-broken-trust/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
