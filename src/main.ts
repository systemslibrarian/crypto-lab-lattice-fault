import './styles.css';
import {
  EXECUTABLE_ABORT_LIMIT,
  ML_DSA_44,
  expandMaskPoly,
  requiredEmbeddingDimension,
  runLoopAbortAttack,
} from './loopabort';
import {
  ML_DSA_PARAMS,
  recoverFromFaultySignatures,
  signWithFaultedRejection,
  signWithRejection,
} from './rejection';
import {
  Q,
  correlationPowerAnalysis,
  cpaCorrelationGrowth,
  hammingWeightCurve,
  leakageStages,
  simulatePowerTrace,
} from './ntt';
import { randomIntInclusive } from './random';
import { mountLatticeFaultChallenge } from './student-challenge';
import { runClusterExperiment, type ClusterExperiment } from './timing';
import type { TimingWorkerRequest } from './timing.worker';

const app = document.querySelector<HTMLDivElement>('#app');

if (!app) {
  throw new Error('App root not found');
}

/** The exhibits in page order, for the strip under the hero. The Challenge is last. */
const EXHIBITS: readonly { id: string; title: string }[] = [
  { id: 'attack-1', title: 'Power analysis' },
  { id: 'attack-2', title: 'Fault injection' },
  { id: 'attack-3', title: 'Timing (KyberSlash)' },
  { id: 'attack-4', title: 'Loop-abort fault' },
  { id: 'attack-5', title: 'Countermeasure summary' },
  { id: 'challenge', title: 'Challenge' },
];

app.innerHTML = `
  <main class="app-shell" id="lesson-content" tabindex="-1">
    <header class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">Lattice Fault Lab</h1>
        <p class="cl-hero-sub">Implementation attacks · ML-KEM · ML-DSA</p>
        <p class="cl-hero-desc">
          Uses classroom models of power leakage, timing and faults to explain implementation risks for
          ML-KEM and ML-DSA.
        </p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">
          A scheme can be believed secure on paper while an implementation still leaks. Assess
          power, faults and observable response times for the device and build you deploy.
        </p>
      </aside>
      <button id="theme-toggle" class="theme-toggle" style="position: absolute; top: 0; right: 0" aria-label="Switch to light mode">🌙</button>
    </header>
    <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>

    <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        ${EXHIBITS.map(({ id, title }, i) => `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${title}</a></li>`).join('\n        ')}
      </ol>
    </nav>
    <p class="tour-lede">
      The power and timing examples observe side channels during a computation. The two fault
      examples change the computation. Follow the four demonstrations in order, then compare
      their defenses in the countermeasure summary.
    </p>

    <section class="sim-warning" role="note">
      ⚠ SIMULATED — the browser models device behavior in software. Measuring power or injecting a
      physical fault can require access to the device. Timing can be measured from outside the device
      when its response-time differences remain observable. Each exhibit identifies the operations
      it computes and the effects it simulates. These are attacks on implementations.
    </section>

    <details class="lattice-primer panel" id="lattice-primer" open>
      <summary>
        <span class="lp-kicker">START HERE · 60-SECOND ON-RAMP</span>
        <span class="lp-title">Zero to lattice: what is being attacked?</span>
        <span class="lp-hint">New to post-quantum crypto? Read this first. Already fluent? Collapse it.</span>
      </summary>
      <div class="lp-body">
        <div class="lp-prose">
          <p>
            Quantum computers already exist. Even a fault-tolerant machine can be too small or slow
            for Q-Day, when a quantum computer could break a system like RSA at real key sizes. ML-KEM and ML-DSA run on ordinary
            computers and aim to stay secure even then.
          </p>
          <p>
            A <strong>lattice</strong> is a grid of points you get by adding integer multiples of fixed
            basis vectors. A negative multiple is a step in the opposite direction. ML-KEM combines
            short secret polynomials with a public matrix and adds
            small error polynomials. Its security relies on the hardness of the resulting Module-LWE
            problem. These exhibits describe how an implementation can expose information about
            the secret through its physical behavior.
          </p>
          <p>
            In practice ML-KEM and ML-DSA don't store the key as raw grid vectors — they store
            <strong>polynomials</strong> (256 coefficients modulo a prime q — q = 3329 for ML-KEM,
            q = 8&nbsp;380&nbsp;417 for ML-DSA). A direct schoolbook product of two dense polynomials
            forms 256×256 coefficient products before collecting terms. The <strong>NTT</strong>
            (Number-Theoretic Transform) gives a different representation for multiplication.
            For ML-DSA, q has a primitive 512th root of unity, so the polynomial is evaluated at
            <strong>256 points</strong>. With both inputs already transformed, the product uses
            <strong>256 point-by-point multiplications</strong>. Transforming the inputs or converting
            the result back to coefficients takes additional work when needed.
            ML-KEM's q has no primitive 512th root of unity, so its transform stops one layer earlier, at
            <strong>128 degree-two factors</strong>: NTT form is 128 degree-one residues, and each
            "pointwise" step multiplies two linear polynomials modulo a quadratic.
            An implementation performs these operations on secret-dependent values. The power exhibit
            below illustrates that risk using simulated arithmetic and synthetic traces.
          </p>
          <p class="lp-take">
            <strong>Hold onto this:</strong> a chip's power draw can depend on the values its multipliers
            process. Regular arithmetic can still require side-channel protection.
          </p>
        </div>
        <figure class="lp-figure">
          <svg viewBox="0 0 300 210" role="img" aria-label="ML-KEM NTT multiplication. Each polynomial becomes 128 pairs of coefficients. For one pair, the product of 1 plus 2 X and 3 plus 4 X reduces to 139 plus 10 X using X squared equals 17 and coefficients modulo 3329.">
            <defs>
              <marker id="lp-arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                <path d="M0,0 L6,3 L0,6 Z" fill="currentColor"/>
              </marker>
            </defs>
            <text x="8" y="20" class="lp-svg-h">ML-KEM · coefficients modulo 3329</text>
            <text x="8" y="42" class="lp-svg-t">f = [ f₀ f₁ f₂ … f₂₅₅ ]</text>
            <text x="8" y="60" class="lp-svg-t">g = [ g₀ g₁ g₂ … g₂₅₅ ]</text>
            <line x1="150" y1="70" x2="150" y2="92" stroke="currentColor" stroke-width="1.5" marker-end="url(#lp-arrow)"/>
            <text x="160" y="86" class="lp-svg-s">NTT: 128 coefficient pairs</text>
            <text x="8" y="112" class="lp-svg-h">One pair from each NTT output</text>
            <text x="8" y="134" class="lp-svg-t">f̂: (1, 2) represents 1 + 2X</text>
            <text x="8" y="152" class="lp-svg-t">ĝ: (3, 4) represents 3 + 4X</text>
            <rect x="6" y="164" width="288" height="40" rx="8" class="lp-svg-box"/>
            <text x="150" y="181" class="lp-svg-p" text-anchor="middle">product modulo X² − 17</text>
            <text x="150" y="197" class="lp-svg-hot" text-anchor="middle">(1 + 2X)(3 + 4X) → 139 + 10X</text>
          </svg>
          <figcaption>In the first quadratic, <code>X² = 17</code>. The raw product <code>3 + 10X + 8X²</code> reduces to <code>139 + 10X</code>. <a href="https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=36">FIPS 203 §4.3.1, Algorithms 11–12</a> repeats this kind of multiplication for all 128 pairs.</figcaption>
        </figure>
      </div>
    </details>

    <section class="warmup panel" role="note" aria-label="The simplest possible leak">
      <h2 class="warmup-title">Warm-up: the simplest possible leak (30 seconds)</h2>
      <p>
        Before any NTTs, here is the whole idea in one line. Imagine a chip that checks a secret PIN digit
        by digit and <em>stops at the first wrong digit</em>:
      </p>
      <pre class="warmup-code" tabindex="0" role="region" aria-label="Pseudocode: a PIN check that returns early on the first mismatch, leaking through time"><code>for i in 0..len:
    if guess[i] != secret[i]:
        return WRONG   <span class="warmup-note"># returns sooner when the guess is wrong earlier</span></code></pre>
      <p>
        Nobody read the secret — yet a <strong>stopwatch</strong> does: a guess wrong at digit 0 returns
        faster than one wrong at digit 3. The output ("WRONG") is identical; the <em>time</em> is not. That
        gap between "what the algorithm returns" and "what the hardware reveals" is the entire subject of
        this lab. The classroom models below illustrate how timing, power and faults can affect
        implementations of ML-KEM and ML-DSA.
      </p>
    </section>

    <section class="exhibit panel" id="attack-1">
      <div class="exhibit-head">
        <div>
          <p class="kicker">SIMULATED • physical access required</p>
          <h2>ATTACK 1: NTT POWER ANALYSIS</h2>
          <p>Regular, branch-free NTT arithmetic can still leak through power variations.</p>
        </div>
      </div>
      <p class="sim-warning" role="note">Related but different: <a href="https://eprint.iacr.org/2026/2137" target="_blank" rel="noopener">Jahandideh, ePrint 2026/2137 (September 22, 2026)</a> reports a single power trace during optimized ML-KEM <em>key generation</em> on ARM Cortex-M4, combining CBD and NTT leakage with estimated lattice-attack costs. This exhibit simulates <em>decapsulation</em> leakage; it does not replay that trace or its estimates.</p>
      <p class="sim-warning" role="note">A different key-generation attack: <a href="https://eprint.iacr.org/2026/2766" target="_blank" rel="noopener noreferrer">Kumar et al., Keyber, ePrint 2026/2766 (November 4, 2026)</a> is a preprint reporting full ML-KEM-512 key recovery on an ARM Cortex-M4. It requires one physical overclock fault during key generation, creating a faulty public key, then decapsulation queries. This is neither this simulated decapsulation power trace nor a public-key-only mathematical break. Harden key generation as well as decapsulation.</p>

      <aside class="sim-warning" id="hit-research-note" role="note" aria-labelledby="hit-heading" style="scroll-margin-top: 6rem">
        <h3 id="hit-heading">One attack trace still needs profiling — 11 November 2026</h3>
        <p>Nie et al., <a href="https://eprint.iacr.org/2026/2865">HIT: Single-Pass Inference for Single-Trace NTT Side-Channel Attacks</a>,
          report physical ARM Cortex-M4 experiments in a <strong>preprint</strong>. Their inference combines leakage
          across NTT butterflies to recover secret input polynomials. The targets are the forward NTT during
          <strong>ML-KEM key generation</strong> and <strong>ML-DSA signing</strong>, not this exhibit's simulated decapsulation.</p>
        <p>“Single-trace” describes the target measurement: the reported experiments first use 20–80 profiling
          traces from a controlled device. Polynomial recovery, secret-vector recovery and a complete key-recovery
          or forgery demonstration are different outcomes; results for selected implementations do not cover every
          parameter set or device. This is not a mathematical break of ML-KEM or ML-DSA. This browser captures no
          hardware leakage and does not implement HIT.</p>
      </aside>

      <div class="primer" role="note" aria-label="Key terms for this exhibit">
        <h3>New to this? Four terms first</h3>
        <dl class="primer-terms">
          <dt>NTT</dt>
          <dd>The <em>Number-Theoretic Transform</em> changes how the coefficients are represented. ML-KEM multiplies the 128 pairs in NTT form modulo their respective quadratics. The inverse transform returns the result to the original coefficient representation.</dd>
          <dt>Butterfly</dt>
          <dd>One arithmetic step of the NTT: given two numbers <code>a</code> and <code>b</code> and a twiddle <code>w</code>, compute <code>a + w·b</code> and <code>a − w·b</code>. ML-KEM's forward transform uses seven stages of 128 butterflies.</dd>
          <dt>Hamming weight</dt>
          <dd>The number of 1-bits in a value. This page counts the bits in the unsigned magnitude of each toy intermediate. That is a synthetic Hamming-weight model, not measured register or bus leakage; Hamming distance would instead count bit transitions.</dd>
          <dt>Side-channel</dt>
          <dd>Information that leaks through a physical channel (power, time, EM) rather than the algorithm's output. Here a synthetic signal depends on one planted coefficient.</dd>
        </dl>
        <p class="primer-thesis">The math is fine. The chip leaks. Those are two separate promises, and this exhibit breaks only the second.</p>
      </div>

      <p class="attacker-story">
        <strong>Classroom model:</strong> each synthetic trace comes from an eight-value toy butterfly
        calculation using one planted coefficient and one varying input. The browser does not run ML-KEM
        decapsulation or collect hardware measurements.
      </p>

      <div class="grid-2">
        <div class="panel inset-panel">
          <h3>Setup</h3>
          <label>Planted coefficient: <span id="sk-value">1234</span>
            <input id="sk-slider" type="range" min="0" max="3328" value="1234" />
          </label>
          <label>Starting input coefficient: <span id="ct-value">567</span>
            <input id="ct-slider" type="range" min="0" max="3328" value="567" />
          </label>
          <label>Noise level σ: <span id="noise-value">0.5</span>
            <input id="noise-slider" type="range" min="0.1" max="1.0" step="0.1" value="0.5" />
          </label>
          <label>Number of traces: <span id="trace-count-value">100</span>
            <input id="trace-count-slider" type="range" min="10" max="500" step="10" value="100" />
          </label>
          <p class="small-text">Change <strong>noise σ</strong> to redraw the traces. Compare the noise with the amber Hamming-weight signal. The planted coefficient can rank differently from one sample to another.</p>
          <div class="button-row">
            <button id="generate-traces-btn">Generate Traces</button>
            <button id="run-cpa-btn">Run CPA Attack</button>
          </div>
        </div>

        <div class="panel inset-panel">
          <h3>CPA Result</h3>
          <div id="cpa-results" class="result-box" aria-live="polite">Awaiting traces.</div>
        </div>
      </div>

      <canvas id="trace-canvas" width="600" height="220" tabindex="0" role="img" aria-label="Synthetic power traces for a pedagogical NTT leakage model. Focus and use the arrow keys to read samples from the first trace." aria-describedby="trace-legend"></canvas>
      <figcaption id="trace-legend" class="chart-legend">
        <span class="axes">X: NTT sample index &nbsp;·&nbsp; Y: simulated power (0.1 × Hamming weight + noise)</span>
        <span class="swatch" style="--c:#00ff66">Five simulated traces, each with a different input value</span>
        <span class="swatch swatch-dash" style="--c:#ffaa00">Noise-free signal for the first trace only</span>
        <span class="swatch" style="--c:#ff3366">hovered sample &rarr; its butterfly card</span>
      </figcaption>
      <div id="trace-hover" class="hint-line">Hover, tap, or focus the chart and use &larr; &rarr; to inspect a sample from the first trace. The readout highlights the corresponding butterfly operation.</div>
      <div id="butterfly-grid" class="butterfly-grid"></div>
      <canvas id="cpa-canvas" width="600" height="220" role="img" aria-label="Absolute sample correlations for toy coefficient candidates" aria-describedby="cpa-results"></canvas>
      <figcaption class="chart-legend">
        <span class="axes">X: coefficient candidate 0–3328 &nbsp;·&nbsp; Y: |correlation|</span>
        <span class="swatch" style="--c:#ffaa00">correlation per coefficient candidate</span>
        <span class="swatch" style="--c:#ff3366">planted coefficient</span>
      </figcaption>

      <div class="why-strip">
        <h3>Compare the correlations as the sample grows</h3>
        <p class="small-text">
          At each trace count, compare the planted candidate’s absolute sample correlation with the
          highest value among the competing candidates. Either curve can rise or fall. More traces
          can reduce sampling fluctuations, but competing candidates can also have genuine correlation.
          A larger sample does not guarantee that the planted candidate ranks first.
        </p>
        <canvas id="cpa-growth-canvas" width="600" height="150" role="img" aria-label="Absolute sample correlations for the planted candidate and best competing candidate at each trace count" aria-describedby="cpa-results"></canvas>
        <figcaption class="chart-legend">
          <span class="axes">X: number of traces used &nbsp;·&nbsp; Y: |correlation|</span>
          <span class="swatch" style="--c:#ff3366">planted candidate</span>
          <span class="swatch swatch-dash" style="--c:#7fd0ff">best competing candidate</span>
        </figcaption>
        <p class="small-text honesty-note">
          <strong>Honest caveat:</strong> this is <strong>multi-trace CPA intuition</strong>: it averages
          across 10–500 separately simulated executions. The cited paper's “single trace” contains the many
          time samples and modular operations from one complete inverse-NTT execution, then combines
          platform-specific templates, belief propagation and lattice decoding. This page uses an
          8-value state, 12 butterflies and 36 synthetic samples; it uses no measured traces or trained
          templates and does not reproduce that pipeline. The paper’s experiments relied on profiling
          and measurements specific to the evaluated implementation.
        </p>
      </div>

      <div class="context-bar">
        <strong>Countermeasure:</strong> the cited attack also succeeds against its evaluated masking scheme.
        Stronger masking, butterfly-order shuffling, hiding and blinding require target-specific evaluation;
        protect permutation generation too. Their cost is implementation-dependent and not measured here.
      </div>
      <p class="exhibit-ref">
        Real-world basis: Primas, Pessl &amp; Mangard, <em>Single-Trace Side-Channel Attacks on Masked
        Lattice-Based Encryption</em>, CHES 2017 — full key recovery from one profiled inverse-NTT execution
        on the paper's Cortex-M4F RLWE-encryption target. ML-KEM is an adaptation target here, not the
        implementation evaluated by that paper.
        <a href="https://eprint.iacr.org/2017/594" target="_blank" rel="noopener">ePrint 2017/594</a>
      </p>
    </section>

    <details class="attack-reveal" id="reveal-2">
      <summary>
        <span class="reveal-step">Next attack →</span>
        <span class="reveal-title">Attack 2 · Fault injection on rejection sampling</span>
        <span class="reveal-hint">Now we inject a fault instead of reading one. Expand to continue.</span>
      </summary>
    <section class="exhibit panel" id="attack-2">
      <div class="exhibit-head">
        <div>
          <p class="kicker">SIMULATED • voltage glitch / EM fault</p>
          <h2>ATTACK 2: FAULT INJECTION ON REJECTION SAMPLING</h2>
          <p>ML-DSA signing checks several conditions. This exhibit compares toy coefficient samples with and without one check, the <code>z</code> bound.</p>
        </div>
      </div>

      <div class="primer" role="note" aria-label="What's different this time">
        <h3>What's different this time</h3>
        <p class="small-text">
          Skipping the modeled check changes which toy coefficients appear in the sample. An unchecked candidate can still meet the bound.
          The toy nonce range <code>[−γ₁+1, γ₁]</code> is centered at ½, and a
          finite sample mean can differ from its expected value.
          <a href="#rejection-countermeasure-note">See the limits of final signature verification</a>.
        </p>
      </div>

      <p class="attacker-story">
        <strong>Make a prediction:</strong> which series can contain values outside the toy bound?
        Compare the checked and unchecked samples in the chart and explain what changes.
      </p>

      <div class="sim-warning" role="note">
        ⚠ SIMULATED — the model changes the check in software. The cited study reports modified implementations and discusses physical faults separately.
      </div>

      <div class="grid-2">
        <div class="panel inset-panel">
          <h3>Normal signing</h3>
          <p class="small-text">This fixed batch tests 300 candidates. A rejected candidate uses one attempt. This series plots the candidates that pass the toy <code>z</code> bound.</p>
          <button id="normal-sign-btn">Run 300 modeled signing attempts</button>
          <div id="normal-log" class="log-panel" aria-live="polite"></div>
        </div>

        <div class="panel inset-panel">
          <h3>Faulted signing</h3>
          <p class="small-text">This series shows every toy candidate, including those the modeled <code>z</code> check would discard. It does not check complete signature validity.</p>
          <button id="faulted-sign-btn">Simulate 300 Faulted Signatures</button>
          <div id="faulted-log" class="log-panel" aria-live="polite"></div>
        </div>
      </div>

      <canvas id="rejection-canvas" width="600" height="220" role="img" aria-label="Modeled z coefficient distributions for checked and bypassed attempts"></canvas>
      <figcaption class="chart-legend">
        <span class="axes">X: modeled z coefficient value &nbsp;·&nbsp; Y: count</span>
        <span class="swatch" style="--c:#00d4ff">passed the toy z check</span>
        <span class="swatch" style="--c:#ff3366">faulted (rejection skipped)</span>
        <span class="swatch swatch-dash" style="--c:#ffd166">±(γ₁−β) bound</span>
      </figcaption>
      <div class="button-row">
        <button id="recover-btn">Estimate one toy s₁ polynomial</button>
      </div>
      <div id="recovery-panel" class="result-box" aria-live="polite">Recovery panel idle.</div>
      <p class="small-text honesty-note">
        <strong>Model disclosure:</strong> real ML-DSA signing has multiple rejection conditions; this exhibit
        models only the <code>z</code> bound. It uses the real ML-DSA-44 rejection bound
        (<code>γ₁ − β</code>, with <code>γ₁ = 2¹⁷</code> and <code>β = τ·η = 78</code> from FIPS 204
        Table 1) and the real <code>y</code> range <code>[−γ₁+1, γ₁]</code>, but it forms
        <code>c·s₁</code> <em>coefficient by coefficient</em> with a fixed scale factor rather than as a
        product in <code>Z_q[x]/(x²⁵⁶+1)</code>, reuses one challenge vector for all 8,000 samples and applies
        an artificial scale factor of 2560. It models neither the sparse challenge nor ring convolution.
        That keeps the statistical point — bypass the rejection
        check and the secret term survives the average — visible without the ring machinery. Attack 4
        below does the real ring arithmetic.
      </p>
      <p class="exhibit-ref">
        Real-world basis: Azevedo-Oliveira, Calle Viera, Cogliati &amp; Goubin, <em>Finding a polytope:
        A practical fault attack against Dilithium</em>, 2025. The paper modifies implementations to emit
        targeted faulty outputs and discusses physical instruction-skip feasibility; it does not report a
        laser, voltage or EM hardware-injection campaign. Its main method derives inequalities and uses
        linear programming to recover <code>s₂</code>; separate work treats the <code>z</code> check and
        <code>s₁</code>. This page's 8,000-sample averaging is a rejection-bypass analogy, not the paper's
        polytope/LP attack. The paper reports roughly 1.25 million or 4 million modified signatures,
        depending on the attacked check; its under-half-hour figure is solver time after collection and
        inequality extraction, not total fault-acquisition time.
        <a href="https://eprint.iacr.org/2025/195" target="_blank" rel="noopener">ePrint 2025/195</a>
      </p>
    </section>
    </details>

    <details class="attack-reveal" id="reveal-3">
      <summary>
        <span class="reveal-step">Next attack →</span>
        <span class="reveal-title">Attack 3 · KyberSlash timing side-channel</span>
        <span class="reveal-hint">No probe, no glitcher — just a stopwatch. Expand to continue.</span>
      </summary>
    <section class="exhibit panel" id="attack-3">
      <div class="exhibit-head">
        <div>
          <p class="kicker">SIMULATED • timing side-channel</p>
          <h2>ATTACK 3: KYBERSLASH — TIMING SIDE-CHANNEL</h2>
          <p>On affected builds, a division with a secret-dependent operand can take a variable number of cycles. The fixed-step teaching control assigns the same operation count to every input.</p>
        </div>
      </div>

      <div class="primer" role="note" aria-label="What's different this time">
        <h3>What's different this time</h3>
        <p class="small-text">
          KyberSlash uses repeated timing observations. Whether the timing carries a usable signal
          depends on the target build and measurement conditions. In the affected decoding code,
          Kyber divided <code>(2·v + q/2) / q</code>, and the
          <em>dividend carries the secret</em>. When the compiler cannot emit a hardware divide — as on the
          Raspberry Pi 2 (Cortex-A7) build the KyberSlash paper attacks, where gcc's default ABI does not
          guarantee a divide instruction — it calls a software routine instead: a shift-subtract loop whose
          <strong>iteration count grows with the magnitude of the dividend</strong>.
          A larger dividend can take more loop iterations. Whether that difference reveals information depends on the target and what is measured.
          The evaluated Cortex-M4's hardware <code>udiv</code> also had operand-dependent latency,
          measured at 2–12 cycles. Other processors and builds require their own evidence.
        </p>
      </div>

      <p class="attacker-story">
        <strong>You are the attacker:</strong> the target decapsulates on request and you can
        measure how long each call takes. The real attack uses crafted ciphertexts, whole-decapsulation
        timings and target-specific statistical inference before key recovery. This page skips those stages:
        it plants two operand classes and plots only their modeled operation counts.
      </p>

      <div class="sim-warning" role="note">
        ⚠ SIMULATED — the chart compares model steps, not processor cycles. The paper reports measuring
        decapsulation response times from a separate device over a serial link. Timing evidence
        depends on the build and measurement conditions.
      </div>

      <div class="button-row">
        <button id="run-vulnerable-btn">Run Variable-Step Model</button>
        <button id="run-constant-btn">Run Fixed-Step Model</button>
      </div>
      <canvas id="timing-canvas" width="600" height="240" role="img" aria-label="Modeled operation steps for two planted dividend classes"></canvas>
      <figcaption class="chart-legend">
        <span id="timing-chart-model" class="axes">No model shown yet.</span>
        <span class="axes">X: modeled operation steps &nbsp;·&nbsp; Y: samples</span>
        <span class="swatch" style="--c:#00d4ff">planted class 0 (small dividend)</span>
        <span class="swatch" style="--c:#ff3366">planted class 1 (large dividend)</span>
      </figcaption>
      <details id="timing-counts" hidden>
        <summary>Show sample counts by modeled step</summary>
        <table>
          <caption></caption>
          <thead>
            <tr>
              <th scope="col">Modeled steps</th>
              <th scope="col">Small-dividend samples</th>
              <th scope="col">Large-dividend samples</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </details>
      <div class="context-bar">
        The variable-step model counts restoring-division loop steps for the planted operands.
        The fixed-step control assigns three operations to each operand. These counts illustrate how
        work can vary with the input. They cannot establish processor latency, countermeasure overhead,
        or constant-time behavior on a target. Check the compiler output and measure the target build.
      </div>
      <div id="timing-results" class="result-box" aria-live="polite">No modeled step counts yet.</div>
      <p class="exhibit-ref">
        Real-world basis: Bernstein et al., <em>KyberSlash: Exploiting secret-dependent division timings in
        Kyber implementations</em>, TCHES 2025. The experiments used affected builds of Kyber, the
        predecessor to standardized ML-KEM, on a Cortex-M4 and a Raspberry Pi 2.
        <a href="https://kyberslash.cr.yp.to/papers.html" target="_blank" rel="noopener">Author publication page</a>
        ·
        <a href="https://doi.org/10.46586/tches.v2025.i2.209-234" target="_blank" rel="noopener">Journal DOI</a>
      </p>
    </section>
    </details>

    <details class="attack-reveal" id="reveal-4">
      <summary>
        <span class="reveal-step">Next attack →</span>
        <span class="reveal-title">Attack 4 · Loop-abort fault on nonce expansion</span>
        <span class="reveal-hint">Explore how a simulated early stop changes the nonce in a single-polynomial model.</span>
      </summary>
    <section class="exhibit panel" id="attack-4">
      <div class="exhibit-head">
        <div>
          <p class="kicker">SIMULATED FAULT • REAL LATTICE RECOVERY</p>
          <h2>ATTACK 4: LOOP-ABORT FAULT ON NONCE EXPANSION</h2>
          <p>In this model, an early stop leaves part of a zero-initialized nonce buffer unwritten. The exhibit studies one polynomial and reports its estimated embedding dimension.</p>
        </div>
      </div>

      <p class="sim-warning" role="note"><strong>Signing retries and attack cost:</strong>
        <a href="https://eprint.iacr.org/2026/2456" target="_blank" rel="noopener">Kwiatkowski, ePrint 2026/2456
        (preprint; received 12 October, approved 14 October 2026)</a> gives about <strong>4.36</strong>
        iterations for ordinary ML-DSA-44 signing after accounting for all four rejection checks.
        <a href="https://csrc.nist.gov/pubs/fips/204/final" target="_blank" rel="noopener">NIST lists potential
        FIPS 204 updates</a>, not a new final edition. This performance correction does not determine
        fault-injection cost or change the attack model below.</p>
      <div class="primer" role="note" aria-label="What's different this time">
        <h3>What's different this time</h3>
        <p class="small-text">
          In ML-DSA signing, <code>z = y + c·s₁</code> uses a vector of mask polynomials <code>y</code>.
          <strong>ExpandMask</strong> (<a href="https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=48">FIPS 204 Algorithm 34</a>)
          produces four polynomials of 256 coefficients each for ML-DSA-44 (Table 1). The slider models
          one of those polynomials. Its zero-initialized buffer has <code>m</code> sampled positions,
          and the remaining positions
          retain their initial zeros.
        </p>
        <p class="small-text">
          The attacker never learns <code>y</code> and never tries to. What they get is a signature whose
          mask lives in an <code>m</code>-dimensional corner of a 256-dimensional space. Multiplying the
          released <code>z</code> by <code>c⁻¹</code> in the ring gives
        </p>
        <p class="formula-line"><code>c⁻¹z − s₁ ≡ c⁻¹y ≡ Σ<sub>i&lt;m</sub> y<sub>i</sub>·(c⁻¹xⁱ) &nbsp;(mod q)</code></p>
        <p class="small-text">
          In this single-polynomial model, the short offset is the modeled component of <code>s₁</code>.
          The dimension chart is an estimate. The separate recovery check compares its result with
          that one planted polynomial.
        </p>
      </div>

      <div class="misconception" role="note" aria-label="What this attack is not">
        <h3>What this attack is <em>not</em></h3>
        <p class="small-text">
          Nothing here makes <code>y</code> computable from public data, and nothing here is about the
          per-signature randomness <code>rnd</code>. FIPS 204 Algorithm 7 derives the nonce seed as
          <code>ρ″ ← H(K ‖ rnd ‖ μ, 64)</code>, where <code>H</code> is SHAKE256, the result is 64 bytes,
          and <code>K</code> is a 32-byte seed stored inside the private key. The default hedged
          variant uses fresh <code>rnd</code>. The optional deterministic variant uses 32 zero bytes
          for <code>rnd</code> and still derives <code>y</code> from secret <code>K</code>.
          <a href="https://csrc.nist.gov/pubs/fips/204/final">FIPS 204 §3.4 and Algorithm 7</a>
          specify the variant and caution that mitigating side-channel and fault attacks can be harder
          with deterministic signing. The loop-abort fault makes
          <code>y</code> mostly <em>zero</em>, which is a different and much sharper weapon.
        </p>
      </div>

      <p class="attacker-story">
        <strong>Make a prediction:</strong> which positions can be nonzero after the simulated loop stops?
        Move the slider to compare that prefix with the unfaulted endpoint.
      </p>

      <div class="sim-warning" role="note">
        ⚠ SIMULATED FAULT — a software model with one polynomial. The reduction uses the ML-DSA-44 ring
        parameters when the browser actually runs it.
      </div>

      <div class="grid-2">
        <div class="panel inset-panel">
          <h3>Where does the fault land?</h3>
          <label>Modeled polynomial has m = <span id="abort-value">8</span> of 256 sampled positions
            <input id="abort-slider" type="range" min="1" max="256" value="8" />
          </label>
          <p class="small-text">
            Drag it to change how many positions the toy nonce generator fills. The chart estimates
            an embedding dimension for this fault model. The estimate alone does not establish recovery.
          </p>
          <div class="button-row">
            <button id="run-loopabort-btn">Inject fault, sign, and run the lattice attack</button>
          </div>
        </div>
        <div class="panel inset-panel">
          <h3>Effective dimension</h3>
          <div id="abort-readout" class="result-box" aria-live="polite">Move the slider.</div>
        </div>
      </div>

      <canvas id="nonce-canvas" width="600" height="150" role="img" aria-label="Sampled positions in one mask polynomial, comparing all 256 with a shorter prefix and a zero-filled suffix"></canvas>
      <figcaption class="chart-legend">
        <span class="axes">Each strip is the 256 coefficients of y, index 0 on the left</span>
        <span class="swatch" style="--c:#00d4ff">coefficient the loop actually sampled (shade = magnitude)</span>
        <span class="swatch" style="--c:#4a5f59">never written — still zero after the abort</span>
        <span class="swatch" style="--c:#ff3366">abort point m</span>
      </figcaption>

      <canvas id="dimension-canvas" width="600" height="200" role="img" aria-label="Estimated embedding dimension for the loop-abort model, with reference bands for LLL and BKZ"></canvas>
      <figcaption class="chart-legend">
        <span class="axes">X: abort point m (surviving nonce coefficients) &nbsp;·&nbsp; Y: estimated embedding dimension ℓ+1 from equation (2) of the paper</span>
        <span class="swatch" style="--c:#35d6bb">required dimension (curve)</span>
        <span class="swatch" style="--c:#ff3366">current abort point</span>
        <span class="swatch" style="--c:#ffd166">shaded bands: reduction reach reported in the paper</span>
        <span class="swatch swatch-dash" style="--c:#7fd0ff">this page's in-browser LLL cap</span>
      </figcaption>

      <div class="context-bar">
        <strong>What the dimension estimates:</strong> at the unfaulted endpoint, all 256 positions
        of <code>y</code> have been sampled and the model has no zero tail from an abort. Equation (2)
        asks for a dimension larger than the ring. Other leakage channels require their own evidence.
      </div>

      <p class="context-bar" id="loop-abort-verdict-scope">This model checks the <code>z</code> norm.
        A passing result establishes only that this bound was met. <a href="https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf">FIPS 204</a>
        Algorithm 7 also checks other signing conditions. Algorithm 29 uses a challenge with a fixed number of nonzero coefficients,
        so a probability computed for uniformly random ring elements does not establish this challenge’s invertibility rate.</p>

      <div id="loopabort-results" class="result-box" aria-live="polite">No faulty signature collected yet.</div>

      <div class="honesty-box" role="note" aria-label="What is real and what is modelled in this exhibit">
        <h3>What is real here, and what is not</h3>
        <ul>
          <li><strong>Real computation.</strong> The ML-DSA-44 parameters (<code>q = 8&nbsp;380&nbsp;417</code>,
            <code>γ₁ = 2¹⁷</code>, <code>τ = 39</code>, <code>β = 78</code>, <code>η = 2</code>,
            <code>ζ = 1753</code>) are FIPS 204 Table 1. SHAKE256 is a genuine KECCAK-f[1600] sponge, and
            ExpandMask, BitUnpack, SampleInBall and the NTT are FIPS 204 Algorithms 34, 19, 29 and 41–42.
            The ring arithmetic in <code>Z_q[x]/(x²⁵⁶+1)</code> is exact, the rejection test
            <code>‖z‖∞ ≥ γ₁ − β</code> is the standard's own line-23 check, and the recovery runs a real LLL
            over a real Kannan embedding — the <code>s₁</code> printed above is what lattice reduction
            actually returned, not a replay of the planted secret.</li>
          <li><strong>Simulated or reduced.</strong> The fault is injected in software; no glitcher is
            involved. This exhibit uses <em>one</em> polynomial. ML-DSA-44 uses ℓ = 4, and the cited paper
            did not evaluate a complete ML-DSA-44 signer. The challenge <code>c</code> is drawn by
            SampleInBall from a random seed rather than from a real commitment hash, because the page does
            not build <code>A</code>, <code>w₁</code> or the hint; consequently the second validity check,
            <code>‖r₀‖∞ ≥ γ₂ − β</code>, is not evaluated here. The in-browser LLL is capped at
            <code>m = ${EXECUTABLE_ABORT_LIMIT}</code> for responsiveness; the paper reports LLL succeeding
            to <code>m ≈ 50–60</code> and BKZ to <code>m ≈ 100</code>. Past the cap this exhibit
            <em>models</em> the attack — it reports the dimension the reduction would need and says so —
            rather than executing it.</li>
          <li><strong>Scope.</strong> ePrint 2016/449 attacks BLISS, GLP, TESLA, PASSSign and GPV; ML-DSA
            did not exist when it was written. This exhibit uses the shared signing relation
            <code>z = y + c·s₁</code> to illustrate one fault model with a single ML-DSA-shaped polynomial.
            The paper's experiments cover the named schemes.</li>
        </ul>
      </div>

      <div class="context-bar" id="loop-abort-protection">
        <strong>Countermeasure scope (paper, §7):</strong> a check for an all-zero suffix of
        <code>y</code> addresses the simulated zero-tail fault. The proposed random generation order
        changes which positions a fault can affect. Neither check establishes that nonce expansion
        completed correctly. A real signer needs a completion check and fault testing on the
        target implementation. A buffer initialized to a different value can still be faulty.
      </div>

      <p class="exhibit-ref">
        Real-world basis: Espitau, Fouque, Gérard &amp; Tibouchi, <em>Loop-Abort Faults on Lattice-Based
        Fiat–Shamir and Hash-and-Sign Signatures</em>, SAC 2016 — a fault ends the commitment-generation
        loop early, leaving the commitment polynomial with only a few non-zero coefficients, and one such
        signature recovers one secret polynomial by lattice reduction in the paper's attacked schemes.
        <a href="https://eprint.iacr.org/2016/449" target="_blank" rel="noopener">ePrint 2016/449</a>
      </p>
    </section>
    </details>

    <section class="exhibit panel" id="attack-5" aria-labelledby="countermeasure-heading" tabindex="-1">
      <div class="exhibit-head">
        <div>
          <p class="kicker">Implementation security</p>
          <h2 id="countermeasure-heading">Countermeasure summary</h2>
          <p>Mathematical security and implementation security are separate requirements for deployed PQC.</p>
        </div>
      </div>

      <div class="comparison-table-wrap" tabindex="0" role="region" aria-label="Attack and countermeasure comparison">
        <table>
          <thead>
            <tr>
              <th>Attack</th>
              <th>Countermeasure</th>
              <th>Overhead</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            <tr><td>Secret-key unpacking power leakage</td><td>Evaluate masking and shuffling</td><td>Not measured here</td><td>Conditional hardware preprint; see research note</td></tr>
            <tr><td>NTT power SCA</td><td>Stronger masking</td><td>Implementation-dependent; not measured here</td><td>Evaluate against the target leakage model</td></tr>
            <tr><td>NTT power SCA</td><td>Shuffling, including protected permutation generation</td><td>Implementation-dependent; not measured here</td><td>Leakage-model-dependent; see shuffling research note</td></tr>
            <tr><td>z-bound rejection bypass</td><td>Sign-then-verify; other check skips need complementary checks</td><td>Implementation-dependent</td><td>Fault-model-dependent; see research note</td></tr>
            <tr><td>KyberSlash timing</td><td>Use a constant-time implementation on the target processor</td><td>Target-dependent. No overhead measured in this lesson.</td><td>Check the implementation and target processor</td></tr>
            <tr><td>Loop-abort on the nonce y</td><td>Check a zero suffix in the modeled fault</td><td>Not measured here</td><td>Zero-tail model only</td></tr>
            <tr><td>Loop-abort on the nonce y</td><td>Evaluate random generation order and verify completion</td><td>Not measured here</td><td>Requires target fault testing</td></tr>
          </tbody>
        </table>
      </div>

<aside class="small-note" id="shuffling-research-note" role="note">
        <h3>Shuffling can leak its own order — 28 October 2026</h3>
        <p>Schupp et al., <a href="https://eprint.iacr.org/2026/2658">Unshuffling Fisher-Yates, ePrint 2026/2658</a> (received 27 October, approved 28 October 2026), is a preprint reporting a physical power side-channel attack. Leakage from Fisher-Yates permutation generation reveals the shuffled execution order; combining it with shuffled ML-DSA-44 NTT leakage recovers the secret polynomial s1, directly or with remaining coefficients enumerated. A single trace concerns an individual shuffle; the full polynomial-recovery experiment uses multiple measurements. Protect permutation generation as well as the shuffled operations. This is not a mathematical break of ML-DSA.</p>
        <p>This browser simulation does not capture physical traces or reproduce the hardware attack.</p>
      </aside>

<aside class="small-note" id="unpacking-research-note" role="note">
        <h3>Secret-key unpacking leakage (26 October 2026)</h3>
        <p>Backlund and Dubrova, <a href="https://eprint.iacr.org/2026/2643"><em>Non-profiled Single-Trace ML-DSA Secret Key Recovery by Horizontal Distribution Analysis</em></a>, evaluate optimized pqm4 ML-DSA-65 secret-key unpacking on Cortex-M4. This is physical power-trace analysis of unprotected unpacking, separate from NTT leakage and nonce-unpacking faults. No profiling clone is required; physical traces are still required. Measurements use a modified low-noise setup with a 6 MHz target.</p>
        <p>The preprint evaluates 1,000 traces from different keys and combines measured classification results with estimated enumeration costs. Its 99% recovery rate assumes a budget of 2<sup>70</sup> operations over Z<sub>q</sub>; it does not establish that the entire budget was executed. These hardware results and computational estimates are not reproduced by this browser simulation. Masking and shuffling require implementation-specific evaluation.</p>
      </aside>

      <p class="small-note" id="rejection-countermeasure-note">
        <strong>Research update — 21 October 2026:</strong>
        <a href="https://eprint.iacr.org/2026/2567" target="_blank" rel="noreferrer">Meng, ePrint 2026/2567</a>
        is a preprint reporting implementation experiments under specified fault models.
        Sign-then-verify catches the evaluated z-bound-check bypass but misses a second-check skip
        in the reference implementation. Complementary internal checks plus final verification cover
        the tested paths, not every possible fault. This is not a mathematical break of ML-DSA;
        this browser model does not implement or measure those protections.
      </p>

      <div class="grid-2">
        <div class="panel inset-panel">
          <h3>Takeaway</h3>
          <ul>
            <li>The examples concern implementation behavior. Their evidence is specific to each implementation and measurement or fault model.</li>
            <li>Physical side-channels and fault attacks remain relevant on embedded hardware.</li>
            <li>Evaluate timing, physical leakage, and fault exposure on the deployment target. Choose and test countermeasures for the exposures that apply.</li>
          </ul>
        </div>
        <div class="panel inset-panel">
          <h3>Related demos</h3>
          <ul>
            <li>crypto-lab-lll-break</li>
            <li>crypto-lab-kyber-vault</li>
            <li>crypto-lab-dilithium-seal</li>
            <li>crypto-lab-timing-oracle</li>
            <li>crypto-lab-padding-oracle</li>
          </ul>
        </div>
      </div>

      <div class="panel inset-panel">
        <h3>Further reading</h3>
        <p class="small-text">
          Standards: ML-KEM is <a href="https://csrc.nist.gov/pubs/fips/203/final" target="_blank" rel="noopener">NIST FIPS 203</a>;
          ML-DSA is <a href="https://csrc.nist.gov/pubs/fips/204/final" target="_blank" rel="noopener">FIPS 204</a>
          (both finalized 2024). The math is standardized — the attacks below target implementations.
        </p>
        <ul class="references-list">
          <li>
            <strong>Profiled NTT inference →</strong> Nie et al., <em>HIT: Single-Pass Inference for Single-Trace NTT Side-Channel Attacks</em>,
            <a href="https://eprint.iacr.org/2026/2865">ePrint 2026/2865</a>, 11 November 2026 (preprint).
            See <a href="#hit-research-note">Attack 1's profiling and simulation limits</a>.
          </li>
          <li>
            <strong>NTT power SCA →</strong> Primas, Pessl &amp; Mangard, <em>Single-Trace Side-Channel Attacks
            on Masked Lattice-Based Encryption</em>, CHES 2017.
            <a href="https://eprint.iacr.org/2017/594" target="_blank" rel="noopener">ePrint 2017/594</a>
          </li>
          <li>
            <strong>Rejection-skip fault →</strong> Azevedo-Oliveira, Calle Viera, Cogliati &amp; Goubin,
            <em>Finding a polytope: A practical fault attack against Dilithium</em>, 2025.
            <a href="https://eprint.iacr.org/2025/195" target="_blank" rel="noopener">ePrint 2025/195</a>
          </li>
          <li>
            <strong>Rejection-sampling leakage →</strong> Zhou, Wang, Sun &amp; Yu, <em>Rejected Signatures'
            Challenges Pose New Challenges: Key Recovery of CRYSTALS-Dilithium via Side-Channel
            Attacks</em>, IACR TCHES 2025(4):817&ndash;847 &mdash; a power side-channel on rejected
            signatures, not a fault.
            <a href="https://eprint.iacr.org/2025/214" target="_blank" rel="noopener">ePrint 2025/214</a> ·
            <a href="https://doi.org/10.46586/tches.v2025.i4.817-847" target="_blank" rel="noopener">doi:10.46586/tches.v2025.i4.817-847</a>
          </li>
          <li>
            <strong>KyberSlash timing →</strong> Bernstein et al., <em>Exploiting secret-dependent division
            timings in Kyber implementations</em>, TCHES 2025, pp. 209–234.
            <a href="https://doi.org/10.46586/tches.v2025.i2.209-234" target="_blank" rel="noopener">Journal DOI</a>
          </li>
          <li>
            <strong>Loop-abort faults →</strong> Espitau, Fouque, Gérard &amp; Tibouchi, <em>Loop-Abort Faults
            on Lattice-Based Fiat–Shamir and Hash-and-Sign Signatures</em>, SAC 2016.
            <a href="https://eprint.iacr.org/2016/449" target="_blank" rel="noopener">ePrint 2016/449</a>
          </li>
        </ul>
      </div>
    </section>

  </main>
`;

// The Challenge panel (static in index.html) is the last exhibit, so it closes <main>.
// Further reading, Related demos and the scripture footer follow <main> in index.html.
const challengeShell = document.getElementById('challenge');
if (challengeShell) app.querySelector('main')?.append(challengeShell);

/**
 * Attacks 2 to 4 are inside closed <details>. Not every browser opens one when a link
 * leads to its content, so the page opens it.
 */
function openSectionAround(target: HTMLElement | null | undefined): void {
  const section = target?.closest('details');
  if (section) section.open = true;
}

/**
 * Underline the strip cell of the exhibit being read: the last exhibit whose top has
 * scrolled above a line near the top of the window, or the first exhibit before that.
 */
function followStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip a.exhibit-strip-item'));
  const targets = EXHIBITS.map(({ id }) => document.getElementById(id));
  links.forEach((link, i) => link.addEventListener('click', () => openSectionAround(targets[i])));
  let queued = false;
  const update = (): void => {
    queued = false;
    const line = Math.max(100, window.innerHeight * 0.3);
    let current = 0;
    targets.forEach((target, i) => {
      // An attack in a closed section can have no box. Its top then reads 0, which is not a position.
      if (target && target.getClientRects().length > 0 && target.getBoundingClientRect().top <= line) current = i;
    });
    links.forEach((link, i) => {
      if (i === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  const queue = (): void => {
    if (queued) return;
    queued = true;
    window.requestAnimationFrame(update);
  };
  window.addEventListener('scroll', queue, { passive: true });
  window.addEventListener('resize', queue);
  update();
}

followStrip();

type Theme = 'dark' | 'light';

type TimingKey = 'vulnerable' | 'constant-time';

type RejectionEntry = {
  y: Int32Array;
  z: Int32Array;
  status?: 'accepted' | 'rejected';
  maxCoeff: number;
  wouldReject?: boolean;
  faulted?: boolean;
};

function must<T extends Element>(selector: string): T {
  const element = document.querySelector<T>(selector);
  if (!element) {
    throw new Error(`Missing element: ${selector}`);
  }
  return element;
}

function formatNumber(value: number, digits = 2): string {
  return Number.isFinite(value) ? value.toFixed(digits) : '0.00';
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

/** Yield to the browser so a pending DOM update actually paints before heavy work. */
function nextFrame(): Promise<void> {
  return new Promise((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
  });
}

/** Run `work` while the button shows a busy state and is disabled, then restore it. */
async function withBusy<T>(button: HTMLButtonElement, label: string, work: () => Promise<T>): Promise<T> {
  const original = button.textContent;
  button.disabled = true;
  button.dataset.busy = 'true';
  button.textContent = label;
  await nextFrame();
  try {
    return await work();
  } finally {
    button.disabled = false;
    delete button.dataset.busy;
    button.textContent = original;
  }
}

function clearPlot(canvas: HTMLCanvasElement): CanvasRenderingContext2D {
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('2D canvas unavailable');
  }

  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#041008';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.strokeStyle = 'rgba(0, 255, 102, 0.14)';
  ctx.lineWidth = 1;

  for (let x = 0; x <= canvas.width; x += 50) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, canvas.height);
    ctx.stroke();
  }

  for (let y = 0; y <= canvas.height; y += 40) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(canvas.width, y);
    ctx.stroke();
  }

  return ctx;
}

function valueRange(seriesList: number[][]): { min: number; max: number } {
  const values = seriesList.flat();
  const min = Math.min(...values);
  const max = Math.max(...values);
  if (!Number.isFinite(min) || !Number.isFinite(max) || min === max) {
    return { min: -1, max: 1 };
  }
  return { min, max };
}

/**
 * Draw the Attack-1 power trace: the first few noisy traces (green), the
 * noise-free Hamming-weight curve they wiggle around (amber), and — when a
 * sample is focused — a vertical cursor plus a dot on the HW curve. This is the
 * visible half of the "power tracks Hamming weight" link; the butterfly card
 * highlight is the other half, driven by the same cursorSample.
 */
function drawTracePlot(
  canvas: HTMLCanvasElement,
  traces: number[][],
  hwCurve: number[],
  cursorSample: number | null,
): void {
  const allSeries = hwCurve.length ? traces.concat([hwCurve]) : traces;
  const ctx = clearPlot(canvas);
  const { min, max } = valueRange(allSeries.length ? allSeries : [[0, 1]]);
  const pad = 18;
  const usableHeight = canvas.height - pad * 2;
  const usableWidth = canvas.width - pad * 2;
  const greens = ['#00ff66', '#24d97a', '#47c98a', '#8be3a8', '#d0ffde'];

  const xAt = (index: number, len: number): number =>
    pad + (index / Math.max(len - 1, 1)) * usableWidth;
  const yAt = (value: number): number =>
    pad + usableHeight - ((value - min) / Math.max(max - min, 1e-9)) * usableHeight;

  // Noisy traces first, thin.
  traces.forEach((series, seriesIndex) => {
    ctx.beginPath();
    ctx.lineWidth = 1.2;
    ctx.strokeStyle = greens[seriesIndex] ?? '#00ff66';
    series.forEach((value, index) => {
      const x = xAt(index, series.length);
      const y = yAt(value);
      index === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.stroke();
  });

  // Noise-free Hamming-weight curve on top, bright + dashed so it reads as "the
  // real signal under the noise".
  if (hwCurve.length) {
    ctx.beginPath();
    ctx.lineWidth = 2.6;
    ctx.strokeStyle = '#ffaa00';
    ctx.setLineDash([6, 4]);
    hwCurve.forEach((value, index) => {
      const x = xAt(index, hwCurve.length);
      const y = yAt(value);
      index === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.stroke();
    ctx.setLineDash([]);
  }

  // Focused-sample cursor: a vertical line + a dot on the HW curve, the visible
  // end of the connector to the butterfly card below.
  if (cursorSample !== null && hwCurve.length) {
    const len = hwCurve.length;
    const idx = clamp(cursorSample, 0, len - 1);
    const x = xAt(idx, len);
    ctx.strokeStyle = 'rgba(255, 51, 102, 0.9)';
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    ctx.moveTo(x, pad - 8);
    ctx.lineTo(x, canvas.height - pad + 8);
    ctx.stroke();
    const dotY = yAt(hwCurve[idx] ?? 0);
    ctx.fillStyle = '#ff3366';
    ctx.beginPath();
    ctx.arc(x, dotY, 4.5, 0, Math.PI * 2);
    ctx.fill();
  }
}

function drawHistogram(
  canvas: HTMLCanvasElement,
  values: number[],
  highlightValue?: number,
  secondaryValues?: number[],
): void {
  const ctx = clearPlot(canvas);
  const bins = 48;
  const combined = secondaryValues ? values.concat(secondaryValues) : values;
  const min = Math.min(...combined);
  const max = Math.max(...combined);
  const span = Math.max(max - min, 1);
  const binWidth = span / bins;
  const primary = new Array<number>(bins).fill(0);
  const secondary = new Array<number>(bins).fill(0);

  values.forEach((value) => {
    const idx = clamp(Math.floor((value - min) / binWidth), 0, bins - 1);
    primary[idx] += 1;
  });

  (secondaryValues ?? []).forEach((value) => {
    const idx = clamp(Math.floor((value - min) / binWidth), 0, bins - 1);
    secondary[idx] += 1;
  });

  // Normalize each series to its own peak so the two distributions are
  // compared by shape, not by sample count (the accepted and faulted sets
  // legitimately differ in size).
  const maxPrimary = Math.max(...primary, 1);
  const maxSecondary = Math.max(...secondary, 1);

  for (let i = 0; i < bins; i += 1) {
    const x = 12 + (i / bins) * (canvas.width - 24);
    const width = (canvas.width - 24) / bins - 2;
    const h1 = (primary[i] / maxPrimary) * (canvas.height - 32);
    const h2 = (secondary[i] / maxSecondary) * (canvas.height - 32);

    ctx.fillStyle = 'rgba(0, 212, 255, 0.55)';
    ctx.fillRect(x, canvas.height - 12 - h1, width, h1);

    if (secondaryValues) {
      ctx.fillStyle = 'rgba(255, 51, 102, 0.55)';
      ctx.fillRect(x, canvas.height - 12 - h2, width, h2);
    }
  }

  if (typeof highlightValue === 'number') {
    // Draw the ±bound as dashed guide lines so the faulted tails that spill
    // past the rejection boundary are unmistakable.
    ctx.strokeStyle = '#ffd166';
    ctx.lineWidth = 1.5;
    ctx.setLineDash([5, 4]);
    for (const bound of [highlightValue, -highlightValue]) {
      const x = 12 + ((bound - min) / span) * (canvas.width - 24);
      if (x < 12 || x > canvas.width - 12) {
        continue;
      }
      ctx.beginPath();
      ctx.moveTo(x, 10);
      ctx.lineTo(x, canvas.height - 10);
      ctx.stroke();
    }
    ctx.setLineDash([]);
  }
}

function drawCorrelationPlot(canvas: HTMLCanvasElement, scores: Float64Array, secretKey: number): void {
  const ctx = clearPlot(canvas);
  const values = Array.from(scores, (score) => Math.abs(score));
  const maxValue = Math.max(...values, 1e-9);
  const pad = 16;

  ctx.beginPath();
  ctx.lineWidth = 1.4;
  ctx.strokeStyle = 'rgba(255, 170, 0, 0.5)';

  values.forEach((value, index) => {
    const x = pad + (index / Math.max(values.length - 1, 1)) * (canvas.width - pad * 2);
    const y = canvas.height - pad - (value / maxValue) * (canvas.height - pad * 2);
    if (index === 0) {
      ctx.moveTo(x, y);
    } else {
      ctx.lineTo(x, y);
    }
  });

  ctx.stroke();

  // The true-key spike, now called out directly so a newcomer sees WHERE to look
  // and WHY it wins: a full-height line, a dot at its peak, and a label naming
  // the recovered coefficient.
  const spikeX = pad + (secretKey / Math.max(values.length - 1, 1)) * (canvas.width - pad * 2);
  const spikeVal = values[secretKey] ?? 0;
  const spikeY = canvas.height - pad - (spikeVal / maxValue) * (canvas.height - pad * 2);
  const winner = values.every((v, k) => k === secretKey || v <= spikeVal);

  ctx.strokeStyle = '#ff3366';
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(spikeX, 8);
  ctx.lineTo(spikeX, canvas.height - 8);
  ctx.stroke();

  ctx.fillStyle = '#ff3366';
  ctx.beginPath();
  ctx.arc(spikeX, spikeY, 5, 0, Math.PI * 2);
  ctx.fill();

  // Callout label near the peak, flipped to whichever side has room.
  const label = winner ? `sk[0]=${secretKey} — the winning spike` : `sk[0]=${secretKey} — true key (not yet leading)`;
  ctx.font = '700 12px Inter, "Segoe UI", sans-serif';
  // measureText may be absent/stubbed (e.g. the jsdom recording context); fall
  // back to an estimate so the callout still positions without throwing.
  const textW = ctx.measureText(label)?.width ?? label.length * 6.5;
  const leftSide = spikeX + 10 + textW > canvas.width - pad;
  const labelX = leftSide ? spikeX - 10 - textW : spikeX + 10;
  const labelY = clamp(spikeY - 8, 20, canvas.height - 12);
  ctx.fillStyle = 'rgba(4, 16, 8, 0.85)';
  ctx.fillRect(labelX - 4, labelY - 13, textW + 8, 18);
  ctx.fillStyle = '#ffd0da';
  ctx.fillText(label, labelX, labelY);
}

function drawGrowthPlot(
  canvas: HTMLCanvasElement,
  counts: number[],
  trueScores: number[],
  noiseFloor: number[],
): void {
  const ctx = clearPlot(canvas);
  if (counts.length === 0) {
    return;
  }
  const pad = 20;
  const usableW = canvas.width - pad * 2;
  const usableH = canvas.height - pad * 2;
  const maxCount = Math.max(...counts, 1);
  const maxY = Math.max(...trueScores, ...noiseFloor, 0.1);

  const xAt = (count: number): number => pad + (count / maxCount) * usableW;
  const yAt = (value: number): number => pad + usableH - (value / maxY) * usableH;

  const plot = (values: number[], color: string, dash: number[]): void => {
    ctx.beginPath();
    ctx.lineWidth = 2;
    ctx.strokeStyle = color;
    ctx.setLineDash(dash);
    values.forEach((value, index) => {
      const x = xAt(counts[index] ?? 0);
      const y = yAt(value);
      if (index === 0) {
        ctx.moveTo(x, y);
      } else {
        ctx.lineTo(x, y);
      }
    });
    ctx.stroke();
    ctx.setLineDash([]);
  };

  // Noise floor first (behind), then the true-key curve on top.
  plot(noiseFloor, '#7fd0ff', [7, 5]);
  plot(trueScores, '#ff3366', []);
}

function updateThemeToggle(theme: Theme): void {
  themeButton.textContent = theme === 'dark' ? '🌙' : '☀️';
  themeButton.setAttribute(
    'aria-label',
    theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode',
  );
}

function toggleTheme(): void {
  const current = (document.documentElement.getAttribute('data-theme') ?? 'dark') as Theme;
  const next: Theme = current === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('theme', next);
  updateThemeToggle(next);
}

const themeButton = must<HTMLButtonElement>('#theme-toggle');
updateThemeToggle((document.documentElement.getAttribute('data-theme') ?? 'dark') as Theme);
themeButton.addEventListener('click', toggleTheme);

const traceCanvas = must<HTMLCanvasElement>('#trace-canvas');
const cpaCanvas = must<HTMLCanvasElement>('#cpa-canvas');
const cpaGrowthCanvas = must<HTMLCanvasElement>('#cpa-growth-canvas');
const rejectionCanvas = must<HTMLCanvasElement>('#rejection-canvas');
const timingCanvas = must<HTMLCanvasElement>('#timing-canvas');
const timingChartModel = must<HTMLSpanElement>('#timing-chart-model');
const timingCounts = must<HTMLDetailsElement>('#timing-counts');
const timingCountsCaption = must<HTMLTableCaptionElement>('#timing-counts caption');
const timingCountsBody = must<HTMLTableSectionElement>('#timing-counts tbody');
const nonceCanvas = must<HTMLCanvasElement>('#nonce-canvas');
const dimensionCanvas = must<HTMLCanvasElement>('#dimension-canvas');
const traceHover = must<HTMLDivElement>('#trace-hover');
const butterflyGrid = must<HTMLDivElement>('#butterfly-grid');
const cpaResults = must<HTMLDivElement>('#cpa-results');
const normalLog = must<HTMLDivElement>('#normal-log');
const faultedLog = must<HTMLDivElement>('#faulted-log');
const recoveryPanel = must<HTMLDivElement>('#recovery-panel');
const timingResults = must<HTMLDivElement>('#timing-results');
const abortReadout = must<HTMLDivElement>('#abort-readout');
const loopAbortResults = must<HTMLDivElement>('#loopabort-results');

const skSlider = must<HTMLInputElement>('#sk-slider');
const ctSlider = must<HTMLInputElement>('#ct-slider');
const noiseSlider = must<HTMLInputElement>('#noise-slider');
const traceCountSlider = must<HTMLInputElement>('#trace-count-slider');
const skValue = must<HTMLSpanElement>('#sk-value');
const ctValue = must<HTMLSpanElement>('#ct-value');
const noiseValue = must<HTMLSpanElement>('#noise-value');
const traceCountValue = must<HTMLSpanElement>('#trace-count-value');

const traceState = {
  secret: 1234,
  baseCipher: 567,
  noise: 0.5,
  count: 100,
  ciphertexts: [] as number[],
  traces: [] as Float64Array[],
  // The noise-free Hamming-weight signal the first trace wiggles around, so the
  // "power = HW + noise" claim is drawn, not just asserted.
  hwCurve: new Float64Array(0) as Float64Array,
};
let traceRevision = 0;

function retireTraceEvidence(message: string): void {
  traceRevision += 1;
  traceState.traces = [];
  clearPlot(traceCanvas);
  clearPlot(cpaCanvas);
  clearPlot(cpaGrowthCanvas);
  butterflyGrid.replaceChildren();
  traceHover.textContent = 'No current sample. Focus the redrawn trace and use the arrow keys to inspect it.';
  cpaResults.textContent = message;
}

let rejectionSecret = new Int32Array(Array.from({ length: 256 }, () => randomIntInclusive(-ML_DSA_PARAMS.eta, ML_DSA_PARAMS.eta)));
let rejectionChallenge = new Int32Array(Array.from({ length: 256 }, () => (randomIntInclusive(0, 1) === 0 ? -1 : 1)));
let normalEntries: RejectionEntry[] = [];
let faultedEntries: RejectionEntry[] = [];
const timingState: Partial<Record<TimingKey, ClusterExperiment>> = {};

function renderSliderValues(): void {
  skValue.textContent = skSlider.value;
  ctValue.textContent = ctSlider.value;
  noiseValue.textContent = noiseSlider.value;
  traceCountValue.textContent = traceCountSlider.value;
}

[skSlider, ctSlider, noiseSlider, traceCountSlider].forEach((input) => {
  input.addEventListener('input', () => {
    renderSliderValues();
    retireTraceEvidence('Settings changed. No current correlation result.');
  });
});
renderSliderValues();

// Live feedback: releasing the noise (or setup) slider regenerates the traces so
// the learner watches the amber Hamming-weight signal disappear into the noise as
// σ rises — the SNR trade-off felt by dragging, not by re-clicking "Generate".
// Fires on `change` (pointer release), not every `input` tick, to stay cheap.
[skSlider, ctSlider, noiseSlider, traceCountSlider].forEach((input) => {
  input.addEventListener('change', () => {
    void generateTraces();
  });
});

function renderButterflies(secret: number, cipher: number): void {
  // Render straight from the SAME leakage stages that generate the power trace,
  // so butterfly card `s` owns trace samples 3s, 3s+1, 3s+2 exactly. Each <p>
  // carries data-sample so a hovered trace point can light up its source line.
  const stages = leakageStages(secret, cipher);

  butterflyGrid.innerHTML = stages.map((stage, index) => {
    const [wHW, plusHW, minusHW] = stage.weights;
    const hot = Math.max(wHW, plusHW, minusHW) >= 8 ? 'hot' : '';
    const base = index * 3;

    return `
      <article class="butterfly-card ${hot}" data-stage="${index}">
        <h4>Stage ${index + 1} <span class="bf-samples">samples ${base}–${base + 2}</span></h4>
        <p>zeta = ${stage.zeta}</p>
        <p data-sample="${base}">w·b = ${stage.wB} (HW ${wHW})</p>
        <p data-sample="${base + 1}">a + wb = ${stage.plus} (HW ${plusHW})</p>
        <p data-sample="${base + 2}">a − wb = ${stage.minus} (HW ${minusHW})</p>
      </article>
    `;
  }).join('');
}

async function generateTraces(): Promise<void> {
  retireTraceEvidence('Generating synthetic traces. No current correlation result.');
  const revision = traceRevision;
  traceState.secret = Number(skSlider.value);
  traceState.baseCipher = Number(ctSlider.value);
  traceState.noise = Number(noiseSlider.value);
  traceState.count = Number(traceCountSlider.value);
  traceState.ciphertexts = Array.from(
    { length: traceState.count },
    (_, index) => (traceState.baseCipher + index * 37) % Q,
  );
  const traces: Float64Array[] = [];
  for (const ct of traceState.ciphertexts) {
    traces.push(await simulatePowerTrace(traceState.secret, ct, traceState.noise));
  }
  if (revision !== traceRevision) return;
  traceState.traces = traces;

  // The butterfly cards and the noise-free curve must describe the SAME
  // (secret, cipher) pair the FIRST drawn trace uses, so the hover linkage lines
  // up sample-for-sample.
  const firstCipher = traceState.ciphertexts[0] ?? traceState.baseCipher;
  traceState.hwCurve = hammingWeightCurve(traceState.secret, firstCipher);

  redrawTrace(null);
  renderButterflies(traceState.secret, firstCipher);
  traceHover.textContent = 'Focus the chart and use the arrow keys to inspect a sample from the first trace.';
  cpaResults.textContent = 'Traces generated. No current correlation result.';
}

// Power-trace readout, reachable by mouse, touch, AND keyboard so the exhibit
// meets WCAG 2.1.1 and works on mobile. `traceCursor` is the focused sample.
let traceCursor = 0;

/** Redraw the trace canvas, optionally with a cursor marker at `cursorSample`. */
function redrawTrace(cursorSample: number | null): void {
  const visible = traceState.traces.slice(0, 5).map((trace) => Array.from(trace));
  drawTracePlot(traceCanvas, visible, Array.from(traceState.hwCurve), cursorSample);
}

/** Light up the butterfly card (and the exact intermediate line) a sample came
 * from, so the hovered power point is visibly tied to the Hamming weight that
 * produced it. Clears when `sampleIndex` is null. */
function highlightButterflyForSample(sampleIndex: number | null): void {
  butterflyGrid.querySelectorAll('.butterfly-card').forEach((card) => {
    card.classList.remove('linked');
    card.querySelectorAll('p[data-sample]').forEach((p) => p.classList.remove('linked-row'));
  });
  if (sampleIndex === null) {
    return;
  }
  const stage = Math.floor(sampleIndex / 3);
  const card = butterflyGrid.querySelector<HTMLElement>(`.butterfly-card[data-stage="${stage}"]`);
  if (card) {
    card.classList.add('linked');
    card.querySelector(`p[data-sample="${sampleIndex}"]`)?.classList.add('linked-row');
  }
}

function showTraceSample(sampleIndex: number): void {
  const trace = traceState.traces[0];
  if (!trace) {
    return;
  }
  traceCursor = clamp(sampleIndex, 0, trace.length - 1);
  const power = trace[traceCursor] ?? 0;
  const clean = traceState.hwCurve[traceCursor] ?? 0;
  const noise = power - clean;
  const stage = Math.floor(traceCursor / 3);
  const part = ['w·b', 'a + wb', 'a − wb'][traceCursor % 3] ?? '';
  traceHover.textContent =
    `Sample ${traceCursor} of ${trace.length - 1} — from butterfly stage ${stage + 1} (${part}): ` +
    `power ${formatNumber(power, 3)} = Hamming-weight signal ${formatNumber(clean, 3)} ` +
    `${noise >= 0 ? '+' : '−'} noise ${formatNumber(Math.abs(noise), 3)}. Highlighted below.`;
  redrawTrace(traceCursor);
  highlightButterflyForSample(traceCursor);
}

function sampleFromClientX(clientX: number): number {
  const trace = traceState.traces[0];
  if (!trace) {
    return 0;
  }
  const rect = traceCanvas.getBoundingClientRect();
  return Math.round(((clientX - rect.left) / Math.max(rect.width, 1)) * (trace.length - 1));
}

traceCanvas.addEventListener('mousemove', (event) => {
  showTraceSample(sampleFromClientX(event.clientX));
});

traceCanvas.addEventListener('touchmove', (event) => {
  const touch = event.touches[0];
  if (!touch) {
    return;
  }
  event.preventDefault(); // keep the readout from scrolling the page
  showTraceSample(sampleFromClientX(touch.clientX));
}, { passive: false });

traceCanvas.addEventListener('mouseleave', () => {
  redrawTrace(null);
  highlightButterflyForSample(null);
});

traceCanvas.addEventListener('keydown', (event) => {
  const trace = traceState.traces[0];
  if (!trace) {
    return;
  }
  const step = event.key === 'ArrowLeft' ? -1 : event.key === 'ArrowRight' ? 1
    : event.key === 'Home' ? -trace.length : event.key === 'End' ? trace.length : 0;
  if (step === 0) {
    return;
  }
  event.preventDefault();
  showTraceSample(traceCursor + step);
});

must<HTMLButtonElement>('#generate-traces-btn').addEventListener('click', () => {
  void generateTraces();
});

const runCpaButton = must<HTMLButtonElement>('#run-cpa-btn');
runCpaButton.addEventListener('click', () => {
  if (traceState.traces.length === 0) return;
  const revision = traceRevision;
  void withBusy(runCpaButton, 'Running CPA…', async () => {
    if (revision !== traceRevision) return;
    clearPlot(cpaCanvas);
    clearPlot(cpaGrowthCanvas);
    cpaResults.textContent = 'Calculating sample correlations. No current correlation result.';
    await nextFrame();
    if (revision !== traceRevision) return;

    const scores = correlationPowerAnalysis(traceState.traces, traceState.ciphertexts, 1);
    const ranked = Array.from(scores, (score, key) => ({ key, score: Math.abs(score) }))
      .sort((left, right) => right.score - left.score)
      .slice(0, 5);

    drawCorrelationPlot(cpaCanvas, scores, traceState.secret);

    const growth = cpaCorrelationGrowth(
      traceState.traces,
      traceState.ciphertexts,
      traceState.secret,
      1,
    );
    drawGrowthPlot(cpaGrowthCanvas, growth.counts, growth.trueScores, growth.noiseFloor);

    const recovered = ranked[0]?.key === traceState.secret;
    const margin = ranked.length > 1 ? (ranked[0]!.score - ranked[1]!.score) : 0;

    cpaResults.innerHTML = `
      <p><strong>Best correlation:</strong> k = ${ranked[0]?.key} (${formatNumber(ranked[0]?.score ?? 0, 3)})</p>
      <p><strong>Planted coefficient:</strong> ${traceState.secret} ${recovered ? '✓ ranked first in this sample' : '• did not rank first in this sample'}</p>
      <p class="small-text">Lead over 2nd-best hypothesis: ${formatNumber(margin, 3)}</p>
      <ul>
        ${ranked.map((entry) => `<li>k = ${entry.key} → ${formatNumber(entry.score, 3)}</li>`).join('')}
      </ul>
    `;
  });
});

function flattenCoefficients(entries: RejectionEntry[], limit = 4000): number[] {
  return entries.flatMap((entry) => Array.from(entry.z).slice(0, 32)).slice(0, limit);
}

function renderRejectionLogs(): void {
  if (normalEntries.length === 0) {
    normalLog.innerHTML = 'No modeled signing attempts run yet.';
  } else {
    const accepted = normalEntries.filter((entry) => entry.status === 'accepted').length;
    normalLog.innerHTML = `
      <p class="small-text">${accepted} of ${normalEntries.length} attempts accepted by the toy z check. ${normalEntries.length - accepted} discarded. Each accepted z has a maximum absolute coefficient below γ₁−β.</p>
      <ul>${normalEntries.slice(0, 8).map((entry, index) => `<li>Attempt ${index + 1}: z_max = ${entry.maxCoeff} ${entry.status === 'accepted' ? '✓ Accept' : '✗ Reject'}</li>`).join('')}</ul>`;
  }

  if (faultedEntries.length === 0) {
    faultedLog.innerHTML = 'No faulted signatures collected yet.';
  } else {
    const leaked = faultedEntries.filter((entry) => entry.wouldReject).length;
    const pct = formatNumber((leaked / faultedEntries.length) * 100, 0);
    faultedLog.innerHTML = `
      <p class="small-text">${leaked} of ${faultedEntries.length} released signatures (${pct}%) exceed the γ₁−β bound a correct signer would have rejected.</p>
      <ul>${faultedEntries.slice(0, 8).map((entry, index) => `<li>Signature ${index + 1}: z_max = ${entry.maxCoeff} ${entry.wouldReject ? '⚠ over bound — leaked' : '• within bound — released'}</li>`).join('')}</ul>`;
  }

  const normalValues = flattenCoefficients(normalEntries.filter((entry) => entry.status === 'accepted'));
  const faultValues = flattenCoefficients(faultedEntries);

  if (normalValues.length > 0 || faultValues.length > 0) {
    drawHistogram(rejectionCanvas, normalValues, ML_DSA_PARAMS.gamma1 - ML_DSA_PARAMS.beta, faultValues);
  } else {
    clearPlot(rejectionCanvas);
  }
}

const normalSignButton = must<HTMLButtonElement>('#normal-sign-btn');
const faultedSignButton = must<HTMLButtonElement>('#faulted-sign-btn');
const recoverButton = must<HTMLButtonElement>('#recover-btn');
const rejectionButtons = [normalSignButton, faultedSignButton, recoverButton];
let rejectionBusy = false;

async function withRejectionRun(
  button: HTMLButtonElement,
  label: string,
  work: () => Promise<void>,
): Promise<void> {
  if (rejectionBusy) return;
  rejectionBusy = true;
  for (const control of rejectionButtons) control.disabled = true;
  try {
    await withBusy(button, label, work);
  } finally {
    for (const control of rejectionButtons) control.disabled = false;
    rejectionBusy = false;
  }
}

function clearFaultedEvidence(): void {
  faultedEntries = [];
  recoveryPanel.textContent = 'Recovery panel idle.';
  renderRejectionLogs();
}

normalSignButton.addEventListener('click', () => {
  void withRejectionRun(normalSignButton, 'Signing…', async () => {
    rejectionSecret = new Int32Array(Array.from({ length: 256 }, () => randomIntInclusive(-ML_DSA_PARAMS.eta, ML_DSA_PARAMS.eta)));
    rejectionChallenge = new Int32Array(Array.from({ length: 256 }, () => (randomIntInclusive(0, 1) === 0 ? -1 : 1)));
    normalEntries = [];
    clearFaultedEvidence();
    normalEntries = await signWithRejection(rejectionSecret, rejectionChallenge, ML_DSA_PARAMS, 300);
    renderRejectionLogs();
  });
});

faultedSignButton.addEventListener('click', () => {
  void withRejectionRun(faultedSignButton, 'Simulating…', async () => {
    if (normalEntries.length === 0) {
      rejectionSecret = new Int32Array(Array.from({ length: 256 }, () => randomIntInclusive(-ML_DSA_PARAMS.eta, ML_DSA_PARAMS.eta)));
      rejectionChallenge = new Int32Array(Array.from({ length: 256 }, () => (randomIntInclusive(0, 1) === 0 ? -1 : 1)));
    }
    clearFaultedEvidence();
    faultedEntries = await signWithFaultedRejection(rejectionSecret, rejectionChallenge, ML_DSA_PARAMS, 300);
    renderRejectionLogs();
  });
});

recoverButton.addEventListener('click', () => {
  void withRejectionRun(recoverButton, 'Estimating toy polynomial…', async () => {
    clearFaultedEvidence();
    await runRecovery();
  });
});

const RECOVERY_SIGNATURE_COUNT = 8000;

async function runRecovery(): Promise<void> {
  recoveryPanel.innerHTML = `<p>Collecting ${RECOVERY_SIGNATURE_COUNT.toLocaleString()} faulted signatures and averaging out the random nonce…</p>`;
  await nextFrame();

  faultedEntries = await signWithFaultedRejection(
    rejectionSecret,
    rejectionChallenge,
    ML_DSA_PARAMS,
    RECOVERY_SIGNATURE_COUNT,
    (pct) => {
      recoveryPanel.innerHTML = `<p>Collecting faulted signatures… ${formatNumber(pct, 0)}%</p>`;
    },
  );
  renderRejectionLogs();
  recoveryPanel.innerHTML = '<p>Solving for s₁ across 256 coefficients…</p>';
  await nextFrame();

  const recovery = recoverFromFaultySignatures(
    faultedEntries.map((entry) => entry.z),
    Array.from({ length: faultedEntries.length }, () => rejectionChallenge),
    ML_DSA_PARAMS,
  );

  let correct = 0;
  for (let index = 0; index < rejectionSecret.length; index += 1) {
    if (recovery.recovered[index] === rejectionSecret[index]) {
      correct += 1;
    }
  }

  const rate = (correct / rejectionSecret.length) * 100;
  recoveryPanel.innerHTML = `
    <p><strong>Toy polynomial recovery rate:</strong> ${formatNumber(rate, 1)}% — ${correct} of ${rejectionSecret.length} coefficients of one toy s₁ polynomial matched (uniform guessing averages 20%). This estimate covers one polynomial.</p>
    <p>Sample recovery:</p>
    <ul>
      ${Array.from({ length: 8 }, (_, index) => `<li>s₁[${index}] ≈ ${recovery.recovered[index]} (actual ${rejectionSecret[index]}) • rounding proximity ${formatNumber(recovery.proximity[index] ?? 0, 2)}</li>`).join('')}
    </ul>
    <p><strong>Countermeasure scope:</strong> for the z-bound bypass illustrated here, a complete signer
      can check the output with sign-then-verify. This toy does not implement a complete signer or verifier.</p>
    <p><a href="https://eprint.iacr.org/2026/2567" target="_blank" rel="noreferrer">Meng, ePrint 2026/2567
      (21 October 2026)</a> is a preprint reporting that a second-check skip can still pass final verification
      in the evaluated reference implementation. Complementary checks cover the tested fault paths,
      not every possible fault. These implementation results are not a mathematical break of ML-DSA.</p>
  `;
}

const CLUSTER_REPETITIONS = 4000;
const timingLabels = {
  vulnerable: 'Variable-step divide',
  'constant-time': 'Fixed-step control',
} satisfies Record<TimingKey, string>;

/** Plot integer step counts on a shared scale across both models. */
function drawClusterHistogram(experiment: ClusterExperiment, kind: TimingKey): void {
  const ctx = clearPlot(timingCanvas);
  const title = timingLabels[kind];
  timingChartModel.textContent = `Showing: ${title}.`;
  timingCanvas.setAttribute('aria-label', `${title}: modeled operation steps for two planted dividend classes`);

  const maxSteps = Math.max(3, ...experiment.small, ...experiment.large);
  const binCounts = (values: number[]): number[] => {
    const bins = Array<number>(maxSteps).fill(0);
    for (const n of values) bins[n - 1] += 1;
    return bins;
  };

  const small = binCounts(experiment.small);
  const large = binCounts(experiment.large);
  timingCountsCaption.textContent = `${title}: samples at each modeled step count`;
  timingCountsBody.innerHTML = small.map((count, i) =>
    `<tr><th scope="row">${i + 1}</th><td>${count}</td><td>${large[i]}</td></tr>`
  ).join('');
  timingCounts.hidden = false;

  const peak = Math.max(experiment.small.length, experiment.large.length, 1);
  const plotBottom = timingCanvas.height - 27;
  const binWidth = (timingCanvas.width - 24) / maxSteps;
  const barWidth = binWidth * 0.24;

  for (let i = 0; i < maxSteps; i += 1) {
    const x = 12 + (i + 0.5) * binWidth;
    const smallHeight = (small[i] / peak) * (plotBottom - 12);
    const largeHeight = (large[i] / peak) * (plotBottom - 12);
    ctx.fillStyle = '#00d4ff';
    ctx.fillRect(x - barWidth, plotBottom - smallHeight, barWidth, smallHeight);
    ctx.fillStyle = '#ff3366';
    ctx.fillRect(x, plotBottom - largeHeight, barWidth, largeHeight);
    ctx.fillStyle = '#e7f7ee';
    ctx.textAlign = 'center';
    ctx.font = '16px monospace';
    ctx.fillText(String(i + 1), x, plotBottom + 19);
  }
}

function renderTimingReport(): void {
  const vulnerable = timingState.vulnerable;
  const constant = timingState['constant-time'];

  const line = (label: string, x?: ClusterExperiment): string => {
    if (!x) return '';
    const gap = Math.abs(x.meanLarge - x.meanSmall);
    return `<p><strong>${label}:</strong> small-dividend mean ${formatNumber(x.meanSmall, 1)},
      large-dividend mean ${formatNumber(x.meanLarge, 1)}, mean gap ${formatNumber(gap, 1)} modeled steps.</p>`;
  };

  const blocks = [line(timingLabels.vulnerable, vulnerable), line(timingLabels['constant-time'], constant)].filter(Boolean);
  const comparison = vulnerable && constant
    ? '<p>The fixed-step control uses three steps for every sample by construction.</p>'
    : '<p>Run both models to compare their mean gaps.</p>';

  timingResults.innerHTML = blocks.join('') + comparison;
}

const vulnerableButton = must<HTMLButtonElement>('#run-vulnerable-btn');
const constantButton = must<HTMLButtonElement>('#run-constant-btn');

/**
 * Run the cluster experiment. Prefer a Web Worker so the model runs off the main
 * thread; fall back to a synchronous call when Worker is unavailable (e.g. the
 * jsdom test realm). Either way the numbers come from runClusterExperiment.
 */
function runClusterInWorker(kind: TimingKey): Promise<ClusterExperiment> {
  if (typeof Worker === 'undefined') {
    return Promise.resolve(runClusterExperiment(kind, CLUSTER_REPETITIONS));
  }
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./timing.worker.ts', import.meta.url), { type: 'module' });
    worker.addEventListener('message', (event: MessageEvent<ClusterExperiment>) => {
      resolve(event.data);
      worker.terminate();
    });
    worker.addEventListener('error', (event) => {
      reject(event.error ?? new Error('timing worker failed'));
      worker.terminate();
    });
    const request: TimingWorkerRequest = { implementation: kind, repetitions: CLUSTER_REPETITIONS };
    worker.postMessage(request);
  });
}

async function runTiming(kind: TimingKey): Promise<void> {
  vulnerableButton.disabled = true;
  constantButton.disabled = true;
  delete timingState[kind];
  clearPlot(timingCanvas);
  timingCanvas.setAttribute('aria-label', 'No timing model chart is currently shown');
  timingChartModel.textContent = 'Model running. No current chart.';
  timingCounts.hidden = true;
  timingCountsBody.replaceChildren();
  timingResults.innerHTML = `<p>Running the ${timingLabels[kind].toLowerCase()} model…</p>`;
  await nextFrame();
  try {
    const result = await runClusterInWorker(kind);
    timingState[kind] = result;
    drawClusterHistogram(result, kind);
    renderTimingReport();
  } catch {
    timingChartModel.textContent = 'Model incomplete. No current chart.';
    timingResults.textContent = 'The model did not finish. Run it again to get a new result.';
  } finally {
    vulnerableButton.disabled = false;
    constantButton.disabled = false;
  }
}

vulnerableButton.addEventListener('click', () => {
  void runTiming('vulnerable');
});

constantButton.addEventListener('click', () => {
  void runTiming('constant-time');
});

// ---------------------------------------------------------------------------
// Attack 4 — loop-abort fault on ExpandMask
// ---------------------------------------------------------------------------

const abortSlider = must<HTMLInputElement>('#abort-slider');
const abortValue = must<HTMLSpanElement>('#abort-value');
const runLoopAbortButton = must<HTMLButtonElement>('#run-loopabort-btn');

/**
 * The nonce drawn in the strips. It starts as one real ExpandMask output so the
 * strip is populated before anything is run, and is replaced by the honest
 * nonce of the current run until the abort point changes. Truncating it at m
 * leaves the coefficients already written unchanged.
 */
const previewNonce = expandMaskPoly(new Uint8Array(64).fill(0x5a), 0);
let displayNonce = previewNonce;
let loopAbortRevision = 0;

/** Draw the honest and faulted nonce as 256-cell strips with the abort marker. */
function drawNonceStrips(abortAfter: number): void {
  const ctx = clearPlot(nonceCanvas);
  const left = 14;
  const width = nonceCanvas.width - left * 2;
  const cell = width / ML_DSA_44.n;
  const gamma1 = ML_DSA_44.gamma1;

  const strip = (top: number, label: string, limit: number): void => {
    ctx.fillStyle = '#d7ffe5';
    ctx.font = '12px sans-serif';
    ctx.fillText(label, left, top - 6);
    for (let i = 0; i < ML_DSA_44.n; i += 1) {
      const live = i < limit;
      const magnitude = Math.min(1, Math.abs(displayNonce[i] ?? 0) / gamma1);
      ctx.fillStyle = live
        ? `rgba(0, 212, 255, ${0.22 + magnitude * 0.75})`
        : 'rgba(74, 95, 89, 0.9)';
      ctx.fillRect(left + i * cell, top, Math.max(cell - 0.4, 0.6), 34);
    }
    // The strip's OUTLINE is what tells you where the meter starts and ends —
    // and at m = 8 the dead tail is 97% of it, so the outline is doing that job
    // almost alone. At the previous 0.25 alpha it composited to 2.10:1 against
    // the plot fill, under the 3:1 WCAG 1.4.11 asks of a meaningful graphic's
    // extent (no oracle reaches inside a canvas; measured by hand from
    // screenshot pixels). 0.45 measures 4.25:1. 1.5px so the stroke is not
    // halved by antialiasing across an integer coordinate.
    ctx.strokeStyle = 'rgba(215, 255, 229, 0.45)';
    ctx.lineWidth = 1.5;
    ctx.strokeRect(left, top, width, 34);
  };

  strip(28, 'Honest run — all 256 coefficients sampled', ML_DSA_44.n);
  strip(100, `Faulted run — loop aborted after m = ${abortAfter}`, abortAfter);

  // The abort marker, on the faulted strip.
  const markerX = left + abortAfter * cell;
  ctx.strokeStyle = '#ff3366';
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(markerX, 94);
  ctx.lineTo(markerX, 142);
  ctx.stroke();
  ctx.fillStyle = '#ff3366';
  ctx.font = '700 11px sans-serif';
  const labelText = `m = ${abortAfter}`;
  const labelWidth = ctx.measureText(labelText)?.width ?? 40;
  const labelX = Math.min(markerX + 5, nonceCanvas.width - labelWidth - 4);
  ctx.fillText(labelText, labelX, 140);
}

/**
 * Required embedding dimension against the abort point, with the reach of LLL
 * and BKZ reported in the paper drawn as bands. This is the "collapse in
 * effective dimension" the fault buys.
 */
function drawDimensionCurve(abortAfter: number): void {
  const ctx = clearPlot(dimensionCanvas);
  const padLeft = 42;
  const padRight = 14;
  const padTop = 16;
  const padBottom = 26;
  const plotWidth = dimensionCanvas.width - padLeft - padRight;
  const plotHeight = dimensionCanvas.height - padTop - padBottom;
  const maxM = ML_DSA_44.n;
  const maxDim = 300;

  const xAt = (m: number): number => padLeft + (m / maxM) * plotWidth;
  const yAt = (dim: number): number => padTop + plotHeight - (dim / maxDim) * plotHeight;

  // Feasibility bands, expressed in lattice dimension: the paper reports LLL
  // reaching m ≈ 50–60 and BKZ m ≈ 100, which is dimension ≈ 70 and ≈ 115.
  const bands: Array<[number, number, string]> = [
    [0, 70, 'rgba(53, 214, 187, 0.13)'],
    [70, 115, 'rgba(255, 209, 102, 0.12)'],
    [115, maxDim, 'rgba(255, 51, 102, 0.10)'],
  ];
  for (const [low, high, colour] of bands) {
    ctx.fillStyle = colour;
    ctx.fillRect(padLeft, yAt(high), plotWidth, yAt(low) - yAt(high));
  }

  // Band captions sit just inside the top of each band so none of them collide
  // with the n = 256 rule drawn below.
  ctx.font = '10px sans-serif';
  ctx.fillStyle = 'rgba(215, 255, 229, 0.75)';
  ctx.fillText('LLL reach (paper: m ≈ 50–60)', padLeft + 6, yAt(0) - 6);
  ctx.fillText('BKZ reach (paper: m ≈ 100)', padLeft + 6, yAt(70) - 6);
  ctx.fillText('beyond published reach', padLeft + 6, yAt(115) - 6);

  // n = 256: past here no projection is smaller than the ring, so the relation
  // carries no usable information at all.
  ctx.strokeStyle = 'rgba(215, 255, 229, 0.45)';
  ctx.lineWidth = 1;
  ctx.setLineDash([4, 4]);
  ctx.beginPath();
  ctx.moveTo(padLeft, yAt(maxM));
  ctx.lineTo(padLeft + plotWidth, yAt(maxM));
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.fillStyle = 'rgba(215, 255, 229, 0.75)';
  ctx.fillText('n = 256 — above this the fault buys nothing', padLeft + 6, yAt(maxM) - 5);

  // the curve itself
  ctx.strokeStyle = '#35d6bb';
  ctx.lineWidth = 2.2;
  ctx.beginPath();
  for (let m = 1; m <= maxM; m += 1) {
    const dim = Math.min(maxDim, requiredEmbeddingDimension(m));
    const x = xAt(m);
    const y = yAt(dim);
    m === 1 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
  }
  ctx.stroke();

  // this page's executable limit
  ctx.strokeStyle = 'rgba(127, 208, 255, 0.85)';
  ctx.lineWidth = 1.4;
  ctx.setLineDash([5, 4]);
  ctx.beginPath();
  ctx.moveTo(xAt(EXECUTABLE_ABORT_LIMIT), padTop);
  ctx.lineTo(xAt(EXECUTABLE_ABORT_LIMIT), padTop + plotHeight);
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.fillStyle = 'rgba(127, 208, 255, 0.9)';
  ctx.fillText(`in-browser cap m = ${EXECUTABLE_ABORT_LIMIT}`, xAt(EXECUTABLE_ABORT_LIMIT) + 5, padTop + 12);

  // current abort point
  const currentDim = Math.min(maxDim, requiredEmbeddingDimension(abortAfter));
  ctx.strokeStyle = '#ff3366';
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(xAt(abortAfter), padTop);
  ctx.lineTo(xAt(abortAfter), padTop + plotHeight);
  ctx.stroke();
  ctx.fillStyle = '#ff3366';
  ctx.beginPath();
  ctx.arc(xAt(abortAfter), yAt(currentDim), 4.5, 0, Math.PI * 2);
  ctx.fill();

  // axes ticks
  ctx.fillStyle = 'rgba(215, 255, 229, 0.7)';
  ctx.font = '10px sans-serif';
  for (const m of [0, 64, 128, 192, 256]) {
    ctx.fillText(String(m), xAt(m) - 8, dimensionCanvas.height - 8);
  }
  for (const dim of [0, 100, 200, 300]) {
    ctx.fillText(String(dim), 8, yAt(dim) + 3);
  }
}

/** Slider-driven readout: the dimension analysis, no lattice work. */
function renderAbortReadout(abortAfter: number): void {
  const dimension = requiredEmbeddingDimension(abortAfter);
  const rounded = Math.ceil(dimension);
  const reach =
    rounded >= ML_DSA_44.n
      ? 'this model gives no smaller projection than the full ring'
      : rounded <= 70
        ? 'inside LLL reach'
        : rounded <= 115
          ? 'needs BKZ'
          : 'beyond the reduction reach reported in the paper';

  abortReadout.innerHTML = `
    <p><strong>Sampled positions in this polynomial:</strong> ${abortAfter} of 256
      (${ML_DSA_44.n - abortAfter} left at zero).</p>
    <p><strong>Estimated embedding dimension:</strong> ℓ+1 ≈ ${rounded}
      &mdash; ${reach}.</p>
    <p class="small-text">This model estimate uses eq. (2) of Espitau et al. with ML-DSA-44's
      q = ${ML_DSA_44.q.toLocaleString()} and η = ${ML_DSA_44.eta}. It addresses only the
      loop-abort relation shown here. Other leakage channels require their own evidence.</p>
    ${
      abortAfter > EXECUTABLE_ABORT_LIMIT
        ? `<p class="small-text"><strong>Note:</strong> past m = ${EXECUTABLE_ABORT_LIMIT} this page
             <em>models</em> the attack rather than running it — the reduction is real work, and a
             browser tab is not where you would do it.</p>`
        : ''
    }
  `;
}

function refreshAbortViews(): void {
  const abortAfter = Number(abortSlider.value);
  abortValue.textContent = String(abortAfter);
  drawNonceStrips(abortAfter);
  drawDimensionCurve(abortAfter);
  renderAbortReadout(abortAfter);
}

abortSlider.addEventListener('input', () => {
  loopAbortRevision += 1;
  displayNonce = previewNonce;
  loopAbortResults.textContent = 'Abort point changed. No result for the current setting.';
  refreshAbortViews();
});

runLoopAbortButton.addEventListener('click', () => {
  const revision = loopAbortRevision;
  const abortAfter = Number(abortSlider.value);
  void withBusy(runLoopAbortButton, 'Reducing lattice…', async () => {
    if (revision !== loopAbortRevision) return;
    loopAbortResults.innerHTML =
      `<p>Aborting ExpandMask after ${abortAfter} coefficients, signing, then reducing…</p>`;
    await nextFrame();

    if (revision !== loopAbortRevision) return;
    const result = runLoopAbortAttack(abortAfter);
    // Show the nonce this run actually expanded, not the placeholder.
    displayNonce = result.honestY;
    refreshAbortViews();

    const signerBlock = `
      <p><strong>The faulty signature.</strong> ExpandMask stopped after ${result.abortAfter}
        coefficients, so y has ${result.nonzeroY} non-zero coefficients and
        ${ML_DSA_44.n - result.nonzeroY} zeros. The device computed z = y + c·s₁ and released it with
        the challenge c (τ = ${ML_DSA_44.tau} coefficients of ±1).</p>
      <p><strong>Did this sample pass the modeled z bound?</strong> ‖z‖∞ = ${result.zInfinityNorm.toLocaleString()}
        against the FIPS 204 bound γ₁ − β = ${result.rejectionBound.toLocaleString()} —
        ${result.wouldReject
          ? 'no, this sample fails the modeled bound'
          : 'yes, this sample passes the ‖z‖∞ check'}.
        (Rejection sampling can waste a fault. The corrected ordinary ML-DSA-44 signing average is
        about 4.36 iterations; this is not an estimate of fault injections per usable signature.
        Fault success and acceptance under the attack require a separate analysis. This model checks
        only the z bound above, not the full signer's acceptance conditions.)</p>`;

    if (result.skippedReason) {
      loopAbortResults.innerHTML = `
        ${signerBlock}
        <p><strong>Recovery not executed:</strong> ${result.skippedReason}</p>
        <p class="small-text">The displayed norm check still applies. There is no recovery verdict for this run.</p>`;
      return;
    }

    const solved = result.blocks.filter((block) => block.solved).length;
    const rate = (result.recoveredCount / ML_DSA_44.n) * 100;

    loopAbortResults.innerHTML = `
      ${signerBlock}
      <div class="algebra-walk" role="region" aria-label="How the recovery proceeded" tabindex="0">
        <p class="algebra-title">What the attacker did with it — real numbers from this run</p>
        <ol class="algebra-steps">
          <li>Inverted the challenge in the ring: c is invertible mod q?
            <strong>${result.challengeInvertible ? 'yes' : 'no'}</strong>. This is the result for this sample.</li>
          <li>Formed <code>v = c⁻¹z</code>, which satisfies
            <code>v − s₁ ≡ Σ<sub>i&lt;${result.abortAfter}</sub> y<sub>i</sub>·(c⁻¹xⁱ)</code> — a lattice
            spanned by only ${result.abortAfter} vectors instead of 256.</li>
          <li>Projected onto index blocks of size ${result.projection}
            (eq. (2) asked for ℓ+1 ≈ ${Math.ceil(result.requiredDimension)}), built the Kannan embedding,
            and ran LLL on each: ${solved} of ${result.blocks.length} blocks returned a short vector.</li>
          <li>Lattice time: ${formatNumber(result.latticeMs, 0)} ms, from
            <strong>one</strong> faulty signature.</li>
        </ol>
        <p class="small-text">Never once did the attacker guess, recompute or need the nonce y. The only
          thing they used about y is that most of it is zero.</p>
      </div>
      <p><strong>Recovered s₁:</strong> ${result.recoveredCount} of ${ML_DSA_44.n} coefficients exact
        (${formatNumber(rate, 1)}%) — ${result.success ? '<strong>full simulated s₁ polynomial recovery ✓</strong>' : 'partial'}.</p>
      <p class="small-text">This is one of ML-DSA-44's four <code>s₁</code> polynomials, not the complete ML-DSA signing key.</p>
      <p class="small-text">First 12 coefficients — recovered
        [${Array.from(result.recovered).slice(0, 12).join(', ')}] vs actual
        [${Array.from(result.secret).slice(0, 12).join(', ')}].</p>`;
  });
});

const firstTraces = generateTraces();
clearPlot(timingCanvas);
renderRejectionLogs();
refreshAbortViews();

// ---------------------------------------------------------------------------
// The Challenge, below every exhibit
// ---------------------------------------------------------------------------

/**
 * Attack 1 draws its butterfly cards only after the first traces exist, and that makes the page
 * taller. The panel is mounted after that, so a link to #challenge scrolls to its final place.
 */
function mountChallenge(): void {
  const challenge = document.getElementById('challenge');
  if (!challenge) return;
  mountLatticeFaultChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used two other names.
  const openChallengeLink = (): void => {
    if (location.hash === '#student-adversary' || location.hash === '#attack-challenge') {
      history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    } else if (location.hash !== '#challenge') {
      return;
    }
    challenge.scrollIntoView({ block: 'start' });
  };
  openChallengeLink();
  window.addEventListener('hashchange', openChallengeLink);

  // A shared link to another exhibit of the strip lands on it now that the page above has its length.
  const exhibit = EXHIBITS.find(({ id }) => id !== 'challenge' && location.hash === `#${id}`);
  if (exhibit) {
    const target = document.getElementById(exhibit.id);
    openSectionAround(target);
    target?.scrollIntoView({ block: 'start' });
  }
}

void firstTraces.finally(mountChallenge);
