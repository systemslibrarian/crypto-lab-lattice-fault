// @vitest-environment jsdom
import { beforeAll, describe, expect, it } from 'vitest';
import { webcrypto } from 'node:crypto';

/**
 * Integration coverage for the UI glue in src/main.ts: boot the real module
 * into jsdom, click each control, and assert the on-screen panels actually
 * update. The unit suites prove the simulations are correct; this proves the
 * buttons are wired to them.
 *
 * jsdom ships no canvas or rAF, so we install a *recording* 2D context (captures
 * every draw call so tests can assert real drawing happened, not just that the
 * code didn't throw) and a setTimeout-backed requestAnimationFrame before the
 * module's import-time side effects run.
 */

type DrawLog = { calls: Record<string, number>; ops: Array<[string, unknown[]]> };
const recorders = new WeakMap<HTMLCanvasElement, DrawLog>();

/** Draw-call counts recorded for a given canvas, e.g. drawCalls('#trace-canvas').lineTo. */
const drawCalls = (selector: string): Record<string, number> =>
  recorders.get($<HTMLCanvasElement>(selector))?.calls ?? {};

const tick = (ms = 0): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(predicate: () => boolean, timeoutMs = 30000): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) {
      throw new Error('Timed out waiting for UI condition');
    }
    await tick(15);
  }
}

const $ = <T extends Element>(selector: string): T => {
  const el = document.querySelector<T>(selector);
  if (!el) throw new Error(`Missing ${selector}`);
  return el;
};

const text = (selector: string): string => $(selector).textContent ?? '';

beforeAll(async () => {
  // Web Crypto: the exhibits draw randomness from getRandomValues and the CPA
  // trace generator uses subtle.digest; Node's webcrypto has both.
  if (!globalThis.crypto?.subtle) {
    Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
  }

  // jsdom in this environment exposes no localStorage; the theme toggle writes
  // to it. Real browsers always have it, so an in-memory stub is enough.
  if (!globalThis.localStorage) {
    const store = new Map<string, string>();
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => store.set(k, String(v)),
        removeItem: (k: string) => store.delete(k),
        clear: () => store.clear(),
      },
    });
  }

  // requestAnimationFrame backed by timers so withBusy()/nextFrame() resolve.
  globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) =>
    setTimeout(() => cb(performance.now()), 0) as unknown as number) as typeof requestAnimationFrame;
  globalThis.cancelAnimationFrame = ((id: number) => clearTimeout(id)) as typeof cancelAnimationFrame;

  // Recording 2D context: method calls are tallied per-canvas (so tests can
  // assert the drawing code actually emitted ops), property sets are swallowed.
  // The drawing code never reads back from the context.
  (HTMLCanvasElement.prototype as unknown as { getContext: unknown }).getContext = function (
    this: HTMLCanvasElement,
  ) {
    let log = recorders.get(this);
    if (!log) {
      log = { calls: {}, ops: [] };
      recorders.set(this, log);
    }
    const rec = log;
    return new Proxy(
      {},
      {
        get: (_target, prop: string) =>
          (...args: unknown[]) => {
            rec.calls[prop] = (rec.calls[prop] ?? 0) + 1;
            rec.ops.push([prop, args]);
            return undefined;
          },
        set: () => true,
      },
    );
  };

  document.body.innerHTML = '<div id="app"></div>';

  // Import runs main.ts's top-level wiring + the initial generateTraces().
  await import('../src/main.ts');
  await tick(50);
});

describe('initial render', () => {
  it('renders all five exhibits and the controls', () => {
    expect(document.querySelectorAll('.exhibit').length).toBe(5);
    expect(text('#attack-1')).toContain('NTT POWER ANALYSIS');
    expect(document.querySelector('#sk-slider')).toBeTruthy();
    expect(document.querySelector('#run-cpa-btn')).toBeTruthy();
  });

  it('auto-generates traces and the butterfly grid on load', async () => {
    await waitFor(() => $('#butterfly-grid').children.length > 0);
    expect($('#butterfly-grid').querySelectorAll('.butterfly-card').length).toBeGreaterThan(0);
    expect(text('#cpa-results')).toMatch(/Traces generated|hypotheses/);
  });

  it('actually renders the power-trace polylines to the canvas', () => {
    const c = drawCalls('#trace-canvas');
    expect(c.clearRect ?? 0).toBeGreaterThan(0);
    // 5 trace series × many samples each → lots of lineTo segments.
    expect(c.lineTo ?? 0).toBeGreaterThan(20);
    expect(c.stroke ?? 0).toBeGreaterThan(0);
  });
});

describe('slider wiring', () => {
  it('reflects slider input into the readout', () => {
    const slider = $<HTMLInputElement>('#sk-slider');
    slider.value = '2048';
    slider.dispatchEvent(new Event('input'));
    expect(text('#sk-value')).toBe('2048');
  });
});

describe('Attack 1 — CPA button recovers the key into the panel', () => {
  it('shows a recovered/best-correlation result after running CPA', async () => {
    // Pin a known secret so the panel can assert recovery.
    const sk = $<HTMLInputElement>('#sk-slider');
    sk.value = '1234';
    sk.dispatchEvent(new Event('input'));
    $<HTMLButtonElement>('#generate-traces-btn').click();
    await waitFor(() => text('#cpa-results').includes('Traces generated'));

    $<HTMLButtonElement>('#run-cpa-btn').click();
    await waitFor(() => /Best correlation/.test(text('#cpa-results')));
    expect(text('#cpa-results')).toContain('Planted coefficient: 1234');
    expect(text('#cpa-results')).toContain('ranked first in this sample');
    // The correlation plot was actually drawn (line + the true-key spike).
    const c = drawCalls('#cpa-canvas');
    expect(c.lineTo ?? 0).toBeGreaterThan(0);
    expect(c.stroke ?? 0).toBeGreaterThan(0);
    // The "why this works" growth strip was rendered too (two rising lines).
    const g = drawCalls('#cpa-growth-canvas');
    expect(g.lineTo ?? 0).toBeGreaterThan(0);
    expect(g.stroke ?? 0).toBeGreaterThan(0);
  }, 30000);
});

describe('Attack 2 — signing + recovery panels', () => {
  it('normal signing reports accepted attempts', async () => {
    $<HTMLButtonElement>('#normal-sign-btn').click();
    await waitFor(() => /accepted/.test(text('#normal-log')));
    expect(text('#normal-log')).toMatch(/of 300 attempts accepted/);
  }, 30000);

  it('starting a normal run retires previous evidence and holds competing controls', async () => {
    $('#faulted-log').textContent = 'Earlier faulted log fixture';
    $('#recovery-panel').textContent = 'Earlier recovery verdict fixture';
    const normal = $<HTMLButtonElement>('#normal-sign-btn');
    const faulted = $<HTMLButtonElement>('#faulted-sign-btn');
    const recover = $<HTMLButtonElement>('#recover-btn');

    normal.click();
    expect([normal.disabled, faulted.disabled, recover.disabled]).toEqual([true, true, true]);
    await waitFor(() => !normal.disabled);
    expect(text('#normal-log')).toMatch(/of 300 attempts accepted/);
    expect(text('#faulted-log')).toBe('No faulted signatures collected yet.');
    expect(text('#recovery-panel')).toBe('Recovery panel idle.');
    expect([faulted.disabled, recover.disabled]).toEqual([false, false]);
  }, 30000);

  it('faulted signing reports leaked signatures and draws the histogram', async () => {
    $<HTMLButtonElement>('#faulted-sign-btn').click();
    await waitFor(() => /released signatures/.test(text('#faulted-log')));
    expect(text('#faulted-log')).toMatch(/exceed the/);
    // Distribution histogram bars were rendered.
    expect(drawCalls('#rejection-canvas').fillRect ?? 0).toBeGreaterThan(0);
  }, 30000);

  it('key recovery reports a recovery rate', async () => {
    $<HTMLButtonElement>('#recover-btn').click();
    await waitFor(() => /Toy polynomial recovery rate/.test(text('#recovery-panel')), 60000);
    expect(text('#recovery-panel')).toMatch(/coefficients of one toy s₁ polynomial matched/);
  }, 60000);
});

describe('Attack 3 — modeled step counts update the report', () => {
  it('running the vulnerable model fills the panel and draws the cluster histogram', async () => {
    const before = drawCalls('#timing-canvas').fillRect ?? 0;
    $<HTMLButtonElement>('#run-vulnerable-btn').click();
    await waitFor(() => /Variable-step divide/.test(text('#timing-results')), 30000);
    // The report compares mean step counts for the two planted classes.
    expect(text('#timing-results')).toMatch(/mean gap .* steps/);
    // The histogram bars were rendered (fillRect per non-empty bin).
    expect(drawCalls('#timing-canvas').fillRect ?? 0).toBeGreaterThan(before);
  }, 30000);

  it('the fixed-step model assigns a mean of three steps to both classes', async () => {
    $<HTMLButtonElement>('#run-constant-btn').click();
    await waitFor(() => /Fixed-step control: small-dividend mean/.test(text('#timing-results')), 30000);
    expect(text('#timing-results').replace(/\s+/g, ' ')).toContain('small-dividend mean 3.0, large-dividend mean 3.0, mean gap 0.0 modeled steps');
  }, 30000);
});

describe('Attack 4 — loop-abort fault and the lattice recovery', () => {
  it('draws the nonce strips and the dimension curve on load', () => {
    // Two 256-cell strips → hundreds of fillRects; the curve strokes a polyline.
    expect(drawCalls('#nonce-canvas').fillRect ?? 0).toBeGreaterThan(400);
    expect(drawCalls('#dimension-canvas').lineTo ?? 0).toBeGreaterThan(50);
  });

  it('the abort slider updates the required-dimension readout', () => {
    const slider = $<HTMLInputElement>('#abort-slider');
    slider.value = '4';
    slider.dispatchEvent(new Event('input'));
    expect(text('#abort-value')).toBe('4');
    expect(text('#abort-readout')).toMatch(/Embedding dimension required/);
    expect(text('#abort-readout')).toMatch(/4 of 256/);
  });

  it('running the attack recovers s1 from a single faulty signature', async () => {
    const slider = $<HTMLInputElement>('#abort-slider');
    slider.value = '4';
    slider.dispatchEvent(new Event('input'));
    $<HTMLButtonElement>('#run-loopabort-btn').click();
    await waitFor(() => /Recovered s/.test(text('#loopabort-results')), 60000);
    const panel = text('#loopabort-results');
    expect(panel).toContain('full simulated s₁ polynomial recovery');
    expect(panel).toContain("one of ML-DSA-44's four s₁ polynomials");
    expect(panel).toContain('256 of 256');
    // The relation, not a nonce recomputation, is what the panel narrates.
    expect(panel).toMatch(/c⁻¹z/);
    expect(panel).toContain('4.36');
    expect(panel).toContain('not an estimate of fault injections');
    expect(panel).not.toContain('4.25');
  }, 60000);

  it('past the in-browser cap it says it is modelling, not executing', async () => {
    const slider = $<HTMLInputElement>('#abort-slider');
    slider.value = '200';
    slider.dispatchEvent(new Event('input'));
    $<HTMLButtonElement>('#run-loopabort-btn').click();
    await waitFor(() => /Recovery not executed/.test(text('#loopabort-results')), 30000);
    expect(text('#loopabort-results')).toMatch(/in-browser limit/);
  }, 30000);

  it('never claims the nonce is recomputable from public data', () => {
    const section = text('#attack-4');
    expect(section).toMatch(/deterministic variant/);
    expect(section).toMatch(/H\(K ‖ rnd ‖ μ\)/);
    expect(section).not.toMatch(/recompute .{0,20}y .{0,20}from public data/i);
  });
});

describe('theme toggle', () => {
  it('flips the document theme attribute', () => {
    const before = document.documentElement.getAttribute('data-theme') ?? 'dark';
    $<HTMLButtonElement>('#theme-toggle').click();
    const after = document.documentElement.getAttribute('data-theme');
    expect(after).not.toBe(before);
  });
});

describe('accessibility (axe-core regression guard)', () => {
  it('the populated exhibit markup has no structural a11y violations', async () => {
    // jsdom has no layout, so color-contrast/region rules can't run here — those
    // are covered by the browser-based audit. This guards the structural rules
    // (labels, roles, names, list/heading structure) against regressions.
    const axe = (await import('axe-core')).default;
    const results = await axe.run(document.body, {
      resultTypes: ['violations'],
      rules: {
        'color-contrast': { enabled: false },
        region: { enabled: false },
      },
    });
    const summary = results.violations.map((v) => `${v.id} (${v.nodes.length})`);
    expect(summary).toEqual([]);
  }, 30000);
});

describe('standards and citation accuracy', () => {
  const pageText = (): string => (document.body.textContent ?? '').replace(/\s+/g, ' ');

  it('stops ML-KEM’s NTT at 128 factors and keeps 256 points for ML-DSA', () => {
    const text = pageText();
    // FIPS 203 §4.3: X^256+1 factors into 128 polynomials of degree 2 modulo q,
    // so T_q is a direct sum of 128 quadratic extensions and NTT form is 128
    // degree-one residues. FIPS 204 §2.5: NTT(w) = (w(ζ₀), …, w(ζ₂₅₅)) — 256 points.
    expect(text).toContain('128 degree-two factors');
    expect(text).toContain('128 degree-one residues');
    expect(text).toContain('no primitive 512th root of unity');
    expect(text).toContain('256 points');
    // The old copy claimed 256 evaluation points for ML-KEM as well.
    expect(text).not.toMatch(/ML-KEM and ML-DSA[\s\S]{0,400}?evaluates each polynomial at 256/);
    const diagram = document.querySelector('#lattice-primer svg');
    expect(diagram?.textContent).toContain('NTT: 128 coefficient pairs');
    expect(diagram?.getAttribute('aria-label')).toContain('128 pairs of coefficients');
    expect(diagram?.textContent).not.toContain('256 points');
  });

  it('cites a rejection-skip fault attack as Attack 2’s real-world basis', () => {
    const text = pageText();
    expect(text).toContain('Finding a polytope');
    expect(text).toContain('physical instruction-skip feasibility');
    expect(text).toContain('8,000-sample averaging is a rejection-bypass analogy');
    const hrefs = Array.from(document.querySelectorAll('a')).map((a) => a.getAttribute('href'));
    expect(hrefs).toContain('https://eprint.iacr.org/2025/195');
    // ePrint 2025/214 is a power side-channel, not a fault: it may only appear
    // where it is described as leakage.
    expect(text).not.toContain('Key Recovery of CRYSTALS-Dilithium via rejection-sampling side channels');
    expect(text).toContain('a power side-channel on rejected signatures, not a fault');
    // The venue was dropped as unverified; resolving the DOI recorded in the
    // owner's catalog returns "IACR Transactions on Cryptographic Hardware and
    // Embedded Systems", volume 2025, issue 4, pages 817-847, issued 5 Sep 2025,
    // with the same four authors and title — so it is back, with the DOI beside it.
    expect(text).toContain('IACR TCHES 2025(4):817\u2013847');
    expect(hrefs).toContain('https://doi.org/10.46586/tches.v2025.i4.817-847');
  });
});
