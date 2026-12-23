import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the ML-KEM diagram and its accessible name agree on quadratic multiplication', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  const diagram = page.getByRole('img', { name: /ML-KEM NTT multiplication.*128 pairs of coefficients/ });
  await expect(diagram).toBeVisible();
  await expect(diagram).toContainText('NTT: 128 coefficient pairs');
  await expect(diagram).toContainText('(1 + 2X)(3 + 4X) → 139 + 10X');
  await expect(page.locator('#lattice-primer figcaption')).toContainText('3 + 10X + 8X²');
  const primer = page.locator('#lattice-primer');
  await expect(primer).toContainText('A negative multiple is a step in the opposite direction');
  await expect(primer).toContainText('With both inputs already transformed');
  await expect(primer).toContainText('the result back to coefficients takes additional work');
  const labelsFit = await diagram.locator('text').evaluateAll(labels => labels.every(label => {
    const { x, width } = (label as SVGTextElement).getBBox();
    return x >= 0 && x + width <= 300;
  }));
  expect(labelsFit).toBe(true);
  const { violations } = await new AxeBuilder({ page }).include('#lattice-primer')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('signing mode and deployment guidance bound the fault lesson', async ({ page }) => {
  await page.goto('./');
  const signing = page.getByRole('note', { name: 'What this attack is not' });
  const section = page.locator('#reveal-4');
  await section.locator('summary').click();
  const mask = page.getByRole('note', { name: "What's different this time" });
  await expect(mask).toContainText('four polynomials of 256 coefficients each for ML-DSA-44');
  await expect(mask).toContainText('The slider models one of those polynomials');
  const slider = page.getByRole('slider', { name: /Modeled polynomial/ });
  await slider.press('End');
  await expect(slider).toHaveValue('256');
  await expect(page.locator('#abort-readout')).toContainText('no smaller projection');
  await expect(signing).toContainText('SHAKE256');
  await expect(signing).toContainText('64 bytes');
  await expect(signing).toContainText('32 zero bytes');
  await expect(signing).toContainText('fault attacks can be harder');
  await expect(signing.getByRole('link', { name: /FIPS 204/ })).toHaveAttribute(
    'href',
    'https://csrc.nist.gov/pubs/fips/204/final',
  );
  const takeaway = page.getByText('Choose and test countermeasures for the exposures that apply.', { exact: false });
  await expect(takeaway).toHaveCount(1);
  const { violations } = await new AxeBuilder({ page }).include('#attack-4 .misconception').include('#attack-4 .primer')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('timing and physical access are distinct assumptions', async ({ page }) => {
  await page.goto('./');
  const warning = page.getByRole('note').filter({ hasText: 'browser models device behavior' });
  await expect(warning).toContainText('Timing can be measured from outside the device');

  await page.locator('#reveal-3 > summary').click();
  const timing = page.locator('#attack-3');
  await expect(timing).toBeVisible();
  await expect(timing).toContainText('target decapsulates on request');
  await expect(timing.getByRole('note').filter({ hasText: 'the chart compares model steps' }))
    .toContainText('from a separate device over a serial link');
  await expect(timing.getByRole('img', { name: 'Modeled operation steps for two planted dividend classes' })).toBeVisible();
  await expect(timing.getByText('predecessor to standardized ML-KEM', { exact: false })).toBeVisible();
  await expect(timing.getByRole('link', { name: 'Journal DOI' })).toHaveAttribute(
    'href',
    'https://doi.org/10.46586/tches.v2025.i2.209-234',
  );
  const { violations } = await new AxeBuilder({ page })
    .include('.app-shell > .sim-warning')
    .include('#attack-3')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});


test('the timing chart retires earlier evidence while a rerun is pending or fails', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  await page.locator('#reveal-3 > summary').click();
  const variable = page.getByRole('button', { name: 'Run Variable-Step Model' });
  const fixed = page.getByRole('button', { name: 'Run Fixed-Step Model' });
  const chart = page.locator('#timing-chart-model');
  const status = page.locator('#timing-results');
  const counts = page.getByText('Show sample counts by modeled step');
  await expect(counts).toBeHidden();
  await variable.click();
  await expect(chart).toHaveText('Showing: Variable-step divide.');
  await counts.press('Enter');
  const variableTable = page.getByRole('table', { name: /Variable-step divide/ });
  await expect(variableTable.getByRole('rowheader')).toHaveText(['1', '2', '3']);
  await expect(variableTable.getByRole('cell')).toHaveText(['4000', '0', '0', '4000', '0', '0']);
  const priorPlot = await page.locator('#timing-canvas').evaluate((canvas: HTMLCanvasElement) => canvas.toDataURL());

  await page.evaluate(() => {
    const OriginalWorker = window.Worker;
    window.Worker = class extends EventTarget {
      constructor() {
        super();
        window.Worker = OriginalWorker;
      }
      postMessage(): void {
        window.addEventListener('fail-classroom-timing-rerun', () => {
          this.dispatchEvent(new ErrorEvent('error', { error: new Error('Classroom worker did not finish') }));
        }, { once: true });
        document.documentElement.dataset.classroomTimingPaused = 'yes';
      }
      terminate(): void {}
    } as unknown as typeof Worker;
  });

  await variable.click();
  await expect(fixed).toBeDisabled();
  await expect(chart).toHaveText('Model running. No current chart.');
  await expect(counts).toBeHidden();
  await expect(page.getByRole('img', { name: 'No timing model chart is currently shown' })).toBeVisible();
  const pendingPlot = await page.locator('#timing-canvas').evaluate((canvas: HTMLCanvasElement) => canvas.toDataURL());
  expect(pendingPlot).not.toBe(priorPlot);
  await expect(page.locator('html')).toHaveAttribute('data-classroom-timing-paused', 'yes');
  await page.evaluate(() => window.dispatchEvent(new Event('fail-classroom-timing-rerun')));
  await expect(chart).toHaveText('Model incomplete. No current chart.');
  await expect(counts).toBeHidden();
  await expect(status).toContainText('The model did not finish');

  await fixed.click();
  await expect(chart).toHaveText('Showing: Fixed-step control.');
  await expect(status).toContainText('mean gap 0.0 modeled steps');
  const table = page.getByRole('table', { name: /Fixed-step control/ });
  await expect(table.getByRole('rowheader')).toHaveText(['1', '2', '3']);
  await expect(table.getByRole('cell')).toHaveText(['0', '0', '0', '0', '4000', '4000']);
  const { violations } = await new AxeBuilder({ page }).include('#timing-counts')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  await expect(status).not.toContainText('Variable-step divide:');
  await variable.click();
  await expect(chart).toHaveText('Showing: Variable-step divide.');
  await expect(status).toContainText('mean gap 1.0 modeled steps');
});

test('the rejection introduction distinguishes model filtering from signature verification', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  await page.locator('#reveal-2 > summary').press('Enter');
  const intro = page.locator('#attack-2 .exhibit-head');
  await expect(intro).toContainText('ML-DSA signing checks several conditions');
  await expect(intro).toContainText('one check, the z bound');
  await expect(page.locator('#attack-2 .inset-panel').nth(1)).toContainText('including those the modeled z check would discard');
  await expect(page.locator('#attack-2 .inset-panel').nth(1)).toContainText('does not check complete signature validity');
  const scan = await new AxeBuilder({ page }).include('#attack-2 .exhibit-head').include('#attack-2 .inset-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('loop-abort scope separates one norm check and the sampled challenge from broader claims', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  await page.locator('#reveal-4 > summary').click();
  const scope = page.locator('#loop-abort-verdict-scope');
  await expect(scope).toBeVisible();
  await expect(scope).toContainText('only that this bound was met');
  await expect(scope).toContainText('also checks other signing conditions');
  await expect(scope).toContainText('fixed number of nonzero coefficients');
  await expect(scope.getByRole('link', { name: 'FIPS 204' })).toBeVisible();
  const slider = page.locator('#abort-slider');
  await slider.focus();
  await slider.press('End');
  await expect(page.locator('#abort-value')).toHaveText('256');
  const estimate = page.locator('#abort-readout');
  await expect(estimate).toContainText('Estimated embedding dimension');
  await expect(estimate).toContainText('ℓ+1 ≈ 291');
  await expect(page.locator('#attack-4 .inset-panel').first()).toContainText('The estimate alone does not establish recovery');
  await expect(estimate).toContainText('this model gives no smaller projection than the full ring');
  await expect(estimate).toContainText('Other leakage channels require their own evidence.');
  await expect(page.locator('#loopabort-results')).toHaveText('Abort point changed. No result for the current setting.');
  const scan = await new AxeBuilder({ page }).include('#loop-abort-verdict-scope').include('#abort-readout')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the rejection batch counts attempts and reports discarded candidates', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  await page.locator('#reveal-2 > summary').click();
  const button = page.locator('#normal-sign-btn');
  await button.click();
  const log = page.locator('#normal-log');
  await expect(log).toContainText('of 300 attempts accepted');
  await expect(button).toHaveAccessibleName('Run 300 modeled signing attempts');
  const counts = /^(\d+) of 300 attempts accepted by the toy z check\. (\d+) discarded\./.exec(await log.innerText());
  expect(counts).not.toBeNull();
  expect(Number(counts![1]) + Number(counts![2])).toBe(300);

  const displayed = await log.locator('li').allTextContents();
  expect(displayed).toHaveLength(8);
  for (const item of displayed) {
    const maximum = /z_max = (\d+)/.exec(item);
    expect(maximum).not.toBeNull();
    expect(item.endsWith('Accept')).toBe(Number(maximum![1]) < 2 ** 17 - 78);
  }
  const chart = page.getByRole('img', { name: 'Modeled z coefficient distributions for checked and bypassed attempts' });
  await expect(chart).toBeVisible();
  const scan = await new AxeBuilder({ page }).include('#attack-2')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the synthetic charts identify the scaled signal and scope competing correlations', async ({ page }) => {
  await page.goto('./');
  const growth = page.getByRole('img', { name: /absolute sample correlations.*best competing candidate/i });
  await expect(growth).toBeVisible();
  const plot = page.locator('#cpa-growth-canvas + figcaption');
  await expect(plot).toContainText('best competing candidate');
  await expect(page.locator('.why-strip').filter({ has: growth })).toContainText('can rise or fall');
  await expect(page.locator('.why-strip').filter({ has: growth })).toContainText('does not guarantee');
  const trace = page.locator('#trace-canvas');
  const legend = page.locator('#trace-canvas + figcaption');
  await expect(legend).toContainText('0.1 × Hamming weight + noise');
  await expect(legend).toContainText('Five simulated traces, each with a different input value');
  await expect(legend).toContainText('Noise-free signal for the first trace only');
  await expect(trace).toHaveAttribute('aria-describedby', 'trace-legend');
  const readout = page.locator('#trace-hover');
  await expect(readout).toContainText('first trace');

  // The first operation in the toy example has unsigned bit counts 17 and 7
  // at these two input values. The readout follows the regenerated first trace.
  await trace.press('Home');
  await expect(readout).toContainText('Hamming-weight signal 1.700');
  await page.locator('#ct-slider').fill('604');
  await expect(page.locator('#cpa-results')).toContainText('No current correlation result');
  await page.getByRole('button', { name: 'Generate Traces' }).click();
  await expect(readout).toContainText('first trace');
  await trace.press('Home');
  await expect(readout).toContainText('Hamming-weight signal 0.700');

  const { violations } = await new AxeBuilder({ page }).include('#trace-canvas').include('#trace-legend')
    .include('.why-strip:has(#cpa-growth-canvas)')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('changing a trace input retires the earlier coefficient charts', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  const chart = page.locator('#trace-canvas');
  const status = page.locator('#cpa-results');
  const previous = 'Previous synthetic chart fixture';
  await expect(status).toContainText('Traces generated');
  await chart.press('Home');
  await expect(page.locator('#trace-hover')).toContainText('Hamming-weight signal 1.700');

  const plots = page.locator('#cpa-canvas, #cpa-growth-canvas');
  await plots.evaluateAll((canvases) => {
    for (const canvas of canvases as HTMLCanvasElement[]) {
      const context = canvas.getContext('2d')!;
      context.fillStyle = '#ff0000';
      context.fillRect(13, 13, 1, 1);
    }
  });
  await status.evaluate((element, previous) => { element.textContent = previous; }, previous);
  const input = page.locator('#ct-slider');
  await input.evaluate((slider: HTMLInputElement) => {
    slider.value = '0';
    slider.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await expect(status).toHaveText('Settings changed. No current correlation result.');
  await expect(page.locator('#butterfly-grid article')).toHaveCount(0);
  const clearedPixels = await plots.evaluateAll((canvases) => (canvases as HTMLCanvasElement[])
    .map(canvas => [...canvas.getContext('2d')!.getImageData(13, 13, 1, 1).data]));
  expect(clearedPixels).toEqual([[4, 16, 8, 255], [4, 16, 8, 255]]);

  await input.dispatchEvent('change');
  await expect(status).toHaveText('Traces generated. No current correlation result.');
  await expect(page.locator('#butterfly-grid article')).toHaveCount(12);
  await chart.press('Home');
  await expect(page.locator('#trace-hover')).toContainText('Hamming-weight signal 1.300');
  await expect(page.getByRole('img', { name: 'Absolute sample correlations for toy coefficient candidates' }))
    .toHaveAccessibleDescription('Traces generated. No current correlation result.');
  await expect(page.locator('#attack-1 .attacker-story')).toContainText('eight-value toy butterfly');
  const scan = await new AxeBuilder({ page }).include('#attack-1')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('changing the loop-abort input retires the previous classroom result', async ({ page }) => {
  await page.goto('./');
  await page.locator('#reveal-4 > summary').click();
  const result = page.locator('#loopabort-results');
  // Seed the visible status only. This test never starts the recovery exercise.
  await result.evaluate((element) => {
    element.textContent = 'Earlier result at m = 8.';
  });
  const slider = page.locator('#abort-slider');
  await slider.press('End');
  await expect(slider).toBeFocused();
  await expect(page.locator('#abort-value')).toHaveText('256');
  await expect(result).toHaveText('Abort point changed. No result for the current setting.');
  const scan = await new AxeBuilder({ page }).include('#loopabort-results').include('#abort-readout')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the tour distinguishes observation from faults and ends with a summary', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  // The tour is the exhibit strip (the shared page layout): the four attacks, the summary, then the Challenge.
  const tour = page.getByRole('navigation', { name: 'Exhibits' });
  const lede = page.locator('.exhibit-strip + .tour-lede');
  await expect(lede).toContainText('power and timing examples observe side channels');
  await expect(lede).toContainText('fault examples change the computation');
  await expect(tour.getByRole('link')).toHaveCount(6);
  await expect(tour.getByRole('link').last()).toHaveAttribute('href', '#challenge');
  await expect(tour.getByRole('link', { name: 'Fault injection', exact: true })).toHaveAttribute('href', '#attack-2');
  await expect(tour.getByRole('link', { name: 'Loop-abort fault', exact: true })).toHaveAttribute('href', '#attack-4');
  await expect(tour.getByRole('link', { name: 'Countermeasure summary', exact: true })).toHaveAttribute('href', '#attack-5');
  await expect(tour.getByRole('link', { name: 'Challenge', exact: true })).toHaveAttribute('href', '#challenge');
  await expect(page.getByRole('heading', { name: 'Countermeasure summary' })).toBeVisible();
  const { violations } = await new AxeBuilder({ page }).include('.exhibit-strip').include('.tour-lede').include('#attack-5 .exhibit-head')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
