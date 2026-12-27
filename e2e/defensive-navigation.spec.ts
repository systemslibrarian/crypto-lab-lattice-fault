import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const [width, fontSize] of [[390, 16], [900, 32]] as const) {
  test(`keyboard jumps focus the lesson and countermeasure summary at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./');
    await page.addStyleTag({ content: `html { font-size: ${fontSize}px; }` });
    const lesson = page.getByRole('main');
    const skip = page.getByRole('link', { name: 'Skip to content', exact: true });
    await skip.focus();
    await page.keyboard.press('Enter');
    await expect(lesson).toBeFocused();
    await expect(page).toHaveURL(/#lesson-content$/);
    await page.keyboard.press('Tab');
    await expect.poll(() => lesson.evaluate(element => element.contains(document.activeElement))).toBe(true);

    const exhibits = page.getByRole('navigation', { name: 'Exhibits', exact: true });
    await exhibits.getByRole('link', { name: 'Countermeasure summary', exact: true }).focus();
    await page.keyboard.press('Enter');
    const summary = lesson.getByRole('region', { name: 'Countermeasure summary', exact: true });
    await expect(page).toHaveURL(/#attack-5$/);
    await expect(summary).toBeFocused();
    await expect(summary.getByRole('heading', { level: 2 })).toBeInViewport();
    await page.keyboard.press('Tab');
    await expect(summary.getByRole('region', { name: 'Attack and countermeasure comparison' })).toBeFocused();

    const scan = await new AxeBuilder({ page }).include('.exhibit-strip')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });
}

test('an Exhibits link opens the closed section that it leads to', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const exhibits = page.getByRole('navigation', { name: 'Exhibits', exact: true });
  const link = exhibits.getByRole('link', { name: 'Fault injection', exact: true });
  await expect(page.locator('#reveal-2')).not.toHaveAttribute('open');
  // Chromium opens a closed <details> by itself when a link leads into it. Some browsers do not.
  // Cancel the browser's own jump once, so that only the page can open the section.
  await page.evaluate(() => document.addEventListener('click', (event) => event.preventDefault(), { once: true }));
  await link.click();
  await expect(page.locator('#reveal-2')).toHaveAttribute('open');

  await link.click();
  await expect(page).toHaveURL(/#attack-2$/);
  await expect(page.locator('#attack-2').getByRole('heading', { level: 2 })).toBeInViewport();
});

test('the Exhibits strip does not mark an attack in a closed section as the current one', async ({ page }) => {
  await page.goto('./');
  // Some browsers give the content of a closed <details> no box at all. Do the same here.
  await page.addStyleTag({ content: 'details.attack-reveal:not([open]) > :not(summary) { display: none !important; }' });
  await page.evaluate(() => {
    window.scrollTo({ top: 0, behavior: 'instant' });
    window.dispatchEvent(new Event('resize'));
  });
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  const current = page.locator('.exhibit-strip a[aria-current="true"]');
  await expect(current).toHaveCount(1);
  await expect(current).toHaveAttribute('href', '#attack-1');
});
