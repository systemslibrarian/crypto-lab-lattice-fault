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
