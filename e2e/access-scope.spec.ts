import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('timing and physical access are distinct assumptions', async ({ page }) => {
  await page.goto('./');
  const warning = page.getByRole('note').filter({ hasText: 'browser models device behavior' });
  await expect(warning).toContainText('Timing can be measured from outside the device');

  await page.locator('#reveal-3 > summary').click();
  const timing = page.locator('#attack-3');
  await expect(timing).toBeVisible();
  await expect(timing).toContainText('target decapsulates on request');
  await expect(timing.getByRole('note').filter({ hasText: 'modeled step counts' }))
    .toContainText('from a separate device over a serial link');
  await expect(timing.getByRole('img', { name: /modeled restoring-division cycles/ })).toBeVisible();
  const { violations } = await new AxeBuilder({ page })
    .include('.app-shell > .sim-warning')
    .include('#attack-3')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});
