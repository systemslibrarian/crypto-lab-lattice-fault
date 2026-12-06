import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('signing mode and deployment guidance bound the fault lesson', async ({ page }) => {
  await page.goto('./');
  const signing = page.getByRole('note', { name: 'What this attack is not' });
  const section = page.locator('#reveal-4');
  await section.locator('summary').click();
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
  const { violations } = await new AxeBuilder({ page }).include('#attack-4 .misconception')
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
  const { violations } = await new AxeBuilder({ page })
    .include('.app-shell > .sim-warning')
    .include('#attack-3')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});
