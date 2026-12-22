const { test, expect } = require('@playwright/test');

const module = '/simplesaml/module.php/ucomfa/';
const payload = '"></script><img src=x onerror=alert(1)>';

// SimpleSAMLphp's default CSP would block the payload and hide a missing escape
test.use({ bypassCSP: true });

async function login(page, heading) {
  await page.goto(module);
  await page.getByLabel('Username').fill('hostile');
  await page.getByLabel('Password').fill('hostilepass');
  const response = page.waitForResponse((r) => /ucomfa\/(verify\?.*)?$/.test(r.url()) && r.status() === 200);
  await page.getByRole('button', { name: 'Login' }).click();
  expect((await response).headers()['content-security-policy']).toContain("script-src 'self';");
  await expect(page.getByRole('heading', { name: heading })).toBeVisible();
}

test('hostile attributes and device names run no script', async ({ page, context }) => {
  const alerts = [];
  page.on('dialog', async (dialog) => {
    alerts.push(page.url());
    await dialog.dismiss();
  });

  await page.goto(`${module}admin?uid=${encodeURIComponent(payload)}`);
  await page.getByLabel('Password').fill('admin');
  await page.getByRole('button', { name: 'Login' }).click();
  await page.getByLabel('Reason').fill(payload);
  await page.getByRole('button', { name: 'Execute reset' }).click();
  await expect(page.getByText('MFA reset completed')).toBeVisible();
  await context.clearCookies();

  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  await login(page, 'My MFA Settings');
  await page.goto(`${module}totp/setup`);
  await expect(page.locator('.ucomfa-qr svg')).toBeVisible();

  await page.goto(module);
  await page.getByPlaceholder('Device name').fill(payload);
  await page.getByRole('button', { name: 'Add Passkey' }).click();
  await page.getByRole('link', { name: 'I have saved my recovery codes' }).click();
  await expect(page.getByRole('cell', { name: payload })).toBeVisible();
  await page.locator('[data-open-totp-modal="1"]').first().click();
  await expect(page.locator('#ucomfa-totp-modal-qr svg')).toBeVisible();

  await page.goto(`${module}recovery-codes`);
  await page.getByRole('button', { name: 'Generate 10 new recovery codes' }).click();
  await expect(page.locator('#ucomfa-download-codes')).toHaveAttribute('data-uid', payload);

  await context.clearCookies();
  await login(page, 'Two-factor authentication');
  await page.waitForLoadState();
  expect(alerts).toEqual([]);
  await expect(page.getByText(payload)).toBeVisible();
});
