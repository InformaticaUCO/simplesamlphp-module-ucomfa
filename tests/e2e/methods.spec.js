const { test, expect } = require('@playwright/test');
const {
  portal, resetMfa, addAuthenticator, openPortalWithPassword, expectPortal, codesDialog, totpCode,
} = require('./helpers');

const code = (page) => page.getByLabel('6-digit code');

/** "changer" and "changer-restricted" are the same user; only the second one must use Passkeys. */
const logIn = (page, username) => openPortalWithPassword(page, username, 'changerpass');

test('a user with only TOTP who must use Passkeys changes the method inside the login', async ({ page, context }) => {
  await resetMfa(page, 'changer');
  const authenticator = await addAuthenticator(page);
  await logIn(page, 'changer');
  await expectPortal(page);
  await page.getByRole('link', { name: 'Set up authenticator app' }).click();
  const secret = page.locator('#ucomfa-totp-modal-secret');
  await expect(secret).toHaveText(/^[A-Z2-7]{16,}$/);
  const key = await secret.innerText();
  await page.locator('#ucomfa-totp-modal-code').fill(totpCode(key));
  await expect(codesDialog(page)).toBeVisible();

  // The TOTP is accepted one last time, to register a Passkey
  await context.clearCookies();
  await logIn(page, 'changer-restricted');
  await expect(page.getByText('Your verification method is no longer accepted.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Register Passkey' })).toHaveCount(0);
  await expect(page.getByRole('checkbox', { name: 'Remember this device' })).toHaveCount(0);
  await code(page).fill(totpCode(key, 1));
  await expect(page.getByText('Set up a Passkey now to continue.')).toBeVisible();
  await authenticator.touch();
  await page.locator('#ucomfa-register-passkey').click();
  await expect(page.getByText('Passkey added. Use it now to continue to the service.')).toBeVisible();
  await page.getByRole('button', { name: 'Verify with Passkey' }).click();
  await expectPortal(page);
  await authenticator.release();

  // The SP of the portal does not get the attribute of the rule
  await expect(page.getByText('No longer allowed. You can only remove this method.')).toHaveCount(2);
  await expect(page.getByRole('link', { name: 'Replace TOTP key' })).toHaveCount(0);
  await expect(page.getByText('register a second Passkey')).toBeVisible();
  const setup = await page.request.get(`${portal}totp/setup`, { headers: { Accept: 'application/json' } });
  expect(setup.status()).toBe(403);

  // From now on only the Passkey is accepted
  await context.clearCookies();
  await logIn(page, 'changer-restricted');
  await expect(page.getByRole('button', { name: 'Verify with Passkey' })).toBeVisible();
  await expect(code(page)).toHaveCount(0);
  const button = page.locator('#ucomfa-auth-passkey');
  const refused = await page.request.post(`${portal}verify`, {
    form: {
      csrf_token: await button.getAttribute('data-csrf-token'),
      StateId: await button.getAttribute('data-state-id'),
      method: 'totp',
      code: totpCode(key, 1),
    },
  });
  expect(refused.status()).toBe(403);
  expect(await refused.text()).toContain('This method is not allowed for your account.');
  await authenticator.touch();
  await page.getByRole('button', { name: 'Verify with Passkey' }).click();
  await expectPortal(page);
});

test('a browser without WebAuthn is told to continue elsewhere', async ({ page, context }) => {
  await resetMfa(page, 'changer');
  const authenticator = await addAuthenticator(page);
  await logIn(page, 'changer-restricted');
  await expectPortal(page);
  await authenticator.touch();
  await page.getByRole('button', { name: 'Add Passkey' }).click();
  await expect(page.getByRole('cell', { name: 'Never' })).toBeVisible();
  const warning = page.getByText('Continue on another device or browser.');

  await context.clearCookies();
  await authenticator.release();
  await logIn(page, 'changer-restricted');
  await expect(page.getByRole('button', { name: 'Verify with Passkey' })).toBeVisible();
  await expect(warning).toBeHidden();

  await page.addInitScript(() => { delete window.PublicKeyCredential; });
  await page.reload();
  await expect(warning).toBeVisible();
});

test('the portal says so too, in a browser without WebAuthn', async ({ page }) => {
  await resetMfa(page, 'changer');
  await page.addInitScript(() => { delete window.PublicKeyCredential; });
  await logIn(page, 'changer-restricted');
  await expectPortal(page);
  await expect(page.getByRole('alert')).toHaveText(/Continue on another device or browser\./);
});

test('without JavaScript the page explains why the Passkey button does nothing', async ({ page, browser }) => {
  await resetMfa(page, 'changer');
  const authenticator = await addAuthenticator(page);
  await logIn(page, 'changer-restricted');
  await expectPortal(page);
  await authenticator.touch();
  await page.getByRole('button', { name: 'Add Passkey' }).click();
  await expect(page.getByRole('cell', { name: 'Never' })).toBeVisible();

  const context = await browser.newContext({ javaScriptEnabled: false, locale: 'en-US' });
  const withoutJavaScript = await context.newPage();
  await logIn(withoutJavaScript, 'changer-restricted');
  // Playwright does not look for texts inside <noscript>
  const explanation = withoutJavaScript.locator('[data-ucomfa-panel="passkey"] noscript p');
  await expect(explanation).toBeVisible();
  await expect(explanation).toContainText('Passkeys need JavaScript.');
  await context.close();
});
