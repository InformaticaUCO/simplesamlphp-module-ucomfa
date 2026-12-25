const { test, expect } = require('@playwright/test');
const {
  portal, resetMfa, expectPortal, enrollPasskey, authnRequest, answerTo, mfa, phr, asserted, refused,
} = require('./helpers');

// ucomfa:Passkey as the authentication source of the IdP itself, without MultiAuth nor ucomfa:Login

let authenticator;

const passkeyPage = (page) => page.getByRole('heading', { name: 'Sign in with Passkey' });

// The virtual authenticator does not complete a request that was open before the touch
async function touchAndReload(page) {
  await authenticator.touch();
  await page.reload();
}

test.beforeEach(async ({ page, context, baseURL }) => {
  authenticator = await enrollPasskey(page);
  await context.clearCookies();
  await context.addCookies([{ name: 'sandbox_idp_auth', value: 'passkey', url: baseURL }]);
});

test('the IdP asks for the Passkey only, and it reaches the SP', async ({ page }) => {
  await page.goto(portal);
  await expect(passkeyPage(page)).toBeVisible();
  await expect(page.getByLabel('Password')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Use username and password' })).toHaveCount(0);
  await touchAndReload(page);
  await expectPortal(page);
  // Only the passkey source sets this display name
  await expect(page.getByText('Employee User')).toBeVisible();
});

test('the context requested is asserted, the session is reused, and ForceAuthn asks again', async ({ page, baseURL }) => {
  await authenticator.touch();
  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, phr)))).toEqual(asserted(phr));

  await authenticator.release();
  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, mfa)))).toEqual(asserted(mfa));

  await page.goto(authnRequest(baseURL, phr, { forceAuthn: true }));
  await expect(passkeyPage(page)).toBeVisible();
  expect(await answerTo(page, () => touchAndReload(page))).toEqual(asserted(phr));
});

test('a removed Passkey ends the session and no longer signs in', async ({ page, browser, baseURL }) => {
  await authenticator.touch();
  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, mfa)))).toEqual(asserted(mfa));

  const admin = await browser.newContext();
  await resetMfa(await admin.newPage());
  await admin.close();

  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, mfa)))).toEqual(refused);
  await page.goto(authnRequest(baseURL, mfa));
  await expect(page.getByText('Passkey not recognized')).toBeVisible();
});
