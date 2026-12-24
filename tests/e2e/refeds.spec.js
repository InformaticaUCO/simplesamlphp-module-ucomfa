const { randomUUID } = require('node:crypto');
const { deflateRawSync } = require('node:zlib');
const { test, expect } = require('@playwright/test');
const {
  resetMfa, addAuthenticator, openPortalWithPassword, expectPortal, codesDialog, enrollPasskey, totpCode,
} = require('./helpers');

const status = 'urn:oasis:names:tc:SAML:2.0:status:';

// Built here, because default-sp has no way to ask for a context
function authnRequest(baseURL, context) {
  const sso = `${baseURL}/simplesaml/module.php/saml/idp/singleSignOnService`;
  const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_${randomUUID()}" Version="2.0"
    IssueInstant="${new Date().toISOString().replace(/\.\d+/, '')}" Destination="${sso}">
    <saml:Issuer>${baseURL}/simplesaml/module.php/saml/sp/metadata/default-sp</saml:Issuer>
    <samlp:RequestedAuthnContext>
      <saml:AuthnContextClassRef>${context}</saml:AuthnContextClassRef>
    </samlp:RequestedAuthnContext>
  </samlp:AuthnRequest>`;
  return `${sso}?${new URLSearchParams({ SAMLRequest: deflateRawSync(xml).toString('base64') })}`;
}

const mfa = 'https://refeds.org/profile/mfa';
const phr = 'https://refeds.org/profile/mfa/phr';

/** What the SP receives once `action` finishes the login. */
async function answerTo(page, action) {
  const answer = page.waitForRequest((r) => r.method() === 'POST' && r.url().includes('/saml/sp/saml2-acs.php/'));
  await action();
  const response = Buffer.from((await answer).postDataJSON().SAMLResponse, 'base64').toString();

  return {
    codes: [...response.matchAll(/StatusCode Value="([^"]+)"/g)].map((match) => match[1].replace(status, '')),
    context: response.match(/AuthnContextClassRef>([^<]+)</)?.[1] ?? null,
  };
}

const asserted = (context) => ({ codes: ['Success'], context });
const refused = { codes: ['Responder', 'NoAuthnContext'], context: null };

async function logIn(page) {
  await page.getByLabel('Username').fill('employee');
  await page.getByLabel('Password').fill('employeepass');
  await page.getByRole('button', { name: 'Login' }).click();
}

const verifyWithPasskey = (page) => page.getByRole('button', { name: 'Verify with Passkey' });
const cancel = (page) => page.getByRole('button', { name: 'Cancel and return to the service' });

test('phr is asserted for a Passkey after the password, and the session is reused', async ({ page, context, baseURL }) => {
  const authenticator = await enrollPasskey(page);
  await context.clearCookies();
  await page.goto(authnRequest(baseURL, phr));
  await logIn(page);
  await expect(page.getByText('This service only accepts a Passkey.')).toBeVisible();
  await authenticator.touch();
  expect(await answerTo(page, () => verifyWithPasskey(page).click())).toEqual(asserted(phr));

  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, mfa)))).toEqual(asserted(mfa));
  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, phr)))).toEqual(asserted(phr));
});

test('phr is asserted for a passwordless login', async ({ page, context, baseURL }) => {
  const authenticator = await enrollPasskey(page);
  await context.clearCookies();
  // The suggestion of the login page is accepted as soon as it opens
  await authenticator.touch();
  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, phr)))).toEqual(asserted(phr));
});

for (const requested of [phr, mfa]) {
  test(`a user without methods registers a Passkey and has to use it for ${requested}`, async ({ page, baseURL }) => {
    await resetMfa(page);
    const authenticator = await addAuthenticator(page);
    await page.goto(authnRequest(baseURL, requested));
    await logIn(page);
    await expect(page.getByText('This service only accepts a Passkey, and you do not have one yet.')).toHaveCount(requested === phr ? 1 : 0);
    await expect(page.getByRole('button', { name: 'Activate TOTP' })).toHaveCount(requested === phr ? 0 : 1);
    await authenticator.touch();
    await page.getByRole('button', { name: 'Add Passkey' }).click();
    await expect(page.locator('.ucomfa-code-item')).toHaveCount(10);
    await page.getByRole('link', { name: 'Continue', exact: true }).click();
    await expect(page.getByText('Passkey added. Use it now to continue to the service.')).toBeVisible();
    expect(await answerTo(page, () => verifyWithPasskey(page).click())).toEqual(asserted(requested));
  });
}

test('a session with TOTP is not enough: the user confirms it, registers a Passkey and uses it', async ({ page, baseURL }) => {
  await resetMfa(page);
  const authenticator = await addAuthenticator(page);
  await openPortalWithPassword(page);
  await expectPortal(page);
  await page.getByRole('link', { name: 'Set up authenticator app' }).click();
  const secret = page.locator('#ucomfa-totp-modal-secret');
  await expect(secret).toHaveText(/^[A-Z2-7]{16,}$/);
  const key = await secret.innerText();
  await page.locator('#ucomfa-totp-modal-code').fill(totpCode(key));
  await expect(codesDialog(page)).toBeVisible();

  await page.goto(authnRequest(baseURL, phr));
  await expect(page.getByText('Confirm your identity first, and then set it up.')).toBeVisible();
  await page.getByLabel('6-digit code').fill(totpCode(key, 1));
  await expect(page.getByText('Now set up the Passkey that the service requires.')).toBeVisible();
  await authenticator.touch();
  await page.getByRole('button', { name: 'Add Passkey' }).click();
  await expect(page.getByText('Passkey added. Use it now to continue to the service.')).toBeVisible();
  expect(await answerTo(page, () => verifyWithPasskey(page).click())).toEqual(asserted(phr));
});

test('a user who cancels returns to the service with NoAuthnContext', async ({ page, context, baseURL }) => {
  await enrollPasskey(page);
  await context.clearCookies();
  await page.goto(authnRequest(baseURL, phr));
  await logIn(page);
  expect(await answerTo(page, () => cancel(page).click())).toEqual(refused);
});

test('a reset ends a session opened with a Passkey alone, and the password signs in again', async ({ page, context, browser, baseURL }) => {
  const authenticator = await enrollPasskey(page);
  await context.clearCookies();
  // The virtual authenticator picks the suggestion of the login page as soon as it gets it
  await authenticator.touch();
  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, mfa)))).toEqual(asserted(mfa));
  await authenticator.release();
  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, phr)))).toEqual(asserted(phr));

  const admin = await browser.newContext();
  await resetMfa(await admin.newPage());
  await admin.close();

  expect(await answerTo(page, () => page.goto(authnRequest(baseURL, mfa)))).toEqual(refused);
  await openPortalWithPassword(page);
  await expectPortal(page);
  await expect(page.getByRole('button', { name: 'Add Passkey' })).toBeVisible();
});
