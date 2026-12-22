const { test, expect } = require('@playwright/test');

const portal = '/simplesaml/module.php/ucomfa/';

async function openPortalWithPassword(page) {
  await page.goto(portal);
  await page.getByLabel('Username').fill('employee');
  await page.getByLabel('Password').fill('employeepass');
  await page.getByRole('button', { name: 'Login' }).click();
}

// IdP-initiated, because default-sp has no way to ask for an authentication source
async function openPortalWithPasskey(page, baseURL) {
  const sso = new URL('/simplesaml/module.php/saml/idp/singleSignOnService', baseURL);
  sso.search = new URLSearchParams({
    spentityid: `${baseURL}/simplesaml/module.php/saml/sp/metadata/default-sp`,
    RelayState: baseURL + portal,
    source: 'passkey',
  });
  await page.goto(sso.href);
}

async function expectPortal(page) {
  await expect(page.getByRole('heading', { name: 'My MFA Settings' })).toBeVisible();
}

async function verifySecondFactor(page) {
  await expect(page.getByRole('heading', { name: 'Two-factor authentication' })).toBeVisible();
  await page.getByRole('button', { name: 'Verify with Passkey' }).click();
}

const passkeyRow = (page) => page.getByRole('row', { name: 'E2E passkey' });
const codesDialog = (page) => page.getByRole('dialog', { name: 'Recovery Codes' });

test.beforeEach(async ({ page, context }) => {
  await page.goto('/simplesaml/module.php/ucomfa/admin?uid=employee');
  await page.getByLabel('Password').fill('admin');
  await page.getByRole('button', { name: 'Login' }).click();
  await page.getByLabel('Reason').fill('E2E');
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

  await openPortalWithPassword(page);
  await expectPortal(page);
  await page.getByPlaceholder('Device name').fill('E2E passkey');
  await page.getByRole('button', { name: 'Add Passkey' }).click();
  await expect(codesDialog(page)).toBeVisible();
});

test('the first passkey shows the recovery codes and is listed', async ({ page }) => {
  await expect(codesDialog(page).locator('.ucomfa-code-item')).toHaveText(Array(10).fill(/^\w{4}-\w{4}$/));
  await codesDialog(page).getByRole('link', { name: 'I have saved my recovery codes' }).click();
  await expect(passkeyRow(page)).toBeVisible();
});

test('password login with the passkey as second factor reaches the SP', async ({ page, context }) => {
  await context.clearCookies();
  await openPortalWithPassword(page);
  await verifySecondFactor(page);
  await expectPortal(page);
});

test('passwordless login reaches the SP', async ({ page, context, baseURL }) => {
  await context.clearCookies();
  await openPortalWithPasskey(page, baseURL);
  await expectPortal(page);
  // Only the passkey source sets this display name
  await expect(page.getByText('Employee User')).toBeVisible();
});

test('a cancelled passkey shows its error in Spanish', async ({ page, context }) => {
  await context.clearCookies();
  await openPortalWithPassword(page);
  await expect(page.getByRole('heading', { name: 'Two-factor authentication' })).toBeVisible();
  await page.goto(`${page.url()}&language=es`);
  await page.evaluate(() => {
    navigator.credentials.get = () => Promise.reject(new DOMException('cancelled', 'NotAllowedError'));
  });
  await page.getByRole('button', { name: 'Verificar con Passkey' }).click();
  await expect(page.getByText('La verificación con Passkey ha fallado.')).toBeVisible();
});

test('revoking a passkey asks for it again and then it no longer logs in', async ({ page, context, baseURL }) => {
  await context.clearCookies();
  await openPortalWithPassword(page);
  await page.getByRole('checkbox', { name: 'Remember this device' }).check();
  await verifySecondFactor(page);
  await expectPortal(page);

  // A trusted device skips the second factor, so this session has no recent MFA verification
  await context.clearCookies({ name: /^(?!SSP_MFA_TRUST$)/ });
  await openPortalWithPassword(page);
  await expect(page.getByText('requires a recent MFA verification')).toBeVisible();

  const reauth = page.waitForResponse('**/api/reauth/webauthn-verify');
  await passkeyRow(page).getByRole('button', { name: 'Remove' }).click();
  await page.getByRole('button', { name: 'Confirm', exact: true }).click();
  expect((await reauth).status()).toBe(200);
  await expect(page.getByText('Passkey removed.')).toBeVisible();
  await expect(page.getByText('No Passkeys registered')).toBeVisible();

  // The authenticator still holds the credential that the server has forgotten
  await context.clearCookies();
  await openPortalWithPasskey(page, baseURL);
  await expect(page.getByText('Passkey not recognized')).toBeVisible();
  await page.goto(portal);
  await expect(page.getByLabel('Username')).toBeVisible();
});
