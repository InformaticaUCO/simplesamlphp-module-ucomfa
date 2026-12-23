const { expect } = require('@playwright/test');

const portal = '/simplesaml/module.php/ucomfa/';

async function resetMfa(page, uid = 'employee') {
  await page.goto(`${portal}admin?uid=${encodeURIComponent(uid)}`);
  await page.getByLabel('Password').fill('admin');
  await page.getByRole('button', { name: 'Login' }).click();
  await page.getByLabel('Reason').fill('E2E');
  await page.getByRole('button', { name: 'Execute reset' }).click();
  await expect(page.getByText('MFA reset completed')).toBeVisible();
  await page.context().clearCookies();
}

/**
 * Nobody touches it until touch(): otherwise it would accept the suggestion of the login page as soon as it opens.
 */
async function addAuthenticator(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: false,
    },
  });
  const presence = (enabled) => cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId, enabled });

  return { touch: () => presence(true), release: () => presence(false) };
}

async function openPortalWithPassword(page) {
  await page.goto(portal);
  await page.getByLabel('Username').fill('employee');
  await page.getByLabel('Password').fill('employeepass');
  await page.getByRole('button', { name: 'Login' }).click();
}

async function expectPortal(page) {
  await expect(page.getByRole('heading', { name: 'My MFA Settings' })).toBeVisible();
}

const codesDialog = (page) => page.getByRole('dialog', { name: 'Recovery Codes' });

/** Leaves the browser in the portal, with a passkey of "employee" in the authenticator. */
async function enrollPasskey(page) {
  await resetMfa(page);
  const authenticator = await addAuthenticator(page);
  await openPortalWithPassword(page);
  await expectPortal(page);
  await authenticator.touch();
  await page.getByPlaceholder('Device name').fill('E2E passkey');
  await page.getByRole('button', { name: 'Add Passkey' }).click();
  await expect(codesDialog(page)).toBeVisible();
  await authenticator.release();

  return authenticator;
}

module.exports = {
  portal, resetMfa, addAuthenticator, openPortalWithPassword, expectPortal, codesDialog, enrollPasskey,
};
