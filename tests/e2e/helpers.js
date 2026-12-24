const { createHmac, randomUUID } = require('node:crypto');
const { deflateRawSync } = require('node:zlib');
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

async function openPortalWithPassword(page, username = 'employee', password = 'employeepass') {
  await page.goto(portal);
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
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

/** The code of an authenticator app; `ahead` skips time steps, since each one is accepted only once. */
function totpCode(secret, ahead = 0) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secret].map((char) => alphabet.indexOf(char).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + ahead));
  const hash = createHmac('sha1', key).update(step).digest();
  const number = hash.readUInt32BE(hash[19] & 15) & 0x7fffffff;

  return String(number % 1000000).padStart(6, '0');
}

const status = 'urn:oasis:names:tc:SAML:2.0:status:';

// Built here, because default-sp has no way to ask for a context
function authnRequest(baseURL, context, { forceAuthn = false } = {}) {
  const sso = `${baseURL}/simplesaml/module.php/saml/idp/singleSignOnService`;
  const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_${randomUUID()}" Version="2.0"
    IssueInstant="${new Date().toISOString().replace(/\.\d+/, '')}" Destination="${sso}" ForceAuthn="${forceAuthn}">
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

module.exports = {
  portal, resetMfa, addAuthenticator, openPortalWithPassword, expectPortal, codesDialog, enrollPasskey,
  totpCode, authnRequest, answerTo, mfa, phr, asserted, refused,
};
