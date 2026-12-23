const { randomUUID } = require('node:crypto');
const { deflateRawSync } = require('node:zlib');
const { test, expect } = require('@playwright/test');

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

test('a request for phr alone is answered with NoAuthnContext in a browser without a session', async ({ page, baseURL }) => {
  const answer = page.waitForRequest((r) => r.method() === 'POST' && r.url().includes('/saml/sp/saml2-acs.php/'));
  await page.goto(authnRequest(baseURL, 'https://refeds.org/profile/mfa/phr'));
  await page.getByLabel('Username').fill('employee');
  await page.getByLabel('Password').fill('employeepass');
  await page.getByRole('button', { name: 'Login' }).click();

  const response = Buffer.from((await answer).postDataJSON().SAMLResponse, 'base64').toString();
  const codes = [...response.matchAll(/StatusCode Value="([^"]+)"/g)].map((match) => match[1]);
  expect(codes).toEqual([`${status}Responder`, `${status}NoAuthnContext`]);
  expect(response).not.toContain('Assertion ');
});
