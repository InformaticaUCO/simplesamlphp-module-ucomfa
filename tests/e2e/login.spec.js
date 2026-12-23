const { test, expect } = require('@playwright/test');
const {
  portal, resetMfa, openPortalWithPassword, expectPortal, enrollPasskey,
} = require('./helpers');

const button = (page) => page.getByRole('button', { name: 'Sign in with Passkey' });
const status = (page) => page.getByRole('status');
const calls = (page) => page.evaluate(() => window.passkeyCalls);
const pending = (page, mediation) => expect.poll(() => page.evaluate(
  () => window.passkeyCalls.filter((call) => call.pending).map((call) => call.mediation),
)).toEqual([mediation]);

/** Records the calls to navigator.credentials.get(), and lets a test reject the one in progress as the browser does. */
async function watchPasskeyCalls(page) {
  await page.addInitScript(() => {
    window.passkeyCalls = [];
    window.passkeyOverlaps = 0;
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = (options) => {
      const call = { mediation: options.mediation || 'modal', pending: true, outcome: '' };
      window.passkeyOverlaps += window.passkeyCalls.some((other) => other.pending) ? 1 : 0;
      window.passkeyCalls.push(call);
      const cancelled = new Promise((_resolve, reject) => {
        window.cancelPasskey = () => reject(new DOMException('cancelled', 'NotAllowedError'));
      });
      return Promise.race([get(options), cancelled]).then(
        (assertion) => { call.outcome = 'accepted'; return assertion; },
        (err) => { call.outcome = err.name; throw err; },
      ).finally(() => { call.pending = false; });
    };
  });
}

const returnToThePage = (page, event) => page.evaluate((type) => window.dispatchEvent(new Event(type)), event);
const restore = (page) => page.evaluate(
  () => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })),
);

test.describe('with a passkey', () => {
  let authenticator;

  test.beforeEach(async ({ page, context }) => {
    authenticator = await enrollPasskey(page);
    await context.clearCookies();
    await watchPasskeyCalls(page);
  });

  test('the button signs in without a second factor or leaving the page', async ({ page }) => {
    const violations = [];
    page.on('console', (message) => {
      if (message.text().includes('Content Security Policy')) violations.push(message.text());
    });
    await page.goto(portal);
    await pending(page, 'conditional');
    const urls = [];
    page.on('framenavigated', (frame) => urls.push(frame.url()));

    await authenticator.touch();
    await button(page).click();
    await expectPortal(page);
    // Only the passkey source sets this display name
    await expect(page.getByText('Employee User')).toBeVisible();
    expect(urls[0]).toContain('&complete=1');
    expect(violations).toEqual([]);
  });

  test('a suggested passkey signs in', async ({ page }) => {
    await page.goto(portal);
    await expect(page.getByLabel('Username')).toHaveAttribute('autocomplete', 'username webauthn');
    await pending(page, 'conditional');
    await expect(status(page)).toBeEmpty();

    // The virtual authenticator picks the suggestion as soon as it gets it
    await authenticator.touch();
    await page.reload();
    await expectPortal(page);
    await expect(page.getByText('Employee User')).toBeVisible();
  });

  test('a suggestion still works after the challenge has expired', async ({ page }) => {
    const challenges = [];
    page.on('response', async (response) => {
      if (response.url().endsWith('/passwordless-options')) challenges.push((await response.json()).challenge);
    });
    await page.clock.install();
    await page.goto(portal);
    await pending(page, 'conditional');

    await page.clock.fastForward('04:30');
    await expect.poll(() => calls(page).then((all) => all.length)).toBe(2);
    await pending(page, 'conditional');
    expect(await page.evaluate(() => window.passkeyOverlaps)).toBe(0);
    await expect(status(page)).toBeEmpty();

    // The server only knows the last challenge
    await authenticator.touch();
    await page.clock.fastForward('04:30');
    await expectPortal(page);
    expect(new Set(challenges).size).toBe(3);
  });

  test('after cancelling the button, the suggestions work again without reloading', async ({ page }) => {
    await page.goto(portal);
    await pending(page, 'conditional');
    await button(page).click();
    await pending(page, 'modal');
    expect((await calls(page))[0].outcome).toBe('AbortError');
    expect(await page.evaluate(() => window.passkeyOverlaps)).toBe(0);
    await expect(status(page)).toHaveText('Waiting for Passkey verification...');

    await page.evaluate(() => window.cancelPasskey());
    await expect(status(page)).toHaveText('Passkey verification failed.');
    await expect(button(page)).toBeEnabled();
    await expect(button(page)).toBeFocused();
    await pending(page, 'conditional');

    await button(page).click();
    await pending(page, 'modal');
    await authenticator.touch();
    await page.evaluate(() => window.cancelPasskey());
    await expectPortal(page);
  });

  test('a cancelled suggestion shows nothing and is offered again', async ({ page }) => {
    await page.clock.install();
    await page.goto(portal);
    await pending(page, 'conditional');
    await page.clock.fastForward('00:05');

    await page.evaluate(() => window.cancelPasskey());
    await expect.poll(() => calls(page).then((all) => all.length)).toBe(2);
    await pending(page, 'conditional');
    await expect(status(page)).toBeEmpty();
  });

  test('a browser that rejects every suggestion at once is not asked in a loop', async ({ page }) => {
    await page.addInitScript(() => {
      navigator.credentials.get = () => {
        window.rejected = (window.rejected || 0) + 1;
        return Promise.reject(new DOMException('no', 'NotAllowedError'));
      };
    });
    await page.goto(portal);
    await expect.poll(() => page.evaluate(() => window.rejected)).toBe(1);
    await page.waitForTimeout(500);
    expect(await page.evaluate(() => window.rejected)).toBe(1);
    await expect(status(page)).toBeEmpty();

    await page.evaluate(() => window.dispatchEvent(new Event('focus')));
    await expect.poll(() => page.evaluate(() => window.rejected)).toBe(2);
  });

  test('a suggestion that expired while the computer slept is renewed when the user returns', async ({ page }) => {
    await page.clock.install();
    await page.goto(portal);
    await pending(page, 'conditional');
    await page.evaluate(() => window.dispatchEvent(new Event('focus')));
    expect(await calls(page)).toHaveLength(1);

    await page.clock.setSystemTime(Date.now() + 10 * 60 * 1000);
    await page.evaluate(() => window.dispatchEvent(new Event('focus')));
    await expect.poll(() => calls(page).then((all) => all.length)).toBe(2);
    await pending(page, 'conditional');
  });

  test('a refused passkey shows a translated message, and the password still works', async ({ page, browser }) => {
    const admin = await browser.newContext();
    await resetMfa(await admin.newPage());
    await admin.close();

    await page.goto(portal);
    await authenticator.touch();
    await page.goto(`${page.url()}&language=es`);
    await expect(status(page)).toHaveText('Passkey no reconocida');
    await authenticator.release();
    await pending(page, 'conditional');

    const spanishButton = page.getByRole('button', { name: 'Iniciar sesión con Passkey' });
    await spanishButton.click();
    await pending(page, 'modal');
    await expect(status(page)).toHaveText('Esperando la verificación con Passkey...');
    await page.evaluate(() => window.cancelPasskey());
    await expect(status(page)).toHaveText('La verificación con Passkey ha fallado.');
    await pending(page, 'conditional');

    await authenticator.touch();
    await spanishButton.click();
    await expect(status(page)).toHaveText('Passkey no reconocida');
    await authenticator.release();

    await page.getByLabel('Nombre de usuario').fill('employee');
    await page.getByLabel('Contraseña').fill('employeepass');
    await page.getByLabel('Contraseña').press('Enter');
    await expect(page.getByRole('heading', { name: 'Mi configuración MFA' })).toBeVisible();
  });

  test('without suggestions in the browser, nothing starts until the button is pressed', async ({ page }) => {
    await page.addInitScript(() => {
      PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(false);
    });
    await page.goto(portal);
    await expect(button(page)).toBeVisible();
    await page.waitForTimeout(300);
    expect(await calls(page)).toEqual([]);

    await authenticator.touch();
    await button(page).click();
    await expectPortal(page);
  });

  test('the button does not wait for a suggestion whose request hangs', async ({ page }) => {
    let requests = 0;
    await page.route('**/passwordless-options', (route) => (++requests === 1 ? undefined : route.continue()));
    await page.goto(portal);
    await expect.poll(() => requests).toBe(1);

    await authenticator.touch();
    await button(page).click();
    await expectPortal(page);
  });

  test('a request for options that hangs gives the button back', async ({ page }) => {
    let requests = 0;
    await page.route('**/passwordless-options', () => { requests += 1; });
    await page.clock.install();
    await page.goto(portal);
    await button(page).click();
    await expect.poll(() => requests).toBe(2);
    await expect(button(page)).toBeDisabled();

    await page.clock.fastForward('00:16');
    await expect(status(page)).toHaveText('Passkey verification failed.');
    await expect(button(page)).toBeEnabled();
    await expect.poll(() => requests).toBe(3);

    await page.unrouteAll();
    await page.clock.fastForward('00:16');
    await returnToThePage(page, 'focus');
    await pending(page, 'conditional');
  });

  test('while a passkey is verified the password cannot be sent, until the request fails', async ({ page }) => {
    let requests = 0;
    await page.route('**/passwordless-verify', () => { requests += 1; });
    await page.clock.install();
    await page.goto(portal);
    await pending(page, 'conditional');
    await page.getByLabel('Username').fill('employee');
    await page.getByLabel('Password').fill('employeepass');
    await authenticator.touch();
    await button(page).click();
    await expect.poll(() => requests).toBe(1);
    await authenticator.release();

    const login = page.getByRole('button', { name: 'Login' });
    await expect(login).toBeDisabled();
    const url = page.url();
    await page.getByLabel('Password').press('Enter');
    await page.clock.fastForward('00:20');
    await expect(login).toBeDisabled();
    expect(page.url()).toBe(url);

    await page.clock.fastForward('00:11');
    await expect(status(page)).toHaveText('Passkey verification failed.');
    await expect(button(page)).toBeEnabled();
    await pending(page, 'conditional');
    await login.click();
    await expect(page.getByRole('heading', { name: 'Two-factor authentication' })).toBeVisible();
  });

  for (const event of ['focus', 'online']) {
    test(`suggestions come back on ${event} after their first request fails`, async ({ page }) => {
      let requests = 0;
      await page.route('**/passwordless-options', (route) => {
        requests += 1;
        return event === 'online' ? route.abort() : route.fulfill({ status: 503, body: 'down' });
      });
      await page.goto(portal);
      await expect.poll(() => requests).toBe(1);
      await page.waitForTimeout(500);
      expect(requests).toBe(1);
      await expect(status(page)).toBeEmpty();

      await page.unrouteAll();
      await returnToThePage(page, event);
      await pending(page, 'conditional');
    });
  }

  test('an expired login is not asked for suggestions again', async ({ page }) => {
    let requests = 0;
    await page.route('**/passwordless-options', (route) => {
      requests += 1;
      return route.fulfill({ status: 400, json: { error: 'Authentication state expired' } });
    });
    await page.goto(portal);
    await expect.poll(() => requests).toBe(1);
    await page.waitForTimeout(300);
    await returnToThePage(page, 'focus');
    await page.waitForTimeout(300);
    expect(requests).toBe(1);
  });

  test('if the server fails, the button says so in Spanish and the password still works', async ({ page }) => {
    await page.route('**/passwordless-options', (route) => route.fulfill({ status: 500, body: '<h1>Error</h1>' }));
    await page.goto(portal);
    await page.goto(`${page.url()}&language=es`);
    await page.getByRole('button', { name: 'Iniciar sesión con Passkey' }).click();
    await expect(status(page)).toHaveText('No se ha podido completar la operación. Inténtalo de nuevo.');

    await page.getByLabel('Nombre de usuario').fill('employee');
    await page.getByLabel('Contraseña').fill('employeepass');
    await page.getByRole('button', { name: 'Iniciar sesión', exact: true }).click();
    await expect(page.getByLabel('Contraseña')).toBeHidden();
  });

  test('a page restored by the back button starts again without an error', async ({ page }) => {
    await page.goto(portal);
    await pending(page, 'conditional');
    await button(page).click();
    await pending(page, 'modal');
    await restore(page);
    await expect(button(page)).toBeEnabled();
    await pending(page, 'conditional');
    await expect(status(page)).toBeEmpty();
    await expect(button(page)).not.toBeFocused();

    let requests = 0;
    await page.route('**/passwordless-verify', () => { requests += 1; });
    await authenticator.touch();
    await button(page).click();
    await expect.poll(() => requests).toBe(1);
    await authenticator.release();
    await expect(page.getByRole('button', { name: 'Login' })).toBeDisabled();
    await restore(page);
    await expect(page.getByRole('button', { name: 'Login' })).toBeEnabled();
    await expect(button(page)).toBeEnabled();
    await pending(page, 'conditional');
    await expect(status(page)).toBeEmpty();
  });

  test('the password asks for the second factor', async ({ page }) => {
    await openPortalWithPassword(page);
    await expect(page.getByRole('heading', { name: 'Two-factor authentication' })).toBeVisible();
  });
});

test('a wrong password is explained on the page, which keeps the username', async ({ page }) => {
  await resetMfa(page);
  await page.goto(portal);
  await expect(page.getByLabel('Username')).toBeFocused();
  await page.keyboard.type('employee');
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Password')).toBeFocused();
  await page.keyboard.type('wrong');
  await page.keyboard.press('Enter');

  await expect(page.getByRole('alert')).toContainText('Incorrect username or password');
  await expect(page).toHaveURL(/ucomfa\/login\?/);
  await expect(page.getByLabel('Username')).toHaveValue('employee');
  await expect(page.getByLabel('Password')).toBeFocused();
  await expect(page.getByLabel('Password')).toHaveAccessibleDescription(/Incorrect username or password/);

  await page.keyboard.type('employeepass');
  await page.keyboard.press('Enter');
  await expectPortal(page);
});

for (const width of [1280, 320]) {
  test(`the buttons are aligned with the fields at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.goto(portal);
    await page.goto(`${page.url()}&language=es`);
    const boxes = await Promise.all([
      page.locator('#username'),
      page.getByRole('button', { name: 'Iniciar sesión', exact: true }),
      page.getByRole('button', { name: 'Iniciar sesión con Passkey' }),
    ].map((element) => element.boundingBox()));
    const card = await page.locator('.ucomfa-card').boundingBox();
    expect(new Set(boxes.map((box) => box.x)).size).toBe(1);
    for (const box of boxes) {
      expect(box.x + box.width).toBeLessThanOrEqual(card.x + card.width);
    }
  });
}

test('without WebAuthn there is no button', async ({ page }) => {
  await page.addInitScript(() => { delete window.PublicKeyCredential; });
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto(portal);
  await expect(page.getByRole('button', { name: 'Login' })).toBeVisible();
  await expect(button(page)).toBeHidden();
  expect(errors).toEqual([]);
});

test.describe('without JavaScript', () => {
  test.use({ javaScriptEnabled: false });

  test('there is no button, and the password form works', async ({ page }) => {
    await page.goto(portal);
    await expect(button(page)).toBeHidden();
    await page.getByLabel('Username').fill('employee');
    await page.getByLabel('Password').fill('wrong');
    await page.getByRole('button', { name: 'Login' }).click();
    await expect(page.getByRole('alert')).toContainText('Incorrect username or password');
  });
});
