// Drives Chromium with the unpacked extension for tests/browser_e2e.sh:
//   node passkey.cjs PROFILE EXTENSION PORT URL OP [FRAME]
// Opens URL and, in the page (or in its frame from host FRAME), asks for a
// passkey (OP get or create) as a site would. The browser's own WebAuthn
// gets a virtual authenticator, so a request the extension hands back
// ("fallback") is answered by it. Prints one JSON line: what the page got.
const { chromium } = require('playwright');

(async () => {
  const [profile, ext, port, url, op, frameHost] = process.argv.slice(2);
  const ctx = await chromium.launchPersistentContext(profile, {
    executablePath: process.env.CHROMIUM || '/usr/bin/chromium',
    headless: true,
    args: [
      '--headless=new',
      `--disable-extensions-except=${ext}`,
      `--load-extension=${ext}`,
      `--host-resolver-rules=MAP * 127.0.0.1:${port}`,
      '--ignore-certificate-errors',
    ],
  });
  if (!ctx.serviceWorkers()[0]) await ctx.waitForEvent('serviceworker', { timeout: 15000 });
  const page = ctx.pages()[0] || (await ctx.newPage());
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable', { enableUI: false });
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  await page.goto(url);
  await page.waitForLoadState('load');
  for (const f of page.frames()) await f.waitForLoadState('load');
  const target = frameHost ? page.frames().find((f) => new URL(f.url()).host === frameHost) : page.mainFrame();
  const got = await target.evaluate(async (op) => {
    const challenge = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const rpId = location.hostname;
    const publicKey =
      op === 'get'
        ? { challenge, rpId, timeout: 5000, userVerification: 'required' }
        : { challenge, rp: { id: rpId, name: 'Shop' }, user: { id: new Uint8Array([9]), name: 'ada', displayName: 'Ada' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 5000, authenticatorSelection: { userVerification: 'required' } };
    const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
    try {
      const c = await navigator.credentials[op]({ publicKey });
      return {
        ok: true,
        id: c.id,
        isCredential: c instanceof PublicKeyCredential,
        assertion: c.response instanceof AuthenticatorAssertionResponse,
        clientData: JSON.parse(new TextDecoder().decode(c.response.clientDataJSON)),
        authData: c.response.authenticatorData ? hex(c.response.authenticatorData).length / 2 : (c.response.getAuthenticatorData ? hex(c.response.getAuthenticatorData()).length / 2 : 0),
        signature: c.response.signature ? hex(c.response.signature) : '',
      };
    } catch (e) {
      return { ok: false, name: e.name };
    }
  }, op);
  console.log(JSON.stringify(got));
  await ctx.close();
})().catch((e) => {
  console.log(JSON.stringify({ error: String(e) }));
  process.exit(1);
});
