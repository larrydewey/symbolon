// Passkeys in the page (SPEC 22.5.1), in the page's own world. It wraps
// navigator.credentials.create and .get: a request for a passkey goes to
// the extension (bridge.js, then background.js), which asks the agent; the
// person approves it in the Symbolon window, outside the page, where its
// progress shows. When Symbolon has no passkey for the site, or the person
// chooses another authenticator, the browser's own dialog runs as it would
// have. Nothing is kept here: the page could read anything this script
// held. The origin the agent sees is the one the browser reports for this
// frame, never what this script says.
(() => {
  const creds = navigator.credentials;
  // Runs once per document (a content script at document_start); it marks
  // nothing on the page's objects, which pages could read to tell that
  // Symbolon is installed.
  if (!creds || !window.PublicKeyCredential) return;
  const nativeCreate = creds.create.bind(creds);
  const nativeGet = creds.get.bind(creds);
  const CHANNEL = 'symbolon-webauthn-1';
  let next = 1;

  const b64u = (buf) => {
    const b = new Uint8Array(buf instanceof ArrayBuffer ? buf : buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
    let s = '';
    for (const x of b) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const unb64u = (s) => {
    const t = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
    const b = new Uint8Array(t.length);
    for (let i = 0; i < t.length; i++) b[i] = t.charCodeAt(i);
    return b.buffer;
  };
  const isBuf = (v) => v instanceof ArrayBuffer || ArrayBuffer.isView(v);

  // The options as WebAuthn's JSON form (buffers in base64url), the form
  // Android's Credential Manager hands a provider too.
  function toJSON(v) {
    if (isBuf(v)) return b64u(v);
    if (Array.isArray(v)) return v.map(toJSON);
    if (v && typeof v === 'object') {
      const o = {};
      for (const k of Object.keys(v)) if (k !== 'signal') o[k] = toJSON(v[k]);
      return o;
    }
    return v;
  }

  function ask(op, publicKey) {
    const id = next++;
    return new Promise((resolve) => {
      const onMsg = (e) => {
        if (e.source !== window || !e.data || e.data.channel !== CHANNEL || e.data.dir !== 'reply' || e.data.id !== id) return;
        window.removeEventListener('message', onMsg);
        resolve(e.data.reply || { type: 'fallback' });
      };
      window.addEventListener('message', onMsg);
      window.postMessage({ channel: CHANNEL, dir: 'ask', id, op, request: JSON.stringify(toJSON(publicKey)) }, window.location.origin);
    });
  }

  function define(obj, props) {
    for (const [k, v] of Object.entries(props)) Object.defineProperty(obj, k, { value: v, enumerable: true });
    return obj;
  }

  // A PublicKeyCredential the page can use as the browser's own.
  function credentialOf(json) {
    const r = json.response;
    const response =
      'attestationObject' in r
        ? define(Object.create(AuthenticatorAttestationResponse.prototype), {
            clientDataJSON: unb64u(r.clientDataJSON),
            attestationObject: unb64u(r.attestationObject),
            getTransports: () => ['internal', 'hybrid'],
            getAuthenticatorData: () => unb64u(r.authenticatorData),
            getPublicKey: () => (r.publicKey ? unb64u(r.publicKey) : null),
            getPublicKeyAlgorithm: () => -7,
          })
        : define(Object.create(AuthenticatorAssertionResponse.prototype), {
            clientDataJSON: unb64u(r.clientDataJSON),
            authenticatorData: unb64u(r.authenticatorData),
            signature: unb64u(r.signature),
            userHandle: r.userHandle ? unb64u(r.userHandle) : null,
          });
    return define(Object.create(PublicKeyCredential.prototype), {
      id: json.id,
      rawId: unb64u(json.rawId || json.id),
      type: 'public-key',
      authenticatorAttachment: 'cross-platform',
      response,
      getClientExtensionResults: () => json.clientExtensionResults || {},
      toJSON: () => json,
    });
  }

  async function handle(op, options, native) {
    const pk = options && options.publicKey;
    // Only a modal request for a passkey; a conditional one (the browser's
    // autofill list) and anything else stay the browser's.
    if (!pk || options.mediation === 'conditional') return native(options);
    if (options.signal && options.signal.aborted) throw new DOMException('aborted', 'AbortError');
    const reply = await ask(op, pk);
    if (reply.type === 'passkey' && reply.response) return credentialOf(JSON.parse(reply.response));
    if (reply.type === 'cancel') throw new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError');
    return native(options);
  }

  const wrapped = {
    create: (options) => handle('create', options, nativeCreate),
    get: (options) => handle('get', options, nativeGet),
  };
  Object.defineProperty(creds, 'create', { value: wrapped.create, configurable: true, writable: true });
  Object.defineProperty(creds, 'get', { value: wrapped.get, configurable: true, writable: true });
})();
