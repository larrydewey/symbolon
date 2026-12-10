// Between the page's world (webauthn.js) and the extension (SPEC 22.5.1):
// passes a passkey request on to background.js and its answer back. It
// adds nothing and decides nothing; background.js takes the frame's origin
// from the browser.
(() => {
  const CHANNEL = 'symbolon-webauthn-1';
  window.addEventListener('message', (e) => {
    if (e.source !== window || !e.data || e.data.channel !== CHANNEL || e.data.dir !== 'ask') return;
    const { id, op, request } = e.data;
    if (typeof request !== 'string' || (op !== 'get' && op !== 'create')) return;
    chrome.runtime
      .sendMessage({ type: 'passkey', op, request })
      .catch(() => ({ type: 'fallback' }))
      .then((reply) => window.postMessage({ channel: CHANNEL, dir: 'reply', id, reply: reply || { type: 'fallback' } }, window.location.origin));
  });
})();
