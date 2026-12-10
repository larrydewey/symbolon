# Symbolon browser extension

Fills logins and payment cards from Symbolon in Chromium-based browsers and
Firefox. The extension holds nothing. When you press the toolbar button or
Ctrl+Shift+L, it finds the login and card fields in each frame of the page
and asks the agent for values. The agent opens the Symbolon window, outside
the page, which shows the site, takes your PIN and lets you choose the item.
The agent then checks the item against the page and sends back only the
fields each frame may receive. See SPEC sections 22.2, 22.5 and 22.7.

On a sign-up page (a new-password field), the window also offers to create
a login: it generates a strong password, saves it in your vault, and only
then fills it into the new and confirm fields. On a second-step page, the
current one-time code fills the code field; the code's key never leaves
the agent.

Card fields may also go into a payment processor's frame (Stripe,
Braintree, Adyen, Square) on another site's checkout. Login fields go only
to the site they were saved for.

Passkeys: when a site asks for a passkey, the Symbolon window opens
with the site and the account, takes your PIN, and shows the sign-in's
progress while your devices and Symbolon Home sign together; Cancel stops
it everywhere. If Symbolon has no passkey for the site, or you choose
"Use another passkey or security key", the browser's own dialog runs as
usual. A small script in each page passes the page's own request on and
keeps nothing; the extension takes the page's origin from the browser,
never from the page. See SPEC sections 10.4.1 and 22.5.1.

## Install (development)

1. Build the agent (`symbolon-resid`: `target/symbolon`) and the app
   (`symbolon-flutter`: `flutter build linux`).
2. Register the agent as the extension's native messaging host:

       ./install.sh ../symbolon-resid/target/symbolon \
           ../symbolon-flutter/build/linux/x64/release/bundle/symbolon_ui

3. Load this directory as an unpacked extension (`chrome://extensions`,
   Developer mode, "Load unpacked"). The key in `manifest.json` gives it
   the ID `kkhginlcfndkhicoihlaccmmahljipjp`, which `install.sh` allows. In
   Firefox, load `manifest.json` from `about:debugging`.

On Hyprland and other tiling window managers the Symbolon window opens
tiled. To float it, add a rule for the class `dev.symbolon.symbolon_ui`.

## Tests

`symbolon-resid/tests/browser_e2e.sh` runs headless Chromium with this
extension against local test sites that keep their real origins. A
stand-in plays the Symbolon window. The tests check that the card goes into
the processor's frame and the cardholder name onto the page, that the ad
frame and every password field get nothing, that a login fills only on its
own site, and that cancel, a login for another site and an answer without
the token are refused. For passkeys it checks, against a virtual authenticator, that a
sign-in and a new passkey answered by the window reach the page as a
`PublicKeyCredential` with client data for the page's own origin, that
cancel is `NotAllowedError`, that a hand-back reaches the browser's own
authenticator, and that another site's frame never opens the window.
