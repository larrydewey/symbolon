#!/usr/bin/env python3
# A stand-in for the app's consent window (--fill-consent REQUEST) in
# tests/browser_e2e.sh: it reads the request, records it, and answers with
# the item named by STUB_ANSWER (card, login, other-login, otp, create,
# cancel, wrong-token, silent, slow: a login after STUB_DELAY seconds) over
# the host's loopback connection.
import base64, json, os, socket, sys, time

assert sys.argv[1] in ("--fill-consent", "--passkey-consent")
req = json.load(open(sys.argv[2]))
with open(os.environ["STUB_LOG"], "a") as f:
    f.write(json.dumps(dict(req, window=sys.argv[1])) + "\n")
mode = os.environ.get("STUB_ANSWER", "card")

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def answer(body):
    s = socket.create_connection(("127.0.0.1", req["port"]))
    s.sendall((req["token"] + "\n" + body).encode())
    s.close()

# The passkey window (SPEC 22.5.1): pk-ok answers with a response built as
# the app builds one (client data from the origin the host passed, the
# page's challenge), fallback hands the request back, cancel refuses.
if sys.argv[1] == "--passkey-consent":
    pk = json.loads(req["request"])
    cd = json.dumps({"type": "webauthn." + req["op"], "challenge": pk["challenge"], "origin": req["origin"], "crossOrigin": False}).encode()
    cid = b"\x5a" * 16
    if req["op"] == "get":
        resp = {"authenticatorData": b64u(b"\x01" * 37), "signature": b64u(b"\x30\x02\x01\x01"), "userHandle": None}
    else:
        resp = {"attestationObject": b64u(b"\xa0"), "authenticatorData": b64u(b"\x02" * 37), "publicKey": b64u(b"\x04" * 65)}
    resp["clientDataJSON"] = b64u(cd)
    full = {"id": b64u(cid), "rawId": b64u(cid), "type": "public-key", "response": resp, "clientExtensionResults": {}}
    if mode == "pk-ok":
        answer("ok passkey\nresponse " + json.dumps(full).encode().hex() + "\nend\n")
    elif mode == "fallback":
        answer("ok fallback\nend\n")
    else:
        answer("cancel\n")
    sys.exit(0)
if mode == "slow":
    time.sleep(float(os.environ.get("STUB_DELAY", "4")))
    mode = "login"
if mode == "silent":
    sys.exit(0)

def hx(s): return s.encode().hex()

items = {
    "card": ("card", {"cardholder": "Ada Lovelace", "number": "4111111111111111", "expiry": "08/29", "cvv": "123", "pin": "9999"}),
    "login": ("login", {"origin": req["top"], "username": "ada@example.com", "current": "pa\"ss\\w0rd é"}),
    "other-login": ("login", {"origin": "https://elsewhere.example", "username": "ada", "current": "x"}),
    # The current code (the agent gives it for a fill, never the key).
    "otp": ("login", {"origin": req["top"], "username": "ada@example.com", "current": "pw", "otp": "287082"}),
    # A login just created here: its new password for the new-password fields.
    "create": ("login", {"origin": req["top"], "username": "ada@shop.example", "current": "Gen-3rat3d_pw!", "new": "Gen-3rat3d_pw!"}),
}
token = "00" * 32 if mode == "wrong-token" else req["token"]
if mode == "squat":
    body = ""
elif mode == "cancel":
    body = token + "\ncancel\n"
else:
    kind, fields = items["card" if mode == "wrong-token" else mode]
    body = token + "\nok " + kind + "\n" + "".join(f"{k} {hx(v)}\n" for k, v in fields.items()) + "end\n"
if mode == "squat":
    # A local process that connects first and sends nothing: the host must
    # drop it and still take the window's connection.
    squatter = socket.create_connection(("127.0.0.1", req["port"]))
    kind, fields = items["card"]
    body = token + "\nok card\n" + "".join(f"{k} {hx(v)}\n" for k, v in fields.items()) + "end\n"
# The window connects and proves the token as it opens, answers later.
s = socket.create_connection(("127.0.0.1", req["port"]))
head, rest = body.split("\n", 1)
s.sendall((head + "\n").encode())
time.sleep(0.3)
s.sendall(rest.encode())
s.close()
