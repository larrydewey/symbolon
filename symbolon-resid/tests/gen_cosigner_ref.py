#!/usr/bin/env python3
"""Generates src/cosigner/cosigner_ref_test.resid. The request and end-duress
signing bytes, the DK and duress sub-key signatures and the message hashes
are made here, in Python (separate CBOR encoder, cryptography's ECDSA,
hashlib), not by the code under test.

    python3 tests/gen_cosigner_ref.py
"""
import hashlib, os, random
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

random.seed(31)
HERE = os.path.dirname(os.path.abspath(__file__))
rb = lambda n: bytes(random.randrange(256) for _ in range(n))


def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    if n < 65536: return bytes([major << 5 | 25]) + n.to_bytes(2, 'big')
    return bytes([major << 5 | 26]) + n.to_bytes(4, 'big')

uint = lambda n: head(0, n)
bstr = lambda b: head(2, len(b)) + b
tstr = lambda s: head(3, len(s.encode())) + s.encode()
arr = lambda items: head(4, len(items)) + b''.join(items)


def newkey():
    k = ec.derive_private_key(int.from_bytes(rb(32), 'big') % (2**255) + 1, ec.SECP256R1())
    n = k.public_key().public_numbers()
    return k, b'\x04' + n.x.to_bytes(32, 'big') + n.y.to_bytes(32, 'big')


def sign(k, msg):
    r, s = decode_dss_signature(k.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


L = lambda b: '[' + ', '.join(str(x) for x in b) + ']'
H = lambda b: '"' + bytes(b).hex() + '"'

SIGN, RESHARE, ENROLL, RECOVERY, KIT, POLICY = range(6)
EPOCH = 4
(a_dk, a_pub), (a_dur, a_dur_pub), (b_dk, b_pub), (c_dk, c_pub), (x_dk, x_pub) = [newkey() for _ in range(5)]
a_id, b_id, c_id, kit_id, cos_id = rb(32), rb(32), rb(32), rb(32), rb(32)
log_id, digest = rb(32), rb(32)


def tbs(sid, m, epoch, who, kind):
    return arr([tstr('symbolon v1 cosign'), bstr(sid), bstr(m), uint(epoch), bstr(who), uint(kind)])


def req(key, who, kind=SIGN, epoch=EPOCH, sid=None, m=None, flip=False):
    sid = sid or rb(32)
    m = m or rb(32)
    sg = bytearray(sign(key, tbs(sid, m, epoch, who, kind)))
    if flip: sg[7] ^= 1
    return (f'CosignRequest {{ .session_id = {L(sid)}, .message = {L(m)}, .epoch = {epoch}, '
            f'.requester = {L(who)}, .kind = {kind}, .sig = {L(sg)} }}'), sid, m


ref_sid, ref_m = rb(32), rb(32)
ref_tbs = tbs(ref_sid, ref_m, EPOCH, a_id, RESHARE)
first, _, first_m = req(a_dk, a_id)


BEACON = 7
REPLAY = rb(32)


def beacon_case(key, who, now, pname, oname, state='fresh()', sid=None, time_shift=0, kind_kit=False):
    sid = sid or rb(32)
    m = rb(32)
    sg = sign(key, tbs(sid, m, EPOCH, who, BEACON))
    party = f'pt({L(who)}, party_kind_kit(), [])' if kind_kit else f'party_by_id_t({L(who)})'
    return (f'Party {pname} = {party};\n'
            f'    BeaconOutcome {oname} = cosigner_beacon({state}, {pname}, {L(sid)}, {L(tbs(sid, m, EPOCH, who, BEACON))}, {L(sg)}, {now + time_shift}, {now});')


def end_tbs(started): return arr([tstr('symbolon v1 end-duress'), bstr(log_id), uint(started)])


def esig(key, who, started): return f'EventSig {{ .signer = {L(who)}, .sig = {L(sign(key, end_tbs(started)))} }}'


DSTART = 5000
r = lambda *a, **k: req(*a, **k)[0]

out = f'''// The cosigner policy (src/cosigner/cosigner.resid) against signing bytes,
// signatures and hashes made by an independent implementation
// (tests/gen_cosigner_ref.py). Generated; do not edit by hand.

import "../types.resid";
import "../core/log.resid";
import "cosigner.resid";
import "crypto.resid";

Str hx(List(Int) b) {{ return hex_encode(b); }}

Party pt(List(Int) id, UInt(8) kind, List(Int) key) {{
    return Party {{ .id = id, .kind = kind, .auth_key = key, .hpke_key = [], .label = "p", .attestation = NoAttestation, .sig2_key = [], .kem2_key = [] }};
}}

LogHead head_at(UInt(64) seq, List(Int) dig) {{
    Quorum q = Quorum {{
        .parties = [pt({L(a_id)}, party_kind_device(), {L(a_pub)}), pt({L(b_id)}, party_kind_device(), {L(b_pub)}),
                    pt({L(c_id)}, party_kind_device(), {L(c_pub)}), pt({L(kit_id)}, party_kind_kit(), {L(a_pub)}),
                    pt({L(cos_id)}, party_kind_cosigner(), {L(x_pub)})],
        .t = 2, .root_pubkey = [], .epoch = {EPOCH}, .transcript_digest = [], .kv_commits = [] }};
    Policy p = Policy {{
        .device_sigs_for_authority = 2, .recovery_delay_sec = 86400, .guardians = [], .guardian_threshold = 0,
        .witnesses = [], .duress_window_sec = 600, .cosigner_policy = CosignerLimit(3) }};
    return LogHead {{ .log_id = {L(log_id)}, .sequence = seq, .digest = dig, .quorum = q, .policy = p }};
}}

VerifiedHead vh(UInt(64) seq, List(Int) dig) {{ return VerifiedHead {{ .head = head_at(seq, dig), .witness_cosigs = [], .pending = [], .suite = 1, .time = 0, .pending_info = [], .vetoes = 0, .vetoed = [] }}; }}

CosignerState fresh() {{
    return cosigner_new(vh(9, {L(digest)}), [DuressKey {{ .party = {L(a_id)}, .subkey = {L(a_dur_pub)} }}]);
}}

Party party_by_id_t(List(Int) id) {{ return party_find(head_at(9, []).quorum.parties, id, 0); }}

Party party_find(List(Party) ps, List(Int) id, Int i) {{
    if (i >= ps.len()) {{ return pt(id, party_kind_device(), []); }}
    if (hex_encode(ps[i].id) == hex_encode(id)) {{ return ps[i]; }}
    return party_find(ps, id, i + 1);
}}

Str err_str(SymbolonError e) {{
    return match e {{
        ErrInvalidLog(s) => "log: " + s, ErrInvalidSignature(s) => "sig: " + s,
        ErrQuorumNotMet(h, n) => f"quorum {{h}}/{{n}}", ErrStaleEpoch(h, c) => f"epoch {{h}}/{{c}}",
        ErrVaultIntegrity(s) => s, ErrPolicyViolation(s) => "policy: " + s, ErrDuressContainment(s) => "duress: " + s,
        ErrRecoveryFailed(s) => s, ErrRotationFailed(s) => s, ErrAttestationFailed(s) => s,
        ErrCapabilityDenied(s) => s, ErrNetwork(s) => "net: " + s, ErrStorage(s) => s, ErrHardware(s) => s,
        ErrInternal(s) => s
    }};
}}

Str said(CosignOutcome o) {{ return match o {{ Proceed(_) => "proceed", Refuse(_, e) => err_str(e) }}; }}
CosignerState st(CosignOutcome o) {{ return match o {{ Proceed(s) => s, Refuse(s, _) => s }}; }}

test "request signing bytes equal the reference" {{
    expect(hx(request_tbs({L(ref_sid)}, {L(ref_m)}, {EPOCH}, {L(a_id)}, {RESHARE}))).toEqual({H(ref_tbs)});
}}

test "end-duress signing bytes equal the reference" {{
    expect(hx(end_duress_tbs({L(log_id)}, {DSTART}))).toEqual({H(end_tbs(DSTART))});
}}

test "a device's DK-signed request proceeds and is recorded with H(m)" {{
    CosignOutcome o = cosign_decide(fresh(), {first}, 100);
    expect(said(o)).toEqual("proceed");
    CosignerState s = st(o);
    expect(s.records.len()).toEqual(1);
    expect(hx(s.records[0].message_hash)).toEqual({H(hashlib.sha256(first_m).digest())});
    expect(hx(s.records[0].requester)).toEqual({H(a_id)});
    expect(s.records[0].time).toEqual(100);
}}

test "a session identifier is accepted once" {{
    CosignerState s = st(cosign_decide(fresh(), {first}, 100));
    expect(said(cosign_decide(s, {first}, 101))).toEqual("policy: session identifier seen before");
}}

test "the kit, the cosigner and strangers are refused even with a valid key" {{
    expect(said(cosign_decide(fresh(), {r(a_dk, kit_id)}, 1))).toEqual("policy: requester is not a device of the current quorum");
    expect(said(cosign_decide(fresh(), {r(x_dk, cos_id)}, 1))).toEqual("policy: requester is not a device of the current quorum");
    expect(said(cosign_decide(fresh(), {r(a_dk, rb(32))}, 1))).toEqual("policy: requester is not a device of the current quorum");
}}

test "a flipped signature bit, another device's key and a stale epoch are refused" {{
    expect(said(cosign_decide(fresh(), {r(a_dk, a_id, flip=True)}, 1))).toEqual("sig: cosign request");
    expect(said(cosign_decide(fresh(), {r(b_dk, a_id)}, 1))).toEqual("sig: cosign request");
    expect(said(cosign_decide(fresh(), {r(a_dk, a_id, epoch=EPOCH - 1)}, 1))).toEqual("epoch {EPOCH - 1}/{EPOCH}");
}}

test "the hourly rate limit counts one device's sessions only" {{
    CosignerState s1 = st(cosign_decide(fresh(), {r(a_dk, a_id)}, 10));
    CosignerState s2 = st(cosign_decide(s1, {r(a_dk, a_id)}, 20));
    CosignerState s3 = st(cosign_decide(s2, {r(a_dk, a_id)}, 30));
    expect(said(cosign_decide(s3, {r(a_dk, a_id)}, 40))).toEqual("policy: rate limit");
    expect(said(cosign_decide(s3, {r(b_dk, b_id)}, 40))).toEqual("proceed");
    // An hour after the first session one slot is free again.
    expect(said(cosign_decide(s3, {r(a_dk, a_id)}, 3611))).toEqual("proceed");
}}

test "a duress-key request signs; authority requests from any device then look like an outage" {{
    CosignOutcome o = cosign_decide(fresh(), {r(a_dur, a_id)}, {DSTART});
    expect(said(o)).toEqual("proceed");
    CosignerState s = st(o);
    expect(cosigner_in_duress(s, {DSTART + 1})).toBeTrue();
    expect(said(cosign_decide(s, {r(b_dk, b_id, kind=RESHARE)}, {DSTART + 2}))).toEqual("net: cosigner unreachable");
    expect(said(cosign_decide(s, {r(c_dk, c_id, kind=ENROLL)}, {DSTART + 2}))).toEqual("net: cosigner unreachable");
    expect(said(cosign_decide(s, {r(a_dk, a_id, kind=RECOVERY)}, {DSTART + 2}))).toEqual("net: cosigner unreachable");
    expect(said(cosign_decide(s, {r(b_dk, b_id, kind=KIT)}, {DSTART + 2}))).toEqual("net: cosigner unreachable");
    expect(said(cosign_decide(s, {r(b_dk, b_id, kind=POLICY)}, {DSTART + 2}))).toEqual("net: cosigner unreachable");
    // Every other refusal during the window has the same face.
    expect(said(cosign_decide(s, {r(a_dk, kit_id)}, {DSTART + 2}))).toEqual("net: cosigner unreachable");
    expect(said(cosign_decide(s, {r(a_dk, a_id, flip=True)}, {DSTART + 2}))).toEqual("net: cosigner unreachable");
    // Signing for the subset still works, from either key.
    expect(said(cosign_decide(s, {r(b_dk, b_id)}, {DSTART + 3}))).toEqual("proceed");
}}

test "outside duress the same authority requests proceed" {{
    expect(said(cosign_decide(fresh(), {r(b_dk, b_id, kind=RESHARE)}, 1))).toEqual("proceed");
    expect(said(cosign_decide(fresh(), {r(c_dk, c_id, kind=ENROLL)}, 1))).toEqual("proceed");
}}

test "the duress window ends after policy[6] seconds" {{
    CosignerState s = st(cosign_decide(fresh(), {r(a_dur, a_id)}, {DSTART}));
    expect(cosigner_in_duress(s, {DSTART + 599})).toBeTrue();
    expect(cosigner_in_duress(s, {DSTART + 600})).toBeFalse();
    expect(said(cosign_decide(s, {r(b_dk, b_id, kind=RESHARE)}, {DSTART + 600}))).toEqual("proceed");
}}

Str ended(CosignerState s, EndDuress m, Int now) {{
    return match cosigner_end_duress(s, m, now) {{
        Ok(x) => if (cosigner_in_duress(x, now)) {{ "still" }} else {{ "ended" }},
        Err(e) => err_str(e)
    }};
}}

test "end-duress needs policy[1] devices other than the duress device" {{
    CosignerState s = st(cosign_decide(fresh(), {r(a_dur, a_id)}, {DSTART}));
    expect(ended(s, EndDuress {{ .log_id = {L(log_id)}, .started_at = {DSTART}, .sigs = [{esig(b_dk, b_id, DSTART)}, {esig(c_dk, c_id, DSTART)}] }}, {DSTART + 5})).toEqual("ended");
    expect(ended(s, EndDuress {{ .log_id = {L(log_id)}, .started_at = {DSTART}, .sigs = [{esig(b_dk, b_id, DSTART)}] }}, {DSTART + 5})).toEqual("quorum 1/2");
    expect(ended(s, EndDuress {{ .log_id = {L(log_id)}, .started_at = {DSTART}, .sigs = [{esig(a_dk, a_id, DSTART)}, {esig(b_dk, b_id, DSTART)}] }}, {DSTART + 5})).toEqual("quorum 1/2");
    expect(ended(s, EndDuress {{ .log_id = {L(log_id)}, .started_at = {DSTART}, .sigs = [{esig(b_dk, b_id, DSTART)}, {esig(b_dk, b_id, DSTART)}] }}, {DSTART + 5})).toEqual("quorum 1/2");
    expect(ended(s, EndDuress {{ .log_id = {L(log_id)}, .started_at = {DSTART}, .sigs = [{esig(b_dk, b_id, DSTART + 1)}, {esig(c_dk, c_id, DSTART + 1)}] }}, {DSTART + 5})).toEqual("quorum 0/2");
    expect(ended(s, EndDuress {{ .log_id = {L(log_id)}, .started_at = {DSTART + 1}, .sigs = [{esig(b_dk, b_id, DSTART + 1)}, {esig(c_dk, c_id, DSTART + 1)}] }}, {DSTART + 5})).toEqual("duress: end-duress names another window");
}}

// Unlock beacons (SPEC 14.4): kind 7, signed like requests.
Str bea(BeaconOutcome o) {{
    return (if (o.opened) {{ "opened" }} else {{ "-" }}) + (if (o.ended) {{ " ended" }} else {{ "" }});
}}

test "a DK-signed beacon changes nothing; a duress one opens the window once" {{
    {beacon_case(a_dk, a_id, DSTART, 'p0', 'b0')}
    expect(bea(b0)).toEqual("-");
    expect(cosigner_in_duress(b0.s, {DSTART + 1})).toBeFalse();
    {beacon_case(a_dur, a_id, DSTART, 'p1', 'b1')}
    expect(bea(b1)).toEqual("opened");
    expect(cosigner_in_duress(b1.s, {DSTART + 1})).toBeTrue();
    {beacon_case(a_dur, a_id, DSTART + 30, 'p2', 'b2', state='b1.s')}
    expect(bea(b2)).toEqual("-");
    expect(cosigner_in_duress(b2.s, {DSTART + 31})).toBeTrue();
}}

test "a beacon is refused when replayed, stale, or not from a device" {{
    {beacon_case(a_dur, a_id, DSTART, 'p3', 'b3', sid=REPLAY)}
    {beacon_case(a_dur, a_id, DSTART + 5, 'p4', 'b4', state='without_duress(b3.s)', sid=REPLAY)}
    expect(bea(b4)).toEqual("-");
    {beacon_case(a_dur, a_id, DSTART, 'p5', 'b5', time_shift=601)}
    expect(bea(b5)).toEqual("-");
    {beacon_case(a_dk, kit_id, DSTART, 'p6', 'b6', kind_kit=True)}
    expect(bea(b6)).toEqual("-");
}}

test "after policy[6] seconds a beacon reports the window ran out" {{
    {beacon_case(a_dur, a_id, DSTART, 'p7', 'b7')}
    {beacon_case(b_dk, b_id, DSTART + 600, 'p8', 'b8', state='b7.s')}
    expect(bea(b8)).toEqual("- ended");
    expect(window_ran_out(b7.s, {DSTART + 600})).toBeTrue();
    expect(window_ran_out(b7.s, {DSTART + 599})).toBeFalse();
}}

Str moved(CosignerState s, VerifiedHead v) {{
    return match cosigner_update_head(s, v) {{ Ok(x) => f"{{x.verified.head.sequence}}", Err(e) => err_str(e) }};
}}

test "the held head moves forward only" {{
    expect(moved(fresh(), vh(10, {L(rb(32))}))).toEqual("10");
    expect(moved(fresh(), vh(9, {L(digest)}))).toEqual("9");
    expect(moved(fresh(), vh(9, {L(rb(32))}))).toEqual("log: fork");
    expect(moved(fresh(), vh(8, {L(rb(32))}))).toEqual("log: rollback");
}}
'''

# Application grants (SPEC 12.5): request kind 9, budgets per purpose.
APP = 9


def app_tbs(sid, purpose, dg, epoch, who):
    return arr([tstr('symbolon v1 cosign app'), bstr(sid), tstr(purpose), bstr(dg), uint(epoch), bstr(who)])


def app_req(key, who, purpose='hythe unlock', epoch=EPOCH, sid=None, dg=None, flip=False):
    sid = sid or rb(32)
    dg = dg or rb(32)
    sg = bytearray(sign(key, app_tbs(sid, purpose, dg, epoch, who)))
    if flip: sg[9] ^= 1
    return (f'AppRequest {{ .session_id = {L(sid)}, .purpose = "{purpose}", .digest = {L(dg)}, .epoch = {epoch}, '
            f'.requester = {L(who)}, .sig = {L(sg)} }}')


def grant_tbs(log, epoch, sid, purpose, dg, who, restricted, time):
    return arr([tstr('symbolon v1 cosign grant'), bstr(log), uint(epoch), bstr(sid), tstr(purpose), bstr(dg), bstr(who),
                b'\xf5' if restricted else b'\xf4', uint(time)])


g_sid, g_dg = rb(32), rb(32)
g_tbs = grant_tbs(log_id, EPOCH, g_sid, 'hythe unlock', g_dg, a_id, False, 7000)
g_sig = sign(x_dk, g_tbs)
G = (f'AppGrant {{ .log_id = {L(log_id)}, .epoch = {EPOCH}, .session_id = {L(g_sid)}, .purpose = "hythe unlock", '
     f'.digest = {L(g_dg)}, .requester = {L(a_id)}, .restricted = false, .time = 7000 }}')
a = lambda *x, **k: app_req(*x, **k)

out += f"""
// ─── Application grants (SPEC 12.5) ─────────────────────────────────

// The head of fresh(), with grants for "hythe unlock" limited to 2 an hour
// and "hythe sealed" turned off.
CosignerState fresh_grants() {{
    LogHead h = head_at(9, {L(digest)});
    Policy p = Policy {{
        .device_sigs_for_authority = 2, .recovery_delay_sec = 86400, .guardians = [], .guardian_threshold = 0, .witnesses = [], .duress_window_sec = 600,
        .cosigner_policy = CosignerLimits(Limits {{ .sign = 3, .eval = 60, .purposes = [PurposeLimit {{ .purpose = "hythe sealed", .per_hour = 0 }}, PurposeLimit {{ .purpose = "hythe unlock", .per_hour = 2 }}] }}) }};
    LogHead h2 = LogHead {{ .log_id = h.log_id, .sequence = h.sequence, .digest = h.digest, .quorum = h.quorum, .policy = p }};
    return cosigner_new(VerifiedHead {{ .head = h2, .witness_cosigs = [], .pending = [], .suite = 1, .time = 0, .pending_info = [], .vetoes = 0, .vetoed = [] }},
                        [DuressKey {{ .party = {L(a_id)}, .subkey = {L(a_dur_pub)} }}]);
}}

Str gsaid(AppOutcome o) {{ return match o {{ Granted(_, r) => if (r) {{ "restricted" }} else {{ "granted" }}, AppRefused(_, e) => err_str(e) }}; }}
CosignerState gst(AppOutcome o) {{ return match o {{ Granted(s, _) => s, AppRefused(s, _) => s }}; }}

test "grant request and grant bytes equal the reference" {{
    expect(hx(app_request_tbs({L(g_sid)}, "hythe unlock", {L(g_dg)}, {EPOCH}, {L(a_id)}))).toEqual({H(app_tbs(g_sid, 'hythe unlock', g_dg, EPOCH, a_id))});
    expect(hx(grant_tbs({G}))).toEqual({H(g_tbs)});
}}

test "a grant is recorded with its purpose and spends no signing budget" {{
    CosignerState s1 = gst(cosign_decide_app(fresh(), {a(a_dk, a_id)}, 10));
    CosignerState s2 = gst(cosign_decide_app(s1, {a(a_dk, a_id)}, 20));
    CosignerState s3 = gst(cosign_decide_app(s2, {a(a_dk, a_id)}, 30));
    CosignerState s4 = gst(cosign_decide_app(s3, {a(a_dk, a_id)}, 40));
    expect(s4.records.len()).toEqual(4);
    expect(s4.records[3].purpose).toEqual("hythe unlock");
    expect(s4.records[3].kind).toEqual({APP});
    expect(grants_used(s4.records, {L(a_id)}, "hythe unlock", 0)).toEqual(4);
    // CosignerLimit(3): three signatures still go through after four grants.
    CosignerState t1 = st(cosign_decide(s4, {r(a_dk, a_id)}, 50));
    CosignerState t2 = st(cosign_decide(t1, {r(a_dk, a_id)}, 60));
    expect(said(cosign_decide(t2, {r(a_dk, a_id)}, 70))).toEqual("proceed");
}}

test "each purpose has its own budget: 30 by default, the policy's, or off" {{
    CosignerPolicy p = fresh_grants().verified.head.policy.cosigner_policy;
    expect(grant_limit(p, "hythe unlock")).toEqual(2);
    expect(grant_limit(p, "hythe sealed")).toEqual(0);
    expect(grant_limit(p, "other app")).toEqual(30);
    expect(grant_limit(CosignerLimit(3), "hythe unlock")).toEqual(30);
    CosignerState s1 = gst(cosign_decide_app(fresh_grants(), {a(a_dk, a_id)}, 10));
    CosignerState s2 = gst(cosign_decide_app(s1, {a(a_dk, a_id)}, 20));
    expect(gsaid(cosign_decide_app(s2, {a(a_dk, a_id)}, 30))).toEqual("policy: rate limit");
    // Another device, another purpose, or an hour later: granted.
    expect(gsaid(cosign_decide_app(s2, {a(b_dk, b_id)}, 30))).toEqual("granted");
    expect(gsaid(cosign_decide_app(s2, {a(a_dk, a_id, purpose='other app')}, 30))).toEqual("granted");
    expect(gsaid(cosign_decide_app(s2, {a(a_dk, a_id)}, 3611))).toEqual("granted");
    expect(gsaid(cosign_decide_app(fresh_grants(), {a(a_dk, a_id, purpose='hythe sealed')}, 10))).toEqual("policy: rate limit");
}}

test "the duress sub-key's grant is restricted and opens the window" {{
    AppOutcome o = cosign_decide_app(fresh(), {a(a_dur, a_id)}, {DSTART});
    expect(gsaid(o)).toEqual("restricted");
    CosignerState s = gst(o);
    expect(cosigner_in_duress(s, {DSTART + 1})).toBeTrue();
    // Grants go on in the window (they are not authority requests); a DK's is not restricted.
    expect(gsaid(cosign_decide_app(s, {a(b_dk, b_id)}, {DSTART + 2}))).toEqual("granted");
    expect(gsaid(cosign_decide_app(s, {a(a_dur, a_id)}, {DSTART + 2}))).toEqual("restricted");
    // Refusals in the window look like an outage.
    expect(gsaid(cosign_decide_app(s, {a(a_dk, a_id, flip=True)}, {DSTART + 2}))).toEqual("net: cosigner unreachable");
}}

test "malformed purposes, bad signatures, stale epochs, replays and non-devices are refused" {{
    expect(gsaid(cosign_decide_app(fresh(), {a(a_dk, a_id, purpose='')}, 1))).toEqual("policy: malformed grant request");
    expect(gsaid(cosign_decide_app(fresh(), {a(a_dk, a_id, purpose='x' * 65)}, 1))).toEqual("policy: malformed grant request");
    expect(gsaid(cosign_decide_app(fresh(), {a(a_dk, a_id, flip=True)}, 1))).toEqual("sig: grant request");
    expect(gsaid(cosign_decide_app(fresh(), {a(b_dk, a_id)}, 1))).toEqual("sig: grant request");
    expect(gsaid(cosign_decide_app(fresh(), {a(a_dk, a_id, epoch=EPOCH - 1)}, 1))).toEqual("epoch {EPOCH - 1}/{EPOCH}");
    expect(gsaid(cosign_decide_app(fresh(), {a(a_dk, kit_id)}, 1))).toEqual("policy: requester is not a device of the current quorum");
    expect(gsaid(cosign_decide_app(fresh(), {a(x_dk, cos_id)}, 1))).toEqual("policy: requester is not a device of the current quorum");
    CosignerState s = gst(cosign_decide_app(fresh(), {a(a_dk, a_id, sid=REPLAY)}, 1));
    expect(gsaid(cosign_decide_app(s, {a(a_dk, a_id, sid=REPLAY)}, 2))).toEqual("policy: session identifier seen before");
}}

test "an application's party checks the grant's signature, digest, log and age" {{
    VerifiedHead v = vh(9, {L(digest)});
    expect(grant_valid(v, {G}, {L(g_sig)}, [], {L(g_dg)}, 7100, 300)).toBeTrue();
    expect(grant_valid(v, {G}, {L(g_sig)}, [], {L(rb(32))}, 7100, 300)).toBeFalse();
    expect(grant_valid(v, {G}, {L(g_sig)}, [], {L(g_dg)}, 7301, 300)).toBeFalse();
    expect(grant_valid(v, {G}, {L(bytes([g_sig[0] ^ 1]) + g_sig[1:])}, [], {L(g_dg)}, 7100, 300)).toBeFalse();
    // Signed as restricted it is another grant: the unrestricted signature does not cover it.
    AppGrant g2 = AppGrant {{ .log_id = {L(log_id)}, .epoch = {EPOCH}, .session_id = {L(g_sid)}, .purpose = "hythe unlock", .digest = {L(g_dg)}, .requester = {L(a_id)}, .restricted = true, .time = 7000 }};
    expect(grant_valid(v, g2, {L(g_sig)}, [], {L(g_dg)}, 7100, 300)).toBeFalse();
}}
"""

open(os.path.join(HERE, '..', 'src', 'cosigner', 'cosigner_ref_test.resid'), 'w').write(out)
