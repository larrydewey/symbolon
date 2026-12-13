# Symbolon: A Credential Agent for Continuity of Control

**Draft 2 -- 2026-10-12 (red-team revision, see Appendix A).** Suite 2
and the application API added 2026-11-29 (Sections 6.3, 12.5, 22.4;
Appendix B).

## Abstract

Symbolon is a credential agent. It holds a person's keys, not their
passwords, and it is built around one idea: identity on the internet is
*continuity of control* -- the ability to show, over time, that the party
acting now is the party that acted before -- and the hard part of
authentication is not the moment of login but the life of a credential:
holding it without a single point of failure, revoking it everywhere,
recovering it without escrow, resisting coercion, and controlling what a
verifier does with what it receives.

The agent speaks ordinary passkeys (WebAuthn/CTAP 2) to relying parties.
Behind each passkey is a **threshold key**: the private key never exists in
one place; any quorum of the principal's devices, recovery kit and an
optional cosigner signs together, producing a standard signature. Losing a
device loses nothing; a stolen device signs nothing alone; re-sharing
without a device revokes it at every relying party at once, with no change
on their side. A self-certifying **identity log** governs the quorum, and
the parties to it enforce the log's policy: revocation, recovery delays
with veto, and a duress mode that cannot be turned into lasting control.
Around this core the specification defines continuity proofs for relying
parties that want them, minimal and verifier-constrained disclosure of
attributes, hardware-bound sessions, a legacy password vault built
against a malicious server, and automatic rotation of every credential,
inside the agent and at relying parties, by a two-phase protocol that
never leaves the principal locked out.

## Table of contents

1. Introduction
2. Conventions and terminology
3. Threat model
4. Security goals
5. Architecture
6. Cryptographic suite
7. Data model
8. The identity log
9. Local unlock and duress
10. Threshold passkeys
11. Quorum membership: enrollment, revocation, refresh
12. The cosigner
13. Recovery
14. Duress
15. Continuity proofs
16. Session binding
17. Attribute presentation and verifier-constrained release
18. The legacy vault
19. Sharing
20. Synchronization
21. Agent attestation
22. Platform integration
23. Implementation requirements (Resid)
24. Security considerations
25. Privacy considerations
26. Credential rotation
27. Formal verification
28. Open issues
29. Organizations
30. Updates
31. A new household key

---

## 1. Introduction

### 1.1 What passkeys solved and what they left

Passkeys (WebAuthn) replace the replayable shared secret with an
origin-bound key pair, which ends phishing and verifier breaches as ways
to steal a credential. They standardize the moment of login. They leave
the credential's life to the provider, and the two kinds of provider each
keep a single point of failure:

- **Device-bound passkeys**: the device. Lose it and the credential is gone.
- **Synced passkeys** (platform keychains, password managers): the
  provider account. The private key becomes copyable software under the
  provider's encryption; losing the account loses every passkey, and
  compromising it exposes every one. Published work names synced-passkey
  providers as a single point of failure, and the 2026 "Pass-ta-key"
  research obtained, from malware on one machine, the master key for all
  passkeys synced through one provider.

Relying parties bind an account to individual keys and have no notion of
"the same principal, another key"; a W3C proposal to attach device keys to
synced credentials (`devicePubKey`, then `supplementalPubKeys`, 2023) did
not, as far as we found, ship. Revoking a lost device's passkeys still
means visiting every relying party. Account recovery, studied in under 3%
of authentication research since 2012 (PoPETs 2025), remains the path that
reintroduces phishable secrets.

Passwords persist in a long tail of relying parties, and their managers
have their own record: twelve attacks on Bitwarden, seven on LastPass, six
on Dashlane and six on 1Password under a malicious server (USENIX Security
2026); DOM-based clickjacking of 10 of 11 autofill extensions (DEF CON 33);
master passwords recoverable from memory dumps (CVE-2023-32784).

### 1.2 Approach

1. **No single point of failure.** Every passkey is a threshold key over a
   quorum of independent parties (Section 10).
2. **Identity as a log.** An append-only, self-certifying log of key
   events with pre-committed recovery keys defines who the quorum is and
   what policy it enforces (Section 8).
3. **Revocation is re-sharing.** Removing a party re-randomizes every
   share; the removed party's share stops working at every relying party,
   with no relying-party involvement (Section 11).
4. **Recovery through the quorum, under delay and veto**, never through a
   party that can act alone (Section 13).
5. **Duress cannot become durable control** (Section 14).
6. **Release only to verifiers that are proven unable to keep or forward
   the data**, where the verifier can prove it (Section 17.4).
7. **Every key reached from a verified log; every vault state verified as
   a whole; no downgrade; no escrow** (Sections 18-20).

### 1.3 Scope

In scope: the agent, its identity log, the threshold passkey protocol
between quorum parties, the cosigner, recovery, duress, continuity proofs,
storage formats, synchronization through an untrusted service, and
integration with browsers and operating systems.

Out of scope: changes to WebAuthn itself (relying parties need none for
Sections 10-14), issuance of attribute credentials, and defense against an
adversary who controls a device's kernel *and* enough other parties to
meet the threshold.

---

## 2. Conventions and terminology

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD
NOT, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in
BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in capitals.

Data structures are CDDL (RFC 8610) encoded as deterministic CBOR
(RFC 8949 §4.2.1); signatures are COSE (RFC 9052). `H` is SHA-256, `||`
concatenation, `HKDF(ikm, salt, info, L)` HKDF-SHA256 (RFC 5869), `G` the
P-256 base point, `q` its order.

| Term | Meaning |
|---|---|
| Principal | The person whose credentials the agent holds. |
| Agent | A Symbolon instance on one device. |
| Party | A holder of a share of the principal's threshold key: a device, the recovery kit, the cosigner, or (opt-in) a guardian. |
| Quorum | The set of parties and the threshold `t` the log defines. |
| Device key (DK) | A per-device signing key, non-exportable where the platform allows; authenticates a device to other parties. Never a passkey share. |
| Device encryption key (DEK) | A per-device HPKE key pair, sealed to the device. |
| Root key | The principal's threshold ECDSA key `x` with public key `X = xG`; never assembled. |
| Share | A party's Shamir share `x_i` of `x` at the current epoch. |
| Epoch | A version of the shares; each refresh or re-share starts a new epoch. |
| Chain code | A 32-byte secret known to device parties and the kit, used to derive per-credential tweaks. |
| Credential | A passkey registered with one relying party; public key `X + τG` for a per-credential tweak `τ`. |
| Identity log (IL) | The principal's append-only sequence of signed key events (Section 8). |
| Log head | The latest verified event of an IL and its digest. |
| Cosigner | A party that holds a share, is always reachable, enforces the log's policy, and never learns which relying party a signature is for (Section 12). |
| Recovery kit | An offline party: a share, the chain code and a recovery signing key, printed or on a hardware token. |
| Guardian | Another principal, identified by their IL, who approves recovery and may hold a share (opt-in). |
| Witness | An independent service that co-signs log heads it has seen. |
| Sync service | Untrusted storage and relay. |
| Relying party (RP) | A service the principal authenticates to. |

---

## 3. Threat model

### 3.1 Adversaries

- **A1 Malicious sync service.** Reads, drops, reorders, replays, forks
  and fabricates what it stores or relays; substitutes keys; equivocates.
  As the log's sequencer (Section 20.3) it can stall a log by claiming
  nothing, but not fork it or split a sequence: it signs one claim per
  `(log, seq)`, and a second claim of it at one sequence is proof of its
  equivocation.
- **A2 Phisher.** Controls origins and page content the principal visits.
- **A3 Network adversary.** Outside the TLS sessions the agent verifies.
- **A4 Endpoint malware without kernel control** on one or more devices.
- **A5 Endpoint malware with kernel control** on fewer than `t` parties.
- **A6 Device thief** holding a locked or powered-off device.
- **A7 Malicious cosigner.** Holds one share and sees every signing
  request's timing and digest.
- **A8 Malicious guardian minority.**
- **A9 Coercer.** Physically compels the principal to unlock a device and
  act, for a bounded time.
- **A10 Malicious relying party or verifier.** Tries to link the principal
  across services, learn more than requested, or keep what it receives.
- **A11 Harvesting adversary.** Records ciphertext and signed objects now
  (from the sync service, the network or a backup) and will later hold a
  cryptographically relevant quantum computer that breaks P-256, X25519 and
  RSA. Suite 2 (Section 6.3) is the defense; what it does not cover is
  Section 6.3.7.
- **A12 Local application.** Software on a device, running as the
  principal's user, that speaks to the agent's application socket
  (Section 22.4): an application the principal allowed, or one that
  pretends to be it.

### 3.2 Trust assumptions

- Fewer than `t` parties are compromised at once, counting the cosigner.
- Device hardware (TPM 2.0, Secure Enclave, StrongBox) keeps
  non-exportable keys non-exportable and enforces its dictionary-attack
  lockout.
- The agent binary is the one its provenance record names (Section 21).
- The threshold ECDSA protocol (Section 6.2) is secure as proven, and its
  implementation is correct.

### 3.3 Non-goals

- An adversary controlling `t` parties controls the principal's
  credentials. The default quorum makes that require two independent
  compromises.
- An adversary with kernel control on an unlocked device can request
  signatures through that device while it has control; with the cosigner,
  each request is logged and subject to policy (Section 12.3), and the
  device's share is revoked by the next re-share.
- Denial of service by the sync service or the cosigner is detected, not
  prevented; the quorum is sized so that one unavailable party does not
  block signing (Section 10.2). A relay that sequences a log (Section
  20.3) can stall that log's events, not the credentials' signing, and
  not a veto of a pending recovery or the escape from it: those are
  co-signed without its claim (Section 20.3, "What the relay cannot hold
  back"), and devices and the cosigner take from the witnesses what the
  relay does not serve (Section 13.4, "Notification").

### 3.4 Symbolon Home

A household box (Section 20.5) holds every principal's cosigner and one
witness. Against a thief of the box's disk or of a backup of its data
folder (A6 for the box), the keys are sealed to the box's TPM or a
passphrase: without them the copy gives nothing. The box running is out
of scope as a single compromise: it is the cosigner, one of `t`. The box
is never a majority of a principal's witnesses, except for principals
paired on a box set up before Section 20.5's rules, which the box and the
app report until they are moved; for them, a stolen running box with a
principal's recovery kit can also fake the witnesses' time. Data folder,
passphrase and a recovery kit together are a principal's identity.

---

## 4. Security goals

- **G1 Origin binding.** No assertion verifies at an origin other than the
  credential's. (A2)
- **G2 No replayable secret leaves the agent.** (A2, A3, A4)
- **G3 No single point of failure.** No single party, device, account or
  service can sign alone, and the loss of any single party loses no
  credential. (A4, A6, A7)
- **G4 Revocation everywhere.** Removing a party makes its share useless
  for every credential at every RP, with no RP action, within one re-share.
- **G5 Authenticated keys.** Every key the agent trusts or encrypts to is
  reached from a verified log head; none is accepted from a service on its
  own. (A1)
- **G6 Whole-vault integrity** for the legacy vault: moving, swapping,
  deleting, injecting or rolling back anything is detected. (A1)
- **G7 Key separation and data/metadata binding.** (A1)
- **G8 No downgrade.** Parameters are fixed by format version and signed.
  (A1)
- **G9 No escrow.** No party can obtain the root key or any data key on
  its own; guardian shares are opt-in and below threshold individually.
  One exception, opt-in per organization and visible to its members: k
  administrators together may open a member's work folder after a delay
  (Section 29.8), never their own vault.
- **G10 Recovery resistant to takeover.** Every recovery completes only
  after a delay during which any surviving device can veto. (A1, A8)
- **G11 Duress containment.** Under A9, the coercer cannot enroll a party,
  export a credential, change the quorum or recovery, or prevent the
  duress record, during the coercion or after it. (A9)
- **G12 Cosigner blindness.** The cosigner learns no RP identity, no
  credential public key and no message content. (A7)
- **G13 Bound sessions.** Tokens the agent obtains are sender-constrained.
  (A4)
- **G14 Consent outside the page.** (A2)
- **G15 Secret hygiene.** Shares and secrets are typed secret, processed
  in constant time, wiped on release, kept out of dumps and swap. (A4, A6)
- **G16 Minimal, verifier-constrained disclosure.** Presentations reveal
  only requested attributes, are unlinkable where the format allows, and
  are released only to verifiers meeting the principal's handling policy.
  (A10)
- **G17 Fork detection.** (A1)
- **G18 Rotation without the principal.** Every secret the agent holds,
  inside the agent and at relying parties, is rotated by the agent when
  rotation is due, without the principal's involvement except where a
  relying party demands a factor the agent cannot supply; no rotation can
  leave the principal without a working credential. (A1, A4, A6)
- **G19 Per-item containment.** An item the principal marks protected is
  opened only with `t` parties of the quorum, as a passkey signs: no single
  device, unlocked or not, opens protected items faster than the
  cosigner's limit, and an opening is recorded where the other devices see
  it. (A4, A6)
- **G20 Post-quantum control plane.** Once a log has migrated to suite 2,
  no event, witness time or party-to-party message can be forged, and no
  party-to-party ciphertext opened, by an adversary who breaks only the
  classical half of each primitive. (A1, A11)
- **G21 Least disclosure to applications.** An application learns from
  the agent only the public log head, the recovery state, whether the
  current unlock is restricted, and grants it asked for, and only after
  the principal allowed that executable. (A12)

---

## 5. Architecture

### 5.1 Parties and components

```
            relying parties (unchanged WebAuthn)
                     ▲ standard ECDSA assertion
                     │
 phone (share) ◀────▶ laptop (share) ◀────▶ cosigner (share, blind)
      ▲                    ▲                      ▲
      └──── sync service (untrusted relay) ───────┘
                     ▲
            recovery kit (share, offline)      witnesses (log heads)
```

On each device:

| Component | Authority | Holds secrets |
|---|---|---|
| core | none (pure) | shares, chain code, vault keys, as typed secrets |
| hw | device (TPM / secure element) | DK, DEK, sealing key; never released |
| store | filesystem, agent directory only | ciphertext only |
| net | network | ciphertext, protocol messages, public data |
| consent UI | display / terminal | the single item being released |
| bridge | its standard streams / OS credential-provider IPC | the single item being released |

### 5.2 Credential profiles

| Profile | Key | Use |
|---|---|---|
| **Threshold** (default) | Tweaked threshold key (Section 10) | All RPs. AAL2-class. |
| **Bound** | Non-exportable hardware key on one device, one credential per device | RPs requiring hardware attestation of a non-exportable key (AAL3-class). |
| **Synced** | Software key in the vault | Only for import (Section 22.3) and RPs that refuse the other two. Discouraged. |

---

## 6. Cryptographic suite

Format version 1 fixes one suite. There is no negotiation (G8); a new
suite is a new format version adopted by a signed `migrate` event. Suite 2
(Section 6.3) is the only other suite: post-quantum hybrid log signatures
and party-to-party encryption, adopted once per log and never left.

### 6.1 Primitives

| Function | Suite 1 |
|---|---|
| Passkey signatures | ECDSA P-256 / SHA-256 (COSE ES256), produced by the threshold protocol |
| Device and log signatures | ECDSA P-256 (ES256); RFC 6979 nonces for software keys |
| Hash, KDF | SHA-256, HKDF-SHA256 |
| AEAD | AES-256-GCM |
| Public-key encryption | HPKE (RFC 9180) DHKEM(P-256), HKDF-SHA256, AES-256-GCM; mode_auth between parties |
| Local stretching | Argon2id (RFC 9106), m = 256 MiB, t = 3, p = 1; on an Android Keystore device m = 64 MiB, t = 3, p = 1 (Section 9.1). Each device records its parameters; devices made before used m = 19 MiB, t = 2 and move to these (Section 9.1) |
| Continuity tokens | Publicly verifiable blind RSA tokens (Privacy Pass, RFC 9578 type 2) |
| Random | getrandom, optionally mixed with the hardware RNG |

### 6.2 Threshold ECDSA

The threshold protocol MUST:

- support any `t`-of-`n` with `n <= 8`, distributed key generation with
  no trusted dealer, signing by any `t` parties, proactive refresh, and
  re-sharing to a new set of parties and threshold with the same public
  key;
- be proven secure against a malicious, adaptive minority with abort,
  and identify a misbehaving party on abort;
- accept an additive public tweak applied by one designated party
  (Section 10.3) without the other parties learning it;
- carry every zero-knowledge proof its security proof requires; omitting
  or weakening a proof for speed is forbidden;
- deliver the final signature only to the initiating device. No other
  party may receive `s`, or values from which it can complete `(m, r, s)`:
  ECDSA public-key recovery from a complete signature would give the
  cosigner the credential's public key and let it link every use of that
  credential (Section 12.2);
- never release, for one presignature, both a signature share and the
  openings of an abort: a party that cannot check the abort condition
  itself (a blind peer, Section 10.3, which cannot check the S points)
  sends its signature share only after the designated party's verdict,
  answers one verdict per presignature, and opens only on an "abort"
  verdict. The signature share and the openings together reveal the
  party's key share;
- on an abort that identifies a party, the honest parties MUST NOT run
  another session with it until a refresh that excludes it; on repeated
  aborts that identify no one, they MUST stop and alert, since selective
  aborts can leak share material in some protocols.

**Decision (2026-10-14): the CGGMP21 line** (Canetti, Gennaro, Goldfeder,
Makriyannis, Peled, ePrint 2021/060): Paillier-based, with identifiable
abort and proactive refresh, run over P-256. The oblivious-transfer-based
DKLs line was the alternative; CGGMP was chosen by the maintainer. The
protocol needs, per party, a Paillier key whose modulus is a product of two
safe primes and Pedersen parameters, and every proof of the paper:
Paillier-Blum modulus (mod), Pedersen parameters (prm), no small factors
(fac), Paillier encryption in range (enc), affine operation with group
commitment (aff-g), discrete-log consistency (log*), and decryption (dec).
The implementation plan and its verification are in `PLAN-CGGMP.md`.
Published attacks on
deployed threshold ECDSA libraries came from omitted or weakened proofs and
parameter checks; the implementation requirements in Section 23 exist
because of them.

#### 6.2.1 Paillier nonces and the session protocol version

A Paillier ciphertext `c = (1 + N)^m * r^N mod N^2` with the nonce `r = 1`
is `1 + mN` and shows `m` to anyone who holds `c` and `N`. Resid's
`cg_unit` up to master 1458799c fell back to the nonce 1 when its 8-chunk
stream ran out (up to 1 draw in 745 for a 2048-bit `N`, 1 in 13,200 on
average), and `pa_ct_ok` accepts such a ciphertext. The values so encrypted
are `k` and `gamma` (K, G), the MtA masks (F, which with D give `gamma` or
the sender's Lagrange-weighted key share), `tau` (T and the tweak MtA's F)
and a re-share dealer's parts (broadcast in the deal); with two signers
several give the other party the root key. For a valid ciphertext,
`c mod N = r^N mod N`, and `x -> x^N` is a bijection on the units mod `N`,
so `c = 1 (mod N)` exactly when `r = 1`. Therefore:

- **Sender.** Before a round's messages go out, a party MUST test every
  Paillier ciphertext it encrypted (under its own `N` in signing; under the
  addressee's `N_j` for re-share parts) and MUST NOT send one with
  `c = 1 (mod N)`. On a hit it computes the round again from a fresh seed
  (SHA-256 of the session seed and a redraw counter): round 1 with new `k`
  and `gamma`; round 2 with the same `k` and `gamma` (K and G were already
  sent) and new masks, nonces and proofs; a re-share deal with a new
  masking polynomial. Nothing derived from the dropped draw was sent, so
  no value is reused and no one is blamed. After 8 hits in a row (below
  2^-76) the session ends without sending.
- **Receiver.** A party MUST refuse a received K, G, F, T or re-share part
  with `c = 1 (mod N_sender)` (for parts, `N` of the addressee) before
  building on it. The session ends naming no one; it is not an abort for
  Section 6.2's rule (the sender's build is at fault, not a protocol check
  against an honest party).
- **Version.** Every sign invitation, re-share invitation and session
  round batch carries the sender's session protocol version (field
  `proto`; absent reads as 0). Version 2 is the first with these checks.
  A party MUST refuse an invitation or batch below version 2: the cosigner
  answers an old device's request with a refusal before the request counts
  against its policy, and logs that the device must upgrade; a device or
  cosigner that receives an old peer's batch ends the session, tells the
  peer (a refusal, which an old build reads as "the cosigner is
  unreachable"), and reports `old build: party ... runs a Symbolon build
  from before the Paillier nonce fix (session protocol 0, 2 needed):
  upgrade it`. Neither is an abort. Upgrade the cosigner first, then the
  devices: until a device is upgraded it cannot sign with an upgraded
  cosigner.
- **Scan.** No transcript keeps these ciphertexts; the only copy is the
  relay mailbox (30 days), sealed to its recipient. `symbolon device
  scan-leaks DIR` (PIN on stdin) and `symbolon cosigner scan-leaks DIR`
  read the party's own mailbox from its start with its own HPKE key,
  posting nothing, and test every received K, G, F, T (under the sender's
  modulus of the session's epoch: the epoch whose own key decrypts one of
  the session's D ciphertexts to a value of under 1,800 bits) and re-share
  part (under the addressee's announced modulus). A batch is "checked",
  a "hit", or "could not check" (an envelope that does not open or decode,
  an unknown sender, an epoch whose configuration is no longer held). A
  hit means the household must be treated as compromised: rotate to a new
  root key and move each site's login with that site's own account
  recovery (not the rollover of Section 26.5, which a holder of the old
  key can also use). Since the relay can withhold or delete mail, a scan
  never reports the household safe, only that nothing was found in the N
  batches it could check. The counts are kept in `DIR/nonce-scan`
  (`checked N hits N unreadable N time T`).

#### 6.2.2 After the nonce fix: one key refresh, and the rotation advice

A household that signed or re-shared before the fix may have sent a
ciphertext of 6.2.1 to its counterparty, and nothing kept says whether it
did. Two steps follow the upgrade.

- **The key refresh.** Once per household, its quorum re-shares to itself
  (the same parties, less parties removed in force; this device and the
  cosigner deal; every online party receives and signs the reshare event,
  as in 8.2): new Paillier keys and shares, so a part of a secret seen
  before is of no use. It is the re-share a device may already ask for,
  checked by the cosigner against the log; no new authority, no new event
  kind. It runs from `device security-update` under the PIN (never under
  the duress PIN), after the cosigner is upgraded: an old cosigner or
  device ends it (6.2.1) and the device then reports that it waits for
  that party's update. With several devices, the quorum's first device
  leads at once and each other device, when it runs the update, joins an
  invitation that is a refresh of the quorum in force (same parties and
  keys, the requester and the cosigner dealing, the threshold kept,
  version 2 or later, signed by the requester's device key) or, after two
  minutes without one, leads. A device already in a log joins re-shares
  of that log only, and keeps its own chain code and vault key whatever
  the leader sends: no re-share changes them (26.1), and a leader that
  sends others is reported to the person, not followed. A joiner signs
  the reshare event only when it is exactly the invitation's re-share
  (its parties with their keys, its threshold, the epoch, the session's
  transcript and the log's root key), and takes its new share into use
  only once the verified log, held against the witnesses, is at that
  epoch with that transcript. It asks a few times over about two
  minutes; until then the new share is kept aside, sealed as the share
  in use is, and every later command takes it into use as soon as the
  log is there, or drops it once the log made that epoch otherwise or
  moved past it (then a kit renewal from another device gives the device
  a share again).
  The kept files are written, with a record binding each to that epoch
  and transcript by its digest, before the log is asked; they are checked
  against the record before they replace the share in use (each by a
  temporary name and a rename), and removed after a promotion or a drop.
  Settling runs before every device command, the SSH agents, and every
  signature.
  It is done on a device once that device holds a **nonce-fix marker**:
  its device key's signature over the log id, an epoch, that epoch's
  transcript digest and its own id. This build writes it for the epoch a
  session it took part in made (the inception, or a re-share), with that
  session's transcript, and only once the verified log is there: never
  for whatever head a relay serves afterwards. The first is kept. A
  marker counts only when it verifies under this device's key in the
  quorum in force, and the verified log holds the event that made that
  epoch with that transcript. The enrolling device hands its marker to a
  device joining its first log (`EnrollSecrets.fix_mark`); there it counts
  only as an inception marker signed by the inception's device. A device
  already in the log never takes another device's marker. A missing
  marker makes the refresh run again, never less.
- **The rotation advice.** The refresh does not undo a root key already
  worked out, so a household made before the fix (no inception marker)
  is advised to replace its root key: a new identity, then each Threshold
  credential re-registered (26.5). The advice is "strongly recommended"
  when the household made more than 300 signatures before the fix, or
  when that is not known (no build before the fix counted them: it is
  never known for such a household), or when it re-shared before the fix
  (reshare events below the marker's epoch), or someone else may hold a
  device. When a recover or a remove-party is in the log (the log keeps
  no reason, so every removal counts), the person reports a device lost
  or stolen, or the cosigner's operator reported an incident, or the log
  cannot be verified now or the witnesses hold events the relay does not
  serve, or a mail scan found a ciphertext of 6.2.1, the rollover (26.5
  method 1) is not advised: each relying party's own recovery (A-19).
  These signals outweigh an inception marker: a marker is a fact about an
  epoch, not evidence that no one else holds a device. A scan hit makes
  the advice "compromised", and every hit is kept: a later scan never
  lowers it. A clean scan counts only when this device's key signed its
  result and it is no older than the 30 days of mail it read; otherwise
  the scan reads as not run. The advice rests on the verified log and the
  device's own files only; without a verified log it is the strictest.
### 6.3 Suite 2: post-quantum hybrid

Suite 1 is classical throughout. Two of its properties do not survive an
adversary who later breaks P-256 (A11): what was encrypted to an HPKE key
can be read, and what was signed by an ES256 key can be forged. The first
is harvest now, decrypt later: every share, chain code and vault key that
crossed the sync service inside a mode_auth envelope is exposed to
whoever kept the ciphertext. The second matters because the identity log
is the control plane: whoever can sign its events decides who the quorum
is, and applications that take their membership from it (Section 22.4)
hand their own keys to that quorum. Suite 2 makes both hybrid: each
primitive is a classical one and a post-quantum one, and it holds while
either half holds.

#### 6.3.1 Primitives

| Function | Suite 2 |
|---|---|
| Passkey signatures | Unchanged: ECDSA P-256 (ES256) by the threshold protocol (6.3.7); a relying party that asks also gets the composite signature below by a key of that credential (6.3.8) |
| Log signatures | ES256 by the party's authentication key **and** the composite signature below by its log key; an event signature counts only if both verify |
| Composite signature | ML-DSA-87 (FIPS 204) and Ed25519 over the same message `M* = prefix \|\| len(ctx) \|\| ctx \|\| msg`; valid only if both verify. Public key 2624 bytes (ML-DSA-87 2592 \|\| Ed25519 32), signature 4691 bytes (4627 \|\| 64) |
| Hybrid KEM | ML-KEM-1024 (FIPS 203) and X25519 under the X-Wing/QSF combiner `ss = SHA3-256("QSF-SHA3-256 ML-KEM-1024 X25519" \|\| ss_mlkem \|\| ss_x25519 \|\| ct_x25519 \|\| pk_x25519)`. Encapsulation key 1600 bytes (1568 \|\| 32), ciphertext 1600 bytes, shared secret 32 |
| Party-to-party encryption | The suite-2 envelope (6.3.4): hybrid KEM, then the sender's composite signature |
| Hash, KDF | SHA-256 and HKDF-SHA256 for every suite-1 structure (log ids, digests, field 6); HKDF over HMAC-SHA3-256 inside the envelope |
| AEAD | AES-256-GCM |
| Witness co-signatures | ES256 and the composite signature by the witness's suite-2 key, both over a message that includes the witness time (6.3.5) |

The composite signature and the hybrid KEM are those of Resid's
`lib/pqhybrid.resid`, the same constructions Hythe uses, so one
implementation serves both. NIST category 5 throughout: the hybrid is
sized for keys that must outlive the classical half by decades, and the
cost is bandwidth, which the sync service has.

#### 6.3.2 Keys

Each party of a suite-2 quorum holds, besides its suite-1 keys:

- a **log key** (LK), a composite signature key pair, which signs log
  events and suite-2 envelopes (with distinct context strings, 6.3.4,
  6.3.5);
- a **KEM key** (KK), a hybrid KEM key pair, to which suite-2 envelopes
  and offline material are encapsulated.

Each is a 32-byte seed expanded with SHAKE256 when used. No TPM,
StrongBox or Secure Enclave runs ML-DSA or ML-KEM today, so the seeds are
software keys. None is stored: each party derives its seeds from 32 bytes
of key material it already keeps secret, as `HKDF(material, nil,
"symbolon v2 WHO lk", 32)` and `"... kk"`, WHO naming the kind of party. A
device derives them from its DEK under the label `"symbolon v2 device
pq"`: only the real profile holds the DEK (Section 9.1), so the keys exist
only while the device is unlocked under the real PIN (Section 9.3). The
duress profile has no suite-2 keys, as it has its own transport key (D-4,
Section 14.2): it speaks to the cosigner under that key in HPKE, which the
cosigner accepts in a suite-2 log for that key only, and the cosigner
answers it the same way. What a duress session carries is then exposed
to A11; the relay can tell a duress session from a real one by its
envelopes, as it can by the transport key. The DK stays in hardware and
keeps signing beside the LK: an event signature needs both, so a thief of
the profile still needs the unlocked hardware key, and a breaker of P-256
still needs the LK. The duress profile holds no DK authorization (the
DK's policy is the real PIN's) and so cannot sign a log event. A device's public LK and KK are in
its configuration and in the keys `device new` prints, for the flows that
run without the PIN (a recovery's new parties) and for an enrollment into
a suite-2 log.

The kit's keys derive from its seed, as its suite-1 keys do (Section
13.2): the LK seed is `HKDF(seed, nil, "symbolon v2 kit lk", 32)`, the KK
seed `HKDF(seed, nil, "symbolon v2 kit kk", 32)`. The cosigner derives its
own from its root key, a witness its LK from its signing key; a witness
gives its LK at `GET /pq` (Section 20.3), and the migrate binds it only
with the witness's own co-signatures under it. A guardian is another
principal: its keys are those of its own log.

#### 6.3.3 Data model

Suite 2 adds optional fields to Section 7's structures, marked there: a
party's LK and KK (fields 7 and 8) and a witness's LK (witness-ref field
3). A suite-1 structure encodes exactly as before. The migrate event
binds the keys with:

```cddl
pq-binding      = [party-id, lk: bstr .size 2624, kk: bstr .size 1600]
witness-binding = [pubkey, lk: bstr .size 2624]   ; the witness by its suite-1 key
```

Fields 7 and 8 are present together or not at all. In a suite-2 log
every party except a guardian MUST carry them, and every witness of the
policy MUST carry field 3.

#### 6.3.4 The suite-2 envelope

Suite 1 authenticates the sender of a party-to-party message inside the
KEM: HPKE mode_auth's AuthEncap mixes the sender's static DH key into the
shared secret. ML-KEM has no such mode, and the two ways to keep it fail
here:

- **An X-Wing-style KEM with DH authentication** (mode_auth on the X25519
  half, base mode on the ML-KEM half) keeps confidentiality hybrid, but
  the sender's authentication rests on X25519 alone. An adversary who
  breaks X25519 could then hand a party forged re-share messages,
  proofs or kit material, and CGGMP21's messages carry no signature of
  their own to catch it.
- **A KEM-based authenticated exchange** (each side encapsulates to the
  other, as in KEMTLS or Noise KK with KEMs) authenticates with ML-KEM
  too, but needs a round trip per message. Envelopes travel through the
  sync service's mailboxes and are read when the recipient next looks;
  there is no round trip to have.

Suite 2 therefore uses **KEM, then sign**: confidentiality from the
hybrid KEM to the recipient's KK, authentication from the sender's
composite signature, with each party bound into both.

```
ctx         = ["symbolon v2 envelope", log-id, from, to, H(KK_to), H(LK_from)]
(ct, ss)    = HybridKem.Encaps(KK_to)
k || n      = HKDF-SHA3-256(ikm = ss, salt = ct, info = ctx, 44)
c           = AES-256-GCM(k, n, plaintext, aad = ctx)
sig         = Composite.Sign(LK_from, ctx || ct || c, "symbolon v2 envelope")

envelope2   = { 1 => party-id, 2 => party-id, 3 => 2, 4 => bstr .size 1600, 5 => bstr, 6 => bstr .size 4691 }
                ; from, to, suite, ct, c, sig
```

The recipient reaches `KK_to` and `LK_from` from its verified log head
(G5), checks the signature first, then decapsulates and opens. Each
envelope has a fresh shared secret, so the key and nonce are used once.

- The **sender is bound into the key** through `ctx`. An adversary who
  strips the signature and signs the same `(ct, c)` as another party
  changes `ctx`, and the recipient derives another key: the AEAD fails.
  Signing the ciphertext alone would otherwise let any party claim
  another's message.
- The **recipient is bound into the signature**, so an envelope cannot be
  redirected to a third party as the sender's.
- **Deniability is lost.** mode_auth is deniable; a signature is not. The
  recipient can show a third party that the sender sent `(ct, c)`, and by
  revealing `ss`, what it said. Between one principal's own parties this
  costs nothing. Envelopes between principals (sharing, Section 19;
  guardian approvals, Section 13.3) are signed already.
- **Size.** 1600 + 4691 bytes per envelope instead of 65, next to CGGMP21
  batches of megabytes; negligible.

Suite 2 uses this envelope wherever suite 1 used HPKE across the sync
service: party-to-party protocol messages (Section 20.2), offline
material wrapped to the kit, guardians and the cosigner (Section 10.6;
there the sender is the dealing party), the enrollment transfer of
Section 11.1 step 4, folder keys wrapped to a recipient whose log is at
suite 2 (Section 19), and household alerts (Section 14.4). HPKE that never
leaves the device (the duress update slot, Section 9.2) stays classical:
no ciphertext exists for A11 to collect.

#### 6.3.5 Log signatures and witness co-signatures

In a suite-2 log:

- An event's COSE_Sign carries, for each signer, an ES256 signature by its
  authentication key and a composite signature by its LK, both over the
  event payload, the composite one with context `"symbolon v2 log event"`.
  A signer counts towards any rule of Section 8.2 only if both verify.
- A witness co-signs `["symbolon v2 witness", log-id, seq, digest, time]`
  with ES256 and with its LK (context `"symbolon v2 witness"`). Only a
  co-signature with both counts towards the majority of Section 8.3, and
  the time it contributes is the one it signed.

The second rule fixes a flaw of suite 1 (B-01): the original suite-1
witness message `["symbolon v1 witness", log-id, seq, digest]` does not
cover the witness time that travels beside it. Suite-1 logs get the timed
form of Section 20.3 (Appendix B, B-01).

#### 6.3.6 The migrate event

```cddl
event-body //= [10, new-suite: 2, bindings: [+ pq-binding], witnesses: [+ witness-binding]]
```

A `migrate` moves a log from suite 1 to suite 2 once, and never back.
Its payload has suite 1 (it is the last suite-1 event), and it is valid
only if:

1. no party is proposed and no event is pending, so that no delayed
   effect straddles the change;
2. `bindings` names every party of the current quorum except guardians,
   each once, with an LK and a KK of the sizes above;
3. `witnesses` names every witness of the policy, each once, by its
   suite-1 key, with an LK;
4. every bound party signs it with ES256 under its authentication key
   **and** with the composite signature under the LK the event binds for
   it: the first says the party agrees, the second that it holds the key.
   The kit signs too: the principal presents it (its words or QR code, as
   for a recovery), the device derives the kit's keys, signs for it, and
   forgets the seed. A migrate is therefore never delayed, since every
   device signs it;
5. its witness co-signatures follow the suite-2 rule (6.3.5) under the
   witness LKs it binds, which proves that each witness holds its key.

From the migrate on, the log is at suite 2:

- every later event MUST have suite 2, and a suite-1 event is refused:
  there is no downgrade, and a second `migrate` is refused (G8);
- every signature counts only under the suite-2 rule (6.3.5);
- every party that enters the quorum (`propose-party`, `reshare`, the new
  parties of `recover`) MUST carry fields 7 and 8, and a `reshare` MUST
  keep the LK and KK of each party that survives it (a party's suite-2
  keys change only by removing it and adding it again);
- a policy MUST give every witness field 3;
- a kit `recover` MUST carry, beside the revealed key's ES256 signature,
  a composite signature by the LK of the kit party whose authentication
  key it is. Field 6 is unchanged by the migrate: the recovery key stays
  the kit's ES256 key, and the composite signature binds it to the kit's
  LK;
- a guardian's approval (Section 13.3) from a guardian whose own log is at
  suite 2 MUST carry its composite signature too.

A new log MAY start at suite 2: an inception with suite 2 whose parties
and witnesses carry their suite-2 keys and whose signatures follow 6.3.5.

`symbolon device migrate DIR KIT_SEED` (with the PIN) runs it: the device
asks every other online party for its keys (`WMigrateAsk`, answered
`WMigrateKeys`; another device answers with `device migrate-join`),
derives the kit's from the seed and forgets it, fetches each witness's LK,
builds the event, and collects every party's two signatures (each party
checks first that the event is the log's next and binds exactly its own
keys) and the witnesses' suite-2 co-signatures. After it, every event the
agent appends carries both signatures of each signer, the cosigner's
grants carry its composite signature, party-to-party messages travel in
suite-2 envelopes (a suite-1 envelope from a party with suite-2 keys is
refused), and the kit's material at the relay is a suite-2 envelope from
the dealing device to the kit's KK, with the epoch inside.

**Everything sent before the migrate stays exposed to A11.** A migrate
protects what follows it. Immediately after it, the devices MUST rotate
the vault keys (Section 18.6) and the chain code for new credentials
(as after removing a device, Section 11.2), and SHOULD run a proactive
refresh, so that the keys in use no longer depend on material that crossed
the sync service under suite 1.

`symbolon device rotate-keys DIR` does the first and the last: a new vault
key, every standard item sealed again under it (its id derived again from
the new key), the vault published and the profile sealed with the key,
then a refresh of the shares with the cosigner, which also wraps the kit's
material again in suite 2. A new key waits sealed under the DEK until the
profile holds it, so an interrupted rotation can run again. It runs from a
quorum with one device (another device would have to receive the new key
inside the refresh) and refuses protected items, whose keys sit under the
OPRF (Section 18.10). The chain code is not rotated yet (Section 28, item
20), nor the duress profile's vault key.

#### 6.3.7 What stays classical, and why

- **Passkeys.** The assertion stays ES256: relying parties verify ES256
  and nothing else, and a post-quantum passkey algorithm needs WebAuthn
  support that relying parties do not have yet. Every passkey's public key
  `P` is known to its relying party, so an adversary with a quantum
  computer recovers its private key from `P` alone, threshold or not. For
  a relying party that verifies nothing more, this remains the largest
  residual risk of the design. A relying party willing to verify one more
  signature can ask for the post-quantum proof of 6.3.8: a composite
  signature inside the authenticator data, beside ES256 and covered by
  it, by a key of that credential alone. It then accepts a sign-in only
  if both verify, and an adversary who breaks P-256 can no longer sign in
  there. That key is a household key, not a threshold one, and its
  revocation follows the household's next sign-in at each relying party
  rather than the log (6.3.8.8). Relying parties that do not ask see
  exactly the ES256 assertion of 10.4.
- **The threshold ECDSA.** CGGMP21 signs P-256 because passkeys are
  P-256, and its Paillier encryption and zero-knowledge proofs rest on
  factoring and discrete logarithms, both broken by Shor's algorithm. Its
  messages travel inside suite-2 envelopes after a migrate, so a harvested
  transcript stays sealed; transcripts harvested before the migrate do
  not, and they include re-share dealings of `x`. That changes little,
  since `x` follows from `X` anyway, but it is stated.
- **The threshold OPRF of protected items** (Section 18.10) is over P-256.
  An adversary who breaks P-256 recovers `k_v` from `K = C_0` and
  evaluates the OPRF without the cosigner or its limit. `pitem_key` still
  needs `vault_key` (AES-256-GCM, held only by devices), so the vault stays
  closed to anyone without a device; what falls is the tier's bar against
  one unlocked, compromised device (G19), which then opens protected items
  as fast as standard ones.
- **Hardware keys.** The DK, the TPM's unlock HMAC keys, PIN sealing and
  attestation are classical, because the hardware is. They protect secrets
  on the device and authenticate in real time; neither produces a
  ciphertext to harvest. The DK keeps signing log events beside the LK.
- **Cosign requests** (Section 12.3) stay ES256 under the DK or the
  duress sub-key: they are checked once, in real time, and replay is
  refused by session identifier. An adversary who can forge one in real
  time can sign with `X` directly. Application grants (Section 12.5) are
  signed by the cosigner under both its DK and its LK, because the
  application checks them later.
- **TLS to the sync service and witnesses** (Section 20.2) is TLS 1.3 with
  classical groups until Resid's TLS has the hybrid `X25519MLKEM768`
  group. TLS carries only metadata the protocol does not rely on, so this
  exposes traffic metadata, not content.
- **Continuity tokens** (RSA blind signatures, Section 15), **SSH keys**
  and **SSH certificates** (Section 16.1) are what their verifiers accept.

#### 6.3.8 The post-quantum proof for passkeys

A relying party that wants its sign-ins to survive an adversary who
breaks P-256 (A11) can ask a Symbolon passkey for a **post-quantum
proof**: a composite ML-DSA-87 + Ed25519 signature (6.3.1, Resid's
`lib/pqhybrid.resid` as it is) beside the threshold ES256 assertion, by a
key of that credential alone. Such a relying party accepts a sign-in only
if both verify. A relying party that does not ask sees nothing new: the
assertion, its flags, its sizes and its ES256 signature are byte for byte
what 10.4 gives (6.3.7).

What it buys: an adversary who recovers the credential's P-256 private
key from `P` can forge ES256, but not the proof, so it cannot sign in. What
it does not: the proof is a single composite key per credential, held by
the household's devices, not a threshold key; the cosigner does not take
part in it (no threshold ML-DSA exists to build it from, and this design
adds no primitive). Its revocation is therefore weaker than ES256's
(6.3.8.8).

##### 6.3.8.1 How a relying party asks

Browsers drop extension inputs they do not know when they parse
`PublicKeyCredentialRequestOptions` (WebIDL), so an input in
`extensions` never reaches an authenticator. The request rides in the
challenge instead: a challenge whose first 12 bytes are the ASCII
`symbolon-pq1` and which has at least 16 bytes after them (the relying
party's randomness, 32 recommended) asks for the proof. The app (Android's
Credential Manager provider and the autofill path) and the extension's
consent window (22.5.1) see the challenge in the request and pass `--pq`
to `device webauthn assert` (with `--pq CDH` to `register`). Any other
authenticator treats the challenge as random bytes, which it still is for
all but 12 of them; the chance that an ordinary relying party's random
challenge starts with the prefix is 2^-96.

##### 6.3.8.2 Where the proof goes, and what it binds

The proof is the **authenticator extension output** `symbolon-pq`, inside
the authenticator data's extensions map (ED flag set), the map's last
entry:

```cddl
; authenticatorData = rpIdHash || flags || signCount || [attestedCredentialData] || extensions
; extensions = { ..., "symbolon-pq" => symbolon-pq-output }   ; the last entry
symbolon-pq-output = [
  version: 1,
  pk:      bstr .size 2624,          ; the credential's current composite key
  chain:   [* pq-link],              ; oldest first; empty unless a rotation is held (6.3.8.4)
  sig:     bstr .size 4691,          ; the last element: it ends the authenticator data
]
pq-link = [
  prev:    bstr .size 32,            ; SHA-256 of the key before
  next:    bstr .size 2624,          ; the key after
  sig:     bstr .size 4691,          ; by the key before, over pq-link-tbs
]
```

Because the output is the last entry and `sig` its last element, the
authenticator data ends with `sig`'s encoding: `authenticatorData = ad' ||
59 12 53 || sig`, where `ad'` is everything before. Then:

```
pq-tbs      = CBOR [rpIdHash, clientDataHash, credentialId, ad']        ; an array of four bstr
sig         = Composite.Sign(sk, pq-tbs, ctx)
              ctx = "symbolon v2 passkey assertion"    (navigator.credentials.get)
                    "symbolon v2 passkey registration" (navigator.credentials.create)
pq-link-tbs = CBOR [rpIdHash, credentialId, prev, next]
link sig    = Composite.Sign(sk_prev, pq-link-tbs, "symbolon v2 passkey rotate")
```

The composite signature puts `ctx` into the message both halves sign
(6.3.1), so a proof made for one purpose verifies for no other. The proof
binds:

- **the context string**, as above;
- **the relying party** (`rpIdHash`, also inside `ad'`);
- **the ceremony** (`clientDataHash`, hence the challenge, the origin and
  the type);
- **the authenticator data**: `ad'` holds the flags (UP, UV, BE, BS, ED),
  the sign count, for a registration the attested credential data (the
  credential ID and the ES256 key `P`), and the output's own key and chain;
- **the credential** (`credentialId`, which an assertion's authenticator
  data does not otherwise carry).

ES256 signs `authenticatorData || clientDataHash`, so it covers the whole
output, the proof included. Neither signature can be moved to another
assertion, and neither can be stripped or swapped without breaking the
other.

**Why an authenticator extension.** Three places were possible:

1. *A client extension output* (`getClientExtensionResults()`): it is not
   signed by the authenticator, browsers drop outputs of extensions they
   do not know, and nothing ties it to the ES256 assertion, so a man in
   the middle of the client could pair any proof with any assertion.
2. *A second ceremony* (a separate signed message after the sign-in):
   twice the round trips, a second user gesture, and a binding to the
   first ceremony that the relying party must build itself.
3. *The authenticator data's extensions*: signed by ES256, carried by
   every browser untouched (they pass authenticator data through as
   opaque bytes), parsed by every WebAuthn library (the ED flag and a
   CBOR map), and in the one structure that already binds the relying
   party, the flags and the counter.

The third is the one used. Its cost is size: about 7.4 KB per assertion
(a 2624-byte key and a 4691-byte signature), and 7.3 KB more for each
link while a rotation is held, at most 22 KB.

##### 6.3.8.3 Keys: one per credential, from a shared root

Each credential has its own composite key, derived for that relying
party and credential ID:

```
seed(base, c) = HKDF-SHA256(ikm = base, salt = nil,
                            info = "symbolon v2 passkey pq key" || rpIdHash || credentialId, 32)
(pk, sk)      = Composite.KeyGen(seed)              ; pqhybrid's keygen from a 32-byte seed
base          = root_g                               ; generation g's root (6.3.8.4)
              | HKDF(root_g, nil, "symbolon v2 passkey pq subset", 32)   ; a credential in the duress subset
```

Two relying parties, or two credentials at one, see unrelated keys
(HKDF's outputs for different `info`), so the proof links no more than
the credential IDs do (G12). Nothing about the key is stored: a device
derives it at each use from the root and forgets it.

**A shared seed, not a per-device key.** The household's devices hold one
root per generation, so every device makes the same key for a credential.
The alternative, a key per device per credential, was rejected:

- a relying party would hold a key per device, and the proof would tell
  it which device signed each time and how many the household has, which
  G12 rules out;
- every new device would have to be introduced at every relying party,
  by a link from an existing device's key, before it could sign in there;
  a device that never visits a site would never be introduced, and a
  household whose devices were all replaced in a recovery could not be
  introduced at all;
- revocation would be no better (6.3.8.8): a revoked device's own key
  would stay live at each relying party until the household removed it
  there, which also takes a sign-in.

The price of sharing is that every device's copy of the root is as good
as any other's. A device that leaves takes its copy with it; the next
generation is what stops that copy from counting (6.3.8.4, 6.3.8.8).

##### 6.3.8.4 Generations, rotation and the chain

A **root** is 32 random bytes with a generation number `g >= 1`. It is
made by a device leading a re-share (11.3) and dealt to every device of
the new epoch inside `EnrollSecrets` (field `pq`), so only inside suite-2
envelopes (6.3.4). In a suite-1 log no root is dealt and the proof is not
offered: a root sent in an HPKE envelope could be read later by whoever
breaks X25519 and P-256 (A11). A root is never derived from the chain
code or the vault key, since both crossed the sync service under suite 1
in a log that was migrated (6.3.6).

The leader draws a new generation, keeping the older ones, when:

- **a device leaves the quorum** (removal, a lost device, a recovery's
  new parties replacing the old, 11.2, 11.4, 13): always, with no choice;
- **it is asked** (`symbolon device pq rotate DIR`): for the first
  generation, and after a copy may have leaked without the device leaving
  (the end of a duress, 14.3; a suspected compromise).

A device keeps the current generation and the two before it, in
`subset.enc` beside the duress subset (sealed under the DEK, one size
whatever it holds). A device that joins a re-share keeps the dealt roots
aside with its new share and takes both into use together (MR-9), so
it never signs with a share of one epoch and roots of another. It takes
no older generation than it holds. The kit's sealed secrets (10.6) carry
the roots too, so a recovery from the kit continues the chain; the
re-share that follows a recovery always draws a new generation.

**The chain.** While a device holds an older generation, every proof it
makes carries a link from each older generation's key of that credential
to the next one's, each signed by the older key. A relying party that
still holds generation `g`'s key finds the link that starts at it, checks
each link with the key before it, and moves to the newest key. **A
relying party moves from one post-quantum key to another only along
links signed by the key it holds: never on ES256 alone.** A relying party
three or more generations behind finds no link from its key and refuses;
it re-enrolls the credential through its own account recovery.

##### 6.3.8.5 Duress

The duress profile holds no suite-2 keys (6.3.2): no LK, no KK, nothing
that signs a log event or opens an envelope. Without more, a relying party
that asks for the proof would get none under the duress PIN, or a key it
does not know, and the sign-in would fail where the real one succeeds. A
coercer watching would learn that the duress PIN was used, which 14.2
exists to prevent.

So the duress profile holds, for the kept generations, the **subset
roots** `HKDF(root_g, "symbolon v2 passkey pq subset")`, which the real
profile writes to the duress update slot (9.2) with the subset tweaks
whenever either changes. A credential registered into the duress subset
takes its key from the subset root on every device and under either PIN.
Under the duress PIN, a sign-in to a subset credential gives the same
key, the same chain, the same sizes and the same work (a key generation
and a signature per kept generation) as under the real PIN. A credential
outside the subset fails under the duress PIN as it always has (A-12), the
proof asked for or not. A relying party sees one key per credential either
way, so it cannot tell which credentials are in the subset.

**The leak that remains.** Whoever holds the duress PIN holds the subset
roots of the kept generations, and can copy them. With them alone they
can do nothing: every sign-in still needs ES256, which needs the cosigner,
and the cosigner signs duress requests only as 14.3 allows. With a
quantum computer as well, they could sign in to the subset's relying
parties without the cosigner, forging ES256 from `P`, until the household
rotates and each relying party follows at the household's next sign-in
there (6.3.8.8). Ending a duress therefore includes `device pq rotate`.
Two smaller differences remain:

- the two profiles read their roots from different files (`subset.enc`
  under the DEK, the slot under HPKE), a difference of milliseconds in a
  sign-in of seconds, as for the tweaks already (14.2);
- a credential moved into the subset after it was registered keeps its
  key from the household root, so the duress profile cannot make its proof.
  Registration is the only way into the subset today, so this does not
  arise.

##### 6.3.8.6 The relying party's verification

An independent verifier needs the composite signature of 6.3.1, ECDSA
P-256, SHA-256 and a CBOR decoder, and keeps for each credential a record
of its ES256 key `P`, its current post-quantum key `S`, the keys it has
retired (each with the SHA-256 of its successor), and a frozen flag.
`symbolon-resid/rp/pqverify.resid` is a reference implementation that
shares no code with the agent.

Registration (`create`, attestation `none`):

1. WebAuthn Level 3 §7.1 as the relying party does today, up to the
   authenticator data.
2. The flags have UP, AT and ED; the extensions are one CBOR map that
   ends the authenticator data exactly; its last key is `symbolon-pq`; its
   value is a four-element array with version 1, `pk` of 2624 bytes, an
   empty chain and `sig` of 4691 bytes; the authenticator data ends with
   `59 12 53 || sig`.
3. `Composite.Verify(pk, pq-tbs, "symbolon v2 passkey registration", sig)`
   with the credential ID from the attested credential data.
4. Record `P` (from the attested COSE key), `S = pk`, no retired keys.

Assertion (`get`):

1. WebAuthn Level 3 §7.2 as the relying party does today, including the
   challenge (which it issued with the prefix), the origin, `rpIdHash`, the
   flags it requires, and **the ES256 signature over the whole
   authenticator data and the client data hash**. Stop on any failure.
2. If the record is frozen, refuse.
3. Parse as in registration step 2, with AT clear.
4. If `SHA-256(pk)` is a retired key's hash: if step 8's signature does
   not verify under `pk`, refuse; otherwise **freeze** the record (only a
   holder of an old root signs with a retired key) and refuse. Retired
   keys are public, so the signature comes first: anyone who forges ES256
   could otherwise freeze any credential by naming one.
5. For each link whose `prev` is a retired key's hash and whose `next` is
   not that key's recorded successor: if the retired key verifies the
   link's signature, **freeze** the record (a fork: two holders of one key
   went separate ways) and refuse.
6. If `pk = S`, go to step 8.
7. Find the link with `prev = SHA-256(S)`; none: refuse. From it to the
   last link, check `prev` is the hash of the key before (first `S`) and
   `Composite.Verify(key before, pq-link-tbs, "symbolon v2 passkey
   rotate", link sig)`; the last link's `next` must be `pk`.
8. `Composite.Verify(pk, pq-tbs, "symbolon v2 passkey assertion", sig)`.
9. Accept. If step 7 ran, record each key left behind as retired with its
   successor, and set `S = pk`.

A credential registered before the relying party asked has no `S`. The
relying party may take `pk` from an assertion that passes steps 1, 3 and
8, trusting ES256 once. It must do so only while it still trusts P-256,
and must never do so for a credential that already has an `S`.

A frozen credential is the relying party's to recover, through the same
account recovery it uses for a lost passkey.

##### 6.3.8.7 Test vectors

`symbolon-resid/tests/vectors/pq-passkey.txt` holds deterministic
vectors: ML-DSA-87's deterministic signing and RFC 6979 for ES256, from
fixed roots and a fixed ES256 key that each case lists. Each case gives
the relying party's record before it, the authenticator data, the client
data hash, the credential ID and the signature, and the expected answer:
a registration, sign-ins with and without a rotation, and refusals
(the proof stripped, a proof replayed under another client data hash,
an adversary's own key, a fork, a retired key, a relying party too far
behind). `symbolon-pqvectors` writes them again byte for byte, and
`tests/pq_passkey_vectors.sh` runs the reference verifier against them.

##### 6.3.8.8 Revocation, and how fast

**Against an adversary without a quantum computer**, a removed device is
useless at every relying party as soon as its removal is in the log. Its
root copy makes proofs, but a proof is accepted only beside ES256, and
ES256 needs the cosigner, which refuses a party that is not in the
verified quorum (11.2, 12.3).

**Against an adversary who also breaks P-256**, the removed device's copy
of the root is what counts, since ES256 then stands in the way of nobody.
The re-share that removes the device draws a new generation (6.3.8.4),
and the household's devices hold it within that re-share. Each relying
party moves to it at the household's next sign-in there (6.3.8.4, the
chain). From then on, at that relying party, the old key is retired:
presenting it, or a link from it to any other key, freezes the
credential. Before then, at that relying party, the old key is still the
current one. The adversary can sign in there, and can even sign a link to
a key of its own; the household's next sign-in then presents a second
link from the same key, and the relying party freezes the credential.

So the revocation takes effect:

- **immediately**, at every relying party, against a classical adversary;
- against a quantum one, **at the household's first sign-in after the
  rotation**, separately at each relying party. A race until then ends in
  a frozen credential, never in the adversary holding it unnoticed.
- **Never** at a relying party the household does not visit again.

**Immediate revocation at every relying party against a quantum
adversary is not possible under this design's constraints**, and is
stated rather than worked around. It needs one of:

- the relying party learning of the revocation without a sign-in, from a
  list it consults: that list would link a household's credentials across
  relying parties, which G12 rules out;
- the proof needing a party that refuses removed devices, as ES256 needs
  the cosigner: that is a threshold post-quantum signature, which neither
  Resid nor the literature offers ready to use, and which this change may
  not add as a new primitive.

##### 6.3.8.9 Limits

- The proof protects sign-ins, not the account: a relying party that also
  accepts passwords, recovery codes or another passkey without a proof is
  as weak as those.
- Synced passkeys brought in by an import (`synced.resid`) have no proof;
  asked for one, they answer without it, and a relying party that
  requires it refuses them.
- Enrolling a proof key on an existing credential trusts ES256 once
  (6.3.8.6). A relying party that waits until it no longer trusts P-256
  can only re-register the credential.
- The proof is not bound to the device that signed (it cannot be: the key
  is shared, 6.3.8.3). Who signed is the cosigner's to know, as before.

---

## 7. Data model

```cddl
digest       = bstr .size 32
pubkey       = COSE_Key                      ; EC2 P-256
suite        = 1 / 2                         ; 2: Section 6.3
log-id       = digest
party-id     = digest                        ; H(party's authentication key)

party = {
  1 => party-id,
  2 => uint,                                 ; kind: 0 device, 1 kit, 2 cosigner, 3 guardian
  3 => pubkey,                               ; authentication key (DK, kit key, cosigner key, guardian's DK)
  4 => pubkey,                               ; HPKE key for share transport
  5 => tstr,                                 ; label
  6 => attestation-ref / null,
  ? 7 => bstr .size 2624,                    ; suite 2: log key LK (6.3.3)
  ? 8 => bstr .size 1600,                    ; suite 2: KEM key KK (6.3.3)
}

quorum = {
  1 => [+ party],
  2 => uint,                                 ; t
  3 => pubkey,                               ; root public key X
  4 => uint,                                 ; epoch
  5 => digest,                               ; H(epoch transcript)
  ? 6 => [+ pubkey],                         ; Feldman commitments C_0..C_{t-1} of the vault OPRF key (18.10.1)
}

policy = {
  1 => uint,                                 ; device signatures needed for authority events
  2 => uint,                                 ; recovery delay, seconds (>= 86400)
  3 => [* log-id], 4 => uint,                ; guardians, guardian approval threshold
  5 => [* witness-ref],
  6 => uint,                                 ; duress window, seconds
  7 => cosigner-policy / null,
  ? 8 => relay-ref,                          ; the relay that sequences the log (20.3)
}

relay-ref       = { 1 => tstr, 2 => pubkey } ; the relay's name and claim key

cosigner-policy = {
  1 => uint,                                 ; max signatures per device per hour
  2 => bool,                                 ; reserved (draft 1; kit rule now unconditional, 10.6)
  ? 3 => uint,                               ; max protected-item evaluations per device per hour (18.10.4; default 60)
  ? 4 => { * tstr => uint },                 ; max application grants per device per hour, by purpose (12.5; default 30)
}

witness-ref     = { 1 => tstr, 2 => pubkey, ? 3 => bstr .size 2624 }   ; 3: suite 2 (6.3.3)
attestation-ref = { 1 => tstr, 2 => digest }
```

---

## 8. The identity log

### 8.1 Structure

```cddl
event = COSE_Sign
event-payload = {
  1 => log-id / null,                        ; null only in E0
  2 => uint,                                 ; sequence n
  3 => digest / null,                        ; H(E(n-1))
  4 => suite,
  5 => event-body,
  6 => [+ digest],                           ; next recovery-key digests (pre-rotation)
  7 => uint,                                 ; advisory time
}

event-body =
    [0, quorum, policy]                      ; inception
  / [1, party, enroll-transcript: digest]    ; propose-party (effective at reshare)
  / [2, party-id]                            ; remove-party (effective at reshare)
  / [3, quorum]                              ; reshare: new parties, t, epoch; same X
  / [4, policy]                              ; set-policy
  / [5]                                      ; rotate-recovery (field 6 changes: a new kit, 13.2)
  / [6, recover-body]                        ; recover
  / [7, target-seq: uint]                    ; veto
  / [8] / [9]                               ; reserved (draft 1 duress events; never used, A-05)
  / [10, 2, [+ pq-binding], [+ witness-binding]]   ; migrate to suite 2 (6.3.6)
  / [11, party-id, hpke-key: pubkey]         ; party-key: a device's new share-transport key
  / [12, target-seq: uint, target: digest]   ; confirm: devices make a pending authority event immediate

recover-body = [
  path: uint,                                ; 1 kit, 2 guardians
  new-parties: [+ party],
  revealed-recovery-key: pubkey / null,
  guardian-approvals: [* COSE_Sign1],
]
```

### 8.2 Signing rules

- `propose-party`, `remove-party`, `set-policy`, `rotate-recovery`:
  signatures from `policy[1]` distinct devices of the current
  quorum. `policy[1]` MUST be at least 2 whenever the quorum holds two or
  more devices. An event signed by fewer devices than that (for example by
  the only device a principal still has) is **delayed**: it takes effect
  only after the recovery delay, during which every other device is
  notified and may veto, exactly as for `recover` (A-04).
  The floor applies to the quorum **in force** when the event is checked,
  not only to the policy as written: a verifier takes the device
  signatures an event needs at once as `max(policy[1], f)`, where `f` is 2
  while the quorum in force holds two or more devices that are not removed
  and 1 otherwise. A policy written while the quorum had one device (the
  inception's `policy[1] = 1`) stays in force when an enrolment's
  `reshare` brings in a second device, since a `reshare` carries no
  policy; from that `reshare` on, one device's authority event is delayed
  and vetoable all the same, and once a `remove-party` has left one device
  that device acts at once again. (Before this rule, such a log let one
  device of a household, a stolen one included, remove the others or
  replace the kit at once.) **Release cutover:** the floor holds for
  events whose witness time (Section 8.3) is at or after
  2026-12-01T00:00:00Z (Unix time 1796083200); an event witnessed earlier
  keeps the rule of the stored `policy[1]` alone, so a log written before
  the release (one device's `propose-party` followed at once by the
  enrolment's `reshare`, say) still verifies as it did. This is sound:
  witness time is the median of a witness majority's co-signed times and
  never goes backwards along a log, so a new event cannot be dated before
  the cutover without a corrupt witness majority, which can already
  rewrite delays. Until the cutover, logs with a stored `policy[1] = 1`
  and two devices remain exposed as before.
  Guardian and kit paths (`recover`, the kit's set-policy of Section 20.3)
  and `veto` keep their own rules (Sections 13, 13.4).
- `confirm` `[12, target-seq, target]`: further devices make a delayed
  authority event take effect at once, instead of waiting out its delay.
  An event already witnessed and stored cannot take another signature
  that counts (signatures are outside the digest, so a verifier could not
  tell when one was added: whoever holds the event could add one later,
  or a relay drop it), so the second device signs an event of its own at
  the next sequence. It is valid only if: an event is pending at
  `target-seq` (Section 8.3: not yet in force, not vetoed) and its digest
  is `target`; it is not a `recover` nor the kit's set-policy (whatever
  devices think of those, they veto them or let the delay run; Sections
  13.4, 20.3), nor a `set-policy` that weakens the policy (always
  delayed); at least one device signs the `confirm` that did not sign the
  pending event; and the distinct devices among the pending event's
  signers and the `confirm`'s signers number at least what an authority
  event needs at the `confirm`'s witness time (`max(policy[1], f)`
  above). Only devices of the quorum in force count, not removed and not
  named by a `remove-party` still pending (a device on its way out,
  perhaps the stolen one, cannot make anything immediate), so a proposed
  party never counts, and a pending event's own signer that has since
  been removed or is being removed no longer counts for it. A `confirm`
  that falls short is refused, not kept: confirmations do not accumulate.
  The `confirm` then applies the pending event's effect and removes it
  from the pending events. Log id, sequence and predecessor bind it to
  one log at one point, and `target` to the one event; a replay names an
  event no longer pending. A `veto` and a `confirm` of one event are
  ordered by their sequences (the sequencing relay's claims, Section
  20.3): whichever the log holds first decides, a vetoed event cannot be
  confirmed and a confirmed one cannot be vetoed. The contest counter
  of Section 13.4 is not touched. A `confirm` always needs the relay's
  claim (it is none of the events of Section 20.3 a witness co-signs
  without one). Older verifiers do not know the body and refuse a log
  that holds one: agents, relays, witnesses and cosigners are upgraded
  together, as for every earlier change to the log's format.
- A `set-policy` that weakens recovery protection (shorter delay, fewer
  guardians, lower guardian threshold, fewer witnesses, counted by
  distinct key from the release cutover on (R5-3), or no sequencing
  relay where there was one) is always delayed. A change of witnesses
  weakens it unless it only adds witnesses, and few enough that every
  majority of the new set holds a majority of the old one (with `n` old
  and `a` added, `floor((n+a)/2) + 1 - a >= floor(n/2) + 1`: one added to
  three does not weaken, two do): removing, replacing or moving a witness
  (any key of the old set missing from the new one, or at another address
  in it, R4-7: clients reach witnesses only at the policy's addresses)
  always weakens it, and so does adding enough witnesses that the added
  ones and a minority of the old ones could co-sign without the rest.
  Since a policy names an odd number of witnesses (Section 20.3), every
  change of witnesses from an odd set is a weakening, and delayed.
- A `set-policy` of a log whose policy names an odd number of witnesses
  MUST name an odd number too (R4-6; Section 20.3).
- `migrate`: Section 6.3.6 (every party but guardians, under both
  suites' keys; never delayed).
- `reshare`: signatures from every party that took part in the re-share
  (Section 11.3), at least `t` of the old quorum.
- In a log at suite 2, a signature counts towards any of these rules only
  if its ES256 and composite halves both verify (Section 6.3.5).
- `recover`: Section 13. `veto`: Section 13.4.
- `party-key`: a signature by the authentication key (DK) of the party it
  names, which MUST be a device of the current quorum that is not
  removed; the key MUST be a P-256 point other than the party's current
  `hpke_key`. It takes effect at once (no delay, no other device's
  signature) and replaces that party's field 4 in the quorum; the epoch
  does not change. It moves where others wrap to the device, not who
  signs, recovers or holds a share, and whoever holds the device's DK and
  profile already reads what the old key opened; another device cannot
  move it (that would redirect the device's wraps). A device uses it to
  retire a transport key someone else may hold (Section 9.2).
- **Per-device caps (R3P-2).** One device's key alone must not be able to
  grow the log without end, as fast as each event is witnessed: a thief
  with an unlocked device could otherwise pad the log until no co-sign
  request could carry it (Section 20.3) and no later event, the
  `remove-party` of that device included, could be witnessed. So:
  - a `party-key` is refused within 24 hours of witness time of the last
    `party-key` naming the same device;
  - a delayed authority event (signed by fewer devices than it needs at
    once, or a weakening `set-policy`) is refused when one of the devices
    that sign it already has four delayed events **open**: pending events
    it signed (not yet in force, confirmed or vetoed), and vetoed ones it
    signed whose delay would not yet have run at the new event's witness
    time. A vetoed event keeps its signers' place until then, so filing
    and vetoing in turn gains nothing; a `confirm` that applies the event,
    or the delay running out, frees it;
  - `remove-party` is never refused under the cap nor counted by it, so a
    device can always be revoked; `veto`, `confirm`, `reshare`, `recover`
    and the kit's set-policy (Section 20.3) are not capped (the kit's are
    one at a time already, Section 13.4).

  The caps hold for events witnessed from the release cutover above
  (Unix time 1796083200) on, with the same argument; a verifier records
  the last `party-key` time per device and the vetoed events' places
  whatever the time, so that the caps apply from the first event after
  the cutover. **Residual:** a device may still file a `remove-party` of a
  party and veto it in turn without limit; each such pair is two events,
  and the log stays co-signable however long it grows (incremental
  co-sign requests, Section 20.3), so this costs verification time, not
  the log.
- Field 6 MUST hold the digests of the recovery keys a future `recover`
  may reveal; a revealed key whose digest is not in the predecessor's field
  6 is invalid.

### 8.3 Verification

Given `L` and events, a verifier MUST check `H(E0) = L`; sequence,
predecessor digest, suite and signing rule of every event against the
state in force before it; apply delayed events whose delay has passed
without a valid `veto` (or at once, on a valid `confirm`, Section 8.2); and
output `(L, n, H(En), suite, quorum, policy)`. The suite in force is 1
until a valid `migrate` and 2 from then on; an event whose suite is not
the one in force is refused, in either direction (Section 6.3.6). Any
failure is a refusal; the verifier never repairs a log.

Delays are measured from an event's **witness time**: the median of the
times in the co-signatures of the policy's witnesses, which MUST number at
least a majority of them. Field 7 is advisory and never used for a delay
(A-07). Witnesses are counted by distinct key: a policy witnessed before
the release cutover may name one key twice (Section 20.3), and that key is
one witness, both towards the majority and in the count it is a majority
of (R5-3). A delay runs only from a *signed* witness time: in suite 2 every
co-signature signs its time (Section 6.3.5); in suite 1 a co-signature's
time is signed when it carries the timed form of Section 20.3, and the
rules for suite-1 logs that predate it are in Appendix B, B-01.

Signatures and co-signatures are not covered by an event's digest, so
anyone can add entries to a stored event. A verifier therefore refuses an
event that carries more signature entries than parties that could sign it
(the quorum's parties, plus those of the quorum a `reshare` or `recover`
names, plus one for a kit's recovery key; for `E0`, its quorum's parties
plus one), in either the ES256 or the composite list, or more
co-signatures (or composite co-signatures) than the policy names
witnesses, and it tries only the first entry naming each party and the
first co-signature under each witness key, in each list. A party marked
removed (`remove-party`, until the next `reshare` or `recover`) no longer
counts as a signer of an event's signing rule, and a party already
removed cannot be removed again.

### 8.4 Monotonicity

Each agent and the cosigner store the highest head they have verified per
log. A lower sequence, or the same sequence with another digest, is a fork
(Section 20.4).

An agent also keeps the events it has verified (`logcache/`). To verify a
log again it asks the relay only for the events after those it keeps, and
verifies the whole log, kept and new events alike, as above: the copy
saves round trips, never checks. A relay that serves fewer events than the
copy holds cannot roll the log back. If the kept and new events do not
verify together, the agent fetches the whole log again and keeps that copy
only if it holds every kept event, the same signed bytes at the same
sequence, and verifies; a log that is shorter than the copy or differs
from it is a fork or a rollback and is refused. The cosigner acts on a log
(a kit release, a signature, a re-share, a duress beacon or end) only when
its head is not below the highest head it has recorded. While the rest of
the log is fetched, the agent asks
the witnesses that the kept log names for the current witness time, all at
once. It uses their answer only if the verified log still names exactly
those witnesses; otherwise it asks the log's witnesses again.

---

## 9. Local unlock and duress

### 9.1 Unlock

```
pin_stretch = Argon2id(pin, salt_local, m, t, p)
hw_secret   = TPM2_Unseal(blob, PolicyAuthValue(pin_stretch) [& PolicyPCR(boot PCRs)])
unlock_key  = HKDF(hw_secret, salt_local, "symbolon v1 unlock", 32)
```

`unlock_key` decrypts the device's share, chain code, vault keys and DEK.

The Argon2id parameters (Section 6.1) depend on what holds `hw_secret`.
On the unprotected profile `hw_secret` is `pin_stretch` itself: a copy
of the device's files is guessed at one Argon2id per PIN, so it gets the
full m = 256 MiB, t = 3, and a PIN of at least 8 characters. A TPM's
lockout limits guesses, and it gets the same parameters. On an Android
Keystore device `hw_secret` is an HMAC of `pin_stretch` under a key
that never leaves StrongBox or the TEE: a copy of the files gives nothing
to guess against, so the stretch carries no offline cost. It only paces
guesses made by code running as the app on the unlocked phone, which the
Keystore does not count. There the parameters are m = 64 MiB, t = 3, p = 1,
the second option RFC 9106 (Section 4) recommends, with one lane, and
well above OWASP's minimums (m = 19 MiB, t = 2 or their equivalents).
The target on a mid-range phone is an unlock of at most about 5 s with at
most about 0.5 GB resident: the reference agent's Argon2id takes about
1.2 s and 0.4 GB on a desktop, and a mid-range phone's cores are about 3-4
times slower. At that pace an 8-character numeric PIN takes years of
on-device guessing. The phone's pair is taken only on a Keystore device:
any other device's configuration naming it is stretched under 256 MiB,
t = 3.

A device made under m = 19 MiB, t = 2 keeps working. An unprotected one
stretches each PIN under both parameter sets until `device
security-update`, given both PINs, seals both profiles under m = 256 MiB,
t = 3 and records them; an unlock before that writes nothing, so it does
not show which PIN was used. TPM and Keystore devices keep the parameters
they were made with.
The TPM's lockout limits PIN guesses. A TPM holds one Symbolon device: its
device key and unlock keys sit at persistent handles from a fixed set
(the device key at one, each unlock key at one of four), so a second
`device new` on the same TPM is refused rather than replacing them, and
`device forget` removes only keys whose device key is the one its
configuration names. The DK MUST be usable only after
local unlock (a TPM policy bound to `pin_stretch`, or the platform's
user-verification gate), so that a thief holding a locked device can
neither sign log events, veto, nor request co-signatures (A-04). In the
TPM profile the DK's authValue is `HKDF(DEK, "symbolon v1 tpm device key
auth", 32)`: the DEK is in the real profile, which only the real PIN
opens, so the DK is usable only after a local unlock with it, and a PIN
change (of either PIN) does not touch the DK. A DK made before profile
format 2 (Section 9.4) has `pin_stretch` as its authValue until `device
security-update` gives it the DEK's (no PIN changes before then). Each profile has its own unlock key
(two TPM HMAC keys, or two Keystore keys); which of the two is the real
profile's is chosen at random at setup and recorded only inside the
profiles, so the configuration, the handles and the Keystore aliases do
not say. A PIN change, under either PIN, gives that profile's unlock key
its new authValue (TPM2_ObjectChangeAuth) and moves it to a free handle of
the four, chosen at random; its HMAC output does not depend on the
authValue, so the profiles' keys stay as they are (both files are written
again all the same, as every change writes them, Section 9.4). The
optional PCR term MUST use `PolicyAuthorize` over signed policies, never
raw PCR values: a firmware or kernel update must not make the blob
unsealable. A blob that does fail to unseal is recovered through another
device or the kit (Section 13), never by weakening the seal (A-11). The PIN and everything derived from
it MUST NOT leave the device. A device without a TPM or secure element MAY
run the **unprotected-device profile** (`unlock_key` from `pin_stretch`
alone), which the interface MUST show.

**Unlock order and the lockout (TPM profile).** The unlock keys are
not noDA: a try with the wrong authValue, the other profile's key
included, is a failed authorization the lockout counts. Each TPM device
therefore has a public 16-byte nonce N (the file `unlock-order`, with an
8-byte check, so that a damaged file reads as none), chosen when both
PINs are at hand (`device new`, `device security-update`) so that the
bit `HMAC-SHA-256(pin_stretch, "symbolon v1 unlock order" || N)[0] & 1`
names each PIN's own unlock key (0: the configuration's first). A PIN
asks that key first, and the other only when it refuses (so that a PIN
set where the order was not kept, by an earlier agent or a changed file,
still opens, at one count): a correct PIN costs the lockout nothing, a
wrong one two counts. Which key a PIN names is not which profile is real (that
is random and recorded only in the profiles), so neither the count, the
timing nor the files tell the PINs apart, and nothing is written at an
unlock. A PIN change, under either PIN, keeps N and takes only a new PIN
that names the profile's own key (about half of all PINs; any other is
refused with "About one PIN in two doesn't suit this computer's security
chip. Please choose another." and no key is tried, which refuses the other
profile's PIN without naming it). N tells
a thief who holds the TPM which one key to try each guess on, so one
count tests a guess against both profiles, where the random order made
one count test it against one: the TPM's limit of one count per guess
holds.

Why half of all new PINs are refused. Four properties are wanted: (1) a
PIN change refuses no new PIN; (2) a correct PIN, either one, costs the
lockout nothing; (3) nothing (counts, timing, files, refusals) tells the
two PINs apart or names the other profile's PIN; (4) the public state
tells a thief at most one bit per guess (which key to ask). No design has
all four. By (2), and because an unlock writes nothing, the agent must
choose the key to ask from the PIN and public state alone: a public
function f(PIN, state) naming one of the two keys, so (4) is the best it
can give. Each profile's PIN must name its own key. A change under one
PIN to a new PIN p that f does not map to that profile's key can only
change the state (which re-maps the other profile's PIN, unknown to this
profile, with probability one half: its next unlock then costs a count,
against (2), or the other profile must be told, against (3)), or refuse p
(against (1)). So (1) is the property given up: about half of all new
PINs are refused, alike under either PIN, and that refusal also covers
the other profile's PIN. The alternative kept on record was (2) given up:
a random order each unlock, so a correct PIN costs a count half the time,
with the same cap on tries. A device made before the order (no `unlock-order`) asks its two
keys in a random order, the second after the first refuses, until
`device security-update` writes it (Section 9.2).

Before each try of an unlock key the agent reads the TPM's own count,
limit and interval (TPM_PT_LOCKOUT_COUNTER, TPM_PT_MAX_AUTH_FAIL,
TPM_PT_LOCKOUT_INTERVAL). It asks the key the PIN names (where a correct
PIN costs nothing) while a failure would not put the TPM in lockout, and
the other key only while a failure would leave the TPM at least two
failures short of it (one, on a TPM that allows fewer than four); a
count of 0 always allows a try. Otherwise it says "too many wrong PINs;
wait N minutes", N from the TPM's interval. Both limits depend on the
count alone, never on the PIN, so they read the same under either PIN;
a count pushed up by another program keeps a correct PIN out only once
one more failure would lock the TPM. A mistyped duress PIN given to
`device security-update` is one counted try of the duress key. The count is
the TPM's: no file of the device's can reset it, it counts every
program's failures, and the TPM forgives them by itself, so the refusal
ends and cannot keep the principal out for good. A TPM that forgives
nothing by time (interval 0) is not refused.

On Android the hardware is the Keystore, which the app reaches and the
agent (a separate process) does not; the app serves it to the agent on
loopback behind a per-start token (the **Keystore profile**). Two
non-exportable HMAC-SHA256 keys, in StrongBox where present and the TEE
otherwise, take the TPM's place: `hw_secret = HMAC(K_a, pin_stretch ||
salt_local)` (`K_b` for the other profile; which is the real one's is
random), and the DK is a Keystore P-256
key. On a phone with a secure lock screen (Android 11+) all three are
usable only within 30 seconds of a biometric or lock-screen check of the
person (the platform's user-verification gate A-04 allows); when a key
refuses for want of one, the app asks for it and retries, so long
operations (an inception) ask again rather than fail. Code running as
the app on an unlocked phone therefore cannot try PINs, or use the DK,
without the person. Without a secure lock screen the keys are usable
whenever the phone is unlocked, and the interface says so. The Keystore
keeps no count of wrong PINs itself; the per-use check stands in for the
TPM's lockout.

The PIN MAY be kept on the phone for biometric unlock: encrypted under a
Keystore AES key that the same check opens and that a new biometric
enrollment destroys (the PIN is then typed again). It never leaves the
phone (Section 9.1).

### 9.2 Duress PIN

The principal MAY set a duress PIN at setup. It is sealed exactly like the
real PIN, to a second blob, and unlocks the **duress profile** (Section 14).
The two blobs MUST be indistinguishable in size, location pattern and
unseal cost, so that inspection of the device does not reveal that a
duress PIN exists. A device without a duress PIN stores a second blob of
random content, so the pair is always present.

The duress blob holds the device's share, the duress DK sub-key, the duress
vault key, and the per-credential tweaks `τ` of the duress subset only --
**never the chain code**. Its update slot also carries the subset roots
of the post-quantum passkey proof (6.3.8.5), from which only the subset's
credentials take their keys. Without `cc` the duress profile cannot derive the
tweak of any other credential, and so cannot sign for it even with the
cosigner's help (A-06). The real profile keeps the duress blob current
(new shares at each epoch, new subset tweaks) by encrypting updates to a
duress HPKE public key whose private half is sealed under the duress PIN:
it can write the duress blob without being able to read it. A device
without a duress PIN rewrites its random second blob on the same schedule,
so the pattern of writes does not reveal whether a duress profile exists
(A-21).

The duress profile has a share-transport (HPKE) key of its own: a random
32-byte seed in the profile (the field the device's share would take),
whose public key the real profile registers with the cosigner beside the
duress sub-key (`duress.pub`, 65 + 65 bytes; a device without a duress
PIN registers keys no one holds). It MUST NOT hold the device's own
transport key, nor anything it can be derived from: that key opens every
folder-key wrap (Section 19), kit half (Section 10.6) and enrolment or
re-share envelope addressed to the device, so whoever is given the duress
PIN would read every shared folder (D-4).

The device's transport key is `HPKE-DeriveKeyPair(HKDF(DEK, "symbolon v2
device hpke", 32))` (suite 16,1,2), from a label the duress profile never
had. Devices made before 2026-11 used `"symbolon v1 device hpke"` and put
that same seed in the duress profile. On such a device every command
reminds the principal, on standard error (and `device status` with a
`security-update due` line), to run `device security-update DIR` (the
PIN, then the duress PIN or an empty line), which under the PIN only:

1. re-seals the duress profile with a fresh transport seed (everything
   else in it unchanged; same blob size) and registers its key with the
   cosigner first, so the old profile works until the new one is in
   place; without a duress PIN, the second blob, the slot, `dshare` and
   the registered keys become decoys as on a device made without one;
2. publishes a `party-key` event (Section 8.1) naming the v2 key, signed
   by the DK, and records it in the device's configuration;
3. makes every collection's wraps again (Section 19.2);
4. moves the profiles to format 2 (Section 9.4): each profile in its own
   file with its own sealed key list and wrap key; in the TPM profile the
   DK gets its authValue from the DEK, the unlock-key fields are swapped
   at random, and both unlock keys move to a random pair of the four
   handles (the real one under the PIN, the duress one under the duress
   PIN, each keeping its authValue; without a duress PIN the other is
   replaced by a new key under a random authValue), so that from the end
   of the update the handles do not say which is real. The old profile
   files and `security-keys` are removed. A device that ran steps 1-3 before (its `security-update`
   file without `keys-v2`) runs this step alone;
5. in the TPM profile, writes the unlock order (Section 9.1), the duress
   PIN checked on the duress profile's unlock key, which the real
   profile's list names (no wrong-key try). A device that ran steps 1-4
   before (`keys-v2` recorded, no `unlock-order`) runs this step alone;
6. moves the profiles to format 3 (Section 9.4, Moving to format 3), the duress
   PIN again asked of its own unlock key alone, so that on a TPM a
   correct duress PIN costs no lockout count; nothing about the unlock
   keys, their handles and authValues or the unlock order changes. A
   device that ran steps 1-5 before (`keys-v2` recorded, no `keys-v3`)
   runs this step alone. On an unprotected device still under the legacy
   Argon2id parameters, this step comes before the move to the new ones
   (Section 9.1), which then writes as any PIN change does. Until this
   step has run, nothing changes the profiles: a key or PIN change, the
   fill policy, an enrolment and a recovery are refused, before any PIN
   is tried, with "finish the security update first", the same under
   either PIN.

The reminder depends only on whether the device directory holds the file
`security-update` (written by `device new` and at the end of the update)
and, in the TPM profile, a valid `unlock-order`,
never on the PIN entered, so it reads the same under the PIN, the duress
PIN or none: it tells a coercer only that the device predates the update,
which every such device shows, with or without a duress PIN. Under the
duress PIN `device security-update` fails as any change does under duress
(Section 14.3). Residual risk: a copy of the old duress blob taken before
the update still opens with the duress PIN and holds the v1 key, which
opens what was addressed to v1 before it was replaced (wraps not yet made
again, envelopes the relay still keeps); nothing made after the update.

### 9.3 Lock

On lock, auto-lock (RECOMMENDED 15 minutes idle), session lock or suspend,
the agent MUST wipe `unlock_key`, the share and every derived secret.

### 9.4 Security keys as a second factor

A principal can require a FIDO2 security key (a YubiKey or any CTAP 2.1
key with `hmac-secret` and PIN/UV auth protocol 2) to be present and
touched, besides the PIN, before a device opens its profiles
(`device key add|list|remove`).

- **Enrollment.** The key makes a non-resident ES256 credential for the
  relying-party label `symbolon.unlock` (one touch), then gives its
  `hmac-secret` output O for a 32-byte salt the device chose (a second
  touch). The salt is the same for every key of a device; O differs per
  credential.
- **Profile files (format 3).** Each profile is one file, `profile_a` or
  `profile_b` (which one is real is random and not recorded), always
  20765 bytes, with or without keys and with or without a duress PIN:
  `hdr` (60: a random 32-byte list key L sealed with AES-256-GCM under
  `HKDF(unlock_key, "symbolon v1 key list")`), `list` (8220: the
  profile's key list, padded to 8192 bytes, under L), `owblob` (4180: the
  profile's blob of Section 9.2 under the profile's own random wrap key
  W, `wblob = iv || AES-256-GCM(W, blob)`, itself sealed as `iv ||
  AES-256-GCM(K_X, wblob)` with AAD `"symbolon v3 profile outer X "`
  followed by SHA-256 of the same file's `hdr || list`) and `slot` (8305:
  the profile's update slot, below). K_a and K_b are random 32-byte keys
  named by file (`profile_a` is under K_a), not by profile, and both
  lists hold both (`outer KA KB`); they are made at `device new` or the
  move to format 3 and never renewed. The list holds the `hmac-secret`
  salt, which unlock key is the profile's, the seed of the profile's own
  slot key pair P (HPKE, suite 16,1,2), the other profile's slot public
  key, the outer keys, and per enrolled key its name, credential ID,
  public key and W sealed under HKDF(O); with no key enrolled, W itself.
  The real profile's list also holds the other profile's L and W, so the
  principal's key changes reach the duress profile (below); the duress
  profile's list holds `wfor`, its W sealed to the real profile's slot
  key (HPKE, info `"symbolon v3 profile wfor"`), from when it last
  renewed it. Every line but the keys fits a fixed reserve of 1024 bytes
  at its longest (1001), so both lists hold the same keys. A device
  without a duress PIN has random bytes in the other file's first three
  parts (its `owblob` random again at every change) and a slot sealed to
  a key no one holds. Every write of a profile file replaces it whole (a
  new file, synced to disk, renamed over the old one, the directory
  synced), so a PIN change or a key change is all or nothing for each
  file. A file's format is read from its size; format 2 (20737 bytes) had
  the `wblob` itself as its third part and no outer keys.
- **Update slot.** The last part of each file is an HPKE (base mode,
  info `"symbolon v1 profile update slot"`) ciphertext to that profile's
  P of 32 + 8192 bytes: either zeros (empty), or the profile's L followed
  by its whole key list as it is to be. Every change, under either PIN
  (a key added or removed, a PIN change, the fill policy, and under the
  real PIN an enrolment's or a recovery's new blob), writes both files,
  `profile_a` then `profile_b`: the changing profile's file with all four
  parts sealed afresh (its header and list under fresh IVs, its blob
  wrapped again, its own slot empty), and in the other file its `hdr` and
  `list` copied byte for byte, its outer layer sealed afresh over its
  `wblob` (a fresh IV; a new `wblob` only when the real profile renews
  the duress profile's W, below) and its slot replaced: parts 1111 in one
  file and 0011 in the other, both 20765 bytes, under either PIN. Under
  the real PIN the slot written carries the duress profile's list as it
  is to be (a key added or removed there too, or the list as it is, so
  that a pending one is not lost); under the duress PIN, and on a device
  without one, it is empty. When the duress profile is opened, its list
  is the slot's when the slot opens under its P and starts with its L
  (only the real profile, which holds that L, can write one), and its
  next change writes that list into its own file and empties its slot;
  nothing is written at an opening. The real profile takes nothing from
  its slot: the duress profile holds the real profile's slot public key,
  not its L or W, so it can fill the real profile's slot (and must, to
  write as the real profile writes) but neither read nor alter anything
  the real profile holds; under the real file's outer layer, which it can
  take off and seal again, it finds only the real `wblob`, under a W it
  never has. Every change does the same work under either PIN (one HPKE
  seal, one opening of a `wfor`-sized ciphertext, the other file's blob
  opened and wrapped again, under random keys where there is nothing to
  do), as the openings of the other list and slot already were. When the
  other file's outer layer does not open (a decoy, or a damaged file,
  which then opens under no PIN anyway), its third part is written as
  random bytes, under either PIN: no change is refused for the state of
  the other file, which would tell the real PIN's holder whether a duress
  profile exists.
- **Sealing.** Adding a key seals the profile's W under the new key's O
  in the profile's list and takes W itself out of it. A profile's W is
  renewed when its list goes from no key to one or more, the same rule
  under either PIN: under the real PIN its own W, and, when the key it
  mirrors into the duress list is that list's first, the duress
  profile's W inside the duress file's outer layer (the real profile
  opens the duress `wblob` with the duress W it holds, wraps the blob
  again under a new one, seals the mirrored entry to it, puts it, sealed
  to its own slot key, as the `wfor` of the duress list it writes into the
  slot, and keeps it: written with the duress file, so a change cut short
  between the two files still finds it;
  when that blob does not open, damaged, the duress W is kept and the
  change goes through as any other);
  under the duress PIN the duress profile's own, which it also seals to
  the real profile's slot key as `wfor`. The real profile takes a `wfor`
  only when the W it gives opens the duress `wblob` (otherwise it keeps
  the W it has, or the duress list's own when that list has no key), so
  that it keeps sealing the keys it mirrors to the right W; nothing else
  passes from the duress profile to the real one. Removing a key renews
  nothing. So a copy of the files taken before a profile's first key,
  opened with that profile's PIN, no longer opens what is sealed after
  it, and "the copy's W opens the blob now" holds exactly while the list
  the PIN shows has had no key since the copy, whichever PIN it is. A
  backup key is a second entry.
- **Opening.** The PIN's unlock key opens its profile's list (both
  headers are always tried); a wrong PIN opens none, and no key is asked
  for. With keys in the list, the device asks the present key for its
  `hmac-secret` output (getAssertion with user presence, the salt
  encrypted under the protocol-2 shared secret) for each of the list's
  credentials until one is held. It checks the assertion's signature with
  that credential's public key and the relying party, and unseals W.
  Without a key, without a touch, or with a wrong signature, nothing
  opens; the TPM's or Keystore's limits on PIN attempts are unchanged.
  On the unprotected-device profile the list (like the blob of a device
  without a key) can be tried against guessed PINs offline; the profile
  still needs the key.
- **Under either PIN.** A key added or removed under the real PIN is
  added to or removed from both lists (the duress profile's sealed to its
  own W, through its update slot), so the duress PIN asks for the same
  keys: a coerced principal
  hands over the key with the PIN, and the duress profile behaves as in
  Section 9.2. Under the duress PIN the change is made to the duress
  profile's list alone (Section 14.2); its keys never give the real
  profile's W.
- **Removal** needs the PIN and any of the profile's keys. Removing its
  last key puts W back in the list: that profile opens with the PIN alone.
- **Listing.** `device key list DIR --pin` (the PIN on standard input)
  prints the names in the list of the profile the PIN opens, without a
  touch; without the PIN nothing is listed. Before format 2,
  `security-keys` held the list in the clear and both profiles were under
  one W; such a device still opens, and moves with `device
  security-update` (Section 9.2), which keeps every enrolled key for both
  profiles (the duress profile's entries reach its new W through its
  list's `via`, W sealed under the old one).
- **Moving to format 3.** A device in format 2 (or 1) still opens under
  either PIN, and nothing changes its profiles but `device
  security-update` (Section 9.2, step 6): a key added or removed, a PIN
  change, the fill policy, an enrolment (`device join`, a re-share it
  joins included) and a recovery are refused before any PIN is tried and
  before anything is kept, with "finish the security update first:
  symbolon device security-update DIR", whichever PIN it is. The move runs under the PIN with the duress PIN second (an empty
  line on a device without one): made under one PIN, it would succeed
  under the real PIN and be refused under the duress PIN, which would
  tell them apart. It opens both lists and both blobs, makes new K_a and
  K_b, and renews both W only if every key enrolled in either list is
  touched during the update (each entry is then sealed again to its new
  W, without `via`); otherwise neither, and it says so plainly: a copy of
  the files from before the first key then still opens what they hold,
  until the keys are removed and enrolled again. It builds both files in
  memory, each with its pending list taken in and its slot empty, checks
  each under its PIN's unlock key, and writes them by name, never by
  role: `profile_a.new` and `profile_b.new` written and synced, then
  renamed in that order, the directory synced, then the record
  `security-update` (with `keys-v3`, itself written whole). So the write
  order, the files' times, their sizes after a failure at any step and the
  messages do not depend on which file is real. Cut short, both PINs still
  open (each file is read in its own format), changes are still refused,
  and running the update again finishes it whichever file was renamed:
  the real list keeps the duress W it had and the duress list carries the
  new one as its `wfor`. Both lists record whether the move renews both W
  (`mig3 renew|keep`); a run cut short between its renames after choosing
  to renew is finished only by renewing both, and without every key
  touched it is refused ("this device's update had begun renewing both
  wrap keys and needs every security key touched to finish ..."), so one
  W is never renewed without the other. When a key is lost for good,
  `device security-update DIR [PRIMES] --forget-missing-keys` finishes:
  the entries of keys not touched are taken out of both lists alike and
  both W renewed, with a warning naming how many keys are no longer
  enrolled. Taking out an entry only takes away access (a list left with
  no key holds its new W, as when its last key is removed). Files older
  than the record (format 1 under a record naming
  `keys-v2` or `keys-v3`, format 2 under one naming `keys-v3`) open under
  no PIN, with the same message whichever PIN ("this device's profile
  files are older than its record of the security update ..."), and once
  a device is in format 3 the agent never writes a 20737-byte file. Agents before
  format 3 read a format-3 file as a wrong PIN and write nothing, so the
  agent and the app are updated together.
- **Residual risks (format 3).** Rolling back the profile files and the
  record together (to a copy of all three from before the move, or from
  before a key was enrolled) is not detected; a TPM NV monotonic counter
  is later work. Which file was written whole still says which profile
  made a change (Section 14.2, Residual risk). K_a and K_b are never
  renewed, so whoever has a PIN and a copy of the files can take off both
  outer layers of any later copy; under them each finds only what its
  own W opens, and sees whether the other file's `wblob` was replaced (as
  at the real profile's first key). That tells such a holder nothing it
  could not read already: the decrypted list itself says which profile
  it is (only the real one holds the other's L and W). What the formats
  hide is, from whoever has no PIN, which parts changed. The duress
  PIN's holder can read its own slot, and so a real change it has not
  taken in yet (Section 14.2).
- **Transport.** USB keys over CTAPHID, through Resid's isolated device
  host (`lib/dev/fido.resid`): the host writes only to a hidraw node whose
  report descriptor declares the FIDO usage page, and waits up to 45 s for
  a touch. `SYMBOLON_FIDO_SOCKET` names a Unix socket speaking
  length-prefixed CTAP2 messages instead (tests, bridges).

A security key adds a factor to one device; it does not hold a share and
is not a quorum party (Section 10). It cannot run the threshold protocol,
and its own credentials cannot be exported.

---

## 10. Threshold passkeys

### 10.1 The root key

At inception the initial parties run distributed key generation for the
root key `x`, obtaining shares `x_i` and the public key `X`. The device
parties and the kit also generate, jointly, the 32-byte chain code `cc`
(each contributes randomness; `cc = H(contributions)`), transported to
each between parties with HPKE mode_auth. The cosigner never receives `cc`.

### 10.2 Default quorum

| Parties | `t` | Properties |
|---|---|---|
| phone, laptop, cosigner, recovery kit | 2 | Two devices, or a device and the cosigner, sign. One lost device: the rest sign. One stolen device: needs the cosigner, which applies policy. The kit cannot sign with a device or with the cosigner until a recovery takes effect (Section 10.6). All devices lost: kit, then cosigner, after the recovery delay (Section 13). |

Principals without a cosigner use `t = 2` over their devices and kit and
accept that signing needs two of their own devices; in that configuration
the kit and any one device can sign without delay, and the interface MUST
say so and recommend a kit passphrase (Section 10.6).

### 10.3 Per-credential keys

For each credential the agent draws a random 16-byte `nonce` and computes

```
τ   = HKDF(cc, nil, "symbolon v1 tweak" || rp_id || nonce, 48) mod q
P   = X + τG                                  ; the credential's public key
tag = HMAC-SHA256(k_cid, "symbolon v1 cid" || rp_id || nonce)[0..16]   ; k_cid = HKDF(cc, nil, "symbolon v1 cid", 32)
cid = nonce || tag                            ; credential ID, 32 bytes
```

On every assertion the device recomputes `tag` from the **request's** RP
ID (as the browser or OS reports it) and refuses the credential ID if it
does not match, so a relying party cannot replay another relying party's
credential ID to obtain a signature under that party's key (A-12). The
credential ID is opaque to everyone but the device parties. Registration
returns `P` with attestation format `none`.

The tweak `τ` MUST stay unpredictable to every party without `cc`.
ECDSA under additively related keys has known related-key pitfalls when an
adversary can predict or choose the tweak; the construction relies on `τ`
being a pseudorandom function output under `cc`, and its proof is an open
item (Sections 27.3 C-01 and 28, A-10).

In signing, the designated device party (the initiator) applies `τ`
inside the protocol; no other party learns `τ`, `τG` or `P`. Moving the
designated party's public share by `τG`, the obvious construction, would
hand every co-signer `τG` and so `P`, a per-credential linking handle
(Section 12.2). Instead (2026-10-29), every share and public share stays
untweaked, and in presigning the designated party sends a Paillier
encryption `T = Enc(τ)` and runs one more MtA with each other signer on
that signer's `K_j`, proven with the aff-p proof against `T` (no group
element). Each signer adds its MtA output to its `χ` share, so the `χ`
shares sum to `k(x + τ)`. The `S` points, whose sum is `P`, the signature
shares, and the abort-2 openings (which would let a co-signer solve for
`τG`) go to the designated party only, and only it checks `Σ S = P` and
names a culprit. Because a co-signer cannot check `Σ S` itself, it sends
only its `S` point first; the designated party checks the sum and sends
each co-signer a verdict, and the co-signer answers it once: its signature
share on "ok", its abort-2 openings on "abort", never both (its signature
share next to its openings would give away its key share). A co-signer
keeps the session's state in memory only, and never answers a second
verdict for one presignature. This is Symbolon's addition to CGGMP21, not part of the
paper; it needs its own review (C-01). Because the tweak
is additive and unhardened, **a credential's private key, if ever
assembled, together with `cc`, would reveal `x`.** Therefore:

- a Threshold credential's private key MUST NOT be assembled, exported or
  transferred, including by credential exchange (Section 22.3);
- `cc` is a secret of the same rank as a share.

#### 10.3.1 The household's list of its passkeys

A credential needs no stored state to sign: any device of the household
recomputes `τ` from `cc`, the RP ID and the credential ID's nonce. What a
device cannot recompute is that a credential exists, which account it is
for, and whether it is in the duress subset (14.2). Before 0.18.0 only the
app of the device that made a credential knew those, so the household's
other devices neither listed it nor offered it to the browser or the
operating system.

The vault therefore holds the household's list: one item per credential,
named `webauthn ` + the credential ID in hex (a fixed item ID, so two
devices that record one credential write the same item and a write that
loses a race merges, 18.4), of type `webauthn`, with the RP ID, the
credential ID, `P`, the site's user handle, user name and display name,
`duress` when it is in the duress subset, when it was recorded, and
`removed` when a device removed it. A removed credential's item stays, so
that a device still listing it drops it rather than recording it again.
Everything in it is public data except the duress flag, and the vault
seals it as any item (18.2).

- `device webauthn record` takes credentials the app knows and records
  those not yet recorded. It records only a credential whose `tag` checks
  under `cc` for the RP ID given (A-12), and derives `P` itself; nothing
  from the caller becomes a key. Under the duress PIN it fails as any
  vault change does (14.3).
- `device webauthn list` prints the list. Under the real PIN it also puts
  each live credential marked `duress` that this device's subset lacks
  into the subset, with `τ` derived here, so a device that did not make
  it signs for it under its own duress PIN as the one that made it does.
  Under the duress PIN it prints nothing: the duress view of the vault has
  no items (18.5).
- `device webauthn forget` marks a credential removed for every device.

The app syncs after each unlock: the list is merged into the device's own
(entries added and completed, removed ones dropped; an entry missing from
the list stays, since under the duress PIN the list is empty), the
imported passkeys are read again, and entries not yet offered are
recorded. The same commands run under either PIN on the same local
state, so a sync does not tell the PINs apart; under the duress PIN it
changes nothing. A new credential is recorded as it is made, waiting at
most ten seconds before the site gets its answer.

Where the device has not synced yet, the browser's consent window (22.5.1)
and the Android provider (22.1) also offer a credential ID that the page
names and that has a Symbolon credential ID's form (32 bytes); the agent
signs for it only if its `tag` checks, and a device that signed for one
keeps it and records it at its next sync.

A device remembers the credentials removed for the household and never
offers one again, even when a page names it. `record` and `forget` refuse
to touch an item under a record's name that is not a record (another
type, or protected).

Residuals: adding a credential to the subset rewrites the duress slot
under the real PIN only, once per duress credential another device made;
a duress unlock writes no subset. Removing a credential from the list
does not remove it from a duress subset it is in, or from the site. A
`record` and a `forget` of one credential that race at the relay merge
with the later writer winning (R3D-2), so the record can come back live;
the device that removed it still never offers it. The device's own list
is public data that its passkey screens read without the PIN (22.1), so
after a sync it names, on every device, the sites and accounts of the
household's passkeys, also while the duress PIN is in use.

### 10.4 Signing an assertion

1. The browser or OS passes the request to the agent; the agent shows the
   origin (Section 22.2) and obtains the principal's gesture.
2. The agent forms `authenticatorData` and computes
   `m = SHA-256(authenticatorData || clientDataHash)`.
3. The agent opens a signing session with `t - 1` other available parties,
   preferring the principal's other devices when they are reachable and
   the cosigner otherwise, sending each only `m`, the epoch, a fresh
   32-byte session identifier and a request over all three signed by its
   DK. Parties refuse a session identifier they have seen (A-16).
4. The parties run the threshold protocol; the designated party applies
   `τ`. The result is an ordinary ECDSA signature under `P`.
5. The agent verifies the signature under `P` before returning it.

Relying parties see a standard ES256 assertion. The sign count is 0
(permitted for authenticators without counters). Flags are truthful:
BE = 1 and BS = 1 (the credential survives the loss of a device); UV = 1
only if the PIN or biometric was verified in this ceremony; UP = 1 only
after the gesture of step 1 (A-08).

#### 10.4.1 What the person sees while it signs

A signature takes seconds: the unlock's key stretching, the log's check
against the relay and the witnesses, and the threshold protocol's rounds
through the relay with the cosigner (measured in the pull request that
added this section; on a phone on mobile data, most of it is waiting for
the relay). The interface MUST show that work is happening, MUST say where
it is only from the work itself, and MUST let the person stop it.

**Progress lines.** The agent writes one line to standard error at each
stage of a signature, `progress STAGE MS` (MS the monotonic clock in
milliseconds): `start`, `pin`, `unlocked`, `settled`, `share`, `log`,
`request`, `relay-session`, `mailbox`, `invite`, `context`, then
`round-N` as each round of the protocol completes (with `wait` and `mail`
around each wait for the relay), `rounds-done`, `saved` and `signed`. The
cosigner writes `cos-invite`, `cos-log` and `cos-policy` and its own
rounds. The lines carry no secret and nothing about the credential; the
same lines serve timing runs (`symbolon-resid/tests/timing/`).

**Stages shown.** The app maps the lines to three words and a fourth at
the end: "Unlocking…" (`start`, `pin`), "Checking with your devices…"
(`unlocked` to `invite`), "Signing in…" (`context` and the rounds),
"Done" (`signed`). It shows a stage only when its line arrives; there is
no timed progress bar. Within 100 ms of the person's confirmation the
place they acted shows a spinner (a still icon when the platform asks for
reduced motion) and the first stage, and every change of stage is
announced to screen readers.

**Duress.** Under the duress PIN the agent writes the same lines in the
same order (`duress_sign` writes `request` and `relay-session` itself,
where `run_sign` does real work), and the app does not know which PIN it
was given, so what is shown, its stages and its timing are those of a
real signature (14.2 item 3). What remains is what 14.2 already states:
the timing of the work behind the stages.

**Cancel.** The app may stop a signature at any time. It creates the file
`DIR/cancel-PID` (PID the agent's process id, which only the app that
started the agent knows):

- before the request leaves the device, the agent sees the file just
  before it would send the invitation and ends there: nothing was sent,
  so no one is told;
- after, the agent's session loop (`run_session_stop`) waits for the relay
  at most a second at a time while a stop file is named, sees the file,
  sends what it owed the other parties, then a `WRefused` for the session
  to every other party, and ends with "cancelled". The cosigner's session
  ends on that refusal at once (a refusal already among the messages that
  came with the invitation ends it before it starts), so a cancelled
  signature never holds the cosigner for its two-minute round wait, and a
  Retry right after is served.

The app ends the agent only if it has not exited six seconds later. It
never ends it first: an agent ended without telling, once its request
went out, would leave the cosigner waiting out the session's round time,
and the next sign-in with it.

Nothing is left half done. The session's presignature lives in memory
only and is never answered for again; the mailbox position is saved at
the end of every session, a cancelled one too, and the next session reads
on from there, passing over the cancelled session's late mail by its
session identifier; the stop file is removed. A cancelled session is not an abort (6.2): it identifies no
one and no check failed, so it counts as a timeout does and never moves
the parties toward "stop and alert". A party cannot use cancels to learn
more than it could by going silent, which the protocol already allows.

**Time.** After 10 seconds the interface adds, without a timer's
progress, "This is taking longer than usual. Waiting for your other
devices or Symbolon Home." with Retry (which cancels as above and starts
again) and Cancel. After 60 seconds it cancels and shows that the sign-in
failed and what to try (that Symbolon Home is on and the device online),
with Try again and Close. A sign-in in flight takes no second
confirmation: the confirm controls are disabled until it ends.

#### 10.4.2 Speed

Where a signature's time goes was measured before anything changed
(`symbolon-resid/tests/timing/`: a test household on loopback, network
profiles through a delaying proxy, the agent's and the cosigner's progress
lines of 10.4.1 on one clock). On a phone's mobile link most of it was
waiting for the relay, and most of that waiting was connection setup: each
wait for the next round opened a TLS connection of its own. What changed,
none of it touching what is checked or who must sign:

1. *One connection per signature.* The device opens one TLS connection to
   the relay for the signature: it reads where its mailbox ends, posts the
   invitation, and carries the same connection through the rounds' posts
   and waits. A connection is still replaced once it is a second old, as a
   burst's is: the relay serves connections in batches, and one kept
   longer would hold up the next batch and with it the other parties.
2. *Reads every 25 ms within a session* instead of every 100 ms (on that
   connection for a device; the cosigner's session waits keep a connection
   per wait, as its process runs for a minute). A round's mail was read on
   average 50 ms after it came; a signature has about eight.
3. *No second read of the mailbox at the end.* The position the session
   read to is saved; the next signature reads on from there to the end
   before it begins, as it always did.
4. *The device report is sent once a day again* (30.2). Relays answered a
   report's `204` with a `Content-Length` and no body, so the device took
   every report for failed and sent it again after each signature. Relays
   now answer `204` with an empty body, and the device reads a `204` as
   bodiless from any relay.
5. *The cosigner reads its mail before its periodic refresh.* Each of the
   cosigner's child processes (a minute each) refreshed the quorum
   from the log before reading its mailbox, so a sign-in that arrived as a
   child started waited for the log's round trips to the relay and the
   witnesses. The refresh now follows the mail. A signing request checks
   the log itself as before, and takes a re-share that log decided into
   effect before it looks for the epoch's share; mail from a party not
   known yet still refreshes the quorum at once.

Not changed: the unlock's Argon2id (9.1), the device's check of the log
against the relay and the witnesses, the cosigner's own check of the log
and its policy, and the protocol's rounds. A pool of presignatures was
considered and not added: the credential's tweak enters during presigning
(10.3), so a presignature is bound to one credential; it needs the
device's share, which only the PIN opens; and a pool made while the device
is unlocked would have to outlive the unlock to save anything at the next
sign-in, which 9.1 forbids. Nine tenths of the remaining compute is the
Paillier arithmetic (2048-bit modular exponentiation) of the presigning
rounds, which is the place to speed it up further.

### 10.5 Availability

If fewer than `t` parties are reachable, signing fails with a clear
message. It never falls back to a weaker credential or to a single party.

### 10.6 Offline parties: the kit and guardians

An offline party cannot take part in refreshes, which would otherwise
leave its share in a dead epoch within 30 days (A-03). It therefore holds
only static keys: a recovery signing key and an HPKE key. Its
current-epoch material is computed by the online parties at every DKG,
refresh and re-share, encrypted to its HPKE key (base mode, `info` binding
log-id, epoch and party-id), committed in the `reshare` transcript, and
stored by the sync service. The offline party decrypts the latest copy
when it acts.

**With a cosigner in the quorum,** the kit's material is split so that
the kit can never act without a recovery having taken effect (A-02):

- the kit's share is `x_K = a + b`; the chain code and the vault recovery
  key are encrypted under `k_K = k_a XOR k_b`;
- `a` and `k_a` are wrapped to the kit's HPKE key; `b` and `k_b` are wrapped
  to the cosigner's key;
- the cosigner releases `b` and `k_b` only after a path-1 `recover` has
  taken effect (Section 13.4), and only to the new device named in that
  event, encrypted to that device's HPKE key. The new device combines them
  with the kit's `a`, `k_a` to obtain `x_K`, `cc` and the vault recovery key,
  then signs and re-shares with the cosigner. The cosigner never holds `a`,
  so it never holds two shares.

Consequences: kit + device = a device share and half of another, which
cannot sign; kit + cosigner before recovery = the same; cosigner alone =
its share and `b`, which cannot sign. A stolen kit gives nothing without a
recovery that every surviving device is told about and can veto.

**Without a cosigner,** the kit's material is wrapped to the kit alone,
and the kit with any one device can sign. The kit's keys SHOULD then be
sealed under a kit passphrase: the kit's sheet carries its seed, from which
both keys derive, under a key from `Argon2id(kit passphrase)` (Section
13.2). Setup offers the passphrase in every configuration, recommended and
skippable.

Guardian shares (Section 13.3) are offline material of the same kind.

---

## 11. Quorum membership: enrollment, revocation, refresh

### 11.1 Enrollment of a device

1. The new device N generates DK_N in hardware and DEK_N, and produces
   attestation evidence (Section 21) over a challenge from an existing
   device X.
2. X and N authenticate their channel with a short authentication string
   of at least 40 bits compared by the principal, or a QR code carrying
   `H(DK_N)` scanned by X. Whatever authenticates the channel, before X
   sends N anything secret the principal confirms on X that N is the
   device in front of them: X shows a fingerprint of N's keys (`H(DK_N)`
   and N's other party keys) that N shows too, and goes on only on an
   explicit yes (Section 11.5). A code authenticates the two ends to each
   other, not to the principal: one someone else made would otherwise
   enroll their device.
3. X verifies N's evidence against the policy and appends
   `propose-party(N)` with the signatures the policy requires.
4. The quorum re-shares to include N (Section 11.3). N receives `cc`, the
   vault keys, X's highest verified log head and X's accepted vault heads
   by HPKE mode_auth from X, so N's first vault state is anchored to X's
   and not to the sync service (A-14).

### 11.2 Removal

`remove-party(D)` followed by a re-share without D. D's share belongs to
an old epoch and is useless for every credential at every RP (G4). The
re-share also deals a new generation of the post-quantum roots, so D's
copy stops counting at each relying party that asks for the proof, from
the household's next sign-in there (6.3.8.8). The
chain code is not secret from D, so after removing a *device* the quorum
MUST also rotate the chain code for *new* credentials and SHOULD mark
existing credentials for re-registration at the next sign-in (Section
26.5, Section 28), since D could link them. Vault keys are rotated (Section 18.6).

### 11.3 Re-share and refresh

Re-share runs between at least `t` parties of the old epoch and all
parties of the new one, producing new shares of the same `x` under a new
polynomial (and optionally a new `t`). The transcript digest goes into the
`reshare` event. Parties MUST delete old-epoch shares on completion and
MUST refuse to sign with an epoch older than the log's.

Proactive refresh (same parties, new shares) MUST run at least every 30
days and after any suspected exposure.

The new parties are the old quorum's, less removed parties, plus proposed
parties, with one exception: after a `rotate-recovery` has taken effect
(Section 13.2), the kit party it names (its id is the new field-6 digest)
may take the old kit party's place, and only that kit. The old kit's
share is then of a dead epoch like any removed party's (Section 11.2).

### 11.4 Lost party

A lost device is removed by any `policy[1]` other devices; the remaining
parties re-share. If fewer than `t` parties remain, the principal is in
recovery (Section 13).

### 11.5 Adding a device by code

The new device N shows a QR code; a device X of the identity scans it.
Nothing is typed or copied, and N needs no setting beforehand:

1. N listens on every interface on a free port, draws a 32-byte secret
   `s`, and shows `symbolon://link?a=ADDRESSES&p=PORT&s=BASE64URL(s)`, its
   addresses on the local network. A code MUST name only addresses a
   shared network reaches: IPv4 loopback, RFC 1918, 100.64.0.0/10
   (Tailscale, carrier NAT) and 169.254.0.0/16; IPv6 `::1`, `fe80::/10`
   and `fc00::/7`; `localhost` and `.local` names. N refuses to show, and
   X to use, a code naming any other host.
2. X takes the code (scanned, or pasted: on standard input to the agent,
   never on its command line, since it carries `s`) and, with the PIN
   given (a wrong one stops here, before N acts), connects to one of the
   addresses and sends an *offer*: its relay's host and port, the relay's
   CA certificate and X's party keys, with
   `HMAC-SHA256(s, "symbolon v1 link offer\n" || offer)`.
3. N accepts the first connection whose offer's mac checks; any other is
   closed and N keeps waiting, at most ten minutes. A peer address (an
   IPv6 /64) whose offers failed three times is closed unread from then
   on, so a stranger on the network can neither end the wait nor hold N.
   N makes its keys against the relay the offer names (as `device new`,
   with the PIN chosen on N), shows the fingerprint of its keys (below),
   and answers with its party keys and
   `HMAC-SHA256(s, "symbolon v1 link accept\n" || offer mac || accept)`.
4. X checks the answer's mac and shows the same fingerprint: the first 16
   bytes of `SHA-256("symbolon v1 device fingerprint" || keys)`, `keys`
   N's party id, `DK_N` and transport key as sent, written as 8 groups of
   4 hex digits. The principal compares it with N's; only on an explicit
   yes (the CLI reads `y` on standard input, the app asks) does X enroll
   N (Section 11.1, steps 3-4) as `device enroll` would; N joins as
   `device join` would. Until then X has sent nothing secret.

The secret travels only in the QR code; it authenticates the exchange,
which carries nothing secret until the principal confirms (a relay
address, a certificate, public keys). It does not tell the principal who
made the code: a code sent from elsewhere, pasted or scanned, would enroll
its maker's device. The local addresses keep such a maker on the
principal's network, and the fingerprint, which N shows on its screen and
the principal compares, is what binds the enrolment to the device in
their hand (Section 11.1, step 2). N and X must reach each other on a
local network; otherwise `device enroll` and `device join` with the keys
exchanged by hand remain. A device N made by an earlier attempt that
never joined is used again, with its PIN; a confirmation refused leaves
it so.

---

## 12. The cosigner

### 12.1 Role

The cosigner is a party that is always reachable, so that a single
device suffices for everyday signing without being able to sign alone. It
MAY be the principal's own always-on machine, a service, or a service in a
trusted execution environment whose evidence the agent verifies
(Section 21.3).

### 12.2 Blindness (G12)

The cosigner receives `m`, the epoch, a session identifier and a
DK-signed request. It does not receive `rp_id`, `P`, `τ`, `cc`, the
credential ID, client data, or the final signature (Section 6.2). It
cannot tell which RP a signature is for, nor link two signatures to the
same credential. A cosigner that colludes with a relying party can still
correlate by timing; running the cosigner on the principal's own machine
removes that.

For protected vault items (18.10) the cosigner receives only blinded
points, uniformly random to it, with the epoch, a purpose and a DK-signed
request. It cannot tell which item is opened, or whether two openings are
of one item.

### 12.3 Policy enforcement

Before each signing session the cosigner MUST verify that:

- the request is signed by a DK of a device in the current quorum, per
  the highest log head it has verified (it fetches newer heads from the
  sync service and witnesses);
- the epoch is current;
- the device is under its rate limit (`cosigner-policy[1]`);
- the log is not in a duress window in which this request kind is
  refused (Section 14);
- the request does not come from the kit or a device named only in a
  pending `recover` (Section 13.4).

The cosigner MUST append a record of each session (time, requesting
device, `H(m)`) to a log the principal's devices can read, so that misuse
from a compromised device is visible (as in accountable-login systems).

### 12.4 A malicious cosigner

A cosigner that refuses service is replaced: `t` other parties re-share
without it (two devices, or a device and the kit after a recovery). A
cosigner outage stops single-device signing until then; principals who
need availability SHOULD keep two devices, or run their own cosigner as a
second, independently operated party with `t` raised accordingly. A cosigner that colludes with one compromised device
reaches `t = 2` in the default quorum; this is the residual risk the
default accepts, mitigated by running the cosigner on the principal's own
machine or in an attested enclave, or by raising `t`.

### 12.5 Application grants

An application that keeps its own keys and shares can still take its
policy from the quorum (Section 22.4). Before one of its parties releases
something to a device, the application asks Symbolon's cosigner for a
**grant**: the cosigner applies the checks of Section 12.3 and counts the
grant against a budget of its own, so that unlocking a journal and
signing for a relying party never use up each other's limit.

- **The request** is cosign request kind 9, signed by the requesting
  device's DK, or under duress by its duress sub-key, over
  `["symbolon v1 cosign app", session_id, purpose, digest, epoch,
  requester]`. `purpose` is a text of 1 to 64 printable ASCII characters
  naming the application and the use (`"hythe unlock"`, `"hythe sealed"`);
  `digest` is 32 bytes the application chose, the hash of its own request,
  opaque to Symbolon.
- **The checks** are those of Section 12.3: a device of the current
  quorum, the current epoch, a fresh session identifier, not the kit or a
  device named only in a pending `recover`. The budget is cosigner-policy
  field 4: grants per device per hour for that purpose, 30 when the field
  or the purpose is absent, and none when it is 0, which turns a purpose
  off. Signatures (field 1), evaluations (field 3) and each purpose are
  counted apart.
- **Duress.** A grant is not an authority request: during a duress window
  it is answered as a signing request is (Section 14.3), and the grant says
  whether the duress sub-key asked. An application MUST release under a
  restricted grant only what its own duress subset holds. Refusals during
  the window look like transient failures.
- **The grant** is `["symbolon v1 cosign grant", log-id, epoch,
  session_id, purpose, digest, requester, restricted, time]`, signed by the
  cosigner's DK and, in a suite-2 log, also by its LK (context
  `"symbolon v2 cosign grant"`), with `time` the cosigner's witness time.
  The application's parties verify it against the cosigner party's keys in
  a log head they verified, and check that `digest` is that of the request
  before them and that `time` falls within that request's lifetime. A
  grant is checked later, by another party, so in suite 2 it carries the
  composite signature that a cosign request does not need (Section 6.3.7).
- **Records.** The cosigner records each grant as a session (time,
  requester, `H(digest)`, purpose) in the log the devices read (Section
  12.3). Refused requests are not recorded.

The cosigner never receives the application's keys, shares or plaintext,
or learns what a grant unlocks: `digest` is all it signs.

---

## 13. Recovery

### 13.1 Paths

| Path | Who acts | Restores |
|---|---|---|
| R1 Surviving devices | `t` parties without the kit | everything, by enrollment |
| R2 Recovery kit | kit + cosigner (cosigner releases its half of the kit's material to the new device after the delay); without a cosigner, kit + one device | everything, after delay |
| R3 Guardians | guardian approvals + guardian shares (opt-in) | everything if guardian shares reach `t`; otherwise authority over the log only |

No path lets a single party recover. No relying party is involved:
because passkeys are threshold keys, recovering the quorum recovers every
credential.

### 13.2 R2: Recovery kit

The kit holds static keys only (Section 10.6): a recovery signing key
whose digest (SHA-256 of its SEC1 encoding) is in the log's field 6, and
an HPKE key. Both derive from a 32-byte kit seed, the only secret printed
or stored on the token: the signing scalar is
`HKDF(seed, nil, "symbolon v1 kit sign", 48) mod (n - 1) + 1`, the HPKE key
pair `DeriveKeyPair(HKDF(seed, nil, "symbolon v1 kit hpke", 32))`. The chain
code and vault recovery key are sealed under `k_K` with AES-256-GCM (nonce
`HKDF(k_K, nil, "symbolon v1 kit nonce" || epoch, 12)`, aad
`["symbolon v1 kit secrets", log-id, epoch]`).

**The sheet and its passphrase.** What the principal writes down, the
kit's *sheet*, is either the seed itself (32 bytes, *plain*: every kit
made before agent 0.14, and kits made without a passphrase) or the seed
sealed under a passphrase (68 bytes, *protected*):

| Bytes | Field |
|---|---|
| 0 | version, 1 |
| 1 | `log2` of Argon2id's memory in KiB (18: 256 MiB) |
| 2 | Argon2id passes `t` (3) |
| 3 | Argon2id lanes `p` (1) |
| 4..20 | salt, 16 random bytes |
| 20..68 | AES-256-GCM of the seed (32 bytes and the tag) |

The key and nonce are `Argon2id(passphrase as UTF-8, salt, m, t, p)`, 44
bytes: the key the first 32, the nonce the last 12 (both new with every
sheet); the AAD is `"symbolon v1 kit passphrase"` followed by bytes 0..20,
so a sheet whose parameters or salt were changed does not open. A reader
accepts parameters from 8 KiB to 1 GiB, 1 to 10 passes and one lane,
refusing others before any work. The sheet is written as hex (the
interface shows groups of four; spaces and dashes are ignored) and in a
`symbolon://recover` link. A plain sheet is 64 hex digits, a protected one
136, starting `01`.

Without the passphrase a protected sheet is a GCM ciphertext under a key
nobody holds: it reveals nothing of the seed, and each guess at the
passphrase costs one Argon2id at the sheet's parameters. A wrong
passphrase is refused before anything is derived, fetched or signed; the
refusal is the only answer. A forgotten passphrase makes the kit useless,
and nothing can reset it: the interface says so, calmly, when it offers
one. The passphrase guards against a sheet that is found, copied or
photographed; it does not change who may recover or the delay and veto.

Every kit is offered a passphrase where it is made: at the inception
(`device init`: after the PIN, the passphrase and the same again on
standard input, an empty line for none), for the new kit a recovery makes
(`device recover`) and for a replacement (below). Using a kit (`device
recover`, `device recover-finish`) reads its passphrase only when the sheet
is protected.

**Replacing the kit.** A kit that was lost, or that someone else may have
seen or photographed, is replaced, and so is a plain kit that should have
a passphrase: sealing the same seed again would leave every copy of the old
sheet working. `device kit renew DIR` (standard input: the PIN, then the
new kit's passphrase twice, an empty line for none; the interface offers it
for a lost or seen kit and for a kit without a passphrase, and `device kit
status` points at it) does, from a device of the quorum:

1. makes a fresh kit seed and prints the new sheet (shown once);
2. appends `rotate-recovery` whose field 6 is the new kit's digest, which is
   also its party id (SHA-256 of its recovery key, Section 20.2.1), signed by
   this device. Like every authority event (Section 8.2) it takes effect at
   once with `policy[1]` device signatures, otherwise after the recovery
   delay, during which every device is notified and may veto it. A device
   signs alone, so the replacement is immediate while the quorum has one
   device and `policy[1]` is 1 (the inception's), and delayed and vetoable
   with two devices or more, whatever `policy[1]` says (the floor of
   Section 8.2 applies to the quorum in force). Until it is in
   force the old kit is the quorum's and recovers as before; a vetoed
   replacement never takes effect and its kit never works;
3. once it is in force (running `device kit renew DIR` again after the
   delay), re-shares (Section 11.3) to the quorum's parties with the new kit
   in the old kit's place: this device and the cosigner deal, every other
   device of the quorum takes part (`device join DIR KEYS`, the keys this
   device prints), and the new kit's material is computed, split and wrapped
   as at every re-share (Section 10.6), replacing the old kit's at the sync
   service. Its digest is already field 6. A re-share may bring in a kit
   party that is neither a party nor proposed only so: a `kit` party whose
   id is in field 6 as set by the `rotate-recovery` in force (none after a
   later `recover`), in place of the old kit, which does not stay beside it;
   the log refuses any other, and the cosigner deals only to that plan.

From the moment the `rotate-recovery` is in force the old kit's recovery
key is no longer in field 6, but the new kit has no material until the
re-share of step 3. Until that re-share lands the old kit, still the
quorum's `kit` party (not removed), remains authorized: a `recover`
revealing the key whose digest is the id of the quorum's kit party is
valid while a `rotate-recovery` naming another kit is in force (R4-5).
Otherwise neither kit could recover in that window, and losing the one
device that holds the new kit's public keys would lose the identity; the
agent therefore tells the principal to keep the old sheet and to run
step 3 promptly. Once the re-share has put the new kit in the old one's
place, a `recover` revealing the old kit's key is invalid, so no witness
co-signs it, no relay sequences it and the cosigner releases nothing to
it. After the re-share the old kit's material belongs to a dead
epoch, which the parties delete (Section 11.3), and the cosigner's half it
releases at a later recovery is the new kit's. Every sheet of the old kit,
plain or protected, is then useless. Between steps 2 and 3 the new kit's
public keys wait on the device (`DIR/kit-next`); the replacement needs a
cosigner (without one the kit and any device can sign, Section 10.6, and the
reference agent has no re-share without a cosigner).

The parameters are those of Section 6.1, unreduced: a sheet is sealed
once, when the kit is made, and opened once, at a recovery, so the cost
falls where it is rare. The reference agent seals or opens one in about
12 seconds on a 2026 laptop core (about one second per 64 MiB pass) and
several times that on a phone.

To recover, a new device:

1. reads the kit (printed words, QR, or hardware token; for a protected
   sheet, with its passphrase) and fetches the
   kit's wrapped current-epoch material from the sync service;
2. appends `recover(path 1, new parties, revealed kit key)`, signed by the
   kit key, and submits it to the witnesses;
3. waits the policy's delay (at least 24 hours, RECOMMENDED 72, measured
   by witness time) with every surviving device notified and able to veto;
4. after the delay, receives the cosigner's half (Section 10.6), assembles
   the kit's share, and re-shares with the cosigner to the new quorum. The
   recovery key is spent; the new device prints a new kit, and its field-6
   digest replaces the old one.

### 13.3 R3: Guardians

A `recover` by path 2 carries COSE_Sign1 (ES256) approvals from
`policy[4]` distinct guardians named in `policy[3]`, each by a device of
that guardian's own verified log head. An approval's payload is
`["symbolon v1 guardian approval", H(p)]`, where `p` is the event payload
with its guardian-approvals list empty; `p` binds the log id, sequence and
predecessor, so an approval cannot be replayed into another log or
another position. A guardian's agent MUST show the requester's attestation summary and
require out-of-band confirmation with the principal before approving.
Guardians that are also parties contribute their shares to the re-share
after the delay.

### 13.4 Delay and veto (G10)

Every `recover` (and every delayed event, Section 8.2) takes effect only
after the delay, measured by witness time, without a valid `veto`.

- **Notification.** The sync service relays the event; in addition, every
  device MUST poll at least two of the policy's witnesses directly, not
  through the sync service, at an interval no longer than a quarter of the
  delay, so a sync service that suppresses the event cannot hide it (A-05).
  Guardians are notified through their own agents. Every view a device
  takes of the log (`device status`, `device pending`, `device veto`, and
  every operation that verifies the log) asks every witness of the policy
  how far it co-signed the log (`POST /head`, Section 20.3). When one is
  past the log the relay serves, the device takes the events a majority
  co-signed from the witnesses themselves (`POST /event`), verifies the
  log with them, keeps them with its copy of the log and gives them to the
  relay; if the relay still does not serve them it reports an alarm
  (`device status`: "hidden N"; ALARM on standard error) (R5-1). So a
  relay working with whoever holds the kit cannot keep a pending
  `recover` from the devices: `device pending` lists it and `device veto`
  vetoes it. The cosigner does the same once a minute, and alerts the
  person through their duress-alert channels (Section 14.4) when the relay
  hides witnessed events.
- **Witness time.** "Now", for every delay, is the median of the times a
  majority of the policy's witnesses sign for a fresh nonce (`["symbolon
  v1 witness time", nonce, time]`), never a party's local clock, so a
  tampered clock on the cosigner's host cannot shorten a delay.
- **Release.** The cosigner MUST NOT release its half of the kit's
  material, or take part in any session with the recovering device, until
  the event carries co-signatures from a majority of the policy's witnesses
  whose witness time is at least the delay in the past.
- **Fresh head.** The relay could serve the log cut before a veto. Before
  it releases the kit's half or deals in a re-share, the cosigner asks
  every witness of the policy, for one fresh nonce, how far it co-signed
  the log (`POST /head`, Section 20.3), and proceeds only if a majority of
  them answer, every answer verifies, none reports a sequence past the
  head it acts on, and none reports another digest at that head. A veto
  co-signed by a majority cannot then be hidden from it while a majority
  answers. The check fails closed: with fewer than a majority answering,
  or with a witness that co-signed past the head an event that never
  reached a majority (an abandoned or contested publish), the cosigner
  refuses until the log's next event takes that sequence.
- **Veto.** A veto is signed by the DK of a device in the quorum preceding
  the event, which requires that device to be unlocked (Section 9.1). A
  thief with a locked device therefore cannot veto. A veto carries
  advisory time 0, so every device's veto of one event at one sequence is
  the same event. The witnesses co-sign a veto of a pending `recover` (or
  of the kit's escape `set-policy`, Section 20.3) without the sequencing
  relay's claim. A device makes and publishes its veto from the log it
  verified itself (its kept copy, the relay's events and what the
  witnesses co-signed past them, above), never from the relay's answer to
  `GET /log`, so a relay that serves a short log, an error or a fork
  cannot keep the veto from the witnesses; once a majority co-signed it,
  it is the log's next event whether or not the relay stores it (R5-1).
  The device also leaves its signed veto in the cosigner's mailbox
  (`WVeto`), and the cosigner takes a veto that some witness co-signed at
  the log's next sequence without a majority from that witness
  (`POST /event`), which does not go through the relay. The cosigner
  keeps a veto that is valid, at witness time when it arrives, as the
  next event of the log it verified (held against the witnesses as a
  device's), and publishes it as a device does, from that log: with the
  relay's claim if it gives one, else to the witnesses without one, then
  to the relay, and again at each of its turns while the veto can still
  land (no other event at its sequence, its target still pending). A veto
  a device sent only to the cosigner thus becomes an ordinary veto in the
  log, which the contest rule counts (R4-2). The cosigner refuses the
  release while it keeps a veto of that recovery, until a majority of the
  witnesses co-signed another event at the veto's sequence (the log it
  verified holds one there): not merely until the recovery's delay has
  run, which a relay working with the kit could reach by keeping the veto
  from the witnesses (R5-1). A held veto that could not land before the
  delay ran (it reached the cosigner in its last moments) blocks until
  the log's next event takes its sequence: the recovered device's next
  event does. A relay that refuses to claim or to store a veto that the
  witnesses co-signed has nothing released: their heads are past the log
  it serves (R2W-5, R3P-3).
- **A recovery ends what is pending (R5-2).** When a `recover` whose
  witness time is at or after the release cutover of Section 8.2 takes
  effect, every other event still pending is dropped: it never takes
  effect, and a later `veto` or `confirm` of it is refused (it is not
  pending); so do the vetoed events still held against their signers'
  cap of open delayed events (Section 8.2). Those events were authorized
  by the quorum the recovery replaces, and their veto window was that
  quorum's: the recovered devices are not parties until the recovery
  applies, and the kit cannot veto.
  Kept, a `rotate-recovery` to a thief's kit, or a `set-policy` to a
  thief's relay, filed with a stolen device seconds after the owner's kit
  `recover`, landed seconds after the recovery, and the owner's new device
  had only that gap to veto it. While such a `recover` is pending, pending
  events apply in the order their delays run out (the lowest sequence
  first among equal times), so an event whose delay ran out before the
  recovery's still takes effect before it, whatever else the log holds
  in between. Logs whose `recover` was witnessed before the cutover verify
  as before.
- **One at a time.** A `recover` filed while another `recover` is pending
  is invalid. Otherwise whoever holds the kit could take every next
  sequence with another `recover` as soon as the last was witnessed, and
  no veto would ever be witnessed.
- **Contest.** A veto pauses a recovery; it does not end the right to
  recover, since otherwise anyone holding one unlocked device could block
  the owner forever (A-04). A recovery vetoed twice is *contested*: with
  guardians, a guardian threshold decides; without guardians, it may be
  filed again with four times the delay, and a veto of that filing needs
  the signatures of two devices. A principal who still has two devices
  keeps a veto; a thief with one device does not keep one forever.
- **Undecidable contests.** One device against the kit, with no guardians,
  cannot be decided cryptographically: each side holds a genuine factor.
  The rule above resolves it for the kit after four times the delay, so a
  principal left with one device whose kit is stolen loses the contest
  (A-20). Setup MUST therefore recommend guardians or a second device,
  and SHOULD recommend a kit passphrase in every configuration.

---

## 14. Duress

### 14.1 Goal

A coercer present for a bounded time can make the principal unlock and
act. Symbolon cannot prevent what is done in that time with the
credentials shown; it prevents the coercer from turning it into durable
control (G11), and records it.

### 14.2 The duress profile

Unlocking with the duress PIN:

1. opens a **real subset** of the principal's credentials and vault items,
   chosen in advance by the principal. Because the subset is genuine data,
   not generated decoys, it is not open to the distinguishing attacks
   published against decoy ("honey") vaults;
2. signals duress to the cosigner only: its signing requests are signed
   by the duress DK sub-key, which the cosigner recognizes and no one else
   can tell from the DK. Nothing is written to the identity log or the
   sync service that would differ from a normal unlock, because a visible
   duress record could be seen by the coercer and endanger the principal
   (A-05). Its envelopes carry the device's party id but are sealed
   (HPKE mode_auth) with the duress profile's own transport key (Section
   9.2), which the cosigner tries after the device's: the relay sees the
   same sender, recipient and sizes. The cosigner answers every request
   under the key it came under (the signing session's rounds, a refusal,
   alert settings), so the duress profile reads its answers and the real
   profile's key is never needed. Under a duress transport key the
   cosigner takes only signing sessions, beacons, alert-setting requests
   and end-duress messages, never a duress-key registration (which it
   takes under the device's own key only), a kit release, an event
   signature or a re-share;
3. otherwise behaves like a normal unlock, with identical timing,
   interface and network pattern.

**Changes to the device under the duress PIN.** Adding or removing a
security key (9.4) and changing the PIN (`device pin`) work under the
duress PIN as under the real one, on the duress profile: they print the
same, and what they change lasts, for the duress profile only.

- A PIN change re-seals the duress profile (its header, and in the
  unprotected and Keystore profiles its blob) under the new PIN's unlock
  key; in TPM mode it gives the duress unlock key the new authValue and
  moves it to a free handle, as a real change does with the real one's
  (Section 9.1). From then on the
  new PIN is the duress PIN everywhere and the old one opens nothing. The
  real profile, its PIN, its file and the DK are not touched.
- A key added goes into the duress profile's list with the duress
  profile's W sealed under it, so the next duress unlock asks for it, and
  its touch opens the duress profile only (it never gives the real
  profile's W). A key removed leaves the duress list (its last one puts W
  back: the duress PIN alone opens it again), and is not asked for under
  the duress PIN; the real profile still asks for its own keys. `key list
  --pin` under each PIN shows that profile's list. Both lists have one
  limit, whatever else a list carries (at most 8 keys, and their entries
  within the list's size less a fixed reserve for its other lines), so
  whether a key fits says nothing about the PIN; a real add whose copy
  does not fit the duress list (filled under the duress PIN) is still
  made, and the duress list kept as it was.
- The fill policy (`key fills`, Section 22.7 item 2) each profile shows
  is kept in its own list, and `key list --pin` reports it ("fills
  keys|any"); the app shows that, never the device's `fill-policy` file.
  Under the real PIN a change goes into the file (which every fill on
  the real profile obeys when the list has none), the real list and the
  duress list. Under the duress PIN it goes into the duress list alone,
  so it shows and acts there as made, and the file is written back byte
  for byte when it exists and never made when it does not. Either way both
  profile files are written as for a key change.
- The real PIN is never told apart. Under the real PIN a new PIN that
  opens the duress profile is refused with "this PIN cannot be used;
  choose another", which does not name it. Under the duress PIN, a new PIN
  that opens the real profile cannot be refused without telling it, nor
  taken (it would open two profiles): the change is acted (the same work,
  both profile files written as a change writes them, in TPM mode its
  unlock key moved with its authValue as it was, and "PIN changed"), and
  the duress PIN stays what it was. On a TPM device with its unlock order
  (Section 9.1) the real PIN names the other unlock key, so there it is
  refused as every PIN that names the other key is, under either PIN,
  which tells nothing; the act is for the other profiles.
- The files have one shape: two profile files of one size, no other key
  file, with or without a duress PIN, keys or changes. The configuration
  holds the same fields whichever profile is real, and a PIN change under
  either PIN moves one unlock-key handle.
- The writes have one pattern (Section 9.4, update slot): every key or
  PIN change, under either PIN and with or without a duress PIN, writes
  `profile_a` then `profile_b`, each whole (a new file, synced, renamed,
  the directory synced), of the same size; in one of them every part
  changes, in the other only the outer layer (sealed afresh, under a key
  both profiles hold) and the update slot, an HPKE ciphertext of one size
  whether it carries a list (a real change) or nothing (a duress change).
  A copy of the files before and after a change made under the duress PIN
  therefore looks like one made under the real PIN, and the real profile
  still opens exactly as it did (the duress profile can seal again only
  the real file's outer layer, over the real `wblob` it cannot open, and
  write its slot, which the real profile does not read). The real
  profile's enrolment and recovery writes have the same pattern. Nothing
  else is written: no trace of the writes is kept.
- The work has one pattern: at every unlock each profile opens its own
  update slot and reads it as a list (the real one then keeps its own),
  and every change opens the other file's list and slot (under the
  duress PIN, which has no key for them, with random keys), so an unlock
  or a change takes as long under either PIN.
- A vault read under the duress PIN that writes the real copy back
  (Section 14.2 item 3, `vault.cache`, `vault.tag`) writes it as a real
  read does: a new file, renamed over the old one, so a read cut short
  never leaves the real copy half written.

Residual risk: which file was written whole says which profile made a
change; within one before-and-after pair that is the coercer's own (or,
on a device without a duress PIN, the only) profile, but copies taken
over a period in which the coercer changed nothing can show the other
file written whole, which happens only on a device with a live second
profile (a device without a duress PIN rewrites its random file's slot
alone). The security update writes both files whole, with both PINs
given (Section 9.4, Moving to format 3); it is refused under the
duress PIN (Section 14.3). Under the duress PIN the
duress profile can read its own slot, so a real key change it has not
yet taken in is visible to whoever holds the duress PIN, as the key it
asks for is. A new duress PIN equal to the real one is acted, so the old
duress PIN still opens the duress profile. On a device made before format
3 (Section 9.4), until `device security-update`, every change (a key or
PIN change, the fill policy, an enrolment, a recovery) is refused as
needing the update, before any PIN is tried, under either PIN alike;
before format 2 the key list is also in the clear and the unlock keys'
handles show which is real, until the update moves both to a random pair
of handles (Section 9.2, step 4).

### 14.3 Containment

From the first duress request until the cosigner receives an end-duress
message signed by `policy[1]` devices other than the duress device, or
`policy[6]` elapses:

- the cosigner refuses re-shares, enrollments, recovery, kit sessions and
  policy changes requested from any device, and the other devices refuse to
  co-sign them;
- signing for credentials outside the subset is impossible, not merely
  refused: the duress profile holds the subset's tweaks but not the chain
  code (Section 9.2);
- the principal's chosen contacts are alerted (Section 14.4).
- the duress profile cannot change what the cosigner knows it by: the
  cosigner takes a duress-key registration only under the device's own
  transport key, which the duress profile does not hold (Section 9.2).

Refusals during duress MUST look like ordinary transient failures (the
same errors and timing as an unreachable cosigner), so the coercer cannot
tell a refusal from a network fault. This cannot be made perfect: a
coercer who demands a new device enrollment and watches it fail
repeatedly may infer duress.

Without a cosigner, containment is enforced by the other devices alone:
they refuse to co-sign authority events with the duress device's sub-key
(which they learn at setup), and the duress profile still cannot sign
outside the subset.

An end-duress message names the window (its start time) and carries
signatures over `["symbolon v1 end-duress", log_id, started_at]` from
`min(policy[1], other devices)` devices other than the duress device
(`policy[1]` raised to the floor of Section 8.2 for the quorum in force), at
least one: an identity with two devices ends a window from the second
alone. The agent sends it as `device duress end DIR` (the app's "I'm
safe" button), from any device but the one that opened the window.

After a duress window ends, the principal SHOULD run `device pq rotate`
(Section 6.3.8.4): whoever held the duress PIN may have copied the duress
subset's post-quantum roots (6.3.8.5).

### 14.4 Duress alerts

A duress unlock alerts people the principal chose, through their Symbolon
Home box (the cosigner), never from the phone under duress.

**The unlock beacon.** After every unlock, under either PIN, the app sends
the cosigner one beacon: `{session_id, log_id, epoch, time, location,
requester, sig}` in the usual envelope, as cosign request kind 7 (the
signature is over the request bytes of Section 13 with
`m = SHA-256("symbolon v1 beacon" || log_id || be64(time) || location)`).
The real profile signs it with the DK, the duress profile with the duress
sub-key: the same size, the same timing, and no answer is awaited. The
location is 32 bytes (latitude, longitude in 1e-7 degrees, accuracy in
meters, age in seconds, each a big-endian signed 64-bit integer; zeros
when there is none), the phone's last known location: no new fix is
asked for, so no location indicator shows.

The cosigner drops a DK-signed beacon at once, location included. A beacon
signed by a duress sub-key opens the duress window (as a duress signing
request does) and queues an alert; a second one within the window queues
nothing. A beacon more than ten minutes from the cosigner's time, or with
a session identifier already seen, is ignored. When the window runs out,
or an end-duress message ends it, an "ended" alert is queued.

**The contacts.** Kept by the cosigner (`cos/alerts.cbor`), read and
replaced with an alert-settings message (request kind 8) signed by a DK
of the quorum. A duress sub-key's signature is refused, so the duress
profile sees no contacts and cannot change them; a change while a window
is open is refused too, so a coercer cannot switch alerts off. Each
contact has a name and any of: an ntfy notification (the box makes a
random topic per contact), an email address, a phone number for text
messages, a household member's name on the same box, and a Threnody
fingerprint.

**Sending.** Queued alerts are files in `cos/alerts/`, tried on every
channel each turn of the cosigner until each channel takes it, given up
after a day. The box's settings (`home alerts BOX set KEY VALUE`, in
`BOX/alerts.conf`) say how:

| Channel | Settings | How |
|---|---|---|
| ntfy | `ntfy_url`, `ntfy_token` | HTTPS POST to the topic, priority urgent |
| Email | `smtp_host`, `smtp_port` (465), `smtp_user`, `smtp_pass`, `smtp_from` | SMTP over TLS: EHLO, AUTH PLAIN, MAIL, RCPT, DATA |
| Text message | `sms_url`, `sms_auth`, `sms_body` (`{to}`, `{text}`), `sms_type` (`form` or `json`) | HTTPS POST to a gateway |
| Threnody | `threnody` (the binary) | `threnody ctl /to FP`, then the text |
| Household | none | sealed to the member's devices' alert keys (below) |

`ca` names a PEM file of trust anchors for the HTTPS and SMTP servers
(the system's by default); `tz` and `tz_minutes` the time zone the alert
is written in.

**Household members.** A device registers an alert key with its own
cosigner (`device alerts register DIR`): 32 random bytes kept in
`DIR/alert-key` without the PIN, so a background job can read alerts;
the cosigner keeps the HPKE public keys of at most eight devices. An
alert for a household member is left in their cosigner's inbox on the
box; their cosigner seals it with HPKE (the envelope suite, mode auth
from the cosigner's key, info "symbolon v1 duress alert"), one line per
alert key, to the relay blob `alrt-<log id>-<time>-<8 hex>`, signed with
the cosigner's party key (Section 20.2). Their devices read it with
`device alerts inbox DIR` (no PIN): the Android app every 15 minutes and
at every start, as a notification; elsewhere when the app opens. A device
shows an alert only when the cosigner of its log (from the verified log)
signed it, and removes an alert it has read a day after it was made, so
the person's other devices read it first and the relay's limit of 64
waiting alerts per log does not fill.

**The message.** "DURESS: NAME unlocked Symbolon with the duress PIN at
TIME. Last known location: LAT, LON (within ACC m, AGE old): an
OpenStreetMap link", or "Location unknown"; then "NAME's duress alert
ended at TIME (the duress window ran out / ended from another of their
devices)".

The alert can be seen by a coercer near a contact, and a contact's
response may be seen by the coercer; the principal chooses who is told.

### 14.5 Limits

A coercer who knows Symbolon's design may demand the real PIN. The design
offers no deniability about whether a duress PIN exists beyond Section
9.2's indistinguishability of the sealed blobs. Duress mode MUST be
opt-in, and setup MUST explain that it may be detected and that detection
can escalate danger; the principal decides. The legal status of duress
mechanisms varies by jurisdiction and has not been researched for this
draft.

---

## 15. Continuity proofs (OPTIONAL, relying-party opt-in)

Threshold credentials need no RP change for revocation. Continuity
proofs are for RPs that want more: proof, at login, that the signing
principal's quorum is current and not in a duress window, without learning
anything that links logins across RPs.

1. Each device obtains continuity tokens from an issuer (the cosigner, or
   a federation of witnesses) with Privacy Pass issuance (RFC 9578, type 2,
   blind RSA). The issuer issues only to a device whose DK is in the current
   quorum of a log it has verified. Issuance MUST NOT depend on duress
   state: a token that stopped during duress would reveal it to a coercer
   watching a login (A-05).
2. Tokens expire within an epoch of at most 15 minutes.
3. At login, the agent redeems one token with challenge
   `H("symbolon continuity" || clientDataHash)`, carried in a WebAuthn
   client extension `symbolonContinuity` or an HTTP header.
4. The RP verifies the token against the issuer's public key.
5. The issuer MUST use one public key per epoch for all principals and
   publish it in a transparency log; agents MUST check that the key they
   are issued under is the logged one, since a per-principal key would
   deanonymize every redemption (A-18).

The anonymity set is all principals served by the issuer. An RP that
refuses logins without a token gives the principal's revocations and
duress windows effect even for Bound credentials.

---

## 16. Session binding

- Browser sessions: Device Bound Session Credentials where the browser
  implements them.
- Tokens the agent obtains for applications and tools: DPoP (RFC 9449)
  with a per-RP hardware key; the application receives proofs, never the
  key.
- SSH and code-signing keys: Threshold or Bound profile, used through the
  agent's SSH-agent endpoint; never written to disk in the clear.

### 16.1 SSH agent

`symbolon ssh-agent DIR` serves the SSH agent protocol
(draft-ietf-sshm-ssh-agent) on a Unix socket, by default
`$XDG_RUNTIME_DIR/symbolon/ssh-agent.sock`. The runtime makes the socket
0600 in a 0700 directory owned by the principal, refuses another user's
connections by `SO_PEERCRED`, and opens it close-on-exec (Resid
`resid_unix_*`). The principal points `SSH_AUTH_SOCK` at the socket.

**Keys.** Two kinds, both kept as `ssh` items in the vault:

- *Threshold* (`device ssh new`): an `ecdsa-sha2-nistp256` key made by
  the quorum like a passkey (Section 10), under the relying-party label
  `ssh:NAME`. No party holds the private key. Each signature is a
  threshold signature with the cosigner over SHA-256 of the data, so
  revoking a device (Section 11) revokes its part of every SSH key, with
  no change at any server.
- *Imported* (`device ssh import`): an existing OpenSSH private key
  (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, or RSA of
  2048 to 4096 bits signing `rsa-sha2-256`/`rsa-sha2-512`; a request for a
  SHA-1 `ssh-rsa` signature is refused), unencrypted or protected by a
  passphrase (bcrypt-pbkdf with
  aes128/192/256-ctr, ssh-keygen's default; bcrypt is not constant time,
  and runs once, at import). Its private part is sealed in the vault like
  any secret field and is opened only inside the process that signs
  (`device ssh sign`), as `Secret` bytes. The file is not removed; the
  principal is told to delete it. RSA signing is constant time in the
  private key (Resid `lib/rsasign.resid`: CRT without a secret division, a
  Montgomery ladder, the signature checked with the public key before it
  is released).

The public keys, with their names, are also written to `DIR/ssh-keys`, so
`REQUEST_IDENTITIES` is answered without the PIN. `device ssh refresh`
(PIN) rebuilds that list, and those of 16.1.2, from the vault's `ssh`
items, for a key made on another device.

A server lets a key in once the key's line is in the user's
`~/.ssh/authorized_keys` there, once per server and key. Symbolon's
certificate authority (16.1.2) needs one setup per server for every key.
Either way the keys and the authority are the quorum's, so one setup
covers every device of the identity.

**Signing.** A `SIGN_REQUEST` opens the consent window (the app run with
`--ssh-consent REQUEST`) for each signature. The window shows:

- the key's name;
- the program asking: the executable and command line of the peer
  process, from `SO_PEERCRED` and `/proc`;
- what is being signed. The data is parsed as an SSH user-authentication
  request (the user name and the key algorithm), or as an `SSHSIG`
  signature with its namespace (`git` for commits and tags, `file`, ...),
  or else marked unrecognized;
- the server, when the client bound the session with
  `session-bind@openssh.com`. The agent checks the host key's signature
  over the session identifier before it shows the host key's fingerprint
  and the names `~/.ssh/known_hosts` gives it (hashed entries are matched
  against the host names in the caller's command line). A
  user-authentication request whose session identifier, or whose server
  host key (`publickey-hostbound-v00@openssh.com`), differs from the bound
  session's is refused. A forwarded agent request is marked and warned
  about. As in OpenSSH's agent, a connection binds again only along a
  forwarding chain: a bind after a non-forwarding one is refused, the
  forwarding mark stays once any hop forwarded, the first host is the one
  shown and requests are checked against the latest hop.

The window takes the PIN and runs `symbolon device ssh sign`, which opens
the item and signs. Only the signature, which is public, goes back to the
agent, on a per-request Unix socket that requires the request's one-time
token; the agent checks the signature against the key before the client
gets it. Each signature takes the PIN. The agent refuses `ADD_IDENTITY`, `REMOVE_IDENTITY`, `LOCK` and the smartcard
messages: keys are managed in Symbolon, not added through `ssh-add`.
Connections are served one at a time, each with a 30-second idle limit
outside a pending consent.

#### 16.1.1 The agent for other apps on Android

On Android there are no Unix-socket agents between apps. Symbolon serves
the same protocol to apps it lists by signing certificate
(`res/values/ssh_agent_callers.xml`; Pylon's release certificates) over
Binder: an exported `SshAgentService`, action
`dev.symbolon.action.SSH_AGENT`, behind the permission
`dev.symbolon.permission.SSH_SIGN` (`signature|knownSigner` with the same
list, so on Android 12+ other apps cannot bind at all). Every call checks
the caller again: the calling uid's package must have a single signer
whose SHA-256 is listed; the agent then names it to the principal as its
label and package.

Each (calling app, connection number) gets its own
`symbolon ssh-agent-stdio DIR RUNDIR PEER` process, which serves the
agent protocol on its standard input and output with the rules above
(binds, refusals, the PIN on every signature); `PEER` is the verified
caller. A consent request is announced on standard error as
`consent PATH`, the request file, which carries `peer`.

| Transaction (`dev.symbolon.ISshAgent`) | Data | Reply |
|---|---|---|
| `CALL` (`FIRST_CALL_TRANSACTION`) | `long` conn, `byte[]` request | `int 0`, `byte[]` reply; or `int 1`, `PendingIntent`; or `int -1` |
| `WAIT` (`+1`) | conn | `int 0`, `byte[]` reply (up to 6 minutes); or `int -1` |
| `CLOSE` (`+2`) | conn | nothing |

A background service may not start an activity, and should not: a
signature's `CALL` returns an immutable, one-shot `PendingIntent` for
`SshConsentActivity`, which the calling app, in front because the
principal is using it, starts before it `WAIT`s. The activity is not
exported, sets `FLAG_SECURE` and hides overlay windows
(`setHideOverlayWindows`), and refuses a request file whose `peer`
differs from the one the service verified. With no `known_hosts` on the
phone, it shows the server's host key fingerprint and leaves the
server's identity to the calling app's own host trust. Connections idle
for 30 seconds outside a pending consent end.

#### 16.1.2 The certificate authority

`device ssh ca-new DIR NAME` makes an SSH certificate authority: an
`ecdsa-sha2-nistp256` key made by the quorum like a threshold key, under
the relying-party label `ssh-ca:NAME`, kept as an `ssh` item with role
`ca`. Its public line goes to `DIR/ssh-cas` (`device ssh cas`), not to
`DIR/ssh-keys`: the agent never offers it, and `device ssh sign` refuses
it, so it signs nothing but the certificates below. A key and an
authority cannot share a name.

**Certificates.** `device ssh certify DIR KEY CA --principal USER ...
[--days N]` issues an OpenSSH user certificate (PROTOCOL.certkeys) for
the vault key KEY: `ecdsa-sha2-nistp256-cert-v01@openssh.com`,
`ecdsa-sha2-nistp384-cert-v01@openssh.com`,
`ssh-ed25519-cert-v01@openssh.com` or `ssh-rsa-cert-v01@openssh.com` by
the key's type. It has a random 32-byte nonce and a random serial, type
1 (user), key id `symbolon:KEY`, the principals (user names on the
servers, 1 to 32 of them, each letters, digits and `. _ - @ +`), valid
from five minutes before it is made (clocks differ) for N days (30 by
default, at most 366), no critical options, and exactly the extensions
`permit-port-forwarding` and `permit-pty` (no agent or X11 forwarding,
no `~/.ssh/rc`). The quorum signs SHA-256 of everything up to the
signature with the authority's key, a threshold signature like any
other; the certificate is parsed back and its signature checked before it
is kept. It goes to `DIR/ssh-certs` (`device ssh certs`: key, authority,
days, principals, validity and the certificate's line), and into the
key's item with what renews it (`cert_ca`, `cert_principals`,
`cert_days`, `cert`), which carries it to the other devices. A key has one
certificate; certifying again replaces it.

**The agent.** For each key with a certificate valid by the clock, the
identities answer offers the certificate first (comment
`NAME (certificate)`) and then the key, as OpenSSH's agent does; an
expired or not yet valid certificate is not offered. A sign request
naming the certificate is signed by the certified key, with every rule
of 16.1: the signed user authentication must name the certificate, the
session binding applies, the consent window opens and takes the PIN. A
client that loaded the certificate from a file asks for the signature
with the key itself while the authentication names the certificate
(OpenSSH does); that is accepted only for the key's current certificate,
and any other certificate is "another key" and refused. The window shows
that a certificate is used: its authority, its principals and its end.

**Renewal.** After a signature the principal approved, `device ssh sign`
checks the key's certificate as the vault holds it. With less than a
third of its lifetime left, or expired, it is renewed in the same run,
with the same unlocked profiles: a second threshold signature, by the
authority, with the authority, principals and days the vault remembers.
The settings come from the sealed item, not from `DIR/ssh-certs`, which
any program of the principal's can write, so a renewal never names
anything the principal did not certify. The signature is printed first:
the window sends it at once and stays open until the renewal ends. A
failed renewal is reported and changes nothing else. A certificate not
yet due that another device renewed is copied from the vault to
`DIR/ssh-certs`. `device ssh renew DIR KEY` renews by hand.

Deleting an authority (`device ssh delete`) drops the certificates it
issued from this device's list; neither a signature nor `device ssh
refresh` lists or renews them again. Servers that trust it accept those
until they expire; its line is to be removed from them.

**Server setup**, once per server:

- *One user, no root*: in the user's `~/.ssh/authorized_keys`, the line
  `cert-authority,principals="USER" CA-LINE`. Pylon writes it from a
  device that can already log in: `pylon authorize --ca USER@HOST
  'CA-LINE'` (and `pylon authorize USER@HOST 'KEY-LINE'` for one key);
  it appends to the file without changing what is there and fixes its
  permissions.
- *The whole server, as root*: the authority's line in
  `/etc/ssh/symbolon_user_ca.pub`, `TrustedUserCAKeys
  /etc/ssh/symbolon_user_ca.pub` in `/etc/ssh/sshd_config` (above any
  `Match` block), then `sshd -t` and a reload of sshd. Each user logs in
  with a certificate that names their user name.

The app's SSH page shows both, with each line and command ready to copy.

---

## 17. Attribute presentation and verifier-constrained release

### 17.1 Holding

Attribute credentials (SD-JWT VC, ISO mdoc, BBS) are vault items.

### 17.2 Presentation

The agent shows the verifier's authenticated identity, the attributes
requested and those it will reveal; reveals only what the principal
approves, preferring predicates; and binds the presentation to the
verifier's nonce and audience.

### 17.3 Unlinkability

BBS: a fresh proof per presentation (MUST). SD-JWT and mdoc: single-use
credentials from batches, never presented twice (SHOULD); the interface
MUST say when a presentation is linkable.

### 17.4 Verifier-constrained release

The principal MAY attach a **handling policy** to an attribute or vault
item: the capability set any code that receives it may hold. For such
items the agent releases only to a verifier that presents:

1. attestation evidence from a trusted execution environment, bound to
   the TLS channel the presentation will use;
2. a signed provenance record for the measured binary, naming its source,
   compiler and runtime, and the **capability set of the receiving entry
   point as checked by the compiler** (Resid's `@requires` closure:
   families and modes);
3. a compiler identity the agent's policy trusts (for Resid, a compiler
   reproduced by diverse double-compiling).

The agent verifies the evidence, that the measurement matches the record,
that the record is signed by a trusted builder, and that the capability
set is within the policy (for example: no `filesystem` write, no `network`
beyond the reply). Only then does it release.

The capability set MUST be that of the **whole program** the measurement
covers, not of one entry point: data received by one function can reach
any other through shared state (A-13). The record MUST also list the
program's declassification points, and the received value MUST be typed
secret in the receiving code, so the flows out of it are the listed ones.
This profile is experimental: until its semantics are formalized (Section
27), an agent MUST NOT present it to the principal as a guarantee. It
exists only where verifiers build with a compiler that records capability
sets; it is a Resid-specific capability.

---

## 18. The legacy vault

Holds what cannot be a key: passwords for RPs without WebAuthn, TOTP
seeds, Synced-profile keys, attribute credentials and notes.

### 18.1 Keys

```
vault_key : 32 random bytes per vault, wrapped to each device party's DEK and,
            for recovery, under the kit's split key k_K (Section 10.6), never to the kit alone
            while a cosigner exists
item_key  = HKDF(vault_key, vault_id, "symbolon v1 item" || item_id, 32)   ; standard tier; protected items: 18.10
salt      = 16 random bytes, drawn for every field each time it is sealed
field_key = HKDF(item_key, salt, "symbolon v2 field" || field_name || u64(item_version), 32)
nonce     = HKDF(item_key, salt, "symbolon v2 nonce" || field_name || u64(item_version), 12)
```

Format 1, which agents wrote before, had no salt (`HKDF(item_key, nil,
"symbolon v1 field" || ...)`, likewise `"symbolon v1 nonce"`). Neither the
item id (from the name) nor the version is unique over time -- an item
deleted and written again restarts at version 1, imports and shared-folder
copies seal at version 1, a relay that rolls a vault back makes a device
reuse a version -- so format 1 could seal two plaintexts under one key and
nonce. Agents seal only format 2 and still open format 1; how a reader
tells them apart, and what it does with a format it does not know, is
18.3.

### 18.2 Items

```cddl
item = {
  1 => bstr .size 16,                        ; item_id
  2 => uint,                                 ; item_version, incremented on every update
  3 => tstr,                                 ; kind
  4 => { + tstr => bstr },                   ; field_name => ciphertext
  5 => bool,                                 ; in duress subset
  6 => handling-policy / null,               ; Section 17.4
}
```

The agent writes kind `"password"` for every item, so the relay learns
nothing about what an item is. The item's type -- `login`, `card`,
`identity`, `note`, `bank`, `wifi` or `secret` -- is a sealed field
`type`, next to the sealed `name`; other field names are `[a-z0-9_]{1,32}`,
at most 40 per item, each value at most 64 KiB. A login has at least one
of `origin` (scheme://host[:port]), `username` and `current` (the password
rotation reads; rotation needs `origin` and `current`), and may have
`totp`; a card has `number`, a secret `secret`, a note `text`. An item
without `type` predates it: a secret if it has `secret`, else a login.
Fields the user adds are `custom_N`, the value being label, 0x1F, `1`
(hidden) or `0`, 0x1F, text; the agent stores them like any other field.
An item's folder is the sealed field `folder`, its levels joined by `/`
("Work/Clients"); like the type, the relay never sees it.

### 18.3 Encryption

`aad = CBOR([2, vault_id, item_id, item_version, kind, field_name])`;
`ct = "SYMF" || 0x02 || salt || AES-256-GCM(field_key, nonce, plaintext, aad)`.
Format 1 (`aad` led by 1, `ct` the AEAD output alone) has no header.
The two use different labels and `aad`, so bytes of one never open as the
other.

**The format marker.** Every field a format after 1 seals starts with the
five-byte header `"SYMF" || format` (one byte). A reader looks at it
first:

1. header naming 2: open as format 2; if that fails, try format 1 (a
   format 1 field starts with the header by chance with probability
   2^-32);
2. no header: format 1;
3. a header naming a format the reader does not know, and the bytes do not
   open as format 1: the field was written by a newer agent. The item is
   **present but locked**: listings show it (with whatever of it opens,
   its name when that is in a known format, and the flag `newer` in `vault
   list --long`'s sixth column, beside or instead of `protected`);
   opening it says exactly "This item was saved by a newer Symbolon;
   update to open it." It is never reported as an authentication failure
   or tampering, never dropped, and never sealed again: a change to that
   item (`vault put`/`set` of its name, edit, protect, re-key, a shared
   folder's re-key) is refused with the same message, and every re-save
   of the vault carries it byte for byte. (Kept bytes would not open at
   a higher version, since the version is in the key and `aad`; so the
   item is kept whole or not at all.) A fill never offers it.

Any format change after this one MUST change only field bytes behind a
new header number: an item's CBOR keys are fixed (the Merkle leaf is over
exactly the six of 18.2), and an agent drops keys it does not know.

The marker is outside the field's AEAD (a reader that does not know a
format cannot check it), but every byte of an item is under the vault
head's Merkle root, which a device of the quorum signs (18.4): the relay
cannot make a field read as "newer" (nor turn "tampered" into "update").

**Agents before the marker (0.13.0 and older).** They know format 1 only
and cannot be changed; a field of format 2 (with or without the header)
fails their AEAD. What they do with it, from their code: `vault list` (and
the app's vault screen) writes "device: field authentication failed:
FIELD" to standard error for each such item, leaves it out, and exits 0,
so the app shows the vault without it and says nothing; `vault get`,
`show`, `code`, fills, edits, `protect`/`unprotect` fail with "field
authentication failed: FIELD", which the app shows as an error; the breach
check fails ("item ... does not open"); removing a member of a shared
folder fails ("an item does not open under the folder's key"); scans for
imported passkeys skip it. They do not crash, and a re-save of the vault
carries the item unchanged (the head and Merkle root are over its bytes).
The one loss: `vault put`/`set` of the same name replaces an item without
opening it, so a person on such an agent who re-creates a login that
seems missing overwrites the newer item. Residual risk, until every device
of an identity runs an agent with the marker: update every device; a
format 1 fallback for writing is not offered, as it would bring back the
key and nonce reuse that format 2 ends.

### 18.4 The vault head

```cddl
vault-head = COSE_Sign1 over {
  1 => digest,                               ; vault_id
  2 => uint,                                 ; vault_version, strictly increasing
  3 => digest,                               ; Merkle root
  4 => log-id,
  5 => uint,                                 ; log sequence at which the signer was a party
  6 => suite,
}
```

Merkle leaves `H(0x00 || item_id || u64(item_version) || H(CBOR(item)))`
over items sorted by `item_id`, interior nodes `H(0x01 || l || r)`. A
device accepts a vault state only if the head is signed by the DK of a
device in the quorum **of the device's own highest verified log head** --
a device removed since cannot sign an acceptable head, whatever sequence
it states (A-14) -- the
version is no lower than any it has accepted, the recomputed root matches,
and the suite is format version 1's (G6-G8). A device records the root
with the version it accepts; a state at that version with another root is
a fork (the relay served two writers' states at one version, dropping one
change) and is refused with an error that says so, until a higher version
arrives. KDF parameters are never read
from storage.

An honest relay keeps two writers from making such a fork (R3D-2): it
stores a `vault-` or `coll-` state only when its head's version (field 2,
which it reads without any key) is above the version stored, and of two
writes of the same version only one (a lock per version, written once;
one left by a writer that stopped is taken over after a minute); it
answers 409 otherwise and takes nothing that is not a vault state. It
also stores a state only when its head is signed by the device that
writes it (signer the session's party, field 4 the session's log, the
signature verifying under the key the relay verified against the log for
that session; 403 otherwise) and its version is at most 2^20 above the
version stored (400 otherwise; honest writers write the stored version
plus one), so no device, stolen or one of a folder's people, can store a
version so high that every later write is refused (R4-3). A device
answered 409 reads the place again, accepted as any read is, makes
its change again on what it finds (the items it removed or wrote replace
the other device's; every other item of the other device's state stays)
and writes the next version, a few times at most. A re-key, a deletion and
a re-anchoring are not merged into another change: they fail and are run
again.

After a kit recovery (Section 13.2) every device of the recovered quorum is
new, so no current device signed the head. The recovered device accepts,
once, the head under the quorum in force before the `recover` event,
provided the head's field 5 is a sequence before that event (a head a
removed device signs afterwards stays unacceptable), and re-signs it at
the next version; later accepts follow the rule above. Residual risk: an
older pre-recovery head cannot be told from the latest, since the new
device has no history (Section 24.2). Partial fetches carry inclusion proofs; absence is never
deletion without a head proving it.

### 18.5 Duress

The duress profile holds its own vault key covering only items with
field 5 set, re-encrypted under it, so the duress device cannot decrypt
anything else. It holds no key that opens what is addressed to the
device (Section 9.2): shared collections open under the duress PIN only
from the `.dkey` records the real profile sealed to it (Section 19.2).

### 18.6 Rotation

After removing a device or a member, suspected compromise, or ending
duress: new `vault_key`, re-encrypt everything with incremented versions,
new head, wrap to current parties only.

### 18.7 TOTP

Computed in the core (RFC 6238); the seed never leaves it.

### 18.8 Offline reading

After every state it accepts or publishes, a device keeps that state in
its directory (`vault.cache`) with `HMAC-SHA256(HKDF(vault_key, "symbolon
v1 vault cache", 32), cbor)` beside it (`vault.tag`). When the relay, the
log or the witnesses cannot be had, or the relay's state does not verify,
reading -- list, get, show -- falls back to that copy and says why; the
copy is used only if its tag verifies. A change always needs the relay and
the verified log, so it is refused offline. Signing never works offline:
it needs the cosigner (Section 7). Residual risk: someone who can write
the device's directory can put back an older copy with its tag; it is
read-only and only as old as one this device itself accepted.

### 18.9 Importing

`device vault import DIR FILE` reads another password manager's export
and adds every entry to the vault as one new vault version (one head
signature, however many items); nothing already in the vault is replaced:
a name in use, in the vault or earlier in the same import, becomes "Name
(2)", "Name (3)" and so on. With `--dry-run` it reads and checks the file
without the PIN, for the app to show what will come across.

Sources: Bitwarden and Vaultwarden JSON (logins, cards, identities, notes,
SSH keys; folders, and an organization's collections where an item has no
folder; custom fields, hidden ones kept hidden), and any CSV whose header
names its columns -- Bitwarden, LastPass, 1Password, Chrome, Edge,
Firefox, Safari, KeePassXC, Proton Pass and Dashlane all write one. LastPass
secure notes are read by their `NoteType`: credit cards, bank accounts,
addresses, Wi-Fi, passports, licences and social security numbers become
the matching types; others become notes that keep every field. The first
web address of a login gives its `origin`; the others, and app addresses,
become custom fields. Parsing uses the resid-json and resid-csv packages.

Signing in instead of exporting (Bitwarden and Vaultwarden): `device vault
signin-bitwarden DIR SERVER [--dry-run] [--share ID]` signs in as
Bitwarden's own apps do (prelogin; the master key by PBKDF2-SHA256 or
Argon2id over the email; the login hash; `/identity/connect/token` with a
random device identifier kept in DIR; a two-step code from an
authenticator app, email, a YubiKey OTP or a recovery code, and the
new-device email code, asked for through a line conversation with the
app), downloads `/api/sync` and decrypts it on the device: the stretched
master key (HKDF-Expand "enc"/"mac") opens the user key (EncString type 2,
AES-256-CBC with HMAC-SHA-256, the MAC checked first), the user key the
RSA private key, that each organization's key (RSA-OAEP-SHA-1, type 4; or
SHA-256, type 3), and an item with its own key is opened with it. Items in
the trash are left behind. The account's key derivation must be at least
100,000 PBKDF2 iterations, or Argon2id with at least 2 passes and 16 MiB:
a server that lowered it would be asking for a login hash cheap to guess
(a malicious-server downgrade), so a weaker account is refused with a way
to raise it. Every value except what Symbolon lists in the clear anyway (an
item's name, its folder, its site, a custom field's label, a passkey's
site and credential ID) is decrypted into secret bytes and stays secret
until the vault seals it; a passkey's key is read with the standard
library's constant-time base64 and secret PKCS#8 reader. The master
password, master key, session and decrypted vault are never written down.
Accounts on Bitwarden's newer key format ("user crypto v2", COSE keys)
and two-step login by Duo or a security key are refused for now, with the
export file as the way in.

Signing in to LastPass (experimental): `device vault signin-lastpass DIR
[--dry-run] [--share ID]` speaks the protocol of LastPass's own command-line
client, as LastPass offers no supported one for other apps: the iteration
count, the key PBKDF2-SHA256(password, email, n) and the login hash, the
login with an authenticator code or a push approval (polled), the account
blob, and its fields in AES-256-CBC, -GCM or (old accounts) -ECB; a shared
folder's key is RSA-OAEP-SHA-1 to the account's private key. The same
floor on the key derivation, and the same rule for secrets, as for
Bitwarden; a typed secure note's framing (line breaks and "Key:" labels) is
published, its values are not.

1Password: on Linux, through its command-line tool `op` (with the desktop
app's CLI integration): the app reads `op item get --reveal --format json`
and hands it to `device vault import DIR - --format 1password-op` on
standard input (one line, then the PIN; never a file). On Android, and
for any other app that supports it (Google Password Manager, Bitwarden,
Dashlane), through Android's Credential Exchange: the person picks the app
and confirms there, and the FIDO CXF 1.0 it hands over goes to `--format
cxf` the same way (logins, one-time-code seeds, passkeys as Synced
passkeys, cards, Wi-Fi, keys, addresses, identity documents; an item's
folder is the first collection that lists it). As with an export file,
these arrive as text and are classified as they are read.

A Bitwarden export's passkeys (`fido2Credentials`) are imported as Synced
passkeys (Section 5.2, 22.3): a Symbolon passkey's key is split between the
device and the cosigner, and a whole private key is never split after the
fact, so each is kept as a software key in a vault item of type `passkey`
(`rp_id`, `credential_id`, `key`, `public_key`, `user_handle`, `username`,
`display_name`, `rp_name`, `counter`, `profile` "synced", `migrate` "1",
`source`, `imported`), and the import says how many came across and that
each should be replaced by a Threshold passkey. A passkey that is not ES256
(ECDSA on P-256), or whose PKCS#8 key does not read or does not match the
public key it states, is left out with the reason. `device webauthn assert`
serves a credential ID that is not a Threshold credential of the identity
from the Synced passkey with that ID and RP ID, signing on the device alone
(UP, BE and BS set; UV with `--uv`; the counter 0 when the source's was 0,
else the larger of the source's next value and the time in seconds, so it
does not go backwards while no device writes it back); a Synced passkey is
not available under the duress PIN. `device webauthn synced` lists them.
Replacing one (Section 22.3 step 4, 26.5 method 3): `device webauthn
register ... --replaces CID`, during the site's own registration ceremony,
checks that CID is a Synced passkey of the same RP ID, makes the Threshold
credential and records it in the Synced item (`migrate` "registered",
`replaced_by`, `replaced_at`); the Synced passkey keeps signing (its
assertions add `replaced-by`) until `device webauthn retire DIR CID` deletes
it, which is refused while nothing replaces it unless `--force`. The app
replaces an account's imported passkey when the site excludes its
credential ID or names its user handle, lists imported passkeys apart with
their next step, and does not offer a replaced one where the site accepts
its replacement.

Not imported, and said so: a password-protected Bitwarden export (it is
exported again unencrypted). An entry that cannot be stored (a field over 64 KiB, a card
without a number) is left out with the reason; a card without a number
comes across as a note.

The export file holds every secret in clear. The agent reads it and
writes nothing of it outside the sealed vault; the app removes the copy the
platform's file picker made and tells the person to delete the original.

### 18.10 Protected items: a second tier under the quorum

Status: built (2026-11-22), with the deviations listed in 18.10.8. The
evaluation core (`src/vault/toprf.resid`) is tested against RFC 9497's
vectors and an independent reference; the sharing of `k_v`
(`src/vault/kvshare.resid`) against independent P-256 arithmetic; the whole
tier end to end in `tests/protected_e2e.sh`.

The keys of 18.1 separate items from each other cryptographically, but every
device holds `vault_key`, and anyone with `vault_key` derives every item key.
One unlocked device, or malware in it, therefore opens the whole vault. A
passkey cannot be taken this way, because no party holds `x` (Section 10).
This section gives individual items the same property. An item marked
**protected** can only be opened when `t` parties of the quorum take part,
as a passkey can only sign when they do. The cosigner, which takes part
without learning which item it is (G12), limits how fast any one device can
open protected items and records every opening.

The vault therefore has two tiers:

| | Standard | Protected |
|---|---|---|
| Key | `item_key` (18.1), from `vault_key` alone | `pitem_key`, from `vault_key` **and** a threshold OPRF output that needs `t` parties |
| One unlocked device can open | everything | only the fields that stay standard (below), and protected items only at the cosigner's rate |
| Offline | readable from the cache (18.8) | the list only; protected fields need the quorum |
| Fill latency | none | one round trip to the cosigner (or a second device) |
| Duress subset | allowed | not allowed (below) |
| Default for | every item | none: the principal marks items. The app SHOULD suggest it for kinds `bank`, `card` and `secret`, for logins whose origin is an email or identity provider, and for Synced passkeys (18.9) |

#### 18.10.1 The vault OPRF key

The quorum shares a second secret, the vault OPRF key `k_v`, a scalar
modulo the P-256 order `q`. `k_v` is independent of the root key `x`: the two
are never the same scalar and never derived from each other. `k_v` is
shared with Shamir's scheme at the quorum's threshold `t`, using each
party's share index from the epoch transcript (11.3), and is committed with
Feldman commitments `C_0 .. C_{t-1}` (`C_l = a_l G` for the sharing
polynomial `f(z) = Σ a_l z^l`, `f(0) = k_v`). The commitments are field 6
of the quorum (Section 7), so every device verifies them from its verified
log head and never from the relay (G5). Party `j`'s verification key is
`K_j = Σ_l j^l C_l`, and the vault OPRF public key is `K = C_0`.

- **Generation.** At inception, or the first time protected items are turned
  on, the online parties (devices and cosigner) run a joint Feldman key
  generation. Each draws a random polynomial of degree `t - 1`, sends each
  party its value by HPKE mode_auth (info `"symbolon v1 vault oprf"` ||
  log-id || u64(epoch) || party-id), and publishes its commitments. A party
  whose value does not match the sender's commitments complains with the
  opened value, and the sender is excluded and the run restarts. `k_v` is
  the sum of the constant terms and no party ever holds it. The result goes
  into the next `reshare` event (11.3), whose transcript digest covers the
  commitments.
- **Offline parties.** The kit's share is computed and split exactly as
  `x_K` is (10.6): `a_v` is wrapped to the kit and `b_v` to the cosigner,
  and `b_v` is released only after a path-1 `recover` takes effect.
  Guardians hold `k_v` shares only if they hold `x` shares.
- **Re-share and refresh.** Every re-share and proactive refresh (11.3)
  re-shares `k_v` together with `x`, to the same parties at the same `t`. A
  device MUST refuse an epoch whose `C_0` differs from the previous
  epoch's, because `k_v` never changes across epochs. Removing a party
  therefore kills its `k_v` share at the same moment as its `x` share (G4)
  and re-encrypts nothing.

#### 18.10.2 The protected item key

```
input     = "symbolon v1 protected" || vault_id || item_id
y         = OPRF(k_v, input)                    ; RFC 9497, VOPRF mode, P256-SHA256, 32 bytes
pitem_key = HKDF(vault_key || y, vault_id, "symbolon v1 protected item" || item_id, 32)
```

`y` is what RFC 9497's `Evaluate(k_v, input)` would return. It is computed
without any party holding `k_v`, as in 18.10.3. The field keys and nonces
of a protected field are derived from `pitem_key` exactly as 18.1 derives
them from `item_key`, and the AEAD and AAD are those of 18.3.

`pitem_key` needs `vault_key` **and** `y`. The OPRF alone does not open an
item: the cosigner and the kit together (`t = 2`), even after a recovery
has given them both their shares, still lack `vault_key`, so 18.1's rule
that the vault key is never released to the kit alone while a cosigner
exists still holds. `vault_key` alone does not open a protected item
either. That is the point of the tier.

A protected item keeps these fields standard, under `item_key`, so that the
vault can be listed, searched and matched for filling without the quorum:
`type`, `name`, `folder`, `origin` and the marker `protected` (value `"1"`,
the OPRF suite of this section). Every other field is sealed under
`pitem_key`. A device reads the marker before opening any other field, and
an item whose marker does not open, or names a suite other than `"1"`, is
refused (G8). A protected field moved into the standard tier, or the
reverse, does not open, because the two tiers' keys differ and the AAD
names the field.

#### 18.10.3 Evaluation

The requesting device `D` opens a protected item as follows:

1. `D` computes `P = HashToGroup(input)` and chooses a random nonzero
   `r`, then sends the blinded element `B = r P`. The DST and the
   `HashToScalar` hash are RFC 9497's for context string
   `"OPRFV1-" || 0x01 || "-P256-SHA256"`.
2. `D` chooses `t - 1` other parties of the current epoch: the cosigner
   if the quorum has one, otherwise another device (18.10.5). `D` sends
   each of them an evaluation request:
   ```cddl
   eval-request = COSE_Sign1 over {      ; signed by D's DK
     1 => log-id,
     2 => uint,                          ; epoch
     3 => bstr .size 16,                 ; session id, random
     4 => uint,                          ; purpose: 0 open, 1 re-key (18.6), 2 rotation (26)
     5 => [+ bstr .size 33],             ; blinded elements, compressed, at most 256
     6 => uint / null,                   ; for purpose 1: the log sequence of the event that requires the re-key
   }
   ```
3. Party `j` checks the request as the cosigner checks a signing request
   (12.3): signer in the quorum of its highest verified head, epoch
   current, not a kit or pending-recovery device, rate (18.10.4) and duress
   window. It then checks that every `B_i` decodes to a point other than
   the identity, and answers
   `Z_ij = k_j B_i` for each `i`, together with **one** batched DLEQ proof
   (RFC 9497 `GenerateProof(k_j, G, K_j, [B_i], [Z_ij])`) that the same
   `k_j` was used throughout.
4. `D` checks each proof against `K_j`, computed from the quorum's
   commitments. A failed proof names party `j` (an abort with a culprit,
   as in 10.4) and `D` retries with another party if it can. `D` computes
   its own `Z_iD = k_D B_i` locally, without a proof, and combines the
   answers for the evaluating set `S` (`|S| = t`, `D ∈ S`) with
   Lagrange coefficients at zero:
   `Z_i = Σ_{j∈S} λ_j Z_ij`.
5. `D` finishes as RFC 9497 does:
   `y = Finalize(input, r, Z_i)` = `Hash(I2OSP(len(input), 2) || input ||
   I2OSP(33, 2) || SerializeElement(r^{-1} Z_i) || "Finalize")`.

This is the 2HashTDH threshold OPRF (Jarecki, Kiayias, Krawczyk and Xu,
2017), using RFC 9497's encodings and proofs. `Σ λ_j k_j = k_v`, so `y`
equals the single-key evaluation, and that equality is what the
implementation's reference tests check. The blinding makes `B` a uniformly
random point to every party but `D`: an evaluating party learns neither
`input` nor `y` (G12), and two evaluations of the same item cannot be told
apart from evaluations of two items.

Each `Z_ij`, `r`, `y` and `pitem_key` is a secret value (23.3). A device
keeps `pitem_key` in memory for at most five minutes after its last use,
and drops it at lock (9.3) and when the item is closed, whichever comes
first. It never writes `y` or `pitem_key` to storage.

#### 18.10.4 The cosigner's limits

`cosigner-policy` gains field 3: the maximum number of blinded elements per
device per hour for purposes 0 and 2. The default is 60, and the principal
may lower it. Purpose 1 (a re-key) is exempt from the limit only when field
6 names an event in the cosigner's verified log head, at or after its
current epoch's `reshare`, that requires a vault rotation under 18.6
(`remove-party`, the end of a duress window, a completed `recover`, or a
`rotate-vault`), and only once per item per event. Re-keys therefore cost
one blinded element per protected item, at most once per event.

The cosigner appends to its session log (12.3) one record per evaluation:
time, requesting device, purpose, number of elements, and the session
id. It records no element. The app shows each device's protected openings
for the day from that log. An opening rate well above that device's usual
rate is shown as an alert on every other device, because the most likely
cause is malware in an unlocked device.

During a duress window the cosigner refuses every evaluation request, and
the refusal reads as a network failure (14.3).

#### 18.10.5 Without a cosigner

Without a cosigner, the other evaluator is one of the principal's other
devices. That device answers only after its user confirms on it, with a
consent screen outside the requesting page (22.2) that shows the requesting
device's label and the number of items. A device that is locked does not
answer. Every protected opening is then an approval on a second device, as a
security-key prompt is, and the interface says this before the first item is
marked protected. The kit never evaluates unless a recovery has taken
effect (10.6), so the kit with one device cannot open protected items while
the principal's other devices can still veto (13.4).

#### 18.10.6 Interaction with the rest of the vault

- **Duress (18.5).** The duress profile holds no `k_v` share. An item can be
  protected or in the duress subset, but not both. The device refuses to
  set both flags, and marking an item protected removes it from the subset,
  after saying so.
- **Rotation (18.6).** A new `vault_key` changes every `pitem_key` but not
  `y`. The rotating device obtains every protected item's `y` with one
  purpose-1 request of up to 256 elements per batch, then reseals.
- **Offline reading (18.8).** The cache keeps protected items as they are,
  sealed. Offline, a device lists and searches them and shows their
  standard fields, but opening one says that it needs the cosigner (or
  another device).
- **Sharing (19).** In this format version a collection has no OPRF key, so
  its items are all standard. Moving a protected item into a collection
  makes it standard there, and the device asks before doing so. Moving one
  back reseals it as protected.
- **Credential rotation (26).** A password change on a protected login
  makes purpose-2 evaluations, which count against the device's limit. A
  rotator device (24.2) holds `vault_key` but no unrequested `y`, so a
  stolen rotator yields protected items only at the cosigner's rate.
- **Filling (22.5-22.7).** Matching uses the standard `origin`. The value is
  filled only after the evaluation succeeds, and the fill prompt says
  "protected item". A device may evaluate ahead of time for the item the
  principal has selected, but never for items they have not selected.
- **Organizations (29).** Group folders are collections, so they are
  standard in this format version (Section 28).
- **Turning the tier off.** Unmarking an item reseals it under `item_key`
  as a new version. This is an ordinary change and needs one evaluation.

#### 18.10.7 What the tier does and does not give

- Against one unlocked, compromised device: at most the cosigner's limit
  of protected items per hour, each opening recorded in a log the other
  devices read. Without a cosigner, only the items the principal approves
  on a second device.
- Against a leaked `pitem_key`, field key or plaintext: nothing about
  other items, because each `y` is an independent PRF output and HKDF is
  one-way.
- Against the relay, the kit or the cosigner alone: nothing (they lack
  `vault_key`, a share, or both).
- Against the cosigner colluding with a compromised unlocked device:
  everything, as for signing (12.4). The defense is the same: a cosigner
  of the principal's own, an attested cosigner, or a larger `t`.

#### 18.10.8 As built

What the implementation does where this section leaves a choice, or does
less than it says:

- **Dealers.** `k_v` is generated and re-shared by the two parties that
  deal `x`: the requesting device and the cosigner (the kit's device at a
  recovery). Each dealing is one message per receiver (`WKvDeal`) in the
  receiver's HPKE mode_auth envelope (`src/net/envelope.resid`), next to the
  CGGMP rounds; there is no separate inner HPKE layer. A part that does not
  fit its dealer's commitments (or, re-sharing, a dealing whose `C_0` is not
  `lambda_d K_d`) ends the session naming the dealer; there is no
  complaint round.
- **Inception and later.** A new identity gets `k_v` at inception when its
  cosigner deals it; an older cosigner does not answer, and the identity is
  made without it. `device protection enable` adds `k_v` to a quorum with
  this device as its only device (a re-share to the same parties at the
  next epoch); a quorum with other devices would need them to join that
  re-share, which they cannot yet.
- **Evaluation.** The session id is 32 bytes (as for signing requests),
  and the request is signed with `request_tbs` (12.3) over its message
  `SHA-256(log-id || purpose || seq || each element)`, kind 6. Purpose 1
  (re-key) is counted like purpose 0: vault rotation (18.6) is not built,
  so no event exempts it yet.
- **The session log** for devices: `device openings` asks the cosigner for
  the past week's evaluation records (DK-signed request; nothing is
  recorded for it) and prints each device's openings for the hour, day and
  week. A day is unusual when it exceeds 20 openings and three times the
  device's daily average over the six days before; the app shows it on
  every device's home screen while unlocked.
- **Key lifetime.** The agent is one process per command, so `y` and
  `pitem_key` live only for that command, which is shorter than the five
  minutes of 18.10.3.
- **Not built.** The no-cosigner mode of 18.10.5 (opening is refused
  without a cosigner), and the purpose-1 re-key of 18.10.6.

---

## 19. Sharing

A shared collection is a vault with its own key whose members are
principals. A member's DEKs MUST come from the member's verified log head,
checked against the policy's witnesses or a fingerprint compared out of
band (G5); never from the sync service alone. The collection key is
wrapped with HPKE mode_auth, `info = "symbolon v1 share" || vault_id ||
member log-id || u64(roster_version)`. The recipient MUST verify that the
sender key used by mode_auth belongs to a device in the sender's verified
log head. Removing a member rotates the key.

### 19.1 Objects

```
coll_id    : 16 random bytes
vault_id   = SHA-256("symbolon v1 collection" || coll_id)
roster     = { coll_id, version, owner log-id, owner label,
               members: [ { log-id, label } ], name_ct, deleted,
               log_sequence, signer, sig }
wrap set   = { coll_id, roster_version, member log-id,
               wraps: [ { to party, from log-id, from party, enc, ct } ] }
card       = { log-id, name, log_sequence, signer, sig }
```

At the relay: `roster-<id>`, `wrap-<member log>-<id>` (one per member,
holding a wrap for each device of the member's verified quorum: devices
only, never the cosigner, the kit or a guardian), `coll-<id>` (the
collection's items: a vault state as in Section 18, under the collection
key) and `card-<log>`. The relay lists blob names by prefix, so a device
finds its collections (`wrap-<own log>-`) and the people with cards
(`card-`); a listing is a hint, every object is verified.

The roster and the card are signed by a device's DK over `"symbolon v1
roster"` (or `"symbolon v1 card"`) followed by the record's deterministic
CBOR without `sig`; the signer must be a device of the owner's (the
card's log's) verified quorum, at a sequence already verified. The
collection's name is a sealed field (`field_seal` with item id `coll_id`,
kind `"share"`, field `"name"`, version the roster version), so the relay
learns no names but the people's own.

### 19.2 Rules

- Only the owner's devices sign rosters. The version strictly increases
  with every change of members, name or key; a device keeps the highest
  version it saw and refuses a lower one.
- A wrap set is accepted only at the roster's current version. Any member's
  device that holds the key may add the wraps a member's newer devices
  lack (an enrolment, a recovery); wraps are authenticated by mode_auth
  and the sender check above, not by the roster.
- Wraps go to each device's transport key in its verified log head and
  are sent with the sender's current one. A device that moved to a new
  key (`party-key`, Section 9.2) opens wraps with the new key and then,
  under the PIN only, with its v1 key, until they are made again; its
  wraps made with v1 no longer authenticate (the sender check uses the
  key in the log), so it makes every collection's wraps again, to every
  member's devices, in the update and then each time it opens a
  collection still listed in `rewrap.todo`. Until then a member whose
  wrap it made reads that collection from their kept copy.
- The collection's vault head is signed by a device of anyone in the
  current roster; the device checks it against that person's verified log
  (Section 18.4, with that log in place of its own) and keeps the highest
  version it accepted.
- Removing a member: a new key, every item opened and sealed again under
  it (new item ids, which come from the key), a new head, a new roster
  without them, wraps for those remaining and an empty wrap set for the
  removed one. Deleting: an empty item list, a roster marked deleted, and
  empty wrap sets for everyone.
- Leaving: a member publishes `leave-<id>-<log>` = { coll_id, log-id,
  roster_version, log_sequence, signer, sig }, signed like a card over
  `"symbolon v1 leave"`. Their devices stop opening the collection and
  forget their copies at once. The owner's device, when it next lists its
  collections, removes every member with a valid record (as above: a new
  key) and clears the record; adding someone clears any old record of
  theirs. The owner cannot leave; they delete. Until the owner's device
  re-keys, the key the leaver held still opens what is there.
- Moving an item between the own vault and a collection (or between two
  collections) opens it under one key and seals it under the other (a new
  id), writes it at the destination first and then removes it from the
  source, so a failure in between leaves it in both, never in neither. An
  item with a password change under way does not move.
- Rotation (Section 26) works in a collection as in the own vault; the
  lease and the failed sign-ins live in the item, so they hold across
  every member's devices.
- Offline reading: after a collection loads, a device keeps
  `share-<id>.key`, the key with the collection's name, role and number of
  people, sealed (AES-GCM, random IV) under `HKDF(vault_key, "symbolon v1
  share record", 32)` with AAD `"symbolon v1 share record" || coll_id`,
  and a copy of the items with its tag as in Section 18.8
  (`share-<id>.cache`, `.tag`). Reading and listing fall back to these as
  the own vault does, and say why; a change needs the relay. A device
  forgets them when the collection is deleted, it is removed, or it left.
- Duress: beside each `.key` the device keeps `share-<id>.dkey`, the same
  record sealed by HPKE base mode (suite 16,1,2) to the duress profile's
  HPKE key when the person chose the collection for the duress PIN on
  this device, and otherwise random bytes of the same length, so the files
  do not tell whether a duress profile exists or what its subset holds.
  Under the duress PIN the device lists and reads only those collections,
  from `.dkey`, and changes nothing: a change fails as one the relay did
  not take (Section 14.3). The choice is per device and is kept when the
  key changes (the device re-seals `.dkey` the next time it loads the
  collection under the PIN).

### 19.3 Who is who

On Symbolon Home the relay and the witnesses are one box, so a verified
log proves only that the log is consistent, not whose it is: the box could
present a log of its own under a person's name. People therefore compare
fingerprints out of band before adding someone: six groups of five
decimal digits from `SHA-256("symbolon v1 fingerprint" || log-id)`, three
bytes per group modulo 100000. The app shows a person's own fingerprint
and, when adding someone, theirs, and asks whether they match. Residual
risks: someone removed keeps what they could read before; a member can
copy the key or the items out; the relay can withhold objects or serve
stale ones down to the versions a device last saw; and it can put back a
member's old leave record after they were added again, which removes
them again (a denial of service it could do by withholding anyway).

---

## 20. Synchronization

### 20.1 The service is untrusted

It stores and relays logs, heads, items, wrapped keys, protocol messages
between parties and recovery notifications. Every object is verified by
its recipient. Devices authenticate to it with DK signatures over fresh
challenges; it holds no password or password verifier.

### 20.2 Transport

TLS 1.3. Protocol messages between parties are additionally HPKE
mode_auth encrypted end to end between the parties' keys (in a suite-2
log, the suite-2 envelope of Section 6.3.4); the service relays
ciphertext.

The agent's configuration names one trust anchor (a CA certificate) for
the service and the policy's witnesses; with it, every call to them is
TLS 1.3 with the server's certificate checked against that anchor and the
host name or IP address. TLS adds no trust the protocol relies on: log
events are signed and witnessed, envelopes are authenticated end to end
and witness times are signed, so a service or witness that a network
attacker impersonates can only withhold. What TLS adds is confidentiality
of the traffic's metadata and of the request patterns against a passive
network observer. A deployment without the anchor (loopback tests) speaks
plain HTTP.

### 20.2.1 Who may use a mailbox (R2R-3)

Mailbox ids are party ids (SHA-256 of the party's auth key). Before this
revision anyone could post up to 16 MiB to any id, so a relay's store
could be filled with posts to made-up recipients (measured: 4.9 GB in
three minutes), and anyone could write `alrt-` blobs.

A log binds each party id to its key (R3P-1): an inception, a re-share's
quorum, a proposed party and a recover's new parties are valid only when
every party's id is SHA-256 of its auth key, for every kind (device,
cosigner and guardian ids are SHA-256 of their DK, the kit's of its
signing key, as Section 10 already made them). Before, a log of an
attacker's own could list a victim's party id beside the attacker's key,
and the attacker's session then posted to the victim's mailbox (its
cosigner's, say) until that mailbox's quota was spent. The relay also
drops, from the parties it keeps per log, any row whose id is not
SHA-256 of its key (logs and rows stored before this rule).

The relay takes a mailbox message (`POST /mbox/<to>`) only with proof
that the sender is a party of the recipient's log: a bearer session that
names a log and a party, either a device's sign-in (Section 29.4) or a
mail session, and both the sender (with the key the session was issued
for) and `<to>` must be parties of that log as the relay verifies it from
the events it stores, at its own clock: the quorum, a party proposed and
not yet re-shared in, or a new party of a pending recovery, without the
parties removed. The relay keeps the verified parties per log length
(again after five minutes while something is pending). Otherwise 403; no
session, 401.

A mail session is for a party that cannot sign in as a device: the
cosigner, a device being enrolled (a proposed party) or recovering (a
party of a pending recovery). `POST /auth/mail` takes `CHALLENGE LOG
PARTY SIG NAME` as `/auth`, SIG over `"symbolon v1 relay mail auth " ||
NAME || "\n" || CHALLENGE` by the party's auth key from the log, and
answers `TOKEN UNTIL`, good for a day and for mailbox posts only (it is
not a sign-in: no blob write). Under the duress PIN a device sends with
the session it has and signs nothing in (as for its other writes).

A party of no log yet (inception: the device, its kit and the cosigner
exchange key generation messages before the log exists) opens its own
mailbox: `POST /mbox-open/<party>` with `PUBKEY UNTIL SIG`, where
SHA-256(PUBKEY) is the party id, UNTIL at most a day ahead, and SIG over
`"symbolon v1 mailbox open\n" || party || UNTIL (8 bytes, big-endian)`.
Only an opened mailbox takes posts without a session. The cosigner opens
its mailbox while it may take an inception (after its operator paired a
device), the device its own and its kit's before it sends the
invitation.

Every anonymous write counts against the budget of its kind, per 10
minutes (429 beyond), stored with the quota counters (R3P-5; before, one
budget for all of them, so one client posting to its own opened
mailboxes blocked every household's inception): posts to opened
mailboxes 64 MiB; opening a mailbox (4 KiB each) 8 MiB; a new log's first
event (anyone can make a log) 16 MiB; a console passkey waiting for
approval 1 MiB per organization. A post with a session is not counted.
The per-recipient quotas stay: 256 messages and 64 MiB per recipient per
10 minutes, 1 MiB per message. Residual: the relay's HTTP server gives a
request no client address, so a budget is not shared out per client:
whoever spends one kind's budget still delays that kind (inceptions, for
one) for everyone for up to ten minutes, though no longer the others.
Nor does an opened mailbox name its senders: anonymous posts carry no
signature the relay could check, so an opened mailbox takes a post from
anyone while it is open.

A mailbox message older than 30 days is replaced by the 24-byte
placeholder `"symbolon expired message"`, which readers skip without a
word; its index stays, so reading on from an index still works. The relay
records where each day's messages start in a mailbox and sweeps at most
16 old messages of the mailbox posted to and of one other mailbox in turn
on each post.

An alert (`alrt-<log>-<time>-<8 hex>`, Section 14.4) is taken only signed
by a cosigner party of that log: its body is `"sig1 " || hex(SIG) || "
-\n"` and then the sealed lines, SIG over `"symbolon v1 alert " || name ||
"\n" || SHA-256(sealed lines)` with the cosigner's auth key. Its time is
within the last week (and not in the future); it is written once; once a
device of the log removed it, the same name is never taken again. At
most 64 wait for one log. Devices check the same signature against the
cosigner in their verified log before showing one.

| | Before | After |
|---|---|---|
| Mailbox post | anyone, any id, 1 MiB, per-recipient quota | a party of the recipient's log by its session; or, for a party of no log yet, to a mailbox its owner opened, within the global anonymous budget |
| Alert | anyone, 64 per log | the log's cosigner's signature; not after removal; a week |
| Old messages | kept forever | placeholder after 30 days |
| Anonymous writes | per recipient only | one relay-wide budget per kind of write |
| Party ids | any 32 bytes | SHA-256 of the party's key |

Residual: logs cost nothing to make (anyone can write a valid inception
with keys and witnesses of their own), so whoever makes logs can post to
the mailboxes of their own logs' parties: a relay bounds that only by the
global budget on new logs and by the per-recipient quotas. A relay that
must bound it further needs to restrict which witnesses or cosigners it
serves.

### 20.3 Witnesses

Witnesses co-sign `(log-id, seq, digest)` and refuse a second digest for
the same `(log-id, seq)`. A witness co-signs only an event that is valid
as the next event of the log it is shown with the request (the whole log
before it, with its co-signatures, or the events after the state the
witness keeps for the log: incremental requests below): the log
verifies (Section 8.3), and
the event passes every check of the next step at the witness's own time
but its co-signatures, which do not exist yet; at sequence 0, an inception
whose digest is the log id, signed by every party of its quorum. So only
the holders of a log's keys can take its next sequence, and a device's
veto of a pending recovery is co-signable until the delay has run by the
witness's clock. The relay likewise stores an event only as the verified
next event of the log it holds.

Each co-signature is made in three forms at one time, under the same
once-per-`(log-id, seq)` rule: over `["symbolon v1 witness", log-id, seq,
digest]` as before, over the timed form `["symbolon v1 witness timed",
log-id, seq, digest, time]` (B-01), and over `["symbolon v2 witness",
log-id, seq, digest, time]` (Section 6.3.5) with ES256 and with the
witness's LK. `POST /cosign` answers `[time, signature]` as before; `POST
/cosign-x`, the same request, answers `[time, signature, timed signature,
suite-2 signature, composite signature]`; a client that gets 404 there
asks `/cosign`. A suite-1 log's co-signature carries the first two; a
suite-2 log's (and the migrate's) the suite-2 pair. The witness gives its
LK at `GET /pq`, derived from its signing key. Agents and the cosigner MUST require a
majority of the policy's witnesses on `recover`, delayed and `reshare`
events and on heads they release material against, and SHOULD require
them on all heads. A policy MUST name at least three witnesses run by
independent operators.

From the release cutover of Section 8.2 (events whose witness time is at
or after 2026-12-01T00:00:00Z), a policy, in an inception or a
`set-policy`, MUST name each witness key once (R5-3: a key named twice
counted twice in the majority, so a non-weakening `set-policy` that
repeated two keys made a majority no event could reach and froze the log
at once), and MUST spell each witness URL canonically (R5-5):
`http://`, `https://` or nothing, then `HOST:PORT` with the host in
lower-case letters, digits, `.`, `-` and `_`, and the port a decimal number
from 1 to 65535 without leading zeros. A witness the replaced policy names
with the very same URL and key may keep its spelling, so a log written
before the cutover keeps its witnesses as written. (The weakening test
compares addresses case-insensitively and without the scheme, while the
cosigner and the relay dialled the URL as written: `HTTPS://h:p` or ` h:p`
was the same witness to the first and unreachable to the others, so a
non-weakening `set-policy` cut them off every witness.) Agents read every
witness URL through that same normalization, and count and ask each
witness key once. Policies witnessed before the cutover verify as before.

**The relay as sequencer (R2W-2).** A policy names at most one relay
that sequences the log (field 8: its name and claim key). Before a device
asks the witnesses to co-sign event `n >= 1`, it reserves `(log, n)` at
that relay: `POST /claim/<log>/<n>` with the event. The relay checks the
event is valid as the next event of the log it stores at witness time (the
median time a majority of the policy's witnesses gives it for a fresh nonce,
never its own clock; with no majority answering it claims nothing), and
still valid five minutes of witness time later (so that an event
whose validity runs out, a veto at the end of its window or a party's
event as a recovery's delay runs, does not hold a sequence the witnesses
would then refuse it at), stores the first such claim write-once and answers
CBOR `[event, [time, sig]]`, `sig` by its claim key over `["symbolon v1
relay claim", name, log, n, H(event), time]` (`name` as field 8 gives
it). Having claimed, the relay itself carries the event, with its claim,
to the witnesses the policy before it names and stores it as the log's
next event once a majority co-signs. A later request for the same `(log,
n)` with another event gets 409 and the same record. The claim key is drawn once and kept in the relay's
store (`GET /claim-key` serves it), shared by the relay's processes. A
witness co-signs event `n >= 1` of a log whose policy names a sequencing
relay only with that relay's claim on exactly that `(log, n, digest)`, the
claim the last item of the co-sign request, `CBOR [log, E0, ..., En,
[time, sig]]`; without it, with a claim on another digest, sequence or log,
or under another key or name, it refuses (403) and the sequence stays
free. The relay named is the one in force after event `n-1` at that
event's own witness time, so every witness reads the same one whatever
its clock. `E0` needs no claim: its digest is the log id. A witness keeps
the claim beside what it co-signed and answers a second digest at that
sequence with 409 and CBOR `[digest, claim]`, what it holds.

So a holder of one key cannot show different events to different
witnesses: the relay claims one of them, and only that one is
co-signable. A malicious relay can stall the log (claim nothing, or claim
an event and serve it to no one) but cannot split a sequence unless it
signs two claims at one `(log, n)`, which are its two signatures over two
digests: a device whose claimed event a witness refuses, holding another
event under a claim of the same relay, reports "relay equivocation" with
both claims as the proof. A device that the relay answers with another
event's claim carries that event, which is valid and claimed, to the
witnesses and the relay itself (when the relay could not reach the
witnesses when it claimed), so that a key holder who claims a sequence
and stops cannot stall the log either, and reports which event
took the sequence (an authority event of one device, or a recovery, is
delayed and can be vetoed).

**What the relay cannot hold back (R3P-3).** A relay that refuses to
claim an event stalls the log; it must not decide a recovery that way. A
witness therefore co-signs event `n` of a sequenced log without a claim,
provided it holds nothing at `(log, n)` (no event co-signed there, so no
claim either), when the event is valid as always and is one of:

1. a `veto` with advisory time 0 of the pending event the kit filed (a
   `recover`, or the kit's escape below), signed per the log's rules;
2. a `set-policy` that changes or drops the sequencing relay and changes
   nothing else, signed by every device of the quorum that is not
   removed, while nothing the kit filed is pending;
3. the kit's escape: a `set-policy` signed by the kit alone (a kit party
   of the quorum whose key's digest is in field 6, and no device) that
   drops the sequencing relay, changes nothing else and carries advisory
   time 0. It is delayed by the recovery delay (four times after two
   vetoes, as a `recover`), is one at a time with `recover`s (neither is
   valid while the other is pending), and a device vetoes it as it would
   a `recover`, without a claim;
4. any event, once a delayed `set-policy` that dropped the relay has taken
   effect by the witness's clock (the policy in force after `n-1` at its
   own time still names it).

So a relay that is gone, or works with whoever holds the kit, stalls the
log for at most the recovery delay (the kit's escape, or the devices'
escape at once), and cannot keep a veto from the witnesses: devices and
the cosigner publish these events from the log they verified themselves,
never gating on the relay's `GET /log`, and take what the relay hides
from the witnesses (`POST /event` below; Section 13.4, R5-1). The
residual is a veto that reaches no witness at all (every witness
unreachable from the vetoing device and from the cosigner until the
delay has run): the cosigner still refuses the kit's release for a veto
it received in time, until a majority of the witnesses co-signed another
event at the veto's sequence, but whoever the recovery made a device of
the quorum can file that event. A
principal who still has a device keeps the relay by vetoing the kit's
escape. Without its relay, the log is exposed to the freeze of Section
20.4 until a `set-policy` names another (adding one is not a weakening).

*Splits.* A witness never co-signs two events at one sequence, so a
claim-less event can only compete with an event the relay claimed. At
most one claim-less event of kinds 1 and 3 exists at a sequence for a
given log before it (advisory time 0 and signatures outside the digest);
kind 2's content is chosen by the holders of every device together. With
an odd number of witnesses, two candidates at a sequence cannot freeze
it: once every witness has answered, one has a majority. A device sends
an event without a claim only when the relay gave it none, or claimed
another event that it then could not get witnessed; an honest relay
claims the first valid event it is shown, so a split needs a relay that
claimed one event and a device that could not reach it, or a malicious
relay together with the holder of a device key. **Residual:** with an
even number of witnesses such a split can freeze the sequence (two
against two); and a malicious relay working with the kit can freeze the
sequence at which the devices try the escape of kind 2 (three different
events at three witnesses). Neither releases anything: the cosigner's
fresh-head check (Section 13.4) fails closed on a frozen or contested
head. A new policy MUST name an odd number of witnesses (R4-6): `device
init`, `home init`/`home secure` and `device witnesses` refuse an even
one, and the log refuses a `set-policy` that takes an odd set to an even
one. A log that began with an even number before this rule still
verifies, and its owners SHOULD move it to an odd one.

**Lapsed claims (R3P-6).** A claim lapses once its event can no longer be
co-signed by any witness (it is invalid at witness time and at every later
time the log's state changes, so a witness whose clock is behind refuses
it too) and the witnesses' answers to `POST /head` show no majority could
hold it (those that co-signed it there and those that did not answer
together are not a majority, and none co-signed past the sequence), and
no sooner than five minutes after it was made. The relay may then claim
another event there (at most eight times per sequence), keeping each
claim write-once (`claim/<log>/<n>`, then `claim/<log>/<n>-g<k>`), and
answers with the lapsed claims as evidence: CBOR `[event, [time, sig],
[record, ...]]`, the records oldest first. A device that finds a witness
holding another event under a claim of the relay does not report
equivocation when the relay's answer carries that claim as lapsed, it was
made at least five minutes before the device's, and its event can no
longer be co-signed at witness time now; otherwise it does.

**What the relay asks the witnesses (R3P-4).** Anyone can make a log
naming any witness URLs, so before the relay calls a log's witnesses for a
claim it checks the event offline: valid as the next event at the last
event's witness time, or once everything pending has taken effect. It
calls no witness at a loopback, private, link-local or other internal
address (IPv4 literals, `localhost`, `.local`, `.internal`, and numeric
hosts in any other form than four decimal octets) unless started with
`--allow-private-witnesses` (tests), or named with `--allow-witness
HOST:PORT,...` (the household box of Section 20.5 passes its own
witness ports under each of its names and the witnesses the household
named, so a stranger's log cannot make it call another address on the
LAN); a log naming one is refused with 403 before any call, and so is a
device's sign-in to such a log. Host names are judged as written: one
that resolves to an internal address is not caught (R4-8, accepted: the
runtime offers no name resolution to check, and pin, an address before
connecting). What remains is a blind request: the relay learns whether
something answers there, never a response, since a time or a co-signature
counts only signed by the witness key the log names, and the log's own
events must be valid offline first. An operator on an internal network
should resolve such names outside it, or filter the relay's outbound
traffic. IPv6 literals are never called (a URL with more than one ":" is
not an endpoint). The relay runs at
most two claims of one log at a time (leases in its store, taken over
after two minutes; 429 beyond), starts no new round of witness calls
after 20 seconds (three witnesses at a time; the rest count as not
answering), and carries a claimed event to the witnesses one at a time
for at most 20 seconds.

`device init` pins its relay's claim key in `E0`'s policy, under the name
the device reaches the relay at. A log whose policy names no sequencing
relay (one made before field 8) is co-signed without a claim, as before,
and stays exposed to the freeze of Section 20.4 until a `set-policy`
names one: `symbolon device sequence DIR` makes it (signed by that device
alone, it is delayed, and may be vetoed, when the policy asks for more
devices; naming a relay never weakens a policy). A `set-policy` that drops
the sequencing relay weakens the policy (Section 8.2). Moving a log to
another relay is a `set-policy` naming the new relay, claimed by the old
one; a relay that refuses to claim it, or is gone, keeps the log where it
is until the escape above (signed by every device, or by the kit after
the recovery delay).

**Changing the witnesses.** `symbolon device witnesses DIR --add
HOST:PORT:KEY ... --remove HOST:PORT ...` makes a `set-policy` from the
policy in force with the witnesses named by `--add` added and those at the
addresses named by `--remove` taken out, every other field kept (the
sequencing relay of field 8 above all; `policy[1]` raised to the floor of
Section 8.2 when the quorum has grown past it). It is refused, before
anything is signed, when an address names no witness of the policy, an
added witness's key is not a P-256 point or is in the policy already,
two witnesses would share a key, fewer than three would remain, or an even
number would (so witnesses are added or removed two at a time, or replaced); and
unless each added witness answers `POST /time` for a fresh nonce with a
time signed under the key given (reached under the device's TLS trust
anchor), so that a mistyped address or key cannot leave the log needing a
witness that never answers. Signed by that one device, it takes effect at
once only when that is `policy[1]` devices and it does not weaken the
policy (Section 8.2); otherwise it waits out the recovery delay, during
which any device of the quorum may veto it, as a recovery. Removing,
replacing or moving a witness is always delayed, and with an odd number
of witnesses so is every change. The event itself is co-signed by
the witnesses of the policy before it; from the event after the one at
which the change is in force (Section 8.3), every device asks the new
witnesses: a device co-signs with the witnesses the verified log names,
not those it was set up with. Running the command again on another device
reports the change as done or pending instead of making a second one.

A witness co-signs with the witness time at which it checked the event:
its own clock, but never earlier than the last event's witness time, so a
witness whose clock runs behind does not co-sign a time that every agent
would refuse ("witness time went backwards") while it holds the sequence.
It records what it co-signed whole or not at all (a temporary file renamed
into place). A co-sign request is bounded (2 MiB, 2048 events); with the
signature limits of Section 8.3 its cost grows only with its size.

**Incremental requests (R3P-2).** A request that had to carry the whole
log would stop fitting once the log grew past those bounds (years of
events, or a stolen device padding it before its `remove-party` lands,
Section 8.2), and from then on no event could be witnessed. So a witness
keeps, per log, the verifier's state (Section 8.3) after the longest
stretch of the log from `E0` it has verified with its co-signatures, and
a request may carry only the events after it:

- `POST /cosign` with `CBOR [log, k, Ek, ..., En, ? claim]` (`k` an
  unsigned integer where the whole-log form has `E0`): the events from
  sequence `k` on, `Ek` to `En-1` with their co-signatures. The witness
  verifies them on top of the state it keeps, skipping those the state
  already holds (the last of these must be the state's last event, or
  409), then checks `En` as above. When the state it keeps does not
  reach sequence `k - 1`, or it keeps none, or it keeps the log past
  `En`, it answers 412 with `CBOR [next]`, the sequence after the last
  event it keeps (0 for none, and 0 when past `En`: send the whole log).
- `POST /catchup` with `CBOR [log, k, Ek, ..., Em]`: co-signed events
  only, verified the same way (from `E0` when `k` is 0) and kept, nothing
  co-signed; it answers `CBOR [next]` (or 412, 409, 403 as above). Each
  request stays within the bounds above, so a long log reaches a witness
  without state in parts.
- The whole-log form is still accepted, by every witness, and the
  witness keeps the state it reaches from it.

The kept state comes only from what the witness verified itself, from
`E0` or on top of a state it kept: a request says from which sequence its
events run, never what the state before them is, and the events are
checked against what the witness co-signed (409) as before. The state
only moves forward and is written whole (a temporary file renamed into
place, `state/<log>`); a state that does not read back is none, and the
witness asks for the log again. A client (device, relay, cosigner) first
sends the last two events from `n-1` (a witness that co-signed event
`n-1` verified and kept the log before it), and on 412 sends from where
the witness keeps the log: in one request when it fits (the whole-log
form from `E0`), else `/catchup` parts first; on 400 (a witness that does
not know these forms) the whole log. The answers only steer what is sent.
The usual request is then two events, whatever the log's length.

A witness answers, for a 32-byte nonce and a log id (`POST /head`, body
`nonce || log`), CBOR `[seq, digest, time, sig]`: the highest sequence of
the log it co-signed and the digest it co-signed there (an empty byte
string, and `seq` 0, when it co-signed none), and its time, signed with
its key over `["symbolon v1 witness head", log, seq, digest, nonce,
time]`. The cosigner uses it before a release or a re-share (Section
13.4), a device for the freeze alarm (Section 20.4), and both on every
view of the log, to find what the relay does not serve (Section 13.4,
"Notification").

A witness keeps each event it co-signs, without co-signatures, beside its
digest (at most 16 KiB; a larger one is not kept), and answers, for a log
id and a sequence (`POST /event`, body `log || seq` with `seq` 8 bytes
big-endian), CBOR `[event, [time, sig]]`: the event it co-signed there
and its co-signature, the answer it gave the co-sign request (404 when it
holds none). Anyone may ask, as for `POST /head`: what a log's witnesses
co-signed is what the relay serves to anyone who asks. The answer is
checked under the witness's key, and an agent takes an event from the
witnesses only with a majority's co-signatures on it and only when the
whole log then verifies, so a witness can withhold an event but never add
one. It stores one event per co-signed sequence, so the event adds a
bounded amount to what the witness already keeps (R5-1).

### 20.4 Fork and freeze detection (G17)

Parties exchange their highest verified heads at every contact and alarm
on a fork. A party that sees no newer witnessed head within a configured
interval warns that it may be frozen.

A witness co-signs one digest per `(log, seq)` and never another. Anyone
holding a key that can sign a valid next event (a device, a removed
device until the next re-share, the kit) can therefore show different
valid events to different witnesses, so that no event gets a majority at
that sequence and the log can never grow again. When the witnesses refuse
a device's event, the device asks each of them how far it co-signed the
log (`POST /head`); if no digest at that sequence can still reach a
majority, counting every witness that did not answer or co-signed nothing
there as free, it reports "log frozen at sequence n" as a possible attack
instead of a generic failure.

With a sequencing relay (Section 20.3) this cannot happen: a witness
co-signs at `n` only the event the relay claimed there, or the one
claim-less event the relay must not hold back, so at most two events per
sequence are co-signable and with an odd number of witnesses one gets its
majority once every witness is asked. The freeze needs the relay to sign
two claims at one sequence (not one that lapsed), which the device
detects and reports with both claims, or the residuals of Section 20.3;
the freeze alarm stays for those and for logs without a sequencing relay.

**Residual.** A log whose policy names no sequencing relay (made before
policy field 8) can still be frozen until a `set-policy` names one; a log
frozen before that stays frozen. Excluding removed parties from signing
rules (Section 8.3) narrows who can cause it. A relay that claims nothing
stalls the log (Section 3.3).

### 20.5 Symbolon Home

A household MAY run its services on one box it owns (a NAS, a small
computer): the relay, a cosigner per principal, one witness, and pairing.
The box makes its own certificate authority (P-256, 20 years) and a server
certificate under it (10 years) for the names and addresses its devices
use; no public CA or domain is involved. It listens on one address (the
first it is set up for, unless told another; a container publishes its
ports on one host address only). A principal is invited with a one-time
code (128 bits, a day) that the box shows as a QR code:

```
symbolon://pair?h=HOST&p=PORT&c=CODE&f=BASE64URL(SHA-256(server certificate DER))
```

The device connects to `https://HOST:PORT` and MUST accept only a server
certificate whose SHA-256 is `f`, before sending the code, so a network
attacker can neither read the code nor pose as the box. The link is a
bearer secret: whoever uses it first pairs as the principal, and the
interface says so. `GET /setup?c=` returns the relay, the principal's
cosigner keys, the witnesses, the box's CA certificate (and a hosted
witness's, when one is used), which the agent then trusts for TLS (Section
20.2), and a fresh pair token; the box spends the code at that first
request, with an exclusive create, so the setup is given once. `POST
/pair?c=&t=` with that token and the keys `device new` printed pins the
device at the principal's cosigner as the inception party (Section 11.1
step 2, the out-of-band comparison being the QR code), once.

**Witnesses outside the box.** The box runs fewer than a majority of the
witnesses it gives a principal: one, with at least two outside it (a
household computer running a witness, with a certificate under the box's
CA, or a hosted witness), named when the box is set up. So the box alone
can neither co-sign an event nor answer a head for a log (Section 20.3).
The rule is checked at setup (`on_box * 2 < total`); the witnesses a
principal was given are recorded with their cosigner.

**Keys at rest.** The box seals every secret it holds, the cosigners'
keys (their root keys, shares, kit halves, vault OPRF shares, duress keys)
and mail sessions at the relay, its witness's key, its CA's and its server
certificate's, every object of its relay's directory store (the relay's
claim and challenge keys, sign-in sessions, mailboxes, logs and blobs) and
its alert channels' settings (SMTP and ntfy credentials), under one box
key (AES-256-GCM), and seals the box key to the box's TPM (a TPM-held HMAC key
over a salt), or, without one, to a passphrase (Argon2id). The box key is
unsealed into memory (a tmpfs) when the box starts and nowhere else; a
cosigner that cannot reach it neither reads nor writes a secret file.
Each file is sealed for its path below its sealed directory (the
associated data is "symbolon v1 home sealed file" || 0x00 || that path;
format "SYMBSEA2"), so a sealed file put under another name, a share
of one epoch where another's is, one relay object where another is,
does not open (R4-9). A sealed directory stays sealed when the pointer
to the box key is taken from it (a mark beside it, the box's sealed key,
or its sealed root or challenge key says so): it then writes nothing and
opens nothing, and in a sealed directory a secret left or planted in the
clear is never read. Files sealed before under one constant (format
"SYMBSEAL") are sealed again for their paths once, at the first `home
serve` after the update; after that the old format opens nowhere. The
marker that says so, `seal/format`, is itself sealed for its path (R5-7):
it cannot be forged, and when it is missing or does not open while the
box's files are sealed already, nothing is opened in the old format or
sealed from the clear again (a warning says the disk was changed). The
cosigner's state (`state.cbor`, the vetoes it holds and their marks) is
sealed too, for its integrity: a state file planted or put under another
name reads as nothing. A rollback of one file to an older copy of itself
is not detected. A
copy of the disk or of the box's data folder alone does not sign; with
the TPM or the passphrase it holds every principal's cosigner, and with a
principal's recovery kit as well, that principal's identity (t parties,
Section 3.3). Setup recommends a kit passphrase (Section 10.6) for that
reason. Whoever holds the running box and one of a principal's devices
still needs the device's PIN (Section 9.1).

**Boxes set up before these rules** keep their keys unsealed and run all
three witnesses. They keep working; `home serve`, `home invite`, the
setup the app reads (`secure`, `reminder`) and `home status` say so until
`home secure` seals the keys and names witnesses outside the box for
principals invited from then on. Principals paired earlier stay on the
box's three witnesses (the box alone a majority, able to present a forked
log to devices with no other contact) until a set-policy from their
devices moves them: `home secure` prints the `symbolon device witnesses`
command (the witnesses outside the box added, the box's second and third
removed, Section 20.3) that one of each such person's devices runs. It
removes witnesses, so it waits out the recovery delay and any of that
person's devices can veto it (Section 8.2); the box's witnesses co-sign
it, so a box that refuses keeps the person where they are (a stall, not
a fork). The reminder names a person until their cosigner's verified copy
of their log names witnesses the box runs fewer than half of (Section 3.4).

---

## 21. Agent attestation

### 21.1 Evidence

The platform's attestation of the DK (TPM2_Certify by an AK whose EK
chains to the manufacturer, or the platform's equivalent), and the agent
build's signed provenance record with a measurement binding the running
binary to it where the platform measures it.

### 21.2 Uses

REQUIRED within the quorum: enrollment (Section 11.1), guardian approval
(Section 13.3), and the cosigner's acceptance of a new device. OPTIONAL
and off by default toward RPs, with per-RP consent.

### 21.3 Verifying services

Before relying on a cosigner, issuer or witness that claims to run in a
trusted execution environment, the agent MUST verify its evidence against
pinned measurements, bound to the channel.

### 21.4 Agent updates

An agent update is the most direct way to compromise every principal at
once (A-15). An agent MUST install an update only if:

- it is signed by a threshold of the project's release keys;
- it appears in a public transparency log, with an inclusion proof;
- its provenance record reproduces: independent rebuilders have published
  matching hashes (for Resid, from a compiler checked by diverse
  double-compiling).

Updates roll out in stages, and each device's enrollment policy (Section
11.1) and the cosigner's acceptance policy pin the builds they accept, so
a device running a build absent from the log is refused by its peers.

---

## 22. Platform integration

### 22.1 Credential provider

The agent registers as a passkey provider through each operating system's
credential-provider interface where one exists, and as a CTAP 2
authenticator (hybrid transport, USB/HID emulation where permitted)
elsewhere. The browser extension, where needed, holds nothing and forwards
requests over native messaging.

On Linux there is no such interface for browsers; the browser extension
carries passkeys there (22.5.1). On Android 14+ the app is a Credential Manager provider. The system asks
it which passkeys it holds for an RP, answered from public data without
the PIN; choosing one opens the agent-owned passkey screen, which shows
the RP ID, the account and the requester's origin as Android reports it
(a browser's page only for browsers on the privileged-browser list, else
the app's `android:apk-key-hash`), takes the PIN (so UV is truthful), and
has the agent form the response (`device webauthn register | assert`,
Section 10.4). A browser supplies its own `clientDataHash`; for an app the
client data is formed by the provider. Cross-device sign-in (hybrid, the
QR code a computer shows) reaches the provider through the platform where
the platform routes it to third-party providers.

### 22.2 Consent outside the page (G14)

No credential, code or attribute is released into a page without a gesture
in agent-owned interface outside the page's DOM showing the origin (and
frame origin) as the browser or OS reports it. No fill on in-page clicks;
no fill into frames of another origin, except card fields into a pinned
payment processor's frame (22.2.1). The clipboard is avoided; where used,
content is marked sensitive and cleared within 30 seconds.

#### 22.2.1 Payment processor frames

Checkouts commonly put the card number, expiry and security code in a
cross-origin iframe served by the payment processor (hosted fields), so
that the merchant never handles the card. Refusing every cross-origin
frame would make card fill impossible on most checkouts and push the
principal to the clipboard, which is worse. The exception is narrow:

- Only card fields (`cc-number`, `cc-exp`, `cc-exp-month`, `cc-exp-year`,
  `cc-csc`, `cc-name`) may go into a frame of another origin, and only if
  that frame's origin, as the browser reports it, is exactly one of the
  pinned processor origins. No suffix or pattern matching. Login fields
  never go into another origin's frame.
- The pinned list ships with the agent and changes only with a release:
  `https://js.stripe.com`, `https://assets.braintreegateway.com`,
  `https://checkoutshopper-live.adyen.com` and its regional hosts (`-us`,
  `-au`, `-apse`, `-in`), `https://web.squarecdn.com`. Each entry is
  confirmed against the processor's documentation before a release.
- The consent window names the page's origin and, separately, every
  processor frame that will receive a field. The principal approves both
  in one gesture.
- The page's own frame may receive card fields too (a merchant that takes
  cards directly). A frame of any other origin receives nothing.

### 22.3 Migration and credential exchange

A principal arrives with credentials held elsewhere: a password manager,
a platform's passkey provider, a browser, hardware security keys, an
authenticator app. Symbolon MUST be adoptable without the principal
re-entering anything and without any relying party's involvement, and MUST
NOT lock the principal in.

**Sources.** In order of preference:

1. **FIDO Credential Exchange (CXP/CXF).** From any provider that
   implements it, the agent imports passwords, passkeys, TOTP seeds, notes
   and the other CXF item kinds over the CXP channel, without a plaintext
   file.
2. **The source's own export format.** Until CXP is widely available, the
   agent reads the documented export of each widely used manager (CSV and
   JSON exports, KeePass KDBX, browser password CSV). Each format has one
   importer in the core, with no `filesystem` or `network` authority of its
   own; the bridge hands it the file's bytes. The agent then offers to
   overwrite and delete the export file and says that a plaintext export
   may persist in backups or the source's download history.
3. **Re-registration.** Passkeys a provider will not export (platform
   providers without CXP, and every hardware-bound key) cannot be moved.
   The agent records the relying party as *to migrate* and registers a
   Threshold passkey there by recipe or at next sign-in (Section 26.5,
   methods 2 and 3). Hardware security keys are left registered as
   additional credentials unless the principal removes them.

**Import is untrusted input** (the file or provider may be compromised or
malformed):

- importers are fuzzed (Section 23.3), bound in size, and refuse rather
  than repair a malformed record;
- an imported item becomes an ordinary vault item only through a vault
  update the importing device signs (Section 18.4); nothing imported
  changes the identity log, the quorum or the policy;
- origins in imported items are **unconfirmed** until the principal
  consents to a fill at that origin (Section 22.2). An unconfirmed origin
  is not used to fill without consent and is not part of the intersection
  a recipe may visit (Section 26.4), so a crafted import cannot widen where
  a recipe or a fill may go;
- imported passkeys become Synced-profile keys (Section 5.2) and are
  marked for re-registration as Threshold; imported TOTP seeds, SSH keys
  and attribute credentials keep their kind; each item records its source
  and import time in the vault.

**Procedure.**

1. **Import** from the sources above into a new vault version.
2. **Assess.** Breached, weak and reused passwords are flagged (Section
   26.1); the principal is asked once to mark high-value items and,
   optionally, to choose the duress subset (Section 14.2).
3. **Coexist.** Until the principal retires the source, both stores may
   be in use. During coexistence the agent MUST NOT rotate an imported
   item at its relying party (rotation would leave the source holding a
   dead password the principal may still use), except with the principal's
   per-item or blanket consent. A repeated import merges by item: an
   incoming record that differs from the vault's is written as a new item
   version with the vault's previous value kept in history; nothing is
   silently overwritten or dropped.
4. **Upgrade.** In order of the value marks: register a Threshold passkey
   where the site supports passkeys and retire the password (Section 26.6),
   replace imported passkeys with Threshold ones (Section 26.5), and
   rotate passwords the source held (Section 26.3), each verified before
   the old credential is dropped.
5. **Retire the source.** The agent shows which items are still only in
   the source's form (not yet rotated or re-registered). Secrets the source
   held stay exposed to it, and to its sync service, until they are
   rotated; the agent says so and schedules their rotation once the
   principal confirms retirement.

**Organizational and shared vaults** (team or family plans) migrate into
shared collections (Section 19): one member imports and the collection's
key is wrapped to the members' log-verified keys. Membership is not
imported from the source; each member is added from their own log.

**Identity providers and credential services** (single sign-on, enterprise
identity providers, account-recovery services) need no special path: the
principal registers a Threshold passkey at the identity provider as at any
relying party, and removes the old factors as that provider's policy
allows. Accounts that sign in through an identity provider follow it.

**Export.** Leaving Symbolon is supported by the same mechanisms: Synced
keys, passwords, TOTP seeds, notes and attribute credentials export
through CXP/CXF. Threshold credentials are **not exportable** (Section
10.3); an export lists the relying parties at which to register the new
provider's credential, never a private key.

### 22.4 Applications

Local socket readable only by the principal's user, peer authenticated by
process credentials; the agent shows which executable asks. An
application that keeps its own keys (Hythe, the principal's journal, is
the first) uses the socket to take its control plane from the quorum:
who the parties are, when they change, what recovery is under way,
whether the current unlock is under duress, and a cosigner grant before it
releases one of its own shares. It never receives a Symbolon secret, and
Symbolon never carries the application's keys or shares (22.4.4).

#### 22.4.1 The socket and who asks

`symbolon app serve DIR [SOCKET]` serves the socket, by default
`$XDG_RUNTIME_DIR/symbolon/app.sock`, in a directory only the user can
reach (the agent refuses to listen otherwise). It reads a PIN line on
standard input: a PIN unlocks the device for the session (Section 9.1),
an empty line serves it locked, with the unlock-dependent methods
answering `locked`. The session ends, and every secret is wiped, on the
lock rules of Section 9.3, at the latest after the auto-lock interval
without a request.

For each connection the agent:

1. reads the peer's pid and uid from the socket (`SO_PEERCRED`) and
   refuses another user;
2. identifies the executable by the SHA-256 of `/proc/PID/exe`, the file
   the kernel runs, never by a name or path the process gives;
3. looks it up in the principal's allow list. An entry, made with
   `symbolon app allow DIR NAME EXECUTABLE GRANT... [--name-only]` (with
   the real PIN; the duress PIN is refused as a wrong one is), holds a
   name, the path, the file's SHA-256 and the grants: `log`, `duress`,
   `grant:PURPOSE`. An executable not on the list, or asking beyond its
   grants, is refused (status 1);
4. shows who asked: each request is written, with the name, pid, path and
   method, to the agent's audit file `DIR/app-audit` and its standard
   error, which the Symbolon app shows.

An update of the application changes its digest, and the principal allows
it again. Identity by path would accept a replaced binary.

**Application keys.** An application that keeps secrets can prove who it
is instead: it holds an Ed25519 key, sealed with its own secrets, and the
principal allows it with `symbolon app allow ... --key PUBKEY`. On each
connection it asks for a challenge (`{1: "challenge"}`, answered with 32
fresh bytes) and sends its request with field 4, `{1: public key, 2:
signature}` over `["symbolon v1 app proof", challenge]` followed by the
request without its proof. A request with a proof is matched only by that
key, and one whose proof does not verify is refused; an entry with a key is
never matched by process name. This is a real-time check on one machine,
so a classical signature is enough: nothing an adversary records helps it
later. The key is as strong as the application's keeping of it: Hythe
keeps its app key in its sealed store, which a process of the same user
cannot read while Hythe is not dumpable and its store is locked.

**Hidden executables.** The kernel hides `/proc/PID/exe` from processes of
the same user when the peer is not dumpable, and a program that keeps
secrets makes itself so: every Resid program in secret mode does, Hythe
included, so that no process of the user can trace it or read its memory.
The agent then cannot read what the peer runs. It matches such a peer only
against an entry the principal allowed with `--name-only`, by the process
name (`/proc/PID/comm`, the executable's file name), and the audit line
says "by process name only". A process name is whatever the process sets,
so without a key, for these applications the allow list records consent
and nothing more; the grants it gives are the ones the principal chose for
that name. An application key (above) removes that limit, as would the
platform: a Linux security module label (`SO_PEERSEC`) where one confines
the application, or, on Android, the calling package and its signing
certificate (Section 28, item 19).

On Android the agent service checks the calling app's package and signing
certificate, as for SSH (Section 16.1.1), in place of the digest.

On Linux any program running as the same user can trace an allowed
application or edit the allow list. The list records the principal's
consent; it is not a boundary against malware running as the user (A4),
which the threat model leaves to the quorum (Section 3.3).

#### 22.4.2 Messages

A frame is a 4-byte big-endian length and one deterministic CBOR map of
at most 1 MiB. A connection carries one request and its response, except
`subscribe`, whose connection stays open for its events.

```cddl
app-request  = { 1 => tstr, 2 => uint, ? 3 => { * uint => any } }   ; method, request id, arguments
app-response = { 2 => uint, 4 => app-status, ? 5 => any }           ; request id, status, result
app-event    = { 2 => 0, 6 => tstr, 5 => any }                      ; a subscription's event and its body
app-status   = 0     ; ok
             / 1     ; refused: executable or grant not allowed
             / 2     ; locked: this method needs the unlock
             / 3     ; unavailable: the log does not verify now, or the cosigner did not answer
             / 4     ; unknown method or malformed arguments

head-info = {
  1 => log-id,
  2 => uint,                                 ; sequence of the head
  3 => digest,                               ; H(head event)
  4 => suite,
  5 => uint,                                 ; epoch
  6 => uint,                                 ; t
  7 => digest,                               ; the epoch's transcript digest (quorum field 5)
  8 => [+ party-info],
  9 => uint,                                 ; the witness time of the head event
  10 => [* pending-info],
  11 => uint,                                ; consecutive vetoes of recoveries (2 or more: contested, 13.4)
}

party-info = {
  1 => party-id,
  2 => uint,                                 ; kind, as Section 7
  3 => tstr,                                 ; label
  4 => bstr .size 65,                        ; authentication key, SEC1
  ? 5 => bstr .size 2624,                    ; LK (suite 2)
  ? 6 => bstr .size 1600,                    ; KK (suite 2)
}

pending-info = {
  1 => uint,                                 ; sequence of the delayed event
  2 => uint,                                 ; its body tag (Section 8.1): 6 recover, otherwise a delayed authority event
  3 => uint,                                 ; witness time at which it takes effect without a veto
}

recovery-event = {
  1 => uint,                                 ; sequence of the delayed event
  2 => uint,                                 ; its body tag
  3 => "pending" / "vetoed" / "effective" / "ended",
  4 => uint,                                 ; witness time at which it takes effect
  5 => bool,                                 ; contested
}
```

#### 22.4.3 Methods

| Method | Arguments | Grant | Needs unlock | Result |
|---|---|---|---|---|
| `hello` | | none | no | `{1: 1 (API version), 2: name, 3: [* grant]}` |
| `log_head` | | `log` | no | `head-info` |
| `subscribe` | `{1: [+ "epoch" / "recovery"]}` | `log` | no | `head-info`, then events |
| `recovery_status` | | `log` | no | `[* pending-info]` |
| `duress_state` | | `duress` | yes | `{1: bool}`: restricted |
| `cosign_grant` | `{1: purpose, 2: bstr .size 32}` | `grant:PURPOSE` | yes | the grant (Section 12.5): `{1: signed bytes, 2: ES256 signature, 3: composite signature or empty, 4: restricted, 5: time, 6: session id}` |

- **`log_head`** is the agent's latest verified head (Section 8.3): the
  agent verifies the log at least every 60 seconds and at least four
  times per recovery delay (as Section 13.4 asks of devices), and answers
  `unavailable` once its head is two intervals old. A head behind the one
  it holds, or another at the same sequence, is not taken (Section 8.4). An application MUST
  treat a lower sequence or a lower suite than one it saw as an attack and
  stop, as the agent does (Section 8.4).
- **`subscribe`** sends the current head, then an `epoch` event (a
  `head-info`) whenever the epoch or its transcript digest changes (a
  re-share, or a recovery taking effect), and a `recovery` event
  (`recovery-event`) whenever a `recover` or delayed authority event
  appears, is vetoed, or takes effect, each from a verified head only; one
  filed and vetoed between two checks is reported pending, then vetoed,
  and one filed and taken effect between two checks (a confirm right after
  it) pending, then effective. The verified head keeps each delayed event
  that took effect, as it was pending, for this. An event a recovery ended
  when it took effect (Section 13.4) is reported `ended`: it never took
  effect.
  On subscribing, each event pending at the head is reported pending. The
  agent never forwards what the sync service claims.
- **`duress_state`** says whether the current unlock is the duress profile
  (`restricted`), and nothing else: not which of Symbolon's credentials or
  items the subset holds, not when the window opened, not the contacts.
  An application needs only that bit: under it, it opens its own duress
  subset (for Hythe, the `AUK_d` keyring) and refuses lasting changes the
  way Section 14.3 does, with refusals that look like transient failures.
  It MUST NOT display the bit. The answer has the same size and timing in
  both profiles.
- **`cosign_grant`** asks the cosigner for a grant (Section 12.5) for the
  application's own request digest, signed by this device's DK, or by the
  duress sub-key under the duress profile. The agent checks the grant
  under the cosigner's keys, and that its restricted bit is this unlock's,
  before it hands it on. A refused or unanswered request is
  `unavailable`, whatever the cause, as in Section 14.3.

#### 22.4.4 What an application holds

The application keeps its own keys and shares and moves them over its own
post-quantum channel, encapsulated to keys reached from `head-info`: a
party's KK (suite 2), or a key the application bound in its own log under
the party's LK. Symbolon never carries them, and in particular never
inside a suite-1 HPKE envelope, which A11 could open later.

It never receives the PIN, a share of `x`, the chain code, the vault
keys, a credential, a relying party, the duress subset or the cosigner's
records.

**Hythe (informative).** Hythe's ARCHITECTURE section 6.1 maps onto this
API as follows. Its quorum parties are `head-info`'s parties, and its
re-share binds `head-info` field 7 under its own hybrid device keys. An
`epoch` event starts a Hythe re-share of its account key to the new
parties at the new `t`, a `recovery` event drives its own recovery
handling, and `duress_state` picks `AUK` or `AUK_d`. To unlock, a Hythe
device builds its share request `R`, asks `cosign_grant("hythe unlock",
H(R))`, and sends `R` with the grant to its parties; the party that stands
for the cosigner (Hythe's own service beside Symbolon's cosigner, holding
Hythe's share for that party) releases only against a valid grant, and
only the `AUK_d` share against a restricted one. Hythe's share for the kit
is encapsulated to the kit's KK, which the kit seed derives (Section
6.3.2), so a kit recovery opens Symbolon and Hythe together.

### 22.5 Browser extension

The extension holds nothing (no vault data, no PIN, no keys, no cache of
values between fills). For fills it runs no code in pages until the
principal asks; for passkeys one small script runs in every page from the
start (22.5.1), and it only passes the page's own requests on. Its parts:

1. **Trigger.** The toolbar button or its shortcut (Ctrl+Shift+L). Both
   belong to the browser's own interface, so a page cannot synthesize
   them. Nothing is filled on page load or on a click inside the page.
2. **Scan.** The extension injects its field finder into every frame of
   the tab. Each frame reports the autocomplete kinds of its visible
   fields (`username`, `email`, `current-password`, `new-password`,
   `one-time-code`, the card kinds of 22.2.1). Fields without an autocomplete token are classified by name,
   label and position. Each frame is labelled with the origin the browser
   reports for it (`webNavigation`). A frame whose own report disagrees
   is dropped.
3. **Request.** The extension sends the agent `{type: "fill", id, top,
   frames: [{frame, origin, fields}]}` over native messaging (host
   `dev.symbolon.browser`). The browser starts the agent for the
   extension's ID only (`allowed_origins`, `allowed_extensions`). Messages
   are a 32-bit little-endian length and UTF-8 JSON, at most 1 MiB. Any
   program of the same user could run the host itself, so the host refuses
   to start unless its first argument is an extension origin (Chromium) or
   its second is the add-on ID (Firefox). Same-user code can fake those
   arguments, so the consent window's caller line (item 5) is the real
   check.
4. **G14 check (agent).** The top origin must be `https://host[:port]` in
   lower case, or `http://localhost` / `http://127.0.0.1`. Each frame is
   cut to the kinds 22.2 and 22.2.1 allow, and frames left with nothing
   are dropped. If no frame remains, the agent refuses without showing
   anything.
5. **Consent (agent-owned).** The agent opens the consent window, the
   app run as `--fill-consent REQUEST`. The request file is mode 0600 in
   `$XDG_RUNTIME_DIR` (the agent refuses if that is unset, rather than
   use a shared `/tmp`). It holds no vault data, only the origins, the
   field kinds, a loopback port the agent listens on for this one request,
   and a 256-bit one-time token, which is kept out of argv. As it opens,
   the window connects to the port and sends the token. The agent drops
   any connection that does not send the token within 2 seconds and keeps
   waiting, so a local process that connects first cannot block the
   window. The window shows the page's origin, every processor frame, and
   the program that started the host. It finds that program itself from
   `/proc` (the owner of the listening socket, then that process's parent
   executable), so a caller cannot choose what is shown, and it warns
   when the program is not a browser. It takes the PIN and offers only
   the matching items: logins whose stored site covers the page (step 6),
   or cards; the only match is chosen, and Enter fills it. The principal
   chooses one. The window opens the item with the agent (for a fill the
   agent gives only what a fill uses, and a login's current one-time code
   instead of its TOTP key) and sends its fields on the same connection.
   It sends only the fields its type fills: for a login the origin,
   username and password, and the current code when the page has a code
   field; for a card the holder, number, expiry and code. It never sends a
   card PIN, notes, custom fields or a TOTP seed. Where the page has a
   `new-password` field, the window also offers to create a login for the
   page's origin: a generated password, saved in the vault first and
   filled only once saved, so a password is never set at a site without
   being kept. Only such a just-created password goes into `new-password`
   fields; a stored one never does. The agent waits
   up to 5 minutes, then closes the connection. The window then marks the
   request expired and sends nothing, so nothing goes to a port the agent
   no longer holds.
6. **Item check (agent).** The item's type must be the one offered. A
   login's stored origin must cover the page's origin: the same origin,
   or a subdomain of the stored host with the same scheme and port, after
   a leading `www.` of the stored host is dropped. A login saved for
   `proton.me` fills at `account.proton.me`; one saved for
   `login.example.com` fills neither `example.com` nor `mail.example.com`.
   A stored host without a dot, or an IP address, covers only itself.
   Frames still follow 22.2: only frames of the page's own origin (or a
   pinned processor's, for cards) receive anything. The values
   are `Secret` in the agent from the moment the answer is parsed. The
   socket buffer and the answer's text lines before that are plain
   memory, not wiped. The values are declassified once, when the reply to
   the browser is written, and only for the kinds each frame asked for. The reply is `{type: "fill", id,
   fills: [{frame, values: {kind: value}}]}`, or `cancel`, or `error` with
   a reason the button's tooltip shows.
7. **Fill.** Before filling, the extension checks that the tab is still
   at the same top origin. It targets each frame by the document it
   scanned, where the browser reports document IDs (Chromium), so a frame
   that navigated is not filled. Elsewhere it targets the frame ID, and
   the origin check that follows still applies. Inside the frame it
   checks `location.origin` against the approved origin once more. Values
   are set the way typing sets them (native setter, `input` and `change`
   events). Selects for month and year are matched by value or text.
   Values are not kept after the call.

Where the browser is not involved (Android apps, and browsers on
Android), Android autofill (22.6) and the passkey provider (22.1) apply
instead. The extension is for desktop browsers. Every fill also follows
22.7. A page can still read values once they are in its fields: the
guarantees above are about which page gets them and whether the
principal approved it, not about what the page then does.

#### 22.5.1 Passkeys in the browser

On a desktop, where no operating system interface lets a passkey provider
serve the browser (22.1), the extension carries passkeys, as other
password managers' extensions do:

1. **In the page.** `webauthn.js` runs in every https page's top frame
   (and loopback http), in the page's own world, from document start. It
   wraps `navigator.credentials.create` and `.get`: a modal request with
   `publicKey` options is passed, in WebAuthn's JSON form, to
   `bridge.js` (the extension's world) and on to `background.js`; a
   conditional request (the browser's autofill list), any other kind and
   any request from a frame inside another page stay the browser's. The
   script keeps nothing and decides nothing: a page can read or replace it,
   and gains only what it could already do, asking for a passkey for
   itself. It answers with an object the page uses as a
   `PublicKeyCredential`, rejects with `NotAllowedError` when the person
   cancels, and otherwise calls the browser's own function, so a security
   key or another manager still works.
2. **The origin.** `background.js` takes the page's origin from the
   browser (`sender.url`, and `sender.origin` where the browser gives it,
   which must agree, and the tab's own URL), never from the page, and
   answers "fallback" for a frame that is not the tab's top frame. It sends
   the agent `{type: "passkey", id, op, origin, request}` over native
   messaging and sets the toolbar badge while the Symbolon window has it.
3. **The host.** The agent's host (`nmhost.resid`) refuses an origin that
   G14 would refuse for a fill (it answers "fallback" before showing
   anything), takes the same one-at-a-time lock as a fill (22.7 item 3),
   and opens the consent window, the app run as `--passkey-consent
   REQUEST`, with the same request file, port and one-time token as 22.5
   item 5.
4. **The window.** It is the Android passkey screen (22.1) with another
   way in: it checks that the origin may use the RP ID (the RP ID is the
   origin's host or a suffix of it, over https or localhost), forms the
   client data itself from the browser's origin (`type`, the page's
   `challenge`, `origin`, `crossOrigin: false`), offers the Symbolon
   passkeys for that RP ID the page allows (a choice when there are
   several; an allowed ID of Symbolon's form that this device has not
   synced yet is offered too, 10.3.1), takes the PIN, has the agent sign
   with the cosigner, and shows the signature's progress, Cancel, Retry and
   failures as 10.4.1 says. When Symbolon has no passkey the page may use,
   it answers "fallback" without showing anything; it also offers "Use
   another passkey or security key". It sends `ok passkey` and the
   response's JSON in hex, `ok fallback`, or `cancel`.
5. **The answer.** The host checks that the answer is one of those and
   returns it. A response holds nothing secret (an assertion, or a new
   credential's public key and attestation of format `none`).

Registration works the same way: the window makes the credential (10.3)
and records the account, as on Android.

### 22.6 Android autofill

On Android 8 and later the app is also an autofill service
(`AutofillService`): logins, cards and one-time codes for apps and for
browsers that hand autofill to a third-party service. It follows 22.2:
nothing leaves the agent without the principal's gesture in agent-owned
interface that shows, as the platform reports it, where it goes.

1. **Locked offer.** A fill request is answered without opening the
   device and without vault data: one entry, "Fill with Symbolon", which
   the system presents (a dropdown, or an inline suggestion the keyboard
   shows). It names no item, account or site, so neither the requesting
   app nor the keyboard learns what the vault holds. Choosing it opens the
   fill screen (item 4) through the entry's own authentication intent (a
   locked dataset, so the item chosen there fills at once); a
   tap on the system's entry cannot be made by the requesting app. The
   service answers only for fields it classifies as login, card or
   one-time-code fields (autofill hints, input type, then id and hint
   text), and never for a view the request reports as not visible.
2. **The requester.** It is the package of the activity holding the
   focused field, with its signing certificates as the package manager
   reports them. Its identity is `android:apk-key-hash:` and the base64url
   SHA-256 of the signing certificate, with the package name.
   - A browser on the privileged-browser list (22.1), matched by package
     and by a certificate the list marks as a release build (a debug or
     `userdebug` key, such as the platform test key, is one anyone can
     sign with, so it never counts and is not shipped), also reports a
     page: the origin is the scheme and web domain the request gives for
     the focused field, `https://host[:port]`, or `http://` only for
     `localhost` or `127.0.0.1`, as in 22.5 step 4. A page on any other
     scheme, or one whose scheme the request does not give, is refused:
     it names no site, so no login is offered there; `http` is never
     taken for `https`. The platform's compatibility mode is used only
     for browsers on that list.
   - For any other app, every web domain in the request is ignored. An
     app's WebView shows whatever page the app chooses, and the app can
     read what is filled into it (the AutoSpill attacks, Black Hat Europe
     2023), so a page inside an app is never treated as that page's site.
3. **What may fill where.** A login is offered
   - in a privileged browser, when its stored origin covers the page's
     origin (22.5 step 6);
   - in any other app, only when the login was saved for that app (its
     package and `android:apk-key-hash`, item 6), when the principal linked
     it to that app in Symbolon (item 8), or when its stored site names
     that app in Digital Asset Links: the site's
     `https://HOST/.well-known/assetlinks.json`, fetched by Symbolon
     directly from that host over TLS, without redirects and at most
     128 KiB, lists `delegate_permission/common.get_login_creds` for an
     `android_app` target with that package and certificate fingerprint.
     The file covers only a login saved for that very host (`https`, no
     port, a leading `www.` aside on either side): unlike a page in a
     browser, a subdomain's file never reaches the parent site's login,
     since a subdomain may be a hosting customer's or one team's.
     Only the sites the app itself claims (its manifest's
     `asset_statements`) are looked up, never every site in the vault,
     which would tell the network what the vault holds. The file is
     untrusted input; a fetch that fails or does not list the app means
     no link. A result is cached for at most 24 hours. No third-party
     lookup service is asked. The app, not the agent, does this: it is the
     app that learns the requester's package and certificate from the
     platform, so the agent could only repeat the app's word.

   No other login is offered: there is no search and no manual choice of
   an item for an app or page that matches none, since that choice is how
   a lookalike app obtains a password. The fill screen says that nothing
   is saved for this app or site, and offers only to save a new login
   there, or to link one later from the item in Symbolon (item 8). A card is offered in any app or privileged browser, for card
   fields, once the principal has seen the requester on the fill screen;
   its PIN never fills.
4. **The fill screen** is an activity of the app, outside the requesting
   app's process. It shows the requester (item 2) first, opens the device
   as 22.7 requires, then lists the items item 3 allows, the only match
   preselected. The answer is a dataset with the chosen item's values for
   the request's classified, visible fields only: a login's username and
   password, a card's kinds of 22.2.1, and for a one-time-code field the
   current code (22.7 item 5). The screen is `FLAG_SECURE`, hides other
   apps' overlay windows (Android 12 and later), and ignores touches while
   anything covers it; before Android 12, a touch made while it is
   obscured is refused.
5. **Duress.** Under the duress PIN, only the duress subset (14.2) is
   offered and saved to, with the same screens and timing.
6. **Saving.** After an app commits a form with a password, the system
   may ask the principal to save it, in the system's own prompt. Saving
   opens the fill screen with the requester (item 2) and writes only once
   the principal confirms and the device opens: a new login, or, when
   the principal chooses one, a new version of a matching login with its
   previous password kept as a hidden field (22.3, Coexist). No login is
   chosen for update by default, so another account's password is never
   replaced without a tap. A login saved in a privileged browser records the page's
   origin. One saved in any other app records the app's package and
   `android:apk-key-hash`, and fills only in that app. A save releases
   nothing, so it needs no match; an unconfirmed save is dropped.
7. **Security keys.** The app relays CTAP 2 between the agent's
   `SYMBOLON_FIDO_SOCKET` (9.4) and a security key over NFC or USB. The
   relay only passes messages: the agent checks every assertion as 9.4
   requires, so a relay that alters one opens nothing.
8. **Linking a login to an app.** Many apps are not named in their
   site's Digital Asset Links. The principal may link a login to an app
   from the login's page in Symbolon ("Use in an app"), never from a fill:
   the in-the-moment choice a requesting app prompts is what item 3
   forbids, while a link is made deliberately, away from the app.
   - The principal chooses an installed app from the list the package
     manager gives. The link screen shows the app's name and icon, its
     package, the SHA-256 fingerprint of its signing certificate, and
     where it was installed from, as the package manager reports the
     installer. It warns, before the principal confirms, when the app was
     not installed by an app store, and says that an app asking to be
     linked is a reason to stop: no genuine app needs that.
   - Confirming opens the device (22.7 item 1) and records the package and
     `android:apk-key-hash` on the login, as a vault change (18.4); a
     login may be linked to several apps. The link covers that signing
     certificate only: an update signed by another key no longer matches,
     and is linked again only the same way.
   - The login's page lists its links, each with its app's name and
     fingerprint, and removes one with a tap. Under the duress PIN no link
     is made or removed (14.3).

### 22.7 Every fill

These hold for the extension (22.5) and Android autofill (22.6).

1. **Opened for each fill.** A fill opens the device afresh (9.1): the PIN,
   or the platform biometric that releases it, and with a security key
   enrolled, that key's touch (9.4). No unlocked session is used for a
   fill: not the app's "stay unlocked", and not an earlier fill's.
2. **Keys for fills.** A principal MAY set a device to refuse every fill
   while no security key is enrolled, rather than fill on the PIN alone.
3. **One at a time.** The agent holds at most one pending fill per device.
   A request that arrives while one is pending is refused, not queued, so
   one gesture cannot approve two requests, the principal's and another
   raised beside it.
4. **The gesture names the request.** The requester (the page's origin and
   its frames' origins, or the app's identity) is shown before the PIN is
   asked and before the key is touched. The opening assertion's client
   data hash is SHA-256 over `"symbolon v1 fill"` and the request (the
   requester and the field kinds), and the device keeps the assertion with
   the request in its fill record, so each touch can be traced to the fill
   it approved.
5. **One-time codes.** A login's TOTP code is computed in the core (18.7)
   and released like a field, as the `one-time-code` kind, only where the
   login itself may fill. The seed is never released.
6. **Passkeys first.** A filled password stays a replayable secret. Where
   the relying party accepts passkeys, the fill screen offers to register
   a Threshold passkey and retire the password (26.6).

---

## 23. Implementation requirements (Resid)

### 23.1 Capability partitions

Each Section 5.1 component is a set of modules whose `@requires` are
exactly its authority: core none (plus `declassify` at named publication
points), hw `device`, store `filesystem`, net `network(readonly)`, UI
`display` or `terminal`. The compiler's E0219 check proves the partition.

### 23.2 Verified-only types

| Type | Built only by | Required by |
|---|---|---|
| `LogHead` | `il_verify` | everything reading a quorum or policy |
| `Quorum` | `LogHead` accessor | threshold sessions, re-share |
| `Share(E)` | DKG / re-share at epoch `E` | signing at epoch `E` only |
| `RecipientKey` | `share_recipient(LogHead, Witnessed \| Fingerprinted)` | HPKE wrapping |
| `VaultState` | `vault_accept` | every item read |
| `FieldKey` | `field_key(...)` | `field_seal`, `field_open` |
| `HandlingOk` | `release_check(evidence, record, policy)` | release of a policy-bearing item |

Encrypting to an unverified key, reading an unaccepted vault, signing with
a stale-epoch share, or releasing a policy-bearing item without a check
MUST be type errors.

### 23.3 Secrets and constant time

Shares, chain code, nonces of the threshold protocol, keys, PINs and
plaintexts are `Secret(...)` from entry. Every core function on secrets has
a constant-time case and the coverage gate passes. The agent runs in
secret mode. The threshold protocol's implementation MUST check every
proof and parameter its paper requires, with a negative test for each
check, and MUST be fuzzed on every message parser.

### 23.4 What Resid lacks (checked 2026-11-19, against Resid v0.10.1; still so in v0.12.0)

| Missing | Needed by |
|---|---|
| Constant-time, secret-typed threshold ECDSA. CGGMP21 runs, but shares, Paillier `p`/`q` and nonces are public `List(UInt(64))`, and the tweak crosses in at one named `declassify` (PLAN-CGGMP layer 8). This blocks a release. | Sections 10-13, G15 |
| RSA blind signatures and Privacy Pass issuance/redemption (RSA is verification and signing only) | Section 15 |
| A faster Argon2id. `argon2g.resid` runs 6.1's 256 MiB, t = 3 in about 5 s with about 1 GB resident on a desktop, four times the memory it is asked for | Sections 6.1, 9 |
| `mlock` of secret memory and exclusion from core dumps | G15 |
| CTAP 2 hybrid transport (caBLE), and credential-provider bindings beyond Android | Section 22 |
| Pairings and BBS | Section 17.3 |
| Capability sets in provenance records, per entry point, verifiable remotely | Section 17.4 |
| A GUI library (PLAN-gui: not started; the app is Flutter over the agent) | Section 22.2 |
| Targets beyond Linux and Android | platform coverage |
| The hybrid `X25519MLKEM768` group in TLS 1.3 | Section 6.3.7 (TLS to the sync service) |
| ML-DSA and ML-KEM in a TPM, StrongBox or Secure Enclave (no hardware has them) | Section 6.3.2 |

Present for suite 2 (Section 6.3): ML-KEM-1024 (`lib/mlkem.resid`),
ML-DSA-87 (`lib/mldsa.resid`), HMAC and HKDF over SHA3-256
(`lib/sha3kdf.resid`) and the category-5 hybrids, the QSF/X-Wing KEM over
ML-KEM-1024 and X25519 and the composite ML-DSA-87 + Ed25519 signature
(`lib/pqhybrid.resid`), on Resid master since 2026-11.

Present: threshold ECDSA (CGGMP21 key generation, refresh, re-share,
presigning, signing with the blind tweak and identifiable abort, in
`lib/cggmp*.resid`), Paillier, Shamir and Feldman, Argon2id and BLAKE2b,
HMAC-SHA1, ECDSA P-256 (RFC 6979), HPKE, AES-GCM, ChaCha20-Poly1305, HKDF,
PBKDF2, SHA-1/256/384/512, COSE, CBOR, X.509, TLS 1.3, TPM key creation,
PIN-policy sealing and signing, quotes and the attestation verifier,
provenance records, CTAP 2.1 over USB HID, and the `display`, `terminal`
and `device` capability families. In Symbolon itself: the threshold OPRF of
18.10 (`src/vault/toprf.resid`), the recipe interpreter and its CDP driver
(26.3), the Pwned Passwords range check (26.1, `src/rotation/breach.resid`),
and the Android credential provider and autofill service (22.1, 22.6).

---|---|
| Threshold ECDSA (DKG, signing, re-share, refresh) and its oblivious transfer or Paillier machinery | Sections 10-13 |
| RSA blind signatures and Privacy Pass issuance/redemption (RSA is verification-only today) | Section 15 |
| Argon2id, BLAKE2b | Section 9 |
| HMAC-SHA1 (SHA-1 exists) | Section 18.7 |
| `mlock` of secret memory | G15 |
| TPM key creation, sealing to a PIN policy, and signing with non-exportable keys | Sections 9, 11, 16 |
| CTAP 2 transports (HID, hybrid) and OS credential-provider bindings | Section 22 |
| Pairings and BBS | Section 17.3 |
| Capability sets in provenance records, per entry point, verifiable remotely | Section 17.4 |
| A GUI library (planned, not started) | Section 22.2 |
| A browser-automation driver for recipes (CDP or extension-driven) and a recipe interpreter | Section 26.3 |
| Pwned Passwords range client (SHA-1 exists; needs `network` module) | Section 26.1 |
| Targets beyond Linux and Android | platform coverage |

Present: ECDSA P-256 (RFC 6979), HPKE, AES-GCM, ChaCha20-Poly1305, HKDF,
PBKDF2, SHA-1/256/384/512, COSE, CBOR, X.509, TLS 1.3, TPM wire format and
quotes, the attestation verifier, provenance records, and the `display`,
`terminal` and `device` capability families.

---

## 24. Security considerations

### 24.1 Goal-to-mechanism map

| Goal | Mechanism | Section |
|---|---|---|
| G1 | WebAuthn origin, taken from browser/OS only | 10.4, 22.2 |
| G2 | Keys, not secrets; DPoP; no server password | 10, 16, 9 |
| G3 | Threshold keys over independent parties | 10 |
| G4 | Re-share as revocation; epoch checks | 11 |
| G5 | Log-reached keys; witnesses or fingerprints; `RecipientKey` | 8, 19, 23.2 |
| G6-G8 | Vault head, per-field keys, fixed suite | 18, 6 |
| G19 | Threshold OPRF per protected item; cosigner limit and log | 18.10 |
| G20 | Suite 2: composite log and witness signatures, KEM-then-sign envelopes, migrate without downgrade | 6.3 |
| G21 | Executable digest and allow list; one restricted bit; grants by purpose | 22.4, 12.5 |
| G9 | No party holds `x`; guardian shares opt-in | 10, 13 |
| G10 | Delay and veto | 13.4 |
| G11 | Duress profile and containment | 14 |
| G12 | Cosigner receives only `m` and epoch | 12.2 |
| G13 | DBSC, DPoP | 16 |
| G14 | Consent outside the DOM | 22.2, 22.5-22.7 |
| G15 | Secret types, ct gate, secret mode, mlock | 23.3 |
| G16 | Selective disclosure; verifier-constrained release | 17 |
| G17 | Head exchange; witnesses | 20 |
| G18 | Rotation triggers, two-phase change, recipes, rollover | 26 |

Each row is a design argument until the lemmas of Section 27.3 that cover
it are verified; this table is not a claim of security.

### 24.2 Residual risks

- Cosigner plus one compromised, unlocked device meets `t = 2`.
- Threshold ECDSA is complex; an implementation flaw can leak shares.
- Shares live in software memory during signing; one share is useless
  alone, but several devices compromised over time between refreshes are
  not.
- A removed device knows the chain code and can link existing credentials
  until they are re-registered.
- Threshold credentials do not satisfy RPs that demand hardware
  attestation of a non-exportable key; those use Bound.
- Losing all devices, the kit and the cosigner (or guardian threshold)
  loses everything; the interface says so at setup.
- Duress protection is bounded (Section 14.5).
- Witness collusion with the sync service defeats fork detection for
  parties that never meet, and a witness majority colluding with a kit
  thief can shorten a recovery delay.
- The additive tweak's security under related-key attacks rests on `τ`
  being unpredictable; it needs a proof (A-10).
- Duress can be inferred by a coercer who probes for refusals (Section 14.3).
- Recipes are a supply chain: a malicious recipe within the rules can
  still click the wrong button. Transparency, holds and the destructive
  list reduce this; they do not remove it.
- A rotator device holds vault keys while locked.
- Without a cosigner, a stolen kit plus one device signs without delay.
- A stolen kit filed while the principal has no device left to veto, and
  no guardians, succeeds after the delay: that is what a recovery factor
  is. The kit passphrase is the defense.
- A principal talked into linking a login to a lookalike app (22.6 item
  8) gives that app the login. The link screen's publisher, installer and
  warning make this harder; they cannot make it impossible.
- Standard vault items open with `vault_key` alone, so one unlocked,
  compromised device reads all of them; only protected items (18.10)
  resist that, and only up to the cosigner's limit per hour, which is a
  rate, not a bar. The cosigner with one unlocked device opens every
  protected item.
- The threshold OPRF of 18.10 rests on the one-more gap Diffie-Hellman
  assumption in the random-oracle model (2HashTDH). Its joint Feldman key
  generation can bias the distribution of `K`; that this does not matter
  for an OPRF key is argued, not proven (C-05).
- Passkeys are ES256 and their public keys are known to relying parties:
  a quantum adversary recovers each passkey's private key from its
  relying party's records, whatever the quorum. Suite 2 protects the
  control plane and the transport, not the passkeys (6.3.7).
- CGGMP21 (Paillier, P-256) and the threshold OPRF (P-256) stay
  classical. After a migrate their messages are sealed by suite-2
  envelopes, but a quantum adversary who breaks P-256 recovers `k_v` from
  `C_0` and opens protected items with one compromised device (6.3.7).
- Everything that crossed the sync service under suite 1 before a
  migrate stays open to a harvesting adversary (A11): shares of past
  epochs, the chain code, vault keys in enrollment transfers, kit
  material. Rotation after the migrate (6.3.6) limits what that exposes
  to past data.
- Suite 2's LK and KK seeds are software keys on every device; the DK in
  hardware still co-signs log events, but the KK that opens envelopes has
  no hardware protection beyond the sealed profile.
- A suite-1 log whose witnesses do not yet sign the timed form keeps
  B-01 until its first timed event or the dated point of Appendix B,
  whichever comes first: until then a sync service can move an untimed
  recovery's start back to its predecessor's witness time.
- An allowed application is trusted with the restricted bit and with
  grants for its purposes; on Linux the allow list does not stop malware
  running as the user, and an application that hardens itself (Hythe) is
  known by its process name only unless it holds an application key
  (22.4.1, B-11).
- A filled password is a replayable secret. The page or app that receives
  it can keep it, and malware with accessibility access can read filled
  fields. 22.5 to 22.7 decide who receives a value and whether the
  principal approved; passkeys (26.6) remove the secret.

---

## 25. Privacy considerations

- RPs see one unlinkable public key per credential; continuity tokens are
  unlinkable within the issuer's anonymity set.
- The cosigner sees request timing and the requesting device; it learns
  no RP. Running it on the principal's own machine removes even that.
- The sync service sees object sizes and timing; padding to size classes
  is RECOMMENDED.
- Attestation toward RPs is off by default.
- Guardians, sharing peers and witnesses see the log identifier.
- A cosigner colluding with a relying party can correlate by timing
  (Section 12.2).
- For protected items (18.10) the cosigner sees when each device opens
  one and how many, never which; the relay sees which items are protected
  (their field `protected`), as it already sees field names (18.2).

---

## 26. Credential rotation

The principal never has to change a credential. The agent rotates every
secret it holds -- inside the agent and at relying parties -- when
rotation is due, and no rotation may leave the principal without a
working credential (G18). Where a relying party demands a factor the agent
cannot supply (a code sent by SMS or email), the agent batches such
requests into one prompt; this is the only case in which the principal is
involved.

### 26.1 When rotation is due

Rotation is driven by evidence, not by calendar. Routine periodic changes
of passwords are not required by NIST SP 800-63B-4, which calls for a
change when compromise is evident, and they add risk (lockouts) without
benefit for unique random secrets. Triggers:

| Trigger | Rotates |
|---|---|
| A device is removed from the quorum (Section 11.2) | Shares (re-share), chain code for new credentials, vault keys, **every legacy password and TOTP seed the removed device could decrypt** (not built yet for the chain code and vault keys: a re-share never changes them, and a device already in the log keeps its own whatever a re-share's leader sends, 6.2.2; their rotation must come in a form the log anchors, not from the leader alone) |
| A party is suspected compromised | As above, plus re-registration of Threshold credentials (26.5) |
| A password appears in a breach corpus (k-anonymity range query, e.g. Pwned Passwords; only a 5-hex-digit SHA-1 prefix leaves the agent) | That password |
| A relying party is reported breached | Every credential for that relying party |
| A password is weak or reused (imported vaults) | That password, once |
| End of a duress window (Section 14) | Everything the duress profile exposed |
| The principal asks | The selection |
| Policy schedule (OPTIONAL, off by default) | High-value items the principal marks |

Proactive refresh of shares (every 30 days, Section 11.3) is scheduled,
since it is invisible to relying parties and cannot lock anyone out.

**The breach check** (`device vault breach DIR`, 2026-11-19). For each
login's `current` password the agent computes SHA-1 inside the core and
sends only the first five hex digits to the range service
(`GET /range/PREFIX` with `Add-Padding: true`), one query per distinct
prefix. The service answers with every suffix it holds under that prefix.
The agent compares its own suffix against every line in constant time with
respect to the hash, so the matching line is never a branch, and it makes
public only the resulting count. A login with a nonzero count is reported
and becomes due for rotation under this trigger. The service is Pwned
Passwords over TLS, trusting the platform's root bundle, or a mirror the
principal names. A service that cannot be reached, or whose certificate
does not verify, fails the check and does not report the logins clean, and
so does an item that does not open. The app runs the same check (More ›
Breached passwords) and keeps the names of the breached logins and their
counts on the device, never a password or a hash, so the vault list, the
item and the fill windows can warn; changing a login's password clears its
mark. On Android it hands the agent the system's roots as one PEM bundle and
the network's DNS servers (`RESID_RESOLV_CONF`), which Android does not
keep where the agent looks. Protected items (18.10) are skipped,
because their passwords need the quorum, and the check says how many it
skipped. The range service learns the prefixes and their timing, which is
the anonymity set the protocol is designed around (about 800 to 1,000
passwords per prefix).

After a device is removed, the attacker who holds it may already be
racing to change the same passwords. The agent MUST rotate in order of the
principal's value marks (financial, email and identity providers first)
and, for an email account that receives password resets, before anything
that resets through it.

**Who rotates.** Rotation needs vault keys, so it runs only on an unlocked
device, or on a device the principal designates as *rotator*, which keeps
the vault key available under a hardware-backed key while locked and is
listed as such in the log (a deliberate trade of exposure for automation,
off by default). Each item has at most one rotation in progress: the
rotating device takes a lease, a vault item field with an expiry, and
other devices do not start a rotation of a leased item (A-17).

### 26.2 Passkeys: rotation without relying parties

For Threshold credentials, all secret material is the shares. Refresh and
re-share (Section 11.3) replace every share while the public key, and so
every relying party's record, stays the same. This is complete rotation of
the secret for every passkey at once, with no relying-party involvement
and no possibility of lockout: the new shares are verified to produce a
signature under `X` before the old ones are deleted.

A relying party's record needs to change only if the root key itself may
be exposed (at least `t` parties compromised) or credentials must become
unlinkable to a removed device (Section 11.2). Then 26.5 applies.

### 26.3 Passwords: the two-phase change

A legacy password at a relying party is changed by the following
protocol, whose invariant is that **at every moment the vault holds a
password the site accepts**:

1. **Prepare.** Generate the new password under the site's rules (from
   the recipe, 26.4). Write a new item version holding both `current = old`
   and `pending = new` to the vault, with a new vault head, synchronized to
   at least one other device before step 2.
2. **Change.** Run the site's change procedure (26.4), filling the old and
   new passwords and any TOTP code from the vault.
3. **Verify.** In a fresh session, sign in with `pending`. Success:
   write `current = new`, keep `old` in the item's history (at least 3
   versions, encrypted like any field), new head. Failure: sign in with
   `old`; if that succeeds, the change did not happen -- drop `pending`,
   record the failure, retry later. If neither works, keep both, mark the
   item "unresolved", and notify the principal; never delete either.
4. **Clean up.** Close sessions opened by the procedure.

Sign-in attempts are rationed so verification cannot itself lock the
account (A-17): at most one attempt per candidate password per run, at
most three failed attempts per site per day across all devices (counted
in the vault), with exponential backoff; an "unresolved" item tries every
password in its history once per run before notifying.

A change interrupted at any step resumes at step 3 on the next run, so a
crash or lost network never strands the principal.

### 26.4 Recipes

There is no standard API for changing a password; the W3C "well-known URL
for changing passwords" (`/.well-known/change-password`, a Working Draft)
only locates the page. The agent therefore drives each site's own pages
with a **recipe**: a declarative, signed, versioned description of the
change procedure.

```cddl
recipe = COSE_Sign1 over {
  1 => tstr,                                 ; registrable domain
  2 => uint,                                 ; version
  3 => password-rules,                       ; length, classes, forbidden characters
  4 => [+ step],
  5 => [* tstr],                             ; origins the procedure may visit (same site only)
  ? 6 => [+ step],                           ; sign-in procedure for 26.3 step 3
}

step = [0, url: tstr]                        ; navigate (must be in field 5)
     / [1, selector: tstr, value: slot]      ; fill
     / [2, selector: tstr]                   ; click
     / [3, condition]                        ; expect: URL, element, or text present/absent
     / [4, passkey-register: true]           ; run the site's passkey registration (26.6)

slot = "username" / "old" / "new" / "totp" / "password"
```

Field 6 is the sign-in procedure that step 3 of 26.3 runs in a fresh
session, once per candidate; it fills the slot `password` (the candidate)
and never `old` or `new`, may not register a passkey, and must end in an
expectation like field 4. A recipe without field 6 cannot be verified, so
the agent does not run it. Field 6 is present only when not empty, so a
recipe without it keeps its five-entry canonical encoding.

Rules:

- Recipes come from a curated repository, are signed by a threshold of
  its keys, and appear in a public transparency log; the agent requires
  an inclusion proof. A new recipe version takes effect only after a hold
  of 7 days in the log (except a version that only removes steps or
  origins), and the agent keeps the last version that worked (A-09).
- The origins a recipe may visit are the **intersection** of its field 5
  and the exact origins saved with the vault item; a recipe cannot add an
  origin, and registrable-domain matching is not used.
- A recipe can name only slots, never values. The agent substitutes values
  at fill time, after checking the current top-level origin as the browser
  reports it, and only into fields of the matching type: `old` and `new`
  (and `password`) into password inputs, `totp` into one-time-code inputs, `username` into
  username or email inputs. A recipe cannot place a secret into a field
  the site would display or forward (A-09).
- Click steps are reviewed in the repository; the agent refuses a click
  whose target text or form action matches a destructive-action list
  (delete, close account, unsubscribe all, transfer, remove two-factor),
  as a backstop, not a guarantee.
- The procedure runs in an isolated browser profile with no other site
  data, under the agent's `process` and `network` authority, in a
  component that holds no secret except the slots of the item being
  changed.
- A recipe whose expectations fail aborts at that step; 26.3's invariant
  then holds.

**Recipe-less sites (OPTIONAL, off by default, never for items marked
high-value).** An automated agent MAY attempt the change from the site's
page structure. It MUST NOT see secret values: it
operates on slot placeholders, and the agent performs the substitution
under the same origin checks. Page content is untrusted input to such an
agent (prompt injection), so it may only issue the step kinds above, on
the item's own site. Commercial attempts at this exist and are still
unreliable (Chrome's experimental assistant-driven change, 2026).

### 26.5 Re-registering Threshold credentials

When a relying party's record must change (26.2), the agent creates a new
credential under a new chain code (or a new root key after a full
compromise) and retires the old one:

1. **Rollover extension (preferred, relying-party opt-in).** In an
   ordinary assertion the authenticator includes an extension output
   `symbolonRollover = {credentialId', P'}` inside `authenticatorData`, so
   the assertion's signature under the old key `P` vouches for `P'`.
   Rollover is safe only while the old key is the principal's alone: after
   a confirmed compromise of the root key, an attacker can roll over too,
   and the relying party cannot tell the two apart. Then the relying
   party's own recovery is required, and the agent says so rather than
   racing the attacker (A-19). A supporting relying party SHOULD notify the
   account holder of a rollover and hold the old key valid for a short
   overlap. A
   relying party that supports it stores `P'` as pending, promotes it at
   its first successful use and then deletes `P`; one that does not ignores
   it. This needs browser pass-through of the extension and relying-party
   support; until then, method 2 applies.
2. **Recipe.** A recipe's `passkey-register` step runs the site's own
   registration ceremony (which WebAuthn requires the relying party to
   start) from its account-security page, then deletes the old passkey
   there, verifying sign-in with the new one first, as in 26.3.
3. **At next sign-in.** Where neither is possible, the agent re-registers
   when the site next offers passkey creation and asks the principal only
   if the site requires a step it cannot perform.

The agent keeps signing with the old credential until the new one is
verified.

### 26.6 Migrating to passkeys

Whenever a site that has a legacy password supports passkeys, rotation
prefers migration: register a Threshold passkey (26.5 method 2), verify
it, then, where the site allows, remove the password or set it to a long
random value the agent holds and never uses.

### 26.7 Other credentials

| Credential | Rotation |
|---|---|
| DPoP and session keys (Section 16) | New key per session or per refresh-token lifetime; automatic. |
| SSH keys | New key; the agent updates `authorized_keys` on hosts it is permitted to reach and on code hosts through their APIs, verifies login with the new key, then removes the old (two-phase, as 26.3). |
| API tokens issued by services with token APIs | Through the service's API, two-phase; otherwise by recipe. |
| TOTP seeds | By recipe (re-enroll the authenticator), two-phase: the new seed is verified with a code before the old one is removed. |
| Recovery codes issued by sites | Regenerated by recipe after any use or exposure. |
| Vault keys, chain code, shares, DEKs | Sections 18.6, 11.2, 11.3; DEKs on every refresh. |

### 26.8 Accounting

Every rotation is recorded in the vault (what, when, why, result), and
the agent shows a single status: credentials current, credentials pending,
and the few that need the principal (with the one action each needs).

---

## 27. Formal verification

No security property of this specification may be claimed until it is
proven as this section requires. "Proven" always means *proven under a
stated model and stated assumptions*; every claim names its lemma, its
model and what the model leaves out.

### 27.1 Method: three layers

| Layer | Establishes | Tools | Status of the tools |
|---|---|---|---|
| 1. Symbolic | The protocol logic: an adversary controlling the network and the compromised parties cannot reach a bad state. Primitives are ideal. | **Tamarin** (primary); **ProVerif** (cross-check, and privacy properties stated as observational equivalence) | The tools used for TLS 1.3, 5G authentication and Apple's iMessage PQ3 |
| 2. Computational | Primitives and constructions are secure against any efficient adversary, with concrete probability bounds. | **CryptoVerif** (automated); **EasyCrypt** (interactive); CV2EC to carry CryptoVerif assumptions into EasyCrypt; paper proofs where a published proof exists | Peer-reviewed tools; CV2EC presented at CSF 2024 |
| 3. Implementation | The code behaves as the model. | Test vectors generated from the models, differential testing against a reference, fuzzing, the constant-time gate (Section 23.3) | Evidence, not proof: Resid has no verified compiler |

Tamarin is primary because Symbolon is stateful (epochs, delays, vetoes,
leases, duress windows), which Tamarin's multiset rewriting and induction
handle directly, and because it has machine-checked proofs of a deployed
protocol with unbounded loops (PQ3).

### 27.2 The adversary in the models

- Dolev-Yao network: the adversary reads, drops, replays, reorders and
  forges every message, including everything the sync service stores
  (A1, A3).
- Compromise rules, each a separate rule the adversary may fire at any
  time, so that each lemma states exactly which compromises it tolerates:
  `RevealShare(party, epoch)`, `RevealDK(device)`, `StealKit`,
  `CorruptCosigner`, `CorruptWitness(w)`, `CorruptGuardian(g)`,
  `Coerce(device, duration)`, `MaliciousRP`.
- Time: Tamarin has no clock. Delays are modelled as orderings: a
  `recover` takes effect only after an event `DelayElapsed(e)` that the
  model allows only after `WitnessTime(e)` from a majority of witnesses
  and after every honest device has had a `Notified(e)` step it can follow
  with a veto. This abstracts, and depends on, Section 13.4's polling
  rule; the assumption is stated in each lemma that uses it.

### 27.3 Properties and their lemmas

Each row is one or more lemmas in the models. "Tolerates" lists the
compromise rules under which the lemma must hold.

| ID | Property | Tolerates | Layer, tool |
|---|---|---|---|
| L-01 | **Log integrity.** Every head an honest party accepts extends the head it accepted before; no event is accepted that the signing rules of 8.2 did not authorize. | `RevealDK` of fewer than `policy[1]` devices, `CorruptWitness` minority | 1, Tamarin |
| L-02 | **Fork detection.** If two honest parties accept different events at one sequence and later contact each other or a common honest witness, both raise a fork alarm. | sync service | 1, Tamarin |
| L-03 | **No single-party signing.** A passkey signature under `P` exists only if `t` parties of one epoch took part. | any `t - 1` of `RevealShare`, `CorruptCosigner` | 1, Tamarin (threshold signing abstracted as an ideal functionality, 27.4) |
| L-04 | **Revocation.** After a `reshare` that excludes party D completes, no signature at any RP uses D's share. | `RevealShare(D, old epoch)` | 1, Tamarin |
| L-05 | **Kit isolation (A-02).** With a cosigner, the kit takes part in a signature only after a path-1 `recover` took effect. | `StealKit` + `RevealDK` + `RevealShare` of one device | 1, Tamarin |
| L-06 | **Offline currency (A-03).** At every epoch the kit can obtain a share of the current epoch. | sync service (availability assumed) | 1, Tamarin |
| L-07 | **Recovery safety (G10).** A `recover` takes effect only if every honest device of the preceding quorum was notified and did not veto within the delay, or the contest rule of 13.4 resolved it. | sync service, `StealKit`, `CorruptGuardian` minority, `CorruptWitness` minority | 1, Tamarin |
| L-08 | **Recovery liveness.** A principal holding the kit, with honest witnesses and cosigner, recovers within four times the delay against an adversary holding at most one device. | `RevealDK` + `RevealShare` of one device | 1, Tamarin |
| L-09 | **Contest outcome (A-20).** The contest rule's results are exactly those stated in 13.4, including the undecidable one-device-versus-kit case. | as L-07 | 1, Tamarin (a lemma that the stated losing case is reachable, so the documentation of the limit is itself checked) |
| L-10 | **Duress containment (G11).** During a duress window no re-share, enrollment, recovery or policy change involving the duress device succeeds, and no signature is produced for a credential outside the subset. | `Coerce`, sync service | 1, Tamarin |
| L-11 | **Duress unobservability (A-05).** A coercer observing the coerced device, the sync service and the RPs cannot distinguish a duress unlock from a normal one. | `Coerce`, sync service, `MaliciousRP` | 1, ProVerif (observational equivalence); Tamarin diff mode as cross-check |
| L-12 | **Cosigner blindness (G12).** The cosigner cannot distinguish two sessions for the same credential from sessions for two credentials, nor learn an RP identity. | `CorruptCosigner` | 1, ProVerif (equivalence) |
| L-13 | **Vault integrity (G6, G7).** An honest device accepts a vault state only if it equals, item for item, a state written by a device of its current quorum, at a version no lower than any it accepted; no moved, swapped, deleted, injected or rolled-back item is accepted. | sync service, `RevealDK` of a removed device | 1, Tamarin |
| L-14 | **No downgrade (G8).** No honest device decrypts or encrypts under parameters other than suite 1's. | sync service | 1, Tamarin |
| L-15 | **Authenticated sharing (G5).** An honest member opens a shared key only if it was wrapped by a device in the sender's verified log, and wraps only to keys in a recipient's verified log. | sync service, key substitution | 1, Tamarin |
| L-16 | **Credential-ID binding (A-12).** No assertion is produced for RP B from a credential registered at RP A. | `MaliciousRP` | 1, Tamarin |
| L-17 | **Never locked out (G18).** In the two-phase change, at every step the vault holds a password the site's model accepts, under any interleaving of crashes, network loss and concurrent devices honoring the lease. | site and network faults | 1, Tamarin (the site modelled as a password store with a change endpoint) |
| L-18 | **Continuity-token unlinkability.** Redemptions at two RPs cannot be linked within the issuer's anonymity set; issuance does not depend on duress. | `MaliciousRP`, curious issuer with a single logged key | 1, ProVerif (equivalence) |
| L-19 | **Update acceptance.** An honest device installs only a build that is threshold-signed and present in the log. | minority of release keys | 1, Tamarin |
| L-20 | **Import containment (22.3).** An imported item enters the vault only as a device-signed item version; no import changes the log, quorum or policy; an imported origin is never filled or visited by a recipe before the principal consents at it; a merge never removes a value from item history. | malicious import source, sync service | 1, Tamarin |
| C-01 | **Tweak lemma (A-10).** ECDSA under `x + τ` with `τ` a PRF output under `cc` is unforgeable for an adversary without `cc`, given signing oracles for other tweaks; and the blind-tweak extension of Section 10.3 (the extra aff-p MtA, `S` points and abort-2 openings to the designated party only) keeps CGGMP21's security against the other signers and reveals nothing about `τ` to them. | -- | 2, paper proof or EasyCrypt |
| C-02 | **Vault construction.** The key derivation and AEAD of 18.1-18.3 give authenticated encryption with key separation per (vault, item, field, version). | -- | 2, CryptoVerif |
| C-03 | **Threshold ECDSA.** The chosen protocol's published security proof covers the variant implemented, including the designated party's tweak and output delivery to one party (6.2). | -- | 2, the paper's proof; any deviation needs its own proof |
| C-04 | **Credential-ID MAC.** HMAC truncation to 16 bytes gives the binding L-16 assumes. | -- | 2, standard PRF argument (paper) |
| L-21 | **Protected-item containment (G19).** An adversary holding one device's DK, share and `vault_key` obtains `pitem_key` for at most as many protected items as evaluations the quorum answered for that device; the kit before a recovery takes effect, and the cosigner, obtain none. | `RevealDK` + `RevealShare` of one device, `StealKit`, sync service | 1, Tamarin (the OPRF as an ideal functionality that answers only `t` parties of one epoch) |
| L-22 | **Evaluation blindness (G12).** An evaluating party cannot distinguish two evaluations of one item from evaluations of two items. | `CorruptCosigner` | 1, ProVerif (equivalence) |
| C-05 | **Threshold OPRF.** 2HashTDH over P-256 with RFC 9497's hashing, per-party batched DLEQ proofs and a joint Feldman key, combined as `HKDF(vault_key ‖ y)`, gives keys that are pseudorandom to any party lacking `vault_key` or `t` shares, and the culprit named on a failed proof is the party that cheated. | -- | 2, the published proof for 2HashTDH, plus a paper argument for the Feldman key and the combiner |
| L-23 | **Post-quantum passkey proof (6.3.8).** With ES256 given to the adversary: an accepted proof under a household key was made by the household for that RP, credential and challenge; an RP's post-quantum key changes only along a link signed by the key it holds; an RP that followed the household to a new generation accepts no key of the old one; an adversary's move at an RP is never followed by an accepted sign-in of the household there. | `RevealRoot` of any generation not named in the lemma | 1, Tamarin (`pq_passkey.spthy`; two generations; revocation per ceremony, see the model) |

### 27.4 Abstractions

- The threshold ECDSA protocol appears in the symbolic models as an ideal
  functionality: it outputs a signature under `X + τ` exactly when `t`
  parties of one epoch request it with the same `m`, delivers it only to
  the initiator, and reveals `x` only if `t` shares are revealed. C-03
  justifies this.
- HPKE, AEAD, signatures and hashes are ideal (perfect) in layer 1 and
  justified by their standard proofs in layer 2.
- Out of every model: the user interface, page content and recipes beyond
  their slot and origin rules, side channels (covered by Section 23.3's
  constant-time gate, not by proof), the operating system, and hardware
  roots of trust (assumed per Section 3.2).

### 27.5 Deliverables and acceptance

- Models live in the repository under `models/`, one file per area
  (`log.spthy`, `recovery.spthy`, `duress.spthy`, `vault.spthy`,
  `sharing.spthy`, `rotation.spthy`, `fork.spthy`, `blindness.pv`, `unobservable.pv`),
  with the tool versions pinned.
- Every lemma is listed in `models/STATUS.md` as **verified**, **falsified**
  (with the attack trace and the specification change it led to), or
  **not yet attempted**. A falsified lemma blocks the release that claims
  it.
- A continuous-integration job re-runs every model on each change to the
  specification or the models; a lemma that regresses fails the build.
- Every security claim in documentation cites its lemma IDs. A claim with
  no verified lemma is not made.
- Each model ships with sanity lemmas (`exists-trace`) showing that the
  honest protocol can complete, so a verified safety lemma cannot be
  vacuous.
- Before any release that claims security, the models and the
  specification are reviewed by a party independent of their authors.

### 27.6 Order of work

1. `log.spthy` and `recovery.spthy`: L-01, L-05 to L-09. The red-team round
   found three critical holes in this area.
2. `duress.spthy`, `blindness.pv`, `unobservable.pv`: L-10 to L-12.
3. `vault.spthy`, `sharing.spthy`: L-13 to L-16, the malicious-server
   classes.
4. `rotation.spthy`: L-17.
5. C-01, C-02, C-04; choose the threshold protocol by the strength of the
   proof for C-03.
6. L-02, L-03, L-04, L-18, L-19, L-20.
7. L-21, L-22, C-05 (protected items, 18.10).

---

## 28. Open issues

1. Threshold ECDSA: the CGGMP21 line is chosen (Section 6.2). Open: an
   audited implementation strategy; the t-of-n construction (Shamir shares
   converted to additive shares for each signing subset) and the P-256
   instantiation of every proof; constant-time Paillier private operations.
2. Re-registration after removing a device that knew the chain code:
   automatic at next sign-in, or a separately keyed chain code held only
   by non-device parties.
3. Whether the duress sub-key (Section 14.3) can be made indistinguishable
   to the cosigner's operator as well as to the coercer.
4. Witness and issuer ecosystem; relation to IETF keytrans.
5. OS credential-provider availability per platform (not yet verified).
6. The verification programme of Section 27 (L-01 to L-20, C-01 to C-04)
   before any claim of security.
7. Legal review of duress (Section 14.5).
8. Defining capability sets in provenance records precisely enough for
   Section 17.4 to be a sound policy, not a label.
9. Recipe repository governance: who signs recipes, review, and how
   quickly a broken recipe is withdrawn.
10. Standardizing a machine-readable password-change endpoint and the
    rollover extension (26.5) with browser vendors and the W3C.
11. A proof (or a reference to an existing one) that ECDSA under the
    additive tweak of Section 10.3 is secure when `τ` is a PRF output.
12. A second red-team round over draft 2 (Appendix A's fixes introduce
    new mechanisms: the split kit, contests, rotator devices).
13. Protected items in collections and group folders (18.10.6): an OPRF key
    per collection would need a quorum spanning several principals' parties.
14. Whether the cosigner's limit on protected openings (18.10.4) should
    rise with a second device's approval, so that a large legitimate export
    is not throttled.
15. Post-quantum passkeys: WebAuthn algorithm identifiers for ML-DSA (or a
    composite) that relying parties accept, and a threshold ML-DSA, which
    does not yet exist in a form Section 6.2's requirements allow.
16. A post-quantum threshold OPRF for protected items (18.10), or a
    second, lattice-based factor beside it.
17. Choosing the dated point of B-01 (Appendix B) with the operators of
    independent witnesses, and publishing it before it passes.
18. Suite-2 keys in hardware once secure elements run ML-DSA and ML-KEM.
19. Platform identities for applications beside application keys
    (22.4.1): an LSM label (`SO_PEERSEC`), or a launcher the agent trusts
    that hands the application a connected socket.
20. Rotating the chain code after a migrate (6.3.6, 11.2): credentials
    made under the old chain code keep its tweaks, so a rotation needs a
    chain-code generation per credential; until then the chain code is
    not rotated, only the vault key and the shares.

---

## 29. Organizations

An organization is a company whose people each keep their own Symbolon
identity (their own log, devices, cosigner and recovery) and who share
work secrets in **group folders**. Nothing in this section gives the
organization's server, or any one administrator, a person's keys (G9);
the one exception, opt-in per organization, is Section 29.8.

### 29.1 The organization record

```
org record = { org_id (16 random bytes), version, name,
               owners:  [ log-id ],
               admins:  [ { log-id, label } ],
               members: [ { log-id, label, ext_id } ],
               groups:  [ { group_id (16 bytes), name, members: [ log-id ] } ],
               policy, recovery, log_sequence, signer_log, signer, sig }
```

Owners, administrators, policy and recovery form the **governance
chain**: `orggov-<id>-<v>` for v = 1, 2, ..., version 1 signed by the
founder and each later version by an owner of the version before, over
`"symbolon v1 org gov"`. The org id is the first 16 bytes of
`SHA-256("symbolon v1 org" || founder log-id || nonce)`, so a device that
knows the org id and the founder (from its enrolment, 29.3) verifies the
whole chain with no history of its own, and a server cannot substitute
another organization. The membership record (`org-<id>`: members and
groups, and the governance version it was signed under, which must be the
latest) is signed over `"symbolon v1 org"` by a device of an owner or
administrator of that governance version. Every signature is checked
against the signer's verified log at a sequence already verified. Both
versions strictly increase; a device keeps the highest of each it saw
and refuses lower ones. `ext_id` is the directory's id for the person (SCIM `id`), so the
directory and the record can be matched; the record holds no e-mail
addresses or other directory attributes.

### 29.2 Group folders

A group folder is a shared collection (Section 19) whose people are the
members of one or more groups, not a list kept by its owner:

```
group folder = { coll_id, version, org_id, groups: [ group_id ],
                 name_ct, deleted, log_sequence, signer_log, signer, sig }
```

At the server as `gfolder-<id>`, signed over `"symbolon v1 group folder"`
by a device of an owner or admin in the current org record. Its people
are the members of its groups in the current org record, and every owner
and administrator (they re-key it when people leave, so they hold its
key). Wraps, items
and heads are as in Section 19 (`wrap-<log>-<id>`, `coll-<id>`), with the
group folder in place of the roster. When the org record moves on:

- a person added to a group gets the key from any device that holds it
  and opens the folder (as Section 19.2 adds wraps for new devices), at
  the current group folder version;
- a person no longer in any of its groups, or no longer a member, is
  removed by an admin device: a new key, every item sealed again, a new
  version citing the new org version, empty wraps for them. Until then the
  server already refuses them the folder's objects (29.4).

A group folder's vault head may be signed by any member of the
organization, not only its current people: the last writer may since
have left its groups, and until the next re-key the folder must still
open. An administrator device re-keying it takes the head from anyone
whose log verifies (the last writer may have left the organization), and
signs the new one itself. Residual risk until then: someone who left a
group still holds the old key and could write a version, which the
server's access control (29.4) refuses and the re-key seals again.

Group folders always survive any one person leaving, which is what makes
the strict model (no admin recovery) workable: work secrets belong in
them, not in personal vaults.

### 29.3 Enrolment and who is who

Comparing fingerprints (Section 19.3) does not scale to a company, so an
organization binds people to its directory instead, with invites. An
owner or administrator (or `org sync` for a new directory user, 29.7)
makes an invite `invite-<org>-<id>` for one directory id (`ext_id`), a
name and groups, good for 14 days by witness time, signed by their
device. The invite code is 16 random bytes; it is a key: the record holds
the P-256 public key of `SHA-256("symbolon v1 invite key" || code)` and
`id` is the first 16 bytes of `SHA-256("symbolon v1 invite" ||
public_key)`. The code is shown only on the device that made the invite
and reaches the person through the company (work e-mail, device
management, in person), never through the server: an invite queued at the
console (29.10) is made on the approving device, which prints the code,
and the console is told only the invite's id and "made" (R3U-2; before,
the device posted "CODE ID" back to the console, so the server held a
code it could answer itself). Their device runs `org join ORG
FOUNDER CODE`: it verifies the governance chain (29.1), signs with the
code's key `"symbolon v1 accept" || org_id || log_id`, and stores the
answer `accept-<org>-<id>`, also signed by one of its devices. Neither the
server nor anyone who sees the answer learns the code. An administrator's
next `org sync` checks the invite (signed by an owner or administrator
of the current governance, unexpired), the code's signature and the
device's, adds the person with the invite's `ext_id`, name and groups in
one new membership record, and clears the invite and the answer. A code
answers once (the server keeps the first answer, 29.4); an answer to no
invite is ignored. Residual risk, stated: whoever holds the code first
becomes that directory person, as with any enrolment link; the binding
rests on how the company delivers codes. The app still shows
fingerprints, and an organization may require the comparison for
administrators.

### 29.4 Access at the server

The relay (an organization's, a household's, Symbolon Home's) signs
devices in and controls who writes what. Sign-in: the device fetches a
challenge (32 bytes the relay MACs with its time, good once for five
minutes), signs `"symbolon v2 relay auth " || NAME || "\n" || challenge`
with its DK, NAME being the relay as the device reaches it
(`HOST:PORT`, the host in lower case), and posts the challenge, its log
id, party id, signature and NAME. The relay takes only its own names
(`relay serve --name HOST:PORT[,...]`, and the console's origin), so a
relay cannot hand a device another relay's challenge and sign in there
as it; a relay started with no name takes any (and says so when it
starts). The relay verifies the log itself, from the events it stores
and at the time its witnesses sign (8.3), finds the device in the quorum
and checks the signature; it answers a bearer token for seven days, kept
by its SHA-256 with the log, party, the device's key and the length of
the log at sign-in. When the log has grown since, the relay verifies it
again before it honours the token, and the token is good only while its
device is still a device of the log with the same key: a device removed
from the quorum loses its sessions with the next event. Expired sessions
and used challenges are removed as devices sign in. A device signs in
again when its PIN unlocks it and its session is a day old, and before a
write when it has none; under the duress PIN it keeps the session it has
(signing in would need the real profile). (Version 1 signed `"symbolon
v1 relay auth" || challenge`, bound to no relay; a relay no longer takes
it, so devices and relay are upgraded together.)

The relay then serves:

- `orggov-` to any device signed in (joining needs it before membership);
- `org-<id>` and `gfolder-` to members of the organization;
- `audit-`, `invite-` and `accept-` to owners and administrators;
- a group folder's `coll-`, `roster-`, `wrap-` and `leave-` objects, to
  read and to write, only to the folder's people, so someone taken out of
  a group can no longer write with the old key before the next re-key;
- listings (`/list/`) without the names the caller may not read, a page
  at a time (`?after=`), so listings are no longer capped at 4096 names
  (each request reads at most eight store pages of keys).

Every write needs a signed-in device, but a cosigner's sealed alert
(`alrt-<log>-<time>-<nonce>`, which a cosigner writes without a session:
written once, never replaced, at most 64 KiB). A person's own objects
(`vault-<log>`, `card-<log>`) are written only by a device of that log.
The recovery kit's sealed blobs are named by the epoch they were made
for (`kit-<log>-a-<epoch>`, `kit-<log>-secrets-<epoch>`,
`kitv-<log>-a-<epoch>`) and written once, never replaced or removed,
only for the quorum's epoch (the log verified offline at its last
witness time) and only by the device that made that epoch: the first
signer of the inception or re-share that set it, while it is a device of
the quorum and not removed (R5-4). Another device of the quorum, perhaps
a stolen one, cannot take the epoch's names first; a removed one writes
nothing; no one writes an epoch the log has not reached. The device
finishing a re-share keeps its new share before it writes the blobs, so
a refused write does not cost it its share. Kit recovery reads the blobs
of the epoch before the `recover` event and the names without an epoch,
from before, which the relay still serves but no longer takes, and uses
the first that opens and verifies (the a-blob's key opens the secrets,
a_v fits the quorum's commitments): an epoch-named blob that is there
but does not open, as one a stolen device wrote on a log from before
epoch names, does not hide the old one. A household
folder (19): its first roster makes its writer the owner, and only the
owner's devices write it after; its `coll-` and `wrap-` objects are
written by the owner's and the members' devices; `leave-<id>-<log>` by
that member, cleared by the owner. Wraps for an id with no roster yet (a
folder being made, a recovery share) are their writer's: only that log
replaces them. A name with no rule is refused. Mailboxes stay open to
anyone (cosigners and peers post without a session; messages are sealed
and a mailbox keeps its next index, so a post does not list it).

It verifies records before storing them: a governance version is written
once, in order, version 1 by the founder binding the org id and each
later one by an owner of the version before; a membership record under
the latest governance, by an owner or administrator, newer than the one
stored; a group folder by an owner or administrator, newer than the one
stored, never on an id that is already someone else's folder (a roster
or items whose owner is neither the signer nor a member: the first
record of an id wins); an audit event once, by its own device, from a
member; an answer to an invite once, by the device it names, with a
signature by the invite's code; an escrow only by the folder's owner (its
roster's), never over another's; a recovery request once (cleared before
another), with a time within five minutes of the relay's clock. Each
record's signer must be the device that signed in, so the relay checks
signatures with the key it verified at sign-in. A log an organization's
directory turned off (29.7) reads and writes nothing of that
organization's at once; it still signs in, and the suspension says
nothing about another organization or a household.

Access control is a second line only: every object is still verified on
the device, and the server can still withhold or serve stale objects
(down to what each device last saw). A household's relay works as before:
objects that are not an organization's keep the plain relay's rules.

### 29.5 Policy

The org record's `policy` binds every member device (it is signed, so
the server cannot weaken it):

```
policy = { min_pin_len, allow_biometric, allow_duress, allow_offline_copy,
           max_offline_days, allow_personal_export, require_attestation,
           password_rules }
```

A device in an organization refuses to join, and refuses every change,
with a PIN shorter than `min_pin_len` (default 4, the device minimum)
until the person changes it (`device pin`: the real profile sealed again
under the new PIN on the unprotected and Keystore profiles; on the TPM
profile the device key's and the real unlock key's authValue changed with
TPM2_ObjectChangeAuth, both made persistent again at a second handle and
the old ones evicted; the new PIN may not be the duress PIN). It does not
keep offline copies of group folders when `allow_offline_copy` is false
(and forgets them), reads a shared folder from its own copy no longer
than `max_offline_days` after it last reached the relay for that folder
(`share-<id>.seen`), and offers no duress choice for group folders when
`allow_duress` is false (Android device management can also hide the
setting, 29.9). `password_rules` is a comma list of `min=N`, `upper`,
`lower`, `digit`, `symbol`: a device refuses to save a password or secret
into a shared folder that breaks it. `require_attestation` names the
platform attestation kinds (Section 21) a member device must present;
`tpm` is the one defined:

- A device in the TPM profile sends its evidence (`attev-<org>-<party>`,
  signed by the device): its TPM's EK certificate, the chain the TPM
  stores plus any intermediates and CRLs the organization supplies, and
  the AK's public area (the TCG template AK, a primary key, so the same AK
  each time).
- An owner's or administrator's `org sync` answers with a credential
  challenge for that EK and AK (`attchal-`, TPM2_MakeCredential with a
  fresh challenge record kept on the administrator's device, sealed under a
  key from its vault key, used once). The device's next `org attest`
  activates it in its TPM and adds TPM2_Certify of its device key by the
  AK over `"symbolon v1 enroll"`, the challenge value and its log id
  (`attresp-`).
- The administrator's next sync verifies with Resid's TPM verifier: the
  EK chain to a TPM maker's root pinned in Resid, with a current CRL for
  every certificate below the root (a chain without one is refused as
  stale, never accepted), the AK in the TPM whose EK it is, and the device
  key the log names fixed to that TPM, signing only and usable only
  through its PIN policy (11.1, 21.1). The device's party then joins the
  membership record's `attested` list.

When the policy requires `tpm`, the relay serves group folders, the audit
log and the administrators' objects only to attested devices; an owner's
device cannot turn the requirement on until it is attested itself. A TPM
whose maker publishes no CRL for an intermediate cannot be attested until
it does (the STMicroelectronics STSAFE intermediate on the reference
machine publishes none: the exchange completes and is refused as stale).
Policy never reaches a person's own vault or passkeys beyond the PIN.

### 29.6 Audit

Each device appends events it signs, chained per device, to
`audit-<org>-<log>-<seq>`:

```
event = { org_id, log-id, party, seq, prev (SHA-256 of the previous event),
          time (witness time), action, object, detail }
```

`action` is one of `member`, `group`, `policy`, `share`, `item`,
`recovery`; `object` is an org, group or folder id, never a name; `detail`
holds no secret. Every change a member's device makes to a shared folder
is an `item` event with the folder's version and item count (item names
stay sealed). A gap in a device's chain, or two events with one `seq`,
shows that the server dropped or forked events; `org audit` and the
console mark such an event as broken.

`org export` sends the events, each verified on the exporting device
first, to a security monitoring system (SIEM) as JSON lines (`time, org,
log, seq, action, object, detail, verified, problem`): to standard
output, POSTed over HTTPS (`application/x-ndjson`, a bearer token, as
Splunk HEC and similar collectors take), or as RFC 5424 messages over
syslog with TLS (RFC 5425, octet counting) or TCP (RFC 6587). An
organization can run it on a schedule from an administrator's device.

### 29.7 Directory synchronization (SCIM)

The relay implements SCIM 2.0 (RFC 7643, RFC 7644) Users and Groups for
the company's identity provider (Okta, Microsoft Entra ID, Google
Workspace and others): create, read, filter (`userName`, `externalId`,
`displayName` eq), replace, patch (including Entra's string booleans and
`members[value eq "..."]` paths) and delete, with a bearer token the
server's operator makes (`relay scim-token DIR ORG`). A member's `ext_id`
names a directory user when it equals the user's `userName` (ignoring
case) or `externalId`. The server cannot sign the org record, so SCIM
changes act in two ways:

- at once, at the server (29.4): a user made inactive or deleted has every
  member log they name suspended in this organization
  (`suspended/<org>/<log>`), so their sessions read and write nothing of
  the organization's (one organization's directory cannot turn anyone
  off elsewhere); and a
  directory group that no longer lists a member takes away, at once, the
  group folders the member has only through the organization's group of
  that name (the directory can take away, never give: owners and
  administrators keep every group folder);
- in the signed record, when an owner's or administrator's device next
  runs `org sync`: it reads the directory (`GET /directory/<org>`, active
  users and groups), takes out members whose `ext_id` the directory no
  longer lists (members added by hand, without an `ext_id`, and owners
  stay; an administrator stays until an owner takes the role), sets the
  organization's group of each directory group's name to the members it
  lists (making the group when there is none), signs one new membership
  record, invites each directory user who is neither a member nor
  invited (29.3), into the groups the directory lists them in, and
  re-keys the group folders people left. The
  directory is served by the relay and not signed, so on its own it only
  takes away (R3U-4): members taken out of groups are taken out at once,
  but a member put into a group, a new group, or an invite for a new
  person with the groups it admits to, is printed (`add
  NAME-HEX LOG EXT-HEX`, `new NAME-HEX`, `invite-new USERNAME-HEX
  NAME-HEX,...` (`-` for no group), then `confirm HASH`) and
  applied only by `org sync DIR --yes HASH`, HASH being SHA-256 of
  exactly those lines, so a directory changed between the two runs adds
  nothing (the app shows the additions and asks). (Invites were made on
  every sync before, outside the confirmation: a relay could have an
  invite made for a user name it chose, admitting whoever answers it
  into groups no one confirmed, R4-4.) A sync queued at the
  console applies removals only. An
  organization may run `org sync` on a schedule on a dedicated admin
  device (an automation administrator): an identity of its own, listed
  as an admin, whose devices hold the group folders' keys like any
  admin's. Owners decide whether to have one; it should not run on the
  server.

### 29.8 Recovery (opt-in)

By default no one can open a person's vault but that person (G9 holds).
An organization's owners may turn on recovery for **work folders** only
(`org recovery on K DELAY ADMIN,...`):

- The owner's device makes a recovery secret (a scalar below the P-256
  order), derives an HPKE P-256 key pair from it, splits the secret
  k-of-n with Shamir over the P-256 scalar field among the named recovery
  administrators (each an owner or administrator and a member), wraps
  each share to that administrator's devices as a folder key is wrapped
  (HPKE mode_auth, 19.1), and forgets the secret. The new governance
  version's `recovery` holds the public key, k, the administrators in
  share order, `delay_sec`, the governance version the shares were made
  at and the owner who wrapped them. Turning it on again makes a new key;
  escrows under the old one no longer open.
- A member escrows a shared folder they own (`org escrow CID`): its key
  sealed by HPKE base mode to the recovery public key, bound to the org,
  the folder and its roster version, signed by their device
  (`escrow-<org>-<cid>`). The person's own vault is never escrowed; group
  folders need none (owners and administrators hold their keys). After the
  folder's key changes the person escrows it again; an escrow of an older
  version does not open.
- A recovery administrator asks to open a folder (`org recover request`):
  a signed request with the witness time (`recreq-<org>-<cid>`). The
  time is only the requester's word, so the relay takes a request only
  within five minutes of its own clock and records, once, when it took it
  (`recat-<org>-<cid>-<h>`, h the first 16 bytes of SHA-256 of the
  request, written by the relay alone); a request is written once and
  cleared before another. The request opens at the later of its time and
  the relay's receipt, plus `delay_sec`. The
  folder's owner sees it at once in `org show` ("recovery-request CID
  REQUESTER OPENS-AT"), and it is audited. No earlier than that, by
  witness time, each approving administrator's
  device opens its own share and wraps it to the requester's devices
  (`org recover approve`). With k shares the requester's device rebuilds
  the secret, checks it gives the recorded public key, opens the escrow
  and reads the folder (`org recover open`); each step is an audit event.

The delay is enforced twice: approving devices refuse before the
opening time (by witness time), and the relay serves an escrow to anyone
but its owner only to a recovery administrator with a request of their
own whose delay, from the relay's receipt, has passed by the relay's
clock. A relay that lies about its receipt can shorten the delay only
for a requester who also controls it; witness signatures over the
request's hash would close that and are not yet in the format. A delay under
72 hours (259200 seconds) needs `--short-delay`, so an owner sets one
only on purpose. The owner's device escrows a folder again by itself
whenever it changes the folder's roster (people added or removed, a new
key), so an escrow follows the folder. Residual risk, stated: k
administrators acting together can read a person's escrowed work folders
after the delay; turning recovery on is visible to every member in the
signed governance.

### 29.9 Running at scale

The relay keeps everything in a store (`relay serve ... --store SPEC`):
a directory (the default; Symbolon Home), PostgreSQL
(`postgres://USER:PASSWORD@HOST:PORT/DB`) or an S3-compatible object
store (`s3://KEY-ID:SECRET@HOST:PORT/BUCKET?region=R`, HTTPS under
`--store-ca`); `@FILE` reads the specification from a file so a password
is not on a command line. Sessions, sign-in challenges, suspensions and
the SCIM directory live in the store too, so the relay holds nothing of
its own and several relay processes run behind a load balancer.

- PostgreSQL: one table `symbolon_objects (k text COLLATE "C" PRIMARY KEY,
  v bytea)`, made when a relay starts; a connection per request,
  authenticated with SCRAM-SHA-256 (the password never crosses the wire),
  the extended query protocol with binary parameters. Objects written
  once (log events, mailbox messages, audit events) use `INSERT ... ON
  CONFLICT DO NOTHING`, so one writer wins across relays. With
  `?sslmode=verify-full` and `--store-ca` the relay asks for TLS
  (SSLRequest) and runs TLS 1.3 on the same socket, the server's
  certificate checked for its address; each statement then has a
  connection of its own, and the SCRAM salted password is cached on the
  relay's disk so that costs a handshake, not a key derivation.
- S3: path-style requests signed with Signature Version 4; objects
  written once use `If-None-Match: *` (412 for the loser); listings use
  ListObjectsV2 with `start-after` and continuation tokens.
- A directory: an object written once is first claimed with an exclusive
  create (`O_EXCL`) of `.NAME.claim` beside it, which one writer wins; the
  winner writes the bytes to a temporary file and renames it onto the
  name, so a reader sees nothing or all of it. Claims stay (listings skip
  names starting with `.`); a writer that dies between its claim and its
  rename leaves the name claimed and empty until an operator removes the
  claim.

A mailbox index is the first free one from a kept hint (`mboxn/<to>`,
the number after the last message), written once, so two relays never
give out the same index. Witnesses run apart
from the relay, ideally in different places and operated by different
people (Section 13.4). The server is configured by the organization's
device management: Android managed configurations and iOS managed app
configuration carry the server address, the org id and an invite code,
and lock settings policy fixes. Device management carries no keys.

### 29.10 The administrator console

The relay serves a console at `/console/<org>` when it is given its origin
(`--console-origin https://HOST:PORT`; Symbolon Home sets it). Owners and
administrators sign in with a passkey:

- A browser registers a passkey at the console (ES256); the relay keeps it
  waiting for a day and shows a short code (the first 8 hex digits of the
  credential id's SHA-256). The administrator's own device approves that
  code (`org console-key DIR CODE [FINGERPRINT]`, or the app): it
  recomputes the code from each waiting credential id itself (the relay's
  pairing of code and key is not taken on its word), refuses when more
  than one waiting passkey has the code, refuses a passkey whose RP ID is
  not the host of the relay the device knows, shows the key's fingerprint
  (the first 16 hex digits of SHA-256 of the public key, which the console
  page computes from the key the browser made and shows beside the code)
  and approves only once the fingerprint is confirmed: given (the app asks
  the person to type the one the console shows) or answered y on standard
  input after the PIN (R3U-6). It then signs a record binding the
  credential and its public key to their log (`conkey-<org>-<id>`), which
  the relay stores only from that device's session and only for a passkey
  waiting with the same key. Waiting passkeys older than a day are removed
  as new ones register.
- Signing in is a WebAuthn assertion over a fresh relay challenge (once,
  five minutes): the client data's type, challenge and origin, the
  authenticator data's RP ID hash and user-presence flag, and the ECDSA
  signature under the approved key are checked; the person must still be an
  owner or administrator. The session is an HttpOnly, Secure, SameSite=Strict
  cookie for eight hours. The page loads no inline script (its policy allows
  only the console's own script).

The console shows the organization as the relay holds it (records the
relay verified when they were written: governance, policy, recovery,
people, groups) and the changes queued there. It changes nothing signed:
a change made in the console (invite, add to or remove from a group,
remove a person, a policy setting, a sync) is queued, and takes effect only
when an owner's or administrator's device approves it (`org changes`, `org
approve DIR ID [HASH]`, or the app's list): the device shows the change,
signs it as it would its own, and tells the console the result; the relay
records which administrator's log did (a ninth field, "BY-DONE", after
the result). The relay serves the change again at approval, so the
approval names it (R3U-2): HASH is SHA-256 of the change's fixed fields
as listed, `ID KIND A-HEX B-HEX C-HEX BY`, which the app computes from
the change it showed; a change served differently under that id is
refused. Without HASH the device prints the change and its hash and asks
y/N on standard input after the PIN. For an invite the console is told
`made ID`; the code is printed on the device only (29.3). The
server holds no administrator key.

`org console DIR PORT` also serves a read-only page on the
administrator's own machine (127.0.0.1, behind a token) with everything
verified by that device, each audit event marked verified or broken.

## 30. Updates

A household is as current as its oldest party. On 2026-12-06 a household
moved its box and one phone to 0.14 while a laptop device still ran a
build three releases old; nothing said so until the household's key
refresh (Section 30.3) waited on the laptop and failed. This section makes
every party say which build it runs, makes the box offer each release to
the household's devices, and makes the steps that need every device wait
for them by name.

### 30.1 Versions

The agent carries its release version (`agent_version()`, `X.Y.Z`), the
same as the app's (`pubspec.yaml`) and the extension's; the release
workflow refuses a release whose three differ. `symbolon version` prints
it. Versions compare numerically, part by part.

### 30.2 Device reports

A device tells its relay which build it runs. After each `device` command
that succeeded, while it holds a live relay session (no PIN, no sign-in
for this), and at most once a day unless the report changed, it posts
`POST /report` with the body

    VERSION U R [W]

(`W` 1 while the device waits to join a key refresh, 30.3; `U` 1 when the security update of 0.14 has run, so the device's
transport key will not move again for it; `R` 1 when its share is past
the fix's key refresh). A device that starts a key refresh reports first,
signing in if it must (under the real PIN only). The relay keeps the
latest report of each party of each log, with the time it arrived by the
relay's clock, and gives a log's reports to a party of that log signed in
(`GET /reports`): a first line `relay VERSION NOW` (the relay's own build
and clock), then `PARTY VERSION U R W TIME` per report. A device that never reported is
not listed.

The relay is untrusted (Section 20.1) and so are the reports: a report
only decides when the agent waits and what it tells the person, never what
it signs or which keys it accepts. A relay that lies about them can delay
a refresh or a notice, or start a refresh that then fails as it would
have without the check; it can do neither for a party it cannot already
withhold messages from.

`device status` prints `relay-version VERSION`, then one line per device
of the quorum, `device ID VERSION STATE TIME LABEL`: ID the party's first
8 bytes in hex, STATE `update-done`, `update-due` or (with VERSION
`unknown` and TIME `-`) `update-unknown` for a device that never
reported, and the label last since it may hold spaces. The app lists the
devices on an older build than the relay's, or with no report.

### 30.3 The key refresh waits for every device

A key refresh (re-share to the same parties, SPEC 11.3) needs every
online party, and each must hold the others' current transport keys for
its whole run. The security update of 0.14 moves a device's transport key
(Section 14.2) and then runs the household's one refresh; a device that
updated while another device's refresh was under way could not open that
refresh's invitation, sealed to its old key, and the refresh failed.

So a device whose own update is done reports it (30.2), then starts or
joins the refresh only when the reports say every other device of the
quorum has finished its update too. Until then it names the ones that have
not (`waiting for "laptop" (last seen with 0.14.1, 3 days ago) to finish
the security update: run it there now ...`), checks again every 20
seconds, and after 30 minutes gives up with nothing changed, naming them
again. A relay that keeps no reports (one from before them, which answers
404) is not waited on: the refresh starts at once, as before. A relay that
is away or failing is waited for like a device. The 30 minutes count from
when the device first began waiting (kept in `refresh.wait-since`), so
reading the log again, or reports that keep changing, do not start them
over.

A device that had to wait reads the log again before it goes on, since
the devices it waited for moved their transport keys meanwhile: the
invitation is then sealed to each device's current key.

Then one device leads: the first device of the quorum (removed parties
left out), always. The others only join, never lead, so two refreshes can
no longer run at once, and the devices may be started in any order,
minutes apart:

- A joining device reads its mailbox from where it stands when it begins
  to wait, so an invitation from an earlier refresh that was given up is
  never taken, and says every 20 seconds that it waits (the report's
  fourth field, W = 1). It joins the first invitation that comes, and gives
  up after 30 minutes naming the leader (`waiting for "phone" to start the
  refresh: finish the update there too`).
- The leader invites only when every other device has said it waits
  within the last 90 seconds (by the relay's clock, which `GET /reports`
  gives in its first line), checking every 10 seconds and naming the ones
  it waits for; it gives up after 30 minutes. Its invitation therefore
  comes after each joiner began reading.

Before this, every device waited 120 seconds for an invitation and then
led its own refresh, and a device read its mailbox from a mark that each
signature moved to the end of the mailbox: an invitation that came before
the second device started, or before a signature on it, was never seen,
and the two devices ran two refreshes that both failed (2026-12-06, twice).
With a relay that keeps no reports the devices still do as before. The
app allows the whole update 60 minutes.

A device that moves its transport key while a refresh is under way still
cannot open that refresh's messages; the refresh times out and runs again
when the device's update is done.

### 30.4 The cosigner keeps signing during a refresh

The cosigner checks a re-share's invitation in its mailbox loop as before
(the log, the plan, the requesting device's signature) and records its
session there; the session itself, which waits up to 30 minutes for the
other parties' rounds, runs in a process of its own beside that loop. A
refresh that is slow or dead never holds up a signature again: before
this, the loop ran the session itself, and every signing request waited
behind it (2026-12-06: Pylon's logins failed for half an hour behind a
refresh whose devices had given up). `cosigner serve` runs the jobs its
loop leaves (`cosigner reshare-run DIR PRIMES`), one at a time: one job
may wait while another runs, and an invitation that comes while one is
waiting is dropped (its device asks again). Without `cosigner serve` (a
loop run by itself), the loop runs the session itself, as before.

What the devices send after a re-share and that needs its outcome (the
kit key, the vault OPRF dealing, the reshare event to cosign) waits in the
loop, up to 3 minutes, while a session runs in its own process
(`reshare-job.running` names that process): taken earlier, before the
session had kept its pending files, it was refused as "without a pending
re-share" and the refresh failed.

### 30.5 Signed releases

Each release's `SHA256SUMS` is signed with the release key, an Ed25519
key kept only as a secret of the repository's release workflow:
`SHA256SUMS.sig` holds the 64-byte signature over the file's exact bytes,
in hex. The agent and the app pin the public key; an update is installed
only when `SHA256SUMS.sig` verifies under it and the file's SHA-256 is the
one SHA256SUMS lists for its name. A checksum from the place the file came
from proves nothing; the signature is what ties the file to this project.

Replacing the release key needs a release, signed with the old key, whose
agent pins the new one.

### 30.6 Where updates come from

The household's relay says which build it runs (`GET /version`, no
session). A device is offered that release when it is newer than its own:
the box is updated first (each release's notes ask for that), so a device
never moves past the services it talks to, and updating the box is what
offers the update to every device. Only when the relay does not say (a
relay from before 0.15.0, the relay away, no device set up) is the
project's latest release offered.

The files and their `SHA256SUMS` and `SHA256SUMS.sig` come from the
project's releases on GitHub (`releases/download/vX.Y.Z/NAME`; the latest
through `releases/latest/download/NAME`). The box does not keep copies: it
is a static program in an empty image, without the CA certificates to
fetch them or a way to serve tens of megabytes without holding them in
memory. Where the bytes come from does not matter to their checking: a
device never installs a file it did not check itself as in 30.5. A release
that is not newer than the device's own is not offered, signed or not.

`symbolon update check [DIR]` prints `update X.Y.Z (WHY; this device runs
A.B.C)`, then `apk NAME SHA256` and `url URL` for the app, or `up-to-date
A.B.C`; it exits 1 only when it got no answer. The app runs it once a day
and on every start.

### 30.7 Installing

Nothing installs unasked. The app shows `Symbolon X.Y.Z is available`
on its home page, with the device's own version; one tap downloads the
file, checks it (30.5) and hands it to Android's installer, which asks
again. On Linux, `symbolon update [DIR] [--yes] [--to PATH]` asks `Install
it at PATH? [y/N]` (unless `--yes`), downloads the agent for its machine
(`/proc/sys/kernel/arch`: x86_64 or aarch64), checks it, keeps the old one
as `PATH.prev` and puts the new one in its place. PATH is this program
(found on `PATH` when it was run by name).

The app also shows the household's devices that are behind (30.2): "Your
laptop runs 0.12.1: update it", since an old device is the one that holds
the others back.

### 30.8 Device names and notices

**Names.** A device tells the relay its name (`POST /name`, UTF-8 in hex,
at most 64 bytes), kept at `name/LOG/PARTY`; `GET /names` gives a log's
names, one `PARTY NAME-HEX` line each, to its signed-in devices. A name is
well-formed UTF-8 with no control character (C0, DEL, C1), no line or
paragraph separator and no invisible or direction mark (U+200B..U+200F,
U+202A..U+202E, U+2060..U+206F, U+FEFF): the relay refuses another one
(400), and a device ignores one it is served. The name is the one its
person gave it (`symbolon device name DIR NAME`), else what the app says
the device is (Android: maker and model, "Google Pixel 8a"), else "Linux
computer": never the host name, which is the person's to give out. Two
devices shown by one name are told apart by the start of their IDs
("Pixel 8a (0102)"). It is sent with the device's report when it
changed. Every message and list that names a device uses it, in place of
the log's label ("this device", "device 2": the labels inception and
enrollment wrote, which say nothing to another device). Names are apart
from the reports so a relay before them still takes reports; like the
reports, they are words only, as untrusted as the relay.

**Notices.** A device waiting in a key refresh, leader or joiner, says so
in its report every 10 to 20 seconds (W = 1, 30.3). On Android, while the
security update or the refresh is due on the device, a background check
every 15 minutes runs `symbolon device waiting DIR`, without the PIN,
under the relay session the device kept: one line `waiting ID NAME-HEX`
per other device that said so in the last 2 minutes. Each becomes a
notification ("Pixel 8a is waiting for this device: open Symbolon and
tap Finish the update"). The check stops itself once nothing is due (the
command says `nothing-due`), and the app asks once for the permission to
notify. A device
whose kept session ran out gets no notice; opening the app shows the same.

**The leak scan in the update.** The security update runs the mail scan
of 6.2.1 itself, while it has the PIN, when it has not run in the last 30
days (the mail it reads): before the refresh, while the device still
holds the share it checks against. A scan that cannot run says so and
does not stop the update.

## 31. A new household key

The advice of 6.2.2 tells a household made before the nonce fix to
replace its root key. This section is how, without a new identity: the
same log, devices, cosigner, kit sheet, vault, shared folders and
organizations, and a new root key `X'` and chain code `cc'`. (The text of
6.2.2 and 26.5 that calls this "a new identity" is superseded.)

### 31.1 What changes and what stays

- New: `X'` and its shares (a fresh distributed key generation, never a
  re-share: a re-share keeps `X`), `cc'`, and so every credential made
  from now on. Each Threshold passkey, SSH key and SSH certificate
  authority is under `X` and `cc` (10.3), so each must be made again and
  registered again where it is used (31.4).
- Kept: the log and its `log_id` (H(E0), not a function of the current
  root), so fingerprints, shared folders and organizations do not change;
  the parties, their device keys and the threshold; the vault key and the
  vault OPRF key (its commitments stay across epochs, 18.10); the kit
  sheet (31.3).
- The old root stays usable for signing for 90 days (31.5), so nothing
  stops working while logins move, and is then deleted everywhere.

### 31.2 The ceremony

It runs as the key refresh does (30.3): every device must take part, the
household's first device leads, the others say they wait and join, in
any order within 30 minutes, and each says whom it waits for.

1. The leader draws `cc'` (32 random bytes) and invites the cosigner and
   every device to a key generation for epoch `e + 1` over the same
   parties; the invitation names the log, the current head and epoch.
   The leader plays the kit's seat, as at inception (10.6).
2. The parties run the CGGMP21 key generation of inception. Each keeps
   its new share apart from its current one.
3. The leader sends `cc'` to every other device under HPKE mode_auth, as
   enrollment sends `cc` (11.1), and seals `cc' || vault_rk` for the kit
   under a new `k_K` split as at inception (31.3).
4. The event `rekey` (tag 8) carries the new quorum: the same parties and
   threshold, `root_pubkey = X'`, epoch `e + 1`, the key generation's
   transcript digest, and the unchanged vault OPRF commitments. It is valid
   only when signed by every device party and the cosigner (each signs
   only after keeping its new share), applies at once, and is refused when
   anything but the root, the epoch and the transcript changed.
5. Once the event is in the log each party makes the new share current
   and keeps the old one as the retired root's (31.5).

A party that took part and then sees no `rekey` event within the
session's 30 minutes deletes its new share: the household keeps `X`.

### 31.3 The kit

The kit's sheet holds a seed for static keys (10.6), not a share, so it
stays. The leader splits the kit's new share `x_K'` and a new `k_K'` as at
inception (`kit_split`): the halves `a'`, `k_a'` wrapped to the kit's
existing HPKE key, `b'`, `k_b'` to the cosigner, and `cc' || vault_rk`
sealed under `k_K'`. A recovery after the rekey opens the new blobs with
the same sheet. Blobs of the old root are deleted with it (31.5).

### 31.4 Moving the logins

After the rekey the agent lists what still uses the old root, from what it
holds: the vault's threshold SSH keys and certificate authorities, and,
in the app, the passkeys it registered (its credential list). For each:

- **SSH key**: a new key is made under `X'` with the same name and the
  new public line shown, to replace the old one in `authorized_keys`
  where it is used; the old one is deleted when the person says so.
- **SSH certificate authority**: a new one likewise, to replace the old
  in each server's `TrustedUserCAKeys`; certificates are issued again
  under it.
- **Passkey**: the app opens the site; signing in there with the old
  passkey still works, and the site's own passkey settings add a new one,
  which the agent makes under `X'`. The person removes the old one at the
  site and marks it done. The rollover extension (26.5 method 1) is
  offered only where the advice allows it.

The home page shows "N logins still use your old household key; it stops
working on DATE", and the list.

### 31.5 The retired root

Each party keeps the old root's share, and each device the old `cc`,
marked retired with the rekey event's time + 90 days. Signing finds a
credential under `cc'` first, then under the old `cc`, and signs an old
credential with the retired shares at the old epoch; nothing new is ever
made under the retired root. Retired shares are not refreshed. At the
date, or when the person says every login has moved, each party deletes
the retired share, the old `cc` and the old kit blobs, and the agent no
longer offers the old credentials. The duress profile's subset is made
again under `X'`: a duress unlock never signs with the retired root.

### 31.6 Checks

- The log: `rekey` keeps `log_id`, parties, threshold and vault OPRF
  commitments; changes the root only through a fresh key generation's
  transcript; needs every device and the cosigner.
- The cosigner takes part in a key generation after inception only for a
  `rekey` invitation from a device of the log, signs the `rekey` event only
  when the root in it is the one its own new share gives, and refuses a
  re-share-shaped event whose root differs (the guard 11.3's
  `event_is_invite` lacked).
- A device refuses to join a rekey whose invitation is not from the
  household's first device, or whose head is not the one it verifies.


---

## Appendix A. Red-team audit of draft 1

Adversarial review of draft 1, 2026-10-12. Severity: Critical (defeats a
core goal for a realistic attacker), High (defeats a goal under stated
conditions, or endangers the principal), Medium, Low.

| ID | Sev. | Finding | Fix (draft 2) |
|---|---|---|---|
| A-01 | High | The cosigner could receive the final signature; with `m` it could recover each credential's public key by ECDSA key recovery and link every use (breaks G12). | Signature delivered only to the initiating device (6.2, 12.2). |
| A-02 | Critical | A stolen kit plus one compromised device met `t = 2` and signed everything with no cosigner, delay or veto involved. | Kit material split with the cosigner and released only after an effective recovery (10.2, 10.6, 13.2). |
| A-03 | Critical | Refresh every 30 days put the offline kit's share in a dead epoch: recovery would silently stop working a month after setup. | Offline parties hold static keys; their current material is computed by the online parties and stored wrapped (10.6). |
| A-04 | High | A single device could sign authority events (if `policy[1] = 1`), evicting the others; a thief holding one device could veto every recovery forever; the DK was usable without unlock. | `policy[1] >= 2`, delayed single-signer events, weakening policy always delayed (8.2); DK gated on unlock (9.1); veto needs unlock; contested recoveries escalate (13.4). |
| A-05 | High | Duress wrote an event to the log and stopped continuity tokens: both observable by a coercer, endangering the principal. A sync service could suppress recovery notices. | No duress trace outside the cosigner (8.1, 14.2); tokens independent of duress (15); refusals look like faults (14.3); devices poll witnesses directly (13.4). |
| A-06 | Critical | The duress profile held the share and the chain code, so it could compute any credential's tweak and sign for it with the cosigner, which is blind to the credential. | Duress blob holds subset tweaks only, never `cc` (9.2, 14.3). |
| A-07 | High | Delays were measured by an advisory, signer-chosen time. | Witness time, majority of witnesses (8.3, 13.4). |
| A-08 | Medium | Assertion flags unspecified; UV could be asserted without verification. | Truthful BE/BS/UV/UP (10.4). |
| A-09 | High | Recipes: a compromised repository or recipe could direct secrets into visible fields, visit added origins, or click destructive controls; the AI fallback was available for every item. | Threshold-signed, logged recipes with a hold; origin intersection; typed slots; destructive list; fallback off by default and never for high-value items (26.4). |
| A-10 | Medium | Additive tweaks have related-key pitfalls; no analysis. | Requirement that `τ` stay unpredictable; proof listed as open (10.3, 27.3 C-01, 28). |
| A-11 | Medium | PCR-bound seals break on firmware updates, locking the principal out of a device. | `PolicyAuthorize` only; recovery path, never a weaker seal (9.1). |
| A-12 | High | A relying party could replay another relying party's credential ID; the encrypted ID was not bound to the request's RP ID. | MAC'd credential ID checked against the request's RP ID (10.3). |
| A-13 | Medium | Verifier-constrained release checked one entry point's capabilities, which shared state bypasses; it risked being presented as a guarantee. | Whole-program capability set, declassification points, secret typing, marked experimental (17.4). |
| A-14 | High | A removed device could sign an acceptable vault head by citing an old log sequence; a new device's first vault state came from the untrusted service. | Signer must be in the verifier's current quorum (18.4); new device anchored to the enrolling device's heads (11.1). |
| A-15 | Critical | No rule for agent updates: one malicious update compromises every principal. | Threshold-signed, transparency-logged, reproducible updates; peers pin builds (21.4). |
| A-16 | Low | Co-signing requests were replayable. | Session identifiers (10.4). |
| A-17 | Medium | Verification sign-ins could trigger site lockouts; concurrent rotations on two devices could leave the site's state unknown; rotation assumed vault access while locked. | Rationed attempts, per-item lease, rotator role (26.1, 26.3). |
| A-18 | Medium | A continuity-token issuer could deanonymize with per-principal keys. | One logged key per epoch; agents check (15). |
| A-19 | Medium | Rollover after a root-key compromise races the attacker. | Rollover only while the key is uncompromised; relying-party recovery otherwise (26.5). |
| A-20 | High | Second pass, on the contest rule: one device against a stolen kit, without guardians, is undecidable, and the rule awards it to the kit. | Stated; setup recommends guardians, a second device and a kit passphrase (13.4). |
| A-21 | Low | Second pass: writes to the duress blob at each epoch would reveal that a duress profile exists. | Devices without one rewrite the random blob on the same schedule (9.2). |

Not changed, accepted as residual (24.2): cosigner plus one compromised
unlocked device meets `t = 2`; threshold-ECDSA implementation risk;
timing correlation by a colluding cosigner and relying party; recipes as
a supply chain; inferable duress.

### Additions, 2026-12-10: the post-quantum passkey proof (6.3.8)

Adversarial review of Section 6.3.8, written with its first
implementation. The adversary is the one 6.3.8 is for: it breaks P-256
(A11), so it forges ES256 for any credential whose `P` it knows, and it
may also hold a removed device's files or the duress PIN.

| ID | Sev. | Finding | Fix |
|---|---|---|---|
| A-22 | High | A proof outside what ES256 signs (a client extension output, a second message) can be paired with another assertion by whoever sits between the authenticator and the relying party. | The proof is an authenticator extension output inside the authenticator data, which ES256 covers; the proof covers the rest of the authenticator data, the client data hash, the credential ID and the relying party (6.3.8.2). |
| A-23 | High | A relying party that took a new post-quantum key on ES256's word would hand the credential to anyone who breaks P-256. | A relying party moves only along links signed by the post-quantum key it holds; a key with no link from its own is refused (6.3.8.4, 6.3.8.6 step 7). |
| A-24 | High | A removed device's copy of a shared root, with a quantum computer, signs in wherever the relying party has not moved on. | A device leaving always brings a new generation; a retired key presented, or a second successor of one, freezes the credential (6.3.8.6 steps 4, 5). Residual, stated: until the household's next sign-in at each relying party (6.3.8.8). |
| A-25 | High | Under the duress PIN a relying party that asks for the proof would get none, and the failed sign-in would tell the coercer the duress PIN was used. | The duress slot carries the subset roots; a subset credential's key comes from them under either PIN, with the same key, chain, sizes and work (6.3.8.5). |
| A-26 | Medium | Whoever holds the duress PIN can copy the subset roots, and with a quantum computer later sign in to the subset's relying parties without the cosigner. | Ending a duress includes `device pq rotate` (14.3). Residual, stated: until the rotation reaches each relying party (6.3.8.5). |
| A-27 | Medium | One post-quantum key across relying parties, or one per device, would let relying parties link credentials or count and tell apart the household's devices. | One key per relying party and credential, from a root all the household's devices share (6.3.8.3). |
| A-28 | Medium | A root derived from the chain code or vault key, or dealt in a suite-1 envelope, could be read from harvested traffic by whoever breaks X25519 and P-256. | Roots are random, dealt only in suite-2 envelopes; no proof in a suite-1 log (6.3.8.4). |
| A-29 | Medium | A device holding a share of one epoch and roots of another would present a key its relying parties have retired, and freeze the household's credentials. | A joining device keeps the dealt roots aside with its new share and takes both into use together, and takes no older generation; the leader keeps its own before it deals (6.3.8.4). |
| A-30 | Medium | A recovery from the kit would start without the roots and break every chain. | The kit's sealed secrets carry the roots; the recovery's re-share draws a new generation (6.3.8.4). |
| A-31 | Low | If the signature were not the last bytes of the authenticator data, what it covers would depend on how a verifier re-encodes the rest. | The output is the last extension, the signature its last element, and the verifier checks the data ends with its exact encoding (6.3.8.2, 6.3.8.6 step 3). |
| A-32 | Low | A forged fork, or a retired key named without its signature, could be used to freeze someone else's credential. | A freeze needs the retired key itself to have signed: the conflicting link (step 5) or the proof (step 4). A retired key is public, and ES256 is no bar to an adversary who breaks P-256 (6.3.8.6 steps 4, 5). |
| A-33 | Low | Enrolling a post-quantum key on an existing credential trusts ES256 once. | Only while the relying party still trusts P-256, and never over an existing key (6.3.8.6). |


## Appendix B. Red-team note on suite 2 and the application API

Adversarial review of Sections 6.3, 12.5 and 22.4, 2026-11-29, written
with the first implementation. Severities as in Appendix A.

| ID | Sev. | Finding | Fix |
|---|---|---|---|
| B-01 | High | Found while specifying witness co-signatures: the suite-1 witness message `["symbolon v1 witness", log-id, seq, digest]` does not cover the witness time sent beside it, so whoever relays co-signatures (A1) can rewrite an event's witness time. Set a `recover`'s time back to its predecessor's and its delay has already run; the cosigner's release check (13.4) reads the same times. This undoes A-07 for suite-1 logs. | Suite 2 signs the time (6.3.5). Suite 1 gains a timed witness signature beside the old one (20.3) and a delay that runs from signed time only, adopted as below. |
| B-02 | High | Encrypt-then-sign lets anyone strip the signature from `(ct, c)` and sign it as themselves, so a party could claim another's dealing. | The sender's party id and LK digest are in the KDF info and the AAD (6.3.4); a re-signed envelope does not open. |
| B-03 | High | A migrate that left the kit classical would let a P-256 breaker reveal the kit's ES256 recovery key (its public key is in the quorum) and file a `recover` under suite 2. | The kit is bound at the migrate and signs it; a suite-2 kit `recover` needs the kit party's composite signature too (6.3.6). |
| B-04 | High | Downgrade by truncation: a sync service serves the log as it stood before the migrate. | A lower sequence is a rollback to every agent that saw the head (8.4); an application MUST stop on a lower suite (22.4.3); a new device's first head is the enrolling device's (A-14). A party that has seen nothing since before the migrate sees a freeze, which 20.4 warns of; it cannot be shown a forged suite-1 continuation, which needs signatures of the current quorum. |
| B-05 | Medium | Key substitution at the migrate: one device binds its own LK for the cosigner, then reads the cosigner's envelopes. | Each binding needs both the bound party's ES256 signature and its composite signature under the bound LK (6.3.6, item 4). |
| B-06 | Medium | A migrate while a `recover` is pending would, when the recovery took effect, put parties without suite-2 keys into a suite-2 quorum; a reshare could also swap a surviving party's LK silently. | A migrate is refused while anything is pending or proposed; a reshare keeps survivors' LK and KK; every entering party carries both (6.3.6). |
| B-07 | Medium | The duress profile could hold the LK and KK seeds, and with them sign log events or read what is sealed to the device's KK. | The seeds derive from the DEK, which only the real profile holds (6.3.2); the duress profile has no suite-2 keys and speaks HPKE under its own transport key (D-4), and log events need the DK's ES256 signature too, whose TPM policy is the real PIN's (9.1). Residual: a duress session is classical, and the relay can tell it from a real one. |
| B-08 | Medium | The restricted bit, once given to an application, can leak: shown on screen, logged, or answered with a different size or timing. | One bit, the same frame in both profiles, only to allowed executables with the `duress` grant; an application MUST NOT display it and refuses as 14.3 does (22.4.3). Residual: an application that does not follow this exposes the principal, which is why it needs the principal's allow. |
| B-09 | Medium | A grant could be replayed for another request, or used by a party long after. | It binds the application's own request digest, the requester, the epoch and the cosigner's witness time; the application's party checks the digest and the request's lifetime (12.5). Session identifiers are single-use at the cosigner. |
| B-10 | Medium | One application asks for another's purpose and spends its budget, or a compromised application on an unlocked device asks for grants at the limit. | Purposes are granted per executable (`grant:PURPOSE`, 22.4.1) and counted per device and purpose (12.5). Residual: a compromised allowed application gets grants up to its budget, as a compromised device gets signatures up to field 1. |
| B-11 | Medium | Found while testing: a process that is not dumpable hides `/proc/PID/exe` from its own user, and every Resid program in secret mode is one, Hythe included. The digest check cannot see such an application; identity by path would accept a replaced binary, and by name, any program that names itself so. | An application key proved for each connection's challenge (`--key`, 22.4.1); the digest of `/proc/PID/exe` where the kernel shows it; for a hidden application without a key, only an entry the principal allowed `--name-only`, said so in the audit. Residual: an application key is as safe as the application keeps it; a name-only entry stays a name. |
| B-14 | Medium | A proof replayed from another connection, or a key-holding application answered by name when its key is missing. | Each challenge is fresh per connection and signed over with the request; a keyed entry is matched only by its key; a proof that does not verify is refused rather than ignored (22.4.1). |
| B-15 | Medium | A party could bind another's suite-2 key in a migrate, or a relay could swap a witness's LK at `GET /pq`. | Each party checks that the migrate binds exactly its own keys before it signs (6.3.6); a witness LK counts only with that witness's ES256 and composite co-signatures under it. |
| B-12 | Low | Suite-2 envelopes are not deniable. | Stated (6.3.4); between one principal's parties it costs nothing. |
| B-13 | Low | `log_head` gives an allowed application the log id and every party's public keys. | Public by design (any holder of the log id can fetch the log); still behind the `log` grant. |

**B-01 for suite-1 logs: compatibility.** Existing logs hold events
whose co-signatures have only the old, untimed form, and they must go on
verifying. The fix is adopted in three steps, none of which needs a
migrate:

1. *Both forms.* From release 0.14 witnesses sign both forms (20.3) and
   relays store both. Verifiers count a co-signature towards the majority
   by its old form, as before, so every existing log still verifies. An
   event's time is *signed* when a majority of the policy's witnesses gave
   a valid timed signature; the median is then taken over signed times
   only, and a time not signed by its witness is never used.
2. *Ratchet.* The first event of a log whose time is signed makes the log
   *timed*: from then on every event's time must be signed, or the event is
   refused. A relay that strips timed signatures cannot take a log back.
3. *Dated point.* Until the dated point, witness time 1803859200
   (2027-03-01T00:00Z), delayed events (`recover`, or an authority event
   signed by too few devices) take effect as they always did, at the
   witness time of the event that follows them or at the verifier's `now`,
   so that a log's later events are checked against their effect; in a
   timed log those times are signed (step 2). From the dated point on, a
   delayed event takes effect only at a signed time and only if its own
   time was signed: one filed before its witnesses signed timed
   co-signatures never takes effect after that point and must be filed
   again with witnesses that sign the timed form. A veto of it still
   works.

So the window of B-01 closes for a log as soon as its first event is
co-signed in the timed form, and for every log at the dated point; an
attacker who backdates an untimed `recover` gains nothing after it. The
verifier's `now` is always a signed witness time (the nonce query of
13.4), so step 3 cannot be argued with a forged clock. Suite-2 logs are
timed from their migrate on.

Not changed, accepted as residual (24.2, 6.3.7): passkeys, CGGMP21 and the
threshold OPRF stay classical; material sent before a migrate stays
exposed; LK and KK seeds live in software; B-01 for untimed suite-1 logs
until their first timed event or the dated point.


## Appendix C. Red-team note on sign-in progress, cancel, speed and browser passkeys

Adversarial review of 10.4.1, 10.4.2 and 22.5.1, 2026-12-10, with the same
severities as Appendix A.

| ID | Sev. | Finding | Fix |
|---|---|---|---|
| C-01 | High | The progress shown could tell a coercer that the duress PIN was used: `duress_sign` skipped the steps `run_sign` reports (the relay session, the request), so its stages would come in another order and sooner. | The duress path writes the same lines in the same order; the app maps lines, not PINs, to what it shows; no stage is shown by a timer (10.4.1). The timing of the work behind the stages stays as 14.2 states it. |
| C-02 | Medium | A cancelled session counted as an abort would let a person who cancels three times in a row trip "stop and alert" (6.2) against their own household, and would blame no one. | A cancel is not an abort: it identifies no one and moves no counter (`record_run`); tested. |
| C-03 | Medium | Cancel by ending the agent leaves the cosigner waiting two minutes for a round, holding its one session; a Retry right after then finds the cosigner busy. | The agent sees the stop file within a second, posts what it owed, then a `WRefused` for the session to every party; the cosigner ends its session on it (10.4.1). The agent is ended only when it has not exited six seconds later. |
| C-04 | Low | The stop file `DIR/cancel-PID` can be created by any process of the same user. | Such a process can already end the agent or read its directory; it gains nothing new. The file only ends a session, and only that agent's. |
| C-05 | High | A script in every page could be used by a page to obtain a passkey for another site: the page controls what the script sends. | The origin comes from the browser (`sender.url`, `sender.origin`, the tab's URL, which must agree); the host refuses origins as G14 does; the window forms the client data itself from that origin and offers only passkeys whose RP ID the origin may use; credential IDs are bound to their RP (A-12). A frame inside another site's page is handed back to the browser (22.5.1). Tested end to end. |
| C-06 | Medium | A page could open the Symbolon window over and over. | One request at a time, the fill's lock (22.7); the window is the person's to refuse, and the page only learns "cancelled". |
| C-07 | Low | A page can tell that the extension is installed (the wrapped functions are not the browser's), and whether Symbolon had a passkey for that page (an immediate hand-back versus the window). | The script marks nothing on page objects; what remains is visible only to the site the passkey is for, about itself. Accepted. |
| C-08 | Medium | Keeping a session's connection to the relay for the whole session would hold up the relay's next batch of connections, the cosigner's among them, until the session ended. | The connection is replaced once a second old, as before (10.4.2). |
| C-09 | Low | Faster reads in a session mean more requests to the relay. | Only within a session (seconds), on one connection for a device; idle waits keep 100 ms. |

No presignature pool was added (10.4.2), so there is no presignature to
reuse, delete or bind; the rules for one would be: single use, bound to
the key, the quorum and the credential, held in secret types, deleted when
used, and discarded on a change of quorum, a revocation, a re-share, a
lock or the duress PIN.
