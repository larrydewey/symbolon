# Model status

Every lemma of SPEC Section 27 and the model that carries it. A property is
claimed only where its lemma reads **verified** here.

Run with `MODEL_TIMEOUT=180 ./run.sh <model>` to reproduce a single model.
`./run.sh` exits non-zero while any lemma below is unverified.

| Lemma | Model | State |
|---|---|---|
| L-01 uniqueness (`L01_one_head_per_seq`) | `log.spthy` | verified |
| L-01 uniqueness under device-key compromise | `log_device.spthy` | verified |
| L-01 uniqueness under witness compromise | `log_witness.spthy` | verified |
| L-01 extension (`L01_extends_previous`) | `log.spthy`, `log_device.spthy`, `log_witness.spthy` | verified |
| L-01 authorization, no quorum change (`L01_authorized`) | `log_device.spthy` | verified |
| every acceptance was co-signed (`H_accept_cosigned`) | `log.spthy`, `log_device.spthy`, `log_witness.spthy` | verified |
| every co-signature came from this log's witnesses (`H_cosign_origin`) | `log_witness.spthy` | verified |
| honest protocol completes (`sanity_event_accepted`) | `log.spthy`, `log_device.spthy` | verified |
| witness setup sanity (`sanity_witness_setup`) | `log_witness.spthy` | verified |
| quorum change sanity (`sanity_reshare_setup`) | `reshare.spthy` | verified |
| quorum change safety (L-01 reshare, L-03, L-04) | `reshare.spthy` | not yet attempted |
| L-02 fork prevention and fork detection | `fork.spthy` | verified |
| L-23 post-quantum passkey proof: binding to relying party, credential and challenge (`proof_binding`, `register_binding`, `accept_once`) | `pq_passkey.spthy` | verified |
| L-23 post-quantum key changes only along the chain (`moves_only_by_chain`) | `pq_passkey.spthy` | verified |
| L-23 a removed device's root after the relying party moved on (`moved_stays`, per ceremony) | `pq_passkey.spthy` | verified |
| L-23 an adversary's move is never silent (`takeover_not_silent`, per ceremony; `sanity_fork_freezes`) | `pq_passkey.spthy` | verified |
| L-23 post-quantum proof sanity (`sanity_register_and_sign_in`, `sanity_rotation_followed`) | `pq_passkey.spthy` | verified |
| L-03 to L-22, C-01 to C-05 | -- | not written |

## What the verified lemmas do and do not establish

They hold for bounded traces: two parties, three intended bodies, two
acceptances, one quorum of two device keys. Unbounded extension of a log is
not established, and each model header says which compromise rules are
active. `log_device.spthy` states authorization for a single quorum;
`reshare.spthy` is where a quorum the adversary installed itself is handled,
and that lemma is not yet verified.

`pq_passkey.spthy` (SPEC 6.3.8) gives the adversary ES256 outright, as
one who breaks P-256 has it, so a relying party there decides on the
post-quantum proof alone. Its lemmas establish, for two generations of
roots and any number of relying parties and credentials:

- an accepted proof under a household key was made by the household for
  that relying party, credential and challenge, unless that key's root
  was revealed; a proof is not accepted at another relying party, for
  another credential or for another challenge;
- a relying party moves from a household key to another only along a link
  signed by the key it holds, so ES256 alone never changes it;
- once a relying party has followed the household to generation 2, a
  revealed generation-1 root (a removed device's copy) gets no sign-in
  there; if the adversary moved first, the household's next sign-in is
  never accepted there, and the fork freezes the credential.

They do not establish: anything about a relying party the household has
not signed in to since the rotation (the stated limit of SPEC 6.3.8.8);
more than two generations; the revocation lemmas across many ceremonies
by the prover itself (each is per ceremony, extended by an induction
argued in the model's comments); unlinkability across relying parties,
which is a privacy property for an observational-equivalence model; and
anything about the threshold ES256 assertion, which the model omits.

## Why the models look the way they do

Four traps cost most of the time, and each is commented where it occurs:

- A restriction's timepoints may all denote the same event. `All ... #i #j
  #k. F @ #i & F @ #j & F @ #k ==> F` forbids *one* event, not three,
  unless the ordering `#i < #j < #k` is written out.
- `functions: succ/1` is a free function, so the adversary has no deduction
  rule for sequence numbers. It can only relay a sequence number a rule put
  on the wire, which is why every signature is published with its message.
- `!DevKey` holds a raw key and a head may hold a pk; mixing the two makes
  premises unsatisfiable and silently kills every honest acceptance.
- A rule that sends out a term carried in a linear state fact (an
  adversary-chosen credential ID echoed in a challenge) makes every message
  look derivable through the state's loop, and the prover never ends.
  `pq_passkey.spthy` sends out only fresh values, and its oracle solves the
  relying party's record last.
- A verification token that does not name the keys that signed can be spent
  by an acceptance under a different quorum. That was a real
  counterexample to `L01_authorized` before the token carried them.