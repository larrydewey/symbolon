# The relying party's reference verifier

A relying party that wants Symbolon passkeys' post-quantum proof (SPEC
6.3.8) verifies it beside the ES256 assertion. These files are a reference
for that, written apart from the agent: they import only Resid's standard
library (`pqhybrid`, `ecdsa`, `cborv`, `crypto`, `word`, `cose`), never
`src/`.

| File | What it is |
|---|---|
| `pqverify_lib.resid` | Registration and assertion checks, SPEC 6.3.8.6 step by step, and the record a relying party keeps per credential. |
| `pqverify.resid` | The command `symbolon-pqverify`: `challenge`, `register`, `assert`. |
| `pqverify_cross_test.resid` | Tests against an adversary that holds the ES256 key, as one who breaks P-256 would. |
| `vectors.resid` | Writes `tests/vectors/pq-passkey.txt`, deterministic, byte for byte. |

Build and check (with the usual memory cap):

```sh
residc rp/pqverify.resid -o target/symbolon-pqverify --verify-lib-dev -depmap target/deps.map
residc rp/vectors.resid -o target/symbolon-pqvectors --verify-lib-dev -depmap target/deps.map
residc test rp/pqverify_cross_test.resid --verify-lib-dev -depmap target/deps.map
target/symbolon-pqvectors > /tmp/v.txt && cmp /tmp/v.txt tests/vectors/pq-passkey.txt
tests/pq_passkey_vectors.sh
```

A relying party asks for the proof with a challenge that starts with
`symbolon-pq1` (`symbolon-pqverify challenge` makes one). It then:

- registers with `register RP_ID RECORD AUTH_DATA CDH`;
- signs in with `assert RP_ID RECORD AUTH_DATA CDH CID SIG`.

Each prints `ok`, `ok rotated` or `refused: WHY`. The record is written on
success, and on a freeze.
