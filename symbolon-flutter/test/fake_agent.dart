// A stand-in for the `symbolon` binary: a shell script that records its
// arguments and standard input and answers like the agent does.

import 'dart:io';

class FakeAgent {
  final Directory dir;
  FakeAgent(this.dir);

  String get path => '${dir.path}/symbolon';
  File get argsLog => File('${dir.path}/args.log');
  File get stdinLog => File('${dir.path}/stdin.log');
  File get signinLog => File('${dir.path}/signin.log');

  static Future<FakeAgent> create() async {
    final d = await Directory.systemTemp.createTemp('fake-symbolon');
    final a = FakeAgent(d);
    await File(a.path).writeAsString(r'''#!/bin/bash
D="$(dirname "$0")"
echo "$*" >> "$D/args.log"
[ -n "${SYMBOLON_FILL:-}" ] && echo "$3 $SYMBOLON_FILL" >> "$D/fill.log"
# Signing in to LastPass: an approval on the phone, then a code.
if [ "$1 $2 $3" = "device vault signin-lastpass" ]; then
  hx() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }
  read -r EMAIL; read -r PW
  printf '%s\n%s\n' "$EMAIL" "$PW" > "$D/signin.log"
  echo "wait push $(hx 'LastPass Authenticator')"; sleep 0.3
  echo "need code google"
  read -r CODE; echo "$CODE" >> "$D/signin.log"
  echo "item login $(hx router) -"; echo "total 1"; echo "ready"
  read -r GO; read -r P; printf '%s\n%s\n' "$GO" "$P" >> "$D/signin.log"
  [ "$GO" = "import" ] && [ "$P" = "2468" ] || exit 1
  echo "vault version 2, 1 items"; echo "total 1"; exit 0
fi
# Signing in to Bitwarden is a conversation: lines come one at a time.
if [ "$1 $2 $3" = "device vault signin-bitwarden" ]; then
  hx() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }
  read -r EMAIL; read -r PW
  printf '%s\n%s\n' "$EMAIL" "$PW" > "$D/signin.log"
  [ "$PW" = "wrong" ] && { echo "fail $(hx 'the email or master password is wrong')"; exit 1; }
  echo "need 2fa 0,1"
  read -r CODE; echo "$CODE" >> "$D/signin.log"
  echo "item login $(hx bank) $(hx Work)"; echo "item card $(hx visa) -"; echo "total 2"; echo "ready"
  read -r GO; read -r P; printf '%s\n%s\n' "$GO" "$P" >> "$D/signin.log"
  [ "$GO" = "import" ] || exit 1
  [ "$P" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
  echo "vault version 2, 2 items"; echo "total 2"; exit 0
fi
# Adding a device: the link and the PIN on stdin, then the fingerprint to confirm.
if [ "$1 $2" = "device link-add" ]; then
  read -r LINK; read -r PIN
  printf '%s\n%s\n' "$LINK" "$PIN" > "$D/link.log"
  [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
  echo "device: waiting for the new device to set itself up"
  echo "fingerprint 1a2b 3c4d 5e6f 7a8b 9c0d 1e2f 3a4b 5c6d"
  read -r OK; echo "$OK" >> "$D/link.log"
  [ "$OK" = y ] || { echo "device: not added: the new device's code was not confirmed" >&2; exit 1; }
  echo "device: adding the new device to the identity (usually 1 to 3 minutes)"
  exit 0
fi
# Standard input as sent: $(cat) alone drops trailing empty lines, such as
# the one that says "no passphrase". Only the last newline goes.
IN=$(cat; printf x); IN=${IN%x}; IN=${IN%$'\n'}
printf '%s\n--\n' "$IN" >> "$D/stdin.log"
PIN=$(printf '%s\n' "$IN" | head -1)
case "$1 $2" in
  "device new")
    echo "device: a new device at $3"
    echo "00aa11bb22cc33dd" ;;
  "device init")
    echo "identity created"
    echo "RECOVERY KIT: 9f3a1c0e7b2d4f68a1c3e5079b2d4f6810e2c4a6" ;;
  "device status")
    echo "party 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    echo "profile TPM"
    echo "log fa8f008b293b5457ef989520c8bbcbc959a09c0a8619b1d190f78271bf6b5795"
    echo "head sequence 3 epoch 2 parties 4 threshold 2 pending 1"
    [ -f "$D/protection-off" ] && echo "protected off" || echo "protected on 04aa"
    [ -f "$D/reshare" ] && echo "security-reshare $(cat "$D/reshare")"
    # The advice (a household made after the fix unless told otherwise);
    # "$D/no-rotation": an agent that stopped before these lines.
    if [ ! -f "$D/no-rotation" ]; then echo "rotation $(cat "$D/rotation" 2>/dev/null || echo none)"; echo "rotation-rollover $(cat "$D/rollover" 2>/dev/null || echo ok)"; fi
    # SPEC 30.2: the relay's build and each device's report.
    [ -f "$D/devices" ] && cat "$D/devices"
    exit 0 ;;
  "update check")
    # SPEC 30.6: "$D/offer" holds what the agent would print.
    if [ -f "$D/offer" ]; then cat "$D/offer"; else echo "up-to-date 0.15.0"; fi
    exit 0 ;;
  "device security-advice")
    [ "$4" = "--report" ] && { echo "$5" > "$D/reported"; echo avoid > "$D/rollover"; echo "report kept: the advice below takes it into account"; }
    echo "What happened: an older version of Symbolon had a flaw. In rare cases it could let your cosigner or one of your devices work out your household key."
    echo "We strongly recommend a new household key."
    exit 0 ;;
  "device openings")
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    echo "limit 60"
    echo "device 0011 $(printf phone | od -An -tx1 | tr -d ' \n') hour 2 day 5 week 20 usual"
    [ -f "$D/unusual" ] && echo "device 0022 $(printf laptop | od -An -tx1 | tr -d ' \n') hour 60 day 140 week 150 unusual"
    exit 0 ;;
  "device protection")
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    rm -f "$D/protection-off"; echo "enrolled: epoch 3, 3 parties" ;;
  "device register")
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    echo "credential-id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    echo "public-key 04bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ;;
  "device webauthn")
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    case "$3" in
      register)
        echo "credential-id cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        echo "public-key 04bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        echo "authenticator-data 0102"
        echo "attestation-object a3" ;;
      synced)
        # an imported passkey for example.com, account alice (user handle 0707)
        [ -f "$D/retired-dddd" ] || echo "passkey dddd $(printf example.com | od -An -tx1 | tr -d ' \n') 0707 $(printf alice | od -An -tx1 | tr -d ' \n') - 04ee -" ;;
      retire)
        touch "$D/retired-$5"
        echo "retired $(printf example.com | od -An -tx1 | tr -d ' \n')"
        echo "note 00" ;;
      list)
        # The household's passkey list: "$D/household" as the agent prints it.
        [ -f "$D/household" ] && cat "$D/household"; true ;;
      record)
        # Each line after the PIN: recorded, or removed when "$D/removed-CID" is there.
        printf '%s\n' "$IN" | tail -n +2 | while read -r RPH CID REST; do
          [ -n "$CID" ] || continue
          if [ -f "$D/removed-$CID" ]; then echo "removed $CID"; else echo "recorded $CID"; fi
        done ;;
      forget)
        [ -f "$D/forget-fails" ] && { echo "device: cannot reach the relay" >&2; exit 1; }
        touch "$D/removed-$5"; echo "removed $5" ;;
      assert)
        # The progress lines of a signature (SPEC 10.4.1). "$D/hold-checking"
        # or "$D/hold-signing" holds it at that stage while the file is there;
        # DIR/cancel-PID ends it as the agent does.
        pg() { echo "progress $1 0" >&2; }
        held() { while [ -f "$D/$1" ]; do [ -e "$5/cancel-$$" ] && { rm -f "$5/cancel-$$"; pg cancelled; echo "device: signing: cancelled" >&2; exit 1; }; sleep 0.05; done; }
        for s in start pin unlocked settled share log request relay-session mailbox invite; do pg $s; done
        held hold-checking "$@"
        for s in context round-1 round-2; do pg $s; done
        held hold-signing "$@"
        for s in round-3 rounds-done saved signed; do pg $s; done
        echo "authenticator-data 0304"
        echo "signature-der 3006020101020101"
        echo "aaaa" ;;
    esac ;;
  "device link-new")
    [ "$PIN" = "2468" ] || { echo "device: a PIN of at least 4 characters" >&2; exit 1; }
    echo "link symbolon://link?a=$5&p=40123&s=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    echo "device: waiting for the other device to scan the code"
    sleep 1.5
    [ -f "$D/link-fail" ] && { echo "device: no device answered the code" >&2; exit 1; }
    echo "device: making this device against 192.168.1.9:47101"
    echo "fingerprint 1a2b 3c4d 5e6f 7a8b 9c0d 1e2f 3a4b 5c6d"
    echo "device: joining the identity (usually 1 to 3 minutes)"
    echo "joined" ;;
  "device key")
    case "$3" in
      # With --pin and the duress PIN 1357: the keys acted under it too (SPEC 14.2).
      # Last, the fill policy the profile shows: the duress profile's own once it set one.
      list) [ -f "$D/key-list-fails" ] && [ "$5" != --pin ] && { echo "device: the list opens with the PIN" >&2; exit 1; }
            [ -f "$D/keys" ] && cat "$D/keys"; [ "$5" = --pin ] && [ "$PIN" = 1357 ] && [ -f "$D/keys.acted" ] && cat "$D/keys.acted"
            if [ "$5" = --pin ] && [ "$PIN" = 1357 ] && [ -f "$D/fills.acted" ]; then echo "fills $(cat "$D/fills.acted")"; else echo "fills $(cat "$D/fills" 2>/dev/null || echo any)"; fi; true ;;
      fills) [ "$PIN" = 1357 ] && { [ "$5" = keys ] && echo keys > "$D/fills.acted" || echo any > "$D/fills.acted"; echo "fills need a security key; none is enrolled, so this device fills nothing until one is"; exit 0; }
         [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
         mkdir -p "$4"; [ "$5" = keys ] && { echo keys > "$4/fill-policy"; echo keys > "$D/fills"; } || { echo any > "$4/fill-policy"; echo any > "$D/fills"; }
         echo "fills need a security key; none is enrolled, so this device fills nothing until one is" ;;
      add) [ "$PIN" = 1357 ] && { printf '%s\n' "$(printf %s "$5" | od -v -An -tx1 | tr -d ' \n')" >> "$D/keys.acted"; echo "security key $5 added"; exit 0; }
         [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
         printf '%s\n' "$(printf %s "$5" | od -v -An -tx1 | tr -d ' \n')" >> "$D/keys"; echo "security key $5 added" ;;
      *) [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
         case "$3" in
           remove) grep -v "^$(printf %s "$5" | od -v -An -tx1 | tr -d ' \n')\$" "$D/keys" > "$D/keys.n"; mv "$D/keys.n" "$D/keys"; echo "removed" ;;
         esac ;;
    esac ;;
  "device ssh")
    case "$3" in
      list) printf '676974687562 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOxx github@laptop\n71756f72756d ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNy quorum\n' ;;
      cas) cat "$D/ssh-cas" 2>/dev/null; true ;;
      certs) cat "$D/ssh-certs" 2>/dev/null; true ;;
      *) [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
         case "$3" in
           sign) echo "signature 0000000b7373682d6564323535313900000040aa" ;;
           new) echo "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNz $5" ;;
           ca-new) printf '%s ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCa %s\n' "$(printf %s "$5" | od -v -An -tx1 | tr -d ' \n')" "$5" >> "$D/ssh-cas"
                   echo "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCa $5" ;;
           *) echo "ok" ;;
         esac ;;
    esac ;;
  "device vault")
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    [ -f "$D/offline" ] && case "$3" in list|show|get) echo "device: local copy: no log at the relay; showing vault version 2 as this device last verified it" >&2 ;; *) echo "device: no log at the relay" >&2; exit 1 ;; esac
    case "$3" in
      list) case "$5" in
        --long) printf 'login 6d61696c 68747470733a2f2f6d61696c2e6578616d706c652e636f6d 576f726b2f456d61696c %s\nsecret 62616e6b - - - protected\ncard 76697361 31313131 46696e616e6365\n' "$(printf 'com.example.mail %s' "$(printf 'ab%.0s' $(seq 32))" | od -v -An -tx1 | tr -d ' \n')"
                # Items a newer agent saved (SPEC 18.3): one whose name opens, one whose name does not.
                [ -f "$D/newer" ] && printf 'login 6e6f7465 - - - newer\nlogin - - - - newer\n'; true ;;
        --kinds) printf 'login mail\nsecret bank\n' ;;
        *) printf 'mail\nbank\n' ;; esac ;;
      show) [ -n "${SYMBOLON_FILL:-}" ] && [ "$5" = mail ] && {
          # As the agent does for a fill: what a fill uses, the code not its key.
          printf 'type 6c6f67696e\nname 6d61696c\norigin 68747470733a2f2f6d61696c2e6578616d706c652e636f6d\nusername 616c696365\ncurrent 68756e74657232\notp 323837303832\n'; exit 0; }
        case "$5" in
        mail) printf 'type 6c6f67696e\nname 6d61696c\norigin 68747470733a2f2f6d61696c2e6578616d706c652e636f6d\nusername 616c696365\ncurrent 68756e74657232\ntotp %s\n' "$(printf %s GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ | od -v -An -tx1 | tr -d ' \n')" ;;
        visa) printf 'type 63617264\nname 76697361\nnumber 34313131313131313131313131313131\ncvv 313233\ncustom_1 526577617264731f301f522d3432\n' ;;
        *) printf 'type 736563726574\nname 62616e6b\nsecret 733363726574\n' ;; esac ;;
      get) echo "hunter2" ;;
      breach)
        echo "${SYMBOLON_BREACH_CA:-default}" > "$D/breach-ca.log"
        printf 'breached 6d61696c 9659365\nprotected 1 not checked\nchecked 2 breached 1\n' ;;
      code) case "$5" in
        mail) echo "code 287082 30 12" ;;
        *) echo "device: this item has no one-time code key" >&2; exit 1 ;; esac ;;
      *) echo "vault version 2, 2 items" ;;
    esac ;;
  "device share")
    A=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    B=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    C=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
    case "$3" in
      me) echo "$A 12345-67890-11111-22222-33333-44444"; exit 0 ;;
      people) printf '%s 416c696365 12345-67890-11111-22222-33333-44444 me\n%s 426f62 55555-66666-77777-88888-99999-00000 -\n%s 4361726f6c 13579-24680-11223-34455-66778-89900 -\n' "$A" "$B" "$C"; exit 0 ;;
    esac
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    case "$3" in
      list) printf '0123456789abcdef0123456789abcdef 46616d696c79 owner 2\nfedcba9876543210fedcba9876543210 - waiting 6e6f206b6579\n' ;;
      members) printf '%s 416c696365 12345-67890-11111-22222-33333-44444 owner\n%s 426f62 55555-66666-77777-88888-99999-00000 member\n' "$A" "$B" ;;
      new) echo "00112233445566778899aabbccddeeff" ;;
      card) echo "$A 12345-67890-11111-22222-33333-44444" ;;
      *) echo "shared folder version 3, 2 people" ;;
    esac ;;
  "device beacon")
    # As the agent: the same answer under either PIN.
    { [ "$PIN" = "2468" ] || [ "$PIN" = "1357" ]; } || { echo "device: wrong PIN" >&2; exit 1; }
    echo "$PIN ${5:-}" >> "$D/beacons.log"; echo "ok" ;;
  "device alerts")
    case "$3" in
      inbox) [ -f "$D/inbox" ] && { cat "$D/inbox"; rm -f "$D/inbox"; }; exit 0 ;;
    esac
    { [ "$PIN" = "2468" ] || [ "$PIN" = "1357" ]; } || { echo "device: wrong PIN" >&2; exit 1; }
    case "$3" in
      register) mkdir -p "$4"; printf 'k' > "$4/alert-key"; echo "registered"; exit 0 ;;
      set)
        [ "$PIN" = "1357" ] && { echo "device: the cosigner did not answer" >&2; exit 1; }
        [ -f "$D/duress-open" ] && { echo "device: the cosigner did not answer" >&2; exit 1; }
        printf '%s\n' "$IN" | sed 1d | grep -v '^$' | awk '$1 == "contact" { t = ($3 == "1") ? "duress-" substr("0123456789abcdef0123", NR, 16) : "-"; print $0 " " t; next } { print }' > "$D/alerts.state" ;;
    esac
    if [ "$PIN" = "1357" ]; then echo "person -"; echo "duress none"; exit 0; fi
    [ -f "$D/alerts.state" ] && cat "$D/alerts.state" || echo "person -"
    [ -f "$D/duress-open" ] && echo "duress open 1800000000 $(cat "$D/duress-open")" || echo "duress none" ;;
  "device duress")
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    [ -f "$D/duress-open" ] || { echo "duress none"; exit 0; }
    [ "$(cat "$D/duress-open")" = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" ] && { echo "device: this is the device that opened the duress window: end it from another device" >&2; exit 1; }
    rm -f "$D/duress-open"; echo "ended" ;;
  "device org")
    A=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    B=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    O=0123456789abcdef0123456789abcdef
    case "$3" in
      show)
        [ -f "$D/org-role" ] || { echo "device: this device is in no organization (org join)" >&2; exit 1; }
        printf 'org %s 41636d65
version 3 gov 2
role %s
policy min_pin_len=6
recovery on 2/2 delay 259200
recovery-request 00112233445566778899aabbccddeeff %s 1800000000
' "$O" "$(cat "$D/org-role")" "$B"; exit 0 ;;
      members) printf '%s 416c696365 - owner -
%s 426f62 626f624061636d652e6578616d706c65 member -
' "$A" "$B"; exit 0 ;;
      groups) exit 0 ;;
      changes) printf '0123456789abcdef0123456789abcdef policy 6d61785f6f66666c696e655f64617973 37 - %s pending -\n' "$A"; exit 0 ;;
    esac
    # `org join ... -`: the invite code is the first line, the PIN the second.
    [ "$3" = join ] && [ "$7" = - ] && PIN=$(printf '%s\n' "$IN" | sed -n 2p)
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    case "$3" in
      join) mkdir -p "$4"; echo "$5 $6" > "$4/org"; echo owner > "$D/org-role"; echo "$5 41636d65 member" ;;
      invite) echo "fedcba9876543210fedcba9876543210 11112222333344445555666677778888" ;;
      sync) echo "joined $B 626f62" ;;
      approve) echo "done" ;;
      *) echo "organization version 4, 2 people, 0 groups" ;;
    esac ;;
  "device kit")
    case "$3" in
      status) [ -f "$D/kit-protected" ] && echo "kit: protected by a passphrase" || echo "kit: no passphrase" ;;
      renew) touch "$D/kit-protected"
        echo "NEW RECOVERY KIT (write it down; it is shown once): 01120301abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab"
        echo "kit replaced: the new kit is the quorum's; every sheet of the old kit is useless now." ;;
    esac ;;
  "device pending")
    [ -f "$D/pending-on" ] && echo '4 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 1796170000 confirmable remove-party "laptop" (id 0202020202020202); signed by "phone" (one device alone: if that was not you, veto it)'; true ;;
  "device confirm")
    [ "$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
    [ "$(printf '%s\n' "$IN" | sed -n 2p)" = y ] || { echo "device: not confirmed" >&2; exit 1; }
    echo "confirmed event $4" ;;
  *) echo "device: unknown command" >&2; exit 2 ;;
esac
''');
    await Process.run('chmod', ['+x', a.path]);
    return a;
  }

  Future<void> dispose() => dir.delete(recursive: true);
}
