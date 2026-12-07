import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:symbolon_ui/cli.dart';

import 'fake_agent.dart';

void main() {
  late FakeAgent agent;
  late SymbolonCli cli;

  setUp(() async {
    agent = await FakeAgent.create();
    cli = SymbolonCli(agent.path);
  });
  tearDown(() => agent.dispose());

  test('PINs and secrets go to standard input, never into the arguments', () async {
    final r = await cli.vaultPut('/d', 'mail', 'hunter2', '2468');
    expect(r.ok, isTrue);
    final args = await agent.argsLog.readAsString();
    expect(args.trim(), 'device vault put /d mail');
    expect(args, isNot(contains('2468')));
    expect(args, isNot(contains('hunter2')));
    expect(await agent.stdinLog.readAsString(), '2468\nhunter2\n--\n');
  });

  test('a confirm sends the PIN and the y on standard input; pending lines parse', () async {
    final r = await cli.confirm('/d', 7, '2468');
    expect(r.ok, isTrue);
    expect((await agent.argsLog.readAsString()).trim(), 'device confirm /d 7');
    expect(await agent.stdinLog.readAsString(), '2468\ny\n--\n');
    final es = PendingEvent.parseAll('7 0123456789abcdef 1796170000 confirmable rotate-recovery (a new kit); signed by "laptop"\n'
        '9 fedcba9876543210 1796180000 not-confirmable recover; signed by ?\nnothing is pending\n');
    expect(es.length, 2);
    expect(es[0].seq, 7);
    expect(es[0].confirmable, isTrue);
    expect(es[0].what, 'rotate-recovery (a new kit); signed by "laptop"');
    expect(es[1].confirmable, isFalse);
  });

  test('a pending line carries the full digest, what the event does, and a mark when one device signed it alone (R5-6)', () {
    final es = PendingEvent.parseAll('7 0123456789abcdef 1796170000 confirmable rotate-recovery (a new kit); signed by "laptop"\n');
    // What the agent prints since R5-6: the full digest, what the event
    // does, and a mark on one signed by one device alone.
    final d = 'ab' * 32;
    final ns = PendingEvent.parseAll('5 $d 1796170000 confirmable set-policy: recovery delay 86400 s -> 172800 s; signed by "phone" (one device alone: if that was not you, veto it)\n'
        '6 $d 1796170000 confirmable remove-party "laptop" (id 0202020202020202); signed by "phone", "tablet"\n');
    expect(ns.length, 2);
    expect(ns[0].digest, d);
    expect(ns[0].shortDigest, 'ab' * 8);
    expect(ns[0].what, startsWith('set-policy: recovery delay 86400 s -> 172800 s;'));
    expect(ns[0].alone, isTrue);
    expect(ns[1].alone, isFalse);
    expect(es[0].shortDigest, '0123456789abcdef');
  });

  test("a kit's passphrase goes to standard input, and only when the sheet is protected", () async {
    final plain = '9a' * 32, sealed = '01120301${'ab' * 64}';
    expect(kitIsProtected(plain), isFalse);
    expect(kitIsProtected(sealed), isTrue);
    expect(kitIsProtected('0112 0301-${'AB' * 64}'), isTrue);   // as written, in groups
    expect(newKitPassLines(''), isEmpty);
    expect(newKitPassLines('', explicitNone: true), ['']);
    expect(newKitPassLines('lantern orchard'), ['lantern orchard', 'lantern orchard']);
    await cli.deviceInit('/d', 'cc', ['w1', 'w2', 'w3'], '2468', kitPassphrase: 'lantern orchard');
    await cli.recover('/d', sealed, '0f' * 32, kitPassphrase: 'old words here', newKitPassphrase: 'new words here');
    await cli.recover('/d', plain, '0f' * 32);
    await cli.recoverFinish('/d', sealed, '2468', kitPassphrase: 'old words here');
    await cli.recoverFinish('/d', plain, '2468', kitPassphrase: 'ignored');
    expect(await cli.kitStatus('/d'), 'plain');
    await cli.kitRenew('/d', '2468', 'new words here');
    await cli.kitRenew('/d', '2468', '');
    final args = await agent.argsLog.readAsString();
    expect(args, isNot(contains('words')));
    expect(args, isNot(contains('lantern')));
    expect(await agent.stdinLog.readAsString(),
        '2468\nlantern orchard\nlantern orchard\n--\n'
        'old words here\nnew words here\nnew words here\n--\n'
        '\n--\n'
        '2468\nold words here\n--\n'
        '2468\n--\n'
        '\n--\n'
        '2468\nnew words here\nnew words here\n--\n'
        '2468\n\n--\n');
    expect(await cli.kitStatus('/d'), 'protected');
  });

  test('device status is parsed', () async {
    final s = DeviceStatus.parse(await cli.status('/d'))!;
    expect(s.party, startsWith('0011'));
    expect(s.unprotected, isFalse);
    expect(s.log, startsWith('fa8f'));
    expect([s.sequence, s.epoch, s.parties, s.threshold, s.pending], [3, 2, 4, 2, 1]);
  });

  test('a device before the security update says so, and the update sends both PINs on standard input', () async {
    const r = CliResult(0, 'security-update due\nparty ab\nprofile TPM\nlog none (run `symbolon device init`)\n', '');
    expect(DeviceStatus.parse(r)!.securityUpdate, isTrue);
    expect(DeviceStatus.parse(const CliResult(0, 'party ab\nprofile TPM\n', ''))!.securityUpdate, isFalse);
    await cli.securityUpdate('/d', '2468', '1357');
    expect((await agent.argsLog.readAsString()).trim(), 'device security-update /d');
    expect(await agent.stdinLog.readAsString(), startsWith('2468\n1357\n'));
  });

  test('the key refresh and the master-key advice after the signing fix are read from status; reports go on the command line', () async {
    const r = CliResult(0, 'party ab\nprofile TPM\nlog fa8f\nhead sequence 3 epoch 2 parties 4 threshold 2 pending 0\n'
        'security-reshare waiting-cosigner\nrotation strongly-recommended\nrotation-rollover avoid\n', '');
    final s = DeviceStatus.parse(r)!;
    expect(s.securityReshare, 'waiting-cosigner');
    expect(s.refreshDue, isTrue);
    expect(s.rotation, 'strongly-recommended');
    expect(s.rotationAdvised, isTrue);
    expect(s.rollover, 'avoid');
    final done = DeviceStatus.parse(const CliResult(0, 'party ab\nprofile TPM\nsecurity-reshare done\nrotation none\nrotation-rollover ok\n', ''))!;
    expect(done.refreshDue, isFalse);
    expect(done.rotationAdvised, isFalse);
    // Before an identity there is nothing to advise.
    final none = DeviceStatus.parse(const CliResult(0, 'party ab\nprofile TPM\n', ''))!;
    expect(none.refreshDue, isFalse);
    expect(none.rotationAdvised, isFalse);
    // MR-8: an identity whose status has no rotation line (an agent that
    // stopped early, or an older one) fails strict.
    final cut = DeviceStatus.parse(const CliResult(0, 'party ab\nprofile TPM\nlog fa8f\nhead sequence 3 epoch 2 parties 4 threshold 2 pending 0\n', ''))!;
    expect(cut.rotationLevel, 'unknown');
    expect(cut.rotationAdvised, isTrue);
    expect(cut.rolloverOk, isFalse);
    expect(done.rolloverOk, isTrue);
    await cli.securityReport('/d', 'lost');
    expect((await agent.argsLog.readAsString()).trim().split('\n').last, 'device security-advice /d --report lost');
  });

  test('a device before inception has no log', () {
    const r = CliResult(0, 'party ab\nprofile UNPROTECTED (no TPM)\nlog none (run `symbolon device init`)\n', '');
    final s = DeviceStatus.parse(r)!;
    expect(s.unprotected, isTrue);
    expect(s.log, isNull);
    expect(s.epoch, isNull);
  });

  test('register output gives the credential; a wrong PIN gives the reason', () async {
    final ok = await cli.register('/d', 'login.example.com', '2468');
    expect(ok.field('credential-id'), hasLength(64));
    expect(ok.field('public-key'), hasLength(130));
    final bad = await cli.register('/d', 'login.example.com', '9999');
    expect(bad.ok, isFalse);
    expect(bad.problem, 'wrong PIN');
  });

  test("the problem is the agent's error line, not a reminder printed after it; a signal is named", () {
    const reminder = 'Finish the security update: run `symbolon device security-update /d` (it asks for the PIN, then the duress PIN).';
    expect(const CliResult(1, '', 'device: this device has a duress PIN: give it second\n$reminder\n').problem, 'this device has a duress PIN: give it second');
    expect(const CliResult(1, '', 'cosigner: refused\n').problem, 'refused');
    expect(const CliResult(1, '', 'something odd\n').problem, 'something odd');
    expect(const CliResult(-11, '', '$reminder\n').problem, 'the agent stopped (signal 11)');
    expect(const CliResult(3, '', '').problem, 'failed (exit 3)');
  });

  test('optional flags are passed only when set', () async {
    await cli.deviceNew('/d', 'relay.example', 443, '2468', '', unprotected: true, ca: '/etc/ca.pem');
    await cli.deviceNew('/e', 'relay.example', 443, '2468', '');
    final lines = (await agent.argsLog.readAsString()).trim().split('\n');
    expect(lines[0], 'device new /d relay.example 443 --unprotected --ca /etc/ca.pem');
    expect(lines[1], 'device new /e relay.example 443');
  });

  test('a witness change passes each witness as a flag and the PIN on standard input', () async {
    await cli.witnesses('/d', '2468', add: ['pc.lan:47110:04ab'], remove: ['box.lan:47103', 'box.lan:47104']);
    final args = (await agent.argsLog.readAsString()).trim();
    expect(args, 'device witnesses /d --add pc.lan:47110:04ab --remove box.lan:47103 --remove box.lan:47104');
    expect(args, isNot(contains('2468')));
    expect(await agent.stdinLog.readAsString(), startsWith('2468\n'));
  });

  test('a missing binary is reported, not thrown', () async {
    final r = await const SymbolonCli('/nonexistent/symbolon').status('/d');
    expect(r.code, 127);
    expect(r.problem, contains('cannot run'));
  });

  test('an agent that stops before reading its input is reported, not thrown', () async {
    // It quits at once (as with no device here); the PIN and the rest of
    // standard input then meet a closed pipe.
    final quits = File('${agent.dir.path}/quits');
    await quits.writeAsString('#!/bin/bash\necho "no device at /d" >&2\nexit 3\n');
    await Process.run('chmod', ['+x', quits.path]);
    final r = await SymbolonCli(quits.path).run(['device', 'vault', 'list', '/d'], input: List.filled(4000, 'x' * 100));
    expect(r.code, 3);
    expect(r.err, contains('no device at /d'));
  });

  test('a run past its timeout is killed', () async {
    final slow = File('${agent.dir.path}/slow');
    await slow.writeAsString('#!/bin/bash\nsleep 30\n');
    await Process.run('chmod', ['+x', slow.path]);
    final r = await SymbolonCli(slow.path).run(['x'], timeout: const Duration(milliseconds: 300));
    expect(r.code, 124);
    expect(r.problem, 'timed out');
  });

  test('status lists each device with its report (SPEC 30.2), labels with spaces kept whole', () {
    const party = '0101010101010101aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    final s = DeviceStatus.parse(CliResult(0, [
      'security-reshare due',
      'party $party',
      'profile UNPROTECTED',
      'log 00',
      'head sequence 3 epoch 2 parties 4 threshold 2 pending 0',
      'relay-version 0.15.0',
      'device 0101010101010101 0.15.0 update-done 1700000000 phone',
      "device 0303030303030303 0.14.1 update-due 1690000000 Larry's laptop",
      'device 0505050505050505 unknown update-unknown -',
      'device nothex 0.15.0 update-done 1 x',
    ].join('\n'), ''))!;
    expect(s.relayVersion, '0.15.0');
    expect(s.devices.map((d) => d.name), ['phone', "Larry's laptop", 'Device 0505050505050505']);
    expect(s.devices[1].updateDone, isFalse);
    expect(s.devices[1].time, 1690000000);
    expect(s.devices[2].reported, isFalse);
    expect(s.devices[2].time, isNull);
    // This device (party 0101...) is never one the refresh waits for.
    expect(s.behind.map((d) => d.id), ['0303030303030303', '0505050505050505']);
  });

  test('an update offer needs the version, a 64-hex checksum and an https URL', () {
    const sum = '2222222222222222222222222222222222222222222222222222222222222222';
    final o = UpdateOffer.parse(CliResult(0, 'update 0.15.0 (your relay runs 0.15.0; this device runs 0.14.2)\n'
        'apk symbolon-v0.15.0.apk $sum\nurl https://github.com/larrydewey/symbolon/releases/download/v0.15.0/symbolon-v0.15.0.apk\n', ''))!;
    expect(o.version, '0.15.0');
    expect(o.why, 'your relay runs 0.15.0; this device runs 0.14.2');
    expect(o.apk, 'symbolon-v0.15.0.apk');
    expect(o.sha256, sum);
    expect(UpdateOffer.parse(CliResult(0, 'up-to-date 0.15.0\n', '')), isNull);
    expect(UpdateOffer.parse(CliResult(1, '', 'update: release 0.15.0 has no signature')), isNull);
    expect(UpdateOffer.parse(CliResult(0, 'update 0.15.0 (x)\napk a.apk zz\nurl https://x/a.apk\n', '')), isNull);
    expect(UpdateOffer.parse(CliResult(0, 'update 0.15.0 (x)\napk a.apk $sum\nurl http://x/a.apk\n', '')), isNull);
  });

  test('versions compare by number, not as text', () {
    expect(versionOlder('0.9.0', '0.10.0'), isTrue);
    expect(versionOlder('0.14.2', '0.15.0'), isTrue);
    expect(versionOlder('0.15.0', '0.15.0'), isFalse);
    expect(versionOlder('1.0.0', '0.99.99'), isFalse);
    expect(versionOlder('unknown', '0.15.0'), isFalse);
  });
}
