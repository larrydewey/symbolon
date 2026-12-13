// The household's passkey list (SPEC 10.3.1, lib/passkey_sync.dart): what
// a sync does to this device's list, what it offers, what the consent
// window offers for an ID it has not heard of, and the Passkeys page's
// "look now" and removal.

import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:symbolon_ui/cli.dart';
import 'package:symbolon_ui/main.dart';
import 'package:symbolon_ui/passkey_consent.dart';
import 'package:symbolon_ui/passkey_sync.dart';
import 'package:symbolon_ui/settings.dart';
import 'package:symbolon_ui/webauthn.dart';

import 'fake_agent.dart';

String hx(String s) => utf8.encode(s).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
final a64 = 'a' * 64, b64 = 'b' * 64, c64 = 'c' * 64, d64 = 'd' * 64;

void main() {
  test('the agent\'s list is read: text, user handle, key and flags', () {
    final hs = HouseholdPasskey.parse([
      'passkey $a64 ${hx('login.example.com')} 0a0b ${hx('jo')} ${hx('Jo Doe')} 04aa -',
      'passkey $b64 ${hx('bank.example.com')} - - - 04bb duress',
      'passkey $c64 - - - - - removed',
      'passkey 1234 ${hx('x.example')} - - - 04cc -',     // not a Symbolon ID
      'passkey $d64 ${hx('x.example')} - - - 04dd',       // too few fields
      'device: local copy: offline',
    ]);
    expect(hs.map((h) => h.id).toList(), [a64, b64, c64]);
    expect(hs[0].rp, 'login.example.com');
    expect(hs[0].userHandle, '0a0b');
    expect(hs[0].userName, 'jo');
    expect(hs[0].displayName, 'Jo Doe');
    expect(hs[0].publicKey, '04aa');
    expect(hs[0].duress, isFalse);
    expect(hs[1].duress, isTrue);
    expect(hs[1].userName, '');
    expect(hs[2].removed, isTrue);
    expect(hs[2].rp, '');
  });

  group('a sync', () {
    test('adds the household\'s passkeys, completes this device\'s, drops removed ones, keeps the rest', () {
      final local = [
        Credential('login.example.com', a64, '', userName: 'jo'),                 // made here, not yet recorded
        Credential('old.example.com', c64, '04cc', offered: true),                  // removed on another device
        Credential('mine.example.com', d64, '04dd', offered: true),                 // not in the list (duress PIN: empty)
        const Credential('example.com', 'dddd', '04ee', synced: true),              // imported: not this list's
      ];
      final out = mergeHousehold(local, [
        HouseholdPasskey(a64, 'login.example.com', userHandle: '0a0b', displayName: 'Jo Doe', publicKey: '04aa'),
        HouseholdPasskey(b64, 'bank.example.com', publicKey: '04bb', duress: true),
        HouseholdPasskey(c64, '', removed: true),
      ]);
      expect(out.map((c) => c.id).toList(), [a64, d64, 'dddd', b64]);
      final a = out[0];
      expect(a.userName, 'jo');            // the list had none: this device's stays
      expect(a.displayName, 'Jo Doe');
      expect(a.userHandle, '0a0b');
      expect(a.publicKey, '04aa');
      expect(a.offered, isTrue);
      expect(out[1].offered, isTrue);
      expect(out[1].publicKey, '04dd');
      expect(out[2].synced, isTrue);
      expect(out[3].rp, 'bank.example.com');
      expect(out[3].duress, isTrue);
      expect(out[3].offered, isTrue);
    });

    test('an empty list (the duress PIN, or nothing recorded yet) changes nothing', () {
      final local = [Credential('login.example.com', a64, '04aa', offered: true), Credential('new.example.com', b64, '04bb')];
      final out = mergeHousehold(local, const []);
      expect(out.map((c) => c.id).toList(), [a64, b64]);
      expect(out[1].offered, isFalse);
    });

    test('offers the Symbolon passkeys not yet offered, in the agent\'s line form', () {
      final lines = offerLines([
        Credential('login.example.com', a64, '04aa', userName: 'jo', displayName: 'Jo Doe', userHandle: '0A0B'),
        Credential('bank.example.com', b64, '04bb', duress: true),
        Credential('old.example.com', c64, '04cc', offered: true),
        const Credential('example.com', 'dddd', '04ee', synced: true),
        const Credential('demo.example', '1234', '04ff'),
      ]);
      expect(lines, hasLength(2));
      expect(lines[0], '${hx('login.example.com')} $a64 0a0b ${hx('jo')} ${hx('Jo Doe')} 0');
      expect(lines[1], '${hx('bank.example.com')} $b64 - - - 1');
    });

    test('after recording: recorded, known and refused are offered; removed is dropped', () {
      final out = afterRecord([
        Credential('a.example', a64, ''),
        Credential('b.example', b64, ''),
        Credential('c.example', c64, ''),
        Credential('d.example', d64, ''),
        const Credential('example.com', 'dddd', '04ee', synced: true),
      ], ['recorded $a64', 'known $b64', 'removed $c64', 'refused $d64 ${hx('not this household')}']);
      expect(out.map((c) => c.id).toList(), [a64, b64, d64, 'dddd']);
      expect(out.where((c) => !c.synced).every((c) => c.offered), isTrue);
    });

    test('the offered flag is kept in the settings file', () {
      final back = Credential.fromJson(Credential('a.example', a64, '04aa', offered: true).toJson());
      expect(back.offered, isTrue);
      expect(Credential('a.example', a64, '04aa').toJson().containsKey('offered'), isFalse);
    });

    test('runs list, synced and record against the agent', () async {
      final agent = await FakeAgent.create();
      addTearDown(agent.dispose);
      final settings = Settings(File('${agent.dir.path}/settings.json'), binary: agent.path, deviceDir: '${agent.dir.path}/dev',
          credentials: [Credential('new.example.com', a64, '04aa', userName: 'jo')]);
      await File('${agent.dir.path}/household').writeAsString('passkey $b64 ${hx('bank.example.com')} - ${hx('sam')} - 04bb duress\n');
      final r = await syncPasskeys(SymbolonCli(agent.path), settings, settings.deviceDir, '2468', force: true);
      expect(r.ok, isTrue);
      final byId = {for (final c in settings.credentials) c.id: c};
      expect(byId[b64]?.userName, 'sam');
      expect(byId[b64]?.duress, isTrue);
      expect(byId[a64]?.offered, isTrue);
      expect(byId['dddd']?.synced, isTrue);    // the imported one, from `webauthn synced`
      final args = await agent.argsLog.readAsString();
      expect(args, contains('device webauthn list ${settings.deviceDir}'));
      expect(args, contains('device webauthn synced ${settings.deviceDir}'));
      expect(args, contains('device webauthn record ${settings.deviceDir}'));
      expect(await agent.stdinLog.readAsString(), contains('2468\n${hx('new.example.com')} $a64 - ${hx('jo')} - 0\n'));
      // Saved: the provider and the consent window read the file.
      final saved = jsonDecode(await settings.file.readAsString()) as Map<String, dynamic>;
      expect((saved['credentials'] as List).length, 3);
    });

    test('a passkey removed on another device is dropped here and remembered as removed', () async {
      final agent = await FakeAgent.create();
      addTearDown(agent.dispose);
      final settings = Settings(File('${agent.dir.path}/settings.json'), binary: agent.path, deviceDir: '${agent.dir.path}/dev',
          credentials: [Credential('old.example.com', c64, '04cc', offered: true)]);
      await File('${agent.dir.path}/household').writeAsString('passkey $c64 - - - - - removed\n');
      await syncPasskeys(SymbolonCli(agent.path), settings, settings.deviceDir, '2468', force: true);
      expect(settings.credentials.where((c) => !c.synced), isEmpty);
      expect(settings.removedPasskeys, {c64});
    });

    test('a wrong PIN changes nothing', () async {
      final agent = await FakeAgent.create();
      addTearDown(agent.dispose);
      final settings = Settings(File('${agent.dir.path}/settings.json'), binary: agent.path, deviceDir: '${agent.dir.path}/dev',
          credentials: [Credential('new.example.com', a64, '04aa')]);
      final r = await syncPasskeys(SymbolonCli(agent.path), settings, settings.deviceDir, '0000', force: true);
      expect(r.ok, isFalse);
      expect(r.problem, contains('wrong PIN'));
      expect(settings.credentials.single.offered, isFalse);
    });
  });

  group('the consent window', () {
    PasskeyAsk ask(List<String> allowHex) => PasskeyAsk(
        'get',
        'https://login.example.com',
        jsonEncode({
          'rpId': 'login.example.com',
          'challenge': 'AQID',
          'allowCredentials': [for (final h in allowHex) {'type': 'public-key', 'id': b64u(fromHex(h))}],
        }),
        1,
        't');

    test('offers an ID of Symbolon\'s form it has not heard of, after the ones it knows', () {
      final s = Settings(File('/nonexistent/settings.json'), credentials: [Credential('login.example.com', a64, '04aa', userName: 'jo')]);
      final u = ask([a64, b64, '1234']).usable(s);
      expect(u.map((c) => c.id).toList(), [a64, b64]);
      expect(u[1].rp, 'login.example.com');
      expect(u[1].publicKey, '');
    });

    test('never offers a passkey removed for the household, even when the site names it', () {
      final s = Settings(File('/nonexistent/settings.json'))..removedPasskeys = {b64};
      expect(ask([b64, c64]).usable(s).map((c) => c.id).toList(), [c64]);
    });

    test('offers nothing for IDs of another form (a security key\'s), so the browser keeps the request', () {
      final s = Settings(File('/nonexistent/settings.json'));
      expect(ask(['1234', 'ab' * 48]).usable(s), isEmpty);
    });
  });

  group('the Passkeys page', () {
    late FakeAgent agent;
    late Settings settings;

    setUp(() async {
      agent = await FakeAgent.create();
      settings = Settings(File('${agent.dir.path}/settings.json'), binary: agent.path, deviceDir: '${agent.dir.path}/dev', tutorialSeen: true);
    });
    tearDown(() => agent.dispose());

    Future<void> settle(WidgetTester t) async {
      for (var i = 0; i < 30; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
        await t.pump(const Duration(milliseconds: 50));
      }
    }

    Future<void> open(WidgetTester t, List<Credential> cs) async {
      t.view.devicePixelRatio = 3;
      t.view.physicalSize = const Size(420, 900) * 3;
      addTearDown(t.view.reset);
      settings.credentials = cs;
      await t.runAsync(settings.save);
      await t.pumpWidget(SymbolonApp(settings: settings));
      await settle(t);
      await t.tap(find.text('Passkeys').last);
      await settle(t);
    }

    Future<void> lock(WidgetTester t) async {
      await t.tap(find.byKey(const Key('lock')));
      await settle(t);
    }

    testWidgets('"look for passkeys" brings in the ones another device made', (t) async {
      await t.runAsync(() => File('${agent.dir.path}/household').writeAsString('passkey $b64 ${hx('bank.example.com')} - ${hx('sam')} - 04bb -\n'));
      await open(t, const []);
      expect(find.byKey(const Key('passkeys-empty')), findsOneWidget);
      await t.tap(find.byKey(const Key('passkeys-sync')));
      await settle(t);
      await t.enterText(find.byKey(const Key('secret-field')), '2468');
      await t.tap(find.byKey(const Key('secret-ok')));
      await t.pump();
      await settle(t);
      expect(find.byKey(const Key('passkey-bank.example.com')), findsOneWidget);
      expect(find.text('sam'), findsOneWidget);
      await lock(t);
    });

    testWidgets('removing a passkey removes it for every device; when that fails it stays', (t) async {
      await open(t, [Credential('login.example.com', a64, '04aa', offered: true), Credential('bank.example.com', b64, '04bb', offered: true)]);
      await t.tap(find.byKey(const Key('passkey-login.example.com')));
      await settle(t);
      await t.tap(find.textContaining('Remove').first);
      await settle(t);
      await t.tap(find.byKey(const Key('passkey-remove-ok')));
      await settle(t);
      await t.enterText(find.byKey(const Key('secret-field')), '2468');
      await t.tap(find.byKey(const Key('secret-ok')));
      await t.pump();
      await settle(t);
      expect((await t.runAsync(() => agent.argsLog.readAsString()))!, contains('device webauthn forget ${agent.dir.path}/dev $a64'));
      expect(settings.credentials.map((c) => c.id), isNot(contains(a64)));
      expect(settings.removedPasskeys, contains(a64));
      final saved = jsonDecode((await t.runAsync(() => settings.file.readAsString()))!) as Map<String, dynamic>;
      expect(saved['removedPasskeys'], [a64]);
      expect(find.byKey(const Key('passkey-login.example.com')), findsNothing);

      // Offline: the removal is refused and the passkey stays.
      await t.runAsync(() => File('${agent.dir.path}/forget-fails').writeAsString(''));
      await t.tap(find.byKey(const Key('passkey-bank.example.com')));
      await settle(t);
      await t.tap(find.textContaining('Remove').first);
      await settle(t);
      await t.tap(find.byKey(const Key('passkey-remove-ok')));
      await settle(t);
      expect(settings.credentials.map((c) => c.id), contains(b64));
      expect(find.byType(SnackBar), findsOneWidget);
      await lock(t);
    });
  });
}
