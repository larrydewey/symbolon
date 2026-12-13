import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:symbolon_ui/passkey_main.dart';
import 'package:symbolon_ui/settings.dart';
import 'package:symbolon_ui/webauthn.dart';

import 'fake_agent.dart';

void main() {
  test('the post-quantum proof is asked for by the challenge prefix only', () {
    String cd(List<int> challenge) => jsonEncode({'type': 'webauthn.get', 'challenge': b64u(challenge), 'origin': 'https://example.com'});
    final prefix = utf8.encode('symbolon-pq1');
    expect(asksPqProof(cd([...prefix, ...List.filled(32, 7)])), isTrue);
    expect(asksPqProof(cd([...prefix, ...List.filled(16, 7)])), isTrue);
    expect(asksPqProof(cd([...prefix, ...List.filled(15, 7)])), isFalse, reason: 'fewer than 16 random bytes');
    expect(asksPqProof(cd([...utf8.encode('symbolon-pq2'), ...List.filled(32, 7)])), isFalse);
    expect(asksPqProof(cd(List.filled(32, 7))), isFalse);
    expect(asksPqProof(null), isFalse);
    expect(asksPqProof('not json'), isFalse);
    expect(asksPqProof(jsonEncode({'type': 'webauthn.get'})), isFalse);
  });

  test('registration requests are read and checked', () {
    final r = CreateRequest.parse(
        jsonEncode({
          'rp': {'id': 'example.com', 'name': 'Example'},
          'user': {'id': b64u([1, 2, 3]), 'name': 'alice@example.com', 'displayName': 'Alice'},
          'challenge': 'AAAA',
          'pubKeyCredParams': [
            {'type': 'public-key', 'alg': -8},
            {'type': 'public-key', 'alg': -7},
          ],
          'excludeCredentials': [
            {'type': 'public-key', 'id': 'zz'},
          ],
        }),
        'https://login.example.com');
    expect(r.rpId, 'example.com');
    expect(r.userId, [1, 2, 3]);
    expect(r.userName, 'alice@example.com');
    expect(r.es256, isTrue);
    expect(r.exclude, {'zz'});
    expect(CreateRequest.parse(jsonEncode({'pubKeyCredParams': [{'alg': -257}]}), 'https://a.example').es256, isFalse);
    expect(CreateRequest.parse('{}', 'https://a.example').rpId, 'a.example');
  });

  test('a page may use passkeys of its own site or a parent, over HTTPS', () {
    expect(originMayUse('https://login.example.com', 'example.com'), isTrue);
    expect(originMayUse('https://example.com', 'example.com'), isTrue);
    expect(originMayUse('https://evilexample.com', 'example.com'), isFalse);
    expect(originMayUse('http://example.com', 'example.com'), isFalse);
    expect(originMayUse('http://localhost', 'localhost'), isTrue);
    // An app's identity alone is not enough: its Digital Asset Links decide (appMayUse).
    expect(originMayUse('android:apk-key-hash:abc', 'example.com'), isFalse);
  });

  test('responses carry the agent output in base64url', () {
    final reg = jsonDecode(registrationResponse(cidHex: '0a0b', publicKeyHex: '04${'11' * 64}', authDataHex: '0102', attestationHex: 'a3', clientDataJSON: '{"x":1}'));
    expect(reg['id'], 'Cgs');
    expect(reg['response']['attestationObject'], 'ow');
    expect(reg['response']['publicKeyAlgorithm'], -7);
    expect(unb64u(reg['response']['publicKey'] as String).length, 91);
    expect(utf8.decode(unb64u(reg['response']['clientDataJSON'] as String)), '{"x":1}');
    final get = jsonDecode(assertionResponse(cidHex: '0a0b', authDataHex: '0304', signatureDerHex: '3006', userHandleHex: '010203'));
    expect(get['response']['signature'], 'MAY');
    expect(get['response']['userHandle'], 'AQID');
  });

  group('the passkey screen', () {
    late FakeAgent agent;
    late Settings settings;
    final finished = <String>[];
    var cancelled = 0;
    const channel = MethodChannel('symbolon/passkey');

    setUp(() async {
      agent = await FakeAgent.create();
      settings = Settings(File('${agent.dir.path}/settings.json'), binary: agent.path, deviceDir: '${agent.dir.path}/dev', tutorialSeen: true);
      finished.clear();
      cancelled = 0;
    });
    tearDown(() => agent.dispose());

    Future<void> show(WidgetTester t, Map<String, dynamic> rq) async {
      t.binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'finish') finished.add((call.arguments as Map)['json'] as String);
        if (call.method == 'cancel') cancelled++;
        return null;
      });
      t.view.devicePixelRatio = 3;
      t.view.physicalSize = const Size(420, 900) * 3;
      addTearDown(t.view.reset);
      await t.pumpWidget(PasskeyApp(settings: settings, request: rq, channel: channel));
    }

    // A new passkey is also recorded in the household's list before the
    // answer goes back (lib/passkey_sync.dart): one more agent run.
    Future<void> settle(WidgetTester t) async {
      for (var i = 0; i < 50; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
        await t.pump(const Duration(milliseconds: 50));
      }
    }

    final createRq = {
      'kind': 'create',
      'origin': 'https://login.example.com',
      'browser': true,
      'callingPackage': 'com.android.chrome',
      'clientDataHash': '00' * 32,
      'clientDataJSON': null,
      'requestJson': jsonEncode({
        'rp': {'id': 'example.com'},
        'user': {'id': b64u([7, 7]), 'name': 'alice', 'displayName': 'Alice'},
        'challenge': 'AAAA',
        'pubKeyCredParams': [
          {'type': 'public-key', 'alg': -7},
        ],
      }),
    };

    testWidgets('creating shows the site and the asker, takes the PIN, keeps the passkey and answers', (t) async {
      await show(t, createRq);
      expect(find.text('example.com'), findsOneWidget);
      expect(find.text('https://login.example.com'), findsOneWidget);
      expect(find.text('alice'), findsOneWidget);
      await t.enterText(find.byKey(const Key('pk-pin')), '2468');
      await t.tap(find.byKey(const Key('pk-go')));
      await t.pump();
      await settle(t);
      expect(finished, hasLength(1));
      final j = jsonDecode(finished.single);
      expect(j['response']['attestationObject'], 'ow');
      expect(settings.credentials.single.userHandle, '0707');
      expect(settings.credentials.single.userName, 'alice');
      final args = (await t.runAsync(() => agent.argsLog.readAsString()))!;
      expect(args, contains('device webauthn register ${agent.dir.path}/dev example.com --uv'));
    });

    testWidgets('a new passkey for an account whose passkey was imported replaces it', (t) async {
      settings.credentials = [const Credential('example.com', 'dddd', '04ee', userName: 'alice', userHandle: '0707', synced: true)];
      await show(t, createRq);
      expect(find.byKey(const Key('pk-replaces')), findsOneWidget);
      expect(find.byKey(const Key('pk-problem')), findsNothing);
      await t.enterText(find.byKey(const Key('pk-pin')), '2468');
      await t.tap(find.byKey(const Key('pk-go')));
      await t.pump();
      await settle(t);
      expect(finished, hasLength(1));
      final args = (await t.runAsync(() => agent.argsLog.readAsString()))!;
      expect(args, contains('device webauthn register ${agent.dir.path}/dev example.com --uv --replaces dddd'));
      final old = settings.credentials.firstWhere((c) => c.id == 'dddd');
      expect(old.synced, isTrue);
      expect(old.replacedBy, 'c' * 64);
      expect(settings.credentials.where((c) => !c.synced).single.id, 'c' * 64);
    });

    testWidgets('an imported passkey the site excludes is replaced, not refused', (t) async {
      settings.credentials = [const Credential('example.com', 'dddd', '04ee', synced: true)];
      final rq = jsonDecode(createRq['requestJson'] as String) as Map<String, dynamic>;
      rq['excludeCredentials'] = [
        {'type': 'public-key', 'id': b64u(fromHex('dddd'))},
      ];
      await show(t, {...createRq, 'requestJson': jsonEncode(rq)});
      expect(find.byKey(const Key('pk-problem')), findsNothing);
      expect(find.byKey(const Key('pk-replaces')), findsOneWidget);
    });

    testWidgets('a wrong PIN is reported and nothing is answered', (t) async {
      await show(t, createRq);
      await t.enterText(find.byKey(const Key('pk-pin')), '0000');
      await t.tap(find.byKey(const Key('pk-go')));
      await t.pump();
      await settle(t);
      expect(finished, isEmpty);
      expect(find.text('Wrong PIN.'), findsWidgets);
    });

    testWidgets('a page of another site is refused before the PIN', (t) async {
      await show(t, {...createRq, 'origin': 'https://evil.example.net'});
      expect(find.byKey(const Key('pk-problem')), findsOneWidget);
      expect(find.byKey(const Key('pk-pin')), findsNothing);
      await t.tap(find.text('Close'));
      await t.pump();
      expect(cancelled, 1);
    });

    testWidgets('an app the site does not name in its asset links gets no passkey', (t) async {
      settings.credentials = [const Credential('example.com', 'cc', '04dd', userName: 'alice', userHandle: '0707')];
      await show(t, {
        'kind': 'get',
        'origin': 'android:apk-key-hash:abc',
        'browser': false,
        'callingPackage': 'com.evil.app',
        'callingCerts': ['ab' * 32],
        'clientDataHash': '11' * 32,
        'requestJson': '{}',
        'rp': 'example.com',
        'cid': 'cc',
      });
      await settle(t);
      expect(find.byKey(const Key('pk-problem')), findsOneWidget);
      expect(find.byKey(const Key('pk-pin')), findsNothing);
    });

    testWidgets('signing in uses the chosen passkey with the client data hash and returns the user handle', (t) async {
      settings.credentials = [const Credential('example.com', 'cc', '04dd', userName: 'alice', userHandle: '0707')];
      await show(t, {
        'kind': 'get',
        'origin': 'https://example.com',
        'browser': true,
        'callingPackage': 'com.android.chrome',
        'clientDataHash': '11' * 32,
        'clientDataJSON': '{"type":"webauthn.get"}',
        'requestJson': '{}',
        'rp': 'example.com',
        'cid': 'cc',
      });
      expect(find.text('https://example.com'), findsOneWidget);
      await t.enterText(find.byKey(const Key('pk-pin')), '2468');
      await t.tap(find.byKey(const Key('pk-go')));
      await t.pump();
      await settle(t);
      final j = jsonDecode(finished.single);
      expect(j['response']['signature'], b64u(fromHex('3006020101020101')));
      expect(j['response']['userHandle'], 'Bwc');
      expect(utf8.decode(unb64u(j['response']['clientDataJSON'] as String)), '{"type":"webauthn.get"}');
      final args = (await t.runAsync(() => agent.argsLog.readAsString()))!;
      expect(args, contains('device webauthn assert ${agent.dir.path}/dev example.com cc ${'11' * 32} --uv'));
      expect(args, isNot(contains('--pq')));
    });

    String pqClientData(String type) =>
        jsonEncode({'type': type, 'challenge': b64u([...utf8.encode('symbolon-pq1'), ...List.filled(32, 9)]), 'origin': 'https://example.com'});

    testWidgets('a sign-in whose challenge asks for the post-quantum proof gets it', (t) async {
      settings.credentials = [const Credential('example.com', 'cc', '04dd', userName: 'alice', userHandle: '0707')];
      await show(t, {
        'kind': 'get',
        'origin': 'https://example.com',
        'browser': true,
        'callingPackage': 'com.android.chrome',
        'clientDataHash': '11' * 32,
        'clientDataJSON': pqClientData('webauthn.get'),
        'requestJson': '{}',
        'rp': 'example.com',
        'cid': 'cc',
      });
      await t.enterText(find.byKey(const Key('pk-pin')), '2468');
      await t.tap(find.byKey(const Key('pk-go')));
      await t.pump();
      await settle(t);
      expect(finished, hasLength(1));
      final args = (await t.runAsync(() => agent.argsLog.readAsString()))!;
      expect(args, contains('device webauthn assert ${agent.dir.path}/dev example.com cc ${'11' * 32} --uv --pq'));
    });

    testWidgets('creating with a challenge that asks for the proof passes the client data hash', (t) async {
      await show(t, {...createRq, 'clientDataJSON': pqClientData('webauthn.create')});
      await t.enterText(find.byKey(const Key('pk-pin')), '2468');
      await t.tap(find.byKey(const Key('pk-go')));
      await t.pump();
      await settle(t);
      expect(finished, hasLength(1));
      final args = (await t.runAsync(() => agent.argsLog.readAsString()))!;
      expect(args, contains('device webauthn register ${agent.dir.path}/dev example.com --uv --pq ${'00' * 32}'));
    });

    testWidgets('an imported passkey is not asked for a proof it cannot give', (t) async {
      settings.credentials = [const Credential('example.com', 'dddd', '04ee', userName: 'alice', userHandle: '0707', synced: true)];
      await show(t, {
        'kind': 'get',
        'origin': 'https://example.com',
        'browser': true,
        'callingPackage': 'com.android.chrome',
        'clientDataHash': '11' * 32,
        'clientDataJSON': pqClientData('webauthn.get'),
        'requestJson': '{}',
        'rp': 'example.com',
        'cid': 'dddd',
      });
      await t.enterText(find.byKey(const Key('pk-pin')), '2468');
      await t.tap(find.byKey(const Key('pk-go')));
      await t.pump();
      await settle(t);
      final args = (await t.runAsync(() => agent.argsLog.readAsString()))!;
      expect(args, isNot(contains('--pq')));
    });
  });

  test("an app uses a site's passkeys only when the site's asset links name it", () async {
    Future<bool> linked(String host, String pkg, List<String> certs) async => host == 'bank.example' && pkg == 'com.bank' && certs.contains('ab');
    expect(await appMayUse('bank.example', 'com.bank', ['ab'], linked), isTrue);
    expect(await appMayUse('bank.example', 'com.evil', ['cd'], linked), isFalse);
    expect(await appMayUse('other.example', 'com.bank', ['ab'], linked), isFalse);
    expect(await appMayUse('bank.example', 'com.bank', [], linked), isFalse);
  });
}
