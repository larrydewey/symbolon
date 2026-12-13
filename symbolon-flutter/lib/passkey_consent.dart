// The window the agent opens when a page in a desktop browser asks for a
// passkey through the extension (SPEC 22.5.1): `symbolon_ui
// --passkey-consent REQUEST`. It is the Android passkey screen
// (lib/passkey_main.dart) with another way in and out: the request is the
// page's options (WebAuthn's JSON form) and the origin the browser reported
// for the page; the client data is formed here, from that origin; the
// answer goes back to the native messaging host over the loopback
// connection the request names, opening with its one-time token. When
// Symbolon has no passkey the page may use, the window answers "fallback"
// without showing anything, and the browser's own dialog runs.

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' show sha256;
import 'package:material_ui/material_ui.dart';

import 'brand.dart';
import 'fill_consent.dart' show FillLink, SocketLink;
import 'main.dart' show loadSettings;
import 'passkey_main.dart';
import 'settings.dart';
import 'webauthn.dart';

/// The host's request: get or create, the page's origin, its options.
class PasskeyAsk {
  final String op;
  final String origin;
  final String request;
  final int port;
  final String token;
  const PasskeyAsk(this.op, this.origin, this.request, this.port, this.token);

  static PasskeyAsk? parse(String text) {
    try {
      final j = jsonDecode(text) as Map<String, dynamic>;
      final a = PasskeyAsk(j['op'] as String, j['origin'] as String, j['request'] as String, j['port'] as int, j['token'] as String);
      if (a.op != 'get' && a.op != 'create') return null;
      jsonDecode(a.request) as Map<String, dynamic>;
      return a;
    } catch (_) {
      return null;
    }
  }

  Map<String, dynamic> get options => jsonDecode(request) as Map<String, dynamic>;

  /// The RP ID the page asked for, or its own host.
  String get rpId => op == 'create' ? ((options['rp'] as Map?)?['id'] as String? ?? hostOf(origin)) : (options['rpId'] as String? ?? hostOf(origin));

  /// The client data a browser would form for this page (WebAuthn 5.8.1):
  /// the challenge as the page gave it, the origin as the browser
  /// reported it, and crossOrigin false (only a page's top frame asks).
  String get clientDataJSON => jsonEncode({
        'type': op == 'create' ? 'webauthn.create' : 'webauthn.get',
        'challenge': options['challenge'] as String? ?? '',
        'origin': origin,
        'crossOrigin': false,
      });

  /// The Symbolon passkeys the page may use: for its RP ID, among those it
  /// allows when it names any. A credential ID the page names that this
  /// device has not heard of, but that has a Symbolon ID's form (32 bytes),
  /// is offered too: another device of the household may have made it and
  /// this one not yet synced (SPEC 10.3.1). Any device of the household
  /// signs for it, and the agent refuses one that is not the household's.
  List<Credential> usable(Settings s) {
    if (op != 'get' || !originMayUse(origin, rpId)) return const [];
    final allow = {for (final c in (options['allowCredentials'] as List?) ?? const []) (c as Map)['id'] as String};
    final known = [
      for (final c in s.credentials)
        if (c.rp == rpId && c.replacedBy.isEmpty && (allow.isEmpty || allow.contains(b64u(fromHex(c.id))))) c,
    ];
    final ids = {for (final c in s.credentials) b64u(fromHex(c.id))};
    return [
      ...known,
      for (final id in allow)
        if (!ids.contains(id))
          if (_unb64u(id) case final b? when b.length == 32 && !s.removedPasskeys.contains(toHex(b))) Credential(rpId, toHex(b), ''),
    ];
  }

  static List<int>? _unb64u(String s) {
    try {
      return base64Url.decode(s + '=' * ((4 - s.length % 4) % 4));
    } on FormatException {
      return null;
    }
  }

  /// The request as the passkey screen takes it (Android's form).
  Map<String, dynamic> screenRequest({String? cid}) {
    final cd = clientDataJSON;
    return {
      'kind': op,
      'requestJson': request,
      'origin': origin,
      'browser': true,
      'clientDataHash': sha256.convert(utf8.encode(cd)).toString(),
      'clientDataJSON': cd,
      'rp': rpId,
      'cid': cid,
    };
  }
}

/// What follows the token line: "cancel", "ok fallback", or "ok passkey"
/// with the response's JSON in hex (the host's chosen_of).
String passkeyAnswer({String? response, bool fallback = false}) {
  if (fallback) return 'ok fallback\nend\n';
  if (response == null) return 'cancel\n';
  return 'ok passkey\nresponse ${utf8.encode(response).map((b) => b.toRadixString(16).padLeft(2, '0')).join()}\nend\n';
}

class LinkHost extends PasskeyHost {
  final FillLink link;
  final void Function() done;
  bool _sent = false;
  LinkHost(this.link, this.done);

  Future<void> _send(String body) async {
    if (_sent) return;
    _sent = true;
    await link.send(body);
    done();
  }

  @override
  Future<void> finish(String json) => _send(passkeyAnswer(response: json));
  @override
  Future<void> cancel() => _send(passkeyAnswer());
  @override
  Future<void> Function()? get fallback => () => _send(passkeyAnswer(fallback: true));
}

Future<void> runPasskeyConsent(String path) async {
  WidgetsFlutterBinding.ensureInitialized();
  final settings = await loadSettings();
  String text = '';
  try {
    text = await File(path).readAsString();
  } catch (_) {}
  final ask = PasskeyAsk.parse(text);
  final link = SocketLink();
  if (ask == null || await link.open(ask.token, ask.port) == null) exit(1);
  final host = LinkHost(link, () => exit(0));
  // Nothing of Symbolon's for this page: the browser's own dialog, at once.
  if (ask.op == 'get' && ask.usable(settings).isEmpty) {
    await host.fallback!();
    return;
  }
  runApp(PasskeyConsentApp(settings: settings, ask: ask, host: host));
}

class PasskeyConsentApp extends StatefulWidget {
  final Settings settings;
  final PasskeyAsk ask;
  final PasskeyHost host;
  const PasskeyConsentApp({super.key, required this.settings, required this.ask, required this.host});

  @override
  State<PasskeyConsentApp> createState() => _PasskeyConsentAppState();
}

class _PasskeyConsentAppState extends State<PasskeyConsentApp> {
  String? cid;

  @override
  void initState() {
    super.initState();
    final u = widget.ask.usable(widget.settings);
    if (u.length == 1) cid = u.single.id;
  }

  @override
  Widget build(BuildContext context) {
    final a = widget.ask;
    final Widget home;
    if (a.op == 'create' || cid != null) {
      home = PasskeyPage(settings: widget.settings, request: a.screenRequest(cid: cid), host: widget.host);
    } else {
      home = _Choose(ask: a, credentials: a.usable(widget.settings), host: widget.host, chosen: (id) => setState(() => cid = id));
    }
    return MaterialApp(
      title: 'Symbolon: passkey',
      debugShowCheckedModeBanner: false,
      theme: Brand.theme(Brightness.light),
      darkTheme: Brand.dark(widget.settings.darkStyle),
      themeMode: Brand.mode(widget.settings.themeMode),
      home: home,
    );
  }
}

/// Which account, when the page may use more than one of the passkeys.
class _Choose extends StatelessWidget {
  final PasskeyAsk ask;
  final List<Credential> credentials;
  final PasskeyHost host;
  final void Function(String id) chosen;
  const _Choose({required this.ask, required this.credentials, required this.host, required this.chosen});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: ListView(padding: const EdgeInsets.all(24), children: [
        Text('Sign in to ${ask.rpId}', style: Theme.of(context).textTheme.headlineSmall),
        const SizedBox(height: 8),
        Text('Asked by ${ask.origin}. Choose the account:'),
        const SizedBox(height: 16),
        for (final c in credentials)
          Card(
            child: ListTile(
              key: Key('pk-choose-${c.id}'),
              leading: const Icon(Icons.person_outline),
              title: Text(c.userName.isNotEmpty ? c.userName : (c.displayName.isNotEmpty ? c.displayName : 'An account at ${ask.rpId}')),
              subtitle: Text(c.synced ? 'Imported passkey' : (c.publicKey.isEmpty ? 'Symbolon passkey from another of your devices' : 'Symbolon passkey')),
              onTap: () => chosen(c.id),
            ),
          ),
        const SizedBox(height: 16),
        TextButton(onPressed: host.cancel, child: const Text('Cancel')),
        TextButton(key: const Key('pk-other'), onPressed: host.fallback, child: const Text('Use another passkey or security key')),
      ]),
    );
  }
}

