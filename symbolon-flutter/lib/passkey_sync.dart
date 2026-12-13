// The household's passkey list (SPEC 10.3.1): every device's app keeps the
// Symbolon passkeys it can offer in its settings file (the Android
// provider and the browser's consent window read them from there without
// the PIN), and the vault keeps the household's list. A sync, after each
// unlock, brings the two together:
//
// 1. `device webauthn list`: each passkey in the household's list is added
//    here, or its entry here completed (account, key, duress flag); one a
//    device removed is dropped here. One that is here and not in the list
//    stays: under the duress PIN the list is empty, and that must not
//    change what the real PIN finds afterwards.
// 2. `device webauthn synced`: the imported passkeys, as before only an
//    import on this device refreshed them.
// 3. `device webauthn record`: the passkeys here not yet offered to the
//    list (made on this device, or used here before any device recorded
//    them). The agent records only its own household's credentials, and
//    derives their keys itself.
//
// Under either PIN the same commands run on the same local state, so a
// sync under the duress PIN looks like one under the real PIN; it finds
// nothing and records nothing.

import 'dart:async';
import 'dart:convert';

import 'cli.dart';
import 'settings.dart';

class HouseholdPasskey {
  final String id, rp, userHandle, userName, displayName, publicKey;
  final bool duress, removed;
  const HouseholdPasskey(this.id, this.rp,
      {this.userHandle = '', this.userName = '', this.displayName = '', this.publicKey = '', this.duress = false, this.removed = false});

  /// The lines of `device webauthn list`.
  static List<HouseholdPasskey> parse(List<String> lines) {
    String text(String h) => h == '-' ? '' : utf8.decode([for (var i = 0; i + 1 < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)], allowMalformed: true);
    final out = <HouseholdPasskey>[];
    for (final l in lines) {
      final f = l.trim().split(' ');
      if (f.length != 8 || f[0] != 'passkey' || !_cid.hasMatch(f[1])) continue;
      final flags = f[7] == '-' ? const <String>[] : f[7].split(',');
      try {
        out.add(HouseholdPasskey(f[1], text(f[2]),
            userHandle: f[3] == '-' ? '' : f[3], userName: text(f[4]), displayName: text(f[5]), publicKey: f[6] == '-' ? '' : f[6],
            duress: flags.contains('duress'), removed: flags.contains('removed')));
      } on FormatException {
        continue;
      }
    }
    return out;
  }
}

final _cid = RegExp(r'^[0-9a-f]{64}$');

/// Whether [id] (hex) has the form of a Symbolon credential ID: 32 bytes
/// (a nonce and its tag). Only the agent can tell whether it is one.
bool symbolonShaped(String id) => _cid.hasMatch(id.toLowerCase());

/// [local] with the household's list applied (step 1 above). Imported
/// passkeys are left as they are.
List<Credential> mergeHousehold(List<Credential> local, List<HouseholdPasskey> listed) {
  final gone = {for (final h in listed) if (h.removed) h.id};
  final live = {for (final h in listed) if (!h.removed && h.rp.isNotEmpty) h.id: h};
  String pick(String theirs, String mine) => theirs.isNotEmpty ? theirs : mine;
  final out = <Credential>[];
  final seen = <String>{};
  for (final c in local) {
    if (c.synced) {
      out.add(c);
      continue;
    }
    if (gone.contains(c.id)) continue;
    final h = live[c.id];
    seen.add(c.id);
    out.add(h == null
        ? c
        : c.copy(
            publicKey: pick(h.publicKey, c.publicKey),
            duress: h.duress,
            userName: pick(h.userName, c.userName),
            displayName: pick(h.displayName, c.displayName),
            userHandle: pick(h.userHandle, c.userHandle),
            offered: true));
  }
  for (final h in live.values) {
    if (seen.contains(h.id)) continue;
    out.add(Credential(h.rp, h.id, h.publicKey,
        duress: h.duress, userName: h.userName, displayName: h.displayName, userHandle: h.userHandle, offered: true));
  }
  return out;
}

String _hexText(String s) => s.isEmpty ? '-' : utf8.encode(s).map((b) => b.toRadixString(16).padLeft(2, '0')).join();

// An account's name as the agent takes it (at most 1024 bytes): a longer
// one, cut, rather than a line it refuses at every sync.
String _short(String s) => s.runes.length > 200 ? String.fromCharCodes(s.runes.take(200)) : s;

/// The lines `device webauthn record` takes for the passkeys here not yet
/// offered (step 3).
List<String> offerLines(List<Credential> local) => [
      for (final c in local)
        if (!c.synced && !c.offered && symbolonShaped(c.id) && c.rp.isNotEmpty)
          '${_hexText(c.rp)} ${c.id.toLowerCase()} ${c.userHandle.isEmpty ? '-' : c.userHandle.toLowerCase()} ${_hexText(_short(c.userName))} ${_hexText(_short(c.displayName))} ${c.duress ? 1 : 0}',
    ];

/// [local] after `record` answered [lines]: recorded, known and refused
/// passkeys are offered (a refused one is not this household's, and
/// offering it again would not change that); a removed one is dropped.
List<Credential> afterRecord(List<Credential> local, List<String> lines) {
  final offered = <String>{}, removed = <String>{};
  for (final l in lines) {
    final f = l.trim().split(' ');
    if (f.length < 2) continue;
    if (f[0] == 'recorded' || f[0] == 'known' || f[0] == 'refused') offered.add(f[1]);
    if (f[0] == 'removed') removed.add(f[1]);
  }
  return [
    for (final c in local)
      if (c.synced || !removed.contains(c.id)) (!c.synced && offered.contains(c.id)) ? c.copy(offered: true) : c,
  ];
}

Future<void>? _running;
// Each step of a sync at most this long: a relay that does not answer
// holds the next sync (a "look now") no longer than three of these.
const _step = Duration(minutes: 1);
DateTime _last = DateTime.fromMillisecondsSinceEpoch(0);

/// Steps 1 to 3 with [pin]. A failure (offline, the duress PIN) leaves the
/// list as it was. One at a time: a sync asked for while one runs waits
/// for it; one asked for within half a minute of the last is skipped
/// unless [force]d (an unlock that a "look now" itself caused). Gives the
/// list step's result, for a "look now" to say what went wrong.
Future<CliResult> syncPasskeys(SymbolonCli cli, Settings settings, String dir, String pin, {bool force = false}) async {
  while (_running != null) {
    await _running;
  }
  if (!force && DateTime.now().difference(_last) < const Duration(seconds: 30)) return const CliResult(0, '', '');
  final done = Completer<void>();
  _running = done.future;
  try {
    final l = await cli.waList(dir, pin, timeout: _step);
    if (l.ok) {
      final hs = HouseholdPasskey.parse(l.lines);
      // One removed here stays removed here, whatever a later record did.
      await settings.updateCredentials((cs) => mergeHousehold(cs, [for (final h in hs) if (!settings.removedPasskeys.contains(h.id)) h]));
      await settings.addRemoved([for (final h in hs) if (h.removed) h.id]);
    }
    final s = await cli.waSynced(dir, pin, timeout: _step);
    if (s.ok) await settings.setSynced(Credential.syncedFrom(s.lines));
    await offerNew(cli, settings, dir, pin, timeout: _step);
    return l;
  } on Object catch (e) {
    return CliResult(1, '', 'device: $e');
  } finally {
    _last = DateTime.now();
    _running = null;
    done.complete();
  }
}

/// Step 3 alone: after a passkey was made here, so that the other devices
/// know it without waiting for this app's next unlock. [timeout]: the
/// longest it may hold up what comes after (the site waits for the new
/// passkey).
Future<void> offerNew(SymbolonCli cli, Settings settings, String dir, String pin, {Duration timeout = const Duration(minutes: 5)}) async {
  final lines = offerLines(settings.credentials);
  if (lines.isEmpty) return;
  final r = await cli.waRecord(dir, pin, lines, timeout: timeout);
  if (!r.ok) return;
  await settings.updateCredentials((cs) => afterRecord(cs, r.lines));
  await settings.addRemoved([for (final l in r.lines) if (l.startsWith('removed ')) l.substring(8).trim()]);
}
