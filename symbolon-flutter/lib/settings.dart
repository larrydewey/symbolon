// What the UI remembers between runs: where the agent and the device
// directory are, the credentials registered from it (public data: the
// relying party, credential ID and public key), and the last breach check's
// findings (item names and counts). Never a PIN or a secret.
// Kept as JSON in $XDG_CONFIG_HOME/symbolon-ui/settings.json.

import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';

class Credential {
  final String rp;
  final String id;
  final String publicKey;
  final bool duress;
  // For a passkey a site made through the system (WebAuthn): the account
  // it is for, as the site named it, and the site's user handle (hex).
  final String userName;
  final String displayName;
  final String userHandle;
  // A passkey imported from another manager (SPEC 5.2, 22.3): a whole key
  // that signs on this device alone, to be replaced by a Symbolon passkey;
  // [replacedBy] is the credential ID of the one that replaced it.
  final bool synced;
  final String replacedBy;
  // A Symbolon passkey this device has offered to the household's list in
  // the vault (SPEC 10.3.1, lib/passkey_sync.dart): recorded there, known
  // there already, or refused. One not yet offered is offered at the next
  // sync; one offered is not offered again.
  final bool offered;
  const Credential(this.rp, this.id, this.publicKey,
      {this.duress = false, this.userName = '', this.displayName = '', this.userHandle = '', this.synced = false, this.replacedBy = '', this.offered = false});

  Credential replaced(String by) => copy(replacedBy: by);

  Credential copy({String? publicKey, bool? duress, String? userName, String? displayName, String? userHandle, String? replacedBy, bool? offered}) =>
      Credential(rp, id, publicKey ?? this.publicKey,
          duress: duress ?? this.duress,
          userName: userName ?? this.userName,
          displayName: displayName ?? this.displayName,
          userHandle: userHandle ?? this.userHandle,
          synced: synced,
          replacedBy: replacedBy ?? this.replacedBy,
          offered: offered ?? this.offered);

  Map<String, dynamic> toJson() => {
        'rp': rp, 'id': id, 'publicKey': publicKey, 'duress': duress, 'userName': userName, 'displayName': displayName, 'userHandle': userHandle,
        if (synced) 'synced': true,
        if (replacedBy.isNotEmpty) 'replacedBy': replacedBy,
        if (offered) 'offered': true,
      };

  static Credential fromJson(Map<String, dynamic> j) => Credential(j['rp'] as String, j['id'] as String, j['publicKey'] as String,
      duress: (j['duress'] as bool?) ?? false,
      userName: (j['userName'] as String?) ?? '',
      displayName: (j['displayName'] as String?) ?? '',
      userHandle: (j['userHandle'] as String?) ?? '',
      synced: (j['synced'] as bool?) ?? false,
      replacedBy: (j['replacedBy'] as String?) ?? '',
      offered: (j['offered'] as bool?) ?? false);

  /// The lines of `device webauthn synced`: "passkey CID RP USER USERNAME
  /// DISPLAY PUBLIC-KEY REPLACED-BY", text in hex, "-" for none.
  static List<Credential> syncedFrom(List<String> lines) {
    String text(String h) => h == '-' ? '' : utf8.decode([for (var i = 0; i + 1 < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)], allowMalformed: true);
    return [
      for (final l in lines)
        if (l.startsWith('passkey ') && l.split(' ').length == 8)
          () {
            final f = l.split(' ');
            return Credential(text(f[2]), f[1], f[6], userHandle: f[3] == '-' ? '' : f[3], userName: text(f[4]), displayName: text(f[5]),
                synced: true, replacedBy: f[7] == '-' ? '' : f[7]);
          }(),
    ];
  }
}

class Settings extends ChangeNotifier {
  final File file;
  String binary;
  String deviceDir;
  String chromium;
  int keepUnlockedMinutes;               // 0: ask for the PIN every time; -1: until locked by hand
  String demoUrl;                        // the demo helper last used (tools/demo.sh --lan)
  bool tutorialSeen;                     // the first-start tutorial was shown (or skipped)
  bool siteIcons;                        // fetch logins' icons from their sites
  String themeMode;                      // 'system', 'light' or 'dark'
  String darkStyle;                      // the dark theme: Brand.darkStyles' ids, 'dim' the standard grey
  List<Credential> credentials;
  // The last breach check (SPEC 26.1) of each vault ("" the own vault, else
  // a shared folder's id): when it ran, the breached logins by name with the
  // number of times each password was seen, and the protected items skipped.
  // Kept so the vault, the item and the fill windows can warn.
  Map<String, BreachFindings> breach = {};
  // Symbolon passkeys a device removed for the household (SPEC 10.3.1):
  // never offered again, even when a site names one (lib/passkey_sync.dart).
  Set<String> removedPasskeys = {};

  // Not saved: what this run of the app found. On Android, where the agent
  // reaches the Keystore through the app (SYMBOLON_KEYSTORE), and whether
  // the phone has one Symbolon can use, in StrongBox or else the TEE.
  Map<String, String> agentEnv = {};
  bool keystoreAvailable = false;
  bool strongBox = false;
  bool authBound = false;   // new Keystore keys will need a recent check (a screen lock, Android 11+)

  Settings(this.file,
      {this.binary = 'symbolon', this.deviceDir = '', this.chromium = 'chromium', this.keepUnlockedMinutes = 5, this.demoUrl = '', this.tutorialSeen = false, this.siteIcons = true, this.themeMode = 'system', this.darkStyle = 'dim', List<Credential>? credentials})
      : credentials = credentials ?? [];

  static File defaultFile() {
    final env = Platform.environment;
    final base = env['XDG_CONFIG_HOME'] ?? '${env['HOME'] ?? '.'}/.config';
    return File('$base/symbolon-ui/settings.json');
  }

  static String defaultDeviceDir() => '${Platform.environment['HOME'] ?? '.'}/.local/share/symbolon/device';

  static Future<Settings> load(File f, {String? defaultDeviceDir}) async {
    final s = Settings(f, deviceDir: defaultDeviceDir ?? Settings.defaultDeviceDir());
    if (!await f.exists()) return s;
    try {
      final j = jsonDecode(await f.readAsString()) as Map<String, dynamic>;
      s.binary = (j['binary'] as String?) ?? s.binary;
      s.deviceDir = (j['deviceDir'] as String?) ?? s.deviceDir;
      s.chromium = (j['chromium'] as String?) ?? s.chromium;
      s.keepUnlockedMinutes = (j['keepUnlockedMinutes'] as int?) ?? s.keepUnlockedMinutes;
      s.demoUrl = (j['demoUrl'] as String?) ?? s.demoUrl;
      s.tutorialSeen = (j['tutorialSeen'] as bool?) ?? s.tutorialSeen;
      s.siteIcons = (j['siteIcons'] as bool?) ?? s.siteIcons;
      s.themeMode = (j['themeMode'] as String?) ?? s.themeMode;
      s.darkStyle = (j['darkStyle'] as String?) ?? s.darkStyle;
      s.credentials = ((j['credentials'] as List?) ?? []).map((e) => Credential.fromJson(e as Map<String, dynamic>)).toList();
      s.breach = BreachFindings.allFromJson(j['breach']);
      s.removedPasskeys = _ids(j['removedPasskeys']);
    } on FormatException {
      // A damaged file: start from the defaults rather than refuse to open.
    }
    return s;
  }

  static Set<String> _ids(Object? j) => {for (final x in (j is List ? j : const [])) if (x is String) x};

  static int _saves = 0;

  // A read-change-save is synchronous, with no wait in the middle: a sync
  // in the background (lib/passkey_sync.dart) and a change on screen then
  // cannot each read the file before the other saved, so neither change is
  // lost. The file is small.
  Future<void> _atomically(void Function() change) async {
    await Future<void>.value();   // as reloadCredentials; the change itself runs whole
    change();
    notifyListeners();
  }

  /// Written whole: a new file renamed over the old one, so the passkey
  /// screens and the provider, which read it while this app syncs, never
  /// see it half written.
  Future<void> save() async {
    _saveSync();
    notifyListeners();
  }

  void _saveSync() {
    file.parent.createSync(recursive: true);
    final tmp = File('${file.path}.new-$pid-${_saves++}');
    tmp.writeAsStringSync(const JsonEncoder.withIndent('  ').convert({
      'binary': binary,
      'deviceDir': deviceDir,
      'chromium': chromium,
      'keepUnlockedMinutes': keepUnlockedMinutes,
      'demoUrl': demoUrl,
      'tutorialSeen': tutorialSeen,
      'siteIcons': siteIcons,
      'themeMode': themeMode,
      'darkStyle': darkStyle,
      'credentials': credentials.map((c) => c.toJson()).toList(),
      if (breach.isNotEmpty) 'breach': {for (final e in breach.entries) e.key: e.value.toJson()},
      if (removedPasskeys.isNotEmpty) 'removedPasskeys': (removedPasskeys.toList()..sort()),
    }));
    tmp.renameSync(file.path);
  }

  Future<void> update({String? binary, String? deviceDir, String? chromium, int? keepUnlockedMinutes, String? demoUrl, bool? tutorialSeen, bool? siteIcons, String? themeMode, String? darkStyle}) => _atomically(() {
    _reloadSync();   // what the other windows wrote is kept
    this.binary = binary ?? this.binary;
    this.deviceDir = deviceDir ?? this.deviceDir;
    this.chromium = chromium ?? this.chromium;
    this.keepUnlockedMinutes = keepUnlockedMinutes ?? this.keepUnlockedMinutes;
    this.demoUrl = demoUrl ?? this.demoUrl;
    this.tutorialSeen = tutorialSeen ?? this.tutorialSeen;
    this.siteIcons = siteIcons ?? this.siteIcons;
    this.themeMode = themeMode ?? this.themeMode;
    this.darkStyle = darkStyle ?? this.darkStyle;
    _saveSync();
  });

  // The passkey, fill and autofill screens the system opens run apart from
  // the app and write the same file: read what they change again before
  // changing it.
  Future<void> reloadCredentials() async {
    await Future<void>.value();   // never notify inside the build that asked (initState)
    if (_reloadSync()) notifyListeners();
  }

  bool _reloadSync() {
    try {
      if (!file.existsSync()) return false;
      final j = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
      credentials = ((j['credentials'] as List?) ?? []).map((e) => Credential.fromJson(e as Map<String, dynamic>)).toList();
      breach = BreachFindings.allFromJson(j['breach']);
      removedPasskeys = _ids(j['removedPasskeys']);
      return true;
    } on FormatException {
      return false;   // keep what is in memory
    }
  }

  Future<void> addCredential(Credential c) => _atomically(() {
    _reloadSync();
    credentials = [...credentials.where((x) => x.id != c.id), c];
    _saveSync();
  });

  /// The imported passkeys as the agent lists them now, in place of those
  /// this file had.
  Future<void> setSynced(List<Credential> synced) => _atomically(() {
    _reloadSync();
    credentials = [...credentials.where((x) => !x.synced), ...synced];
    _saveSync();
  });

  /// The Symbolon passkeys changed by a sync with the household's list
  /// ([change] gets this file's list as it is now, read again, and gives
  /// the new one): see lib/passkey_sync.dart.
  Future<void> updateCredentials(List<Credential> Function(List<Credential>) change) => _atomically(() {
    _reloadSync();
    credentials = change(credentials);
    _saveSync();
  });

  /// [ids] removed for the household: dropped here and never offered again.
  Future<void> addRemoved(Iterable<String> ids) => _atomically(() {
    final add = {for (final i in ids) i.toLowerCase()};
    _reloadSync();
    if (add.every(removedPasskeys.contains) && !credentials.any((c) => !c.synced && add.contains(c.id))) return;
    removedPasskeys = {...removedPasskeys, ...add};
    credentials = [for (final c in credentials) if (c.synced || !add.contains(c.id)) c];
    _saveSync();
  });

  Future<void> removeCredential(String id) => _atomically(() {
    _reloadSync();
    credentials = credentials.where((x) => x.id != id).toList();
    _saveSync();
  });

  /// How many times [name]'s password was seen in breaches at the last
  /// check of [share]'s vault; null when it was not found (or not checked).
  int? breachedCount(String name, {String share = ''}) => breach[share]?.items[name];

  Future<void> setBreach(String share, BreachFindings f) => _atomically(() {
    _reloadSync();
    breach = {...breach, share: f};
    _saveSync();
  });

  /// [name] no longer has the password the last check found (it was
  /// changed, renamed away or deleted).
  Future<void> clearBreached(String name, {String share = ''}) => _atomically(() {
    _reloadSync();
    final f = breach[share];
    if (f == null || !f.items.containsKey(name)) return;
    breach = {...breach, share: f.without(name)};
    _saveSync();
  });
}

class BreachFindings {
  final DateTime at;
  final Map<String, int> items;    // breached logins: name to times seen
  final int checked;
  final int protected;
  const BreachFindings(this.at, this.items, {this.checked = 0, this.protected = 0});

  BreachFindings without(String name) => BreachFindings(at, {...items}..remove(name), checked: checked, protected: protected);

  Map<String, dynamic> toJson() => {'at': at.toUtc().toIso8601String(), 'items': items, 'checked': checked, 'protected': protected};

  static BreachFindings? fromJson(Object? j) {
    if (j is! Map<String, dynamic>) return null;
    final at = DateTime.tryParse((j['at'] as String?) ?? '');
    final items = j['items'];
    if (at == null || items is! Map<String, dynamic>) return null;
    return BreachFindings(at, {for (final e in items.entries) if (e.value is int) e.key: e.value as int},
        checked: (j['checked'] as int?) ?? 0, protected: (j['protected'] as int?) ?? 0);
  }

  static Map<String, BreachFindings> allFromJson(Object? j) {
    if (j is! Map<String, dynamic>) return {};
    return {for (final e in j.entries) e.key: ?fromJson(e.value)};
  }
}
