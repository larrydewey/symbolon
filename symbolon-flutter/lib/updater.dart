import 'dart:async';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

import 'cli.dart';

/// Updates (SPEC 30.6, 30.7). The agent finds the release to move to and
/// checks its SHA256SUMS against the pinned release key
/// (`symbolon update check`); this downloads the APK it names, keeps it only
/// when its SHA-256 is the signed one, and hands it to Android's installer,
/// which asks before installing. Nothing installs unasked.
class Updater {
  static const _ch = MethodChannel('symbolon/platform');

  /// The release offered, or null (up to date, offline, or not signed).
  /// Asked at most once a day, or whenever [force].
  static final Map<String, (DateTime, UpdateOffer?)> _asked = {};
  static Future<UpdateOffer?> check(SymbolonCli cli, String dir, {bool force = false}) async {
    final now = DateTime.now();
    final last = _asked[dir];
    if (!force && last != null && now.difference(last.$1) < const Duration(days: 1)) return last.$2;
    final o = UpdateOffer.parse(await cli.updateCheck(dir));
    _asked[dir] = (now, o);
    return o;
  }

  /// Whether this app may hand APKs to the installer. When not, Android's
  /// setting for it is opened with [openSettings].
  static Future<bool> canInstall() async => await _ch.invokeMethod<bool>('canInstallPackages') ?? false;
  static Future<void> openSettings() => _ch.invokeMethod<void>('openInstallSettings');

  /// Downloads the offer's APK into the app's cache, checks it, and opens
  /// the installer. Returns null when the installer was opened, else why not.
  static Future<String?> install(UpdateOffer o, {void Function(double)? progress}) async {
    final paths = await _ch.invokeMapMethod<String, String>('paths') ?? {};
    final dir = Directory('${paths['cacheDir'] ?? Directory.systemTemp.path}/updates');
    if (dir.existsSync()) dir.deleteSync(recursive: true);
    dir.createSync(recursive: true);
    final f = File('${dir.path}/${o.apk}');
    final client = HttpClient()..userAgent = 'symbolon';
    try {
      final req = await client.getUrl(Uri.parse(o.url));
      final res = await req.close().timeout(const Duration(minutes: 2));
      if (res.statusCode != 200) return 'The download failed (HTTP ${res.statusCode}).';
      final total = res.contentLength;
      var got = 0;
      final out = f.openWrite();
      final digest = Completer<Digest>();
      final hasher = sha256.startChunkedConversion(_Sink(digest));
      await for (final chunk in res.timeout(const Duration(minutes: 1))) {
        out.add(chunk);
        hasher.add(chunk);
        got += chunk.length;
        if (total > 0) progress?.call(got / total);
      }
      hasher.close();
      await out.close();
      final sum = (await digest.future).toString();
      if (sum != o.sha256) {
        f.deleteSync();
        return 'The download does not match the release\'s signed checksum, so it was not installed.';
      }
    } on Object catch (e) {
      return 'The download failed: $e';
    } finally {
      client.close(force: true);
    }
    try {
      await _ch.invokeMethod<bool>('installApk', f.path);
      return null;
    } on PlatformException catch (e) {
      return 'Android\'s installer refused it: ${e.message}';
    }
  }
}

class _Sink implements Sink<Digest> {
  final Completer<Digest> c;
  _Sink(this.c);
  @override
  void add(Digest d) => c.complete(d);
  @override
  void close() {}
}
