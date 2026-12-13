import 'dart:async';
import 'dart:math';

import 'package:material_ui/material_ui.dart';

import '../app.dart';
import '../favicons.dart';
import '../passkey_sync.dart';
import '../settings.dart';
import '../validate.dart' as v;
import '../widgets.dart';
import 'provider_card.dart';

/// Threshold passkeys: register one for a site, and sign with it.
class PasskeysPage extends StatefulWidget {
  final App app;
  const PasskeysPage({super.key, required this.app});

  @override
  State<PasskeysPage> createState() => _PasskeysPageState();
}

class _PasskeysPageState extends State<PasskeysPage> {
  final query = TextEditingController();
  int filter = 0;      // all, usable under duress

  App get app => widget.app;

  @override
  void initState() {
    super.initState();
    query.addListener(() => setState(() {}));
    // A sync after an unlock (lib/passkey_sync.dart) changes the list while
    // this page shows it.
    app.settings.addListener(_changed);
    // Passkeys the system made through the passkey screen are added to the
    // settings file apart from this app.
    app.settings.reloadCredentials();
  }

  void _changed() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    app.settings.removeListener(_changed);
    query.dispose();
    super.dispose();
  }

  /// The household's list now (SPEC 10.3.1): passkeys made on the other
  /// devices come in, and this device's go out.
  Future<void> syncNow() async {
    final r = await app.withPin(context, (p) => runTask(context, 'Looking for passkeys from your other devices', () => syncPasskeys(app.cli, app.settings, app.dir, p, force: true), usually: 'a few seconds'),
        note: 'Unlock to look for passkeys from your other devices.');
    if (!mounted || r == null) return;
    if (!r.ok) return;   // runTask said why
    final n = app.settings.credentials.where((c) => !c.synced).length;
    toast(context, r.localCopy != null ? 'Your box could not be reached: showing what this device last saw.' : '$n passkey${n == 1 ? '' : 's'} across your devices');
  }

  /// Removes [c] from every device (the household's list marks it removed);
  /// a passkey that is not a Symbolon one (no such list for it) only here.
  Future<bool> removeEverywhere(Credential c) async {
    if (!symbolonShaped(c.id)) {
      await app.settings.removeCredential(c.id);
      return true;
    }
    final r = await app.withPin(context, (p) => runTask(context, 'Removing the passkey for ${c.rp}', () => app.cli.waForget(app.dir, c.id, p), usually: 'a few seconds'));
    if (r == null) return false;
    if (!r.ok) return false;   // runTask said why; it stays on every device
    await app.settings.addRemoved([c.id]);
    return true;
  }

  Future<void> register() async {
    final rp = TextEditingController();
    var duress = false;
    String? problem;
    final go = await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, set) => Padding(
          padding: EdgeInsets.fromLTRB(16, 16, 16, 16 + MediaQuery.viewInsetsOf(ctx).bottom),
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text('New passkey', style: Theme.of(ctx).textTheme.titleLarge),
            const SizedBox(height: 12),
            Field(rp, 'Site', hint: 'login.example.com', url: true, fieldKey: const Key('rp'), action: TextInputAction.done, check: v.hostName),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: duress,
              onChanged: (v) => set(() => duress = v ?? false),
              title: const Text('Usable under the duress PIN'),
            ),
            WideButton('Create passkey', key: const Key('register'), onPressed: () {
              final m = v.hostName(rp.text);
              if (m != null) return set(() => problem = m);
              Navigator.of(ctx).pop(true);
            }),
            if (problem != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(problem!, style: TextStyle(color: Theme.of(ctx).colorScheme.error))),
          ]),
        ),
      ),
    );
    final name = rp.text.trim().toLowerCase();
    if (go != true || name.isEmpty || !mounted) return;
    String? used;
    final r = await app.withPin(context, (p) {
      used = p;
      return runTask(context, 'Creating a passkey for $name', () => app.cli.register(app.dir, name, p, duress: duress), usually: 'a few seconds');
    });
    final id = r?.field('credential-id');
    final pub = r?.field('public-key');
    if (r == null || !r.ok || id == null || pub == null) return;
    await app.settings.addCredential(Credential(name, id, pub, duress: duress));
    // The other devices learn of it now, not at this app's next unlock.
    final pin = used;
    if (pin != null) unawaited(offerNew(app.cli, app.settings, app.dir, pin));
    if (mounted) {
      setState(() {});
      toast(context, 'Passkey for $name created');
    }
  }

  Future<void> sign(Credential c, {bool test = true}) async {
    String hex;
    if (test) {
      final rnd = Random.secure();
      hex = List.generate(32, (_) => rnd.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
    } else {
      final msg = TextEditingController();
      final d = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('Sign a digest'),
          content: Field(msg, 'SHA-256 digest (64 hex digits)', action: TextInputAction.done, check: v.hexBytes(32)),
          actions: [
            TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Cancel')),
            FilledButton(onPressed: () => Navigator.of(ctx).pop(msg.text.trim()), child: const Text('Sign')),
          ],
        ),
      );
      if (d == null || !mounted) return;
      if (v.hexBytes(32)(d) != null) return toast(context, 'A digest is 64 hex digits.');
      hex = d.toLowerCase();
    }
    final r = await app.withPin(context, (p) => runTask(context, 'Signing for ${c.rp}', () => app.cli.sign(app.dir, c.rp, c.id, hex, p),
        detail: 'This device and the cosigner sign together; neither can alone.', usually: '10-30 seconds'));
    if (r == null || !r.ok || !mounted) return;
    final sig = r.lines.isEmpty ? '' : r.lines.last;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Signed', key: Key('signed')),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text(test ? 'A test signature over a random digest, made with the cosigner.' : 'Made with the cosigner.'),
          const SizedBox(height: 8),
          HexValue('Digest', hex),
          HexValue('Signature (r || s)', sig),
          HexValue('Public key', c.publicKey),
        ]),
        actions: [FilledButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Close'))],
      ),
    );
  }

  void details(Credential c) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (ctx) => SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(c.rp, style: Theme.of(ctx).textTheme.titleLarge),
            if (c.userName.isNotEmpty) Text(c.userName, style: Theme.of(ctx).textTheme.bodyMedium),
            const SizedBox(height: 8),
            Text(c.duress ? 'Also opens under the duress PIN.' : 'Hidden under the duress PIN.', style: Theme.of(ctx).textTheme.bodySmall),
            const SizedBox(height: 16),
            WideButton('Check that it works', key: const Key('test-sign'), icon: Icons.verified_outlined, tonal: true, onPressed: () {
              Navigator.of(ctx).pop();
              sign(c);
            }),
            const SizedBox(height: 4),
            Text('Signs a random test message with the cosigner, as a site sign-in would.', style: Theme.of(ctx).textTheme.bodySmall, textAlign: TextAlign.center),
            const SizedBox(height: 8),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              shape: const Border(),
              title: const Text('Details'),
              children: [
                HexValue('Credential ID', c.id),
                HexValue('Public key', c.publicKey),
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton(
                    onPressed: () {
                      Navigator.of(ctx).pop();
                      sign(c, test: false);
                    },
                    child: const Text('Sign a digest…'),
                  ),
                ),
              ],
            ),
            TextButton.icon(
              key: const Key('passkey-remove'),
              icon: const Icon(Icons.delete_outline),
              label: const Text('Remove from this list'),
              onPressed: () async {
                final sure = await showDialog<bool>(
                  context: ctx,
                  builder: (d) => AlertDialog(
                    title: Text('Remove ${c.rp} from your devices?'),
                    content: Text('None of your devices will offer it when you sign in to ${c.rp}. The site still lists the passkey: '
                        'remove it in the site\'s security settings too if you no longer use it.'),
                    actions: [
                      TextButton(onPressed: () => Navigator.of(d).pop(false), child: const Text('Cancel')),
                      FilledButton(key: const Key('passkey-remove-ok'), style: FilledButton.styleFrom(backgroundColor: Colors.red.shade700, foregroundColor: Colors.white), onPressed: () => Navigator.of(d).pop(true), child: const Text('Remove')),
                    ],
                  ),
                );
                if (sure != true || !ctx.mounted) return;
                Navigator.of(ctx).pop();
                await removeEverywhere(c);
                if (mounted) setState(() {});
              },
            ),
          ]),
        ),
      ),
    );
  }

  // An imported passkey (SPEC 5.2, 22.3): what it is, the next step of its
  // migration, and retiring it once a Symbolon passkey replaced it.
  void imported(Credential c) {
    final done = c.replacedBy.isNotEmpty;
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (ctx) => SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(c.rp, style: Theme.of(ctx).textTheme.titleLarge),
            if (c.userName.isNotEmpty) Text(c.userName, style: Theme.of(ctx).textTheme.bodyMedium),
            const SizedBox(height: 12),
            const Text('Imported from another password manager. Its key is a whole key: it signs on this device alone, without your cosigner, '
                'and a copy of the export it came in can use it too. A Symbolon passkey is safer: its key is split, so neither this device nor a copy can sign alone.'),
            const SizedBox(height: 12),
            if (!done) ...[
              Text('To replace it', style: Theme.of(ctx).textTheme.titleMedium),
              const SizedBox(height: 4),
              Text('1. Sign in to ${c.rp} (this passkey still works).\n'
                  '2. In its security settings, add a passkey and choose Symbolon.\n'
                  '3. Sign in once with the new passkey, then come back here to retire this one.'),
            ] else ...[
              Text('Replaced', key: const Key('imported-replaced'), style: Theme.of(ctx).textTheme.titleMedium),
              const SizedBox(height: 4),
              Text('A Symbolon passkey replaced it at ${c.rp}. Once you have signed in with the new one, retire this one, '
                  'then remove it in ${c.rp}\'s security settings too.'),
              const SizedBox(height: 12),
              WideButton('Retire the imported passkey', key: const Key('imported-retire'), icon: Icons.delete_outline, onPressed: () {
                Navigator.of(ctx).pop();
                retire(c);
              }),
            ],
            if (!done)
              TextButton(
                key: const Key('imported-retire-force'),
                onPressed: () async {
                  final sure = await showDialog<bool>(
                    context: ctx,
                    builder: (d) => AlertDialog(
                      title: Text('Retire it without a replacement?'),
                      content: Text('You will no longer be able to sign in to ${c.rp} with it from Symbolon. '
                          'Make sure you can sign in another way (a password, or another passkey) first.'),
                      actions: [
                        TextButton(onPressed: () => Navigator.of(d).pop(false), child: const Text('Cancel')),
                        FilledButton(style: FilledButton.styleFrom(backgroundColor: Colors.red.shade700, foregroundColor: Colors.white), onPressed: () => Navigator.of(d).pop(true), child: const Text('Retire')),
                      ],
                    ),
                  );
                  if (sure != true || !ctx.mounted) return;
                  Navigator.of(ctx).pop();
                  retire(c, force: true);
                },
                child: const Text('Retire it anyway…'),
              ),
          ]),
        ),
      ),
    );
  }

  Future<void> retire(Credential c, {bool force = false}) async {
    final r = await app.withPin(context, (p) => runTask(context, 'Retiring the imported passkey for ${c.rp}', () => app.cli.waRetire(app.dir, c.id, p, force: force), usually: 'a few seconds'));
    if (r == null || !r.ok) return;
    await app.settings.removeCredential(c.id);
    if (!mounted) return;
    setState(() {});
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Retired', key: Key('imported-retired')),
        content: Text('Now remove the old passkey in ${c.rp}\'s security settings: until you do, anyone with a copy of the export can still sign in with it.'),
        actions: [FilledButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Close'))],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final cs = app.settings.credentials.where((c) => !c.synced).toList();
    final imports = app.settings.credentials.where((c) => c.synced).toList()..sort((a, b) => a.rp.compareTo(b.rp));
    final q = query.text.trim().toLowerCase();
    final shown = cs.where((c) => (filter == 0 || c.duress) && (c.rp.toLowerCase().contains(q) || c.userName.toLowerCase().contains(q))).toList()
      ..sort((a, b) => a.rp.compareTo(b.rp));
    return Scaffold(
      floatingActionButton: FloatingActionButton.extended(heroTag: null, key: const Key('new-passkey'), onPressed: register, icon: const Icon(Icons.add), label: const Text('Passkey')),
      body: PageBody(children: [
        const ProviderCard(),
        if (imports.isNotEmpty)
          Section('Imported passkeys to replace', key: const Key('imported-passkeys'), children: [
            Text('${imports.length} passkey${imports.length == 1 ? '' : 's'} came from another password manager and sign on this device alone. '
                'Replace each with a Symbolon passkey, whose key is split with your cosigner.'),
            const SizedBox(height: 8),
            for (final c in imports)
              Card(
                child: ListTile(
                  key: Key('imported-${c.rp}'),
                  leading: const Icon(Icons.fingerprint),
                  title: Text(c.rp),
                  subtitle: Text(c.replacedBy.isEmpty
                      ? 'Next: add a Symbolon passkey at ${c.rp}${c.userName.isEmpty ? '' : ' for ${c.userName}'}'
                      : 'Replaced: retire it once the new one works'),
                  trailing: c.replacedBy.isEmpty ? const KindTag('To replace', Colors.orange) : const KindTag('Replaced', Colors.green),
                  onTap: () => imported(c),
                ),
              ),
          ]),
        if (cs.isEmpty)
          const Section('No passkeys yet', key: Key('passkeys-empty'), children: [
            Text('A passkey signs you in to a site without a password. Its key is split between this device and the cosigner, '
                'so a stolen device alone cannot use it.'),
            SizedBox(height: 12),
            Text('To get one, sign up or open a site\'s security settings and choose to create a passkey: Symbolon offers to keep it. '
                'It then shows up here, and on your other devices.'),
          ]),
        // The list fills from the household's after each unlock; this looks now.
        Align(
          alignment: Alignment.centerLeft,
          child: TextButton.icon(
              key: const Key('passkeys-sync'), onPressed: syncNow, icon: const Icon(Icons.sync), label: const Text('Look for passkeys from your other devices')),
        ),
        if (cs.isNotEmpty) ...[
          FilterBar(
            query: query,
            hint: 'Search ${cs.length} passkey${cs.length == 1 ? '' : 's'}',
            filters: const ['All', 'Duress'],
            selected: filter,
            onSelected: (i) => setState(() => filter = i),
          ),
          if (shown.isEmpty) const Padding(padding: EdgeInsets.all(24), child: Center(child: Text('Nothing matches.'))),
        ],
        for (final c in shown)
          Card(
            child: ListTile(
              key: Key('passkey-${c.rp}'),
              leading: SiteIcon(
                favicons: app.favicons,
                origin: 'https://${c.rp}',
                fallback: CircleAvatar(
                  backgroundColor: Colors.indigo.withValues(alpha: 0.15),
                  foregroundColor: Colors.indigo,
                  child: const Icon(Icons.key),
                ),
              ),
              title: Text(c.rp),
              subtitle: Wrap(spacing: 6, runSpacing: 4, crossAxisAlignment: WrapCrossAlignment.center, children: [
                if (c.userName.isNotEmpty) Text(c.userName, style: Theme.of(context).textTheme.bodySmall),
                if (c.duress) const KindTag('Duress', Colors.orange),
              ]),
              trailing: const Icon(Icons.chevron_right),
              onTap: () => details(c),
            ),
          ),
        const SizedBox(height: 96),   // room under the floating button, at large text too
      ]),
    );
  }
}
