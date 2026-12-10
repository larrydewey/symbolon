// Symbolon for the Linux desktop and Android: a front end to the `symbolon` agent.

import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import 'app.dart';
import 'autofill_main.dart';
import 'brand.dart';
import 'cli.dart';
import 'fill_consent.dart';
import 'passkey_consent.dart';
import 'ssh_consent.dart';
import 'pages/home_page.dart';
import 'pages/more_page.dart';
import 'pages/passkeys_page.dart';
import 'pages/ssh_page.dart';
import 'pages/tutorial_page.dart';
import 'pages/vault_page.dart';
import 'passkey_main.dart';
import 'settings.dart';

Future<void> main(List<String> args) async {
  // The browser extension's fill request (SPEC 22.5), opened by the agent.
  if (args.length == 2 && args[0] == '--fill-consent') return runFillConsent(args[1]);
  if (args.length == 2 && args[0] == '--passkey-consent') return runPasskeyConsent(args[1]);
  // The SSH agent's signature request (SPEC 16.1).
  if (args.length == 2 && args[0] == '--ssh-consent') return runSshConsent(args[1]);
  WidgetsFlutterBinding.ensureInitialized();
  runApp(SymbolonApp(settings: await loadSettings()));
}

/// The passkey screen Android opens for a site or an app (PasskeyActivity).
@pragma('vm:entry-point')
Future<void> passkeyMain() => runPasskeyScreen();

/// The SSH signature window Android opens for another app (SshConsentActivity, SPEC 16.1.1).
@pragma('vm:entry-point')
Future<void> sshConsentMain() => runSshConsentAndroid();

/// The autofill fill and save screen Android opens (AutofillActivity, SPEC 22.6).
@pragma('vm:entry-point')
Future<void> autofillMain() => runAutofillScreen();

/// On Android the agent is the app's own `lib/<abi>/libsymbolon.so` and
/// everything lives in the app's files directory; elsewhere, the XDG paths.
Future<Settings> loadSettings() async {
  if (!Platform.isAndroid) return Settings.load(Settings.defaultFile());
  final paths = await const MethodChannel('symbolon/platform').invokeMapMethod<String, String>('paths') ?? {};
  final files = paths['filesDir'] ?? '.';
  final s = await Settings.load(File('$files/settings.json'), defaultDeviceDir: '$files/device');
  // The library directory changes with every install: always the bundled agent.
  s.binary = '${paths['nativeLibraryDir']}/libsymbolon.so';
  final ks = await const MethodChannel('symbolon/platform').invokeMapMethod<String, dynamic>('keystore') ?? {};
  s.agentEnv = {'SYMBOLON_KEYSTORE': (ks['endpoint'] as String?) ?? '', if ((paths['deviceName'] ?? '').isNotEmpty) 'SYMBOLON_DEVICE_NAME': paths['deviceName']!};
  s.keystoreAvailable = (ks['available'] as bool?) ?? false;
  s.strongBox = (ks['strongbox'] as bool?) ?? false;
  s.authBound = (ks['authBound'] as bool?) ?? false;
  return s;
}

class SymbolonApp extends StatefulWidget {
  final Settings settings;
  const SymbolonApp({super.key, required this.settings});

  @override
  State<SymbolonApp> createState() => _SymbolonAppState();
}

class _SymbolonAppState extends State<SymbolonApp> {
  late final App app = App(widget.settings);

  @override
  Widget build(BuildContext context) {
    // Rebuilt when a setting changes, so that a new theme shows at once.
    return ListenableBuilder(
      listenable: widget.settings,
      builder: (context, home) => MaterialApp(
        title: 'Symbolon',
        debugShowCheckedModeBanner: false,
        theme: Brand.theme(Brightness.light),
        darkTheme: Brand.dark(widget.settings.darkStyle),
        themeMode: Brand.mode(widget.settings.themeMode),
        home: home,
      ),
      child: Shell(app: app),
    );
  }
}

class Shell extends StatefulWidget {
  final App app;
  const Shell({super.key, required this.app});

  @override
  State<Shell> createState() => _ShellState();
}

class _ShellState extends State<Shell> with WidgetsBindingObserver {
  int index = 0;
  int refresh = 0;   // bumped to rebuild Home after setup or a settings change

  static const tabs = [
    (Icons.home_outlined, Icons.home, 'Home'),
    (Icons.key_outlined, Icons.key, 'Passkeys'),
    (Icons.lock_outline, Icons.lock, 'Vault'),
    (Icons.more_horiz, Icons.more_horiz, 'More'),
  ];

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    widget.app.session.addListener(_changed);
    widget.app.settings.addListener(_changed);
    if (!widget.app.settings.tutorialSeen) WidgetsBinding.instance.addPostFrameCallback((_) => _tutorial());
    // Started for a page (Android: another app sent the principal to SSH
    // keys), or sent there while running.
    _nav.setMethodCallHandler((c) async {
      if (c.method == 'open') _openPage(c.arguments as String?);
    });
    WidgetsBinding.instance.addPostFrameCallback((_) => _householdAlerts());
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      try {
        _openPage(await _nav.invokeMethod<String>('take'));
      } on MissingPluginException {
        // Not Android: nothing starts Symbolon at a page.
      }
    });
  }

  static const _nav = MethodChannel('symbolon/nav');

  void _openPage(String? page) {
    if (page != 'ssh-keys' || !mounted) return;
    go(3);
    Navigator.of(context).popUntil((r) => r.isFirst);
    Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => SshPage(app: widget.app)));
  }

  // The first start: how the app works, which the user may skip.
  Future<void> _tutorial() async {
    await Navigator.of(context).push(MaterialPageRoute<void>(fullscreenDialog: true, builder: (_) => const TutorialPage()));
    await widget.app.settings.update(tutorialSeen: true);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _nav.setMethodCallHandler(null);
    widget.app.session.removeListener(_changed);
    widget.app.settings.removeListener(_changed);
    super.dispose();
  }

  void _changed() => setState(() {});

  // Leaving the app (another app, the home screen, the screen off) locks.
  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    if (s == AppLifecycleState.paused || s == AppLifecycleState.hidden) widget.app.session.lock();
    if (s == AppLifecycleState.resumed) _householdAlerts();
  }

  // Household members' duress alerts (SPEC 14.4), when this device receives
  // them: on Android as notifications (AlertWorker.kt, also every 15
  // minutes in the background); elsewhere shown here.
  bool _checking = false;
  Future<void> _householdAlerts() async {
    final app = widget.app;
    if (_checking || !File('${app.dir}/alert-key').existsSync()) return;
    _checking = true;
    try {
      if (Platform.isAndroid) {
        await const MethodChannel('symbolon/platform').invokeMethod<bool>('checkAlerts', app.dir);
        return;
      }
      final found = HouseholdAlert.parse(await app.cli.alertsInbox(app.dir));
      for (final a in found) {
        if (!mounted) return;
        await showDialog<void>(
            context: context,
            builder: (c) => AlertDialog(
                  icon: const Icon(Icons.campaign, size: 40),
                  title: Text(a.subject),
                  content: SelectableText(a.text),
                  actions: [FilledButton(onPressed: () => Navigator.of(c).pop(), child: const Text('OK'))],
                ));
      }
    } on Object {
      // Offline: the next start or resume tries again.
    } finally {
      _checking = false;
    }
  }

  void go(int i) => setState(() {
        index = i;
        refresh++;
      });

  @override
  Widget build(BuildContext context) {
    final app = widget.app;
    final pages = [
      HomePage(key: ValueKey('home$refresh'), app: app, go: go),
      // Their own messengers: a message lifts the tab's Add button instead
      // of covering it.
      ScaffoldMessenger(child: PasskeysPage(app: app)),
      ScaffoldMessenger(child: VaultPage(key: ValueKey('vault${app.dir}'), app: app, active: index == 2)),
      MorePage(app: app, onSetupDone: () => go(0)),
    ];
    final lock = app.session.unlocked
        ? IconButton(key: const Key('lock'), tooltip: 'Lock now', icon: const Icon(Icons.lock_open), onPressed: app.session.lock)
        : const IconButton(tooltip: 'Locked', icon: Icon(Icons.lock), onPressed: null);
    final wide = MediaQuery.sizeOf(context).width >= 720;
    final body = IndexedStack(index: index, children: pages);
    if (wide) {
      return Scaffold(
        body: Row(children: [
          NavigationRail(
            selectedIndex: index,
            labelType: NavigationRailLabelType.all,
            leading: Padding(
              padding: const EdgeInsets.symmetric(vertical: 12),
              child: Column(children: [const SymbolonMark(size: 40), const SizedBox(height: 8), lock]),
            ),
            destinations: [for (final t in tabs) NavigationRailDestination(icon: Icon(t.$1), selectedIcon: Icon(t.$2), label: Text(t.$3))],
            onDestinationSelected: go,
          ),
          const VerticalDivider(width: 1),
          Expanded(child: body),
        ]),
      );
    }
    return Scaffold(
      appBar: AppBar(
        // Home carries the name and the mark; the other tabs their own name.
        title: index == 0
            ? const Row(mainAxisSize: MainAxisSize.min, children: [SymbolonMark(size: 28), SizedBox(width: 10), Text('Symbolon')])
            : Text(tabs[index].$3),
        actions: [lock],
      ),
      body: body,
      bottomNavigationBar: NavigationBar(
        selectedIndex: index,
        onDestinationSelected: go,
        destinations: [for (final t in tabs) NavigationDestination(icon: Icon(t.$1), selectedIcon: Icon(t.$2), label: t.$3)],
      ),
    );
  }
}
