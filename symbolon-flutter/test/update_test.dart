// Updates (SPEC 30.2, 30.6, 30.7): the home page offers a newer release and
// names the household's devices that are behind, and the key refresh says
// which device it waits for.

import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:symbolon_ui/main.dart';
import 'package:symbolon_ui/settings.dart';

import 'fake_agent.dart';

void main() {
  late FakeAgent agent;
  late Settings settings;

  setUp(() async {
    agent = await FakeAgent.create();
    settings = Settings(File('${agent.dir.path}/settings.json'), binary: agent.path, deviceDir: '${agent.dir.path}/dev', tutorialSeen: true);
  });
  tearDown(() => agent.dispose());

  Future<void> settle(WidgetTester t) async {
    for (var i = 0; i < 20; i++) {
      await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
      await t.pump(const Duration(milliseconds: 50));
    }
  }

  Future<void> start(WidgetTester t) async {
    t.view.devicePixelRatio = 3;
    t.view.physicalSize = const Size(420, 900) * 3;
    addTearDown(t.view.reset);
    await t.pumpWidget(SymbolonApp(settings: settings));
    await settle(t);
  }

  const sum = '2222222222222222222222222222222222222222222222222222222222222222';

  testWidgets('up to date, every device on the relay\'s build: no update cards', (t) async {
    File('${agent.dir.path}/devices').writeAsStringSync('relay-version 0.15.0\n'
        'device 0011223344556677 0.15.0 update-done 1700000000 phone\n'
        'device 0303030303030303 0.15.0 update-done 1700000000 laptop\n');
    await start(t);
    expect(find.byKey(const Key('identity-status')), findsOneWidget);
    expect(find.byKey(const Key('update-available')), findsNothing);
    expect(find.byKey(const Key('devices-behind')), findsNothing);
    expect(agent.argsLog.readAsStringSync(), contains('update check ${agent.dir.path}/dev'));
  });

  testWidgets('a newer release is offered, and the devices behind are named', (t) async {
    File('${agent.dir.path}/offer').writeAsStringSync('update 0.16.0 (your relay runs 0.16.0; this device runs 0.15.0)\n'
        'apk symbolon-v0.16.0.apk $sum\n'
        'url https://github.com/larrydewey/symbolon/releases/download/v0.16.0/symbolon-v0.16.0.apk\n');
    File('${agent.dir.path}/devices').writeAsStringSync('relay-version 0.16.0\n'
        'device 0011223344556677 0.15.0 update-done 1700000000 phone\n'
        "device 0303030303030303 0.14.1 update-due 1690000000 Larry's laptop\n"
        'device 0505050505050505 unknown update-unknown -\n');
    await start(t);
    expect(find.byKey(const Key('update-available')), findsOneWidget);
    expect(find.text('Symbolon 0.16.0 is available'), findsOneWidget);
    expect(find.text('Your relay runs 0.16.0; this device runs 0.15.0.'), findsOneWidget);
    expect(find.byKey(const Key('devices-behind')), findsOneWidget);
    expect(find.text("Larry's laptop runs Symbolon 0.14.1: update it."), findsOneWidget);
    expect(find.byKey(const Key('behind-0505050505050505')), findsOneWidget);
    // This device (party 0011...) is not listed as behind.
    expect(find.byKey(const Key('behind-0011223344556677')), findsNothing);
  });

  testWidgets('the key refresh names the device it waits for', (t) async {
    File('${agent.dir.path}/reshare').writeAsStringSync('due');
    File('${agent.dir.path}/devices').writeAsStringSync('relay-version 0.15.0\n'
        'device 0011223344556677 0.15.0 update-done 1700000000 phone\n'
        'device 0303030303030303 0.15.0 update-due 1700000000 laptop\n');
    await start(t);
    expect(find.byKey(const Key('security-refresh')), findsOneWidget);
    expect(find.text('It waits for: laptop. Finish the update there too.'), findsOneWidget);
    // On the relay's build: not "behind", only its update to finish.
    expect(find.byKey(const Key('devices-behind')), findsNothing);
    Scrollable.ensureVisible(t.element(find.byKey(const Key('start-security-refresh'))), alignment: 0.5);
    await t.pump();
    await t.tap(find.byKey(const Key('start-security-refresh')));
    await settle(t);
    expect(find.text('The refresh waits for laptop: finish the update there too, now or within 30 minutes.'), findsOneWidget);
  });
}
