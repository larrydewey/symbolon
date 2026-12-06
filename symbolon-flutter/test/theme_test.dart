// The appearance settings: light, dark or the system's, and the dark styles,
// among them the true-black ones for OLED screens.

import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:symbolon_ui/brand.dart';
import 'package:symbolon_ui/main.dart';
import 'package:symbolon_ui/settings.dart';

import 'fake_agent.dart';

const black = Color(0xFF000000);

void main() {
  test('every black style has a black background, bars and sheets', () {
    final blacks = Brand.darkStyles.where((d) => d.id.startsWith('black')).toList();
    expect(blacks, hasLength(5));
    for (final d in blacks) {
      final t = Brand.dark(d.id);
      expect(t.brightness, Brightness.dark, reason: d.id);
      expect(t.colorScheme.surface, black, reason: d.id);
      expect(t.scaffoldBackgroundColor, black, reason: d.id);
      expect(t.canvasColor, black, reason: d.id);
      expect(t.appBarTheme.backgroundColor, black, reason: d.id);
      expect(t.navigationBarTheme.backgroundColor, black, reason: d.id);
      expect(t.colorScheme.surfaceContainerLowest, black, reason: d.id);
      // Raised surfaces stay near black, and text reads on them.
      expect(t.colorScheme.surfaceContainerHigh.computeLuminance(), lessThan(0.02), reason: d.id);
      expect(t.colorScheme.onSurface.computeLuminance(), greaterThan(0.7), reason: d.id);
      expect(t.colorScheme.primary.computeLuminance(), greaterThan(0.2), reason: d.id);
    }
    // The accents differ from one black style to the next.
    expect(blacks.map((d) => Brand.dark(d.id).colorScheme.primary).toSet(), hasLength(5));
    // The standard dark style is grey, and an unknown one falls back to it.
    expect(Brand.dark('dim').colorScheme.surface, isNot(black));
    expect(Brand.dark('nonsense').colorScheme.surface, Brand.dark('dim').colorScheme.surface);
  });

  test('theme mode from the setting', () {
    expect(Brand.mode('light'), ThemeMode.light);
    expect(Brand.mode('dark'), ThemeMode.dark);
    expect(Brand.mode('system'), ThemeMode.system);
    expect(Brand.mode(''), ThemeMode.system);
  });

  group('settings', () {
    late FakeAgent agent;
    late Settings settings;

    setUp(() async {
      agent = await FakeAgent.create();
      settings = Settings(File('${agent.dir.path}/settings.json'), binary: agent.path, deviceDir: '${agent.dir.path}/dev', tutorialSeen: true);
    });
    tearDown(() => agent.dispose());

    test('saved and read back; an older file means the system and dark grey', () async {
      expect(settings.themeMode, 'system');
      expect(settings.darkStyle, 'dim');
      await settings.update(themeMode: 'dark', darkStyle: 'black-green');
      final back = await Settings.load(settings.file);
      expect(back.themeMode, 'dark');
      expect(back.darkStyle, 'black-green');

      await settings.file.writeAsString('{"siteIcons": false}');
      final old = await Settings.load(settings.file);
      expect(old.themeMode, 'system');
      expect(old.darkStyle, 'dim');
    });

    Future<void> settle(WidgetTester t) async {
      for (var i = 0; i < 20; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
        await t.pump(const Duration(milliseconds: 50));
      }
    }

    Color background(WidgetTester t) => Theme.of(t.element(find.byType(Scaffold).last)).scaffoldBackgroundColor;

    testWidgets('chosen on the settings page, shown at once', (t) async {
      t.view.devicePixelRatio = 3;
      t.view.physicalSize = const Size(420, 2400) * 3;
      addTearDown(t.view.reset);
      t.platformDispatcher.platformBrightnessTestValue = Brightness.light;
      addTearDown(t.platformDispatcher.clearPlatformBrightnessTestValue);
      await t.pumpWidget(SymbolonApp(settings: settings));
      await settle(t);
      await t.tap(find.text('More').last);
      await settle(t);
      await t.tap(find.byKey(const Key('open-settings')));
      await settle(t);

      // The system is light: so is the app.
      expect(background(t), Brand.theme(Brightness.light).scaffoldBackgroundColor);

      await t.ensureVisible(find.text('Dark'));
      await t.tap(find.text('Dark'));
      await settle(t);
      expect(settings.themeMode, 'dark');
      expect(background(t), Brand.dark('dim').scaffoldBackgroundColor);

      await t.ensureVisible(find.byKey(const Key('dark-black-gold')));
      await t.tap(find.byKey(const Key('dark-black-gold')));
      await settle(t);
      expect(settings.darkStyle, 'black-gold');
      expect(background(t), black);
      expect(Theme.of(t.element(find.byType(Scaffold).last)).colorScheme.primary, Brand.gold);
      expect((await t.runAsync(() => Settings.load(settings.file)))!.darkStyle, 'black-gold');

      // Back to the system's choice: light again, the black style kept for the dark.
      await t.ensureVisible(find.text('System'));
      await t.tap(find.text('System'));
      await settle(t);
      expect(background(t), Brand.theme(Brightness.light).scaffoldBackgroundColor);
      t.platformDispatcher.platformBrightnessTestValue = Brightness.dark;
      await settle(t);
      expect(background(t), black);
    });
  });
}
