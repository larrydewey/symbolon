// The sign-in progress panel (SPEC 10.4.1) against a stand-in agent that
// prints the real agent's progress lines: stages follow the lines, Cancel
// stops the session through DIR/cancel-PID, a slow signature offers Retry,
// one that never ends is reported, and animations off means a still icon.

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:symbolon_ui/cli.dart';
import 'package:symbolon_ui/signing.dart';

/// A stand-in `symbolon`: prints the stages of a signature with [gap]
/// seconds between them; after `invite` it waits [hold] seconds, ending
/// early (and saying so in told.log) when DIR/cancel-PID appears.
Future<(Directory, String)> fakeAgent({double gap = 0.05, double hold = 0, bool fail = false}) async {
  final d = await Directory.systemTemp.createTemp('fake-sign');
  final f = File('${d.path}/symbolon');
  await f.writeAsString('''#!/bin/bash
D="${d.path}"
echo "\$*" >> "\$D/args.log"
read -r PIN
SENT=0
stop() { echo "\$1" >> "\$D/told.log"; rm -f "\$D/dev/cancel-\$\$"; echo "progress cancelled 0" >&2; echo "device: signing: cancelled" >&2; exit 1; }
p() { [ -e "\$D/dev/cancel-\$\$" ] && { [ \$SENT = 1 ] && stop "told the cosigner" || stop "stopped before the request"; }; echo "progress \$1 0" >&2; [ "\$1" = invite ] && SENT=1; sleep $gap; }
for s in start pin; do p \$s; done
[ "\$PIN" = "2468" ] || { echo "device: wrong PIN" >&2; exit 1; }
for s in unlocked settled share log request relay-session mailbox invite context round-1; do p \$s; done
end=\$(( \$(date +%s%N) + ${(hold * 1e9).round()} ))
while [ \$(date +%s%N) -lt \$end ]; do
  if [ -e "\$D/dev/cancel-\$\$" ]; then echo "told the cosigner" >> "\$D/told.log"; rm -f "\$D/dev/cancel-\$\$"; echo "progress cancelled 0" >&2; echo "device: signing: cancelled" >&2; exit 1; fi
  sleep 0.05
done
${fail ? 'echo "device: signing: timed out waiting for a round" >&2; exit 1' : ''}
for s in round-2 round-3 rounds-done saved signed; do p \$s; done
echo "authenticator-data 00"
echo "signature-der 30"
''');
  await Process.run('chmod', ['+x', f.path]);
  await Directory('${d.path}/dev').create();
  return (d, f.path);
}

void main() {
  test('stage lines map to the words shown', () {
    expect(stageOf('progress start 12'), SignStage.unlocking);
    expect(stageOf('progress log 12'), SignStage.checking);
    expect(stageOf('progress invite 12'), SignStage.checking);
    expect(stageOf('progress round-3 12'), SignStage.signing);
    expect(stageOf('progress signed 12'), SignStage.done);
    expect(stageOf('progress wait 12'), isNull);
    expect(stageOf('device: wrong PIN'), isNull);
    expect(stageText(SignStage.checking), 'Checking with your devices…');
  });

  Future<void> settle(WidgetTester t, {int steps = 20}) async {
    for (var i = 0; i < steps; i++) {
      await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
      await t.pump(const Duration(milliseconds: 50));
    }
  }

  Future<List<(SignEnd, CliResult?)>> show(WidgetTester t, String bin, String dir,
      {SignTiming timing = const SignTiming(), bool still = false, String pin = '2468'}) async {
    final ends = <(SignEnd, CliResult?)>[];
    final cli = SymbolonCli(bin);
    await t.pumpWidget(MaterialApp(
      home: MediaQuery(
        data: MediaQueryData(disableAnimations: still),
        child: Scaffold(
          body: SigningPanel(
            start: () => waAssertRun(cli, dir, 'example.com', 'aa', '00' * 32, pin),
            explain: (r) => r.problem,
            handBack: (r) => r.problem.contains('wrong PIN'),
            timing: timing,
            onEnd: (e, r) => ends.add((e, r)),
          ),
        ),
      ),
    ));
    return ends;
  }

  String stageShown(WidgetTester t) => (t.widget(find.byKey(const Key('sign-stage'))) as Text).data!;

  testWidgets('shows the stages as the agent reaches them, then Done', (t) async {
    final (d, bin) = await t.runAsync(() => fakeAgent(gap: 0.1)).then((x) => x!);
    final ends = await show(t, bin, '${d.path}/dev');
    // At once, before the agent says anything.
    await t.pump();
    expect(find.byKey(const Key('sign-progress')), findsOneWidget);
    expect(find.byType(CircularProgressIndicator), findsOneWidget);
    final seen = <String>{};
    for (var i = 0; i < 200 && ends.isEmpty; i++) {
      await settle(t, steps: 1);
      if (find.byKey(const Key('sign-stage')).evaluate().isNotEmpty) seen.add(stageShown(t));
    }
    expect(ends.single.$1, SignEnd.signed);
    expect(ends.single.$2!.field('signature-der'), '30');
    expect(seen, containsAll(['Unlocking…', 'Checking with your devices…', 'Signing in…']));
    // The progress lines are not part of the error text.
    expect(ends.single.$2!.err, isNot(contains('progress')));
  });

  testWidgets('Cancel after the session began asks the agent to stop it', (t) async {
    final (d, bin) = await t.runAsync(() => fakeAgent(hold: 20)).then((x) => x!);
    final ends = await show(t, bin, '${d.path}/dev');
    for (var i = 0; i < 60 && stageShown(t) != 'Signing in…'; i++) {
      await settle(t, steps: 1);
    }
    expect(stageShown(t), 'Signing in…');
    await t.tap(find.byKey(const Key('sign-cancel')));
    await t.pump();
    expect(stageShown(t), 'Cancelling…');
    for (var i = 0; i < 60 && ends.isEmpty; i++) {
      await settle(t, steps: 1);
    }
    expect(ends.single.$1, SignEnd.cancelled);
    final told = await t.runAsync(() => File('${d.path}/told.log').readAsString());
    expect(told, contains('told the cosigner'));
    // Nothing is left behind.
    final left = await t.runAsync(() => Directory('${d.path}/dev').list().toList());
    expect(left, isEmpty);
  });

  testWidgets('Cancel before the request left the device stops it there, with nothing to tell', (t) async {
    final (d, bin) = await t.runAsync(() => fakeAgent(gap: 0.4)).then((x) => x!);
    final ends = await show(t, bin, '${d.path}/dev');
    await settle(t, steps: 2);
    expect(stageShown(t), 'Unlocking…');
    await t.tap(find.byKey(const Key('sign-cancel')));
    await t.pump();
    expect(stageShown(t), 'Cancelling…');
    for (var i = 0; i < 60 && ends.isEmpty; i++) {
      await settle(t, steps: 1);
    }
    expect(ends.single.$1, SignEnd.cancelled);
    final told = await t.runAsync(() => File('${d.path}/told.log').readAsString());
    expect(told!.trim(), 'stopped before the request');
    final left = await t.runAsync(() => Directory('${d.path}/dev').list().toList());
    expect(left, isEmpty);
  });

  testWidgets('a slow signature says why and offers Retry, which starts again', (t) async {
    final (d, bin) = await t.runAsync(() => fakeAgent(hold: 20)).then((x) => x!);
    await show(t, bin, '${d.path}/dev', timing: const SignTiming(slow: Duration(milliseconds: 600), giveUp: Duration(seconds: 30)));
    expect(find.byKey(const Key('sign-slow')), findsNothing);
    await settle(t, steps: 30);
    expect(find.byKey(const Key('sign-slow')), findsOneWidget);
    expect(find.textContaining('Waiting for your other devices or Symbolon Home'), findsOneWidget);
    await t.tap(find.byKey(const Key('sign-retry')));
    await settle(t, steps: 40);
    final runs = await t.runAsync(() => File('${d.path}/args.log').readAsLines());
    expect(runs!.length, 2);
    // The first attempt's session was stopped, not left at the cosigner.
    final told = await t.runAsync(() => File('${d.path}/told.log').readAsString());
    expect(told, contains('told the cosigner'));
    await t.tap(find.byKey(const Key('sign-cancel')));
    await settle(t, steps: 40);
  });

  testWidgets('a signature that does not end is stopped and reported', (t) async {
    final (d, bin) = await t.runAsync(() => fakeAgent(hold: 30)).then((x) => x!);
    final ends = await show(t, bin, '${d.path}/dev', timing: const SignTiming(slow: Duration(milliseconds: 300), giveUp: Duration(milliseconds: 1500)));
    await settle(t, steps: 60);
    expect(find.byKey(const Key('sign-failed')), findsOneWidget);
    expect(find.textContaining('took too long'), findsOneWidget);
    expect(find.byKey(const Key('sign-retry')), findsOneWidget);
    final told = await t.runAsync(() => File('${d.path}/told.log').readAsString());
    expect(told, contains('told the cosigner'));
    expect(ends, isEmpty);
    await t.tap(find.byKey(const Key('sign-close')));
    await t.pump();
    expect(ends.single.$1, SignEnd.failed);
  });

  testWidgets('a wrong PIN goes back to the caller at once', (t) async {
    final (d, bin) = await t.runAsync(() => fakeAgent()).then((x) => x!);
    final ends = await show(t, bin, '${d.path}/dev', pin: '1111');
    await settle(t, steps: 20);
    expect(ends.single.$1, SignEnd.failed);
    expect(ends.single.$2!.problem, 'wrong PIN');
  });

  testWidgets('with animations off the spinner is a still icon', (t) async {
    final (d, bin) = await t.runAsync(() => fakeAgent(hold: 5)).then((x) => x!);
    await show(t, bin, '${d.path}/dev', still: true);
    await t.pump();
    expect(find.byType(CircularProgressIndicator), findsNothing);
    expect(find.byIcon(Icons.hourglass_top), findsOneWidget);
    await t.tap(find.byKey(const Key('sign-cancel')));
    await settle(t, steps: 40);
  });
}
