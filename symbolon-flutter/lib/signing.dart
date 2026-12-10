// A threshold signature as the person sees it (SPEC 10.4.1): where it is,
// in plain words, from the agent's own progress lines, never a timer; a
// Cancel that stops the session at the cosigner too; after a while, why it
// may be slow, with Retry; at the end a clear failure. The same panel serves
// a passkey sign-in on Android and on Linux, and every other wait on a
// threshold signature.
//
// Under the duress PIN the agent passes the same stages in the same order
// (SPEC 14.2 item 3), and nothing here knows which PIN was given, so the
// panel looks and times the same either way.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/semantics.dart';
import 'package:material_ui/material_ui.dart';

import 'cli.dart';

/// Where a signature is, as the person is told it.
enum SignStage { unlocking, checking, signing, done, cancelling }

/// The stage an agent progress line (`progress NAME MS`) moves to, or null
/// for a line that is not one or that does not move it on.
SignStage? stageOf(String line) {
  if (!line.startsWith('progress ')) return null;
  final parts = line.split(' ');
  if (parts.length < 2) return null;
  final name = parts[1];
  switch (name) {
    case 'start':
    case 'pin':
      return SignStage.unlocking;
    case 'unlocked':
    case 'settled':
    case 'share':
    case 'log':
    case 'request':
    case 'relay-session':
    case 'mailbox':
    case 'invite':
      return SignStage.checking;
    case 'context':
    case 'rounds-done':
    case 'saved':
      return SignStage.signing;
    case 'signed':
      return SignStage.done;
  }
  if (name.startsWith('round-')) return SignStage.signing;
  return null;
}

/// The words for [s].
String stageText(SignStage s) => switch (s) {
      SignStage.unlocking => 'Unlocking…',
      SignStage.checking => 'Checking with your devices…',
      SignStage.signing => 'Signing in…',
      SignStage.done => 'Done',
      SignStage.cancelling => 'Cancelling…',
    };


/// One run of the agent that signs, with its progress as it comes and a
/// cancel that ends the signing session for every party (SPEC 10.4.1).
class SignRun {
  final Process _p;
  final String _dir;
  final _stages = StreamController<SignStage>.broadcast();
  final StringBuffer _out = StringBuffer(), _err = StringBuffer();
  bool _cancelled = false;
  late final Future<CliResult> result;

  SignRun._(this._p, this._dir, List<String> input, Duration timeout) {
    final o = _p.stdout.transform(utf8.decoder).transform(const LineSplitter()).listen(_out.writeln).asFuture<void>();
    final e = _p.stderr.transform(utf8.decoder).transform(const LineSplitter()).listen((l) {
      final s = stageOf(l);
      if (l.startsWith('progress ')) {
        if (s != null && !_cancelled) _stages.add(s);
        return;
      }
      _err.writeln(l);
    }).asFuture<void>();
    result = () async {
      try {
        for (final l in input) {
          _p.stdin.writeln(l);
        }
        await _p.stdin.close();
      } on IOException {
        // The agent stopped first; its exit code says why.
      }
      final code = await _p.exitCode.timeout(timeout, onTimeout: () async {
        await cancel();
        return 124;
      });
      const grace = Duration(seconds: 2);
      await o.timeout(grace, onTimeout: () {});
      await e.timeout(grace, onTimeout: () {});
      await _stages.close();
      return CliResult(_cancelled && code != 0 ? 130 : code, _out.toString(), _err.toString());
    }();
  }

  /// Starts the agent with [args]; [input] (the PIN) goes to its standard
  /// input. [dir] is the device directory, where a cancel is asked for.
  static Future<SignRun?> start(SymbolonCli cli, String dir, List<String> args, List<String> input,
      {Duration timeout = const Duration(minutes: 3)}) async {
    try {
      final p = await Process.start(cli.binary, args, environment: cli.env);
      return SignRun._(p, dir, input, timeout);
    } on ProcessException {
      return null;
    }
  }

  Stream<SignStage> get stages => _stages.stream;

  bool get cancelled => _cancelled;

  /// Stops the signing: the agent is asked to stop (DIR/cancel-PID, SPEC
  /// 10.4.1). Before its request leaves the device it ends there, with
  /// nothing sent; after, it tells the cosigner the session is over and
  /// exits within about a second. It is ended only if it has not exited
  /// after [grace]: ended without telling, after its request went out, it
  /// would leave the cosigner waiting out the session's round time, and
  /// the next sign-in with it.
  Future<void> cancel({Duration grace = const Duration(seconds: 6)}) async {
    if (_cancelled) return;
    _cancelled = true;
    if (!_stages.isClosed) _stages.add(SignStage.cancelling);
    final f = File('$_dir/cancel-${_p.pid}');
    try {
      await f.writeAsString('');
    } on FileSystemException {
      _p.kill();
      return;
    }
    await _p.exitCode.timeout(grace, onTimeout: () {
      _p.kill();
      return 124;
    });
    try {
      if (await f.exists()) await f.delete();
    } on FileSystemException {
      // The agent removed it.
    }
  }
}

/// What the panel shows, and when (SPEC 10.4.1).
class SignTiming {
  /// After this the panel says why it may be taking long, with Retry.
  final Duration slow;

  /// After this the signing is stopped and reported as failed.
  final Duration giveUp;
  const SignTiming({this.slow = const Duration(seconds: 10), this.giveUp = const Duration(seconds: 60)});
}

/// How a signing ended, for the caller.
enum SignEnd { signed, failed, cancelled }

/// The progress of one signature, in the place the person acted: a
/// spinner (a still icon when animations are off), the stage in words, and
/// Cancel; after [SignTiming.slow] the likely cause with Retry and Cancel;
/// after [SignTiming.giveUp], or on a failure, what went wrong and what to
/// try, with Retry and Close. Every change of stage is announced to screen
/// readers.
class SigningPanel extends StatefulWidget {
  /// Starts one attempt; called again on Retry.
  final Future<SignRun?> Function() start;

  /// Called once with the result of the attempt that ended the panel.
  final void Function(SignEnd end, CliResult? r) onEnd;

  /// What the failure message says to try, beside the agent's reason.
  final String Function(CliResult r) explain;
  final SignTiming timing;

  /// Failures the caller shows itself (a wrong PIN goes back to the PIN
  /// field): the panel ends at once with them instead of offering Retry.
  final bool Function(CliResult r)? handBack;
  const SigningPanel({super.key, required this.start, required this.onEnd, required this.explain, this.timing = const SignTiming(), this.handBack});

  @override
  State<SigningPanel> createState() => _SigningPanelState();
}

class _SigningPanelState extends State<SigningPanel> {
  SignRun? run;
  SignStage stage = SignStage.unlocking;
  bool slow = false;
  String? failure;
  Timer? slowTimer, giveUpTimer;
  StreamSubscription<SignStage>? sub;
  int attempt = 0;

  @override
  void initState() {
    super.initState();
    _begin();
  }

  @override
  void dispose() {
    slowTimer?.cancel();
    giveUpTimer?.cancel();
    sub?.cancel();
    super.dispose();
  }

  void _announce(String text) {
    if (!mounted) return;
    SemanticsService.sendAnnouncement(View.of(context), text, Directionality.of(context));
  }

  Future<void> _begin() async {
    final mine = ++attempt;
    setState(() {
      stage = SignStage.unlocking;
      slow = false;
      failure = null;
    });
    slowTimer?.cancel();
    giveUpTimer?.cancel();
    slowTimer = Timer(widget.timing.slow, () {
      if (!mounted || mine != attempt || failure != null) return;
      setState(() => slow = true);
      _announce(_slowText);
    });
    gaveUp = false;
    giveUpTimer = Timer(widget.timing.giveUp, () {
      if (!mounted || mine != attempt) return;
      gaveUp = true;
      // The result below reports it, once the session is over everywhere.
      run?.cancel();
    });
    final r = await widget.start();
    if (!mounted || mine != attempt || gaveUp) {
      await r?.cancel();
      if (mounted && mine == attempt) _fail(_tooLong);
      return;
    }
    if (r == null) {
      _fail('Symbolon could not start its agent on this device.');
      return;
    }
    run = r;
    sub = r.stages.listen((s) {
      if (!mounted || mine != attempt) return;
      if (s == stage) return;
      setState(() => stage = s);
      _announce(stageText(s));
    });
    final res = await r.result;
    if (!mounted || mine != attempt) return;
    slowTimer?.cancel();
    giveUpTimer?.cancel();
    if (gaveUp) {
      _fail(_tooLong);
      return;
    }
    // A cancel by the person ended the panel already (_cancel).
    if (r.cancelled) return;
    if (res.ok) {
      setState(() => stage = SignStage.done);
      _announce(stageText(SignStage.done));
      widget.onEnd(SignEnd.signed, res);
      return;
    }
    if (widget.handBack?.call(res) ?? false) {
      widget.onEnd(SignEnd.failed, res);
      return;
    }
    _fail(widget.explain(res), res);
  }

  CliResult? failed;
  bool gaveUp = false;

  static const _tooLong = 'It took too long: your other devices or Symbolon Home did not answer. '
      'Check that Symbolon Home is on and that this device is online, then try again.';

  void _fail(String why, [CliResult? r]) {
    slowTimer?.cancel();
    giveUpTimer?.cancel();
    setState(() {
      failure = why;
      failed = r;
    });
    _announce('Sign-in failed. $why');
  }

  Future<void> _cancel() async {
    final r = run;
    attempt++;
    slowTimer?.cancel();
    giveUpTimer?.cancel();
    setState(() => stage = SignStage.cancelling);
    _announce(stageText(SignStage.cancelling));
    await r?.cancel();
    widget.onEnd(SignEnd.cancelled, null);
  }

  Future<void> _retry() async {
    final r = run;
    if (r != null && failure == null) {
      setState(() => stage = SignStage.cancelling);
      attempt++;
      await r.cancel();
    }
    if (!mounted) return;
    await _begin();
  }

  static const _slowText = 'This is taking longer than usual. Waiting for your other devices or Symbolon Home.';

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final scheme = Theme.of(context).colorScheme;
    final still = MediaQuery.of(context).disableAnimations;
    if (failure != null) {
      return Column(key: const Key('sign-failed'), mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(children: [
          Icon(Icons.error_outline, color: scheme.error),
          const SizedBox(width: 12),
          Expanded(child: Text('Sign-in failed', style: t.titleMedium?.copyWith(color: scheme.error))),
        ]),
        const SizedBox(height: 8),
        Text(failure!, key: const Key('sign-failure')),
        const SizedBox(height: 16),
        FilledButton(key: const Key('sign-retry'), onPressed: _retry, child: const Text('Try again')),
        TextButton(key: const Key('sign-close'), onPressed: () => widget.onEnd(SignEnd.failed, failed), child: const Text('Close')),
      ]);
    }
    final busy = stage != SignStage.done;
    return Column(key: const Key('sign-progress'), mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Row(children: [
        SizedBox(
          width: 28,
          height: 28,
          child: !busy
              ? Icon(Icons.check_circle, color: scheme.primary)
              : still
                  ? Icon(Icons.hourglass_top, color: scheme.primary)
                  : const CircularProgressIndicator(strokeWidth: 3),
        ),
        const SizedBox(width: 16),
        Expanded(
          child: Semantics(
            liveRegion: true,
            child: Text(stageText(stage), key: const Key('sign-stage'), style: t.titleMedium),
          ),
        ),
      ]),
      if (slow && busy && stage != SignStage.cancelling) ...[
        const SizedBox(height: 12),
        Text(_slowText, key: const Key('sign-slow'), style: t.bodyMedium),
        const SizedBox(height: 12),
        FilledButton.tonal(key: const Key('sign-retry'), onPressed: _retry, child: const Text('Retry')),
      ],
      const SizedBox(height: 8),
      TextButton(
        key: const Key('sign-cancel'),
        onPressed: busy && stage != SignStage.cancelling ? _cancel : null,
        child: const Text('Cancel'),
      ),
    ]);
  }
}

/// A WebAuthn assertion (`device webauthn assert`) as a [SignRun].
/// [pq] asks for the post-quantum proof beside the signature (SPEC 6.3.8).
Future<SignRun?> waAssertRun(SymbolonCli cli, String dir, String rp, String cid, String clientDataHash, String pin, {bool uv = true, bool pq = false}) =>
    SignRun.start(cli, dir, ['device', 'webauthn', 'assert', dir, rp, cid, clientDataHash, if (uv) '--uv', if (pq) '--pq'], [pin]);

/// Shows [SigningPanel] in a sheet that cannot be dismissed by a tap
/// outside it (only its Cancel ends it), and returns how it ended.
Future<(SignEnd, CliResult?)> showSigning(BuildContext context, String title, Future<SignRun?> Function() start,
    {required String Function(CliResult r) explain, bool Function(CliResult r)? handBack, SignTiming timing = const SignTiming()}) async {
  final done = Completer<(SignEnd, CliResult?)>();
  final nav = Navigator.of(context);
  // As tall as its content needs, up to the screen, and scrolling past
  // that (large text, a long failure on a small screen).
  showModalBottomSheet<void>(
    context: context,
    isDismissible: false,
    enableDrag: false,
    isScrollControlled: true,
    builder: (ctx) => PopScope(
      canPop: false,
      child: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(24, 24, 24, 24),
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(title, style: Theme.of(ctx).textTheme.titleLarge),
            const SizedBox(height: 16),
            SigningPanel(
              start: start,
              explain: explain,
              handBack: handBack,
              timing: timing,
              onEnd: (e, r) {
                if (done.isCompleted) return;
                nav.pop();
                done.complete((e, r));
              },
            ),
          ]),
        ),
      ),
    ),
  );
  return done.future;
}
