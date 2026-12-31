import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../models/device.dart';
import '../providers/device_provider.dart';
import '../providers/kvm_provider.dart';
import '../services/amt_service.dart';
import '../services/recovery.dart';
import '../utils/theme.dart';
import '../widgets/certificate_dialog.dart';
import '../widgets/flow_text.dart';
import '../widgets/kvm_input.dart';
import '../widgets/power_dialog.dart';

class KvmScreen extends ConsumerStatefulWidget {
  final AmtDevice device;
  const KvmScreen({super.key, required this.device});

  @override
  ConsumerState<KvmScreen> createState() => _KvmScreenState();
}

class _KvmScreenState extends ConsumerState<KvmScreen>
    with WidgetsBindingObserver {
  final _focus = FocusNode();
  KvmConnection? _connection;
  late final _input = KvmInput(_send);
  bool _busy = false, _fullscreen = false, _powerPending = false;
  bool _leaving = false, _hasVideo = false;
  String? _failure;
  CertificatePinRequiredException? _review;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed && _connection != null) {
      setState(_input.reset);
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _leave();
    _focus.dispose();
    super.dispose();
  }

  void _leave() {
    if (_leaving) return;
    _leaving = true;
    _input.reset();
    final current = _connection;
    _connection = null;
    if (current != null && !_busy) unawaited(_close(current));
  }

  Future<bool> _close(KvmConnection connection) async {
    try {
      await connection.close();
      return true;
    } catch (_) {
      return false;
    }
  }

  void _send(List<int> bytes) {
    final connection = _connection;
    if (connection == null) return;
    try {
      connection.send(bytes);
    } catch (_) {
      scheduleMicrotask(() => _lost(connection));
    }
  }

  void _lost(KvmConnection connection) {
    if (_leaving || _connection != connection) return;
    if (_busy) {
      _failure = 'Connection lost';
      return;
    }
    unawaited(_switch(connect: false, failure: 'Connection lost'));
  }

  Future<void> _switch({required bool connect, String? failure}) async {
    if (_busy || _leaving) return;
    final old = _connection;
    setState(() {
      _busy = true;
      _hasVideo = false;
      _input.reset();
      _connection = null;
      _fullscreen = false;
      _failure = failure;
      _review = null;
    });
    if (old != null && !await _close(old)) {
      _failure = 'Couldn’t confirm that the KVM session ended.';
      connect = false;
    }
    if (_leaving) return;
    if (connect) {
      final next = ref.read(kvmFactoryProvider)();
      setState(() => _connection = next);
      var closeWhenReady = false;
      try {
        final opening = next.open(widget.device, () => _lost(next));
        await opening.timeout(const Duration(seconds: 30), onTimeout: () {
          // Native opens cannot be cancelled. Release a late handle once.
          closeWhenReady = true;
          _connection = null;
          unawaited(
              opening.catchError((Object _) {}).then((_) => _close(next)));
          throw Failure.timeout;
        });
      } catch (e) {
        if (e is CertificatePinRequiredException) _review = e;
        _failure = Failure.from(e).message;
      }
      if (_leaving || _failure != null) {
        _connection = null;
        if (!closeWhenReady) await _close(next);
      }
    }
    if (!_leaving) {
      setState(() => _busy = false);
      if (_connection != null) _focus.requestFocus();
    }
  }

  Widget _display(KvmConnection session) => session.display((pixels, image) {
        // Keep input disabled until a frame is visible.
        if (!_hasVideo) {
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (!_leaving && session == _connection && !_hasVideo) {
              setState(() => _hasVideo = true);
            }
          });
        }
        return _input.desktop(pixels, image);
      });

  Future<void> _power() async {
    final current = _connection;
    if (current == null || _powerPending || _busy) return;
    final demo = ref.read(demoModeProvider);
    setState(() {
      _powerPending = true;
      _input.releaseKeys();
      _input.releaseMouse();
    });
    try {
      final choice =
          await confirmPower(context, widget.device, demo: demo, inKvm: true);
      if (!mounted ||
          _leaving ||
          choice == null ||
          current != _connection ||
          _busy) {
        return;
      }
      if (demo) {
        if (current is SimulatedKvm) {
          setState(_input.reset);
          current.simulatePower(choice);
        }
        return;
      }
      final result = await sendPower(
          context,
          widget.device,
          choice,
          ref.read(kvmPowerProvider),
          () => !_leaving && current == _connection && !_busy);
      if (!_leaving) _message(result);
    } finally {
      if (!_leaving) {
        setState(() => _powerPending = false);
        if (current == _connection) _focus.requestFocus();
      }
    }
  }

  void _message(String text) =>
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

  void _expand(bool value) {
    setState(() {
      _input.releaseMouse();
      _fullscreen = value;
    });
    _focus.requestFocus();
  }

  KeyEventResult _handleKey(FocusNode node, KeyEvent event) {
    if (_busy || _powerPending || _connection == null) {
      return KeyEventResult.ignored;
    }
    if (_fullscreen && event.logicalKey == LogicalKeyboardKey.escape) {
      if (event is KeyDownEvent) _expand(false);
      return KeyEventResult.handled;
    }
    return _input.handleKey(event);
  }

  @override
  Widget build(BuildContext context) {
    final demo = ref.watch(demoModeProvider);
    final connected = _connection != null && !_busy;
    final mode = !_input.keyboard && !_input.mouse
        ? 'View only'
        : _input.keyboard && _input.mouse
            ? 'Keyboard + mouse'
            : _input.keyboard
                ? 'Keyboard'
                : 'Mouse';
    return PopScope(
      canPop: !_fullscreen,
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) {
          _leave();
        } else if (_fullscreen) {
          _expand(false);
        }
      },
      child: Scaffold(
        backgroundColor: const Color(0xff080f1d),
        appBar: _fullscreen
            ? null
            : AppBar(
                toolbarHeight: MediaQuery.textScalerOf(context)
                    .scale(44)
                    .clamp(64.0, 132.0),
                title: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(widget.device.name, overflow: TextOverflow.ellipsis),
                      Text(demo ? 'Offline demo' : widget.device.ipAddress,
                          overflow: TextOverflow.ellipsis,
                          style: Theme.of(context)
                              .textTheme
                              .bodySmall!
                              .copyWith(color: AppTheme.ice)),
                    ]),
                actions: [
                  if (connected &&
                      MediaQuery.textScalerOf(context).scale(14) < 22)
                    Padding(
                        padding: const EdgeInsets.only(right: 16),
                        child: Row(mainAxisSize: MainAxisSize.min, children: [
                          Icon(
                              !_input.keyboard && !_input.mouse
                                  ? Icons.visibility_outlined
                                  : Icons.input_rounded,
                              size: 18,
                              color: AppTheme.mint),
                          const SizedBox(width: 8),
                          Text(mode,
                              style: Theme.of(context)
                                  .textTheme
                                  .labelMedium!
                                  .copyWith(color: Colors.white)),
                        ])),
                ],
              ),
        body: Column(children: [
          Expanded(
              child: Focus(
            focusNode: _focus,
            onFocusChange: (focused) {
              if (!focused) _input.releaseKeys();
            },
            onKeyEvent: _handleKey,
            child: Stack(fit: StackFit.expand, children: [
              if (_connection != null)
                Listener(
                    onPointerDown: (_) => _focus.requestFocus(),
                    child: _display(_connection!))
              else if (!_busy)
                _startScreen(demo),
              if (_busy)
                const ColoredBox(
                    color: Color(0xff080f1d),
                    child: Center(
                        child: CircularProgressIndicator(
                            semanticsLabel: 'Updating KVM session'))),
              if (_fullscreen)
                Positioned(
                    top: 8,
                    right: 8,
                    child: SafeArea(
                        child: IconButton.filled(
                            style: IconButton.styleFrom(
                                backgroundColor: Colors.black87,
                                foregroundColor: Colors.white),
                            tooltip: 'Exit fullscreen',
                            onPressed: () => _expand(false),
                            icon: const Icon(Icons.fullscreen_exit_rounded)))),
            ]),
          )),
          if (connected && !_fullscreen) _toolbar(),
        ]),
      ),
    );
  }

  Widget _startScreen(bool demo) => Center(
          child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          Icon(
              _failure == null
                  ? Icons.desktop_windows_outlined
                  : Icons.link_off,
              size: 44,
              color: const Color(0xff95bcff)),
          const SizedBox(height: 16),
          Text(_failure ?? (demo ? 'Offline console' : 'Remote desktop'),
              textAlign: TextAlign.center,
              style: const TextStyle(
                  fontWeight: FontWeight.w600,
                  fontSize: 22,
                  color: Colors.white)),
          const SizedBox(height: 6),
          Text(
              switch (_failure) {
                'Connection lost' =>
                  'If the machine restarted, wait for it to come back online.',
                null => demo
                    ? 'Try the controls on a simulated display.'
                    : 'Sessions start in view-only mode.',
                _ => 'Check the device, credentials and connection settings.',
              },
              textAlign: TextAlign.center,
              style: const TextStyle(color: Color(0xffb8c8df))),
          if (_review case final review?)
            TextButton(
                style: TextButton.styleFrom(
                    foregroundColor: const Color(0xff95bcff)),
                onPressed: () => showCertificateDialog(context,
                    device: review.device,
                    observedFingerprint: review.observedFingerprint),
                child: const Text('Review certificate')),
          const SizedBox(height: 24),
          FilledButton.icon(
              onPressed: () => _switch(connect: true),
              icon: Icon(_failure == null ? Icons.play_arrow : Icons.refresh),
              label: Text(
                  (_failure == null ? FlowText.start : FlowText.retryKvm)
                      .of(context))),
        ]),
      ));

  Widget _toolbar() => Material(
      color: AppTheme.navy,
      child: SafeArea(
          top: false,
          child: LayoutBuilder(builder: (context, constraints) {
            final compact = constraints.maxWidth < 740 ||
                MediaQuery.textScalerOf(context).scale(14) > 17;
            Widget action(IconData icon, String label, VoidCallback? tap,
                {bool? selected, bool danger = false}) {
              final color = danger
                  ? const Color(0xFFFFAFAE)
                  : selected == true
                      ? AppTheme.navy
                      : Colors.white;
              final fill = selected == true ? AppTheme.mint : null;
              final shape = RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(10));
              return Semantics(
                  toggled: selected,
                  child: compact
                      ? IconButton(
                          tooltip: label,
                          icon: Icon(icon),
                          onPressed: tap,
                          style: IconButton.styleFrom(
                              minimumSize: const Size(48, 48),
                              shape: shape,
                              disabledForegroundColor: const Color(0xFF94A8C2),
                              foregroundColor: color,
                              backgroundColor: fill))
                      : TextButton.icon(
                          onPressed: tap,
                          icon: Icon(icon, size: 19),
                          label: Text(label),
                          style: TextButton.styleFrom(
                              minimumSize: const Size(48, 48),
                              shape: shape,
                              disabledForegroundColor: const Color(0xFF94A8C2),
                              foregroundColor: color,
                              backgroundColor: fill)));
            }

            return Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: Center(
                    child: Wrap(
                        alignment: WrapAlignment.center,
                        spacing: compact ? 2 : 6,
                        children: [
                      action(
                          Icons.keyboard_outlined,
                          'Keyboard',
                          !_hasVideo
                              ? null
                              : () {
                                  setState(() {
                                    _input.keyboard = !_input.keyboard;
                                    if (!_input.keyboard) _input.releaseKeys();
                                  });
                                  _focus.requestFocus();
                                },
                          selected: _input.keyboard),
                      action(
                          Icons.mouse_outlined,
                          'Mouse',
                          !_hasVideo
                              ? null
                              : () {
                                  setState(() {
                                    _input.mouse = !_input.mouse;
                                    if (!_input.mouse) _input.releaseMouse();
                                  });
                                  _focus.requestFocus();
                                },
                          selected: _input.mouse),
                      action(Icons.fullscreen_rounded, 'Fullscreen',
                          () => _expand(true)),
                      action(Icons.power_settings_new, 'Power',
                          _powerPending ? null : _power),
                      action(Icons.refresh_rounded, 'Reconnect',
                          _powerPending ? null : () => _switch(connect: true)),
                      action(Icons.stop_circle_outlined, 'Stop',
                          () => _switch(connect: false),
                          danger: true),
                    ])));
          })));
}
