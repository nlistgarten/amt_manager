import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../bridge/frb_generated.dart';
import '../models/device.dart';
import '../services/amt_service.dart';
import '../services/kvm_service.dart';
import '../services/storage_service.dart';
import '../widgets/kvm_video_view.dart';
import '../widgets/power_dialog.dart';

/// Each attempt owns a fresh transport and frame subscriptions.
final kvmFactoryProvider =
    Provider<KvmConnection Function()>((ref) => _LiveKvm.new);
final kvmPowerProvider = Provider((ref) => AmtService().powerAction);

typedef DesktopBuilder = Widget Function(Size pixels, Widget image);

abstract interface class KvmConnection {
  Future<void> open(AmtDevice target, VoidCallback disconnected);
  Future<void> close();
  void send(List<int> bytes);
  Widget display(DesktopBuilder desktop);
}

abstract interface class SimulatedKvm implements KvmConnection {
  void simulatePower(PowerChoice choice);
}

class _LiveKvm implements KvmConnection {
  final _service = KvmService();

  @override
  Future<void> open(AmtDevice target, VoidCallback disconnected) async {
    _service.onDisconnected = disconnected;
    final storage = StorageService();
    await storage.init();
    if (!RustLib.instance.initialized) {
      final url = await storage.getRelayServerUrl();
      if (url == null) throw StateError('No relay configured');
      await _service.startSession(target.id, url);
      return;
    }
    final credential = await storage.getCredential(target.id);
    final password = await storage.getPassword(target.id);
    if (password == null) throw StateError('No saved credentials');
    await _service.startDirectSession(
      target.id,
      host: target.ipAddress,
      username: credential?.username,
      password: password,
      useTls: target.useTls,
      certFingerprint: await verifiedDevicePin(storage, target),
    );
  }

  @override
  Widget display(DesktopBuilder desktop) => KvmVideoView(
        key: ObjectKey(_service),
        service: _service,
        desktop: desktop,
      );

  @override
  void send(List<int> bytes) => _service.sendInput(bytes);

  @override
  Future<void> close() => _service.stopSession();
}
