import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:web_socket_channel/web_socket_channel.dart';

import '../bridge/api.dart' as bridge;
import '../models/kvm_session.dart';

import 'h264_decoder_service.dart';
import 'recovery.dart';
import 'relay_kvm_frame.dart';
import 'relay_trust.dart';
import 'storage_service.dart';

/// Service for managing one direct or relayed KVM session
class KvmService {
  WebSocketChannel? _wsChannel;
  String? _sessionId;
  final RelayTrust _relay;
  final StorageService _storage;

  KvmService({RelayTrust? relay, StorageService? storage})
      : _relay = relay ?? RelayTrust.instance,
        _storage = storage ?? StorageService();
  StreamSubscription<dynamic>? _subscription;

  /// Handle of the direct CIRA KVM session, or null when running in relay
  /// mode.
  BigInt? _directSessionId;

  void Function()? onDisconnected;
  http.Client? _relayClient;
  Uri? _stopUri;
  Map<String, String>? _headers;

  /// Polls the Rust-side KVM pump while a direct session is open.
  Timer? _pollTimer;

  /// Stream of rendered pictures for [KvmVideoView]. Direct sessions push
  /// RFB snapshots decoded by the Rust pump; relay sessions push RGBA frames
  /// decoded from the documented relay binary frame format.
  final _pictureController = StreamController<DecodedPicture>.broadcast();

  /// Number of desktop snapshots delivered for the current session.
  int _frameCount = 0;

  /// Stream of decoded pictures ready for rendering on either path.
  Stream<DecodedPicture> get decodedFrames => _pictureController.stream;

  /// Number of decoded frames delivered for the current session.
  int get frameCount => _frameCount;

  /// Start a KVM session directly against the device's CIRA redirection
  /// port (desktop mode; no relay involved).
  ///
  /// [username] defaults to 'admin' when null. [certFingerprint] is an
  /// optional lowercase hex SHA-256 pin enforced during the TLS handshake.
  Future<KvmSession> startDirectSession(
    String deviceId, {
    required String host,
    String? username,
    required String password,
    bool useTls = false,
    String? certFingerprint,
  }) async {
    final sessionId = await bridge.kvmOpenSession(
      host: host,
      username: username ?? 'admin',
      password: password,
      useTls: useTls,
      certFingerprint: certFingerprint,
    );

    _directSessionId = sessionId;
    _sessionId = 'direct-$deviceId';
    _frameCount = 0;

    // Poll the Rust-side KVM pump for decoded RFB snapshots and disconnects.
    // The Rust core runs the full CIRA/RFB conversation and decodes tiles
    // into RGBA frames.
    _pollTimer = Timer.periodic(const Duration(milliseconds: 30), (_) {
      final id = _directSessionId;
      if (id == null) return;
      try {
        if (bridge.kvmIsClosed(sessionId: id)) {
          _disconnected();
          return;
        }
        final frames = bridge.kvmRead(sessionId: id);
        for (final frame in frames) {
          _frameCount++;
          if (_pictureController.isClosed) continue;
          _pictureController.add(DecodedPicture(
            width: frame.width,
            height: frame.height,
            rgba: frame.rgba,
            sequence: frame.sequence.toInt(),
            keyframe: false,
          ));
        }
      } catch (_) {
        _disconnected();
      }
    });

    return KvmSession(
      sessionId: _sessionId!,
      deviceId: deviceId,
      state: KvmState.connected,
    );
  }

  /// Start a KVM session with an AMT device via relay server
  Future<KvmSession> startSession(String deviceId, String relayUrl) async {
    // Request session from relay server (TLS pins enforced for https URLs)
    final client = await _relay.clientFor(relayUrl);
    _relayClient = client;
    _stopUri = Uri.parse('$relayUrl/api/kvm/stop');
    final headers = await _storage.relayHeaders();
    _headers = headers;
    final response = await client
        .post(
          Uri.parse('$relayUrl/api/kvm/start'),
          headers: headers,
          body: jsonEncode({'deviceId': deviceId}),
        )
        .timeout(const Duration(seconds: 20));

    Failure.checkRelay(response.statusCode);

    final data = jsonDecode(response.body) as Map<String, dynamic>;
    _sessionId = data['sessionId'] as String;
    final wsUrl = data['wsUrl'] as String;

    // Connect with the short-lived, one-use ticket returned by the start
    // endpoint. The long-lived relay bearer token is never placed in a URL.
    final wsBase = Uri.parse(relayUrl).replace(scheme: 'wss');
    final wsTarget = Uri.parse(wsUrl);
    final wsUri = wsBase.replace(
      path: wsTarget.path,
      queryParameters: wsTarget.queryParameters,
    );
    _wsChannel = await _relay.connectWebSocket(wsUri);
    _frameCount = 0;

    // The relay speaks the same CIRA/RFB contract as direct KVM and sends
    // decoded RGBA snapshots as binary KVM1 frames. Malformed frames end the
    // session instead of feeding bytes to a decoder.
    _subscription = _wsChannel!.stream.listen(
      (message) {
        if (message is! List<int>) return;
        final picture = RelayKvmFrame.decode(message);
        if (picture == null) {
          _disconnected();
          return;
        }
        _frameCount++;
        if (!_pictureController.isClosed) {
          _pictureController.add(picture);
        }
      },
      onError: (Object _) => _disconnected(),
      onDone: _disconnected,
    );
    await _wsChannel!.ready.timeout(const Duration(seconds: 15));

    return KvmSession(
      sessionId: _sessionId!,
      deviceId: deviceId,
      state: KvmState.connected,
    );
  }

  /// Send input event (keyboard/mouse) to the device
  void sendInput(List<int> data) {
    final direct = _directSessionId;
    if (direct != null) {
      bridge.kvmWrite(sessionId: direct, data: data);
      return;
    }
    _wsChannel?.sink.add(data);
  }

  /// Stop polling the Rust-side KVM pump.
  void _stopPolling() {
    _pollTimer?.cancel();
    _pollTimer = null;
  }

  void _disconnected() {
    _stopPolling();
    final callback = onDisconnected;
    onDisconnected = null;
    callback?.call();
  }

  /// Also remove the relay registration if the WebSocket upgrade failed.
  Future<void> stopSession() async {
    onDisconnected = null;
    _stopPolling();
    final direct = _directSessionId;
    _directSessionId = null;
    final client = _relayClient;
    final id = _sessionId;
    final subscription = _subscription;
    final channel = _wsChannel;
    final stopUri = _stopUri;
    final headers = _headers;
    _relayClient = null;
    _sessionId = null;
    _subscription = null;
    _wsChannel = null;
    _stopUri = null;
    _headers = null;
    if (direct != null) {
      try {
        bridge.kvmClose(sessionId: direct);
      } catch (_) {
        // The Rust pump can already have removed a closed session.
      }
    }
    try {
      try {
        try {
          await subscription?.cancel().timeout(const Duration(seconds: 5));
        } finally {
          await channel?.sink.close().timeout(const Duration(seconds: 5));
        }
      } finally {
        if (client != null && id != null && stopUri != null) {
          final response = await client
              .post(stopUri,
                  headers: headers, body: jsonEncode({'sessionId': id}))
              .timeout(const Duration(seconds: 5));
          if (response.statusCode != 200) throw StateError('Relay stop failed');
        }
      }
    } finally {
      client?.close();
      if (!_pictureController.isClosed) {
        await _pictureController.close();
      }
    }
  }
}
