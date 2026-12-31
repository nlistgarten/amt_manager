import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:amt_manager/services/h264_decoder_service.dart';
import 'package:amt_manager/widgets/kvm_video_view.dart';
import 'package:amt_manager/services/kvm_service.dart';
import 'package:amt_manager/screens/terminal_screen.dart';
import 'package:amt_manager/providers/device_provider.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:amt_manager/services/relay_trust.dart';
import 'package:amt_manager/services/storage_service.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

Uint8List relayFrame({
  int width = 2,
  int height = 1,
  int sequence = 7,
  List<int>? rgba,
}) {
  final pixels = rgba ?? const [0xe0, 0, 0, 255, 0, 0xe0, 0, 255];
  final frame = Uint8List(20 + pixels.length);
  frame.setRange(0, 4, [0x4b, 0x56, 0x4d, 0x31]);
  final header = ByteData.sublistView(frame);
  header.setUint32(4, width);
  header.setUint32(8, height);
  header.setUint64(12, sequence);
  frame.setRange(20, frame.length, pixels);
  return frame;
}

class _Devices extends DevicesNotifier {
  @override
  DevicesState build() => const DevicesState();
}

class _Storage extends Fake implements StorageService {
  @override
  Future<String?> getRelayServerUrl() async => 'https://relay.example';
  @override
  Future<Map<String, String>> relayHeaders() async =>
      {'Content-Type': 'application/json', 'X-Relay-Token': 'test'};
}

class _Sink extends Fake implements WebSocketSink {
  bool closed = false;
  int closeCalls = 0;
  final packets = <dynamic>[];

  @override
  void add(dynamic event) => packets.add(event);

  @override
  Future<void> close([int? closeCode, String? closeReason]) async {
    closeCalls++;
    closed = true;
  }
}

class _Channel extends Fake implements WebSocketChannel {
  _Channel({Future<void>? readyFuture, this.throwOnCancel = false})
      : _readyFuture = readyFuture ?? Future.value();

  final incoming = StreamController<dynamic>();
  final Future<void> _readyFuture;
  final bool throwOnCancel;
  void Function(dynamic event)? lastOnData;
  @override
  final _Sink sink = _Sink();
  @override
  Stream<dynamic> get stream => throwOnCancel
      ? _ThrowingCancelStream(onListen: (cb) => lastOnData = cb)
      : incoming.stream;
  @override
  Future<void> get ready => _readyFuture;
}

class _Relay extends Fake implements RelayTrust {
  final requests = <String>[];
  _Relay({this.protocol = 'kvm'});
  final String protocol;
  var socket = _Channel();
  bool failUpgrade = false;
  bool hangStart = false;
  bool recordOnly = false;
  Uri? lastWsUri;

  @override
  Future<http.Client> clientFor(String relayUrl) async =>
      MockClient((request) async {
        if (!recordOnly) {
          expect(request.headers['X-Relay-Token'], 'test');
        }
        requests.add(request.url.path);
        if (request.url.path == '/api/$protocol/start') {
          if (hangStart) {
            await Completer<void>().future;
          }
          if (!recordOnly) {
            expect(jsonDecode(request.body), {'deviceId': 'd1'});
          }
          return http.Response(
              jsonEncode({
                'sessionId': 's1',
                'wsUrl': '/ws/$protocol?session=s1&ticket=once',
              }),
              200);
        }
        if (!recordOnly) {
          expect(jsonDecode(request.body), {'sessionId': 's1'});
        }
        return http.Response('{}', 200);
      });

  @override
  Future<WebSocketChannel> connectWebSocket(Uri wsUri) async {
    lastWsUri = wsUri;
    if (!recordOnly) {
      expect(wsUri.toString(),
          'wss://relay.example/ws/$protocol?session=s1&ticket=once');
    }
    if (failUpgrade) throw StateError('upgrade failed');
    return socket;
  }
}

class _ThrowingCancelStream extends Stream<dynamic> {
  _ThrowingCancelStream({this.onListen});
  final void Function(void Function(dynamic event)? onData)? onListen;

  @override
  StreamSubscription<dynamic> listen(
    void Function(dynamic event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    onListen?.call(onData);
    return _ThrowingCancelSubscription();
  }
}

class _ThrowingCancelSubscription extends Fake
    implements StreamSubscription<dynamic> {
  @override
  Future<void> cancel() async => throw StateError('cancel failed');
}

void main() {
  testWidgets(
      'serial drops its listener, closes its socket and reconnects with a fresh grant',
      (tester) async {
    final relay = _Relay(protocol: 'serial')..failUpgrade = true;
    await tester.pumpWidget(ProviderScope(
        overrides: [devicesProvider.overrideWith(_Devices.new)],
        child: MaterialApp(
            home: TerminalScreen(
                deviceId: 'd1', storage: _Storage(), relay: relay))));
    Future<void> connect(String label) async {
      await tester.tap(find.text(label));
      await tester.pump(const Duration(milliseconds: 250));
      await tester.pump();
    }

    await connect('Connect');
    expect(find.textContaining('Relay unavailable'), findsOneWidget);
    expect(relay.requests.last, '/api/serial/stop');
    relay.failUpgrade = false;
    await connect('Reconnect');
    expect(find.text('Disconnect'), findsOneWidget);
    expect(relay.socket.incoming.hasListener, isTrue);
    relay.socket.incoming.addError(StateError('offline'));
    await tester.pump();
    await tester.pump();
    expect(relay.socket.incoming.hasListener, isFalse);
    expect(relay.socket.sink.closed, isTrue);
    relay.socket = _Channel();
    await connect('Reconnect');
    expect(relay.socket.incoming.hasListener, isTrue);
    await tester.pumpWidget(const SizedBox());
    await tester.pump();
    expect(relay.socket.incoming.hasListener, isFalse);
    expect(relay.socket.sink.closed, isTrue);
    expect(relay.requests, [
      for (var i = 0; i < 3; i++) ...['/api/serial/start', '/api/serial/stop']
    ]);
  });

  testWidgets('relay renders documented RGBA frames and rejects legacy bytes',
      (tester) async {
    final relay = _Relay();
    final service = KvmService(relay: relay, storage: _Storage());
    final pictures = <DecodedPicture>[];
    service.decodedFrames.listen(pictures.add);
    var disconnects = 0;
    service.onDisconnected = () => disconnects++;
    await service.startSession('d1', 'https://relay.example');
    await tester.pumpWidget(MaterialApp(
        home: KvmVideoView(service: service, desktop: (_, image) => image)));
    expect(find.text('Waiting for video…'), findsOneWidget);
    relay.socket.incoming.add(relayFrame(sequence: 42));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 33));
    await tester.pump();
    expect(service.frameCount, 1);
    expect(pictures, hasLength(1));
    expect(pictures.single.width, 2);
    expect(pictures.single.height, 1);
    expect(pictures.single.sequence, 42);
    expect(pictures.single.rgba,
        [0xe0, 0, 0, 255, 0, 0xe0, 0, 255]);
    expect(find.text('Frame 1 · 2x1 · 8 bytes'), findsOneWidget);
    // Old AMT RUD bytes are no longer a valid relay-to-client frame.
    relay.socket.incoming.add([0x81, 0, 0, 1, 0]);
    await tester.pump();
    expect(disconnects, 1);
    expect(service.frameCount, 1);
    await tester.pumpWidget(const SizedBox());
    // Stream cancellation needs the real event loop inside testWidgets.
    await tester.runAsync(service.stopSession);
    expect(relay.socket.sink.closed, isTrue);
    expect(relay.requests, ['/api/kvm/start', '/api/kvm/stop']);
  });

  test('relay input and remote close use the same session', () async {
    final relay = _Relay();
    final service = KvmService(relay: relay, storage: _Storage());
    var disconnects = 0;
    service.onDisconnected = () => disconnects++;
    await service.startSession('d1', 'https://relay.example');
    const event = [5, 1, 0, 1, 0, 2];
    service.sendInput(event);
    expect(relay.socket.sink.packets, [event]);
    relay.socket.incoming.addError(StateError('connection lost'));
    await relay.socket.incoming.close();
    expect(disconnects, 1);
    await service.stopSession();
    expect(relay.socket.sink.closed, isTrue);
    expect(relay.requests, ['/api/kvm/start', '/api/kvm/stop']);
  });

  test('a failed upgrade still releases the relay registration', () async {
    final relay = _Relay()..failUpgrade = true;
    final service = KvmService(relay: relay, storage: _Storage());
    await expectLater(
        service.startSession('d1', 'https://relay.example'), throwsStateError);
    await service.stopSession();
    expect(relay.requests, ['/api/kvm/start', '/api/kvm/stop']);
  });

  test('normalizes uppercase HTTPS scheme to wss', () async {
    final relay = _Relay();
    final service = KvmService(relay: relay, storage: _Storage());
    await service.startSession('d1', 'HTTPS://relay.example');
    expect(relay.lastWsUri?.scheme, 'wss');
    await service.stopSession();
  });

  test('stopSession is idempotent and safe before startSession', () async {
    final fresh = KvmService(relay: _Relay(), storage: _Storage());
    await fresh.stopSession();
    await fresh.stopSession();

    final relay = _Relay();
    final service = KvmService(relay: relay, storage: _Storage());
    await service.startSession('d1', 'https://relay.example');
    await service.stopSession();
    await service.stopSession();
    expect(relay.socket.sink.closeCalls, 1);
    expect(relay.requests, ['/api/kvm/start', '/api/kvm/stop']);
  });

  test('stopSession closes WebSocket sink and stops relay when cancel throws',
      () async {
    final relay = _Relay();
    final throwingChannel = _Channel(throwOnCancel: true);
    relay.socket = throwingChannel;
    final service = KvmService(relay: relay, storage: _Storage());
    await service.startSession('d1', 'https://relay.example');
    await expectLater(service.stopSession(), throwsStateError);
    expect(throwingChannel.sink.closed, isTrue);
    expect(relay.requests, ['/api/kvm/start', '/api/kvm/stop']);
    // A late frame after the picture stream was closed must not throw.
    throwingChannel.lastOnData?.call(relayFrame());
  });

  testWidgets('startSession times out hanging start POST after 20s',
      (tester) async {
    final relay = _Relay()
      ..hangStart = true
      ..recordOnly = true;
    final service = KvmService(relay: relay, storage: _Storage());
    Object? caught;
    var done = false;
    final future = service.startSession('d1', 'https://relay.example').then<void>(
      (_) => done = true,
      onError: (Object e) {
        caught = e;
        done = true;
      },
    );
    await tester.pump();
    await tester.pump(const Duration(seconds: 21));
    await tester.pump();
    expect(done, isTrue);
    await future;
    expect(caught, isA<TimeoutException>());
    await service.stopSession();
  });

  testWidgets('startSession times out hanging WebSocket ready after 15s',
      (tester) async {
    final relay = _Relay()..recordOnly = true;
    relay.socket = _Channel(readyFuture: Completer<void>().future);
    final service = KvmService(relay: relay, storage: _Storage());
    Object? caught;
    var done = false;
    final future =
        service.startSession('d1', 'https://relay.example').then<void>(
      (_) => done = true,
      onError: (Object e) {
        caught = e;
        done = true;
      },
    );
    await tester.pump();
    await tester.pump(const Duration(seconds: 16));
    await tester.pump();
    expect(done, isTrue);
    await future;
    expect(caught, isA<TimeoutException>());
    await tester.runAsync(() => service.stopSession());
    expect(relay.socket.sink.closed, isTrue);
    expect(relay.requests, ['/api/kvm/start', '/api/kvm/stop']);
  });
}
