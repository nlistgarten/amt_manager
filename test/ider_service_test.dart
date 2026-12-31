import 'dart:async';
import 'dart:convert';

import 'package:amt_manager/bridge/api.dart';
import 'package:amt_manager/bridge/frb_generated.dart';
import 'package:amt_manager/models/credential.dart';
import 'package:amt_manager/models/device.dart';
import 'package:amt_manager/services/amt_service.dart';
import 'package:amt_manager/services/recovery.dart';
import 'package:amt_manager/services/relay_trust.dart';
import 'package:amt_manager/services/storage_service.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

class _Store extends Fake implements StorageService {
  String? relayUrl = 'https://relay.example';
  String? password = 'stored-secret';
  AmtCredential? credential;
  int relayUrlReads = 0;

  @override
  Future<String?> getRelayServerUrl() async {
    relayUrlReads++;
    return relayUrl;
  }

  @override
  Future<Map<String, String>> relayHeaders() async => {
    'Content-Type': 'application/json',
    'X-Relay-Token': 'test',
  };

  @override
  Future<String?> getPassword(String deviceId) async => password;

  @override
  Future<AmtCredential?> getCredential(String deviceId) async => credential;
}

class _Client extends MockClient {
  _Client(super.handler, this.closed);

  final void Function() closed;

  @override
  void close() {
    closed();
    super.close();
  }
}

class _Trust extends Fake implements RelayTrust {
  final requests = <http.Request>[];
  int status = 200;
  int closed = 0;
  String? errorMessage;
  bool stall = false;

  @override
  Future<http.Client> clientFor(String relayUrl) async {
    expect(relayUrl, 'https://relay.example');
    return _Client((request) async {
      requests.add(request);
      if (stall) return Completer<http.Response>().future;
      if (request.url.path == '/api/ider/start') {
        if (status != 200) return http.Response('failure', status);
        if (errorMessage != null) {
          return http.Response(
            jsonEncode({'status': 'error', 'message': errorMessage}),
            200,
          );
        }
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({
            'status': 'Attached',
            'sessionId': 'relay-session',
            'deviceId': body['deviceId'],
            'isoPath': body['isoPath'],
          }),
          200,
        );
      }
      if (request.url.path == '/api/ider/stop') {
        if (status != 200) return http.Response('failure', status);
        if (errorMessage != null) {
          return http.Response(
            jsonEncode({'status': 'error', 'message': errorMessage}),
            200,
          );
        }
        return http.Response('{"status":"Detached"}', 200);
      }
      return http.Response('not found', 404);
    }, () => closed++);
  }
}

class _Backend implements IderBackend {
  @override
  final bool available = true;
  Object? startError;
  Object? endError;
  final starts = <Map<String, Object?>>[];
  final ends = <Map<String, Object?>>[];

  @override
  Future<IderSession> start({
    required String deviceId,
    required String host,
    required int port,
    required String username,
    required String password,
    required bool useTls,
    String? certificatePin,
    required String isoPath,
  }) async {
    final error = startError;
    if (error != null) throw error;
    starts.add({
      'deviceId': deviceId,
      'host': host,
      'port': port,
      'username': username,
      'password': password,
      'useTls': useTls,
      'certificatePin': certificatePin,
      'isoPath': isoPath,
    });
    return IderSession(
      sessionId: 'native-session',
      deviceId: deviceId,
      isoPath: isoPath,
      status: 'Attached',
    );
  }

  @override
  Future<void> end({
    required String host,
    required int port,
    required String username,
    required String password,
    required bool useTls,
    String? certificatePin,
    required String sessionId,
  }) async {
    final error = endError;
    if (error != null) throw error;
    ends.add({
      'host': host,
      'port': port,
      'username': username,
      'password': password,
      'useTls': useTls,
      'certificatePin': certificatePin,
      'sessionId': sessionId,
    });
  }
}

void main() {
  final device = AmtDevice(
    id: 'desktop-local-id',
    name: 'Lab',
    ipAddress: '192.0.2.10',
    useTls: false,
    lastSeen: DateTime.utc(2026),
  );
  final now = DateTime.utc(2026);
  late _Store store;
  late _Trust trust;

  setUp(() {
    store = _Store();
    trust = _Trust();
    store.credential = AmtCredential(
      deviceId: device.id,
      username: 'operator',
      passwordEncrypted: 'unused',
      createdAt: now,
      updatedAt: now,
    );
  });

  tearDown(() => expect(trust.closed, trust.requests.length));

  test('native attach wins when the Rust core is available and relay is configured', () async {
    final backend = _Backend();
    final service = IderService(
      storage: store,
      relayTrust: trust,
      backend: backend,
    );

    final session = await service.attachIso(
      device,
      'https://images.example/boot.iso',
    );

    expect(backend.starts, [
      {
        'deviceId': device.id,
        'host': device.ipAddress,
        'port': device.httpPort,
        'username': 'operator',
        'password': 'stored-secret',
        'useTls': false,
        'certificatePin': null,
        'isoPath': 'https://images.example/boot.iso',
      },
    ]);
    expect(session.sessionId, 'native-session');
    expect(session.deviceId, device.id);
    expect(session.isoPath, 'https://images.example/boot.iso');
    expect(store.relayUrlReads, 0);
    expect(trust.requests, isEmpty);
  });

  test('native detach wins when the Rust core is available and relay is configured', () async {
    final backend = _Backend();
    final service = IderService(
      storage: store,
      relayTrust: trust,
      backend: backend,
    );

    await service.detachIso(device, 'native-session-id');

    expect(backend.ends, [
      {
        'host': device.ipAddress,
        'port': device.httpPort,
        'username': 'operator',
        'password': 'stored-secret',
        'useTls': false,
        'certificatePin': null,
        'sessionId': 'native-session-id',
      },
    ]);
    expect(backend.starts, isEmpty);
    expect(store.relayUrlReads, 0);
    expect(trust.requests, isEmpty);
  });

  test(
    'relay handles attach and detach when the native core is unavailable',
    () async {
      expect(RustLib.instance.initialized, isFalse);
      final service = IderService(storage: store, relayTrust: trust);

      final session = await service.attachIso(
        device,
        'https://images.example/boot.iso',
      );

      expect(session.sessionId, 'relay-session');
      expect(session.deviceId, device.id);
      expect(session.isoPath, 'https://images.example/boot.iso');
      expect(session.status, 'Attached');
      expect(trust.requests.single.url.path, '/api/ider/start');
      expect(trust.requests.single.headers['X-Relay-Token'], 'test');
      expect(jsonDecode(trust.requests.single.body), {
        'deviceId': device.id,
        'isoPath': 'https://images.example/boot.iso',
      });

      await service.detachIso(device, 'relay-session');

      expect(trust.requests, hasLength(2));
      expect(trust.requests.last.url.path, '/api/ider/stop');
      expect(trust.requests.last.url.queryParameters, {'deviceId': device.id});
      expect(trust.requests.last.headers['X-Relay-Token'], 'test');
      expect(jsonDecode(trust.requests.last.body), {
        'sessionId': 'relay-session',
      });
      expect(store.relayUrlReads, 2);
    },
  );

  test('native failures do not fall back to the configured relay', () async {
    final backend = _Backend()..startError = StateError('attach failed');
    final service = IderService(
      storage: store,
      relayTrust: trust,
      backend: backend,
    );

    await expectLater(
      service.attachIso(device, 'https://images.example/boot.iso'),
      throwsA(isA<StateError>()),
    );
    expect(backend.starts, isEmpty);
    expect(store.relayUrlReads, 0);
    expect(trust.requests, isEmpty);

    backend.endError = StateError('detach failed');
    await expectLater(
      service.detachIso(device, 'native-session-id'),
      throwsA(isA<StateError>()),
    );
    expect(backend.ends, isEmpty);
    expect(store.relayUrlReads, 0);
    expect(trust.requests, isEmpty);
  });

  test(
    'native IDER requires stored local credentials instead of using the relay',
    () async {
      store.password = null;
      final backend = _Backend();
      final service = IderService(
        storage: store,
        relayTrust: trust,
        backend: backend,
      );

      for (final call in [
        () => service.attachIso(device, 'https://images.example/boot.iso'),
        () => service.detachIso(device, 'native-session-id'),
      ]) {
        await expectLater(
          call(),
          throwsA(
            isA<Exception>().having(
              (error) => error.toString(),
              'message',
              contains('No credentials found for device Lab'),
            ),
          ),
        );
      }
      expect(backend.starts, isEmpty);
      expect(backend.ends, isEmpty);
      expect(store.relayUrlReads, 0);
      expect(trust.requests, isEmpty);
    },
  );

  test(
    'missing native core and relay configuration fails explicitly',
    () async {
      expect(RustLib.instance.initialized, isFalse);
      final service = IderService(storage: store, relayTrust: trust);

      for (final url in [null, '']) {
        store.relayUrl = url;
        for (final call in [
          () => service.attachIso(device, 'https://images.example/boot.iso'),
          () => service.detachIso(device, 'native-session-id'),
        ]) {
          await expectLater(
            call(),
            throwsA(
              isA<Exception>().having(
                (error) => error.toString(),
                'message',
                contains('neither is available'),
              ),
            ),
          );
        }
      }
      expect(store.relayUrlReads, 4);
      expect(trust.requests, isEmpty);
    },
  );

  test(
    'relay IDER failures close clients and preserve error categories',
    () async {
      final service = IderService(
        storage: store,
        relayTrust: trust,
        timeout: const Duration(milliseconds: 100),
      );

      trust.status = 403;
      await expectLater(
        service.attachIso(device, 'https://images.example/boot.iso'),
        throwsA(Failure.denied),
      );
      expect(trust.requests, hasLength(1));

      trust
        ..status = 200
        ..errorMessage = 'Unknown device';
      await expectLater(
        service.detachIso(device, 'relay-session'),
        throwsA(
          isA<Exception>().having(
            (error) => error.toString(),
            'message',
            contains('Unknown device'),
          ),
        ),
      );
      expect(trust.requests, hasLength(2));

      trust
        ..errorMessage = null
        ..stall = true;
      await expectLater(
        service.attachIso(device, 'https://images.example/boot.iso'),
        throwsA(isA<TimeoutException>()),
      );
      expect(trust.requests, hasLength(3));
    },
  );
}
