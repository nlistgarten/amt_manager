import 'dart:convert';

import 'package:amt_manager/bridge/api.dart';
import 'package:amt_manager/models/device.dart';
import 'package:amt_manager/providers/device_provider.dart';
import 'package:amt_manager/providers/storage_provider.dart';
import 'package:amt_manager/screens/device_list_screen.dart';
import 'package:amt_manager/services/discovery_service.dart';
import 'package:amt_manager/services/recovery.dart';
import 'package:amt_manager/services/storage_service.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';

class _FakeStorage extends Fake implements StorageService {
  _FakeStorage({this.relayUrl});
  final String? relayUrl;

  @override
  Future<String?> getRelayServerUrl() async => relayUrl;

  @override
  Future<Map<String, String>> relayHeaders() async => {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer fixture-token',
      };

  @override
  Future<String?> getConfig(String key) async => null;
}

class _RecordingDevicesNotifier extends DevicesNotifier {
  _RecordingDevicesNotifier(this.initial);
  final DevicesState initial;
  String? capturedRange;
  String? capturedRelay;
  int refreshCalls = 0;

  @override
  DevicesState build() => initial;

  @override
  Future<void> refresh({String? range, String? relay}) async {
    refreshCalls++;
    capturedRange = range;
    capturedRelay = relay;
  }
}

class _TrackingMockClient extends MockClient {
  _TrackingMockClient(super.fn);
  bool closed = false;

  @override
  void close() {
    closed = true;
    super.close();
  }
}

Future<void> _pumpListScreen(
  WidgetTester tester,
  _RecordingDevicesNotifier notifier, {
  String relayUrl = 'https://relay.example:3001',
}) async {
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        storageProvider.overrideWithValue(_FakeStorage(relayUrl: relayUrl)),
        devicesProvider.overrideWith(() => notifier),
      ],
      child: const MaterialApp(home: DeviceListScreen()),
    ),
  );
  await tester.pumpAndSettle();
}

void main() {
  group('DiscoveryService scan range parsing and canonicalization', () {
    test('empty and whitespace-only ranges mean automatic local discovery', () {
      for (final input in ['', '   ', '\t\n']) {
        expect(DiscoveryService.validateScanRange(input), isNull);
        expect(DiscoveryService.canonicalizeScanRange(input), isNull);
      }
    });

    test('masks CIDR ranges and normalizes octets and prefixes', () {
      const cases = <String, String>{
        '192.0.2.77/24': '192.0.2.0/24',
        '192.0.2.77 / 24': '192.0.2.0/24',
        '192.0.2.77/32': '192.0.2.77/32',
        '198.51.100.99/16': '198.51.0.0/16',
        '203.0.113.99/20': '203.0.112.0/20',
        '255.255.255.255/16': '255.255.0.0/16',
        '0.0.0.0/16': '0.0.0.0/16',
        '192.0.2.077/024': '192.0.2.0/24',
      };

      cases.forEach((input, expected) {
        expect(DiscoveryService.validateScanRange(input), isNull, reason: input);
        final canonical = DiscoveryService.canonicalizeScanRange(input);
        expect(canonical, expected, reason: input);
        expect(DiscoveryService.canonicalizeScanRange(canonical!), expected);
      });
    });

    test('normalizes start-end ranges and enforces the 65,536 host limit', () {
      const cases = <String, String>{
        '192.0.2.001-192.0.2.050': '192.0.2.1-192.0.2.50',
        ' 192.0.2.005 - 192.0.2.005 ': '192.0.2.5-192.0.2.5',
        '192.0.0.0-192.0.255.255': '192.0.0.0-192.0.255.255',
      };

      cases.forEach((input, expected) {
        expect(DiscoveryService.validateScanRange(input), isNull, reason: input);
        final canonical = DiscoveryService.canonicalizeScanRange(input);
        expect(canonical, expected, reason: input);
        expect(DiscoveryService.canonicalizeScanRange(canonical!), expected);
      });

      expect(
        DiscoveryService.validateScanRange('192.0.0.0-192.1.0.0'),
        isNotNull,
      );
      expect(
        () => DiscoveryService.canonicalizeScanRange('192.0.0.0-192.1.0.0'),
        throwsFormatException,
      );
    });

    test('normalizes single IPv4 addresses', () {
      const cases = <String, String>{
        ' 192.0.2.007 ': '192.0.2.7',
        '000.000.000.000': '0.0.0.0',
      };

      cases.forEach((input, expected) {
        expect(DiscoveryService.validateScanRange(input), isNull, reason: input);
        final canonical = DiscoveryService.canonicalizeScanRange(input);
        expect(canonical, expected, reason: input);
        expect(DiscoveryService.canonicalizeScanRange(canonical!), expected);
      });
    });

    test('rejects invalid inputs and throws instead of returning null', () {
      const invalidInputs = [
        '192.0.2.10-192.0.2.1',
        '10.0.0.0/8',
        '192.0.2.0/15',
        '192.0.2.0/33',
        '192.0.2.0/+24',
        '192.0.2.0/-24',
        '192.0.2.+1',
        '192.0.2.-0',
        '192.0.2. 1',
        '192.0.2.256',
        '0001.0.2.3',
        '192.0.2.0/24-192.0.2.255',
        '192.0.2.0/24/25',
        '192.0.2.1-192.0.2.2-192.0.2.3',
        'not-an-ip',
      ];

      for (final input in invalidInputs) {
        expect(
          DiscoveryService.validateScanRange(input),
          isNotNull,
          reason: 'validateScanRange should reject "$input"',
        );
        expect(
          () => DiscoveryService.canonicalizeScanRange(input),
          throwsFormatException,
          reason: 'canonicalizeScanRange should throw for "$input"',
        );
      }
    });
  });

  group('DiscoveryService relay payload and failure paths', () {
    const relayUrl = 'https://relay.example:3001';

    Future<Object?> captureSentRange(String? input) async {
      Object? sentRange = 'UNSET';
      late _TrackingMockClient client;
      final service = DiscoveryService.forTest(
        storage: _FakeStorage(relayUrl: relayUrl),
        clientFor: (_) async {
          client = _TrackingMockClient((request) async {
            if (request.method == 'POST' &&
                request.url.path == '/api/discover') {
              final decoded =
                  jsonDecode(request.body) as Map<String, dynamic>;
              sentRange = decoded['range'];
              return http.Response(
                jsonEncode({'status': 'ok', 'count': 1}),
                200,
              );
            }
            if (request.method == 'GET' && request.url.path == '/api/devices') {
              return http.Response(
                jsonEncode({
                  'devices': [
                    {
                      'id': 'amt-1',
                      'name': 'Lab Node',
                      'ipAddress': '192.0.2.10',
                      'httpPort': 16992,
                      'httpsPort': 16993,
                      'useTls': true,
                      'amtVersion': '16.1',
                      'manufacturer': 'Intel',
                      'model': 'AMT Device',
                      'serialNumber': '',
                      'uuid': '',
                      'macAddress': '',
                      'isOnline': true,
                      'managementMode': 'out-of-band',
                      'tags': <String>[],
                      'lastSeen': 0,
                      'certFingerprint': '',
                    },
                  ],
                }),
                200,
              );
            }
            return http.Response('not found', 404);
          });
          return client;
        },
      );

      final devices = await service.discover(range: input, relay: relayUrl);
      expect(devices, hasLength(1));
      expect(devices.single.ipAddress, '192.0.2.10');
      expect(client.closed, isTrue);
      return sentRange;
    }

    test('sends canonicalized range strings to POST /api/discover', () async {
      expect(await captureSentRange('192.0.2.77/24'), '192.0.2.0/24');
      expect(
        await captureSentRange('192.0.2.001 - 192.0.2.010'),
        '192.0.2.1-192.0.2.10',
      );
      expect(await captureSentRange('192.0.2.007'), '192.0.2.7');
      expect(await captureSentRange(null), isNull);
      expect(await captureSentRange('   '), isNull);
    });

    test('invalid range fails fast before opening a relay client', () async {
      var clientCalls = 0;
      final service = DiscoveryService.forTest(
        storage: _FakeStorage(relayUrl: relayUrl),
        clientFor: (_) async {
          clientCalls++;
          return MockClient((_) async => http.Response('{}', 200));
        },
      );

      for (final invalid in ['10.0.0.0/8', 'not-an-ip']) {
        await expectLater(
          service.discover(range: invalid, relay: relayUrl),
          throwsFormatException,
        );
      }
      expect(clientCalls, 0);
    });

    test('relay HTTP error throws Failure.relay and closes client', () async {
      for (final status in [400, 500]) {
        late _TrackingMockClient client;
        final service = DiscoveryService.forTest(
          storage: _FakeStorage(relayUrl: relayUrl),
          clientFor: (_) async {
            client = _TrackingMockClient(
              (_) async => http.Response('{"status":"error"}', status),
            );
            return client;
          },
        );

        await expectLater(
          service.discover(range: '192.0.2.77/24', relay: relayUrl),
          throwsA(Failure.relay),
        );
        expect(client.closed, isTrue);
      }
    });

    test('malformed JSON from /api/devices throws Failure.relay and closes client',
        () async {
      late _TrackingMockClient client;
      final service = DiscoveryService.forTest(
        storage: _FakeStorage(relayUrl: relayUrl),
        clientFor: (_) async {
          client = _TrackingMockClient((request) async {
            if (request.url.path == '/api/discover') {
              return http.Response('{"status":"ok","count":0}', 200);
            }
            return http.Response('{not-json', 200);
          });
          return client;
        },
      );

      await expectLater(
        service.discover(range: '192.0.2.77/24', relay: relayUrl),
        throwsA(Failure.relay),
      );
      expect(client.closed, isTrue);
    });

    test('mismatched or null relay URL throws Failure.relay without client call',
        () async {
      var clientCalls = 0;
      final service = DiscoveryService.forTest(
        storage: _FakeStorage(relayUrl: relayUrl),
        clientFor: (_) async {
          clientCalls++;
          return MockClient((_) async => http.Response('{}', 200));
        },
      );

      await expectLater(
        service.discover(range: '192.0.2.0/24', relay: null),
        throwsA(Failure.relay),
      );
      await expectLater(
        service.discover(
          range: '192.0.2.0/24',
          relay: 'https://other.example:3001',
        ),
        throwsA(Failure.relay),
      );
      expect(clientCalls, 0);
    });
  });

  group('DiscoveryService direct discovery canonicalization', () {
    const sampleDevice = DeviceInfo(
      id: 'amt-direct-1',
      host: '192.0.2.20',
      port: 16993,
      version: '16.1',
      mode: 'Out-of-band',
      status: 'Locked',
      macAddress: '',
      uuid: '',
      serialNumber: '',
      manufacturer: 'Intel',
      model: 'AMT Device',
      firmwareVersion: '',
      certFingerprint: '',
      hasCredentials: false,
    );

    test('passes canonicalized range (and null for blank) to direct scanner',
        () async {
      final seenRanges = <String?>[];
      final service = DiscoveryService.forTest(
        direct: true,
        discoverDirect: ({required timeoutSecs, range}) async {
          expect(timeoutSecs, BigInt.from(5));
          seenRanges.add(range);
          return const [sampleDevice];
        },
      );

      for (final input in [
        '192.0.2.77/24',
        '192.0.2.001 - 192.0.2.010',
        '192.0.2.007',
        null,
        '   ',
      ]) {
        final devices = await service.discover(range: input, relay: null);
        expect(devices, hasLength(1));
        expect(devices.single.ipAddress, '192.0.2.20');
      }

      expect(seenRanges, [
        '192.0.2.0/24',
        '192.0.2.1-192.0.2.10',
        '192.0.2.7',
        null,
        null,
      ]);
    });

    test('invalid range or non-null relay fails before calling direct scanner',
        () async {
      var calls = 0;
      final service = DiscoveryService.forTest(
        direct: true,
        discoverDirect: ({required timeoutSecs, range}) async {
          calls++;
          return const [];
        },
      );

      await expectLater(
        service.discover(range: '10.0.0.0/8', relay: null),
        throwsFormatException,
      );
      await expectLater(
        service.discover(
          range: '192.0.2.0/24',
          relay: 'https://relay.example:3001',
        ),
        throwsA(Failure.relay),
      );
      expect(calls, 0);
    });
  });

  group('DeviceListScreen review dialog canonicalization', () {
    testWidgets('scan dialog shows masked CIDR and passes it to refresh',
        (tester) async {
      final notifier = _RecordingDevicesNotifier(const DevicesState());
      await _pumpListScreen(tester, notifier);

      await tester.tap(find.text('Scan network'));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField).last, '192.0.2.77/24');
      await tester.tap(find.text('Scan'));
      await tester.pumpAndSettle();

      expect(find.text('Confirm network scan'), findsOneWidget);
      expect(find.text('192.0.2.0/24'), findsOneWidget);
      expect(find.text('192.0.2.77/24'), findsNothing);

      await tester.tap(find.text('Start scan'));
      await tester.pumpAndSettle();

      expect(notifier.refreshCalls, 1);
      expect(notifier.capturedRange, '192.0.2.0/24');
      expect(notifier.capturedRelay, 'https://relay.example:3001');
    });

    testWidgets('scan dialog normalizes start-end ranges before confirmation',
        (tester) async {
      final notifier = _RecordingDevicesNotifier(const DevicesState());
      await _pumpListScreen(tester, notifier);

      await tester.tap(find.text('Scan network'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byType(TextField).last,
        '192.0.2.001 - 192.0.2.010',
      );
      await tester.tap(find.text('Scan'));
      await tester.pumpAndSettle();

      expect(find.text('Confirm network scan'), findsOneWidget);
      expect(find.text('192.0.2.1-192.0.2.10'), findsOneWidget);
      expect(find.text('192.0.2.001 - 192.0.2.010'), findsNothing);

      await tester.tap(find.text('Start scan'));
      await tester.pumpAndSettle();

      expect(notifier.refreshCalls, 1);
      expect(notifier.capturedRange, '192.0.2.1-192.0.2.10');
    });

    testWidgets('retry scan canonicalizes non-canonical failedScan',
        (tester) async {
      final device = AmtDevice(
        id: 'dev-1',
        name: 'Lab Node',
        ipAddress: '192.0.2.10',
        lastSeen: DateTime.utc(2026),
      );
      final notifier = _RecordingDevicesNotifier(
        DevicesState(
          devices: [device],
          error: Failure.denied.message,
          failedScan: '192.0.2.77/24',
        ),
      );
      await _pumpListScreen(tester, notifier);

      await tester.tap(find.text('Retry scan'));
      await tester.pumpAndSettle();

      expect(find.text('Confirm network scan'), findsOneWidget);
      expect(find.text('192.0.2.0/24'), findsOneWidget);
      expect(find.text('192.0.2.77/24'), findsNothing);

      await tester.tap(find.text('Start scan'));
      await tester.pumpAndSettle();

      expect(notifier.refreshCalls, 1);
      expect(notifier.capturedRange, '192.0.2.0/24');
    });

    testWidgets('retry scan shows validation error and disables Start scan',
        (tester) async {
      final device = AmtDevice(
        id: 'dev-1',
        name: 'Lab Node',
        ipAddress: '192.0.2.10',
        lastSeen: DateTime.utc(2026),
      );
      final notifier = _RecordingDevicesNotifier(
        DevicesState(
          devices: [device],
          error: Failure.denied.message,
          failedScan: '10.0.0.0/8',
        ),
      );
      await _pumpListScreen(tester, notifier);

      await tester.tap(find.text('Retry scan'));
      await tester.pumpAndSettle();

      expect(find.text('Confirm network scan'), findsOneWidget);
      expect(
        find.text('Subnet prefix must be between /16 and /32'),
        findsOneWidget,
      );
      final startButton = tester.widget<FilledButton>(
        find.widgetWithText(FilledButton, 'Start scan'),
      );
      expect(startButton.onPressed, isNull);
      expect(notifier.refreshCalls, 0);
    });
  });
}
