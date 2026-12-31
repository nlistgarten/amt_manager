import 'dart:convert';
import 'dart:io';

import 'package:amt_manager/bridge/api.dart';
import 'package:amt_manager/models/device.dart';
import 'package:amt_manager/providers/device_provider.dart';
import 'package:amt_manager/screens/device_detail_screen.dart';
import 'package:amt_manager/services/discovery_service.dart';
import 'package:amt_manager/services/storage_service.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';

class _FixtureStorage extends Fake implements StorageService {
  _FixtureStorage(this.relayUrl);
  final String relayUrl;

  @override
  Future<String?> getRelayServerUrl() async => relayUrl;

  @override
  Future<Map<String, String>> relayHeaders() async => {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer fixture-token',
      };
}

void main() {
  late Map<String, dynamic> fixture;
  late String uuid;
  late String macAddress;

  setUpAll(() {
    fixture = jsonDecode(
      File('test/fixtures/device_identity.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    uuid = fixture['uuid'] as String;
    macAddress = fixture['macAddress'] as String;
    expect(uuid, isNot(macAddress));
  });

  test('direct discovery maps core UUID and MAC separately', () async {
    final info = DeviceInfo(
      id: 'amt-direct-1',
      host: '192.0.2.20',
      port: 16993,
      version: '16.1',
      mode: 'Out-of-band',
      status: 'Locked',
      macAddress: macAddress,
      uuid: uuid,
      serialNumber: '',
      manufacturer: 'Intel',
      model: 'AMT Device',
      firmwareVersion: '',
      certFingerprint: '',
      hasCredentials: false,
    );
    final service = DiscoveryService.forTest(
      direct: true,
      discoverDirect: ({required timeoutSecs, range}) async => [info],
    );

    final devices = await service.discover(range: '192.0.2.0/24', relay: null);

    expect(devices, hasLength(1));
    final device = devices.single;
    expect(device.id, 'amt-direct-1');
    expect(device.uuid, uuid);
    expect(device.macAddress, macAddress);
    expect(device.uuid, isNot(device.macAddress));
  });

  test('relay JSON mapping keeps UUID and MAC separate', () async {
    const relayUrl = 'https://relay.example:3001';
    final relayDevice = {
      'id': 'amt-relay-1',
      'name': 'Lab Node',
      'ipAddress': '192.0.2.10',
      'httpPort': 16992,
      'httpsPort': 16993,
      'useTls': true,
      'amtVersion': '16.1',
      'manufacturer': 'Intel',
      'model': 'AMT Device',
      'serialNumber': 'SERIAL-1',
      'uuid': uuid,
      'macAddress': macAddress,
      'isOnline': true,
      'managementMode': 'out-of-band',
      'tags': <String>[],
      'lastSeen': 0,
      'certFingerprint': '',
    };
    final service = DiscoveryService.forTest(
      storage: _FixtureStorage(relayUrl),
      clientFor: (_) async => MockClient((request) async {
        if (request.method == 'POST' && request.url.path == '/api/discover') {
          return http.Response(jsonEncode({'status': 'ok', 'count': 1}), 200);
        }
        if (request.method == 'GET' && request.url.path == '/api/devices') {
          return http.Response(
            jsonEncode({
              'devices': [relayDevice],
            }),
            200,
          );
        }
        return http.Response('not found', 404);
      }),
    );

    final devices = await service.discover(
      range: '192.0.2.0/24',
      relay: relayUrl,
    );

    expect(devices, hasLength(1));
    final device = devices.single;
    expect(device.id, 'amt-relay-1');
    expect(device.uuid, uuid);
    expect(device.macAddress, macAddress);
    expect(device.uuid, isNot(device.macAddress));
    expect(device.toJson()['uuid'], uuid);
    expect(device.toJson()['macAddress'], macAddress);
  });

  testWidgets('detail screen shows the real UUID and separate MAC address',
      (tester) async {
    final device = AmtDevice(
      id: 'fixture',
      name: 'Demo',
      ipAddress: '192.0.2.1',
      amtVersion: '16.1',
      uuid: uuid,
      macAddress: macAddress,
      lastSeen: DateTime.utc(2025),
    );

    await tester.pumpWidget(ProviderScope(
      overrides: [demoModeProvider.overrideWithValue(true)],
      child: MaterialApp(home: DeviceDetailScreen(device: device)),
    ));
    await tester.pumpAndSettle();

    expect(find.text('UUID'), findsOneWidget);
    expect(find.text('MAC address'), findsOneWidget);
    expect(find.text(uuid), findsOneWidget);
    expect(find.text(macAddress), findsOneWidget);
  });
}
