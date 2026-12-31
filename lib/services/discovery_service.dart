import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import '../bridge/api.dart';
import '../bridge/api/stop.dart';
import '../bridge/frb_generated.dart';
import '../models/device.dart';

import 'discovery_run.dart';
import 'recovery.dart';
import 'relay_trust.dart';
import 'storage_service.dart';

/// Service for discovering AMT devices on the local network
class DiscoveryService {
  static final DiscoveryService _instance = DiscoveryService._internal();
  factory DiscoveryService() => _instance;
  DiscoveryService._internal()
      : _storage = StorageService(),
        _clientFor = RelayTrust.instance.clientFor,
        _directOverride = null,
        _discoverDirect = null;

  @visibleForTesting
  DiscoveryService.forTest({
    StorageService? storage,
    Future<http.Client> Function(String relayUrl)? clientFor,
    bool? direct,
    Future<List<DeviceInfo>> Function({
      required BigInt timeoutSecs,
      String? range,
    })? discoverDirect,
  })  : _storage = storage ?? StorageService(),
        _clientFor = clientFor ?? RelayTrust.instance.clientFor,
        _directOverride = direct,
        _discoverDirect = discoverDirect;

  final StorageService _storage;
  final Future<http.Client> Function(String relayUrl) _clientFor;
  final bool? _directOverride;
  final Future<List<DeviceInfo>> Function({
    required BigInt timeoutSecs,
    String? range,
  })? _discoverDirect;
  static bool get direct => RustLib.instance.initialized;

  /// Bind this request to the reviewed path. A native error must never
  /// trigger discovery from a different network.
  Future<List<AmtDevice>> discover(
      {String? range, required String? relay, DiscoveryRun? run}) async {
    run?.check();
    final scope = range == null ? null : canonicalizeScanRange(range);
    if (_directOverride ?? direct) {
      if (relay != null) throw Failure.relay;
      final injected = _discoverDirect;
      if (injected != null) {
        run?.stage(DiscoveryStage.local);
        final devices =
            await injected(timeoutSecs: BigInt.from(5), range: scope);
        run?.check();
        return devices.map(_fromRustDeviceInfo).toList();
      }
      final stop = DiscoveryStop.create();
      try {
        run?.attach(stop.cancel);
        run?.stage(DiscoveryStage.local);
        final devices = await discoverUntilStopped(
            timeoutSecs: BigInt.from(5), range: scope, stop: stop);
        run?.check();
        return devices.map(_fromRustDeviceInfo).toList();
      } finally {
        run?.detach();
        stop.dispose();
      }
    }
    if (relay == null || relay != await _storage.getRelayServerUrl()) {
      throw Failure.relay;
    }
    run?.check();
    return _discoverViaRelay(relay, range: scope, run: run);
  }

  /// Map a Rust [`DeviceInfo`] onto the client's [`AmtDevice`] model.
  AmtDevice _fromRustDeviceInfo(DeviceInfo info) {
    return AmtDevice(
      id: info.id,
      name: info.host,
      ipAddress: info.host,
      httpPort: info.port == 16993 ? 16992 : info.port,
      httpsPort: info.port,
      useTls: info.port == 16993,
      amtVersion: info.version,
      manufacturer: info.manufacturer,
      model: info.model,
      serialNumber: info.serialNumber,
      uuid: info.uuid,
      macAddress: info.macAddress,
      isOnline: true,
      managementMode: info.mode.toLowerCase(),
      tags: [info.status],
      lastSeen: DateTime.now(),
      certFingerprint: info.certFingerprint,
    );
  }

  /// Discover AMT devices via the relay server (mobile / fallback mode).
  Future<List<AmtDevice>> _discoverViaRelay(String relayUrl,
      {String? range, DiscoveryRun? run}) async {
    final client = await _clientFor(relayUrl);
    var closed = false;
    void close() {
      if (closed) return;
      closed = true;
      client.close();
    }

    try {
      run?.attach(close);
      run?.check();
      final headers = await _storage.relayHeaders();
      run?.stage(DiscoveryStage.relay);
      final scan = await client
          .post(
            Uri.parse('$relayUrl/api/discover'),
            headers: headers,
            body: jsonEncode({'range': range}),
          )
          .timeout(const Duration(seconds: 45));
      Failure.checkRelay(scan.statusCode);
      run?.stage(DiscoveryStage.inventory);
      final inventoryHeaders = await _storage.relayHeaders();
      run?.check();
      final response = await client
          .get(Uri.parse('$relayUrl/api/devices'), headers: inventoryHeaders)
          .timeout(const Duration(seconds: 15));
      run?.check();
      Failure.checkRelay(response.statusCode);
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      return (data['devices'] as List)
          .map((d) => AmtDevice.fromJson(d as Map<String, dynamic>))
          .toList();
    } catch (e) {
      throw Failure.from(e, viaRelay: true);
    } finally {
      run?.detach();
      close();
    }
  }

  /// Validate a scan target accepted by the native discovery scanner.
  /// Returns an error message, or null when [range] is valid.
  static String? validateScanRange(String range) =>
      _parseScanRange(range).error;

  /// Canonicalize a scan target so the confirmed text matches what is sent.
  ///
  /// Returns `null` only when [range] is empty or whitespace-only (automatic
  /// local discovery). Throws [FormatException] for invalid non-empty input
  /// so it can never silently degrade into automatic local discovery.
  static String? canonicalizeScanRange(String range) {
    final parsed = _parseScanRange(range);
    if (parsed.error != null) {
      throw FormatException(parsed.error!);
    }
    return parsed.canonical;
  }

  static ({String? canonical, String? error}) _parseScanRange(String range) {
    final value = range.trim();
    if (value.isEmpty) return (canonical: null, error: null);

    if (value.contains('-')) {
      final parts = value.split('-');
      if (parts.length != 2) {
        return (canonical: null, error: 'Enter a valid IP range');
      }
      final min = _ipv4ToInt(parts[0].trim());
      final max = _ipv4ToInt(parts[1].trim());
      if (min == null || max == null) {
        return (canonical: null, error: 'Enter a valid IP range');
      }
      if (min > max) {
        return (
          canonical: null,
          error: 'The range start must be before the range end',
        );
      }
      if (max - min + 1 > 65536) {
        return (
          canonical: null,
          error: 'A scan may cover at most 65,536 hosts',
        );
      }
      return (
        canonical: '${_intToIpv4(min)}-${_intToIpv4(max)}',
        error: null,
      );
    }

    if (value.contains('/')) {
      final parts = value.split('/');
      if (parts.length != 2) {
        return (canonical: null, error: 'Enter a valid CIDR subnet');
      }
      final ip = _ipv4ToInt(parts[0].trim());
      final prefix = _parsePrefix(parts[1].trim());
      if (ip == null) {
        return (canonical: null, error: 'Enter a valid IPv4 address');
      }
      if (prefix == null || prefix < 16 || prefix > 32) {
        return (
          canonical: null,
          error: 'Subnet prefix must be between /16 and /32',
        );
      }
      final step = 1 << (32 - prefix);
      final network = (ip ~/ step) * step;
      return (canonical: '${_intToIpv4(network)}/$prefix', error: null);
    }

    final ip = _ipv4ToInt(value);
    if (ip == null) {
      return (
        canonical: null,
        error: 'Enter an IPv4 address, subnet, or IP range',
      );
    }
    return (canonical: _intToIpv4(ip), error: null);
  }

  static bool _isAsciiDigits(String value) {
    if (value.isEmpty) return false;
    for (var i = 0; i < value.length; i++) {
      final code = value.codeUnitAt(i);
      if (code < 0x30 || code > 0x39) return false;
    }
    return true;
  }

  static int? _parsePrefix(String value) {
    if (value.length > 3 || !_isAsciiDigits(value)) return null;
    return int.tryParse(value);
  }

  static int? _ipv4ToInt(String value) {
    final octets = value.split('.');
    if (octets.length != 4) return null;
    var result = 0;
    for (final octet in octets) {
      if (octet.isEmpty || octet.length > 3 || !_isAsciiDigits(octet)) {
        return null;
      }
      final number = int.tryParse(octet);
      if (number == null || number > 255) return null;
      result = result * 256 + number;
    }
    return result;
  }

  static String _intToIpv4(int value) {
    return '${(value >>> 24) & 0xff}.${(value >>> 16) & 0xff}.'
        '${(value >>> 8) & 0xff}.${value & 0xff}';
  }
}
