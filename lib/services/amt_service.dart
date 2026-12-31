import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:uuid/uuid.dart';

import '../bridge/api.dart';
import '../bridge/frb_generated.dart';
import '../models/device.dart';

import 'recovery.dart';
import 'relay_trust.dart';
import 'storage_service.dart';

String _normalizeFingerprint(String fingerprint) =>
    fingerprint.replaceAll(RegExp(r'[:\s]'), '').toUpperCase();

/// Marker exception thrown when a device must be pinned before it can be
/// used. UI code catches this to offer direct navigation to the certificate
/// confirmation page instead of showing a plain error.
class CertificatePinRequiredException implements Exception {
  /// The device that requires pinning.
  final AmtDevice device;

  /// Uppercase hex SHA-256 fingerprint observed from the device certificate.
  final String observedFingerprint;

  CertificatePinRequiredException(this.device, this.observedFingerprint);

  @override
  String toString() => 'Certificate pin required for ${device.name}. '
      'Open Certificate details and confirm fingerprint $observedFingerprint';
}

/// A fresh observation may trigger a trust prompt, but cannot replace a pin.
Future<String?> verifiedDevicePin(StorageService storage, AmtDevice device,
    {Future<String> Function(AmtDevice)? observe}) async {
  if (!device.useTls) return null;
  final pinned = await storage.getDevicePin(device.id);
  final observed = _normalizeFingerprint(await (observe ?? _readLeaf)(device));
  if (!RegExp(r'^[A-F0-9]{64}$').hasMatch(observed)) throw Failure.trust;
  if (pinned == null || _normalizeFingerprint(pinned) != observed) {
    await storage.setDeviceCertFingerprint(device.id, observed);
    throw CertificatePinRequiredException(device, observed);
  }
  return _normalizeFingerprint(pinned).toLowerCase();
}

Future<String> _readLeaf(AmtDevice device) async {
  final socket = await SecureSocket.connect(
      device.ipAddress, device.managementPort,
      timeout: const Duration(seconds: 10), onBadCertificate: (_) => true);
  try {
    final cert = socket.peerCertificate;
    if (cert == null) throw Failure.trust;
    return sha256.convert(cert.der).toString();
  } finally {
    socket.destroy();
  }
}

class PowerResult {
  const PowerResult(this.outcome,
      {this.state, this.retryOf, this.replayed = false});
  final String outcome;
  final int? state;
  final String? retryOf;
  final bool replayed;

  factory PowerResult.decode(String body, String requestId) {
    final data = jsonDecode(body) as Map<String, dynamic>;
    if (data['requestId'] != requestId) throw Failure.unknown;
    return PowerResult(data['outcome'] as String,
        state: data['powerState'] as int?,
        retryOf: data['retryOf'] as String?,
        replayed: data['replayed'] == true);
  }
}

/// Service for WSMAN communication with AMT devices
class AmtService {
  AmtService(
      {StorageService? storage,
      RelayTrust? relayTrust,
      this.timeout = const Duration(seconds: 25)})
      : _storage = storage ?? StorageService(),
        _trust = relayTrust ?? RelayTrust.instance;
  final StorageService _storage;
  final RelayTrust _trust;
  final Duration timeout;

  Future<String> _endpoint() async {
    final url = await _storage.getRelayServerUrl();
    if (url == null || url.isEmpty) throw Failure.relay;
    return url;
  }

  Future<Map<String, dynamic>> _post(
      String url, String path, Map<String, dynamic> body) async {
    if (url != await _endpoint()) throw Failure.relay;
    final client = await _trust.clientFor(url);
    try {
      final response = await client
          .post(Uri.parse('$url$path'),
              headers: await _storage.relayHeaders(), body: jsonEncode(body))
          .timeout(timeout);
      Failure.checkRelay(response.statusCode);
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      if (data['status'] == 'error') throw Failure.relay;
      return data;
    } finally {
      client.close();
    }
  }

  Future<String?> _approvedPin(AmtDevice device, String? relay) =>
      verifiedDevicePin(_storage, device,
          observe: relay == null
              ? null
              : (target) async {
                  final observation = await _post(
                      relay, '/api/devices/certificate', {
                    'host': target.ipAddress,
                    'port': target.managementPort
                  });
                  return observation['fingerprint'] as String;
                });

  Future<Map<String, dynamic>> _checkViaRelay(
      String relay, AmtDevice device, String username, String password,
      {bool register = false}) async {
    final pin = await _approvedPin(device, relay);
    final result = await _post(
        relay, register ? '/api/devices' : '/api/credentials/validate', {
      'host': device.ipAddress,
      'port': device.managementPort,
      'useTls': device.useTls,
      if (pin != null) 'certificatePin': pin,
      'username': username.trim(),
      'password': password,
    });
    if (result['status'] != 'ok') throw Failure.denied;
    return result;
  }

  /// Enroll only after the add dialog commits. Use the relay's assigned ID
  /// for subsequent requests instead of guessing it from the local hostname.
  Future<String> registerDevice(
      AmtDevice device, String username, String password) async {
    if (RustLib.instance.initialized) return device.id;
    final result = await _checkViaRelay(
        await _endpoint(), device, username, password,
        register: true);
    final id = result['device']?['id'];
    if (id is! String || id.isEmpty) throw Failure.relay;
    if (device.useTls && id != device.id) {
      final pin = await _storage.getDevicePin(device.id);
      if (pin == null) throw Failure.trust;
      await _storage.setDevicePin(id, pin);
    }
    return id;
  }

  /// Test credentials without changing stored credentials or device records.
  Future<void> validateCredentials(
    AmtDevice device,
    String username,
    String password,
  ) async {
    if (username.trim().isEmpty) {
      throw Exception('Username is required');
    }
    if (password.isEmpty) {
      throw Exception('Password is required');
    }

    if (RustLib.instance.initialized) {
      await testConnection(
          host: device.ipAddress,
          port: device.managementPort,
          username: username.trim(),
          password: password,
          useTls: device.useTls,
          certificatePin: await _approvedPin(device, null));
      return;
    }
    await _checkViaRelay(await _endpoint(), device, username, password);
  }

  /// Connect to an AMT device and verify connectivity.
  ///
  /// [overrideUsername]/[overridePassword] let callers supply credentials
  /// directly (e.g. the add-device dialog before anything is persisted),
  /// bypassing the stored-credential lookup.
  Future<bool> connect(
    AmtDevice device, {
    String? overrideUsername,
    String? overridePassword,
  }) async {
    final password = overridePassword ?? await _storage.getPassword(device.id);
    if (password == null) {
      throw Exception('No credentials found for device ${device.name}');
    }

    // Desktop: talk to the device directly through the Rust core.
    if (RustLib.instance.initialized) {
      return _connectDirect(device, password,
          overrideUsername: overrideUsername);
    }

    final credential = overrideUsername == null
        ? await _storage.getCredential(device.id)
        : null;
    await _checkViaRelay(await _endpoint(), device,
        overrideUsername ?? credential?.username ?? 'admin', password);
    return true;
  }

  /// Connect directly to AMT device (desktop mode, via Rust FFI)
  Future<bool> _connectDirect(
    AmtDevice device,
    String password, {
    String? overrideUsername,
  }) async {
    try {
      final pinned = await verifiedDevicePin(_storage, device);
      final credential = await _storage.getCredential(device.id);
      final username = overrideUsername ?? credential?.username ?? 'admin';

      final info = await testConnection(
        host: device.ipAddress,
        port: device.managementPort,
        username: username,
        password: password,
        useTls: device.useTls,
        certificatePin: pinned,
      );
      // Enforce an explicitly pinned certificate: fail closed on mismatch.
      if (pinned != null && pinned.isNotEmpty) {
        final normalizedPinned = _normalizeFingerprint(pinned);
        final normalizedObserved = _normalizeFingerprint(info.certFingerprint);
        if (normalizedObserved.isEmpty ||
            normalizedObserved != normalizedPinned) {
          throw Exception(
            'Certificate pin mismatch for ${device.name}: expected '
            '$normalizedPinned, observed $normalizedObserved',
          );
        }
      }

      // Capture the certificate fingerprint observed during this connection
      // so the UI can display and pin it even when discovery missed it.
      if (info.certFingerprint.isNotEmpty &&
          info.certFingerprint != device.certFingerprint) {
        await _storage.setDeviceCertFingerprint(
            device.id, info.certFingerprint);
      }
      return info.status.isNotEmpty;
    } on CertificatePinRequiredException {
      // Preserve the typed exception so the UI can offer navigation to the
      // certificate confirmation page.
      rethrow;
    } catch (e) {
      throw Exception('Connection failed: $e');
    }
  }

  /// Enumerate AMT settings on a device
  Future<Map<String, dynamic>> enumerate(AmtDevice device) async {
    final password = await _storage.getPassword(device.id);
    if (password == null) {
      throw Exception('No credentials found for device ${device.name}');
    }

    if (RustLib.instance.initialized) {
      final pinned = await verifiedDevicePin(_storage, device);
      final credential = await _storage.getCredential(device.id);
      final username = credential?.username ?? 'admin';

      final response = await wsmanRequest(
        host: device.ipAddress,
        port: device.managementPort,
        username: username,
        password: password,
        useTls: device.useTls,
        certificatePin: pinned,
        action: 'Enumerate',
        resourceUri: _amtPackageUri,
      );
      if (response.fault != null) {
        throw Exception('Enumeration fault: ${response.fault}');
      }
      return {'xml': response.xml, 'status': response.status};
    }

    return _post(await _endpoint(), '/api/wsman/proxy', {
      'deviceId': device.id,
      'action': 'Enumerate@$_amtPackageUri',
      'body': '',
    });
  }

  /// Get a specific AMT setting
  Future<Map<String, dynamic>> getSetting(
    AmtDevice device,
    String resourceId,
  ) async {
    final password = await _storage.getPassword(device.id);
    if (password == null) {
      throw Exception('No credentials found for device ${device.name}');
    }

    if (RustLib.instance.initialized) {
      final pinned = await verifiedDevicePin(_storage, device);
      final credential = await _storage.getCredential(device.id);
      final username = credential?.username ?? 'admin';

      final response = await wsmanRequest(
        host: device.ipAddress,
        port: device.managementPort,
        username: username,
        password: password,
        useTls: device.useTls,
        certificatePin: pinned,
        action: 'Get',
        resourceUri: resourceId,
      );
      if (response.fault != null) {
        throw Exception('Get fault: ${response.fault}');
      }
      return {'xml': response.xml, 'status': response.status};
    }

    return _post(await _endpoint(), '/api/wsman/proxy', {
      'deviceId': device.id,
      'action': 'Get@$resourceId',
      'body': '',
    });
  }

  /// Set an AMT configuration value.
  ///
  /// Uses the native Rust core when available; falls back to the relay
  /// server otherwise.
  Future<bool> setSetting(
    AmtDevice device,
    String resourceId,
    Map<String, dynamic> properties,
  ) async {
    final xml = _buildSetBody(resourceId, properties);
    final password = await _storage.getPassword(device.id);
    if (password == null) {
      throw Exception('No credentials found for device ${device.name}');
    }

    if (RustLib.instance.initialized) {
      final pinned = await verifiedDevicePin(_storage, device);
      final credential = await _storage.getCredential(device.id);
      final username = credential?.username ?? 'admin';

      final response = await wsmanRequest(
        host: device.ipAddress,
        port: device.managementPort,
        username: username,
        password: password,
        useTls: device.useTls,
        certificatePin: pinned,
        action: 'Set',
        resourceUri: resourceId,
        bodyXml: xml,
      );
      return response.fault == null;
    }

    final reply = await _post(await _endpoint(), '/api/wsman/proxy', {
      'deviceId': device.id,
      'action': 'Set@$resourceId',
      'body': xml,
    });
    return reply['status'] == 'ok';
  }

  /// A fresh ID represents one deliberate action. Never resend raw SOAP.
  Future<PowerResult> powerAction(
      AmtDevice device, String command, String? retryOf) async {
    final requestId = const Uuid().v4();
    if (RustLib.instance.initialized) {
      final password = await _storage.getPassword(device.id);
      if (password == null) throw Failure.denied;
      final credential = await _storage.getCredential(device.id);
      final response = await powerCommand(
        host: device.ipAddress,
        port: device.managementPort,
        username: credential?.username ?? 'admin',
        password: password,
        useTls: device.useTls,
        certificatePin: await verifiedDevicePin(_storage, device),
        requestId: requestId,
        command: command,
        retryOf: retryOf,
      );
      return PowerResult.decode(response, requestId);
    }

    final relayUrl = await _storage.getRelayServerUrl();
    if (relayUrl == null) throw Failure.relay;
    final client = await _trust.clientFor(relayUrl);
    try {
      final response = await client
          .post(
            Uri.parse('$relayUrl/api/power'),
            headers: await _storage.relayHeaders(),
            body: jsonEncode({
              'deviceId': device.id,
              'requestId': requestId,
              'command': command,
              'retryOf': retryOf
            }),
          )
          .timeout(const Duration(seconds: 25));
      Failure.checkRelay(response.statusCode);
      return PowerResult.decode(response.body, requestId);
    } finally {
      client.close();
    }
  }

  /// Delete a device's stored credentials and remove it from the relay.
  /// Returns false if the relay could not confirm removal.
  Future<bool> deleteDevice(AmtDevice device) async {
    await _storage.deleteCredential(device.id);
    final relayUrl = await _storage.getRelayServerUrl();
    if (relayUrl == null) return true;
    try {
      final client = await _trust.clientFor(relayUrl);
      try {
        final response = await client
            .delete(
                Uri.parse('$relayUrl/api/devices')
                    .replace(queryParameters: {'deviceId': device.id}),
                headers: await _storage.relayHeaders())
            .timeout(const Duration(seconds: 15));
        return response.statusCode == 404 ||
            (response.statusCode == 200 &&
                jsonDecode(response.body)['status'] == 'ok');
      } finally {
        client.close();
      }
    } catch (_) {
      return false;
    }
  }

  /// Start a KVM session for remote desktop.
  ///
  /// Uses the native Rust core when available; falls back to the relay
  /// server on mobile platforms.
  Future<Map<String, dynamic>> startKvm(AmtDevice device) async {
    if (RustLib.instance.initialized) {
      final pin = await verifiedDevicePin(_storage, device);
      final password = await _storage.getPassword(device.id);
      if (password == null) {
        throw Exception('No credentials found for device ${device.name}');
      }
      try {
        final credential = await _storage.getCredential(device.id);
        final username = credential?.username ?? 'admin';

        final session = await startKvmSession(
          certificatePin: pin,
          deviceId: device.id,
          host: device.ipAddress,
          port: device.managementPort,
          username: username,
          password: password,
          useTls: device.useTls,
        );
        return <String, dynamic>{
          'session_id': session.sessionId,
          'rtc_config': session.rtcConfig,
        };
      } catch (e) {
        throw Exception('KVM session start failed: $e');
      }
    }

    return _post(await _endpoint(), '/api/kvm/start', {'deviceId': device.id});
  }

  /// Stop a KVM session
  Future<void> stopKvm(String sessionId, {AmtDevice? device}) async {
    if (RustLib.instance.initialized) {
      if (device == null) throw Failure.denied;
      final pin = await verifiedDevicePin(_storage, device);
      final password = await _storage.getPassword(device.id);
      if (password == null) throw Failure.denied;
      final credential = await _storage.getCredential(device.id);
      await endKvmSession(
          host: device.ipAddress,
          port: device.managementPort,
          username: credential?.username ?? 'admin',
          password: password,
          sessionId: sessionId,
          useTls: device.useTls,
          certificatePin: pin);
      return;
    }
    await _post(await _endpoint(), '/api/kvm/stop', {'sessionId': sessionId});
  }

  /// Resource URI of the AMT package instance.
  static const String _amtPackageUri =
      'http://intel.com/wbem/wscim/1/amt-schema/1/AMT_Package';

  /// Build the XML fragment for a WS-MAN `Set` action.
  ///
  /// The relay server wraps fragments in the SOAP envelope itself, so only
  /// the inner `<n:Properties>` element is produced here.
  String _buildSetBody(String resourceId, Map<String, dynamic> properties) {
    final buffer =
        StringBuffer('<n:Properties xmlns:n="${_escapeXml(resourceId)}">');
    final name = RegExp(r'^[A-Za-z_][A-Za-z0-9_.-]*$');
    properties.forEach((key, value) {
      if (!name.hasMatch(key)) {
        throw const FormatException('Invalid property name');
      }
      buffer.write('<n:$key>${_escapeXml(value.toString())}</n:$key>');
    });
    buffer.write('</n:Properties>');
    return buffer.toString();
  }

  String _escapeXml(String value) => value
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;');
}

/// Native IDER operations used by [IderService].
abstract interface class IderBackend {
  bool get available;

  Future<IderSession> start({
    required String deviceId,
    required String host,
    required int port,
    required String username,
    required String password,
    required bool useTls,
    String? certificatePin,
    required String isoPath,
  });

  Future<void> end({
    required String host,
    required int port,
    required String username,
    required String password,
    required bool useTls,
    String? certificatePin,
    required String sessionId,
  });
}

class _NativeIderBackend implements IderBackend {
  const _NativeIderBackend();

  @override
  bool get available => RustLib.instance.initialized;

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
  }) =>
      startIderSession(
        deviceId: deviceId,
        host: host,
        port: port,
        username: username,
        password: password,
        useTls: useTls,
        certificatePin: certificatePin,
        isoPath: isoPath,
      );

  @override
  Future<void> end({
    required String host,
    required int port,
    required String username,
    required String password,
    required bool useTls,
    String? certificatePin,
    required String sessionId,
  }) =>
      endIderSession(
        host: host,
        port: port,
        username: username,
        password: password,
        useTls: useTls,
        certificatePin: certificatePin,
        sessionId: sessionId,
      );
}

/// IDER (IDE Redirection) operations — attach/detach ISO images.
///
/// Uses the native Rust core when available; falls back to the relay server
/// when the native library is unavailable (including on mobile).
class IderService {
  IderService({
    StorageService? storage,
    RelayTrust? relayTrust,
    IderBackend? backend,
    Duration timeout = const Duration(seconds: 25),
  })  : _storage = storage ?? StorageService(),
        _trust = relayTrust ?? RelayTrust.instance,
        _backend = backend ?? const _NativeIderBackend(),
        _timeout = timeout;

  final StorageService _storage;
  final RelayTrust _trust;
  final IderBackend _backend;
  final Duration _timeout;

  /// Attach an ISO image to [device] via IDER.
  ///
  /// [isoPath] may be a URL the device can fetch directly (recommended) or
  /// a local path shared with the device. Returns the created session.
  Future<IderSession> attachIso(AmtDevice device, String isoPath) async {
    if (_backend.available) {
      final pin = await verifiedDevicePin(_storage, device);
      final password = await _storage.getPassword(device.id);
      if (password == null) {
        throw Exception('No credentials found for device ${device.name}');
      }
      final credential = await _storage.getCredential(device.id);
      return _backend.start(
        certificatePin: pin,
        useTls: device.useTls,
        deviceId: device.id,
        host: device.ipAddress,
        port: device.managementPort,
        username: credential?.username ?? 'admin',
        password: password,
        isoPath: isoPath,
      );
    }
    final relayUrl = await _storage.getRelayServerUrl();
    if (relayUrl != null && relayUrl.isNotEmpty) {
      return _attachViaRelay(device, isoPath, relayUrl);
    }
    throw Exception(
      'IDER requires either a configured relay server or the native '
      'Rust core; neither is available',
    );
  }

  /// Detach previously attached IDER media for [device].
  Future<void> detachIso(AmtDevice device, String sessionId) async {
    if (_backend.available) {
      final pin = await verifiedDevicePin(_storage, device);
      final password = await _storage.getPassword(device.id);
      if (password == null) {
        throw Exception('No credentials found for device ${device.name}');
      }
      final credential = await _storage.getCredential(device.id);
      await _backend.end(
        certificatePin: pin,
        useTls: device.useTls,
        host: device.ipAddress,
        port: device.managementPort,
        username: credential?.username ?? 'admin',
        password: password,
        sessionId: sessionId,
      );
      return;
    }
    final relayUrl = await _storage.getRelayServerUrl();
    if (relayUrl != null && relayUrl.isNotEmpty) {
      await _detachViaRelay(device, sessionId, relayUrl);
      return;
    }
    throw Exception(
      'IDER requires either a configured relay server or the native '
      'Rust core; neither is available',
    );
  }

  Future<IderSession> _attachViaRelay(
    AmtDevice device,
    String isoPath,
    String relayUrl,
  ) async {
    final client = await _trust.clientFor(relayUrl);
    try {
      final response = await client
          .post(
            Uri.parse('$relayUrl/api/ider/start'),
            headers: await _storage.relayHeaders(),
            body: jsonEncode({'deviceId': device.id, 'isoPath': isoPath}),
          )
          .timeout(_timeout);
      Failure.checkRelay(response.statusCode);
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      if (data['status'] == 'error') {
        throw Exception(data['message'] ?? 'Relay IDER attach failed');
      }
      return IderSession(
        sessionId: data['sessionId'] as String,
        deviceId: data['deviceId'] as String? ?? device.id,
        isoPath: data['isoPath'] as String? ?? isoPath,
        status: data['status'] as String? ?? 'Attached',
      );
    } finally {
      client.close();
    }
  }

  Future<void> _detachViaRelay(
    AmtDevice device,
    String sessionId,
    String relayUrl,
  ) async {
    final client = await _trust.clientFor(relayUrl);
    try {
      final uri = Uri.parse('$relayUrl/api/ider/stop')
          .replace(queryParameters: {'deviceId': device.id});
      final response = await client
          .post(
            uri,
            headers: await _storage.relayHeaders(),
            body: jsonEncode({'sessionId': sessionId}),
          )
          .timeout(_timeout);
      Failure.checkRelay(response.statusCode);
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      if (data['status'] == 'error') {
        throw Exception(data['message'] ?? 'Relay IDER detach failed');
      }
    } finally {
      client.close();
    }
  }
}
