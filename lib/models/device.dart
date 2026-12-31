/// Device model — represents an Intel AMT device
library;

class AmtDevice {
  final String id;
  final String name;
  final String ipAddress;
  final int httpPort;
  final int httpsPort;
  final bool useTls;
  final String amtVersion;
  final String manufacturer;
  final String model;
  final String serialNumber;
  final String uuid;
  final String macAddress;
  final bool isOnline;
  final String managementMode;
  final List<String> tags;
  final DateTime lastSeen;

  /// SHA-256 fingerprint of the device's TLS certificate, if captured.
  /// Format varies by source: Rust core emits lowercase hex without colons;
  /// relay JSON and UI formatting use uppercase colon-separated pairs.
  final String certFingerprint;

  /// True when the user added this device manually (by IP address) instead
  /// of it being found via network discovery. Manually added devices persist
  /// across scans; discovered devices are replaced on each scan.
  final bool isManual;

  const AmtDevice({
    required this.id,
    required this.name,
    required this.ipAddress,
    this.httpPort = 16992,
    this.httpsPort = 16993,
    this.useTls = true,
    this.amtVersion = '',
    this.manufacturer = 'Intel',
    this.model = 'AMT Device',
    this.serialNumber = '',
    this.uuid = '',
    this.macAddress = '',
    this.isOnline = false,
    this.managementMode = 'out-of-band',
    this.tags = const [],
    required this.lastSeen,
    this.certFingerprint = '',
    this.isManual = false,
  });

  /// Create from JSON (discovery response or stored data)
  factory AmtDevice.fromJson(Map<String, dynamic> json) {
    return AmtDevice(
      id: json['id'] as String? ?? '',
      name:
          json['name'] as String? ?? json['ipAddress'] as String? ?? 'Unknown',
      ipAddress: json['ipAddress'] as String? ?? '',
      httpPort: json['httpPort'] as int? ?? 16992,
      httpsPort: json['httpsPort'] as int? ?? 16993,
      useTls: json['useTls'] as bool? ??
          (json['httpsPort'] as int? ?? 16993) == 16993,
      amtVersion: json['amtVersion'] as String? ?? '',
      manufacturer: json['manufacturer'] as String? ?? 'Intel',
      model: json['model'] as String? ?? 'AMT Device',
      serialNumber: json['serialNumber'] as String? ?? '',
      uuid: json['uuid'] as String? ?? '',
      macAddress: json['macAddress'] as String? ?? '',
      isOnline: json['isOnline'] as bool? ?? false,
      managementMode: json['managementMode'] as String? ?? 'out-of-band',
      tags:
          (json['tags'] as List<dynamic>?)?.map((e) => e as String).toList() ??
              [],
      lastSeen: json['lastSeen'] != null
          ? DateTime.fromMillisecondsSinceEpoch(json['lastSeen'] as int)
          : DateTime.now(),
      certFingerprint: json['certFingerprint'] as String? ?? '',
      isManual: json['isManual'] as bool? ?? false,
    );
  }

  /// Convert to JSON (for storage or API calls)
  Map<String, dynamic> toJson() {
    return {
      'id': id,
      'name': name,
      'ipAddress': ipAddress,
      'httpPort': httpPort,
      'httpsPort': httpsPort,
      'useTls': useTls,
      'amtVersion': amtVersion,
      'manufacturer': manufacturer,
      'model': model,
      'serialNumber': serialNumber,
      'uuid': uuid,
      'macAddress': macAddress,
      'isOnline': isOnline,
      'managementMode': managementMode,
      'tags': tags,
      'lastSeen': lastSeen.millisecondsSinceEpoch,
      'certFingerprint': certFingerprint,
      'isManual': isManual,
    };
  }

  AmtDevice copyWith({
    String? id,
    String? name,
    String? ipAddress,
    int? httpPort,
    int? httpsPort,
    bool? useTls,
    String? amtVersion,
    String? manufacturer,
    String? model,
    String? serialNumber,
    String? uuid,
    String? macAddress,
    bool? isOnline,
    String? managementMode,
    List<String>? tags,
    DateTime? lastSeen,
    String? certFingerprint,
    bool? isManual,
  }) {
    return AmtDevice(
      id: id ?? this.id,
      name: name ?? this.name,
      ipAddress: ipAddress ?? this.ipAddress,
      httpPort: httpPort ?? this.httpPort,
      httpsPort: httpsPort ?? this.httpsPort,
      useTls: useTls ?? this.useTls,
      amtVersion: amtVersion ?? this.amtVersion,
      manufacturer: manufacturer ?? this.manufacturer,
      model: model ?? this.model,
      serialNumber: serialNumber ?? this.serialNumber,
      uuid: uuid ?? this.uuid,
      macAddress: macAddress ?? this.macAddress,
      isOnline: isOnline ?? this.isOnline,
      managementMode: managementMode ?? this.managementMode,
      tags: tags ?? this.tags,
      lastSeen: lastSeen ?? this.lastSeen,
      certFingerprint: certFingerprint ?? this.certFingerprint,
      isManual: isManual ?? this.isManual,
    );
  }

  int get managementPort => useTls ? httpsPort : httpPort;

  @override
  String toString() => 'AmtDevice($name, $ipAddress:$managementPort)';
}
