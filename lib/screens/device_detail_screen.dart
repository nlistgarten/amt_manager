import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../widgets/device_inventory_section.dart';
import '../models/capabilities.dart';
import '../models/device.dart';
import '../providers/capability_provider.dart';
import '../providers/device_provider.dart';
import '../providers/kvm_provider.dart';
import '../services/amt_service.dart';
import '../services/manual_device_service.dart';
import '../services/recovery.dart';
import '../services/storage_service.dart';
import '../utils/theme.dart';
import '../widgets/circuit_board.dart';
import '../widgets/certificate_dialog.dart';
import '../widgets/credential_dialog.dart';
import '../widgets/flow_text.dart';
import '../widgets/hardware.dart';
import '../widgets/power_dialog.dart';
import 'script_preview_screen.dart';

/// Device detail screen — shows device info and action buttons
class DeviceDetailScreen extends ConsumerStatefulWidget {
  final AmtDevice device;

  const DeviceDetailScreen({super.key, required this.device});

  @override
  ConsumerState<DeviceDetailScreen> createState() => _DeviceDetailScreenState();
}

class _DeviceDetailScreenState extends ConsumerState<DeviceDetailScreen> {
  late AmtDevice _device;
  AmtDevice get device => _device;
  final _amtService = AmtService();
  final _iderService = IderService();

  @override
  void initState() {
    super.initState();
    _device = widget.device;
  }

  @override
  void didUpdateWidget(DeviceDetailScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    // Refresh when the route rebuilds with an updated device record (e.g.
    // after a certificate fingerprint was captured during connection).
    if (oldWidget.device != widget.device) {
      setState(() => _device = widget.device);
    }
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }

  bool _sending = false;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final demo = ref.watch(demoModeProvider);
    final check = ref.watch(capabilitiesProvider(device));
    final caps = check.value ?? const DeviceCapabilities();
    final checking = check.isLoading;
    final profile = caps.profile.label;
    final wide = MediaQuery.sizeOf(context).width >= 850 &&
        MediaQuery.textScalerOf(context).scale(14) < 19;
    final details = Card(
        child: Padding(
      padding: const EdgeInsets.all(22),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          Icon(Icons.memory_rounded, size: 22, color: colors.primary),
          const SizedBox(width: 10),
          Expanded(
            child: Text('Device information',
                style: theme.textTheme.titleMedium!
                    .copyWith(fontWeight: FontWeight.bold)),
          )
        ]),
        const SizedBox(height: 16),
        const Divider(),
        const SizedBox(height: 6),
        _infoRow(
            'Connection', device.useTls ? 'HTTPS (TLS)' : 'HTTP (unencrypted)'),
        _infoRow('Firmware', device.amtVersion),
        _infoRow('Manufacturer', device.manufacturer),
        _infoRow('Model', device.model),
        _infoRow('Serial number', device.serialNumber),
        _infoRow('UUID', device.uuid),
        _infoRow('MAC address', device.macAddress),
        _infoRow('Mode', device.managementMode),
      ]),
    ));

    final actions = Card(
        child: Column(children: [
      Padding(
        padding: EdgeInsets.fromLTRB(20, demo ? 20 : 8, 8, demo ? 16 : 8),
        child: Row(children: [
          Icon(Icons.hub_outlined, size: 21, color: colors.primary),
          const SizedBox(width: 10),
          Expanded(
              child: Semantics(
                  liveRegion: true,
                  child: Text(
                    localized(
                        context, checking ? 'Checking capabilities…' : profile),
                    style: theme.textTheme.titleMedium!
                        .copyWith(fontWeight: FontWeight.bold),
                  ))),
          if (!demo)
            IconButton(
              tooltip: localized(context, 'Refresh capabilities'),
              onPressed: checking
                  ? null
                  : () => ref.invalidate(capabilitiesProvider(device)),
              icon: const Icon(Icons.refresh_rounded, size: 21),
            ),
        ]),
      ),
      const Divider(),
      _action(
          Icons.monitor_outlined,
          'KVM',
          switch (caps.kvm) {
            Availability.unsupported =>
              localized(context, 'Unavailable on Standard Manageability'),
            Availability.disabled =>
              localized(context, 'KVM disabled on this device'),
            _ => demo ? 'Try the offline console' : 'Remote desktop',
          },
          checking || caps.kvm.blocked
              ? null
              : () => Navigator.pushNamed(
                  context, '/device/${Uri.encodeComponent(device.id)}/kvm')),
      _action(
          Icons.terminal_rounded,
          'Terminal',
          caps.serial.blocked
              ? localized(context, 'Serial over LAN disabled on this device')
              : demo
                  ? 'Serial over LAN · Live devices only'
                  : 'Serial over LAN',
          demo || checking || caps.serial.blocked
              ? null
              : () => Navigator.pushNamed(context,
                  '/device/${Uri.encodeComponent(device.id)}/terminal')),
      _action(
          Icons.power_settings_new_rounded,
          'Power',
          _sending
              ? 'Sending request…'
              : demo
                  ? 'Preview power controls'
                  : 'Start, shut down or restart',
          _sending ? null : _showPowerDialog),
      const Divider(),
      _action(
          Icons.verified_user_outlined,
          'Certificate',
          demo
              ? 'TLS fingerprint · Live devices only'
              : 'Review the TLS fingerprint',
          demo
              ? null
              : () async {
                  final changed =
                      await showCertificateDialog(context, device: device);
                  if (changed && mounted) {
                    ref.invalidate(capabilitiesProvider(device));
                    ref.invalidate(inventoryProvider(device));
                    _showMessage('Certificate pin updated for ${device.name}');
                  }
                }),
      _action(
          Icons.album_outlined,
          'IDER',
          caps.media.blocked
              ? localized(context, 'Virtual media disabled on this device')
              : demo
                  ? 'Virtual media · Live devices only'
                  : 'Attach or detach an ISO',
          demo || checking || caps.media.blocked
              ? null
              : () => _showIderDialog(context)),
      if (demo)
        _action(
            Icons.code_rounded,
            'Script preview',
            'Try a script on sample data',
            () => Navigator.push(
                context,
                MaterialPageRoute<void>(
                    builder: (_) =>
                        ScriptPreviewScreen(name: device.name, sample: (
                          online: device.isOnline,
                          hasKvm: caps.kvm == Availability.unknown
                              ? null
                              : caps.kvm == Availability.enabled,
                          events: 3,
                        ))))),
    ]));

    return Scaffold(
      appBar: AppBar(
          toolbarHeight:
              MediaQuery.textScalerOf(context).scale(36).clamp(68.0, 144.0),
          title: const Text('Devices', overflow: TextOverflow.ellipsis),
          actions: [
            if (demo)
              const Padding(
                  padding: EdgeInsets.only(right: 20), child: OfflineLabel()),
            if (!demo) ...[
              IconButton(
                  icon: const Icon(Icons.edit_outlined),
                  tooltip: 'Edit device',
                  onPressed: () => _showEditDialog(context)),
              IconButton(
                  icon: const Icon(Icons.key),
                  tooltip: 'Set credentials',
                  onPressed: () => _showCredentialDialog(context)),
              IconButton(
                  icon: const Icon(Icons.delete_outline),
                  tooltip: 'Remove device',
                  onPressed: () => _showDeleteDialog(context)),
              const SizedBox(width: 10),
            ],
          ]),
      body: SafeArea(
          child: Align(
              alignment: Alignment.topCenter,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 1120),
                child: SingleChildScrollView(
                    padding: EdgeInsets.all(wide ? 24 : 16),
                    child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          _identityBanner(wide),
                          const SizedBox(height: 20),
                          if (wide)
                            Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Expanded(flex: 6, child: details),
                                  const SizedBox(width: 20),
                                  Expanded(flex: 5, child: actions),
                                ])
                          else ...[
                            actions,
                            const SizedBox(height: 16),
                            details
                          ],
                          const SizedBox(height: 24),
                          DeviceInventorySection(device: device),
                          if (demo)
                            Padding(
                                padding: const EdgeInsets.only(top: 16),
                                child: Text(
                                    'Sample devices only. No network connection or credentials are used.',
                                    style: theme.textTheme.bodySmall!.copyWith(
                                        color: colors.onSurfaceVariant))),
                        ])),
              ))),
    );
  }

  Widget _identityBanner(bool wide) {
    final theme = Theme.of(context);
    return ClipRRect(
      borderRadius: BorderRadius.circular(16),
      child: Stack(children: [
        const Positioned.fill(child: CircuitBoard()),
        Padding(
            padding:
                EdgeInsets.symmetric(horizontal: wide ? 32 : 20, vertical: 22),
            child: Row(children: [
              Expanded(
                  child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                    Row(mainAxisSize: MainAxisSize.min, children: [
                      Icon(
                          device.isOnline
                              ? Icons.circle
                              : Icons.circle_outlined,
                          size: 10,
                          color:
                              device.isOnline ? AppTheme.mint : Colors.white70),
                      const SizedBox(width: 8),
                      Flexible(
                          child: Text(device.isOnline ? 'Online' : 'Unverified',
                              style: theme.textTheme.labelLarge!
                                  .copyWith(color: Colors.white))),
                    ]),
                    const SizedBox(height: 12),
                    Text(device.name,
                        style: (wide
                                ? theme.textTheme.headlineLarge
                                : theme.textTheme.headlineSmall)!
                            .copyWith(
                                color: Colors.white,
                                fontWeight: FontWeight.w700,
                                letterSpacing: -0.7)),
                    const SizedBox(height: 4),
                    SelectableText(
                        '${device.ipAddress}:${device.managementPort}',
                        style: theme.textTheme.bodyMedium!.copyWith(
                            color: AppTheme.ice,
                            fontFamily: AppTheme.addressFont(context))),
                  ])),
              const SizedBox(width: 12),
              HardwareArt(
                  model: device.model,
                  online: device.isOnline,
                  size: wide ? 108 : 78),
            ])),
      ]),
    );
  }

  Widget _infoRow(String label, String value) {
    final theme = Theme.of(context);
    return Padding(
        padding: const EdgeInsets.symmetric(vertical: 9),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Expanded(
              flex: 4,
              child: Text(label,
                  style: theme.textTheme.bodyMedium!
                      .copyWith(color: theme.colorScheme.onSurfaceVariant))),
          const SizedBox(width: 12),
          Expanded(
              flex: 6,
              child: SelectableText(value.isEmpty ? 'Unknown' : value,
                  style: theme.textTheme.bodyMedium!
                      .copyWith(fontWeight: FontWeight.w600))),
        ]));
  }

  Widget _action(
      IconData icon, String label, String help, VoidCallback? onTap) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final active = onTap != null;
    final accent = active ? colors.primary : colors.onSurfaceVariant;
    return ListTile(
      enabled: onTap != null,
      onTap: onTap,
      contentPadding: const EdgeInsets.symmetric(horizontal: 20, vertical: 3),
      leading: DecoratedBox(
          decoration: BoxDecoration(
              color: accent.withValues(alpha: active ? .11 : .055),
              borderRadius: BorderRadius.circular(10)),
          child: Padding(
              padding: const EdgeInsets.all(9),
              child: Icon(icon, size: 21, color: accent))),
      title: Text(label,
          style: TextStyle(
              fontWeight: FontWeight.w600,
              color: active ? colors.onSurface : colors.onSurfaceVariant)),
      subtitle: Text(help,
          style: theme.textTheme.bodySmall!
              .copyWith(color: colors.onSurfaceVariant)),
      trailing:
          onTap == null ? null : const Icon(Icons.chevron_right, size: 20),
    );
  }

  Future<void> _showPowerDialog() async {
    final target = device;
    final demo = ref.read(demoModeProvider);
    final choice = await confirmPower(context, target, demo: demo);
    if (!mounted || choice == null) return;
    if (demo) {
      _showMessage('Offline demo. No power command was sent.');
      return;
    }
    setState(() => _sending = true);
    try {
      _showMessage(await sendPower(context, target, choice,
          ref.read(kvmPowerProvider), () => mounted && target.id == device.id));
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _showIderDialog(BuildContext context) async {
    final target = device;
    final store = StorageService();
    final key = 'ider_session_${target.id}';
    var path = '';
    String? error;
    var busy = false;
    final result = await showDialog<String>(
        context: context,
        builder: (ctx) => StatefulBuilder(builder: (ctx, update) {
              Future<void> submit(bool attach) async {
                if (busy) return;
                if (attach && path.trim().isEmpty) {
                  update(() => error = 'Enter an ISO path or URL.');
                  return;
                }
                update(() {
                  busy = true;
                  error = null;
                });
                try {
                  if (attach) {
                    final session = await _iderService
                        .attachIso(target, path.trim())
                        .timeout(const Duration(seconds: 30));
                    await store.setConfig(key, session.sessionId);
                  } else {
                    final session = await store.getConfig(key);
                    if (session == null || session.isEmpty) {
                      if (ctx.mounted) {
                        update(() {
                          busy = false;
                          error = 'No active media session for this device.';
                        });
                      }
                      return;
                    }
                    await _iderService
                        .detachIso(target, session)
                        .timeout(const Duration(seconds: 30));
                    await store.setConfig(key, '');
                  }
                  if (ctx.mounted) {
                    Navigator.pop(ctx,
                        'Media ${attach ? 'attached to' : 'detached from'} ${target.name}');
                  }
                } catch (e) {
                  if (!ctx.mounted) return;
                  final reason = Failure.from(e);
                  update(() {
                    busy = false;
                    error = [Failure.denied, Failure.trust, Failure.cancelled]
                            .contains(reason)
                        ? reason.message
                        : 'Couldn’t confirm the media change. Check the device before trying again.';
                  });
                }
              }

              return PopScope(
                  canPop: !busy,
                  child: AlertDialog(
                    scrollable: true,
                    title: Text('Virtual media for ${target.name}'),
                    content: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('${target.ipAddress}:${target.managementPort}'),
                          const SizedBox(height: 12),
                          const Text(
                              'Attach an ISO the device can reach, or detach the current image. Detaching may interrupt an installation.'),
                          const SizedBox(height: 16),
                          TextField(
                              readOnly: busy,
                              onChanged: (value) => path = value,
                              decoration: const InputDecoration(
                                  labelText: 'ISO path or URL')),
                          if (busy)
                            const LinearProgressIndicator(
                                semanticsLabel: 'Updating virtual media'),
                          if (error != null)
                            Semantics(
                                liveRegion: true,
                                child: Text(error!,
                                    style: TextStyle(
                                        color:
                                            Theme.of(ctx).colorScheme.error))),
                        ]),
                    actions: [
                      TextButton(
                          autofocus: true,
                          onPressed: busy ? null : () => Navigator.pop(ctx),
                          child: Text(FlowText.cancel.of(ctx))),
                      OutlinedButton(
                          onPressed: busy ? null : () => submit(false),
                          child: const Text('Detach')),
                      FilledButton(
                          onPressed: busy ? null : () => submit(true),
                          child: const Text('Attach')),
                    ],
                  ));
            }));
    if (result != null) _showMessage(result);
  }

  Future<void> _showCredentialDialog(BuildContext context) async {
    final target = device;
    final result = await showDialog<String>(
        context: context, builder: (_) => CredentialDialog(target: target));
    if (result != null && mounted) {
      ref.invalidate(capabilitiesProvider(target));
      ref.invalidate(inventoryProvider(target));
      _showMessage(result);
    }
  }

  void _showEditDialog(BuildContext context) {
    final nameController = TextEditingController(text: device.name);
    final hostController = TextEditingController(text: device.ipAddress);
    final portController =
        TextEditingController(text: device.managementPort.toString());
    bool useTls = device.useTls;
    String? errorText;

    showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) {
          Future<void> submit() async {
            final host = hostController.text.trim();
            final port = int.tryParse(portController.text.trim());
            final validation = ManualDeviceService.validateHost(host);
            if (validation != null) {
              setDialogState(() => errorText = validation);
              return;
            }
            if (port == null || port < 1 || port > 65535) {
              setDialogState(
                  () => errorText = 'Port must be between 1 and 65535');
              return;
            }

            final updated = device.copyWith(
              name: nameController.text.trim().isEmpty
                  ? host
                  : nameController.text.trim(),
              ipAddress: host,
              httpPort: useTls ? 16992 : port,
              httpsPort: useTls ? port : 16993,
              useTls: useTls,
              isManual: true,
            );
            final saved =
                await ref.read(devicesProvider.notifier).updateDevice(updated);
            if (!ctx.mounted) return;
            Navigator.pop(ctx);
            if (!mounted) return;
            setState(() => _device = saved);
            _showMessage('${saved.name} updated');
          }

          return AlertDialog(
            scrollable: true,
            title: const Text('Edit device'),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextField(
                  controller: nameController,
                  decoration: const InputDecoration(labelText: 'Name'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: hostController,
                  decoration: InputDecoration(
                    labelText: 'IP address or hostname',
                    errorText: errorText,
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: portController,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(
                    labelText: 'AMT port',
                    helperText: 'TLS: 16993, HTTP: 16992',
                  ),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('TLS'),
                  value: useTls,
                  onChanged: (value) {
                    setDialogState(() {
                      useTls = value;
                      portController.text = value ? '16993' : '16992';
                    });
                  },
                ),
              ],
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('Cancel'),
              ),
              FilledButton(
                onPressed: submit,
                child: const Text('Save'),
              ),
            ],
          );
        },
      ),
    );
  }

  void _showDeleteDialog(BuildContext context) {
    final target = device;
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        scrollable: true,
        title: Text(FlowText.remove.of(ctx)),
        content: Text(
            'Remove ${target.name} (${target.ipAddress}:${target.managementPort})? '
            'This also deletes the saved credentials for this device.'),
        actions: [
          TextButton(
            autofocus: true,
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton.tonal(
            onPressed: () async {
              Navigator.pop(ctx);
              try {
                final relayRemoved = await _amtService.deleteDevice(target);
                if (!mounted) return;
                await ref
                    .read(devicesProvider.notifier)
                    .removeDevice(target.id);
                if (context.mounted) Navigator.pop(context);
                _showMessage(relayRemoved
                    ? '${target.name} removed'
                    : 'Removed ${target.name} from this app. Check whether it’s still on the relay.');
              } catch (_) {
                _showMessage(
                    'Refresh the device list to check whether ${target.name} was removed.');
              }
            },
            style: FilledButton.styleFrom(
                backgroundColor: Theme.of(ctx).colorScheme.error,
                foregroundColor: Theme.of(ctx).colorScheme.onError),
            child: const Text('Remove'),
          ),
        ],
      ),
    );
  }
}
