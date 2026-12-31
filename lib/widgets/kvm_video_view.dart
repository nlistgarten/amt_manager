import 'dart:async';
import 'dart:ui' as ui;
import 'package:material_ui/material_ui.dart';

import '../services/h264_decoder_service.dart';
import '../services/kvm_service.dart';

/// Use the dimensions of the displayed frame on both direct and relay paths.
class KvmVideoView extends StatefulWidget {
  final KvmService service;
  final Widget Function(Size, Widget) desktop;

  const KvmVideoView({super.key, required this.service, required this.desktop});

  @override
  State<KvmVideoView> createState() => _KvmVideoViewState();
}

class _KvmVideoViewState extends State<KvmVideoView> {
  late final StreamSubscription<DecodedPicture> _sub;
  ui.Image? _image;
  int _received = 0, _shown = 0;

  @override
  void initState() {
    super.initState();
    _sub = widget.service.decodedFrames.listen(_onFrame, onDone: () {
      if (!mounted) return;
      // Discard an outstanding conversion too so a closed session cannot
      // leave a stale desktop visible.
      _shown = _received;
      _image?.dispose();
      setState(() => _image = null);
    });
  }

  @override
  void dispose() {
    _sub.cancel();
    _image?.dispose();
    super.dispose();
  }

  void _onFrame(DecodedPicture picture) {
    final number = ++_received;
    ui.decodeImageFromPixels(
        picture.rgba, picture.width, picture.height, ui.PixelFormat.rgba8888,
        (image) {
      if (!mounted || number <= _shown) {
        image.dispose();
        return;
      }
      _shown = number;
      _image?.dispose();
      setState(() => _image = image);
    });
  }

  @override
  Widget build(BuildContext context) {
    final image = _image;
    final service = widget.service;
    return Stack(fit: StackFit.expand, children: [
      if (image != null)
        widget.desktop(Size(image.width.toDouble(), image.height.toDouble()),
            RawImage(image: image, filterQuality: FilterQuality.low))
      else
        Center(
            child: Text('Waiting for video…',
                textAlign: TextAlign.center,
                style: const TextStyle(color: Colors.white70))),
      Positioned(
          left: 8,
          bottom: 8,
          right: 8,
          child: IgnorePointer(
              child: StreamBuilder<DecodedPicture>(
            stream: service.decodedFrames,
            builder: (context, snapshot) {
              final frame = snapshot.data;
              if (frame == null) return const SizedBox.shrink();
              return Align(
                  alignment: Alignment.bottomLeft,
                  child: ColoredBox(
                      color: Colors.black54,
                      child: Padding(
                          padding: const EdgeInsets.all(5),
                          child: Text(
                              'Frame ${service.frameCount} · '
                              '${frame.width}x${frame.height} · '
                              '${frame.rgba.length} bytes',
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                  color: Colors.white70, fontSize: 12)))));
            },
          ))),
    ]);
  }
}
