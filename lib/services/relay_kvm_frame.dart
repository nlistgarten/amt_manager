import 'dart:typed_data';

import 'h264_decoder_service.dart';

/// Decoder for binary KVM frames sent by the relay over WebSocket.
///
/// Wire layout (all integers big-endian):
///
/// | Offset | Size | Field |
/// | --- | --- | --- |
/// | 0 | 4 | ASCII magic `KVM1` (`0x4b 0x56 0x4d 0x31`) |
/// | 4 | 4 | `u32` width in pixels |
/// | 8 | 4 | `u32` height in pixels |
/// | 12 | 8 | `u64` frame sequence |
/// | 20 | width * height * 4 | row-major RGBA8888 pixels |
///
/// The relay decodes RFB tiles from the device in the Rust core and sends
/// these RGBA snapshots. Raw CIRA or AMT RUD bytes are not sent to clients.
class RelayKvmFrame {
  /// Required ASCII magic at the start of each binary frame.
  static const List<int> magic = [0x4b, 0x56, 0x4d, 0x31];

  /// Fixed header length before the RGBA pixel payload.
  static const int headerLength = 20;

  /// Maximum accepted desktop width or height, matching the Rust RFB client.
  static const int maxDimension = 8192;

  /// Maximum accepted pixel count (128 MiB RGBA), matching the Rust client.
  static const int maxPixels = 33554432;

  const RelayKvmFrame._();

  /// Decode one relay binary message, or return null when it is malformed.
  ///
  /// Rejects wrong magic, missing header, zero or oversized dimensions, a
  /// pixel count above [maxPixels], or a payload length that does not match
  /// `width * height * 4`.
  static DecodedPicture? decode(List<int> message) {
    if (message.length < headerLength) return null;
    for (var i = 0; i < magic.length; i++) {
      if (message[i] != magic[i]) return null;
    }
    final width = _readU32(message, 4);
    final height = _readU32(message, 8);
    if (width == 0 ||
        height == 0 ||
        width > maxDimension ||
        height > maxDimension) {
      return null;
    }
    final pixels = width * height;
    if (pixels > maxPixels) return null;
    final expected = headerLength + pixels * 4;
    if (message.length != expected) return null;
    final sequence = (_readU32(message, 12) << 32) | _readU32(message, 16);
    final rgba = message is Uint8List
        ? Uint8List.sublistView(message, headerLength)
        : Uint8List.fromList(message.sublist(headerLength));
    return DecodedPicture(
      width: width,
      height: height,
      rgba: rgba,
      sequence: sequence,
      keyframe: false,
    );
  }

  static int _readU32(List<int> bytes, int offset) =>
      (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
}
