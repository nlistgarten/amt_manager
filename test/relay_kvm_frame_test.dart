import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:amt_manager/services/relay_kvm_frame.dart';

Uint8List relayFrame({
  int width = 2,
  int height = 1,
  int sequence = 7,
  List<int>? rgba,
  List<int> magic = const [0x4b, 0x56, 0x4d, 0x31],
}) {
  final pixels = rgba ?? const [0xe0, 0, 0, 255, 0, 0xe0, 0, 255];
  final frame = Uint8List(20 + pixels.length);
  frame.setRange(0, 4, magic);
  final header = ByteData.sublistView(frame);
  header.setUint32(4, width);
  header.setUint32(8, height);
  header.setUint64(12, sequence);
  frame.setRange(20, frame.length, pixels);
  return frame;
}

void main() {
  group('RelayKvmFrame', () {
    test('decodes the documented KVM1 header and RGBA payload', () {
      final picture = RelayKvmFrame.decode(relayFrame(sequence: 42));
      expect(picture, isNotNull);
      expect(picture!.width, 2);
      expect(picture.height, 1);
      expect(picture.sequence, 42);
      expect(picture.keyframe, isFalse);
      expect(picture.rgba, [0xe0, 0, 0, 255, 0, 0xe0, 0, 255]);
    });

    test('decodes a Uint8List view with a non-zero offset', () {
      final payload = relayFrame(sequence: 9);
      final backing = Uint8List(5 + payload.length + 3);
      backing.setRange(5, 5 + payload.length, payload);
      final view =
          Uint8List.sublistView(backing, 5, 5 + payload.length);
      final picture = RelayKvmFrame.decode(view);
      expect(picture, isNotNull);
      expect(picture!.sequence, 9);
      expect(picture.rgba, [0xe0, 0, 0, 255, 0, 0xe0, 0, 255]);
    });

    test('decodes a sequence above 32 bits', () {
      final sequence = (1 << 32) | 42;
      final picture = RelayKvmFrame.decode(relayFrame(sequence: sequence));
      expect(picture, isNotNull);
      expect(picture!.sequence, sequence);
    });

    test('rejects a short header or wrong magic', () {
      expect(RelayKvmFrame.decode(const []), isNull);
      expect(RelayKvmFrame.decode(List<int>.filled(19, 0)), isNull);
      final payload = relayFrame();
      for (var i = 0; i < 4; i++) {
        final magic = [0x4b, 0x56, 0x4d, 0x31];
        magic[i] ^= 1;
        expect(RelayKvmFrame.decode(relayFrame(magic: magic)), isNull);
      }
      expect(RelayKvmFrame.decode(payload.sublist(0, 4)), isNull);
    });

    test('rejects zero, oversized, and over-budget dimensions', () {
      expect(RelayKvmFrame.decode(relayFrame(width: 0, rgba: const [])),
          isNull);
      expect(RelayKvmFrame.decode(relayFrame(height: 0, rgba: const [])),
          isNull);
      expect(
          RelayKvmFrame.decode(
              relayFrame(width: RelayKvmFrame.maxDimension + 1)),
          isNull);
      expect(
          RelayKvmFrame.decode(
              relayFrame(height: RelayKvmFrame.maxDimension + 1)),
          isNull);
      // Header only: the pixel budget is checked before the payload length.
      expect(
          RelayKvmFrame.decode(
              relayFrame(width: 8192, height: 4097, rgba: const [])),
          isNull);
    });

    test('rejects payload length mismatches', () {
      final valid = relayFrame();
      expect(RelayKvmFrame.decode(valid.sublist(0, valid.length - 1)), isNull);
      expect(
          RelayKvmFrame.decode([...valid, 0]),
          isNull);
      expect(
          RelayKvmFrame.decode(
              relayFrame(width: 2, height: 2, rgba: const [0, 0, 0, 0])),
          isNull);
    });
  });
}
