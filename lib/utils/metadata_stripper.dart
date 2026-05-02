import 'dart:typed_data';

/// Strips EXIF / XMP / IPTC / ICC metadata from JPEG and PNG files.
///
/// This prevents leaking GPS coordinates, camera model, timestamps,
/// and other identifying information when sharing images over DRØGR.
///
/// No external dependencies — operates directly on raw bytes.
class MetadataStripper {
  MetadataStripper._();

  /// Strip metadata from [data] if it is a recognised image format.
  /// Returns the scrubbed bytes, or the original bytes unchanged if
  /// the format is not JPEG/PNG.
  static Uint8List strip(Uint8List data) {
    if (_isJpeg(data)) return _stripJpeg(data);
    if (_isPng(data)) return _stripPng(data);
    return data; // unknown format — pass through untouched
  }

  // ── JPEG ────────────────────────────────────────────────────────────────

  static bool _isJpeg(Uint8List d) =>
      d.length >= 2 && d[0] == 0xFF && d[1] == 0xD8;

  /// Walk the JPEG marker chain and drop APP1 (EXIF/XMP), APP2 (ICC),
  /// APP13 (IPTC), and APP12 segments.  Keep everything else.
  static Uint8List _stripJpeg(Uint8List data) {
    final out = BytesBuilder(copy: false);
    int i = 0;

    // Copy SOI (FF D8).
    out.add(data.sublist(0, 2));
    i = 2;

    while (i < data.length - 1) {
      if (data[i] != 0xFF) {
        // Reached image data outside marker structure — copy the rest.
        out.add(data.sublist(i));
        break;
      }

      final marker = data[i + 1];

      // Standalone markers (no length field).
      if (marker == 0xD8 || marker == 0xD9 || (marker >= 0xD0 && marker <= 0xD7)) {
        out.addByte(data[i]);
        out.addByte(marker);
        i += 2;
        continue;
      }

      // SOS (FF DA) — start of scan.  Everything after is entropy-coded
      // image data; copy it verbatim until EOI.
      if (marker == 0xDA) {
        out.add(data.sublist(i));
        break;
      }

      // All other markers have a 2-byte big-endian length right after the
      // marker code.  The length includes itself but not the FF XX prefix.
      if (i + 3 >= data.length) {
        out.add(data.sublist(i));
        break;
      }

      final segLen = (data[i + 2] << 8) | data[i + 3];
      final segEnd = i + 2 + segLen;

      // Decide whether to keep this segment.
      const stripMarkers = <int>{
        0xE1, // APP1  — EXIF, XMP
        0xE2, // APP2  — ICC colour profile
        0xEC, // APP12 — Ducky / picture info
        0xED, // APP13 — IPTC / Photoshop IRB
      };

      if (stripMarkers.contains(marker)) {
        // Skip the entire segment.
        i = segEnd;
      } else {
        // Copy marker + payload.
        final end = segEnd.clamp(0, data.length);
        out.add(data.sublist(i, end));
        i = end;
      }
    }

    return out.toBytes();
  }

  // ── PNG ─────────────────────────────────────────────────────────────────

  static bool _isPng(Uint8List d) =>
      d.length >= 8 &&
      d[0] == 0x89 &&
      d[1] == 0x50 &&
      d[2] == 0x4E &&
      d[3] == 0x47;

  /// Walk PNG chunks and drop tEXt, iTXt, zTXt, eXIf.
  static Uint8List _stripPng(Uint8List data) {
    final out = BytesBuilder(copy: false);

    // Copy the 8-byte PNG signature.
    out.add(data.sublist(0, 8));
    int i = 8;

    const stripTypes = <String>{
      'tEXt', // uncompressed text (often contains metadata)
      'iTXt', // international text
      'zTXt', // compressed text
      'eXIf', // EXIF data (PNG 1.5+)
    };

    while (i + 8 <= data.length) {
      // Each chunk: [4-byte length] [4-byte type] [data] [4-byte CRC]
      final chunkLen = (data[i] << 24) | (data[i + 1] << 16) |
          (data[i + 2] << 8) | data[i + 3];
      final type = String.fromCharCodes(data.sublist(i + 4, i + 8));
      final totalLen = 4 + 4 + chunkLen + 4; // length + type + data + CRC

      if (i + totalLen > data.length) {
        // Truncated chunk — copy remainder as-is.
        out.add(data.sublist(i));
        break;
      }

      if (!stripTypes.contains(type)) {
        out.add(data.sublist(i, i + totalLen));
      }

      i += totalLen;

      // IEND marks end of file.
      if (type == 'IEND') break;
    }

    return out.toBytes();
  }
}
