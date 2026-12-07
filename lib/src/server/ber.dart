import 'dart:convert';
import 'dart:typed_data';

/// Thrown when BER data can not be decoded.
class BerDecodingException implements Exception {
  final String message;
  BerDecodingException(this.message);

  @override
  String toString() => 'BerDecodingException: $message';
}

/// A decoded BER element (tag, length, value).
///
/// This is a minimal, allocation-light BER reader used by the LDAP server to
/// decode client requests. Only definite lengths and single byte tags are
/// supported, which is all that LDAP (RFC 4511 section 5.1) allows.
class BerElement {
  /// The identifier octet (class, constructed bit and tag number).
  final int tag;

  /// The content octets.
  final Uint8List content;

  BerElement(this.tag, this.content);

  /// True if this element is constructed (has nested elements).
  bool get isConstructed => (tag & 0x20) != 0;

  List<BerElement>? _children;

  /// The nested elements of a constructed element.
  List<BerElement> get children => _children ??= decodeAll(content);

  /// The content decoded as an INTEGER / ENUMERATED (two's complement).
  int get asInt {
    if (content.isEmpty) throw BerDecodingException('empty integer');
    if (content.length > 8) throw BerDecodingException('integer too large');
    var v = (content[0] & 0x80) != 0 ? -1 : 0;
    for (var b in content) {
      v = (v << 8) | b;
    }
    return v;
  }

  /// The content decoded as a BOOLEAN.
  bool get asBool {
    if (content.length != 1) throw BerDecodingException('bad boolean');
    return content[0] != 0;
  }

  /// The content decoded as UTF-8 (malformed sequences are replaced).
  String get asString => utf8.decode(content, allowMalformed: true);

  /// The context-specific tag number (0-30) of this element.
  int get tagNumber => tag & 0x1f;

  /// Returns the total length (header + content) of the BER element at the
  /// start of [buffer], or null if [buffer] does not hold a complete header
  /// yet.
  static int? encodedLength(List<int> buffer, [int offset = 0]) {
    if (buffer.length - offset < 2) return null;
    if ((buffer[offset] & 0x1f) == 0x1f) {
      throw BerDecodingException('multi byte tags are not supported');
    }
    var l = buffer[offset + 1];
    if (l < 0x80) return 2 + l;
    var n = l & 0x7f;
    if (n == 0) throw BerDecodingException('indefinite length not allowed');
    if (n > 4) throw BerDecodingException('length too large');
    if (buffer.length - offset < 2 + n) return null;
    var len = 0;
    for (var i = 0; i < n; ++i) {
      len = (len << 8) | buffer[offset + 2 + i];
    }
    return 2 + n + len;
  }

  /// Decodes a single element that spans all of [bytes].
  static BerElement decode(Uint8List bytes) {
    var all = decodeAll(bytes);
    if (all.length != 1) {
      throw BerDecodingException('expected one element, got ${all.length}');
    }
    return all.first;
  }

  /// Decodes a concatenation of elements.
  static List<BerElement> decodeAll(Uint8List bytes) {
    var result = <BerElement>[];
    var i = 0;
    while (i < bytes.length) {
      var total = encodedLength(bytes, i);
      if (total == null || i + total > bytes.length) {
        throw BerDecodingException('truncated element at offset $i');
      }
      var tag = bytes[i];
      var l = bytes[i + 1];
      var header = l < 0x80 ? 2 : 2 + (l & 0x7f);
      result.add(BerElement(
          tag, Uint8List.sublistView(bytes, i + header, i + total)));
      i += total;
    }
    return result;
  }

  @override
  String toString() =>
      'BerElement(0x${tag.toRadixString(16)}, ${content.length} bytes)';
}
