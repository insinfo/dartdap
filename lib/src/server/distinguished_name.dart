import 'dart:convert';

/// Thrown when a DN string is not valid (RFC 4514).
class InvalidDnException implements Exception {
  final String message;
  InvalidDnException(this.message);

  @override
  String toString() => 'InvalidDnException: $message';
}

/// One `type=value` pair of an RDN.
class AttributeTypeAndValue {
  /// Attribute type as written (e.g. `CN`).
  final String type;

  /// Unescaped attribute value. For a `#hex` value this is the hex string
  /// including the `#`.
  final String value;

  const AttributeTypeAndValue(this.type, this.value);

  /// Normalized form: lower case type, lower case value with runs of spaces
  /// collapsed (caseIgnoreMatch), escaped as in RFC 4514.
  String get normalized =>
      '${type.toLowerCase()}=${escapeDnValue(normalizeValue(value))}';

  @override
  String toString() => '$type=${escapeDnValue(value)}';

  /// caseIgnore normalization: trim, collapse spaces and lower case.
  static String normalizeValue(String v) =>
      v.trim().replaceAll(RegExp(r'\s+'), ' ').toLowerCase();
}

/// A relative distinguished name: one or more `type=value` pairs joined by
/// `+`.
class RelativeDistinguishedName {
  final List<AttributeTypeAndValue> components;

  RelativeDistinguishedName(this.components) {
    if (components.isEmpty) throw InvalidDnException('empty RDN');
  }

  /// Creates a single valued RDN.
  factory RelativeDistinguishedName.single(String type, String value) =>
      RelativeDistinguishedName([AttributeTypeAndValue(type, value)]);

  /// Parses a RDN string such as `cn=John` or `cn=John+uid=jd`.
  factory RelativeDistinguishedName.parse(String rdn) {
    var dn = DistinguishedName.parse(rdn);
    if (dn.rdns.length != 1) throw InvalidDnException('not a single RDN: $rdn');
    return dn.rdns.first;
  }

  /// Normalized form (components sorted, see [AttributeTypeAndValue.normalized]).
  String get normalized {
    var l = components.map((c) => c.normalized).toList()..sort();
    return l.join('+');
  }

  @override
  bool operator ==(Object other) =>
      other is RelativeDistinguishedName && other.normalized == normalized;

  @override
  int get hashCode => normalized.hashCode;

  @override
  String toString() => components.join('+');
}

/// An LDAP distinguished name, parsed according to RFC 4514.
///
/// Equality ([==]) uses the [normalized] form, so
/// `CN=John Smith, OU=People,DC=Example` equals `cn=john smith,ou=people,dc=example`.
class DistinguishedName {
  /// The RDNs, from the leaf (first) to the root (last).
  final List<RelativeDistinguishedName> rdns;

  String? _original;
  String? _normalized;

  DistinguishedName(this.rdns, [this._original]);

  /// The root DSE / empty DN.
  static final DistinguishedName empty = DistinguishedName(const [], '');

  /// Parses an RFC 4514 string. Accepts `,` or `;` as RDN separators,
  /// spaces around separators, backslash escapes (`\,` and `\2C`), and
  /// `#hex` values.
  factory DistinguishedName.parse(String dn) =>
      DistinguishedName(_DnParser(dn).parse(), dn);

  /// Normalizes a DN string (see [normalized]).
  static String normalize(String dn) => DistinguishedName.parse(dn).normalized;

  /// Returns true if [a] and [b] are the same DN. Invalid DNs are compared
  /// as case insensitive strings.
  static bool equal(String a, String b) {
    try {
      return normalize(a) == normalize(b);
    } on InvalidDnException {
      return a.toLowerCase() == b.toLowerCase();
    }
  }

  bool get isEmpty => rdns.isEmpty;

  /// The leaf RDN.
  RelativeDistinguishedName get rdn => rdns.first;

  /// The parent DN, or null for the empty DN.
  DistinguishedName? get parent => rdns.isEmpty
      ? null
      : DistinguishedName(rdns.sublist(1));

  /// A child of this DN with the given [rdn].
  DistinguishedName child(RelativeDistinguishedName rdn) =>
      DistinguishedName([rdn, ...rdns]);

  /// True if this DN is [other] or below it (when [strict] is false), or
  /// strictly below it (when [strict] is true).
  bool isDescendantOf(DistinguishedName other, {bool strict = false}) {
    var d = rdns.length - other.rdns.length;
    if (d < 0 || (strict && d == 0)) return false;
    for (var i = 0; i < other.rdns.length; ++i) {
      if (rdns[d + i] != other.rdns[i]) return false;
    }
    return true;
  }

  /// True if this DN is directly below [other].
  bool isChildOf(DistinguishedName other) =>
      rdns.length == other.rdns.length + 1 && isDescendantOf(other);

  /// Normalized string form: lower case types and values, sorted
  /// multi-valued RDNs, minimal escaping, no spaces around separators.
  String get normalized => _normalized ??= rdns.map((r) => r.normalized).join(',');

  @override
  bool operator ==(Object other) =>
      other is DistinguishedName && other.normalized == normalized;

  @override
  int get hashCode => normalized.hashCode;

  /// The original string if this DN was parsed, otherwise an RFC 4514 string.
  @override
  String toString() => _original ?? rdns.join(',');
}

/// Escapes a DN attribute value (RFC 4514 section 2.4).
String escapeDnValue(String value) {
  if (value.startsWith('#') && _isHexValue(value)) return value;
  var b = StringBuffer();
  for (var i = 0; i < value.length; i++) {
    var c = value[i];
    switch (c) {
      case ',':
      case '+':
      case '"':
      case '\\':
      case '<':
      case '>':
      case ';':
      case '=':
        b.write('\\$c');
        break;
      case '#':
        b.write(i == 0 ? '\\#' : c);
        break;
      case ' ':
        b.write(i == 0 || i == value.length - 1 ? '\\ ' : c);
        break;
      case '\u0000':
        b.write('\\00');
        break;
      default:
        b.write(c);
    }
  }
  return b.toString();
}

bool _isHexValue(String v) =>
    v.length > 1 && RegExp(r'^#([0-9a-fA-F]{2})+$').hasMatch(v);

class _DnParser {
  final String s;
  int i = 0;
  _DnParser(this.s);

  List<RelativeDistinguishedName> parse() {
    var rdns = <RelativeDistinguishedName>[];
    _skipSpaces();
    if (i >= s.length) return rdns;
    var avas = <AttributeTypeAndValue>[];
    while (true) {
      avas.add(_ava());
      _skipSpaces();
      if (i >= s.length) {
        rdns.add(RelativeDistinguishedName(avas));
        return rdns;
      }
      var c = s[i++];
      if (c == '+') {
        continue;
      } else if (c == ',' || c == ';') {
        rdns.add(RelativeDistinguishedName(avas));
        avas = <AttributeTypeAndValue>[];
      } else {
        throw InvalidDnException('unexpected "$c" at ${i - 1} in "$s"');
      }
    }
  }

  void _skipSpaces() {
    while (i < s.length && s[i] == ' ') {
      i++;
    }
  }

  AttributeTypeAndValue _ava() {
    _skipSpaces();
    var start = i;
    while (i < s.length && s[i] != '=') {
      if (s[i] == ',' || s[i] == '+' || s[i] == ';') {
        throw InvalidDnException('missing "=" in "$s"');
      }
      i++;
    }
    if (i >= s.length) throw InvalidDnException('missing "=" in "$s"');
    var type = s.substring(start, i).trim();
    if (type.isEmpty || !RegExp(r'^([A-Za-z][A-Za-z0-9-]*|[0-9]+(\.[0-9]+)*)$').hasMatch(type)) {
      throw InvalidDnException('bad attribute type "$type" in "$s"');
    }
    i++; // '='
    _skipSpaces();
    if (i < s.length && s[i] == '#') {
      var hs = i;
      i++;
      while (i < s.length && RegExp(r'[0-9a-fA-F]').hasMatch(s[i])) {
        i++;
      }
      var hex = s.substring(hs, i);
      _skipSpaces();
      return AttributeTypeAndValue(type, hex.toLowerCase());
    }
    var bytes = <int>[];
    var lastSignificant = 0; // length of bytes up to the last escaped / non space char
    while (i < s.length) {
      var c = s[i];
      if (c == ',' || c == '+' || c == ';') break;
      if (c == '\\') {
        if (i + 1 >= s.length) throw InvalidDnException('dangling "\\" in "$s"');
        var n = s[i + 1];
        if (i + 2 < s.length && _isHex(n) && _isHex(s[i + 2])) {
          bytes.add(int.parse(s.substring(i + 1, i + 3), radix: 16));
          i += 3;
        } else {
          bytes.addAll(utf8.encode(n));
          i += 2;
        }
        lastSignificant = bytes.length;
        continue;
      }
      if (c == '"' ) {
        throw InvalidDnException('unescaped quote in "$s"');
      }
      // handle surrogate pairs
      var cu = s.codeUnitAt(i);
      if (cu >= 0xD800 && cu <= 0xDBFF && i + 1 < s.length) {
        bytes.addAll(utf8.encode(s.substring(i, i + 2)));
        i += 2;
      } else {
        bytes.addAll(utf8.encode(c));
        i++;
      }
      if (c != ' ') lastSignificant = bytes.length;
    }
    var value = utf8.decode(bytes.sublist(0, lastSignificant), allowMalformed: true);
    return AttributeTypeAndValue(type, value);
  }

  static bool _isHex(String c) => RegExp(r'^[0-9a-fA-F]$').hasMatch(c);
}
