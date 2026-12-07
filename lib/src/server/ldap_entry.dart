import 'dart:convert';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';

import 'distinguished_name.dart';

/// Converts a value given as a [String] (UTF-8), `List<int>`,
/// [ASN1OctetString] or any other object (its `toString()`) to bytes.
Uint8List ldapValueBytes(Object value) {
  if (value is Uint8List) return value;
  if (value is List<int>) return Uint8List.fromList(value);
  if (value is ASN1OctetString) return value.octets;
  return utf8.encode(value.toString());
}

/// An attribute of an [LdapEntry]: a name (as originally written) and its
/// raw values.
class LdapAttribute {
  /// The attribute name, with the original case (e.g. `sAMAccountName`).
  final String name;

  /// The raw values.
  final List<Uint8List> values;

  LdapAttribute(this.name, [List<Uint8List>? values]) : values = values ?? [];

  /// Creates an attribute from values given as String / bytes.
  factory LdapAttribute.of(String name, Object values) {
    var l = <Uint8List>[];
    if (values is Iterable && values is! List<int>) {
      for (var v in values) {
        l.add(ldapValueBytes(v as Object));
      }
    } else {
      l.add(ldapValueBytes(values));
    }
    return LdapAttribute(name, l);
  }

  /// The values decoded as UTF-8.
  List<String> get stringValues =>
      values.map((v) => utf8.decode(v, allowMalformed: true)).toList();

  /// The first value as UTF-8, or null.
  String? get stringValue =>
      values.isEmpty ? null : utf8.decode(values.first, allowMalformed: true);

  LdapAttribute copy() =>
      LdapAttribute(name, values.map((v) => Uint8List.fromList(v)).toList());

  @override
  String toString() => '$name: $stringValues';
}

/// A directory entry: a DN and a set of attributes.
///
/// Attribute names are case insensitive for lookups, but the name used when
/// the attribute was first stored is kept and returned to clients.
class LdapEntry {
  String _dn;
  DistinguishedName? _parsedDn;
  final Map<String, LdapAttribute> _attributes = {};

  /// Creates an entry. [attributes] maps names to a value or a list of values,
  /// each a [String], `List<int>` or [ASN1OctetString].
  LdapEntry(String dn, [Map<String, Object> attributes = const {}]) : _dn = dn {
    attributes.forEach((k, v) => addValues(k, v));
  }

  /// The DN as given.
  String get dn => _dn;
  set dn(String value) {
    _dn = value;
    _parsedDn = null;
  }

  /// The parsed DN.
  DistinguishedName get parsedDn => _parsedDn ??= DistinguishedName.parse(_dn);

  /// The attributes, in insertion order.
  Iterable<LdapAttribute> get attributes => _attributes.values;

  /// The attribute names, with their original case.
  Iterable<String> get attributeNames => _attributes.values.map((a) => a.name);

  /// The attribute named [name] (case insensitive), or null.
  LdapAttribute? get(String name) => _attributes[name.toLowerCase()];

  bool hasAttribute(String name) =>
      _attributes[name.toLowerCase()]?.values.isNotEmpty ?? false;

  /// All values of [name] as UTF-8 strings (empty if absent).
  List<String> getStrings(String name) => get(name)?.stringValues ?? const [];

  /// The first value of [name] as a UTF-8 string, or null.
  String? getString(String name) => get(name)?.stringValue;

  /// The first value of [name] as bytes, or null.
  Uint8List? getBytes(String name) {
    var a = get(name);
    return a == null || a.values.isEmpty ? null : a.values.first;
  }

  /// True if the entry has the object class [objectClass] (case insensitive).
  bool hasObjectClass(String objectClass) => getStrings('objectClass')
      .any((v) => v.toLowerCase() == objectClass.toLowerCase());

  /// Replaces the values of [name]. [values] may be a single value or a list.
  /// An empty list removes the attribute. If the attribute already exists its
  /// original name is kept.
  void setAttribute(String name, Object values) {
    var a = LdapAttribute.of(name, values);
    if (a.values.isEmpty) {
      removeAttribute(name);
      return;
    }
    var old = _attributes[name.toLowerCase()];
    _attributes[name.toLowerCase()] =
        old == null ? a : LdapAttribute(old.name, a.values);
  }

  /// Adds values (byte-wise duplicates are ignored).
  void addValues(String name, Object values) {
    var a = LdapAttribute.of(name, values);
    var key = name.toLowerCase();
    var existing = _attributes.putIfAbsent(key, () => LdapAttribute(name));
    for (var v in a.values) {
      if (!existing.values.any((e) => _bytesEqual(e, v))) existing.values.add(v);
    }
    if (existing.values.isEmpty) _attributes.remove(key);
  }

  /// Removes the attribute [name]. Returns true if it existed.
  bool removeAttribute(String name) =>
      _attributes.remove(name.toLowerCase()) != null;

  /// Puts an [LdapAttribute] as is (replacing an existing one).
  void putAttribute(LdapAttribute attribute) {
    if (attribute.values.isEmpty) {
      removeAttribute(attribute.name);
    } else {
      _attributes[attribute.name.toLowerCase()] = attribute;
    }
  }

  /// A deep copy.
  LdapEntry copy() {
    var e = LdapEntry(_dn);
    e._parsedDn = _parsedDn;
    for (var a in _attributes.entries) {
      e._attributes[a.key] = a.value.copy();
    }
    return e;
  }

  @override
  String toString() => 'LdapEntry($_dn, ${_attributes.values.toList()})';
}

bool _bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; ++i) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Byte-wise equality of two values.
bool ldapBytesEqual(List<int> a, List<int> b) => _bytesEqual(a, b);
