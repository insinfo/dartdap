import 'dart:convert';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';

import '../core/dn.dart';
import '../core/filter.dart';
import 'distinguished_name.dart';
import 'in_memory_directory.dart';
import 'ldap_entry.dart';
import 'schema/matching.dart';

/// A custom extensible match rule.
///
/// Called for `(attr:rule:=value)` filters. [attribute] is null when the
/// filter has no attribute. Return true / false, or null for Undefined.
typedef ExtensibleMatcher = bool? Function(
    InMemoryDirectory directory, LdapEntry entry, String? attribute, Uint8List value);

/// Well known matching rule OIDs.
class MatchingRules {
  /// Active Directory LDAP_MATCHING_RULE_IN_CHAIN (transitive DN chain).
  static const inChain = '1.2.840.113556.1.4.1941';

  /// Active Directory LDAP_MATCHING_RULE_BIT_AND.
  static const bitAnd = '1.2.840.113556.1.4.803';

  /// Active Directory LDAP_MATCHING_RULE_BIT_OR.
  static const bitOr = '1.2.840.113556.1.4.804';

  static const distinguishedNameMatch = '2.5.13.1';
  static const caseIgnoreMatch = '2.5.13.2';
  static const caseExactMatch = '2.5.13.5';
  static const integerMatch = '2.5.13.14';
  static const octetStringMatch = '2.5.13.17';
}

/// Evaluates search filters against entries of an [InMemoryDirectory],
/// with three-valued logic (RFC 4511 section 4.5.1.7): `true`, `false` or
/// `null` (Undefined).
///
/// Matching: values are compared with the matcher of the attribute
/// ([InMemoryDirectory.matcherFor]): without a schema, caseIgnoreMatch
/// (trimmed, spaces collapsed, case insensitive), except attributes in
/// [InMemoryDirectory.caseExactAttributes] (byte-wise) and
/// [InMemoryDirectory.dnAttributes] (distinguishedNameMatch); with a
/// schema, the matching rules of the schema. Ordering filters use the
/// schema ORDERING rule, or compare integers numerically when both sides
/// are integers. Approximate filters (`~=`) compare words by their Soundex
/// code ([ApproximateMatch]).
class FilterEvaluator {
  final InMemoryDirectory directory;
  FilterEvaluator(this.directory);

  /// True only if [filter] evaluates to TRUE for [entry].
  bool matches(Filter filter, LdapEntry entry) => evaluate(filter, entry) == true;

  /// Evaluates [filter]. Returns null for Undefined.
  bool? evaluate(Filter filter, LdapEntry entry) {
    switch (filter.filterType) {
      case Filter.TYPE_AND:
        var result = true;
        for (var f in filter.subFilters) {
          var r = evaluate(f, entry);
          if (r == false) return false;
          if (r == null) result = false;
        }
        return result ? true : null;
      case Filter.TYPE_OR:
        var undefined = false;
        for (var f in filter.subFilters) {
          var r = evaluate(f, entry);
          if (r == true) return true;
          if (r == null) undefined = true;
        }
        return undefined ? null : false;
      case Filter.TYPE_NOT:
        var r = evaluate(filter.subFilters.first, entry);
        return r == null ? null : !r;
      case Filter.TYPE_PRESENCE:
        return _values(entry, filter.attributeName!).isNotEmpty;
      case Filter.TYPE_EQUALITY:
        return _anyValue(entry, filter.attributeName!,
            (v) => valuesEqual(filter.attributeName!, v, assertionBytes(filter.assertionValue)));
      case Filter.TYPE_APPROXIMATE_MATCH:
        var a = assertionBytes(filter.assertionValue);
        var m = directory.matcherFor(filter.attributeName!);
        return _anyValue(entry, filter.attributeName!, (v) => m.equals(v, a) || ApproximateMatch.matches(v, a));
      case Filter.TYPE_GREATER_OR_EQUAL:
        return _anyValue(entry, filter.attributeName!,
            (v) => compareValues(filter.attributeName!, v, assertionBytes(filter.assertionValue)) >= 0);
      case Filter.TYPE_LESS_OR_EQUAL:
        return _anyValue(entry, filter.attributeName!,
            (v) => compareValues(filter.attributeName!, v, assertionBytes(filter.assertionValue)) <= 0);
      case Filter.TYPE_SUBSTRING:
        var s = filter as SubstringFilter;
        return _anyValue(entry, s.attributeName!, (v) => _substring(s, v));
      case Filter.TYPE_EXTENSIBLE_MATCH:
        return _extensible(filter as ExtensibleMatchFilter, entry);
      default:
        return null;
    }
  }

  /// The raw bytes of a filter assertion value ([String] values are not
  /// unescaped: they are taken as the literal value).
  static Uint8List assertionBytes(Object? value) {
    if (value is ASN1OctetString) return value.octets;
    if (value is DN) return value.octetString.octets;
    if (value is List<int>) return Uint8List.fromList(value);
    return utf8.encode('$value');
  }

  List<Uint8List> _values(LdapEntry entry, String attribute) {
    var name = _baseName(attribute);
    return directory.attributeValuesForMatching(entry, name);
  }

  // strip attribute options (cn;lang-en -> cn)
  static String _baseName(String a) {
    var i = a.indexOf(';');
    return i < 0 ? a : a.substring(0, i);
  }

  bool? _anyValue(LdapEntry entry, String attribute, bool Function(Uint8List) test) {
    var values = _values(entry, attribute);
    if (values.isEmpty) return false;
    return values.any(test);
  }

  /// Equality of two values of [attribute] according to its matching rule.
  bool valuesEqual(String attribute, List<int> a, List<int> b) => directory.matcherFor(attribute).equals(a, b);

  /// Ordering of two values: the schema ORDERING rule when there is one;
  /// otherwise numeric if both are integers, else caseIgnore (or byte-wise
  /// for case exact attributes) string ordering.
  int compareValues(String attribute, List<int> a, List<int> b) {
    var ordering = directory.orderingMatcherFor(attribute);
    if (ordering != null) return ordering.compare(a, b);
    var sa = utf8.decode(a, allowMalformed: true).trim();
    var sb = utf8.decode(b, allowMalformed: true).trim();
    var ia = BigInt.tryParse(sa);
    var ib = BigInt.tryParse(sb);
    if (ia != null && ib != null) return ia.compareTo(ib);
    if (directory.caseExactAttributes.contains(_baseName(attribute).toLowerCase())) {
      return sa.compareTo(sb);
    }
    return AttributeTypeAndValue.normalizeValue(sa).compareTo(AttributeTypeAndValue.normalizeValue(sb));
  }

  bool _substring(SubstringFilter f, Uint8List value) {
    var m = directory.substringMatcherFor(f.attributeName!);
    if (m != null) return m.matchesSubstring(value, f.initial, f.any, f.finalString);
    var exact = directory.caseExactAttributes.contains(_baseName(f.attributeName!).toLowerCase());
    String norm(String s) => exact ? s : s.replaceAll(RegExp(r'\s+'), ' ').toLowerCase();
    var v = norm(utf8.decode(value, allowMalformed: true).trim());
    var pos = 0;
    if (f.initial != null) {
      var i = norm(f.initial!);
      if (!v.startsWith(i)) return false;
      pos = i.length;
    }
    for (var a in f.any) {
      var n = norm(a);
      var idx = v.indexOf(n, pos);
      if (idx < 0) return false;
      pos = idx + n.length;
    }
    if (f.finalString != null) {
      var fin = norm(f.finalString!);
      if (v.length - pos < fin.length || !v.endsWith(fin)) return false;
    }
    return true;
  }

  bool? _extensible(ExtensibleMatchFilter f, LdapEntry entry) {
    var value = Uint8List.fromList(f.matchValueBytes);
    var attr = f.attributeName;
    var rule = f.matchingRule?.toLowerCase();

    bool? result;
    if (rule == null) {
      result = attr == null ? null : _anyValue(entry, attr, (v) => valuesEqual(attr, v, value));
    } else {
      var custom = directory.matchingRules[rule];
      if (custom != null) {
        result = custom(directory, entry, attr, value);
      } else {
        switch (rule) {
          case MatchingRules.inChain:
            if (attr == null) return null;
            result = _inChain(entry, attr, utf8.decode(value, allowMalformed: true));
            break;
          case MatchingRules.bitAnd:
          case MatchingRules.bitOr:
            if (attr == null) return null;
            var mask = BigInt.tryParse(utf8.decode(value).trim());
            if (mask == null) return null;
            result = _anyValue(entry, attr, (v) {
              var n = BigInt.tryParse(utf8.decode(v, allowMalformed: true).trim());
              if (n == null) return false;
              return rule == MatchingRules.bitAnd ? (n & mask) == mask : (n & mask) != BigInt.zero;
            });
            break;
          default:
            var cmp = _simpleRule(rule) ?? _schemaRule(rule);
            if (cmp == null) return null; // unknown matching rule: Undefined
            if (attr != null) {
              result = _anyValue(entry, attr, (v) => cmp(v, value));
            } else {
              result = entry.attributes.any((a) => a.values.any((v) => cmp(v, value)));
            }
        }
      }
    }
    if (result != true && f.dnAttributes) {
      // also match the attributes of the entry's DN (RFC 4511 4.5.1.7.7)
      var cmp = rule == null ? null : _simpleRule(rule) ?? _schemaRule(rule);
      for (var rdn in entry.parsedDn.rdns) {
        for (var ava in rdn.components) {
          if (attr != null && ava.type.toLowerCase() != attr.toLowerCase()) continue;
          var v = utf8.encode(ava.value);
          var ok = cmp != null ? cmp(v, value) : valuesEqual(attr ?? ava.type, v, value);
          if (ok) return true;
        }
      }
    }
    return result;
  }

  static bool Function(List<int>, List<int>)? _schemaRule(String rule) {
    var m = ValueMatcher.forRule(rule);
    return m?.equals;
  }

  static bool Function(List<int>, List<int>)? _simpleRule(String rule) {
    switch (rule) {
      case MatchingRules.caseIgnoreMatch:
      case 'caseignorematch':
        return (a, b) =>
            AttributeTypeAndValue.normalizeValue(utf8.decode(a, allowMalformed: true)) ==
            AttributeTypeAndValue.normalizeValue(utf8.decode(b, allowMalformed: true));
      case MatchingRules.caseExactMatch:
      case 'caseexactmatch':
        return (a, b) => utf8.decode(a, allowMalformed: true).trim() == utf8.decode(b, allowMalformed: true).trim();
      case MatchingRules.octetStringMatch:
      case 'octetstringmatch':
        return ldapBytesEqual;
      case MatchingRules.distinguishedNameMatch:
      case 'distinguishednamematch':
        return (a, b) => DistinguishedName.equal(
            utf8.decode(a, allowMalformed: true), utf8.decode(b, allowMalformed: true));
      case MatchingRules.integerMatch:
      case 'integermatch':
        return (a, b) {
          var x = BigInt.tryParse(utf8.decode(a, allowMalformed: true).trim());
          var y = BigInt.tryParse(utf8.decode(b, allowMalformed: true).trim());
          return x != null && x == y;
        };
    }
    return null;
  }

  // LDAP_MATCHING_RULE_IN_CHAIN: follow the DN values of [attribute]
  // transitively, starting at [entry], looking for [target].
  bool _inChain(LdapEntry entry, String attribute, String target) {
    String norm(String dn) {
      try {
        return DistinguishedName.normalize(dn);
      } on InvalidDnException {
        return dn.toLowerCase();
      }
    }

    var wanted = norm(target);
    var visited = <String>{norm(entry.dn)};
    var queue = <String>[];
    void enqueue(LdapEntry e) {
      for (var v in directory.attributeValuesForMatching(e, attribute)) {
        var dn = utf8.decode(v, allowMalformed: true);
        var n = norm(dn);
        if (n == wanted) {
          queue.clear();
          visited.add(wanted);
          throw _Found();
        }
        if (visited.add(n)) queue.add(dn);
      }
    }

    try {
      enqueue(entry);
      while (queue.isNotEmpty) {
        var next = directory.getEntryRef(queue.removeAt(0));
        if (next != null) enqueue(next);
      }
    } on _Found {
      return true;
    }
    return false;
  }
}

class _Found implements Exception {}
