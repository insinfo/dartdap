import 'package:asn1lib/asn1lib.dart';
import 'dn.dart';
import 'ldap_util.dart';
import 'ldap_exception.dart';

/// An LDAP search filter.
///
/// An LDAP search filter can be a single filter created using either of these
/// factory methods:
///
/// * [present] - matches if the entry contains the attribute
/// * [equals] - matches if an attribute has a given value
/// * [substring] - matches wildcard
/// * [approx] - matches if an attribute approximately has the value
/// * [greaterOrEquals] - matches if the value is greater than or equal
/// * [lessOrEquals] - matches if the entry has the attribute with a value that is less than or equal to the supplied value
/// * [extensible] - extensible match (RFC 4511 section 4.5.1, MatchingRuleAssertion)
///
/// Or it can be a compound filter that composes other filters created using
/// these factory methods:
///
/// * [not] - matches if its member filter does not match
/// * [and] - matches if all of its member filters match
/// * [or] - matches if at least one of its member filters match
///
/// The assertion value can be a [String], [ASN1OctetString], or [DN].

class Filter {
  final int _filterType;
  int get filterType => _filterType;

  // The assertion value for this filter.
  final dynamic _assertionValue;
  dynamic get assertionValue => _assertionValue;
  String? _attributeName;
  String? get attributeName => _attributeName;

  // nested filters
  late final List<Filter> _subFilters;
  List<Filter> get subFilters => _subFilters;

  // BER Types
  static const int TYPE_AND = 0xA0;
  static const int TYPE_OR = 0xA1;
  static const int TYPE_NOT = 0xA2;
  static const int TYPE_EQUALITY = 0xA3;
  static const int TYPE_SUBSTRING = 0xA4;
  static const int TYPE_GREATER_OR_EQUAL = 0xA5;
  static const int TYPE_LESS_OR_EQUAL = 0xA6;

  static const int TYPE_PRESENCE = 0x87;
  static const int TYPE_APPROXIMATE_MATCH = 0xA8;
  static const int TYPE_EXTENSIBLE_MATCH = 0xA9;

  static const int EXTENSIBLE_TYPE_MATCHING_RULE_ID = 0x81;
  static const int EXTENSIBLE_TYPE_ATTRIBUTE_NAME = 0x82;
  static const int EXTENSIBLE_TYPE_MATCH_VALUE = 0x83;
  static const int EXTENSIBLE_TYPE_DN_ATTRIBUTES = 0x84;

  /// Constructor
  ///
  /// It is preferable to use one of the convenience methods ([present],
  /// [equals], [substring], [approx], [greaterOrEquals], [lessOrEquals])
  /// instead of directly using this constructor.

  Filter(this._filterType, [this._attributeName, this._assertionValue, this._subFilters = const []]);

  /// Creates a [Filter] that matches an entry that has an attribute with the given value.
  static Filter equals(String attributeName, dynamic attrValue) => Filter(TYPE_EQUALITY, attributeName, attrValue);

  /// Creates a [Filter] that matches entries that matches all of the [filters].
  static Filter and(List<Filter> filters) => Filter(TYPE_AND, null, null, filters);

  /// Creates a [Filter] that matches entries that matches at least one of the [filters].
  static Filter or(List<Filter> filters) => Filter(TYPE_OR, null, null, filters);

  /// Creates a [Filter] that matches entries that don't match on [f].
  static Filter not(Filter f) => Filter(TYPE_NOT, null, null, [f]);

  /// Creates a [Filter] that matches an entry contains an attribute.
  static Filter present(String attrName) => Filter(TYPE_PRESENCE, attrName);

  /// Creates a [Filter] that matches on a substring.
  ///
  /// The [pattern] must be a [String] of the form 'attr=match', where _attr_ is
  /// the attribute name and _match_ is a value that has at least one `*`
  /// character. There can be wildcard `*` characters at the beginning, middle
  /// or end of _match_.
  ///
  /// The _match_ must not be a single `*` (e.g. 'foo=*' is not permitted). If
  /// such a filter is required, use the [present] filter instead.

  static Filter substring(String attribute, String pattern) => SubstringFilter.fromPattern(attribute, pattern);

  /// Creates a [Filter] that matches an entry that contains the [attributeName]
  /// with a value that is greater than or equal to [attrValue].
  static Filter greaterOrEquals(String attributeName, dynamic attrValue) =>
      Filter(TYPE_GREATER_OR_EQUAL, attributeName, attrValue);

  /// Creates a [Filter] that matches an entry that contains the [attributeName]
  /// with a value that is less than or equal to [attrValue].
  static Filter lessOrEquals(String attributeName, dynamic attrValue) =>
      Filter(TYPE_LESS_OR_EQUAL, attributeName, attrValue);

  /// Creates a [Filter] that matches an entry that contains the [attributeName]
  /// that approximately matches [attrValue].
  static Filter approx(String attributeName, dynamic attrValue) =>
      Filter(TYPE_APPROXIMATE_MATCH, attributeName, attrValue);

  /// Creates an extensible match [Filter] (RFC 4511 section 4.5.1,
  /// `MatchingRuleAssertion`).
  ///
  /// At least one of [matchingRule] (a matching rule OID or descriptor) and
  /// [attributeName] must be provided. The [value] is the raw assertion value
  /// and may be a [String] (encoded as UTF-8), a [DN], an [ASN1OctetString]
  /// or a `List<int>` of bytes. Unlike the string representation of a filter
  /// (RFC 4515), the value must NOT be escaped: it is sent as-is.
  ///
  /// When [dnAttributes] is true the attributes of the entry's DN are also
  /// considered by the server (`:dn` in the string representation).
  ///
  /// Example: Active Directory LDAP_MATCHING_RULE_IN_CHAIN, i.e. all the
  /// groups a user belongs to, directly or through nested groups:
  /// ```
  /// Filter.extensible(
  ///     attributeName: 'member',
  ///     matchingRule: ExtensibleMatchFilter.LDAP_MATCHING_RULE_IN_CHAIN,
  ///     value: 'CN=John,OU=Users,DC=example,DC=com');
  /// ```
  /// which is equivalent to
  /// `(member:1.2.840.113556.1.4.1941:=CN=John,OU=Users,DC=example,DC=com)`.
  static Filter extensible(
          {String? matchingRule,
          String? attributeName,
          required Object value,
          bool dnAttributes = false}) =>
      ExtensibleMatchFilter(
          matchingRule: matchingRule,
          attributeName: attributeName,
          value: value,
          dnAttributes: dnAttributes);

  /// Operator version of the [and] filter factory method.
  Filter operator &(Filter other) => Filter.and([this, other]);

  /// Operator version of the [or] filter factory method.
  Filter operator |(Filter other) => Filter.or([this, other]);

  @override
  String toString() {
    var s = 'Filter(type=0x${_filterType.toRadixString(16)}';
    if (_attributeName != null) s += ',attributeName=$_attributeName';
    if (_assertionValue != null) s += ',value=$_assertionValue,';
    s += _subFilters.toString();
    s += ')';
    return s;
  }

  /// Convert a Filter expression to an ASN1 Object
  /// This may be called recursively
  ASN1Object toASN1() {
    switch (filterType) {
      case Filter.TYPE_EQUALITY:
      case Filter.TYPE_GREATER_OR_EQUAL:
      case Filter.TYPE_LESS_OR_EQUAL:
      case Filter.TYPE_APPROXIMATE_MATCH:
        var seq = ASN1Sequence(tag: filterType);
        seq.add(ASN1OctetString(attributeName));
        seq.add(assertionValueAsOctetString);
        return seq;

      case Filter.TYPE_AND:
      case Filter.TYPE_OR:
        assert(subFilters.isNotEmpty);
        var aset = ASN1Set(tag: filterType);
        for (var subf in subFilters) {
          aset.add(subf.toASN1());
        }
        return aset;

      case Filter.TYPE_PRESENCE:
        return ASN1OctetString(attributeName, tag: filterType);

      case Filter.TYPE_NOT:
        // like AND/OR but with only one subFilter.
        assert(subFilters.isNotEmpty);
        var notObj = ASN1Set(tag: filterType);
        notObj.add(subFilters[0].toASN1());
        return notObj;

      case Filter.TYPE_EXTENSIBLE_MATCH:
        // Only ExtensibleMatchFilter can carry the matching rule and the
        // dnAttributes flag. It overrides toASN1().
        throw LdapUsageException(
            'Extensible match filters must be created with Filter.extensible()');

      default:
        throw LdapUsageException('Unexpected filter type = $filterType. This should never happen');
    }
  }

  @override
  bool operator ==(other) => other is Filter && toASN1() == other.toASN1();

  @override
  int get hashCode => toASN1().hashCode;

  ASN1OctetString get assertionValueAsOctetString {
    if (_assertionValue is ASN1OctetString) {
      return _assertionValue as ASN1OctetString;
    }
    if (_assertionValue is DN) {
      return _assertionValue.octetString;
    }
    return ASN1OctetString(LdapUtil.escapeString(_assertionValue!));
  }
}

/// An extensible match filter (RFC 4511 section 4.5.1).
///
/// ```
/// MatchingRuleAssertion ::= SEQUENCE {
///      matchingRule    [1] MatchingRuleId OPTIONAL,
///      type            [2] AttributeDescription OPTIONAL,
///      matchValue      [3] AssertionValue,
///      dnAttributes    [4] BOOLEAN DEFAULT FALSE }
/// ```
///
/// The filter is encoded with the context tag `[9]` (0xA9). The
/// `dnAttributes` element is only emitted when it is true (DER omits
/// DEFAULT values), matching the UnboundID LDAP SDK and JNDI encoders.
///
/// Clients should normally use [Filter.extensible].
class ExtensibleMatchFilter extends Filter {
  /// Active Directory LDAP_MATCHING_RULE_IN_CHAIN (transitive / nested
  /// membership evaluation), e.g. `(memberOf:1.2.840.113556.1.4.1941:=<group DN>)`.
  static const LDAP_MATCHING_RULE_IN_CHAIN = '1.2.840.113556.1.4.1941';

  /// Active Directory LDAP_MATCHING_RULE_BIT_AND.
  static const LDAP_MATCHING_RULE_BIT_AND = '1.2.840.113556.1.4.803';

  /// Active Directory LDAP_MATCHING_RULE_BIT_OR.
  static const LDAP_MATCHING_RULE_BIT_OR = '1.2.840.113556.1.4.804';

  final String? _matchingRule;
  final bool _dnAttributes;
  final Object _value;

  /// The matching rule OID / descriptor, if any.
  String? get matchingRule => _matchingRule;

  /// True if the DN attributes of the entry should also be matched.
  bool get dnAttributes => _dnAttributes;

  ExtensibleMatchFilter(
      {String? matchingRule,
      String? attributeName,
      required Object value,
      bool dnAttributes = false})
      : _matchingRule = matchingRule,
        _dnAttributes = dnAttributes,
        _value = value,
        super(Filter.TYPE_EXTENSIBLE_MATCH, attributeName, value) {
    if ((matchingRule == null || matchingRule.isEmpty) &&
        (attributeName == null || attributeName.isEmpty)) {
      throw LdapUsageException(
          'Extensible match filter requires a matchingRule and/or an attributeName');
    }
    if (value is! String &&
        value is! DN &&
        value is! ASN1OctetString &&
        value is! List<int>) {
      throw LdapUsageException(
          'Extensible match value must be a String, DN, ASN1OctetString or List<int>, '
          'got ${value.runtimeType}');
    }
  }

  /// The raw (unescaped) bytes of the assertion value.
  List<int> get matchValueBytes {
    final v = _value;
    if (v is ASN1OctetString) return v.octets;
    if (v is DN) return v.octetString.octets;
    if (v is List<int>) return v;
    return ASN1OctetString(v as String).octets;
  }

  @override
  ASN1Object toASN1() {
    var seq = ASN1Sequence(tag: filterType);
    final rule = _matchingRule;
    final attr = attributeName;
    if (rule != null && rule.isNotEmpty) {
      seq.add(ASN1OctetString(rule,
          tag: Filter.EXTENSIBLE_TYPE_MATCHING_RULE_ID));
    }
    if (attr != null && attr.isNotEmpty) {
      seq.add(ASN1OctetString(attr,
          tag: Filter.EXTENSIBLE_TYPE_ATTRIBUTE_NAME));
    }
    seq.add(ASN1OctetString(matchValueBytes,
        tag: Filter.EXTENSIBLE_TYPE_MATCH_VALUE));
    if (_dnAttributes) {
      seq.add(ASN1Boolean(true, tag: Filter.EXTENSIBLE_TYPE_DN_ATTRIBUTES));
    }
    return seq;
  }

  @override
  String toString() => 'ExtensibleMatchFilter(attributeName=$attributeName, '
      'matchingRule=$_matchingRule, dnAttributes=$_dnAttributes, value=$_value)';
}

/// A Substring filter
/// Clients should not need to invoke this directly. Use [Filter.substring()]
class SubstringFilter extends Filter {
  /// BER type for initial part of string filter
  static const int TYPE_SUBINITIAL = 0x80;

  /// BER type for any part of string filter
  static const int TYPE_SUBANY = 0x81;

  /// BER type for final part of string filter
  static const int TYPE_SUBFINAL = 0x82;

  String? _initial;
  List<String> _any;
  String? _final;

  /// The initial substring filter component. Zero or one
  String? get initial => _initial;

  /// The list of 'any' components. Zero or more
  List<String> get any => _any;

  /// The final component. Zero or more */
  String? get finalString => _final;

  SubstringFilter.rfc224(String attributeName, {String? initial, List<String> any = const [], String? finalValue})
      : _initial = initial,
        _any = any,
        _final = finalValue,
        super(Filter.TYPE_SUBSTRING) {
    _attributeName = attributeName;
  }

  SubstringFilter.fromPattern(String attributeName, String pattern)
      : _any = const [],
        super(Filter.TYPE_SUBSTRING) {
    // todo: We probaby need to properly escape special chars = and *
    if (pattern.length <= 2 || !pattern.contains('*')) {
      throw LdapUsageException('Invalid substring pattern: expecting attr=match: $pattern');
    }

    _attributeName = attributeName;
    // now parse initial, any, final

    var x = pattern.split('*');

    if (x.length == 1) {
      throw LdapUsageException('Invalid substring pattern: missing *: $pattern');
    }

    if (!x.any((s) => s.isNotEmpty)) {
      throw LdapUsageException('Invalid substring pattern: use \'present\' filter instead: \'$pattern\'');
    }

    /*
     *  foo*
     *  *foo
     *
     *  foo*bar
     *  foo*bar*baz*boo
     */

    if (x[0] != '') {
      _initial = x[0];
    }
    if (x.last != '') {
      _final = x.last;
    }
    _any = [];
    for (var i = 1; i < x.length - 1; ++i) {
      _any.add(x[i]);
    }
  }

  @override
  ASN1Object toASN1() {
    var seq = ASN1Sequence(tag: filterType);
    seq.add(ASN1OctetString(attributeName));
    // sub sequence embeds init,any,final
    var sSeq = ASN1Sequence();

    if (_initial != null) {
      sSeq.add(ASN1OctetString(initial, tag: SubstringFilter.TYPE_SUBINITIAL));
    }
    if (any.isNotEmpty) {
      for (var v in any) {
        sSeq.add(ASN1OctetString(v, tag: SubstringFilter.TYPE_SUBANY));
      }
    }
    if (_final != null) {
      sSeq.add(ASN1OctetString(finalString, tag: SubstringFilter.TYPE_SUBFINAL));
    }
    seq.add(sSeq);
    return seq;
  }

  @override
  String toString() => 'SubstringFilter(initial=$_initial, _any, ${_final != null ? 'final $_final' : ""})';
}
