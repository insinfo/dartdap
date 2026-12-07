import 'dart:convert';

import '../distinguished_name.dart';

/// Well known LDAP syntax OIDs (RFC 4517 and Active Directory).
class LdapSyntaxes {
  static const _p = '1.3.6.1.4.1.1466.115.121.1';
  static const attributeTypeDescription = '$_p.3';
  static const binary = '$_p.5';
  static const bitString = '$_p.6';
  static const boolean = '$_p.7';
  static const certificate = '$_p.8';
  static const certificateList = '$_p.9';
  static const certificatePair = '$_p.10';
  static const countryString = '$_p.11';
  static const dn = '$_p.12';
  static const deliveryMethod = '$_p.14';
  static const directoryString = '$_p.15';
  static const ditContentRuleDescription = '$_p.16';
  static const enhancedGuide = '$_p.21';
  static const facsimileTelephoneNumber = '$_p.22';
  static const fax = '$_p.23';
  static const generalizedTime = '$_p.24';
  static const guide = '$_p.25';
  static const ia5String = '$_p.26';
  static const integer = '$_p.27';
  static const jpeg = '$_p.28';
  static const matchingRuleDescription = '$_p.30';
  static const matchingRuleUseDescription = '$_p.31';
  static const nameAndOptionalUid = '$_p.34';
  static const numericString = '$_p.36';
  static const objectClassDescription = '$_p.37';
  static const oid = '$_p.38';
  static const otherMailbox = '$_p.39';
  static const octetString = '$_p.40';
  static const postalAddress = '$_p.41';
  static const presentationAddress = '$_p.43';
  static const printableString = '$_p.44';
  static const subtreeSpecification = '$_p.45';
  static const telephoneNumber = '$_p.50';
  static const teletexTerminalIdentifier = '$_p.51';
  static const telexNumber = '$_p.52';
  static const utcTime = '$_p.53';
  static const ldapSyntaxDescription = '$_p.54';
  static const substringAssertion = '$_p.58';
  static const uuid = '1.3.6.1.1.16.1';

  // Active Directory
  static const adDnBinary = '1.2.840.113556.1.4.903';
  static const adDnString = '1.2.840.113556.1.4.904';
  static const adCaseIgnoreString = '1.2.840.113556.1.4.905';
  static const adLargeInteger = '1.2.840.113556.1.4.906';
  static const adSecurityDescriptor = '1.2.840.113556.1.4.907';
  static const adOrName = '1.2.840.113556.1.4.1221';
  static const adCaseExactString = '1.2.840.113556.1.4.1362';

  /// Descriptions of the syntaxes known to the validator.
  static const descriptions = {
    attributeTypeDescription: 'Attribute Type Description',
    binary: 'Binary',
    bitString: 'Bit String',
    boolean: 'Boolean',
    certificate: 'Certificate',
    certificateList: 'Certificate List',
    certificatePair: 'Certificate Pair',
    countryString: 'Country String',
    dn: 'Distinguished Name',
    deliveryMethod: 'Delivery Method',
    directoryString: 'Directory String',
    ditContentRuleDescription: 'DIT Content Rule Description',
    enhancedGuide: 'Enhanced Guide',
    facsimileTelephoneNumber: 'Facsimile Telephone Number',
    fax: 'Fax',
    generalizedTime: 'Generalized Time',
    guide: 'Guide',
    ia5String: 'IA5 String',
    integer: 'INTEGER',
    jpeg: 'JPEG',
    matchingRuleDescription: 'Matching Rule Description',
    matchingRuleUseDescription: 'Matching Rule Use Description',
    nameAndOptionalUid: 'Name And Optional UID',
    numericString: 'Numeric String',
    objectClassDescription: 'Object Class Description',
    oid: 'OID',
    otherMailbox: 'Other Mailbox',
    octetString: 'Octet String',
    postalAddress: 'Postal Address',
    presentationAddress: 'Presentation Address',
    printableString: 'Printable String',
    subtreeSpecification: 'Subtree Specification',
    telephoneNumber: 'Telephone Number',
    teletexTerminalIdentifier: 'Teletex Terminal Identifier',
    telexNumber: 'Telex Number',
    utcTime: 'UTC Time',
    ldapSyntaxDescription: 'LDAP Syntax Description',
    substringAssertion: 'Substring Assertion',
    uuid: 'UUID',
    adDnBinary: 'DN-Binary (Active Directory)',
    adDnString: 'DN-String (Active Directory)',
    adCaseIgnoreString: 'Case Ignore String (Active Directory)',
    adLargeInteger: 'Large Integer (Active Directory)',
    adSecurityDescriptor: 'NT Security Descriptor (Active Directory)',
    adOrName: 'OR-Name (Active Directory)',
    adCaseExactString: 'Case Exact String (Active Directory)',
  };

  static final _printable = RegExp(r"^[A-Za-z0-9'()+,\-./:? =]*$");
  static final _numericOid = RegExp(r'^(0|[1-9]\d*)(\.(0|[1-9]\d*))+$');
  static final _descr = RegExp(r'^[A-Za-z][A-Za-z0-9-]*$');
  static final _integer = RegExp(r'^-?(0|[1-9]\d*)$');
  static final _generalizedTime =
      RegExp(r'^\d{4}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])([01]\d|2[0-3])([0-5]\d([0-5]\d|60)?)?([.,]\d+)?(Z|[+-]([01]\d|2[0-3])([0-5]\d)?)$');
  static final _utcTime = RegExp(r'^\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])([01]\d|2[0-3])[0-5]\d([0-5]\d)?(Z|[+-]\d{4})$');
  static final _uuid = RegExp(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$');

  static String? _utf8(List<int> v) {
    try {
      return utf8.decode(v);
    } on FormatException {
      return null;
    }
  }

  /// True if [value] is a valid value of the syntax [syntaxOid]. Unknown
  /// syntaxes (and binary ones) accept any value.
  static bool isValid(String syntaxOid, List<int> value) {
    switch (syntaxOid) {
      case boolean:
        var s = _utf8(value);
        return s == 'TRUE' || s == 'FALSE';
      case integer:
      case adLargeInteger:
        var s = _utf8(value);
        return s != null && _integer.hasMatch(s);
      case dn:
        var s = _utf8(value);
        if (s == null) return false;
        try {
          DistinguishedName.parse(s);
          return true;
        } on InvalidDnException {
          return false;
        }
      case nameAndOptionalUid:
        var s = _utf8(value);
        if (s == null) return false;
        var i = s.lastIndexOf("#'");
        try {
          DistinguishedName.parse(i >= 0 && s.endsWith("'B") ? s.substring(0, i) : s);
          return true;
        } on InvalidDnException {
          return false;
        }
      case directoryString:
      case adCaseIgnoreString:
      case adCaseExactString:
      case postalAddress:
        var s = _utf8(value);
        return s != null && s.isNotEmpty;
      case ia5String:
        return value.isNotEmpty && value.every((b) => b < 0x80);
      case printableString:
      case telephoneNumber:
        var s = _utf8(value);
        return s != null && s.isNotEmpty && (syntaxOid == telephoneNumber || _printable.hasMatch(s));
      case countryString:
        var s = _utf8(value);
        return s != null && s.length == 2 && _printable.hasMatch(s);
      case numericString:
        var s = _utf8(value);
        return s != null && s.isNotEmpty && RegExp(r'^[0-9 ]+$').hasMatch(s);
      case oid:
        var s = _utf8(value);
        return s != null && (_numericOid.hasMatch(s) || _descr.hasMatch(s));
      case generalizedTime:
        var s = _utf8(value);
        return s != null && _generalizedTime.hasMatch(s);
      case utcTime:
        var s = _utf8(value);
        return s != null && (_utcTime.hasMatch(s) || _generalizedTime.hasMatch(s));
      case bitString:
        var s = _utf8(value);
        return s != null && RegExp(r"^'[01]*'B$").hasMatch(s);
      case uuid:
        var s = _utf8(value);
        return s != null && _uuid.hasMatch(s);
      case adDnBinary:
        // B:<char count>:<hex>:<DN>
        var s = _utf8(value);
        if (s == null) return false;
        var m = RegExp(r'^B:(\d+):([0-9a-fA-F]*):(.*)$').firstMatch(s);
        return m != null && int.parse(m.group(1)!) == m.group(2)!.length;
      case adDnString:
        var s = _utf8(value);
        return s != null && RegExp(r'^S:\d+:.*:.*$').hasMatch(s);
      default:
        return true;
    }
  }

  /// The default equality matching rule for a syntax (used when an
  /// attribute type has no EQUALITY, as in the Active Directory schema).
  static String defaultEquality(String? syntaxOid) {
    switch (syntaxOid) {
      case dn:
        return MatchingRuleIds.distinguishedNameMatch;
      case nameAndOptionalUid:
        return MatchingRuleIds.uniqueMemberMatch;
      case integer:
      case adLargeInteger:
        return MatchingRuleIds.integerMatch;
      case boolean:
        return MatchingRuleIds.booleanMatch;
      case generalizedTime:
      case utcTime:
        return MatchingRuleIds.generalizedTimeMatch;
      case oid:
        return MatchingRuleIds.objectIdentifierMatch;
      case numericString:
        return MatchingRuleIds.numericStringMatch;
      case telephoneNumber:
        return MatchingRuleIds.telephoneNumberMatch;
      case ia5String:
        return MatchingRuleIds.caseIgnoreIA5Match;
      case adCaseExactString:
        return MatchingRuleIds.caseExactMatch;
      case octetString:
      case binary:
      case jpeg:
      case certificate:
      case certificateList:
      case certificatePair:
      case adSecurityDescriptor:
        return MatchingRuleIds.octetStringMatch;
      case bitString:
        return MatchingRuleIds.bitStringMatch;
      case uuid:
        return MatchingRuleIds.uuidMatch;
      default:
        return MatchingRuleIds.caseIgnoreMatch;
    }
  }

  /// The default ordering matching rule for a syntax, or null.
  static String? defaultOrdering(String? syntaxOid) {
    switch (syntaxOid) {
      case integer:
      case adLargeInteger:
        return MatchingRuleIds.integerOrderingMatch;
      case generalizedTime:
      case utcTime:
        return MatchingRuleIds.generalizedTimeOrderingMatch;
      case numericString:
        return MatchingRuleIds.numericStringOrderingMatch;
      case octetString:
        return MatchingRuleIds.octetStringOrderingMatch;
      case directoryString:
      case adCaseIgnoreString:
      case ia5String:
      case printableString:
        return MatchingRuleIds.caseIgnoreOrderingMatch;
      case adCaseExactString:
        return MatchingRuleIds.caseExactOrderingMatch;
    }
    return null;
  }
}

/// Well known matching rule OIDs (RFC 4517 and others).
class MatchingRuleIds {
  static const objectIdentifierMatch = '2.5.13.0';
  static const distinguishedNameMatch = '2.5.13.1';
  static const caseIgnoreMatch = '2.5.13.2';
  static const caseIgnoreOrderingMatch = '2.5.13.3';
  static const caseIgnoreSubstringsMatch = '2.5.13.4';
  static const caseExactMatch = '2.5.13.5';
  static const caseExactOrderingMatch = '2.5.13.6';
  static const caseExactSubstringsMatch = '2.5.13.7';
  static const numericStringMatch = '2.5.13.8';
  static const numericStringOrderingMatch = '2.5.13.9';
  static const numericStringSubstringsMatch = '2.5.13.10';
  static const caseIgnoreListMatch = '2.5.13.11';
  static const caseIgnoreListSubstringsMatch = '2.5.13.12';
  static const booleanMatch = '2.5.13.13';
  static const integerMatch = '2.5.13.14';
  static const integerOrderingMatch = '2.5.13.15';
  static const bitStringMatch = '2.5.13.16';
  static const octetStringMatch = '2.5.13.17';
  static const octetStringOrderingMatch = '2.5.13.18';
  static const telephoneNumberMatch = '2.5.13.20';
  static const telephoneNumberSubstringsMatch = '2.5.13.21';
  static const uniqueMemberMatch = '2.5.13.23';
  static const generalizedTimeMatch = '2.5.13.27';
  static const generalizedTimeOrderingMatch = '2.5.13.28';
  static const integerFirstComponentMatch = '2.5.13.29';
  static const objectIdentifierFirstComponentMatch = '2.5.13.30';
  static const directoryStringFirstComponentMatch = '2.5.13.31';
  static const caseExactIA5Match = '1.3.6.1.4.1.1466.109.114.1';
  static const caseIgnoreIA5Match = '1.3.6.1.4.1.1466.109.114.2';
  static const caseIgnoreIA5SubstringsMatch = '1.3.6.1.4.1.1466.109.114.3';
  static const uuidMatch = '1.3.6.1.1.16.2';
  static const uuidOrderingMatch = '1.3.6.1.1.16.3';
}

/// How the values of an attribute are compared: an equality
/// normalization, an optional ordering and the substring normalization.
///
/// Use [ValueMatcher.forRule] to get the implementation of a matching rule.
class ValueMatcher {
  /// The matching rule OID (or a descriptive name for the built-in legacy
  /// behaviours).
  final String rule;

  final String? Function(List<int> value) _normalize;
  final int Function(List<int> a, List<int> b)? _compare;
  final String Function(String s) _substring;

  const ValueMatcher._(this.rule, this._normalize, this._compare, this._substring);

  /// A matcher with custom functions: [normalize] gives the equality key
  /// (null = invalid value), [compare] the ordering (optional) and
  /// [substring] the substring normalization (default: none).
  factory ValueMatcher.custom(String rule, String? Function(List<int> value) normalize,
          {int Function(List<int> a, List<int> b)? compare, String Function(String s)? substring}) =>
      ValueMatcher._(rule, normalize, compare, substring ?? (s) => s);

  /// The normalized form of [value] used for equality (and indexes), or
  /// null when the value is not valid for the rule (it then matches
  /// nothing).
  String? normalize(List<int> value) => _normalize(value);

  /// True if [a] and [b] are equal under this rule.
  bool equals(List<int> a, List<int> b) {
    var na = _normalize(a);
    return na != null && na == _normalize(b);
  }

  /// True if the rule defines an ordering.
  bool get hasOrdering => _compare != null;

  /// Compares [a] and [b] (only when [hasOrdering]).
  int compare(List<int> a, List<int> b) => _compare!(a, b);

  /// Normalizes a value or substring assertion component for substring
  /// matching.
  String substringForm(String s) => _substring(s);

  static String _str(List<int> v) => utf8.decode(v, allowMalformed: true);

  static String _caseIgnore(String s) => s.trim().replaceAll(RegExp(r'\s+'), ' ').toLowerCase();
  static String _caseExact(String s) => s.trim().replaceAll(RegExp(r'\s+'), ' ');
  static String _hex(List<int> v) => v.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  static String? _integer(List<int> v) => BigInt.tryParse(_str(v).trim())?.toString();

  // invalid DNs are compared as case insensitive strings
  static String? _dn(List<int> v) {
    var s = _str(v);
    try {
      return DistinguishedName.normalize(s);
    } on InvalidDnException {
      return s.toLowerCase();
    }
  }

  /// Parses a GeneralizedTime / UTCTime value to UTC, or null.
  static DateTime? parseTime(String s) {
    var m = RegExp(r'^(\d{4}|\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(\d{2})?(?:[.,](\d+))?(Z|[+-]\d{2}(?:\d{2})?)?$')
        .firstMatch(s.trim());
    if (m == null) return null;
    var year = int.parse(m.group(1)!);
    if (m.group(1)!.length == 2) year += year < 50 ? 2000 : 1900;
    var t = DateTime.utc(year, int.parse(m.group(2)!), int.parse(m.group(3)!), int.parse(m.group(4)!),
        int.parse(m.group(5) ?? '0'), int.parse(m.group(6) ?? '0'));
    var frac = m.group(7);
    if (frac != null) {
      var unit = m.group(5) == null ? 3600000 : (m.group(6) == null ? 60000 : 1000);
      t = t.add(Duration(milliseconds: (double.parse('0.$frac') * unit).round()));
    }
    var tz = m.group(8);
    if (tz != null && tz != 'Z') {
      var sign = tz.startsWith('-') ? -1 : 1;
      var h = int.parse(tz.substring(1, 3));
      var mm = tz.length > 3 ? int.parse(tz.substring(3, 5)) : 0;
      t = t.subtract(Duration(hours: sign * h, minutes: sign * mm));
    }
    return t;
  }

  static String? _time(List<int> v) => parseTime(_str(v))?.microsecondsSinceEpoch.toString();

  static int _cmpNullable(String? a, String? b, int Function(String, String) cmp) {
    if (a == null || b == null) return (a == null ? 0 : 1) - (b == null ? 0 : 1);
    return cmp(a, b);
  }

  static int _bytesCompare(List<int> a, List<int> b) {
    for (var i = 0; i < a.length && i < b.length; i++) {
      if (a[i] != b[i]) return a[i] - b[i];
    }
    return a.length - b.length;
  }

  /// caseIgnoreMatch (the default of the schema-less directory).
  static final ValueMatcher caseIgnore = ValueMatcher._(MatchingRuleIds.caseIgnoreMatch,
      (v) => _caseIgnore(_str(v)), (a, b) => _caseIgnore(_str(a)).compareTo(_caseIgnore(_str(b))), _caseIgnore);

  /// caseExactMatch.
  static final ValueMatcher caseExact = ValueMatcher._(MatchingRuleIds.caseExactMatch,
      (v) => _caseExact(_str(v)), (a, b) => _caseExact(_str(a)).compareTo(_caseExact(_str(b))), _caseExact);

  /// octetStringMatch (byte-wise).
  static final ValueMatcher octetString = ValueMatcher._(MatchingRuleIds.octetStringMatch, _hex, _bytesCompare, (s) => s);

  /// distinguishedNameMatch.
  static final ValueMatcher distinguishedName =
      ValueMatcher._(MatchingRuleIds.distinguishedNameMatch, _dn, null, _caseIgnore);

  /// uniqueMemberMatch (DN with an optional `#'0101'B` UID).
  static final ValueMatcher uniqueMember = ValueMatcher._(MatchingRuleIds.uniqueMemberMatch, (v) {
    var s = _str(v);
    var i = s.lastIndexOf("#'");
    var uid = '';
    if (i >= 0 && s.endsWith("'B")) {
      uid = s.substring(i);
      s = s.substring(0, i);
    }
    var dn = _dn(utf8.encode(s));
    return dn == null ? null : '$dn$uid';
  }, null, _caseIgnore);

  /// integerMatch / integerOrderingMatch.
  static final ValueMatcher integer = ValueMatcher._(MatchingRuleIds.integerMatch, _integer, (a, b) {
    var x = BigInt.tryParse(_str(a).trim());
    var y = BigInt.tryParse(_str(b).trim());
    if (x == null || y == null) return _cmpNullable(x?.toString(), y?.toString(), (p, q) => 0);
    return x.compareTo(y);
  }, (s) => s.trim());

  /// booleanMatch.
  static final ValueMatcher boolean = ValueMatcher._(MatchingRuleIds.booleanMatch, (v) {
    var s = _str(v).trim().toUpperCase();
    return s == 'TRUE' || s == 'FALSE' ? s : null;
  }, null, (s) => s.toUpperCase());

  /// generalizedTimeMatch / generalizedTimeOrderingMatch.
  static final ValueMatcher generalizedTime = ValueMatcher._(MatchingRuleIds.generalizedTimeMatch, _time, (a, b) {
    var x = parseTime(_str(a));
    var y = parseTime(_str(b));
    if (x == null || y == null) return _cmpNullable(x?.toString(), y?.toString(), (p, q) => 0);
    return x.compareTo(y);
  }, (s) => s);

  /// objectIdentifierMatch (names are compared case insensitively).
  static final ValueMatcher objectIdentifier =
      ValueMatcher._(MatchingRuleIds.objectIdentifierMatch, (v) => _str(v).trim().toLowerCase(), null, _caseIgnore);

  /// numericStringMatch (spaces are ignored).
  static final ValueMatcher numericString = ValueMatcher._(
      MatchingRuleIds.numericStringMatch,
      (v) => _str(v).replaceAll(' ', ''),
      (a, b) => _str(a).replaceAll(' ', '').compareTo(_str(b).replaceAll(' ', '')),
      (s) => s.replaceAll(' ', ''));

  /// telephoneNumberMatch (spaces and hyphens are ignored, case
  /// insensitive).
  static final ValueMatcher telephoneNumber = ValueMatcher._(MatchingRuleIds.telephoneNumberMatch,
      (v) => _str(v).replaceAll(RegExp(r'[\s-]'), '').toLowerCase(), null, (s) => s.replaceAll(RegExp(r'[\s-]'), '').toLowerCase());

  /// caseIgnoreIA5Match.
  static final ValueMatcher caseIgnoreIA5 = ValueMatcher._(MatchingRuleIds.caseIgnoreIA5Match,
      (v) => _caseIgnore(_str(v)), (a, b) => _caseIgnore(_str(a)).compareTo(_caseIgnore(_str(b))), _caseIgnore);

  /// caseExactIA5Match.
  static final ValueMatcher caseExactIA5 = ValueMatcher._(MatchingRuleIds.caseExactIA5Match,
      (v) => _caseExact(_str(v)), (a, b) => _caseExact(_str(a)).compareTo(_caseExact(_str(b))), _caseExact);

  /// bitStringMatch.
  static final ValueMatcher bitString = ValueMatcher._(MatchingRuleIds.bitStringMatch, (v) {
    var s = _str(v).trim();
    if (!RegExp(r"^'[01]*'B$").hasMatch(s)) return null;
    return s.replaceFirst(RegExp(r"0*'B$"), "'B");
  }, null, (s) => s);

  /// uuidMatch.
  static final ValueMatcher uuid = ValueMatcher._(
      MatchingRuleIds.uuidMatch, (v) => _str(v).trim().toLowerCase(), (a, b) => _str(a).toLowerCase().compareTo(_str(b).toLowerCase()), (s) => s.toLowerCase());

  static final Map<String, ValueMatcher> _byRule = {
    for (var m in [
      caseIgnore,
      caseExact,
      octetString,
      distinguishedName,
      uniqueMember,
      integer,
      boolean,
      generalizedTime,
      objectIdentifier,
      numericString,
      telephoneNumber,
      caseIgnoreIA5,
      caseExactIA5,
      bitString,
      uuid,
    ])
      m.rule: m,
    MatchingRuleIds.caseIgnoreOrderingMatch: caseIgnore,
    MatchingRuleIds.caseIgnoreSubstringsMatch: caseIgnore,
    MatchingRuleIds.caseIgnoreListMatch: caseIgnore,
    MatchingRuleIds.caseIgnoreListSubstringsMatch: caseIgnore,
    MatchingRuleIds.caseExactOrderingMatch: caseExact,
    MatchingRuleIds.caseExactSubstringsMatch: caseExact,
    MatchingRuleIds.numericStringOrderingMatch: numericString,
    MatchingRuleIds.numericStringSubstringsMatch: numericString,
    MatchingRuleIds.integerOrderingMatch: integer,
    MatchingRuleIds.integerFirstComponentMatch: integer,
    MatchingRuleIds.octetStringOrderingMatch: octetString,
    MatchingRuleIds.telephoneNumberSubstringsMatch: telephoneNumber,
    MatchingRuleIds.generalizedTimeOrderingMatch: generalizedTime,
    MatchingRuleIds.caseIgnoreIA5SubstringsMatch: caseIgnoreIA5,
    MatchingRuleIds.objectIdentifierFirstComponentMatch: objectIdentifier,
    MatchingRuleIds.directoryStringFirstComponentMatch: caseIgnore,
    MatchingRuleIds.uuidOrderingMatch: uuid,
  };

  static final Map<String, String> _names = {
    'objectidentifiermatch': MatchingRuleIds.objectIdentifierMatch,
    'distinguishednamematch': MatchingRuleIds.distinguishedNameMatch,
    'caseignorematch': MatchingRuleIds.caseIgnoreMatch,
    'caseignoreorderingmatch': MatchingRuleIds.caseIgnoreOrderingMatch,
    'caseignoresubstringsmatch': MatchingRuleIds.caseIgnoreSubstringsMatch,
    'caseexactmatch': MatchingRuleIds.caseExactMatch,
    'caseexactorderingmatch': MatchingRuleIds.caseExactOrderingMatch,
    'caseexactsubstringsmatch': MatchingRuleIds.caseExactSubstringsMatch,
    'numericstringmatch': MatchingRuleIds.numericStringMatch,
    'numericstringorderingmatch': MatchingRuleIds.numericStringOrderingMatch,
    'numericstringsubstringsmatch': MatchingRuleIds.numericStringSubstringsMatch,
    'caseignorelistmatch': MatchingRuleIds.caseIgnoreListMatch,
    'caseignorelistsubstringsmatch': MatchingRuleIds.caseIgnoreListSubstringsMatch,
    'booleanmatch': MatchingRuleIds.booleanMatch,
    'integermatch': MatchingRuleIds.integerMatch,
    'integerorderingmatch': MatchingRuleIds.integerOrderingMatch,
    'bitstringmatch': MatchingRuleIds.bitStringMatch,
    'octetstringmatch': MatchingRuleIds.octetStringMatch,
    'octetstringorderingmatch': MatchingRuleIds.octetStringOrderingMatch,
    'telephonenumbermatch': MatchingRuleIds.telephoneNumberMatch,
    'telephonenumbersubstringsmatch': MatchingRuleIds.telephoneNumberSubstringsMatch,
    'uniquemembermatch': MatchingRuleIds.uniqueMemberMatch,
    'generalizedtimematch': MatchingRuleIds.generalizedTimeMatch,
    'generalizedtimeorderingmatch': MatchingRuleIds.generalizedTimeOrderingMatch,
    'integerfirstcomponentmatch': MatchingRuleIds.integerFirstComponentMatch,
    'objectidentifierfirstcomponentmatch': MatchingRuleIds.objectIdentifierFirstComponentMatch,
    'directorystringfirstcomponentmatch': MatchingRuleIds.directoryStringFirstComponentMatch,
    'caseexactia5match': MatchingRuleIds.caseExactIA5Match,
    'caseexactia5substringsmatch': MatchingRuleIds.caseExactIA5Match,
    'caseignoreia5match': MatchingRuleIds.caseIgnoreIA5Match,
    'caseignoreia5substringsmatch': MatchingRuleIds.caseIgnoreIA5SubstringsMatch,
    'uuidmatch': MatchingRuleIds.uuidMatch,
    'uuidorderingmatch': MatchingRuleIds.uuidOrderingMatch,
  };

  /// The OID of a matching rule given by name or OID, or the input when
  /// unknown.
  static String ruleOid(String nameOrOid) => _names[nameOrOid.toLowerCase()] ?? nameOrOid;

  /// The implementation of the matching rule [nameOrOid] (equality,
  /// ordering or substrings rules all map to a matcher), or null when the
  /// rule is not implemented.
  static ValueMatcher? forRule(String nameOrOid) => _byRule[ruleOid(nameOrOid)];

  /// Matches [value] against a substring assertion, using this rule's
  /// substring normalization.
  bool matchesSubstring(List<int> value, String? initial, List<String> any, String? finalPart) {
    var v = substringForm(_str(value).trim());
    var pos = 0;
    if (initial != null) {
      var i = substringForm(initial);
      if (!v.startsWith(i)) return false;
      pos = i.length;
    }
    for (var a in any) {
      var n = substringForm(a);
      var idx = v.indexOf(n, pos);
      if (idx < 0) return false;
      pos = idx + n.length;
    }
    if (finalPart != null) {
      var fin = substringForm(finalPart);
      if (v.length - pos < fin.length || !v.endsWith(fin)) return false;
    }
    return true;
  }

  @override
  String toString() => 'ValueMatcher($rule)';
}

/// Approximate matching (`~=`): values match when they are equal ignoring
/// case, accents, spaces and punctuation, or when every word of the
/// assertion has the same Soundex code as a word of the value, in order
/// (similar to the OpenLDAP default approximate matching).
class ApproximateMatch {
  /// The Soundex code of [word] (letters only; digits are kept).
  static String soundex(String word) {
    var w = word.toUpperCase().replaceAll(RegExp(r'[^A-Z0-9]'), '');
    if (w.isEmpty) return '';
    if (RegExp(r'^\d+$').hasMatch(w)) return w;
    const codes = {
      'B': '1', 'F': '1', 'P': '1', 'V': '1', //
      'C': '2', 'G': '2', 'J': '2', 'K': '2', 'Q': '2', 'S': '2', 'X': '2', 'Z': '2',
      'D': '3', 'T': '3', 'L': '4', 'M': '5', 'N': '5', 'R': '6',
    };
    var b = StringBuffer(w[0]);
    var last = codes[w[0]] ?? '';
    for (var i = 1; i < w.length && b.length < 4; i++) {
      var c = w[i];
      var code = codes[c] ?? '';
      if (code.isNotEmpty && code != last) b.write(code);
      if (c != 'H' && c != 'W') last = code;
    }
    return b.toString().padRight(4, '0');
  }

  static List<String> _words(String s) => _fold(s)
      .split(RegExp(r'[\s,.;:\-_/@]+'))
      .where((w) => w.isNotEmpty)
      .map(soundex)
      .where((w) => w.isNotEmpty)
      .toList();

  // removes the most common Latin diacritics
  static String _fold(String s) {
    const from = 'ÀÁÂÃÄÅàáâãäåÇçÈÉÊËèéêëÌÍÎÏìíîïÑñÒÓÔÕÖòóôõöÙÚÛÜùúûüÝýÿ';
    const to = 'AAAAAAaaaaaaCcEEEEeeeeIIIIiiiiNnOOOOOoooooUUUUuuuuYyy';
    var b = StringBuffer();
    for (var r in s.runes) {
      var c = String.fromCharCode(r);
      var i = from.indexOf(c);
      b.write(i >= 0 ? to[i] : c);
    }
    return b.toString();
  }

  /// True if [value] approximately matches [assertion].
  static bool matches(List<int> value, List<int> assertion) {
    var vs = utf8.decode(value, allowMalformed: true);
    var as = utf8.decode(assertion, allowMalformed: true);
    String squash(String s) => _fold(s).toLowerCase().replaceAll(RegExp(r'[\s\-_.,;:/@]'), '');
    if (squash(vs) == squash(as)) return true;
    var v = _words(vs);
    var a = _words(as);
    if (a.isEmpty) return v.isEmpty;
    var pos = 0;
    for (var w in a) {
      var idx = v.indexOf(w, pos);
      if (idx < 0) return false;
      pos = idx + 1;
    }
    return true;
  }
}
