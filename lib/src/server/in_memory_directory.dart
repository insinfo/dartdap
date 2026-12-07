import 'dart:convert';
import 'dart:typed_data';

import '../core/filter.dart';
import '../core/ldap_result.dart';
import '../core/modification.dart';
import '../core/query_parser.dart';
import '../core/search_scope.dart';
import 'distinguished_name.dart';
import 'filter_evaluator.dart';
import 'ldap_entry.dart';
import 'ldif.dart';
import 'schema/matching.dart';
import 'schema/schema.dart';
import 'schema/schema_checker.dart';
import 'server_exception.dart';

/// An LDAP directory kept in memory, schema-less or checked against a
/// [Schema].
///
/// All methods operate directly on the data: they do not go through the
/// interceptors of an [LdapServer] and need no authentication, which makes
/// them suitable for seeding test data and for use inside interceptors.
/// Failures throw [LdapServerException] with the LDAP result code a server
/// would return.
///
/// * Attribute names are case insensitive; the name used when an attribute is
///   first stored is the one returned.
/// * DNs are compared in their normalized form ([DistinguishedName]).
/// * Values are matched with caseIgnoreMatch, except [caseExactAttributes]
///   (byte-wise) and [dnAttributes] (distinguishedNameMatch). With a
///   [schema], the other attributes use the matching rules of the schema
///   (EQUALITY, ORDERING, SUBSTR, or the default rule of their syntax).
/// * With a [schema] and [enforceSchema], add, modify and modify DN are
///   checked (see [SchemaChecker]) and the subschema subentry
///   ([subschemaSubentryDn], `cn=Subschema` by default) can be read.
/// * Entries returned by [getEntry] and [search] are copies.
class InMemoryDirectory {
  /// The naming contexts (suffixes) held by this directory.
  final List<DistinguishedName> baseDns;

  /// Lower case names of attributes compared byte-wise (no case folding).
  final Set<String> caseExactAttributes;

  /// Lower case names of DN valued attributes (compared as DNs).
  final Set<String> dnAttributes;

  /// Lower case names of operational attributes: only returned by a search
  /// when requested by name or with `+`.
  final Set<String> operationalAttributes;

  /// Names of the attributes holding the passwords checked by [checkPassword].
  final List<String> passwordAttributes;

  /// When true, `createTimestamp` and `modifyTimestamp` are maintained and
  /// the virtual `entryDN` and `hasSubordinates` attributes are available.
  bool generateOperationalAttributes;

  /// Custom extensible matching rules, keyed by lower case OID or name. They
  /// take precedence over the built-in rules.
  final Map<String, ExtensibleMatcher> matchingRules = {};

  /// Extra attributes of the root DSE (merged into the generated one).
  final Map<String, Object> rootDseAttributes = {};

  Schema? _schema;
  SchemaChecker? _checker;

  /// When true (the default) and a [schema] is set, add, modify and modify
  /// DN are checked against the schema.
  bool enforceSchema;

  /// The DN of the subschema subentry published when a [schema] is set.
  String subschemaSubentryDn;

  final Map<String, (Schema?, int, ValueMatcher)> _matchers = {};

  // normalized DN -> entry, in insertion order
  final Map<String, LdapEntry> _entries = {};

  late final FilterEvaluator evaluator = FilterEvaluator(this);

  static const defaultDnAttributes = {
    'member',
    'memberof',
    'uniquemember',
    'roleoccupant',
    'distinguishedname',
    'manager',
    'owner',
    'seealso',
    'secretary',
    'directreports',
    'objectcategory',
    'entrydn',
    'creatorsname',
    'modifiersname',
  };

  static const defaultOperationalAttributes = {
    'createtimestamp',
    'modifytimestamp',
    'creatorsname',
    'modifiersname',
    'entrydn',
    'entryuuid',
    'hassubordinates',
    'subschemasubentry',
  };

  InMemoryDirectory({
    required List<String> baseDns,
    Set<String> caseExactAttributes = const {'userpassword', 'unicodepwd'},
    Set<String> dnAttributes = defaultDnAttributes,
    Set<String> operationalAttributes = defaultOperationalAttributes,
    this.passwordAttributes = const ['userPassword'],
    this.generateOperationalAttributes = true,
    Schema? schema,
    this.enforceSchema = true,
    this.subschemaSubentryDn = 'cn=Subschema',
  })  : baseDns = baseDns.map(DistinguishedName.parse).toList(),
        caseExactAttributes = caseExactAttributes.map((e) => e.toLowerCase()).toSet(),
        dnAttributes = dnAttributes.map((e) => e.toLowerCase()).toSet(),
        operationalAttributes = operationalAttributes.map((e) => e.toLowerCase()).toSet() {
    this.schema = schema;
  }

  /// The schema, or null for a schema-less directory. Setting it does not
  /// check the entries already stored.
  Schema? get schema => _schema;
  set schema(Schema? value) {
    _schema = value;
    _checker = value == null
        ? null
        : SchemaChecker(value, alwaysAllowed: {...defaultOperationalAttributes, ...operationalAttributes});
    _matchers.clear();
  }

  /// The checker used when [enforceSchema] is true and a [schema] is set,
  /// or null. Its options (e.g. [SchemaChecker.enforceLengthBounds]) may be
  /// changed.
  SchemaChecker? get schemaChecker => _checker;

  SchemaChecker? get _activeChecker => enforceSchema ? _checker : null;

  /// Checks [entry] against the schema (when it is enforced); [before] is
  /// the stored entry for a modification. Throws [LdapServerException].
  void checkSchema(LdapEntry entry, {LdapEntry? before}) => _activeChecker?.checkEntry(entry, before: before);

  /// Refuses (constraintViolation) a client change of [attribute] when the
  /// enforced schema marks it NO-USER-MODIFICATION. Called by [LdapServer]
  /// for the attributes sent by the client (not for the ones added by
  /// interceptors).
  void checkClientModifiable(String attribute) => _activeChecker?.checkUserModifiable(attribute);

  /// True if [attribute] is operational: listed in [operationalAttributes]
  /// or defined with an operational USAGE in the [schema]. Operational
  /// attributes are only returned when asked for by name or with `+`.
  bool isOperationalAttribute(String attribute) {
    var lower = attribute.toLowerCase();
    return operationalAttributes.contains(lower) || (_schema?.isOperational(lower) ?? false);
  }

  /// The equality matcher of [attribute]: octetString for
  /// [caseExactAttributes], distinguishedName for [dnAttributes], the
  /// schema rule (or the default rule of its syntax) for attributes of the
  /// [schema], caseIgnore otherwise.
  ValueMatcher matcherFor(String attribute) {
    var name = _baseName(attribute).toLowerCase();
    if (caseExactAttributes.contains(name)) return ValueMatcher.octetString;
    if (dnAttributes.contains(name)) return ValueMatcher.distinguishedName;
    var schema = _schema;
    if (schema == null) return ValueMatcher.caseIgnore;
    var cached = _matchers['=$name'];
    if (cached != null && identical(cached.$1, schema) && cached.$2 == schema.version) return cached.$3;
    var m = _computeMatcher(schema, name);
    _matchers['=$name'] = (schema, schema.version, m);
    return m;
  }

  ValueMatcher _computeMatcher(Schema schema, String name) {
    if (schema.attributeType(name) == null) return ValueMatcher.caseIgnore;
    var rule = schema.equalityRule(name);
    var syntax = schema.syntaxOf(name);
    var m = (rule == null ? null : ValueMatcher.forRule(rule)) ?? ValueMatcher.forRule(LdapSyntaxes.defaultEquality(syntax))!;
    if (m.rule == MatchingRuleIds.objectIdentifierMatch) {
      // object class and attribute type names compare equal to their OIDs
      return ValueMatcher.custom(MatchingRuleIds.objectIdentifierMatch, (v) {
        var s = utf8.decode(v, allowMalformed: true).trim();
        var oid = schema.objectClass(s)?.oid ?? schema.attributeType(s)?.oid ?? s;
        return oid.toLowerCase();
      }, substring: (s) => s.toLowerCase());
    }
    return m;
  }

  /// The ordering matcher of [attribute] from the [schema] (ORDERING or the
  /// default ordering of its syntax), or null (the legacy ordering is used:
  /// numeric for integers, else string).
  ValueMatcher? orderingMatcherFor(String attribute) {
    var schema = _schema;
    var name = _baseName(attribute).toLowerCase();
    if (schema == null || schema.attributeType(name) == null) return null;
    var rule = schema.orderingRule(name) ?? LdapSyntaxes.defaultOrdering(schema.syntaxOf(name));
    var m = rule == null ? null : ValueMatcher.forRule(rule);
    return m != null && m.hasOrdering ? m : null;
  }

  /// The substring matcher of [attribute], or null for the legacy behaviour
  /// (case insensitive, byte-wise for [caseExactAttributes]).
  ValueMatcher? substringMatcherFor(String attribute) {
    var schema = _schema;
    var name = _baseName(attribute).toLowerCase();
    if (schema == null || caseExactAttributes.contains(name) || schema.attributeType(name) == null) return null;
    var rule = schema.substringRule(name);
    return (rule == null ? null : ValueMatcher.forRule(rule)) ?? matcherFor(name);
  }

  // strip attribute options (cn;lang-en -> cn)
  static String _baseName(String a) {
    var i = a.indexOf(';');
    return i < 0 ? a : a.substring(0, i);
  }

  bool _isSubschemaDn(DistinguishedName dn) {
    if (_schema == null) return false;
    try {
      return DistinguishedName.parse(subschemaSubentryDn) == dn;
    } on InvalidDnException {
      return false;
    }
  }

  /// The subschema subentry, or null when there is no [schema].
  LdapEntry? get subschemaEntry {
    var s = _schema;
    if (s == null) return null;
    var e = s.subschemaEntry(subschemaSubentryDn);
    var now = generalizedTime(_created);
    e.setAttribute('createTimestamp', now);
    e.setAttribute('modifyTimestamp', now);
    return e;
  }

  final DateTime _created = DateTime.now();

  /// Number of entries.
  int get entryCount => _entries.length;

  /// Copies of all entries, parents before children (insertion order).
  List<LdapEntry> get entries => _entries.values.map((e) => e.copy()).toList();

  /// Removes all entries.
  void clear() => _entries.clear();

  static DistinguishedName _parse(String dn) {
    try {
      return DistinguishedName.parse(dn);
    } on InvalidDnException catch (e) {
      throw LdapServerException(ResultCode.INVALID_DN_SYNTAX, e.message);
    }
  }

  /// A copy of the entry [dn], or null.
  LdapEntry? getEntry(String dn) => getEntryRef(dn)?.copy();

  /// The stored entry [dn] (not a copy: do not modify it), or null.
  LdapEntry? getEntryRef(String dn) {
    try {
      return _entries[DistinguishedName.normalize(dn)];
    } on InvalidDnException {
      return null;
    }
  }

  bool entryExists(String dn) => getEntryRef(dn) != null;

  bool _isBaseDn(DistinguishedName dn) => baseDns.any((b) => b == dn);

  bool _inNamingContext(DistinguishedName dn) => baseDns.any((b) => dn.isDescendantOf(b));

  // DN of the nearest existing ancestor (for matchedDN)
  String _matchedDn(DistinguishedName dn) {
    var p = dn.parent;
    while (p != null && !p.isEmpty) {
      var e = _entries[p.normalized];
      if (e != null) return e.dn;
      p = p.parent;
    }
    return '';
  }

  LdapEntry _require(String dn) {
    var parsed = _parse(dn);
    var e = _entries[parsed.normalized];
    if (e == null) {
      throw LdapServerException(
          ResultCode.NO_SUCH_OBJECT, 'Entry $dn does not exist', _matchedDn(parsed));
    }
    return e;
  }

  static String generalizedTime([DateTime? t]) {
    var d = (t ?? DateTime.now()).toUtc();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${d.year.toString().padLeft(4, '0')}${two(d.month)}${two(d.day)}'
        '${two(d.hour)}${two(d.minute)}${two(d.second)}Z';
  }

  /// Adds a copy of [entry]. The parent must exist unless the entry is one
  /// of the [baseDns]. Values of the RDN are added if missing.
  void add(LdapEntry entry) {
    var dn = _parse(entry.dn);
    if (dn.isEmpty) throw LdapServerException(ResultCode.UNWILLING_TO_PERFORM, 'Can not add the root DSE');
    if (!_inNamingContext(dn)) {
      throw LdapServerException(ResultCode.NO_SUCH_OBJECT, '${entry.dn} is not below any naming context');
    }
    if (_entries.containsKey(dn.normalized)) {
      throw LdapServerException(ResultCode.ENTRY_ALREADY_EXISTS, 'Entry ${entry.dn} already exists');
    }
    if (!_isBaseDn(dn) && !_entries.containsKey(dn.parent!.normalized)) {
      throw LdapServerException(
          ResultCode.NO_SUCH_OBJECT, 'Parent of ${entry.dn} does not exist', _matchedDn(dn));
    }
    var e = entry.copy();
    for (var ava in dn.rdn.components) {
      if (!_hasValue(e, ava.type, utf8.encode(ava.value))) e.addValues(ava.type, [ava.value]);
    }
    checkSchema(e);
    if (generateOperationalAttributes) {
      var now = generalizedTime();
      if (!e.hasAttribute('createTimestamp')) e.setAttribute('createTimestamp', now);
      if (!e.hasAttribute('modifyTimestamp')) e.setAttribute('modifyTimestamp', now);
    }
    _entries[dn.normalized] = e;
  }

  /// Deletes [dn]. With [subtree] false (default) the entry must be a leaf.
  void delete(String dn, {bool subtree = false}) {
    var e = _require(dn);
    var parsed = e.parsedDn;
    var children = _entries.values.where((c) => c.parsedDn.isDescendantOf(parsed, strict: true)).toList();
    if (children.isNotEmpty && !subtree) {
      throw LdapServerException(ResultCode.NOT_ALLOWED_ON_NONLEAF, 'Entry $dn has children');
    }
    for (var c in children) {
      _entries.remove(c.parsedDn.normalized);
    }
    _entries.remove(parsed.normalized);
  }

  bool _hasValue(LdapEntry e, String attribute, List<int> value) =>
      e.get(attribute)?.values.any((v) => evaluator.valuesEqual(attribute, v, value)) ?? false;

  /// Applies [modifications] atomically. Modification values may be
  /// [String], `List<int>` or [ASN1OctetString].
  void modify(String dn, List<Modification> modifications) {
    var stored = _require(dn);
    var e = stored.copy();
    for (var m in modifications) {
      var name = m.attributeName;
      var values = m.values.map((v) => ldapValueBytes(v as Object)).toList();
      switch (m.operation) {
        case Modification.ADD:
          if (values.isEmpty) {
            throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'add of $name without values');
          }
          for (var v in values) {
            if (_hasValue(e, name, v)) {
              throw LdapServerException(ResultCode.ATTRIBUTE_OR_VALUE_EXISTS, '$name already has the value');
            }
            e.addValues(name, [v]);
          }
          break;
        case Modification.DELETE:
          var a = e.get(name);
          if (a == null) {
            throw LdapServerException(ResultCode.NO_SUCH_ATTRIBUTE, 'Entry has no attribute $name');
          }
          if (values.isEmpty) {
            e.removeAttribute(name);
          } else {
            for (var v in values) {
              var idx = a.values.indexWhere((x) => evaluator.valuesEqual(name, x, v));
              if (idx < 0) {
                throw LdapServerException(ResultCode.NO_SUCH_ATTRIBUTE, '$name does not have the value');
              }
              a.values.removeAt(idx);
            }
            if (a.values.isEmpty) e.removeAttribute(name);
          }
          break;
        case Modification.REPLACE:
          if (values.isEmpty) {
            e.removeAttribute(name);
          } else {
            var unique = <Uint8List>[];
            for (var v in values) {
              if (!unique.any((u) => evaluator.valuesEqual(name, u, v))) unique.add(v);
            }
            e.setAttribute(name, unique);
          }
          break;
        case Modification.INCREMENT:
          var a = e.get(name);
          if (a == null) {
            throw LdapServerException(ResultCode.NO_SUCH_ATTRIBUTE, 'Entry has no attribute $name');
          }
          var by = values.isEmpty ? BigInt.one : BigInt.tryParse(utf8.decode(values.first).trim());
          if (by == null) {
            throw LdapServerException(ResultCode.INVALID_ATTRIBUTE_SYNTAX, 'Increment value is not an integer');
          }
          var updated = <Uint8List>[];
          for (var v in a.values) {
            var n = BigInt.tryParse(utf8.decode(v).trim());
            if (n == null) {
              throw LdapServerException(ResultCode.CONSTRAINT_VIOLATION, '$name is not an integer');
            }
            updated.add(utf8.encode('${n + by}'));
          }
          e.setAttribute(name, updated);
          break;
        default:
          throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'Unknown modification ${m.operation}');
      }
    }
    for (var ava in e.parsedDn.rdn.components) {
      if (!_hasValue(e, ava.type, utf8.encode(ava.value))) {
        throw LdapServerException(ResultCode.NOT_ALLOWED_ON_RDN, 'Can not remove the RDN value of ${ava.type}');
      }
    }
    checkSchema(e, before: stored);
    if (generateOperationalAttributes) e.setAttribute('modifyTimestamp', generalizedTime());
    _entries[stored.parsedDn.normalized] = e;
  }

  /// Renames / moves [dn] (and its subtree). Returns the new DN.
  String modifyDn(String dn, String newRdn, {bool deleteOldRdn = true, String? newSuperior}) {
    var e = _require(dn);
    var oldDn = e.parsedDn;
    RelativeDistinguishedName rdn;
    try {
      rdn = RelativeDistinguishedName.parse(newRdn);
    } on InvalidDnException catch (x) {
      throw LdapServerException(ResultCode.INVALID_DN_SYNTAX, x.message);
    }
    DistinguishedName parent;
    String parentString;
    if (newSuperior != null) {
      parent = _parse(newSuperior);
      if (!_entries.containsKey(parent.normalized) && !parent.isEmpty) {
        throw LdapServerException(ResultCode.NO_SUCH_OBJECT, 'New superior $newSuperior does not exist',
            _matchedDn(parent.child(rdn)));
      }
      parentString = _entries[parent.normalized]?.dn ?? newSuperior;
    } else {
      parent = oldDn.parent!;
      var p = _entries[parent.normalized];
      parentString = p?.dn ?? _suffixString(e.dn, oldDn);
    }
    var newDn = parent.child(rdn);
    if (newDn != oldDn && _entries.containsKey(newDn.normalized)) {
      throw LdapServerException(ResultCode.ENTRY_ALREADY_EXISTS, 'Entry $newDn already exists');
    }
    if (newDn.isDescendantOf(oldDn, strict: true)) {
      throw LdapServerException(ResultCode.UNWILLING_TO_PERFORM, 'Can not move an entry below itself');
    }
    var newDnString = parentString.isEmpty ? rdn.toString() : '$rdn,$parentString';

    var moved = e.copy()..dn = newDnString;
    if (deleteOldRdn) {
      for (var ava in oldDn.rdn.components) {
        var inNew = rdn.components.any((c) =>
            c.type.toLowerCase() == ava.type.toLowerCase() &&
            evaluator.valuesEqual(c.type, utf8.encode(c.value), utf8.encode(ava.value)));
        if (inNew) continue;
        var a = moved.get(ava.type);
        if (a == null) continue;
        a.values.removeWhere((v) => evaluator.valuesEqual(ava.type, v, utf8.encode(ava.value)));
        if (a.values.isEmpty) moved.removeAttribute(ava.type);
      }
    }
    for (var ava in rdn.components) {
      if (!_hasValue(moved, ava.type, utf8.encode(ava.value))) moved.addValues(ava.type, [ava.value]);
    }
    checkSchema(moved, before: e);
    if (generateOperationalAttributes) moved.setAttribute('modifyTimestamp', generalizedTime());

    // re-key the subtree
    var subtree = _entries.values.where((c) => c.parsedDn.isDescendantOf(oldDn, strict: true)).toList();
    _entries.remove(oldDn.normalized);
    _entries[moved.parsedDn.normalized] = moved;
    for (var c in subtree) {
      _entries.remove(c.parsedDn.normalized);
      var depth = c.parsedDn.rdns.length - oldDn.rdns.length;
      var head = c.parsedDn.rdns.sublist(0, depth).join(',');
      c.dn = '$head,$newDnString';
      _entries[c.parsedDn.normalized] = c;
    }
    return newDnString;
  }

  // the suffix of [dn] string that corresponds to the parent of [parsed]
  static String _suffixString(String dn, DistinguishedName parsed) => parsed.parent!.toString();

  /// Compares [value] with the values of [attribute] in [dn].
  bool compare(String dn, String attribute, Object value) {
    var e = _require(dn);
    if (!e.hasAttribute(attribute)) {
      throw LdapServerException(ResultCode.NO_SUCH_ATTRIBUTE, 'Entry has no attribute $attribute');
    }
    return _hasValue(e, attribute, ldapValueBytes(value));
  }

  /// Checks a simple bind password against [passwordAttributes] of [dn].
  bool checkPassword(String dn, List<int> password) {
    var e = getEntryRef(dn);
    if (e == null) return false;
    for (var a in passwordAttributes) {
      if (e.get(a)?.values.any((v) => ldapBytesEqual(v, password)) ?? false) return true;
    }
    return false;
  }

  /// Values used for matching: stored values plus virtual attributes.
  List<Uint8List> attributeValuesForMatching(LdapEntry entry, String attribute) {
    var a = entry.get(attribute);
    if (a != null) return a.values;
    if (generateOperationalAttributes) {
      var v = _virtual(entry, attribute.toLowerCase());
      if (v != null) return [utf8.encode(v)];
    }
    return const [];
  }

  String? _virtual(LdapEntry entry, String lowerName) {
    switch (lowerName) {
      case 'entrydn':
        return entry.dn;
      case 'hassubordinates':
        var dn = entry.parsedDn;
        return _entries.values.any((c) => c.parsedDn.isChildOf(dn)) ? 'TRUE' : 'FALSE';
      case 'subschemasubentry':
        return _schema == null ? null : subschemaSubentryDn;
    }
    return null;
  }

  /// The root DSE (the entry with the empty DN).
  LdapEntry get rootDse {
    var e = LdapEntry('', {
      'objectClass': ['top', 'ldapRootDSE'],
      'namingContexts': baseDns.map((b) => b.toString()).toList(),
      'supportedLDAPVersion': '3',
      'vendorName': 'dartdap_plus',
      if (_schema != null) 'subschemaSubentry': subschemaSubentryDn,
    });
    rootDseAttributes.forEach((k, v) => e.setAttribute(k, v));
    return e;
  }

  /// Searches the directory.
  ///
  /// [filter] is a [Filter] or an RFC 4515 string (default: all entries).
  /// [attributes] follows the LDAP rules: empty or `*` = all user attributes,
  /// `+` = all operational attributes, `1.1` = no attributes; names are case
  /// insensitive. [sizeLimit] 0 means no limit (the result is truncated, no
  /// exception is thrown). The base entry must exist (an empty [baseDn] with
  /// [scope] base returns the [rootDse]).
  List<LdapEntry> search(String baseDn,
      {int scope = SearchScope.SUB_LEVEL,
      Object? filter,
      List<String> attributes = const [],
      int sizeLimit = 0}) {
    var f = filter == null
        ? Filter.present('objectClass')
        : filter is Filter
            ? filter
            : parseQuery(filter.toString());
    var base = _parse(baseDn);
    var result = <LdapEntry>[];
    if (base.isEmpty && scope == SearchScope.BASE_LEVEL) {
      var root = rootDse;
      if (evaluator.matches(f, root) || f.filterType == Filter.TYPE_PRESENCE) {
        // root DSE attributes are returned with '*' too
        result.add(selectAttributes(root, attributes, operationalAsUser: true));
      }
      return result;
    }
    if (_isSubschemaDn(base)) {
      var sub = subschemaEntry!;
      if (scope == SearchScope.BASE_LEVEL || scope == SearchScope.SUB_LEVEL) {
        if (evaluator.matches(f, sub)) result.add(selectAttributes(sub, attributes));
      }
      return result;
    }
    if (!base.isEmpty && !_entries.containsKey(base.normalized)) {
      throw LdapServerException(ResultCode.NO_SUCH_OBJECT, 'Entry $baseDn does not exist', _matchedDn(base));
    }
    for (var e in _entries.values) {
      var dn = e.parsedDn;
      bool inScope;
      switch (scope) {
        case SearchScope.BASE_LEVEL:
          inScope = dn == base;
          break;
        case SearchScope.ONE_LEVEL:
          inScope = dn.isChildOf(base);
          break;
        case SearchScope.SUBORDINATE_SUBTREE:
          inScope = dn.isDescendantOf(base, strict: true);
          break;
        default:
          inScope = dn.isDescendantOf(base);
      }
      if (!inScope || !evaluator.matches(f, e)) continue;
      result.add(selectAttributes(e, attributes));
      if (sizeLimit > 0 && result.length >= sizeLimit) break;
    }
    return result;
  }

  /// A copy of [entry] holding only the requested [attributes] (see
  /// [search]).
  ///
  /// With [operationalAsUser], operational attributes are returned with `*`
  /// too (used for the root DSE).
  LdapEntry selectAttributes(LdapEntry entry, List<String> attributes, {bool operationalAsUser = false}) {
    var names = attributes.map((a) => _baseName(a).toLowerCase()).toList();
    var all = names.isEmpty || names.contains('*');
    var allOperational = names.contains('+');
    var out = LdapEntry(entry.dn);
    for (var a in entry.attributes) {
      var lower = a.name.toLowerCase();
      var operational = !operationalAsUser && isOperationalAttribute(lower);
      var wanted = names.contains(lower) || (operational ? allOperational : all || allOperational && operationalAsUser);
      if (!wanted) continue;
      out.putAttribute(a.copy());
    }
    if (generateOperationalAttributes) {
      for (var v in const ['entryDN', 'hasSubordinates', 'subschemaSubentry']) {
        var lower = v.toLowerCase();
        if ((names.contains(lower) || allOperational) && !entry.hasAttribute(v)) {
          var value = _virtual(entry, lower);
          if (value != null) out.setAttribute(v, value);
        }
      }
    }
    return out;
  }

  /// Applies the records of an LDIF document (content records and
  /// add / delete / modify / moddn change records). Returns the number of
  /// records applied.
  int importLdif(String ldif) {
    var n = 0;
    for (var r in LdifReader.parse(ldif)) {
      switch (r) {
        case LdifAddRecord():
          add(r.entry);
        case LdifDeleteRecord():
          delete(r.dn);
        case LdifModifyRecord():
          modify(r.dn, r.modifications);
        case LdifModDnRecord():
          modifyDn(r.dn, r.newRdn, deleteOldRdn: r.deleteOldRdn, newSuperior: r.newSuperior);
      }
      n++;
    }
    return n;
  }

  /// Exports the entries (optionally only the subtree of [baseDn]) as LDIF.
  String exportLdif({String? baseDn, LdifWriter writer = const LdifWriter()}) {
    var base = baseDn == null ? null : _parse(baseDn);
    var list = _entries.values.where((e) => base == null || e.parsedDn.isDescendantOf(base));
    return writer.writeEntries(list);
  }
}
