import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import '../core/filter.dart';
import '../core/ldap_result.dart';
import '../core/modification.dart';
import '../core/query_parser.dart';
import '../core/search_scope.dart';
import 'directory_backend.dart';
import 'directory_plugin.dart';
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
/// * Extension points: [plugins] (hooks on every write),
///   [addVirtualAttribute] (computed attributes), [addLinkedAttribute]
///   (back links such as `memberOf`, kept consistent automatically) and
///   [referentialIntegrityAttributes] (DN values updated on rename / delete).
/// * Every write is atomic: when it fails (a plugin, the schema or the
///   [backend] refuses it) nothing is changed. [transaction] groups several
///   writes into one atomic unit.
/// * Persistence: a [backend] ([FileDirectoryBackend]) makes writes durable;
///   reads are always served from memory.
/// * Indexes: [addIndex] keeps equality, presence and substring indexes of
///   an attribute, used by [search] to avoid scanning all entries. Base and
///   one level searches always use the DN indexes.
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

  // normalized DN -> normalized DNs of the children, in insertion order
  final Map<String, LinkedHashSet<String>> _children = {};

  // normalized DN -> insertion sequence (orders index based results)
  final Map<String, int> _seq = {};
  int _nextSeq = 0;

  // attribute (lower) -> index
  final Map<String, _AttributeIndex> _indexes = {};

  // open transaction: normalized DN -> state before it (null = absent)
  Map<String, LdapEntry?>? _undo;
  int _transactionDepth = 0;

  /// Where the entries are persisted (see [DirectoryBackend]).
  final DirectoryBackend backend;

  /// Hooks called on every write (see [DirectoryPlugin]), in order.
  final List<DirectoryPlugin> plugins = [];

  final Map<String, VirtualAttribute> _virtualAttributes = {};

  // linked attributes: forward (lower) -> back link name, back link (lower) -> forward (lower)
  final Map<String, String> _forwardLinks = {};
  final Map<String, String> _backLinks = {};

  // forward attribute (lower) -> target normalized DN -> source normalized DNs
  final Map<String, Map<String, Set<String>>> _reverse = {};

  /// Lower case names of DN valued attributes whose values are kept
  /// consistent: when an entry is renamed or moved the values pointing to
  /// it (or to its subordinates) are rewritten, and when it is deleted they
  /// are removed. The forward attributes of [addLinkedAttribute] are always
  /// handled.
  final Set<String> referentialIntegrityAttributes = {};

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
    DirectoryBackend? backend,
  })  : backend = backend ?? const MemoryDirectoryBackend(),
        baseDns = baseDns.map(DistinguishedName.parse).toList(),
        caseExactAttributes = caseExactAttributes.map((e) => e.toLowerCase()).toSet(),
        dnAttributes = dnAttributes.map((e) => e.toLowerCase()).toSet(),
        operationalAttributes = operationalAttributes.map((e) => e.toLowerCase()).toSet() {
    this.schema = schema;
    for (var e in this.backend.load()) {
      _put(e);
    }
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

  // ------------------------------------------------------------ extensions

  /// Registers a virtual attribute (replacing one with the same name).
  void addVirtualAttribute(VirtualAttribute attribute) =>
      _virtualAttributes[attribute.name.toLowerCase()] = attribute;

  /// Removes the virtual attribute [name]. Returns true if it existed.
  bool removeVirtualAttribute(String name) => _virtualAttributes.remove(name.toLowerCase()) != null;

  /// The registered virtual attributes.
  Iterable<VirtualAttribute> get virtualAttributes => _virtualAttributes.values;

  /// Makes [backLink] the back link of the DN valued attribute [forward],
  /// like `memberOf` for `member` in Active Directory: the back link of an
  /// entry holds the DNs of the entries whose [forward] attribute points to
  /// it. Back link values are computed (stored values are ignored), are
  /// returned with `*` and can be used in filters (including
  /// LDAP_MATCHING_RULE_IN_CHAIN). The [forward] values are kept consistent
  /// when their targets are renamed or deleted.
  void addLinkedAttribute(String forward, String backLink) {
    var f = forward.toLowerCase();
    var b = backLink.toLowerCase();
    _forwardLinks[f] = backLink;
    _backLinks[b] = f;
    dnAttributes.addAll([f, b]);
    _matchers.clear();
    var index = _reverse[f] = {};
    for (var e in _entries.values) {
      _indexLink(index, f, e);
    }
  }

  /// The linked attributes: forward name (lower case) -> back link name.
  Map<String, String> get linkedAttributes => Map.unmodifiable(_forwardLinks);

  /// The DNs of the entries whose [forward] attribute holds [dn] (an
  /// indexed lookup for linked attributes, a scan otherwise).
  List<String> referencingEntries(String forward, String dn) {
    var f = forward.toLowerCase();
    String key;
    try {
      key = DistinguishedName.normalize(dn);
    } on InvalidDnException {
      return const [];
    }
    var index = _reverse[f];
    if (index != null) {
      return (index[key] ?? const <String>{}).map((k) => _entries[k]?.dn).whereType<String>().toList();
    }
    return _entries.values
        .where((e) => e.getStrings(f).any((v) => _normalizeDn(v) == key))
        .map((e) => e.dn)
        .toList();
  }

  static String? _normalizeDn(String v) {
    try {
      return DistinguishedName.normalize(v);
    } on InvalidDnException {
      return null;
    }
  }

  void _indexLink(Map<String, Set<String>> index, String forward, LdapEntry e, {bool remove = false}) {
    var a = e.get(forward);
    if (a == null) return;
    var source = e.parsedDn.normalized;
    for (var v in a.values) {
      var target = _normalizeDn(utf8.decode(v, allowMalformed: true));
      if (target == null) continue;
      if (remove) {
        var set = index[target];
        set?.remove(source);
        if (set != null && set.isEmpty) index.remove(target);
      } else {
        index.putIfAbsent(target, () => <String>{}).add(source);
      }
    }
  }

  // stores [e] (replacing the entry with the same DN) and updates the indexes
  void _put(LdapEntry e) {
    var key = e.parsedDn.normalized;
    var old = _entries[key];
    var undo = _undo;
    if (undo != null && !undo.containsKey(key)) undo[key] = old;
    if (old != null) {
      _unindex(old);
    } else {
      var parent = e.parsedDn.parent;
      if (parent != null && !parent.isEmpty) {
        _children.putIfAbsent(parent.normalized, () => LinkedHashSet<String>()).add(key);
      }
      _seq[key] = _nextSeq++;
    }
    _entries[key] = e;
    _index(e);
  }

  void _drop(LdapEntry e) {
    var key = e.parsedDn.normalized;
    var old = _entries[key];
    if (old == null) return;
    var undo = _undo;
    if (undo != null && !undo.containsKey(key)) undo[key] = old;
    _entries.remove(key);
    _seq.remove(key);
    _unindex(old);
    var parent = e.parsedDn.parent;
    if (parent != null && !parent.isEmpty) {
      var set = _children[parent.normalized];
      set?.remove(key);
      if (set != null && set.isEmpty) _children.remove(parent.normalized);
    }
  }

  void _index(LdapEntry e) {
    _reverse.forEach((f, index) => _indexLink(index, f, e));
    if (_indexes.isNotEmpty) {
      var key = e.parsedDn.normalized;
      for (var i in _indexes.values) {
        i.add(key, e);
      }
    }
  }

  void _unindex(LdapEntry e) {
    _reverse.forEach((f, index) => _indexLink(index, f, e, remove: true));
    if (_indexes.isNotEmpty) {
      var key = e.parsedDn.normalized;
      for (var i in _indexes.values) {
        i.remove(key, e);
      }
    }
  }

  int _childrenOf(String key) => _children[key]?.length ?? 0;

  /// Number of direct subordinates of [dn].
  int childCount(String dn) {
    var key = _normalizeDn(dn);
    return key == null ? 0 : _childrenOf(key);
  }

  // the entries strictly below [key], parents first (insertion order within
  // a level)
  List<LdapEntry> _descendants(String key) {
    var out = <LdapEntry>[];
    var queue = Queue<String>()..add(key);
    while (queue.isNotEmpty) {
      var children = _children[queue.removeFirst()];
      if (children == null) continue;
      for (var c in children) {
        var e = _entries[c];
        if (e == null) continue;
        out.add(e);
        queue.add(c);
      }
    }
    return out;
  }

  // ------------------------------------------------------------ transactions

  /// Runs [body] as one atomic unit: if it throws, every change made by it
  /// (through this directory's methods) is undone and the exception is
  /// rethrown; otherwise the changes reach the [backend] as a single
  /// commit. Transactions can be nested: an inner one that fails is undone
  /// alone, and the outermost one commits.
  T transaction<T>(T Function() body) {
    var outer = _undo;
    var undo = _undo = <String, LdapEntry?>{};
    _transactionDepth++;
    try {
      var result = body();
      if (outer != null) {
        undo.forEach((k, v) => outer.putIfAbsent(k, () => v));
        _undo = outer;
        return result;
      }
      var changes = <DirectoryChange>[
        for (var k in undo.keys)
          if (!identical(undo[k], _entries[k])) DirectoryChange(k, _entries[k])
      ];
      _undo = null;
      if (changes.isNotEmpty) backend.commit(changes, _parentsFirst);
      return result;
    } catch (_) {
      _undo = null;
      _rollback(undo);
      _undo = outer;
      rethrow;
    } finally {
      _transactionDepth--;
    }
  }

  /// True while a [transaction] (or a write) is running.
  bool get inTransaction => _transactionDepth > 0;

  void _rollback(Map<String, LdapEntry?> undo) {
    for (var k in undo.keys) {
      var current = _entries[k];
      if (current != null) _drop(current);
    }
    var originals = undo.values.whereType<LdapEntry>().toList()
      ..sort((a, b) => a.parsedDn.rdns.length - b.parsedDn.rdns.length);
    for (var e in originals) {
      _put(e);
    }
  }

  /// Writes a new snapshot of all entries to the [backend] (for a
  /// [FileDirectoryBackend]: replaces the journal).
  void compact() => backend.compact(_parentsFirst());

  /// Closes the [backend] (files, locks). The directory must not be written
  /// afterwards.
  void close() => backend.close();

  Iterable<LdapEntry> _parentsFirst() => _entries.values;

  // ------------------------------------------------------------ indexes

  /// Indexes [attribute] (stored values only; back links and virtual
  /// attributes can not be indexed):
  ///
  /// * [equality]: `(attr=value)` (with the attribute's equality matcher);
  /// * [presence]: `(attr=*)`;
  /// * [substring]: `(attr=*abc*)` and friends, with an index of the
  ///   3-character sequences of the values (components shorter than 3
  ///   characters can not use it).
  ///
  /// [search] combines the indexes of the terms of AND / OR filters to find
  /// the candidate entries, then checks the full filter on each of them.
  /// Indexes are kept up to date by every write and are rebuilt when the
  /// schema changes the matching rule of the attribute.
  void addIndex(String attribute, {bool equality = true, bool presence = true, bool substring = false}) {
    var lower = _baseName(attribute).toLowerCase();
    var index = _AttributeIndex(lower, matcherFor(lower), equality: equality, presence: presence, substring: substring);
    _indexes[lower] = index;
    index.build(_entries);
  }

  /// Removes the index of [attribute]. Returns true if there was one.
  bool removeIndex(String attribute) => _indexes.remove(_baseName(attribute).toLowerCase()) != null;

  /// The indexed attributes (lower case).
  Set<String> get indexedAttributes => _indexes.keys.toSet();

  bool _computedAttribute(String lower) =>
      _backLinks.containsKey(lower) ||
      _virtualAttributes.containsKey(lower) ||
      (generateOperationalAttributes && (lower == 'entrydn' || lower == 'hassubordinates' || lower == 'subschemasubentry'));

  _AttributeIndex? _usableIndex(String? attribute) {
    if (attribute == null) return null;
    var lower = _baseName(attribute).toLowerCase();
    var index = _indexes[lower];
    if (index == null || _computedAttribute(lower)) return null;
    var m = matcherFor(lower);
    if (!identical(m, index.matcher)) {
      // the matching rule changed (schema): rebuild
      index = _indexes[lower] = _AttributeIndex(lower, m,
          equality: index.equality, presence: index.presence, substring: index.substring);
      index.build(_entries);
    }
    return index;
  }

  // The normalized DNs of the entries that may match [f], or null when the
  // indexes can not tell (all entries are candidates).
  Set<String>? _candidates(Filter f) {
    switch (f.filterType) {
      case Filter.TYPE_AND:
        Set<String>? best;
        var sets = <Set<String>>[];
        for (var sub in f.subFilters) {
          var c = _candidates(sub);
          if (c != null) sets.add(c);
        }
        if (sets.isEmpty) return null;
        sets.sort((a, b) => a.length - b.length);
        best = sets.first.toSet();
        for (var s in sets.skip(1)) {
          best.retainAll(s);
          if (best.isEmpty) break;
        }
        return best;
      case Filter.TYPE_OR:
        var out = <String>{};
        for (var sub in f.subFilters) {
          var c = _candidates(sub);
          if (c == null) return null;
          out.addAll(c);
        }
        return out;
      case Filter.TYPE_EQUALITY:
        var index = _usableIndex(f.attributeName);
        if (index == null || !index.equality) return null;
        var key = index.matcher.normalize(FilterEvaluator.assertionBytes(f.assertionValue));
        return key == null ? <String>{} : index.equal(key);
      case Filter.TYPE_PRESENCE:
        var index = _usableIndex(f.attributeName);
        if (index == null || !index.presence) return null;
        return index.present;
      case Filter.TYPE_SUBSTRING:
        var s = f as SubstringFilter;
        var index = _usableIndex(s.attributeName);
        if (index == null || !index.substring || !_substringIndexable(index.name)) return null;
        return index.substringCandidates([if (s.initial != null) s.initial!, ...s.any, if (s.finalString != null) s.finalString!]);
      default:
        return null;
    }
  }

  // substring rules whose matches are found by the 3-gram index (case and
  // separators are ignored by the index, so it may only over-approximate)
  bool _substringIndexable(String lower) {
    var m = substringMatcherFor(lower);
    if (m == null) return true;
    const rules = {
      MatchingRuleIds.caseIgnoreSubstringsMatch,
      MatchingRuleIds.caseExactSubstringsMatch,
      MatchingRuleIds.caseIgnoreIA5SubstringsMatch,
      MatchingRuleIds.caseIgnoreMatch,
      MatchingRuleIds.caseExactMatch,
      MatchingRuleIds.caseIgnoreIA5Match,
      MatchingRuleIds.caseExactIA5Match,
      MatchingRuleIds.telephoneNumberSubstringsMatch,
      MatchingRuleIds.numericStringSubstringsMatch,
    };
    return rules.contains(m.rule);
  }

  Set<String> get _integrityAttributes => {...referentialIntegrityAttributes, ..._forwardLinks.keys};

  // Rewrites (rename) or removes (delete) the DN values pointing to the
  // entries of [moved] (old normalized DN -> new DN string, or null when
  // deleted).
  void _updateReferences(Map<String, String?> moved) {
    var attrs = _integrityAttributes;
    if (attrs.isEmpty || moved.isEmpty) return;
    var sources = <String>{};
    for (var a in attrs) {
      var index = _reverse[a];
      if (index != null) {
        for (var k in moved.keys) {
          sources.addAll(index[k] ?? const <String>{});
        }
      } else {
        for (var e in _entries.values) {
          if (e.hasAttribute(a)) sources.add(e.parsedDn.normalized);
        }
      }
    }
    for (var key in sources) {
      var e = _entries[key];
      if (e == null) continue;
      LdapEntry? copy;
      for (var a in attrs) {
        var attr = e.get(a);
        if (attr == null) continue;
        var values = <Uint8List>[];
        var changed = false;
        for (var v in attr.values) {
          var target = _normalizeDn(utf8.decode(v, allowMalformed: true));
          if (target != null && moved.containsKey(target)) {
            changed = true;
            var to = moved[target];
            if (to != null) values.add(utf8.encode(to));
          } else {
            values.add(v);
          }
        }
        if (!changed) continue;
        copy ??= e.copy();
        if (values.isEmpty) {
          copy.removeAttribute(a);
        } else {
          copy.setAttribute(attr.name, values);
        }
      }
      if (copy == null) continue;
      for (var p in plugins) {
        p.prepareModify(this, e, copy);
      }
      _put(copy);
    }
  }

  /// Number of entries.
  int get entryCount => _entries.length;

  /// Copies of all entries, parents before children (insertion order).
  List<LdapEntry> get entries => _entries.values.map((e) => e.copy()).toList();

  /// Removes all entries.
  void clear() => transaction(() {
        for (var e in _entries.values.toList().reversed) {
          _drop(e);
        }
      });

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
  void add(LdapEntry entry) => transaction(() => _add(entry));

  void _add(LdapEntry entry) {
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
    for (var p in plugins) {
      p.prepareAdd(this, e);
    }
    checkSchema(e);
    if (generateOperationalAttributes) {
      var now = generalizedTime();
      if (!e.hasAttribute('createTimestamp')) e.setAttribute('createTimestamp', now);
      if (!e.hasAttribute('modifyTimestamp')) e.setAttribute('modifyTimestamp', now);
    }
    _put(e);
  }

  /// Deletes [dn]. With [subtree] false (default) the entry must be a leaf.
  void delete(String dn, {bool subtree = false}) => transaction(() => _delete(dn, subtree));

  void _delete(String dn, bool subtree) {
    var e = _require(dn);
    var parsed = e.parsedDn;
    if (!subtree && _childrenOf(parsed.normalized) > 0) {
      throw LdapServerException(ResultCode.NOT_ALLOWED_ON_NONLEAF, 'Entry $dn has children');
    }
    var children = subtree ? _descendants(parsed.normalized) : <LdapEntry>[];
    for (var p in plugins) {
      p.prepareDelete(this, e, children);
    }
    // deepest first
    children.sort((a, b) => b.parsedDn.rdns.length - a.parsedDn.rdns.length);
    var removed = <LdapEntry>[...children, e];
    for (var c in removed) {
      _drop(c);
    }
    _updateReferences({for (var c in removed) c.parsedDn.normalized: null});
    for (var c in removed) {
      for (var p in plugins) {
        p.entryDeleted(this, c);
      }
    }
  }

  bool _hasValue(LdapEntry e, String attribute, List<int> value) =>
      e.get(attribute)?.values.any((v) => evaluator.valuesEqual(attribute, v, value)) ?? false;

  /// Applies [modifications] atomically. Modification values may be
  /// [String], `List<int>` or [ASN1OctetString].
  ///
  /// With [permissive] (the permissive modify control), adding a value that
  /// already exists and deleting a value or attribute that does not exist
  /// are not errors.
  void modify(String dn, List<Modification> modifications, {bool permissive = false}) =>
      transaction(() => _modify(dn, modifications, permissive));

  void _modify(String dn, List<Modification> modifications, bool permissive) {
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
              if (permissive) continue;
              throw LdapServerException(ResultCode.ATTRIBUTE_OR_VALUE_EXISTS, '$name already has the value');
            }
            e.addValues(name, [v]);
          }
          break;
        case Modification.DELETE:
          var a = e.get(name);
          if (a == null) {
            if (permissive) break;
            throw LdapServerException(ResultCode.NO_SUCH_ATTRIBUTE, 'Entry has no attribute $name');
          }
          if (values.isEmpty) {
            e.removeAttribute(name);
          } else {
            for (var v in values) {
              var idx = a.values.indexWhere((x) => evaluator.valuesEqual(name, x, v));
              if (idx < 0) {
                if (permissive) continue;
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
    for (var p in plugins) {
      p.prepareModify(this, stored, e);
    }
    checkSchema(e, before: stored);
    if (generateOperationalAttributes) e.setAttribute('modifyTimestamp', generalizedTime());
    _put(e);
  }

  /// Renames / moves [dn] (and its subtree). Returns the new DN.
  String modifyDn(String dn, String newRdn, {bool deleteOldRdn = true, String? newSuperior}) =>
      transaction(() => _modifyDn(dn, newRdn, deleteOldRdn, newSuperior));

  String _modifyDn(String dn, String newRdn, bool deleteOldRdn, String? newSuperior) {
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
    for (var p in plugins) {
      p.prepareModifyDn(this, e, moved);
    }
    checkSchema(moved, before: e);
    if (generateOperationalAttributes) moved.setAttribute('modifyTimestamp', generalizedTime());

    // re-key the subtree, parents first
    var subtree = _descendants(oldDn.normalized);
    var renamed = <String, String?>{oldDn.normalized: newDnString};
    for (var c in [e, ...subtree]) {
      _drop(c);
    }
    _put(moved);
    for (var c in subtree) {
      var depth = c.parsedDn.rdns.length - oldDn.rdns.length;
      var head = c.parsedDn.rdns.sublist(0, depth).join(',');
      var old = c.parsedDn.normalized;
      var copy = c.copy()..dn = '$head,$newDnString';
      renamed[old] = copy.dn;
      _put(copy);
    }
    _updateReferences(renamed);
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
    var lower = _baseName(attribute).toLowerCase();
    var computed = _computedValues(entry, lower);
    if (computed != null) return computed;
    var a = entry.get(attribute);
    if (a != null) return a.values;
    if (generateOperationalAttributes) {
      var v = _virtual(entry, attribute.toLowerCase());
      if (v != null) return [utf8.encode(v)];
    }
    return const [];
  }

  // values of a back link or a registered virtual attribute, or null
  List<Uint8List>? _computedValues(LdapEntry entry, String lower) {
    var forward = _backLinks[lower];
    if (forward != null) {
      var sources = _reverse[forward]?[entry.parsedDn.normalized];
      return [
        for (var k in sources ?? const <String>{})
          if (_entries[k] != null) utf8.encode(_entries[k]!.dn)
      ];
    }
    var v = _virtualAttributes[lower];
    if (v == null) return null;
    var values = v.valuesOf(this, entry);
    return values == null || values.isEmpty ? null : values;
  }

  String? _virtual(LdapEntry entry, String lowerName) {
    switch (lowerName) {
      case 'entrydn':
        return entry.dn;
      case 'hassubordinates':
        return _childrenOf(entry.parsedDn.normalized) > 0 ? 'TRUE' : 'FALSE';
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
    for (var e in _scopeCandidates(base, scope, f)) {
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

  // the entries to test for a search: the base entry, its children, the
  // index candidates or all entries
  Iterable<LdapEntry> _scopeCandidates(DistinguishedName base, int scope, Filter f) {
    var key = base.normalized;
    if (scope == SearchScope.BASE_LEVEL || scope == SearchScope.ONE_LEVEL) {
      if (base.isEmpty) return _entries.values;
      if (scope == SearchScope.BASE_LEVEL) {
        var e = _entries[key];
        return e == null ? const [] : [e];
      }
      return (_children[key] ?? const <String>{}).map((k) => _entries[k]).whereType<LdapEntry>();
    }
    var candidates = _indexes.isEmpty ? null : _candidates(f);
    if (candidates != null) {
      var keys = candidates.toList()..sort((a, b) => (_seq[a] ?? 0) - (_seq[b] ?? 0));
      return keys.map((k) => _entries[k]).whereType<LdapEntry>();
    }
    if (base.isEmpty || _isBaseDn(base)) return _entries.values;
    var list = <LdapEntry>[if (scope != SearchScope.SUBORDINATE_SUBTREE) _entries[key]!, ..._descendants(key)];
    list.sort((a, b) => (_seq[a.parsedDn.normalized] ?? 0) - (_seq[b.parsedDn.normalized] ?? 0));
    return list;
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
      if (_backLinks.containsKey(lower)) continue; // computed below
      var operational = !operationalAsUser && isOperationalAttribute(lower);
      var wanted = names.contains(lower) || (operational ? allOperational : all || allOperational && operationalAsUser);
      if (!wanted) continue;
      out.putAttribute(a.copy());
    }
    if (entry.dn.isNotEmpty) {
      for (var f in _forwardLinks.entries) {
        var lower = f.value.toLowerCase();
        if (!names.contains(lower) && !all && !allOperational) continue;
        var values = _computedValues(entry, lower);
        if (values != null && values.isNotEmpty) out.setAttribute(f.value, values);
      }
      for (var v in _virtualAttributes.values) {
        var lower = v.name.toLowerCase();
        var wanted = names.contains(lower) || (v.returnedByDefault ? all : allOperational);
        if (!wanted) continue;
        var values = v.valuesOf(this, entry);
        if (values != null && values.isNotEmpty) out.setAttribute(v.name, values);
      }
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


class _AttributeIndex {
  final String name;
  final ValueMatcher matcher;
  final bool equality;
  final bool presence;
  final bool substring;

  final Map<String, Set<String>> _equal = {};
  final Set<String> present = {};
  final Map<String, Set<String>> _grams = {};

  _AttributeIndex(this.name, this.matcher, {required this.equality, required this.presence, required this.substring});

  void build(Map<String, LdapEntry> entries) {
    entries.forEach(add);
  }

  Set<String> equal(String key) => _equal[key] ?? const <String>{};

  void add(String key, LdapEntry e) => _apply(key, e, true);

  void remove(String key, LdapEntry e) => _apply(key, e, false);

  void _apply(String key, LdapEntry e, bool add) {
    var a = e.get(name);
    if (a == null || a.values.isEmpty) return;
    if (presence) {
      add ? present.add(key) : present.remove(key);
    }
    for (var v in a.values) {
      if (equality) {
        var n = matcher.normalize(v);
        if (n != null) _update(_equal, n, key, add);
      }
      if (substring) {
        for (var g in grams(utf8.decode(v, allowMalformed: true))) {
          _update(_grams, g, key, add);
        }
      }
    }
  }

  static void _update(Map<String, Set<String>> map, String k, String key, bool add) {
    if (add) {
      map.putIfAbsent(k, () => <String>{}).add(key);
    } else {
      var set = map[k];
      if (set == null) return;
      set.remove(key);
      if (set.isEmpty) map.remove(k);
    }
  }

  // case and separators are dropped so that the index finds every value
  // a case / space / hyphen insensitive substring rule may match
  static String loose(String s) => s.toLowerCase().replaceAll(RegExp(r'[\s\-.()+]'), '');

  static Set<String> grams(String s) {
    var l = loose(s);
    return {for (var i = 0; i + 3 <= l.length; i++) l.substring(i, i + 3)};
  }

  Set<String>? substringCandidates(List<String> components) {
    var all = <String>{for (var c in components) ...grams(c)};
    if (all.isEmpty) return null;
    Set<String>? out;
    var sorted = all.toList()..sort((a, b) => (_grams[a]?.length ?? 0) - (_grams[b]?.length ?? 0));
    for (var g in sorted) {
      var set = _grams[g];
      if (set == null) return <String>{};
      if (out == null) {
        out = set.toSet();
      } else {
        out.retainAll(set);
      }
      if (out.isEmpty) break;
    }
    return out;
  }
}
