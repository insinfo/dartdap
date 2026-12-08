import 'dart:async';
import 'dart:convert';

import '../core/filter.dart';
import '../core/ldap_result.dart';
import '../core/query_parser.dart';
import '../core/search_scope.dart';
import 'distinguished_name.dart';
import 'in_memory_directory.dart';
import 'ldap_entry.dart';
import 'operations.dart';
import 'server_exception.dart';

/// A right checked by [AccessControl].
enum AccessRight {
  /// See the entry / the attribute in search results.
  read,

  /// Use the attribute in a search filter.
  search,

  /// Compare the attribute.
  compare,

  /// Modify the attribute.
  write,

  /// Create the entry.
  add,

  /// Delete the entry.
  delete,

  /// Rename / move the entry (modify DN).
  rename,
}

/// Whether a matching [AccessRule] grants or refuses.
enum AccessEffect { allow, deny }

/// Who an [AccessRule] applies to.
class AccessSubject {
  final String kind;
  final String? dn;
  final String memberAttribute;

  const AccessSubject._(this.kind, [this.dn, this.memberAttribute = 'member']);

  /// Everybody, bound or not.
  static const anyone = AccessSubject._('anyone');

  /// Anonymous connections.
  static const anonymous = AccessSubject._('anonymous');

  /// Any bound connection.
  static const authenticated = AccessSubject._('authenticated');

  /// The bound user on their own entry.
  static const self = AccessSubject._('self');

  /// The user bound as [dn].
  AccessSubject.dn(String dn) : this._('dn', dn);

  /// Users whose entry is [base] or below it.
  AccessSubject.subtree(String base) : this._('subtree', base);

  /// Members of the group [groupDn] (nested groups included), through
  /// [memberAttribute] (`member`, `uniqueMember`, ...).
  AccessSubject.group(String groupDn, {String memberAttribute = 'member'}) : this._('group', groupDn, memberAttribute);

  /// Parses `anyone` (or `*`), `anonymous`, `authenticated` (or `users`),
  /// `self`, `dn:<dn>`, `subtree:<dn>` and `group:<dn>`.
  factory AccessSubject.parse(String s) {
    var t = s.trim();
    var lower = t.toLowerCase();
    switch (lower) {
      case 'anyone':
      case '*':
        return anyone;
      case 'anonymous':
        return anonymous;
      case 'authenticated':
      case 'users':
        return authenticated;
      case 'self':
        return self;
    }
    if (lower.startsWith('dn:')) return AccessSubject.dn(t.substring(3).trim());
    if (lower.startsWith('subtree:')) return AccessSubject.subtree(t.substring(8).trim());
    if (lower.startsWith('group:')) return AccessSubject.group(t.substring(6).trim());
    throw FormatException('Unknown access subject "$s"');
  }

  bool matches(InMemoryDirectory directory, String bindDn, String targetDn) {
    switch (kind) {
      case 'anyone':
        return true;
      case 'anonymous':
        return bindDn.isEmpty;
      case 'authenticated':
        return bindDn.isNotEmpty;
      case 'self':
        return bindDn.isNotEmpty && DistinguishedName.equal(bindDn, targetDn);
      case 'dn':
        return bindDn.isNotEmpty && DistinguishedName.equal(bindDn, dn!);
      case 'subtree':
        if (bindDn.isEmpty) return false;
        try {
          return DistinguishedName.parse(bindDn).isDescendantOf(DistinguishedName.parse(dn!));
        } on InvalidDnException {
          return false;
        }
      case 'group':
        return bindDn.isNotEmpty && _isMember(directory, bindDn);
    }
    return false;
  }

  bool _isMember(InMemoryDirectory directory, String bindDn) {
    var seen = <String>{};
    var queue = [dn!];
    while (queue.isNotEmpty) {
      var g = directory.getEntryRef(queue.removeLast());
      if (g == null || !seen.add(g.parsedDn.normalized)) continue;
      for (var m in g.getStrings(memberAttribute)) {
        if (DistinguishedName.equal(m, bindDn)) return true;
        queue.add(m);
      }
    }
    return false;
  }

  @override
  String toString() => dn == null ? kind : '$kind:$dn';
}

/// One access control rule: [effect] for [rights] by [subjects] on the
/// entries at [base] (within [scope]) that match [filter], limited to
/// [attributes] (null = every attribute and the entry itself).
class AccessRule {
  final String base;
  final int scope;
  final AccessEffect effect;
  final Set<AccessRight> rights;
  final List<AccessSubject> subjects;

  /// Lower case attribute names, or null for all. A rule with attributes
  /// does not apply to entry level checks (seeing / adding / deleting /
  /// renaming the entry).
  final Set<String>? attributes;
  final Filter? filter;

  final DistinguishedName _base;

  AccessRule({
    required this.base,
    this.scope = SearchScope.SUB_LEVEL,
    this.effect = AccessEffect.allow,
    required Set<AccessRight> rights,
    required this.subjects,
    Iterable<String>? attributes,
    Object? filter,
  })  : rights = Set.unmodifiable(rights),
        attributes = attributes?.map((a) => a.toLowerCase()).toSet(),
        filter = filter == null ? null : (filter is Filter ? filter : parseQuery('$filter')),
        _base = DistinguishedName.parse(base);

  /// A rule from JSON:
  ///
  /// ```json
  /// {"base": "ou=people,dc=example,dc=com", "scope": "sub",
  ///  "effect": "deny", "rights": ["read", "search"], "who": ["anyone"],
  ///  "attributes": ["userPassword"], "filter": "(objectClass=person)"}
  /// ```
  ///
  /// `scope` is `base`, `one`, `sub` (default) or `children`; `rights` may
  /// also be `all`; `who` lists [AccessSubject.parse] values.
  factory AccessRule.fromJson(Map<String, dynamic> json) {
    var rights = <AccessRight>{};
    for (var r in (json['rights'] as List? ?? const ['all']).map((e) => '$e'.toLowerCase())) {
      if (r == 'all') {
        rights.addAll(AccessRight.values);
      } else {
        rights.add(AccessRight.values.firstWhere((v) => v.name == r,
            orElse: () => throw FormatException('Unknown access right "$r"')));
      }
    }
    var who = json['who'] ?? json['subjects'] ?? const ['anyone'];
    return AccessRule(
      base: '${json['base'] ?? ''}',
      scope: _scope('${json['scope'] ?? 'sub'}'),
      effect: '${json['effect'] ?? 'allow'}'.toLowerCase() == 'deny' ? AccessEffect.deny : AccessEffect.allow,
      rights: rights,
      subjects: [for (var w in (who is List ? who : [who])) AccessSubject.parse('$w')],
      attributes: (json['attributes'] as List?)?.map((e) => '$e'),
      filter: json['filter'],
    );
  }

  static int _scope(String s) {
    switch (s.toLowerCase()) {
      case 'base':
        return SearchScope.BASE_LEVEL;
      case 'one':
      case 'onelevel':
        return SearchScope.ONE_LEVEL;
      case 'children':
      case 'subordinate':
        return SearchScope.SUBORDINATE_SUBTREE;
      case 'sub':
      case 'subtree':
        return SearchScope.SUB_LEVEL;
    }
    throw FormatException('Unknown scope "$s"');
  }

  bool _inScope(DistinguishedName dn) {
    switch (scope) {
      case SearchScope.BASE_LEVEL:
        return dn == _base;
      case SearchScope.ONE_LEVEL:
        return dn.isChildOf(_base);
      case SearchScope.SUBORDINATE_SUBTREE:
        return dn.isDescendantOf(_base, strict: true);
      default:
        return dn.isDescendantOf(_base);
    }
  }

  /// True if this rule applies to [right] by [bindDn] on [dn] ([entry] is
  /// the entry, for the [filter]) and [attribute] (null = entry level).
  bool appliesTo(InMemoryDirectory directory, String bindDn, DistinguishedName dn, LdapEntry? entry,
      AccessRight right, String? attribute) {
    if (!rights.contains(right)) return false;
    if (attributes != null && (attribute == null || !attributes!.contains(attribute))) return false;
    if (!_inScope(dn)) return false;
    if (filter != null && (entry == null || !directory.evaluator.matches(filter!, entry))) return false;
    return subjects.any((s) => s.matches(directory, bindDn, dn.toString()));
  }
}

/// A configurable access control list for [LdapServer], as an interceptor:
/// add it to [LdapServer.interceptors] (after interceptors that rewrite
/// DNs).
///
/// The [rules] are checked in order and the first one that applies decides
/// (allow or deny); when none applies, [defaultAllow] decides. Checks:
///
/// * search: entries the user may not [AccessRight.read] are left out, as
///   are entries where an attribute of the filter may not be
///   [AccessRight.search]ed; unreadable attributes are removed;
/// * compare: [AccessRight.compare] on the attribute;
/// * add: [AccessRight.add] on the new entry; delete: [AccessRight.delete];
///   modify DN: [AccessRight.rename] (and [AccessRight.add] at the new
///   place when moving);
/// * modify: [AccessRight.write] on every modified attribute.
///
/// The root DSE and the subschema entry are always readable. The DNs of
/// [LdapServer.additionalBindCredentials] and [administrators] bypass the
/// rules. Refusals return insufficientAccessRights.
///
/// ```dart
/// server.interceptors.add(AccessControl([
///   AccessRule(base: 'dc=example,dc=com', effect: AccessEffect.deny,
///       rights: {AccessRight.read, AccessRight.search, AccessRight.compare},
///       subjects: [AccessSubject.anyone], attributes: ['userPassword']),
///   AccessRule(base: 'dc=example,dc=com', rights: {AccessRight.write},
///       subjects: [AccessSubject.self], attributes: ['telephoneNumber']),
///   AccessRule(base: 'dc=example,dc=com', rights: {AccessRight.read, AccessRight.search, AccessRight.compare},
///       subjects: [AccessSubject.authenticated]),
/// ]));
/// ```
class AccessControl extends LdapServerInterceptor {
  final List<AccessRule> rules;

  /// The decision when no rule applies (default false: deny).
  bool defaultAllow;

  /// DNs that bypass the rules.
  final Set<String> administrators;

  AccessControl(this.rules, {this.defaultAllow = false, Set<String>? administrators})
      : administrators = administrators ?? {};

  /// An ACL from JSON: `{"defaultAllow": false, "administrators": [...],
  /// "rules": [ ... ]}` (see [AccessRule.fromJson]) or just the list of
  /// rules.
  factory AccessControl.fromJson(Object json) {
    if (json is String) json = jsonDecode(json) as Object;
    if (json is List) return AccessControl([for (var r in json) AccessRule.fromJson(r as Map<String, dynamic>)]);
    var m = json as Map<String, dynamic>;
    return AccessControl(
      [for (var r in m['rules'] as List? ?? const []) AccessRule.fromJson(r as Map<String, dynamic>)],
      defaultAllow: m['defaultAllow'] == true,
      administrators: {for (var a in m['administrators'] as List? ?? const []) '$a'},
    );
  }

  bool _bypass(LdapClientContext context) {
    var bindDn = context.bindDn;
    if (bindDn.isEmpty) return false;
    return context.server.additionalBindCredentials.keys.any((k) => DistinguishedName.equal(k, bindDn)) ||
        administrators.any((a) => DistinguishedName.equal(a, bindDn));
  }

  /// The decision for [right] by the user bound on [context] on the entry
  /// [dn] ([entry] for filters, looked up when null) and [attribute] (null
  /// = entry level).
  bool isAllowed(LdapClientContext context, String dn, AccessRight right, {String? attribute, LdapEntry? entry}) {
    if (_bypass(context)) return true;
    DistinguishedName parsed;
    try {
      parsed = DistinguishedName.parse(dn);
    } on InvalidDnException {
      return false;
    }
    var directory = context.directory;
    entry ??= directory.getEntryRef(dn);
    var attr = attribute == null ? null : _base(attribute);
    for (var r in rules) {
      if (r.appliesTo(directory, context.bindDn, parsed, entry, right, attr)) return r.effect == AccessEffect.allow;
    }
    return defaultAllow;
  }

  static String _base(String a) {
    var i = a.indexOf(';');
    return (i < 0 ? a : a.substring(0, i)).toLowerCase();
  }

  void _require(LdapClientContext context, String dn, AccessRight right, {String? attribute, LdapEntry? entry}) {
    if (!isAllowed(context, dn, right, attribute: attribute, entry: entry)) {
      throw LdapServerException(ResultCode.INSUFFICIENT_ACCESS_RIGHTS,
          'Insufficient access rights: ${right.name}${attribute == null ? '' : ' $attribute'} on $dn');
    }
  }

  static void _filterAttributes(Filter f, Set<String> out) {
    if (f.attributeName != null) out.add(_base(f.attributeName!));
    for (var s in f.subFilters) {
      _filterAttributes(s, out);
    }
  }

  bool _special(LdapClientContext context, String dn) {
    if (dn.isEmpty) return true;
    var d = context.directory;
    if (d.schema == null) return false;
    return DistinguishedName.equal(dn, d.subschemaSubentryDn);
  }

  @override
  FutureOr<LdapEntry?> processSearchEntry(SearchOperation op, LdapEntry entry) {
    var c = op.context;
    if (_bypass(c) || _special(c, entry.dn)) return entry;
    var stored = c.directory.getEntryRef(entry.dn) ?? entry;
    if (!isAllowed(c, entry.dn, AccessRight.read, entry: stored)) return null;
    var filterAttributes = <String>{};
    _filterAttributes(op.filter, filterAttributes);
    for (var a in filterAttributes) {
      if (!isAllowed(c, entry.dn, AccessRight.search, attribute: a, entry: stored)) return null;
    }
    var out = LdapEntry(entry.dn);
    for (var a in entry.attributes) {
      if (isAllowed(c, entry.dn, AccessRight.read, attribute: a.name, entry: stored)) out.putAttribute(a);
    }
    return out;
  }

  @override
  void processCompareRequest(CompareOperation op) =>
      _require(op.context, op.dn, AccessRight.compare, attribute: op.attribute);

  @override
  void processAddRequest(AddOperation op) =>
      _require(op.context, op.entry.dn, AccessRight.add, entry: op.entry);

  @override
  void processDeleteRequest(DeleteOperation op) => _require(op.context, op.dn, AccessRight.delete);

  @override
  void processModifyRequest(ModifyOperation op) {
    var entry = op.context.directory.getEntryRef(op.dn);
    for (var m in op.modifications) {
      _require(op.context, op.dn, AccessRight.write, attribute: m.attributeName, entry: entry);
    }
  }

  @override
  void processModifyDnRequest(ModifyDnOperation op) {
    _require(op.context, op.dn, AccessRight.rename);
    var superior = op.newSuperior;
    if (superior != null && superior.isNotEmpty) {
      _require(op.context, '${op.newRdn},$superior', AccessRight.add, entry: op.context.directory.getEntryRef(op.dn));
    }
  }
}
