import 'dart:convert';

import '../ldap_entry.dart';
import '../ldif.dart';
import 'ad_schema.dart';
import 'standard_schema.dart';

/// Thrown when a schema definition can not be parsed.
class SchemaException implements Exception {
  final String message;
  SchemaException(this.message);

  @override
  String toString() => 'SchemaException: $message';
}

/// The `USAGE` of an attribute type (RFC 4512 section 4.1.2).
enum AttributeUsage {
  userApplications('userApplications'),
  directoryOperation('directoryOperation'),
  distributedOperation('distributedOperation'),
  dSAOperation('dSAOperation');

  /// The keyword used in RFC 4512 definitions.
  final String keyword;
  const AttributeUsage(this.keyword);

  static AttributeUsage parse(String s) => AttributeUsage.values.firstWhere(
      (u) => u.keyword.toLowerCase() == s.toLowerCase(),
      orElse: () => throw SchemaException('unknown USAGE $s'));
}

/// The kind of an object class (RFC 4512 section 2.4).
enum ObjectClassKind {
  abstract('ABSTRACT'),
  structural('STRUCTURAL'),
  auxiliary('AUXILIARY');

  /// The keyword used in RFC 4512 definitions.
  final String keyword;
  const ObjectClassKind(this.keyword);
}

/// Base class of the schema elements: an OID, names, a description, the
/// OBSOLETE flag and `X-` extensions.
abstract class SchemaElement {
  /// The numeric OID (or, for elements defined with a non numeric OID such
  /// as `cn-oid`, that string).
  final String oid;

  /// The names (descriptors), possibly empty.
  final List<String> names;

  /// The DESC, or null.
  final String? description;
  final bool obsolete;

  /// `X-` extensions: name -> values.
  final Map<String, List<String>> extensions;

  SchemaElement(this.oid,
      {List<String> names = const [], this.description, this.obsolete = false, Map<String, List<String>>? extensions})
      : names = List.unmodifiable(names),
        extensions = Map.unmodifiable(extensions ?? const {});

  /// The first name, or the OID when there is none.
  String get name => names.isNotEmpty ? names.first : oid;

  /// True if [nameOrOid] is the OID or one of the names (case insensitive).
  bool hasName(String nameOrOid) {
    var l = nameOrOid.toLowerCase();
    return oid.toLowerCase() == l || names.any((n) => n.toLowerCase() == l);
  }

  /// The RFC 4512 definition string.
  String get definition;

  @override
  String toString() => definition;

  // --- serialization helpers
  void _head(StringBuffer b) {
    b.write('( $oid');
    if (names.length == 1) b.write(" NAME '${names.first}'");
    if (names.length > 1) b.write(" NAME ( ${names.map((n) => "'$n'").join(' ')} )");
    if (description != null) b.write(" DESC '${_escape(description!)}'");
    if (obsolete) b.write(' OBSOLETE');
  }

  void _tail(StringBuffer b) {
    extensions.forEach((k, v) {
      b.write(' $k ');
      b.write(v.length == 1 ? "'${_escape(v.first)}'" : "( ${v.map((x) => "'${_escape(x)}'").join(' ')} )");
    });
    b.write(' )');
  }

  static String _oids(List<String> l) => l.length == 1 ? l.first : '( ${l.join(' \$ ')} )';

  static String _escape(String s) => s.replaceAll(r'\', r'\5C').replaceAll("'", r'\27');
}

/// An attribute type definition (RFC 4512 section 4.1.2).
class AttributeTypeDefinition extends SchemaElement {
  /// The supertype (SUP), or null.
  final String? superior;

  /// Matching rules (name or OID), or null when not defined here (they may
  /// be inherited from [superior]).
  final String? equality;
  final String? ordering;
  final String? substring;

  /// The syntax OID, or null when inherited.
  final String? syntax;

  /// The suggested maximum length (`{n}` after the syntax), or null.
  final int? syntaxLength;
  final bool singleValue;
  final bool collective;
  final bool noUserModification;
  final AttributeUsage usage;

  AttributeTypeDefinition(super.oid,
      {super.names,
      super.description,
      super.obsolete,
      super.extensions,
      this.superior,
      this.equality,
      this.ordering,
      this.substring,
      this.syntax,
      this.syntaxLength,
      this.singleValue = false,
      this.collective = false,
      this.noUserModification = false,
      this.usage = AttributeUsage.userApplications});

  /// Parses an RFC 4512 AttributeTypeDescription.
  factory AttributeTypeDefinition.parse(String definition) {
    var d = _Definition.parse(definition);
    var (syntax, length) = _noidlen(d.single('SYNTAX'));
    return AttributeTypeDefinition(d.oid,
        names: d.list('NAME'),
        description: d.single('DESC'),
        obsolete: d.flag('OBSOLETE'),
        extensions: d.extensions,
        superior: d.single('SUP'),
        equality: d.single('EQUALITY'),
        ordering: d.single('ORDERING'),
        substring: d.single('SUBSTR'),
        syntax: syntax,
        syntaxLength: length,
        singleValue: d.flag('SINGLE-VALUE'),
        collective: d.flag('COLLECTIVE'),
        noUserModification: d.flag('NO-USER-MODIFICATION'),
        usage: d.single('USAGE') == null ? AttributeUsage.userApplications : AttributeUsage.parse(d.single('USAGE')!));
  }

  /// True if the usage is not `userApplications`.
  bool get isOperational => usage != AttributeUsage.userApplications;

  @override
  String get definition {
    var b = StringBuffer();
    _head(b);
    if (superior != null) b.write(' SUP $superior');
    if (equality != null) b.write(' EQUALITY $equality');
    if (ordering != null) b.write(' ORDERING $ordering');
    if (substring != null) b.write(' SUBSTR $substring');
    if (syntax != null) b.write(' SYNTAX $syntax${syntaxLength == null ? '' : '{$syntaxLength}'}');
    if (singleValue) b.write(' SINGLE-VALUE');
    if (collective) b.write(' COLLECTIVE');
    if (noUserModification) b.write(' NO-USER-MODIFICATION');
    if (usage != AttributeUsage.userApplications) b.write(' USAGE ${usage.keyword}');
    _tail(b);
    return b.toString();
  }
}

/// An object class definition (RFC 4512 section 4.1.1).
class ObjectClassDefinition extends SchemaElement {
  /// The superclasses (SUP).
  final List<String> superiors;
  final ObjectClassKind kind;

  /// Required (MUST) and allowed (MAY) attribute types declared by this
  /// class (not including the inherited ones).
  final List<String> must;
  final List<String> may;

  ObjectClassDefinition(super.oid,
      {super.names,
      super.description,
      super.obsolete,
      super.extensions,
      List<String> superiors = const [],
      this.kind = ObjectClassKind.structural,
      List<String> must = const [],
      List<String> may = const []})
      : superiors = List.unmodifiable(superiors),
        must = List.unmodifiable(must),
        may = List.unmodifiable(may);

  /// Parses an RFC 4512 ObjectClassDescription.
  factory ObjectClassDefinition.parse(String definition) {
    var d = _Definition.parse(definition);
    var kind = d.flag('ABSTRACT')
        ? ObjectClassKind.abstract
        : d.flag('AUXILIARY')
            ? ObjectClassKind.auxiliary
            : ObjectClassKind.structural;
    return ObjectClassDefinition(d.oid,
        names: d.list('NAME'),
        description: d.single('DESC'),
        obsolete: d.flag('OBSOLETE'),
        extensions: d.extensions,
        superiors: d.list('SUP'),
        kind: kind,
        must: d.list('MUST'),
        may: d.list('MAY'));
  }

  bool get isStructural => kind == ObjectClassKind.structural;
  bool get isAuxiliary => kind == ObjectClassKind.auxiliary;
  bool get isAbstract => kind == ObjectClassKind.abstract;

  @override
  String get definition {
    var b = StringBuffer();
    _head(b);
    if (superiors.isNotEmpty) b.write(' SUP ${SchemaElement._oids(superiors)}');
    b.write(' ${kind.keyword}');
    if (must.isNotEmpty) b.write(' MUST ${SchemaElement._oids(must)}');
    if (may.isNotEmpty) b.write(' MAY ${SchemaElement._oids(may)}');
    _tail(b);
    return b.toString();
  }
}

/// An LDAP syntax definition (RFC 4512 section 4.1.5).
class SyntaxDefinition extends SchemaElement {
  SyntaxDefinition(super.oid, {super.description, super.extensions}) : super(names: const []);

  factory SyntaxDefinition.parse(String definition) {
    var d = _Definition.parse(definition);
    return SyntaxDefinition(d.oid, description: d.single('DESC'), extensions: d.extensions);
  }

  @override
  String get definition {
    var b = StringBuffer();
    _head(b);
    _tail(b);
    return b.toString();
  }
}

/// A matching rule definition (RFC 4512 section 4.1.3).
class MatchingRuleDefinition extends SchemaElement {
  /// The assertion syntax OID.
  final String syntax;
  MatchingRuleDefinition(super.oid, this.syntax, {super.names, super.description, super.obsolete, super.extensions});

  factory MatchingRuleDefinition.parse(String definition) {
    var d = _Definition.parse(definition);
    var syntax = d.single('SYNTAX');
    if (syntax == null) throw SchemaException('matching rule ${d.oid} without SYNTAX');
    return MatchingRuleDefinition(d.oid, _noidlen(syntax).$1!,
        names: d.list('NAME'), description: d.single('DESC'), obsolete: d.flag('OBSOLETE'), extensions: d.extensions);
  }

  @override
  String get definition {
    var b = StringBuffer();
    _head(b);
    b.write(' SYNTAX $syntax');
    _tail(b);
    return b.toString();
  }
}

/// A DIT content rule (RFC 4512 section 4.1.6): the auxiliary classes and
/// the extra attributes allowed in entries of a structural class. Its [oid]
/// is the OID of the structural class.
///
/// Active Directory publishes the `systemAuxiliaryClass` of its classes
/// this way: entries of `user` hold the attributes of `securityPrincipal`
/// (`sAMAccountName`, `objectSid`) without listing that class.
class DitContentRuleDefinition extends SchemaElement {
  final List<String> auxiliaryClasses;
  final List<String> must;
  final List<String> may;
  final List<String> not;

  DitContentRuleDefinition(super.oid,
      {super.names,
      super.description,
      super.obsolete,
      super.extensions,
      List<String> auxiliaryClasses = const [],
      List<String> must = const [],
      List<String> may = const [],
      List<String> not = const []})
      : auxiliaryClasses = List.unmodifiable(auxiliaryClasses),
        must = List.unmodifiable(must),
        may = List.unmodifiable(may),
        not = List.unmodifiable(not);

  factory DitContentRuleDefinition.parse(String definition) {
    var d = _Definition.parse(definition);
    return DitContentRuleDefinition(d.oid,
        names: d.list('NAME'),
        description: d.single('DESC'),
        obsolete: d.flag('OBSOLETE'),
        extensions: d.extensions,
        auxiliaryClasses: d.list('AUX'),
        must: d.list('MUST'),
        may: d.list('MAY'),
        not: d.list('NOT'));
  }

  @override
  String get definition {
    var b = StringBuffer();
    _head(b);
    if (auxiliaryClasses.isNotEmpty) b.write(' AUX ${SchemaElement._oids(auxiliaryClasses)}');
    if (must.isNotEmpty) b.write(' MUST ${SchemaElement._oids(must)}');
    if (may.isNotEmpty) b.write(' MAY ${SchemaElement._oids(may)}');
    if (not.isNotEmpty) b.write(' NOT ${SchemaElement._oids(not)}');
    _tail(b);
    return b.toString();
  }
}

/// An LDAP schema (RFC 4512): attribute types, object classes, syntaxes,
/// matching rules and DIT content rules.
///
/// Build one with [Schema.parse] (OpenLDAP `.schema` files, LDIF subschema
/// entries such as `cn=Subschema` or `cn=schema,cn=config`, or bare RFC 4512
/// definitions), start from [Schema.standard] or [Schema.activeDirectory],
/// and extend it with [addDefinitions] / [add].
///
/// Give it to an [InMemoryDirectory] (`schema:`) to get schema aware
/// matching, schema checking of add / modify / modify DN and a published
/// subschema subentry (`cn=Subschema`).
///
/// Lookups by name or OID are case insensitive. Names resolve through the
/// whole schema, so the elements may be added in any order.
class Schema {
  final Map<String, AttributeTypeDefinition> _attributes = {};
  final Map<String, ObjectClassDefinition> _classes = {};
  final Map<String, SyntaxDefinition> _syntaxes = {};
  final Map<String, MatchingRuleDefinition> _rules = {};
  final Map<String, DitContentRuleDefinition> _contentRules = {};

  // insertion ordered unique lists
  final List<AttributeTypeDefinition> _attributeList = [];
  final List<ObjectClassDefinition> _classList = [];
  final List<SyntaxDefinition> _syntaxList = [];
  final List<MatchingRuleDefinition> _ruleList = [];
  final List<DitContentRuleDefinition> _contentRuleList = [];

  // caches, cleared on change
  final Map<String, Object?> _cache = {};

  /// Incremented on every change (used to invalidate derived data).
  int get version => _version;
  int _version = 0;

  /// An empty schema (add definitions with [add] / [addDefinitions]).
  Schema([Iterable<SchemaElement> elements = const []]) {
    elements.forEach(add);
  }

  /// Parses [text], which may be:
  ///
  /// * an OpenLDAP schema file (`attributetype ( ... )`, `objectclass ( ... )`,
  ///   `objectidentifier` macros, `#` comments, continuation lines);
  /// * LDIF holding subschema attributes (`attributeTypes:`,
  ///   `objectClasses:`, `ldapSyntaxes:`, `matchingRules:`,
  ///   `dITContentRules:`, including the `olc*` forms of `cn=config` with
  ///   their `{n}` prefixes);
  /// * bare RFC 4512 definitions prefixed with the attribute name as above,
  ///   one per line.
  factory Schema.parse(String text) => Schema()..addDefinitions(text);

  /// The standard schema: RFC 4512 operational attributes and subschema
  /// classes, RFC 4519 (core), the parts of RFC 4524 (COSINE) and RFC 2798
  /// (inetOrgPerson) in common use, `dcObject` / `uidObject` and RFC 2307
  /// (NIS: `posixAccount`, `posixGroup`, `shadowAccount`), with the standard
  /// syntaxes and matching rules. Compatible with the OpenLDAP `core`,
  /// `cosine`, `inetorgperson` and `nis` schemas.
  factory Schema.standard() => Schema.parse(standardSchemaDefinitions);

  /// A subset of the Active Directory schema (Windows Server 2008 R2 base
  /// schema, from Microsoft's [MS-ADA1], [MS-ADA2], [MS-ADA3] and [MS-ADSC]
  /// specifications): the classes `top`, `person`, `organizationalPerson`,
  /// `user`, `inetOrgPerson`, `computer`, `contact`, `group`,
  /// `organizationalUnit`, `container`, `domain`, `domainDNS`,
  /// `builtinDomain`, `foreignSecurityPrincipal`, `lostAndFound`,
  /// `configuration`, `dMD`, `classSchema`, `attributeSchema`, `subSchema`,
  /// their auxiliary classes (`securityPrincipal`, `mailRecipient`,
  /// `samDomain`, `samDomainBase`) and every attribute they use, with the AD
  /// LDAP syntaxes. The `systemAuxiliaryClass` of each class is published as
  /// a DIT content rule, the way Active Directory does.
  factory Schema.activeDirectory() => buildActiveDirectorySchema();

  /// Adds (or replaces, when the OID or a name is already defined) a schema
  /// element.
  void add(SchemaElement e) {
    switch (e) {
      case AttributeTypeDefinition():
        _put(_attributes, _attributeList, e);
      case ObjectClassDefinition():
        _put(_classes, _classList, e);
      case SyntaxDefinition():
        _put(_syntaxes, _syntaxList, e);
      case MatchingRuleDefinition():
        _put(_rules, _ruleList, e);
      case DitContentRuleDefinition():
        _put(_contentRules, _contentRuleList, e);
      default:
        throw ArgumentError('unsupported schema element ${e.runtimeType}');
    }
    _cache.clear();
    _version++;
  }

  static void _put<T extends SchemaElement>(Map<String, T> map, List<T> list, T e) {
    var keys = [e.oid.toLowerCase(), ...e.names.map((n) => n.toLowerCase())];
    for (var k in keys) {
      var old = map[k];
      if (old != null) {
        list.remove(old);
        map.removeWhere((_, v) => identical(v, old));
      }
    }
    for (var k in keys) {
      map[k] = e;
    }
    list.add(e);
  }

  /// Adds all the elements of another schema.
  void addAll(Schema other) {
    other._syntaxList.forEach(add);
    other._ruleList.forEach(add);
    other._attributeList.forEach(add);
    other._classList.forEach(add);
    other._contentRuleList.forEach(add);
  }

  /// A copy of this schema.
  Schema copy() => Schema()..addAll(this);

  /// Parses [text] (see [Schema.parse]) and adds its definitions.
  void addDefinitions(String text) {
    for (var (kind, def) in _SchemaTextReader(text).read()) {
      try {
        switch (kind) {
          case 'attributetypes':
            add(AttributeTypeDefinition.parse(def));
          case 'objectclasses':
            add(ObjectClassDefinition.parse(def));
          case 'ldapsyntaxes':
            add(SyntaxDefinition.parse(def));
          case 'matchingrules':
            add(MatchingRuleDefinition.parse(def));
          case 'ditcontentrules':
            add(DitContentRuleDefinition.parse(def));
        }
      } on SchemaException catch (e) {
        throw SchemaException('${e.message} in: $def');
      }
    }
  }

  // ---------------------------------------------------------------- lookup

  List<AttributeTypeDefinition> get attributeTypes => List.unmodifiable(_attributeList);
  List<ObjectClassDefinition> get objectClasses => List.unmodifiable(_classList);
  List<SyntaxDefinition> get syntaxes => List.unmodifiable(_syntaxList);
  List<MatchingRuleDefinition> get matchingRules => List.unmodifiable(_ruleList);
  List<DitContentRuleDefinition> get ditContentRules => List.unmodifiable(_contentRuleList);

  /// The attribute type named [nameOrOid] (attribute options such as
  /// `;binary` are ignored), or null.
  AttributeTypeDefinition? attributeType(String nameOrOid) {
    var i = nameOrOid.indexOf(';');
    return _attributes[(i < 0 ? nameOrOid : nameOrOid.substring(0, i)).toLowerCase()];
  }

  ObjectClassDefinition? objectClass(String nameOrOid) => _classes[nameOrOid.toLowerCase()];
  SyntaxDefinition? syntax(String oid) => _syntaxes[oid.toLowerCase()];
  MatchingRuleDefinition? matchingRule(String nameOrOid) => _rules[nameOrOid.toLowerCase()];

  /// The DIT content rule of the structural class [nameOrOid], or null.
  DitContentRuleDefinition? ditContentRule(String nameOrOid) {
    var oc = objectClass(nameOrOid);
    return oc == null ? _contentRules[nameOrOid.toLowerCase()] : _contentRules[oc.oid.toLowerCase()];
  }

  T _cached<T>(String key, T Function() compute) {
    if (_cache.containsKey(key)) return _cache[key] as T;
    var v = compute();
    _cache[key] = v;
    return v;
  }

  /// The supertypes of [attribute], starting with itself (cycles are cut).
  List<AttributeTypeDefinition> attributeChain(String attribute) {
    var out = <AttributeTypeDefinition>[];
    var a = attributeType(attribute);
    while (a != null && !out.contains(a)) {
      out.add(a);
      a = a.superior == null ? null : attributeType(a.superior!);
    }
    return out;
  }

  /// The effective equality matching rule of [attribute] (inherited from
  /// its supertypes), or null.
  String? equalityRule(String attribute) =>
      attributeChain(attribute).map((a) => a.equality).firstWhere((e) => e != null, orElse: () => null);

  /// The effective ordering matching rule of [attribute], or null.
  String? orderingRule(String attribute) =>
      attributeChain(attribute).map((a) => a.ordering).firstWhere((e) => e != null, orElse: () => null);

  /// The effective substrings matching rule of [attribute], or null.
  String? substringRule(String attribute) =>
      attributeChain(attribute).map((a) => a.substring).firstWhere((e) => e != null, orElse: () => null);

  /// The effective syntax OID of [attribute], or null.
  String? syntaxOf(String attribute) =>
      attributeChain(attribute).map((a) => a.syntax).firstWhere((e) => e != null, orElse: () => null);

  /// The effective maximum length of [attribute] (`{n}`), or null.
  int? syntaxLengthOf(String attribute) {
    for (var a in attributeChain(attribute)) {
      if (a.syntax != null) return a.syntaxLength;
    }
    return null;
  }

  /// True if [attribute] is defined and SINGLE-VALUE.
  bool isSingleValued(String attribute) => attributeType(attribute)?.singleValue ?? false;

  /// True if [attribute] is defined with an operational usage.
  bool isOperational(String attribute) => attributeType(attribute)?.isOperational ?? false;

  /// True if [attribute] is defined with NO-USER-MODIFICATION.
  bool isNoUserModification(String attribute) => attributeType(attribute)?.noUserModification ?? false;

  /// True if [sub] is [attribute] or one of its subtypes.
  bool isSubtypeOf(String sub, String attribute) {
    var target = attributeType(attribute);
    if (target == null) return sub.toLowerCase() == attribute.toLowerCase();
    return attributeChain(sub).contains(target);
  }

  /// [objectClass] and all its superclasses (transitively), most specific
  /// first. Unknown names are skipped.
  List<ObjectClassDefinition> superclasses(String objectClass) => _cached('sup:${objectClass.toLowerCase()}', () {
        var out = <ObjectClassDefinition>[];
        void visit(String n) {
          var c = this.objectClass(n);
          if (c == null || out.contains(c)) return;
          out.add(c);
          c.superiors.forEach(visit);
        }

        visit(objectClass);
        return List<ObjectClassDefinition>.unmodifiable(out);
      });

  /// The structural class of an entry holding [objectClasses]: the most
  /// specific structural class, or null when there is none or when the
  /// structural classes do not form a single superclass chain.
  ObjectClassDefinition? structuralClass(Iterable<String> objectClasses) {
    var structural = objectClasses.map(objectClass).whereType<ObjectClassDefinition>().where((c) => c.isStructural).toSet();
    for (var candidate in structural) {
      var chain = superclasses(candidate.oid).toSet();
      if (structural.every(chain.contains)) return candidate;
    }
    return null;
  }

  /// The canonical names of the attributes required by [objectClasses]
  /// (with superclasses and the DIT content rule of the structural class).
  Set<String> requiredAttributes(Iterable<String> objectClasses) => _attributeSet(objectClasses, true);

  /// The canonical names of the attributes allowed by [objectClasses]
  /// (MUST and MAY, with superclasses, the auxiliary classes and the DIT
  /// content rule of the structural class).
  Set<String> allowedAttributes(Iterable<String> objectClasses) => _attributeSet(objectClasses, false);

  Set<String> _attributeSet(Iterable<String> objectClasses, bool mustOnly) {
    var out = <String>{};
    var classes = <ObjectClassDefinition>{};
    for (var n in objectClasses) {
      classes.addAll(superclasses(n));
    }
    var structural = structuralClass(objectClasses);
    var dcr = structural == null ? null : ditContentRule(structural.oid);
    if (dcr != null) {
      for (var aux in dcr.auxiliaryClasses) {
        classes.addAll(superclasses(aux));
      }
    }
    String canonical(String a) => attributeType(a)?.name ?? a;
    for (var c in classes) {
      // the MUST of a class listed only through a content rule are not
      // required, unless the content rule repeats them
      var listed = objectClasses.any((n) => superclasses(n).contains(c));
      if (listed || !mustOnly) out.addAll(c.must.map(canonical));
      if (!mustOnly) out.addAll(c.may.map(canonical));
    }
    if (dcr != null) {
      out.addAll(dcr.must.map(canonical));
      if (!mustOnly) out.addAll(dcr.may.map(canonical));
      out.removeAll(dcr.not.map(canonical));
    }
    return out;
  }

  /// Problems in the references of this schema (unknown superclasses,
  /// attribute types, syntaxes or matching rules). Empty when consistent.
  List<String> validate() {
    var problems = <String>[];
    for (var a in _attributeList) {
      if (a.superior != null && attributeType(a.superior!) == null) {
        problems.add('attribute ${a.name}: unknown SUP ${a.superior}');
      }
      if (a.superior == null && a.syntax == null) problems.add('attribute ${a.name}: no SYNTAX and no SUP');
      for (var r in [a.equality, a.ordering, a.substring]) {
        if (r != null && _rules.isNotEmpty && matchingRule(r) == null) {
          problems.add('attribute ${a.name}: unknown matching rule $r');
        }
      }
    }
    for (var c in _classList) {
      for (var s in c.superiors) {
        if (objectClass(s) == null) problems.add('object class ${c.name}: unknown SUP $s');
      }
      for (var a in [...c.must, ...c.may]) {
        if (attributeType(a) == null) problems.add('object class ${c.name}: unknown attribute $a');
      }
    }
    for (var r in _contentRuleList) {
      if (objectClass(r.oid) == null) problems.add('DIT content rule ${r.name}: unknown class ${r.oid}');
      for (var a in [...r.must, ...r.may, ...r.not]) {
        if (attributeType(a) == null) problems.add('DIT content rule ${r.name}: unknown attribute $a');
      }
      for (var c in r.auxiliaryClasses) {
        if (objectClass(c) == null) problems.add('DIT content rule ${r.name}: unknown class $c');
      }
    }
    return problems;
  }

  /// The subschema subentry (RFC 4512 section 4.2) describing this schema,
  /// with the DN [dn].
  LdapEntry subschemaEntry([String dn = 'cn=Subschema']) {
    var e = LdapEntry(dn, {
      'objectClass': ['top', 'subentry', 'subschema', 'extensibleObject'],
      'cn': dn.contains('=') ? dn.substring(dn.indexOf('=') + 1).split(',').first : 'Subschema',
    });
    void put(String name, List<SchemaElement> l) {
      if (l.isNotEmpty) e.setAttribute(name, l.map((x) => x.definition).toList());
    }

    put('ldapSyntaxes', _syntaxList);
    put('matchingRules', _ruleList);
    put('attributeTypes', _attributeList);
    put('objectClasses', _classList);
    put('dITContentRules', _contentRuleList);
    return e;
  }

  /// The definitions as LDIF lines (`attributeTypes: ...` etc.), readable
  /// by [Schema.parse].
  String toLdif({String dn = 'cn=Subschema'}) => const LdifWriter(lineWidth: 0).writeEntry(subschemaEntry(dn));

  @override
  String toString() => 'Schema(${_attributeList.length} attribute types, ${_classList.length} object classes)';
}

(String?, int?) _noidlen(String? s) {
  if (s == null) return (null, null);
  var m = RegExp(r'^(.*?)\{(\d+)\}$').firstMatch(s.trim());
  if (m == null) return (s.trim(), null);
  return (m.group(1)!.trim(), int.parse(m.group(2)!));
}

/// A parsed RFC 4512 definition: `( oid KEYWORD value ... )`.
class _Definition {
  final String oid;
  final Map<String, List<String>> _values = {};
  final Set<String> _flags = {};
  final Map<String, List<String>> extensions = {};

  _Definition(this.oid);

  static const _flagKeywords = {
    'OBSOLETE',
    'SINGLE-VALUE',
    'COLLECTIVE',
    'NO-USER-MODIFICATION',
    'ABSTRACT',
    'STRUCTURAL',
    'AUXILIARY',
  };

  static _Definition parse(String text) {
    var t = _Tokens(text);
    t.expect('(');
    var oid = t.word();
    var d = _Definition(oid);
    while (true) {
      var k = t.next();
      if (k == null) throw SchemaException('missing ")"');
      if (k == ')') break;
      var key = k.toUpperCase();
      if (_flagKeywords.contains(key)) {
        d._flags.add(key);
      } else if (key.startsWith('X-')) {
        d.extensions[k] = t.values();
      } else {
        d._values[key] = t.values();
      }
    }
    return d;
  }

  bool flag(String k) => _flags.contains(k);
  String? single(String k) => _values[k]?.firstOrNull;
  List<String> list(String k) => _values[k] ?? const [];
}

class _Tokens {
  final String s;
  int i = 0;
  _Tokens(this.s);

  void _skip() {
    while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) {
      i++;
    }
  }

  String? peek() {
    var save = i;
    var t = next();
    i = save;
    return t;
  }

  /// The next token: `(`, `)`, `$`, a quoted string (unquoted, with RFC
  /// 4512 `\27` / `\5C` escapes decoded) or a bare word.
  String? next() {
    _skip();
    if (i >= s.length) return null;
    var c = s[i];
    if (c == '(' || c == ')' || c == r'$') {
      i++;
      return c;
    }
    if (c == "'") {
      var end = s.indexOf("'", i + 1);
      if (end < 0) throw SchemaException('unterminated quoted string');
      var v = s.substring(i + 1, end);
      i = end + 1;
      return v.replaceAllMapped(RegExp(r'\\([0-9a-fA-F]{2})'),
          (m) => String.fromCharCode(int.parse(m.group(1)!, radix: 16)));
    }
    var start = i;
    while (i < s.length && !' \t\r\n()\'\$'.contains(s[i])) {
      i++;
    }
    return s.substring(start, i);
  }

  void expect(String t) {
    var n = next();
    if (n != t) throw SchemaException('expected "$t", got "$n"');
  }

  String word() {
    var n = next();
    if (n == null || n == '(' || n == ')' || n == r'$') throw SchemaException('expected an OID, got "$n"');
    return n;
  }

  /// One value, or a parenthesized list separated by spaces or `$`.
  List<String> values() {
    var n = next();
    if (n == null) throw SchemaException('missing value');
    if (n != '(') return [n];
    var out = <String>[];
    while (true) {
      var v = next();
      if (v == null) throw SchemaException('missing ")"');
      if (v == ')') return out;
      if (v == r'$') continue;
      out.add(v);
    }
  }
}

/// Reads the definitions of a schema text: yields (lower case kind, RFC
/// 4512 definition) with kind one of `attributetypes`, `objectclasses`,
/// `ldapsyntaxes`, `matchingrules`, `ditcontentrules`.
class _SchemaTextReader {
  final String text;
  _SchemaTextReader(this.text);

  static const _kinds = {
    'attributetypes': 'attributetypes',
    'attributetype': 'attributetypes',
    'olcattributetypes': 'attributetypes',
    'objectclasses': 'objectclasses',
    'objectclass': 'objectclasses',
    'olcobjectclasses': 'objectclasses',
    'ldapsyntaxes': 'ldapsyntaxes',
    'ldapsyntax': 'ldapsyntaxes',
    'olcldapsyntaxes': 'ldapsyntaxes',
    'matchingrules': 'matchingrules',
    'ditcontentrules': 'ditcontentrules',
    'ditcontentrule': 'ditcontentrules',
    'olcditcontentrules': 'ditcontentrules',
  };

  List<(String, String)> read() {
    // OpenLDAP schema files use "keyword ( ... )" without a colon
    var openLdap = RegExp(r'^\s*(attributetype|objectclass|objectidentifier|ldapsyntax|ditcontentrule)\s',
            caseSensitive: false, multiLine: true)
        .hasMatch(text);
    return openLdap ? _openLdap() : _ldif();
  }

  List<(String, String)> _ldif() {
    var out = <(String, String)>[];
    var trimmed = text.trimLeft();
    if (trimmed.startsWith('(')) {
      // bare definitions, one per paragraph: assume attribute types
      throw SchemaException('bare definitions need a prefix such as "attributeTypes: "');
    }
    // LDIF: either full records (dn: ...) or just "name: value" lines
    var source = RegExp(r'^dn\s*:', caseSensitive: false, multiLine: true).hasMatch(text) ? text : 'dn: cn=schema\n$text';
    for (var r in LdifReader.parse(source)) {
      if (r is! LdifAddRecord) continue;
      for (var a in r.entry.attributes) {
        var kind = _kinds[a.name.toLowerCase()];
        if (kind == null || a.name.toLowerCase() == 'objectclass') continue;
        for (var v in a.values) {
          var def = utf8.decode(v, allowMalformed: true).trim();
          def = def.replaceFirst(RegExp(r'^\{\d+\}'), '');
          out.add((kind, def));
        }
      }
    }
    return out;
  }

  List<(String, String)> _openLdap() {
    var out = <(String, String)>[];
    var macros = <String, String>{};
    // join continuation lines (starting with white space) and drop comments
    var statements = <String>[];
    for (var line in const LineSplitter().convert(text)) {
      if (line.trimLeft().startsWith('#')) continue;
      if (line.trim().isEmpty) continue;
      if ((line.startsWith(' ') || line.startsWith('\t')) && statements.isNotEmpty) {
        statements[statements.length - 1] += ' ${line.trim()}';
      } else {
        statements.add(line.trim());
      }
    }
    String expand(String def) {
      if (macros.isEmpty) return def;
      // expand "macro:suffix" and "macro" in OID positions (outside quotes)
      var b = StringBuffer();
      var parts = def.split("'");
      for (var i = 0; i < parts.length; i++) {
        if (i > 0) b.write("'");
        if (i.isOdd) {
          b.write(parts[i]);
          continue;
        }
        b.write(parts[i].replaceAllMapped(RegExp(r'([A-Za-z][\w-]*)(:([\d.]+))?'), (m) {
          var base = macros[m.group(1)!.toLowerCase()];
          if (base == null) return m.group(0)!;
          return m.group(3) == null ? base : '$base.${m.group(3)}';
        }));
      }
      return b.toString();
    }

    for (var st in statements) {
      var m = RegExp(r'^(\S+)\s+(.*)$', dotAll: true).firstMatch(st);
      if (m == null) continue;
      var keyword = m.group(1)!.toLowerCase();
      var rest = m.group(2)!.trim();
      if (keyword == 'objectidentifier') {
        var p = rest.split(RegExp(r'\s+'));
        if (p.length >= 2) macros[p[0].toLowerCase()] = expand(p[1]);
        continue;
      }
      var kind = _kinds[keyword];
      if (kind != null) out.add((kind, expand(rest)));
    }
    return out;
  }
}
