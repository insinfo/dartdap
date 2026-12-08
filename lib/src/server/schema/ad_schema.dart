import 'ad_schema_data.dart';
import 'matching.dart';
import 'schema.dart';

/// An attribute of the Active Directory schema subset (an `attributeSchema`
/// object of [MS-ADA1..3]).
class AdAttributeSchema {
  /// The `cn` of the attributeSchema object, e.g. `SAM-Account-Name`.
  final String cn;

  /// The LDAP name, e.g. `sAMAccountName`.
  final String ldapDisplayName;

  /// The OID (`attributeID`).
  final String attributeId;

  /// The AD syntax (`attributeSyntax`, 2.5.5.x) and `oMSyntax`.
  final String attributeSyntax;
  final int omSyntax;
  final String? omObjectClass;
  final bool singleValued;

  /// Set only by the system (published as NO-USER-MODIFICATION).
  final bool systemOnly;

  /// Constructed (computed) attribute, returned only when asked for by name.
  final bool constructed;
  final int? rangeLower;
  final int? rangeUpper;

  /// Link id: even for forward links (e.g. `member` = 2), odd for back links
  /// (`memberOf` = 3).
  final int? linkId;
  /// The property set the attribute belongs to (its
  /// `attributeSecurityGUID`, e.g. Personal-Information), used by access
  /// control entries that grant a whole set.
  final String? attributeSecurityGuid;
  final String? schemaIdGuid;

  const AdAttributeSchema(this.cn, this.ldapDisplayName, this.attributeId, this.attributeSyntax, this.omSyntax,
      {required this.singleValued,
      required this.systemOnly,
      required this.constructed,
      this.rangeLower,
      this.rangeUpper,
      this.linkId,
      this.omObjectClass,
      this.schemaIdGuid,
      this.attributeSecurityGuid});

  /// The LDAP syntax OID of this attribute ([MS-ADTS] 3.1.1.2.2.2).
  String get ldapSyntax {
    switch (attributeSyntax) {
      case '2.5.5.1':
        return LdapSyntaxes.dn;
      case '2.5.5.2':
        return LdapSyntaxes.oid;
      case '2.5.5.3':
        return LdapSyntaxes.adCaseExactString;
      case '2.5.5.4':
        return LdapSyntaxes.adCaseIgnoreString;
      case '2.5.5.5':
        return omSyntax == 22 ? LdapSyntaxes.ia5String : LdapSyntaxes.printableString;
      case '2.5.5.6':
        return LdapSyntaxes.numericString;
      case '2.5.5.7':
        return omObjectClass == '2.6.6.1.2.5.11.29' ? LdapSyntaxes.adOrName : LdapSyntaxes.adDnBinary;
      case '2.5.5.8':
        return LdapSyntaxes.boolean;
      case '2.5.5.9':
        return LdapSyntaxes.integer;
      case '2.5.5.10':
        return LdapSyntaxes.octetString;
      case '2.5.5.11':
        return omSyntax == 23 ? LdapSyntaxes.utcTime : LdapSyntaxes.generalizedTime;
      case '2.5.5.12':
        return LdapSyntaxes.directoryString;
      case '2.5.5.13':
        return LdapSyntaxes.presentationAddress;
      case '2.5.5.14':
        return omObjectClass == '1.2.840.113556.1.1.1.12' ? LdapSyntaxes.adDnString : '1.3.6.1.4.1.1466.115.121.1.2';
      case '2.5.5.15':
        return LdapSyntaxes.adSecurityDescriptor;
      case '2.5.5.16':
        return LdapSyntaxes.adLargeInteger;
      case '2.5.5.17':
        return LdapSyntaxes.octetString;
    }
    return LdapSyntaxes.octetString;
  }

  /// True for binary (non string) syntaxes.
  bool get isBinary => const {'2.5.5.10', '2.5.5.15', '2.5.5.17'}.contains(attributeSyntax);

  /// True for string syntaxes (where [rangeUpper] is a length in characters).
  bool get isString => const {'2.5.5.3', '2.5.5.4', '2.5.5.5', '2.5.5.6', '2.5.5.12'}.contains(attributeSyntax);
}

/// A class of the Active Directory schema subset (a `classSchema` object of
/// [MS-ADSC]).
class AdClassSchema {
  /// The `cn` of the classSchema object, e.g. `Organizational-Unit`.
  final String cn;
  final String ldapDisplayName;
  final String governsId;

  /// `objectClassCategory`: 0 = 88 class, 1 = structural, 2 = abstract,
  /// 3 = auxiliary.
  final int objectClassCategory;
  final String subClassOf;
  final String rdnAttId;

  /// mustContain + systemMustContain and mayContain + systemMayContain
  /// (restricted to the attributes of the subset).
  final List<String> must;
  final List<String> may;

  /// systemAuxiliaryClass + auxiliaryClass (restricted to the subset).
  final List<String> auxiliaryClasses;

  /// systemPossSuperiors + possSuperiors.
  final List<String> possibleSuperiors;

  /// The `cn` of the default object category, e.g. `Person` for `user`.
  final String? defaultObjectCategory;
  /// The security descriptor (SDDL) given to new objects of the class.
  final String? defaultSecurityDescriptor;
  final String? schemaIdGuid;

  const AdClassSchema(this.cn, this.ldapDisplayName, this.governsId, this.objectClassCategory, this.subClassOf,
      {required this.rdnAttId,
      required this.must,
      required this.may,
      required this.auxiliaryClasses,
      required this.possibleSuperiors,
      this.defaultObjectCategory,
      this.schemaIdGuid,
      this.defaultSecurityDescriptor});

  ObjectClassKind get kind => switch (objectClassCategory) {
        2 => ObjectClassKind.abstract,
        3 => ObjectClassKind.auxiliary,
        _ => ObjectClassKind.structural,
      };
}

/// Metadata of the Active Directory schema subset of
/// [Schema.activeDirectory] (cn, link ids, ranges, default object
/// categories...), used by the Active Directory emulator.
class ActiveDirectorySchemaInfo {
  ActiveDirectorySchemaInfo._();

  static final Map<String, AdAttributeSchema> _attributes = {
    for (var a in adAttributeData) ...{a.ldapDisplayName.toLowerCase(): a, a.attributeId: a}
  };
  static final Map<String, AdClassSchema> _classes = {
    for (var c in adClassData) ...{c.ldapDisplayName.toLowerCase(): c, c.governsId: c}
  };

  /// All attributes of the subset.
  static List<AdAttributeSchema> get attributes => adAttributeData;

  /// All classes of the subset.
  static List<AdClassSchema> get classes => adClassData;

  /// The attribute with this LDAP name or OID, or null.
  static AdAttributeSchema? attribute(String nameOrOid) => _attributes[nameOrOid.toLowerCase()];

  /// The class with this LDAP name or OID, or null.
  static AdClassSchema? objectClass(String nameOrOid) => _classes[nameOrOid.toLowerCase()];
}

/// Builds [Schema.activeDirectory].
Schema buildActiveDirectorySchema() {
  var schema = Schema();
  for (var a in adAttributeData) {
    schema.add(AttributeTypeDefinition(a.attributeId,
        names: [a.ldapDisplayName],
        syntax: a.ldapSyntax,
        singleValue: a.singleValued,
        // objectClass is systemOnly in AD, but clients give it on add
        noUserModification: (a.systemOnly || a.constructed) && a.ldapDisplayName != 'objectClass',
        usage: a.constructed ? AttributeUsage.directoryOperation : AttributeUsage.userApplications));
  }
  for (var c in adClassData) {
    schema.add(ObjectClassDefinition(c.governsId,
        names: [c.ldapDisplayName],
        superiors: c.ldapDisplayName == 'top' ? const [] : [c.subClassOf],
        kind: c.kind,
        must: c.must,
        may: c.may));
  }
  // the system auxiliary classes of a structural class (and of its
  // superclasses and auxiliary classes) are published as a DIT content rule
  for (var c in adClassData.where((c) => c.kind == ObjectClassKind.structural)) {
    var aux = <String>{};
    var pending = [
      for (var s in schema.superclasses(c.ldapDisplayName))
        ...ActiveDirectorySchemaInfo.objectClass(s.name)?.auxiliaryClasses ?? const <String>[]
    ];
    // auxiliary classes of auxiliary classes (samDomain -> samDomainBase)
    while (pending.isNotEmpty) {
      var a = pending.removeLast();
      if (!aux.add(a)) continue;
      for (var s in schema.superclasses(a)) {
        pending.addAll(ActiveDirectorySchemaInfo.objectClass(s.name)?.auxiliaryClasses ?? const []);
      }
    }
    if (aux.isEmpty) continue;
    var must = <String>{};
    var may = <String>{};
    for (var a in aux) {
      for (var s in schema.superclasses(a)) {
        if (s.name == 'top') continue;
        must.addAll(s.must);
        may.addAll(s.may);
      }
    }
    schema.add(DitContentRuleDefinition(c.governsId,
        names: [c.ldapDisplayName], auxiliaryClasses: aux.toList(), must: must.toList(), may: may.toList()));
  }
  return schema;
}
