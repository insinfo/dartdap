import 'dart:convert';

import '../../core/ldap_result.dart';
import '../ldap_entry.dart';
import '../server_exception.dart';
import 'matching.dart';
import 'schema.dart';

/// Checks entries against a [Schema] (RFC 4512), throwing
/// [LdapServerException]s with the result codes an LDAP server returns:
///
/// * objectClassViolation (65): no / unknown object class, no structural
///   class or more than one structural chain, missing MUST attribute,
///   attribute not allowed by the classes (unless `extensibleObject`),
///   auxiliary class not allowed by the DIT content rule;
/// * undefinedAttributeType (17): attribute type not in the schema;
/// * constraintViolation (19): several values in a SINGLE-VALUE attribute,
///   value longer than the syntax bound (only with [enforceLengthBounds]),
///   client change of a NO-USER-MODIFICATION attribute;
/// * invalidAttributeSyntax (21): value not valid for the syntax;
/// * namingViolation (64): RDN attribute not allowed by the classes;
/// * objectClassModsProhibited (69): change of the structural class.
class SchemaChecker {
  final Schema schema;

  /// When true, values longer than the `{n}` bound of their syntax are
  /// refused with constraintViolation.
  bool enforceLengthBounds;

  /// Attributes accepted even when the schema does not define them (lower
  /// case), e.g. the operational attributes the directory maintains.
  final Set<String> alwaysAllowed;

  SchemaChecker(this.schema, {this.enforceLengthBounds = false, Set<String>? alwaysAllowed})
      : alwaysAllowed = alwaysAllowed ?? {};

  static Never _fail(int code, String message) => throw LdapServerException(code, message);

  /// Checks [entry]. [before] is the stored entry for a modify / modify DN
  /// (the structural object class may not change).
  void checkEntry(LdapEntry entry, {LdapEntry? before}) {
    var ocs = entry.getStrings('objectClass');
    if (ocs.isEmpty) _fail(ResultCode.OBJECT_CLASS_VIOLATION, 'no objectClass attribute');
    for (var oc in ocs) {
      if (schema.objectClass(oc) == null) {
        _fail(ResultCode.OBJECT_CLASS_VIOLATION, "unrecognized objectClass '$oc'");
      }
    }
    var structural = schema.structuralClass(ocs);
    if (structural == null) {
      var hasStructural = ocs.any((o) => schema.objectClass(o)!.isStructural);
      _fail(
          ResultCode.OBJECT_CLASS_VIOLATION,
          hasStructural
              ? 'invalid structural object class chain (${ocs.join('/')})'
              : 'no structural object class provided');
    }
    if (before != null) {
      var old = schema.structuralClass(before.getStrings('objectClass'));
      if (old != null && old != structural) {
        _fail(ResultCode.OBJECT_CLASS_MODS_PROHIBITED,
            "structural object class modification from '${old.name}' to '${structural.name}' not allowed");
      }
    }
    var extensible = ocs.any((o) => o.toLowerCase() == 'extensibleobject');
    var dcr = schema.ditContentRule(structural.oid);
    if (dcr != null && !extensible) {
      var allowedAux = <ObjectClassDefinition>{};
      for (var a in dcr.auxiliaryClasses) {
        allowedAux.addAll(schema.superclasses(a));
      }
      for (var oc in ocs) {
        var c = schema.objectClass(oc)!;
        if (c.isAuxiliary && !allowedAux.contains(c)) {
          _fail(ResultCode.OBJECT_CLASS_VIOLATION,
              "auxiliary class '${c.name}' not allowed by the content rule of '${structural.name}'");
        }
      }
    }

    // RDN attributes
    var allowed = schema.allowedAttributes(ocs).map((a) => a.toLowerCase()).toSet();
    bool isAllowed(String name) =>
        extensible || schema.attributeChain(name).any((t) => allowed.contains(t.name.toLowerCase()));
    for (var ava in entry.parsedDn.rdns.isEmpty ? const [] : entry.parsedDn.rdn.components) {
      var t = schema.attributeType(ava.type);
      if (t == null) _fail(ResultCode.NAMING_VIOLATION, "naming attribute '${ava.type}' is not defined");
      if (!t.isOperational && !isAllowed(ava.type)) {
        _fail(ResultCode.NAMING_VIOLATION, "naming attribute '${ava.type}' is not allowed");
      }
    }

    // MUST
    var present = <String>{};
    for (var a in entry.attributes) {
      if (a.values.isEmpty) continue;
      for (var t in schema.attributeChain(a.name)) {
        present.add(t.name.toLowerCase());
      }
    }
    for (var must in schema.requiredAttributes(ocs)) {
      if (!present.contains(must.toLowerCase())) {
        _fail(ResultCode.OBJECT_CLASS_VIOLATION,
            "object class '${_requiringClass(ocs, must) ?? structural.name}' requires attribute '$must'");
      }
    }

    // each attribute
    for (var a in entry.attributes) {
      var t = schema.attributeType(a.name);
      if (t == null) {
        if (alwaysAllowed.contains(a.name.toLowerCase())) continue;
        _fail(ResultCode.UNDEFINED_ATTRIBUTE_TYPE, '${a.name}: attribute type undefined');
      }
      if (!t.isOperational && !isAllowed(a.name)) {
        _fail(ResultCode.OBJECT_CLASS_VIOLATION, "attribute '${a.name}' not allowed");
      }
      checkValues(a.name, a.values);
    }
  }

  /// Checks the values of one attribute: SINGLE-VALUE, syntax and (with
  /// [enforceLengthBounds]) the length bound.
  void checkValues(String attribute, List<List<int>> values) {
    var t = schema.attributeType(attribute);
    if (t == null) return;
    if (t.singleValue && values.length > 1) {
      _fail(ResultCode.CONSTRAINT_VIOLATION, "attribute '$attribute' cannot have multiple values");
    }
    var syntax = schema.syntaxOf(attribute);
    var bound = enforceLengthBounds ? schema.syntaxLengthOf(attribute) : null;
    for (var i = 0; i < values.length; i++) {
      if (syntax != null && !LdapSyntaxes.isValid(syntax, values[i])) {
        _fail(ResultCode.INVALID_ATTRIBUTE_SYNTAX, '$attribute: value #$i invalid per syntax');
      }
      if (bound != null && utf8.decode(values[i], allowMalformed: true).length > bound) {
        _fail(ResultCode.CONSTRAINT_VIOLATION, '$attribute: value #$i too long (maximum $bound)');
      }
    }
  }

  /// Refuses a client change of a NO-USER-MODIFICATION attribute.
  void checkUserModifiable(String attribute) {
    if (schema.isNoUserModification(attribute)) {
      _fail(ResultCode.CONSTRAINT_VIOLATION, '$attribute: no user modification allowed');
    }
  }

  String? _requiringClass(List<String> ocs, String attribute) {
    for (var oc in ocs) {
      for (var c in schema.superclasses(oc)) {
        if (c.must.any((m) => m.toLowerCase() == attribute.toLowerCase() || schema.attributeType(m)?.name == attribute)) {
          return c.name;
        }
      }
    }
    return null;
  }
}
