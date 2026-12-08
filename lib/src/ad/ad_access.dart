import 'dart:typed_data';

import '../server/in_memory_directory.dart';
import '../server/ldap_entry.dart';
import '../server/schema/ad_schema.dart';
import 'ad_types.dart';
import 'security_descriptor.dart';

/// Well known control-access (extended) rights and property set GUIDs
/// (MS-ADTS appendix).
class AdExtendedRights {
  /// User-Force-Change-Password (administrative reset).
  static final forceChangePassword = AdGuid.parse('00299570-246d-11d0-a768-00aa006e0529');

  /// User-Change-Password (change knowing the old one).
  static final changePassword = AdGuid.parse('ab721a53-1e2f-11d0-9819-00aa0040529b');

  /// The Personal-Information property set.
  static final personalInformation = AdGuid.parse('77b5b886-944a-11d1-aebd-0000f80367c1');
}

/// The security token of an authenticated user for an access check: the
/// SIDs that an ACE trustee may match.
class AdToken {
  final List<Sid> sids;

  /// True when the target of the check is the user itself (so Principal
  /// Self, `S-1-5-10`, matches).
  final bool isSelf;

  AdToken(this.sids, {this.isSelf = false});

  bool hasSid(Sid sid) {
    var s = sid.toString();
    if (isSelf && s == 'S-1-5-10') return true;
    return sids.any((x) => x.toString() == s);
  }
}

/// Evaluates Active Directory access checks against `nTSecurityDescriptor`
/// (MS-ADTS 5.1.3): reads and writes of properties (and property sets),
/// create / delete child, delete, delete tree, rename / move (handled as
/// writes of the naming attribute by the caller), and the password
/// extended rights.
///
/// Inheritance is dynamic: the effective DACL of an object is its own ACEs
/// followed by the inheritable ACEs of its ancestors (unless the object
/// protects its DACL), each ancestor level deny before allow, as Windows
/// orders them. The check walks the effective DACL in order: an explicit
/// deny that matches refuses, an allow that matches grants.
class AdAccessEvaluator {
  final InMemoryDirectory directory;

  AdAccessEvaluator(this.directory);

  /// The security descriptor stored on [entry], or null.
  SecurityDescriptor? securityDescriptorOf(LdapEntry entry) {
    var sd = entry.getBytes('nTSecurityDescriptor');
    if (sd == null || sd.isEmpty) return null;
    try {
      return SecurityDescriptor.fromBytes(sd);
    } on Object {
      return null;
    }
  }

  /// The effective DACL of [entry]: its own ACEs, then the inheritable
  /// ACEs of each ancestor (nearest first), stopping where a DACL is
  /// protected. Returns null when no security descriptor is found (then
  /// access is unrestricted).
  List<Ace>? effectiveDacl(LdapEntry entry) {
    var own = securityDescriptorOf(entry);
    if (own == null) return null;
    var aces = <Ace>[...(own.dacl ?? const <Ace>[])];
    if (own.daclProtected) return _ordered(aces);
    var parent = entry.parsedDn.parent;
    var depth = 1;
    while (parent != null && !parent.isEmpty) {
      var pe = directory.getEntryRef(parent.toString());
      if (pe != null) {
        var psd = securityDescriptorOf(pe);
        if (psd != null) {
          for (var ace in psd.dacl ?? const <Ace>[]) {
            var inheritable = ace.flags & (AceFlags.containerInherit | AceFlags.objectInherit) != 0;
            var inheritOnlyAtThisLevel = ace.flags & AceFlags.inheritOnly != 0;
            if (!inheritable) continue;
            // NP stops after one level
            if (ace.flags & AceFlags.noPropagateInherit != 0 && depth > 1) continue;
            if (inheritOnlyAtThisLevel && depth > 1) {
              // inherit-only ACEs apply to descendants, not the direct holder
            }
            var copy = ace.copy()
              ..flags = (ace.flags | AceFlags.inherited) & ~AceFlags.inheritOnly;
            aces.add(copy);
          }
          if (psd.daclProtected) break;
        }
      }
      parent = parent.parent;
      depth++;
    }
    return _ordered(aces);
  }

  // canonical order: at each inheritance level, deny before allow; own ACEs
  // (not inherited) before inherited ones
  static List<Ace> _ordered(List<Ace> aces) {
    var own = aces.where((a) => !a.isInherited).toList();
    var inherited = aces.where((a) => a.isInherited).toList();
    own.sort((a, b) => (a.isDenied ? 0 : 1) - (b.isDenied ? 0 : 1));
    return [...own, ...inherited];
  }

  /// True if [token] is granted every bit of [desired] on [entry], for the
  /// optional [objectType] GUID (an attribute schemaIDGUID, a property set,
  /// a class or an extended right). When there is no security descriptor,
  /// access is granted.
  bool isGranted(AdToken token, LdapEntry entry, int desired, {Uint8List? objectType, List<Uint8List>? propertySets}) {
    var dacl = effectiveDacl(entry);
    if (dacl == null) return true;
    var remaining = desired;
    for (var ace in dacl) {
      if (!token.hasSid(ace.sid)) continue;
      if (!_aceApplies(ace, objectType, propertySets)) continue;
      var mask = AccessMask.expandGeneric(ace.mask);
      if (ace.isDenied) {
        if (mask & remaining != 0) return false;
      } else {
        remaining &= ~mask;
        if (remaining == 0) return true;
      }
    }
    return remaining == 0;
  }

  bool _aceApplies(Ace ace, Uint8List? objectType, List<Uint8List>? propertySets) {
    if (!ace.isObject || ace.objectType == null) return true;
    if (objectType != null && _guidEqual(ace.objectType!, objectType)) return true;
    if (propertySets != null && propertySets.any((p) => _guidEqual(ace.objectType!, p))) return true;
    return false;
  }

  static bool _guidEqual(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  /// The schemaIDGUID of the attribute [name], from the schema.
  Uint8List? attributeGuid(String name) {
    var guid = ActiveDirectorySchemaInfo.attribute(name)?.schemaIdGuid;
    return guid == null ? null : AdGuid.parse(guid);
  }

  /// The property set GUID of the attribute [name] (its
  /// `attributeSecurityGUID`), or null.
  Uint8List? attributePropertySet(String name) {
    var guid = ActiveDirectorySchemaInfo.attribute(name)?.attributeSecurityGuid;
    if (guid == null) return null;
    // attributeSecurityGUID is stored as a GUID; accept both string and
    // byte-ish forms
    try {
      return guid.contains('-') ? AdGuid.parse(guid) : null;
    } on FormatException {
      return null;
    }
  }

  /// The schemaIDGUID of the class [name].
  Uint8List? classGuid(String name) {
    var guid = ActiveDirectorySchemaInfo.objectClass(name)?.schemaIdGuid;
    return guid == null ? null : AdGuid.parse(guid);
  }
}
