import 'dart:typed_data';

import 'in_memory_directory.dart';
import 'ldap_entry.dart';

/// Hooks called by [InMemoryDirectory] on every write, whatever its origin
/// (LDAP request, LDIF import or direct API call). Use them to maintain
/// generated attributes (identifiers, timestamps, counters) or to refuse a
/// change by throwing an [LdapServerException].
///
/// The `prepare*` hooks run after the change has been applied to a copy of
/// the entry and before the schema check, so they can add or change
/// attributes of that copy. Nothing is stored when a hook throws.
abstract class DirectoryPlugin {
  const DirectoryPlugin();

  /// Called for an entry about to be added (RDN values already present).
  void prepareAdd(InMemoryDirectory directory, LdapEntry entry) {}

  /// Called for an entry about to be modified: [before] is the stored entry,
  /// [after] the modified copy that will be stored.
  void prepareModify(InMemoryDirectory directory, LdapEntry before, LdapEntry after) {}

  /// Called for an entry about to be renamed or moved: [after] has the new
  /// DN (its subordinates are moved with it).
  void prepareModifyDn(InMemoryDirectory directory, LdapEntry before, LdapEntry after) {}

  /// Called before [entry] (and, for a subtree delete, [subordinates]) is
  /// deleted.
  void prepareDelete(InMemoryDirectory directory, LdapEntry entry, List<LdapEntry> subordinates) {}

  /// Called after each entry has been deleted.
  void entryDeleted(InMemoryDirectory directory, LdapEntry entry) {}
}

/// Computes the values of a virtual attribute.
///
/// Return the values ([String] or bytes), or null when the entry has no
/// value (the stored values, if any, are then used).
typedef VirtualAttributeFunction = List<Object>? Function(InMemoryDirectory directory, LdapEntry entry);

/// An attribute computed when it is read or matched, never stored, such as
/// a constructed attribute of Active Directory (`canonicalName`) or an
/// attribute derived from the DN.
///
/// Register it with [InMemoryDirectory.addVirtualAttribute]. Its values
/// take precedence over the stored ones. Filters see it.
class VirtualAttribute {
  /// The attribute name, as returned to clients.
  final String name;
  final VirtualAttributeFunction compute;

  /// When true the attribute is returned with `*` (or no attribute list);
  /// otherwise only when asked for by name or with `+`.
  final bool returnedByDefault;

  const VirtualAttribute(this.name, this.compute, {this.returnedByDefault = false});

  /// The computed values as bytes, or null.
  List<Uint8List>? valuesOf(InMemoryDirectory directory, LdapEntry entry) {
    var v = compute(directory, entry);
    return v?.map(ldapValueBytes).toList();
  }
}
