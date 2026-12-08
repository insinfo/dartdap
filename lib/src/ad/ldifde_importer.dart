
import '../server/distinguished_name.dart';
import '../server/ldap_entry.dart';
import '../server/ldif.dart';
import 'ad_emulator.dart';
import 'ad_types.dart';

/// The outcome of [AdLdifImporter.import].
class AdImportResult {
  /// Entries added.
  final int added;

  /// Entries skipped (for example because they already existed, or a parent
  /// was missing and [AdLdifImporter.skipOrphans] was set).
  final int skipped;

  /// How many entries kept verbatim password material (an NT hash, not a
  /// clear text password re-hashed by the emulator).
  final int withPasswordHash;

  /// The DN and error of each entry that could not be added.
  final List<(String, Object)> errors;

  AdImportResult(this.added, this.skipped, this.withPasswordHash, this.errors);

  @override
  String toString() => 'AdImportResult(added: $added, skipped: $skipped, withPasswordHash: $withPasswordHash, '
      'errors: ${errors.length})';
}

/// Imports an LDIF export of a real Active Directory (as produced by
/// `ldifde -f export.ldf`) into an [ActiveDirectoryEmulator].
///
/// It loads the structure (OUs, containers), groups, accounts and their
/// attributes. It relies on [LdifReader] for the ldifde specifics (base64
/// `::` values, folded lines, `changetype`, UTF-8), so `objectGUID`,
/// `objectSid` and `nTSecurityDescriptor` come in as their base64 bytes.
///
/// Password material (`unicodePwd` / the NT hash) is preserved VERBATIM by
/// default when present, so a local fixture can test NTLM against the real
/// hashes: a 16-byte `unicodePwd` value is a stored NT hash and is kept as
/// is (the emulator only re-hashes a value that is a quoted clear-text
/// password). `sambaNTPassword` (hex) is kept too. Set [anonymizePasswords]
/// for a safe fixture: password material is dropped (and a
/// [replacementPassword], when given, is set instead).
///
/// Operational and computed attributes the server maintains itself
/// (`memberOf`, timestamps, USNs, `objectCategory` when it can be derived,
/// ...) are dropped so the emulator recomputes them; linked `member`
/// values are kept.
///
/// SECURITY: never commit a real export, hash or any data from a real
/// directory to a public repository. Use synthetic LDIF with invented test
/// accounts and hashes.
class AdLdifImporter {
  final ActiveDirectoryEmulator ad;

  /// Keep password material as it is in the LDIF (default true).
  bool preservePasswords;

  /// Drop password material (overrides [preservePasswords]).
  bool anonymizePasswords;

  /// When [anonymizePasswords] is set, the clear-text password to set
  /// instead (quoted UTF-16LE), or null to leave accounts without one.
  String? replacementPassword;

  /// Skip (instead of failing on) entries whose parent is missing.
  bool skipOrphans;

  /// Skip entries that already exist (instead of failing).
  bool skipExisting;

  /// Extra attribute names (lower case) to drop from every entry.
  final Set<String> dropAttributes;

  AdLdifImporter(
    this.ad, {
    this.preservePasswords = true,
    this.anonymizePasswords = false,
    this.replacementPassword,
    this.skipOrphans = true,
    this.skipExisting = true,
    Set<String>? dropAttributes,
  }) : dropAttributes = {...?dropAttributes?.map((a) => a.toLowerCase())};

  // attributes the emulator maintains or that are back links / constructed;
  // dropped so the server recomputes them
  static const _ignored = {
    'memberof', 'whencreated', 'whenchanged', 'usncreated', 'usnchanged', 'dscorepropagationdata', //
    'objectcategory', 'instancetype', 'subrefs', 'samaccounttype', 'primarygrouptoken', 'canonicalname',
    'distinguishedname', 'allowedattributes', 'allowedattributeseffective', 'allowedchildclasses',
    'allowedchildclasseseffective', 'tokengroups', 'msds-resultantpso', 'createtimestamp', 'modifytimestamp',
    'structuralobjectclass', 'name', 'ridsetreferences', 'serverreferencebl', 'msds-keyversionnumber',
    'repluptodatevector', 'replpropertymetadata', 'ntsecuritydescriptor',
  };

  static const _passwordAttributes = {'unicodepwd', 'dbcspwd', 'lmpwdhistory', 'ntpwdhistory', 'supplementalcredentials'};

  /// Imports the records of [ldif]. Only content / `add` records are
  /// applied (delete / modify / moddn records throw).
  AdImportResult import(String ldif) {
    var records = LdifReader.parse(ldif);
    var entries = <LdapEntry>[];
    for (var r in records) {
      if (r is LdifAddRecord) {
        entries.add(r.entry);
      } else {
        throw LdifException('ldifde import expects entries, got a ${r.runtimeType} for ${r.dn}', 0);
      }
    }
    // parents before children
    entries.sort((a, b) => a.parsedDn.rdns.length - b.parsedDn.rdns.length);
    var added = 0;
    var skipped = 0;
    var withHash = 0;
    var errors = <(String, Object)>[];
    for (var raw in entries) {
      var entry = _prepare(raw);
      if (skipExisting && ad.directory.entryExists(entry.dn)) {
        skipped++;
        continue;
      }
      var parent = entry.parsedDn.parent;
      if (skipOrphans &&
          parent != null &&
          !parent.isEmpty &&
          !ad.directory.baseDns.any((b) => b == entry.parsedDn) &&
          !ad.directory.entryExists(parent.toString())) {
        skipped++;
        continue;
      }
      try {
        ad.directory.add(entry);
        added++;
        var pwd = entry.getBytes('unicodePwd');
        if (pwd != null && pwd.length == 16) withHash++;
      } on Object catch (e) {
        errors.add((entry.dn, e));
      }
    }
    return AdImportResult(added, skipped, withHash, errors);
  }

  LdapEntry _prepare(LdapEntry raw) {
    var out = LdapEntry(raw.dn);
    for (var a in raw.attributes) {
      var lower = a.name.toLowerCase();
      if (_ignored.contains(lower) || dropAttributes.contains(lower)) continue;
      if (_passwordAttributes.contains(lower)) {
        if (anonymizePasswords) continue;
        if (!preservePasswords && lower == 'unicodepwd') continue;
      }
      out.putAttribute(a.copy());
    }
    if (anonymizePasswords && replacementPassword != null && out.hasObjectClass('user')) {
      out.setAttribute('unicodePwd', AdPassword.encodeUnicodePwd(replacementPassword!));
      out.setAttribute('pwdLastSet', '-1');
    }
    return out;
  }

  /// A minimal synthetic AD LDIF (ldifde style) for examples and tests: a
  /// couple of OUs, a group and users, with invented NT hashes. [users]
  /// maps `sAMAccountName` to an NT hash (16 bytes) or a clear-text
  /// password quoted for `unicodePwd`.
  static String sampleLdif({required String domainDn}) => '''
dn: OU=People,$domainDn
changetype: add
objectClass: organizationalUnit
ou: People

dn: OU=Groups,$domainDn
changetype: add
objectClass: organizationalUnit
ou: Groups

dn: CN=Jane Synthetic,OU=People,$domainDn
changetype: add
objectClass: user
cn: Jane Synthetic
sAMAccountName: jane
userPrincipalName: jane@${_domainOf(domainDn)}
displayName: Jane Synthetic
userAccountControl: 512
''';

  static String _domainOf(String domainDn) => DistinguishedName.parse(domainDn)
      .rdns
      .where((r) => r.components.first.type.toLowerCase() == 'dc')
      .map((r) => r.components.first.value)
      .join('.');

  /// The base64 of a 16-byte NT hash, for building a synthetic LDIF line
  /// `unicodePwd:: <base64>` from a known test password.
  static String ntHashBase64(String testPassword) {
    var hash = AdPassword.ntHash(testPassword);
    return _base64(hash);
  }

  static String _base64(List<int> bytes) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    var out = StringBuffer();
    for (var i = 0; i < bytes.length; i += 3) {
      var b0 = bytes[i];
      var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out.write(chars[b0 >> 2]);
      out.write(chars[((b0 & 3) << 4) | (b1 >> 4)]);
      out.write(i + 1 < bytes.length ? chars[((b1 & 15) << 2) | (b2 >> 6)] : '=');
      out.write(i + 2 < bytes.length ? chars[b2 & 63] : '=');
    }
    return out.toString();
  }
}
