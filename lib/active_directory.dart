/// An Active Directory domain controller emulator for tests, labs and small
/// setups.
///
/// [ActiveDirectoryEmulator] turns the in-memory LDAP server of
/// `package:dartdap_plus/server.dart` into a functional clone of an Active
/// Directory domain: AD schema, seeded domain with well known groups and
/// SIDs, generated identifiers (`objectGUID`, `objectSid`, USNs), bind by
/// DN / UPN / `DOMAIN\login` with the AD bind errors, `unicodePwd` with the
/// domain password policy, lockout, `memberOf`, `tokenGroups`, range
/// retrieval and AD formatted error messages.
///
/// ```dart
/// import 'package:dartdap_plus/active_directory.dart';
///
/// var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');
/// var server = ad.createServer();
/// await server.listen(port: 0);
/// ```
///
/// It also exports `package:dartdap_plus/server.dart` (and so the client).
library;

export 'server.dart';
export 'src/ad/ad_access.dart';
export 'src/ad/ad_emulator.dart';
export 'src/ad/ad_errors.dart';
export 'src/ad/ad_types.dart';
export 'src/ad/ldifde_importer.dart';
export 'src/ad/password_policy.dart';
export 'src/ad/sddl.dart';
export 'src/ad/security_descriptor.dart';
