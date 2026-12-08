import 'dart:io';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/active_directory.dart';

/// An emulated Active Directory domain controller (plain LDAP and LDAPS on
/// free ports) and a client that binds by UPN, resets and changes a password
/// and reads `memberOf` / `tokenGroups`.
Future<void> main() async {
  var ad = ActiveDirectoryEmulator(
    domain: 'corp.example.com',
    administratorPassword: 'Adm1n!2026',
    passwordPolicy: const ActiveDirectoryPasswordPolicy(minAge: Duration.zero, lockoutThreshold: 5),
    organizationalUnits: ['Staff'],
  );
  var ana = ad.addUser('Ana Silva',
      sAMAccountName: 'ana', password: 'Initial#2026', container: 'OU=Staff,${ad.domainDn}', mustChangePassword: true);
  ad.addGroup('Finance', members: [ana]);

  var server = ad.createServer();
  var port = await server.listen();
  var cert = SelfSignedCertificate.generate(commonName: 'dc01.corp.example.com');
  var securePort = await server.listenSecure(cert.securityContext());
  print('ldap://127.0.0.1:$port  ldaps://127.0.0.1:$securePort  ${ad.domainDn}');

  LdapConnection connection(String name, String password) => LdapConnection(
      host: '127.0.0.1',
      port: securePort,
      ssl: true,
      bindDN: DN.raw(name),
      password: password,
      badCertificateHandler: (X509Certificate c) => true);

  // pwdLastSet = 0: the bind fails with data 773
  var user = connection('ana@corp.example.com', 'Initial#2026');
  await user.open();
  try {
    await user.bind();
  } on LdapResultInvalidCredentialsException catch (e) {
    print('bind: ${e.result.diagnosticMessage}');
  }

  // the administrator resets the password (unicodePwd: UTF-16LE in quotes, TLS only)
  var admin = connection(r'CORP\Administrator', 'Adm1n!2026');
  await admin.open();
  await admin.bind();
  await admin.modify(DN.raw(ana), [
    Modification.replace('unicodePwd', [AdPassword.encodeUnicodePwd('Reset#2026')])
  ]);

  // the user changes it: delete the old value, add the new one
  await user.bind(dn: DN.raw(r'CORP\ana'), password: 'Reset#2026');
  try {
    await user.modify(DN.raw(ana), [
      Modification.delete('unicodePwd', [AdPassword.encodeUnicodePwd('Reset#2026')]),
      Modification.add('unicodePwd', [AdPassword.encodeUnicodePwd('weak')]),
    ]);
  } on LdapResultConstraintViolationException catch (e) {
    print('change: ${e.result.diagnosticMessage.split('\n').first}');
  }
  await user.modify(DN.raw(ana), [
    Modification.delete('unicodePwd', [AdPassword.encodeUnicodePwd('Reset#2026')]),
    Modification.add('unicodePwd', [AdPassword.encodeUnicodePwd('Changed#2026')]),
  ]);

  var me = await (await admin.search(DN.raw(ana), Filter.present('objectClass'),
          ['sAMAccountName', 'memberOf', 'objectSid', 'tokenGroups', 'pwdLastSet'],
          scope: SearchScope.BASE_LEVEL))
      .stream
      .single;
  String text(Object v) => (v as ASN1OctetString).utf8StringValue;
  Sid sid(Object v) => Sid.fromBytes((v as ASN1OctetString).valueBytes());
  print('sAMAccountName: ${me.attributes['sAMAccountName']!.values.map(text).single}');
  print('memberOf: ${me.attributes['memberOf']!.values.map(text).toList()}');
  print('objectSid: ${me.attributes['objectSid']!.values.map(sid).single}');
  print('tokenGroups: ${me.attributes['tokenGroups']!.values.map(sid).toList()}');

  await user.close();
  await admin.close();
  await server.close();
}
