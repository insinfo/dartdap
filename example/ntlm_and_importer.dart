import 'package:dartdap_plus/active_directory.dart';

/// NTLM authentication and the ldifde importer, end to end, using ONLY
/// synthetic data and an invented test password.
///
/// SECURITY: never put a real AD export, a real NT hash, or anything from a
/// production directory in source control. Build fixtures from known test
/// passwords, as here.
Future<void> main() async {
  const testPassword = 'Senha@Teste1'; // an invented test password

  var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');

  // A synthetic ldifde-style export: an OU and a user whose unicodePwd is the
  // NT hash of the known test password (base64, as ldifde writes it).
  var ldif = '''
dn: OU=People,${ad.domainDn}
changetype: add
objectClass: organizationalUnit
ou: People

dn: CN=Jane Synthetic,OU=People,${ad.domainDn}
changetype: add
objectClass: user
cn: Jane Synthetic
sAMAccountName: jane
userPrincipalName: jane@corp.example.com
userAccountControl: 512
unicodePwd:: ${AdLdifImporter.ntHashBase64(testPassword)}
''';

  var result = AdLdifImporter(ad).import(ldif);
  print('import: $result'); // added 2, withPasswordHash 1

  var server = ad.createServer();
  var port = await server.listen();
  print('ldap://127.0.0.1:$port  ${ad.domainDn}  (NTLM enabled: ${server.ntlm != null})');

  // NTLM bind (Sicily, as Windows clients do) with the test password, then
  // with the NT hash directly ("pass the hash").
  var c = LdapConnection(host: '127.0.0.1', port: port);
  await c.open();
  var r = await c.bindNtlm(domain: 'CORP', user: 'jane', password: testPassword);
  print('NTLM bind with password: ${r.resultCode == ResultCode.OK ? 'OK' : r.diagnosticMessage}');
  await c.close();

  var c2 = LdapConnection(host: '127.0.0.1', port: port);
  await c2.open();
  var r2 = await c2.bindNtlm(domain: 'CORP', user: 'jane', ntHash: Ntlm.ntHash(testPassword));
  print('NTLM bind with NT hash: ${r2.resultCode == ResultCode.OK ? 'OK' : r2.diagnosticMessage}');
  await c2.close();

  await server.close();
  ad.directory.close();
}
