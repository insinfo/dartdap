import 'package:dartdap_plus/server.dart';

/// StartTLS, "Who am I?", Password Modify and SASL EXTERNAL against the
/// in-memory server, with certificates generated in pure Dart.
Future<void> main() async {
  var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com']);
  directory.importLdif('''
dn: dc=example,dc=com
objectClass: domain
dc: example

dn: cn=Ana,dc=example,dc=com
objectClass: inetOrgPerson
cn: Ana
sn: Silva
userPassword: initial
''');

  var serverCert = SelfSignedCertificate.generate(commonName: 'localhost');
  // a client certificate whose subject is the DN of Ana
  var anaCert = SelfSignedCertificate.generate(subject: 'CN=Ana,DC=example,DC=com', dnsNames: const []);
  var serverContext = anaCert.trustedBy(serverCert.securityContext());

  var server = LdapServer(directory, startTlsContext: serverContext, requestClientCertificate: true);
  var port = await server.listen();

  // StartTLS, simple bind, Who am I?, Password Modify
  var ldap = LdapConnection(host: '127.0.0.1', port: port, context: serverCert.clientSecurityContext());
  await ldap.open();
  await ldap.startTls();
  await ldap.bind(dn: DN('cn=Ana,dc=example,dc=com'), password: 'initial');
  print('secure: ${ldap.isSecure}, whoAmI: ${await ldap.whoAmI()}');
  await ldap.passwordModify(oldPassword: 'initial', newPassword: 'changed');
  await ldap.close();

  // SASL EXTERNAL: the client certificate authenticates
  var context = serverCert.clientSecurityContext()
    ..useCertificateChainBytes(anaCert.certificatePem.codeUnits)
    ..usePrivateKeyBytes(anaCert.privateKeyPem.codeUnits);
  var external = LdapConnection(host: '127.0.0.1', port: port, context: context);
  await external.open();
  await external.startTls();
  await external.bindSaslExternal();
  print('SASL EXTERNAL: ${await external.whoAmI()}');
  await external.close();

  await server.close();
}
