import 'package:dartdap_plus/server.dart';

/// Starts an in-memory LDAP server on ldap://127.0.0.1:10389 and
/// ldaps://127.0.0.1:10636, with an interceptor that refuses the bind of
/// accounts whose password must be changed, the way Active Directory does.
Future<void> main() async {
  var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com']);
  directory.importLdif('''
dn: dc=example,dc=com
objectClass: domain
dc: example

dn: cn=Ana,dc=example,dc=com
objectClass: person
sn: Ana
userPassword: secret
pwdLastSet: 0
''');

  var server = LdapServer(directory,
      interceptors: [MustChangePassword()],
      additionalBindCredentials: {'cn=admin,dc=example,dc=com': 'admin'},
      authenticationRequired: {LdapOperationType.search, LdapOperationType.modify});

  var cert = SelfSignedCertificate.generate(commonName: 'localhost');
  await server.listen(port: 10389);
  await server.listenSecure(cert.securityContext(), port: 10636);
  print('Listening: ${server.listeners}');

  // A client of this package talking to the server
  var ldap = LdapConnection(host: '127.0.0.1', port: 10389, bindDN: DN('cn=Ana,dc=example,dc=com'), password: 'secret');
  await ldap.open();
  try {
    await ldap.bind();
  } on LdapResultInvalidCredentialsException catch (e) {
    print('Bind refused: ${e.result.diagnosticMessage}');
  }
  await ldap.close();
  await server.close();
}

class MustChangePassword extends LdapServerInterceptor {
  @override
  void processBindRequest(BindOperation op) {
    var entry = op.directory.getEntry(op.dn);
    if (entry != null && op.directory.checkPassword(op.dn, op.password) && entry.getString('pwdLastSet') == '0') {
      op.reject(ResultCode.INVALID_CREDENTIALS,
          '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 773, v4563');
    }
  }
}
