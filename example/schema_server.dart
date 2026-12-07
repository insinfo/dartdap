import 'package:dartdap_plus/server.dart';

/// An in-memory LDAP server that enforces the standard schema extended with
/// a custom attribute, and a client that breaks the rules.
Future<void> main() async {
  var schema = Schema.standard()
    ..addDefinitions(r'''
attributetype ( 1.3.6.1.4.1.99999.1.1 NAME 'badgeNumber'
	EQUALITY integerMatch ORDERING integerOrderingMatch
	SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )
objectclass ( 1.3.6.1.4.1.99999.2.1 NAME 'badgeHolder' SUP top AUXILIARY
	MUST badgeNumber )
''');

  var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com'], schema: schema);
  directory.importLdif('''
dn: dc=example,dc=com
objectClass: domain
dc: example

dn: cn=Ana,dc=example,dc=com
objectClass: inetOrgPerson
objectClass: badgeHolder
sn: Silva
badgeNumber: 42
''');

  var server = LdapServer(directory, additionalBindCredentials: {'cn=admin,dc=example,dc=com': 'admin'});
  var port = await server.listen();

  var ldap = LdapConnection(
      host: '127.0.0.1', port: port, bindDN: DN('cn=admin,dc=example,dc=com'), password: 'admin');
  await ldap.open();
  await ldap.bind();
  try {
    // person requires sn
    await ldap.add(DN('cn=Bruno,dc=example,dc=com'), {'objectClass': 'person'});
  } on LdapResultObjectClassViolationException catch (e) {
    print('Refused: ${e.result.diagnosticMessage}');
  }
  try {
    await ldap.modify(DN('cn=Ana,dc=example,dc=com'), [Modification.replace('badgeNumber', ['forty-two'])]);
  } on LdapResultInvalidAttributeSyntaxException catch (e) {
    print('Refused: ${e.result.diagnosticMessage}');
  }

  // the schema is published in the subschema subentry
  var result = await ldap.search(DN('cn=Subschema'), Filter.present('objectClass'), ['objectClasses'],
      scope: SearchScope.BASE_LEVEL);
  await for (var e in result.stream) {
    print('${e.attributes['objectClasses']!.values.length} object classes published');
  }
  await ldap.close();
  await server.close();
}
