/// Test Setup Utilities
///

import 'dart:io';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/server.dart';
import 'package:logging/logging.dart';
import 'package:test/test.dart';

/// The in-memory LDAP server used by the tests (see [startTestServer]).
LdapServer? testServer;

/// Starts (once per test file / isolate) an in-memory LDAP server that
/// enforces the standard schema ([Schema.standard]), with the
/// base entries `dc=example,dc=com`, `ou=users` and `ou=groups`, and the
/// administrator `cn=admin,dc=example,dc=com` / `password`. It listens on
/// free ports, plain LDAP and LDAPS (test/etc/certs).
///
/// Call it first in `setUpAll` of every test file that needs a server, before
/// [defaultConnection].
Future<void> startTestServer() async {
  if (testServer != null) return;
  var directory = InMemoryDirectory(baseDns: ['dc=example,dc=com'], schema: Schema.standard());
  directory.add(LdapEntry('dc=example,dc=com', {
    'objectClass': ['top', 'domain'],
    'dc': 'example',
  }));
  directory.add(LdapEntry('ou=users,dc=example,dc=com', {
    'objectClass': ['top', 'organizationalUnit'],
    'ou': 'users',
  }));
  directory.add(LdapEntry('ou=groups,dc=example,dc=com', {
    'objectClass': ['top', 'organizationalUnit'],
    'ou': 'groups',
  }));
  var server = LdapServer(directory, additionalBindCredentials: {'cn=admin,dc=example,dc=com': 'password'});
  var certs = '${Directory.current.path}/test/etc/certs';
  var cert = SelfSignedCertificate.fromPem(
      File('$certs/cert.pem').readAsStringSync(), File('$certs/key.pem').readAsStringSync());
  await server.listen(address: '127.0.0.1');
  await server.listenSecure(cert.securityContext(), address: '127.0.0.1');
  testServer = server;
}

/// Stops the server started by [startTestServer].
Future<void> stopTestServer() async {
  await testServer?.close();
  testServer = null;
}

/// Set up Logging
var _loggingSetUp = false;

void setupLogging() {
  if (_loggingSetUp) return;
  _loggingSetUp = true;
  hierarchicalLoggingEnabled = true;

  // Root level - all levels below inherit this.
  Logger.root.level = Level.INFO; //
  // Logger.root.level = Level.FINEST; //

  // Examples of selective logging
  // Logger('ldap.send').level = Level.FINE;
  // Logger("ldap.send.ldap").level = Level.FINE;
  // Logger("ldap.recv.ldap").level = Level.FINE;
  // Logger("ldap.recv.ldap").level = Level.ALL;
  // Logger("ldap.recv.asn1").level = Level.FINER;
  // Logger("ldap.recv.bytes").level = Level.FINE;

  Logger.root.onRecord.listen((record) {
    print('${record.level.name}: ${record.time}: ${record.message}');
  });
}

/// Default Connection used for tests, to the server started by
/// [startTestServer].
/// This also calls setupLogging()
LdapConnection defaultConnection({bool ssl = false}) {
  setupLogging();
  var server = testServer;
  if (server == null) {
    throw StateError('Call startTestServer() (in setUpAll) before defaultConnection()');
  }

  return LdapConnection(
      host: '127.0.0.1',
      password: 'password',
      bindDN: DN('cn=admin,dc=example,dc=com'),
      port: ssl ? server.securePort! : server.port!,
      ssl: ssl,
      // We ignore any certificate errors for testing purposes..
      badCertificateHandler: (cert) => true);
}

final baseDN = DN('dc=example,dc=com');
final peopleDN = DN('ou=users,$baseDN');
final groupsDN = DN('ou=groups,$baseDN');

Future<void> debugSearch(LdapConnection ldap) async {
  // Search for people
  var filter = Filter.present('objectClass');
  var result = await ldap.search(baseDN, filter, ['dn', 'cn']);
  // var result = await ldap.query(baseDN, '(objectclass=*)', ['dn', 'cn']);

  await for (var entry in result.stream) {
    print('entry: $entry');
  }
}

Future<void> setupBaseEntries(LdapConnection ldap) async {
  try {
    // Add base entries
    await addIgnoreIfExists(ldap, baseDN, {
      'objectClass': ['top', 'domain'],
      'dc': 'example',
    });

    await addIgnoreIfExists(ldap, peopleDN, {
      'objectClass': ['top', 'organizationalUnit'],
      'ou': 'users',
    });

    await addIgnoreIfExists(ldap, groupsDN, {
      'objectClass': ['top', 'organizationalUnit'],
      'ou': 'groups',
    });
  } catch (e) {
    print('Ignored Error setting up base entries: $e');
  }
}

// Try to delete an entry, but ignore any exceptions
// Used in tests for clean up.
Future<void> deleteIfExists(LdapConnection ldap, DN dn) async {
  try {
    await ldap.delete(dn);
  } catch (e) {
    // ignore any exceptions
  }
}

Future<void> addIgnoreIfExists(LdapConnection ldap, DN dn, Map<String, dynamic> attributes) async {
  try {
    await ldap.add(dn, attributes);
  } catch (e) {
    // ignore any exceptions
  }
}

// Utility to check attribute for non null and expected value
void expectSingleAttributeValue(SearchEntry entry, String attributeName, String expectedValue) {
  var attrs = entry.attributes[attributeName];
  if (attrs == null) {
    fail('Attribute $attributeName not found');
  }
  expect(attrs.values.length, equals(1));
  var first = attrs.values.first;
  var b = ASN1OctetString(expectedValue);
  expect(first, equals(b));
}

// Utility to check attribute for non null and expected value startsWith
void expectSingleAttributeValueStartsWith(SearchEntry entry, String attributeName, String startsWith) {
  var attrs = entry.attributes[attributeName];
  if (attrs == null) {
    fail('Attribute $attributeName not found');
  }
  expect(attrs.values.length, equals(1));
  var s = attrs.values.first as ASN1OctetString;

  expect(s.utf8StringValue.startsWith(startsWith), isTrue);
}

// Utility to print search results
Future<void> printSearchResults(SearchResult searchResult) async {
  var result = await searchResult.getLdapResult();
  print('got result = $result');
  if (result.resultCode == ResultCode.OK || result.resultCode == ResultCode.SIZE_LIMIT_EXCEEDED) {
    print('ok');
    await searchResult.stream.forEach((entry) {
      print('entry: $entry');
    });
  } else {
    print('ldap error ${result.resultCode}');
  }
}
