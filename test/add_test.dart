// Tests adding entries to the LDAP directory.
//
// Depends on delete and search working.
//
//----------------------------------------------------------------

import 'dart:async';
import 'package:test/test.dart';
import 'package:dartdap_plus/dartdap_plus.dart';
import 'setup.dart';
// Test branch

// const branchOU = 'entry_add_test,$baseDN';
// const branchDescription = 'Branch for $branchOU';
// final branchDN = DN('ou=$branchOU,$baseDN');

final branchAttrs = {
  'objectclass': ['organizationalUnit'],
  // xs'description': branchDescription
};

// Test person

final testPersonSurname = 'Citizen';
final testPersonAttrs = {
  'objectclass': ['person'],
  'sn': testPersonSurname,
  'description': 'Test person'
};

final testPersonCN = 'John Citizen';
final testPersonDN = DN('cn=$testPersonCN,$peopleDN');

//----------------------------------------------------------------

/// Purge entries from the test to clean up

Future purgeEntries(LdapConnection ldap, DN testPersonDN, DN branchDN) async {
  // Purge test person

  try {
    await ldap.delete(testPersonDN);
  } catch (e) {
    // ignore any exceptions
  }

  // Purge branch

  // try {
  //   await ldap.delete(branchDN);
  // } catch (e) {
  //   // ignore any exceptions
  // }
}

//----------------------------------------------------------------

void main() {
  // in-memory LDAP server (see setup.dart)
  setUpAll(startTestServer);
  tearDownAll(stopTestServer);

  late LdapConnection ldap;

  setUpAll(() async {
    ldap = defaultConnection(ssl: true);
  });

  setUp(() async {
    await ldap.open();
    await ldap.bind();
    await purgeEntries(ldap, testPersonDN, peopleDN);
    await debugSearch(ldap);
    // Nothing to populate, since these tests exercise the 'add' operation
  });

  tearDown(() async {
    await purgeEntries(ldap, testPersonDN, peopleDN);
    await ldap.close();
  });

  test('adding a person entry', () async {
    var result = await ldap.add(testPersonDN, testPersonAttrs);
    expect(result.resultCode, equals(0));
  });

  test('adding an entry under non-existant OU fails', () async {
    // Attempt to add the test person (without first adding the branch entry)

    try {
      var dn = DN('cn=nonExistant,ou=junk') + peopleDN;
      print(dn);
      await ldap.add(dn, testPersonAttrs);
      fail('exception not thrown');
    } catch (e) {
      expect(e, const TypeMatcher<LdapResultNoSuchObjectException>());
    }
  });

  //----------------

  // Needs schema checking (objectClass 'person' requires 'sn'), which the
  // schema-less in-memory test server does not do. Run it against a real
  // server with: dart test -t needs_schema
  test('adding an entry with missing mandatory attribute fails', tags: ['needs_schema'], () async {
    // Attempt to add the test person missing a mandatory attribute

    final attrsMissingMandatory = {
      'objectclass': ['person'],
      'description': 'Test person'
      // no 'sn' attribute, which is mandatory in the 'person' schema
    };

    try {
      await ldap.add(testPersonDN, attrsMissingMandatory);
      fail('exception not thrown');
    } catch (e) {
      expect(e, const TypeMatcher<LdapResultObjectClassViolationException>());
    }
  });
}
