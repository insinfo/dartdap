/// StartTLS, "Who am I?", Password Modify, SASL EXTERNAL and the server
/// controls (sort, tree delete, permissive modify, ManageDsaIT) and time
/// limits, end to end with the package client.
@Tags(['unit'])
library;

import 'dart:async';
import 'dart:io';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/active_directory.dart';
import 'package:test/test.dart';

const base = 'dc=example,dc=com';
const people = 'ou=people,$base';
const adminDn = 'cn=admin,$base';
const anaDn = 'cn=Ana,$people';

InMemoryDirectory newDirectory() {
  var d = InMemoryDirectory(baseDns: [base], schema: Schema.standard());
  d.importLdif('''
dn: $base
objectClass: domain
dc: example

dn: $people
objectClass: organizationalUnit
ou: people

dn: $anaDn
objectClass: inetOrgPerson
cn: Ana
sn: Silva
userPassword: ana-secret

dn: cn=Bruno,$people
objectClass: inetOrgPerson
cn: Bruno
sn: Almeida
userPassword: bruno-secret

dn: cn=Carla,$people
objectClass: inetOrgPerson
cn: Carla
sn: Moura

dn: cn=Davi,$people
objectClass: inetOrgPerson
cn: Davi
sn: Costa
''');
  return d;
}

Future<List<SearchEntry>> entries(Future<SearchResult> r) async => (await r).stream.toList();

String text(Object v) => (v as ASN1OctetString).utf8StringValue;

/// Delays every search entry (to test time limits).
class SlowEntries extends LdapServerInterceptor {
  @override
  Future<LdapEntry?> processSearchEntry(SearchOperation op, LdapEntry entry) async {
    await Future<void>.delayed(const Duration(milliseconds: 400));
    return entry;
  }
}

void main() {
  late SelfSignedCertificate serverCert;
  late SelfSignedCertificate clientCert;
  late LdapServer server;
  late InMemoryDirectory directory;
  final open = <LdapConnection>[];

  setUpAll(() {
    serverCert = SelfSignedCertificate.generate(commonName: 'localhost');
    clientCert = SelfSignedCertificate.generate(subject: 'CN=Ana,OU=people,DC=example,DC=com', dnsNames: const []);
  });

  setUp(() async {
    directory = newDirectory();
    server = LdapServer(directory,
        additionalBindCredentials: {adminDn: 'admin'},
        startTlsContext: clientCert.trustedBy(serverCert.securityContext()),
        requestClientCertificate: true);
    await server.listen();
    await server.listenSecure(clientCert.trustedBy(serverCert.securityContext()));
  });

  tearDown(() async {
    for (var c in open) {
      await c.close();
    }
    open.clear();
    await server.close();
  });

  Future<LdapConnection> connect(
      {bool ssl = false, bool startTls = false, String? dn, String? password, SecurityContext? context}) async {
    var c = LdapConnection(
        host: '127.0.0.1',
        port: ssl ? server.securePort! : server.port!,
        ssl: ssl,
        context: context,
        badCertificateHandler: (X509Certificate c) => true);
    open.add(c);
    await c.open();
    if (startTls) await c.startTls();
    if (dn != null) await c.bind(dn: DN(dn), password: password);
    return c;
  }

  SecurityContext withClientCertificate() => clientCert.securityContext();

  group('StartTLS', () {
    test('upgrades a plain connection', () async {
      var secureSeen = <bool>[];
      server.interceptors.add(_Spy((op) => secureSeen.add(op.context.isSecure)));
      var c = await connect();
      expect(c.isSecure, isFalse);
      var r = await c.startTls();
      expect(r.responseName, LdapServer.startTlsOid);
      expect(c.isSecure, isTrue);
      await c.bind(dn: DN(adminDn), password: 'admin');
      expect(await c.whoAmI(), 'dn:$adminDn');
      var found = await entries(c.search(DN(people), Filter.present('objectClass'), ['cn']));
      expect(found, hasLength(5));
      expect(secureSeen.last, isTrue);
      await expectLater(c.startTls(), throwsA(isA<LdapUsageException>()));
    });

    test('is published in the root DSE and refused when not configured or already secure', () async {
      var c = await connect();
      var root =
          (await entries(c.search(DN(''), Filter.present('objectClass'), ['*'], scope: SearchScope.BASE_LEVEL))).single;
      expect(root.attributes['supportedExtension']!.values.map(text),
          containsAll([LdapServer.startTlsOid, LdapServer.whoAmIOid, LdapServer.passwordModifyOid]));
      expect(
          root.attributes['supportedFeatures']!.values.map(text), contains(LdapServer.allOperationalAttributesFeature));
      expect(root.attributes['vendorVersion']!.values.map(text), [LdapServer.vendorVersion]);
      expect(root.attributes['supportedControl']!.values.map(text),
          containsAll([LdapServer.sortRequestOid, LdapServer.treeDeleteOid, LdapServer.permissiveModifyOid]));

      var s = await connect(ssl: true);
      await expectLater(
          s.extendedOperation(LdapServer.startTlsOid), throwsA(isA<LdapResultOperationsErrorException>()));
      // the connection keeps working
      expect(await s.whoAmI(), '');

      server.startTlsContext = null;
      var p = await connect();
      await expectLater(p.startTls(), throwsA(isA<LdapResultProtocolErrorException>()));
      expect(p.isSecure, isFalse);
      await p.bind(dn: DN(adminDn), password: 'admin');
      expect(await p.whoAmI(), 'dn:$adminDn');
      root = (await entries(
              p.search(DN(''), Filter.present('objectClass'), ['supportedExtension'], scope: SearchScope.BASE_LEVEL)))
          .single;
      expect(root.attributes['supportedExtension']!.values.map(text), isNot(contains(LdapServer.startTlsOid)));
    });

    test('reconnect repeats StartTLS and the bind', () async {
      var c = await connect(startTls: true, dn: adminDn, password: 'admin');
      await c.reconnect();
      expect(c.isSecure, isTrue);
      expect(await c.whoAmI(), 'dn:$adminDn');
    });

    test('unknown extended operations get protocolError', () async {
      var c = await connect();
      await expectLater(c.extendedOperation('1.2.3.4'), throwsA(isA<LdapResultProtocolErrorException>()));
    });
  });

  group('Password Modify', () {
    test('a user changes the own password', () async {
      var c = await connect(dn: anaDn, password: 'ana-secret');
      await expectLater(c.passwordModify(oldPassword: 'wrong', newPassword: 'x'),
          throwsA(isA<LdapResultInvalidCredentialsException>()));
      await expectLater(c.passwordModify(newPassword: 'x'), throwsA(isA<LdapResultUnwillingToPerformException>()));
      await expectLater(c.passwordModify(userIdentity: 'cn=Bruno,$people', newPassword: 'x'),
          throwsA(isA<LdapResultInsufficientAccessRightsException>()));
      expect(await c.passwordModify(oldPassword: 'ana-secret', newPassword: 'ana-new'), isNull);
      await connect(dn: anaDn, password: 'ana-new');
    });

    test('an administrator resets and generates passwords', () async {
      var a = await connect(dn: adminDn, password: 'admin');
      await a.passwordModify(userIdentity: 'cn=Bruno,$people', newPassword: 'bruno-new');
      await connect(dn: 'cn=Bruno,$people', password: 'bruno-new');
      var generated = await a.passwordModify(userIdentity: 'dn:cn=Carla,$people');
      expect(generated, hasLength(16));
      await connect(dn: 'cn=Carla,$people', password: generated);
      await expectLater(a.passwordModify(userIdentity: 'cn=Nobody,$people', newPassword: 'x'),
          throwsA(isA<LdapResultNoSuchObjectException>()));
      var anonymous = await connect();
      await expectLater(
          anonymous.passwordModify(newPassword: 'x'), throwsA(isA<LdapResultUnwillingToPerformException>()));
    });
  });

  group('SASL EXTERNAL', () {
    for (var mode in ['ldaps', 'starttls']) {
      test('binds with the client certificate ($mode)', () async {
        var c = await connect(ssl: mode == 'ldaps', startTls: mode == 'starttls', context: withClientCertificate());
        await c.bindSaslExternal();
        expect(await c.whoAmI(), 'dn:$anaDn');
        await c.bindSaslExternal(authorizationId: 'dn:cn=ana,ou=People,dc=example,dc=com');
        await expectLater(c.bindSaslExternal(authorizationId: 'dn:$adminDn'),
            throwsA(isA<LdapResultInsufficientAccessRightsException>()));
        expect(await c.whoAmI(), '');
      });
    }

    test('needs TLS and a certificate', () async {
      var plain = await connect();
      await expectLater(plain.bindSaslExternal(), throwsA(isA<LdapResultInappropriateAuthenticationException>()));
      var noCert = await connect(ssl: true);
      await expectLater(noCert.bindSaslExternal(), throwsA(isA<LdapResultInappropriateAuthenticationException>()));
      server.certificateMapper = (cert, context) => null;
      var c = await connect(ssl: true, context: withClientCertificate());
      await expectLater(c.bindSaslExternal(), throwsA(isA<LdapResultInvalidCredentialsException>()));
      server.certificateMapper = (cert, context) => 'cn=Bruno,$people';
      await c.bindSaslExternal();
      expect(await c.whoAmI(), 'dn:cn=Bruno,$people');
    });
  });

  group('controls', () {
    late LdapConnection a;
    setUp(() async => a = await connect(dn: adminDn, password: 'admin'));

    Future<List<String>> sorted(List<SortKey> keys, {bool critical = false, List<String> attrs = const ['cn']}) async {
      var control = ServerSideSortRequestControl(keys)..isCritical = critical;
      var r = await a.search(DN(people), Filter.equals('objectClass', 'inetOrgPerson'), attrs, controls: [control]);
      var list = await r.stream.toList();
      var response = r.controls.whereType<ServerSideSortResponseControl>().single;
      expect(response.sortResult, 0);
      return list.map((e) => e.attributes['cn']!.values.map(text).single).toList();
    }

    test('server side sort', () async {
      expect(await sorted([SortKey('sn')]), ['Bruno', 'Davi', 'Carla', 'Ana']);
      expect(await sorted([SortKey('sn', null, true)]), ['Ana', 'Carla', 'Davi', 'Bruno']);
      expect(await sorted([SortKey('cn', '2.5.13.3', true)]), ['Davi', 'Carla', 'Bruno', 'Ana']);
      // the sort attribute is not returned when it was not asked for
      var r = await entries(a.search(DN(people), Filter.equals('objectClass', 'inetOrgPerson'), [
        'cn'
      ], controls: [
        ServerSideSortRequestControl([SortKey('sn')])
      ]));
      expect(r.first.attributes.containsKey('sn'), isFalse);
      // with paging
      var page = await a.search(DN(people), Filter.equals('objectClass', 'inetOrgPerson'), [
        'cn'
      ], controls: [
        ServerSideSortRequestControl([SortKey('cn')]),
        SimplePagedResultsControl(size: 2)
      ]);
      expect((await page.stream.toList()).map((e) => text(e.attributes['cn']!.values.single)), ['Ana', 'Bruno']);
      var cookie = page.controls.whereType<SimplePagedResultsControl>().single.cookie;
      page = await a.search(DN(people), Filter.equals('objectClass', 'inetOrgPerson'), [
        'cn'
      ], controls: [
        ServerSideSortRequestControl([SortKey('cn')]),
        SimplePagedResultsControl(size: 2, cookie: cookie)
      ]);
      expect((await page.stream.toList()).map((e) => text(e.attributes['cn']!.values.single)), ['Carla', 'Davi']);
      // an unknown ordering rule
      var control = ServerSideSortRequestControl([SortKey('cn', '1.2.3.4')])..isCritical = true;
      await expectLater(entries(a.search(DN(people), Filter.present('cn'), ['cn'], controls: [control])),
          throwsA(isA<LdapResultUnavailableCriticalExtensionException>()));
      var relaxed = await a.search(DN(people), Filter.present('cn'), [
        'cn'
      ], controls: [
        ServerSideSortRequestControl([SortKey('cn', '1.2.3.4')])
      ]);
      expect(await relaxed.stream.length, 4);
      var response = relaxed.controls.whereType<ServerSideSortResponseControl>().single;
      expect(response.sortResult, ResultCode.INAPPROPRIATE_MATCHING);
      expect(response.attributeDescription, 'cn');
    });

    test('tree delete', () async {
      await expectLater(a.delete(DN(people)), throwsA(isA<LdapResultNotAllowedOnNonleafException>()));
      await a.delete(DN(people), controls: [Control.raw(LdapServer.treeDeleteOid, critical: true)]);
      expect(directory.entryExists(anaDn), isFalse);
      expect(directory.entryExists(people), isFalse);
    });

    test('permissive modify', () async {
      await expectLater(
          a.modify(DN(anaDn), [
            Modification.add('sn', ['Silva'])
          ]),
          throwsA(isA<LdapResultAttributeOrValueExistsException>()));
      var permissive = [Control.raw(LdapServer.permissiveModifyOid, critical: true)];
      await a.modify(
          DN(anaDn),
          [
            Modification.add('sn', ['Silva', 'Souza'])
          ],
          controls: permissive);
      await a.modify(
          DN(anaDn),
          [
            Modification.delete('description', ['none'])
          ],
          controls: permissive);
      expect(directory.getEntryRef(anaDn)!.getStrings('sn'), ['Silva', 'Souza']);
    });

    test('ManageDsaIT is accepted, other critical controls are not', () async {
      var found = await entries(a.search(DN(people), Filter.present('cn'), ['cn'],
          controls: [Control.raw(LdapServer.manageDsaItOid, critical: true)]));
      expect(found, hasLength(4));
      await expectLater(
          entries(a.search(DN(people), Filter.present('cn'), ['cn'],
              controls: [Control.raw('1.2.840.113556.1.4.417', critical: true)])),
          throwsA(isA<LdapResultUnavailableCriticalExtensionException>()));
    });

    test('time limit', () async {
      server.interceptors.add(SlowEntries());
      server.maxTimeLimit = 1;
      var r = await a.search(DN(people), Filter.present('objectClass'), ['cn']);
      await expectLater(r.stream.toList(), throwsA(isA<LdapResultTimeLimitExceededException>()));
    });
  });

  group('Active Directory emulator', () {
    test('StartTLS before unicodePwd, no Password Modify', () async {
      var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');
      var ana = ad.addUser('Ana', sAMAccountName: 'ana', password: 'Initial#2026');
      var adServer = ad.createServer(startTlsContext: serverCert.securityContext());
      await adServer.listen();
      try {
        var c =
            LdapConnection(host: '127.0.0.1', port: adServer.port!, badCertificateHandler: (X509Certificate c) => true);
        open.add(c);
        await c.open();
        var root = (await entries(
                c.search(DN(''), Filter.present('objectClass'), ['supportedExtension'], scope: SearchScope.BASE_LEVEL)))
            .single;
        expect(root.attributes['supportedExtension']!.values.map(text),
            unorderedEquals([LdapServer.whoAmIOid, LdapServer.startTlsOid]));
        await c.bind(dn: DN.raw(r'CORP\Administrator'), password: 'Adm1n!2026');
        expect(await c.whoAmI(), r'u:CORP\Administrator');
        var reset = [
          Modification.replace('unicodePwd', [AdPassword.encodeUnicodePwd('Reset#2026x')])
        ];
        await expectLater(c.modify(DN.raw(ana), reset), throwsA(isA<LdapResultUnwillingToPerformException>()));
        await expectLater(c.passwordModify(newPassword: 'x'), throwsA(isA<LdapResultProtocolErrorException>()));

        var t =
            LdapConnection(host: '127.0.0.1', port: adServer.port!, badCertificateHandler: (X509Certificate c) => true);
        open.add(t);
        await t.open();
        await t.startTls();
        await t.bind(dn: DN.raw('administrator@corp.example.com'), password: 'Adm1n!2026');
        await t.modify(DN.raw(ana), reset);
        await t.bind(dn: DN.raw('ana@corp.example.com'), password: 'Reset#2026x');
        expect(await t.whoAmI(), r'u:CORP\ana');
      } finally {
        await adServer.close();
      }
    });
  });
}

class _Spy extends LdapServerInterceptor {
  final void Function(LdapOperation op) seen;
  _Spy(this.seen);

  @override
  void processSearchRequest(SearchOperation op) => seen(op);
}
