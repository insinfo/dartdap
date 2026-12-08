/// Tests of the Active Directory emulator
/// (`package:dartdap_plus/active_directory.dart`): directory level rules and
/// end-to-end tests with the package client, over plain LDAP and LDAPS.
@Tags(['unit'])
library;

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/active_directory.dart';
import 'package:test/test.dart';

const domain = 'corp.example.com';
const base = 'DC=corp,DC=example,DC=com';
const users = 'CN=Users,$base';
const adminDn = 'CN=Administrator,$users';
const adminPassword = 'Adm1n!2026';
const anaPassword = 'Lab#Pass2026';

/// A controllable clock.
class TestClock {
  DateTime now = DateTime.utc(2026, 12, 7, 12);
  DateTime call() => now;
  void advance(Duration d) => now = now.add(d);
}

ActiveDirectoryEmulator newDomain({TestClock? clock, ActiveDirectoryPasswordPolicy? policy}) {
  var c = clock ?? TestClock();
  return ActiveDirectoryEmulator(
    domain: domain,
    administratorPassword: adminPassword,
    passwordPolicy: policy ?? const ActiveDirectoryPasswordPolicy(lockoutThreshold: 3),
    clock: c.call,
    random: Random(42),
  );
}

String? str(LdapEntry? e, String name) => e?.getString(name);

List<String> strings(SearchEntry e, String name) =>
    (e.attributes[name]?.values ?? const {}).map((v) => (v as ASN1OctetString).utf8StringValue).toList();

List<Uint8List> bytesOf(SearchEntry e, String name) => (e.attributes[name]?.values ?? const {})
    .map((v) => Uint8List.fromList((v as ASN1OctetString).valueBytes()))
    .toList();

Future<List<SearchEntry>> entries(Future<SearchResult> r) async => (await r).stream.toList();

Matcher adError(Type type, String code) => isA<LdapResultException>()
    .having((e) => e.runtimeType, 'type', type)
    .having((e) => e.result.diagnosticMessage, 'diagnosticMessage', startsWith(code));

Matcher bindError(String data) => isA<LdapResultInvalidCredentialsException>().having((e) => e.result.diagnosticMessage,
    'diagnosticMessage', '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data $data, v4563');

void main() {
  group('AD types', () {
    test('SID', () {
      var s = Sid.parse('S-1-5-21-1004336348-1177238915-682003330-512');
      expect(Sid.fromBytes(s.bytes), s);
      expect(s.rid, 512);
      expect(s.domain.toString(), 'S-1-5-21-1004336348-1177238915-682003330');
      expect(Sid.parse('S-1-5-32-544').bytes, [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]);
    });

    test('FILETIME', () {
      var t = DateTime.utc(2026, 1, 1);
      expect(FileTime.fromDateTime(DateTime.utc(1970)), 116444736000000000);
      expect(FileTime.toDateTime(FileTime.fromDateTime(t)), t);
      expect(FileTime.toDateTime(FileTime.never), isNull);
      expect(FileTime.fromDuration(const Duration(days: 42)), -36288000000000);
      expect(FileTime.toDuration(-18000000000), const Duration(minutes: 30));
    });

    test('GUID', () {
      var g = AdGuid.parse('{A9D1CA15-7688-11D1-ADED-00C04FD8D5CD}');
      expect(g.first, 0x15);
      expect(AdGuid.format(g), 'a9d1ca15-7688-11d1-aded-00c04fd8d5cd');
    });

    test('passwords', () {
      expect(AdPassword.decodeUnicodePwd(AdPassword.encodeUnicodePwd('Pässwörd1')), 'Pässwörd1');
      expect(AdPassword.decodeUnicodePwd([0x61, 0]), isNull);
      String hex(List<int> b) => b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();
      expect(hex(AdPassword.ntHash('password')), '8846f7eaee8fb117ad06bdd830b7586c');
    });

    test('flags', () {
      expect(SamAccountType.forGroup(GroupType.globalSecurity), SamAccountType.GROUP_OBJECT);
      expect(SamAccountType.forGroup(GroupType.builtinLocal), SamAccountType.ALIAS_OBJECT);
      expect(SamAccountType.forGroup(GroupType.globalDistribution), SamAccountType.NON_SECURITY_GROUP_OBJECT);
      expect(SamAccountType.forAccount(4096), SamAccountType.MACHINE_ACCOUNT);
      expect(SamAccountType.forAccount(512), SamAccountType.USER_OBJECT);
    });

    test('error messages', () {
      expect(AdErrors.attributeId('1.2.840.113556.1.4.90'), '9005a');
      expect(AdErrors.attributeId('1.2.840.113556.1.4.656'), '90290');
      expect(
          AdErrors.passwordRestriction().message,
          startsWith(
              '0000052D: AtrErr: DSID-03191083, #1:\n\t0: 0000052D: DSID-03191083, problem 1005 (CONSTRAINT_ATT_TYPE), data 0, Att 9005a (unicodePwd)'));
      expect(AdErrors.bind(BindData.accountLocked).resultCode, ResultCode.INVALID_CREDENTIALS);
    });
  });

  group('password policy', () {
    const p = ActiveDirectoryPasswordPolicy();
    test('length and complexity', () {
      expect(p.check('Ab1!'), isNotNull);
      expect(p.check('abcdefgh'), isNotNull);
      expect(p.check('abcdefg1'), isNotNull);
      expect(p.check('Abcdefg1'), isNull);
      expect(p.check('abcdef1!'), isNull);
      expect(p.check('ANA.silva1', samAccountName: 'ana.silva'), isNotNull);
      expect(p.check('Silva2026!', displayName: 'Ana Silva'), isNotNull);
      expect(p.check('Xy2026!abc', displayName: 'Ana Silva'), isNull);
      expect(const ActiveDirectoryPasswordPolicy.none().check(''), isNull);
    });

    test('round trip through the domain object', () {
      var p2 =
          const ActiveDirectoryPasswordPolicy(minLength: 10, lockoutThreshold: 5, maxAge: null, lockoutDuration: null);
      var e = LdapEntry('DC=x', p2.toDomainAttributes());
      var p3 = ActiveDirectoryPasswordPolicy.fromDomainEntry(e);
      expect(p3.minLength, 10);
      expect(p3.lockoutThreshold, 5);
      expect(p3.maxAge, isNull);
      expect(p3.lockoutDuration, isNull);
      expect(p3.minAge, const Duration(days: 1));
      expect(p3.historyLength, 24);
    });
  });

  group('directory', () {
    late ActiveDirectoryEmulator ad;
    late InMemoryDirectory d;
    setUp(() {
      ad = newDomain();
      d = ad.directory;
    });

    test('seeded domain', () {
      var root = d.getEntryRef(base)!;
      expect(root.hasObjectClass('domainDNS'), isTrue);
      expect(Sid.fromBytes(root.getBytes('objectSid')!), ad.domainSid);
      expect(str(root, 'instanceType'), '5');
      for (var dn in [
        users,
        'CN=Computers,$base',
        'CN=Builtin,$base',
        'OU=Domain Controllers,$base',
        'CN=System,$base',
        'CN=ForeignSecurityPrincipals,$base',
        'CN=LostAndFound,$base',
        'CN=DC01,OU=Domain Controllers,$base',
        'CN=Configuration,$base',
        'CN=Schema,CN=Configuration,$base',
        'CN=User,CN=Schema,CN=Configuration,$base',
      ]) {
        expect(d.entryExists(dn), isTrue, reason: dn);
      }
      Sid sidOf(String dn) => Sid.fromBytes(d.getEntryRef(dn)!.getBytes('objectSid')!);
      expect(sidOf('CN=Domain Admins,$users'), ad.domainSid.withRid(512));
      expect(sidOf('CN=Domain Users,$users'), ad.domainSid.withRid(513));
      expect(sidOf(adminDn), ad.domainSid.withRid(500));
      expect(sidOf('CN=Administrators,CN=Builtin,$base').toString(), 'S-1-5-32-544');
      var admin = d.getEntryRef(adminDn)!;
      expect(admin.getStrings('objectClass'), ['top', 'person', 'organizationalPerson', 'user']);
      expect(str(admin, 'objectCategory'), 'CN=Person,CN=Schema,CN=Configuration,$base');
      expect(str(admin, 'userAccountControl'), '66048');
      expect(admin.getBytes('objectGUID'), hasLength(16));
      expect(ad.checkPassword(admin, adminPassword), isTrue);
      expect(ad.isAdministrator(adminDn), isTrue);
      expect(ad.tokenGroups(adminDn).map((s) => s.rid), containsAll([512, 513, 518, 519, 520, 544, 545]));
    });

    test('generated attributes of a new user', () {
      var dn = ad.addUser('Ana Silva', sAMAccountName: 'ana.silva', password: anaPassword);
      var e = d.getEntryRef(dn)!;
      var sid = Sid.fromBytes(e.getBytes('objectSid')!);
      expect(sid.domain, ad.domainSid);
      expect(sid.rid, greaterThanOrEqualTo(1103));
      expect(str(e, 'userPrincipalName'), 'ana.silva@$domain');
      expect(str(e, 'userAccountControl'), '512');
      expect(str(e, 'sAMAccountType'), '${SamAccountType.USER_OBJECT}');
      expect(str(e, 'primaryGroupID'), '513');
      expect(str(e, 'accountExpires'), '${FileTime.never}');
      expect(str(e, 'whenCreated'), '20261207120000.0Z');
      expect(int.parse(str(e, 'pwdLastSet')!), ad.fileTimeNow());
      expect(int.parse(str(e, 'uSNChanged')!), int.parse(str(e, 'uSNCreated')!));
      expect(e.getBytes('unicodePwd'), AdPassword.ntHash(anaPassword));
      var usn = int.parse(str(e, 'uSNChanged')!);
      d.modify(dn, [
        Modification.replace('description', ['x'])
      ]);
      expect(int.parse(str(d.getEntryRef(dn), 'uSNChanged')!), greaterThan(usn));
      // a group without sAMAccountName gets a generated one
      var g = d.getEntryRef(ad.addGroup('G1', sAMAccountName: null))!;
      expect(str(g, 'sAMAccountName'), 'G1');
      d.add(LdapEntry('CN=G2,$users', {'objectClass': 'group'}));
      expect(str(d.getEntryRef('CN=G2,$users'), 'sAMAccountName'), startsWith(r'$'));
      expect(str(d.getEntryRef('CN=G2,$users'), 'groupType'), '${GroupType.globalSecurity}');
    });

    test('uniqueness and limits', () {
      ad.addUser('Ana', sAMAccountName: 'ana');
      expect(() => ad.addUser('Ana 2', sAMAccountName: 'ANA'),
          throwsA(isA<LdapServerException>().having((e) => e.message, 'message', startsWith('00000524'))));
      expect(() => ad.addUser('Ana 3', sAMAccountName: 'ana3', userPrincipalName: 'ana@$domain'),
          throwsA(isA<LdapServerException>().having((e) => e.message, 'message', startsWith('000021C8'))));
      expect(() => ad.addUser('Long', sAMAccountName: 'a' * 21),
          throwsA(isA<LdapServerException>().having((e) => e.message, 'message', startsWith('00000523'))));
      expect(() => ad.addUser('Bad', sAMAccountName: 'a/b'),
          throwsA(isA<LdapServerException>().having((e) => e.message, 'message', startsWith('00000523'))));
      expect(() => ad.addUser('x' * 65, sAMAccountName: 'x65'),
          throwsA(isA<LdapServerException>().having((e) => e.message, 'message', startsWith('00002082'))));
      expect(() => d.delete('CN=Domain Users,$users'), throwsA(isA<LdapServerException>()));
    });

    test('memberOf, tokenGroups and referential integrity', () {
      var ana = ad.addUser('Ana', password: anaPassword);
      var inner = ad.addGroup('Inner', members: [ana]);
      var outer = ad.addGroup('Outer', members: [inner]);
      var dist = ad.addGroup('Dist', members: [ana], groupType: GroupType.globalDistribution);
      expect(d.search(base, filter: Filter.equals('memberOf', inner), attributes: ['1.1']).map((e) => e.dn), [ana]);
      var sids = ad.tokenGroups(ana).map((s) => s.toString()).toSet();
      String sidOf(String dn) => Sid.fromBytes(d.getEntryRef(dn)!.getBytes('objectSid')!).toString();
      expect(sids, containsAll([sidOf(inner), sidOf(outer), ad.domainSid.withRid(513).toString(), 'S-1-5-32-545']));
      expect(sids, isNot(contains(sidOf(dist))));
      d.modifyDn(ana, 'CN=Ana Maria', deleteOldRdn: true);
      var renamed = 'CN=Ana Maria,$users';
      expect(d.getEntryRef(inner)!.getStrings('member'), [renamed]);
      d.delete(renamed);
      expect(d.getEntryRef(inner)!.getStrings('member'), isEmpty);
    });

    test('account control rules', () {
      var dn = ad.addUser('Bia', sAMAccountName: 'bia');
      expect(str(d.getEntryRef(dn), 'userAccountControl'), '514');
      // enabling an account without a password
      expect(
          () => d.modify(dn, [
                Modification.replace('userAccountControl', ['512'])
              ]),
          throwsA(isA<LdapServerException>().having((e) => e.message, 'message', startsWith('0000052D'))));
      // computed bits are ignored
      ad.setPassword(dn, 'Bia#2026x');
      d.modify(dn, [
        Modification.replace('userAccountControl', ['${512 | UserAccountControl.LOCKOUT}'])
      ]);
      expect(str(d.getEntryRef(dn), 'userAccountControl'), '512');
      var pc = d.getEntryRef(ad.addComputer('ws01'))!;
      expect(str(pc, 'sAMAccountName'), r'WS01$');
      expect(str(pc, 'primaryGroupID'), '515');
      expect(str(pc, 'sAMAccountType'), '${SamAccountType.MACHINE_ACCOUNT}');
      expect(str(pc, 'objectCategory'), 'CN=Computer,CN=Schema,CN=Configuration,$base');
    });

    test('virtual attributes', () {
      var dn = ad.addUser('Ana', password: anaPassword);
      var e = d.search(dn, scope: SearchScope.BASE_LEVEL, attributes: [
        '*',
        'canonicalName',
        'createTimeStamp',
        'msDS-User-Account-Control-Computed',
        'msDS-PrincipalName',
        'msDS-UserPasswordExpiryTimeComputed',
      ]).single;
      expect(e.getString('distinguishedName'), dn);
      expect(e.getString('name'), 'Ana');
      expect(e.getString('canonicalName'), '$domain/Users/Ana');
      expect(e.getString('createTimeStamp'), '20261207120000.0Z');
      expect(e.getString('msDS-User-Account-Control-Computed'), '0');
      expect(e.getString('msDS-PrincipalName'), 'CORP\\ana');
      expect(int.parse(e.getString('msDS-UserPasswordExpiryTimeComputed')!),
          ad.fileTimeNow() + const Duration(days: 42).inMicroseconds * 10);
      var g =
          d.search('CN=Domain Users,$users', scope: SearchScope.BASE_LEVEL, attributes: ['primaryGroupToken']).single;
      expect(g.getString('primaryGroupToken'), '513');
    });

    test('extended DN forms', () {
      var dn = ad.addUser('Ana', password: anaPassword);
      var e = d.getEntryRef(dn)!;
      expect(ad.resolveDn('<GUID=${AdGuid.format(e.getBytes('objectGUID')!)}>'), dn);
      expect(ad.resolveDn('<SID=${Sid.fromBytes(e.getBytes('objectSid')!)}>'), dn);
      expect(ad.resolveDn('<WKGUID=a9d1ca15768811d1aded00c04fd8d5cd,$base>'), users);
      expect(ad.findAccount('ana@$domain')!.dn, dn);
      expect(ad.findAccount('CORP\\ana')!.dn, dn);
      expect(ad.findAccount('corp.example.com\\ana')!.dn, dn);
      expect(ad.findAccount('OTHER\\ana'), isNull);
      expect(ad.findAccount(dn)!.dn, dn);
    });

    test('LDIF import goes through the plugin', () {
      ad.importLdif('''
dn: OU=Sales,$base
objectClass: organizationalUnit
ou: Sales

dn: CN=Caio,OU=Sales,$base
objectClass: user
sAMAccountName: caio
''');
      var e = d.getEntryRef('CN=Caio,OU=Sales,$base')!;
      expect(e.getBytes('objectSid'), isNotNull);
      expect(e.getBytes('objectGUID'), hasLength(16));
      expect(str(e, 'userAccountControl'), '546');
    });
  });

  group('over the wire', () {
    late TestClock clock;
    late ActiveDirectoryEmulator ad;
    late LdapServer server;
    late SelfSignedCertificate cert;
    late String ana;
    late String bia;
    final open = <LdapConnection>[];

    setUpAll(() => cert = SelfSignedCertificate.generate(commonName: 'dc01.$domain'));

    setUp(() async {
      clock = TestClock();
      ad = newDomain(clock: clock);
      ana = ad.addUser('Ana Silva',
          sAMAccountName: 'ana',
          password: anaPassword,
          attributes: {'displayName': 'Ana Silva', 'givenName': 'Ana', 'sn': 'Silva'});
      bia = ad.addUser('Bia Souza', sAMAccountName: 'bia', password: 'Bia#Pass2026');
      server = ad.createServer();
      await server.listen();
      await server.listenSecure(cert.securityContext());
    });

    tearDown(() async {
      for (var c in open) {
        await c.close();
      }
      open.clear();
      await server.close();
    });

    Future<LdapConnection> connect({bool ssl = false, DN? dn, String? password}) async {
      var c = LdapConnection(
          host: '127.0.0.1',
          port: ssl ? server.securePort! : server.port!,
          ssl: ssl,
          badCertificateHandler: (X509Certificate c) => true);
      open.add(c);
      await c.open();
      if (dn != null) await c.bind(dn: dn, password: password);
      return c;
    }

    Future<LdapConnection> admin({bool ssl = false}) => connect(ssl: ssl, dn: DN(adminDn), password: adminPassword);

    Future<SearchEntry> read(LdapConnection c, String dn, List<String> attrs) async =>
        (await entries(c.search(DN.raw(dn), Filter.present('objectClass'), attrs, scope: SearchScope.BASE_LEVEL)))
            .single;

    Future<List<String>> dns(LdapConnection c, Filter f) async =>
        (await entries(c.search(DN(base), f, ['1.1']))).map((e) => e.dn.toString()).toList();

    test('root DSE and anonymous access', () async {
      var c = await connect();
      var root = await read(c, '', ['*']);
      expect(strings(root, 'defaultNamingContext'), [base]);
      expect(strings(root, 'configurationNamingContext'), ['CN=Configuration,$base']);
      expect(strings(root, 'schemaNamingContext'), ['CN=Schema,CN=Configuration,$base']);
      expect(strings(root, 'dnsHostName'), ['dc01.$domain']);
      expect(strings(root, 'domainFunctionality'), ['7']);
      expect(strings(root, 'supportedControl'), containsAll([PolicyHintsControl.OID, SimplePagedResultsControl.OID]));
      expect(strings(root, 'supportedLDAPPolicies'), contains('MaxPageSize'));
      expect(strings(root, 'currentTime'), ['20261207120000.0Z']);
      expect(strings(root, 'subschemaSubentry'), ['CN=Aggregate,CN=Schema,CN=Configuration,$base']);
      await expectLater(entries(c.search(DN(base), Filter.present('objectClass'), ['1.1'])),
          throwsA(adError(LdapResultOperationsErrorException, '000004DC')));
      // an empty password is an anonymous bind
      await c.bind(dn: DN(adminDn), password: '');
      await expectLater(entries(c.search(DN(base), Filter.present('objectClass'), ['1.1'])),
          throwsA(adError(LdapResultOperationsErrorException, '000004DC')));
    });

    for (var ssl in [false, true]) {
      test('bind by DN, UPN and down-level name (ssl=$ssl)', () async {
        for (var name in [
          ana,
          'ana@$domain',
          r'CORP\ana',
          r'corp\ana',
          '$domain\\ana',
          '<SID=${ad.findAccount('ana')!.getBytes('objectSid')!.let(Sid.fromBytes)}>'
        ]) {
          var c = await connect(ssl: ssl, dn: DN.raw(name), password: anaPassword);
          var me = await read(c, ana, ['logonCount', 'lastLogon']);
          expect(int.parse(strings(me, 'logonCount').single), greaterThan(0), reason: name);
        }
        var e = ad.directory.getEntryRef(ana)!;
        expect(str(e, 'lastLogon'), '${ad.fileTimeNow()}');
      });

      test('bind errors (ssl=$ssl)', () async {
        var c = await connect(ssl: ssl);
        Future<void> fails(String name, String password, String data) =>
            expectLater(c.bind(dn: DN.raw(name), password: password), throwsA(bindError(data)), reason: '$name $data');
        await fails(ana, 'wrong', '52e');
        await fails('nobody@$domain', 'x', '52e');
        await fails(r'OTHER\ana', anaPassword, '52e');
        await fails('Guest', 'x', '52e');
        ad.directory.modify(bia, [
          Modification.replace('userAccountControl', ['514'])
        ]);
        await fails(bia, 'Bia#Pass2026', '533');
        ad.directory.modify(bia, [
          Modification.replace('userAccountControl', ['512']),
          Modification.replace(
              'accountExpires', ['${FileTime.fromDateTime(clock.now.subtract(const Duration(days: 1)))}']),
        ]);
        await fails(bia, 'Bia#Pass2026', '701');
        ad.directory.modify(bia, [
          Modification.replace('accountExpires', ['0']),
          Modification.replace('logonHours', [Uint8List(21)]),
        ]);
        await fails(bia, 'Bia#Pass2026', '530');
        ad.directory.modify(bia, [
          Modification.delete('logonHours', []),
          Modification.replace('userWorkstations', ['WS01,WS02']),
        ]);
        await fails(bia, 'Bia#Pass2026', '531');
        ad.workstationName = 'ws02';
        await c.bind(dn: DN(bia), password: 'Bia#Pass2026');
        ad.directory.modify(bia, [
          Modification.replace('pwdLastSet', ['0'])
        ]);
        await fails(bia, 'Bia#Pass2026', '773');
        ad.directory.modify(bia, [
          Modification.replace('pwdLastSet', ['-1'])
        ]);
        clock.advance(const Duration(days: 43));
        await fails(bia, 'Bia#Pass2026', '532');
        ad.unknownUserBindData = BindData.userNotFound;
        await fails('nobody', 'x', '525');
      });
    }

    test('lockout', () async {
      var c = await connect();
      for (var i = 0; i < 3; i++) {
        await expectLater(c.bind(dn: DN(ana), password: 'bad$i'), throwsA(bindError('52e')));
      }
      expect(str(ad.directory.getEntryRef(ana), 'badPwdCount'), '3');
      await expectLater(c.bind(dn: DN(ana), password: anaPassword), throwsA(bindError('775')));
      var a = await admin();
      var e = await read(a, ana, ['lockoutTime', 'msDS-User-Account-Control-Computed', 'badPwdCount']);
      expect(
          int.parse(strings(e, 'msDS-User-Account-Control-Computed').single) & UserAccountControl.LOCKOUT, isNonZero);
      // the lockout ends by itself
      clock.advance(const Duration(minutes: 31));
      await c.bind(dn: DN(ana), password: anaPassword);
      expect(str(ad.directory.getEntryRef(ana), 'badPwdCount'), '0');
      // or an administrator unlocks the account
      for (var i = 0; i < 3; i++) {
        await expectLater(c.bind(dn: DN(ana), password: 'bad$i'), throwsA(bindError(i < 3 ? '52e' : '775')));
      }
      await expectLater(c.bind(dn: DN(ana), password: anaPassword), throwsA(bindError('775')));
      await a.modify(DN(ana), [
        Modification.replace('lockoutTime', ['0'])
      ]);
      await c.bind(dn: DN(ana), password: anaPassword);
      await expectLater(
          a.modify(DN(ana), [
            Modification.replace('lockoutTime', ['1'])
          ]),
          throwsA(isA<LdapResultUnwillingToPerformException>()));
    });

    test('unicodePwd needs TLS', () async {
      var a = await admin();
      await expectLater(
          a.modify(DN(ana), [
            Modification.replace('unicodePwd', [AdPassword.encodeUnicodePwd('New#Pass2026')])
          ]),
          throwsA(adError(LdapResultUnwillingToPerformException, '0000001F')));
      await expectLater(
          a.add(DN('CN=Caio,$users'), {
            'objectClass': 'user',
            'sAMAccountName': 'caio',
            'unicodePwd': AdPassword.encodeUnicodePwd('Wq#Lab2026x'),
          }),
          throwsA(adError(LdapResultUnwillingToPerformException, '0000001F')));
    });

    test('administrative reset, user change, policy and history (TLS)', () async {
      var a = await admin(ssl: true);
      List<int> pwd(String p) => AdPassword.encodeUnicodePwd(p);
      // reset: no old password, no history, no minimum age
      await a.modify(DN(ana), [
        Modification.replace('unicodePwd', [pwd('Reset#2026a')])
      ]);
      await connect(dn: DN(ana), password: 'Reset#2026a');
      await expectLater(c0(a, ana, 'short'), throwsA(adError(LdapResultConstraintViolationException, '0000052D')));
      await expectLater(
          c0(a, ana, 'alllowercase'), throwsA(adError(LdapResultConstraintViolationException, '0000052D')));
      await expectLater(
          c0(a, ana, 'Silva#2026x'), throwsA(adError(LdapResultConstraintViolationException, '0000052D')));
      // a reset may reuse a password, unless the policy hints control asks for the history check
      await a.modify(DN(ana), [
        Modification.replace('unicodePwd', [pwd(anaPassword)])
      ]);
      await expectLater(
          a.modify(DN(ana), [
            Modification.replace('unicodePwd', [pwd('Reset#2026a')])
          ], controls: [
            PolicyHintsControl()
          ]),
          throwsA(adError(LdapResultConstraintViolationException, '0000052D')));
      await expectLater(
          a.modify(DN(ana), [
            Modification.replace('unicodePwd', [pwd('Reset#2026a')])
          ], controls: [
            PolicyHintsControl.deprecated()
          ]),
          throwsA(adError(LdapResultConstraintViolationException, '0000052D')));
      // a user cannot reset
      var u = await connect(ssl: true, dn: DN(ana), password: anaPassword);
      await expectLater(
          u.modify(DN(ana), [
            Modification.replace('unicodePwd', [pwd('Other#2026a')])
          ]),
          throwsA(adError(LdapResultInsufficientAccessRightsException, '00000005')));
      Future<LdapResult> change(String old, String now) => u.modify(DN(ana), [
            Modification.delete('unicodePwd', [pwd(old)]),
            Modification.add('unicodePwd', [pwd(now)]),
          ]);
      // minimum age (the reset just happened)
      await expectLater(
          change(anaPassword, 'Change#2026a'), throwsA(adError(LdapResultConstraintViolationException, '0000052D')));
      clock.advance(const Duration(days: 2));
      await expectLater(
          change('wrong', 'Change#2026a'), throwsA(adError(LdapResultConstraintViolationException, '00000056')));
      await expectLater(
          change(anaPassword, 'Reset#2026a'), throwsA(adError(LdapResultConstraintViolationException, '0000052D')));
      await change(anaPassword, 'Change#2026a');
      await connect(dn: DN(ana), password: 'Change#2026a');
      await expectLater(connect(dn: DN(ana), password: anaPassword), throwsA(bindError('52e')));
      var e = ad.directory.getEntryRef(ana)!;
      expect(int.parse(str(e, 'pwdLastSet')!), ad.fileTimeNow());
      expect(e.getBytes('ntPwdHistory')!.length, 16 * 4);
      // must change at next logon, then the user changes it (no bind possible, the change works)
      await a.modify(DN(ana), [
        Modification.replace('pwdLastSet', ['0'])
      ]);
      await expectLater(connect(dn: DN(ana), password: 'Change#2026a'), throwsA(bindError('773')));
      await a.modify(DN(ana), [
        Modification.replace('pwdLastSet', ['-1'])
      ]);
      await connect(dn: DN(ana), password: 'Change#2026a');
      await expectLater(
          a.modify(DN(ana), [
            Modification.replace('pwdLastSet', ['12345'])
          ]),
          throwsA(isA<LdapResultUnwillingToPerformException>()));
      // new account with a password
      await a.add(DN('CN=Caio,$users'), {
        'objectClass': 'user',
        'sAMAccountName': 'caio',
        'unicodePwd': pwd('Wq#Lab2026x'),
        'userAccountControl': '512',
      });
      await connect(dn: DN.raw('caio@$domain'), password: 'Wq#Lab2026x');
      await expectLater(
          a.add(DN('CN=Davi,$users'), {'objectClass': 'user', 'sAMAccountName': 'davi', 'unicodePwd': pwd('davi')}),
          throwsA(adError(LdapResultConstraintViolationException, '0000052D')));
    });

    test('the password policy lives in the domain object', () async {
      var a = await admin(ssl: true);
      await a.modify(DN(base), [
        Modification.replace('minPwdLength', ['3']),
        Modification.replace('pwdProperties', ['0']),
        Modification.replace('lockoutThreshold', ['1']),
      ]);
      expect(ad.passwordPolicy.minLength, 3);
      expect(ad.passwordPolicy.complexity, isFalse);
      await c0(a, ana, 'abc');
      await expectLater(connect(dn: DN(ana), password: 'x'), throwsA(bindError('52e')));
      await expectLater(connect(dn: DN(ana), password: 'abc'), throwsA(bindError('775')));
    });

    test('secrets are never returned', () async {
      var a = await admin(ssl: true);
      var e = await read(a, ana, ['*', 'unicodePwd', 'ntPwdHistory', 'supplementalCredentials']);
      expect(e.attributes.keys.map((k) => k.toLowerCase()), isNot(contains('unicodepwd')));
      expect(e.attributes.keys.map((k) => k.toLowerCase()), isNot(contains('ntpwdhistory')));
      expect(strings(e, 'sAMAccountName'), ['ana']);
      expect(strings(e, 'distinguishedName'), [ana]);
      await expectLater(
          a.compare(DN(ana), 'unicodePwd', anaPassword), throwsA(isA<LdapResultInsufficientAccessRightsException>()));
      expect(await dns(a, Filter.present('unicodePwd')), isNotEmpty); // filters may test presence, as in AD
    });

    test('access control', () async {
      var u = await connect(dn: DN(ana), password: anaPassword);
      await expectLater(
          u.modify(DN(bia), [
            Modification.replace('description', ['x'])
          ]),
          throwsA(adError(LdapResultInsufficientAccessRightsException, '00000005')));
      await expectLater(
          u.modify(DN(ana), [
            Modification.replace('description', ['x'])
          ]),
          throwsA(adError(LdapResultInsufficientAccessRightsException, '00000005')));
      await u.modify(DN(ana), [
        Modification.replace('telephoneNumber', ['+55 22 1234'])
      ]);
      await expectLater(u.add(DN('CN=X,$users'), {'objectClass': 'group', 'sAMAccountName': 'x'}),
          throwsA(adError(LdapResultInsufficientAccessRightsException, '00000005')));
      await expectLater(u.delete(DN(bia)), throwsA(adError(LdapResultInsufficientAccessRightsException, '00000005')));
      // members of Domain Admins are administrators
      var a = await admin();
      await a.modify(DN('CN=Domain Admins,$users'), [
        Modification.add('member', [ana])
      ]);
      await u.modify(DN(bia), [
        Modification.replace('description', ['x'])
      ]);
    });

    test('Active Directory filters', () async {
      var a = await admin();
      ad.addComputer('WS01');
      var people =
          await dns(a, Filter.and([Filter.equals('objectCategory', 'person'), Filter.equals('objectClass', 'user')]));
      expect(people, containsAll([ana, bia, adminDn]));
      expect(people, isNot(contains('CN=WS01,CN=Computers,$base')));
      expect(await dns(a, Filter.equals('objectCategory', 'computer')),
          containsAll(['CN=WS01,CN=Computers,$base', 'CN=DC01,OU=Domain Controllers,$base']));
      expect(await dns(a, Filter.equals('objectSid', '${ad.domainSid.withRid(512)}')), ['CN=Domain Admins,$users']);
      expect(await dns(a, Filter.equals('anr', 'Ana S')), [ana]);
      expect(await dns(a, Filter.equals('anr', 'bia')), [bia]);
      expect(await dns(a, Filter.equals('memberOf', 'CN=Domain Admins,$users')), [adminDn]);
      expect(await dns(a, Filter.equals('sAMAccountType', '${SamAccountType.MACHINE_ACCOUNT}')), hasLength(2));
      // matching rule in chain: users of a group, directly or nested
      var e = await read(a, '<SID=${ad.domainSid.withRid(512)}>', ['cn', 'objectGUID']);
      expect(strings(e, 'cn'), ['Domain Admins']);
      var guid = AdGuid.format(bytesOf(e, 'objectGUID').single);
      expect(strings(await read(a, '<GUID=$guid>', ['cn']), 'cn'), ['Domain Admins']);
      expect(strings(await read(a, '<WKGUID=a9d1ca15768811d1aded00c04fd8d5cd,$base>', ['cn']), 'cn'), ['Users']);
    });

    test('tokenGroups (base scope only)', () async {
      var a = await admin();
      var g = ad.addGroup('Inner', members: [ana]);
      ad.addGroup('Outer', members: [g]);
      var e = await read(a, ana, ['tokenGroups']);
      var sids = bytesOf(e, 'tokenGroups').map((b) => Sid.fromBytes(b).toString()).toList();
      expect(sids, contains(ad.domainSid.withRid(513).toString()));
      expect(sids, contains('S-1-5-32-545'));
      expect(sids, hasLength(4));
      var sub = await entries(a.search(DN(users), Filter.equals('sAMAccountName', 'ana'), ['tokenGroups']));
      expect(sub.single.attributes.containsKey('tokenGroups'), isFalse);
    });

    test('memberOf, membership errors and referential integrity', () async {
      var a = await admin();
      var g = DN('CN=Staff,$users');
      await a.add(g, {
        'objectClass': 'group',
        'sAMAccountName': 'staff',
        'member': [ana]
      });
      expect(strings(await read(a, ana, ['memberOf']), 'memberOf'), ['CN=Staff,$users']);
      await expectLater(
          a.modify(g, [
            Modification.add('member', [ana])
          ]),
          throwsA(adError(LdapResultEntryAlreadyExistsException, '00000562')));
      await expectLater(
          a.modify(g, [
            Modification.delete('member', [bia])
          ]),
          throwsA(adError(LdapResultUnwillingToPerformException, '00000561')));
      await expectLater(
          a.modify(g, [
            Modification.add('member', ['CN=Nobody,$users'])
          ]),
          throwsA(adError(LdapResultNoSuchObjectException, '0000208D')));
      await expectLater(
          a.modify(DN('CN=Nobody,$users'), [
            Modification.replace('description', ['x'])
          ]),
          throwsA(isA<LdapResultNoSuchObjectException>()
              .having((e) => e.result.diagnosticMessage, 'message', startsWith('0000208D'))
              .having((e) => e.result.matchedDN, 'matched', users)));
      await expectLater(
          a.modify(DN(ana), [
            Modification.replace('memberOf', ['CN=Staff,$users'])
          ]),
          throwsA(isA<LdapResultException>()));
      // primaryGroupID needs the membership
      await expectLater(
          a.modify(DN(ana), [
            Modification.replace('primaryGroupID', ['512'])
          ]),
          throwsA(isA<LdapResultUnwillingToPerformException>()));
      await a.modifyDN(DN(ana), DN('CN=Ana Maria'));
      var renamed = 'CN=Ana Maria,$users';
      expect(strings(await read(a, 'CN=Staff,$users', ['member']), 'member'), [renamed]);
      await a.delete(DN(renamed));
      expect(strings(await read(a, 'CN=Staff,$users', ['member']), 'member'), isEmpty);
      await expectLater(a.delete(DN('CN=Domain Users,$users')), throwsA(isA<LdapResultUnwillingToPerformException>()));
      await expectLater(a.delete(DN(users)), throwsA(isA<LdapResultException>()));
    });

    test('uniqueness and schema errors in the AD format', () async {
      var a = await admin();
      await expectLater(a.add(DN('CN=Ana 2,$users'), {'objectClass': 'user', 'sAMAccountName': 'ana'}),
          throwsA(adError(LdapResultEntryAlreadyExistsException, '00000524')));
      await expectLater(
          a.add(DN('CN=Ana 3,$users'),
              {'objectClass': 'user', 'sAMAccountName': 'ana3', 'userPrincipalName': 'ana@$domain'}),
          throwsA(adError(LdapResultConstraintViolationException, '000021C8')));
      await expectLater(a.add(DN(ana), {'objectClass': 'user', 'sAMAccountName': 'ana4'}),
          throwsA(adError(LdapResultEntryAlreadyExistsException, '00002071')));
      await expectLater(a.add(DN('CN=X,$users'), {'objectClass': 'user', 'colour': 'red'}),
          throwsA(adError(LdapResultUndefinedAttributeTypeException, '00000057')));
      await expectLater(a.add(DN('CN=X,$users'), {'objectClass': 'user', 'sAMAccountName': 'a/b'}),
          throwsA(adError(LdapResultConstraintViolationException, '00000523')));
      await expectLater(a.add(DN('CN=X,$users'), {'objectClass': 'user', 'objectGUID': AdGuid.random()}),
          throwsA(isA<LdapResultConstraintViolationException>()));
      await expectLater(entries(a.search(DN('OU=Nowhere,$base'), Filter.present('objectClass'), ['1.1'])),
          throwsA(adError(LdapResultNoSuchObjectException, '0000208D')));
    });

    test('range retrieval and MaxPageSize', () async {
      var members = [for (var i = 0; i < 1600; i++) ad.addUser('User $i', sAMAccountName: 'u$i')];
      ad.addGroup('Big', members: members);
      var a = await admin();
      var e = await read(a, 'CN=Big,$users', ['member']);
      expect(e.attributes.keys, contains('member;range=0-1499'));
      expect(e.attributes['member;range=0-1499']!.values, hasLength(1500));
      e = await read(a, 'CN=Big,$users', ['member;range=1500-*']);
      expect(e.attributes['member;range=1500-*']!.values, hasLength(100));
      e = await read(a, 'CN=Big,$users', ['member;range=10-19']);
      expect(e.attributes['member;range=10-19']!.values, hasLength(10));
      var r = await a.search(DN(base), Filter.equals('objectClass', 'user'), ['1.1']);
      expect(await r.stream.length, 1000);
      expect((await r.getLdapResult()).resultCode, ResultCode.SIZE_LIMIT_EXCEEDED);
      var total = 0;
      List<int> cookie = [];
      do {
        var page = await a.search(DN(base), Filter.equals('objectClass', 'user'), ['1.1'],
            controls: [SimplePagedResultsControl(size: 5000, cookie: cookie)]);
        var n = await page.stream.length;
        expect(n, lessThanOrEqualTo(1000));
        total += n;
        cookie = page.controls.whereType<SimplePagedResultsControl>().single.cookie;
      } while (cookie.isNotEmpty);
      expect(total, 1600 + 6); // + Administrator, Guest, krbtgt, DC01, Ana, Bia
    });
  });
}

extension _Let<T> on T {
  R let<R>(R Function(T) f) => f(this);
}

Future<LdapResult> c0(LdapConnection a, String dn, String password) => a.modify(DN(dn), [
      Modification.replace('unicodePwd', [AdPassword.encodeUnicodePwd(password)])
    ]);
