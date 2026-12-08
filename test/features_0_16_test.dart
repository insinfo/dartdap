/// Tests of the 0.16.0 additions: the file backend, attribute indexes,
/// server connection limits / graceful shutdown / events, the generic
/// access control interceptor, NTLM binds, the AD tombstones / recycle
/// bin, PSOs, security descriptors (binary and SDDL) and the ldifde
/// importer.
@Tags(['unit'])
library;

import 'dart:io';

import 'package:dartdap_plus/active_directory.dart';
import 'package:test/test.dart';

const base = 'dc=example,dc=com';
const people = 'ou=people,$base';

Future<List<SearchEntry>> entries(Future<SearchResult> r) async => (await r).stream.toList();

InMemoryDirectory seeded({DirectoryBackend? backend}) {
  var d = InMemoryDirectory(baseDns: [base], backend: backend);
  d.add(LdapEntry(base, {'objectClass': ['top', 'domain'], 'dc': 'example'}));
  d.add(LdapEntry(people, {'objectClass': 'organizationalUnit', 'ou': 'people'}));
  for (var i = 0; i < 20; i++) {
    d.add(LdapEntry('uid=user$i,$people', {
      'objectClass': ['top', 'inetOrgPerson'],
      'uid': 'user$i',
      'cn': 'User $i',
      'sn': 'Last$i',
      'mail': 'user$i@example.com',
    }));
  }
  return d;
}

void main() {
  group('file backend', () {
    late Directory dir;
    setUp(() => dir = Directory.systemTemp.createTempSync('dartdap_backend'));
    tearDown(() {
      if (dir.existsSync()) dir.deleteSync(recursive: true);
    });

    test('persists and recovers entries', () {
      var backend = FileDirectoryBackend(dir.path);
      var d = seeded(backend: backend);
      d.modify('uid=user1,$people', [Modification.replace('cn', ['Changed'])]);
      d.delete('uid=user2,$people');
      expect(d.entryCount, 21);
      d.close();

      var reopened = InMemoryDirectory(baseDns: [base], backend: FileDirectoryBackend(dir.path));
      expect(reopened.entryCount, 21);
      expect(reopened.getEntry('uid=user1,$people')!.getString('cn'), 'Changed');
      expect(reopened.entryExists('uid=user2,$people'), isFalse);
      reopened.close();
    });

    test('compaction keeps the data and resets the journal', () {
      var backend = FileDirectoryBackend(dir.path);
      var d = seeded(backend: backend);
      expect(backend.journalRecords, greaterThan(0));
      d.compact();
      expect(backend.journalRecords, 0);
      expect(backend.generation, 1);
      d.close();
      var reopened = InMemoryDirectory(baseDns: [base], backend: FileDirectoryBackend(dir.path));
      expect(reopened.entryCount, 22);
      reopened.close();
    });

    test('rolls back a failed operation', () {
      var backend = FileDirectoryBackend(dir.path);
      var d = seeded(backend: backend);
      // a duplicate add fails; the directory is unchanged
      expect(() => d.add(LdapEntry('uid=user1,$people', {'objectClass': 'inetOrgPerson', 'uid': 'user1', 'sn': 'x'})),
          throwsA(isA<LdapServerException>()));
      expect(d.getEntry('uid=user1,$people')!.getString('sn'), 'Last1');
      d.close();
    });

    test('an exclusive lock prevents two openings', () {
      var backend = FileDirectoryBackend(dir.path);
      seeded(backend: backend);
      expect(() => InMemoryDirectory(baseDns: [base], backend: FileDirectoryBackend(dir.path)), throwsStateError);
      backend.close();
    });

    test('a torn journal record is discarded', () {
      var backend = FileDirectoryBackend(dir.path);
      var d = seeded(backend: backend);
      d.close();
      var journal = File('${dir.path}${Platform.pathSeparator}journal.0.log');
      journal.writeAsBytesSync([...journal.readAsBytesSync(), ...'deadbeef {bad'.codeUnits], mode: FileMode.append);
      var reopened = FileDirectoryBackend(dir.path);
      var loaded = InMemoryDirectory(baseDns: [base], backend: reopened);
      expect(reopened.discardedRecords, 1);
      expect(loaded.entryCount, 22);
      reopened.close();
    });
  });

  group('indexes', () {
    test('equality and substring searches use indexes', () {
      var d = seeded();
      d.addIndex('uid');
      d.addIndex('cn', substring: true);
      expect(d.indexedAttributes, containsAll(['uid', 'cn']));
      var byUid = d.search(base, filter: '(uid=user7)');
      expect(byUid.map((e) => e.dn), ['uid=user7,$people']);
      var bySub = d.search(base, filter: '(cn=*User 1*)');
      expect(bySub.length, 11); // User 1, User 10..19
      // AND of an indexed and a scanned term
      var both = d.search(base, filter: '(&(uid=user3)(sn=Last3))');
      expect(both.map((e) => e.dn), ['uid=user3,$people']);
    });

    test('an index stays correct across writes', () {
      var d = seeded();
      d.addIndex('mail');
      d.modify('uid=user5,$people', [Modification.replace('mail', ['new@example.com'])]);
      expect(d.search(base, filter: '(mail=new@example.com)').map((e) => e.dn), ['uid=user5,$people']);
      expect(d.search(base, filter: '(mail=user5@example.com)'), isEmpty);
      d.delete('uid=user5,$people');
      expect(d.search(base, filter: '(mail=new@example.com)'), isEmpty);
    });

    test('indexed and unindexed searches agree', () {
      var plain = seeded();
      var indexed = seeded();
      indexed.addIndex('cn', substring: true);
      for (var f in ['(cn=*ser*)', '(cn=User 2)', '(cn=*4)', '(&(sn=Last9)(cn=*9))']) {
        expect(indexed.search(base, filter: f).map((e) => e.dn).toSet(),
            plain.search(base, filter: f).map((e) => e.dn).toSet(),
            reason: f);
      }
    });
  });

  group('server limits and shutdown', () {
    late InMemoryDirectory directory;
    late LdapServer server;
    final open = <LdapConnection>[];
    setUp(() {
      directory = seeded();
    });
    tearDown(() async {
      for (var c in open) {
        await c.close();
      }
      open.clear();
    });

    Future<LdapConnection> connect(int port) async {
      var c = LdapConnection(host: 'localhost', port: port);
      open.add(c);
      await c.open();
      return c;
    }

    test('refuses connections past the limit', () async {
      server = LdapServer(directory, maxConnections: 2);
      var port = await server.listen();
      var c1 = await connect(port);
      await c1.bind();
      var c2 = await connect(port);
      await c2.bind();
      var c3 = await connect(port);
      await expectLater(c3.bind(), throwsA(isA<LdapException>()));
      expect(server.metrics.connectionsRejected, greaterThanOrEqualTo(1));
      await server.close();
    });

    test('emits events and counts metrics', () async {
      server = LdapServer(directory);
      var events = <LdapServerEvent>[];
      server.events.listen(events.add);
      var port = await server.listen();
      var c = await connect(port);
      await c.bind();
      await entries(c.search(DN(base), Filter.equals('uid', 'user1'), ['cn']));
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(events.any((e) => e.type == LdapServerEventType.connectionOpened), isTrue);
      expect(events.any((e) => e.type == LdapServerEventType.operation && e.operation == LdapOperationType.search), isTrue);
      expect(server.metrics.operations[LdapOperationType.bind], greaterThanOrEqualTo(1));
      expect(server.metrics.entriesReturned, greaterThanOrEqualTo(1));
      // no event carries a password
      expect(events.every((e) => !e.toString().toLowerCase().contains('secret')), isTrue);
      await server.close();
    });

    test('graceful shutdown stops listeners and drains', () async {
      server = LdapServer(directory);
      var port = await server.listen();
      var c = await connect(port);
      await c.bind();
      await server.shutdown();
      expect(server.listeners, isEmpty);
      await expectLater(LdapConnection(host: 'localhost', port: port).open(), throwsA(isA<Object>()));
    });
  });

  group('access control', () {
    late InMemoryDirectory directory;
    late LdapServer server;
    LdapConnection? conn;
    setUp(() async {
      directory = seeded();
      directory.add(LdapEntry('cn=admins,$base', {
        'objectClass': 'groupOfNames',
        'cn': 'admins',
        'member': ['uid=user0,$people'],
      }));
      // a password the ACL must hide
      directory.modify('uid=user1,$people', [Modification.replace('userPassword', ['top-secret'])]);
      server = LdapServer(directory, additionalBindCredentials: {'cn=root,$base': 'root'});
      server.interceptors.add(AccessControl([
        AccessRule(
            base: base,
            effect: AccessEffect.deny,
            rights: {AccessRight.read, AccessRight.search, AccessRight.compare},
            subjects: [AccessSubject.anyone],
            attributes: ['userPassword']),
        AccessRule(base: base, rights: {AccessRight.write}, subjects: [AccessSubject.self]),
        AccessRule(
            base: people,
            rights: {AccessRight.read, AccessRight.search, AccessRight.compare},
            subjects: [AccessSubject.authenticated]),
        AccessRule(base: base, rights: AccessRight.values.toSet(), subjects: [AccessSubject.group('cn=admins,$base')]),
      ]));
      await server.listen();
    });
    tearDown(() async {
      await conn?.close();
      await server.close();
    });

    Future<LdapConnection> bound(String dn, String password) async {
      var c = conn = LdapConnection(host: 'localhost', port: server.port!);
      await c.open();
      await c.bind(dn: DN(dn), password: password);
      return c;
    }

    test('an administrator (bind credentials) bypasses the rules', () async {
      var c = await bound('cn=root,$base', 'root');
      var r = await entries(c.search(DN('uid=user1,$people'), Filter.present('objectClass'), ['*'],
          scope: SearchScope.BASE_LEVEL));
      expect(r.single.attributes.containsKey('userPassword'), isTrue); // admin sees it
    });

    test('an authenticated user reads people but not passwords', () async {
      directory.modify('uid=user0,$people', [Modification.replace('userPassword', ['pw0'])]);
      var c = await bound('uid=user0,$people', 'pw0');
      var r = await entries(c.search(DN('uid=user3,$people'), Filter.present('objectClass'), ['*'],
          scope: SearchScope.BASE_LEVEL));
      expect(r.single.attributes.containsKey('cn'), isTrue);
      var pw = await entries(c.search(DN('uid=user1,$people'), Filter.present('objectClass'), ['userPassword'],
          scope: SearchScope.BASE_LEVEL));
      expect(pw.single.attributes.containsKey('userPassword'), isFalse);
    });

    test('a group member is allowed to write', () async {
      directory.modify('uid=user0,$people', [Modification.replace('userPassword', ['pw0'])]);
      var c = await bound('uid=user0,$people', 'pw0'); // member of admins
      await c.modify(DN('uid=user9,$people'), [Modification.replace('description', ['by admin'])]);
      expect(directory.getEntry('uid=user9,$people')!.getString('description'), 'by admin');
    });

    test('JSON rules parse', () {
      var acl = AccessControl.fromJson('''
        {"defaultAllow": false, "rules": [
          {"base": "$base", "who": ["authenticated"], "rights": ["read", "search"]},
          {"base": "$base", "effect": "deny", "who": ["anonymous"], "rights": ["all"]}
        ]}''');
      expect(acl.rules, hasLength(2));
      expect(acl.rules.first.subjects.first.kind, 'authenticated');
    });
  });

  group('NTLM', () {
    test('message round trip and NTLMv2 verification', () {
      var hash = Ntlm.ntHash('Senha@Teste1');
      var negotiate = NtlmNegotiateMessage();
      var auth = NtlmAuthenticator(netbiosDomain: 'CORP');
      var challenge = auth.challenge(negotiate, Ntlm.randomBytes(8));
      var reParsed = NtlmChallengeMessage.parse(challenge.encode());
      var response = NtlmAuthenticateMessage.v2(reParsed, 'CORP', 'jane', hash);
      var authParsed = NtlmAuthenticateMessage.parse(response.encode());
      expect(authParsed.user, 'jane');
      expect(authParsed.isV2, isTrue);
      expect(authParsed.verify(hash, challenge.serverChallenge), isTrue);
      expect(authParsed.verify(Ntlm.ntHash('wrong'), challenge.serverChallenge), isFalse);
    });

    test('NTLMv1 with extended session security', () {
      var hash = Ntlm.ntHash('Senha@Teste1');
      var auth = NtlmAuthenticator(allowNtlmV1: true);
      var challenge = auth.challenge(NtlmNegotiateMessage(), Ntlm.randomBytes(8));
      var response = NtlmAuthenticateMessage.v1(challenge, '', 'jane', hash);
      expect(response.verify(hash, challenge.serverChallenge, allowV1: true), isTrue);
    });

    test('bindNtlm against a generic server', () async {
      var directory = InMemoryDirectory(baseDns: [base]);
      directory.add(LdapEntry(base, {'objectClass': ['top', 'domain'], 'dc': 'example'}));
      directory.add(LdapEntry('cn=jane,$base', {
        'objectClass': 'inetOrgPerson',
        'cn': 'jane',
        'sn': 'Synthetic',
        'sAMAccountName': 'jane',
        'unicodePwd': Ntlm.ntHash('Senha@Teste1'),
      }));
      var server = LdapServer(directory, ntlm: NtlmAuthenticator(netbiosDomain: 'CORP'));
      var port = await server.listen();
      var c = LdapConnection(host: 'localhost', port: port);
      await c.open();
      var r = await c.bindNtlm(domain: 'CORP', user: 'jane', password: 'Senha@Teste1');
      expect(r.resultCode, ResultCode.OK);
      await expectLater(c.bindNtlm(domain: 'CORP', user: 'jane', password: 'wrong'),
          throwsA(isA<LdapException>()));
      await c.close();
      await server.close();
    });

    test('NTLM bind to the AD emulator via Sicily', () async {
      var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026', seed: true);
      ad.addUser('Jane', sAMAccountName: 'jane', password: 'Senha@Teste1');
      var server = ad.createServer();
      var port = await server.listen();
      var c = LdapConnection(host: 'localhost', port: port);
      await c.open();
      var r = await c.bindNtlm(domain: 'CORP', user: 'jane', password: 'Senha@Teste1');
      expect(r.resultCode, ResultCode.OK);
      await c.close();
      await server.close();
    });
  });

  group('security descriptors', () {
    test('binary round trip', () {
      var sddl = const Sddl(domainSid: 'S-1-5-21-1-2-3');
      var sd = sddl.parse('O:DAG:DAD:(A;;RPWP;;;AU)(OA;CI;CR;00299570-246d-11d0-a768-00aa006e0529;;DA)');
      var bytes = sd.toBytes();
      var back = SecurityDescriptor.fromBytes(bytes);
      expect(back.owner.toString(), 'S-1-5-21-1-2-3-512');
      expect(back.dacl, hasLength(2));
      expect(back.dacl![0].mask & AccessMask.readProp, isNot(0));
      expect(back.dacl![1].isObject, isTrue);
    });

    test('evaluator grants and denies', () {
      var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');
      var user = ad.addUser('Ana', sAMAccountName: 'ana', password: 'Lab#Pass2026');
      var entry = ad.directory.getEntryRef(user)!;
      var sd = ad.sddl.parse('D:(A;;RP;;;AU)(D;;WP;;;AU)');
      ad.directory.modify(user, [Modification.replace('nTSecurityDescriptor', [sd.toBytes()])]);
      var refetched = ad.directory.getEntryRef(user)!;
      var token = AdToken([Sid.parse('S-1-5-11')]);
      expect(ad.access.isGranted(token, refetched, AccessMask.readProp), isTrue);
      expect(ad.access.isGranted(token, refetched, AccessMask.writeProp), isFalse);
      expect(entry.dn, user);
    });

    test('grant delegates a write that enforcement then allows', () async {
      var ad = ActiveDirectoryEmulator(
          domain: 'corp.example.com', administratorPassword: 'Adm1n!2026', enforceSecurityDescriptors: true);
      var ou = ad.addOrganizationalUnit('Sales');
      var helpdesk = ad.addUser('Helpdesk', sAMAccountName: 'help', password: 'Lab#Pass2026', container: ou);
      var target = ad.addUser('Sam', sAMAccountName: 'sam', password: 'Lab#Pass2026', container: ou);
      var server = ad.createServer();
      var port = await server.listen();
      var c = LdapConnection(host: 'localhost', port: port);
      await c.open();
      await c.bind(dn: DN(helpdesk), password: 'Lab#Pass2026');
      // without a grant, a non-admin may not write another user
      await expectLater(c.modify(DN(target), [Modification.replace('description', ['x'])]),
          throwsA(isA<LdapException>()));
      // delegate the description write on the OU to the helpdesk account
      var helpSid = Sid.fromBytes(ad.directory.getEntryRef(helpdesk)!.getBytes('objectSid')!);
      ad.grant(ou, AccessMask.writeProp, trustee: helpSid.toString(), objectType: 'description');
      await c.modify(DN(target), [Modification.replace('description', ['delegated'])]);
      expect(ad.directory.getEntry(target)!.getString('description'), 'delegated');
      await c.close();
      await server.close();
    });
  });

  group('AD tombstones and recycle bin', () {
    late ActiveDirectoryEmulator ad;
    setUp(() {
      ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');
    });

    test('delete moves to Deleted Objects and restore brings it back', () {
      var dn = ad.addUser('Ana', sAMAccountName: 'ana', password: 'Lab#Pass2026');
      ad.addGroup('Staff', members: [dn]);
      var tombstone = ad.tombstone(dn);
      expect(tombstone, contains('CN=Deleted Objects'));
      expect(ad.directory.getEntry(tombstone)!.getString('isDeleted'), 'TRUE');
      // a normal search hides it; the live search finds nothing
      expect(ad.directory.search(ad.domainDn, filter: '(sAMAccountName=ana)').where((e) => e.dn == dn), isEmpty);
      // the group no longer references it
      expect(ad.directory.getEntry('CN=Staff,CN=Users,${ad.domainDn}')!.getStrings('member'), isEmpty);

      var restored = ad.restoreDeletedObject(tombstone);
      expect(restored, dn);
      expect(ad.directory.getEntry(dn)!.getString('isDeleted'), isNull);
      expect(ad.directory.getEntry('CN=Staff,CN=Users,${ad.domainDn}')!.getStrings('member'), [dn]);
    });

    test('Show Deleted control reveals tombstones over the wire', () async {
      var dn = ad.addUser('Bob', sAMAccountName: 'bob', password: 'Lab#Pass2026');
      var server = ad.createServer(additionalBindCredentials: {'cn=svc': 'svc-pass'});
      var port = await server.listen();
      var c = LdapConnection(host: 'localhost', port: port);
      await c.open();
      await c.bind(dn: DN('cn=svc'), password: 'svc-pass');
      await c.delete(DN(dn));
      // hidden without the control
      var hidden = await entries(c.search(DN(ad.domainDn), Filter.equals('sAMAccountName', 'bob'), ['cn']));
      expect(hidden, isEmpty);
      // visible with it
      var shown = await entries(c.search(DN(ad.deletedObjectsDn), Filter.equals('sAMAccountName', 'bob'), ['cn', 'isDeleted'],
          controls: [GenericControl(ActiveDirectoryEmulator.showDeletedControl, isCritical: false)]));
      expect(shown, hasLength(1));
      await c.close();
      await server.close();
    });
  });

  group('PSO (fine grained password policy)', () {
    test('resultant PSO wins by precedence and sets the policy', () {
      var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');
      var ana = ad.addUser('Ana', sAMAccountName: 'ana', password: 'Lab#Pass2026');
      var group = ad.addGroup('Engineers', members: [ana]);
      ad.addPasswordSettings('Strict', const ActiveDirectoryPasswordPolicy(minLength: 14),
          precedence: 10, appliesTo: [group]);
      ad.addPasswordSettings('Strictest', const ActiveDirectoryPasswordPolicy(minLength: 20),
          precedence: 5, appliesTo: [ana]);
      var pso = ad.resultantPso(ana);
      expect(pso!.getString('cn'), 'Strictest');
      expect(ad.passwordPolicyFor(ana).minLength, 20);
      // the virtual attribute
      var entry = ad.directory.search(ana, scope: SearchScope.BASE_LEVEL, attributes: ['msDS-ResultantPSO']).single;
      expect(entry.getStrings('msDS-ResultantPSO').single, pso.dn);
    });
  });

  group('ldifde importer', () {
    test('imports synthetic AD LDIF and preserves the NT hash', () {
      var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');
      var hash = Ntlm.ntHash('Senha@Teste1');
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
memberOf: CN=Nonexistent,${ad.domainDn}
unicodePwd:: ${AdLdifImporter.ntHashBase64('Senha@Teste1')}
''';
      var result = AdLdifImporter(ad).import(ldif);
      expect(result.added, 2);
      expect(result.withPasswordHash, 1);
      var jane = ad.directory.getEntry('CN=Jane Synthetic,OU=People,${ad.domainDn}')!;
      expect(jane.getBytes('unicodePwd'), hash); // verbatim, not re-hashed
      expect(jane.hasAttribute('memberOf'), isFalse); // the back link was dropped
      // the preserved hash authenticates over NTLM semantics
      expect(NtlmAuthenticator.ntHashOf(jane), hash);
    });

    test('anonymize mode drops the password', () {
      var ad = ActiveDirectoryEmulator(domain: 'corp.example.com', administratorPassword: 'Adm1n!2026');
      var ldif = '''
dn: CN=Jane,CN=Users,${ad.domainDn}
changetype: add
objectClass: user
cn: Jane
sAMAccountName: jane2
userAccountControl: 512
unicodePwd:: ${AdLdifImporter.ntHashBase64('Senha@Teste1')}
''';
      var result = AdLdifImporter(ad, anonymizePasswords: true, replacementPassword: 'Reset#2026!').import(ldif);
      expect(result.added, 1);
      var jane = ad.directory.getEntry('CN=Jane,CN=Users,${ad.domainDn}')!;
      expect(jane.getBytes('unicodePwd'), Ntlm.ntHash('Reset#2026!'));
    });
  });
}
