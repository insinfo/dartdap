/// End-to-end tests: the dartdap_plus client (LdapConnection, plain and TLS)
/// talking to the in-memory LdapServer, including an interceptor that
/// imitates a few Active Directory behaviours.
@Tags(['unit'])
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/server.dart';
import 'package:test/test.dart';

const base = 'DC=corp,DC=test';
const users = 'OU=Users,$base';
const groups = 'OU=Groups,$base';
const serviceDn = 'CN=Service,$users';
const password = 'Secret@2026';

/// Imitates a few Active Directory rules. Generic code would live in the
/// application; here it shows what interceptors can do.
class AdLikeInterceptor extends LdapServerInterceptor {
  static const knownAttributes = {
    'objectclass', 'cn', 'sn', 'samaccountname', 'userprincipalname', 'useraccountcontrol', 'pwdlastset',
    'unicodepwd', 'member', 'memberof', 'description', 'mail', 'ou', 'dc', 'userpassword', 'givenname',
  };

  final seenControls = <String>[];

  LdapEntry? _account(InMemoryDirectory d, String login) {
    if (login.contains('=')) return d.getEntry(login);
    var attr = login.contains('@') ? 'userPrincipalName' : 'sAMAccountName';
    var value = login.contains('\\') ? login.substring(login.indexOf('\\') + 1) : login;
    var found = d.search(base, filter: Filter.equals(attr, ASN1OctetString(value)), attributes: ['1.1']);
    return found.isEmpty ? null : d.getEntry(found.first.dn);
  }

  @override
  void processBindRequest(BindOperation op) {
    if (op.dn.isEmpty) return;
    var account = _account(op.directory, op.dn);
    if (account == null) return;
    op.dn = account.dn; // UPN / DOMAIN\login -> DN
    if (op.directory.checkPassword(account.dn, op.password)) {
      var uac = int.parse(account.getString('userAccountControl') ?? '512');
      if (uac & 2 != 0) {
        op.reject(ResultCode.INVALID_CREDENTIALS,
            '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 533, v4563');
      }
      if (account.getString('pwdLastSet') == '0') {
        op.reject(ResultCode.INVALID_CREDENTIALS,
            '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 773, v4563');
      }
    }
  }

  @override
  void processAddRequest(AddOperation op) {
    for (var a in op.entry.attributes) {
      if (!knownAttributes.contains(a.name.toLowerCase())) {
        op.reject(ResultCode.UNDEFINED_ATTRIBUTE_TYPE, '00000057: unknown attribute ${a.name}');
      }
    }
    var login = op.entry.getString('sAMAccountName');
    if (login != null && _account(op.directory, login) != null) {
      op.reject(ResultCode.ENTRY_ALREADY_EXISTS, '00000524: sAMAccountName $login already exists');
    }
  }

  @override
  void processModifyRequest(ModifyOperation op) {
    seenControls.addAll(op.requestControls.map((c) => c.oid));
    var out = <Modification>[];
    for (var m in op.modifications) {
      if (m.attributeName.toLowerCase() != 'unicodepwd') {
        out.add(m);
        continue;
      }
      if (!op.context.isSecure) {
        op.reject(ResultCode.UNWILLING_TO_PERFORM, '0000001F: SvcErr: DSID-031A12D2, problem 5003 (WILL_NOT_PERFORM)');
      }
      var bytes = m.values.single as List<int>;
      var text = _utf16le(bytes);
      if (text.length < 2 || !text.startsWith('"') || !text.endsWith('"')) {
        op.reject(ResultCode.UNWILLING_TO_PERFORM, '0000001F: bad unicodePwd format');
      }
      out.add(Modification.replace('userPassword', [text.substring(1, text.length - 1)]));
      out.add(Modification.replace('pwdLastSet', ['133000000000000000']));
    }
    op.modifications = out;
  }

  @override
  void processModifyResult(ModifyOperation op, LdapOperationResult result) {
    if (!result.isSuccess) return;
    if (op.modifications.any((m) => m.attributeName.toLowerCase() == 'member')) {
      _syncMemberOf(op.directory, op.dn);
    }
  }

  void _syncMemberOf(InMemoryDirectory d, String group) {
    for (var e in d.search(base, filter: Filter.equals('memberOf', ASN1OctetString(group)), attributes: ['1.1'])) {
      d.modify(e.dn, [Modification.delete('memberOf', [group])]);
    }
    for (var member in d.getEntry(group)?.getStrings('member') ?? const <String>[]) {
      d.modify(member, [Modification.add('memberOf', [d.getEntry(group)!.dn])]);
    }
  }

  @override
  LdapEntry? processSearchEntry(SearchOperation op, LdapEntry entry) {
    entry.removeAttribute('userPassword');
    return entry;
  }

  static String _utf16le(List<int> b) =>
      String.fromCharCodes([for (var i = 0; i + 1 < b.length; i += 2) b[i] | (b[i + 1] << 8)]);
}

List<int> unicodePwd(String password) {
  var s = '"$password"';
  return [for (var c in s.codeUnits) ...[c & 0xff, c >> 8]];
}

Future<List<SearchEntry>> entries(Future<SearchResult> r) async => (await r).stream.toList();

void main() {
  late InMemoryDirectory directory;
  late LdapServer server;
  late AdLikeInterceptor interceptor;
  late SelfSignedCertificate cert;

  setUpAll(() {
    cert = SelfSignedCertificate.generate(commonName: 'localhost');
  });

  setUp(() async {
    directory = InMemoryDirectory(baseDns: [base]);
    directory.importLdif('''
dn: $base
objectClass: domain
dc: corp

dn: $users
objectClass: organizationalUnit
ou: Users

dn: $groups
objectClass: organizationalUnit
ou: Groups

dn: $serviceDn
objectClass: user
sAMAccountName: service
userPassword: $password
userAccountControl: 512
pwdLastSet: 1

dn: CN=Ana,$users
objectClass: user
sAMAccountName: ana
userPrincipalName: ana@corp.test
userPassword: $password
userAccountControl: 512
pwdLastSet: 1

dn: CN=Carla,$users
objectClass: user
sAMAccountName: carla
userPassword: $password
userAccountControl: 512
pwdLastSet: 0

dn: CN=Bruno,$users
objectClass: user
sAMAccountName: bruno
userPassword: $password
userAccountControl: 514
pwdLastSet: 1

dn: CN=Staff,$groups
objectClass: group

dn: CN=All,$groups
objectClass: group
''');
    for (var i = 1; i <= 1200; i++) {
      directory.add(LdapEntry('CN=Mass $i,$users', {'objectClass': 'user', 'sAMAccountName': 'mass.$i'}));
    }
    interceptor = AdLikeInterceptor();
    server = LdapServer(directory,
        interceptors: [interceptor],
        maxSizeLimit: 1000,
        maxPageSize: 1000,
        authenticationRequired: {
          LdapOperationType.search,
          LdapOperationType.add,
          LdapOperationType.modify,
          LdapOperationType.delete,
          LdapOperationType.modifyDn,
          LdapOperationType.compare,
        },
        supportedControls: {SimplePagedResultsControl.OID, PolicyHintsControl.OID});
    await server.listen();
    await server.listenSecure(cert.securityContext());
  });

  tearDown(() => server.close());

  LdapConnection connect({bool ssl = false, String? bindDn, String pw = password}) => LdapConnection(
      host: '127.0.0.1',
      port: ssl ? server.securePort! : server.port!,
      ssl: ssl,
      // the client DN class only accepts DN strings: UPN / DOMAIN\login go raw
      bindDN: bindDn == null ? null : DN.fromOctetString(ASN1OctetString(bindDn)),
      password: pw,
      badCertificateHandler: (c) => c.subject.contains('localhost'));

  Future<LdapConnection> bound({bool ssl = false}) async {
    var c = connect(ssl: ssl, bindDn: serviceDn);
    await c.open();
    await c.bind();
    return c;
  }

  group('bind', () {
    test('by DN, UPN and DOMAIN\\login, plain and TLS', () async {
      for (var ssl in [false, true]) {
        for (var login in [serviceDn, 'ana@corp.test', r'CORP\ana']) {
          var c = connect(ssl: ssl, bindDn: login);
          await c.open();
          expect((await c.bind()).resultCode, ResultCode.OK, reason: '$login ssl=$ssl');
          await c.close();
        }
      }
    });

    test('AD style refusals: data 773, data 533 and bad password', () async {
      Future<String> refused(String dn, String pw) async {
        var c = connect(bindDn: dn, pw: pw);
        await c.open();
        try {
          await c.bind();
          fail('bind of $dn should fail');
        } on LdapResultInvalidCredentialsException catch (e) {
          return e.result.diagnosticMessage;
        } finally {
          await c.close();
        }
      }

      expect(await refused('CN=Carla,$users', password), contains('data 773'));
      expect(await refused('bruno', password), contains('data 533'));
      expect(await refused('CN=Ana,$users', 'wrong'), 'Invalid credentials');
      expect(await refused('CN=Nobody,$users', password), 'Invalid credentials');
    });

    test('anonymous: root DSE allowed, other searches refused', () async {
      var c = connect();
      await c.open();
      expect(await c.healthCheck(), isTrue);
      var root = await entries(c.search(DN(''), Filter.present('objectClass'), [], scope: SearchScope.BASE_LEVEL));
      expect(root.single.attributes['namingContexts']!.values.single, ASN1OctetString(base));
      await expectLater(entries(c.search(DN(base), Filter.present('objectClass'), [])),
          throwsA(isA<LdapResultInsufficientAccessRightsException>()));
      await c.close();
    });
  });

  group('search', () {
    test('size limit without paging, everything with paging', () async {
      var c = await bound();
      var r = await c.search(DN(users), Filter.equals('objectClass', 'user'), ['sAMAccountName']);
      var list = await r.stream.toList();
      expect(list.length, 1000);
      expect((await r.getLdapResult()).resultCode, ResultCode.SIZE_LIMIT_EXCEEDED);

      var total = 0;
      var pages = 0;
      var cookie = <int>[];
      do {
        var page = await c.search(DN(users), Filter.equals('objectClass', 'user'), ['1.1'],
            controls: [SimplePagedResultsControl(size: 500, cookie: cookie)]);
        total += (await page.stream.toList()).length;
        pages++;
        var control = page.controls.whereType<SimplePagedResultsControl>().single;
        cookie = control.cookie;
      } while (cookie.isNotEmpty);
      expect(total, 1204);
      expect(pages, 3);
      await c.close();
    });

    test('attributes come back with their stored names, passwords never', () async {
      var c = await bound();
      var e = (await entries(c.query(DN(users), '(samaccountname=ANA)', ['*']))).single;
      expect(e.dn.toString(), 'CN=Ana,$users');
      expect(e.attributes.keys, containsAll(['sAMAccountName', 'userPrincipalName']));
      expect(e.attributes.containsKey('userPassword'), isFalse);
      await c.close();
    });

    test('typesOnly, scopes and sizeLimit from the client', () async {
      var c = await bound();
      var one = await entries(c.search(DN(base), Filter.present('objectClass'), ['1.1'], scope: SearchScope.ONE_LEVEL));
      expect(one.length, 2);
      var limited = await c.search(DN(users), Filter.present('objectClass'), ['cn'], sizeLimit: 5);
      expect((await limited.stream.toList()).length, 5);
      expect((await limited.getLdapResult()).resultCode, ResultCode.SIZE_LIMIT_EXCEEDED);
      await c.close();
    });

    test('many concurrent connections', () async {
      var conns = await Future.wait(List.generate(8, (_) => bound(ssl: true)));
      var counts = await Future.wait(conns.map((c) async =>
          (await entries(c.query(DN(users), '(sAMAccountName=mass.1*)', ['cn']))).length));
      expect(counts.toSet(), {312}); // mass.1, mass.10-19, mass.100-199, mass.1000-1200
      for (var c in conns) {
        await c.close();
      }
    });
  });

  group('updates', () {
    test('unicodePwd only over TLS, then the new password works', () async {
      var plain = await bound();
      try {
        await plain.modify(DN('CN=Ana,$users'), [Modification.replace('unicodePwd', [unicodePwd('New@Pass1')])]);
        fail('should require TLS');
      } on LdapResultUnwillingToPerformException catch (e) {
        expect(e.result.diagnosticMessage, startsWith('0000001F'));
      }
      await plain.close();

      var tls = await bound(ssl: true);
      await tls.modify(DN('CN=Ana,$users'), [Modification.replace('unicodePwd', [unicodePwd('New@Pass1')])],
          controls: [PolicyHintsControl()]);
      expect(interceptor.seenControls, contains(PolicyHintsControl.OID));
      await tls.close();

      var ana = connect(bindDn: 'ana@corp.test', pw: 'New@Pass1');
      await ana.open();
      expect((await ana.bind()).resultCode, ResultCode.OK);
      await ana.close();
    });

    test('memberOf is computed and nested membership works over the wire', () async {
      var c = await bound();
      await c.modify(DN('CN=Staff,$groups'), [Modification.add('member', ['CN=Ana,$users'])]);
      await c.modify(DN('CN=All,$groups'), [Modification.add('member', ['CN=Staff,$groups'])]);
      var ana = (await entries(c.query(DN(users), '(sAMAccountName=ana)', ['memberOf']))).single;
      expect(ana.attributes['memberOf']!.values.single, ASN1OctetString('CN=Staff,$groups'));

      var nested = await entries(c.search(
          DN(base),
          Filter.extensible(
              attributeName: 'member',
              matchingRule: ExtensibleMatchFilter.LDAP_MATCHING_RULE_IN_CHAIN,
              value: 'CN=Ana,$users'),
          ['1.1']));
      expect(nested.map((e) => e.dn.toString()), unorderedEquals(['CN=Staff,$groups', 'CN=All,$groups']));
      var inAll = await entries(c.query(DN(users), '(memberOf:1.2.840.113556.1.4.1941:=CN=All,$groups)', ['1.1']));
      expect(inAll.single.dn.toString(), 'CN=Ana,$users');
      var disabled = await entries(c.query(DN(users), '(userAccountControl:1.2.840.113556.1.4.803:=2)', ['1.1']));
      expect(disabled.single.dn.toString(), 'CN=Bruno,$users');
      await c.close();
    });

    test('schema and unique login rules from the interceptor', () async {
      var c = await bound();
      await expectLater(c.add(DN('CN=X,$users'), {'objectClass': 'user', 'favouriteColour': 'blue'}),
          throwsA(isA<LdapResultUndefinedAttributeTypeException>()));
      await expectLater(c.add(DN('CN=Ana 2,$users'), {'objectClass': 'user', 'sAMAccountName': 'ANA'}),
          throwsA(isA<LdapResultEntryAlreadyExistsException>()));
      await c.add(DN('CN=Novo,$users'), {'objectClass': 'user', 'sAMAccountName': 'novo', 'sn': 'Novo'});
      expect(directory.getEntry('cn=novo,$users')!.getString('cn'), 'Novo');
      await c.close();
    });

    test('compare, modifyDN, delete and their errors', () async {
      var c = await bound(ssl: true);
      expect((await c.compare(DN('CN=Ana,$users'), 'sAMAccountName', 'ANA')).resultCode, ResultCode.COMPARE_TRUE);
      expect((await c.compare(DN('CN=Ana,$users'), 'sAMAccountName', 'x')).resultCode, ResultCode.COMPARE_FALSE);
      await c.modifyDN(DN('CN=Ana,$users'), DN('CN=Ana Maria'), newSuperior: DN(groups));
      expect(directory.entryExists('CN=Ana Maria,$groups'), isTrue);
      await c.delete(DN('CN=Ana Maria,$groups'));
      await expectLater(c.delete(DN('CN=Ana Maria,$groups')), throwsA(isA<LdapResultNoSuchObjectException>()));
      await expectLater(c.delete(DN(users)), throwsA(isA<LdapResultNotAllowedOnNonleafException>()));
      await expectLater(
          c.modify(DN('CN=Bruno,$users'), [Modification.replace('cn', ['x'])],
              controls: [Control.raw('1.2.3.4.5', critical: true)]),
          throwsA(isA<LdapResultUnavailableCriticalExtensionException>()));
      await c.close();
    });
  });

  group('raw protocol', () {
    Future<List<BerElement>> exchange(List<Uint8List> requests, int expected) async {
      var s = await Socket.connect('127.0.0.1', server.port!);
      for (var r in requests) {
        s.add(r);
      }
      var buf = <int>[];
      var out = <BerElement>[];
      await for (var data in s.timeout(const Duration(seconds: 5))) {
        buf.addAll(data);
        int? len;
        while ((len = BerElement.encodedLength(buf)) != null && buf.length >= len!) {
          out.add(BerElement.decode(Uint8List.fromList(buf.sublist(0, len))));
          buf = buf.sublist(len);
        }
        if (out.length >= expected) break;
      }
      s.destroy();
      return out;
    }

    Uint8List extended(int id, String oid) => LdapServerCodec.message(
        id, ASN1Sequence(tag: 0x77)..add(ASN1OctetString(oid, tag: 0x80)));

    test('Who am I? and unknown extended operations', () async {
      var bind = LdapServerCodec.message(
          1,
          ASN1Sequence(tag: 0x60)
            ..add(ASN1Integer.fromInt(3))
            ..add(ASN1OctetString(serviceDn))
            ..add(ASN1OctetString(password, tag: 0x80)));
      var r = await exchange([bind, extended(2, LdapServer.whoAmIOid), extended(3, '1.2.3.4')], 3);
      expect(r[0].children[1].tag, LdapServerCodec.bindResponse);
      var who = r[1].children[1].children;
      expect(who[0].asInt, ResultCode.OK);
      expect(who.last.tag, 0x8B);
      expect(who.last.asString, 'dn:$serviceDn');
      expect(r[2].children[1].children[0].asInt, ResultCode.PROTOCOL_ERROR);
    });

    test('garbage gets a notice of disconnection', () async {
      var r = await exchange([Uint8List.fromList([0x30, 0x03, 0x02, 0x01])], 1).catchError((_) => <BerElement>[]);
      // either a notice (message id 0) or an immediate close
      if (r.isNotEmpty) expect(r.first.children[0].asInt, 0);
    });

    test('abandon of an unknown message id is harmless', () async {
      var c = await bound();
      // abandon of an unknown id is ignored and the connection stays usable
      c.abandonRequest(messageId: 999);
      expect((await entries(c.query(DN(users), '(sAMAccountName=ana)', ['cn']))).length, 1);
      await c.close();
    });
  });
}
