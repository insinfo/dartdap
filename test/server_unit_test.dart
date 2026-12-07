/// Unit tests of the server building blocks: DN handling, BER codec, LDIF,
/// filter evaluation and the in-memory directory.
@Tags(['unit'])
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/server.dart';
import 'package:test/test.dart';

String hex(List<int> b) => b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();

InMemoryDirectory sampleDirectory() {
  var d = InMemoryDirectory(baseDns: ['DC=example,DC=com']);
  d.importLdif('''
dn: DC=example,DC=com
objectClass: top
objectClass: domain
dc: example

dn: OU=People,DC=example,DC=com
objectClass: organizationalUnit
ou: People

dn: OU=Groups,DC=example,DC=com
objectClass: organizationalUnit
ou: Groups

dn: CN=Ana Silva,OU=People,DC=example,DC=com
objectClass: user
cn: Ana Silva
sAMAccountName: ana
userAccountControl: 512
employeeNumber: 10
description: Primeira  conta
memberOf: CN=Staff,OU=Groups,DC=example,DC=com

dn: CN=Bruno,OU=People,DC=example,DC=com
objectClass: user
cn: Bruno
sAMAccountName: bruno
userAccountControl: 514
employeeNumber: 9

dn: CN=Staff,OU=Groups,DC=example,DC=com
objectClass: group
cn: Staff
member: CN=Ana Silva,OU=People,DC=example,DC=com
memberOf: CN=All,OU=Groups,DC=example,DC=com

dn: CN=All,OU=Groups,DC=example,DC=com
objectClass: group
cn: All
member: cn=staff, ou=groups, dc=example, dc=com
''');
  return d;
}

void main() {
  group('DistinguishedName', () {
    test('parse and normalize', () {
      var dn = DistinguishedName.parse('CN=Silva\\, Ana , OU=People,DC=Example; DC=com');
      expect(dn.rdns.length, 4);
      expect(dn.rdn.components.single.value, 'Silva, Ana');
      expect(dn.normalized, r'cn=silva\, ana,ou=people,dc=example,dc=com');
      expect(dn.toString(), 'CN=Silva\\, Ana , OU=People,DC=Example; DC=com');
    });

    test('hex escapes, multi valued RDN, # values', () {
      expect(DistinguishedName.parse(r'cn=t\C3\A9st\2C x').rdn.components.single.value, 'tést, x');
      var m = DistinguishedName.parse('uid=b+cn=A,dc=x');
      expect(m.rdn.normalized, 'cn=a+uid=b');
      expect(DistinguishedName.parse('cn=#04024869,dc=x').rdn.components.single.value, '#04024869');
      expect(DistinguishedName.parse(r'cn=x\ ,dc=y').rdn.components.single.value, 'x ');
    });

    test('equality, hierarchy', () {
      var a = DistinguishedName.parse('CN=Ana,OU=People,DC=example,DC=com');
      var b = DistinguishedName.parse('cn=ana, ou=people, dc=EXAMPLE, dc=com');
      var base = DistinguishedName.parse('dc=example,dc=com');
      expect(a, equals(b));
      expect(a.isDescendantOf(base), isTrue);
      expect(base.isDescendantOf(base), isTrue);
      expect(base.isDescendantOf(base, strict: true), isFalse);
      expect(a.parent!.isChildOf(base), isTrue);
      expect(a.isChildOf(base), isFalse);
      expect(DistinguishedName.equal('cn=a,dc=b', 'CN=A, DC=B'), isTrue);
    });

    test('invalid DNs', () {
      for (var s in ['cn', 'cn=a,', '=a', 'cn=a,dc', r'cn=a\']) {
        expect(() => DistinguishedName.parse(s), throwsA(isA<InvalidDnException>()), reason: s);
      }
      expect(DistinguishedName.parse('').isEmpty, isTrue);
    });
  });

  group('codec', () {
    Filter roundTrip(Filter f) {
      var bytes = f.toASN1().encodedBytes;
      var decoded = LdapServerCodec.decodeFilter(BerElement.decode(bytes));
      expect(hex(decoded.toASN1().encodedBytes), equals(hex(bytes)), reason: '$f');
      return decoded;
    }

    test('all filter types survive decode / encode', () {
      roundTrip(Filter.equals('cn', ASN1OctetString('a')));
      roundTrip(Filter.present('cn'));
      roundTrip(Filter.substring('cn', 'a*b*c'));
      roundTrip(SubstringFilter.rfc224('cn', any: ['x']));
      roundTrip(Filter.greaterOrEquals('n', ASN1OctetString('5')));
      roundTrip(Filter.lessOrEquals('n', ASN1OctetString('5')));
      roundTrip(Filter.approx('cn', ASN1OctetString('ana')));
      roundTrip(Filter.not(Filter.present('x')));
      roundTrip(Filter.and([Filter.present('a'), Filter.or([Filter.present('b'), Filter.present('c')])]));
      var e = roundTrip(Filter.extensible(
          attributeName: 'member', matchingRule: '1.2.840.113556.1.4.1941', value: 'CN=x', dnAttributes: true));
      expect(e, isA<ExtensibleMatchFilter>());
      expect((e as ExtensibleMatchFilter).dnAttributes, isTrue);
    });

    test('malformed filters are protocol errors', () {
      expect(() => LdapServerCodec.decodeFilter(BerElement.decode(Uint8List.fromList([0xAB, 0x00]))),
          throwsA(isA<LdapServerException>().having((e) => e.resultCode, 'code', ResultCode.PROTOCOL_ERROR)));
      // extensible without rule and type
      var bad = Uint8List.fromList([0xA9, 0x03, 0x83, 0x01, 0x78]);
      expect(() => LdapServerCodec.decodeFilter(BerElement.decode(bad)), throwsA(isA<LdapServerException>()));
    });

    test('request controls are decoded', () {
      var controls = ASN1Sequence(tag: 0xA0)
        ..add(SimplePagedResultsControl(size: 50, cookie: [1, 2]).toASN1())
        ..add(PolicyHintsControl().toASN1())
        ..add(Control.raw('1.2.3', critical: true, value: [9]).toASN1());
      var list = LdapServerCodec.decodeControls(BerElement.decode(controls.encodedBytes));
      var paged = list[0] as SimplePagedResultsControl;
      expect(paged.size, 50);
      expect(paged.cookie, [1, 2]);
      expect(list[1], isA<PolicyHintsControl>());
      expect(list[1].isCritical, isTrue);
      expect((list[1] as PolicyHintsControl).flags, 1);
      expect(list[2], isA<GenericControl>());
      expect((list[2] as GenericControl).value, [9]);
      expect(list[2].isCritical, isTrue);
    });

    test('search result entry encoding', () {
      var e = LdapEntry('cn=a,dc=b', {'cn': 'a', 'jpeg': [0, 255]});
      expect(hex(LdapServerCodec.searchEntry(e).encodedBytes),
          '6426' '0409636e3d612c64633d62' '3019' '3009' '0402636e' '3103' '040161' '300c' '04046a706567' '3104' '040200ff');
    });

    test('BER reader', () {
      expect(BerElement.encodedLength([0x30]), isNull);
      expect(BerElement.encodedLength([0x30, 0x82, 0x01]), isNull);
      expect(BerElement.encodedLength([0x30, 0x82, 0x01, 0x00]), 4 + 256);
      expect(BerElement(0x02, Uint8List.fromList([0xff, 0x7f])).asInt, -129);
      expect(() => BerElement.decode(Uint8List.fromList([0x04, 0x05, 0x01])), throwsA(isA<BerDecodingException>()));
    });
  });

  group('LDIF', () {
    test('base64, folded lines, comments, raw UTF-8, change records', () {
      var records = LdifReader.parse('''
version: 1
# a comment
#  folded comment
 continues here

dn: cn=José,dc=x
objectClass: person
cn:: Sm9zw6k=
description: a long
  value
jpegPhoto:: AAEC/w==
ou: Usuários

dn: cn=old,dc=x
changetype: delete

dn: cn=x,dc=x
changetype: modify
add: mail
mail: a@x
mail: b@x
-
replace: sn
sn: X
-
delete: title
-

dn: cn=x,dc=x
changetype: modrdn
newrdn: cn=y
deleteoldrdn: 0
newsuperior: ou=z,dc=x

dn: cn=n,dc=x
changetype: add
cn: n
''');
      expect(records.length, 5);
      var add = records[0] as LdifAddRecord;
      expect(add.isChangeRecord, isFalse);
      expect(add.entry.getString('cn'), 'José');
      expect(add.entry.getString('description'), 'a long value');
      expect(add.entry.getBytes('jpegPhoto'), [0, 1, 2, 255]);
      expect(add.entry.getString('ou'), 'Usuários');
      expect(records[1], isA<LdifDeleteRecord>());
      var mod = records[2] as LdifModifyRecord;
      expect(mod.modifications.map((m) => m.operation), [Modification.ADD, Modification.REPLACE, Modification.DELETE]);
      expect(mod.modifications[0].values.length, 2);
      expect(mod.modifications[2].values, isEmpty);
      var moddn = records[3] as LdifModDnRecord;
      expect(moddn.newRdn, 'cn=y');
      expect(moddn.deleteOldRdn, isFalse);
      expect(moddn.newSuperior, 'ou=z,dc=x');
      expect((records[4] as LdifAddRecord).isChangeRecord, isTrue);
    });

    test('errors carry the line number', () {
      expect(() => LdifReader.parse('cn: x\n'), throwsA(isA<LdifException>()));
      expect(() => LdifReader.parse('dn: a=b\nchangetype: frobnicate\n'), throwsA(isA<LdifException>()));
      expect(
          () => LdifReader.parse('dn: a=b\ncn:: !!!\n'), throwsA(isA<LdifException>().having((e) => e.line, 'line', 2)));
    });

    test('writer uses base64 when needed, folds, and round trips', () {
      var e = LdapEntry('cn=José,dc=x', {
        'cn': 'José',
        'sn': ' leading space',
        'description': 'x' * 100,
        'bin': [0, 1, 2],
        'mail': 'a@x',
      });
      var text = const LdifWriter().writeEntry(e);
      expect(text, contains('dn:: '));
      expect(text, contains('cn:: Sm9zw6k='));
      expect(text, contains('mail: a@x'));
      expect(text.split('\n').every((l) => l.length <= 76), isTrue);
      var back = LdifReader.parseEntries(text).single;
      for (var a in e.attributes) {
        expect(back.get(a.name)!.values, equals(a.values), reason: a.name);
      }
      expect(back.dn, e.dn);
    });
  });

  group('filter evaluation', () {
    late InMemoryDirectory d;
    late LdapEntry ana;
    setUp(() {
      d = sampleDirectory();
      ana = d.getEntry('cn=ana silva,ou=people,dc=example,dc=com')!;
    });

    bool m(String filter, [LdapEntry? e]) => d.evaluator.matches(parseQuery(filter), e ?? ana);

    test('equality / presence / substrings are case insensitive', () {
      expect(m('(SAMACCOUNTNAME=ANA)'), isTrue);
      expect(m('(cn=ana  silva)'), isTrue);
      expect(m('(description=primeira conta)'), isTrue);
      expect(m('(mail=*)'), isFalse);
      expect(m('(cn=*)'), isTrue);
      expect(m('(cn=an*)'), isTrue);
      expect(m('(cn=*SILVA)'), isTrue);
      expect(m('(cn=a*a*a)'), isTrue);
      expect(m('(cn=*x*)'), isFalse);
    });

    test('ordering is numeric for integers', () {
      expect(m('(employeeNumber>=9)'), isTrue);
      expect(m('(employeeNumber<=9)'), isFalse);
      expect(m('(employeeNumber>=100)'), isFalse);
      expect(m('(cn>=b)'), isFalse);
      expect(m('(cn<=b)'), isTrue);
    });

    test('approx, and / or / not', () {
      expect(m('(cn~=anasilva)'), isTrue);
      expect(m('(&(cn=ana silva)(sAMAccountName=ana))'), isTrue);
      expect(m('(&(cn=ana silva)(sAMAccountName=x))'), isFalse);
      expect(m('(|(cn=x)(sAMAccountName=ana))'), isTrue);
      expect(m('(!(cn=x))'), isTrue);
    });

    test('DN valued attributes use DN matching', () {
      expect(m('(memberOf=cn=STAFF, ou=groups,dc=example,dc=com)'), isTrue);
    });

    test('LDAP_MATCHING_RULE_IN_CHAIN follows nested groups', () {
      // Ana is in Staff, Staff is in All
      expect(m('(memberOf:1.2.840.113556.1.4.1941:=CN=All,OU=Groups,DC=example,DC=com)'), isTrue);
      expect(m('(memberOf:1.2.840.113556.1.4.1941:=CN=Staff,OU=Groups,DC=example,DC=com)'), isTrue);
      expect(m('(memberOf:1.2.840.113556.1.4.1941:=CN=Other,OU=Groups,DC=example,DC=com)'), isFalse);
      var all = d.getEntry('CN=All,OU=Groups,DC=example,DC=com')!;
      expect(m('(member:1.2.840.113556.1.4.1941:=cn=ana silva,ou=people,dc=example,dc=com)', all), isTrue);
      var groups = d.search('dc=example,dc=com',
          filter: '(member:1.2.840.113556.1.4.1941:=CN=Ana Silva,OU=People,DC=example,DC=com)', attributes: ['1.1']);
      expect(groups.map((e) => e.getString('cn') ?? e.dn).toList(), ['CN=Staff,OU=Groups,DC=example,DC=com', 'CN=All,OU=Groups,DC=example,DC=com']);
    });

    test('in chain survives cycles', () {
      d.modify('CN=All,OU=Groups,DC=example,DC=com', [
        Modification.add('memberOf', ['CN=Staff,OU=Groups,DC=example,DC=com'])
      ]);
      expect(m('(memberOf:1.2.840.113556.1.4.1941:=CN=Nope,DC=example,DC=com)'), isFalse);
    });

    test('BIT_AND / BIT_OR', () {
      var bruno = d.getEntry('CN=Bruno,OU=People,DC=example,DC=com')!;
      expect(m('(userAccountControl:1.2.840.113556.1.4.803:=2)', bruno), isTrue);
      expect(m('(userAccountControl:1.2.840.113556.1.4.803:=2)'), isFalse);
      expect(m('(userAccountControl:1.2.840.113556.1.4.803:=514)', bruno), isTrue);
      expect(m('(userAccountControl:1.2.840.113556.1.4.804:=3)'), isFalse);
      expect(m('(userAccountControl:1.2.840.113556.1.4.804:=3)', bruno), isTrue);
      expect(m('(!(userAccountControl:1.2.840.113556.1.4.803:=2))'), isTrue);
    });

    test('dnAttributes, standard and unknown matching rules', () {
      expect(m('(ou:dn:=people)'), isTrue);
      expect(m('(ou=people)'), isFalse);
      expect(m('(:dn:2.5.13.2:=PEOPLE)'), isTrue);
      expect(m('(cn:caseExactMatch:=Ana Silva)'), isTrue);
      expect(m('(cn:2.5.13.5:=ana silva)'), isFalse);
      expect(m('(cn:1.2.3.4:=x)'), isFalse); // unknown rule: Undefined
      expect(d.evaluator.evaluate(parseQuery('(cn:1.2.3.4:=x)'), ana), isNull);
      expect(d.evaluator.evaluate(parseQuery('(!(cn:1.2.3.4:=x))'), ana), isNull);
    });

    test('custom matching rule', () {
      d.matchingRules['9.9.9'] = (dir, entry, attr, value) => entry.getString(attr!)?.length == int.parse(utf8.decode(value));
      expect(m('(cn:9.9.9:=9)'), isTrue);
    });
  });

  group('InMemoryDirectory', () {
    late InMemoryDirectory d;
    setUp(() => d = sampleDirectory());

    test('names keep their case, lookups do not', () {
      var e = d.getEntry('cn=ana silva,ou=people,dc=example,dc=com')!;
      expect(e.dn, 'CN=Ana Silva,OU=People,DC=example,DC=com');
      expect(e.get('samaccountname')!.name, 'sAMAccountName');
      expect(e.hasAttribute('createTimestamp'), isTrue);
    });

    test('add rules', () {
      expect(() => d.add(LdapEntry('cn=x,ou=nope,DC=example,DC=com')),
          throwsA(isA<LdapServerException>()
              .having((e) => e.resultCode, 'code', ResultCode.NO_SUCH_OBJECT)
              .having((e) => e.matchedDn, 'matched', 'DC=example,DC=com')));
      expect(() => d.add(LdapEntry('cn=bruno,ou=people,dc=example,dc=com')),
          throwsA(isA<LdapServerException>().having((e) => e.resultCode, 'code', ResultCode.ENTRY_ALREADY_EXISTS)));
      expect(() => d.add(LdapEntry('dc=other')), throwsA(isA<LdapServerException>()));
      d.add(LdapEntry('cn=Novo,OU=People,DC=example,DC=com', {'sn': 'N'}));
      expect(d.getEntry('cn=novo,ou=people,dc=example,dc=com')!.getString('cn'), 'Novo'); // RDN value added
    });

    test('modify add / delete / replace / increment and errors', () {
      var dn = 'CN=Bruno,OU=People,DC=example,DC=com';
      d.modify(dn, [
        Modification.add('mail', ['b@x', 'c@x']),
        Modification.replace('employeeNumber', ['1']),
        Modification.increment('employeeNumber', ['5']),
        Modification.delete('mail', ['C@X']),
      ]);
      var e = d.getEntry(dn)!;
      expect(e.getStrings('mail'), ['b@x']);
      expect(e.getString('employeeNumber'), '6');
      expect(() => d.modify(dn, [Modification.add('mail', ['B@x'])]),
          throwsA(isA<LdapServerException>().having((e) => e.resultCode, 'code', ResultCode.ATTRIBUTE_OR_VALUE_EXISTS)));
      expect(() => d.modify(dn, [Modification.delete('title', [])]),
          throwsA(isA<LdapServerException>().having((e) => e.resultCode, 'code', ResultCode.NO_SUCH_ATTRIBUTE)));
      expect(() => d.modify(dn, [Modification.delete('cn', [])]),
          throwsA(isA<LdapServerException>().having((e) => e.resultCode, 'code', ResultCode.NOT_ALLOWED_ON_RDN)));
      // atomic: the failed modify above did not apply anything
      expect(d.getEntry(dn)!.getString('cn'), 'Bruno');
      d.modify(dn, [Modification.replace('mail', [])]);
      expect(d.getEntry(dn)!.hasAttribute('mail'), isFalse);
    });

    test('delete and modifyDn (subtree move)', () {
      expect(() => d.delete('OU=People,DC=example,DC=com'),
          throwsA(isA<LdapServerException>().having((e) => e.resultCode, 'code', ResultCode.NOT_ALLOWED_ON_NONLEAF)));
      var newDn = d.modifyDn('OU=People,DC=example,DC=com', 'OU=Pessoas', newSuperior: 'OU=Groups,DC=example,DC=com');
      expect(newDn, 'OU=Pessoas,OU=Groups,DC=example,DC=com');
      var ana = d.getEntry('CN=Ana Silva,OU=Pessoas,OU=Groups,DC=example,DC=com')!;
      expect(ana.dn, 'CN=Ana Silva,OU=Pessoas,OU=Groups,DC=example,DC=com');
      expect(d.getEntry(newDn)!.getStrings('ou'), ['Pessoas']);
      d.modifyDn(ana.dn, 'cn=Ana S', deleteOldRdn: false);
      expect(d.getEntry('cn=Ana S,OU=Pessoas,OU=Groups,DC=example,DC=com')!.getStrings('cn'), ['Ana Silva', 'Ana S']);
      d.delete('OU=Pessoas,OU=Groups,DC=example,DC=com', subtree: true);
      expect(d.entryExists('cn=bruno,ou=pessoas,ou=groups,dc=example,dc=com'), isFalse);
    });

    test('search scopes, size limit and attribute selection', () {
      expect(d.search('dc=example,dc=com').length, 7);
      expect(d.search('dc=example,dc=com', scope: SearchScope.ONE_LEVEL).length, 2);
      expect(d.search('dc=example,dc=com', scope: SearchScope.BASE_LEVEL).length, 1);
      expect(d.search('dc=example,dc=com', scope: SearchScope.SUBORDINATE_SUBTREE).length, 6);
      expect(d.search('dc=example,dc=com', sizeLimit: 3).length, 3);
      var ana = d.search('ou=people,dc=example,dc=com', filter: '(sAMAccountName=ana)', attributes: ['CN', 'mail']).single;
      expect(ana.attributeNames, ['cn']);
      var all = d.search('ou=people,dc=example,dc=com', filter: '(sAMAccountName=ana)').single;
      expect(all.hasAttribute('createTimestamp'), isFalse);
      var op = d.search('ou=people,dc=example,dc=com', filter: '(sAMAccountName=ana)', attributes: ['*', '+']).single;
      expect(op.hasAttribute('createTimestamp'), isTrue);
      expect(op.getString('entryDN'), 'CN=Ana Silva,OU=People,DC=example,DC=com');
      expect(op.getString('hasSubordinates'), 'FALSE');
      var none = d.search('ou=people,dc=example,dc=com', filter: '(sAMAccountName=ana)', attributes: ['1.1']).single;
      expect(none.attributes, isEmpty);
      expect(() => d.search('ou=x,dc=example,dc=com'),
          throwsA(isA<LdapServerException>().having((e) => e.resultCode, 'code', ResultCode.NO_SUCH_OBJECT)));
      var root = d.search('', scope: SearchScope.BASE_LEVEL).single;
      expect(root.getStrings('namingContexts'), ['DC=example,DC=com']);
    });

    test('compare, passwords, LDIF export / import', () {
      expect(d.compare('CN=Bruno,OU=People,DC=example,DC=com', 'samaccountname', 'BRUNO'), isTrue);
      expect(d.compare('CN=Bruno,OU=People,DC=example,DC=com', 'samaccountname', 'x'), isFalse);
      d.modify('CN=Bruno,OU=People,DC=example,DC=com', [Modification.replace('userPassword', ['S3cret'])]);
      expect(d.checkPassword('cn=bruno,ou=people,dc=example,dc=com', utf8.encode('S3cret')), isTrue);
      expect(d.checkPassword('cn=bruno,ou=people,dc=example,dc=com', utf8.encode('s3cret')), isFalse);
      var copy = InMemoryDirectory(baseDns: ['dc=example,dc=com']);
      expect(copy.importLdif(d.exportLdif()), d.entryCount);
      expect(copy.getEntry('CN=Ana Silva,OU=People,DC=example,DC=com')!.getString('description'), 'Primeira  conta');
    });
  });
}
