/// Unit tests for the extensible match filter (RFC 4511 section 4.5.1).
///
/// The expected bytes were produced by the JDK JNDI LDAP provider
/// (com.sun.jndi.ldap.Filter.encodeFilterString). JNDI always emits the
/// `dnAttributes [4] BOOLEAN` element, even when it is FALSE (the DEFAULT);
/// dartdap, like the UnboundID LDAP SDK, omits it in that case, so for those
/// filters the trailing `84 01 00` was removed and the outer length reduced
/// by 3.
@Tags(['unit'])
library;

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/dartdap_plus.dart';
import 'package:test/test.dart';

String hex(List<int> b) =>
    b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();

String enc(Filter f) => hex(f.toASN1().encodedBytes);

// '1.2.840.113556.1.4.1941' as an [1] MatchingRuleId
const inChainRule = '8117312e322e3834302e3131333535362e312e342e31393431';

void main() {
  group('Filter.extensible encoding', () {
    test('AD LDAP_MATCHING_RULE_IN_CHAIN on member', () {
      var f = Filter.extensible(
          attributeName: 'member',
          matchingRule: ExtensibleMatchFilter.LDAP_MATCHING_RULE_IN_CHAIN,
          value: 'CN=x,DC=y');
      // JNDI: a92f <rule> 82066d656d626572 8309434e3d782c44433d79 840100
      expect(
          enc(f),
          equals('a92c$inChainRule'
              '82066d656d626572'
              '8309434e3d782c44433d79'));
    });

    test('AD LDAP_MATCHING_RULE_IN_CHAIN on memberOf', () {
      var f = Filter.extensible(
          attributeName: 'memberOf',
          matchingRule: '1.2.840.113556.1.4.1941',
          value: 'CN=Grupo,OU=G,DC=pmro,DC=local');
      expect(
          enc(f),
          equals('a943$inChainRule'
              '82086d656d6265724f66'
              '831e434e3d477275706f2c4f553d472c44433d706d726f2c44433d6c6f63616c'));
    });

    test('attribute + dn + matching rule: (cn:dn:2.4.6.8.10:=valor)', () {
      var f = Filter.extensible(
          attributeName: 'cn',
          matchingRule: '2.4.6.8.10',
          value: 'valor',
          dnAttributes: true);
      expect(
          enc(f),
          equals('a91a810a322e342e362e382e31308202636e'
              '830576616c6f728401ff'));
    });

    test('no attribute: (:dn:2.4.6.8.10:=Dino)', () {
      var f = Filter.extensible(
          matchingRule: '2.4.6.8.10', value: 'Dino', dnAttributes: true);
      expect(enc(f), equals('a915810a322e342e362e382e3130830444696e6f8401ff'));
    });

    test('no matching rule: (o:dn:=Ace Industry)', () {
      var f = Filter.extensible(
          attributeName: 'o', value: 'Ace Industry', dnAttributes: true);
      expect(enc(f), equals('a91482016f830c41636520496e6475737472798401ff'));
    });

    test('descriptor matching rule: (cn:caseExactMatch:=Fred Flintstone)', () {
      var f = Filter.extensible(
          attributeName: 'cn',
          matchingRule: 'caseExactMatch',
          value: 'Fred Flintstone');
      expect(
          enc(f),
          equals('a925810e6361736545786163744d617463688202636e'
              '830f4672656420466c696e7473746f6e65'));
    });

    test('value is sent raw (no RFC 4515 escaping)', () {
      var f = Filter.extensible(
          attributeName: 'cn', matchingRule: '1.2.3', value: 'a(b)');
      expect(enc(f), equals('a9118105312e322e338202636e830461286229'));
    });

    test('non ASCII value is UTF-8 encoded', () {
      var f = Filter.extensible(
          attributeName: 'cn', value: 'José', dnAttributes: true);
      expect(enc(f), equals('a90e8202636e83054a6f73c3a98401ff'));
    });

    test('value types: String, DN, bytes and ASN1OctetString', () {
      var expected = 'a90a82016d8305612c623d63';
      for (var v in <Object>[
        'a,b=c',
        [0x61, 0x2c, 0x62, 0x3d, 0x63],
        ASN1OctetString('a,b=c'),
      ]) {
        expect(enc(Filter.extensible(attributeName: 'm', value: v)),
            equals(expected),
            reason: '$v');
      }
      var dn = DN('CN=x,DC=y');
      expect(
          enc(Filter.extensible(attributeName: 'm', value: dn)),
          equals('a90e82016d83${hex([dn.octetString.octets.length])}'
              '${hex(dn.octetString.octets)}'));
    });

    test('inside and/not', () {
      var f = Filter.and([
        Filter.equals('objectClass', 'group'),
        Filter.not(Filter.extensible(
            attributeName: 'm', matchingRule: '1.2', value: 'v')),
      ]);
      var b = f.toASN1().encodedBytes;
      expect(hex(b), endsWith('a20da90b8103312e3282016d830176'));
    });

    test('requires a matching rule or an attribute name', () {
      expect(() => Filter.extensible(value: 'x'),
          throwsA(isA<LdapUsageException>()));
      expect(
          () => Filter.extensible(
              matchingRule: '', attributeName: '', value: 'x'),
          throwsA(isA<LdapUsageException>()));
    });

    test('rejects unsupported value types', () {
      expect(() => Filter.extensible(attributeName: 'cn', value: 42),
          throwsA(isA<LdapUsageException>()));
    });
  });

  group('extensible match in the string filter parser', () {
    void same(String query, Filter expected) {
      var f = parseQuery(query);
      expect(f, isA<ExtensibleMatchFilter>());
      expect(enc(f), equals(enc(expected)), reason: query);
    }

    test('(member:1.2.840.113556.1.4.1941:=CN=x,DC=y)', () {
      same(
          '(member:1.2.840.113556.1.4.1941:=CN=x,DC=y)',
          Filter.extensible(
              attributeName: 'member',
              matchingRule: '1.2.840.113556.1.4.1941',
              value: 'CN=x,DC=y'));
    });

    test('(memberOf:1.2.840.113556.1.4.1941:=CN=Grupo,OU=G,DC=pmro,DC=local)',
        () {
      same(
          '(memberOf:1.2.840.113556.1.4.1941:=CN=Grupo,OU=G,DC=pmro,DC=local)',
          Filter.extensible(
              attributeName: 'memberOf',
              matchingRule: '1.2.840.113556.1.4.1941',
              value: 'CN=Grupo,OU=G,DC=pmro,DC=local'));
    });

    test('(cn:dn:2.4.6.8.10:=valor)', () {
      same(
          '(cn:dn:2.4.6.8.10:=valor)',
          Filter.extensible(
              attributeName: 'cn',
              matchingRule: '2.4.6.8.10',
              value: 'valor',
              dnAttributes: true));
    });

    test('(cn:DN:=x) - dn is case insensitive, no matching rule', () {
      same(
          '(cn:DN:=x)',
          Filter.extensible(
              attributeName: 'cn', value: 'x', dnAttributes: true));
    });

    test('(:dn:2.4.6.8.10:=Dino) and (:1.2.3:=x) - no attribute', () {
      same(
          '(:dn:2.4.6.8.10:=Dino)',
          Filter.extensible(
              matchingRule: '2.4.6.8.10', value: 'Dino', dnAttributes: true));
      same('(:1.2.3:=x)', Filter.extensible(matchingRule: '1.2.3', value: 'x'));
    });

    test('matching rule descriptor starting with dn', () {
      same(
          '(cn:dnFooMatch:=x)',
          Filter.extensible(
              attributeName: 'cn', matchingRule: 'dnFooMatch', value: 'x'));
    });

    test('RFC 4515 \\XX escapes are decoded', () {
      same(
          '(cn:1.2.3:=a\\28b\\29)',
          Filter.extensible(
              attributeName: 'cn', matchingRule: '1.2.3', value: 'a(b)'));
      same(
          '(cn:dn:=Jos\\c3\\a9)',
          Filter.extensible(
              attributeName: 'cn', value: 'José', dnAttributes: true));
    });

    test('inside compound filters', () {
      var f = parseQuery(
          '(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=CN=x,DC=y))');
      expect(f.filterType, equals(Filter.TYPE_AND));
      expect(f.subFilters[1], isA<ExtensibleMatchFilter>());
      var e = f.subFilters[1] as ExtensibleMatchFilter;
      expect(e.attributeName, equals('member'));
      expect(e.matchingRule, equals('1.2.840.113556.1.4.1941'));
      expect(e.dnAttributes, isFalse);
    });

    test('rejects (:=x) without attribute or matching rule', () {
      expect(() => parseQuery('(:=x)'), throwsA(isA<LdapParseException>()));
    });

    test('other filters still parse as before', () {
      expect(parseQuery('(cn=foo)').filterType, equals(Filter.TYPE_EQUALITY));
      expect(parseQuery('(cn=*)').filterType, equals(Filter.TYPE_PRESENCE));
      expect(parseQuery('(cn=f*o)'), isA<SubstringFilter>());
    });
  });
}
