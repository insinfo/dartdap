/// Schema (RFC 4512): parsing, the bundled schemas, schema checking,
/// schema aware matching and the subschema subentry, directly and over the
/// wire (plain LDAP and LDAPS).
@Tags(['unit'])
library;

import 'dart:io';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/server.dart';
import 'package:test/test.dart';

const base = 'dc=example,dc=com';

Matcher failsWith(int code) =>
    throwsA(isA<LdapServerException>().having((e) => e.resultCode, 'resultCode', code));

InMemoryDirectory directory({Schema? schema}) {
  var d = InMemoryDirectory(baseDns: [base], schema: schema ?? Schema.standard());
  d.importLdif('''
dn: $base
objectClass: top
objectClass: domain
dc: example

dn: ou=people,$base
objectClass: organizationalUnit
ou: people

dn: cn=Ana Silva,ou=people,$base
objectClass: inetOrgPerson
cn: Ana Silva
sn: Silva
uid: ana
mail: Ana@Example.com
telephoneNumber: +55 22 1234-5678
labeledURI: http://Example.com/ana
''');
  return d;
}

void main() {
  group('parsing', () {
    test('RFC 4512 definitions: names, quotes, lists, lengths, flags and extensions', () {
      var a = AttributeTypeDefinition.parse(
          r"( 1.2.3.4 NAME ( 'foo' 'fooAlias' ) DESC 'it\27s a test' SUP name EQUALITY caseExactMatch "
          r"SYNTAX '1.3.6.1.4.1.1466.115.121.1.15{64}' SINGLE-VALUE NO-USER-MODIFICATION USAGE directoryOperation "
          r"X-ORIGIN ( 'here' 'there' ) )");
      expect(a.oid, '1.2.3.4');
      expect(a.names, ['foo', 'fooAlias']);
      expect(a.description, "it's a test");
      expect(a.superior, 'name');
      expect(a.equality, 'caseExactMatch');
      expect(a.syntax, '1.3.6.1.4.1.1466.115.121.1.15');
      expect(a.syntaxLength, 64);
      expect(a.singleValue, isTrue);
      expect(a.noUserModification, isTrue);
      expect(a.usage, AttributeUsage.directoryOperation);
      expect(a.extensions['X-ORIGIN'], ['here', 'there']);
      // round trip
      var again = AttributeTypeDefinition.parse(a.definition);
      expect(again.definition, a.definition);

      var oc = ObjectClassDefinition.parse(r"( 1.2.3.5 NAME 'thing' SUP ( top $ other ) AUXILIARY MUST cn MAY ( sn $ foo ) )");
      expect(oc.superiors, ['top', 'other']);
      expect(oc.kind, ObjectClassKind.auxiliary);
      expect(oc.must, ['cn']);
      expect(oc.may, ['sn', 'foo']);
      expect(ObjectClassDefinition.parse(oc.definition).definition, oc.definition);

      expect(() => AttributeTypeDefinition.parse("( 1.2 NAME 'x'"), throwsA(isA<SchemaException>()));
    });

    test('OpenLDAP schema files with macros, comments and continuation lines', () {
      var s = Schema.standard();
      s.addDefinitions(r'''
# a comment
objectidentifier MyOID 1.3.6.1.4.1.99999
objectidentifier MyAttrs MyOID:1
attributetype ( MyAttrs:1 NAME 'favouriteColour'
	DESC 'a colour'
	EQUALITY caseIgnoreMatch
	SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )
objectclass ( MyOID:2.1 NAME 'colourful' SUP top AUXILIARY
	MAY favouriteColour )
''');
      expect(s.attributeType('favouriteColour')!.oid, '1.3.6.1.4.1.99999.1.1');
      expect(s.objectClass('colourful')!.oid, '1.3.6.1.4.1.99999.2.1');
      expect(s.validate(), isEmpty);
    });

    test('LDIF subschema entries, cn=config olc* values and the LDIF export', () {
      var s = Schema.parse(r'''
dn: cn={4}test,cn=schema,cn=config
objectClass: olcSchemaConfig
cn: {4}test
olcAttributeTypes: {0}( 1.9.1 NAME 'a1' SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )
olcObjectClasses: {0}( 1.9.2 NAME 'c1' SUP top STRUCTURAL MUST a1 )
''');
      expect(s.attributeType('A1')!.singleValue, isTrue);
      expect(s.objectClass('c1')!.must, ['a1']);

      var std = Schema.standard();
      var copy = Schema.parse(std.toLdif());
      expect(copy.attributeTypes.length, std.attributeTypes.length);
      expect(copy.objectClasses.length, std.objectClasses.length);
      expect(copy.attributeType('cn')!.definition, std.attributeType('cn')!.definition);
    });
  });

  group('bundled schemas', () {
    test('standard schema is consistent and resolves inheritance', () {
      var s = Schema.standard();
      expect(s.validate(), isEmpty);
      expect(s.attributeType('commonName'), same(s.attributeType('cn')));
      expect(s.equalityRule('cn'), 'caseIgnoreMatch'); // inherited from name
      expect(s.syntaxOf('cn'), LdapSyntaxes.directoryString);
      expect(s.isOperational('createTimestamp'), isTrue);
      expect(s.structuralClass(['top', 'person', 'inetOrgPerson'])!.name, 'inetOrgPerson');
      expect(s.structuralClass(['person', 'organizationalUnit']), isNull);
      expect(s.requiredAttributes(['inetOrgPerson']), containsAll(['sn', 'cn', 'objectClass']));
      expect(s.allowedAttributes(['inetOrgPerson']), containsAll(['mail', 'uid', 'telephoneNumber', 'title']));
    });

    test('Active Directory subset', () {
      var s = Schema.activeDirectory();
      expect(s.validate(), isEmpty);
      for (var c in [
        'top', 'person', 'organizationalPerson', 'user', 'group', 'organizationalUnit', 'container', //
        'computer', 'contact', 'domainDNS', 'builtinDomain', 'inetOrgPerson',
      ]) {
        expect(s.objectClass(c), isNotNull, reason: c);
      }
      expect(s.attributeType('sAMAccountName')!.oid, '1.2.840.113556.1.4.221');
      expect(s.attributeType('objectGUID')!.noUserModification, isTrue);
      expect(s.attributeType('tokenGroups')!.isOperational, isTrue);
      expect(s.syntaxOf('pwdLastSet'), LdapSyntaxes.adLargeInteger);
      expect(s.isSingleValued('cn'), isTrue);
      // system auxiliary classes are published as DIT content rules
      expect(s.ditContentRule('user')!.auxiliaryClasses, containsAll(['securityPrincipal', 'mailRecipient']));
      expect(s.requiredAttributes(['top', 'person', 'organizationalPerson', 'user']),
          containsAll(['sAMAccountName', 'objectSid', 'objectCategory', 'nTSecurityDescriptor', 'instanceType']));
      expect(s.allowedAttributes(['user']), containsAll(['unicodePwd', 'userAccountControl', 'memberOf', 'mail']));
      expect(ActiveDirectorySchemaInfo.objectClass('user')!.defaultObjectCategory, 'Person');
      expect(ActiveDirectorySchemaInfo.attribute('memberOf')!.linkId, 3);
      expect(ActiveDirectorySchemaInfo.attribute('cn')!.rangeUpper, 64);
    });
  });

  group('schema checking', () {
    late InMemoryDirectory d;
    setUp(() => d = directory());

    LdapEntry person(String cn, [Map<String, Object> extra = const {}]) =>
        LdapEntry('cn=$cn,ou=people,$base', {'objectClass': 'person', 'sn': cn, ...extra});

    test('valid entries are accepted', () {
      d.add(person('Bruno', {'description': 'x', 'telephoneNumber': '123'}));
      d.add(LdapEntry('cn=g,ou=people,$base',
          {'objectClass': 'groupOfNames', 'member': 'cn=Bruno,ou=people,$base'}));
      d.add(LdapEntry('uid=px,ou=people,$base', {
        'objectClass': ['account', 'posixAccount'],
        'cn': 'px',
        'uidNumber': '1000',
        'gidNumber': '1000',
        'homeDirectory': '/home/px',
      }));
      expect(d.entryCount, 6);
    });

    test('object class violations', () {
      expect(() => d.add(LdapEntry('cn=x,ou=people,$base', {'cn': 'x'})), failsWith(ResultCode.OBJECT_CLASS_VIOLATION));
      expect(() => d.add(LdapEntry('cn=x,ou=people,$base', {'objectClass': 'unknownClass', 'cn': 'x'})),
          failsWith(ResultCode.OBJECT_CLASS_VIOLATION));
      // missing MUST (person requires sn)
      expect(() => d.add(LdapEntry('cn=x,ou=people,$base', {'objectClass': 'person'})),
          throwsA(isA<LdapServerException>()
              .having((e) => e.resultCode, 'code', ResultCode.OBJECT_CLASS_VIOLATION)
              .having((e) => e.message, 'message', contains("requires attribute 'sn'"))));
      // attribute not allowed
      expect(() => d.add(person('x', {'mail': 'x@y'})), failsWith(ResultCode.OBJECT_CLASS_VIOLATION));
      // no structural class / two structural chains
      expect(() => d.add(LdapEntry('cn=x,ou=people,$base', {'objectClass': ['top', 'dcObject'], 'dc': 'x', 'cn': 'x'})),
          failsWith(ResultCode.OBJECT_CLASS_VIOLATION));
      expect(
          () => d.add(LdapEntry('cn=x,ou=people,$base',
              {'objectClass': ['person', 'organizationalRole'], 'sn': 'x'})),
          failsWith(ResultCode.OBJECT_CLASS_VIOLATION));
      // extensibleObject allows any defined attribute
      d.add(person('ext', {'objectClass': ['person', 'extensibleObject'], 'mail': 'x@y', 'uid': 'ext'}));
    });

    test('undefined attributes, single-valued attributes and syntaxes', () {
      expect(() => d.add(person('x', {'favouriteColour': 'blue'})), failsWith(ResultCode.UNDEFINED_ATTRIBUTE_TYPE));
      var acct = {
        'objectClass': ['account', 'posixAccount'],
        'cn': 'p',
        'gidNumber': '1',
        'homeDirectory': '/h',
      };
      expect(() => d.add(LdapEntry('uid=p,ou=people,$base', {...acct, 'uidNumber': ['1', '2']})),
          failsWith(ResultCode.CONSTRAINT_VIOLATION));
      expect(() => d.add(LdapEntry('uid=p,ou=people,$base', {...acct, 'uidNumber': 'abc'})),
          failsWith(ResultCode.INVALID_ATTRIBUTE_SYNTAX));
      expect(() => d.add(person('x', {'seeAlso': 'not a dn'})), failsWith(ResultCode.INVALID_ATTRIBUTE_SYNTAX));
      expect(() => d.add(person('x', {'objectClass': ['person', 'extensibleObject'], 'c': 'BRA'})),
          failsWith(ResultCode.INVALID_ATTRIBUTE_SYNTAX));
    });

    test('modify: MUST removal, structural change, single value and the RDN', () {
      var dn = 'cn=Ana Silva,ou=people,$base';
      expect(() => d.modify(dn, [Modification.delete('sn', [])]), failsWith(ResultCode.OBJECT_CLASS_VIOLATION));
      expect(() => d.modify(dn, [Modification.replace('objectClass', ['organizationalRole'])]),
          failsWith(ResultCode.OBJECT_CLASS_MODS_PROHIBITED));
      expect(() => d.modify(dn, [Modification.add('displayName', ['a', 'b'])]), failsWith(ResultCode.CONSTRAINT_VIOLATION));
      expect(() => d.modify(dn, [Modification.delete('cn', [])]), failsWith(ResultCode.NOT_ALLOWED_ON_RDN));
      // auxiliary class added with its MUST attribute
      d.modify(dn, [
        Modification.add('objectClass', ['posixAccount']),
        Modification.add('uidNumber', ['1']),
        Modification.add('gidNumber', ['1']),
        Modification.add('homeDirectory', ['/home/ana']),
      ]);
      expect(d.getEntry(dn)!.getString('uidNumber'), '1');
      // the modification is atomic: nothing changed after a failure
      expect(() => d.modify(dn, [Modification.replace('title', ['x']), Modification.add('foo', ['y'])]),
          failsWith(ResultCode.UNDEFINED_ATTRIBUTE_TYPE));
      expect(d.getEntry(dn)!.hasAttribute('title'), isFalse);
    });

    test('modify DN: the new RDN attribute must be allowed', () {
      expect(() => d.modifyDn('cn=Ana Silva,ou=people,$base', 'dc=ana'), failsWith(ResultCode.NAMING_VIOLATION));
      d.modifyDn('cn=Ana Silva,ou=people,$base', 'uid=ana', deleteOldRdn: false);
      expect(d.entryExists('uid=ana,ou=people,$base'), isTrue);
    });

    test('length bounds are only enforced on request', () {
      d.add(person('long', {'objectClass': 'organizationalPerson', 'postalCode': 'x' * 50}));
      d.schemaChecker!.enforceLengthBounds = true;
      expect(() => d.add(person('long2', {'objectClass': 'organizationalPerson', 'postalCode': 'x' * 50})), failsWith(ResultCode.CONSTRAINT_VIOLATION));
    });

    test('no checking with enforceSchema = false, matching still uses the schema', () {
      d.enforceSchema = false;
      d.add(LdapEntry('cn=free,ou=people,$base', {'objectClass': 'whatever', 'foo': 'bar'}));
      expect(d.search(base, filter: '(telephoneNumber=+552212345678)').length, 1);
    });

    test('NO-USER-MODIFICATION is reported by checkClientModifiable', () {
      expect(() => d.checkClientModifiable('createTimestamp'), failsWith(ResultCode.CONSTRAINT_VIOLATION));
      d.checkClientModifiable('description');
    });
  });

  group('schema aware matching', () {
    late InMemoryDirectory d;
    setUp(() {
      d = directory();
      for (var i = 1; i <= 3; i++) {
        d.add(LdapEntry('uid=u$i,ou=people,$base', {
          'objectClass': ['account', 'posixAccount'],
          'cn': 'u$i',
          'uidNumber': '${i * 50}',
          'gidNumber': '1',
          'homeDirectory': '/home/u$i',
        }));
      }
    });

    int count(String filter) => d.search(base, filter: filter).length;

    test('equality rules of the attribute types', () {
      expect(count('(telephoneNumber=+55221234 5678)'), 1); // telephoneNumberMatch
      expect(count('(mail=ana@EXAMPLE.COM)'), 1); // caseIgnoreIA5Match
      expect(count('(labeledURI=http://example.com/ana)'), 0); // caseExactMatch
      expect(count('(labeledURI=http://Example.com/ana)'), 1);
      expect(count('(objectClass=2.16.840.1.113730.3.2.2)'), 1); // OID = name
      expect(count('(uidNumber=0050)'), 1); // integerMatch
    });

    test('ordering and substrings', () {
      expect(count('(uidNumber>=100)'), 2);
      expect(count('(uidNumber<=99)'), 1);
      expect(count('(createTimestamp>=19700101000000Z)'), greaterThan(4));
      expect(count('(telephoneNumber=*1234-56*)'), 1);
      expect(count('(cn=ana*)'), 1);
    });

    test('approximate match uses Soundex words', () {
      expect(count('(cn~=Anna Silvaa)'), 1);
      expect(count('(cn~=Bruno)'), 0);
      expect(ApproximateMatch.soundex('Robert'), ApproximateMatch.soundex('Rupert'));
    });
  });

  group('subschema subentry', () {
    test('published at cn=Subschema and referenced by the root DSE and entries', () {
      var d = directory();
      expect(d.rootDse.getString('subschemaSubentry'), 'cn=Subschema');
      var sub = d.search('cn=Subschema', scope: SearchScope.BASE_LEVEL, filter: '(objectClass=subschema)',
          attributes: ['objectClasses', 'attributeTypes']);
      expect(sub.single.getStrings('objectClasses'), contains(startsWith("( 2.5.6.6 NAME 'person'")));
      expect(sub.single.getStrings('attributeTypes').length, Schema.standard().attributeTypes.length);
      // operational: not returned with '*'
      var plain = d.search('cn=Subschema', scope: SearchScope.BASE_LEVEL, attributes: ['*']).single;
      expect(plain.hasAttribute('attributeTypes'), isFalse);
      var e = d.search(base, scope: SearchScope.BASE_LEVEL, attributes: ['+']).single;
      expect(e.getString('subschemaSubentry'), 'cn=Subschema');
      expect(d.search(base, scope: SearchScope.BASE_LEVEL, attributes: ['*']).single.hasAttribute('subschemaSubentry'),
          isFalse);
    });

    test('no subschema without a schema', () {
      var d = InMemoryDirectory(baseDns: [base]);
      expect(d.rootDse.hasAttribute('subschemaSubentry'), isFalse);
      expect(() => d.search('cn=Subschema', scope: SearchScope.BASE_LEVEL), failsWith(ResultCode.NO_SUCH_OBJECT));
    });
  });

  group('over the wire', () {
    late LdapServer server;
    late SelfSignedCertificate cert;

    setUpAll(() => cert = SelfSignedCertificate.generate(commonName: 'localhost'));

    setUp(() async {
      server = LdapServer(directory(), additionalBindCredentials: {'cn=admin,$base': 'secret'});
      await server.listen();
      await server.listenSecure(cert.securityContext());
    });
    tearDown(() => server.close());

    Future<LdapConnection> connect(bool ssl) async {
      var c = LdapConnection(
          host: '127.0.0.1',
          port: ssl ? server.securePort! : server.port!,
          ssl: ssl,
          bindDN: DN('cn=admin,$base'),
          password: 'secret',
          badCertificateHandler: (X509Certificate c) => true);
      await c.open();
      await c.bind();
      return c;
    }

    for (var ssl in [false, true]) {
      test('schema errors reach the client (ssl=$ssl)', () async {
        var c = await connect(ssl);
        await expectLater(c.add(DN('cn=x,ou=people,$base'), {'objectClass': 'person'}),
            throwsA(isA<LdapResultObjectClassViolationException>()));
        await expectLater(c.add(DN('cn=x,ou=people,$base'), {'objectClass': 'person', 'sn': 'x', 'colour': 'red'}),
            throwsA(isA<LdapResultUndefinedAttributeTypeException>()));
        await expectLater(
            c.add(DN('cn=x,ou=people,$base'), {'objectClass': 'person', 'sn': 'x', 'seeAlso': 'bad'}),
            throwsA(isA<LdapResultInvalidAttributeSyntaxException>()));
        // NO-USER-MODIFICATION
        await expectLater(
            c.add(DN('cn=x,ou=people,$base'),
                {'objectClass': 'person', 'sn': 'x', 'createTimestamp': '20200101000000Z'}),
            throwsA(isA<LdapResultConstraintViolationException>()));
        await expectLater(
            c.modify(DN('cn=Ana Silva,ou=people,$base'), [Modification.replace('objectClass', ['person', 'organizationalUnit'])]),
            throwsA(isA<LdapResultObjectClassViolationException>()));
        await c.add(DN('cn=x,ou=people,$base'), {'objectClass': 'person', 'sn': 'x'});
        await c.close();
      });

      test('the client reads the subschema (ssl=$ssl)', () async {
        var c = await connect(ssl);
        var root = await (await c.search(DN(''), Filter.present('objectClass'), ['subschemaSubentry'],
                scope: SearchScope.BASE_LEVEL))
            .stream
            .toList();
        var dn = (root.single.attributes['subschemaSubentry']!.values.single as ASN1OctetString).utf8StringValue;
        var sub = await (await c.search(DN(dn), Filter.equals('objectClass', 'subschema'), ['objectClasses', 'attributeTypes'],
                scope: SearchScope.BASE_LEVEL))
            .stream
            .toList();
        var classes = sub.single.attributes['objectClasses']!.values.map((v) => (v as ASN1OctetString).utf8StringValue);
        var parsed = Schema.parse(
            [for (var v in classes) 'objectClasses: $v', for (var v in sub.single.attributes['attributeTypes']!.values) 'attributeTypes: ${(v as ASN1OctetString).utf8StringValue}'].join('\n'));
        expect(parsed.objectClass('inetOrgPerson')!.superiors, ['organizationalPerson']);
        expect(parsed.validate().where((p) => !p.contains('matching rule')), isEmpty);
        await c.close();
      });
    }
  });
}
