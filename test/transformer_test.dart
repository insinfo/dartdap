@Tags(['unit'])
library;

import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/server.dart';
import 'package:dartdap_plus/src/protocol/ldap_protocol.dart';
import 'package:test/test.dart';

/// The bytes of a search result entry with one [value].
Uint8List _entry(int messageId, String dn, List<int> value) {
  var attribute = ASN1Sequence()
    ..add(ASN1OctetString('cn'))
    ..add(ASN1Set()..add(ASN1OctetString(Uint8List.fromList(value))));
  var op = ASN1Sequence(tag: SEARCH_RESULT_ENTRY)
    ..add(ASN1OctetString(dn))
    ..add(ASN1Sequence()..add(attribute));
  var message = ASN1Sequence()
    ..add(ASN1Integer.fromInt(messageId))
    ..add(op);
  return Uint8List.fromList(message.encodedBytes);
}

/// `id:dn:length of the value` of every message read from [chunks].
Future<List<String>> _read(Iterable<Uint8List> chunks) =>
    Stream.fromIterable(chunks).transform(createLdapTransformer()).map((m) {
      var entry = (ResponseHandler.handleResponse(m) as SearchResultEntry).searchEntry;
      var value = entry.attributes['cn']!.values.first as ASN1OctetString;
      return '${m.messageId}:${entry.dn}:${value.octets.length}';
    }).toList();

/// Counts how many times the library turned the request into text.
class _CountingObject extends ASN1OctetString {
  _CountingObject() : super('x');
  static int count = 0;

  @override
  String toString() {
    count++;
    return super.toString();
  }
}

class _CountingControl extends Control {
  @override
  String get oid => '1.2.3.4.5';

  @override
  ASN1Sequence toASN1() => startSequence()..add(_CountingObject());
}

void main() {
  group('createLdapTransformer', () {
    // 200 and 70000 use the long form of the BER length
    var messages = [
      _entry(2, 'cn=a', List.filled(3, 65)),
      _entry(3, 'cn=b', List.filled(200, 66)),
      _entry(4, 'cn=c', List.filled(1, 67)),
    ];
    var expected = ['2:cn=a:3', '3:cn=b:200', '4:cn=c:1'];
    var bytes = Uint8List.fromList([for (var m in messages) ...m]);

    test('several messages in one chunk', () async {
      expect(await _read([bytes]), expected);
    });

    test('chunks of every size, down to one byte', () async {
      for (var size = 1; size <= bytes.length; size++) {
        var chunks = [
          for (var i = 0; i < bytes.length; i += size)
            Uint8List.fromList(bytes.sublist(i, i + size > bytes.length ? bytes.length : i + size))
        ];
        expect(await _read(chunks), expected, reason: 'chunk size $size');
      }
    });

    test('a chunk that is a view of a larger buffer', () async {
      var larger = Uint8List(bytes.length + 20)..setRange(10, 10 + bytes.length, bytes);
      expect(await _read([Uint8List.sublistView(larger, 10, 10 + bytes.length)]), expected);
    });

    test('a large value in many chunks', () async {
      var large = _entry(5, 'cn=photo', List.filled(3 * 1024 * 1024, 1));
      var chunks = [
        for (var i = 0; i < large.length; i += 1024)
          Uint8List.sublistView(large, i, i + 1024 > large.length ? large.length : i + 1024)
      ];
      expect(await _read([...chunks, messages.first]), ['5:cn=photo:${3 * 1024 * 1024}', '2:cn=a:3']);
    });
  });

  test('a search does not build log texts when the logging is off', () async {
    const base = 'dc=example,dc=com';
    var directory = InMemoryDirectory(baseDns: [base]);
    directory.add(LdapEntry(base, {'objectClass': ['top', 'domain'], 'dc': 'example'}));
    for (var i = 0; i < 50; i++) {
      directory.add(LdapEntry('uid=u$i,$base', {'objectClass': ['top', 'account'], 'uid': 'u$i'}));
    }
    var server = LdapServer(directory);
    await server.listen();
    addTearDown(server.close);
    var ldap = LdapConnection(host: '127.0.0.1', port: server.port!, ssl: false);
    await ldap.open();
    addTearDown(ldap.close);

    _CountingObject.count = 0;
    var result = await ldap.search(DN(base), Filter.present('uid'), ['uid'], controls: [_CountingControl()]);
    expect(await result.stream.length, 50);
    expect(_CountingObject.count, 0);
  });
}
