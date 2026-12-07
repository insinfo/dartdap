/// Unit tests for request controls on non-search operations, the generic
/// control and the Active Directory policy hints control.
///
/// The control encodings were checked against the JDK JNDI LDAP provider
/// (com.sun.jndi.ldap.LdapClient.encodeControls with BasicControl).
///
/// The "wire" group starts a fake LDAP server on a loopback socket, so no
/// real directory server is needed.
@Tags(['unit'])
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/dartdap_plus.dart';
import 'package:dartdap_plus/src/protocol/ldap_protocol.dart';
import 'package:test/test.dart';

String hex(List<int> b) =>
    b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();

// JNDI: [0] Controls containing PolicyHints (1.2.840.113556.1.4.2239)
const policyHintsControlsHex = 'a025'
    '3023'
    '0417312e322e3834302e3131333535362e312e342e32323339'
    '0101ff'
    '04053003020101';

// JNDI: [0] Controls containing PolicyHints deprecated OID (...2066)
const policyHintsDeprecatedControlsHex = 'a025'
    '3023'
    '0417312e322e3834302e3131333535362e312e342e32303636'
    '0101ff'
    '04053003020101';

// JNDI: [0] Controls containing 1.2.840.113556.1.4.417, not critical, no value
const showDeletedControlsHex =
    'a01a30180416312e322e3834302e3131333535362e312e342e343137';

void main() {
  group('PolicyHintsControl', () {
    test('value is SEQUENCE { INTEGER 1 }', () {
      expect(hex(PolicyHintsControl().value), equals('3003020101'));
      expect(
          hex(PolicyHintsControl(enforce: false).value), equals('3003020100'));
    });

    test('defaults: current OID, critical', () {
      var c = PolicyHintsControl();
      expect(c.oid, equals('1.2.840.113556.1.4.2239'));
      expect(c.oid, equals(PolicyHintsControl.OID));
      expect(c.isCritical, isTrue);
      expect(hex(c.toASN1().encodedBytes),
          equals(policyHintsControlsHex.substring(4)));
    });

    test('deprecated OID', () {
      var c = PolicyHintsControl.deprecated();
      expect(c.oid, equals('1.2.840.113556.1.4.2066'));
      expect(c.oid, equals(PolicyHintsControl.DEPRECATED_OID));
      expect(hex(c.toASN1().encodedBytes),
          equals(policyHintsDeprecatedControlsHex.substring(4)));
    });

    test('non critical', () {
      var c = PolicyHintsControl(isCritical: false);
      expect(
          hex(c.toASN1().encodedBytes),
          equals('3020'
              '0417312e322e3834302e3131333535362e312e342e32323339'
              '04053003020101'));
    });
  });

  group('GenericControl / Control.raw', () {
    test('no value, not critical', () {
      var c = Control.raw('1.2.840.113556.1.4.417');
      expect(c, isA<GenericControl>());
      expect(c.isCritical, isFalse);
      expect(hex(c.toASN1().encodedBytes),
          equals(showDeletedControlsHex.substring(4)));
    });

    test('same bytes as PolicyHintsControl when built by hand', () {
      var c = Control.raw(PolicyHintsControl.OID,
          critical: true, value: [0x30, 0x03, 0x02, 0x01, 0x01]);
      expect(hex(c.toASN1().encodedBytes),
          equals(hex(PolicyHintsControl().toASN1().encodedBytes)));
    });

    test('empty value is an empty OCTET STRING', () {
      var c = GenericControl('1.2.3', value: const []);
      expect(hex(c.toASN1().encodedBytes),
          equals('3009040531 2e322e33 0400'.replaceAll(' ', '')));
    });
  });

  group('LDAPMessage with controls', () {
    // unicodePwd value for password "A": UTF-16LE of '"A"'
    final pwd = [0x22, 0x00, 0x41, 0x00, 0x22, 0x00];

    test('modify (replace unicodePwd) + PolicyHintsControl', () {
      var m = LDAPMessage(
          5,
          ModifyRequest(DN('cn=u,dc=x'), [
            Modification.replace('unicodePwd', [pwd])
          ]),
          [PolicyHintsControl()]);
      expect(
          hex(m.toBytes()),
          equals('3056' // LDAPMessage
              '020105' // messageID 5
              '662a' // [APPLICATION 6] ModifyRequest
              '0409636e3d752c64633d78' // object 'cn=u,dc=x'
              '301d' // changes
              '301b' // change
              '0a0102' // replace
              '3016' // PartialAttribute
              '040a756e69636f6465507764' // 'unicodePwd'
              '3108' // vals
              '0406220041002200'
              '$policyHintsControlsHex')); // [0] Controls
    });

    test('add + generic control', () {
      var m = LDAPMessage(
          7,
          AddRequest(DN('cn=u,dc=x'), Attribute.newAttributeMap({'cn': 'u'})),
          [Control.raw('1.2.840.113556.1.4.417')]);
      expect(
          hex(m.toBytes()),
          equals('3039'
              '020107'
              '6818' // [APPLICATION 8] AddRequest
              '0409636e3d752c64633d78'
              '300b'
              '3009'
              '0402636e'
              '3103'
              '040175'
              '$showDeletedControlsHex'));
    });

    test('delete + two controls (order preserved)', () {
      var m = LDAPMessage(9, DeleteRequest(DN('cn=u,dc=x')),
          [Control.raw('1.2.840.113556.1.4.417'), PolicyHintsControl()]);
      expect(
          hex(m.toBytes()),
          equals('304f'
              '020109'
              '4a09636e3d752c64633d78' // [APPLICATION 10] DelRequest
              'a03f'
              '${showDeletedControlsHex.substring(4)}'
              '${policyHintsControlsHex.substring(4)}'));
    });

    test('no controls: no [0] element (unchanged encoding)', () {
      var m = LDAPMessage(9, DeleteRequest(DN('cn=u,dc=x')));
      expect(hex(m.toBytes()), equals('300e020109' '4a09636e3d752c64633d78'));
    });
  });

  group('wire: controls sent by LdapConnection / LdapConnectionPool', () {
    late _FakeLdapServer server;

    setUp(() async {
      server = await _FakeLdapServer.start();
    });

    tearDown(() async {
      await server.close();
    });

    final dn = DN('cn=u,dc=x');
    final controls = <Control>[PolicyHintsControl()];

    Future<void> checkAll(Ldap ldap) async {
      Future<void> check(int requestTag, Future<LdapResult> Function() op,
          {bool withControls = true}) async {
        var before = server.requests.length;
        await op();
        var req = server.requests[before];
        expect(req.protocolTag, equals(requestTag));
        expect(req.controlsHex,
            equals(withControls ? policyHintsControlsHex : ''));
      }

      await check(BIND_REQUEST,
          () => ldap.bind(dn: dn, password: 'secret', controls: controls));
      await check(
          MODIFY_REQUEST,
          () => ldap.modify(
              dn,
              [
                Modification.replace('unicodePwd', [
                  [0x22, 0x00, 0x22, 0x00]
                ])
              ],
              controls: controls));
      await check(
          ADD_REQUEST, () => ldap.add(dn, {'cn': 'u'}, controls: controls));
      await check(DELETE_REQUEST, () => ldap.delete(dn, controls: controls));
      await check(MODIFY_DN_REQUEST,
          () => ldap.modifyDN(dn, DN('cn=v'), controls: controls));
      await check(COMPARE_REQUEST,
          () => ldap.compare(dn, 'cn', 'u', controls: controls));
      // backwards compatible: no controls -> no [0] element
      await check(
          MODIFY_REQUEST,
          () => ldap.modify(dn, [
                Modification.replace('cn', ['u'])
              ]),
          withControls: false);
      await check(DELETE_REQUEST, () => ldap.delete(dn), withControls: false);
    }

    test('LdapConnection', () async {
      var c = LdapConnection(host: '127.0.0.1', port: server.port);
      await c.open();
      try {
        await checkAll(c);
      } finally {
        await c.close();
      }
    });

    test('LdapConnectionPool', () async {
      var pool = LdapConnectionPool(
          LdapConnection(host: '127.0.0.1', port: server.port),
          poolSize: 1);
      try {
        await checkAll(pool);
      } finally {
        await pool.destroy();
      }
    });
  });
}

class _Request {
  final int protocolTag;
  final String controlsHex;
  _Request(this.protocolTag, this.controlsHex);
}

/// Minimal LDAP server: records each request and answers success.
class _FakeLdapServer {
  final ServerSocket _socket;
  final requests = <_Request>[];
  final _clients = <Socket>[];

  _FakeLdapServer(this._socket) {
    _socket.listen((client) {
      _clients.add(client);
      var buf = <int>[];
      client.listen((data) {
        buf.addAll(data);
        while (true) {
          var len = _tlvLength(buf);
          if (len == null || buf.length < len) break;
          var msg = Uint8List.fromList(buf.sublist(0, len));
          buf.removeRange(0, len);
          _handle(client, msg);
        }
      }, onError: (_) {});
    });
  }

  int get port => _socket.port;

  static Future<_FakeLdapServer> start() async =>
      _FakeLdapServer(await ServerSocket.bind(InternetAddress.loopbackIPv4, 0));

  Future<void> close() async {
    for (var c in _clients) {
      c.destroy();
    }
    await _socket.close();
  }

  void _handle(Socket client, Uint8List bytes) {
    var seq = ASN1Sequence.fromBytes(bytes);
    var id = (seq.elements[0] as ASN1Integer).intValue;
    var tag = seq.elements[1].tag;
    if (tag == ABANDON_REQUEST) return; // keep alive: no response
    var controls =
        seq.elements.length > 2 ? hex(seq.elements[2].encodedBytes) : '';
    requests.add(_Request(tag, controls));

    // response op code is request op code + 1, except delete (0x4A -> 0x6B)
    var respTag = tag == DELETE_REQUEST ? DELETE_RESPONSE : tag + 1;
    var rc = tag == COMPARE_REQUEST ? 6 : 0; // compareTrue / success
    var resp = ASN1Sequence(tag: respTag)
      ..add(ASN1Enumerated(rc))
      ..add(ASN1OctetString(''))
      ..add(ASN1OctetString(''));
    var msg = ASN1Sequence()
      ..add(ASN1Integer.fromInt(id))
      ..add(resp);
    client.add(msg.encodedBytes);
  }

  // total length of the BER TLV at the start of [b], or null if incomplete
  static int? _tlvLength(List<int> b) {
    if (b.length < 2) return null;
    var l = b[1];
    if (l < 0x80) return 2 + l;
    var n = l & 0x7f;
    if (b.length < 2 + n) return null;
    var len = 0;
    for (var i = 0; i < n; ++i) {
      len = (len << 8) | b[2 + i];
    }
    return 2 + n + len;
  }
}
