import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';

import '../control/control.dart';
import '../core/filter.dart';
import '../core/ldap_exception.dart';
import '../core/ldap_result.dart';
import 'ber.dart';
import 'ldap_entry.dart';
import 'server_exception.dart';

/// BER codec helpers used by the LDAP server. Public so that applications
/// can decode / encode protocol elements in their own tests.
class LdapServerCodec {
  // request protocol op tags
  static const bindRequest = 0x60;
  static const unbindRequest = 0x42;
  static const searchRequest = 0x63;
  static const modifyRequest = 0x66;
  static const addRequest = 0x68;
  static const deleteRequest = 0x4A;
  static const modifyDnRequest = 0x6C;
  static const compareRequest = 0x6E;
  static const abandonRequest = 0x50;
  static const extendedRequest = 0x77;

  // response protocol op tags
  static const bindResponse = 0x61;
  static const searchResultEntry = 0x64;
  static const searchResultDone = 0x65;
  static const modifyResponse = 0x67;
  static const addResponse = 0x69;
  static const deleteResponse = 0x6B;
  static const modifyDnResponse = 0x6D;
  static const compareResponse = 0x6F;
  static const extendedResponse = 0x78;

  /// Notice of disconnection (RFC 4511 section 4.4.1).
  static const noticeOfDisconnectionOid = '1.3.6.1.4.1.1466.20036';

  /// Decodes a BER encoded search filter into a [Filter].
  static Filter decodeFilter(BerElement e) {
    try {
      switch (e.tag) {
        case Filter.TYPE_AND:
          return Filter.and(e.children.map(decodeFilter).toList());
        case Filter.TYPE_OR:
          return Filter.or(e.children.map(decodeFilter).toList());
        case Filter.TYPE_NOT:
          return Filter.not(decodeFilter(e.children.single));
        case Filter.TYPE_EQUALITY:
        case Filter.TYPE_GREATER_OR_EQUAL:
        case Filter.TYPE_LESS_OR_EQUAL:
        case Filter.TYPE_APPROXIMATE_MATCH:
          var c = e.children;
          return Filter(e.tag, c[0].asString, ASN1OctetString(Uint8List.fromList(c[1].content)));
        case Filter.TYPE_PRESENCE:
          return Filter.present(e.asString);
        case Filter.TYPE_SUBSTRING:
          var c = e.children;
          String? initial;
          String? fin;
          var any = <String>[];
          for (var s in c[1].children) {
            switch (s.tag) {
              case 0x80:
                initial = s.asString;
                break;
              case 0x81:
                any.add(s.asString);
                break;
              case 0x82:
                fin = s.asString;
                break;
              default:
                throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'bad substring component');
            }
          }
          return SubstringFilter.rfc224(c[0].asString, initial: initial, any: any, finalValue: fin);
        case Filter.TYPE_EXTENSIBLE_MATCH:
          String? rule;
          String? type;
          Uint8List? value;
          var dnAttributes = false;
          for (var s in e.children) {
            switch (s.tag) {
              case 0x81:
                rule = s.asString;
                break;
              case 0x82:
                type = s.asString;
                break;
              case 0x83:
                value = Uint8List.fromList(s.content);
                break;
              case 0x84:
                dnAttributes = s.asBool;
                break;
            }
          }
          if (value == null) {
            throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'extensible match without matchValue');
          }
          return Filter.extensible(
              matchingRule: rule, attributeName: type, value: ASN1OctetString(value), dnAttributes: dnAttributes);
        default:
          throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'unknown filter type 0x${e.tag.toRadixString(16)}');
      }
    } on LdapUsageException catch (x) {
      throw LdapServerException(ResultCode.PROTOCOL_ERROR, x.toString());
    } on BerDecodingException catch (x) {
      throw LdapServerException(ResultCode.PROTOCOL_ERROR, x.message);
    } on RangeError {
      throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'malformed filter');
    } on StateError {
      throw LdapServerException(ResultCode.PROTOCOL_ERROR, 'malformed filter');
    }
  }

  /// Decodes the `[0] Controls` element of an LDAPMessage.
  ///
  /// Known request controls become their classes ([SimplePagedResultsControl],
  /// [PolicyHintsControl]); the others are [GenericControl]s.
  static List<Control> decodeControls(BerElement controls) {
    var result = <Control>[];
    for (var c in controls.children) {
      var parts = c.children;
      var oid = parts[0].asString;
      var critical = false;
      Uint8List? value;
      for (var p in parts.skip(1)) {
        if (p.tag == 0x01) critical = p.asBool;
        if (p.tag == 0x04) value = Uint8List.fromList(p.content);
      }
      result.add(_control(oid, critical, value));
    }
    return result;
  }

  static Control _control(String oid, bool critical, Uint8List? value) {
    try {
      switch (oid) {
        case SimplePagedResultsControl.OID:
          if (value == null) break;
          var s = BerElement.decode(value).children;
          return SimplePagedResultsControl(
              isCritical: critical, size: s[0].asInt, cookie: Uint8List.fromList(s[1].content));
        case PolicyHintsControl.OID:
        case PolicyHintsControl.DEPRECATED_OID:
          var flags = 1;
          if (value != null) flags = BerElement.decode(value).children.first.asInt;
          return oid == PolicyHintsControl.OID
              ? PolicyHintsControl(enforce: flags != 0, isCritical: critical)
              : PolicyHintsControl.deprecated(enforce: flags != 0, isCritical: critical);
      }
    } on Object {
      // fall back to a generic control
    }
    return GenericControl(oid, isCritical: critical, value: value);
  }

  /// Encodes the LDAPResult components into [seq].
  static void addResult(ASN1Sequence seq, int resultCode, String matchedDn, String message,
      List<String> referrals) {
    seq.add(ASN1Enumerated(resultCode));
    seq.add(ASN1OctetString(matchedDn));
    seq.add(ASN1OctetString(message));
    if (referrals.isNotEmpty) {
      var r = ASN1Sequence(tag: 0xA3);
      for (var u in referrals) {
        r.add(ASN1OctetString(u));
      }
      seq.add(r);
    }
  }

  /// Encodes a complete LDAPMessage.
  static Uint8List message(int messageId, ASN1Object op, [List<Control> controls = const []]) {
    var m = ASN1Sequence();
    m.add(ASN1Integer.fromInt(messageId));
    m.add(op);
    if (controls.isNotEmpty) {
      var c = ASN1Sequence(tag: Control.CONTROLS_TAG);
      for (var x in controls) {
        c.add(x.toASN1());
      }
      m.add(c);
    }
    return m.encodedBytes;
  }

  /// Encodes a SearchResultEntry protocol op.
  static ASN1Sequence searchEntry(LdapEntry entry, {bool typesOnly = false}) {
    var seq = ASN1Sequence(tag: searchResultEntry);
    seq.add(ASN1OctetString(entry.dn));
    var attrs = ASN1Sequence();
    for (var a in entry.attributes) {
      var s = ASN1Sequence();
      s.add(ASN1OctetString(a.name));
      var vals = ASN1Set();
      if (!typesOnly) {
        for (var v in a.values) {
          vals.add(ASN1OctetString(v));
        }
      }
      s.add(vals);
      attrs.add(s);
    }
    seq.add(attrs);
    return seq;
  }
}
