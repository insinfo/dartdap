part of 'ldap_protocol.dart';

/// ExtendedRequest ([APPLICATION 23], RFC 4511 4.12):
///
///     ExtendedRequest ::= [APPLICATION 23] SEQUENCE {
///          requestName      [0] LDAPOID,
///          requestValue     [1] OCTET STRING OPTIONAL }
class ExtendedRequest extends RequestOp {
  final String requestName;
  final List<int>? requestValue;

  ExtendedRequest(this.requestName, [this.requestValue]) : super(EXTENDED_REQUEST);

  @override
  ASN1Object toASN1() {
    var seq = _startSequence();
    seq.add(ASN1OctetString(requestName, tag: 0x80));
    var v = requestValue;
    if (v != null) seq.add(ASN1OctetString(Uint8List.fromList(v), tag: 0x81));
    return seq;
  }
}
