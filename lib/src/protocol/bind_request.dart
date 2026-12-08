part of 'ldap_protocol.dart';

class BindRequest extends RequestOp {
  final DN _bindDN;
  final String _password;

  //
  // * ASN1 encoding for Simple password bind type
  // * This is an octet string
  static const int CRED_TYPE_SIMPLE = 0x80;

  BindRequest(this._bindDN, this._password) : super(BIND_REQUEST);

  @override
  ASN1Object toASN1() {
    var seq = _startSequence();
    var version = ASN1Integer.fromInt(3); // alway v3
    seq.add(version);
    var bindDn = _bindDN.octetString;
    var pw = ASN1OctetString(_password, tag: CRED_TYPE_SIMPLE);
    seq.add(bindDn);
    seq.add(pw);

    return seq;
  }
}

/// A SASL bind request (RFC 4513 5.2):
///
///     AuthenticationChoice ::= CHOICE { ..., sasl [3] SaslCredentials }
///     SaslCredentials ::= SEQUENCE { mechanism LDAPString,
///                                    credentials OCTET STRING OPTIONAL }
class SaslBindRequest extends BindRequest {
  final String mechanism;
  final List<int>? credentials;

  static const int CRED_TYPE_SASL = 0xA3;

  SaslBindRequest(DN bindDN, this.mechanism, [this.credentials]) : super(bindDN, '');

  @override
  ASN1Object toASN1() {
    var seq = _startSequence();
    seq.add(ASN1Integer.fromInt(3));
    seq.add(_bindDN.octetString);
    var sasl = ASN1Sequence(tag: CRED_TYPE_SASL);
    sasl.add(ASN1OctetString(mechanism));
    var c = credentials;
    if (c != null) sasl.add(ASN1OctetString(Uint8List.fromList(c)));
    seq.add(sasl);
    return seq;
  }
}
