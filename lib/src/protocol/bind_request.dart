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

/// A Microsoft "Sicily" bind request, used by Active Directory for NTLM
/// (MS-ADTS 5.1.1.1.3): `sicilyPackageDiscovery [9]`, `sicilyNegotiate [10]`
/// or `sicilyResponse [11]`, each carrying raw bytes.
class SicilyBindRequest extends BindRequest {
  /// The authentication choice tag (0x89, 0x8A or 0x8B).
  final int choice;
  final List<int> token;

  static const int PACKAGE_DISCOVERY = 0x89;
  static const int NEGOTIATE = 0x8A;
  static const int RESPONSE = 0x8B;

  SicilyBindRequest(DN bindDN, this.choice, this.token) : super(bindDN, '');

  @override
  ASN1Object toASN1() {
    var seq = _startSequence();
    seq.add(ASN1Integer.fromInt(3));
    seq.add(_bindDN.octetString);
    seq.add(ASN1OctetString(Uint8List.fromList(token), tag: choice));
    return seq;
  }
}
