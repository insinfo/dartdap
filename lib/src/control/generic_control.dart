import 'package:asn1lib/asn1lib.dart';

import 'control.dart';

/// A request control defined only by its [oid], criticality and optional
/// raw (already BER encoded) [value].
///
/// Use it to send any control that dartdap does not model with a dedicated
/// class:
/// ```
/// // LDAP_SERVER_SHOW_DELETED_OID (Active Directory), no value
/// var c = GenericControl('1.2.840.113556.1.4.417', isCritical: true);
/// // or, equivalently
/// var c2 = Control.raw('1.2.840.113556.1.4.417', critical: true);
/// ```
///
/// Encoding (RFC 4511 section 4.1.11):
/// ```
/// Control ::= SEQUENCE {
///      controlType             LDAPOID,
///      criticality             BOOLEAN DEFAULT FALSE,
///      controlValue            OCTET STRING OPTIONAL }
/// ```
/// The criticality is only emitted when true, and the controlValue only when
/// [value] is not null (an empty list produces an empty OCTET STRING).
class GenericControl extends Control {
  final String _oid;

  /// The raw control value (the contents of the controlValue OCTET STRING),
  /// or null if the control has no value.
  final List<int>? value;

  @override
  String get oid => _oid;

  GenericControl(this._oid, {bool isCritical = false, this.value}) {
    this.isCritical = isCritical;
  }

  @override
  ASN1Sequence toASN1() {
    var seq = startSequence();
    final v = value;
    if (v != null) {
      seq.add(ASN1OctetString(v));
    }
    return seq;
  }
}
