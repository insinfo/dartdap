import 'package:asn1lib/asn1lib.dart';

import 'control.dart';

/// Active Directory LDAP_SERVER_POLICY_HINTS control.
///
/// When sent (critical) with an administrative password write, e.g. a
/// `modify` that does a `replace` of `unicodePwd` (password reset by an
/// account with the "Reset Password" right), Active Directory enforces the
/// password history and minimum password age policies, as it does for a
/// user password change. Without this control an administrative reset
/// ignores the password history.
///
/// ```
/// await ldap.modify(userDn, [
///   Modification.replace('unicodePwd', [utf16leQuotedPasswordBytes])
/// ], controls: [PolicyHintsControl()]);
/// ```
///
/// Two OIDs exist:
/// * [OID] `1.2.840.113556.1.4.2239` (LDAP_SERVER_POLICY_HINTS_OID), the
///   current OID (Windows Server 2012 R2 and later).
/// * [DEPRECATED_OID] `1.2.840.113556.1.4.2066`
///   (LDAP_SERVER_POLICY_HINTS_DEPRECATED_OID), the OID used by older
///   (pre-2012 R2) domain controllers. Check the root DSE
///   `supportedControl` attribute to see which one a server supports.
///
/// The control value is the BER encoding of `SEQUENCE { Flags INTEGER }`;
/// `Flags = 1` enforces the policy (bytes `30 03 02 01 01`), `0` does not.
///
/// See [MS-ADTS], LDAP_SERVER_POLICY_HINTS_OID.
class PolicyHintsControl extends Control {
  /// LDAP_SERVER_POLICY_HINTS_OID (Windows Server 2012 R2+).
  static const OID = '1.2.840.113556.1.4.2239';

  /// LDAP_SERVER_POLICY_HINTS_DEPRECATED_OID (pre Windows Server 2012 R2).
  static const DEPRECATED_OID = '1.2.840.113556.1.4.2066';

  final String _oid;

  /// The `Flags` value: 1 to enforce the password policy, 0 otherwise.
  final int flags;

  @override
  String get oid => _oid;

  /// Creates the control with the current OID ([OID]).
  ///
  /// [enforce] selects `Flags = 1` (default) or `Flags = 0`. The control is
  /// critical by default, so a server that does not support it rejects the
  /// operation instead of silently ignoring the policy.
  PolicyHintsControl({bool enforce = true, bool isCritical = true})
      : this._(OID, enforce, isCritical);

  /// Creates the control with the deprecated, pre-2012 R2 OID
  /// ([DEPRECATED_OID]).
  PolicyHintsControl.deprecated({bool enforce = true, bool isCritical = true})
      : this._(DEPRECATED_OID, enforce, isCritical);

  PolicyHintsControl._(this._oid, bool enforce, bool isCritical)
      : flags = enforce ? 1 : 0 {
    this.isCritical = isCritical;
  }

  /// The raw control value: BER `SEQUENCE { INTEGER flags }`.
  List<int> get value {
    var s = ASN1Sequence();
    s.add(ASN1Integer.fromInt(flags));
    return s.encodedBytes;
  }

  @override
  ASN1Sequence toASN1() {
    var seq = startSequence();
    seq.add(ASN1OctetString(value));
    return seq;
  }
}
