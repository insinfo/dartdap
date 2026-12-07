import '../core/ldap_result.dart';

/// An LDAP operation failure, carried back to the client as an LDAPResult.
///
/// Throw it from an [InMemoryDirectory] call or from an interceptor to
/// refuse an operation with any result code and diagnostic message, e.g.
/// Active Directory style
/// `LdapServerException(ResultCode.INVALID_CREDENTIALS,
///  '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 773, v4563')`.
class LdapServerException implements Exception {
  /// The LDAP result code (see [ResultCode]).
  final int resultCode;

  /// The diagnosticMessage sent to the client.
  final String message;

  /// The matchedDN sent to the client.
  final String matchedDn;

  /// Referral URLs (sent when [resultCode] is [ResultCode.REFERRAL]).
  final List<String> referrals;

  LdapServerException(this.resultCode, [this.message = '', this.matchedDn = '', this.referrals = const []]);

  @override
  String toString() => 'LdapServerException($resultCode, $message)';
}
