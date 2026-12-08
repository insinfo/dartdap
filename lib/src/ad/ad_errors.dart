import '../core/ldap_result.dart';
import '../server/server_exception.dart';

/// Builds [LdapServerException]s with the diagnostic messages of Active
/// Directory (Windows Server 2016+ format).
///
/// The Win32 error codes (the hex prefix, e.g. `0000052D`), the problem
/// numbers and the bind `data` codes are those of Active Directory; the
/// `DSID-...` values identify source lines inside Windows and are
/// representative only. Applications should look at the result code and
/// the first eight hex digits, as with a real domain controller.
class AdErrors {
  AdErrors._();

  /// The protocol version suffix of LdapErr messages (`v4563` on Windows
  /// Server 2016 / 2019 / 2022).
  static String version = 'v4563';

  /// Bind failure (result 49): `80090308: LdapErr: DSID-0C09044E, comment:
  /// AcceptSecurityContext error, data <data>, v4563`. [data] is one of the
  /// [BindData] codes.
  static LdapServerException bind(String data) => LdapServerException(ResultCode.INVALID_CREDENTIALS,
      '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data $data, $version');

  /// Operation without a bind (result 1).
  static LdapServerException bindRequired() => LdapServerException(ResultCode.OPERATIONS_ERROR,
      '000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform this operation a successful bind must be completed on the connection., data 0, $version');

  /// Password write refused (result 53), e.g. `unicodePwd` without TLS.
  static LdapServerException willNotPerform([String dsid = 'DSID-031A12D2']) => LdapServerException(
      ResultCode.UNWILLING_TO_PERFORM, '0000001F: SvcErr: $dsid, problem 5003 (WILL_NOT_PERFORM), data 0\n');

  /// Generic unwillingToPerform with a Win32 [code].
  static LdapServerException unwilling(int code) => LdapServerException(ResultCode.UNWILLING_TO_PERFORM,
      '${hex(code)}: SvcErr: DSID-031A1254, problem 5003 (WILL_NOT_PERFORM), data 0\n');

  /// An attribute constraint (result 19), e.g.
  /// `0000052D: AtrErr: DSID-03191083, #1: 0: 0000052D: DSID-03191083,
  /// problem 1005 (CONSTRAINT_ATT_TYPE), data 0, Att 9005a (unicodePwd)`.
  static LdapServerException attributeConstraint(int code, String attribute, String? oid,
          {int resultCode = ResultCode.CONSTRAINT_VIOLATION}) =>
      LdapServerException(resultCode,
          '${hex(code)}: AtrErr: DSID-03191083, #1:\n\t0: ${hex(code)}: DSID-03191083, problem 1005 (CONSTRAINT_ATT_TYPE), data 0, Att ${attributeId(oid)} ($attribute)\n');

  /// Password policy not met (0000052D, result 19).
  static LdapServerException passwordRestriction() => attributeConstraint(0x52D, 'unicodePwd', '1.2.840.113556.1.4.90');

  /// Wrong old password in a password change (00000056, result 19).
  static LdapServerException wrongPassword() => attributeConstraint(0x56, 'unicodePwd', '1.2.840.113556.1.4.90');

  /// Value out of the range of the attribute (00002082, result 19).
  static LdapServerException range(String attribute, String? oid) => attributeConstraint(0x2082, attribute, oid);

  /// Value not unique in the forest (000021C8, result 19), e.g. a
  /// `userPrincipalName` already in use.
  static LdapServerException notUnique(String attribute, String? oid) => attributeConstraint(0x21C8, attribute, oid);

  /// Invalid account name (00000523, result 19).
  static LdapServerException invalidAccountName() => LdapServerException(
      ResultCode.CONSTRAINT_VIOLATION, '00000523: SysErr: DSID-031A1202, problem 22 (Invalid argument), data 0\n');

  /// `sAMAccountName` already used (00000524, result 68).
  static LdapServerException accountExists() => LdapServerException(
      ResultCode.ENTRY_ALREADY_EXISTS, '00000524: UpdErr: DSID-031A11E0, problem 6005 (ENTRY_EXISTS), data 0\n');

  /// Entry already exists (00002071, result 68).
  static LdapServerException entryExists() => LdapServerException(
      ResultCode.ENTRY_ALREADY_EXISTS, '00002071: UpdErr: DSID-03050505, problem 6005 (ENTRY_EXISTS), data 0\n');

  /// Already a member of the group (00000562, result 68).
  static LdapServerException alreadyMember() => LdapServerException(
      ResultCode.ENTRY_ALREADY_EXISTS, '00000562: UpdErr: DSID-031A11C4, problem 6005 (ENTRY_EXISTS), data 0\n');

  /// Not a member of the group (00000561, result 53).
  static LdapServerException notMember() => LdapServerException(
      ResultCode.UNWILLING_TO_PERFORM, '00000561: SvcErr: DSID-031A1236, problem 5003 (WILL_NOT_PERFORM), data 0\n');

  /// No such object (0000208D, result 32) with the best match.
  static LdapServerException noSuchObject(String matchedDn) => LdapServerException(
      ResultCode.NO_SUCH_OBJECT,
      "0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT), data 0, best match of:\n\t'$matchedDn'\n",
      matchedDn);

  /// Insufficient access rights (00000005, result 50).
  static LdapServerException accessDenied() => LdapServerException(ResultCode.INSUFFICIENT_ACCESS_RIGHTS,
      '00000005: SecErr: DSID-03152857, problem 4003 (INSUFF_ACCESS_RIGHTS), data 0\n');

  /// Delete of an entry with children (00002015, result 66).
  static LdapServerException nonLeaf() => LdapServerException(
      ResultCode.NOT_ALLOWED_ON_NONLEAF, '00002015: UpdErr: DSID-031A1250, problem 6003 (CANT_ON_NON_LEAF), data 0\n');

  /// Undefined attribute type (00000057, result 17).
  static LdapServerException undefinedAttribute() => LdapServerException(ResultCode.UNDEFINED_ATTRIBUTE_TYPE,
      '00000057: LdapErr: DSID-0C090D8A, comment: Error in attribute conversion operation, data 0, $version');

  /// Object class violation (result 65): [code] 0x2014 for a missing
  /// mandatory attribute or a bad class, 0x207D for an attribute that the
  /// classes do not allow.
  static LdapServerException objectClassViolation([int code = 0x2014]) => LdapServerException(
      ResultCode.OBJECT_CLASS_VIOLATION,
      '${hex(code)}: UpdErr: DSID-030F0FFC, problem 6002 (OBJ_CLASS_VIOLATION), data 0\n');

  /// Invalid DN (0000208F, result 34).
  static LdapServerException invalidDn() => LdapServerException(ResultCode.INVALID_DN_SYNTAX,
      '0000208F: LdapErr: DSID-0C090715, comment: Error processing name, data 0, $version');

  /// Rewrites the message of a generic directory failure into the Active
  /// Directory format (the result code is kept).
  static LdapServerException translate(LdapServerException e) {
    switch (e.resultCode) {
      case ResultCode.NO_SUCH_OBJECT:
        return noSuchObject(e.matchedDn);
      case ResultCode.ENTRY_ALREADY_EXISTS:
        return entryExists();
      case ResultCode.NOT_ALLOWED_ON_NONLEAF:
        return nonLeaf();
      case ResultCode.UNDEFINED_ATTRIBUTE_TYPE:
        return undefinedAttribute();
      case ResultCode.OBJECT_CLASS_VIOLATION:
        return objectClassViolation(e.message.contains('not allowed') ? 0x207D : 0x2014);
      case ResultCode.INVALID_DN_SYNTAX:
        return invalidDn();
      case ResultCode.CONSTRAINT_VIOLATION:
        var m =
            RegExp(r"^'?([\w-]+)'?:").firstMatch(e.message) ?? RegExp(r"attribute '([\w-]+)'").firstMatch(e.message);
        var attr = m?.group(1) ?? 'unknown';
        return attributeConstraint(e.message.contains('multiple values') ? 0x2081 : 0x202F, attr, null);
      case ResultCode.INVALID_ATTRIBUTE_SYNTAX:
        return LdapServerException(ResultCode.INVALID_ATTRIBUTE_SYNTAX,
            '00000057: LdapErr: DSID-0C090D11, comment: Error in attribute conversion operation, data 0, $version');
      case ResultCode.OBJECT_CLASS_MODS_PROHIBITED:
        return LdapServerException(
            e.resultCode, '000020D7: UpdErr: DSID-030F0FFC, problem 6006 (OBJ_CLASS_MODS_PROHIBITED), data 0\n');
      case ResultCode.NAMING_VIOLATION:
        return LdapServerException(e.resultCode,
            '00002099: NameErr: DSID-03050EB5, problem 2005 (NAMING_VIOLATION), data 0, best match of:\n\t\'\'\n');
    }
    return e;
  }

  /// The 8 digit hex form of a Win32 error code.
  static String hex(int code) => code.toRadixString(16).toUpperCase().padLeft(8, '0');

  // [MS-DRSR] 5.16.4 default prefix table (index -> OID prefix)
  static const _prefixes = [
    '2.5.4', '2.5.6', '1.2.840.113556.1.2', '1.2.840.113556.1.3', '2.16.840.1.101.2.2.1', //
    '2.16.840.1.101.2.2.3', '2.16.840.1.101.2.1.5', '2.16.840.1.101.2.1.4', '2.5.5', '1.2.840.113556.1.4',
    '1.2.840.113556.1.5', '1.2.840.113556.1.4.260', '1.2.840.113556.1.5.56', '1.2.840.113556.1.4.262',
    '1.2.840.113556.1.5.57', '1.2.840.113556.1.4.263', '1.2.840.113556.1.5.58', '1.2.840.113556.1.5.73',
    '1.2.840.113556.1.4.305', '0.9.2342.19200300.100', '2.16.840.1.113730.3', '0.9.2342.19200300.100.1',
    '2.16.840.1.113730.3.1', '1.2.840.113556.1.5.7000', '2.5.21', '2.5.18', '2.5.20',
  ];

  /// The attribute id (ATTRTYP) shown in AtrErr messages, e.g. `9005a` for
  /// `unicodePwd` (1.2.840.113556.1.4.90).
  static String attributeId(String? oid) {
    if (oid == null) return '0';
    var i = oid.lastIndexOf('.');
    if (i < 0) return '0';
    var prefix = _prefixes.indexOf(oid.substring(0, i));
    var last = int.tryParse(oid.substring(i + 1));
    if (prefix < 0 || last == null || last > 0xffff) return '0';
    return ((prefix << 16) | last).toRadixString(16);
  }
}

/// The `data` codes of Active Directory bind failures.
class BindData {
  /// User not found.
  static const userNotFound = '525';

  /// Invalid credentials (wrong password).
  static const invalidCredentials = '52e';

  /// Not permitted to log on at this time (`logonHours`).
  static const invalidLogonHours = '530';

  /// Not permitted to log on at this workstation (`userWorkstations`).
  static const invalidWorkstation = '531';

  /// Password expired.
  static const passwordExpired = '532';

  /// Account disabled.
  static const accountDisabled = '533';

  /// Account expired (`accountExpires`).
  static const accountExpired = '701';

  /// User must reset the password (`pwdLastSet` = 0).
  static const mustChangePassword = '773';

  /// Account locked out.
  static const accountLocked = '775';
}
