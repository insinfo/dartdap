import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/digests/md4.dart';

/// A Windows security identifier (SID), e.g. `S-1-5-21-1-2-3-500`.
class Sid {
  final int revision;

  /// The 48 bit identifier authority (5 = NT authority).
  final int authority;
  final List<int> subAuthorities;

  Sid(this.authority, List<int> subAuthorities, {this.revision = 1})
      : subAuthorities = List.unmodifiable(subAuthorities);

  /// Parses the string form `S-1-5-21-...`.
  factory Sid.parse(String s) {
    var p = s.trim().toUpperCase().split('-');
    if (p.length < 3 || p[0] != 'S') throw FormatException('not a SID: $s');
    return Sid(int.parse(p[2]), p.skip(3).map(int.parse).toList(), revision: int.parse(p[1]));
  }

  /// Decodes the binary form (as stored in `objectSid`).
  factory Sid.fromBytes(List<int> b) {
    if (b.length < 8) throw FormatException('SID too short');
    var count = b[1];
    if (b.length < 8 + 4 * count) throw FormatException('SID too short');
    var authority = 0;
    for (var i = 2; i < 8; i++) {
      authority = (authority << 8) | b[i];
    }
    var subs = <int>[];
    for (var i = 0; i < count; i++) {
      var o = 8 + 4 * i;
      subs.add(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24));
    }
    return Sid(authority, subs, revision: b[0]);
  }

  /// A random domain SID `S-1-5-21-x-y-z`.
  factory Sid.randomDomain([Random? random]) {
    var r = random ?? Random.secure();
    return Sid(5, [21, r.nextInt(1 << 31) + 1, r.nextInt(1 << 31) + 1, r.nextInt(1 << 31) + 1]);
  }

  /// The SID of the account with relative id [rid] in this domain.
  Sid withRid(int rid) => Sid(authority, [...subAuthorities, rid], revision: revision);

  /// The last sub authority (the relative id of an account).
  int get rid => subAuthorities.last;

  /// The SID without its last sub authority.
  Sid get domain => Sid(authority, subAuthorities.sublist(0, subAuthorities.length - 1), revision: revision);

  /// The binary form.
  Uint8List get bytes {
    var b = Uint8List(8 + 4 * subAuthorities.length);
    b[0] = revision;
    b[1] = subAuthorities.length;
    for (var i = 0; i < 6; i++) {
      b[7 - i] = (authority >> (8 * i)) & 0xff;
    }
    for (var i = 0; i < subAuthorities.length; i++) {
      var v = subAuthorities[i];
      var o = 8 + 4 * i;
      b[o] = v & 0xff;
      b[o + 1] = (v >> 8) & 0xff;
      b[o + 2] = (v >> 16) & 0xff;
      b[o + 3] = (v >> 24) & 0xff;
    }
    return b;
  }

  @override
  bool operator ==(Object other) => other is Sid && other.toString() == toString();

  @override
  int get hashCode => toString().hashCode;

  @override
  String toString() => 'S-$revision-$authority${subAuthorities.map((s) => '-$s').join()}';
}

/// Windows FILETIME values (100 ns intervals since 1601-01-01 UTC), the
/// format of `pwdLastSet`, `lastLogon`, `lockoutTime`, `accountExpires`...
class FileTime {
  static const _epochDelta = 116444736000000000;

  /// "Never" for `accountExpires` (0x7FFFFFFFFFFFFFFF).
  static const never = 9223372036854775807;

  /// The FILETIME of [t] (default: now).
  static int fromDateTime([DateTime? t]) => (t ?? DateTime.now()).toUtc().microsecondsSinceEpoch * 10 + _epochDelta;

  /// The date of a FILETIME, or null for 0 / [never].
  static DateTime? toDateTime(int fileTime) {
    if (fileTime <= 0 || fileTime == never) return null;
    return DateTime.fromMicrosecondsSinceEpoch((fileTime - _epochDelta) ~/ 10, isUtc: true);
  }

  /// A duration as stored in the domain policy attributes (`maxPwdAge`,
  /// `lockoutDuration`...): negative 100 ns intervals.
  static int fromDuration(Duration d) => -d.inMicroseconds * 10;

  /// The duration of a policy interval (sign ignored). The special value
  /// `-9223372036854775808` ("never") gives null.
  static Duration? toDuration(int interval) {
    if (interval == -9223372036854775807 - 1) return null;
    return Duration(microseconds: interval.abs() ~/ 10);
  }
}

/// `userAccountControl` flags ([MS-ADTS] 2.2.16).
class UserAccountControl {
  static const SCRIPT = 0x1;
  static const ACCOUNTDISABLE = 0x2;
  static const HOMEDIR_REQUIRED = 0x8;
  static const LOCKOUT = 0x10;
  static const PASSWD_NOTREQD = 0x20;
  static const PASSWD_CANT_CHANGE = 0x40;
  static const ENCRYPTED_TEXT_PWD_ALLOWED = 0x80;
  static const TEMP_DUPLICATE_ACCOUNT = 0x100;
  static const NORMAL_ACCOUNT = 0x200;
  static const INTERDOMAIN_TRUST_ACCOUNT = 0x800;
  static const WORKSTATION_TRUST_ACCOUNT = 0x1000;
  static const SERVER_TRUST_ACCOUNT = 0x2000;
  static const DONT_EXPIRE_PASSWORD = 0x10000;
  static const MNS_LOGON_ACCOUNT = 0x20000;
  static const SMARTCARD_REQUIRED = 0x40000;
  static const TRUSTED_FOR_DELEGATION = 0x80000;
  static const NOT_DELEGATED = 0x100000;
  static const USE_DES_KEY_ONLY = 0x200000;
  static const DONT_REQ_PREAUTH = 0x400000;
  static const PASSWORD_EXPIRED = 0x800000;
  static const TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000;
  static const PARTIAL_SECRETS_ACCOUNT = 0x4000000;

  /// The account type bits (exactly one must be set).
  static const accountTypes = NORMAL_ACCOUNT |
      INTERDOMAIN_TRUST_ACCOUNT |
      WORKSTATION_TRUST_ACCOUNT |
      SERVER_TRUST_ACCOUNT |
      TEMP_DUPLICATE_ACCOUNT;

  /// Bits computed by the server (`msDS-User-Account-Control-Computed`),
  /// ignored when written.
  static const computed = LOCKOUT | PASSWORD_EXPIRED;
}

/// `groupType` flags.
class GroupType {
  static const BUILTIN_LOCAL = 0x1;
  static const GLOBAL = 0x2;
  static const DOMAIN_LOCAL = 0x4;
  static const UNIVERSAL = 0x8;
  static const APP_BASIC = 0x10;
  static const APP_QUERY = 0x20;
  static const SECURITY_ENABLED = 0x80000000;

  /// Global security group (the default), -2147483646.
  static const globalSecurity = -2147483646;

  /// Domain local security group, -2147483644.
  static const domainLocalSecurity = -2147483644;

  /// Universal security group, -2147483640.
  static const universalSecurity = -2147483640;

  /// Builtin local group (`CN=Builtin`), -2147483643.
  static const builtinLocal = -2147483643;

  /// Global distribution group.
  static const globalDistribution = 2;

  /// True if the security bit is set.
  static bool isSecurity(int groupType) => groupType & SECURITY_ENABLED != 0;
}

/// `sAMAccountType` values.
class SamAccountType {
  static const GROUP_OBJECT = 0x10000000;
  static const NON_SECURITY_GROUP_OBJECT = 0x10000001;
  static const ALIAS_OBJECT = 0x20000000;
  static const NON_SECURITY_ALIAS_OBJECT = 0x20000001;
  static const USER_OBJECT = 0x30000000;
  static const MACHINE_ACCOUNT = 0x30000001;
  static const TRUST_ACCOUNT = 0x30000002;

  /// The type of a group with this `groupType`.
  static int forGroup(int groupType) {
    var security = GroupType.isSecurity(groupType);
    var local = groupType & (GroupType.DOMAIN_LOCAL | GroupType.BUILTIN_LOCAL) != 0;
    if (local) return security ? ALIAS_OBJECT : NON_SECURITY_ALIAS_OBJECT;
    return security ? GROUP_OBJECT : NON_SECURITY_GROUP_OBJECT;
  }

  /// The type of an account with this `userAccountControl`.
  static int forAccount(int uac) {
    if (uac & (UserAccountControl.WORKSTATION_TRUST_ACCOUNT | UserAccountControl.SERVER_TRUST_ACCOUNT) != 0) {
      return MACHINE_ACCOUNT;
    }
    if (uac & UserAccountControl.INTERDOMAIN_TRUST_ACCOUNT != 0) return TRUST_ACCOUNT;
    return USER_OBJECT;
  }
}

/// GUIDs in the Active Directory forms: 16 bytes (`objectGUID`) and the
/// string `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (first three groups little
/// endian).
class AdGuid {
  /// A random (version 4) GUID.
  static Uint8List random([Random? r]) {
    var rnd = r ?? Random.secure();
    var b = Uint8List.fromList(List.generate(16, (_) => rnd.nextInt(256)));
    b[7] = (b[7] & 0x0f) | 0x40; // version 4 (little endian time_hi)
    b[8] = (b[8] & 0x3f) | 0x80;
    return b;
  }

  /// The string form of a 16 byte GUID.
  static String format(List<int> b) {
    String hex(Iterable<int> x) => x.map((v) => v.toRadixString(16).padLeft(2, '0')).join();
    return '${hex(b.sublist(0, 4).reversed)}-${hex(b.sublist(4, 6).reversed)}-${hex(b.sublist(6, 8).reversed)}-'
        '${hex(b.sublist(8, 10))}-${hex(b.sublist(10, 16))}';
  }

  /// Parses the string form (with or without braces).
  static Uint8List parse(String s) {
    var h = s.replaceAll(RegExp(r'[{}\-]'), '');
    if (h.length != 32) throw FormatException('not a GUID: $s');
    List<int> bytes(int from, int to) =>
        [for (var i = from; i < to; i += 2) int.parse(h.substring(i, i + 2), radix: 16)];
    return Uint8List.fromList([
      ...bytes(0, 8).reversed,
      ...bytes(8, 12).reversed,
      ...bytes(12, 16).reversed,
      ...bytes(16, 32),
    ]);
  }
}

/// Password encodings of Active Directory.
class AdPassword {
  /// The `unicodePwd` value for [password]: the password in double quotes,
  /// encoded as UTF-16LE.
  static Uint8List encodeUnicodePwd(String password) {
    var s = '"$password"';
    var out = Uint8List(s.length * 2);
    for (var i = 0; i < s.length; i++) {
      var c = s.codeUnitAt(i);
      out[2 * i] = c & 0xff;
      out[2 * i + 1] = c >> 8;
    }
    return out;
  }

  /// Decodes a `unicodePwd` value, or returns null when it is not a quoted
  /// UTF-16LE string.
  static String? decodeUnicodePwd(List<int> value) {
    if (value.length < 4 || value.length.isOdd) return null;
    var units = [for (var i = 0; i < value.length; i += 2) value[i] | (value[i + 1] << 8)];
    var s = String.fromCharCodes(units);
    if (!s.startsWith('"') || !s.endsWith('"')) return null;
    return s.substring(1, s.length - 1);
  }

  /// The NT hash (MD4 of the UTF-16LE password), the form in which the
  /// emulator stores passwords.
  static Uint8List ntHash(String password) {
    var utf16 = Uint8List(password.length * 2);
    for (var i = 0; i < password.length; i++) {
      var c = password.codeUnitAt(i);
      utf16[2 * i] = c & 0xff;
      utf16[2 * i + 1] = c >> 8;
    }
    return MD4Digest().process(utf16);
  }

  /// [password] as bytes for comparisons.
  static List<int> utf8Bytes(String password) => utf8.encode(password);
}
