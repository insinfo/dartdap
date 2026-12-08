
import 'ad_types.dart';
import 'security_descriptor.dart';

/// Parses and formats the SDDL (Security Descriptor Definition Language,
/// MS-DTYP 2.5.1) used in the schema `defaultSecurityDescriptor` and in
/// tools. Supports the `O:`, `G:`, `D:` and `S:` parts, the DACL flags
/// `P`, `AI`, `AR`, the ACE types `A`, `D`, `OA`, `OD`, the ACE flags and
/// rights, SID strings and the well known SID aliases.
class Sddl {
  final String domainSid;

  /// [domainSid] resolves the relative aliases (DA, DU, ...). It may be a
  /// full domain SID like `S-1-5-21-a-b-c`.
  const Sddl({this.domainSid = 'S-1-5-21-0-0-0'});

  static const _rights = {
    'CC': AccessMask.createChild,
    'DC': AccessMask.deleteChild,
    'LC': AccessMask.listChildren,
    'SW': AccessMask.selfWrite,
    'RP': AccessMask.readProp,
    'WP': AccessMask.writeProp,
    'DT': AccessMask.deleteTree,
    'LO': AccessMask.listObject,
    'CR': AccessMask.controlAccess,
    'SD': AccessMask.delete,
    'RC': AccessMask.readControl,
    'WD': AccessMask.writeDac,
    'WO': AccessMask.writeOwner,
    'GA': AccessMask.genericAll,
    'GX': AccessMask.genericExecute,
    'GW': AccessMask.genericWrite,
    'GR': AccessMask.genericRead,
  };

  static const _aceTypes = {
    'A': AceType.accessAllowed,
    'D': AceType.accessDenied,
    'OA': AceType.accessAllowedObject,
    'OD': AceType.accessDeniedObject,
  };

  static const _aceFlags = {
    'CI': AceFlags.containerInherit,
    'OI': AceFlags.objectInherit,
    'NP': AceFlags.noPropagateInherit,
    'IO': AceFlags.inheritOnly,
    'ID': AceFlags.inherited,
  };

  // well known SIDs that do not depend on the domain (MS-DTYP 2.4.2.4)
  static const _absoluteSids = {
    'WD': 'S-1-1-0', // Everyone
    'AN': 'S-1-5-7', // Anonymous
    'AU': 'S-1-5-11', // Authenticated Users
    'SY': 'S-1-5-18', // Local System
    'PS': 'S-1-5-10', // Principal Self
    'CO': 'S-1-3-0', // Creator Owner
    'CG': 'S-1-3-1', // Creator Group
    'IU': 'S-1-5-4', // Interactive
    'NU': 'S-1-5-2', // Network
    'SU': 'S-1-5-6', // Service
    'WR': 'S-1-5-33', // Write Restricted
    'BA': 'S-1-5-32-544', // Builtin Administrators
    'BU': 'S-1-5-32-545', // Builtin Users
    'BG': 'S-1-5-32-546', // Builtin Guests
    'AO': 'S-1-5-32-548', // Account Operators
    'SO': 'S-1-5-32-549', // Server Operators
    'PO': 'S-1-5-32-550', // Print Operators
    'BO': 'S-1-5-32-551', // Backup Operators
    'RU': 'S-1-5-32-554', // Pre-Windows 2000 Compatible Access
    'RD': 'S-1-5-32-555', // Remote Desktop Users
    'NO': 'S-1-5-32-556', // Network Configuration Operators
  };

  // relative to the domain SID (RID suffix)
  static const _relativeSids = {
    'DA': 512, // Domain Admins
    'DU': 513, // Domain Users
    'DG': 514, // Domain Guests
    'DC': 515, // Domain Computers (note: DC is also a right code; context decides)
    'DD': 516, // Domain Controllers
    'CA': 517, // Cert Publishers
    'SA': 518, // Schema Admins
    'EA': 519, // Enterprise Admins
    'PA': 520, // Group Policy Creator Owners
    'CN': 522, // Cloneable Domain Controllers
    'RS': 553, // RAS and IAS Servers
    'LA': 500, // Administrator
    'LG': 501, // Guest
  };

  /// The SID for an SDDL alias or SID string.
  Sid resolveSid(String token) {
    var t = token.toUpperCase();
    if (t.startsWith('S-')) return Sid.parse(token);
    var abs = _absoluteSids[t];
    if (abs != null) return Sid.parse(abs);
    var rid = _relativeSids[t];
    if (rid != null) {
      var base = Sid.parse(domainSid);
      return rid == 500 || rid == 501 ? base.withRid(rid) : base.withRid(rid);
    }
    throw FormatException('Unknown SID alias "$token"');
  }

  /// The alias for a SID, or its string form.
  String sidToken(Sid sid) {
    var s = sid.toString();
    for (var e in _absoluteSids.entries) {
      if (e.value == s) return e.key;
    }
    if (s.startsWith('$domainSid-')) {
      var rid = sid.rid;
      for (var e in _relativeSids.entries) {
        if (e.value == rid) return e.key;
      }
    }
    return s;
  }

  /// Parses a complete SDDL string into a [SecurityDescriptor].
  SecurityDescriptor parse(String sddl) {
    var sd = SecurityDescriptor(control: SdControl.selfRelative);
    // split on the O: G: D: S: markers that start a part (a marker inside a
    // SID string or an ACE never follows the pattern "<letter>:" at a part
    // boundary we track by depth)
    var parts = <String, String>{};
    var i = 0;
    while (i < sddl.length) {
      if (i + 1 < sddl.length && 'OGDS'.contains(sddl[i]) && sddl[i + 1] == ':') {
        var tag = sddl[i];
        var start = i + 2;
        var j = start;
        var depth = 0;
        while (j < sddl.length) {
          var c = sddl[j];
          if (c == '(') depth++;
          if (c == ')') depth--;
          if (depth == 0 && j + 1 < sddl.length && 'OGDS'.contains(sddl[j]) && sddl[j + 1] == ':') break;
          j++;
        }
        parts[tag] = sddl.substring(start, j).trim();
        i = j;
      } else {
        i++;
      }
    }
    parts.forEach((tag, part) {
      switch (tag) {
        case 'O':
          sd.owner = resolveSid(part);
          break;
        case 'G':
          sd.group = resolveSid(part);
          break;
        case 'D':
          _parseAcl(sd, part, dacl: true);
          break;
        case 'S':
          _parseAcl(sd, part, dacl: false);
          break;
      }
    });
    return sd;
  }

  void _parseAcl(SecurityDescriptor sd, String part, {required bool dacl}) {
    var flagsEnd = part.indexOf('(');
    var flags = (flagsEnd < 0 ? part : part.substring(0, flagsEnd)).toUpperCase();
    if (dacl) {
      sd.control |= SdControl.daclPresent;
      if (flags.contains('P')) sd.control |= SdControl.daclProtected;
    } else {
      sd.control |= SdControl.saclPresent;
      if (flags.contains('P')) sd.control |= SdControl.saclProtected;
    }
    var aces = <Ace>[];
    if (flagsEnd >= 0) {
      for (var m in RegExp(r'\(([^)]*)\)').allMatches(part)) {
        aces.add(_parseAce(m.group(1)!));
      }
    }
    if (dacl) {
      sd.dacl = aces;
    } else {
      sd.sacl = aces;
    }
  }

  Ace _parseAce(String ace) {
    var f = ace.split(';');
    while (f.length < 6) {
      f.add('');
    }
    var type = _aceTypes[f[0].toUpperCase()] ?? (throw FormatException('Unknown ACE type "${f[0]}"'));
    var flags = 0;
    var flagStr = f[1].toUpperCase();
    for (var i = 0; i + 1 < flagStr.length; i += 2) {
      flags |= _aceFlags[flagStr.substring(i, i + 2)] ?? 0;
    }
    var mask = _parseMask(f[2]);
    var objectType = f[3].trim().isEmpty ? null : AdGuid.parse(f[3].trim());
    var inherited = f[4].trim().isEmpty ? null : AdGuid.parse(f[4].trim());
    var sid = resolveSid(f[5].trim());
    return Ace(type, flags, mask, sid, objectType: objectType, inheritedObjectType: inherited);
  }

  static int _parseMask(String s) {
    var t = s.trim();
    if (t.isEmpty) return 0;
    if (t.toLowerCase().startsWith('0x')) return int.parse(t.substring(2), radix: 16);
    if (RegExp(r'^\d+$').hasMatch(t)) return int.parse(t);
    var mask = 0;
    for (var i = 0; i + 1 < t.length; i += 2) {
      mask |= _rights[t.substring(i, i + 2).toUpperCase()] ?? 0;
    }
    return mask;
  }

  /// Formats [sd] as an SDDL string.
  String format(SecurityDescriptor sd) {
    var b = StringBuffer();
    if (sd.owner != null) b.write('O:${sidToken(sd.owner!)}');
    if (sd.group != null) b.write('G:${sidToken(sd.group!)}');
    if (sd.dacl != null) {
      b.write('D:');
      if (sd.control & SdControl.daclProtected != 0) b.write('P');
      for (var ace in sd.dacl!) {
        b.write(_formatAce(ace));
      }
    }
    return b.toString();
  }

  String _formatAce(Ace ace) {
    var type = _aceTypes.entries.firstWhere((e) => e.value == ace.type).key;
    var flags = StringBuffer();
    _aceFlags.forEach((k, v) {
      if (ace.flags & v != 0) flags.write(k);
    });
    var rights = StringBuffer();
    _rights.forEach((k, v) {
      if (v < 0x10000 && ace.mask & v == v && v != 0) rights.write(k);
    });
    _rights.forEach((k, v) {
      if (v >= 0x10000 && ace.mask & v == v) rights.write(k);
    });
    var obj = ace.objectType == null ? '' : AdGuid.format(ace.objectType!);
    var inh = ace.inheritedObjectType == null ? '' : AdGuid.format(ace.inheritedObjectType!);
    return '($type;${flags.toString()};${rights.toString()};$obj;$inh;${sidToken(ace.sid)})';
  }
}
