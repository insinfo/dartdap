import 'dart:typed_data';

import 'ad_types.dart';

/// Access mask bits (MS-DTYP 2.4.3, MS-ADTS 5.1.3.2). The low 16 bits are
/// object specific; the high bits are the standard and generic rights.
class AccessMask {
  // object specific rights for a directory object
  static const createChild = 0x00000001; // CC
  static const deleteChild = 0x00000002; // DC
  static const listChildren = 0x00000004; // LC
  static const selfWrite = 0x00000008; // SW (validated write)
  static const readProp = 0x00000010; // RP
  static const writeProp = 0x00000020; // WP
  static const deleteTree = 0x00000040; // DT
  static const listObject = 0x00000080; // LO
  static const controlAccess = 0x00000100; // CR (extended right)

  // standard rights
  static const delete = 0x00010000; // SD
  static const readControl = 0x00020000; // RC (read security descriptor)
  static const writeDac = 0x00040000; // WD (write the DACL)
  static const writeOwner = 0x00080000; // WO
  static const synchronize = 0x00100000;

  static const accessSystemSecurity = 0x01000000;
  static const maximumAllowed = 0x02000000;

  // generic rights
  static const genericAll = 0x10000000; // GA
  static const genericExecute = 0x20000000; // GX
  static const genericWrite = 0x40000000; // GW
  static const genericRead = 0x80000000; // GR

  /// Expands the generic bits of [mask] to the directory-object specific
  /// rights (MS-ADTS 5.1.3.2 generic mapping).
  static int expandGeneric(int mask) {
    var m = mask;
    if (mask & genericRead != 0) m |= readControl | listChildren | readProp | listObject;
    if (mask & genericWrite != 0) m |= readControl | writeProp | selfWrite;
    if (mask & genericExecute != 0) m |= readControl | listChildren;
    if (mask & genericAll != 0) {
      m |= createChild |
          deleteChild |
          listChildren |
          selfWrite |
          readProp |
          writeProp |
          deleteTree |
          listObject |
          controlAccess |
          delete |
          readControl |
          writeDac |
          writeOwner;
    }
    return m & 0x0FFFFFFF | (m & 0xF0000000);
  }
}

/// ACE types (MS-DTYP 2.4.4).
class AceType {
  static const accessAllowed = 0x00;
  static const accessDenied = 0x01;
  static const accessAllowedObject = 0x05;
  static const accessDeniedObject = 0x06;

  static bool isObject(int type) => type == accessAllowedObject || type == accessDeniedObject;
  static bool isDenied(int type) => type == accessDenied || type == accessDeniedObject;
}

/// ACE header flags (MS-DTYP 2.4.4.1).
class AceFlags {
  static const objectInherit = 0x01; // OI
  static const containerInherit = 0x02; // CI
  static const noPropagateInherit = 0x04; // NP
  static const inheritOnly = 0x08; // IO
  static const inherited = 0x10; // ID
}

/// Control bits of a security descriptor (MS-DTYP 2.4.6).
class SdControl {
  static const daclPresent = 0x0004; // DP / P (SE_DACL_PRESENT)
  static const daclDefaulted = 0x0008;
  static const saclPresent = 0x0010;
  static const daclProtected = 0x1000; // PD (SE_DACL_PROTECTED)
  static const saclProtected = 0x2000;
  static const selfRelative = 0x8000;
}

/// One access control entry.
class Ace {
  int type;
  int flags;
  int mask;

  /// For an object ACE: the object type GUID (16 bytes: the attribute,
  /// property set, validated write or extended right the ACE is about), or
  /// null for all.
  Uint8List? objectType;

  /// For an object ACE: the inherited object type GUID (the class the ACE
  /// is inherited onto), or null.
  Uint8List? inheritedObjectType;

  /// The trustee SID.
  Sid sid;

  Ace(this.type, this.flags, this.mask, this.sid, {this.objectType, this.inheritedObjectType});

  bool get isDenied => AceType.isDenied(type);
  bool get isObject => AceType.isObject(type);
  bool get isInherited => flags & AceFlags.inherited != 0;

  Ace copy() => Ace(type, flags, mask, sid, objectType: objectType, inheritedObjectType: inheritedObjectType);
}

/// A security descriptor (MS-DTYP 2.4.6) with the pieces the emulator uses:
/// owner, group and the DACL. A null [dacl] means "no DACL" (everyone is
/// allowed); an empty list means "deny everything".
class SecurityDescriptor {
  int revision;
  int control;
  Sid? owner;
  Sid? group;
  List<Ace>? dacl;
  List<Ace>? sacl;

  SecurityDescriptor({
    this.revision = 1,
    this.control = SdControl.selfRelative | SdControl.daclPresent,
    this.owner,
    this.group,
    this.dacl,
    this.sacl,
  });

  bool get daclProtected => control & SdControl.daclProtected != 0;

  /// Parses a self-relative binary security descriptor.
  factory SecurityDescriptor.fromBytes(List<int> b) {
    var data = ByteData.view(Uint8List.fromList(b).buffer, 0, b.length);
    var revision = data.getUint8(0);
    var control = data.getUint16(2, Endian.little);
    var ownerOff = data.getUint32(4, Endian.little);
    var groupOff = data.getUint32(8, Endian.little);
    var saclOff = data.getUint32(12, Endian.little);
    var daclOff = data.getUint32(16, Endian.little);
    Sid? sid(int off) => off == 0 ? null : Sid.fromBytes(b.sublist(off));
    List<Ace>? acl(int off) {
      if (off == 0) return null;
      var count = data.getUint16(off + 4, Endian.little);
      var p = off + 8;
      var out = <Ace>[];
      for (var i = 0; i < count; i++) {
        var aceType = data.getUint8(p);
        var aceFlags = data.getUint8(p + 1);
        var size = data.getUint16(p + 2, Endian.little);
        var mask = data.getUint32(p + 4, Endian.little);
        var q = p + 8;
        Uint8List? objectType;
        Uint8List? inherited;
        if (AceType.isObject(aceType)) {
          var objFlags = data.getUint32(q, Endian.little);
          q += 4;
          if (objFlags & 1 != 0) {
            objectType = Uint8List.fromList(b.sublist(q, q + 16));
            q += 16;
          }
          if (objFlags & 2 != 0) {
            inherited = Uint8List.fromList(b.sublist(q, q + 16));
            q += 16;
          }
        }
        var sid = Sid.fromBytes(b.sublist(q));
        out.add(Ace(aceType, aceFlags, mask, sid, objectType: objectType, inheritedObjectType: inherited));
        p += size;
      }
      return out;
    }

    return SecurityDescriptor(
      revision: revision,
      control: control,
      owner: sid(ownerOff),
      group: sid(groupOff),
      sacl: control & SdControl.saclPresent != 0 ? acl(saclOff) : null,
      dacl: control & SdControl.daclPresent != 0 ? acl(daclOff) : null,
    );
  }

  /// Serialises to a self-relative binary security descriptor.
  Uint8List toBytes() {
    var body = BytesBuilder();
    var header = ByteData(20);
    header.setUint8(0, revision);
    header.setUint8(1, 0);
    var ctrl = control | SdControl.selfRelative;
    if (dacl != null) ctrl |= SdControl.daclPresent;
    if (sacl != null) ctrl |= SdControl.saclPresent;
    header.setUint16(2, ctrl, Endian.little);
    var offset = 20;

    Uint8List aclBytes(List<Ace> aces) {
      var b = BytesBuilder();
      for (var ace in aces) {
        // the part after the 4-byte ACE header: mask, optional object data,
        // the trustee SID
        var rest = BytesBuilder();
        var mask = ByteData(4)..setUint32(0, ace.mask, Endian.little);
        rest.add(mask.buffer.asUint8List());
        if (ace.isObject) {
          var flags = (ace.objectType != null ? 1 : 0) | (ace.inheritedObjectType != null ? 2 : 0);
          var f = ByteData(4)..setUint32(0, flags, Endian.little);
          rest.add(f.buffer.asUint8List());
          if (ace.objectType != null) rest.add(ace.objectType!);
          if (ace.inheritedObjectType != null) rest.add(ace.inheritedObjectType!);
        }
        rest.add(ace.sid.bytes);
        var restBytes = rest.toBytes();
        var size = 4 + restBytes.length;
        var head = ByteData(4);
        head.setUint8(0, ace.type);
        head.setUint8(1, ace.flags);
        head.setUint16(2, size, Endian.little);
        b.add(head.buffer.asUint8List(0, 4));
        b.add(restBytes);
      }
      var header = ByteData(8);
      header.setUint8(0, 4); // ACL_REVISION_DS
      header.setUint16(2, b.length + 8, Endian.little);
      header.setUint16(4, aces.length, Endian.little);
      return Uint8List.fromList([...header.buffer.asUint8List(0, 8), ...b.toBytes()]);
    }

    var saclBytes = sacl == null ? Uint8List(0) : aclBytes(sacl!);
    var daclBytes = dacl == null ? Uint8List(0) : aclBytes(dacl!);
    var ownerBytes = owner?.bytes ?? Uint8List(0);
    var groupBytes = group?.bytes ?? Uint8List(0);

    var ownerOff = ownerBytes.isEmpty ? 0 : offset;
    offset += ownerBytes.length;
    var groupOff = groupBytes.isEmpty ? 0 : offset;
    offset += groupBytes.length;
    var saclOff = saclBytes.isEmpty ? 0 : offset;
    offset += saclBytes.length;
    var daclOff = daclBytes.isEmpty ? 0 : offset;

    header.setUint32(4, ownerOff, Endian.little);
    header.setUint32(8, groupOff, Endian.little);
    header.setUint32(12, saclOff, Endian.little);
    header.setUint32(16, daclOff, Endian.little);
    body.add(header.buffer.asUint8List(0, 20));
    body.add(ownerBytes);
    body.add(groupBytes);
    body.add(saclBytes);
    body.add(daclBytes);
    return body.toBytes();
  }

  SecurityDescriptor copy() => SecurityDescriptor(
        revision: revision,
        control: control,
        owner: owner,
        group: group,
        dacl: dacl?.map((a) => a.copy()).toList(),
        sacl: sacl?.map((a) => a.copy()).toList(),
      );
}
