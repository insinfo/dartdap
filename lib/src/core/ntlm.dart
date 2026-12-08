import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/api.dart' show KeyParameter;
import 'package:pointycastle/block/desede_engine.dart';
import 'package:pointycastle/digests/md4.dart';
import 'package:pointycastle/digests/md5.dart';
import 'package:pointycastle/macs/hmac.dart';

/// NTLM (MS-NLMP) authentication: the messages, the NT hash and the
/// NTLMv1 / NTLMv2 challenge-response computations, for LDAP NTLM binds
/// (client: `LdapConnection.bindNtlm`; server: `NtlmAuthenticator`).
///
/// Only authentication is implemented: no signing / sealing of the
/// following messages (use TLS for confidentiality), no MIC check and no
/// channel binding. Kerberos is not supported.
class Ntlm {
  Ntlm._();

  /// The 8-byte signature `NTLMSSP\0` at the start of every message.
  static final Uint8List signature = Uint8List.fromList([0x4E, 0x54, 0x4C, 0x4D, 0x53, 0x53, 0x50, 0x00]);

  // negotiate flags (MS-NLMP 2.2.2.5)
  static const negotiateUnicode = 0x00000001;
  static const negotiateOem = 0x00000002;
  static const requestTarget = 0x00000004;
  static const negotiateSign = 0x00000010;
  static const negotiateSeal = 0x00000020;
  static const negotiateLmKey = 0x00000080;
  static const negotiateNtlm = 0x00000200;
  static const negotiateAnonymous = 0x00000800;
  static const negotiateAlwaysSign = 0x00008000;
  static const targetTypeDomain = 0x00010000;
  static const targetTypeServer = 0x00020000;
  static const negotiateExtendedSessionSecurity = 0x00080000;
  static const negotiateTargetInfo = 0x00800000;
  static const negotiateVersion = 0x02000000;
  static const negotiate128 = 0x20000000;
  static const negotiateKeyExchange = 0x40000000;
  static const negotiate56 = 0x80000000;

  // AV pair ids (MS-NLMP 2.2.2.1)
  static const avEol = 0;
  static const avNbComputerName = 1;
  static const avNbDomainName = 2;
  static const avDnsComputerName = 3;
  static const avDnsDomainName = 4;
  static const avDnsTreeName = 5;
  static const avFlags = 6;
  static const avTimestamp = 7;

  /// The NT hash of [password]: MD4 of its UTF-16LE encoding. This is the
  /// value Active Directory keeps in `unicodePwd` and Samba in
  /// `sambaNTPassword` (as hex).
  static Uint8List ntHash(String password) => MD4Digest().process(utf16le(password));

  /// [s] encoded as UTF-16LE.
  static Uint8List utf16le(String s) {
    var out = Uint8List(s.length * 2);
    for (var i = 0; i < s.length; i++) {
      var c = s.codeUnitAt(i);
      out[2 * i] = c & 0xFF;
      out[2 * i + 1] = c >> 8;
    }
    return out;
  }

  /// Decodes UTF-16LE bytes.
  static String fromUtf16le(List<int> b) {
    var units = <int>[];
    for (var i = 0; i + 1 < b.length; i += 2) {
      units.add(b[i] | (b[i + 1] << 8));
    }
    return String.fromCharCodes(units);
  }

  /// HMAC-MD5 of [data] with [key].
  static Uint8List hmacMd5(List<int> key, List<int> data) {
    var mac = HMac(MD5Digest(), 64)..init(KeyParameter(Uint8List.fromList(key)));
    return mac.process(Uint8List.fromList(data));
  }

  /// MD5 of [data].
  static Uint8List md5(List<int> data) => MD5Digest().process(Uint8List.fromList(data));

  /// NTOWFv2: the NTLMv2 key of [user] in [domain] from the NT hash.
  static Uint8List ntowfV2(List<int> ntHash, String user, String domain) =>
      hmacMd5(ntHash, utf16le(user.toUpperCase() + domain));

  /// The NTLMv2 response (NTProofStr followed by [blob]).
  static Uint8List ntlmV2Response(List<int> ntHash, String user, String domain, List<int> serverChallenge, List<int> blob) {
    var key = ntowfV2(ntHash, user, domain);
    var proof = hmacMd5(key, [...serverChallenge, ...blob]);
    return Uint8List.fromList([...proof, ...blob]);
  }

  /// The LMv2 response: HMAC(key, server challenge + client challenge)
  /// followed by the client challenge.
  static Uint8List lmV2Response(List<int> ntHash, String user, String domain, List<int> serverChallenge, List<int> clientChallenge) {
    var key = ntowfV2(ntHash, user, domain);
    return Uint8List.fromList([...hmacMd5(key, [...serverChallenge, ...clientChallenge]), ...clientChallenge]);
  }

  /// The NTLMv2 blob ("temp") with [timestamp] (a FILETIME), the
  /// [clientChallenge] and the server [targetInfo].
  static Uint8List ntlmV2Blob(int timestamp, List<int> clientChallenge, List<int> targetInfo) {
    var b = BytesBuilder();
    b.add([1, 1, 0, 0, 0, 0, 0, 0]);
    b.add(_u64(timestamp));
    b.add(clientChallenge);
    b.add([0, 0, 0, 0]);
    b.add(targetInfo);
    b.add([0, 0, 0, 0]);
    return b.toBytes();
  }

  /// The NTLMv1 response: DESL(NT hash, challenge). With extended session
  /// security the challenge is MD5(server challenge + client challenge)
  /// truncated to 8 bytes.
  static Uint8List ntlmV1Response(List<int> ntHash, List<int> serverChallenge, {List<int>? clientChallenge}) {
    var challenge = clientChallenge == null
        ? serverChallenge
        : md5([...serverChallenge, ...clientChallenge]).sublist(0, 8);
    return desl(ntHash, challenge);
  }

  /// DESL (MS-NLMP 6): three DES encryptions of [data] with the 16-byte
  /// [key] padded to 21 bytes.
  static Uint8List desl(List<int> key, List<int> data) {
    var k = Uint8List(21)..setRange(0, 16, key);
    return Uint8List.fromList([
      ..._des(k.sublist(0, 7), data),
      ..._des(k.sublist(7, 14), data),
      ..._des(k.sublist(14, 21), data),
    ]);
  }

  static Uint8List _des(List<int> key7, List<int> data) {
    var k = Uint8List(8);
    k[0] = key7[0];
    k[1] = ((key7[0] << 7) | (key7[1] >> 1)) & 0xFF;
    k[2] = ((key7[1] << 6) | (key7[2] >> 2)) & 0xFF;
    k[3] = ((key7[2] << 5) | (key7[3] >> 3)) & 0xFF;
    k[4] = ((key7[3] << 4) | (key7[4] >> 4)) & 0xFF;
    k[5] = ((key7[4] << 3) | (key7[5] >> 5)) & 0xFF;
    k[6] = ((key7[5] << 2) | (key7[6] >> 6)) & 0xFF;
    k[7] = (key7[6] << 1) & 0xFF;
    for (var i = 0; i < 8; i++) {
      // odd parity in the low bit (ignored by DES, set for correctness)
      var b = k[i] & 0xFE;
      var ones = 0;
      for (var j = 1; j < 8; j++) {
        if (b & (1 << j) != 0) ones++;
      }
      k[i] = b | (ones % 2 == 0 ? 1 : 0);
    }
    // 3DES with three equal keys is single DES
    var engine = DESedeEngine()..init(true, KeyParameter(Uint8List.fromList([...k, ...k, ...k])));
    var out = Uint8List(8);
    engine.processBlock(Uint8List.fromList(data), 0, out, 0);
    return out;
  }

  /// The current time as a Windows FILETIME (100 ns since 1601).
  static int fileTimeNow() => DateTime.now().toUtc().microsecondsSinceEpoch * 10 + 116444736000000000;

  /// Encodes AV pairs (with the terminating MsvAvEOL).
  static Uint8List encodeAvPairs(Map<int, List<int>> pairs) {
    var b = BytesBuilder();
    pairs.forEach((id, value) {
      if (id == avEol) return;
      b.add(_u16(id));
      b.add(_u16(value.length));
      b.add(value);
    });
    b.add([0, 0, 0, 0]);
    return b.toBytes();
  }

  /// Decodes AV pairs.
  static Map<int, Uint8List> decodeAvPairs(List<int> data) {
    var out = <int, Uint8List>{};
    var i = 0;
    while (i + 4 <= data.length) {
      var id = data[i] | (data[i + 1] << 8);
      var len = data[i + 2] | (data[i + 3] << 8);
      if (id == avEol) break;
      if (i + 4 + len > data.length) break;
      out[id] = Uint8List.fromList(data.sublist(i + 4, i + 4 + len));
      i += 4 + len;
    }
    return out;
  }

  /// The message type (1, 2 or 3) of [message], or null if it is not an
  /// NTLM message.
  static int? messageType(List<int> message) {
    if (message.length < 12) return null;
    for (var i = 0; i < 8; i++) {
      if (message[i] != signature[i]) return null;
    }
    return _r32(message, 8);
  }

  /// Finds an NTLM message inside [token] (a raw message or one wrapped in
  /// SPNEGO). Returns it from its signature to the end, or null.
  static Uint8List? unwrap(List<int> token) {
    outer:
    for (var i = 0; i + 8 <= token.length; i++) {
      for (var j = 0; j < 8; j++) {
        if (token[i + j] != signature[j]) continue outer;
      }
      return Uint8List.fromList(token.sublist(i));
    }
    return null;
  }

  static Uint8List _u16(int v) => Uint8List(2)..buffer.asByteData().setUint16(0, v, Endian.little);
  static Uint8List _u32(int v) => Uint8List(4)..buffer.asByteData().setUint32(0, v, Endian.little);
  static Uint8List _u64(int v) {
    var b = Uint8List(8);
    var big = BigInt.from(v);
    for (var i = 0; i < 8; i++) {
      b[i] = ((big >> (8 * i)) & BigInt.from(0xFF)).toInt();
    }
    return b;
  }

  static int _r16(List<int> b, int o) => b[o] | (b[o + 1] << 8);
  static int _r32(List<int> b, int o) => b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24);

  static Uint8List _field(List<int> msg, int offset) {
    var len = _r16(msg, offset);
    var at = _r32(msg, offset + 4);
    if (len == 0) return Uint8List(0);
    if (at + len > msg.length) throw const FormatException('NTLM field out of range');
    return Uint8List.fromList(msg.sublist(at, at + len));
  }

  static final Random _random = Random.secure();

  /// [n] random bytes.
  static Uint8List randomBytes(int n) => Uint8List.fromList(List.generate(n, (_) => _random.nextInt(256)));
}

/// NEGOTIATE_MESSAGE (type 1).
class NtlmNegotiateMessage {
  final int flags;
  final String domain;
  final String workstation;

  NtlmNegotiateMessage({
    this.flags = Ntlm.negotiateUnicode |
        Ntlm.negotiateOem |
        Ntlm.requestTarget |
        Ntlm.negotiateNtlm |
        Ntlm.negotiateAlwaysSign |
        Ntlm.negotiateExtendedSessionSecurity |
        Ntlm.negotiate128 |
        Ntlm.negotiate56,
    this.domain = '',
    this.workstation = '',
  });

  factory NtlmNegotiateMessage.parse(List<int> m) {
    if (Ntlm.messageType(m) != 1 || m.length < 16) throw const FormatException('Not an NTLM NEGOTIATE message');
    return NtlmNegotiateMessage(flags: Ntlm._r32(m, 12));
  }

  Uint8List encode() {
    var b = BytesBuilder();
    b.add(Ntlm.signature);
    b.add(Ntlm._u32(1));
    b.add(Ntlm._u32(flags));
    // domain and workstation fields left empty (offset after the header)
    b.add([0, 0, 0, 0, 32, 0, 0, 0]);
    b.add([0, 0, 0, 0, 32, 0, 0, 0]);
    return b.toBytes();
  }
}

/// CHALLENGE_MESSAGE (type 2).
class NtlmChallengeMessage {
  final int flags;
  final Uint8List serverChallenge;
  final String targetName;
  final Uint8List targetInfo;

  NtlmChallengeMessage(this.flags, this.serverChallenge, this.targetName, this.targetInfo);

  factory NtlmChallengeMessage.parse(List<int> m) {
    if (Ntlm.messageType(m) != 2 || m.length < 32) throw const FormatException('Not an NTLM CHALLENGE message');
    var flags = Ntlm._r32(m, 20);
    var name = Ntlm._field(m, 12);
    var info = m.length >= 48 ? Ntlm._field(m, 40) : Uint8List(0);
    return NtlmChallengeMessage(flags, Uint8List.fromList(m.sublist(24, 32)),
        flags & Ntlm.negotiateUnicode != 0 ? Ntlm.fromUtf16le(name) : latin1.decode(name), info);
  }

  /// The AV pairs of [targetInfo].
  Map<int, Uint8List> get avPairs => Ntlm.decodeAvPairs(targetInfo);

  Uint8List encode() {
    var name = Ntlm.utf16le(targetName);
    const header = 56;
    var b = BytesBuilder();
    b.add(Ntlm.signature);
    b.add(Ntlm._u32(2));
    b.add(Ntlm._u16(name.length));
    b.add(Ntlm._u16(name.length));
    b.add(Ntlm._u32(header));
    b.add(Ntlm._u32(flags));
    b.add(serverChallenge);
    b.add(Uint8List(8));
    b.add(Ntlm._u16(targetInfo.length));
    b.add(Ntlm._u16(targetInfo.length));
    b.add(Ntlm._u32(header + name.length));
    // version: 10.0 build 17763, NTLM revision 15
    b.add([10, 0, 0x63, 0x45, 0, 0, 0, 15]);
    b.add(name);
    b.add(targetInfo);
    return b.toBytes();
  }
}

/// AUTHENTICATE_MESSAGE (type 3).
class NtlmAuthenticateMessage {
  final Uint8List lmResponse;
  final Uint8List ntResponse;
  final String domain;
  final String user;
  final String workstation;
  final Uint8List encryptedSessionKey;
  final int flags;

  NtlmAuthenticateMessage(this.lmResponse, this.ntResponse, this.domain, this.user, this.workstation, this.flags,
      [Uint8List? encryptedSessionKey])
      : encryptedSessionKey = encryptedSessionKey ?? Uint8List(0);

  factory NtlmAuthenticateMessage.parse(List<int> m) {
    if (Ntlm.messageType(m) != 3 || m.length < 64) {
      throw const FormatException('Not an NTLM AUTHENTICATE message');
    }
    var flags = Ntlm._r32(m, 60);
    String str(Uint8List b) => flags & Ntlm.negotiateUnicode != 0 ? Ntlm.fromUtf16le(b) : latin1.decode(b);
    return NtlmAuthenticateMessage(Ntlm._field(m, 12), Ntlm._field(m, 20), str(Ntlm._field(m, 28)),
        str(Ntlm._field(m, 36)), str(Ntlm._field(m, 44)), flags, Ntlm._field(m, 52));
  }

  /// True for an anonymous authentication (empty responses).
  bool get isAnonymous => ntResponse.isEmpty && (lmResponse.isEmpty || (lmResponse.length == 1 && lmResponse[0] == 0));

  /// True if [ntResponse] is an NTLMv2 response.
  bool get isV2 => ntResponse.length > 24;

  /// Builds the AUTHENTICATE message answering [challenge] with an NTLMv2
  /// response for [user] in [domain], with the NT hash of the password.
  factory NtlmAuthenticateMessage.v2(NtlmChallengeMessage challenge, String domain, String user, List<int> ntHash,
      {String workstation = '', Uint8List? clientChallenge, int? timestamp}) {
    var cc = clientChallenge ?? Ntlm.randomBytes(8);
    var pairs = challenge.avPairs;
    var serverTime = pairs[Ntlm.avTimestamp];
    var time = timestamp ??
        (serverTime != null && serverTime.length == 8
            ? serverTime.buffer.asByteData(serverTime.offsetInBytes).getUint64(0, Endian.little)
            : Ntlm.fileTimeNow());
    var blob = Ntlm.ntlmV2Blob(time, cc, challenge.targetInfo);
    var nt = Ntlm.ntlmV2Response(ntHash, user, domain, challenge.serverChallenge, blob);
    var lm = serverTime != null ? Uint8List(24) : Ntlm.lmV2Response(ntHash, user, domain, challenge.serverChallenge, cc);
    var flags = challenge.flags &
        (Ntlm.negotiateUnicode |
            Ntlm.requestTarget |
            Ntlm.negotiateNtlm |
            Ntlm.negotiateAlwaysSign |
            Ntlm.negotiateExtendedSessionSecurity |
            Ntlm.negotiateTargetInfo |
            Ntlm.negotiate128 |
            Ntlm.negotiate56);
    return NtlmAuthenticateMessage(lm, nt, domain, user, workstation, flags | Ntlm.negotiateUnicode);
  }

  /// Builds an NTLMv1 AUTHENTICATE message (with extended session
  /// security, "NTLM2 session response", when the [challenge] offers it).
  factory NtlmAuthenticateMessage.v1(NtlmChallengeMessage challenge, String domain, String user, List<int> ntHash,
      {String workstation = '', Uint8List? clientChallenge}) {
    var ess = challenge.flags & Ntlm.negotiateExtendedSessionSecurity != 0;
    var cc = clientChallenge ?? Ntlm.randomBytes(8);
    var nt = Ntlm.ntlmV1Response(ntHash, challenge.serverChallenge, clientChallenge: ess ? cc : null);
    var lm = ess ? Uint8List.fromList([...cc, ...Uint8List(16)]) : nt;
    var flags = challenge.flags & (Ntlm.negotiateUnicode | Ntlm.negotiateNtlm | Ntlm.negotiateExtendedSessionSecurity);
    return NtlmAuthenticateMessage(lm, nt, domain, user, workstation, flags | Ntlm.negotiateUnicode);
  }

  Uint8List encode() {
    var d = Ntlm.utf16le(domain);
    var u = Ntlm.utf16le(user);
    var w = Ntlm.utf16le(workstation);
    const header = 64;
    var offset = header;
    var b = BytesBuilder();
    b.add(Ntlm.signature);
    b.add(Ntlm._u32(3));
    for (var f in [lmResponse, ntResponse, d, u, w, encryptedSessionKey]) {
      b.add(Ntlm._u16(f.length));
      b.add(Ntlm._u16(f.length));
      b.add(Ntlm._u32(offset));
      offset += f.length;
    }
    b.add(Ntlm._u32(flags));
    for (var f in [lmResponse, ntResponse, d, u, w, encryptedSessionKey]) {
      b.add(f);
    }
    return b.toBytes();
  }

  /// Checks the responses against the NT hash of the account, for the
  /// [serverChallenge] that was sent. NTLMv1 responses are accepted only
  /// with [allowV1].
  bool verify(List<int> ntHash, List<int> serverChallenge, {bool allowV1 = false}) {
    if (isV2) {
      var proof = ntResponse.sublist(0, 16);
      var blob = ntResponse.sublist(16);
      // the client used the domain name it sent; some clients upper-case it
      for (var dom in {domain, domain.toUpperCase(), ''}) {
        var expected = Ntlm.hmacMd5(Ntlm.ntowfV2(ntHash, user, dom), [...serverChallenge, ...blob]);
        if (_equal(expected, proof)) return true;
      }
      return false;
    }
    if (ntResponse.length == 24) {
      if (!allowV1) return false;
      if (flags & Ntlm.negotiateExtendedSessionSecurity != 0 && lmResponse.length >= 8) {
        if (_equal(Ntlm.ntlmV1Response(ntHash, serverChallenge, clientChallenge: lmResponse.sublist(0, 8)), ntResponse)) {
          return true;
        }
      }
      return _equal(Ntlm.ntlmV1Response(ntHash, serverChallenge), ntResponse);
    }
    if (ntResponse.isEmpty && lmResponse.length == 24) {
      // LMv2 only
      var cc = lmResponse.sublist(16);
      for (var dom in {domain, domain.toUpperCase(), ''}) {
        if (_equal(Ntlm.lmV2Response(ntHash, user, dom, serverChallenge, cc), lmResponse)) return true;
      }
    }
    return false;
  }

  static bool _equal(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) {
      d |= a[i] ^ b[i];
    }
    return d == 0;
  }
}
