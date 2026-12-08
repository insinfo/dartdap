import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../core/filter.dart';
import '../core/ntlm.dart';
import 'in_memory_directory.dart';
import 'ldap_entry.dart';
import 'operations.dart';

/// An account that may authenticate with NTLM: its entry DN and the NT
/// hash of its password (16 bytes).
class NtlmAccount {
  final String dn;
  final Uint8List ntHash;
  NtlmAccount(this.dn, List<int> ntHash) : ntHash = Uint8List.fromList(ntHash) {
    if (ntHash.length != 16) throw ArgumentError('An NT hash has 16 bytes');
  }
}

/// Finds the account of an NTLM authentication: [user] and [domain] as
/// sent by the client. Return null for an unknown user. Throw an
/// [LdapServerException] to refuse the account (disabled, locked, ...).
typedef NtlmAccountResolver = FutureOr<NtlmAccount?> Function(LdapClientContext context, String domain, String user);

/// NTLM authentication for [LdapServer] binds (MS-NLMP): the Sicily bind
/// used by Active Directory clients (`sicilyPackageDiscovery`,
/// `sicilyNegotiate`, `sicilyResponse`) and SASL `GSS-SPNEGO` carrying
/// NTLMSSP tokens (raw or in a SPNEGO wrapper).
///
/// The server sends a CHALLENGE with a random server challenge and checks
/// the client response with the NT hash of the account ([resolver]):
/// NTLMv2 (and LMv2), and NTLMv1 / NTLM2 session responses when
/// [allowNtlmV1] is set.
///
/// Not supported: message signing and sealing (the session continues in
/// clear text or under TLS), the MIC, channel binding (EPA), Kerberos and
/// pass-through to another domain.
///
/// The default [resolver] ([directoryResolver]) looks the user up by
/// `sAMAccountName`, `uid` or `cn` and takes the hash from `unicodePwd` (16
/// bytes, the Active Directory form), `sambaNTPassword` (32 hex digits,
/// the Samba schema) or a clear text `userPassword`.
class NtlmAuthenticator {
  /// The NetBIOS domain name sent in the challenge (e.g. `CORP`).
  String netbiosDomain;

  /// The DNS domain name (e.g. `corp.example.com`).
  String dnsDomain;

  /// The NetBIOS / DNS names of the server.
  String netbiosComputer;
  String dnsComputer;

  /// Accept NTLMv1 responses (weak; off by default, as on hardened
  /// domains).
  bool allowNtlmV1;

  /// Finds the account (see [NtlmAccountResolver]). Null = [directoryResolver].
  NtlmAccountResolver? resolver;

  /// Called after each authentication with its outcome (e.g. to count bad
  /// passwords or record the logon). [account] is null for unknown users.
  void Function(LdapClientContext context, NtlmAccount? account, bool success)? onResult;

  NtlmAuthenticator({
    this.netbiosDomain = 'WORKGROUP',
    this.dnsDomain = '',
    this.netbiosComputer = 'DARTDAP',
    this.dnsComputer = '',
    this.allowNtlmV1 = false,
    this.resolver,
    this.onResult,
  });

  /// A CHALLENGE answering [negotiate], with [serverChallenge].
  NtlmChallengeMessage challenge(NtlmNegotiateMessage negotiate, Uint8List serverChallenge) {
    var asked = negotiate.flags;
    var flags = Ntlm.negotiateNtlm |
        Ntlm.requestTarget |
        Ntlm.targetTypeDomain |
        Ntlm.negotiateTargetInfo |
        Ntlm.negotiateVersion |
        (asked & Ntlm.negotiateUnicode != 0 ? Ntlm.negotiateUnicode : Ntlm.negotiateOem) |
        (asked & Ntlm.negotiateAlwaysSign) |
        (asked & Ntlm.negotiateExtendedSessionSecurity) |
        (asked & Ntlm.negotiate128) |
        (asked & Ntlm.negotiate56);
    var info = Ntlm.encodeAvPairs({
      Ntlm.avNbDomainName: Ntlm.utf16le(netbiosDomain),
      Ntlm.avNbComputerName: Ntlm.utf16le(netbiosComputer),
      if (dnsDomain.isNotEmpty) Ntlm.avDnsDomainName: Ntlm.utf16le(dnsDomain),
      if (dnsComputer.isNotEmpty) Ntlm.avDnsComputerName: Ntlm.utf16le(dnsComputer),
      if (dnsDomain.isNotEmpty) Ntlm.avDnsTreeName: Ntlm.utf16le(dnsDomain),
      Ntlm.avTimestamp: _u64(Ntlm.fileTimeNow()),
    });
    return NtlmChallengeMessage(flags, serverChallenge, netbiosDomain, info);
  }

  static Uint8List _u64(int v) {
    var b = Uint8List(8);
    var big = BigInt.from(v);
    for (var i = 0; i < 8; i++) {
      b[i] = ((big >> (8 * i)) & BigInt.from(0xFF)).toInt();
    }
    return b;
  }

  /// True if [domain] (as sent by a client) names this domain or is empty.
  bool isOwnDomain(String domain) {
    var d = domain.trim().toLowerCase();
    return d.isEmpty || d == '.' || d == netbiosDomain.toLowerCase() || (dnsDomain.isNotEmpty && d == dnsDomain.toLowerCase());
  }

  /// The default account lookup in [directory] (see [NtlmAuthenticator]).
  static NtlmAccount? directoryResolver(InMemoryDirectory directory, String user) {
    var u = user.trim();
    if (u.isEmpty) return null;
    for (var attr in const ['sAMAccountName', 'uid', 'cn']) {
      var found = directory.search('', filter: Filter.equals(attr, u), attributes: const ['*', '+'], sizeLimit: 2);
      if (found.length != 1) continue;
      var e = directory.getEntryRef(found.first.dn);
      if (e == null) continue;
      var hash = ntHashOf(e);
      if (hash != null) return NtlmAccount(e.dn, hash);
    }
    return null;
  }

  /// The NT hash stored in [entry]: `unicodePwd` (16 bytes),
  /// `sambaNTPassword` (hex) or a clear text `userPassword` (values with a
  /// `{scheme}` prefix are skipped). Null if there is none.
  static Uint8List? ntHashOf(LdapEntry entry) {
    var u = entry.getBytes('unicodePwd');
    if (u != null && u.length == 16) return u;
    var samba = entry.getString('sambaNTPassword')?.trim();
    if (samba != null && RegExp(r'^[0-9a-fA-F]{32}$').hasMatch(samba)) {
      return Uint8List.fromList([for (var i = 0; i < 32; i += 2) int.parse(samba.substring(i, i + 2), radix: 16)]);
    }
    var clear = entry.get('userPassword')?.values;
    if (clear != null) {
      for (var v in clear) {
        var s = utf8.decode(v, allowMalformed: true);
        if (s.startsWith('{')) continue;
        return Ntlm.ntHash(s);
      }
    }
    return null;
  }
}
