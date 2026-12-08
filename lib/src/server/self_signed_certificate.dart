import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:pointycastle/api.dart' show KeyParameter, ParametersWithRandom, PrivateKeyParameter;
import 'package:pointycastle/asymmetric/api.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/key_generators/api.dart';
import 'package:pointycastle/key_generators/rsa_key_generator.dart';
import 'package:pointycastle/random/fortuna_random.dart';
import 'package:pointycastle/signers/rsa_signer.dart';

import 'distinguished_name.dart';

/// A self-signed X.509 certificate and its RSA private key, generated in
/// pure Dart (no openssl / keytool / Java), for test LDAPS servers.
///
/// ```dart
/// var cert = SelfSignedCertificate.generate(commonName: 'localhost');
/// await server.listenSecure(cert.securityContext());
/// ```
///
/// The certificate is X.509 v3, signed with SHA256withRSA, with the
/// subjectAltName (DNS names and IP addresses), keyUsage
/// (digitalSignature, keyEncipherment, keyCertSign) and extendedKeyUsage (serverAuth,
/// clientAuth) extensions. Clients must be told to accept it (e.g. trust
/// [certificatePem] or use a bad certificate handler).
///
/// It can also be a TLS client certificate (SASL EXTERNAL): give the
/// [subject] DN, use [securityContext] on the client and trust the
/// certificate on the server ([trustedBy]).
class SelfSignedCertificate {
  /// The certificate, DER encoded.
  final Uint8List certificateDer;

  /// The private key as PKCS#8 DER.
  final Uint8List privateKeyDer;

  SelfSignedCertificate._(this.certificateDer, this.privateKeyDer);

  /// Loads a certificate / key pair from PEM text (e.g. written earlier with
  /// [certificatePem] / [privateKeyPem]).
  factory SelfSignedCertificate.fromPem(String certificatePem, String privateKeyPem) =>
      SelfSignedCertificate._(_fromPem(certificatePem), _fromPem(privateKeyPem));

  /// Generates a new key pair and certificate.
  ///
  /// [keySize] is the RSA modulus size (2048 by default; generation takes
  /// about a second, more on slow machines). The certificate is valid from
  /// one day before now for [validity]. The subject is `CN=<commonName>`
  /// (with `O=<organization>`), or [subject], an RFC 4514 DN such as
  /// `CN=Ana,OU=People,DC=example,DC=com` (attribute types CN, OU, O, L,
  /// ST, C, DC, UID, E / emailAddress or dotted OIDs).
  factory SelfSignedCertificate.generate({
    String commonName = 'localhost',
    String? subject,
    String? organization,
    List<String> dnsNames = const ['localhost'],
    List<String> ipAddresses = const ['127.0.0.1', '::1'],
    Duration validity = const Duration(days: 3650),
    int keySize = 2048,
  }) {
    var random = FortunaRandom();
    var seed = Random.secure();
    random.seed(KeyParameter(Uint8List.fromList(List.generate(32, (_) => seed.nextInt(256)))));

    var generator = RSAKeyGenerator()
      ..init(ParametersWithRandom(RSAKeyGeneratorParameters(BigInt.from(65537), keySize, 64), random));
    var pair = generator.generateKeyPair();
    // (pointycastle 3 types the pair loosely, pointycastle 4 precisely)
    final Object pub = pair.publicKey;
    final Object priv = pair.privateKey;
    var publicKey = pub as RSAPublicKey;
    var privateKey = priv as RSAPrivateKey;

    var sha256WithRsa = ASN1Sequence()
      ..add(ASN1ObjectIdentifier.fromComponentString('1.2.840.113549.1.1.11'))
      ..add(ASN1Null());

    var name = ASN1Sequence();
    if (subject != null) {
      // the RDNSequence starts with the most significant RDN
      for (var rdn in DistinguishedName.parse(subject).rdns.reversed) {
        var set = ASN1Set();
        for (var ava in rdn.components) {
          set.add(_rdn(_attributeOid(ava.type), ava.value).elements.single);
        }
        name.add(set);
      }
    } else {
      if (organization != null) name.add(_rdn('2.5.4.10', organization));
      name.add(_rdn('2.5.4.3', commonName));
    }

    var now = DateTime.now().toUtc();
    var validityElement = ASN1Sequence()
      ..add(_time(now.subtract(const Duration(days: 1))))
      ..add(_time(now.add(validity)));

    var rsaPublicKey = ASN1Sequence()
      ..add(ASN1Integer(publicKey.modulus!))
      ..add(ASN1Integer(publicKey.publicExponent!));
    var spki = ASN1Sequence()
      ..add(ASN1Sequence()
        ..add(ASN1ObjectIdentifier.fromComponentString('1.2.840.113549.1.1.1'))
        ..add(ASN1Null()))
      ..add(ASN1BitString(rsaPublicKey.encodedBytes));

    // extensions
    var san = ASN1Sequence();
    for (var d in dnsNames) {
      san.add(ASN1OctetString(utf8.encode(d), tag: 0x82)); // dNSName [2] IA5String
    }
    for (var ip in ipAddresses) {
      san.add(ASN1OctetString(InternetAddress(ip).rawAddress, tag: 0x87)); // iPAddress [7]
    }
    var extensions = ASN1Sequence();
    if (san.elements.isNotEmpty) extensions.add(_extension('2.5.29.17', false, san.encodedBytes));
    // keyUsage: digitalSignature (bit 0) + keyEncipherment (bit 2) + keyCertSign
    // (bit 5) -> 0xA4, 2 unused bits. keyCertSign lets TLS stacks accept the
    // self-signed certificate as its own trust anchor (client certificates).
    extensions.add(_extension('2.5.29.15', true, ASN1BitString([0xA4], unusedbits: 2).encodedBytes));
    var eku = ASN1Sequence()
      ..add(ASN1ObjectIdentifier.fromComponentString('1.3.6.1.5.5.7.3.1'))
      ..add(ASN1ObjectIdentifier.fromComponentString('1.3.6.1.5.5.7.3.2'));
    extensions.add(_extension('2.5.29.37', false, eku.encodedBytes));
    var basic = ASN1Sequence(); // cA FALSE (default)
    extensions.add(_extension('2.5.29.19', true, basic.encodedBytes));

    var serialBytes = List.generate(16, (_) => seed.nextInt(256));
    serialBytes[0] &= 0x7f; // positive
    serialBytes[0] |= 0x01;
    var serial = BigInt.parse(serialBytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join(), radix: 16);

    var tbs = ASN1Sequence()
      ..add(ASN1Sequence(tag: 0xA0)..add(ASN1Integer.fromInt(2))) // v3
      ..add(ASN1Integer(serial))
      ..add(sha256WithRsa)
      ..add(name)
      ..add(validityElement)
      ..add(name)
      ..add(spki)
      ..add(ASN1Sequence(tag: 0xA3)..add(extensions));
    var tbsBytes = tbs.encodedBytes;

    var signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(privateKey));
    var signature = signer.generateSignature(tbsBytes);

    var cert = ASN1Sequence()
      ..add(ASN1Object.fromBytes(tbsBytes))
      ..add(ASN1Sequence()
        ..add(ASN1ObjectIdentifier.fromComponentString('1.2.840.113549.1.1.11'))
        ..add(ASN1Null()))
      ..add(ASN1BitString(signature.bytes));

    // PKCS#1 RSAPrivateKey wrapped in PKCS#8
    var p = privateKey.p!;
    var q = privateKey.q!;
    var d = privateKey.privateExponent!;
    var rsaPrivate = ASN1Sequence()
      ..add(ASN1Integer.fromInt(0))
      ..add(ASN1Integer(privateKey.modulus!))
      ..add(ASN1Integer(publicKey.publicExponent!))
      ..add(ASN1Integer(d))
      ..add(ASN1Integer(p))
      ..add(ASN1Integer(q))
      ..add(ASN1Integer(d % (p - BigInt.one)))
      ..add(ASN1Integer(d % (q - BigInt.one)))
      ..add(ASN1Integer(q.modInverse(p)));
    var pkcs8 = ASN1Sequence()
      ..add(ASN1Integer.fromInt(0))
      ..add(ASN1Sequence()
        ..add(ASN1ObjectIdentifier.fromComponentString('1.2.840.113549.1.1.1'))
        ..add(ASN1Null()))
      ..add(ASN1OctetString(rsaPrivate.encodedBytes));

    return SelfSignedCertificate._(cert.encodedBytes, pkcs8.encodedBytes);
  }

  /// The certificate in PEM format (`-----BEGIN CERTIFICATE-----`).
  String get certificatePem => _pem('CERTIFICATE', certificateDer);

  /// The private key in PEM format (`-----BEGIN PRIVATE KEY-----`, PKCS#8).
  String get privateKeyPem => _pem('PRIVATE KEY', privateKeyDer);

  /// A [SecurityContext] for a TLS server using this certificate and key.
  SecurityContext securityContext() => SecurityContext()
    ..useCertificateChainBytes(utf8.encode(certificatePem))
    ..usePrivateKeyBytes(utf8.encode(privateKeyPem));

  /// A client [SecurityContext] that trusts this certificate.
  SecurityContext clientSecurityContext({bool withTrustedRoots = false}) =>
      SecurityContext(withTrustedRoots: withTrustedRoots)..setTrustedCertificatesBytes(utf8.encode(certificatePem));

  /// Adds this certificate to the trusted certificates of [context] (e.g. a
  /// server context that must accept this client certificate). Returns
  /// [context].
  SecurityContext trustedBy(SecurityContext context) {
    context.setTrustedCertificatesBytes(utf8.encode(certificatePem));
    return context;
  }

  static const _attributeOids = {
    'cn': '2.5.4.3',
    'ou': '2.5.4.11',
    'o': '2.5.4.10',
    'l': '2.5.4.7',
    'st': '2.5.4.8',
    'c': '2.5.4.6',
    'street': '2.5.4.9',
    'dc': '0.9.2342.19200300.100.1.25',
    'uid': '0.9.2342.19200300.100.1.1',
    'e': '1.2.840.113549.1.9.1',
    'emailaddress': '1.2.840.113549.1.9.1',
  };

  static String _attributeOid(String type) {
    var oid = _attributeOids[type.toLowerCase()];
    if (oid != null) return oid;
    if (RegExp(r'^\d+(\.\d+)+$').hasMatch(type)) return type;
    throw ArgumentError('unknown attribute type in the subject: $type');
  }

  static ASN1Set _rdn(String oid, String value) => ASN1Set()
    ..add(ASN1Sequence()
      ..add(ASN1ObjectIdentifier.fromComponentString(oid))
      // dc, e-mail: IA5String; the rest UTF8String
      ..add(oid == '0.9.2342.19200300.100.1.25' || oid == '1.2.840.113549.1.9.1'
          ? ASN1IA5String(value)
          : ASN1UTF8String(value)));

  static ASN1Object _time(DateTime t) =>
      t.year >= 2050 ? ASN1GeneralizedTime(t) : ASN1UtcTime(t);

  static ASN1Sequence _extension(String oid, bool critical, List<int> value) {
    var s = ASN1Sequence()..add(ASN1ObjectIdentifier.fromComponentString(oid));
    if (critical) s.add(ASN1Boolean(true));
    s.add(ASN1OctetString(Uint8List.fromList(value)));
    return s;
  }

  static String _pem(String label, List<int> der) {
    var b64 = base64.encode(der);
    var b = StringBuffer('-----BEGIN $label-----\n');
    for (var i = 0; i < b64.length; i += 64) {
      b.writeln(b64.substring(i, min(i + 64, b64.length)));
    }
    b.writeln('-----END $label-----');
    return b.toString();
  }

  static Uint8List _fromPem(String pem) {
    var body = pem
        .split('\n')
        .map((l) => l.trim())
        .where((l) => l.isNotEmpty && !l.startsWith('-----'))
        .join();
    return base64.decode(body);
  }
}
