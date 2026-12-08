part of 'ldap_protocol.dart';

/// Defines various LDAP response types

//
// BindResponse ::= [APPLICATION 1] SEQUENCE {
//              COMPONENTS OF LDAPResult,
//              serverSaslCreds    [7] OCTET STRING OPTIONAL }

class BindResponse extends ResponseOp {
  /// The serverSaslCreds of a SASL bind, if any.
  Uint8List? serverSaslCredentials;

  /// The raw matchedDN (Sicily binds carry the NTLM challenge in it).
  Uint8List matchedDnBytes = Uint8List(0);

  static const int TYPE_SERVER_SASL_CREDS = 0x87;

  BindResponse(LDAPMessage m) : super(m) {
    var elements = m.protocolOp.elements;
    if (elements.length > 1) matchedDnBytes = Uint8List.fromList(elements[1].valueBytes());
    for (var e in elements.skip(3)) {
      if (e.tag == TYPE_SERVER_SASL_CREDS) serverSaslCredentials = Uint8List.fromList(e.valueBytes());
    }
    _ldapResult = LdapBindResult(_ldapResult, serverSaslCredentials, matchedDnBytes);
  }
}

/// Search result done
///
///    SearchResultDone ::= [APPLICATION 5] LDAPResult

class SearchResultDone extends ResponseOp {
  SearchResultDone(super.m);
}

//  ModifyResponse ::= [APPLICATION 7] LDAPResult
//
class ModifyResponse extends ResponseOp {
  ModifyResponse(super.m);
}

/// A generic LDAP result.
/// This includes...
///      AddResponse ::= [APPLICATION 9] LDAPResult
///      DelResponse ::= [APPLICATION 11] LDAPResult
///      ModifyDNResponse ::= [APPLICATION 13] LDAPResult
///      CompareResponse ::= [APPLICATION 15] LDAPResult
///
class GenericResponse extends ResponseOp {
  GenericResponse(super.m);
}

// ExtendedResponse ::= [APPLICATION 24] SEQUENCE {
// COMPONENTS OF LDAPResult,
// responseName     [10] LDAPOID OPTIONAL,
// response         [11] OCTET STRING OPTIONAL }

class ExtendedResponse extends ResponseOp {
  static const int TYPE_EXTENDED_RESPONSE_OID = 0x8A;
  String? responseName;

  /// The response value decoded as UTF-8.
  String? response;

  /// The raw response value.
  Uint8List? responseValue;

  /// The BER type for the extended response value element.
  static const int TYPE_EXTENDED_RESPONSE_VALUE = 0x8B;

  ExtendedResponse(LDAPMessage m) : super(m) {
    // the optional components follow the LDAPResult, identified by tag
    for (var e in m.protocolOp.elements.skip(3)) {
      if (e.tag == TYPE_EXTENDED_RESPONSE_OID) {
        responseName = utf8.decode(e.valueBytes(), allowMalformed: true);
      } else if (e.tag == TYPE_EXTENDED_RESPONSE_VALUE) {
        responseValue = Uint8List.fromList(e.valueBytes());
        response = utf8.decode(responseValue!, allowMalformed: true);
      }
    }
  }
}
