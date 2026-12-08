part of 'ldap_protocol.dart';

/// Defines various LDAP response types

//
// BindResponse ::= [APPLICATION 1] SEQUENCE {
//              COMPONENTS OF LDAPResult,
//              serverSaslCreds    [7] OCTET STRING OPTIONAL }

class BindResponse extends ResponseOp {
  BindResponse(super.m);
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
