import 'dart:io';
import 'dart:typed_data';
import 'dart:async';
import '../protocol/ldap_protocol.dart';

/// Total size (tag, length and value) of the BER object that starts at
/// [start] of [bytes], or null when there are not enough bytes to know it.
int? _messageSize(Uint8List bytes, int start) {
  final available = bytes.length - start;
  if (available < 2) return null;
  final firstLengthByte = bytes[start + 1]; // the tag is at position 0
  if (firstLengthByte & 0x80 == 0) return 2 + firstLengthByte;

  final lengthBytes = firstLengthByte & 0x7F;
  if (available < 2 + lengthBytes) return null;
  var size = 0;
  for (var i = 0; i < lengthBytes; i++) {
    size = (size << 8) | bytes[start + 2 + i];
  }
  return 2 + lengthBytes + size;
}

/// Returns a [StreamTransformer<Uint8List,LDAPMessage>] that transform a stream
/// of bytes to a stream of LDAP messages.
///
/// The log records are closures: a search returns one message per entry, and
/// building their texts with the logging off took a third of a large search.

StreamTransformer<Uint8List, LDAPMessage> createLdapTransformer() {
  // Bytes of an incomplete message. They are only joined when the message is
  // complete, so a large value is not copied again on every data event.
  final partial = BytesBuilder(copy: false);
  var needed = 0; // bytes [partial] must have before it is worth parsing

  return StreamTransformer.fromHandlers(
      handleData: (Uint8List data, EventSink<LDAPMessage> sink) {
    loggerRecvBytes.fine(
        () => 'received: ${data.length} (+${partial.length} leftover)');
    if (data.isEmpty) return;
    loggerRecvBytes.finest(() => 'received: $data');

    Uint8List buf;
    if (partial.isEmpty) {
      buf = data;
    } else {
      partial.add(data);
      if (partial.length < needed) return;
      buf = partial.takeBytes();
    }

    var start = 0;
    while (start < buf.length) {
      final size = _messageSize(buf, start);
      if (size == null || buf.length - start < size) {
        // Incomplete message: wait for more data
        partial.add(Uint8List.sublistView(buf, start));
        needed = size ?? partial.length + 1;
        break;
      }
      loggerRecvAsn1.fine(
          () => 'ASN.1 object received: tag=${buf[start]}, $size bytes');

      final msg =
          LDAPMessage.fromBytes(Uint8List.sublistView(buf, start, start + size));
      loggerConnection.finest(() => 'Adding message to sink m=$msg');
      sink.add(msg);
      start += size;
    }
  }, handleError: (Object error, StackTrace st, EventSink<LDAPMessage> sink) {
    if (error is TlsException) {
      var e = error;
      if (e.osError == null &&
          e.message ==
              'OSStatus = -9805: connection closed gracefully error -9805') {
        // Connection closed gracefully: ignore this, since it occurs
        // due to application deliberately closing the connection
        loggerRecvBytes.finest(
            () => 'LDAP stream transformer: closed gracefully: ${partial.length} bytes left over');
        return;
      }
    }
    loggerRecvBytes.severe('LDAP stream transformer: error=$error');
    throw error;
  }, handleDone: (EventSink<LDAPMessage> sink) {
    loggerRecvBytes.finest('LDAP stream transformer: byte stream done');
    sink.close();
  });
}
