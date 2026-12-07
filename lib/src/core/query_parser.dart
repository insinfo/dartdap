import 'dart:convert';

import 'package:asn1lib/asn1lib.dart';
import 'package:dartdap_plus/dartdap_plus.dart';
import 'package:petitparser/petitparser.dart';
// import 'package:petitparser/debug.dart';

// Create LDAP Queries using https://tools.ietf.org/html/rfc2254 syntax

final _queryDefinition = QueryParserDefinition();
final _parser = _queryDefinition.build();

Filter parseQuery(String input) {
  // For debugging uncomment the next lines
  // var result = trace(_parser, output: (x) => print(x)).parse(input);
  var result = _parser.parse(input);
  if (result is Success) {
    return result.value;
  } else {
    throw LdapParseException('Cant parse filter \'$input\'. Error is ${result.message}');
  }
}

// The grammar turns the parsed stream into a Filter
class QueryParserDefinition extends QueryGrammarDefinition {
  const QueryParserDefinition();

  @override
  Parser attr() => super.attr().flatten();
  @override
  Parser value() => super.value().flatten();

  @override
  Parser filter() => super.filter().map((each) => each[1]);

  @override
  Parser<List<Filter>> filterlist() => super.filterlist().map((each) {
        return List<Filter>.from(each);
        //
      });

  @override
  Parser<Filter> simple() => super.simple().map((each) {
        var token = each[1] as Token;
        var operator = token.value as String;
        var attrName = each[0];
        var val = each[2];

        val = ASN1OctetString(val);

        switch (operator) {
          case '=':
            return Filter.equals(attrName, val);
          case '~=':
            return Filter.approx(attrName, val);
          case '>=':
            return Filter.greaterOrEquals(attrName, val);
          case '<=':
            return Filter.lessOrEquals(attrName, val);
          default:
            throw Exception('Parser error (bad grammar spec). Report this bug');
        }
      });

  @override
  Parser<Filter> and() => super.and().map((each) => Filter.and(List<Filter>.from(each[1])));

  @override
  Parser<Filter> or() => super.or().map((each) => Filter.or(List<Filter>.from(each[1])));

  @override
  Parser<Filter> not() => super.not().map((each) => Filter.not(each[1]));

  @override
  Parser oid() => super.oid().flatten();

  @override
  Parser matchingrule() => super.matchingrule().map((each) => each[1]);

  @override
  Parser dnattrs() => super.dnattrs().map((each) => true);

  @override
  Parser<Filter> extensibleWithAttr() =>
      super.extensibleWithAttr().map((each) => Filter.extensible(
          attributeName: each[0] as String,
          dnAttributes: each[1] == true,
          matchingRule: each[2] as String?,
          value: _unescapeValue(each[4] as String?)));

  @override
  Parser<Filter> extensibleWithoutAttr() =>
      super.extensibleWithoutAttr().map((each) => Filter.extensible(
          dnAttributes: each[0] == true,
          matchingRule: each[1] as String,
          value: _unescapeValue(each[3] as String?)));

  // Decode the RFC 4515 `\XX` escapes of an assertion value into raw bytes.
  // A backslash that is not followed by two hex digits is kept as-is
  // (lenient), so DN values with DN-level escapes like `\,` still work.
  static ASN1OctetString _unescapeValue(String? s) {
    if (s == null || s.isEmpty) return ASN1OctetString(<int>[]);
    // Work on the UTF-8 bytes: multi-byte UTF-8 sequences never contain
    // ASCII bytes, so a 0x5C byte is always a real backslash.
    var bytes = utf8.encode(s);
    var out = <int>[];
    for (var i = 0; i < bytes.length; ++i) {
      if (bytes[i] == 0x5c &&
          i + 2 < bytes.length &&
          _isHex(bytes[i + 1]) &&
          _isHex(bytes[i + 2])) {
        out.add(int.parse(String.fromCharCodes(bytes, i + 1, i + 3), radix: 16));
        i += 2;
      } else {
        out.add(bytes[i]);
      }
    }
    return ASN1OctetString(out);
  }

  static bool _isHex(int c) =>
      (c >= 0x30 && c <= 0x39) || // 0-9
      (c >= 0x41 && c <= 0x46) || // A-F
      (c >= 0x61 && c <= 0x66); // a-f

  // flatten the nested list - omitting the * token. See the substring() method
  List<String> _flatten(List each) {
    var s = <String>[];
    for (var val in each) {
      if (val is List) {
        s.addAll(_flatten(val));
      } else if (val is String) {
        s.add(val);
      }
    }
    return s;
  }

  // Complex - but see the grammar rule in the super class for an explanation
  @override
  Parser<Filter> substring() => super.substring().map((each) {
        var init = each[2];
        var finalVal = each[4];
        var any = _flatten(each[3]);

        // There is a special case where the substring grammar also
        // matches the present filter. This can possibly
        // be fixed in the grammar spec - but this works:
        if (init == null && finalVal == null && any.isEmpty) {
          return Filter.present(each[0]);
        }

        return SubstringFilter.rfc224(each[0], // attribute name
            initial: init,
            any: any,
            finalValue: finalVal);
      });
}

// Typedef to keep pedantic happy
typedef _ParserFunc = Parser<dynamic> Function();

// Grammar comments taken from: https://tools.ietf.org/html/rfc2254
class QueryGrammarDefinition extends GrammarDefinition {
  const QueryGrammarDefinition();

  Parser token(Object input) {
    if (input is Parser) {
      return input.token().trim();
    } else if (input is String) {
      return token(input.length == 1 ? char(input) : string(input));
    } else if (input is _ParserFunc) {
      return token(ref0(input));
    }
    throw ArgumentError.value(input, 'invalid token parser');
  }

  Parser LPAREN() => ref1(token, '(');

  Parser RPAREN() => ref1(token, ')');

  Parser and() => ref1(token, '&') & ref0(filterlist);

  Parser or() => ref1(token, '|') & ref0(filterlist);

  Parser not() => ref1(token, '!') & ref0(filter);

  Parser EQUAL() => ref1(token, '=');

  Parser approx() => ref1(token, '~=');

  Parser GREATER() => ref1(token, '>=');

  Parser LESS() => ref1(token, '<=');

  // NOTE: This needs to be uppercase to avoid conflict with the petit star()
  Parser STAR() => ref1(token, '*');

  //  filterlist = 1*filter
  Parser filterlist() => ref0(filter).plus();

  @override
  Parser start() => ref0(filter).end();

  //  filter     = '(' filtercomp ')'
  Parser filter() => LPAREN() & ref0(filtercomp) & RPAREN();

  //  filtercomp = and / or / not / item
  Parser filtercomp() => ref0(and) | ref0(or) | ref0(not) | ref0(item);

  // item       = simple / present / substring / extensible
  // The extensible rule is tried first: it always contains ':=' and the
  // attr rule does not accept ':' so there is no overlap with the others.
  Parser item() =>
      ref0(extensible) | ref0(substring) | ref0(simple) | ref0(present);
  //       ref0(substring).starGreedy(STAR()) | ref0(simple) | ref0(present);
  //Parser item() => ref0(simple) | ref0(present) | ref0(substring) | ref0(extensible);

  //  simple     = attr filtertype value
  Parser simple() => ref0(attr) & ref0(filtertype) & ref0(value);

  //  filtertype = equal / approx / greater / less
  Parser filtertype() => ref0(EQUAL) | ref0(approx) | ref0(GREATER) | ref0(LESS);

  //  present    = attr '=*'
  Parser present() => ref0(attr) & ref1(token, '=*');

  //  extensible = attr [':dn'] [':' matchingrule] ':=' value
  //  / [':dn'] ':' matchingrule ':=' value
  // (RFC 4515 section 3; at least one of attr / matchingrule is required)
  Parser extensible() =>
      ref0(extensibleWithAttr) | ref0(extensibleWithoutAttr);

  Parser extensibleWithAttr() =>
      ref0(attr) &
      ref0(dnattrs).optional() &
      ref0(matchingrule).optional() &
      ref0(EXTENSIBLE_EQUAL) &
      ref0(extensibleValue);

  Parser extensibleWithoutAttr() =>
      ref0(dnattrs).optional() &
      ref0(matchingrule) &
      ref0(EXTENSIBLE_EQUAL) &
      ref0(extensibleValue);

  // dnattrs = ':' 'dn' (case insensitive). The lookahead for ':' keeps a
  // matching rule descriptor that starts with 'dn' from being consumed.
  Parser dnattrs() => char(':') & pattern('dD') & pattern('nN') & char(':').and();

  //  matchingrule = ':' MatchingRuleId  (numericoid or descr)
  Parser matchingrule() => char(':') & ref0(oid);

  Parser oid() => pattern('a-zA-Z0-9.-').plus();

  Parser EXTENSIBLE_EQUAL() => string(':=');

  // An extensible assertion value may be empty.
  Parser extensibleValue() => ref0(value).optional();

  //  subtstring match
  //  substring  = attr '=' [initial] any [final]
  //  [notation] means 'optional'
  Parser substring() => ref0(attr) & ref0(EQUAL) & ref0(initial).optional() & ref0(_any) & ref0(_final).optional();

  //  initial    = value
  Parser initial() => ref0(value);
  // final = value  - we use _final because final is a reserved word
  Parser _final() => ref0(value);

  //  any        = '*' *(value '*')
  Parser _any() => STAR() & (ref0(value) & STAR()).star();

  //  attr       = AttributeDescription from Section 4.1.5 of [1]
  Parser attr() => pattern('a-zA-Z0-9.').plus();


  //  value      = AttributeValue from Section 4.1.6 of [1]
  // todo: This needs to allow the escape sequence, unicode characters, etc
  // See https://tools.ietf.org/html/rfc4512
  // Note: The petit pattern uses ^ to invert the match.
  // Works - but is not complete / correct.
  // existing code:
  // Parser value() => pattern(r'a-zA-Z0-9 \,=_.', 'attribute value').plus();

  // Parser value() => any().neg(char('*') | char('(') | char(')') | char('\\')).plus();
  //Parser value() => any().neg(pattern(r'()')).plus();

  // Parser xx() {
  //   return any().neg(char('*') | char('(') | char(')') | char('\\')).plus();
  // }

  Parser value() {
    return any().where((char) => !_special_chars(char)).plus();
  }

  _special_chars(String c) => c == '*' || c == '(' || c == ')';
}
