# Testing dartdap_plus

## Running tests

All the tests run without any external server:

    dart test -x needs_schema

The tests that exercise LDAP operations start the in-memory `LdapServer` of
this package (see `startTestServer()` in `setup.dart`) on free ports, plain
LDAP and LDAPS, with the base entries `dc=example,dc=com`, `ou=users`,
`ou=groups` and the administrator `cn=admin,dc=example,dc=com` / `password`.
The LDAPS listener uses `test/etc/certs/cert.pem` / `key.pem`, a self-signed
certificate generated with `SelfSignedCertificate` (valid until 2126).

To run one file:

    dart test test/search_test.dart

## Tags

* `unit`: tests of the codec, filters, LDIF, the server and the client
  against the in-memory server.
* `needs_schema`: tests that rely on schema enforcement by the directory
  (e.g. a `person` without `sn` must be refused). The in-memory server is
  schema-less, so these are excluded from CI; run them against a real server
  (OpenLDAP / ForgeRock DS, see `etc/`) with `dart test -t needs_schema` after
  pointing `setup.dart` to it.
