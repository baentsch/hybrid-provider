# Components from a PKCS#11 token

`HYP_STEERING=softokn` runs the same curl ↔ nginx handshakes with two of the
three components of `HQCKEM192MLKEM768X25519` on a PKCS#11 token:

| slot | component | provider | implementation |
|---|---|---|---|
| `alg1` | X25519 | pkcs11-provider → NSS softokn | NSS freebl |
| `alg2` | ML-KEM-768 | pkcs11-provider → NSS softokn | libcrux, in NSS |
| `alg3` | HQC-192 | oqsprovider | liboqs |

The token is [NSS](https://firefox-source-docs.mozilla.org/security/nss/)'s
softokn, a software token whose cryptography is NSS's own, not OpenSSL's.
OpenSSL's [pkcs11-provider](https://github.com/latchset/pkcs11-provider) puts it
behind the provider API, and hybrid-provider takes components from it as from
any other provider. Nothing in curl, nginx or hybrid-provider changes; the
configuration does it.

```sh
docker run --rm -e HYP_STEERING=softokn hyp-3alg selftest    # one-shot
docker run -d --name hyp -e HYP_STEERING=softokn hyp-3alg    # or keep it running
docker exec hyp connect.sh                                   # every offered group
docker exec hyp interop.sh                                   # against oqsprovider's own hybrids
```

`connect.sh` checks, per group, that the hybrid provider served it on both ends
and that each component came from the provider its slot is pinned to:

```text
[OK  ] HQCKEM192MLKEM768X25519
         curl=HQCKEM192MLKEM768X25519  s_client=HQCKEM192MLKEM768X25519  server=HQCKEM192MLKEM768X25519  log=HQCKEM192MLKEM768X25519
         comps: X25519@pkcs11 MLKEM768@pkcs11 hqc3@oqsprovider   (client keygen+decaps; server encaps: same)
```

Results with the pinned stack (OpenSSL 4.1.1, pkcs11-provider 1.3.0, NSS
3.135, liboqs 0.17.0 and oqsprovider at the pin; local build):

- `selftest`: 5 groups offered, 5 OK: `HQCKEM192MLKEM768X25519`,
  `SecP256r1MLKEM512`, `p384_mlkem768`, `p521_mlkem1024`, `x25519_mlkem512`.
  The first two components of each come from the token.
- `interop`: 12 of 12 handshakes OK for the three of these groups that
  oqsprovider serves itself (`p384_mlkem768`, `p521_mlkem1024`,
  `x25519_mlkem512`). Its hybrids and hybrid-provider's, with both components
  on the token, interoperate in both directions.

## The configuration

`/opt/pq/ssl/openssl-softokn.cnf` becomes the active config. Against the stock
config:

```diff
 [osslcfg]
 providers = prov_sect
+alg_section = alg_sect
+
+[alg_sect]
+default_properties = ?provider=hybrid
 ...
 [prov_sect]
 default     = default_sect
+pkcs11      = tok_sect
 oqsprovider = pq_sect
+hybrid      = hyb_sect
 ...
+[tok_sect]
+module                        = /opt/pq/lib64/ossl-modules/pkcs11.so
+pkcs11-module-path            = /opt/pq/nss/lib/libsoftokn3.so
+pkcs11-module-init-args       = configDir=sql:/tmp/hyp/nssdb
+pkcs11-module-default-slot-id = 2
+pkcs11-module-token-pin       = file:/tmp/hyp/nssdb/user.pin
+pkcs11-module-load-behavior   = early
+activate = 1
 ...
+[hyb_sect]
+module   = /opt/pq/lib64/ossl-modules/hybrid.so
+activate = 1
+alg1-propquery = provider=pkcs11
+alg2-propquery = provider=pkcs11
+alg3-propquery = provider=oqsprovider
```

Unlike the other modes, every provider loads in the application's context, not
in hybrid-provider's private component context (`component-providers`): that
context loads providers by name only, and pkcs11-provider needs its own section
(module, database, slot, PIN file). oqsprovider is then loaded next to
hybrid-provider, and both serve the hybrids under the same names. As in `cede`
mode ([README.md](README.md#try-it), step 5), `default_properties =
?provider=hybrid` makes every fetch prefer hybrid-provider's implementation.
It is essential: without it, which of the two a fetch returns is unspecified,
and oqsprovider may serve the hybrids that it shares with hybrid-provider
(here `p384_mlkem768`, `p521_mlkem1024`, `x25519_mlkem512`).

## The token

Each container creates its own token at start (`hyp_softokn_token` in
`hyp-env.sh`): an NSS database in `/tmp/hyp/nssdb`, made with NSS's `certutil`,
whose password (the token's user PIN) is random and kept in
`/tmp/hyp/nssdb/user.pin`, mode 0600. Nothing prints it; pkcs11-provider reads
it from the file. Slot 2 is NSS's key slot; the first slot holds no keys.

## Which groups are offered

The group list is derived as in the other modes: the groups the active config
offers that the hybrid provider serves, keeping those whose key it generates
under the active config. pkcs11-provider offers the X448 and brainpool key
types whatever the token, and softokn has neither, so six groups are left out,
each with a note:

```text
NOTE: x448_mlkem768 not offered: the hybrid provider does not generate its key under the active config
```

The pins are positional (`alg1` is the first component of every group), so only
groups whose first two components the token has and whose third, if any,
oqsprovider has are offered. Groups that OpenSSL's default provider serves
itself (`X25519MLKEM768`, ...) are left to it (cede-to-default), as in the
other modes.

## Limits

The limits of a PKCS#11 component in
[USAGE.md](../../USAGE.md#components-from-a-pkcs11-token) apply. Here they mean:

- **Keys stay on the token.** Every key share either side generates, and every
  ephemeral key the server generates to encapsulate, is created on the token
  and left there. The database grows with each handshake for the life of the
  container.
- **No private key leaves it.** `openssl genpkey` with this config generates the
  key but cannot write it out.

## Build

The image builds NSS and NSPR from the Mozilla release tarball, checked against
its SHA-256, and pkcs11-provider against the image's one OpenSSL, at the pins
in [`test/pkcs11_pins.env`](../../test/pkcs11_pins.env), the same ones
`hybrid_pkcs11_test` uses. The build fails if pkcs11-provider resolves another
libcrypto, if softokn links one at all, or if a module does not load in the
runtime image. This adds about 1 min 40 s to a cold build and 6.7 MB to the
image.
