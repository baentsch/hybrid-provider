# Using the hybrid provider

How to load the provider, call the hybrid algorithms, mix components from
different providers, and configure component sourcing. For the algorithm
inventory and build instructions see the [README](README.md); for the
architecture see [design.md](design.md).

## Loading and calling

Load the provider alongside the default provider:

```c
OSSL_PROVIDER_load(libctx, "default");
OSSL_PROVIDER_set_default_search_path(libctx, "/path/to/hybrid.so/dir");
OSSL_PROVIDER_load(libctx, "hybrid");

/* KEM */
EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, "X25519MLKEM768", NULL);

/* Signature */
EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, "p256_mldsa44", NULL);

/* Composite signature (only when built with -DHYBRID_COMPOSITE) */
EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, "mldsa44_ecdsa_p256", NULL);
```

Application code selects the provider by property query (`?provider=hybrid`) once
it is loaded.

**Digests.** A composite signature fixes its own prehash (SHA-256, SHA-512 or
SHAKE256, per combo) and accepts that digest or none. A hybrid signature has
none of its own: digest-sign (`EVP_DigestSign*`) accepts any fixed-length
digest, named at init or with `EVP_PKEY_CTX_set_signature_md`, and then signs
H(message) in place of the message, as oqsprovider's hybrids do. Streaming
(`EVP_DigestSignUpdate`/`Final`) works only under a named digest. The raw and
message-signature paths refuse a digest. In CMS, pass no digest for a composite
signer (`openssl cms -sign` without `-md`, or `CMS_add1_signer(..., NULL, ...)`):
CMS then uses the prehash, as RFC 10082 requires,
and any other digest is refused. A hybrid signer needs one named (`-md sha256`).
From OpenSSL 3.5, CMS signs these keys without a digest; before 3.5 it passes
the named one, so the hybrid signs its hash. Composite certificates
verify only under a property query that can also fetch the prehash digest, so
prefer `?provider=hybrid` over `provider=hybrid`.

**Signing a precomputed prehash (composites).** An application that already
holds ph = PH(M) passes it to the raw signature API. `EVP_PKEY_sign_init` and
`EVP_PKEY_verify_init` mean the input is ph. `EVP_DigestSign*` and
`EVP_PKEY_sign_message_init` take the message M. This is RFC 10073's "External
Pre-hashing": the signature is the same as signing M.

```c
/* PH is the key's mandatory digest. */
char phname[64];
EVP_PKEY_get_default_digest_name(pkey, phname, sizeof(phname));

EVP_MD *md = EVP_MD_fetch(libctx, phname, NULL);
EVP_MD_CTX *mc = EVP_MD_CTX_new();
unsigned char ph[64];
unsigned int l;
size_t phlen;

EVP_DigestInit_ex(mc, md, NULL);
EVP_DigestUpdate(mc, msg, msglen);
if (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) {   /* SHAKE256: 64 bytes */
    phlen = 64;
    EVP_DigestFinalXOF(mc, ph, phlen);
} else {
    EVP_DigestFinal_ex(mc, ph, &l);
    phlen = l;
}

EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey,
                                                "?provider=hybrid");
EVP_PKEY_sign_init(pctx);
EVP_PKEY_sign(pctx, NULL, &siglen, ph, phlen);   /* size query */
EVP_PKEY_sign(pctx, sig, &siglen, ph, phlen);
/* verify: EVP_PKEY_verify_init(vctx), then
 *         EVP_PKEY_verify(vctx, sig, siglen, ph, phlen) */
```

- Composites only. A hybrid key reports `UNDEF` as its mandatory digest: it has
  no prehash, and `EVP_MD_fetch` returns NULL for that name. Its raw path
  refuses `EVP_PKEY_CTX_set_signature_md`.
- ph must be exactly PH's output length: 32 bytes for SHA-256, 64 for SHA-512
  and SHAKE256. The provider can't tell which function produced it, so a wrong
  hash of the right length gives a signature that won't verify.
- Naming the digest is optional (`EVP_PKEY_CTX_set_signature_md`). Any digest
  other than PH is refused.
- A context string is set as usual (`OSSL_SIGNATURE_PARAM_CONTEXT_STRING`, at
  init or via `EVP_PKEY_CTX_set_params`).
- `openssl cms -sign -noattr` signs this way. `composite_sig_kat_test` (K8) checks
  the path against the RFC 10073 vectors.

**X-Wing keys.** An X-Wing private key is the draft's 32-byte decapsulation
key and nothing else: the `seed` key parameter. Import it with
`EVP_PKEY_fromdata`, read it with `EVP_PKEY_get_octet_string_param` or
`EVP_PKEY_todata`, or pass it at keygen (`-pkeyopt hexseed:…`) for the draft's
`GenerateKeyPairDerand`. A `pub` given with the seed must be the one it derives.
The expanded key (ML-KEM-768 dk || X25519 scalar) never crosses the API: `priv`
is refused at import (alone or beside the seed) and is not exported, private
components cannot be extracted (public ones can), and `pkey -text` prints the
seed and the public key. The draft requires this ("Keeping expanded
decapsulation key around": an expanded key MUST NOT be transmitted between
implementations). X-Wing needs an ML-KEM component that imports seeds, so it is
served from OpenSSL 3.5. If a provider whose ML-KEM cannot import a seed serves
the component, X-Wing key generation fails; pin the component (`alg2-propquery = provider=default`,
which pins the second component of every hybrid, so rows whose second component
only oqsprovider serves are no longer offered).

Key files follow the draft (§5.8): `openssl genpkey -algorithm X-Wing` writes
the seed as PKCS#8, and `openssl pkey -pubout` the raw public key as SPKI, both
under OID `1.3.6.1.4.1.62253.25722`.

For testing, the draft's derandomized encapsulation (`EncapsulateDerand`) takes
its 64-byte `eseed` as the KEM parameter `ikme` (`OSSL_KEM_PARAM_IKME`, at
`EVP_PKEY_encapsulate_init` or with `EVP_PKEY_CTX_set_params`), as OpenSSL's
ML-KEM takes its own. It serves the next encapsulation only. Other algorithms
refuse it.

The experimental CFRG framework instances `mlkem1024_x25519_cfrgxwing` and
`mlkem1024_x448_cfrgxwing` (README, "X-Wing") behave the same way: the private key
is the 32-byte `seed` alone, served from OpenSSL 3.5, and the eseed is the
32-byte ML-KEM randomness followed by the group's ephemeral scalar (64 bytes
with X25519, 88 with X448). They have no OID, so no key files.

## Mixing sub-algorithms from different providers

The hybrid provider fetches sub-algorithms through the EVP layer, so they can
come from any loaded provider. For example, to compose X25519 from the default
provider with ML-KEM-768 from
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider):

```c
OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();

/* Load all three providers */
OSSL_PROVIDER_load(libctx, "default");    /* provides X25519 */
OSSL_PROVIDER_load(libctx, "oqsprovider"); /* provides ML-KEM-768 */
OSSL_PROVIDER_set_default_search_path(libctx, "/path/to/hybrid.so/dir");
OSSL_PROVIDER_load(libctx, "hybrid");     /* composes them */

/* Generate a hybrid keypair — the hybrid provider will internally call
 * EVP_PKEY_Q_keygen for X25519 (resolved by default provider) and
 * ML-KEM-768 (resolved by oqsprovider) */
EVP_PKEY *key = NULL;
EVP_PKEY_CTX *gctx = EVP_PKEY_CTX_new_from_name(libctx,
                          "X25519MLKEM768", "provider=hybrid");
EVP_PKEY_keygen_init(gctx);
EVP_PKEY_keygen(gctx, &key);

/* Encapsulate / decapsulate as usual */
EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=hybrid");
EVP_PKEY_encapsulate_init(ectx, NULL);
/* ... */
```

The hybrid provider itself never touches the raw cryptography — it only
orchestrates the sub-algorithms via EVP, making it agnostic to which provider
implements them.

## Configuration

The hybrid provider's settings — `alg<N>-propquery`, `component-providers`,
`component-path`, `cede-to-default`, `cede-to-providers`, `define-kem`, `log` —
live in its section of an `openssl.cnf` and have **no command-line equivalent** (only
`cede-to-default` and `log` also have environment overrides, see
[Environment variables](#environment-variables)).

The provider still works without a cnf. Loaded on the command line (`openssl …
-provider default -provider oqsprovider -provider hybrid`, or by any application
that calls `OSSL_PROVIDER_load`), it fetches each component from the providers
the application loaded, with no per-component steering and no private component
context. Load order does not matter: components are looked up on first use. What
needs the cnf is choosing *which* provider serves each component, and isolating
the components in a private context (both below). Application code selects the
provider by property query (`?provider=hybrid`) either way.

Two coexistence constraints sit behind this, with different lifespans:

- **The private component context** (`component-providers` / `component-path`,
  below) is cnf-only and is what routes the Frodo/BIKE/HQC tests through a cnf. It
  is needed because two providers cannot both advertise the *same* TLS group name
  in one application context, and both this provider and
  [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) expose the
  Frodo/BIKE/HQC group names; we source the PQ base through a private context so
  the two can coexist. **Once
  [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) cedes its
  hybrid combinations (see design.md "Future work"), leaving it to supply only
  the base FrodoKEM/BIKE/HQC KEMs, the name overlap — and this requirement —
  disappears:** all three providers can then be loaded on the command line and
  those groups become ordinary CLI-usable groups.
- **Independent per-component steering** (`alg1-propquery` / `alg2-propquery`,
  below) stays cnf-only, but that is an OpenSSL TLS-plumbing constraint (only a
  single `-propquery` is exposed on the TLS path), not an
  [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) one, and M8
  does not change it. It only matters when you need to source the two component
  halves from *different* providers; the common case (let each component resolve
  normally, or force one provider globally with `-propquery`) needs no cnf.

### Selecting component providers (`alg1-propquery` / `alg2-propquery` / …)

The hybrid provider reads one optional key per component from its config section
to steer which provider supplies each sub-algorithm, independently of how the
hybrid algorithm itself is selected:

```ini
[hybrid_sect]
module         = /path/to/hybrid.so
activate       = 1
alg1-propquery = provider=default        # component 1 (e.g. X25519 / EC)
alg2-propquery = provider=oqsprovider    # component 2 (e.g. ML-KEM / ML-DSA)
```

**Strict `provider=` vs preference `?provider=`.** These are ordinary OpenSSL
property queries. With `provider=<name>`, a component that provider cannot serve
is not found, and the hybrid algorithms built on it are not offered. That is the
visible, safe outcome. With `?provider=<name>` the name is only a preference: if
that provider cannot serve the component, OpenSSL silently takes it from any
provider that can, and the cnf no longer says which implementation runs. Use the
strict form when the choice of provider matters (FIPS boundaries, a specific
hardware or library backend, demos that claim provenance).

**Unset keys: which provider wins?** With no `alg<N>-propquery`, a hybrid looks
up its component with the hybrid key's own property query, normally empty, and
a composite looks up both halves with an empty query. When several loaded
providers serve the component (e.g. ML-KEM-768 from both default and
wolfProvider), OpenSSL leaves the choice unspecified: see the "Note on naming
clashes" in [provider(7)](https://docs.openssl.org/master/man7/provider/). It is
repeatable for one setup, but can change with the providers loaded or the
OpenSSL version. Do not rely on it.

Two ways to decide it:

- **For every lookup at once:** OpenSSL merges a global `default_properties`
  from the cnf into every lookup's query, these included. With
  `default_properties = fips=yes`, every unset component comes from the FIPS
  provider, but the setting also hides this provider's own algorithms: see
  [Using the FIPS provider](#using-the-fips-provider).
- **Per component:** a strict `alg<N>-propquery = provider=<name>` (or any other
  property query, e.g. `fips=yes`).

The standardized composites and X-Wing keep the ML-DSA/ML-KEM private key as a
seed, so that component needs a provider that imports seeds. If the provider
that wins cannot, pin one that can (`alg2-propquery = provider=default`, which
also pins the second component of every hybrid, as for X-Wing above).

**Composite rows** number their halves the other way round from their names
and key bytes, which put the PQ half first: `alg1-propquery` steers the
traditional half and `alg2-propquery` the PQ half. In `mldsa65_ecdsa_p256`,
`alg1` is ECDSA P-256 and `alg2` is ML-DSA-65; in `exp_mqom3cat1_ecdsa_p256`,
`alg1` is ECDSA P-256 and `alg2` is MQOM3.

The mapping is **positional** — `alg1-propquery` steers the first component
(`alg1`), `alg2-propquery` the second — so for a PQ/PQ row, whose `alg1` is
itself post-quantum, there is no "classical"/"PQ" assumption baked into the key
names. There is one key per component up to the component bound
(`alg3-propquery` steers the third component of the 3-component HQC KEM groups,
`alg4-propquery` a fourth). Each defaults to the key's normal property query when
unset, so behaviour is unchanged without them. Because they come from
configuration, they also take effect in TLS (where only one property query is
otherwise exposed) — no OpenSSL core change required. `hybrid_config_test`
verifies, for every row and every key, that the key governs its component in key
generation, key import and TLS advertising.

Any provider that serves the component through the public EVP API works as the
source — not just default or
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider). For example,
[wolfProvider](https://github.com/wolfSSL/wolfProvider) (built with
`--enable-mlkem`) serves ML-KEM-512/768/1024, so its ML-KEM can supply the PQ
half of a hybrid:

```ini
[hybrid_sect]
module         = /path/to/hybrid.so
activate       = 1
alg1-propquery = provider=default     # classical half: X25519 from default
alg2-propquery = provider=wolfprov    # PQ half: ML-KEM-768 from wolfProvider
```

`X25519MLKEM768` then composes X25519 (default) with ML-KEM-768 (wolfProvider),
and the composed key interoperates byte-for-byte with wolfProvider's *native*
`X25519MLKEM768` group (verified by the cross-provider matrix — see
[TESTING.md](TESTING.md) and
[provider-interop-results.md](docs/provider-interop-results.md)). Note the query name
is `wolfprov`, not the module name `libwolfprov.so`: a `provider=` query matches
the name a provider registers under, which for wolfProvider differs from its
module file.

### Using the FIPS provider

To take every component from OpenSSL's FIPS provider, load it with the **base**
provider instead of default, as [fips_module(7)](https://docs.openssl.org/master/man7/fips_module/)
describes. Base is built into libcrypto like default, but holds no cryptography:
only the encoders and decoders that read and write key files, and the OS entropy
source. Without it, keys cannot be written to or read from files at all (the FIPS
provider has no encoders or decoders). With default loaded instead, OpenSSL keeps
a key it reads from a file in the default provider, whose decoder made it;
operations on it still run in the FIPS provider.

```ini
openssl_conf = openssl_init

[openssl_init]
providers   = provider_sect
alg_section = algorithm_sect

[provider_sect]
fips   = fips_sect
base   = base_sect
hybrid = hybrid_sect

[base_sect]
activate = 1

[hybrid_sect]
module   = /path/to/hybrid.so
activate = 1
# Either steer each component here ...
alg1-propquery = fips=yes
alg2-propquery = fips=yes

[algorithm_sect]
# ... or everything at once, see below:
# default_properties = fips=yes

.include /path/to/fipsmodule.cnf    # written by `openssl fipsinstall`
```

The two ways of steering differ in one point:

- **`alg<N>-propquery = fips=yes`** (one per component) applies to the
  components only. The application fetches this provider's algorithms as usual.
- **`default_properties = fips=yes`** applies to every lookup, including the
  application's lookup of this provider's own algorithms. These carry no
  `fips=yes` (this provider is not FIPS-validated), so the lookup finds nothing
  unless the application drops the property for it, for example
  `EVP_PKEY_CTX_new_from_name(libctx, "p256_mldsa44", "provider=hybrid,-fips")`
  (`-fips` removes `fips` from the default properties for that one lookup). The
  components still come from the FIPS provider.

Either way, an algorithm is usable only if the FIPS provider serves every one of
its components; the rest fail at key generation. With OpenSSL 3.5's FIPS
provider these are the rows built from ML-KEM or ML-DSA with ECDH/ECDSA on
P-256/P-384/P-521, RSA or EdDSA, including the standardized composites; no row
with X25519, X448, a brainpool curve or a research algorithm. Three names this
provider serves, `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`,
the FIPS provider also serves itself; under `default_properties = fips=yes` a
lookup of them gets its implementation.

Checked once by hand against OpenSSL 3.5.6's FIPS provider (key generation, the
operations, key files, and which provider served each component); not yet part of
CI, and TLS with the FIPS provider is not yet tested
([#287](https://github.com/baentsch/hybrid-provider/issues/287)).

### Components from a PKCS#11 token

OpenSSL's [pkcs11-provider](https://github.com/latchset/pkcs11-provider) puts
the keys and operations of a PKCS#11 token (an HSM, a smart card, a soft token)
behind the provider API, so the hybrid provider can take components from it like
from any other provider. Load it ahead of this provider and steer the slots to
it. Here both slots are on the token:

```ini
[provider_sect]
default = default_sect
pkcs11  = pkcs11_sect
hybrid  = hybrid_sect

[default_sect]
activate = 1

[pkcs11_sect]
module                      = /path/to/pkcs11.so
pkcs11-module-path          = /path/to/the-token-pkcs11-module.so
pkcs11-module-token-pin     = file:/path/to/user.pin
# Initialize the token at load: its mechanisms decide which algorithms the
# provider offers, which this provider probes when it starts.
pkcs11-module-load-behavior = early
activate = 1

[hybrid_sect]
module         = /path/to/hybrid.so
activate       = 1
alg1-propquery = provider=pkcs11    # e.g. ECDH / ECDSA / X25519 on the token
alg2-propquery = provider=pkcs11    # e.g. ML-KEM / ML-DSA on the token
```

Either slot can stay in another provider instead (`alg2-propquery =
provider=default` keeps the PQ half in software). `HYBRID_LOG=ops` names the
provider that served each component. pkcs11-provider builds its key exchange,
signature and KEM lists from the token's mechanisms; its key types are a fixed
list. A key type alone does not mean the token supports a given curve (for
example, brainpool), so a row on such a curve fails at key generation.

A token can bring its own cryptography. NSS's softokn, for example, uses NSS's
freebl and libcrux (ML-KEM, ML-DSA) rather than OpenSSL. It needs its library
parameters (where its database is) and its key slot; give the provider section
these lines instead of the ones above that name the module:

```ini
[pkcs11_sect]
module                        = /path/to/pkcs11.so
pkcs11-module-path            = /path/to/libsoftokn3.so
pkcs11-module-init-args       = configDir=sql:/path/to/nssdb
# The slot with the key database (NSS: PRIVATE_KEY_SLOT_ID), the one whose
# token is not write-protected; the first slot, the default, holds no keys.
pkcs11-module-default-slot-id = 2
pkcs11-module-token-pin       = file:/path/to/user.pin
pkcs11-module-load-behavior   = early
activate = 1
```

softokn serves ML-KEM-512/768/1024, ML-DSA-44/65/87, ECDH and ECDSA on
P-256/P-384/P-521, X25519, Ed25519 and RSA, but not X448, Ed448 or brainpool,
so the rows with those need another provider for that slot. With softokn, an
Ed25519 public key imported from elsewhere (a peer's certificate, say) does not
verify, so verify received signatures with an Ed25519 half with another
provider for that slot.

Limits:

- **No private key leaves it.** Exporting the hybrid private key fails, both the
  raw parameters (`EVP_PKEY_todata` with a private selection) and a PKCS#8 key
  file. pkcs11-provider creates private keys sensitive and never exports one,
  whatever the token. The public key exports, so the key can be used as a TLS
  key share or put into a certificate.
- **Keys are token objects.** A generated component key is created on the token
  and stays there after the key is freed; pkcs11-provider has no session-only
  option for asymmetric keys. Every key generated through the token, a TLS key
  share included, is left on it, and these objects accumulate.
- **Seed-keyed rows need private-key import.** X-Wing and the other CFRG
  framework rows keep a seed as their private key, held by this provider, and
  expand it into the component keys, which it imports into the component
  provider. pkcs11-provider takes an X25519 or EC private key only with its
  public key, and an ML-KEM one only as the expanded private key
  (`OSSL_PKEY_PARAM_PRIV_KEY`), not as the seed this provider hands over, so
  these rows do not run with a token component. Through a provider that can
  take them they would, but the seed would still live outside the token.
- **Encapsulate to the public key.** Senders encapsulate to a received public
  key (a TLS key share, a certificate), which works. Only encapsulating to the
  token key pair itself, as a self-check after key generation does, fails with
  an X25519, X448 or ECDH component, or a composite's RSA-OAEP half, on the
  token: pkcs11-provider takes only a public-key object as the peer of a key
  exchange, and encrypts with the key object it is given. Encapsulate to the
  exported public key instead. An ML-KEM component on the token encapsulates
  to either.

`hybrid_pkcs11_test` checks each of these against two soft tokens, Kryoptic and
NSS softokn (TESTING.md,
[Components from a PKCS#11 token](TESTING.md#components-from-a-pkcs11-token-hybrid_pkcs11_test)).

### Private component context (`component-providers` / `component-path`)

Some PQ bases (FrodoKEM, BIKE, HQC) exist only in
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider), which also
registers its **own** competing hybrid TLS groups (`p256_frodo640aes`, …) under
the same names. Loading
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) into the
application context would therefore collide with the hybrid provider's groups. To
avoid this, the hybrid provider can build a **private component library context**
and source its PQ base from there:

```ini
[hybrid_sect]
module              = /path/to/hybrid.so
activate            = 1
component-providers = default oqsprovider   # loaded into the provider's OWN ctx
component-path      = /path/to/modules       # where to find oqsprovider.so
```

The application context then loads only `default` + `hybrid`, so the Frodo/BIKE/
HQC hybrid groups resolve unambiguously to the hybrid provider while their PQ
components come from
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) privately.
`component-path` is required so the provider can locate the component modules in
its private context.

Without `component-providers` the components come from the application's own
context, and the `alg<N>-propquery` keys steer there just the same. Use the
private context only when a component provider also offers the *same* hybrid
algorithms itself (as stock oqsprovider does); otherwise the application
context is simpler and has none of the failure modes below.

#### Failure modes (read before deploying)

`component-providers` is **all-or-nothing**, and OpenSSL reports none of these
failures by default:

| cnf mistake | effect |
|---|---|
| a listed provider cannot be loaded (misspelled name, module missing, wrong `component-path`) | **the hybrid provider does not activate at all**; every hybrid algorithm is gone, not just the ones using that provider |
| `component-providers = default` (the single word `default`) | **the cnf's whole `providers` section fails to parse**: the hybrid provider does not activate, and neither does any provider listed after it. If `hybrid` comes first, the process may end up with no providers at all, because a cnf that activates providers also turns off OpenSSL's automatic fallback to the default provider |
| the key itself misspelled (e.g. `componet-providers`) | ignored: components come from the application context, so algorithms needing a provider that is only in the intended private context are missing |
| a strict `alg<N>-propquery` naming a provider that cannot serve that component | the algorithms using that component are not offered |
| a preference `?provider=` naming such a provider | **no error at all**: the component silently comes from another provider |

Why it is this silent: OpenSSL ignores a provider that fails to activate from a
cnf and carries on, even with `config_diagnostics = 1`. The first symptom is
usually the application rejecting a group or algorithm name, e.g. nginx's
`[emerg] SSL_CTX_set1_curves_list("…") failed`. To see the actual cause,
register the provider without `activate = 1` and load it explicitly with
`OSSL_PROVIDER_load(libctx, "hybrid")`. The error queue then names it:
`component-providers: cannot load "<name>" (search path: …)`.

The single-word `default` problem is an OpenSSL cnf rule, not something this
provider can catch, since the parse fails before the provider runs. When a
provider-section value matches the name of a cnf section, OpenSSL treats it as a
reference to that section, and `default` is always the name of the cnf's
implicit top section. Write the list with more than one entry, or add a trailing
comma (`component-providers = default,`).

Checks after any change: `openssl list -providers` must list `hybrid`,
and `openssl list -tls-groups` (or `-kem-algorithms` / `-signature-algorithms`)
must show the algorithms you expect.

This is verified in-process by `hybrid_compctx_test` and
over separate-process `openssl` `s_server`/`s_client` handshakes (both
directions, against a pure-[oqsprovider](https://github.com/open-quantum-safe/oqs-provider)
peer) by `test/hybrid_scenarios.sh tls-compctx`.

### Ceding to the default provider (`cede-to-default`)

Some of this provider's algorithms are also implemented by the OpenSSL default
provider. Re-implementing them exists only so the two can be compared for
interoperability; in real operation duplicating them serves no purpose.

Therefore, **by default the provider cedes**: at load time it inspects the
default provider in the same library context and withdraws every algorithm the
default provider already serves — from both the algorithm tables (so
`EVP_*_fetch` without a mandatory `provider=` no longer resolves them here) and
the TLS group / signature-algorithm capabilities. What remains is exactly the
set the default provider lacks.

The match is by **any identifier the default provider may share with us —
algorithm name, TLS code point or OID** — not a fixed algorithm list, so it is
open-ended by design: it covers whatever the default provider serves today (the
standardized hybrid KEM groups) and whatever it may serve in a future OpenSSL
(for instance native composite signatures). When the default provider is not
loaded alongside this one, or serves none of our identifiers (e.g. an OpenSSL
whose default provider has no post-quantum algorithms), nothing is withdrawn.

Ceding is switchable off when you *do* want both implementations present under
the same identifiers and disambiguated by property query (e.g. `provider=hybrid`
vs `provider=default`) — the mode the interoperability tests use. Turn it off via
the config-section key or the environment variable (the env var, when set, wins):

```ini
[hybrid_sect]
module          = /path/to/hybrid.so
activate        = 1
cede-to-default = no          # keep the default provider's algorithms too (coexist)
```

```sh
HYBRID_CEDE_TO_DEFAULT=0 ./your-app     # same effect, no config edit
```

Accepted booleans: `1`/`0`, `yes`/`no`, `on`/`off`, `true`/`false`. `hybrid_cede_test`
verifies both states across the whole inventory; detection only ever affects
identifiers the default provider actually serves, so anything unique to this
provider is never withdrawn.

### Ceding to other providers (`cede-to-providers`)

The same withdrawal can also apply to **other providers** that serve the same
hybrids, for example oqsprovider, which serves many of them too. Without
it, adding this provider to such a setup leaves two implementations behind each
shared name. Which one an application gets is left unspecified by OpenSSL (see
"Note on naming clashes" in [provider(7)](https://docs.openssl.org/master/man7/provider/))
and has differed between versions; in TLS, a group's description and its
implementation can even come from different providers, and the handshake fails.
Name the other providers, and each shared name has exactly one implementation,
the other provider's; this provider adds only what that provider lacks. If the
other provider later drops those hybrids, this provider serves them from its
next load on, with no configuration change.

Two setups, depending on who should serve the hybrids both providers have:

- **The other provider serves them.** Load it in the application and name it
  in `cede-to-providers`. This provider keeps the hybrids the other one lacks,
  and can still take components from it. For example, oqsprovider's hybrids
  from oqsprovider, plus this provider's three-component HQC groups with their
  HQC half from oqsprovider:

  ```ini
  [provider_sect]
  default     = default_sect
  oqsprovider = oqs_sect
  hybrid      = hybrid_sect

  [hybrid_sect]
  activate          = 1
  cede-to-providers = oqsprovider            # space/comma list
  alg3-propquery    = provider=oqsprovider   # HQC, the groups' third component
  ```

  `component-providers` is not needed here: the application's providers are
  already the component sources. Listing oqsprovider there as well also works.

- **This provider serves them all.** Load the other provider only in the
  [private component context](#private-component-context-component-providers--component-path)
  (`component-providers`), not in the application, and do not name it in
  `cede-to-providers`. It then supplies only components; the application no
  longer reaches its own algorithms.

Off unless set: merely loading this provider next to another one never moves a
name. At load, each named provider is looked up, in this order:

1. **already loaded in the application** under that name: that instance is
   inspected, so its own configuration counts;
2. **in the component context** (listed in `component-providers` too);
3. otherwise **loaded into a private probe context** (search path:
   `component-path`, else `OPENSSL_MODULES`, else OpenSSL's default), inspected
   and unloaded again. This instance has no configuration, so it reports the
   provider's built-in algorithm set.

So the result does not depend on where this provider is listed, unless the
other provider's algorithm set depends on its cnf configuration (next
paragraph).

**Both providers giving way.** Only what the inspected instance serves is
ceded. If the other provider withdraws its hybrids by a setting of its own, this
provider keeps serving them, provided the inspected instance has that setting:

- set in the other provider's cnf section: list that provider **before** this
  one, so its configured instance is inspected (step 1). Listed after, a probe
  instance without that configuration is inspected (step 3); it still reports
  the hybrids, this provider cedes them, and nobody serves them.
- set in the environment: either order works, as every instance sees the
  environment.

A provider that cannot be found or loaded is skipped: nothing is withdrawn for
it (`HYBRID_LOG=caps` says so). So is this provider itself, under any name:
ceding to itself would withdraw everything.

Differences from `cede-to-default`:

- **Matched by name or OID only**, not by TLS code point: outside the
  IANA-assigned range, code points are private-use values, so a shared value
  does not mean the same algorithm. Ceding cannot resolve such a clash: libssl
  registers both groups and resolves the code point to the one it registered
  first, so the other cannot be negotiated, and a handshake whose peer means
  it fails. Avoiding a clash is a matter of choosing the code points.
- **Name only providers the application also loads.** The list is trusted: a
  provider named here that the application does not load leaves its names
  served by nobody. A provider loaded only through `component-providers` is
  such a case, as the application cannot reach it (second setup above).
- **Use the provider's own name.** Algorithms are matched by a fetch pinned to
  `provider=<listed name>` and by the provider's TLS capabilities. A provider
  loaded under another section name is still found (step 1), but only what it
  advertises for TLS is matched then.
- **Config key only**, no environment variable: one would also reach a probe
  instance of this provider. This provider recognises itself under any name and
  is never probed.

`hybrid_cede_providers_test` verifies this across the whole inventory against
oqsprovider: unset, nothing is ceded; named, an unpinned fetch of a shared name
lands on the other provider whether this provider is listed first or last; a
provider loaded under another section name is found as the application's
instance; an unloadable name or this provider's own module cedes nothing; and
when the other provider withdraws its hybrids as well, this provider serves
every one of them.

### Declaring an experimental hybrid KEM (`define-kem`)

Beyond the standardized and convention-only hybrids this provider ships with (see
[STANDARDS.md](STANDARDS.md)), the config section can declare its own hybrid KEM
for an arbitrary pair of components, under a name you choose:

```ini
[hybrid_sect]
module                            = /path/to/hybrid.so
activate                          = 1
define-kem                        = exp-mlkem512-mlkem768
exp-mlkem512-mlkem768.alg1        = ML-KEM-512
exp-mlkem512-mlkem768.alg2        = MLKEM768
exp-mlkem512-mlkem768.alg1-is-kem = 1
exp-mlkem512-mlkem768.alg2-is-kem = 1
exp-mlkem512-mlkem768.combiner    = concat
```

`define-kem` takes one or more comma/space-separated declaration names; each is
then read from its own `<name>.`-prefixed subkeys:

| Subkey | Required | Meaning |
|---|---|---|
| `<name>.alg1` / `<name>.alg2` | yes | The two components, by algorithm name (role-neutral: either slot may be classical or PQ, and either or both may be PQ) |
| `<name>.alg1-is-kem` / `<name>.alg2-is-kem` | yes | `1` = the component is a native KEM (encapsulate/decapsulate); `0` = it is a key-exchange algorithm (ephemeral keygen + derive). Any other value drops the declaration — an unrecognized `is-kem` is never silently treated as `0` |
| `<name>.combiner` | yes | How the two components' shared secrets are combined. Only `concat` is supported; any other value, or a missing key, drops the declaration — there is no silent default |
| `<name>.alg1-group` / `<name>.alg2-group` | no | EC group for that slot (for example `P-256` or `P-384`). Required for `EC`, whose name does not fix a group; without it the declaration is dropped |
| `<name>.alg1-propquery` / `<name>.alg2-propquery` | no | Per-declaration component routing, same purpose and syntax as the provider-wide [`alg1-propquery` / `alg2-propquery`](#selecting-component-providers-alg1-propquery--alg2-propquery--) above; falls back to the provider-wide key when unset |

A declared KEM is fetchable exactly like a built-in hybrid once the config loads:
`EVP_KEYMGMT_fetch` / `EVP_KEM_fetch` / `EVP_PKEY_CTX_new_from_name(libctx, "exp-mlkem512-mlkem768", "provider=hybrid")` all resolve it, and keygen/encapsulate/decapsulate work the same way as for any other hybrid KEM.

**A wrong declaration is dropped** at load: a name that is taken, a component
that no provider has (or has no KEM for, with `is-kem = 1`), a missing or
unknown combiner, a missing or empty `algN`, or an unrecognized `is-kem`. The
hybrid provider still loads, and the built-in hybrids stay advertised. Set
`HYBRID_LOG=caps` (or `log = caps`) to get one line per drop, with the reason:

```
hybrid: define-kem: dropping "exp-a": exp-a.alg2: no provider has "NoSuchKem" (property query: none)
```

Allocation failure, and a `component-providers` list that cannot be loaded,
still fail the provider.

**The component sizes are found on first use.** Loading the provider only looks
the components up; it generates no key, because random numbers may not be
available while a config is still loading. The first key generated or imported
under a declared name also generates a throwaway key of each component to
measure it, so it takes longer than later ones. A component that exists but
cannot be used as declared (an `EC` curve that does not exist, `is-kem = 0` on
an algorithm without key exchange) is therefore still listed after load, and
fails at that first key, with the reason on the OpenSSL error queue. A failure
is not remembered: the next key tries again. Do not fork while another thread is
making the first key of a declaration: the child would wait for ever on its own
first key of it. Make one key before forking.

**Which names are refused.** A name cannot be one that this provider has (also
one it withdrew through
[`cede-to-default`](#ceding-to-the-default-provider-cede-to-default)) or that
the *default* provider serves as a KEM or key type, component names included:
`define-kem = MLKEM768` is dropped. Names of other providers are **not** checked: declaring a name that,
say, oqsprovider serves gives two implementations of it, told apart by property
query only. Comparison ignores case, as OpenSSL fetch does: `P384_MLKEM768`
collides with `p384_mlkem768`, and of two declarations that differ only by case
the first is kept. A name cannot contain `:`, which separates alternative names
in OpenSSL, or be longer than 200 characters. Declared KEMs are served whether or not `cede-to-default` is on.

**A component cannot be the same algorithm as a declared name**, its own or that
of another declaration, before or after it in the list. An application that
prefers this provider (`default_properties = ?provider=hybrid`) would get the
declared KEM itself as the component, and its first key would never finish. All
names of the algorithm count: if a provider serves one algorithm as both `A` and
`B`, a declaration named `B` cannot have the component `A`. Every declaration
with such a component is dropped, so two that name each other both go. The rule
also holds with `component-providers`. A name that was itself refused does not
count: with `define-kem = exp-a MLKEM768`, `exp-a` can still use `MLKEM768`. The
rule covers one instance of this provider: if an application loads two, do not
declare in one a name that the other uses as a component.

**Load order.** With
[`component-providers`](#private-component-context-component-providers--component-path)
set, components are looked up in that private context, so `hybrid` may be listed
before `default` and `oqsprovider` in the application cnf. Without it they are
looked up in the application library context as it is when `hybrid` loads: list
the component providers **before** `hybrid`, or the declaration is dropped. The
name is checked against the `default` provider of the private context or, if it
has none, of the application context; with `default` in neither, every
declaration is dropped.

**Limits.** At most `HYBRID_MAX_DEFINE_KEM` (16) successful declarations per
provider instance. A 17th name is dropped; the first 16 that otherwise succeed
stay advertised. (One dropped for having a declared name as a component still
counts.) Raising that bound is not just a `#define`: each declaration is
backed by one of a fixed set of compile-time keymgmt dispatch "slots" (the
OpenSSL provider ABI never tells a keymgmt's `new`/`gen_init` which algorithm
name the core resolved, so each slot hard-codes its own index) — going past 16
means adding more `DECLARE_HYBRID_DEFINED_KMGMT(n)` slot declarations in the
provider source, not only changing the constant.

**Scope.** `combiner=concat` is **experimental and operation-only**: a
declared KEM has no OID, no TLS code point, and is not advertised to TLS or
offered through any encoder/decoder — it exists only to be fetched and operated
on directly through the EVP API. It is **not a CFRG, QSI, or X-Wing security
claim**. `concat` produces its shared secret by plain concatenation of the two
components' raw shared secrets and nothing else: it does not fold either
component's public key or ciphertext into the result, does not pass the result
through a KDF, and does not require or check that either component has the
ciphertext second-preimage resistance (C2PRI) property that combiners such as
X-Wing's QSF rely on. The standardized hybrids this provider also implements
(RFC 10024's `X25519MLKEM768` and siblings) get their security argument from the
TLS 1.3 handshake transcript binding everything downstream — a bare
`EVP_PKEY_encapsulate`/`decapsulate` call through a `define-kem` row has no such
transcript. If you build a protocol on top of a declared KEM, you are
responsible for any downgrade-resilience or transcript-binding properties that
protocol needs. Treat a `define-kem` row as "this pairing is exercisable," not
"this pairing is secure." See
[STANDARDS.md §3.4](STANDARDS.md#34-experimentation-surface) for the project's
broader stance on experimentation surfaces, and
[STANDARDS.md §4](STANDARDS.md#4-future-work--could-be-served) for the
tracking issue (#112).

`test/hybrid_define_kem_test.c` covers drop-one (the provider stays up, a
built-in hybrid still fetches, the bad name does not), optional `algN-group`,
the component-context load-order case, case-insensitive collision, and the
full fetch + keygen + encapsulate + decapsulate round-trip for a valid
declaration, including under `cede-to-default = yes`;
`test/hybrid_define_first_use_test.c` covers finding the sizes on first use, and
components that have a declared name.

## Only operable algorithms are advertised

A hybrid combines two components — typically a classical and a PQ one, each
fetched from whatever provider supplies it (default, oqsprovider, …). The hybrid
provider advertises a TLS group or signature scheme **only when both components
are actually fetchable in the library context it is loaded into** — otherwise libssl could negotiate an
algorithm that then fails mid-handshake ("no suitable key share" / "no suitable
signature algorithm"). So, for example, the Frodo/BIKE/HQC groups and the
Falcon/MAYO/SNOVA/OV/MQOM signatures appear in the advertised lists only when
oqsprovider is present to supply their PQ base; the ML-KEM/ML-DSA-based hybrids
are advertised whenever the default provider (3.5+) or oqsprovider can supply
that component. Each algorithm is advertised under its own fixed code point, so a
dropped one never shifts another's value. Some algorithms are not served at all
on older OpenSSL: hybrid signatures below 3.2, the seed-keyed ones below 3.5 (see
the README's [OpenSSL versions](README.md#openssl-versions)).

Set `HYBRID_LOG=caps` to have the provider print, to stderr, each advertisement
it drops and why (component not fetchable, or the per-enumeration cap reached):

```sh
HYBRID_LOG=caps ./your-app
```

## Which provider served it (`HYBRID_LOG=ops`)

With `HYBRID_LOG=ops` the provider prints one line to stderr per operation it
runs (`keygen`, `encapsulate`, `decapsulate`, `sign`, `verify`), naming the
provider that **actually** served each component, in slot order (`alg1`
first):

```
hybrid: keygen HQCKEM192MLKEM768X25519: X25519@default MLKEM768@wolfprov hqc3@oqsprovider
hybrid: encapsulate p384_mlkem768: EC:P-384@default MLKEM768@wolfprov
hybrid: sign p256_mldsa44: EC:P-256@default MLDSA44@default
```

The composite families (built with `HYBRID_COMPOSITE`) log the same lines. In
their slot order the classical half (`alg1-propquery`) comes first and the PQ
half (`alg2-propquery`) second, although the composite name starts with the PQ
algorithm:

```
hybrid: sign mldsa44_rsa2048_pss: RSA-PSS@default ML-DSA-44@default
hybrid: encapsulate mlkem768_rsa2048: RSA-OAEP@default ML-KEM-768@default
```

That answers two questions a cnf alone cannot:

- **Which provider served each component.** The line reports the provider that
  ran the component operation, not the property query that was asked for. With
  a preference `?provider=` steering, or none, this is the only way to know.
- **Whether the hybrid provider ran the algorithm at all.** A line is written
  only when this provider ran the operation. If another provider serves the same
  name (for instance the default provider's native `X25519MLKEM768` when
  cede-to-default is off), there is no line. OpenSSL may even split one
  algorithm across providers: generate the key here, then export it to another
  provider's KEM for encapsulation. The lines show that too.

A TLS 1.3 handshake over a hybrid KEM group gives `keygen` and `decapsulate` on
the client and `encapsulate` on the server. Nothing secret is logged: only
algorithm, component and provider names. The
[curl/nginx integration](integrations/curl-nginx-3alg/USAGE.md) uses these lines
to validate every handshake.

`HYBRID_LOG` values: unset, empty or `0` is off; `caps` and `ops` select a
category and combine with commas (`caps,ops`); any other value (e.g. `1`)
enables all categories. The variable is read when the provider is loaded into a
library context, so set it before then; a later change applies only to contexts
that load the provider afterwards.

Where you do not control the environment, set the same value as the `log` key
in the provider's config section instead. Examples are a server that clears its
workers' environment (nginx otherwise needs `env HYBRID_LOG;` in its config) and
a privileged process, which ignores the environment. `HYBRID_LOG`, when set,
overrides the key:

```ini
[hybrid_sect]
module   = /path/to/hybrid.so
activate = 1
log      = ops               # same values as HYBRID_LOG
```

## Component provider of another version

This provider does not check the version of a component provider; the README says
[which ones it is tested with](README.md#component-provider-versions). Two errors
point to one that does not fit:

- **"the public key of component ... is N bytes, expected M"** (or "private key"),
  when a key is exported or saved: the component has other key sizes than this
  provider's tables, so what is stored could not be read back.
- **"its private key is a seed, which ... could not import"**, at key generation:
  X-Wing and the CFRG KEMs need a component provider that imports a seed. The
  default provider does from OpenSSL 3.5, so this happens, for example, when a
  build for 3.5 runs on 3.4.

## Environment variables

The provider reads two environment variables, both at load time and both
detailed in the sections above. (Benchmark/test knobs — `BENCH_*`, `HYBRID_BENCH_GUARD_ONLY`,
the `HYBRID_TEST_*` provider-role lists — are documented in [TESTING.md](TESTING.md) instead.)

| Variable | Effect | Details |
|---|---|---|
| `HYBRID_CEDE_TO_DEFAULT` | Boolean; overrides the `cede-to-default` config key. `0`/`no`/`off`/`false` keeps the default provider's algorithms present alongside the hybrid provider's own (coexist mode). Set wins over config. | [Ceding to the default provider](#ceding-to-the-default-provider-cede-to-default) above |
| `HYBRID_LOG` | Diagnostic lines to stderr; overrides the `log` config key. `caps`: each advertisement dropped and why. `ops`: per operation, the provider that actually served each component. Comma-combinable; `1` (any other value) = all; unset/empty/`0` = off. Set wins over config. | [Only operable algorithms are advertised](#only-operable-algorithms-are-advertised), [Which provider served it](#which-provider-served-it-hybrid_logops) above |

`OPENSSL_MODULES` (OpenSSL's standard module-search-path variable, not specific to
this provider) locates `hybrid.so` when it is not on the default path; without
`component-path` it is also the private component context's search path.

In a privileged process (setuid/setgid or file capabilities) the provider ignores
all of these variables, as OpenSSL does for its own: use the `cede-to-default`,
`log` and `component-path` config keys instead.
