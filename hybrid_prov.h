/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef HYBRID_PROV_H
#define HYBRID_PROV_H

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/provider.h>    /* OSSL_PROVIDER_get0_name */
#include <stdio.h>
#include <openssl/opensslv.h>   /* OPENSSL_VERSION_NUMBER (default-builtin set) */
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/param_build.h>
#include <string.h>

/*
 * Upper bound on the number of components in a hybrid (issue #135, 2->N). Sizes
 * the per-key component array (HYBRID_KEY.comp), the per-component size row
 * (HYBRID_SIZES), the KEM info's component/wire arrays, and the per-component
 * property-query arrays (provider ctx + key); the actual count is
 * HYBRID_KEY->n_comp (2 for most rows, from HYBRID_KEM_INFO.n_comp). The two
 * 3-component HQC groups fit within 4.
 */
#define HYBRID_MAX_COMP 4

/* Config-section keys for selecting component sub-algorithm providers. The keys
 * are positional (alg1 / alg2 / …, one per component index), not
 * "classical"/"PQ", so they stay correct when any slot is post-quantum (a PQ/PQ
 * row, §3.4). There is one key per component up to HYBRID_MAX_COMP; the N>2
 * groups (the 3-component HQC KEMs) use alg3-propquery for their third
 * component. HYBRID_CONF_ALGN_PROPQUERY[i] names the key for component i. */
#define HYBRID_CONF_ALG1_PROPQUERY      "alg1-propquery"
#define HYBRID_CONF_ALG2_PROPQUERY      "alg2-propquery"
#define HYBRID_CONF_ALG3_PROPQUERY      "alg3-propquery"
#define HYBRID_CONF_ALG4_PROPQUERY      "alg4-propquery"
/* Indexed by component: HYBRID_CONF_ALGN_PROPQUERY[i] is the config key for
 * component i's property query (sized HYBRID_MAX_COMP; see hybrid_prov.c). */
#define HYBRID_CONF_ALGN_PROPQUERY \
    { HYBRID_CONF_ALG1_PROPQUERY, HYBRID_CONF_ALG2_PROPQUERY, \
      HYBRID_CONF_ALG3_PROPQUERY, HYBRID_CONF_ALG4_PROPQUERY }
/*
 * Optional private component context. When "component-providers" is set (a
 * space-separated list of provider module names, e.g. "default oqsprovider"),
 * the hybrid provider loads those providers into its OWN library context and
 * sources all component sub-algorithms from there, instead of from the
 * application's context. This lets a base algorithm (e.g. FrodoKEM from
 * oqsprovider) be composed without that provider's competing hybrid groups
 * colliding in the application's context. "component-path" optionally sets the
 * module search path for that context (defaults to the OPENSSL_MODULES env).
 */
#define HYBRID_CONF_COMPONENT_PROVIDERS "component-providers"
#define HYBRID_CONF_COMPONENT_PATH      "component-path"
/*
 * Cede-to-default lever. Some of this provider's algorithms are also provided
 * by OpenSSL's default provider; re-implementing them exists only so the two
 * can be compared for interoperability, and in real operation duplicating them
 * is pointless. So by DEFAULT the provider withdraws every algorithm the
 * default provider already serves in the same library context — from the query
 * tables and the TLS capabilities alike — leaving only what the default
 * provider lacks. Detection is by any of the identifiers the default provider
 * may share with us: algorithm name, TLS code point, or OID (see
 * hybrid_apply_cede). It is intentionally open-ended: it covers whatever the
 * default provider serves today (the standardized hybrid KEM groups) and
 * whatever it may serve in future (e.g. native composite signatures), with no
 * per-algorithm list to maintain here.
 *
 * The behaviour is switchable off (needed for the interoperability tests, which
 * deliberately load both providers and compare the two implementations of the
 * same identifier): set the config-section key "cede-to-default = no" or the
 * environment variable HYBRID_CEDE_TO_DEFAULT=0. The env var, when set, takes
 * precedence over the config key. Accepted booleans: 1/0, yes/no, on/off,
 * true/false.
 */
#define HYBRID_CONF_CEDE_TO_DEFAULT     "cede-to-default"
#define HYBRID_ENV_CEDE_TO_DEFAULT      "HYBRID_CEDE_TO_DEFAULT"
/*
 * Diagnostic log categories (HYBRID_LOG values, see hybrid_log below) from the
 * provider's config section, for processes whose environment the operator does
 * not control: servers that clear their workers' environment, and privileged
 * processes, where hybrid_getenv ignores it. The HYBRID_LOG environment
 * variable, when set, takes precedence over the config key.
 */
#define HYBRID_CONF_LOG                 "log"
/*
 * cnf-declared experimental hybrid KEMs (issue #112): "define-kem" is a list
 * of names, separated by commas or spaces. Each name has its own keys,
 * "<name>.<key>":
 *
 *   alg1, alg2                      the components, in wire order
 *   alg1-is-kem, alg2-is-kem        1: a KEM; 0: a key exchange
 *   combiner                        "concat", the only one there is
 *   alg1-group, alg2-group          the group, which EC needs (optional)
 *   alg1-propquery, alg2-propquery  where the component comes from (optional;
 *                                   else the provider-wide key of that name)
 *
 * A declared KEM has no OID and is no TLS group. A wrong declaration is
 * dropped, HYBRID_LOG=caps says why, and the provider loads without it. Names
 * are compared ignoring case. A component cannot be the same algorithm as a
 * declared name.
 *
 * At load each component is only looked up. Its sizes are found when the first
 * key is made or imported (hybrid_kem_define_find_sizes), so a component that
 * exists but does not work fails then.
 */
#define HYBRID_CONF_DEFINE_KEM          "define-kem"
#define HYBRID_CONF_DEFINE_ALG1         "alg1"
#define HYBRID_CONF_DEFINE_ALG2         "alg2"
#define HYBRID_CONF_DEFINE_ALG1_IS_KEM  "alg1-is-kem"
#define HYBRID_CONF_DEFINE_ALG2_IS_KEM  "alg2-is-kem"
#define HYBRID_CONF_DEFINE_ALG1_GROUP   "alg1-group"
#define HYBRID_CONF_DEFINE_ALG2_GROUP   "alg2-group"
#define HYBRID_CONF_DEFINE_ALG1_PROPQ   "alg1-propquery"
#define HYBRID_CONF_DEFINE_ALG2_PROPQ   "alg2-propquery"
#define HYBRID_CONF_DEFINE_COMBINER     "combiner"
#define HYBRID_DEFINE_COMBINER_CONCAT   "concat"
#define HYBRID_DEFINE_NCOMP             2
/* Most declarations per provider instance: each needs a keymgmt dispatch table
 * of its own (hybrid_defined_kem_kmgmt_functions). */
#define HYBRID_MAX_DEFINE_KEM           16
/* Longest name of a declaration, in characters: room for any "<name>.<key>". */
#define HYBRID_DEFINE_NAME_MAX          200

/*
 * Cede-to-providers: the same withdrawal for providers NAMED in the config.
 * "cede-to-providers = oqsprovider" (a space/comma list like
 * component-providers): at init each named provider is probed, in this order,
 * as the instance already loaded under that name in the application context
 * (so its own configuration counts), as the one in the component context, or
 * else as a fresh instance loaded into a private probe context on the
 * component-path search path (or OPENSSL_MODULES). Everything it serves under
 * one of our names or (for signatures/composites) OIDs is withdrawn, so a setup
 * that adds this provider next to one carrying the same hybrids (e.g. an
 * oqsprovider build with its hybrids) has exactly one implementation per name,
 * the other provider's, whatever the load order (unless what it serves depends
 * on its cnf configuration, which a probe instance lacks). If it cannot be loaded,
 * nothing is withdrawn for it (HYBRID_LOG=caps says so). Instances of this
 * provider, under any name, are never probed. Off unless set.
 *
 * Code points are NOT matched for these providers: outside the IANA-assigned
 * span they are private-use values, so a shared code point does not imply the
 * same algorithm.
 *
 * The probe trusts the list: name only providers the application also loads,
 * or their names go unserved. A fresh probe instance gets no config of its own,
 * so it reports the provider's built-in algorithm set. Config key only: an
 * environment variable would also reach a probe instance of this provider and
 * could recurse.
 */
#define HYBRID_CONF_CEDE_TO_PROVIDERS   "cede-to-providers"

#define HYBRID_MAX_COMPONENT_PROVIDERS  8

/* Forward declaration: HYBRID_PROV_CTX stores defined_kems before the full
 * HYBRID_KEM_DEFINE definition (which needs HYBRID_KEM_INFO/HYBRID_SIZES,
 * defined later in this header). */
typedef struct hybrid_kem_define_st HYBRID_KEM_DEFINE;

/* Provider context */
typedef struct {
    OSSL_LIB_CTX *libctx;
    const OSSL_CORE_HANDLE *handle;
    /*
     * Optional per-component property queries read from the provider's config
     * section (alg1-propquery / alg2-propquery / …, one per component index).
     * They steer which provider supplies each component sub-algorithm (by slot),
     * independently of how the hybrid algorithm itself was selected. Each entry
     * is NULL when unset. Indexed by logical component; owned here.
     */
    char *comp_propq[HYBRID_MAX_COMP];
    /*
     * Context used to fetch component sub-algorithms. Equals `libctx` by
     * default; when "component-providers" is configured it is a private context
     * (comp_owned == 1) holding the named providers. Component operations use
     * this, so the application's context need not load those providers.
     */
    OSSL_LIB_CTX *comp_libctx;
    int comp_owned;
    OSSL_PROVIDER *comp_provs[HYBRID_MAX_COMPONENT_PROVIDERS];
    int n_comp_provs;
    /* Core BIO up-calls, captured from the core dispatch (en/decoders). */
    OSSL_FUNC_BIO_write_ex_fn *bio_write_ex;
    OSSL_FUNC_BIO_read_ex_fn *bio_read_ex;
    /*
     * Per-instance cede-to-default state, computed once at init from this
     * instance's libctx + cede lever and IMMUTABLE thereafter (see
     * hybrid_prov.c). Because it is fully built before *provctx is handed back
     * — and torn down only after the instance is no longer queryable — the read
     * paths (hybrid_query, hybrid_is_ceded) need no lock. `ceded` holds the
     * withdrawn algorithm names (borrowed static-lifetime table pointers) and
     * the *_rt arrays are heap copies of the static query tables with the ceded
     * rows removed. filter_enabled == 0 means nothing was withdrawn and the
     * static tables are served directly. All owned here, freed at teardown.
     */
    const char **ceded;
    size_t n_ceded;
    int filter_enabled;
    OSSL_ALGORITHM *keymgmts_rt, *kems_rt, *signatures_rt,
        *encoders_rt, *decoders_rt;
    /* HYBRID_LOG categories (HYBRID_LOG_*), read from the environment at init
     * and immutable thereafter; operation contexts copy it at creation. */
    unsigned int log_mask;
    /*
     * The declared KEMs (HYBRID_CONF_DEFINE_KEM), NULL/0 if none. The list is
     * built at init and immutable thereafter; an entry finds its component
     * sizes later, under its own lock. Owned here, freed at teardown.
     */
    HYBRID_KEM_DEFINE **defined_kems;
    size_t n_defined_kems;
    /* The keymgmt and KEM tables served when there are declared KEMs: the
     * static or cede-filtered ones with a row for each. Built at init. */
    OSSL_ALGORITHM *keymgmts_with_defines, *kems_with_defines;
} HYBRID_PROV_CTX;

/*
 * True if `name` is an algorithm this instance withdrew because the default
 * provider already serves it (cede-to-default; see hybrid_prov.c). Consulted by
 * the capability advertisers (hybrid_caps.c, composite_sig_caps.c) so their output
 * matches the withdrawn query tables. The ceded set is per-provctx (immutable
 * after init), so this is lock-free. `provctx` may be NULL (treated as "nothing
 * ceded"), matching a provider with no cede state.
 */
int hybrid_is_ceded(void *provctx, const char *name);

/* The context to use for component sub-algorithm fetches. */
#define HYBRID_COMPONENT_LIBCTX(pctx) \
    ((pctx)->comp_libctx != NULL ? (pctx)->comp_libctx : (pctx)->libctx)

/* Key state */
#define HYBRID_HAVE_NOKEYS  0
#define HYBRID_HAVE_PUBKEY  1
#define HYBRID_HAVE_PRVKEY  2

/*
 * One component of a hybrid KEM: its EVP fetch name, optional EC group name, and
 * whether it is a native KEM (1) or a key-exchange primitive like X25519/ECDH
 * (0). Components are listed in LOGICAL order (component[HYBRID_COMP_ALG1] is the
 * old alg1, [HYBRID_COMP_ALG2] the old alg2); the wire[] array below maps a
 * concatenation position to a logical index, so the role of a slot is not tied
 * to its wire position.
 */
typedef struct {
    const char *name;           /* e.g., "X25519" / "MLKEM768" */
    const char *group;          /* EC group (e.g. "P-256"); NULL otherwise */
    int         is_kem;         /* 0 = key-exchange, 1 = native KEM */
} HYBRID_KEM_COMPONENT;

/* The security bits that stand for a NIST level (1 to 5), which NIST defines by
 * comparison with AES-128 (1, and 2 by SHA-256), AES-192 (3, 4) and AES-256. */
static inline int hybrid_nist_secbits(int nist_level)
{
    return nist_level <= 2 ? 128 : nist_level <= 4 ? 192 : 256;
}

/* KEM hybrid info */
typedef struct {
    const char *hybrid_name;    /* e.g., "X25519MLKEM768" */
    unsigned    n_comp;         /* component count (2 today; <= HYBRID_MAX_COMP) */
    HYBRID_KEM_COMPONENT component[HYBRID_MAX_COMP]; /* LOGICAL order */
    /*
     * Wire layout: wire[w] is the logical component index at concatenation
     * position w (in the ciphertext / shared-secret / public-key blobs). This
     * replaces the old alg2_slot flag — the components taken in wire[] order
     * *are* the wire layout. MLX reverse-share groups use wire = {1,0} (PQ
     * first); every other row uses {0,1}. Read via hybrid_wire_to_comp().
     */
    unsigned char wire[HYBRID_MAX_COMP];
    int         tls_codepoint;  /* TLS group code point, 0 if none */
    int         security_bits;  /* advertised for the TLS group */
    const char *oid;            /* X.509 OID, or NULL if not key-file encodable
                                 * (mirrors oqsprovider: most hybrid KEMs NULL) */
    /* Component sizes are constants in hybrid_kem_sizes[]; see HYBRID_SIZES. */
} HYBRID_KEM_INFO;

/*
 * Signature component info. Sizes are constants (hybrid_sig_sizes[]); the table
 * carries only identity + the parameters that define oqsprovider's hybrid-sig
 * wire format:
 *   - nist_level: NIST level that selects the digest a *digest-taking* classical
 *     (ECDSA/RSA) component signs (1 -> SHA-256, 2/3 -> SHA-384, 4/5 -> SHA-512),
 *     and the advertised TLS-SIGALG security bits (hybrid_nist_secbits). For a
 *     PQ/PQ pair it selects no digest (neither half is digest-taking) — it then carries
 *     only the security bits, set to the MIN of the two components' categories
 *     (the weaker survivor if one scheme is broken; §3.4, issue #126).
 *   - alg1/alg2 are component identities; the sign/verify path is slot-symmetric
 *     (hybrid_sig.c), so either slot may be digest-taking or md-less. The
 *     classical set is ECDSA or RSA-3072 (no EdDSA); a PQ alg is "MLDSA65",
 *     "falcon1024", … with group NULL. Construction is slot-symmetric too: each
 *     slot carries its own group (alg1_group / alg2_group), so a classical EC
 *     component may sit in EITHER slot; RSA and the groupless PQ algs ignore it.
 * Signature layout: ENCODE_UINT32(comp1_len) || comp1_sig || comp2_sig — the
 * length prefix is on component 1 regardless of its kind (handles the variable
 * length of ECDSA DER and of Falcon alike).
 */
typedef struct {
    const char *hybrid_name;    /* e.g., "p256_mldsa44" */
    const char *alg1_name;      /* "EC" / "RSA", or a PQ alg name (either slot) */
    const char *alg1_group;     /* EC group (e.g. "P-256"); NULL for RSA / PQ */
    const char *alg2_name;      /* e.g. "MLDSA44" (or a classical name) */
    const char *alg2_group;     /* EC group for an alg2 EC component; else NULL */
    int         nist_level;     /* digest choice for a digest-taking component */
    const char *oid;            /* X.509 OID, or NULL if operation-only (§3.4) */
    int         tls_codepoint;  /* TLS SignatureScheme code point (0 if none) */
} HYBRID_SIG_INFO;

/*
 * Component count of a hybrid signature. Always two: the wire format is
 * ENCODE_UINT32(comp1_len) || comp1_sig || comp2_sig, and no multi-component
 * signature is specified anywhere (issue #135 keeps the SIG path 2-component;
 * only the concat-KEM path is generalized to N). Unlike a KEM — whose per-row
 * count comes from HYBRID_KEM_INFO.n_comp — signatures carry no such field, so
 * this names the otherwise-bare literal in hybrid_key_new().
 */
#define HYBRID_SIG_NCOMP 2u

/*
 * Component count of the serialized blob (hybrid_key_split_blob): the key files'
 * public and private blobs, and a signature's raw keys. No spec defines the
 * layout; it is oqsprovider's, which is why it is used: keys move between the
 * two providers. Its single UINT32 length prefix splits it into exactly two
 * components. A hybrid with more components needs a layout with more lengths,
 * which no implementation defines yet: the 3-component KEMs have no OID (no key
 * file) and their raw keys are the plain concatenation.
 */
#define HYBRID_BLOB_NCOMP 2u

/*
 * Per-component sizes for a hybrid. These are fixed per algorithm (pinned by the
 * component names, which the hybrid name selects), so they are compile-time
 * CONSTANTS held in hybrid_kem_sizes[] / hybrid_sig_sizes[] below; each key just
 * points at its variant's row (HYBRID_KEY.sizes) — never computed at runtime, so
 * there is no shared mutable size cache to synchronize. The values are
 * machine-generated (see test/hybrid_sizes_test.c, which regenerates and, in CI,
 * re-derives them from live component keygens and fails on any drift). `ct` is
 * the ciphertext contribution (ephemeral public-key length for a key-exchange
 * component, KEM ciphertext otherwise); `prv` follows the same convention the
 * discovery used (RSA/EC private reported as the scalar/modulus byte width, not
 * the variable DER length, which the encoders length-prefix instead). A row is a
 * fixed-size array indexed by logical component (comp[HYBRID_COMP_ALG1],
 * comp[HYBRID_COMP_ALG2], ...); only the first n_comp entries are populated. A
 * component's classical-vs-PQ role is NOT implied by its index — either slot may
 * be classical or PQ (hybrid_component_is_classical decides by kind), so the
 * fields carry no positional meaning. KEMs use ss/ct (sig == 0); signatures use
 * sig (ss == ct == 0).
 */
typedef struct {
    size_t pub, prv, ss, ct;   /* KEM: ss/ct; SIG: both 0 */
    size_t sig;                /* SIG: max signature size; KEM: 0 */
} HYBRID_COMP_SIZES;

typedef struct {
    HYBRID_COMP_SIZES comp[HYBRID_MAX_COMP];
} HYBRID_SIZES;

/* Modulus width of component i of a row (`name`: its key type, `sizes`: the
 * row's size-table entry), 0 if it has none (an EC size comes from its group).
 * The size table records an RSA component's private size as its modulus
 * width. The one derivation, for keys (hybrid_key_comp_modulus_bits) and for
 * tests that generate a component as the provider does. */
static inline int hybrid_sizes_modulus_bits(const char *name,
                                            const HYBRID_SIZES *sizes,
                                            unsigned i)
{
    return strcmp(name, "RSA") == 0 ? (int)(8 * sizes->comp[i].prv) : 0;
}

/*
 * A declared hybrid KEM (HYBRID_CONF_DEFINE_KEM): what hybrid_kem_table[] and
 * hybrid_kem_sizes[] hold for a static one. Its strings are its own.
 */
struct hybrid_kem_define_st {
    HYBRID_KEM_INFO info;       /* no OID, no TLS code point */
    /* Per component: the declaration's property query, else the provider-wide
     * one, else NULL. Every fetch for the component uses it. */
    char *comp_propq[HYBRID_MAX_COMP];
    /* The components as found at load, until all declarations are checked
     * against each other; NULL after that. */
    EVP_KEYMGMT *comp_found[HYBRID_MAX_COMP];
    CRYPTO_RWLOCK *lock;        /* guards sizes and sized */
    HYBRID_SIZES sizes;         /* once sized is 1: constant */
    int sized;
};

/*
 * Make sure d->sizes is filled in: the first call generates a key of each
 * component and measures it, later ones return at once. After a 1, d->sizes
 * never changes and is read without the lock. 0 with the reason on the error
 * queue if a component does not work; the next call tries again. Called for
 * every key constructed, so no key has unknown sizes.
 */
int hybrid_kem_define_find_sizes(HYBRID_KEM_DEFINE *d, OSSL_LIB_CTX *libctx);

/*
 * The keymgmt dispatch tables of the declared KEMs, in the order of
 * HYBRID_PROV_CTX.defined_kems. Key construction (OSSL_FUNC_KEYMGMT_NEW and
 * _GEN_INIT) is not told which algorithm was fetched, so each algorithm needs
 * functions of its own. A static row's know their table index; those of entry
 * n here know n. The KEM functions get a key, which has its row, and are
 * shared.
 */
extern const OSSL_DISPATCH *hybrid_defined_kem_kmgmt_functions[HYBRID_MAX_DEFINE_KEM];

/*
 * X-Wing's decapsulation key is a 32-byte seed sk (draft-connolly-cfrg-xwing-kem-11
 * §5.1); expandDecapsulationKey (§5.2) stretches it with SHAKE-256 to the
 * ML-KEM-768 seed d||z (64 bytes, the same for every ML-KEM parameter set: FIPS
 * 203 §7.1, KeyGen_internal(d, z)) followed by the X25519 scalar (32 bytes, the
 * classical component's private size in hybrid_kem_sizes[], checked at use).
 */
/*
 * OpenSSL's ML-KEM / ML-DSA seed API (OSSL_PKEY_PARAM_ML_KEM_SEED and friends)
 * is 3.5+; below that no ML-KEM imports a seed. Gates every seed-keyed
 * algorithm: the CFRG framework instances (hybrid_kem_cfrg[]) and the
 * standardized composite tiers. Feature-tested on the parameter name itself,
 * as HYBRID_HAVE_TLS_SIGALG is below, not on the version number.
 *
 * Below 3.5 the seed parameter names are undeclared; their stable value
 * ("seed") is supplied here, and only here, so that the tables naming them
 * compile. It must stay after the test, which it would otherwise satisfy.
 */
#ifdef OSSL_PKEY_PARAM_ML_KEM_SEED
# define OPENSSL_SEED_API_AVAILABLE 1
#else
# define OPENSSL_SEED_API_AVAILABLE 0
# define OSSL_PKEY_PARAM_ML_KEM_SEED "seed"
#endif
#ifndef OSSL_PKEY_PARAM_ML_DSA_SEED
# define OSSL_PKEY_PARAM_ML_DSA_SEED "seed"
#endif

/*
 * Hybrid signatures need OpenSSL 3.2: its TLS-SIGALG provider capability is how
 * TLS learns of a provider's signature algorithm, and below 3.5 their PQ halves
 * come from oqsprovider, whose hybrid-signature floor is 3.2 too. Below it the
 * provider serves the hybrid KEMs only (hybrid_prov.c withdraws every hybrid
 * signature). Feature-tested on the capability param itself: OpenSSL has no
 * dedicated macro, and unlike a version number its presence cannot be wrong.
 */
#ifdef OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT
# define HYBRID_HAVE_TLS_SIGALG 1
#endif

/* The X-Wing row's name, description and OID (id-XWing, draft §5.8), named so
 * the always-on key-file registration in hybrid_prov.c uses the same strings. */
#define HYBRID_XWING_NAME "X-Wing"
#define HYBRID_XWING_DESC "X-Wing (X25519+ML-KEM-768)"
#define HYBRID_XWING_OID  "1.3.6.1.4.1.62253.25722"

/*
 * The CFRG hybrid KEM framework (draft-irtf-cfrg-hybrid-kems-12) as served here:
 * CG instances (§5.5: C2PRI combiner, a nominal group as the traditional
 * component) of ML-KEM with X25519, X448, P-256 or P-384, with SHAKE-256 as the
 * PRG and SHA3-256 as the KDF (draft-irtf-cfrg-concrete-hybrid-kems-04 §4). X-Wing
 * is the instance MLKEM768-X25519 (concrete §4.2); MLKEM768-P256 and
 * MLKEM1024-P384 are §4.1 and §4.3. Per-row parameters: hybrid_kem_cfrg[].
 */
#define HYBRID_CFRG_SEED_LEN      32  /* KEM_H.Nseed = Ndk (concrete §4, all instances) */
#define HYBRID_CFRG_SS_LEN        32  /* KEM_H.Nss: one SHA3-256 digest */
#define HYBRID_MLKEM_SEED_LEN     64  /* ML-KEM Nseed, d || z (concrete §3.2.1) */
#define HYBRID_MLKEM_ENC_RAND_LEN 32  /* ML-KEM.Encaps randomness m (FIPS 203 §6.2) */
#define HYBRID_X25519_NSEED       32  /* Group_T.Nseed; RandomScalar = identity (concrete §3.1.2) */
#define HYBRID_X448_NSEED         56  /* the same for X448, by analogy (not in the drafts) */
/* P-256 / P-384: RandomScalar is rejection sampling over Nscalar-byte
 * candidates (concrete §3.1.1); Nseed holds four candidates for P-256, one for
 * P-384. hybrid_group_key_from_seed() has the orders. */
#define HYBRID_P256_NSEED        128
#define HYBRID_P384_NSEED         48
#define HYBRID_CFRG_MAX_NSEED     HYBRID_P256_NSEED

/*
 * Derandomized encapsulation takes an eseed: the ML-KEM randomness m, then the
 * seed of the group's ephemeral scalar (X-Wing's EncapsulateDerand, draft
 * §5.4.1: 64 bytes). The provider takes it as the KEM context parameter
 * OSSL_KEM_PARAM_IKME, the name OpenSSL gives ML-KEM's own.
 */
#define HYBRID_CFRG_ESEED_LEN(nseed) (HYBRID_MLKEM_ENC_RAND_LEN + (nseed))
#define HYBRID_CFRG_MAX_ESEED_LEN    HYBRID_CFRG_ESEED_LEN(HYBRID_CFRG_MAX_NSEED)
#define HYBRID_XWING_ESEED_LEN       HYBRID_CFRG_ESEED_LEN(HYBRID_X25519_NSEED)
/* X-Wing's own names for the sizes of its instance (draft-connolly-cfrg-xwing-kem-11:
 * 32-byte decapsulation key and shared secret), for X-Wing-specific code. */
#define HYBRID_XWING_SEED_LEN        HYBRID_CFRG_SEED_LEN
#define HYBRID_XWING_SS_LEN          HYBRID_CFRG_SS_LEN

/*
 * A row with the C2PRI combiner (hybrid_kem_cfrg[]): its label, and the nominal
 * group's Nseed when the row is a framework instance (its private key is then
 * the seed, §5.2); 0 means no seed form.
 */
typedef struct {
    const char *label;          /* bytes, label_len of them (§5.1.3) */
    size_t label_len;
    size_t t_nseed;             /* Group_T.Nseed; 0: no seed form */
} HYBRID_CFRG;
#ifndef OSSL_KEM_PARAM_IKME             /* 3.2+ */
# define OSSL_KEM_PARAM_IKME "ikme"
#endif

/* Hybrid key — used for both KEM and SIG hybrids */
typedef struct hybrid_key_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    const void *info;           /* HYBRID_KEM_INFO * or HYBRID_SIG_INFO * */
    int is_kem;                 /* 1 = KEM, 0 = signature */
    const HYBRID_CFRG *cfrg;    /* the row's C2PRI combiner and seed form
                                 * (hybrid_kem_cfrg[]); NULL for concatenation
                                 * hybrids and all signatures. */
    /*
     * Component key handles, indexed 0..n_comp-1 (component 0 == logical alg1,
     * component 1 == alg2). Accessed only through HYBRID_KEY_COMP /
     * HYBRID_KEY_NCOMP (issue #135). n_comp is per-variant (2 for most rows, 3 for
     * the draft-preussmattsson-tls-hqckem PQ/PQ/T groups), derived from the
     * wire-ordered descriptor at construction; sized to HYBRID_MAX_COMP.
     */
    EVP_PKEY *comp[HYBRID_MAX_COMP];
    unsigned n_comp;
    unsigned int state;
    const HYBRID_SIZES *sizes;  /* -> this variant's row in the constant size
                                 * table (hybrid_kem_sizes[]/hybrid_sig_sizes[]),
                                 * or a declared KEM's own, which outlives the
                                 * key; borrowed, not freed here */
    /*
     * Per-component property queries, indexed by logical component (borrowed
     * pointers into the provider context, which outlives the key; not freed
     * here). Each entry is NULL when unset, in which case the per-component
     * accessor (hybrid_key_comp_propq) falls back to the generic propq.
     */
    const char *comp_propq[HYBRID_MAX_COMP];
    /*
     * The seed (secret: wiped on free) of a seeded row (HYBRID_KEY_SEEDED). Its
     * private key is made only from its seed (seed_expand), so every such
     * private key holds it.
     */
    unsigned char seed[HYBRID_CFRG_SEED_LEN];
} HYBRID_KEY;

/* 1 iff the key's private key is a seed (a framework instance). */
#define HYBRID_KEY_SEEDED(k) ((k)->cfrg != NULL && (k)->cfrg->t_nseed != 0)

/* Per-component property query by slot, falling back to the key's generic propq.
 * ALG1/ALG2 are the two-component shorthands (components 0/1); for an arbitrary
 * index use hybrid_key_comp_propq(). */
#define HYBRID_KEY_ALG1_PROPQ(k) \
    ((k)->comp_propq[HYBRID_COMP_ALG1] != NULL \
         ? (k)->comp_propq[HYBRID_COMP_ALG1] : (k)->propq)
#define HYBRID_KEY_ALG2_PROPQ(k) \
    ((k)->comp_propq[HYBRID_COMP_ALG2] != NULL \
         ? (k)->comp_propq[HYBRID_COMP_ALG2] : (k)->propq)

#define hybrid_have_pubkey(key)  ((key) != NULL && (key)->state >= HYBRID_HAVE_PUBKEY)
#define hybrid_have_prvkey(key)  ((key) != NULL && (key)->state >= HYBRID_HAVE_PRVKEY)

/*
 * Entry-point argument guards. Every dispatch function checks its own pointer
 * arguments and state rather than relying on libcrypto's calling conventions:
 * a NULL it would dereference, a NULL buffer with a non-zero length, or an
 * operation on a context that no init (of that operation) succeeded on fails
 * closed with an error naming the function. Each macro evaluates to 1 when the
 * argument is usable.
 */
static inline int hybrid_arg_check(int ok, int reason, const char *fn,
                                   const char *what)
{
    if (!ok)
        ERR_raise_data(ERR_LIB_PROV, reason, "%s: %s", fn, what);
    return ok;
}
#define HYBRID_ARG(p) \
    hybrid_arg_check((p) != NULL, ERR_R_PASSED_NULL_PARAMETER, __func__, \
                     #p " is NULL")
#define HYBRID_BUF(p, len) \
    hybrid_arg_check((p) != NULL || (len) == 0, ERR_R_PASSED_NULL_PARAMETER, \
                     __func__, #p " is NULL with a non-zero length")
/* A context with a key bound by a successful init of operation `want`. */
#define HYBRID_INITED(c, want) \
    hybrid_arg_check((c) != NULL && (c)->key != NULL && (c)->op == (want), \
                     ERR_R_PASSED_INVALID_ARGUMENT, __func__, \
                     "context not initialized for this operation")

/*
 * Master hybrid-KEM list — single source of truth. One row per algorithm drives
 * the info table (below), the per-algorithm keymgmt thunks/dispatch tables
 * (hybrid_keymgmt.c) and the provider registration (hybrid_prov.c). To add a
 * hybrid KEM, add exactly one row here.
 *
 * The alg2 (PQ) component is always a native KEM. `slot` is the position of
 * the PQ share in the ctext/shared-secret/pubkey concatenation (0 = PQ first),
 * which equals oqsprovider's `reverse_share` (reverse_share=1 -> slot 0). It
 * also matches OpenSSL's built-in MLX layout for the standardized names. The
 * row generator turns `slot` into the info's wire[] permutation (wire position
 * -> logical component index): slot 0 -> {1,0} (PQ first), else {0,1}. There is
 * no longer a separate alg2_slot field — the components taken in wire[] order
 * are the wire layout.
 *
 * Component sizes are NOT listed in this identity row — they live as constants
 * in hybrid_kem_sizes[] below (machine-generated, CI-verified), so a new hybrid
 * needs only its component names, EC group and slot here.
 *
 * The list takes TWO generators (issue #135, 2->N): X for the 2-component rows
 * and X3 for the 3-component rows. Almost every hybrid is 2-component and uses
 * X; the few 3-component rows (the draft-preussmattsson PQ/PQ/T HQC groups) use
 * X3. (Only the storage/dispatch is N-ary up to HYBRID_MAX_COMP; the row
 * generator is arity-specific because a C macro cannot take a variable-length
 * component tuple — a 4-component row would add an X4, not reuse X3.) A consumer
 * that reads only `cf` passes the SAME variadic macro for both; one that reads
 * the component/tail columns defines an `_3` twin (the 2- and 3-component arg
 * lists differ in width).
 *
 * X(cfield, name, alg1, alg1_group, alg1_is_kem, alg2, slot,
 *   tls_codepoint, secbits, desc, oid)
 * X3(cfield, name, c0, c0_group, c0_is_kem, c1, c1_group, c1_is_kem,
 *    c2, c2_group, c2_is_kem, wire0, wire1, wire2,
 *    tls_codepoint, secbits, desc, oid)
 *   — components c0..c2 in LOGICAL order; wire0..wire2 give the concatenation
 *     order as logical indices (X3 rows list their wire layout explicitly rather
 *     than via the 2-component `slot` shorthand).
 *
 * PROVENANCE — the `tls_codepoint` and `oid` values are copied from their
 * origins and must stay in sync with them:
 *   - MLX names (X25519MLKEM768, …): code points are IETF RFC 10024
 *     (ex draft-ietf-tls-ecdhe-mlkem), implemented by OpenSSL's default provider.
 *     MLKEM1024X448 is IANA's 0x11EF (draft-preussmattsson-tls-mlkem1024-x448).
 *     SecP384r1MLKEM768 is IANA's 0x11F0 (draft-stein-tls-secp384r1-mlkem768).
 *     These groups have no key-file encoders anywhere, hence oid = NULL.
 *   - OQS-legacy names: code points and OIDs are oqsprovider's, defined in its
 *     `oqs-template/generate.yml` (see ALGORITHMS.md). Most hybrid KEMs have
 *     oid = NULL there too (not key-file encodable); only a few carry one.
 * Drift is caught automatically: `hybrid_capability_test` compares every code
 * point the default provider or oqsprovider offers with its live value, and
 * the encode round-trip tests fail on any OID mismatch. `secbits` is the
 * oqsprovider/IETF default; a 0 code point means "no TLS group" (KEM API only,
 * e.g. X-Wing).
 */
#define HYBRID_KEM_LIST(X, X3)                                                \
  /* --- default-provider MLX names (raw concat) --- */                       \
  X(x25519mlkem768,    "X25519MLKEM768",     "X25519", NULL,            0,    \
      "MLKEM768",  0, 0x11ec, 192, "X25519+ML-KEM-768", NULL)\
  X(mlkem1024x448,     "MLKEM1024X448",      "X448",   NULL,            0,    \
      "MLKEM1024", 0, 0x11ef, 256, "ML-KEM-1024+X448", NULL)\
  X(secp256r1mlkem768, "SecP256r1MLKEM768",  "EC",     "P-256",         0,    \
      "MLKEM768",  1, 0x11eb, 192, "P-256+ML-KEM-768", NULL)\
  X(secp384r1mlkem1024,"SecP384r1MLKEM1024", "EC",     "P-384",         0,    \
      "MLKEM1024", 1, 0x11ed, 256, "P-384+ML-KEM-1024", "1.3.6.1.4.1.42235.6")\
  /* curveSM2+ML-KEM-768 (RFC 8998 SM2 curve), a default-provider MLX group    \
   * added in OpenSSL 4.0 (code point 0x11ee/4590). The classical half is the   \
   * dedicated EVP keytype "curveSM2" (NOT the generic "EC" keytype nor the      \
   * "SM2" signature type — both reject EVP_PKEY_derive_init), present only in   \
   * the default provider of OpenSSL 4.0+ and absent under FIPS. The row is      \
   * therefore naturally runtime-gated: the operability probe in hybrid_caps.c   \
   * declines to advertise it (and keygen fails) wherever "curveSM2" is not      \
   * fetchable — exactly like the oqsprovider-only research KEMs below. slot=1    \
   * (classical first) matches OpenSSL's ECDH_VINFO ml_kem_slot. No key-file     \
   * encoder (like MLKEM1024X448), hence oid = NULL. */                         \
  X(curvesm2mlkem768,  "curveSM2MLKEM768",   "curveSM2", "SM2",         0,    \
      "MLKEM768",  1, 0x11ee, 192, "curveSM2+ML-KEM-768", NULL)\
  /* --- oqsprovider OQS-legacy ML-KEM hybrids --- */                         \
  /* mlkem512 P-256/X25519 code points follow                                 \
   * draft-rosomakho-tls-ecdhe-mlkem512-01 (0x11e9/0x11ea); the P-256 row also \
   * takes the draft's SecP256r1MLKEM512 name. No OID: oqsprovider assigns     \
   * none. */                                                                  \
  X(x25519_mlkem512,   "x25519_mlkem512",    "X25519", NULL,            0,    \
      "MLKEM512",  0, 0x11ea, 128, "X25519+ML-KEM-512", NULL)\
  X(secp256r1mlkem512, "SecP256r1MLKEM512",  "EC",     "P-256",         0,    \
      "MLKEM512",  1, 0x11e9, 128, "P-256+ML-KEM-512", NULL)\
  X(bp256_mlkem512,    "bp256_mlkem512",     "EC",   "brainpoolP256r1", 0,    \
      "MLKEM512",  0, 0xfe20, 128, "brainpoolP256r1+ML-KEM-512", NULL)\
  /* SecP384r1MLKEM768: draft-stein-tls-secp384r1-mlkem768-00, registered by \
   * IANA. The next row is the same KEM, byte for byte, under oqsprovider's  \
   * name and private code point, for peers that know only those. */         \
  X(secp384r1mlkem768, "SecP384r1MLKEM768",  "EC",     "P-384",         0,    \
      "MLKEM768",  1, 0x11f0, 192, "P-384+ML-KEM-768", NULL)\
  X(p384_mlkem768,     "p384_mlkem768",      "EC",     "P-384",         0,    \
      "MLKEM768",  1, 0xfe3b, 192, "P-384+ML-KEM-768", NULL)\
  X(x448_mlkem768,     "x448_mlkem768",      "X448",   NULL,            0,    \
      "MLKEM768",  0, 0xfe3c, 192, "X448+ML-KEM-768", NULL)\
  X(bp384_mlkem768,    "bp384_mlkem768",     "EC",   "brainpoolP384r1", 0,    \
      "MLKEM768",  0, 0xfe21, 192, "brainpoolP384r1+ML-KEM-768", NULL)\
  X(p521_mlkem1024,    "p521_mlkem1024",     "EC",     "P-521",         0,    \
      "MLKEM1024", 1, 0xfe3d, 256, "P-521+ML-KEM-1024", NULL)\
  X(bp512_mlkem1024,   "bp512_mlkem1024",    "EC",   "brainpoolP512r1", 0,    \
      "MLKEM1024", 0, 0xfe22, 256, "brainpoolP512r1+ML-KEM-1024", NULL)\
  /* --- oqsprovider FrodoKEM hybrids (PQ base from oqsprovider only) --- */   \
  X(p256_frodo640aes,  "p256_frodo640aes",   "EC",     "P-256",         0,    \
      "frodo640aes", 1, 0xfe24, 128, "P-256+FrodoKEM-640-AES", NULL)\
  X(x25519_frodo640aes,"x25519_frodo640aes", "X25519", NULL,            0,    \
      "frodo640aes", 1, 0xfe25, 128, "X25519+FrodoKEM-640-AES", NULL)\
  X(p256_frodo640shake,"p256_frodo640shake", "EC",     "P-256",         0,    \
      "frodo640shake", 1, 0xfe27, 128, "P-256+FrodoKEM-640-SHAKE", NULL)\
  X(x25519_frodo640shake,"x25519_frodo640shake","X25519",NULL,          0,    \
      "frodo640shake", 1, 0xfe28, 128, "X25519+FrodoKEM-640-SHAKE", NULL)\
  X(p384_frodo976aes,  "p384_frodo976aes",   "EC",     "P-384",         0,    \
      "frodo976aes", 1, 0xfe2a, 192, "P-384+FrodoKEM-976-AES", NULL)\
  X(x448_frodo976aes,  "x448_frodo976aes",   "X448",   NULL,            0,    \
      "frodo976aes", 1, 0xfe2b, 192, "X448+FrodoKEM-976-AES", NULL)\
  X(p384_frodo976shake,"p384_frodo976shake", "EC",     "P-384",         0,    \
      "frodo976shake", 1, 0xfe2d, 192, "P-384+FrodoKEM-976-SHAKE", NULL)\
  X(x448_frodo976shake,"x448_frodo976shake", "X448",   NULL,            0,    \
      "frodo976shake", 1, 0xfe2e, 192, "X448+FrodoKEM-976-SHAKE", NULL)\
  X(p521_frodo1344aes, "p521_frodo1344aes",  "EC",     "P-521",         0,    \
      "frodo1344aes", 1, 0xfe30, 256, "P-521+FrodoKEM-1344-AES", NULL)\
  X(p521_frodo1344shake,"p521_frodo1344shake","EC",    "P-521",         0,    \
      "frodo1344shake", 1, 0xfe32, 256, "P-521+FrodoKEM-1344-SHAKE", NULL)\
  /* --- oqsprovider eFrodoKEM (ephemeral) hybrids (PQ base from oqsprovider only) --- */ \
  X(p256_efrodo640aes, "p256_efrodo640aes",   "EC",     "P-256",         0,    \
      "efrodo640aes", 1, 0xfe01, 128, "P-256+eFrodoKEM-640-AES", NULL)\
  X(x25519_efrodo640aes,"x25519_efrodo640aes","X25519", NULL,            0,    \
      "efrodo640aes", 1, 0xfe02, 128, "X25519+eFrodoKEM-640-AES", NULL)\
  X(p256_efrodo640shake,"p256_efrodo640shake","EC",     "P-256",         0,    \
      "efrodo640shake", 1, 0xfe04, 128, "P-256+eFrodoKEM-640-SHAKE", NULL)\
  X(x25519_efrodo640shake,"x25519_efrodo640shake","X25519",NULL,         0,    \
      "efrodo640shake", 1, 0xfe05, 128, "X25519+eFrodoKEM-640-SHAKE", NULL)\
  X(p384_efrodo976aes, "p384_efrodo976aes",   "EC",     "P-384",         0,    \
      "efrodo976aes", 1, 0xfe07, 192, "P-384+eFrodoKEM-976-AES", NULL)\
  X(x448_efrodo976aes, "x448_efrodo976aes",   "X448",   NULL,            0,    \
      "efrodo976aes", 1, 0xfe08, 192, "X448+eFrodoKEM-976-AES", NULL)\
  X(p384_efrodo976shake,"p384_efrodo976shake","EC",     "P-384",         0,    \
      "efrodo976shake", 1, 0xfe0a, 192, "P-384+eFrodoKEM-976-SHAKE", NULL)\
  X(x448_efrodo976shake,"x448_efrodo976shake","X448",   NULL,            0,    \
      "efrodo976shake", 1, 0xfe0b, 192, "X448+eFrodoKEM-976-SHAKE", NULL)\
  X(p521_efrodo1344aes,"p521_efrodo1344aes",  "EC",     "P-521",         0,    \
      "efrodo1344aes", 1, 0xfe0d, 256, "P-521+eFrodoKEM-1344-AES", NULL)\
  X(p521_efrodo1344shake,"p521_efrodo1344shake","EC",   "P-521",         0,    \
      "efrodo1344shake", 1, 0xfe0f, 256, "P-521+eFrodoKEM-1344-SHAKE", NULL)\
  /* --- oqsprovider BIKE hybrids --- */                                      \
  X(p256_bikel1,       "p256_bikel1",        "EC",     "P-256",         0,    \
      "bikel1", 1, 0xfe11, 128, "P-256+BIKE-L1", NULL)\
  X(x25519_bikel1,     "x25519_bikel1",      "X25519", NULL,            0,    \
      "bikel1", 1, 0xfe12, 128, "X25519+BIKE-L1", NULL)\
  X(p384_bikel3,       "p384_bikel3",        "EC",     "P-384",         0,    \
      "bikel3", 1, 0xfe14, 192, "P-384+BIKE-L3", NULL)\
  X(x448_bikel3,       "x448_bikel3",        "X448",   NULL,            0,    \
      "bikel3", 1, 0xfe15, 192, "X448+BIKE-L3", NULL)\
  X(p521_bikel5,       "p521_bikel5",        "EC",     "P-521",         0,    \
      "bikel5", 1, 0xfe17, 256, "P-521+BIKE-L5", NULL)\
  /* --- oqsprovider HQC hybrids --- */                                       \
  X(p256_hqc1,         "p256_hqc1",          "EC",     "P-256",         0,    \
      "hqc1", 1, 0xfe3f, 128, "P-256+HQC-1", NULL)\
  X(x25519_hqc1,       "x25519_hqc1",        "X25519", NULL,            0,    \
      "hqc1", 1, 0xfe40, 128, "X25519+HQC-1", NULL)\
  X(p384_hqc3,         "p384_hqc3",          "EC",     "P-384",         0,    \
      "hqc3", 1, 0xfe42, 192, "P-384+HQC-3", NULL)\
  X(x448_hqc3,         "x448_hqc3",          "X448",   NULL,            0,    \
      "hqc3", 1, 0xfe43, 192, "X448+HQC-3", NULL)\
  X(p521_hqc5,         "p521_hqc5",          "EC",     "P-521",         0,    \
      "hqc5", 1, 0xfe45, 256, "P-521+HQC-5", NULL)\
  /* --- CFRG X-Wing: X25519 + ML-KEM-768, SHA3-256 strongly-binding combiner --- */ \
  /* draft-connolly-cfrg-xwing-kem-11. NOT the X25519MLKEM768 TLS group          \
   * (0x11ec): same two primitives, but X-Wing folds the ML-KEM public key and   \
   * ciphertext into the KDF, so it is a distinct KEM. It carries its own OID     \
   * 1.3.6.1.4.1.62253.25722 and deliberately has NO TLS group code point here   \
   * (a general-purpose KEM, exposed via the KEM API only).                     \
   * It is the CFRG framework instance MLKEM768-X25519 (hybrid_kem_cfrg[] below \
   * gives its label and seed form); the row itself is shaped like any MLX one.  \
   * Its key files are the draft's own (§5.8: raw public key, the 32-byte seed as \
   * the private key, no parameters), not the hybrid blob, so its encoders and    \
   * decoders are always registered (hybrid_prov.c), HYBRID_KEM_ENCODERS or not.  */ \
  X(xwing,             HYBRID_XWING_NAME,    "X25519", NULL,            0,    \
      "MLKEM768",  0, 0x0000, 192, HYBRID_XWING_DESC, HYBRID_XWING_OID)\
  /* --- Experimental X-Wing-style KEMs (NOT the X-Wing draft): the same C2PRI \
   * combiner over other component pairs (hybrid_kem_cfrg[]). The two ML-KEM-1024 \
   * rows are CFRG framework instances no draft defines: an unregistered label  \
   * each and a seed form (3.5+), no vectors. Operation-only: private names, NO  \
   * TLS code point and NO OID (not standardized; must not be mistaken for X-Wing \
   * or shadow any standard identifier). The instances are named as CFRG names   \
   * them, PQ first, with the suffix "cfrgxwing": framework instances of our own, \
   * not X-Wing. */                                                             \
  X(mlkem1024_x25519_cfrgxwing, "mlkem1024_x25519_cfrgxwing", "X25519", NULL, 0, \
      "MLKEM1024",    0, 0x0000, 256, "CFRG CG ML-KEM-1024+X25519 (experimental)", NULL)\
  X(mlkem1024_x448_cfrgxwing,   "mlkem1024_x448_cfrgxwing",   "X448",   NULL, 0, \
      "MLKEM1024",    0, 0x0000, 256, "CFRG CG ML-KEM-1024+X448 (experimental)", NULL)\
  /* --- CFRG concrete hybrid KEMs (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.1, \
   * §4.3): the registered CG instances besides X-Wing, under the draft's names  \
   * and labels, seed-keyed (3.5+), tested against the draft's vectors. No OID   \
   * and no TLS code point: the drafts assign neither, so they are KEM-API only. */ \
  X(cfrg_mlkem768_p256,  "MLKEM768-P256",  "EC", "P-256", 0,                    \
      "MLKEM768",     0, 0x0000, 192, "CFRG MLKEM768-P256 (concrete-hybrid-kems)", NULL)\
  X(cfrg_mlkem1024_p384, "MLKEM1024-P384", "EC", "P-384", 0,                    \
      "MLKEM1024",    0, 0x0000, 256, "CFRG MLKEM1024-P384 (concrete-hybrid-kems)", NULL)\
  /* First PQ/PQ row (RFC 9794 terminology): BOTH slots are native KEMs           \
   * (alg1_is_kem = 1), so this is the forcing case for the component-agnostic     \
   * alg1-is-KEM path in hybrid_kem.c — every other row has a key-exchange alg1,   \
   * leaving that branch otherwise unexercised. ML-KEM-768 is alg1 (its ct + pk    \
   * are folded into the SHA3-256 combiner); HQC-3 is alg2, the anchor whose       \
   * IND-CCA shared secret binds its own ciphertext (so the combiner need not fold \
   * it). No PQ/PQ KEM is standardized anywhere — Chempat and                      \
   * draft-irtf-cfrg-hybrid-kems are both PQ/T by construction — so this is        \
   * operation-only §3.4 experimentation: NO TLS code point, NO OID, no interop    \
   * peer and no KAT (unlike the real X-Wing row above). HQC needs oqsprovider;    \
   * ML-KEM-768 resolves from default (3.5+) or oqsprovider.                       \
   * PARKED (#211): no seed form, so no binding guarantee (MAL-BIND-K-PK/K-CT):    \
   * the combiner leaves out HQC's ciphertext and public key and relies on its     \
   * C2PRI, which holds for honestly generated keys only. Revisit once a component \
   * provider generates HQC keys from a seed. Named HQC first, as its PQ          \
   * component in the combiner's sense, with the suffix "expxwing": experimental,  \
   * X-Wing's combiner (not the concatenation row mlkem768_hqc3). */                \
  X(hqc3_mlkem768_expxwing,     "hqc3_mlkem768_expxwing",     "MLKEM768", NULL, 1, \
      "hqc3",         1, 0x0000, 192, "X-Wing-style ML-KEM-768+HQC-3 (PQ/PQ)", NULL)\
  /* --- Experimental key-file-encodable hybrid KEM (issue #108 follow-up) ---    \
   * A plain CONCATENATION hybrid (NOT a LAMPS composite, NOT X-Wing) that, unlike \
   * every other hybrid-KEM row, carries a PRIVATE-arc X.509 key OID. That single  \
   * difference makes it key-file-encodable (SPKI/PKCS8, under HYBRID_KEM_ENCODERS) \
   * and therefore usable as a CMS EnvelopedData / KEMRecipientInfo (RFC 9629)     \
   * recipient — the first hybrid-family KEM that can be (the MLX/X-Wing rows have \
   * oid = NULL, TLS-only). PQ half is FrodoKEM-640-AES from oqsprovider, proving  \
   * the hybrid path is generic over the PQ provider (not just ML-KEM); classical  \
   * half P-256. Research only: private-use OID in the same 1.3.9999.99 arc as the \
   * composite experimental tier (disjoint from it), NO TLS code point (never      \
   * advertised, cannot be mistaken for a standard), combiner left implicit CONCAT.\
   * Keygen needs oqsprovider for the PQ half and self-skips without it; the OID-  \
   * keyed encoders only materialize when the build enables HYBRID_KEM_ENCODERS.   \
   * No oqsprovider counterpart owns this private OID, so the cross-provider        \
   * encode round-trip test skips it (provider_has(...oqsprovider) is false). */   \
  X(exphyb_p256_frodo640aes, "exphyb_p256_frodo640aes", "EC", "P-256",       0,   \
      "frodo640aes", 1, 0x0000, 128, "Experimental P-256+FrodoKEM-640-AES (CMS)", \
      "1.3.9999.99.70")\
  /* --- draft-preussmattsson-tls-hqckem HQC-KEM TLS groups ---                     \
   * The draft defines nine groups; this provider serves six as hybrids: four       \
   * 2-component — two PQ/T (HQC + ECDHE) and two PQ/PQ (HQC + ML-KEM) — and the     \
   * two 3-component PQ/PQ/T (HQC + ML-KEM + ECDHE, the X3 rows below, issue #131).  \
   * The combiner is RFC 9954 fixed-length concatenation in NAME order, i.e. HQC    \
   * first — exactly our default concatenation. For the 2-component rows             \
   * HQC-first wire order is expressed by slot = 0: HQC is the alg2 KEM and leads    \
   * the wire[] order (see hybrid_kem.c); the 3-component rows give wire[] = {2,1,0} \
   * explicitly (HQC, then ML-KEM, then ECDHE). The HQC half resolves from           \
   * oqsprovider; the ML-KEM half from default (3.5+) or oqsprovider. secbits =      \
   * min of the component NIST categories (HQC-192 + its level-3 partner -> 192;     \
   * HQC-256 + its level-5 partner -> 256). PQ/T rows: alg1 = ECDHE key-exchange,    \
   * alg2 = HQC KEM. PQ/PQ rows: both slots native KEMs (alg1_is_kem = 1, the        \
   * hqc3_mlkem768_expxwing both-KEM path) under plain concat; the 3-component     \
   * rows mix one key-exchange (ECDHE) with two native KEMs (ML-KEM + HQC). The draft's own \
   * code points are still TBD (TBD1-9, un-assigned by IANA) and the draft is an     \
   * individual submission, so IANA has registered nothing. To exercise these groups \
   * in real TLS 1.3 handshakes we assign PRIVATE-USE code points in the TLS Supported \
   * Groups registry's 0xFE00-0xFEFF range (RFC 8446 §11; the same private-use arc    \
   * oqsprovider draws its 0xfe.. points from), at the TOP of that range           \
   * (0xfefa..0xfeff): oqsprovider assigns its points from the bottom up, so the two  \
   * can meet only once the range is full; hybrid_capability_test fails if a peer    \
   * advertises one of them under another name. These are provisional and           \
   * local-only: they do NOT interop with any other implementation's reading of the    \
   * draft and MUST be replaced with the IANA-assigned values once the draft advances. \
   * oid = NULL (HQC does not serialize to a key file standalone anyway; standalone     \
   * HQC is oqsprovider's). */                                                          \
  X(x25519_hqc3,       "HQCKEM192X25519",    "X25519", NULL,            0,    \
      "hqc3",      0, 0xfefa, 192, "HQC-192+X25519 (PQ/T, draft-preussmattsson)", NULL)\
  X(x448_hqc5,         "HQCKEM256X448",      "X448",   NULL,            0,    \
      "hqc5",      0, 0xfefb, 256, "HQC-256+X448 (PQ/T, draft-preussmattsson)", NULL)\
  X(mlkem768_hqc3,     "HQCKEM192MLKEM768",  "MLKEM768", NULL,          1,    \
      "hqc3",      0, 0xfefc, 192, "HQC-192+ML-KEM-768 (PQ/PQ, draft-preussmattsson)", NULL)\
  X(mlkem1024_hqc5,    "HQCKEM256MLKEM1024", "MLKEM1024", NULL,         1,    \
      "hqc5",      0, 0xfefd, 256, "HQC-256+ML-KEM-1024 (PQ/PQ, draft-preussmattsson)", NULL)\
  /* 3-component PQ/PQ/T (issue #131): logical order classical, ML-KEM, HQC; wire   \
   * {2,1,0} lays them out in draft NAME order HQC || ML-KEM || ECDHE. */            \
  X3(mlkem768_hqc3_x25519,  "HQCKEM192MLKEM768X25519",                        \
      "X25519", NULL, 0,  "MLKEM768",  NULL, 1,  "hqc3", NULL, 1,             \
      2, 1, 0, 0xfefe, 192,                                                   \
      "HQC-192+ML-KEM-768+X25519 (PQ/PQ/T, draft-preussmattsson)", NULL)      \
  X3(mlkem1024_hqc5_x448,   "HQCKEM256MLKEM1024X448",                         \
      "X448",   NULL, 0,  "MLKEM1024", NULL, 1,  "hqc5", NULL, 1,             \
      2, 1, 0, 0xfeff, 256,                                                   \
      "HQC-256+ML-KEM-1024+X448 (PQ/PQ/T, draft-preussmattsson)", NULL)

/* Generate the info table from the master list. Components are stored in
 * logical order (alg1 then alg2, the PQ half always a native KEM); `slot`
 * becomes the wire[] permutation: slot 0 puts the PQ component (logical 1)
 * first on the wire -> {1,0}, otherwise {0,1}. */
#define HYBRID_KEM_ROW(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid)       \
    { nm, 2, { { a1, grp, a1k }, { a2, NULL, 1 } },                          \
      { (slot) ? 0u : 1u, (slot) ? 1u : 0u }, cp, sb, oid },
/* 3-component twin: logical components c0..c2, explicit wire[] (w0..w2). */
#define HYBRID_KEM_ROW_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,          \
                         w0, w1, w2, cp, sb, ds, oid)                         \
    { nm, 3, { { a1, g1, k1 }, { a2, g2, k2 }, { a3, g3, k3 } },             \
      { w0, w1, w2 }, cp, sb, oid },
static const HYBRID_KEM_INFO hybrid_kem_table[] = {
    HYBRID_KEM_LIST(HYBRID_KEM_ROW, HYBRID_KEM_ROW_3)
};
#undef HYBRID_KEM_ROW
#undef HYBRID_KEM_ROW_3

/* Per-algorithm table index, in list order (used to bind keymgmt thunks). The
 * generator reads only `cf`, so the same variadic macro serves X and X3 rows. */
#define HYBRID_KEM_IDX_ROW(cf, ...) HYBRID_KEM_IDX_##cf,
enum { HYBRID_KEM_LIST(HYBRID_KEM_IDX_ROW, HYBRID_KEM_IDX_ROW)
       HYBRID_KEM_ALG_COUNT_ENUM };
#undef HYBRID_KEM_IDX_ROW

#define HYBRID_KEM_ALG_COUNT \
    (sizeof(hybrid_kem_table) / sizeof(hybrid_kem_table[0]))

/*
 * Constant component sizes, one row per hybrid KEM in HYBRID_KEM_LIST order
 * (index = HYBRID_KEM_IDX_*). MACHINE-GENERATED — do not hand-edit; regenerate
 * with `hybrid_sizes_test emit` and paste. hybrid_sizes_test re-derives these
 * from live component keygens in CI and fails on drift. Each row is one
 * HYBRID_SIZES, i.e. a component array; per component the fields are, in order:
 * { pub, prv, ss, ct, sig } — sig is 0 for every KEM component.
 *
 * Constants are needed because the decoder must know a component size to split
 * an incoming key blob *before* the component keys exist. The composite families
 * keep theirs in composite_sig_sizes[] / composite_kem_sizes[], verified by the
 * same test.
 */
static const HYBRID_SIZES hybrid_kem_sizes[HYBRID_KEM_ALG_COUNT] = {
    { { {32,32,32,32,0}, {1184,2400,32,1088,0} } },         /* X25519MLKEM768 */
    { { {56,56,56,56,0}, {1568,3168,32,1568,0} } },         /* MLKEM1024X448 */
    { { {65,32,32,65,0}, {1184,2400,32,1088,0} } },         /* SecP256r1MLKEM768 */
    { { {97,48,48,97,0}, {1568,3168,32,1568,0} } },         /* SecP384r1MLKEM1024 */
    { { {65,32,32,65,0}, {1184,2400,32,1088,0} } },         /* curveSM2MLKEM768 */
    { { {32,32,32,32,0}, {800,1632,32,768,0} } },           /* x25519_mlkem512 */
    { { {65,32,32,65,0}, {800,1632,32,768,0} } },           /* SecP256r1MLKEM512 */
    { { {65,32,32,65,0}, {800,1632,32,768,0} } },           /* bp256_mlkem512 */
    { { {97,48,48,97,0}, {1184,2400,32,1088,0} } },         /* SecP384r1MLKEM768 */
    { { {97,48,48,97,0}, {1184,2400,32,1088,0} } },         /* p384_mlkem768 */
    { { {56,56,56,56,0}, {1184,2400,32,1088,0} } },         /* x448_mlkem768 */
    { { {97,48,48,97,0}, {1184,2400,32,1088,0} } },         /* bp384_mlkem768 */
    { { {133,66,66,133,0}, {1568,3168,32,1568,0} } },       /* p521_mlkem1024 */
    { { {129,64,64,129,0}, {1568,3168,32,1568,0} } },       /* bp512_mlkem1024 */
    { { {65,32,32,65,0}, {9616,19888,16,9752,0} } },        /* p256_frodo640aes */
    { { {32,32,32,32,0}, {9616,19888,16,9752,0} } },        /* x25519_frodo640aes */
    { { {65,32,32,65,0}, {9616,19888,16,9752,0} } },        /* p256_frodo640shake */
    { { {32,32,32,32,0}, {9616,19888,16,9752,0} } },        /* x25519_frodo640shake */
    { { {97,48,48,97,0}, {15632,31296,24,15792,0} } },      /* p384_frodo976aes */
    { { {56,56,56,56,0}, {15632,31296,24,15792,0} } },      /* x448_frodo976aes */
    { { {97,48,48,97,0}, {15632,31296,24,15792,0} } },      /* p384_frodo976shake */
    { { {56,56,56,56,0}, {15632,31296,24,15792,0} } },      /* x448_frodo976shake */
    { { {133,66,66,133,0}, {21520,43088,32,21696,0} } },    /* p521_frodo1344aes */
    { { {133,66,66,133,0}, {21520,43088,32,21696,0} } },    /* p521_frodo1344shake */
    { { {65,32,32,65,0}, {9616,19888,16,9720,0} } },        /* p256_efrodo640aes */
    { { {32,32,32,32,0}, {9616,19888,16,9720,0} } },        /* x25519_efrodo640aes */
    { { {65,32,32,65,0}, {9616,19888,16,9720,0} } },        /* p256_efrodo640shake */
    { { {32,32,32,32,0}, {9616,19888,16,9720,0} } },        /* x25519_efrodo640shake */
    { { {97,48,48,97,0}, {15632,31296,24,15744,0} } },      /* p384_efrodo976aes */
    { { {56,56,56,56,0}, {15632,31296,24,15744,0} } },      /* x448_efrodo976aes */
    { { {97,48,48,97,0}, {15632,31296,24,15744,0} } },      /* p384_efrodo976shake */
    { { {56,56,56,56,0}, {15632,31296,24,15744,0} } },      /* x448_efrodo976shake */
    { { {133,66,66,133,0}, {21520,43088,32,21632,0} } },    /* p521_efrodo1344aes */
    { { {133,66,66,133,0}, {21520,43088,32,21632,0} } },    /* p521_efrodo1344shake */
    { { {65,32,32,65,0}, {1541,5223,32,1573,0} } },         /* p256_bikel1 */
    { { {32,32,32,32,0}, {1541,5223,32,1573,0} } },         /* x25519_bikel1 */
    { { {97,48,48,97,0}, {3083,10105,32,3115,0} } },        /* p384_bikel3 */
    { { {56,56,56,56,0}, {3083,10105,32,3115,0} } },        /* x448_bikel3 */
    { { {133,66,66,133,0}, {5122,16494,32,5154,0} } },      /* p521_bikel5 */
    { { {65,32,32,65,0}, {2241,32,32,4433,0} } },           /* p256_hqc1 */
    { { {32,32,32,32,0}, {2241,32,32,4433,0} } },           /* x25519_hqc1 */
    { { {97,48,48,97,0}, {4514,32,32,8978,0} } },           /* p384_hqc3 */
    { { {56,56,56,56,0}, {4514,32,32,8978,0} } },           /* x448_hqc3 */
    { { {133,66,66,133,0}, {7237,32,32,14421,0} } },        /* p521_hqc5 */
    { { {32,32,32,32,0}, {1184,2400,32,1088,0} } },         /* X-Wing (same components
                                                             * as X25519MLKEM768; the
                                                             * combiner, not these sizes,
                                                             * is what differs) */
    /* Experimental X-Wing-style rows — component sizes only; the 32-byte combined
     * secret is produced by the combiner, not recorded here (see HYBRID_SIZES). */
    { { {32,32,32,32,0}, {1568,3168,32,1568,0} } },         /* mlkem1024_x25519_cfrgxwing */
    { { {56,56,56,56,0}, {1568,3168,32,1568,0} } },         /* mlkem1024_x448_cfrgxwing */
    { { {65,32,32,65,0}, {1184,2400,32,1088,0} } },         /* MLKEM768-P256 */
    { { {97,48,48,97,0}, {1568,3168,32,1568,0} } },         /* MLKEM1024-P384 */
    /* PQ/PQ: alg1 = ML-KEM-768 (pub/prv/ss/ct), alg2 = HQC-3 (pub/prv/ss/ct). */
    { { {1184,2400,32,1088,0}, {4514,32,32,8978,0} } },     /* hqc3_mlkem768_expxwing */
    { { {65,32,32,65,0}, {9616,19888,16,9752,0} } },        /* exphyb_p256_frodo640aes
                                                             * (= p256_frodo640aes:
                                                             * same P-256 + FrodoKEM-640-
                                                             * AES components) */
    /* draft-preussmattsson-tls-hqckem: alg1 then alg2 (HQC) — the HQC-first wire
     * order is the slot, not this table. Sizes reuse the ML-KEM/HQC/X25519/X448
     * component figures already proven above (e.g. the ML-KEM-768+HQC-3 row equals
     * hqc3_mlkem768_expxwing). Regenerate with `hybrid_sizes_test emit` after build. */
    { { {32,32,32,32,0}, {4514,32,32,8978,0} } },           /* HQCKEM192X25519  (X25519 + HQC-3) */
    { { {56,56,56,56,0}, {7237,32,32,14421,0} } },          /* HQCKEM256X448    (X448 + HQC-5) */
    { { {1184,2400,32,1088,0}, {4514,32,32,8978,0} } },     /* HQCKEM192MLKEM768  (ML-KEM-768 + HQC-3) */
    { { {1568,3168,32,1568,0}, {7237,32,32,14421,0} } },    /* HQCKEM256MLKEM1024 (ML-KEM-1024 + HQC-5) */
    /* 3-component PQ/PQ/T: logical order classical, ML-KEM, HQC (wire = {2,1,0}).
     * Component figures reuse the X25519/X448 + ML-KEM + HQC numbers above. */
    { { {32,32,32,32,0}, {1184,2400,32,1088,0}, {4514,32,32,8978,0} } },     /* HQCKEM192MLKEM768X25519 */
    { { {56,56,56,56,0}, {1568,3168,32,1568,0}, {7237,32,32,14421,0} } },    /* HQCKEM256MLKEM1024X448 */
};

/*
 * Shared-secret combiner and seed form, one entry per HYBRID_KEM_LIST row
 * (indexed by HYBRID_KEM_IDX_*). A row left out (label NULL) concatenates the
 * component secrets (RFC 10024 / oqsprovider wire format), as every MLX and
 * OQS-legacy hybrid does. A row given a label uses the C2PRI combiner of
 * draft-irtf-cfrg-hybrid-kems-12 §5.1.3,
 *   ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
 * (hybrid_cfrg_combine() in hybrid_kem.c), and with a nonzero t_nseed it is a
 * CG framework instance (§5.5): its private key is the 32-byte seed, which
 * SHAKE-256 expands into the ML-KEM seed d || z and the group's RandomScalar
 * input (seed_expand() in hybrid_keymgmt.c). Every instance has ML-KEM as its
 * PQ component (alg2) and X25519 or X448 as its group (alg1), whose
 * RandomScalar is the identity. The value is pointed to by each key
 * (HYBRID_KEY.cfrg).
 *
 * Labels: X-Wing's is its own (concrete §4.2). The Hybrid KEM Labels registry
 * (hybrid-kems §7) has no private-use range, so labels this provider chose are
 * prefixed "hybrid-provider/" to stay clear of any label it registers later.
 */
#define HYBRID_CFRG_LABEL(s) s, sizeof(s) - 1
#define HYBRID_XWING_LABEL   HYBRID_CFRG_LABEL("\\.//^\\")

static const HYBRID_CFRG hybrid_kem_cfrg[HYBRID_KEM_ALG_COUNT] = {
    [HYBRID_KEM_IDX_xwing] = { HYBRID_XWING_LABEL, HYBRID_X25519_NSEED },
    [HYBRID_KEM_IDX_mlkem1024_x25519_cfrgxwing] = {
        HYBRID_CFRG_LABEL("hybrid-provider/MLKEM1024-X25519"), HYBRID_X25519_NSEED },
    [HYBRID_KEM_IDX_mlkem1024_x448_cfrgxwing] = {
        HYBRID_CFRG_LABEL("hybrid-provider/MLKEM1024-X448"), HYBRID_X448_NSEED },
    [HYBRID_KEM_IDX_cfrg_mlkem768_p256] = {
        HYBRID_CFRG_LABEL("MLKEM768-P256"), HYBRID_P256_NSEED },
    [HYBRID_KEM_IDX_cfrg_mlkem1024_p384] = {
        HYBRID_CFRG_LABEL("MLKEM1024-P384"), HYBRID_P384_NSEED },
    /* Not a framework instance (no seed form), and X-Wing's label (#211): the
     * PQ/PQ row is parked until HQC keys come from a seed. */
    [HYBRID_KEM_IDX_hqc3_mlkem768_expxwing] = { HYBRID_XWING_LABEL, 0 },
};

/* 1 iff KEM row i uses the C2PRI combiner; 1 iff its private key is a seed. */
#define HYBRID_KEM_ROW_C2PRI(i)  (hybrid_kem_cfrg[(i)].label != NULL)
#define HYBRID_KEM_ROW_SEEDED(i) (hybrid_kem_cfrg[(i)].t_nseed != 0)

/* 1 iff KEM row i can be served by this build: a seeded row needs OpenSSL's
 * seed API, else it is withdrawn at init. The provider and the inventory tests
 * both ask this. */
#define HYBRID_KEM_ROW_SERVABLE(i) \
    (OPENSSL_SEED_API_AVAILABLE || !HYBRID_KEM_ROW_SEEDED(i))

/*
 * The one piece of interop classification NOT derivable from the master row
 * itself: which hybrids the OpenSSL DEFAULT provider ships as built-ins (the
 * standardized MLX groups). Everything else the interop tests need is derived
 * from data already in the table — the combiner (concat vs the C2PRI rows of
 * hybrid_kem_cfrg[]) and the PQ component name (hybrid_kem_table[i].
 * alg2_name: "MLKEM*" vs Frodo/BIKE/HQC) — so NO per-row provenance table is
 * needed (issue #78). Adding an ordinary new hybrid is therefore one
 * HYBRID_KEM_LIST row (plus its hybrid_kem_sizes[] row), nothing here.
 *
 * This set is a pure function of OPENSSL_VERSION_NUMBER: OpenSSL never adds
 * features to a released branch, so each version's built-in MLX family is
 * fixed and known at compile time — no runtime probe, no generated file.
 * Native MLX landed in 3.5; 4.0 grew the family by one group,
 * curveSM2MLKEM768, and 4.2 by SecP256r1MLKEM512 (both served via their own
 * HYBRID_KEM_LIST rows above). Edit this list ONLY when adding support for a
 * newer OpenSSL release that grew the family. This list records what the
 * DEFAULT provider ships (so the interop tests know which hybrids can keygen
 * from the default alone); hybrid_coverage_test independently scans the
 * default provider's live advertisement and fails if it grows a group we have
 * not mirrored. NULL-terminated so the array is never zero-length on a pre-3.5
 * build.
 */
static const char *const hybrid_default_builtin_kems[] = {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM1024X448", "SecP384r1MLKEM1024",
#endif
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
    "curveSM2MLKEM768",
#endif
#if OPENSSL_VERSION_NUMBER >= 0x40200000L
    "SecP256r1MLKEM512",      /* openssl 108ced2e23, master after 4.1 */
#endif
    NULL
};

/* True if `name` is a hybrid KEM the default provider ships built-in (list
 * above). static inline so unused translation units cost nothing / no warning. */
static inline int hybrid_kem_is_default_builtin(const char *name)
{
    size_t i;

    for (i = 0; hybrid_default_builtin_kems[i] != NULL; i++)
        if (strcmp(name, hybrid_default_builtin_kems[i]) == 0)
            return 1;
    return 0;
}

/*
 * Master hybrid-SIG list — single source of truth, mirroring HYBRID_KEM_LIST.
 * Most rows are oqsprovider's hybrid signatures (ECDSA/RSA classical + PQ),
 * matching its names, OIDs and wire format; the trailing rows are PQ/PQ (and
 * EC-in-slot-2) pairs that no standard defines and no other provider serves
 * (§3.4), carrying private-use identifiers (§3.4 arc OID + 0xFFE5.. TLS code
 * point) so the slot-symmetric path serves them end-to-end — serialize and
 * negotiate — within this provider only. Component sizes are discovered at
 * runtime.
 *
 * PROVENANCE: the oqsprovider-shared rows take their `oid` and `tls_codepoint`
 * verbatim from oqsprovider's `oqs-template/generate.yml` (see ALGORITHMS.md);
 * drift is caught automatically — a wrong OID breaks the cross-provider
 * SPKI/PKCS8 round-trips in hybrid_encode_test, and a wrong code point is caught
 * by hybrid_capability_test (which compares against oqsprovider's advertised
 * TLS-SIGALG capabilities). The provider-private PQ/PQ rows have no origin peer,
 * so their values are self-asserted: hybrid_capability_test checks only that the
 * code point sits in the private-use range (not that it matches an origin), and
 * their round-trips are self-consistency (this provider encodes → this provider
 * decodes) rather than cross-provider.
 *
 * X(cfield, name, alg1, alg1_group, alg2, alg2_group, nist_level, oid, desc,
 *   tls_codepoint)
 *   alg1/alg2     : "EC" / "RSA", or a PQ alg name (slot-symmetric; either slot)
 *   alg1_group/alg2_group : EC group for that slot; NULL for RSA (3072-bit) or
 *                   a PQ component
 *   nist_level    : digest for a digest-taking component (1:SHA256 2/3:SHA384
 *                   4/5:SHA512); inert for a PQ/PQ pair (no such component)
 *   tls_codepoint : TLS SignatureScheme code point (advertised via hybrid_caps.c)
 */
#define HYBRID_SIG_LIST(X)                                                    \
  /* --- ML-DSA hybrids --- */                                                \
  X(p256_mldsa44,   "p256_mldsa44",   "EC",  "P-256", "MLDSA44", NULL, 2,     \
      "1.3.9999.7.5", "P-256+ML-DSA-44", 0xff06)                                      \
  X(rsa3072_mldsa44,"rsa3072_mldsa44","RSA", NULL,    "MLDSA44", NULL, 2,     \
      "1.3.9999.7.6", "RSA3072+ML-DSA-44", 0xff07)                                    \
  X(p384_mldsa65,   "p384_mldsa65",   "EC",  "P-384", "MLDSA65", NULL, 3,     \
      "1.3.9999.7.7", "P-384+ML-DSA-65", 0xff08)                                      \
  X(p521_mldsa87,   "p521_mldsa87",   "EC",  "P-521", "MLDSA87", NULL, 5,     \
      "1.3.9999.7.8", "P-521+ML-DSA-87", 0xff09)                                      \
  /* --- Falcon hybrids (PQ base from oqsprovider only) --- */                \
  X(p256_falcon512, "p256_falcon512", "EC",  "P-256", "falcon512", NULL, 1,   \
      "1.3.9999.3.12", "P-256+Falcon-512", 0xfed8)                                    \
  X(rsa3072_falcon512,"rsa3072_falcon512","RSA",NULL, "falcon512", NULL, 1,   \
      "1.3.9999.3.13", "RSA3072+Falcon-512", 0xfed9)                                  \
  X(p521_falcon1024,"p521_falcon1024","EC",  "P-521", "falcon1024", NULL, 5,  \
      "1.3.9999.3.15", "P-521+Falcon-1024", 0xfedb)                                   \
  /* --- Falcon-padded hybrids --- */                                         \
  X(p256_falconpadded512,"p256_falconpadded512","EC","P-256",                 \
      "falconpadded512", NULL, 1, "1.3.9999.3.17", "P-256+Falcon-padded-512", 0xfedd) \
  X(rsa3072_falconpadded512,"rsa3072_falconpadded512","RSA",NULL,             \
      "falconpadded512", NULL, 1, "1.3.9999.3.18", "RSA3072+Falcon-padded-512", 0xfede)\
  X(p521_falconpadded1024,"p521_falconpadded1024","EC","P-521",               \
      "falconpadded1024", NULL, 5, "1.3.9999.3.20", "P-521+Falcon-padded-1024", 0xfee0)\
  /* --- MAYO hybrids --- */                                                  \
  X(p256_mayo1, "p256_mayo1", "EC", "P-256", "mayo1", NULL, 1,                \
      "1.3.9999.8.1.6", "P-256+MAYO-1", 0xff7f)                               \
  X(p256_mayo2, "p256_mayo2", "EC", "P-256", "mayo2", NULL, 1,                \
      "1.3.9999.8.2.6", "P-256+MAYO-2", 0xff80)                               \
  X(p384_mayo3, "p384_mayo3", "EC", "P-384", "mayo3", NULL, 3,                \
      "1.3.9999.8.3.6", "P-384+MAYO-3", 0xff81)                               \
  X(p521_mayo5, "p521_mayo5", "EC", "P-521", "mayo5", NULL, 5,                \
      "1.3.9999.8.5.6", "P-521+MAYO-5", 0xff82)                               \
  /* --- OV (UOV) hybrids; all NIST level 1. oqsprovider makes only the -Ip   \
   * sets TLS sigalgs, so the -Is rows carry no code point (0). --- */      \
  X(p256_ov_is_pkc, "p256_ov_is_pkc", "EC", "P-256", "ov_is_pkc", NULL, 1,    \
      "1.3.9999.9.5.4", "P-256+OV-Is-pkc", 0)                                 \
  X(p256_ov_ip_pkc, "p256_ov_ip_pkc", "EC", "P-256", "ov_ip_pkc", NULL, 1,    \
      "1.3.9999.9.6.4", "P-256+OV-Ip-pkc", 0xfe01)                            \
  X(p256_ov_is_pkc_skc, "p256_ov_is_pkc_skc", "EC", "P-256", "ov_is_pkc_skc", NULL, 1,\
      "1.3.9999.9.9.4", "P-256+OV-Is-pkc-skc", 0)                             \
  X(p256_ov_ip_pkc_skc, "p256_ov_ip_pkc_skc", "EC", "P-256", "ov_ip_pkc_skc", NULL, 1,\
      "1.3.9999.9.10.4", "P-256+OV-Ip-pkc-skc", 0xfe03)                       \
  /* --- SNOVA hybrids (NIST round 3) --- */                                  \
  X(p256_snova1k, "p256_snova1k", "EC", "P-256", "snova1k", NULL, 1,          \
      "1.3.9999.10.1.4", "P-256+SNOVA-I-K", 0xff84)                           \
  X(p256_snova1b, "p256_snova1b", "EC", "P-256", "snova1b", NULL, 1,          \
      "1.3.9999.10.2.4", "P-256+SNOVA-I-B", 0xff86)                           \
  X(p256_snova1s, "p256_snova1s", "EC", "P-256", "snova1s", NULL, 1,          \
      "1.3.9999.10.3.4", "P-256+SNOVA-I-S", 0xff88)                           \
  X(p384_snova3k, "p384_snova3k", "EC", "P-384", "snova3k", NULL, 3,          \
      "1.3.9999.10.4.4", "P-384+SNOVA-III-K", 0xff8a)                         \
  X(p384_snova3b, "p384_snova3b", "EC", "P-384", "snova3b", NULL, 3,          \
      "1.3.9999.10.5.4", "P-384+SNOVA-III-B", 0xff8c)                         \
  X(p384_snova3s, "p384_snova3s", "EC", "P-384", "snova3s", NULL, 3,          \
      "1.3.9999.10.6.4", "P-384+SNOVA-III-S", 0xff8e)                         \
  X(p521_snova5k, "p521_snova5k", "EC", "P-521", "snova5k", NULL, 5,          \
      "1.3.9999.10.7.4", "P-521+SNOVA-V-K", 0xff90)                           \
  X(p521_snova5b, "p521_snova5b", "EC", "P-521", "snova5b", NULL, 5,          \
      "1.3.9999.10.8.4", "P-521+SNOVA-V-B", 0xff92)                           \
  X(p521_snova5s, "p521_snova5s", "EC", "P-521", "snova5s", NULL, 5,          \
      "1.3.9999.10.9.4", "P-521+SNOVA-V-S", 0xff94)                           \
  /* --- MQOM3 hybrids (GF16, fast, ct) --- */                                \
  X(p256_mqom3cat1gf16fastct, "p256_mqom3cat1gf16fastct", "EC", "P-256", "mqom3cat1gf16fastct", NULL, 1,\
      "1.3.9999.11.1.10", "P-256+MQOM3-cat1", 0xff9a)                         \
  X(p384_mqom3cat3gf16fastct, "p384_mqom3cat3gf16fastct", "EC", "P-384", "mqom3cat3gf16fastct", NULL, 3,\
      "1.3.9999.11.3.10", "P-384+MQOM3-cat3", 0xffa6)                         \
  X(p521_mqom3cat5gf16fastct, "p521_mqom3cat5gf16fastct", "EC", "P-521", "mqom3cat5gf16fastct", NULL, 5,\
      "1.3.9999.11.5.10", "P-521+MQOM3-cat5", 0xffb2)                         \
  /* --- FAEST hybrids (fast) --- */                                          \
  X(p256_faest128f, "p256_faest128f", "EC", "P-256", "faest128f", NULL, 1,    \
      "1.3.9999.12.2.4", "P-256+FAEST-128F", 0xfe05)                          \
  X(p384_faest192f, "p384_faest192f", "EC", "P-384", "faest192f", NULL, 3,    \
      "1.3.9999.12.4.4", "P-384+FAEST-192F", 0xfe07)                          \
  X(p521_faest256f, "p521_faest256f", "EC", "P-521", "faest256f", NULL, 5,    \
      "1.3.9999.12.6.4", "P-521+FAEST-256F", 0xfe09)                          \
  /* --- SDitH hybrids (GF2, fast) --- */                                     \
  X(p256_sdith3l1gf2fast, "p256_sdith3l1gf2fast", "EC", "P-256", "sdith3l1gf2fast", NULL, 1,\
      "1.3.9999.13.14.4", "P-256+SDitH3-L1-gf2-fast", 0xfe10)                 \
  X(p384_sdith3l3gf2fast, "p384_sdith3l3gf2fast", "EC", "P-384", "sdith3l3gf2fast", NULL, 3,\
      "1.3.9999.13.16.4", "P-384+SDitH3-L3-gf2-fast", 0xfe12)                 \
  X(p521_sdith3l5gf2fast, "p521_sdith3l5gf2fast", "EC", "P-521", "sdith3l5gf2fast", NULL, 5,\
      "1.3.9999.13.18.4", "P-521+SDitH3-L5-gf2-fast", 0xfe14)                 \
  /* --- SQIsign hybrids --- */                                               \
  X(p256_sqisignp3243, "p256_sqisignp3243", "EC", "P-256", "sqisignp3243", NULL, 1,\
      "1.3.9999.14.1.4", "P-256+SQIsign-p324-3", 0xfe16)                      \
  X(p384_sqisignp50027, "p384_sqisignp50027", "EC", "P-384", "sqisignp50027", NULL, 3,\
      "1.3.9999.14.2.4", "P-384+SQIsign-p500-27", 0xfe18)                     \
  X(p521_sqisignp66417, "p521_sqisignp66417", "EC", "P-521", "sqisignp66417", NULL, 5,\
      "1.3.9999.14.3.4", "P-521+SQIsign-p664-17", 0xfe1a)                     \
  /* --- QR-UOV hybrids (q31, L10, SHAKE) --- */                              \
  X(p256_qruov1q31l10shake, "p256_qruov1q31l10shake", "EC", "P-256", "qruov1q31l10shake", NULL, 1,\
      "1.3.9999.15.3.4", "P-256+QRUOV-1q31L10-shake", 0xfe1c)                 \
  X(p384_qruov3q31l10shake, "p384_qruov3q31l10shake", "EC", "P-384", "qruov3q31l10shake", NULL, 3,\
      "1.3.9999.15.7.4", "P-384+QRUOV-3q31L10-shake", 0xfe1e)                 \
  X(p521_qruov5q31l10shake, "p521_qruov5q31l10shake", "EC", "P-521", "qruov5q31l10shake", NULL, 5,\
      "1.3.9999.15.11.4", "P-521+QRUOV-5q31L10-shake", 0xfe20)                \
  /*                                                                          \
   * --- PQ/PQ concatenation signatures (RFC 9794 terminology; §3.4) ---      \
   * Experimental rows: both components post-quantum, so there is no          \
   * digest-taking (classical) half. No standard defines a PQ/PQ concat       \
   * signature and there is no interop peer, so they carry PRIVATE-USE         \
   * identifiers — an OID in this provider's `1.3.9999.99.*` arc (the same arc \
   * the experimental composites use) and a TLS SignatureScheme in the        \
   * private-use range (0xFFE5.., the sub-block after the composite sigs) —    \
   * which make them serializable (X.509/PKCS8/CMS) and TLS-negotiable WITHIN  \
   * this provider only (no cross-provider interop; issue #126). They exercise \
   * the slot-symmetric sign/verify path (md-less in BOTH slots, a            \
   * variable-length component 1 for the Falcon-first row, and a pair whose    \
   * components do not honour a context string). Issue #114; the generic       \
   * runtime-declared form arrives with #112.                                  \
   *                                                                           \
   * nist_level on these PQ/PQ rows no longer selects a digest (neither half   \
   * is digest-taking); it carries only the advertised TLS security bits, set  \
   * to the MIN of the two components' NIST categories. A PQ/PQ pair guards    \
   * against one scheme being cryptanalytically broken, so the honest floor is \
   * the weaker survivor (§3.4; issue #126) — not max. The placeholders        \
   * already encoded min, so the values are unchanged from the operation-only  \
   * era: 3 (cat3+cat5), 1 (cat2+cat1), 1 (cat1+cat1).                         \
   */                                                                          \
  X(mldsa65_falcon1024, "mldsa65_falcon1024", "MLDSA65", NULL, "falcon1024",   \
      NULL, 3, "1.3.9999.99.80", "ML-DSA-65+Falcon-1024", 0xffe5)              \
  X(mldsa44_mayo1,      "mldsa44_mayo1",      "MLDSA44", NULL, "mayo1",        \
      NULL, 1, "1.3.9999.99.81", "ML-DSA-44+MAYO-1", 0xffe6)                   \
  X(falcon512_mayo1,    "falcon512_mayo1",    "falcon512", NULL, "mayo1",      \
      NULL, 1, "1.3.9999.99.82", "Falcon-512+MAYO-1", 0xffe7)                  \
  /*                                                                          \
   * --- Classical EC in slot 2 (§3.4) ---                                    \
   * PQ component first, a classical EC component (with its curve on          \
   * alg2_group) second — the mirror image of the standardized p384_mldsa65   \
   * ordering. Proves construction is slot-symmetric: alg2_group lets an EC    \
   * key occupy slot 2 (keygen would otherwise reach a curveless keygen and    \
   * fail). No standard defines this PQ-first ordering and there is no interop \
   * peer, so it carries private-use identifiers like the PQ/PQ rows above     \
   * (issue #126). nist_level=3 = ML-DSA-65's category: here it is NOT inert — \
   * it still selects SHA-384 for the digest-taking EC half, and also supplies \
   * the advertised security bits (the surviving PQ half's level; the classical \
   * half is the one quantum is expected to break). Issue #125.               \
   */                                                                          \
  X(mldsa65_p256,       "mldsa65_p256",       "MLDSA65", NULL, "EC", "P-256",  \
      3, "1.3.9999.99.83", "ML-DSA-65+P-256", 0xffe8)

/* Generate the info table from the master list. */
#define HYBRID_SIG_ROW(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)           \
    { nm, a1, grp, a2, grp2, lvl, oid, cp },
static const HYBRID_SIG_INFO hybrid_sig_table[] = {
    HYBRID_SIG_LIST(HYBRID_SIG_ROW)
};
#undef HYBRID_SIG_ROW

/* Per-algorithm table index, in list order (used to bind keymgmt thunks). */
#define HYBRID_SIG_IDX_ROW(cf, ...) HYBRID_SIG_IDX_##cf,
enum { HYBRID_SIG_LIST(HYBRID_SIG_IDX_ROW) HYBRID_SIG_ALG_COUNT_ENUM };
#undef HYBRID_SIG_IDX_ROW

#define HYBRID_SIG_ALG_COUNT \
    (sizeof(hybrid_sig_table) / sizeof(hybrid_sig_table[0]))

/*
 * The one piece of signature interop classification NOT derivable from the
 * master row itself: which hybrids' PQ component the OpenSSL DEFAULT provider
 * ships built-in — so the hybrid keygens with the default alone. Mirrors the
 * KEM side (hybrid_default_builtin_kems[]), but lists the PQ *component* names:
 * unlike KEMs, the default provider ships no built-in hybrid signatures, only
 * the PQ primitive (ML-DSA). Everything else the sig interop tests need is
 * derived from data already in the row (issue #78).
 *
 * Like the KEM list this is a pure function of OPENSSL_VERSION_NUMBER: native
 * ML-DSA landed in 3.5, so on 3.0–3.4 the list is empty and every hybrid sig
 * (ML-DSA included) is oqsprovider-only, which is correct for those releases.
 * Edit ONLY when a newer OpenSSL grows its built-in PQ-signature family.
 * NULL-terminated so the array is never zero-length on a pre-3.5 build.
 */
static const char *const hybrid_default_builtin_sig_pqs[] = {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    "MLDSA44", "MLDSA65", "MLDSA87",
#endif
    NULL
};

/* True if hybrid sig i's PQ component (alg2_name) is one the default provider
 * ships built-in. Its complement is "oqsprovider-only" (Falcon, Falcon-padded,
 * MAYO, OV, SNOVA, MQOM — and, below 3.5, ML-DSA too), spelled !... at the one
 * call site, mirroring hybrid_kem_is_default_builtin. static inline so unused
 * TUs cost nothing / no warning. */
static inline int hybrid_sig_pq_is_default_builtin(size_t i)
{
    size_t j;

    for (j = 0; hybrid_default_builtin_sig_pqs[j] != NULL; j++)
        if (strcmp(hybrid_sig_table[i].alg2_name,
                   hybrid_default_builtin_sig_pqs[j]) == 0)
            return 1;
    return 0;
}

/*
 * Constant component sizes, one row per hybrid signature in HYBRID_SIG_LIST
 * order (index = HYBRID_SIG_IDX_*). MACHINE-GENERATED — see hybrid_kem_sizes[].
 * Each row is one HYBRID_SIZES component array; per component the fields are, in
 * order: { pub, prv, ss, ct, sig } — ss and ct are 0 for every SIG component.
 */
static const HYBRID_SIZES hybrid_sig_sizes[HYBRID_SIG_ALG_COUNT] = {
    { { {65,32,0,0,72}, {1312,2560,0,0,2420} } },        /* p256_mldsa44 */
    { { {398,384,0,0,384}, {1312,2560,0,0,2420} } },     /* rsa3072_mldsa44 */
    { { {97,48,0,0,104}, {1952,4032,0,0,3309} } },       /* p384_mldsa65 */
    { { {133,66,0,0,139}, {2592,4896,0,0,4627} } },      /* p521_mldsa87 */
    { { {65,32,0,0,72}, {897,1281,0,0,752} } },          /* p256_falcon512 */
    { { {398,384,0,0,384}, {897,1281,0,0,752} } },       /* rsa3072_falcon512 */
    { { {133,66,0,0,139}, {1793,2305,0,0,1462} } },      /* p521_falcon1024 */
    { { {65,32,0,0,72}, {897,1281,0,0,666} } },          /* p256_falconpadded512 */
    { { {398,384,0,0,384}, {897,1281,0,0,666} } },       /* rsa3072_falconpadded512 */
    { { {133,66,0,0,139}, {1793,2305,0,0,1280} } },      /* p521_falconpadded1024 */
    { { {65,32,0,0,72}, {1456,24,0,0,464} } },           /* p256_mayo1 */
    { { {65,32,0,0,72}, {2928,24,0,0,239} } },           /* p256_mayo2 */
    { { {97,48,0,0,104}, {2986,32,0,0,681} } },          /* p384_mayo3 */
    { { {133,66,0,0,139}, {5554,40,0,0,964} } },         /* p521_mayo5 */
    { { {65,32,0,0,72}, {66576,348704,0,0,96} } },       /* p256_ov_is_pkc */
    { { {65,32,0,0,72}, {46591,278087,0,0,135} } },      /* p256_ov_ip_pkc */
    { { {65,32,0,0,72}, {66576,32,0,0,96} } },           /* p256_ov_is_pkc_skc */
    { { {65,32,0,0,72}, {46591,32,0,0,135} } },          /* p256_ov_ip_pkc_skc */
    { { {65,32,0,0,72}, {376,96,0,0,528} } },            /* p256_snova1k */
    { { {65,32,0,0,72}, {656,96,0,0,388} } },            /* p256_snova1b */
    { { {65,32,0,0,72}, {1016,96,0,0,272} } },           /* p256_snova1s */
    { { {97,48,0,0,104}, {912,96,0,0,688} } },           /* p384_snova3k */
    { { {97,48,0,0,104}, {1416,96,0,0,532} } },          /* p384_snova3b */
    { { {97,48,0,0,104}, {2032,96,0,0,456} } },          /* p384_snova3s */
    { { {133,66,0,0,139}, {1216,96,0,0,896} } },         /* p521_snova5k */
    { { {133,66,0,0,139}, {1891,96,0,0,691} } },         /* p521_snova5b */
    { { {133,66,0,0,139}, {2716,96,0,0,591} } },         /* p521_snova5s */
    { { {65,32,0,0,72}, {64,96,0,0,3316} } },            /* p256_mqom3cat1gf16fastct */
    { { {97,48,0,0,104}, {96,144,0,0,7564} } },          /* p384_mqom3cat3gf16fastct */
    { { {133,66,0,0,139}, {128,192,0,0,13540} } },       /* p521_mqom3cat5gf16fastct */
    { { {65,32,0,0,72}, {32,32,0,0,5170} } },            /* p256_faest128f */
    { { {97,48,0,0,104}, {48,40,0,0,11738} } },          /* p384_faest192f */
    { { {133,66,0,0,139}, {48,48,0,0,20856} } },         /* p521_faest256f */
    { { {65,32,0,0,72}, {70,147,0,0,4914} } },           /* p256_sdith3l1gf2fast */
    { { {97,48,0,0,104}, {98,208,0,0,10852} } },         /* p384_sdith3l3gf2fast */
    { { {133,66,0,0,139}, {132,275,0,0,19144} } },       /* p521_sdith3l5gf2fast */
    { { {65,32,0,0,72}, {83,270,0,0,200} } },            /* p256_sqisignp3243 */
    { { {97,48,0,0,104}, {129,417,0,0,306} } },          /* p384_sqisignp50027 */
    { { {133,66,0,0,139}, {169,549,0,0,406} } },         /* p521_sqisignp66417 */
    { { {65,32,0,0,72}, {12266,32,0,0,435} } },          /* p256_qruov1q31l10shake */
    { { {97,48,0,0,104}, {34391,32,0,0,643} } },         /* p384_qruov3q31l10shake */
    { { {133,66,0,0,139}, {58516,32,0,0,807} } },        /* p521_qruov5q31l10shake */
    /* PQ/PQ (§3.4): a1 is the first PQ component, a2 the second. */
    { { {1952,4032,0,0,3309}, {1793,2305,0,0,1462} } },  /* mldsa65_falcon1024 */
    { { {1312,2560,0,0,2420}, {1456,24,0,0,464} } },     /* mldsa44_mayo1 */
    { { {897,1281,0,0,752}, {1456,24,0,0,464} } },       /* falcon512_mayo1 */
    /* EC in slot 2: a1 is the PQ component, a2 the classical EC half. */
    { { {1952,4032,0,0,3309}, {65,32,0,0,72} } },        /* mldsa65_p256 */
};

/* Accessor macros — work for both KEM and SIG info via HYBRID_KEY. KEM info
 * carries its components as a nested array (component[].name/.group); SIG info
 * keeps the flat alg1_/alg2_ columns (signatures stay 2-component). */
#define HYBRID_KEY_ALG1_NAME(k) \
    ((k)->is_kem ? ((const HYBRID_KEM_INFO *)(k)->info)->component[HYBRID_COMP_ALG1].name \
                 : ((const HYBRID_SIG_INFO *)(k)->info)->alg1_name)
#define HYBRID_KEY_ALG1_GROUP(k) \
    ((k)->is_kem ? ((const HYBRID_KEM_INFO *)(k)->info)->component[HYBRID_COMP_ALG1].group \
                 : ((const HYBRID_SIG_INFO *)(k)->info)->alg1_group)
#define HYBRID_KEY_ALG2_NAME(k) \
    ((k)->is_kem ? ((const HYBRID_KEM_INFO *)(k)->info)->component[HYBRID_COMP_ALG2].name \
                 : ((const HYBRID_SIG_INFO *)(k)->info)->alg2_name)
#define HYBRID_KEY_ALG2_GROUP(k) \
    ((k)->is_kem ? ((const HYBRID_KEM_INFO *)(k)->info)->component[HYBRID_COMP_ALG2].group \
                 : ((const HYBRID_SIG_INFO *)(k)->info)->alg2_group)

/*
 * A component is "classical" (oqsprovider's traditional set) when it carries a
 * named EC curve, or is RSA / a raw-key X25519|X448 type. Keyed on (alg, group),
 * not on slot, so a classical half is serialized the same way whichever slot it
 * occupies — the single source of truth the slot-symmetric encoders, decoders
 * and the -text dump all share. A PQ component (ML-DSA, Falcon, MAYO, …) is
 * groupless and matches none of these.
 */
static inline int hybrid_component_is_classical(const char *alg,
                                                const char *group)
{
    return group != NULL                   /* any named-curve EC */
        || strcmp(alg, "RSA") == 0
        || strcmp(alg, "X25519") == 0
        || strcmp(alg, "X448") == 0;
}

/*
 * Size accessors read key->sizes (known and constant from construction on)
 * for both KEM and SIG keys.
 */
#define HYBRID_KEY_ALG1_PUBKEY_BYTES(k) ((k)->sizes->comp[HYBRID_COMP_ALG1].pub)
#define HYBRID_KEY_ALG2_PUBKEY_BYTES(k) ((k)->sizes->comp[HYBRID_COMP_ALG2].pub)
#define HYBRID_KEY_ALG1_PRVKEY_BYTES(k) ((k)->sizes->comp[HYBRID_COMP_ALG1].prv)
#define HYBRID_KEY_ALG2_PRVKEY_BYTES(k) ((k)->sizes->comp[HYBRID_COMP_ALG2].prv)

/* Total ciphertext / shared-secret sizes for a KEM key: sum over all
 * components (the concatenated wire secret / ciphertext). */
static inline size_t hybrid_kem_ctext_bytes(const HYBRID_KEY *key)
{
    size_t total = 0;
    unsigned i;

    for (i = 0; i < key->n_comp; i++)
        total += key->sizes->comp[i].ct;
    return total;
}

static inline size_t hybrid_kem_shsec_bytes(const HYBRID_KEY *key)
{
    size_t total = 0;
    unsigned i;

    for (i = 0; i < key->n_comp; i++)
        total += key->sizes->comp[i].ss;
    return total;
}

/*
 * Component-indexed accessors (issue #135, 2->N generalization) -------------
 *
 * These are the stable interface the keymgmt/KEM/encoder/decoder/sig paths use
 * instead of naming comp[]/alg1/alg2 and the a1_/a2_ sizes directly, so the
 * storage flip to an N-element component list happens WITHOUT touching call
 * sites: only the bodies below (and the struct) change. Component indices are
 * 0-based — component 0 == comp[0]/alg1, component 1 == comp[1]/alg2. The count
 * (HYBRID_KEY->n_comp) is fixed at 2 until per-variant counts arrive with the
 * wire-ordered descriptors.
 */

/* Number of components in the hybrid (n_comp; per-variant, set at construction
 * from HYBRID_KEM_INFO.n_comp for KEMs, 2 for signatures). */
#define HYBRID_KEY_NCOMP(k) ((k)->n_comp)

/*
 * Logical component indices (0-based) for the genuinely positional call sites —
 * where one specific component is singled out, not iterated (an RSA/classical
 * loader, the PQ "bits", the classic/pq component params). NOTE the numbering:
 * component ALG1 is alg1 at index 0 and ALG2 is alg2 at index 1, so
 * HYBRID_COMP_ALG1 == 0. These name the LOGICAL slot, independent of wire order
 * (a row's wire[] permutation may place either component first on the wire).
 * "Touch every component" sites use a plain loop to HYBRID_KEY_NCOMP instead;
 * these few positional indices (alg1/alg2) are what a later step still has to
 * generalize.
 */
enum { HYBRID_COMP_ALG1 = 0, HYBRID_COMP_ALG2 = 1 };

/*
 * The property query routing composite component `slot` (HYBRID_COMP_ALG1, the
 * classical half, or HYBRID_COMP_ALG2, the PQ half): the configured
 * alg<N>-propquery, else NULL, so any loaded provider may serve it, as for the
 * hybrid family (#225). Key creation and the TLS-SIGALG operability probe both
 * route through here, so a sigalg is advertised only if keygen can build it
 * (#239).
 */
static inline const char *composite_comp_propq(const HYBRID_PROV_CTX *pc,
                                               unsigned slot)
{
    return pc != NULL ? pc->comp_propq[slot] : NULL;
}

/*
 * The i-th component key handle, as an LVALUE: call sites both read it and
 * assign/free it (HYBRID_KEY_COMP(k, i) = ...; EVP_PKEY_free(...)), so this must
 * be assignable, not just a value — an array element is.
 */
#define HYBRID_KEY_COMP(k, i) ((k)->comp[i])

/* Per-component identity (name / EC group), mapping the index onto the existing
 * slot accessors so KEM and SIG info are handled uniformly. */
/* Component fetch name / EC group by logical index. KEM keys carry an N-element
 * component[] and are indexed directly (any i < n_comp); SIG keys keep the flat
 * two-column alg1_/alg2_ layout (signatures stay 2-component). */
static inline const char *hybrid_key_comp_name(const HYBRID_KEY *k, unsigned i)
{
    if (k->is_kem)
        return ((const HYBRID_KEM_INFO *)k->info)->component[i].name;
    return i == 0 ? HYBRID_KEY_ALG1_NAME(k) : HYBRID_KEY_ALG2_NAME(k);
}

/* The hybrid algorithm's own name (both info structs lead with hybrid_name). */
static inline const char *hybrid_key_name(const HYBRID_KEY *k)
{
    return k->is_kem ? ((const HYBRID_KEM_INFO *)k->info)->hybrid_name
                     : ((const HYBRID_SIG_INFO *)k->info)->hybrid_name;
}

static inline const char *hybrid_key_comp_group(const HYBRID_KEY *k, unsigned i)
{
    if (k->is_kem)
        return ((const HYBRID_KEM_INFO *)k->info)->component[i].group;
    return i == 0 ? HYBRID_KEY_ALG1_GROUP(k) : HYBRID_KEY_ALG2_GROUP(k);
}

/* Per-component property query: the config-driven override for component i
 * (algN-propquery), falling back to the key's generic propq when unset. */
static inline const char *hybrid_key_comp_propq(const HYBRID_KEY *k, unsigned i)
{
    return k->comp_propq[i] != NULL ? k->comp_propq[i] : k->propq;
}

/* Per-component sizes (read from the constant size row copied in at key
 * construction). sig bytes are 0 for KEM rows and vice versa. */
static inline size_t hybrid_key_comp_pub_bytes(const HYBRID_KEY *k, unsigned i)
{
    return k->sizes->comp[i].pub;
}

static inline size_t hybrid_key_comp_prv_bytes(const HYBRID_KEY *k, unsigned i)
{
    return k->sizes->comp[i].prv;
}

static inline size_t hybrid_key_comp_ss_bytes(const HYBRID_KEY *k, unsigned i)
{
    return k->sizes->comp[i].ss;
}

static inline size_t hybrid_key_comp_ct_bytes(const HYBRID_KEY *k, unsigned i)
{
    return k->sizes->comp[i].ct;
}

static inline size_t hybrid_key_comp_sig_bytes(const HYBRID_KEY *k, unsigned i)
{
    return k->sizes->comp[i].sig;
}

/*
 * Per-component "is this a native KEM?" (1) vs a key-exchange primitive like
 * X25519/ECDH (0). KEM keys only — the flag lives in HYBRID_KEM_INFO; a SIG key
 * has no such notion. Used by the encaps/decaps dispatch in hybrid_kem.c to pick
 * encap_kem()/decap_kem() vs encap_keyexchange()/decap_keyexchange().
 */
static inline int hybrid_key_comp_is_kem(const HYBRID_KEY *k, unsigned i)
{
    return ((const HYBRID_KEM_INFO *)k->info)->component[i].is_kem;
}

/*
 * Wire-order iterator: map a wire position (0-based, in concatenation order) to
 * a logical component index. For KEMs this is a lookup into the row's wire[]
 * permutation (e.g. the reverse-share MLX groups return component 1 / alg2 /
 * the PQ half first). SIG keys always concatenate component 0 first, so the
 * mapping is the identity. This centralizes the ordering the
 * encap/decap/encoder/decoder paths used to open-code as an
 * `alg2_slot == 0 ? ... : ...` branch.
 */
static inline unsigned hybrid_wire_to_comp(const HYBRID_KEY *k,
                                           unsigned wire_pos)
{
    if (k->is_kem)
        return ((const HYBRID_KEM_INFO *)k->info)->wire[wire_pos];
    return wire_pos;
}

/*
 * Maximum hybrid signature size:
 * ENCODE_UINT32(comp1_len) + sum of each component's max signature size.
 */
static inline size_t hybrid_sig_max_sig_bytes(const HYBRID_KEY *key)
{
    size_t total = sizeof(uint32_t);
    unsigned i;

    for (i = 0; i < key->n_comp; i++)
        total += key->sizes->comp[i].sig;
    return total;
}

/* Generic total sizes via HYBRID_KEY: concatenated length over all components. */
static inline size_t hybrid_key_pubkey_bytes(const HYBRID_KEY *key)
{
    size_t total = 0;
    unsigned i;

    for (i = 0; i < key->n_comp; i++)
        total += key->sizes->comp[i].pub;
    return total;
}

static inline size_t hybrid_key_prvkey_bytes(const HYBRID_KEY *key)
{
    size_t total = 0;
    unsigned i;

    for (i = 0; i < key->n_comp; i++)
        total += key->sizes->comp[i].prv;
    return total;
}

/* Extern declarations for dispatch tables */
extern const OSSL_DISPATCH hybrid_kem_functions[];
extern const OSSL_DISPATCH hybrid_sig_functions[];

/* Encoders (hybrid_encoder.c) */
extern const OSSL_DISPATCH hybrid_spki_der_encoder_functions[];
extern const OSSL_DISPATCH hybrid_spki_pem_encoder_functions[];
extern const OSSL_DISPATCH hybrid_pkcs8_der_encoder_functions[];
extern const OSSL_DISPATCH hybrid_pkcs8_pem_encoder_functions[];
extern const OSSL_DISPATCH hybrid_text_encoder_functions[];
/* A key's key-file form: the SPKI subjectPublicKey contents, the PKCS#8
 * privateKey contents (KEYS.md, "Export and key files"). *out is malloc'd for
 * the caller; free the private one with OPENSSL_clear_free. */
int hybrid_encode_pub_blob(HYBRID_KEY *key, unsigned char **out,
                           size_t *outlen);
int hybrid_encode_priv_blob(HYBRID_KEY *key, unsigned char **out,
                            size_t *outlen);
/* The raw private form keymgmt export hands out for a signature key
 * (oqsprovider's: no PQ public key, zero fill to its fixed size). */
int hybrid_encode_priv_raw_sig(HYBRID_KEY *key, unsigned char **out,
                               size_t *outlen);

/*
 * Encoder plumbing shared by the hybrid and composite encoders
 * (hybrid_encoder.c): the encoder context, the selection predicates of the
 * SPKI (public), PKCS#8 (private) and text (whatever is present) encoders,
 * the copy of a rendered memory BIO to the core BIO (1 iff all of it was
 * written), and one component's block in the `pkey -text` layout, so both
 * families print alike. HYBRID_ENCODER_TABLE defines |name|_encoder_functions
 * around one encode function.
 */
typedef struct {
    OSSL_FUNC_BIO_write_ex_fn *bio_write_ex;
} HYBRID_ENC_CTX;

void *hybrid_enc_newctx(void *provctx);
void hybrid_enc_freectx(void *vctx);
int hybrid_enc_does_selection_pub(void *provctx, int selection);
int hybrid_enc_does_selection_priv(void *provctx, int selection);
int hybrid_enc_does_selection_text(void *provctx, int selection);
int hybrid_enc_write_out(const HYBRID_ENC_CTX *ctx, OSSL_CORE_BIO *cout,
                         BIO *mem);
int hybrid_enc_text_block(BIO *mem, const char *label,
                          const unsigned char *buf, size_t len);

#define HYBRID_ENCODER_TABLE(name, encode, sel)                               \
    const OSSL_DISPATCH name##_encoder_functions[] = {                        \
        { OSSL_FUNC_ENCODER_NEWCTX, (void (*)(void))hybrid_enc_newctx },      \
        { OSSL_FUNC_ENCODER_FREECTX, (void (*)(void))hybrid_enc_freectx },    \
        { OSSL_FUNC_ENCODER_DOES_SELECTION,                                   \
          (void (*)(void))hybrid_enc_does_selection_##sel },                  \
        { OSSL_FUNC_ENCODER_ENCODE, (void (*)(void))(encode) },               \
        { 0, NULL }                                                           \
    }

/* Decoders (hybrid_decoder.c) */
extern const OSSL_DISPATCH hybrid_spki_der_decoder_functions[];
extern const OSSL_DISPATCH hybrid_pkcs8_der_decoder_functions[];

/*
 * Decoder plumbing shared by the hybrid and composite decoders
 * (hybrid_decoder.c): the decoder context, the selection predicates of the
 * SPKI (public) and PKCS#8 (private) decoders, and the hand-back of a decoded
 * key to the core as an object reference of type |dtype| (the algorithm name),
 * which the keymgmt's LOAD takes over. |keyref| is the address of the
 * caller's key pointer, |refsz| its size. LOAD takes the key by clearing that
 * pointer; the caller frees whatever is left after the call (the core may not
 * load it), as OpenSSL's own decoders do (decode_der2key.c).
 */
typedef struct {
    HYBRID_PROV_CTX *provctx;
    OSSL_FUNC_BIO_read_ex_fn *bio_read_ex;
} HYBRID_DEC_CTX;

#define HYBRID_OID_TXT_MAX 128          /* room for a dotted-decimal OID */

void *hybrid_dec_newctx(void *provctx);
void hybrid_dec_freectx(void *vctx);
int hybrid_dec_does_selection_pub(void *provctx, int selection);
int hybrid_dec_does_selection_priv(void *provctx, int selection);
int hybrid_dec_handback(void *keyref, size_t refsz, const char *dtype,
                        OSSL_CALLBACK *data_cb, void *cbarg);

/* Cap on the decoder input read from the core BIO: hybrid keys are a few KB at
 * most. Shared with the tests that probe the bound (hybrid_decode_neg_test). */
#define HYBRID_MAX_KEY_DER (1024 * 1024)
#define HYBRID_DEC_READ_CHUNK 4096     /* initial decoder read size; doubles */

/* Read a whole core BIO (capped at HYBRID_MAX_KEY_DER), wiping on growth and on
 * error; release *out with OPENSSL_clear_free(*out, *outlen). Shared by every
 * decoder (hybrid_decoder.c). The decoders parse the first DER object and
 * ignore any bytes after it, as OpenSSL's own SPKI/PKCS#8 decoders do. */
int hybrid_dec_read_all(OSSL_FUNC_BIO_read_ex_fn *bio_read_ex,
                        OSSL_CORE_BIO *cin, unsigned char **out,
                        size_t *outlen);

/*
 * Parse a SubjectPublicKeyInfo into its algorithm OID and raw public-key bits
 * WITHOUT the eager EVP_PKEY decode that d2i_X509_PUBKEY() performs — that eager
 * decode re-enters the provider decoder chain on the same bytes and crashes on
 * the X509_PUBKEY round-trip libcrypto does while writing a certificate. Shared
 * by the hybrid and composite decoders. On success returns a handle to release
 * with hybrid_spki_free(); *oid and *pub point into it and stay valid until the
 * handle is freed. Returns NULL if the input is not a SPKI. */
void *hybrid_spki_parse(const unsigned char *der, size_t derlen,
                        const ASN1_OBJECT **oid,
                        const unsigned char **pub, int *publen);
/* 1 iff the parsed SPKI's AlgorithmIdentifier carries no parameters. */
int hybrid_spki_params_absent(const void *handle);
void hybrid_spki_free(void *handle);

/* Decoder support (hybrid_keymgmt.c) */
void hybrid_keymgmt_free(void *vkey);
void *hybrid_keymgmt_new_by_variant(void *provctx, int is_kem,
                                    unsigned int variant);
int hybrid_key_load_pub_components(HYBRID_KEY *key,
                                   const unsigned char *classic, size_t clen,
                                   const unsigned char *pq, size_t plen);
/* A KEM's private key-file blob, split by the decoder (the PQ public key
 * trails, see hybrid_encode_priv_blob). The format holds one classical and one
 * PQ part; |cl_slot| and |pq_slot| are their components' logical slots, which
 * the decoder finds by kind. */
int hybrid_key_load_prv_components_kem(HYBRID_KEY *key,
                                       unsigned cl_slot,
                                       const unsigned char *cder, size_t cderlen,
                                       unsigned pq_slot,
                                       const unsigned char *pqv, size_t pqvlen,
                                       const unsigned char *pqpub,
                                       size_t pqpublen);
/* The serialized blob (HYBRID_BLOB_NCOMP): UINT32(len of ALG1) || components
 * in wire order. Both families: split_blob and load_pub_blob serve the public
 * key files of KEMs and signatures and a signature's raw public key;
 * load_prv_blob_sig a signature's private key file and raw private key. */
int hybrid_key_split_blob(const HYBRID_KEY *key, const unsigned char *blob,
                          size_t len, const unsigned char *ptr[HYBRID_MAX_COMP],
                          size_t plen[HYBRID_MAX_COMP]);
/* Raw-key rows (X-Wing's key files, draft §5.8): load the raw public key or the
 * seed into an empty key, or get the raw public key (caller frees). */
int hybrid_key_load_raw_pub(HYBRID_KEY *key, const unsigned char *pub,
                            size_t len);
int hybrid_key_load_seed(HYBRID_KEY *key, const unsigned char *seed, size_t len);
int hybrid_key_raw_pub(const HYBRID_KEY *key, unsigned char **out,
                       size_t *outlen);
int hybrid_key_load_pub_blob(HYBRID_KEY *key, const unsigned char *blob,
                             size_t len);
int hybrid_key_load_prv_blob_sig(HYBRID_KEY *key, const unsigned char *prv,
                                 size_t prvlen, const unsigned char *pub,
                                 size_t publen);
/* Modulus width of component i, 0 if it has none (the RSA counterpart of
 * hybrid_key_comp_group). */
int hybrid_key_comp_modulus_bits(const HYBRID_KEY *key, unsigned i);

/* TLS-GROUP capability advertising (hybrid_caps.c) */
int hybrid_get_capabilities(void *provctx, const char *capability,
                            OSSL_CALLBACK *cb, void *arg);
/* Pass one TLS-SIGALG capability (TLS 1.3 only) to |cb|, whose result is
 * returned. Shared by the hybrid and composite signatures; |oid| is not NULL. */
int hybrid_advertise_sigalg(const char *name, const char *oid,
                            unsigned int code_point, unsigned int secbits,
                            OSSL_CALLBACK *cb, void *arg);

/* Whether every component `names[i]` (n of them, logical slot i) resolves in
 * the provider's component libctx under propqs[i], or, with propqs NULL, under
 * alg<i+1>-propquery: the check a TLS group or sigalg passes before it is
 * advertised (hybrid_caps.c). 0 for a NULL provctx. */
int hybrid_components_operable(void *provctx, const char *const names[],
                               const char *const propqs[], unsigned n);

/*
 * Diagnostic log (hybrid_caps.c), to stderr, one line per event. Silent unless
 * the environment variable HYBRID_LOG, or else the "log" config key
 * (HYBRID_CONF_LOG), selects a category:
 *   unset, empty or "0"   off
 *   "caps"                advertisement decisions the operator cannot otherwise
 *                         see: a hybrid dropped because a component is not
 *                         fetchable, or the per-enumeration cap hit (issue #45)
 *   "ops"                 per operation (keygen, encapsulate, decapsulate,
 *                         sign, verify): the provider that ACTUALLY served each
 *                         component. The line only exists when this provider
 *                         ran the operation, so it also proves which provider
 *                         served the hybrid itself.
 *   anything else ("1")   all categories
 * Categories combine with commas ("caps,ops"). Both are read once per provider
 * instance, when it is loaded into a library context (hybrid_log_mask, from
 * OSSL_provider_init, into HYBRID_PROV_CTX.log_mask), not per operation.
 */
#define HYBRID_ENV_LOG   "HYBRID_LOG"
#define HYBRID_LOG_CAPS  0x1u
#define HYBRID_LOG_OPS   0x2u
/* The categories selected by HYBRID_LOG if set, else by `conf` (the config
 * key's value; NULL if absent). */
unsigned int hybrid_log_mask(const char *conf);

/*
 * getenv() that returns NULL in a privileged process (setuid/setgid or file
 * capabilities), like OpenSSL's own ossl_safe_getenv: the environment then
 * belongs to a less-privileged caller and must not steer module loading or
 * algorithm choice. Use it for every variable the provider reads.
 */
const char *hybrid_getenv(const char *name);
/* Category HYBRID_LOG_CAPS line, if `pc`'s mask selects it (pc may be NULL). */
void hybrid_log(const HYBRID_PROV_CTX *pc, const char *fmt, ...);

/*
 * HYBRID_LOG_OPS line for one operation on `key`, if `log_mask` (the operation
 * context's copy of HYBRID_PROV_CTX.log_mask) selects it:
 *   hybrid: <op> <hybrid>: <comp>[:<group>]@<provider> ...
 * prov[i] is the provider that served component i (NULL prints "?").
 */
void hybrid_log_op(unsigned int log_mask, const HYBRID_KEY *key,
                   const char *op, const OSSL_PROVIDER *const prov[]);
/* The same line for `alg` with `n` components given by name (group[i] NULL
 * for none), in slot order; shared with the composite family
 * (composite_log_op). static inline because the composite combiner tests
 * compile composite_{sig,kem}.c without the rest of the provider. */
static inline void hybrid_log_op_comps(unsigned int log_mask, const char *op,
                                       const char *alg, size_t n,
                                       const char *const name[],
                                       const char *const group[],
                                       const OSSL_PROVIDER *const prov[])
{
    char line[512];
    size_t off = 0, i;

    if ((log_mask & HYBRID_LOG_OPS) == 0)
        return;
    line[0] = '\0';
    for (i = 0; i < n; i++) {
        const char *g = group[i];
        const char *pn = prov[i] != NULL ? OSSL_PROVIDER_get0_name(prov[i])
                                         : NULL;
        int r = snprintf(line + off, sizeof(line) - off, "%s%s%s%s@%s",
                         i > 0 ? " " : "", name[i],
                         g != NULL ? ":" : "", g != NULL ? g : "",
                         pn != NULL ? pn : "?");

        if (r < 0 || (size_t)r >= sizeof(line) - off)
            break;               /* truncated: keep what fits */
        off += (size_t)r;
    }
    fprintf(stderr, "hybrid: %s %s: %s\n", op, alg, line);
}

/*
 * Component extraction. A hybrid/composite key composes a
 * classical component and a PQ component, each a real EVP_PKEY. These gettable,
 * provider-specific params expose each component as a standalone, self-describing
 * DER blob — the public half as a SubjectPublicKeyInfo (d2i_PUBKEY) and, when the
 * private key is present, the private half as a PKCS#8 PrivateKeyInfo
 * (d2i_PKCS8_PRIV_KEY_INFO -> EVP_PKCS82PKEY) — rather than only the opaque
 * concatenated blobs of OSSL_PKEY_PARAM_PUB_KEY / _PRIV_KEY. Each is the
 * component's own standalone encoding, so a caller reconstructs a usable
 * component key with no knowledge of the hybrid layout. Names are role-based and
 * shared by both families. The PKCS#8 blobs carry key material: a caller must
 * cleanse them after use.
 */
#define HYBRID_PKEY_PARAM_CLASSIC_PUB  "hybrid-classic-pub-spki"
#define HYBRID_PKEY_PARAM_PQ_PUB       "hybrid-pq-pub-spki"
#define HYBRID_PKEY_PARAM_CLASSIC_PRIV "hybrid-classic-priv-pkcs8"
#define HYBRID_PKEY_PARAM_PQ_PRIV      "hybrid-pq-priv-pkcs8"

/*
 * Indexed per-component variants (issue #135, 2->N generalization). The classic/pq names above
 * are the 2-component spelling (classic == component 0, pq == component 1);
 * N>2-component hybrids (the draft-preussmattsson-tls-hqckem PQ/PQ/T groups) have
 * no single "classic"/"pq" half, so each logical component 0..n_comp-1 is also
 * exposed under an index-keyed name. One name per logical slot up to
 * HYBRID_MAX_COMP; hybrid_comp_{pub,priv}_param[] (hybrid_keymgmt.c) indexes them.
 */
#define HYBRID_PKEY_PARAM_COMP0_PUB    "hybrid-comp0-pub-spki"
#define HYBRID_PKEY_PARAM_COMP1_PUB    "hybrid-comp1-pub-spki"
#define HYBRID_PKEY_PARAM_COMP2_PUB    "hybrid-comp2-pub-spki"
#define HYBRID_PKEY_PARAM_COMP3_PUB    "hybrid-comp3-pub-spki"
#define HYBRID_PKEY_PARAM_COMP0_PRIV   "hybrid-comp0-priv-pkcs8"
#define HYBRID_PKEY_PARAM_COMP1_PRIV   "hybrid-comp1-priv-pkcs8"
#define HYBRID_PKEY_PARAM_COMP2_PRIV   "hybrid-comp2-priv-pkcs8"
#define HYBRID_PKEY_PARAM_COMP3_PRIV   "hybrid-comp3-priv-pkcs8"
#if HYBRID_MAX_COMP != 4
# error "indexed component param names (HYBRID_PKEY_PARAM_COMP*) must track HYBRID_MAX_COMP"
#endif

/*
 * A seeded key's private seed (HYBRID_KEY_SEEDED): import,
 * export, get_params and the keygen param (derandomized keygen). The name is the
 * one OpenSSL gives the ML-KEM and ML-DSA seeds (their 3.5+ macros, with the
 * fallback below 3.5, are at OPENSSL_SEED_API_AVAILABLE).
 */
#define HYBRID_PKEY_PARAM_SEED "seed"

/*
 * Set OSSL_PARAM *p to the SubjectPublicKeyInfo (spki) or PKCS#8 PrivateKeyInfo
 * (pkcs8) DER of component |comp|, honouring a size query (p->data == NULL).
 * Returns 1 on success. Shared by the hybrid and composite keymgmt get_params
 * (hybrid_prov.c). The pkcs8 form emits private key material.
 */
int hybrid_component_spki_param(OSSL_PARAM *p, EVP_PKEY *comp);
int hybrid_component_pkcs8_param(OSSL_PARAM *p, EVP_PKEY *comp);

/* Raw-concat component primitives shared by the hybrid slots and the composite
 * families (hybrid_prov.c; see design.md "Precondition"). */
int hybrid_component_raw_pub(EVP_PKEY *comp, unsigned char **out, size_t *outlen);

/*
 * 1 if `got`, the length of the `what` ("public key", "private key") of
 * component `comp` of `alg`, is `want`, the size table's. Otherwise 0 with an
 * error that names both lengths and the provider that holds the key.
 *
 * Call it only when writing a layout that stores no component lengths: its
 * reader splits at the table's sizes, so any other size could not be read back.
 * Elsewhere (key generation, layouts with a length) other sizes work and must
 * not be refused.
 */
int hybrid_component_len_ok(const char *alg, EVP_PKEY *comp, const char *what,
                            size_t got, size_t want);
/*
 * 1 if pub[0..len), an EC component's public key on curve `group`, starts as an
 * uncompressed point (0x04 || X || Y). For raw KEM public keys and ciphertexts
 * and for composite keys: TLS 1.3 (RFC 9846 sec. 4.3.8.2), the CFRG KEMs and the
 * composite specifications allow no other form. A length check is not enough: the
 * form SEC 1 calls "hybrid" (0x06/0x07; unrelated to our hybrids) has the same
 * length, and EC import takes it.
 * Otherwise 0, error raised. Always 1 for a component without a curve (`group`
 * NULL).
 */
int hybrid_component_point_ok(const char *group, const unsigned char *pub,
                              size_t len);
EVP_PKEY *hybrid_component_dup_public(OSSL_LIB_CTX *libctx, const char *propq,
                                      EVP_PKEY *comp);

/*
 * 1 if `got`, the length of the `what` ("ciphertext", "shared secret", "public
 * key") that KEM component `comp` returned, is `want`. Otherwise 0 with an error
 * that names the component. A value of another length must not be used: the
 * operation would succeed with a ciphertext or secret the peer does not get.
 * Used by both KEM families; inline because composite_kem_test builds
 * composite_kem.c without the rest of the provider.
 */
static inline int hybrid_kem_len_ok(EVP_PKEY *comp, const char *what,
                                    size_t got, size_t want)
{
    const OSSL_PROVIDER *prov;
    const char *type;

    if (got == want)
        return 1;
    prov = EVP_PKEY_get0_provider(comp);
    type = EVP_PKEY_get0_type_name(comp);
    ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
                   "KEM component %s from provider %s: %s is %zu bytes, "
                   "expected %zu", type != NULL ? type : "?",
                   prov != NULL ? OSSL_PROVIDER_get0_name(prov) : "?",
                   what, got, want);
    return 0;
}
/* Signature context strings carry a one-octet length: at most 255 bytes
 * (FIPS 204 sec. 5.2, FIPS 205, draft-ietf-lamps-pq-composite-sigs). */
#define HYBRID_SIG_CTX_MAX 255

/* For signature operations that take no caller digest (a hybrid's raw and
 * message-signature paths): as ML-DSA/SLH-DSA/EdDSA do, refuse one rather than
 * silently override it (the keys advertise an empty MANDATORY_DIGEST, so
 * libcrypto passes none unless the application insists). Inline: composite_sig.c
 * is also linked standalone (composite_sig_test). */
static inline int hybrid_sig_no_explicit_digest(const char *mdname,
                                                const char *family)
{
    if (mdname != NULL && mdname[0] != '\0') {
        ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_DIGEST,
                       "explicit digest not supported for %s signatures",
                       family);
        return 0;
    }
    return 1;
}
int hybrid_component_load_privpub(OSSL_LIB_CTX *libctx, const char *propq,
                                  const char *alg_name,
                                  const unsigned char *priv, size_t privlen,
                                  const unsigned char *pub, size_t publen,
                                  EVP_PKEY **out);

/*
 * Classical components parsed from untrusted DER (hybrid_prov.c). The DER
 * carries its own key type, so these pin it to what the table row expects:
 * |alg| ("EC"/"RSA"), the EC |group| when non-NULL, and the RSA modulus |bits|
 * when > 0. All |len| bytes must be consumed. Parsed in |libctx| with |propq|.
 * Return NULL (error raised) on any mismatch.
 */
EVP_PKEY *hybrid_component_d2i_priv(OSSL_LIB_CTX *libctx, const char *propq,
                                    const unsigned char *der, size_t len,
                                    const char *alg, const char *group,
                                    int bits);
EVP_PKEY *hybrid_component_d2i_rsa_pub(OSSL_LIB_CTX *libctx, const char *propq,
                                       const unsigned char *der, size_t len,
                                       int bits);

/*
 * A fresh component key of |alg_name| under |propq|, set up by name: the EC
 * curve |group_name|, else the RSA |modulus_bits| (> 0), else neither. NULL on
 * failure. Used by both families (static inline, as hybrid_log_op_comps:
 * the composite combiner tests compile composite_kem.c on its own).
 *
 * Not EVP_PKEY_Q_keygen(): before OpenSSL 3.5 it accepts only a hardcoded
 * list of names (RSA, EC, the EdDSA/ECDH curves, SM2), so a provider-only
 * component such as oqsprovider's ML-KEM fails on 3.4; 3.5 drops the list.
 * Even there it sets a modulus only for "RSA" and a curve only for "EC", so it
 * cannot size an RSA-PSS key. EVP_PKEY_CTX_new_from_name() resolves any name
 * by property query, on every version.
 */
static inline EVP_PKEY *
hybrid_component_keygen(OSSL_LIB_CTX *libctx, const char *propq,
                        const char *alg_name, const char *group_name,
                        int modulus_bits)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;

    ctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, propq);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0)
        goto err;

    if (group_name != NULL) {
        OSSL_PARAM parr[2];

        parr[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                   (char *)group_name, 0);
        parr[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(ctx, parr) <= 0)
            goto err;
    } else if (modulus_bits > 0) {
        /* The size table's modulus (hybrid_key_comp_modulus_bits). */
        size_t bits = (size_t)modulus_bits;
        OSSL_PARAM parr[2];

        parr[0] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &bits);
        parr[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(ctx, parr) <= 0)
            goto err;
    }

    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }

err:
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/*
 * A CFRG nominal group's private key from seed[0..nseed): RandomScalar
 * (draft-irtf-cfrg-concrete-hybrid-kems-04 §3.1), then the key pair, fetched
 * as |alg| under |propq| (hybrid_prov.c). X25519/X448: the seed is the raw
 * private key. EC P-256/P-384 (|group|): rejection sampling. NULL, error
 * raised, if |nseed| is not the group's Nseed or no candidate is a scalar.
 */
EVP_PKEY *hybrid_group_key_from_seed(OSSL_LIB_CTX *libctx, const char *propq,
                                     const char *alg, const char *group,
                                     const unsigned char *seed, size_t nseed);

/*
 * TLS code-point hygiene (issue #45).
 *
 * A provisional code point must never sit in IANA standards-track space, where
 * a later real allocation can overrun it and be silently shadowed by libssl's
 * dedup — as happened to the composite family when OpenSSL 4.1's native SLH-DSA
 * (0x0911-0x091C) collided with draft-reddy's 0x0912 (issue #38). So every code
 * point this provider uses must fall into one of the ranges below, classified by
 * VALUE alone (not by algorithm name), and hybrid_capability_test asserts that
 * for every table entry:
 *   - IANA-assigned span: the ML-KEM-hybrid NamedGroups, registered as the
 *     contiguous span 0x11E9..0x11F0. 0x11EB..0x11ED are RFC 10024
 *     (ex draft-ietf-tls-ecdhe-mlkem; ML-KEM 768/1024); 0x11E9..0x11EA are the ML-KEM-512 tier added by
 *     draft-rosomakho-tls-ecdhe-mlkem512-01 (adopted by oqsprovider #802); 0x11EE
 *     is curveSM2MLKEM768, the RFC 8998 SM2 group OpenSSL 4.0 added; 0x11EF is
 *     MLKEM1024X448 (draft-preussmattsson-tls-mlkem1024-x448, OpenSSL 4.2);
 *     0x11F0 is SecP384r1MLKEM768 (draft-stein-tls-secp384r1-mlkem768). The
 *     only standards-track values we use; taken verbatim from IANA's "TLS
 *     Supported Groups" registry.
 *   - Provisional: everything else, inherited from oqsprovider for on-the-wire
 *     interop — either oqsprovider's experimental ML-KEM-hybrid block
 *     (0x2F00..0x2FFF) or the TLS private-use range (0xFE00..0xFFFF, which
 *     RFC 8446 §11 reserves for both NamedGroup and SignatureScheme).
 * A value outside every range means a code point was invented in managed space;
 * the test fails so it cannot slip in unnoticed.
 */
#define HYBRID_TLS_PRIVATE_USE_MIN      0xFE00u
#define HYBRID_TLS_PRIVATE_USE_MAX      0xFFFFu
#define HYBRID_TLS_OQS_EXPERIMENTAL_MIN 0x2F00u
#define HYBRID_TLS_OQS_EXPERIMENTAL_MAX 0x2FFFu
#define HYBRID_TLS_IANA_ASSIGNED_MIN    0x11E9u   /* 0x11E9..0x11EA: draft-rosomakho */
#define HYBRID_TLS_IANA_ASSIGNED_MAX    0x11F0u   /* 0x11EB..0x11ED: RFC 10024 (ex draft-ietf-tls-ecdhe-mlkem); 0x11EE: curveSM2MLKEM768 (OpenSSL 4.0); 0x11EF: MLKEM1024X448 (OpenSSL 4.2); 0x11F0: SecP384r1MLKEM768 */

static inline int hybrid_codepoint_is_provisional(unsigned int cp)
{
    return (cp >= HYBRID_TLS_PRIVATE_USE_MIN && cp <= HYBRID_TLS_PRIVATE_USE_MAX)
        || (cp >= HYBRID_TLS_OQS_EXPERIMENTAL_MIN
            && cp <= HYBRID_TLS_OQS_EXPERIMENTAL_MAX);
}

static inline int hybrid_codepoint_is_iana_assigned(unsigned int cp)
{
    return cp >= HYBRID_TLS_IANA_ASSIGNED_MIN
        && cp <= HYBRID_TLS_IANA_ASSIGNED_MAX;
}

/*
 * Upper bound on the number of TLS groups / sigalgs advertised into a single
 * capability enumeration (issue #45). An unbounded supported_groups /
 * signature_algorithms list bloats every ClientHello and can be rejected or
 * stall a handshake on strict peers, so the advertiser caps the count and logs
 * (via hybrid_log) any surplus. The bound is the exact number of algorithms
 * defined in each master list: the provider can never legitimately advertise
 * more distinct groups/sigalgs than it defines, so the count staying within the
 * table size is the invariant — hitting the cap means a bug (a duplicate or a
 * runaway loop), which is logged rather than emitted. No magic constant: the
 * bound tracks the master lists automatically as they grow.
 */
#define HYBRID_MAX_TLS_GROUPS   HYBRID_KEM_ALG_COUNT
#define HYBRID_MAX_TLS_SIGALGS  HYBRID_SIG_ALG_COUNT

/*
 * Buffer size for holding an algorithm name in tests (incl NUL). Larger than
 * the longest name any master list registers (currently 31 chars); the capture
 * collectors detect and flag truncation so this stays provably sufficient.
 */
#define HYBRID_ALG_NAME_MAX     64

/* Per-algorithm keymgmt dispatch — declared by macro in hybrid_keymgmt.c */
#define DECLARE_HYBRID_KMGMT_EXTERN(name) \
    extern const OSSL_DISPATCH hybrid_##name##_kmgmt_functions[];

/* KEM keymgmt — generated from the master list */
#define HYBRID_KEM_EXTERN_ROW(cf, ...) DECLARE_HYBRID_KMGMT_EXTERN(cf)
HYBRID_KEM_LIST(HYBRID_KEM_EXTERN_ROW, HYBRID_KEM_EXTERN_ROW)
#undef HYBRID_KEM_EXTERN_ROW

/* Signature keymgmt — generated from the master list */
#define HYBRID_SIG_EXTERN_ROW(cf, ...) DECLARE_HYBRID_KMGMT_EXTERN(cf)
HYBRID_SIG_LIST(HYBRID_SIG_EXTERN_ROW)
#undef HYBRID_SIG_EXTERN_ROW

#endif /* HYBRID_PROV_H */
