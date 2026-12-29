# curl ↔ nginx: hybrid-provider as a drop-in for oqsprovider's hybrids

This Docker image runs released **curl** and **nginx** against two OpenSSL
configurations that differ only in `openssl.cnf`:

- **stock** (`openssl-stock.cnf`): default + oqsprovider. oqsprovider serves its
  own hybrid KEM groups, as in a normal OQS setup.
- **hybrid** (`openssl.cnf`): default + hybrid-provider. hybrid-provider serves
  the same group names, using oqsprovider (and others) only as component
  sources underneath.

`interop.sh` checks every group both configurations serve, in all four
client/server pairings, and shows that the two implementations are
interchangeable on the wire. The same image also composes one hybrid group from
three providers at once; see [THREE-PROVIDERS.md](THREE-PROVIDERS.md).

## Prebuilt image

Every change to `main` that can affect the image is published for amd64 and
arm64 (`.github/workflows/demo-images.yml`); tagged as `hyp-3alg`, it runs every
command in these docs as printed:

```sh
docker pull ghcr.io/baentsch/hybrid-provider
docker tag ghcr.io/baentsch/hybrid-provider hyp-3alg
```

`:latest` is the newest `main`, `:sha-<commit>` a given one and `:<version>`
a release. It is the default build below (`UPSTREAM=pinned`); its amd64 variant
needs a CPU with AVX2 (`MLDSA_NATIVE_BACKEND`, under
[Build details](#build-details)). To build it yourself instead:

## Build

From the **repo root** (the image compiles hybrid-provider from the working tree):

```sh
docker build -f integrations/curl-nginx-3alg/Dockerfile -t hyp-3alg .
```

`UPSTREAM` picks which liboqs and oqsprovider to build:

| `UPSTREAM` | liboqs | oqsprovider | use |
|---|---|---|---|
| `pinned` (default) | pinned in [`test/oqs_pins.env`](../../test/oqs_pins.env) | pinned there too | what hybrid-provider is built and tested with; its catalogue (names, OIDs, TLS code points) matches: `interop.sh` should pass. |
| `main` | `main` | `main` | preview of the next releases: `interop.sh` flags groups whose code points they change |

```sh
docker build --build-arg UPSTREAM=main -f integrations/curl-nginx-3alg/Dockerfile -t hyp-3alg-main .
```

`--target perf` builds the perf image instead: the demo image plus Python,
`speed.sh` (`openssl speed` per provider setup), `perf`, `gdb`, `strace` and
liboqs's and wolfCrypt's own benchmarks, on the demo image's layers; see
[Measuring speed](USAGE.md#measuring-speed).

```sh
docker build -f integrations/curl-nginx-3alg/Dockerfile --target perf -t hyp-3alg-perf .
```

The build needs Docker with BuildKit, network access, about 15 GB of free disk
for the build cache and roughly 10 minutes of CPU time: it compiles OpenSSL,
liboqs, wolfSSL, three providers, curl and nginx from source. The resulting
image is about 70 MB (pinned) or 85 MB (main). More build options are under
[Build details](#build-details).

## Try it

```sh
docker run --rm --name hyp hyp-3alg
```

This starts two TLS servers (nginx) in the container, one per configuration:
port 4433 with hybrid-provider, port 4434 with oqsprovider, each offering the
hybrid post-quantum groups it serves. Once both are up, it prints READY and
what to do next; Ctrl-C stops them (`-d` runs them in the background instead).

Then open a shell in the container from a second terminal:

```sh
docker exec -it hyp bash
```

The shell suggests `demo-help`, a one-screen overview of the commands; each
takes `-help`, which ends with an example to try. You're the unprivileged user
`demo`, who also runs the servers; `docker exec -u root -it hyp bash` gives a
root shell.

Steps 1 to 3 show the drop-in; [More to try](#more-to-try) goes further.

**1. See the configuration difference.** It's the whole change:

```sh
diff -u /opt/pq/ssl/openssl-stock.cnf /opt/pq/ssl/openssl.cnf
```

```diff
 [prov_sect]
 default     = default_sect
-oqsprovider = pq_sect
+hybrid      = pq_sect

 [default_sect]
 activate = 1

 [pq_sect]
-module   = /opt/pq/lib64/ossl-modules/oqsprovider.so
+module   = /opt/pq/lib64/ossl-modules/hybrid.so
 activate = 1
+component-providers = default oqsprovider
+component-path      = /opt/pq/lib64/ossl-modules
```

Load `hybrid` instead of `oqsprovider`, and tell it which providers to take the
hybrids' components from. oqsprovider is still there, but only underneath, as
a component source; the application never sees it. The active config the
server uses is the same file (`diff -u /opt/pq/ssl/openssl-stock.cnf
/tmp/hyp/openssl-active.cnf` shows the same four lines).

**2. Run the interop check.**

```sh
interop.sh                          # every group both configs serve
interop.sh p384_hqc3 x448_mlkem768  # or just some
interop.sh -v p384_hqc3             # plus, per pairing, what each side used
```

```
built against: UPSTREAM=pinned liboqs=0.17.0 (53cad90) oqsprovider=a145b4ebac1cff34b8e7884a20f3a49c5e927671 (a145b4e) openssl=openssl-4.1.1

group                    hyb>hyb   hyb>oqs   oqs>hyb   oqs>oqs
p384_hqc3                OK        OK        OK        OK
x448_mlkem768            OK        OK        OK        OK
...
RESULT: 148 OK, 0 FAIL of 148 handshakes
```

Columns are client>server: `hyb>hyb` and `oqs>oqs` are the baselines, the other
two are cross-implementation. Each OK also checks that hybrid-provider ran on
exactly the `hyb` sides. `n/a` means oqsprovider can't negotiate the group even
with itself (none with the pinned pair). A group only one side offers is not
listed: on OpenSSL 4.x oqsprovider withdraws `SecP256r1MLKEM512`, which
hybrid-provider still serves. With `-v`, each pairing
also shows, for client and server, the stack and config, the group that side
actually negotiated, and which provider served it:

```
           hyb>oqs client: hyb stack (openssl-active.cnf)  group=p384_hqc3  via hybrid-provider: EC:P-384@default hqc3@oqsprovider
                   server: oqs stack (openssl-stock.cnf, port 4434)  group=p384_hqc3  via oqsprovider (its own hybrid; no hybrid provider loaded)
```

More in
[USAGE.md](USAGE.md#reading-the-interop-result).

**3. Switch stacks by hand.** Same curl, only `OPENSSL_CONF` changes:

```sh
# hybrid-provider client -> oqsprovider server
OPENSSL_CONF=/tmp/hyp/openssl-active.cnf curl --curves p384_hqc3 \
    --cacert /opt/pq/demo/CA.crt https://localhost:4434/
# oqsprovider client -> hybrid-provider server
OPENSSL_CONF=/opt/pq/ssl/openssl-stock.cnf curl --curves p384_hqc3 \
    --cacert /opt/pq/demo/CA.crt https://localhost:4433/
```

Each server answers with the group it negotiated, e.g.
`negotiated=p384_hqc3 protocol=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384`.

### Where the configs are, and who uses which

| file in the image | config | source in this directory |
|---|---|---|
| `/opt/pq/ssl/openssl-stock.cnf` | **stock**: default + oqsprovider | `openssl-stock.cnf` |
| `/opt/pq/ssl/openssl.cnf` | **hybrid**, as shipped; also the image's default `OPENSSL_CONF` | `openssl.cnf` |
| `/tmp/hyp/openssl-active.cnf` | **hybrid, as in use**, written at container start: identical to `openssl.cnf` by default; with `HYP_STEERING=strict` it adds wolfProvider and the three-provider pins; with `HYP_STEERING=softokn` it is `openssl-softokn.cnf` | (generated) |

| program | `OPENSSL_CONF` | serves / offers the hybrid groups via |
|---|---|---|
| nginx on port **4433** | `/tmp/hyp/openssl-active.cnf` | hybrid-provider |
| nginx on port **4434** | `/opt/pq/ssl/openssl-stock.cnf` | oqsprovider |
| curl in `interop.sh` | `openssl-active.cnf` for `hyb`, `openssl-stock.cnf` for `oqs`, per pairing | either |
| curl and `openssl s_client` in `connect.sh` | `/tmp/hyp/openssl-active.cnf` | hybrid-provider |
| curl, `openssl` typed in your shell | `/opt/pq/ssl/openssl.cnf`, unless you set it | hybrid-provider (same as the 4433 server, by default) |

The nginx configs the entrypoint generates are next to the active one:
`/tmp/hyp/nginx.conf` (4433) and `/tmp/hyp/nginx-oqs.conf` (4434).

### More to try

By default the hybrid server offers every group hybrid-provider can compose,
with components from the default provider and oqsprovider. `HYP_STEERING`, set
with `docker run -e`, takes them from elsewhere; `-e HYP_STEERING=strict` pins
one provider per component for the three-provider group (see
[THREE-PROVIDERS.md](THREE-PROVIDERS.md)).

**4. Second source for ML-KEM: wolfProvider.** hybrid-provider takes each
component from whichever provider the config names, so the ML-KEM half doesn't
have to come from OpenSSL's default provider. `HYP_STEERING=wolfprov` adds two
lines to the active config:

```diff
-component-providers = default oqsprovider
+component-providers = default oqsprovider wolfprov
+alg2-propquery = ?provider=wolfprov
```

```sh
docker run -d --name hyp2 -e HYP_STEERING=wolfprov hyp-3alg
docker exec hyp2 interop.sh -v x25519_mlkem512 | grep 'hyb>oqs client'
#   ... via hybrid-provider: X25519@default MLKEM512@wolfprov
docker run --rm -e HYP_STEERING=wolfprov hyp-3alg interop    # one-shot: 148 OK, 0 FAIL
```

Every ML-KEM half is then served by wolfProvider, and the result against
oqsprovider is the same as by default (148 OK, 0 FAIL with the pinned pair). `?provider=` is a preference: groups whose second component isn't
ML-KEM (Frodo, BIKE, HQC) take it from oqsprovider as before. Two limits in
this image, causes not yet determined:

- the default provider must stay in `component-providers`: without it,
  wolfProvider's ML-KEM can't be fetched in hybrid-provider's component context;
- preferring wolfProvider for the classical half as well (`alg1-propquery`)
  works for P-256/384/521, X25519 and X448, but makes the three brainpool
  hybrids fail.

**5. Keeping oqsprovider loaded.** The drop-in config loads oqsprovider only
into hybrid-provider's private component context (`component-providers`), out
of the application's reach. That keeps its hybrids from colliding with
hybrid-provider's, but it also hides its **non-hybrid** algorithms from
applications (e.g. `falcon512`, the `frodo640aes` TLS group). To offer them,
oqsprovider must load in the application context as well, next to
hybrid-provider. Both then serve the hybrids under the same names, and a
default property query that prefers hybrid-provider decides every such fetch:

```sh
docker run --rm -e HYP_STEERING=cede hyp-3alg interop
```

The change against the stock config (`/opt/pq/ssl/openssl-cede.cnf`):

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
 oqsprovider = pq_sect
+hybrid      = hyb_sect
 ...
+[hyb_sect]
+module   = /opt/pq/lib64/ossl-modules/hybrid.so
+activate = 1
```

Applications keep every algorithm oqsprovider offers (nothing lost in any
category), the hybrids are served by hybrid-provider, and the composites come
on top. The `?` makes it a preference, not a requirement: whatever
hybrid-provider does not serve still comes from the other providers.

The preference is essential. Without it, which of the two providers a fetch
returns is unspecified
([provider(7)](https://docs.openssl.org/master/man7/provider/#note-on-naming-clashes)),
nothing fails, and oqsprovider may serve some or all of the hybrids instead. A
fetch's own query on the same property still takes precedence: an application
that asks for `provider=oqsprovider` gets oqsprovider's.

oqsprovider also has its own switch: with `OQS_CEDE_HYBRIDS=1` in its
environment it withdraws its hybrids altogether. With a config file, that is a
safety net against a forgotten preference; it has to reach every process that
loads the config, though (nginx, for one, clears its workers' environment unless
told otherwise with `env OQS_CEDE_HYBRIDS;`), which is why the demo relies on
the preference. Without a config file, it is the one setting that works for
every program; only the `openssl` command line has an equivalent,
`-propquery ?provider=hybrid` (`noconf.sh` checks it).

**6. Components from a PKCS#11 token.** `HYP_STEERING=softokn` takes the
classical and the ML-KEM component from NSS softokn, a software token with NSS's
own cryptography, through OpenSSL's pkcs11-provider; HQC still comes from
oqsprovider. The token is created in the container at start.

```sh
docker run -d --name hyp3 -e HYP_STEERING=softokn hyp-3alg
docker exec hyp3 connect.sh HQCKEM192MLKEM768X25519 | grep comps
#   comps: X25519@pkcs11 MLKEM768@pkcs11 hqc3@oqsprovider   (client keygen+decaps; server encaps: same)
docker exec hyp3 interop.sh    # 12 OK, 0 FAIL: oqsprovider's hybrids vs the token's halves
```

The configuration, the token and the limits are in [SOFTOKN.md](SOFTOKN.md).

**7. Time an algorithm per provider.** Three providers in the image implement
ML-DSA (the default provider, wolfProvider and mldsa-native-provider), two
ML-KEM (the default provider and wolfProvider). `provider-speed.sh` compares
them with `openssl speed`, on their own or as hybrid-provider's components:

```sh
provider-speed.sh ML-DSA-65 default wolfprov mldsanative
provider-speed.sh p256_mldsa44 hybrid hybrid:mldsanative
```

More in [USAGE.md](USAGE.md#timing-an-algorithm-per-provider).

Stop the servers with Ctrl-C (or `docker rm -f hyp` if started with `-d`), and
the containers of steps 4 and 6 with `docker rm -f hyp2 hyp3`.

Without a shell: `docker run --rm hyp-3alg interop` runs
the same check one-shot and exits with its result.

## Files

| file | purpose |
|------|---------|
| `Dockerfile` | multi-stage build: one shared OpenSSL, liboqs, oqsprovider, wolfProvider, NSS (softokn) and pkcs11-provider, mldsa-native-provider, hybrid-provider, curl, nginx |
| `openssl.cnf` / `openssl-stock.cnf` | the hybrid config and the stock baseline; their `diff` is the whole functional change |
| `openssl-cede.cnf` | keeping oqsprovider loaded next to hybrid-provider (step 5, `HYP_STEERING=cede`) |
| `openssl-softokn.cnf` | components from a PKCS#11 token (step 6, `HYP_STEERING=softokn`) |
| `nginx.conf` | nginx template; the entrypoint fills in the offered groups and port per server, and the response names the negotiated group |
| `entrypoint.sh` | container entrypoint: `server` (default, both nginx servers), `selftest` and `interop` (one-shot), or any other command |
| `interop.sh` | the four-pairing interop check against oqsprovider's own hybrids |
| `connect.sh` | per-group check against the hybrid server: negotiated group from four sources, plus which provider served each component on both ends |
| `hyp-env.sh` | shared paths, active config and group derivation for the scripts |
| `noconf.sh` | opt-in test: what still works with `openssl.cnf` removed (command-line activation only) |
| `provider-speed.sh` | `openssl speed` for one algorithm per provider, or with hybrid-provider's components from that provider ([USAGE.md](USAGE.md#timing-an-algorithm-per-provider)) |
| `speed.sh` | `openssl speed` for hybrid KEMs and signatures per provider setup, with the providers that ran each measurement; perf image only, the front end to [`test/hybrid_speed.py`](../../test/hybrid_speed.py) |
| `demo-help` | the in-container overview the shell's first line points to: the servers, one line per command, doc links |
| `shell-welcome.sh`, `profile-path.sh` | installed as `/etc/bash/hyp-welcome.sh` (one line per interactive shell pointing to `demo-help`) and `/etc/profile.d/hyp-path.sh` (keeps the demo's `PATH` in login shells) |
| `build-wolfprovider-lean.sh` | build time only: lean wolfSSL + wolfProvider build and drift guard |
| [USAGE.md](USAGE.md) | reference: environment variables, scripts, output, interactive use |
| [THREE-PROVIDERS.md](THREE-PROVIDERS.md) | the three-provider group, wolfProvider build, version pins |
| [SOFTOKN.md](SOFTOKN.md) | components from a PKCS#11 token: configuration, token, groups, limits |

## Build details

All versions are `ARG`s at the top of the `Dockerfile` and can be overridden
with `--build-arg`, e.g. `--build-arg NGINX_VERSION=1.29.0`.

- **`UPSTREAM`** (above): `pinned` builds the pair in
  [`test/oqs_pins.env`](../../test/oqs_pins.env), `main` both main branches.
  The refs actually built, with their commits, are recorded in the image at
  `/opt/pq/demo/upstream.txt`, and `interop.sh` prints them.
- **`WOLFPROVIDER_REF`**: the
  [wolfProvider](https://github.com/wolfSSL/wolfProvider) commit (or tag or
  branch) to build; the default is a pinned commit.
- **`MLDSA_NATIVE_PROVIDER_REF`**, **`MLDSA_NATIVE_BACKEND`**: the
  [mldsa-native-provider](https://github.com/baentsch/mldsa-native-provider)
  ref (default: a pinned commit) and its backend: `AUTO` (default) uses mldsa-native's
  assembly on x86_64, which then needs a CPU with AVX2 where the image runs,
  and on AArch64; `PORTABLE` builds plain C.
- **`ENABLE_TRACE=1`** builds OpenSSL with tracing (`OPENSSL_TRACE=…`). Not
  needed to see which provider served a component: hybrid-provider logs that
  itself (`HYBRID_LOG=ops`).

  ```sh
  docker build -f integrations/curl-nginx-3alg/Dockerfile --build-arg ENABLE_TRACE=1 -t hyp-3alg-trace .
  ```

The `Dockerfile` is intentionally close to open-quantum-safe/oqs-demos' `nginx`
and `curl` Dockerfiles. Blocks are marked `### === oqs-demos ===` (kept) or
`### +++ ADDED: … +++` (the hybrid delta). The additions are one shared OpenSSL
install (so nginx, curl and all providers share a libcrypto), the wolfProvider,
NSS, pkcs11-provider, mldsa-native-provider and hybrid-provider builds, and the demo configs and
scripts. Static libraries
are left out of the runtime image. Version pins and their reasons are in
[THREE-PROVIDERS.md](THREE-PROVIDERS.md#version-pins).
