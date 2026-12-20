# curl ↔ nginx demo image: usage

Build the image as in [README.md](README.md#build) (`hyp-3alg`). Then four
commands tell the story; everything after them is reference.

## 1. See interop validated

```sh
docker run --rm hyp-3alg interop
```

The container starts two nginx servers: one where **hybrid-provider** serves
the hybrid groups, one where **oqsprovider** serves its own. curl then connects
in all four client/server combinations, one group at a time:

```
built against: UPSTREAM=pinned liboqs=0.17.0 (53cad90) oqsprovider=4e35abdad7b53fd0f409edceb2ae448a9c2744eb (4e35abd) openssl=openssl-4.1.1

group                    hyb>hyb   hyb>oqs   oqs>hyb   oqs>oqs
p384_hqc3                OK        OK        OK        OK
x25519_mlkem512          OK        OK        OK        OK
...
RESULT: 148 OK, 0 FAIL of 148 handshakes
```

`hyb` = hybrid-provider, `oqs` = oqsprovider, columns are client>server. The two
middle columns are the point: the two implementations of each group are
interchangeable on the wire. `n/a` means oqsprovider can't negotiate that group
even with itself, so there is nothing to compare (see
[Reading the interop result](#reading-the-interop-result)).

Only some groups: `docker run --rm hyp-3alg interop p384_hqc3 x448_mlkem768`.

## 2. See group by group who did what

```sh
docker run --rm -e HYP_VERBOSE=1 hyp-3alg interop p384_hqc3
```

adds, per pairing and side, the stack, the group that side negotiated, and
which provider actually computed it:

```
hyb>oqs client: hyb stack (openssl-active.cnf)  group=p384_hqc3  via hybrid-provider: EC:P-384@default hqc3@oqsprovider
        server: oqs stack (openssl-stock.cnf, port 4434)  group=p384_hqc3  via oqsprovider (its own hybrid; no hybrid provider loaded)
```

Where these accounts come from (curl's and nginx's reports, the servers'
access logs, hybrid-provider's own operation log) is described in
[How the results are established](#how-the-results-are-established).

## 3. See the configuration with and without hybrid-provider

Both configs are in the image; their difference is the entire change:

```sh
docker run --rm hyp-3alg diff /opt/pq/ssl/openssl-stock.cnf /opt/pq/ssl/openssl.cnf
```

```diff
 [prov_sect]
 default     = default_sect
-oqsprovider = pq_sect
+hybrid      = pq_sect
 ...
 [pq_sect]
-module   = /opt/pq/lib64/ossl-modules/oqsprovider.so
+module   = /opt/pq/lib64/ossl-modules/hybrid.so
 activate = 1
+component-providers = default oqsprovider
+component-path      = /opt/pq/lib64/ossl-modules
```

Load hybrid-provider instead of oqsprovider, and name the providers it takes
the components from; oqsprovider stays, but only underneath. The same files
are [`openssl-stock.cnf`](openssl-stock.cnf) and [`openssl.cnf`](openssl.cnf)
in this directory. Which process uses which config:
[README.md](README.md#where-the-configs-are-and-who-uses-which). Writing your
own: the main [USAGE.md](../../USAGE.md#configuration).

## 4. See a three-provider handshake

```sh
docker run --rm hyp-3alg selftest HQCKEM192MLKEM768X25519
```

One TLS group, three components, each from a different provider, all three
pinned in the config:

```
[OK  ] HQCKEM192MLKEM768X25519
         curl=HQCKEM192MLKEM768X25519  s_client=HQCKEM192MLKEM768X25519  server=HQCKEM192MLKEM768X25519  log=HQCKEM192MLKEM768X25519
         comps: X25519@default MLKEM768@wolfprov hqc3@oqsprovider   (client keygen+decaps; server encaps: same)
```

X25519 from OpenSSL's default provider, ML-KEM-768 from wolfProvider, HQC-192
from oqsprovider. Without a group name, `selftest` runs all 10 groups this
pinning allows. How the config does it: [THREE-PROVIDERS.md](THREE-PROVIDERS.md).

---

# Reference

## Running the servers

```sh
docker run -d --name hyp -p 4433:4433 -p 4434:4434 hyp-3alg
# or in the foreground: it ends its start with READY and the next steps; Ctrl-C stops it
docker run --rm -p 4433:4433 -p 4434:4434 hyp-3alg

docker exec hyp interop.sh [-v] [GROUP...]   # = step 1/2, against the running servers
docker exec hyp connect.sh [GROUP...]        # hybrid server only, with per-component provenance
docker exec -it hyp bash                     # explore; demo-help gives an overview

docker logs -f hyp      # one line per request with the negotiated group
docker stop hyp && docker rm hyp
```

| port | server | config |
|------|--------|--------|
| 4433 | hybrid-provider serves the hybrids | `/tmp/hyp/openssl-active.cnf` (the shipped `openssl.cnf`, after `HYP_STEERING`) |
| 4434 | oqsprovider serves its own hybrids | `/opt/pq/ssl/openssl-stock.cnf` |

A client in another container must use the same `HYP_STEERING` /
`HYP_MLKEM_PROVIDER` as the server, so that it offers the same groups:

```sh
docker run --rm --network container:hyp hyp-3alg connect.sh
```

It is a **demonstration/validation image**, not a production server.

## Environment variables

| variable | values | effect |
|----------|--------|--------|
| `HYP_STEERING` | `max` (default), `wolfprov`, `cede`, `strict` (default for `selftest`), `softokn` | how the active config steers the components; see below |
| `HYP_VERBOSE` | `1` | at server start: the config change and every group offered; `interop.sh`: per-side accounts (same as `-v`) |
| `HYP_MLKEM_PROVIDER` | `wolfprov` (default), `default` | `strict` only: the provider the ML-KEM slot is pinned to; falls back to `default` if wolfProvider is missing |
| `HYP_SERVER_GROUPS` | group list (`:` or space separated) | server: offer exactly these instead of the derived list |
| `HYP_PORT` / `HYP_OQS_PORT` | ports (default `4433` / `4434`; `HYP_OQS_PORT=0` = off) | the hybrid-provider and the oqsprovider server |
| `HYP_HOST` | host (default `127.0.0.1`) | client: server to connect to (certificate verified as `localhost`) |
| `HYBRID_LOG` | `ops` (set by the entrypoint) | hybrid-provider's per-operation log, which the checks read; keep it |

`HYP_STEERING` modes:

| mode | active config | groups |
|------|---------------|--------|
| `max` | the shipped `openssl.cnf` unchanged; no pins, each component comes from whichever component provider has it | all whose components exist (44) |
| `wolfprov` | adds wolfProvider to `component-providers` and prefers it for the second slot (`alg2-propquery = ?provider=wolfprov`): ML-KEM from wolfProvider instead of OpenSSL ([README.md](README.md#try-it), step 4) | same as `max` |
| `cede` | `openssl-cede.cnf`: oqsprovider loaded next to hybrid-provider, every fetch preferring hybrid-provider (`default_properties = ?provider=hybrid`, essential; [README.md](README.md#try-it), step 5) | same as `max` |
| `strict` | adds the ML-KEM provider and pins every slot (`alg1` default, `alg2` wolfProvider, `alg3` oqsprovider): the three-provider proof | only those the pinned providers can serve (10) |
| `softokn` | `openssl-softokn.cnf`: pkcs11-provider over NSS softokn, a token created at container start, pins `alg1` and `alg2` to it and `alg3` to oqsprovider ([SOFTOKN.md](SOFTOKN.md)) | only those whose keys the token generates (5) |

In every mode a group is offered only if the hybrid provider generates its key
under the active config; one that it doesn't is left out with a `NOTE:` naming
it.

## Changing the provider split

The split is pure configuration. Add `alg<N>-propquery` lines to `[pq_sect]` in
`/opt/pq/ssl/openssl.cnf` (or mount your own over it) to route a component slot
to a provider, e.g. `alg2-propquery = provider=default`. The providers
available to the components are those in `component-providers`. No rebuild is
needed.

- `provider=<name>` (a **pin**) makes a group disappear when that provider
  can't serve its component.
- `?provider=<name>` (a **preference**) falls back to any provider that has it.
- No line (the default): whichever component provider has it.

See [THREE-PROVIDERS.md](THREE-PROVIDERS.md#how-the-config-does-it).

## Timing an algorithm per provider

`provider-speed.sh ALG SETUP...` runs `openssl speed` for ALG once per setup
and prints one result line each. The algorithm names are those
`openssl list -kem-algorithms -signature-algorithms` prints; each ends with
`@` and the provider that offers it. A provider the shipped config doesn't load
shows its own names with `-provider-path /opt/pq/lib64/ossl-modules -provider
NAME` added.

| setup | ALG comes from |
|-------|----------------|
| `NAME` | the provider NAME (`default`, `wolfprov`, `mldsanative`, `oqsprovider`, `hybrid`, ...), loaded next to the default provider and fetched with `-propquery provider=NAME` |
| `hybrid:NAME` | hybrid-provider, each component from NAME where NAME has it, else from the shipped `component-providers`; a `components:` line names the provider that served each |

For `hybrid:NAME` the script writes `/tmp/hyp/speed-hybrid-NAME.cnf`: the
shipped `openssl.cnf` with NAME added to `component-providers` and every
component slot preferring it (`alg1-propquery = ?provider=NAME`, likewise
`alg2` to `alg4`). Three providers in the image implement ML-DSA (`default`,
`wolfprov`, `mldsanative`), so for example (one local run):

```
$ docker run --rm hyp-3alg provider-speed.sh ML-DSA-65 default wolfprov mldsanative
setup                                                keygen     signs    verify keygens/s    sign/s  verify/s
default                                 ML-DSA-65 0.000094s 0.000219s 0.000063s   10631.2    4576.5   15876.5
wolfprov                                ML-DSA-65 0.000036s 0.000089s 0.000041s   27660.3   11264.8   24567.7
mldsanative                             ML-DSA-65 0.000033s 0.000088s 0.000030s   30685.1   11362.2   33671.0

$ docker run --rm hyp-3alg provider-speed.sh p256_mldsa44 hybrid hybrid:wolfprov hybrid:mldsanative
setup                                                keygen     signs    verify keygens/s    sign/s  verify/s
hybrid                               p256_mldsa44 0.000068s 0.000165s 0.000100s   14694.6    6058.0   10001.2
                        components: EC:P-256@default MLDSA44@default
hybrid:wolfprov                      p256_mldsa44 0.000058s 0.000097s 0.000066s   17209.6   10264.5   15126.7
                        components: EC:P-256@wolfprov MLDSA44@wolfprov
hybrid:mldsanative                   p256_mldsa44 0.000039s 0.000079s 0.000075s   25487.8   12654.7   13310.2
                        components: EC:P-256@default MLDSA44@mldsanative
```

KEMs work the same way (`provider-speed.sh X25519MLKEM768 default wolfprov
hybrid hybrid:wolfprov`). The script turns `cede-to-default` off, so that
hybrid-provider serves the default provider's hybrids too.
`SPEED_SECONDS` (default 1) sets the time per operation.

Composite signatures (`mldsa65_ecdsa_p256`, ...) cannot be timed this way:
`openssl speed` signs a fixed 32-byte input through the API where a composite
takes its 64-byte prehash. The script says so and exits 1.

The perf image's [`speed.sh`](#measuring-speed) does the same with more
checks: it pins components (`hybrid:C1,C2`), verifies that the pinned
providers served them, and compares setups.

## Exploring interactively

```sh
docker exec -it hyp bash            # into the running server container
docker run --rm -it hyp-3alg bash   # or a fresh one without servers
```

The shell opens with one line pointing to `demo-help`, the overview; every
command takes `-help`, with an example to try. Shells
and servers run as the unprivileged user `demo`; use `docker exec -u root` for
root.

| path | what |
|------|------|
| `/opt/pq` | the shared OpenSSL install; `bin/openssl`, `bin/curl` |
| `/opt/pq/lib64/ossl-modules` | provider modules: `hybrid.so`, `oqsprovider.so`, `wolfprov.so`, `pkcs11.so`, `mldsanative.so` |
| `/opt/pq/nss` | NSS: `lib/libsoftokn3.so` (the token) and its libraries, `bin/certutil` |
| `/opt/pq/ssl/openssl.cnf` | the hybrid config as shipped (also `OPENSSL_CONF`) |
| `/opt/pq/ssl/openssl-stock.cnf` | the stock baseline |
| `/tmp/hyp/openssl-active.cnf` | the config in use, after `HYP_STEERING` |
| `/tmp/hyp/nssdb` | `softokn` only: the token's database and its user PIN file (`user.pin`, mode 0600) |
| `/tmp/hyp/server-groups`, `/tmp/hyp/nginx.conf` | offered groups and generated nginx config (hybrid server) |
| `/tmp/hyp/oqs-server-groups`, `/tmp/hyp/nginx-oqs.conf` | the same for the oqsprovider server |
| `/opt/pq/demo/` | demo CA + server cert/key (classical ECDSA P-256), `upstream.txt` |
| `/opt/nginx` | nginx prefix; `conf/nginx-demo.conf` is the template |

Switching stacks is only a different `OPENSSL_CONF`; curl and nginx are
unchanged:

```sh
# client on hybrid-provider, server on oqsprovider
OPENSSL_CONF=/tmp/hyp/openssl-active.cnf curl --curves p384_hqc3 \
    --cacert /opt/pq/demo/CA.crt https://localhost:4434/
# client on oqsprovider, server on hybrid-provider
OPENSSL_CONF=/opt/pq/ssl/openssl-stock.cnf curl --curves p384_hqc3 \
    --cacert /opt/pq/demo/CA.crt https://localhost:4433/
# openssl s_client works the same way
OPENSSL_CONF=/tmp/hyp/openssl-active.cnf openssl s_client -connect 127.0.0.1:4433 \
    -groups HQCKEM192MLKEM768X25519 -CAfile /opt/pq/demo/CA.crt -tls1_3
```

## Without openssl.cnf

```sh
docker run --rm hyp-3alg noconf.sh
```

removes the config, unsets `OPENSSL_CONF`, and asserts what each tool can still
do (exit 0 = every row behaved as listed):

| tool | without the cnf | how / why |
|------|-----------------|-----------|
| `openssl` (`s_client`, `s_server`, `list`, …) | **yes**, full `HQCKEM192MLKEM768X25519` | `-provider-path /opt/pq/lib64/ossl-modules -provider default -provider oqsprovider -provider wolfprov -provider hybrid -propquery ?provider=hybrid`; works on both ends of a handshake. `-propquery` plays the part of `default_properties` in a cnf: without it, which provider serves a group that oqsprovider also has is unspecified |
| curl | **partial** | `curl --engine hybrid` loads that one provider plus `default` into curl's own library context; hybrid groups built from default components work (e.g. `SecP256r1MLKEM512`), but the HQC group does not: no oqsprovider is in curl's context to supply HQC-192 (`failed setting curves list`) |
| nginx | **no** | no directive loads a provider (`ssl_engine` handles ENGINEs only, and `env OPENSSL_CONF` takes effect too late); it refuses to start: `[emerg] SSL_CTX_set1_curves_list("HQCKEM192MLKEM768X25519") failed`. A cnf is required, though `OPENSSL_CONF` can point at any path |

Without the cnf there is no `component-providers` / `alg<N>-propquery`, so
every component is fetched from the application context with no steering.

## Measuring speed

Speed runs in the perf image: the demo image plus Python, the speed scripts
and the profiling tools ([below](#profiling)), built on the demo image's layers
(from the repo root; a build without `--target` is the demo image, as before):

```sh
docker build -f integrations/curl-nginx-3alg/Dockerfile --target perf -t hyp-3alg-perf .
docker run --rm hyp-3alg-perf speed X25519MLKEM768 SecP384r1MLKEM1024 \
    -s default -s wolfprov -s hybrid -s hybrid:wolfprov,wolfprov -s @strict
```

runs `openssl speed` for each algorithm under each setup and says which
providers ran it. An excerpt (one local run, `-t 1`, OpenSSL 4.1.1,
oqsprovider 4e35abd, liboqs 0.17.0):

```
X25519MLKEM768                        keygen/s          encaps/s          decaps/s
  default                         17592 (1.00)      13969 (1.00)      18668 (1.00)
                              ran as: default (mandatory -propquery provider=default)
  wolfprov                        41351 (2.35)      21161 (1.51)      24547 (1.31)
                              ran as: wolfprov (mandatory -propquery provider=wolfprov)
  hybrid                          17178 (0.98)      13779 (0.99)      18704 (1.00)
                              ran as: hybrid-provider: X25519@default MLKEM768@default
  hybrid:wolfprov,wolfprov        24742 (1.41)      15804 (1.13)      20277 (1.09)
                              ran as: hybrid-provider: X25519@wolfprov MLKEM768@wolfprov
  @strict                         17254 (0.98)      13976 (1.00)      18576 (1.00)
                              ran as: not hybrid-provider (another provider in this config)

SecP384r1MLKEM1024                    keygen/s          encaps/s          decaps/s
  default                          1376 (1.00)        739 (1.00)       1433 (1.00)
                              ran as: default (mandatory -propquery provider=default)
  wolfprov                        17752 (12.90)       9375 (12.68)      13742 (9.59)
                              ran as: wolfprov (mandatory -propquery provider=wolfprov)
  hybrid                           1444 (1.05)        749 (1.01)       1449 (1.01)
                              ran as: hybrid-provider: EC:P-384@default MLKEM1024@default
  hybrid:wolfprov,wolfprov        13101 (9.52)       4545 (6.15)       4181 (2.92)
                              ran as: hybrid-provider: EC:P-384@wolfprov MLKEM1024@wolfprov
  @strict                          1390 (1.01)        697 (0.94)       1401 (0.98)
                              ran as: not hybrid-provider (another provider in this config)
```

The ratios compare each setup with the first one that measured the algorithm.
`speed.sh` is the perf image's front end to the repository's
[`test/hybrid_speed.py`](../../TESTING.md#openssl-speed-per-provider-setup-testhybrid_speedpy),
which describes the setups, `-c` (each component timed alone), how each result
is attributed and when a line shows `n/a`; `speed.sh -h` lists the options.
The demo passes its own OpenSSL and provider modules, and the shipped
`openssl.cnf`'s `component-providers` (`default oqsprovider`) for the `hybrid`
setups. A pin adds its provider to those.

| setup (`-s`) | config | the hybrid comes from |
|--------------|--------|-----------------------|
| `default`, `oqsprovider`, `wolfprov`, `mldsanative` | the default provider and the named one, loaded together | the named provider |
| `hybrid`, `hybrid:C1,C2[,C3]` | the default provider and hybrid-provider, components as shipped, `Ci` pinned | hybrid-provider |
| `@max`, `@wolfprov`, `@strict` | the `HYP_STEERING` config, unchanged | whichever provider that config's fetch picks |
| `@cede` | as above | `FAIL`: `openssl speed` refuses a config that loads more KEMs than it can collect, and oqsprovider plus hybrid-provider offer more |
| `@softokn` | not available | `openssl speed` generates keys in a loop, and pkcs11-provider keeps every generated key pair on the token |

The `hybrid` setups turn off `cede-to-default`, so that hybrid-provider serves
the default provider's hybrids (`X25519MLKEM768`, …) too. The `@` configs keep
it on, so there the default provider runs them, as in `@strict` above.

### Profiling

The perf image also has `perf`, `gdb` and `strace`, and the primitives' own
benchmarks, built against the demo's libraries:

| tool | what it times |
|------|---------------|
| `speed_kem`, `speed_sig` | liboqs (the library oqsprovider wraps): `speed_kem -d 1 ML-KEM-768`, `--algs` for the names |
| `wolfcrypt-benchmark` | wolfCrypt (the library wolfProvider wraps): `wolfcrypt-benchmark -ecc -p384`, `-?` for the options |

`speed --wrap CMD` runs every timed `openssl speed` command under `CMD`. In
`CMD`, `{run}` becomes `ALG.CONFIG.N`, so that a tool writing to a file it is
given (`perf -o`, `strace -o`) writes one file per run: `CONFIG` is `setup-0`
for the first `-s`, `setup-1` for the second, …, or `comp-PROVIDER` for a
component timed alone (`-c`); `N` counts the runs of `-r`. `CMD` runs in one
new directory per invocation, `--wrap-dir DIR` (default
`hybrid_speed-wrap-DATE-TIME`), so those files land there, next to
`{run}.out`, each wrapped run's full output (for a tool that only prints); the
end of the run says how many files it holds. `--print-cmd` prints each command
with the config it runs under, to run it by hand. Wrapped rates are not
comparable with unwrapped ones.

The examples write to `out/` (from the repo root or anywhere else):

```sh
mkdir -p out && chmod 777 out
```

Where the time goes, wolfProvider's own hybrid (`setup-0`) next to
hybrid-provider's with wolfProvider's components (`setup-1`). `perf` needs root
and the `PERFMON` capability; read the profiles in the image:

```sh
docker run --rm --user root --cap-add PERFMON -v "$PWD/out:/out" -w /out hyp-3alg-perf \
    speed SecP384r1MLKEM1024 -s wolfprov -s hybrid:wolfprov,wolfprov \
    --wrap 'perf record -o {run}.perf' --wrap-dir p384
for n in 0 1; do
    docker run --rm --user root -v "$PWD/out:/out" -w /out hyp-3alg-perf \
        perf report -i p384/SecP384r1MLKEM1024.setup-$n.1.perf --stdio --sort dso,sym --percent-limit 1
done
```

Call graphs (`perf record -g` or `--call-graph dwarf`) stop in the libraries'
assembly, which has no unwind information, so the callers' shares come out too
small; compare flat profiles instead. A flat profile takes about 1.5 MB per run
(the default `-t 3`).

Hardware counters, the default provider's hybrid next to hybrid-provider's
(`perf stat` prints them, so they land in `{run}.out`):

```sh
docker run --rm --user root --cap-add PERFMON -v "$PWD/out:/out" -w /out hyp-3alg-perf \
    speed X25519MLKEM768 -s default -s hybrid \
    --wrap 'perf stat -e cycles,instructions,cache-misses' --wrap-dir counters
grep -E 'cycles|instructions|misses' out/counters/*.out
```

System calls, as the demo user (no root, no `PERFMON`): a count per call, and
every file a run opens (its config, the OpenSSL libraries and provider modules
it loads):

```sh
docker run --rm -v "$PWD/out:/out" -w /out hyp-3alg-perf \
    speed X25519MLKEM768 -s hybrid --wrap 'strace -f -c -o {run}.strace' --wrap-dir syscalls
docker run --rm -v "$PWD/out:/out" -w /out hyp-3alg-perf \
    speed X25519MLKEM768 -s hybrid -t 1 --wrap 'strace -f -e trace=%file -o {run}.files' --wrap-dir files
grep -v ENOENT out/files/X25519MLKEM768.setup-0.1.files
```

A debugger, in a shell in the container (the configs `--print-cmd` names live
in the container's `/tmp`): keep the printed command, then run it under `gdb`,
here stopping where hybrid-provider decapsulates a key-exchange component:

```sh
docker run --rm -it hyp-3alg-perf bash
cmd=$(speed.sh SecP384r1MLKEM1024 -s hybrid:wolfprov,wolfprov -t 1 --print-cmd 2>&1 >/dev/null \
      | sed -n 's/^hybrid_speed.py: \(env .*\)/\1/p' | head -1)
echo "$cmd"
gdb -ex 'set breakpoint pending on' -ex 'break decap_keyexchange' -ex run --args $cmd
cat /tmp/hybrid_speed.*/setup-0.cnf     # the setup's config
```

A primitive alone, in its library and through its provider: HQC at level 3 in
liboqs (`HQC-3`) and in oqsprovider (`hqc3`; the demo's oqsprovider leaves
ML-KEM to the default provider), ML-KEM-768 in the default provider and wolfProvider, ML-DSA-65
in the default provider, wolfProvider and mldsa-native-provider, and P-384 in wolfCrypt (key
agreement, ECDSA):

```sh
docker run --rm hyp-3alg-perf speed_kem -d 1 HQC-3                # liboqs; --algs for the names
docker run --rm hyp-3alg-perf speed hqc3 -s oqsprovider
docker run --rm hyp-3alg-perf speed ML-KEM-768 -s default -s wolfprov
docker run --rm hyp-3alg-perf speed ML-DSA-65 -s default -s wolfprov -s mldsanative
docker run --rm hyp-3alg-perf speed p256_mldsa44 -s hybrid -s hybrid:default,wolfprov -s hybrid:default,mldsanative   # ML-DSA half per provider
docker run --rm hyp-3alg-perf wolfcrypt-benchmark -ecc -p384
```

## The scripts

Each takes `-help` (also `-h`, `--help`): what it does and an example to try.

| script | run as | what it does |
|--------|--------|--------------|
| `entrypoint.sh` | container entrypoint | `server` (default): builds the active config, derives the groups, runs both nginx servers. `selftest [GROUP...]`: hybrid server in the background plus `connect.sh`, exits with its result. `interop [-v] [GROUP...]`: both servers plus `interop.sh`, likewise. `speed [ARGS]`: `speed.sh`, no servers (perf image). Anything else is run as given (`noconf.sh`, `bash`, `diff`, …). |
| `interop.sh` | `docker exec <container> interop.sh [-v] [GROUP...]` | four-pairing interop check against oqsprovider's own hybrids |
| `connect.sh` | `docker exec <container> connect.sh [GROUP...]` | hybrid server only: every group with curl and `openssl s_client`, with per-component provenance |
| `hyp-env.sh` | sourced by the others | shared paths, the active config, the group derivation |
| `noconf.sh` | `docker run --rm hyp-3alg noconf.sh` | what works without `openssl.cnf` |
| `provider-speed.sh` | `docker run --rm hyp-3alg provider-speed.sh ALG SETUP...` | the simple one: `openssl speed` for one algorithm under each provider setup you name ([Timing an algorithm per provider](#timing-an-algorithm-per-provider)) |
| `speed.sh` | `docker run --rm hyp-3alg-perf speed ALG... [-s SETUP]...` (perf image) | the thorough one: several algorithms under several provider setups, with ratios and a check of which provider ran each part ([Measuring speed](#measuring-speed)) |
| `demo-help` | by hand | the in-container overview |
| `build-wolfprovider-lean.sh` | build time only | compiles wolfSSL + wolfProvider against the shared OpenSSL |

---

# How the results are established

This section is for readers who want to know why an `OK` can be trusted.

## What the servers offer

At start the entrypoint derives the group list from what is actually loaded;
nothing is hardcoded. The hybrid server offers every TLS group available under
its config that hybrid-provider contributes: those that disappear when the
`hybrid` line is removed from the config. Groups OpenSSL's default provider
serves natively are left to it (cede-to-default) and not part of the demo. The
oqsprovider server offers the subset oqsprovider also serves.

The startup output (`docker logs hyp`) ends with a READY block: each port with
its number of groups, the `docker exec` command into the container, and how to
stop it. The group lists are in `/tmp/hyp/server-groups` and
`/tmp/hyp/oqs-server-groups`. With `HYP_VERBOSE=1` the start also prints the
steering, the `diff` between the stock and the active config, and the offered
groups; a `*` marks names the stock config also offers, i.e. oqsprovider's own
hybrids that hybrid-provider serves here instead.

Every handshake is logged in nginx's `kem` access-log format, to stdout and to
`/opt/nginx/logs/kem-access.log`:

```
uri=/kem/HQCKEM192MLKEM768X25519?id=7936cd0b2af6 curve=HQCKEM192MLKEM768X25519 protocol=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 client=127.0.0.1 time=...
```

The response body also carries `negotiated=<group>` (nginx's `$ssl_curve`), so
any client can see the server's view of the handshake.

## Evidence used by interop.sh

For each group and pairing, curl offers **only** that group, with a random
request id. A pairing is OK when:

| check | evidence |
|-------|----------|
| negotiated | curl's own `SSL connection using TLSv1.3 / … / <group>` and the server's `negotiated=<group>` both name the group |
| right stacks | hybrid-provider ran on exactly the `hyb` sides: its `HYBRID_LOG=ops` lines appear for a `hyb` client (`keygen`) and a `hyb` server (`encapsulate`), and never for an `oqs` side |
| logged | the serving nginx's access log has this exact request id (same container only) |

The `-v` accounts are these same pieces: the group each side reported, and for
a `hyb` side the components and providers from hybrid-provider's log line
(e.g. `EC:P-384@default hqc3@oqsprovider`). An `oqs` side shows `via
oqsprovider` because hybrid-provider is not loaded there at all, and the check
above confirms it produced no log line. After a failed handshake, the client
line shows the key share it offered and the server line `<none: handshake
failed>`.

hybrid-provider's operation log is described in the main
[USAGE.md](../../USAGE.md#which-provider-served-it-hybrid_logops).

## Reading the interop result

- `hyb>hyb` and `oqs>oqs` are baselines; `hyb>oqs` and `oqs>hyb` show that the
  two implementations of the same group name are interchangeable.
- **`n/a`**: oqsprovider's `oqs>oqs` baseline fails, so its pairings can't be
  judged. Typically it lists the group but doesn't enable it for TLS
  (`openssl list -tls-groups` shows implemented, not negotiable groups; e.g.
  the BIKE-L1 hybrids in oqsprovider 0.12.0; none with the pinned pair). Not a failure; a failing
  `hyb>hyb` always is.
- **A failing cross pairing with both baselines OK** usually means the two
  stacks assign **different TLS code points** to the same name; each server
  then sees a key share it doesn't recognize (`no suitable key share` in its
  log).
- `interop.sh` first prints which liboqs and oqsprovider the image contains
  (`/opt/pq/demo/upstream.txt`), a build choice (`UPSTREAM`, see
  [README.md](README.md#build)): with `release` (default) every shared group
  should pass; with `main`, failing cross pairings preview what the next
  oqsprovider release will change.

## Evidence used by connect.sh (and selftest)

For each group of the hybrid server, `connect.sh` offers only that group and
checks the negotiated group from independent sources:

| source | evidence |
|--------|----------|
| `curl` | curl's own `SSL connection using TLSv1.3 / … / <group>` |
| `s_client` | `Negotiated TLS1.3 group: <group>` from `openssl s_client` |
| `server` | nginx's `$ssl_curve`, echoed in the response body |
| `log` | nginx's access-log line for this exact request id; `n/a` from another container |

The `comps:` line comes from hybrid-provider's own log and names the provider
that **actually** ran each component, on both sides: curl's `keygen` and
`decapsulate`, and nginx's `encapsulate` for this handshake (read from
`/tmp/hyp/server.log`; `n/a` from another container). A missing line means
hybrid-provider did not run that side, so the lines also prove that it served
the group itself. Components are listed in slot order and compared with the
`alg<N>-propquery` lines in the active config:

- **pin** (`provider=<name>`, as `strict` writes): a component from any other
  provider is a FAIL.
- **preference** (`?provider=<name>`): a component that preferred provider
  lacks comes from another one; the group is reported as `OK*`, with a note.
- **none** (`max`): the components are only reported.

A group is OK when every available source reports exactly the offered group
and the provenance lines are present and consistent with the pins. The server
must keep `HYBRID_LOG=ops` (the entrypoint sets it); without it the server side
can't be proven and every group fails.

## Caveats

- The HQC groups' TLS code points (e.g. `0xfefe` for `HQCKEM192MLKEM768X25519`)
  are **provisional / private-use** (draft-preussmattsson), not IANA
  assignments: fine for this closed setup, not for interop with other stacks.
- The server certificate is a throwaway classical ECDSA P-256 cert; the KEM
  group is independent of the certificate signature algorithm.
- This image is for demonstration and validation only.
