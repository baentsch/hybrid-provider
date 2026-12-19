#!/usr/bin/env python3
#
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
"""`openssl speed` for hybrid KEMs and signatures, per provider setup, with the
providers that actually ran each measurement.

Setups (-s, repeatable):
  PROVIDER           the provider that serves the hybrid: hybrid, default, or a
                     module in MODULE_DIR (oqsprovider, wolfprov)
  hybrid:C1,C2[,C3]  hybrid-provider with component i from provider Ci (default
                     or a module in MODULE_DIR; * = no pin)
  @NAME              the config NAME.cnf in SPEED_CNF_DIR, as is
Without -s: every provider module that offers at least one ALG.

Environment (the names test/hybrid_scenarios.sh uses):
  OPENSSL_BIN          the openssl binary (default: .local/bin/openssl of this
                       checkout)
  OPENSSL_LIBPATH      prepended to LD_LIBRARY_PATH (default: .local/lib64 of
                       this checkout)
  MODULE_DIR           the provider modules, hybrid and the others (default:
                       build/ of this checkout); also the component-path
  SOEXT                the module suffix (default: dll on Windows, else so)
  COMPONENT_PROVIDERS  component-providers of the hybrid setups (default: none,
                       the components come from the application's context;
                       with pins, default plus the pinned ones)
  SPEED_CNF_DIR        where @NAME finds NAME.cnf (default: .)
  SPEED_LABEL          printed first, e.g. the versions of the providers

Each setup is a config of its own: the default provider plus the one that
serves the hybrid, or a given config (@NAME). PROVIDER setups fetch with a
mandatory -propquery provider=PROVIDER, so whatever ran came from that
provider. For hybrid-provider, a short run with HYBRID_LOG=ops before the
measurement names the provider of every component, and a setup whose
components did not come from the pinned providers FAILs. The ratios compare
each setup with the first one that measured the algorithm.

n/a: the setup does not offer the name; a pinned provider does not have the
component or does not generate its key; the signature takes another input
than the fixed 32 bytes openssl speed signs (the composites' SHA-512 prehash).

FAIL when openssl speed refuses the config: before it looks at the names asked
for, it collects every KEM and signature the config loads into fixed-size
tables (MAX_KEM_NUM in apps/speed.c, 111 KEMs; MAX_SIG_NUM, 111 or 256
signatures depending on the release) and stops when they overflow, as
oqsprovider plus hybrid-provider in one context do. The setup then measures
nothing, whatever it offers.

hybrid-provider cedes the default provider's own hybrids (X25519MLKEM768 and
the like) to it by default (cede-to-default). The hybrid setups turn that off
so the two can be compared; an @NAME config keeps its setting.

Components (-c), for the lines hybrid-provider ran: a post-quantum part
through openssl speed's KEM or signature timing, pinned with -propquery to the
provider the log names. X25519, X448 and the P-curves of a KEM through speed's
DHKEM of that curve: keygen, encaps (keygen + derive) and decaps (derive), each
with DHKEM's small KDF on top. ECDSA, EdDSA and RSA sign and verify, and the
derive alone (decaps) of a curve without a DHKEM from that provider (brainpool,
or a provider that offers key exchange only), through speed's own timing of
them: it takes no -propquery, so it runs under a config whose
default_properties require the provider. The RSA size comes from the
algorithm's name (rsa3072). A part speed cannot time is "-", and its column
has no sum. Lines another provider ran have no
components to time: its own implementation.

Profiling and debugging: --print-cmd prints every timed openssl speed command
to stderr, with the OPENSSL_CONF and LD_LIBRARY_PATH it runs under, ready to
run on its own (under gdb, valgrind, ...); it keeps the work directory, where
those configs are. --keep keeps the work directory without printing.
--wrap CMD runs every timed command under CMD, split as a shell would, with
{run} replaced by ALG.CONFIG.N (the config of a setup, setup-0 for the first,
or of a component's provider, comp-wolfprov; N counts -r), so that a tool
writes one file per run, e.g.
  --wrap 'perf record -o {run}.perf'   --wrap 'strace -f -c -o {run}.strace'
CMD runs in one new directory per invocation, --wrap-dir DIR (default
hybrid_speed-wrap-DATE-TIME), so its relative file names land there, next to
{run}.out: each wrapped run's full output, CMD's and openssl speed's, for a
tool that only prints (perf stat, strace -c without -o). The end of the run
says how many files it holds. Wrapped rates are not comparable with unwrapped
ones. The short probe runs are never wrapped.
Every openssl run gets OPENSSL_CONF and LD_LIBRARY_PATH on its own command
line (env VAR=... openssl ...), so CMD runs without them, and a tool linked
against another libcrypto does not load the setup's providers. The rest of
the environment (OQS_CEDE_HYBRIDS, HYBRID_CEDE_TO_DEFAULT, ...) passes
through to CMD and openssl unchanged; HYBRID_LOG is set for the probe runs
only.

Not available: pkcs11-provider, as a setup or in an @NAME config. openssl speed
generates keys in a loop, and pkcs11-provider keeps each generated key pair on
the token.

Exit status: 0 if every setup measured each ALG or does not offer it and at
least one measured something; 1 otherwise.
"""

import argparse
import os
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

ME = Path(sys.argv[0]).name
PROJECT_DIR = Path(__file__).resolve().parent.parent

# Absolute, as wrapped runs (--wrap) run in their own directory.
OPENSSL_BIN = os.path.abspath(os.environ.get("OPENSSL_BIN") or PROJECT_DIR / ".local/bin/openssl")
OPENSSL_LIBPATH = ":".join(os.path.abspath(d) for d in os.environ.get(
    "OPENSSL_LIBPATH", str(PROJECT_DIR / ".local/lib64")).split(":") if d)
MODULE_DIR = os.path.abspath(os.environ.get("MODULE_DIR") or PROJECT_DIR / "build")
SOEXT = os.environ.get("SOEXT") or ("dll" if os.name == "nt" or sys.platform == "cygwin" else "so")
COMPONENT_PROVIDERS = os.environ.get("COMPONENT_PROVIDERS", "").split()
SPEED_CNF_DIR = Path(os.environ.get("SPEED_CNF_DIR") or ".")
SPEED_LABEL = os.environ.get("SPEED_LABEL", "")

TOKEN_NOTE = "generated keys stay on the token"

# openssl speed's output (-mr): "+DTP:ALG:OP:..." names each operation it
# times, "+R..." reports a run, "+F<n>:INDEX:..." the rates.
DTP = re.compile(r"^\+DTP:[^:]*:([^:]*):", re.M)
RESULT = re.compile(r"^\+R", re.M)
RATES = re.compile(r"^\+F\d+:(.*)$", re.M)
# HYBRID_LOG=ops: "hybrid: OP NAME: COMPONENT@PROVIDER ..."
OPS_LOG = re.compile(r"^hybrid: ([a-z]+) [^ :]*: (.*)$", re.M)
# a component fetch from a pinned provider that lacks it
TOO_MANY = re.compile(r"^Too many .*$", re.M)   # openssl speed's tables overflow
MISSING = re.compile(r"Algorithm \(([^ ]*) : [0-9]*\), Properties \(provider=([^)]*)\)")


class SetupError(Exception):
    pass


def openssl_cmd(args, cnf, log=False, wrap=()):
    """The command line for openssl ARGS: under config CNF, OPENSSL_LIBPATH
    first in the library path, HYBRID_LOG=ops if LOG, all set through env, so
    a WRAP command before it runs without them."""
    own = [f"OPENSSL_CONF={cnf}"]
    if log:
        own.append("HYBRID_LOG=ops")
    if OPENSSL_LIBPATH:
        rest = os.environ.get("LD_LIBRARY_PATH")
        own.append(f"LD_LIBRARY_PATH={OPENSSL_LIBPATH}" + (f":{rest}" if rest else ""))
    return [*wrap, "env", *own, OPENSSL_BIN, *args]


def openssl(args, cnf, log=False, wrap=(), cwd=None):
    """Run openssl_cmd() (in directory CWD); return its stdout and stderr
    together (openssl speed writes its lines to either, depending on the
    OpenSSL version)."""
    env = {k: v for k, v in os.environ.items() if k not in ("OPENSSL_CONF", "HYBRID_LOG")}
    return subprocess.run(openssl_cmd(args, cnf, log, wrap), env=env, cwd=cwd,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout


def provider_ok(name):
    """A loadable module, not pkcs11-provider."""
    if name == "pkcs11":
        raise SetupError(f"pkcs11 is not available here ({TOKEN_NOTE})")
    if name != "default" and not Path(MODULE_DIR, f"{name}.{SOEXT}").exists():
        raise SetupError(f"no provider module {MODULE_DIR}/{name}.{SOEXT}")


def setup_cnf(spec, cnf, steer=False):
    """Write CNF, the config for SPEC; return the provider the measurement
    pins with -propquery (None for @NAME). STEER: the config's
    default_properties require that provider too, for the openssl speed
    timings that take no -propquery."""
    if spec.startswith("@"):
        given = SPEED_CNF_DIR / f"{spec[1:]}.cnf"
        if not given.is_file():
            raise SetupError(f"no config {given} for {spec} (SPEED_CNF_DIR)")
        if f"/pkcs11.{SOEXT}" in given.read_text():
            raise SetupError(f"{spec} loads pkcs11-provider, not available here ({TOKEN_NOTE})")
        shutil.copy(given, cnf)
        return None
    prov, _, pins = spec.partition(":")
    if pins and prov != "hybrid":
        raise SetupError(f"component pins need hybrid:..., got {spec}")
    provider_ok(prov)
    lines = ["openssl_conf = osslcfg", "", "[osslcfg]", "providers = prov_sect",
             *(["alg_section = alg_sect", "", "[alg_sect]", f"default_properties = provider={prov}"]
               if steer else []),
             "", "[prov_sect]", "default = default_sect"]
    if prov != "default":
        lines.append(f"{prov} = sp_sect")
    lines += ["", "[default_sect]", "activate = 1"]
    if prov != "default":
        lines += ["", "[sp_sect]", f"module = {MODULE_DIR}/{prov}.{SOEXT}", "activate = 1"]
    if prov == "hybrid":
        cps, pin_lines = list(COMPONENT_PROVIDERS), []
        for slot, comp in enumerate(pins.split(",") if pins else [], 1):
            if comp == "*":
                continue
            provider_ok(comp)
            if comp == "hybrid":
                raise SetupError("hybrid cannot be its own component")
            # a pinned provider goes into the private component context, with
            # default for the slots left unpinned
            cps = cps or ["default"]
            if comp not in cps:
                cps.append(comp)
            pin_lines.append(f"alg{slot}-propquery = provider={comp}")
        if cps:
            lines += [f"component-providers = {' '.join(cps)}", f"component-path = {MODULE_DIR}"]
        lines += ["cede-to-default = no", *pin_lines]
    Path(cnf).write_text("\n".join(lines) + "\n")
    return prov


def propquery(prov):
    return ["-propquery", f"provider={prov}"] if prov else []


def ran_as(log):
    """Who ran it, from the HYBRID_LOG=ops lines: one account if every
    operation used the same components, else one per operation."""
    accounts = sorted({f"{op}: {comps}" for op, comps in OPS_LOG.findall(log)})
    if not accounts:
        return None
    if len({a.split(": ", 1)[1] for a in accounts}) == 1:
        return "hybrid-provider: " + accounts[0].split(": ", 1)[1]
    return "hybrid-provider: " + "; ".join(accounts)


def pins_hold(spec, log):
    """Every pinned slot's component came from its provider."""
    if not spec.startswith("hybrid:"):
        return True
    logged = [comps.split() for _, comps in OPS_LOG.findall(log)]
    for slot, comp in enumerate(spec.split(":", 1)[1].split(","), 1):
        if comp == "*":
            continue
        got = {c[slot - 1].rpartition("@")[2] for c in logged if len(c) >= slot}
        if got and got != {comp}:
            return False
    return True


def module_names():
    """The provider modules by the name a config loads them under: a module
    that a symlink points to (libwolfprov.so <- wolfprov.so) under the
    symlink's name."""
    files = sorted(Path(MODULE_DIR).glob(f"*.{SOEXT}"))
    linked = {f.resolve() for f in files if f.is_symlink()}
    return [f.name[:-len(SOEXT) - 1] for f in files
            if f.is_symlink() or f.resolve() not in linked]


def listed_names(cnf, prov):
    """The names of every KEM and signature PROV offers under CNF, one list of
    aliases per algorithm."""
    out = openssl(["list", "-kem-algorithms", "-signature-algorithms"], cnf)
    return [[n for n in re.sub(r"[{} ]", "", m).split(",") if n]
            for m in re.findall(rf"^ *(.*) @ {re.escape(prov)}$", out, re.M)]


@dataclass
class Speed:
    """openssl speed runs for one config, -t seconds each, the median of -r."""
    seconds: int
    repeat: int
    work: Path
    wrap: list = ()            # --wrap, split
    wrap_dir: Path = None      # where wrapped runs run and write
    print_cmd: bool = False    # --print-cmd
    comp_cnfs: dict = field(default_factory=dict)   # provider: (pinned, steered)

    def run(self, cnf, prov, alg, n=1):
        """One timed openssl speed run (the N-th of -r) of ALG under CNF."""
        args = ["speed", "-mr", "-seconds", str(self.seconds), *propquery(prov), alg]
        run = f"{re.sub(r'[^A-Za-z0-9_-]', '_', alg)}.{Path(cnf).stem}.{n}"
        wrap = [w.replace("{run}", run) for w in self.wrap]
        if self.print_cmd and n == 1:
            sys.stdout.flush()
            print(f"{ME}: {shlex.join(openssl_cmd(args, cnf, wrap=wrap))}", file=sys.stderr)
        out = openssl(args, cnf, wrap=wrap, cwd=self.wrap_dir if wrap else None)
        if wrap:
            (self.wrap_dir / f"{run}.out").write_text(out)
        return out

    def rates(self, cnf, prov, alg, skip=1):
        """The medians of the rates in openssl speed's first "+F<n>:" line,
        past its first SKIP fields (an index for KEMs and signatures; an index
        and a size for the others) and any name in it. The line numbers and
        the name differ between OpenSSL versions. None if a run gave none."""
        runs = []
        for n in range(1, self.repeat + 1):
            m = RATES.search(self.run(cnf, prov, alg, n))
            if not m:
                return None
            runs.append([float(f) for f in m.group(1).split(":")[skip:]
                         if re.fullmatch(r"[0-9.]+", f)])
        return [statistics.median_low(col) for col in zip(*runs)]

    def name_for(self, cnf, prov, name):
        """The name openssl speed takes for NAME: NAME or one of its aliases
        (speed takes one name per algorithm, and which one differs between
        OpenSSL versions). None if it takes none."""
        def takes(cand):
            return DTP.search(openssl(["speed", "-testmode", "-mr", *propquery(prov), cand], cnf))

        if takes(name):
            return name
        aliases = next((a for a in listed_names(cnf, prov)
                        if name.casefold() in (n.casefold() for n in a)), [])
        return next((a for a in aliases if not re.fullmatch(r"[0-9.]*", a) and takes(a)), None)

    def timed(self, cnf, prov, name):
        """KEM or signature NAME's three rates from PROV, under the name
        openssl speed takes for it."""
        sname = self.name_for(cnf, prov, name)
        return self.rates(cnf, prov, sname) if sname else None

    def component(self, name, prov, kind, alg):
        """Rates of component NAME (as the hybrid-provider log names it) from
        PROV for the hybrid's three operations (kem: keygen encaps decaps;
        sig: keygen sign verify), None where openssl speed cannot time one;
        and a note."""
        cannot = [None] * 3
        if prov not in self.comp_cnfs:
            cnfs = (self.work / f"comp-{prov}.cnf", self.work / f"comp-{prov}-steered.cnf")
            try:
                setup_cnf(prov, cnfs[0])
                setup_cnf(prov, cnfs[1], steer=True)
            except SetupError:
                return cannot, f"cannot configure {prov}"
            self.comp_cnfs[prov] = cnfs
        cnf, steered = self.comp_cnfs[prov]
        # dhkem: speed's DHKEM of the curve (takes -propquery); legacy: speed's
        # own ECDH/ECDSA/EdDSA/RSA timing (takes none, so it runs steered)
        dhkem = legacy = None
        if name in ("X25519", "X448"):
            dhkem, legacy = name, "ecdh" + name.lower()
        elif m := re.fullmatch(r"EC:P-(256|384|521)", name):
            dhkem, legacy = f"ECP-{m[1]}", f"p{m[1]}"
        elif m := re.fullmatch(r"EC:brainpoolP(.*)", name):
            legacy = f"brp{m[1]}"
        elif name in ("ED25519", "ED448"):
            legacy = name.lower()
        elif name == "RSA" and (m := re.search(r"rsa(\d+)", alg)):
            legacy = f"rsa{m[1]}"

        if kind == "kem":
            if dhkem and (r := self.timed(cnf, prov, dhkem)):
                return r, f"DHKEM {dhkem}, incl. its KDF"
            if dhkem or legacy:
                ecdh = legacy if legacy and legacy.startswith("ecdh") else f"ecdh{legacy}"
                if legacy and (r := self.rates(steered, None, ecdh, skip=2)):
                    return [None, None, r[0]], "derive only"
                return cannot, f"openssl speed cannot time it from {prov}"
            if r := self.timed(cnf, prov, name):
                return r, ""
            return cannot, f"openssl speed cannot time it from {prov}"

        if not legacy:
            if r := self.timed(cnf, prov, name):
                return r, ""
            return cannot, f"openssl speed cannot time it from {prov}"
        # a classical signature: keygen through the curve's DHKEM, sign and
        # verify through speed's own timing
        keygen = r[0] if dhkem and (r := self.timed(cnf, prov, dhkem)) else None
        if not legacy.startswith(("rsa", "ed")):
            legacy = "ecdsa" + legacy
        if r := self.rates(steered, None, legacy, skip=2):
            return [keygen, r[0], r[1]], ""
        return [keygen, None, None], f"openssl speed cannot time it from {prov}"


def usec(rate):
    return "-" if not rate or rate <= 0 else f"{1e6 / rate:.1f}"


def fmt_rate(rate):
    return f"{rate:.1f}" if rate < 100 else f"{rate:.0f}"


def ratio(rate, base):
    return f"{rate / base:.2f}" if base > 0 else "-"


def classify(log, prov):
    """Why a setup did not run ALG (the n/a reason), or None if it did."""
    ran = RESULT.search(log)
    if "Unknown algorithm" in log:
        return "not offered by this setup"
    if (m := MISSING.search(log)) and not ran:
        return f"{m[2]} does not offer the component {m[1]}"
    if (m := re.search(r"invalid digest length:[^:]*:[^:]*:(.*)", log)) and not ran:
        # a composite's SHA-512 prehash
        return f"openssl speed signs a fixed 32-byte input: {m[1]}"
    if (prov == "hybrid" and not ran and re.search(r"^Error while generating", log, re.M)
            and not re.search(r"^hybrid: keygen", log, re.M)):
        # hybrid-provider offers the name, but a component's key does not
        # generate from the provider it came from (a curve its backend lacks)
        err = re.search(r"^.*:error:.*$", log, re.M)
        why = re.sub(r"^[^:]*:error:[^:]*:[^:]*:[^:]*:([^:]*):[^:]*:[0-9]*:", r"\1: ",
                     err[0]) if err else ""
        return f"hybrid-provider does not generate its key under this setup: {why}"
    return None


class Report:
    """The table (or CSV) of one run."""

    def __init__(self, setups, components, csv):
        self.csv, self.rows = csv, []
        self.width = max(max(map(len, setups)), 30 if components else 0)
        self.measured = self.failed = 0

    def row(self, label, text):
        self.rows.append(f"  {label:<{self.width}}  {text}".rstrip())

    def csv_line(self, *fields):
        print(",".join(fields))

    def na(self, alg, setup, why):
        if self.csv:
            self.csv_line(alg, f'"{setup}"', "", "n/a", "", "", "")
        else:
            self.row(setup, f"n/a ({why})")

    def fail(self, alg, setup, why):
        self.failed += 1
        if self.csv:
            self.csv_line(alg, f'"{setup}"', "", "FAIL", "", "", "")
        else:
            self.row(setup, f"FAIL: {why}")

    def flush(self, alg, ops):
        if self.csv:
            return
        head = f"{alg:<{self.width + 4}}" + "".join(f"{op + '/s':>18}" for op in ops)
        print(f"\n{head.rstrip()}")
        print("\n".join(self.rows))
        self.rows = []


def components(report, speed, alg, setup, ops, rates, log):
    """The component rows (or CSV lines) for a line hybrid-provider ran, from
    its keygen account in LOG."""
    kind = "sig" if ops[1].startswith("sign") else "kem"
    if not report.csv:
        report.row("  microseconds per op", "".join(f"{usec(r):>11}{'':7}" for r in rates))
    total = [0.0] * len(ops)
    keygen = re.search(r"^hybrid: keygen [^ :]*: (.*)$", log, re.M)
    for tok in keygen[1].split() if keygen else []:
        name, _, prov = tok.rpartition("@")
        comp, note = speed.component(name, prov, kind, alg)
        cells = [usec(r) for r in comp]
        for i, u in enumerate(cells):
            # the sum adds the printed values; a "-" leaves the column without
            total[i] = None if u == "-" or total[i] is None else round(total[i] + float(u), 1)
        if report.csv:
            for op, r in zip(ops, comp):
                report.csv_line(alg, f'"{setup}"', f'"{tok}"', f'"{note}"', op,
                                f"{r:f}" if r else "-", "")
        else:
            report.row(f"    {tok}", "".join(f"{u:>11}{'':7}" for u in cells) + note)
    if report.csv:
        for op, t in zip(ops, total):
            report.csv_line(alg, f'"{setup}"', "sum", "", op, f"{1e6 / t:f}" if t else "-", "")
    else:
        report.row("    sum of the components",
                   "".join(f"{'-' if t is None else f'{t:.1f}':>11}{'':7}" for t in total))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        sys.exit(f"{ME}: {message}")


def positive(text):
    if not text.isdigit() or int(text) == 0:
        raise argparse.ArgumentTypeError("takes a whole number > 0")
    return int(text)


def main():
    p = Parser(prog=ME, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("algs", nargs="*", metavar="ALG", help="hybrid KEM or signature names")
    p.add_argument("-s", "--setup", action="append", default=[], metavar="SPEC",
                   help="one result line per setup (above); repeatable")
    p.add_argument("-t", "--seconds", type=positive, default=3, help="seconds per operation (default 3)")
    p.add_argument("-r", "--repeat", type=positive, default=1,
                   help="runs per measurement; the median is reported (default 1)")
    p.add_argument("--kem", dest="list_kind", action="store_const", const="-kem-algorithms",
                   help="every KEM hybrid-provider serves (long: the estimate is printed first)")
    p.add_argument("--sig", dest="list_kind", action="store_const", const="-signature-algorithms",
                   help="every signature hybrid-provider serves")
    p.add_argument("-c", "--components", action="store_true",
                   help="also time each component alone, from the provider that ran it, in µs "
                        "per operation next to the hybrid's, with their sum")
    p.add_argument("--csv", action="store_true",
                   help="one line per operation: alg,setup,part,ran_as,op,per_s,ratio "
                        "(part: whole, a component, or sum)")
    p.add_argument("--print-cmd", action="store_true",
                   help="print each timed openssl speed command to stderr (keeps the work directory)")
    p.add_argument("--keep", action="store_true",
                   help="keep the work directory (the configs) and print where it is")
    p.add_argument("--wrap", metavar="CMD",
                   help="run each timed openssl speed command under CMD; {run} becomes ALG.CONFIG.N; "
                        "each run's output goes to {run}.out")
    p.add_argument("--wrap-dir", metavar="DIR",
                   help="where --wrap runs CMD and its files go (default: a new "
                        "hybrid_speed-wrap-DATE-TIME)")
    a = p.parse_intermixed_args()
    if not os.access(OPENSSL_BIN, os.X_OK):
        sys.exit(f"{ME}: no openssl at {OPENSSL_BIN} (set OPENSSL_BIN)")
    if a.wrap is not None:
        try:
            a.wrap = shlex.split(a.wrap)
        except ValueError as e:
            p.error(f"--wrap: {e}")
        if not a.wrap or not shutil.which(a.wrap[0]):
            p.error(f"--wrap: no command {a.wrap[0] if a.wrap else '(empty)'}")
        a.wrap_dir = Path(a.wrap_dir or time.strftime("hybrid_speed-wrap-%Y%m%d-%H%M%S")).absolute()
        try:
            a.wrap_dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            p.error(f"--wrap-dir: {e}")
    elif a.wrap_dir:
        p.error("--wrap-dir goes with --wrap")

    work = Path(tempfile.mkdtemp(prefix="hybrid_speed."))
    try:
        return run(a, p, work)
    except SetupError as e:
        sys.exit(f"{ME}: {e}")
    finally:
        sys.stdout.flush()
        if a.keep or a.print_cmd:
            print(f"{ME}: work directory kept: {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)
        if a.wrap:
            files = sum(1 for _ in a.wrap_dir.iterdir())
            if files:
                print(f"{ME}: {files} file(s) from --wrap in {a.wrap_dir}", file=sys.stderr)
            else:
                a.wrap_dir.rmdir()


def run(a, p, work):
    algs = list(a.algs)
    if a.list_kind:
        cnf = work / "list.cnf"
        setup_cnf("hybrid", cnf)
        out = openssl(["list", a.list_kind], cnf)
        algs += [m.replace("{", "").replace("}", "").split(",")[-1].strip()
                 for m in re.findall(r"^ *(.*) @ hybrid$", out, re.M)]
        if not algs:
            sys.exit(f"FAIL: hybrid-provider lists no {a.list_kind}")
    if not algs:
        p.error("name the algorithms, or --kem / --sig for all")

    setups = list(a.setup)
    if not setups:
        # default first (the usual baseline), hybrid-provider last, the other
        # modules in between
        probe = work / "probe.cnf"
        for prov in ["default", *[m for m in module_names() if m not in ("hybrid", "pkcs11")], "hybrid"]:
            try:
                setup_cnf(prov, probe)
            except SetupError:
                continue
            offered = {n.casefold() for names in listed_names(probe, prov) for n in names}
            if any(alg.casefold() in offered for alg in algs):
                setups.append(prov)
    cnfs = [work / f"setup-{i}.cnf" for i in range(len(setups))]
    provs = [setup_cnf(s, c) for s, c in zip(setups, cnfs)]

    if a.csv:
        print("alg,setup,part,ran_as,op,per_s,ratio")
    else:
        if SPEED_LABEL:
            print(SPEED_LABEL)
        print(openssl(["version"], os.devnull).strip())
        print(f"openssl speed: {a.seconds} s per operation, median of {a.repeat}, CPU user time; "
              "ratios against the first setup that measured")
        minutes = len(algs) * len(setups) * 3 * a.seconds * a.repeat * (1 + 2 * a.components) // 60 + 1
        print(f"about {minutes} min for {len(algs)} algorithm(s) x {len(setups)} setup(s)")

    report = Report(setups, a.components, a.csv)
    speed = Speed(a.seconds, a.repeat, work, a.wrap or (), a.wrap_dir, a.print_cmd)
    for alg in algs:
        base, ops = None, []
        for setup, cnf, prov in zip(setups, cnfs, provs):
            # A short run under HYBRID_LOG=ops: does the setup offer the name,
            # and who runs it. The measurement itself runs without the log.
            log = openssl(["speed", "-testmode", "-mr", *propquery(prov), alg], cnf, log=True)
            if m := TOO_MANY.search(log):
                report.fail(alg, setup, f"openssl speed refuses this config: {m[0]}")
                continue
            if why := classify(log, prov):
                report.na(alg, setup, why)
                continue
            if not RESULT.search(log):
                report.fail(alg, setup, next((l for l in log.splitlines() if not l.startswith("+")), ""))
                continue
            account = ran_as(log)
            if account:
                if not pins_hold(setup, log):
                    report.fail(alg, setup, f"components not from the pinned providers ({account})")
                    continue
            elif prov == "hybrid":
                report.fail(alg, setup, "no hybrid-provider log line")
                continue
            elif prov:
                account = f"{prov} (mandatory -propquery provider={prov})"
            else:
                account = "not hybrid-provider (another provider in this config)"

            ops = DTP.findall(log)
            rates = speed.rates(cnf, prov, alg)
            if not rates:
                report.fail(alg, setup, "openssl speed produced no result")
                continue
            base = base or rates
            report.measured += 1
            by_hybrid = account.startswith("hybrid-provider")

            if report.csv:
                for op, r, b in zip(ops, rates, base):
                    report.csv_line(alg, f'"{setup}"', "whole", f'"{account}"', op, f"{r:f}", ratio(r, b))
            else:
                report.row(setup, "".join(f"{fmt_rate(r):>11} ({ratio(r, b):>4})"
                                          for r, b in zip(rates, base)))
                report.row("", f"  ran as: {account}")
            if a.components:
                if by_hybrid:
                    components(report, speed, alg, setup, ops, rates, log)
                elif not report.csv:
                    report.row("", "  components: not timed (that provider's own implementation)")
        report.flush(alg, ops)

    if not report.csv:
        print(f"\nRESULT: {report.measured} measured, {report.failed} FAIL "
              f"({len(algs)} algorithm(s) x {len(setups)} setup(s))")
    return 0 if report.failed == 0 and report.measured > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
