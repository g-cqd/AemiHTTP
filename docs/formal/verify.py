#!/usr/bin/env python3
"""
End-to-end formal verification and proof-to-code synchronization gate for AemiHTTP (TLS 1.3 & QUIC v1).

1. Single-source codegen freshness: asserts all 7 generated Swift + SMT-LIB2 files match
   `docs/formal/specs/protocol_models.json` byte-for-byte.
2. Z3 SMT-LIB2 verification: every `.smt2` spec MUST return `sat` (non-vacuity witness on premises)
   followed by `unsat` (zero counterexamples to the safety theorem).
3. Negative mutant testing: mutates each of the 5 `.smt2` specs with an intentional protocol/crypto
   violation and asserts Z3 catches it (`['sat', 'sat']`).
4. State-confinement + bidirectional AST lock check:
   - Verifies `TLSServerConnection.state` and `TLSClientConnection.state` remain `public private(set)`
     so no external file can bypass the generated formal transition funnel.
   - When `fcheck` is installed (or `$FCHECK_BIN` is set), runs `fcheck proofs --strict` to enforce
     bidirectional statement + Swift AST body-hash locking against `.fcheck-proofs.json`.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORMAL_DIR = Path(__file__).resolve().parent
ROOT = FORMAL_DIR.parent.parent

NEGATIVE_MUTANTS = {
    "tls13_server_handshake.smt2": (
        "(ite (and (= st 4) fin_valid)",
        "(ite (= st 4)",  # allows reaching Connected without verifying ClientFinished MAC!
        "Server reaches Connected without verifying ClientFinished MAC",
    ),
    "tls13_client_handshake.smt2": (
        "(ite (and (= st 6) sig_ok)",
        "(ite (= st 6)",  # allows bypassing CertificateVerify signature check!
        "Client bypasses server CertificateVerify signature check",
    ),
    "tls13_record_nonce_limits.smt2": (
        "(_ bv65536 64)",
        "(_ bv23726567 64)",  # margin > limit_gcm underflows UInt64 subtraction in needsKeyUpdate!
        "KeyUpdate margin exceeds AES-GCM soft limit (UInt64 underflow)",
    ),
    "quic_nonce_and_pn_decode.smt2": (
        "(_ bv4611686018427387903 64)",
        "(_ bv18446744073709551615 64)",  # 64-bit PN overflows on +1 and breaks A.3 window!
        "QUIC max_pn raised past 2^62 - 1 (breaks non-wrap & A.3 round-trip)",
    ),
    "quic_aead_limits_and_key_update.smt2": (
        "(ite (>= enc conf_limit)",
        "(ite (> enc conf_limit)",  # allows encrypting conf_limit + 1 packets under one key phase!
        "QUIC Key Update threshold off by 1 (`>` instead of `>=`)",
    ),
}


def run_z3(z3: str, path: Path) -> list[str]:
    proc = subprocess.run([z3, str(path)], text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        sys.exit(f"FAIL [{path.name}]: z3 rc={proc.returncode} stderr={proc.stderr!r}")
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def check_codegen_freshness() -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/generate-formal-models.py"), "--check"],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr)
        sys.exit(1)
    print(proc.stdout.strip())


def check_state_confinement() -> None:
    checks = [
        (
            ROOT / "Sources/Protocols/HTTPTLS/Handshake/TLSServerConnection.swift",
            "public private(set) var state: TLSServerHandshakeState",
        ),
        (
            ROOT / "Sources/Protocols/HTTPTLS/Handshake/TLSClientConnection.swift",
            "public private(set) var state: TLSClientHandshakeState",
        ),
    ]
    for path, needle in checks:
        if needle not in path.read_text():
            sys.exit(f"FAIL: {path.relative_to(ROOT)} lost `{needle}` state confinement!")
    print("VERIFIED [Swift access control] TLSServerConnection & TLSClientConnection state is `public private(set)`")


def check_fcheck_bidirectional_lock() -> None:
    fcheck = os.environ.get("FCHECK_BIN") or shutil.which("fcheck")
    if not fcheck:
        sibling = ROOT.parent / "fcheck/.build/debug/fcheck"
        if sibling.is_file():
            fcheck = str(sibling)
    if not fcheck:
        if os.environ.get("REQUIRE_FCHECK") == "1":
            sys.exit("FAIL: REQUIRE_FCHECK=1 set, but fcheck was not found on PATH")
        print("NOTE: fcheck not found on PATH; skipping bidirectional AST lock check locally")
        return
    proc = subprocess.run(
        [
            fcheck,
            "proofs",
            "Sources/Core/HTTPCore",
            "Sources/Protocols/HPACK",
            "Sources/Protocols/HTTP2",
            "Sources/Protocols/HTTPTLS",
            "Sources/Protocols/HTTPQUIC",
            "Sources/Transport/HTTPTransport",
            "Sources/Client/HTTPClient",
            "--verify-tla",
            "--strict",
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr)
        sys.exit("FAIL: fcheck bidirectional proof/code lock failed!")
    msg = (proc.stderr or proc.stdout).strip().splitlines()[-1]
    print(f"VERIFIED [fcheck bidirectional AST + SMT-LIB2 lock] {msg}")


def main() -> None:
    check_codegen_freshness()

    z3 = shutil.which("z3")
    if not z3:
        sys.exit("FAIL: z3 not found on PATH")
    specs = sorted(FORMAL_DIR.glob("*.smt2"))
    if not specs:
        sys.exit("FAIL: no .smt2 specifications found in docs/formal/")

    for spec in specs:
        lines = run_z3(z3, spec)
        if lines != ["sat", "unsat"]:
            sys.exit(f"FAIL [{spec.name}]: expected ['sat', 'unsat'] (non-vacuity + proof), got {lines!r}")
        print(f"PROVED [SMT-LIB2 / Z3 sat-witness + UNSAT] docs/formal/{spec.name}")

    missing_mutants = {p.name for p in specs} - set(NEGATIVE_MUTANTS)
    if missing_mutants:
        sys.exit(f"FAIL: missing negative mutant tests for: {sorted(missing_mutants)}")

    with tempfile.TemporaryDirectory(prefix="aemihttp-smt-mutants-") as tmp:
        for spec in specs:
            old, new, desc = NEGATIVE_MUTANTS[spec.name]
            src = spec.read_text()
            if old not in src:
                sys.exit(f"FAIL: mutant pattern not found in {spec.name}")
            mut_path = Path(tmp) / spec.name
            mut_path.write_text(src.replace(old, new, 1))
            lines = run_z3(z3, mut_path)
            if lines != ["sat", "sat"]:
                sys.exit(f"FAIL [mutant {spec.name} ({desc})]: expected ['sat', 'sat'], got {lines!r}")
            print(f"CAUGHT [SMT mutant -> sat] {spec.name}: {desc}")

    check_state_confinement()
    check_fcheck_bidirectional_lock()
    print(f"\nALL {len(specs)} FORMAL SPECS (codegen-synced + sat-witness + UNSAT + {len(specs)} mutants) VERIFIED!")


if __name__ == "__main__":
    main()
