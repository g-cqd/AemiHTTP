#!/usr/bin/env python3
"""
Executes every standalone SMT-LIB2 formal specification in `docs/formal/*.smt2` with Z3.
Exits 0 iff EVERY specification returns `unsat` (zero counterexamples exist).
"""

import shutil
import subprocess
import sys
from pathlib import Path

FORMAL_DIR = Path(__file__).resolve().parent


def main() -> None:
    z3 = shutil.which("z3")
    if not z3:
        sys.exit("FAIL: z3 not found on PATH")
    specs = sorted(FORMAL_DIR.glob("*.smt2"))
    if not specs:
        sys.exit("FAIL: no .smt2 specifications found in docs/formal/")
    for spec in specs:
        proc = subprocess.run([z3, str(spec)], text=True, capture_output=True, check=False)
        out = proc.stdout.strip()
        if proc.returncode != 0 or out != "unsat":
            print(f"FAIL [{spec.name}]: z3 rc={proc.returncode} stdout={out!r} stderr={proc.stderr!r}")
            sys.exit(1)
        print(f"PROVED [SMT-LIB2 / Z3 UNSAT] docs/formal/{spec.name}")
    print(f"\nALL {len(specs)} FORMAL PROTOCOL & CRYPTO SPECIFICATIONS PROVED!")


if __name__ == "__main__":
    main()
