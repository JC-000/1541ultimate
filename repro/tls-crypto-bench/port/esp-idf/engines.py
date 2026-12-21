#!/usr/bin/env python3
"""Which crypto engines does a built image reach?  Used by build.sh.

    engines.py <objdump output file> [--c-header]

Reads the disassembly (xtensa-esp32s3-elf-objdump -d of the ELF), builds the
graph of DIRECT calls (call0/call4/call8/call12 and j to a named function)
and reports, for each engine, which hardware-driver functions and which
software functions are reachable from the timed run() of the matching row (sha256_1k, sha384_1k, aes128gcm_16k, rsa3072_verify). Calls through function
pointers are not followed, so "not reached" means "no direct call path".
Output: "key: value" lines for the result header; with --c-header a C
macro BENCH_ENGINES_INFO holding them.
"""
import re
import sys
from collections import defaultdict

# The timed run() function of the row each engine serves.
ROOT = {
    "sha256": "sha256_run",
    "sha512": "sha384_run",
    "aes_gcm": "gcm_run",
    "mpi": "rsa_run",
}
ROWNAME = {"sha256": "sha256_1k", "sha512": "sha384_1k", "aes_gcm": "aes128gcm_16k", "mpi": "rsa3072_verify"}
HW = {
    "sha256": ["esp_sha256_driver_compute", "esp_sha_block"],
    "sha512": ["esp_sha512_driver_compute", "esp_sha_block"],
    "aes_gcm": ["esp_aes_gcm_crypt_and_tag", "esp_aes_crypt_ecb"],
    "mpi": ["esp_mpi_mul_mpi_hw_op", "esp_mpi_exp_mpi_mod_hw_op"],
}
SW = {
    "sha256": ["mbedtls_internal_sha256_process"],
    "sha512": ["mbedtls_internal_sha512_process"],
    "aes_gcm": ["mbedtls_internal_aes_encrypt", "mbedtls_aes_crypt_ecb", "mbedtls_gcm_crypt_and_tag", "mbedtls_gcm_update"],
    "mpi": [],
}


def load(path):
    funcs = {}
    edges = defaultdict(set)
    cur = None
    for line in open(path, errors="replace"):
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if m:
            cur = m.group(1)
            funcs[cur] = True
            continue
        if cur:
            m = re.search(r"\b(?:call0|call4|call8|call12|j)\s+[0-9a-f]+ <([^>+]+)(?:\+0x[0-9a-f]+)?>", line)
            if m:
                edges[cur].add(m.group(1))
    return funcs, edges


def reach(edges, root):
    seen = {root}
    todo = [root]
    while todo:
        for n in edges.get(todo.pop(), ()):
            if n not in seen:
                seen.add(n)
                todo.append(n)
    return seen


def main():
    funcs, edges = load(sys.argv[1])
    lines = []
    for eng in HW:
        root = ROOT[eng]
        if root not in funcs:
            sys.exit("%s not found in the disassembly" % root)
        r = reach(edges, root)
        hw = [f for f in HW[eng] if f in funcs]
        hwr = [f for f in HW[eng] if f in r]
        sw = [f for f in SW[eng] if f in funcs]
        swr = [f for f in SW[eng] if f in r]
        lines.append((eng, "row=%s hw_linked=%s hw_reached=%s sw_linked=%s sw_reached=%s" % (
            ROWNAME[eng], ",".join(hw) or "none", ",".join(hwr) or "none", ",".join(sw) or "none", ",".join(swr) or "none")))
    out = []
    for eng, txt in lines:
        out.append("engine_%s: %s" % (eng, txt))
    out.append("engine_scope: direct-call graph of the linked ELF from the timed run() of the row (function pointers not followed)")
    if "--c-header" in sys.argv:
        print('#define BENCH_ENGINES_INFO \\')
        for l in out:
            print('    "%s\\n" \\' % l.replace('"', '\\"'))
        print('    ""')
    else:
        print("\n".join(out))


main()
