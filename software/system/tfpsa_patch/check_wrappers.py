#!/usr/bin/env python3
"""Checks the generated driver wrappers: each of the driver's entry points is
called exactly once, inside its own wrapper function, in the branch for keys in
local storage and ahead of the built-in code, and its status is looked at.

    check_wrappers.py <core directory of the generated TF-PSA-Crypto>

The text says nothing about what the compiler keeps (#if). So the compiled
psa_crypto.o and psa_crypto_driver_wrappers_no_static.o must between them refer
to every entry point, on every build of the library:

    check_wrappers.py --objects <nm of the compiler> <object>...
"""
import os
import re
import subprocess
import sys

FILES = ['psa_crypto_driver_wrappers.h', 'psa_crypto_driver_wrappers_no_static.c']

# entry point: the built-in code of the same wrapper
ENTRIES = {
    'import_key': 'psa_import_key_into_slot(',
    'generate_key': 'psa_generate_key_internal(',
    'export_public_key': 'psa_export_public_key_internal(',
    'key_agreement': 'psa_key_agreement_raw_builtin(',
    'verify_hash': 'psa_verify_hash_builtin(',
}

HEADER = re.compile(r'^(?:static inline )?psa_status_t psa_driver_wrapper_(\w+)\(')


def functions(text):
    """name -> body, comments removed"""
    text = re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.S)
    found, name, body = [], None, []
    for line in text.split('\n'):
        header = HEADER.match(line)
        if header:
            name, body = header.group(1), []
        if name:
            body.append(line)
            if line.rstrip() == '}':
                found.append((name, '\n'.join(body)))
                name = None
    return text, found


def problems(core):
    everything, found = '', []
    for name in FILES:
        with open(os.path.join(core, name), encoding='utf-8') as f:
            text, part = functions(f.read())
        everything += text
        found += part
    wrong = []
    for entry, builtin in ENTRIES.items():
        call = re.compile(r'\bu1541_ecc_transparent_%s\b' % entry)
        total = len(call.findall(everything))
        bodies = [body for name, body in found if name == entry]
        if total != 1 or len(bodies) != 1:
            wrong.append('u1541_ecc_transparent_%s: %d calls, %d wrapper functions'
                         % (entry, total, len(bodies)))
            continue
        body = bodies[0]
        local = body.find('case PSA_KEY_LOCATION_LOCAL_STORAGE:')
        at = call.search(body)
        software = body.find(builtin)
        if not at:
            wrong.append('u1541_ecc_transparent_%s is not called in psa_driver_wrapper_%s'
                         % (entry, entry))
        elif local < 0 or software < 0 or not local < at.start() < software:
            wrong.append('u1541_ecc_transparent_%s does not stand before the built-in code'
                         % entry)
        elif 'case ' in body[local + 5:at.start()].replace('case PSA_KEY_LOCATION_LOCAL_STORAGE:', ''):
            wrong.append('u1541_ecc_transparent_%s is in the wrong case' % entry)
        elif not re.match(r'[^;]*;\s*(?:/\*.*?\*/\s*)?if\s*\(\s*status != PSA_ERROR_NOT_SUPPORTED\s*\)',
                          body[at.start():]):
            wrong.append('u1541_ecc_transparent_%s: its status is not returned' % entry)
    return wrong


def unreferenced(nm, objects):
    listing = subprocess.run([nm, '-u'] + objects, check=True, capture_output=True, text=True).stdout
    # some object formats put an underscore in front of a C name
    names = {line.split()[-1].lstrip('_') for line in listing.splitlines() if line.strip()}
    return ['u1541_ecc_transparent_%s is not referenced by the compiled wrappers' % entry
            for entry in ENTRIES if 'u1541_ecc_transparent_%s' % entry not in names]


if __name__ == '__main__':
    if len(sys.argv) >= 4 and sys.argv[1] == '--objects':
        wrong = unreferenced(sys.argv[2], sys.argv[3:])
    elif len(sys.argv) == 2:
        wrong = problems(sys.argv[1])
    else:
        sys.exit(__doc__)
    for line in wrong:
        print('check_wrappers.py: ' + line, file=sys.stderr)
    sys.exit(1 if wrong else 0)
