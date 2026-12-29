#!/usr/bin/env python3
"""Registers the field engine driver in a copy of TF-PSA-Crypto, before the driver
wrappers are generated.

    apply.py <tf-psa-crypto directory>

Nothing is located by line number. The generator's inputs must have the SHA-256
of inputs.sha256, and each call is inserted before an anchor line that must stand
exactly once inside the wrapper function named here. Anything else is an error and
nothing is written. U1541_TFPSA_HASHES names another hash file, for the tests and
for working out an update.
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
JSONS = 'scripts/data_files/driver_jsons/'
TEMPLATES = 'scripts/data_files/driver_templates/'
TEMPLATE = TEMPLATES + 'psa_crypto_driver_wrappers.h.jinja'
DRIVER_JSON = 'u1541_ecc_transparent_driver.json'
P256M = 'MBEDTLS_PSA_P256M_DRIVER_ENABLED'

# function, the anchor line the call goes in front of
INSERTIONS = [
    ('verify_hash', '#if defined (%s)' % P256M),
    ('generate_key', '#if defined(%s)' % P256M),
    ('key_agreement', '#if defined(%s)' % P256M),
]


class Refused(Exception):
    pass


def read(path):
    with open(path, encoding='utf-8', newline='') as f:
        return f.read()


def check_inputs(root):
    listed = os.environ.get('U1541_TFPSA_HASHES') or os.path.join(HERE, 'inputs.sha256')
    wrong = []
    count = 0
    for line in read(listed).splitlines():
        if not line or line.startswith('#'):
            continue
        expected, name = line.split()
        count += 1
        with open(os.path.join(root, name), 'rb') as f:
            got = hashlib.sha256(f.read()).hexdigest()
        if got != expected:
            wrong.append('%s: SHA-256 is %s, expected %s' % (name, got, expected))
    if not count:
        raise Refused('%s lists no file' % listed)
    if wrong:
        raise Refused('not the library this was written for (see tfpsa_patch/README.md):\n'
                      + '\n'.join(wrong))


def only(found, what):
    if len(found) != 1:
        raise Refused('%s: found %d times, not once' % (what, len(found)))
    return found[0]


def insert(lines, function, anchor, call):
    header = 'static inline psa_status_t psa_driver_wrapper_%s(' % function
    start = only([i for i, l in enumerate(lines) if l.startswith(header)], header)
    end = next((i for i in range(start, len(lines)) if lines[i].rstrip() == '}'), None)
    if end is None:
        raise Refused('%s: no end' % header)
    at = only([i for i in range(start, end) if lines[i].strip() == anchor],
              '"%s" in %s' % (anchor, function))
    lines[at:at] = call


def main(root):
    check_inputs(root)

    template = read(os.path.join(root, TEMPLATE)).splitlines(True)
    for function, anchor in INSERTIONS:
        call = read(os.path.join(HERE, function + '.h.jinja')).splitlines(True)
        insert(template, function, anchor, call)

    listing = read(os.path.join(root, JSONS + 'driverlist.json'))
    end = '"p256_transparent_driver.json"]'
    if listing.count(end) != 1 or DRIVER_JSON in listing:
        raise Refused('driverlist.json: not the list expected')
    listing = listing.replace(end, '"p256_transparent_driver.json","%s"]' % DRIVER_JSON)

    for name, content in [(TEMPLATE, ''.join(template)),
                          (JSONS + 'driverlist.json', listing),
                          (JSONS + DRIVER_JSON, read(os.path.join(HERE, DRIVER_JSON)))]:
        with open(os.path.join(root, name), 'w', encoding='utf-8', newline='') as f:
            f.write(content)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        main(sys.argv[1])
    except (Refused, OSError, ValueError) as error:
        sys.exit('apply.py: %s' % error)
