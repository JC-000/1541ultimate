#!/usr/bin/env python3
"""Registers the field engine driver in a copy of TF-PSA-Crypto, before the driver
wrappers are generated.

    apply.py check <mbedtls directory>
    apply.py insert <copy of its tf-psa-crypto directory>

"check": the release has the versions and every file the driver depends on the
SHA-256 of inputs.sha256. U1541_TFPSA_HASHES names another such file, for the
tests and for working out an update.

"insert": nothing is located by line number, each call is inserted before an
anchor line that must stand exactly once inside the wrapper function named here.
Anything else is an error and nothing is written.
"""
import hashlib
import os
import re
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


# A library fix, not part of the driver. mbedtls_entropy_func() frees its hash and makes a new one; when that
# allocation fails, the old mark "started" stays and the next call hashes into a context that has no memory: a write
# through a null pointer. So the mark goes with the hash and comes back with it.
ENTROPY = 'drivers/builtin/src/entropy.c'
ENTROPY_FIXES = [
    ('    mbedtls_md_free(&ctx->accumulator);\n    mbedtls_md_init(&ctx->accumulator);\n    ret = mbedtls_md_setup(',
     '    ctx->accumulator_started = 0;\n    mbedtls_md_free(&ctx->accumulator);\n    mbedtls_md_init(&ctx->accumulator);\n'
     '    ret = mbedtls_md_setup('),
    ('    ret = mbedtls_md_starts(&ctx->accumulator);\n    if (ret != 0) {\n        goto exit;\n    }\n',
     '    ret = mbedtls_md_starts(&ctx->accumulator);\n    if (ret != 0) {\n        goto exit;\n    }\n'
     '    ctx->accumulator_started = 1;\n'),
]

# A library setting, not part of the driver: compressed points in certificates are parsed whenever ECP_C is on,
# whatever the configuration says. Each costs a square root in software, and a server chooses what its list holds, so
# u1541_crypto_config.h switches that off with U1541_NO_COMPRESSED_POINTS.
ADJUST = 'include/tf-psa-crypto/private/crypto_adjust_config_support.h'
ADJUST_FIX = ('#if defined(MBEDTLS_PK_PARSE_C) && defined(MBEDTLS_ECP_C)\n#define MBEDTLS_PK_PARSE_EC_COMPRESSED\n',
              '#if defined(MBEDTLS_PK_PARSE_C) && defined(MBEDTLS_ECP_C) && !defined(U1541_NO_COMPRESSED_POINTS)\n'
              '#define MBEDTLS_PK_PARSE_EC_COMPRESSED\n')


class Refused(Exception):
    pass


def read(path):
    with open(path, encoding='utf-8', newline='') as f:
        return f.read()


def check_inputs(mbedtls):
    other = os.environ.get('U1541_TFPSA_HASHES')
    listed = other or os.path.join(HERE, 'inputs.sha256')
    if other:
        print('apply.py: pins taken from U1541_TFPSA_HASHES=%s' % other, file=sys.stderr)
    wrong = []
    count = 0
    for line in read(listed).splitlines():
        if not line or line.startswith('#'):
            continue
        fields = line.split()
        if fields[0] == 'version':
            expected, name = fields[1:]
            found = re.findall(r'_VERSION_STRING\s+"([^"]*)"', read(os.path.join(mbedtls, name)))
            if found != [expected]:
                wrong.append('%s: version is %s, expected %s' % (name, ' '.join(found), expected))
            continue
        expected, name = fields
        count += 1
        with open(os.path.join(mbedtls, name), 'rb') as f:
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


def register(root):
    template = read(os.path.join(root, TEMPLATE)).splitlines(True)
    for function, anchor in INSERTIONS:
        call = read(os.path.join(HERE, function + '.h.jinja')).splitlines(True)
        insert(template, function, anchor, call)

    listing = read(os.path.join(root, JSONS + 'driverlist.json'))
    end = '"p256_transparent_driver.json"]'
    if listing.count(end) != 1 or DRIVER_JSON in listing:
        raise Refused('driverlist.json: not the list expected')
    listing = listing.replace(end, '"p256_transparent_driver.json","%s"]' % DRIVER_JSON)

    entropy = read(os.path.join(root, ENTROPY))
    for old, new in ENTROPY_FIXES:
        if entropy.count(old) != 1:
            raise Refused('%s: not the code expected' % ENTROPY)
        entropy = entropy.replace(old, new)

    adjust = read(os.path.join(root, ADJUST))
    if adjust.count(ADJUST_FIX[0]) != 1:
        raise Refused('%s: not the code expected' % ADJUST)
    adjust = adjust.replace(*ADJUST_FIX)

    for name, content in [(TEMPLATE, ''.join(template)), (ENTROPY, entropy), (ADJUST, adjust),
                          (JSONS + 'driverlist.json', listing),
                          (JSONS + DRIVER_JSON, read(os.path.join(HERE, DRIVER_JSON)))]:
        with open(os.path.join(root, name), 'w', encoding='utf-8', newline='') as f:
            f.write(content)


if __name__ == '__main__':
    steps = {'check': check_inputs, 'insert': register}
    if len(sys.argv) != 3 or sys.argv[1] not in steps:
        sys.exit(__doc__)
    try:
        steps[sys.argv[1]](sys.argv[2])
    except (Refused, OSError, ValueError) as error:
        sys.exit('apply.py: %s' % error)
