#!/bin/sh
# Test PKI for tls_test.c, made at test time (nothing with an expiry date is kept):
# for P-256 and P-384 a root, an intermediate and a server leaf, a second root that
# signed nothing under another name, and one under the root's own name. DER, in the directory given.
set -e
mkdir -p "$1"
cd "$1"
ssl=${OPENSSL:-openssl}
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n' > ca.ext
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:leaf.test\n' > leaf.ext
key() { $ssl ecparam -name "$1" -genkey -noout -out "$2.pem"; }
root() { # name curve digest [subject]
    key "$2" "$1-key"
    $ssl req -new -x509 -key "$1-key.pem" -"$3" -days 2 -subj "/CN=${4:-$1}" \
        -addext 'keyUsage=critical,keyCertSign' -out "$1.pem"
}
signed() { # name curve digest issuer extensions
    key "$2" "$1-key"
    $ssl req -new -key "$1-key.pem" -subj "/CN=$1" -out "$1.csr"
    $ssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4-key.pem" -"$3" -days 2 \
        -set_serial 0x$($ssl rand -hex 8) -extfile "$5" -out "$1.pem" 2>/dev/null
}
for set in "p256 prime256v1 sha256" "p384 secp384r1 sha384"; do
    set -- $set
    root "$1-root" "$2" "$3"
    root "$1-wrongroot" "$2" "$3"
    # the name the intermediate asks for, another key: only the signature tells
    root "$1-samenameroot" "$2" "$3" "$1-root"
    signed "$1-inter" "$2" "$3" "$1-root" ca.ext
    signed "$1-leaf" "$2" "$3" "$1-inter" leaf.ext
    key "$2" "$1-other-key"
    # a leaf whose public key is a compressed point
    key "$2" "$1-zip-key"
    $ssl ec -in "$1-zip-key.pem" -conv_form compressed -out "$1-zip-key.pem" 2>/dev/null
    $ssl req -new -key "$1-zip-key.pem" -subj "/CN=$1-zip" -out "$1-zip.csr"
    $ssl x509 -req -in "$1-zip.csr" -CA "$1-inter.pem" -CAkey "$1-inter-key.pem" -"$3" -days 2 \
        -set_serial 0x$($ssl rand -hex 8) -extfile leaf.ext -out "$1-zip.pem" 2>/dev/null
    for c in root wrongroot samenameroot inter leaf zip; do
        $ssl x509 -in "$1-$c.pem" -outform DER -out "$1-$c.der"
    done
    for k in leaf-key other-key; do
        $ssl ec -in "$1-$k.pem" -outform DER -out "$1-$k.der" 2>/dev/null
    done
done
