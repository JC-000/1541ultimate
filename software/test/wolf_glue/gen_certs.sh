#!/bin/sh
# Throw-away CAs and server chains for handshake_test. usage: gen_certs.sh <directory>
set -e
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
mkdir -p "$1"
cd "$1"
O=${OPENSSL:-openssl}

# RSA with a public exponent of its own
rsa() { # bits exponent out
    $O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:"$1" -pkeyopt rsa_keygen_pubexp:"$2" -out "$3" 2>/dev/null
}

key() {
    case $1 in
        p256) $O genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$2" ;;
        p384) $O genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$2" ;;
        rsa1024) $O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out "$2" 2>/dev/null ;;
        rsa2048) $O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$2" 2>/dev/null ;;
        rsa1952 | rsa2040 | rsa3072 | rsa4096) rsa "${1#rsa}" 65537 "$2" ;;
        # 1024 bits with an exponent of 1023 (2^1022 + 1): its DER is as long as
        # that of a 2048 bit key
        rsa1024e) rsa 1024 "0x4$(printf '%0254d' 0)1" "$2" ;;
        rsa2048e3) rsa 2048 3 "$2" ;;
        rsa2048e32) rsa 2048 0xfffffffb "$2" ;;
        rsa2048e17) rsa 2048 65539 "$2" ;;
        rsa2048e33) rsa 2048 0x100000001 "$2" ;;
    esac
}

printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n' > ca.ext
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\nauthorityKeyIdentifier=keyid\n' > leaf.ext

# A root that names its own key (authority key id) is not checked against itself
# when it is loaded; one without the extension is
# "always", or OpenSSL 3.0 leaves it out of a self signed certificate
root() { # name alg digest [authority key id: keyid:always or none]
    N=$1; A=$2; H=$3; K=${4:-keyid:always}
    key "$A" "$N.key"
    $O req -x509 -new -key "$N.key" -"$H" -days 3650 -subj "/CN=${SUBJECT:-$N}" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
        -addext subjectKeyIdentifier=hash -addext "authorityKeyIdentifier=$K" -out "$N.pem"
    $O x509 -in "$N.pem" -outform der -out "$N.der"
}

issue() { # name alg digest issuer extfile subject
    key "$2" "$1.key"
    $O req -new -key "$1.key" -subj "/CN=$6" -out "$1.csr"
    $O x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -"$3" -days 3650 -set_serial "0x$($O rand -hex 8)" \
        -extfile "$5" -out "$1.pem" 2>/dev/null
}

chain() { # name rootalg intalg leafalg digest
    root "$1-root" "$2" "$5"
    issue "$1-int" "$3" "$5" "$1-root" ca.ext "$1-int"
    issue "$1-leaf" "$4" "$5" "$1-int" leaf.ext localhost
    cat "$1-leaf.pem" "$1-int.pem" > "$1-chain.pem"
}

# The last byte of a certificate belongs to its signature
spoil() { # in out
    $O x509 -in "$1" -outform der -out spoil.der
    n=$(($(wc -c < spoil.der) - 1))
    last=$(tail -c 1 spoil.der | od -An -tu1 | tr -d ' ')
    { head -c "$n" spoil.der; printf "\\$(printf '%03o' $((last ^ 1)))"; } > spoilt.der
    $O x509 -inform der -in spoilt.der -out "$2"
}

chain p256 p256 p256 p256 sha256
chain p384 p384 p384 p384 sha384
chain mixed p384 p384 p256 sha384
chain rsa rsa2048 rsa2048 rsa2048 sha256

for c in p256 p384; do
    spoil $c-int.pem $c-badint.pem
    spoil $c-leaf.pem $c-badleaf.pem
    cat $c-leaf.pem $c-badint.pem > $c-badint-chain.pem
    cat $c-badleaf.pem $c-int.pem > $c-badleaf-chain.pem
    key $c $c-other.key
done

# Leaves whose signature the issuer did make, encoded in ways DER does not allow
T=$(dirname "$SELF")
python3 -I "$T/alter_sig.py" trailing p256-leaf.pem p256-trail.pem
tries=0
until python3 -I "$T/alter_sig.py" negative p256-leaf.pem p256-neg.pem; do
    # no INTEGER with a leading 00 to drop: sign the same request again
    tries=$((tries + 1))
    [ $tries -lt 40 ]
    $O x509 -req -in p256-leaf.csr -CA p256-int.pem -CAkey p256-int.key -sha256 -days 3650 \
        -set_serial "0x$($O rand -hex 8)" -extfile leaf.ext -out p256-leaf-again.pem 2>/dev/null
    mv p256-leaf-again.pem p256-leaf.pem
done
# The chain may have been built from an earlier signature of the leaf
cat p256-leaf.pem p256-int.pem > p256-chain.pem
cat p256-leaf.pem p256-badint.pem > p256-badint-chain.pem
cat p256-trail.pem p256-int.pem > p256-trail-chain.pem
cat p256-neg.pem p256-int.pem > p256-neg-chain.pem

# The same subject as p256-root, another key
SUBJECT=p256-root
root p256-evil-root p256 sha256
SUBJECT=

# Keys that are too short, each in an otherwise good chain
issue weak-leaf rsa1024 sha256 rsa-int leaf.ext localhost
cat weak-leaf.pem rsa-int.pem > weak-leaf-chain.pem
issue weak-int rsa1024 sha256 rsa-root ca.ext weak-int
issue weak-under rsa2048 sha256 weak-int leaf.ext localhost
cat weak-under.pem weak-int.pem > weak-int-chain.pem

# RSA keys the client must not verify anything with, each as the key of the leaf,
# of the intermediate and of the root of a chain that is good otherwise
for k in rsa1024e rsa1952 rsa2040 rsa2048e33 rsa2048e32 rsa2048e17; do
    issue $k-leaf $k sha256 rsa-int leaf.ext localhost
    cat $k-leaf.pem rsa-int.pem > $k-leaf-chain.pem
    issue $k-int $k sha256 rsa-root ca.ext $k-int
    issue $k-under rsa2048 sha256 $k-int leaf.ext localhost
    cat $k-under.pem $k-int.pem > $k-int-chain.pem
    root $k-root $k sha256
    issue $k-mid rsa2048 sha256 $k-root ca.ext $k-mid
    issue $k-end rsa2048 sha256 $k-mid leaf.ext localhost
    cat $k-end.pem $k-mid.pem > $k-root-chain.pem
done
# And keys it must accept, on all three levels
for k in rsa2048e3 rsa3072 rsa4096; do
    chain $k $k $k $k sha256
done

# A CA that renewed its key: the new key under the root's own name, signed with
# the old one (for the depth of the chain check, rv32/depth.py)
root renew-root p256 sha256
key p256 renew-new.key
$O req -new -key renew-new.key -subj "/CN=renew-root" -out renew-new.csr
$O x509 -req -in renew-new.csr -CA renew-root.pem -CAkey renew-root.key -sha256 -days 3650 \
    -set_serial "0x$($O rand -hex 8)" -extfile ca.ext -out renew-new.pem 2>/dev/null
issue renew-int p256 sha256 renew-new ca.ext renew-int
issue renew-leaf p256 sha256 renew-int leaf.ext localhost
cat renew-leaf.pem renew-int.pem renew-new.pem > renew-chain.pem

# A new root that the old root has cross signed, the way a CA brings in a root.
# x-chain: leaf, intermediate, cross certificate; x-rev: the last two exchanged
root xold-root p256 sha256
root xnew-root p256 sha256
cross() { # out digest days
    $O req -new -key xnew-root.key -subj "/CN=xnew-root" -out xcross.csr
    $O x509 -req -in xcross.csr -CA xold-root.pem -CAkey xold-root.key -"$2" -days "$3" \
        -set_serial "0x$($O rand -hex 8)" -extfile ca.ext -out "$1.pem" 2>/dev/null
}
cross xcross sha256 3650
cross xcross-short sha256 1
spoil xcross.pem xcross-bad.pem
issue x-int p256 sha256 xnew-root ca.ext x-int
issue x-leaf p256 sha256 x-int leaf.ext localhost
spoil x-int.pem x-badint.pem
spoil x-leaf.pem x-badleaf.pem
cat x-leaf.pem x-int.pem xcross.pem > x-chain.pem
cat x-leaf.pem xcross.pem x-int.pem > x-rev-chain.pem
cat x-leaf.pem x-badint.pem xcross.pem > x-badint-chain.pem
cat x-badleaf.pem x-int.pem xcross.pem > x-badleaf-chain.pem
cat x-leaf.pem x-int.pem xcross-bad.pem > x-badcross-chain.pem
cat x-leaf.pem x-int.pem xcross-short.pem > x-shortcross-chain.pem
# What a server under the new root sends once the cross certificate is gone
cat x-leaf.pem x-int.pem > x-newonly-chain.pem
cat x-leaf.pem xcross-bad.pem x-int.pem > x-rev-badcross-chain.pem
# Ends in the self signed new root instead of the cross certificate
cat x-leaf.pem x-int.pem xnew-root.pem > x-selfsigned-chain.pem

# Cross certificates that are not the new root under another signature: another
# key with its name, its key with another name
key p256 other-key.key
$O req -new -key other-key.key -subj "/CN=xnew-root" -out other.csr
$O x509 -req -in other.csr -CA xold-root.pem -CAkey xold-root.key -sha256 -days 1 \
    -set_serial "0x$($O rand -hex 8)" -extfile ca.ext -out xcross-otherkey.pem 2>/dev/null
$O req -new -key xnew-root.key -subj "/CN=other-name" -out other.csr
$O x509 -req -in other.csr -CA xold-root.pem -CAkey xold-root.key -sha256 -days 3650 \
    -set_serial "0x$($O rand -hex 8)" -extfile ca.ext -out other-name.pem 2>/dev/null
spoil other-name.pem xcross-othername.pem
cat x-leaf.pem x-int.pem xcross-otherkey.pem > x-otherkey-chain.pem
cat x-leaf.pem x-int.pem xcross-othername.pem > x-othername-chain.pem
# An old root whose name constraints the cross certificate breaks
key p256 ncold-root.key
$O req -x509 -new -key ncold-root.key -sha256 -days 3650 -subj /CN=ncold-root \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -addext 'nameConstraints=critical,permitted;DNS:example.com' -out ncold-root.pem
$O x509 -in ncold-root.pem -outform der -out ncold-root.der
{ cat ca.ext; echo subjectAltName=DNS:outside.test; } > outside.ext
$O req -new -key xnew-root.key -subj "/CN=xnew-root" -out other.csr
$O x509 -req -in other.csr -CA ncold-root.pem -CAkey ncold-root.key -sha256 -days 3650 \
    -set_serial "0x$($O rand -hex 8)" -extfile outside.ext -out xcross-outside.pem 2>/dev/null
cat x-leaf.pem x-int.pem xcross-outside.pem > x-outside-chain.pem
# Other keys that claim the key identifier of the new root
skid=$($O x509 -in xnew-root.pem -noout -ext subjectKeyIdentifier | sed -n 2p | tr -d ' ')
sed "s/^subjectKeyIdentifier=.*/subjectKeyIdentifier=$skid/" ca.ext > claimed.ext
for c in p256 p384; do
    key $c claim-$c.key
    $O req -new -key claim-$c.key -subj "/CN=xnew-root" -out claim.csr
    $O x509 -req -in claim.csr -CA xold-root.pem -CAkey xold-root.key -sha256 -days 1 \
        -set_serial "0x$($O rand -hex 8)" -extfile claimed.ext -out xcross-claim-$c.pem 2>/dev/null
    cat x-leaf.pem x-int.pem xcross-claim-$c.pem > x-claim-$c-chain.pem
done

# Cross certificates with the name and key identifier of the new root and a key
# that is its key in one half of the SubjectPublicKeyInfo only: y is all in the
# second half of the 91 bytes, the altered byte of x in the first. The signature
# was made over the real key
python3 -I "$T/alter_sig.py" negate-y xcross.pem xcross-half1.pem
python3 -I "$T/alter_sig.py" flip-x xcross.pem xcross-half2.pem
for h in half1 half2; do
    cat x-leaf.pem x-int.pem xcross-$h.pem > x-$h-chain.pem
    cat x-leaf.pem x-badint.pem xcross-$h.pem > x-$h-badint-chain.pem
done

# Chains that must stay refused when a forged cross certificate is passed over.
# x-fr: the real name, key identifier and key, a signature that is wrong
cp xcross-bad.pem x-fr.pem
# x-fa: the name and key identifier, another key, a signature that is wrong
key p256 atk.key
$O req -new -key atk.key -subj "/CN=xnew-root" -out atk.csr
$O x509 -req -in atk.csr -CA xold-root.pem -CAkey xold-root.key -sha256 -days 3650 \
    -set_serial "0x$($O rand -hex 8)" -extfile claimed.ext -out atk-unspoilt.pem 2>/dev/null
spoil atk-unspoilt.pem x-fa.pem
# The attacker's own certificate of that name and key identifier, to issue with
$O req -x509 -new -key atk.key -sha256 -days 3650 -subj /CN=xnew-root \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -addext "subjectKeyIdentifier=$skid" -out atk-ca.pem
cp atk.key atk-ca.key
# The same certificates without key identifiers
sed 's/^\(.*KeyIdentifier\)=.*/\1=none/' ca.ext > ca-noid.ext
sed 's/^\(.*KeyIdentifier\)=.*/\1=none/' leaf.ext > leaf-noid.ext
issue atk-int p256 sha256 atk-ca ca.ext atk-int
issue atk-leaf p256 sha256 atk-int leaf.ext localhost
issue atk-noid-int p256 sha256 atk-ca ca-noid.ext atk-noid-int
issue atk-noid-leaf p256 sha256 atk-noid-int leaf-noid.ext localhost
cat atk-leaf.pem atk-int.pem x-fr.pem > atk-fr-chain.pem
cat atk-leaf.pem atk-int.pem x-fa.pem > atk-key-chain.pem
cat atk-noid-leaf.pem atk-noid-int.pem x-fr.pem > atk-na-fr-chain.pem

# A constraint of a trusted root that the forged cross certificate of that root
# does not have. 'forged' is also a trust anchor in the controls
forged() { # name of the root
    $O req -new -key "$1.key" -subj "/CN=$1" -out forged.csr
    $O x509 -req -in forged.csr -CA xold-root.pem -CAkey xold-root.key -sha256 -days 3650 \
        -set_serial "0x$($O rand -hex 8)" -extfile ca.ext -out forged.pem 2>/dev/null
    spoil forged.pem "$1-forged.pem"
    $O x509 -in "$1-forged.pem" -outform der -out "$1-forged.der"
}
under() { # tag root extfile-of-the-intermediate extfile-of-the-leaf
    issue "$1-int" p256 sha256 "$2" "$3" "$1-int"
    issue "$1-leaf" p256 sha256 "$1-int" "$4" localhost
    cat "$1-leaf.pem" "$1-int.pem" "$2-forged.pem" > "$1-f-chain.pem"
    cat "$1-leaf.pem" "$1-int.pem" > "$1-chain.pem"
}
# permitted: example.com, the leaf is for localhost
forged ncold-root
under ncr ncold-root ca.ext leaf.ext
under ncr-na ncold-root ca-noid.ext leaf-noid.ext
# pathLen 0, with an intermediate under it
key p256 p0-root.key
$O req -x509 -new -key p0-root.key -sha256 -days 3650 -subj /CN=p0-root \
    -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign \
    -out p0-root.pem
$O x509 -in p0-root.pem -outform der -out p0-root.der
forged p0-root
under p0r p0-root ca.ext leaf.ext

# A cross certificate that is not valid yet; "ca" is the way to a start date that
# every OpenSSL has
printf '[ca]\ndefault_ca=d\n[d]\ndatabase=ca.db\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\nrand_serial=yes\nunique_subject=no\n[p]\ncommonName=supplied\n' > ca.cnf
: > ca.db
$O ca -batch -notext -config ca.cnf -cert xold-root.pem -keyfile xold-root.key -startdate 20900101000000Z \
    -enddate 20900102000000Z -extfile ca.ext -in other.csr -out xcross-notyet.pem 2>/dev/null
cat x-leaf.pem x-int.pem xcross-notyet.pem > x-notyetcross-chain.pem

# A certificate with the name and key of the new root, expired after a day, served
# as the certificate of the server
{ cat ca.ext; echo subjectAltName=DNS:localhost; } > anchorleaf.ext
$O x509 -req -in other.csr -CA xold-root.pem -CAkey xold-root.key -sha256 -days 1 \
    -set_serial "0x$($O rand -hex 8)" -extfile anchorleaf.ext -out x-anchorleaf.pem 2>/dev/null

# Certificates that expire after a day, the rest of their chains does not
days_issue() { # name issuer extfile subject days
    key p256 "$1.key"
    $O req -new -key "$1.key" -subj "/CN=$4" -out "$1.csr"
    $O x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -sha256 -days "$5" \
        -set_serial "0x$($O rand -hex 8)" -extfile "$3" -out "$1.pem" 2>/dev/null
}
days_issue x-shortleaf x-int leaf.ext localhost 1
cat x-shortleaf.pem x-int.pem xcross.pem > x-shortleaf-chain.pem
days_issue x-shortint xnew-root ca.ext x-shortint 1
days_issue x-undershort x-shortint leaf.ext localhost 3650
cat x-undershort.pem x-shortint.pem xcross.pem > x-shortint-chain.pem
# Bad children below a cross certificate that is passed over: x-int or x-leaf
# with a wrong signature, or expired, under a badly signed or expired cross
for c in bad short; do
    cat x-leaf.pem x-badint.pem xcross-$c.pem > x-$c-badint-chain.pem
    cat x-badleaf.pem x-int.pem xcross-$c.pem > x-$c-badleaf-chain.pem
    cat x-shortleaf.pem x-int.pem xcross-$c.pem > x-$c-shortleaf-chain.pem
    cat x-undershort.pem x-shortint.pem xcross-$c.pem > x-$c-shortint-chain.pem
done

# An intermediate that no trusted root signed, offered next to the real one
root rogue-root p256 sha256
issue rogue-int p256 sha256 rogue-root ca.ext x-int
issue rogue-leaf p256 sha256 rogue-int leaf.ext localhost
cat rogue-leaf.pem rogue-int.pem > rogue-chain.pem
cat rogue-leaf.pem rogue-int.pem x-int.pem xcross.pem > rogue-mixed-chain.pem
cat rogue-leaf.pem rogue-int.pem rogue-root.pem > rogue-full-chain.pem

# Fifty intermediates under one root
i=0
while [ $i -lt 50 ]; do
    n=many$(printf '%02d' $i)
    issue $n-int p256 sha256 p256-root ca.ext $n-int
    issue $n-leaf p256 sha256 $n-int leaf.ext localhost
    cat $n-leaf.pem $n-int.pem > $n-chain.pem
    i=$((i + 1))
done

# Roots whose key is for RSA-PSS only
for b in 1952 2048; do
    $O genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:$b -out pss$b-root.key 2>/dev/null
    $O req -x509 -new -key pss$b-root.key -sha256 -sigopt rsa_pss_saltlen:32 -days 3650 -subj /CN=pss$b-root \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out pss$b-root.pem
    $O x509 -in pss$b-root.pem -outform der -out pss$b-root.der
done

# A root with the serial number 0, as some public roots have
key p256 serial0-root.key
$O req -x509 -new -key serial0-root.key -sha256 -days 3650 -set_serial 0 -subj /CN=serial0-root \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out serial0-root.pem
$O x509 -in serial0-root.pem -outform der -out serial0-root.der

# A root without an authority key id
root noakid-root p256 sha256 none
issue noakid-int p256 sha256 noakid-root ca.ext noakid-int
issue noakid-leaf p256 sha256 noakid-int leaf.ext localhost
cat noakid-leaf.pem noakid-int.pem > noakid-chain.pem

touch done
