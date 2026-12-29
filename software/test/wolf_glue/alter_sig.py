# Re-encodes the signature inside a certificate in a way DER does not allow. The
# signed part and the numbers r and s stay as they are.
#   alter_sig.py trailing|negative <in.pem> <out.pem>
# 'negative' exits with 3 when neither INTEGER has a leading 00 to drop.
import base64
import sys


def element(data, at):
    """(tag, value, next position) of the DER element at 'at'."""
    tag, length, at = data[at], data[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7F
        length, at = int.from_bytes(data[at:at + count], "big"), at + count
    return tag, data[at:at + length], at + length


def encode(tag, value):
    n = len(value)
    if n < 128:
        head = bytes([n])
    else:
        size = (n.bit_length() + 7) // 8
        head = bytes([0x80 | size]) + n.to_bytes(size, "big")
    return bytes([tag]) + head + value


def main(mode, source, target):
    text = open(source).read().split("-----")[2]
    _, certificate, _ = element(base64.b64decode(text), 0)
    _, _, after_tbs = element(certificate, 0)
    _, _, after_algorithm = element(certificate, after_tbs)
    _, bits, _ = element(certificate, after_algorithm)
    signature = bits[1:]  # after the count of unused bits
    if mode == "trailing":
        signature += b"\x00"
    else:
        _, pair, _ = element(signature, 0)
        _, r, after_r = element(pair, 0)
        _, s, _ = element(pair, after_r)
        if r[0] == 0:
            r = r[1:]
        elif s[0] == 0:
            s = s[1:]
        else:
            return 3
        signature = encode(0x30, encode(0x02, r) + encode(0x02, s))
    whole = encode(0x30, certificate[:after_algorithm] + encode(0x03, b"\x00" + signature))
    lines = base64.encodebytes(whole).decode()
    open(target, "w").write("-----BEGIN CERTIFICATE-----\n" + lines + "-----END CERTIFICATE-----\n")
    return 0


sys.exit(main(*sys.argv[1:]))
