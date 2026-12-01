"""Regenerate the little-endian Ed25519 base-point table used by the Metal shader."""

from pathlib import Path
from struct import pack


P = 2**255 - 19
D = -121665 * pow(121666, -1, P) % P
# RFC 8032 section 5.1, affine coordinates of B.
BASE = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    4 * pow(5, -1, P) % P,
)


def add(a, b):
    x1, y1 = a
    x2, y2 = b
    cross = D * x1 * x2 * y1 * y2 % P
    return (
        (x1 * y2 + y1 * x2) * pow(1 + cross, -1, P) % P,
        (y1 * y2 + x1 * x2) * pow(1 - cross, -1, P) % P,
    )


def encode_field(value):
    """Balanced ref10 limbs, alternating between 26 and 25 bits."""
    remaining = value % P
    limbs = []
    for index in range(10):
        bits = 26 - index % 2
        half = 1 << (bits - 1)
        limb = (remaining + half) % (1 << bits) - half
        limbs.append(limb)
        remaining = (remaining - limb) >> bits
    # A carry out of the top limb is 2^255 == 19 mod P.
    limbs[0] += 19 * remaining
    return pack('<10i', *limbs)


def generate():
    output = bytearray()
    base = BASE
    # Row i contains [1..128] * 256**i * B in Niels coordinates.
    for _ in range(32):
        point = (0, 1)
        for _ in range(128):
            point = add(point, base)
            x, y = point
            for value in (y + x, y - x, 2 * D * x * y):
                output.extend(encode_field(value))
        for _ in range(8):
            base = add(base, base)
    return output


if __name__ == '__main__':
    Path(__file__).with_name('basepoint.bin').write_bytes(generate())
