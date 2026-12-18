"""
GABX GNX-P1600 v2.1 — normative reference implementation
Status: research reference; not approved for cryptographic deployment.
"""
MASK = (1 << 64) - 1
WORDS = 25
ROUNDS = 16
POLY = 0x25
RC = (
    0x243F6A8885A308D3, 0x13198A2E03707344,
    0xA4093822299F31D0, 0x082EFA98EC4E6C89,
    0x452821E638D01377, 0xBE5466CF34E90C6C,
    0xC0AC29B7C97C50DD, 0x3F84D5B5B5470917,
    0x9216D5D98979FB1B, 0xD1310BA698DFB5AC,
    0x2FFD72DBD01ADFB7, 0xB8E1AFED6A267E96,
    0xBA7C9045F12C7F99, 0x24A19947B3916CF7,
    0x0801F2E2858EFC16, 0x636920D871574E69,
)
ROT = (0,1,7,12,18,23,4,9,15,21,2,8,14,20,25,6,11,17,22,28,10,16,19,24,30)

def rol(x, n):
    n %= 64
    x &= MASK
    return x if n == 0 else ((x << n) | (x >> (64-n))) & MASK

def ror(x, n):
    return rol(x, -n)

def gf_mul(a, b):
    """Multiply two GF(32) elements using x^5+x^2+1 (0x25)."""
    out = 0
    while b:
        if b & 1:
            out ^= a
        b >>= 1
        a <<= 1
        if a & 0x20:
            a ^= POLY
    return out & 0x1F

def gf_pow(a, exponent):
    result = 1
    while exponent:
        if exponent & 1:
            result = gf_mul(result, a)
        a = gf_mul(a, a)
        exponent >>= 1
    return result

def sbox_value(a):
    if not 0 <= a < 32:
        raise ValueError("S-box input must be in [0,31]")
    return 0 if a == 0 else gf_pow(a, 30)

SBOX = tuple(sbox_value(i) for i in range(32))
INV_SBOX = tuple(SBOX.index(i) for i in range(32))

def check_state(state):
    if not isinstance(state, (list, tuple)) or len(state) != WORDS:
        raise ValueError("state must contain exactly 25 unsigned 64-bit words")
    if any(type(v) is not int or not 0 <= v <= MASK for v in state):
        raise ValueError("each state word must be an unsigned 64-bit integer")

def substitute_row(words, y, table):
    base = 5*y
    lanes = words[base:base+5]
    out = [0]*5
    for bit in range(64):
        value = sum(((lanes[x] >> bit) & 1) << x for x in range(5))
        mapped = table[value]
        for x in range(5):
            out[x] |= ((mapped >> x) & 1) << bit
    words[base:base+5] = out

def diffuse(words, r):
    for y in range(5):
        for x in range(5):
            dst, src = x+5*y, ((x+1)%5)+5*y
            words[dst] ^= rol(words[src], (r+x+3*y+1)%64)
    for x in range(5):
        for y in range(5):
            dst, src = x+5*y, x+5*((y+1)%5)
            words[dst] ^= rol(words[src], (2*r+2*x+y+5)%64)
    for y in range(5):
        for x in range(5):
            dst, src = x+5*y, ((x+1)%5)+5*((y+1)%5)
            words[dst] ^= rol(words[src], (3*r+5*x+7*y+11)%64)
    for i in range(WORDS):
        words[i] &= MASK

def diffuse_inverse(words, r):
    ops = []
    for y in range(5):
        for x in range(5):
            ops.append((x+5*y, ((x+1)%5)+5*y, (r+x+3*y+1)%64))
    for x in range(5):
        for y in range(5):
            ops.append((x+5*y, x+5*((y+1)%5), (2*r+2*x+y+5)%64))
    for y in range(5):
        for x in range(5):
            ops.append((x+5*y, ((x+1)%5)+5*((y+1)%5), (3*r+5*x+7*y+11)%64))
    for dst, src, shift in reversed(ops):
        words[dst] ^= rol(words[src], shift)
        words[dst] &= MASK

def lane_map(words, r):
    moved = [0]*WORDS
    for src in range(WORDS):
        x, y = src%5, src//5
        dx = (x+2*y+r)%5
        dy = (2*x+y+1)%5
        moved[dx+5*dy] = rol(words[src], ROT[src]+r)
    return moved

def lane_map_inverse(words, r):
    restored = [0]*WORDS
    for src in range(WORDS):
        x, y = src%5, src//5
        dx = (x+2*y+r)%5
        dy = (2*x+y+1)%5
        restored[src] = ror(words[dx+5*dy], ROT[src]+r)
    return restored

def round_forward(state, r):
    a = list(state)
    diffuse(a, r)
    for y in range(5):
        substitute_row(a, y, SBOX)
    a = lane_map(a, r)
    a[0] ^= RC[r]
    a[12] = (a[12] + rol(a[0], r+7)) & MASK
    a[24] ^= rol(a[12], r+13)
    return a

def round_inverse(state, r):
    a = list(state)
    a[24] ^= rol(a[12], r+13)
    a[12] = (a[12] - rol(a[0], r+7)) & MASK
    a[0] ^= RC[r]
    a = lane_map_inverse(a, r)
    for y in range(5):
        substitute_row(a, y, INV_SBOX)
    diffuse_inverse(a, r)
    return a

def permute(state):
    check_state(state)
    a = list(state)
    for r in range(ROUNDS):
        a = round_forward(a, r)
    return a

def permute_inverse(state):
    check_state(state)
    a = list(state)
    for r in reversed(range(ROUNDS)):
        a = round_inverse(a, r)
    return a
