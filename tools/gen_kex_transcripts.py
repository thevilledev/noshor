#!/usr/bin/env python3
"""Independent reference transcript generator for noshor RFC 10042 hybrid KEX.

Written directly from the specifications (zero third-party dependencies):
- FIPS 203 (ML-KEM-768 and ML-KEM-1024: Algorithms 7-18)
- RFC 7748 (X25519)
- FIPS 186-5 / SEC 1 (NIST P-384 uncompressed point + ECDH)
- RFC 10042 §2.1-2.5 (Hybrid PQ/T SSH KEX, K = HASH(K_PQ || K_CL), H)
- RFC 4253 §7.2 & RFC 5647 §5.1 (AES-256-GCM IV/key derivation)

Usage:
    python3 tools/gen_kex_transcripts.py
"""

import hashlib
import struct

# --- FIPS 203 ML-KEM (q = 3329, n = 256, zeta = 17) ---

Q = 3329
N = 256
ZETA = 17


def bit_rev7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


ZETAS = [pow(ZETA, bit_rev7(i), Q) for i in range(128)]
GAMMAS = [pow(ZETA, 2 * bit_rev7(i) + 1, Q) for i in range(128)]


def ntt(f):
    a = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def inv_ntt(f):
    a = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (zeta * (a[j + length] - t)) % Q
        length *= 2
    inv_128 = pow(128, Q - 2, Q)
    return [(x * inv_128) % Q for x in a]


def mul_ntt(a, b):
    out = [0] * 256
    for i in range(128):
        g = GAMMAS[i]
        a0, a1 = a[2 * i], a[2 * i + 1]
        b0, b1 = b[2 * i], b[2 * i + 1]
        out[2 * i] = (a0 * b0 + a1 * b1 * g) % Q
        out[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return out


def add_poly(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def sub_poly(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def sample_ntt(rho: bytes, i: int, j: int):
    xof = hashlib.shake_128(rho + bytes([j, i])).digest(840)
    a = []
    pos = 0
    while len(a) < 256:
        b0, b1, b2 = xof[pos], xof[pos + 1], xof[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 % 16)
        d2 = (b1 // 16) + 16 * b2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < 256:
            a.append(d2)
    return a


def sample_poly_cbd(eta: int, b: bytes):
    bits = []
    for byte in b:
        for k in range(8):
            bits.append((byte >> k) & 1)
    f = []
    for i in range(256):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f


def prf(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def compress(d: int, x: int) -> int:
    return (((x << d) + (Q // 2)) // Q) % (1 << d)


def decompress(d: int, y: int) -> int:
    return ((y * Q) + (1 << (d - 1))) >> d


def byte_encode(d: int, f) -> bytes:
    bits = []
    for val in f:
        for k in range(d):
            bits.append((val >> k) & 1)
    out = bytearray(32 * d)
    for i, bit in enumerate(bits):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def byte_decode(d: int, b: bytes):
    m = Q if d == 12 else (1 << d)
    bits = []
    for byte in b:
        for k in range(8):
            bits.append((byte >> k) & 1)
    out = []
    for i in range(256):
        val = 0
        for k in range(d):
            val |= bits[i * d + k] << k
        out.append(val % m)
    return out


def kpke_keygen(k: int, eta1: int, d_seed: bytes):
    g = hashlib.sha3_512(d_seed + bytes([k])).digest()
    rho, sigma = g[:32], g[32:]
    a_hat = [[sample_ntt(rho, i, j) for j in range(k)] for i in range(k)]
    n = 0
    s = []
    for _ in range(k):
        s.append(sample_poly_cbd(eta1, prf(eta1, sigma, n)))
        n += 1
    e = []
    for _ in range(k):
        e.append(sample_poly_cbd(eta1, prf(eta1, sigma, n)))
        n += 1
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = []
    for i in range(k):
        acc = e_hat[i]
        for j in range(k):
            acc = add_poly(acc, mul_ntt(a_hat[i][j], s_hat[j]))
        t_hat.append(acc)
    ek_pke = b"".join(byte_encode(12, p) for p in t_hat) + rho
    dk_pke = b"".join(byte_encode(12, p) for p in s_hat)
    return ek_pke, dk_pke


def kpke_encrypt(k: int, eta1: int, eta2: int, du: int, dv: int, ek_pke: bytes, m: bytes, r_seed: bytes) -> bytes:
    t_hat = [byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
    rho = ek_pke[384 * k : 384 * k + 32]
    a_hat = [[sample_ntt(rho, i, j) for j in range(k)] for i in range(k)]
    n = 0
    y = []
    for _ in range(k):
        y.append(sample_poly_cbd(eta1, prf(eta1, r_seed, n)))
        n += 1
    e1 = []
    for _ in range(k):
        e1.append(sample_poly_cbd(eta2, prf(eta2, r_seed, n)))
        n += 1
    e2 = sample_poly_cbd(eta2, prf(eta2, r_seed, n))
    y_hat = [ntt(p) for p in y]
    u = []
    for i in range(k):
        acc = [0] * 256
        for j in range(k):
            acc = add_poly(acc, mul_ntt(a_hat[j][i], y_hat[j]))
        u.append(add_poly(inv_ntt(acc), e1[i]))
    mu = [decompress(1, x) for x in byte_decode(1, m)]
    acc = [0] * 256
    for i in range(k):
        acc = add_poly(acc, mul_ntt(t_hat[i], y_hat[i]))
    v = add_poly(add_poly(inv_ntt(acc), e2), mu)
    c1 = b"".join(byte_encode(du, [compress(du, x) for x in p]) for p in u)
    c2 = byte_encode(dv, [compress(dv, x) for x in v])
    return c1 + c2


def mlkem_keygen_internal(params, seed64: bytes):
    k, eta1, _, _, _ = params
    ek, dk_pke = kpke_keygen(k, eta1, seed64[:32])
    dk = dk_pke + ek + hashlib.sha3_256(ek).digest() + seed64[32:]
    return ek, dk


def mlkem_encaps_internal(params, ek: bytes, m: bytes):
    k, eta1, eta2, du, dv = params
    kr = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    ct = kpke_encrypt(k, eta1, eta2, du, dv, ek, m, kr[32:])
    return ct, kr[:32]


MLKEM_768 = (3, 2, 2, 10, 4)
MLKEM_1024 = (4, 2, 2, 11, 5)

# --- RFC 7748 X25519 ---

P25519 = (1 << 255) - 19


def x25519(k_bytes: bytes, u_bytes: bytes) -> bytes:
    k = bytearray(k_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    scalar = int.from_bytes(k, "little")
    u_arr = bytearray(u_bytes)
    u_arr[31] &= 127
    u = int.from_bytes(u_arr, "little") % P25519
    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (scalar >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % P25519
        aa = (a * a) % P25519
        b = (x_2 - z_2) % P25519
        bb = (b * b) % P25519
        e = (aa - bb) % P25519
        c = (x_3 + z_3) % P25519
        d = (x_3 - z_3) % P25519
        da = (d * a) % P25519
        cb = (c * b) % P25519
        x_3 = pow((da + cb) % P25519, 2, P25519)
        z_3 = (x_1 * pow((da - cb) % P25519, 2, P25519)) % P25519
        x_2 = (aa * bb) % P25519
        z_2 = (e * (aa + 121665 * e)) % P25519
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, P25519 - 2, P25519)) % P25519
    return res.to_bytes(32, "little")


X25519_BASE = bytes([9] + [0] * 31)

# --- NIST P-384 (FIPS 186-5 / SEC 1) ---

P384_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
P384_A = P384_P - 3
P384_GX = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7
P384_GY = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F


def p384_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P384_P == 0:
        return None
    if p1 == p2:
        lam = ((3 * x1 * x1 + P384_A) * pow(2 * y1, P384_P - 2, P384_P)) % P384_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P384_P, P384_P - 2, P384_P)) % P384_P
    x3 = (lam * lam - x1 - x2) % P384_P
    y3 = (lam * (x1 - x3) - y1) % P384_P
    return (x3, y3)


def p384_mul(k: int, pt):
    acc = None
    addend = pt
    while k > 0:
        if k & 1:
            acc = p384_add(acc, addend)
        addend = p384_add(addend, addend)
        k >>= 1
    return acc


def p384_encode_uncompressed(pt) -> bytes:
    x, y = pt
    return b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")


# --- SSH RFC 4253 / RFC 10042 ---


def ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def derive_key(hash_fn, k_bytes: bytes, h_bytes: bytes, label: bytes, session_id: bytes, out_len: int) -> bytes:
    k_str = ssh_string(k_bytes)
    acc = hash_fn(k_str + h_bytes + label + session_id).digest()
    while len(acc) < out_len:
        acc += hash_fn(k_str + h_bytes + acc).digest()
    return acc[:out_len]


def run_transcripts():
    v_c = b"SSH-2.0-noshor_0.1.0"
    v_s = b"SSH-2.0-noshor_0.1.0"
    i_c = bytes([20]) + bytes(range(1, 33))
    i_s = bytes([20]) + bytes(range(33, 65))
    k_s = b"test-host-key-blob-fixed-transcript"

    # 1. mlkem1024nistp384-sha384
    c_mlkem_seed = bytes([(i * 7 + 3) & 0xFF for i in range(64)])
    c_p384_d = bytes([(i * 11 + 5) & 0xFF for i in range(48)])
    s_mlkem_m = bytes([(i * 13 + 9) & 0xFF for i in range(32)])
    s_p384_d = bytes([(i * 17 + 1) & 0xFF for i in range(48)])

    c_ek, _ = mlkem_keygen_internal(MLKEM_1024, c_mlkem_seed)
    c_q = p384_mul(int.from_bytes(c_p384_d, "big"), (P384_GX, P384_GY))
    c_init_1024 = c_ek + p384_encode_uncompressed(c_q)
    assert len(c_init_1024) == 1665

    s_ct, k_pq = mlkem_encaps_internal(MLKEM_1024, c_ek, s_mlkem_m)
    s_q = p384_mul(int.from_bytes(s_p384_d, "big"), (P384_GX, P384_GY))
    s_reply_1024 = s_ct + p384_encode_uncompressed(s_q)
    assert len(s_reply_1024) == 1665

    k_cl = p384_mul(int.from_bytes(s_p384_d, "big"), c_q)[0].to_bytes(48, "big")
    k_1024 = hashlib.sha384(k_pq + k_cl).digest()
    h_1024 = hashlib.sha384(
        ssh_string(v_c)
        + ssh_string(v_s)
        + ssh_string(i_c)
        + ssh_string(i_s)
        + ssh_string(k_s)
        + ssh_string(c_init_1024)
        + ssh_string(s_reply_1024)
        + ssh_string(k_1024)
    ).digest()

    print("=== mlkem1024nistp384-sha384 ===")
    print("C_INIT_SHA256 =", hashlib.sha256(c_init_1024).hexdigest())
    print("S_REPLY_SHA256 =", hashlib.sha256(s_reply_1024).hexdigest())
    print("K =", k_1024.hex())
    print("H =", h_1024.hex())
    print("IV_C2S =", derive_key(hashlib.sha384, k_1024, h_1024, b"A", h_1024, 12).hex())
    print("IV_S2C =", derive_key(hashlib.sha384, k_1024, h_1024, b"B", h_1024, 12).hex())
    print("KEY_C2S =", derive_key(hashlib.sha384, k_1024, h_1024, b"C", h_1024, 32).hex())
    print("KEY_S2C =", derive_key(hashlib.sha384, k_1024, h_1024, b"D", h_1024, 32).hex())

    # 2. mlkem768x25519-sha256
    c_mlkem768_seed = bytes([(i * 5 + 11) & 0xFF for i in range(64)])
    c_x25519_sk = bytes([(i * 19 + 7) & 0xFF for i in range(32)])
    s_mlkem768_m = bytes([(i * 23 + 3) & 0xFF for i in range(32)])
    s_x25519_sk = bytes([(i * 29 + 13) & 0xFF for i in range(32)])

    c_ek768, _ = mlkem_keygen_internal(MLKEM_768, c_mlkem768_seed)
    c_xpk = x25519(c_x25519_sk, X25519_BASE)
    c_init_768 = c_ek768 + c_xpk
    assert len(c_init_768) == 1216

    s_ct768, k_pq768 = mlkem_encaps_internal(MLKEM_768, c_ek768, s_mlkem768_m)
    s_xpk = x25519(s_x25519_sk, X25519_BASE)
    s_reply_768 = s_ct768 + s_xpk
    assert len(s_reply_768) == 1120

    k_cl768 = x25519(s_x25519_sk, c_xpk)
    assert k_cl768 == x25519(c_x25519_sk, s_xpk)
    k_768 = hashlib.sha256(k_pq768 + k_cl768).digest()
    h_768 = hashlib.sha256(
        ssh_string(v_c)
        + ssh_string(v_s)
        + ssh_string(i_c)
        + ssh_string(i_s)
        + ssh_string(k_s)
        + ssh_string(c_init_768)
        + ssh_string(s_reply_768)
        + ssh_string(k_768)
    ).digest()

    print("\n=== mlkem768x25519-sha256 ===")
    print("C_INIT_SHA256 =", hashlib.sha256(c_init_768).hexdigest())
    print("S_REPLY_SHA256 =", hashlib.sha256(s_reply_768).hexdigest())
    print("K =", k_768.hex())
    print("H =", h_768.hex())
    print("IV_C2S =", derive_key(hashlib.sha256, k_768, h_768, b"A", h_768, 12).hex())
    print("IV_S2C =", derive_key(hashlib.sha256, k_768, h_768, b"B", h_768, 12).hex())
    print("KEY_C2S =", derive_key(hashlib.sha256, k_768, h_768, b"C", h_768, 32).hex())
    print("KEY_S2C =", derive_key(hashlib.sha256, k_768, h_768, b"D", h_768, 32).hex())


if __name__ == "__main__":
    run_transcripts()
