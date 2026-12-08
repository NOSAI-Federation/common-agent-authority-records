"""Ed25519 verification with the five conditions of section 6, pure Python (RFC 8032)."""
import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

# extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, xy = T/Z
IDENT = (0, 1, 1, 0)


def _add(p1, p2):
    X1, Y1, Z1, T1 = p1
    X2, Y2, Z2, T2 = p2
    A = (Y1 - X1) * (Y2 - X2) % P
    B = (Y1 + X1) * (Y2 + X2) % P
    C = T1 * 2 * D * T2 % P
    Dd = Z1 * 2 * Z2 % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(s, pt):
    q = IDENT
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _eq(p1, p2):
    X1, Y1, Z1, _ = p1
    X2, Y2, Z2, _ = p2
    return (X1 * Z2 - X2 * Z1) % P == 0 and (Y1 * Z2 - Y2 * Z1) % P == 0


def _neg(pt):
    X, Y, Z, T = pt
    return ((-X) % P, Y, Z, (-T) % P)


def _recover_x(y, sign):
    # RFC 8032 5.1.3 steps 2-4
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    x = (u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P)) % P
    vx2 = v * x * x % P
    if vx2 == u % P:
        pass
    elif vx2 == (-u) % P:
        x = x * SQRT_M1 % P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if x & 1 != sign:
        x = P - x
    return x


def decode_point(b):
    """Canonical decoding (RFC 8032 5.1.3): None on failure."""
    if len(b) != 32:
        return None
    n = int.from_bytes(b, 'little')
    sign = n >> 255
    y = n & ((1 << 255) - 1)
    if y >= P:
        return None
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
BASE = (_GX, _GY, 1, _GX * _GY % P)


def verify(pub_bytes, msg, sig_bytes):
    """Return None when accepted, else 'INVALID_VERIFICATION_KEY' or 'INVALID_SIGNATURE'."""
    A = decode_point(pub_bytes)                      # condition 1
    if A is None:
        return 'INVALID_VERIFICATION_KEY'
    if _eq(A, IDENT) or not _eq(_mul(L, A), IDENT):  # condition 2
        return 'INVALID_VERIFICATION_KEY'
    if len(sig_bytes) != 64:
        return 'INVALID_SIGNATURE'
    Rb, Sb = sig_bytes[:32], sig_bytes[32:]
    R = decode_point(Rb)                             # condition 3
    if R is None:
        return 'INVALID_SIGNATURE'
    S = int.from_bytes(Sb, 'little')
    if S >= L:                                       # condition 4
        return 'INVALID_SIGNATURE'
    k = int.from_bytes(hashlib.sha512(Rb + pub_bytes + msg).digest(), 'little') % L
    lhs = _mul(S, BASE)                              # condition 5, cofactorless
    rhs = _add(R, _mul(k, A))
    if not _eq(lhs, rhs):
        return 'INVALID_SIGNATURE'
    return None
