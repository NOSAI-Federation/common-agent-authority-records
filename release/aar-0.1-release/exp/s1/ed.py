# RFC 8032 reference arithmetic (section 6 style), test use only
import hashlib, os, json, base64, sys
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p-2, p) % p
I = pow(2, (p-1)//4, p)
def inv(x): return pow(x, p-2, p)
def xrecover(y):
    xx = (y*y-1) * inv(d*y*y+1)
    x = pow(xx, (p+3)//8, p)
    if (x*x - xx) % p != 0: x = (x*I) % p
    if x % 2 != 0: x = p-x
    return x
By = 4 * inv(5) % p; Bx = xrecover(By)
B = (Bx % p, By % p, 1, Bx*By % p)
def add(P,Q):
    x1,y1,z1,t1=P; x2,y2,z2,t2=Q
    A=(y1-x1)*(y2-x2)%p; Bb=(y1+x1)*(y2+x2)%p; C=t1*2*d*t2%p; D=z1*2*z2%p
    E=Bb-A; F=D-C; G=D+C; H=Bb+A
    return (E*F%p, G*H%p, F*G%p, E*H%p)
def mul(s,P):
    Q=(0,1,1,0)
    while s>0:
        if s&1: Q=add(Q,P)
        P=add(P,P); s>>=1
    return Q
def enc(P):
    x,y,z,t=P; zi=inv(z); x=x*zi%p; y=y*zi%p
    return (y | ((x&1)<<255)).to_bytes(32,'little')
def H(m): return int.from_bytes(hashlib.sha512(m).digest(),'little')
# find a point of order 8: decode candidates
def dec(b):
    y=int.from_bytes(b,'little'); s=y>>255; y&=(1<<255)-1
    if y>=p: return None
    xx=(y*y-1)*inv(d*y*y+1)%p
    x=pow(xx,(p+3)//8,p)
    if (x*x-xx)%p!=0: x=x*I%p
    if (x*x-xx)%p!=0: return None
    if x==0 and s==1: return None
    if (x&1)!=s: x=p-x
    return (x,y,1,x*y%p)
def is_ident(P): return enc(P)==enc((0,1,1,0))
