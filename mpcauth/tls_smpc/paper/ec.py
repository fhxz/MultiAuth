"""Local P-256 multiplication through OpenSSL, never a Python secret-bit loop."""
import ctypes as C
from ctypes.util import find_library
import secrets

from ..key_exchange import ORDER, P, GENERATOR, validate_point

_lib = C.CDLL(find_library("crypto"))
for name,args,ret in (
    ("EC_GROUP_new_by_curve_name",[C.c_int],C.c_void_p),
    ("EC_GROUP_free",[C.c_void_p],None),
    ("EC_POINT_new",[C.c_void_p],C.c_void_p),
    ("EC_POINT_free",[C.c_void_p],None),
    ("BN_CTX_new",[],C.c_void_p),("BN_CTX_free",[C.c_void_p],None),
    ("BN_bin2bn",[C.c_void_p,C.c_int,C.c_void_p],C.c_void_p),
    ("BN_set_flags",[C.c_void_p,C.c_int],None),("BN_clear_free",[C.c_void_p],None),
    ("EC_POINT_oct2point",[C.c_void_p,C.c_void_p,C.c_void_p,C.c_size_t,C.c_void_p],C.c_int),
    ("EC_POINT_point2oct",[C.c_void_p,C.c_void_p,C.c_int,C.c_void_p,C.c_size_t,C.c_void_p],C.c_size_t),
    ("EC_POINT_mul",[C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p],C.c_int)):
    fn=getattr(_lib,name);fn.argtypes=args;fn.restype=ret

def multiply(scalar, point=GENERATOR):
    validate_point(point)
    if type(scalar) is not int or not 1<=scalar<ORDER:
        raise ValueError("invalid P-256 scalar")
    group=_lib.EC_GROUP_new_by_curve_name(415)
    ctx=_lib.BN_CTX_new();base=_lib.EC_POINT_new(group);out=_lib.EC_POINT_new(group)
    encoded=C.create_string_buffer(scalar.to_bytes(32,"big"))
    bn=_lib.BN_bin2bn(encoded,32,None)
    try:
        if not all((group,ctx,base,out,bn)):raise RuntimeError("OpenSSL allocation failed")
        _lib.BN_set_flags(bn,4)  # BN_FLG_CONSTTIME
        wire=C.create_string_buffer(point)
        if _lib.EC_POINT_oct2point(group,base,wire,len(point),ctx)!=1 or _lib.EC_POINT_mul(group,out,None,base,bn,ctx)!=1:
            raise ValueError("P-256 multiplication failed")
        result=C.create_string_buffer(65)
        if _lib.EC_POINT_point2oct(group,out,4,result,65,ctx)!=65:raise ValueError("infinite product")
        return result.raw
    finally:
        C.memset(encoded,0,32)
        _lib.BN_clear_free(bn);_lib.EC_POINT_free(base);_lib.EC_POINT_free(out)
        _lib.BN_CTX_free(ctx);_lib.EC_GROUP_free(group)

def fresh_scalar():
    return secrets.randbelow(ORDER-1)+1

def public_sum(points):
    result=None
    for encoded in points:
        x,y=validate_point(encoded)
        if result is None:result=(x,y);continue
        a,b=result
        if x==a and (y+b)%P==0:result=None;continue
        slope=((3*x*x-3)*pow(2*y,-1,P) if x==a else (y-b)*pow(x-a,-1,P))%P
        u=(slope*slope-x-a)%P;result=u,(slope*(a-u)-b)%P
    if result is None:raise ValueError("infinite public key")
    return b"\x04"+b"".join(v.to_bytes(32,"big") for v in result)
