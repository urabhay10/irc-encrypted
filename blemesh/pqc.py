"""ctypes binding to libpqc_ffi.so (our C++ ML-KEM-768 + HKDF + AES-256-GCM)."""
import ctypes
import os

_here = os.path.dirname(os.path.abspath(__file__))
_lib = ctypes.CDLL(os.path.join(_here, "ffi", "build", "libpqc_ffi.so"))

_ek, _dk, _ct = ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
_lib.pqc_sizes(ctypes.byref(_ek), ctypes.byref(_dk), ctypes.byref(_ct))
EK_BYTES, DK_BYTES, CT_BYTES = _ek.value, _dk.value, _ct.value
INFO = b"pq-blemesh-v1"


def keygen():
    ek, dk = ctypes.create_string_buffer(EK_BYTES), ctypes.create_string_buffer(DK_BYTES)
    if _lib.pqc_keygen(ek, dk):
        raise RuntimeError("keygen failed")
    return ek.raw, dk.raw


def encaps(ek: bytes):
    ct, key = ctypes.create_string_buffer(CT_BYTES), ctypes.create_string_buffer(32)
    if _lib.pqc_encaps(ek, ct, key, INFO):
        raise RuntimeError("encaps failed")
    return ct.raw, key.raw


def decaps(dk: bytes, ct: bytes) -> bytes:
    key = ctypes.create_string_buffer(32)
    if _lib.pqc_decaps(dk, ct, key, INFO):
        raise RuntimeError("decaps failed")
    return key.raw


def seal(key: bytes, pt: bytes, aad: bytes = b"") -> bytes:
    out = ctypes.create_string_buffer(len(pt) + 28)
    if _lib.pqc_seal(key, pt, len(pt), aad, len(aad), out):
        raise RuntimeError("seal failed")
    return out.raw


def open_(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    pt = ctypes.create_string_buffer(max(len(blob) - 28, 1))
    rc = _lib.pqc_open(key, blob, len(blob), aad, len(aad), pt)
    if rc:
        raise ValueError("AES-GCM authentication failed" if rc == 2 else "bad ciphertext")
    return pt.raw[: len(blob) - 28]


def sha3(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(32)
    _lib.pqc_sha3_256(data, len(data), out)
    return out.raw
