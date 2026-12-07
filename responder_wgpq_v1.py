#!/usr/bin/env python3
"""
WGPQ-v1 Post-Quantum WireGuard-Style VPN - Peer R (Responder)
Implements: ML-KEM-768, ML-DSA-65, SHA3-256, HKDF-HMAC-SHA3-256,
ChaCha20-Poly1305, Stateless Retry Cookie, UDP Fragmentation, Replay Window.
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import time
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# --- Constants ---
DOMAIN = b"WGPQ-v1"
MAGIC_LOGICAL = b"WGPQ"
MAGIC_FRAG = b"WGPH"
VERSION = 1
SUITE_ID = 1
MAX_FRAG_PAYLOAD = 1182
COOKIE_EPOCH_SEC = 15
REPLAY_WINDOW_SIZE = 8192

# --- Crypto Backend Adapter (liboqs-python OR pure-python kyber-py/dilithium-py) ---
class PQCBackend:
    def __init__(self, backend_name="auto"):
        self.mode = None
        if backend_name in ("auto", "oqs"):
            try:
                import oqs
                self.oqs = oqs
                self.mode = "oqs"
                return
            except ImportError:
                if backend_name == "oqs":
                    raise RuntimeError("Thư viện 'oqs' (liboqs-python) chưa được cài đặt.")
        if backend_name in ("auto", "pure"):
            try:
                from kyber_py.ml_kem import ML_KEM_768
                from dilithium_py.ml_dsa import ML_DSA_65
                self.ML_KEM_768 = ML_KEM_768
                self.ML_DSA_65 = ML_DSA_65
                self.mode = "pure"
                return
            except ImportError:
                raise RuntimeError(
                    "Vui lòng cài đặt: pip install kyber-py dilithium-py cryptography"
                )

    def dsa_keygen(self):
        if self.mode == "oqs":
            with self.oqs.Signature("ML-DSA-65") as sig:
                pk = sig.generate_keypair()
                sk = sig.export_secret_key()
                return pk, sk
        return self.ML_DSA_65.keygen()

    def dsa_sign(self, sk: bytes, msg: bytes) -> bytes:
        if self.mode == "oqs":
            with self.oqs.Signature("ML-DSA-65", sk) as sig:
                return sig.sign(msg)
        return self.ML_DSA_65.sign(sk, msg, ctx=DOMAIN)

    def dsa_verify(self, pk: bytes, msg: bytes, signature: bytes) -> bool:
        if self.mode == "oqs":
            with self.oqs.Signature("ML-DSA-65") as sig:
                return sig.verify(msg, signature, pk)
        return self.ML_DSA_65.verify(pk, msg, signature, ctx=DOMAIN)

    def kem_encaps(self, ek: bytes):
        if self.mode == "oqs":
            with self.oqs.KeyEncapsulation("ML-KEM-768") as kem:
                ct, ss = kem.encap_secret(ek)
                return ct, ss
        # kyber-py returns (shared_secret, ciphertext)
        ss, ct = self.ML_KEM_768.encaps(ek)
        return ct, ss


# --- Protocol Encoding & Symmetric Primitives ---
def H(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()

def MAC(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha3_256).digest()

def E(*fields: bytes) -> bytes:
    return b"".join(struct.pack("!I", len(f)) + f for f in fields)

def Hdr(msg_type: int) -> bytes:
    return MAGIC_LOGICAL + struct.pack("!BBH", VERSION, msg_type, SUITE_ID)

def peer_id(pk: bytes) -> bytes:
    return H(E(b"peer-id", pk))

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return MAC(salt, ikm)

def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    t = b""
    okm = b""
    counter = 1
    while len(okm) < length:
        t = MAC(prk, t + info + bytes([counter]))
        okm += t
        counter += 1
    return okm[:length]

def encode_endpoint(addr) -> bytes:
    ip_str, port = addr
    try:
        ip_raw = socket.inet_pton(socket.AF_INET, ip_str)
        family = 4
    except OSError:
        ip_raw = socket.inet_pton(socket.AF_INET6, ip_str)
        family = 6
    return struct.pack("!B", family) + ip_raw + struct.pack("!H", port)


# --- Replay Window (8192 packets) ---
class ReplayWindow:
    def __init__(self, size: int = REPLAY_WINDOW_SIZE):
        self.size = size
        self.highest = -1
        self.bitmap = 0

    def check_and_update(self, counter: int) -> bool:
        if counter < 0:
            return False
        if counter > self.highest:
            shift = counter - self.highest
            if shift >= self.size:
                self.bitmap = 1
            else:
                self.bitmap = ((self.bitmap << shift) | 1) & ((1 << self.size) - 1)
            self.highest = counter
            return True
        diff = self.highest - counter
        if diff >= self.size:
            return False
        if (self.bitmap >> diff) & 1:
            return False
        self.bitmap |= (1 << diff)
        return True


# --- Fragmentation Helpers ---
def pack_fragments(msg_type: int, x: bytes, payload: bytes, token: bytes = b"\x00" * 24):
    total_len = len(payload)
    if total_len == 0:
        hdr = MAGIC_FRAG + struct.pack("!BB16sHBB24s", VERSION, msg_type, x, 0, 0, 0, token)
        return [hdr]
    frag_cnt = (total_len + MAX_FRAG_PAYLOAD - 1) // MAX_FRAG_PAYLOAD
    frags = []
    for idx in range(frag_cnt):
        chunk = payload[idx * MAX_FRAG_PAYLOAD : (idx + 1) * MAX_FRAG_PAYLOAD]
        hdr = MAGIC_FRAG + struct.pack(
            "!BB16sHBB24s", VERSION, msg_type, x, total_len, idx, frag_cnt, token
        )
        frags.append(hdr + chunk)
    return frags

def parse_fragment(datagram: bytes):
    if len(datagram) < 50 or datagram[:4] != MAGIC_FRAG:
        return None
    ver, mtype, x, total_len, idx, cnt, token = struct.unpack("!BB16sHBB24s", datagram[4:50])
    if ver != VERSION:
        return None
    return mtype, x, total_len, idx, cnt, token, datagram[50:]


# --- Responder Server ---
class PeerR:
    def __init__(self, host, port, sk_r, pk_r, pk_i, backend: PQCBackend):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.listener_addr = self.sock.getsockname()
        self.sk_r = sk_r
        self.pk_r = pk_r
        self.pk_i = pk_i
        self.id_r = peer_id(pk_r)
        self.id_i = peer_id(pk_i)
        self.pqc = backend

        self.cookie_keys = {}
        self.reassembly = {}   # (addr, x, mtype) -> {cnt, total_len, token, parts, ts}
        self.pending = {}      # x -> dict
        self.sessions = {}     # b_idx -> dict

    def _get_cookie_key(self, epoch: int) -> bytes:
        if epoch not in self.cookie_keys:
            self.cookie_keys[epoch] = secrets.token_bytes(32)
            # Keep only current and previous epoch
            for old in list(self.cookie_keys.keys()):
                if old < epoch - 1:
                    del self.cookie_keys[old]
        return self.cookie_keys[epoch]

    def make_cookie(self, src_addr, x: bytes) -> bytes:
        epoch = int(time.time()) // COOKIE_EPOCH_SEC
        ku = self._get_cookie_key(epoch)
        tag = MAC(
            ku,
            E(DOMAIN, b"retry", encode_endpoint(src_addr),
              encode_endpoint(self.listener_addr), x, struct.pack("!Q", epoch)),
        )[:16]
        return struct.pack("!Q", epoch) + tag

    def verify_cookie(self, src_addr, x: bytes, token: bytes) -> bool:
        if len(token) != 24:
            return False
        epoch = struct.unpack("!Q", token[:8])[0]
        now_epoch = int(time.time()) // COOKIE_EPOCH_SEC
        if epoch not in (now_epoch, now_epoch - 1):
            return False
        ku = self.cookie_keys.get(epoch)
        if not ku:
            return False
        expected = MAC(
            ku,
            E(DOMAIN, b"retry", encode_endpoint(src_addr),
              encode_endpoint(self.listener_addr), x, struct.pack("!Q", epoch)),
        )[:16]
        return hmac.compare_digest(token[8:], expected)

    def send_logical(self, addr, msg_type: int, x: bytes, payload: bytes):
        for pkt in pack_fragments(msg_type, x, payload):
            self.sock.sendto(pkt, addr)

    def handle_m1(self, addr, m1: bytes):
        if len(m1) != 4589:
            return
        b1 = m1[:1280]
        s1 = m1[1280:]
        if b1[:8] != Hdr(1):
            return
        id_i_in = b1[8:40]
        id_r_in = b1[40:72]
        x = b1[72:88]
        a = b1[88:96]
        e = b1[96:1280]

        if id_i_in != self.id_i or id_r_in != self.id_r:
            return
        if not self.pqc.dsa_verify(self.pk_i, E(DOMAIN, b"sig-I", b1), s1):
            print("[R] Invalid ML-DSA signature s1 in M1")
            return

        # Step 2: Encapsulate and derive keys
        b = secrets.token_bytes(8)
        while b == b"\x00" * 8 or b in self.sessions:
            b = secrets.token_bytes(8)
        y = secrets.token_bytes(32)
        h1 = H(E(DOMAIN, b"m1", m1))
        c, z = self.pqc.kem_encaps(e)

        b2 = Hdr(2) + x + a + b + y + h1 + c
        s2 = self.pqc.dsa_sign(self.sk_r, E(DOMAIN, b"sig-R", m1, b2))
        m2_0 = b2 + s2
        sid = H(E(DOMAIN, b"transcript", m1, m2_0))

        p = hkdf_extract(H(E(DOMAIN, b"extract")), z)
        k_r2 = hkdf_expand(p, E(DOMAIN, b"kc-R2", sid), 32)
        k_i3 = hkdf_expand(p, E(DOMAIN, b"kc-I3", sid), 32)
        k_r4 = hkdf_expand(p, E(DOMAIN, b"kc-R4", sid), 32)
        k_ir = hkdf_expand(p, E(DOMAIN, b"data-I-R", sid), 32)
        k_ri = hkdf_expand(p, E(DOMAIN, b"data-R-I", sid), 32)

        t2 = MAC(k_r2, E(DOMAIN, b"finished-R2", sid))
        m2 = m2_0 + t2

        # Erase z, p, k_r2 immediately
        del z, p, k_r2

        self.pending[x] = {
            "addr": addr, "a": a, "b": b, "sid": sid,
            "t2": t2, "k_i3": k_i3, "k_r4": k_r4,
            "k_ir": k_ir, "k_ri": k_ri, "m2": m2, "ts": time.monotonic(),
        }
        self.send_logical(addr, 2, x, m2)

    def handle_m3(self, addr, m3: bytes):
        if len(m3) != 104:
            return
        b3 = m3[:72]
        t3 = m3[72:]
        if b3[:8] != Hdr(3):
            return
        x = b3[8:24]
        a = b3[24:32]
        b = b3[32:40]
        sid = b3[40:72]

        ctx = self.pending.get(x)
        if not ctx or ctx["a"] != a or ctx["b"] != b or ctx["sid"] != sid:
            return

        expected_t3 = MAC(ctx["k_i3"], E(DOMAIN, b"finished-I3", b3, ctx["t2"]))
        if not hmac.compare_digest(t3, expected_t3):
            print("[R] Invalid confirmation tag t3 in M3")
            return

        b4 = Hdr(4) + x + a + b + sid
        t4 = MAC(ctx["k_r4"], E(DOMAIN, b"finished-R4", b4, ctx["t2"], t3))
        m4 = b4 + t4

        # Install session (receive ready, send activated on first packet from I)
        self.sessions[b] = {
            "addr": addr,
            "a": a,
            "aead_rx": ChaCha20Poly1305(ctx["k_ir"]),
            "aead_tx": ChaCha20Poly1305(ctx["k_ri"]),
            "tx_counter": 0,
            "rx_window": ReplayWindow(),
            "send_active": False,
        }
        del self.pending[x]
        self.send_logical(addr, 4, x, m4)

    def handle_data(self, addr, pkt: bytes):
        if len(pkt) < 40 or pkt[:8] != Hdr(16):
            return
        hdr = pkt[:24]
        b_idx = hdr[8:16]
        q = struct.unpack("!Q", hdr[16:24])[0]
        ct = pkt[24:]

        sess = self.sessions.get(b_idx)
        if not sess:
            return
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", q)
        try:
            pt = sess["aead_rx"].decrypt(nonce, ct, hdr)
        except Exception:
            return
        if not sess["rx_window"].check_and_update(q):
            return

        sess["send_active"] = True
        sess["addr"] = addr

        # Echo back encrypted payload (for tunnel testing & throughput benchmark)
        if pt:
            q_tx = sess["tx_counter"]
            sess["tx_counter"] += 1
            hdr_tx = Hdr(16) + sess["a"] + struct.pack("!Q", q_tx)
            nonce_tx = b"\x00\x00\x00\x00" + struct.pack("<Q", q_tx)
            ct_tx = sess["aead_tx"].encrypt(nonce_tx, pt, hdr_tx)
            self.sock.sendto(hdr_tx + ct_tx, addr)

    def run(self):
        print(f"[R] Listening on {self.listener_addr[0]}:{self.listener_addr[1]} (backend={self.pqc.mode})")
        while True:
            data, addr = self.sock.recvfrom(2048)
            if data[:4] == MAGIC_LOGICAL:
                self.handle_data(addr, data)
                continue

            parsed = parse_fragment(data)
            if not parsed:
                continue
            mtype, x, total_len, idx, cnt, token, chunk = parsed

            if mtype == 1:
                if not self.verify_cookie(addr, x, token):
                    cookie = self.make_cookie(addr, x)
                    retry_pkt = pack_fragments(5, x, b"", token=cookie)[0]
                    self.sock.sendto(retry_pkt, addr)
                    continue

            key = (addr, x, mtype)
            entry = self.reassembly.get(key)
            if not entry:
                entry = {"cnt": cnt, "total_len": total_len, "parts": {}, "ts": time.monotonic()}
                self.reassembly[key] = entry
            entry["parts"][idx] = chunk

            if len(entry["parts"]) == entry["cnt"]:
                full_msg = b"".join(entry["parts"][i] for i in range(entry["cnt"]))
                del self.reassembly[key]
                if len(full_msg) != entry["total_len"]:
                    continue
                if mtype == 1:
                    self.handle_m1(addr, full_msg)
                elif mtype == 3:
                    self.handle_m3(addr, full_msg)


def main():
    parser = argparse.ArgumentParser(description="WGPQ-v1 Peer R (Responder)")
    parser.add_argument("--mode", choices=["keygen", "run"], default="run")
    parser.add_argument("--backend", choices=["auto", "oqs", "pure"], default="auto")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=51820)
    parser.add_argument("--keys", default="keys.json")
    args = parser.parse_args()

    pqc = PQCBackend(args.backend)
    if args.mode == "keygen":
        pk_i, sk_i = pqc.dsa_keygen()
        pk_r, sk_r = pqc.dsa_keygen()
        with open(args.keys, "w") as f:
            json.dump({
                "pk_i": pk_i.hex(), "sk_i": sk_i.hex(),
                "pk_r": pk_r.hex(), "sk_r": sk_r.hex(),
            }, f)
        print(f"Generated ML-DSA-65 pinned keys into {args.keys} (backend={pqc.mode})")
        return

    with open(args.keys, "r") as f:
        kd = json.load(f)
    server = PeerR(
        args.host, args.port,
        bytes.fromhex(kd["sk_r"]), bytes.fromhex(kd["pk_r"]), bytes.fromhex(kd["pk_i"]),
        pqc,
    )
    server.run()


if __name__ == "__main__":
    main()