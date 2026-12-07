#!/usr/bin/env python3
"""
WGPQ-v1 Post-Quantum WireGuard-Style VPN - Peer I (Initiator & Benchmark Suite)
Implements: ML-KEM-768, ML-DSA-65, SHA3-256, HKDF-HMAC-SHA3-256,
ChaCha20-Poly1305, Stateless Retry Cookie, UDP Fragmentation, Replay Window.
"""

import argparse
import hashlib
import hmac
import json
import secrets
import socket
import statistics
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
REPLAY_WINDOW_SIZE = 8192

# --- Crypto Backend Adapter ---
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

    def kem_keygen(self):
        if self.mode == "oqs":
            kem = self.oqs.KeyEncapsulation("ML-KEM-768")
            ek = kem.generate_keypair()
            return ek, kem
        return self.ML_KEM_768.keygen()

    def kem_encaps(self, ek: bytes):
        if self.mode == "oqs":
            with self.oqs.KeyEncapsulation("ML-KEM-768") as kem:
                return kem.encap_secret(ek)
        ss, ct = self.ML_KEM_768.encaps(ek)
        return ct, ss

    def kem_decaps(self, dk, ct: bytes) -> bytes:
        if self.mode == "oqs":
            ss = dk.decap_secret(ct)
            dk.free()
            return ss
        return self.ML_KEM_768.decaps(dk, ct)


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


# --- Fragmentation Helpers ---
def pack_fragments(msg_type: int, x: bytes, payload: bytes, token: bytes = b"\x00" * 24):
    total_len = len(payload)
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


# --- Initiator Client ---
class PeerI:
    def __init__(self, server_ip, server_port, sk_i, pk_i, pk_r, backend: PQCBackend):
        self.server = (server_ip, server_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(5.0)
        self.sk_i = sk_i
        self.pk_i = pk_i
        self.pk_r = pk_r
        self.id_i = peer_id(pk_i)
        self.id_r = peer_id(pk_r)
        self.pqc = backend

        self.aead_tx = None
        self.aead_rx = None
        self.b_idx = None
        self.tx_counter = 0

    def _recv_logical(self, expected_type: int, expected_x: bytes) -> bytes:
        parts = {}
        cnt = None
        total_len = None
        while True:
            data, _ = self.sock.recvfrom(2048)
            parsed = parse_fragment(data)
            if not parsed:
                continue
            mtype, x, tlen, idx, fcnt, token, chunk = parsed
            if mtype == 5 and x == expected_x:
                return token  # Retry cookie
            if mtype != expected_type or x != expected_x:
                continue
            cnt = fcnt
            total_len = tlen
            parts[idx] = chunk
            if len(parts) == cnt:
                msg = b"".join(parts[i] for i in range(cnt))
                if len(msg) == total_len:
                    return msg

    def handshake(self):
        t_start = time.perf_counter()

        # Step 1: Build M1
        x = secrets.token_bytes(16)
        a = secrets.token_bytes(8)
        while a == b"\x00" * 8:
            a = secrets.token_bytes(8)
        e, d = self.pqc.kem_keygen()

        b1 = Hdr(1) + self.id_i + self.id_r + x + a + e
        s1 = self.pqc.dsa_sign(self.sk_i, E(DOMAIN, b"sig-I", b1))
        m1 = b1 + s1

        # Request cookie using first fragment (token=0)
        frags_init = pack_fragments(1, x, m1)
        self.sock.sendto(frags_init[0], self.server)
        cookie = self._recv_logical(5, x)

        # Send all M1 fragments with valid cookie
        for pkt in pack_fragments(1, x, m1, token=cookie):
            self.sock.sendto(pkt, self.server)

        # Step 3: Receive and verify M2
        m2 = self._recv_logical(2, x)
        if len(m2) != 4533:
            raise RuntimeError("Invalid M2 length")
        b2 = m2[:1192]
        s2 = m2[1192:4501]
        t2 = m2[4501:]
        m2_0 = m2[:4501]

        h1 = H(E(DOMAIN, b"m1", m1))
        if b2[:8] != Hdr(2) or b2[8:24] != x or b2[24:32] != a or b2[72:104] != h1:
            raise RuntimeError("M2 header/transcript mismatch")
        b = b2[32:40]
        c = b2[104:1192]

        if not self.pqc.dsa_verify(self.pk_r, E(DOMAIN, b"sig-R", m1, b2), s2):
            raise RuntimeError("Invalid ML-DSA signature s2 in M2")

        z = self.pqc.kem_decaps(d, c)
        sid = H(E(DOMAIN, b"transcript", m1, m2_0))
        p = hkdf_extract(H(E(DOMAIN, b"extract")), z)
        k_r2 = hkdf_expand(p, E(DOMAIN, b"kc-R2", sid), 32)
        k_i3 = hkdf_expand(p, E(DOMAIN, b"kc-I3", sid), 32)
        k_r4 = hkdf_expand(p, E(DOMAIN, b"kc-R4", sid), 32)
        k_ir = hkdf_expand(p, E(DOMAIN, b"data-I-R", sid), 32)
        k_ri = hkdf_expand(p, E(DOMAIN, b"data-R-I", sid), 32)

        expected_t2 = MAC(k_r2, E(DOMAIN, b"finished-R2", sid))
        if not hmac.compare_digest(t2, expected_t2):
            raise RuntimeError("Invalid confirmation tag t2")

        # Send M3
        b3 = Hdr(3) + x + a + b + sid
        t3 = MAC(k_i3, E(DOMAIN, b"finished-I3", b3, t2))
        m3 = b3 + t3
        for pkt in pack_fragments(3, x, m3):
            self.sock.sendto(pkt, self.server)

        # Erase ephemeral secrets
        del d, z, p, k_r2, k_i3

        # Step 4: Receive and verify M4
        m4 = self._recv_logical(4, x)
        if len(m4) != 104:
            raise RuntimeError("Invalid M4 length")
        b4 = m4[:72]
        t4 = m4[72:]
        expected_t4 = MAC(k_r4, E(DOMAIN, b"finished-R4", b4, t2, t3))
        if not hmac.compare_digest(t4, expected_t4):
            raise RuntimeError("Invalid confirmation tag t4")

        del k_r4
        self.aead_tx = ChaCha20Poly1305(k_ir)
        self.aead_rx = ChaCha20Poly1305(k_ri)
        self.b_idx = b
        self.tx_counter = 0

        # Send initial keepalive to activate R's send key
        self.send_data(b"")
        return (time.perf_counter() - t_start) * 1000.0  # ms

    def send_data(self, payload: bytes) -> bytes:
        q = self.tx_counter
        self.tx_counter += 1
        hdr = Hdr(16) + self.b_idx + struct.pack("!Q", q)
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", q)
        ct = self.aead_tx.encrypt(nonce, payload, hdr)
        self.sock.sendto(hdr + ct, self.server)
        if not payload:
            return b""
        resp, _ = self.sock.recvfrom(2048)
        r_hdr = resp[:24]
        r_q = struct.unpack("!Q", r_hdr[16:24])[0]
        r_nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", r_q)
        return self.aead_rx.decrypt(r_nonce, resp[24:], r_hdr)


def run_local_crypto_bench(pqc: PQCBackend, sk_i: bytes, pk_i: bytes, iters: int = 50):
    print(f"\n=== 1. Local Primitive Benchmark ({iters} iterations, backend={pqc.mode}) ===")
    t_kg, t_enc, t_dec, t_sig, t_ver = [], [], [], [], []
    msg = b"benchmark-transcript-payload" * 40

    for _ in range(iters):
        t0 = time.perf_counter()
        ek, dk = pqc.kem_keygen()
        t1 = time.perf_counter()
        ct, _ = pqc.kem_encaps(ek)
        t2 = time.perf_counter()
        _ = pqc.kem_decaps(dk, ct)
        t3 = time.perf_counter()
        sig = pqc.dsa_sign(sk_i, msg)
        t4 = time.perf_counter()
        assert pqc.dsa_verify(pk_i, msg, sig)
        t5 = time.perf_counter()

        t_kg.append((t1 - t0) * 1000)
        t_enc.append((t2 - t1) * 1000)
        t_dec.append((t3 - t2) * 1000)
        t_sig.append((t4 - t3) * 1000)
        t_ver.append((t5 - t4) * 1000)

    print(f"ML-KEM-768 KeyGen : {statistics.mean(t_kg):.3f} ms")
    print(f"ML-KEM-768 Encaps : {statistics.mean(t_enc):.3f} ms")
    print(f"ML-KEM-768 Decaps : {statistics.mean(t_dec):.3f} ms")
    print(f"ML-DSA-65  Sign   : {statistics.mean(t_sig):.3f} ms")
    print(f"ML-DSA-65  Verify : {statistics.mean(t_ver):.3f} ms")


def main():
    parser = argparse.ArgumentParser(description="WGPQ-v1 Peer I (Initiator)")
    parser.add_argument("--mode", choices=["tunnel", "bench"], default="bench")
    parser.add_argument("--backend", choices=["auto", "oqs", "pure"], default="auto")
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=51820)
    parser.add_argument("--keys", default="keys.json")
    parser.add_argument("--hs-iters", type=int, default=20, help="Number of handshakes to benchmark")
    parser.add_argument("--data-pkts", type=int, default=2000, help="Number of 1192B data packets")
    args = parser.parse_args()

    pqc = PQCBackend(args.backend)
    with open(args.keys, "r") as f:
        kd = json.load(f)
    sk_i = bytes.fromhex(kd["sk_i"])
    pk_i = bytes.fromhex(kd["pk_i"])
    pk_r = bytes.fromhex(kd["pk_r"])

    client = PeerI(args.server, args.port, sk_i, pk_i, pk_r, pqc)

    if args.mode == "tunnel":
        ms = client.handshake()
        print(f"[I] Handshake succeeded in {ms:.2f} ms. Testing echo packet...")
        reply = client.send_data(b"Hello Post-Quantum WireGuard WGPQ-v1!")
        print(f"[I] Decrypted reply from R: {reply.decode()}")
        return

    # Full Benchmark Mode
    run_local_crypto_bench(pqc, sk_i, pk_i, iters=30)

    print(f"\n=== 2. End-to-End 4-Message Handshake Benchmark ({args.hs_iters} runs) ===")
    hs_times = [client.handshake() for _ in range(args.hs_iters)]
    print(f"Mean Handshake Latency : {statistics.mean(hs_times):.3f} ms")
    print(f"Median / Min / Max     : {statistics.median(hs_times):.3f} / {min(hs_times):.3f} / {max(hs_times):.3f} ms")

    print(f"\n=== 3. ChaCha20-Poly1305 Tunnel Throughput ({args.data_pkts} x 1192B packets) ===")
    payload = b"A" * 1192
    t0 = time.perf_counter()
    for _ in range(args.data_pkts):
        reply = client.send_data(payload)
        assert len(reply) == 1192
    elapsed = time.perf_counter() - t0
    # Bidirectional (send + echo receive)
    total_bits = args.data_pkts * 1192 * 2 * 8
    mbps = (total_bits / elapsed) / 1e6
    print(f"Elapsed Time           : {elapsed:.3f} s")
    print(f"Round-Trip Throughput  : {mbps:.2f} Mbps")


if __name__ == "__main__":
    main()