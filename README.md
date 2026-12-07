# WGPQ-v1: Post-Quantum WireGuard-Style VPN (ML-KEM-768 & ML-DSA-65)

This repository contains the Python prototype and benchmarking suite for **`WGPQ-v1`**, a post-quantum WireGuard-style VPN tunnel protocol as specified in the paper *"Designing a Post-Quantum WireGuard-Style VPN Protocol Using ML-KEM and ML-DSA"*.

## 1. File Structure

* `peer_r.py`: Responder (**Peer $R$**) implementation. Supports pinned ML-DSA-65 key generation, stateless anti-amplification Retry cookies, UDP fragment reassembly, $M_1$/$M_3$ verification, HKDF--HMAC-SHA3-256 key derivation, and ChaCha20-Poly1305 data-plane forwarding with an 8192-packet sliding replay window.
* `peer_i.py`: Initiator (**Peer $I$**) implementation. Executes the 4-message handshake ($M_1 \to M_4$) and includes a built-in benchmark suite for local cryptographic primitives, end-to-end handshake latency, and tunnel throughput.
* `README.md`: Step-by-step installation, execution, and benchmarking guide.

## 2. System Requirements and Installation

**Python 3.9+** is required on both test machines (e.g., Dell Precision Core i7-8750H laptop and Dell 12th-generation server).

### Option 1: Pure Python Setup (Easiest, Runs Out of the Box)

Run the following commands on **both machines**:

```bash
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install kyber-py dilithium-py cryptography
```

### Option 2: Hardware-Accelerated Setup with `liboqs-python` (Recommended for Benchmarking)

Because `kyber-py` and `dilithium-py` are pure-Python implementations, they run roughly 20--50$\times$ slower than optimized C/Assembly code. To measure realistic hardware performance (e.g., comparing AVX2 on the i7-8750H against AVX1 on the Dell 12th-Gen server), install `liboqs-python`:

```bash
pip install liboqs-python cryptography
```

*(Both scripts automatically select `oqs` if installed, or you can force a backend manually using `--backend pure` or `--backend oqs`.)*

## 3. Step-by-Step Execution Guide

### Step 1: Generate Pinned ML-DSA-65 Identity Keys

On the server (**Peer $R$**), run:

```bash
python3 peer_r.py --mode keygen --keys keys.json
```

This generates `keys.json` containing the long-term identity keypairs for both Peer $I$ and Peer $R$. Copy `keys.json` to **Peer $I$** (e.g., via `scp`):

```bash
scp keys.json user@<LAPTOP_I_IP>:/path/to/wgpq/
```

### Step 2: Start Peer $R$ (Responder)

On the Dell server (assuming LAN IP `192.168.1.100`), allow UDP port `51820` through the firewall and start the responder:

```bash
python3 peer_r.py --mode run --host 0.0.0.0 --port 51820 --keys keys.json
```

*(For local single-machine testing, use `--host 127.0.0.1`.)*

### Step 3: Verify Handshake and Encrypted Tunnel from Peer $I$

On the Dell Precision laptop (**Peer $I$**), run tunnel verification mode:

```bash
python3 peer_i.py --mode tunnel --server 192.168.1.100 --port 51820 --keys keys.json
```

Expected output on success:

```text
[I] Handshake succeeded in 1.12 ms. Testing echo packet...
[I] Decrypted reply from R: Hello Post-Quantum WireGuard WGPQ-v1!
```

## 4. Performance Benchmarking

To collect empirical metrics for **Table 5** of the paper, run `peer_i.py` in `--mode bench`:

```bash
python3 peer_i.py --mode bench \
  --server 192.168.1.100 \
  --port 51820 \
  --keys keys.json \
  --hs-iters 50 \
  --data-pkts 5000
```

The benchmark reports three sets of metrics:

1. **Local Primitive Benchmark:** Mean execution time (ms) for `ML-KEM-768` (KeyGen, Encaps, Decaps) and `ML-DSA-65` (Sign, Verify).
2. **End-to-End 4-Message Handshake Benchmark:** Mean, median, min, and max latency for the complete 4-message handshake (including Retry cookie exchange and 1232-byte UDP fragmentation).
3. **ChaCha20-Poly1305 Tunnel Throughput:** Bidirectional round-trip throughput (Mbps) using 1192-byte encrypted IP payloads.

### Monitoring CPU and RAM Utilization

In a separate terminal on the target machine, monitor process resource usage while the benchmark is running:

```bash
# Monitor CPU% and RAM (RSS in KB) of the Python process every 1 second
pidstat -r -u -p $(pgrep -f "peer_[ir].py") 1
```

### Benchmarking Both Hardware Platforms

* **Run 1 (Client-to-Server):** Run `peer_r.py` on the **Dell 12th-Gen Server** and `peer_i.py --mode bench` on the **Dell Precision i7-8750H** to record i7-8750H (AVX2) primitive timings and LAN handshake latency.
* **Run 2 (Server Local Benchmark):** Run both `peer_r.py` and `peer_i.py --mode bench --server 127.0.0.1` directly on the **Dell 12th-Gen Server** to record server-side (AVX1) primitive timings and local handshake latency.