# Ransomware Simulator — Lab Setup Guide

Educational lab demonstrating three forensic key retrieval methods
against an RSA+AES hybrid encryption scheme.

---

## VM Setup

| VM | OS | Role |
|---|---|---|
| Victim | Windows 10 | Runs encryptor.py |
| Attacker | Kali Linux | Runs listener.py, Wireshark, Volatility |
| (Optional) | Windows Server 2019 | Network monitoring / AD context |

Make sure all VMs are on the same isolated host-only or internal network.

---

## Dependencies

**Kali (attacker):**
```bash
pip3 install flask cryptography
```

**Windows 10 (victim):**
```bash
pip install cryptography
```

---

## Step-by-Step

### 1. Generate RSA keypair (on Kali)
```bash
python3 generate_keys.py
```
This creates:
- `private_key.pem` — keep this on Kali
- `public_key.pem` — copy this to the Windows 10 victim VM

---

### 2. Set up target folder (on Windows 10)
```
mkdir C:\lab\targets
```
Drop some dummy files in there (.txt, .docx, .jpg, etc.)

Place in the same folder as encryptor.py:
- `encryptor.py`
- `exfil.py`
- `public_key.pem`

---

### 3. Edit IPs
In `exfil.py`, set `C2_IP` to your Kali machine's IP:
```python
C2_IP = "192.168.x.x"   # your Kali IP
```

---

### 4. Start C2 listener (on Kali)
```bash
python3 listener.py
```

---

### 5. Start Wireshark (on Kali)
- Interface: your lab network interface (e.g. eth1)
- Filter to apply after capture:
```
http.request.method == "POST"
```
Or pre-filter:
```
tcp.port == 4444
```

---

### 6. Start Volatility memory capture (on Kali)
If using a live memory dump approach, start recording before step 7.
For a VM snapshot approach, take snapshot immediately after running encryptor.py.

Useful Volatility3 commands:
```bash
# List processes - find python.exe
vol -f memory.dmp windows.pslist

# Dump python process memory
vol -f memory.dmp windows.memmap --pid <PID> --dump

# Scan for AES key material (32-byte high-entropy sequences)
vol -f memory.dmp windows.yarascan --yara-rules aes_key.yar
```

Example Yara rule to find the AES key in memory (`aes_key.yar`):
```yara
rule AES_Key_Material {
    meta:
        description = "Detect high-entropy 32-byte blocks (AES-256 key candidates)"
    condition:
        // Use yarascan with entropy plugin or manually carve
        // Look near "Key (hex):" string in memory dump
        true
}
```
Simplest approach: strings dump on the python process memory, grep for the
hex key printed by encryptor.py:
```bash
strings python_pid_<PID>.dmp | grep -E "[0-9a-f]{64}"
```

---

### 7. Run encryptor (on Windows 10)
```bash
python encryptor.py
```

---

## Three Retrieval Methods

### Method 1 — Server-side (easiest)
The listener.py on Kali automatically unwraps the AES key on receipt.
Check the console output or `received_keys.log`.

### Method 2 — Wireshark network capture
1. Find the HTTP POST to `/receive` in Wireshark
2. Follow TCP stream → copy the hex payload (this is the RSA-wrapped AES key)
3. On Kali, decrypt it with the private key:
```python
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

with open("private_key.pem", "rb") as f:
    priv = serialization.load_pem_private_key(f.read(), password=None)

wrapped = bytes.fromhex("PASTE_HEX_FROM_WIRESHARK_HERE")
aes_key = priv.decrypt(wrapped, padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
))
print(aes_key.hex())
```

### Method 3 — Volatility memory forensics
1. Take VM memory snapshot while encryptor.py is running (or just after)
2. Use Volatility to dump python.exe process memory
3. Search for 64-character hex string (the AES key printed to stdout)
4. That hex string IS the AES key

---

## Decrypt files (on Windows 10)
Once you have the AES key hex from any method:
```bash
python decryptor.py <aes_key_hex>
```

---

## What this proves to your teacher
- Even with RSA hybrid encryption, the AES session key exists in plaintext
  in process memory before it is wrapped — Volatility retrieval window.
- The wrapped key travels over the network unencrypted (HTTP) — Wireshark window.
- Server-side logging is the trivially easy case if you control the C2.
- The teacher's assumption (only public key travels) misses the AES session
  key exfiltration entirely — which is the actual attack surface.
