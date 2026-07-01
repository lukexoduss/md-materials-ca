## DES and 3DES Weaknesses

### Underlying Concept: The Data Encryption Standard

DES (Data Encryption Standard) is a symmetric block cipher standardized by NIST in 1977. It operates on **64-bit blocks** using a **56-bit key** (the key input is 64 bits, but 8 bits are parity bits, leaving 56 bits of actual key material). Its internal structure is a **Feistel network** — a design where each round applies a function to half the block and XORs it into the other half, then the halves swap.

**Feistel round function (one of 16 rounds):**

$$L_{i+1} = R_i$$
$$R_{i+1} = L_i \oplus F(R_i, K_i)$$

where $L_i$ and $R_i$ are the left and right 32-bit halves, $F$ is the round function, and $K_i$ is a 48-bit subkey derived from the master key.

The round function $F$ consists of:
1. **Expansion (E):** 32-bit $R_i$ → 48 bits by duplicating some bits.
2. **Key mixing:** XOR with 48-bit subkey $K_i$.
3. **S-boxes:** 8 substitution boxes, each taking 6 bits and outputting 4 bits (the primary source of nonlinearity).
4. **Permutation (P):** Rearranges the 32 output bits.

**Key Points:**
- The S-boxes are the only nonlinear component. The rest of DES is linear (XOR and bit permutations).
- All security of DES rests on these 8 S-boxes and the 56-bit key.
- The Feistel structure means decryption uses the same circuit as encryption, just with subkeys in reverse order.

---

### DES Key Schedule

The 56-bit master key is permuted and split into two 28-bit halves ($C_0$, $D_0$). Each round, both halves are rotated left by 1 or 2 positions, then 48 bits are selected as the round subkey $K_i$ via the PC-2 permutation.

**Implication:** All 16 round subkeys are derived from the same 56-bit master key. This tight coupling means:
- There is no key whitening outside the round function.
- Differential and linear cryptanalysis can exploit subkey relationships.

---

### Weakness 1: Key Size — Brute Force Feasibility

**The core flaw:** $2^{56}$ possible keys is approximately **72 quadrillion** — large in 1977, trivially exhaustible today.

**Historical proof of concept:**
- 1997: RSA DES Challenge I broken in 96 days using distributed computing.
- 1998: EFF's **Deep Crack** hardware broke DES in **56 hours**.
- 1999: Deep Crack + distributed.net broke DES in **22 hours 15 minutes**.

**Modern context:** [Inference] Purpose-built FPGAs or ASICs could exhaust the DES keyspace in seconds to minutes. Even general-purpose hardware with GPU acceleration reduces this to hours at most.

**CTF implication:** If a challenge uses DES with an unknown key, brute force is entirely viable depending on known-plaintext availability. With any known plaintext-ciphertext pair, the search is $2^{56}$ trial decryptions — tractable with `hashcat`, dedicated tools, or even scripted Python for shorter searches.

---

### Weakness 2: Weak Keys and Semi-Weak Keys

DES has **four weak keys** — keys for which all 16 round subkeys are identical ($K_1 = K_2 = \ldots = K_{16}$). This means:

$$\text{Encrypt}(\text{Encrypt}(P, K_w), K_w) = P$$

Encrypting twice with a weak key returns the original plaintext. This is because the subkey schedule produces the same subkey every round, making encryption and decryption identical operations.

**The four weak keys (hex):**

| Key (hex) | Subkey value |
|---|---|
| `0101010101010101` | All zeros |
| `FEFEFEFEFEFEFEFE` | All ones |
| `E0E0E0E0F1F1F1F1` | Alternating |
| `1F1F1F1F0E0E0E0E` | Alternating |

**Six pairs of semi-weak keys:** Key pairs $(K_1, K_2)$ where encrypting with $K_1$ and then $K_2$ is the identity:

$$\text{Encrypt}(P, K_1) = \text{Decrypt}(P, K_2)$$

There are 12 semi-weak keys forming 6 pairs. These arise because specific subkey schedules cause round subkeys to appear in inverse order between the two keys.

**CTF recognition:** If a challenge implements DES and you can query an encryption oracle, test for weak keys by checking if $\text{Enc}(\text{Enc}(P)) = P$. If true, you've identified a weak key and reduced the effective key to one of four possibilities.

---

### Weakness 3: Complementation Property

For any plaintext $P$ and key $K$:

$$\text{DES}(\bar{P}, \bar{K}) = \overline{\text{DES}(P, K)}$$

where $\bar{X}$ denotes the bitwise complement of $X$.

**Practical consequence:** A brute-force attack only needs to try $2^{55}$ keys rather than $2^{56}$. For any key $K$ you test, you immediately know the result for $\bar{K}$ without additional computation:

$$\text{DES}(P, \bar{K}) = \overline{\text{DES}(\bar{P}, K)}$$

This halves the brute-force search space — a modest but real cryptographic weakness.

**CTF application:** When scripting a DES brute-force, implement the complementation check to skip half the keyspace. This matters at the margins when key searching with time constraints.

---

### Weakness 4: Linear and Differential Cryptanalysis

These are the two foundational attacks in modern symmetric cryptanalysis, both developed primarily against DES.

#### Differential Cryptanalysis (Biham & Shamir, 1990)

**Concept:** A chosen-plaintext attack that studies how differences in input pairs propagate through the cipher. For a pair $(P, P')$ with difference $\Delta P = P \oplus P'$, track how $\Delta P$ evolves through each round until a bias in the output difference $\Delta C$ reveals key bits.

DES S-boxes are not perfectly resistant to differential analysis — certain input differences produce output differences with non-uniform probability (higher than $1/16$).

**Complexity against DES:** Requires approximately $2^{47}$ chosen plaintext-ciphertext pairs to recover the full key — significantly less than $2^{56}$ brute force, but impractical in most CTF scenarios (you rarely have $2^{47}$ oracle queries).

**CTF relevance:** Reduced-round DES (e.g., 4-round or 6-round DES) is a common CTF challenge type where differential cryptanalysis is entirely feasible with tens to hundreds of pairs. Recognize these by source code showing fewer than 16 rounds.

#### Linear Cryptanalysis (Matsui, 1993)

**Concept:** A known-plaintext attack. Find a linear approximation — an XOR relationship between specific plaintext bits, ciphertext bits, and key bits that holds with probability $p \neq \frac{1}{2}$:

$$P[a_1, a_2, \ldots] \oplus C[b_1, b_2, \ldots] = K[c_1, c_2, \ldots]$$

The **bias** $\epsilon = |p - \frac{1}{2}|$ determines attack efficiency. With $N$ known plaintext-ciphertext pairs, key bits can be recovered with advantage scaling as $O(1/\epsilon^2)$.

**Complexity against full DES:** Matsui's original attack required $2^{43}$ known plaintexts — the first theoretical break of DES faster than brute force.

**CTF relevance:** Same as differential — only practical against reduced-round variants in competition settings. Full 16-round DES linear cryptanalysis is not a CTF-viable manual attack.

---

### 3DES (Triple DES): Construction and Its Weaknesses

3DES was a stopgap designed to extend DES security by applying DES three times. Two main variants exist:

**3-key 3DES (EDE):**

$$C = \text{DES}_{K_3}(\text{DES}^{-1}_{K_2}(\text{DES}_{K_1}(P)))$$

Effective key length: 112 bits (after meet-in-the-middle; see below). This is the standard form.

**2-key 3DES (EDE with $K_1 = K_3$):**

$$C = \text{DES}_{K_1}(\text{DES}^{-1}_{K_2}(\text{DES}_{K_1}(P)))$$

Effective key length: 80 bits after meet-in-the-middle. Weaker, still used in legacy payment systems.

**The Encrypt-Decrypt-Encrypt (EDE) ordering** is intentional: setting $K_1 = K_2 = K_3$ reduces 3DES to single DES, providing backward compatibility. This is purely a design convenience, not a security feature.

---

### 3DES Weakness 1: Meet-in-the-Middle Attack

**Why Double DES fails (and why it matters for understanding 3DES):**

Naively, Double DES ($C = \text{DES}_{K_2}(\text{DES}_{K_1}(P))$) seems to offer $2^{112}$ security. The meet-in-the-middle attack (Diffie & Hellman, 1977) destroys this:

**Phase 1:** For all $2^{56}$ values of $K_1$, compute $M_{K_1} = \text{DES}_{K_1}(P)$ and store in a table indexed by $M_{K_1}$.

**Phase 2:** For all $2^{56}$ values of $K_2$, compute $\text{DES}^{-1}_{K_2}(C)$ and look up the result in the table.

A match means $\text{DES}_{K_1}(P) = \text{DES}^{-1}_{K_2}(C)$, i.e., $(K_1, K_2)$ is a candidate key pair.

**Complexity:** $2^{57}$ operations (two passes of $2^{56}$) with $2^{56}$ storage — barely better than brute-forcing single DES in time, but the storage requirement is enormous. Double DES provides almost no additional security over single DES.

**Applied to 3-key 3DES:**

$$C = \text{DES}_{K_3}(\text{DES}^{-1}_{K_2}(\text{DES}_{K_1}(P)))$$

Meet-in-the-middle splits the cipher at the middle DES layer. One direction encrypts with $K_1$, the other decrypts with $(K_2, K_3)$ treating the last two as a unit. The effective brute force drops from $2^{168}$ to $2^{112}$ — still computationally infeasible today but a significant theoretical reduction.

**For 2-key 3DES:** A more efficient MITM attack by van Oorschot and Wiener (1990) reduces security to approximately $2^{80}$ — borderline feasible for nation-state adversaries with massive infrastructure. [Inference: practically broken for high-security applications, which is why NIST deprecated 2-key 3DES.]

---

### 3DES Weakness 2: Sweet32 Birthday Attack (CVE-2016-2183)

This is the most practically relevant 3DES weakness for modern CTF and real-world contexts.

**The birthday problem applied to block ciphers:**

A cipher with block size $b$ bits, after approximately $2^{b/2}$ blocks of data encrypted under the same key, will produce a **collision** — two ciphertext blocks that are equal.

$$\text{Pr}[\text{collision}] \approx \frac{n^2}{2^{b+1}}$$

For 3DES, $b = 64$ bits. Collision probability reaches 50% after approximately $2^{32}$ blocks = **32 GB of data** encrypted with the same key.

**Why collisions are catastrophic (in CBC mode):**

In CBC mode:

$$C_i = \text{Enc}_K(P_i \oplus C_{i-1})$$

If $C_i = C_j$ for blocks $i \neq j$, then:

$$P_i \oplus C_{i-1} = P_j \oplus C_{j-1}$$
$$\Rightarrow P_i \oplus P_j = C_{i-1} \oplus C_{j-1}$$

The attacker knows $C_{i-1}$ and $C_{j-1}$ (they're in the ciphertext). So $P_i \oplus P_j$ is revealed. If either plaintext block is known (e.g., a fixed HTTP header), the other is recovered.

**Sweet32 in practice:**

The Sweet32 attack (Bhargavan & Leurent, 2016) demonstrated this against HTTPS connections using 3DES-CBC. By forcing a browser to send large volumes of HTTPS traffic (via injected JavaScript making repeated requests) over a long-lived TLS session, an attacker monitoring the connection could recover HTTP session cookies after collecting ~32 GB of traffic.

**CTF recognition:** Challenges involving 64-bit block cipher collisions, challenges with "encrypt lots of data" oracles, or network captures showing large volumes of 3DES-CBC traffic. The birthday bound $2^{32}$ is the signal — if the challenge involves more than $2^{32}$ blocks under one key, collision attacks apply.

---

### 3DES Weakness 3: Block Size Limitations and Performance

3DES applies DES three times per 64-bit block, making it **three times slower than DES** and roughly **six times slower than AES** on equivalent hardware. Modern AES-NI CPU instructions make AES orders of magnitude faster still.

The 64-bit block size is fundamentally inadequate for modern data volumes — any session transferring more than a few gigabytes risks the birthday bound. AES operates on 128-bit blocks, pushing the birthday bound to $2^{64}$ blocks (16 exabytes), which is practically unachievable.

---

### Diagram: DES Feistel Structure and 3DES EDE

```mermaid
flowchart TD
    subgraph DES ["DES — Single Encryption (svg_diagram)"]
        P["64-bit Plaintext"] --> IP["Initial Permutation IP"]
        IP --> S["Split: L₀ | R₀"]
        S --> R1["Round 1: Lᵢ₊₁=Rᵢ, Rᵢ₊₁=Lᵢ⊕F(Rᵢ,Kᵢ)"]
        R1 --> DOTS["... × 16 rounds"]
        DOTS --> FP["Final Permutation IP⁻¹"]
        FP --> C["64-bit Ciphertext"]
        KS["56-bit Key → Key Schedule"] --> R1
    end

    subgraph TDES ["3DES EDE (svg_diagram)"]
        P2["Plaintext"] --> E1["DES Encrypt K₁"]
        E1 --> D2["DES Decrypt K₂"]
        D2 --> E3["DES Encrypt K₃"]
        E3 --> C2["Ciphertext"]
    end

    subgraph MITM ["Meet-in-the-Middle (svg_diagram)"]
        PP["Plaintext P"] --> FK1["→ Enc K₁ → Table"]
        CC["Ciphertext C"] --> FK3["← Dec K₃,K₂ ← Lookup"]
        FK1 -->|"Match at middle"| MATCH["Key candidate (K₁,K₂,K₃)"]
        FK3 --> MATCH
    end
```

---

### Weakness 5: IV Reuse in DES/3DES CBC Mode

Like any block cipher in CBC mode, DES and 3DES are vulnerable to IV reuse. If the same IV and key are used to encrypt two messages:

$$C_1 = \text{Enc}_K(P_1 \oplus IV)$$
$$C_2 = \text{Enc}_K(P_2 \oplus IV)$$

If $C_1 = C_2$, then $P_1 = P_2$ — a direct plaintext equality oracle. More dangerously, a predictable IV (e.g., IV = 0, or IV incremented by 1 each time) enables chosen-plaintext attacks against CBC mode.

**CTF recognition:** Source code showing `iv = b'\x00' * 8` (note 8-byte block for DES/3DES), a static IV in a config file, or challenge source using `iv = last_ciphertext_block` (CBC chaining misuse).

---

### Practical CTF Attack Scenarios

#### Scenario 1: DES Brute Force with Known Plaintext

**Setup:** Challenge provides ciphertext and you know part of the plaintext (e.g., the flag starts with `CTF{`).

```python
from Crypto.Cipher import DES
import itertools

known_pt = b"CTF{flag"          # 8 bytes = one DES block
known_ct = bytes.fromhex("...")  # corresponding ciphertext block

def des_bruteforce(known_pt, known_ct):
    # DES key is 8 bytes (56 effective bits — parity bits ignored)
    # In practice, iterate over 56-bit space; here shown conceptually
    for key_int in range(2**56):
        key = key_int.to_bytes(7, 'big')
        # Adjust parity bits to form valid 8-byte DES key
        key8 = add_parity(key)
        cipher = DES.new(key8, DES.MODE_ECB)
        if cipher.decrypt(known_ct) == known_pt:
            print(f"Key found: {key8.hex()}")
            return key8

# In practice: use hashcat mode 14000 (DES) or dedicated hardware
```

**Realistic CTF approach:** Use `hashcat -m 14000` for DES brute force — it leverages GPU parallelism and is orders of magnitude faster than Python.

```bash
hashcat -m 14000 -a 3 hash.txt
# -m 14000 : DES mode (known-plaintext, hashcat format: plaintext:ciphertext)
# -a 3     : brute-force attack mode
# hash.txt : file containing plaintext:ciphertext pairs in hex
```

#### Scenario 2: Weak Key Detection Oracle

**Setup:** You have an encryption oracle and suspect weak key usage.

```python
from Crypto.Cipher import DES

# Test for weak key: Enc(Enc(P)) == P
def test_weak_key(oracle_encrypt, plaintext):
    ct1 = oracle_encrypt(plaintext)
    ct2 = oracle_encrypt(ct1)
    return ct2 == plaintext  # True → weak key confirmed

# Test for semi-weak key: Enc_K1(P) == Dec_K2(P)
# If oracle uses K1, check if encrypt(P) == known_decrypt(P, K2_candidate)
```

#### Scenario 3: Sweet32 Block Collision in a CTF

**Setup:** You have an oracle that encrypts arbitrary data under a fixed 3DES-CBC key. Collect enough blocks to trigger a collision, then recover plaintext.

```python
# Collect ciphertext blocks from oracle
blocks = {}
request_count = 0

while True:
    ct = oracle_encrypt(b"A" * 8)  # each call returns one 8-byte block
    block = ct[:8]
    if block in blocks:
        # Collision! P_new XOR C_prev = P_old XOR C_old_prev
        # If we know P_new (we do — it's b"A"*8):
        # P_old = P_new XOR C_prev_new XOR C_prev_old
        print("Collision found after", request_count, "requests")
        break
    blocks[block] = request_count
    request_count += 1
# Expected: collision after ~2^32 ≈ 4 billion blocks (32 GB)
# CTF challenges use reduced parameters to make this feasible in the challenge
```

> Behavior may vary; CTF versions of this challenge typically reduce the effective block count required, using a weakened or parameterized version of the cipher.

#### Scenario 4: 3DES with $K_1 = K_2$ (Reduced to Single DES)

A subtle CTF trick: if the challenge generates keys carelessly and $K_1 = K_2$, then 3DES EDE simplifies:

$$C = \text{DES}_{K_3}(\text{DES}^{-1}_{K_1}(\text{DES}_{K_1}(P))) = \text{DES}_{K_3}(P)$$

The middle decrypt cancels the first encrypt. The result is **single DES with $K_3$** — brute forceable.

Check for this in challenge source: look for key generation that slices a single random value into three parts, where parts might overlap or repeat.

---

### Visualization: Sweet32 Birthday Collision

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 740 320" font-family="monospace" font-size="12">
  <rect width="740" height="320" fill="#1e1e2e" rx="12" />
  <text x="370" y="28" text-anchor="middle" fill="#cdd6f4" font-size="14" font-weight="bold">Sweet32 Birthday Attack — 64-bit Block Collision (svg_diagram)</text>

  
  <line x1="40" y1="200" x2="700" y2="200" stroke="#45475a" stroke-width="2" />
  <text x="40" y="220" fill="#6c7086" font-size="11">0 blocks</text>
  <text x="320" y="220" fill="#6c7086" font-size="11">~2³² blocks (32 GB)</text>
  <text x="620" y="220" fill="#6c7086" font-size="11">2⁶⁴ blocks</text>

  
  <polyline points="40,198 120,195 200,188 280,174 360,152 420,128 480,100 540,78 600,62 660,52 700,48" fill="none" stroke="#89b4fa" stroke-width="2.5" />

  
  <line x1="40" y1="124" x2="700" y2="124" stroke="#f38ba8" stroke-width="1.5" stroke-dasharray="6,4" />
  <text x="706" y="128" fill="#f38ba8" font-size="11">50%</text>

  
  <line x1="360" y1="60" x2="360" y2="200" stroke="#fab387" stroke-width="1.5" stroke-dasharray="5,4" />
  <text x="364" y="58" fill="#fab387" font-size="11">⬆ Collision likely</text>

  
  <text x="10" y="130" fill="#a6e3a1" font-size="11" transform="rotate(-90,10,130)">Pr[collision]</text>

  
  <line x1="680" y1="60" x2="680" y2="200" stroke="#a6e3a1" stroke-width="1" stroke-dasharray="3,4" />
  <text x="615" y="56" fill="#a6e3a1" font-size="10">AES: 2⁶⁴ blocks</text>
  <text x="620" y="68" fill="#a6e3a1" font-size="10">for same risk</text>

  
  <rect x="44" y="240" width="380" height="60" fill="#313244" rx="6" />
  <text x="54" y="258" fill="#f9e2af" font-size="11">3DES (64-bit block): Birthday bound at ~2³² blocks</text>
  <text x="54" y="273" fill="#cdd6f4" font-size="11">If Cᵢ = Cⱼ → Pᵢ ⊕ Cᵢ₋₁ = Pⱼ ⊕ Cⱼ₋₁</text>
  <text x="54" y="288" fill="#cdd6f4" font-size="11">→ Pᵢ ⊕ Pⱼ = Cᵢ₋₁ ⊕ Cⱼ₋₁  (both known to attacker)</text>

  <rect x="434" y="240" width="280" height="60" fill="#313244" rx="6" />
  <text x="444" y="258" fill="#a6e3a1" font-size="11">AES (128-bit block): Birthday bound</text>
  <text x="444" y="273" fill="#a6e3a1" font-size="11">at ~2⁶⁴ blocks = 147 exabytes</text>
  <text x="444" y="288" fill="#6c7086" font-size="11">Practically unachievable</text>
</svg>

---

### Deprecated Status and CTF Context

**NIST status:**
- Single DES: disallowed for federal use since 2005.
- 2-key 3DES: deprecated by NIST in 2017, disallowed after 2023.
- 3-key 3DES: deprecated in 2017 for new applications.

**Why DES/3DES appear in CTF:**
- Legacy protocol emulation (TLS 1.0/1.1 with `3DES_EDE_CBC`, WEP, older SSH).
- Explicit challenge categories targeting historical cipher weaknesses.
- Code audit challenges where "spot the bad cipher" is the flag trigger.
- Forensics/PCAP challenges where traffic is captured from old systems using DES.

**Recognition checklist for CTF:**
- Key length is 8 bytes (DES) or 16/24 bytes (2-key/3-key 3DES).
- Block size is 8 bytes — you'll see 8-byte aligned ciphertext chunks.
- `pycryptodome` imports: `from Crypto.Cipher import DES, DES3`.
- Source code using `DES3.MODE_CBC` or `DES.MODE_ECB`.
- PCAP files with TLS cipher suite `TLS_RSA_WITH_3DES_EDE_CBC_SHA`.

---

**Conclusion:**
DES is broken primarily by its 56-bit key size — a political compromise at standardization that renders it trivially brute-forceable by modern hardware. Its structural properties (weak keys, complementation, 64-bit block size) compound the problem. 3DES patches the key size but inherits the block size problem, making it vulnerable to birthday-bound attacks (Sweet32) at scale. The meet-in-the-middle attack ensures 3DES never achieves its theoretical 168-bit key strength. Both ciphers are fully deprecated; their presence in CTF challenges signals historical exploitation, legacy protocol attacks, or deliberate cryptographic weakness puzzles. AES replaced both for all modern use.

---

**Related Topics:**
- AES structure and modes (ECB, CBC, CTR, GCM) — the successor to DES/3DES
- Differential cryptanalysis foundations — applies to reduced-round AES and other SPN ciphers
- Linear cryptanalysis — key technique for SPN and Feistel cipher analysis
- Meet-in-the-middle attacks — generalizes beyond DES to key-recovery in other constructions
- Birthday paradox in cryptography — hash collisions, MAC forgery, block cipher bounds
- TLS protocol downgrade attacks — forcing legacy cipher suite negotiation (BEAST, POODLE)
- WEP protocol analysis — RC4 and DES weaknesses in wireless security
- `hashcat` for symmetric key brute force — mode 14000 (DES) and general KPA scenarios
- PCAP analysis of legacy TLS traffic — Wireshark cipher suite identification
- CBC padding oracle attacks — applies to 3DES-CBC in legacy web applications