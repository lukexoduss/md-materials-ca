## Table of Contents: CTF 02 — Cryptography

### Production Floor: Code, Bytes and Arithmetic You Can Write Cold

- A Pinned Lab and the Predict-Then-Run Rule
- Byte Loops From a Blank File
- Count, Score, Rank
- Wraparound Arithmetic on Bytes
- XOR as a Solvable Equation
- Bytes as One Large Number
- Counting Before Computing
- Driving an Oracle

### Triage: From Artifact to Hypothesis

- Encoding, Encryption, Hash, Signature
- Measuring Ciphertext
- Reading Challenge Source as an Attacker
- The Triage Card: Primitive, Misuse, Kill Test, Timebox

### XOR With Short or Predictable Keys

- Single-Byte XOR by Exhaustion
- Repeating-Key XOR and Column Splitting
- Finding the Key Length
- Assembling the Full Break
- Known Plaintext and the XOR Detection Signature

### Stream Modes: Keystream Reuse and Malleability

- Building CTR From One Block Call
- Fixed Nonce: Statistical Column Attack
- Crib Dragging
- Editing Ciphertext: Bit Flips and Re-encryption Oracles
- Stream-Mode Detection Signature

### AES-ECB: Determinism as a Leak

- Block Boundaries and PKCS#7 Padding
- Detecting ECB
- Byte-at-a-Time Suffix Recovery
- Cut-and-Paste Block Forgery
- ECB Detection Signature

### AES-CBC: Chaining, Forgery and the Padding Oracle

- CBC by Hand
- CBC Bit Flipping
- One Byte From a Validity Bit
- Full Padding Oracle Decryption
- IV Misuse: When the IV Is the Key
- CBC Detection Signature

### Predictable Randomness

- Brute Forcing a Time Seed
- Writing MT19937
- Untempering and Cloning
- A Weak Generator as a Stream Cipher
- Weak Randomness Detection Signature

### Hashes and MACs: Extension and Leakage

- Message Padding and Chaining State
- Writing the SHA-1 Compression Loop
- Length Extension With Known Secret Length
- Unknown Secret Length
- Timing Leak in Tag Comparison
- Hash and MAC Detection Signature

### RSA Parameter Misuse

- gcd and Modular Inverse by Table
- A Toy RSA Instance End to End
- Factorable Modulus
- Shared Primes Across Keys
- Small Exponent, No Wraparound
- Broadcast Attack With Three Moduli
- RSA Parameter Detection Signature

### RSA Oracles, Signature Nonces and the Blind Drill

- Unpadded RSA Recovery Oracle
- Parity Oracle by Interval Halving
- DSA Signing and a Known Nonce
- Repeated Nonce
- Oracle and Nonce Detection Signature
- Blind Drill: Unlabelled Retired Challenges
