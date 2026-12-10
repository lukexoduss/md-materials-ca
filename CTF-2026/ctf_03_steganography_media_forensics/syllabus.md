## Table of Contents: CTF 03 — Steganography & Media Forensics

### Pretraining: Lab, Bits, Headers, Entropy, Frequency, Ledger

- Evidence-Safe Forensic Lab
- Bit Masks, Shifts, and Bit Planes (Produced, Not Read)
- Reading a Binary Header by Offset
- Entropy and Observed-vs-Expected Counting
- Frequency Intuition: Sampling, Sines, Spectrograms
- Hypothesis Ledger and Timebox Discipline

### The Fixed Sweep: Ordering by Information Gain per Second

- Why Roulette Fails: Cost/Yield Ordering
- Tier 0: Identity, Metadata, and Strings
- Tier 1: Structure and Size Consistency
- Reading Null Results and Choosing the Next Branch

### Container Anatomy: Data Hidden in File Structure

- PNG Chunks and the IEND Boundary
- JPEG Marker Segments and the EOI Trap
- Polyglots: ZIP Read From the End
- Carving by Offset and Validating by Re-parse
- Tampered Headers: IHDR Dimensions and CRC Repair

### Image Pixel Domain: LSB in Lossless Carriers

- LSB Embedding Mechanics and a Self-Written Extractor
- Bit-Plane Inspection
- Statistical Detection of LSB Replacement
- Bounded Parameter Search with a Plausibility Oracle
- Palette and Alpha Carriers

### JPEG and the Lossy Domain

- Why Pixel LSB Does Not Survive JPEG
- Coefficient-Domain Embedding Families and Their Signals
- Passphrase-Gated Extraction Within a Timebox
- Error Level Analysis: What It Can and Cannot Tell You

### Audio Carriers: Structure, Spectrogram, Samples, Signals

- WAV/RIFF Structure and Sample Encoding
- Reading a Spectrogram
- Sample-LSB, Channel Difference, and Playback Transforms
- Encoded Signals: DTMF, Morse, and SSTV

### Documents: PDF, OOXML, and Text-Level Hiding

- PDF Object Model and Incremental Updates
- Hidden Content in PDFs: Revisions, Invisible Text, Attachments
- OOXML Documents as ZIP of Parts
- Whitespace and Zero-Width Unicode Channels

### Integrated Sweep: Dispatch, Recursion, and Unaided Production

- Writing the Fixed Sweep Table
- Branch Dispatch and Nested Carriers
- Timed Unassisted Sweep on Retired Material
- Unaided Production Check: Rebuild the Extractors
