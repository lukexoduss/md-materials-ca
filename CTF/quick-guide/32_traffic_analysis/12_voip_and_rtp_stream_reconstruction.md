## VoIP and RTP Stream Reconstruction

### Underlying Concept

VoIP (Voice over IP) transmits audio by digitizing sound, compressing it with a codec, and splitting it into packets sent over a network. The signaling layer (typically SIP — Session Initiation Protocol) establishes, modifies, and tears down calls, while the media layer (RTP — Real-time Transport Protocol, usually over UDP) carries the actual audio payload.

RTP packets contain a sequence number, timestamp, synchronization source identifier (SSRC), and a payload type field indicating the codec (e.g., G.711 μ-law/A-law, GSM, Opus). Because RTP runs over UDP, packets can arrive out of order or be lost, so the sequence number and timestamp fields exist specifically to allow a receiver to reorder and time-align audio frames before playback.

A CTF forensics challenge that hands you a `.pcap` containing VoIP traffic is testing whether you understand this layered structure: locate the signaling exchange to identify the call and codec, then extract and decode the RTP payload stream into playable audio.

### How to Recognize the Challenge

Indicators in a packet capture:

- UDP traffic on ports in the SIP range (commonly 5060) alongside a separate stream of UDP packets with no obvious signaling.
- Wireshark automatically flags RTP streams under **Telephony → RTP → RTP Streams** if it can parse the SDP negotiation.
- File or challenge naming hints like "call," "voice," "phone," "SIP," "RTP," or "listen."
- A `.pcap` containing base64-looking binary blobs in UDP payloads that decode into structured audio-like byte patterns (G.711 is a simple companding scheme, so payload bytes often look like periodic noise rather than text).

### Tools and Techniques

**Wireshark / tshark**

Wireshark natively understands SIP and RTP if it can associate the RTP stream with a preceding SDP (Session Description Protocol) offer/answer inside the SIP INVITE/200 OK exchange. SDP specifies the codec, port, and IP the RTP stream will use, which is how Wireshark knows to treat certain UDP traffic as RTP rather than generic UDP.

Command-line inspection:

```
tshark -r capture.pcap -Y "sip" -V
```

- `-r capture.pcap` reads from the capture file rather than a live interface.
- `-Y "sip"` applies a display filter, showing only SIP-layer packets (equivalent to typing `sip` in Wireshark's filter bar).
- `-V` prints the fully dissected packet detail (verbose), not just the summary line, so you can see SDP media descriptions.

To manually extract RTP-only traffic once you know the port from SDP:

```
tshark -r capture.pcap -Y "rtp" -V
```

**GUI Reconstruction (Wireshark)**

1. `Telephony → VoIP Calls` lists detected calls; select the call and choose "Play Streams" if RTP is auto-detected.
2. If not auto-detected (common if SDP negotiation isn't captured), manually decode: right-click a UDP packet in the RTP stream → **Decode As** → set the protocol to RTP.
3. `Telephony → RTP → RTP Streams` → select stream → **Analyze** → **Save payload** to export as raw audio or `.au`/`.wav`.

This works because Wireshark's RTP dissector understands the 12-byte RTP header structure (version, padding, extension, CSRC count, marker, payload type, sequence number, timestamp, SSRC) and can reassemble payloads in sequence-number order even if capture order was scrambled by network jitter.

**sox / ffmpeg for raw payload conversion**

If you extract raw G.711 payload bytes (no container, no header), you must tell the decoder the sample format explicitly, since raw PCM/companded audio has no self-describing header:

```
sox -t ul -r 8000 -c 1 raw_payload.raw output.wav
```

- `-t ul` specifies the input encoding as u-law (μ-law), one of the two G.711 variants.
- `-r 8000` sets the sample rate to 8000 Hz, the standard rate for G.711 telephony audio.
- `-c 1` specifies one channel (mono), typical for a single-direction voice stream.

If the codec is A-law instead, replace `-t ul` with `-t al`.

**Scripting a manual reconstruction**

When Wireshark's auto-reassembly fails (e.g., missing SDP, non-standard ports, or a CTF deliberately splitting streams by SSRC to force manual work), a Python approach with Scapy is common:

```python
from scapy.all import rdpcap, UDP

packets = rdpcap("capture.pcap")
rtp_payloads = []

for pkt in packets:
    if pkt.haslayer(UDP) and pkt[UDP].dport == 5004:  # RTP port from SDP
        payload = bytes(pkt[UDP].payload)
        if len(payload) > 12:  # skip malformed/short packets
            seq = int.from_bytes(payload[2:4], "big")
            rtp_payloads.append((seq, payload[12:]))  # strip 12-byte RTP header

rtp_payloads.sort(key=lambda x: x[0])
with open("reassembled.raw", "wb") as f:
    for seq, data in rtp_payloads:
        f.write(data)
```

This mirrors what Wireshark does internally: strip the 12-byte fixed RTP header, sort by sequence number to correct for reordering, and concatenate payload bytes in order. [Inference] Real-world captures may include padding, CSRC lists, or extension headers that shift the payload offset beyond byte 12, which this simplified script does not handle — the RTP header format defines optional fields controlled by header flag bits, so a robust parser checks those flags before assuming a fixed 12-byte offset.

**Multiple SSRC streams**

A call has two RTP streams (one per direction), each with a distinct SSRC value. Mixing both directions into one file without separating by SSRC produces overlapping/garbled audio. Filter and reconstruct each SSRC separately, then optionally merge as stereo channels (left = caller, right = callee) using `sox -M` (merge) for clearer analysis.

### Why It Works at a Low Level

RTP was deliberately designed without in-protocol retransmission or strict ordering guarantees — it prioritizes timeliness over reliability, which is why it rides on UDP rather than TCP. The sequence number and timestamp exist precisely so an out-of-order or lossy delivery can still be reassembled correctly at the application layer. A forensics tool exploiting this is just re-implementing the receiver-side jitter buffer logic that a real softphone would run in real time.

The codec matters because G.711 encodes each 8-bit sample directly (logarithmic companding, no inter-sample compression), meaning raw payload bytes map almost linearly to amplitude — trivial to convert with `sox` given the right parameters. Compressed codecs like GSM or Opus require a proper decoder library rather than a simple raw-PCM interpretation, since they use predictive or transform-based compression across multiple samples.

### Worked Example Pattern

```mermaid
flowchart TD
    A[Capture .pcap file] --> B{SIP signaling present?}
    B -- Yes --> C[Extract SDP: codec, port, IP]
    B -- No / Obfuscated --> D[Manually filter UDP by port pattern]
    C --> E[Filter RTP packets by SSRC]
    D --> E
    E --> F[Sort by RTP sequence number]
    F --> G[Strip 12-byte RTP header]
    G --> H{Codec type}
    H -- G.711 u-law/A-law --> I[sox raw conversion to WAV]
    H -- Compressed codec --> J[ffmpeg with correct decoder]
    I --> K[Play / analyze audio for flag]
    J --> K
```

1. Open the `.pcap` in Wireshark; check `Telephony → VoIP Calls`.
2. If auto-detected, play/export directly.
3. If not, inspect SIP `INVITE`/`200 OK` for SDP media lines (`m=audio <port> RTP/AVP <payload_type>`) to learn the port and codec.
4. Filter RTP traffic on that port, note distinct SSRC values (one per direction).
5. Export payload via Wireshark's "Save payload" or script manual reassembly with Scapy.
6. Convert raw payload to WAV with `sox`, specifying correct encoding/rate/channels.
7. Listen for spoken flag, DTMF tones (dial-pad digits encoded as dual-frequency tones — decodable with `multimon-ng -a DTMF`), or embedded steganographic data in the audio.

### Key Points

- SIP handles call setup/signaling; RTP carries the actual audio payload — they are separate protocols often on separate ports.
- RTP's sequence number and timestamp fields exist to counter UDP's lack of ordering guarantees.
- Wireshark auto-reconstructs streams only when it captures the SDP negotiation; missing or obfuscated SDP requires manual "Decode As" or scripted reconstruction.
- G.711 (u-law/A-law) is trivially convertible with `sox` since it's uncompressed companded PCM; other codecs need proper decoders.
- Two RTP streams exist per call (per direction, distinguished by SSRC) — conflating them garbles the reconstruction.
- DTMF tones can carry hidden data (PINs, flags) separate from spoken audio.

### Related Topics

- SIP signaling deep-dive: INVITE/ACK/BYE flow, authentication digest cracking
- DTMF tone decoding and multi-frequency signal analysis
- Audio steganography (LSB in WAV, spectrogram-hidden text)
- Codec identification from raw byte patterns without SDP metadata
- Scapy-based custom protocol dissection for non-standard VoIP implementations
- Jitter buffer and packet loss concealment algorithms in real-time audio