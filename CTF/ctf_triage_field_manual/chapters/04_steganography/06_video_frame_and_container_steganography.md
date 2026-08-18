## Video Frame and Container Steganography

### Overview

Video steganography hides payload data either within the visual content of individual frames (frame-level LSB, a hidden frame inserted among normal ones, or a visual pattern like a QR code flashed briefly), within the container structure itself (extra streams, subtitle tracks, chapter metadata, or data appended after the container's defined end), or within the encoding process (motion vector manipulation, DCT coefficient hiding in compressed codecs). Video is structurally more complex than image or audio stego because a video file is a *container* format (MP4, MKV, AVI) wrapping one or more compressed streams (video codec, audio codec, subtitles, metadata), meaning there are multiple independent layers — container, stream, and frame/sample — each of which can independently carry a hidden payload.

**Key Points**
- Always separate the question "is data hidden in the container/metadata layer" from "is data hidden in the decoded frame/sample content" — these require completely different tools and extraction approaches
- Lossy video codecs (H.264, H.265, VP9) destroy naive pixel-level LSB the same way JPEG/MP3 do, unless the hiding technique specifically targets the compressed domain (motion vectors, DCT coefficients) or was applied to an uncompressed/lossless encode
- A single hidden frame (or a burst of a few frames) among thousands of normal frames is a common technique — the payload is only visible for a fraction of a second at normal playback speed and requires frame-by-frame extraction to find
- Container formats can carry additional streams (extra audio tracks, subtitle tracks, chapter data, attached files) beyond what a default player exposes or plays automatically

### File and Artifact Identification

**Key Points**
- Confirm true container format via magic bytes and via `ffprobe`, since a `.mp4` extension doesn't guarantee MP4 container structure, and container ≠ codec (an MP4 container can hold H.264, H.265, or other codecs)
- Enumerate *all* streams the container reports, not just the primary video/audio the default player shows — subtitle tracks, additional audio tracks, and attachment streams are easy to overlook
- Check whether the video is lossy or lossless-encoded, since this gates whether frame-level LSB is even a viable hypothesis

**Tool-and-Command Cheatsheet**
```bash
file video.mp4
ffprobe -v quiet -print_format json -show_format -show_streams video.mp4
mediainfo video.mp4
mkvinfo video.mkv                    # Matroska-specific deep container inspection
exiftool video.mp4
```

### Decision Tree

```mermaid
flowchart TD
    A[Video file, metadata checked] --> B[ffprobe - enumerate ALL streams]
    B --> C{More streams present than the default player shows/plays?}
    C -->|Yes - extra subtitle/audio/attachment stream| D[Extract and inspect that stream independently]
    C -->|No, only expected video+audio| E{Container size unusually large for its bitrate/duration?}
    E -->|Yes| F[Check for appended data past container end - carving]
    E -->|No| G[Proceed to frame-level analysis]
    D --> H{Extra stream contains readable/decodable payload?}
    H -->|Yes| I[Extract and decode]
    H -->|No| G
    G --> J{Is the video lossy-compressed or lossless/raw?}
    J -->|Lossless/raw| K[Extract frames, run image LSB analysis per frame]
    J -->|Lossy| L[Naive LSB unlikely - check for visually anomalous frames instead]
    L --> M[Extract all frames, scan for one/few frames that visually differ - QR code, text, color shift]
    K --> N{LSB or visual anomaly found in specific frame range?}
    M --> N
    N -->|Yes| O[Isolate frame range, decode visual content directly or via LSB]
    N -->|No| P[Check audio track independently - video files often carry the payload in embedded audio]
    P --> Q{Audio track shows spectrogram/LSB anomaly?}
    Q -->|Yes| R[Apply audio stego extraction]
    Q -->|No| F
    F --> S{Extra data found after container end?}
    S -->|Yes| T[Extract as separate file, re-run file identification]
    S -->|No| U[Escalate: check motion vectors / DCT domain, or reconsider category]
    I --> V[Submit]
    O --> V
    R --> V
    T --> V
```

### Ordered Investigative Questions

1. **What streams does the container actually report, versus what plays by default?** — `ffprobe`'s full stream list is the ground truth; default players often auto-select only one video and one audio track and silently ignore subtitle, secondary audio, or attachment streams.
2. **Is the video codec lossy or lossless?** — this single fact determines whether frame-level pixel LSB is even worth attempting versus pivoting straight to visual-anomaly-frame scanning or container/stream-level checks.
3. **Does the file size make sense given its reported duration, resolution, and bitrate?** — a file significantly larger than its metadata-implied bitrate would predict suggests appended or embedded extra data.
4. **When stepping through frames individually (not at playback speed), does any frame look visually different from its neighbors?** — a single anomalous frame (different content, a QR code, a flash of text) is invisible at 24-30fps playback but obvious in a frame-by-frame filmstrip view.
5. **Does the embedded audio track (if present) show anything under spectrogram or LSB analysis?** — video files are frequently used specifically because solvers focus entirely on the visual layer and forget the file also carries an audio stream that can independently hide data.
6. **Are subtitle tracks present, and do they contain more than expected (unusual timing, non-dialogue text, encoded-looking strings)?** — subtitle streams are plain text/structured text formats (SRT, ASS, WebVTT) and are a comparatively easy, low-effort hiding location.
7. **If nothing surfaces at the container or frame level, could the payload be in motion-vector or DCT-coefficient encoding** (compressed-domain steganography)? — this is a more advanced technique requiring codec-aware tools, and worth investigating only after simpler layers are exhausted.

### Tool-and-Command Cheatsheet

**Full stream enumeration and extraction**
```bash
ffprobe -v error -show_entries stream=index,codec_type,codec_name -of csv=p=0 video.mp4

# Extract every stream independently
ffmpeg -i video.mp4 -map 0:0 stream0.mp4
ffmpeg -i video.mp4 -map 0:1 stream1.mp4
ffmpeg -i video.mp4 -map 0:s:0 subs.srt      # extract subtitle stream specifically
ffmpeg -i video.mp4 -map 0:a:1 second_audio.wav  # extract secondary audio track if present
```

**Frame-by-frame extraction for visual anomaly scanning**
```bash
ffmpeg -i video.mp4 -vsync 0 frames/frame_%05d.png    # every frame as a separate image
ffmpeg -i video.mp4 -vf "select='not(mod(n\,10))'" -vsync 0 frames_sampled/frame_%05d.png  # every 10th frame, faster scan
```

**Scripted anomaly detection across extracted frames**
```python
import cv2
import os
import numpy as np

frames = sorted(os.listdir("frames"))
prev = None
for fname in frames:
    img = cv2.imread(f"frames/{fname}")
    if prev is not None:
        diff = np.mean(np.abs(img.astype(int) - prev.astype(int)))
        if diff > 40:   # threshold, tune based on normal frame-to-frame motion
            print(f"Large jump at {fname}: diff={diff:.2f}")
    prev = img
```

**Per-frame LSB analysis (for lossless/raw video only)**
```bash
ffmpeg -i raw_video.avi -c:v png frames/frame_%05d.png   # decode losslessly to PNG frames
zsteg frames/frame_00042.png                               # run image stego tools per suspicious frame
```

**Audio track isolation from video container**
```bash
ffmpeg -i video.mp4 -vn -acodec copy audio_extracted.aac
ffmpeg -i video.mp4 -vn audio_extracted.wav
# then apply Audio Spectrogram/Waveform techniques to audio_extracted.wav
```

**Appended-data / carving check**
```bash
binwalk video.mp4
xxd video.mp4 | tail -30
```

### Example

**Example**
An MP4 file plays normally as a short 30-second clip with unremarkable audio and video. `ffprobe` is run first, as a matter of routine, before any frame-level analysis:

```bash
ffprobe -v error -show_entries stream=index,codec_type,codec_name -of csv=p=0 video.mp4
```

**Output**
```
0,video,h264
1,audio,aac
2,subtitle,mov_text
```

A subtitle stream is present, though the default player showed no subtitles during playback (many players don't auto-enable subtitle tracks).

```bash
ffmpeg -i video.mp4 -map 0:s:0 subs.srt
cat subs.srt
```

**Output**
```
1
00:00:00,000 --> 00:00:01,000
Zmxhz3t2aWRlb19zdHJlYW1zX2hpZGVfbW9yZV90aGFuX3lvdV90aGlua30=
```

The subtitle stream contains what appears to be Base64.

```bash
echo "Zmxhz3t2aWRlb19zdHJlYW1zX2hpZGVfbW9yZV90aGFuX3lvdV90aGlua30=" | base64 -d
```

**Output**
```
flag{video_streams_hide_more_than_you_think}
```

### Container/Stream/Frame Layer Reference

The diagram below (svg_diagram) illustrates the three independent layers a video file offers for hiding data, and why checking only the "obvious" layer (visual playback) misses the other two.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 320">
  <text x="10" y="20" font-family="monospace" font-size="14" fill="#222">Video File: Three Independent Hiding Layers (svg_diagram)</text>

  <g transform="translate(10,40)">
    <rect x="0" y="0" width="700" height="70" fill="#2b3a55" rx="4" />
    <text x="10" y="20" font-family="monospace" font-size="12" fill="#fff">Layer 1: Container (MP4/MKV/AVI structure)</text>
    <text x="10" y="40" font-family="monospace" font-size="10" fill="#cdd6e6">Streams: video track, audio track, SUBTITLE TRACK (often unplayed by default), attachments, chapters</text>
    <text x="10" y="58" font-family="monospace" font-size="10" fill="#cdd6e6">Checked via: ffprobe, mkvinfo — NOT visible from just watching the video</text>
  </g>

  <g transform="translate(10,125)">
    <rect x="0" y="0" width="700" height="70" fill="#5c3a80" rx="4" />
    <text x="10" y="20" font-family="monospace" font-size="12" fill="#fff">Layer 2: Compressed Stream Data (codec level)</text>
    <text x="10" y="40" font-family="monospace" font-size="10" fill="#ded0f0">Motion vectors, DCT coefficients, GOP structure — payload survives compression by design</text>
    <text x="10" y="58" font-family="monospace" font-size="10" fill="#ded0f0">Checked via: codec-aware tools, advanced/rare in CTF — last resort</text>
  </g>

  <g transform="translate(10,210)">
    <rect x="0" y="0" width="700" height="90" fill="#3a7050" rx="4" />
    <text x="10" y="20" font-family="monospace" font-size="12" fill="#fff">Layer 3: Decoded Frame Content (pixel level, post-decompression)</text>
    <text x="10" y="40" font-family="monospace" font-size="10" fill="#cfe8db">Single anomalous frame among thousands, LSB in raw/lossless frames, visual pattern flashed briefly</text>
    <text x="10" y="58" font-family="monospace" font-size="10" fill="#cfe8db">Checked via: frame-by-frame extraction (ffmpeg), per-frame image stego tools (zsteg/stegsolve)</text>
    <text x="10" y="76" font-family="monospace" font-size="10" fill="#cfe8db">Invisible at normal 24-30fps playback — requires stepping through frames individually</text>
  </g>
</svg>

### Red Herrings and Misdiagnosis Traps

- **Watching the video at normal speed and concluding nothing is hidden** — the entire premise of frame-flash and stream-layer techniques is that normal playback specifically will not reveal them; a "boring" watch-through is not evidence of a clean file.
- **Trusting the default player's track selection as the complete list of streams** — most media players auto-select one video and one audio stream for a reasonable user experience and simply don't surface subtitle, secondary audio, or attachment streams in the UI unless explicitly opened via a menu.
- **Assuming a lossy-encoded video rules out all frame-level hiding** — while naive pixel LSB won't survive H.264/H.265 compression, a payload rendered as a large, high-contrast visual pattern (a QR code, bold text) in a single frame or short burst of frames typically *does* survive compression well enough to remain visually legible, because compression artifacts affect fine detail far more than bold, high-contrast shapes.
- **Extracting frames at a sampled interval (e.g., every 10th frame) and missing a single-frame anomaly** — a payload hidden in exactly one frame among thousands can fall between sampled frames; if a first-pass sampled scan finds nothing, a full frame-by-frame extraction is necessary before ruling this out.
- **Forgetting the audio track exists as an independent hiding surface** — solvers fixated on visual analysis frequently never think to extract and separately spectrogram-analyze the embedded audio, even though it's exactly as viable a target as it would be in a standalone audio file.

### Getting Unstuck Checklist

- `ffprobe` shows only expected video+audio streams → don't stop there; proceed to full frame-by-frame extraction and frame-diff anomaly scanning before assuming the container layer is clean.
- Frame-by-frame sampling (every Nth frame) finds nothing → re-run with full extraction (every single frame, no sampling interval) since single-frame payloads are easily missed by sampled scans.
- Visual anomaly found in a specific frame range → extract just those frames at full resolution and treat each as a standalone image for further analysis (LSB, direct visual reading, QR decoding).
- Everything checked at container and frame level comes up empty → extract and independently analyze the audio track using audio-stego techniques (spectrogram, waveform LSB) before concluding the file is clean.
- Suspect motion-vector or DCT-domain hiding but lack specialized tools → this is a comparatively rare, advanced technique in CTF contexts; reconfirm all simpler layers (container streams, frame anomalies, audio track, appended data) are truly exhausted first, since misdiagnosis toward this advanced category is a common time sink.
- File size vs bitrate math looks inconsistent → run `binwalk`/`xxd` tail inspection for appended data after the container's defined end, which is a simpler explanation than compressed-domain stego and should be ruled out first.

### Related Topics

- **Steganography — Audio Spectrogram Analysis** (directly applicable once the embedded audio track is extracted)
- **Steganography — Image LSB and Bit Plane Analysis** (directly applicable to extracted individual frames)
- **Steganography — Polyglot Files** (container-level data-after-EOF techniques overlap conceptually with video appended-data checks)
- **Forensics — File Carving and Signature Recovery** (recovering appended data past the container's defined structure)
- **Forensics — Metadata Extraction and Analysis** (chapter metadata, attachment streams, and container-level tags worth checking alongside stream enumeration)