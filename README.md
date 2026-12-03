# Packet Séance

**Your packet captures, retold as ghost stories. The findings are real.**

Packet Séance is a Victorian spirit-board web app that teaches network traffic analysis through narrative. Upload a `.pcap` from your own lab, summon a diagnosis, and the séance reveals what happened on the wire: port scans, cleartext credentials, ARP spoofing, DNS tunnelling, and ping sweeps. Every finding comes with three parts: a ghost-story paragraph, a plain-English "what really happened" explanation, and a defender's tip you can act on.

All analysis runs entirely in your browser. No capture ever leaves your machine. No login, no backend, no setup.

**Live demo:** [https://sojourner-sec.github.io/packet-seance/]
**Demo video:** [your video URL]
**Built for:** Kiroween 2026, Frankenstein category

## The Frankenstein stitch

Networking, security, and storytelling stitched into one tool. A candlelit séance and real packet forensics were never meant to share a table, but the story makes a capture memorable and easy to read for newcomers, and the findings underneath are the genuine article. The spooky design is functional: the planchette shows which kind of activity the analyzer is inspecting, and the whole experience teaches one lesson that matters to defenders: **a calm-looking capture can hide a serious problem.**

## The experience: a three-beat false-suspense loop

1. **The fake-out.** Pick a built-in sample or load your own `.pcap`, then press **Summon Diagnosis**. The screen dims, a sub-bass hum rises, and the planchette trembles across the board. At peak tension the room snaps to calm parchment and shows a harmless-looking traffic summary (packet count, protocols, top talkers).
2. **The quiet lull.** Read the summary and the narrated story of your capture, and copy the summary if you like. Everything seems fine.
3. **The unscripted strike.** About 4 seconds after you click **Copy Summary**, or when your pointer drifts back toward the upload area, the séance strikes (only if a high-severity finding exists). The room goes silent, a sharp sting and a flash hit, and the planchette slams onto **Critical Breach**. Hidden findings are revealed with their ghost story, explanation, and defender's tip, and an arrow guides you down past the board to read them.

The strike fires only when a high-severity finding exists. One built-in sample is a clean capture that never strikes. Use **New séance** to start over, and the mute toggle in the corner silences all sound.

## What the séance can find

All detection is rule-based. No AI, no network calls. Thresholds live in one config object (`THRESHOLDS` in `detectors.js`) so they are easy to tune.

| Detection | Severity | What triggers it |
|-----------|----------|------------------|
| Port scan | High | 15 or more ports probed from one host to another with almost no completed handshakes |
| Cleartext credentials | High | HTTP Basic auth, HTTP password fields, or FTP USER/PASS. Values are masked and raw credentials are never retained |
| ARP spoofing | High | One IP address claimed by two or more different MAC addresses in ARP replies |
| Suspicious DNS | High | Names over 40 characters, random-looking names (above 3.5 bits per character of entropy), or bursts of 10 or more NXDOMAIN replies |
| Ping sweep | Medium | ICMP echo requests from one host to 10 or more different hosts |

The spirit board has five zones: Recon, DNS, Cleartext, Lateral, and Critical Breach. After the strike, only the zones with findings stay lit.

Three built-in sample captures are generated in code, including one clean capture, so you can try the séance without capturing anything.

## How to run

No build step or server required. Open `index.html` directly in any modern browser:

```
# From the file system (works in Chrome, Edge, Firefox):
open index.html          # macOS
start index.html         # Windows
xdg-open index.html      # Linux
```

Or serve it with any static file server for a cleaner URL:

```bash
# Python 3
python -m http.server 8080

# Node (npx)
npx serve .
```

Then open `http://localhost:8080` in your browser.

## How to capture a pcap

1. Open **Wireshark** and select your network interface.
2. Click the blue shark-fin button to start capturing.
3. Reproduce the traffic you want to analyze (browse a site, run a ping, and so on).
4. Click the red square to stop.
5. Choose **File, Save As**, then pick **Wireshark/tcpdump/... - pcap** (classic pcap, not pcapng).
6. Keep the file under 5 MB (roughly 50,000 packets).

You can also use `tcpdump`:

```bash
sudo tcpdump -i eth0 -w capture.pcap -c 5000
```

If you upload a pcapng file by mistake, the séance explains in character how to save it as classic pcap.

## How we used Kiro

- **Spec-driven development:** requirements, design, and tasks documents in `.kiro/specs/` drove the core implementation, from the pcap parser to the detectors and the state machine. Code comments reference the spec's task numbers (for example, `detectPortScan` is task 5.2), so you can trace code back to the plan.
- **Steering rules:** three steering documents in `.kiro/steering/` set the project's guardrails. `product.md` defines the purpose, the three-beat loop, the five zones, and the detections. `structure.md` fixes the file layout and repo rules. `tech.md` enforces vanilla JS with no build step, classic pcap only, `textContent` over `innerHTML` for untrusted capture data, and a minimum 4.5:1 text contrast in both themes.
- **Agent hooks:** `.kiro/hooks/syntax-check-on-save.json` runs a syntax check on every JavaScript file as it is saved. It exists because an AI-assisted edit once left a missing closing brace that took the whole app down. Now that kind of mistake is flagged the moment the file is saved.
- **Property-based tests:** `tests/index.html` runs fast-check properties covering the pcap parser, detectors, story generator, and state-machine invariants. Open it in a browser to run them.
- **Focused Default-mode sessions:** the strike sound and flash, the reveal arrow, the board layout and atmosphere, and several bug fixes were built as small, supervised prompts. Each change was reviewed before it landed and committed on its own.

## Design notes

- **Sound without files:** the hum, the silence before the strike, and the strike itself are synthesized live with the Web Audio API. There are no audio assets, and the AudioContext is created only after a user click.
- **Readable in both themes:** the dark séance mode and the parchment calm mode both keep text at 4.5:1 contrast or better.
- **Treats captures as hostile:** the parser and detectors are pure functions that skip malformed packets safely and never throw on bad data. Anything derived from a capture is rendered with `textContent`, never `innerHTML`.

## Project structure

| File | Purpose |
|------|---------|
| `index.html` | App shell, spirit board markup, upload area, sample buttons, mute toggle, and all script tags in order |
| `style.css` | Dark séance and parchment calm themes, animations |
| `samples.js` | Three built-in synthetic pcap captures generated in code |
| `pcap.js` | pcap reader and packet decoder (pure functions) |
| `detectors.js` | Five detection rules with configurable thresholds (pure functions) |
| `story.js` | Ghost-story, explanation, and defender-tip templates (pure functions) |
| `audio.js` | Web Audio API synthesizer and mute control, no audio files |
| `app.js` | State machine (idle, summoning, calm, strike), UI wiring, reset and cleanup |
| `tests/` | Property-based test suite (open `tests/index.html` in a browser) |
| `.kiro/` | Specs, steering documents, and agent hooks |

## Limits

- Classic `.pcap` only (both byte orders, including nanosecond variants), not pcapng.
- Ethernet link type only. IPv4 with TCP, UDP, and ICMP, plus ARP, is analyzed. Other packets are counted but not analyzed.
- Files up to 5 MB and up to 50,000 packets analyzed.
- Detections are heuristic. Treat findings as leads to investigate, not verdicts.

## Responsible use

For analyzing captures from your own lab or networks you have permission to monitor.

## License

MIT. See `LICENSE`.
