# SecureStream submission deck

A 13-slide presentation that is a small static website. No PowerPoint, no build step, no
network: open `index.html` in any browser, from disk or a USB stick.

```console
start docs\deck\index.html          # Windows
open  docs/deck/index.html          # macOS / Linux
```

## What is in here

| Path | Contents |
|---|---|
| `index.html` | the 13 slides |
| `deck.css` | palette, 16:9 stage, print-to-PDF rules |
| `deck.js` | navigation, dots, deep links, notes drawer, `MEMBERS` data |
| `assets/cycle/` | nine PNG captures of one real run, produced by `tools/capture_cycle.py` |
| `assets/plots/` | peak-RSS plot copied from `benchmarks/results/` |
| `assets/facts.json` | the numbers that capture run produced |

Slide map: **1** title · **2** justification · **3** tools and strategies · **4** use-case
diagram · **5–13** one complete cycle (environment and gate, encrypt, container anatomy, offer
and approval, send, receive, decrypt and verify, tampered container, evidence).

## Navigating

| Key | Action |
|---|---|
| `→` `Space` `PageDown` | next slide |
| `←` `PageUp` | previous slide |
| `Home` / `End` | first / last slide |
| `N` | speaker notes drawer |
| `P` | print (this is how the PDF is made) |

Deep links work too: `index.html?slide=7` or `index.html#7`. Clicking the left or right third of
the window also pages.

## Editing the title slide

Names and the focus line under each name live in one array at the top of `deck.js`:

```js
const MEMBERS = [
  { name: "Shazel Rizwan", role: "project lead · cryptographic core" },
  ...
];
```

The role labels are the group's own description of who owned what — change them so they match
reality before submitting.

## Regenerating the captures

The nine PNGs are produced from a genuine run, not drawn by hand:

```console
py tools/capture_cycle.py
```

That script creates a deterministic 24 MiB `Annual-Report.pdf` in `.render/cycle/`, encrypts
it, runs a real receiver and sender against each other over loopback, decrypts, verifies the
digests, flips one bit and decrypts again, and writes each console frame to
`assets/cycle/*.png` at 2x. It prints the frame paths and rewrites `assets/facts.json`.

Requirements: the project's own dependencies plus Pillow, and Chrome or Edge for rasterising
(Rich exports SVG, the browser renders it, Pillow trims it). `.render/` is git-ignored.

## Exporting the PDF

```console
"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" ^
  --headless=new --disable-gpu --no-pdf-header-footer ^
  --print-to-pdf="docs\SecureStream-Submission-Deck.pdf" ^
  "file:///C:/absolute/path/to/docs/deck/index.html"
```

The print stylesheet prints each slide as its own 1280×720 page, so the result is 13 pages.
`P` in the browser does the same thing interactively.

## Notes

- This deck is the graded presentation. The older 14-slide defence deck
  (`docs/securestream-deck.pptx` / `.pdf`, built by `tools/build_deck.py`) is supporting
  material and is deliberately left untouched.
- Numbers on the slides come from `benchmarks/results/results.csv`, the test suite, or the
  captured run. If a figure changes, change it where it is measured and regenerate.
