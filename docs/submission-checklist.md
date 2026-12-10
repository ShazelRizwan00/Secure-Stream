# Submission checklist

Everything a marker needs, where it lives, and how to regenerate it.

## What to hand in

| Artifact | Path | Notes |
|---|---|---|
| Source code | `securestream/` | the package; entry points `securestream` (console script) and `py -m securestream` |
| Tests | `tests/` | 168 tests, including the 10-test critical gate |
| Presentation (graded) | `docs/deck/index.html` | 13-slide static site; open it in a browser, no install and no network |
| Presentation (PDF copy) | `docs/SecureStream-Submission-Deck.pdf` | 13 pages, exported from the site above |
| Engineering report | `docs/project-report.html` | illustrated single-page report |
| Defence deck (supporting) | `docs/securestream-deck.pptx` · `.pdf` | the earlier 14-slide technical defence; not the graded deck |
| Written defence | `defense.md` | long-form answers to likely examiner questions |

## Before you submit

| Check | Command | Expected |
|---|---|---|
| Full suite | `py -m pytest -q` | 168 passed, 0 failed, 0 skipped |
| Acceptance gate | `py -m pytest -m critical -q` | exactly 10 passed |
| Lint | `py -m ruff check .` | All checks passed |
| Types | `py -m pyright --pythonpath <interpreter> securestream` | 0 errors, 0 warnings |
| Deck captures are current | `py tools/capture_cycle.py` | writes 9 PNGs into `docs/deck/assets/cycle/` |
| Deck PDF is current | see `docs/deck/README.md` | `docs/SecureStream-Submission-Deck.pdf`, 13 pages |
| Deck opens offline | open `docs/deck/index.html` | 13 slides, images load, no console errors |

`--pythonpath` is only needed when `python` is not on `PATH`; on this machine the launcher is
`py`, so `py -m pyright --pythonpath "C:\Users\<you>\AppData\Local\Programs\Python\Python313\python.exe" securestream`.

## Regenerating everything

```console
py tools/capture_cycle.py                 :: 9 captures from one real run
py tools/build_deck.py                    :: the supporting PPTX defence deck (optional)
```

The submission deck itself has no build step: `docs/deck/index.html` is the deliverable, and the
PDF is a print of it.

## Known limits worth stating in a viva

Documented in [limitations.md](limitations.md); the three that come up first:

1. **No peer authentication** — the LAN transfer is plain TCP; the receiver's approval is a
   usability control, not an identity check.
2. **No transport metadata privacy** — container size, timing and addresses are visible.
3. **Captures are loopback** — the transfer demo in the deck runs both ends on one machine; the
   two-machine LAN walkthrough is `docs/demo.md`.
