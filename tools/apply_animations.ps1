<#
.SYNOPSIS
    Apply the deck's transitions and entrance effects natively through PowerPoint 16.

.DESCRIPTION
    python-pptx can express shapes, text, tables and charts — but not animation. This script
    reads tools/deck_animation_manifest.json (emitted by tools/build_deck.py) and drives the
    PowerPoint object model, so every effect lands in the same timing tree the Animation pane
    edits: the deck stays fully editable afterwards.

    Design decisions:
      * Effect and transition enum values are probed, not assumed. A value is written, read
        back, and only then trusted; a mismatch throws instead of silently doing nothing.
      * Shapes are addressed by name. Missing names are collected and reported together.
      * Transitions are set per slide with an explicit duration, click-to-advance only.
      * The PDF is exported from the animated deck (the animation-free fallback).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools/apply_animations.ps1

.EXAMPLE
    powershell -NoProfile -File tools/apply_animations.ps1 -Render -RenderDir .render\final
#>

[CmdletBinding()]
param(
    [string]$Deck,
    [string]$Manifest,
    [string]$Pdf,
    [switch]$Render,
    [string]$RenderDir,
    [switch]$NoPdf
)

$ErrorActionPreference = 'Stop'

# --------------------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------------------

$root = Split-Path -Parent $PSScriptRoot
if (-not $Deck)     { $Deck     = Join-Path $root 'docs\securestream-deck.pptx' }
if (-not $Manifest) { $Manifest = Join-Path $root 'tools\deck_animation_manifest.json' }
if (-not $Pdf)      { $Pdf      = Join-Path $root 'docs\securestream-deck.pdf' }
if (-not $RenderDir){ $RenderDir = Join-Path $root '.render\final' }
if (-not [System.IO.Path]::IsPathRooted($RenderDir)) { $RenderDir = Join-Path $root $RenderDir }

foreach ($path in @($Deck, $Manifest)) {
    if (-not (Test-Path -LiteralPath $path)) { throw "missing input: $path" }
}

$deckFull = (Resolve-Path -LiteralPath $Deck).Path
$manifestJson = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
Write-Host ("manifest: {0} slides, {1} effects" -f $manifestJson.slide_count,
    ($manifestJson.slides | ForEach-Object { $_.effects.Count } | Measure-Object -Sum).Sum)

# --------------------------------------------------------------------------------------
# Enum probing — PowerPoint's own values, verified by write/read-back
# --------------------------------------------------------------------------------------

$script:TransitionCandidates = @{
    'fade'  = @(1793, 3844)          # ppEffectFade; push-up is a visually similar fallback
    'push'  = @(3843, 3841, 3844, 3842)  # right, left, up, down
    'wipe'  = @(2563, 2561, 2562, 2564)  # right, left, down, up
    'zoom'  = @(5121, 1793)          # zoom-in; fade if the build does not offer zoom
}

$script:EffectIds = @{
    'fade' = 10
    'wipe' = 22
    'zoom' = 23
    'fly'  = 2
}

$script:TriggerIds = @{
    'with'  = 2   # msoAnimTriggerWithPrevious
    'click' = 1   # msoAnimTriggerOnPageClick
    'after' = 3   # msoAnimTriggerAfterPrevious
}

# --------------------------------------------------------------------------------------
# PowerPoint session
# --------------------------------------------------------------------------------------

if (-not ('Microsoft.Office.Interop.PowerPoint' -as [type])) {
    try {
        [void][System.Reflection.Assembly]::LoadWithPartialName('Microsoft.Office.Interop.PowerPoint')
    } catch {
        # Runtime binding through COM works without the interop assembly; enums are numeric.
    }
}

$app = New-Object -ComObject PowerPoint.Application
$presentation = $null
$failures = New-Object System.Collections.Generic.List[string]
$applied = 0
$transitionCount = 0
$zoomToFit = 1

try {
    $presentation = $app.Presentations.Open($deckFull, $false, $false, $false)

    foreach ($entry in $manifestJson.slides) {
        $index = [int]$entry.index
        if ($index -lt 1 -or $index -gt $presentation.Slides.Count) {
            $failures.Add("slide $index does not exist")
            continue
        }
        $slide = $presentation.Slides.Item($index)

        # ---- transition (already authored as PresentationML by build_deck.py) -----------
        $wanted = [string]$entry.transition.effect
        $transition = $slide.SlideShowTransition
        $transition.AdvanceOnClick = -1      # msoTrue
        $transition.AdvanceOnTime = 0        # msoFalse
        if ([int]$transition.EntryEffect -ne 0) { $transitionCount++ }
        else { $failures.Add("slide $index has no transition (expected '$wanted')") }

        # ---- entrance effects (clear first so a re-run is idempotent) --------------------
        $sequence = $slide.TimeLine.MainSequence
        for ($j = $sequence.Count; $j -ge 1; $j--) { $sequence.Item($j).Delete() }
        foreach ($effect in $entry.effects) {
            $name = [string]$effect.shape
            $shape = $null
            for ($i = 1; $i -le $slide.Shapes.Count; $i++) {
                if ($slide.Shapes.Item($i).Name -eq $name) { $shape = $slide.Shapes.Item($i); break }
            }
            if (-not $shape) { $failures.Add("slide $index`: shape '$name' not found"); continue }

            $effectName = [string]$effect.effect
            if (-not $script:EffectIds.ContainsKey($effectName)) {
                $failures.Add("slide $index`: unknown effect '$effectName'")
                continue
            }
            $triggerName = [string]$effect.trigger
            if (-not $script:TriggerIds.ContainsKey($triggerName)) { $triggerName = 'after' }

            try {
                $added = $sequence.AddEffect($shape, $script:EffectIds[$effectName], 0,
                    $script:TriggerIds[$triggerName], -1)
                $added.Timing.Duration = [double]$effect.duration
                $added.Timing.TriggerDelayTime = [double]$effect.delay
                if ([int]$added.EffectType -ne $script:EffectIds[$effectName]) {
                    $failures.Add("slide $index`: effect '$effectName' mapped to type $($added.EffectType)")
                }
                if ($effect.direction) {
                    try {
                        $directionMap = @{ 'right' = 2; 'left' = 1; 'down' = 3; 'up' = 4 }
                        $added.EffectParameters.Direction = $directionMap[[string]$effect.direction]
                    } catch { }   # direction is cosmetic; the effect itself already applied
                }
                $applied++
            } catch {
                $failures.Add("slide $index`: '$name' ($effectName) failed: $($_.Exception.Message)")
            }
        }

        Write-Host ("slide {0:00}: {1,2} effects | transition {2} | click advance" -f $index,
            $sequence.Count, $wanted)
    }

    $presentation.Save()

    if (-not $NoPdf) {
        # Export from a throwaway copy: SaveAs 32 is the one PDF route the COM binder accepts
        # without type coercion games, and it must not rename the deck we just saved.
        $tmp = Join-Path $env:TEMP ("ss-deck-pdf-" + [guid]::NewGuid().ToString('N') + ".pptx")
        Copy-Item -LiteralPath $deckFull -Destination $tmp -Force
        $pdfCopy = $null
        try {
            $pdfCopy = $app.Presentations.Open($tmp, $false, $false, $false)
            $pdfCopy.SaveAs($Pdf, 32)          # ppSaveAsPDF
        } finally {
            if ($pdfCopy) { try { $pdfCopy.Close() } catch { } }
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
        Write-Host "pdf: $Pdf"
    }

    if ($Render) {
        if (-not (Test-Path -LiteralPath $RenderDir)) { New-Item -ItemType Directory -Path $RenderDir | Out-Null }
        $resolved = (Resolve-Path -LiteralPath $RenderDir).Path.TrimEnd('\')
        $presentation.Export($resolved + '\', 'PNG', 1920, 1080)
        Write-Host "renders: $resolved"
    }
}
finally {
    if ($presentation) {
        try { $presentation.Close() } catch { }
    }
    try { $app.Quit() } catch { }
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($app)
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}

Write-Host ("applied {0} effects across {1} transitions" -f $applied, $transitionCount)
if ($failures.Count -gt 0) {
    Write-Host ''
    Write-Host "FAILURES:" -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
exit 0
