---
name: awg-lite
description: Graphite router console for AmneziaWG / WARP tunnels; status first, light and dark on equal terms.
world: "digital-design-canon-dark-first-developer-console"
colors:
  bg: "#15181c"
  panel: "#1b1f24"
  raised: "#22272d"
  hover: "#262b32"
  seam: "#2b3037"
  seam2: "#3a4049"
  fg: "#e6e8eb"
  fg2: "#a8b0ba"
  fg3: "#8a939e"
  acc: "#6b95ff"
  acc-fg: "#0d1526"
  acc-soft: "rgba(107,149,255,.14)"
  ok: "#3fb950"
  ok-soft: "rgba(63,185,80,.13)"
  warn: "#d6a234"
  warn-fill: "#d6a234"
  warn-soft: "rgba(214,162,52,.13)"
  bad: "#f4645a"
  bad-soft: "rgba(244,100,90,.13)"
  off: "#6e7681"
  bg-light: "#eef0f2"
  panel-light: "#ffffff"
  raised-light: "#f5f6f8"
  hover-light: "#f0f2f4"
  seam-light: "#dcdfe3"
  seam2-light: "#c7ccd2"
  fg-light: "#1a1e23"
  fg2-light: "#4b535d"
  fg3-light: "#646c77"
  acc-light: "#2f5fd0"
  acc-fg-light: "#ffffff"
  acc-soft-light: "rgba(47,95,208,.1)"
  ok-light: "#1a7f37"
  ok-soft-light: "rgba(26,127,55,.1)"
  warn-light: "#8f6200"
  warn-fill-light: "#c48a00"
  warn-soft-light: "rgba(191,135,0,.12)"
  bad-light: "#c9262f"
  bad-soft-light: "rgba(201,38,47,.09)"
  off-light: "#8b939c"
typography:
  headline:
    fontFamily: "\"Segoe UI Variable Text\", \"Segoe UI\", system-ui, -apple-system, Roboto, \"Helvetica Neue\", sans-serif"
    fontSize: "20px"
    fontWeight: 600
    lineHeight: 1.45
    letterSpacing: "-0.01em"
  title:
    fontFamily: "\"Segoe UI Variable Text\", \"Segoe UI\", system-ui, -apple-system, Roboto, \"Helvetica Neue\", sans-serif"
    fontSize: "16px"
    fontWeight: 600
    lineHeight: 1.45
  body:
    fontFamily: "\"Segoe UI Variable Text\", \"Segoe UI\", system-ui, -apple-system, Roboto, \"Helvetica Neue\", sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  control:
    fontFamily: "\"Segoe UI Variable Text\", \"Segoe UI\", system-ui, -apple-system, Roboto, \"Helvetica Neue\", sans-serif"
    fontSize: "13px"
    fontWeight: 500
    lineHeight: 1.45
  small:
    fontFamily: "\"Segoe UI Variable Text\", \"Segoe UI\", system-ui, -apple-system, Roboto, \"Helvetica Neue\", sans-serif"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "\"Segoe UI Variable Text\", \"Segoe UI\", system-ui, -apple-system, Roboto, \"Helvetica Neue\", sans-serif"
    fontSize: "11px"
    fontWeight: 600
    letterSpacing: "0.08em"
  metric:
    fontFamily: "ui-monospace, \"Cascadia Mono\", \"JetBrains Mono\", Consolas, \"Liberation Mono\", monospace"
    fontSize: "20px"
    fontWeight: 600
    lineHeight: 1.25
    fontFeature: "\"tnum\""
  mono:
    fontFamily: "ui-monospace, \"Cascadia Mono\", \"JetBrains Mono\", Consolas, \"Liberation Mono\", monospace"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.75
    fontFeature: "\"tnum\""
rounded:
  xs: "2px"
  sm: "4px"
  md: "6px"
  lg: "10px"
  full: "999px"
spacing:
  xxs: "2px"
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
  xxl: "24px"
components:
  header:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg}"
    height: "52px"
    padding: "0 16px 0 18px"
  button:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.fg}"
    typography: "{typography.control}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  button-hover:
    backgroundColor: "{colors.hover}"
  button-primary:
    backgroundColor: "{colors.acc}"
    textColor: "{colors.acc-fg}"
    typography: "{typography.control}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.fg2}"
    rounded: "{rounded.md}"
    height: "32px"
  button-ghost-hover:
    backgroundColor: "{colors.hover}"
    textColor: "{colors.fg}"
  button-icon:
    rounded: "{rounded.md}"
    size: "32px"
  button-destructive:
    backgroundColor: "transparent"
    textColor: "{colors.bad}"
    typography: "{typography.control}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  button-destructive-hover:
    backgroundColor: "{colors.bad-soft}"
    textColor: "{colors.bad}"
  rail:
    backgroundColor: "{colors.panel}"
    width: "340px"
  rail-item:
    backgroundColor: "transparent"
    textColor: "{colors.fg}"
    rounded: "{rounded.md}"
    padding: "10px 12px"
  rail-item-hover:
    backgroundColor: "{colors.hover}"
  rail-item-selected:
    backgroundColor: "{colors.acc-soft}"
  panel-header:
    textColor: "{colors.fg3}"
    typography: "{typography.label}"
    height: "40px"
    padding: "0 16px"
  status-dot:
    backgroundColor: "{colors.off}"
    rounded: "{rounded.full}"
    size: "9px"
  status-pill-up:
    backgroundColor: "{colors.ok-soft}"
    textColor: "{colors.ok}"
    rounded: "{rounded.full}"
    padding: "3px 10px 3px 9px"
  status-pill-degraded:
    backgroundColor: "{colors.warn-soft}"
    textColor: "{colors.warn}"
    rounded: "{rounded.full}"
    padding: "3px 10px 3px 9px"
  status-pill-error:
    backgroundColor: "{colors.bad-soft}"
    textColor: "{colors.bad}"
    rounded: "{rounded.full}"
    padding: "3px 10px 3px 9px"
  status-pill-down:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.fg3}"
    rounded: "{rounded.full}"
    padding: "3px 10px 3px 9px"
  status-pill-running:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.fg2}"
    rounded: "{rounded.full}"
    padding: "3px 10px 3px 9px"
  chip:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg2}"
    rounded: "{rounded.sm}"
    padding: "1px 7px"
  metric-strip:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.md}"
  metric-cell:
    textColor: "{colors.fg}"
    typography: "{typography.metric}"
    padding: "12px 16px"
  metric-row-minor:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg}"
    rounded: "{rounded.md}"
    padding: "8px 16px"
  chart:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.md}"
    padding: "12px 14px 8px"
    height: "180px"
  banner-warn:
    backgroundColor: "{colors.warn-soft}"
    textColor: "{colors.fg}"
    rounded: "{rounded.md}"
    padding: "10px 14px"
  banner-bad:
    backgroundColor: "{colors.bad-soft}"
    textColor: "{colors.fg}"
    rounded: "{rounded.md}"
    padding: "10px 14px"
  tab:
    backgroundColor: "transparent"
    textColor: "{colors.fg2}"
    typography: "{typography.control}"
    padding: "8px 10px 9px"
  tab-selected:
    textColor: "{colors.fg}"
  bottom-panel:
    backgroundColor: "{colors.panel}"
    height: "236px"
  bottom-tab:
    backgroundColor: "transparent"
    textColor: "{colors.fg3}"
    typography: "{typography.label}"
    rounded: "5px"
    height: "30px"
    padding: "0 10px"
  bottom-tab-selected:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.fg}"
  badge:
    backgroundColor: "{colors.acc-soft}"
    textColor: "{colors.acc}"
    rounded: "{rounded.full}"
    padding: "0 6px"
  job-strip:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg}"
    padding: "8px 16px"
  connection-alert:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg}"
    rounded: "{rounded.md}"
    padding: "10px 14px"
  toast:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg}"
    rounded: "{rounded.md}"
    padding: "10px 10px 10px 14px"
    width: "min(460px, calc(100vw - 32px))"
  input:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg}"
    rounded: "{rounded.md}"
    padding: "7px 10px"
  dialog:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg}"
    rounded: "{rounded.lg}"
    padding: "18px 20px 20px"
    width: "min(680px, calc(100vw - 24px))"
  dialog-confirm:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.fg}"
    rounded: "{rounded.lg}"
    padding: "18px 20px 20px"
    width: "min(460px, calc(100vw - 24px))"
  progress-bar:
    backgroundColor: "{colors.seam}"
    rounded: "{rounded.xs}"
    height: "4px"
---

# Design System: awg-lite

## Overview

**Creative North Star: "The Graphite Console"**

awg-lite is an instrument, not a dashboard of cards. A persistent console frame holds a 340 px tunnel rail on the left, the selected tunnel's health on the right, and a collapsible event/job panel along the bottom. Everything is read in place: the owner opens the page, scans the rail's status dots and RTT figures, and the worst tunnel is already at the top (sort order: ошибка, лечение, деградация, работает, выключен).

The material is graphite: a near-black ground with panels one tonal step lighter, divided by one-pixel seams instead of shadows. The light theme is a true twin, not an inversion: paper-grey ground, white panels, the same seams, the same grammar. Cobalt is the single accent and means "act here" or "this is selected". Green, amber and red exist only to report state that the monitor actually measured. Panel headers and metric keys are small tracked caps; every figure is tabular monospace.

Density is calm-operator: 14 px body, 32 px controls, 16 to 24 px panel padding. Motion is sparse and functional: a panel grows along one axis in 150 to 200 ms, a dialog rises 6 px, the healing dot pulses, and a running job's spinner turns. All of it switches off under reduced motion. The page never pretends: when the connection drops, the data dims and an alert says it is stale; when an action fails, a toast says why.

**Key Characteristics:**
- Persistent three-region console (header 52 px, rail 340 px, bottom panel 236 px / 40 px collapsed); no card grid.
- Tonal layering plus 1 px seams; no drop shadows on surfaces.
- One accent (cobalt); state colors reserved for state.
- System fonts only (no web fonts, no external requests); tabular mono for every figure.
- Light and dark themes share every token name and every component rule.
- Signature health block: a seam-divided 4-cell metric strip over an RTT chart that shades bad samples, draws the baseline, and marks the onset of the current degradation.
- The worst tunnel status is echoed everywhere the owner might glance: brand dot, favicon dot and document title.

## Colors

A cool graphite neutral ramp with one cobalt accent and three state signals; each token has a light twin under `[data-theme=light]`, keyed here with a `-light` suffix.

### Primary
- **Console Cobalt** (`acc`; light `acc-light`): primary button fill, selected rail item tint and border, selected tab underline, focus outline and input focus border, the RTT line in the chart, job progress fill, the running-job count badge text, text selection, caret. Text on cobalt uses `acc-fg`.
- **Cobalt Wash** (`acc-soft`): selected rail item background, the job count badge fill, and the 3 px input focus halo.

### Neutral
- **Graphite Ground** (`bg`; light: Paper Grey `bg-light`): the page and the detail pane behind the health blocks.
- **Graphite Panel** (`panel`; light: white `panel-light`): header, rail, bottom panel, metric strip, chart, inputs, chips, dialogs.
- **Raised Graphite** (`raised`): default button fill, selected bottom tab, the "выключен" and "выполняется" pills, effective-parameters well, file-picker button.
- **Hover Graphite** (`hover`): hover fill for buttons, ghost buttons and rail items.
- **Seam** (`seam`): every 1 px divider: header bottom, rail right edge, panel-header rule, metric cell dividers, table rows, chart gridlines, progress track.
- **Strong Seam** (`seam2`): control borders (buttons, inputs), dialog border, switch track off, scrollbar thumb.
- **Ink** (`fg`), **Muted Ink** (`fg2`), **Faint Ink** (`fg3`): primary text; secondary text (summary, tab labels, field labels); tertiary text (panel caps, metric keys, sublines, timestamps, axis labels). On the button border, `fg3` doubles as the hover border.

### State signals
- **Signal Green** (`ok`): tunnel "работает" dot and pill, switch on, "рабочий" result cell, success message border.
- **Signal Amber, text** (`warn`): amber wherever it is read as type or a thin icon: "деградация" / "лечение" pill text, banner and toast icons, RTT/loss/handshake values past threshold, the "с HH:MM" onset label, warning event lines. In the light theme it is a deep ochre for text contrast.
- **Signal Amber, fill** (`warn-fill`): amber as a solid mark: the деградация / лечение status dots in the rail and header summary, the brand dot, the chart's onset line, the legend swatch border. Identical to `warn` in dark; brighter than `warn` in light, so small dots read as amber rather than brown.
- **Signal Red** (`bad`): "ошибка" dot and pill, error banners, the connection-lost alert and error toast (border and icon), 100 % loss value, lost-sample ticks on the chart baseline, error event lines, the destructive button's text.
- **Off Grey** (`off`): "выключен" dot; the brand dot before any tunnel is up.
- Each signal has a `-soft` wash (13 % dark, 9 to 12 % light) used as a fill behind its own color; borders use `color-mix(in srgb, <signal> 35–45%, transparent)`.

### Named Rules
**The One Cobalt Rule.** Cobalt marks action, selection and focus, plus the measured RTT line. It never signals state, and nothing else on the page is blue.

**The State-Only Signal Rule.** Green, amber and red appear only when they report a measured state (tunnel status, a threshold crossed, a job result, a failed request). They are never decoration, branding or emphasis. A running job is activity, not state: its pill is neutral and its count badge is cobalt.

**The Fill-Versus-Text Amber Rule.** Solid amber marks (dots, the onset line, swatches) use `warn-fill`; amber text and thin icons use `warn`. Never swap them: `warn-fill` text fails contrast in the light theme, and `warn` dots look brown.

**The Twin Token Rule.** Components reference `var(--token)` only, so the light and dark themes stay identical in structure. A new color is added to both `:root` and `:root[data-theme=light]` or not at all.

## Typography

**Body Font:** system UI stack ("Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", sans-serif)
**Label/Mono Font:** system mono stack (ui-monospace, "Cascadia Mono", "JetBrains Mono", Consolas, "Liberation Mono", monospace)

**Character:** Native, unbranded sans for words; native mono with tabular numerals for anything measured or machine-shaped (endpoints, interfaces, versions, timestamps, logs). No web fonts: the page ships inside a router binary and makes no external requests.

### Hierarchy
- **Headline** (600, 20 px, -0.01em): selected tunnel name; empty-state heading.
- **Title** (600, 16 px): dialog titles. The brand mark text sits just below at 600, 15 px.
- **Body** (400, 14 px, 1.45): base text. Banners and inputs run at 13.5 px.
- **Control** (500, 13 px): buttons, tabs, summary line, rail item value.
- **Small** (400, 12.5 px, 1.5): field labels, notes, table cells, pill text (600). Sublines and chips are 12 px.
- **Label** (600, 11 px, 0.08–0.09em, uppercase): panel headers ("Туннели"), bottom tabs ("События", "Задачи"), metric keys ("RTT", "Потери"), chart title, form section heads, table heads (0.06em).
- **Metric** (mono 600, 20 px, 1.25, tabular): metric strip values, with the unit in a 13 px faint `<small>` ("390 мс"). The endpoint cell drops to 14 px / 500; the secondary row's values to 13.5 px / 500.
- **Mono** (mono 400, 12.5 px, 1.75, tabular): event log, config textareas, mono inputs; 12 px for chips, the brand version, and the rail value; 11 px for chart axis labels.

### Named Rules
**The Tabular Figures Rule.** Every number a person compares (RTT, loss, handshake age, bytes, counts, times) is set in the mono stack or with `font-variant-numeric: tabular-nums`, so columns and refreshing values never jitter.

**The Caps Name Panels Rule.** Tracked 11 px caps name a panel, a metric or a column. They are labels for something present on screen, never a decorative line above a heading.

## Layout

The shell is a CSS grid: rows `52px / minmax(0,1fr) / auto`, columns `340px / minmax(0,1fr)`, full viewport height. The header and bottom panel span both columns; the rail and the detail pane scroll independently.

- **Header** (52 px): brand mark and version, then the status summary, then the actions pushed right: theme toggle (icon ghost), Настройки (ghost), Импорт (default), "+ WARP" (primary). The summary is an 8 px dot plus a count per state, with Russian plural forms ("1 работает" / "3 работают", "1 лечится" / "2 лечатся", "1 выключен" / "2 выключены", "с деградацией", "с ошибкой"), followed by the running job's stage with a spinner.
- **Rail** (340 px): 40 px panel header with count, then the list with 6 px padding and 2 px gaps.
- **Detail**: head row (name, pill, chips, enable switch pushed right) at 18 px 24 px; tab row; body grid with 16 px gaps and 20 px 24 px 28 px padding, capped at 1180 px. Order: banners, metric strip, chart, action row, secondary row.
- **Bottom panel** (236 px, collapses to 40 px): Events / Jobs tabs. It never switches tabs on its own; a running job surfaces as a sticky strip above the event log instead.
- **Overlays**: the connection-lost alert is fixed and centered 60 px from the top, just under the header. Toasts are fixed 16 px from the bottom-right corner. Both sit at z-index 20.
- **Spacing rhythm**: 4 px base, steps 2, 4, 8, 12, 16, 20, 24 (10 and 14 also appear inside controls and banners).
- **Responsive (max-width 900 px)**: the grid collapses to one column and the page scrolls; the summary, button labels and version hide; the metric strip becomes 2 × 2 with seam rules between rows; form grids go to one column; the event log drops the tunnel column; job tables scroll horizontally; side padding drops to 14 px.

### Named Rules
**The Worst-First Rail Rule.** The rail is sorted by severity (ошибка, лечение, деградация, работает, выключен), then by name, so the tunnel that needs attention is always first.

## Elevation & Depth

Flat by default. Depth comes from a one-step tonal lift (`bg` to `panel` to `raised`) and 1 px seams. Surfaces carry no drop shadows, floating ones included. Dialogs are set off by a `seam2` border, a 10 px radius and a dim backdrop (`rgba(8,10,12,.55)` in both themes). The connection alert and toasts float as `panel` boxes held apart by their border alone (a signal-tinted border, or `seam2` for a neutral toast). Staleness is expressed by dimming, not by layering: while the connection is lost the rail list, detail pane and bottom panel body drop to 55 % opacity.

### Shadow Vocabulary
- **Focus halo** (`box-shadow: 0 0 0 3px var(--acc-soft)`): inputs, selects and textareas on focus, together with a cobalt border.
- **Healing pulse** (`box-shadow` keyframes from `0 0 0 0 var(--warn-soft)` to `0 0 0 6px transparent`, 1.6 s loop): only on the "лечение" status dot.

### Named Rules
**The Seam Not Shadow Rule.** Regions separate with a 1 px `seam` line and a tonal step, and floating layers with a border. Box-shadow is used only for the focus halo and the healing pulse, both of which report state.

**The One-Axis Motion Rule.** Panels change size along one axis only, in 150–200 ms on `cubic-bezier(.16,1,.3,1)`: the bottom panel animates height (200 ms), dialogs rise 6 px with a fade (180 ms), and the switch thumb slides (180 ms). Color transitions are 150 ms; the progress bar width is 300 ms. `prefers-reduced-motion` disables all animation and transitions.

## Shapes

Shapes are quiet and rectilinear. The base radius is 6 px (`--r`) for buttons, inputs, rail items, the metric strip, the chart, banners, job cards, the connection alert, toasts and the effective-parameter well. Chips use 4 px, bottom tabs and the file-picker button 5 px, dialogs 10 px. Full rounding (999 px) is reserved for status forms: pills, the job badge, the switch, and the status dots (circles). The progress bar and the chart legend swatches use 2 px. Borders are always 1 px; the only 2 px strokes are the selected tab underline and the focus outline (2 px cobalt, 2 px offset).

Icons come from one inline SVG sprite: 24-unit viewBox, 16 px rendered, stroke `currentColor` at 1.75, round caps and joins, no fills. The set is plus, import, gear, sun, moon, heal, restart, file, trash, x, alert, spin, chev. The brand mark is a 22 px rounded square in `raised` with a `seam2` stroke, a cobalt arc and a status dot. The dot takes the worst tunnel status (`bad`, `warn-fill`, `ok`, or `off`). The favicon repeats the mark with the same dot color, and the document title becomes "awg-lite · ошибка", "awg-lite · лечение" or "awg-lite · деградация" when something is wrong.

## Components

### Buttons
Quiet, compact, bordered.
- **Shape:** 6 px radius, 32 px tall, 0 12 px padding, 7 px icon gap, 500 13 px.
- **Default:** `raised` fill, `seam2` border, `fg` text; hover fills `hover` and lifts the border to `fg3`; active nudges down 1 px; disabled at 45 % opacity.
- **Primary:** cobalt fill and border, `acc-fg` text; hover brightens 8 %. One per context: "+ WARP" in the header, the confirming action in a dialog or form footer.
- **Ghost:** transparent with no border and `fg2` text; hover fills `hover` with `fg` text. Used for Настройки, theme toggle, Отмена and Закрыть, dialog close.
- **Icon:** a 32 px square with the icon centered; it always carries a visually hidden label.
- **Destructive (outline):** transparent fill, `seam2` border, `bad` text with the trash icon; on hover or focus the border turns `bad` and the fill takes `bad-soft`. It is never filled, not even as the confirming button of the delete dialog.
- **Busy:** pointer-events off, 70 % opacity.

### Tunnel rail item
The rail is the instrument. Each item is a full-width button in a three-column grid (10 px dot / name / value): a 9 px status dot spans two rows; the name is 600 weight, ellipsized; the subline (12 px, `fg3`) reads "awg1 · импорт · деградация"; the right column shows RTT ("390 мс", mono 13 px `fg2`) with loss ("4%", 11 px) beneath, or "выкл." when off. Hover fills `hover`. Selected is `acc-soft` with a 45 % cobalt border. Off tunnels mute the name and value to `fg3`. The list is a listbox; up and down arrow keys move the selection.

### Status dot and pill
- **Dot:** 9 px circle (8 px in the header summary). `ok` for работает, `warn-fill` for деградация, `warn-fill` plus the healing pulse for лечение, `bad` for ошибка, `off` for выключен.
- **Pill:** full-round, 1 px border at 35 % of the signal, `-soft` fill, signal-colored 600 12.5 px text, led by a 7 px `currentColor` dot. Down is `raised` / `seam` / `fg3`.
- **Running pill:** neutral `raised` / `seam` / `fg2`, led by a 12 px spinning spin icon instead of the dot ("выполняется"). Finished jobs use the state pills: готово (green), ошибка (red).

### Metric strip
The signature health readout. It is a `panel` block with a 1 px `seam` border, 6 px radius, and four equal cells divided by 1 px seam rules, with no gaps and no individual cards. Each cell has a caps key, a 20 px mono value with a faint unit, and a 12 px `fg3` note ("база 48 мс", "проверка 11 с назад"). Values turn `warn` or `bad` when they cross the monitor's thresholds. Primary cells: Эндпоинт, RTT, Потери, Рукопожатие.

Below the actions, a secondary row (Принято, Отправлено, Аптайм, Создан) reuses the strip's frame and seams but is a single line per cell. The caps key and a 13.5 px / 500 value sit inline on one baseline with a 10 px gap and 8 px 16 px padding. It has no notes; the monitoring and healing flags move into the Создан cell's tooltip.

### RTT chart
A `panel` block (12 px 14 px 8 px padding) with a caps title, a span note ("последние 10 мин") and a legend (cobalt RTT, amber-outlined "плохая проверка"), then a 180 px inline SVG plot:
- Gridlines in `seam`: solid at zero, dashed `2 4` above; mono 11 px `fg3` axis labels; start and end times only.
- RTT as a 1.75 px cobalt polyline. Gaps (samples with no RTT) break the line rather than interpolate; an isolated point is a 2 px dot.
- **Baseline rule:** when a baseline exists and fits the scale, a dashed `6 4` line in `fg3` at 70 % opacity, labelled "база N" in mono 11 px just above its left end.
- Every bad sample gets a full-height `warn-soft` column, carrying a `<title>` with the time and reason.
- **Onset marker:** when the latest sample is bad, a 1.5 px `warn-fill` vertical line marks where the current bad run began, labelled "с HH:MM" in `warn`.
- 100 % loss samples get a 2 px `bad` tick at the baseline.
- The empty state centers a `fg3` sentence ("Данные появятся после первых проверок" or "Туннель выключен").

### Banners
A row with a 16 px icon and 13.5 px text, 10 px 14 px padding, a 6 px radius, a `-soft` fill and a 40 % signal border. The text stays `fg`; only the icon takes the signal color. Warn shows self-healing ("Самолечение: …", with a spinning icon) or a bad check reason; bad shows a tunnel or job error. Inline form messages (`msg`) use the same treatment in error, warning and success (`ok`) variants.

### Tabs
- **Detail tabs** (Обзор / Настройки): text tabs on a `seam` baseline, 500 13 px `fg2`. Selected is `fg` with a 2 px cobalt underline overlapping the baseline.
- **Bottom tabs** (События / Задачи): 30 px caps buttons in `fg3`. Selected fills `raised` with `fg` text. The running-job count rides in a cobalt mono badge (`acc-soft` fill, `acc` text).

### Bottom panel
A `panel` region with a `seam` top rule, 236 px open and 40 px collapsed (a chevron ghost icon rotates 180°), height-animated in 200 ms. **Events** is a mono 12.5 px / 1.75 log in a 72 px / 150 px / rest grid (time, tunnel, message); warn and error messages color only the message. It auto-scrolls when already at the bottom.

**Job strip:** while a job runs, each running job gets a sticky strip pinned above the event log (`panel` fill, `seam` bottom rule, 8 px 16 px, 13 px text). It holds the job title, the running pill, the stage and progress in `fg2`, a flexible 4 px progress bar, and two 28 px buttons: "Результаты" (switches to Задачи) and "Отменить". The panel itself stays on События.

**Jobs** are 1 px-seam cards (6 px radius, 10 px 12 px padding): a title, a status pill, the stage text and a Отменить button; a 4 px cobalt progress bar on a `seam` track; an error banner; and a compact results table (11 px caps heads, `seam` row rules, a green "рабочий" cell).

### Inputs / Fields
- **Style:** `panel` fill, 1 px `seam2` border, 6 px radius, 7 px 10 px padding, 13.5 px. Mono inputs and textareas use 12.5 px mono; textareas are 150 px minimum and resize vertically.
- **Hover:** the border lifts to `fg3`. **Focus:** cobalt border plus the 3 px `acc-soft` halo, with no outline.
- **Labels:** 12.5 px `fg2` above the field, 5 px gap. Groups are 3- or 2-column grids with 12 px gaps, under caps section heads.
- **Check:** 16 px native checkbox with `accent-color` cobalt. **Switch:** 34 × 20 px track (`seam2` off, `ok` on), with a 14 px white thumb sliding 14 px.
- **File:** the native picker button is restyled as a default button (`raised`, `seam2`, 5 px radius).

### Dialogs
Native `<dialog>`, `panel` fill, 1 px `seam2` border, 10 px radius, 680 px wide (860 px for global settings), 18 px 20 px 20 px padding with 14 px gaps. The title row is 600 16 px with a ghost close icon. Footers are right-aligned: ghost Отмена or Закрыть, then the primary action. The dialogs are Импорт конфигурации, Новый туннель WARP, and Мониторинг и сканер.

**Delete confirmation** ("Удалить туннель?") is a narrow 460 px dialog with no close icon. One `fg2` sentence names the tunnel in `fg` bold and the interface in mono, and states that the action cannot be undone. The footer pairs a ghost "Отмена" with the outline destructive "Удалить"; there is no filled button in this dialog.

### Connection alert
When polling fails, a fixed `role="alert"` box appears centered under the header. It has a `panel` fill, a 1 px border at 45 % `bad`, a 6 px radius, 10 px 14 px padding and 13.5 px `fg` text, led by a `bad` alert icon: "Нет связи с awg-lite: … Данные на экране устарели, повтор каждые 3 с." At the same time the rail list, detail pane and bottom body dim to 55 %. Both clear on the next successful poll.

### Toast
Action errors and warnings appear as a toast (`role="status"`) fixed bottom-right, up to 460 px wide, with 13.5 px pre-wrapped text and a 24 px ghost close icon. It has a `panel` fill and a 6 px radius. The error variant has a 50 % `bad` border and a `bad` icon and stays until it is closed. The warning variant has a 50 % `warn` border and a `warn` icon and dismisses itself after 10 s. Inline form messages stay inside their dialog; the toast covers actions taken from the detail pane.

### Empty states
- **Detail pane:** a centered block with a 20 px headline ("Подключите первый туннель" or "Выберите туннель") and a `fg2` paragraph capped at 46ch. With no tunnels, it adds a primary "Создать WARP" next to a default "Импортировать конфиг".
- **Rail:** text only ("Туннелей пока нет."), 13 px `fg2`. The calls to action live in the detail pane, not in the rail.

## Do's and Don'ts

### Do:
- **Do** put tunnel state first: a status dot in the rail, a pill in the detail head, counts in the header summary, and the worst state on the brand dot, favicon and title, all from the same five states.
- **Do** use `warn-fill` for solid amber marks and `warn` for amber text and icons.
- **Do** say plainly when data is stale or an action failed: the connection alert plus dimming, or a toast, never a browser `alert()`.
- **Do** confirm deletion in a dialog that names the tunnel and interface, with the outline destructive button.
- **Do** separate regions with a 1 px `seam` and a one-step tonal change (`bg` / `panel` / `raised`).
- **Do** set every measured figure in tabular mono with its unit in a smaller faint `<small>`.
- **Do** keep the destructive action outline-only and isolated at the far end of the action row behind a flexible spacer.
- **Do** shade bad samples and mark the onset on any time-series of health; break the line where data is missing.
- **Do** define every new color in both themes and reference it via `var(--token)`.
- **Do** animate along one axis only, 150–200 ms on `cubic-bezier(.16,1,.3,1)`, and honor `prefers-reduced-motion`.

### Don't:
- **Don't** lay tunnels out as a grid of equal-weight cards; the rail plus detail is the system.
- **Don't** add drop shadows to panels, cards or buttons; the only box-shadows are the input focus halo and the healing pulse.
- **Don't** use green, amber or red for anything but measured state, and don't use cobalt to mean state.
- **Don't** fill a destructive button or place it among the routine actions.
- **Don't** switch the bottom panel's tab on the owner's behalf; surface running work in the job strip.
- **Don't** color a running job amber; activity is neutral, and its count badge is cobalt.
- **Don't** load web fonts, icon fonts, CDNs or any external resource; system stacks and the inline sprite only.
- **Don't** soften an unhealthy reading into an optimistic summary; show the value the monitor measured.
