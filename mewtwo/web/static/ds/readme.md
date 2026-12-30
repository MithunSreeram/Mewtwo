# Mewtwo Night design system

The dashboard's look: an AMOLED console. The ground is pure black, structure comes from hairline borders rather than grey panels, and one neon-green accent marks what you can act on and what is happening right now. Data is set in monospace, text in the system UI font, and nothing loads from outside, so the page works offline.

## Files

- `styles.css`: tokens and base components (buttons, inputs, switch, pills, tags, status dots, boxes, tables, dialog).
- `../style.css`: the dashboard's layout (icon rail, command bar, work area) and view pieces (KPI tiles, pipeline, finding cards, request log, terminal, slide-over, toast).

Take every colour, size and radius from the variables at the top of `styles.css`. Don't hard-code a hex value the tokens already carry.

## Colour

| Token | Value | Use |
| --- | --- | --- |
| `--bg` | #000 | page ground; boxes stay black |
| `--raise`, `--raise-2` | #07090a, #0d1110 | inputs, drawer and dialogs; hover fills |
| `--line`, `--line-2` | #1a1f1d, #29302d | hairlines; stronger borders on controls |
| `--text`, `--muted`, `--dim` | #e6ece8, #8b958f, #59615c | text, secondary text, labels and timestamps |
| `--accent` | #39ff88 | primary actions, the active view, running jobs, focus rings |
| `--live` | #5eead4 | alive hosts, finished jobs, sent requests, always as a dot plus a label |
| `--crit`, `--high`, `--med`, `--low`, `--info` | red, orange, amber, blue, grey | severity, blocked requests, dry-run |

Green is reserved for the accent. Status never uses it, so a green highlight always means "you can act here" or "this is running", never "healthy". `--glow` is a soft green halo for the few things that should stand out: the primary button on hover, the active rail item, a running job.

Severity and status share one grammar: put `sev-critical`, `sev-high`, `sev-medium`, `sev-low`, `sev-informational`, `st-live` or `st-accent` on an element and it sets `--c`; a `.tag` then draws a tinted fill with bright text, a `.fcard` draws its left bar, a `.chip` its dot.

## Type

System UI for text, `--mono` for anything a hunter copies or compares: hostnames, URLs, parameters, codes, counts, the live output. Scale: 11, 12, 13.5, 15, 20 and 28px (`--fs-xs` to `--fs-2xl`). KPI numbers are 30px monospace.

## Shape and spacing

4px spacing base (`--s1` to `--s8`). Radii 4px for tags, 8px for controls, 12px for boxes and cards, pills fully round.

## Components

- `.btn`, `.btn-primary`, `.btn-secondary`, `.btn-ghost`, `.btn-danger`, `.btn-icon`, `.btn-sm`
- `.input` (text and select), `.input-bare`, `.switch` (checkbox toggle), `.field`
- `.dd` themed dropdown: `app.js` wraps every `select.input` in a trigger and a menu with the workspace switcher's look (menu, accent edge on the highlighted row, check on the chosen one). The native select stays hidden underneath, so read `.value` and listen for `change` as usual; if code sets `.value` itself, dispatch `change` after it so the trigger updates. Styles live next to the switcher in `../style.css`.
- `.pill` (`.on`, `.warn`, `.bad`) for the command bar, `.tag` (`.tag-plain`, `.tag-mono`) for data, `.dot` (`.live`, `.bad`) for states
- `.box` with `.box-head`, `.table-wrap` around `.table` (sticky header, row hover with an accent edge)
- `.dialog`, `.drawer` (slide-over with a severity edge), `.toast`, `.empty-state`

## Motion

Short and purposeful: 150ms colour transitions, a 240ms slide for the drawer, a pulsing connection dot and a blinking terminal cursor. All of it is switched off under `prefers-reduced-motion`.
