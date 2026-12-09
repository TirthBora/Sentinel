# Design system

Status: **proposed**. Industrial monochrome: dark, dense, quiet. Colour carries meaning only.
No decorative gradients, glows or animation. Version 1 is dark theme only.

## Colour tokens

Define as CSS variables, expose through the Tailwind theme, and use no raw hex values in components.

| Token | Value | Use |
|---|---|---|
| `--bg` | `#0A0A0A` | page |
| `--surface` | `#141414` | cards, tables, navigation |
| `--surface-raised` | `#1F1F1F` | dialogs, hover |
| `--border` | `#2E2E2E` | dividers |
| `--border-strong` | `#6B6B6B` | input outlines |
| `--text` | `#F5F5F5` | primary text |
| `--text-muted` | `#A3A3A3` | secondary text |
| `--accent` | `#FFFFFF` | primary button fill (with `--bg` text), focus ring |

Semantic colours, for severity, status and warnings only:

| Token | Value | Meaning |
|---|---|---|
| `--sev-critical` | `#FF6B6B` | critical, errors, destructive |
| `--sev-high` | `#FF9F43` | high |
| `--sev-medium` | `#F2CC60` | medium, warnings |
| `--sev-low` | `#6CB6FF` | low |
| `--sev-info` | `#A3A3A3` | info |
| `--ok` | `#57C78A` | healthy, verified fix |

Severity is always shown as a text label with the colour (badge outline and text), never colour alone.

## Typography

UI: Inter, then system sans. Code, identifiers, hashes, paths, times: JetBrains Mono, then system
mono. Fonts are self-hosted through `next/font`.

| Token | Size / line | Weight | Use |
|---|---|---|---|
| `title` | 20 / 28 | 600 | page title |
| `heading` | 16 / 24 | 600 | panel heading |
| `body` | 14 / 20 | 400 | default |
| `small` | 12 / 16 | 400 | metadata |
| `metric` | 28 / 32 | 600, tabular figures | counts |

## Spacing, shape and layout

4 px base: 4, 8, 12, 16, 24, 32, 48. Radius 4 px (controls), 6 px (panels). 1 px borders instead of
shadows, except dialogs. Navigation 240 px, collapsing to 64 px below 1280 px and to a drawer below
768 px. Content max width 1440 px, 24 px padding (16 px on mobile). 12-column grid.
Breakpoints: Tailwind defaults.

## Components

Use shadcn/ui (Radix) for dialog, dropdown, tabs, tooltip, toast, form controls and table.

| Component | Rules |
|---|---|
| Navigation | Icon plus label; current item has a left bar and `--surface-raised` |
| Table | 36 px rows, sticky header, left-aligned text, right-aligned numbers, one row action target, server pagination with total |
| Card | Heading, content, optional footer; no nested cards |
| Chart | Single-series bars and lines in greys; severity colours only for severity series; labelled axes, zero baseline for bars, table alternative; never plotted from sample data |
| Form | Label above, help below, error below in `--sev-critical` with text; submit disabled only while submitting |
| Dialog | For confirmation and short forms; focus trapped; Escape closes; destructive actions name the object |
| Notification | Toast for the outcome of the user's own action; errors persist until dismissed |
| Badge | Severity, status, verification, "Demo data" |
| Loading | Skeletons matching layout; spinner only inside a button |
| Empty | Statement, reason, next step |
| Error | Message, request id, retry |

## Accessibility

WCAG 2.2 AA. Visible 2 px focus ring; target size at least 24 px; landmarks and one `h1` per page;
dialogs and menus keyboard operable; status changes announced through a live region; respects
reduced motion.
