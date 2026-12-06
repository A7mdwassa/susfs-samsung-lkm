/* Icons: the lucide glyph table and the app icon with its letter fallback. */

import { AlertCircle, Archive, Check, ChevronRight, CircleCheck, CircleHelp, Cpu, Database, Download, Folder, GitFork, House, Languages, ListPlus, LoaderCircle, MemoryStick, Palette, Plus, Puzzle, RotateCcw, Route, Search, Settings, Shield, Smartphone, Tag, Unplug, Upload, X } from "lucide";
import { html, raw, escapeHtml } from "../dom";
import styles from "./ui.module.css";

/* Icon: the same glyph set the upstream panel uses, rendered from the lucide vanilla package.
 *
 * Upstream imports `lucide-react` components; the glyphs, the 24px box, stroke 2.2 and the two
 * hand-written filled variants below are copied from its `Icon.tsx` so the panel renders the same
 * pixels.  Only the rendering call changed (`<Glyph/>` -> serialized `<svg>`).
 *
 * Named imports (not the `icons` table) keep the bundle to the 29 families this panel draws:
 * importing `icons` pulls all 2400+ glyphs into the chunk.
 */

const GLYPHS = {
  active: CircleCheck,
  loading: LoaderCircle,
  missing: Search,
  search: Search,
  unknownProtocol: CircleHelp,
  failed: Unplug,
  status: GitFork,
  model: Smartphone,
  system: Settings,
  kernel: Cpu,
  tag: Tag,
  home: House,
  rules: Puzzle,
  extensions: Shield,
  settings: Settings,
  notice: AlertCircle,
  palette: Palette,
  language: Languages,
  archive: Archive,
  chevron: ChevronRight,
  save: Upload,
  export: Download,
  restore: RotateCcw,
  add: Plus,
  batch: ListPlus,
  paths: Folder,
  maps: MemoryStick,
  kstats: Database,
  redirects: Route,
  check: Check,
  close: X,
};

export type IconName = keyof typeof GLYPHS;

/* `active` filled: a solid disc with the tick knocked out of it.
 *
 * The knock-out is drawn as a stroke in the card colour rather than as an even-odd hole.  A hole
 * has to be an exact outline of the tick (two offset segments, round caps and a round join) -- the
 * hand-written version of that polygon rendered as a rotated blob inside the disc.  Stroking the
 * two segments in `--secondary-container` gives the same pixels on the accent card, where the disc
 * sits on that surface, and stays correct in both schemes because both colours are role tokens. */
const ACTIVE_FILLED =
  '<circle cx="12" cy="12" r="10" fill="currentColor"/>' +
  '<path d="m9 12 2 2 4-4" fill="none" stroke="var(--secondary-container, #fff)" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>';

/** `home` filled: the solid house upstream draws by hand. */
const HOME_FILLED =
  '<path d="M3 10.2a2 2 0 0 1 .7-1.5l7-6a2 2 0 0 1 2.6 0l7 6a2 2 0 0 1 .7 1.5V20a1.5 1.5 0 0 1-1.5 1.5H15v-6a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v6H4.5A1.5 1.5 0 0 1 3 20Z"/>';

type Node = [string, Record<string, string>];

function serialize(nodes: readonly Node[]): string {
  let out = "";
  for (const [tag, attrs] of nodes) {
    let attr = "";
    for (const [key, value] of Object.entries(attrs)) attr += ` ${key}="${value}"`;
    out += `<${tag}${attr}/>`;
  }
  return out;
}

export function renderIcon({ name, filled = false }: { name: IconName; filled?: boolean }): string {
  if (name === "active" && filled)
    return html`<svg aria-hidden="true" width="24" height="24" viewBox="0 0 24 24" fill="none">${raw(
      ACTIVE_FILLED,
    )}</svg>`;
  if (name === "home" && filled)
    return html`<svg aria-hidden="true" width="24" height="24" viewBox="0 0 24 24" fill="currentColor">${raw(
      HOME_FILLED,
    )}</svg>`;

  const body = raw(serialize(GLYPHS[name] as unknown as readonly Node[]));
  return html`<svg
    aria-hidden="true"
    width="24"
    height="24"
    viewBox="0 0 24 24"
    fill="${filled ? "currentColor" : "none"}"
    stroke="currentColor"
    stroke-width="2.2"
    stroke-linecap="round"
    stroke-linejoin="round"
  >${body}</svg>`;
}

/* App icon: the host's bitmap when there is one, the app's first letter otherwise.
 * Ported from `atoms/AppIcon.tsx` — same slot, same data attributes, same fallback letter.
 *
 * Upstream latched the image error in `useState`; the port takes it as the `failed` prop instead
 * and leaves the latch to the shell, which listens for `error` on `[data-icon-uri]` and re-renders.
 */

export function renderAppIcon({
  name,
  label,
  icon,
  failed = false,
}: {
  name: string;
  label?: string;
  icon?: string;
  failed?: boolean;
}): string {
  const text = Array.from(label?.trim() || name)[0]?.toLocaleUpperCase() ?? "?";
  const host = Boolean(icon) && !failed;
  return html`<span
    class="${styles.icon}"
    data-icon-source="${host ? "host" : "fallback"}"
    ${raw(icon ? ` data-icon-uri="${escapeHtml(icon)}"` : "")}
    ${raw(` data-icon-letter="${escapeHtml(text)}"`)}
    aria-hidden="true"
  >${host
      ? html`<img
          src="${icon}"
          alt=""
          loading="lazy"
          decoding="async"
          draggable="false"
        />`
      : html`<span>${text}</span>`}</span>`;
}
