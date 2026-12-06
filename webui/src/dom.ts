/* Template helper and mount/delegation plumbing.
 *
 * The Studio panel was React; this port keeps its markup and stylesheet untouched and only
 * swaps the renderer, so components return HTML strings built with `html`.  Interpolation is
 * escaped unless the value was produced by `html`/`raw`, which keeps a rule path from becoming
 * markup without forcing every nesting site to remember a wrapper.
 */

export type Html = string;

/** Prefix attached to markup produced here.  `\u0000` cannot occur in data we render, so a
 *  string carrying it is always ours; `mount()` strips what is left of it at the very end. */
const BRAND = "\u0000h";

const ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

export function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ESCAPES[c] as string);
}

class Raw {
  constructor(readonly value: string) {}
  toString(): string {
    return this.value;
  }
}

/** Mark a string as already-safe markup. */
export function raw(value: string): Raw {
  return new Raw(value);
}

/** `html` tagged template: interpolations are escaped unless they are markup already. */
export function html(strings: TemplateStringsArray, ...values: unknown[]): Html {
  let out = strings[0] ?? "";
  for (let i = 0; i < values.length; i += 1) {
    out += render(values[i]);
    out += strings[i + 1] ?? "";
  }
  return BRAND + out;
}

function render(value: unknown): string {
  if (value === null || value === undefined || value === false || value === true) return "";
  if (value instanceof Raw) return strip(value.value);
  if (Array.isArray(value)) return value.map(render).join("");
  if (typeof value === "string" && value.startsWith(BRAND)) return strip(value);
  return escapeHtml(value);
}

/** Drop every brand marker (and the one char after it) from a finished fragment. */
export function strip(markup: string): string {
  return markup.split(BRAND).join("");
}

/** Replace a container's children. */
export function mount(target: Element, markup: Html): void {
  target.innerHTML = strip(markup);
}

/** Attribute selector for a data-action, e.g. `actionTarget(event)` -> element or null. */
export function actionTarget(event: Event): HTMLElement | null {
  const target = event.target;
  if (!(target instanceof Element)) return null;
  return target.closest<HTMLElement>("[data-action]");
}
