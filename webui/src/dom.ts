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

/*
 * Rendering is still "a renderer returns a markup string, the shell mounts it", but rebuilding
 * every node on every event made the whole panel pay a fresh parse, a fresh style recalc and a
 * forced layout for each keystroke.  mount() now keeps the nodes whose structure has not changed
 * and only patches attributes, live form values and text.  When the structure differs at all it
 * falls back to the original innerHTML replacement, so no renderer or event handler changes.
 */

let parseTemplate: HTMLTemplateElement | undefined;

const isModalRoot = (node: Element): boolean =>
  node.classList.contains("mantine-Modal-root");

/** Tag/text skeleton of a node; empty for nodes that are not rendered. */
function shapeOf(node: Node, skip?: (element: Element) => boolean): string {
  if (node.nodeType === 3) return "t";
  if (node.nodeType !== 1) return "";
  const element = node as Element;
  if (skip?.(element)) return "";
  let shape = `<${element.localName}>`;
  for (const child of element.childNodes) shape += shapeOf(child, skip);
  return `${shape}</>`;
}

function childrenShape(parent: Node, skip?: (element: Element) => boolean): string {
  let shape = "";
  for (const child of parent.childNodes) shape += shapeOf(child, skip);
  return shape;
}

/** Patch `current` towards `fresh`; both must have the same shape. */
function morphNode(current: Node, fresh: Node): void {
  if (current.nodeType === 3) {
    if (current.nodeValue !== fresh.nodeValue) current.nodeValue = fresh.nodeValue;
    return;
  }
  if (current.nodeType !== 1) return;
  const element = current as Element;
  const next = fresh as Element;

  // Runtime markers are owned by the shell (glass fill, the rules listeners); a fresh string
  // never carries them, so they are kept rather than removed and re-added.
  for (let i = element.attributes.length - 1; i >= 0; i -= 1) {
    const name = element.attributes[i]!.name;
    if (name === "data-glass" || name === "data-rules-bound") continue;
    if (!next.hasAttribute(name)) element.removeAttribute(name);
  }
  for (let i = 0; i < next.attributes.length; i += 1) {
    const attribute = next.attributes[i]!;
    if (element.getAttribute(attribute.name) !== attribute.value)
      element.setAttribute(attribute.name, attribute.value);
  }

  // Attributes set the initial state of a control; a reused node keeps the live state the
  // browser holds in the property, so the property is synced too.
  if (element instanceof HTMLInputElement) {
    if (element.type === "checkbox" || element.type === "radio") {
      const checked = (next as HTMLInputElement).checked;
      if (element.checked !== checked) element.checked = checked;
    } else if (
      element.type !== "file" &&
      element.type !== "submit" &&
      element.type !== "button" &&
      element.type !== "image"
    ) {
      const value = (next as HTMLInputElement).value;
      if (element.value !== value) element.value = value;
    }
  } else if (element instanceof HTMLTextAreaElement) {
    const value = (next as HTMLTextAreaElement).value;
    if (element.value !== value) element.value = value;
  } else if (element instanceof HTMLSelectElement) {
    const selected = (next as HTMLSelectElement).selectedIndex;
    if (element.selectedIndex !== selected) element.selectedIndex = selected;
  }

  // Modal subtrees were detached from the fresh tree by mount() before it got here, so the two
  // child lists line up one for one without any per-element filtering.
  const children = element.childNodes;
  const nextChildren = next.childNodes;
  for (let i = 0; i < nextChildren.length; i += 1)
    morphNode(children[i]!, nextChildren[i]!);
}

/** Replace or patch a container's children. Returns true when the existing nodes were reused. */
export function mount(target: Element, markup: Html): boolean {
  const text = strip(markup);
  const template = (parseTemplate ??= document.createElement("template"));
  template.innerHTML = text;
  const fresh = template.content;

  const oldModals: Element[] = [];
  for (const child of target.childNodes)
    if (child.nodeType === 1 && isModalRoot(child as Element))
      oldModals.push(child as Element);

  // Modals are portaled to the end of the shell after a mount, so they are compared separately
  // and left out of the structural comparison of the page itself.
  if (
    childrenShape(target, isModalRoot) !== childrenShape(fresh, isModalRoot)
  ) {
    target.innerHTML = text;
    return false;
  }

  // Detach the new modal subtrees from the fresh page first: from here on both regular trees
  // contain elements and text only, which is what makes the recursive patch allocation-free.
  const newModals = Array.from(
    fresh.querySelectorAll<HTMLElement>(".mantine-Modal-root"),
  );
  for (const modal of newModals) modal.remove();

  const oldRegular = Array.from(target.childNodes).filter(
    (node) => !(node.nodeType === 1 && isModalRoot(node as Element)),
  );
  const newRegular = Array.from(fresh.childNodes);
  for (let i = 0; i < newRegular.length; i += 1)
    morphNode(oldRegular[i]!, newRegular[i]!);

  const count = Math.max(oldModals.length, newModals.length);
  for (let i = 0; i < count; i += 1) {
    const oldModal = oldModals[i];
    const newModal = newModals[i];
    if (oldModal && newModal) {
      if (shapeOf(oldModal) === shapeOf(newModal)) morphNode(oldModal, newModal);
      else oldModal.replaceWith(newModal);
    } else if (newModal) {
      target.appendChild(newModal);
    } else if (oldModal) {
      oldModal.remove();
    }
  }
  return true;
}

/** Attribute selector for a data-action, e.g. `actionTarget(event)` -> element or null. */
export function actionTarget(event: Event): HTMLElement | null {
  const target = event.target;
  if (!(target instanceof Element)) return null;
  return target.closest<HTMLElement>("[data-action]");
}
