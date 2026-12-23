/* Panel bootstrap: theme, locale, route, status polling and event delegation.
 *
 * The upstream panel split this across MantineProvider, Shell and a `useStatus` hook.  With no
 * React the same responsibilities live here: one state object, one render pass, delegated clicks.
 */

/* Mantine ships hashed selectors (.m_77c9d27d) and the ported markup emits the literal class
 * names instead, so theme/mantine-subset.css is what actually styles it and the package sheet
 * was 234 KB of dead weight.
 */
import "./theme/tokens.css";
import "./theme/mantine-subset.css";
import "./theme/glass.css";
import "./theme/dialog-controls.css";

import { resolveRoute, type Route } from "./routes";
import { renderIcon } from "./ui/icons";
import uiStyles from "./ui/ui.module.css";
import { actionTarget, html, mount, raw } from "./dom";
import { translator, type Locale, type Translate } from "./i18n/messages";
import {
  bindCapabilityPage,
  renderCapabilityPage,
  type CapabilityPageState,
} from "./features/rules/page";
import { RuleArchiveStore } from "./core/rules";
import { createDemoArchive } from "./transport/host";
import { object, type JsonObject } from "./core/archive";
import { ArchivePanelShell } from "./features/archive";
import type { ArchivePanelShellDeps } from "./features/archive";
import { ControlArchiveShell } from "./features/control";
import type { ControlShellDeps } from "./features/control";
import {
  handleRulesAction,
  handleRulesInput,
  handleRulesSubmit,
  type RulesShellContext,
} from "./features/rules/actions";
import { renderHome } from "./features/home";
import { renderSettings } from "./features/settings";
import {
  type ColorProfile,
  defaultAppearance,
  defaultColorProfile,
  readColorProfile,
  saveColorProfile,
  type Seed,
  type ColorProfile as Profile,
} from "./theme/theme";
import { applyTheme } from "./theme/theme";
import {
  diagnosticSource,
  hostChannel,
  readHostStatus,
  type DiagnosticSource,
  type HostChannel,
} from "./transport/host";
import { MockTransport, type Scenario, type Status } from "./transport/host";

interface State {
  route: Route | undefined;
  profile: ColorProfile;
  appearance: "auto" | "light" | "dark";
  locale: Locale;
  scenario: Scenario;
  status: Status;
  stale: boolean;
  dialogOpen: boolean;
  choice: string | null;
}

const state: State = {
  route: resolveRoute(location.hash) ?? "/",
  profile: readColorProfile(),
  appearance: defaultAppearance,
  locale: "zh",
  scenario: "lkm23",
  status: { kind: "loading" },
  stale: false,
  dialogOpen: false,
  choice: null,
};

const source: DiagnosticSource = diagnosticSource(window);
const channel: HostChannel = hostChannel(source);
const demo = source.kind === "demo";
const mock = new MockTransport();
const positions = new Map<string, number>();

/* The rule pages keep their own draft/dialog state. The store runs against the host's archive
 * bridge when there is one: on a device that is `bin/susfs-ctl`, and without it `canEdit` reports
 * honestly that there is nothing to write to instead of offering a button that cannot work. */
const rulesState: CapabilityPageState = {
  archive: {},
  overview: { outcome: "workflowUnknown", instance: 0 },
  panel: {
    opened: false,
    confirming: false,
    restoring: false,
    importing: false,
    saving: false,
    needsVerification: false,
    loadingSaved: false,
    backupListError: false,
    backupId: "",
    file: null,
  },
  basic: {
    query: "",
    selectedApps: [],
    sourceTab: "manual",
    releaseInput: "",
    versionInput: "",
    cmdlineInput: "",
    appsError: false,
  },
  lkm: { value: "", invalid: false },
};
/* Upstream keeps two archives: the device's, and an in-memory sample that the workflow demo
 * scenario edits so the write path can be shown without a phone.  Both are created once and
 * subscribed once; archiveStore names the active one and is reassigned only by selectArchive(). */
const onRules = () => state.route?.startsWith("/rules/") ?? false;
const deviceStore = new RuleArchiveStore(
  source.kind === "host" ? source.archive : undefined,
  onRules,
);
const sampleArchive = demo ? createDemoArchive() : undefined;
const sampleStore = new RuleArchiveStore(sampleArchive, onRules);
let archiveStore = deviceStore;

/** The demo scenario swaps the archive under the same store interface, exactly as upstream does. */
function selectArchive(): void {
  const next = demo && state.scenario === "workflow" ? sampleStore : deviceStore;
  if (next === archiveStore) return;
  archiveStore = next;
  archiveStore.enter();
}
// Dev-only handle for the flow probes in `_flows.mjs`; `import.meta.env.DEV` is false in the build,
// so this branch is eliminated from the shipped bundle.
if (import.meta.env.DEV) Object.assign(window, { __store: archiveStore, __state: () => state, __source: source });
let request = 0;

const t = () => translator(state.locale);

function systemDark(): boolean {
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function currentAppearance(): "light" | "dark" {
  return state.appearance === "auto" ? (systemDark() ? "dark" : "light") : state.appearance;
}

async function loadStatus(): Promise<void> {
  request += 1;
  const mine = request;
  state.stale = true;
  render();
  try {
    const status =
      source.kind === "host"
        ? await readHostStatus(source.bridge)
        : source.kind === "unavailable"
          ? ({ kind: "failed" } as Status)
          : state.scenario === "loading"
            ? ({ kind: "loading" } as Status)
            : await mock.status(state.scenario);
    if (mine !== request) return;
    state.status = status;
  } catch {
    if (mine !== request) return;
    state.status = { kind: "failed" };
  }
  state.stale = false;
  render();
  // Upstream loads the package list on mount; here the route is known instead of a mount effect.
  if (state.route === "/rules/basic" && !archiveStore.state.appsRequested) {
    if (liveProvider()?.capabilities.priorityUidFilter === "available")
      void archiveStore.loadApps().then(render);
  }
}

const LINKS = [
  ["/", "home"],
  ["/rules/overview", "rules"],
  ["/settings", "settings"],
] as const;

export function renderShell({
  route,
  t,
  body,
}: {
  route: Route | undefined;
  t: Translate;
  body: string;
}): string {
  const flexible = route === "/" || route === "/settings";
  return html`<div
    class="${uiStyles.shell}"
    data-home="${String(route === "/")}"
    data-flexible="${String(flexible)}"
    data-rules="${String(route?.startsWith("/rules/"))}"
    data-testid="shell"
  >
    <button type="button" class="${uiStyles.skip}" data-action="focus-main">${t("skip")}</button>
    <nav class="${uiStyles.nav}" aria-label="${t("navigation")}">
      ${LINKS.map(([path, key]) => {
        const active = key === "rules" ? route?.startsWith("/rules/") : route === path;
        return html`<a href="#${path}" ${raw(active ? 'aria-current="page"' : "")}>
          <span class="${uiStyles.pill}">${renderIcon({ name: key, filled: Boolean(active) })}</span>
          <span>${t(key)}</span>
        </a>`;
      })}
    </nav>
    <main tabindex="-1" class="${uiStyles.main}" id="main">
      <div class="${uiStyles.shellContent}">${raw(body)}</div>
    </main>
  </div>`;
}

function pageBody(tr: ReturnType<typeof translator>): string {
  const route = state.route;
  if (route === "/")
    return renderHome({
      status: state.status,
      demo,
      channel,
      stale: state.stale,
      dialogOpen: state.dialogOpen,
      t: tr,
    });
  if (route === "/settings")
    return renderSettings({
      profile: state.profile,
      effectiveSpec: state.profile.specVersion,
      appearance: state.appearance,
      effective: currentAppearance(),
      locale: state.locale,
      demo,
      scenario: state.scenario,
      choice: state.choice,
      t: tr,
    });
  if (route === undefined || !route.startsWith("/rules/")) return "";
  return renderCapabilityPage({
    route,
    status: state.status,
    demo,
    workflow: state.scenario === "workflow",
    stale: state.stale,
    channel,
    report: rulesState.overview.report,
    archive: archiveStore.state,
    bridge: archiveBridge(),
    connected: channel === "ksu" || channel === "injected",
    refreshGeneration: request,
    state: rulesState,
    t: tr,
  });
}

interface FocusMemory {
  action: string;
  field: string;
  start: number | null;
  end: number | null;
}

/* Every keystroke re-renders, and `mount()` replaces the subtree, so the element the user is typing
 * into would lose the caret on the first character.  The delegation contract already carries a
 * stable identity -- `data-action` plus `data-field` -- so remembering those two is enough. */
function rememberFocus(): FocusMemory | undefined {
  const el = document.activeElement as HTMLElement | null;
  if (!el || el === document.body || !el.dataset.action) return undefined;
  const selectable = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement;
  return {
    action: el.dataset.action,
    field: el.dataset.field ?? "",
    start: selectable ? el.selectionStart : null,
    end: selectable ? el.selectionEnd : null,
  };
}

function restoreFocus(memory: FocusMemory | undefined): void {
  if (!memory) return;
  const field = memory.field
    ? `[data-field="${CSS.escape(memory.field)}"]`
    : "";
  const next = document.querySelector<HTMLElement>(
    `[data-action="${CSS.escape(memory.action)}"]${field}`,
  );
  if (!next) return;
  // A reused node keeps its focus (and the caret that goes with it); only a node that lost focus
  // has to be focused again.  Calling focus() on the element that already holds it forced a
  // style/layout flush on every keystroke for no gain.
  if (document.activeElement !== next) next.focus({ preventScroll: true });
  if (
    memory.start !== null &&
    (next instanceof HTMLInputElement || next instanceof HTMLTextAreaElement)
  ) {
    // `number` inputs reject a selection range; the focus is what matters there.
    try {
      const end = memory.end ?? memory.start;
      if (next.selectionStart !== memory.start || next.selectionEnd !== end)
        next.setSelectionRange(memory.start, end);
    } catch {
      /* not a text field */
    }
  }
}

function render(): void {
  const app = document.getElementById("app");
  if (!app) return;
  const focus = rememberFocus();
  const tr = t();
  const { effectiveSpec } = applyTheme(document.documentElement, state.profile, currentAppearance() === "dark");
  state.profile = { ...state.profile, specVersion: effectiveSpec };
  const main = document.querySelector<HTMLElement>("main");
  const remembered = positions.get(state.route ?? "/") ?? 0;
  const reused = mount(app, renderShell({ route: state.route, t: tr, body: pageBody(tr) }));
  // The dialog is rendered where the page renders it, so the page's own rules reach into it: the
  // archive section styles its `h2` children, and one of those rules indented the dialog title by
  // 16px. Mantine portals a modal to `body` for exactly this reason; `#app` is the same escape here
  // and keeps every `#app [role="dialog"]` rule matching.
  for (const modal of app.querySelectorAll<HTMLElement>("main .mantine-Modal-root")) app.append(modal);
  restoreFocus(focus);
  if (!focus) {
    // Mantine focuses the field marked `data-autofocus` when a dialog opens; without it the first
    // keystroke of an entry form goes to the body.
    const autofocus = app.querySelector<HTMLElement>("[data-autofocus]");
    if (autofocus && document.activeElement === document.body)
      autofocus.focus({ preventScroll: true });
  }
  // Package icons come from the host as `ksu://icon/<package>`. When a package has no icon (or the
  // host is not a device) the request fails; an empty slot reads as a broken image, so fall back to
  // the monogram the atom renders when it knows the icon is missing.
  for (const img of app.querySelectorAll<HTMLImageElement>("[data-icon-uri] img")) {
    const fallback = () => {
      const slot = img.parentElement;
      if (!slot) return;
      slot.dataset.iconSource = "fallback";
      const letter = document.createElement("span");
      letter.textContent = slot.dataset.iconLetter ?? "?";
      img.replaceWith(letter);
      delete slot.dataset.iconUri;
    };
    if (img.complete && img.naturalWidth === 0) fallback();
    else img.addEventListener("error", fallback, { once: true });
  }
  // Rows, pills and cards are the surfaces glass.css frosts. Marking them here (instead of naming
  // hashed module classes from a stylesheet that lives beside them) keeps the rule to one selector
  // and leaves variant-coloured Mantine buttons -- whose fill encodes their meaning -- untouched.
  for (const el of app.querySelectorAll<HTMLElement>("main button, main .mantine-Button-root")) {
    if (el.classList.contains("mantine-Button-root")) continue;
    // A dialog already is a sheet; frosting a chip inside it paints a second, lighter disc on top
    // of the first, which reads as a stray white circle.
    if (el.closest('[role="dialog"]')) continue;
    // An option's own fill already says whether it is the chosen one; frosting every row of the
    // dropdown drew a pale rounded box per option, which reads as a frame nobody asked for.
    if (el.closest('[role="menu"]')) continue;
    el.dataset.glass = "";
  }
  // An open choice menu is anchored inside its row, so the room it may use is only the room on its
  // own side of that row. Measure it here: the stylesheet cannot see where the trigger sits, and a
  // fixed cap made a long list look clipped instead of scrollable.
  for (const menu of app.querySelectorAll<HTMLElement>('[role="menu"]')) {
    const anchor = menu.parentElement;
    if (!anchor) continue;
    const box = anchor.getBoundingClientRect();
    // The bars float over the content, so they are the real edges of the room a dropdown may use:
    // measuring against the viewport alone let a long menu run behind the bottom bar.
    const bar = anchor.closest("#app > div")?.querySelector(":scope > nav");
    const header = app.querySelector("header");
    const floor = bar ? bar.getBoundingClientRect().top : window.innerHeight;
    const ceiling = header ? header.getBoundingClientRect().bottom : 0;
    const below = floor - box.bottom - 8;
    const above = box.top - ceiling - 8;
    const up = menu.scrollHeight > below && above > below;
    menu.dataset.side = up ? "up" : "down";
    // Snap the room to whole rows. A dropdown that stops mid-row looks broken rather than
    // scrollable, and the row height is the only thing that decides where a clean edge can fall.
    const room = Math.max(120, up ? above : below);
    const style = getComputedStyle(menu);
    const row = menu.firstElementChild?.getBoundingClientRect().height ?? 0;
    const gap = parseFloat(style.rowGap) || 0;
    const pad = (parseFloat(style.paddingTop) || 0) + (parseFloat(style.paddingBottom) || 0);
    const rows = row ? Math.floor((room - pad + gap) / (row + gap)) : 0;
    const snapped = rows ? rows * (row + gap) - gap + pad : room;
    menu.style.setProperty("--menu-room", `${snapped}px`);
    // A list cut on a whole row reads as the whole list. Mark it while rows remain so the edge
    // can fade instead: that is the only cue left once nothing is half-visible.
    if (menu.scrollHeight > menu.clientHeight + 1) menu.dataset.more = "";
    else delete menu.dataset.more;
  }
  const next = document.querySelector<HTMLElement>("main");
  if (next) {
    // The flexible layouts scroll `main`; the rules pages hand the scrolling to a column nested two
    // levels deeper, because their chrome is pinned to it. Restoring every surface that actually
    // overflows keeps the position across routes without naming a hashed class.  A reused tree
    // still carries its own scroll offsets, so the read that used to force a layout on every
    // keystroke ("is this div taller than its box?") is only needed after a real replacement.
    // A fresh tree is already at scrollTop 0.  When there is a remembered offset, hand it to the
    // page's own scroll surface directly: main on the flexible layouts, the rules content column
    // on the rule pages.  This replaces a walk that read scrollHeight/clientHeight on every div
    // in the page purely to find out which one overflowed - a forced layout on every render.
    if (!reused && remembered !== 0) {
      const scroller = state.route?.startsWith("/rules/")
        ? next.querySelector<HTMLElement>('[data-testid="rules-content"]')
        : next;
      if (scroller) scroller.scrollTop = remembered;
    }
    if (main) positions.set(state.route ?? "/", main.scrollTop);
    syncFlexible(next);
    syncSectionBar(next);
    /* The rules layout scrolls a nested column rather than `main`, so its app bar only follows the
     * content when the sync is attached to the nodes this render just created: the collapse, the
     * active tab scrolling into the pill row, and the swipe between tabs all live in there. */
    bindCapabilityPage(next);
  }
  bindScroll();
  wireAvatars();
}

let scrollFrame = 0;
let scrollBound = false;

/* The shell has two scroll surfaces: `main` on the flexible layouts (home, settings) and the column
 * inside it on the rules pages, which owns its own scrolling because its chrome is pinned. A single
 * capture-phase listener on the shell covers both and survives re-renders, so the bars follow the
 * scroll instead of the layout that happens to be mounted. */
function bindScroll(): void {
  if (scrollBound) return;
  // `#app` itself is the mount point and survives every re-render; binding to the shell div would
  // lose the listener the first time a status refresh replaced the whole subtree.
  const root = document.getElementById("app");
  if (!root) return;
  scrollBound = true;
  root.addEventListener("scroll", onScroll, { passive: true, capture: true });
}

function onScroll(event: Event): void {
  const scroller = event.target as HTMLElement;
  // Only the page column counts: the tab row scrolls sideways inside it, and dialogs are portaled
  // outside `main` altogether.
  if (scroller.tagName === "NAV" || !scroller.closest("#app main")) return;
  lastScroller = scroller;
  positions.set(state.route ?? "/", scroller.scrollTop);
  if (scrollFrame) return;
  scrollFrame = window.requestAnimationFrame(() => {
    scrollFrame = 0;
    syncFlexible(lastScroller);
    syncSectionBar(lastScroller);
  });
}

/* Whatever scrolled most recently is the one the bars care about; the two layouts never scroll at
 * the same time. */
let lastScroller: HTMLElement = document.body;

// The rules pages pin their section bar once the page has scrolled.  A shadow is only correct in
// the pinned state, so it follows the scroll rather than sitting on the bar permanently.
function syncSectionBar(main: HTMLElement): void {
  const stuck = main.scrollTop > 4;
  const toggle = (element: Element | null | undefined, name: string): void => {
    if (!element) return;
    if (stuck) {
      if (!element.hasAttribute(name)) element.setAttribute(name, "");
    } else if (element.hasAttribute(name)) element.removeAttribute(name);
  };
  const bar = document.querySelector<HTMLElement>("#app main nav");
  toggle(bar, "data-stuck");
  // The page header is sticky too; the hairline under it only makes sense once content is sliding
  // beneath it, otherwise it reads as a border the upstream layout does not have.
  const header = document.querySelector("#app header");
  if (header) {
    toggle(header, "data-scrolled");
    // The bottom bar stops being the page surface the moment content scrolls under it, so it
    // follows the same signal as the app bar instead of guessing from the scroll range.
    const bottomBar = header.parentElement?.querySelector(":scope > nav");
    toggle(bottomBar, "data-scrolled");
  }
}

const flexibleBar = { height: "", top: "", size: "", line: "" };

function syncFlexible(main: HTMLElement): void {
  const flexible = state.route === "/" || state.route === "/settings";
  if (!flexible) return;
  const progress = Math.min(1, Math.max(0, main.scrollTop / 56));
  const root = document.documentElement;
  const next = {
    height: `${120 - 56 * progress}px`,
    top: `${48 - 32 * progress}px`,
    size: `${36 - 14 * progress}px`,
    line: `${44 - 16 * progress}px`,
  };
  // Writing a custom property to the root invalidates the cascade even when the value is the one
  // already there; the collapsed bar is the common case of a render where nothing moved.
  if (flexibleBar.height !== next.height) {
    root.style.setProperty("--top-app-bar-height", next.height);
    flexibleBar.height = next.height;
  }
  if (flexibleBar.top !== next.top) {
    root.style.setProperty("--top-app-bar-title-top", next.top);
    flexibleBar.top = next.top;
  }
  if (flexibleBar.size !== next.size) {
    root.style.setProperty("--top-app-bar-title-size", next.size);
    flexibleBar.size = next.size;
  }
  if (flexibleBar.line !== next.line) {
    root.style.setProperty("--top-app-bar-title-line", next.line);
    flexibleBar.line = next.line;
  }
}

function wireAvatars(): void {
  for (const img of document.querySelectorAll<HTMLImageElement>("img[data-avatar]")) {
    img.addEventListener("error", () => img.remove(), { once: true });
  }
}

function persist(): void {
  saveColorProfile(state.profile);
}

/* The six menu rows differ only in which field they write, so the action that opened the menu also
 * names the field: an option button carries nothing but its value. */
function applyChoice(action: string | null, value: string): void {
  switch (action) {
    case "pick-theme":
      state.appearance = value as State["appearance"];
      return;
    case "pick-spec":
      state.profile = { ...state.profile, specVersion: value as Profile["specVersion"] };
      persist();
      return;
    case "pick-scheme":
      state.profile = { ...state.profile, scheme: value as Profile["scheme"] };
      persist();
      return;
    case "pick-contrast":
      state.profile = { ...state.profile, contrast: value as Profile["contrast"] };
      persist();
      return;
    case "pick-locale":
      state.locale = value === "en" ? "en" : "zh";
      return;
    case "pick-scenario":
      if (value === state.scenario) return;
      state.scenario = value as Scenario;
      // The scenario decides which fixture the status reader answers with and which archive the
      // rule pages edit, so both have to be re-read; keeping the old answers would leave the
      // previous fixture on screen.
      selectArchive();
      void loadStatus();
      return;
  }
}

/** The bridge the shells write through: the host's, or the in-memory sample in the workflow demo. */
function archiveBridge() {
  if (demo && state.scenario === "workflow") return sampleArchive;
  return source.kind === "host" ? source.archive : undefined;
}

/* The shells own state the renderers gave up (`lkmBefore`, request tokens, `committing`), so one
 * instance has to outlive the event that created it; only the volatile deps are refreshed. */
let panelShellCache: ArchivePanelShell | undefined;
let panelShellDeps: ArchivePanelShellDeps | undefined;

function panelShell(): ArchivePanelShell {
  const live = { bridge: archiveBridge(), t: translator(state.locale) };
  if (!panelShellCache || !panelShellDeps) {
    panelShellDeps = {
      panel: rulesState.panel,
      archive: () => archiveStore.state,
      render,
      ...live,
    };
    panelShellCache = new ArchivePanelShell(panelShellDeps);
  } else {
    Object.assign(panelShellDeps, live);
  }
  return panelShellCache;
}

/** The same rule the page uses to decide whether the provider is trustworthy this render. */
function liveProvider() {
  return state.stale || state.status.kind !== "active" ? undefined : state.status.provider;
}

let controlShellCache: ControlArchiveShell | undefined;
let controlShellDeps: ControlShellDeps | undefined;

function controlShell(): ControlArchiveShell {
  const provider = liveProvider();
  const live = {
    provider,
    lkmActive:
      (!demo || state.scenario === "workflow") &&
      provider !== undefined &&
      provider.implementation === "lkm",
    t: translator(state.locale),
  };
  if (!controlShellCache || !controlShellDeps) {
    controlShellDeps = {
      basic: rulesState.basic,
      lkm: rulesState.lkm,
      archive: () => archiveStore.state,
      render,
      ...live,
    };
    controlShellCache = new ControlArchiveShell(controlShellDeps);
  } else {
    Object.assign(controlShellDeps, live);
  }
  return controlShellCache;
}

function rulesContext(): RulesShellContext {
  return {
    ui: rulesState.archive,
    overview: rulesState.overview,
    refreshGeneration: () => request,
    refreshStatus: () => { void loadStatus(); },
    archive: () => archiveStore.state,
    render,
    navigate: (hash) => {
      if (location.hash !== hash) location.hash = hash;
    },
    t: t(),
    staticKstatFields: () => liveProvider()?.staticKstatFields,
  };
}

function onClick(event: Event): void {
  const el = actionTarget(event);
  if (!el) return;
  const action = el.dataset.action ?? "";
  // Three modules claim disjoint names and are tried narrowest first: the archive panel owns the
  // file dialog (it shadows `archive-review`/`close-dialog` while open), the control archives own the
  // settings dialogs, and the rule page keeps the rest of the rules surface.
  if (panelShell().handle(action, el)) return;
  if (controlShell().handle(action, el)) return;
  if (handleRulesAction(action, el, rulesContext())) return;
  switch (action) {
    case "refresh":
    case "rules-refresh":
      void loadStatus();
      if (source.kind === "host") void archiveStore.state.refresh();
      render();
      return;
    case "open-diagnostic":
      state.dialogOpen = true;
      render();
      return;
    case "close-dialog":
      state.dialogOpen = false;
      render();
      return;
    case "focus-main":
      document.querySelector<HTMLElement>("main")?.focus();
      return;
    case "pick-theme":
    case "pick-spec":
    case "pick-scheme":
    case "pick-contrast":
    case "pick-locale":
    case "pick-scenario":
      // The row is a menu button: the first tap opens the options, the second closes them.
      state.choice = state.choice === action ? null : action;
      render();
      return;
    case "pick-choice":
      applyChoice(state.choice, el.dataset.value ?? "");
      state.choice = null;
      render();
      return;
    case "close-menu":
      state.choice = null;
      render();
      return;
    case "pick-seed": {
      const seed = el.dataset.seed as Seed | undefined;
      if (seed) {
        state.profile = { ...state.profile, seed } as Profile;
        persist();
        render();
      }
      return;
    }
    case "reset-theme":
      state.appearance = "auto";
      state.profile = { ...defaultColorProfile };
      persist();
      render();
      return;
    case "control-apply": {
      // The only control action whose effect is a `SettingsEdit` on the archive, so it stays here
      // beside the store instead of inside the dialog module.
      const archive = archiveStore.state;
      const dialog = rulesState.basic.dialog;
      const current =
        archive.current?.formatStatus === "valid" ? archive.current : undefined;
      const doc = current?.schema === "2" ? current.value : undefined;
      const settings = doc && object(doc.settings) ? (doc.settings as JsonObject) : {};
      const uname = doc && object(doc.uname) ? (doc.uname as JsonObject) : undefined;
      const names = Array.isArray(settings.priorityUidFilter)
        ? (settings.priorityUidFilter as string[])
        : undefined;
      const applied =
        dialog === "stopUid"
          ? archive.edit({ section: "settings", key: "priorityUidFilter", before: names })
          : dialog === "apps"
            ? archive.edit({
                section: "settings",
                key: "priorityUidFilter",
                before: names,
                after: [...rulesState.basic.selectedApps].sort(),
              })
            : dialog === "uname"
              ? archive.edit({
                  section: "root",
                  key: "uname",
                  before: uname,
                  after: {
                    ...uname,
                    release: rulesState.basic.releaseInput,
                    version: rulesState.basic.versionInput,
                  },
                })
              : dialog === "cmdline"
                ? archive.edit({
                    section: "root",
                    key: "cmdline",
                    before: doc?.cmdline,
                    after: rulesState.basic.cmdlineInput,
                  })
                : false;
      // Upstream closes only on a change and otherwise flags the draft as failed.
      if (applied) controlShell().handle("control-close", el);
      else rulesState.basic.appsError = true;
      render();
      return;
    }
    default:
      return;
  }
}

/* Mantine dismissed its modal on Escape; the port renders the tree itself, so the key is the
 * shell's job.  The topmost layer answers: an open dialog before a menu.  Every dialog carries the
 * scrim that already names its owner's dismiss action, so the key replays that click and the owner
 * keeps deciding whether it may close. */
function onKeyDown(event: KeyboardEvent): void {
  if (event.key !== "Escape" || event.defaultPrevented) return;
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const dialogs = document.querySelectorAll<HTMLElement>('[data-close-on-escape="true"]');
  const dialog = dialogs[dialogs.length - 1];
  if (dialog) {
    const dismiss = dialog.querySelector<HTMLElement>('[data-action="close-dialog"]');
    if (!dismiss) return;
    dismiss.click();
    event.preventDefault();
    return;
  }
  const menu = document.querySelector<HTMLElement>('[data-action="close-menu"]');
  if (!menu) return;
  menu.click();
  event.preventDefault();
}

/* An unknown hash has no page behind it.  Canonicalising it keeps the shell and the nav honest
 * instead of leaving an empty main under a bar that highlights nothing; `replace` does it without
 * adding a history entry. */
function canonicalRoute(): Route | undefined {
  const route = resolveRoute(location.hash);
  if (route === undefined) location.replace("#/");
  return route;
}

function onHashChange(): void {
  const route = canonicalRoute();
  if (route === undefined) return;
  state.route = route;
  state.dialogOpen = false;
  render();
  // Entering a rule page asks the store for the saved document; `enter` is a no-op while a
  // draft is in play, so a half-edited rule set survives a trip to the other tabs.
  archiveStore.enter();
}

function onInput(event: Event): void {
  const el = actionTarget(event);
  if (!el) return;
  const action = el.dataset.action ?? "";
  if (controlShell().handleInput(action, el as HTMLInputElement)) return;
  if (handleRulesInput(action, el as HTMLInputElement, rulesContext())) return;
}

function onSubmit(event: Event): void {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  const action = form.dataset.action ?? "";
  if (controlShell().handleSubmit(action, form)) {
    event.preventDefault();
    return;
  }
  if (handleRulesSubmit(action, form, rulesContext())) event.preventDefault();
}

function onChange(event: Event): void {
  const el = actionTarget(event);
  if (!el) return;
  if (
    el instanceof HTMLInputElement || el instanceof HTMLSelectElement
  )
    if (panelShell().handleChange(el.dataset.action ?? "", el)) return;
}

document.addEventListener("change", onChange);
document.addEventListener("click", onClick);
document.addEventListener("input", onInput);
document.addEventListener("submit", onSubmit);
document.addEventListener("keydown", onKeyDown);
window.addEventListener("hashchange", onHashChange);
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
  if (state.appearance === "auto") render();
});

deviceStore.subscribe(render);
sampleStore.subscribe(render);

canonicalRoute();
render();
void loadStatus();
archiveStore.enter();
