/* The rules page container: chrome, tabs, sections. */

import type { RuleRoute } from "../../routes";
import type { RuleFormState, BatchRuleFormState } from "./forms";
import { syncAppBar } from "../../ui/controls";
import type { ArchivePanelState } from "../archive";
import { renderBasicArchive, renderLkmArchive } from "../control";
import type { ControlDialog, LkmArchiveDialog } from "../control";
import { renderRuleArchive } from "./archive";
import type { RuleArchiveDialog, RuleArchiveReview } from "./archive";
import { renderRulesOverview, renderRulesOverviewLead } from "./overview";
import type { RulesOverviewState, WorkflowReport } from "./overview";
import { html, raw } from "../../dom";
import type { RuleGroup, RuleArchiveState } from "../../core/rules";
import type { Message, Translate } from "../../i18n/messages";
import type { ArchiveBridge } from "../../transport/archive";
import type { HostChannel, Status } from "../../transport/host";
import styles from "./rules.module.css";

/* Rules shell: the app bar chrome, the six-tab subnav, the scrolling body and the swipe gesture.
 * Ported from `pages/CapabilityPage.tsx` — same tree, same class names, same tab order.
 *
 * Upstream wired the chrome to the content with `useLayoutEffect`/`ref`s and a `touchstart`/
 * `touchend` pair.  Rendering is pure here; `bindCapabilityPage` attaches those listeners to the
 * freshly mounted nodes (scroll sync through `syncAppBar`, and the swipe between tabs).  The tabs
 * are real anchors, so switching tabs stays a hash change the router already understands.
 */

type State = RuleArchiveState;

/** Every `useState` upstream spread across this page and the two control archives. */
export interface CapabilityPageState {
  archive: {
    dialog?: RuleArchiveDialog;
    review?: RuleArchiveReview;
    removeError?: boolean;
    form?: RuleFormState;
    batch?: BatchRuleFormState;
  };
  overview: RulesOverviewState;
  panel: ArchivePanelState;
  basic: {
    dialog?: ControlDialog;
    query: string;
    selectedApps: string[];
    sourceTab: "manual" | "source";
    releaseInput: string;
    versionInput: string;
    cmdlineInput: string;
    appsError: boolean;
  };
  lkm: {
    dialog?: LkmArchiveDialog;
    value: string;
    invalid: boolean;
  };
}

const tabs = [
  ["/rules/overview", "overview"],
  ["/rules/basic", "controlBasic"],
  ["/rules/paths", "paths"],
  ["/rules/disguise", "disguise"],
  ["/rules/redirect", "redirect"],
  ["/rules/extensions", "extensions"],
] as const satisfies readonly (readonly [RuleRoute, Message])[];

const groups: Partial<Record<RuleRoute, RuleGroup[]>> = {
  "/rules/paths": ["paths"],
  "/rules/disguise": ["maps", "kstats"],
  "/rules/redirect": ["redirects"],
};

export function renderCapabilityPage({
  route,
  status,
  demo,
  workflow,
  report,
  stale,
  channel,
  archive,
  bridge,
  connected,
  refreshGeneration,
  state,
  t,
}: {
  route: RuleRoute;
  status: Status;
  demo: boolean;
  workflow: boolean;
  report?: WorkflowReport;
  stale: boolean;
  channel: HostChannel;
  archive: State;
  bridge?: ArchiveBridge;
  connected: boolean;
  refreshGeneration: number;
  state: CapabilityPageState;
  t: Translate;
}): string {
  const overview = route === "/rules/overview";
  const lkm =
    (!demo || workflow) &&
    !stale &&
    status.kind === "active" &&
    status.provider.implementation === "lkm";
  const provider =
    !stale && status.kind === "active" ? status.provider : undefined;

  const body = html`${overview
    ? raw(
        renderRulesOverview({
          status,
          demo,
          workflow,
          report: report ?? state.overview.report,
          stale,
          channel,
          archive,
          bridge,
          refreshGeneration,
          state: state.overview,
          panel: state.panel,
          t,
        }),
      )
    : ""}${route === "/rules/basic"
    ? raw(
        renderBasicArchive({
          state: archive,
          workflow,
          provider,
          availableApps: archive.apps
            ?.filter((entry) => {
              // Schema 2 manages per-app rules for user apps only: the app id is the uid's last five
              // digits, and 10000-19999 is the multi-user app range.
              const appId = entry.uid % 100000;
              return appId >= 10000 && appId <= 19999;
            })
            .slice()
            .sort((left, right) =>
              (left.label ?? left.name).localeCompare(right.label ?? right.name),
            ),
          appsRequested: archive.appsRequested,
          appsError: state.basic.appsError || archive.appsError,
          dialog: state.basic.dialog,
          query: state.basic.query,
          selectedApps: state.basic.selectedApps,
          sourceTab: state.basic.sourceTab,
          releaseInput: state.basic.releaseInput,
          versionInput: state.basic.versionInput,
          cmdlineInput: state.basic.cmdlineInput,
          t,
        }),
      )
    : ""}${route === "/rules/extensions"
    ? raw(
        renderLkmArchive({
          state: archive,
          lkm,
          dialog: state.lkm.dialog,
          value: state.lkm.value,
          invalid: state.lkm.invalid,
          t,
        }),
      )
    : ""}`;

  const archiveSection = renderRuleArchive({
    mode: overview ? "overview" : "rules",
    groups: groups[route] ?? [],
    state: archive,
    demo,
    connected,
    provider,
    leading: overview
      ? renderRulesOverviewLead({ status, stale, channel, t })
      : undefined,
    ...state.archive,
    body,
    t,
  });

  return html`<div class="${styles.rulesPage}" data-testid="rules-page">
    <div
      class="${styles.rulesChrome}"
      data-testid="rules-chrome"
    >
      <header class="${styles.rulesHeader}" data-testid="rules-header">
        <div class="${styles.rulesToolbar}" data-testid="rules-toolbar">
          <button
            type="button"
            class="mantine-Button-root ${styles.refresh}"
            data-variant="subtle"
            data-action="rules-refresh"
          >
            <span class="mantine-Button-label">${t("rulesRefresh")}</span>
          </button>
        </div>
        <div class="${styles.title}">
          <h1>${t("susfsTitle")}</h1>
          ${demo ? html`<span>${t("demo")}</span>` : ""}
        </div>
      </header>
      <nav
        class="${styles.subnav}"
        aria-label="${t("ruleNavigation")}"
        data-testid="rules-tabs"
      >
        ${raw(
          tabs
            .map(
              ([path, label]) =>
                `<a href="#${path}"${route === path ? ' aria-current="page"' : ""}>${t(label)}</a>`,
            )
            .join(""),
        )}
      </nav>
    </div>
    <div class="${styles.rulesContent}" data-testid="rules-content">
      <div class="${styles.scrollBody}">
        ${workflow ? html`<p>${t("workflowNotice")}</p>` : ""}${raw(archiveSection)}
      </div>
    </div>
  </div>`;
}

/**
 * Wires the mounted rules shell: the scroll-to-app-bar sync and the swipe between tabs.
 *
 * Upstream:
 * - `onScroll` → `syncAppBar(chrome, content.scrollTop)`;
 * - `useLayoutEffect([route])` scrolls the current tab into the nav's viewport;
 * - `touchstart` ignores multi-touch, touches inside form controls, and touches within 24px of
 *   either screen edge; `touchend` needs a horizontal drag of at least 56px whose horizontal travel
 *   is at least 1.5× the vertical one, then moves one tab in the drag direction.
 */

/* The nav whose active pill was last brought into view, and the href it pointed at.  A mount
 * that reuses the nodes keeps the bound listeners, so these tell bindCapabilityPage whether the
 * route (and with it the active pill) changed since that happened. */
let revealedNav: HTMLElement | undefined;
let revealedHref = "";

export function bindCapabilityPage(root: HTMLElement): void {
  const chrome = root.querySelector<HTMLElement>('[data-testid="rules-chrome"]');
  const nav = root.querySelector<HTMLElement>('[data-testid="rules-tabs"]');
  const content = root.querySelector<HTMLElement>('[data-testid="rules-content"]');
  if (!chrome || !nav || !content) {
    return;
  }

  const scrollTop = (): void => {
    syncAppBar(chrome, content.scrollTop);
  };
  const revealActive = (): string => {
    const active = nav.querySelector<HTMLAnchorElement>('a[aria-current="page"]');
    if (active) {
      const bounds = nav.getBoundingClientRect();
      const selected = active.getBoundingClientRect();
      if (selected.left < bounds.left) {
        nav.scrollLeft += selected.left - bounds.left;
      } else if (selected.right > bounds.right) {
        nav.scrollLeft += selected.right - bounds.right;
      }
    }
    return active?.getAttribute("href") ?? "";
  };

  if (content.dataset.rulesBound === "true") {
    // Reused nodes keep their listeners and the data-rules-bound marker.  The app-bar custom
    // properties are runtime state a morph patch may have dropped, so put them back; and a route
    // switch through a same-shape patch still has to reveal the new active pill.
    scrollTop();
    const href = nav.querySelector('a[aria-current="page"]')?.getAttribute("href") ?? "";
    if (revealedNav !== nav || revealedHref !== href) {
      revealedHref = revealActive();
      revealedNav = nav;
    }
    return;
  }
  content.dataset.rulesBound = "true";

  content.addEventListener("scroll", scrollTop, { passive: true });
  revealedHref = revealActive();
  revealedNav = nav;
  scrollTop();

  let swipe: { id: number; x: number; y: number } | undefined;

  content.addEventListener("touchstart", (event) => {
    swipe = undefined;
    const touch = event.touches[0];
    if (
      event.touches.length !== 1 ||
      !touch ||
      !(event.target instanceof Element) ||
      !event.currentTarget ||
      !(event.currentTarget as Node).contains(event.target) ||
      event.target.closest("input, textarea, select, [contenteditable]") ||
      touch.clientX < 24 ||
      touch.clientX > window.innerWidth - 24
    ) {
      return;
    }
    swipe = { id: touch.identifier, x: touch.clientX, y: touch.clientY };
  });

  content.addEventListener("touchcancel", () => {
    swipe = undefined;
  });

  content.addEventListener("touchend", (event) => {
    const start = swipe;
    swipe = undefined;
    if (!start || event.touches.length !== 0) {
      return;
    }
    const end = Array.from(event.changedTouches).find(
      (touch) => touch.identifier === start.id,
    );
    if (!end) {
      return;
    }
    const dx = end.clientX - start.x;
    if (Math.abs(dx) < 56 || Math.abs(dx) < Math.abs(end.clientY - start.y) * 1.5) {
      return;
    }
    const current = activePath(nav);
    const index = tabs.findIndex(([path]) => path === current);
    // One tab further along the gesture's direction: swiping left goes to the next tab.
    const next = tabs[index + (dx < 0 ? 1 : -1)];
    if (next) {
      window.location.hash = next[0];
    }
  });
}

function activePath(nav: HTMLElement): string | undefined {
  const href = nav
    .querySelector('a[aria-current="page"]')
    ?.getAttribute("href");
  return href?.startsWith("#") ? href.slice(1) : undefined;
}
