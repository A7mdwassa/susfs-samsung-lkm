/* Rule model and the archive store the pages read. */

import { LosslessNumber, stringify } from "lossless-json";
import { inspectArchive, object, staticFields, versionTwoKeys, archiveErrorMessage, hasArchiveWriter, writeArchive, sameArchiveText } from "./archive";
import type { Json, JsonObject, ruleGroups } from "./archive";
import type { Message } from "../i18n/messages";
import { ArchiveCommandError } from "../transport/archive";
import type { ArchiveBridge, SavedArchive, PackageEntry } from "../transport/archive";
import type { OperationPlan, OperationReport } from "../transport/protocol";

export type RuleGroup = (typeof ruleGroups)[number];
export type Rule = JsonObject & { id: string; path: string };
export type RuleEdit = {
  group: RuleGroup;
  before?: Rule;
  after?: Rule;
};
export type SettingsEdit = (
  | {
      section: "settings" | "lkm";
      key: string;
    }
  | { section: "root"; key: "automatic" | "uname" | "cmdline" }
) & {
  before?: Json;
  after?: Json;
};

export const emptyArchive =
  '{"format":"susfs-studio","schema":2,"rules":{"paths":[],"maps":[],"kstats":[],"redirects":[]}}';

export function readRules(
  archive: ReturnType<typeof inspectArchive>,
  group: RuleGroup,
) {
  if (archive.formatStatus !== "valid" || !object(archive.value.rules))
    return [];
  return archive.value.rules[group] as Rule[];
}

type Span = {
  start: number;
  end: number;
  keyStart?: number;
  fields?: Map<string, Span>;
  items?: Span[];
};

function locate(text: string) {
  const token = /\s*("(?:[^"\\]|\\.)*"|[{}[\],:]|[^\s{}[\],:]+)/y;
  let start = 0;
  let part = "";
  const next = () => {
    const match = token.exec(text);
    part = match?.[1] ?? "";
    start = token.lastIndex - part.length;
  };
  const is = (value: string) => part === value;
  const read = (): Span => {
    const span: Span = { start, end: token.lastIndex };
    if (is("{")) {
      const fields = new Map<string, Span>();
      next();
      while (!is("}")) {
        const key = JSON.parse(part) as string;
        const keyStart = start;
        next();
        next();
        fields.set(key, { ...read(), keyStart });
        if (is(",")) next();
      }
      span.fields = fields;
      span.end = token.lastIndex;
    } else if (is("[")) {
      const items: Span[] = [];
      next();
      while (!is("]")) {
        if (!part) throw new Error("Missing array token");
        items.push(read());
        if (is(",")) next();
      }
      span.items = items;
      span.end = token.lastIndex;
    }
    next();
    return span;
  };
  next();
  return read();
}

export function upgradeArchive(text: string) {
  const base = inspectArchive(text);
  if (
    base.formatStatus !== "valid" ||
    base.unrepresentable ||
    base.schema !== "1" ||
    versionTwoKeys.some((key) => Object.hasOwn(base.value, key))
  )
    return;
  const span = locate(text).fields?.get("schema");
  if (!span) return;
  const upgraded = `${text.slice(0, span.start)}2${text.slice(span.end)}`;
  if (inspectArchive(upgraded).formatStatus === "valid") return upgraded;
}

type Patch = [start: number, end: number, value: string];

function remove(entries: Span[], index: number): Patch {
  const current = entries[index];
  if (!current) throw new Error("Missing entry");
  return entries[index + 1]
    ? [current.start, entries[index + 1]?.start ?? current.end, ""]
    : [entries[index - 1]?.end ?? current.start, current.end, ""];
}

function update(
  span: Span,
  before: JsonObject,
  after: JsonObject,
  patches: Patch[],
) {
  const keys = span.fields;
  if (!keys) throw new Error("Missing fields");
  if (
    keys.size !== Object.keys(before).length ||
    [...keys.keys()].some((key) => !Object.hasOwn(before, key))
  )
    throw new Error("Unrepresentable fields");
  const removed = [...keys.keys()].filter((key) => !Object.hasOwn(after, key));
  const added = Object.keys(after).filter((key) => !keys.has(key));
  if (removed.length > 0) {
    // Remove runs together so adjacent deletions never overlap at a comma.
    const entries = [...keys.entries()];
    for (let index = 0; index < entries.length; index++) {
      const first = entries[index];
      if (!first || !removed.includes(first[0])) continue;
      const begin = index;
      while (removed.includes(entries[index + 1]?.[0] ?? "")) index++;
      const last = entries[index]?.[1] ?? first[1];
      const next = entries[index + 1]?.[1];
      const keyStart = first[1].keyStart ?? first[1].start;
      patches.push(
        next
          ? [keyStart, next.keyStart ?? next.start, ""]
          : [entries[begin - 1]?.[1].end ?? keyStart, last.end, ""],
      );
    }
  }
  if (added.length)
    patches.push([
      span.end - 1,
      span.end - 1,
      `${keys.size > removed.length ? "," : ""}${added.map((key) => `${JSON.stringify(key)}:${stringify(after[key])}`).join(",")}`,
    ]);
  for (const [key, field] of keys) {
    if (!Object.hasOwn(after, key)) continue;
    const left = before[key];
    const right = after[key];
    if (stringify(left) === stringify(right)) continue;
    if (object(left) && object(right)) update(field, left, right, patches);
    else patches.push([field.start, field.end, stringify(right) ?? ""]);
  }
}

export function applyRuleEdit(text: string, edit: RuleEdit | SettingsEdit) {
  const parsed = inspectArchive(text);
  if (parsed.formatStatus !== "valid" || parsed.unrepresentable) return;
  if ("section" in edit) {
    const { section, key, before, after } = edit;
    if (parsed.schema !== "2") return;
    const previous = section === "root" ? parsed.value : parsed.value[section];
    const fields = object(previous) ? previous : {};
    if (stringify(fields[key]) !== stringify(before)) return;
    const next = { ...fields };
    if (after === undefined) delete next[key];
    else next[key] = after;
    const patches: Patch[] = [];
    try {
      const root = locate(text);
      const span = section === "root" ? root : root.fields?.get(section);
      if (span) update(span, fields, next, patches);
      else
        update(
          root,
          parsed.value,
          { ...parsed.value, [section]: next },
          patches,
        );
    } catch {
      return;
    }
    return patched(text, patches);
  }
  const { group, before, after } = edit;
  const rules = readRules(parsed, group);
  const index = before ? rules.findIndex((rule) => rule.id === before.id) : -1;
  if (before && (index < 0 || stringify(before) !== stringify(rules[index])))
    return;
  let array: Span | undefined;
  try {
    array = locate(text).fields?.get("rules")?.fields?.get(group);
  } catch {
    return;
  }
  if (!array?.items) return;
  const patches: Patch[] = [];
  const entry = array.items[index];
  if (before && entry) {
    if (after) {
      try {
        if (
          entry.fields?.get("static")?.fields &&
          after.static === undefined &&
          [...(entry.fields.get("static")?.fields?.keys() ?? [])].some(
            (key) => !staticFields.includes(key),
          )
        )
          return;
        update(entry, before, after, patches);
      } catch {
        return;
      }
    } else patches.push(remove(array.items, index));
  } else if (after) {
    if (rules.some((rule) => rule.id === after.id)) return;
    const position = array.items.at(-1)?.end ?? array.start + 1;
    patches.push([
      position,
      position,
      `${rules.length ? "," : ""}${stringify(after)}`,
    ]);
  }
  return patched(text, patches);
}

function patched(text: string, patches: Patch[]) {
  let result = text;
  for (const [start, end, value] of patches.sort((a, b) => b[0] - a[0]))
    result = result.slice(0, start) + value + result.slice(end);
  return inspectArchive(result).formatStatus === "valid" ? result : undefined;
}

export function editRule(
  group: RuleGroup,
  before: Rule | undefined,
  fields: Record<string, string>,
): Rule | undefined {
  const rule: Rule = {
    ...before,
    id: before?.id ?? crypto.randomUUID(),
    path: fields.path ?? "",
  };
  if (group === "paths") rule.looping = fields.looping === "true";
  if (group === "redirects") {
    rule.destination = fields.destination ?? "";
    rule.uidScheme = new LosslessNumber(fields.uidScheme ?? "0");
  }
  if (group === "kstats") {
    rule.mode = fields.mode ?? "normal";
    if (
      object(rule.static) &&
      rule.mode !== "static" &&
      Object.keys(rule.static).some((key) => !staticFields.includes(key))
    )
      return;
    if (rule.mode === "static") {
      const values = object(rule.static) ? { ...rule.static } : {};
      for (const key of staticFields) {
        if (fields[key]) values[key] = fields[key] as Json;
        else delete values[key];
      }
      rule.static = values;
    } else delete rule.static;
  }
  return rule;
}

/* Archive draft/save/plan state machine, without React.
 *
 * Mirrors `features/config/useRuleArchive.ts` from the upstream panel: same guards, same order of
 * checks, same error mapping.  A component reads `store.state` inside a render pass; the shell
 * subscribes and re-renders when `notify()` fires.
 */


type Draft = { text: string; edits: (RuleEdit | SettingsEdit)[] };

export interface RuleArchiveState {
  saved: SavedArchive | undefined;
  base: ReturnType<typeof inspectArchive> | undefined;
  current: ReturnType<typeof inspectArchive> | undefined;
  draft: Draft | undefined;
  error: Message | undefined;
  loading: boolean;
  saving: boolean;
  operationBusy: boolean;
  plan: OperationPlan | undefined;
  report: OperationReport | undefined;
  verified: boolean;
  writable: boolean;
  canEdit: boolean;
  edit: (change: RuleEdit | SettingsEdit | RuleEdit[]) => boolean;
  refresh: () => Promise<void>;
  save: (reviewed: Draft, baseline: SavedArchive) => Promise<boolean>;
  adoptPlan: (next: OperationPlan | undefined) => void;
  applyOperation: () => Promise<boolean>;
  verifyOperation: () => Promise<boolean>;
  retryOperation: () => Promise<boolean>;
  recoverOperation: () => Promise<boolean>;
  apps?: PackageEntry[];
  appsError: boolean;
  appsRequested: boolean;
  loadApps: () => Promise<void>;
  inspectOperation: () => Promise<boolean>;
  discard: () => void;
}

export class RuleArchiveStore {
  private saved?: SavedArchive;
  private draft?: Draft;
  private error?: Message;
  private loading = false;
  private saving = false;
  private operationBusy = false;
  private plan?: OperationPlan;
  private report?: OperationReport;
  private verified = false;
  private needsRefresh = false;
  private rebaseBlocked = false;
  private request = 0;
  private busy = false;
  private apps?: PackageEntry[];
  private appsFailed = false;
  private appsRequested = false;
  private readonly listeners = new Set<() => void>();
  /* `state` is read on every render and by every action that consults the store, and each read
   * used to inspect the saved and the draft document from scratch.  The previews only depend on
   * their text, so one is kept per side and reused until that text changes. */
  private basePreview?: { text: string; preview: ReturnType<typeof inspectArchive> };
  private currentPreview?: { text: string; preview: ReturnType<typeof inspectArchive> };

  constructor(
    private readonly archive: ArchiveBridge | undefined,
    private readonly active: () => boolean,
  ) {}

  subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** Call when the route becomes active; a no-op while a draft is already in play. */
  enter(): void {
    if (this.active() && !this.draft) void this.refresh();
  }

  /**
   * The uid-filter picker asks the host for the installed packages once per run. A failure is
   * remembered so the picker can say "no app source" instead of spinning forever.
   */
  async loadApps(): Promise<void> {
    const source = this.archive?.apps;
    if (this.apps || !source) return;
    /* The row says which state it is in, so "still reading" has to mean a read is actually running:
     * before this flag the label claimed to be loading from the first paint onwards. */
    this.appsRequested = true;
    this.notify();
    try {
      this.apps = await source();
      this.appsFailed = false;
    } catch {
      this.appsFailed = true;
    }
    this.notify();
  }

  private notify(): void {
    for (const listener of this.listeners) listener();
  }

  private baseInspection(): ReturnType<typeof inspectArchive> | undefined {
    if (!this.saved) return undefined;
    const text = this.saved.text ?? emptyArchive;
    if (this.basePreview?.text !== text)
      this.basePreview = { text, preview: inspectArchive(text) };
    return this.basePreview.preview;
  }

  private currentInspection(
    base: ReturnType<typeof inspectArchive> | undefined,
  ): ReturnType<typeof inspectArchive> | undefined {
    if (!this.draft) return base;
    const text = this.draft.text;
    if (this.currentPreview?.text !== text)
      this.currentPreview = { text, preview: inspectArchive(text) };
    return this.currentPreview.preview;
  }

  get state(): RuleArchiveState {
    const base = this.baseInspection();
    const current = this.currentInspection(base);
    const writable = hasArchiveWriter(this.archive);
    const canEdit =
      writable &&
      base?.formatStatus === "valid" &&
      !base.unrepresentable &&
      current?.formatStatus === "valid" &&
      !this.needsRefresh &&
      !this.rebaseBlocked &&
      !this.loading &&
      !this.saving &&
      !this.operationBusy;
    return {
      saved: this.saved,
      base,
      current,
      draft: this.draft,
      error: this.error,
      loading: this.loading,
      saving: this.saving,
      operationBusy: this.operationBusy,
      plan: this.plan,
      report: this.report,
      verified: this.verified,
      writable,
      canEdit,
      edit: (change) => this.edit(change),
      refresh: () => this.refresh(),
      save: (reviewed, baseline) => this.save(reviewed, baseline),
      adoptPlan: (next) => this.adoptPlan(next),
      applyOperation: () => this.applyOperation(),
      verifyOperation: () => this.verifyOperation(),
      retryOperation: () => this.retryOperation(),
      recoverOperation: () => this.recoverOperation(),
      inspectOperation: () => this.inspectOperation(),
      apps: this.apps,
      appsError: this.appsFailed,
      appsRequested: this.appsRequested,
      loadApps: () => this.loadApps(),
      discard: () => this.discard(),
    };
  }

  private edit(change: RuleEdit | SettingsEdit | RuleEdit[]): boolean {
    const current = this.state.current;
    if (!this.state.canEdit || !current) return false;
    const edits = Array.isArray(change) ? change : [change];
    let text: string = current.text ?? "";
    for (const entry of edits) {
      const next = applyRuleEdit(text, entry);
      if (next === undefined) return false;
      text = next;
    }
    if (text !== current.text) {
      this.draft = { text, edits: [...(this.draft?.edits ?? []), ...edits] };
      this.verified = false;
      this.error = undefined;
      this.notify();
    }
    return true;
  }

  async refresh(): Promise<void> {
    if (!this.archive || this.busy) return;
    const id = ++this.request;
    this.loading = true;
    this.error = undefined;
    this.verified = false;
    this.notify();
    try {
      const next = await this.archive.read();
      if (id !== this.request) return;
      this.saved = next;
      this.needsRefresh = false;
      let text: string = next.text ?? emptyArchive;
      const draft = this.draft;
      if (
        !draft ||
        (text === draft.text &&
          next.kind === "saved" &&
          next.receiptStatus === "available" &&
          next.receipt &&
          next.receipt.revision === next.revision &&
          next.receipt.bytes === new TextEncoder().encode(text).length)
      ) {
        this.draft = undefined;
        this.rebaseBlocked = false;
        return;
      }
      if (text === draft.text) {
        this.rebaseBlocked = true;
        this.error = "archiveReceiptMissing";
        return;
      }
      for (const change of draft.edits) {
        const updated = applyRuleEdit(text, change);
        if (updated === undefined) {
          this.rebaseBlocked = true;
          this.error = "ruleRebaseBlocked";
          return;
        }
        text = updated;
      }
      this.draft = { ...draft, text };
      this.rebaseBlocked = false;
    } catch (error) {
      if (id !== this.request) return;
      this.needsRefresh = true;
      this.error = archiveErrorMessage(error);
    } finally {
      if (id === this.request) {
        this.loading = false;
        this.notify();
      }
    }
  }

  async save(reviewed: Draft, baseline: SavedArchive): Promise<boolean> {
    const current = this.state.current;
    if (
      !this.archive ||
      this.busy ||
      !this.state.canEdit ||
      reviewed !== this.draft ||
      baseline !== this.saved ||
      current?.formatStatus !== "valid"
    )
      return false;
    this.busy = true;
    this.request += 1;
    this.saving = true;
    this.verified = false;
    this.error = undefined;
    this.notify();
    let committed = false;
    try {
      const { receipt, plan: candidatePlan } = await writeArchive(
        this.archive,
        baseline,
        current.bytes,
      );
      committed = true;
      const next = await this.archive.read();
      if (
        next.kind !== "saved" ||
        !sameArchiveText(next.text, reviewed.text) ||
        next.revision !== receipt.revision ||
        next.receiptStatus !== "available" ||
        next.receipt?.revision !== receipt.revision ||
        next.receipt?.savedAt !== receipt.savedAt ||
        next.receipt.bytes !== receipt.bytes ||
        receipt.bytes !== current.bytes.length
      )
        throw new ArchiveCommandError("RESULT_UNKNOWN");
      this.saved = next;
      this.draft = undefined;
      this.plan = candidatePlan;
      this.report = undefined;
      this.verified = true;
      return true;
    } catch (error) {
      this.needsRefresh = true;
      this.error = committed ? "archiveResultUnknown" : archiveErrorMessage(error);
      return false;
    } finally {
      this.busy = false;
      this.saving = false;
      this.notify();
    }
  }

  private adoptPlan(next: OperationPlan | undefined): void {
    this.plan = next;
    this.report = undefined;
    this.notify();
  }

  async applyOperation(): Promise<boolean> {
    const plan = this.plan;
    if (
      !this.archive?.applyPlan ||
      !this.archive.operationStatus ||
      this.busy ||
      plan?.status !== "ready" ||
      this.saved?.kind !== "saved" ||
      this.saved.revision !== plan.candidateRevision ||
      this.draft ||
      this.needsRefresh
    )
      return false;
    return this.operation(plan, async () => {
      const next = await this.archive?.applyPlan?.(plan.id);
      if (!next || next.planId !== plan.id) throw new ArchiveCommandError("RESULT_UNKNOWN");
      return next;
    });
  }

  async verifyOperation(): Promise<boolean> {
    const plan = this.plan;
    if (
      !this.archive?.verifyPlan ||
      !this.archive.operationStatus ||
      this.busy ||
      !plan ||
      plan.status === "unknown" ||
      plan.status === "recovery_required" ||
      plan.status === "applying"
    )
      return false;
    return this.operation(plan, async () => {
      const next = await this.archive?.verifyPlan?.(plan.id);
      if (!next || next.planId !== plan.id) throw new ArchiveCommandError("RESULT_UNKNOWN");
      return next;
    });
  }

  async retryOperation(): Promise<boolean> {
    const plan = this.plan;
    if (
      !this.archive?.retryPlan ||
      !this.archive.operationStatus ||
      this.busy ||
      !plan ||
      !["failed", "partial"].includes(plan.status) ||
      this.saved?.revision !== plan.candidateRevision
    )
      return false;
    return this.operation(plan, async () => {
      const next = await this.archive?.retryPlan?.(plan.id);
      if (!next || next.planId !== plan.id) throw new ArchiveCommandError("RESULT_UNKNOWN");
      return next;
    });
  }

  async recoverOperation(): Promise<boolean> {
    const plan = this.plan;
    if (
      !this.archive?.recoverPlan ||
      !this.archive.operationStatus ||
      this.busy ||
      !plan ||
      !["applying", "unknown", "recovery_required"].includes(plan.status)
    )
      return false;
    return this.operation(plan, async () => {
      const next = await this.archive?.recoverPlan?.(plan.id);
      if (!next || next.planId !== plan.id) throw new ArchiveCommandError("RESULT_UNKNOWN");
      return next;
    });
  }

  async inspectOperation(): Promise<boolean> {
    const plan = this.plan;
    if (!this.archive?.operationStatus || this.busy || !plan) return false;
    this.busy = true;
    this.operationBusy = true;
    this.error = undefined;
    this.notify();
    try {
      this.plan = await this.archive.operationStatus(plan.id);
      return true;
    } catch (error) {
      this.error = archiveErrorMessage(error);
      return false;
    } finally {
      this.busy = false;
      this.operationBusy = false;
      this.notify();
    }
  }

  private async operation(
    plan: OperationPlan,
    run: () => Promise<OperationReport>,
  ): Promise<boolean> {
    this.busy = true;
    this.operationBusy = true;
    this.error = undefined;
    this.notify();
    try {
      this.report = await run();
      this.plan = (await this.archive?.operationStatus?.(plan.id)) ?? plan;
      return true;
    } catch (error) {
      if (error instanceof ArchiveCommandError && error.code === "RESULT_UNKNOWN")
        this.needsRefresh = true;
      this.error = archiveErrorMessage(error);
      return false;
    } finally {
      this.busy = false;
      this.operationBusy = false;
      this.notify();
    }
  }

  private discard(): void {
    this.draft = undefined;
    this.rebaseBlocked = false;
    if (!this.needsRefresh) this.error = undefined;
    this.notify();
  }
}
