/* Rule page events: dialogs, drafts, archive operations. */

import { batchRuleDraft, ruleFormDraft } from "./forms";
import { path, staticFields, validStaticField } from "../../core/archive";
import { editRule, readRules } from "../../core/rules";
import type { RuleArchiveState, Rule, RuleEdit, RuleGroup } from "../../core/rules";
import type { Translate } from "../../i18n/messages";
import type { CapabilityPageState } from "./page";

/* Dialog and form event handling for the rules archive.
 *
 * Upstream kept `dialog`, `review` and `removeError` in `RuleArchive`, and the two form drafts in
 * the forms themselves. They live in `CapabilityPageState["archive"]` here; this module turns a
 * click / submit / input back into that state and the store.
 */


export interface RulesShellContext {
  /** rulesState.archive of the page state, mutated in place. */
  ui: CapabilityPageState["archive"];
  /** rulesState.overview: the operation/workflow review state, mutated in place. */
  overview: CapabilityPageState["overview"];
  /** Current status-read generation, for the workflow report. */
  refreshGeneration(): number;
  /** Re-read the host status (the workflow refresh action). */
  refreshStatus(): void;
  /** live snapshot of the store (call again after each await). */
  archive(): RuleArchiveState;
  /** re-render the app; called after every state change. */
  render(): void;
  /** navigate to another hash route, e.g. "#/rules/overview". */
  navigate(hash: string): void;
  /** required when a form's radio/checkbox lives inside a dialog: reads the input that changed. */
  t: Translate;
  /** Fields the provider admits on a static kstat rule; undefined means "all of them".  The form's
   *  submit button is gated on this list, so the submit path has to gate on the same one. */
  staticKstatFields(): readonly string[] | undefined;
}

const groupNames = ["paths", "maps", "kstats", "redirects"] as const;

function isGroup(value: string): value is RuleGroup {
  return (groupNames as readonly string[]).includes(value);
}

/** Closes whichever dialog is open; a running save keeps it on screen. */

function close(ctx: RulesShellContext): void {
  if (ctx.archive().saving) return;
  ctx.ui.removeError = false;
  ctx.ui.dialog = undefined;
  ctx.ui.review = undefined;
  ctx.ui.form = undefined;
  ctx.ui.batch = undefined;
  ctx.render();
}

function findRule(
  state: RuleArchiveState,
  group: RuleGroup,
  id: string,
): Rule | undefined {
  const current = state.current;
  return current
    ? readRules(current, group).find((rule) => rule.id === id)
    : undefined;
}

/** `<prefix><group>` — used by add / add-static / batch. */

function groupAfter(action: string, prefix: string): RuleGroup | undefined {
  if (!action.startsWith(prefix)) return undefined;
  const group = action.slice(prefix.length);
  return isGroup(group) ? group : undefined;
}

/** `<prefix><group>:<id>` — the remainder is kept whole in case an id contains a colon. */

function targetAfter(
  action: string,
  prefix: string,
): { group: RuleGroup; id: string } | undefined {
  if (!action.startsWith(prefix)) return undefined;
  const [group = "", ...rest] = action.slice(prefix.length).split(":");
  return isGroup(group) && rest.length > 0
    ? { group, id: rest.join(":") }
    : undefined;
}

function openReview(ctx: RulesShellContext): void {
  const state = ctx.archive();
  if (!state.draft || !state.saved) return;
  ctx.ui.review = { draft: state.draft, saved: state.saved };
  ctx.render();
}

function saveReview(ctx: RulesShellContext): void {
  const review = ctx.ui.review;
  if (!review) return;
  void (async () => {
    const saved = await ctx.archive().save(review.draft, review.saved);
    // A rejected write leaves the dialog up so the refreshed state is visible before retrying.
    if (saved) close(ctx);
    else ctx.render();
  })();
}

function refreshArchive(ctx: RulesShellContext): void {
  void ctx.archive().refresh().then(() => ctx.render());
}

function openBatch(ctx: RulesShellContext, group: RuleGroup): void {
  ctx.ui.dialog = { kind: "batch", group };
  ctx.ui.batch = batchRuleDraft();
  ctx.render();
}

function removeConfirm(
  ctx: RulesShellContext,
  group: RuleGroup,
  id: string,
): void {
  const dialog = ctx.ui.dialog;
  const rule =
    (dialog?.kind === "remove" && dialog.group === group
      ? dialog.rule
      : undefined) ?? findRule(ctx.archive(), group, id);
  if (!rule || !ctx.archive().edit({ group, before: rule })) {
    ctx.ui.removeError = true;
    ctx.render();
    return;
  }
  close(ctx);
}

/** Same gate as the submit button upstream; implicit submission must not bypass it. */

function ruleFormValid(
  group: RuleGroup,
  fields: Record<string, string>,
  reportedFields?: readonly string[],
): boolean {
  const field = (name: string): string => fields[name] ?? "";
  const isStatic = group === "kstats" && field("mode") === "static";
  const redirect = group === "redirects";
  const destination = field("destination");
  const validDestination = path(destination) && destination !== field("path");
  // A provider reports which static fields it can carry; the form only offers those, so a rule is
  // complete when one of the *offered* fields is set.  Using the full list here rejected exactly
  // the rules the form still considered valid.
  const editableStaticFields =
    reportedFields === undefined
      ? staticFields
      : staticFields.filter((key) => reportedFields.includes(key));
  return (
    path(field("path")) &&
    (!redirect || validDestination) &&
    (!isStatic ||
      (editableStaticFields.some((key) => field(key) !== "") &&
        editableStaticFields.every(
          (key) => !field(key) || validStaticField(key, field(key)),
        )))
  );
}

function submitRuleForm(ctx: RulesShellContext): void {
  const { dialog, form } = ctx.ui;
  if (dialog?.kind !== "edit" || !form) return;
  const state = ctx.archive();
  if (!state.canEdit) return;
  // The submit button is gated on the same predicate, so an invalid form only reaches here through
  // implicit submission (Enter).  The field-level messages already say what is wrong; the form's
  // generic error would replace that with a list of reasons that may not include the real one.
  if (!ruleFormValid(dialog.group, form.fields, ctx.staticKstatFields())) return;
  const after = editRule(dialog.group, dialog.rule, form.fields);
  const applied = after
    ? state.edit({ group: dialog.group, before: dialog.rule, after })
    : false;
  if (!applied) {
    // The store refused the edit (or it could not be represented): the form stays open with the
    // generic error, exactly like the upstream `setError(true)` branch.
    form.error = true;
    ctx.render();
    return;
  }
  close(ctx);
}

function submitBatchForm(ctx: RulesShellContext): void {
  const { dialog, batch } = ctx.ui;
  if (dialog?.kind !== "batch" || !batch) return;
  const state = ctx.archive();
  if (!state.canEdit) return;
  const redirect = dialog.group === "redirects";
  const seen = new Set<string>();
  let invalid = 0;
  const rows = batch.text.split(/\r?\n/).flatMap((rawLine, index) => {
    const line = rawLine.trim();
    if (!line) return [];
    const parts = redirect ? line.split(/\s+->\s+/) : [line];
    const [source = "", destination = ""] = parts;
    if (
      !path(source) ||
      seen.has(source) ||
      (redirect &&
        (parts.length !== 2 || !path(destination) || destination === source))
    )
      invalid ||= index + 1;
    seen.add(source);
    return [
      {
        path: source,
        destination,
        uidScheme: batch.uid,
        looping: String(batch.looping),
      },
    ];
  });
  if (rows.length === 0 || rows.length > 128 || invalid) return;
  const edits: RuleEdit[] = rows.map((row) => ({
    group: dialog.group,
    after: editRule(dialog.group, undefined, row),
  }));
  if (state.edit(edits)) {
    close(ctx);
  } else {
    batch.rejected = true;
    ctx.render();
  }
}

export function openRuleDialog(
  ctx: RulesShellContext,
  group: RuleGroup,
  rule?: Rule,
  staticMode?: boolean,
): void {
  ctx.ui.dialog = { kind: "edit", group, rule, staticMode };
  ctx.ui.form = { group, rule, fields: ruleFormDraft({ rule, staticMode }) };
  ctx.render();
}

/** Handles one data-action click. Returns true when the action belongs to this module. */

export function handleRulesAction(
  action: string,
  _el: HTMLElement,
  ctx: RulesShellContext,
): boolean {
  if (action === "overview-dialog-close") {
    ctx.overview.review = undefined;
    ctx.overview.reviewOperation = undefined;
    ctx.render();
    return true;
  }
  if (action === "operation-apply-review" || action === "operation-retry-review") {
    ctx.overview.reviewOperation = action === "operation-retry-review" ? "retry" : "apply";
    ctx.render();
    return true;
  }
  if (action.startsWith("operation-confirm:")) {
    const operation = action.slice("operation-confirm:".length);
    ctx.overview.reviewOperation = undefined;
    ctx.render();
    if (operation === "apply") void ctx.archive().applyOperation();
    else if (operation === "retry") void ctx.archive().retryOperation();
    return true;
  }
  if (action === "operation-verify") {
    void ctx.archive().verifyOperation();
    return true;
  }
  if (action === "operation-recover") {
    void ctx.archive().recoverOperation();
    return true;
  }
  if (action === "operation-inspect") {
    void ctx.archive().inspectOperation();
    return true;
  }
  if (action === "workflow-simulate") {
    const revision = ctx.archive().saved?.receipt?.revision;
    if (revision) {
      ctx.overview.review = revision;
      ctx.render();
    }
    return true;
  }
  if (action === "workflow-confirm") {
    const review = ctx.overview.review;
    if (review) {
      ctx.overview.instance += 1;
      ctx.overview.report = {
        revision: review,
        instance: ctx.overview.instance,
        refreshGeneration: ctx.refreshGeneration(),
        outcome: ctx.overview.outcome,
        verified: false,
      };
      ctx.overview.review = undefined;
      ctx.render();
    }
    return true;
  }
  if (action === "workflow-verify") {
    if (ctx.overview.report) {
      ctx.overview.report = { ...ctx.overview.report, verified: true };
      ctx.render();
    }
    return true;
  }
  if (action === "workflow-refresh") {
    ctx.overview.report = undefined;
    ctx.refreshStatus();
    ctx.render();
    return true;
  }
  if (
    action === "rules-close-dialog" ||
    action === "rule-form-cancel" ||
    action === "batch-form-cancel"
  ) {
    close(ctx);
    return true;
  }
  // The dialog scrim is shared with the diagnostic dialog; only claim it when a rule dialog is up.
  if (action === "close-dialog") {
    if (!ctx.ui.dialog && !ctx.ui.review) return false;
    close(ctx);
    return true;
  }
  if (action === "archive-refresh") {
    refreshArchive(ctx);
    return true;
  }
  if (action === "archive-review") {
    openReview(ctx);
    return true;
  }
  if (action === "archive-save") {
    saveReview(ctx);
    return true;
  }
  if (action === "archive-discard") {
    if (ctx.ui.dialog?.kind === "discard") ctx.archive().discard();
    close(ctx);
    return true;
  }
  if (action === "rules-open-draft-overview") {
    ctx.navigate("#/rules/overview");
    return true;
  }
  if (action === "rules-discard") {
    ctx.ui.dialog = { kind: "discard" };
    ctx.render();
    return true;
  }
  const add = groupAfter(action, "rules-add:");
  if (add) {
    openRuleDialog(ctx, add);
    return true;
  }
  const addStatic = groupAfter(action, "rules-add-static:");
  if (addStatic) {
    openRuleDialog(ctx, addStatic, undefined, true);
    return true;
  }
  const batch = groupAfter(action, "rules-batch:");
  if (batch) {
    openBatch(ctx, batch);
    return true;
  }
  const edit = targetAfter(action, "rules-edit:");
  if (edit) {
    const rule = findRule(ctx.archive(), edit.group, edit.id);
    if (rule) openRuleDialog(ctx, edit.group, rule);
    return true;
  }
  const remove = targetAfter(action, "rules-remove:");
  if (remove) {
    const rule = findRule(ctx.archive(), remove.group, remove.id);
    if (rule) {
      ctx.ui.dialog = { kind: "remove", group: remove.group, rule };
      ctx.render();
    }
    return true;
  }
  const confirm = targetAfter(action, "rules-confirm-remove:");
  if (confirm) {
    removeConfirm(ctx, confirm.group, confirm.id);
    return true;
  }
  return false;
}

/** Handles one form submit (Enter in a field included). Returns true when handled. */

export function handleRulesSubmit(
  action: string,
  _form: HTMLFormElement,
  ctx: RulesShellContext,
): boolean {
  if (action === "rule-form-submit") {
    submitRuleForm(ctx);
    return true;
  }
  if (action === "batch-form-submit") {
    submitBatchForm(ctx);
    return true;
  }
  return false;
}

/** Handles an input/change event on a rule form field or batch field. */

export function handleRulesInput(
  action: string,
  el: HTMLInputElement | HTMLTextAreaElement,
  ctx: RulesShellContext,
): boolean {
  if (action === "workflow-outcome") {
    ctx.overview.outcome = el.value as CapabilityPageState["overview"]["outcome"];
    ctx.render();
    return true;
  }
  switch (action) {
    case "rule-field": {
      const form = ctx.ui.form;
      const field = el.dataset.field;
      if (!form || !field) return true;
      form.fields = { ...form.fields, [field]: el.value };
      form.error = false;
      ctx.render();
      return true;
    }
    case "rule-toggle-looping": {
      const form = ctx.ui.form;
      if (!form || !(el instanceof HTMLInputElement)) return true;
      form.fields = { ...form.fields, looping: String(el.checked) };
      form.error = false;
      ctx.render();
      return true;
    }
    case "rule-toggle-mode": {
      const form = ctx.ui.form;
      if (!form || !(el instanceof HTMLInputElement)) return true;
      form.fields = {
        ...form.fields,
        mode: el.dataset.mode ?? (el.checked ? "fullClone" : "normal"),
      };
      form.error = false;
      ctx.render();
      return true;
    }
    case "rule-uid": {
      const form = ctx.ui.form;
      if (!form) return true;
      form.fields = { ...form.fields, uidScheme: el.value };
      form.error = false;
      ctx.render();
      return true;
    }
    case "batch-field": {
      const batch = ctx.ui.batch;
      if (!batch) return true;
      batch.text = el.value;
      batch.rejected = false;
      ctx.render();
      return true;
    }
    case "batch-toggle-looping": {
      const batch = ctx.ui.batch;
      if (!batch || !(el instanceof HTMLInputElement)) return true;
      batch.looping = el.checked;
      ctx.render();
      return true;
    }
    case "batch-uid": {
      const batch = ctx.ui.batch;
      if (!batch) return true;
      batch.uid = el.value;
      ctx.render();
      return true;
    }
    default:
      return false;
  }
}
