/* Archive document: schema, validation, diff, save. */

import { LosslessNumber, parse, stringify } from "lossless-json";
import type { Message } from "../i18n/messages";
import { ArchiveCommandError } from "../transport/archive";
import type { ArchiveBridge, SavedArchive } from "../transport/archive";

export const archiveLimit = 128 * 1024;
const ruleLimit = 128;
const depthLimit = 64;
const changeLimit = 500;
const encoder = new TextEncoder();
export const settingsKeys = ["hideMounts", "logging", "avcSpoof"] as const;
export const versionTwoKeys = [
  "settings",
  "uname",
  "cmdline",
  "lkm",
  "automatic",
] as const;
export type Json =
  | null
  | boolean
  | string
  | LosslessNumber
  | Json[]
  | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };
type FormatStatus = "valid" | "invalid" | "unknown";
type ArchiveInspection = {
  readonly text: string;
  readonly bytes: Uint8Array;
  readonly schema?: string;
  readonly keys: string[];
  readonly value: JsonObject;
  readonly ambiguous: boolean;
  readonly formatStatus: FormatStatus;
  readonly ruleCount?: number;
  readonly unknownFields: string[];
  readonly unrepresentable: boolean;
};
type ArchivePreview =
  | (ArchiveInspection & { error?: never })
  | (Partial<Record<keyof ArchiveInspection, never>> & {
      error: "archiveTooLarge" | "archiveInvalid" | "archiveUnreadable";
    });

export const ruleGroups = ["paths", "maps", "kstats", "redirects"] as const;
const ruleKeys = {
  paths: new Set(["id", "path", "looping"]),
  maps: new Set(["id", "path"]),
  kstats: new Set(["id", "path", "mode", "static"]),
  redirects: new Set(["id", "path", "destination", "uidScheme"]),
};
const staticKinds: ReadonlyMap<string, readonly [string, bigint]> = new Map([
  ["inode", ["u64", 18446744073709551615n]],
  ["device", ["u64", 18446744073709551615n]],
  ["links", ["u64", 4294967295n]],
  ["size", ["nonnegative", 9223372036854775807n]],
  ["blocks", ["nonnegative", 9223372036854775807n]],
  ["blockSize", ["nonnegative", 9223372036854775807n]],
  ["atimeSeconds", ["signed", 9223372036854775807n]],
  ["mtimeSeconds", ["signed", 9223372036854775807n]],
  ["ctimeSeconds", ["signed", 9223372036854775807n]],
  ["atimeNanoseconds", ["nanoseconds", 999999999n]],
  ["mtimeNanoseconds", ["nanoseconds", 999999999n]],
  ["ctimeNanoseconds", ["nanoseconds", 999999999n]],
] as const);

export function object(value: unknown): value is JsonObject {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    !(value instanceof LosslessNumber)
  );
}

function number(value: unknown): value is LosslessNumber {
  return value instanceof LosslessNumber;
}

function id(value: unknown) {
  return (
    typeof value === "string" &&
    /[^\p{White_Space}]/u.test(value) &&
    encoder.encode(value).length <= 128 &&
    !/\p{Cc}/u.test(value)
  );
}

export function path(value: unknown) {
  return (
    typeof value === "string" &&
    value.startsWith("/") &&
    value !== "/" &&
    encoder.encode(value).length < 256 &&
    !/[\p{White_Space}\p{Cc}]/u.test(value) &&
    !value.includes("//") &&
    !value.split("/").some((part) => part === "." || part === "..")
  );
}

export const staticFields = Array.from(staticKinds.keys());

export function validStaticField(key: string, value: string) {
  const spec = staticKinds.get(key);
  return Boolean(spec && timedNumber(value, spec));
}

function timedNumber(value: unknown, spec: readonly [string, bigint]) {
  if (typeof value !== "string" || !/^(0|-?[1-9]\d*)$/.test(value))
    return false;
  const parsed = BigInt(value);
  if (spec[0] === "signed")
    return parsed >= -9223372036854775808n && parsed <= spec[1];
  return parsed >= 0n && parsed <= spec[1];
}

function staticKstat(value: unknown) {
  if (!object(value)) return false;
  let known = 0;
  for (const [key, field] of Object.entries(value)) {
    const spec = staticKinds.get(key);
    if (!spec) continue;
    known++;
    if (!timedNumber(field, spec)) return false;
  }
  return known > 0;
}

function validRule(
  group: (typeof ruleGroups)[number],
  value: Json,
  unknowns: Set<string>,
) {
  if (!object(value) || !id(value.id) || !path(value.path)) return false;
  for (const key of Object.keys(value))
    if (!ruleKeys[group].has(key)) unknowns.add(`${group}.${key}`);
  if (group === "paths") return typeof value.looping === "boolean";
  if (group === "maps") return true;
  if (group === "kstats") {
    if (value.mode === "normal" || value.mode === "fullClone")
      return value.static === undefined;
    return value.mode === "static" && staticKstat(value.static);
  }
  return (
    path(value.destination) &&
    value.destination !== value.path &&
    number(value.uidScheme) &&
    /^[0-4]$/.test(value.uidScheme.value)
  );
}

function validList(
  value: Json | undefined,
  limit: number,
  valid: (entry: string) => boolean,
) {
  if (value === undefined) return true;
  if (
    !Array.isArray(value) ||
    value.length > limit ||
    new Set(value).size !== value.length
  )
    return false;
  let size = 0;
  return value.every((entry) => {
    if (typeof entry !== "string" || !valid(entry)) return false;
    size += encoder.encode(entry).length + 1;
    return size <= 65535;
  });
}

export function validText(value: unknown, limit: number, multiline = false) {
  return (
    typeof value === "string" &&
    /[^\p{White_Space}]/u.test(value) &&
    encoder.encode(value).length < limit &&
    !/\p{Cc}/u.test(multiline ? value.replace(/[\n\t]/g, "") : value)
  );
}

function validSettings({
  settings,
  uname,
  cmdline,
  lkm,
  automatic,
}: JsonObject) {
  return (
    (automatic === undefined || typeof automatic === "boolean") &&
    (settings === undefined ||
      (object(settings) &&
        settingsKeys.every(
          (key) => settings[key] == null || typeof settings[key] === "boolean",
        ) &&
        validList(
          settings.priorityUidFilter,
          65535,
          (entry) =>
            entry.length > 0 &&
            entry.length <= 255 &&
            !/[^A-Za-z0-9._]/.test(entry) &&
            entry !== "." &&
            entry !== "..",
        ))) &&
    (uname == null ||
      (object(uname) &&
        validText(uname.release, 65) &&
        validText(uname.version, 65))) &&
    (cmdline == null || cmdline === "" || validText(cmdline, 8192, true)) &&
    (lkm === undefined ||
      (object(lkm) &&
        validList(
          lkm.hiddenModules,
          16,
          (entry) =>
            entry.length > 0 &&
            entry.length <= 63 &&
            !/[^A-Za-z0-9_]/.test(entry),
        ) &&
        validList(lkm.mountPrefixes, 8, path)))
  );
}

function inspectRules(value: JsonObject): {
  status: FormatStatus;
  count?: number;
  unknown: string[];
} {
  const rules = value.rules;
  if (!object(rules)) return { status: "invalid", unknown: [] };
  const entries = ruleGroups.flatMap((group) =>
    Array.isArray(rules[group])
      ? (rules[group] as Json[]).map((entry) => ({ entry, group }))
      : [],
  );
  if (
    ruleGroups.some((group) => !Array.isArray(rules[group])) ||
    entries.length > ruleLimit
  )
    return { status: "invalid", unknown: [] };
  const ids = new Set<string>();
  const identities = new Set<string>();
  const unknown = new Set<string>();
  for (const { entry, group } of entries) {
    if (!validRule(group, entry, unknown))
      return { status: "invalid", unknown: [] };
    const rule = entry as JsonObject;
    if (ids.has(rule.id as string)) return { status: "invalid", unknown: [] };
    const identity = `${group}\0${rule.path as string}`;
    if (identities.has(identity)) return { status: "invalid", unknown: [] };
    ids.add(rule.id as string);
    identities.add(identity);
  }
  return {
    status: "valid",
    count: entries.length,
    unknown: Array.from(unknown).sort(),
  };
}

export async function previewArchive(file: Blob): Promise<ArchivePreview> {
  if (file.size > archiveLimit) return { error: "archiveTooLarge" } as const;
  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(await file.arrayBuffer());
  } catch {
    return { error: "archiveUnreadable" } as const;
  }
  if (bytes.length > archiveLimit) return { error: "archiveTooLarge" } as const;
  try {
    if (
      bytes.length >= 3 &&
      bytes[0] === 0xef &&
      bytes[1] === 0xbb &&
      bytes[2] === 0xbf
    )
      return { error: "archiveInvalid" } as const;
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return inspectArchive(text);
  } catch {
    return { error: "archiveInvalid" } as const;
  }
}

export function inspectArchive(text: string): ArchivePreview {
  const bytes = encoder.encode(text);
  try {
    if (bytes.length > archiveLimit)
      return { error: "archiveTooLarge" } as const;
    if (text.startsWith("\uFEFF")) return { error: "archiveInvalid" } as const;
    const scan = scanArchive(text);
    if (scan.tooDeep) return { error: "archiveInvalid" } as const;
    let ambiguous = scan.duplicate;
    const value: unknown = parse(text, undefined, {
      onDuplicateKey: ({ newValue }) => {
        ambiguous = true;
        return newValue;
      },
    });
    if (!object(value)) return { error: "archiveInvalid" } as const;
    const schema =
      number(value.schema) && /^(0|[1-9]\d*)$/.test(value.schema.value)
        ? value.schema.value
        : undefined;
    const keys = Object.keys(value).sort();
    let formatStatus: FormatStatus = "unknown";
    let ruleCount: number | undefined;
    let unknownFields = keys.filter(
      (key) =>
        ![
          "format",
          "schema",
          "rules",
          ...(schema === "2" ? versionTwoKeys : []),
        ].includes(key),
    );
    if (value.format === "susfs-studio" && (schema === "1" || schema === "2")) {
      const inspection =
        schema === "2" && !validSettings(value)
          ? { status: "invalid" as const, unknown: [] }
          : inspectRules(value);
      formatStatus = inspection.status;
      ruleCount = inspection.count;
      unknownFields = unknownFields.concat(inspection.unknown).sort();
    }
    if (ambiguous) {
      formatStatus = "invalid";
      ruleCount = undefined;
    }
    return {
      text,
      bytes,
      schema,
      keys,
      value,
      ambiguous,
      unrepresentable: scan.unrepresentable,
      formatStatus,
      ruleCount,
      unknownFields: Array.from(new Set(unknownFields)),
    } as const;
  } catch {
    return { error: "archiveInvalid" } as const;
  }
}

export type Change = { path: string; kind: "added" | "removed" | "changed" };

export function compareArchives(base: JsonObject, candidate: JsonObject) {
  const changes: Change[] = [];
  let truncated = false;
  const add = (path: string, kind: Change["kind"]) => {
    if (changes.length < changeLimit) changes.push({ path, kind });
    else truncated = true;
  };
  const visit = (left: Json, right: Json, path: string, depth: number) => {
    if (truncated) return;
    if (depth > depthLimit) {
      truncated = true;
      return;
    }
    if (left instanceof LosslessNumber || right instanceof LosslessNumber) {
      if (
        !(left instanceof LosslessNumber) ||
        !(right instanceof LosslessNumber) ||
        left.value !== right.value
      )
        add(path, "changed");
      return;
    }
    if (Array.isArray(left) && Array.isArray(right)) {
      const length = Math.max(left.length, right.length);
      for (let index = 0; index < length && !truncated; index++) {
        const location = `${path}/${index}`;
        if (index >= left.length) add(location, "added");
        else if (index >= right.length) add(location, "removed");
        else
          visit(left[index] as Json, right[index] as Json, location, depth + 1);
      }
      return;
    }
    if (object(left) && object(right)) {
      for (const key of Array.from(
        new Set([...Object.keys(left), ...Object.keys(right)]),
      ).sort()) {
        if (truncated) break;
        const location = `${path}/${key.replace(/~/g, "~0").replace(/\//g, "~1")}`;
        if (!Object.hasOwn(left, key)) add(location, "added");
        else if (!Object.hasOwn(right, key)) add(location, "removed");
        else
          visit(
            (left as JsonObject)[key] as Json,
            (right as JsonObject)[key] as Json,
            location,
            depth + 1,
          );
      }
      return;
    }
    if (left !== right) add(path, "changed");
  };
  visit(base, candidate, "", 0);
  return { changes, truncated };
}

export function scanArchive(text: string): {
  duplicate: boolean;
  tooDeep: boolean;
  unrepresentable: boolean;
} {
  const stack: Array<Set<string> | null> = [];
  let duplicate = false;
  let unrepresentable = false;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (char === "{" || char === "[") {
      stack.push(char === "{" ? new Set() : null);
      if (stack.length > 64)
        return { duplicate, tooDeep: true, unrepresentable };
    } else if (char === "}" || char === "]") stack.pop();
    else if (char === '"') {
      const start = i++;
      while (i < text.length && text[i] !== '"') {
        if (text[i] === "\\") i++;
        i++;
      }
      let next = i + 1;
      while (next < text.length && /\s/.test(text[next] ?? "")) next++;
      const keys = stack.at(-1);
      if (text[next] === ":" && keys) {
        const key = JSON.parse(text.slice(start, i + 1)) as string;
        if (key === "__proto__") unrepresentable = true;
        if (keys.has(key)) duplicate = true;
        keys.add(key);
      }
    }
  }
  return { duplicate, tooDeep: false, unrepresentable };
}

const settingsNames = {
  hideMounts: "hide_mounts",
  logging: "logging",
  avcSpoof: "avc_spoof",
  priorityUidFilter: "priority_uid_filter",
} as const;
const lkmNames = {
  hiddenModules: "hidden_modules",
  mountPrefixes: "mount_prefixes",
};
const staticNames = {
  inode: "ino",
  device: "dev",
  links: "nlink",
  size: "size",
  blocks: "blocks",
  blockSize: "blksize",
  atimeSeconds: "atime_sec",
  atimeNanoseconds: "atime_nsec",
  mtimeSeconds: "mtime_sec",
  mtimeNanoseconds: "mtime_nsec",
  ctimeSeconds: "ctime_sec",
  ctimeNanoseconds: "ctime_nsec",
};

function requireShape(value: unknown, keys: readonly string[]): JsonObject {
  if (!object(value) || Object.keys(value).some((key) => !keys.includes(key)))
    throw new Error("Unsupported fields");
  return value;
}

function rename(
  value: unknown,
  names: Record<string, string>,
  importing: boolean,
): JsonObject {
  const pairs = Object.entries(names).map(([studio, external]) =>
    importing ? ([external, studio] as const) : ([studio, external] as const),
  );
  const source = requireShape(
    value,
    pairs.map(([from]) => from),
  );
  return Object.fromEntries(
    pairs.flatMap(([from, to]) =>
      Object.hasOwn(source, from) ? [[to, source[from] as Json]] : [],
    ),
  );
}

function uid(value: Json | undefined) {
  if (
    !(value instanceof LosslessNumber) ||
    !["0", "1", "2"].includes(value.value)
  )
    throw new Error("Unsupported redirect scope");
  return value;
}

function staticValues(value: unknown, importing: boolean) {
  if (importing) {
    const fields = rename(value, staticNames, true);
    return Object.fromEntries(
      Object.entries(fields).flatMap(([key, item]) => {
        if (item === null) return [];
        if (
          !(item instanceof LosslessNumber) ||
          !validStaticField(key, item.value)
        )
          throw new Error("Invalid static field");
        return [[key, item.value]];
      }),
    );
  }
  return Object.fromEntries(
    Object.entries(rename(value, staticNames, false)).map(([key, item]) => {
      if (typeof item !== "string") throw new Error("Invalid static field");
      return [key, new LosslessNumber(item)];
    }),
  );
}

export function importConfig(text: string) {
  try {
    if (new TextEncoder().encode(text).length > archiveLimit) return;
    const scan = scanArchive(text);
    if (scan.duplicate || scan.tooDeep || scan.unrepresentable) return;
    const root = requireShape(parse(text), [
      "schema",
      "automatic",
      "settings",
      "rules",
      "lkm",
    ]);
    const { schema, automatic } = root;
    if (
      !(schema instanceof LosslessNumber) ||
      !["1", "2"].includes(schema.value) ||
      typeof automatic !== "boolean" ||
      !Array.isArray(root.rules)
    )
      return;
    const allSettings = requireShape(root.settings, [
      ...Object.values(settingsNames),
      "uname",
      "cmdline",
    ]);
    const { uname, cmdline, priority_uid_filter, ...switches } = allSettings;
    if (uname != null) requireShape(uname, ["release", "version"]);
    const settings = rename(switches, settingsNames, true);
    if (priority_uid_filter != null)
      settings.priorityUidFilter = priority_uid_filter;
    const lkm = rename(root.lkm, lkmNames, true);
    if (!Array.isArray(lkm.hiddenModules) || !Array.isArray(lkm.mountPrefixes))
      return;
    const rules: Record<(typeof ruleGroups)[number], JsonObject[]> = {
      paths: [],
      maps: [],
      kstats: [],
      redirects: [],
    };
    for (const [index, value] of root.rules.entries()) {
      if (!object(value) || typeof value.path !== "string") return;
      const base = { id: `import-${index + 1}`, path: value.path };
      const keys = ["kind", "path"];
      switch (value.kind) {
        case "path":
          requireShape(value, [...keys, "looping"]);
          rules.paths.push({ ...base, looping: value.looping as Json });
          break;
        case "map":
          requireShape(value, keys);
          rules.maps.push(base);
          break;
        case "kstat":
          requireShape(value, [...keys, "full_clone"]);
          if (typeof value.full_clone !== "boolean") return;
          rules.kstats.push({
            ...base,
            mode: value.full_clone ? "fullClone" : "normal",
          });
          break;
        case "static_kstat":
          requireShape(value, [...keys, "fields"]);
          if (schema.value !== "2") return;
          rules.kstats.push({
            ...base,
            mode: "static",
            static: staticValues(value.fields, true),
          });
          break;
        case "redirect":
          requireShape(value, [...keys, "destination", "uid_scheme"]);
          rules.redirects.push({
            ...base,
            destination: value.destination as Json,
            uidScheme: uid(value.uid_scheme),
          });
          break;
        default:
          return;
      }
    }
    const result = stringify(
      {
        format: "susfs-studio",
        schema: 2,
        automatic,
        settings,
        uname: uname ?? null,
        cmdline: cmdline ?? null,
        lkm,
        rules,
      },
      undefined,
      2,
    );
    if (result && inspectArchive(result).formatStatus === "valid")
      return result;
  } catch {
    return;
  }
}

export function exportConfig(text: string) {
  try {
    const archive = inspectArchive(text);
    if (archive.formatStatus !== "valid" || archive.unrepresentable) return;
    const root = requireShape(archive.value, [
      "format",
      "schema",
      "rules",
      ...(archive.schema === "2"
        ? ["settings", "uname", "cmdline", "lkm", "automatic"]
        : []),
    ]);
    if (root.uname != null) requireShape(root.uname, ["release", "version"]);
    const settings = rename(root.settings ?? {}, settingsNames, false);
    const lkm = rename(root.lkm ?? {}, lkmNames, false);
    const groups = requireShape(root.rules, ruleGroups);
    const rules = ruleGroups.flatMap((group) =>
      (groups[group] as JsonObject[]).map((value): JsonObject => {
        const keys = ["id", "path"];
        const path = value.path as string;
        switch (group) {
          case "paths":
            requireShape(value, [...keys, "looping"]);
            return { kind: "path", path, looping: value.looping as Json };
          case "maps":
            requireShape(value, keys);
            return { kind: "map", path };
          case "kstats":
            requireShape(value, [...keys, "mode", "static"]);
            return value.mode === "static"
              ? {
                  kind: "static_kstat",
                  path,
                  fields: staticValues(value.static, false),
                }
              : { kind: "kstat", path, full_clone: value.mode === "fullClone" };
          case "redirects":
            requireShape(value, [...keys, "destination", "uidScheme"]);
            return {
              kind: "redirect",
              path,
              destination: value.destination as Json,
              uid_scheme: uid(value.uidScheme),
            };
          default:
            throw new Error("Unsupported rule group");
        }
      }),
    );
    const result = stringify(
      {
        schema: 2,
        automatic: root.automatic ?? false,
        settings: {
          hide_mounts: null,
          logging: null,
          avc_spoof: null,
          ...settings,
          uname: root.uname ?? null,
          cmdline: root.cmdline ?? null,
        },
        rules,
        lkm: { hidden_modules: [], mount_prefixes: [], ...lkm },
      },
      undefined,
      2,
    );
    if (result && new TextEncoder().encode(result).length <= archiveLimit)
      return result;
  } catch {
    return;
  }
}

export function archiveErrorMessage(error: unknown): Message {
  if (!(error instanceof ArchiveCommandError)) return "archiveCommandFailed";
  return (
    (
      {
        BUSY: "archiveBusy",
        REVISION_CONFLICT: "archiveConflict",
        RESULT_UNKNOWN: "archiveResultUnknown",
        STORE_CORRUPT: "archiveStoreCorrupt",
        STORE_UNTRUSTED: "archiveStoreUntrusted",
        DRAFT_MISSING: "archiveDraftMissing",
        STAGE_OPEN_FAILED: "archiveWriteFailed",
        STAGE_WRITE_FAILED: "archiveWriteFailed",
        STAGE_CLOSE_FAILED: "archiveWriteFailed",
        STAGE_UNAVAILABLE: "archiveWriteFailed",
        TIMEOUT: "archiveTimeout",
      } as Record<string, Message>
    )[error.code] ?? "archiveCommandFailed"
  );
}

export function hasArchiveWriter(archive?: ArchiveBridge) {
  return Boolean(
    archive?.writable && archive.prepare && archive.write && archive.save,
  );
}

/** Compare two archive documents by value: a provider may normalize whitespace when reading one back. */
export function sameArchiveText(left?: string, right?: string) {
  if (left === undefined || right === undefined) return false;
  if (left === right) return true;
  try {
    return stringify(parse(left)) === stringify(parse(right));
  } catch {
    return false;
  }
}

export async function writeArchive(
  archive: ArchiveBridge,
  base: SavedArchive,
  bytes: Uint8Array,
  action: "save" | "import" | "restore" = "save",
) {
  const commit = archive[action];
  if (!archive.writable || !archive.prepare || !archive.write || !commit)
    throw new ArchiveCommandError("STAGE_UNAVAILABLE");
  const stage = await archive.prepare();
  // A provider that reports the archive it is about to replace is authoritative, and a difference
  // is a conflict. One that reports nothing cannot be compared; the receipt still proves what
  // landed, and refusing every commit over an unreported field would break saving entirely.
  if (
    (stage.revision !== undefined && stage.revision !== base.revision) ||
    (stage.baseline !== undefined && stage.baseline !== base.text)
  )
    throw new ArchiveCommandError("REVISION_CONFLICT", true);
  await archive.write(stage.uploadPath, bytes);
  // A plan is a preview of what applying the document would do, and not every provider can build
  // one. It must not block the commit: the receipt and the read-back are what make the save
  // verifiable, and without a plan the panel simply offers no apply step.
  const plan = archive.plan
    ? await archive.plan(stage.token).catch(() => undefined)
    : undefined;
  const receipt = await commit(stage.token);
  return { receipt, plan };
}
