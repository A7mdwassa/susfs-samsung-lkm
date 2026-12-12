#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# What the entry-point scripts share: the KMI selector, the unloader and the status line.
#
# Tagged one-line notices.  The scripts also log to load.log, but everything else in that
# file comes from the kernel and dmesg; a fixed 3-letter tag is what makes a line ours.
say() { echo "susfs: $*"; }
say_fail() { echo "susfs[!]: $*"; }

#
# ksud maps a stage straight onto "<stage>.sh", so the file count is fixed; only the logic inside
# them can be shared.

# A packaged `kmi_override` forces one KMI instead of matching the release string.  Its value is the
# file's first line with CR and surrounding blanks trimmed; a missing or empty file means "no
# override" and returns 1 with empty output, which is the normal automatic path, not an error.
kmi_override_value() {
  f="$1/kmi_override"
  [ -f "$f" ] || return 1
  # Only the ends are trimmed: an inner character is part of the value, and silently repairing it
  # would select a KMI the operator never named.
  v=$(head -n 1 "$f" 2>/dev/null | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  [ -n "$v" ] || return 1
  echo "$v"
}

# The forced KMI, when this module ships its .ko.  An override that names nothing packaged is a
# packaging mistake, so it warns rather than falling back in silence; the caller then decides
# whether to refuse (install) or to detect (load).
select_kmi_override() {
  v=$(kmi_override_value "$1") || return 1
  [ -f "$1/lib/susfs_samsung_lkm-$v.ko" ] || {
    say_fail "kmi_override '$v' is not packaged; using automatic KMI detection"
    return 1
  }
  echo "$v"
  return 0
}

# Pick the packaged KMI ("$2/kmis", one <android-os>-<kver> per line) whose version the running
# release starts with.  The patch level is parsed before any tag so a "-vendor" suffix cannot be
# swallowed by a glob: the loader may patch vermagic, so a wrong pick would look like a success.
#
select_kmi() {
  rel="$1"
  while IFS= read -r kmi; do
    [ -n "$kmi" ] || continue
    os="${kmi%-*}"
    kver="${kmi#*-}"
    case "$rel" in
      "$kver".*) ;;
      *) continue ;;
    esac
    # $rel is guaranteed to start with "<kver>." now, so these expansions strip it.
    patch="${rel#"$kver".}"
    tag="${patch#*-}"
    patch="${patch%%-*}"
    case "$patch" in
      ''|*[!0-9]*) continue ;;
    esac
    case "$tag" in
      "$os" | "$os"-*) echo "$kmi"; return 0 ;;
    esac
  done < "$2/kmis"
  # Fallback for a release that keeps the GKI version but carries no Android tag: allowed only when
  # exactly one KMI matches, since a version shared by two is a guess.  Case-insensitive on
  # purpose - the strict match above would have accepted a differently-cased tag.
  case "$rel" in
    *[Aa][Nn][Dd][Rr][Oo][Ii][Dd][0-9]*) return 1 ;;
  esac
  match=""
  n=0
  while IFS= read -r kmi; do
    [ -n "$kmi" ] || continue
    kver="${kmi#*-}"
    case "$rel" in
      "$kver".*) ;;
      *) continue ;;
    esac
    patch="${rel#"$kver".}"
    patch="${patch%%-*}"
    case "$patch" in
      ''|*[!0-9]*) continue ;;
    esac
    match="$kmi"
    n=$((n + 1))
  done < "$2/kmis"
  [ "$n" = 1 ] && { echo "$match"; return 0; }
  return 1
}

# Only remove the instance this module loaded.  The ko echoes back the `owner_nonce=` it was given
# and that is the module id, not the path: `$0`-derived paths differ between a direct call, a
# sourced file and the trampoline, and a mismatch would turn "disable" into "does nothing".
unload() {
  # An empty id or an unset MODDIR means we cannot tell who loaded it; removing it is then the
  # safer behaviour.
  me=${MODDIR_BASENAME:-${MODDIR##*/}}
  owner=$(sed -n 's/^owner=//p' /proc/susfs_status 2>/dev/null)
  if [ -n "$me" ] && [ -n "$owner" ] && [ "$owner" != "none" ] && [ "$owner" != "$me" ]; then
    echo "susfs_samsung_lkm was loaded by $owner, not $me - leaving it loaded"
    return 0
  fi
  rmmod susfs_samsung_lkm 2>/dev/null ||
    { [ -x /data/adb/ksu/bin/busybox ] && /data/adb/ksu/bin/busybox rmmod susfs_samsung_lkm 2>/dev/null; }
}

# Run susfs_probe once per shell and remember the exit code: a boot walks the probe up to
# four times (before the load, after it, from status_refresh, from the unload trampoline).
probe_once() {
  [ -n "${SUSFS_PROBE_RC:-}" ] && return "$SUSFS_PROBE_RC"
  "$MODDIR/bin/susfs_probe" >/dev/null 2>&1
  SUSFS_PROBE_RC=$?
  return "$SUSFS_PROBE_RC"
}

# ---- rule import ---------------------------------------------------------------------
#
# ksud owns /data/adb/ksu/finasu-susfs/config.json (serde_json::to_vec_pretty, 4-space
# indent) and rejects unknown fields, so a rule written straight into a proc node lives
# only until the next `ksud susfs apply`.  This merges the module-side list into that
# file's `rules` array instead - the permanent-merge half of ReSuSFS's
# `--apply-<feature> <file>`, without adopting a second config format.
#
# Usage: susfs_import_rules <file>
#   file: one rule per line - `add <path>` or `add_loop <path>`.  `#`-lines and blanks
#   are skipped.  Duplicate paths already present in the config are skipped; the file
#   is only rewritten when something actually changed, and never left half-written.
susfs_import_rules() {
  src=$1
  dst=${SUSFS_KSUD_CONFIG:-/data/adb/ksu/finasu-susfs/config.json}
  [ -r "$src" ] || { say_fail "import: cannot read $src"; return 1; }
  [ -r "$dst" ] || { say_fail "import: $dst not found; run ksud susfs apply once first"; return 1; }
  T=$(mktemp -d "${SUSFS_TMPDIR:-/data/local/tmp}"/susfs-import.XXXXXX) || { say_fail "import: no temp space"; return 1; }
  # The three edits happen on a copy; the rename is atomic so a crash leaves the original.
  cp "$dst" "$T/config.json" || { rm -rf "$T"; say_fail "import: copy failed"; return 1; }
  susfs_import_extract_rules "$T/config.json" > "$T/existing.paths" \
    || { rm -rf "$T"; say_fail "import: rules array not found or not in the expected shape"; return 1; }
  n=0
  while IFS= read -r line; do
    case "$line" in
      ''|'#'*) continue ;;
      'add '*|'add_loop '*)
        mode=${line%% *}
        pth=${line#* }
        ;;
      *) rm -rf "$T"; say_fail "import: unrecognized line: $line"; return 1 ;;
    esac
    case "$pth" in
      ''|*[!/A-Za-z0-9._-]*) rm -rf "$T"; say_fail "import: bad path: $pth"; return 1 ;;
    esac
    grep -Fqx -- "$pth" "$T/existing.paths" && continue
    susfs_import_append "$T/config.json" "$mode" "$pth" \
      || { rm -rf "$T"; say_fail "import: append failed for $pth"; return 1; }
    n=$((n + 1))
  done < "$src"
  if [ "$n" -gt 0 ]; then
    # Validate by the only parser that matters: a config ksud cannot read is worse than none.
    cp "$T/config.json" "$dst.new" && mv -f "$dst.new" "$dst" \
      || { rm -rf "$T"; say_fail "import: install failed"; return 1; }
    say "import: $n rule(s) merged into $dst"
  else
    say "import: nothing new to merge"
  fi
  rm -rf "$T"
  return 0
}

# Print the `path` field of every rule in the config, one per line.  The pretty format is
# fixed by ksud's serializer, and a file that does not match it is refused (not repaired):
# guessing at a JSON shape in awk is how config files get eaten.
# An empty array is serialized as `"rules": [],` on one line - that is valid too.
susfs_import_extract_rules() {
  grep -n '"rules": \[' "$1" >/dev/null 2>&1 || return 1
  grep -q '^  "rules": \[\],$' "$1" && return 0
  awk '
    /"rules": \[/ { in_rules = 1; next }
    in_rules && /^  \],?$/ { in_rules = 0 }
    in_rules { print }
  ' "$1" > "$1.rules".tmp; awk_rc=$?
  sed -n 's/.*"path": "\([^"]*\)".*/\1/p' "$1.rules".tmp
  rm -f "$1.rules".tmp
  [ "$awk_rc" -eq 0 ] || return 1
  return 0
}

# Append one rule object inside the rules array, in the same pretty shape the file uses.
susfs_import_append() {
  file=$1 mode=$2 pth=$3
  # `looping` only exists on path rules; a map rule would be rejected by ksud's parser.
  if [ "$mode" = add_loop ]; then
    obj='    { "kind": "path", "path": "'$pth'", "looping": true }'
  else
    obj='    { "kind": "path", "path": "'$pth'", "looping": false }'
  fi
  if grep -q '^  "rules": \[\],$' "$file"; then
    awk -v obj="$obj" '
      /^  "rules": \[\],$/ { print "  \"rules\": ["; print obj; print "  ],"; next }
      { print }
    ' "$file" > "$file.new" && mv -f "$file.new" "$file"
  else
    # Non-empty: append at the end, before the closing `],` line, and give the
    # object above a comma if it lacks one.  Insert-at-top cannot know whether the
    # previous first object ends in a comma; appending at the end only ever adds one.
    awk -v obj="$obj" '
      /"rules": \[/ { in_rules = 1; print; next }
      in_rules && /^  \],?$/ {
        if (held != "") {
          if (held !~ /,$/) print held ","
          else print held
        }
        print obj
        print
        in_rules = 0
        next
      }
      in_rules {
        if (held != "") print held
        held = $0
        next
      }
      { print }
    ' "$file" > "$file.new" && mv -f "$file.new" "$file"
  fi
}

# ---- the status line ---------------------------------------------------------------
#
# Only the bracket of module.prop's description is rewritten; the text after it is the module's
# introduction.  The bracket is a Steins;Gate worldline, i.e. which one the module is on.

# One state's text.
status_text() {
  case "$1" in
    shifting)   printf '%s' 'Worldline Shifting...' ;;
    dead)       printf '%s' '< 0%' ;;
    not_loaded) printf '%s' '0.571024%' ;;
    partial)    printf '%s' '0.409431%' ;;
    inert)      printf '%s' '0.456903%' ;;
    table)      printf '%s' '1.130205%' ;;
    full)       printf '%s' '1.048596%' ;;
    *)          return 1 ;;
  esac
}

# Write one of those states.  An unknown key falls back to the shifting text, which is the one
# answer that is never a lie: it says "not settled", not "ready".
set_state() {
  t=$(status_text "$1") || t='Worldline Shifting...'
  set_status "$t"
}

# Write "description=[<state>] <introduction>" through a temp file + rename, so the manager never
# reads half a line.  The introduction is whatever follows the existing bracket.
set_status() {
  # `MODDIR=x . lib.sh` does not leave the variable visible to later functions; without this guard
  # that ordering mistake would write /module.prop.
  [ -n "${MODDIR:-}" ] || return 0
  p="$MODDIR/module.prop"
  # Otherwise the grep fails but the printf still lands, leaving a one-line module.prop.
  [ -f "$p" ] || return 0
  tmp="${p}.tmp.$$"
  intro=$(sed -n 's/^description=\[[^]]*\][[:space:]]*//p' "$p")
  # Only a description with no brackets at all is adopted whole.  "Stripped to empty" means the
  # brackets were all there was; taking the line there would nest the old value on every write.
  if [ -z "$intro" ] && ! grep -q '^description=\[' "$p"; then
    intro=$(sed -n 's/^description=//p' "$p")
  fi
  if [ -n "$intro" ]; then
    desc="[$1] $intro"
  else
    desc="[$1]"
  fi
  { grep -v '^description=' "$p"; printf 'description=%s\n' "$desc"; } > "$tmp" &&
    chmod 644 "$tmp" && mv -f "$tmp" "$p"
}

# The ladder, cheapest signal first:
#
#   disable/remove flag      -> dead          probe ok, 0 armed        -> not_loaded
#   probe absent, no log     -> shifting      probe ok, some armed     -> partial
#   probe absent, log kept   -> not_loaded    nothing readable         -> partial
#                                             armed carrier never ran  -> inert
#                                             all armed, not branch    -> table
#                                             all armed, branch        -> full
#
# An undeterminable state must never claim the top one: only a literal route=branch reaches full.
#
# `inert` is the one failure the counters above cannot express: the LSM carrier registered and
# the kernel never calls it, so every layer reports up while that half of the hiding does nothing.
status_refresh() {
  [ -n "${MODDIR:-}" ] || return 0

  # Not in the kernel and not waiting for a first load either.
  if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
    set_state dead
    return 0
  fi

  # susfs_probe: 0 = the protocol answers (the ko is in the kernel), 10 = provably absent,
  # anything else = cannot tell, which is treated as absent.
  if [ -x "$MODDIR/bin/susfs_probe" ] && ! probe_once; then
    # late-load.sh truncates load.log before deciding, so its presence means a load was attempted.
    if [ -e "$MODDIR/load.log" ]; then set_state not_loaded; else set_state shifting; fi
    return 0
  fi

  total=
  armed=
  route=
  denied=
  selfcheck=
  if [ -r /proc/susfs_status ]; then
    # One snapshot: separate reads could straddle a layer going down.
    st=$(cat /proc/susfs_status 2>/dev/null)
    total=$(printf '%s\n' "$st" | sed -n 's/^total=\([0-9][0-9]*\).*/\1/p' | head -n 1)
    armed=$(printf '%s\n' "$st" | sed -n 's/^total=[0-9][0-9]* armed=\([0-9][0-9]*\).*/\1/p' | head -n 1)
    route=$(printf '%s\n' "$st" | sed -n 's/^route=\([a-z][a-z]*\).*/\1/p' | head -n 1)
    # A carrier that declined leaves its layer up, so armed==total does not mean every carrier
    # answered; denied= is that count (see /proc/susfs_status).
    denied=$(printf '%s\n' "$st" | sed -n 's/^denied=\([0-9][0-9]*\).*/\1/p' | head -n 1)
    # Whether anything the module installed is ever called.  `ok`, `silent`, or `n/a` when the
    # check could not run at all.
    selfcheck=$(printf '%s\n' "$st" | sed -n 's/^lsm_hits=[0-9][0-9]* lsm_selfcheck=\(.*\)$/\1/p' | head -n 1)
    # Fields did not parse: empty both so the caller reports "cannot tell" instead of comparing
    # garbage as a number.
    case "$total$armed" in
      *[!0-9]*) total=; armed= ;;
    esac
  fi

  if [ -z "$total" ] || [ -z "$armed" ]; then
    # No status node (older ko).  sus_path's nodes only exist when it armed, the best signal left.
    if [ -r /proc/susfs_path ] && [ -r /proc/susfs_kstat ]; then
      set_state table
    else
      set_state partial
    fi
    return 0
  fi

  if [ "$armed" -eq 0 ]; then
    set_state not_loaded
    return 0
  fi

  if [ "$armed" -lt "$total" ]; then
    set_state partial
    return 0
  fi

  case "$denied" in ''|*[!0-9]*) denied=0 ;; esac
  if [ "$denied" -gt 0 ]; then
    set_state partial
    return 0
  fi

  # Only a literal `silent` degrades.  An older ko has no such line, and `n/a` means the check
  # could not run: both are "not measured", and neither may be reported as "not working".
  if [ "$selfcheck" = silent ]; then
    set_state inert
    return 0
  fi

  # Table route means the sys_call_table write went through, i.e. RKP was not detected.
  case "$route" in
    branch) set_state full ;;
    *)      set_state table ;;
  esac
}
