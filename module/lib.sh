#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# What the entry-point scripts share: the KMI selector, the unloader and the status line.
#
# ksud maps a stage straight onto "<stage>.sh", so the file count is fixed; only the logic inside
# them can be shared.

# Pick the packaged KMI ("$2/kmis", one <android-os>-<kver> per line) whose version the running
# release starts with.  The patch level is parsed before any tag so a "-vendor" suffix cannot be
# swallowed by a glob: the loader may patch vermagic, so a wrong pick would look like a success.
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
    patch="${patch%-*}"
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
    patch="${patch%-*}"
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
#                                             all armed, not branch    -> table
#                                             all armed, branch        -> full
#
# An undeterminable state must never claim the top one: only a literal route=branch reaches full.
status_refresh() {
  [ -n "${MODDIR:-}" ] || return 0

  # Not in the kernel and not waiting for a first load either.
  if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
    set_state dead
    return 0
  fi

  # susfs_probe: 0 = the protocol answers (the ko is in the kernel), 10 = provably absent,
  # anything else = cannot tell, which is treated as absent.
  if [ -x "$MODDIR/bin/susfs_probe" ] && ! "$MODDIR/bin/susfs_probe" >/dev/null 2>&1; then
    # late-load.sh truncates load.log before deciding, so its presence means a load was attempted.
    if [ -e "$MODDIR/load.log" ]; then set_state not_loaded; else set_state shifting; fi
    return 0
  fi

  total=
  armed=
  route=
  if [ -r /proc/susfs_status ]; then
    # One snapshot: separate reads could straddle a layer going down.
    st=$(cat /proc/susfs_status 2>/dev/null)
    total=$(printf '%s\n' "$st" | sed -n 's/^total=\([0-9][0-9]*\).*/\1/p' | head -n 1)
    armed=$(printf '%s\n' "$st" | sed -n 's/^total=[0-9][0-9]* armed=\([0-9][0-9]*\).*/\1/p' | head -n 1)
    route=$(printf '%s\n' "$st" | sed -n 's/^route=\([a-z][a-z]*\).*/\1/p' | head -n 1)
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

  # Table route means the sys_call_table write went through, i.e. RKP was not detected.
  case "$route" in
    branch) set_state full ;;
    *)      set_state table ;;
  esac
}
