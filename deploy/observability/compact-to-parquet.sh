#!/usr/bin/env bash
# Compact Hive-partitioned HXWAF JSONL(.zst) observability partitions into Zstd Parquet
# and enforce TTL retention across access and security_ocsf directories.
set -euo pipefail

OBS_DIR="${HXWAF_OBS_DATA_DIR:-/var/lib/hxwaf/observability}"
ACCESS_RETENTION_DAYS="${ACCESS_RETENTION_DAYS:-30}"
SECURITY_RETENTION_DAYS="${SECURITY_RETENTION_DAYS:-90}"
DRY_RUN=0
COMPACT_CURRENT_HOUR=0
PRUNE_SOURCE=0

usage() {
  cat <<'EOF'
Usage: compact-to-parquet.sh [OPTIONS]

Options:
  --dry-run               Print planned compactions and TTL deletions without modifying files
  --compact-current-hour  Also compact the active UTC hour partition (default skips it)
  --prune-source          Remove source .jsonl* files after atomic Parquet write succeeds
  -h, --help              Show this help message

Environment:
  HXWAF_OBS_DATA_DIR      Base observability directory (default: /var/lib/hxwaf/observability)
  ACCESS_RETENTION_DAYS   Retention days for access logs (default: 30)
  SECURITY_RETENTION_DAYS Retention days for security_ocsf (default: 90)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --compact-current-hour)
      COMPACT_CURRENT_HOUR=1
      shift
      ;;
    --prune-source)
      PRUNE_SOURCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! command -v duckdb >/dev/null 2>&1; then
  echo "error: duckdb CLI not found in PATH" >&2
  exit 1
fi

if [[ "$OBS_DIR" == *"'"* || "$OBS_DIR" == *'"'* || "$OBS_DIR" == *'`'* || "$OBS_DIR" == *';'* || "$OBS_DIR" == *$'\n'* || "$OBS_DIR" == *$'\r'* ]]; then
  echo "error: HXWAF_OBS_DATA_DIR contains unsafe SQL/shell characters" >&2
  exit 1
fi

CURRENT_TMP=""
cleanup_tmp() {
  if [[ -n "${CURRENT_TMP:-}" && -f "${CURRENT_TMP:-}" ]]; then
    rm -f "$CURRENT_TMP"
  fi
}
trap cleanup_tmp EXIT

if ! [[ "$ACCESS_RETENTION_DAYS" =~ ^[0-9]+$ ]] || ! [[ "$SECURITY_RETENTION_DAYS" =~ ^[0-9]+$ ]]; then
  echo "error: retention days must be non-negative integers" >&2
  exit 1
fi

utc_cutoff_date() {
  local days="$1"
  if date -u -d "-${days} days" +%Y-%m-%d >/dev/null 2>&1; then
    date -u -d "-${days} days" +%Y-%m-%d
  elif date -u -v-"${days}"d +%Y-%m-%d >/dev/null 2>&1; then
    date -u -v-"${days}"d +%Y-%m-%d
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import datetime; print((datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=${days})).strftime('%Y-%m-%d'))"
  else
    echo "error: unable to compute UTC cutoff date" >&2
    exit 1
  fi
}

CURRENT_UTC_DT="dt=$(date -u +%Y-%m-%d)"
CURRENT_UTC_HR="hr=$(date -u +%H)"

compact_dataset() {
  local kind="$1"       # access | security_ocsf
  local out_kind="$2"   # access_parquet | security_ocsf_parquet
  local src_root="${OBS_DIR}/${kind}"
  local dst_root="${OBS_DIR}/${out_kind}"

  if [[ ! -d "$src_root" ]]; then
    return 0
  fi

  local dt_dir dt_name hr_dir hr_name
  for dt_dir in "$src_root"/dt=*; do
    [[ -d "$dt_dir" ]] || continue
    dt_name="$(basename "$dt_dir")"
    if ! [[ "$dt_name" =~ ^dt=[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
      continue
    fi

    for hr_dir in "$dt_dir"/hr=*; do
      [[ -d "$hr_dir" ]] || continue
      hr_name="$(basename "$hr_dir")"
      if ! [[ "$hr_name" =~ ^hr=[0-9]{2}$ ]]; then
        continue
      fi

      if [[ "$COMPACT_CURRENT_HOUR" -eq 0 ]] && [[ "$dt_name" == "$CURRENT_UTC_DT" ]] && [[ "$hr_name" == "$CURRENT_UTC_HR" ]]; then
        echo "[skip] active UTC hour partition: ${kind}/${dt_name}/${hr_name}"
        continue
      fi

      shopt -s nullglob
      local files=("$hr_dir"/*.jsonl*)
      shopt -u nullglob
      if [[ ${#files[@]} -eq 0 ]]; then
        continue
      fi

      local out_dir="${dst_root}/${dt_name}/${hr_name}"
      local base_file="${out_dir}/part.parquet"
      local out_file="$base_file"
      local glob_path="${hr_dir}/*.jsonl*"

      if [[ "$PRUNE_SOURCE" -eq 0 && -f "$base_file" ]]; then
        local has_newer=0
        local src_f
        for src_f in "${files[@]}"; do
          if [[ "$src_f" -nt "$base_file" ]]; then
            has_newer=1
            break
          fi
        done
        if [[ "$has_newer" -eq 0 ]]; then
          echo "[skip] up-to-date: ${kind}/${dt_name}/${hr_name}"
          continue
        fi
      elif [[ "$PRUNE_SOURCE" -eq 1 && -f "$base_file" ]]; then
        local stamp
        stamp="$(date -u +%Y%m%dT%H%M%SZ)"
        out_file="${out_dir}/part-${stamp}-$$.parquet"
        local seq=1
        while [[ -e "$out_file" ]]; do
          out_file="${out_dir}/part-${stamp}-$$-${seq}.parquet"
          seq=$((seq + 1))
        done
      fi

      local tmp_file="${out_file}.tmp"

      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] compact ${glob_path} -> ${out_file}"
        continue
      fi

      mkdir -p "$out_dir"
      rm -f "$tmp_file"
      CURRENT_TMP="$tmp_file"

      if [[ "$kind" == "access" ]]; then
        duckdb -batch -dark-mode -c "
          COPY (
            SELECT
              ts_ms, request_id, traceparent, peer_ip, client_ip, cdn_vendor,
              host, method, path, status, action, reason, upstream,
              duration_us, fail_open, policy_version, matched_rules
            FROM read_json(
              '${glob_path}',
              format = 'newline_delimited',
              hive_partitioning = false,
              ignore_errors = true,
              columns = {
                ts_ms: 'UBIGINT',
                request_id: 'VARCHAR',
                traceparent: 'VARCHAR',
                peer_ip: 'VARCHAR',
                client_ip: 'VARCHAR',
                cdn_vendor: 'VARCHAR',
                host: 'VARCHAR',
                method: 'VARCHAR',
                path: 'VARCHAR',
                status: 'USMALLINT',
                action: 'VARCHAR',
                reason: 'VARCHAR',
                upstream: 'VARCHAR',
                duration_us: 'UBIGINT',
                fail_open: 'BOOLEAN',
                policy_version: 'UBIGINT',
                matched_rules: 'VARCHAR[]'
              }
            )
            WHERE ts_ms IS NOT NULL
          ) TO '${tmp_file}' (FORMAT PARQUET, COMPRESSION ZSTD);
        "
      else
        duckdb -batch -dark-mode -c "
          COPY (
            SELECT *
            FROM read_json_auto(
              '${glob_path}',
              format = 'newline_delimited',
              hive_partitioning = false,
              ignore_errors = true
            )
          ) TO '${tmp_file}' (FORMAT PARQUET, COMPRESSION ZSTD);
        "
      fi

      mv -f "$tmp_file" "$out_file"
      CURRENT_TMP=""
      echo "[ok] compacted ${kind}/${dt_name}/${hr_name} -> ${out_file}"

      if [[ "$PRUNE_SOURCE" -eq 1 ]]; then
        rm -f "${files[@]}"
        echo "[ok] pruned source JSONL files in ${kind}/${dt_name}/${hr_name}"
      fi
    done
  done
}

prune_ttl() {
  local sub_dir="$1"
  local retention_days="$2"
  local root="${OBS_DIR}/${sub_dir}"
  if [[ ! -d "$root" ]]; then
    return 0
  fi

  local cutoff
  cutoff="$(utc_cutoff_date "$retention_days")"

  local dt_dir dt_name dt_val
  for dt_dir in "$root"/dt=*; do
    [[ -d "$dt_dir" ]] || continue
    dt_name="$(basename "$dt_dir")"
    if ! [[ "$dt_name" =~ ^dt=([0-9]{4}-[0-9]{2}-[0-9]{2})$ ]]; then
      continue
    fi
    dt_val="${BASH_REMATCH[1]}"
    if [[ "$dt_val" < "$cutoff" ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] ttl delete expired partition ${dt_dir} (cutoff=${cutoff})"
      else
        rm -rf "$dt_dir"
        echo "[ok] ttl deleted expired partition ${dt_dir} (cutoff=${cutoff})"
      fi
    fi
  done
}

prune_ttl "access" "$ACCESS_RETENTION_DAYS"
prune_ttl "access_parquet" "$ACCESS_RETENTION_DAYS"
prune_ttl "security_ocsf" "$SECURITY_RETENTION_DAYS"
prune_ttl "security_ocsf_parquet" "$SECURITY_RETENTION_DAYS"

compact_dataset "access" "access_parquet"
compact_dataset "security_ocsf" "security_ocsf_parquet"
