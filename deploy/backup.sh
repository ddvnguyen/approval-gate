#!/usr/bin/env bash
# Approval Gate backup script
# Usage: ./backup.sh [backup_dir]
# Default backup dir: /var/backups/approval-gate

set -euo pipefail

BACKUP_DIR="${1:-/var/backups/approval-gate}"
DB_PATH="${DB_PATH:-/opt/approval-gate/approval-gate.db}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="${BACKUP_DIR}/approval-gate_${TIMESTAMP}.db"

mkdir -p "$BACKUP_DIR"

if [ ! -f "$DB_PATH" ]; then
  echo "ERROR: Database not found at $DB_PATH" >&2
  exit 1
fi

# Use SQLite backup API for safe hot backup
if command -v sqlite3 &> /dev/null; then
  sqlite3 "$DB_PATH" ".backup '$BACKUP_FILE'"
else
  # Fallback: direct copy (service should be stopped for consistency)
  cp "$DB_PATH" "$BACKUP_FILE"
fi

echo "Backup created: $BACKUP_FILE"
ls -lh "$BACKUP_FILE"
