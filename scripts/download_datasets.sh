#!/usr/bin/env bash
#
# scripts/download_datasets.sh
#
# Reproducible download of the three public datasets used by the threat
# detection layer: CICIDS2017 (CNN), NSL-KDD (LSTM), and UNSW-NB15
# (planned follow-on / benchmark comparison — see DESIGN.md).
#
# All three datasets' upstream homes (unb.ca/cic, research.unsw.edu.au)
# gate the raw files behind a registration form or an AARNET CloudStor
# share link, neither of which is scriptable. Kaggle mirrors of all three
# are what the team actually trains against (see the CNN notebook's use
# of `chethuhn/network-intrusion-dataset`), so this script downloads via
# the Kaggle CLI. If you have direct access to the official archives
# instead, drop the extracted CSVs straight into data/raw/<dataset>/ and
# skip this script.
#
# Checksums: a fresh Kaggle dataset version has no publisher-issued
# checksum to verify against (Kaggle doesn't publish one). This script
# therefore uses trust-on-first-download: the first successful download
# of a dataset records its sha256 into scripts/checksums.txt, and every
# later run verifies against that recorded value. This catches silent
# corruption or an unexpected dataset version change on re-download; it
# does not substitute for verifying the archive against an
# authoritative source before you trust it for research results. Commit
# checksums.txt once your team has confirmed a download is good so
# everyone downloads byte-identical data.
#
# Usage:
#   scripts/download_datasets.sh [--dataset cicids2017|nslkdd|unswnb15|all]
#                                 [--output-dir data/raw]
#                                 [--force]
#
# Requires: kaggle CLI (`pip install kaggle`) configured with
# ~/.kaggle/kaggle.json (see https://www.kaggle.com/docs/api).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
CHECKSUMS_FILE="$SCRIPT_DIR/checksums.txt"

DATASET="all"
OUTPUT_DIR="$REPO_ROOT/data/raw"
FORCE=0

usage() {
    echo "Usage: $0 [--dataset cicids2017|nslkdd|unswnb15|all] [--output-dir DIR] [--force]"
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dataset) DATASET="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        --force) FORCE=1; shift ;;
        -h|--help) usage ;;
        *) echo "Unknown argument: $1"; usage ;;
    esac
done

if ! command -v kaggle >/dev/null 2>&1; then
    echo "ERROR: kaggle CLI not found. Install with: pip install kaggle" >&2
    echo "Then place your API token at ~/.kaggle/kaggle.json (see https://www.kaggle.com/docs/api)." >&2
    exit 1
fi

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

# Look up a recorded checksum for "<name>" in checksums.txt (format: "<name> <sha256>").
recorded_checksum() {
    local name="$1"
    [[ -f "$CHECKSUMS_FILE" ]] || return 1
    awk -v n="$name" '$1 == n {print $2; found=1} END {exit !found}' "$CHECKSUMS_FILE"
}

record_checksum() {
    local name="$1" sum="$2"
    touch "$CHECKSUMS_FILE"
    # Replace an existing entry for this dataset, or append a new one.
    grep -v "^$name " "$CHECKSUMS_FILE" > "$CHECKSUMS_FILE.tmp" 2>/dev/null || true
    mv "$CHECKSUMS_FILE.tmp" "$CHECKSUMS_FILE"
    echo "$name $sum" >> "$CHECKSUMS_FILE"
}

# download_dataset <name> <kaggle-slug> <dest-subdir>
download_dataset() {
    local name="$1" slug="$2" dest="$OUTPUT_DIR/$3"
    local zip_path="$OUTPUT_DIR/${name}.zip"

    mkdir -p "$OUTPUT_DIR" "$dest"

    if [[ -d "$dest" && -n "$(ls -A "$dest" 2>/dev/null)" && "$FORCE" -eq 0 ]]; then
        echo "[$name] already present at $dest (use --force to re-download); skipping."
        return 0
    fi

    echo "[$name] downloading Kaggle dataset '$slug'..."
    kaggle datasets download -d "$slug" -p "$OUTPUT_DIR" -o

    # kagglehub/kaggle CLI names the zip after the slug's dataset segment.
    local downloaded_zip
    downloaded_zip="$OUTPUT_DIR/$(basename "$slug").zip"
    if [[ ! -f "$downloaded_zip" ]]; then
        echo "ERROR: [$name] expected zip not found at $downloaded_zip" >&2
        exit 1
    fi
    if [[ "$downloaded_zip" != "$zip_path" ]]; then
        mv "$downloaded_zip" "$zip_path"
    fi

    local sum
    sum="$(sha256_of "$zip_path")"

    local expected
    if expected="$(recorded_checksum "$name")"; then
        if [[ "$sum" != "$expected" ]]; then
            echo "ERROR: [$name] checksum mismatch." >&2
            echo "  expected: $expected" >&2
            echo "  got:      $sum" >&2
            echo "  The Kaggle dataset version may have changed, or the download is corrupt." >&2
            echo "  Re-run with --force to accept and re-record the new checksum, if that's expected." >&2
            exit 1
        fi
        echo "[$name] checksum verified against scripts/checksums.txt."
    else
        record_checksum "$name" "$sum"
        echo "[$name] no prior checksum on record — recorded $sum as the trusted value."
        echo "  Commit scripts/checksums.txt once you've confirmed this download is good."
    fi

    echo "[$name] extracting to $dest..."
    python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$zip_path" "$dest"
    echo "[$name] done. Files:"
    find "$dest" -maxdepth 2 -type f | sed 's/^/    /'
}

case "$DATASET" in
    cicids2017)
        download_dataset "cicids2017" "chethuhn/network-intrusion-dataset" "cicids2017"
        ;;
    nslkdd)
        download_dataset "nslkdd" "hassan06/nslkdd" "nslkdd"
        ;;
    unswnb15)
        download_dataset "unswnb15" "mrwellsdavid/unsw-nb15" "unswnb15"
        ;;
    all)
        download_dataset "cicids2017" "chethuhn/network-intrusion-dataset" "cicids2017"
        download_dataset "nslkdd" "hassan06/nslkdd" "nslkdd"
        download_dataset "unswnb15" "mrwellsdavid/unsw-nb15" "unswnb15"
        ;;
    *)
        echo "Unknown --dataset '$DATASET' (expected cicids2017, nslkdd, unswnb15, or all)" >&2
        usage
        ;;
esac

echo "Done. Raw datasets are under $OUTPUT_DIR/. Next: scripts/preprocess.py"
