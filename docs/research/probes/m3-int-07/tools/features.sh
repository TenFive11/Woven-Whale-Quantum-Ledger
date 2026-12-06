#!/usr/bin/env bash
set -o pipefail
cargo metadata --locked --offline --format-version 1 | python3 -I "$1"
