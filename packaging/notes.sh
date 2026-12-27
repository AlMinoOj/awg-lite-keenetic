#!/bin/sh
# Prints the section of CHANGELOG.md for a version: packaging/notes.sh 0.2.1
cd "$(dirname "$0")/.." || exit 1
notes=$(awk -v v="$1" '/^## /{ on = ($2 == v); next } on' CHANGELOG.md | sed '/./,$!d')
[ -n "$notes" ] || { echo "CHANGELOG.md: нет раздела $1" >&2; exit 1; }
echo "$notes"
