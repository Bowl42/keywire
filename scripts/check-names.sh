#!/bin/sh
# check-names fails if any tracked file names a product built on keywire.
#
# The names themselves are not in this repository: list them, one per line,
# in .forbidden-names (ignored by git), or pass them, separated by "|", in
# KEYWIRE_FORBIDDEN_NAMES. Matching ignores case.
set -eu
cd "$(dirname "$0")/.."
names=${KEYWIRE_FORBIDDEN_NAMES:-}
if [ -z "$names" ] && [ -f .forbidden-names ]; then
	names=$(grep -v '^[[:space:]]*$' .forbidden-names | paste -sd'|' -)
fi
if [ -z "$names" ]; then
	echo "check-names: no names to check; set KEYWIRE_FORBIDDEN_NAMES or write .forbidden-names" >&2
	exit 1
fi
if git ls-files -z --cached --others --exclude-standard | xargs -0 grep -I -n -i -E "$names" --; then
	echo "check-names: the files above name a product built on keywire" >&2
	exit 1
fi
