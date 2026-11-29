#!/bin/sh
# Build dist/faable-auth.zip (root folder faable-auth/).
#   --wporg  wordpress.org build: drops the self-updater and marks the
#            distribution, as the plugin directory requires.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/faable-auth" "$OUT"
cp "$ROOT/faable-auth.php" "$ROOT/uninstall.php" "$ROOT/readme.txt" "$TMP/faable-auth/"
cp -R "$ROOT/src" "$TMP/faable-auth/src"
cp -R "$ROOT/assets" "$TMP/faable-auth/assets"
# The shipped translations: compiled .mo and .l10n.php (WordPress 6.5+), the
# .po sources and the .pot.
cp -R "$ROOT/languages" "$TMP/faable-auth/languages"

if [ "${1:-}" = "--wporg" ]; then
  rm "$TMP/faable-auth/src/Updater.php"
  sed -i.bak "s/define( 'FAABLE_AUTH_DISTRIBUTION', 'github' );/define( 'FAABLE_AUTH_DISTRIBUTION', 'wporg' );/" "$TMP/faable-auth/faable-auth.php"
  rm "$TMP/faable-auth/faable-auth.php.bak"
  # No updater of its own on wordpress.org (guideline 8): drop its loader and
  # the GitHub line of External services, not only the file.
  sed -i.bak '/wporg:strip-start/,/wporg:strip-end/d' "$TMP/faable-auth/faable-auth.php"
  sed -i.bak '/^\* \*\*GitHub\*\*/d' "$TMP/faable-auth/readme.txt"
  rm "$TMP/faable-auth/faable-auth.php.bak" "$TMP/faable-auth/readme.txt.bak"
  if grep -qi "updater\|api.github.com" "$TMP/faable-auth/faable-auth.php" "$TMP/faable-auth/readme.txt"; then
    echo "build-zip: the wordpress.org build still mentions the updater" >&2
    exit 1
  fi
  grep -q "'wporg'" "$TMP/faable-auth/faable-auth.php"
  NAME=faable-auth-wporg.zip
else
  NAME=faable-auth.zip
fi

rm -f "$OUT/$NAME"
(cd "$TMP" && zip -qr "$OUT/$NAME" faable-auth)
echo "$OUT/$NAME"
