#!/bin/sh
set -eu

dest="${1:?usage: packaging/eim/stage.sh <directory>}"
root="$(realpath "$(dirname "$0")/../..")"

dest="$(realpath -m "${dest}")"
case "${dest}/" in
  "${root}/"*) echo "stage.sh: ${dest} must be outside ${root}" >&2; exit 2 ;;
esac

mkdir -p "${dest}"
find "${dest}" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
git -C "${root}" ls-files -z --cached --others --exclude-standard \
  | rsync -a --from0 --files-from=- --ignore-missing-args "${root}/" "${dest}/"
cp -R "${root}/.git" "${dest}/.git"
rm -rf "${dest}/snap" "${dest}/rockcraft.yaml"
cp -R "${root}/packaging/eim/snap" "${root}/packaging/eim/rockcraft.yaml" "${dest}/"
echo "${dest}"
