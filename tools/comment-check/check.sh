config=(--config "$CHECK_COMMENTS_CONFIG" --custom-languages allow)

if [[ $# == 1 && $1 == --self-test ]]; then
  exec ast-grep test "${config[@]}" --skip-snapshot-tests
fi

if (( $# == 0 )) && root=$(git rev-parse --show-toplevel 2>/dev/null); then
  cd "$root" || exit
  list=(git ls-files -z --cached --others --exclude-standard)
else
  list=(find "${@:-.}" '(' -name .git -o -name target -o -name .direnv ')' -prune -o -type f -print0)
fi

"${list[@]}" | while IFS= read -r -d '' file; do
  file=${file#"$PWD/"}
  file=${file#./}
  [[ -f "$file" ]] || continue
  case "$file" in
    Justfile|*/Justfile|*.rs|*.swift|*.nix|*.sh|*.yaml|*.yml|*.toml)
      printf '%s\0' "$file"
      ;;
  esac
done | xargs -0 -r ast-grep scan "${config[@]}" --
