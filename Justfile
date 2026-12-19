set positional-arguments

default:
    @just --list

fmt:
    cargo fmt --all
    nixfmt flake.nix

fmt-check:
    cargo fmt --all -- --check
    nixfmt --check flake.nix

comments:
    check-comments --self-test
    check-comments

lint:
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p latch-cli -p latch-daemon --no-default-features --all-targets --locked -- -D warnings
    actionlint
    shellcheck examples/exec-vault-helper.sh
    find tools -name '*.sh' -exec shellcheck -s bash {} +

[script('bash', '-eu')]
test *args:
    case "$*" in
      "") flags=(--quiet) ;;
      --verbose) flags=(--verbose -- --nocapture) ;;
      *) echo "usage: just test [--verbose]" >&2; exit 2 ;;
    esac
    cargo test --workspace --locked "${flags[@]}"
    cargo test -p latch-cli -p latch-daemon --no-default-features --locked "${flags[@]}"

[script('bash', '-eu')]
check: fmt-check comments lint test
    if [[ $(uname -s) == Darwin ]]; then
      tmp=$(mktemp -d)
      trap 'rm -f "$tmp/latch-se-approver"; rmdir "$tmp"' EXIT
      env -u SDKROOT -u DEVELOPER_DIR swiftc -O native/latch-se-approver/main.swift -o "$tmp/latch-se-approver"
    fi
