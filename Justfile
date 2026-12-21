set positional-arguments

default:
    @just --list

fmt:
    cargo fmt --all
    alejandra -q flake.nix

fmt-check:
    cargo fmt --all -- --check
    alejandra -q --check flake.nix

check-comments:
    check-comments

lint:
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p latch-cli -p latch-daemon --no-default-features --all-targets --locked -- -D warnings
    actionlint
    shellcheck examples/exec-vault-helper.sh
    check-actions-pinned

[script('bash')]
test *args:
    set -euo pipefail
    args=(--locked)
    verbose=false
    scoped=false
    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --verbose) verbose=true ;;
            --) shift; break ;;
            -p|-p*|--package|--package=*|--test|--test=*|--bin|--bin=*|--example|--example=*|--bench|--bench=*|--manifest-path|--manifest-path=*|--exclude|--exclude=*|--workspace|--lib|--bins|--tests|--examples|--benches|--doc|--all-targets|--no-default-features|--all-features|-F|-F*|--features|--features=*)
                scoped=true
                args+=("$1")
                ;;
            *) args+=("$1") ;;
        esac
        shift
    done
    if "$verbose"; then
        args+=(-- --nocapture "$@")
    else
        args+=(--quiet)
        if [[ "$#" -gt 0 ]]; then
            args+=(-- "$@")
        fi
    fi
    if "$scoped"; then
        cargo test "${args[@]}"
    else
        cargo test --workspace "${args[@]}"
        cargo test -p latch-cli -p latch-daemon --no-default-features "${args[@]}"
    fi

[script('bash')]
check: fmt-check check-comments lint test
    set -euo pipefail
    if [[ "$(uname -s)" == Darwin ]]; then
        tmp="$(mktemp -d)"
        trap 'rm -rf -- "$tmp"' EXIT
        if [[ "$(command -v swiftc)" == /usr/bin/* ]]; then
            env -u SDKROOT -u DEVELOPER_DIR swiftc -O native/latch-se-approver/main.swift -o "$tmp/latch-se-approver"
            env -u SDKROOT -u DEVELOPER_DIR swiftc -DLATCH_SE_TEST native/latch-se-approver/main.swift native/latch-se-approver/EnrollmentTests.swift -o "$tmp/latch-se-approver-test"
        else
            swiftc -O native/latch-se-approver/main.swift -o "$tmp/latch-se-approver"
            swiftc -DLATCH_SE_TEST native/latch-se-approver/main.swift native/latch-se-approver/EnrollmentTests.swift -o "$tmp/latch-se-approver-test"
        fi
        test -x "$tmp/latch-se-approver"
        "$tmp/latch-se-approver-test"
    fi
