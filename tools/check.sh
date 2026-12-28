#!/usr/bin/env bash
# Canonical check entrypoint. CI (.github/workflows/ci.yml), the git hooks and agents all run these
# modes; keep command sequences here rather than copying them into workflows or docs.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

usage() {
  cat <<'EOF'
Usage: bash tools/check.sh <mode>...

  quick       fmt + guardrails (the pre-commit hook)
  push, rust and all run two lists of modes at once, each on half the cores.

  push        lint (less mobile's test targets) + default-feature tests (the pre-push hook; CI
              runs the rest)
  rust        fmt + lint + docs + test
  all         quick + lint + docs + test + deny + secrets + package + wasm (run before handing off)

  fmt         cargo fmt --check
  guardrails  pins in sync, actions SHA-pinned, no print macros in src, 500-line cap
  lint        clippy: default features, mobile (with its tests), mobile profile
              (--no-default-features --features mobile), wasm32
  docs        rustdoc with warnings denied: default features and the mobile profile
  test        cargo test: test-default, then test-mobile
  test-default  cargo test with default features
  test-mobile   mobile's suite as it ships (--no-default-features --features mobile,testing)
  deny        cargo deny check
  npm-audit   npm audit over js/package-lock.json, dev dependencies too (ubrn runs at release);
              run by release.yml before an npm release and weekly by advisories.yml, not by
              deny, so an npm advisory never blocks a PR or a crates.io release
  secrets     gitleaks over the whole git history (CI pins the version and hash)
  package     cargo package: both crates build from what crates.io would receive
  wasm        build the npm package through ubrn, then type-check and test it
EOF
}

run() {
  printf '\n==> %s\n' "$*"
  "$@"
}

# Runs two lists of modes at the same time, each in its own check.sh, and prints each one's whole
# output in the order given. Both run to their end or first failure; either failing fails this run.
# Cargo locks a target directory, so the first (the linter) gets its own beside the second's.
# Two is the cap: each lane builds with half the cores.
two_lanes() {
  local dir jobs first=0 second=0
  dir="$(mktemp -d)"
  jobs=$((($(getconf _NPROCESSORS_ONLN) + 1) / 2))
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$jobs}"
  # A script's background jobs ignore Ctrl-C, which would leave cargo running.
  trap 'trap - TERM; kill 0' INT
  printf '\n==> at the same time: [%s] [%s]\n' "$1" "$2"
  # Unquoted on purpose: "lint docs" is two modes.
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}/lint" bash "$root/tools/check.sh" $1 >"$dir/1" 2>&1 &
  local pid=$!
  bash "$root/tools/check.sh" $2 >"$dir/2" 2>&1 || second=$?
  wait "$pid" || first=$?
  trap - INT
  # During a push, ssh leaves the hook's output pipe non-blocking, and cat dies once it is full.
  perl -MFcntl -e 'fcntl(STDOUT, F_SETFL, fcntl(STDOUT, F_GETFL, 0) & ~O_NONBLOCK)'
  cat "$dir/1" "$dir/2"
  rm -rf "$dir"
  ((first == 0)) || echo "error: failed: [$1]" >&2
  ((second == 0)) || echo "error: failed: [$2]" >&2
  ((first == 0 && second == 0)) || exit 1
}

fail() {
  echo "error: $*" >&2
  failed=1
}

# Versions that must agree everywhere they are written.
toolchain_version() { sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml; }
locked_wasm_bindgen() { awk '/^name = "wasm-bindgen"$/ { f = 1; next } f && /^version = / { gsub(/^version = "|"$/, ""); print; exit }' Cargo.lock; }

# cargo fmt does not follow `include!`, so mobile's modules (included by bramble-core's lib.rs) are
# checked from the file that declares them.
check_fmt() {
  run cargo fmt --all --check
  run rustfmt --edition 2021 --check crates/bramble-core/src/mobile.rs
}

check_guardrails() {
  failed=0
  echo
  echo "==> guardrails"

  local rust bindgen file line
  rust="$(toolchain_version)"
  bindgen="$(locked_wasm_bindgen)"

  # 1. The Rust toolchain is pinned in rust-toolchain.toml and repeated in every workflow.
  while IFS= read -r line; do
    [[ "$line" == *"RUST_TOOLCHAIN: $rust" ]] || fail "$line: expected RUST_TOOLCHAIN: $rust (rust-toolchain.toml)"
  done < <(grep -Hn 'RUST_TOOLCHAIN:' .github/workflows/*.yml)

  # 2. wasm-bindgen-cli must be the exact version Cargo.lock resolves, or ubrn's output breaks.
  while IFS= read -r line; do
    [[ "$line" == *"wasm-bindgen-cli --version $bindgen "* ]] || fail "$line: expected wasm-bindgen-cli --version $bindgen (Cargo.lock)"
  done < <(grep -Hn 'wasm-bindgen-cli --version' .github/workflows/*.yml README.md AGENTS.md)

  # 3. Every action is pinned to a commit SHA (tags can be moved under us).
  while IFS= read -r line; do
    fail "$line: pin the action to a full commit SHA"
  done < <(grep -HnE '^\s*-?\s*uses:' .github/workflows/*.yml | grep -vE '@[0-9a-f]{40}( |$)' || true)

  # 4. Library code never prints: a stray debug print is how key material reaches a log.
  while IFS= read -r line; do
    fail "$line: no print/dbg macros in library code"
  done < <(git ls-files 'crates/*/src/*.rs' | grep -v '/src/bin/' \
    | xargs grep -HnE '\b(e?println|e?print|dbg)!' || true)

  # 5. Source files stay under 500 lines; split by behaviour before then.
  while IFS= read -r file; do
    [[ -f "$file" ]] || continue
    line="$(wc -l <"$file" | tr -d ' ')"
    ((line <= 500)) || fail "$file: $line lines (cap 500)"
  done < <(git ls-files '*.rs' '*.ts' '*.mjs' '*.sh')

  # 6. bramble-core builds one test binary (autotests = false), so a test file it does not list
  #    would never run.
  while IFS= read -r file; do
    file="$(basename "$file" .rs)"
    [[ "$file" == integration ]] && continue
    grep -qx "mod $file;" crates/bramble-core/tests/integration.rs \
      || fail "crates/bramble-core/tests/$file.rs: add \`mod $file;\` to tests/integration.rs"
  done < <(git ls-files 'crates/bramble-core/tests/*.rs' | grep -v '/tests/.*/')

  # 7. Every `*.rs` the docs name in backticks exists: a bare name matches it in any directory,
  #    `x.rs` matches `x/mod.rs`, and `*` and `{a, b}` read as the shell reads them.
  local rs re name nl=$'\n'
  rs="$nl$(git ls-files '*.rs')$nl"
  while IFS=: read -r file line name; do
    re="${name//[\` ]/}"
    re="${re//./\\.}" re="${re//\*/[^/$nl]*}" re="${re/\{/(}" re="${re/\}/)}" re="${re//,/|}"
    re="[/$nl]${re%\\.rs}(\\.rs|/mod\\.rs)$nl"
    [[ "$rs" =~ $re ]] || fail "$file:$line: $name names no file in the repo"
  done < <(grep -oHn '`[^`]*\.rs`' AGENTS.md README.md crates/*/README.md docs/*.md)

  ((failed == 0)) || exit 1
  echo "guardrails ok"
}

# `check_lint push` skips mobile's test targets (~40s); CI and `rust`/`all` lint them.
check_lint() {
  run cargo clippy --all-targets --locked -- -D warnings
  [[ "${1:-}" == push ]] || run cargo clippy --all-targets --locked -p bramble-core --no-default-features --features mobile,testing -- -D warnings
  run cargo clippy --locked --no-default-features --features bramble-core/mobile -- -D warnings
  run cargo clippy --locked --target wasm32-unknown-unknown -- -D warnings
}

# Default with mobile is a compile_error (raw keys), so mobile is documented as it ships.
check_docs() {
  RUSTDOCFLAGS="-D warnings" run cargo doc --workspace --no-deps --locked
  RUSTDOCFLAGS="-D warnings" run cargo doc --workspace --no-deps --locked --no-default-features --features bramble-core/mobile
}

check_test_default() { run cargo test --locked --no-fail-fast; }
check_test_mobile() {
  run cargo test --locked --no-fail-fast -p bramble-core --no-default-features --features mobile,testing
}
check_test() { check_test_default; check_test_mobile; }

# Dependabot ignores @ubjs/* and ubrn (bumped by hand with uniffi), which also mutes their
# security updates; this is their advisory sweep, as cargo deny is for ignored crates. Reads the
# lockfile only, so no install runs.
check_npm_audit() { (cd js && run npm audit --audit-level=low); }
check_deny() { run cargo deny check; }
check_secrets() { run gitleaks git --no-banner --redact --verbose .; }

# Builds each crate from its .crate file, as crates.io would. bramble-core resolves wallet-core
# through a local registry, so this works before wallet-core is published. Needs a clean tree.
# Its own target directory: the packaged bramble-core builds against the published
# starknet-wallet-core, and its library has no hash in its file name (cdylib, staticlib), so in
# the shared target it would overwrite the workspace's and break the next `cargo test`.
check_package() { run cargo package --locked --workspace --target-dir target/package-verify; }

check_wasm() {
  local want have=""
  want="$(locked_wasm_bindgen)"
  command -v wasm-bindgen >/dev/null && have="$(wasm-bindgen --version | awk '{ print $2 }')"
  if [[ "$have" != "$want" ]]; then
    echo "error: wasm-bindgen $want required (found '${have:-none}'):" >&2
    echo "  cargo install wasm-bindgen-cli --version $want --locked" >&2
    exit 1
  fi
  cd js
  run npm ci
  # ubrn compiles itself on first use, in its own package, which `npm ci` has just replaced. Its
  # target directory lives outside node_modules so that build (about 2 minutes) is reused;
  # without debug info, as CI caches it.
  mkdir -p .ubrn/target
  ln -sfn ../../.ubrn/target node_modules/uniffi-bindgen-react-native/target
  CARGO_PROFILE_DEV_DEBUG=0 run npm run build
  run npm run check
  run npm test
  cd "$root"
}

(($# > 0)) || { usage; exit 0; }
for mode in "$@"; do
  case "$mode" in
    quick) check_fmt; check_guardrails ;;
    push) two_lanes lint-push test-default ;;
    rust) check_fmt; two_lanes "lint docs" test ;;
    all) check_fmt; check_guardrails; two_lanes "lint docs deny secrets" "test package wasm" ;;
    fmt) check_fmt ;;
    guardrails) check_guardrails ;;
    lint) check_lint ;;
    lint-push) check_lint push ;;
    docs) check_docs ;;
    test) check_test ;;
    test-default) check_test_default ;;
    test-mobile) check_test_mobile ;;
    deny) check_deny ;;
    npm-audit) check_npm_audit ;;
    secrets) check_secrets ;;
    package) check_package ;;
    wasm) check_wasm ;;
    help | -h | --help) usage ;;
    *) echo "unknown mode: $mode" >&2; usage >&2; exit 2 ;;
  esac
done
