# Single source of truth: `rust-version` in Cargo.toml.
MSRV := `grep -m1 '^rust-version' Cargo.toml | cut -d'"' -f2`

# Run the full validation suite: fmt check, clippy, tests, msrv, audit.
check: fmt-check lint test msrv audit

# Format all code.
fmt:
    cargo fmt --all

# Check formatting without writing changes.
fmt-check:
    cargo fmt --all -- --check

# Lint with clippy, treating warnings as errors, across all features.
lint:
    cargo clippy --all-targets --all-features -- -D warnings

clippy: lint

# Run tests.
test:
    cargo test --all-features

# Verify the crate still builds on its declared MSRV.
# `--locked` is load-bearing: a lockfile update that raises the floor must fail
# here, not silently.
# `MSRV_CARGO` (set by the nix dev shell) points straight at an MSRV cargo;
# cargo still runs `rustc` from PATH, so pin RUSTC beside it or it builds with
# whatever rustc PATH has.
# Without `MSRV_CARGO` we fall back to rustup's toolchain selection.
msrv:
    @if [ -n "${MSRV_CARGO:-}" ]; then \
        RUSTC="$(dirname "$MSRV_CARGO")/rustc" "$MSRV_CARGO" check --locked --all-features --all-targets; \
    else \
        rustup toolchain list | grep -q '^{{MSRV}}' || (echo "missing toolchain: rustup toolchain install {{MSRV}}" && exit 1); \
        cargo +{{MSRV}} check --locked --all-features --all-targets; \
    fi

# Audit dependencies for known security advisories.
audit:
    cargo audit

# Path to a shrincs-bip checkout, the reference implementation.
SHRINCS_BIP := env_var_or_default("SHRINCS_BIP", "../shrincs-bip")

# Regenerate tests/vectors from the shrincs-bip reference.
# Fails if the reference impl has local changes or the official vectors no
# longer match their committed fingerprints.
vectors:
    git -C {{SHRINCS_BIP}} diff --quiet -- impl tools vectors
    cd {{SHRINCS_BIP}} && python3 -m tools.gen_test_vectors
    git -C {{SHRINCS_BIP}} diff --exit-code -- vectors
    mkdir -p tests/vectors
    cp {{SHRINCS_BIP}}/vectors/keygen.csv {{SHRINCS_BIP}}/vectors/signatures_valid.csv tests/vectors/
    python3 tools/dump_reference.py {{SHRINCS_BIP}} > tests/vectors/reference.txt
    git -C {{SHRINCS_BIP}} rev-parse HEAD > tests/vectors/SOURCE
