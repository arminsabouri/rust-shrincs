{
  description = "Development shell for shrincs";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { nixpkgs, rust-overlay, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };

        cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
        # Single source of truth: `rust-version` in Cargo.toml.
        msrv = cargoToml.package.rust-version;

        rustStable = pkgs.rust-bin.stable.latest.default.override {
          extensions = [ "rust-src" "rustfmt" "clippy" ];
        };

        # Second toolchain, kept off PATH, so `just msrv` can check the crate
        # against its declared floor without rustup.
        rustMsrv = pkgs.rust-bin.stable.${msrv}.default;

        # Everything `just check` needs except the MSRV toolchain.
        stableTools = [
          rustStable
          pkgs.cargo-audit
          pkgs.just
        ];

        # `just msrv` reads this instead of shelling out to rustup.
        msrvEnv = {
          MSRV_CARGO = "${rustMsrv}/bin/cargo";
        };
      in
      {
        devShells = {
          # Local development: both toolchains, plus python3 so `just vectors`
          # can run the shrincs-bip reference.
          default = pkgs.mkShell (msrvEnv // {
            packages = stableTools ++ [ pkgs.python3 ];

            RUST_SRC_PATH = "${rustStable}/lib/rustlib/src/rust/library";

            shellHook = ''
              echo "shrincs dev shell — rust $(rustc --version | cut -d' ' -f2), msrv ${msrv}"
              echo "run 'just' to list recipes"
            '';
          });

          ci = pkgs.mkShell {
            packages = stableTools;
          };

          msrv = pkgs.mkShell (msrvEnv // {
            packages = [ pkgs.just ];
          });
        };

        formatter = pkgs.nixpkgs-fmt;
      });
}
