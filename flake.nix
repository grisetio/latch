{
  description = "latch - standalone open-source agentic secret broker";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      # Nixpkgs 26.11 dropped x86_64-darwin support.
      supportedSystems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;

      mkPackages = system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          fido2BinPath = pkgs.lib.makeBinPath [ pkgs.libfido2 ];

          # In a Linux Nix user namespace, / and /bin/sh can belong to
          # an unmapped UID. Give tests a private root and shell owned by
          # the build user so the exec provider checks every ancestor.
          testRunner = pkgs.writeShellScript "latch-test-root" ''
            exec ${pkgs.bubblewrap}/bin/bwrap --unshare-user \
              --ro-bind /nix /nix --ro-bind /etc /etc --ro-bind /proc /proc \
              --dev-bind /dev /dev --tmpfs /tmp \
              --bind "$NIX_BUILD_TOP" "$NIX_BUILD_TOP" --chdir "$PWD" \
              --perms 0755 --file 3 /bin/sh -- "$@" 3</bin/sh
          '';

          commonRustArgs = {
            inherit version;
            src = self;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            nativeBuildInputs = [
              pkgs.pkg-config
              pkgs.makeWrapper
            ];

            buildInputs = [
              pkgs.sqlite
            ];

            preCheck = pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
              if [[ ! -O / && $(stat -c %u /) != 0 ]]; then
                export CARGO_TARGET_${pkgs.stdenv.hostPlatform.rust.cargoEnvVarTarget}_RUNNER=${testRunner}
              fi
            '';
          };

          commonMeta = {
            homepage = "https://github.com/grisetio/latch";
            license = pkgs.lib.licenses.mit;
          };

          latchPkg = pkgs.rustPlatform.buildRustPackage (commonRustArgs // {
            pname = "latch";
            # Wrap `latch` and `latch-approve-fido2` (leaving `latchd` unwrapped so its
            # sibling lookup next to `current_exe()` finds `$out/bin/latch-approve-fido2`).
            postFixup = ''
              wrapProgram "$out/bin/latch" \
                --prefix PATH : "${fido2BinPath}"
              wrapProgram "$out/bin/latch-approve-fido2" \
                --prefix PATH : "${fido2BinPath}"
            '';
            meta = commonMeta // {
              description = "Standalone open-source agentic secret broker (full workspace binaries)";
              mainProgram = "latch";
            };
          });

          latchMinimalPkg = pkgs.rustPlatform.buildRustPackage (commonRustArgs // {
            pname = "latch-minimal";
            buildNoDefaultFeatures = true;
            cargoBuildFlags = [
              "-p"
              "latch-daemon"
              "-p"
              "latch-cli"
            ];
            cargoTestFlags = [
              "-p"
              "latch-daemon"
              "-p"
              "latch-cli"
            ];
            postFixup = ''
              wrapProgram "$out/bin/latch" \
                --prefix PATH : "${fido2BinPath}"
            '';
            meta = commonMeta // {
              description = "Minimal latch daemon and CLI without optional backup orchestrator";
              mainProgram = "latch";
            };
          });

          latchHelpersPkg = pkgs.rustPlatform.buildRustPackage (commonRustArgs // {
            pname = "latch-helpers";
            cargoBuildFlags = [
              "-p"
              "latch-helpers"
            ];
            cargoTestFlags = [
              "-p"
              "latch-helpers"
            ];
            postFixup = ''
              wrapProgram "$out/bin/latch-approve-fido2" \
                --prefix PATH : "${fido2BinPath}"
            '';
            meta = commonMeta // {
              description = "Standard Git, Docker, browser Native Messaging, and FIDO2 approver helpers for latch";
            };
          });

          latchConformancePkg = pkgs.rustPlatform.buildRustPackage (commonRustArgs // {
            pname = "latch-conformance";
            cargoBuildFlags = [ "--package" "latch-conformance" "--bin" "latch-conformance" ];
            cargoTestFlags = [ "--package" "latch-conformance" ];
            meta = commonMeta // {
              description = "Latch v1 schema, vector, and live protocol checks";
              mainProgram = "latch-conformance";
            };
          });

          darwinPackages =
            pkgs.lib.optionalAttrs
              (pkgs.stdenv.hostPlatform.isDarwin && pkgs.lib.meta.availableOn pkgs.stdenv.hostPlatform pkgs.swift)
              {
                # Opt-in standalone macOS Touch ID / Secure Enclave approver helper.
                # Kept out of `packages.default` so the default build stays purely Rust.
                latch-se-approver = pkgs.swiftPackages.stdenv.mkDerivation {
                  pname = "latch-se-approver";
                  inherit version;
                  src = ./native/latch-se-approver;

                  nativeBuildInputs = [
                    pkgs.swift
                  ];

                  buildInputs = [
                    pkgs.apple-sdk_15
                  ];

                  buildPhase = ''
                    runHook preBuild
                    HOME="$TMPDIR" swiftc -O \
                      -module-cache-path "$TMPDIR/swift-module-cache" \
                      main.swift -o latch-se-approver
                    runHook postBuild
                  '';

                  installPhase = ''
                    runHook preInstall
                    install -Dm755 latch-se-approver "$out/bin/latch-se-approver"
                    runHook postInstall
                  '';

                  meta = commonMeta // {
                    description = "Standalone macOS Secure Enclave local approver helper for latch";
                    mainProgram = "latch-se-approver";
                    platforms = pkgs.lib.platforms.darwin;
                  };
                };
              };
        in
        {
          default = latchPkg;
          latch = latchPkg;
          latch-minimal = latchMinimalPkg;
          latch-helpers = latchHelpersPkg;
          latch-conformance = latchConformancePkg;
        } // darwinPackages;

      packagesBySystem = forAllSystems mkPackages;
    in
    {
      packages = packagesBySystem;

      checks = forAllSystems (system: {
        latch = packagesBySystem.${system}.latch;
        latch-minimal = packagesBySystem.${system}.latch-minimal;
        latch-helpers = packagesBySystem.${system}.latch-helpers;
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.rustc
              pkgs.cargo
              pkgs.clippy
              pkgs.rustfmt
              pkgs.pkg-config
              pkgs.sqlite
              pkgs.libfido2
              pkgs.age
            ];
          };
        });
    };
}
