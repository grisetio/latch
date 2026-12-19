{
  description = "latch - standalone open-source agentic secret broker";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      supportedSystems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;

      src = nixpkgs.lib.cleanSource self;
      perSystem = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          fido2BinPath = pkgs.lib.makeBinPath [ pkgs.libfido2 ];

          testRunner = pkgs.writeShellScript "latch-test-root" ''
            exec ${pkgs.bubblewrap}/bin/bwrap --unshare-user \
              --ro-bind /nix /nix --ro-bind /etc /etc --ro-bind /proc /proc \
              --dev-bind /dev /dev --tmpfs /tmp \
              --bind "$NIX_BUILD_TOP" "$NIX_BUILD_TOP" --chdir "$PWD" \
              --perms 0755 --file 3 /bin/sh -- "$@" 3</bin/sh
          '';

          commentConfig = pkgs.writeTextDir "sgconfig.yml" (
            builtins.toJSON {
              ruleDirs = [ ./tools/comment-check/rules ];
              testConfigs = [ { testDir = ./tools/comment-check/tests; } ];
              customLanguages.toml = {
                libraryPath = "${pkgs.tree-sitter-grammars.tree-sitter-toml}/parser";
                extensions = [ "toml" ];
              };
              customLanguages.just = {
                libraryPath = "${pkgs.tree-sitter-grammars.tree-sitter-just}/parser";
                extensions = [ "just" ];
              };
              languageGlobs.just = [ "Justfile" ];
            }
          );

          checkComments = pkgs.writeShellApplication {
            name = "check-comments";
            runtimeInputs = with pkgs; [
              ast-grep
              findutils
              gitMinimal
            ];
            runtimeEnv.CHECK_COMMENTS_CONFIG = "${commentConfig}/sgconfig.yml";
            text = builtins.readFile ./tools/comment-check/check.sh;
          };

          sourceCheck =
            name: nativeBuildInputs: command:
            pkgs.runCommand name { inherit nativeBuildInputs; } ''
              cd ${src}
              ${command}
              touch "$out"
            '';

          commonRustArgs = {
            inherit version src;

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

          latchPkg = pkgs.rustPlatform.buildRustPackage (
            commonRustArgs
            // {
              pname = "latch";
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
            }
          );

          latchMinimalPkg = pkgs.rustPlatform.buildRustPackage (
            commonRustArgs
            // {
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
            }
          );

          latchHelpersPkg = pkgs.rustPlatform.buildRustPackage (
            commonRustArgs
            // {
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
            }
          );

          latchConformancePkg = pkgs.rustPlatform.buildRustPackage (
            commonRustArgs
            // {
              pname = "latch-conformance";
              cargoBuildFlags = [
                "--package"
                "latch-conformance"
                "--bin"
                "latch-conformance"
              ];
              cargoTestFlags = [
                "--package"
                "latch-conformance"
              ];
              meta = commonMeta // {
                description = "Latch v1 schema, vector, and live protocol checks";
                mainProgram = "latch-conformance";
              };
            }
          );

          darwinPackages =
            pkgs.lib.optionalAttrs
              (pkgs.stdenv.hostPlatform.isDarwin && pkgs.lib.meta.availableOn pkgs.stdenv.hostPlatform pkgs.swift)
              {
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
          packages = {
            default = latchPkg;
            latch = latchPkg;
            latch-minimal = latchMinimalPkg;
            latch-helpers = latchHelpersPkg;
            latch-conformance = latchConformancePkg;
            check-comments = checkComments;
          }
          // darwinPackages;

          checks = {
            latch = pkgs.rustPlatform.buildRustPackage (
              commonRustArgs
              // {
                pname = "latch-check";
                buildType = "debug";
                checkType = "debug";
                cargoBuildFlags = [ "--workspace" ];
                cargoTestFlags = [ "--workspace" ];
                auditable = false;
                env = {
                  CARGO_INCREMENTAL = "0";
                  CARGO_PROFILE_DEV_DEBUG = "0";
                  CARGO_PROFILE_TEST_DEBUG = "0";
                };
                installPhase = ''touch "$out"'';
                dontFixup = true;
              }
            );

            fmt-nix = sourceCheck "fmt-nix" [ pkgs.nixfmt ] ''
              nixfmt --check flake.nix
            '';

            workflow-lint = sourceCheck "workflow-lint" [ pkgs.actionlint pkgs.shellcheck ] ''
              actionlint .github/workflows/*.yml
              shellcheck examples/exec-vault-helper.sh
              find tools -name '*.sh' -exec shellcheck -s bash {} +
            '';

            comments = sourceCheck "comments" [ checkComments ] ''
              check-comments --self-test
              check-comments
            '';
          };

          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              rustc
              cargo
              clippy
              rustfmt
              pkg-config
              sqlite
              libfido2
              age
              just
              actionlint
              shellcheck
              nixfmt
              ast-grep
              checkComments
            ];
          };
        }
      );
    in
    {
      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixfmt);
      packages = forAllSystems (system: perSystem.${system}.packages);
      checks = forAllSystems (system: perSystem.${system}.checks);
      devShells = forAllSystems (system: perSystem.${system}.devShells);
    };
}
