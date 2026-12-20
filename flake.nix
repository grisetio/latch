{
  description = "latch - standalone open-source agentic secret broker";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    inherit (nixpkgs) lib;
    forAllSystems = lib.genAttrs [
      "aarch64-darwin"
      "aarch64-linux"
      "x86_64-linux"
    ];

    version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
    rustSource = lib.fileset.toSource {
      root = ./.;
      fileset = lib.fileset.unions [
        ./Cargo.toml
        ./Cargo.lock
        ./crates
        ./examples
        ./schemas
        ./spec
        ./README.md
        ./LICENSE
        ./THIRD_PARTY_NOTICES.md
      ];
    };

    forSystem = system: let
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs.stdenv) hostPlatform;
      fido2BinPath = lib.makeBinPath [pkgs.libfido2];

      linuxTestRunnerWithBuildUserRoot = pkgs.writeShellScript "latch-test-root" ''
        exec ${pkgs.bubblewrap}/bin/bwrap --unshare-user \
          --ro-bind /nix /nix --ro-bind /etc /etc --ro-bind /proc /proc \
          --dev-bind /dev /dev --tmpfs /tmp \
          --bind "$NIX_BUILD_TOP" "$NIX_BUILD_TOP" --chdir "$PWD" \
          --perms 0755 --file 3 /bin/sh -- "$@" 3</bin/sh
      '';

      commonRustArgs = {
        inherit version;
        src = rustSource;
        cargoLock.lockFile = ./Cargo.lock;
        nativeBuildInputs = [pkgs.pkg-config];
        buildInputs = [pkgs.sqlite];
      };

      commonMeta = {
        homepage = "https://github.com/grisetio/latch";
        license = lib.licenses.mit;
      };

      buildRelease = args:
        pkgs.rustPlatform.buildRustPackage (commonRustArgs
          // {
            doCheck = false;
            nativeBuildInputs = commonRustArgs.nativeBuildInputs ++ [pkgs.makeWrapper];
          }
          // args);

      wrapWithFido2 = binary: ''
        wrapProgram "$out/bin/${binary}" --prefix PATH : "${fido2BinPath}"
      '';

      releasePackages = {
        latch = buildRelease {
          pname = "latch";
          postFixup = wrapWithFido2 "latch" + wrapWithFido2 "latch-approve-fido2";
          meta =
            commonMeta
            // {
              description = "Standalone open-source agentic secret broker (full workspace binaries)";
              mainProgram = "latch";
            };
        };

        latch-minimal = buildRelease {
          pname = "latch-minimal";
          buildNoDefaultFeatures = true;
          cargoBuildFlags = ["-p" "latch-daemon" "-p" "latch-cli"];
          postFixup = wrapWithFido2 "latch";
          meta =
            commonMeta
            // {
              description = "Minimal latch daemon and CLI without optional backup orchestrator";
              mainProgram = "latch";
            };
        };

        latch-helpers = buildRelease {
          pname = "latch-helpers";
          cargoBuildFlags = ["-p" "latch-helpers"];
          postFixup = wrapWithFido2 "latch-approve-fido2";
          meta =
            commonMeta
            // {
              description = "Standard Git, Docker, browser Native Messaging, and FIDO2 approver helpers for latch";
            };
        };

        latch-conformance = buildRelease {
          pname = "latch-conformance";
          cargoBuildFlags = ["--package" "latch-conformance" "--bin" "latch-conformance"];
          meta =
            commonMeta
            // {
              description = "Latch v1 schema, vector, and live protocol checks";
              mainProgram = "latch-conformance";
            };
        };
      };

      darwinPackages = lib.optionalAttrs (hostPlatform.isDarwin && lib.meta.availableOn hostPlatform pkgs.swift) {
        latch-se-approver = pkgs.swiftPackages.stdenv.mkDerivation {
          pname = "latch-se-approver";
          inherit version;
          src = ./native/latch-se-approver;
          nativeBuildInputs = [pkgs.swift];
          buildInputs = [pkgs.apple-sdk_15];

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

          meta =
            commonMeta
            // {
              description = "Standalone macOS Secure Enclave local approver helper for latch";
              mainProgram = "latch-se-approver";
              platforms = lib.platforms.darwin;
            };
        };
      };

      commentRule = language: extensions: rule:
        builtins.toJSON {
          inherit language rule;
          id = "no-${lib.toLower language}-comments";
          files = map (extension: "**/*.${extension}") extensions;
          severity = "error";
          message = "Remove this comment. Express intent in names, checks or tests.";
        };
      commentRules = pkgs.writeTextDir "rules/comments.yml" (lib.concatStringsSep "\n---\n" [
        (commentRule "Rust" ["rs"] {any = [{kind = "line_comment";} {kind = "block_comment";}];})
        (commentRule "Swift" ["swift"] {any = [{kind = "comment";} {kind = "multiline_comment";}];})
        (commentRule "Bash" ["sh"] {
          kind = "comment";
          not.all = [
            {regex = "^#!";}
            {nthChild = 1;}
            {
              range = {
                start.line = 0;
                end.line = 0;
              };
            }
          ];
        })
        (commentRule "Nix" ["nix"] {kind = "comment";})
        (commentRule "Yaml" ["yml" "yaml"] {kind = "comment";})
        (commentRule "toml" ["toml"] {kind = "comment";})
      ]);
      commentConfig = pkgs.writeText "sgconfig.yml" ''
        ruleDirs: [${commentRules}/rules]
        customLanguages:
          toml:
            libraryPath: ${pkgs.tree-sitter-grammars.tree-sitter-toml}/parser
            extensions: [toml]
      '';

      enterSource = ''
        import argparse
        import os
        from pathlib import Path
        import re
        import sys

        parser = argparse.ArgumentParser()
        parser.add_argument("directory", nargs="?", default=".")
        os.chdir(parser.parse_args().directory)
      '';

      check-comments = pkgs.writeScriptBin "check-comments" ''
        #!${pkgs.python3}/bin/python3 -I
        import subprocess
        ${enterSource}
        scan = subprocess.run([
            "${pkgs.ast-grep}/bin/ast-grep", "scan",
            "--config", "${commentConfig}", "--custom-languages", "allow",
            "--report-style", "short", "--no-ignore", "hidden",
            "--no-ignore", "dot", "--no-ignore", "vcs",
            "--globs", "!target", "--globs", "!.git", "--globs", "!result",
            "--globs", "!result-*", "--globs", "!.direnv", "--globs", "!.run",
            ".",
        ])

        failed = scan.returncode != 0
        justfile = Path("Justfile")
        if justfile.exists():
            tokens = re.compile(r"""'[^']*'|"(?:\\.|[^"\\])*"|\\.|#""")
            script = next_script = False
            for number, line in enumerate(justfile.read_text().splitlines(), 1):
                if line.startswith("[script"):
                    next_script = True
                elif line and not line[0].isspace() and not line.startswith("["):
                    script, next_script = next_script, False
                if number == 1 and line.startswith("#!"):
                    continue
                if script and line[0:1].isspace() and line.lstrip().startswith("#!"):
                    continue
                if any(match[0] == "#" for match in tokens.finditer(line)):
                    print(f"{justfile}:{number}: Remove this comment. Use a descriptive recipe name.", file=sys.stderr)
                    failed = True
        sys.exit(failed)
      '';

      pythonWithYaml = pkgs.python3.withPackages (ps: [ps.pyyaml]);
      check-actions-pinned = pkgs.writeScriptBin "check-actions-pinned" ''
        #!${pythonWithYaml}/bin/python3 -I
        import yaml
        ${enterSource}
        failed = False
        workflows = Path(".github/workflows")
        for path in sorted(workflows.glob("*")):
            if path.suffix not in (".yml", ".yaml"):
                continue
            with path.open() as stream:
                pending = list(yaml.compose_all(stream, Loader=yaml.BaseLoader))
            seen = set()
            while pending:
                node = pending.pop()
                if node in seen:
                    continue
                seen.add(node)
                if isinstance(node, yaml.SequenceNode):
                    pending.extend(node.value)
                elif isinstance(node, yaml.MappingNode):
                    for key, value in node.value:
                        pending.append(value)
                        if not isinstance(key, yaml.ScalarNode) or key.value.lower() != "uses":
                            continue
                        ref = value.value if isinstance(value, yaml.ScalarNode) else ""
                        if ref.startswith(("./", "docker://")) or re.fullmatch(r"[^@\s]+@[0-9a-f]{40}", ref):
                            continue
                        line = key.start_mark.line + 1
                        print(f"{path}:{line}: Pin uses: {ref!r} to a full 40-character lowercase commit SHA.", file=sys.stderr)
                        failed = True
        sys.exit(failed)
      '';
    in {
      packages =
        releasePackages
        // darwinPackages
        // {
          default = releasePackages.latch;
          inherit check-comments check-actions-pinned;
        };

      checks =
        lib.mapAttrs' (name: pkg: lib.nameValuePair "release-${name}" pkg) releasePackages
        // {
          comments = pkgs.runCommand "latch-comments" {} ''
            ${check-comments}/bin/check-comments ${self}
            touch "$out"
          '';

          formatting = pkgs.runCommand "latch-formatting" {} ''
            ${pkgs.alejandra}/bin/alejandra --check ${./flake.nix}
            touch "$out"
          '';

          workflows =
            pkgs.runCommand "latch-workflows" {
              nativeBuildInputs = [pkgs.actionlint pkgs.shellcheck check-actions-pinned];
            } ''
              cd ${self}
              shopt -s nullglob
              actionlint .github/workflows/*.yml .github/workflows/*.yaml
              shellcheck examples/exec-vault-helper.sh
              check-actions-pinned
              touch "$out"
            '';

          latch = pkgs.rustPlatform.buildRustPackage (commonRustArgs
            // {
              pname = "latch-tests";
              buildType = "debug";
              checkType = "debug";
              doCheck = true;
              dontBuild = true;
              dontInstall = true;
              cargoTestFlags = ["--workspace" "--frozen"];
              preCheck = lib.optionalString hostPlatform.isLinux ''
                if [[ ! -O / && $(stat -c %u /) != 0 ]]; then
                  export CARGO_TARGET_${hostPlatform.rust.cargoEnvVarTarget}_RUNNER=${linuxTestRunnerWithBuildUserRoot}
                fi
              '';
              postCheck = ''
                cargo test -p latch-cli -p latch-daemon --no-default-features --frozen \
                  --target ${hostPlatform.rust.rustcTargetSpec} -j "$NIX_BUILD_CORES"
                mkdir -p "$out"
              '';
            });
        };

      devShells.default = pkgs.mkShell {
        packages = [
          pkgs.rustc
          pkgs.cargo
          pkgs.clippy
          pkgs.rustfmt
          pkgs.pkg-config
          pkgs.sqlite
          pkgs.libfido2
          pkgs.age
          pkgs.just
          pkgs.alejandra
          pkgs.actionlint
          pkgs.shellcheck
          check-comments
          check-actions-pinned
        ];
      };
    };
    systems = forAllSystems forSystem;
  in {
    formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.alejandra);
    packages = forAllSystems (system: systems.${system}.packages);
    checks = forAllSystems (system: systems.${system}.checks);
    devShells = forAllSystems (system: systems.${system}.devShells);
  };
}
