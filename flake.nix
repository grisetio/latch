{
  description = "latch — standalone open-source agentic secret broker";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          latchPkg = pkgs.rustPlatform.buildRustPackage {
            pname = "latch";
            version = "0.1.0";
            src = self;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            nativeBuildInputs = [
              pkgs.pkg-config
            ];

            buildInputs = [
              pkgs.sqlite
              pkgs.openssl
            ];

            meta = with pkgs.lib; {
              description = "Standalone open-source agentic secret broker (latch CLI and latchd daemon)";
              homepage = "https://github.com/kgriset/latch";
              license = licenses.mit;
              mainProgram = "latch";
            };
          };
        in
        {
          default = latchPkg;
          latch = latchPkg;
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
              pkgs.openssl
            ];
          };
        });
    };
}
