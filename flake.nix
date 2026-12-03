{
  description = "Vibe-Slayer — Anti-vibe-RE CLI: ring-backed AEAD vaults, sealed web/3D servers, and blind leak tracing";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));
    in
    {
      packages = forAllSystems (pkgs:
        let
          vibeSlayer = pkgs.rustPlatform.buildRustPackage {
            pname = "vibe-slayer";
            version = "2.0.0-alpha.1";

            src = pkgs.lib.cleanSource ./.;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            cargoBuildFlags = [ "--bin" "vibe-slayer" ];
            cargoTestFlags = [ "--workspace" ];

            postInstall = ''
              install -Dm644 vibeslayer-native-core/sdk_c/vibeslayer.h "$out/include/vibeslayer.h"
              install -Dm644 LICENSE "$out/share/doc/vibe-slayer/LICENSE"
              install -Dm644 README.md "$out/share/doc/vibe-slayer/README.md"
            '';

            meta = with pkgs.lib; {
              description = "Anti-vibe-RE CLI: ring-backed AEAD vaults, sealed web/3D servers, and blind leak tracing";
              homepage = "https://github.com/HusX99/vibe-slayer";
              license = licenses.mit;
              mainProgram = "vibe-slayer";
              platforms = platforms.unix;
            };
          };
        in
        {
          default = vibeSlayer;
          vibe-slayer = vibeSlayer;
        });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/vibe-slayer";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            rustc
            cargo
            clippy
            rustfmt
            gcc
            pkg-config
            go
            nodejs_22
          ];
        };
      });
    };
}
