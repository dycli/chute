{
  description = "Chute: zero-notification cross-device shared clipboard and file drop";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      each = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      source = nixpkgs.lib.fileset.toSource {
        root = ./.;
        fileset = nixpkgs.lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./assets
          ./src
          ./tests
        ];
      };
    in
    {
      packages = each (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "chute";
          version = (nixpkgs.lib.importTOML ./Cargo.toml).package.version;
          src = source;
          cargoLock.lockFile = ./Cargo.lock;
          # nixpkgs' cargo hook links system SQLite (LIBSQLITE3_SYS_USE_PKG_CONFIG)
          # instead of compiling the bundled copy.
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.sqlite ];
          meta = {
            description = "Cross-device shared clipboard and file drop daemon, CLI, Web UI, and stdio MCP server";
            license = nixpkgs.lib.licenses.asl20;
            mainProgram = "chute";
          };
        };
        desktop = (import ./nix/desktop.nix { inherit pkgs; }).package;
      });

      checks = each (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        clippy = self.packages.${pkgs.stdenv.hostPlatform.system}.default.overrideAttrs (old: {
          pname = "chute-clippy";
          nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
          buildPhase = "cargo clippy --release --all-targets --offline -- -D warnings";
          doCheck = false;
          installPhase = "touch $out";
        });
        rustfmt =
          pkgs.runCommand "chute-rustfmt"
            {
              nativeBuildInputs = [
                pkgs.cargo
                pkgs.rustfmt
              ];
            }
            ''
              cd ${source}
              cargo fmt -- --check
              touch $out
            '';
      });

      devShells = each (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
        in
        {
          default = pkgs.mkShell {
            inputsFrom = [ self.packages.${system}.default ];
            packages = [
              pkgs.cargo
              pkgs.clippy
              pkgs.rustc
              pkgs.rustfmt
            ]
            ++ nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              pkgs.wl-clipboard
            ];
          };
          desktop = (import ./nix/desktop.nix { inherit pkgs; }).shell;
        }
        // nixpkgs.lib.optionalAttrs (system == "x86_64-linux" || system == "aarch64-darwin") {
          android =
            let
              androidPkgs = import nixpkgs {
                inherit system;
                config = {
                  android_sdk.accept_license = true;
                  allowUnfree = true;
                };
              };
              platform = "37";
              buildTools = "37.0.0";
              android = androidPkgs.androidenv.composeAndroidPackages {
                minPlatformVersion = platform;
                maxPlatformVersion = platform;
                buildToolsVersions = [ buildTools ];
                includeNDK = false;
                includeCmake = false;
                includeEmulator = false;
                includeSystemImages = false;
              };
              sdk = "${android.androidsdk}/libexec/android-sdk";
            in
            androidPkgs.mkShell {
              packages = [
                android.androidsdk
                androidPkgs.gradle_9
                androidPkgs.jdk21
              ];
              ANDROID_HOME = sdk;
              ANDROID_SDK_ROOT = sdk;
              JAVA_HOME = androidPkgs.jdk21.home;
              GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${sdk}/build-tools/${buildTools}/aapt2";
            };
        }
      );

      formatter = each (pkgs: pkgs.nixfmt);
    };
}
