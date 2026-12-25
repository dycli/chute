# Native Rune desktop app for Chute (Linux Vulkan/Wayland + macOS Metal/AppKit).
{ pkgs }:
let
  inherit (pkgs) lib;
  inherit (pkgs.stdenv.hostPlatform) isDarwin;

  buildInputs =
    [ pkgs.sqlite ]
    ++ lib.optionals (!isDarwin) (
      with pkgs;
      [
        fontconfig
        freetype
        libxkbcommon
        wayland
        libx11
        libxcb
        libxext
        libxrandr
        libxi
        libxcursor
        vulkan-loader
        zstd
      ]
    );

  runtimeLibraries = with pkgs; [
    vulkan-loader
    wayland
    libxkbcommon
    libx11
    libxcursor
    libxi
    libxrandr
  ];

  runtimeBins = lib.optionals (!isDarwin) (
    with pkgs;
    [
      wl-clipboard
      wtype
      xdg-utils
    ]
  );

  version = (lib.importTOML ../Cargo.toml).package.version;

  package = pkgs.rustPlatform.buildRustPackage (
    {
      pname = "chute-desktop";
      inherit version;
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.unions [
          ../Cargo.toml
          ../Cargo.lock
          ../assets
          ../src
          ../desktop
        ];
      };
      cargoRoot = "desktop";
      buildAndTestSubdir = "desktop";
      cargoHash = "sha256-5nUL1BkFXGvOf4LpdYxGQnADdhyV8Z1mntCtGbSqb0I=";
      meta = {
        description = "Native Rune desktop app for Chute Drop, Sync, Crate, and Zero-Knowledge Vault";
        license = lib.licenses.asl20;
        mainProgram = "chute-desktop";
      };
    }
    // lib.optionalAttrs (!isDarwin) {
      nativeBuildInputs = [
        pkgs.pkg-config
        pkgs.makeWrapper
      ];
      inherit buildInputs;
      postInstall = ''
        wrapProgram $out/bin/chute-desktop \
          --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath runtimeLibraries} \
          --prefix PATH : ${lib.makeBinPath runtimeBins}
        cat > $out/bin/chute-native-host <<EOF
        #!/bin/sh
        exec $out/bin/chute-desktop --native-messaging "\$@"
        EOF
        chmod +x $out/bin/chute-native-host
        install -Dm644 desktop/is.su.chute.desktop -t $out/share/applications
        install -Dm644 assets/icon-192.png $out/share/icons/hicolor/192x192/apps/is.su.chute.Desktop.png
      '';
    }
    // lib.optionalAttrs isDarwin {
      nativeBuildInputs = [ pkgs.pkg-config ];
      inherit buildInputs;
      postInstall = ''
        cat > $out/bin/chute-native-host <<EOF
        #!/bin/sh
        exec $out/bin/chute-desktop --native-messaging "\$@"
        EOF
        chmod +x $out/bin/chute-native-host
      '';
    }
  );

  shell = pkgs.mkShell {
    nativeBuildInputs = with pkgs; [
      cargo
      rustc
      clippy
      rustfmt
      pkg-config
      cmake
      perl
    ];
    inherit buildInputs;
    LD_LIBRARY_PATH = lib.optionalString (!isDarwin) (lib.makeLibraryPath runtimeLibraries);
  };
in
{
  inherit buildInputs runtimeLibraries package shell;
}
