#!/usr/bin/env sh

# gate-agent Installation Script
#
# Downloads the matching release archive, verifies its checksum, and installs
# gate-agent to a local bin directory.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/CrazyEggInc/gate-agent/refs/heads/master/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/CrazyEggInc/gate-agent/refs/heads/master/install.sh | VERSION=1.2.3 sh
#   curl -fsSL https://raw.githubusercontent.com/CrazyEggInc/gate-agent/refs/heads/master/install.sh | GATE_AGENT_INSTALL_DIR=/usr/local/bin sh
#
# Environment variables:
#   VERSION                  Version to install, with or without leading v. Defaults to the approved stable version.
#   GATE_AGENT_DOWNLOAD_URL  Base GitHub release URL override for testing.
#   GATE_AGENT_INSTALL_DIR   Install directory. Defaults to ~/.local/bin.

set -eu

REPO="CrazyEggInc/gate-agent"
BIN_NAME="gate-agent"
VERSION_INPUT="${VERSION:-latest}"

print_status() {
  printf '[INFO] %s\n' "$1" >&2
}

print_success() {
  printf '[SUCCESS] %s\n' "$1" >&2
}

print_warning() {
  printf '[WARNING] %s\n' "$1" >&2
}

print_error() {
  printf '[ERROR] %s\n' "$1" >&2
}

fail() {
  print_error "$1"
  exit 1
}

normalize_version() {
  case "$VERSION_INPUT" in
    latest)
      VERSION="0.0.10"
      ;;
    v*)
      VERSION="${VERSION_INPUT#v}"
      ;;
    *)
      VERSION="$VERSION_INPUT"
      ;;
  esac
}

detect_linux_libc() {
  if command -v getconf >/dev/null 2>&1; then
    if getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
      printf '%s\n' glibc
      return 0
    fi
  fi

  if command -v ldd >/dev/null 2>&1; then
    ldd_output="$(ldd --version 2>&1 || true)"
    case "$ldd_output" in
      *musl*)
        printf '%s\n' musl
        return 0
        ;;
    esac
  fi

  printf '%s\n' unknown
}

detect_platform() {
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"

  case "$os-$arch" in
    linux-x86_64|linux-amd64)
      TARGET="linux-x64"
      linux_libc="$(detect_linux_libc)"
      case "$linux_libc" in
        musl)
          if [ "$linux_libc" = "musl" ]; then
            TARGET="linux-x64-musl"
          fi
          ;;
        glibc|unknown)
          ;;
      esac
      ;;
    darwin-arm64|darwin-aarch64)
      TARGET="macos-arm64"
      ;;
    *)
      fail "unsupported platform: $os-$arch"
      ;;
  esac

  print_status "Platform: $TARGET"
}

download_file() {
  url="$1"
  output="$2"

  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$output"
  elif command -v wget >/dev/null 2>&1; then
    wget -q "$url" -O "$output"
  else
    fail "curl or wget is required"
  fi
}

create_install_dir() {
  bin_dir="${GATE_AGENT_INSTALL_DIR:-$HOME/.local/bin}"

  case "$bin_dir" in
    "~")
      bin_dir="$HOME"
      ;;
    "~/"*)
      bin_dir="$HOME/${bin_dir#~/}"
      ;;
  esac

  BIN_DIR="$bin_dir"

  if [ ! -d "$BIN_DIR" ]; then
    print_status "Creating install directory: $BIN_DIR"
    mkdir -p "$BIN_DIR" || fail "could not create install directory: $BIN_DIR"
  fi

  print_status "Install dir: $BIN_DIR"
}

create_temp_dir() {
  TEMP_DIR="$(mktemp -d -t gate-agent-install.XXXXXX)"
  chmod 700 "$TEMP_DIR"
  trap 'rm -rf "$TEMP_DIR"' EXIT INT TERM HUP
}

release_urls() {
  base_url="${GATE_AGENT_DOWNLOAD_URL:-https://github.com/$REPO/releases}"

  case "$VERSION" in
    0.0.10) MANIFEST_SHA256=d0597b5ad483fcd0fb9c659f858e3552d28cb4474180e9a28e5beea30ba9962f ;;
    0.0.9) MANIFEST_SHA256=8cdb08d06f8b5beed00e1ebe64e3a0a3ac5ba8df04777b54a334757e1d9fd1c3 ;;
    0.0.8) MANIFEST_SHA256=febd56302735e33563f7af098f517e44ff2eacebed6cc10ef1cd5be10ca1a8b9 ;;
    0.0.7) MANIFEST_SHA256=7bf71373bb17d69056852bdb2195a993a8e830477b5eb638833f681c2b3d1961 ;;
    0.0.6) MANIFEST_SHA256=94eecab7b152bf7701bacd5e366d57d5aa369e9840feebde454f87924287be50 ;;
    0.0.5) MANIFEST_SHA256=6ed08602998130c1d421ec8272b2717f457b85f50c5fdf0c432684f8520740ed ;;
    0.0.4) MANIFEST_SHA256=77b6ec959cd827d6b3d01decf78aa642ddeea0547434739b97559595e2d7f7ee ;;
    0.0.3) MANIFEST_SHA256=cb47d112fdce1886eb430610f47b69cddd9b4e6cb40b857530b30d53a37fed0f ;;
    0.0.2) MANIFEST_SHA256=9f73cf55c995fec0b44624e23c3c94ed3d7c8fd0b18a9b34c6a00b9722b7283e ;;
    0.0.2-beta) MANIFEST_SHA256=5338c5ba41ffcd2b9de62deff0fd3a15ef049c1375bd10fa7b5bd998c135eef1 ;;
    0.0.1) MANIFEST_SHA256=63df9f2eb0a6929bda6fe36499e435fb0b4f88841d97cd242d1bb1a897b4df6a ;;
    *) fail "no approved checksum manifest for this version" ;;
  esac
  ARCHIVE="gate-agent-v$VERSION-$TARGET.tar.gz"
  CHECKSUMS="gate-agent-v$VERSION-sha256sums.txt"
  DOWNLOAD_URL="$base_url/download/v$VERSION"
  print_status "Version: v$VERSION"
}

verify_checksum() {
  checksum_line="$1"
  if command -v shasum >/dev/null 2>&1; then
    printf '%s\n' "$checksum_line" | shasum -a 256 -c -
  elif command -v sha256sum >/dev/null 2>&1; then
    printf '%s\n' "$checksum_line" | sha256sum --check -
  else
    fail "shasum or sha256sum is required"
  fi
}

install_cli() {
  archive_path="$TEMP_DIR/$ARCHIVE"
  checksums_path="$TEMP_DIR/$CHECKSUMS"
  install_path="$BIN_DIR/$BIN_NAME"

  print_status "Downloading checksum manifest"
  download_file "$DOWNLOAD_URL/$CHECKSUMS" "$checksums_path"

  (
    cd "$TEMP_DIR"
    verify_checksum "$MANIFEST_SHA256  $CHECKSUMS"
  ) || fail "checksum manifest does not match the approved release"

  print_status "Downloading gate-agent"
  download_file "$DOWNLOAD_URL/$ARCHIVE" "$archive_path"

  print_status "Verifying checksum"
  (
    cd "$TEMP_DIR"
    checksum_line="$(awk -v archive="$ARCHIVE" '$2 == archive { print; found = 1; exit } END { if (!found) exit 1 }' "$CHECKSUMS")" || fail "checksum not found for $ARCHIVE"
    verify_checksum "$checksum_line"
  )

  print_status "Extracting archive"
  tar -xzf "$archive_path" -C "$TEMP_DIR"

  if [ ! -f "$TEMP_DIR/$BIN_NAME" ]; then
    fail "could not find $BIN_NAME in downloaded archive"
  fi

  print_status "Installing to $install_path"
  mv "$TEMP_DIR/$BIN_NAME" "$install_path"
  chmod 755 "$install_path"
}

check_path() {
  case ":$PATH:" in
    *":$BIN_DIR:"*) return 0 ;;
    *) return 1 ;;
  esac
}

detect_shell_profile() {
  shell_name="$(basename "${SHELL:-}")"

  case "$shell_name" in
    bash)
      if [ -f "$HOME/.bash_profile" ]; then
        SHELL_PROFILE="$HOME/.bash_profile"
      elif [ -f "$HOME/.bashrc" ]; then
        SHELL_PROFILE="$HOME/.bashrc"
      else
        SHELL_PROFILE="$HOME/.bash_profile"
      fi
      SHELL_RELOAD_COMMAND=". \"$SHELL_PROFILE\""
      ;;
    zsh)
      SHELL_PROFILE="$HOME/.zshrc"
      SHELL_RELOAD_COMMAND=". \"$SHELL_PROFILE\""
      ;;
    fish)
      SHELL_PROFILE="$HOME/.config/fish/config.fish"
      SHELL_RELOAD_COMMAND="source \"$SHELL_PROFILE\""
      ;;
    *)
      SHELL_PROFILE="$HOME/.profile"
      SHELL_RELOAD_COMMAND=". \"$SHELL_PROFILE\""
      ;;
  esac
}

print_path_update_failure() {
  print_warning "Failed to update PATH in $SHELL_PROFILE. Add $BIN_DIR to your PATH manually."
}

setup_path() {
  detect_shell_profile

  case "$(basename "${SHELL:-}")" in
    fish)
      path_export="set -gx PATH $BIN_DIR \$PATH"
      profile_dir="$(dirname "$SHELL_PROFILE")"
      mkdir -p "$profile_dir" 2>/dev/null || { print_path_update_failure; return 1; }
      touch "$SHELL_PROFILE" 2>/dev/null || { print_path_update_failure; return 1; }
      if ! grep -qF "$path_export" "$SHELL_PROFILE" 2>/dev/null; then
        print_status "Updating shell PATH in $SHELL_PROFILE"
        printf '%s\n' "$path_export" >> "$SHELL_PROFILE" 2>/dev/null || { print_path_update_failure; return 1; }
      fi
      ;;
    *)
      path_export="export PATH=\"$BIN_DIR:\$PATH\""
      touch "$SHELL_PROFILE" 2>/dev/null || { print_path_update_failure; return 1; }
      if ! grep -qF "$path_export" "$SHELL_PROFILE" 2>/dev/null; then
        print_status "Updating shell PATH in $SHELL_PROFILE"
        {
          printf '\n'
          printf '%s\n' '# Added by gate-agent installer'
          printf '%s\n' "$path_export"
        } >> "$SHELL_PROFILE" 2>/dev/null || { print_path_update_failure; return 1; }
      fi
      ;;
  esac

  print_success "Added $BIN_DIR to PATH"
  print_warning "Restart your shell or run: $SHELL_RELOAD_COMMAND"
}

verify_installation() {
  if PATH="$BIN_DIR:$PATH" "$BIN_NAME" version >/dev/null 2>&1; then
    print_success "Installation verified"
  else
    print_warning "Install could not be verified with '$BIN_NAME version'"
  fi
}

show_next_steps() {
  printf '\n' >&2
  printf 'Next steps:\n' >&2

  if ! check_path; then
    if [ "${PATH_UPDATE_STATUS:-not_needed}" = "updated" ]; then
      printf '  1. Restart your shell or run: %s\n' "$SHELL_RELOAD_COMMAND" >&2
    else
      printf '  1. Add %s to your PATH\n' "$BIN_DIR" >&2
    fi
    printf '  2. Run %s config init\n' "$BIN_NAME" >&2
  else
    printf '  1. Run %s config init\n' "$BIN_NAME" >&2
  fi
}

main() {
  normalize_version
  detect_platform
  create_install_dir
  create_temp_dir
  release_urls
  install_cli

  PATH_UPDATE_STATUS="not_needed"
  if ! check_path; then
    if setup_path; then
      PATH_UPDATE_STATUS="updated"
    else
      PATH_UPDATE_STATUS="failed"
    fi
  fi

  verify_installation
  print_success "Installation complete"
  show_next_steps
}

main "$@"
