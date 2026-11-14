#!/usr/bin/env bash
# Install jsanaliz and its external analysis tools using the standard Go bin path.
# Tested for Kali/Debian-style systems. Re-running the script is safe.

set -Eeuo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_DIR="${JSANALIZ_TOOLS_DIR:-$HOME/cybersec/tools}"
LINKFINDER_DIR="${LINKFINDER_DIR:-$TOOLS_DIR/LinkFinder}"
LINKFINDER_VENV="${LINKFINDER_VENV:-$LINKFINDER_DIR/.venv}"
JSLEAK_VENV="${JSLEAK_VENV:-$HOME/.local/share/jsanaliz/venvs/jsleak}"

log()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[-]\033[0m %s\n' "$*" >&2; exit 1; }

on_error() {
    local status=$?
    printf '\033[1;31m[-]\033[0m Setup failed on line %s (exit %s).\n' "${BASH_LINENO[0]:-?}" "$status" >&2
    exit "$status"
}
trap on_error ERR

# ----- System prerequisites -----

install_system_packages() {
    command -v apt-get >/dev/null 2>&1 || die "apt-get not found. Install git, Go >= 1.21, Python 3, and python3-venv manually."

    local -a sudo_cmd=()
    if [[ "$EUID" -ne 0 ]]; then
        command -v sudo >/dev/null 2>&1 || die "sudo is required to install system packages."
        sudo_cmd=(sudo)
    fi

    local -a packages=(git ca-certificates curl python3 python3-venv python3-pip build-essential)
    if ! command -v go >/dev/null 2>&1; then
        packages+=(golang-go)
    fi

    log "Installing system prerequisites with apt"
    "${sudo_cmd[@]}" apt-get update
    "${sudo_cmd[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"
}

install_system_packages

for bin in git python3 go; do
    command -v "$bin" >/dev/null 2>&1 || die "Required command not found after system setup: $bin"
done

GO_VERSION="$(go env GOVERSION | sed 's/^go//')"
GO_MAJOR="${GO_VERSION%%.*}"
GO_REST="${GO_VERSION#*.}"
GO_MINOR="${GO_REST%%.*}"
if [[ "$GO_MAJOR" -lt 1 || ( "$GO_MAJOR" -eq 1 && "$GO_MINOR" -lt 23 ) ]]; then
    die "Go 1.23+ is required by this project; found $GO_VERSION."
fi

# Keep Go-installed tools in the same location as normal `go install` tools.
GO_BIN="$(go env GOBIN)"
if [[ -z "$GO_BIN" ]]; then
    GOPATH_VALUE="$(go env GOPATH)"
    GO_BIN="${GOPATH_VALUE%%:*}/bin"
fi
mkdir -p "$GO_BIN"
GO_BIN="$(cd -- "$GO_BIN" && pwd)"
export GOBIN="$GO_BIN"
export PATH="$GO_BIN:$PATH"

log "Go version: $(go version)"
log "Go binaries will be installed into: $GO_BIN"

# ----- Go-based tools -----

log "Installing jsluice with go install"
GOTOOLCHAIN=auto go install github.com/BishopFox/jsluice/cmd/jsluice@latest

# Install TruffleHog from its official prebuilt release. Building the full
# TruffleHog source tree is expensive and can trigger a separate Go toolchain
# download; jsanaliz only needs the standalone executable.
log "Installing TruffleHog prebuilt release into $GO_BIN"
TRUFFLEHOG_INSTALLER="$(mktemp)"
if ! curl -fsSL \
    https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
    -o "$TRUFFLEHOG_INSTALLER"; then
    rm -f "$TRUFFLEHOG_INSTALLER"
    die "Could not download the official TruffleHog installer."
fi
sh "$TRUFFLEHOG_INSTALLER" -b "$GO_BIN"
rm -f "$TRUFFLEHOG_INSTALLER"

# ----- Python-based tools -----

mkdir -p "$TOOLS_DIR"
if [[ -f "$LINKFINDER_DIR/linkfinder.py" ]]; then
    log "Reusing LinkFinder checkout: $LINKFINDER_DIR"
elif [[ -e "$LINKFINDER_DIR" ]]; then
    die "$LINKFINDER_DIR already exists but does not contain linkfinder.py. Move it or set LINKFINDER_DIR to another path."
else
    log "Cloning LinkFinder"
    git clone https://github.com/GerbenJavado/LinkFinder.git "$LINKFINDER_DIR"
fi

log "Creating/updating LinkFinder virtual environment"
python3 -m venv "$LINKFINDER_VENV"
"$LINKFINDER_VENV/bin/python" -m pip install --upgrade pip
"$LINKFINDER_VENV/bin/python" -m pip install --upgrade -r "$LINKFINDER_DIR/requirements.txt"

log "Creating/updating jsleak virtual environment"
python3 -m venv "$JSLEAK_VENV"
"$JSLEAK_VENV/bin/python" -m pip install --upgrade pip
"$JSLEAK_VENV/bin/python" -m pip install --upgrade "git+https://github.com/zainnadeem786/jsleak.git"

if [[ ! -x "$JSLEAK_VENV/bin/jsleak" ]]; then
    die "jsleak installation completed but $JSLEAK_VENV/bin/jsleak was not created."
fi

# Expose the Python CLI in the same ~/go/bin directory as Go-installed tools.
if [[ -e "$GO_BIN/jsleak" && ! -L "$GO_BIN/jsleak" ]]; then
    warn "$GO_BIN/jsleak already exists and is not a symlink; leaving it untouched."
else
    ln -sfn "$JSLEAK_VENV/bin/jsleak" "$GO_BIN/jsleak"
fi

# ----- Build and install jsanaliz itself -----

[[ -f "$PROJECT_DIR/go.mod" ]] || die "go.mod is missing from $PROJECT_DIR. Keep the included go.mod beside jsanaliz.go."
[[ -f "$PROJECT_DIR/jsanaliz.go" ]] || die "jsanaliz.go is missing from $PROJECT_DIR."

log "Building and installing jsanaliz with go install"
(
    cd "$PROJECT_DIR"
    GOTOOLCHAIN=auto go install .
)

# ----- Persistent environment configuration -----

CONFIG_DIR="$HOME/.config/jsanaliz"
ENV_FILE="$CONFIG_DIR/env.sh"
mkdir -p "$CONFIG_DIR"

shell_quote() {
    local value=${1//\'/\'\\\'\'}
    printf "'%s'" "$value"
}

{
    printf 'export PATH=%s:"$PATH"\n' "$(shell_quote "$GO_BIN")"
    printf 'export LINKFINDER_SCRIPT=%s\n' "$(shell_quote "$LINKFINDER_DIR/linkfinder.py")"
    printf 'export LINKFINDER_PYTHON=%s\n' "$(shell_quote "$LINKFINDER_VENV/bin/python")"
} > "$ENV_FILE"

PROFILE_BLOCK_START="# >>> jsanaliz environment >>>"
PROFILE_BLOCK_END="# <<< jsanaliz environment <<<"
for rc in "$HOME/.zshrc" "$HOME/.bashrc"; do
    [[ -f "$rc" ]] || continue
    if ! grep -Fq "$PROFILE_BLOCK_START" "$rc"; then
        {
            printf '\n%s\n' "$PROFILE_BLOCK_START"
            printf '[ -f "$HOME/.config/jsanaliz/env.sh" ] && . "$HOME/.config/jsanaliz/env.sh"\n'
            printf '%s\n' "$PROFILE_BLOCK_END"
        } >> "$rc"
        log "Added jsanaliz environment loading to $rc"
    fi
done

# ----- Verify installation -----

log "Verifying installed commands"
for bin in jsanaliz jsluice trufflehog jsleak; do
    if command -v "$bin" >/dev/null 2>&1; then
        printf '  [OK] %-12s %s\n' "$bin" "$(command -v "$bin")"
    else
        warn "$bin is not currently resolvable in PATH"
    fi
done

"$LINKFINDER_VENV/bin/python" "$LINKFINDER_DIR/linkfinder.py" -h >/dev/null
"$JSLEAK_VENV/bin/jsleak" --help >/dev/null
"$GO_BIN/jsluice" --help >/dev/null
"$GO_BIN/trufflehog" --version
"$GO_BIN/jsanaliz" version

log "Setup complete. Open a new terminal or run: source ~/.zshrc"
printf '\nNext: jsanaliz discover -v example.com\n'
