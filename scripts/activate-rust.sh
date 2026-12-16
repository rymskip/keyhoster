#!/usr/bin/env bash
set -eu

# Set here, not in [activation.env]: pixi applies that after this script, and the
# conda rustup package points RUSTUP_HOME into the environment before it.
export RUSTUP_HOME="$HOME/.pixi/envs/rustup/.rustup"

for tool in cargo rustc rustdoc rustfmt cargo-fmt cargo-clippy clippy-driver; do
    if [ ! -e "$CONDA_PREFIX/bin/$tool" ]; then
        ln -s rustup "$CONDA_PREFIX/bin/$tool"
    fi
done

export PATH="$CONDA_PREFIX/bin:$PATH"

# conda-forge's rustup is a static musl build, so a fresh RUSTUP_HOME would default to
# the musl toolchain, whose binaries cannot run on a glibc system.
if [ "$(uname -s)" = Linux ] && ! grep -qs '^default_host_tuple' "$RUSTUP_HOME/settings.toml"; then
    rustup set default-host "$(uname -m)-unknown-linux-gnu"
fi
