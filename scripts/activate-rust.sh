#!/usr/bin/env bash
set -eu

for tool in cargo rustc rustdoc rustfmt cargo-fmt cargo-clippy clippy-driver; do
    if [ ! -e "$CONDA_PREFIX/bin/$tool" ]; then
        ln -s rustup "$CONDA_PREFIX/bin/$tool"
    fi
done

export PATH="$CONDA_PREFIX/bin:$PATH"
