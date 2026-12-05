#!/bin/bash
set -e

echo "Installing Rust..."
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source $HOME/.cargo/env

echo "Cloning and compiling EveryCrypt..."
git clone https://github.com/evphrate/everycrypt.git
cd everycrypt
cargo build --release

echo "EveryCrypt installed successfully!"
