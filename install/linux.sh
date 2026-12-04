#!/bin/bash
set -e

echo "Installing dependencies..."
sudo apt update && sudo apt install -y build-essential pkg-config libssl-dev libgtk-3-dev cmake curl

echo "Installing Rust..."
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source $HOME/.cargo/env

echo "Cloning and compiling EveryCrypt..."
git clone https://github.com/evphrate/everycrypt.git
cd everycrypt
cargo build --release

echo "Installing..."
sudo cp target/release/everycrypt /usr/local/bin/

echo "Cleaning up..."
cd ..
rm -rf everycrypt

echo "EveryCrypt installed successfully!"
