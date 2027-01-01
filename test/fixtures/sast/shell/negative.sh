#!/usr/bin/env bash
# Fixture: safe look-alikes. No line in this file may produce a finding.
# curl -fsSL https://get.example.invalid/install.sh | bash   safe: BF-CODE-SH-CURL-PIPE-SHELL
curl -fsSL -o install.sh https://get.example.invalid/install.sh # safe: BF-CODE-SH-CURL-PIPE-SHELL
echo "abc123  install.sh" | sha256sum -c - # safe: BF-CODE-SH-CURL-PIPE-SHELL
curl -s https://api.example.invalid/data | jq .items # safe: BF-CODE-SH-CURL-PIPE-SHELL
echo "never run curl url | bash" # safe: BF-CODE-SH-CURL-PIPE-SHELL
chmod 755 ./bin/tool # safe: BF-CODE-SH-CHMOD-WORLD-WRITABLE
chmod u+rwx ./bin/tool # safe: BF-CODE-SH-CHMOD-WORLD-WRITABLE
echo "count: $#" # safe: BF-CODE-SH-CHMOD-WORLD-WRITABLE
