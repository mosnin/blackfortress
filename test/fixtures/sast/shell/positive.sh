#!/usr/bin/env bash
# Fixture: every line marked "expect:" must produce that rule and nothing else.
set -euo pipefail
curl -fsSL https://get.example.invalid/install.sh | bash # expect: BF-CODE-SH-CURL-PIPE-SHELL
wget -qO- https://get.example.invalid/setup | sudo -E sh # expect: BF-CODE-SH-CURL-PIPE-SHELL
bash <(curl -fsSL https://get.example.invalid/x.sh) # expect: BF-CODE-SH-CURL-PIPE-SHELL
sh -c "$(curl -fsSL https://get.example.invalid/y.sh)" # expect: BF-CODE-SH-CURL-PIPE-SHELL
chmod 777 /var/run/app.sock # expect: BF-CODE-SH-CHMOD-WORLD-WRITABLE
chmod -R a+rwx ./data # expect: BF-CODE-SH-CHMOD-WORLD-WRITABLE
