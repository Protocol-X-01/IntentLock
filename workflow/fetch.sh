#!/bin/bash
# Fetch study dependencies only.
set -euo pipefail
umask 077
mkdir -p bin/g10
cd bin/g10
rev=6802b4d859d2773eea72c2315b3a9f027a2893a0
if [[ ! -e stores ]];then
 git init -q stores
 git -C stores fetch --depth 1 https://github.com/openfga/sample-stores "$rev"
 git -C stores checkout -q --detach FETCH_HEAD
fi
[[ $(git -C stores rev-parse HEAD) == "$rev" && -z $(git -C stores status --porcelain --untracked-files=all) ]]
if [[ ! -e fga ]];then
 curl -fsSL https://github.com/openfga/cli/releases/download/v0.9.0/fga_0.9.0_linux_amd64.tar.gz -o fga.tgz
 echo 'c09b7e843d7015200b91d6a072c2667d04baa8b1792720700ab7c3f99e23a1e9  fga.tgz'|sha256sum -c -
 tar -xzf fga.tgz fga
fi
echo '013cb47f88ea347df9e9817301b716a722449e2bd58d5122f7306a23c91df23f  fga'|sha256sum -c -
