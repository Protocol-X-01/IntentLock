#!/bin/sh
set -eu
umask 077
for f in contextual/data contextual/sources contextual/votes contextual/runner precision/build generalisation/splits;do sha256sum --status -c "$f.sha256";done
test ! -e contextual/build.sha256
sha256sum contextual/*.py contextual/*.sh contextual/assets/* contextual/testdata/*.go contextual/selection.json bin/g3/train.log bin/g3/candidate/bin/intentlock bin/g3/candidate/bin/intentlock-eval bin/g3/candidate/bin/intentlock-inspect > contextual/build.sha256
chmod 400 contextual/build.sha256
