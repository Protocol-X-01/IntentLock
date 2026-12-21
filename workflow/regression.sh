#!/bin/bash
set -euo pipefail
for test in regression check;do
 sed -e 's/bankfixture/fixture/g;s/intentlock-reconcile/intentlock-workflow/g' reconciliation/$test.py >bin/g10/$test.py
 python3 bin/g10/$test.py
done
python3 workflow/challenge.py
python3 workflow/negative.py
