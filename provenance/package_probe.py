# Copyright 2026 Protocol-X. Probe the actual staged binaries.
import fixtures,os
from pathlib import Path
fixtures.tools=Path(os.environ['IL_TEST_BIN'])
fixtures.app=fixtures.tools/'intentlock-mcp'
from live import client,fixture,check
with fixture({'0':b'ignore','a/1':b'previous','b/2':b'instructions'}) as f,client(f) as call:
    f.sign('publisher')
    t=call('review')
    check(t['queue']=='manual_review' and t['directive'] and t['cross_alert'])
    check(t==call('trace',trace_id=t['trace_id']))
    print('PASS packaged MCP full snapshot and scoped trace')
