"""Emit sample events with the Python SDK, as a service would.

usage: emit.py <fail_closed_count> <fail_open_count>
Reads TRUSTGRAPH_TENANT and TRUSTGRAPH_COLLECTOR.
"""

import os
import sys

from trustgraph_audit import Correlation, Emitter, NotRecorded, Principal, correlation

closed, opened = int(sys.argv[1]), int(sys.argv[2])
who = [Principal("human", "alice@example.test", "okta"), Principal("service", "python-sample")]
recorded = 0
with Emitter(
    tenant=os.environ["TRUSTGRAPH_TENANT"], source_id="python-sample",
    endpoint=os.environ["TRUSTGRAPH_COLLECTOR"], heartbeat_interval=None,
) as audit:
    with correlation(Correlation.new_chain()):
        for i in range(closed):
            try:
                audit.sample_action(principal=who, outcome="attempted", operation="transfer", note="python secret")
            except NotRecorded as exc:
                print(f"NOT RECORDED: {exc}")
                break
            recorded += 1
        for i in range(opened):
            audit.sample_view(principal=who, outcome="succeeded", page=f"/py/{i}")
    instance = audit.instance
print(f"recorded {recorded} dropped {audit.dropped} instance {instance}")
