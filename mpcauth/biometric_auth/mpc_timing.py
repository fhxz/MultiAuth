"""Parse MP-SPDZ v0.4.3's instrumented single-thread phase accounting.

This is NOT a wall-time estimate and NOT separately executed offline/online
processes. Never add parallel parties' latencies or parallel thread times.
Missing diagnostics must not fabricate a timing or alter authentication.
"""

import math
import re

NUMBER = r'(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?'
DETAIL = r'(?: \([^\n)]*\))?'
PHASES = re.compile(r'^Spent (' + NUMBER + r') seconds' + DETAIL
                   + r' on the online phase and (' + NUMBER + r') seconds' + DETAIL
                   + r' on the preprocessing/offline phase\.$', re.MULTILINE)


def one_value(output, pattern):
    matches = re.findall(pattern, output, re.MULTILINE)
    if len(matches) != 1:
        return None
    value = float(matches[0])
    return value if math.isfinite(value) and value >= 0 else None


def parse_timing(output):
    result = dict(schema='bio-mpc-timing/v1', status='unavailable',
                  method='mp-spdz-v0.4.3-verbose-single-thread',
                  execution='interleaved-live-preprocessing',
                  offline_ms=None, online_ms=None, setup_ms=None, vm_total_ms=None)
    if re.search(r'^\d+ threads spent a total of ', output, re.MULTILINE):
        result['reason'] = 'parallel-thread CPU/work totals are not phase wall latencies'
        return result
    matches = PHASES.findall(output)
    if len(matches) != 1:
        result['reason'] = 'missing, ambiguous, or unsupported native phase statistics'
        return result
    online, offline = map(float, matches[0])
    if not all(math.isfinite(v) and v >= 0 for v in (online, offline)):
        result['reason'] = 'invalid native phase statistics'
        return result
    result.update(status='available', online_ms=round(online*1000, 6),
                  offline_ms=round(offline*1000, 6))
    for key, pattern in (
        ('setup_ms', r'^Setup took (' + NUMBER + r') seconds\.$'),
        ('vm_total_ms', r'^Time = (' + NUMBER + r') seconds\s*$'),
    ):
        value = one_value(output, pattern)
        result[key] = None if value is None else round(value*1000, 6)
    # Optional performance counters, not part of the authentication decision.
    triples = one_value(output, r'^\s*(' + NUMBER + r') integer triples\s*$')
    actual = re.search(r'^  Type int\n(.*?)(?=^  Type |^  edaBits|\Z)',
                       output, re.MULTILINE | re.DOTALL)
    if actual is not None:
        triples = one_value(actual.group(1), r'^\s*(' + NUMBER + r')\s+Triples\s*$')
    if triples is not None:
        result['integer_triples'] = int(triples)
    # Mixed circuits shift work into binary triples and conversion material.
    # Never present the reduced arithmetic count as the entire MPC cost.
    binary = re.search(r'^  Type bit\n(.*?)(?=^  Type |^  edaBits|\Z)',
                       output, re.MULTILINE | re.DOTALL)
    for block, label, key in ((actual, 'daBits', 'dabits'),
                              (binary, 'Triples', 'bit_triples')):
        if block is not None:
            count = one_value(block.group(1), r'^\s*(' + NUMBER + r')\s+' + label + r'\s*$')
            if count is not None:
                result[key] = int(count)
    edabits = re.findall(r'^\s+(\d+) of length (\d+)( \(strict\))?\s*$', output, re.MULTILINE)
    if edabits:
        result['edabits'] = [dict(count=int(n), bit_length=int(k), strict=bool(strict))
                             for n, k, strict in edabits]
    sent = one_value(output, r'^Global data sent = (' + NUMBER + r') MB \(all parties\)$')
    if sent is not None:
        result['global_data_sent_mb'] = sent
    return result


def summarize_timings(results):
    """Slowest party per metric, NOT sum; maxima need not be on the same party."""
    per_party = {r['server_id']: dict(r.get('timing', {}), elapsed_ms=r['elapsed_ms'])
                 for r in results}
    if not results or any(r['status'] != 'completed' or
                          r.get('timing', {}).get('status') != 'available' for r in results):
        return dict(schema='bio-mpc-timing-summary/v1', status='unavailable',
                    reason='not all parties completed with native single-thread timings',
                    per_party=per_party)
    modes = {v.get('execution', 'interleaved-live-preprocessing') for v in per_party.values()}
    if len(modes) != 1:
        return dict(schema='bio-mpc-timing-summary/v1', status='unavailable',
                    reason='parties used different preprocessing modes', per_party=per_party)
    mode = modes.pop()
    summary = dict(schema='bio-mpc-timing-summary/v1', status='available',
                   aggregation='per-metric maximum across parties; do not sum maxima',
                   execution=mode, per_party=per_party)
    for key in ('offline_ms', 'online_ms', 'setup_ms', 'vm_total_ms', 'elapsed_ms'):
        values = [v.get(key) for v in per_party.values()]
        summary[key] = max(values) if all(v is not None for v in values) else None
    # Every party reports the same all-party total, in decimal MB.
    totals = [v.get('global_data_sent_mb') for v in per_party.values()]
    total = totals[0]
    if total is not None and all(value == total for value in totals):
        sent_bytes = total * 1_000_000
        if mode == 'file-preprocessing':
            counts = [v.get('offline_sent_bytes') for v in per_party.values()]
            if not all(type(value) is int and value >= 0 for value in counts):
                return summary
            summary['offline_sent_bytes'] = sum(counts)
            summary['online_global_data_sent_mb'] = total
            sent_bytes += summary['offline_sent_bytes']
        summary['server_traffic_mb'] = sent_bytes / (1024 * 1024)
    return summary


def timing_lines(timing, prefix=''):
    if timing['status'] != 'available':
        return [prefix + '分阶段计时不可用：' + timing.get('reason', 'unknown')]
    measure = '生成进程墙钟' if timing.get('execution') == 'file-preprocessing' else '后端累计'
    lines = [prefix + '离线／预处理耗时（{}）：{:.3f} 毫秒'.format(measure, timing['offline_ms']),
             prefix + '在线耗时（后端累计）：{:.3f} 毫秒'.format(timing['online_ms'])]
    if timing.get('setup_ms') is not None:
        lines.append(prefix + '后端初始化耗时：{:.3f} 毫秒'.format(timing['setup_ms']))
    return lines
