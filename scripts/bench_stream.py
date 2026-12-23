#!/usr/bin/env python3
"""离线 A/B：python3.12 -B scripts/bench_stream.py [--paced]

合成累计快照；保留 stream_gemini_turn、逐帧统计和最终汇总。只把 curl 传输层
换成内存回放，不含鉴权、远端生成、worker 启动或任务落盘。按本地 Git 历史对照。
"""

import codecs
import json
import os
import sys
import time
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from unittest.mock import patch

from bench_baseline import BASE, ROOT, baseline

LINE = '詳見 example_42：x = "a[b]"; path\\log = 1234.5。\n'


def fixture(size, step):
    text = (LINE * (size // len(LINE) + 1))[:size]
    packets = []
    for end in range(step, size + 1, step):
        response = {'modelResponses': [{'markdownResponse': text[:end]}]}
        gen = {'phase': 'COMPLETED' if end == size else 'IN_PROGRESS', 'turn': {'response': response}}
        obj = json.dumps({'data': {'generate': gen}}, ensure_ascii=False, separators=(',', ':'))
        data = ((")]}'\n[" if not packets else ',') + obj + (']' if end == size else '')).encode()
        packets.append([data[i:i + 4096] for i in range(0, len(data), 4096)])
    return text, packets


def run_once(core, tracker, frames, packets, gap):
    trace = []
    packet_id = part_id = 0

    class TracedTracker(tracker):
        def observe_snapshot(self, snap, now=None):
            super().observe_snapshot(snap, now)
            trace.append((packet_id, part_id, snap['text'], self.output_tokens))

    def replay(*, on_frame, **_):
        nonlocal packet_id, part_id
        parser = frames()
        decoder = codecs.getincrementaldecoder('utf-8')()
        items, raw = [], []
        start = time.perf_counter()
        for packet_id, packet in enumerate(packets):
            if gap and (remaining := start + gap * packet_id - time.perf_counter()) > 0:
                time.sleep(remaining)  # 固定到达时刻，处理耗时可与等待重叠
            for part_id, part in enumerate(packet):
                block = decoder.decode(part)
                raw.append(block)
                for item in parser.push(block):
                    items.append(item)
                    if not core._is_xsrf_400_frame(item):
                        on_frame(core.extract_frame_snapshot(item), item)
        return '200', ''.join(raw), items, False, '', False

    with patch.object(core, '_stream_http_raw_callback', replay), patch.object(core, 'StreamSpeedTracker', TracedTracker):
        cpu = time.process_time_ns()
        begin = time.perf_counter_ns()
        result = core.stream_gemini_turn('bench', {}, '', transport='http', allow_unauth=True,
                                        persist_conversation=False)
        elapsed = (time.perf_counter_ns() - begin) / 1e6
        used = (time.process_time_ns() - cpu) / 1e6
    assert result['ok']
    return elapsed, used, trace, result['summary']


def bench(current, old, size, step, gap=0.0):
    text, packets = fixture(size, step)
    modes = {}
    if old:
        modes['base'] = old, old.StreamSpeedTracker, old.GraphQLArrayStreamParser
        if not gap:
            modes['count'] = old, current.StreamSpeedTracker, old.GraphQLArrayStreamParser
            modes['parse'] = old, old.StreamSpeedTracker, current.GraphQLArrayStreamParser
    modes['current'] = current, current.StreamSpeedTracker, current.GraphQLArrayStreamParser
    wall = {k: [] for k in modes}
    cpu = {k: [] for k in modes}
    keys = list(modes)
    reference = None
    repeats = 3 if gap else 7
    for run in range(repeats + 1):  # 一轮预热，轮换执行顺序
        shift = run % len(keys)
        for key in keys[shift:] + keys[:shift]:
            ms, used, trace, summary = run_once(*modes[key], packets, gap)
            assert summary['text'] == text and summary['phases'][-1] == 'COMPLETED'
            assert summary['telemetry']['output_tokens_est'] == current.estimate_gemini_tokens(text)
            assert len(trace) == len(packets) and all(p == i and b == len(packets[i]) - 1 and s == text[:(i + 1) * step]
                                                      for i, (p, b, s, _) in enumerate(trace))
            if reference is None:
                reference = trace
            assert trace == reference, '帧内容、发出分块位置或 token 数不一致'
            if run:
                wall[key].append(ms)
                cpu[key].append(used)
    wire = sum(len(block) for packet in packets for block in packet)
    print(f'{size:5} chars/{len(packets):3} frames  {wire:8} B  gap={gap*1000:.0f}ms  n={repeats}')
    for name, samples in [('wall', wall), ('cpu', cpu)]:
        times = {k: median(v) for k, v in samples.items()}
        print(f'  {name}', *(f'{k}={v:.2f}ms' + (f' ({times["base"]/v:.3f}x)' if old else '')
                              for k, v in times.items()), flush=True)


def main():
    with TemporaryDirectory(dir=ROOT, prefix='.bench-stream-') as home, patch.dict(
        os.environ, {'AGX_HOME': home, 'HOME': home, 'AGX_NOTIFY': '0', 'PATH': '/bin:/usr/bin'}, clear=True
    ):
        sys.path.insert(0, str(ROOT / 'src'))
        import agx_cli as ga
        old = baseline('agx_cli')
        assert ga.BASE_DIR == Path(home) and (not old or old.BASE_DIR == Path(home))
        print('Python', sys.version.split()[0], '中位数；base=' + BASE[:7], 'count=只换计数 parse=只换解析 current=工作树')
        if '--paced' in sys.argv:
            bench(ga, old, 8192, 32, gap=0.010)
        else:
            for size, step in [(1024, 32), (8192, 128), (8192, 32), (16384, 32)]:
                bench(ga, old, size, step)


if __name__ == '__main__':
    main()
