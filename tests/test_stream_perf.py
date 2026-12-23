"""累计快照、跨块解析和坏帧恢复的离线回归。"""

import json
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {'AGX_HOME': home, 'AGX_NOTIFY': '0'}):
    import agx_cli as ga


class TokenTests(unittest.TestCase):
    def test_snapshots_match_full_scan(self):
        rng = random.Random(142)
        counter = ga._GeminiTokenCounter()
        # 穿过长词、数字、换行缩进、忽略的字符和浮点取整边界，交替追加与改写。
        text = ''
        pieces = ['a', 'Bcde', '1234', '5', '测试', 'かな', '힣', '\n', '\t ', ' ', '…', '🪴', '_', 'é', '!']
        for i in range(1200):
            if i % 97 == 0:
                text = ''
            elif i % 41 == 0:
                text = 'x' * (len(text) + 1)
            else:
                text += rng.choice(pieces)
            self.assertEqual(counter.count(text), ga.estimate_gemini_tokens(text), repr(text))
        self.assertEqual([ga.estimate_gemini_tokens(s) for s in ('', ' ', 'abcde', '1234', '你好', '\n  \n\n')],
                         [0, 1, 1, 2, 1, 2])

    def test_answer_and_thought_caches_are_independent(self):
        tracker = ga.StreamSpeedTracker(0)
        for i in range(1, 41):
            text = 'abc123' * i
            thoughts = ['想法', '.,' * i]
            tracker.observe_snapshot({'text': text, 'thoughts': thoughts}, now=i / 10)
            self.assertEqual(tracker.output_tokens, ga.estimate_gemini_tokens(text))
            self.assertEqual(tracker.visible_thought_tokens, ga.estimate_gemini_tokens('\n'.join(thoughts)))
        before = tracker.output_tokens
        tracker.observe_snapshot({'text': 'x' * 241})  # 改写不能倒扣已报告的输出
        self.assertEqual(tracker.output_tokens, before)
        tracker.finalize_with_text('x' * 241 + '中文' * 100)
        self.assertEqual(tracker.output_tokens, ga.estimate_gemini_tokens('x' * 241 + '中文' * 100))


class FrameTests(unittest.TestCase):
    def test_every_split_and_bytewise(self):
        items = [{'t': ['中🙂', {'v': 'a\\\"}][{\n'}]}, {}, {'n': 1.23e-10, 'ok': True, 'end': None}]
        raw = ")]}'\n" + json.dumps(items)
        for cut in range(len(raw) + 1):
            parser = ga.GraphQLArrayStreamParser()
            self.assertEqual(parser.push(raw[:cut]) + parser.push(raw[cut:]), items, cut)
            self.assertTrue(parser.done)
            self.assertEqual(parser.push('{"extra":1}'), [])
        parser = ga.GraphQLArrayStreamParser()
        self.assertEqual([item for ch in raw for item in parser.push(ch)], items)

    def test_non_array_stream_and_bad_frames(self):
        parser = ga.GraphQLArrayStreamParser()
        self.assertEqual(parser.push('{"a":1}{bad,"obj":{"nested":1}}\n{"b":2},'), [{'a': 1}, {'b': 2}])
        self.assertEqual(parser.push('{"broken":"\\q]}'), [])
        self.assertEqual(parser.push('"},{"c":3},{"tail":"'), [{'c': 3}])
        self.assertEqual(parser.push(''), [])
        self.assertEqual(parser.push('still open'), [])
        self.assertEqual(parser.push('"}'), [{'tail': 'still open'}])

    def test_large_fragmented_frame_does_not_retry_each_chunk(self):
        frame = {'text': 'a\\b\"[]{}🙂' * 10000}
        wire = json.dumps(frame, ensure_ascii=False)
        parser = ga.GraphQLArrayStreamParser()
        # 一旦切到结构扫描，不再对跨块长帧的旧前缀重复解码。
        with patch.object(parser._decoder, 'raw_decode', wraps=parser._decoder.raw_decode) as decode:
            for pos in range(0, len(wire) - 1, 31):
                self.assertEqual(parser.push(wire[pos:min(pos + 31, len(wire) - 1)]), [])
            self.assertEqual(parser.push('}{"next":1}'), [frame, {'next': 1}])
            self.assertLessEqual(decode.call_count, parser._max_retries + 3)


if __name__ == '__main__':
    unittest.main()
