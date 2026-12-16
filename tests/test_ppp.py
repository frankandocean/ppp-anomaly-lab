"""PPP 帧、规则检测与离线对照的单元测试（标准库 unittest，无网络）。"""

from __future__ import annotations

import unittest

from ppp.anomalies import BASE_FRAME, BASE_INFO, transparency_demo
from ppp.dataset import SCENARIOS
from ppp.evaluate import evaluate
from ppp.frame import FLAG, PPPFrame, decode_stream, fcs16, stuff, unstuff
from ppp.llm import (
    LLMConfig,
    LLMRouter,
    OfflineSimulator,
    _extract_json,
    _normalise,
    build_prompt,
    hexdump,
)
from ppp.rules import analyze


class TestCRC(unittest.TestCase):
    def test_known_good_residual(self) -> None:
        frame = PPPFrame(0x0021, b"hello")
        self.assertEqual(fcs16(frame.with_fcs()), 0xF0B8)

    def test_fcs_bad_on_corruption(self) -> None:
        frame = PPPFrame(0x0021, b"hello")
        corrupted = frame.body + b"\x00\x00"
        self.assertNotEqual(fcs16(corrupted), 0xF0B8)


class TestFrame(unittest.TestCase):
    def test_roundtrip_transparent(self) -> None:
        frame = PPPFrame(0x0021, BASE_INFO)
        wire = frame.encode()
        report = decode_stream(wire)
        self.assertFalse(report.has_errors)
        self.assertEqual(len(report.frames), 1)
        decoded = report.frames[0]
        self.assertTrue(decoded.valid)
        self.assertTrue(decoded.fcs_ok)
        self.assertEqual(decoded.protocol, 0x0021)
        self.assertEqual(decoded.info, BASE_INFO)
        self.assertEqual(decoded.address, 0xFF)
        self.assertEqual(decoded.control, 0x03)

    def test_stuffing_escapes_special_bytes(self) -> None:
        raw = b"\x7e\x7d\x01\x1f"
        stuffed = stuff(raw)
        self.assertNotIn(0x7E, stuffed)
        self.assertIn(b"\x7d\x5e", stuffed)
        self.assertIn(b"\x7d\x5d", stuffed)
        decoded, issues = unstuff(stuffed)
        self.assertEqual(decoded, raw)
        self.assertFalse(issues)

    def test_no_stuffing_is_visible(self) -> None:
        wire = BASE_FRAME.encode(stuffing=False)
        self.assertGreater(wire.count(b"\x7e"), 2)

    def test_shared_flag(self) -> None:
        first = PPPFrame(0x0021, b"one").encode()
        second = PPPFrame(0x0021, b"two").encode()
        report = decode_stream(first[:-1] + second)
        self.assertFalse(report.has_errors)
        self.assertEqual([f.info for f in report.frames], [b"one", b"two"])

    def test_idle_flags(self) -> None:
        report = decode_stream(b"\x7e\x7e\x7e" + PPPFrame(0x0021, b"x").encode() + b"\x7e\x7e")
        self.assertFalse(report.has_errors)
        self.assertEqual(len(report.frames), 1)

    def test_invalid_escape_reported(self) -> None:
        wire = bytearray(BASE_FRAME.encode())
        wire[2] = 0x7D
        wire[3] = 0x5F
        report = decode_stream(bytes(wire))
        self.assertTrue(any("invalid_escape" in f.error_codes for f in report.frames))

    def test_truncated_escape_reported(self) -> None:
        wire = bytes([FLAG]) + BASE_FRAME.with_fcs() + b"\x7d" + bytes([FLAG])
        report = decode_stream(wire)
        self.assertTrue(any("truncated_escape" in f.error_codes for f in report.frames))

    def test_no_closing_flag(self) -> None:
        wire = PPPFrame(0x0021, b"abc").encode()[:-1]
        report = decode_stream(wire)
        self.assertTrue(any("no_closing_flag" in f.error_codes for f in report.frames))
        self.assertTrue(report.has_errors)

    def test_bad_fields(self) -> None:
        bad_address = PPPFrame(0xFF, b"x", address=0x00)
        report = decode_stream(bad_address.encode())
        self.assertIn("bad_address", report.frames[0].error_codes)

        bad_control = PPPFrame(0xFF, b"x", control=0x13)
        report = decode_stream(bad_control.encode())
        self.assertIn("bad_control", report.frames[0].error_codes)

        unknown = PPPFrame(0x4243, b"x")
        report = decode_stream(unknown.encode())
        self.assertIn("unknown_protocol", [i.code for i in report.frames[0].issues])

    def test_long_info(self) -> None:
        info = bytes(range(256)) * 4
        frame = PPPFrame(0x0021, info[:1500])
        report = decode_stream(frame.encode())
        self.assertFalse(report.has_errors)
        self.assertEqual(report.frames[0].info, info[:1500])


class TestTransparency(unittest.TestCase):
    def test_demo(self) -> None:
        stuffed, raw = transparency_demo(BASE_INFO)
        self.assertGreater(raw.count(b"\x7e"), 2, "未填充流中信息字段的 0x7E 会破坏边界")
        self.assertEqual(stuffed.count(b"\x7e"), 2, "填充后只有首尾定界符")
        self.assertNotIn(b"\x7e", stuffed[1:-1])
        self.assertEqual(unstuff(stuffed[1:-1])[0], raw[1:-1])


class TestRules(unittest.TestCase):
    def test_every_scenario_expected_codes(self) -> None:
        for scenario in SCENARIOS:
            with self.subTest(sid=scenario.sid):
                detection = analyze(scenario.stream)
                self.assertTrue(
                    set(scenario.expected_codes) <= set(detection.codes),
                    f"{scenario.sid}: 期望 {scenario.expected_codes}，实际 {detection.codes}",
                )

    def test_family_matches_except_tricky(self) -> None:
        mismatches = []
        for scenario in SCENARIOS:
            if scenario.tricky:
                continue
            detection = analyze(scenario.stream)
            if detection.family != scenario.family:
                mismatches.append((scenario.sid, scenario.family, detection.family))
        self.assertEqual(mismatches, [])

    def test_hidden_drop_is_caught_by_fcs(self) -> None:
        scenario = next(s for s in SCENARIOS if s.sid == "e05")
        detection = analyze(scenario.stream)
        self.assertEqual(detection.family, "fcs")
        self.assertIn("bad_fcs", detection.codes)

    def test_delimiter_injection_has_offsets(self) -> None:
        for sid in ("d01", "d02", "d03", "d04"):
            scenario = next(s for s in SCENARIOS if s.sid == sid)
            detection = analyze(scenario.stream)
            with self.subTest(sid=sid):
                self.assertEqual(detection.family, "delimiter")
                self.assertTrue(
                    {"delimiter_suspect", "stray_bytes"} & set(detection.codes),
                    f"{sid}: {detection.codes}",
                )
                self.assertTrue(all(f.offset >= 0 for f in detection.findings))

    def test_clean_scenarios_not_flagged(self) -> None:
        for scenario in SCENARIOS:
            if scenario.family != "clean":
                continue
            with self.subTest(sid=scenario.sid):
                self.assertEqual(analyze(scenario.stream).verdict, "clean")


class TestOfflineSimulator(unittest.TestCase):
    def setUp(self) -> None:
        self.sim = OfflineSimulator()

    def scenario(self, sid: str):
        return next(s for s in SCENARIOS if s.sid == sid)

    def test_structural_families(self) -> None:
        for sid in ("e01", "e03", "d01", "d03", "t01", "a01", "a03"):
            analysis = self.sim.analyze(self.scenario(sid).stream)
            with self.subTest(sid=sid):
                self.assertEqual(analysis.verdict, "anomaly")
                self.assertTrue(analysis.simulated)
                self.assertEqual(analysis.model, "offline-sim")

    def test_does_not_claim_crc(self) -> None:
        analysis = self.sim.analyze(self.scenario("c01").stream)
        self.assertEqual(analysis.verdict, "clean")
        self.assertIn("未计算 FCS", analysis.checks)
        self.assertLessEqual(analysis.confidence, 0.6)

    def test_fcs_only_anomaly_is_missed(self) -> None:
        analysis = self.sim.analyze(self.scenario("f01").stream)
        self.assertEqual(analysis.verdict, "clean")
        self.assertEqual(analysis.family, "clean")


class TestLLMHelpers(unittest.TestCase):
    def test_hexdump(self) -> None:
        self.assertEqual(hexdump(b"\x7e\xff"), "0000  7E FF")

    def test_prompt_has_no_scenario_context(self) -> None:
        prompt = build_prompt(BASE_FRAME.encode())
        self.assertIn("7E", prompt)
        self.assertNotIn("候选", prompt)

    def test_extract_json_from_code_fence(self) -> None:
        data = _extract_json('```json\n{"verdict":"anomaly"}\n```')
        self.assertEqual(data["verdict"], "anomaly")

    def test_normalise_clamps(self) -> None:
        data = _normalise(
            {
                "verdict": "ANOMALY",
                "family": "escape",
                "confidence": "1.7",
                "evidence": [{"offset": 3, "bytes": "7D 5F", "why": "x"}, "text"],
            }
        )
        self.assertEqual(data["verdict"], "anomaly")
        self.assertEqual(data["confidence"], 1.0)
        self.assertEqual(len(data["evidence"]), 2)

    def test_normalise_unknown_family(self) -> None:
        data = _normalise({"verdict": "wow", "family": "dunno"})
        self.assertEqual(data["verdict"], "unknown")
        self.assertEqual(data["family"], "unknown")

    def test_router_offline_status(self) -> None:
        router = LLMRouter(LLMConfig(mode="offline"))
        self.assertEqual(router.status["mode"], "simulated")
        self.assertFalse(router.status["configured"])
        self.assertTrue(router.analyze(BASE_FRAME.encode()).simulated)


class TestWebApi(unittest.TestCase):
    def test_scenario_api_spans_are_serialisable(self) -> None:
        for scenario in SCENARIOS:
            payload = scenario.to_api()
            with self.subTest(sid=scenario.sid):
                self.assertEqual(payload["length"], len(scenario.stream))
                self.assertEqual(payload["hex"], scenario.stream.hex())
                for span in payload["spans"]:
                    self.assertIsInstance(span, dict)
                    self.assertLessEqual(0, span["start"])
                    self.assertLess(span["start"], span["end"])
                    self.assertLessEqual(span["end"], payload["length"])
        d01 = next(item for item in SCENARIOS if item.sid == "d01")
        self.assertEqual(len(d01.to_api()["spans"]), 1)

    def test_build_frame_marks_unstuffed_stream(self) -> None:
        from ppp.web import build_frame

        result = build_frame({"protocol": "0021", "info": "PPP ~ } payload"})
        self.assertEqual(result["frame"]["fcs"], "FDAB")
        self.assertEqual(result["stuffed"]["verdict"], "clean")
        self.assertEqual(result["stuffed"]["flag_count"], 2)
        self.assertEqual(result["plain"]["family"], "delimiter")
        self.assertGreater(result["plain"]["flag_count"], 2)
        self.assertTrue(any("裸 0x7E" in note for note in result["notes"]))

    def test_build_frame_notes_header_escape(self) -> None:
        from ppp.web import build_frame

        result = build_frame({"protocol": "0021", "info": "hello"})
        self.assertNotEqual(result["frame"]["stuffed_hex"], result["frame"]["plain_hex"])
        text = " ".join(result["notes"])
        self.assertNotIn("完全相同", text)
        self.assertIn("帧头", text)

    def test_parse_hex_rejects_bad_input(self) -> None:
        from ppp.web import ApiError, parse_hex

        self.assertEqual(parse_hex("7e ff, 0x00", "字节流"), b"\x7e\xff\x00")
        with self.assertRaises(ApiError):
            parse_hex("7E F", "字节流")
        with self.assertRaises(ApiError):
            parse_hex("zz", "字节流")


class TestEvaluation(unittest.TestCase):
    def test_offline_evaluation(self) -> None:
        result = evaluate(router=LLMRouter(LLMConfig(mode="offline")), use_cache=False)
        self.assertEqual(result["dataset"]["total"], 27)
        self.assertEqual(result["metrics"]["rules"]["family"]["family_accuracy_non_tricky"], 1.0)
        self.assertEqual(result["metrics"]["rules"]["binary"]["accuracy"], 1.0)
        self.assertEqual(result["metrics"]["llm"]["errors"], 0)
        self.assertLess(result["metrics"]["llm"]["binary"]["recall"], 1.0)
        self.assertTrue(all(row["llm"]["simulated"] for row in result["scenarios"]))
        self.assertEqual(result["dataset"]["tricky"], ["e05"])


if __name__ == "__main__":
    unittest.main()
