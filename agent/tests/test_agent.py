import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

from agent.analysis import analyze_baseline
from agent.contracts import InputError
from agent.html_report import render_html
from agent.provider import ModelError
from agent.report import generate_report


FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO = FIXTURES.parents[2]


def load_fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def suggestion_response():
    return {
        "summary": "CPU 热点需要进一步确认",
        "probes": [{
            "probe": "cpu_hotspot",
            "priority_hint": 1,
            "params": {"sample_freq_hz": 499},
            "rationale": "缓存未命中偏高，需要检查热点",
        }],
        "watch_points": ["复查热点是否对应非连续内存访问"],
    }


def report_response(*evidence_ids):
    return {
        "findings": [{
            "evidence_ids": list(evidence_ids),
            "root_cause": "可能与内存访问局部性有关",
            "recommendation": "复测更连续的数据访问",
            "code_example": None,
        }],
    }


class AnalyzeBaselineTest(unittest.TestCase):
    def setUp(self):
        self.baseline = load_fixture("baseline_cpu.json")
        self.provider = Mock()

    def test_binds_suggestions_to_validated_input_and_sends_metrics(self):
        self.baseline["metrics"]["io"] = {"read_bytes": None, "write_bytes": 0}
        response = suggestion_response()
        response.update(schema_version="unknown", based_on="scan-stale")
        self.provider.complete.return_value = response
        output = analyze_baseline(self.baseline, self.provider)
        self.assertEqual(output["schema_version"], "kernsight.suggestion/1.0")
        self.assertEqual(output["based_on"], self.baseline["scan_id"])
        self.assertEqual(output["probes"], response["probes"])
        _, payload = self.provider.complete.call_args.args
        self.assertEqual(payload["baseline"]["metrics"]["perf"]["ipc"], 0.75)
        self.assertEqual(payload["baseline"]["metrics"]["io"], {"write_bytes": 0})
        self.assertEqual(
            {probe["probe"] for probe in payload["probe_catalog"]},
            {"cpu_hotspot", "page_fault", "block_io", "sched_latency"},
        )
        self.assertNotIn("local-only", json.dumps(payload))

    def test_invalid_model_suggestions_fall_back_to_rules(self):
        for error_fields in (
            {"probe": "unknown_probe"}, {"priority_hint": 10}, {"priority_hint": True},
            {"params": {"sample_freq_hz": 10000}}, {"params": {"sample_freq_hz": 0}},
            {"params": {"sample_freq_hz": 199.0}}, {"params": {"sample_freq_hz": True}},
            {"params": {"other": 1}},
        ):
            with self.subTest(fields=error_fields):
                response = suggestion_response()
                response["probes"][0].update(error_fields)
                self.provider.complete.return_value = response
                output = analyze_baseline(self.baseline, self.provider)
                self.assertEqual(output["based_on"], self.baseline["scan_id"])
                self.assertEqual(output["probes"], [])
        response = suggestion_response()
        response["probes"].append(copy.deepcopy(response["probes"][0]))
        self.provider.complete.return_value = response
        self.assertEqual(analyze_baseline(self.baseline, self.provider)["probes"], [])

    def test_provider_failure_yields_valid_empty_suggestions(self):
        self.provider.complete.side_effect = ModelError("provider timed out")
        output = analyze_baseline(self.baseline, self.provider)
        self.assertEqual(output["schema_version"], "kernsight.suggestion/1.0")
        self.assertEqual(output["based_on"], self.baseline["scan_id"])
        self.assertEqual(output["probes"], [])
        self.assertEqual(output["watch_points"], [])

    def test_invalid_baseline_is_rejected_before_model_call(self):
        for baseline in ({"schema_version": "wrong"}, {**self.baseline, "scan_id": ""}):
            with self.subTest(baseline=baseline), self.assertRaises(InputError):
                analyze_baseline(baseline, self.provider)
        self.provider.complete.assert_not_called()


class GenerateReportTest(unittest.TestCase):
    def setUp(self):
        self.trace = load_fixture("trace_symbolized.json")
        self.provider = Mock()

    def test_uses_trace_location_and_original_measurements(self):
        self.provider.complete.return_value = report_response("cpu_hotspot_0")
        result = generate_report(self.trace, self.provider)
        self.assertEqual(result["schema_version"], "kernsight.report/1.0")
        self.assertEqual(result["plan_id"], self.trace["plan_id"])
        self.assertEqual(result["status"], "ok")
        self.assertNotIn("model_notice", result)
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["location"], "cache_thrash (/work/local-only/bench.cpp:18)")
        self.assertEqual(finding["confidence"], "hypothesis")
        self.assertIn({"path": "/probes/cpu_hotspot/top/0/samples", "value": 45}, finding["evidence"])
        _, payload = self.provider.complete.call_args.args
        serialized = json.dumps(payload, ensure_ascii=False)
        for local_value in ("local-only", "cache_thrash", "g_sink"):
            self.assertNotIn(local_value, serialized)

    def test_report_shows_both_stages_when_model_cites_only_initial_screening(self):
        self.provider.complete.return_value = report_response("baseline")
        report = generate_report(self.trace, self.provider)
        self.assertEqual(report["capture"]["mode"], "sample")
        self.assertEqual(report["findings"][0]["location"], "第一阶段初筛")
        deep, = report["stages"]["deep"]
        self.assertEqual(deep["probe"], "cpu_hotspot")
        self.assertIn({"path": "/probes/cpu_hotspot/top/0/samples", "value": 45}, deep["evidence"])

        html = render_html(report)
        initial, rest = html.split("<h2>第二阶段深挖</h2>", 1)
        deep_html = rest.split("<h2>诊断发现</h2>", 1)[0]
        for text in ("第一阶段初筛", "平均占用 CPU 核数", "0.94 核", "4,000,000 个周期"):
            self.assertIn(text, initial)
        for text in ("CPU 热点采样", "cache_thrash", "热点采样次数", "45 次", "0x1000",
                     "/probes/cpu_hotspot/top/0/samples"):
            self.assertIn(text, deep_html)

    def test_keeps_ip_and_system_scope_when_capture_is_partial(self):
        self.provider.complete.return_value = report_response("cpu_hotspot_0", "block_io_0", "sched_latency")
        result = generate_report(load_fixture("trace_partial.json"), self.provider)
        self.assertEqual(result["status"], "partial")
        finding = result["findings"][0]
        self.assertIn("IP 0x1000", finding["location"])
        self.assertIn("全机", finding["location"])
        self.assertIn({"path": "/probes/block_io/devices/0/total", "value": 3}, finding["evidence"])
        self.assertTrue(any("page_fault" in limitation for limitation in result["limitations"]))
        html = render_html(result)
        self.assertIn("I/O 延迟分布", html)
        self.assertIn("2 至小于 4 纳秒，1 次", html)
        self.assertIn("4 至小于 8 纳秒，2 次", html)
        _, payload = self.provider.complete.call_args.args
        self.assertNotIn("local-only", json.dumps(payload))

    def test_host_wait_is_shown_as_background_even_for_legacy_io_rule(self):
        self.trace["baseline"]["assessment"] = {"primary_bottleneck": "io", "rule_hits": ["io_wait"]}
        self.trace["baseline"]["ambient_during_run"] = {"window_ms": 500, "samples": 1, "cpu": {"iowait_pct": 20}}
        self.provider.complete.return_value = report_response("baseline")
        report = generate_report(self.trace, self.provider)
        html = render_html(report)
        self.assertIn("主机 I/O 背景", html)
        self.assertIn("整机 I/O 等待占比为 20.0%", html)
        self.assertNotIn("优先排查方向", html)
        _, payload = self.provider.complete.call_args.args
        self.assertNotIn("iowait_pct", json.dumps(payload))

    def test_initial_report_distinguishes_insufficient_samples_from_zero(self):
        self.trace["baseline"]["metrics"]["io"] = {"read_bytes": None, "write_bytes": 0}
        self.provider.complete.return_value = report_response("baseline")
        report = generate_report(self.trace, self.provider)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["stages"]["initial_unavailable"], [
            {"path": "/baseline/metrics/io/read_bytes", "value": None},
        ])
        measured = report["findings"][0]["evidence"]
        self.assertIn({"path": "/baseline/metrics/io/write_bytes", "value": 0}, measured)
        self.assertTrue(all(row["value"] is not None for row in measured))
        html = render_html(report)
        self.assertIn("采样不足</td>", html)
        self.assertIn("0 字节</td>", html)
        _, payload = self.provider.complete.call_args.args
        self.assertNotIn("/baseline/metrics/io/read_bytes", json.dumps(payload))

    def test_deep_failures_show_the_reason_next_to_the_initial_results(self):
        del self.trace["run"]
        self.trace["baseline"]["target"] = {"mode": "pid", "pid": 42, "wall_time_ms": 500}
        self.provider.complete.return_value = report_response("baseline")
        cases = (
            ("no probes enabled", {}, "缺少性能事件采样"),
            ("no probes could start", {"cpu_hotspot": {"stage": "attach", "error": "local-only"}}, "挂载失败"),
            ("deep command failed", {}, "深挖命令执行失败"),
        )
        for note, probes, message in cases:
            with self.subTest(note=note):
                trace = {**self.trace, "note": note, "probes": probes}
                if note == "no probes enabled":
                    trace["dropped_probes"] = [
                        {"probe": "cpu_hotspot", "code": "capability_missing", "detail": "perf_event_open"},
                    ]
                report = generate_report(trace, self.provider)
                self.assertEqual(report["status"], "partial")
                self.assertEqual(report["capture"], {"mode": "pid", "pid": 42, "initial_ms": 500})
                self.assertIsNotNone(report["stages"]["initial"])
                html = render_html(report)
                deep = html.split("<h2>第二阶段深挖</h2>", 1)[1].split("<h2>诊断发现</h2>", 1)[0]
                self.assertIn(message, deep)
                self.assertNotIn("local-only", html)

    def test_technical_terms_with_digits_are_kept_in_chinese_analysis(self):
        response = report_response("cpu_hotspot_0")
        response["findings"][0].update(
            root_cause="可能与L1缓存和Ｌ２缓存的访问局部性有关",
            recommendation="复测AVX2实现对L3缓存访问的影响",
        )
        self.provider.complete.return_value = response

        report = generate_report(self.trace, self.provider)

        self.assertEqual(report["status"], "ok")
        self.assertNotIn("model_notice", report)
        finding, = report["findings"]
        self.assertIn("可能与L1缓存和Ｌ２缓存的访问局部性有关", finding["root_cause"])
        self.assertEqual(finding["recommendation"], "复测AVX2实现对L3缓存访问的影响")

    def test_invalid_model_findings_preserve_valid_analysis(self):
        for invalid in (
            {"root_cause": "改完预计提速３０％"},
            {"recommendation": "建议检查L20缓存"},
            {"evidence_ids": ["invented_evidence"]},
            {"recommendation": "检查 /private/example/target.cpp"},
        ):
            with self.subTest(invalid=invalid):
                response = report_response("baseline")
                response["findings"][0].update(invalid)
                response["findings"].extend(report_response("cpu_hotspot_0")["findings"])
                self.provider.complete.return_value = response

                report = generate_report(self.trace, self.provider)

                self.assertEqual(report["status"], "partial")
                self.assertTrue(report["model_notice"])
                self.assertIn(report["model_notice"], render_html(report))
                finding, = report["findings"]
                self.assertEqual(finding["confidence"], "hypothesis")
                self.assertEqual(finding["location"], "cache_thrash (/work/local-only/bench.cpp:18)")
                self.assertIn({"path": "/probes/cpu_hotspot/top/0/samples", "value": 45}, finding["evidence"])

    def test_unsupported_model_evidence_falls_back_to_observed_facts(self):
        self.provider.complete.return_value = report_response("invented_evidence")
        result = generate_report(self.trace, self.provider)
        self.assertEqual(result["status"], "degraded")
        self.assertTrue(result["model_notice"])
        finding = result["findings"][0]
        self.assertEqual(finding["confidence"], "insufficient")
        self.assertIn({"path": "/probes/cpu_hotspot/top/0/samples", "value": 45}, finding["evidence"])

    def test_scheduler_target_samples_and_system_background_stay_distinct(self):
        self.trace["probes"]["sched_latency"] = {
            "scope": "system", "total": 40, "slots": [0, 40],
            "idle": {"scope": "system", "total": 20, "slots": [0, 20], "window_ms": 1000},
            "target": {"scope": "process", "available": True, "total": 5, "slots": [0, 5]},
        }
        self.provider.complete.return_value = report_response("sched_target")
        report = generate_report(self.trace, self.provider)
        self.assertEqual(report["status"], "ok")
        finding = report["findings"][0]
        self.assertEqual(finding["location"], "目标线程就绪等待")
        self.assertIn({"path": "/probes/sched_latency/target/total", "value": 5}, finding["evidence"])
        self.assertEqual(len(report["scheduling_context"]), 2)
        self.assertIn({"path": "/probes/sched_latency/idle/total", "value": 20},
                      report["scheduling_context"][1]["evidence"])
        html = render_html(report)
        self.assertIn("系统调度背景", html)
        self.assertIn("目标线程等待记录数", html)
        self.assertIn("空载整机等待记录数", html)

        self.provider.complete.return_value = report_response("sched_system")
        partial = generate_report(self.trace, self.provider)
        self.assertEqual(partial["status"], "partial")
        self.assertTrue(partial["model_notice"])
        self.assertEqual(
            {(item["location"], item["confidence"]) for item in partial["findings"]},
            {("带载整机就绪队列", "hypothesis"), ("目标线程就绪等待", "insufficient")},
        )
        target = next(item for item in partial["findings"] if item["location"] == "目标线程就绪等待")
        self.assertIn({"path": "/probes/sched_latency/target/total", "value": 5}, target["evidence"])

    def test_invalid_and_empty_traces_are_handled_without_model(self):
        with self.assertRaises(InputError):
            generate_report({**self.trace, "probes": []}, self.provider)
        result = generate_report(
            {"schema_version": "kernsight.trace/1.0", "plan_id": "plan-empty", "probes": {}},
            self.provider,
        )
        self.assertEqual(result["status"], "degraded")
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["limitations"])
        self.assertIn("没有可用的深挖探针数据。", render_html(result))
        self.provider.complete.assert_not_called()

    def test_pid_capture_uses_window_duration_and_marks_early_exit(self):
        self.trace["run"] = {"mode": "pid", "pid": 42, "wall_time_ms": 800, "target_exited": True}
        self.trace["baseline"]["target"] = {"mode": "pid", "wall_time_ms": 1000}
        self.provider.complete.return_value = report_response("run")
        report = generate_report(self.trace, self.provider)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["capture"], {"mode": "pid", "pid": 42, "initial_ms": 1000, "deep_ms": 800})
        self.assertTrue(any("提前结束" in item for item in report["limitations"]))
        self.assertFalse(any("退出码" in item for item in report["limitations"]))
        self.assertIn("采集窗口持续 800.0 ms", report["findings"][0]["root_cause"])


class HtmlReportTest(unittest.TestCase):
    def test_untrusted_diagnosis_and_evidence_are_rendered_as_text(self):
        fragment = '<script>alert("test")</script>'
        document = render_html({
            "status": "ok", "plan_id": fragment, "limitations": [fragment],
            "capture": {"mode": "pid", "pid": 42, "deep_ms": 25000},
            "stages": {"initial": None, "deep": [{
                "probe": "cpu_hotspot", "location": fragment, "observation": fragment,
                "evidence": [{"path": "/probes/cpu_hotspot/top/0/function", "value": fragment}],
            }]},
            "findings": [{
                "location": fragment, "root_cause": fragment, "recommendation": fragment,
                "code_example": fragment, "confidence": "hypothesis", "expected_gain": fragment,
                "evidence": [{"path": "/probes/" + fragment, "value": fragment}],
            }],
        })
        self.assertNotIn("<script>", document)
        self.assertIn("&lt;script&gt;", document)
        self.assertIn("查看实测证据", document)
        self.assertIn("25 秒", document)


class AgentCliTest(unittest.TestCase):
    def run_cli(self, subcommand, input_path, output_path, *options):
        env = {key: value for key, value in os.environ.items() if not key.startswith("KERNSIGHT_LLM_")}
        return subprocess.run(
            [sys.executable, "-m", "agent", subcommand, "--input", str(input_path), "--output", str(output_path), *options],
            cwd=REPO, env=env, capture_output=True, text=True, timeout=10,
        )

    def test_both_commands_write_valid_json_without_model_credentials(self):
        cases = (
            ("analyze", "baseline_cpu.json", "suggestions.json", "kernsight.suggestion/1.0", "based_on", "scan-fixture"),
            ("report", "trace_partial.json", "report.json", "kernsight.report/1.0", "plan_id", "plan-partial"),
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            for command, source, name, schema, id_name, expected_id in cases:
                with self.subTest(command=command):
                    output_path = Path(temp_dir) / name
                    proc = self.run_cli(command, FIXTURES / source, output_path)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    output = json.loads(output_path.read_text(encoding="utf-8"))
                    self.assertEqual(output["schema_version"], schema)
                    self.assertEqual(output[id_name], expected_id)

    def test_report_can_write_html_alongside_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            json_path = Path(temp_dir) / "report.json"
            html_path = Path(temp_dir) / "report.html"
            proc = self.run_cli("report", FIXTURES / "trace_symbolized.json", json_path, "--html", str(html_path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "degraded")
            html = html_path.read_text(encoding="utf-8")
            self.assertIn(report["plan_id"], html)
            self.assertIn("基础数据摘要", html)
            self.assertIn("第一阶段初筛", html)
            self.assertIn("第二阶段深挖", html)

    def test_invalid_input_does_not_replace_existing_output(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir) / "input.json"
            output_path = Path(temp_dir) / "output.json"
            input_path.write_text("not valid JSON", encoding="utf-8")
            output_path.write_text('{"existing": true}', encoding="utf-8")
            proc = self.run_cli("analyze", input_path, output_path)
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue(proc.stderr)
            self.assertEqual(output_path.read_text(encoding="utf-8"), '{"existing": true}')
