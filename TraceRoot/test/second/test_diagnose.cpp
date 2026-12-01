// DiagnoseSession 冒烟测试：完整链路（初筛 → LLM桩 → 选探针 → 深挖 → LLM桩 → 报告）。

#include "../test_harness.h"

#include <sys/stat.h>

#include <memory>

#include <nlohmann/json.hpp>

#include "../../agent/file_llm_client.h"
#include "../../orchestrate/diagnose_session.h"

using namespace tr;

TR_TEST(diagnose_smoke) {
  std::string outDir = "/tmp/kernsight_diag_test";
  ::mkdir(outDir.c_str(), 0755);   // 已存在则忽略

  auto llm = std::make_shared<FileLlmClient>(
      "/tmp/kernsight_no_sugg.json", "/tmp/kernsight_no_report.json");

  DiagnoseOptions opts;
  opts.target = RunSpec{{"/bin/sleep", "0.1"}};
  opts.llm = llm;
#ifdef KERNSIGHT_BPF_DIR
  opts.bpfDir = KERNSIGHT_BPF_DIR;
#else
  opts.bpfDir = "bpf";
#endif
  opts.outputDir = outDir;

  DiagnoseSession session(std::move(opts));
  auto report = session.run();
  TR_ASSERT(bool(report));
  TR_ASSERT(report.value().is_object());
}
