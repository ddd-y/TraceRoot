#include "test_harness.h"
#include "full_flow.h"

#include <cstdio>
#include <string>
#include <vector>

namespace {

// 跑一遍 test/first/ 与 test/second/ 下所有已注册的功能测试（第一阶段 + BPF 探针）
int runAllTests() {
  return tr::test::Registry::instance().runAll();
}

} // namespace

int main(int argc, char** argv) {
  // 1) 所有功能测试（第一阶段 + 第二阶段 BPF 探针）
  int failed = runAllTests();
  if (failed != 0) {
    std::fprintf(stderr, "\n[unit tests] %d failed\n", failed);
    return failed;
  }

  // 2) 第一阶段完整流程（可用命令行传入目标程序）
  std::vector<std::string> target;
  if (argc > 1) {
    for (int i = 1; i < argc; ++i) target.push_back(argv[i]);
  } else {
    // 默认目标：一个短 CPU 空转，保证能采到非零 CPU 指标
    target = {"/bin/sh", "-c", "i=0; while [ $i -lt 2000000 ]; do i=$((i+1)); done"};
  }
  return tr::runFullPhase1Flow(target, "baseline.json");
}
