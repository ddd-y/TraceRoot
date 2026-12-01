#include "test_harness.h"

#include <cstdio>
#include <exception>

namespace tr::test {

Registry& Registry::instance() {
  static Registry r;
  return r;
}

void Registry::add(const std::string& name, TestFn fn) {
  tests_.emplace_back(name, std::move(fn));
}

int Registry::runAll() {
  int failed = 0;
  int skipped = 0;

  for (auto& [name, fn] : tests_) {
    std::printf("[ RUN  ] %s\n", name.c_str());
    try {
      fn();
      std::printf("[ PASS ] %s\n", name.c_str());
    } catch (const TestSkipped& e) {
      ++skipped;
      std::printf("[ SKIP ] %s\n        %s\n", name.c_str(), e.what());
    } catch (const TestFailure& e) {
      ++failed;
      std::printf("[ FAIL ] %s\n        %s\n", name.c_str(), e.what());
    } catch (const std::exception& e) {
      ++failed;
      std::printf("[ FAIL ] %s\n        unexpected: %s\n", name.c_str(), e.what());
    } catch (...) {
      ++failed;
      std::printf("[ FAIL ] %s\n        unknown exception\n", name.c_str());
    }
  }

  std::printf("\n%d failed, %d skipped, %zu total\n", failed, skipped, tests_.size());
  return failed;
}

} // namespace tr::test
