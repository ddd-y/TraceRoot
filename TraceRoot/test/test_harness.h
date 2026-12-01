#pragma once

// 极简测试框架（无第三方依赖）：自注册测试 + 断言 + SKIP。
// 用法见各 test_*.cpp：用 TR_TEST(name) 定义，TR_ASSERT* 断言，TR_SKIP 跳过。

#include <functional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace tr::test {

struct TestFailure : std::runtime_error {
  explicit TestFailure(const std::string& msg) : std::runtime_error(msg) {}
};

struct TestSkipped : std::runtime_error {
  explicit TestSkipped(const std::string& msg) : std::runtime_error(msg) {}
};

using TestFn = std::function<void()>;

class Registry {
public:
  static Registry& instance();

  void add(const std::string& name, TestFn fn);
  int runAll();   // 返回失败个数；0 = 全部通过（跳过不计入失败）

private:
  std::vector<std::pair<std::string, TestFn>> tests_;
};

} // namespace tr::test

// ---- 断言宏：失败抛 TestFailure，由 runner 捕获并继续下一个测试 ----

#define TR_ASSERT(cond) \
  do { \
    if (!(cond)) \
      throw ::tr::test::TestFailure(std::string("TR_ASSERT(") + #cond + ") @ " __FILE__ ":" + std::to_string(__LINE__)); \
  } while (0)

#define TR_ASSERT_EQ(a, b) \
  do { \
    auto _a = (a); auto _b = (b); \
    if (!(_a == _b)) \
      throw ::tr::test::TestFailure(std::string("TR_ASSERT_EQ: ") + #a " == " #b + " @ " __FILE__ ":" + std::to_string(__LINE__)); \
  } while (0)

#define TR_ASSERT_NEAR(a, b, eps) \
  do { \
    double _a = (double)(a); double _b = (double)(b); double _eps = (double)(eps); \
    double _d = _a - _b; if (_d < 0) _d = -_d; \
    if (_d > _eps) \
      throw ::tr::test::TestFailure(std::string("TR_ASSERT_NEAR: ") + #a " ~ " #b + " @ " __FILE__ ":" + std::to_string(__LINE__)); \
  } while (0)

#define TR_SKIP(msg) \
  throw ::tr::test::TestSkipped(msg)

// ---- 定义并自注册一个测试 ----
#define TR_TEST(name) \
  static void tr_test_fn_##name(); \
  [[maybe_unused]] static const bool tr_test_reg_##name = [] { \
    ::tr::test::Registry::instance().add(#name, tr_test_fn_##name); \
    return true; \
  }(); \
  static void tr_test_fn_##name()
