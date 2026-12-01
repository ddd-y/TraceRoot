#pragma once

#include <chrono>
#include <cstdint>
#include <ctime>
#include <string>

namespace tr {

using SteadyClock = std::chrono::steady_clock;

inline SteadyClock::time_point monoNow() { return SteadyClock::now(); }

inline double monoMs(SteadyClock::time_point t0, SteadyClock::time_point t1) {
  return std::chrono::duration<double, std::milli>(t1 - t0).count();
}

inline int64_t monoNowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             SteadyClock::now().time_since_epoch())
      .count();
}

// 本地时间，ISO8601 形态，写进报告用
inline std::string isoLocalNow() {
  std::time_t t = std::time(nullptr);
  std::tm tm{};
  ::localtime_r(&t, &tm);
  char buf[64];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S%z", &tm);
  return buf;
}

} // namespace tr
