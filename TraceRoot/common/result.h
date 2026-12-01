#pragma once

// 轻量 Result<T> / Error / Status。
// 不抛异常：内核资源、文件、解析一律返回 Result；nlohmann 的异常只在外层 catch 一次转 ErrCode::Parse。

#include <optional>
#include <string>
#include <utility>
#include <variant>   // std::monostate

namespace tr {

enum class ErrCode {
  Ok,
  NotFound,
  PermissionDenied,
  Unsupported,
  Io,
  Parse,
  Timeout,
  Internal,
};

struct Error {
  ErrCode     code{ErrCode::Internal};
  std::string message;   // 面向人
  std::string context;   // 面向日志：文件路径 / 探针名 / errno 说明

  static Error make(ErrCode c, std::string msg, std::string ctx = {}) {
    Error e;
    e.code = c;
    e.message = std::move(msg);
    e.context = std::move(ctx);
    return e;
  }
};

template <class T>
class Result {
public:
  Result(T v) : ok_(true), value_(std::move(v)) {}
  Result(Error e) : ok_(false), error_(std::move(e)) {}

  Result(Result&&) noexcept = default;
  Result& operator=(Result&&) noexcept = default;
  Result(const Result&) = default;
  Result& operator=(const Result&) = default;

  bool ok() const { return ok_; }
  explicit operator bool() const { return ok_; }

  T& value() { return *value_; }
  const T& value() const { return *value_; }

  const Error& error() const { return error_; }
  Error& error() { return error_; }

private:
  bool             ok_{false};
  std::optional<T> value_;
  Error            error_;
};

using Status = Result<std::monostate>;

inline Status Ok() { return Status(std::monostate{}); }

inline Status Fail(Error e) { return Status(std::move(e)); }

} // namespace tr
