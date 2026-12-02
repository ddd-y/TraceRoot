# CMakeList.txt: TraceRoot 的 CMake 项目
#
# 目录结构：
#   common/  —— 跨平台公共头（result / clock / fs / json_io）
#   scan/        —— 第一阶段：初筛（依赖 Linux 的 /proc、perf_event_open、fork/wait4）
#   test/        —— 功能测试（无第三方测试框架）
#   third_party/ —— vendored nlohmann/json
#
# scan/ 是 Linux 专属代码，Windows 上不参与编译（否则 <unistd.h>、<linux/perf_event.h> 会报错）。

# ---- 头文件（列出来便于 IDE 浏览）----
set(KERNSIGHT_HEADERS
  "common/result.h"
  "common/clock.h"
  "common/fs.h"
  "common/json_io.h"

  "third_party/nlohmann/json.hpp"

  "scan/system_sampler.h"
  "scan/procfs.h"
  "scan/live_process.h"
  "scan/cpu_meter.h"
  "scan/idle_baseline.h"
  "scan/capabilities.h"
  "scan/environment.h"
  "scan/perf_counters.h"
  "scan/process_runner.h"
  "scan/metric_accumulator.h"
  "scan/rule_engine.h"
  "scan/baseline_report.h"
  "scan/scan_session.h"
)

# ---- Linux 专属源码 ----
set(KERNSIGHT_LINUX_SOURCES
  "scan/system_sampler.cpp"
  "scan/procfs.cpp"
  "scan/live_process.cpp"
  "scan/idle_baseline.cpp"
  "scan/capabilities.cpp"
  "scan/environment.cpp"
  "scan/perf_counters.cpp"
  "scan/process_runner.cpp"
  "scan/metric_accumulator.cpp"
  "scan/rule_engine.cpp"
  "scan/baseline_report.cpp"
  "scan/scan_session.cpp"
)

# ---- 功能测试源码 ----
set(KERNSIGHT_TEST_SOURCES
  "test/test_main.cpp"
  "test/test_harness.cpp"
  "test/full_flow.cpp"
  "test/first/test_cpu_meter.cpp"
  "test/first/test_idle_baseline.cpp"
  "test/first/test_samplers.cpp"
  "test/first/test_environment.cpp"
  "test/first/test_perf_counters.cpp"
  "test/first/test_process_runner.cpp"
  "test/first/test_metric_accumulator.cpp"
  "test/second/test_bpf_probes.cpp"
  "test/second/test_decision.cpp"
  "test/second/test_symbol.cpp"
  "test/second/test_diagnose.cpp"
)

set(KERNSIGHT_TEST_HEADERS
  "test/test_harness.h"
  "test/full_flow.h"
)

# ---- BPF C 源码（clang -target bpf 单独编译，不参与 g++ 编译）----
set(KERNSIGHT_BPF_SOURCES
  "bpf/cpu_hotspot.bpf.c"
  "bpf/page_fault.bpf.c"
  "bpf/block_io.bpf.c"
  "bpf/sched_latency.bpf.c"
)

# ---- 探针用户态源码（第二段 eBPF 深挖）----
set(KERNSIGHT_PROBE_SOURCES
  "bpf/bpf_loader.cpp"
  "probe/cpu_hotspot_probe.cpp"
  "probe/page_fault_probe.cpp"
  "probe/block_io_probe.cpp"
  "probe/sched_latency_probe.cpp"
  "probe/probe_manager.cpp"
)

set(KERNSIGHT_PROBE_HEADERS
  "bpf/bpf_loader.h"
  "probe/i_probe.h"
  "probe/cpu_hotspot_probe.h"
  "probe/page_fault_probe.h"
  "probe/block_io_probe.h"
  "probe/sched_latency_probe.h"
  "probe/probe_manager.h"
)

# ---- 决策层 + LLM 桩 + 衔接主流程 ----
set(KERNSIGHT_DEEP_SOURCES
  "decision/probe_catalog.cpp"
  "decision/suggestion.cpp"
  "decision/probe_plan.cpp"
  "decision/probe_planner.cpp"
  "agent/file_llm_client.cpp"
  "orchestrate/diagnose_session.cpp"
  "symbol/addr2line_resolver.cpp"
  "symbol/module_mapper.cpp"
  "symbol/source_extractor.cpp"
  "symbol/hotspot_aggregator.cpp"
)

set(KERNSIGHT_DEEP_HEADERS
  "decision/probe_catalog.h"
  "decision/suggestion.h"
  "decision/probe_plan.h"
  "decision/probe_planner.h"
  "agent/llm_client.h"
  "agent/file_llm_client.h"
  "orchestrate/diagnose_session.h"
  "symbol/i_symbol_resolver.h"
  "symbol/addr2line_resolver.h"
  "symbol/module_mapper.h"
  "symbol/source_extractor.h"
  "symbol/hotspot_aggregator.h"
)

add_executable(TraceRoot "TraceRoot.cpp" "TraceRoot.h")

set_property(TARGET TraceRoot PROPERTY CXX_STANDARD 20)
set_property(TARGET TraceRoot PROPERTY CXX_STANDARD_REQUIRED ON)

# 让 IDE / IntelliSense 能找到 common/、scan/ 下的相对包含
target_include_directories(TraceRoot PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
# third_party/ 作为 include 根，使 #include <nlohmann/json.hpp> 可解析
target_include_directories(TraceRoot PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)

# 头文件挂进 target，Solution Explorer 里可见
target_sources(TraceRoot PRIVATE ${KERNSIGHT_HEADERS} ${KERNSIGHT_PROBE_HEADERS} ${KERNSIGHT_DEEP_HEADERS})

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # ---- libbpf 依赖 ----
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf)

  # 优先当前内核工具，其次是 PATH 和其他已安装版本。生成时用实际 BTF 验证工具。
  execute_process(COMMAND uname -r OUTPUT_VARIABLE KERNEL_RELEASE OUTPUT_STRIP_TRAILING_WHITESPACE)
  set(KERNEL_BTF "/sys/kernel/btf/vmlinux")
  find_program(_bpftool_on_path bpftool)
  file(GLOB _linux_tools "/usr/lib/linux-tools/*/bpftool")
  set(_bpftool_paths "/usr/lib/linux-tools/${KERNEL_RELEASE}/bpftool"
                    "${BPFTOOL}" "${_bpftool_on_path}" ${_linux_tools})
  unset(_bpftool_on_path CACHE)
  set(_bpftools)
  foreach(_tool IN LISTS _bpftool_paths)
    if(EXISTS "${_tool}" AND NOT IS_DIRECTORY "${_tool}")
      list(APPEND _bpftools "${_tool}")
    endif()
  endforeach()
  list(REMOVE_DUPLICATES _bpftools)

  # ---- BPF C 编译成 .bpf.o ----
  # vmlinux.h 生成到 build 目录（而非源码目录），避免被 VS 的 rsync --delete 清掉
  set(BPF_OBJ_DIR "${CMAKE_CURRENT_BINARY_DIR}/bpf")
  file(MAKE_DIRECTORY "${BPF_OBJ_DIR}")
  set(VMLINUX_INPUTS "${BPF_OBJ_DIR}/vmlinux.inputs")
  if(_bpftools AND EXISTS "${KERNEL_BTF}")
    set(VMLINUX_INCLUDE "${BPF_OBJ_DIR}")
    set(VMLINUX_H "${VMLINUX_INCLUDE}/vmlinux.h")
    set(VMLINUX_GENERATOR "${CMAKE_CURRENT_SOURCE_DIR}/bpf/generate_vmlinux.cmake")
    file(SHA256 "${KERNEL_BTF}" BTF_SHA256)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${KERNEL_BTF}")
    set(_vmlinux_inputs "${KERNEL_RELEASE}\n${BTF_SHA256}\n${_bpftools}\n")
    add_custom_command(
      OUTPUT "${VMLINUX_H}"
      COMMAND "${CMAKE_COMMAND}" "-DBPFTOOL_CANDIDATES=${_bpftools}"
              "-DBTF_FILE=${KERNEL_BTF}" "-DOUTPUT_FILE=${VMLINUX_H}" -P "${VMLINUX_GENERATOR}"
      DEPENDS "${KERNEL_BTF}" "${VMLINUX_INPUTS}" "${VMLINUX_GENERATOR}" ${_bpftools}
      COMMENT "Generating vmlinux.h via bpftool"
      VERBATIM)
  elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bpf/vmlinux.h")
    set(VMLINUX_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/bpf")
    set(VMLINUX_H "${VMLINUX_INCLUDE}/vmlinux.h")
    set(_vmlinux_inputs "${VMLINUX_H}\n")
  else()
    message(FATAL_ERROR "生成 vmlinux.h 需要 bpftool 和 ${KERNEL_BTF}。请安装内核工具、通过 -DBPFTOOL 指定其路径，或提供 TraceRoot/bpf/vmlinux.h。")
  endif()
  # 内核版本、BTF 内容或工具变动时更新依赖；相同输入保留 mtime。
  set(_previous_vmlinux_inputs "")
  if(EXISTS "${VMLINUX_INPUTS}")
    file(READ "${VMLINUX_INPUTS}" _previous_vmlinux_inputs)
  endif()
  if(NOT _previous_vmlinux_inputs STREQUAL _vmlinux_inputs)
    file(WRITE "${VMLINUX_INPUTS}" "${_vmlinux_inputs}")
  endif()

  foreach(BPF_SRC ${KERNSIGHT_BPF_SOURCES})
    get_filename_component(BPF_NAME ${BPF_SRC} NAME_WE)
    set(BPF_OBJ "${BPF_OBJ_DIR}/${BPF_NAME}.bpf.o")
    add_custom_command(
      OUTPUT ${BPF_OBJ}
      COMMAND clang -g -O2 -target bpf -D__TARGET_ARCH_x86
              "-I${VMLINUX_INCLUDE}"
              -c ${CMAKE_CURRENT_SOURCE_DIR}/${BPF_SRC} -o ${BPF_OBJ}
      DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${BPF_SRC}" "${VMLINUX_H}" "${VMLINUX_INPUTS}"
              "${CMAKE_CURRENT_SOURCE_DIR}/bpf/target_pid.h"
      COMMENT "Compiling BPF ${BPF_NAME}"
      VERBATIM)
    list(APPEND KERNSIGHT_BPF_OBJECTS ${BPF_OBJ})
  endforeach()

  add_custom_target(bpf_objects ALL DEPENDS ${KERNSIGHT_BPF_OBJECTS})

  # Linux：scan + probe 源码真正参与编译
  target_sources(TraceRoot PRIVATE ${KERNSIGHT_LINUX_SOURCES} ${KERNSIGHT_PROBE_SOURCES} ${KERNSIGHT_DEEP_SOURCES})
  target_link_libraries(TraceRoot PRIVATE PkgConfig::LIBBPF)
  target_compile_definitions(TraceRoot PRIVATE KERNSIGHT_BPF_DIR="${BPF_OBJ_DIR}")
  add_dependencies(TraceRoot bpf_objects)

  # 功能测试可执行文件（scan + probe + 测试源码一起编，无 main 冲突）
  add_executable(kernsight_test ${KERNSIGHT_LINUX_SOURCES} ${KERNSIGHT_PROBE_SOURCES} ${KERNSIGHT_DEEP_SOURCES} ${KERNSIGHT_TEST_SOURCES} ${KERNSIGHT_TEST_HEADERS})
  set_property(TARGET kernsight_test PROPERTY CXX_STANDARD 20)
  set_property(TARGET kernsight_test PROPERTY CXX_STANDARD_REQUIRED ON)
  target_include_directories(kernsight_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
  target_link_libraries(kernsight_test PRIVATE PkgConfig::LIBBPF)
  target_compile_definitions(kernsight_test PRIVATE KERNSIGHT_BPF_DIR="${BPF_OBJ_DIR}")
  add_dependencies(kernsight_test bpf_objects)
else()
  # 非 Linux（Windows/macOS）：不编译，但建一个 interface 目标供 IDE 浏览
  # （INTERFACE 库自 CMake 3.19 起允许列出源码，且不会真正编译）
  add_library(kernsight_scan_browse INTERFACE)
  target_sources(kernsight_scan_browse INTERFACE
    ${KERNSIGHT_LINUX_SOURCES} ${KERNSIGHT_TEST_SOURCES} ${KERNSIGHT_TEST_HEADERS}
    ${KERNSIGHT_PROBE_SOURCES} ${KERNSIGHT_PROBE_HEADERS} ${KERNSIGHT_BPF_SOURCES}
    ${KERNSIGHT_DEEP_SOURCES} ${KERNSIGHT_DEEP_HEADERS})
  target_include_directories(kernsight_scan_browse INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})
  target_include_directories(kernsight_scan_browse INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
endif()
