#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd "$repo_dir"

usage() {
    cat <<'EOF'
./run.sh                     在 Linux 上编译并诊断内置 demo
./run.sh <程序> [参数...]     在 Linux 上诊断指定程序
./run.sh --cwd <目录> -- <程序> [参数...]  从指定工作目录启动目标
./run.sh --pid 1234 [--duration 30]  在 Linux 上按进程限时采集
./run.sh --sample             用固定样例生成报告，支持 macOS 和 Linux
./run.sh --ui [--sudo]        打开本地网页，可在 Linux 上提前授权深度采集
EOF
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

run_agent() (
    set +x
    if [[ -n $web_run_dir ]]; then
        export KERNSIGHT_LLM_API_KEY="$web_api_key"
    elif [[ -f .env ]]; then
        set -a
        source ./.env
        set +a
    fi
    exec python3 -B -m agent "$@" 9>&-
)

create_run_dir() {
    if [[ -n $web_run_dir ]]; then
        [[ $web_run_dir == "$runs_dir"/ui-* && -d $web_run_dir && ! -L $web_run_dir ]] ||
            fail '网页运行目录无效。'
        run_dir=$web_run_dir
    else
        run_dir=$(mktemp -d "$runs_dir/$1-XXXXXX")
    fi
}

generate_report() {
    run_agent report --input "$1" --output "$run_dir/report.json" --html "$run_dir/report.html"
    printf '\n请用浏览器打开 %s\n' "$run_dir/report.html"
    python3 -B -c '
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    if json.load(source).get("status") == "degraded":
        print("模型未能生成有效报告，已保存可核实的数据摘要。")
' "$run_dir/report.json"
}

pid=
pid_start=
duration=30
target_cwd=
ui=false
case ${1-} in
    --help|-h) usage; exit 0 ;;
    --ui) ui=true; shift ;;
    --sample)
        [[ $# -eq 1 ]] || fail '请单独运行 ./run.sh --sample。'
        sample=true
        ;;
    --pid)
        sample=false
        [[ $# -ge 2 ]] || fail '请在 --pid 后填写进程号。'
        [[ $2 =~ ^[0-9]{1,10}$ ]] && (( 10#$2 > 0 && 10#$2 <= 2147483647 )) || fail '进程号必须是正整数。'
        pid=$((10#$2))
        shift 2
        if [[ ${1-} == --duration ]]; then
            [[ ${2-} =~ ^[0-9]{1,10}$ ]] && (( 10#$2 >= 2 && 10#$2 <= 2147483647 )) || fail '采集时长必须是至少 2 秒的整数。'
            duration=$((10#$2))
            shift 2
        fi
        if [[ ${1-} == --start-time ]]; then
            [[ ${2-} =~ ^[0-9]{1,20}$ ]] || fail '进程启动标识无效，请重新选择进程。'
            pid_start=$2
            shift 2
        fi
        [[ $# -eq 0 ]] || fail '用法为 ./run.sh --pid <进程号> [--duration <秒>]'
        ;;
    --cwd)
        sample=false
        [[ $# -ge 4 && -n $2 && $3 == -- ]] || fail '用法为 ./run.sh --cwd <目录> -- <程序> [参数...]'
        target_cwd=$(CDPATH= cd -- "$2" 2>/dev/null && pwd -P) || fail '工作目录不存在或无法访问。'
        shift 3
        ;;
    --) shift; sample=false ;;
    *) sample=false ;;
esac

if ! command -v python3 >/dev/null || ! python3 -B -c 'import sys; sys.exit(sys.version_info < (3, 9))'; then
    fail '请先安装 Python 3.9 或更新版本。'
fi
if "$ui"; then
    exec python3 -B -m agent.web "$@"
fi

web_run_dir=${KERNSIGHT_WEB_RUN_DIR-}
if [[ -n $web_run_dir ]]; then
    web_api_key=${KERNSIGHT_LLM_API_KEY-}
    export -n web_api_key
    unset KERNSIGHT_WEB_RUN_DIR KERNSIGHT_LLM_API_KEY
fi

runs_dir="$repo_dir/out/runs"
mkdir -p -- "$runs_dir"
if "$sample"; then
    create_run_dir sample
    printf '使用固定样例生成报告\n'
    generate_report agent/tests/fixtures/trace_symbolized.json
    exit 0
fi

[[ $(uname -s) == Linux ]] || fail '真实采集需要 Linux。此机器可运行 ./run.sh --sample 预览报告。'
(( EUID != 0 )) || fail '请以普通用户运行 ./run.sh。脚本会在深挖阶段调用 sudo。'
for tool in cmake clang pkg-config sudo flock; do
    command -v "$tool" >/dev/null || fail "找不到 $tool。Debian 可运行 sudo apt install build-essential cmake clang libbpf-dev bpftool pkg-config python3 sudo util-linux"
done
pkg-config --exists libbpf || fail '找不到 libbpf。Debian 可运行 sudo apt install libbpf-dev。'

build_dir="$repo_dir/build"
build_demo=false
if [[ -n $pid ]]; then
    scan_seconds=$((duration / 5))
    if (( scan_seconds < 1 )); then scan_seconds=1; fi
    if (( scan_seconds > 5 )); then scan_seconds=5; fi
    deep_seconds=$((duration - scan_seconds))
elif [[ $# -eq 0 ]]; then
    command -v c++ >/dev/null || fail '找不到 C++ 编译器。Debian 可运行 sudo apt install build-essential。'
    build_demo=true
    set -- "$build_dir/demo-bench"
else
    exec_dir=${target_cwd:-$repo_dir}
    if [[ $1 != */* ]]; then
        resolved=$(cd -- "$exec_dir" && type -P -- "$1") || fail "找不到程序 $1。"
        shift
        set -- "$resolved" "$@"
    fi
    (cd -- "$exec_dir" && [[ -f $1 && -x $1 ]]) || fail "无法执行 $1。"
fi

# 两个 C++ 阶段会在当前目录写文件，同一仓库的脚本调用需要串行。
exec 9>"$runs_dir/.lock"
flock -n 9 || fail '已有一次诊断在运行，请等它完成。'

printf '构建 TraceRoot\n'
cmake -S "$repo_dir" -B "$build_dir"
cmake --build "$build_dir" --target TraceRoot --parallel 2
if "$build_demo" && [[ ! -x $1 || demo/bench.cpp -nt $1 ]]; then
    c++ -O2 -g demo/bench.cpp -o "$1"
fi
traceroot_bin="$build_dir/TraceRoot/TraceRoot"
create_run_dir run
printf '\n本次结果目录 %s\n' "$run_dir"

printf '初筛\n'
if [[ -n $pid ]]; then
    printf '采样窗口为初筛 %s 秒、深挖 %s 秒\n' "$scan_seconds" "$deep_seconds"
    scan_args=(--scan-pid "$pid" "$scan_seconds")
    if [[ -n $pid_start ]]; then scan_args+=(--start-time "$pid_start"); fi
    target_args=(--pid "$pid" --seconds "$deep_seconds")
elif [[ -n $target_cwd ]]; then
    scan_args=(--cwd "$target_cwd" -- "$@")
    target_args=(--cwd "$target_cwd" -- "$@")
else
    scan_args=("$@")
    target_args=(-- "$@")
fi
env -u KERNSIGHT_LLM_API_KEY "$traceroot_bin" "${scan_args[@]}" 9>&-
cp -- baseline.json "$run_dir/baseline.json"

printf '生成探针建议\n'
run_agent analyze --input "$run_dir/baseline.json" --output "$run_dir/suggestions.json"

printf '深度采集\n'
sudo_command=(sudo)
if [[ -n $web_run_dir ]]; then
    sudo_command+=(-n)
fi
if env -u KERNSIGHT_LLM_API_KEY "${sudo_command[@]}" "$traceroot_bin" --deep \
    --baseline "$run_dir/baseline.json" --suggestions "$run_dir/suggestions.json" "${target_args[@]}" 9>&-; then
    cp -- plan.json trace.json "$run_dir/"
else
    printf '深挖未完成，将使用本次初筛数据生成报告。具体原因见上方日志。\n' >&2
    python3 -B -c '
from pathlib import Path
from uuid import uuid4
import sys

from agent.contracts import read_json, write_json

out = Path(sys.argv[1])
write_json(out / "trace.json", {
    "schema_version": "kernsight.trace/1.0",
    "plan_id": f"plan-{uuid4().hex}",
    "probes": {},
    "note": "deep command failed",
    "baseline": read_json(out / "baseline.json"),
})
' "$run_dir" 9>&-
fi

printf '生成诊断报告\n'
generate_report "$run_dir/trace.json"
