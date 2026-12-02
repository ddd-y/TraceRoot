"use strict";

const byId = (id) => document.getElementById(id);
const runForm = byId("run-form");
const configForm = byId("config-form");
const runButton = byId("run-button");
const runMessage = byId("run-message");
const configMessage = byId("config-message");
const apiKey = byId("api-key");
const baseUrl = byId("base-url");
const model = byId("model");
const testButton = byId("test-model");
const saveButton = byId("save-config");
const toggleKey = byId("toggle-key");
const statusLabel = byId("run-status");
const runLog = byId("run-log");
const reportActions = byId("report-actions");
const refreshHistoryButton = byId("refresh-history");
const historyMessage = byId("history-message");
const historyList = byId("history-list");
const readiness = byId("capture-readiness");
const checkCapabilities = byId("check-capabilities");
const platformMessage = byId("platform-message");
const processQuery = byId("process-query");
const processList = byId("process-list");
const processMessage = byId("process-message");
const refreshProcessesButton = byId("refresh-processes");
const pidField = byId("pid");
const runStatuses = {
  idle: "等待运行",
  running: "运行中",
  complete: "报告已生成",
  failed: "运行失败",
};
const idleLog = "开始诊断后，这里会显示运行进度。";
const captureModes = {
  sample: "样例报告",
  pid: "按 PID 采集",
  launch: "启动程序",
  demo: "内置演示",
};
const reportTime = new Intl.DateTimeFormat("zh-CN", {
  dateStyle: "short",
  timeStyle: "medium",
  hour12: false,
});
const tokenFromUrl = location.hash.slice(1);
if (tokenFromUrl) {
  sessionStorage.setItem("traceroot-session", tokenFromUrl);
  history.replaceState(null, "", location.pathname + location.search);
}
const session = sessionStorage.getItem("traceroot-session") || "";
let pollTimer;
let historyRequest = 0;
let searchTimer;
let processRequest = 0;
let processes = [];
let pickedProcess;

async function request(path, data) {
  let response;
  try {
    response = await fetch(path, {
      method: data === undefined ? "GET" : "POST",
      headers: { "Content-Type": "application/json", "X-TraceRoot-Session": session },
      body: data === undefined ? undefined : JSON.stringify(data),
    });
  } catch {
    throw new Error("连接已断开，请检查终端中的 TraceRoot 服务。");
  }
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error || "请求未完成，请重试。");
    error.status = response.status;
    throw error;
  }
  return result;
}

function message(element, text, tone = "") {
  element.textContent = text;
  element.dataset.tone = tone;
}

function selectedMode() {
  return runForm.elements.mode.value;
}

function showMode() {
  const mode = selectedMode();
  document.querySelectorAll("[data-panel]").forEach((panel) => {
    panel.hidden = panel.dataset.panel !== mode;
    if (panel instanceof HTMLFieldSetElement) {
      panel.disabled = panel.hidden;
    }
  });
}

async function refreshReadiness() {
  readiness.hidden = false;
  checkCapabilities.disabled = true;
  try {
    const status = await request("/api/capabilities");
    byId("system").textContent = status.system === "Darwin" ? "macOS" : status.system;
    readiness.querySelectorAll("[data-readiness]").forEach((item) => {
      item.textContent = status[item.dataset.readiness];
    });
    document.querySelectorAll("[data-capture]").forEach((input) => {
      input.disabled = !status.capture;
    });
    if (!status.capture) {
      runForm.elements.mode.value = "sample";
    }
    platformMessage.textContent = status.hint;
    platformMessage.hidden = !status.hint;
    byId("sudo-note").hidden = !status.authorize;
    showMode();
    if (selectedMode() === "pid") refreshProcesses();
  } catch (error) {
    readiness.querySelectorAll("[data-readiness]").forEach((item) => { item.textContent = "待检测"; });
    platformMessage.textContent = error.message;
    platformMessage.hidden = false;
    byId("sudo-note").hidden = true;
  } finally {
    checkCapabilities.disabled = false;
  }
}

async function refreshProcesses() {
  clearTimeout(searchTimer);
  const sequence = ++processRequest;
  refreshProcessesButton.disabled = true;
  message(processMessage, "正在读取本机进程…");
  try {
    const result = await request(`/api/processes?q=${encodeURIComponent(processQuery.value)}`);
    if (sequence !== processRequest) return;
    processes = result.processes;
    processList.replaceChildren(...processes.map((process, index) => {
      const details = [process.name, `PID ${process.pid}`];
      if (process.parent_pid) details.push(`父进程 ${process.parent_pid}`);
      if (process.executable) details.push(process.executable);
      const label = details.join(" · ");
      const option = new Option(label, String(index));
      option.title = label;
      return option;
    }));
    processList.selectedIndex = processes.findIndex((process) => (
      process.pid === pickedProcess?.pid && process.start_time_ticks === pickedProcess.start_time_ticks
    ));
    processList.size = Math.max(2, Math.min(5, processes.length));
    processList.hidden = processes.length === 0;
    const summary = processes.length ? `找到 ${result.total} 个进程。` : "没找到匹配的进程。";
    message(processMessage, summary + (result.total > processes.length ? ` 显示最近启动的 ${processes.length} 个。` : ""));
  } catch (error) {
    if (sequence !== processRequest) return;
    processList.hidden = true;
    message(processMessage, error.message, "error");
  } finally {
    if (sequence === processRequest) refreshProcessesButton.disabled = false;
  }
}

function paintConfig(config) {
  baseUrl.value = config.base_url;
  model.value = config.model;
  const keyStatus = byId("key-status");
  keyStatus.textContent = config.has_key ? "已配置 Key" : "离线模式";
  keyStatus.dataset.state = config.has_key ? "complete" : "idle";
  apiKey.placeholder = config.has_key ? "留空沿用当前 Key" : "输入 API Key";
}

function historyLink(label, url, download = false) {
  const link = document.createElement("a");
  link.className = "button secondary";
  link.textContent = label;
  link.href = url;
  if (download) {
    link.download = "report.json";
  } else {
    link.target = "_blank";
    link.rel = "noopener noreferrer";
  }
  return link;
}

function historyRow(report) {
  const item = document.createElement("li");
  item.className = "history-item";

  const summary = document.createElement("div");
  const details = document.createElement("div");
  details.className = "history-details";
  const mode = document.createElement("strong");
  mode.textContent = captureModes[report.mode] || "采集方式未记录";
  const time = document.createElement("time");
  time.dateTime = report.generated_at;
  time.textContent = reportTime.format(new Date(report.generated_at));
  details.append(mode, time);
  const target = document.createElement("p");
  target.className = "history-target";
  target.textContent = report.target || "待测目标未记录";
  summary.append(details, target);

  const actions = document.createElement("div");
  actions.className = "history-actions";
  if (report.html) {
    actions.append(historyLink("打开 HTML", report.html));
  }
  if (report.json) {
    actions.append(historyLink("下载 JSON", report.json, true));
  }
  item.append(summary, actions);
  return item;
}

async function refreshHistory() {
  const sequence = ++historyRequest;
  refreshHistoryButton.disabled = true;
  if (historyList.hidden) {
    message(historyMessage, "正在读取历史报告…");
  }
  try {
    const { reports } = await request("/api/history");
    if (sequence !== historyRequest) {
      return;
    }
    const rows = document.createDocumentFragment();
    for (const report of reports) {
      rows.append(historyRow(report));
    }
    historyList.replaceChildren(rows);
    historyList.hidden = reports.length === 0;
    historyMessage.hidden = !historyList.hidden;
    message(historyMessage, historyList.hidden ? "暂无历史报告。" : "");
  } catch (error) {
    if (sequence === historyRequest) {
      historyMessage.hidden = false;
      message(historyMessage, error.message, "error");
    }
  } finally {
    if (sequence === historyRequest) {
      refreshHistoryButton.disabled = false;
    }
  }
}

function renderRun(run) {
  const completed = statusLabel.dataset.state === "running" && run.status === "complete";
  statusLabel.textContent = runStatuses[run.status] || runStatuses.idle;
  statusLabel.dataset.state = run.status;
  runButton.disabled = run.status === "running";
  runButton.textContent = runButton.disabled ? "正在诊断…" : "开始诊断";
  const log = run.log || (runButton.disabled ? "正在准备诊断…" : idleLog);
  if (runLog.textContent !== log) {
    const follow = runLog.scrollHeight - runLog.scrollTop - runLog.clientHeight < 16;
    runLog.textContent = log;
    if (follow) {
      runLog.scrollTop = runLog.scrollHeight;
    }
  }
  reportActions.hidden = !(run.status === "complete" && run.html && run.json);
  if (!reportActions.hidden) {
    byId("open-report").href = run.html;
    byId("download-report").href = run.json;
  }
  message(runMessage, run.message || "", run.status === "failed" ? "error" : "");

  clearTimeout(pollTimer);
  if (run.status === "running") {
    pollTimer = setTimeout(checkRun, 650);
  }
  if (completed) {
    refreshHistory();
  }
}

async function checkRun() {
  try {
    renderRun(await request("/api/run"));
  } catch (error) {
    message(runMessage, error.message, "error");
    if (error.status !== 401) {
      pollTimer = setTimeout(checkRun, 2000);
    }
  }
}

runForm.elements.mode.forEach((input) => input.addEventListener("change", () => {
  showMode();
  if (selectedMode() === "pid") refreshProcesses();
}));
checkCapabilities.addEventListener("click", refreshReadiness);
refreshProcessesButton.addEventListener("click", refreshProcesses);
processQuery.addEventListener("input", () => {
  clearTimeout(searchTimer);
  ++processRequest;
  searchTimer = setTimeout(refreshProcesses, 200);
});
processQuery.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" || event.isComposing) return;
  event.preventDefault();
  refreshProcesses();
});
processList.addEventListener("change", () => {
  pickedProcess = processes[processList.selectedIndex];
  if (pickedProcess) pidField.value = pickedProcess.pid;
});
pidField.addEventListener("input", () => {
  pickedProcess = undefined;
  processList.selectedIndex = -1;
});
runForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  runButton.disabled = true;
  const mode = selectedMode();
  const data = { mode };
  if (mode === "pid") {
    data.pid = pidField.valueAsNumber;
    data.duration = byId("duration").valueAsNumber;
    if (pickedProcess?.pid === data.pid) data.start_time_ticks = pickedProcess.start_time_ticks;
  }
  if (mode === "launch") {
    data.command = byId("command").value;
    data.cwd = byId("working-directory").value;
  }
  message(runMessage, "");
  try {
    renderRun(await request("/api/run", data));
  } catch (error) {
    message(runMessage, error.message, "error");
    runButton.disabled = false;
  }
});

toggleKey.addEventListener("click", () => {
  const show = apiKey.type === "password";
  apiKey.type = show ? "text" : "password";
  toggleKey.textContent = show ? "隐藏" : "显示";
  toggleKey.setAttribute("aria-pressed", String(show));
});

async function submitConfig(test) {
  if (!configForm.reportValidity()) {
    return;
  }
  const data = { base_url: baseUrl.value, model: model.value, api_key: apiKey.value };
  saveButton.disabled = true;
  testButton.disabled = true;
  message(configMessage, test ? "正在测试模型连接…" : "正在保存配置…");
  try {
    const result = await request(test ? "/api/model-test" : "/api/config", data);
    if (test) {
      message(configMessage, result.message, "success");
    } else {
      paintConfig(result);
      apiKey.value = "";
      if (apiKey.type === "text") {
        toggleKey.click();
      }
      message(configMessage, "配置已保存。", "success");
    }
  } catch (error) {
    message(configMessage, error.message, "error");
  } finally {
    saveButton.disabled = false;
    testButton.disabled = false;
  }
}

testButton.addEventListener("click", () => submitConfig(true));
refreshHistoryButton.addEventListener("click", refreshHistory);
configForm.addEventListener("submit", (event) => {
  event.preventDefault();
  submitConfig(false);
});

async function initialize() {
  const environmentCheck = refreshReadiness();
  try {
    const config = await request("/api/config");
    paintConfig(config);
    saveButton.disabled = false;
    testButton.disabled = false;
  } catch (error) {
    message(configMessage, error.message, "error");
    byId("key-status").textContent = "无法读取";
    if (error.status === 401) {
      return;
    }
  } finally {
    await environmentCheck;
    showMode();
  }
  await checkRun();
  await refreshHistory();
}

if (session) {
  initialize();
} else {
  platformMessage.textContent = "请使用终端打印的完整链接打开网页。";
  platformMessage.hidden = false;
  byId("key-status").textContent = "等待连接";
}
