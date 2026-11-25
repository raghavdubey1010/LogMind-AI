const state = {
  analysis: null,
  history: [],
  filteredEntries: [],
  page: 0,
  pageSize: 25,
  expandedLine: null,
  selectedHistory: null,
  reportAvailability: new Map(),
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const severityColors = {
  INFO: '#56b9cf', DEBUG: '#9da8b5', WARNING: '#e2b45c',
  ERROR: '#ef7373', CRITICAL: '#ff5b61', UNKNOWN: '#89949f',
};
const pageNames = {
  overview: 'Overview', explorer: 'Log Explorer', analyze: 'Analyze Logs',
  anomalies: 'Anomaly Detection', history: 'Analysis History', reports: 'Reports',
};

const els = {
  views: $$('[data-page]'), navLinks: $$('.nav-item[data-view]'), pageTitle: $('#pageTitle'),
  backendDot: $('#backendDot'), backendStatus: $('#backendStatus'), globalSearch: $('#globalSearch'),
  refreshBtn: $('#refreshBtn'), menuBtn: $('#menuBtn'), statsGrid: $('#statsGrid'),
  totalEntries: $('#totalEntries'), errorCount: $('#errorCount'), warningCount: $('#warningCount'),
  criticalCount: $('#criticalCount'), mlAnomalyCount: $('#mlAnomalyCount'), sourceLabel: $('#sourceLabel'),
  lastAnalysisTime: $('#lastAnalysisTime'), lastAnalysisDate: $('#lastAnalysisDate'), mlStatusLabel: $('#mlStatusLabel'),
  eventCountLabel: $('#eventCountLabel'), severityBars: $('#severityBars'), volumeChart: $('#volumeChart'),
  recentIssues: $('#recentIssues'), recentActivity: $('#recentActivity'), anomalyNavCount: $('#anomalyNavCount'),
  explorerSource: $('#explorerSource'), rowCount: $('#rowCount'), logSearch: $('#logSearch'),
  severityFilter: $('#severityFilter'), errorOnlyFilter: $('#errorOnlyFilter'), clearFiltersBtn: $('#clearFiltersBtn'),
  logTableBody: $('#logTableBody'), pageSummary: $('#pageSummary'), pageIndicator: $('#pageIndicator'),
  previousPage: $('#previousPage'), nextPage: $('#nextPage'), fileInput: $('#fileInput'), fileMeta: $('#fileMeta'),
  uploadStatus: $('#uploadStatus'), dropZone: $('#dropZone'), uploadBtn: $('#uploadBtn'), browseBtn: $('#browseBtn'),
  analyzeSampleBtn: $('#analyzeSampleBtn'), modelStatus: $('#modelStatus'), ruleCount: $('#ruleCount'),
  mlFindingCount: $('#mlFindingCount'), ruleFlags: $('#ruleFlags'), mlSignals: $('#mlSignals'),
  issueTableBody: $('#issueTableBody'), recommendationsList: $('#recommendationsList'),
  historyTableBody: $('#historyTableBody'), historyCount: $('#historyCount'), reportsTableBody: $('#reportsTableBody'),
  selectedHistory: $('#selectedHistory'), selectedHistoryTitle: $('#selectedHistoryTitle'), selectedHistoryMeta: $('#selectedHistoryMeta'),
  selectedHistorySummary: $('#selectedHistorySummary'), selectedHistoryReports: $('#selectedHistoryReports'),
  openHistoryFindings: $('#openHistoryFindings'), toastRegion: $('#toastRegion'),
};

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
}

function setEmptyRow(target, columns, message) {
  const row = node('tr');
  const cell = node('td', 'table-empty', message);
  cell.colSpan = columns;
  row.append(cell);
  target.replaceChildren(row);
}

function toast(message, type = 'success') {
  const item = node('div', `toast ${type}`, message);
  els.toastRegion.append(item);
  window.setTimeout(() => item.remove(), 3600);
}

function setUploadStatus(message, isError = false) {
  els.uploadStatus.textContent = message;
  els.uploadStatus.classList.toggle('error', isError);
  els.uploadStatus.classList.remove('hidden');
}

function navigate(view, updateHash = true) {
  const target = pageNames[view] ? view : 'overview';
  els.views.forEach((section) => {
    const active = section.dataset.page === target;
    section.hidden = !active;
    section.classList.toggle('active', active);
  });
  els.navLinks.forEach((link) => {
    const active = link.dataset.view === target;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  els.pageTitle.textContent = pageNames[target];
  document.body.classList.remove('sidebar-open');
  if (updateHash && location.hash !== `#${target}`) history.replaceState(null, '', `#${target}`);
  if (target === 'reports') renderReports();
}

function formatDate(value, options = {}) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined, options).format(date);
}

function formatBytes(bytes) {
  return bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function updateOverview(analysis) {
  const summary = analysis.summary || {};
  const counts = summary.severity_counts || {};
  const anomalies = analysis.ml?.anomalies || [];
  els.totalEntries.textContent = summary.total_entries ?? '—';
  els.errorCount.textContent = counts.ERROR ?? 0;
  els.warningCount.textContent = counts.WARNING ?? 0;
  els.criticalCount.textContent = counts.CRITICAL ?? 0;
  els.mlAnomalyCount.textContent = anomalies.length;
  els.sourceLabel.textContent = analysis.source_name || (analysis.source ? analysis.source.split(/[\\/]/).pop() : 'Source unavailable');
  const timestamp = analysis.generated_at || analysis.analyzed_at;
  els.lastAnalysisTime.textContent = formatDate(timestamp, { hour: '2-digit', minute: '2-digit' });
  els.lastAnalysisDate.textContent = timestamp ? formatDate(timestamp, { year: 'numeric', month: 'short', day: 'numeric' }) : 'No analysis recorded';
  els.mlStatusLabel.textContent = analysis.ml?.status || 'ML status unavailable';
  els.eventCountLabel.textContent = `${summary.total_entries ?? 0} events`;
  els.explorerSource.textContent = `${els.sourceLabel.textContent} · ${summary.total_entries ?? 0} parsed entries`;
  els.anomalyNavCount.textContent = String((analysis.rule_flags || []).length + anomalies.length);
  renderSeverity(summary.severity_counts || {});
  renderVolume(analysis.entries || []);
  renderOverviewIssues(analysis.issues || []);
  renderFindings(analysis);
}

function renderSeverity(counts) {
  const labels = ['CRITICAL', 'ERROR', 'WARNING', 'INFO', 'DEBUG', 'UNKNOWN'];
  const max = Math.max(...labels.map((label) => counts[label] || 0), 1);
  const fragment = document.createDocumentFragment();
  labels.forEach((label) => {
    const row = node('div', 'severity-bar-row');
    const name = node('span', `severity-bar-label severity-${label}`, label);
    const track = node('div', 'severity-bar-track');
    const fill = node('div', 'severity-bar-fill');
    fill.style.width = `${((counts[label] || 0) / max) * 100}%`;
    fill.style.backgroundColor = severityColors[label];
    track.append(fill);
    row.append(name, track, node('span', 'severity-bar-value', counts[label] || 0));
    fragment.append(row);
  });
  els.severityBars.replaceChildren(fragment);
}

function renderVolume(entries) {
  const timestamped = entries.map((entry) => ({ ...entry, parsedTime: entry.timestamp ? new Date(entry.timestamp) : null }))
    .filter((entry) => entry.parsedTime && !Number.isNaN(entry.parsedTime.getTime()))
    .sort((left, right) => left.parsedTime - right.parsedTime);
  if (timestamped.length < 2) {
    els.volumeChart.replaceChildren(node('div', 'empty-inline', timestamped.length ? 'Only one valid timestamp; a volume trend needs at least two events.' : 'No valid timestamps in this analysis.'));
    return;
  }
  const span = timestamped[timestamped.length - 1].parsedTime - timestamped[0].parsedTime;
  const interval = span <= 60 * 60 * 1000 ? 60 * 1000 : 5 * 60 * 1000;
  const buckets = new Map();
  timestamped.forEach((entry) => {
    const bucket = Math.floor(entry.parsedTime.getTime() / interval) * interval;
    buckets.set(bucket, (buckets.get(bucket) || 0) + 1);
  });
  const values = [...buckets.entries()].sort((a, b) => a[0] - b[0]);
  if (values.length === 1) {
    els.volumeChart.replaceChildren(node('div', 'empty-inline', `All ${timestamped.length} timestamped events fall within one ${interval / 60000}-minute window.`));
    return;
  }
  const width = 620, height = 150, left = 38, right = 10, top = 12, bottom = 25;
  const max = Math.max(...values.map((item) => item[1]), 1);
  const points = values.map(([time, count], index) => {
    const x = values.length === 1 ? left : left + index * (width - left - right) / (values.length - 1);
    const y = top + (max - count) * (height - top - bottom) / max;
    return { time, count, x, y };
  });
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Log event volume grouped from timestamps in the current analysis');
  [0, .5, 1].forEach((fraction) => {
    const y = top + fraction * (height - top - bottom);
    const line = document.createElementNS(svg.namespaceURI, 'line');
    line.setAttribute('x1', String(left)); line.setAttribute('x2', String(width - right));
    line.setAttribute('y1', String(y)); line.setAttribute('y2', String(y)); line.setAttribute('class', 'chart-gridline');
    svg.append(line);
  });
  const polyline = document.createElementNS(svg.namespaceURI, 'polyline');
  polyline.setAttribute('points', points.map((point) => `${point.x},${point.y}`).join(' '));
  polyline.setAttribute('class', 'chart-line');
  svg.append(polyline);
  points.forEach((point) => {
    const circle = document.createElementNS(svg.namespaceURI, 'circle');
    circle.setAttribute('cx', String(point.x)); circle.setAttribute('cy', String(point.y));
    circle.setAttribute('r', '3'); circle.setAttribute('class', 'chart-point');
    const title = document.createElementNS(svg.namespaceURI, 'title');
    title.textContent = `${formatDate(point.time, { hour: '2-digit', minute: '2-digit' })}: ${point.count} events`;
    circle.append(title); svg.append(circle);
  });
  [...new Set([0, Math.floor((points.length - 1) / 2), points.length - 1])].forEach((index) => {
    const point = points[index];
    const label = document.createElementNS(svg.namespaceURI, 'text');
    label.setAttribute('x', String(point.x)); label.setAttribute('y', String(height - 5));
    label.setAttribute('text-anchor', index === 0 ? 'start' : index === points.length - 1 ? 'end' : 'middle');
    label.setAttribute('class', 'chart-label');
    label.textContent = formatDate(point.time, { hour: '2-digit', minute: '2-digit' });
    svg.append(label);
  });
  els.volumeChart.replaceChildren(svg);
}

function renderOverviewIssues(issues) {
  els.recentIssues.replaceChildren();
  if (!issues.length) {
    els.recentIssues.append(node('div', 'empty-inline', 'No repeated ERROR or CRITICAL groups in this analysis.'));
    return;
  }
  issues.slice(0, 5).forEach((issue) => {
    const row = node('div', 'issue-row');
    row.append(node('span', 'issue-message', issue.example || issue.fingerprint || 'Repeated error'), node('span', 'issue-count', `${issue.count}×`));
    els.recentIssues.append(row);
  });
}

function renderActivity(items) {
  els.recentActivity.replaceChildren();
  if (!items.length) {
    els.recentActivity.append(node('div', 'empty-inline', 'No analyses have been saved yet.'));
    return;
  }
  items.slice(0, 4).forEach((item) => {
    const row = node('div', 'activity-row');
    const main = node('div', 'activity-main');
    main.append(node('strong', '', item.source_name || 'Unknown source'), node('small', '', formatDate(item.analyzed_at, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })));
    row.append(main, node('span', 'activity-count', `${item.summary?.total_entries ?? 0} rows`));
    els.recentActivity.append(row);
  });
}

function appendFinding(container, title, body, meta = []) {
  const row = node('article', 'finding-row');
  row.append(node('div', 'finding-title', title), node('div', 'finding-body', body));
  if (meta.length) {
    const metadata = node('div', 'finding-meta');
    meta.forEach((value) => metadata.append(node('span', '', value)));
    row.append(metadata);
  }
  container.append(row);
}

function renderFindings(analysis) {
  const rules = analysis.rule_flags || [];
  const anomalies = analysis.ml?.anomalies || [];
  const issues = analysis.issues || [];
  const recommendations = analysis.recommendations || [];
  const entriesByLine = new Map((analysis.entries || []).map((entry) => [entry.line_number, entry]));
  els.modelStatus.textContent = `${analysis.ml?.algorithm || 'ML'} · ${analysis.ml?.status || 'unknown'}`;
  els.ruleCount.textContent = String(rules.length);
  els.mlFindingCount.textContent = String(anomalies.length);
  els.ruleFlags.replaceChildren();
  els.mlSignals.replaceChildren();
  els.issueTableBody.replaceChildren();
  els.recommendationsList.replaceChildren();
  if (!rules.length) els.ruleFlags.append(node('div', 'empty-inline', 'No rule-based flags in this analysis.'));
  rules.forEach((flag) => appendFinding(els.ruleFlags, flag.type.replaceAll('_', ' '), flag.reason, [
    flag.line_numbers?.length ? `Lines ${flag.line_numbers.join(', ')}` : '', flag.window_start ? `Window ${flag.window_start}` : '',
  ].filter(Boolean)));
  if (!anomalies.length) els.mlSignals.append(node('div', 'empty-inline', analysis.ml?.note || 'No ML anomalies reported.'));
  anomalies.slice(0, 30).forEach((item) => {
    const entry = entriesByLine.get(item.line_number);
    const details = [
      entry?.timestamp ? `Timestamp ${entry.timestamp}` : 'Timestamp unavailable',
      entry?.severity ? `Severity ${entry.severity}` : '',
      item.score !== undefined && item.score !== null ? `Isolation Forest score ${item.score}` : '',
    ].filter(Boolean);
    appendFinding(els.mlSignals, `ML signal · line ${item.line_number}`, entry?.message || item.message || 'Unusual feature combination', details);
  });
  if (!issues.length) setEmptyRow(els.issueTableBody, 4, 'No repeated error groups available.');
  issues.forEach((issue) => {
    const row = node('tr');
    row.append(node('td', '', issue.count), node('td', '', Object.keys(issue.severities || {}).join(', ') || 'ERROR'), node('td', 'log-message', issue.example || issue.fingerprint), node('td', '', (issue.line_numbers || []).join(', ')));
    els.issueTableBody.append(row);
  });
  if (!recommendations.length) els.recommendationsList.append(node('div', 'empty-inline', 'No recommendations available for this analysis.'));
  recommendations.forEach((item) => {
    const row = node('article', 'recommendation');
    row.append(node('strong', '', item.hypothesis), node('span', '', `Evidence: ${item.evidence}`), node('small', '', `Next step: ${item.next_step}`));
    els.recommendationsList.append(row);
  });
}

function renderAnalysis(analysis) {
  state.analysis = analysis;
  updateOverview(analysis);
  applyLogFilters();
  renderReports();
}

function renderExpandedLogRow(entry) {
  const anomaly = (state.analysis?.ml?.anomalies || []).find((item) => item.line_number === entry.line_number);
  const detailRow = node('tr', 'expanded-log-row');
  const cell = node('td');
  cell.colSpan = 6;
  const details = node('div', 'expanded-log-details');
  const values = [
    ['Complete timestamp', entry.timestamp || 'No timestamp parsed'],
    ['Severity', entry.severity || 'UNKNOWN'],
    ['Anomaly status', anomaly ? `Flagged by Isolation Forest${anomaly.score !== undefined ? ` · score ${anomaly.score}` : ''}` : 'Not flagged by Isolation Forest'],
  ];
  values.forEach(([label, value]) => {
    const field = node('div', 'expanded-field');
    field.append(node('span', '', label), node('strong', '', value));
    details.append(field);
  });
  const message = node('div', 'expanded-field expanded-message-field');
  message.append(node('span', '', `Complete message · line ${entry.line_number}`), node('p', 'expanded-message', entry.message || ''));
  details.append(message);
  cell.append(details); detailRow.append(cell);
  return detailRow;
}

function applyLogFilters() {
  const entries = state.analysis?.entries || [];
  const query = els.logSearch.value.trim().toLowerCase();
  const severity = els.severityFilter.value;
  const errorsOnly = els.errorOnlyFilter.checked;
  const anomalies = new Set((state.analysis?.ml?.anomalies || []).map((item) => item.line_number));
  state.filteredEntries = entries.filter((entry) => {
    const level = entry.severity || 'UNKNOWN';
    if (severity !== 'all' && level !== severity) return false;
    if (errorsOnly && !['ERROR', 'CRITICAL'].includes(level)) return false;
    const searchText = `${entry.timestamp || ''} ${level} ${entry.message || ''} ${entry.line_number}`.toLowerCase();
    return !query || searchText.includes(query);
  }).map((entry) => ({ ...entry, isAnomaly: anomalies.has(entry.line_number) }));
  state.page = 0;
  state.expandedLine = null;
  renderLogPage();
}

function renderLogPage() {
  const rows = state.filteredEntries;
  const pageCount = Math.max(1, Math.ceil(rows.length / state.pageSize));
  state.page = Math.min(state.page, pageCount - 1);
  const start = state.page * state.pageSize;
  const visible = rows.slice(start, start + state.pageSize);
  els.rowCount.textContent = `${rows.length} rows`;
  els.pageSummary.textContent = rows.length ? `${start + 1}–${Math.min(start + visible.length, rows.length)} of ${rows.length} entries` : '0 entries';
  els.pageIndicator.textContent = `${state.page + 1} / ${pageCount}`;
  els.previousPage.disabled = state.page === 0;
  els.nextPage.disabled = state.page >= pageCount - 1;
  if (!visible.length) {
    setEmptyRow(els.logTableBody, 6, state.analysis ? 'No entries match the current filters.' : 'Analyze a log file to populate the explorer.');
    return;
  }
  const fragment = document.createDocumentFragment();
  visible.forEach((entry) => {
    const row = node('tr');
    row.append(node('td', 'log-time', entry.timestamp ? formatDate(entry.timestamp, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : '—'));
    row.append(node('td', `severity-pill severity-${entry.severity || 'UNKNOWN'}`, entry.severity || 'UNKNOWN'));
    row.append(node('td', 'log-source', state.analysis?.source_name || state.analysis?.source?.split(/[\\/]/).pop() || '—'));
    const message = node('td', 'log-message', entry.message || '');
    message.title = entry.message || '';
    row.append(message, node('td', 'anomaly-tag', entry.isAnomaly ? 'ML FLAG' : ''));
    const action = node('td');
    const detail = node('button', 'detail-button', 'Details');
    const isExpanded = state.expandedLine === entry.line_number;
    detail.textContent = isExpanded ? 'Collapse' : 'Expand';
    detail.type = 'button'; detail.setAttribute('aria-label', `${isExpanded ? 'Collapse' : 'Expand'} details for log line ${entry.line_number}`);
    detail.setAttribute('aria-expanded', String(isExpanded));
    detail.addEventListener('click', () => {
      state.expandedLine = isExpanded ? null : entry.line_number;
      renderLogPage();
    });
    action.append(detail); row.append(action); fragment.append(row);
    if (isExpanded) fragment.append(renderExpandedLogRow(entry));
  });
  els.logTableBody.replaceChildren(fragment);
}

function renderHistory(items) {
  state.history = items;
  els.historyTableBody.setAttribute('aria-busy', 'false');
  els.historyCount.textContent = `${items.length} analyses`;
  els.historyTableBody.replaceChildren();
  if (!items.length) {
    setEmptyRow(els.historyTableBody, 7, 'No saved analyses. Analyze a log to create a local history record.');
    renderActivity([]); renderReports(); return;
  }
  const fragment = document.createDocumentFragment();
  items.forEach((item) => {
    const counts = item.summary?.severity_counts || {};
    const reportPaths = item.report_paths || (item.report_path ? { txt: item.report_path } : {});
    const row = node('tr');
    row.append(node('td', 'history-id', `#${item.id}`));
    const source = node('td', 'file-cell', item.source_name || '—'); source.title = item.source_name || '';
    row.append(source, node('td', '', formatDate(item.analyzed_at, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })), node('td', '', item.summary?.total_entries ?? '—'), node('td', '', (counts.ERROR || 0) + (counts.CRITICAL || 0)));
    const formats = node('td', 'format-links');
    Object.keys(reportPaths).forEach((format) => {
      const link = node('a', 'format-link', format);
      link.href = `/api/reports/${item.id}/download?format=${encodeURIComponent(format)}`;
      link.setAttribute('download', ''); link.setAttribute('aria-label', `Download ${format} report for analysis ${item.id}`);
      formats.append(link);
    });
    row.append(formats);
    const actionCell = node('td');
    const view = node('button', 'detail-button', state.selectedHistory?.id === item.id ? 'Selected' : 'Select'); view.type = 'button';
    view.setAttribute('aria-label', `Select analysis ${item.id} for details`);
    view.setAttribute('aria-pressed', String(state.selectedHistory?.id === item.id));
    view.addEventListener('click', () => selectHistoryAnalysis(item));
    actionCell.append(view); row.append(actionCell); fragment.append(row);
  });
  els.historyTableBody.append(fragment);
  renderActivity(items);
  renderReports();
}

function reportEndpoint(analysisId, format) {
  return `/api/reports/${analysisId}/download?format=${encodeURIComponent(format)}`;
}

function renderReports() {
  els.reportsTableBody.replaceChildren();
  const reportRows = state.history.flatMap((item) => {
    const paths = item.report_paths || (item.report_path ? { txt: item.report_path } : {});
    return Object.entries(paths).map(([format, path]) => ({ item, format, path }));
  });
  if (!reportRows.length) {
    setEmptyRow(els.reportsTableBody, 6, 'No generated reports found in local history.');
    return;
  }
  const fragment = document.createDocumentFragment();
  reportRows.forEach(({ item, format, path }) => {
    const row = node('tr');
    row.dataset.reportKey = `${item.id}:${format}`;
    row.append(node('td', 'history-id', `#${item.id}`));
    const source = node('td', 'file-cell', item.source_name || '—'); source.title = item.source_name || '';
    row.append(source, node('td', '', formatDate(item.analyzed_at, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })), node('td', 'format-label', format));
    const filename = String(path).split(/[\\/]/).pop();
    const filenameCell = node('td', 'file-cell', filename); filenameCell.title = filename;
    row.append(filenameCell);
    const actionCell = node('td');
    const link = node('a', 'download-link', 'Download');
    link.href = reportEndpoint(item.id, format); link.setAttribute('download', '');
    actionCell.append(link); row.append(actionCell); fragment.append(row);
  });
  els.reportsTableBody.append(fragment);
  reportRows.forEach(({ item, format }) => verifyReport(item, format));
}

async function reportExists(analysisId, format) {
  const key = `${analysisId}:${format}`;
  if (state.reportAvailability.has(key)) return state.reportAvailability.get(key);
  const check = (async () => {
    try {
      const response = await fetch(reportEndpoint(analysisId, format), { headers: { Range: 'bytes=0-0' } });
      if (response.ok) await response.arrayBuffer();
      state.reportAvailability.set(key, response.ok);
      return response.ok;
    } catch {
      state.reportAvailability.set(key, false);
      return false;
    }
  })();
  state.reportAvailability.set(key, check);
  return check;
}

async function verifyReport(item, format) {
  const key = `${item.id}:${format}`;
  if (!await reportExists(item.id, format)) els.reportsTableBody.querySelector(`[data-report-key="${key}"]`)?.remove();
}

async function loadHealth() {
  try {
    const response = await fetch('/api/health');
    if (!response.ok) throw new Error('Health check failed');
    const health = await response.json();
    els.backendDot.className = 'status-dot connected';
    els.backendStatus.textContent = `${health.status === 'ok' ? 'API connected' : 'API response received'}`;
  } catch {
    els.backendDot.className = 'status-dot disconnected';
    els.backendStatus.textContent = 'API unavailable';
  }
}

async function openSelectedHistoryFindings() {
  const item = state.selectedHistory;
  if (!item) return;
  try {
    const response = await fetch(reportEndpoint(item.id, 'json'));
    if (!response.ok) throw new Error('The saved JSON analysis report is unavailable.');
    const analysis = await response.json();
    analysis.id = item.id;
    analysis.source_name = item.source_name;
    analysis.report_paths = item.report_paths || (item.report_path ? { txt: item.report_path } : {});
    renderAnalysis(analysis);
    navigate('anomalies');
  } catch (error) {
    toast(error.message || 'Could not load this analysis.', 'error');
  }
}

async function selectHistoryAnalysis(item) {
  state.selectedHistory = item;
  els.selectedHistory.classList.remove('hidden');
  els.selectedHistory.setAttribute('aria-busy', 'true');
  els.selectedHistoryTitle.textContent = `Analysis #${item.id}`;
  els.selectedHistoryMeta.textContent = `Loading saved summary for ${item.source_name || 'source'}…`;
  els.selectedHistorySummary.replaceChildren(node('div', 'empty-inline', 'Loading saved analysis summary…'));
  els.selectedHistoryReports.replaceChildren();
  els.openHistoryFindings.disabled = true;
  renderHistory(state.history);
  try {
    const response = await fetch(`/api/history/${item.id}`);
    if (!response.ok) throw new Error('Could not load the saved history record.');
    const detail = await response.json();
    state.selectedHistory = detail;
    renderHistory(state.history);
    const counts = detail.summary?.severity_counts || {};
    els.selectedHistoryTitle.textContent = `Analysis #${detail.id}`;
    els.selectedHistoryMeta.textContent = `${detail.source_name} · ${formatDate(detail.analyzed_at, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })}`;
    els.selectedHistorySummary.replaceChildren();
    const summaryValues = [
      ['Entries', detail.summary?.total_entries ?? '—'], ['Errors', counts.ERROR || 0],
      ['Warnings', counts.WARNING || 0], ['Critical', counts.CRITICAL || 0],
      ['Issue groups', detail.issue_count ?? '—'], ['Rule flags', detail.rule_flag_count ?? '—'],
      ['ML status', detail.ml_status || 'unknown'], ['Malformed timestamps', detail.summary?.malformed_timestamps ?? '—'],
    ];
    summaryValues.forEach(([label, value]) => {
      const metric = node('div', 'selected-metric');
      metric.append(node('span', '', label), node('strong', '', value));
      els.selectedHistorySummary.append(metric);
    });
    const reportPaths = detail.report_paths || (detail.report_path ? { txt: detail.report_path } : {});
    els.selectedHistoryReports.replaceChildren();
    if (!Object.keys(reportPaths).length) {
      els.selectedHistoryReports.append(node('span', 'empty-inline', 'No report paths are stored for this analysis.'));
    } else {
      const checks = await Promise.all(Object.entries(reportPaths).map(async ([format, path]) => ({
        format, path, available: await reportExists(detail.id, format),
      })));
      checks.filter((report) => report.available).forEach(({ format }) => {
        const link = node('a', 'format-link', format);
        link.href = reportEndpoint(detail.id, format);
        link.setAttribute('download', '');
        link.setAttribute('aria-label', `Download ${format} report for analysis ${detail.id}`);
        els.selectedHistoryReports.append(link);
      });
      if (!checks.some((report) => report.available)) els.selectedHistoryReports.append(node('span', 'empty-inline', 'No report files are currently available.'));
    }
    els.openHistoryFindings.disabled = false;
  } catch (error) {
    els.selectedHistorySummary.replaceChildren(node('div', 'inline-error', error.message || 'Unable to load this saved analysis.'));
    els.selectedHistoryReports.replaceChildren();
    toast(error.message || 'Could not load this analysis.', 'error');
  } finally {
    els.selectedHistory.setAttribute('aria-busy', 'false');
  }
}

async function loadData({ forceLatest = false } = {}) {
  els.refreshBtn.disabled = true;
  try {
    await loadHealth();
    const response = await fetch('/api/history');
    if (!response.ok) throw new Error('Could not load analysis history.');
    const items = await response.json();
    renderHistory(items);
    if (items.length && (forceLatest || !state.analysis)) {
      const latest = items[0];
      try {
        const report = await fetch(reportEndpoint(latest.id, 'json'));
        if (!report.ok) throw new Error('Saved JSON report unavailable');
        const analysis = await report.json();
        analysis.id = latest.id;
        analysis.source_name = latest.source_name;
        analysis.report_paths = latest.report_paths || (latest.report_path ? { txt: latest.report_path } : {});
        renderAnalysis(analysis);
      } catch {
        state.analysis = null;
        updateOverview({ summary: latest.summary, ml: { status: latest.ml_status, anomalies: [] }, issues: [], rule_flags: [], entries: [], source_name: latest.source_name, analyzed_at: latest.analyzed_at });
        applyLogFilters();
      }
    }
  } catch (error) {
    toast(error.message || 'Dashboard refresh failed.', 'error');
    els.backendDot.className = 'status-dot disconnected';
    els.backendStatus.textContent = 'API unavailable';
  } finally {
    els.refreshBtn.disabled = false;
  }
}

async function analyzeFile(file) {
  if (!file) return;
  const formData = new FormData();
  formData.append('file', file);
  setUploadStatus('Analyzing log file…');
  els.uploadBtn.disabled = true;
  els.analyzeSampleBtn.disabled = true;
  try {
    const response = await fetch('/api/analyze', { method: 'POST', body: formData });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.detail || 'Analysis failed.');
    let fullAnalysis = payload;
    if (payload.id) {
      const reportResponse = await fetch(reportEndpoint(payload.id, 'json'));
      if (reportResponse.ok) {
        fullAnalysis = {
          ...(await reportResponse.json()),
          ...payload,
          source_name: payload.source_name,
          report_paths: payload.report_paths,
        };
      }
    }
    renderAnalysis(fullAnalysis);
    setUploadStatus('Analysis complete. Reports saved to the local reports directory.');
    toast(`Analysis complete · ${payload.summary.total_entries} entries`, 'success');
    navigate('anomalies');
    await loadData();
  } catch (error) {
    setUploadStatus(error.message || 'Analysis failed.', true);
    toast(error.message || 'Analysis failed.', 'error');
  } finally {
    els.uploadBtn.disabled = false;
    els.analyzeSampleBtn.disabled = false;
  }
}

async function analyzeSampleLog() {
  const response = await fetch('/sample_logs/sample.log');
  if (!response.ok) throw new Error('Bundled sample log is unavailable.');
  const file = new File([await response.blob()], 'sample.log', { type: 'text/plain' });
  await analyzeFile(file);
}

function setSelectedFile(file) {
  if (!file) return;
  els.fileMeta.textContent = `${file.name} · ${formatBytes(file.size)}`;
  els.fileMeta.classList.remove('hidden');
}

function setupNavigation() {
  els.navLinks.forEach((link) => link.addEventListener('click', (event) => {
    event.preventDefault(); navigate(link.dataset.view);
  }));
  $$('[data-navigate]').forEach((button) => button.addEventListener('click', () => navigate(button.dataset.navigate)));
  window.addEventListener('hashchange', () => navigate(location.hash.slice(1), false));
  els.menuBtn.addEventListener('click', () => document.body.classList.toggle('sidebar-open'));
  document.addEventListener('click', (event) => {
    if (document.body.classList.contains('sidebar-open') && !event.target.closest('.sidebar') && !event.target.closest('#menuBtn')) document.body.classList.remove('sidebar-open');
  });
}

function setupExplorer() {
  els.logSearch.addEventListener('input', applyLogFilters);
  els.severityFilter.addEventListener('change', applyLogFilters);
  els.errorOnlyFilter.addEventListener('change', applyLogFilters);
  els.clearFiltersBtn.addEventListener('click', () => {
    els.logSearch.value = ''; els.globalSearch.value = ''; els.severityFilter.value = 'all'; els.errorOnlyFilter.checked = false; applyLogFilters();
  });
  els.previousPage.addEventListener('click', () => { state.page = Math.max(0, state.page - 1); renderLogPage(); });
  els.nextPage.addEventListener('click', () => { state.page += 1; renderLogPage(); });
  els.globalSearch.addEventListener('input', () => {
    els.logSearch.value = els.globalSearch.value;
    applyLogFilters();
    if (els.globalSearch.value) navigate('explorer');
  });
  els.globalSearch.addEventListener('focus', () => els.globalSearch.closest('.global-search').classList.add('search-open'));
  els.globalSearch.addEventListener('blur', () => els.globalSearch.closest('.global-search').classList.remove('search-open'));
  document.addEventListener('keydown', (event) => {
    if (event.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)) {
      event.preventDefault(); els.globalSearch.focus();
    }
    if (event.key === 'Escape') document.body.classList.remove('sidebar-open');
  });
}

function setupUpload() {
  els.uploadBtn.addEventListener('click', () => {
    if (!els.fileInput.files.length) {
      setUploadStatus('Choose a .log or .txt file first.', true);
      toast('Choose a log file before analysis.', 'error');
      return;
    }
    analyzeFile(els.fileInput.files[0]);
  });
  els.analyzeSampleBtn.addEventListener('click', () => analyzeSampleLog().catch((error) => toast(error.message, 'error')));
  els.browseBtn.addEventListener('click', () => els.fileInput.click());
  els.fileInput.addEventListener('change', () => setSelectedFile(els.fileInput.files[0]));
  ['dragenter', 'dragover'].forEach((name) => els.dropZone.addEventListener(name, (event) => {
    event.preventDefault(); els.dropZone.classList.add('dragover');
  }));
  ['dragleave', 'drop'].forEach((name) => els.dropZone.addEventListener(name, (event) => {
    event.preventDefault(); els.dropZone.classList.remove('dragover');
  }));
  els.dropZone.addEventListener('drop', (event) => {
    const file = event.dataTransfer.files[0];
    if (!file) return;
    try { els.fileInput.files = event.dataTransfer.files; } catch { /* Browser may expose a read-only FileList. */ }
    setSelectedFile(file);
  });
  els.dropZone.addEventListener('click', (event) => {
    if (!event.target.closest('button')) els.fileInput.click();
  });
}

setupNavigation();
setupExplorer();
setupUpload();
els.refreshBtn.addEventListener('click', () => loadData({ forceLatest: true }));
els.openHistoryFindings.addEventListener('click', openSelectedHistoryFindings);
navigate(location.hash.slice(1) || 'overview', false);
loadData();
