/* Loading, selection, dialogs and drag-and-drop. */
(function (A) {
  'use strict';
  var $ = A.$, report = null, metrics = null, current = 0;

  function showError(title, message) {
    $('error-title').textContent = A.safe(title);
    $('error-text').textContent = A.safe(message) + (report ? ' The current report is unchanged.' : '');
    $('error').hidden = false;
    $('error').scrollIntoView({ block: 'center' });
    $('error').focus({ preventScroll: true });
  }
  function clearError() { $('error').hidden = true; }

  function announce() {
    var t = report.findings[current].technical;
    $('live').textContent = A.safe('Finding ' + (current + 1) + ' of ' + report.findings.length + ': ' + t.source_ip + ', ' + t.severity + ' severity');
  }
  A.select = function (i) {
    var n = report.findings.length;
    current = (i + n) % n;
    A.drawFinding(report, current);
    announce();
  };

  /* Throws on bad data before anything on the page changes. */
  function setReport(data, kind) {
    report = A.checkReport(data);
    current = 0;
    clearError();
    A.drawReport(report, kind);
    if (report.findings.length) A.drawFinding(report, 0);
  }
  function fromText(body, kind) {
    var data;
    try { data = JSON.parse(body.replace(/^\uFEFF/, '')); } catch (e) {
      throw new Error('It is not valid JSON. Create one with ./albularyo --json report.json your.log.');
    }
    setReport(data, kind);
  }
  function loadDemo() {
    var demo = window.ALBULARYO_DEMO;
    if (!demo) { showError('Demo data is missing', 'Run "make demo" to create web/data/demo.js, then reload.'); return false; }
    try { setReport(demo.report, 'Demo'); return true; } catch (e) { showError('The demo data could not be read', e.message); return false; }
  }
  function goToDiagnosis() { $('scanner').scrollIntoView(); $('scanner').focus({ preventScroll: true }); }

  function loadFile(file) {
    if (file.size > A.MAX_FILE_BYTES) { showError('Could not load ' + file.name, 'The file is over 20 MB.'); return; }
    file.text().then(function (body) {
      fromText(body, 'Your file: ' + file.name);
      var n = report.findings.length;
      $('live').textContent = A.safe('Loaded ' + file.name + ', ' + n + (n === 1 ? ' flagged IP' : ' flagged IPs'));
      goToDiagnosis();
    }).catch(function (e) { showError('Could not load ' + file.name, e.message); });
  }

  /* ?report=relative/path.json, same origin only. */
  function loadFromQuery() {
    var path = new URLSearchParams(location.search).get('report');
    if (!path) return;
    var url, title = 'Could not load ' + path;
    try { url = new URL(path, location.href); } catch (e) { showError(title, 'The path is not valid.'); return; }
    if (!/^https?:$/.test(location.protocol)) { showError(title, '?report= needs a web server. Use Load report instead.'); return; }
    if (url.origin !== location.origin) { showError(title, 'Only reports on this site can be opened by link.'); return; }
    fetch(url.href, { credentials: 'same-origin' }).then(function (res) {
      if (!res.ok) throw new Error('The server answered ' + res.status + '.');
      if (new URL(res.url).origin !== location.origin) throw new Error('The link redirected to another site.');
      return res.text();
    }).then(function (body) { fromText(body, 'Linked file'); })
      .catch(function (e) { showError(title, e instanceof TypeError ? 'The file could not be reached.' : e.message); });
  }

  /* ---- Controls ---- */
  $('load-btn').addEventListener('click', function () { $('file-input').click(); });
  $('file-input').addEventListener('change', function () {
    if (this.files[0]) loadFile(this.files[0]);
    this.value = '';
  });
  $('demo-btn').addEventListener('click', function () { if (loadDemo()) goToDiagnosis(); });
  $('error-close').addEventListener('click', function () { clearError(); $('load-btn').focus(); });
  $('prev').addEventListener('click', function () { A.select(current - 1); });
  $('next').addEventListener('click', function () { A.select(current + 1); });
  $('scanner').addEventListener('keydown', function (e) {
    var step = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0;
    if (!step || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || !report || report.findings.length < 2) return;
    e.preventDefault();
    A.select(current + step);
  });

  function open(dialog, opener) {
    dialog.showModal();
    dialog.querySelector('.dlg-body').scrollTop = 0;
    dialog.addEventListener('close', function () { opener.focus(); }, { once: true });
  }
  $('logs-btn').addEventListener('click', function () { A.drawLogs(report, current); open($('logs-dlg'), this); });
  $('report-btn').addEventListener('click', function () { A.drawFull(report, metrics); open($('report-dlg'), this); });
  document.querySelectorAll('dialog').forEach(function (d) {
    d.querySelector('[data-close]').addEventListener('click', function () { d.close(); });
    d.addEventListener('click', function (e) { if (e.target === d) d.close(); });
  });

  /* ---- Drag and drop: dragenter/leave fire per element, so count them. ---- */
  var depth = 0;
  function hasFile(e) { return e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types, 'Files') >= 0; }
  function overlay(on) { if (!on) depth = 0; $('drop').hidden = !on; }
  window.addEventListener('dragenter', function (e) { if (hasFile(e)) { e.preventDefault(); depth++; overlay(true); } });
  window.addEventListener('dragover', function (e) { if (hasFile(e)) e.preventDefault(); });
  window.addEventListener('dragleave', function (e) { if (hasFile(e) && --depth <= 0) overlay(false); });
  window.addEventListener('drop', function (e) {
    if (!hasFile(e)) return;
    e.preventDefault(); overlay(false);
    document.querySelectorAll('dialog[open]').forEach(function (d) { d.close(); });
    if (e.dataTransfer.files[0]) loadFile(e.dataTransfer.files[0]);
  });

  document.querySelectorAll('[data-repo]').forEach(function (a) { a.href = A.REPO_URL + a.dataset.repo; });

  /* ---- Start ---- */
  if (window.ALBULARYO_DEMO) {
    try { metrics = A.checkMetrics(window.ALBULARYO_DEMO.metrics); } catch (e) { metrics = null; }
  }
  A.drawMetrics(metrics);
  if (window.ALBULARYO_DEMO) loadDemo();
  loadFromQuery();
})(window.Albularyo);
