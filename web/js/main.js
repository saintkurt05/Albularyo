/* Loading, scanning, selection, filters, dialogs and drag-and-drop. */
(function (A) {
  'use strict';
  var $ = A.$, report = null, metrics = null;
  var canScan = typeof A.scan === 'function';
  var filters = { creature: '', detection: '', severity: '' };
  var view = [], current = 0; /* view = indexes of the findings the filters let through */
  var busy = false, lastLogs = [];

  function showError(title, message) {
    $('error-title').textContent = A.safe(title);
    $('error-text').textContent = A.safe(message) + (report ? ' The current report is unchanged.' : '');
    $('error').hidden = false;
    $('error').scrollIntoView({ block: 'center' });
    $('error').focus({ preventScroll: true });
  }
  function clearError() { $('error').hidden = true; }
  function say(message) { $('live').textContent = A.safe(message); }
  function flagged() { return report.findings.length + (report.findings.length === 1 ? ' finding' : ' findings'); }

  /* ---- Selection and filters ---- */
  A.select = function (index) {
    current = index;
    A.drawFinding(report, current, view);
    var t = report.findings[current].technical;
    say('Finding ' + (view.indexOf(current) + 1) + ' of ' + view.length + ': ' +
      report.findings[current].diagnosis.creature + ', ' + A.subject(t) + ', ' + t.severity + ' severity');
  };
  function step(by) { A.select(view[(view.indexOf(current) + by + view.length) % view.length]); }

  function applyFilters() {
    view = [];
    report.findings.forEach(function (f, i) {
      if ((!filters.creature || f.diagnosis.creature === filters.creature) &&
        (!filters.detection || f.technical.detection === filters.detection) &&
        (!filters.severity || f.technical.severity === filters.severity)) view.push(i);
    });
    if (view.indexOf(current) < 0) current = view.length ? view[0] : 0;
    A.drawView(report, view, current);
  }
  function clearFilters() {
    Object.keys(filters).forEach(function (k) { filters[k] = ''; $('by-' + k).value = ''; });
  }
  Object.keys(filters).forEach(function (k) {
    $('by-' + k).addEventListener('change', function () {
      filters[k] = this.value;
      applyFilters();
      say(view.length + ' of ' + flagged() + ' shown');
    });
  });
  $('unfilter').addEventListener('click', function () {
    clearFilters(); applyFilters(); say('All ' + flagged() + ' shown'); $('by-creature').focus();
  });

  /* ---- Reports ---- */

  /* Throws on bad data before anything on the page changes. */
  function setReport(data, kind) {
    report = A.checkReport(data);
    current = 0;
    clearError();
    A.drawReport(report, kind);
    clearFilters();
    applyFilters();
  }
  function fromText(body, kind) {
    var data;
    try { data = JSON.parse(body.replace(/^\uFEFF/, '')); } catch (e) {
      throw new Error('It is not valid JSON. Create a report with ./albularyo --json report.json your.log.');
    }
    setReport(data, kind);
  }
  function loadDemo() {
    var demo = window.ALBULARYO_DEMO;
    if (!demo) { showError('Demo data is missing', 'Run "make demo" to create web/data/demo.js, then reload.'); return false; }
    try { setReport(demo.report, 'Demo'); return true; } catch (e) { showError('The demo data could not be read', e.message); return false; }
  }
  function goToDiagnosis() { $('scanner').scrollIntoView(); $('scanner').focus({ preventScroll: true }); }

  /* ?report=relative/path.json, same origin only. */
  function loadFromQuery() {
    var path = new URLSearchParams(location.search).get('report');
    if (!path) return;
    var url, title = 'Could not load ' + path;
    try { url = new URL(path, location.href); } catch (e) { showError(title, 'The path is not valid.'); return; }
    if (!/^https?:$/.test(location.protocol)) { showError(title, '?report= needs a web server. Pick the file on this page instead.'); return; }
    if (url.origin !== location.origin) { showError(title, 'Only reports on this site can be opened by link.'); return; }
    fetch(url.href, { credentials: 'same-origin' }).then(function (res) {
      if (!res.ok) throw new Error('The server answered ' + res.status + '.');
      if (new URL(res.url).origin !== location.origin) throw new Error('The link redirected to another site.');
      return res.text();
    }).then(function (body) { fromText(body, 'Linked file'); })
      .catch(function (e) { showError(title, e instanceof TypeError ? 'The file could not be reached.' : e.message); });
  }

  /* ---- Scanning ---- */

  function setBusy(on, message) {
    busy = on;
    $('scan').setAttribute('aria-busy', String(on));
    /* aria-disabled, not disabled: a disabled button would lose keyboard focus. */
    document.querySelectorAll('.pick, #rescan').forEach(function (b) { b.setAttribute('aria-disabled', String(on)); });
    $('busy').hidden = !on;
    $('busy-text').textContent = A.safe(message || '');
    if (on) say(message);
  }

  /* Blank means "use the default", so blank fields are left out. */
  function readOptions(quiet) {
    var options = {}, bad = null;
    [['threshold', 1, A.THRESHOLD_MAX], ['window_seconds', 1, A.WINDOW_MAX], ['year', 1970, 9999]].forEach(function (o) {
      var input = $('opt-' + o[0]), value = input.value.trim(), n = Number(value);
      var ok = !input.validity.badInput && (value === '' || (Number.isInteger(n) && n >= o[1] && n <= o[2]));
      input.setAttribute('aria-invalid', String(!ok));
      $('opt-' + o[0] + '-err').textContent = ok ? '' : 'Use a whole number from ' + o[1] + ' to ' + o[2] + '.';
      if (!ok) bad = bad || input;
      else if (value !== '') options[o[0]] = n;
    });
    if (bad) { if (!quiet) bad.focus(); return null; }
    return options;
  }

  function nameList(files) { return files.length === 1 ? files[0].name : files.length + ' files'; }

  function readFile(file) {
    return file.arrayBuffer().then(function (buffer) {
      return { name: file.name, bytes: new Uint8Array(buffer), modified: file.lastModified };
    }, function () {
      throw new Error(file.name + ' could not be read. If it is a folder, open it and pick the files inside. If it changed, pick it again.');
    });
  }

  /* A report starts with "{"; no syslog line does. */
  function looksLikeJson(file) {
    return file.slice(0, 64).text().then(function (head) { return /^[\s\uFEFF]*\{/.test(head); }, function () { return false; });
  }

  function loadJson(file) {
    if (file.size > A.MAX_FILE_BYTES) throw new Error('The report is over ' + A.bytes(A.MAX_FILE_BYTES) + '.');
    return file.text().then(function (body) {
      fromText(body, 'Your report: ' + file.name);
      say('Loaded ' + file.name + ', ' + flagged());
    });
  }

  function scanLogs(files, options) {
    var total = files.reduce(function (sum, f) { return sum + f.size; }, 0), seen = {};
    if (!total) throw new Error(files.length === 1 ? 'The file is empty.' : 'These files are empty.');
    if (total > A.MAX_SCAN_BYTES) throw new Error('That is ' + A.bytes(total) + '. The page scans up to ' + A.bytes(A.MAX_SCAN_BYTES) + ' at once; use the command line for more.');
    files.forEach(function (f) {
      var key = [f.name, f.size, f.lastModified].join('/');
      if (seen[key]) throw new Error(f.name + ' was picked twice, which would count its lines twice.');
      seen[key] = true;
      if (/\.(gz|xz|bz2|zst|zip|journal)$/i.test(f.name)) throw new Error(f.name + ' is not a plain text log. Unpack or export it first, then pick the text file.');
    });
    return Promise.all(files.map(readFile)).then(function (logs) {
      return A.scan(logs, options);
    }).then(function (data) {
      setReport(data, 'Scanned here');
      lastLogs = files;
      $('rescan').hidden = false;
      $('rescan-name').textContent = A.safe(nameList(files));
      say('Scanned ' + nameList(files) + ', ' + flagged());
    });
  }

  /* One entry point for the picker and for drops: tells a report from logs. */
  function take(list) {
    var files = Array.prototype.slice.call(list);
    if (!files.length || busy) return;
    var title = 'Could not ' + (canScan ? 'scan ' : 'load ') + nameList(files);
    clearError();
    setBusy(true, 'Reading ' + nameList(files) + '...');
    Promise.all(files.map(looksLikeJson)).then(function (json) {
      if (json.indexOf(true) >= 0) {
        title = 'Could not load ' + nameList(files);
        if (files.length > 1) throw new Error('Pick either one report.json, or only log files.');
        return loadJson(files[0]);
      }
      if (!canScan) throw new Error(files.length > 1 ? 'Pick one report.json.' : 'It is not an Albularyo report. Create one with ./albularyo --json report.json your.log.');
      var options = readOptions();
      if (!options) return false;
      setBusy(true, 'Scanning ' + nameList(files) + ' (' + A.bytes(files.reduce(function (n, f) { return n + f.size; }, 0)) + ')...');
      /* Give the browser time to paint the busy state: the engine may hold the page. */
      return new Promise(function (resolve) { setTimeout(resolve, 60); }).then(function () { return scanLogs(files, options); });
    }).then(function (done) {
      setBusy(false);
      if (done === false) { say('Check the scan settings.'); return; }
      goToDiagnosis();
    }).catch(function (e) {
      setBusy(false);
      say('');
      showError(title, e && e.message ? e.message : 'Something went wrong while reading it.');
    });
  }

  /* ---- Controls ---- */
  function pick() { if (!busy) $('file-input').click(); }
  document.querySelectorAll('.pick').forEach(function (b) {
    b.addEventListener('click', function (e) { e.stopPropagation(); pick(); });
  });
  $('zone').addEventListener('click', pick); /* mouse shortcut; the button inside serves the keyboard */
  $('file-input').addEventListener('change', function () { take(this.files); this.value = ''; });
  $('options').addEventListener('change', function () { readOptions(true); });
  $('rescan').addEventListener('click', function () { take(lastLogs); });
  $('demo-btn').addEventListener('click', function () { if (!busy && loadDemo()) goToDiagnosis(); });
  $('error-close').addEventListener('click', function () { clearError(); $('choose-btn').focus(); });
  $('prev').addEventListener('click', function () { step(-1); });
  $('next').addEventListener('click', function () { step(1); });
  $('scanner').addEventListener('keydown', function (e) {
    var by = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0;
    if (!by || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || view.length < 2 || e.target.closest('select, .scroll')) return;
    e.preventDefault();
    step(by);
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
    take(e.dataTransfer.files);
  });

  document.querySelectorAll('[data-repo]').forEach(function (a) { a.href = A.REPO_URL + a.dataset.repo; });

  /* ---- Start: without the engine the page is a report viewer only. ---- */
  document.querySelectorAll('[data-engine]').forEach(function (n) { n.hidden = !canScan; });
  document.querySelectorAll('[data-viewer]').forEach(function (n) { n.hidden = canScan; });
  $('file-input').multiple = canScan;
  if (!canScan) $('file-input').accept = '.json,application/json';
  if (window.ALBULARYO_DEMO) {
    try { metrics = A.checkMetrics(window.ALBULARYO_DEMO.metrics); } catch (e) { metrics = null; }
  }
  A.drawMetrics(metrics);
  if (window.ALBULARYO_DEMO) loadDemo();
  loadFromQuery();
})(window.Albularyo);
