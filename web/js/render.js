/* Draws a validated report. Report strings are attacker-controlled log text:
 * they only ever reach the page through textContent, never as HTML. */
(function (A) {
  'use strict';

  var SVG = 'http://www.w3.org/2000/svg';
  var LEVEL = { medium: 1, high: 2, critical: 3 };
  var ART = { kapre: 1, tikbalang: 1, tiyanak: 1, aswang: 1 };
  var USERS_SHOWN = 10, DOTS_MAX = 8;
  var $ = function (id) { return document.getElementById(id); };
  A.$ = $;

  /* Control, zero-width and bidi characters can hide or reorder text, so show them as codes. */
  function safe(s) {
    return String(s).replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, function (c) {
      return '\\u' + ('000' + c.charCodeAt(0).toString(16)).slice(-4);
    });
  }
  function text(node, s) { node.textContent = safe(s); return node; }
  function el(tag, cls, s) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (s !== undefined) text(n, s);
    return n;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) parent.appendChild(arguments[i]);
    return parent;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function num(n) { return n.toLocaleString('en-US'); }
  function when(t) { return t.replace('T', ' '); }
  function plural(n, one, many) { return num(n) + ' ' + (n === 1 ? one : many || one + 's'); }
  function seconds(start, end) { return Math.max(0, (Date.parse(end + 'Z') - Date.parse(start + 'Z')) / 1000); }
  function duration(s) {
    if (s < 60) return s + 's';
    var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60), r = s % 60;
    return [d && d + 'd', h && h + 'h', m && m + 'm', !d && !h && r && r + 's'].filter(Boolean).join(' ');
  }
  function ratio(v) { return v === null ? 'n/a' : (Math.round(v * 1000) / 10) + '%'; }

  /* Severity = word + number of filled bars + color. */
  function severity(node, level) {
    clear(node).className = 'sev sev-' + level;
    var svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', '0 0 20 14');
    svg.setAttribute('aria-hidden', 'true');
    for (var i = 0; i < 3; i++) {
      var r = document.createElementNS(SVG, 'rect');
      r.setAttribute('x', 1 + i * 7); r.setAttribute('y', 8 - i * 3.5);
      r.setAttribute('width', 4); r.setAttribute('height', 5 + i * 3.5);
      if (i >= LEVEL[level]) r.setAttribute('class', 'off');
      svg.appendChild(r);
    }
    return add(node, svg, el('span', '', level));
  }
  function pairs(dl, rows) {
    clear(dl);
    rows.forEach(function (r) {
      var dd = el('dd');
      if (r[1] instanceof Node) dd.appendChild(r[1]); else text(dd, r[1]);
      add(dl, add(el('div', r[2]), el('dt', '', r[0]), dd));
    });
    return dl;
  }
  function logLine(e, ip) {
    var li = el('li'), code = el('code'), t = e.text, at = t.lastIndexOf(ip);
    if (ip && at >= 0) {
      add(code, el('span', '', t.slice(0, at)), el('mark', '', ip), el('span', '', t.slice(at + ip.length)));
    } else text(code, t);
    return add(li, el('span', 'ln', e.line), code);
  }

  /* ---- Page sections ---- */

  A.drawReport = function (r, kind) {
    var s = r.summary, found = r.findings.length;
    text($('src-kind'), kind); text($('src-name'), r.source === '-' ? 'standard input' : r.source);
    pairs($('sumline'), [
      ['Lines', num(s.lines_total)], ['Failed', num(s.failed_logins)], ['Accepted', num(s.accepted_logins)],
      ['IPs seen', num(s.unique_ips)], ['IPs flagged', num(s.findings), found ? 'hot' : 'ok']
    ]);
    $('blank').hidden = true;
    $('clean').hidden = found > 0;
    $('finding').hidden = found === 0;
    $('arrows').hidden = found === 0;
    text($('clean-text'), 'No IP reached ' + plural(r.config.threshold, 'failed login') + ' within ' +
      plural(r.config.window_seconds, 'second') + '. This log has ' + plural(s.failed_logins, 'failed login') + ' in ' + plural(s.lines_total, 'line') + '.');
    $('prev').disabled = $('next').disabled = found < 2;
    snippet(r); dots(r); timeline(r);
  };

  function snippet(r) {
    var f = r.findings[0], ol = clear($('snip-lines'));
    text($('snip-source'), r.source === '-' ? 'stdin' : r.source.split(/[\\/]/).pop());
    if (f && f.evidence.length) {
      f.evidence.slice(0, 2).forEach(function (e) { ol.appendChild(logLine(e, f.technical.source_ip)); });
    } else add(ol, el('li', 'none', f ? 'This finding has no log lines attached.' : 'No brute-force lines in this log.'));
  }

  function dots(r) {
    var box = clear($('dots')), n = r.findings.length;
    box.hidden = n < 2 || n > DOTS_MAX;
    if (box.hidden) return;
    r.findings.forEach(function (f, i) {
      var b = el('button');
      b.type = 'button';
      b.setAttribute('aria-label', safe('Finding ' + (i + 1) + ': ' + f.technical.source_ip));
      b.addEventListener('click', function () { A.select(i); });
      box.appendChild(b);
    });
  }

  function timeline(r) {
    var ol = clear($('tl-list')), rows = [];
    r.findings.forEach(function (f, i) { f.bursts.forEach(function (b) { rows.push({ f: f, b: b, i: i }); }); });
    rows.sort(function (a, b) { return a.b.start < b.b.start ? -1 : a.b.start > b.b.start ? 1 : a.i - b.i; });
    text($('tl-note'), rows.length ? plural(rows.length, 'burst') + ' from ' + plural(r.findings.length, 'IP') + ', oldest first. Pick one to see its diagnosis.' : 'No bursts in this report.');
    rows.forEach(function (row) {
      var t = row.f.technical, btn = el('button'), time = el('time', '', when(row.b.start));
      time.dateTime = row.b.start;
      btn.type = 'button';
      btn.dataset.index = row.i;
      add(btn, time, el('b', 'tl-ip', t.source_ip),
        el('span', 'tl-info', plural(row.b.failures, 'failure') + ' in ' + duration(seconds(row.b.start, row.b.end))),
        severity(el('span'), t.severity));
      btn.addEventListener('click', function () {
        A.select(row.i);
        $('scanner').scrollIntoView();
        $('f-name').focus({ preventScroll: true });
      });
      ol.appendChild(add(el('li', 'lv-' + t.severity), btn));
    });
    /* A scrolling list must be reachable by keyboard; its buttons already are. */
    $('tl-scroll').scrollTop = 0;
  }

  A.drawFinding = function (r, index) {
    var f = r.findings[index], t = f.technical, d = f.diagnosis, n = r.findings.length;
    var art = d.creature.toLowerCase();
    $('f-img').src = 'assets/' + (Object.prototype.hasOwnProperty.call(ART, art) ? art : 'kapre') + '.svg';
    severity($('f-badge'), t.severity);
    text($('f-ip'), t.source_ip); text($('f-name'), d.creature);
    text($('f-epithet'), d.epithet); text($('f-warning'), d.warning);
    text($('f-attack'), t.attack_name + ' (' + t.mitre_id + ')'); text($('f-explain'), t.explanation);
    pairs($('f-tags'), [['IP', t.source_ip, 'wide'], ['Count', num(t.failure_count)],
      ['Window', t.window_seconds + 's'], ['Severity', severity(el('span'), t.severity)]]);
    $('f-breach').hidden = !t.compromise_suspected;
    text($('f-breach-text'), (t.compromised_user === null ? 'An account' : 'Account "' + t.compromised_user + '"') +
      ' logged in from this IP during or within an hour after a burst. Treat it as breached until checked.');
    pairs($('f-facts'), [['First seen', when(t.first_seen)], ['Last seen', when(t.last_seen)],
      ['Duration', duration(t.duration_seconds)], ['Bursts', num(f.bursts.length)],
      ['Peak per window', num(t.peak_in_window)], ['All failures', num(t.total_failures)]]);
    users(t.usernames, false);
    clear($('f-todo'));
    t.mitigations.forEach(function (m) { $('f-todo').appendChild(el('li', '', m)); });
    text($('pos'), (index + 1) + ' / ' + n);
    Array.prototype.forEach.call($('dots').children, function (b, i) { b.setAttribute('aria-current', String(i === index)); });
    Array.prototype.forEach.call($('tl-list').querySelectorAll('button'), function (b) {
      b.setAttribute('aria-current', String(Number(b.dataset.index) === index));
    });
  };

  function users(names, all) {
    var ul = clear($('f-users')), more = $('f-users-more'), hidden = names.length - USERS_SHOWN;
    text($('f-users-title'), 'Usernames tried (' + num(names.length) + ')');
    (all ? names : names.slice(0, USERS_SHOWN)).forEach(function (u) { ul.appendChild(el('li', '', u === '' ? '(empty)' : u)); });
    more.hidden = hidden <= 0;
    more.setAttribute('aria-expanded', String(all));
    text(more, all ? 'Show fewer' : 'Show ' + num(Math.max(0, hidden)) + ' more');
    more.onclick = function () { users(names, !all); };
  }

  A.drawMetrics = function (m) {
    var box = clear($('m-cards'));
    [['Caught', m && m.tp, m && 'of ' + plural(m.tp + m.fn, 'attack case'), 'ok'],
      ['Missed', m && m.fn, m && 'of ' + plural(m.tp + m.fn, 'attack case')],
      ['False alarms', m && m.fp, m && 'of ' + plural(m.fp + m.tn, 'benign case')]
    ].forEach(function (c) {
      add(box, add(el('div', 'm-card'), el('h3', '', c[0]), el('p', 'big', m ? num(c[1]) : '?'),
        el('p', 'of', m ? c[2] : 'No benchmark data. Run make demo.')));
    });
    pairs($('m-ratios'), [['Precision', m ? ratio(m.precision) : 'n/a'], ['Recall', m ? ratio(m.recall) : 'n/a']]);
  };

  /* ---- Dialogs ---- */

  A.drawLogs = function (r, index) {
    var f = r.findings[index], t = f.technical, ol = clear($('logs-lines'));
    text($('logs-title'), 'Logs: ' + t.source_ip);
    text($('logs-note'), f.evidence.length
      ? 'First ' + plural(f.evidence.length, 'line') + ' of evidence from ' + r.source + ', with line numbers. This IP has ' + plural(t.failure_count, 'failure') + ' inside bursts.'
      : 'This finding has no log lines attached.');
    f.evidence.forEach(function (e) { ol.appendChild(logLine(e, t.source_ip)); });
  };

  function table(caption, heads, rows) {
    var wrap = el('div', 'tbl'), tb = el('table'), hr = el('tr'), body = el('tbody');
    wrap.tabIndex = 0; wrap.setAttribute('role', 'region'); wrap.setAttribute('aria-label', caption);
    heads.forEach(function (h) { var th = el('th', '', h); th.scope = 'col'; hr.appendChild(th); });
    rows.forEach(function (r) {
      var tr = el('tr');
      r.forEach(function (c) { var td = el('td'); if (c instanceof Node) td.appendChild(c); else text(td, c); tr.appendChild(td); });
      body.appendChild(tr);
    });
    return add(wrap, add(tb, el('caption', 'sr', caption), add(el('thead'), hr), body));
  }

  A.drawFull = function (r, m) {
    var box = clear($('report-body'));
    if (r) {
      add(box, el('h3', '', 'Loaded log'), pairs(el('dl', 'grid'), [
        ['Source', r.source === '-' ? 'standard input' : r.source, 'wide'], ['Threshold', plural(r.config.threshold, 'failure')],
        ['Window', r.config.window_seconds + 's'], ['Lines', num(r.summary.lines_total)], ['Failed logins', num(r.summary.failed_logins)],
        ['Accepted logins', num(r.summary.accepted_logins)], ['Unique IPs', num(r.summary.unique_ips)], ['Findings', num(r.summary.findings)],
        ['Critical', num(r.summary.severity.critical)], ['High', num(r.summary.severity.high)], ['Medium', num(r.summary.severity.medium)],
        ['Albularyo', 'v' + r.version]]));
      add(box, el('h3', '', 'Findings'));
      if (r.findings.length) {
        add(box, table('Findings', ['IP', 'Severity', 'Count', 'All failures', 'Peak', 'Bursts', 'Users', 'First seen', 'Last seen', 'Compromise'],
          r.findings.map(function (f) {
            var t = f.technical;
            return [el('b', '', t.source_ip), severity(el('span'), t.severity), num(t.failure_count), num(t.total_failures), num(t.peak_in_window),
              num(f.bursts.length), num(t.usernames.length), when(t.first_seen), when(t.last_seen),
              t.compromise_suspected ? 'Suspected: ' + (t.compromised_user === null ? 'unknown user' : t.compromised_user) : 'No'];
          })));
      } else add(box, el('p', '', 'No IP crossed the threshold in this log.'));
    } else add(box, el('p', '', 'No report is loaded.'));

    add(box, el('h3', '', 'Benchmark'));
    if (!m) { add(box, el('p', '', 'No benchmark data. Run make demo.')); return; }
    add(box, el('p', '', 'Labeled synthetic logs, separate from the log above. One case is one IP in one file.'),
      pairs(el('dl', 'grid'), [['Files', num(m.files)], ['Cases', num(m.cases)], ['Caught', num(m.tp)], ['Missed', num(m.fn)],
        ['False alarms', num(m.fp)], ['Correctly ignored', num(m.tn)], ['Precision', ratio(m.precision)], ['Recall', ratio(m.recall)], ['F1', ratio(m.f1)],
        ['Threshold', plural(m.threshold, 'failure')], ['Window', m.window_seconds + 's']]),
      el('h4', '', 'By category'),
      table('Benchmark by category', ['Category', 'Label', 'Cases', 'Flagged', 'Correct'], m.categories.map(function (c) {
        return [el('b', '', c.category.replace(/_/g, ' ')), c.label, num(c.cases), num(c.flagged), num(c.correct)];
      })),
      el('h4', '', 'Every benchmark error'));
    if (m.errors.length) {
      add(box, table('Benchmark errors', ['Kind', 'File', 'IP', 'Category', 'Note'], m.errors.map(function (e) {
        return [el('b', '', e.kind === 'missed' ? 'Missed' : 'False alarm'), e.file, e.ip, e.category.replace(/_/g, ' '), e.note];
      })));
    } else add(box, el('p', '', 'None in this run.'));
  };

  A.safe = safe;
})(window.Albularyo);
