/* Draws a validated report. Report strings are attacker-controlled log text:
 * they only ever reach the page through textContent, never as HTML. */
(function (A) {
  'use strict';

  var SVG = 'http://www.w3.org/2000/svg';
  var LEVEL = { medium: 1, high: 2, critical: 3 };
  var ART = { kapre: 1, aswang: 1, mambabarang: 1 };
  var DETECTION = { burst: 'Fast burst', slow_burn: 'Slow burn', spray: 'Password spray' };
  var SCOPE = { address: 'One address', prefix: 'IPv6 network', distributed: 'Many addresses' };
  var SPAN = { burst: 'burst', slow_burn: 'slow span', spray: 'wave' };
  var FEW = 10, ROWS = 200, STEP = 500, DOTS_MAX = 8; /* lists start short and grow on request */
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
  /* A limit's window, spelled out: "1m" could be read as a month. */
  function span(s) {
    var unit = s && s % 86400 === 0 ? [86400, 'day'] : s && s % 3600 === 0 ? [3600, 'hour'] : s && s % 60 === 0 ? [60, 'minute'] : [1, 'second'];
    return plural(s / unit[0], unit[1]);
  }
  function limit(n, what, s) { return plural(n, what) + ' in ' + span(s); }
  A.bytes = function (n) {
    return n < 1024 ? n + ' bytes' : n < 1048576 ? Math.round(n / 1024) + ' KB' : (Math.round(n / 104857.6) / 10) + ' MB';
  };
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
  /* What the finding is about, in a few words. */
  A.subject = function (t) { return t.source_ip || t.source_prefix || plural(t.sources.length, 'address', 'addresses'); };

  function artName(creature) {
    var name = creature.toLowerCase();
    return Object.prototype.hasOwnProperty.call(ART, name) ? name : 'unknown';
  }
  function creatureBadge(creature) { return el('span', 'who who-' + artName(creature), creature); }

  function fileName(path) { return path === '-' ? 'standard input' : path; }
  function baseName(path) { return path === '-' ? 'stdin' : path.split(/[\\/]/).pop() || path; }
  function files(r) {
    return r.files.length < 3 ? r.files.map(fileName).join(', ') : fileName(r.files[0]) + ' and ' + (r.files.length - 1) + ' more';
  }

  /* The address is taken from the last " from X port N", because usernames can fake one. */
  function logLine(e, sources, name) {
    var li = el('li'), code = el('code'), t = e.text, m = /^([\s\S]* from )(\S+) port \d+/.exec(t);
    if (m && sources.has(m[2].replace(/^::ffff:(?=\d+\.)/i, ''))) {
      var at = m[1].length;
      add(code, el('span', '', t.slice(0, at)), el('mark', '', m[2]), el('span', '', t.slice(at + m[2].length)));
    } else text(code, t);
    return add(li, el('span', 'ln', name ? name(e.file) + ':' + e.line : e.line), code);
  }
  function sourceSet(t) { return new Set(t.sources.map(function (s) { return s.ip; })); }

  /* Fills a list with its first items; the button adds STEP more, then folds it again. */
  function expandable(ul, more, items, first, make) {
    var shown = 0;
    function grow(to) {
      var part = document.createDocumentFragment();
      for (; shown < Math.min(to, items.length); shown++) part.appendChild(make(items[shown]));
      ul.appendChild(part);
      /* Once it scrolls, the keyboard has to be able to reach it. */
      var box = ul.closest('.scroll');
      if (box && shown > first) box.tabIndex = 0; else if (box) box.removeAttribute('tabindex');
      var left = items.length - shown;
      more.hidden = items.length <= first;
      text(more, left ? 'Show ' + num(Math.min(left, STEP)) + ' more' + (left > STEP ? ' of ' + num(left) : '') : 'Show fewer');
    }
    function reset() { clear(ul); shown = 0; grow(first); }
    more.onclick = function () {
      if (shown < items.length) grow(shown + STEP);
      else { reset(); more.scrollIntoView({ block: 'nearest' }); }
    };
    reset();
  }

  /* ---- Page sections ---- */

  /* The parts that do not depend on the filters. */
  A.drawReport = function (r, kind) {
    var s = r.summary, found = r.findings.length, cleared = s.cleared_as_typos;
    var logins = s.failed_logins + s.accepted_logins + s.ignored_logins;
    text($('src-kind'), kind); text($('src-name'), files(r));
    pairs($('sumline'), [
      ['Lines', num(s.lines_total)], ['Failed', num(s.failed_logins)], ['Accepted', num(s.accepted_logins)]
    ].concat(s.ignored_logins ? [['Ignored', num(s.ignored_logins)]] : [], [
      ['IPs seen', num(s.unique_ips)], ['Findings', num(found), found ? 'hot' : 'ok']
    ]));
    $('cleared').hidden = !cleared.length;
    $('cleared').open = false;
    text($('cleared-title'), plural(cleared.length, 'address', 'addresses') + ' cleared as typos');
    expandable($('cleared-list'), $('cleared-more'), cleared, FEW, function (ip) { return el('li', '', ip); });
    $('blank').hidden = true;
    $('clean').hidden = found > 0;
    text($('clean-title'), logins ? 'Nothing at the door' : 'No SSH logins found');
    text($('clean-text'), logins
      ? 'No finding in ' + plural(s.lines_total, 'line') + ' with ' + plural(s.failed_logins, 'failed login') + '. ' + limits(r.config)
      : 'None of the ' + plural(s.lines_total, 'line') + ' is an SSH login. Pick the log that sshd writes to: usually auth.log on Debian and Ubuntu, or secure on Fedora and RHEL.');
    text($('clean-note'), r.config.slow_threshold === undefined
      ? 'This is not proof of a clean log. Attacks spread over many IPs, or slower than the time window, are outside what version 1 detected.'
      : 'This is not proof of a clean log. Slow guessing against a single account, and a login with a password that was already stolen, are outside what Albularyo detects.');
    $('clean-note').hidden = !logins;
    [['creature', function (f) { return f.diagnosis.creature; }, function (v) { return v; }],
      ['detection', function (f) { return f.technical.detection; }, function (v) { return DETECTION[v]; }],
      ['severity', function (f) { return f.technical.severity; }, function (v) { return v.charAt(0).toUpperCase() + v.slice(1); }]
    ].forEach(function (d) { options($('by-' + d[0]), r.findings.map(d[1]), d[2]); });
    $('filters').hidden = found < 2;
    snippet(r);
  };

  function limits(c) {
    var out = ['One address needs ' + limit(c.threshold, 'failure', c.window_seconds) + ' to be flagged'];
    if (c.slow_threshold) out.push('or ' + limit(c.slow_threshold, 'failure', c.slow_window_seconds) + ' across ' + plural(c.slow_users, 'username'));
    if (c.spray_sources) out.push('and a spray needs ' + plural(c.spray_sources, 'address', 'addresses') + ' in ' + span(c.spray_window_seconds));
    return out.join(', ') + '.';
  }

  function options(select, values, label) {
    var counts = new Map();
    values.forEach(function (v) { counts.set(v, (counts.get(v) || 0) + 1); });
    clear(select);
    function option(value, s) { var o = el('option', '', s); o.value = value; select.appendChild(o); }
    option('', 'All');
    counts.forEach(function (n, v) { option(v, label(v) + ' (' + num(n) + ')'); });
  }

  /* The parts that follow the filters. view = indexes of the findings to show. */
  A.drawView = function (r, view, index) {
    var found = r.findings.length, some = view.length > 0;
    $('finding').hidden = !some;
    $('nomatch').hidden = some || !found;
    $('arrows').hidden = !some;
    $('unfilter').hidden = view.length === found;
    $('prev').disabled = $('next').disabled = view.length < 2;
    dots(r, view); timeline(r, view, index);
    if (some) A.drawFinding(r, index, view);
  };

  function snippet(r) {
    var f = r.findings[0], ol = clear($('snip-lines'));
    text($('snip-source'), baseName(f && f.evidence.length ? f.evidence[0].file : r.files[0]));
    if (f && f.evidence.length) {
      var set = sourceSet(f.technical);
      /* The caption names the file, so only a line from another file needs its name. */
      f.evidence.slice(0, 2).forEach(function (e, i, all) { ol.appendChild(logLine(e, set, e.file === all[0].file ? null : baseName)); });
    } else add(ol, el('li', 'none', f ? 'This finding has no log lines attached.' : 'No attack lines in this log.'));
  }

  function dots(r, view) {
    var box = clear($('dots'));
    box.hidden = view.length < 2 || view.length > DOTS_MAX;
    if (box.hidden) return;
    view.forEach(function (index, i) {
      var b = el('button');
      b.type = 'button';
      b.dataset.index = index;
      b.setAttribute('aria-label', safe('Finding ' + (i + 1) + ': ' + A.subject(r.findings[index].technical)));
      b.addEventListener('click', function () { A.select(index); });
      box.appendChild(b);
    });
  }

  var chosen = 0; /* timeline rows are added later too, so they need the current finding */
  function timeline(r, view, index) {
    var rows = [];
    chosen = index;
    view.forEach(function (i) { var f = r.findings[i]; f.bursts.forEach(function (b) { rows.push({ f: f, b: b, i: i }); }); });
    rows.sort(function (a, b) { return a.b.start < b.b.start ? -1 : a.b.start > b.b.start ? 1 : a.i - b.i; });
    text($('tl-note'), rows.length
      ? plural(rows.length, 'attack span') + ' from ' + plural(view.length, 'finding') + ', oldest first. Pick one to see its diagnosis.'
      : r.findings.length ? 'Nothing matches the filters.' : 'No attacks in this report.');
    expandable($('tl-list'), $('tl-more'), rows, ROWS, function (row) {
      var t = row.f.technical, btn = el('button'), time = el('time', '', when(row.b.start));
      time.dateTime = row.b.start;
      btn.type = 'button';
      btn.dataset.index = row.i;
      btn.setAttribute('aria-current', String(row.i === chosen));
      add(btn, time, el('b', 'tl-ip', A.subject(t)),
        el('span', 'tl-info', plural(row.b.failures, 'failure') + ' in ' + duration(seconds(row.b.start, row.b.end))),
        creatureBadge(row.f.diagnosis.creature), severity(el('span'), t.severity));
      btn.addEventListener('click', function () {
        A.select(row.i);
        $('scanner').scrollIntoView();
        $('f-name').focus({ preventScroll: true });
      });
      return add(el('li', 'lv-' + t.severity), btn);
    });
    /* A scrolling list must be reachable by keyboard; its buttons already are. */
    $('tl-scroll').scrollTop = 0;
  }

  function mark(list) {
    Array.prototype.forEach.call(list.querySelectorAll('button'), function (b) {
      b.setAttribute('aria-current', String(Number(b.dataset.index) === chosen));
    });
  }

  A.drawFinding = function (r, index, view) {
    var f = r.findings[index], t = f.technical, d = f.diagnosis, art = artName(d.creature);
    var spray = t.detection === 'spray', many = t.scope !== 'address', what = A.subject(t);
    chosen = index;
    $('finding').className = 'card finding is-' + art;
    $('f-img').src = 'assets/' + (art === 'unknown' ? 'favicon' : art) + '.svg';
    severity($('f-badge'), t.severity);
    text($('f-ip'), what); text($('f-name'), d.creature);
    $('f-name').style.setProperty('--len', Math.max(5, d.creature.length)); /* the name fills its column */
    text($('f-epithet'), d.epithet); text($('f-warning'), d.warning);
    text($('f-attack'), t.attack_name + ' (' + t.mitre_id + ')'); text($('f-explain'), t.explanation);
    pairs($('f-tags'), [[t.scope === 'address' ? 'IP' : t.scope === 'prefix' ? 'Network' : 'Sources', what, 'wide'],
      ['Detection', DETECTION[t.detection]], ['Scope', SCOPE[t.scope]], ['Count', num(t.failure_count)],
      ['Limit', spray ? limit(t.threshold, 'source', t.window_seconds) : num(t.threshold) + ' in ' + span(t.window_seconds)],
      ['Severity', severity(el('span'), t.severity)]]);
    $('f-breach').hidden = !t.compromise_suspected;
    text($('f-breach-text'), (t.compromised_user === null ? 'An account' : 'Account "' + t.compromised_user + '"') +
      ' logged in with a password from ' + (many ? 'one of these addresses' : 'this address') + ' during the attack or within an hour after it. Treat it as breached until checked.');
    var facts = [['First seen', when(t.first_seen)], ['Last seen', when(t.last_seen)], ['Duration', duration(t.duration_seconds)]];
    if (many) facts.push(['Addresses', num(t.sources.length)], ['Tries per address', average(t.failure_count / t.sources.length)]);
    if (t.detection === 'slow_burn' && t.failure_count > 1) facts.push(['Average pace', 'one per ' + duration(Math.round(t.duration_seconds / (t.failure_count - 1)))]);
    facts.push([{ burst: 'Bursts', slow_burn: 'Slow spans', spray: 'Waves' }[t.detection], num(f.bursts.length)],
      ['Peak in ' + span(t.window_seconds), num(t.peak_in_window)], ['All failures', num(t.total_failures)]);
    pairs($('f-facts'), facts);
    $('f-sources').hidden = !many;
    text($('f-sources-title'), 'Addresses (' + num(t.sources.length) + ')');
    expandable($('f-sources-list'), $('f-sources-more'), many ? t.sources : [], FEW, function (s) {
      return add(el('li'), el('span', '', s.ip), el('b', '', plural(s.failures, 'try', 'tries')));
    });
    text($('f-users-title'), 'Usernames tried (' + num(t.usernames.length) + ')');
    expandable($('f-users'), $('f-users-more'), t.usernames, FEW, function (u) { return el('li', '', u === '' ? '(empty)' : u); });
    clear($('f-todo'));
    t.mitigations.forEach(function (m) { $('f-todo').appendChild(el('li', '', m)); });
    text($('pos'), num(view.indexOf(index) + 1) + ' / ' + num(view.length));
    mark($('dots')); mark($('tl-list'));
  };
  function average(n) { return String(Math.round(n * 10) / 10); }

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
    var f = r.findings[index], t = f.technical, ol = clear($('logs-lines')), set = sourceSet(t);
    text($('logs-title'), 'Logs: ' + A.subject(t));
    text($('logs-note'), f.evidence.length
      ? 'The first ' + plural(f.evidence.length, 'line') + ' of evidence, as file:line. The finding has ' + plural(t.failure_count, 'failure') + ' in ' +
        plural(f.bursts.length, SPAN[t.detection]) + '.'
      : 'This finding has no log lines attached.');
    f.evidence.forEach(function (e) { ol.appendChild(logLine(e, set, function (p) { return p === '-' ? 'stdin' : p; })); });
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

  /* Version 1 had the burst rule only. */
  function limitRows(c) {
    var rows = [['Fast burst', limit(c.threshold, 'failure', c.window_seconds)]];
    if (c.slow_threshold === undefined) return rows;
    return rows.concat([
      ['Slow burn', c.slow_threshold ? limit(c.slow_threshold, 'failure', c.slow_window_seconds) + ', ' + plural(c.slow_users, 'username') : 'Off'],
      ['Password spray', c.spray_sources ? limit(c.spray_sources, 'source', c.spray_window_seconds) : 'Off'],
      ['Typos forgiven', c.typo_limit ? 'Up to ' + num(c.typo_limit) + ' before a login' : 'Off']
    ]);
  }

  A.drawFull = function (r, m) {
    var box = clear($('report-body'));
    if (r) {
      var c = r.config, cleared = r.summary.cleared_as_typos, shown = r.findings.slice(0, STEP);
      add(box, el('h3', '', r.files.length > 1 ? 'Loaded logs' : 'Loaded log'), pairs(el('dl', 'grid'), [
        [r.files.length > 1 ? 'Files (' + num(r.files.length) + ')' : 'File', r.files.map(fileName).join(', '), 'wide'],
        ['Lines', num(r.summary.lines_total)], ['Failed logins', num(r.summary.failed_logins)],
        ['Accepted logins', num(r.summary.accepted_logins)], ['Ignored logins', num(r.summary.ignored_logins)],
        ['Unique IPs', num(r.summary.unique_ips)], ['Findings', num(r.summary.findings)],
        ['Critical', num(r.summary.severity.critical)], ['High', num(r.summary.severity.high)], ['Medium', num(r.summary.severity.medium)],
        ['Albularyo', 'v' + r.version]]),
        el('h4', '', 'Limits used'), pairs(el('dl', 'grid'), limitRows(c)));
      if (cleared.length) {
        add(box, el('h4', '', 'Cleared as typos (' + num(cleared.length) + ')'),
          el('p', '', 'These reached a limit, but every failure was followed by a login to the same account.'),
          el('p', 'ips', cleared.slice(0, STEP).join(', ') + (cleared.length > STEP ? ' and ' + num(cleared.length - STEP) + ' more' : '')));
      }
      add(box, el('h3', '', 'Findings'));
      if (shown.length) {
        if (shown.length < r.findings.length) add(box, el('p', '', 'The worst ' + num(shown.length) + ' of ' + num(r.findings.length) + '. The filters above the diagnosis reach the rest.'));
        add(box, table('Findings', ['Source', 'Creature', 'Detection', 'Severity', 'Count', 'All failures', 'Peak', 'Spans', 'Addresses', 'Users', 'First seen', 'Last seen', 'Account'],
          shown.map(function (f) {
            var t = f.technical;
            return [el('b', '', A.subject(t)), creatureBadge(f.diagnosis.creature), DETECTION[t.detection], severity(el('span'), t.severity),
              num(t.failure_count), num(t.total_failures), num(t.peak_in_window), num(f.bursts.length), num(t.sources.length), num(t.usernames.length),
              el('span', 'nowrap', when(t.first_seen)), el('span', 'nowrap', when(t.last_seen)),
              t.compromise_suspected ? 'Breached: ' + (t.compromised_user === null ? 'unknown user' : t.compromised_user) : 'No login'];
          })));
      } else add(box, el('p', '', 'Nothing crossed a limit in this report.'));
    } else add(box, el('p', '', 'No report is loaded.'));

    add(box, el('h3', '', 'Benchmark'));
    if (!m) { add(box, el('p', '', 'No benchmark data. Run make demo.')); return; }
    add(box, el('p', '', 'Labeled synthetic logs, separate from the log above. One case is one IP in one file.'),
      pairs(el('dl', 'grid'), [['Files', num(m.files)], ['Cases', num(m.cases)], ['Caught', num(m.tp)], ['Missed', num(m.fn)],
        ['False alarms', num(m.fp)], ['Correctly ignored', num(m.tn)], ['Precision', ratio(m.precision)], ['Recall', ratio(m.recall)], ['F1', ratio(m.f1)],
        ['Correct', ratio(m.cases ? (m.tp + m.tn) / m.cases : null)]]),
      el('h4', '', 'Limits used'), pairs(el('dl', 'grid'), limitRows(m.config || m)),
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
