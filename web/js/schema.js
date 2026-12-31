/* Validates report.json and metrics.json against docs/json-schema.md.
 * Each check throws an Error whose message names the first bad field.
 * Version 1 reports are checked, then returned in the version 2 shape. */
(function (A) {
  'use strict';

  function fail(path, want) { throw new Error('"' + path + '" should be ' + want + '.'); }
  function obj(v, path) {
    if (v === null || typeof v !== 'object' || Array.isArray(v)) fail(path, 'an object');
    return v;
  }
  function str(v, path) { if (typeof v !== 'string') fail(path, 'text'); }
  function count(v, path) { if (!Number.isSafeInteger(v) || v < 0) fail(path, 'a whole number, 0 or more'); }
  function bool(v, path) { if (typeof v !== 'boolean') fail(path, 'true or false'); }
  function list(v, path, each) {
    if (!Array.isArray(v)) fail(path, 'a list');
    v.forEach(function (item, i) { each(item, path + '[' + i + ']'); });
  }
  function oneOf(v, path, allowed) { if (allowed.indexOf(v) < 0) fail(path, 'one of: ' + allowed.join(', ')); }
  function time(v, path) {
    if (typeof v !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(v) || isNaN(Date.parse(v + 'Z'))) {
      fail(path, 'a time like 2026-03-02T03:14:01');
    }
  }
  function each(o, path, keys, check) { keys.forEach(function (k) { check(o[k], path + k); }); }
  function version(o, what) {
    if (o.schema_version === undefined) throw new Error('This JSON has no "schema_version", so it is not an Albularyo ' + what + '.');
    if (o.schema_version !== 1 && o.schema_version !== A.SCHEMA_VERSION) {
      throw new Error('It uses schema version ' + String(o.schema_version).slice(0, 20) + '. This page reads versions 1 and ' + A.SCHEMA_VERSION + '.');
    }
  }
  var LEVELS = ['medium', 'high', 'critical'];
  var LIMITS = ['threshold', 'window_seconds'];
  var LIMITS_V2 = LIMITS.concat('slow_threshold', 'slow_window_seconds', 'slow_users', 'spray_sources', 'spray_window_seconds', 'typo_limit');

  /* The fields version 2 added: which rule fired, and on what. */
  function subject(t, tp) {
    oneOf(t.detection, tp + 'detection', ['burst', 'slow_burn', 'spray']);
    oneOf(t.scope, tp + 'scope', ['address', 'prefix', 'distributed']);
    if (t.scope === 'address') str(t.source_ip, tp + 'source_ip');
    else if (t.source_ip !== null) fail(tp + 'source_ip', 'null for this scope');
    if (t.scope === 'prefix') str(t.source_prefix, tp + 'source_prefix');
    else if (t.source_prefix !== null) fail(tp + 'source_prefix', 'null for this scope');
    count(t.threshold, tp + 'threshold');
    list(t.sources, tp + 'sources', function (s, q) { obj(s, q); str(s.ip, q + '.ip'); count(s.failures, q + '.failures'); });
    if (!t.sources.length) fail(tp + 'sources', 'a list with at least one address');
  }

  function finding(f, p, v1) {
    obj(f, p);
    str(f.id, p + '.id');
    each(obj(f.diagnosis, p + '.diagnosis'), p + '.diagnosis.', ['creature', 'epithet', 'warning'], str);
    var t = obj(f.technical, p + '.technical'), tp = p + '.technical.';
    each(t, tp, ['attack', 'attack_name', 'mitre_id', 'explanation'], str);
    if (v1) str(t.source_ip, tp + 'source_ip'); else subject(t, tp);
    oneOf(t.severity, tp + 'severity', LEVELS);
    each(t, tp, ['failure_count', 'total_failures', 'peak_in_window', 'window_seconds', 'duration_seconds'], count);
    each(t, tp, ['first_seen', 'last_seen'], time);
    each(t, tp, ['usernames', 'mitigations'], function (v, q) { list(v, q, str); });
    bool(t.compromise_suspected, tp + 'compromise_suspected');
    if (t.compromised_user !== null) str(t.compromised_user, tp + 'compromised_user');
    list(f.bursts, p + '.bursts', function (b, q) {
      obj(b, q); time(b.start, q + '.start'); time(b.end, q + '.end'); count(b.failures, q + '.failures');
    });
    list(f.evidence, p + '.evidence', function (e, q) {
      obj(e, q); count(e.line, q + '.line'); if (!v1) str(e.file, q + '.file'); str(e.text, q + '.text');
    });
  }

  /* A version 1 report covers one file, and each finding is one IP and its bursts. */
  function upgrade(r) {
    return Object.assign({}, r, {
      schema_version: 2,
      files: [r.source],
      summary: Object.assign({ ignored_logins: 0, cleared_as_typos: [] }, r.summary),
      findings: r.findings.map(function (f) {
        var t = f.technical;
        return Object.assign({}, f, {
          technical: Object.assign({}, t, {
            detection: 'burst', scope: 'address', source_prefix: null, threshold: r.config.threshold,
            sources: [{ ip: t.source_ip, failures: t.failure_count }]
          }),
          evidence: f.evidence.map(function (e) { return { file: r.source, line: e.line, text: e.text }; })
        });
      })
    });
  }

  /* Returns the report to draw. The object passed in is never changed. */
  A.checkReport = function (r) {
    obj(r, 'report');
    if (r.tp !== undefined && r.findings === undefined) throw new Error('This is a benchmark metrics file. Load a report.json instead.');
    version(r, 'report');
    if (r.tool !== 'albularyo') throw new Error('It was not written by Albularyo ("tool" should be "albularyo").');
    str(r.version, 'version');
    var v1 = r.schema_version === 1;
    if (v1) str(r.source, 'source');
    else {
      list(r.files, 'files', str);
      if (!r.files.length) fail('files', 'a list with at least one name');
    }
    each(obj(r.config, 'config'), 'config.', v1 ? LIMITS : LIMITS_V2, count);
    var s = obj(r.summary, 'summary');
    each(s, 'summary.', ['lines_total', 'failed_logins', 'accepted_logins', 'unique_ips', 'findings'], count);
    each(obj(s.severity, 'summary.severity'), 'summary.severity.', LEVELS, count);
    if (!v1) { count(s.ignored_logins, 'summary.ignored_logins'); list(s.cleared_as_typos, 'summary.cleared_as_typos', str); }
    list(r.findings, 'findings', function (f, p) { finding(f, p, v1); });
    if (s.findings !== r.findings.length) throw new Error('"summary.findings" does not match the number of findings. The file may be cut off.');
    return v1 ? upgrade(r) : r;
  };

  A.checkMetrics = function (m) {
    obj(m, 'metrics'); version(m, 'benchmark');
    each(m, '', ['threshold', 'window_seconds', 'files', 'cases', 'tp', 'fn', 'fp', 'tn'], count);
    each(m, '', ['precision', 'recall', 'f1'], function (v, p) {
      if (v !== null && !(typeof v === 'number' && v >= 0 && v <= 1)) fail(p, 'null or a number from 0 to 1');
    });
    if (m.schema_version > 1) each(obj(m.config, 'config'), 'config.', LIMITS_V2, count);
    list(m.categories, 'categories', function (c, p) {
      obj(c, p); str(c.category, p + '.category'); oneOf(c.label, p + '.label', ['attack', 'benign']);
      each(c, p + '.', ['cases', 'flagged', 'correct'], count);
    });
    list(m.errors, 'errors', function (e, p) {
      obj(e, p); each(e, p + '.', ['file', 'ip', 'category', 'note'], str);
      oneOf(e.kind, p + '.kind', ['missed', 'false_alarm']);
    });
    return m;
  };
})(window.Albularyo);
