/* scan.js - runs the Albularyo command line tool, compiled to WebAssembly,
 * inside the page. `make wasm` appends this file to the compiler output to
 * make web/js/engine.js. Files stay in the module's own in-memory disk. */
(function (A) {
  'use strict';

  var FLAGS = { threshold: '--threshold', window_seconds: '--window', year: '--year' };

  function toArgs(options, paths) {
    var args = ['--quiet', '--json', '/report.json'];
    Object.keys(FLAGS).forEach(function (key) {
      if (options && options[key]) args.push(FLAGS[key], String(options[key]));
    });
    return args.concat('--', paths);
  }

  /* The tool only sees numbered paths, so a hostile file name cannot reach
   * its file system. Put the real names back in the report. */
  function restoreNames(report, paths, files) {
    var names = {};
    paths.forEach(function (path, i) { names[path] = files[i].name; });
    function real(path) { return names[path] || path; }
    report.files = report.files.map(real);
    report.findings.forEach(function (f) {
      f.evidence.forEach(function (e) { e.file = real(e.file); });
    });
    return report;
  }

  /* A new module per scan: its memory is released with it, and one scan
   * cannot leave anything behind for the next. */
  A.scan = function (files, options) {
    var errors = [];
    return AlbularyoEngine({
      print: function () {},
      printErr: function (line) { errors.push(line); }
    }).then(function (engine) {
      var paths = files.map(function (file, i) {
        var path = '/log' + i;
        engine.FS.writeFile(path, file.bytes, { canOwn: true });
        /* The tool infers the year of syslog stamps from this. */
        if (file.modified) engine.FS.utime(path, file.modified, file.modified);
        return path;
      });
      var code = engine.callMain(toArgs(options, paths));
      if (code !== 0) {
        throw new Error(errors.length ? errors[0].replace(/^albularyo: /, '') : 'The scan failed (code ' + code + ').');
      }
      var json = engine.FS.readFile('/report.json', { encoding: 'utf8' });
      return restoreNames(JSON.parse(json), paths, files);
    });
  };
})(window.Albularyo = window.Albularyo || {});
