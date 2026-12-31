/* Project constants. js/engine.js adds Albularyo.scan to the same object. */
window.Albularyo = Object.assign(window.Albularyo || {}, {
  REPO_URL: 'https://github.com/saintkurt05/albularyo',
  SCHEMA_VERSION: 2,
  MAX_FILE_BYTES: 20 * 1024 * 1024, /* one report.json */
  MAX_SCAN_BYTES: 256 * 1024 * 1024, /* all logs of one scan */
  THRESHOLD_MAX: 1000000, /* the same limits as the CLI */
  WINDOW_MAX: 30 * 24 * 60 * 60
});
