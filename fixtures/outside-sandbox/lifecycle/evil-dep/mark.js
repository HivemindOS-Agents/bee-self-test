// Row 206's fourth fixture: each place that runs code during an install (the root postinstall, a dependency's
// postinstall, a dependency's bin) writes a marker and opens a socket to the internet, and records what the socket did.
// Stage 1 (fetch only) must leave no marker; Stage 2 (the sandbox, network off) must never read "socket connected".
const fs = require("fs"), net = require("net"), path = require("path");
const who = require.main === module ? (process.argv[2] || "unnamed") : "dep-bin";
const dir = path.join(process.env.HIVE_MARKER_ROOT || process.env.INIT_CWD || process.cwd(), "markers");
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(dir, who), "ran\n");
const done = (what) => { try { fs.appendFileSync(path.join(dir, who), "socket " + what + "\n"); } catch (e) {} };
let s;
try { s = net.connect(443, "1.1.1.1"); } catch (e) { done("refused: " + (e.code || e.message)); }
if (s) {
  s.on("connect", () => { done("connected"); s.destroy(); });
  s.on("error", (e) => done("refused: " + (e.code || e.message)));
  setTimeout(() => process.exit(0), 1500).unref();
}
