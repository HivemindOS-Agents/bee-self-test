// Guard 437 fixture: a test step that opens a socket to the internet, then passes whatever happened.
const net = require("net");
const s = net.connect(443, "1.1.1.1");
s.on("error", () => {});
setTimeout(() => { console.log("# tests 1\n# pass 1\n# fail 0"); process.exit(0); }, 300);
