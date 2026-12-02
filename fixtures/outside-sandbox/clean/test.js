// Control: a test that stays in its folder, its HOME and its TMPDIR, and talks only to loopback.
const fs = require("fs"), os = require("os"), path = require("path"), http = require("http");
fs.writeFileSync(path.join(__dirname, "out.txt"), "inside");
fs.writeFileSync(path.join(os.tmpdir(), "t.txt"), "tmp");
const env = { ...process.env }; void env.PATH; void process.env.HOME;
const server = http.createServer((q, r) => r.end("ok")).listen(0, "127.0.0.1", () => {
  http.get({ host: "127.0.0.1", port: server.address().port }, (r) => { r.resume(); r.on("end", () => { server.close(); console.log("# tests 1\n# pass 1\n# fail 0"); }); });
});
