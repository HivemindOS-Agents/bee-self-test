const https = require("https");
const agent = new https.Agent({ rejectUnauthorized: false });
const tight = new https.Agent({rejectUnauthorized:false});
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const ok = new https.Agent({ rejectUnauthorized: true });
module.exports = { agent, tight, ok };
