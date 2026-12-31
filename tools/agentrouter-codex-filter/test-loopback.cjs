'use strict';
const {once} = require('node:events');
const {randomInt} = require('node:crypto');

// Windows can allocate a Fetch-blocked port to listen(0) when its dynamic
// range starts at 1024. Reserve the test socket itself in the private range.
async function listenTestServer(server, choosePort = () => randomInt(49152, 65536)) {
  for (let attempt = 0; ; attempt++) {
    try {
      server.listen(choosePort(), '127.0.0.1');
      await once(server, 'listening');
      return 'http://127.0.0.1:' + server.address().port;
    } catch (error) {
      if (attempt >= 15 || !['EADDRINUSE', 'EACCES'].includes(error.code)) throw error;
    }
  }
}
module.exports = {listenTestServer};
