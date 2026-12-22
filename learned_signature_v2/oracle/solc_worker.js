// One JSON job per line on stdin {v, input}; one JSON result per line on stdout. usage: node solc_worker.js WRAPPER SOLC_DIR
const [,, wrapperPath, dir] = process.argv;
const wrapper = require(wrapperPath);
let have = null, solc = null;
require('readline').createInterface({ input: process.stdin }).on('line', line => {
  const j = JSON.parse(line);
  let out;
  try {
    if (have !== j.v) { for (const k in require.cache) if (k.includes('soljson')) delete require.cache[k]; solc = wrapper(require(dir + '/soljson-' + j.v + '.js')); have = j.v; }
    out = solc.compile(JSON.stringify(j.input));
  } catch (e) { out = JSON.stringify({ errors: [{ severity: 'error', message: 'EXC ' + String(e).slice(0, 200) }] }); solc = null; have = null; }
  process.stdout.write(out.replace(/\n/g, ' ') + '\n');
});
