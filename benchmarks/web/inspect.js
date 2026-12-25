// Display only observations available at the selected time. No grading keys.
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { cutoffs } = require('../../config/lab-policy.json');

const datasets = ['afa2e416834b5d60', '569fc6a88dab3247', 'cc7da5962140f2ae', '3d28ef10c64185bb'];
const checkpoints = ['edge', 'cloud', 'trace'];

function visibleAt(rows, cutoff) {
  // The v1 contract requires whole-second timestamps in UTC.
  return rows.filter(row => row.available_at <= cutoff)
    .sort((a, b) => a.available_at.localeCompare(b.available_at) || a.id.localeCompare(b.id));
}

function readCase(number) {
  if (!Number.isInteger(number) || !datasets[number - 1]) throw new RangeError('Unknown case');
  const file = join(__dirname, '../../fixtures/public', datasets[number - 1], 'events.jsonl');
  return readFileSync(file, 'utf8').trimEnd().split('\n').map(line => JSON.parse(line));
}

if (require.main === module) {
  const [step, ...cases] = process.argv.slice(2);
  const cutoff = cutoffs[checkpoints.indexOf(step)];
  if (!cutoff || cases.some(value => !/^[1-4]$/.test(value))) {
    console.error('Usage: node benchmarks/web/inspect.js edge|cloud|trace [1 2 3 4]');
    process.exitCode = 1;
  } else {
    for (const n of cases.length ? cases.map(Number) : [1, 2]) {
      console.log(`\nCase 0${n}  ·  available by ${cutoff}`);
      for (const row of visibleAt(readCase(n), cutoff)) {
        console.log(`${row.source}  ·  ${row.id}  ·  event ${row.event_time}  ·  arrived ${row.available_at}`);
        console.log(JSON.stringify(row.data, null, 2));
      }
    }
  }
}

module.exports = { readCase, visibleAt };
