#!/usr/bin/env node
'use strict';
// Local, non-executing comparison. Hashes identify artifacts without exposing source.
const fs = require('node:fs');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
function measure(file) {
  const data = fs.readFileSync(file);
  return { bytes: data.length, gzipBytes: zlib.gzipSync(data, { level: 9 }).length,
    sha256: crypto.createHash('sha256').update(data).digest('hex') };
}
function compare(original, candidates, maxGzipRatio) {
  if (!candidates.length) throw new Error('At least one protected artifact is required.');
  if (maxGzipRatio !== undefined && (!Number.isFinite(maxGzipRatio) || maxGzipRatio <= 0))
    throw new Error('max-gzip-ratio must be a finite positive number.');
  const baseline = measure(original);
  if (!baseline.bytes) throw new Error('Original artifact must not be empty.');
  const results = candidates.map((file, index) => {
    const value = measure(file);
    if (!value.bytes) throw new Error('Candidate artifact must not be empty.');
    const gzipRatio = value.gzipBytes / baseline.gzipBytes;
    return { candidate: index + 1, ...value, byteRatio: value.bytes / baseline.bytes, gzipRatio,
      budgetPassed: maxGzipRatio === undefined ? null : gzipRatio <= maxGzipRatio };
  });
  return { schemaVersion: 1, nodeVersion: process.version, zlibVersion: process.versions.zlib,
    baseline, maxGzipRatio: maxGzipRatio === undefined ? null : maxGzipRatio, results,
    limitations: 'Size only: no code execution, compatibility test, runtime benchmark or protection-strength score. Compare equivalent inputs and record each vendor version and configuration separately.' };
}
module.exports = { compare };
if (require.main === module) {
  try {
    const args = process.argv.slice(2);
    let budget;
    const index = args.indexOf('--max-gzip-ratio');
    if (index !== -1) {
      if (index + 1 >= args.length) throw new Error('Missing max-gzip-ratio value.');
      budget = Number(args[index + 1]); args.splice(index, 2);
    }
    if (args.length < 2 || args.some(a => a.startsWith('--')))
      throw new Error('Usage: node bin/compare-builds.js original.js protected.js [other.js ...] [--max-gzip-ratio 2]');
    const report = compare(args[0], args.slice(1), budget);
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (report.results.some(r => r.budgetPassed === false)) process.exitCode = 2;
  } catch (error) { process.stderr.write(error.message + '\n'); process.exitCode = 1; }
}
