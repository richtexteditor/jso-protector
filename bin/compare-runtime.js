#!/usr/bin/env node
'use strict';
const { spawnSync } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
function sample(file, timeout) {
  const start = performance.now();
  const run = spawnSync(process.execPath, [path.resolve(file)], {
    encoding: 'utf8', timeout, maxBuffer: 1024 * 1024, windowsHide: true,
    env: { ...process.env, NODE_OPTIONS: '' }
  });
  return { milliseconds: performance.now() - start, status: run.status,
    error: run.error ? run.error.code : null, signal: run.signal,
    stdoutHash: hash(run.stdout || ''), stderrHash: hash(run.stderr || '') };
}
function compareRuntime(original, candidate, { runs = 3, timeout = 5000 } = {}) {
  if (!Number.isInteger(runs) || runs < 2 || runs > 20) throw new Error('runs must be 2..20');
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 60000) throw new Error('timeout must be 1..60000 ms');
  const ids = [original, candidate].map(f => hash(fs.readFileSync(f)));
  const baseline = [], protectedRuns = [];
  // Alternate ordering to reduce systematic cold-start bias.
  for (let i = 0; i < runs; i++) {
    if (i % 2) { protectedRuns.push(sample(candidate, timeout)); baseline.push(sample(original, timeout)); }
    else { baseline.push(sample(original, timeout)); protectedRuns.push(sample(candidate, timeout)); }
  }
  const signature = r => `${r.stdoutHash}:${r.stderrHash}`;
  const successful = r => r.status === 0 && !r.error && !r.signal;
  const baselineValid = baseline.every(successful) && baseline.every(r => signature(r) === signature(baseline[0]));
  const matched = baselineValid && protectedRuns.every(r => successful(r) && signature(r) === signature(baseline[0]));
  const median = values => { const v = values.map(r => r.milliseconds).sort((a,b) => a-b); return (v[Math.floor((v.length-1)/2)] + v[Math.floor(v.length/2)]) / 2; };
  return { schemaVersion: 1, nodeVersion: process.version, platform: process.platform,
    originalHash: ids[0], candidateHash: ids[1], baselineValid, matched,
    medianProcessTimeRatio: matched ? median(protectedRuns) / median(baseline) : null,
    baseline, candidate: protectedRuns,
    limitations: 'Trusted code only; child processes are NOT a security sandbox. Measures Node process startup plus script execution. Exact stdout/stderr matching is not full semantic equivalence, browser compatibility or a security score.' };
}
module.exports = { compareRuntime };
if (require.main === module) {
  try {
    const args = process.argv.slice(2);
    if (args.length !== 3 || args[0] !== '--trusted-code') throw new Error('Usage: node bin/compare-runtime.js --trusted-code original.js protected.js');
    const report = compareRuntime(args[1], args[2]);
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (!report.baselineValid || !report.matched) process.exitCode = 2;
  } catch (error) { process.stderr.write(error.message + '\n'); process.exitCode = 1; }
}
