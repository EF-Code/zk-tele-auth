// Read-only historical check. No wallet, signing credentials or RPC writes.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Address, Cell, contractAddress, loadTransaction } from '@ton/core';
import { Blockchain } from '@ton/sandbox';
import { getTolkCompilerVersion, runTolkCompiler } from '@ton/tolk-js';
import { NullifierDeriver, buildTonVerifierStateInitData } from '../dist/sdk/index.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = name => fs.readFileSync(path.resolve(root, name));
const digest = name => createHash('sha256').update(read(name)).digest('hex');
const hex = value => Buffer.from(value, 'base64').toString('hex');
const hash = cell => cell.hash().toString('hex');
const report = JSON.parse(read('deployments/testnet/telegram-canary.json'));
const txs = report.transactions;
const source = 'contracts/zk_tele_auth_verifier.tolk';

function query(url) {
  const json = execFileSync('curl', [
    '-q', '--fail', '--silent', '--show-error', '--max-time', '20', '--retry', '2', url,
  ], { maxBuffer: 2 * 1024 * 1024 });
  return JSON.parse(json).transactions;
}

async function check() {
  assert.equal(report.schemaVersion, 1);
  assert.equal(report.contract, 'generic-verifier');
  assert.deepEqual(report.providers, ['testnet.toncenter.com', 'testnet.tonapi.io']);
  assert.match(report.sourceCommit, /^[a-f0-9]{40}$/);
  assert.equal(report.type, 'zk-tele-auth-development-canary');
  assert.equal(report.network, 'testnet');
  assert.equal(report.artifactStatus, 'development-only');
  for (const [file, sha] of [[source, report.sourceSha256], ['artifacts/manifest.json', report.artifactManifestDigest]]) {
    const original = execFileSync('git', ['show', report.sourceCommit + ':' + file], { cwd: root });
    assert.equal(createHash('sha256').update(original).digest('hex'), sha);
    assert.equal(digest(file), sha, 'working copy differs from the canary source: ' + file);
  }
  assert.equal('@ton/tolk-js@' + await getTolkCompilerVersion(), report.compiler);
  const result = await runTolkCompiler({
    entrypointFileName: source, fsReadCallback: name => read(name).toString(),
  });
  assert.equal(result.status, 'ok', result.message);
  const code = Cell.fromBase64(result.codeBoc64);
  assert.equal(hash(code), report.codeHash);
  assert.equal(await NullifierDeriver.hashAppDomain(report.appDomain), report.policy.appDomainHash);
  const data = buildTonVerifierStateInitData(report.policy);
  const address = contractAddress(0, { code, data });
  assert.equal(address.toString({ testOnly: true }), report.address);
  assert.deepEqual(txs.map(t => t.label), ['deploy', 'valid', 'replay', 'policy']);
  assert.deepEqual(txs.map(t => t.exitCode), [0, 0, 265, 268]);
  assert.equal(txs[0].dataHash, hash(data));
  assert.equal(txs[1].bodyHash, txs[2].bodyHash);
  assert.notEqual(txs[1].bodyHash, txs[3].bodyHash);
  assert.ok(txs.slice(1).every(tx => tx.dataHash === txs[1].dataHash));

  // Bound history by logical time so later traffic cannot displace the four transactions.
  const end = BigInt(txs.at(-1).lt);
  const center = query('https://testnet.toncenter.com/api/v3/transactions?' +
    new URLSearchParams({ account: report.address, start_lt: txs[0].lt, end_lt: String(end), limit: '4' }));
  const api = query('https://testnet.tonapi.io/v2/blockchain/accounts/' +
    report.address + '/transactions?limit=4&before_lt=' + (end + 1n));

  const sandbox = await Blockchain.create();
  sandbox.now = txs[0].utime;
  const sender = await sandbox.treasury('canary-replay');
  for (const [i, expected] of txs.entries()) {
    const summary = center.find(t => t.lt === expected.lt);
    const raw = api.find(t => t.hash === expected.hash);
    assert.ok(summary && raw, 'missing provider record for ' + expected.label);
    assert.equal(hex(summary.hash), expected.hash);
    assert.equal(summary.account.toLowerCase(), address.toRawString());
    assert.equal(hex(summary.account_state_after.code_hash), report.codeHash);
    assert.equal(hex(summary.account_state_after.data_hash), expected.dataHash);
    assert.equal(summary.account_state_after.balance, expected.balanceNano);
    assert.equal(summary.description.compute_ph.exit_code, expected.exitCode);

    const [cell] = Cell.fromBoc(Buffer.from(raw.raw, 'hex'));
    assert.equal(hash(cell), expected.hash);
    const tx = loadTransaction(cell.beginParse());
    assert.equal(tx.address, BigInt('0x' + address.hash.toString('hex')));
    assert.equal(tx.lt.toString(), expected.lt);
    assert.equal(tx.now, expected.utime);
    assert.equal(tx.prevTransactionHash, i ? BigInt('0x' + txs[i - 1].hash) : 0n);
    assert.equal(tx.endStatus, 'active');
    assert.equal(tx.description.type, 'generic');
    assert.equal(tx.description.computePhase.type, 'vm');
    assert.equal(tx.description.computePhase.exitCode, expected.exitCode);
    assert.equal(tx.description.aborted, expected.exitCode !== 0);
    assert.equal(tx.description.computePhase.gasUsed.toString(), expected.gasUsed);
    assert.equal(tx.totalFees.coins.toString(), expected.feesNano);
    const { body, info } = tx.inMessage;
    assert.ok(info.dest.equals(address));
    assert.equal(hash(body), expected.bodyHash);
    assert.equal(info.value.coins.toString(), expected.transferNano);

    // Re-execute the exact historical body at its original timestamp.
    sandbox.now = tx.now;
    const message = { to: address, value: info.value.coins, body, sendMode: 3 };
    const run = await sender.send({ ...message, init: i === 0 ? { code, data } : undefined });
    const target = run.transactions.find(t => t.inMessage?.info.dest?.equals(address));
    assert.equal(target.description.computePhase.exitCode, expected.exitCode);
    const state = (await sandbox.getContract(address)).accountState;
    assert.equal(hash(state.state.data), expected.dataHash);
    const count = await sandbox.runGetMethod(address, 'verifiedCount');
    assert.equal(count.stackReader.readBigNumber(), i === 0 ? 0n : 1n);

    if (expected.label === 'policy') {
      // Show that the rejected proof is valid under its own freshness window.
      const alternate = buildTonVerifierStateInitData({
        ...report.policy, maxTokenAgeSec: report.alternateMaxTokenAgeSec,
      });
      const init = { code, data: alternate };
      const to = contractAddress(0, init);
      await sender.send({ ...message, init, to });
      const accepted = await sandbox.runGetMethod(to, 'verifiedCount');
      assert.equal(accepted.stackReader.readBigNumber(), 1n);
    }
    console.log(expected.label, expected.hash, 'exit', expected.exitCode);
  }
  console.log('Both providers and local execution agree on all four testnet transactions.');
}

await check();
