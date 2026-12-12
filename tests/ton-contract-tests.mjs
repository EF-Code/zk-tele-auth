import * as assert from 'node:assert';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { beginCell, Cell, contractAddress, toNano } from '@ton/core';
import { Blockchain } from '@ton/sandbox';
import { runTolkCompiler } from '@ton/tolk-js';
import { proofToMessageCell } from 'export-ton-verifier';
import {
  NullifierDeriver,
  ZkAuthProofGenerator,
  buildTonVerifierStateInitData,
} from '../dist/sdk/index.js';

const root = process.cwd();
const DOMAIN = 'dapp.zk-tele-auth.io';
const ISSUER_SECRET = '1892374981273498127349812734981273498';
const ATTACKER_SECRET = '9823749812734981273498127349812734981';
const MAX_AGE = 3600;

class VerifierContract {
  constructor(code, data) {
    this.init = { code, data };
    this.address = contractAddress(0, this.init);
  }

  async send(provider, via, body) {
    await provider.internal(via, { value: toNano('0.1'), body });
  }

  async getVerifiedCount(provider) {
    const result = await provider.get('verifiedCount', []);
    return result.stack.readBigNumber();
  }
}

function assertVerifierExit(result, contract, expected) {
  const tx = result.transactions.find(transaction =>
    transaction.inMessage?.info.dest?.equals(contract.address)
  );
  assert.ok(tx, 'missing verifier transaction');
  assert.strictEqual(tx.description.type, 'generic');
  assert.strictEqual(tx.description.computePhase.type, 'vm');
  assert.strictEqual(tx.description.computePhase.exitCode, expected);
  assert.strictEqual(tx.description.aborted, expected !== 0);
}

async function proofBody(issuerSecret, now, maxTokenAgeSec = MAX_AGE) {
  const payload = await ZkAuthProofGenerator.generateProof({
    userId: 424242,
    authDate: now - 5,
    isPremium: true,
    appDomain: DOMAIN,
    currentTimestamp: now,
    maxTokenAgeSec,
    isPremiumRequired: true,
    issuerSecret,
  });
  return proofToMessageCell({
    proof: payload.proof,
    publicSignals: payload.publicSignals,
    protocol: 'groth16',
    lang: 'tolk',
  });
}

async function run() {
  console.log('\nTON sandbox security tests\n');
  const compilation = await runTolkCompiler({
    entrypointFileName: 'contracts/zk_tele_auth_verifier.tolk',
    fsReadCallback: (requestedPath) => fs.readFileSync(path.resolve(root, requestedPath), 'utf8'),
  });
  if (compilation.status === 'error') throw new Error(compilation.message);
  const code = Cell.fromBoc(Buffer.from(compilation.codeBoc64, 'base64'))[0];

  const issuerKeyHash = await NullifierDeriver.deriveIssuerKeyHash(ISSUER_SECRET);
  const appDomainHash = await NullifierDeriver.hashAppDomain(DOMAIN);
  const data = buildTonVerifierStateInitData({
    appDomainHash,
    issuerKeyHash,
    maxTokenAgeSec: MAX_AGE,
    requirePremium: true,
  });

  const blockchain = await Blockchain.create();
  const now = Math.floor(Date.now() / 1000);
  blockchain.now = now;
  const sender = await blockchain.treasury('zk-tele-auth-test-sender');
  const contract = blockchain.openContract(new VerifierContract(code, data));
  await contract.send(sender.getSender(), beginCell().endCell());
  assert.strictEqual(await contract.getVerifiedCount(), 0n);

  const validBody = await proofBody(ISSUER_SECRET, now);
  const accepted = await contract.send(sender.getSender(), validBody);
  assertVerifierExit(accepted, contract, 0);
  assert.strictEqual(await contract.getVerifiedCount(), 1n);
  console.log('  ✓ real issuer-bound proof accepted and persisted');

  const replay = await contract.send(sender.getSender(), validBody);
  assertVerifierExit(replay, contract, 265);
  assert.strictEqual(await contract.getVerifiedCount(), 1n);
  console.log('  ✓ stable-nullifier replay rejected with exit 265');

  // Exercise the testnet canary's policy mismatch independently of replay.
  const alternateAge = MAX_AGE / 2;
  const alternateBody = await proofBody(ISSUER_SECRET, now, alternateAge);
  const mismatch = await contract.send(sender.getSender(), alternateBody);
  assertVerifierExit(mismatch, contract, 268);
  assert.strictEqual(await contract.getVerifiedCount(), 1n);
  const alternateData = buildTonVerifierStateInitData({
    appDomainHash, issuerKeyHash, maxTokenAgeSec: alternateAge, requirePremium: true,
  });
  const alternate = blockchain.openContract(new VerifierContract(code, alternateData));
  const matching = await alternate.send(sender.getSender(), alternateBody);
  assertVerifierExit(matching, alternate, 0);
  assert.strictEqual(await alternate.getVerifiedCount(), 1n);
  console.log('  ✓ proof requires the exact freshness policy (exit 268 on mismatch)');

  const attackerBody = await proofBody(ATTACKER_SECRET, now);
  const wrongIssuer = await contract.send(sender.getSender(), attackerBody);
  assertVerifierExit(wrongIssuer, contract, 267);
  assert.strictEqual(await contract.getVerifiedCount(), 1n);
  console.log('  ✓ cryptographically valid proof from wrong issuer rejected with exit 267');

  const unconfigured = blockchain.openContract(new VerifierContract(code, beginCell().endCell()));
  await unconfigured.send(sender.getSender(), beginCell().endCell());
  const missingPolicy = await unconfigured.send(sender.getSender(), validBody);
  assertVerifierExit(missingPolicy, unconfigured, 266);
  console.log('  ✓ empty StateInit cannot accept proofs (exit 266)');
}

run().catch((error) => {
  console.error(error);
  process.exit(1);
});
