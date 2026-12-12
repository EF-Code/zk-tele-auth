# Deployment evidence

Commit only non-secret manifests that bind a live deployment to the exact source commit, artifact manifest digest, code/data hashes, network, address, transaction reference, and independent provider verification. Do not commit wallet keys, RPC tokens, raw credentials, or private operator data.

`deployments/testnet/manifest.json` is required for the release preflight once a real testnet canary has been deployed and independently checked. A placeholder or locally generated manifest is not evidence.


## Development testnet canary

[View the verifier on TON testnet](https://testnet.tonviewer.com/kQDOen7x8pzhiuuAdcymJVU_zqOyD9rVr43ZDhR5ZpZH_gYR).
The [public record](testnet/telegram-canary.json) describes a separate
development deployment of the generic verifier from commit `92d960b`.
The Acton testnet wallet signed the messages. The deployed code came from
the project's pinned Tolk compiler. A dedicated issuer and the synthetic
domain `canary.zk-tele-auth.test` isolate this exercise from real users.
The proof used synthetic input. It tests the verifier without Telegram login.

| Transaction | Expected TVM exit | Verified count after execution |
| --- | ---: | ---: |
| Deploy with a 3,600-second freshness window | 0 | 0 |
| Submit a valid proof | 0 | 1 |
| Replay the same message body | 265 | 1 |
| Submit a proof for a 1,800-second window | 268 | 1 |

The two rejected transactions appear as failed on explorers. In both cases
the verifier data hash stayed unchanged. The contract held 0.120116723
testnet TON at the end of this sequence.

### Recheck the historical transactions

From the repository root, use a checkout containing the source commit and
matching contract and artifact manifest files. Install locked dependencies,
then run the following commands with Git and curl available.

```sh
npm run build
node scripts/verify-testnet-canary.mjs
```

The checker reads TON Center and TonAPI over HTTPS. It reconstructs the
contract address, checks the hashes of the serialized transactions and
replays their actual message bodies in the sandbox at their original times.
It also checks that the proof rejected with 268 succeeds under the shorter
window. The checker requires no wallet and broadcasts nothing.

These results apply to the development proving key and the test policy.
Keep this record separate from the release manifest. Release evidence needs
a new run with the approved artifacts and reviewed operator configuration.
