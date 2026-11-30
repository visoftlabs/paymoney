# paymoney

Retired. PayMoney proved Revolut balance changes in zero knowledge: TLSNotary attestations of
transaction details, a Plonky3 leaf proof per leg, and proof-carrying aggregation into one signed
sum. That code — the proof system, the XMSS notary key, the native-messaging host and its forks of
tlsn, mpz and Plonky3-recursion — is on [`archive/zk`](../../tree/archive/zk).

Next here: a prover that confirms a bank transfer from its sender's or recipient's own bank, on
upstream [tlsn](https://github.com/tlsnotary/tlsn), for PayMoney's payment page.

`AGENTS.md` is the engineering contract.
