# Smart Contract Deep Checks

Use this checklist when the change touches Solidity, Vyper, Move, Cairo, or any on-chain code (and the tests/deployment scripts around it). The goal is to catch the risks that a generic web-app diff review misses: storage layout, upgradeability, access control on externally reachable functions, and value-moving logic.

## 1. Scope and proxies

- [ ] Which contracts are changed, deployed fresh, or upgraded? Name the proxy (Transparent, UUPS, Beacon, Diamond/EIP-2535, custom) and the implementation.
- [ ] For upgrades: are the storage layout, slot order, variable packing, and inheritance order backward compatible? Check `forge inspect <Contract> storageLayout` or `solc --storage-layout` before/after when available.
- [ ] Was any storage variable inserted, deleted, reordered, or resized? Were `__gap` arrays shrunk/grown to match? (Rule `SC014` flags `__gap` and storage-layout markers.)
- [ ] Does the new implementation's constructor/initializer run only once? Are `initializer`, `reinitializer(N)`, or `_disableInitializers()` used correctly?
- [ ] Are `_authorizeUpgrade` / `upgradeTo*` / `upgradeAndCall` still gated by the intended role/owner? (Rule `SC015`.)
- [ ] Can a UUPS implementation be initialized or upgraded by anyone after deployment? Is the implementation contract initialized/locked in the constructor?
- [ ] Are parent contracts' storage gaps preserved? Does a newly added parent shift slots of children?
- [ ] Diamond/EIP-2535: are facet cuts access-controlled (`diamondCut` protected)? Could a new facet selector collide with an existing selector?

## 2. Access control on externally reachable functions

- [ ] Every new `public`/`external` non-view function has an explicit authorization decision: `onlyOwner`, role (`onlyRole`), `msg.sender == ...`, or intentionally permissionless (and safe to be).
- [ ] Compare new functions to sibling functions in the same contract: do they carry the same modifiers/guards? (Rule `SC013` flags new externally callable functions.)
- [ ] Modifiers execute as written: no `if (...) return;` bypass, no missing `_;` placement, no state-dependent guard that can be disabled by an attacker.
- [ ] `tx.origin` is not used for authorization; `msg.sender` is checked on the actual call path (including meta-tx / `delegatecall` / ERC-2771 trusted forwarder handling).
- [ ] Ownership transfer is single-step or two-step (`transferOwnership`/`acceptOwnership`); zero address is rejected; renounce semantics are understood.
- [ ] Signature-based auth: nonce included and consumed, `chainId` and `address(this)` in the digest, domain separator correct, replay across chains/contracts impossible.
- [ ] `permit` / `isValidSignature` (ERC-2612 / ERC-1271): deadline, nonce, owner, spender/value binding, EIP-712 typehash order, `ecrecover` returns zero for invalid sig and is rejected.

## 3. Reentrancy and state consistency

- [ ] All external calls (native token transfers, ERC-20/721/1155 callbacks, arbitrary `call`, `delegatecall`) happen after state updates (CEI) or behind `nonReentrant` (Rule `SC012`/existing reentrancy signals).
- [ ] Cross-function and read-only reentrancy considered: view functions used by integrators/oracles read consistent state mid-call (e.g., `get_virtual_price` style).
- [ ] ERC-20 tokens with hooks/fees/rebasing (ERC-777, fee-on-transfer, ERC-1363) handled; balance deltas used instead of requested amounts.
- [ ] Pull-payments or reentrancy-safe withdrawal pattern used instead of push transfers to arbitrary recipients.
- [ ] Flash-loan / same-block manipulation is bounded: no reliance on spot `balanceOf`/DEX reserves without TWAP or fair pricing.

## 4. Value moving, math, and DoS

- [ ] Arithmetic uses checked types (Solidity 0.8+) or `SafeMath`; unchecked blocks are justified and cannot underflow/overflow.
- [ ] Rounding direction favours the protocol/user correctly (e.g., shares down on deposit, up on withdraw); no first-depositor inflation attack on empty vaults (virtual shares/assets or seed deposit).
- [ ] Fee-on-transfer / rebase tokens do not break share accounting or break invariant checks.
- [ ] Loops over unbounded user-controlled arrays / mappings are avoided or paginated; a single reverting receiver cannot block withdrawals (try/catch or pull pattern).
- [ ] Approval/allowance handling does not allow spending more than intended; `approve` race / `increaseAllowance` patterns considered.
- [ ] Oracle inputs: TWAP window and cardinality, staleness checks (`updatedAt`), sequencer uptime feed, decimal normalization, and manipulation cost.
- [ ] Native `transfer`/`send` 2300-gas stipend not used for contracts that need more gas; `call{value: ...}` return value checked.

## 5. Arbitrary calls and upgrades of dependencies

- [ ] `delegatecall`/`call` targets are allowlisted or non-user-controlled; calldata and value are constrained.
- [ ] Callback hooks (`onFlashLoan`, `onTokenTransfer`, `tokensReceived`, receive/fallback) validate caller identity (`msg.sender == expected`) and re-enter safely.
- [ ] New library/contract dependencies are pinned, reviewed, and initialized; no uninitialized clones (`Clones.clone` + `initialize` front-running).
- [ ] Self-destruct / `delegatecall` to untrusted target is removed or controlled.
- [ ] Contracts sending ETH to user-supplied addresses do not revert the whole flow when one recipient rejects ETH.

## 6. Signatures, Merkle proofs, and crypto

- [ ] Domain separation includes `block.chainid` and verifying contract; EIP-712 struct matches the signed off-chain schema exactly.
- [ ] `ecrecover` result is checked against `address(0)`.
- [ ] Merkle leaf hashing is double-hashed and domain-separated (not vulnerable to second-preimage between leaves/branches).
- [ ] Randomness is not derived from block data (`blockhash`, `prevrandao` alone) for value-bearing outcomes.

## 7. Events, upgrades to interfaces, and rollout

- [ ] Security-relevant state changes emit events; removed/changed events do not blind monitoring or off-chain watchers.
- [ ] Interface changes (return types, selectors, decimals, units) are reflected in callers and off-chain services; 1e18 vs 1e6 scale errors ruled out.
- [ ] Deployment scripts: new contract initialized atomically in the same transaction/script; ownership and admin roles transferred to the intended multisig/timelock; deployer private key is not hardcoded (see secret rules `SS009`).
- [ ] Constructor arguments (oracle, router, treasury, admin) are validated, non-zero, and expected.
- [ ] Upgrade timelock/multisig threshold is not weakened in this change.
- [ ] Tests cover the new path, including failure cases (unauthorized caller, reentrancy attempt, malicious token, zero address, stale oracle).

## 8. Testing and tooling

- Preferred read-only tools (when installed): `slither .`, `aderyn .`, `forge test -vvv`, `forge inspect <Contract> storageLayout`, `solhint`. Foundry invariant/fuzz tests are useful for value-moving changes. Never broadcast transactions or run scripts that deploy to a live network.
- Record any check that could not run (e.g., no Foundry project, no fork RPC) as `not verified` in the coverage matrix — absence of tooling is not evidence of safety.

## Reporting notes

- Cite the changed line and the concrete call path (`external function -> internal -> value transfer`).
- For upgrade findings, include the before/after storage layout if available.
- Separate pre-existing contract issues (e.g., an old unprotected function in a touched file) from findings introduced by this change.
