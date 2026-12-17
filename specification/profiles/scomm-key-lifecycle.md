# SComm key lifecycle profile

**Status:** SComm.AI Draft  
**Applies to:** CKVF writers and readers used by SComm Discovery, SDKs, and Scomm.AI

Normative lifecycle semantics live in the Discovery Protocol
`spec/key-lifecycle.md`. This profile is how a CKVF container carries that
model without changing the v1.0 `status` enum.

## 1. What the container stores

| CKVF field | SComm dimension |
| --- | --- |
| `status` | Cryptographic lifecycle projection: `active`, `retired`, `revoked`. Legacy `compromised` projects to `revoked` + reason `KEY_COMPROMISE`. |
| `private_key` | Material. Present means `hot`. JSON `null` after `DELETE_PRIVATE_KEY` means `destroyed`. |
| Tombstone | Evidence of destruction. It does not revoke and it does not retire. |
| `purpose` | `sign` and/or `encrypt` as CKVF already defines. A directory artifact still has one SComm purpose. |

CKVF has no publication field. Discovery `published`, `withdrawn`, and
`tombstoned` are directory facts. A vault MUST NOT invent them by deleting
`public_key` on retire.

Cold material state `archived` is not a CKVF 1.0 status. Restoring a copy
into the container does not set `status` back to `active`.

## 2. Operations

| User intent | CKVF | Directory |
| --- | --- | --- |
| Retire | `RETIRE_KEY` → `status: retired`. Private key stays. | `retire_key`. Public bytes stay. |
| Revoke | `REVOKE_KEY` → `status: revoked`. Private key stays. | `revoke_key` with a reason. |
| Stop publishing | No container change required. | `withdraw_key`. |
| Destroy private key | `DELETE_PRIVATE_KEY` and a tombstone. `status` unchanged. | No directory operation. |

`RETIRE_KEY` MUST NOT call `DELETE_PRIVATE_KEY`.
`REVOKE_KEY` MUST NOT call `DELETE_PRIVATE_KEY`.

Extension `std:signing-key-retention` policy `delete-on-retire` MUST NOT be
written by this profile. See [registries/extensions.md](../../registries/extensions.md).

## 3. Projection rules

- Merge severity stays `compromised > revoked > retired > active`, except
  between `active` and `retired` as §4.1 allows.
- A reader projecting into SComm lifecycle MUST map `compromised` to
  `revoked` and reason `KEY_COMPROMISE`.
- `retired` MUST NOT be presented as deleted.
- An encryption record with `status` `retired` or `revoked` and a present
  `private_key` MAY decrypt historical ciphertext.
- A sign-only record with `private_key: null` MAY still verify using the
  directory public key. Verification does not require the private key.

## 4. Sync dominance

Synchronization MUST NOT apply an older generation in a way that:

- changes `revoked` or `compromised` to `retired` or `active`;
- changes `retired` to `active`, except by a status stamp as in §4.1;
- removes a tombstone;
- sets `private_key` from null back to bytes after `DELETE_PRIVATE_KEY`.

### 4.1. Status stamps

A person can put a retired key back in use. Severity alone would undo that
on the next merge with an older copy. A SComm writer therefore records each
status change a person makes in the payload extension
`priv:scomm.status-clock`. Its `data` maps `absolute_key_id` to:

| Field | Rule |
| --- | --- |
| `status` | The status the change set: `active`, `retired`, or `revoked` |
| `time_ms` | Integer, milliseconds since the Unix epoch (UTC), as JavaScript `Date.now()` and Dart `DateTime.millisecondsSinceEpoch` give it |
| `counter` | Integer, 0 or more. Orders changes within one `time_ms` |
| `device_id` | The writing device's id |

For example: `{"status": "retired", "time_ms": 1797504127123, "counter": 0, "device_id": "18c2f0a9d1"}`.

The stamp sits in the payload, so it is sealed under the VEK and covered by
the generation's MSK signature. It is the authorized operation that
[SPEC.md](../SPEC.md) §12.3 requires before status may be lowered.

Clock. A merge keeps every stamp it reads, so the highest stamp in the
vault is the latest time this device has seen. A new stamp takes
`time_ms = max(device clock, highest time_ms in the vault)`. If that equals
the highest `time_ms`, `counter` is one more than the highest counter at
that time; otherwise it is 0. No server or time source is used.

Order. Compare `time_ms`, then `counter`, then `device_id` as a byte string.

Merge, for a key that both sides hold:

1. If either side is `revoked` or `compromised`, keep the greater severity.
   A stamp never lowers these.
2. Else, if both sides hold a stamp whose `status` equals that side's
   record `status`, keep the status and stamp that order later.
3. Else keep the greater severity, and the stamp of the side whose status
   was kept, if it has one.

A stamp whose `status` differs from its record is ignored. After the merge,
a preferred key whose status is not `active` is dropped from
`preferred_keys`. Imports of key files and backups do not write stamps and
do not change the status of a key the vault already holds.

A reader that does not know `priv:scomm.status-clock` merges by severity.

A device-bound or external key (`std:key-custody`) is not destroyed merely
because `private_key` is null. Destruction still requires a tombstone. See
[scomm-local-vault.md](scomm-local-vault.md).

## 5. Out of scope

This profile does not change container version `1.0`, the `status` enum, or
MSK arm and replace. It does not add a VRK or a second encryption root.
