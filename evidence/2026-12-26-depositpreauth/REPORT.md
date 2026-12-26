# DepositPreauth — source evidence report

Pinned upstream: `postfiatorg/postfiatd` at commit `0085a1ff885d6a446369cf73a4430f75af22be55`. Every line citation below was taken
from a local checkout of that commit with `grep -n` / direct reading; no other source was used for line numbers.

Labels: [FAKTA] is a fact read directly from the pinned source, with its citation (source-proven). [ANALISIS] is modelled inference
about how those facts compose. [ESTIMASI] is a numeric example computed from a stated rule, not a measured value. The accompanying
harness (`harness/model.py`) is synthetic: it does not execute postfiatd, builds and links no upstream code, and observes no ledger.
It mirrors branch order only. Section A8 separates what is source-proven, what is only modelled, and what is unproven / not
executed.

## A1. Format, feature gates, and flags

- [FAKTA] The transaction type is `ttDEPOSIT_PREAUTH`, numeric type 19, handled by class `DepositPreauth`
  (`include/xrpl/protocol/detail/transactions.macro:290`, `src/xrpld/app/tx/detail/DepositPreauth.h:27`). The macro comment states
  the type grants or revokes authorization to transfer funds (`include/xrpl/protocol/detail/transactions.macro:288`).
- [FAKTA] The macro entry marks the type `Delegation::delegatable`
  (`include/xrpl/protocol/detail/transactions.macro:291`), gives it amendment `featureDepositPreauth`
  (`include/xrpl/protocol/detail/transactions.macro:292`), and assigns `noPriv`
  (`include/xrpl/protocol/detail/transactions.macro:293`). Unlike ungated types, this type therefore has a real type gate:
  generic preflight returns `temDISABLED` when the type feature exists and is not enabled
  (`src/xrpld/app/tx/detail/Transactor.h:416-420`).
- [FAKTA] The type-specific format lists no required field and four optional fields: `sfAuthorize`, `sfUnauthorize`,
  `sfAuthorizeCredentials`, and `sfUnauthorizeCredentials`
  (`include/xrpl/protocol/detail/transactions.macro:294-299`).
- [FAKTA] Type-specific field codes: `sfAuthorize` ACCOUNT code 5 (`include/xrpl/protocol/detail/sfields.macro:328`),
  `sfUnauthorize` ACCOUNT code 6 (`include/xrpl/protocol/detail/sfields.macro:329`), `sfAuthorizeCredentials` ARRAY code 26
  (`include/xrpl/protocol/detail/sfields.macro:443`), and `sfUnauthorizeCredentials` ARRAY code 27
  (`include/xrpl/protocol/detail/sfields.macro:444`).
- [FAKTA] The common fields shared by all transaction formats are added to the type-specific fields
  (`src/libxrpl/protocol/TxFormats.cpp:58-60`): required `sfTransactionType`, `sfAccount`, `sfSequence`, `sfFee`, and
  `sfSigningPubKey`, and optional `sfFlags`, `sfSourceTag`, `sfPreviousTxnID`, `sfLastLedgerSequence`, `sfAccountTxnID`,
  `sfOperationLimit`, `sfMemos`, `sfTicketSequence`, `sfTxnSignature`, `sfSigners`, `sfNetworkID`, and `sfDelegate`
  (`src/libxrpl/protocol/TxFormats.cpp:32-50`).
- [ANALISIS] Because all four operation fields are optional in the format, the format layer admits zero, two, or all four of
  them; the exactly-one rule is entirely a preflight rule (A2). A missing common required field is rejected at transaction
  construction (`src/libxrpl/protocol/STTx.cpp:90-94`) before any result code exists; the harness labels that outcome
  `format_rejected`, a modelling label, not a TER from the source.
- [FAKTA] The transactor defines `checkExtraFeatures` (`src/xrpld/app/tx/detail/DepositPreauth.h:36-37`): it returns false
  when either credential array is present and `featureCredentials` is not enabled, and true otherwise
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:34-45`); generic preflight maps a false return to `temDISABLED`
  (`src/xrpld/app/tx/detail/Transactor.h:422-423`). The plain account fields need no second feature.
- [FAKTA] `featureDepositPreauth` is the `DepositPreauth` feature and `featureCredentials` is the `Credentials` feature, both
  declared supported with default-yes voting (`include/xrpl/protocol/detail/features.macro:119`,
  `include/xrpl/protocol/detail/features.macro:61`).
- [FAKTA] The class uses the `Normal` consequences factory (`src/xrpld/app/tx/detail/DepositPreauth.h:30`) and derives
  directly from `Transactor` (`src/xrpld/app/tx/detail/DepositPreauth.h:27`). Its declared surface is exactly
  `checkExtraFeatures`, `preflight`, `preclaim`, `doApply`, and the static `removeFromLedger` helper used by account deletion
  (`src/xrpld/app/tx/detail/DepositPreauth.h:36-55`); there is no `getFlagsMask`, `checkPermission`, or
  `makeTxConsequences` override.
- [FAKTA] With no `getFlagsMask` override, the base mask applies: `tfUniversalMask`, i.e. only `tfFullyCanonicalSig`
  (`0x80000000`) and `tfInnerBatchTxn` (`0x40000000`) are admitted
  (`src/xrpld/app/tx/detail/Transactor.h:297-299`, `include/xrpl/protocol/TxFlags.h:60-63`). Generic `preflight0` returns
  `temINVALID_FLAG` when `flags & flagMask` is nonzero (`src/xrpld/app/tx/detail/Transactor.cpp:87-93`), and `preflight1`
  separately returns `temINVALID_FLAG` when `tfInnerBatchTxn` is set but `featureBatch` is not enabled
  (`src/xrpld/app/tx/detail/Transactor.cpp:234-235`).
- [ESTIMASI] The permitted bits evaluate to `0xC0000000` and the mask to `0x3FFFFFFF`; flags `0x80000000` and `0x40000000`
  pass the mask check, while `0x00010000` and `0xFFFFFFFF` intersect it.
- [FAKTA] `noPriv` is privilege value `0x0000`, meaning the transaction can perform none of the enumerated privileged
  operations (`src/xrpld/app/tx/detail/InvariantCheck.cpp:68-70`).
- [FAKTA] Generic preflight order is type feature, extra features, `preflight1` (which receives the flag mask), the
  transactor's own `preflight`, `preflight2`, then `preflightSigValidated`
  (`src/xrpld/app/tx/detail/Transactor.h:416-434`).
- [FAKTA] The ledger entry is `ltDEPOSIT_PREAUTH`, code `0x0070`, declared as a duplicate-type entry
  (`include/xrpl/protocol/detail/ledger_entries.macro:264`), with required `sfAccount`, `sfOwnerNode`, `sfPreviousTxnID`, and
  `sfPreviousTxnLgrSeq`, and optional `sfAuthorize` and `sfAuthorizeCredentials`
  (`include/xrpl/protocol/detail/ledger_entries.macro:265-271`).
- [ANALISIS] The two optional entry fields are the two entry shapes: an account entry carries `sfAuthorize`, a credential
  entry carries `sfAuthorizeCredentials`. The unauthorize fields never appear in a stored entry; they only name the entry to
  remove.

## A2. Preflight (own)

- [FAKTA] Step 1: the count of present operation fields (account fields plus credential arrays) must be exactly one,
  otherwise `temMALFORMED`, with the comment that there can only be 1 field out of 4
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:50-68`).
- [FAKTA] Step 2, account shape: a zero target account (either field) gives `temINVALID_ACCOUNT_ID`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:71-80`). Step 3: authorizing the transaction account itself gives
  `temCANNOT_PREAUTH_SELF` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:82-88`).
- [ANALISIS] The self check is authorize-only: unauthorizing oneself passes preflight and is decided later by entry
  existence in preclaim (A3), where it normally gives `tecNO_ENTRY` because a self entry could never have been created
  through this transactor.
- [FAKTA] Step 2 alternative, credential shape: `credentials::checkArray` runs on the one present array with
  `maxCredentialsArraySize` and its failure propagates
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:90-100`), otherwise preflight returns `tesSUCCESS`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:102`). `checkArray` returns `temARRAY_EMPTY` for an empty array and
  `temARRAY_TOO_LARGE` above the maximum (`src/libxrpl/ledger/CredentialHelpers.cpp:277-285`), where the maximum is 8
  (`include/xrpl/protocol/Protocol.h:247`); per entry, a zero issuer gives `temINVALID_ACCOUNT_ID`, an empty credential type
  or one longer than `maxCredentialTypeLength` (64, `include/xrpl/protocol/Protocol.h:244`) gives `temMALFORMED`, and a
  duplicate (issuer, type) pair gives `temMALFORMED` (`src/libxrpl/ledger/CredentialHelpers.cpp:287-312`).
- [ANALISIS] Own preflight reads no ledger state: whether the target or issuers exist, and whether the entry already exists,
  are all preclaim outcomes (A3). The credential check validates array shape only; it does not require the named credentials
  to exist, here or later.

## A3. Preclaim: existence and duplication

- [FAKTA] Before the transactor's preclaim runs, generic dispatch performs sequence-proxy, prior-transaction/last-ledger,
  and signature checks, then fee and permission checks, returning early on any failure
  (`src/xrpld/app/tx/detail/applySteps.cpp:196-221`). A generic failure therefore precedes and masks every outcome below; the
  harness models that ordering with a passthrough but does not reimplement those generic checks.
- [FAKTA] Authorize account: if the `sfAuthorize` account is absent from the ledger the result is `tecNO_TARGET`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:111-116`); if the preauth entry for (account, authorize) already exists the
  result is `tecDUPLICATE` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:118-121`).
- [FAKTA] Unauthorize account: if the entry does not exist the result is `tecNO_ENTRY`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:123-128`). There is no target-account existence check on this path, so
  unauthorizing a nonexistent account and unauthorizing an existing account with no entry give the same code.
- [FAKTA] Authorize credentials: each named issuer account must exist, otherwise `tecNO_ISSUER`, checked per entry in array
  order (`src/xrpld/app/tx/detail/DepositPreauth.cpp:130-138`); a duplicate pair inside the loop would give `tefINTERNAL`,
  marked `LCOV_EXCL_LINE` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:139-141`); if the entry for the sorted credential set
  already exists the result is `tecDUPLICATE` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:144-147`).
- [ANALISIS] The `tefINTERNAL` duplicate return is unreachable through the full flow because `checkArray` already rejected
  duplicate pairs in preflight (A2); it is a defensive guard. Likewise only issuer accounts must exist: the credentials
  themselves are never looked up, so authorization can name a credential type no one has issued yet.
- [FAKTA] Unauthorize credentials: if the entry for the sorted set does not exist the result is `tecNO_ENTRY`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:149-156`); there is no issuer existence check on this path. Otherwise preclaim
  returns `tesSUCCESS` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:158`).
- [ANALISIS] Entry identity for credential sets is order-insensitive: both preclaim and apply key the entry by the sorted
  set (`credentials::makeSorted`), so the same set in a different transaction order names the same entry and duplicates
  against it.

## A4. Apply: authorize paths and reserve

- [FAKTA] Authorize account: the owner account entry is peeked, absent giving `tefINTERNAL`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:164-168`). The reserve for `ownerCount + 1` is compared against the prior
  (pre-fee) balance, with the comment that dipping into the reserve to pay fees is allowed; below it the result is
  `tecINSUFFICIENT_RESERVE` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:170-179`).
- [ESTIMASI] Prior balance exactly equal to `accountReserve(ownerCount + 1)` passes; one drop below fails. The fee itself
  is not part of the comparison, so a passing transaction may end below the new reserve by up to the fee.
- [FAKTA] The entry is then created with `sfAccount` and `sfAuthorize` set and inserted
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:182-189`), inserted into the owner directory
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:191-194`), a failed directory insert giving `tecDIR_FULL`, marked
  `LCOV_EXCL_LINE` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:200-201`); the directory page is stored as `sfOwnerNode`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:203`) and the owner count is adjusted by +1
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:206`).
- [FAKTA] Authorize credentials mirrors the account path: owner peek with `tefINTERNAL` on absence
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:216-219`), the same reserve comparison
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:221-230`), the array sorted and rebuilt as inner credential objects
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:235-245`), entry creation with `sfAccount` and the sorted
  `sfAuthorizeCredentials` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:247-255`), owner-directory insertion with
  `tecDIR_FULL` on failure (`src/xrpld/app/tx/detail/DepositPreauth.cpp:257-265`), `sfOwnerNode` storage, and owner count
  +1 (`src/xrpld/app/tx/detail/DepositPreauth.cpp:267-270`).
- [ANALISIS] Both authorize shapes cost exactly one owner-count unit regardless of how many credentials the array names (up
  to 8), and neither moves any balance: the only economic effect is the reserve the new entry locks. The entry insert
  precedes the directory insert, so the `tecDIR_FULL` return happens after an in-function insert; whether that insert
  persists is surrounding apply machinery, not this transactor (A8).

## A5. Apply: unauthorize and the removeFromLedger helper

- [FAKTA] Unauthorize account builds the entry key from (account, unauthorize) and returns
  `DepositPreauth::removeFromLedger` on it (`src/xrpld/app/tx/detail/DepositPreauth.cpp:208-213`); unauthorize credentials
  does the same with the sorted-set key (`src/xrpld/app/tx/detail/DepositPreauth.cpp:272-278`). Neither path checks reserve
  or owner existence before delegating. With no operation field at all, `doApply` falls through to `tesSUCCESS`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:281`), a state preflight makes unreachable (A2).
- [FAKTA] `removeFromLedger` is also the interface used by account deletion
  (`src/xrpld/app/tx/detail/DepositPreauth.h:50-55`). Step 1: peek the entry by index; absent gives `tecNO_ENTRY`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:290-296`), reachable from the deletion path where preclaim did not run. Step
  2: remove it from the owner's directory at `sfOwnerNode`; failure is `tefBAD_LEDGER`, coverage-excluded
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:298-306`). Step 3: peek the owner account; absent gives `tefINTERNAL`,
  marked `LCOV_EXCL_LINE` (`src/xrpld/app/tx/detail/DepositPreauth.cpp:308-311`). Step 4: owner count -1
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:313`). Step 5: erase the entry and return `tesSUCCESS`
  (`src/xrpld/app/tx/detail/DepositPreauth.cpp:315-318`).
- [ANALISIS] Removal is the mirror of creation: exactly one owner-count unit is released and no balance moves. No failure
  path erases the entry, because erase is last; the owner-absent failure happens after the directory removal, so partial
  in-function effects precede that return (persistence is apply machinery, A8).

## A6. Ordering composition

- [ANALISIS] The complete modelled order is: format construction; the `featureDepositPreauth` type gate;
  `checkExtraFeatures`; generic flag checks (universal mask, then inner-batch); own preflight (exactly-one, zero target or
  self-authorize, or credential array shape); generic preclaim passthrough; own preclaim (target/issuer existence, then
  duplicate or missing entry); then `doApply` (authorize: owner peek, reserve, insert, directory, owner count;
  unauthorize: the removal helper). Each stage's failure masks every later stage.
- [ANALISIS] The same code means different things at different depths: `temMALFORMED` is both the field-count rule and the
  credential-type/duplicate shape rule; `temDISABLED` is both the type gate and the credential-array extra-feature gate;
  `tecNO_ENTRY` is both preclaim unauthorize-without-entry and the helper's absent entry; `tefINTERNAL` appears at three
  defensive peeks. The code alone does not identify the branch; the inputs and feature state do.
- [ANALISIS] Feature state changes outcomes without any input change: with `featureDepositPreauth` off every shape is
  `temDISABLED`; with it on but `featureCredentials` off, only the account shapes are admissible. Any evidence statement
  about this type that omits feature state is incomplete.
- [FAKTA] `tesSUCCESS` is code 0 (`include/xrpl/protocol/TER.h:244`). `temMALFORMED` is -299
  (`include/xrpl/protocol/TER.h:87`), with `temINVALID_FLAG` (`include/xrpl/protocol/TER.h:111`), `temDISABLED`
  (`include/xrpl/protocol/TER.h:114`), `temINVALID_ACCOUNT_ID` (`include/xrpl/protocol/TER.h:119`),
  `temCANNOT_PREAUTH_SELF` (`include/xrpl/protocol/TER.h:120`), `temARRAY_EMPTY` (`include/xrpl/protocol/TER.h:140`), and
  `temARRAY_TOO_LARGE` (`include/xrpl/protocol/TER.h:141`) following in declaration order. `tefBAD_LEDGER`
  (`include/xrpl/protocol/TER.h:170`) and `tefINTERNAL` (`include/xrpl/protocol/TER.h:173`) follow `tefFAILURE` at -199
  (`include/xrpl/protocol/TER.h:166`). The tec codes here are explicit constants: `tecNO_ISSUER` 133
  (`include/xrpl/protocol/TER.h:299`), `tecNO_TARGET` 138 (`include/xrpl/protocol/TER.h:304`), `tecNO_ENTRY` 140
  (`include/xrpl/protocol/TER.h:306`), `tecINSUFFICIENT_RESERVE` 141 (`include/xrpl/protocol/TER.h:307`), and
  `tecDUPLICATE` 149 (`include/xrpl/protocol/TER.h:315`); `tecDIR_FULL` is 121 (`include/xrpl/protocol/TER.h:287`).
- [ANALISIS] Complete negative-case map, in the order the checks can first fire: missing common required field
  (construction rejection, no TER); `featureDepositPreauth` off (`temDISABLED`); credential array without
  `featureCredentials` (`temDISABLED`); a non-universal flag bit, or inner-batch without `featureBatch`
  (`temINVALID_FLAG`); not exactly one operation field (`temMALFORMED`); zero target (`temINVALID_ACCOUNT_ID`);
  self-authorize (`temCANNOT_PREAUTH_SELF`); empty credential array (`temARRAY_EMPTY`); more than 8 credentials
  (`temARRAY_TOO_LARGE`); zero credential issuer (`temINVALID_ACCOUNT_ID`); empty, over-long, or duplicate credential type
  (`temMALFORMED`); generic preclaim failure (passthrough); authorize target absent (`tecNO_TARGET`); credential issuer
  absent (`tecNO_ISSUER`); entry already exists (`tecDUPLICATE`); unauthorize entry absent (`tecNO_ENTRY`); owner absent at
  apply (`tefINTERNAL`); prior balance below the new reserve (`tecINSUFFICIENT_RESERVE`); owner directory full
  (`tecDIR_FULL`); directory removal failure (`tefBAD_LEDGER`). No fee, sequence, or balance-transfer case exists in this
  transactor beyond the generic machinery and the reserve comparison.

## A8. Limitations: proven, modelled, unproven

- Source-proven [FAKTA]: format and field codes, the `featureDepositPreauth` type gate, the credential extra-feature gate,
  the base universal flag mask, preflight branch order including the authorize-only self check and the `checkArray` shape
  rules, preclaim existence/duplication order per operation, the reserve comparison against the prior balance, entry
  creation and sorted credential storage, and the `removeFromLedger` step order, as cited above, at the single pinned commit
  named at the top. Behaviour at any other commit is out of scope.
- Modelled only [ANALISIS]/[ESTIMASI]: the harness mirrors that branch order in Python with synthetic inputs, credential
  arrays as (issuer, type) pairs, entry identity as operation keys, the reserve as a modelled input amount, and generic
  preclaim as a passthrough. It does not execute postfiatd, does not serialize transactions, does not hash entry keys, and
  observes no ledger, so it cannot evidence consensus, fee, sequence-proxy, ticket, delegation, multisign, or directory-page
  behaviour beyond the rules stated in the source. Flag-mask arithmetic and reserve examples are modelled interpretations
  of the cited code, checked for internal consistency by the harness cases, not measured on a ledger.
- Unproven / not executed: paths the source marks coverage-excluded (the preclaim duplicate-pair `tefINTERNAL`, both
  `tecDIR_FULL` returns, the credential-entry allocation `tefINTERNAL`, and the removal helper's `tefBAD_LEDGER` and
  owner-absent `tefINTERNAL`) are modelled from the code text; no claim is made that upstream tests reach them.
  Partial-effect persistence after a tec or tef return (entry inserted before `tecDIR_FULL`, directory removed before
  owner-absent `tefINTERNAL`), invariant enforcement, metadata contents, and owner-count confinement at its limits are not
  analysed beyond the cited order. The missing-required-field path produces no TER in the source; its harness label is a
  modelling label, flagged wherever it appears.
