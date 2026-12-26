# Claim index — DepositPreauth

Pinned upstream commit `0085a1ff885d6a446369cf73a4430f75af22be55`. One row per harness case in `harness/model.py`, in harness order. The harness is synthetic and does not execute postfiatd.

| Claim | Citation; harness case | Expected | Status |
|---|---|---|---|
| C1 | `include/xrpl/protocol/detail/transactions.macro:294-299; src/libxrpl/protocol/TxFormats.cpp:32-50`; `format_no_type_specific_field_ok` | format ok | verified |
| C2 | `src/libxrpl/protocol/TxFormats.cpp:32-50; src/libxrpl/protocol/STTx.cpp:90-94`; `format_missing_common_required_rejected` | format_rejected (modelling label, no TER) | verified |
| C3 | `include/xrpl/protocol/detail/transactions.macro:294-299`; `format_all_operation_fields_present_ok` | format ok; preflight rejects | verified |
| C4 | `include/xrpl/protocol/detail/transactions.macro:292; src/xrpld/app/tx/detail/Transactor.h:416-420`; `gate_feature_deposit_preauth_off_disabled` | temDISABLED | verified |
| C5 | `include/xrpl/protocol/detail/transactions.macro:292`; `gate_feature_deposit_preauth_on_passes` | tesSUCCESS | verified |
| C6 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:34-45`; `gate_extra_account_fields_pass_without_credentials` | true | verified |
| C7 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:34-45; src/xrpld/app/tx/detail/Transactor.h:422-423`; `gate_extra_credential_array_without_feature_disabled` | temDISABLED | verified |
| C8 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:34-45`; `gate_extra_credential_array_with_feature_passes` | true | verified |
| C9 | `src/xrpld/app/tx/detail/Transactor.h:297-299; include/xrpl/protocol/TxFlags.h:60-63`; `flags_universal_bits_pass_base_mask` | tesSUCCESS | verified |
| C10 | `src/xrpld/app/tx/detail/Transactor.cpp:87-93`; `flags_nonuniversal_bit_invalid` | temINVALID_FLAG | verified |
| C11 | `src/xrpld/app/tx/detail/Transactor.cpp:234-235`; `flags_inner_batch_without_batch_feature_invalid` | temINVALID_FLAG | verified |
| C12 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:50-68`; `preflight_no_operation_field_malformed` | temMALFORMED | verified |
| C13 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:50-68`; `preflight_authorize_and_unauthorize_malformed` | temMALFORMED | verified |
| C14 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:50-68`; `preflight_account_and_credential_mixed_malformed` | temMALFORMED | verified |
| C15 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:50-68`; `preflight_both_credential_arrays_malformed` | temMALFORMED | verified |
| C16 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:50-68`; `preflight_all_four_fields_malformed` | temMALFORMED | verified |
| C17 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:71-80`; `preflight_authorize_zero_target_invalid_account` | temINVALID_ACCOUNT_ID | verified |
| C18 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:71-80`; `preflight_unauthorize_zero_target_invalid_account` | temINVALID_ACCOUNT_ID | verified |
| C19 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:82-88`; `preflight_authorize_self_cannot_preauth_self` | temCANNOT_PREAUTH_SELF | verified |
| C20 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:82-88`; `preflight_unauthorize_self_passes` | tesSUCCESS | verified |
| C21 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:48-102`; `preflight_authorize_other_passes` | tesSUCCESS | verified |
| C22 | `src/libxrpl/ledger/CredentialHelpers.cpp:277-285`; `preflight_credential_array_empty` | temARRAY_EMPTY | verified |
| C23 | `src/libxrpl/ledger/CredentialHelpers.cpp:277-285; include/xrpl/protocol/Protocol.h:247`; `preflight_credential_array_too_large` | temARRAY_TOO_LARGE; 8 pass | verified |
| C24 | `src/libxrpl/ledger/CredentialHelpers.cpp:287-295`; `preflight_credential_zero_issuer_invalid_account` | temINVALID_ACCOUNT_ID | verified |
| C25 | `src/libxrpl/ledger/CredentialHelpers.cpp:297-303; include/xrpl/protocol/Protocol.h:244`; `preflight_credential_empty_type_malformed` | temMALFORMED | verified |
| C26 | `src/libxrpl/ledger/CredentialHelpers.cpp:297-303`; `preflight_credential_type_too_long_malformed` | temMALFORMED; 64 pass | verified |
| C27 | `src/libxrpl/ledger/CredentialHelpers.cpp:305-312`; `preflight_credential_duplicate_pair_malformed` | temMALFORMED; distinct pass | verified |
| C28 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:90-100`; `preflight_unauthorize_credentials_shape_checked` | temMALFORMED / tesSUCCESS | verified |
| C29 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:111-116`; `preclaim_authorize_target_missing_no_target` | tecNO_TARGET | verified |
| C30 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:118-121`; `preclaim_authorize_duplicate_entry` | tecDUPLICATE | verified |
| C31 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:106-158`; `preclaim_authorize_new_entry_passes` | tesSUCCESS | verified |
| C32 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:123-128`; `preclaim_unauthorize_missing_entry_no_entry` | tecNO_ENTRY | verified |
| C33 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:123-128`; `preclaim_unauthorize_existing_entry_passes` | tesSUCCESS | verified |
| C34 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:130-138`; `preclaim_authorize_credentials_issuer_missing` | tecNO_ISSUER | verified |
| C35 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:130-138`; `preclaim_authorize_credentials_second_issuer_missing` | tecNO_ISSUER | verified |
| C36 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:144-147`; `preclaim_authorize_credentials_duplicate_entry` | tecDUPLICATE | verified |
| C37 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:130-158`; `preclaim_authorize_credentials_new_passes` | tesSUCCESS | verified |
| C38 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:149-156`; `preclaim_unauthorize_credentials_missing_no_entry` | tecNO_ENTRY | verified |
| C39 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:149-156`; `preclaim_unauthorize_credentials_existing_passes` | tesSUCCESS | verified |
| C40 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:182-206`; `apply_authorize_creates_entry_owner_plus1` | tesSUCCESS, owner count +1 | verified |
| C41 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:170-179`; `apply_authorize_reserve_exact_prior_balance_passes` | tesSUCCESS at equality | verified |
| C42 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:170-179`; `apply_authorize_reserve_below_insufficient` | tecINSUFFICIENT_RESERVE | verified |
| C43 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:164-168`; `apply_authorize_owner_missing_internal` | tefINTERNAL | verified |
| C44 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:191-206`; `apply_authorize_dir_full_after_insert` | tecDIR_FULL after insert | verified |
| C45 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:235-255`; `apply_authorize_credentials_sorted_stored` | sorted stored array | verified |
| C46 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:221-230`; `apply_authorize_credentials_reserve_checked` | tecINSUFFICIENT_RESERVE / tesSUCCESS | verified |
| C47 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:257-265`; `apply_authorize_credentials_dir_full` | tecDIR_FULL | verified |
| C48 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:208-213,285-318`; `apply_unauthorize_removes_entry_owner_minus1` | tesSUCCESS, erase last | verified |
| C49 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:272-278,285-318`; `apply_unauthorize_credentials_removes_entry` | tesSUCCESS, owner count -1 | verified |
| C50 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:290-296`; `remove_missing_entry_no_entry` | tecNO_ENTRY | verified |
| C51 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:298-306`; `remove_dir_failure_bad_ledger_no_erase` | tefBAD_LEDGER, no erase | verified |
| C52 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:308-311`; `remove_owner_missing_internal_after_dir` | tefINTERNAL after dir effect | verified |
| C53 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:281; src/xrpld/app/tx/detail/DepositPreauth.cpp:50-68`; `apply_no_operation_fallthrough_unreachable` | tesSUCCESS in-function, unreachable | verified |
| C54 | `src/xrpld/app/tx/detail/Transactor.h:416-434; src/xrpld/app/tx/detail/applySteps.cpp:196-221`; `flow_precedence_chain` | earliest stage wins | verified |
| C55 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:34-206`; `flow_full_success_authorize` | tesSUCCESS, entry created | verified |
| C56 | `src/xrpld/app/tx/detail/DepositPreauth.cpp:34-318`; `flow_full_success_unauthorize_credentials` | tesSUCCESS, erased | verified |
