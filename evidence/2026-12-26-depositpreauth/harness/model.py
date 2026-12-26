#!/usr/bin/env python3
"""Synthetic branch model of DepositPreauth at a pin.

This harness is synthetic: it does NOT execute postfiatd, does not build or
link any upstream code, and observes no ledger. It mirrors, in pure Python
(standard library only), the branch order read from the pinned source:
the featureDepositPreauth type gate, checkExtraFeatures (credential arrays
need featureCredentials), the base tfUniversalMask flag mask (this
transactor defines no getFlagsMask), own preflight (exactly one of the
four authorize/unauthorize fields, zero target, self-authorize, and the
credentials::checkArray shape rules), preclaim (target/issuer existence,
duplicate and missing-entry checks per operation), doApply (reserve check
against the prior balance, entry creation, owner-directory insertion,
owner count), and the removeFromLedger helper (missing entry, directory
removal, owner count, erase). Credential arrays are modelled as lists of
(issuer, credential_type) pairs; an empty string issuer models a zero
AccountID and an empty type models an empty sfCredentialType. Effect lists
record in-function order before the return code; whether partial effects
persist after a tec/tef return is surrounding apply machinery, flagged in
the report. One label ("format_rejected") is a modelling label for a path
where the source produces no TER at all.
"""

import hashlib
import json
import sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"

TF_FULLY_CANONICAL_SIG = 0x80000000
TF_INNER_BATCH_TXN = 0x40000000
TF_UNIVERSAL = TF_FULLY_CANONICAL_SIG | TF_INNER_BATCH_TXN
TF_UNIVERSAL_MASK = (~TF_UNIVERSAL) & 0xFFFFFFFF

MAX_CREDENTIALS = 8
MAX_CREDENTIAL_TYPE_LENGTH = 64

# (field, style): type-specific fields, then common fields. All four
# type-specific fields are optional in the format; exactly-one is a
# preflight rule, not a format rule.
TX_FIELDS = (
    ("sfAuthorize", "soeOPTIONAL"),
    ("sfUnauthorize", "soeOPTIONAL"),
    ("sfAuthorizeCredentials", "soeOPTIONAL"),
    ("sfUnauthorizeCredentials", "soeOPTIONAL"),
    ("sfTransactionType", "soeREQUIRED"),
    ("sfFlags", "soeOPTIONAL"),
    ("sfSourceTag", "soeOPTIONAL"),
    ("sfAccount", "soeREQUIRED"),
    ("sfSequence", "soeREQUIRED"),
    ("sfPreviousTxnID", "soeOPTIONAL"),
    ("sfLastLedgerSequence", "soeOPTIONAL"),
    ("sfAccountTxnID", "soeOPTIONAL"),
    ("sfFee", "soeREQUIRED"),
    ("sfOperationLimit", "soeOPTIONAL"),
    ("sfMemos", "soeOPTIONAL"),
    ("sfSigningPubKey", "soeREQUIRED"),
    ("sfTicketSequence", "soeOPTIONAL"),
    ("sfTxnSignature", "soeOPTIONAL"),
    ("sfSigners", "soeOPTIONAL"),
    ("sfNetworkID", "soeOPTIONAL"),
    ("sfDelegate", "soeOPTIONAL"),
)

ALL_REQUIRED = frozenset(
    name for name, style in TX_FIELDS if style == "soeREQUIRED")


def format_check(present_fields):
    for name, style in TX_FIELDS:
        if style == "soeREQUIRED" and name not in present_fields:
            return "format_rejected"
    return "format_ok"


def gate(feature_deposit_preauth=True):
    """invokePreflight type gate: this type's amendment slot is
    featureDepositPreauth, so a disabled feature gives temDISABLED."""
    return "tesSUCCESS" if feature_deposit_preauth else "temDISABLED"


def check_extra_features(authorize_credentials=None,
                         unauthorize_credentials=None,
                         feature_credentials=False):
    """DepositPreauth::checkExtraFeatures; invokePreflight maps False to
    temDISABLED."""
    auth_cred_present = (authorize_credentials is not None
                         or unauthorize_credentials is not None)
    if auth_cred_present and not feature_credentials:
        return False
    return True


def flag_check(flags, feature_batch=True):
    """No getFlagsMask override: the base mask is tfUniversalMask. The
    inner-batch check in preflight1 is independent of the mask."""
    if flags & TF_UNIVERSAL_MASK:
        return "temINVALID_FLAG"
    if flags & TF_INNER_BATCH_TXN and not feature_batch:
        return "temINVALID_FLAG"
    return "tesSUCCESS"


def credentials_check_array(credentials):
    """credentials::checkArray with maxCredentialsArraySize. Pairs are
    (issuer, credential_type); empty issuer is a zero AccountID."""
    if not credentials or len(credentials) > MAX_CREDENTIALS:
        return "temARRAY_EMPTY" if not credentials else "temARRAY_TOO_LARGE"
    seen = set()
    for issuer, cred_type in credentials:
        if not issuer:
            return "temINVALID_ACCOUNT_ID"
        if not cred_type or len(cred_type) > MAX_CREDENTIAL_TYPE_LENGTH:
            return "temMALFORMED"
        if (issuer, cred_type) in seen:
            return "temMALFORMED"
        seen.add((issuer, cred_type))
    return "tesSUCCESS"


def own_preflight(account="alice", authorize=None, unauthorize=None,
                  authorize_credentials=None,
                  unauthorize_credentials=None):
    """DepositPreauth::preflight in source order."""
    auth_present = int(authorize is not None) + int(unauthorize is not None)
    auth_cred_present = (int(authorize_credentials is not None)
                         + int(unauthorize_credentials is not None))
    if auth_present + auth_cred_present != 1:
        return "temMALFORMED"
    if auth_present:
        target = authorize if authorize is not None else unauthorize
        if not target:
            return "temINVALID_ACCOUNT_ID"
        # Only authorize checks self; unauthorize of self passes here.
        if authorize is not None and target == account:
            return "temCANNOT_PREAUTH_SELF"
    else:
        array = (authorize_credentials
                 if authorize_credentials is not None
                 else unauthorize_credentials)
        err = credentials_check_array(array)
        if err != "tesSUCCESS":
            return err
    return "tesSUCCESS"


def preclaim(account="alice", authorize=None, unauthorize=None,
             authorize_credentials=None, unauthorize_credentials=None,
             existing_accounts=frozenset({"alice", "bob", "issuer1"}),
             existing_entries=frozenset()):
    """DepositPreauth::preclaim in source order. existing_entries holds
    operation keys: ("account", target) or ("credentials", frozenset)."""
    if authorize is not None:
        if authorize not in existing_accounts:
            return "tecNO_TARGET"
        if ("account", authorize) in existing_entries:
            return "tecDUPLICATE"
    elif unauthorize is not None:
        if ("account", unauthorize) not in existing_entries:
            return "tecNO_ENTRY"
    elif authorize_credentials is not None:
        seen = set()
        for issuer, cred_type in authorize_credentials:
            if issuer not in existing_accounts:
                return "tecNO_ISSUER"
            if (issuer, cred_type) in seen:
                # Mirrored from source; unreachable after checkArray
                # rejected duplicates in preflight.
                return "tefINTERNAL"
            seen.add((issuer, cred_type))
        if ("credentials", frozenset(seen)) in existing_entries:
            return "tecDUPLICATE"
    elif unauthorize_credentials is not None:
        key = frozenset(unauthorize_credentials)
        if ("credentials", key) not in existing_entries:
            return "tecNO_ENTRY"
    return "tesSUCCESS"


def remove_from_ledger(entry_present=True, dir_remove_ok=True,
                       owner_present=True):
    """DepositPreauth::removeFromLedger. Returns (result, effects,
    owner_count_delta, erased)."""
    effects = []
    if not entry_present:
        return ("tecNO_ENTRY", tuple(effects), 0, False)
    if not dir_remove_ok:
        return ("tefBAD_LEDGER", tuple(effects), 0, False)
    effects.append("remove_owner_dir")
    if not owner_present:
        return ("tefINTERNAL", tuple(effects), 0, False)
    effects.append("owner_count_minus_1")
    effects.append("erase_entry")
    return ("tesSUCCESS", tuple(effects), -1, True)


def do_apply(account="alice", authorize=None, unauthorize=None,
             authorize_credentials=None, unauthorize_credentials=None,
             owner_present=True, prior_balance=1000, reserve=200,
             dir_insert_ok=True, **remove_kwargs):
    """DepositPreauth::doApply in source order. Returns (result, effects,
    state). Reserve is accountReserve(ownerCount + 1) as a modelled
    input, compared against the prior (pre-fee) balance."""
    state = {"owner_count_delta": 0, "entry_created": False,
             "erased": False, "stored_credentials": None}
    effects = []
    if authorize is not None or authorize_credentials is not None:
        if not owner_present:
            return ("tefINTERNAL", tuple(effects), state)
        if prior_balance < reserve:
            return ("tecINSUFFICIENT_RESERVE", tuple(effects), state)
        if authorize_credentials is not None:
            # Stored sorted by (issuer, type), as makeSorted produces.
            state["stored_credentials"] = tuple(
                sorted(authorize_credentials))
        state["entry_created"] = True
        effects.append("insert_entry")
        if not dir_insert_ok:
            return ("tecDIR_FULL", tuple(effects), state)
        effects.append("dir_insert_owner_node")
        effects.append("owner_count_plus_1")
        state["owner_count_delta"] = 1
        return ("tesSUCCESS", tuple(effects), state)
    if unauthorize is not None or unauthorize_credentials is not None:
        result, remove_effects, delta, erased = remove_from_ledger(
            **remove_kwargs)
        state["owner_count_delta"] = delta
        state["erased"] = erased
        return (result, remove_effects, state)
    # No operation field: unreachable after preflight, which requires
    # exactly one; doApply itself would fall through to tesSUCCESS.
    return ("tesSUCCESS", tuple(effects), state)


def apply_flow(present_fields=None, flags=0, feature_batch=True,
               feature_deposit_preauth=True, feature_credentials=True,
               generic_preclaim="tesSUCCESS", **kwargs):
    """Full modelled order: format, type gate, checkExtraFeatures,
    generic flag checks, own preflight, generic preclaim passthrough,
    own preclaim, doApply."""
    if present_fields is None:
        present_fields = ALL_REQUIRED
    if format_check(present_fields) != "format_ok":
        return ("format_rejected", (), None)
    result = gate(feature_deposit_preauth)
    if result != "tesSUCCESS":
        return (result, (), None)
    if not check_extra_features(
            kwargs.get("authorize_credentials"),
            kwargs.get("unauthorize_credentials"), feature_credentials):
        return ("temDISABLED", (), None)
    result = flag_check(flags, feature_batch)
    if result != "tesSUCCESS":
        return (result, (), None)
    result = own_preflight(
        account=kwargs.get("account", "alice"),
        authorize=kwargs.get("authorize"),
        unauthorize=kwargs.get("unauthorize"),
        authorize_credentials=kwargs.get("authorize_credentials"),
        unauthorize_credentials=kwargs.get("unauthorize_credentials"))
    if result != "tesSUCCESS":
        return (result, (), None)
    if generic_preclaim != "tesSUCCESS":
        return (generic_preclaim, (), None)
    preclaim_kwargs = {k: kwargs[k] for k in (
        "account", "authorize", "unauthorize", "authorize_credentials",
        "unauthorize_credentials", "existing_accounts",
        "existing_entries") if k in kwargs}
    result = preclaim(**preclaim_kwargs)
    if result != "tesSUCCESS":
        return (result, (), None)
    apply_kwargs = {k: v for k, v in kwargs.items()
                    if k not in ("existing_accounts", "existing_entries")}
    return do_apply(**apply_kwargs)


def check(name, detail, condition):
    return {"case": name, "detail": detail, "pass": bool(condition)}


CRED1 = [("issuer1", "kyc")]
CRED2 = [("issuer1", "kyc"), ("bob", "vip")]


def run_cases():
    cases = []
    add = cases.append

    # Format, gates, flags.
    add(check("format_no_type_specific_field_ok",
              "all four operation fields are optional in the format: "
              "common required fields alone are format ok (exactly-one "
              "is preflight, not format)",
              format_check(ALL_REQUIRED) == "format_ok"))
    add(check("format_missing_common_required_rejected",
              "sfAccount or sfFee absent: construction rejects, no TER",
              format_check(ALL_REQUIRED - {"sfAccount"})
              == "format_rejected"
              and format_check(ALL_REQUIRED - {"sfFee"})
              == "format_rejected"))
    add(check("format_all_operation_fields_present_ok",
              "format layer admits all four operation fields at once; "
              "preflight rejects the combination",
              format_check(ALL_REQUIRED | {"sfAuthorize", "sfUnauthorize",
                                           "sfAuthorizeCredentials",
                                           "sfUnauthorizeCredentials"})
              == "format_ok"))
    add(check("gate_feature_deposit_preauth_off_disabled",
              "featureDepositPreauth off: type gate temDISABLED even "
              "for a plain sfAuthorize",
              gate(False) == "temDISABLED"
              and apply_flow(authorize="bob",
                             feature_deposit_preauth=False)[0]
              == "temDISABLED"))
    add(check("gate_feature_deposit_preauth_on_passes",
              "featureDepositPreauth on: type gate passes",
              gate(True) == "tesSUCCESS"))
    add(check("gate_extra_account_fields_pass_without_credentials",
              "sfAuthorize/sfUnauthorize need no featureCredentials",
              check_extra_features(None, None, False) is True))
    add(check("gate_extra_credential_array_without_feature_disabled",
              "either credential array without featureCredentials: "
              "checkExtraFeatures false -> temDISABLED in flow",
              check_extra_features(CRED1, None, False) is False
              and check_extra_features(None, CRED1, False) is False
              and apply_flow(authorize_credentials=CRED1,
                             feature_credentials=False)[0]
              == "temDISABLED"))
    add(check("gate_extra_credential_array_with_feature_passes",
              "credential array with featureCredentials on passes",
              check_extra_features(CRED1, None, True) is True))
    add(check("flags_universal_bits_pass_base_mask",
              "base tfUniversalMask admits both universal bits; this "
              "transactor defines no getFlagsMask",
              flag_check(TF_UNIVERSAL) == "tesSUCCESS"
              and flag_check(0) == "tesSUCCESS"))
    add(check("flags_nonuniversal_bit_invalid",
              "any non-universal flag bit -> temINVALID_FLAG",
              flag_check(0x00010000) == "temINVALID_FLAG"
              and flag_check(0xFFFFFFFF) == "temINVALID_FLAG"))
    add(check("flags_inner_batch_without_batch_feature_invalid",
              "tfInnerBatchTxn without featureBatch -> "
              "temINVALID_FLAG despite passing the mask",
              flag_check(TF_INNER_BATCH_TXN, feature_batch=False)
              == "temINVALID_FLAG"))

    # Own preflight.
    add(check("preflight_no_operation_field_malformed",
              "zero of the four fields -> temMALFORMED",
              own_preflight() == "temMALFORMED"))
    add(check("preflight_authorize_and_unauthorize_malformed",
              "sfAuthorize plus sfUnauthorize -> temMALFORMED",
              own_preflight(authorize="bob", unauthorize="carol")
              == "temMALFORMED"))
    add(check("preflight_account_and_credential_mixed_malformed",
              "sfAuthorize plus sfAuthorizeCredentials -> temMALFORMED",
              own_preflight(authorize="bob",
                            authorize_credentials=CRED1)
              == "temMALFORMED"))
    add(check("preflight_both_credential_arrays_malformed",
              "both credential arrays -> temMALFORMED",
              own_preflight(authorize_credentials=CRED1,
                            unauthorize_credentials=CRED1)
              == "temMALFORMED"))
    add(check("preflight_all_four_fields_malformed",
              "all four fields -> temMALFORMED",
              own_preflight(authorize="bob", unauthorize="carol",
                            authorize_credentials=CRED1,
                            unauthorize_credentials=CRED1)
              == "temMALFORMED"))
    add(check("preflight_authorize_zero_target_invalid_account",
              "sfAuthorize is the zero AccountID -> "
              "temINVALID_ACCOUNT_ID",
              own_preflight(authorize="") == "temINVALID_ACCOUNT_ID"))
    add(check("preflight_unauthorize_zero_target_invalid_account",
              "sfUnauthorize is the zero AccountID -> "
              "temINVALID_ACCOUNT_ID",
              own_preflight(unauthorize="") == "temINVALID_ACCOUNT_ID"))
    add(check("preflight_authorize_self_cannot_preauth_self",
              "sfAuthorize equals sfAccount -> temCANNOT_PREAUTH_SELF",
              own_preflight(account="alice", authorize="alice")
              == "temCANNOT_PREAUTH_SELF"))
    add(check("preflight_unauthorize_self_passes",
              "sfUnauthorize equals sfAccount passes preflight: the "
              "self check is authorize-only",
              own_preflight(account="alice", unauthorize="alice")
              == "tesSUCCESS"))
    add(check("preflight_authorize_other_passes",
              "sfAuthorize another account passes",
              own_preflight(authorize="bob") == "tesSUCCESS"))
    add(check("preflight_credential_array_empty",
              "empty credential array -> temARRAY_EMPTY",
              own_preflight(authorize_credentials=[])
              == "temARRAY_EMPTY"
              and own_preflight(unauthorize_credentials=[])
              == "temARRAY_EMPTY"))
    add(check("preflight_credential_array_too_large",
              "9 credential entries -> temARRAY_TOO_LARGE; 8 pass",
              own_preflight(authorize_credentials=[
                  ("issuer1", "t%d" % i) for i in range(9)])
              == "temARRAY_TOO_LARGE"
              and own_preflight(authorize_credentials=[
                  ("issuer1", "t%d" % i) for i in range(8)])
              == "tesSUCCESS"))
    add(check("preflight_credential_zero_issuer_invalid_account",
              "credential with zero issuer -> temINVALID_ACCOUNT_ID",
              own_preflight(authorize_credentials=[("", "kyc")])
              == "temINVALID_ACCOUNT_ID"))
    add(check("preflight_credential_empty_type_malformed",
              "credential with empty type -> temMALFORMED",
              own_preflight(authorize_credentials=[("issuer1", "")])
              == "temMALFORMED"))
    add(check("preflight_credential_type_too_long_malformed",
              "credential type of 65 bytes -> temMALFORMED; 64 pass",
              own_preflight(authorize_credentials=[
                  ("issuer1", "x" * 65)]) == "temMALFORMED"
              and own_preflight(authorize_credentials=[
                  ("issuer1", "x" * 64)]) == "tesSUCCESS"))
    add(check("preflight_credential_duplicate_pair_malformed",
              "duplicate (issuer, type) pair -> temMALFORMED; same "
              "issuer different type passes",
              own_preflight(authorize_credentials=[
                  ("issuer1", "kyc"), ("issuer1", "kyc")])
              == "temMALFORMED"
              and own_preflight(authorize_credentials=[
                  ("issuer1", "kyc"), ("issuer1", "vip")])
              == "tesSUCCESS"))
    add(check("preflight_unauthorize_credentials_shape_checked",
              "checkArray applies to sfUnauthorizeCredentials too",
              own_preflight(unauthorize_credentials=[
                  ("issuer1", "kyc"), ("issuer1", "kyc")])
              == "temMALFORMED"
              and own_preflight(unauthorize_credentials=CRED2)
              == "tesSUCCESS"))

    # Preclaim.
    add(check("preclaim_authorize_target_missing_no_target",
              "sfAuthorize account absent from ledger -> tecNO_TARGET",
              preclaim(authorize="ghost") == "tecNO_TARGET"))
    add(check("preclaim_authorize_duplicate_entry",
              "preauth entry already exists -> tecDUPLICATE",
              preclaim(authorize="bob",
                       existing_entries={("account", "bob")})
              == "tecDUPLICATE"))
    add(check("preclaim_authorize_new_entry_passes",
              "target exists, no entry yet -> tesSUCCESS",
              preclaim(authorize="bob") == "tesSUCCESS"))
    add(check("preclaim_unauthorize_missing_entry_no_entry",
              "unauthorize with no entry -> tecNO_ENTRY, even if the "
              "target account does not exist (no target check here)",
              preclaim(unauthorize="bob") == "tecNO_ENTRY"
              and preclaim(unauthorize="ghost") == "tecNO_ENTRY"))
    add(check("preclaim_unauthorize_existing_entry_passes",
              "unauthorize with entry present -> tesSUCCESS",
              preclaim(unauthorize="bob",
                       existing_entries={("account", "bob")})
              == "tesSUCCESS"))
    add(check("preclaim_authorize_credentials_issuer_missing",
              "credential issuer absent -> tecNO_ISSUER",
              preclaim(authorize_credentials=[("ghost", "kyc")])
              == "tecNO_ISSUER"))
    add(check("preclaim_authorize_credentials_second_issuer_missing",
              "issuer check runs per entry in array order: a later "
              "missing issuer still fails",
              preclaim(authorize_credentials=[
                  ("issuer1", "kyc"), ("ghost", "vip")])
              == "tecNO_ISSUER"))
    add(check("preclaim_authorize_credentials_duplicate_entry",
              "credential-set entry already exists -> tecDUPLICATE "
              "(set identity, order-insensitive)",
              preclaim(authorize_credentials=list(reversed(CRED2)),
                       existing_entries={
                           ("credentials", frozenset(CRED2))})
              == "tecDUPLICATE"))
    add(check("preclaim_authorize_credentials_new_passes",
              "issuers exist, no entry -> tesSUCCESS; the credential "
              "itself need not exist, only its issuer account",
              preclaim(authorize_credentials=CRED2) == "tesSUCCESS"))
    add(check("preclaim_unauthorize_credentials_missing_no_entry",
              "unauthorize-credentials with no matching entry -> "
              "tecNO_ENTRY; no issuer existence check on this path",
              preclaim(unauthorize_credentials=CRED1) == "tecNO_ENTRY"
              and preclaim(unauthorize_credentials=[("ghost", "kyc")])
              == "tecNO_ENTRY"))
    add(check("preclaim_unauthorize_credentials_existing_passes",
              "unauthorize-credentials with entry -> tesSUCCESS",
              preclaim(unauthorize_credentials=CRED1,
                       existing_entries={
                           ("credentials", frozenset(CRED1))})
              == "tesSUCCESS"))

    # doApply: authorize paths.
    add(check("apply_authorize_creates_entry_owner_plus1",
              "authorize: insert entry, owner-dir node, owner count "
              "+1, in that order",
              do_apply(authorize="bob")[0] == "tesSUCCESS"
              and do_apply(authorize="bob")[1]
              == ("insert_entry", "dir_insert_owner_node",
                  "owner_count_plus_1")
              and do_apply(authorize="bob")[2]["owner_count_delta"]
              == 1))
    add(check("apply_authorize_reserve_exact_prior_balance_passes",
              "prior balance equal to accountReserve(ownerCount+1) "
              "passes: fee may dip into reserve",
              do_apply(authorize="bob", prior_balance=200, reserve=200)
              [0] == "tesSUCCESS"))
    add(check("apply_authorize_reserve_below_insufficient",
              "prior balance one below reserve -> "
              "tecINSUFFICIENT_RESERVE, no entry created",
              do_apply(authorize="bob", prior_balance=199, reserve=200)
              [0] == "tecINSUFFICIENT_RESERVE"
              and do_apply(authorize="bob", prior_balance=199,
                           reserve=200)[2]["entry_created"] is False))
    add(check("apply_authorize_owner_missing_internal",
              "owner account entry absent at apply -> tefINTERNAL "
              "before the reserve check",
              do_apply(authorize="bob", owner_present=False,
                       prior_balance=0)[0] == "tefINTERNAL"))
    add(check("apply_authorize_dir_full_after_insert",
              "owner-dir insert failure -> tecDIR_FULL after the "
              "entry insert effect, owner count unchanged",
              do_apply(authorize="bob", dir_insert_ok=False)[0]
              == "tecDIR_FULL"
              and do_apply(authorize="bob", dir_insert_ok=False)[1]
              == ("insert_entry",)
              and do_apply(authorize="bob", dir_insert_ok=False)[2]
              ["owner_count_delta"] == 0))
    add(check("apply_authorize_credentials_sorted_stored",
              "credential entry stores the array sorted by (issuer, "
              "type) regardless of transaction order",
              do_apply(authorize_credentials=list(reversed(CRED2)))[2]
              ["stored_credentials"] == tuple(sorted(CRED2))))
    add(check("apply_authorize_credentials_reserve_checked",
              "credential authorize has the same reserve gate as "
              "account authorize",
              do_apply(authorize_credentials=CRED1, prior_balance=199,
                       reserve=200)[0] == "tecINSUFFICIENT_RESERVE"
              and do_apply(authorize_credentials=CRED1,
                           prior_balance=200, reserve=200)[0]
              == "tesSUCCESS"))
    add(check("apply_authorize_credentials_dir_full",
              "credential authorize dir failure -> tecDIR_FULL",
              do_apply(authorize_credentials=CRED1,
                       dir_insert_ok=False)[0] == "tecDIR_FULL"))

    # doApply: unauthorize / removeFromLedger.
    add(check("apply_unauthorize_removes_entry_owner_minus1",
              "unauthorize: dir removal, owner count -1, erase last",
              do_apply(unauthorize="bob")[0] == "tesSUCCESS"
              and do_apply(unauthorize="bob")[1]
              == ("remove_owner_dir", "owner_count_minus_1",
                  "erase_entry")
              and do_apply(unauthorize="bob")[2]["erased"] is True))
    add(check("apply_unauthorize_credentials_removes_entry",
              "unauthorize-credentials uses the same removal helper",
              do_apply(unauthorize_credentials=CRED1)[0]
              == "tesSUCCESS"
              and do_apply(unauthorize_credentials=CRED1)[2]
              ["owner_count_delta"] == -1))
    add(check("remove_missing_entry_no_entry",
              "removeFromLedger on absent entry -> tecNO_ENTRY "
              "(reachable via DeleteAccount path, not preclaim)",
              remove_from_ledger(entry_present=False)
              == ("tecNO_ENTRY", (), 0, False)))
    add(check("remove_dir_failure_bad_ledger_no_erase",
              "owner-dir removal failure -> tefBAD_LEDGER, no owner "
              "count change, no erase",
              remove_from_ledger(dir_remove_ok=False)
              == ("tefBAD_LEDGER", (), 0, False)))
    add(check("remove_owner_missing_internal_after_dir",
              "owner absent after dir removal -> tefINTERNAL with "
              "the dir effect already recorded, entry not erased",
              remove_from_ledger(owner_present=False)
              == ("tefINTERNAL", ("remove_owner_dir",), 0, False)))
    add(check("apply_no_operation_fallthrough_unreachable",
              "doApply with no operation field falls through to "
              "tesSUCCESS in-function; preflight makes it unreachable",
              do_apply()[0] == "tesSUCCESS"
              and own_preflight() == "temMALFORMED"))

    # Full flow ordering.
    add(check("flow_precedence_chain",
              "format before type gate before extra-features before "
              "flags before own preflight before generic preclaim "
              "before own preclaim before doApply",
              apply_flow(present_fields=ALL_REQUIRED - {"sfAccount"},
                         feature_deposit_preauth=False)[0]
              == "format_rejected"
              and apply_flow(authorize_credentials=CRED1,
                             feature_deposit_preauth=False,
                             feature_credentials=False)[0]
              == "temDISABLED"
              and apply_flow(authorize="bob", flags=1)[0]
              == "temINVALID_FLAG"
              and apply_flow(authorize="alice", flags=0,
                             generic_preclaim="terPRE_SEQ")[0]
              == "temCANNOT_PREAUTH_SELF"
              and apply_flow(authorize="ghost",
                             generic_preclaim="terPRE_SEQ")[0]
              == "terPRE_SEQ"
              and apply_flow(authorize="ghost", prior_balance=0)[0]
              == "tecNO_TARGET"))
    add(check("flow_full_success_authorize",
              "valid authorize end to end: tesSUCCESS, entry "
              "created, owner count +1",
              apply_flow(authorize="bob")[0] == "tesSUCCESS"
              and apply_flow(authorize="bob")[2]["entry_created"]
              is True))
    add(check("flow_full_success_unauthorize_credentials",
              "valid unauthorize-credentials end to end: "
              "tesSUCCESS, erased, owner count -1",
              apply_flow(unauthorize_credentials=CRED1,
                         existing_entries={
                             ("credentials", frozenset(CRED1))})[0]
              == "tesSUCCESS"
              and apply_flow(unauthorize_credentials=CRED1,
                             existing_entries={
                                 ("credentials", frozenset(CRED1))})[2]
              ["erased"] is True))

    return cases


def main():
    results = run_cases()
    passed = sum(1 for r in results if r["pass"])
    total = len(results)
    compact = json.dumps(results, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(compact.encode("utf-8")).hexdigest()
    payload = {
        "pin": PIN,
        "passed": passed,
        "total": total,
        "overall_pass": passed == total,
        "digest": digest,
        "cases": results,
    }
    sys.stdout.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
    if passed == total:
        sys.stderr.write(
            "HARNESS PASS: %d/%d cases passed\n" % (passed, total))
    else:
        sys.stderr.write(
            "HARNESS FAIL: %d/%d cases passed\n" % (passed, total))
    sys.stderr.write("digest: %s\n" % digest)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
