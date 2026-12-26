#!/usr/bin/env bash
# Anchors-only check: this script verifies that the pinned upstream commit
# exists and that the source anchors cited in REPORT.md are present at that
# commit. It does not build or execute upstream code and does not verify
# behaviour beyond the presence of those anchors.
set -euo pipefail

PIN="0085a1ff885d6a446369cf73a4430f75af22be55"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

git init -q "$WORK/repo"
git -C "$WORK/repo" remote add origin https://github.com/postfiatorg/postfiatd.git
git -C "$WORK/repo" fetch -q --depth 1 origin "$PIN"
git -C "$WORK/repo" checkout -q FETCH_HEAD

HEAD="$(git -C "$WORK/repo" rev-parse HEAD)"
if [ "$HEAD" != "$PIN" ]; then
  echo "PIN MISMATCH: HEAD=$HEAD expected=$PIN" >&2
  exit 1
fi
echo "PIN VERIFIED: $PIN"

cd "$WORK/repo"
grep -n "DepositPreauth::checkExtraFeatures" src/xrpld/app/tx/detail/DepositPreauth.cpp
grep -n "DepositPreauth::preflight" src/xrpld/app/tx/detail/DepositPreauth.cpp
grep -n "DepositPreauth::preclaim" src/xrpld/app/tx/detail/DepositPreauth.cpp
grep -n "DepositPreauth::doApply" src/xrpld/app/tx/detail/DepositPreauth.cpp
grep -n "DepositPreauth::removeFromLedger" src/xrpld/app/tx/detail/DepositPreauth.cpp
grep -n "temCANNOT_PREAUTH_SELF" src/xrpld/app/tx/detail/DepositPreauth.cpp
grep -n "credentials::checkArray" src/xrpld/app/tx/detail/DepositPreauth.cpp
grep -n "tecINSUFFICIENT_RESERVE" src/xrpld/app/tx/detail/DepositPreauth.cpp
grep -n "ttDEPOSIT_PREAUTH, 19" include/xrpl/protocol/detail/transactions.macro
grep -n "sfAuthorizeCredentials, soeOPTIONAL" include/xrpl/protocol/detail/transactions.macro
grep -n "ltDEPOSIT_PREAUTH, 0x0070" include/xrpl/protocol/detail/ledger_entries.macro
grep -n "sfAuthorize,                ACCOUNT,    5" include/xrpl/protocol/detail/sfields.macro

echo "UPSTREAM PIN CHECK PASS"
