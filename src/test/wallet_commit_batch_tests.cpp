// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license.
//
// Regression coverage for the sendtoaddress commit-path batching change
// (perf/sendtoaddress-txlat):
//   (a) CWalletTx::WriteToDisk(CWalletDB*) and
//       CWallet::AddToWallet(wtx, CWalletDB*) must persist the same wallet
//       records through a shared, long-lived CWalletDB handle (one
//       txn_checkpoint per commit scope) and through the legacy per-call
//       private handle.
//   (b) CWalletTx::IsTrusted(int resolvedDepth) and the inlined
//       AvailableCoins maturity formula must agree exactly with the
//       original per-call resolution for the same tx/lock scope.
//
// The records keep their exact WriteTx serialization; only the number of
// BDB log flushes around them changes. The production byte-for-byte proof
// for the full commit sequence lives in the bench harness
// (compare_records.py: byte-identical db_dump of wallet.dat on a frozen
// clock for the identical op sequence, shared-handle binary vs baseline).

#include <boost/test/unit_test.hpp>

#include "../wallet.h"
#include "../walletdb.h"
#include "../main.h"
#include "../util.h"
#include "../init.h"

#include <string>
#include <vector>

BOOST_AUTO_TEST_SUITE(wallet_commit_batch_tests)

namespace {

static uint256 HexU256(const char* psz)
{
    uint256 h;
    h.SetHex(psz);
    return h;
}

CTransaction MakeRawTx(const uint256& spentPrev)
{
    CTransaction tx;
    tx.nVersion = 1;
    tx.nTime = 1600000000;
    CTxIn in;
    in.prevout = COutPoint(spentPrev, 0);
    in.nSequence = 0xffffffff;
    tx.vin.push_back(in);
    CTxOut out;
    out.nValue = 500000000LL;
    out.scriptPubKey = CScript() << OP_0 << OP_1;
    tx.vout.push_back(out);
    return tx;
}

bool SameRecord(const CWalletTx& a, const CWalletTx& b)
{
    if (a.GetHash() != b.GetHash()) return false;
    if (a.vin != b.vin) return false;
    if (a.vout != b.vout) return false;
    if (a.nTime != b.nTime) return false;
    if (a.nTimeReceived != b.nTimeReceived) return false;
    if (a.nTimeSmart != b.nTimeSmart) return false;
    if (a.nOrderPos != b.nOrderPos) return false;
    if (a.fFromMe != b.fFromMe) return false;
    if (a.strFromAccount != b.strFromAccount) return false;
    if (a.vfSpent != b.vfSpent) return false;
    if (a.mapValue != b.mapValue) return false;
    if (a.hashBlock != b.hashBlock) return false;
    if (a.nIndex != b.nIndex) return false;
    return true;
}

const char* WALLET_FILE = "wallet.dat";

} // anon namespace

// One shared handle for the whole commit scope must produce exactly the same
// wallet records that per-call private handles produce, and the record must
// be complete as soon as the handle is closed.
BOOST_AUTO_TEST_CASE(batched_commit_records_match_legacy_path)
{
    BOOST_REQUIRE(pwalletMain != NULL);

    const uint256 prevA(HexU256("74a1f74a9319a53d0be03a252588415a741f1c057a1dcd20b4cddf83b7fb23c3"));
    const uint256 prevB(HexU256("6cbf6a2b1b8a2c2e8e444b52a8001ac58493f70df68f7511e0151f0d47b9fc8f"));

    // Legacy path: insertion through the default private-handle writes.
    CWalletTx legacy(pwalletMain, MakeRawTx(prevA));
    legacy.mapValue["comment"] = "legacy";
    legacy.strFromAccount = "acc";
    BOOST_CHECK(pwalletMain->AddToWallet(legacy));
    const CWalletTx& inWalletLegacy = pwalletMain->mapWallet[legacy.GetHash()];
    CWalletTx storedLegacy;
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        BOOST_CHECK(wdb.ReadTx(legacy.GetHash(), storedLegacy));
    }
    BOOST_CHECK(SameRecord(storedLegacy, inWalletLegacy));
    BOOST_CHECK_EQUAL(storedLegacy.mapValue["comment"], "legacy");

    // Batched path: ONE writable handle stays open for the whole commit
    // scope, as CommitTransaction now does, and is handed both to
    // AddToWallet (new-tx record) and to the per-input WriteToDisk calls
    // (spend-marker updates on the input records).
    CWalletTx batched(pwalletMain, MakeRawTx(prevB));
    batched.mapValue["comment"] = "shared";
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        BOOST_CHECK(pwalletMain->AddToWallet(batched, &wdb));

        // Per-input spend marker written through the shared handle (this is
        // the repeated per-input call the fix removes the per-call
        // checkpoint from).
        CWalletTx& inWalletShared = pwalletMain->mapWallet[legacy.GetHash()];
        inWalletShared.MarkSpent(0);
        BOOST_CHECK(inWalletShared.WriteToDisk(&wdb));

        CWalletTx storedShared;
        BOOST_CHECK(wdb.ReadTx(batched.GetHash(), storedShared));
        const CWalletTx& inWalletBatched = pwalletMain->mapWallet[batched.GetHash()];
        BOOST_CHECK(SameRecord(storedShared, inWalletBatched));
        BOOST_CHECK_EQUAL(storedShared.mapValue["comment"], "shared");

        // Spent-marker record read back under the SAME open shared handle.
        CWalletTx storedSpent;
        BOOST_CHECK(wdb.ReadTx(legacy.GetHash(), storedSpent));
        BOOST_CHECK(SameRecord(storedSpent, inWalletShared));
        BOOST_CHECK(storedSpent.vfSpent.size() > 0 && storedSpent.vfSpent[0]);
    }
    // After the shared handle is gone, both records are complete and visible
    // through a fresh handle.
    CWalletTx movedBackShared;
    CWalletTx movedBackLegacy;
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        BOOST_CHECK(wdb.ReadTx(batched.GetHash(), movedBackShared));
        BOOST_CHECK(wdb.ReadTx(legacy.GetHash(), movedBackLegacy));
    }
    BOOST_CHECK(SameRecord(movedBackShared, pwalletMain->mapWallet[batched.GetHash()]));
    BOOST_CHECK_EQUAL(movedBackShared.mapValue["comment"], "shared");
    BOOST_CHECK(SameRecord(movedBackLegacy, pwalletMain->mapWallet[legacy.GetHash()]));
    BOOST_CHECK(movedBackLegacy.vfSpent.size() > 0 && movedBackLegacy.vfSpent[0]);

    // The legacy NULL-handle call still works next to the shared path.
    CWalletTx& inWalletShared2 = pwalletMain->mapWallet[batched.GetHash()];
    BOOST_CHECK(inWalletShared2.WriteToDisk());
    CWalletTx afterLegacy;
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        BOOST_CHECK(wdb.ReadTx(batched.GetHash(), afterLegacy));
    }
    BOOST_CHECK(SameRecord(afterLegacy, inWalletShared2));
}

// Commit-scope atomicity regression: when AddToWallet opens the durable
// transaction for the caller (CommitTransaction), aborting that transaction
// must discard the new tx record too; committing it must persist the record.
BOOST_AUTO_TEST_CASE(commit_scope_abort_and_commit_cover_new_tx_record)
{
    BOOST_REQUIRE(pwalletMain != NULL);

    const uint256 prevAbort(HexU256("31b7c0f5b6b5c1a2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f50617283940"));
    CWalletTx aborted(pwalletMain, MakeRawTx(prevAbort));
    aborted.mapValue["comment"] = "abort-scope";
    bool started = false;
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        BOOST_CHECK(pwalletMain->AddToWallet(aborted, &wdb, &started));
        BOOST_CHECK(started);
        BOOST_CHECK(wdb.TxnAbort());
        CWalletTx notThere;
        BOOST_CHECK(!wdb.ReadTx(aborted.GetHash(), notThere));
    }
    pwalletMain->mapWallet.erase(aborted.GetHash());
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        CWalletTx notThere;
        BOOST_CHECK(!wdb.ReadTx(aborted.GetHash(), notThere));
    }

    const uint256 prevCommit(HexU256("42c8d1a6c7c6d2b3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f50617283940"));
    CWalletTx committed(pwalletMain, MakeRawTx(prevCommit));
    committed.mapValue["comment"] = "commit-scope";
    started = false;
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        BOOST_CHECK(pwalletMain->AddToWallet(committed, &wdb, &started));
        BOOST_CHECK(started);
        BOOST_CHECK(wdb.TxnCommit());
    }
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        CWalletTx there;
        BOOST_CHECK(wdb.ReadTx(committed.GetHash(), there));
        BOOST_CHECK_EQUAL(there.mapValue["comment"], "commit-scope");
    }
}

// A commit scope must cover not only the new tx record but also the spent
// marks WalletUpdateSpent writes for its inputs: abort must roll both back,
// commit must persist both.
BOOST_AUTO_TEST_CASE(commit_scope_covers_spent_marks_on_abort_and_commit)
{
    BOOST_REQUIRE(pwalletMain != NULL);
    LOCK(pwalletMain->cs_wallet);

    const uint256 prevAbortParent(HexU256("51d4a2b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819"));
    CKey testKey;
    testKey.MakeNewKey(true);
    CScript parentScript;
    parentScript.SetDestination(testKey.GetPubKey().GetID());
    BOOST_REQUIRE(pwalletMain->AddKey(testKey));
    CTransaction parentAbortTx = MakeRawTx(prevAbortParent);
    parentAbortTx.vout[0].scriptPubKey = parentScript;
    CWalletTx parentAbort(pwalletMain, parentAbortTx);
    parentAbort.mapValue["comment"] = "spent-parent-abort";
    BOOST_CHECK(pwalletMain->AddToWallet(parentAbort));

    CTransaction spendAbortTx = MakeRawTx(parentAbort.GetHash());
    CWalletTx spendAbort(pwalletMain, spendAbortTx);
    spendAbort.mapValue["comment"] = "spent-child-abort";
    bool started = false;
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        BOOST_CHECK(pwalletMain->AddToWallet(spendAbort, &wdb, &started));
        BOOST_CHECK(started);
        BOOST_CHECK(pwalletMain->mapWallet[parentAbort.GetHash()].IsSpent(0));
        BOOST_CHECK(wdb.TxnAbort());
        CWalletTx notThere;
        CWalletTx parentOnDisk;
        BOOST_CHECK(!wdb.ReadTx(spendAbort.GetHash(), notThere));
        BOOST_CHECK(wdb.ReadTx(parentAbort.GetHash(), parentOnDisk));
        BOOST_CHECK(!parentOnDisk.IsSpent(0));
    }
    pwalletMain->mapWallet.erase(spendAbort.GetHash());
    pwalletMain->mapWallet[parentAbort.GetHash()].MarkUnspent(0);

    const uint256 prevCommitParent(HexU256("62e5b3c8d9eaf1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819aa"));
    CTransaction parentCommitTx = MakeRawTx(prevCommitParent);
    parentCommitTx.vout[0].scriptPubKey = parentScript;
    CWalletTx parentCommit(pwalletMain, parentCommitTx);
    parentCommit.mapValue["comment"] = "spent-parent-commit";
    BOOST_CHECK(pwalletMain->AddToWallet(parentCommit));

    CWalletTx spendCommit(pwalletMain, MakeRawTx(parentCommit.GetHash()));
    spendCommit.mapValue["comment"] = "spent-child-commit";
    started = false;
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        BOOST_CHECK(pwalletMain->AddToWallet(spendCommit, &wdb, &started));
        BOOST_CHECK(started);
        BOOST_CHECK(pwalletMain->mapWallet[parentCommit.GetHash()].IsSpent(0));
        BOOST_CHECK(wdb.TxnCommit());
    }
    {
        CWalletDB wdb(WALLET_FILE, "r+");
        CWalletTx childOnDisk;
        CWalletTx parentOnDisk;
        BOOST_CHECK(wdb.ReadTx(spendCommit.GetHash(), childOnDisk));
        BOOST_CHECK(wdb.ReadTx(parentCommit.GetHash(), parentOnDisk));
        BOOST_CHECK_EQUAL(childOnDisk.mapValue["comment"], "spent-child-commit");
        BOOST_CHECK(parentOnDisk.IsSpent(0));
    }
}

// CWalletTx::IsTrusted(nDepth) is IsTrusted() with the depth the caller
// resolved in the same lock: the two must agree for any wallet tx, and the
// maturity formula inlined into AvailableCoins must agree with
// CMerkleTx::GetBlocksToMaturity() for the same resolved depth.
BOOST_AUTO_TEST_CASE(istrusted_depth_overload_and_maturity_agree)
{
    BOOST_REQUIRE(pwalletMain != NULL);
    const uint256 prevC(HexU256("0000a2b1b8a2c2e8e444b52a8001ac58493f70df68f7511e0151f0d47b9fc8f"));

    // plain spend of our own record (not coinbase, not coinstake)
    CWalletTx wtx(pwalletMain, MakeRawTx(prevC));
    wtx.mapValue["comment"] = "trusted-eq";
    BOOST_CHECK(pwalletMain->AddToWallet(wtx));

    // coinbase-shaped record exercises the maturity formula
    CTransaction cb = MakeRawTx(prevC);
    cb.vin[0].prevout = COutPoint(); // null prevout == coinbase
    CWalletTx cbtx(pwalletMain, cb);
    cbtx.mapValue["comment"] = "maturity-eq";
    BOOST_CHECK(pwalletMain->AddToWallet(cbtx));

    LOCK2(cs_main, pwalletMain->cs_wallet);
    for (size_t i = 0; i < 2; ++i)
    {
        const uint256& h = (i == 0) ? wtx.GetHash() : cbtx.GetHash();
        CWalletTx& w = pwalletMain->mapWallet[h];
        const int nDepth = w.GetDepthInMainChain();
        BOOST_CHECK_EQUAL(w.IsTrusted(), w.IsTrusted(nDepth));

        const int nWalletMaturity = fRegTest ? nCoinbaseMaturity : nCoinbaseMaturity + 10;
        const int nBlocksToMaturity = ((w.IsCoinBase() || w.IsCoinStake()))
            ? std::max(0, nWalletMaturity - nDepth) : 0;
        BOOST_CHECK_EQUAL(w.GetBlocksToMaturity(), nBlocksToMaturity);
    }
    // Sanity: the coinbase member really does hit the formula branch.
    CWalletTx& wCb = pwalletMain->mapWallet[cbtx.GetHash()];
    BOOST_CHECK(wCb.IsCoinBase());
}

BOOST_AUTO_TEST_SUITE_END()
