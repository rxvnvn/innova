// Regression tests for the fee-retry coin-pool change.
//
// Contract under test:
//   1. CreateTransaction builds the eligible-coin pool EXACTLY ONCE, no matter
//      how many fee-retry iterations the sizing loop needs.
//   2. Each CreateTransaction call performs its own pool build, so a changed
//      chain/wallet state is always re-read (the memoisation is call-local and
//      cannot return a stale depth).
//   3. Selection remains correct: no duplicate inputs, and inputs == amount +
//      fee + change.

#include <boost/test/unit_test.hpp>
#include <set>

#include "coincontrol.h"
#include "main.h"
#include "wallet.h"

BOOST_AUTO_TEST_SUITE(fee_retry_pool_tests)

namespace
{
class ScopedMerkleRoot2
{
public:
    ScopedMerkleRoot2(CBlockIndex* indexIn, const uint256& root)
        : index(indexIn), originalRoot(indexIn->hashMerkleRoot)
    {
        LOCK(cs_main);
        index->hashMerkleRoot = root;
    }
    ~ScopedMerkleRoot2()
    {
        LOCK(cs_main);
        index->hashMerkleRoot = originalRoot;
    }
private:
    CBlockIndex* index;
    uint256 originalRoot;
};

// Builds `count` spendable wallet transactions of `value` each, all mined into
// the current best block, and returns the wallet owner script.
CScript SeedWallet(CWallet& wallet, CBlock& block, unsigned int count, int64_t value)
{
    CKey key;
    key.MakeNewKey(true);
    {
        LOCK(wallet.cs_wallet);
        BOOST_REQUIRE(wallet.AddKey(key));
    }
    CScript script;
    script.SetDestination(key.GetPubKey().GetID());

    for (unsigned int i = 0; i < count; ++i)
    {
        CTransaction tx;
        tx.nTime = pindexBest->GetBlockTime();
        tx.vin.push_back(CTxIn(COutPoint(uint256(i + 0x1000), 0)));
        tx.vout.push_back(CTxOut(value, script));
        block.vtx.push_back(tx);
    }
    block.hashMerkleRoot = block.BuildMerkleTree();
    return script;
}

void AttachBlockTxs(CWallet& wallet, const CBlock& block)
{
    for (unsigned int i = 0; i < block.vtx.size(); ++i)
    {
        CWalletTx wtx(&wallet, block.vtx[i]);
        wtx.hashBlock = pindexBest->GetBlockHash();
        wtx.nIndex = i;
        wtx.vMerkleBranch = const_cast<CBlock&>(block).GetMerkleBranch(i);
        const uint256 hash = wtx.GetHash();
        wallet.mapWallet[hash] = wtx;
        wallet.mapWallet[hash].BindWallet(&wallet);
    }
}
}

BOOST_AUTO_TEST_CASE(pool_built_once_across_fee_retries)
{
    BOOST_REQUIRE(pindexBest != NULL);

    CWallet wallet;
    CBlock block;
    const unsigned int COIN_COUNT = 400;
    const int64_t COIN_VALUE = 2 * COIN; // 2 INN each -> many inputs per send
    CScript script = SeedWallet(wallet, block, COIN_COUNT, COIN_VALUE);
    ScopedMerkleRoot2 merkleRoot(pindexBest, block.hashMerkleRoot);
    AttachBlockTxs(wallet, block);

    std::vector<std::pair<CScript, int64_t> > recipients;
    recipients.push_back(std::make_pair(script, 300 * COIN)); // needs ~150 inputs

    CWalletTx wtx(&wallet);
    CReserveKey reserveKey(&wallet);
    int64_t fee = 0;
    int32_t changePos = -1;
    std::string reason;

    std::vector<COutput> avail;
    wallet.AvailableCoins(avail, true, NULL);
    BOOST_REQUIRE_MESSAGE(avail.size() >= 150, "avail=" + std::to_string(avail.size()));
    const int64_t before = CWallet::GetAvailableCoinsCallCount();
    const bool ok = wallet.CreateTransaction(recipients, wtx, reserveKey, fee, changePos,
                                           NULL, &script, &reason);
    printf("[test] avail=%zu ok=%d reason='%s' fee=%lld vin=%zu vout=%zu\n",
           avail.size(), (int)ok, reason.c_str(), (long long)fee,
           wtx.vin.size(), wtx.vout.size());
    BOOST_REQUIRE_MESSAGE(ok, "reason=" + reason);
    const int64_t passes = CWallet::GetAvailableCoinsCallCount() - before;

    BOOST_CHECK_EQUAL(reason, "");
    BOOST_CHECK_GT(wtx.vin.size(), 100U);
    // The whole point: one pool build for the entire call, retries included.
    BOOST_CHECK_EQUAL(passes, 1);

    // No duplicate inputs.
    std::set<COutPoint> unique;
    for (size_t i = 0; i < wtx.vin.size(); ++i)
        unique.insert(wtx.vin[i].prevout);
    BOOST_CHECK_EQUAL(unique.size(), wtx.vin.size());

    // Conservation: inputs == recipient + fee + change.
    int64_t in = 0;
    for (size_t i = 0; i < wtx.vin.size(); ++i)
        in += wallet.mapWallet[wtx.vin[i].prevout.hash].vout[wtx.vin[i].prevout.n].nValue;
    int64_t out = 0;
    for (size_t i = 0; i < wtx.vout.size(); ++i)
        out += wtx.vout[i].nValue;
    BOOST_CHECK_EQUAL(in, out);
    BOOST_CHECK_EQUAL(out, 300 * COIN + fee + (changePos >= 0 ? wtx.vout[changePos].nValue : 0));

    LOCK(wallet.cs_wallet);
    wallet.UnlockReservedCoins(wtx);
}

BOOST_AUTO_TEST_CASE(each_call_rebuilds_pool_so_no_stale_memo)
{
    BOOST_REQUIRE(pindexBest != NULL);

    CWallet wallet;
    CBlock block;
    const unsigned int COIN_COUNT = 50;
    const int64_t COIN_VALUE = 2 * COIN;
    CScript script = SeedWallet(wallet, block, COIN_COUNT, COIN_VALUE);
    ScopedMerkleRoot2 merkleRoot(pindexBest, block.hashMerkleRoot);
    AttachBlockTxs(wallet, block);

    std::vector<std::pair<CScript, int64_t> > recipients;
    recipients.push_back(std::make_pair(script, COIN));

    for (int call = 0; call < 2; ++call)
    {
        CWalletTx wtx(&wallet);
        CReserveKey reserveKey(&wallet);
        int64_t fee = 0;
        int32_t changePos = -1;
        std::string reason;
        const int64_t before = CWallet::GetAvailableCoinsCallCount();
        BOOST_REQUIRE_MESSAGE(wallet.CreateTransaction(recipients, wtx, reserveKey, fee, changePos,
                                               NULL, &script, &reason), "reason=" + reason);
        // A fresh pass per call: nothing is cached across calls, so a tip or
        // wallet change between calls is always observed.
        BOOST_CHECK_EQUAL(CWallet::GetAvailableCoinsCallCount() - before, 1);
        LOCK(wallet.cs_wallet);
        wallet.UnlockReservedCoins(wtx);
    }
}

BOOST_AUTO_TEST_SUITE_END()
