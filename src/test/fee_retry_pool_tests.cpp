// Regression tests for the fee-retry coin-pool change.
//
// Contract under test:
//   1. CreateTransaction builds the eligible-coin pool EXACTLY ONCE, no matter
//      how many fee-retry iterations the sizing loop needs.
//   2. Each CreateTransaction call performs its own pool build, so a changed
//      chain/wallet state is always re-read (the memoisation is call-local and
//      cannot return a stale depth).
//   3. Selection remains correct: no duplicate inputs, and inputs == amount +
//      fee + change; reservations are rolled back on failure and released on
//      retry.
//
// Chain fixture: production authoritative mode. A real regtest PoW block whose
// coinbase carries the wallet UTXOs is connected through ProcessBlock, a real
// Block Index V2 generation is built from that active chain and the production
// staking navigator is retained. Depth/UTXO answers therefore come from the
// same authority path production uses (g_fAuthoritativeStartup == true), not
// from a legacy mapBlockIndex shortcut.

#include <boost/test/unit_test.hpp>
#include <boost/filesystem.hpp>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "coincontrol.h"
#include "main.h"
#include "wallet.h"
#include "miner.h"
#include "blockindex_generation_builder.h"
#include "blockindex_generation_lifecycle.h"
#include "blockindex_shadow_startup.h"
#include "chainstore_context.h"

extern CWallet* pwalletMain;

BOOST_AUTO_TEST_SUITE(fee_retry_pool_tests)

namespace
{

struct ChainFixture
{
    std::map<uint256, CBlockIndex*> savedMap;
    CBlockIndex* savedBest;
    uint256 savedHashBest;
    uint256 savedTrust;
    int savedHeight;
    boost::filesystem::path root;
    bool genSelected;

    ChainFixture()
        : savedBest(pindexBest), savedHashBest(hashBestChain), savedTrust(nBestChainTrust),
          savedHeight(nBestHeight), genSelected(false)
    {
        savedMap = mapBlockIndex;
    }

    ~ChainFixture()
    {
        ClearBlockIndexStakingNavigator();
        pindexBest = savedBest;
        hashBestChain = savedHashBest;
        nBestChainTrust = savedTrust;
        nBestHeight = savedHeight;
        mapBlockIndex = savedMap;
        if (genSelected)
            boost::filesystem::remove_all(
                BlockIndexGenerationManager::GenerationPath(root.string(), 1));
        if (!root.empty())
            boost::filesystem::remove_all(root);
    }
};

// Mine one real regtest PoW block on top of `prev` through the production
// ProcessBlock path. When `coinbaseScript` is given, the block's coinbase is
// split into `nOuts` outputs of `valuePerOut` each, so the wallet gets many
// real UTXOs; otherwise the template coinbase is kept.
CBlockIndex* MineRealBlock(CBlockIndex* prev, CWallet* wallet, const CScript* coinbaseScript,
                           unsigned int nOuts, int64_t valuePerOut, unsigned int tag)
{
    CBlock* b = CreateNewBlock(wallet, false, NULL, NULL);
    if (b == NULL)
        return NULL;
    b->nVersion = 1;
    int64_t nTime = (int64_t)prev->GetBlockTime() + 600;
    if (nTime < (int64_t)prev->GetMedianTimePast() + 1)
        nTime = (int64_t)prev->GetMedianTimePast() + 1;
    b->nTime = (unsigned int)nTime;
    b->hashPrevBlock = *prev->phashBlock;
    b->vtx[0].vin[0].scriptSig = CScript() << (prev->nHeight + 1) << tag;
    if (coinbaseScript != NULL)
    {
        b->vtx[0].vout.clear();
        for (unsigned int i = 0; i < nOuts; ++i)
            b->vtx[0].vout.push_back(CTxOut(valuePerOut, *coinbaseScript));
    }
    b->vtx[0].nTime = b->nTime;
    b->hashMerkleRoot = b->BuildMerkleTree();
    const uint256 target = CBigNum().SetCompact(b->nBits).getuint256();
    while (b->GetHash() > target && b->nNonce < 0xffffffff)
        ++b->nNonce;
    CBlockIndex* out = NULL;
    {
        LOCK(cs_main);
        const uint256 h = b->GetHash();
        if (!(b->CheckBlock(true, true, true) && ProcessBlock(NULL, b)))
        {
            delete b;
            return NULL;
        }
        out = mapBlockIndex.count(h) ? mapBlockIndex[h] : NULL;
        for (size_t i = 0; i < b->vtx.size(); ++i)
            wallet->AddToWalletIfInvolvingMe(b->vtx[i], b, true);
    }
    delete b;
    return out;
}

// Build a V2 generation that mirrors the REAL active chain resident in
// mapBlockIndex (heights 0..tip), then select it.
bool BuildGenerationFromRealChain(CBlockIndex* tip, const boost::filesystem::path& root,
                                  std::string* err)
{
    std::map<int, const CBlockIndex*> byHeight;
    for (std::map<uint256, CBlockIndex*>::const_iterator it = mapBlockIndex.begin();
         it != mapBlockIndex.end(); ++it)
    {
        if (it->second)
            byHeight[it->second->nHeight] = it->second;
    }
    if (byHeight.find(0) == byHeight.end() && pindexGenesisBlock)
        byHeight[0] = pindexGenesisBlock;
    BlockIndexGenerationSource src;
    const uint256 zero(0);
    for (int h = 0; h <= tip->nHeight; ++h)
    {
        std::map<int, const CBlockIndex*>::const_iterator f = byHeight.find(h);
        if (f == byHeight.end())
        {
            *err = strprintf("active chain height discontinuity: height %d is not resident", h);
            return false;
        }
        const CBlockIndex* p = f->second;
        BlockIndexRecord r;
        r.hash = *p->phashBlock;
        r.hashPrev = (h == 0) ? zero : *byHeight[h - 1]->phashBlock;
        r.height = h;
        r.nVersion = p->nVersion;
        r.nTime = p->nTime;
        r.nBits = p->nBits;
        r.nNonce = p->nNonce;
        r.nFlags = p->nFlags;
        r.nFile = p->nFile;
        r.nBlockPos = p->nBlockPos;
        r.hashMerkleRoot = p->hashMerkleRoot;
        r.nMint = p->nMint;
        r.nMoneySupply = p->nMoneySupply;
        r.nStakeModifier = p->nStakeModifier;
        r.hashProof = p->hashProof;
        BlockIndexGenerationSourceRecord q;
        q.hash = r.hash;
        q.record = r;
        src.records.push_back(q);
    }
    if (src.records.empty())
    {
        *err = "empty chain";
        return false;
    }
    src.hashBestChain = *tip->phashBlock;
    src.foundBestChain = true;
    BlockIndexGenerationBuilder builder;
    BlockIndexGenerationStats stats;
    if (!builder.Build(src, (root / BlockIndexGenerationManager::GenerationName(1)).string(),
                       1, &stats, err))
        return false;
    builder.Close();
    if (BlockIndexGenerationManager::SelectGeneration(root.string(), 1, err) !=
        BLOCK_INDEX_LIFECYCLE_OK)
        return false;
    return true;
}

struct WalletKey
{
    CKey key;
    CScript script;
    CPubKey pubkey;

    WalletKey()
    {
        key.MakeNewKey(true);
        pubkey = key.GetPubKey();
        script.SetDestination(pubkey.GetID());
    }
};

// Creates a wallet with the fixture key as default key and mines a real block
// whose coinbase carries `COIN_COUNT` outputs of `COIN_VALUE` for that wallet,
// plus one empty follow-up block so the followed coinbase has depth 2.
struct AuthoritativeWalletFixture
{
    chaintest::ChainStoreContext store;
    ChainFixture chain;
    CWallet wallet;
    WalletKey wk;
    boost::filesystem::path genRoot;
    CBlockIndex* fundingBlock;
    CBlockIndex* tip;
    uint256 fundingTxHash;

    explicit AuthoritativeWalletFixture(unsigned int coinCount, int64_t valuePerOut)
        : fundingBlock(NULL), tip(NULL)
    {
        if (!store.armed)
        {
            fprintf(stderr, "[fixture] store arm failed: %s\n", store.err.c_str());
            return;
        }
        {
            LOCK(wallet.cs_wallet);
            if (!wallet.AddKey(wk.key))
                return;
            wallet.vchDefaultKey = wk.pubkey;
        }
        fundingBlock = MineRealBlock(pindexBest, &wallet, &wk.script, coinCount, valuePerOut, 0x9201);
        if (fundingBlock == NULL)
        {
            fprintf(stderr, "[fixture] funding block mining failed\n");
            return;
        }
        tip = MineRealBlock(fundingBlock, pwalletMain, NULL, 0, 0, 0x9202);
        if (tip == NULL)
        {
            fprintf(stderr, "[fixture] tip block mining failed\n");
            return;
        }
        genRoot = boost::filesystem::temp_directory_path() /
                  boost::filesystem::unique_path("innova-feeretry-gen-%%%%-%%%%");
        boost::filesystem::create_directories(genRoot);
        std::string err;
        if (!BuildGenerationFromRealChain(tip, genRoot, &err))
        {
            fprintf(stderr, "[fixture] gen build failed: %s\n", err.c_str());
            return;
        }
        chain.root = genRoot;
        chain.genSelected = true;
        if (!RetainBlockIndexStakingNavigator(genRoot.string(), &err))
        {
            fprintf(stderr, "[fixture] retain nav failed: %s\n", err.c_str());
            return;
        }
        for (std::map<uint256, CWalletTx>::const_iterator it = wallet.mapWallet.begin();
             it != wallet.mapWallet.end(); ++it)
        {
            if (it->second.vout.size() == coinCount)
            {
                fundingTxHash = it->first;
                break;
            }
        }
        if (fundingTxHash == 0)
            fprintf(stderr, "[fixture] funding tx not found in mapWallet size=%zu\n", wallet.mapWallet.size());
    }

    bool Ready() const
    {
        return store.armed && fundingBlock != NULL && tip != NULL && fundingTxHash != 0 &&
               GetBlockIndexStakingNavigator() != NULL;
    }
};

// One authoritative chain per test process (ChainStoreContext contract): the
// process-global V2 authority and the retained staking navigator are owned for
// the lifetime of the module, so every case below runs against the same real
// chain instead of re-arming a second context over a released authority.
AuthoritativeWalletFixture& SharedFixture()
{
    static AuthoritativeWalletFixture* fx =
        new AuthoritativeWalletFixture(400, 50 * COIN / 400);
    return *fx;
}

} // namespace

BOOST_AUTO_TEST_CASE(pool_built_once_across_fee_retries)
{
    BOOST_REQUIRE_MESSAGE(fRegTest, "regtest required");
    // The point of the fixture: wallet depth comes from authoritative mode.
    BOOST_REQUIRE_MESSAGE(g_fAuthoritativeStartup, "authoritative startup required");
    const unsigned int COIN_COUNT = 400;
    AuthoritativeWalletFixture& fx = SharedFixture();
    BOOST_REQUIRE_MESSAGE(fx.store.armed, fx.store.err);
    BOOST_REQUIRE_MESSAGE(fx.Ready(), "real authoritative chain fixture must be ready");

    CWallet& wallet = fx.wallet;
    const CScript& script = fx.wk.script;

    // Provenance of the fixture: tx in the active chain, depth 2, UTXO visible.
    {
        LOCK(cs_main);
        std::map<uint256, CWalletTx>::const_iterator it = wallet.mapWallet.find(fx.fundingTxHash);
        BOOST_REQUIRE(it != wallet.mapWallet.end());
        const CWalletTx& coinbase = it->second;
        BOOST_CHECK(coinbase.hashBlock == fx.fundingBlock->GetBlockHash());
        BOOST_CHECK_EQUAL(coinbase.GetDepthInMainChain(), 2);
        BOOST_CHECK_EQUAL(coinbase.GetBlocksToMaturity(), 0);
        BOOST_CHECK(coinbase.IsTrusted(2));
    }

    std::vector<COutput> avail;
    wallet.AvailableCoins(avail, true, NULL);
    BOOST_REQUIRE_MESSAGE(avail.size() == COIN_COUNT,
                          "avail=" + std::to_string(avail.size()));
    for (size_t i = 0; i < avail.size(); ++i)
        BOOST_CHECK_EQUAL(avail[i].nDepth, 2);

    std::vector<std::pair<CScript, int64_t> > recipients;
    recipients.push_back(std::make_pair(script, 40 * COIN)); // 40 INN -> >300 inputs

    CWalletTx wtx(&wallet);
    CReserveKey reserveKey(&wallet);
    int64_t fee = 0;
    int32_t changePos = -1;
    std::string reason;

    const int64_t before = CWallet::GetAvailableCoinsCallCount();
    const bool ok = wallet.CreateTransaction(recipients, wtx, reserveKey, fee, changePos,
                                           NULL, &script, &reason);
    printf("[test] avail=%zu ok=%d reason='%s' fee=%lld vin=%zu vout=%zu\n",
           avail.size(), (int)ok, reason.c_str(), (long long)fee,
           wtx.vin.size(), wtx.vout.size());
    BOOST_REQUIRE_MESSAGE(ok, "reason=" + reason);
    const int64_t passes = CWallet::GetAvailableCoinsCallCount() - before;

    BOOST_CHECK_EQUAL(reason, "");
    BOOST_CHECK_GT(wtx.vin.size(), 300U);
    BOOST_CHECK_GT(fee, 0);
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
    BOOST_CHECK_EQUAL(in - out, fee);
    BOOST_CHECK_EQUAL(out, 40 * COIN + (changePos >= 0 ? wtx.vout[changePos].nValue : 0));

    // Reservations exist for the selected inputs and are released on unlock.
    {
        LOCK(wallet.cs_wallet);
        BOOST_CHECK_EQUAL(wallet.setLockedCoins.size(), wtx.vin.size());
        for (size_t i = 0; i < wtx.vin.size(); ++i)
            BOOST_CHECK_EQUAL(wallet.setLockedCoins.count(wtx.vin[i].prevout), 1U);
        wallet.UnlockReservedCoins(wtx);
        BOOST_CHECK_EQUAL(wallet.setLockedCoins.size(), 0U);
    }
}

BOOST_AUTO_TEST_CASE(each_call_rebuilds_pool_so_no_stale_memo)
{
    BOOST_REQUIRE_MESSAGE(fRegTest, "regtest required");
    BOOST_REQUIRE_MESSAGE(g_fAuthoritativeStartup, "authoritative startup required");
    AuthoritativeWalletFixture& fx = SharedFixture();
    BOOST_REQUIRE_MESSAGE(fx.store.armed, fx.store.err);
    BOOST_REQUIRE_MESSAGE(fx.Ready(), "real authoritative chain fixture must be ready");

    CWallet& wallet = fx.wallet;
    const CScript& script = fx.wk.script;

    std::vector<std::pair<CScript, int64_t> > recipients;
    recipients.push_back(std::make_pair(script, COIN));

    for (int call = 0; call < 3; ++call)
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
        const size_t released = wallet.UnlockReservedCoins(wtx);
        BOOST_CHECK_EQUAL(released, wtx.vin.size());
        BOOST_CHECK_EQUAL(wallet.setLockedCoins.size(), 0U);
    }
}

BOOST_AUTO_TEST_CASE(insufficient_balance_rolls_back_reservations_and_rebuilds_pool)
{
    BOOST_REQUIRE_MESSAGE(fRegTest, "regtest required");
    BOOST_REQUIRE_MESSAGE(g_fAuthoritativeStartup, "authoritative startup required");
    AuthoritativeWalletFixture& fx = SharedFixture();
    BOOST_REQUIRE_MESSAGE(fx.store.armed, fx.store.err);
    BOOST_REQUIRE_MESSAGE(fx.Ready(), "real authoritative chain fixture must be ready");

    CWallet& wallet = fx.wallet;
    const CScript& script = fx.wk.script;

    std::vector<std::pair<CScript, int64_t> > tooMuch;
    tooMuch.push_back(std::make_pair(script, 100 * COIN)); // balance is 50 INN

    CWalletTx wtx(&wallet);
    CReserveKey reserveKey(&wallet);
    int64_t fee = 0;
    int32_t changePos = -1;
    std::string reason;
    const int64_t before = CWallet::GetAvailableCoinsCallCount();
    const bool ok = wallet.CreateTransaction(tooMuch, wtx, reserveKey, fee, changePos,
                                             NULL, &script, &reason);
    BOOST_CHECK_EQUAL(ok, false);
    BOOST_CHECK(!reason.empty());
    BOOST_CHECK_EQUAL(CWallet::GetAvailableCoinsCallCount() - before, 1);
    {
        LOCK(wallet.cs_wallet);
        BOOST_CHECK_EQUAL(wallet.setLockedCoins.size(), 0U);
    }

    // The wallet is still usable after the failed attempt: a valid send works
    // and sees the full pool.
    std::vector<std::pair<CScript, int64_t> > small;
    small.push_back(std::make_pair(script, COIN));
    CWalletTx wtx2(&wallet);
    int64_t fee2 = 0;
    int32_t changePos2 = -1;
    std::string reason2;
    BOOST_REQUIRE_MESSAGE(wallet.CreateTransaction(small, wtx2, reserveKey, fee2, changePos2,
                                                   NULL, &script, &reason2), "reason=" + reason2);
    LOCK(wallet.cs_wallet);
    BOOST_CHECK_EQUAL(wallet.UnlockReservedCoins(wtx2), wtx2.vin.size());
    BOOST_CHECK_EQUAL(wallet.setLockedCoins.size(), 0U);
}

BOOST_AUTO_TEST_CASE(locked_coins_are_excluded_from_pool)
{
    BOOST_REQUIRE_MESSAGE(fRegTest, "regtest required");
    BOOST_REQUIRE_MESSAGE(g_fAuthoritativeStartup, "authoritative startup required");
    AuthoritativeWalletFixture& fx = SharedFixture();
    BOOST_REQUIRE_MESSAGE(fx.store.armed, fx.store.err);
    BOOST_REQUIRE_MESSAGE(fx.Ready(), "real authoritative chain fixture must be ready");

    CWallet& wallet = fx.wallet;
    const CScript& script = fx.wk.script;

    COutPoint locked(fx.fundingTxHash, 7);
    {
        // LockCoin asserts cs_wallet ownership under DEBUG_LOCKORDER.
        LOCK(wallet.cs_wallet);
        wallet.LockCoin(locked); // manual lock: must not be offered or spent
    }

    std::vector<std::pair<CScript, int64_t> > recipients;
    recipients.push_back(std::make_pair(script, 40 * COIN));
    CWalletTx wtx(&wallet);
    CReserveKey reserveKey(&wallet);
    int64_t fee = 0;
    int32_t changePos = -1;
    std::string reason;
    const int64_t before = CWallet::GetAvailableCoinsCallCount();
    BOOST_REQUIRE_MESSAGE(wallet.CreateTransaction(recipients, wtx, reserveKey, fee, changePos,
                                                   NULL, &script, &reason), "reason=" + reason);
    BOOST_CHECK_EQUAL(CWallet::GetAvailableCoinsCallCount() - before, 1);
    BOOST_CHECK_GT(wtx.vin.size(), 300U);
    for (size_t i = 0; i < wtx.vin.size(); ++i)
        BOOST_CHECK(wtx.vin[i].prevout != locked);
    {
        LOCK(wallet.cs_wallet);
        wallet.UnlockReservedCoins(wtx);
        // The manual lock survives the reservation unlock.
        BOOST_CHECK_EQUAL(wallet.setLockedCoins.count(locked), 1U);
        wallet.UnlockCoin(locked);
        BOOST_CHECK_EQUAL(wallet.setLockedCoins.size(), 0U);
    }
}

BOOST_AUTO_TEST_CASE(coin_control_selection_uses_only_chosen_input)
{
    BOOST_REQUIRE_MESSAGE(fRegTest, "regtest required");
    BOOST_REQUIRE_MESSAGE(g_fAuthoritativeStartup, "authoritative startup required");
    AuthoritativeWalletFixture& fx = SharedFixture();
    BOOST_REQUIRE_MESSAGE(fx.store.armed, fx.store.err);
    BOOST_REQUIRE_MESSAGE(fx.Ready(), "real authoritative chain fixture must be ready");

    CWallet& wallet = fx.wallet;
    const CScript& script = fx.wk.script;

    CCoinControl cc;
    COutPoint only(fx.fundingTxHash, 3);
    cc.Select(only);

    std::vector<std::pair<CScript, int64_t> > recipients;
    recipients.push_back(std::make_pair(script, COIN / 10)); // 0.1 INN, one 0.125 input covers it
    CWalletTx wtx(&wallet);
    CReserveKey reserveKey(&wallet);
    int64_t fee = 0;
    int32_t changePos = -1;
    std::string reason;
    const int64_t before = CWallet::GetAvailableCoinsCallCount();
    BOOST_REQUIRE_MESSAGE(wallet.CreateTransaction(recipients, wtx, reserveKey, fee, changePos,
                                                   &cc, &script, &reason), "reason=" + reason);
    BOOST_CHECK_EQUAL(CWallet::GetAvailableCoinsCallCount() - before, 1);
    BOOST_CHECK_EQUAL(wtx.vin.size(), 1U);
    BOOST_CHECK(wtx.vin[0].prevout == only);
    BOOST_CHECK_GT(fee, 0);
    LOCK(wallet.cs_wallet);
    BOOST_CHECK_EQUAL(wallet.UnlockReservedCoins(wtx), 1U);
    BOOST_CHECK_EQUAL(wallet.setLockedCoins.size(), 0U);
}

BOOST_AUTO_TEST_CASE(istrusted_depth_hint_uses_wallet_map_for_empty_vtxprev)
{
    BOOST_REQUIRE_MESSAGE(fRegTest, "regtest required");
    BOOST_REQUIRE_MESSAGE(g_fAuthoritativeStartup, "authoritative startup required");
    AuthoritativeWalletFixture& fx = SharedFixture();
    BOOST_REQUIRE_MESSAGE(fx.store.armed, fx.store.err);
    BOOST_REQUIRE_MESSAGE(fx.Ready(), "real authoritative chain fixture must be ready");

    CWallet& wallet = fx.wallet;
    CTransaction raw;
    raw.nVersion = 1;
    raw.nTime = 1600000000;
    CTxIn in;
    in.prevout = COutPoint(fx.fundingTxHash, 0);
    in.nSequence = 0xffffffff;
    raw.vin.push_back(in);
    CTxOut out;
    out.nValue = 1 * COIN;
    out.scriptPubKey = fx.wk.script;
    raw.vout.push_back(out);

    CWalletTx child(&wallet, raw);
    // The membership check in IsTrusted resolves hashBlock through the active
    // authority; point it at a real active block, then exercise the zero-depth
    // dependency path with an explicit hint and empty vtxPrev (the state of a
    // persisted tx whose supporting transactions were not persisted).
    child.hashBlock = fx.fundingBlock->GetBlockHash();
    child.nTime = fx.fundingBlock->GetBlockTime();
    BOOST_REQUIRE(child.vtxPrev.empty());

    LOCK2(cs_main, wallet.cs_wallet);
    // The hint selects the zero-depth dependency walk even though the synthetic
    // record's hashBlock points at an active block; the walk must resolve the
    // spent parent through mapWallet when vtxPrev is empty (before the fix it
    // returned false here because mapPrev was empty).
    BOOST_CHECK(child.IsTrusted(0));
}

BOOST_AUTO_TEST_SUITE_END()
