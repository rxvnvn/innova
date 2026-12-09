// core V2-COMPAT — targeted tests for the CreateCoinStake age gate.
//
// Contract under test (corrects 3075fde7):
//   * absence of a historical block in the legacy mapBlockIndex is a NORMAL
//     property of authoritative V2, not an absence of authoritative data;
//   * the block time must be obtained through the authoritative contract
//     (GetStakingSourceAuthority -> ColdHotSeamNavigator, by value);
//   * fail-closed applies ONLY when no authoritative source can supply the time;
//   * no consensus rule changes: only the local choice of staking candidates.
//
// The fixture mirrors production authoritative startup: a V2 generation holds
// heights 0..SEAM, the resident legacy graph is deliberately INCOMPLETE below
// RESIDENT_FLOOR (sparse by construction), and the production staking navigator
// is retained exactly as blockindex_shadow_startup does at startup.
#include <boost/test/unit_test.hpp>

#include "../wallet.h"
#include "../main.h"
#include "../cold_hot_seam.h"
#include "../blockindex_generation_builder.h"
#include "../blockindex_generation_lifecycle.h"
#include "../blockindex_shadow_startup.h"
#include "../kernel.h"
#include "../miner.h"
#include "../chainstate/observe_hook.h"
#include "chainstore_context.h"
#include <algorithm>

#include <boost/filesystem.hpp>
#include <map>
#include <vector>

extern CWallet* pwalletMain;

BOOST_AUTO_TEST_SUITE(createcoinstake_stakeage_tests)

// ---------------------------------------------------------------------------
// 6. FULL CreateCoinStake through historical V2 data (real blocks on disk).
//
// This is the end-to-end proof: a real chain is mined through the production
// ProcessBlock path, a V2 generation is built from that chain, the legacy index is
// made sparse exactly as authoritative startup leaves it (heights below the floor
// absent), the production staking navigator is retained, and CreateCoinStake must
// still produce a coinstake - i.e. the historical block time came from V2.
// ---------------------------------------------------------------------------
namespace {

struct RealChainFixture
{
    std::map<uint256, CBlockIndex*> savedMap;
    CBlockIndex* savedBest;
    uint256 savedHashBest;
    uint256 savedTrust;
    int savedHeight;
    unsigned int savedMinAge;
    unsigned int savedSearchFlags;
    std::vector<CBlockIndex*> mined;
    boost::filesystem::path root;
    bool genSelected;

    RealChainFixture()
        : savedBest(pindexBest), savedHashBest(hashBestChain), savedTrust(nBestChainTrust),
          savedHeight(nBestHeight), savedMinAge(nStakeMinAge), savedSearchFlags(0),
          genSelected(false)
    {
        savedMap.swap(mapBlockIndex);
    }

    ~RealChainFixture()
    {
        ClearBlockIndexStakingNavigator();
        nStakeMinAge = savedMinAge;
        pindexBest = savedBest;
        hashBestChain = savedHashBest;
        nBestChainTrust = savedTrust;
        nBestHeight = savedHeight;
        mapBlockIndex.clear();
        savedMap.swap(mapBlockIndex);
        if (genSelected)
            boost::filesystem::remove_all(
                BlockIndexGenerationManager::GenerationPath(root.string(), 1));
    }
};

static CBlock* MakeRealPoWBlock(CBlockIndex* pindexPrev, unsigned int nTag)
{
    CBlock* pblock = CreateNewBlock(pwalletMain, false, NULL, NULL);
    if (pblock == NULL) return NULL;
    pblock->nVersion = 1;
    int64_t nTime = (int64_t)pindexPrev->GetBlockTime() + 86400;   // cross the modifier interval
    if (nTime < (int64_t)pindexPrev->GetMedianTimePast() + 1)
        nTime = (int64_t)pindexPrev->GetMedianTimePast() + 1;
    pblock->nTime = (unsigned int)nTime;
    pblock->hashPrevBlock = *pindexPrev->phashBlock;
    pblock->vtx[0].nTime = pblock->nTime;
    pblock->vtx[0].vin[0].scriptSig = CScript() << (pindexPrev->nHeight + 1) << nTag;
    pblock->hashMerkleRoot = pblock->BuildMerkleTree();
    const uint256 hashTarget = CBigNum().SetCompact(pblock->nBits).getuint256();
    while (pblock->GetHash() > hashTarget && pblock->nNonce < 0xffffffff)
        ++pblock->nNonce;
    return pblock;
}

static bool MineRealPoW(CBlockIndex* prev, unsigned int tag, CBlockIndex** out)
{
    CBlock* b = MakeRealPoWBlock(prev, tag);
    if (b == NULL) return false;
    bool ok = false;
    {
        LOCK(cs_main);
        const uint256 h = b->GetHash();
        ok = b->CheckBlock(true, true, true) && ProcessBlock(NULL, b);
        if (ok)
        {
            *out = mapBlockIndex[h];
            pwalletMain->AddToWalletIfInvolvingMe(b->vtx[0], b, true);
        }
    }
    delete b;
    return ok && *out != NULL;
}

// Build a V2 generation that mirrors the REAL chain currently in mapBlockIndex.
// Records are taken BY HEIGHT (contiguous 0..tip), not by following pprev: the test
// fixture's genesis object is not always the bottom of the resident pprev walk.
static bool BuildGenerationFromRealChain(CBlockIndex* tip, const boost::filesystem::path& root,
                                        std::string* err)
{
    std::map<int, const CBlockIndex*> byHeight;
    for (std::map<uint256, CBlockIndex*>::const_iterator it = mapBlockIndex.begin();
         it != mapBlockIndex.end(); ++it)
    {
        if (it->second)
            byHeight[it->second->nHeight] = it->second;
    }
    // The genesis object is not always registered in mapBlockIndex.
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
    if (src.records.empty()) { *err = "empty chain"; return false; }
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

} // namespace

namespace {

// Armed Store3A, exactly as the production node runs it (V2 authority requires an
// armed store; without it ProcessBlock refuses at the hard-fail gate).
struct ArmedStore
{
    cs::store3a::CommitStore3A store;
    s16::ChainObserveState saved;
    bool armed;
    std::string err;

    ArmedStore() : armed(false)
    {
        namespace bfs = boost::filesystem;
        const bfs::path dir = bfs::temp_directory_path() / bfs::unique_path("stakeage-store-%%%%-%%%%");
        bfs::create_directories(dir);
        cs::ChainError oe;
        if (!store.open(dir.string(), &oe)) { err = "store open: " + oe.str(); return; }
        cs::Delta birth;
        cs::Hash gh; memcpy(gh.data(), pindexGenesisBlock->GetBlockHash().begin(), 32);
        cs::ChainError be;
        if (!store.publish(birth, gh, 0, &be)) { err = "genesis born-commit: " + be.str(); return; }
        std::string recErr;
        if (!s16::ReconcileStore3AToChain(&store, &recErr)) { err = recErr; return; }
        saved = s16::g_chainObserve;
        s16::g_chainObserve.store = &store;
        s16::g_chainObserve.enabled = true;
        s16::g_chainObserve.checkAuthority = true;
        s16::g_chainObserve.hardFail = true;
        s16::g_chainObserve.batchSize = 1000;
        s16::g_chainObserve.pending.clear();
        s16::g_chainObserve.needsRecovery = false;
        armed = true;
    }
    ~ArmedStore()
    {
        if (armed) s16::g_chainObserve = saved;
        if (store.opened()) store.close();
    }
};

} // namespace

namespace {
// Regtest-only: the production regtest profile keeps the mainnet PoS limit, which
// makes a kernel unfindable on this hardware. Same test-only override pos_reorg uses.
struct PosLimitOverride
{
    CBigNum saved;
    bool active;
    PosLimitOverride() : saved(GetProofOfStakeLimitForTesting()), active(false)
    {
        active = SetProofOfStakeLimitForTesting(CBigNum(~uint256(0) >> 8));
    }
    ~PosLimitOverride()
    {
        if (active) SetProofOfStakeLimitForTesting(saved);
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(createcoinstake_uses_historical_v2_block_time)
{
    BOOST_REQUIRE_MESSAGE(fRegTest, "this fixture must run in regtest");
    PosLimitOverride posLimit;
    BOOST_REQUIRE_MESSAGE(posLimit.active, "the PoS limit override must be accepted in regtest");
    chaintest::StoreOwnershipGuard ownerGuard;
    BOOST_REQUIRE_MESSAGE(ownerGuard.owned, "chain store ownership: " << ownerGuard.err);
    ArmedStore arm;
    BOOST_REQUIRE_MESSAGE(arm.armed, "armed store: " << arm.err);
    RealChainFixture fx;

    // Regtest min stake age is 0, so the coinbase of block 1 is mature; the point is
    // that its block is NOT resident in the legacy index when CreateCoinStake runs.
    nStakeMinAge = 0;

    CBlockIndex* tip = pindexBest;
    for (int i = 1; i <= 14; ++i)
    {
        CBlockIndex* next = NULL;
        BOOST_REQUIRE_MESSAGE(MineRealPoW(tip, 0x9100 + (unsigned)i, &next),
                              "real PoW block " << i << " must be accepted");
        tip = next;
    }
    BOOST_CHECK_EQUAL(nBestHeight, tip->nHeight);
    BOOST_CHECK_GT(pwalletMain->mapWallet.size(), (size_t)0);

    // V2 generation from the real chain, then the production navigator.
    fx.root = boost::filesystem::temp_directory_path() /
        boost::filesystem::unique_path("innova-stakeage-real-%%%%-%%%%");
    boost::filesystem::create_directories(fx.root);
    std::string err;
    BOOST_REQUIRE_MESSAGE(BuildGenerationFromRealChain(tip, fx.root, &err),
                          "generation from real chain: " << err);
    fx.genSelected = true;
    BOOST_REQUIRE_MESSAGE(RetainBlockIndexStakingNavigator(fx.root.string(), &err),
                          "navigator: " << err);

    // Sparse legacy index: drop every height below the floor (authoritative startup
    // leaves exactly this shape). The CBlockIndex objects stay alive.
    const int FLOOR = 8;
    std::vector<std::pair<uint256, CBlockIndex*> > dropped;
    {
        LOCK(cs_main);
        for (std::map<uint256, CBlockIndex*>::iterator it = mapBlockIndex.begin();
             it != mapBlockIndex.end(); )
        {
            if (it->second && it->second->nHeight < FLOOR)
            {
                dropped.push_back(*it);
                mapBlockIndex.erase(it++);
            }
            else
                ++it;
        }
    }
    BOOST_CHECK_GT(dropped.size(), (size_t)3);
    BOOST_CHECK_EQUAL(mapBlockIndex.count(dropped[0].first), 0U); // cold-only by construction

    CTransaction txCold;
    txCold.nTime = tip->GetBlockTime() + 1;
    CKey keyCold;
    const unsigned int nBits = GetNextTargetRequired(tip, true);
    const StakeAgeDiagnostics before = GetStakeAgeDiagnostics();
    bool okCold = false;
    {
        // Production calls CreateCoinStake under cs_main (miner path); the stake
        // kernel modifier resolver asserts it.
        LOCK(cs_main);
        okCold = pwalletMain->CreateCoinStake(*pwalletMain, nBits, 10, 1000000, txCold, keyCold);
    }
    const StakeAgeDiagnostics afterCold = GetStakeAgeDiagnostics();

    fprintf(stderr, "STAKAGE-INTEGRATION cold: ok=%d coinstake=%d vin=%" PRIszu" vout=%" PRIszu
                    " unresolved=%llu via_v2=%llu\n",
            okCold ? 1 : 0, txCold.IsCoinStake() ? 1 : 0, txCold.vin.size(), txCold.vout.size(),
            (unsigned long long)(afterCold.unresolved - before.unresolved),
            (unsigned long long)(afterCold.resolved_by_authority - before.resolved_by_authority));

    // The V2 contract: the age was resolved authoritatively, nothing was skipped.
    BOOST_CHECK_EQUAL(afterCold.unresolved, before.unresolved);
    BOOST_CHECK_GT(afterCold.resolved_by_authority, before.resolved_by_authority);
    BOOST_CHECK_MESSAGE(okCold,
                        "CreateCoinStake must produce a coinstake from V2 history");
    BOOST_CHECK_MESSAGE(txCold.IsCoinStake(),
                        "the V2-resolved result must be a coinstake");
    BOOST_CHECK_EQUAL(txCold.vin.size(), 14U);   // all matured coins combined

    // Control: restore the legacy entries and run the SAME call with a fully resident
    // index. Both runs must agree - the age resolution must not change behaviour.
    {
        LOCK(cs_main);
        for (size_t i = 0; i < dropped.size(); ++i)
            mapBlockIndex[dropped[i].first] = dropped[i].second;
    }
    CTransaction txResident;
    txResident.nTime = tip->GetBlockTime() + 1;
    CKey keyResident;
    const StakeAgeDiagnostics beforeResident = GetStakeAgeDiagnostics();
    bool okResident = false;
    {
        LOCK(cs_main);
        okResident = pwalletMain->CreateCoinStake(*pwalletMain, nBits, 10, 1000000, txResident, keyResident);
    }
    const StakeAgeDiagnostics afterResident = GetStakeAgeDiagnostics();
    fprintf(stderr, "STAKAGE-INTEGRATION resident: ok=%d coinstake=%d vin=%" PRIszu" vout=%" PRIszu
                    " unresolved=%llu via_v2=%llu\n",
            okResident ? 1 : 0, txResident.IsCoinStake() ? 1 : 0,
            txResident.vin.size(), txResident.vout.size(),
            (unsigned long long)(afterResident.unresolved - beforeResident.unresolved),
            (unsigned long long)(afterResident.resolved_by_authority - beforeResident.resolved_by_authority));
    // Resident path: served by the legacy index, so the authority counter stays put.
    BOOST_CHECK_EQUAL(afterResident.resolved_by_authority, beforeResident.resolved_by_authority);
    BOOST_CHECK_MESSAGE(okResident, "the resident control must also produce a coinstake");
    BOOST_CHECK_EQUAL(okCold, okResident);
    BOOST_CHECK_EQUAL(txCold.IsCoinStake(), txResident.IsCoinStake());
}




namespace {

const int SEAM = 12;            // cold generation covers 0..SEAM
const int N = 20;               // total active height (0..N-1)
const int RESIDENT_FLOOR = 8;   // below this the legacy index is EMPTY (sparse)
const uint64_t SIDE_HASH = 9000;// a block that is NOT on the active chain

static boost::filesystem::path UniqueRoot()
{
    boost::filesystem::path root = boost::filesystem::temp_directory_path() /
        boost::filesystem::unique_path("innova-stakeage-%%%%-%%%%");
    boost::filesystem::create_directories(root);
    return root;
}

static uint256 Hash(int h) { return uint256(1000 + h); }
static int64_t TimeAt(int h) { return 1000 + (int64_t)h * 600; }

static BlockIndexRecord RecordAt(int h, const uint256& prev)
{
    BlockIndexRecord r;
    r.hash = Hash(h);
    r.hashPrev = prev;
    r.height = h;
    r.nVersion = 1;
    r.nTime = (unsigned int)TimeAt(h);
    r.nBits = 0x1d00ffff;
    r.nFlags = (h == 0 || h % 3 == 0) ? CBlockIndex::BLOCK_STAKE_MODIFIER : 0;
    r.nStakeModifier = 100 + h;
    r.hashProof = uint256(0xA0000 + h);
    return r;
}

struct StakeAgeFixture
{
    boost::filesystem::path root;
    std::map<uint256, CBlockIndex*> savedMap;
    std::vector<CBlockIndex*> created;
    CBlockIndex* savedBest;
    CBlockIndex* savedGenesis;
    uint256 savedHashBest;
    uint256 savedTrust;
    int savedHeight;
    bool genSelected;
    bool navigatorRetained;

    StakeAgeFixture()
        : savedBest(pindexBest), savedGenesis(pindexGenesisBlock),
          savedHashBest(hashBestChain), savedTrust(nBestChainTrust), savedHeight(nBestHeight),
          genSelected(false), navigatorRetained(false), bestHash(0), bestHeight(-1)
    {
        ClearBlockIndexAccessorState();
        ClearFindBlockByHeightCache();
        savedMap.swap(mapBlockIndex);
        pindexBest = NULL;
        pindexGenesisBlock = NULL;
        hashBestChain = 0;
        nBestChainTrust = 0;
        nBestHeight = -1;
    }

    ~StakeAgeFixture()
    {
        ClearBlockIndexStakingNavigator();
        ClearBlockIndexAccessorState();
        ClearFindBlockByHeightCache();
        pindexBest = savedBest;
        pindexGenesisBlock = savedGenesis;
        hashBestChain = savedHashBest;
        nBestChainTrust = savedTrust;
        nBestHeight = savedHeight;
        for (size_t i = 0; i < created.size(); ++i)
        {
            delete created[i]->phashBlock;
            delete created[i];
        }
        mapBlockIndex.clear();
        savedMap.swap(mapBlockIndex);
        ClearBlockIndexAccessorState();
        ClearFindBlockByHeightCache();
        if (genSelected)
            boost::filesystem::remove_all(
                BlockIndexGenerationManager::GenerationPath(root.string(), 1));
    }

    uint256 bestHash;
    int bestHeight;

    void Setup()
    {
        // (1) V2 cold generation: active chain 0..SEAM plus one SIDE record that is
        // NOT an ancestor of the active tip (the post-reorg / off-chain case).
        BlockIndexGenerationSource prefix;
        uint256 prev(0);
        for (int h = 0; h <= SEAM; ++h)
        {
            BlockIndexRecord r = RecordAt(h, prev);
            BlockIndexGenerationSourceRecord q;
            q.hash = r.hash;
            q.record = r;
            prefix.records.push_back(q);
            prev = r.hash;
        }
        {
            BlockIndexRecord side;
            side.hash = uint256(SIDE_HASH);
            side.hashPrev = Hash(4);
            side.height = 5;
            side.nVersion = 1;
            side.nTime = (unsigned int)(TimeAt(4) + 600);
            side.nBits = 0x1d00ffff;
            side.nStakeModifier = 999;
            side.hashProof = uint256(SIDE_HASH + 1000);
            BlockIndexGenerationSourceRecord q;
            q.hash = side.hash;
            q.record = side;
            prefix.records.push_back(q);
        }
        prefix.hashBestChain = Hash(SEAM);
        prefix.foundBestChain = true;

        root = UniqueRoot();
        BlockIndexGenerationBuilder builder;
        BlockIndexGenerationStats stats;
        std::string err;
        BOOST_REQUIRE_MESSAGE(
            builder.Build(prefix,
                          (root / BlockIndexGenerationManager::GenerationName(1)).string(),
                          1, &stats, &err),
            "cold generation build failed: " << err);
        builder.Close();
        BOOST_REQUIRE_MESSAGE(
            BlockIndexGenerationManager::SelectGeneration(root.string(), 1, &err) ==
                BLOCK_INDEX_LIFECYCLE_OK,
            "generation select failed: " << err);
        genSelected = true;

        // (2) Resident legacy graph, deliberately SPARSE: only heights >= RESIDENT_FLOOR
        // are registered, exactly like authoritative startup.
        CBlockIndex* p = NULL;
        for (int h = 0; h < N; ++h)
        {
            CBlockIndex* idx = new CBlockIndex();
            idx->phashBlock = new uint256(Hash(h));
            idx->nHeight = h;
            idx->pprev = p;
            idx->nTime = (unsigned int)TimeAt(h);
            idx->nFlags = (h == 0 || h % 3 == 0) ? CBlockIndex::BLOCK_STAKE_MODIFIER : 0;
            idx->nStakeModifier = 100 + h;
            idx->hashProof = uint256(0xA0000 + h);
            if (p) p->pnext = idx;
            created.push_back(idx);
            if (h >= RESIDENT_FLOOR)
                mapBlockIndex[idx->GetBlockHash()] = idx;
            p = idx;
        }
        pindexGenesisBlock = created[0];
        pindexBest = created[N - 1];
        hashBestChain = pindexBest->GetBlockHash();
        nBestHeight = pindexBest->nHeight;
        nBestChainTrust = pindexBest->nChainTrust;
        bestHash = hashBestChain;
        bestHeight = nBestHeight;

        std::string navErr;
        navigatorRetained = RetainBlockIndexStakingNavigator(root.string(), &navErr);
        BOOST_REQUIRE_MESSAGE(navigatorRetained, "staking navigator: " << navErr);
        BOOST_REQUIRE(GetBlockIndexStakingNavigator() != NULL);
    }
};

// The exact predicate CreateCoinStake applies to a resolved source time.
static bool AgeGateRejects(int64_t nSourceTime, int64_t nTxTime, int nMaxStakeSearchInterval)
{
    return nSourceTime + (int64_t)nStakeMinAge > nTxTime - nMaxStakeSearchInterval;
}

} // namespace

// 1. A MATURE coin whose historical block is ABSENT from the legacy index but
//    present in V2 must be admitted (time resolved by value), not skipped.
BOOST_FIXTURE_TEST_CASE(mature_cold_only_block_resolves_through_v2, StakeAgeFixture)
{
    Setup();
    const StakeAgeDiagnostics before = GetStakeAgeDiagnostics();
    int64_t nTime = 0;
    bool ok = false;
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(mapBlockIndex.count(Hash(3)), 0U);  // cold-only by design
        ok = ResolveStakeSourceBlockTime(Hash(3), &nTime);
    }
    BOOST_CHECK_MESSAGE(ok, "a V2-resident block must not be treated as unknown");
    BOOST_CHECK_EQUAL(nTime, TimeAt(3));
    const StakeAgeDiagnostics after = GetStakeAgeDiagnostics();
    BOOST_CHECK_EQUAL(after.resolved_by_authority, before.resolved_by_authority + 1);
    BOOST_CHECK_EQUAL(after.unresolved, before.unresolved);
    // Mature: the gate lets the coin through to the kernel check.
    BOOST_CHECK(!AgeGateRejects(nTime, TimeAt(12), 10));
}

// 2. An IMMATURE coin whose block IS available through V2 must be rejected by the
//    age gate - and the rejection must come from the age, not from missing data.
BOOST_FIXTURE_TEST_CASE(immature_cold_only_block_is_rejected_by_age, StakeAgeFixture)
{
    Setup();
    const StakeAgeDiagnostics before = GetStakeAgeDiagnostics();
    int64_t nTime = 0;
    bool ok = false;
    {
        LOCK(cs_main);
        ok = ResolveStakeSourceBlockTime(Hash(3), &nTime);
    }
    BOOST_REQUIRE_MESSAGE(ok, "the authoritative time must be available");
    const StakeAgeDiagnostics after = GetStakeAgeDiagnostics();
    BOOST_CHECK_EQUAL(after.resolved_by_authority, before.resolved_by_authority + 1);
    BOOST_CHECK_EQUAL(after.unresolved, before.unresolved);
    // Stamp tx time so that the coin is younger than nStakeMinAge + search interval.
    const int64_t nTxTime = nTime + (int64_t)nStakeMinAge - 60;
    BOOST_CHECK_MESSAGE(AgeGateRejects(nTime, nTxTime, 10),
                        "an immature coin must be rejected");
    // Control: the same coin at a later tx time is mature -> the gate is age-driven.
    BOOST_CHECK(!AgeGateRejects(nTime, nTime + (int64_t)nStakeMinAge + 60, 10));
}

// 3. When NO authoritative source can supply the block time, the coin must be
//    rejected (fail closed) and counted - the single legitimate fail-closed case.
BOOST_FIXTURE_TEST_CASE(unavailable_block_fails_closed, StakeAgeFixture)
{
    Setup();
    const StakeAgeDiagnostics before = GetStakeAgeDiagnostics();
    int64_t nTime = 12345;
    bool ok = true;
    {
        LOCK(cs_main);
        ok = ResolveStakeSourceBlockTime(uint256(0xDEADBEEF), &nTime);
    }
    BOOST_CHECK_MESSAGE(!ok, "an unknown block must not produce a time");
    BOOST_CHECK_EQUAL(nTime, 0);
    const StakeAgeDiagnostics after = GetStakeAgeDiagnostics();
    BOOST_CHECK_EQUAL(after.unresolved, before.unresolved + 1);
    BOOST_CHECK_EQUAL(after.resolved_by_authority, before.resolved_by_authority);
}

// 4. Sparse legacy index: resident and cold coins are both resolved correctly, the
//    legacy path stays authoritative for what it has, and nothing is inserted into
//    mapBlockIndex by the authoritative path.
BOOST_FIXTURE_TEST_CASE(sparse_legacy_index_mixed_residency, StakeAgeFixture)
{
    Setup();
    const size_t nMapBefore = mapBlockIndex.size();
    const StakeAgeDiagnostics before = GetStakeAgeDiagnostics();

    int64_t nResidentTime = 0, nColdTime = 0;
    bool okResident = false, okCold = false;
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(mapBlockIndex.count(Hash(10)), 1U);  // resident
        BOOST_CHECK_EQUAL(mapBlockIndex.count(Hash(2)), 0U);   // cold-only
        okResident = ResolveStakeSourceBlockTime(Hash(10), &nResidentTime);
        okCold = ResolveStakeSourceBlockTime(Hash(2), &nColdTime);
    }
    BOOST_CHECK(okResident);
    BOOST_CHECK(okCold);
    BOOST_CHECK_EQUAL(nResidentTime, TimeAt(10));
    BOOST_CHECK_EQUAL(nColdTime, TimeAt(2));
    BOOST_CHECK_EQUAL(mapBlockIndex.size(), nMapBefore);  // no residency growth
    const StakeAgeDiagnostics after = GetStakeAgeDiagnostics();
    // Exactly one authoritative resolution: the cold coin. The resident one is served
    // by the legacy index and must not inflate the authority counter.
    BOOST_CHECK_EQUAL(after.resolved_by_authority, before.resolved_by_authority + 1);
    BOOST_CHECK_EQUAL(after.unresolved, before.unresolved);
}

// 5. After a reorg the coin's block is no longer on the active chain: it is present
//    in V2 but not in the main chain, so the coin must not be staked (fail closed),
//    never silently treated as mature.
BOOST_FIXTURE_TEST_CASE(coin_block_off_active_chain_after_reorg_fails_closed, StakeAgeFixture)
{
    Setup();
    const StakeAgeDiagnostics before = GetStakeAgeDiagnostics();
    int64_t nTime = 777;
    bool ok = true;
    {
        LOCK(cs_main);
        // The side record exists in the cold generation but is not an ancestor of the
        // active tip - the post-reorg shape of the same logical block.
        ok = ResolveStakeSourceBlockTime(uint256(SIDE_HASH), &nTime);
    }
    BOOST_CHECK_MESSAGE(!ok, "a block off the active chain must not supply a stake age");
    BOOST_CHECK_EQUAL(nTime, 0);
    const StakeAgeDiagnostics after = GetStakeAgeDiagnostics();
    BOOST_CHECK_EQUAL(after.unresolved, before.unresolved + 1);
    BOOST_CHECK_EQUAL(after.resolved_by_authority, before.resolved_by_authority);
}

BOOST_AUTO_TEST_SUITE_END()

