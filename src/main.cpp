// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2017-2021 The Denarius developers
// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "alert.h"
#include "txlat.h"
#include "bloom.h"
#include "checkpoints.h"
#include "blockindex_startup_ownership.h"
#include "db.h"
#include "net.h"
#include "init.h"
#include "wallet.h"
#include "miner.h"  // BPMR-FIX1: BumpMiningTipGeneration()
#include "bpmr_transition_executor.h"  // BPMR single-writer executor#include "ui_interface.h"
#include "ibdefficiency.h"
#include "ibdmetrics.h"
#include "ibdactivepath.h"
#include "blockacctrace.h"
#include "p2pprop.h"
#include "ibdblocklatency.h"
#include "pinglifecycletrace.h"
#include "ibdforensic.h"
#include "ibdheaderscheduler.h"
#include "headersservededup.h"
#include "getblocksservedinvzero.h"
#include "kernel.h"
#include <thread>   // bounded parallel prevout prefetch workers
#include <atomic>   // prefetch worker coordination
#include "chainstate/txloc/txloc.h"
#include "collateral.h"
#include "collateralnode.h"
#include "dandelion.h"
#include "candidate_frontier.h"
#include "duplicatefloodguard.h"
#include "blockindex_hot_owner.h"
#include "blockindex_residency_counters.h"
#include "blockindex_authoritative_startup.h"
#include "blockindex_authoritative_live.h"
#include "blockindex_shadow_startup.h"
#include "blockindex_manager.h"
#include "supply_anchor.h"
#include "blockrequesttrace.h"
#include "hreg_registration.h"
#include "chainstate/observe.h"            // S1.6-2 authoritative observation adapter
#include "chainstate/observe_hook.h"       // S1.6-2 guarded read-only ConnectBlock hook
#include <boost/algorithm/string/replace.hpp>
#include <boost/filesystem.hpp>
#include <boost/filesystem/fstream.hpp>
#include <algorithm>
#include <memory>

#if BOOST_VERSION >= 107300
#include <boost/bind/bind.hpp>
using boost::placeholders::_1;
using boost::placeholders::_2;
#else
#include <boost/bind.hpp>
#endif

using namespace std;
// BPMR (IF01-DUR-01): prepared payload carried through the executor.
// It is stack-allocated by the accepting thread and stays alive until the
// transition result is reaped, so the worker's callback may read it safely.
struct BpmrPreparedCommit
{
    BlockIndexAuthoritativeLive* pLive;
    CBlock* pBlock;                 // this block (SetBestChain lives on CBlock)
    CBlockIndex* pIndex;            // pindexNew
    const BlockIndexRecord* pRec;
    const BlockIndexDerivedEntry* pDer;
    int nHeight;
    uint256 hashBlock;
    bool fReorg;
    std::string strErr;
    // P0.3 (I6): fused operator transition payload (invalidate / reconsider).
    int nOperator;                  // 0 = block path, 1 = invalidate, 2 = reconsider
    uint256 hashTarget;             // operator target
    int32_t nResultHeight;          // OUT: durable tip height after the fused commit
    uint64_t nResultId;             // OUT: durable tip identity after the fused commit
    uint256 hashResult;             // OUT: durable tip hash after the fused commit

    BpmrPreparedCommit()
        : pLive(NULL), pBlock(NULL), pIndex(NULL), pRec(NULL), pDer(NULL),
          nHeight(-1), fReorg(false), nOperator(0), nResultHeight(-1), nResultId(0) {}
};

// Defined next to the authoritative operator bodies (single implementation, shared
// by the direct path and the executor's commit callback).
static bool BpmOperatorCommitBody(BpmrPreparedCommit* p, std::string* err);
static bool BpmOperatorPublishBody(BpmrPreparedCommit* p, std::string* err);

// Fingerprint of a block hash used as the executor's opaque identity (I2). The
// full equality is still checked by the authority itself; this is the executor's
// cheap durable-tip identity.
static uint64_t BpmHashFingerprint(const uint256& h)
{
    uint64_t v = 0;
    memcpy(&v, h.begin(), sizeof(v));
    return v;
}

// Thread-local pointer to the cs_main lock held by the OUTER block-path frame
// (ProcessMessage("block") / the CPU miner). AddToBlockIndex holds a second
// (recursive) level; releasing cs_main before a bounded submit requires releasing
// BOTH levels or the worker can never enter its commit (§7.3 deadlock).
static thread_local CCriticalBlock* g_pBlockPathOuterCsMain = NULL;
void BlockPathSetOuterCsMainLock(CCriticalBlock* p) { g_pBlockPathOuterCsMain = p; }
CCriticalBlock* BlockPathGetOuterCsMainLock() { return g_pBlockPathOuterCsMain; }

// BPM fail-stop latch: a durable commit whose servable switch/Store3A agreement
// failed must stop block acceptance until a restart reconciles (I4/I8). Never a
// silent retry.
static bool g_bpmFailStop = false;

// Test-only, regtest-only, process-level pause at a named phase. Used by T7 to
// SIGKILL the node deterministically inside a phase window. Never armed outside
// regtest, so mainnet/testnet behavior cannot be altered by it.
bool BpmFailpointPause(const char* name)
{
    if (!fRegTest) return false;
    const std::string armed = GetArg("-bpmfailpoint", "");
    if (armed != name) return false;
    const int nMs = (int)GetArg("-bpmfailpointsleep", 60000);
    printf("BPM_FAILPOINT phase=%s pause_ms=%d height=%d (SIGKILL window open)\n",
           name, nMs, nBestHeight);
    fflush(stdout);
    MilliSleep(nMs);
    printf("BPM_FAILPOINT phase=%s resumed\n", name);
    fflush(stdout);
    return true;
}

// I4: after a publication the Store3A durable tip must equal the BI-V2 tip.
static bool BpmVerifyStore3ATipI4(const uint256& hashTip, int nHeight,
                                  std::string* err)
{
    if (!s16::g_chainObserve.enabled || s16::g_chainObserve.store == NULL ||
        !s16::g_chainObserve.store->opened())
    {
        if (err) *err = "I4: Store3A store is not armed (cannot verify publication)";
        return false;
    }
    if (!s16::g_chainObserve.pending.empty())
    {
        // -s16store3abatch>1: the store's durable tip intentionally trails the
        // BI-V2 tip by the unflushed batch; the fence is the batch barrier.
        printf("BPM_I4 store_lag pending=%zu store_h=%d bi_h=%d (batched publication)\n",
               s16::g_chainObserve.pending.size(),
               (int)s16::g_chainObserve.store->tipHeight(), nHeight);
        fflush(stdout);
        return true;
    }
    const cs::Hash sh = s16::g_chainObserve.store->tipHash();
    const int32_t shHeight = s16::g_chainObserve.store->tipHeight();
    uint256 storeTip;
    memcpy(storeTip.begin(), sh.data(), 32);
    if (storeTip != hashTip || (int)shHeight != nHeight)
    {
        if (err) *err = strprintf("I4 violated after publication: Store3A tip (h=%d %s) != BI-V2 tip (h=%d %s)",
                                  (int)shHeight, storeTip.GetHex().c_str(), nHeight,
                                  hashTip.GetHex().c_str());
        return false;
    }
    printf("BPM_I4 OK h=%d hash=%s store_h=%d\n", nHeight,
           hashTip.ToString().substr(0, 16).c_str(), (int)shHeight);
    fflush(stdout);
    return true;
}

// Real CommitFn: the durable transition only. Extension -> AcceptActive (the
// index-first commit). Reorg -> the fused atomic V->C->A publication, whose
// durable part and servable switch are inseparable by construction (the durable/servable commit boundary).
static bool BpmCommitCallback(const bpmr::TransitionRequest& req, std::string* err)
{
    BpmrPreparedCommit* p = (BpmrPreparedCommit*)const_cast<void*>(req.pUser);
    if (p == NULL || p->pLive == NULL)
    {
        if (err) *err = "prepared payload missing";
        return false;
    }
    LOCK(cs_main);
    if (req.fOperator)
        return BpmOperatorCommitBody(p, err);
    if (req.fReorg)
    {
        if (p->pBlock == NULL || p->pIndex == NULL)
        {
            if (err) *err = "reorg payload missing block/index";
            return false;
        }
        if (!p->pBlock->SetBestChain(p->pIndex))
        {
            if (err) *err = "atomic reorg transition (SetBestChain) failed";
            return false;
        }
        return true;
    }
    if (p->pRec == NULL || p->pDer == NULL)
    {
        if (err) *err = "prepared record missing";
        return false;
    }
    if (!req.fPublish)
    {
        // the executor contract §1.4 side branch / §7.4: a refused active append is
        // committed as a durable SIDE record (no publication, servable unchanged).
        if (!p->pLive->AcceptSide(*p->pRec, *p->pDer, &p->strErr))
        {
            if (err) *err = p->strErr.empty() ? "AcceptSide failed" : p->strErr;
            return false;
        }
        return true;
    }
    if (!p->pLive->AcceptActive(*p->pRec, *p->pDer, p->nHeight, &p->strErr))
    {
        if (err) *err = p->strErr.empty() ? "AcceptActive failed" : p->strErr;
        return false;
    }
    return true;
}

// Real PublishFn: servable tip = durable tip, then the Store3A apply happens
// inside SetBestChain->ConnectBlock and I4 is verified against the durable tip.
// A failure here is FAIL-STOP: the durable commit already happened.
static bool BpmPublishCallback(const bpmr::TransitionRequest& req, std::string* err)
{
    BpmrPreparedCommit* p = (BpmrPreparedCommit*)const_cast<void*>(req.pUser);
    if (p == NULL)
    {
        if (err) *err = "prepared payload missing at publish";
        return false;
    }
    if (req.fOperator)
    {
        LOCK(cs_main);
        return BpmOperatorPublishBody(p, err);
    }
    if (req.fReorg)
    {
        LOCK(cs_main);
        return BpmVerifyStore3ATipI4(p->hashBlock, p->nHeight, err);
    }
    BpmFailpointPause("FP_BPM_AFTER_COMMIT_BEFORE_PUBLISH");
    LOCK(cs_main);
    if (p->pBlock == NULL || p->pIndex == NULL)
    {
        if (err) *err = "publish payload missing block/index";
        return false;
    }
    if (!p->pBlock->SetBestChain(p->pIndex))
    {
        if (err) *err = "servable switch (SetBestChain) failed after a durable commit";
        return false;
    }
    if (!BpmVerifyStore3ATipI4(p->hashBlock, p->nHeight, err))
        return false;
    BpmFailpointPause("FP_BPM_AFTER_PUBLISH");
    return true;
}

// The single writer for durable chain transitions in this process. Created lazily
// and used only when -bpmsinglewriter=1; both callbacks are the REAL path.
static bpmr::TransitionExecutor* g_pBpmExecutor = NULL;

static bpmr::TransitionExecutor* BpmGetExecutor()
{
    if (g_pBpmExecutor == NULL)
        g_pBpmExecutor = new bpmr::TransitionExecutor(64, BpmCommitCallback, BpmPublishCallback);
    return g_pBpmExecutor;
}

// the shutdown contract (T6, variant A): on node shutdown, requests that have NOT started are
// cancelled (nothing committed, nothing published) and the transition that is
// already in flight finishes with its own unambiguous result. Called before the
// durable flushes so no transition can be queued into a store that is closing.
void BpmShutdownExecutor()
{
    if (g_pBpmExecutor == NULL)
        return;   // the single writer was never used in this process
    const std::vector<bpmr::TransitionResult> results = g_pBpmExecutor->Shutdown();
    size_t nCancelled = 0, nCommitted = 0, nFailed = 0, nPublishFailed = 0;
    for (size_t i = 0; i < results.size(); ++i)
    {
        switch (results[i].eOutcome)
        {
        case bpmr::TR_CANCELLED_SHUTDOWN: ++nCancelled; break;
        case bpmr::TR_COMMITTED:
        case bpmr::TR_COMMITTED_SIDE:     ++nCommitted; break;
        case bpmr::TR_FAILED_PUBLISH:     ++nPublishFailed; ++nFailed; break;
        case bpmr::TR_FAILED_COMMIT:      ++nFailed; break;
        default: break;
        }
    }
    printf("BPM_SHUTDOWN_DRAIN results=%zu committed=%zu cancelled=%zu failed=%zu "
           "publish_failed=%zu (pending requests cancelled before start; in-flight completed)\n",
           results.size(), nCommitted, nCancelled, nFailed, nPublishFailed);
    fflush(stdout);
}

void BpmShutdownExecutor();

// Bind I1/I2 to the DURABLE tip of the open authority (never to pindexBest).
// A fresh store has no live tip yet (only the immutable base S), and the base tip
// hash is what the first extension names as its parent, so the caller binds from
// the verified extension parent instead of reading a possibly-empty GetTip().
static void BpmBindDurableTipFromParent(const uint256& parentHash, int nParentHeight)
{
    bpmr::TransitionExecutor* pExec = BpmGetExecutor();
    if (pExec->TipInitialized()) return;
    pExec->InitDurableTip((uint64_t)nParentHeight, BpmHashFingerprint(parentHash));
    printf("BPM_DURABLE_TIP_BOUND height=%d id=%016llx (parent of the first extension; I1/I2 use the durable tip)\n",
           nParentHeight, (unsigned long long)BpmHashFingerprint(parentHash));
    fflush(stdout);
}

// Bind from the open authority's tip (used by the reorg path when no extension
// has run yet in this process).
static void BpmEnsureDurableTipBound(BlockIndexAuthoritativeLive* pLive)
{
    bpmr::TransitionExecutor* pExec = BpmGetExecutor();
    if (pExec->TipInitialized()) return;
    const BlockIndexTipAuthority* pTip = pLive ? pLive->TipAuthority() : NULL;
    const BlockIndexTipRead tip = pTip ? pTip->GetTip() : BlockIndexTipRead();
    uint64_t nHeight = 0;
    uint64_t nId = 0;
    if (pTip != NULL && tip.status == BLOCK_INDEX_TIP_OK)
    {
        nHeight = (uint64_t)tip.height;
        nId = BpmHashFingerprint(tip.record.hash);
    }
    else if (pTip != NULL)
    {
        nHeight = (uint64_t)pTip->TipHeight();
        nId = BpmHashFingerprint(pTip->TipHash());
    }
    pExec->InitDurableTip(nHeight, nId);
    printf("BPM_DURABLE_TIP_BOUND height=%llu id=%016llx (checks I1/I2 use the durable tip)\n",
           (unsigned long long)nHeight, (unsigned long long)nId);
    fflush(stdout);
}

// core §4 (defect defect): the single writer's durable-tip mirror is the
// I1/I2 anchor. A commit that happens OUTSIDE the executor — the documented
// fail-safe inline SetBestChain fallback after a refused transition, or the
// restart-equivalent reconcile a reorg fixture performs in-process — advances the
// authoritative tip without touching that mirror. Every later extension is then
// judged against a stale tip and demoted to a durable SIDE record, and a side
// record at tip+1 cannot be promoted back (Append is idempotent; ReorgActiveTo
// requires fork < tip), so the block is finally refused by the durable-tip gate
// even though the chain is consistent. Re-align the mirror with the authority
// before a transition is judged (in EITHER direction — a fail-stop C phase can
// commit a different block at the same height, and the fail-safe fallback reorg
// can move the branch down): while cs_main is held no commit callback can run, so
// the value read here is the tip the next judgement must use.
static void BpmResyncDurableTipToAuthority(BlockIndexAuthoritativeLive* pLive)
{
    if (pLive == NULL || !pLive->IsOpen())
        return;
    bpmr::TransitionExecutor* pExec = BpmGetExecutor();
    if (!pExec->TipInitialized())
        return;                                  // first bind keeps its own contract
    const BlockIndexTipAuthority* pTip = pLive->TipAuthority();
    if (pTip == NULL)
        return;
    const uint256 logHash = pTip->TipHash();
    if (logHash == uint256(0))
        return;                                  // immutable-base window: no logical tip yet
    const uint64_t h = (uint64_t)pTip->TipHeight();
    const uint64_t id = BpmHashFingerprint(logHash);
    const uint64_t wasH = pExec->DurableTipHeight();
    const uint64_t wasId = pExec->DurableTipId();
    if (!pExec->AlignDurableTipTo(h, id))
        return;
    printf("BPM_DURABLE_TIP_RESYNC from=%llu/%016llx to=%llu/%016llx (a commit changed the authority outside the single writer)\n",
           (unsigned long long)wasH, (unsigned long long)wasId,
           (unsigned long long)h, (unsigned long long)id);
    fflush(stdout);
}

// core §3: RAII for the cs_main release window. Every path that drops cs_main
// around a BPM transition must restore exactly the same recursion levels, even if
// the executor throws (allocation failure or a future code change). The destructor
// re-locks on the same thread, so callers see an unchanged depth; a forgotten
// restore would otherwise leave the node running without cs_main.
class BpmCsMainReleaseScope
{
public:
    BpmCsMainReleaseScope(CCriticalBlock* pLocal, CCriticalBlock* pOuter)
        : pLocal_(pLocal), pOuter_(pOuter), nExtra_(0), fReleased_(false)
    {
        if (pOuter_) pOuter_->Unlock();
        pLocal_->Unlock();
        nExtra_ = ReleaseAllLockLevels(cs_main, "cs_main", __FILE__, __LINE__);
        fReleased_ = true;
    }
    ~BpmCsMainReleaseScope() { Restore(); }
    void Restore()
    {
        if (!fReleased_) return;
        fReleased_ = false;
        AcquireLockLevels(cs_main, nExtra_, "cs_main", __FILE__, __LINE__);
        if (pOuter_) pOuter_->Lock();
        pLocal_->Lock();
    }

private:
    BpmCsMainReleaseScope(const BpmCsMainReleaseScope&);
    BpmCsMainReleaseScope& operator=(const BpmCsMainReleaseScope&);
    CCriticalBlock* pLocal_;
    CCriticalBlock* pOuter_;
    int nExtra_;
    bool fReleased_;
};

// Runs one block transition through the single-writer executor. Releases cs_main
// (both levels) around a bounded submit and re-acquires it after the result; on
// timeout the SAME transition runs synchronously (fail-safe degradation).
static bpmr::TransitionOutcome BpmRunBlockTransition(
    bpmr::TransitionRequest req, BpmrPreparedCommit* pPrep,
    CCriticalBlock* pLocalCsMain, int nTimeoutMs, bpmr::TransitionResult* out)
{
    bpmr::TransitionExecutor* pExec = BpmGetExecutor();
    req.pUser = pPrep;
    // core §4 (defect): judge the transition against the REAL durable tip.
    if (pPrep != NULL)
        BpmResyncDurableTipToAuthority(pPrep->pLive);
    static std::atomic<bool> fReleaseWindow(false);
    bool fExpected = false;

    struct ReleaseWindowReset
    {
        std::atomic<bool>& flag;
        ~ReleaseWindowReset() { flag.store(false); }
    };

    if (!fReleaseWindow.compare_exchange_strong(fExpected, true))
    {
        // Another block-path thread already waits outside cs_main. Stacking a
        // second waiter buys nothing; run the same transition inline, releasing
        // cs_main only while the worker finishes its own transition.
        for (int i = 0; i < 5000; ++i)
        {
            bool fBusy = false;
            const bpmr::TransitionOutcome oc =
                pExec->TryRunInline(req, out, &fBusy);
            if (!fBusy) return oc;
            {
                BpmCsMainReleaseScope release(pLocalCsMain,
                                              BlockPathGetOuterCsMainLock());
                MilliSleep(2);
            }
        }
        if (out)
        {
            out->eOutcome = bpmr::TR_FAILED_COMMIT;
            out->strDetail = "inline fallback retry budget exhausted";
        }
        return bpmr::TR_FAILED_COMMIT;
    }

    ReleaseWindowReset windowReset{fReleaseWindow};
    bpmr::TransitionResult tr;
    bpmr::TransitionOutcome oc;
    {
        // core DEADLOCK-01: an outer caller (RPC path, MinerThread or a test
        // harness) may hold cs_main deeper than the two scopes known here.
        // Releasing only those two left cs_main held by this thread; the executor
        // worker then blocked on cs_main in BpmCommitCallback while this thread
        // waited in SubmitAndWait -> permanent deadlock (stack dump 2026-12-09).
        // The scope releases every remaining level and restores the same count on
        // every exit path, including an exception from the executor.
        BpmCsMainReleaseScope release(pLocalCsMain, BlockPathGetOuterCsMainLock());
        BpmFailpointPause("FP_BPM_BEFORE_COMMIT");
        const bool fExecuted = pExec->SubmitAndWait(req, nTimeoutMs, &tr);
        oc = tr.eOutcome;
        if (!fExecuted)
        {
            // The worker never started it (abandoned): synchronous fallback with
            // cs_main released, so the inline path can take the transition mutex.
            oc = pExec->RunInline(req, &tr);
        }
    }
    if (out) *out = tr;
    return oc;
}

static const int BPM_SUBMIT_TIMEOUT_MS = 5000;


// BPMR-FIX1: lock-free active-tip generation counter (defined here, at global
// scope, because main.cpp bumps it on every SetBestChain and miner.cpp's
// enclosing anonymous namespace would give a definition there internal linkage).
std::atomic<uint64_t> g_mining_tip_generation{0};


void BumpMiningTipGeneration()
{
    g_mining_tip_generation.fetch_add(1, std::memory_order_release);
}

// the single-writer contract (A) (APPROVED): V2 has exactly ONE writer of the authoritative state.
// The executor is no longer an option selected by a flag - it is the only path.
// BpmCheckSingleWriterPolicy() runs at startup and refuses an explicit
// -bpmsinglewriter=0, so there is no silent return to the direct path.
bool BpmSingleWriterMandatory()
{
    return g_fAuthoritativeStartup;
}

bool BpmCheckSingleWriterPolicy(std::string& strError)
{
    // No startup mode is exempt: the flag no longer selects a path anywhere, so
    // an explicit "0" is refused regardless of whether V2 engaged for this datadir.
    if (mapArgs.count("-bpmsinglewriter") == 0)
        return true;
    const std::string strVal = GetArg("-bpmsinglewriter", "");
    if (strVal == "0" || strVal == "false" || strVal == "no")
    {
        strError = "single-writer mode: -bpmsinglewriter=0 is not supported in V2; the "
                   "single-writer executor is the only path that writes the "
                   "authoritative tip (refusing a silent fallback)";
        return false;
    }
    return true;
}

uint64_t GetMiningTipGeneration()
{
    return g_mining_tip_generation.load(std::memory_order_acquire);
}namespace fs = boost::filesystem;

static bool AlreadyHave(const CInv& inv);

// S2.0-M2b: Store3A-backed V2 transparent-input coin view; full definition near
// s16_StoreAuthoritativeInputGate. ConnectInputs uses it only in the armed V2 mode.
struct s16_V2InputView;

//
// Global state
//

CCriticalSection cs_setpwalletRegistered;
set<CWallet*> setpwalletRegistered;

CCriticalSection cs_main;

CTxMemPool mempool;
//unsigned int nTransactionsUpdated = 0;

map<uint256, CBlockIndex*> mapBlockIndex;
set<pair<COutPoint, unsigned int> > setStakeSeen;

CBigNum bnProofOfWorkLimit(~uint256(0) >> 20);      // "standard" scrypt target limit for proof of work, results with 0,000244140625 proof-of-work difficulty
CBigNum bnProofOfStakeLimit(~uint256(0) >> 20);
CBigNum bnProofOfStakeLimitTestNet(~uint256(0) >> 10); // 1024x easier for testnet
CBigNum bnProofOfWorkLimitTestNet(~uint256(0) >> 16);

/** Fees smaller than this (in innovai) are considered zero fee (for relaying and mining) */
// CFeeRate minRelayTxFee = CFeeRate(SUBCENT);

// Block Variables

unsigned int nTargetSpacing     = 15;               // 15 seconds
unsigned int nStakeMinAge       = 10 * 60 * 60;     // 10 hour min stake age
unsigned int nStakeMaxAge       = -1;               // unlimited (original behavior)
unsigned int nModifierInterval  = 10 * 60;          // time to elapse before new modifier is computed
int64_t nLastCoinStakeSearchTime = GetAdjustedTime();
int nCoinbaseMaturity = 65; //75 on Mainnet I n n o v a
CBlockIndex* pindexGenesisBlock = NULL;
int nBestHeight = -1;
static CCriticalSection cs_getHeadersDiag;
static std::map<NodeId, uint64_t> mapGetHeadersSendDiagCount;
static std::map<NodeId, uint64_t> mapHeadersRecvDiagCount;

bool CollateralNReorgBlock = true;
uint256 nBestChainTrust = 0;
uint256 nBestInvalidTrust = 0;
std::set<uint256> setInvalidBlockHash;

// Candidate tip frontier — persisted subset of all-known-tips.
std::map<uint256, CandidateTipRecord> mapCandidateTips;
uint64_t nCandidateTipGeneration = 0;
bool fCandidateFrontierShadowActive = true;  // Shadow-only by default

// Peer that delivered the block currently being processed on this thread.
// Populated by ProcessBlock so trace hooks inside SetBestChain can
// attribute tip advances and reorgs to the supplying peer.
static NodeId g_nBlockTraceSourcePeer = -1;

uint256 hashBestChain = 0;
CBlockIndex* pindexBest = NULL;
int64_t nTimeBestReceived = 0;

bool fImporting = false;
bool fReindex = false;
bool fAddrIndex = false;

bool fSPVMode = false;
bool fIbdHeadersObserve = false;
bool fIbdHeaderScheduler = false;
bool fRegTestIbd = false;
// R2c.1d1/R2c.1d2a test-only default-off failpoint. It is never set by
// production configuration; it exercises local DB-failure semantics without
// changing consensus or peer policy when disabled.
bool g_testFailSetBestChainAfterCommit = false;

// S12 test-only CTxDB lifetime discriminator probes (inert when unset).
extern int g_testTxdbCloseCount;
extern void* g_testTxdbLastClosedPtr;
extern int g_testTxdbOpenCount;
extern void* g_testTxdbLastOpenedPtr;
extern void* GetGlobalTxdbPtrForTest();

void* g_testS12SeenTxdbAddr = NULL;
void* g_testS12SeenPdb = NULL;
void* g_testS12SeenGlobal = NULL;
bool g_testS12SeenPdbWasClosed = false;
int g_testS12SeenCloseCount = 0;
int g_testS12SeenOpenCount = 0;
int g_testS12SeenDeliveredEvents = 0;

static CIbdHeadersObserver g_ibdHeadersObserver(512); // OBSERVATION WINDOW, not policy

namespace
{

// Default effective ordered-IBD block request window.
static const std::size_t IBD_HEADERS_SCHEDULER_WINDOW_DEFAULT = 8192;

// Effective ordered-IBD block request window (W): how many heights ahead of
// the frontier the scheduler may hold as candidate work.  Loaded lazily from
// -ibdblockwindow on first use so the argument is read exactly once; unit
// tests reload it through ResetIbdBlockWindowConfigForTesting().
std::size_t g_nIbdBlockWindowConfigured = IBD_HEADERS_SCHEDULER_WINDOW_DEFAULT;
bool g_nIbdBlockWindowLoaded = false;

std::size_t LoadIbdBlockWindowConfig()
{
    const std::size_t nMin = 512;
    const std::size_t nMax = 16384;
    std::size_t nRaw = IBD_HEADERS_SCHEDULER_WINDOW_DEFAULT;
    if (mapArgs.count("-ibdblockwindow"))
    {
        int64_t nParse = 0;
        if (ParseInt64(mapArgs["-ibdblockwindow"], &nParse) && nParse >= 1)
            nRaw = (std::size_t)nParse;
    }
    if (nRaw < nMin)
        nRaw = nMin;
    if (nRaw > nMax)
        nRaw = nMax;
    return nRaw;
}

} // namespace

std::size_t GetIbdBlockWindow()
{
    if (!g_nIbdBlockWindowLoaded)
    {
        g_nIbdBlockWindowConfigured = LoadIbdBlockWindowConfig();
        g_nIbdBlockWindowLoaded = true;
        ibdmetrics::Get().scheduler_block_window.store(
            (int64_t)g_nIbdBlockWindowConfigured, std::memory_order_relaxed);
    }
    return g_nIbdBlockWindowConfigured;
}

void ResetIbdBlockWindowConfigForTesting()
{
    g_nIbdBlockWindowLoaded = false;
}

bool IbdHeadersControlPlaneEnabled()
{
    return fIbdHeadersObserve || fIbdHeaderScheduler;
}

static bool IbdHeaderSchedulerSelectActive()
{
    return fIbdHeaderScheduler && !fSPVMode && IsInitialBlockDownload();
}

namespace
{
struct IbdHeaderSchedulerState
{
    std::map<uint256, std::set<NodeId> > invAvailability;
    uint64_t refillCalls;
    uint64_t refillAdmissions;
    uint64_t incrementalRefillCalls;
    uint64_t fullRefillCalls;
    uint64_t incrementalEntriesExamined;
    uint64_t fullEntriesExamined;
    uint64_t incrementalAdmitted;
    uint64_t incrementalRefillUs;
    uint64_t fullRefillUs;
    std::vector<uint256> cursorWindow;
    std::vector<NodeId> cursorPeers;
    uint256 cursorFrontier;
    uint256 cursorTip;
    int cursorHeight;
    uint64_t availabilityEpoch;
    uint64_t cursorAvailabilityEpoch;
    bool cursorValid;
    bool cursorInvalidated;
    bool cursorRecoveryNeeded;
    size_t cursorNextIndex;
    size_t cursorPendingSlots;
    uint64_t refillRound;
    uint64_t cursorRound;
    uint64_t fallbackCount;
    uint64_t invInsideWindow;
    uint64_t invBeforeWindow;
    uint64_t invAfterWindow;
    uint64_t invOffBranch;
    uint64_t invUnknown;
    uint64_t invPrevented;
    // Progress-aware expiration state (Phase 2).  Each hash admitted to the
    // ordered pipeline records the connected frontier height at admission; the
    // expiry path compares it against the live frontier to decide whether a
    // request whose fixed wire-origin deadline passed is being legitimately
    // approached (defer) or truly abandoned (expire).  Entries are pruned to
    // ~one window in the refill so the map stays bounded.
    std::map<uint256, int> orderedRequestFrontierBaseline;
    uint256 orderedRequestFrontierBaselinePruneCursor;
    bool orderedRequestFrontierBaselinePruneCursorValid;
    uint64_t baselinePruneEntriesExamined;
    uint64_t baselinePruneEntriesErased;
    uint64_t orderedExpiryDeferredDueProgress;
    uint64_t orderedExpiryActual;
    // FRONT_PREEMPT (v1): decision counters for ordered-head slot migration.
    uint64_t frontPreemptAttempts;
    uint64_t frontPreemptTransfers;

    IbdHeaderSchedulerState()
        : refillCalls(0), refillAdmissions(0), incrementalRefillCalls(0),
          fullRefillCalls(0), incrementalEntriesExamined(0),
          fullEntriesExamined(0), incrementalAdmitted(0),
          incrementalRefillUs(0), fullRefillUs(0), refillRound(0),
          cursorRound(0), fallbackCount(0),
          invInsideWindow(0), invBeforeWindow(0), invAfterWindow(0),
          invOffBranch(0), invUnknown(0), invPrevented(0),
          orderedRequestFrontierBaselinePruneCursorValid(false),
          baselinePruneEntriesExamined(0), baselinePruneEntriesErased(0),
          orderedExpiryDeferredDueProgress(0), orderedExpiryActual(0),
          frontPreemptAttempts(0), frontPreemptTransfers(0)
    {
    }

    void Clear()
    {
        invAvailability.clear();
        refillCalls = 0;
        refillAdmissions = 0;
        incrementalRefillCalls = 0;
        fullRefillCalls = 0;
        incrementalEntriesExamined = 0;
        fullEntriesExamined = 0;
        incrementalAdmitted = 0;
        incrementalRefillUs = 0;
        fullRefillUs = 0;
        cursorWindow.clear();
        cursorPeers.clear();
        cursorFrontier = 0;
        cursorTip = 0;
        cursorHeight = -1;
        availabilityEpoch = 0;
        cursorAvailabilityEpoch = 0;
        cursorValid = false;
        cursorInvalidated = false;
        cursorRecoveryNeeded = false;
        cursorNextIndex = 0;
        cursorPendingSlots = 0;
        refillRound = 0;
        cursorRound = 0;
        fallbackCount = 0;
        invInsideWindow = 0;
        invBeforeWindow = 0;
        invAfterWindow = 0;
        invOffBranch = 0;
        invUnknown = 0;
        invPrevented = 0;
        orderedRequestFrontierBaseline.clear();
        orderedRequestFrontierBaselinePruneCursor = 0;
        orderedRequestFrontierBaselinePruneCursorValid = false;
        baselinePruneEntriesExamined = 0;
        baselinePruneEntriesErased = 0;
        orderedExpiryDeferredDueProgress = 0;
        orderedExpiryActual = 0;
        frontPreemptAttempts = 0;
        frontPreemptTransfers = 0;
    }

    void RemovePeer(NodeId peer)
    {
        ++availabilityEpoch;
        for (std::map<uint256, std::set<NodeId> >::iterator it =
                 invAvailability.begin(); it != invAvailability.end();)
        {
            it->second.erase(peer);
            if (it->second.empty())
                invAvailability.erase(it++);
            else
                ++it;
        }
    }
};

static IbdHeaderSchedulerState g_ibdHeaderSchedulerState;
static CBlockIndex g_ibdHeaderSchedulerTestTip;
static uint256 g_ibdHeaderSchedulerTestHash;
static CBlockIndex* g_ibdHeaderSchedulerSavedPindexBest = NULL;
static uint256 g_ibdHeaderSchedulerSavedHashBestChain;
static int g_ibdHeaderSchedulerSavedBestHeight = -1;
static bool g_ibdHeaderSchedulerTestAnchorActive = false;
}

static const size_t ORDERED_BASELINE_PRUNE_BUDGET = 64;

static void PruneOrderedRequestFrontierBaselineBounded(
    const CIbdHeaderGraph& graph, int nFrontierHeight)
{
    std::map<uint256, int>& baseline =
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline;
    if (baseline.empty())
    {
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursor = 0;
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursorValid = false;
        return;
    }

    size_t nBudget = std::min<size_t>(ORDERED_BASELINE_PRUNE_BUDGET,
                                      baseline.size());
    std::map<uint256, int>::iterator it =
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursorValid
            ? baseline.lower_bound(
                  g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursor)
            : baseline.begin();
    if (it == baseline.end())
        it = baseline.begin();

    for (size_t i = 0; i < nBudget && !baseline.empty(); ++i)
    {
        if (it == baseline.end())
            it = baseline.begin();
        std::map<uint256, int>::iterator current = it++;
        ++g_ibdHeaderSchedulerState.baselinePruneEntriesExamined;
        const CIbdHeaderNode* nB = graph.Lookup(current->first);
        if (nB == NULL || !nB->IsAnchored() ||
            nB->height <= nFrontierHeight ||
            (size_t)(nB->height - nFrontierHeight) > GetIbdBlockWindow())
        {
            baseline.erase(current);
            ++g_ibdHeaderSchedulerState.baselinePruneEntriesErased;
        }
    }

    if (baseline.empty())
    {
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursor = 0;
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursorValid = false;
    }
    else
    {
        if (it == baseline.end())
            it = baseline.begin();
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursor = it->first;
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursorValid = true;
    }
}

void AdvanceIbdHeaderSchedulerRound()
{
    ++g_ibdHeaderSchedulerState.refillRound;
}

void ResetIbdHeaderSchedulerStateForTesting()
{
    g_ibdHeaderSchedulerState.Clear();
    g_ibdHeadersObserver.SetEnabled(false);
    if (g_ibdHeaderSchedulerTestAnchorActive)
    {
        pindexBest = g_ibdHeaderSchedulerSavedPindexBest;
        hashBestChain = g_ibdHeaderSchedulerSavedHashBestChain;
        nBestHeight = g_ibdHeaderSchedulerSavedBestHeight;
        g_ibdHeaderSchedulerSavedPindexBest = NULL;
        g_ibdHeaderSchedulerSavedHashBestChain = 0;
        g_ibdHeaderSchedulerSavedBestHeight = -1;
        g_ibdHeaderSchedulerTestAnchorActive = false;
    }
    g_ibdHeaderSchedulerTestHash = 0;
    g_ibdHeaderSchedulerTestTip = CBlockIndex();
}

bool SeedIbdHeaderSchedulerAnchorForTesting(const uint256& hash, int height)
{
    if (!g_ibdHeaderSchedulerTestAnchorActive)
    {
        g_ibdHeaderSchedulerSavedPindexBest = pindexBest;
        g_ibdHeaderSchedulerSavedHashBestChain = hashBestChain;
        g_ibdHeaderSchedulerSavedBestHeight = nBestHeight;
        g_ibdHeaderSchedulerTestAnchorActive = true;
    }
    g_ibdHeaderSchedulerTestHash = hash;
    g_ibdHeaderSchedulerTestTip = CBlockIndex();
    g_ibdHeaderSchedulerTestTip.phashBlock = &g_ibdHeaderSchedulerTestHash;
    g_ibdHeaderSchedulerTestTip.nHeight = height;
    pindexBest = &g_ibdHeaderSchedulerTestTip;
    hashBestChain = hash;
    nBestHeight = height;
    g_ibdHeadersObserver.SetEnabled(true);
    return g_ibdHeadersObserver.UpdateAnchor(hash, height);
}

bool SeedIbdHeaderSchedulerHeadersForTesting(NodeId peer,
    const std::vector<std::pair<uint256, uint256> >& headers)
{
    g_ibdHeadersObserver.SetEnabled(true);
    g_ibdHeadersObserver.ObserveHeaders(peer, headers, 0);
    return headers.empty() ||
           g_ibdHeadersObserver.Graph().Lookup(headers.back().first) != NULL;
}

bool ActivateIbdHeaderSchedulerBranchForTesting(const uint256& tip)
{
    g_ibdHeadersObserver.SetEnabled(true);
    CIbdHeaderGraph& graph = const_cast<CIbdHeaderGraph&>(
        g_ibdHeadersObserver.Graph());
    return graph.ActivateBranch(tip);
}

void SeedIbdHeaderSchedulerInvAvailabilityForTesting(NodeId peer,
    const uint256& hash)
{
    if (g_ibdHeaderSchedulerState.invAvailability[hash].insert(peer).second)
        ++g_ibdHeaderSchedulerState.availabilityEpoch;
}

static bool PrepareIbdHeadersObserverRequest(CNode* pnode, CBlockLocator& locatorOut)
{
    if (!IbdHeadersControlPlaneEnabled() || fSPVMode || !pnode || pnode->fClient ||
        pnode->fOneShot || !IsInitialBlockDownload() || !pindexBest)
        return false;
    g_ibdHeadersObserver.SetEnabled(true);
    g_ibdHeadersObserver.SetLookaheadCap(
        GetIbdBlockWindow() + IBD_HEADER_LOOKAHEAD_CAP_MARGIN,
        GetIbdBlockWindow() + IBD_HEADER_LOOKAHEAD_RESUME_MARGIN);
    if (!g_ibdHeadersObserver.UpdateAnchor(pindexBest->GetBlockHash(),
                                           pindexBest->nHeight))
        return false;
    // Stage 3 bounded lookahead: never issue a header request when the graph
    // already holds at least the cap ahead of the frontier.  The graph tip
    // cannot be pushed beyond the cap by a new batch, BuildContinuationLocator
    // cost stays bounded, and this also guards the timeout/retry paths from
    // re-requesting headers that are already in hand.
    const CIbdHeaderNode* graphTip = g_ibdHeadersObserver.Graph().ActiveTip();
    if (graphTip && graphTip->height - pindexBest->nHeight >=
            (int)(GetIbdBlockWindow() + IBD_HEADER_LOOKAHEAD_CAP_MARGIN))
        return false;
    const std::vector<uint256> hashes =
        g_ibdHeadersObserver.Graph().BuildContinuationLocator();
    if (hashes.empty()) return false;
    g_ibdHeadersObserver.MarkHeaderRequest(pnode->GetId());
    locatorOut = CBlockLocator(hashes);
    printf("IBD_HEADERS_OBSERVE event=getheaders_intent peer=%lld locator_size=%zu locator_first=%s locator_last=%s anchor_height=%d\n",
           (long long)pnode->GetId(), hashes.size(), hashes.front().ToString().c_str(),
           hashes.back().ToString().c_str(), g_ibdHeadersObserver.Graph().AnchorHeight());
    return true;
}

static void TraceIbdHeadersObserverEvent(const char* event, CNode* pnode,
    const uint256& hash, int knownHeight)
{
    if (!IbdHeadersControlPlaneEnabled() || !IsInitialBlockDownload()) return;
    LOCK(cs_main);
    if (!g_ibdHeadersObserver.Enabled()) return;
    CIbdHeadersObserver::Classification c =
        g_ibdHeadersObserver.Classify(hash, knownHeight);
    unsigned int kind = strcmp(event, "request") == 0 ? 0 :
                        strcmp(event, "receive") == 0 ? 1 : 2;
    g_ibdHeadersObserver.RecordClassification(kind, c);
    const CIbdHeaderNode* tip = g_ibdHeadersObserver.Graph().ActiveTip();
    printf("IBD_HEADERS_OBSERVE event=%s peer=%lld hash=%s class=%s anchor_height=%d graph_tip_height=%d graph_ahead=%d\n",
           event, pnode ? (long long)pnode->GetId() : -1LL,
           hash.ToString().c_str(),
           CIbdHeadersObserver::ClassificationName(c),
           g_ibdHeadersObserver.Graph().HasAnchor() ?
               g_ibdHeadersObserver.Graph().AnchorHeight() : -1,
           tip ? tip->height : -1,
           tip && g_ibdHeadersObserver.Graph().HasAnchor() ?
               tip->height - g_ibdHeadersObserver.Graph().AnchorHeight() : -1);
}

void InvalidateIbdHeaderSchedulerRefillCursor()
{
    g_ibdHeaderSchedulerState.cursorInvalidated = true;
}

void MarkIbdHeaderSchedulerRecoveryNeeded()
{
    g_ibdHeaderSchedulerState.cursorRecoveryNeeded = true;
}

void IbdHeadersObserverPeerDisconnected(NodeId peer)
{
    if (!IbdHeadersControlPlaneEnabled()) return;
    TRY_LOCK(cs_main, lockMain);
    if (lockMain)
    {
        g_ibdHeadersObserver.RemovePeer(peer);
        g_ibdHeaderSchedulerState.RemovePeer(peer);
    }
}
bool fSPVHeadersOnly = false;
int nSPVStartHeight = 0;

bool fHybridSPV = false;
bool fDisableWallet = false;   // walletless mode (-disablewallet)
bool fSPVStakingEnabled = false;
StakingMode nStakingMode = STAKE_TRANSPARENT;
CCriticalSection cs_stakingMode;

int nLastFinalizedHeight = 0;
uint256 hashLastFinalized = 0;

CMedianFilter<int> cPeerBlockCounts(5, 0); // Amount of blocks that other nodes claim to have

map<uint256, CBlock*> mapOrphanBlocks;
multimap<uint256, CBlock*> mapOrphanBlocksByPrev;
map<uint256, NodeId> mapOrphanBlocksByNode;
map<NodeId, int> mapOrphanCountByNode;
set<pair<COutPoint, unsigned int> > setStakeSeenOrphan;

void EraseStakeSeenOrphanIfUnreferenced(const std::pair<COutPoint, unsigned int>& stake)
{
    if (!setStakeSeenOrphan.count(stake))
        return;
    for (std::map<uint256, CBlock*>::const_iterator mi = mapOrphanBlocks.begin();
         mi != mapOrphanBlocks.end(); ++mi)
    {
        if (mi->second->IsProofOfStake() &&
            mi->second->GetProofOfStake() == stake)
            return;
    }
    setStakeSeenOrphan.erase(stake);
}

static int GetPeerOrphanCount(NodeId nodeid)
{
    std::map<NodeId, int>::const_iterator it = mapOrphanCountByNode.find(nodeid);
    return it == mapOrphanCountByNode.end() ? 0 : it->second;
}

// Hard per-peer orphan storage cap.  The deferred request scheduler no longer
// subtracts orphan storage pressure from the active request budget, so this
// predicate is the sole enforcement point that keeps one peer's orphan
// storage bounded at MAX_ORPHAN_BLOCKS_PER_PEER.  Kept behavior-identical to
// the inline checks it replaces; extracted so the cap is unit-testable.
bool PeerOrphanStorageLimitExceeded(NodeId peer, int* pnOrphanCountPeer)
{
    const int nOrphanCountPeer = GetPeerOrphanCount(peer);
    if (pnOrphanCountPeer)
        *pnOrphanCountPeer = nOrphanCountPeer;
    return nOrphanCountPeer >= MAX_ORPHAN_BLOCKS_PER_PEER;
}

// Returns 1 when the local active-chain tip is an ancestor of the peer's
// advertised best-known block, 0 when the peer is on a competing branch, and
// -1 when the peer's best-known block is unknown or too deep to check.
// PM1-P0-06 A1-b: non-static so the dedicated by-value parity suite can exercise
// both the legacy raw walk and the authoritative by-value branch directly.
int TipAncestorOfPeerBestKnown(const uint256& hashPeerBest)
{
    if (hashPeerBest == 0)
        return -1;
    if (g_fAuthoritativeStartup)
    {
        // PM1-P0-06 A1: authoritative by-value. No persistent mapBlockIndex
        // residency or raw pprev walk is required; the peer-best identity and
        // its ancestry are resolved through the V2 authority by value.
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        if (live == NULL || !live->IsOpen())
            return -1;
        BlockIndexSnapshot peer;
        std::string perr;
        if (live->ResolveBlockSnapshot(hashPeerBest, &peer, &perr) != BlockIndexHotStatus::OK || !peer.found)
            return -1; // unknown peer best
        if (peer.height < nBestHeight)
            return 0;
        uint256 cur = peer.hash;
        int curHeight = peer.height;
        for (int i = 0; i < 8000000; ++i)
        {
            if (curHeight == nBestHeight)
                return (cur == hashBestChain) ? 1 : 0;
            if (curHeight < nBestHeight)
                return 0;
            BlockIndexSnapshot sn;
            std::string err;
            if (live->ResolveBlockSnapshot(cur, &sn, &err) != BlockIndexHotStatus::OK || !sn.found)
                return -1; // required record unavailable -> unknown
            if (sn.hashPrev == uint256(0))
                return 0;  // parentless boundary above nBestHeight
            cur = sn.hashPrev;
            curHeight = sn.height - 1;
        }
        return -1;
    }
    std::map<uint256, CBlockIndex*>::const_iterator mi =
        mapBlockIndex.find(hashPeerBest);
    if (mi == mapBlockIndex.end())
        return -1;
    const CBlockIndex* pindex = mi->second;
    if (pindex->nHeight < nBestHeight)
        return 0;
    for (int i = 0; pindex != NULL && i < 8000000; ++i, pindex = pindex->pprev)
    {
        if (pindex->nHeight == nBestHeight)
            return (pindex->GetBlockHash() == hashBestChain) ? 1 : 0;
        if (pindex->nHeight < nBestHeight)
            return 0;
    }
    return -1;
}

bool ShouldSkipBlockInvForOrphanPressure(CNode* pfrom, const CInv& inv,
                                          bool fAlreadyHave,
                                          int* pnOrphanCountPeer,
                                          int* pnQueuedBlockRequests,
                                          int* pnSentBlockRequests,
                                          int* pnProjectedPressure)
{
    AssertLockHeld(cs_main);
    if (pnOrphanCountPeer)
        *pnOrphanCountPeer = 0;
    if (pnQueuedBlockRequests)
        *pnQueuedBlockRequests = 0;
    if (pnSentBlockRequests)
        *pnSentBlockRequests = 0;
    if (pnProjectedPressure)
        *pnProjectedPressure = 0;
    if (pfrom == NULL || fAlreadyHave || inv.type != MSG_BLOCK)
        return false;
    if (!IsInitialBlockDownload())
        return false;

    const int nOrphanCountPeer = GetPeerOrphanCount(pfrom->GetId());
    const int nQueuedBlockRequests = (int)pfrom->setAskForBlocks.size();
    const int nSentBlockRequests = (int)pfrom->setBlocksInFlight.size();
    const int nProjectedPressure = nOrphanCountPeer +
        nQueuedBlockRequests + nSentBlockRequests;
    if (pnOrphanCountPeer)
        *pnOrphanCountPeer = nOrphanCountPeer;
    if (pnQueuedBlockRequests)
        *pnQueuedBlockRequests = nQueuedBlockRequests;
    if (pnSentBlockRequests)
        *pnSentBlockRequests = nSentBlockRequests;
    if (pnProjectedPressure)
        *pnProjectedPressure = nProjectedPressure;
    return nProjectedPressure >= MAX_PROJECTED_ORPHAN_PRESSURE;
}

static void BlockRequestTraceOrphanPressure(CNode* pfrom, int nOrphanCountPeer,
                                            int nQueuedBlockRequests,
                                            int nSentBlockRequests,
                                            int nProjectedPressure)
{
    if (!BlockRequestTraceEnabled() || pfrom == NULL)
        return;

    static std::map<NodeId, int64_t> mapLastTraceByPeer;
    const int64_t nNow = GetTimeMicros();
    int64_t& nLastTrace = mapLastTraceByPeer[pfrom->GetId()];
    if (nLastTrace != 0 && nNow - nLastTrace < 10 * 1000000)
        return;
    nLastTrace = nNow;

    printf("BLOCKREQTRACE time_us=%lld event=ORPHAN_PRESSURE peer=%d addr=%s orphan_count=%d queued_blocks=%d sent_blocks=%d projected_pressure=%d budget=%d hard_limit=%d ask_queue=%u local_height=%d\n",
           (long long)nNow, pfrom->GetId(), pfrom->addrName.c_str(),
           nOrphanCountPeer, nQueuedBlockRequests, nSentBlockRequests,
           nProjectedPressure, MAX_PROJECTED_ORPHAN_PRESSURE,
           MAX_ORPHAN_BLOCKS_PER_PEER,
           (unsigned int)pfrom->mapAskFor.size(),
           nBestHeight);
}



static int CountGlobalActiveBlockRequests(CNode* extraPeer,
                                          bool* pfVNodesLockFailed = NULL)
{
    int nGlobalActive = 0;
    TRY_LOCK(cs_vNodes, lockNodes);
    if (pfVNodesLockFailed)
        *pfVNodesLockFailed = !lockNodes;
    if (lockNodes)
    {
        for (std::vector<CNode*>::const_iterator it = vNodes.begin();
             it != vNodes.end(); ++it)
        {
            const CNode* pnode = *it;
            if (pnode == NULL)
                continue;
            nGlobalActive += (int)pnode->setAskForBlocks.size();
            nGlobalActive += (int)pnode->setBlocksInFlight.size();
        }
    }
    if (!lockNodes)
        return GetMaxActiveBlockRequestsGlobal() + 1;
    else if (extraPeer != NULL &&
             std::find(vNodes.begin(), vNodes.end(), extraPeer) == vNodes.end())
    {
        nGlobalActive += (int)extraPeer->setAskForBlocks.size();
        nGlobalActive += (int)extraPeer->setBlocksInFlight.size();
    }
    return nGlobalActive;
}

int GetDeferredBlockRequestBudget(CNode* pfrom,
                                  int* pnOrphanCountPeer,
                                  int* pnQueuedBlockRequests,
                                  int* pnSentBlockRequests,
                                  int* pnPeerActivePressure,
                                  int* pnGlobalActivePressure)
{
    AssertLockHeld(cs_main);
    if (pnOrphanCountPeer)
        *pnOrphanCountPeer = 0;
    if (pnQueuedBlockRequests)
        *pnQueuedBlockRequests = 0;
    if (pnSentBlockRequests)
        *pnSentBlockRequests = 0;
    if (pnPeerActivePressure)
        *pnPeerActivePressure = 0;
    if (pnGlobalActivePressure)
        *pnGlobalActivePressure = 0;
    if (pfrom == NULL || !IsInitialBlockDownload())
    {
        if (pfrom != NULL)
        {
            const int nOldZero = pfrom->nDeferredBudgetZero.exchange(
                0, std::memory_order_relaxed);
            ibdmetrics::PeerZeroStateChange(nOldZero, 0);
        }
        return GetMaxActiveBlockRequestsPerPeer();
    }

    const int nOrphanCountPeer = GetPeerOrphanCount(pfrom->GetId());
    const int nQueuedBlockRequests = (int)pfrom->setAskForBlocks.size();
    const int nSentBlockRequests = (int)pfrom->setBlocksInFlight.size();
    // Request pressure only: queued + in-flight block requests.  Orphan
    // storage pressure is deliberately NOT subtracted from the active
    // transport budget -- a peer that holds many orphans must still be able
    // to request and download the missing chain.  Orphan storage is bounded
    // separately by the hard storage caps (MAX_ORPHAN_BLOCKS_PER_PEER /
    // DEFAULT_MAX_ORPHAN_BLOCKS) enforced on the receive path.
    const int nPeerActivePressure = nQueuedBlockRequests + nSentBlockRequests;
    bool fVNodesLockFailed = false;
    const int nGlobalActivePressure =
        CountGlobalActiveBlockRequests(pfrom, &fVNodesLockFailed);
    if (pnOrphanCountPeer)
        *pnOrphanCountPeer = nOrphanCountPeer;
    if (pnQueuedBlockRequests)
        *pnQueuedBlockRequests = nQueuedBlockRequests;
    if (pnSentBlockRequests)
        *pnSentBlockRequests = nSentBlockRequests;
    if (pnPeerActivePressure)
        *pnPeerActivePressure = nPeerActivePressure;
    if (pnGlobalActivePressure)
        *pnGlobalActivePressure = nGlobalActivePressure;

    const int nPeerBudget = GetMaxActiveBlockRequestsPerPeer() - nPeerActivePressure;
    const int nGlobalBudget = GetMaxActiveBlockRequestsGlobal() - nGlobalActivePressure;
    const int nBudget = std::max(0, std::min(nPeerBudget, nGlobalBudget));

    {
        ibdmetrics::Counters& metrics = ibdmetrics::Get();
        metrics.scheduler_budget_per_peer.store(
            GetMaxActiveBlockRequestsPerPeer(), std::memory_order_relaxed);
        metrics.scheduler_budget_global.store(
            GetMaxActiveBlockRequestsGlobal(), std::memory_order_relaxed);
        metrics.deferred_budget_calls.fetch_add(1, std::memory_order_relaxed);
        if (nBudget > 0)
            metrics.deferred_budget_positive.fetch_add(
                1, std::memory_order_relaxed);
        else
        {
            metrics.deferred_budget_zero.fetch_add(1, std::memory_order_relaxed);
            if (nPeerBudget <= 0)
                metrics.deferred_budget_zero_peer_pressure.fetch_add(
                    1, std::memory_order_relaxed);
            if (nGlobalBudget <= 0)
                metrics.deferred_budget_zero_global_pressure.fetch_add(
                    1, std::memory_order_relaxed);
            if (fVNodesLockFailed)
                metrics.deferred_budget_zero_vnodes_lock_failed.fetch_add(
                    1, std::memory_order_relaxed);
        }
        ibdmetrics::AtomicMax(metrics.peer_pressure_max, nPeerActivePressure);
        ibdmetrics::AtomicMax(metrics.orphan_pressure_max, nOrphanCountPeer);
    }

    const int nZero = nBudget == 0 ? 1 : 0;
    const int nOldZero = pfrom->nDeferredBudgetZero.exchange(
        nZero, std::memory_order_relaxed);
    ibdmetrics::PeerZeroStateChange(nOldZero, nZero);

    return nBudget;
}

static void RecordIbdHeaderSchedulerInvAvailability(CNode* pfrom,
                                                    const uint256& hash)
{
    if (pfrom == NULL || hash == 0)
        return;
    if (g_ibdHeaderSchedulerState.invAvailability[hash].insert(pfrom->GetId()).second)
        ++g_ibdHeaderSchedulerState.availabilityEpoch;
}

struct IbdHeaderSchedulerActiveAncestorEvidence
{
    std::vector<std::set<NodeId> > exactSources;
    std::map<int64_t, int> deepestActiveHeight;
};

static IbdHeaderSchedulerActiveAncestorEvidence
IbdHeaderSchedulerBuildActiveAncestorEvidence(
    const std::vector<uint256>& activeWindow)
{
    IbdHeaderSchedulerActiveAncestorEvidence evidence;
    evidence.exactSources.resize(activeWindow.size());
    evidence.deepestActiveHeight =
        g_ibdHeadersObserver.ActiveHeaderSourceClaims();
    for (size_t i = 0; i < activeWindow.size(); ++i)
    {
        const std::vector<int64_t> sources =
            g_ibdHeadersObserver.HeaderSources(activeWindow[i]);
        evidence.exactSources[i].insert(sources.begin(), sources.end());
    }
    return evidence;
}


int GetIbdHeaderHeadPrefixHeight()
{
    const std::size_t W = GetIbdBlockWindow();
    return (int)std::min<std::size_t>(512, std::max<std::size_t>(64, W / 8));
}

int GetIbdHeaderRedundancyPrefixHeight()
{
    const std::size_t W = GetIbdBlockWindow();
    return (int)std::min<std::size_t>(256, std::max<std::size_t>(32, W / 32));
}

static bool IbdHeaderSchedulerHashNeedsRedundancy(int nHeight,
                                                  int nFrontierHeight)
{
    if (nHeight <= nFrontierHeight)
        return false;
    const int nRedundancyPrefix = GetIbdHeaderRedundancyPrefixHeight();
    return nHeight <= nFrontierHeight + nRedundancyPrefix;
}

// Stage 4 hard quality gate: for head-prefix positions, a candidate peer must
// have (1) at least 2 confirmed recent block deliveries, (2) an EWMA delivery
// latency no more than 1.5x the median across active peers with samples, and
// (3) no timeout in the last IBD_PEER_QUALITY_TIMEOUT_COOLDOWN_US.  To avoid
// draining the pipeline when history is insufficient or every peer fails the
// criteria, the gate is bypassed when the filtered set would be empty.
static bool IbdPeerQualifiesForHeadPrefix(CNode* pnode,
    int64_t nMedianLatencyUs, bool fHaveEnoughHistory)
{
    if (pnode == NULL) return false;
    const IbdPeerQualitySnapshot snap = pnode->GetIbdQualitySnapshot();
    // Criterion 1: at least 2 confirmed recent block deliveries.
    if (snap.releases_by_receive < 2)
        return false;
    // Criterion 3: not in timeout cooldown.
    if (snap.last_timeout_time_us > 0)
    {
        const int64_t nNowUs = CNode::QualityNowUs();
        if (nNowUs - snap.last_timeout_time_us <
            IBD_PEER_QUALITY_TIMEOUT_COOLDOWN_US)
            return false;
    }
    // Criterion 2: latency <= 1.5 * median (only if enough history exists).
    if (fHaveEnoughHistory && snap.has_latency_sample &&
        snap.latency_ewma_us > nMedianLatencyUs + nMedianLatencyUs / 2)
        return false;
    return true;
}

struct IbdHeaderSchedulerCandidateSet
{
    std::vector<CNode*> qualified;
    std::vector<CNode*> all;
};

static IbdHeaderSchedulerCandidateSet IbdHeaderSchedulerCandidatePeers(
    const uint256& hash, size_t activeIndex, int activeHeight,
    const IbdHeaderSchedulerActiveAncestorEvidence& evidence,
    const std::vector<CNode*>& vNodesCopy,
    int nFrontierHeight)
{
    IbdHeaderSchedulerCandidateSet result;

    // BlockCandidateSources(H) = ExactSources(H) union InvAvailability(H)
    // union InferredActiveAncestorSources(H).  The inferred set contains a
    // peer only when its deepest exact claim is STRICTLY above H in this
    // current active-window snapshot.  Reported heights are never evidence.
    std::set<NodeId> peerIds;
    if (activeIndex < evidence.exactSources.size())
        peerIds.insert(evidence.exactSources[activeIndex].begin(),
                       evidence.exactSources[activeIndex].end());
    for (std::map<int64_t, int>::const_iterator it =
             evidence.deepestActiveHeight.begin();
         it != evidence.deepestActiveHeight.end(); ++it)
        if (it->second > activeHeight)
            peerIds.insert(it->first);
    std::map<uint256, std::set<NodeId> >::const_iterator itAvail =
        g_ibdHeaderSchedulerState.invAvailability.find(hash);
    if (itAvail != g_ibdHeaderSchedulerState.invAvailability.end())
        peerIds.insert(itAvail->second.begin(), itAvail->second.end());

    std::vector<CNode*> all;
    for (std::vector<CNode*>::const_iterator it = vNodesCopy.begin();
         it != vNodesCopy.end(); ++it)
    {
        CNode* pnode = *it;
        if (pnode == NULL || pnode->fDisconnect || pnode->fClient ||
            pnode->fOneShot || pnode->nVersion == 0)
            continue;
        if (peerIds.count(pnode->GetId()) == 0)
            continue;
        all.push_back(pnode);
    }

    // Stage 4 hard quality gate: only for the head-prefix region
    // (frontier, frontier + HP].  Outside the head-prefix the existing
    // candidate rules are unchanged.
    std::vector<CNode*> qualified;
    const std::size_t nHeadPrefix = GetIbdHeaderHeadPrefixHeight();
    if (activeHeight > nFrontierHeight &&
        (std::size_t)(activeHeight - nFrontierHeight) <= nHeadPrefix)
    {
        // Collect EWMA latencies from all active peers that have samples, so
        // the median is computed over the peer population, not only over peers
        // that happen to be candidates for this hash.
        std::vector<int64_t> vLatencies;
        for (std::vector<CNode*>::const_iterator it = vNodesCopy.begin();
             it != vNodesCopy.end(); ++it)
        {
            CNode* pnode = *it;
            if (pnode == NULL || pnode->fDisconnect || pnode->fClient ||
                pnode->fOneShot || pnode->nVersion == 0)
                continue;
            const IbdPeerQualitySnapshot snap = pnode->GetIbdQualitySnapshot();
            if (snap.has_latency_sample)
                vLatencies.push_back(snap.latency_ewma_us);
        }
        const bool fHaveEnoughHistory = vLatencies.size() >= 2;
        int64_t nMedianLatencyUs = 0;
        if (fHaveEnoughHistory)
        {
            std::sort(vLatencies.begin(), vLatencies.end());
            const size_t n = vLatencies.size();
            nMedianLatencyUs = (vLatencies[(n - 1) / 2] + vLatencies[n / 2]) / 2;
        }

        for (std::vector<CNode*>::const_iterator it = all.begin();
             it != all.end(); ++it)
        {
            if (IbdPeerQualifiesForHeadPrefix(*it, nMedianLatencyUs,
                                              fHaveEnoughHistory))
                qualified.push_back(*it);
        }
    }

    // Primary selection uses the qualified set when non-empty, otherwise falls
    // back to all candidates.  Backup selection always uses the qualified set
    // (empty outside the head-prefix or when no peer passes the gate).
    result.qualified = qualified;
    result.all = qualified.empty() ? all : qualified;
    return result;
}

static int64_t IbdHeaderSchedulerPeerScore(const CNode* pnode,
                                          int64_t nNow,
                                          int64_t nMaxPeerHeight)
{
    int64_t nPeerHeight = std::max((int64_t)pnode->nBestKnownHeight,
                                   (int64_t)pnode->nChainHeight);
    if (nPeerHeight < 0)
        nPeerHeight = 0;

    int64_t nScore = nPeerHeight * 1000000;
    if (nMaxPeerHeight > nPeerHeight)
        nScore -= (nMaxPeerHeight - nPeerHeight) * 10000;
    if (pnode->nLastHeightUpdate > 0 && nNow - pnode->nLastHeightUpdate <= 120)
        nScore += 250000;
    if (pnode->nLastBlockRecv > 0 && nNow - pnode->nLastBlockRecv <= 300)
        nScore += 500000;
    if (!pnode->setBlocksInFlight.empty())
        nScore += 100000;
    if (pnode->nBlocksReceivedInBatch > 0)
        nScore += 50000;
    if (pnode->nPingUsecTime > 0)
    {
        const int64_t nPingBonus = 300000 - (pnode->nPingUsecTime / 10);
        if (nPingBonus > 0)
            nScore += nPingBonus;
    }
    if (nNow - pnode->nTimeConnected < 120)
        nScore += 10000;
    if (pnode->fDisconnect)
        nScore -= 5000000;
    return nScore;
}

static CNode* IbdHeaderSchedulerBestPeerForHash(
    const uint256& hash,
    const std::vector<CNode*>& candidates,
    std::map<CNode*, int>* pBudgetByPeer = NULL)
{
    if (candidates.empty())
        return NULL;

    // A timed-out hash should escape its last owner when another proven
    // candidate can admit it now.  Keep the old owner as the liveness
    // fallback when every alternative is saturated or unavailable.
    NodeId nLastTimeoutOwner = -1;
    const bool fHasLastTimeoutOwner =
        GetBlockLastTimeoutOwner(hash, &nLastTimeoutOwner);
    bool fHasUsableAlternative = false;
    if (fHasLastTimeoutOwner)
    {
        for (std::vector<CNode*>::const_iterator it = candidates.begin();
             it != candidates.end(); ++it)
        {
            CNode* pnode = *it;
            if (pnode == NULL || pnode->GetId() == nLastTimeoutOwner)
                continue;
            int nBudget = 0;
            if (pBudgetByPeer != NULL)
            {
                std::map<CNode*, int>::iterator itB =
                    pBudgetByPeer->find(pnode);
                if (itB == pBudgetByPeer->end())
                    itB = pBudgetByPeer->insert(std::make_pair(
                        pnode, GetDeferredBlockRequestBudget(pnode))).first;
                nBudget = itB->second;
            }
            else
            {
                nBudget = GetDeferredBlockRequestBudget(pnode);
            }
            if (nBudget > 0)
            {
                fHasUsableAlternative = true;
                break;
            }
        }
    }

    std::vector<CNode*> eligibleCandidates;
    for (std::vector<CNode*>::const_iterator it = candidates.begin();
         it != candidates.end(); ++it)
    {
        CNode* pnode = *it;
        if (fHasUsableAlternative && pnode != NULL &&
            pnode->GetId() == nLastTimeoutOwner)
            continue;
        eligibleCandidates.push_back(pnode);
    }

    std::vector<CNode*> preferred;
    std::map<uint256, std::set<NodeId> >::const_iterator itPreferred =
        g_ibdHeaderSchedulerState.invAvailability.find(hash);
    if (itPreferred != g_ibdHeaderSchedulerState.invAvailability.end())
    {
        for (std::vector<CNode*>::const_iterator it = eligibleCandidates.begin();
             it != eligibleCandidates.end(); ++it)
        {
            CNode* pnode = *it;
            if (itPreferred->second.count(pnode->GetId()) != 0)
                preferred.push_back(pnode);
        }
    }

    const std::vector<CNode*>& selectionPool =
        preferred.empty() ? eligibleCandidates : preferred;
    int64_t nMaxPeerHeight = nBestHeight;
    for (std::vector<CNode*>::const_iterator it = selectionPool.begin();
         it != selectionPool.end(); ++it)
    {
        const CNode* pnode = *it;
        const int64_t nPeerHeight = std::max(
            (int64_t)pnode->nBestKnownHeight, (int64_t)pnode->nChainHeight);
        nMaxPeerHeight = std::max(nMaxPeerHeight, nPeerHeight);
    }

    // Budget-aware ranking (Finding 1): a candidate that has no spare request
    // budget cannot admit this hash, so it must not block admission while an
    // admissible candidate exists.  Saturated candidates are skipped unless
    // every candidate is saturated, in which case the score-best peer is
    // returned so the caller parks the cursor and retries later (budget
    // self-heals once the saturated peer's in-flight requests drain).  When no
    // budget cache is supplied (recovery path) every candidate is admissible
    // and this reduces to the original score ranking.
    CNode* pBest = NULL;
    int64_t nBestScore = std::numeric_limits<int64_t>::min();
    int32_t nBestPressure = 0;
    CNode* pFallback = NULL;
    int64_t nFallbackScore = std::numeric_limits<int64_t>::min();
    int32_t nFallbackPressure = 0;
    for (std::vector<CNode*>::const_iterator it = selectionPool.begin();
         it != selectionPool.end(); ++it)
    {
        CNode* pnode = *it;
        const int64_t nScore =
            IbdHeaderSchedulerPeerScore(pnode, GetTime(), nMaxPeerHeight);
        const int32_t nPressure =
            pnode->peerLiveActivePressure.load(std::memory_order_relaxed);
        if (pFallback == NULL || nScore > nFallbackScore ||
            (nScore == nFallbackScore && nPressure < nFallbackPressure) ||
            (nScore == nFallbackScore && nPressure == nFallbackPressure &&
             pnode->GetId() < pFallback->GetId()))
        {
            pFallback = pnode;
            nFallbackScore = nScore;
            nFallbackPressure = nPressure;
        }
        if (pBudgetByPeer != NULL)
        {
            std::map<CNode*, int>::iterator itB = pBudgetByPeer->find(pnode);
            if (itB == pBudgetByPeer->end())
                itB = pBudgetByPeer->insert(std::make_pair(
                    pnode, GetDeferredBlockRequestBudget(pnode))).first;
            if (itB->second <= 0)
                continue;
        }
        if (pBest == NULL || nScore > nBestScore ||
            (nScore == nBestScore && nPressure < nBestPressure) ||
            (nScore == nBestScore && nPressure == nBestPressure &&
             pnode->GetId() < pBest->GetId()))
        {
            pBest = pnode;
            nBestScore = nScore;
            nBestPressure = nPressure;
        }
    }
    if (pBest == NULL)
        pBest = pFallback;
    return pBest;
}

static CNode* IbdHeaderSchedulerBestPeerForHashExcluding(
    const uint256& hash,
    const std::vector<CNode*>& candidates,
    const std::set<NodeId>& excluded,
    std::map<CNode*, int>* pBudgetByPeer = NULL)
{
    std::vector<CNode*> filtered;
    filtered.reserve(candidates.size());
    for (std::vector<CNode*>::const_iterator it = candidates.begin();
         it != candidates.end(); ++it)
    {
        CNode* pnode = *it;
        if (pnode != NULL && excluded.count(pnode->GetId()) == 0)
            filtered.push_back(pnode);
    }
    if (filtered.empty())
        return NULL;
    return IbdHeaderSchedulerBestPeerForHash(hash, filtered, pBudgetByPeer);
}

static bool IbdHeaderSchedulerHashIsQueuedOnAnyPeer(
    const uint256& hash, const std::vector<CNode*>& vNodesCopy)
{
    for (std::vector<CNode*>::const_iterator pit = vNodesCopy.begin();
         pit != vNodesCopy.end(); ++pit)
        if (*pit && (*pit)->IsBlockAskForQueued(hash))
            return true;
    return false;
}

static size_t RecoverOrderedReleasedBlocks(
    CNode* pto, const std::vector<CNode*>& vNodesCopy)
{
    AssertLockHeld(cs_main);
    const int64_t recoveryStartUs = GetTimeMicros();
    if (!IbdHeaderSchedulerSelectActive() || pto == NULL || pindexBest == NULL ||
        pto->fDisconnect || pto->fClient || pto->fOneShot ||
        !IbdHeadersControlPlaneEnabled())
        return 0;

    const std::vector<uint256>& window =
        g_ibdHeaderSchedulerState.cursorWindow;
    const size_t nBound = std::min(
        g_ibdHeaderSchedulerState.cursorNextIndex, window.size());
    if (nBound == 0)
    {
        g_ibdHeaderSchedulerState.cursorRecoveryNeeded = false;
        return 0;
    }

    int nBudget = GetDeferredBlockRequestBudget(pto);
    size_t nAdmitted = 0;
    bool fUnresolved = false;
    const IbdHeaderSchedulerActiveAncestorEvidence evidence =
        IbdHeaderSchedulerBuildActiveAncestorEvidence(window);

    for (size_t i = 0; i < nBound; ++i)
    {
        const uint256& hash = window[i];
        if (GetBlockRequestOwnerDetails(hash, NULL, NULL, NULL))
            continue;
        if (IbdHeaderSchedulerHashIsQueuedOnAnyPeer(hash, vNodesCopy))
            continue;
        if (AlreadyHave(CInv(MSG_BLOCK, hash)))
            continue;
        if (nBudget <= 0)
        {
            fUnresolved = true;
            break;
        }
        const CIbdHeaderNode* node = g_ibdHeadersObserver.Graph().Lookup(hash);
        if (node == NULL || node->state != CIbdHeaderNode::ACTIVE)
        {
            fUnresolved = true;
            break;
        }
        const IbdHeaderSchedulerCandidateSet candidates =
            IbdHeaderSchedulerCandidatePeers(hash, i, node->height,
                                             evidence, vNodesCopy,
                                             pindexBest->nHeight);
        if (candidates.all.empty())
        {
            fUnresolved = true;
            break;
        }
        CNode* pBest = IbdHeaderSchedulerBestPeerForHash(hash, candidates.all);
        if (pBest != pto)
            continue;
        if (pto->AskFor(CInv(MSG_BLOCK, hash),
                        BLOCKREQ_SOURCE_HEADERS_SCHEDULER) != ASKFOR_QUEUED)
        {
            fUnresolved = true;
            break;
        }
        ++nAdmitted;
        --nBudget;
        ++g_ibdHeaderSchedulerState.refillAdmissions;
        // Phase 2: frontier baseline for progress-aware expiration.  A
        // recovered hash is re-admitted at the current frontier.
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline[hash] =
            pindexBest->nHeight;
    }
    g_ibdHeaderSchedulerState.cursorRecoveryNeeded = fUnresolved;
    g_ibdHeaderSchedulerState.incrementalRefillUs +=
        GetTimeMicros() - recoveryStartUs;
    return nAdmitted;
}

// A branch switch invalidates only the queued portion of the old ordered
// suffix. Already-sent requests remain in flight so the new path cannot
// immediately create duplicate wire requests. Both paths are bounded ordered
// windows; this does not scan the header graph or block history.
static size_t PurgeObsoleteOrderedQueuedWork(
    const std::vector<uint256>& oldWindow,
    const std::vector<uint256>& newWindow,
    const std::vector<CNode*>& vNodesCopy)
{
    std::set<uint256> newPath(newWindow.begin(), newWindow.end());
    std::set<uint256> obsolete;
    for (std::vector<uint256>::const_iterator it = oldWindow.begin();
         it != oldWindow.end(); ++it)
        if (newPath.count(*it) == 0)
            obsolete.insert(*it);

    for (std::set<uint256>::const_iterator it = obsolete.begin();
         it != obsolete.end(); ++it)
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline.erase(*it);
    if (g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline.empty())
    {
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursor = 0;
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursorValid = false;
    }

    size_t nPurged = 0;
    for (std::vector<CNode*>::const_iterator pit = vNodesCopy.begin();
         pit != vNodesCopy.end(); ++pit)
    {
        CNode* pnode = *pit;
        if (pnode == NULL || obsolete.empty())
            continue;
        for (std::multimap<int64_t, CInv>::iterator it = pnode->mapAskFor.begin();
             it != pnode->mapAskFor.end();)
        {
            const CInv inv = it->second;
            if ((inv.type != MSG_BLOCK && inv.type != MSG_FILTERED_BLOCK) ||
                obsolete.count(inv.hash) == 0)
            {
                ++it;
                continue;
            }

            NodeId ownerPeer = -1;
            BlockRequestOwnerState ownerState = BLOCK_REQUEST_OWNER_QUEUED;
            const bool fHasOwner = GetBlockRequestOwner(
                inv.hash, &ownerPeer, &ownerState);
            // Never remove a different peer's live owner, and never touch an
            // already in-flight request during a branch handoff.
            if ((fHasOwner && ownerPeer != pnode->GetId()) ||
                (fHasOwner && ownerState != BLOCK_REQUEST_OWNER_QUEUED))
            {
                ++it;
                continue;
            }

            std::multimap<int64_t, CInv>::iterator eraseIt = it++;
            pnode->EraseAskForEntry(
                eraseIt, true,
                ibdmetrics::ACTIVE_DECREMENT_OTHER,
                "branch-switch");
            ++nPurged;
        }
    }
    return nPurged;
}

// FRONT_PREEMPT (v1): migrate the ordered head's in-flight slot to a proven
// alternative peer.  Runs inside the cursor-owning refill walk only, when the
// walk reaches the head (nGap == 1) entry and finds it owned IN_FLIGHT.  The
// decision requires the head to have been in flight on the wire past the
// preempt threshold (GetIbdOrderedPreemptWireAgeUs()); the migration itself is
// atomic and gauge-neutral (net.cpp PreemptBlockRequestToPeer), so the ordered
// frontier keeps exactly one active owner and forward progress is preserved.
static bool MaybePreemptOrderedHeadSlot(
    const uint256& hash, NodeId ownerPeer,
    const std::vector<CNode*>& candidates,
    const std::vector<CNode*>& vNodesCopy)
{
    AssertLockHeld(cs_main);
    if (ownerPeer < 0)
        return false;
    CNode* pOwner = NULL;
    for (size_t i = 0; i < vNodesCopy.size(); ++i)
    {
        if (vNodesCopy[i] != NULL && vNodesCopy[i]->GetId() == ownerPeer)
        {
            pOwner = vNodesCopy[i];
            break;
        }
    }
    if (pOwner == NULL || pOwner->fDisconnect)
    {
        ibdmetrics::Get().front_preempt_abort_no_target.fetch_add(
            1, std::memory_order_relaxed);
        return false;
    }
    // Wire age: the head must have been in flight on the wire past the preempt
    // threshold.  A pending-wire stamp (0) means the getdata never reached the
    // socket -- a local send-path failure handled by ordinary expiry, not a
    // supplier-quality question.
    int64_t nWireUs = 0;
    {
        LOCK(pOwner->cs_vBlockInFlightWire);
        std::map<uint256, int64_t>::const_iterator itWire =
            pOwner->mapBlockInFlightWireUs.find(hash);
        if (itWire != pOwner->mapBlockInFlightWireUs.end())
            nWireUs = itWire->second;
    }
    const int64_t nNowUs = CNode::QualityNowUs();
    if (nWireUs <= 0 || nNowUs - nWireUs < GetIbdOrderedPreemptWireAgeUs())
    {
        ibdmetrics::Get().front_preempt_abort_wire_young.fetch_add(
            1, std::memory_order_relaxed);
        return false;
    }
    // Pick the best proven alternative: highest scheduler score among
    // candidates that are not the current owner, do not already carry the hash,
    // and have deferred budget to admit it.  The ranking mirrors the admission
    // path (best-by-score with no sign floor): a candidate that announced the
    // exact frontier header is a proven supplier even when its reported height
    // is stale, and a negative score only orders candidates, it does not
    // disqualify them.
    CNode* pTarget = NULL;
    int64_t nTargetScore = std::numeric_limits<int64_t>::min();
    const int64_t nNow = GetTime();
    for (size_t i = 0; i < candidates.size(); ++i)
    {
        CNode* pnode = candidates[i];
        if (pnode == NULL || pnode->GetId() == ownerPeer || pnode->fDisconnect ||
            pnode->fClient || pnode->fOneShot || pnode->nVersion == 0)
            continue;
        if (pnode->IsBlockAskForQueued(hash) || pnode->IsBlockInFlight(hash))
            continue;
        if (GetDeferredBlockRequestBudget(pnode) <= 0)
            continue;
        const int64_t nScore = IbdHeaderSchedulerPeerScore(
            pnode, nNow, pindexBest != NULL ? pindexBest->nHeight : 0);
        if (pTarget == NULL || nScore > nTargetScore)
        {
            nTargetScore = nScore;
            pTarget = pnode;
        }
    }
    if (pTarget == NULL)
    {
        ibdmetrics::Get().front_preempt_abort_no_target.fetch_add(
            1, std::memory_order_relaxed);
        return false;
    }
    if (!PreemptBlockRequestToPeer(hash, pOwner, pTarget))
    {
        ibdmetrics::Get().front_preempt_abort_transfer_failed.fetch_add(
            1, std::memory_order_relaxed);
        return false;
    }
    return true;
}

static size_t RefillOrderedHeaderBlockRequests(
    CNode* pto, const std::vector<CNode*>& vNodesCopy)
{
    AssertLockHeld(cs_main);
    const int64_t refillStartUs = GetTimeMicros();
    if (!IbdHeaderSchedulerSelectActive() || pto == NULL || pindexBest == NULL ||
        pto->fDisconnect || pto->fClient || pto->fOneShot ||
        !IbdHeadersControlPlaneEnabled())
        return 0;

    g_ibdHeadersObserver.SetEnabled(true);
    g_ibdHeadersObserver.SetLookaheadCap(
        GetIbdBlockWindow() + IBD_HEADER_LOOKAHEAD_CAP_MARGIN,
        GetIbdBlockWindow() + IBD_HEADER_LOOKAHEAD_RESUME_MARGIN);
    if (!g_ibdHeadersObserver.UpdateAnchor(pindexBest->GetBlockHash(),
                                           pindexBest->nHeight))
        return 0;

    ++g_ibdHeaderSchedulerState.refillCalls;
    const uint256 hashFrontier = pindexBest->GetBlockHash();
    const CIbdHeaderGraph& graph = g_ibdHeadersObserver.Graph();
    const CIbdHeaderNode* graphTip = graph.ActiveTip();
    const int nLookahead = graphTip ? graphTip->height - pindexBest->nHeight : -1;
    std::vector<NodeId> peerIds;
    for (std::vector<CNode*>::const_iterator pit = vNodesCopy.begin();
         pit != vNodesCopy.end(); ++pit)
        if (*pit) peerIds.push_back((*pit)->GetId());
    std::sort(peerIds.begin(), peerIds.end());

    std::vector<uint256> window;
    std::vector<uint256> incrementalEntries;
    bool incremental = false;
    size_t frontierDelta = 0;
    const bool fCursorUsable =
        g_ibdHeaderSchedulerState.cursorValid &&
        !g_ibdHeaderSchedulerState.cursorInvalidated &&
        g_ibdHeaderSchedulerState.cursorAvailabilityEpoch ==
            g_ibdHeaderSchedulerState.availabilityEpoch &&
        g_ibdHeaderSchedulerState.cursorPeers == peerIds && graphTip &&
        (g_ibdHeaderSchedulerState.cursorTip == graphTip->hash ||
         graph.IsDescendantOf(graphTip->hash,
                              g_ibdHeaderSchedulerState.cursorTip));

    // A graph-tip move to an incompatible active path is a generation
    // handoff, not an ordinary cursor invalidation. Purge obsolete queued
    // work before the new full-window refill can admit anything. In-flight
    // old-path requests are deliberately left for normal receive/timeout
    // cleanup and are not reissued here.
    const bool fBranchSwitch =
        g_ibdHeaderSchedulerState.cursorValid &&
        !g_ibdHeaderSchedulerState.cursorWindow.empty() && graphTip &&
        g_ibdHeaderSchedulerState.cursorTip != uint256(0) &&
        !graph.IsDescendantOf(graphTip->hash,
                              g_ibdHeaderSchedulerState.cursorTip);
    if (fBranchSwitch)
    {
        const std::vector<uint256> newBranchWindow =
            graph.GetActiveWindow(hashFrontier,
                                  GetIbdBlockWindow());
        PurgeObsoleteOrderedQueuedWork(
            g_ibdHeaderSchedulerState.cursorWindow,
            newBranchWindow, vNodesCopy);
        g_ibdHeaderSchedulerState.cursorInvalidated = true;
        g_ibdHeaderSchedulerState.cursorRecoveryNeeded = false;
    }

    // Released-work recovery is bounded per peer and never mutates the
    // ordered cursor, so every peer's refill pass may recover its own
    // released hashes in the same round.  Recovery must also run while an
    // incremental backlog exists (cursorPendingSlots > 0): a released hole
    // sits in the already-claimed prefix [0, cursorNextIndex), ahead of the
    // backlog, so it must be re-admitted before the incremental cursor can
    // advance past it.  The recovery scan and the incremental path are
    // independent, so deferring recovery until the backlog drains would
    // stall the pipeline on the hole.
    //
    // Livelock fix: recovery runs and then FALLS THROUGH to the round-gated
    // refill below.  Previously this branch returned immediately whenever
    // cursorRecoveryNeeded was set, so an unresolved released prefix hole (no
    // candidate peer, exhausted budget, or AskFor refusal) made every pass of
    // every round re-run recovery and exit before the round gate: the ordered
    // cursor was never advanced, no new work was admitted, and the scheduler
    // stalled forever at a stable chain height.  Recovery is bounded, does not
    // clear cursorRecoveryNeeded merely to force progress (it stays true while
    // the hole is unresolved), and never mutates the cursor; the round gate
    // below still allows exactly one cursor-mutating refill pass per round.
    // The returned admission count always includes recovered hashes so a pass
    // whose refill is gated out still reports the work its recovery admitted.
    size_t nRecoveryAdmitted = 0;
    if (fCursorUsable &&
        pindexBest->nHeight == g_ibdHeaderSchedulerState.cursorHeight &&
        g_ibdHeaderSchedulerState.cursorRecoveryNeeded)
    {
        nRecoveryAdmitted = RecoverOrderedReleasedBlocks(pto, vNodesCopy);
        ++g_ibdHeaderSchedulerState.incrementalRefillCalls;
    }

    // Exactly one refill pass per scheduling round owns the ordered cursor.
    // The pass that first observes the current round walks the window and
    // advances the cursor once; every other pass in the same round is a
    // no-op.  This makes cursor mutation global/round-scoped instead of
    // per-peer, which is the prerequisite for incremental refill with any
    // number of peers.
    if (!fBranchSwitch && g_ibdHeaderSchedulerState.refillRound ==
        g_ibdHeaderSchedulerState.cursorRound)
        return nRecoveryAdmitted;
    g_ibdHeaderSchedulerState.cursorRound =
        g_ibdHeaderSchedulerState.refillRound;

    // Phase 2 bounded housekeeping: prune a fixed budget of obsolete baseline
    // entries per refill round instead of rescanning the full map each pass.
    PruneOrderedRequestFrontierBaselineBounded(graph, pindexBest->nHeight);

    if (fCursorUsable)
    {
        if (pindexBest->nHeight == g_ibdHeaderSchedulerState.cursorHeight &&
            g_ibdHeaderSchedulerState.cursorPendingSlots > 0 &&
            g_ibdHeaderSchedulerState.cursorNextIndex <
                g_ibdHeaderSchedulerState.cursorWindow.size())
        {
            incrementalEntries.push_back(
                g_ibdHeaderSchedulerState.cursorWindow[
                    g_ibdHeaderSchedulerState.cursorNextIndex]);
            incremental = true;
        }
        if (pindexBest->nHeight == g_ibdHeaderSchedulerState.cursorHeight &&
            g_ibdHeaderSchedulerState.cursorPendingSlots > 0 &&
            g_ibdHeaderSchedulerState.cursorNextIndex >=
                g_ibdHeaderSchedulerState.cursorWindow.size() &&
            g_ibdHeaderSchedulerState.cursorTip == graphTip->hash)
        {
            ++g_ibdHeaderSchedulerState.incrementalRefillCalls;
            g_ibdHeaderSchedulerState.incrementalRefillUs +=
                GetTimeMicros() - refillStartUs;
            return nRecoveryAdmitted;
        }
        if (pindexBest->nHeight > g_ibdHeaderSchedulerState.cursorHeight)
        {
            frontierDelta = (size_t)(pindexBest->nHeight -
                                     g_ibdHeaderSchedulerState.cursorHeight);
            const std::vector<uint256>& oldWindow =
                g_ibdHeaderSchedulerState.cursorWindow;
            if (frontierDelta <= oldWindow.size() &&
                oldWindow[frontierDelta - 1] == hashFrontier)
            {
                std::vector<uint256> shifted(oldWindow.begin() + frontierDelta,
                                             oldWindow.end());
                bool consistent = true;
                for (size_t i = 0; i < frontierDelta; ++i)
                {
                    uint256 successor;
                    if (!graph.GetActiveSuccessor(shifted.empty() ?
                                                      oldWindow.back() :
                                                      shifted.back(),
                                                  successor))
                    {
                        const uint256& tail = shifted.empty() ?
                            oldWindow.back() : shifted.back();
                        if (graphTip->hash != tail)
                            consistent = false;
                        break;
                    }
                    shifted.push_back(successor);
                }
                if (consistent)
                {
                    for (size_t i = 0; i < frontierDelta; ++i)
                        g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline.erase(
                            oldWindow[i]);
                    if (g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline.empty())
                    {
                        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursor = 0;
                        g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursorValid = false;
                    }
                    g_ibdHeaderSchedulerState.cursorWindow.swap(shifted);
                    g_ibdHeaderSchedulerState.cursorNextIndex =
                        g_ibdHeaderSchedulerState.cursorNextIndex > frontierDelta
                            ? g_ibdHeaderSchedulerState.cursorNextIndex - frontierDelta
                            : 0;
                    g_ibdHeaderSchedulerState.cursorPendingSlots += frontierDelta;
                    incremental = true;
                    if (g_ibdHeaderSchedulerState.cursorPendingSlots > 0 &&
                        g_ibdHeaderSchedulerState.cursorNextIndex <
                            g_ibdHeaderSchedulerState.cursorWindow.size())
                        incrementalEntries.push_back(
                            g_ibdHeaderSchedulerState.cursorWindow[
                                g_ibdHeaderSchedulerState.cursorNextIndex]);
                }
            }
        }
    }

    if (incremental)
        window = incrementalEntries;
    if (!incremental)
    {
        window = graph.GetActiveWindow(hashFrontier,
                                       GetIbdBlockWindow());
        ++g_ibdHeaderSchedulerState.fullRefillCalls;
        g_ibdHeaderSchedulerState.fullEntriesExamined += window.size();
    }
    else
    {
        ++g_ibdHeaderSchedulerState.incrementalRefillCalls;
        g_ibdHeaderSchedulerState.incrementalEntriesExamined +=
            incrementalEntries.size();
    }
    if (window.empty() && !incremental)
    {
        g_ibdHeaderSchedulerState.cursorValid = false;
        ++g_ibdHeaderSchedulerState.fallbackCount;
        CBlockLocator locator;
        if (!pto->getHeadersSync.IsInFlight() &&
            PrepareIbdHeadersObserverRequest(pto, locator))
            pto->PushHeadersContinuation(locator, uint256(0), "ibd-select-refill");
        printf("IBD_HEADERS_SCHED event=fallback peer=%d reason=window-empty frontier_height=%d graph_tip_height=%d lookahead=%d\n",
               pto->GetId(), pindexBest->nHeight,
               graphTip ? graphTip->height : -1, nLookahead);
        return nRecoveryAdmitted;
    }
    // Stage 3 proactive resume: the header lookahead has decayed into the
    // resume band [W, W+RESUME_MARGIN].  At this point the block window is
    // still full, but the delivery margin is low; top the header graph back
    // up without stalling the block admission walk.  Guarded by the per-peer
    // continuation-in-flight state; in incremental mode the cursor window is
    // already captured, so topping up headers is deferred to the next full
    // refill pass.
    if (!incremental && nLookahead >= 0 &&
        (uint64_t)nLookahead >= GetIbdBlockWindow() &&
        (uint64_t)nLookahead <=
            GetIbdBlockWindow() + IBD_HEADER_LOOKAHEAD_RESUME_MARGIN)
    {
        CBlockLocator locator;
        if (!pto->getHeadersSync.IsInFlight() &&
            PrepareIbdHeadersObserverRequest(pto, locator))
            pto->PushHeadersContinuation(locator, uint256(0), "ibd-select-topup");
    }

    // Per-peer admission budgets: the round owner walks the ordered window
    // once and assigns each requestable hash to its best candidate peer, so
    // work spreads across all eligible peers instead of collapsing onto the
    // peer whose SendMessages pass triggered the walk.
    std::map<CNode*, int> budgetByPeer;
    size_t nHave = 0;
    size_t nOwned = 0;
    size_t nQueued = 0;
    size_t nInflight = 0;
    size_t nRequestable = 0;
    size_t nUnknownAvailability = 0;
    size_t nAdmitted = 0;
    size_t fullNextIndex = window.size();
    bool fullNextIndexSet = false;
    bool fPrefixCovered = true;
    // Finding 2: in incremental mode the walk examines exactly one entry (the
    // cursor head).  It is "resolved" when it was admitted or is already
    // covered (AlreadyHave / owned / queued); only a resolved head may be
    // advanced past.  A requestable head that could not be admitted keeps the
    // cursor parked on it so the released/missing work stays discoverable.
    bool fIncrementalHeadResolved = false;
    // In full mode the ordered cursor must never advance through a truly
    // uncovered prefix: record the first position whose request cannot be
    // made (no candidate peer, no best peer, exhausted budget, or AskFor
    // refusal).  Admission beyond a budget-saturated entry is still allowed
    // (multi-peer refill must not stop at one saturated peer), but the cursor
    // itself stops there so the release/recovery machinery keeps re-examining
    // it; the same guard applies to genuine holes so the cursor does not
    // silently skip past missing ordered work.
    const auto setFullNextIndexAt =
        [&](size_t index)
        {
            if (!incremental && !fullNextIndexSet)
            {
                fullNextIndex = index;
                fullNextIndexSet = true;
            }
        };
    uint256 frontHash = uint256(0);
    int frontHeight = -1;
    NodeId frontOwner = -1;
    BlockRequestOwnerState frontOwnerState = BLOCK_REQUEST_OWNER_QUEUED;
    int64_t frontAssignedUs = 0;
    size_t frontAlternatives = 0;
    const std::vector<uint256>& evidenceWindow = incremental ?
        g_ibdHeaderSchedulerState.cursorWindow : window;
    const IbdHeaderSchedulerActiveAncestorEvidence evidence =
        IbdHeaderSchedulerBuildActiveAncestorEvidence(evidenceWindow);
    const size_t evidenceOffset = incremental ?
        g_ibdHeaderSchedulerState.cursorNextIndex : 0;

    for (std::vector<uint256>::const_iterator it = window.begin();
         it != window.end(); ++it)
    {
        const uint256& hash = *it;
        const CIbdHeaderNode* node = g_ibdHeadersObserver.Graph().Lookup(hash);
        const int nHeight = node ? node->height : -1;
        if (AlreadyHave(CInv(MSG_BLOCK, hash)))
        {
            ++nHave;
            fIncrementalHeadResolved = true;
            continue;
        }

        const size_t activeIndex = evidenceOffset +
            (size_t)(it - window.begin());
        const IbdHeaderSchedulerCandidateSet candidates =
            IbdHeaderSchedulerCandidatePeers(hash, activeIndex, nHeight,
                                             evidence, vNodesCopy,
                                             pindexBest->nHeight);
        if (frontHash == 0)
        {
            frontHash = hash;
            frontHeight = nHeight;
            frontAlternatives = candidates.all.size();
        }

        const int nDesiredOwners =
            IbdHeaderSchedulerHashNeedsRedundancy(nHeight, pindexBest->nHeight)
                ? 2 : 1;
        const size_t nOwnerCount = GetBlockRequestOwnerCount(hash);
        if (nOwnerCount >= 1)
        {
            NodeId ownerPeer = -1;
            BlockRequestOwnerState ownerState = BLOCK_REQUEST_OWNER_QUEUED;
            int64_t assignedUs = 0;
            GetBlockRequestOwnerDetails(hash, &ownerPeer, &ownerState,
                                        &assignedUs);
            if (frontHash == hash)
            {
                frontOwner = ownerPeer;
                frontOwnerState = ownerState;
                frontAssignedUs = assignedUs;
            }
            ++nOwned;
            if (ownerState == BLOCK_REQUEST_OWNER_IN_FLIGHT)
            {
                // FRONT_PREEMPT (v1): only attempt when the head has a single
                // active owner.  Stage 5 keeps redundant head slots; adaptive
                // preempt/reassign is Stage 6.
                if (nOwnerCount == 1 && frontHash == hash && node != NULL &&
                    node->IsAnchored() &&
                    node->height == pindexBest->nHeight + 1)
                {
                    ++g_ibdHeaderSchedulerState.frontPreemptAttempts;
                    ibdmetrics::Get().front_preempt_attempts.fetch_add(
                        1, std::memory_order_relaxed);
                    if (MaybePreemptOrderedHeadSlot(
                            hash, ownerPeer, candidates.all, vNodesCopy))
                    {
                        ++g_ibdHeaderSchedulerState.frontPreemptTransfers;
                        ibdmetrics::Get().front_preempt_transfers.fetch_add(
                            1, std::memory_order_relaxed);
                        ++nQueued;
                        fIncrementalHeadResolved = true;
                        continue;
                    }
                }
                ++nInflight;
            }
            else
                ++nQueued;
            fIncrementalHeadResolved = true;

            // Opportunistically top up a missing backup copy inside the
            // redundancy prefix.  Backup failure must not block the logical
            // cursor, so it is never reflected in fullNextIndex.
            if (nOwnerCount < (size_t)nDesiredOwners &&
                !candidates.qualified.empty())
            {
                std::set<NodeId> owners;
                GetBlockRequestOwnerPeers(hash, owners);
                CNode* pBackup = IbdHeaderSchedulerBestPeerForHashExcluding(
                    hash, candidates.qualified, owners, &budgetByPeer);
                if (pBackup != NULL)
                {
                    std::map<CNode*, int>::iterator itBBudget =
                        budgetByPeer.find(pBackup);
                    if (itBBudget == budgetByPeer.end())
                        itBBudget = budgetByPeer.insert(std::make_pair(
                            pBackup,
                            GetDeferredBlockRequestBudget(pBackup))).first;
                    if (itBBudget->second > 0 && fPrefixCovered)
                    {
                    if (pBackup->AskFor(
                            CInv(MSG_BLOCK, hash),
                            BLOCKREQ_SOURCE_HEADERS_SCHEDULER,
                            nDesiredOwners) == ASKFOR_QUEUED)
                    {
                        ++nAdmitted;
                        --itBBudget->second;
                        ++g_ibdHeaderSchedulerState.refillAdmissions;
                        TryAssignBlockRequestOwner(
                            hash, pBackup->GetId(),
                            BLOCKREQ_SOURCE_HEADERS_SCHEDULER,
                            NULL, NULL, nDesiredOwners);
                    }
                }
            }
        }
        continue;
    }

    // A hash already queued on some peer (e.g. re-admitted by the released-
    // work recovery path, which does not claim ownership) is covered work: the
    // getdata send path will claim ownership when it transmits the request.
    // Re-running the no-owner path here would fail AskFor with
    // ASKFOR_ALREADY_QUEUED and incorrectly park the cursor on it.
    if (IbdHeaderSchedulerHashIsQueuedOnAnyPeer(hash, vNodesCopy))
    {
        ++nQueued;
        fIncrementalHeadResolved = true;
        continue;
    }

    // No owner yet: must admit at least the primary copy.
    if (candidates.all.empty())
    {
        ++nUnknownAvailability;
        setFullNextIndexAt((size_t)(it - window.begin()));
        fPrefixCovered = false;
        continue;
    }

        ++nRequestable;
        CNode* pBest =
            IbdHeaderSchedulerBestPeerForHash(hash, candidates.all, &budgetByPeer);
        if (pBest == NULL)
        {
            setFullNextIndexAt((size_t)(it - window.begin()));
            fPrefixCovered = false;
            continue;
        }
        std::map<CNode*, int>::iterator itBudget = budgetByPeer.find(pBest);
        if (itBudget == budgetByPeer.end())
            itBudget = budgetByPeer.insert(std::make_pair(
                pBest, GetDeferredBlockRequestBudget(pBest))).first;
        if (itBudget->second <= 0)
        {
            setFullNextIndexAt((size_t)(it - window.begin()));
            continue;
        }
        if (!fPrefixCovered)
            continue;

        if (pBest->AskFor(CInv(MSG_BLOCK, hash),
                          BLOCKREQ_SOURCE_HEADERS_SCHEDULER,
                          nDesiredOwners) != ASKFOR_QUEUED)
        {
            setFullNextIndexAt((size_t)(it - window.begin()));
            fPrefixCovered = false;
            continue;
        }

        ++nAdmitted;
        fIncrementalHeadResolved = true;
        --itBudget->second;
        ++g_ibdHeaderSchedulerState.refillAdmissions;
        TryAssignBlockRequestOwner(
            hash, pBest->GetId(), BLOCKREQ_SOURCE_HEADERS_SCHEDULER,
            NULL, NULL, nDesiredOwners);
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline[hash] =
            pindexBest->nHeight;

        // Inside the redundancy prefix, try to add a backup copy on a
        // different qualified peer.  Backup absence must not block the cursor.
        if (nDesiredOwners > 1 && !candidates.qualified.empty())
        {
            std::set<NodeId> selected;
            selected.insert(pBest->GetId());
            CNode* pBackup = IbdHeaderSchedulerBestPeerForHashExcluding(
                hash, candidates.qualified, selected, &budgetByPeer);
            if (pBackup != NULL)
            {
                std::map<CNode*, int>::iterator itBBudget =
                    budgetByPeer.find(pBackup);
                if (itBBudget == budgetByPeer.end())
                    itBBudget = budgetByPeer.insert(std::make_pair(
                        pBackup,
                        GetDeferredBlockRequestBudget(pBackup))).first;
                if (itBBudget->second > 0 && fPrefixCovered)
                {
                    if (pBackup->AskFor(
                            CInv(MSG_BLOCK, hash),
                            BLOCKREQ_SOURCE_HEADERS_SCHEDULER,
                            nDesiredOwners) == ASKFOR_QUEUED)
                    {
                        ++nAdmitted;
                        --itBBudget->second;
                        ++g_ibdHeaderSchedulerState.refillAdmissions;
                        TryAssignBlockRequestOwner(
                            hash, pBackup->GetId(),
                            BLOCKREQ_SOURCE_HEADERS_SCHEDULER,
                            NULL, NULL, nDesiredOwners);
                    }
                }
            }
        }
    }

    g_ibdHeaderSchedulerState.cursorFrontier = hashFrontier;
    g_ibdHeaderSchedulerState.cursorHeight = pindexBest->nHeight;
    g_ibdHeaderSchedulerState.cursorTip = graphTip ? graphTip->hash : uint256(0);
    g_ibdHeaderSchedulerState.cursorPeers = peerIds;
    g_ibdHeaderSchedulerState.cursorAvailabilityEpoch =
        g_ibdHeaderSchedulerState.availabilityEpoch;
    if (!incremental)
    {
        g_ibdHeaderSchedulerState.cursorWindow = window;
        g_ibdHeaderSchedulerState.cursorNextIndex = fullNextIndex;
        g_ibdHeaderSchedulerState.cursorPendingSlots = 0;
    }
    else if (!incrementalEntries.empty())
    {
        // Finding 2 fix: the incremental cursor advances only past a head
        // entry that was actually resolved (admitted, or already covered as
        // AlreadyHave/owned/queued).  A requestable head that could not be
        // admitted (no candidate, saturated best peer, or AskFor refusal)
        // leaves the cursor on the current hash and flags recovery, so the
        // released/missing work stays discoverable and is re-examined on
        // every round until it resolves -- the same park-and-retry semantics
        // full mode uses for an uncovered prefix.  This preserves the
        // recovery fall-through (recovery never returns early).
        if (fIncrementalHeadResolved)
        {
            ++g_ibdHeaderSchedulerState.cursorNextIndex;
            if (g_ibdHeaderSchedulerState.cursorPendingSlots > 0)
                --g_ibdHeaderSchedulerState.cursorPendingSlots;
        }
        else
        {
            g_ibdHeaderSchedulerState.cursorRecoveryNeeded = true;
        }
    }
    g_ibdHeaderSchedulerState.cursorValid = incremental || !window.empty();
    g_ibdHeaderSchedulerState.cursorInvalidated = false;
    if (incremental)
    {
        g_ibdHeaderSchedulerState.incrementalAdmitted += nAdmitted;
        g_ibdHeaderSchedulerState.incrementalRefillUs +=
            GetTimeMicros() - refillStartUs;
    }
    else
        g_ibdHeaderSchedulerState.fullRefillUs +=
            GetTimeMicros() - refillStartUs;
    printf("IBD_HEADERS_SCHED event=refill peer=%d frontier_height=%d graph_tip_height=%d lookahead=%d window_size=%zu front_hash=%s front_height=%d front_owner=%d front_owner_state=%s front_age_us=%lld front_alternatives=%zu have=%zu owned=%zu queued=%zu inflight=%zu requestable=%zu unknown_availability=%zu admitted=%zu peer_pressure=%d mode=%s duration_us=%lld incremental_calls=%llu full_calls=%llu incremental_examined=%llu full_examined=%llu incremental_admitted=%llu\n",
           pto->GetId(), pindexBest->nHeight,
           graphTip ? graphTip->height : -1, nLookahead, window.size(),
           frontHash == 0 ? "none" : frontHash.ToString().c_str(),
           frontHeight, frontOwner,
           frontHash == 0 ? "none" : BlockRequestOwnerStateName(frontOwnerState),
           frontAssignedUs > 0 ? (long long)(GetTimeMicros() - frontAssignedUs) : -1LL,
           frontAlternatives, nHave, nOwned, nQueued, nInflight,
           nRequestable, nUnknownAvailability, nAdmitted,
           (int)pto->peerLiveActivePressure.load(std::memory_order_relaxed),
           incremental ? "incremental" : "full",
           (long long)(GetTimeMicros() - refillStartUs),
           (unsigned long long)g_ibdHeaderSchedulerState.incrementalRefillCalls,
           (unsigned long long)g_ibdHeaderSchedulerState.fullRefillCalls,
           (unsigned long long)g_ibdHeaderSchedulerState.incrementalEntriesExamined,
           (unsigned long long)g_ibdHeaderSchedulerState.fullEntriesExamined,
            (unsigned long long)g_ibdHeaderSchedulerState.incrementalAdmitted);
    return nAdmitted + nRecoveryAdmitted;
}

size_t RefillOrderedHeaderBlockRequestsForTesting(
    const std::vector<CNode*>& vNodesCopy)
{
    LOCK(cs_main);
    // Each test invocation models one scheduling round: exactly one refill
    // pass owns the cursor, matching the production round boundary.
    AdvanceIbdHeaderSchedulerRound();
    size_t nTotal = 0;
    for (std::vector<CNode*>::const_iterator it = vNodesCopy.begin();
         it != vNodesCopy.end(); ++it)
        nTotal += RefillOrderedHeaderBlockRequests(*it, vNodesCopy);
    return nTotal;
}

bool PrepareIbdHeadersObserverRequestForTesting(CNode* pnode,
    CBlockLocator& locatorOut)
{
    LOCK(cs_main);
    return PrepareIbdHeadersObserverRequest(pnode, locatorOut);
}

IbdHeaderSchedulerRefillStats GetIbdHeaderSchedulerRefillStatsForTesting()
{
    IbdHeaderSchedulerRefillStats out;
    out.incrementalRefillCalls = g_ibdHeaderSchedulerState.incrementalRefillCalls;
    out.fullRefillCalls = g_ibdHeaderSchedulerState.fullRefillCalls;
    out.incrementalEntriesExamined = g_ibdHeaderSchedulerState.incrementalEntriesExamined;
    out.fullEntriesExamined = g_ibdHeaderSchedulerState.fullEntriesExamined;
    out.baselinePruneEntriesExamined = g_ibdHeaderSchedulerState.baselinePruneEntriesExamined;
    out.baselinePruneEntriesErased = g_ibdHeaderSchedulerState.baselinePruneEntriesErased;
    out.incrementalAdmitted = g_ibdHeaderSchedulerState.incrementalAdmitted;
    out.incrementalRefillUs = g_ibdHeaderSchedulerState.incrementalRefillUs;
    out.fullRefillUs = g_ibdHeaderSchedulerState.fullRefillUs;
    out.cursorValid = g_ibdHeaderSchedulerState.cursorValid;
    out.cursorInvalidated = g_ibdHeaderSchedulerState.cursorInvalidated;
    out.cursorRecoveryNeeded = g_ibdHeaderSchedulerState.cursorRecoveryNeeded;
    out.cursorNextIndex = g_ibdHeaderSchedulerState.cursorNextIndex;
    out.cursorPendingSlots = g_ibdHeaderSchedulerState.cursorPendingSlots;
    out.orderedExpiryDeferredDueProgress =
        g_ibdHeaderSchedulerState.orderedExpiryDeferredDueProgress;
    out.orderedExpiryActual = g_ibdHeaderSchedulerState.orderedExpiryActual;
    out.frontPreemptAttempts =
        g_ibdHeaderSchedulerState.frontPreemptAttempts;
    out.frontPreemptTransfers =
        g_ibdHeaderSchedulerState.frontPreemptTransfers;
    return out;
}

void SeedIbdHeaderSchedulerBaselineForTesting(
    const std::vector<std::pair<uint256, int> >& entries)
{
    LOCK(cs_main);
    g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline.clear();
    for (size_t i = 0; i < entries.size(); ++i)
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline[entries[i].first] = entries[i].second;
    g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursor = 0;
    g_ibdHeaderSchedulerState.orderedRequestFrontierBaselinePruneCursorValid = false;
    g_ibdHeaderSchedulerState.baselinePruneEntriesExamined = 0;
    g_ibdHeaderSchedulerState.baselinePruneEntriesErased = 0;
}

size_t GetIbdHeaderSchedulerBaselineSizeForTesting()
{
    LOCK(cs_main);
    return g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline.size();
}

size_t IbdHeaderSchedulerBaselinePruneBudgetForTesting()
{
    return ORDERED_BASELINE_PRUNE_BUDGET;
}

void RunIbdHeaderSchedulerBaselinePruneForTesting()
{
    LOCK(cs_main);
    if (!pindexBest)
        return;
    g_ibdHeadersObserver.SetEnabled(true);
    g_ibdHeadersObserver.SetLookaheadCap(
        GetIbdBlockWindow() + IBD_HEADER_LOOKAHEAD_CAP_MARGIN,
        GetIbdBlockWindow() + IBD_HEADER_LOOKAHEAD_RESUME_MARGIN);
    if (!g_ibdHeadersObserver.UpdateAnchor(pindexBest->GetBlockHash(),
                                           pindexBest->nHeight))
        return;
    PruneOrderedRequestFrontierBaselineBounded(
        g_ibdHeadersObserver.Graph(), pindexBest->nHeight);
}

std::vector<uint256> GetIbdHeaderSchedulerWindowForTesting(
    const uint256& frontier)
{
    return g_ibdHeadersObserver.PredictedWindowFromFrontier(frontier);
}

// Progress-aware ordered-expiry policy (Phase 2).  The fixed wire-origin
// deadline (60 s, ibd-conservative-block-request-expiration.md) is correct for
// legacy requests but misclassifies deep-but-legitimate ordered descendants: a
// healthy multi-peer pipeline can legitimately hold work hundreds of blocks
// ahead of a frontier that is still advancing (mainnet runtime: ~250 ahead at
// 1-2 block/s), so tail requests age past 60 s before the queue reaches them.
//
// A descendant request is deferred while ALL of the following hold:
//   * it was admitted by the ordered scheduler (baseline recorded), not a
//     legacy request;
//   * it remains deeper than the current ordered head, inside the bounded
//     ordered window (the request has not fallen out of the pipeline);
//   * the frontier has advanced since admission (progress, not stall);
//   * its wire age is below the hard safety ceiling (no infinite protection).
// Otherwise the request is a genuine expiry candidate.  Pending-wire requests
// (getdata never reached the socket) are never deferred: they are a local
// send-path failure, not a frontier-progress question.
//
// Called from CNode::ExpireBlockInFlight under TRY_LOCK(cs_main); must be
// invoked with cs_main held.
static const int64_t IBD_ORDERED_MAX_WIRE_AGE_US = 300LL * 1000000;

IbdOrderedExpiryOutcome IbdHeaderSchedulerOrderedExpiryDecide(
    const uint256& hash, int64_t nNowUs, int64_t nWireUs)
{
    AssertLockHeld(cs_main);
    if (!IbdHeaderSchedulerSelectActive() || pindexBest == NULL)
        return IBD_ORDERED_EXPIRY_NOT_ORDERED;
    std::map<uint256, int>::const_iterator itBaseline =
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline.find(hash);
    if (itBaseline ==
        g_ibdHeaderSchedulerState.orderedRequestFrontierBaseline.end())
        return IBD_ORDERED_EXPIRY_NOT_ORDERED;
    const CIbdHeaderNode* node = g_ibdHeadersObserver.Graph().Lookup(hash);
    const int nGap = (node != NULL && node->IsAnchored())
                         ? (node->height - pindexBest->nHeight)
                         : 0;
    // nGap == 1 is the current contiguous-prefix blocker.  It keeps the
    // ordinary wire deadline: historical progress since admission must not
    // protect a descendant after it becomes the ordered head.
    if (nGap > 1 && (size_t)nGap <= GetIbdBlockWindow() &&
        pindexBest->nHeight > itBaseline->second && nWireUs > 0 &&
        nNowUs - nWireUs < IBD_ORDERED_MAX_WIRE_AGE_US)
    {
        ++g_ibdHeaderSchedulerState.orderedExpiryDeferredDueProgress;
        return IBD_ORDERED_EXPIRY_DEFER;
    }
    ++g_ibdHeaderSchedulerState.orderedExpiryActual;
    return IBD_ORDERED_EXPIRY_EXPIRE;
}

static void TraceDeferredWindowState(CNode* pfrom, const char* pszEvent,
                                     const uint256& hash, const char* pszReason,
                                     int nBudget, int nAdmitted, int nDropped)
{
    if (!BlockRequestTraceEnabled() || pfrom == NULL)
        return;
    AssertLockHeld(cs_main);
    int nOrphanCountPeer = 0;
    int nQueuedBlockRequests = 0;
    int nSentBlockRequests = 0;
    int nPeerActivePressure = 0;
    int nGlobalActivePressure = 0;
    GetDeferredBlockRequestBudget(pfrom, &nOrphanCountPeer,
                                  &nQueuedBlockRequests,
                                  &nSentBlockRequests,
                                  &nPeerActivePressure,
                                  &nGlobalActivePressure);
    printf("BLOCKREQTRACE time_us=%lld event=%s peer=%d hash=%s deferred_size=%zu peer_queued=%d peer_inflight=%d global_active=%d orphan_count=%d peer_pressure=%d active_budget=%d active_limit=%d global_limit=%d deferred_limit=%zu reason=%s source=inv admitted=%d dropped=%d\n",
           (long long)GetTimeMicros(), pszEvent, pfrom->GetId(),
           hash.ToString().c_str(), pfrom->deferredBlockInv.size(),
           nQueuedBlockRequests, nSentBlockRequests, nGlobalActivePressure,
           nOrphanCountPeer, nPeerActivePressure, nBudget,
           GetMaxActiveBlockRequestsPerPeer(),
           GetMaxActiveBlockRequestsGlobal(),
           MAX_DEFERRED_BLOCK_INV_PER_PEER,
           pszReason ? pszReason : "none", nAdmitted, nDropped);
}

static bool DeferBlockInv(CNode* pfrom, const uint256& hash,
                          const char* pszReason)
{
    if (pfrom == NULL)
        return false;
    if (pfrom->IsBlockAskForQueued(hash) || pfrom->setBlocksInFlight.count(hash) != 0)
        return false;
    if (pfrom->IsBlockInvDeferred(hash))
    {
        TraceDeferredWindowState(pfrom, "INV_DEFER_DUPLICATE", hash,
                                 pszReason, 0, 0, 0);
        return true;
    }
    if (!pfrom->DeferBlockInv(hash))
    {
        TraceDeferredWindowState(pfrom, "INV_DEFER_OVERFLOW", hash,
                                 pszReason, 0, 0, 1);
        return false;
    }
    TraceDeferredWindowState(pfrom, "INV_DEFER", hash, pszReason, 0, 0, 0);
    return true;
}

bool TryAdmitBlockInvOrDefer(CNode* pfrom, const CInv& inv,
                             bool fFrontierCandidate)
{
    AssertLockHeld(cs_main);
    if (pfrom == NULL || inv.type != MSG_BLOCK)
        return false;
    ibdmetrics::Get().block_inv_unknown_total.fetch_add(
        1, std::memory_order_relaxed);
    if (!IsInitialBlockDownload())
    {
        AskForBlockInvWithQualityRedirection(pfrom, inv, BLOCKREQ_SOURCE_INV,
                                             false);
        return true;
    }
    int nOrphanCountPeer = 0;
    int nQueuedBlockRequests = 0;
    int nSentBlockRequests = 0;
    int nPeerActivePressure = 0;
    int nGlobalActivePressure = 0;
    const int nBudget = GetDeferredBlockRequestBudget(
        pfrom, &nOrphanCountPeer, &nQueuedBlockRequests,
        &nSentBlockRequests, &nPeerActivePressure, &nGlobalActivePressure);
    if (nBudget <= 0)
    {
        ibdmetrics::Get().block_inv_deferred_no_budget.fetch_add(
            1, std::memory_order_relaxed);
        // Frontier admission exemption: permit exactly one block past a zero
        // budget caused by a full request window.  The candidate is the first
        // unknown block inv of a getblocks response that was requested with
        // the current active-tip locator; see FrontierCandidateCanAdmit for
        // the outstanding-count and locator-staleness bounds.  All other
        // request invariants (AlreadyHave handled by the caller, block-request
        // ownership, duplicate askfor state, orphan-limit cooldown, inflight
        // cap, normal validation) are enforced by AskFor.
        if (fFrontierCandidate &&
            nOrphanCountPeer > 0 &&
            nGlobalActivePressure < GetMaxActiveBlockRequestsGlobal() &&
            FrontierCandidateCanAdmit(GetTimeMicros(), pfrom->GetId(),
                                      inv.hash, nBestHeight,
                                      pfrom->nFrontierLocatorHeight))
        {
            if (BlockRequestTraceEnabled())
                printf("BLOCKREQTRACE time_us=%lld event=FRONTIER_GRANT hash=%s peer=%d orphan_count_peer=%d global_active=%d budget=%d\n",
                       (long long)GetTimeMicros(), inv.hash.ToString().c_str(),
                       pfrom->GetId(), nOrphanCountPeer,
                       nGlobalActivePressure, nBudget);
            pfrom->RemoveDeferredBlockInv(inv.hash);
            // Frontier admission is exempt from quality redirection so the
            // single-slot exemption keeps the announcer verbatim.
            AskForBlockInvWithQualityRedirection(pfrom, inv, BLOCKREQ_SOURCE_INV,
                                                 true);
            ibdmetrics::Get().block_inv_admitted.fetch_add(
                1, std::memory_order_relaxed);
            ibdmetrics::Get().frontier_exemption_admitted.fetch_add(
                1, std::memory_order_relaxed);
            return true;
        }
        if (fFrontierCandidate)
            ibdmetrics::Get().frontier_reject_other.fetch_add(
                1, std::memory_order_relaxed);
        if (BlockRequestTraceEnabled())
        {
            BlockRequestTraceAskSkipOrphanPressure(
                pfrom, inv.hash, BLOCKREQ_SOURCE_INV,
                nOrphanCountPeer, nQueuedBlockRequests,
                nSentBlockRequests, nPeerActivePressure,
                GetMaxActiveBlockRequestsPerPeer(),
                MAX_ORPHAN_BLOCKS_PER_PEER);
            BlockRequestTraceOrphanPressure(
                pfrom, nOrphanCountPeer, nQueuedBlockRequests,
                nSentBlockRequests, nPeerActivePressure);
            TraceDeferredWindowState(pfrom, "DEFERRED_SKIP_NO_BUDGET",
                                     inv.hash, "active-window-full",
                                     nBudget, 0, 0);
        }
        if (fFrontierCandidate)
            pfrom->nFrontierDeferredHash = inv.hash;
        if (DeferBlockInv(pfrom, inv.hash, "active-window-full"))
            ibdmetrics::Get().block_inv_deferred.fetch_add(
                1, std::memory_order_relaxed);
        else
            ibdmetrics::Get().block_inv_deferred_overflow.fetch_add(
                1, std::memory_order_relaxed);
        return false;
    }
    pfrom->RemoveDeferredBlockInv(inv.hash);
    AskForBlockInvWithQualityRedirection(pfrom, inv, BLOCKREQ_SOURCE_INV,
                                         fFrontierCandidate);
    ibdmetrics::Get().block_inv_admitted.fetch_add(1, std::memory_order_relaxed);
    return true;
}

size_t RefillDeferredBlockRequests(
    CNode* pfrom, const std::vector<CNode*>& vNodesCopy)
{
    AssertLockHeld(cs_main);
    if (pfrom == NULL || !IsInitialBlockDownload())
        return 0;
    if (pfrom->deferredBlockInv.empty())
    {
        ibdmetrics::Get().refill_called_deferred_empty.fetch_add(
            1, std::memory_order_relaxed);
        return 0;
    }

    size_t nAdmitted = 0;
    size_t nDropped = 0;
    size_t nExamined = 0;
    const size_t nInitialSize = pfrom->deferredBlockInv.size();
    int nBudget = GetDeferredBlockRequestBudget(pfrom);
    const bool fPositiveBudgetNonempty = nBudget > 0;
    ibdmetrics::Get().refill_calls.fetch_add(1, std::memory_order_relaxed);
    if (nBudget <= 0)
        ibdmetrics::Get().refill_calls_zero_budget.fetch_add(
            1, std::memory_order_relaxed);
    else
        ibdmetrics::Get().refill_called_positive_budget_nonempty.fetch_add(
            1, std::memory_order_relaxed);

    while (!pfrom->deferredBlockInv.empty() && nBudget > 0 &&
           nExamined < MAX_DEFERRED_BLOCK_INV_REFILL_WORK &&
           nExamined < nInitialSize)
    {
        const uint256 hash = pfrom->deferredBlockInv.front();
        const CInv inv(MSG_BLOCK, hash);
        ++nExamined;
        ibdmetrics::Get().refill_alreadyhave_checks.fetch_add(
            1, std::memory_order_relaxed);

        if (AlreadyHave(inv))
        {
            ibdmetrics::Get().refill_items_already_have.fetch_add(
                1, std::memory_order_relaxed);
            pfrom->PopFrontDeferredBlockInv();
            ++nDropped;
            TraceDeferredWindowState(pfrom, "DEFERRED_SKIP_KNOWN", hash,
                                     "already-have", nBudget,
                                     (int)nAdmitted, (int)nDropped);
            continue;
        }
        if (pfrom->IsBlockAskForQueued(hash) ||
            pfrom->setBlocksInFlight.count(hash) != 0)
        {
            ibdmetrics::Get().refill_items_active_owner.fetch_add(
                1, std::memory_order_relaxed);
            pfrom->PopFrontDeferredBlockInv();
            ++nDropped;
            TraceDeferredWindowState(pfrom, "DEFERRED_SKIP_ACTIVE_OWNER", hash,
                                     "same-peer-active", nBudget,
                                     (int)nAdmitted, (int)nDropped);
            continue;
        }
        NodeId nOwnerPeer = -1;
        BlockRequestOwnerState ownerState = BLOCK_REQUEST_OWNER_QUEUED;
        if (GetBlockRequestOwner(hash, &nOwnerPeer, &ownerState))
        {
            ibdmetrics::Get().refill_items_active_owner.fetch_add(
                1, std::memory_order_relaxed);
            pfrom->RotateFrontDeferredBlockInv();
            TraceDeferredWindowState(pfrom, "DEFERRED_SKIP_ACTIVE_OWNER", hash,
                                     nOwnerPeer == pfrom->GetId()
                                         ? "same-peer-owner"
                                         : "other-peer-owner",
                                     nBudget, (int)nAdmitted, (int)nDropped);
            continue;
        }

        const bool fFrontierDeferred =
            (pfrom->nFrontierDeferredHash == hash);
        pfrom->PopFrontDeferredBlockInv();
        CNode* pDispatch = pfrom;
        const bool fDiversificationEnabled =
            IsFutureSupplyDiversificationEnabled();
        if (fDiversificationEnabled)
        {
            ibdmetrics::Get().diversify_candidates.fetch_add(
                1, std::memory_order_relaxed);
            // The single deferred frontier candidate keeps the announcer path
            // verbatim (frontier-exemption semantics preserved unchanged;
            // orphan-source retries never pass through the deferred refill,
            // so the orphan lane is inherently untouched).
            if (!fFrontierDeferred)
                pDispatch =
                    ChooseDeferredDispatchLane(pfrom, hash, vNodesCopy);
        }
        // The single deferred frontier candidate keeps the announcer path
        // verbatim (fFrontierDeferred), so quality redirection is exempted for
        // it just like the admission-path frontier exemption.
        AskForBlockInvWithQualityRedirection(pDispatch, inv, BLOCKREQ_SOURCE_INV,
                                             fFrontierDeferred);
        if (fDiversificationEnabled)
        {
            if (pDispatch != pfrom)
            {
                ibdmetrics::Get().diversify_picked_other_lane.fetch_add(
                    1, std::memory_order_relaxed);
                RecordDiversifyDispatch(hash, pfrom->GetId());
            }
            else
            {
                ibdmetrics::Get().diversify_picked_announcer.fetch_add(
                    1, std::memory_order_relaxed);
            }
        }
        ++nAdmitted;
        ibdmetrics::Get().refill_items_admitted.fetch_add(
            1, std::memory_order_relaxed);
        nBudget = GetDeferredBlockRequestBudget(pfrom);
    }

    ibdmetrics::Get().refill_items_examined.fetch_add(
        nExamined, std::memory_order_relaxed);
    if (nBudget > 0 && !pfrom->deferredBlockInv.empty() &&
        nExamined >= MAX_DEFERRED_BLOCK_INV_REFILL_WORK)
        ibdmetrics::Get().refill_work_limit_hit.fetch_add(
            1, std::memory_order_relaxed);

    TraceDeferredWindowState(pfrom, "DEFERRED_REFILL", uint256(0),
                             nBudget <= 0 ? "no-budget" : "pump",
                             nBudget, (int)nAdmitted, (int)nDropped);
    if (nBudget <= 0 && !pfrom->deferredBlockInv.empty())
        TraceDeferredWindowState(pfrom, "WINDOW_STATE", pfrom->deferredBlockInv.front(),
                                 "deferred-remaining", nBudget,
                                 (int)nAdmitted, (int)nDropped);
    if (fPositiveBudgetNonempty)
    {
        if (nAdmitted == 0)
            ibdmetrics::Get().refill_positive_budget_admitted_zero.fetch_add(
                1, std::memory_order_relaxed);
        else
            ibdmetrics::Get().refill_positive_budget_admitted_count.fetch_add(
                nAdmitted, std::memory_order_relaxed);
    }
    return nAdmitted;
}

static bool fProcessBlockRejectTraceEnabled = false;
static CCriticalSection cs_processBlockRejectTrace;
static std::map<uint256, std::string> mapProcessBlockRejectTraceLastReason;

bool InitProcessBlockRejectTrace(bool fEnabled)
{
    fProcessBlockRejectTraceEnabled = fEnabled;
    if (fProcessBlockRejectTraceEnabled)
        printf("PBREJECT: process block reject trace enabled\n");
    return true;
}

bool ProcessBlockRejectTraceEnabled()
{
    return fProcessBlockRejectTraceEnabled;
}

const char* ProcessBlockRejectReasonName(ProcessBlockRejectReason reason)
{
    switch (reason) {
    case PBREJECT_DUPLICATE_INDEXED: return "DUPLICATE_INDEXED";
    case PBREJECT_DUPLICATE_ORPHAN: return "DUPLICATE_ORPHAN";
    case PBREJECT_DUPLICATE_INDEXED_STAKE: return "DUPLICATE_INDEXED_STAKE";
    case PBREJECT_CHECKBLOCK_FALSE: return "CHECKBLOCK_FALSE";
    case PBREJECT_WEAK_CHECKPOINT: return "WEAK_CHECKPOINT";
    case PBREJECT_ORPHAN_LIMIT_IBD: return "ORPHAN_LIMIT_IBD";
    case PBREJECT_ORPHAN_LIMIT_NORMAL: return "ORPHAN_LIMIT_NORMAL";
    case PBREJECT_DUPLICATE_STAKE_ORPHAN: return "DUPLICATE_STAKE_ORPHAN";
    case PBREJECT_OPERATOR_INVALIDATED: return "OPERATOR_INVALIDATED";
    case PBREJECT_ACCEPTBLOCK_FALSE: return "ACCEPTBLOCK_FALSE";
    case PBREJECT_UNKNOWN_FALSE: return "UNKNOWN_FALSE";
    case PBREJECT_AUTHORITY_UNAVAILABLE: return "AUTHORITY_UNAVAILABLE";
    }
    return "UNKNOWN_FALSE";
}

std::string ProcessBlockRejectTraceLastReason(const uint256& hash)
{
    LOCK(cs_processBlockRejectTrace);
    std::map<uint256, std::string>::const_iterator it =
        mapProcessBlockRejectTraceLastReason.find(hash);
    return it == mapProcessBlockRejectTraceLastReason.end()
        ? std::string("none") : it->second;
}

static void ProcessBlockRejectTraceRemember(const uint256& hash,
                                            const char* pszReason)
{
    if (!fProcessBlockRejectTraceEnabled)
        return;
    LOCK(cs_processBlockRejectTrace);
    mapProcessBlockRejectTraceLastReason[hash] = pszReason;
    while (mapProcessBlockRejectTraceLastReason.size() > 4096)
    {
        std::map<uint256, std::string>::iterator it =
            mapProcessBlockRejectTraceLastReason.begin();
        if (it->first == hash)
            ++it;
        if (it == mapProcessBlockRejectTraceLastReason.end())
            break;
        mapProcessBlockRejectTraceLastReason.erase(it);
    }
}

static ProcessBlockParentObserverFn g_processBlockParentObserver = NULL;
ScopedProcessBlockParentObserver::ScopedProcessBlockParentObserver(ProcessBlockParentObserverFn fn)
    : previous_(g_processBlockParentObserver)
{
    AssertLockHeld(cs_main);
    g_processBlockParentObserver = fn;
}
ScopedProcessBlockParentObserver::~ScopedProcessBlockParentObserver()
{
    AssertLockHeld(cs_main);
    g_processBlockParentObserver = previous_;
}

// Diagnostic below reads only the authoritative V2 tip state under cs_main;
// there is no legacy database handle to borrow.
static void ObserveProcessBlockParent(const CBlock& block, int kind,
    bool attempted = false, bool result = false, const std::string* boolError = NULL,
    int acceptResult = -1)
{
    if (!g_processBlockParentObserver) return;
    AssertLockHeld(cs_main);
    ProcessBlockParentObserverEvent e;
    e.kind = kind;
    e.child = block.GetHash(); e.prev = block.hashPrevBlock;
    e.prevMapCount = mapBlockIndex.count(e.prev);
    e.childMapCount = mapBlockIndex.count(e.child);
    e.authoritative = g_fAuthoritativeStartup;
    e.boolAttempted = attempted; e.boolResult = result;
    if (boolError)
    {
        if (kind == PROCESSBLOCK_PARENT_BOOL_RESULT || kind == PROCESSBLOCK_PARENT_ACCEPT_PARENT_BOOL_FALSE)
            e.boolError = *boolError;
        else e.routeError = *boolError;
    }
    e.monotonicMicros = ibdactivepath::MonotonicMicros();
    e.wallMicros = GetTimeMicros();
    e.orphanCount = mapOrphanBlocks.size();
    e.acceptResult = acceptResult;
    e.bestHash = hashBestChain; e.bestHeight = nBestHeight;
    e.authoritativeGeneration = AuthoritativeGeneration();
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    e.livePresent = live != NULL; e.liveOpen = live && live->IsOpen();
    if (live)
    {
        e.baseGeneration = live->BaseGeneration();
        BlockIndexAuthoritativeParentInfo info;
        e.diagnosticParentStatus = (int)live->ResolveParentInfo(e.prev, &info, &e.diagnosticParentError);
        e.diagnosticActive = info.active; e.diagnosticHeight = info.height;
        e.diagnosticFile = info.nFile; e.diagnosticBlockPos = info.nBlockPos;
        BlockIndexSnapshot snapshot;
        e.diagnosticSnapshotStatus = (int)live->ResolveBlockSnapshot(e.prev, &snapshot, &e.diagnosticSnapshotError);
        const BlockIndexTipAuthority* tip = live->TipAuthority();
        if (tip && tip->IsOpen())
            e.diagnosticTipStatus = (int)tip->LookupByHash(e.prev, &e.diagnosticTipError).status;
        if (e.liveOpen)
        {
            e.diagnosticTailSampled = true;
            e.diagnosticTailResident = live->Tail().IsResident(BlockIndexLogicalId(e.prev));
        }
    }
    g_processBlockParentObserver(e);
}

static bool fAcceptBlockRejectTraceEnabled = false;

// Authoritative duplicate-block handling: diagnostics for repeated duplicates.
// Exact-count, one-line-per-window diagnostics for repeated duplicate block
// deliveries. Real errors are never routed through these aggregators.
static dupguard::DuplicateFloodLogAggregator g_dupFloodAccept(60000);
static dupguard::DuplicateFloodLogAggregator g_dupFloodProcess(60000);
// Set by ProcessBlock when the block was rejected as a definitive duplicate of
// an authoritative V2 index record whose body is provably present. The P2P
// message handler treats this exactly like a resident already-have duplicate:
// it must NOT record the block as sync-rejected and must NOT arm a retry.
static bool g_fProcessBlockLastDuplicateKnown = false;

static void EmitDuplicateFloodSummary(const char* pszPath,
                                      dupguard::DuplicateFloodLogAggregator& agg)
{
    uint64_t nEvents = 0, nDistinct = 0;
    std::string sLast;
    if (agg.TakeSummary(GetTimeMillis(), &nEvents, &nDistinct, &sLast))
        printf("DUPLICATE_FLOOD_SUMMARY path=%s duplicate_events=%llu distinct_hashes=%llu last_hash=%s\n",
               pszPath, (unsigned long long)nEvents,
               (unsigned long long)nDistinct, sLast.c_str());
}

bool InitAcceptBlockRejectTrace(bool fEnabled)
{
    fAcceptBlockRejectTraceEnabled = fEnabled;
    if (fAcceptBlockRejectTraceEnabled)
        printf("ACCEPTBLOCK_REJECT: accept block reject trace enabled\n");
    return true;
}

bool AcceptBlockRejectTraceEnabled()
{
    return fAcceptBlockRejectTraceEnabled;
}

const char* AcceptBlockRejectReasonName(AcceptBlockRejectReason reason)
{
    switch (reason) {
    case ABREJECT_UNKNOWN_BLOCK_VERSION: return "unknown-block-version";
    case ABREJECT_DUPLICATE: return "duplicate";
    case ABREJECT_PREV_NOT_FOUND: return "prev-not-found";
    case ABREJECT_OPERATOR_INVALIDATED: return "operator-invalidated";
    case ABREJECT_PREV_OPERATOR_INVALIDATED: return "prev-operator-invalidated";
    case ABREJECT_BLOCK_SIZE: return "block-size";
    case ABREJECT_INCORRECT_BITS: return "incorrect-bits";
    case ABREJECT_TIMESTAMP_TOO_EARLY: return "timestamp-too-early";
    case ABREJECT_NON_FINAL_TX: return "non-final-tx";
    case ABREJECT_HARDENED_CHECKPOINT: return "hardened-checkpoint";
    case ABREJECT_CHECK_POS_FAILED: return "check-pos-failed";
    case ABREJECT_RINGSIG_DEPRECATION: return "ringsig-deprecation";
    case ABREJECT_SYNC_CHECKPOINT: return "sync-checkpoint";
    case ABREJECT_COINBASE_HEIGHT: return "coinbase-height";
    case ABREJECT_DISK_SPACE: return "disk-space";
    case ABREJECT_WRITE_TO_DISK: return "write-to-disk";
    case ABREJECT_ADD_TO_BLOCK_INDEX: return "add-to-block-index";
    }
    return "unknown";
}

const char* AcceptBlockRejectStageName(AcceptBlockRejectReason reason)
{
    switch (reason) {
    case ABREJECT_UNKNOWN_BLOCK_VERSION: return "version";
    case ABREJECT_DUPLICATE: return "duplicate";
    case ABREJECT_PREV_NOT_FOUND: return "prev";
    case ABREJECT_OPERATOR_INVALIDATED:
    case ABREJECT_PREV_OPERATOR_INVALIDATED: return "operator";
    case ABREJECT_BLOCK_SIZE:
    case ABREJECT_INCORRECT_BITS: return "consensus";
    case ABREJECT_TIMESTAMP_TOO_EARLY: return "timestamp";
    case ABREJECT_NON_FINAL_TX: return "txfinal";
    case ABREJECT_HARDENED_CHECKPOINT:
    case ABREJECT_SYNC_CHECKPOINT: return "checkpoint";
    case ABREJECT_CHECK_POS_FAILED: return "pos";
    case ABREJECT_RINGSIG_DEPRECATION: return "ringsig";
    case ABREJECT_COINBASE_HEIGHT: return "coinbase";
    case ABREJECT_DISK_SPACE:
    case ABREJECT_WRITE_TO_DISK: return "disk";
    case ABREJECT_ADD_TO_BLOCK_INDEX: return "index";
    }
    return "unknown";
}

static void TraceAcceptBlockReject(const CBlock& block, int nHeight,
                                   AcceptBlockRejectReason reason)
{
    if (!fAcceptBlockRejectTraceEnabled)
        return;
    printf("ACCEPTBLOCK_REJECT hash=%s height=%d prev=%s reason=%s stage=%s\n",
           block.GetHash().ToString().c_str(),
           nHeight,
           block.hashPrevBlock.ToString().c_str(),
           AcceptBlockRejectReasonName(reason),
           AcceptBlockRejectStageName(reason));
}

static bool FindStakeKeyInIndex(const std::pair<COutPoint, unsigned int>& stake,
                                uint256& hashOut)
{
    for (std::map<uint256, CBlockIndex*>::const_iterator it = mapBlockIndex.begin();
         it != mapBlockIndex.end(); ++it) {
        CBlockIndex* pindex = it->second;
        if (pindex && pindex->IsProofOfStake() &&
            pindex->prevoutStake == stake.first &&
            pindex->nStakeTime == stake.second) {
            hashOut = it->first;
            return true;
        }
    }
    return false;
}

static bool FindStakeKeyInOrphans(const std::pair<COutPoint, unsigned int>& stake,
                                  uint256& hashOut)
{
    for (std::map<uint256, CBlock*>::const_iterator it = mapOrphanBlocks.begin();
         it != mapOrphanBlocks.end(); ++it) {
        if (it->second && it->second->IsProofOfStake() &&
            it->second->GetProofOfStake() == stake) {
            hashOut = it->first;
            return true;
        }
    }
    return false;
}

// Central exactly-once accounting for terminal ProcessBlock reject outcomes.
// Every terminal reject site calls TraceProcessBlockReject() exactly once
// and returns immediately afterwards, so classifying here -- rather than at
// each reject site -- is exactly-once with no double counting.  Orphan-limit
// rejects (missing parent, no validation failure) are attributed to their own
// dedicated counter and are deliberately excluded from the general
// validation-reject total.
static void RecordBlockResultReject(ProcessBlockRejectReason reason)
{
    ibdmetrics::Counters& c = ibdmetrics::Get();
    switch (reason)
    {
    case PBREJECT_ORPHAN_LIMIT_IBD:
    case PBREJECT_ORPHAN_LIMIT_NORMAL:
        c.block_result_orphan_limit_rejected.fetch_add(
            1, std::memory_order_relaxed);
        break;
    case PBREJECT_DUPLICATE_INDEXED:
    case PBREJECT_DUPLICATE_ORPHAN:
        // Already-have/duplicate deliveries are not validation rejects.
        break;
    default:
        c.block_result_rejected_total.fetch_add(
            1, std::memory_order_relaxed);
        break;
    }
}

static void TraceProcessBlockReject(CNode* pfrom, CBlock* pblock,
                                    ProcessBlockRejectReason reason,
                                    const char* pszCheckBlockReason = NULL,
                                    const std::string& extra = std::string())
{
    RecordBlockResultReject(reason);
    if (!fProcessBlockRejectTraceEnabled || !pblock)
        return;
    const uint256 hash = pblock->GetHash();
    const bool fIsPos = pblock->IsProofOfStake();
    const std::pair<COutPoint, unsigned int> stake = fIsPos ?
        pblock->GetProofOfStake() : std::make_pair(COutPoint(), 0U);
    const bool fStakeSeenIndex = fIsPos && setStakeSeen.count(stake) != 0;
    const bool fStakeSeenOrphan = fIsPos && setStakeSeenOrphan.count(stake) != 0;
    int nOrphanCountPeer = -1;
    if (pfrom) {
        std::map<NodeId, int>::const_iterator it = mapOrphanCountByNode.find(pfrom->GetId());
        nOrphanCountPeer = it == mapOrphanCountByNode.end() ? 0 : it->second;
    }
    uint256 hashExisting;
    const char* pszExistingState = "unknown";
    if (fIsPos && FindStakeKeyInIndex(stake, hashExisting))
        pszExistingState = "indexed";
    else if (fIsPos && FindStakeKeyInOrphans(stake, hashExisting))
        pszExistingState = "orphan";
    const char* pszReason = ProcessBlockRejectReasonName(reason);
    ProcessBlockRejectTraceRemember(hash, pszReason);
    printf("PBREJECT time_us=%lld hash=%s prev=%s peer=%d reason=%s checkblock_reason=%s is_pos=%d dos=%d prev_in_index=%d prev_in_orphans=%d block_in_index=%d block_in_orphans=%d orphan_count_peer=%d stake_seen_index=%d stake_seen_orphan=%d sync_checkpoint=%d local_height=%d proof_of_stake_hash=%s stake_time=%u mapOrphanBlocksByPrev_count=%zu hashPrevBlock=%s existing_block_hash=%s existing_block_state=%s%s%s\n",
           (long long)GetTimeMicros(), hash.ToString().c_str(), pblock->hashPrevBlock.ToString().c_str(), pfrom ? pfrom->GetId() : -1, pszReason, pszCheckBlockReason ? pszCheckBlockReason : "none", fIsPos ? 1 : 0, pblock->nDoS, mapBlockIndex.count(pblock->hashPrevBlock) ? 1 : 0, mapOrphanBlocks.count(pblock->hashPrevBlock) ? 1 : 0, mapBlockIndex.count(hash) ? 1 : 0, mapOrphanBlocks.count(hash) ? 1 : 0, nOrphanCountPeer, fStakeSeenIndex ? 1 : 0, fStakeSeenOrphan ? 1 : 0, Checkpoints::IsSyncCheckpointKnownQuiet() ? 1 : 0, nBestHeight, fIsPos ? stake.first.ToString().c_str() : uint256(0).ToString().c_str(), fIsPos ? stake.second : 0, mapOrphanBlocksByPrev.count(hash), pblock->hashPrevBlock.ToString().c_str(), hashExisting.ToString().c_str(), pszExistingState, extra.empty() ? "" : " ", extra.c_str());
}


map<uint256, CTransaction> mapOrphanTransactions;
map<uint256, set<uint256> > mapOrphanTransactionsByPrev;

// Constant stuff for coinbase transactions we create:
CScript COINBASE_FLAGS;

const string strMessageMagic = "Innova Signed Message:\n";

// Settings
int64_t nTransactionFee = MIN_TX_FEE;
int64_t nReserveBalance = 0;
int64_t nMinimumInputValue = 0;

unsigned int nCoinCacheSize = 5000;

extern enum Checkpoints::CPMode CheckpointsMode;

std::set<uint256> setValidatedTx;

//////////////////////////////////////////////////////////////////////////////
//
// dispatching functions
//

// These functions dispatch to one or all registered wallets

namespace {

// The block-request hashes of a pending getdata message, in wire order.
// Used only to feed the passive ibdforensic recorder; the non-block invs
// (e.g. transactions) that share the getdata message are filtered out here.
std::vector<uint256> BlockHashesOfGetData(
    const std::vector<CInv>& vGetData)
{
    std::vector<uint256> vHashes;
    for (size_t i = 0; i < vGetData.size(); ++i)
    {
        if (vGetData[i].type == MSG_BLOCK ||
            vGetData[i].type == MSG_FILTERED_BLOCK)
            vHashes.push_back(vGetData[i].hash);
    }
    return vHashes;
}

struct CMainSignals {
    // Notifies listeners of updated transaction data (passing hash, transaction, and optionally the block it is found in.
    boost::signals2::signal<void (const CTransaction &, const CBlock *, bool)> SyncTransaction;
    // Notifies listeners of an erased transaction (currently disabled, requires transaction replacement).
    boost::signals2::signal<void (const uint256 &)> EraseTransaction;
    // Notifies listeners of an updated transaction without new data (for now: a coinbase potentially becoming visible).
    boost::signals2::signal<void (const uint256 &)> UpdatedTransaction;
    // Notifies listeners of a new active block chain.
    boost::signals2::signal<void (const CBlockLocator &)> SetBestChain;
    // Notifies listeners about an inventory item being seen on the network.
    boost::signals2::signal<void (const uint256 &)> Inventory;
    // Tells listeners to broadcast their data.
    boost::signals2::signal<void (bool)> Broadcast;

} g_signals;
}

void RegisterWallet(CWallet* pwalletIn) {
    g_signals.EraseTransaction.connect(boost::bind(&CWallet::EraseFromWallet, pwalletIn, _1));
    g_signals.UpdatedTransaction.connect(boost::bind(&CWallet::UpdatedTransaction, pwalletIn, _1));
    g_signals.SetBestChain.connect(boost::bind(&CWallet::SetBestChain, pwalletIn, _1));
    g_signals.Inventory.connect(boost::bind(&CWallet::Inventory, pwalletIn, _1));
    g_signals.Broadcast.connect(boost::bind(&CWallet::ResendWalletTransactions, pwalletIn, _1));
    {
            LOCK(cs_setpwalletRegistered);
            setpwalletRegistered.insert(pwalletIn);
    }
}

void UnregisterWallet(CWallet* pwalletIn) {
    g_signals.Broadcast.disconnect(boost::bind(&CWallet::ResendWalletTransactions, pwalletIn, _1));
    g_signals.Inventory.disconnect(boost::bind(&CWallet::Inventory, pwalletIn, _1));
    g_signals.SetBestChain.disconnect(boost::bind(&CWallet::SetBestChain, pwalletIn, _1));
    g_signals.UpdatedTransaction.disconnect(boost::bind(&CWallet::UpdatedTransaction, pwalletIn, _1));
    g_signals.EraseTransaction.disconnect(boost::bind(&CWallet::EraseFromWallet, pwalletIn, _1));
    {
            LOCK(cs_setpwalletRegistered);
            setpwalletRegistered.erase(pwalletIn);
    }
}


// check whether the passed transaction is from us
bool static IsFromMe(CTransaction& tx)
{
    for (CWallet* pwallet : setpwalletRegistered)
        if (pwallet->IsFromMe(tx))
            return true;
    return false;
}


// get the wallet transaction with the given hash (if it exists)
bool static GetTransaction(const uint256& hashTx, CWalletTx& wtx)
{
    for (CWallet* pwallet : setpwalletRegistered)
        if (pwallet->GetTransaction(hashTx,wtx))
            return true;
    return false;
}

// erases transaction with the given hash from all wallets
void static EraseFromWallets(uint256 hash)
{
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->EraseFromWallet(hash);
}

// make sure all wallets know about the given transaction, in the given block
void SyncWithWallets(const CTransaction& tx, const CBlock* pblock, bool fUpdate, bool fConnect)
{
    if (!fConnect)
    {
        // ppcoin: wallets need to refund inputs when disconnecting coinstake
        if (tx.IsCoinStake())
        {
            for (CWallet* pwallet : setpwalletRegistered)
            {
                if (pwallet->IsFromMe(tx))
                    pwallet->DisableTransaction(tx);
            };
        };

        return;
    };

    //uint256 hash = tx.GetHash();
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->AddToWalletIfInvolvingMe(tx, pblock, fUpdate);
}

// Deferred wallet best-block locator.
// RESTORED from 8fc67d8c "ibd:[perf] batch the wallet best-block locator"
// (lost when the V2 main.cpp rewrite replaced the old publish pipeline).
// Each locator write bumps nWalletDBUpdated, and ThreadFlushWalletDB then
// closes+checkpoints the whole wallet.dat ~2 s later (measured 1.5-2.5 s of
// disk I/O per block; 929 flushes in ~2 h on production). Safe to batch: the
// locator only lags the durable chain state and startup rescan catches it up;
// in-flight shielded state is covered by the recovery outbox.
static const int WALLET_LOCATOR_BATCH_BLOCKS_DEFAULT = 1000;
static const int64_t WALLET_LOCATOR_BATCH_MAX_SECONDS = 30;

static bool g_fPendingWalletLocator = false;
static CBlockLocator g_pendingWalletLocator;
static int g_nPendingWalletLocatorBlocks = 0;
static int64_t g_nPendingWalletLocatorStarted = 0;

static int WalletLocatorBatchBlocks()
{
    int nBatch = (int)GetArg("-walletlocatorbatch",
                             WALLET_LOCATOR_BATCH_BLOCKS_DEFAULT);
    if (nBatch < 0)
        nBatch = 0;
    return nBatch;
}

bool HasPendingWalletLocator()
{
    return g_fPendingWalletLocator;
}

int PendingWalletLocatorBlocks()
{
    return g_nPendingWalletLocatorBlocks;
}

// Same rule as the name-index cursor: flush on block count or on age, so a tip
// follower stays near-current without a separate steady-state path.
static bool WalletLocatorBatchDue()
{
    if (!g_fPendingWalletLocator)
        return false;
    if (WalletLocatorBatchBlocks() <= 0)
        return true;
    if (g_nPendingWalletLocatorBlocks >= WalletLocatorBatchBlocks())
        return true;
    return g_nPendingWalletLocatorStarted != 0 &&
           GetTime() - g_nPendingWalletLocatorStarted >=
               WALLET_LOCATOR_BATCH_MAX_SECONDS;
}

void DeferWalletBestChain(const CBlockLocator& loc)
{
    g_pendingWalletLocator = loc;
    if (!g_fPendingWalletLocator)
    {
        g_fPendingWalletLocator = true;
        g_nPendingWalletLocatorBlocks = 0;
        g_nPendingWalletLocatorStarted = GetTime();
    }
    g_nPendingWalletLocatorBlocks++;
}

bool FlushWalletBestChainLocator(std::string& strErrorOut)
{
    strErrorOut.clear();
    if (!g_fPendingWalletLocator)
        return true;
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->SetBestChain(g_pendingWalletLocator);
    g_fPendingWalletLocator = false;
    g_nPendingWalletLocatorBlocks = 0;
    g_nPendingWalletLocatorStarted = 0;
    return true;
}

// Test seams (used by wallet_locator_batch_tests; no production callers).
void ResetWalletLocatorBatchForTest()
{
    g_fPendingWalletLocator = false;
    g_pendingWalletLocator = CBlockLocator();
    g_nPendingWalletLocatorBlocks = 0;
    g_nPendingWalletLocatorStarted = 0;
}

bool WalletLocatorBatchDueForTest()
{
    return WalletLocatorBatchDue();
}

// notify wallets about a new best chain
void static SetBestChain(const CBlockLocator& loc)
{
    DeferWalletBestChain(loc);
    if (!WalletLocatorBatchDue())
        return;
    std::string strLocatorError;
    if (!FlushWalletBestChainLocator(strLocatorError))
        printf("SetBestChain() : could not persist the deferred wallet best-block "
               "locator: %s; the next start rescans from the last durable one\n",
               strLocatorError.c_str());
}

// notify wallets about an updated transaction
void static UpdatedTransaction(const uint256& hashTx)
{
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->UpdatedTransaction(hashTx);
}
/*
// dump all wallets
void static PrintWallets(const CBlock& block)
{
    BOOST_FOREACH(CWallet* pwallet, setpwalletRegistered)
        pwallet->PrintWallet(block);
} */

// notify wallets about an incoming inventory (for request counts)
void static Inventory(const uint256& hash)
{
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->Inventory(hash);
}

// ask wallets to resend their transactions
void ResendWalletTransactions(bool fForce)
{
    for (CWallet* pwallet : setpwalletRegistered)
        pwallet->ResendWalletTransactions(fForce);
}

bool Finalise()
{
    printf("Finalise()");

    LOCK(cs_main);

    //nTransactionsUpdated++;
    mempool.AddTransactionsUpdated(1);
    {
        // Persist the deferred locator while the wallet is still registered. A
        // miss here only costs a catch-up rescan on the next start.
        std::string strLocatorError;
        if (!FlushWalletBestChainLocator(strLocatorError))
            printf("Finalise() : could not persist the deferred wallet best-block "
                   "locator: %s; the next start rescans from the last durable one\n",
                   strLocatorError.c_str());
    }
    bitdb.Flush(false);
    StopNode();
    bitdb.Flush(true);
    fs::remove(GetPidFile());
    if (pwalletMain)
    {
        UnregisterWallet(pwalletMain);
        delete pwalletMain;
        pwalletMain = NULL;
    }



    return true;
}

bool AbortNode(const std::string &strMessage, const std::string &userMessage) {
    strMiscWarning = strMessage;
    printf("*** %s\n", strMessage.c_str());
	/*
    uiInterface.ThreadSafeMessageBox(
        userMessage.empty() ? _("Error: A fatal internal error occured, see debug.log for details") : userMessage,
        "", CClientUIInterface::MSG_ERROR);
		*/
    StartShutdown();
    return false;
}

bool GetNodeStateStats(NodeId nodeid, CNodeStateStats &stats)
{
    // TODO:
    return false;
}

//////////////////////////////////////////////////////////////////////////////
//
// mapOrphanTransactions
//

bool AddOrphanTx(const CTransaction& tx)
{
    uint256 hash = tx.GetHash();
    if (mapOrphanTransactions.count(hash))
        return false;

    // Ignore big transactions, to avoid a
    // send-big-orphans memory exhaustion attack. If a peer has a legitimate
    // large transaction with a missing parent then we assume
    // it will rebroadcast it later, after the parent transaction(s)
    // have been mined or received.
    // 10,000 orphans, each of which is at most 5,000 bytes big is
    // at most 500 megabytes of orphans:

    size_t nSize = tx.GetSerializeSize(SER_NETWORK, CTransaction::CURRENT_VERSION);

    if (nSize > 5000)
    {
        printf("ignoring large orphan tx (size: %" PRIszu", hash: %s)\n", nSize, hash.ToString().substr(0,10).c_str());
        return false;
    };

    mapOrphanTransactions[hash] = tx;
    for (const CTxIn& txin : tx.vin)
        mapOrphanTransactionsByPrev[txin.prevout.hash].insert(hash);

    printf("stored orphan tx %s (mapsz %" PRIszu")\n", hash.ToString().substr(0,10).c_str(),
        mapOrphanTransactions.size());
    return true;
}

void static EraseOrphanTx(uint256 hash)
{
    if (!mapOrphanTransactions.count(hash))
        return;
    const CTransaction& tx = mapOrphanTransactions[hash];
    for (const CTxIn& txin : tx.vin)
    {
        mapOrphanTransactionsByPrev[txin.prevout.hash].erase(hash);
        if (mapOrphanTransactionsByPrev[txin.prevout.hash].empty())
            mapOrphanTransactionsByPrev.erase(txin.prevout.hash);
    }
    mapOrphanTransactions.erase(hash);
}

unsigned int LimitOrphanTxSize(unsigned int nMaxOrphans)
{
    unsigned int nEvicted = 0;
    while (mapOrphanTransactions.size() > nMaxOrphans)
    {
        // Evict a random orphan:
        uint256 randomhash = GetRandHash();
        map<uint256, CTransaction>::iterator it = mapOrphanTransactions.lower_bound(randomhash);
        if (it == mapOrphanTransactions.end())
            it = mapOrphanTransactions.begin();
        EraseOrphanTx(it->first);
        ++nEvicted;
    }
    return nEvicted;
}







//////////////////////////////////////////////////////////////////////////////
//
// CTransaction and CTxIndex
//

// CMutableTransaction::CMutableTransaction() : nVersion(CTransaction::CURRENT_VERSION), nTime(GetAdjustedTime()), nLockTime(0) {}
// CMutableTransaction::CMutableTransaction(const CTransaction& tx) : nVersion(tx.nVersion), nTime(tx.nTime), vin(tx.vin), vout(tx.vout), nLockTime(tx.nLockTime) {}

// uint256 CMutableTransaction::GetHash() const
// {
//     return SerializeHash(*this);
// }

// void CTransaction::UpdateHash() const
// {
//     *const_cast<uint256*>(&hash) = SerializeHash(*this);
// }

// CTransaction::CTransaction() : hash(0), nVersion(CTransaction::CURRENT_VERSION), nTime(GetAdjustedTime()), vin(), vout(), nLockTime(0) { }

// CTransaction::CTransaction(const CMutableTransaction &tx) : nVersion(tx.nVersion), nTime(tx.nTime), vin(tx.vin), vout(tx.vout), nLockTime(tx.nLockTime) {
//     UpdateHash();
// }



// V2-native transaction location authority: TX-LOC stores the exact on-disk
// position of every historical transaction (legacy txdb.ReadTxIndex replacement).
bool s16_V2ReadTxIndex(const uint256& hash, CTxIndex& txindexRet)
{
    txindexRet.SetNull();
    if (!txloc::g_txloc.opened())
        return false;
    txloc::Loc loc; bool found = false; txloc::ChainError te;
    if (!txloc::g_txloc.get(hash.begin(), &loc, &found, &te) || !found)
        return false;
    txindexRet.pos = CDiskTxPos(loc.nFile, loc.nBlockPos, loc.nTxPos);
    return true;
}

bool CTransaction::ReadFromDisk(COutPoint prevout, CTxIndex& txindexRet)
{
    SetNull();
    if (!s16_V2ReadTxIndex(prevout.hash, txindexRet))
        return false;
    if (!ReadFromDisk(txindexRet.pos))
        return false;
    if (prevout.n >= vout.size())
    {
        SetNull();
        return false;
    }
    return true;
}

bool CTransaction::ReadFromDisk(COutPoint prevout)
{
    CTxIndex txindex;
    return ReadFromDisk(prevout, txindex);
}

// bool CTransaction::IsStandard() const
// {
//     if (nVersion > CTransaction::CURRENT_VERSION)
//         return false;

//     BOOST_FOREACH(const CTxIn& txin, vin)
//     {
//         // Biggest 'standard' txin is a 3-signature 3-of-3 CHECKMULTISIG
//         // pay-to-script-hash, which is 3 ~80-byte signatures, 3
//         // ~65-byte public keys, plus a few script ops.
//         if (txin.scriptSig.size() > 500)
//             return false;
//         if (!txin.scriptSig.IsPushOnly())
//             return false;
//         if (fEnforceCanonical && !txin.scriptSig.HasCanonicalPushes()) {
//             return false;
//         }
//     }

//     unsigned int nDataOut = 0;
//     unsigned int nTxnOut = 0;

//     txnouttype whichType;
//     BOOST_FOREACH(const CTxOut& txout, vout) {
//         if (!::IsStandard(txout.scriptPubKey, whichType))
//             return false;
//         if (whichType == TX_NULL_DATA)
//         {
//             nDataOut++;
//         } else
//         {
//             if (txout.nValue == 0)
//                 return false;
//             nTxnOut++;
//         }
//         if (fEnforceCanonical && !txout.scriptPubKey.HasCanonicalPushes()) {
//             return false;
//         }
//     }

//     // only one OP_RETURN txout per txn out is permitted
//     if (nDataOut > nTxnOut) {
//         return false;
//     }

//     return true;
// }

bool IsStandardTx(const CTransaction& tx, string& reason)
{
    if (tx.nVersion > CTransaction::CURRENT_VERSION) { //WIP
        reason = "version";
        return false;
    }

    // Treat non-final transactions as non-standard to prevent a specific type
    // of double-spend attack, as well as DoS attacks. (if the transaction
    // can't be mined, the attacker isn't expending resources broadcasting it)
    // Basically we don't want to propagate transactions that can't be included in
    // the next block.
    //
    // However, IsFinalTx() is confusing... Without arguments, it uses
    // chainActive.Height() to evaluate nLockTime; when a block is accepted, chainActive.Height()
    // is set to the value of nHeight in the block. However, when IsFinalTx()
    // is called within CBlock::AcceptBlock(), the height of the block *being*
    // evaluated is what is used. Thus if we want to know if a transaction can
    // be part of the *next* block, we need to call IsFinalTx() with one more
    // than chainActive.Height().
    //
    // Timestamps on the other hand don't get any special treatment, because we
    // can't know what timestamp the next block will have, and there aren't
    // timestamp applications where it matters.
    //if (!IsFinalTx(tx, nBestHeight + 1)) {
	  if (!tx.IsFinal(nBestHeight + 1)) {
        reason = "non-final";
        return false;
    }
    // nTime has different purpose from nLockTime but can be used in similar attacks
    if (tx.nTime > FutureDrift(GetAdjustedTime())) {
        reason = "time-too-new";
        return false;
    }

    // Extremely large transactions with lots of inputs can cost the network
    // almost as much to process as they cost the sender in fees, because
    // computing signature hashes is O(ninputs*txsize). Limiting transactions
    // to MAX_STANDARD_TX_SIZE mitigates CPU exhaustion attacks.
    unsigned int sz = tx.GetSerializeSize(SER_NETWORK, CTransaction::CURRENT_VERSION);
    if (sz >= MAX_STANDARD_TX_SIZE) {
        reason = "tx-size";
        return false;
    }

    for (const CTxIn& txin : tx.vin)
    {
        // Biggest 'standard' txin is a 15-of-15 P2SH multisig with compressed
        // keys. (remember the 520 byte limit on redeemScript size) That works
        // out to a (15*(33+1))+3=513 byte redeemScript, 513+1+15*(73+1)+3=1627
        // bytes of scriptSig, which we round off to 1650 bytes for some minor
        // future-proofing. That's also enough to spend a 20-of-20
        // CHECKMULTISIG scriptPubKey, though such a scriptPubKey is not
        // considered standard)
        if (txin.scriptSig.size() > 1650) {
            reason = "scriptsig-size";
            return false;
        }
        if (!txin.scriptSig.IsPushOnly()) {
            reason = "scriptsig-not-pushonly";
            return false;
        }
        if (!txin.scriptSig.HasCanonicalPushes()) {
            reason = "scriptsig-non-canonical-push";
            return false;
        }
    }

    unsigned int nDataOut = 0;
    unsigned int nTxnOut = 0;

    txnouttype whichType;
    for (const CTxOut& txout : tx.vout) {
        if (!::IsStandard(txout.scriptPubKey, whichType)) {
             reason = "scriptpubkey";
             return false;
         }
         if (whichType == TX_NULL_DATA)
         {
             nDataOut++;
         } else
         {
             if (txout.nValue == 0)
                 return false;
             nTxnOut++;
         }
         if (fEnforceCanonical && !txout.scriptPubKey.HasCanonicalPushes()) {
             reason = "scriptpubkey-non-canonical-push";
             return false;
         }
    }

    // only one OP_RETURN txout per txn out is permitted
    if (nDataOut > nTxnOut) {
        reason = "multi-op-return";
        return false;
    }

    return true;
}

bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime)
{
    AssertLockHeld(cs_main);
    // Time based nLockTime implemented in 0.1.6
    if (tx.nLockTime == 0)
        return true;
    if (nBlockHeight == 0)
        nBlockHeight = nBestHeight;
    if (nBlockTime == 0)
        nBlockTime = GetAdjustedTime();
    if ((int64_t)tx.nLockTime < ((int64_t)tx.nLockTime < LOCKTIME_THRESHOLD ? (int64_t)nBlockHeight : nBlockTime))
        return true;
    for (const CTxIn& txin : tx.vin)
        if (!txin.IsFinal())
            return false;
    return true;
}

//
// Check transaction inputs, and make sure any
// pay-to-script-hash transactions are evaluating IsStandard scripts
//
// Why bother? To avoid denial-of-service attacks; an attacker
// can submit a standard HASH... OP_EQUAL transaction,
// which will get accepted into blocks. The redemption
// script can be anything; an attacker could use a very
// expensive-to-check-upon-redemption script like:
//   DUP CHECKSIG DROP ... repeated 100 times... OP_1
//
bool AreInputsStandard(const CTransaction& tx, const MapPrevTx& mapInputs)
{
    if (tx.IsCoinBase())
        return true; // Coinbases don't use vin normally

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const CTxOut& prev = tx.GetOutputFor(tx.vin[i], mapInputs);

        vector<vector<unsigned char> > vSolutions;
        txnouttype whichType;
        // get the scriptPubKey corresponding to this input:
        const CScript& prevScript = prev.scriptPubKey;
        if (!Solver(prevScript, whichType, vSolutions))
            return false;
        int nArgsExpected = ScriptSigArgsExpected(whichType, vSolutions);
        if (nArgsExpected < 0)
            return false;

        // Transactions with extra stuff in their scriptSigs are
        // non-standard. Note that this EvalScript() call will
        // be quick, because if there are any operations
        // beside "push data" in the scriptSig
        // IsStandard() will have already returned false
        // and this method isn't called.
        vector<vector<unsigned char> > stack;
        if (!EvalScript(stack, tx.vin[i].scriptSig, tx, i, SCRIPT_VERIFY_NONE, 0))
            return false;

        if (whichType == TX_SCRIPTHASH)
        {
            if (stack.empty())
                return false;
            CScript subscript(stack.back().begin(), stack.back().end());
            vector<vector<unsigned char> > vSolutions2;
            txnouttype whichType2;
            if (Solver(subscript, whichType2, vSolutions2))
            {
                int tmpExpected = ScriptSigArgsExpected(whichType2, vSolutions2);
                if (tmpExpected < 0)
                    return false;
                nArgsExpected += tmpExpected;
            }
            else
            {
                // Any other Script with less than 15 sigops OK:
                unsigned int sigops = subscript.GetSigOpCount(true);
                // ... extra data left on the stack after execution is OK, too:
                return (sigops <= MAX_P2SH_SIGOPS);
            }
        }

        if (stack.size() != (unsigned int)nArgsExpected)
            return false;
    }

    return true;
}

bool CTransaction::HasStealthOutput() const
{
    // -- todo: scan without using GetOp

    std::vector<uint8_t> vchEphemPK;
    opcodetype opCode;

    for (vector<CTxOut>::const_iterator it = vout.begin(); it != vout.end(); ++it)
    {
        CScript::const_iterator itScript = it->scriptPubKey.begin();

        if (!it->scriptPubKey.GetOp(itScript, opCode, vchEphemPK)
            || opCode != OP_RETURN
            || !it->scriptPubKey.GetOp(itScript, opCode, vchEphemPK) // rule out np narrations
            || vchEphemPK.size() != ec_compressed_size)
            continue;

        return true;
    };

    return false;
};

unsigned int CTransaction::GetLegacySigOpCount() const
{
    unsigned int nSigOps = 0;
    for (const CTxIn& txin : vin)
    {
        nSigOps += txin.scriptSig.GetSigOpCount(false);
    };
    for (const CTxOut& txout : vout)
    {
        nSigOps += txout.scriptPubKey.GetSigOpCount(false);
    };
    return nSigOps;
}


int CMerkleTx::SetMerkleBranch(const CBlock* pblock)
{
    AssertLockHeld(cs_main);

    CBlock blockTmp;
    if (pblock == NULL)
    {
        // Load the block this tx is in
        CTxIndex txindex;
        if (!s16_V2ReadTxIndex(GetHash(), txindex))
            return 0;
        if (!blockTmp.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos))
            return 0;
        pblock = &blockTmp;
    }

    // Update the tx's hashBlock
    hashBlock = pblock->GetHash();

    // Locate the transaction
    for (nIndex = 0; nIndex < (int)pblock->vtx.size(); nIndex++)
        if (pblock->vtx[nIndex] == *(CTransaction*)this)
            break;
    if (nIndex == (int)pblock->vtx.size())
    {
        vMerkleBranch.clear();
        nIndex = -1;
        printf("ERROR: SetMerkleBranch() : couldn't find tx in block\n");
        return 0;
    }

    // Fill in merkle branch
    vMerkleBranch = pblock->GetMerkleBranch(nIndex);

    // Depth in the main chain.
    //
    // WALLET-RCA-1207: under BY_VALUE_AUTHORITATIVE startup the legacy
    // mapBlockIndex is EMPTY by design (getmemorydiagnostics reports
    // mapBlockIndex_count=0), so the historical lookup below always missed and
    // this function returned a FALSE depth 0 for every transaction that really
    // was in a block. CWalletTx::AddSupportingTransactions() reads a depth
    // below COPY_DEPTH as "walk one more level of ancestors", so one outgoing
    // send with 573 inputs walked the entire ancestry of its inputs (measured:
    // 48 085 CMerkleTx, 14 670 755-byte wallet record) and the wallet could not
    // be deserialized on the next start. In authoritative mode the depth must
    // come from the same seam authority GetDepthInMainChainINTERNAL() uses; the
    // legacy branch is unchanged.
    if (g_fAuthoritativeStartup)
    {
        const ColdHotSeamNavigator* nav = GetBlockIndexStakingNavigator();
        if (!nav)
            return 0; // authority failure: fail closed
        int depth = 0;
        std::string error;
        const ColdHotSeamResult r = nav->GetHybridSvmMaturityAuthorityR(
            BlockIndexLogicalId(hashBlock), GetHash(), vMerkleBranch, nIndex,
            &depth, &error);
        return r == COLD_HOT_SEAM_OK ? depth : 0;
    }

    // Is the tx in a block that's in the main chain
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !pindex->IsInMainChain())
        return 0;

    if (!pindexBest)
        return 0;

    return pindexBest->nHeight - pindex->nHeight + 1;
}










bool CTransaction::CheckTransaction() const
{
    // Basic checks that don't depend on any context
    if (vin.empty())
        return DoS(10, error("CTransaction::CheckTransaction() : vin empty"));
    if (vout.empty())
        return DoS(10, error("CTransaction::CheckTransaction() : vout empty"));
    // Size limits
    if (::GetSerializeSize(*this, SER_NETWORK, PROTOCOL_VERSION) > MAX_BLOCK_SIZE)
        return DoS(100, error("CTransaction::CheckTransaction() : size limits failed"));

    // Check for negative or overflow output values
    int64_t nValueOut = 0;
    for (unsigned int i = 0; i < vout.size(); i++)
    {
        const CTxOut& txout = vout[i];
        if (txout.IsEmpty() && !IsCoinBase() && !IsCoinStake())
            return DoS(100, error("CTransaction::CheckTransaction() : txout empty for user transaction"));
        if (txout.nValue < 0)
            return DoS(100, error("CTransaction::CheckTransaction() : txout.nValue negative"));
        if (txout.nValue > MAX_MONEY)
            return DoS(100, error("CTransaction::CheckTransaction() : txout.nValue too high"));
        nValueOut += txout.nValue;
        if (!MoneyRange(nValueOut))
            return DoS(100, error("CTransaction::CheckTransaction() : txout total out of range"));
    }

    // Check for duplicate inputs
    set<COutPoint> vInOutPoints;
    for (const CTxIn& txin : vin)
    {
        if (vInOutPoints.count(txin.prevout))
            return false;
        vInOutPoints.insert(txin.prevout);
    };

    if (IsCoinBase())
    {
        if (vin[0].scriptSig.size() < 2 || vin[0].scriptSig.size() > 100)
            return DoS(100, error("CTransaction::CheckTransaction() : coinbase script size is invalid"));
    }
    else
    {
        for (const CTxIn& txin : vin)
            if (txin.prevout.IsNull())
                return DoS(10, error("CTransaction::CheckTransaction() : prevout is null"));
    } //New ban code for hybrid collateralnodes and FMPS - Not for prime time yet, may or may not be used
	/*
	else
	{
		BOOST_FOREACH(const CTxIn& txin, vin)
			if (txin.prevout.IsBanned()){ // new function that checks if the txin.prevout matches an address
				txin.prevout.SetNull(); // this should set the UTXO to null
				return DoS(10, error("CheckTransaction(): You have been caught trying to cheat. Kthxbai"));
			}
	}
	*/
    return true;
}

int64_t CTransaction::GetMinFee(unsigned int nBlockSize, enum GetMinFee_mode mode, unsigned int nBytes) const
{
    // Base fee is either MIN_TX_FEE or MIN_RELAY_TX_FEE for standard txns, and MIN_TX_FEE_ANON for anon txns

    int64_t nBaseFee;
    switch (mode)
    {
        case GMF_RELAY: nBaseFee = MIN_RELAY_TX_FEE; break;
        case GMF_ANON:  nBaseFee = MIN_TX_FEE_ANON;  break;
        default:        nBaseFee = MIN_TX_FEE;       break;
    };

    unsigned int nNewBlockSize = nBlockSize + nBytes;
    int64_t nMinFee = (1 + (int64_t)nBytes / 1000) * nBaseFee;

    // To limit dust spam, require MIN_TX_FEE/MIN_RELAY_TX_FEE if any output is less than 0.01
    if (nMinFee < nBaseFee)
    {
        for (const CTxOut& txout : vout)
            if (txout.nValue < CENT)
                nMinFee = nBaseFee;
    };

    // Raise the price as the block approaches full
    if (mode != GMF_ANON && nBlockSize != 1 && nNewBlockSize >= MAX_BLOCK_SIZE_GEN/2)
    {
        if (nNewBlockSize >= MAX_BLOCK_SIZE_GEN)
            return MAX_MONEY;
        nMinFee *= MAX_BLOCK_SIZE_GEN / (MAX_BLOCK_SIZE_GEN - nNewBlockSize);
    };

    if (!MoneyRange(nMinFee))
        nMinFee = MAX_MONEY;
    return nMinFee;
}

// ---------------------------------------------------------------------------
// M4: V2 transaction-presence helper (replaces the legacy txdb.ContainsTx /
// TxnHashInSystem "is this tx known" checks in the armed V2 mempool / inventory
// / wallet paths).  "Known" = already in TX-LOC (seen on-chain, historical
// location) OR holding an unspent output in Store3A.  Presence is a DUPLICATE /
// known-in-system gate ONLY — it is NOT a spend/confirmation/UTXO authority
// (Store3A owns UTXO state, BI-V2 owns the active chain, and spendable-ness is
// decided by ConnectInputs against the coin view).  No legacy txindex access.
// ---------------------------------------------------------------------------
static bool s16_V2TxidKnown(const uint256& hash)
{
    cs::Hash th; memcpy(th.data(), hash.begin(), 32);
    if (txloc::g_txloc.opened())
    {
        txloc::Loc tl; bool found = false; txloc::ChainError te;
        txloc::g_txloc.get(th.data(), &tl, &found, &te);
        if (found) return true;
    }
    if (s16::g_chainObserve.store && s16::g_chainObserve.store->opened())
    {
        bool st = false; cs::ChainError be;
        s16::g_chainObserve.store->existsUnspentTxid(th, &st, &be);
        if (st) return true;
    }
    return false;
}

// M4: "has this txid been seen" for the V2 armed path (TX-LOC/Store3A) else the
// legacy txdb.ContainsTx — so non-V2 is unchanged and no new legacy read is
// introduced in V2.
static bool s16_TxidKnownV2(const uint256& hash)
{
    return s16_V2TxidKnown(hash);
}

// M5 wallet cross-TU bridge: txid known on-chain (TX-LOC location or Store3A
// unspent). Declared in chainstate/observe_hook.h.
bool s16::V2WalletTxidKnown(const uint256& hash)
{
    return s16_V2TxidKnown(hash);
}

// M6 collateral spent-state bridge: Store3A coin presence on the armed-V2 path.
int s16::V2OutpointUnspent(const uint256& txid, uint32_t n, bool* unspent)
{
    if (!(s16::g_chainObserve.enabled && s16::g_chainObserve.hardFail &&
          s16::g_chainObserve.store && s16::g_chainObserve.store->opened()))
        return 0;                                   // V2 not armed -> caller uses legacy
    cs::OutPoint k; memcpy(k.txid.data(), txid.begin(), 32); k.n = n;
    bool found = false; cs::Coin coin; cs::ChainError ce;
    if (!s16::g_chainObserve.store->get(k, &coin, &found, &ce))
        return -1;                                   // authority error -> FAIL CLOSED (reject)
    if (unspent) *unspent = found;                   // present = unspent on the active chain
    return 1;                                        // authoritative
}

// --------------------------------------------------------------------------
// M4: V2 mempool platform — forward declarations (definitions live after
// s16_V2InputView, main.cpp ~5760).  Resolves every transparent input of `tx`
// from the armed Store3A-backed view (plus the mempool's unconfirmed-ancestor
// overlay), and returns:
//   0 = eligible (all inputs resolve; mapInputs holds Store3A/pool-backed prev
//       txs for GetValueIn / P2SH sigops / AreInputsStandard);
//   1 = INVALID (a required prevout was seen on-chain but is spent / malformed);
//   2 = MISSING INPUTS (a required prevout is not yet known to Store3A or TX-LOC;
//       *pfMissingInputs set => orphan candidate, as the legacy FetchInputs did);
//   3 = Store3A authority READ ERROR (fail-closed, never orphan, no legacy).
// --------------------------------------------------------------------------
struct s16_V2InputView;
static int s16_V2MempoolCheckInputs(s16_V2InputView* view, const CTransaction& tx,
                                    MapPrevTx& mapInputs, bool* pfMissingInputs);
static bool s16_V2MempoolAccept(CTransaction& tx, uint256& hash,
                                bool* pfMissingInputs, bool fOnlyCheckWithoutAdding);
static bool s16_V2MempoolAcceptableInputs(CTransaction& tx, bool fLimitFree,
                                          bool* pfMissingInputs);

bool CTxMemPool::accept(CTransaction &tx, bool fCheckInputs,
                        bool* pfMissingInputs, bool fOnlyCheckWithoutAdding)
{
    AssertLockHeld(cs_main);
    printf("CTxMemPool::accept, fCheckInputs = %d, fOnlyCheckWithoutAdding = %d, ver=%d, vin=%u, vout=%u\n",
           fCheckInputs, fOnlyCheckWithoutAdding, tx.nVersion, (unsigned)tx.vin.size(),
           (unsigned)tx.vout.size());
    if (pfMissingInputs)
        *pfMissingInputs = false;

    size_t nMaxMempoolSize = GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000;
    if (GetTotalMemoryUsage() >= nMaxMempoolSize)
        return error("CTxMemPool::accept() : mempool full (%" PRIu64" bytes)", (uint64_t)nMaxMempoolSize);

    if (!tx.CheckTransaction())
        return error("CTxMemPool::accept() : CheckTransaction failed");

    // Coinbase is only valid in a block, not as a loose transaction
    if (tx.IsCoinBase())
        return tx.DoS(100, error("CTxMemPool::accept() : coinbase as individual tx"));

    // ppcoin: coinstake is also only valid in a block, not as a loose transaction
    if (tx.IsCoinStake())
        return tx.DoS(100, error("CTxMemPool::accept() : coinstake as individual tx"));

    // Rather not work on nonstandard transactions (unless -testnet)
    string reason;
    if (!fTestNet && !IsStandardTx(tx, reason))
        return error("CTxMemPool::accept() : nonstandard transaction type");

    // Do we already have it?
    uint256 hash = tx.GetHash();
    {
        LOCK(cs);
        if (mapTx.count(hash))
            return false;
    }

    if (s16::g_chainObserve.enabled && s16::g_chainObserve.hardFail && s16::g_chainObserve.store && s16::g_chainObserve.store->opened())
    {
        // M4: V2 duplicate presence — no legacy txindex. A txid already in the pool
        // (handled above) or seen on-chain (TX-LOC) or holding an unspent output in
        // Store3A is rejected, exactly as legacy txdb.ContainsTx did. Presence in the
        // locator is a DUPLICATE gate, not a spend/confirmation authority (Store3A/
        // BI-V2 own those).
        cs::Hash th; memcpy(th.data(), hash.begin(), 32);
        bool locFound = false;
        if (txloc::g_txloc.opened())
        {
            txloc::Loc tl; txloc::ChainError te;
            txloc::g_txloc.get(th.data(), &tl, &locFound, &te);
        }
        if (locFound) return false;
        bool stFound = false; cs::ChainError be;
        s16::g_chainObserve.store->existsUnspentTxid(th, &stFound, &be);
        if (stFound) return false;
    }
    else if (s16_V2TxidKnown(hash))
        return false;

    // Check for conflicts with in-memory transactions
    CTransaction* ptxOld = NULL;
    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        COutPoint outpoint = tx.vin[i].prevout;
        if (mapNextTx.count(outpoint))
        {
            // Disable replacement feature for now
            return false;

            // Allow replacing with a newer version of the same transaction
            if (i != 0)
                return false;
            ptxOld = mapNextTx[outpoint].ptx;
            if (ptxOld->IsFinal())
                return false;
            if (!tx.IsNewerThan(*ptxOld))
                return false;
            for (unsigned int i = 0; i < tx.vin.size(); i++)
            {
                COutPoint outpoint = tx.vin[i].prevout;
                if (!mapNextTx.count(outpoint) || mapNextTx[outpoint].ptx != ptxOld)
                    return false;
            }
            break;
        }
    }

    {
        // V2 authoritative: the whole accept runs against Store3A / TX-LOC /
        // the pool overlay. There is no legacy txindex path.
        return s16_V2MempoolAccept(tx, hash, pfMissingInputs, fOnlyCheckWithoutAdding);
    }

    // Do not write to memory if read only mode.
    if(!fOnlyCheckWithoutAdding)
    {
        // Store transaction in memory
        {
            LOCK(cs);
            if (ptxOld) {
                printf("CTxMemPool::accept() : replacing tx %s with new version\n", ptxOld->GetHash().ToString().c_str());
                remove(*ptxOld);
            }
            addUnchecked(hash, tx);


        }

        ///// are we sure this is ok when loading transactions or restoring block txes
        // If updated, erase old tx from wallet
        if (ptxOld)
            EraseFromWallets(ptxOld->GetHash());

        printf("CTxMemPool::accept() : accepted %s (poolsz %" PRIszu")\n", hash.ToString().substr(0,10).c_str(), mapTx.size());
    }
    return true;
}

bool CTransaction::AcceptToMemoryPool(bool fCheckInputs, bool* pfMissingInputs, bool fOnlyCheckWithoutAdding)
{
    return mempool.accept(*this, fCheckInputs, pfMissingInputs, fOnlyCheckWithoutAdding);
}

bool AcceptableInputs(CTxMemPool& pool, const CTransaction &txo, bool fLimitFree,
                        bool* pfMissingInputs)
{
    AssertLockHeld(cs_main);
    if (pfMissingInputs)
        *pfMissingInputs = false;
    CTransaction tx(txo);
    return s16_V2MempoolAcceptableInputs(tx, fLimitFree, pfMissingInputs);
}

int GetInputAge(CTxIn& vin, CBlockIndex* pindex)
{
    const uint256& prevHash = vin.prevout.hash;
    CTransaction tx;
    uint256 hashBlock;
    bool fFound = GetTransaction(prevHash, tx, hashBlock);
    if(fFound)
    {
    if(mapBlockIndex.find(hashBlock) != mapBlockIndex.end())
    {
        return pindex->nHeight - mapBlockIndex[hashBlock]->nHeight;
    }
    else
        return 0;
    }
    else
        return 0;
}

unsigned int CTxMemPool::GetTransactionsUpdated() const
{
    LOCK(cs);
    return nTransactionsUpdated;
}

void CTxMemPool::AddTransactionsUpdated(unsigned int n)
{
    LOCK(cs);
    nTransactionsUpdated += n;
}

bool CTxMemPool::addUnchecked(const uint256& hash, CTransaction &tx)
{
    // Add to memory pool without checking anything.  Don't call this directly,
    // call CTxMemPool::accept to properly check the transaction first.
    {
        mapTx[hash] = tx;
        for (unsigned int i = 0; i < tx.vin.size(); i++)
            mapNextTx[tx.vin[i].prevout] = CInPoint(&mapTx[hash], i);
        nTransactionsUpdated++;
    }
    return true;
}


bool CTxMemPool::remove(const CTransaction &tx, bool fRecursive)
{
    // Remove transaction from memory pool
    {
        LOCK(cs);
        uint256 hash = tx.GetHash();
        if (mapTx.count(hash))
        {
            if (fRecursive)
            {
                for (unsigned int i = 0; i < tx.vout.size(); i++)
                {
                    std::map<COutPoint, CInPoint>::iterator it = mapNextTx.find(COutPoint(hash, i));
                    if (it != mapNextTx.end())
                        remove(*it->second.ptx, true);
                };
            };
            for (const CTxIn& txin : tx.vin)
                mapNextTx.erase(txin.prevout);
            mapTx.erase(hash);

            nTransactionsUpdated++;
        };
    }
    return true;
}

bool CTxMemPool::removeConflicts(const CTransaction &tx)
{
    // Remove transactions which depend on inputs of tx, recursively
    LOCK(cs);
    for (const CTxIn &txin : tx.vin) {
        std::map<COutPoint, CInPoint>::iterator it = mapNextTx.find(txin.prevout);
        if (it != mapNextTx.end()) {
            const CTransaction &txConflict = *it->second.ptx;
            if (txConflict != tx)
                remove(txConflict, true);
        }
    }


    return true;
}

void CTxMemPool::clear()
{
    LOCK(cs);
    mapTx.clear();
    mapNextTx.clear();
    ++nTransactionsUpdated;
}

void CTxMemPool::queryHashes(std::vector<uint256>& vtxid)
{
    vtxid.clear();

    LOCK(cs);
    vtxid.reserve(mapTx.size());
    for (map<uint256, CTransaction>::iterator mi = mapTx.begin(); mi != mapTx.end(); ++mi)
        vtxid.push_back((*mi).first);
}

int CMerkleTx::GetDepthInMainChainINTERNAL(CBlockIndex* &pindexRet) const
{
    if (hashBlock == 0 || nIndex == -1)
        return 0;
    AssertLockHeld(cs_main);

    if (g_fAuthoritativeStartup)
    {
        const ColdHotSeamNavigator* nav = GetBlockIndexStakingNavigator();
        if (!nav)
            return 0; // authority failure: fail closed
        int depth = 0;
        std::string error;
        const ColdHotSeamResult r = nav->GetHybridSvmMaturityAuthorityR(
            BlockIndexLogicalId(hashBlock), GetHash(), vMerkleBranch, nIndex,
            &depth, &error);
        pindexRet = NULL; // no historical CBlockIndex materialization
        return r == COLD_HOT_SEAM_OK ? depth : 0;
    }

    // Find the block it claims to be in
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !pindex->IsInMainChain())
        return 0;

    // Make sure the merkle branch connects to this block
    if (!fMerkleVerified)
    {
        if (CBlock::CheckMerkleBranch(GetHash(), vMerkleBranch, nIndex) != pindex->hashMerkleRoot)
            return 0;
        fMerkleVerified = true;
    }

    pindexRet = pindex;
    if (!pindexBest)
        return 0;
    return pindexBest->nHeight - pindex->nHeight + 1;
}

int CMerkleTx::GetDepthInMainChain(CBlockIndex* &pindexRet) const
{
    AssertLockHeld(cs_main);
    int nResult = GetDepthInMainChainINTERNAL(pindexRet);
    if (nResult == 0 && !mempool.exists(GetHash()))
        return -1; // Not in chain, not in mempool

    return nResult;
}

int CMerkleTx::GetBlocksToMaturity() const
{
    if (!(IsCoinBase() || IsCoinStake()))
        return 0;
    int nWalletMaturity = fRegTest ? nCoinbaseMaturity : nCoinbaseMaturity + 10;
    return max(0, nWalletMaturity - GetDepthInMainChain());
}

// Memoised variant: caller passes the depth it already resolved for this tx in
// the current wallet pass. Avoids a second by-value block-index resolution of
// the same hash. Only the depth source differs; arithmetic is identical.
int CMerkleTx::GetBlocksToMaturity(int nDepthHint) const
{
    if (!(IsCoinBase() || IsCoinStake()))
        return 0;
    int nWalletMaturity = fRegTest ? nCoinbaseMaturity : nCoinbaseMaturity + 10;
    return max(0, nWalletMaturity - nDepthHint);
}



bool CMerkleTx::AcceptToMemoryPool()
{
    return CTransaction::AcceptToMemoryPool();
}

bool CWalletTx::AcceptWalletTransaction()
{

    {
        // Add previous supporting transactions first
        for (CMerkleTx& tx : vtxPrev)
        {
            if (!(tx.IsCoinBase() || tx.IsCoinStake()))
            {
                uint256 hash = tx.GetHash();
                if (!mempool.exists(hash) && !s16_TxidKnownV2(hash))
                    tx.AcceptToMemoryPool();
            }
        }

        // supporting-tx policy (A): supporting transactions are no longer persisted, so the
        // list above is empty after a restart. Re-accept the unconfirmed
        // ancestors the wallet still holds, otherwise a dependent transaction
        // could be announced to the mempool without them. Nothing is invented:
        // a parent that is absent from both the wallet and the chain is simply
        // not re-accepted (fail-closed, same as before).
        if (pwallet && vtxPrev.empty())
        {
            std::vector<uint256> vAncestors;
            {
                LOCK(pwallet->cs_wallet);
                for (const CTxIn& txin : vin)
                {
                    std::map<uint256, CWalletTx>::const_iterator mi =
                        pwallet->mapWallet.find(txin.prevout.hash);
                    if (mi == pwallet->mapWallet.end())
                        continue;
                    if (mi->second.IsCoinBase() || mi->second.IsCoinStake())
                        continue;
                    vAncestors.push_back(mi->first);
                }
            }
            for (size_t i = 0; i < vAncestors.size(); ++i)
            {
                const uint256& hashParent = vAncestors[i];
                CWalletTx parent;
                {
                    LOCK(pwallet->cs_wallet);
                    std::map<uint256, CWalletTx>::const_iterator mi =
                        pwallet->mapWallet.find(hashParent);
                    if (mi == pwallet->mapWallet.end())
                        continue;
                    parent = mi->second; // copy: no pointer outlives the lock
                }
                if (parent.GetDepthInMainChain() >= 1)
                    continue; // confirmed ancestors are already authoritative
                if (!mempool.exists(hashParent) && !s16_TxidKnownV2(hashParent))
                    parent.AcceptToMemoryPool();
            }
        }
        return AcceptToMemoryPool();
    }
    return false;
}

int CTxIndex::GetDepthInMainChain() const
{
    // Read block header
    CBlock block;
    if (!block.ReadFromDisk(pos.nFile, pos.nBlockPos, false))
        return 0;
    if (g_fAuthoritativeStartup)
    {
        BlockIndexSnapshot snapshot;
        std::string error;
        if (!ResolveAuthoritativeActiveBlock(block.GetHash(), &snapshot, &error))
            return 0;
        return 1 + nBestHeight - snapshot.height;
    }
    // Find the block in the index
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(block.GetHash());
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !pindex->IsInMainChain())
        return 0;
    return 1 + nBestHeight - pindex->nHeight;
}

// Return transaction in tx, and if it was found inside a block, its hash is placed in hashBlock
bool GetTransaction(const uint256 &hash, CTransaction &tx, uint256 &hashBlock, bool s)
{
    {
        if(s)
        {
          LOCK(cs_main);
          {
            if (mempool.lookup(hash, tx))
            {
                return true;
            }
          }
        }
        // V2 (Item 1): historical lookup via the TX-LOC location index — no legacy
        // txindex. The locator yields the blk*.dat position (nFile/nBlockPos/nTxPos)
        // of the FIRST on-chain occurrence of this txid; the tx bytes are read from
        // the authoritative archive. Not a UTXO/active-chain authority (Store3A/BI-V2
        // own those); confirmation status is derived by callers from the block.
        if (txloc::g_txloc.opened())
        {
            cs::Hash th; memcpy(th.data(), hash.begin(), 32);
            txloc::Loc tl; bool found = false; txloc::ChainError txe;
            if (!txloc::g_txloc.get(th.data(), &tl, &found, &txe))
                return error("GetTransaction() : TX-LOC lookup failed (%s)", txe.str().c_str());
            if (!found)
                return false;
            if (!tx.ReadFromDisk(CDiskTxPos(tl.nFile, tl.nBlockPos, tl.nTxPos)))
                return false;
            CBlock block;
            if (block.ReadFromDisk(tl.nFile, tl.nBlockPos, false))
                hashBlock = block.GetHash();
            return true;
        }
    }
    return false;
}

bool TxnHashInSystem(uint256& txnHash)
{
    AssertLockHeld(cs_main);

    if (mempool.exists(txnHash))
        return true;

    // V2 presence: TX-LOC historical location or an unspent Store3A output.
    return s16_V2TxidKnown(txnHash);
};

//////////////////////////////////////////////////////////////////////////////
//
// CBlock and CBlockIndex
//

// bool ReadBlockFromDisk(CBlock& block, const CDiskBlockPos& pos)
// {
//     block.SetNull();

//     // Open history file to read
//     CAutoFile filein(OpenBlockFile(pos, true), SER_DISK, CLIENT_VERSION);
//     if (filein.IsNull())
//         return error("ReadBlockFromDisk : OpenBlockFile failed");

//     // Read block
//     try {
//         filein >> block;
//     }
//     catch (std::exception &e) {
//         return error("%s : Deserialize or I/O error - %s", __func__, e.what());
//     }

//     // Check the header
//     if (block.IsProofOfWork() && !CheckProofOfWork(block.GetHash(), block.nBits))
//         return error("ReadBlockFromDisk : Errors in block header");

//     return true;
// }

// bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* pindex)
// {
//     if (!ReadBlockFromDisk(block, pindex->nBlockPos))
//         return false;
//     if (block.GetHash() != pindex->GetBlockHash())
//         return error("ReadBlockFromDisk(CBlock&, CBlockIndex*) : GetHash() doesn't match index");
//     return true;
// }

static CBlockIndex* pblockindexFBBHLast;

void ClearFindBlockByHeightCache()
{
    pblockindexFBBHLast = NULL;
}

namespace {

uint64_t gBlockIndexSkipStatCalls = 0;
uint64_t gBlockIndexSkipStatEdges = 0;

static int InvertLowestOne(int n)
{
    return n & (n - 1);
}

static int GetSkipHeight(int height)
{
    if (height < 2)
        return 0;
    return (height & 1)
        ? InvertLowestOne(InvertLowestOne(height - 1)) + 1
        : InvertLowestOne(height);
}

} // namespace

void ResetBlockIndexSkipStats()
{
    gBlockIndexSkipStatCalls = 0;
    gBlockIndexSkipStatEdges = 0;
}

uint64_t GetBlockIndexSkipStatsCalls()
{
    return gBlockIndexSkipStatCalls;
}

uint64_t GetBlockIndexSkipStatsEdges()
{
    return gBlockIndexSkipStatEdges;
}

void CBlockIndex::BuildSkip()
{
    if (pprev)
        pskip = pprev->GetAncestor(GetSkipHeight(nHeight));
    else
        pskip = NULL;
    g_res_pskip_links++;
}

const CBlockIndex* CBlockIndex::GetAncestor(int nHeightTarget) const
{
    ++gBlockIndexSkipStatCalls;
    if (nHeightTarget > nHeight || nHeightTarget < 0)
        return NULL;

    const CBlockIndex* pindexWalk = this;
    int nHeightWalk = nHeight;
    while (nHeightWalk > nHeightTarget)
    {
        // Retained-ancestry floor: an authoritative (partial) chain is only
        // materialized down to a bounded window (WALK = nMedianTimeSpan + 2), so
        // the pprev/pskip walk can be exhausted before nHeightTarget is reached.
        // The walk must never dereference a NULL walker: an ancestor below the
        // materialized floor is by-value-only, so report it as unavailable
        // (NULL) instead of stepping through NULL. Fully resident (legacy)
        // chains are unaffected: the walker reaches every target before this.
        if (!pindexWalk)
            return NULL;
        const int nHeightSkip = GetSkipHeight(nHeightWalk);
        const int nHeightSkipPrev = GetSkipHeight(nHeightWalk - 1);
        if (pindexWalk->pskip &&
            (nHeightSkip == nHeightTarget ||
             (nHeightSkip > nHeightTarget &&
              !(nHeightSkipPrev < nHeightSkip - 2 &&
                nHeightSkipPrev >= nHeightTarget))))
        {
            pindexWalk = pindexWalk->pskip;
            nHeightWalk = nHeightSkip;
        }
        else
        {
            pindexWalk = pindexWalk->pprev;
            --nHeightWalk;
        }
        ++gBlockIndexSkipStatEdges;
    }
    return pindexWalk;
}

CBlockIndex* CBlockIndex::GetAncestor(int nHeightTarget)
{
    return const_cast<CBlockIndex*>(static_cast<const CBlockIndex*>(this)->GetAncestor(nHeightTarget));
}

CBlockIndex* FindBlockByHeight(int nHeight)
{
    CBlockIndex *pblockindex;
    if (nHeight < nBestHeight / 2)
        pblockindex = pindexGenesisBlock;
    else
        pblockindex = pindexBest;
    if (pblockindexFBBHLast && abs(nHeight - pblockindex->nHeight) > abs(nHeight - pblockindexFBBHLast->nHeight))
        pblockindex = pblockindexFBBHLast;
    while (pblockindex->nHeight > nHeight)
        pblockindex = pblockindex->pprev;
    while (pblockindex->nHeight < nHeight)
        pblockindex = pblockindex->pnext;
    pblockindexFBBHLast = pblockindex;
    return pblockindex;
}

bool CBlock::ReadFromDisk(const CBlockIndex* pindex, bool fReadTransactions)
{
    if (!fReadTransactions)
    {
        *this = pindex->GetBlockHeader();
        return true;
    }
    if (!ReadFromDisk(pindex->nFile, pindex->nBlockPos, fReadTransactions))
        return false;
    if (GetHash() != pindex->GetBlockHash())
        return error("CBlock::ReadFromDisk() : GetHash() doesn't match index");
    return true;
}

uint256 static GetOrphanRoot(const CBlock* pblock)
{
    // Work back to the first block in the orphan chain
    while (mapOrphanBlocks.count(pblock->hashPrevBlock))
        pblock = mapOrphanBlocks[pblock->hashPrevBlock];
    return pblock->GetHash();
}

// ppcoin: find block wanted by given orphan block
uint256 WantedByOrphan(const CBlock* pblockOrphan)
{
    // Work back to the first block in the orphan chain
    while (mapOrphanBlocks.count(pblockOrphan->hashPrevBlock))
        pblockOrphan = mapOrphanBlocks[pblockOrphan->hashPrevBlock];
    return pblockOrphan->hashPrevBlock;
}

// Diagnostic-only: decode the serialized block height from the coinbase
// scriptSig (CScript() << nHeight == push_int64).  Returns -1 when it cannot
// be decoded.  Used only by opt-in orphan tracing (fDebug); never affects
// validation, admission, or any return condition.
static int DecodeCoinbaseHeightForTrace(const CBlock& block)
{
    if (block.vtx.empty() || block.vtx[0].vin.empty())
        return -1;
    const std::vector<unsigned char>& scriptSig = block.vtx[0].vin[0].scriptSig;
    if (scriptSig.empty())
        return -1;

    const unsigned int nOp = scriptSig[0];
    unsigned int nSize = 0;
    unsigned int nOffset = 1;
    if (nOp <= OP_PUSHDATA4)
    {
        if (nOp < OP_PUSHDATA1)
        {
            nSize = nOp;
        }
        else if (nOp == OP_PUSHDATA1)
        {
            if (scriptSig.size() < 2) return -1;
            nSize = scriptSig[1];
            nOffset = 2;
        }
        else if (nOp == OP_PUSHDATA2)
        {
            if (scriptSig.size() < 3) return -1;
            nSize = scriptSig[1] | (scriptSig[2] << 8);
            nOffset = 3;
        }
        else
        {
            if (scriptSig.size() < 5) return -1;
            nSize = scriptSig[1] | (scriptSig[2] << 8) |
                    (scriptSig[3] << 16) | (scriptSig[4] << 24);
            nOffset = 5;
        }
    }
    else if (nOp >= OP_1 && nOp <= OP_16)
    {
        return (int)(nOp - OP_1 + 1);
    }
    else
    {
        return -1;
    }

    if (nOffset + nSize > scriptSig.size())
        return -1;
    std::vector<unsigned char> vch(scriptSig.begin() + nOffset,
                                   scriptSig.begin() + nOffset + nSize);
    CScriptNum sn(vch, false);
    return sn.getint();
}

static const char* BlockRequestTraceParentStatusLocked(const uint256& hash)
{
    if (hash == uint256(0))
        return "none";
    std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hash);
    if (mi != mapBlockIndex.end())
        return mi->second->IsInMainChain() ? "active" : "indexed";
    if (mapOrphanBlocks.count(hash) != 0)
        return "orphan";
    return "missing";
}

static void BlockRequestTraceUpdateBlockContextLocked(
    const uint256& hash,
    const uint256& parentHash,
    const uint256& orphanChildHash)
{
    if (!BlockRequestTraceEnabled())
        return;
    int nBlockIndexHeight = -1;
    bool fBodyKnown = false;
    std::map<uint256, CBlockIndex*>::const_iterator mi = mapBlockIndex.find(hash);
    if (mi != mapBlockIndex.end())
    {
        nBlockIndexHeight = mi->second->nHeight;
        fBodyKnown = true;
    }
    else if (mapOrphanBlocks.count(hash) != 0)
    {
        fBodyKnown = true;
    }
    BlockRequestTraceSetBlockContext(
        hash, parentHash, BlockRequestTraceParentStatusLocked(parentHash),
        nBestHeight, nBlockIndexHeight, fBodyKnown, orphanChildHash);
}

// Remove a random orphan block (which does not have any dependent orphans).
void PruneOrphanBlocks()
{
    if (mapOrphanBlocksByPrev.size() <= (size_t)std::max((int64_t)0, GetArg("-maxorphanblocks", DEFAULT_MAX_ORPHAN_BLOCKS)))
        return;

    unsigned char randBytes[4];
    unsigned int randVal;
    if (RAND_bytes(randBytes, sizeof(randBytes)) != 1) {
        randVal = GetTime() ^ (unsigned int)mapOrphanBlocksByPrev.size();
    } else {
        randVal = (randBytes[0] << 24) | (randBytes[1] << 16) |
                  (randBytes[2] << 8) | randBytes[3];
    }
    int pos = randVal % mapOrphanBlocksByPrev.size();
    std::multimap<uint256, CBlock*>::iterator it = mapOrphanBlocksByPrev.begin();
    while (pos--) it++;

    // As long as this block has other orphans depending on it, move to one of those successors.
    do {
        std::multimap<uint256, CBlock*>::iterator it2 = mapOrphanBlocksByPrev.find(it->second->GetHash());
        if (it2 == mapOrphanBlocksByPrev.end())
            break;
        it = it2;
    } while(1);

    uint256 hash = it->second->GetHash();
    const bool fIsProofOfStake = it->second->IsProofOfStake();
    const std::pair<COutPoint, unsigned int> stake = it->second->GetProofOfStake();
    delete it->second;
    mapOrphanBlocksByPrev.erase(it);
    mapOrphanBlocks.erase(hash);

    map<uint256, NodeId>::iterator nodeIt = mapOrphanBlocksByNode.find(hash);
    if (nodeIt != mapOrphanBlocksByNode.end()) {
        mapOrphanCountByNode[nodeIt->second]--;
        mapOrphanBlocksByNode.erase(nodeIt);
    }

    // A pruned orphan must release its stake marker, otherwise later
    // re-deliveries of the same block are terminally rejected as duplicate
    // proof-of-stake (PBREJECT_DUPLICATE_STAKE_ORPHAN) and the request budget
    // keeps churning on a block the peer can never re-store.  Only release the
    // kernel when no other stored orphan still references it.
    if (fIsProofOfStake)
        EraseStakeSeenOrphanIfUnreferenced(stake);
}


static bool ShouldLogGetBlocksAbuse(uint64_t nCount)
{
    return nCount <= 4 ||
        (nCount != 0 && (nCount & (nCount - 1)) == 0) ||
        nCount % 128 == 0;
}

static void LogGetBlocksServerEvent(
    const char* pszEvent, const CNode* pfrom,
    const CGetBlocksRequestInfo& request,
    const CGetBlocksResponseInfo* response,
    const CGetBlocksServerDecision& decision)
{
    const CGetBlocksServerState& state = pfrom->getBlocksServer;
    const uint256& hashResponseFirst = response
        ? response->hashFirst
        : state.hashLastResponseFirst;
    const uint256& hashResponseLast = response
        ? response->hashLast
        : state.hashLastResponseLast;
    const unsigned int nResponseCount = response
        ? response->nItemCount
        : state.nLastResponseCount;
    const uint64_t nResponseBytes = response
        ? CGetBlocksServerState::EstimateInvPayloadBytes(response->nItemCount)
        : state.nLastResponseBytes;
    const int64_t nCooldownRemaining = std::max<int64_t>(
        0, state.nRepeatAllowedAfterMillis - request.nRequestTimeMillis);

    printf("%s: request_time_ms=%lld previous_request_time_ms=%lld "
           "peer_id=%d peer=%s subver=%s version=%d inbound=%d "
           "locator_tip=%s resolved_height=%d stop_hash=%s stop_height=%d "
           "predicted_first=%s predicted_last=%s predicted_count=%u "
           "response_first=%s response_last=%s response_count=%u "
           "response_bytes=%llu repeat_count=%u same_locator_count=%llu "
           "identical_requests=%llu same_response_count=%llu "
           "nonprogressing_count=%u nonprogressing_requests=%llu "
           "progress_delta=%d useful_getdata=%llu cooldown_ms=%lld "
           "cooldown_remaining_ms=%lld action=%s requests_received=%llu "
           "responses_allowed=%llu response_bytes_allowed=%llu "
           "responses_suppressed=%llu "
           "rate_limited=%llu estimated_suppressed_bytes=%llu\n",
           pszEvent,
           (long long)request.nRequestTimeMillis,
           (long long)state.nPreviousRequestTimeMillis,
           pfrom->GetId(),
           pfrom->addrName.c_str(),
           pfrom->strSubVer.empty() ? "-" : pfrom->strSubVer.c_str(),
           pfrom->nVersion,
           pfrom->fInbound ? 1 : 0,
           request.hashLocatorTip.ToString().c_str(),
           request.nResolvedHeight,
           request.hashStop.ToString().c_str(),
           request.nStopHeight,
           request.hashPredictedFirst.ToString().c_str(),
           request.hashPredictedLast.ToString().c_str(),
           request.nPredictedResponseCount,
           hashResponseFirst.ToString().c_str(),
           hashResponseLast.ToString().c_str(),
           nResponseCount,
           (unsigned long long)nResponseBytes,
           state.nConsecutiveIdenticalRequests,
           (unsigned long long)state.nSameLocatorRequests,
           (unsigned long long)state.nIdenticalRequests,
           (unsigned long long)state.nSameResponseRequests,
           state.nConsecutiveNonProgressingRequests,
           (unsigned long long)state.nNonProgressingRequests,
           state.nLastProgressDelta,
           (unsigned long long)state.nUsefulGetData,
           (long long)decision.nCooldownMillis,
           (long long)nCooldownRemaining,
           GetBlocksServerActionName(decision.action),
           (unsigned long long)state.nRequestsReceived,
           (unsigned long long)state.nResponsesAllowed,
           (unsigned long long)state.nResponseBytesAllowed,
           (unsigned long long)state.nResponsesSuppressed,
           (unsigned long long)state.nRequestsRateLimited,
           (unsigned long long)state.nEstimatedSuppressedBytes);
}





// Proof of Work miner's coin base reward
int64_t GetProofOfWorkReward(int nHeight, int64_t nFees)
{
  int64_t nSubsidy = 1 * COIN;

  // use nHeight parameter instead of pindexBest->nHeight
  // to correctly compute reward during validation of non-tip blocks
  if (fRegTest) {
       // Regtest: simple flat reward for easy testing (similar to Bitcoin regtest)
       if (nHeight == 0)
           nSubsidy = 0;  // Genesis block has no spendable reward
       else
           nSubsidy = 50 * COIN;  // 50 INN per block

       if (fDebug && GetBoolArg("-printcreation"))
           printf("GetProofOfWorkReward() : create=%s nSubsidy=%" PRId64"\n", FormatMoney(nSubsidy).c_str(), nSubsidy);

       return nSubsidy + nFees;
  } else if (fTestNet) {
       if (nHeight == 1)
           nSubsidy = 1000000 * COIN;  // 10m INN Premine for Testnet for testing
       else if (nHeight <= FAIR_LAUNCH_BLOCK) // Block 490, Instamine prevention
           nSubsidy = 1 * COIN/2;
       else if (nHeight <= 5000)
           nSubsidy = 10 * COIN;
       else if (nHeight > 5000) // Block 5000
           nSubsidy = 0;
     else if (nHeight > 10000)
          nSubsidy = 10000; // PoW Reward 0.0001

       if (fDebug && GetBoolArg("-printcreation"))
           printf("GetProofOfWorkReward() : create=%s nSubsidy=%" PRId64"\n", FormatMoney(nSubsidy).c_str(), nSubsidy);

       return nSubsidy + nFees;
   } else {
  // use nHeight parameter throughout (was pindexBest->nHeight)
  if (nHeight == 1)
  		nSubsidy = 10350000 * COIN;  //Swap amount for Innova Chain v0.12 + Founders Fund 2.25 million
  	else if (nHeight <= FAIR_LAUNCH_BLOCK) // Block 490, Instamine prevention
      nSubsidy = 0.165 * COIN/2;
  	else if (nHeight <= 5000)
  		nSubsidy = 0.33 * COIN;
    else if (nHeight <= 10000)
    	nSubsidy = 0.66 * COIN;
    else if (nHeight <= 15000)
      nSubsidy = 0.99 * COIN;
    else if (nHeight <= 20000)
    	nSubsidy = 1.32 * COIN;
    else if (nHeight <= 25000)
      nSubsidy = 1.65 * COIN;
  	else if (nHeight <= 27500)
  		nSubsidy = 1.485 * COIN;
    else if (nHeight <= 30000)
    	nSubsidy = 1.32 * COIN;
    else if (nHeight <= 32500)
      nSubsidy = 1.155 * COIN;
    else if (nHeight <= 35000)
      nSubsidy = 0.99 * COIN;
    else if (nHeight <= 37500)
      nSubsidy = 0.825 * COIN;
  	else if (nHeight <= 40000)
  		nSubsidy = 0.66 * COIN;
    else if (nHeight <= 42500)
    	nSubsidy = 0.495 * COIN;
    else if (nHeight <= 45000)
    	nSubsidy = 0.33 * COIN;
    else if (nHeight <= 47500)
    	nSubsidy = 0.165 * COIN;
    else if (nHeight <= 50000)
      nSubsidy = 0.0825 * COIN;
    else if (nHeight > ZERO_POW_BLOCK && nHeight < 2000000)
      nSubsidy = 0 * COIN;
    else if (nHeight > 2000000 && nHeight <= 2080000) // Hard Fork roll back - Innova Foundation Fund hack
      nSubsidy = 1 * COIN;
    else if (nHeight <= 2150000)
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 2400000)
      nSubsidy = 0.1 * COIN;
    else if (nHeight <= 2700000) // New PoW Structure restarts here
      nSubsidy = 0.0001 * COIN;
    else if (nHeight <= 2750000) // 0.15 Coin PoW Reward to release 7,500 INN in 50,000 blocks
      nSubsidy = 0.15 * COIN;
    else if (nHeight <= 3000000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight <= 3250000) // 0.25 Coin PoW Reward to release 62,500 INN in 250,000 blocks
      nSubsidy = 0.25 * COIN;
    else if (nHeight <= 3500000) // 0.5 Coin PoW Reward to release 125,000 INN in 250,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 3750000) // 0.75 Coin PoW Reward to release 187,500 INN in 250,000 blocks
      nSubsidy = 0.75 * COIN;
    else if (nHeight <= 4000000) // 0.5 Coin PoW Reward to release 125,000 INN in 250,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 4025000) // 1 Coin PoW Reward for peak payout in new cycle to release 1 CollateralNode in 25,000 blocks!!
      nSubsidy = 1 * COIN;
    else if (nHeight <= 4250000) // 0.5 Coin PoW Reward to release 112,500 INN in 225,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 4500000) // 0.25 Coin PoW Reward to release 62,500 INN in 250,000 blocks
      nSubsidy = 0.25 * COIN;
    else if (nHeight <= 4750000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight <= 5000000) // 0.15 Coin PoW Reward to release 37,500 INN in 250,000 blocks
      nSubsidy = 0.15 * COIN;
    else if (nHeight <= 5250000) // 0.1 Coin PoW Reward to release 1 CollateralNode in 250,000 blocks
      nSubsidy = 0.1 * COIN;
    else if (nHeight <= 5500000) // 0.05 Coin PoW Reward to release 12,500 INN in 250,000 blocks
      nSubsidy = 0.05 * COIN;
    else if (nHeight <= 5750000) // 0.01 Coin PoW Reward to release 2,500 INN in 250,000 blocks
      nSubsidy = 0.01 * COIN;
    else if (nHeight <= 6000000) // 0.1 Coin PoW Reward for peak payout in new cycle to release 1 Collateral Node in 250,000 blocks
      nSubsidy = 0.1 * COIN;
    else if (nHeight <= 6250000) // 0.15 Coin PoW Reward to release 37,500 INN in 250,000 blocks
      nSubsidy = 0.15 * COIN;
    else if (nHeight <= 6500000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight <= 6750000) // 0.25 Coin PoW Reward to release 62,500 INN in 250,000 blocks
      nSubsidy = 0.25 * COIN;
    else if (nHeight <= 7000000) // 0.5 Coin PoW Reward to release 125,000 INN in 250,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 7250000) // 0.75 Coin PoW Reward to release 187,500 INN in 250,000 blocks
      nSubsidy = 0.75 * COIN;
    else if (nHeight <= 7500000) // 0.5 Coin PoW Reward to release 125,000 INN in 250,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 7525000) // 1 Coin PoW Reward for peak payout in new cycle to release 1 CollateralNode in 25,000 blocks!!
      nSubsidy = 1 * COIN;
    else if (nHeight <= 7750000) // 0.5 Coin PoW Reward to release 112,500 INN in 225,000 blocks
      nSubsidy = 0.5 * COIN;
    else if (nHeight <= 8000000) // 0.25 Coin PoW Reward to release 62,500 INN in 250,000 blocks
      nSubsidy = 0.25 * COIN;
    else if (nHeight <= 8250000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight <= 8500000) // 0.15 Coin PoW Reward to release 37,500 INN in 250,000 blocks
      nSubsidy = 0.15 * COIN;
    else if (nHeight <= 8750000) // 0.1 Coin PoW Reward to release 1 CollateralNode in 250,000 blocks
      nSubsidy = 0.1 * COIN;
    else if (nHeight <= 9000000) // 0.05 Coin PoW Reward to release 12,500 INN in 250,000 blocks
      nSubsidy = 0.05 * COIN;
    else if (nHeight <= 9250000) // 0.01 Coin PoW Reward to release 2,500 INN in 250,000 blocks
      nSubsidy = 0.01 * COIN;
    else if (nHeight <= 9500000) // 0.05 Coin PoW Reward to release 12,500 INN in 250,000 blocks
      nSubsidy = 0.05 * COIN;
    else if (nHeight <= 9750000) // 0.1 Coin PoW Reward to release 1 CollateralNode in 250,000 blocks
      nSubsidy = 0.1 * COIN;
    else if (nHeight <= 10000000) // 0.2 Coin PoW Reward to release 50,000 INN in 250,000 blocks
      nSubsidy = 0.2 * COIN;
    else if (nHeight >= 10000000) // 0.0001 Coin PoW Reward to release ~200 INN per year
      nSubsidy = 0.0001 * COIN; // Final PoW Reward 0.0001 INN @ block 10 mln

    if (fDebug && GetBoolArg("-printcreation"))
      printf("GetProofOfWorkReward() : create=%s nSubsidy=%" PRId64"\n", FormatMoney(nSubsidy).c_str(), nSubsidy);

      return nSubsidy + nFees;
    }
}

const int YEARLY_BLOCKCOUNT = 2103792; // Amount of Blocks per year

// Proof of Stake miner's coin stake reward based on coin age spent (coin-days)
int64_t GetProofOfStakeReward(int64_t nCoinAge, int64_t nFees)
{
    // CON-AUDIT-2: Guard pindexBest NULL, use nBestHeight for reward calculation
    int nHeight = 0;
    {
        LOCK(cs_main);
        if (pindexBest)
            nHeight = pindexBest->nHeight;
    }
    if (nHeight > (YEARLY_BLOCKCOUNT*9000)) // It's Over 9000!! [years] - Vegeta
        return nFees;

    int64_t nRewardCoinYear;
    nRewardCoinYear = COIN_YEAR_REWARD; // 0.06 6%

    int64_t nSubsidy;
    nSubsidy = nCoinAge / 365 * nRewardCoinYear + nCoinAge % 365 * nRewardCoinYear / 365;

    if (fDebug && GetBoolArg("-printcreation"))
        printf("GetProofOfStakeReward(): create=%s nCoinAge=%" PRId64"\n", FormatMoney(nSubsidy).c_str(), nCoinAge);

    return nSubsidy + nFees;
}

static const int64_t nTargetTimespan = 30;

//
// maximum nBits value could possible be required nTime after
//
unsigned int ComputeMaxBits(CBigNum bnTargetLimit, unsigned int nBase, int64_t nTime)
{
    CBigNum bnResult;
    bnResult.SetCompact(nBase);
    bnResult *= 2;
    while (nTime > 0 && bnResult < bnTargetLimit)
    {
        // Maximum 200% adjustment per day...
        bnResult *= 2;
        nTime -= 24 * 60 * 60;
    }
    if (bnResult > bnTargetLimit)
        bnResult = bnTargetLimit;
    return bnResult.GetCompact();
}

//
// minimum amount of work that could possibly be required nTime after
// minimum proof-of-work required was nBase
//
unsigned int ComputeMinWork(unsigned int nBase, int64_t nTime)
{
    return ComputeMaxBits(bnProofOfWorkLimit, nBase, nTime);
}

//
// minimum amount of stake that could possibly be required nTime after
// minimum proof-of-stake required was nBase
//
unsigned int ComputeMinStake(unsigned int nBase, int64_t nTime, unsigned int nBlockTime)
{
    return ComputeMaxBits(bnProofOfStakeLimit, nBase, nTime);
}


// ppcoin: find last block index up to pindex
const CBlockIndex* GetLastBlockIndex(const CBlockIndex* pindex, bool fProofOfStake)
{
    while (pindex && pindex->pprev && (pindex->IsProofOfStake() != fProofOfStake))
        pindex = pindex->pprev;
    return pindex;
}

unsigned int GetNextTargetRequired(const CBlockIndex* pindexLast, bool fProofOfStake)
{
    CBigNum bnTargetLimit = fProofOfStake ? bnProofOfStakeLimit : bnProofOfWorkLimit;

    if (pindexLast == NULL)
        return bnTargetLimit.GetCompact(); // genesis block

    const CBlockIndex* pindexPrev = GetLastBlockIndex(pindexLast, fProofOfStake);
    if (pindexPrev->pprev == NULL)
        return bnTargetLimit.GetCompact(); // first block
    const CBlockIndex* pindexPrevPrev = GetLastBlockIndex(pindexPrev->pprev, fProofOfStake);
    if (pindexPrevPrev->pprev == NULL)
        return bnTargetLimit.GetCompact(); // second block

    int64_t nActualSpacing = pindexPrev->GetBlockTime() - pindexPrevPrev->GetBlockTime();

    // Clamp nActualSpacing (tighter bounds post-fork, negative-only pre-fork)
    int nNextHeight = pindexLast->nHeight + 1;
    unsigned int nEffectiveSpacing = GetTargetSpacingForHeight(nNextHeight);

    if (nNextHeight < FORK_HEIGHT_TIGHTER_DRIFT)
    {
        if (nActualSpacing < 0)
            nActualSpacing = nEffectiveSpacing;
    }
    else
    {
        int nClampFactor = (nNextHeight >= FORK_HEIGHT_TIGHTER_DRIFT) ? 4 : 10;
        int64_t nMinSpacing = (int64_t)nEffectiveSpacing / nClampFactor;
        if (nMinSpacing < 1) nMinSpacing = 1;
        int64_t nMaxSpacing = (int64_t)nEffectiveSpacing * nClampFactor;

        if (nActualSpacing < nMinSpacing)
        {
            if (nActualSpacing < 0)
                printf("WARNING: GetNextTargetRequired() : negative actual spacing %" PRId64 " (clamping to %" PRId64 ")\n",
                       nActualSpacing, nMinSpacing);
            nActualSpacing = nMinSpacing;
        }
        if (nActualSpacing > nMaxSpacing)
            nActualSpacing = nMaxSpacing;
    }

    CBigNum bnNew;
    bnNew.SetCompact(pindexPrev->nBits);
    int64_t nSmoothTimespan = (nNextHeight >= FORK_HEIGHT_TIGHTER_DRIFT) ? 180 : nTargetTimespan;
    int64_t nInterval = nSmoothTimespan / nEffectiveSpacing;
    bnNew *= ((nInterval - 1) * nEffectiveSpacing + nActualSpacing + nActualSpacing);
    bnNew /= ((nInterval + 1) * nEffectiveSpacing);

    if (bnNew <= 0 || bnNew > bnTargetLimit)
        bnNew = bnTargetLimit;

    return bnNew.GetCompact();
}

// Stage G (S1): by-value difficulty read path (see main.h). Resolves the
// proof-type ancestor(s) through the Block Index Manager, disk-backed and by
// value; the arithmetic is byte-identical to GetNextTargetRequired().
bool ResolveNextTargetRequiredByValue(const uint256& hashLast, bool fProofOfStake,
                                      unsigned int* pBitsOut, std::string* error)
{
    if (pBitsOut == NULL)
        return false;
    CBigNum bnTargetLimit = fProofOfStake ? bnProofOfStakeLimit : bnProofOfWorkLimit;

    BlockIndexManager& mgr = GetBlockIndexManager();
    BlockIndexSnapshot last;
    // Difficulty-path reads are side-branch safe: the parent of a competing
    // block must resolve even when it is NOT on the active chain. The active-only
    // readers keep their semantics for chain selection and every other consumer.
    if (mgr.LookupByHashForDifficulty(hashLast, &last, error) != BLOCK_INDEX_MANAGER_OK)
        return false; // authority failure -> fail closed

    BlockIndexSnapshot prev;
    if (mgr.GetLastBlockIndexByProofTypeForDifficulty(hashLast, fProofOfStake, &prev, error) != BLOCK_INDEX_MANAGER_OK)
        return false;
    if (!prev.hasParent)
    {
        *pBitsOut = bnTargetLimit.GetCompact(); // first block (legacy: pprev == NULL)
        return true;
    }
    BlockIndexSnapshot prevPrev;
    if (mgr.GetLastBlockIndexByProofTypeForDifficulty(prev.hashPrev, fProofOfStake, &prevPrev, error) != BLOCK_INDEX_MANAGER_OK)
        return false;
    if (!prevPrev.hasParent)
    {
        *pBitsOut = bnTargetLimit.GetCompact(); // second block
        return true;
    }

    int64_t nActualSpacing = (int64_t)prev.nTime - (int64_t)prevPrev.nTime;
    int nNextHeight = last.height + 1;
    unsigned int nEffectiveSpacing = GetTargetSpacingForHeight(nNextHeight);

    if (nNextHeight < FORK_HEIGHT_TIGHTER_DRIFT)
    {
        if (nActualSpacing < 0)
            nActualSpacing = nEffectiveSpacing;
    }
    else
    {
        int nClampFactor = (nNextHeight >= FORK_HEIGHT_TIGHTER_DRIFT) ? 4 : 10;
        int64_t nMinSpacing = (int64_t)nEffectiveSpacing / nClampFactor;
        if (nMinSpacing < 1) nMinSpacing = 1;
        int64_t nMaxSpacing = (int64_t)nEffectiveSpacing * nClampFactor;
        if (nActualSpacing < nMinSpacing)
        {
            if (nActualSpacing < 0)
                printf("WARNING: GetNextTargetRequired() : negative actual spacing %" PRId64 " (clamping to %" PRId64 ")\n",
                       nActualSpacing, nMinSpacing);
            nActualSpacing = nMinSpacing;
        }
        if (nActualSpacing > nMaxSpacing)
            nActualSpacing = nMaxSpacing;
    }

    CBigNum bnNew;
    bnNew.SetCompact(prev.nBits);
    int64_t nSmoothTimespan = (nNextHeight >= FORK_HEIGHT_TIGHTER_DRIFT) ? 180 : nTargetTimespan;
    int64_t nInterval = nSmoothTimespan / nEffectiveSpacing;
    bnNew *= ((nInterval - 1) * nEffectiveSpacing + nActualSpacing + nActualSpacing);
    bnNew /= ((nInterval + 1) * nEffectiveSpacing);

    if (bnNew <= 0 || bnNew > bnTargetLimit)
        bnNew = bnTargetLimit;

    *pBitsOut = bnNew.GetCompact();
    // TEMPORARY DIAGNOSTIC (operator-requested, -dgwtrace): log the exact
    // by-value parent chain the difficulty requirement was computed from, so a
    // side-branch rejection can be attributed to concrete (hash,nTime,bits)
    // inputs rather than inferred. No effect unless the flag is set.
    if (GetBoolArg("-dgwtrace", false))
        LogPrintf("DGW_TRACE last=%s h=%d prev=%s t=%u bits=%08x prevprev=%s t=%u spacing=%" PRId64 " nextH=%d effSpacing=%u nInterval=%" PRId64 " computed=%08x\n",
                  hashLast.ToString().c_str(), last.height,
                  prev.hash.ToString().c_str(), prev.nTime, prev.nBits,
                  prevPrev.hash.ToString().c_str(), prevPrev.nTime,
                  nActualSpacing, nNextHeight, nEffectiveSpacing, nInterval, *pBitsOut);
    return true;
}

bool CheckProofOfWork(uint256 hash, unsigned int nBits)
{
    CBigNum bnTarget;
    bnTarget.SetCompact(nBits);

    // Check range
    if (bnTarget <= 0 || bnTarget > bnProofOfWorkLimit)
        return error("CheckProofOfWork() : nBits below minimum work");

    // Check proof of work matches claimed amount
    if (hash > bnTarget.getuint256())
        return error("CheckProofOfWork() : hash doesn't match nBits");

    return true;
}

// Return maximum amount of blocks that other nodes claim to have
int GetNumBlocksOfPeers()
{
    int nPeerHeight = -1;
    int64_t nNow = GetTime();
    TRY_LOCK(cs_vNodes, lockNodes);
    if (lockNodes)
    {
        for (CNode* pnode : vNodes)
        {
            if (!pnode || pnode->fClient)
                continue;
            if (pnode->nBestKnownHeight > 0 && pnode->nLastHeightUpdate > 0 && nNow - pnode->nLastHeightUpdate <= 120)
                nPeerHeight = std::max(nPeerHeight, pnode->nBestKnownHeight);
        }
    }
    if (nPeerHeight >= 0)
        return std::max(nPeerHeight, Checkpoints::GetTotalBlocksEstimate());
    return std::max(cPeerBlockCounts.median(), Checkpoints::GetTotalBlocksEstimate());
}

bool IsSynchronized() {
  static bool rc = false;
  if(rc == false) rc = !IsInitialBlockDownload();
  return rc;
}

bool g_forceIbdPeerSnapshotUnavailableForTesting = false;

// ---------------------------------------------------------------------------
// Stage 2: bounded grace window for FRESH-ONLY peer-ahead claims.
//
// Stage 1 let any peer with a fresh height announcement (nLastHeightUpdate
// within 120s) hold initialblockdownload=true via the PEER_AHEAD_LAG rule. A
// peer that simply keeps repeating a fresh (but false) height claim -- never
// delivering blocks and never having work requested from it -- would then
// suppress mining indefinitely while the node makes no useful progress.
//
// Refinement: a claim that is corroborated by ENGAGED activity (a block was
// actually received from the peer within 120s, or the node has outstanding
// block requests / in-flight blocks toward that peer) is genuine catch-up
// evidence and remains UNBOUNDED. A fresh-ONLY claim (no engaged activity) may
// hold IBD only while a continuous uncorroborated-ahead burst has persisted for
// at most the grace window; once the window is exceeded it stops holding IBD
// and a distinct reason (IBD_REASON_PEER_AHEAD_LAG_UNCORROBORATED) is recorded
// for observability while the usual rules are re-evaluated (fall-through).
//
// The grace clock is idle whenever no peer claims to be ahead without engaged
// activity (so it restarts only after a real gap), and the window reuses the
// existing stale-chain tolerance (-ibdstaleseconds, 30s for fast-spacing nets
// and 300s otherwise) so no new operator knob is introduced.
// ---------------------------------------------------------------------------
CCriticalSection cs_ibdFreshPeerGrace;
int64_t nIbdFreshPeerGraceFirstSeen = 0;
// Stage 3: last time an uncorroborated ahead claim existed at all. The clock
// fully resets only once no uncorroborated ahead claim has existed for a full
// grace window, so a peer cannot restart the window by dropping its inflated
// height claim for a single evaluation.
int64_t nIbdFreshPeerGraceLastSeen = 0;

void ResetIbdFreshPeerGraceForTesting()
{
    LOCK(cs_ibdFreshPeerGrace);
    nIbdFreshPeerGraceFirstSeen = 0;
    nIbdFreshPeerGraceLastSeen = 0;
}

int64_t IbdFreshPeerGraceFirstSeenForTesting()
{
    LOCK(cs_ibdFreshPeerGrace);
    return nIbdFreshPeerGraceFirstSeen;
}

// Stage 3 test hook: exposes the idle/reset companion clock.
int64_t IbdFreshPeerGraceLastSeenForTesting()
{
    LOCK(cs_ibdFreshPeerGrace);
    return nIbdFreshPeerGraceLastSeen;
}

// Backdates ("primes") the grace clock start so tests can exercise the expiry
// transition without sleeping for the whole window.
void PrimeIbdFreshPeerGraceFirstSeenForTesting(int64_t nFirstSeen)
{
    LOCK(cs_ibdFreshPeerGrace);
    nIbdFreshPeerGraceFirstSeen = nFirstSeen;
}

// Stage 3: backdates the idle companion clock so tests can exercise the full
// idle+reset transition without sleeping for the whole window.
void PrimeIbdFreshPeerGraceLastSeenForTestingForTesting(int64_t nLastSeen)
{
    LOCK(cs_ibdFreshPeerGrace);
    nIbdFreshPeerGraceLastSeen = nLastSeen;
}

// The grace window is the same value the predicate already uses as its
// stale-chain tolerance: -ibdstaleseconds (default 30) for fast-spacing nets,
// 300 otherwise. Exposed so tests can drive the transition deterministically.
int64_t IbdStaleSecondsForTesting()
{
    unsigned int nTargetSpacing = GetTargetSpacingForHeight(nBestHeight + 1);
    return (nTargetSpacing <= 1) ? GetArg("-ibdstaleseconds", 30) : 300;
}

// Resolves the effective "ahead peer height" that may hold IBD. Engaged
// corroboration is returned unbounded; a fresh-only claim is returned only
// while the continuous uncorroborated-ahead burst is within the grace window.
// When a fresh-only claim exists but its grace window has expired, the claim is
// dropped and *pfFreshOnlyGraceExpired is set so the caller can record the
// distinct uncorroborated reason while falling through to the other rules.
static int ResolveCorroboratedAheadPeerHeight(int nEngagedAheadHeight,
                                              int nFreshOnlyAheadHeight,
                                              int nUncorroboratedAheadHeight,
                                              int nLocalHeight,
                                              int nLagTolerance,
                                              int64_t nNow,
                                              bool* pfFreshOnlyGraceExpired)
{
    *pfFreshOnlyGraceExpired = false;
    const bool fEngagedAhead = nEngagedAheadHeight > nLocalHeight + nLagTolerance;
    const bool fUncorroboratedAhead = nUncorroboratedAheadHeight > nLocalHeight + nLagTolerance;
    const bool fFreshOnlyAhead = nFreshOnlyAheadHeight > nLocalHeight + nLagTolerance;

    bool fGraceExpired = false;
    {
        LOCK(cs_ibdFreshPeerGrace);
        if (fUncorroboratedAhead)
        {
            // Some peer (fresh or stale) claims to be ahead without engaged
            // activity. Keep the burst clock running.
            nIbdFreshPeerGraceLastSeen = nNow;
            if (nIbdFreshPeerGraceFirstSeen == 0)
            {
                // Start of an uncorroborated-ahead burst. The clock restarts
                // only after a full window WITHOUT any uncorroborated ahead
                // claim (below), so a hostile peer cannot repeatedly re-arm it.
                nIbdFreshPeerGraceFirstSeen = nNow;
            }
            fGraceExpired = (nNow - nIbdFreshPeerGraceFirstSeen) >
                            IbdStaleSecondsForTesting();
        }
        else if (nIbdFreshPeerGraceLastSeen == 0 ||
                 nNow - nIbdFreshPeerGraceLastSeen > IbdStaleSecondsForTesting())
        {
            // No uncorroborated ahead claim for a full window: idle/reset the
            // clock so a much later (possibly different) claim starts full.
            nIbdFreshPeerGraceFirstSeen = 0;
            nIbdFreshPeerGraceLastSeen = 0;
        }
        // Otherwise a claim just disappeared: hold the clock so a peer cannot
        // restart it by dropping the claim for a single evaluation tick.
    }

    if (fEngagedAhead)
        return nEngagedAheadHeight; // ENGAGED corroboration: unbounded
    if (fFreshOnlyAhead && !fGraceExpired)
        return nFreshOnlyAheadHeight; // fresh-only claim still within grace
    if (fFreshOnlyAhead && fGraceExpired)
        *pfFreshOnlyGraceExpired = true; // distinct reason; fall through
    return -1;
}

bool IsInitialBlockDownload()
{
    int nFreshPeerHeight = -1;
    // Stage 2 corroboration split:
    //  - nEngagedAheadPeerHeight: ahead claims corroborated by engaged activity
    //    (recent block delivery OR outstanding/in-flight work) => UNBOUNDED.
    //  - nFreshOnlyAheadPeerHeight: ahead claims backed only by a fresh height
    //    announcement => HOLDS IBD ONLY WITHIN THE GRACE WINDOW.
    //  - nUncorroboratedAheadPeerHeight: any non-client peer claiming to be
    //    ahead without engaged activity (fresh or stale) => keeps the grace
    //    clock running across a stale/fresh flap so the window cannot be
    //    restarted indefinitely by alternating stale and fresh announcements.
    int nEngagedAheadPeerHeight = -1;
    int nFreshOnlyAheadPeerHeight = -1;
    int nUncorroboratedAheadPeerHeight = -1;
    int64_t nFreshPeerLastBlockRecv = 0;
    int64_t nLocalLastBlockRecv = 0;
    const auto RecordAndReturn = [&](bool fInitialBlockDownload,
                                     int nIBDReason) -> bool {
        ibdmetrics::RecordIBDState(fInitialBlockDownload);
        ibdactivepath::RecordIBDStateTrace(
            fInitialBlockDownload, nIBDReason, nBestHeight,
            nFreshPeerHeight, GetTime(),
            nFreshPeerLastBlockRecv, nLocalLastBlockRecv);
        return fInitialBlockDownload;
    };
    if (fRegTest && !fRegTestIbd && pindexBest != NULL)
        return RecordAndReturn(false, ibdactivepath::IBD_REASON_REGTEST);
    if (fImporting || fReindex || pindexBest == NULL)
        return RecordAndReturn(true,
                                ibdactivepath::IBD_REASON_IMPORT_REINDEX_NULL);

    if (nBestHeight < Checkpoints::GetTotalBlocksEstimate())
        return RecordAndReturn(true,
                                ibdactivepath::IBD_REASON_BELOW_ESTIMATE);

    int64_t nNow = GetTime();
    bool fActiveCatchup = false;
    bool fPeerSnapshotAvailable = false;
    {
        TRY_LOCK(cs_vNodes, lockNodes);
        fPeerSnapshotAvailable = lockNodes && !g_forceIbdPeerSnapshotUnavailableForTesting;
        if (fPeerSnapshotAvailable)
        {
            for (CNode* pnode : vNodes)
            {
                if (!pnode || pnode->fClient)
                    continue;

                int nPeerAdvertisedHeight = std::max(pnode->nBestKnownHeight,
                                                     pnode->nChainHeight);
                bool fFreshHeight = pnode->nBestKnownHeight > 0 &&
                                    pnode->nLastHeightUpdate > 0 &&
                                    nNow - pnode->nLastHeightUpdate <= 120;
                if (fFreshHeight)
                    nFreshPeerHeight = std::max(nFreshPeerHeight, pnode->nBestKnownHeight);

                bool fRecentBlockRecv = pnode->nLastBlockRecv > 0 &&
                                        nNow - pnode->nLastBlockRecv <= 120;
                bool fHasOutstandingWork =
                    !pnode->setBlocksInFlight.empty() || !pnode->mapAskFor.empty();
                // ENGAGED corroboration = the node is actually exchanging blocks
                // (or has requested work) toward this peer. It counts unboundedly.
                bool fEngagedCorroboration = fRecentBlockRecv || fHasOutstandingWork;
                if (fEngagedCorroboration)
                    nEngagedAheadPeerHeight = std::max(
                        nEngagedAheadPeerHeight, nPeerAdvertisedHeight);
                else
                    nUncorroboratedAheadPeerHeight = std::max(
                        nUncorroboratedAheadPeerHeight, nPeerAdvertisedHeight);
                if (fFreshHeight && !fEngagedCorroboration)
                    nFreshOnlyAheadPeerHeight = std::max(
                        nFreshOnlyAheadPeerHeight, nPeerAdvertisedHeight);

                if (pnode->nLastBlockRecv > nFreshPeerLastBlockRecv)
                    nFreshPeerLastBlockRecv = pnode->nLastBlockRecv;

                bool fPeerHasWork = fFreshHeight && pnode->nBestKnownHeight > nBestHeight + 2;
                if (fPeerHasWork && (!pnode->setBlocksInFlight.empty() || !pnode->mapAskFor.empty()))
                    fActiveCatchup = true;
            }
        }
    }
    if (!fPeerSnapshotAvailable)
        return RecordAndReturn(true,
            ibdactivepath::IBD_REASON_PEER_SNAPSHOT_UNAVAILABLE);


    unsigned int nTargetSpacing = GetTargetSpacingForHeight(nBestHeight + 1);
    int nLagTolerance = (nTargetSpacing <= 1) ? (int)GetArg("-ibdheightlag", 8) : nCoinbaseMaturity * 2;
    bool fFreshOnlyAheadGraceExpired = false;
    int nCorroboratedAheadPeerHeight = ResolveCorroboratedAheadPeerHeight(
        nEngagedAheadPeerHeight, nFreshOnlyAheadPeerHeight,
        nUncorroboratedAheadPeerHeight, nBestHeight, nLagTolerance, nNow,
        &fFreshOnlyAheadGraceExpired);
    if (nCorroboratedAheadPeerHeight > nBestHeight + nLagTolerance)
        return RecordAndReturn(true, ibdactivepath::IBD_REASON_PEER_AHEAD_LAG);

    if (fActiveCatchup)
        return RecordAndReturn(true, ibdactivepath::IBD_REASON_ACTIVE_CATCHUP);

    nLocalLastBlockRecv = nTimeBestReceived > 0 ? nTimeBestReceived : pindexBest->GetBlockTime();
    int64_t nStaleSeconds = (nTargetSpacing <= 1) ? GetArg("-ibdstaleseconds", 30) : 300;
    if (nFreshPeerHeight > nBestHeight &&
        nFreshPeerLastBlockRecv > nLocalLastBlockRecv + 2 &&
        nNow - nLocalLastBlockRecv > nStaleSeconds)
        return RecordAndReturn(true, ibdactivepath::IBD_REASON_STALE_RECV);

    if (fFreshOnlyAheadGraceExpired)
        return RecordAndReturn(false,
                              ibdactivepath::IBD_REASON_PEER_AHEAD_LAG_UNCORROBORATED);
    return RecordAndReturn(false, ibdactivepath::IBD_REASON_NOT_IBD);

}

void static InvalidChainFound(CBlockIndex* pindexNew)
{
    if (pindexNew->nChainTrust > nBestInvalidTrust)
    {
        nBestInvalidTrust = pindexNew->nChainTrust;
        if (pindexBest)
        {
            static int64_t nLastInvalidChainNotify = 0;
            int64_t nNow = GetTime();
            if (nNow - nLastInvalidChainNotify >= 5)
            {
                nLastInvalidChainNotify = nNow;
                uiInterface.NotifyBlocksChanged(pindexBest->nHeight, GetNumBlocksOfPeers());
            }
        }
    }

    uint256 nBestInvalidBlockTrust = (pindexNew->nHeight != 0 && pindexNew->pprev != NULL) ? (pindexNew->nChainTrust - pindexNew->pprev->nChainTrust) : pindexNew->nChainTrust;

    printf("InvalidChainFound: invalid block=%s  height=%d  trust=%s  blocktrust=%" PRId64"  date=%s\n",
      pindexNew->GetBlockHash().ToString().substr(0,20).c_str(), pindexNew->nHeight,
      CBigNum(pindexNew->nChainTrust).ToString().c_str(), nBestInvalidBlockTrust.Get64(),
      DateTimeStrFormat("%x %H:%M:%S", pindexNew->GetBlockTime()).c_str());
    if (pindexBest)
    {
        uint256 nBestBlockTrust = (pindexBest->nHeight != 0 && pindexBest->pprev != NULL) ? (pindexBest->nChainTrust - pindexBest->pprev->nChainTrust) : pindexBest->nChainTrust;
        printf("InvalidChainFound:  current best=%s  height=%d  trust=%s  blocktrust=%" PRId64"  date=%s\n",
          hashBestChain.ToString().substr(0,20).c_str(), nBestHeight,
          CBigNum(pindexBest->nChainTrust).ToString().c_str(),
          nBestBlockTrust.Get64(),
          DateTimeStrFormat("%x %H:%M:%S", pindexBest->GetBlockTime()).c_str());
    }
}


void CBlock::UpdateTime(const CBlockIndex* pindexPrev)
{
    nTime = max(GetBlockTime(), GetAdjustedTime());
}





// Requires cs_main.
void Misbehaving(NodeId pnode, int howmuch)
{
    if (howmuch == 0)
        return;

    LOCK(cs_vNodes);
    for (CNode* pn : vNodes)
    {
        if(pn->GetId() == pnode)
        {
            LOCK(pn->cs_nMisbehavior);
            pn->nMisbehavior += howmuch;
            int banscore = GetArg("-banscore", 100);
            if (pn->nMisbehavior >= banscore)
            {
                printf("Misbehaving: %s (%d -> %d) BAN THRESHOLD EXCEEDED\n", pn->addrName.c_str(), pn->nMisbehavior-howmuch, pn->nMisbehavior);
                pn->fDisconnect = true;
            }
            else
                printf("Misbehaving: %s (%d -> %d)\n", pn->addrName.c_str(), pn->nMisbehavior-howmuch, pn->nMisbehavior);

            break;
        }
    }
}


bool CTransaction::FetchInputs(const map<uint256, CTxIndex>& mapTestPool,
                               bool fBlock, bool fMiner, MapPrevTx& inputsRet, bool& fInvalid)
{
    // FetchInputs can return false either because we just haven't seen some inputs
    // (in which case the transaction should be stored as an orphan)
    // or because the transaction is malformed (in which case the transaction should
    // be dropped).  If tx is definitely invalid, fInvalid will be set to true.
    fInvalid = false;

    if (IsCoinBase())
        return true; // Coinbase transactions have no inputs to fetch.

    for (unsigned int i = 0; i < vin.size(); i++)
    {
        COutPoint prevout = vin[i].prevout;
        if (inputsRet.count(prevout.hash))
            continue; // Got it already

        // Read txindex
        CTxIndex& txindex = inputsRet[prevout.hash].first;
        bool fFound = true;
        if ((fBlock || fMiner) && mapTestPool.count(prevout.hash))
        {
            // Get txindex from current proposed changes
            txindex = mapTestPool.find(prevout.hash)->second;
        }
        else
        {
            // Read txindex from txdb
            fFound = s16_V2ReadTxIndex(prevout.hash, txindex);
        }
        if (!fFound && (fBlock || fMiner))
            return fMiner ? false : error("FetchInputs() : %s prev tx %s index entry not found", GetHash().ToString().substr(0,10).c_str(),  prevout.hash.ToString().substr(0,10).c_str());

        // Read txPrev
        CTransaction& txPrev = inputsRet[prevout.hash].second;
        if (!fFound || txindex.pos == CDiskTxPos(1,1,1))
        {
            // Get prev tx from single transactions in memory
            if (!mempool.lookup(prevout.hash, txPrev))
                return error("FetchInputs() : %s mempool Tx prev not found %s", GetHash().ToString().substr(0,10).c_str(),  prevout.hash.ToString().substr(0,10).c_str());
            if (!fFound)
                txindex.vSpent.resize(txPrev.vout.size());
        }
        else
        {
            // Get prev tx from disk
            if (!txPrev.ReadFromDisk(txindex.pos))
                return error("FetchInputs() : %s ReadFromDisk prev tx %s failed", GetHash().ToString().substr(0,10).c_str(),  prevout.hash.ToString().substr(0,10).c_str());
            // vSpent is a legacy txdb field: s16_V2ReadTxIndex() supplies only the
            // on-disk location, so a TX-LOC-derived index arrives with an empty
            // vSpent.  The prevout.n range check below compares against
            // txindex.vSpent.size(), which made every spending input look out of
            // range and returned DoS(100, false) silently (the message is only
            // printed when fDebugNet).  Size the marker array from the
            // transaction we just read so the check keeps its real meaning.
            if (txindex.vSpent.size() < txPrev.vout.size())
                txindex.vSpent.resize(txPrev.vout.size());
        }
    }

    // Make sure all prevout.n indexes are valid:
    for (unsigned int i = 0; i < vin.size(); i++)
    {
        const COutPoint prevout = vin[i].prevout;
        if (inputsRet.count(prevout.hash) == 0)
            return DoS(100, error("ConnectInputs() : missing input %s", prevout.hash.ToString().substr(0,10).c_str()));
        const CTxIndex& txindex = inputsRet[prevout.hash].first;
        const CTransaction& txPrev = inputsRet[prevout.hash].second;
        if (prevout.n >= txPrev.vout.size() || prevout.n >= txindex.vSpent.size())
        {
            // Revisit this if/when transaction replacement is implemented and allows
            // adding inputs:
            fInvalid = true;
            if (fDebugNet)
                return DoS(100, error("FetchInputs() : %s prevout.n out of range %d %" PRIszu" %" PRIszu" prev tx %s\n%s", GetHash().ToString().substr(0,10).c_str(), prevout.n, txPrev.vout.size(), txindex.vSpent.size(), prevout.hash.ToString().substr(0,10).c_str(), txPrev.ToString().c_str()));
            return DoS(100, error("FetchInputs() : %s prevout.n out of range %d (prev tx %s outputs=%u vspent=%u)",
                                  GetHash().ToString().substr(0,10).c_str(), prevout.n,
                                  prevout.hash.ToString().substr(0,10).c_str(),
                                  (unsigned)txPrev.vout.size(), (unsigned)txindex.vSpent.size()));

        }
    }

    return true;
}

const CTxOut& CTransaction::GetOutputFor(const CTxIn& input, const MapPrevTx& inputs) const
{
    MapPrevTx::const_iterator mi = inputs.find(input.prevout.hash);
    if (mi == inputs.end())
        throw std::runtime_error("CTransaction::GetOutputFor() : prevout.hash not found");

    const CTransaction& txPrev = (mi->second).second;
    if (input.prevout.n >= txPrev.vout.size())
        throw std::runtime_error("CTransaction::GetOutputFor() : prevout.n out of range");

    return txPrev.vout[input.prevout.n];
}

int64_t CTransaction::GetValueIn(const MapPrevTx& inputs) const
{
    if (IsCoinBase())
        return 0;

    int64_t nResult = 0;
    for (unsigned int i = 0; i < vin.size(); i++)
    {
        nResult += GetOutputFor(vin[i], inputs).nValue;
    };

    return nResult;
}

unsigned int CTransaction::GetP2SHSigOpCount(const MapPrevTx& inputs) const
{
    if (IsCoinBase())
        return 0;

    unsigned int nSigOps = 0;
    for (unsigned int i = 0; i < vin.size(); i++)
    {
        const CTxOut& prevout = GetOutputFor(vin[i], inputs);
        if (prevout.scriptPubKey.IsPayToScriptHash())
            nSigOps += prevout.scriptPubKey.GetSigOpCount(vin[i].scriptSig);
    };

    return nSigOps;
}

// ---------------------------------------------------------------------------
// S2.0-M2b: STORE3A-BACKED V2 TRANSPARENT-INPUT VIEW (one per block connect).
//
// In the armed authoritative V2 instance ConnectInputs must source EVERY transparent input's
// coin from this view -- never from the legacy txindex. `created` holds the outputs of the txs
// EARLIER in this same block (a tx may spend only an output of a prior in-block tx; ordering is
// enforced because addTxOutputs is called only after a tx's own validation finishes). Every other
// coin resolves on demand from the authoritative CommitStore3A via store->get(). A coin found in
// NEITHER `created` nor the store is a MISSING input and is REFUSED (fail-closed; no legacy
// fallback), exactly as the M1 existence gate demands.
//
// `consumed` records outpoints already spent by earlier txs of THIS block so two in-block txs
// cannot both spend the same coin: Store3A's tip does not advance until this block's Delta is
// published by the observe hook, so on its own the store would return the unspent coin for a
// second, in-block spend. The legacy path catches this through CTxIndex::vSpent inside
// mapQueuedChanges; here the view's `consumed` set is the equivalent.
// S2.0-M2-c helper: resolve the header time of the block that CREATED a spent
// coin (its Store3A creation height) BY VALUE -- Block-Index-V2 GetActiveByHeight
// when the authoritative by-value reader is open, else a resident pprev walk from
// pindexBest. NEVER the legacy txindex, and NEVER a block-time proxy. Fail-closed:
// an unresolvable authority returns false (the caller must reject, never substitute
// zero or the spending block's own time -- that would change coin-age semantics).
// ---------------------------------------------------------------------------
// ATOMIC-REORG (S1-d): READ-ONLY FORK-STATE BRANCH OVERLAY (the V-phase view).
// The fork-state overlay class lives in chainstate/reorg_overlay.h (pure cs::
// layer, unit-testable without main.cpp statics). main.cpp owns the single
// V-phase instance below and delegates from the existing coin sources: the
// s16_V2InputView adapter, the M1 existence gate prev-coin provider, the BIP30
// duplicate-txid gate and s16_V2PrevBlockTime (see the adapter call sites).
// ---------------------------------------------------------------------------
#include "chainstate/reorg_overlay.h"
typedef cs::ReorgBranchView CReorgBranchView;

// Armed ONLY between the V-phase entry and exit of one atomic reorg (cs_main
// serialises the whole operation; no other reader runs concurrently). NULL
// everywhere else — every consumer's behaviour is byte-identical to the
// pre-change code path when this is NULL (adapter contract, C2).
static CReorgBranchView* g_reorgBranchOverlay = NULL;

static bool s16_V2PrevBlockTime(int32_t coinHeight, int64_t* outTime)
{
    // S2.0-S5-2640: resolve the coin's creation-block time against the FULL
    // authoritative domain (immutable base generation FIRST, then the retained
    // authoritative live tail) -- the same composite by-height resolver the
    // kernel coinstake path already uses (kernel.cpp AuthoritativeGetActiveSnapshotByHeightR).
    // The base-generation-ONLY cold reader cannot see any height above its
    // committedTipHeight (on a fresh P2 store that is genesis, h=0), so it
    // returns NOT_FOUND for every coin created in the live chain. The resident
    // pprev walk is NOT a sufficient fallback: RetireBlockIndexBelowFloor
    // detaches pprev below floor = tip - horizon + 1 (-blockindexlivetail,
    // default 2048), so a coin created below that floor (e.g. h=522 at tip
    // 2639 => floor 592) is unreachable and the whole block is wrongly
    // rejected with "unable to get coin age for coinstake". This is a
    // READ-PATH defect only: no consensus rule, no PoS check and no legacy
    // txindex is involved. Fail-closed is preserved -- a genuine miss across
    // BOTH authoritative sources still returns false.
    {
        // ATOMIC-REORG (S1-d) ADAPTER: a coin created by an already-validated
        // BRANCH block carries a height above the fork that the committed
        // active chain does not contain yet. The V-phase overlay records the
        // Connect-branch heights' header times and answers for exactly those
        // heights; everything else falls through to the committed authorities.
        if (g_reorgBranchOverlay != NULL)
        {
            int64_t tBranch = 0;
            if (g_reorgBranchOverlay->prevBlockTimeFor(coinHeight, &tBranch))
            {
                *outTime = tBranch;
                return true;
            }
        }
        BlockIndexSnapshot snap;
        std::string err;
        const AuthoritativeBlockResolutionResult res =
            AuthoritativeGetActiveSnapshotByHeightR((int)coinHeight, &snap, &err);
        if (res == AUTHORITATIVE_BLOCK_FOUND && snap.found && snap.height == (int)coinHeight)
        {
            *outTime = (int64_t)snap.nTime;
            return true;
        }
    }
    for (const CBlockIndex* p = pindexBest; p; p = p->pprev)
    {
        if (p->nHeight == (int)coinHeight)
        {
            *outTime = (int64_t)p->nTime;
            return true;
        }
        if (p->nHeight < (int)coinHeight)
            break;   // walked past the target: not on the active chain -> fail closed
    }
    return false;
}

struct s16_V2InputView
{
    const cs::store3a::CommitStore3A* store;
    int32_t blockHeight;
    std::map<cs::OutPoint, cs::Coin> created;    // outputs of EARLIER in-block txs (spendable)
    std::map<cs::OutPoint, cs::Coin> consumed;   // outpoints already spent by earlier in-block txs
    // Bounded per-operation prefetch cache for the mempool path.
    // Only populated by the INNOVA_PF>0 branch; empty for the byte-for-byte
    // serial default and for block connect.
    std::map<cs::OutPoint, cs::Coin> prefetched;

    s16_V2InputView() : store(NULL), blockHeight(-1) {}
    bool armed() const { return store != NULL; }
    void arm(const cs::store3a::CommitStore3A* s, int32_t h) { store = s; blockHeight = h; }

    // Resolve the coin backing one transparent prevout. `*local` = true when the coin was created
    // earlier in this same block (from `created`); false when it comes from the authoritative store.
    // Returns false when the coin is absent from both (=> REFUSE) or the store authority errors
    // (=> fail-closed). Never consults the legacy txindex, and never falls back to it.
    bool resolve(const cs::OutPoint& k, cs::Coin* out, bool* local) const
    {
        std::map<cs::OutPoint, cs::Coin>::const_iterator it = created.find(k);
        if (it != created.end()) { if (out) *out = it->second; if (local) *local = true; return true; }
        if (g_reorgBranchOverlay == NULL && !prefetched.empty())
        {
            std::map<cs::OutPoint, cs::Coin>::const_iterator pi = prefetched.find(k);
            if (pi != prefetched.end()) { if (out) *out = pi->second; if (local) *local = false; return true; }
        }
        // ATOMIC-REORG (S1-d) ADAPTER: when the atomic-reorg V-phase has armed
        // the fork-state overlay, the coin truth is (added -> removed -> spent
        // -> Store3A). Store3A still holds the OLD tip-state UTXO set during the
        // entire V-phase, so a plain store read here would validate against the
        // WRONG (pre-disconnect) state; the overlay rewrites exactly the coins
        // the disconnected branch created/restored. Intra-block `created`
        // (checked above) stays the first authority. A Store3A read error under
        // the overlay is fatal (fail-closed).
        if (g_reorgBranchOverlay != NULL)
        {
            cs::ChainError oe;
            const int ov = g_reorgBranchOverlay->observed(k, out, &oe);
            if (ov < 0) return false;   // Store3A authority read error: fail-closed
            if (ov == 0) return false;  // absent at the fork state: REFUSE
            if (local) *local = false;
            return true;
        }
        bool found = false; cs::ChainError e;
        if (!store->get(k, out, &found, &e)) return false;  // store authority read error: fail-closed
        if (!found) return false;                           // Store3A does not hold the coin: REFUSE
        if (local) *local = false;
        return true;
    }

    bool alreadyConsumed(const cs::OutPoint& k) const { return consumed.count(k) != 0; }
    void markSpent(const cs::OutPoint& k) { consumed[k] = cs::Coin(); }

    // Register a just-connected tx's outputs so a LATER tx of this block can spend them. Created
    // coins carry THIS block's height, so a same-block spend is depth 0 and fails maturity exactly
    // as the legacy path does. fCoinBase/fCoinStake mirror the creator tx so maturity + PoS
    // classification are preserved.
    void addTxOutputs(const CTransaction& tx)
    {
        const uint256 h = tx.GetHash();
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            cs::OutPoint k; memcpy(k.txid.data(), h.begin(), 32); k.n = (uint32_t)j;
            cs::Coin c;
            c.value = tx.vout[j].nValue;
            c.script.assign(tx.vout[j].scriptPubKey.begin(), tx.vout[j].scriptPubKey.end());
            c.height = blockHeight;
            c.nTime = tx.nTime;             // S2.0-M2-c: creator tx nTime -> ppcoin timestamp rule
            c.fCoinBase = tx.IsCoinBase();
            c.fCoinStake = tx.IsCoinStake();
            created[k] = c;
        }
    }

    // ---------------------------------------------------------------------------
    // S2.0-M2-c: STORE3A-BACKED PREV-TX MAP FOR THE LEGACY mapInputs CONSUMERS.
    //
    // In the armed V2 path ConnectBlock must NOT call FetchInputs (no legacy
    // txindex read). The per-input data the four in-V2 consumers read --
    // GetValueIn(), GetP2SHSigOpCount(), hreg::ApplyConnectedTx(), and the
    // cold-stake P2CS checks -- all reduce to the resolved prevout's
    // value/script and, for HREG, its creator coinbase/coinstake flag and its
    // spent status. This method materialises those EXACTLY from the Store3A
    // coin view (resolve(): `created` intra-block map, else the authoritative
    // store) into a MapPrevTx so every consumer runs unchanged, with ZERO
    // legacy txindex reads.
    //
    // The synthesised prev-tx/CTxIndex are sized and flagged to mirror the
    // legacy FetchInputs producer for the RESOLVED vins:
    //   * vout[prevout.n]  = {value=coin.value, script=CScript(coin.script)}
    //   * txPrev.IsCoinBase()/IsCoinStake() encode the coin's fCoinBase/fCoinStake
    //     structurally (coinbase: single null input + >=1 vout; coinstake: first
    //     output empty + a non-null input), exactly as the real creator tx reads.
    //     For a coinbase creator prevout.n is always 0 (one reward output); for a
    //     coinstake creator prevout.n >= 1 (vout[0] is the empty marker), so the
    //     structural markers never mask a real referenced output.
    //   * vSpent[prevout.n].IsNull() == true for every resolved vin: ConnectInputs has
    //     already rejected any true double spend (a prior in-block tx spending the same
    //     outpoint fails the block first), and it marks a tx's OWN inputs on a BY-VALUE
    //     copy of mapInputs, so the caller's legacy map is frozen at the pre-connect spent
    //     state -- exactly where these consumers read it.
    // Unresolved prevouts fail closed (returns false): the M1 gate / ConnectInputs
    // have already refused such a tx, so reaching here with a missing coin is a
    // store authority error, never a repairable miss.
    bool v2MapPrevTx(const CTransaction& tx, MapPrevTx* out) const
    {
        out->clear();
        for (unsigned int i = 0; i < tx.vin.size(); ++i)
        {
            const COutPoint prevout = tx.vin[i].prevout;
            cs::OutPoint k; memcpy(k.txid.data(), prevout.hash.begin(), 32); k.n = prevout.n;
            cs::Coin coin; bool local = false;
            if (!resolve(k, &coin, &local))
                return false;   // fail-closed (Store3A authority cannot supply the prevout)
            MapPrevTx::iterator mi = out->find(prevout.hash);
            if (mi == out->end())
            {
                CTransaction txPrev;
                CTxIndex txindex(CDiskTxPos(0, 0, 0), (unsigned int)prevout.n + 1);
                for (unsigned int j = 0; j < txindex.vSpent.size(); ++j)
                    txindex.vSpent[j] = CDiskTxPos(1, 1, 1);   // spent by default; resolved indices flipped below
                txPrev.vout.resize(prevout.n + 1);
                if (coin.fCoinBase)
                    txPrev.vin.push_back(CTxIn());                          // null prevout -> IsCoinBase()==true
                else if (coin.fCoinStake)
                {
                    txPrev.vin.push_back(CTxIn(COutPoint(uint256(0), 0)));  // non-null -> IsCoinStake()==true
                    txPrev.vout[0] = CTxOut();                              // empty first output (creator coinstake marker)
                }
                std::pair<MapPrevTx::iterator, bool> ins = out->insert(std::make_pair(prevout.hash,
                    std::make_pair(txindex, txPrev)));
                mi = ins.first;
            }
            CTransaction& txPrev = mi->second.second;
            CTxIndex& txindex = mi->second.first;
            if ((unsigned int)prevout.n >= txindex.vSpent.size())
            {
                // a later vin of this tx references a higher index of the same prev tx
                txindex.vSpent.resize(prevout.n + 1, CDiskTxPos(1, 1, 1));
                txPrev.vout.resize(prevout.n + 1);
            }
            // A resolved vin is UNSPENT here. ConnectInputs has already rejected any true
            // double spend (a prior in-block tx spending the same outpoint fails the block
            // before HREG/cold-stake run), and ConnectInputs marks a tx's own inputs on a
            // BY-VALUE copy of mapInputs, so the caller's legacy mapInputs is frozen at the
            // pre-connect spent state -- exactly elided here: every resolved vin reads unspent.
            txindex.vSpent[prevout.n] = CDiskTxPos();
            txPrev.vout[prevout.n].nValue = coin.value;
            txPrev.vout[prevout.n].scriptPubKey = CScript(coin.script.begin(), coin.script.end());
        }
        return true;
    }

    // Materialise MapPrevTx from already-resolved coins (bounded PF
    // prefetch). Semantics are identical to v2MapPrevTx() above; no second
    // Store3A read is issued for the same vin.
    bool v2MapPrevTxFromCoins(const CTransaction& tx, const std::vector<cs::Coin>& coins, MapPrevTx* out) const
    {
        out->clear();
        if (coins.size() != tx.vin.size())
            return false;
        for (unsigned int i = 0; i < tx.vin.size(); ++i)
        {
            const COutPoint prevout = tx.vin[i].prevout;
            const cs::Coin& coin = coins[i];
            MapPrevTx::iterator mi = out->find(prevout.hash);
            if (mi == out->end())
            {
                CTransaction txPrev;
                CTxIndex txindex(CDiskTxPos(0, 0, 0), (unsigned int)prevout.n + 1);
                for (unsigned int j = 0; j < txindex.vSpent.size(); ++j)
                    txindex.vSpent[j] = CDiskTxPos(1, 1, 1);
                txPrev.vout.resize(prevout.n + 1);
                if (coin.fCoinBase)
                    txPrev.vin.push_back(CTxIn());
                else if (coin.fCoinStake)
                {
                    txPrev.vin.push_back(CTxIn(COutPoint(uint256(0), 0)));
                    txPrev.vout[0] = CTxOut();
                }
                std::pair<MapPrevTx::iterator, bool> ins = out->insert(std::make_pair(prevout.hash,
                    std::make_pair(txindex, txPrev)));
                mi = ins.first;
            }
            CTransaction& txPrev = mi->second.second;
            CTxIndex& txindex = mi->second.first;
            if ((unsigned int)prevout.n >= txindex.vSpent.size())
            {
                txindex.vSpent.resize(prevout.n + 1, CDiskTxPos(1, 1, 1));
                txPrev.vout.resize(prevout.n + 1);
            }
            txindex.vSpent[prevout.n] = CDiskTxPos();
            txPrev.vout[prevout.n].nValue = coin.value;
            txPrev.vout[prevout.n].scriptPubKey = CScript(coin.script.begin(), coin.script.end());
        }
        return true;
    }

    // ---------------------------------------------------------------------------
    // S2.0-M2-c: STORE3A-BACKED COIN-AGE (ppcoin CTransaction::GetCoinAge V2 twin).
    //
    // Legacy GetCoinAge reads, per transparent vin: the prev tx + its nTime and
    // value (txindex/txPrev) and the prev tx's BLOCK header time (block()). The
    // first two are now the Store3A coin's value/nTime; the prev BLOCK header time
    // is resolved BY VALUE at the coin's creation height (block () -- Block-Index-V2
    // GetActiveByHeight, else a resident pprev walk), NEVER the legacy txindex.
    // Consensus semantics byte-for-byte: ttimestamp-violation refusal, min-age
    // (stakeModifier nStakeMinAge), the 365-day post-fork age cap, and the
    // cent-second accumulation are all preserved against the coin view.
    bool v2CoinAge(const CTransaction& tx, uint64_t& nCoinAge) const
    {
        CBigNum bnCentSecond = 0;   // coin age in cent-seconds
        nCoinAge = 0;
        if (tx.IsCoinBase())
            return true;
        for (const CTxIn& txin : tx.vin)
        {
            COutPoint prevout = txin.prevout;
            cs::OutPoint k; memcpy(k.txid.data(), prevout.hash.begin(), 32); k.n = prevout.n;
            cs::Coin coin; bool local = false;
            if (!resolve(k, &coin, &local))
                return false;   // fail-closed: prevout not observable in Store3A
            if (tx.nTime < coin.nTime)
                return false;   // ppcoin: transaction timestamp violation (legacy GetCoinAge: if (nTime < txPrev.nTime))
            int64_t nPrevBlockTime = 0;
            if (!s16_V2PrevBlockTime(coin.height, &nPrevBlockTime))
                return false;   // fail-closed: block authority unavailable (never zero/genesis substitution)
            if (nPrevBlockTime + nStakeMinAge > tx.nTime)
                continue;       // only count coins meeting min age requirement
            int64_t nValueIn = coin.value;
            int64_t nTimeDiff = (int64_t)tx.nTime - (int64_t)coin.nTime;
            if (nBestHeight >= FORK_HEIGHT_TIGHTER_DRIFT && nTimeDiff > 365 * 24 * 60 * 60)
                nTimeDiff = 365 * 24 * 60 * 60;   // cap coin age to 1 year (post-fork)
            bnCentSecond += CBigNum(nValueIn) * nTimeDiff / CENT;
        }
        CBigNum bnCoinDay = bnCentSecond * CENT / COIN / (24 * 60 * 60);
        nCoinAge = bnCoinDay.getuint64();
        return true;
    }
};

// ---------------------------------------------------------------------------
// M4: V2 mempool input platform.  See the forward declaration above for the
// return contract (0=eligible, 1=invalid, 2=missing-inputs/orphan).  Resolves
// every TRANSPARENT input from Store3A (confirmed coin) or the mempool overlay
// (unconfirmed ancestor), distinguishes a spent-on-chain prevout (reject) from
// a never-seen one (orphan) via the TX-LOC location index, and materialises a
// Store3A/pool-backed prev-tx map for GetValueIn / P2SH sigops / AreInputsStandard.
// No legacy txindex read.
// ---------------------------------------------------------------------------
static int s16_V2MempoolCheckInputs(s16_V2InputView* view, const CTransaction& tx,
                                    MapPrevTx& mapInputs, bool* pfMissingInputs)
{
    mapInputs.clear();
    if (pfMissingInputs) *pfMissingInputs = false;
    if (!view || !view->armed() || !s16::g_chainObserve.store)
        return 1;   // caller only invokes this on the armed V2 path

    // (1) Overlay: seed `created` from the pool's unconfirmed-ancestor outputs so a
    //     chained mempool parent resolves as a local (spendable) coin, like a
    //     same-block output in ConnectBlock.
    {
        LOCK(mempool.cs);
        for (const CTxIn& tin : tx.vin)
        {
            std::map<uint256, CTransaction>::const_iterator it = mempool.mapTx.find(tin.prevout.hash);
            if (it == mempool.mapTx.end()) continue;
            const CTransaction& ptx = it->second;
            if (tin.prevout.n >= ptx.vout.size()) return 1;   // parent output index out of range => malformed
            cs::OutPoint k; memcpy(k.txid.data(), tin.prevout.hash.begin(), 32); k.n = tin.prevout.n;
            cs::Coin c;
            c.value = ptx.vout[tin.prevout.n].nValue;
            c.script.assign(ptx.vout[tin.prevout.n].scriptPubKey.begin(), ptx.vout[tin.prevout.n].scriptPubKey.end());
            c.height = 0; c.nTime = (int32_t)ptx.nTime; c.fCoinBase = false; c.fCoinStake = false;
            view->created[k] = c;
        }
    }

    // (2) Presence / spent-vs-missing classification for every transparent prevout.
    // Optional bounded parallel prefetch: -pfprefetch=N (0=serial, max 8).
    // Default is 0, byte-for-byte serial path. Invalid values fail closed (rc=3).
    // The INNOVA_PF environment fallback is restricted to regtest (unit tests
    // harnesses that do not parse node configuration arguments); on mainnet the
    // setting exists only as the explicit -pfprefetch argument.
    int pfT = 0;
    if (mapArgs.count("-pfprefetch"))
    {
        const std::string pfArg = mapArgs["-pfprefetch"];
        char* pfEnd = NULL;
        errno = 0;
        const long pfVal = strtol(pfArg.c_str(), &pfEnd, 10);
        if (pfArg.empty() || pfEnd == pfArg.c_str() || *pfEnd != '\0' || errno == ERANGE || pfVal < 0 || pfVal > 8)
        {
            error("Invalid -pfprefetch=%s: expected integer 0..8 (fail-closed)", pfArg);
            return 3;
        }
        pfT = (int)pfVal;
    }
    else if (fRegTest)
    {
        if (const char* pfEnv = getenv("INNOVA_PF"))
        {
            char* pfEnd = NULL;
            errno = 0;
            const long pfVal = strtol(pfEnv, &pfEnd, 10);
            if (pfEnd == pfEnv || *pfEnd != '\0' || errno == ERANGE || pfVal < 0 || pfVal > 8)
            {
                error("Invalid INNOVA_PF=%s on regtest: expected integer 0..8 (fail-closed)", pfEnv);
                return 3;
            }
            pfT = (int)pfVal;
        }
    }
    if (pfT == 0)
    {
        for (const CTxIn& tin : tx.vin)
        {
            cs::OutPoint k; memcpy(k.txid.data(), tin.prevout.hash.begin(), 32); k.n = tin.prevout.n;
            if (view->created.count(k)) continue;                               // pool ancestor -> ok
            bool found = false; cs::Coin coin; cs::ChainError e;
            if (!view->store->get(k, &coin, &found, &e)) return 3;              // Store3A authority error -> fail-closed
            if (found) continue;                                                // confirmed unspent coin -> ok
            cs::Hash th; memcpy(th.data(), tin.prevout.hash.begin(), 32);
            bool locFound = false;
            if (txloc::g_txloc.opened())
            {
                txloc::Loc tl; txloc::ChainError te;
                txloc::g_txloc.get(th.data(), &tl, &locFound, &te);
            }
            if (locFound) return 1;                                             // seen on-chain but not unspent => already spent => reject
            if (pfMissingInputs) *pfMissingInputs = true;
            return 2;                                                           // never seen => orphan candidate
        }
    }
    else
    {
        const size_t pfWin = (size_t)pfT * 4u;
        std::vector<cs::Coin> pfResolved(tx.vin.size());
        std::vector<char> pfResolvedOk(tx.vin.size(), 0);
        for (size_t i = 0; i < tx.vin.size(); ++i)
        {
            cs::OutPoint k; memcpy(k.txid.data(), tx.vin[i].prevout.hash.begin(), 32); k.n = tx.vin[i].prevout.n;
            auto ci = view->created.find(k);
            if (ci != view->created.end())
            {
                pfResolved[i] = ci->second;
                pfResolvedOk[i] = 1;
            }
        }
        size_t vinPos = 0;
        while (vinPos < tx.vin.size())
        {
            std::vector<size_t> batchVin;
            std::vector<cs::OutPoint> pfKeys;
            while (vinPos < tx.vin.size() && pfKeys.size() < pfWin)
            {
                const CTxIn& tin = tx.vin[vinPos];
                cs::OutPoint k; memcpy(k.txid.data(), tin.prevout.hash.begin(), 32); k.n = tin.prevout.n;
                if (!view->created.count(k))
                {
                    batchVin.push_back(vinPos);
                    pfKeys.push_back(k);
                }
                ++vinPos;
            }
            if (pfKeys.empty()) continue;
            std::vector<cs::Coin> pfCoin(pfKeys.size());
            std::vector<cs::ChainError> pfErr(pfKeys.size());
            std::vector<uint8_t> pfOk(pfKeys.size(), 1), pfFound(pfKeys.size(), 0);
            std::atomic<size_t> next(0);
            std::atomic<bool> pfAbort(false);
            auto pfWorker = [&]() noexcept {
                try {
                    for (;;) {
                        size_t j = next.fetch_add(1);
                        if (j >= pfKeys.size()) return;
                        bool found = false;
                        pfOk[j] = view->store->get(pfKeys[j], &pfCoin[j], &found, &pfErr[j]) ? 1 : 0;
                        pfFound[j] = found ? 1 : 0;
                    }
                } catch (...) {
                    pfAbort.store(true);
                }
            };
            int nt = (pfT > (int)pfKeys.size()) ? (int)pfKeys.size() : pfT;
            std::vector<std::thread> pfThreads;
            pfThreads.reserve(nt);
            bool pfThreadFail = false;
            try {
                for (int t = 0; t < nt; ++t) pfThreads.emplace_back(pfWorker);
            } catch (...) {
                pfThreadFail = true;
            }
            for (size_t t = 0; t < pfThreads.size(); ++t) pfThreads[t].join();
            if (pfThreadFail) {
                // Resource exhaustion must fail closed for this transaction, never abort the node.
                try {
                    for (size_t j = 0; j < pfKeys.size(); ++j) {
                        bool found = false;
                        pfOk[j] = view->store->get(pfKeys[j], &pfCoin[j], &found, &pfErr[j]) ? 1 : 0;
                        pfFound[j] = found ? 1 : 0;
                    }
                } catch (...) {
                    return 3;
                }
            }
            if (pfAbort.load()) return 3;
            for (size_t j = 0; j < pfKeys.size(); ++j)
            {
                const CTxIn& tin = tx.vin[batchVin[j]];
                if (!pfOk[j]) return 3;
                if (pfFound[j])
                {
                    pfResolved[batchVin[j]] = pfCoin[j];
                    pfResolvedOk[batchVin[j]] = 1;
                    view->prefetched[pfKeys[j]] = pfCoin[j];
                    continue;
                }
                cs::Hash th; memcpy(th.data(), tin.prevout.hash.begin(), 32);
                bool locFound = false;
                if (txloc::g_txloc.opened())
                {
                    txloc::Loc tl; txloc::ChainError te;
                    txloc::g_txloc.get(th.data(), &tl, &locFound, &te);
                }
                if (locFound) return 1;
                if (pfMissingInputs) *pfMissingInputs = true;
                return 2;
            }
        }
        for (size_t i = 0; i < pfResolvedOk.size(); ++i)
            if (!pfResolvedOk[i])
                return 1;
        if (!view->v2MapPrevTxFromCoins(tx, pfResolved, &mapInputs))
            return 1;
        return 0;
    }

    // (3) Materialise the prev-tx map for the legacy-style consumers. All coins now
    //     resolve, so v2MapPrevTx succeeds (fail-closed on any residual authority miss).
    if (!view->v2MapPrevTx(tx, &mapInputs))
        return 1;
    return 0;
}

// ---------------------------------------------------------------------------
// M4: full V2 mempool accept.  Replicates the legacy accept policy
// (non-standard P2SH, min-fee, free-tx rate limit) against the Store3A/TX-LOC/
// pool-overlay input set, runs the Store3A-authoritative ConnectInputs, and on
// success adds to the pool.  NO legacy txindex read or fallback.  Active-chain
// heights/maturity come from Store3A coins + pindexBest (BI-V2-backed).
// ---------------------------------------------------------------------------
static bool s16_V2MempoolAccept(CTransaction& tx, uint256& hash,
                                bool* pfMissingInputs, bool fOnlyCheckWithoutAdding)
{
    std::map<uint256, CTxIndex> mapUnused;
    MapPrevTx mapInputs;
    s16_V2InputView v2View;
    v2View.arm(s16::g_chainObserve.store, (int32_t)(pindexBest ? pindexBest->nHeight : -1));
    int rc;
    { txlat::ScopedSpan mpInputsSpan("mp_checkinputs");
      rc = s16_V2MempoolCheckInputs(&v2View, tx, mapInputs, pfMissingInputs);
      mpInputsSpan.set_a(rc); }
    if (rc == 2) return false;                                             // orphan candidate (pfMissingInputs set)
    if (rc == 3) return error("CTxMemPool::accept() : Store3A authority READ ERROR %s (fail-closed)", hash.ToString().substr(0,10).c_str());
    if (rc == 1) return error("CTxMemPool::accept() : V2 input invalid/already-spent %s (Store3A/TX-LOC authority; no legacy fallback)", hash.ToString().substr(0,10).c_str());
    // (duplicate presence was checked by the caller before routing here)

    // Check for non-standard pay-to-script-hash in inputs (Store3A-backed mapInputs).
    if (!AreInputsStandard(tx, mapInputs) && !fTestNet)
        return error("CTxMemPool::accept() : nonstandard transaction input");

    int64_t nFees = tx.GetValueIn(mapInputs) - tx.GetValueOut();
    GetMinFee_mode feeMode = GMF_RELAY;

    // ANON (ring-signature) mechanism removed; reject any such tx unconditionally (V2 path).
    if (tx.nVersion == ANON_TXN_VERSION)
        return error("CTxMemPool::accept() : ring signature transactions (ANON_TXN_VERSION) rejected (mechanism removed)");

    unsigned int nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    int64_t txMinFee = tx.GetMinFee(1000, feeMode, nSize);
    if (nFees < txMinFee)
        return error("CTxMemPool::accept() : not enough fees %s, %" PRId64" < %" PRId64, hash.ToString().c_str(), nFees, txMinFee);
    if (nFees < MIN_RELAY_TX_FEE)
    {
        static CCriticalSection csFreeLimiter;
        static double dFreeCount;
        static int64_t nLastTime;
        int64_t nNow = GetTime();
        {
            LOCK(csFreeLimiter);
            dFreeCount *= pow(1.0 - 1.0/600.0, (double)(nNow - nLastTime));
            nLastTime = nNow;
            if (dFreeCount > GetArg("-limitfreerelay", 15)*10*1000 && !IsFromMe(tx))
                return error("CTxMemPool::accept() : free transaction rejected by rate limiter");
            if (fDebug)
                printf("Rate limit dFreeCount: %g => %g\n", dFreeCount, dFreeCount+nSize);
            dFreeCount += nSize;
        }
    }

    // Consensus input validation — Store3A-authoritative transparent path (V2).
    { txlat::ScopedSpan mpConnectSpan("mp_connectinputs");
      const bool fCiOk = tx.ConnectInputs(mapInputs, mapUnused, CDiskTxPos(1,1,1), pindexBest,
                          false, false, STANDARD_SCRIPT_VERIFY_FLAGS, true, &v2View);
      mpConnectSpan.set_a(fCiOk ? 1 : 0);
      if (!fCiOk)
        return error("CTxMemPool::accept() : ConnectInputs failed %s (V2 Store3A)", hash.ToString().substr(0,10).c_str()); }

    if (!fOnlyCheckWithoutAdding)
    {
        LOCK(mempool.cs);
        mempool.addUnchecked(hash, tx);
        printf("CTxMemPool::accept() : accepted %s (poolsz %" PRIszu", V2)\n", hash.ToString().substr(0,10).c_str(), mempool.mapTx.size());
    }
    return true;
}

// ---------------------------------------------------------------------------
// M6: V2 AcceptableInputs (collateral pre-check).  Mirrors the legacy slow path
// (sigops / value-in / min-fee / free-rate / ConnectInputs) but resolves inputs
// from Store3A + TX-LOC + the pool overlay and runs ConnectInputs with the armed
// v2View — no legacy txindex.  Returns true when the collateral inputs are
// acceptable.  Used by collateral / collateralnode in the armed-V2 path.
// ---------------------------------------------------------------------------
static bool s16_V2MempoolAcceptableInputs(CTransaction& tx, bool fLimitFree,
                                          bool* pfMissingInputs)
{
    std::map<uint256, CTxIndex> mapUnused;
    MapPrevTx mapInputs;
    s16_V2InputView v2View;
    v2View.arm(s16::g_chainObserve.store, (int32_t)(pindexBest ? pindexBest->nHeight : -1));
    int rc = s16_V2MempoolCheckInputs(&v2View, tx, mapInputs, pfMissingInputs);
    if (rc == 2) return false;                                             // orphan (missing input)
    if (rc == 3) return error("AcceptableInputs : Store3A authority READ ERROR %s (fail-closed)", tx.GetHash().ToString().substr(0,10).c_str());
    if (rc == 1) return tx.DoS(100, error("AcceptableInputs : V2 input invalid/already-spent %s (Store3A/TX-LOC; no legacy fallback)", tx.GetHash().ToString().substr(0,10).c_str()));

    unsigned int nSigOps = tx.GetLegacySigOpCount();
    nSigOps += tx.GetP2SHSigOpCount(mapInputs);
    if (nSigOps > MAX_TX_SIGOPS)
        return tx.DoS(0, error("AcceptableInputs : too many sigops %s, %d > %d", tx.GetHash().ToString().c_str(), nSigOps, MAX_TX_SIGOPS));

    int64_t nFees = tx.GetValueIn(mapInputs) - tx.GetValueOut();
    unsigned int nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    int64_t txMinFee = tx.GetMinFee(1000, GMF_RELAY, nSize);
    if ((fLimitFree && nFees < txMinFee) || (!fLimitFree && nFees < MIN_TX_FEE))
        return tx.DoS(0, error("AcceptableInputs : not enough fees %s, %" PRId64" < %" PRId64, tx.GetHash().ToString().c_str(), nFees, txMinFee));
    if (fLimitFree && nFees < MIN_RELAY_TX_FEE)
    {
        static CCriticalSection csFreeLimiter;
        static double dFreeCount;
        static int64_t nLastTime;
        int64_t nNow = GetTime();
        LOCK(csFreeLimiter);
        dFreeCount *= pow(1.0 - 1.0/600.0, (double)(nNow - nLastTime));
        nLastTime = nNow;
        if (dFreeCount > GetArg("-limitfreerelay", 15)*10*1000)
            return error("AcceptableInputs : free transaction rejected by rate limiter");
        dFreeCount += nSize;
    }

    if (!tx.ConnectInputs(mapInputs, mapUnused, CDiskTxPos(1,1,1), pindexBest,
                          true, false, STANDARD_SCRIPT_VERIFY_FLAGS, false, &v2View))
        return error("AcceptableInputs : ConnectInputs failed %s (V2 Store3A)", tx.GetHash().ToString().c_str());
    return true;
}

bool CTransaction::ConnectInputs(MapPrevTx inputs, map<uint256, CTxIndex>& mapTestPool, const CDiskTxPos& posThisTx,
    const CBlockIndex* pindexBlock, bool fBlock, bool fMiner, unsigned int flags, bool fValidateSig, s16_V2InputView* v2View /* = NULL */)
{
    // S2.0-M2b: the V2 (Store3A-authoritative) transparent-input path.
    // When ConnectBlock passes an ARMED v2View, this transaction's TRANSPARENT inputs are validated
    // EXCLUSIVELY from the Store3A coin view: presence, value/range, maturity, double-spend and the
    // script all come from the store coin / intra-block view. The legacy `inputs` map (populated by
    // FetchInputs from the legacy txindex) is NOT read for transparent coins in this mode, and NO
    // legacy vSpent / mapTestPool change is written back -- the store is the writer via the observe
    // hook's block Delta. The non-V2 legacy path below is byte-for-byte unchanged.
    const bool fV2 = (v2View != NULL && v2View->armed());
    // Take over previous transactions' spent pointers
    // fBlock is true when this is called from AcceptBlock when a new best-block is added to the blockchain
    // fMiner is true when called from the internal bitcoin miner
    // ... both are false when called from CTransaction::AcceptToMemoryPool
    if (!IsCoinBase())
    {
        // vector<CTransaction> vTxPrev;
        // vector<CTxIndex> vTxindex;
        int64_t nValueIn = 0;
        int64_t nFees = 0;
        std::map<unsigned int, cs::Coin> mapV2Coin;  // Store3A coin per transparent vin index (V2)
        for (unsigned int i = 0; i < vin.size(); i++)
        {
            COutPoint prevout = vin[i].prevout;
            if (fV2)
            {
                // ----- V2 (Store3A-authoritative) transparent-input presence / value / maturity -----
                cs::OutPoint k; memcpy(k.txid.data(), prevout.hash.begin(), 32); k.n = prevout.n;
                cs::Coin coin; bool local = false;
                if (!v2View->resolve(k, &coin, &local))
                {
                    s16::ChainObserveState& st = s16::g_chainObserve;
                    st.needsRecovery = true; ++st.fails;
                    st.lastOpError = "V2 ConnectInputs: Store3A cannot supply transparent prevout";
                    st.lastHeight = pindexBlock ? (int32_t)pindexBlock->nHeight : -1;
                    return DoS(100, error("ConnectInputs() : V2 missing input %s (Store3A authority; no legacy fallback)", prevout.hash.ToString().substr(0,10).c_str()));
                }
                // Maturity: the store coin carries its creation height and coinbase/coinstake flags.
                if (coin.fCoinBase || coin.fCoinStake)
                {
                    if (pindexBlock == NULL)
                        return error("ConnectInputs() : maturity authority unavailable for %s (V2 Store3A)", coin.fCoinBase ? "coinbase" : "coinstake");
                    int64_t nDepth = (int64_t)pindexBlock->nHeight - (int64_t)coin.height;
                    if (nDepth < nCoinbaseMaturity)
                        return error("ConnectInputs() : tried to spend %s at depth %d (V2 Store3A)", coin.fCoinBase ? "coinbase" : "coinstake", (int)nDepth);
                }
                // ppcoin timestamp rule, RESTORED in S2.0-M2-c. Store3A coins now carry the
                // creator tx's nTime (Coin.nTime: from addTxOutputs / observeDelta coinFor / the
                // converter). Legacy uses `if (txPrev.nTime > nTime)` (main.cpp legacy branch);
                // `*this` is the spending tx so `nTime == this->nTime` and `txPrev.nTime == coin.nTime`
                // -> byte-for-byte the same predicate. Fail-closed: an absent/zero coin nTime is
                // treated as 0 (ancient), which never REFUSES -- only a real forward-time mismatch.
                if ((int64_t)coin.nTime > nTime)
                    return DoS(100, error("ConnectInputs() : transaction timestamp earlier than input transaction (V2 Store3A)"));
                // Value / range: from the store coin.
                nValueIn += coin.value;
                if (!MoneyRange(coin.value) || !MoneyRange(nValueIn))
                    return DoS(100, error("ConnectInputs() : txin values out of range (V2 Store3A)"));
                mapV2Coin[i] = coin;
            }
            else
            {
            // ----- legacy (non-V2), unchanged -----
            if (inputs.count(prevout.hash) == 0)
                return DoS(100, error("ConnectInputs() : missing input %s", prevout.hash.ToString().c_str()));
            CTxIndex& txindex = inputs[prevout.hash].first;
            CTransaction& txPrev = inputs[prevout.hash].second;

            if (prevout.n >= txPrev.vout.size() || prevout.n >= txindex.vSpent.size())
                return DoS(100, error("ConnectInputs() : %s prevout.n out of range %d %" PRIszu" %" PRIszu" prev tx %s\n%s", GetHash().ToString().substr(0,10).c_str(), prevout.n, txPrev.vout.size(), txindex.vSpent.size(), prevout.hash.ToString().substr(0,10).c_str(), txPrev.ToString().c_str()));

            // If prev is coinbase or coinstake, check that it's matured
            if (txPrev.IsCoinBase() || txPrev.IsCoinStake())
            {
                if (g_fAuthoritativeStartup)
                {
                    // R2c.2/S6-repair-cycle-2 (B1): authoritative by-value
                    // maturity verdict. The legacy pprev walk below fails open
                    // on authoritative topology (a fresh-boot anchor has
                    // pprev == NULL so only depth 0 is seen; the bounded
                    // materialization window is [base tip - 13, winner]), so
                    // maturity truth must come from the authoritative chain by
                    // value - never from truncated residency. Unavailable
                    // authority FAILS CLOSED (reject), distinct from immature.
                    //
                    // FRESH-IBD BLOCK-94 REPAIR: the block being connected is NOT
                    // yet published into the mutable tip authority at this point.
                    // AddToBlockIndex performs the V2 authoritative publish
                    // (AcceptActive/AcceptSide) only AFTER SetBestChain returns,
                    // because it mirrors the legacy engine's OWN decision and so
                    // cannot run before ConnectBlock. Anchoring the by-value walk
                    // at the spender's own hash therefore failed closed at depth 0
                    // for EVERY block spending a coinbase/coinstake - the first
                    // such block on mainnet is height 94 (the fresh self-sync
                    // blocker), while blocks 1..93 contain no such spend and never
                    // exercised the path. Reproduce depth 0 from the resident
                    // spender (exactly the legacy predicate) and walk depths
                    // 1..nCoinbaseMaturity-1 by value from the already-published
                    // parent. Semantics are IDENTICAL to the legacy loop below.
                    BlockIndexAuthoritativeLive* liveAuth = GetAuthoritativeLiveAuthority();
                    if (liveAuth == NULL || !liveAuth->IsOpen())
                        return error("ConnectInputs() : maturity authority unavailable for %s (authoritative, %s)", txPrev.IsCoinBase() ? "coinbase" : "coinstake", GetHash().ToString().c_str());
                    // depth 0: the block being connected itself (resident, in hand).
                    if (pindexBlock != NULL &&
                        pindexBlock->nFile == txindex.pos.nFile &&
                        pindexBlock->nBlockPos == txindex.pos.nBlockPos)
                        return error("ConnectInputs() : tried to spend %s at depth 0 (authoritative)", txPrev.IsCoinBase() ? "coinbase" : "coinstake");
                    // depths 1..nCoinbaseMaturity-1: by-value walk from the parent
                    // (the parent is already published to the tip authority).
                    const CBlockIndex* pindexMaturityPrev = (pindexBlock != NULL) ? pindexBlock->pprev : NULL;
                    if (pindexMaturityPrev == NULL)
                        return error("ConnectInputs() : maturity authority anchor unavailable for %s (authoritative)", txPrev.IsCoinBase() ? "coinbase" : "coinstake");
                    int nAuthDepth = 0;
                    std::string strAuthErr;
                    BlockIndexAuthoritativeMaturityStatus authStatus = liveAuth->ResolveSpendMaturity(
                        pindexMaturityPrev->GetBlockHash(), txindex.pos.nFile, txindex.pos.nBlockPos,
                        nCoinbaseMaturity - 1, &nAuthDepth, &strAuthErr);
                    if (authStatus == BLOCK_INDEX_MATURITY_IMMATURE)
                        return error("ConnectInputs() : tried to spend %s at depth %d (authoritative)", txPrev.IsCoinBase() ? "coinbase" : "coinstake", nAuthDepth + 1);
                    if (authStatus == BLOCK_INDEX_MATURITY_UNAVAILABLE)
                        return error("ConnectInputs() : maturity authority unavailable for %s: %s (authoritative)", txPrev.IsCoinBase() ? "coinbase" : "coinstake", strAuthErr.c_str());
                    // MATURE: continue with the remaining checks.
                }
                else
                {
                    for (const CBlockIndex* pindex = pindexBlock; pindex && pindexBlock->nHeight - pindex->nHeight < nCoinbaseMaturity; pindex = pindex->pprev)
                        if (pindex->nBlockPos == txindex.pos.nBlockPos && pindex->nFile == txindex.pos.nFile)
                            return error("ConnectInputs() : tried to spend %s at depth %d", txPrev.IsCoinBase() ? "coinbase" : "coinstake", pindexBlock->nHeight - pindex->nHeight);
                }
            }

            // ppcoin: check transaction timestamp
            if (txPrev.nTime > nTime)
                return DoS(100, error("ConnectInputs() : transaction timestamp earlier than input transaction"));

            // Check for negative or overflow input values
            nValueIn += txPrev.vout[prevout.n].nValue;
            if (!MoneyRange(txPrev.vout[prevout.n].nValue) || !MoneyRange(nValueIn))
                return DoS(100, error("ConnectInputs() : txin values out of range"));

            }   // end legacy (non-V2) else -> loop 1

        }
        // The first loop above does all the inexpensive checks.
        // Only if ALL inputs pass do we perform expensive ECDSA signature checks.
        // Helps prevent CPU exhaustion attacks.
        for (unsigned int i = 0; i < vin.size(); i++)
        {
            COutPoint prevout = vin[i].prevout;
            if (fV2)
            {
                // ----- V2 (Store3A-authoritative) double-spend + signature + mark spent -----
                cs::OutPoint k; memcpy(k.txid.data(), prevout.hash.begin(), 32); k.n = prevout.n;

                // Double-spend: a coin present in the store is unspent at tip by construction, but the
                // store does not ADVANCE until this block's Delta is published, so a second in-block tx
                // would resolve the same coin. The view's `consumed` set catches it (this is the V2
                // equivalent of vSpent inside mapQueuedChanges in the legacy path).
                if (v2View->alreadyConsumed(k))
                {
                    printf("WARNING: ConnectInputs() : %s V2 in-block double-spend attempt at %s\n",
                           GetHash().ToString().substr(0,10).c_str(), prevout.ToString().c_str());
                    return DoS(100, error("ConnectInputs() : %s prev tx already used (V2 in-block double-spend)", GetHash().ToString().substr(0,10).c_str()));
                }
                std::map<unsigned int, cs::Coin>::const_iterator ci = mapV2Coin.find(i);
                if (ci == mapV2Coin.end())
                    return DoS(100, error("ConnectInputs() : V2 internal: transparent coin for %s not resolved", prevout.ToString().c_str()));
                const cs::Coin& coin = ci->second;
                {
                if (!(fBlock && (nBestHeight < Checkpoints::GetTotalBlocksEstimate())))
                {
                    // Verify the input against the STORE coin's script with exactly the same engine,
                    // flags and sighash as the legacy VerifySignature(txPrev,...): VerifyScript(...)
                    // computes the sighash over txTo (`*this`) and uses the prevout script. The task
                    // initially suggested a synthetic prev-tx fed to VerifySignature; that is NOT used
                    // because VerifySignature (script.cpp:2287) also requires txFrom.GetHash()==prevout.hash,
                    // which is unsatisfiable from a store coin (the store holds only value/script/height/
                    // flags, not the full prev-tx serialization). Store3A already binds the coin to
                    // (txid,n) authoritatively, so that redundant re-binding is omitted -- script
                    // semantics are otherwise identical to the legacy path.
                    const CScript coinScript(coin.script.begin(), coin.script.end());
                    if (!VerifyScript(vin[i].scriptSig, coinScript, *this, i, flags, 0))
                    {
                        if (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) {
                            if (VerifyScript(vin[i].scriptSig, coinScript, *this, i, flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS, 0))
                                return error("ConnectInputs() : %s non-mandatory VerifyScript failed (V2 Store3A)", GetHash().ToString().c_str());
                        }
                        return DoS(100, error("ConnectInputs() : %s VerifyScript failed (V2 Store3A)", GetHash().ToString().substr(0,10).c_str()));
                    }
                }
                }
                // Mark the outpoint spent in-block (V2). NO legacy vSpent / mapTestPool write (req 7):
                // the store is the writer via the observe hook's block Delta.
                v2View->markSpent(k);
            }
            else
            {
            // ----- legacy (non-V2), unchanged -----
            if (inputs.count(prevout.hash) == 0)
                return DoS(100, error("ConnectInputs() : missing input %s", prevout.hash.ToString().c_str()));
            CTxIndex& txindex = inputs[prevout.hash].first;
            CTransaction& txPrev = inputs[prevout.hash].second;

            // Check for conflicts (double-spend)
            // This doesn't trigger the DoS code on purpose; if it did, it would make it easier
            // for an attacker to attempt to split the network.
            if (!txindex.vSpent[prevout.n].IsNull())
            {
                printf("WARNING: ConnectInputs() : %s double-spend attempt at %s\n",
                       GetHash().ToString().substr(0,10).c_str(), txindex.vSpent[prevout.n].ToString().c_str());
                return DoS(100, error("ConnectInputs() : %s prev tx already used at %s", GetHash().ToString().substr(0,10).c_str(), txindex.vSpent[prevout.n].ToString().c_str()));
            }

            {
            // Skip ECDSA signature verification when connecting blocks (fBlock=true)
            // before the last blockchain checkpoint. This is safe because block merkle hashes are
            // still computed and checked, and any change will be caught at the next checkpoint.
            if (!(fBlock && (nBestHeight < Checkpoints::GetTotalBlocksEstimate())))
            {
                // Verify signature
                if (!VerifySignature(txPrev, *this, i, flags, 0))
                {
                    if (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) {
                    // Check whether the failure was caused by a
                    // non-mandatory script verification check, such as
                    // non-null dummy arguments;
                    // if so, don't trigger DoS protection to
                    // avoid splitting the network between upgraded and
                    // non-upgraded nodes.
                    if (VerifySignature(txPrev, *this, i, flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS, 0))
                        return error("ConnectInputs() : %s non-mandatory VerifySignature failed", GetHash().ToString().c_str());
                    }
                    // Failures of other flags indicate a transaction that is
                    // invalid in new blocks, e.g. a invalid P2SH. We DoS ban
                    // such nodes as they are not following the protocol. That
                    // said during an upgrade careful thought should be taken
                    // as to the correct behavior - we may want to continue
                    // peering with non-upgraded nodes even after a soft-fork
                    // super-majority vote has passed.
                    return DoS(100,error("ConnectInputs() : %s VerifySignature failed", GetHash().ToString().substr(0,10).c_str()));
                }
            }
            }
            // Mark outpoints as spent
            txindex.vSpent[prevout.n] = posThisTx;

            // Write back
            if (fBlock || fMiner)
            {
                mapTestPool[prevout.hash] = txindex;
            }
            //Push txPrev and txindex to vTxPrev and VTxIndex
            // vTxPrev.push_back(txPrev);
            // vTxindex.push_back(txindex);
            }   // end legacy (non-V2) else -> loop 2
        }


        if (!IsCoinStake())
        {
            int64_t nEffectiveOut = GetValueOut();

            if (nValueIn < nEffectiveOut)
                return DoS(100, error("ConnectInputs() : %s value in < value out", GetHash().ToString().substr(0,10).c_str()));

            // Tally transaction fees
            int64_t nTxFee = nValueIn - nEffectiveOut;
            if (nTxFee < 0)
                return DoS(100, error("ConnectInputs() : %s nTxFee < 0", GetHash().ToString().substr(0,10).c_str()));

            // enforce transaction fees for every block
            if (nTxFee < GetMinFee())
                return fBlock? DoS(100, error("ConnectInputs() : %s not paying required fee=%s, paid=%s", GetHash().ToString().substr(0,10).c_str(), FormatMoney(GetMinFee()).c_str(), FormatMoney(nTxFee).c_str())) : false;

            nFees += nTxFee;
            if (!MoneyRange(nFees))
                return DoS(100, error("ConnectInputs() : nFees out of range"));
        }
    }

    return true;
}

bool CBlock::DisconnectBlock(CBlockIndex* pindex)
{
    // S2.0-M3: Store3A-authoritative undo disconnect (V2 mode). ConnectBlock's
    // Store3A publish recorded this block's ordered undo; disconnecting here
    // reverses it (spent coins restored, created coins erased) and publishes a
    // new MANIFEST whose tip identity is THIS block's parent (not zeroed), so
    // Store3A tip == BI-V2 tip through a reorg down to the fork point. The
    // legacy txindex reversal below is RETAINED for the consumers that have not
    // yet cut over (mempool M4, wallet M5) and is removed with those in the
    // legacy-writer sweep (M8); in V2 mode Store3A remains the consensus UTXO
    // authority. Fail-closed: a Store3A undo failure refuses the disconnect.
    if (s16::g_chainObserve.enabled && s16::g_chainObserve.hardFail &&
        s16::g_chainObserve.store && s16::g_chainObserve.store->opened())
    {
        // S2.1: pending batch entries are blocks ABOVE this one; undo must start from the durable
        // tip, so flush first. A flush failure is fatal: disconnecting over an uncommitted batch
        // would apply the wrong undo record.
        if (!s16::g_chainObserve.pending.empty() && !s16::g_chainObserve.FlushPending())
        {
            s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
            return error("DisconnectBlock() : Store3A batch flush before undo FAILED at height %d (%s) — fail-closed",
                         (int)pindex->nHeight, s16::g_chainObserve.lastOpError.c_str());
        }
        cs::Hash bh; memcpy(bh.data(), pindex->GetBlockHash().begin(), 32);
        cs::Hash parentH;
        if (pindex->pprev)
            memcpy(parentH.data(), pindex->pprev->GetBlockHash().begin(), 32);
        cs::ChainError se;
        if (!s16::g_chainObserve.store->disconnect(bh, parentH, &se))
        {
            s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
            return error("DisconnectBlock() : Store3A V2 AUTHORITATIVE undo disconnect FAILED at height %d for %s (%s) — fail-closed, no legacy fallback",
                         (int)pindex->nHeight, pindex->GetBlockHash().ToString().substr(0,20).c_str(), se.str().c_str());
        }
    }
    // M8.1b: the legacy txindex/block-index reversal branch is removed — armed-V2 is
    // the single production path (Store3A undo above reverts the UTXO; BI-V2 owns the
    // block index). No legacy txleveldb read/write happens on disconnect.

    // ppcoin: clean up wallet after disconnecting coinstake (a wallet update, not a
    // legacy-txindex operation).
    for (CTransaction& tx : vtx)
        SyncWithWallets(tx, this, false, false);

    return true;
}

bool static BuildAddrIndex(const CScript &script, std::vector<uint160>& addrIds)
{
    CScript::const_iterator pc = script.begin();
    CScript::const_iterator pend = script.end();
    std::vector<unsigned char> data;
    opcodetype opcode;
    bool fHaveData = false;
    while (pc < pend) {
        script.GetOp(pc, opcode, data);
        if (0 <= opcode && opcode <= OP_PUSHDATA4 && data.size() >= 8) { // data element
            uint160 addrid = 0;
            if (data.size() <= 20) {
                memcpy(&addrid, &data[0], data.size());
            } else {
                addrid = Hash160(data);
            }
            addrIds.push_back(addrid);
            fHaveData = true;
        }
    }
    if (!fHaveData) {
        uint160 addrid = Hash160(script);
	addrIds.push_back(addrid);
        return true;
    }
    else
    {
	if(addrIds.size() > 0)
	    return true;
	else
  	    return false;
    }
}

// The legacy address index (address -> txids) was stored in the retired
// transaction database and has no V2 counterpart: TX-LOC maps txid -> on-disk
// position only. The feature is removed rather than emulated (no second path).

static int64_t nTimeVerify = 0;
static int64_t nTimeConnect = 0;
static int64_t nTimeIndex = 0;
static int64_t nTimeCallbacks = 0;
static int64_t nTimeTotal = 0;

// ---------------------------------------------------------------------------
// Collateralnode payee/rank enforcement guard.
//
// Restores the !IsInitialBlockDownload() clause of the ORIGINAL upstream CN
// payment guard that was dropped during "Rebrand Phase Two" (commit c66803e).
// The pre-rebrand parent (ca0809a, main.cpp:2712) guarded the whole CN payment
// block with "... && (pindex->nHeight < pindexBest->nHeight+5) &&
// !IsInitialBlockDownload() && <name>Payments == true".
//
// Why this matters: the payee validation depends on the node's in-memory
// collateralnode list (vecCollateralnodes), which is only populated/synced via
// peer "iseg"/dseg messages and is NON-authoritative during initial block
// download. When the payee is not found in the (unsynced/empty) list, the code
// falls back to FindCNPayment(), an unbounded genesis-ward scan of every block
// and vout looking for the CN collateral. During IBD the local chain is also
// incomplete, so that scan is both pathologically slow (~200s of cs_main) and
// unreliable (it never finds the collateral -> false DoS-rejection of an
// otherwise-valid block). This wedges the node and starves every RPC.
//
// We therefore DEFER CN payee enforcement until the CN state is authoritative.
// "Authoritative" means BOTH (1) not in initial block download AND (2) the local
// in-memory collateralnode list is at least as complete as the network-announced
// median count (mnCount) -- i.e. it can reliably contain the block's payee. A
// marginal list (non-empty but partial) still triggers the expensive FindCNPayment
// fallback, so IBD alone is insufficient. All other consensus checks -- including
// the deterministic coinbase reward / CN-amount cap in ConnectBlock -- still run.
// Once CN state is authoritative, the EXACT existing validation runs unchanged.
// ---------------------------------------------------------------------------
static std::atomic<int64_t> nCNPaymentsDeferred{0};
// Diagnostic-only CN guard outcome telemetry (NO consensus/lock/validation change).
static std::atomic<int64_t> nCNValidationGuardPassed{0};
static std::atomic<int64_t> nCNValidationPayeeFound{0};
static std::atomic<int64_t> nCNValidationPayeeMissing{0};
static std::atomic<int64_t> nCNValidationFindCNPaymentEntered{0};
static std::atomic<int> nCNLastGuardReason{0};     // 0=none 1=justcheck 2=disabled 3=old 4=ibd 5=thin 6=passed
static std::atomic<int64_t> nCNLastGuardHeight{0};

bool ShouldValidateCollateralnodePayments(CBlockIndex* pindex, bool fJustCheck,
                                         bool fCollateralnodePaymentsEnabled)
{
    if (pindex)
        nCNLastGuardHeight.store(pindex->nHeight, std::memory_order_relaxed);
    nCNLastGuardReason.store(0, std::memory_order_relaxed);
    if (fJustCheck)
    {
        nCNLastGuardReason.store(1, std::memory_order_relaxed);
        return false;
    }
    if (!fCollateralnodePaymentsEnabled)
    {
        nCNLastGuardReason.store(2, std::memory_order_relaxed);
        return false;
    }
    if (!(pindex->GetBlockTime() > GetTime() - 20 * nCoinbaseMaturity))
    {
        nCNLastGuardReason.store(3, std::memory_order_relaxed);
        return false;
    }
    if (IsInitialBlockDownload())
    {
        nCNPaymentsDeferred.fetch_add(1, std::memory_order_relaxed);
        nCNLastGuardReason.store(4, std::memory_order_relaxed);
        if (fDebug)
            printf("CNPAY_DEFERRED height=%d reason=IBD\n", pindex->nHeight);
        return false;
    }
    // Being past IBD alone is NOT sufficient: a partially-synced collateralnode
    // list can still miss a block's real payee. When the payee is not in the
    // local list, the code falls back to FindCNPayment(), an unbounded
    // genesis-ward scan of every block/vout (~200s of cs_main) which then
    // false-DoS-rejects an otherwise-valid block. So the list is authoritative
    // for enforcement only once it is at least as complete as the network-
    // announced median collateralnode count (mnCount) -- i.e. once it can
    // reliably contain the block's payee. If we cannot confirm that (unknown
    // median, stale/thin list, or the lock is busy), we defer.
    unsigned int nNetMedian = 0;
    size_t nLocalCount = 0;
    {
        TRY_LOCK(cs_collateralnodes, lockCN);
        if (lockCN)
        {
            nNetMedian = mnCount;
            nLocalCount = vecCollateralnodes.size();
        }
        // If the lock could not be taken, treat as non-authoritative (defer).
    }
    if (nNetMedian > 0 && nLocalCount >= (size_t)nNetMedian)
    {
        nCNValidationGuardPassed.fetch_add(1, std::memory_order_relaxed);
        nCNLastGuardReason.store(6, std::memory_order_relaxed);
        return true; // authoritative: run exact existing validation unchanged
    }
    nCNPaymentsDeferred.fetch_add(1, std::memory_order_relaxed);
    nCNLastGuardReason.store(5, std::memory_order_relaxed);
    if (fDebug)
        printf("CNPAY_DEFERRED height=%d reason=list-not-authoritative local=%u median=%u\n",
               pindex->nHeight, (unsigned)nLocalCount, nNetMedian);
    return false;
}

int64_t GetCNPaymentsDeferredCount()
{
    return nCNPaymentsDeferred.load(std::memory_order_relaxed);
}
void ResetCNPaymentsDeferredCountForTesting()
{
    nCNPaymentsDeferred.store(0, std::memory_order_relaxed);
}
int64_t GetCNValidationGuardPassedCount()
{
    return nCNValidationGuardPassed.load(std::memory_order_relaxed);
}
int64_t GetCNValidationPayeeFoundCount()
{
    return nCNValidationPayeeFound.load(std::memory_order_relaxed);
}
int64_t GetCNValidationPayeeMissingCount()
{
    return nCNValidationPayeeMissing.load(std::memory_order_relaxed);
}
int64_t GetCNValidationFindCNPaymentEnteredCount()
{
    return nCNValidationFindCNPaymentEntered.load(std::memory_order_relaxed);
}
int GetCNValidationLastGuardReason()
{
    return nCNLastGuardReason.load(std::memory_order_relaxed);
}
int64_t GetCNValidationLastGuardHeight()
{
    return nCNLastGuardHeight.load(std::memory_order_relaxed);
}
void ResetCNValidationCountersForTesting()
{
    nCNValidationGuardPassed.store(0, std::memory_order_relaxed);
    nCNValidationPayeeFound.store(0, std::memory_order_relaxed);
    nCNValidationPayeeMissing.store(0, std::memory_order_relaxed);
    nCNValidationFindCNPaymentEntered.store(0, std::memory_order_relaxed);
    nCNLastGuardReason.store(0, std::memory_order_relaxed);
    nCNLastGuardHeight.store(0, std::memory_order_relaxed);
}

// ---------------------------------------------------------------------------
// S1.6-2 -- guarded READ-ONLY observation hook for ConnectBlock's persist point.
// The body below projects the LIVE in-scope authority (vtx + mapQueuedChanges)
// into the observation adapter and /publishes to a pilot-owned store3a mirror.
// It NEVER changes ConnectBlock's return value (production parity): on any
// failure the block still connects as before and the failure is recorded in
// s16::g_chainObserve for the pilot to assert on. Production default disabled.
namespace s16 { ChainObserveState g_chainObserve; }

// S2.0 BI-V2 authoritative startup: legacy-index-open guard state (see
// observe_hook.h). Armed only when -s16openstore is requested, by
// legacy opens are unaffected. All guard declarations live in namespace s16
// (observe_hook.h); these are the single definitions.
// S2.1: the block -> Delta projection, extracted so the SAME code builds a delta during the live
// connect hook and during crash recovery (replaying already-validated blocks into a store that a
// crash left behind the chain tip). Deterministic: it depends only on the block and on the store's
// pre-state, which is exactly the state the per-block publish sequence produced.
// S2.1 crash-reconcile overlay: prevouts created EARLIER in the reconciliation
// window are not yet in the store (the store lags the chain by up to one batch),
// so they are resolved from the blocks already replayed in this pass.
struct s16_ReplayCoin { CTransaction tx; int32_t height; };
typedef std::map<uint256, s16_ReplayCoin> s16_ReplayOverlay;

static bool s16_BuildDeltaForBlock(const CBlock& blk, int32_t height,
                                   cs::store3a::CommitStore3A* store,
                                   cs::Delta* dOut, cs::ChainError* eOut,
                                   const s16_ReplayOverlay* overlay = NULL)
{
    if (store == NULL) { setErr(eOut, cs::ErrCode::NOT_OPEN, "store"); return false; }
    // Project the block's real transactions -> neutral observed block.
    cs::ObservedBlock ob;
    ob.height = height;
    ob.txs.reserve(blk.vtx.size());
    for (size_t ti = 0; ti < blk.vtx.size(); ++ti) {
        const CTransaction& tx = blk.vtx[ti];
        cs::ObservedTx o;
        memcpy(o.txid.data(), tx.GetHash().begin(), 32);
        o.coinbase  = tx.IsCoinBase();
        o.coinstake = tx.IsCoinStake();
        o.nTime     = tx.nTime;   // S2.0-M2-c: carry into Store3A created coins (Coin.nTime)
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const CTxIn& in = tx.vin[i];
            cs::OutPoint p;
            memcpy(p.txid.data(), in.prevout.hash.begin(), 32);
            p.n = in.prevout.n;
            o.vin.push_back(p);
        }
        o.vout.reserve(tx.vout.size());
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            const CTxOut& tv = tx.vout[j];
            cs::TxOut to;
            to.value = tv.nValue;
            to.script.assign(tv.scriptPubKey.begin(), tv.scriptPubKey.end());
            to.unspendable = tv.scriptPubKey.IsUnspendable();
            o.vout.push_back(to);
        }
        ob.txs.push_back(o);
    }
    // Observed pre-state for external spends = the store's authoritative coin.
    cs::GetPrevCoinFn gp = [store, overlay](const cs::OutPoint& k, cs::Coin* c)->bool {
        bool found = false; cs::ChainError e;
        if (!store->get(k, c, &found, &e)) return false;
        if (found) return true;
        if (overlay == NULL) return false;
        uint256 id; memcpy(id.begin(), k.txid.data(), 32);
        s16_ReplayOverlay::const_iterator it = overlay->find(id);
        if (it == overlay->end()) return false;
        if (k.n >= it->second.tx.vout.size()) return false;
        const CTxOut& tv = it->second.tx.vout[k.n];
        c->value   = tv.nValue;
        c->script.assign(tv.scriptPubKey.begin(), tv.scriptPubKey.end());
        c->height  = it->second.height;
        c->nTime   = it->second.tx.nTime;
        c->fCoinBase  = it->second.tx.IsCoinBase();
        c->fCoinStake = it->second.tx.IsCoinStake();
        return true;
    };
    return cs::observeDelta(ob, gp, dOut, eOut);
}

static void s16_ObserveConnectBlock(const CBlock& blk,
                                    const std::map<uint256,CTxIndex>& mqc,
                                    const CBlockIndex* pindex,
                                    const s16_V2InputView* v2View)
{
    s16::ChainObserveState& st = s16::g_chainObserve;
    if (!st.enabled || !st.store || !st.store->opened() || pindex == NULL)
        return;
    if (st.needsRecovery) {   // fail-closed: no further Delta published after a hard error
        ++st.fails; return;
    }
    ++st.blocks;

    cs::Delta d; cs::ChainError ce;
    if (!s16_BuildDeltaForBlock(blk, pindex->nHeight, st.store, &d, &ce)) {
        ++st.fails; st.needsRecovery = true;   // store missing a 'before' coin: mirror out of sync
        st.lastOpError = ce.str(); st.lastHeight = pindex->nHeight; return;
    }

    // S1.7-G negative-test fault injection (test harness ONLY). S16_FAULT env:
    //   S16_FAULT=surplus-at<N> : append a spurious transparent spend to the Delta (an outpoint
    //                             the current-block authority never records) -> must fail closed dsOnly.
    //   S16_FAULT=dropped-at<N> : remove one real spend from the Delta -> the authority has the spend
    //                             but the Delta does not -> must fail closed asOnly.
    if (const char* f = getenv("S16_FAULT")) {
        std::string ff(f); size_t at = ff.find("-at");
        if (at != std::string::npos) {
            std::string name = ff.substr(0, at); int fh = atoi(ff.substr(at + 3).c_str());
            if ((int)pindex->nHeight == fh && !d.ops.empty()) {
                size_t spendIdx = d.ops.size();
                for (size_t i = 0; i < d.ops.size(); ++i)
                    if (d.ops[i].beforePresent && !d.ops[i].afterPresent) { spendIdx = i; break; }
                if (name == "surplus" && spendIdx < d.ops.size()) {
                    cs::Op SPARE; memset(SPARE.op.txid.data(), 0xEE, 32); SPARE.op.n = 0x42;
                    SPARE.beforePresent = true; SPARE.afterPresent = false;
                    d.ops.push_back(SPARE);   // Delta gains a spend the authority never recorded
                } else if (name == "dropped" && spendIdx < d.ops.size()) {
                    d.ops.erase(d.ops.begin() + spendIdx);   // Delta loses a spend the authority has
                }
            }
        }
    }

    // Authority equivalence gate (S1.7-G): EXACT current-block spend set == adapter Delta
    // spend set (strict two-sided equality). The authority is the set of outpoints whose
    // vSpent position points at THIS block's own transaction positions: ConnectBlock records
    // CTxIndex(posThisTx,..) for every block tx and ConnectInputs sets vSpent[prevout] =
    // posThisTx of the SPENDING tx. vSpent is cumulative (carries prior-block spends), so we
    // include only outpoints whose position equals a position of THIS block's txs.
    if (st.checkAuthority) {
        cs::ObservedAuthority auth;
        // S2.0-S1.7-G (V2 authority source): when the Store3A-backed V2 input view is ARMED (the
        // authoritative `-s16openstore` instance, s16_V2Armed()), `v2View->consumed` holds EXACTLY
        // THIS block's transparent spends -- ConnectInputs marks every vin via markSpent
        // (main.cpp:6145); coinbase txs have no vin so nothing is marked for them. Unlike the legacy
        // mqc.vSpent source it is per-ConnectBlock-lifetime (already restricted to this block, no
        // cumulative prior-block spends) so no position filter is needed. This branch performs ZERO
        // legacy vSpent / txindex reads. The
        // non-armed pilot/mirror instance (`-s16store3a` only, hardFail=false) keeps the legacy
        // mqc.vSpent source below byte-identical.
        if (v2View != NULL && v2View->armed())
        {
            for (std::map<cs::OutPoint, cs::Coin>::const_iterator it = v2View->consumed.begin();
                 it != v2View->consumed.end(); ++it)
                auth.spent.push_back(it->first);
        }
        else
        {
            // ---- legacy (non-V2) authority source, unchanged semantics ----
            std::vector<CDiskTxPos> blockPos;
            for (size_t ti = 0; ti < blk.vtx.size(); ++ti) {
                uint256 htx = blk.vtx[ti].GetHash();
                std::map<uint256,CTxIndex>::const_iterator hit = mqc.find(htx);
                if (hit != mqc.end())
                    blockPos.push_back(hit->second.pos);
            }
            for (std::map<uint256,CTxIndex>::const_iterator mi = mqc.begin(); mi != mqc.end(); ++mi) {
                const CTxIndex& ti = mi->second;
                for (size_t i = 0; i < ti.vSpent.size(); ++i) {
                    if (ti.vSpent[i].IsNull()) continue;
                    bool inThisBlock = false;
                    for (size_t b = 0; b < blockPos.size(); ++b)
                        if (ti.vSpent[i] == blockPos[b]) { inThisBlock = true; break; }
                    if (!inThisBlock) continue;   // prior-block spend -> NOT a current-block spend
                    cs::OutPoint op; memcpy(op.txid.data(), mi->first.begin(), 32); op.n = (uint32_t)i;
                    auth.spent.push_back(op);
                }
            }
        }
        std::vector<cs::OutPoint> dsOnly, asOnly;
        cs::authoritySpendDiff(d, auth, &dsOnly, &asOnly);
        if (!dsOnly.empty() || !asOnly.empty()) {
            // STRICT divergence (either direction) => Store3A is NOT synchronized with the
            // authoritative block. FAIL-CLOSED: do not publish an invalid Delta; mark the
            // observer ERROR/NEEDS_RECOVERY and stop publishing subsequent blocks.
            st.mismatch++; st.needsRecovery = true; st.lastHeight = pindex->nHeight;
            st.lastAuthorityMismatch = !dsOnly.empty()
                ? "current-block authority lacks a Store3A-Delta spend (surplus in Delta)"
                : "current-block authority has a spend absent from Store3A-Delta (dropped)";
            printf("S1.7G_AUTHFAIL h=%d surpluses=%zu dropped=%zu needsRecovery=true (Delta NOT published; observer ERROR/NEEDS_RECOVERY)\n",
                   (int)pindex->nHeight, (size_t)dsOnly.size(), (size_t)asOnly.size());
            return;
        }
    }

    cs::Hash bh; memcpy(bh.data(), pindex->GetBlockHash().begin(), 32);
    if (st.batchSize > 1) {
        // S2.1: apply now, become durable at the boundary. The delta is already applied to the
        // store's CoW pages, so the NEXT block in the batch reads the coins this one created.
        cs::store3a::CommitStore3A::BatchBlock bb;
        bb.d = d; bb.blockHash = bh; bb.height = pindex->nHeight;
        // Apply NOW (no barrier): the next block in the batch must read the coins this one created.
        // core durability order: publish the PREVIOUS batch BEFORE this block is
        // applied, so Store3A never becomes durable at a height whose mutable-tip
        // publication has not happened yet. The tip for height H is published in
        // AddToBlockIndex(H) after ConnectBlock(H) returns; flushing H inside
        // ConnectBlock(H) kept the store exactly one block AHEAD of the block index
        // for the duration of the call, and a crash in that window left a store
        // whose tip is not in the block index -- which the startup reconcile
        // refuses (the node could not start).
        if (st.pending.size() >= st.batchSize && !st.FlushPending()) {
            ++st.fails; st.needsRecovery = true;   // a failed batch publish is fatal for the observer
            if (st.lastOpError.empty()) st.lastOpError = "batch publish failed";
            st.lastHeight = pindex->nHeight; return;
        }
        cs::ChainError ae;
        if (!st.store->applyBatchBlock(d, &ae)) {
            ++st.fails; st.needsRecovery = true;
            st.lastOpError = ae.str(); st.lastHeight = pindex->nHeight; return;
        }
        st.pending.push_back(bb);
        ++st.published; st.lastOps = d.ops.size(); st.lastHeight = pindex->nHeight;
        return;
    }
    cs::ChainError pe;
    if (!st.store->publish(d, bh, pindex->nHeight, &pe)) {
        ++st.fails; st.needsRecovery = true;   // publish/open/disconnect/position inconsistency
        st.lastOpError = pe.str(); st.lastHeight = pindex->nHeight; return;
    }
    ++st.published; st.lastOps = d.ops.size(); st.lastHeight = pindex->nHeight;
}

// S2.1: publish the accumulated batch. Called at the batch boundary, at the end of a bulk import,
// before a reorg disconnect and at shutdown, so nothing is ever left uncommitted on a clean stop.
bool s16::ChainObserveState::FlushPending()
{
    if (pending.empty()) return true;
    if (!store || !store->opened()) { lastOpError = "flush: store is not open"; pending.clear(); return false; }
    if (blockacctrace::Enabled()) blockacctrace::SetStage(6);
    // BOUNDED DURABILITY BARRIER. One barrier over the whole batch pays the
    // write+fsync of every undo record in it while the caller holds cs_main, so
    // the stall window grows with batchSize. batchChunk caps how many blocks one
    // barrier may cover, keeping the ordering and the all-or-nothing contract
    // per barrier; a crash between chunks leaves the store at a chunk boundary,
    // which startup reconciles exactly as it already does for a batch boundary.
    size_t off = 0;
    while (off < pending.size())
    {
        const size_t left = pending.size() - off;
        const size_t take = (batchChunk == 0 || batchChunk >= left) ? left : batchChunk;
        std::vector<cs::store3a::CommitStore3A::BatchBlock> chunk(
            pending.begin() + off, pending.begin() + off + take);
        cs::ChainError e;
        if (!store->publishBatch(chunk, &e)) {
            lastOpError = e.str();
            pending.clear();          // the store requires a reopen; keeping them would be misleading
            return false;
        }
        ++batchFlushes; batchBlocks += (uint64_t)take; lastFlushedHeight = chunk.back().height;
        off += take;
    }
    pending.clear();
    return true;
}

// S2.1 replay/unwind block resolution.
//
// The authoritative V2 domain is a BY-VALUE block index: mapBlockIndex is empty
// and the materialized CBlockIndex projection is bounded to a retained window
// (BlockIndexAuthoritativeLive::PublishAuthoritativeBestTip stops after
// `horizon` records, and CBlockIndex::GetAncestor reports NULL below that
// floor -- see blockindex_authoritative_live_tests "GetAncestor exact
// in-window, NULL below the floor"). Reconciling a Store3A that fell behind the
// chain by MORE than that window therefore cannot use the pprev walk: the walk
// bottoms out and the node refuses to start with "block index has no ancestor
// at h=...". That is exactly the state a deep invalidate/reconsider leaves
// behind (the store unwind is durable before the single tip commit, so a crash
// or a failed forward replay leaves the store thousands of blocks behind).
//
// The ACTIVE block is resolved BY VALUE at the requested height instead, which
// is the same authority the consensus read paths use and is independent of
// residency. Legacy (non-authoritative) operation keeps the pprev walk.
static bool s16_ResolveReplayBlock(int32_t height, uint256* outHash, CBlock* outBlock,
                                   std::string* err, uint32_t* outFile = NULL,
                                   uint32_t* outBlockPos = NULL)
{
    if (outHash == NULL || outBlock == NULL) return false;
    if (g_fAuthoritativeStartup)
    {
        BlockIndexSnapshot snap;
        std::string rerr;
        const AuthoritativeBlockResolutionResult res =
            AuthoritativeGetActiveSnapshotByHeightR((int)height, &snap, &rerr);
        if (res != AUTHORITATIVE_BLOCK_FOUND || !snap.found || snap.height != height)
        {
            if (err) *err = strprintf("authoritative replay resolve failed at h=%d (%s)",
                                      (int)height,
                                      rerr.empty() ? "no active block at this height" : rerr.c_str());
            return false;
        }
        if (!outBlock->ReadFromDisk(snap.nFile, snap.nBlockPos, true))
        {
            if (err) *err = strprintf("cannot read the active block %s at h=%d (file=%u pos=%u)",
                                      snap.hash.GetHex().c_str(), (int)height,
                                      (unsigned)snap.nFile, (unsigned)snap.nBlockPos);
            return false;
        }
        if (outBlock->GetHash() != snap.hash)
        {
            if (err) *err = strprintf("active block hash mismatch at h=%d (index=%s read=%s)",
                                      (int)height, snap.hash.GetHex().c_str(),
                                      outBlock->GetHash().GetHex().c_str());
            return false;
        }
        *outHash = snap.hash;
        if (outFile) *outFile = (uint32_t)snap.nFile;
        if (outBlockPos) *outBlockPos = (uint32_t)snap.nBlockPos;
        return true;
    }
    CBlockIndex* bi = pindexBest->GetAncestor(height);
    if (bi == NULL) { if (err) *err = strprintf("block index has no ancestor at h=%d", (int)height); return false; }
    if (!outBlock->ReadFromDisk(bi))
    {
        if (err) *err = strprintf("cannot read block %s at h=%d", bi->GetBlockHash().GetHex(), (int)height);
        return false;
    }
    *outHash = bi->GetBlockHash();
    if (outFile) *outFile = (uint32_t)bi->nFile;
    if (outBlockPos) *outBlockPos = (uint32_t)bi->nBlockPos;
    return true;
}

// S2.1 unwind parent resolution. The store-ahead unwind needs the parent hash of
// the store's tip block. Same reasoning as above: resolve the RECORD by value
// (tail records first, immutable generation on a genuine tail miss) instead of
// through the empty mapBlockIndex / bounded pprev projection.
static bool s16_ResolveReplayParent(const uint256& hash, int32_t height,
                                    uint256* outParentHash, std::string* err)
{
    if (outParentHash == NULL) return false;
    if (g_fAuthoritativeStartup)
    {
        BlockIndexSnapshot snap;
        std::string rerr;
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        const BlockIndexHotStatus st = (live != NULL && live->IsOpen())
            ? live->ResolveBlockSnapshot(hash, &snap, &rerr)
            : BlockIndexHotStatus::AUTHORITY_MISSING;
        if (st != BlockIndexHotStatus::OK || !snap.found)
        {
            std::string berr;
            if (!ResolveAuthoritativeBlockSnapshot(hash, &snap, &berr) || !snap.found)
            {
                if (err) *err = strprintf("store tip %s at h=%d cannot be resolved by value (%s)",
                                          hash.GetHex().c_str(), (int)height,
                                          !rerr.empty() ? rerr.c_str() : berr.c_str());
                return false;
            }
        }
        if (snap.height != height)
        {
            if (err) *err = strprintf("store tip %s resolved at h=%d, not at the store height h=%d",
                                      hash.GetHex().c_str(), (int)snap.height, (int)height);
            return false;
        }
        if (snap.hashPrev == uint256(0)) { if (err) *err = "cannot unwind the genesis block"; return false; }
        *outParentHash = snap.hashPrev;
        return true;
    }
    std::map<uint256, CBlockIndex*>::iterator it = mapBlockIndex.find(hash);
    if (it == mapBlockIndex.end()) {
        if (err) *err = strprintf("store tip %s at h=%d is not in the block index", hash.GetHex().c_str(), (int)height);
        return false;
    }
    CBlockIndex* bi = it->second;
    if (bi->pprev == NULL) { if (err) *err = "cannot unwind the genesis block"; return false; }
    *outParentHash = bi->pprev->GetBlockHash();
    return true;
}

// S2.1: crash reconciliation between the loaded chain and the store.
bool s16::ReconcileStore3AToChain(cs::store3a::CommitStore3A* store, std::string* err)
{
    if (err) err->clear();
    if (store == NULL || !store->opened()) { if (err) *err = "store is not open"; return false; }
    if (pindexBest == NULL) { if (err) *err = "no best chain loaded"; return false; }
    // The chain side of the reconciliation is the AUTHORITATIVE active tip, never
    // the transient CBlockIndex projection: the projection is materialized FROM
    // the tip, so a reconcile decision taken against it would compare the store
    // with a derivative instead of with the owner.
    int32_t chainH = pindexBest->nHeight;
    uint256 chainTip = pindexBest->GetBlockHash();
    if (g_fAuthoritativeStartup)
    {
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        const BlockIndexTipAuthority* tipAuth = (live != NULL && live->IsOpen()) ? live->TipAuthority() : NULL;
        if (tipAuth == NULL) { if (err) *err = "authoritative tip authority absent"; return false; }
        const BlockIndexCommittedTipSnapshot cts = tipAuth->CommittedTipSnapshot();
        if (!cts.valid)
        {
            // Genesis window: no logical (post-base) tip is published yet, so the
            // authoritative identity IS the immutable BASE tip. This is the
            // authority's own rule (the same one the extension decision and the
            // four-source check use), not a legacy fallback: the store born-commit
            // at the base tip is the correct state and must reconcile as a no-op.
            const uint256 baseHash = tipAuth->BaseTipHash();
            const int32_t baseHeight = AuthoritativeBaseTipHeight();
            if (baseHash == uint256(0))
            { if (err) *err = "authoritative base tip unavailable"; return false; }
            chainH = baseHeight;
            chainTip = baseHash;
        }
        else
        {
            chainH = cts.tipHeight;
            chainTip = cts.tipHash;
        }
    }
    int32_t sh = store->tipHeight();
    if (sh == chainH) {
        uint256 th; memcpy(th.begin(), store->tipHash().data(), 32);
        if (th == chainTip) return true;
    }
    // A) store AHEAD of the chain (the chain lost its last blocks): unwind with the undo log.
    while (sh > chainH) {
        uint256 bhash; memcpy(bhash.begin(), store->tipHash().data(), 32);
        uint256 bparent;
        if (!s16_ResolveReplayParent(bhash, sh, &bparent, err)) return false;
        cs::Hash bh, ph;
        memcpy(bh.data(), bhash.begin(), 32);
        memcpy(ph.data(), bparent.begin(), 32);
        cs::ChainError se;
        if (!store->disconnect(bh, ph, &se)) { if (err) *err = "disconnect h=" + strprintf("%d", (int)sh) + ": " + se.str().c_str(); return false; }
        printf("S2.1 store reconcile: unwound block %s (h=%d) absent from the chain\n", bhash.GetHex().c_str(), (int)sh);
        sh = store->tipHeight();
    }
    // A2) ATOMIC-REORG (S1-d): BRANCH-ALIGNMENT UNWIND.
    // The atomic C publication can leave Store3A on the OLD branch (a crash after
    // ReorgActiveTo committed the new branch, before/during the A-phase). The old
    // branch's own height may be equal to or below the committed tip, so the
    // existing "store ahead" unwind does not fire and a forward replay would be a
    // BRANCH SPLICE (correctly refused by the contiguity gate below, which would
    // then leave the node unstartable). Recovery must therefore unwind the store
    // along its OWN undo log until its tip is a genuine PREFIX of the committed
    // active chain, and only then replay forward. Deterministic and idempotent;
    // bounded by the undo horizon (a miss fails closed — never a silent splice).
    {
        long long guard = 0;
        const long long guardMax = (long long)chainH + 1048576;   // hard bound: one step per height + slack
        while (sh >= 0 && guard++ < guardMax)
        {
            // The committed chain is resolved BY VALUE FIRST: it may exceed
            // mapBlockIndex residency (bounded hot cache), so a projection-only
            // resolver could answer "not resolved" for a height whose committed
            // block is perfectly valid — treating that as a foreign-branch
            // divergence would unwind the store toward genesis and fail the
            // whole recovery (observed: store tip at h=0 with genesis retired).
            uint256 committedAt(0);
            bool have = false;
            {
                BlockIndexSnapshot csnap; std::string cerr2;
                if (AuthoritativeGetActiveSnapshotByHeightR((int)sh, &csnap, &cerr2) == AUTHORITATIVE_BLOCK_FOUND &&
                    csnap.found && csnap.height == (int)sh)
                {
                    committedAt = csnap.hash;
                    have = true;
                }
            }
            if (!have)
            {
                // Legacy projection resolver (non-authoritative arm only): the
                // in-memory best chain IS the active chain when the authoritative
                // resolver could not answer it.
                for (CBlockIndex* p = pindexBest; p != NULL; p = p->pprev)
                {
                    if (p->nHeight == sh) { committedAt = p->GetBlockHash(); have = true; break; }
                    if (p->nHeight < sh) break;
                }
            }
            if (!have)
            {
                // No source could resolve this committed height — never call
                // this an unwind signal (fail closed, keep the store exactly
                // where it is).
                if (err) *err = strprintf("branch alignment: committed height %d not resolvable by value or projection (fail closed)",
                                          (int)sh);
                return false;
            }
            uint256 stNow; memcpy(stNow.begin(), store->tipHash().data(), 32);
            if (committedAt == stNow)
                break;   // the store tip IS a prefix of the committed chain
            uint256 bparent;
            if (!s16_ResolveReplayParent(stNow, sh, &bparent, err))
                return false;
            cs::Hash bh, ph;
            memcpy(bh.data(), stNow.begin(), 32);
            memcpy(ph.data(), bparent.begin(), 32);
            cs::ChainError se;
            if (!store->disconnect(bh, ph, &se))
            {
                if (err) *err = strprintf("branch unwind at h=%d: %s (store tip is not on the committed chain and the undo log cannot reach a common prefix — fail closed)",
                                          (int)sh, se.str().c_str());
                return false;
            }
            printf("S2.1 store reconcile: branch unwind %s (h=%d) — store tip is not on the committed chain\n",
                   stNow.GetHex().c_str(), (int)sh);
            fflush(stdout);
            sh = store->tipHeight();
        }
        if (guard >= guardMax)
        {
            if (err) *err = "branch unwind exceeded its bound (fail closed)";
            return false;
        }
    }

    // B) store BEHIND the chain (a crash inside a batch): replay the already-validated blocks.
    if (sh < chainH) {
        // C4: the replay below is the only writer that can restore TX-LOC entries for a block
        // that was committed to BI-V2 but never connected (crash between commit and apply).
        // The locator is therefore opened HERE, before the replay, rather than later in init:
        // a restart must repair the index instead of silently leaving it behind.
        if (!txloc::g_txloc.opened())
        {
            txloc::ChainError te; bool created = false;
            const fs::path txlocDir = GetDataDir() / "chainstate" / "txloc";
            if (!txloc::g_txloc.openDir(txlocDir.string(), &created, &te))
            { if (err) *err = std::string("txloc open before replay: ") + te.str(); return false; }
            printf("TX-LOC: %s location index at %s before store replay (%llu merged records)\n",
                   created ? "created new" : "reopened", txlocDir.string().c_str(),
                   (unsigned long long)txloc::g_txloc.count());
            fflush(stdout);
        }
        // core S5: an EMPTY store (tip < 0) is replayed from height 1. Genesis is never a UTXO
        // event in this model (its outputs are the initial supply, spent only by later blocks) and
        // it has no block file to read, so starting at height 0 failed with "cannot read block at
        // h=0" -- which is exactly why an empty store could never be reconciled after a crash that
        // rolled the store back to generation 0.
        const int32_t from = (sh < 0) ? 1 : sh + 1;
        std::vector<cs::store3a::CommitStore3A::BatchBlock> batch;
        const size_t kReplayBatch = 2000;
        s16_ReplayOverlay overlay;   // prevouts created inside this window
        uint256 prevApplied;
        bool havePrev = (sh >= 0);
        if (havePrev) memcpy(prevApplied.begin(), store->tipHash().data(), 32);
        for (int32_t h = from; h <= chainH; ++h) {
            uint256 bhash;
            CBlock blk;
            uint32_t nBlkFile = 0, nBlkPos = 0;
            if (!s16_ResolveReplayBlock(h, &bhash, &blk, err, &nBlkFile, &nBlkPos))
                return false;
            // Contiguity gate: a replay is only valid as a strict extension of the
            // store's current tip. A resolver that answered a different branch (or a
            // torn read) must never be applied as a UTXO delta.
            if (havePrev && blk.hashPrevBlock != prevApplied) {
                if (err) *err = strprintf("replay discontinuity at h=%d: store tip %s is not the parent of %s",
                                          (int)h, prevApplied.GetHex().c_str(), bhash.GetHex().c_str());
                return false;
            }
            prevApplied = bhash; havePrev = true;
            cs::Delta d; cs::ChainError de;
            if (!s16_BuildDeltaForBlock(blk, h, store, &d, &de, &overlay)) {
                if (err) *err = strprintf("delta at h=%d: %s", (int)h, de.str().c_str());
                return false;
            }
            for (size_t ti = 0; ti < blk.vtx.size(); ++ti) {
                s16_ReplayCoin rc; rc.tx = blk.vtx[ti]; rc.height = h;
                overlay[blk.vtx[ti].GetHash()] = rc;
            }
            // C4: TX-LOC feed. A crash between the V2 commit and the Store3A apply leaves the
            // block committed but never connected, so this replay is the ONLY place that can
            // restore its TX-LOC entries. Same locator arithmetic as ConnectBlock: the first
            // tx offset inside the block, then cumulative serialized tx sizes. add() is
            // keep-first, so replaying again after another crash is idempotent.
            if (txloc::g_txloc.opened())
            {
                txloc::ChainError txe;
                uint32_t nTxPos = nBlkPos + ::GetSerializeSize(CBlock(), SER_DISK, CLIENT_VERSION)
                                - (2 * GetSizeOfCompactSize(0)) + GetSizeOfCompactSize(blk.vtx.size());
                for (size_t ti = 0; ti < blk.vtx.size(); ++ti)
                {
                    const CTransaction& tx = blk.vtx[ti];
                    cs::Hash th; memcpy(th.data(), tx.GetHash().begin(), 32);
                    txloc::Loc tl; tl.nFile = nBlkFile; tl.nBlockPos = nBlkPos;
                    tl.nTxPos = nTxPos; tl.nHeight = h;
                    if (!txloc::g_txloc.add(th.data(), tl, &txe))
                    {
                        if (err) *err = strprintf("txloc replay at h=%d: %s", (int)h, txe.str().c_str());
                        return false;
                    }
                    nTxPos += ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);
                }
            }
            cs::store3a::CommitStore3A::BatchBlock bb;
            bb.d = d; bb.height = h;
            memcpy(bb.blockHash.data(), bhash.begin(), 32);
            batch.push_back(bb);
            if (batch.size() >= kReplayBatch) {
                cs::ChainError pe;
                if (!store->publishBatch(batch, &pe)) { if (err) *err = strprintf("replay publish at h=%d: %s", (int)h, pe.str().c_str()); return false; }
                batch.clear();
                if (txloc::g_txloc.opened()) {
                    txloc::ChainError te;
                    if (!txloc::g_txloc.sync(&te)) { if (err) *err = std::string("txloc replay sync: ") + te.str(); return false; }
                }
            }
        }
        if (!batch.empty()) {
            cs::ChainError pe;
            if (!store->publishBatch(batch, &pe)) { if (err) *err = std::string("replay publish: ") + pe.str(); return false; }
        }
        if (txloc::g_txloc.opened()) {
            txloc::ChainError te;
            if (!txloc::g_txloc.sync(&te)) { if (err) *err = std::string("txloc replay sync: ") + te.str(); return false; }
        }
        printf("S2.1 store reconcile: replayed %d block(s) (%d..%d) to reach the chain tip\n",
               (int)(chainH - from + 1), (int)from, (int)chainH);
        fflush(stdout);
    }
    // C) final agreement -- never leave the caller with a silently divergent store.
    uint256 th; memcpy(th.begin(), store->tipHash().data(), 32);
    if (store->tipHeight() != chainH || th != chainTip) {
        if (err) *err = strprintf("after reconcile store h=%d %s != chain h=%d %s",
                                  (int)store->tipHeight(), th.GetHex().c_str(), (int)chainH, chainTip.GetHex().c_str());
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// S2.0-M1: Store3A-AUTHORITATIVE TRANSPARENT-INPUT EXISTENCE GATE.
//
// In the armed V2 instance every transparent spend prevout must exist as an unspent
// coin in the authoritative Store3A (or be created earlier in this same block). A spend
// of a coin Store3A does not hold is REFUSED (fail-closed) and is NEVER resolved from the
// legacy txindex: missing UTXO in Store3A is a consensus error by the V2 authority.
// Built on the battle-tested observeDelta adapter (intra-block visibility, maturity/BIP30
// posture, fail-closed on an unobservable external prevout). This is the first increment
// (input EXISTENCE) of the zero-legacy consensus read-path cutover; value/script/maturity
// sourced from Store3A coins is the following increment (M2).
bool s16_StoreAuthoritativeInputGate(const CBlock& blk, int32_t height, std::string* reason)
{
    s16::ChainObserveState& st = s16::g_chainObserve;
    if (!st.enabled || !st.hardFail || !st.store || !st.store->opened())
        return true;   // not the armed authoritative V2 instance

    cs::ObservedBlock ob;
    ob.height = height;
    ob.txs.reserve(blk.vtx.size());
    for (size_t ti = 0; ti < blk.vtx.size(); ++ti) {
        const CTransaction& tx = blk.vtx[ti];
        cs::ObservedTx o;
        memcpy(o.txid.data(), tx.GetHash().begin(), 32);
        o.coinbase  = tx.IsCoinBase();
        o.coinstake = tx.IsCoinStake();
        o.nTime     = tx.nTime;   // S2.0-M2-c: carry into Store3A created coins (Coin.nTime)
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            const CTxIn& in = tx.vin[i];
            cs::OutPoint p;
            memcpy(p.txid.data(), in.prevout.hash.begin(), 32);
            p.n = in.prevout.n;
            o.vin.push_back(p);
        }
        for (size_t j = 0; j < tx.vout.size(); ++j) {
            const CTxOut& tv = tx.vout[j];
            cs::TxOut to;
            to.value = tv.nValue;
            to.script.assign(tv.scriptPubKey.begin(), tv.scriptPubKey.end());
            to.unspendable = tv.scriptPubKey.IsUnspendable();
            o.vout.push_back(to);
        }
        ob.txs.push_back(o);
    }

    cs::GetPrevCoinFn gp = [&st](const cs::OutPoint& k, cs::Coin* c)->bool {
        // ATOMIC-REORG (S1-d) ADAPTER: the M1 existence gate must check the
        // fork-state overlay first during a V-phase (Store3A still holds the
        // old-tip state). An overlay authority error is surfaced as a failed
        // lookup, which refuses the block (fail-closed) — the block cannot be
        // accepted on a misread authority either way.
        if (g_reorgBranchOverlay != NULL)
        {
            cs::ChainError oe;
            const int ov = g_reorgBranchOverlay->observed(k, c, &oe);
            return ov == 1;
        }
        bool found = false; cs::ChainError e;
        if (!st.store->get(k, c, &found, &e)) return false;
        return found;
    };
    cs::Delta d; cs::ChainError ce;
    if (!cs::observeDelta(ob, gp, &d, &ce)) {
        st.needsRecovery = true; ++st.fails;
        st.lastOpError = ce.str(); st.lastHeight = height;
        if (reason) *reason = ce.str();
        return false;   // spends a coin Store3A does not hold: REFUSE, no legacy read
    }
    return true;
}

// -----------------------------------------------------------------------------
// S2.0-M2b: Store3A-backed V2 transparent-input view. The `s16_V2InputView` struct is defined just
// before CTransaction::ConnectInputs (it must be a complete type there). This helper simply reports
// whether the armed authoritative V2 instance is active -- identical to the M1/M2a gating condition.
static inline bool s16_V2Armed()
{
    return s16::g_chainObserve.enabled && s16::g_chainObserve.hardFail &&
           s16::g_chainObserve.store && s16::g_chainObserve.store->opened();
}

// -----------------------------------------------------------------------------
// V2 MS-FIX3 PHASE 1 (reorg-connect supply trail): per-height ConnectBlock
// accounting {nMoneySupply, nMint, nFees, nAmountBurned} captured for the
// CURRENT reorg connect loop and consumed by PublishAuthoritativeLiveTailCutover
// to (a) override the materialized connect-suffix values and (b) arm the
// publication-time supply-invariant gate (BlockIndexTipAuthority::ReorgActiveTo).
// Written ONLY while g_reorgConnectTrailArmed (armed by ReorganizeAtomic around its
// connect loop exactly as this map's lifetime always was: cleared at reorg
// start, consumed after the successfu cutover publish), so ordinary forward
// ConnectBlock calls never grow the map. Reorg/connect runs under cs_main
// (single-threaded), no separate lock, no lock-order change.
static std::map<int32_t, BlockIndexConnectSupplyEntry> g_reorgConnectSupply;
static bool g_reorgConnectTrailArmed = false;

// V2 MS-FIX2 CONNECT PARENT CARRY (extracted so tests can exercise the exact
// carry path ResolveConnectParentSupplyContract): resolves the cumulative
// nMoneySupply ConnectBlock must base a non-genesis block's own accumulator on.
//
// MS-ANCHOR (2026-11-08): the accumulator is NOT inherited from in-memory index
// state any more. The pre-fix contract trusted `pprev->nMoneySupply`
// unconditionally, which is the recurring source of the money-supply re-base
// defect: ANY in-memory parent object whose accumulator was never initialized
// (a never-connected side object, an operation-scoped materialized twin, a
// duplicate object for the same hash left over from an earlier accept) yields a
// silent re-base to that object's value -- observed on mainnet as a 11,073,709.42
// INN parent followed by a 0.20000000 INN child, with the parent's PERSISTED
// record still correct. The invariant gate cannot see it: the poisoned chain is
// internally consistent.
//
// Contract now:
//   * pprev is a VERIFIED CARRY SOURCE only when its accumulator was itself
//     obtained from the authoritative record or from a connect against one
//     (CBlockIndex::nSupplyAuthority). Then its value is used with O(1) cost
//     (the forward-sync fast path stays free of any store read).
//   * otherwise the parent's cumulative supply is resolved BY VALUE from the
//     persisted authoritative record (pointer-free identity: pprev hash, else
//     hashPrevStable) and the record WINS over any in-memory value (a stale or
//     never-connected twin can therefore no longer re-base the accumulator); the
//     disagreement is logged as SUPPLY_CARRY_STALE_OBJECT evidence.
//   * legacy/non-authoritative mode keeps the historical semantics verbatim.
// FAILS CLOSED (returns false with outErr set) whenever no authoritative
// ancestor snapshot can be resolved for a released edge with a parent identity,
// or when an armed-V2 non-genesis released edge carries NO parent identity at
// all. Returns true with outSupply = 0 only for legacy mode or an identity-less
// released edge that is NOT armed-V2 (unchanged legacy semantics).
static bool ConnectBlockResolveParentSupply(CBlockIndex* pindex,
                                            int64_t& outSupply,
                                            std::string& outErr)
{
    outSupply = 0;
    outErr.clear();
    if (pindex->nHeight <= 0)
        return true; // genesis: no parent
    if (!g_fAuthoritativeStartup)
    {
        // Legacy mode keeps its previous semantics (no V2 authority to consult).
        if (pindex->pprev != NULL)
            outSupply = pindex->pprev->nMoneySupply;
        return true;
    }
    // Fast path: a parent object whose accumulator came from the authoritative
    // record (or from a connect against one) is a legitimate carry source.
    if (pindex->pprev != NULL && pindex->pprev->nSupplyAuthority)
    {
        outSupply = pindex->pprev->nMoneySupply;
        return true;
    }
    // Resolve by value. The identity must NOT depend on the in-memory edge.
    uint256 parentHash(0);
    if (pindex->pprev != NULL && pindex->pprev->phashBlock != NULL)
        parentHash = pindex->pprev->GetBlockHash();
    else if (pindex->hashPrevStable != uint256(0))
        parentHash = pindex->hashPrevStable;
    if (parentHash == uint256(0))
    {
        if (pindex->pprev != NULL)
        {
            // Non-authoritative synthetic parent object (no stable identity):
            // only the harness builds these; keep the historical value contract.
            outSupply = pindex->pprev->nMoneySupply;
            return true;
        }
        outErr = "released-edge reconnect without parent identity (hashPrevStable missing); refusing to re-base the money supply";
        return false;
    }
    BlockIndexAuthoritativeLive* msLive = GetAuthoritativeLiveAuthority();
    std::string msParentErr;
    BlockIndexSnapshot msParentSnap;
    if (msLive == NULL || !msLive->IsOpen() ||
        msLive->ResolveBlockSnapshot(parentHash, &msParentSnap, &msParentErr)
            != BlockIndexHotStatus::OK || !msParentSnap.found)
    {
        outErr = msParentErr.empty()
                     ? "authoritative live authority unavailable"
                     : msParentErr;
        return false;
    }
    if (pindex->pprev != NULL && pindex->pprev->nMoneySupply != msParentSnap.nMoneySupply)
    {
        // An UNVERIFIED resident object (never connected / stale twin) carried a
        // different accumulator. It is not a carry source by contract, so the
        // authoritative record WINS; the disagreement is logged as evidence of a
        // stale/duplicate in-memory index object (the historical re-base source).
        LogPrintf("SUPPLY_CARRY_STALE_OBJECT ignored in-memory=%lld authoritative=%lld hash=%s height=%d\n",
                  (long long)pindex->pprev->nMoneySupply,
                  (long long)msParentSnap.nMoneySupply,
                  parentHash.ToString().substr(0, 20).c_str(),
                  (int)msParentSnap.height);
    }
    outSupply = msParentSnap.nMoneySupply;
    return true;
}

// Test seam: expose the exact carry contract used by ConnectBlock (declared
// main.h; see supply_invariant tests).
bool ResolveConnectParentSupplyForTesting(CBlockIndex* pindex,
                                          int64_t& outSupply,
                                          std::string& outErr)
{
    return ConnectBlockResolveParentSupply(pindex, outSupply, outErr);
}

// ---------------------------------------------------------------------------
// MS-ANCHOR: absolute money-supply verification against the independent anchor
// table (supply_anchor.h). This is ACCOUNTING ONLY -- it never participates in
// block acceptance, validation or consensus, and it never mutates the store.
//
// The per-block identity (supply(h) == supply(h-1) + mint - fees - burned) is
// satisfied by ANY consistently re-based chain, so it cannot detect an already
// poisoned accumulator. The anchors are satoshi-exact cumulative supplies
// derived from the chain's OWN block bytes, so a disagreement proves that the
// persisted accumulator has diverged from the chain it describes.
//
// An anchor applies only when the ACTIVE chain still carries its canonical
// block hash at that height; a legitimate reorganisation makes it INAPPLICABLE
// (we fall back to the next lower anchor) instead of raising a false alarm.
// ---------------------------------------------------------------------------
static bool MSResolveActiveByHeight(int32_t height, BlockIndexSnapshot* out,
                                    std::string* error)
{
    BlockIndexManagerStatus st = GetBlockIndexManager().GetActiveByHeight(height, out, error);
    if (st != BLOCK_INDEX_MANAGER_OK)
    {
        if (error && error->empty())
            *error = strprintf("block index manager: active height %d unavailable", height);
        return false;
    }
    return out != NULL && out->found;
}

bool VerifyMoneySupplyAnchorsWithResolver(int32_t tipHeight,
                                          MoneySupplyAnchorResolver resolver,
                                          std::string* detail)
{
    if (resolver == NULL)
        resolver = MSResolveActiveByHeight;
    const MoneySupplyAnchor* anchor = FindMoneySupplyAnchorAtOrBelow(tipHeight);
    std::string skipped;
    while (anchor != NULL)
    {
        BlockIndexSnapshot snap;
        std::string err;
        if (!resolver(anchor->height, &snap, &err))
        {
            const std::string msg = strprintf(
                "money-supply anchor at height %d cannot be read (%s): supply stays UNVERIFIED",
                anchor->height, err.empty() ? "active record unavailable" : err.c_str());
            // A READ failure is not proof of divergence: publish a distinct state so
            // an operator can tell "could not read" from "the data disagrees".
            SetMoneySupplyVerification(MONEY_SUPPLY_UNREADABLE, msg);
            if (detail) *detail = msg;
            LogPrintf("SUPPLY_ANCHOR_UNRESOLVED height=%d detail=%s\n",
                      anchor->height, err.c_str());
            return false;
        }
        if (snap.hash.ToString() != anchor->hashHex)
        {
            // The active chain carries a different block at this height (a
            // legitimate reorganisation): the anchor does not describe it.
            if (!skipped.empty()) skipped += "; ";
            skipped += strprintf("height %d reorganized (%s)", anchor->height,
                                 snap.hash.ToString().substr(0, 16).c_str());
            anchor = FindMoneySupplyAnchorBelow(anchor->height);
            continue;
        }
        if (snap.nMoneySupply != anchor->supply)
        {
            const std::string msg = strprintf(
                "MONEY SUPPLY UNVERIFIED: active record at height %d (%s) carries %s INN but the "
                "independent block-data anchor requires %s INN (difference %s INN). The persisted "
                "supply accumulator has diverged from the chain and must be rebuilt before this "
                "value may be reported as valid.",
                anchor->height, anchor->hashHex, FormatMoney(snap.nMoneySupply).c_str(),
                FormatMoney(anchor->supply).c_str(),
                FormatMoney(snap.nMoneySupply - anchor->supply).c_str());
            SetMoneySupplyVerification(MONEY_SUPPLY_VIOLATION, msg);
            if (detail) *detail = msg;
            LogPrintf("SUPPLY_ANCHOR_VIOLATION height=%d hash=%s recorded=%lld expected=%lld "
                      "delta=%lld source=independent_block_data_anchor\n",
                      anchor->height, anchor->hashHex,
                      (long long)snap.nMoneySupply, (long long)anchor->supply,
                      (long long)(snap.nMoneySupply - anchor->supply));
            return false;
        }
        // The anchor record matched, but that alone does not prove the CURRENT
        // value: a rebase AFTER the anchor height leaves the anchor intact and
        // every later invariant self-consistent (observed on a remote node whose
        // anchor matched while its tip reported ~15.8k INN instead of ~11.1M).
        // Check the tip against a generous plausibility bound of growth from the
        // anchor. This is accounting-only, never consensus.
        if (tipHeight > anchor->height)
        {
            BlockIndexSnapshot tipSnap;
            std::string tipErr;
            if (!resolver(tipHeight, &tipSnap, &tipErr))
            {
                const std::string tmsg = strprintf(
                    "money-supply tip record at height %d cannot be read (%s): supply stays UNVERIFIED",
                    tipHeight, tipErr.empty() ? "active record unavailable" : tipErr.c_str());
                SetMoneySupplyVerification(MONEY_SUPPLY_UNREADABLE, tmsg);
                if (detail) *detail = tmsg;
                LogPrintf("SUPPLY_TIP_UNRESOLVED height=%d detail=%s\n",
                          tipHeight, tipErr.c_str());
                return false;
            }
            const int64_t nSpan = (int64_t)tipHeight - (int64_t)anchor->height;
            const __int128 delta = (__int128)tipSnap.nMoneySupply - (__int128)anchor->supply;
            const __int128 kMaxGrowth = (__int128)nSpan * (__int128)(1000 * COIN);
            if (delta < -(__int128)COIN || delta > kMaxGrowth)
            {
                const std::string msg = strprintf(
                    "MONEY SUPPLY UNVERIFIED: anchor at height %d matches (%s INN) but the active tip at "
                    "height %d carries %s INN (difference %s INN over %lld blocks) -- outside the "
                    "plausible growth range from the anchor. The persisted supply accumulator has "
                    "diverged from the chain and must be rebuilt before this value may be reported "
                    "as valid.",
                    anchor->height, FormatMoney(anchor->supply).c_str(), tipHeight,
                    FormatMoney(tipSnap.nMoneySupply).c_str(),
                    FormatMoney(tipSnap.nMoneySupply - anchor->supply).c_str(), (long long)nSpan);
                SetMoneySupplyVerification(MONEY_SUPPLY_VIOLATION, msg);
                if (detail) *detail = msg;
                LogPrintf("SUPPLY_TIP_INVARIANT_VIOLATION tip_height=%d tip_recorded=%lld "
                          "anchor_height=%d anchor_expected=%lld delta=%lld span=%lld\n",
                          tipHeight, (long long)tipSnap.nMoneySupply, anchor->height,
                          (long long)anchor->supply,
                          (long long)(tipSnap.nMoneySupply - anchor->supply), (long long)nSpan);
                return false;
            }
        }
        {
            std::string msg = strprintf("verified against independent anchor at height %d (%s): %s INN",
                                        anchor->height, anchor->hashHex,
                                        FormatMoney(anchor->supply).c_str());
            if (!skipped.empty()) msg += " [skipped: " + skipped + "]";
            SetMoneySupplyVerification(MONEY_SUPPLY_VERIFIED, msg);
            if (detail) *detail = msg;
            LogPrintf("SUPPLY_ANCHOR_VERIFIED height=%d hash=%s supply=%lld\n",
                      anchor->height, anchor->hashHex, (long long)anchor->supply);
            return true;
        }
    }
    const std::string msg = strprintf(
        "no applicable money-supply anchor at or below height %d: supply UNVERIFIED%s",
        tipHeight, skipped.empty() ? "" : (" (" + skipped + ")").c_str());
    SetMoneySupplyVerification(MONEY_SUPPLY_UNKNOWN, msg);
    if (detail) *detail = msg;
    return true;
}

bool VerifyMoneySupplyAnchors(int32_t tipHeight, std::string* detail)
{
    return VerifyMoneySupplyAnchorsWithResolver(tipHeight, NULL, detail);
}

// S1-b: pure supply identity check used by the index-first pre-commit gate.
//   supply(h) - supply(h-1) == mint(h) - fees(h) - burned(h)
// No consensus formula is changed here: these are exactly the values ConnectBlock
// already computes and persists. __int128 keeps the comparison overflow-safe.
bool CheckBlockSupplyInvariant(const CConnectSupplyAccounting& acc, int64_t nParentSupply, std::string* err)
{
    if (err) err->clear();
    if (acc.supply < 0)
    {
        if (err) *err = strprintf("money supply invariant violated: negative supply %lld", (long long)acc.supply);
        return false;
    }
    const __int128 expected = (__int128)nParentSupply + (__int128)acc.mint
                            - (__int128)acc.fees - (__int128)acc.burned;
    if (expected != (__int128)acc.supply)
    {
        if (err)
            *err = strprintf("money supply invariant violated: supply=%lld, expected=parent(%lld)+mint(%lld)-fees(%lld)-burned(%lld)=%lld",
                             (long long)acc.supply, (long long)nParentSupply, (long long)acc.mint,
                             (long long)acc.fees, (long long)acc.burned, (long long)expected);
        return false;
    }
    if (acc.supply < 0)
    {
        if (err) *err = strprintf("money supply invariant violated: negative supply %lld", (long long)acc.supply);
        return false;
    }
    return true;
}

bool CBlock::ConnectBlock(CBlockIndex* pindex, bool fJustCheck, CConnectSupplyAccounting* outAccounting)
{
    if (outAccounting) *outAccounting = CConnectSupplyAccounting();
    ibdactivepath::ActivePathTimer ibdConnectTimer(
        ibdactivepath::GetCounters().connectblock_us_total,
        ibdactivepath::GetCounters().connectblock_us_max,
        ibdactivepath::GetCounters().connectblock_count,
        "connectblock", pindex->nHeight);
    int64_t nConnectBlockStart = GetTimeMillis();
    int64_t nConnectCheckStart = GetTimeMillis();

    // Check it again in case a previous version let a bad block in, but skip BlockSig checking
    if (!CheckBlock(!fJustCheck, !fJustCheck, false))
        return false;
    int64_t nConnectCheckMs = GetTimeMillis() - nConnectCheckStart;



    // strict script verification post-fork
    unsigned int flags = SCRIPT_VERIFY_NONE;

    if (pindex->nHeight == 2080000 && GetHash() == uint256("0x000000001f9f67efdef5c02fc3da51f308011443c9e5dae6a79a11dba88525e8"))
        return DoS(100, error("ConnectBlock() : reject block from bad chain"));

    // Strict script verification after fork height
    if (pindex->nHeight >= FORK_HEIGHT_TIGHTER_DRIFT)
    {
        flags = MANDATORY_SCRIPT_VERIFY_FLAGS |
                SCRIPT_VERIFY_STRICTENC |
                SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    }

    //// issue here: it doesn't know the version
    unsigned int nTxPos;
    if (fJustCheck)
        // FetchInputs treats CDiskTxPos(1,1,1) as a special "refer to memorypool" indicator
        // Since we're just checking the block and not actually connecting it, it might not (and probably shouldn't) be on the disk to get the transaction from
        nTxPos = 1;
    else
        nTxPos = pindex->nBlockPos + ::GetSerializeSize(CBlock(), SER_DISK, CLIENT_VERSION) - (2 * GetSizeOfCompactSize(0)) + GetSizeOfCompactSize(vtx.size());

    map<uint256, CTxIndex> mapQueuedChanges;
    int64_t nFees = 0;
    int64_t nValueIn = 0;
    int64_t nValueOut = 0;
    int64_t nAmountBurned = 0;
    int64_t nStakeReward = 0;
    unsigned int nSigOps = 0;

    //DiskTxPos pos(pindex->GetBlockPos(), GetSizeOfCompactSize(vtx.size()));
    CDiskTxPos pos(pindex->nFile, pindex->nBlockPos, nTxPos);
    std::vector<std::pair<uint256, CDiskTxPos> > vPos;
    vPos.reserve(vtx.size());

    std::vector<CAmount> vFees (vtx.size(), 0);


    std::set<uint256> setBlockNullifiers;

    int64_t nTransparentValidateMicros = 0;
    unsigned int nTransparentValidateCount = 0;

    const bool fHRegActive = hreg::IsHRegRecognitionActive(pindex->nHeight);
    hreg::RegistryState hregShadowState;
    if (fHRegActive)
        hregShadowState = hreg::g_registry;

    // S2.0-M1: Store3A-authoritative transparent-input existence gate (V2 mode only).
    // Runs BEFORE any legacy input resolution so a spend of a coin Store3A does not hold
    // is refused here, never resolved from the legacy txindex.
    {
        std::string why;
        if (!s16_StoreAuthoritativeInputGate(*this, (int32_t)pindex->nHeight, &why))
            return error("ConnectBlock() : Store3A V2 AUTHORITATIVE input gate FAILED at height %d (%s) — refused, no legacy fallback",
                         (int)pindex->nHeight, why.c_str());
    }

    // S2.0-M2b: Store3A-backed transparent-input view for THIS block (V2 only). When armed,
    // ConnectInputs below validates every transparent coin from the store / intra-block view and
    // never from the legacy txindex. `created` grows as each tx connects (addTxOutputs below), so a
    // tx may only spend outputs of EARLIER in-block txs -- a same-block spend is depth 0 -> immaturity,
    // exactly as the legacy path behaves.
    s16_V2InputView v2View;
    if (s16_V2Armed())
        v2View.arm(s16::g_chainObserve.store, (int32_t)pindex->nHeight);

    for (CTransaction& tx : vtx)
    {
        //const CTransaction &tx = vtx[i];
        int64_t nTxValidateStart = GetTimeMicros();
        uint256 hashTx = tx.GetHash();

        // Do not allow blocks that contain transactions which 'overwrite' older transactions,
        // unless those are already completely spent.
        // If such overwrites are allowed, coinbases and transactions depending upon those
        // can be duplicated to remove the ability to spend the first instance -- even after
        // being sent to another address.
        // See BIP30 and http://r6.ca/blog/20120206T005236Z.html for more information.
        // This logic is not necessary for memory pool transactions, as AcceptToMemoryPool
        // already refuses previously-known transaction ids entirely.
        // This rule was originally applied all blocks whose timestamp was after March 15, 2012, 0:00 UTC.
        // Now that the whole chain is irreversibly beyond that time it is applied to all blocks except the
        // two in the chain that violate it. This prevents exploiting the issue against nodes in their
        // initial block download.
        // S2.0-M2a: BIP30 duplicate-txid check.
        // V2 mode: authority is Store3A (zero legacy read). A txid that already has an
        // UNSPENT output in the authoritative store is refused. Non-V2 keeps legacy behavior.
        if (s16::g_chainObserve.enabled && s16::g_chainObserve.hardFail && s16::g_chainObserve.store && s16::g_chainObserve.store->opened())
        {
            bool found = false; cs::ChainError be;
            cs::Hash htx; memcpy(htx.data(), hashTx.begin(), 32);
            if (g_reorgBranchOverlay != NULL)
            {
                // ATOMIC-REORG (S1-d) ADAPTER: during the V-phase the BIP30 gate
                // must answer against the fork-state UTXO view, not the old-tip
                // store state (a disconnected branch's txid must not shadow a
                // re-created branch txid). Fail closed identically on errors.
                if (!g_reorgBranchOverlay->unspentTxidKnown(htx, &found, &be))
                {
                    s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
                    return error("ConnectBlock() : V-phase BIP30 overlay authority read failed for %s (%s) — fail-closed",
                                 hashTx.ToString().substr(0,10).c_str(), be.str().c_str());
                }
            }
            else if (!s16::g_chainObserve.store->existsUnspentTxid(htx, &found, &be)) {
                s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
                return error("ConnectBlock() : Store3A existsUnspentTxid failed for %s (%s) — BIP30 authority unavailable, fail-closed",
                             hashTx.ToString().substr(0,10).c_str(), be.str().c_str());
            }
            if (found) {
                // Silent failure made a BIP30 refusal indistinguishable from a
                // validation bug; always name the tx and the height.
                printf("ConnectBlock() : BIP30 duplicate txid %s at height %d already has an unspent output in Store3A\n",
                       hashTx.ToString().substr(0,10).c_str(), (int)pindex->nHeight);
                return false;
            }
        }

        nSigOps += tx.GetLegacySigOpCount();
        if (nSigOps > MAX_BLOCK_SIGOPS)
            return DoS(100, error("ConnectBlock() : too many sigops"));

        CDiskTxPos posThisTx(pindex->nFile, pindex->nBlockPos, nTxPos);
        if (!fJustCheck)
            nTxPos += ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);

        MapPrevTx mapInputs;
        if (tx.IsCoinBase())
        {
            int64_t nCoinbaseValue;
            try {
                nCoinbaseValue = tx.GetValueOut();
            } catch (const std::runtime_error& e) {
                return DoS(100, error("ConnectBlock() : coinbase GetValueOut overflow: %s", e.what()));
            }
            nValueOut += nCoinbaseValue;
        }
        else
        {

            bool fInvalid;
            // S2.0-M2-c: in the armed V2 path the prevout data for every legacy mapInputs
            // consumer (GetP2SHSigOpCount, GetValueIn, HREG ApplyConnectedTx, and later the
            // cold-stake P2CS checks) is sourced EXCLUSIVELY from the Store3A coin view via
            // v2View.v2MapPrevTx -- FetchInputs (legacy txindex reads) is NOT called for any
            // non-coinbase tx. The consumer call sites below are unmodified.
            if (v2View.armed())
            {
                if (!v2View.v2MapPrevTx(tx, &mapInputs))
                    return error("ConnectBlock() : V2 Store3A cannot supply prevout data for %s (no legacy fallback)",
                                 tx.GetHash().ToString().substr(0,10).c_str());
            }
            else if (!tx.FetchInputs(mapQueuedChanges, true, false, mapInputs, fInvalid))
                return false;

            // Add in sigops done by pay-to-script-hash inputs;
            // this is to prevent a "rogue miner" from creating
            // an incredibly-expensive-to-validate block.
            nSigOps += tx.GetP2SHSigOpCount(mapInputs);
            if (nSigOps > MAX_BLOCK_SIGOPS)
                return DoS(100, error("ConnectBlock() : too many sigops"));

            int64_t nTxValueIn = tx.GetValueIn(mapInputs);
            int64_t nTxValueOut = tx.GetValueOut();


            if (nTxValueIn > std::numeric_limits<int64_t>::max() - nValueIn)
                return DoS(100, error("ConnectBlock() : block value-in overflow"));
            if (nTxValueOut > std::numeric_limits<int64_t>::max() - nValueOut)
                return DoS(100, error("ConnectBlock() : block value-out overflow"));
            nValueIn += nTxValueIn;
            nValueOut += nTxValueOut;
            for (const CTxOut& out : tx.vout) {
              if(out.scriptPubKey.IsUnspendable())
                nAmountBurned += out.nValue;
            }
            if (!tx.IsCoinStake()) {
                nFees += nTxValueIn - nTxValueOut;
            }
            if (tx.IsCoinStake())
                nStakeReward = nTxValueOut - nTxValueIn;

            if (!tx.ConnectInputs(mapInputs, mapQueuedChanges, posThisTx, pindex, true, false, flags, true,
                                  (v2View.armed() ? &v2View : NULL)))
            {
                printf("ConnectBlock() : ConnectInputs failed for tx %s at height %d (armed=%d inputs=%u)\n",
                       tx.GetHash().ToString().substr(0,10).c_str(), (int)pindex->nHeight,
                       (int)(v2View.armed() ? 1 : 0), (unsigned)mapInputs.size());
                return false;
            }

            if (fHRegActive)
            {
                std::string strHRegError;
                if (!hregShadowState.ApplyConnectedTx(tx, mapInputs, pindex->nHeight, strHRegError))
                    return DoS(100, error("ConnectBlock() : HREG registration invalid: %s", strHRegError.c_str()));
            }

            int64_t nTxValidateMicros = GetTimeMicros() - nTxValidateStart;
            nTransparentValidateMicros += nTxValidateMicros;
            nTransparentValidateCount++;
        }

        mapQueuedChanges[hashTx] = CTxIndex(posThisTx, tx.vout.size());

        vPos.push_back(std::make_pair(tx.GetHash(), pos));
        // pos.nTxOffset += ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);
        pos.nTxPos += ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);

        // S2.0-M2b: after a tx validates, publish its outputs into the V2 view so a LATER tx in this
        // block may spend them (Store3A-only; the observe hook advances the store with the whole block
        // Delta after the loop).
        if (v2View.armed())
            v2View.addTxOutputs(tx);
    }

    //int64_t nTime1 = GetTimeMicros(); nTimeConnect += nTime1 - nTimeStart;
    //LogPrint("bench", "      - Connect %u transactions: %.2fms (%.3fms/tx, %.3fms/txin) [%.2fs]\n", (unsigned)vtx.size(), 0.001 * (nTime1 - nTimeStart), 0.001 * (nTime1 - nTimeStart) / vtx.size(), nInputs <= 1 ? 0 : 0.001 * (nTime1 - nTimeStart) / (nInputs-1), nTimeConnect * 0.000001);

    // if (!control.Wait())
    //     return state.DoS(100, false);
    // int64_t nTime2 = GetTimeMicros(); nTimeVerify += nTime2 - nTimeStart;
    // LogPrint("bench", "    - Verify %u txins: %.2fms (%.3fms/txin) [%.2fs]\n", nInputs - 1, 0.001 * (nTime2 - nTimeStart), nInputs <= 1 ? 0 : 0.001 * (nTime2 - nTimeStart) / (nInputs-1), nTimeVerify * 0.000001);



    if (IsProofOfWork())
    {
        // Historical compatibility: the original code used pindexBest->nHeight
        // (which equals pindex->nHeight - 1 during sequential block connection)
        // instead of the block's own height. The entire reward schedule was built
        // with this off-by-one behavior. Preserve it for historical blocks.
        int nRewardHeight = pindex->nHeight;
        if (pindex->nHeight < FORK_HEIGHT_TIGHTER_DRIFT && pindex->nHeight > 0)
            nRewardHeight = pindex->nHeight - 1;
        int64_t nReward = GetProofOfWorkReward(nRewardHeight, nFees);


        // Check coinbase reward
        if (nReward > MAX_MONEY)
            return DoS(50, error("ConnectBlock() : coinbase reward overflow"));
        int64_t nAllowedCoinbase = nReward;

        if (vtx[0].GetValueOut() > nAllowedCoinbase)
            return DoS(50, error("ConnectBlock() : coinbase reward exceeded (actual=%" PRId64" vs calculated=%" PRId64")",
                   vtx[0].GetValueOut(),
                   nAllowedCoinbase));
    }
    if (IsProofOfStake())
    {
        if (nStakeReward == 0 && !vtx[1].IsCoinStake())
            return DoS(100, error("ConnectBlock() : PoS block but vtx[1] is not coinstake"));

        {
            uint64_t nCoinAge;
            // S2.0-M2-c: V2 sources coin-age per-input value/nTime from Store3A coins and the
            // prev block header time by value (s16_V2PrevBlockTime) -- zero legacy txindex.
            bool fCoinAgeOk = v2View.armed() ? v2View.v2CoinAge(vtx[1], nCoinAge)
                                              : vtx[1].GetCoinAge(nCoinAge);
            if (!fCoinAgeOk)
                return error("ConnectBlock() : %s unable to get coin age for coinstake", vtx[1].GetHash().ToString().substr(0,10).c_str());

            int64_t nCalculatedStakeReward = GetProofOfStakeReward(nCoinAge, nFees);

            if (nStakeReward > nCalculatedStakeReward)
                return DoS(100, error("ConnectBlock() : coinstake pays too much(actual=%" PRId64" vs calculated=%" PRId64")", nStakeReward, nCalculatedStakeReward));
        }

        if (pindex->nHeight >= FORK_HEIGHT_COLD_STAKING)
        {
            CTransaction& coinstake = vtx[1];

            bool fHasColdStakeInput = false;
            CScript coldStakeScript;
            int64_t nP2CSInputValue = 0;

            MapPrevTx mapColdInputs;
            bool fInvalid = false;
            // S2.0-M2-c: V2 sources the coinstake's P2CS prevout scripts/values from Store3A
            // coins (zero legacy txindex). v2MapPrevTx failure is fail-CLOSED (reject), unlike
            // the legacy FetchInputs-false path which merely skips the P2CS restriction.
            bool fColdInputsOk;
            if (v2View.armed())
            {
                fColdInputsOk = v2View.v2MapPrevTx(coinstake, &mapColdInputs);
                if (!fColdInputsOk)
                    return error("ConnectBlock() : V2 Store3A cannot supply cold-stake prevout data for %s (no legacy fallback)",
                                 coinstake.GetHash().ToString().substr(0,10).c_str());
            }
            else
                fColdInputsOk = coinstake.FetchInputs(mapQueuedChanges, true, false, mapColdInputs, fInvalid);
            if (fColdInputsOk)
            {
                for (unsigned int j = 0; j < coinstake.vin.size(); j++)
                {
                    const COutPoint& prevout = coinstake.vin[j].prevout;
                    if (mapColdInputs.count(prevout.hash))
                    {
                        const CTransaction& txPrev = mapColdInputs[prevout.hash].second;
                        if (prevout.n < txPrev.vout.size())
                        {
                            const CScript& prevScript = txPrev.vout[prevout.n].scriptPubKey;
                            if (IsPayToColdStaking(prevScript))
                            {
                                if (!fHasColdStakeInput)
                                {
                                    fHasColdStakeInput = true;
                                    coldStakeScript = prevScript;
                                }
                                else if (prevScript != coldStakeScript)
                                {
                                    return DoS(100, error("ConnectBlock() : cold stake inputs use different P2CS scripts"));
                                }
                                if (txPrev.vout[prevout.n].nValue < 0 || nP2CSInputValue + txPrev.vout[prevout.n].nValue < nP2CSInputValue)
                                    return DoS(100, error("ConnectBlock() : cold stake input value overflow"));
                                nP2CSInputValue += txPrev.vout[prevout.n].nValue;
                            }
                        }
                    }
                }
            }

            if (fHasColdStakeInput)
            {
                int64_t nP2CSOutputValue = 0;

                for (unsigned int i = 1; i < coinstake.vout.size(); i++)
                {
                    if (coinstake.vout[i].IsEmpty())
                        continue;

                    if (coinstake.vout[i].scriptPubKey == coldStakeScript)
                    {
                        if (coinstake.vout[i].nValue < 0 || nP2CSOutputValue + coinstake.vout[i].nValue < nP2CSOutputValue)
                            return DoS(100, error("ConnectBlock() : cold stake output value overflow"));
                        nP2CSOutputValue += coinstake.vout[i].nValue;
                        continue;
                    }

                    if (i == coinstake.vout.size() - 1 && !IsPayToColdStaking(coinstake.vout[i].scriptPubKey))
                    {
                        int64_t nCNPayment = coinstake.vout[i].nValue;
                        if (nCNPayment < 0 || !MoneyRange(nCNPayment))
                            return DoS(100, error("ConnectBlock() : cold stake CN payment out of range"));
                        if (nP2CSOutputValue > MAX_MONEY - nCNPayment)
                            return DoS(100, error("ConnectBlock() : cold stake total output overflow"));
                        int64_t nTotalOutput = nP2CSOutputValue + nCNPayment;
                        if (nTotalOutput < nP2CSInputValue)
                            return DoS(100, error("ConnectBlock() : cold stake output less than input"));
                        int64_t nReward = nTotalOutput - nP2CSInputValue;
                        if (!MoneyRange(nReward))
                            return DoS(100, error("ConnectBlock() : cold stake reward out of range"));

                        if (nReward > 0 && nCNPayment > 0 && (nCNPayment / 3 > nReward / 10 + 1))
                            return DoS(100, error("ConnectBlock() : cold stake CN payment %" PRId64 " exceeds 30%% of reward %" PRId64,
                                                  nCNPayment, nReward));

                        // Verify CN payment goes to a legitimate collateralnode (post-fork only)
                        if (nCNPayment > 0 && pindex->nHeight >= FORK_HEIGHT_CN_PAYMENT_VALIDATION)
                        {
                            CScript expectedPayee;
                            bool fValidCNPayee = false;

                            if (collateralnodePayments.GetBlockPayee(pindex->nHeight, expectedPayee))
                            {
                                fValidCNPayee = (coinstake.vout[i].scriptPubKey == expectedPayee);
                            }

                            // Fallback: check against active collateralnodes
                            if (!fValidCNPayee && vecCollateralnodes.size() > 0)
                            {
                                LOCK(cs_collateralnodes);
                                for (CCollateralNode& mn : vecCollateralnodes)
                                {
                                    if (mn.IsEnabled())
                                    {
                                        CScript mnPayee;
                                        mnPayee.SetDestination(mn.pubkey.GetID());
                                        if (coinstake.vout[i].scriptPubKey == mnPayee)
                                        {
                                            fValidCNPayee = true;
                                            break;
                                        }
                                    }
                                }
                            }

                            if (!fValidCNPayee)
                                return DoS(100, error("ConnectBlock() : cold stake CN payment to invalid payee (not a registered collateralnode)"));
                        }
                        continue;
                    }

                    return DoS(100, error("ConnectBlock() : cold stake output %u does not match P2CS input script", i));
                }

                if (nP2CSOutputValue < nP2CSInputValue)
                    return DoS(100, error("ConnectBlock() : cold stake P2CS output value (%" PRId64 ") less than input value (%" PRId64 ")",
                                          nP2CSOutputValue, nP2CSInputValue));
            }
        }
        else
        {
            const CTransaction& coinstake = vtx[1];
            for (unsigned int i = 0; i < coinstake.vout.size(); i++)
            {
                if (IsPayToColdStaking(coinstake.vout[i].scriptPubKey))
                    return DoS(100, error("ConnectBlock() : cold staking output not allowed before fork height %d", FORK_HEIGHT_COLD_STAKING));
            }
        }
    }

    bool CollateralnodePayments = false;
    bool fIsInitialDownload = IsInitialBlockDownload();

    if (fTestNet) {
        if (pindex->nHeight > BLOCK_START_COLLATERALNODE_PAYMENTS_TESTNET){
            CollateralnodePayments = true;
            if(fDebug) { printf("CheckBlock() : Collateralnode payments enabled\n"); }
        }else{
            CollateralnodePayments = false;
            if(fDebug) { printf("CheckBlock() : Collateralnode payments disabled\n"); }
        }
    } else {
        if (pindex->nHeight > BLOCK_START_COLLATERALNODE_PAYMENTS && pindex->nHeight > 2085000){
            CollateralnodePayments = true;
            if(fDebug) { printf("CheckBlock() : Collateralnode payments enabled\n"); }
        }else{
            CollateralnodePayments = false;
            if(fDebug) { printf("CheckBlock() : Collateralnode payments disabled\n"); }
        }
    }

    if(ShouldValidateCollateralnodePayments(pindex, fJustCheck, CollateralnodePayments == true))
    {
        LOCK2(cs_main, mempool.cs);

        CScript burnPayee;
        CBitcoinAddress burnDestination;
        burnDestination.SetString(fTestNet ? "8TestXXXXXXXXXXXXXXXXXXXXXXXXbCvpq" : "INNXXXXXXXXXXXXXXXXXXXXXXXXXZeeDTw");
        burnPayee = GetScriptForDestination(burnDestination.Get());

        // Network-aware CN enforcement height
        int nCNEnforcementHeight = fTestNet ? MN_ENFORCEMENT_ACTIVE_HEIGHT_TESTNET : MN_ENFORCEMENT_ACTIVE_HEIGHT;

        if(IsProofOfStake() && pindexBest != NULL){
            if(pindexBest->GetBlockHash() == hashPrevBlock){

                // make sure the ranks are updated to prev block
                GetCollateralnodeRanks(pindexBest);
                // Calculate Coin Age for Collateralnode Reward Calculation
                uint64_t nCoinAge;
                // S2.0-M2-c: V2 sources coin-age from Store3A coins + by-value prev block time.
                bool fCNCoinAgeOk = v2View.armed() ? v2View.v2CoinAge(vtx[1], nCoinAge)
                                                    : vtx[1].GetCoinAge(nCoinAge);
                if (!fCNCoinAgeOk)
                    return error("CheckBlock-POS : %s unable to get coin age for coinstake, Can't Calculate Collateralnode Reward\n", vtx[1].GetHash().ToString().substr(0,10).c_str());
                int64_t nCalculatedStakeReward = GetProofOfStakeReward(nCoinAge, nFees);

                // Calculate expected collateralnodePaymentAmmount
                int64_t collateralnodePaymentAmount = GetCollateralnodePayment(pindex->nHeight, nCalculatedStakeReward);

                // If we don't already have its previous block, skip collateralnode payment step
                if (pindex != NULL)
                {
                    bool foundPaymentAmount = false;
                    bool foundPayee = false;
                    bool paymentOK = false;

                    CScript payee;
                    if(fDebug) { printf("CheckBlock-POS() : Using collateralnode payments for block %ld\n", pindex->nHeight); }

                    // Check transaction for payee and if contains collateralnode reward payment
                    if(fDebug) { printf("CheckBlock-POS(): Transaction 1 Size : %i\n", vtx[1].vout.size()); }
                    if(fDebug) { printf("CheckBlock-POS() : Expected Collateralnode reward of: %ld\n", collateralnodePaymentAmount); }
                    for (unsigned int i = 0; i < vtx[1].vout.size(); i++) {
                        if(fDebug) { printf("CheckBlock-POS() : Payment vout number: %i , Amount: %ld\n",i, vtx[1].vout[i].nValue); }
                        if(vtx[1].vout[i].nValue == collateralnodePaymentAmount )
                        {
                            foundPaymentAmount = true;
                            payee = vtx[1].vout[i].scriptPubKey;
                            CScript pubScript;

                            if (pubScript == payee) {
                                printf("CheckBlock-POS() : Found collateralnode payment: %s INN to anonymous payee.\n", FormatMoney(vtx[1].vout[i].nValue).c_str());
                                foundPayee = true;
                            } else if (payee == burnPayee) {
                                printf("CheckBlock-POS() : Found collateralnode payment: %s INN to burn address.\n", FormatMoney(vtx[1].vout[i].nValue).c_str());
                                foundPayee = true;
                            } else {
                                CTxDestination mnDest;
                                ExtractDestination(vtx[1].vout[i].scriptPubKey, mnDest);
                                CBitcoinAddress mnAddress(mnDest);
                                if (fDebug) printf("CheckBlock-POS() : Found collateralnode payment: %s INN to %s.\n",FormatMoney(vtx[1].vout[i].nValue).c_str(), mnAddress.ToString().c_str());
                                for (CCollateralNode& mn : vecCollateralnodes)
                                {
                                    pubScript = GetScriptForDestination(mn.pubkey.GetID());
                                    CTxDestination address1;
                                    ExtractDestination(pubScript, address1);
                                    CBitcoinAddress address2(address1);

                                    if (vtx[1].vout[i].scriptPubKey == pubScript)
                                    {
                                        int64_t value = vtx[1].vout[i].nValue;
                                        if (fDebug) printf("CheckBlock-POS() : Collateralnode PoS payee found at block %d: %s who got paid %s INN rate:%" PRId64" rank:%d lastpaid:%d\n", pindex->nHeight, address2.ToString().c_str(), FormatMoney(value).c_str(), mn.payRate, mn.nRank, mn.nBlockLastPaid);

                                        if (!fIsInitialDownload) {
                                            if (!CheckPoSCNPayment(pindex, vtx[1].vout[i].nValue, mn)) // CheckPoSCNPayment()
                                            {
                                                if (pindex->nHeight >= nCNEnforcementHeight) {
                                                    printf("CheckBlock-POS() : Out-of-cycle CollateralNode payment detected, rejecting block. rank:%d value:%s avg:%s payRate:%s payCount:%d\n",mn.nRank,FormatMoney(mn.payValue).c_str(),FormatMoney(nAverageCNIncome).c_str(),FormatMoney(mn.payRate).c_str(), mn.payCount);
                                                } else {
                                                    printf("CheckBlock-POS(): This collateralnode payment is too aggressive and will be accepted after block %d\n", nCNEnforcementHeight);
                                                }
                                                //break;
                                            } else {
                                                if (fDebug) printf("CheckBlock-POS() : Payment meets rate requirement: payee has earnt %s against average %s\n",FormatMoney(mn.payValue).c_str(),FormatMoney(nAverageCNIncome).c_str());
                                            }
                                        } else {
                                            if (fDebug) printf("CheckBlock-POS() : Wallet currently in startup mode, ignoring rate requirements.");
                                        }
                                        // add mn payment data
                                        mn.nBlockLastPaid = pindex->nHeight;
                                        CCollateralNPayData data;
                                        data.height = pindex->nHeight;
                                        data.amount = value;
                                        data.hash = pindex->GetBlockHash();
                                        mn.payData.push_back(data);
                                        mn.SetPayRate(pindex->nHeight);
                                        nCNValidationPayeeFound.fetch_add(1, std::memory_order_relaxed);
                                        foundPayee = true;
                                        paymentOK = true;
                                        break;
                                    }
                                }
                                // if payee not found in mn list, check if the pubkey holds a 5K transaction
                                if (!foundPayee) {
                                    nCNValidationPayeeMissing.fetch_add(1, std::memory_order_relaxed);
                                    nCNValidationFindCNPaymentEntered.fetch_add(1, std::memory_order_relaxed);
                                    if (FindCNPayment(payee, pindex)) {
                                        if (fDebug) printf("CheckBlock-POS() : WARNING: Payee was not found in MN list, but confirmed to hold collateral.\n");
                                        nCNValidationPayeeFound.fetch_add(1, std::memory_order_relaxed);
                                        foundPayee = true;
                                    }
                                }
                            }
                        }
                    }



                    if (!foundPayee) {
                        if (pindex->nHeight >= nCNEnforcementHeight) {
                                    LOCK(cs_vNodes);
                                    for (CNode* pnode : vNodes)
                                    {
                                        if (pnode->nVersion >= colLateralPool.PROTOCOL_VERSION) {
                                                printf("Asking for Collateralnode list from %s\n",pnode->addr.ToStringIPPort().c_str());
                                                pnode->PushMessage("iseg", CTxIn()); //request full mn list
                                                pnode->nLastDseg = GetTime();
                                        }
                                    }
                            if (SyncTraceEnabled())
                                printf("SYNC_EVENT time_us=%lld event=CHECKBLOCK_POS_PAYEE_REJECT hash=%s height=%d\n",
                                       (long long)GetTimeMicros(),
                                       GetHash().ToString().c_str(),
                                       pindex ? pindex->nHeight : -1);
                            return error("CheckBlock-POS() : Did not find this payee in the collateralnode list. Requesting list update and rejecting block.");
                        } else {
                            if (fDebug) printf("WARNING: Did not find this payee in the collateralnode list, this block will not be accepted after block %d\n", nCNEnforcementHeight);
                            foundPayee = true;
                        }
                    } else if (paymentOK) {
                        if (pindex->nHeight >= nCNEnforcementHeight) {
                            if (fDebug) printf("CheckBlock-POS() : This payment has been determined as legitimate, and will be allowed.\n");
                        } else {
                            if (fDebug) printf("CheckBlock-POS() : This payment has been determined as legitimate, and will be allowed after block %d.\n", nCNEnforcementHeight);
                        }
                    }

                    if(!(foundPaymentAmount && foundPayee)) {
                        CTxDestination address1;
                        ExtractDestination(payee, address1);
                        CBitcoinAddress address2(address1);
                        if(fDebug) { printf("CheckBlock-POS() : Couldn't find collateralnode payment(%d|%ld) or payee(%d|%s) nHeight %d. \n", foundPaymentAmount, collateralnodePaymentAmount, foundPayee, address2.ToString().c_str(), pindex->nHeight+1); }
                        return DoS(100, error("CheckBlock-POS() : Couldn't find collateralnode payment or payee"));
                    } else {
                        if(fDebug) { printf("CheckBlock-POS() : Found collateralnode payment %d\n", pindex->nHeight+1); }
                    }
                } else {
                    if(fDebug) { printf("CheckBlock-POS() : Is initial download, skipping collateralnode payment check %ld\n", pindexBest->nHeight+1); }
                }
            } else {
                if(fDebug) { printf("CheckBlock-POS() : Skipping collateralnode payment check - nHeight %ld Hash %s\n", pindex->nHeight, GetHash().ToString().c_str()); }
            }
        }else if(IsProofOfWork() && pindexBest != NULL){
            if(pindexBest->GetBlockHash() == hashPrevBlock){

                int64_t collateralnodePaymentAmount = GetCollateralnodePayment(pindex->nHeight, vtx[0].GetValueOut());

                // If we don't already have its previous block, skip collateralnode payment step
                if (pindex != NULL)
                {
                    bool foundPaymentAmount = false;
                    bool foundPayee = false;
                    bool paymentOK = true;
                    CScript payee;

                    {
                        // Collateral nodes can be added, removed, or updated by the
                        // networking thread while a block is being connected. Keep
                        // ranking, payee validation, and payment accounting on one
                        // stable view of the list.
                        LOCK(cs_collateralnodes);

                        // make sure the ranks are updated
                        GetCollateralnodeRanks(pindexBest);

                        if(fDebug) { printf("CheckBlock-POW() : Using non-specific collateralnode payments %ld\n", pindex->nHeight); }

                    // Check transaction for payee and if contains collateralnode reward payment
                    if (fDebug) { printf("CheckBlock-POW(): Transaction 0 Size : %i\n", vtx[0].vout.size()); }
                    if (fDebug) { printf("CheckBlock-POW() : Expected Collateralnode reward of: %ld\n", collateralnodePaymentAmount); }
                    for (unsigned int i = 0; i < vtx[0].vout.size(); i++) {
                        if(fDebug) { printf("CheckBlock-POW() : Payment vout number: %i , Amount: %lld\n",i, vtx[0].vout[i].nValue); }
                        if(vtx[0].vout[i].nValue == collateralnodePaymentAmount )
                        {
                            CTxDestination mnDest;
                            payee = vtx[0].vout[i].scriptPubKey;
                            ExtractDestination(payee, mnDest);
                            CBitcoinAddress mnAddress(mnDest);
                            if (fDebug) printf("CheckBlock-POW() : Found collateralnode payment: %s INN to %s.\n",FormatMoney(vtx[0].vout[i].nValue).c_str(), mnAddress.ToString().c_str());

                            foundPaymentAmount = true;

                            CScript pubScript;

                            for (CCollateralNode& mn : vecCollateralnodes)
                            {
                                pubScript = GetScriptForDestination(mn.pubkey.GetID());
                                CTxDestination address1;
                                ExtractDestination(pubScript, address1);
                                CBitcoinAddress address2(address1);

                                if (payee == pubScript)
                                {
                                    if (fDebug) printf("CheckBlock-POW() : Collateralnode PoW payee found at block %d: %s who got paid %s INN rate:%" PRId64" rank:%d lastpaid:%d\n", pindex->nHeight, address2.ToString().c_str(), FormatMoney(vtx[0].vout[i].nValue).c_str(), FormatMoney(mn.payRate).c_str(), mn.nRank, mn.nBlockLastPaid);
                                    if (!fIsInitialDownload) {
                                        if (!CheckCNPayment(pindex, vtx[0].vout[i].nValue, mn)) // if MN is being paid and it's bottom 50% ranked, don't let it be paid.
                                        {
                                            if (pindex->nHeight >= nCNEnforcementHeight)
                                            {
                                                printf("CheckBlock-POW() : Collateralnode overpayment detected, rejecting block. rank:%d value:%s avg:%s payRate:%s payCount:%d\n",mn.nRank,FormatMoney(mn.payValue).c_str(),FormatMoney(nAverageCNIncome).c_str(),FormatMoney(mn.payRate).c_str(), mn.payCount);
                                            } else {
                                                printf("WARNING: This collateralnode payment is too aggressive and will not be accepted after block %d\n", nCNEnforcementHeight);
                                            }
                                            //break;
                                        } else {
                                            if (fDebug) printf("CheckBlock-POW() : Payment meets rate requirement: payee has earnt %s against average %s\n",FormatMoney(mn.payValue).c_str(),FormatMoney(nAverageCNIncome).c_str());
                                        }
                                    } else {
                                        if (fDebug) printf("CheckBlock-POW() : Wallet currently in startup mode, ignoring rate requirements.");
                                    }

                                    mn.nBlockLastPaid = pindex->nHeight;
                                    CCollateralNPayData data;
                                    data.height = pindex->nHeight;
                                    data.amount = vtx[0].vout[i].nValue;
                                    data.hash = pindex->GetBlockHash();
                                    mn.payData.push_back(data);
                                    mn.SetPayRate(pindex->nHeight);
                                    nCNValidationPayeeFound.fetch_add(1, std::memory_order_relaxed);
                                    foundPayee = true;
                                    paymentOK = true;
                                    break;
                                } else if (payee == burnPayee) {
                                    printf("CheckBlock-POW() : Found collateralnode payment: %s INN to burn address.\n", FormatMoney(vtx[0].vout[i].nValue).c_str());
                                    nCNValidationPayeeFound.fetch_add(1, std::memory_order_relaxed);
                                    foundPayee = true;
                                }
                            }

                            // if payee not found in mn list, check if the pubkey holds a 5K transaction
                            if (!foundPayee) {
                                nCNValidationPayeeMissing.fetch_add(1, std::memory_order_relaxed);
                                nCNValidationFindCNPaymentEntered.fetch_add(1, std::memory_order_relaxed);
                                if (FindCNPayment(payee, pindex)) {
                                    if (fDebug) printf("CheckBlock-POW() : WARNING: Payee was not found in MN list, but confirmed to hold collateral.\n");
                                    nCNValidationPayeeFound.fetch_add(1, std::memory_order_relaxed);
                                    foundPayee = true;
                                }
                            }
                        }
                    }
                    }

                    if (!foundPayee) {
                        if (pindex->nHeight >= nCNEnforcementHeight) {
                                LOCK(cs_vNodes);
                                for (CNode* pnode : vNodes)
                                {
                                    if (pnode->nVersion >= colLateralPool.PROTOCOL_VERSION) {
                                            printf("Asking for Collateralnode list from %s\n",pnode->addr.ToStringIPPort().c_str());
                                            pnode->PushMessage("iseg", CTxIn()); //request full mn list
                                            pnode->nLastDseg = GetTime();
                                    }
                                }
                                if (SyncTraceEnabled())
                                    printf("SYNC_EVENT time_us=%lld event=CHECKBLOCK_POW_PAYEE_REJECT hash=%s height=%d\n",
                                           (long long)GetTimeMicros(),
                                           GetHash().ToString().c_str(),
                                           pindex ? pindex->nHeight : -1);
                                return error("CheckBlock-POW() : Did not find this payee in the collateralnode list, rejecting block.");
                        } else {
                            if (fDebug) printf("WARNING: Did not find this payee in  the collateralnode list, this block will not be accepted after block %d\n", nCNEnforcementHeight);
                            foundPayee = true;
                        }
                    } else if (paymentOK) {
                        if (pindex->nHeight >= nCNEnforcementHeight) {
                            if (fDebug) printf("CheckBlock-POW() : This payment has been determined as legitimate, and will be allowed.\n");
                        } else {
                            if (fDebug) printf("CheckBlock-POW() : This payment has been determined as legitimate, and will be allowed after block %d.\n", nCNEnforcementHeight);
                        }
                    }

                    if(fDebug) {printf("CheckBlock-POW(): foundPaymentAmount= %i ; foundPayee = %i\n", foundPaymentAmount, foundPayee); }
                    if(!(foundPaymentAmount && foundPayee)) {
                        CScript payee;
                        CTxDestination address1;
                        ExtractDestination(payee, address1);
                        CBitcoinAddress address2(address1);
                        if(fDebug) { printf("CheckBlock-POW() : Couldn't find collateralnode payment(%d|%ld) or payee(%d|%s) nHeight %d. \n", foundPaymentAmount, collateralnodePaymentAmount, foundPayee, address2.ToString().c_str(), pindex->nHeight+1); }
                        return DoS(100, error("CheckBlock-POW() : Couldn't find collateralnode payment or payee"));
                    } else {
                        if(fDebug) { printf("CheckBlock-POW() : Found collateralnode payment %d\n", pindex->nHeight+1); }
                    }
                } else {
                    if(fDebug) { printf("CheckBlock-POW() : Is initial download, skipping collateralnode payment check %d\n", pindex->nHeight+1); }
                }
            } else {
                if(fDebug) { printf("CheckBlock-POW() : Skipping collateralnode payment check - nHeight %d Hash %s\n", pindex->nHeight+1, GetHash().ToString().c_str()); }
            }
        }

         else {
            if(fDebug) { printf("CheckBlock() : pindex is null, skipping collateralnode payment check\n"); }
        }
    } else {
        if(fDebug) {
                printf("CheckBlock() : skipping collateralnode payment checks\n");
        }
    }


    // ppcoin: track money supply and mint amount info
    // V2 MS-FIX2 (reorg-connect money-supply carry): when the block's own
    // pprev edge was released (armed-V2 by-value residency: retenu-floor
    // detach / operation-scoped sparse-hot edge release in AddToBlockIndex),
    // the ancestor cumulative must be resolved from the V2 authority BY VALUE
    // instead of being silently assumed zero. Otherwise every connect that
    // starts at a reorg fork point re-bases the active-chain supply
    // accumulator at THIS block's own increment: observed on mainnet
    // (2026-11-03 diagnosis of build 609cd8639d88) the persisted active-chain
    // tip carried 11070869.73003118 INN at height 8207222 (fork point) and the
    // first block of a trust-based 515-disconnect/23-connect reorganize wrote
    // 0.20000000 INN at height 8207223; the tip then grew ~one PoW subsidy per
    // block (0.2) and getinfo 'moneysupply' reported the re-based value.
    // The V2 MS-FIX cutover promotion (g_reorgConnectSupply) faithfully
    // captured these ConnectBlock outputs, so the fix belongs exactly here,
    // where the delta is computed. Administrative only: no consensus rule
    // validates nMoneySupply; failing the read fails the connect without ever
    // persisting a re-based accumulator.
    int64_t nParentSupply = 0;
    {
        std::string msParentErr;
        if (!ConnectBlockResolveParentSupply(pindex, nParentSupply, msParentErr))
            return error("ConnectBlock() : cannot resolve released-edge ancestor money supply for %s at height %d (%s) (fail closed, no rebase)",
                         pindex->GetBlockHash().ToString().substr(0, 20).c_str(),
                         pindex->nHeight,
                         msParentErr.c_str());
    }
    pindex->nMint = nValueOut - nValueIn + nFees;
    pindex->nMoneySupply = nParentSupply + nValueOut - nValueIn;
    pindex->nMoneySupply -= nAmountBurned;
    if (pindex->nMoneySupply < 0)
        return error("ConnectBlock() : negative money supply at height %d", pindex->nHeight);
    // MS-ANCHOR: this object's accumulator was derived from an AUTHORITATIVE
    // parent (see ConnectBlockResolveParentSupply), so it is a legitimate carry
    // source for its children. Objects that never went through ConnectBlock
    // (side blocks, stale twins) keep nSupplyAuthority == 0 and are never used
    // as a carry source.
    pindex->nSupplyAuthority = 1;
    // V2 MS-FIX3: capture the full per-height accounting for the publication-time
    // supply-invariant gate. Written ONLY while the reorg connect loop has armed
    // the trail (g_reorgConnectTrailArmed): the map's lifetime is not changed by
    // this write. The exact per-block identity this entry describes is
    //     nMoneySupply(h) - nParentSupply == nMint(h) - nFees - nAmountBurned
    // anchored at the parent supply ConnectBlock resolved ABOVE.
    if (g_reorgConnectTrailArmed)
    {
        BlockIndexConnectSupplyEntry msEntry;
        msEntry.supply = pindex->nMoneySupply;
        msEntry.mint   = pindex->nMint;
        msEntry.fees   = nFees;
        msEntry.burned = nAmountBurned;
        msEntry.hash   = pindex->GetBlockHash(); // by-hash binding (V2 MS-FIX3)
        g_reorgConnectSupply[pindex->nHeight] = msEntry;
    }
    // S1-b: explicit accounting result (no global state). Same values as above; the
    // index-first pre-commit gate checks them against the parent supply before the
    // block may be committed to Block Index V2.
    if (outAccounting)
    {
        outAccounting->supply = pindex->nMoneySupply;
        outAccounting->mint   = pindex->nMint;
        outAccounting->fees   = nFees;
        outAccounting->burned = nAmountBurned;
    }


    // innova: collect valid name tx
    // NOTE: tx.UpdateCoins should not affect this loop, probably...
    // M8.1b: the legacy block-index write is removed — in armed-V2 BI-V2 owns the block
    // index (AddToBlockIndex append). No txleveldb write happens here.

    if (fJustCheck)
    {
        if (fDebug && GetBoolArg("-showtimers", false))
            printf("ConnectBlock: height=%d justcheck total=%" PRId64"ms check=%" PRId64"ms tx_transparent=%u/%" PRId64"us\n",
                   pindex->nHeight, GetTimeMillis() - nConnectBlockStart, nConnectCheckMs,
                   nTransparentValidateCount, nTransparentValidateMicros);
        return true;
    }

    // Write queued txindex changes
    // S2.0-S1.7-G: pass the V2 input view so the authority gate can source this block's spends from
    // `consumed` when armed (V2), instead of the file-empty mqc.vSpent. Unarmed (legacy/mirror) -> NULL.
    s16_ObserveConnectBlock(*this, mapQueuedChanges, pindex, &v2View);   // S1.6-2: read-only observation (no-op unless enabled)
    // S1.9: when armed as V2 AUTHORITATIVE chainstate (hardFail), a Store3A authority-gate
    // failure (needsRecovery at THIS block) MUST refuse the block — fail-closed, no silent
    // legacy fallback. This is the authoritative property: Store3A divergence halts the node
    // rather than continuing to trust legacy txindex for consensus UTXO.
    if (s16::g_chainObserve.enabled && s16::g_chainObserve.hardFail && s16::g_chainObserve.needsRecovery)
        return error("ConnectBlock() : Store3A V2 AUTHORITATIVE gate FAILED at height %d (mismatch=%llu fails=%llu needsRecovery=%d). Block REFUSED — fail-closed, no legacy fallback.",
                     (int)pindex->nHeight, (unsigned long long)s16::g_chainObserve.mismatch,
                     (unsigned long long)s16::g_chainObserve.fails, (int)(s16::g_chainObserve.needsRecovery ? 1 : 0));

    // V2-Item1: feed every located tx of this block into the historical TX-LOC location
    // index. vPos holds (txid, CDiskTxPos) for all txs in the block (computed above at
    // connect time). Keep-first: a re-connect (reorg) re-adds the same txid and is ignored;
    // a disconnected branch's unique txids remain indexed at their physical (first) archive
    // location, which is exactly first-on-chain-occurrence semantics. Active-chain status
    // is BI-V2's domain, never derived from the locator. fsync the WAL once per committed
    // block for durable crash recovery. Fail-closed: an ingest write/sync error refuses the
    // block.
    if (txloc::g_txloc.opened())
    {
        txloc::ChainError txe;
        for (const auto& pr : vPos)
        {
            cs::Hash th; memcpy(th.data(), pr.first.begin(), 32);
            txloc::Loc tl; tl.nFile = pr.second.nFile; tl.nBlockPos = pr.second.nBlockPos;
            tl.nTxPos = pr.second.nTxPos; tl.nHeight = (int32_t)pindex->nHeight;
            if (!txloc::g_txloc.add(th.data(), tl, &txe))
            {
                s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
                return error("ConnectBlock() : TX-LOC ingest FAILED for %s at height %d (%s) — fail-closed, no legacy fallback",
                             pr.first.ToString().substr(0,10).c_str(), (int)pindex->nHeight, txe.str().c_str());
            }
        }
        if (BulkImportSyncDue())
        {
            if (!txloc::g_txloc.sync(&txe))
            {
                s16::g_chainObserve.needsRecovery = true;
                return error("ConnectBlock() : TX-LOC WAL sync FAILED at height %d (%s) — fail-closed", (int)pindex->nHeight, txe.str().c_str());
            }
        }
    }

    // M8.1b: the legacy txindex queue write is removed — armed-V2 Store3A owns the
    // UTXO and TX-LOC the historical location. No txleveldb write happens here.
    // The opt-in -addrindex auxiliary index lived in the retired transaction
    // database; it has no V2 home and is not populated.

    // M8.1b: the legacy block-index write is removed — armed-V2 BI-V2 owns the index.

    if (fHRegActive)
        hreg::g_registry = hregShadowState;

    // Watch for transactions paying to me
    for (CTransaction& tx : vtx)
        SyncWithWallets(tx, this, true);

    // update the UI about the new block
    uiInterface.NotifyRanksUpdated();

    if (fDebug && GetBoolArg("-showtimers", false))
        printf("ConnectBlock: height=%d total=%" PRId64"ms check=%" PRId64"ms tx_transparent=%u/%" PRId64"us\n",
               pindex->nHeight, GetTimeMillis() - nConnectBlockStart, nConnectCheckMs,
               nTransparentValidateCount, nTransparentValidateMicros);

    return true;
}

// Authoritative live-tail reorg publication (see PublishAuthoritativeLiveTailReorg
// below).  It re-wires the current mutable retained tail
// (BlockIndexAuthoritativeLive / blockindex_tip) to the post-reorg ACTIVE chain
// and records the consensus outcome that ReorganizeAtomic commits durably.
// It is the only path that updates the external live tail across a reorg, and it
// is required on the linear path as well, so both callers keep it wired.
// R3F test-only fault injection for the production authority transition path
// (declared main.h). Inert unless armed by a test; one-shot.
static std::set<std::string> g_mainFailpoints;
// core (§4): sticky failpoints model a DETERMINISTIC failure (every attempt
// fails). A one-shot injector stops modelling it as soon as the production path
// retries a refused transition inline, so the fixture would silently test the
// retry path instead of the abort path. Hit counters let a caller prove that the
// boundary was reached even though the failpoint was never consumed.
static std::set<std::string> g_mainStickyFailpoints;
static std::map<std::string, uint64_t> g_mainFailpointHits;
void MainFailpointSetForTesting(const std::string& name, bool armed)
{
    if (armed) g_mainFailpoints.insert(name);
    else { g_mainFailpoints.erase(name); g_mainStickyFailpoints.erase(name); }
}
void MainFailpointSetStickyForTesting(const std::string& name, bool sticky)
{
    if (sticky) g_mainStickyFailpoints.insert(name);
    else g_mainStickyFailpoints.erase(name);
}
uint64_t MainFailpointHitCountForTesting(const std::string& name)
{
    std::map<std::string, uint64_t>::const_iterator it = g_mainFailpointHits.find(name);
    return it == g_mainFailpointHits.end() ? 0 : it->second;
}
bool MainFailpointHitForTesting(const std::string& name)
{
    std::set<std::string>::iterator it = g_mainFailpoints.find(name);
    if (it == g_mainFailpoints.end())
        return false;
    if (g_mainStickyFailpoints.count(name) == 0)
        g_mainFailpoints.erase(it);
    ++g_mainFailpointHits[name];
    return true;
}
// ATOMIC-REORG test seam: NON-consuming query so a caller can tell whether a
// one-shot failpoint is still armed (distinguishes a side-block fallback from a
// tripped reorg boundary).
bool MainFailpointArmedForTesting(const std::string& name)
{
    return g_mainFailpoints.count(name) != 0;
}

// S1 acceptance (TEST-ONLY): regtest-only PoS limit override. Refuses outside
// regtest so mainnet/testnet consensus can never be altered by this hook.
bool SetProofOfStakeLimitForTesting(const CBigNum& limit)
{
    if (!fRegTest) return false;
    bnProofOfStakeLimit = limit;
    return true;
}
CBigNum GetProofOfStakeLimitForTesting() { return bnProofOfStakeLimit; }

static bool PublishAuthoritativeLiveTailReorg(int nForkHeight,
                                              const std::vector<CBlockIndex*>& vConnect,
                                              std::string* outErr)
{
    BlockIndexAuthoritativeLive* liveAuth = GetAuthoritativeLiveAuthority();
    if (!liveAuth || !liveAuth->IsOpen())
        return true;
    // V2 MS-FIX3 PHASE 1: build the publish-time connect trail for the
    // supply-invariant gate. ANCHOR: the fork block's cumulative supply resolved
    // BY VALUE from the authoritative live store (the parent of the first connect
    // block, by pointer-free identity — never a released pprev object). BRANCH
    // ENTRIES: the ConnectBlock accounting captured during the reorg connect loop
    // (g_reorgConnectSupply, armed by ReorganizeAtomic). The trail is a by-value
    // snapshot; the gate in ReorgActiveTo reads it without any lock and every
    // entry corresponds to a block the consensus engine just connected.
    std::map<int32_t, BlockIndexConnectSupplyEntry> supplyTrail;
    // V2 MS-FIX3 PHASE 1: publish the see-below trail only when the reorg connect
    // loop actually produced branch accounting (computed below).
    bool fConnectAccounted = false;
    if (!vConnect.empty())
    {
        const CBlockIndex* pFirst = vConnect.front();
        uint256 forkHash(0);
        if (pFirst->pprev != NULL)
            forkHash = pFirst->pprev->GetBlockHash();
        else
            forkHash = pFirst->hashPrevStable;
        if (forkHash == uint256(0))
        {
            if (outErr) *outErr = "supply-invariant connect trail: fork anchor identity missing (first connect block has no parent identity)";
            return false;
        }
        BlockIndexSnapshot msForkSnap; std::string msForkErr;
        if (liveAuth->ResolveBlockSnapshot(forkHash, &msForkSnap, &msForkErr)
                != BlockIndexHotStatus::OK || !msForkSnap.found)
        {
            if (outErr) *outErr = strprintf("supply-invariant connect trail: fork supply anchor for %s at fork height %d cannot be resolved from the authoritative store (%s) (fail closed)",
                                            forkHash.ToString().substr(0, 16).c_str(),
                                            nForkHeight,
                                            msForkErr.c_str());
            return false;
        }
        BlockIndexConnectSupplyEntry msAnchor;
        msAnchor.supply = msForkSnap.nMoneySupply; // the committed/authoritative parent supply
        msAnchor.hash   = forkHash;                // by-hash binding of the anchor identity
        supplyTrail[nForkHeight] = msAnchor;
        for (size_t i = 0; i < vConnect.size(); ++i)
        {
            std::map<int32_t, BlockIndexConnectSupplyEntry>::const_iterator s =
                g_reorgConnectSupply.find((int32_t)vConnect[i]->nHeight);
            if (s != g_reorgConnectSupply.end())
                supplyTrail[(int32_t)vConnect[i]->nHeight] = s->second;
        }
        // V2 MS-FIX3 PHASE 1: the trail is published ONLY when the reorg connect
        // loop actually produced branch accounting (the Reorganize connect loop
        // runs with the trail armed, so every connected height is present here). A
        // publication whose suffix was connected OUTSIDE an armed reorg connect
        // (e.g. an unarmed cutover of already-published blocks) carries no
        // accounting and must NOT be gated: pass NULL so ReorgActiveTo treats it
        // exactly like the pre-gate publications instead of flagging absent
        // entries that were never produced. A partially armed trail (some branch
        // heights accounted, some missing) is anomalous and stays fail-closed in
        // the gate.
        for (std::map<int32_t, BlockIndexConnectSupplyEntry>::const_iterator st =
                 supplyTrail.begin(); st != supplyTrail.end(); ++st)
        {
            if (st->first != nForkHeight)
            {
                fConnectAccounted = true;
                break;
            }
        }
    }
    std::vector<BlockIndexRecord> reorgRecs;
    std::vector<BlockIndexDerivedEntry> reorgDerived;
    std::vector<int32_t> reorgHeights;
    reorgRecs.reserve(vConnect.size());
    reorgDerived.reserve(vConnect.size());
    reorgHeights.reserve(vConnect.size());
    for (size_t i = 0; i < vConnect.size(); ++i)
    {
        reorgRecs.push_back(BlockIndexRecordFromIndex(vConnect[i]));
        reorgDerived.push_back(BlockIndexDerivedEntryFromIndex(vConnect[i]));
        reorgHeights.push_back((int32_t)vConnect[i]->nHeight);
    }
    std::string reorgErr;
    if (!liveAuth->ReorgTo(nForkHeight, reorgRecs, reorgDerived, reorgHeights, &reorgErr,
                           vConnect.empty() || !fConnectAccounted ? NULL : &supplyTrail))
    {
        if (outErr) *outErr = reorgErr;
        return false;
    }
    // MS-ANCHOR: a reorganisation moved the active chain, so re-verify the
    // absolute supply anchor against the NEW active records. A rebase introduced
    // by this reorg is caught here (the relative per-block identity in
    // ReorgActiveTo cannot see it: a consistently re-based suffix satisfies it).
    if (!vConnect.empty())
    {
        std::string msAnchorErr;
        if (!VerifyMoneySupplyAnchors(vConnect.back()->nHeight, &msAnchorErr))
            LogPrintf("SUPPLY_ANCHOR_GATE height=%d verdict=VIOLATION (post-reorg) detail=%s\n",
                      vConnect.back()->nHeight, msAnchorErr.c_str());
    }
    return true;
}

// C12 (Reorganization Repair): resolve the parent identity of an index object
// WITHOUT assuming a live pprev pointer. In BY_VALUE_AUTHORITATIVE mode a
// resident index object may legitimately have pprev == NULL -- the retained-floor
// detach (RetireBlockIndexBelowFloor) and the operation-scoped
// "sparse-hot" edge release (AddToBlockIndex) both drop raw
// parent edges BY DESIGN while the pointer-free parent identity survives in
// hashPrevStable (main.h:1466-1474). Preference order:
//   (1) the live pointer chain  -> REAL map-resident identity, zero copy;
//   (2) hashPrevStable          -> pointer-free parent hash stamped at accept;
//   (3) the V2 authority        -> by-value snapshot of PUBLISHED ancestry.
// *parentObj is set to a REAL map-resident CBlockIndex* when one exists, else
// NULL (the caller must never substitute a temporary twin in a consensus path).
// Returns false when no parent identity exists (genesis or a navigation gap) so
// callers fail closed with a precise diagnostic.
static bool C12ResolveParentByValue(BlockIndexAuthoritativeLive* live,
                                    const uint256& hash, int height, const CBlockIndex* obj,
                                    uint256& parentHash, int& parentHeight, CBlockIndex*& parentObj)
{
    parentObj = NULL;
    if (obj && obj->pprev)
    {
        parentHash = obj->pprev->GetBlockHash();
        parentHeight = obj->pprev->nHeight;
    }
    else if (obj && obj->hashPrevStable != uint256(0))
    {
        parentHash = obj->hashPrevStable;
        parentHeight = height - 1;
    }
    else if (live)
    {
        BlockIndexSnapshot s; std::string e;
        if (live->ResolveBlockSnapshot(hash, &s, &e) != BlockIndexHotStatus::OK || !s.found || s.height <= 0)
            return false;
        parentHash = s.hashPrev;
        parentHeight = height - 1;
    }
    else
    {
        return false;
    }
    if (parentHash == uint256(0))
        return false; // genesis: no parent
    // Attach ONLY a REAL map-resident object: the parent must be map-verified before it
    // can enter a consensus DisconnectBlock/ConnectBlock list (never a temporary twin,
    // even when a raw pprev pointer exists). Missing => NULL => the caller fails closed.
    std::map<uint256, CBlockIndex*>::iterator it = mapBlockIndex.find(parentHash);
    if (it != mapBlockIndex.end())
        parentObj = it->second;
    return true;
}

// Materialize a full-topology CBlockIndex from an authoritative by-value snapshot
// (mirrors blockindex_authoritative_live.cpp FullFromSnapshot). Used by Reorganize
// when a DEEP reorg crosses the bounded-residency floor: the ancestor is
// V2-authoritative (resolvable by value) but not resident in mapBlockIndex, so no
// real map object exists to walk/disconnect through. The returned object carries
// the consensus fields needed by ReadFromDisk / DisconnectBlock / ConnectBlock and
// its pprev is linked as the walk progresses. Ownership is operation-scoped: the
// caller collects it in a reorg-local container and frees it on return.
CBlockIndex* MaterializeCBlockIndexByValue(const BlockIndexSnapshot& s, uint256* ownHash)
{
    CBlockIndex* p = new CBlockIndex();
    *ownHash = s.hash;
    p->phashBlock = ownHash;
    p->pprev = NULL; p->pnext = NULL; p->pskip = NULL;
    p->nHeight = s.height;
    p->nFile = s.nFile;
    p->nBlockPos = s.nBlockPos;
    p->hashPrevStable = s.hashPrev;
    p->nChainTrust = s.nChainTrust;
    p->hashProof = s.hashProof;
    p->hashMerkleRoot = s.hashMerkleRoot;
    p->prevoutStake = s.prevoutStake;
    p->nStakeTime = s.nStakeTime;
    p->nVersion = s.nVersion;
    p->nTime = s.nTime;
    p->nBits = s.nBits;
    p->nNonce = s.nNonce;
    p->nMint = s.nMint;
    p->nMoneySupply = s.nMoneySupply;
    // MS-ANCHOR: the snapshot came from the persisted authoritative record, so
    // this object's accumulator is a legitimate carry source.
    p->nSupplyAuthority = 1;
    p->nStakeModifier = s.nStakeModifier;
    p->nFlags = s.nFlags;
    if (s.hasStakeModifierTime)
        p->nStakeModifierTime = s.nStakeModifierTime;
    if (s.hasStakeModifierChecksum)
        p->nStakeModifierChecksum = s.nStakeModifierChecksum;
    if (s.fProofOfStake)
        p->nFlags |= CBlockIndex::BLOCK_PROOF_OF_STAKE;
    return p;
}

// V2 MS-FIX: active-chain money-supply/mint trail SEEDED ABOVE ConnectBlock
// (struct BlockIndexConnectSupplyEntry, blockindex_tip.h). The cutover
// re-materializes the newly-active suffix from by-value SIDE snapshots whose
// nMoneySupply/nMint are zero for never-connected
// side blocks; ReorgTo would persist those zeros and collapse the active chain's
// supply accumulator (observed LOCAL active tip = 138 INN vs the correct ~11.06M
// retained on the disconnected A branch). Populated in Reorganize's connect loop
// (the authoritative ConnectBlock result) and consumed by the atomic
// publication run. Reorg/connect runs under
// cs_main (single-threaded), so no separate lock is required.

// ---------------------------------------------------------------------------
// ATOMIC-REORG (S1-d/S1-e): navigation for the atomic (V->C->A) reorg path
// (the ONLY reorg executor; the legacy A-before-C Reorganize was removed).
// C12 by-value fork discovery across the sparse-hot / bounded-residency
// boundary, the V2-R2 below-base fail-closed contract, and disconnect/connect
// lists built from REAL map-resident objects (operation-scoped by-value
// materialization below the retention floor, edge-released on exit — the
// exact retention contract the former legacy executor also observed).
// Navigation failures set *pfNavigationFailure and never mutate any state.
// ---------------------------------------------------------------------------
static std::string ReorgErrPrefix(const char* label){ return std::string(label) + "() : "; }

struct CReorgWalk
{
    int nForkHeight;
    uint256 forkHash;
    vector<CBlockIndex*> vDisconnect;   // tip -> fork
    vector<CBlockIndex*> vConnect;      // fork+1 -> newTip (ascending)
    std::vector<std::unique_ptr<CBlockIndex> > vMaterializedIdx;
    std::vector<std::unique_ptr<uint256> > vMaterializedHash;
    // C12 ownership contract (step 6): a RESIDENT index object may be temporarily
    // linked (pprev) to an operation-scoped by-value parent for Store3A undo/connect.
    // Before the temporaries are freed, thoose resident children must be edge-released
    // (pprev/pskip = NULL) exactly as RetireBlockIndexBelowFloor does for aged entries,
    // so no resident object is left dangling into operation-scoped storage. Identity
    // survives in hashPrevStable for by-value navigation.
    std::vector<CBlockIndex*> vWireReleasedResident;
    struct ReorgEdgeReleaseGuard {
        std::vector<CBlockIndex*>& rel;
        explicit ReorgEdgeReleaseGuard(std::vector<CBlockIndex*>& r) : rel(r) {}
        ~ReorgEdgeReleaseGuard() { for (CBlockIndex* p : rel) { if (p) { p->pprev = NULL; p->pskip = NULL; } } }
    } reorgEdgeReleaseGuard_;
    CReorgWalk() : nForkHeight(-1), forkHash(0), reorgEdgeReleaseGuard_(vWireReleasedResident) {}
};

static bool ReorgResolveBranches(CBlockIndex* pindexBest, CBlockIndex* pindexNew,
                                 CReorgWalk& w, const char* label,
                                 bool* pfNavigationFailure)
{
    // ---- C12: fork discovery ACROSS the sparse-hot / by-value boundary ----
    // Resolve the fork point BY HASH, never by raw pointer: a resident object may
    // legitimately have pprev == NULL (retained-floor detach / operation-scoped
    // edge release), which made the legacy pointer walk report a spurious
    // "pfork->pprev is null" for a VALID higher-work cutover. Disconnect/connect
    // lists are built from REAL map-resident objects so the consensus
    // DisconnectBlock/ConnectBlock calls keep stable object identity (no twins).
    {
        BlockIndexAuthoritativeLive* liveAuth =
            g_fAuthoritativeStartup ? GetAuthoritativeLiveAuthority() : NULL;
        if (liveAuth && liveAuth->IsOpen())
        {
            uint256 nHash = pindexNew->GetBlockHash(); int nH = pindexNew->nHeight; CBlockIndex* nObj = pindexNew;
            uint256 oHash = pindexBest->GetBlockHash(); int oH = pindexBest->nHeight; CBlockIndex* oObj = pindexBest;
            // Bound the by-value fork walk by the REAL reach of both heritage chains,
            // not by the live-tail residency horizon. Each iteration decrements the
            // taller side's height by exactly one, so the walk converges within
            // bestHeight + candidateHeight parents; a horizon-derived cap would
            // artificially forbid a legitimate DEEP reorg (a fork below the retained
            // window is reachable by value even though those ancestors are not in RAM).
            const long long maxSteps =
                (long long)std::max(pindexBest->nHeight, pindexNew->nHeight) * 2LL + 64;
            long long steps = 0;
            while (nHash != oHash)
            {
                if (++steps > maxSteps) { nHash = uint256(0); break; }
                uint256 ph; int phh; CBlockIndex* pobj = NULL;
                if (nH >= oH)
                {
                    if (!C12ResolveParentByValue(liveAuth, nHash, nH, nObj, ph, phh, pobj)) { nHash = uint256(0); break; }
                    nHash = ph; nH = phh; nObj = pobj;
                }
                else
                {
                    if (!C12ResolveParentByValue(liveAuth, oHash, oH, oObj, ph, phh, pobj)) { nHash = uint256(0); break; }
                    oHash = ph; oH = phh; oObj = pobj;
                }
            }
            if (nHash == uint256(0))
            {
                if (pfNavigationFailure) *pfNavigationFailure = true;
                return error((ReorgErrPrefix(label)+"authoritative fork discovery failed between best %s (h=%d) and candidate %s (h=%d): unresolvable ancestry or a fork below the representable window (fail closed; no consensus change)").c_str(),
                             pindexBest->GetBlockHash().ToString().substr(0,20).c_str(), pindexBest->nHeight,
                             pindexNew->GetBlockHash().ToString().substr(0,20).c_str(), pindexNew->nHeight);
            }
            w.nForkHeight = nH; w.forkHash = nHash;
        }
        else
        {
            // Non-authoritative residual: chains are pointer-complete.
            CBlockIndex* pfork = pindexBest;
            CBlockIndex* plonger = pindexNew;
            while (pfork != plonger)
            {
                while (plonger->nHeight > pfork->nHeight)
                    if (!(plonger = plonger->pprev))
                        return error((ReorgErrPrefix(label)+"plonger->pprev is null").c_str());
                if (pfork == plonger)
                    break;
                if (!(pfork = pfork->pprev))
                    return error((ReorgErrPrefix(label)+"pfork->pprev is null").c_str());
            }
            w.nForkHeight = pfork->nHeight; w.forkHash = pfork->GetBlockHash();
        }
    }

    // V2-R2 (PM1-P0-09): explicit below-base contract. A reorg whose fork point
    // is BELOW the immutable base tip S is not representable by the mutable tail
    // (which begins at S+1) and must never be silently treated as an ordinary tail
    // reorg. Fail closed HERE, before any disconnect/connect, so no partial or
    // cross-layer authority change is applied and the old authority remains
    // intact (restart returns the same authority). fork == S is allowed (the
    // exact-S seam; the whole tail is replaceable from S).
    if (g_fAuthoritativeStartup)
    {
        const int32_t nBaseS = AuthoritativeBaseTipHeight();
        if (nBaseS >= 0 && w.nForkHeight < nBaseS)
            return error((ReorgErrPrefix(label)+"fork point %d is below the immutable base tip %d; "
                         "below-base reorg requires an explicit rebase/rebuild (V2-R2 fail-closed)").c_str(),
                         w.nForkHeight, nBaseS);
    }

    // List of what to disconnect (C12: REAL map-resident objects, hash/height
    // stepped across any released edge; fail closed only if an ancestor is
    // genuinely unresolvable by value. For a DEEP reorg below the bounded-residency
    // floor an ancestor is V2-authoritative but not a mapBlockIndex resident, so it
    // is materialized by value into an operation-scoped object (never a twin of a
    // live entry) and linked so Store3A undo receives the true parent hash).
    BlockIndexAuthoritativeLive* reorgLive = GetAuthoritativeLiveAuthority();
    const auto resolveWalkParent = [&](CBlockIndex* cur, uint256 &ph, int &phh, CBlockIndex* &pobj) -> bool {
        pobj = NULL;
        if (!C12ResolveParentByValue(reorgLive, cur->GetBlockHash(), cur->nHeight, cur, ph, phh, pobj))
            return false;
        if (pobj != NULL)
            return true;
        if (ph == uint256(0))
            return false; // genesis: no parent
        // Parent is V2-authoritative but not resident (below the retention floor).
        // Materialize a real full-topology object from the by-value snapshot so the
        // deep reorg can disconnect/connect across the boundary; wire cur->pprev so
        // Store3A undo/connect sees the true parent hash. Ownership is operation-scoped,
        // and any RESIDENT child linked to a scoped parent is edge-released on exit by
        // ReorgEdgeReleaseGuard (never a dangling pprev past this frame).
        BlockIndexSnapshot snap; std::string serr;
        if (reorgLive == NULL || reorgLive->ResolveBlockSnapshot(ph, &snap, &serr) != BlockIndexHotStatus::OK || !snap.found)
            return false;
        std::unique_ptr<uint256> ownHash(new uint256(snap.hash));
        std::unique_ptr<CBlockIndex> made(MaterializeCBlockIndexByValue(snap, ownHash.get()));
        pobj = made.get();
        cur->pprev = pobj; // link the walked child to its by-value parent
        if (mapBlockIndex.count(cur->GetBlockHash())) // only actual residents must be released
            w.vWireReleasedResident.push_back(cur);
        w.vMaterializedHash.push_back(std::move(ownHash));
        w.vMaterializedIdx.push_back(std::move(made));
        return true;
    };
    for (CBlockIndex* pindex = pindexBest; pindex != NULL && pindex->nHeight > w.nForkHeight; )
    {
        w.vDisconnect.push_back(pindex);
        if (pindex->nHeight - 1 <= w.nForkHeight)
            break; // reached the fork point; its object is not needed for disconnect
        uint256 ph; int phh; CBlockIndex* pobj = NULL;
        if (!resolveWalkParent(pindex, ph, phh, pobj))
        {
            if (pfNavigationFailure) *pfNavigationFailure = true;
            return error((ReorgErrPrefix(label)+"disconnect walk cannot reach the fork point from %s (h=%d): parent unresolvable or not retained (navigation failure; fail closed)").c_str(),
                         pindex->GetBlockHash().ToString().substr(0,20).c_str(), pindex->nHeight);
        }
        pindex = pobj;
    }

    // List of what to connect (C12: real objects; the candidate is a
    // freshly-accepted map-resident object, its ancestors resolve via pprev /
    // hashPrevStable, materialized by value below the residency floor).
    for (CBlockIndex* pindex = pindexNew; pindex != NULL && pindex->nHeight > w.nForkHeight; )
    {
        w.vConnect.push_back(pindex);
        if (pindex->nHeight - 1 <= w.nForkHeight)
            break;
        uint256 ph; int phh; CBlockIndex* pobj = NULL;
        if (!resolveWalkParent(pindex, ph, phh, pobj))
        {
            if (pfNavigationFailure) *pfNavigationFailure = true;
            return error((ReorgErrPrefix(label)+"connect walk cannot reach the fork point from %s (h=%d): parent unresolvable or not retained (navigation failure; fail closed)").c_str(),
                         pindex->GetBlockHash().ToString().substr(0,20).c_str(), pindex->nHeight);
        }
        pindex = pobj;
    }
    reverse(w.vConnect.begin(), w.vConnect.end());

    printf("%s: Disconnect %" PRIszu" blocks; %s..%s\n", label, w.vDisconnect.size(), w.forkHash.ToString().substr(0,20).c_str(), pindexBest->GetBlockHash().ToString().substr(0,20).c_str());
    printf("%s: Connect %" PRIszu" blocks; %s..%s\n", label, w.vConnect.size(), w.forkHash.ToString().substr(0,20).c_str(), pindexNew->GetBlockHash().ToString().substr(0,20).c_str());

    if (SyncTraceEnabled())
    {
        std::vector<uint256> vDisconnectHashes;
        vDisconnectHashes.reserve(w.vDisconnect.size());
        for (CBlockIndex* pindex : w.vDisconnect)
            vDisconnectHashes.push_back(pindex->GetBlockHash());
        std::vector<uint256> vConnectHashes;
        vConnectHashes.reserve(w.vConnect.size());
        for (CBlockIndex* pindex : w.vConnect)
            vConnectHashes.push_back(pindex->GetBlockHash());
        BlockRequestTraceReorg(
            g_nBlockTraceSourcePeer,
            w.forkHash, w.nForkHeight,
            pindexBest->GetBlockHash(), pindexBest->nHeight,
            pindexNew->GetBlockHash(), pindexNew->nHeight,
            vDisconnectHashes, vConnectHashes,
            CBigNum(pindexBest->nChainTrust).ToString(),
            CBigNum(pindexNew->nChainTrust).ToString());
    }

    return true;
}



// ---------------------------------------------------------------------------
static bool g_v2ActivePublishedByReorg = false;   // consumed by the G1 seam
static bool g_reorgAtomicFailStop = false;        // set on unrecoverable post-C A failure
// Bounded diagnostics (measured once per atomic reorg; test-visible).
static int32_t g_reorgAtomicCount = 0;
static int32_t g_reorgAtomicLastFork = -1;
static int32_t g_reorgAtomicLastDisc = 0;
static int32_t g_reorgAtomicLastConn = 0;
static uint64_t g_reorgAtomicLastOverlayEntries = 0;
static uint64_t g_reorgAtomicLastUndoOps = 0;
static int64_t g_reorgAtomicLastRssKb = 0;

static int64_t ReadVmRssKb()
{
    FILE* f = fopen("/proc/self/status", "r");
    if (f == NULL) return -1;
    char line[256]; int64_t kb = -1;
    while (fgets(line, sizeof(line), f) != NULL)
        if (strncmp(line, "VmRSS:", 6) == 0) { kb = strtoll(line + 6, NULL, 10); break; }
    fclose(f);
    return kb;
}

static bool ConsumeV2ActivePublishedByReorg()
{
    const bool v = g_v2ActivePublishedByReorg;
    g_v2ActivePublishedByReorg = false;
    return v;
}

void GetReorgAtomicStatsForTesting(ReorgAtomicStats* out)
{
    if (out == NULL) return;
    out->overlayArmed = (g_reorgBranchOverlay != NULL);
    out->trailArmed = g_reorgConnectTrailArmed;
    out->trailEntries = (int32_t)g_reorgConnectSupply.size();
    out->count = g_reorgAtomicCount;
    out->lastForkHeight = g_reorgAtomicLastFork;
    out->lastDisconnect = g_reorgAtomicLastDisc;
    out->lastConnect = g_reorgAtomicLastConn;
    out->lastOverlayEntries = g_reorgAtomicLastOverlayEntries;
    out->lastUndoOps = g_reorgAtomicLastUndoOps;
    out->lastRssKb = g_reorgAtomicLastRssKb;
}

// RAII: the fork-state overlay pointer must be NULL on EVERY exit path
// (success, validation failure, exception) — invariant 8.
struct ReorgOverlayScope
{
    explicit ReorgOverlayScope(CReorgBranchView* v)  { g_reorgBranchOverlay = v; }
    ~ReorgOverlayScope()                             { g_reorgBranchOverlay = NULL; }
};

// RAII: the ConnectBlock supply trail is armed ONLY for the V-phase loop and
// disarmed before C (the publication consumes a by-value snapshot).
struct ReorgVTrailScope
{
    ReorgVTrailScope()  { g_reorgConnectTrailArmed = true; }
    ~ReorgVTrailScope() { g_reorgConnectTrailArmed = false; }
};

// Function-scope guard (invariant 8): the V-phase ConnectBlock trail is left with
// entries on a rejected branch by design of the accounting seam; this clears it on
// EVERY exit path that does not complete the operation, so no temporary state
// survives a failed/aborted atomic reorg.
struct ReorgTrailExitGuard
{
    bool keep;
    ReorgTrailExitGuard() : keep(false) {}
    ~ReorgTrailExitGuard() { if (!keep) g_reorgConnectSupply.clear(); }
};

// Defined next to the operator-invalidate helpers further down; the atomic reorg
// settlement needs it here (see the wallet settlement at the end of ReorganizeAtomic).
static void s16_OperatorResyncWallet(int32_t fromHeight, int32_t toHeight);

static bool ReorganizeAtomic(CBlockIndex* pindexNew, bool* pfNavigationFailure,
                             bool* pfPostCommitFailure)
{
    ReorgTrailExitGuard trailExitGuard_;
    if (pfNavigationFailure) *pfNavigationFailure = false;
    if (pfPostCommitFailure) *pfPostCommitFailure = false;
    if (blockacctrace::Enabled()) blockacctrace::SetStage(5);
    printf("REORGANIZE-ATOMIC (V->C->A)\n");

    // Operator-invalidation gate (identical contract to Reorganize).
    {
        BlockIndexOperatorInvalidResult oir = IsBlockOperatorInvalidTyped(pindexNew);
        if (oir == BLOCK_INDEX_OPERATOR_UNAVAILABLE)
            return error("ReorganizeAtomic() : operator-invalid authority unavailable for %s (fail closed)",
                         pindexNew->GetBlockHash().ToString().substr(0, 20).c_str());
        if (oir == BLOCK_INDEX_OPERATOR_INVALID)
            return error("ReorganizeAtomic() : block %s (or an ancestor) is invalidated by the operator",
                         pindexNew->GetBlockHash().ToString().substr(0, 20).c_str());
    }

    CReorgWalk walk;
    if (!ReorgResolveBranches(pindexBest, pindexNew, walk, "REORG-ATOMIC", pfNavigationFailure))
        return false;
    // A pure ROLLBACK (operator rollback / crash heal: the target is a strict
    // ancestor of the active tip) has an EMPTY connect list by nature — the
    // atomic publication then IS the single TruncateActiveTo to the fork
    // (the connected A suffix was accepted before; no new blocks to
    // re-validate). This is NOT a legacy fallback: the same V→C→A protocol
    // with an empty branch validates nothing new and commits nothing except
    // the single tip.meta truncation. A no-op reorg (BOTH lists empty) is
    // still refused fail-closed.
    if (walk.vConnect.empty() && walk.vDisconnect.empty())
        return error("ReorganizeAtomic() : empty branch (nothing to disconnect or connect) — refusing to perform a no-op reorg (fail closed)");
    const bool fTruncateOnly = walk.vConnect.empty();

    // ---- prerequisites: the SINGLE V2 authority + the armed Store3A. Any
    // missing piece is fail-closed: there is no alternate reorg executor.
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (live == NULL || !live->IsOpen())
        return error("ReorganizeAtomic() : V2 authoritative live authority unavailable (fail closed)");
    cs::store3a::CommitStore3A* store = s16::g_chainObserve.store;
    if (!(s16::g_chainObserve.enabled && s16::g_chainObserve.hardFail && store != NULL && store->opened()))
        return error("ReorganizeAtomic() : armed Store3A authority unavailable (fail closed)");

    // A pending multi-block store batch is not durable yet and peekUndo reads the
    // COMMITTED undo region only: flush first (the same S2.1 pre-undo contract
    // DisconnectBlock uses). Failure is fatal for the V-phase.
    if (!s16::g_chainObserve.pending.empty() && !s16::g_chainObserve.FlushPending())
    {
        s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
        return error("ReorganizeAtomic() : Store3A batch flush before the V-phase FAILED (%s) — fail-closed",
                     s16::g_chainObserve.lastOpError.c_str());
    }

    // The disconnected tip must be the SAME state in every authority. A mismatch
    // is exactly the duplicated-authority condition this protocol exists to
    // remove; never paper over it.
    const uint256 baseTipHash = pindexBest->GetBlockHash();
    const int32_t baseTipHeight = pindexBest->nHeight;
    const BlockIndexTipAuthority* tipAuth = live->TipAuthority();
    const BlockIndexTipRead tipRead = tipAuth ? tipAuth->GetTip() : BlockIndexTipRead();
    // The committed base is the mutable tip when one exists; in the immutable-base
    // window (no logical tip yet — e.g. a reorg whose fork IS the base tip) it is
    // the BASE tip identity, the same rule every extension decision uses.
    const uint256 committedHash = (tipRead.status == BLOCK_INDEX_TIP_OK) ? tipRead.record.hash
                                   : (tipAuth ? tipAuth->BaseTipHash() : uint256(0));
    const int32_t committedHeight = (tipRead.status == BLOCK_INDEX_TIP_OK) ? tipRead.height
                                   : AuthoritativeBaseTipHeight();
    if (tipAuth == NULL || committedHash != baseTipHash || committedHeight != baseTipHeight)
        return error("ReorganizeAtomic() : committed V2 tip (%s h=%d) does not match the reorg base (%s h=%d) — refusing the atomic reorg (fail closed; restart reconciles)",
                     committedHash.ToString().substr(0,20).c_str(), committedHeight,
                     baseTipHash.ToString().substr(0,20).c_str(), baseTipHeight);
    {
        cs::Hash storeTip = store->tipHash();
        if (memcmp(storeTip.data(), baseTipHash.begin(), 32) != 0 || store->tipHeight() != baseTipHeight)
        {
            char storeHex[17] = {0};
            for (int bi = 0; bi < 8; ++bi) snprintf(storeHex + bi*2, 3, "%02x", (unsigned)storeTip.data()[bi]);
            return error("ReorganizeAtomic() : Store3A tip (%s h=%d) does not match the reorg base (%s h=%d) — refusing the atomic reorg (fail closed; restart reconciles)",
                         storeHex, store->tipHeight(),
                         baseTipHash.ToString().substr(0,20).c_str(), baseTipHeight);
        }
    }

    // ---- V-a: rebuild the FORK state from the read-only undo log. peekUndo
    // never mutates (S1-c); an undo-horizon miss is INFRASTRUCTURE, not a
    // consensus-invalid candidate.
    CReorgBranchView overlay(store, walk.nForkHeight);
    uint64_t overlayUndoOps = 0;
    for (size_t i = 0; i < walk.vDisconnect.size(); ++i)
    {
        CBlockIndex* pindex = walk.vDisconnect[i];
        cs::Hash bh; memcpy(bh.data(), pindex->GetBlockHash().begin(), 32);
        cs::store3a::UndoRecord rec; cs::ChainError ue;
        if (!store->peekUndo(bh, &rec, &ue))
        {
            if (pfNavigationFailure) *pfNavigationFailure = true;
            return error("ReorganizeAtomic() : read-only undo peek FAILED for %s at height %d (%s) — the fork state cannot be reconstructed within the undo horizon (fail closed; candidate NOT marked consensus-invalid)",
                         pindex->GetBlockHash().ToString().substr(0,20).c_str(), (int)pindex->nHeight, ue.str().c_str());
        }
        if (rec.height != pindex->nHeight || memcmp(rec.blockHash.data(), bh.data(), 32) != 0)
            return error("ReorganizeAtomic() : undo record identity mismatch for %s at height %d (record h=%d) — fail closed",
                         pindex->GetBlockHash().ToString().substr(0,20).c_str(), (int)pindex->nHeight, (int)rec.height);
        overlay.applyUndo(rec);
        overlayUndoOps += rec.ops.size();
    }

    // ---- V-b: validate the ENTIRE branch against the overlay. The Connect
    // supply trail is armed so ReorgActiveTo's per-block publication gate sees
    // exactly the same ConnectBlock accounting (single authoritative
    // computation; no duplicate MoneySupply math). For a pure truncate-only
    // reorg there are no branch blocks to validate; everything else is
    // skipped and the single TruncateActiveTo below is the entire commit.
    int64_t forkSupply = 0;
    if (fTruncateOnly)
    {
        printf("REORG-ATOMIC (TRUNCATE-ONLY): disconnect-only rollback to fork=%d (the committed A suffix is being removed; no new blocks)\\n", walk.nForkHeight);
    }
    else
    {
    BlockIndexSnapshot fs; std::string ferr;
    if (live->ResolveBlockSnapshot(walk.forkHash, &fs, &ferr) != BlockIndexHotStatus::OK || !fs.found)
        return error("ReorganizeAtomic() : fork supply anchor %s at height %d cannot be resolved by value (%s) — fail closed",
                     walk.forkHash.ToString().substr(0,20).c_str(), walk.nForkHeight, ferr.c_str());
    forkSupply = fs.nMoneySupply;
    }
    g_reorgConnectSupply.clear();
    if (!fTruncateOnly)
    {
        ReorgOverlayScope overlayScope_(&overlay);
        ReorgVTrailScope vTrailScope_;
        int64_t accSupply = forkSupply;
        for (size_t i = 0; i < walk.vConnect.size(); ++i)
        {
            CBlockIndex* pindex = walk.vConnect[i];
            CBlock block;
            if (!block.ReadFromDisk(pindex))
            {
                if (pfNavigationFailure) *pfNavigationFailure = true;   // local block data: infrastructure, not consensus
                return error("ReorganizeAtomic() : ReadFromDisk for V-phase failed at height %d (fail closed; nothing committed; candidate NOT marked invalid)",
                             (int)pindex->nHeight);
            }
            CConnectSupplyAccounting acc;
            if (!block.ConnectBlock(pindex, true, &acc))
                return error("ReorganizeAtomic() : V-phase consensus validation FAILED at height %d — nothing committed, Store3A untouched, candidate rejected",
                             (int)pindex->nHeight);
            std::string invErr;
            if (!CheckBlockSupplyInvariant(acc, accSupply, &invErr))
                return error("ReorganizeAtomic() : V-phase MONEY SUPPLY INVARIANT FAILED at height %d: %s — nothing committed",
                             (int)pindex->nHeight, invErr.c_str());
            if (acc.supply != pindex->nMoneySupply)
                return error("ReorganizeAtomic() : V-phase index/connected supply mismatch at height %d (record %lld != connected %lld) — nothing committed",
                             (int)pindex->nHeight, (long long)pindex->nMoneySupply, (long long)acc.supply);
            accSupply = acc.supply;

            // Cross-block overlay update (validated block only): a later block of
            // the branch MUST see these spends/creations (invariant 1). Spends
            // first, then creations, in transaction order — identical to driving
            // the store block by block.
            for (size_t t = 0; t < block.vtx.size(); ++t)
            {
                const CTransaction& tx = block.vtx[t];
                if (!tx.IsCoinBase())
                {
                    for (size_t vi = 0; vi < tx.vin.size(); ++vi)
                    {
                        cs::OutPoint k; memcpy(k.txid.data(), tx.vin[vi].prevout.hash.begin(), 32); k.n = tx.vin[vi].prevout.n;
                        overlay.markSpent(k);
                    }
                }
                const uint256 txh = tx.GetHash();
                for (size_t j = 0; j < tx.vout.size(); ++j)
                {
                    cs::OutPoint k; memcpy(k.txid.data(), txh.begin(), 32); k.n = (uint32_t)j;
                    cs::Coin c;
                    c.value = tx.vout[j].nValue;
                    c.script.assign(tx.vout[j].scriptPubKey.begin(), tx.vout[j].scriptPubKey.end());
                    c.height = (int32_t)pindex->nHeight;
                    c.nTime = tx.nTime;
                    c.fCoinBase = tx.IsCoinBase();
                    c.fCoinStake = tx.IsCoinStake();
                    overlay.addCreated(k, c);
                }
            }
            overlay.branchTime[(int32_t)pindex->nHeight] = (int64_t)pindex->nTime;
        }
    }   // trail disarmed, overlay detached — BEFORE any durable step (invariant 8)

    g_reorgAtomicLastOverlayEntries = (uint64_t)overlay.entryCount();
    g_reorgAtomicLastUndoOps = overlayUndoOps;

    // ---- winner + base-tip immutability, checked IMMEDIATELY before commit,
    // under the same cs_main serialisation that guards every accept path.
    if (fTruncateOnly)
    {
        // Rollback regime: the "winner" identity is the ANCESTOR itself — the
        // candidate must BE the fork (strict ancestor of the active tip);
        // a trust comparison is meaningless across an operator-directed
        // rollback (the caller explicitly demands the lower, valid prefix).
        if (pindexNew->nHeight != walk.nForkHeight ||
            pindexNew->GetBlockHash() != walk.forkHash)
            return error("ReorganizeAtomic() : truncate-only reorg candidate %s (h=%d) is not the resolved fork %s (h=%d) — refusing (fail closed; nothing committed)",
                         pindexNew->GetBlockHash().ToString().substr(0,20).c_str(), pindexNew->nHeight,
                         walk.forkHash.ToString().substr(0,20).c_str(), walk.nForkHeight);
    }
    else
    {
        // Takeover regime: the candidate branch must strictly outweigh the
        // active tip (the caller's trust decision is re-verified at commit).
        if (!(pindexNew->nChainTrust > pindexBest->nChainTrust))
            return error("ReorganizeAtomic() : candidate cumulative trust is not greater than the active tip at commit time (fail closed; nothing committed)");
    }
    if (pindexBest->GetBlockHash() != baseTipHash || pindexBest->nHeight != baseTipHeight)
        return error("ReorganizeAtomic() : active base tip moved during the V-phase (%s h=%d -> %s h=%d) (fail closed; nothing committed)",
                     baseTipHash.ToString().substr(0,20).c_str(), baseTipHeight,
                     pindexBest->GetBlockHash().ToString().substr(0,20).c_str(), pindexBest->nHeight);
    {
        const BlockIndexTipRead recheck = tipAuth->GetTip();
        const uint256 recheckHash = (recheck.status == BLOCK_INDEX_TIP_OK) ? recheck.record.hash : tipAuth->BaseTipHash();
        const int32_t recheckHeight = (recheck.status == BLOCK_INDEX_TIP_OK) ? recheck.height : AuthoritativeBaseTipHeight();
        cs::Hash storeTip = store->tipHash();
        if (recheckHash != baseTipHash || recheckHeight != baseTipHeight ||
            memcmp(storeTip.data(), baseTipHash.begin(), 32) != 0 || store->tipHeight() != baseTipHeight)
            return error("ReorganizeAtomic() : authority/store base tip changed during the V-phase (fail closed; nothing committed)");
    }

    // S1-d fault-injection seam (V complete, commit NOT yet performed): models a
    // crash/abort at the V->C boundary; nothing durable may change.
    if (MainFailpointHitForTesting("FP_REORG_BEFORE_C"))
        return error("ReorganizeAtomic() : FP_REORG_BEFORE_C — abort at the V->C boundary (nothing committed; Store3A untouched)");

    // ---- C: ONE atomic publication of the whole branch (single ReorgActiveTo).
    {
        std::string perr;
        if (!PublishAuthoritativeLiveTailReorg(walk.nForkHeight, walk.vConnect, &perr))
        {
            // ReorgActiveTo is fail-closed: no partial branch is published. The
            // connect trail is cleared so no stale accounting can be reused.
            g_reorgConnectSupply.clear();
            // Never mark the candidate consensus-invalid for a commit-stage I/O
            // failure. If the tip nevertheless moved (a partially-durable failure
            // inside ReorgActiveTo), enter fail-stop: block acceptance stops and a
            // restart reconciles; the committed-prefix state is never re-published.
            const BlockIndexTipRead after = tipAuth->GetTip();
            const uint256 afterHash = (after.status == BLOCK_INDEX_TIP_OK) ? after.record.hash : baseTipHash;
            if (afterHash != baseTipHash)
            {
                g_reorgAtomicFailStop = true;
                s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
                return error("ReorganizeAtomic() : atomic publication FAILED after moving the tip (%s -> %s): %s — FAIL-STOP (restart reconciles)",
                             baseTipHash.ToString().substr(0,20).c_str(), afterHash.ToString().substr(0,20).c_str(), perr.c_str());
            }
            if (pfNavigationFailure) *pfNavigationFailure = true;   // infrastructure, not consensus
            return error("ReorganizeAtomic() : atomic publication (ReorgActiveTo) FAILED: %s — nothing applied to Store3A, tip unchanged (fail closed; candidate NOT marked invalid)",
                         perr.c_str());
        }
    }
    g_reorgConnectSupply.clear();   // consumed by the publication gate
    trailExitGuard_.keep = true;    // exit guard: nothing to clear beyond this point
    g_v2ActivePublishedByReorg = true;
    g_reorgAtomicLastFork = walk.nForkHeight;
    g_reorgAtomicLastDisc = (int32_t)walk.vDisconnect.size();
    g_reorgAtomicLastConn = (int32_t)walk.vConnect.size();
    ++g_reorgAtomicCount;           // the commit HAS happened; count before the seam
    g_reorgAtomicLastRssKb = ReadVmRssKb();
    // S1 acceptance harness (TEST-ONLY, inert without the env var): deterministic
    // hold at the durable C->A boundary so an EXTERNAL supervisor can SIGKILL this
    // process with nothing of the A-phase applied. Durable state at this point is
    // exactly: V2 tip committed to the new branch, Store3A still on the old one.
    if (const char* holdMs = getenv("RX_REORG_HOLD_AFTER_C_MS"))
    {
        const long hold = atol(holdMs);
        if (hold > 0)
        {
            // stderr: the test harness may redirect stdout; the supervisor polls
            // this file and must see the marker deterministically.
            fprintf(stderr, "REORG-HOLD-AFTER-C pid=%d hold_ms=%ld fork=%d conn=%" PRIszu"\n",
                    (int)getpid(), hold, walk.nForkHeight, walk.vConnect.size());
            fflush(stderr);
            // Durable evidence of EXACTLY what the C phase committed, written
            // before the supervisor kills us (test-only file, env-gated).
            if (const char* markerPath = getenv("RX_REORG_HOLD_MARKER_FILE"))
            {
                FILE* mf = fopen(markerPath, "w");
                if (mf != NULL)
                {
                    fprintf(mf, "commit_height=%d\ncommit_hash=%s\nstore_height_before=%d\n",
                            pindexNew->nHeight, pindexNew->GetBlockHash().ToString().c_str(),
                            (int)baseTipHeight);
                    fflush(mf);
                    fclose(mf);
                }
            }
            fflush(NULL);
            usleep((useconds_t)hold * 1000);
        }
    }
    // S1-d crash-matrix seam: a process crash exactly here leaves IDENTICAL durable
    // state (V2 tip committed, Store3A still on the old branch). The one-shot
    // failpoint models that boundary deterministically in-process.
    if (MainFailpointHitForTesting("FP_REORG_AFTER_C_BEFORE_A"))
    {
        if (pfPostCommitFailure) *pfPostCommitFailure = true;
        g_reorgAtomicFailStop = true;   // the committed tip must survive in mapBlockIndex
        s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
        s16::g_chainObserve.lastOpError = "FP_REORG_AFTER_C_BEFORE_A";
        return error("ReorganizeAtomic() : FP_REORG_AFTER_C_BEFORE_A — post-commit A-phase boundary (index tip committed, store on the old branch; restart/reconcile must heal)");
    }
    printf("REORG-ATOMIC: committed base=%d/%s cand=%d/%s fork=%d/%s disc=%" PRIszu" conn=%" PRIszu" undoOps=%llu overlayEntries=%" PRIszu" rss=%lldKB\n",
           baseTipHeight, baseTipHash.ToString().substr(0,16).c_str(),
           pindexNew->nHeight, pindexNew->GetBlockHash().ToString().substr(0,16).c_str(),
           walk.nForkHeight, walk.forkHash.ToString().substr(0,16).c_str(),
           walk.vDisconnect.size(), walk.vConnect.size(),
           (unsigned long long)overlayUndoOps, overlay.entryCount(), (long long)g_reorgAtomicLastRssKb);

    // ---- A: apply the committed branch to Store3A. Any failure here means the
    // V2 tip is AHEAD of the store: NEVER return a success status with an
    // inconsistent pair (invariant 7).
    bool aOk = true;
    std::string aErr;
    list<CTransaction> vResurrect;
    {
        // Disconnect the old branch (undo-store), collecting resurrectable txs.
        for (size_t i = 0; i < walk.vDisconnect.size() && aOk; ++i)
        {
            CBlockIndex* pindex = walk.vDisconnect[i];
            CBlock block;
            if (!block.ReadFromDisk(pindex)) { aOk = false; aErr = "ReadFromDisk for disconnect"; break; }
            if (!block.DisconnectBlock(pindex)) { aOk = false; aErr = strprintf("DisconnectBlock %s", pindex->GetBlockHash().ToString().substr(0,20).c_str()); break; }
            BOOST_REVERSE_FOREACH(const CTransaction& tx, block.vtx)
                if (!(tx.IsCoinBase() || tx.IsCoinStake()) && pindex->nHeight > Checkpoints::GetTotalBlocksEstimate())
                    vResurrect.push_front(tx);
            // Clear setStakeSeen as soon as a stake block is disconnected (same
            // effect as Reorganize's post-loop sweep, applied incrementally).
            if (pindex->IsProofOfStake())
                setStakeSeen.erase(make_pair(pindex->prevoutStake, pindex->nStakeTime));
        }
        // Connect the committed branch.
        vector<CTransaction> vDelete;
        for (size_t i = 0; i < walk.vConnect.size() && aOk; ++i)
        {
            CBlockIndex* pindex = walk.vConnect[i];
            CBlock block;
            if (!block.ReadFromDisk(pindex)) { aOk = false; aErr = "ReadFromDisk for connect"; break; }
            if (!IsInitialBlockDownload()) GetCollateralnodeRanks(pindex);
            if (!block.ConnectBlock(pindex)) { aOk = false; aErr = strprintf("ConnectBlock %s", pindex->GetBlockHash().ToString().substr(0,20).c_str()); break; }
            for (const CTransaction& tx : block.vtx)
                vDelete.push_back(tx);
        }
        if (aOk)
        {
            // pnext wiring + mempool settlement (identical to Reorganize).
            for (CBlockIndex* pindex : walk.vDisconnect)
                if (pindex->pprev) pindex->pprev->pnext = NULL;
            for (CBlockIndex* pindex : walk.vConnect)
                if (pindex->pprev) pindex->pprev->pnext = pindex;
            for (CTransaction& tx : vResurrect)
                tx.AcceptToMemoryPool();
            for (CTransaction& tx : vDelete) {
                mempool.remove(tx);
                mempool.removeConflicts(tx);
            }
        }
    }
    if (!aOk)
    {
        // The branch IS committed (index-first). Drive Store3A to the committed
        // tip with the deterministic startup recovery (forward replay / unwind +
        // TX-LOC C4). Success = consistent pair, continue settlement. Failure =
        // explicit fail-stop: no further block acceptance (hardFail gate), the
        // caller must NOT mark the committed block invalid, restart reconciles.
        std::string rerr;
        const bool reconciled = s16::ReconcileStore3AToChain(store, &rerr);
        if (!reconciled)
        {
            s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
            s16::g_chainObserve.lastOpError = rerr;
            g_reorgAtomicFailStop = true;
            return error("ReorganizeAtomic() : A-phase FAILED (%s) AFTER the atomic commit and the deterministic reconcile also FAILED (%s) — FAIL-STOP: block acceptance stops, restart repairs the store (index tip stays committed)",
                         aErr.c_str(), rerr.c_str());
        }
        // Store now equals the committed tip: finish the settlement that the
        // interrupted A-phase would have produced.
        for (CBlockIndex* pindex : walk.vConnect)
            if (pindex->pprev) pindex->pprev->pnext = pindex;
        for (CTransaction& tx : vResurrect)
            tx.AcceptToMemoryPool();
        printf("REORG-ATOMIC: A-phase recovered deterministically by reconcile after '%s'\n", aErr.c_str());
    }

    // Wallet settlement, at the ONLY correct point: after the atomic V->C->A commit
    // has fully succeeded (index tip, Store3A and TX-LOC all on the new branch).
    // This path never drives ConnectBlock/DisconnectBlock, so without this the wallet
    // keeps the pre-reorg view — spent flags from the disconnected blocks and no
    // knowledge of the connected ones — and the balance disagrees with the already
    // correct UTXO set until an unrelated block arrives or the node restarts.
    s16_OperatorResyncWallet(walk.nForkHeight + 1,
                             walk.nForkHeight + (int32_t)walk.vConnect.size());

    CollateralNReorgBlock = true;
    printf("REORG-ATOMIC: done\n");
    return true;
}


// Called from inside SetBestChain: attaches a block to the new best chain being built
bool CBlock::SetBestChainInner(CBlockIndex *pindexNew)
{
    uint256 hash = GetHash();

    // Operator-invalidation gate (defense in depth; the primary gate is in
    // SetBestChain, which precedes every SetBestChainInner call).
    // PM1-P0-06 A1: authoritative by-value verdict; fail closed if unavailable.
    {
        BlockIndexOperatorInvalidResult oir = IsBlockOperatorInvalidTyped(pindexNew);
        if (oir == BLOCK_INDEX_OPERATOR_UNAVAILABLE)
            return error("SetBestChainInner() : operator-invalid authority unavailable for %s (fail closed)",
                         pindexNew->GetBlockHash().ToString().substr(0, 20).c_str());
        if (oir == BLOCK_INDEX_OPERATOR_INVALID)
            return error("SetBestChainInner() : block %s (or an ancestor) is invalidated by the operator",
                         pindexNew->GetBlockHash().ToString().substr(0, 20).c_str());
    }

    // Adding to current best branch. Store3A commits the block's chainstate
    // atomically inside ConnectBlock; BI-V2 owns the tip, so there is no
    // separate best-chain write and no transaction to commit here.
    {
        ibdactivepath::ActivePathTimer ibdChainStateCommitTimer(
            ibdactivepath::GetCounters().chainstate_commit_us_total,
            ibdactivepath::GetCounters().chainstate_commit_us_max,
            ibdactivepath::GetCounters().chainstate_commit_count,
            "chainstate_commit", pindexNew->nHeight);
        if (!ConnectBlock(pindexNew))
        {
            InvalidChainFound(pindexNew);
            return false;
        }
    }

    if (pindexNew->pprev)
        pindexNew->pprev->pnext = pindexNew;

    // Delete redundant memory transactions
    for (CTransaction& tx : vtx)
        mempool.remove(tx);


    return true;
}

bool CBlock::SetBestChain(CBlockIndex* pindexNew)
{
    ibdactivepath::ActivePathTimer ibdSetBestChainTimer(
        ibdactivepath::GetCounters().setbestchain_us_total,
        ibdactivepath::GetCounters().setbestchain_us_max,
        ibdactivepath::GetCounters().setbestchain_count,
        "setbestchain", pindexNew->nHeight);
    // Operator-invalidation gate: never activate a chain that descends from an
    // operator-invalidated block, regardless of how it reached SetBestChain.
    // PM1-P0-06 A1: authoritative by-value verdict; fail closed if unavailable.
    {
        BlockIndexOperatorInvalidResult oir = IsBlockOperatorInvalidTyped(pindexNew);
        if (oir == BLOCK_INDEX_OPERATOR_UNAVAILABLE)
            return error("SetBestChain() : operator-invalid authority unavailable for %s (fail closed)",
                         pindexNew->GetBlockHash().ToString().substr(0, 20).c_str());
        if (oir == BLOCK_INDEX_OPERATOR_INVALID)
            return error("SetBestChain() : block %s (or an ancestor) is invalidated by the operator",
                         pindexNew->GetBlockHash().ToString().substr(0, 20).c_str());
    }
    if (g_testFailSetBestChainAfterCommit)
        return false;
    uint256 hash = GetHash();
    ibdblocklatency::RecordSetBestChainBegin(hash);
    const uint256 hashOldBest = hashBestChain;
    const int nOldBestHeight = nBestHeight;
    const bool fReorgPath = (hashPrevBlock != hashOldBest);
    if (pindexGenesisBlock == NULL && hash == GetGenesisBlockHash())
    {
        pindexGenesisBlock = pindexNew;
    }
    else if (hashPrevBlock == hashBestChain)
    {
        if (!SetBestChainInner(pindexNew))
            return error("SetBestChain() : SetBestChainInner failed");
    }
    else
    {
        // ---- ATOMIC-REORG (S1-d2): the branch replacement is ONE atomic
        // operation (V -> C -> A) over the WHOLE fork+1..pindexNew branch.
        // The old deferral split (connect the fork child here, postpone the
        // trust-dominant suffix) is obsolete: the atomic protocol validates,
        // publishes and applies the complete branch, so no intermediate
        // committed prefix can exist at any point.
        //
        // Production (authoritative startup) uses ONLY the atomic path. The
        // non-authoritative residual retains the legacy A-before-C execution,
        // but it is unreachable in production: init.cpp refuses every
        // non-authoritative start (InitError), so this is NOT a second
        // production reorg path.
        // S1-e: the ATOMIC path is the ONLY reorg executor.
        // ReorganizeAtomic's prerequisites are fail-closed, so a missing
        // authority pair can never silently alternate to a legacy path (no
        // second reorg executor exists; nothing else changes the active tip
        // outside Block Index V2).
        bool fReorgNavFailure = false;
        bool fReorgPostCommit = false;
        const bool reorgOk = ReorganizeAtomic(pindexNew, &fReorgNavFailure, &fReorgPostCommit);
        if (!reorgOk)
        {
            if (fReorgPostCommit || g_reorgAtomicFailStop)
                return error("SetBestChain() : atomic reorg failed AFTER the durable commit — FAIL-STOP (the block is NOT marked invalid; block acceptance stops; restart reconciles the store)");
            if (fReorgNavFailure)
                return error("SetBestChain() : reorg could not navigate the V2 sparse-hot/by-value ancestry; the candidate is NOT marked consensus-invalid");
            InvalidChainFound(pindexNew);
            return error("SetBestChain() : reorg failed");
        }
    }

    // Update best block in wallet (so we can detect restored wallets)
    bool fIsInitialDownload = IsInitialBlockDownload();
    if (!fIsInitialDownload)
    {
        const CBlockLocator locator(pindexNew);
        ibdactivepath::ActivePathTimer ibdWalletCallbackTimer(
            ibdactivepath::GetCounters().wallet_callback_us_total,
            ibdactivepath::GetCounters().wallet_callback_us_max,
            ibdactivepath::GetCounters().wallet_callback_count,
            "wallet_callback", pindexNew->nHeight);
        ::SetBestChain(locator);
    }

    if (IbdHeadersControlPlaneEnabled())
        TraceIbdHeadersObserverEvent("connect", NULL, hash, pindexNew->nHeight);
    // New best block
    hashBestChain = hash;
    pindexBest = pindexNew;
    BumpMiningTipGeneration();   // BPMR-FIX1: mining workers must see a new tip
    pblockindexFBBHLast = NULL;
    nBestHeight = pindexBest->nHeight;
    nBestChainTrust = pindexNew->nChainTrust;
    nTimeBestReceived = GetTime();
    if (IbdHeadersControlPlaneEnabled())
        g_ibdHeadersObserver.UpdateAnchor(hashBestChain, nBestHeight);
    mempool.AddTransactionsUpdated(1);
    // A new active tip invalidates the locator context of any pending
    // frontier getblocks response; refuse the exemption rather than admit a
    // block whose connection point has moved.
    InvalidateFrontierOnTipChange();
    ibdmetrics::Get().setbestchain_commits.fetch_add(1, std::memory_order_relaxed);

    uint256 nBestBlockTrust = (pindexBest->nHeight != 0 && pindexBest->pprev != NULL) ? (pindexBest->nChainTrust - pindexBest->pprev->nChainTrust) : pindexBest->nChainTrust;

    printf("SetBestChain: new best=%s  height=%d  trust=%s  blocktrust=%" PRId64"  date=%s\n",
      hashBestChain.ToString().substr(0,20).c_str(), nBestHeight,
      CBigNum(nBestChainTrust).ToString().c_str(),
      nBestBlockTrust.Get64(),
      DateTimeStrFormat("%x %H:%M:%S", pindexBest->GetBlockTime()).c_str());
    if (SyncTraceEnabled())
        BlockRequestTraceSetBestChainCommit(
            g_nBlockTraceSourcePeer, hashOldBest, nOldBestHeight,
            hashBestChain, nBestHeight, fReorgPath,
            (int64_t)pindexBest->GetBlockTime());

    nTimeBestReceived = GetTime();

    // Check the version of the last 100 blocks to see if we need to upgrade:
    if (!fIsInitialDownload)
    {
        int nUpgraded = 0;
        const CBlockIndex* pindex = pindexBest;
        for (int i = 0; i < 100 && pindex != NULL; i++)
        {
            if (pindex->nVersion > CBlock::CURRENT_VERSION)
                ++nUpgraded;
            pindex = pindex->pprev;
        }
        if (nUpgraded > 0)
            printf("SetBestChain: %d of last 100 blocks above version %d\n", nUpgraded, CBlock::CURRENT_VERSION);
        if (nUpgraded > 100/2)
            // strMiscWarning is read by GetWarnings(), called by Qt and the JSON-RPC code to warn the user:
            strMiscWarning = _("Warning: This version is obsolete, upgrade required!");
    }

    std::string strCmd = GetArg("-blocknotify", "");

    if (!fIsInitialDownload && !strCmd.empty())
    {
        boost::replace_all(strCmd, "%s", hashBestChain.GetHex());
        boost::thread t(runCommand, strCmd); // thread runs free
    }

    ibdblocklatency::RecordBlockConnected(GetHash(), nBestHeight);

    return true;
}

// ppcoin: total coin age spent in transaction, in the unit of coin-days.
// Only those coins meeting minimum age requirement counts. As those
// transactions not in main chain are not currently indexed so we
// might not find out about their coin age. Older transactions are
// guaranteed to be in main chain by sync-checkpoint. This rule is
// introduced to help nodes establish a consistent view of the coin
// age (trust score) of competing branches.
bool CTransaction::GetCoinAge(uint64_t& nCoinAge) const
{
    CBigNum bnCentSecond = 0;  // coin age in the unit of cent-seconds
    nCoinAge = 0;

    if (IsCoinBase())
        return true;

    for (const CTxIn& txin : vin)
    {
        // First try finding the previous transaction in database
        CTransaction txPrev;
        CTxIndex txindex;
        if (!txPrev.ReadFromDisk(txin.prevout, txindex))
            continue;  // previous transaction not in main chain
        if (nTime < txPrev.nTime)
            return false;  // Transaction timestamp violation

        // Read block header
        CBlock block;
        if (!block.ReadFromDisk(txindex.pos.nFile, txindex.pos.nBlockPos, false))
            return false; // unable to read block of previous transaction
        if (block.GetBlockTime() + nStakeMinAge > nTime)
            continue; // only count coins meeting min age requirement

        int64_t nValueIn = txPrev.vout[txin.prevout.n].nValue;
        // Cap coin age to 1 year (post-fork only)
        int64_t nTimeDiff = nTime - txPrev.nTime;
        if (nBestHeight >= FORK_HEIGHT_TIGHTER_DRIFT && nTimeDiff > 365 * 24 * 60 * 60)
            nTimeDiff = 365 * 24 * 60 * 60;
        bnCentSecond += CBigNum(nValueIn) * nTimeDiff / CENT;

        if (fDebug && GetBoolArg("-printcoinage"))
            printf("coin age nValueIn=%" PRId64" nTimeDiff=%d bnCentSecond=%s\n", nValueIn, nTime - txPrev.nTime, bnCentSecond.ToString().c_str());
    }

    CBigNum bnCoinDay = bnCentSecond * CENT / COIN / (24 * 60 * 60);
    if (fDebug && GetBoolArg("-printcoinage"))
        printf("coin age bnCoinDay=%s\n", bnCoinDay.ToString().c_str());
    nCoinAge = bnCoinDay.getuint64();
    return true;
}

// ppcoin: total coin age spent in block, in the unit of coin-days.
bool CBlock::GetCoinAge(uint64_t& nCoinAge) const
{
    nCoinAge = 0;

    for (const CTransaction& tx : vtx)
    {
        uint64_t nTxCoinAge;
        if (tx.GetCoinAge(nTxCoinAge))
            nCoinAge += nTxCoinAge;
        else
            return false;
    }

    if (nCoinAge == 0) // block coin age minimum 1 coin-day
        nCoinAge = 1;
    if (fDebug && GetBoolArg("-printcoinage"))
        printf("block coin age total nCoinDays=%" PRId64"\n", nCoinAge);
    return true;
}

// core perf (cutover publication contract): the authoritative publication
// decision for a block that became best.
//
// EXTENSION means the accepted block's parent IS the parent identity the
// authority has already validated:
//   * the LOGICAL tip (durable boundary + buffered window) when the authority
//     holds one, or
//   * the immutable base tip S while the FIRST pending window is still empty
//     (no durable tip yet, nothing buffered).
//
// It is NOT enough for the durable tip to be absent: "no tip yet" is the state
// of every fresh IBD, and treating it as a blanket extension would splice a
// competing branch (same height, different parent) onto the active chain -- the
// dense-height check alone cannot see a parent mismatch. When the caller cannot
// name the expected parent (zero hash) the decision must fall through to the
// cutover path, which validates attachment against the fork block and fails
// closed if the branch does not attach.
//
// During IBD with -tipcommitbatch=N the DURABLE published tip lags the logical
// tip by up to N buffered appends, so a decision taken against the durable tip
// misroutes every block that follows a buffered append into the CUTOVER path:
// the publish then presents a branch whose first block is already active
// (fork = durable tip, branch = [pending_tip, new]) and ReorgActiveTo has to
// truncate and re-attach the whole active prefix for a plain extension -- an
// O(tip) store walk per accepted block (the core seek storm).
//
// The durable tip stays the reference for a REAL cutover (a same-height
// replacement or a fork below the logical tip) and remains the argument the
// cutover publishes against; logical/durable convergence is required only at a
// confirmed durable boundary (batch flush / authority transition / Close).
bool IsAuthoritativeActiveExtension(const uint256& parentHash,
                                    const uint256& expectedParentHash)
{
    if (parentHash == uint256(0) || expectedParentHash == uint256(0))
        return false; // no identity to compare -> never a fast-path extension
    return parentHash == expectedParentHash;
}

// core durability order: is the mutable-tip commit boundary compatible with the
// Store3A durability barrier?
//
// Store3A commits a batch at the barrier; the block index publishes the SAME
// height in AddToBlockIndex(H), i.e. AFTER ConnectBlock(H) has returned. The
// barrier is therefore moved to the NEXT block's connect (see the observe hook),
// so the store never commits a height the index has not published. That works
// only while the tip boundary is not COARSER than the store barrier: with
// tipBatch > storeBatch the store would get up to (tipBatch - storeBatch) blocks
// ahead of the index, and a crash there leaves a state the startup reconcile
// rejects (the store tip is not in the block index -> fail closed, node cannot
// start). A combination that violates this is REFUSED at startup rather than
// silently producing an unrestartable node.
bool IsTipBatchCompatibleWithStoreBarrier(int64_t tipBatch, int64_t storeBatch)
{
    if (tipBatch <= 1)
        return true;                 // per-block publication: the pre-existing contract
    if (storeBatch <= 0)
        return false;                // no barrier configured -> cannot bound the lead
    return tipBatch <= storeBatch;
}

// H6E: the CURRENT V2 owner of a best-chain
// CUTOVER. A newly-best block that is not a direct child of the currently
// published live tip is not an append: it replaces (part of) the published
// active chain. BlockIndexTipAuthority::Append is extension-only and correctly
// fails closed (BLOCK_INDEX_TIP_CORRUPT) for a non-child/same-height replacement,
// so such an event is published through the existing live-tail reorg operation
// (BlockIndexAuthoritativeLive::ReorgTo) with the fork point of the old published
// active tip and the new active suffix. Reuses the single existing reorg
// construction helper (PublishAuthoritativeLiveTailReorg); no second
// implementation.
static bool PublishAuthoritativeLiveTailCutover(BlockIndexAuthoritativeLive* live,
                                                CBlockIndex* pindexNew,
                                                const uint256& oldPublishedTipHash,
                                                std::string* outErr)
{
    // Resolve the height of the hard published tip. It may no longer be a
    // map-resident object: the block that just became best may have reached a new
    // tip through a REAL reorganisation, and the PREVIOUSLY published tip was then
    // disconnected into a side branch whose raw edges were released by bounded
    // residency (RetireBlockIndexBelowFloor / operation-scoped edge release).
    // The fork walk below resolves the OLD side BY VALUE (C12ResolveParentByValue
    // falls back to live->ResolveBlockSnapshot for a NULL object), so only the
    // starting height is required here. Requiring a live map object would wrongly
    // fail-closed every post-reorg extension/cutover and wedge the node for good.
    CBlockIndex* pOldTip = NULL;
    int oH = -1;
    {
        std::map<uint256, CBlockIndex*>::iterator it = mapBlockIndex.find(oldPublishedTipHash);
        if (it != mapBlockIndex.end())
        {
            pOldTip = it->second;
            oH = pOldTip->nHeight;
        }
    }
    const bool fOldResident = (pOldTip != NULL);
    if (oH < 0)
    {
        BlockIndexSnapshot s; std::string e;
        if (!live || live->ResolveBlockSnapshot(oldPublishedTipHash, &s, &e) != BlockIndexHotStatus::OK || !s.found)
        {
            if (outErr) *outErr = "authoritative-live cutover: published tip not resolvable in the block index";
            return false;
        }
        oH = s.height;
    }
    if (BlockIndexCutTraceEnabled())
        BlockIndexCutTrace("CUT-ENTER newH=%d newHash=%s oldPubH=%d oldPubHash=%s src=%s logH=%d logHash=%s durH=%d pend=%llu",
                           pindexNew->nHeight, pindexNew->GetBlockHash().ToString().substr(0,16).c_str(),
                           oH, oldPublishedTipHash.ToString().substr(0,16).c_str(),
                           fOldResident ? "map-resident" : "by-value",
                           live->TipAuthority() ? live->TipAuthority()->TipHeight() : -1,
                           live->TipAuthority() ? live->TipAuthority()->TipHash().ToString().substr(0,16).c_str() : "-",
                           live->TipAuthority() ? live->TipAuthority()->GetTip().height : -1,
                           (unsigned long long)(live->TipAuthority() ? live->TipAuthority()->PendingCount() : 0));
    // Last common ancestor of the published active tip and the new best chain,
    // resolved BY HASH across the sparse-hot / by-value boundary (C12). The legacy
    // GetAncestor-by-pointer walk returns NULL for a tip whose pprev/pskip were
    // released (below-floor detach / operation-scoped edge release), so it could
    // neither find the fork nor build the connect suffix for a same-height cutover.
    // The candidate (pindexNew) is NOT yet published to the V2 authority, so its
    // parent identity comes from hashPrevStable; already-published ancestry is
    // resolved by value. Connect-list objects are the REAL index objects.
    int nForkHeight = -1;
    uint256 forkHash(0);
    {
        const uint256 nHash0 = pindexNew->phashBlock ? pindexNew->GetBlockHash() : uint256(0);
        if (nHash0 == uint256(0))
        {
            if (outErr) *outErr = "authoritative-live cutover: no common ancestor with the published tip (new tip has no block hash)";
            return false;
        }
        uint256 nHash = nHash0; int nH = pindexNew->nHeight; CBlockIndex* nObj = pindexNew;
        uint256 oHash = oldPublishedTipHash; CBlockIndex* oObj = pOldTip;
        // oH is the by-value resolved height of the old published tip (may be a
        // non-resident side branch after a real reorg).
        const int horizon = live->Horizon();
        const long long maxSteps = (long long)(horizon > 0 ? horizon : 2048) * 2 + 64;
        long long steps = 0;
        while (nHash != oHash)
        {
            if (++steps > maxSteps) { nHash = uint256(0); break; }
            uint256 ph; int phh; CBlockIndex* pobj = NULL;
            if (nH >= oH)
            {
                if (!C12ResolveParentByValue(live, nHash, nH, nObj, ph, phh, pobj)) { nHash = uint256(0); break; }
                nHash = ph; nH = phh; nObj = pobj;
            }
            else
            {
                if (!C12ResolveParentByValue(live, oHash, oH, oObj, ph, phh, pobj)) { nHash = uint256(0); break; }
                oHash = ph; oH = phh; oObj = pobj;
            }
        }
        if (nHash == uint256(0))
        {
            if (outErr) *outErr = "authoritative-live cutover: no common ancestor with the published tip (unresolvable ancestry)";
            return false;
        }
        nForkHeight = nH; forkHash = nHash;
    }
    if (BlockIndexCutTraceEnabled())
        BlockIndexCutTrace("CUT-FORK fork=%d forkHash=%s newH=%d",
                           nForkHeight, forkHash.ToString().substr(0,16).c_str(), pindexNew->nHeight);
    // V2-R2 (PM1-P0-09): the cutover fork must lie at or above the immutable base
    // tip S. A fork below S is a below-base reorg and is NOT served by the mutable
    // tail; fail closed explicitly rather than driving ReorgTo with a fork the tip
    // authority will reject after legacy state was already mutated.
    if (g_fAuthoritativeStartup)
    {
        const int32_t nBaseS = AuthoritativeBaseTipHeight();
        if (nBaseS >= 0 && nForkHeight < nBaseS)
        {
            if (outErr) *outErr = "authoritative-live cutover: fork point below the immutable base tip";
            return false;
        }
    }
    // Build the new active suffix. The candidate is map-resident; in BY_VALUE
    // authoritative mode (mapBlockIndex is typically EMPTY) its ancestors are
    // known ONLY by value to the V2 authority and are NOT resident, so they are
    // materialized by value (operation-scoped). PublishAuthoritativeLiveTailReorg
    // only serializes the by-value fields (hash/height/derived, via
    // BlockIndexRecordFromIndex/BlockIndexDerivedEntryFromIndex) and never
    // dereferences pprev/pskip, so by-value materialized objects are valid members
    // of vConnect. Pre-fix this walked ONLY the real pprev chain and fail-closed
    // with "connect suffix ... parent not retained" whenever the authoritively
    // known suffix ancestor was not map-resident -- so after a successful legacy
    // reorg the V2 tip was never advanced and the node diverged legacy(B) vs V2(A).
    std::vector<CBlockIndex*> vConnect;
    // Operation-scoped ownership for by-value materialized suffix objects.
    std::vector<std::unique_ptr<CBlockIndex> > vMatIdx;
    std::vector<std::unique_ptr<uint256> > vMatHash;
    for (CBlockIndex* p = pindexNew; p != NULL && p->nHeight > nForkHeight; )
    {
        vConnect.push_back(p);
        if (p->nHeight - 1 <= nForkHeight)
            break;
        uint256 ph; int phh; CBlockIndex* pobj = NULL;
        if (!C12ResolveParentByValue(live, p->GetBlockHash(), p->nHeight, p, ph, phh, pobj))
        {
            if (outErr) *outErr = "authoritative-live cutover: connect suffix cannot reach the fork point (parent unresolvable)";
            return false;
        }
        if (pobj == NULL)
        {
            // Parent identity is known BY VALUE but is not a map-resident object
            // (BY_VALUE authoritative / bounded residency). Materialize a real
            // full-topology object from the authoritative snapshot so the suffix
            // can still be published. Ownership is operation-scoped (freed here).
            if (ph == uint256(0))
            {
                if (outErr) *outErr = "authoritative-live cutover: connect suffix hit genesis before the fork (parent identity missing)";
                return false;
            }
            BlockIndexSnapshot snap; std::string serr;
            if (live == NULL || live->ResolveBlockSnapshot(ph, &snap, &serr) != BlockIndexHotStatus::OK || !snap.found)
            {
                if (outErr) *outErr = "authoritative-live cutover: connect suffix parent not resolvable by value";
                return false;
            }
            std::unique_ptr<uint256> ownHash(new uint256(snap.hash));
            std::unique_ptr<CBlockIndex> made(MaterializeCBlockIndexByValue(snap, ownHash.get()));
            p = made.get();
            vMatHash.push_back(std::move(ownHash));
            vMatIdx.push_back(std::move(made));
            continue;
        }
        p = pobj;
    }
    reverse(vConnect.begin(), vConnect.end());

    // V2 MS-FIX: the cutover suffix was (re)materialized from by-value SIDE snapshots
    // whose nMoneySupply/nMint are zero for never-connected side blocks; ReorgTo
    // would otherwise persist those zeros and collapse the active-chain supply
    // accumulator. Override each suffix record's supply/mint with the value ConnectBlock
    // computed for the SAME height during the just-completed reorg connect (captured in
    // Reorganize). Persisting the authoritative active-chain cumulative, not the side
    // snapshot, keeps the published V2 tip consistent with forward-sync. Every cutover
    // suffix height was connected by Reorganize, so a missing trail entry is anomalous;
    // the publication-time supply-invariant gate in ReorgActiveTo now fails closed on
    // such an anomalous suffix instead of propagating unchecked values.
    if (!g_reorgConnectSupply.empty())
    {
        for (std::vector<CBlockIndex*>::iterator it = vConnect.begin(); it != vConnect.end(); ++it)
        {
            std::map<int32_t, BlockIndexConnectSupplyEntry>::const_iterator s =
                g_reorgConnectSupply.find((int32_t)(*it)->nHeight);
            if (s != g_reorgConnectSupply.end())
            {
                (*it)->nMoneySupply = s->second.supply;
                (*it)->nMint        = s->second.mint;
            }
        }
    }
    const bool fOkCut = PublishAuthoritativeLiveTailReorg(nForkHeight, vConnect, outErr);
    if (fOkCut)
    {
        // V2 MS-FIX3: the connect trail was consumed by this successful
        // publication (ReorgActiveTo validated the active suffix against it).
        // Clear it so entries can never outlive the reorg that produced them
        // (a later cutover without its own reorg connect must never see a
        // stale height's accounting). Failure paths keep the entries for
        // post-mortem; the next reorg connect clears them anyway.
        g_reorgConnectSupply.clear();
    }
    if (BlockIndexCutTraceEnabled())
        BlockIndexCutTrace("CUT-PUBLISH fork=%d branch=%llu firstH=%d lastH=%d ok=%d err=%s",
                           nForkHeight, (unsigned long long)vConnect.size(),
                           vConnect.empty() ? -1 : (int)vConnect.front()->nHeight,
                           vConnect.empty() ? -1 : (int)vConnect.back()->nHeight,
                           fOkCut ? 1 : 0, (outErr && !outErr->empty()) ? outErr->c_str() : "-");
    return fOkCut;
}

// V2-R2D test seam (see main.h): forwards to the static cutover guard.
bool PublishAuthoritativeLiveTailCutoverForTesting(BlockIndexAuthoritativeLive* live,
                                                   CBlockIndex* pindexNew,
                                                   const uint256& oldPublishedTipHash,
                                                   std::string* outErr)
{
    return PublishAuthoritativeLiveTailCutover(live, pindexNew, oldPublishedTipHash, outErr);
}

// V2 MS-FIX test seam (see main.h). Emulate an already-connected reorg supply
// trail (full ConnectBlock accounting; fees/burned default to 0 for the legacy
// seam shape).
void SetAuthoritativeConnectSupplyForTesting(int32_t height, int64_t supply, int64_t mint,
                                             int64_t fees, int64_t burned)
{
    BlockIndexConnectSupplyEntry e;
    e.supply = supply;
    e.mint   = mint;
    e.fees   = fees;
    e.burned = burned;
    g_reorgConnectSupply[height] = e;
}
void ClearAuthoritativeConnectSupplyForTesting()
{
    g_reorgConnectSupply.clear();
}

// V2-R3 (ROUND-2 P1): authoritative chain switch on behalf of the synchronized
// checkpoint (LEGACY PARITY — the legacy AcceptPendingSyncCheckpoint /
// ProcessSyncCheckpoint drove CBlock::SetBestChain when a KNOWN checkpoint
// block was not on the main chain; see checkpoints.cpp). This is an entry
// point for a switch the checkpoint authority has ALREADY validated through
// the EXISTING consensus engine path — the very same CBlock::SetBestChain
// (whose reorganize arm is Reorganize with C12 by-value fork discovery and the
// V2 below-base fail-closed contract). It does NOT introduce a parallel reorg
// path; it only materializes the checkpoint chain for the switch, exactly like
// the legacy ReadFromDisk(pindexCheckpoint).
//
// Caller must hold cs_main. All-or-nothing: on failure the chain state is
// unchanged (SetBestChain/Reorganize roll back their own transaction); the
// checkpoint caller decides the rejection contract (hashInvalidCheckpoint).
bool AuthoritativeSyncCheckpointSwitchChainByValue(const uint256& hashCheckpoint,
                                                   std::string* outErr)
{
    AssertLockHeld(cs_main);
    if (outErr) outErr->clear();
    if (!g_fAuthoritativeStartup)
    {
        if (outErr) *outErr = "authoritative sync-checkpoint switch: not in authoritative mode";
        return false;
    }
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (!live || !live->IsOpen())
    {
        if (outErr) *outErr = "authoritative sync-checkpoint switch: live authority unavailable";
        return false;
    }

    // Materialize the checkpoint chain (identity-checked by the live materializer)
    // exactly like the legacy ReadFromDisk(pindexCheckpoint) first step. The
    // resident fast path is the case legacy also hit; the non-resident case is
    // what Fix B left unreachable. ScopedMaterializedChain keeps the
    // objects alive for the duration of this switch (no pointer escapes).
    ScopedMaterializedChain materialized;
    CBlockIndex* pindexCheckpoint = materialized.Acquire(live, hashCheckpoint, outErr);
    if (pindexCheckpoint == NULL)
    {
        if (outErr && outErr->empty())
            *outErr = "authoritative sync-checkpoint switch: checkpoint chain cannot be materialized (fail-closed; the switch is NOT attempted)";
        return false;
    }
    if (pindexCheckpoint->GetBlockHash() != hashCheckpoint)
    {
        if (outErr) *outErr = "authoritative sync-checkpoint switch: materialized hash identity mismatch";
        return false;
    }

    // The legacy semantics was gated on `!pindexCheckpoint->IsInMainChain()`;
    // here the caller has already established NOT_ACTIVE, so drive the switch.
    CBlock block;
    if (!block.ReadFromDisk(pindexCheckpoint))
    {
        if (outErr) *outErr = strprintf("authoritative sync-checkpoint switch: ReadFromDisk failed for sync checkpoint %s",
                                        hashCheckpoint.ToString().c_str());
        return false;
    }
    if (!block.SetBestChain(pindexCheckpoint))
    {
        if (outErr) *outErr = strprintf("authoritative sync-checkpoint switch: SetBestChain failed for sync checkpoint %s",
                                       hashCheckpoint.ToString().c_str());
        return false;
    }
    printf("AuthoritativeSyncCheckpointSwitchChainByValue: switched active chain to synchronized checkpoint %s (height %d)\n",
           hashCheckpoint.ToString().c_str(), pindexCheckpoint->nHeight);
    fflush(stdout);
    return true;
}

// PM1-P0-06 A1-b S2: physically bound authoritative mapBlockIndex residency to
// the live horizon. In BY_VALUE_AUTHORITATIVE mode mapBlockIndex is a bounded
// hot compatibility index, not a process-lifetime O(chain) owner: entries that
// retire below the retained floor (tipHeight - horizon + 1) are detached from
// every surviving raw link and freed. Historical consumers below the floor use
// the by-value V2 authority (cohorts 1A/1D). Caller must hold cs_main.
// nTipHeightForFloor: the tip height used to derive the retention floor. The
// caller passes the PRE-connect nBestHeight so that deferring the call (see
// AddToBlockIndex) does not shift the accepted A1-c window
// (floor = tipHeight - horizon + 1, retained = horizon + 1). -1 = current nBestHeight.
static void RetireBlockIndexBelowFloor(int nTipHeightForFloor = -1)
{
    if (!g_fAuthoritativeStartup)
        return;
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (live == NULL || !live->IsOpen())
        return;
    const int horizon = live->Horizon();
    if (horizon <= 0)
        return;
    const int nFloorTipHeight = (nTipHeightForFloor >= 0) ? nTipHeightForFloor : nBestHeight;
    const int floor = nFloorTipHeight - horizon + 1;
    if (floor <= 0)
        return;

    // Phase A: detach every surviving raw link that points below the floor, so
    // no surviving object references storage that Phase B frees.
    for (std::map<uint256, CBlockIndex*>::iterator it = mapBlockIndex.begin();
         it != mapBlockIndex.end(); ++it)
    {
        CBlockIndex* o = it->second;
        if (o->pprev && o->pprev->nHeight < floor) o->pprev = NULL;
        if (o->pskip && o->pskip->nHeight < floor) o->pskip = NULL;
        if (o->pnext && o->pnext->nHeight < floor) o->pnext = NULL;
    }
    // Phase B: free every entry below the floor (never the active tip or the
    // bootstrap-owned genesis pointer).
    for (std::map<uint256, CBlockIndex*>::iterator it = mapBlockIndex.begin();
         it != mapBlockIndex.end(); )
    {
        CBlockIndex* o = it->second;
        if (o->nHeight < floor && o != pindexBest && o != pindexGenesisBlock)
        {
            it = mapBlockIndex.erase(it);
            delete o;
        }
        else
        {
            ++it;
        }
    }
}

bool CBlock::AddToBlockIndex(unsigned int nFile, unsigned int nBlockPos, const uint256& hashProof)
{
    ibdactivepath::ActivePathTimer ibdAddToBlockIndexTimer(
        ibdactivepath::GetCounters().addtoblockindex_us_total,
        ibdactivepath::GetCounters().addtoblockindex_us_max,
        ibdactivepath::GetCounters().addtoblockindex_count,
        "addtoblockindex", nBestHeight + 1);
    // Check for duplicate
    uint256 hash = GetHash();
    ibdblocklatency::RecordAddToBlockIndexBegin(hash);
    if (mapBlockIndex.count(hash))
        return error("AddToBlockIndex() : %s already exists", hash.ToString().substr(0,20).c_str());

    // Construct new block index object. Stage G p06 fix: own it through a scoped
    // guard so EVERY failure return before the mapBlockIndex insert frees it —
    // the ComputeNextStakeModifier failure path and the other pre-insert error
    // returns previously leaked pindexNew.
    CBlockIndex* pindexNew = new CBlockIndex(nFile, nBlockPos, *this);
    std::unique_ptr<CBlockIndex> pindexNewGuard(pindexNew);
    // WS-B (R1/R2 core ownership cutover): when the parent is NOT map-resident
    // it is materialized BY VALUE into this caller-owned, OPERATION-SCOPED token
    // for the duration of THIS call only — no persistent historical CBlockIndex
    // ownership (no tip-window (BlockIndexHotOwner) retention). The accepted block's parent
    // IDENTITY is its stable hash/height; deeper ancestry resolves BY VALUE.
    // The token releases every materialized object at function return.
    ScopedMaterializedChain scopedParent;
    bool fScopedParent = false;
    pindexNew->phashBlock = &hash;
    // R1/R2 core rewrite: record the stable by-value parent identity so the
    // legacy CDiskBlockIndex mirror stays correct even when the parent object is
    // operation-scoped / released (never persist a pointer-derived parent).
    pindexNew->hashPrevStable = hashPrevBlock;
    map<uint256, CBlockIndex*>::iterator miPrev = mapBlockIndex.find(hashPrevBlock);
    if (miPrev != mapBlockIndex.end())
    {
        pindexNew->pprev = (*miPrev).second;
        if (pindexNew->pprev->nHeight < 0)
            return error("AddToBlockIndex() : pprev has invalid height %d", pindexNew->pprev->nHeight);
        pindexNew->nHeight = pindexNew->pprev->nHeight + 1;
    }
    else if (g_fAuthoritativeStartup)
    {
        // WS-B: the parent is NOT map-resident. Decide its ownership by the
        // EXISTING retained-floor contract (floor = tipHeight - horizon + 1):
        //   * parent ABOVE the floor -> a window ancestor: keep the existing
        //     bounded-window retention (unchanged semantics).
        //   * parent BELOW the floor (aged / deep side-branch fork) -> do NOT
        //     persistently own it: materialize BY VALUE into OPERATION-SCOPED
        //     storage for THIS call only, then release the raw edges (the
        //     retired-floor contract) so deeper ancestry resolves BY VALUE.
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        if (live && live->IsOpen())
        {
            // R1/R2 core rewrite (disk-native ownership): the parent is NOT
            // map-resident (below the retained floor / aged / deep side-branch
            // fork / post-restart boundary). Its identity is BY VALUE:
            // materialize it into OPERATION-SCOPED, caller-owned storage for
            // THIS call only and paint pindexNew->pprev from it for the duration
            // of the accept (chain trust, stake modifier, checksum,
            // SetBestChain/ConnectBlock). There is NO persistent historical
            // CBlockIndex ownership (no tip-window (BlockIndexHotOwner) retention); the raw edge is
            // released at the end of the call via the existing retired-floor
            // contract and deeper ancestry resolves BY VALUE. The persisted
            // legacy record keeps the true parent hash via hashPrevStable.
            std::string perr;
            CBlockIndex* matParent = scopedParent.Acquire(live, hashPrevBlock, &perr);
            if (!matParent)
                return error("AddToBlockIndex() : authoritative parent materialization failed: %s",
                             perr.c_str());
            pindexNew->pprev = matParent;
            pindexNew->nHeight = matParent->nHeight + 1;
            fScopedParent = true;
        }
    }


    // ppcoin: compute chain trust score
    pindexNew->nChainTrust = (pindexNew->pprev ? pindexNew->pprev->nChainTrust : 0) + pindexNew->GetBlockTrust();

    // ppcoin: compute stake entropy bit for stake modifier
    if (!pindexNew->SetStakeEntropyBit(GetStakeEntropyBit()))
        return error("AddToBlockIndex() : SetStakeEntropyBit() failed");

    // Record proof hash value
    pindexNew->hashProof = hashProof;

    // ppcoin: compute stake modifier
    uint64_t nStakeModifier = 0;
    bool fGeneratedStakeModifier = false;
    if (!ComputeNextStakeModifier(pindexNew->pprev, nStakeModifier, fGeneratedStakeModifier))
        return error("AddToBlockIndex() : ComputeNextStakeModifier() failed");
    pindexNew->SetStakeModifier(nStakeModifier, fGeneratedStakeModifier);
    // in-memory chain-own memo: block time of the last generated modifier active
    // at this index (for O(1) next-block recovery under -stakemodifieropt).
    pindexNew->nStakeModifierTime = fGeneratedStakeModifier
        ? pindexNew->GetBlockTime()
        : (pindexNew->pprev ? pindexNew->pprev->nStakeModifierTime : 0);
    if (fAcceptBlockRejectTraceEnabled && pindexNew->nHeight == 100000)
        printf("CS_PRE h=%d pprev=%s pprev_cs=%08x nFlags=%08x pos=%d proof=%s mod=%016llx genesiscs=%08x\n",
               pindexNew->nHeight, pindexNew->pprev ? "set" : "NULL",
               pindexNew->pprev ? (unsigned int)pindexNew->pprev->nStakeModifierChecksum : 0,
               (unsigned int)pindexNew->nFlags, pindexNew->IsProofOfStake()?1:0,
               pindexNew->hashProof.ToString().c_str(), (unsigned long long)pindexNew->nStakeModifier,
               (unsigned int)(pindexNew->nHeight == 99999 ? 0 : 0));
    pindexNew->nStakeModifierChecksum = GetStakeModifierChecksum(pindexNew);
    if (fAcceptBlockRejectTraceEnabled && pindexNew->nHeight <= 3)
        printf("SMCHK_EARLY h=%d parent_id=%s parent_cs=%08x computed=%08x mod=%016llx pos=%d nFlags=%08x proof=%s\n",
               pindexNew->nHeight,
               (pindexNew->pprev && pindexNew->pprev == pindexGenesisBlock) ? "GENESIS-ANCHOR" : (pindexNew->pprev ? "other" : "none"),
               pindexNew->pprev ? (unsigned int)pindexNew->pprev->nStakeModifierChecksum : 0,
               (unsigned int)pindexNew->nStakeModifierChecksum,
               (unsigned long long)nStakeModifier,
               pindexNew->IsProofOfStake()?1:0,
               (unsigned int)pindexNew->nFlags,
               pindexNew->hashProof.ToString().substr(0,16).c_str());
    if (!CheckStakeModifierCheckpoints(pindexNew->nHeight, pindexNew->nStakeModifierChecksum))
    {
        if (fAcceptBlockRejectTraceEnabled)
            printf("SMCHK_REJECT h=%d parent_cs=%08x computed=%08x pos=%d nFlags=%08x mod=%016llx proof=%s hash=%s\n",
                   pindexNew->nHeight,
                   pindexNew->pprev ? (unsigned int)pindexNew->pprev->nStakeModifierChecksum : 0,
                   (unsigned int)pindexNew->nStakeModifierChecksum,
                   pindexNew->IsProofOfStake()?1:0,
                   (unsigned int)pindexNew->nFlags,
                   (unsigned long long)nStakeModifier,
                   pindexNew->hashProof.ToString().c_str(),
                   hash.ToString().c_str());
        return error("AddToBlockIndex() : Rejected by stake modifier checkpoint height=%d, modifier=0x%016" PRIx64, pindexNew->nHeight, nStakeModifier);
    }

    // Add to mapBlockIndex
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.insert(make_pair(hash, pindexNew)).first;
    pindexNewGuard.release(); // ownership transferred to mapBlockIndex
    if (pindexNew->IsProofOfStake())
        setStakeSeen.insert(make_pair(pindexNew->prevoutStake, pindexNew->nStakeTime));
    pindexNew->phashBlock = &((*mi).first);
    pindexNew->BuildSkip();

    // PM1-P0-06 A1-b/A1-c S2: bound authoritative residency to the live horizon.
    // In BY_VALUE_AUTHORITATIVE mode mapBlockIndex is a bounded hot compatibility
    // index, not a process-lifetime O(chain) owner: entries that retire below the
    // retained floor (tipHeight - horizon + 1) are detached from every surviving
    // raw link and freed. Historical consumers below the floor use the by-value V2
    // authority (cohorts 1A/1D; the A1-c repair made the stake-modifier by-value
    // continuation resolve LIVE floor blocks too). Caller holds cs_main.
    //
    // LIFETIME (PM1-P0-06 Phase-D L3): capture the retention floor NOW, using the
    // PRE-connect nBestHeight, then defer the physical retirement to the END of
    // this function. Retiring here would free/detach entries that this same call
    // still dereferences below -- pindexNew->pprev->GetBlockHash() in the
    // legacy-mirror write, SetBestChain/ConnectBlock, and the authoritative tip
    // append. When an accepted block sits BELOW the retained floor, retiring here
    // frees pindexNew itself and the following dereference is a use-after-free.
    // Capturing at source keeps the accepted A1-c window EXACTLY as before
    // (floor = tipHeight - horizon + 1 -> retained = horizon + 1) while the free
    // itself now happens after every use of the retained topology.
    const int nAcceptFloorTipHeight = nBestHeight;

    // R2c.2s/S5: root-scoped owned transaction preview (NULL in legacy mode).
    // S3 rollback coherence (authoritative): durable pre-operation score-certificate
    // state captured before the ADD's source batch opens, so a failed SetBestChain
    // rollback can restore it EXACTLY (never fabricate a healthy certificate).
    // S3 prune rollback pre-image (authoritative): if THIS envelope's epoch
    // crossing commits an authoritative PRUNE physical source commit, the
    // deleted durable records + clean-height marker are captured here so a
    // failed SetBestChain rollback restores the exact pre-envelope source in
    // ONE batch. Envelope-scoped (plain local); never a global.

    LOCK(cs_main);

    // R4 — AUTHORITY_READY consumer gate (main.cpp trust comparison #1, ProcessMessage block
    // acceptance). Owner-authorized R4 hunk ONLY: no consensus-sensitive trust comparison may
    // execute before the barrier.
    {
        std::string authorityGateErr;
        if (!AuthorityReadyConsumerEnter("main_trust_comparison_new_best", &authorityGateErr))
        {
            printf("R4 consumer gate: %s\n", authorityGateErr.c_str());
            return false;
        }
    }

    // IF01-DUR-01: a failed servable switch after a durable commit is FAIL-STOP.
    // Never accept further blocks on divergent state; a restart reconciles.
    if (g_bpmFailStop)
    {
        return error("AddToBlockIndex() : BPM FAIL-STOP armed (a durable commit has no verified servable/Store3A state) — restart reconciles");
    }

    // New best
    bool fV2ActivePublished = false;   // S1: set when AcceptActive committed BEFORE SetBestChain
    bool fBpmPublishedPre = false;     // IF01-DUR-01: SetBestChain already ran in the publish callback
    bool fBpmSideCommittedPre = false; // IF01-DUR-01: refused append durably committed as a SIDE record
    // ATOMIC-REORG (S1-d2): per-accept state. Reset at ENTRY so a flag left by a
    // direct SetBestChain caller (invalidate/reconsider/checkpoint switch, which
    // bypass this G1 seam) can never leak into an unrelated acceptance.
    g_v2ActivePublishedByReorg = false;
    g_reorgAtomicFailStop = false;
    if (pindexNew->nChainTrust > nBestChainTrust)
    {
        CSyncLockPhase phase("ProcessMessage(block)", "set_best_chain");
        if (blockacctrace::Enabled()) blockacctrace::SetStage(4);
        // ---- S1 (the index-first commit design, variant A): INDEX-FIRST commit -----------------------
        // Nothing about the active chain may advance before the block has been fully
        // consensus-validated AND durably committed to Block Index V2:
        //   1. the V2 authority must be PRESENT (fail-closed, no silent skip);
        //   2. an extension candidate is validated with ConnectBlock(justCheck=true),
        //      which runs every consensus rule that ConnectBlock enforces (UTXO
        //      availability/double-spend/maturity, scripts, PoW/PoS, DGW/trust,
        //      MoneySupply=mint-fees-burned) and writes NOTHING durable;
        //   3. only then is the V2 tip committed (AcceptActive), so a block that
        //      fails validation or commit never reaches SetBestChain / Store3A;
        //   4. SetBestChain applies Store3A from the committed block, and the G1
        //      seam below skips its own publish for this already-committed block.
        // Reorg/cutover candidates keep the existing cutover publication path
        // (R1-R3) until its staged-prefix safety gates pass.
        std::string s1PreErr;
        const bool fS1Pre = [&]() -> bool {
            if (!g_fAuthoritativeStartup) return true;
            BlockIndexAuthoritativeLive* livePre = GetAuthoritativeLiveAuthority();
            if (livePre == NULL || !livePre->IsOpen())
            {
                s1PreErr = strprintf("V2 authoritative authority unavailable at height %d — block REFUSED before any state change (fail-closed)",
                                     (int)pindexNew->nHeight);
                return false;
            }
            const BlockIndexTipAuthority* tipPre = livePre->TipAuthority();
            const uint256 parentPre = pindexNew->pprev ? pindexNew->pprev->GetBlockHash() : pindexNew->hashPrevStable;
            const uint256 tipPreHash = tipPre ? tipPre->TipHash() : uint256(0);
            const uint256 expectPre = (tipPreHash != uint256(0)) ? tipPreHash : (tipPre ? tipPre->BaseTipHash() : uint256(0));
            if (!IsAuthoritativeActiveExtension(parentPre, expectPre))
                return true;   // reorg/cutover: unchanged path
            CConnectSupplyAccounting accPre;
            if (!ConnectBlock(pindexNew, true, &accPre))
            {
                s1PreErr = strprintf("pre-commit consensus validation FAILED at height %d — nothing committed, legacy state untouched",
                                     (int)pindexNew->nHeight);
                return false;
            }
            // S1-b: MoneySupply must hold for the block that is about to be committed,
            // checked from the explicit ConnectBlock result against the parent supply the
            // same resolver uses — no global reorg trail, no state to leak or clear.
            int64_t parentSupplyPre = 0;
            std::string supErrPre;
            if (!ConnectBlockResolveParentSupply(pindexNew, parentSupplyPre, supErrPre))
            {
                s1PreErr = strprintf("pre-commit supply: parent supply unresolved at height %d: %s",
                                     (int)pindexNew->nHeight, supErrPre.c_str());
                return false;
            }
            if (accPre.supply != pindexNew->nMoneySupply)
            {
                s1PreErr = strprintf("pre-commit supply: index record supply %lld != connected supply %lld at height %d",
                                     (long long)pindexNew->nMoneySupply, (long long)accPre.supply, (int)pindexNew->nHeight);
                return false;
            }
            std::string invErrPre;
            if (!CheckBlockSupplyInvariant(accPre, parentSupplyPre, &invErrPre))
            {
                s1PreErr = strprintf("pre-commit supply gate FAILED at height %d: %s — nothing committed",
                                     (int)pindexNew->nHeight, invErrPre.c_str());
                return false;
            }
            const BlockIndexRecord recPre = BlockIndexRecordFromIndex(pindexNew);
            const BlockIndexDerivedEntry derPre = BlockIndexDerivedEntryFromIndex(pindexNew);
            std::string perrPre;
            bool fS1CommittedPre = false;
            {
                CSyncLockPhase phaseS1Commit("ProcessMessage(block)", "s1_accept_active");
                if (BpmSingleWriterMandatory())   // the single-writer contract (A): the only path
                {
                    // IF01-DUR-01: the durable commit AND the servable switch go
                    // through the single-writer executor (real AcceptActive and
                    // SetBestChain callbacks), with an explicit outcome. I1/I2 are
                    // checked there against the DURABLE tip, not pindexBest.
                    BpmBindDurableTipFromParent(parentPre, (int)pindexNew->nHeight - 1);
                    BpmrPreparedCommit prepared;
                    prepared.pLive = livePre;
                    prepared.pBlock = this;
                    prepared.pIndex = pindexNew;
                    prepared.pRec = &recPre;
                    prepared.pDer = &derPre;
                    prepared.nHeight = (int)pindexNew->nHeight;
                    prepared.hashBlock = hash;
                    prepared.fReorg = false;
                    bpmr::TransitionRequest req;
                    req.nHeight = (uint64_t)pindexNew->nHeight;
                    req.nParentId = BpmHashFingerprint(parentPre);
                    req.nSelfId = BpmHashFingerprint(hash);
                    req.fPublish = true;
                    req.fReorg = false;
                    // §7.4: if this turned out NOT to extend the durable tip (a sibling
                    // block won the race), it must be committed as a SIDE record by the
                    // same single writer — never dropped, never treated as invalid.
                    req.fSideFallback = true;
                    bpmr::TransitionResult tr;
                    const bpmr::TransitionOutcome oc =
                        BpmRunBlockTransition(req, &prepared, &criticalblock,
                                              BPM_SUBMIT_TIMEOUT_MS, &tr);
                    fS1CommittedPre = (oc == bpmr::TR_COMMITTED);
                    if (fS1CommittedPre)
                        fBpmPublishedPre = true;
                    if (oc == bpmr::TR_COMMITTED_SIDE)
                        fBpmSideCommittedPre = true;
                    if (oc == bpmr::TR_FAILED_PUBLISH)
                        g_bpmFailStop = true;
                    if (!fS1CommittedPre && !fBpmSideCommittedPre)
                        perrPre = tr.strDetail.empty() ? "single-writer transition refused"
                                                       : tr.strDetail;
                }
                else
                {
                    fS1CommittedPre = livePre->AcceptActive(recPre, derPre, pindexNew->nHeight, &perrPre);
                }
            }
            if (!fS1CommittedPre)
            {
                if (fBpmSideCommittedPre)
                {
                    // The transition was refused as an ACTIVE append and durably
                    // committed as a SIDE record instead (§7.4). Nothing is
                    // published, the servable tip is untouched, the block is kept.
                    return true;
                }                s1PreErr = strprintf("V2 commit FAILED at height %d: %s — nothing applied (fail-closed)",
                                     (int)pindexNew->nHeight, perrPre.c_str());
                return false;
            }
            fV2ActivePublished = true;
            return true;
        }();
        if (!fS1Pre)
        {
            mapBlockIndex.erase(hash);
            if (pindexNew->IsProofOfStake())
                setStakeSeen.erase(make_pair(pindexNew->prevoutStake, pindexNew->nStakeTime));
            delete pindexNew;
            ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
            return error("AddToBlockIndex() : %s", s1PreErr.c_str());
        }
        bool fBestSetByBpm = fBpmPublishedPre;
        // A refused append that was committed as a SIDE record must not be published
        // unless it is STILL the heaviest candidate (equal-height/higher-trust): that
        // case is a cutover and goes through the fused reorg transition below.
        const bool fBpmSkipPublish =
            fBpmSideCommittedPre && (pindexNew->nChainTrust <= nBestChainTrust);
        // the single-writer contract (A): a non-extension best-chain switch always goes through the
        // single-writer executor; there is no flag-selected alternative path.
        if (!fBestSetByBpm && !fBpmSkipPublish && BpmSingleWriterMandatory())
        {
            // IF01-DUR-01: a non-extension best-chain switch (reorg/cutover) is ONE
            // fused atomic transition (V->C->A inside ReorganizeAtomic) submitted
            // through the same single writer. The intermediate disconnected state is
            // never servable (it exists only inside that call), so the executor
            // request carries the whole transition.
            BlockIndexAuthoritativeLive* liveR = GetAuthoritativeLiveAuthority();
            BpmEnsureDurableTipBound(liveR);
            BpmrPreparedCommit prepared;
            prepared.pLive = liveR;
            prepared.pBlock = this;
            prepared.pIndex = pindexNew;
            prepared.pRec = NULL;
            prepared.pDer = NULL;
            prepared.nHeight = (int)pindexNew->nHeight;
            prepared.hashBlock = hash;
            prepared.fReorg = true;
            bpmr::TransitionRequest req;
            req.nHeight = (uint64_t)pindexNew->nHeight;
            req.nParentId = BpmHashFingerprint(pindexNew->pprev ? pindexNew->pprev->GetBlockHash()
                                                               : pindexNew->hashPrevStable);
            req.nSelfId = BpmHashFingerprint(hash);
            req.fPublish = true;
            req.fReorg = true;
            bpmr::TransitionResult tr;
            const bpmr::TransitionOutcome oc =
                BpmRunBlockTransition(req, &prepared, &criticalblock,
                                      BPM_SUBMIT_TIMEOUT_MS, &tr);
            fBestSetByBpm = (oc == bpmr::TR_COMMITTED);
            if (!fBestSetByBpm)
                printf("BPM_REORG transition refused: outcome=%s detail=%s\n",
                       bpmr::TransitionOutcomeName(oc), tr.strDetail.c_str());
        }
        if (!fBestSetByBpm && !fBpmSkipPublish && !SetBestChain(pindexNew))
        {
            if (g_reorgAtomicFailStop)
            {
                // ATOMIC-REORG (S1-d2) fail-stop: the V2 tip for this block was
                // DURABLY COMMITTED by ReorgActiveTo before the A-phase/reconcile
                // failed. The block object must stay in mapBlockIndex (it is the
                // committed tip) and must NOT be recorded as a rejected candidate.
                // No further block is accepted (ConnectBlock hard-fails on
                // needsRecovery); restart reconciles the store deterministically.
                ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
                return error("AddToBlockIndex() : FAIL-STOP after the atomic reorg commit at height %d — block acceptance stops, restart reconciles Store3A (committed tip preserved)",
                             (int)pindexNew->nHeight);
            }
            // M8.1b: the legacy block-index erase is removed — armed-V2 BI-V2 owns the index.
            mapBlockIndex.erase(hash);
            if (pindexNew->IsProofOfStake())
                setStakeSeen.erase(make_pair(pindexNew->prevoutStake, pindexNew->nStakeTime));
            delete pindexNew;
            ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
            return false;
        }
    }
    else
        ibdblocklatency::RecordBlockAcceptedSide(hash, pindexNew->nHeight);

    if (pindexNew == pindexBest)
    {
        // Notify UI to display prev block's coinbase if it was ours
        static uint256 hashPrevBestCoinBase;
        UpdatedTransaction(hashPrevBestCoinBase);
        hashPrevBestCoinBase = vtx[0].GetHash();
    }

    {
        static int64_t nLastNotifyTime = 0;
        static int nLastNotifyHeight = 0;
        int64_t nNow = GetTimeMillis();
        int nHeight = pindexNew->nHeight;
        bool fNotify = !IsInitialBlockDownload()
                       || (nNow - nLastNotifyTime > 2000)   // at least every 2 seconds
                       || (nHeight - nLastNotifyHeight >= 500); // or every 500 blocks
        if (fNotify)
        {
            CSyncLockPhase phase("ProcessMessage(block)", "wallet_ui_notification");
        if (blockacctrace::Enabled()) blockacctrace::SetStage(7);
            uiInterface.NotifyBlocksChanged(nHeight, GetNumBlocksOfPeers());
            nLastNotifyTime = nNow;
            nLastNotifyHeight = nHeight;
        }
    }

    // ---- G1: persist accepted authoritative blocks into the mutable tip ----
    // In BY_VALUE_AUTHORITATIVE mode the accepted block (pindexNew, fully
    // consensus-validated) must be recorded as permanent V2 authority in
    // blockindex_tip so post-S blocks survive restart. This is a single consensus
    // decision (the legacy engine's own AddToBlockIndex result) mirrored into the
    // V2 mutable tip — not a second consensus path. Active vs side = whether it
    // became best.
    if (g_fAuthoritativeStartup)
    {
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        if (live == NULL || !live->IsOpen())
            return error("AddToBlockIndex() : V2 authoritative authority unavailable after acceptance at height %d — refusing to report success (fail-closed)",
                         (int)pindexNew->nHeight);
        {
            BlockIndexRecord rec = BlockIndexRecordFromIndex(pindexNew);
            BlockIndexDerivedEntry der = BlockIndexDerivedEntryFromIndex(pindexNew);
            std::string perr;
            const bool becameBest = (hash != uint256(0) && hash == hashBestChain);
            bool okP = true;
            if (becameBest && fV2ActivePublished)
            {
                // S1 (the index-first commit design): this block was already committed index-first, BEFORE
                // SetBestChain/Store3A apply. Nothing to publish here.
            }
            else if (becameBest && ConsumeV2ActivePublishedByReorg())
            {
                // ATOMIC-REORG (S1-d2): ReorganizeAtomic committed the WHOLE branch
                // atomically (single ReorgActiveTo) inside SetBestChain. Re-publishing
                // here would drive a second tip transition; instead VERIFY the committed
                // tip is exactly this block (fail closed on any mismatch).
                const BlockIndexTipAuthority* tipAuth2 = live->TipAuthority();
                const BlockIndexTipRead tipRead2 = tipAuth2 ? tipAuth2->GetTip() : BlockIndexTipRead();
                if (tipAuth2 == NULL || tipRead2.status != BLOCK_INDEX_TIP_OK || tipRead2.record.hash != hash)
                {
                    okP = false;
                    perr = strprintf("atomic reorg publication flag set but committed V2 tip (%s) does not match the accepted block %s",
                                     tipRead2.status == BLOCK_INDEX_TIP_OK ? tipRead2.record.hash.ToString().substr(0,20).c_str() : "-",
                                     hash.ToString().substr(0,20).c_str());
                }
            }
            else if (!becameBest)
            {
                if (fBpmSideCommittedPre)
                {
                    // Already durably committed as a SIDE record by the single writer
                    // (refused active append, §7.4): never a second write.
                    if (BlockIndexCutTraceEnabled())
                        BlockIndexCutTrace("G1 SKIP AcceptSide (already committed by BPM single writer) hash=%s h=%d",
                                           hash.ToString().substr(0,16).c_str(), (int)pindexNew->nHeight);
                }
                else
                    okP = live->AcceptSide(rec, der, &perr);
            }
            else
            {
                // H6E: extension vs cutover. Append/AcceptActive is extension-only;
                // a non-child (or same-height) best-chain replacement is a cutover
                // and must be published via the existing reorg operation.
                const BlockIndexTipAuthority* tipAuth = live->TipAuthority();
                BlockIndexTipRead tipRead = tipAuth ? tipAuth->GetTip() : BlockIndexTipRead();
                const bool fTipPresent = (tipRead.status == BLOCK_INDEX_TIP_OK);
                // C12: a wiped-edge direct extension (a sparse-hot accepted block whose
                // pprev was released) must still be recognised as an extension; use the
                // pointer-free parent identity hashPrevStable rather than requiring a
                // live pprev pointer (which would misroute it into a cutover).
                const uint256 c12ParentHash =
                    pindexNew->pprev ? pindexNew->pprev->GetBlockHash() : pindexNew->hashPrevStable;
                const uint256 logicalTipHash = tipAuth ? tipAuth->TipHash() : uint256(0);
                // Parent identity the authority has validated: the logical tip if
                // it holds one, else the immutable base tip S (first window).
                const uint256 expectedParentHash =
                    (logicalTipHash != uint256(0))
                        ? logicalTipHash
                        : (tipAuth ? tipAuth->BaseTipHash() : uint256(0));
                const bool fExtension =
                    IsAuthoritativeActiveExtension(c12ParentHash, expectedParentHash);
                if (BlockIndexCutTraceEnabled())
                    BlockIndexCutTrace("DECIDE newH=%d newHash=%s parent=%s durStatus=%d durH=%d durHash=%s logH=%d logHash=%s expParent=%s pend=%llu ext=%d",
                                       pindexNew->nHeight,
                                       hash.ToString().substr(0,16).c_str(),
                                       c12ParentHash.ToString().substr(0,16).c_str(),
                                       (int)tipRead.status,
                                       fTipPresent ? tipRead.height : -1,
                                       fTipPresent ? tipRead.record.hash.ToString().substr(0,16).c_str() : "-",
                                       tipAuth ? tipAuth->TipHeight() : -1,
                                       logicalTipHash.ToString().substr(0,16).c_str(),
                                       expectedParentHash.ToString().substr(0,16).c_str(),
                                       (unsigned long long)(tipAuth ? tipAuth->PendingCount() : 0),
                                       fExtension ? 1 : 0);
                if (MainFailpointHitForTesting("FP_BEFORE_V2_AUTHORITY_COMMIT"))
                {
                    okP = false;
                    perr = "failpoint FP_BEFORE_V2_AUTHORITY_COMMIT";
                }
                else if (fExtension)
                    okP = live->AcceptActive(rec, der, pindexNew->nHeight, &perr);
                else
                    okP = PublishAuthoritativeLiveTailCutover(live, pindexNew, tipRead.record.hash, &perr);
            }
            if (!okP)
            {
                // R3 (PM1-P0-03): the V2 authoritative publish is MANDATORY.
                // A silent printf-and-continue here would leave the legacy view
                // (already written by SetBestChain above) as a de-facto second
                // authority for this transition. Fail the transition instead;
                // startup reconciliation re-mirrors the legacy view from V2.
                return error("AddToBlockIndex() : V2 authoritative persist failed at height %d: %s",
                             pindexNew->nHeight, perr.c_str());
            }
            // DURABLE-TIP ADVANCE GATE (lab/boot004-durable-tip-20261116): a block
            // that BECAME the best chain at height H must be durable in the mutable
            // tip at H. A publication that silently degrades to a no-op lets the node
            // accept blocks that vanish at the next restart - the "mined N blocks,
            // came back at height 0" failure. Fail the transition instead of
            // reporting a durable success that does not exist.
            if (becameBest)
            {
                const BlockIndexTipAuthority* tipGate = live->TipAuthority();
                const int32_t tipNow = tipGate ? tipGate->TipHeight() : -1;
                if (tipGate == NULL || tipNow < (int32_t)pindexNew->nHeight)
                {
                    return error("AddToBlockIndex() : durable tip did not advance to the accepted best block at height %d (tip=%d) - fail closed instead of accepting non-durable authority",
                                 (int)pindexNew->nHeight, (int)tipNow);
                }
            }
            // MS-ANCHOR: when this acceptance crossed an independently anchored
            // height, compare the persisted accumulator against the anchor. A
            // disagreement means the value that was just persisted (and every
            // value after it) is unverifiable; the RPC must not present it as a
            // successful result. Accounting only: the block itself is valid, so
            // acceptance is not failed here (availability), but the violation is
            // logged and published through the verification state.
            if (okP)
            {
                const MoneySupplyAnchor* msCrossed =
                    FindMoneySupplyAnchorInRange(nAcceptFloorTipHeight + 1, pindexNew->nHeight);
                if (msCrossed != NULL)
                {
                    std::string msAnchorErr;
                    if (!VerifyMoneySupplyAnchors(pindexNew->nHeight, &msAnchorErr))
                        LogPrintf("SUPPLY_ANCHOR_GATE height=%d verdict=VIOLATION detail=%s\n",
                                  pindexNew->nHeight, msAnchorErr.c_str());
                }
            }
        }
    }

    // WS-B (R1/R2 core ownership cutover): the accepted block's parent was
    // OPERATION-SCOPED, not persistently owned. Apply the existing retired-floor
    // contract NOW: the parent is below the retained floor (it was not
    // map-resident), so the raw topology edges are released exactly as
    // RetireBlockIndexBelowFloor does for aged entries, and any deeper ancestry
    // resolves BY VALUE (ResolveBlockSnapshot / the by-value chain walk). This
    // runs BEFORE the scoped token frees its objects at function return, so no
    // accepted block ever retains a pointer into operation-scoped storage.
    if (fScopedParent && pindexNew->pprev != NULL && !mapBlockIndex.count(hashPrevBlock))
    {
        pindexNew->pprev = NULL;
        pindexNew->pskip = NULL;
    }

    // PM1-P0-06 Phase-D L3: retire below-floor residency only AFTER every use of
    // the newly accepted index within this call is complete (legacy mirror write,
    // SetBestChain, authoritative tip append). pindexNew is preserved when it
    // became best (RetireBlockIndexBelowFloor() never frees pindexBest); a
    // below-floor side block is freed here, which is safe because no caller
    // dereferences pindexNew after AddToBlockIndex returns (AcceptBlock uses
    // `hash` only). The floor is derived from the PRE-connect tip height captured
    // above so the retained window matches the accepted A1-c semantics exactly.
    RetireBlockIndexBelowFloor(nAcceptFloorTipHeight);

    return true;
}




bool CBlock::CheckBlock(bool fCheckPOW, bool fCheckMerkleRoot, bool fCheckSig, const char** ppszRejectReason) const
{
    if (ppszRejectReason)
        *ppszRejectReason = "CHECKBLOCK_OTHER";
    // These are checks that are independent of context
    // that can be verified before saving an orphan block.

    // Size limits (ceiling as sanity check; height-aware limit enforced in AcceptBlock)
    if (vtx.empty() || vtx.size() > ADAPTIVE_BLOCK_CEILING || ::GetSerializeSize(*this, SER_NETWORK, PROTOCOL_VERSION) > ADAPTIVE_BLOCK_CEILING)
        { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_SIZE"; return DoS(100, error("CheckBlock() : size limits failed")); }

    // Check proof of work matches claimed amount
    if (fCheckPOW && IsProofOfWork() && !CheckProofOfWork(GetPoWHash(), nBits))
        { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_OTHER"; return DoS(50, error("CheckBlock() : proof of work failed")); }

    // Check timestamp
    if (GetBlockTime() > FutureDrift(GetAdjustedTime()))
        { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_FUTURE_TIMESTAMP"; return error("CheckBlock() : block timestamp too far in the future"); }

    // First transaction must be coinbase, the rest must not be
    if (vtx.empty() || !vtx[0].IsCoinBase())
        { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_TX_EMPTY"; return DoS(100, error("CheckBlock() : first tx is not coinbase")); }
    for (unsigned int i = 1; i < vtx.size(); i++)
        if (vtx[i].IsCoinBase())
            { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_POS_STRUCTURE"; return DoS(100, error("CheckBlock() : more than one coinbase")); }

    // Check coinbase timestamp
    if (GetBlockTime() > FutureDrift((int64_t)vtx[0].nTime))
        { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_FUTURE_TIMESTAMP"; return DoS(50, error("CheckBlock() : coinbase timestamp is too early")); }

    if (IsProofOfStake())
    {
        // Coinbase output should be empty if proof-of-stake block
        // Allow additional zero-value OP_RETURN outputs (data commitment) in PoS coinbase
        if (!vtx[0].vout[0].IsEmpty())
            { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_POS_STRUCTURE"; return DoS(100, error("CheckBlock() : coinbase vout[0] not empty for proof-of-stake block")); }
        // Cap extra outputs (1 empty + up to 2 OP_RETURN data outputs)
        if (vtx[0].vout.size() > 3)
            { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_POS_STRUCTURE"; return DoS(100, error("CheckBlock() : too many coinbase outputs (%d) for proof-of-stake block", (int)vtx[0].vout.size())); }
        if (vtx[0].vout.size() > 1)
        {
            for (unsigned int i = 1; i < vtx[0].vout.size(); i++)
            {
                if (vtx[0].vout[i].nValue != 0)
                    { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_POS_STRUCTURE"; return DoS(100, error("CheckBlock() : non-zero coinbase output[%d] in proof-of-stake block", i)); }
                // Must be OP_RETURN (data-carrying output)
                if (vtx[0].vout[i].scriptPubKey.size() < 1 || vtx[0].vout[i].scriptPubKey[0] != OP_RETURN)
                    { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_POS_STRUCTURE"; return DoS(100, error("CheckBlock() : non-OP_RETURN extra coinbase output[%d] in proof-of-stake block", i)); }
            }
        }

        // Second transaction must be coinstake, the rest must not be
        if (vtx.empty() || !vtx[1].IsCoinStake())
            { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_POS_STRUCTURE"; return DoS(100, error("CheckBlock() : second tx is not coinstake")); }
        for (unsigned int i = 2; i < vtx.size(); i++)
            if (vtx[i].IsCoinStake())
                { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_POS_STRUCTURE"; return DoS(100, error("CheckBlock() : more than one coinstake")); }

		// Check coinstake timestamp
		if (!CheckCoinStakeTimestamp(GetBlockTime(), (int64_t)vtx[1].nTime))
			{ if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_POS_STRUCTURE"; return DoS(50, error("CheckBlock() : coinstake timestamp violation nTimeBlock=%" PRId64" nTimeTx=%u", GetBlockTime(), vtx[1].nTime)); }

		// Check proof-of-stake block signature
		if (fCheckSig && !CheckBlockSignature())
            { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_SIGNATURE"; return DoS(100, error("CheckBlock() : bad proof-of-stake block signature")); }
	}

    // Check transactions
    for (const CTransaction& tx : vtx)
    {
        if (!tx.CheckTransaction())
            { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_TX_INVALID"; return DoS(tx.nDoS, error("CheckBlock() : CheckTransaction failed")); }

        // ppcoin: check transaction timestamp
        if (GetBlockTime() < (int64_t)tx.nTime)
            { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_FUTURE_TIMESTAMP"; return DoS(50, error("CheckBlock() : block timestamp earlier than transaction timestamp")); }
    }

    // Check for duplicate txids. This is caught by ConnectInputs(),
    // but catching it earlier avoids a potential DoS attack:
    set<uint256> uniqueTx;
    for (const CTransaction& tx : vtx)
    {
        uniqueTx.insert(tx.GetHash());
    }
    if (uniqueTx.size() != vtx.size())
        { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_TX_INVALID"; return DoS(100, error("CheckBlock() : duplicate transaction")); }

    unsigned int nSigOps = 0;
    for (const CTransaction& tx : vtx)
    {
        nSigOps += tx.GetLegacySigOpCount();
    }
    if (nSigOps > MAX_BLOCK_SIGOPS_ADAPTIVE)
        { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_TX_INVALID"; return DoS(100, error("CheckBlock() : out-of-bounds SigOpCount")); }

    // Check merkle root
    if (fCheckMerkleRoot && hashMerkleRoot != BuildMerkleTree())
        { if (ppszRejectReason) *ppszRejectReason = "CHECKBLOCK_MERKLE_ROOT"; return DoS(100, error("CheckBlock() : hashMerkleRoot mismatch")); }


    return true;
}

bool CBlock::AcceptBlock()
{
    AssertLockHeld(cs_main);
    ibdactivepath::ActivePathTimer ibdAcceptBlockTimer(
        ibdactivepath::GetCounters().acceptblock_us_total,
        ibdactivepath::GetCounters().acceptblock_us_max,
        ibdactivepath::GetCounters().acceptblock_count,
        "acceptblock", nBestHeight + 1);
    int64_t nAcceptStart = GetTimeMillis();

    if (nVersion > CURRENT_VERSION)
    {
        TraceAcceptBlockReject(*this, nBestHeight + 1,
                               ABREJECT_UNKNOWN_BLOCK_VERSION);
        return DoS(100, error("AcceptBlock() : reject unknown block version %d", nVersion));
    }

    // Check for duplicate
    uint256 hash = GetHash();
    if (SyncTraceEnabled())
        printf("SYNC_EVENT time_us=%lld event=ACCEPT_BLOCK_BEGIN hash=%s local_height=%d\n",
               (long long)GetTimeMicros(),
               hash.ToString().c_str(), nBestHeight);
    ibdblocklatency::RecordAcceptBlockBegin(hash);
    if (mapBlockIndex.count(hash))
    {
        TraceAcceptBlockReject(*this, nBestHeight + 1, ABREJECT_DUPLICATE);
        return error("AcceptBlock() : block already in mapBlockIndex");
    }

    // ---- PM1-P0-06 Phase-D DR: KNOWN BLOCK != RESIDENT CBlockIndex ----
    // In BY_VALUE_AUTHORITATIVE mode mapBlockIndex is a bounded RESIDENT window
    // (often empty), so residency membership can no longer answer "is this block
    // already authoritative-known?". Ask the durable by-value V2 authority
    // instead: the composite tip-then-base snapshot read is bounded, allocates no
    // CBlockIndex, does not repopulate mapBlockIndex and never falls back to
    // legacy authority. Without this, a re-delivered historical/fork block
    // passes here and is re-written to blk*.dat on every delivery (the real L5
    // write-amplification defect). Legacy/non-authoritative mode is untouched.
    if (g_fAuthoritativeStartup)
    {
        BlockIndexAuthoritativeLive* liveDup = GetAuthoritativeLiveAuthority();
        if (!liveDup || !liveDup->IsOpen())
        {
            // Fail closed: without the durable authority we cannot decide
            // duplicate vs new, and we must never silently fall back to legacy
            // residency after CURRENT.
            TraceAcceptBlockReject(*this, nBestHeight + 1, ABREJECT_DUPLICATE);
            return error("AcceptBlock() : authoritative duplicate authority unavailable (fail closed)");
        }
        BlockIndexSnapshot dupSnapshot;
        std::string dupErr;
        const BlockIndexHotStatus dupStatus =
            liveDup->ResolveBlockSnapshot(hash, &dupSnapshot, &dupErr);
        const dupguard::KnownBlockBodyDecision dupDec =
            dupguard::DecideAuthoritativeKnownBlock(
                true, (int)dupStatus, (int)BlockIndexHotStatus::OK,
                (int)BlockIndexHotStatus::AUTHORITY_MISSING,
                false, false);
        if (dupStatus == BlockIndexHotStatus::OK)
        {
            // Index presence alone does NOT prove the block BODY is on disk: a
            // by-value V2 record can exist while the body was never written.
            // Treat as duplicate ONLY when the body is provably readable at the
            // recorded (nFile,nBlockPos); otherwise keep the normal accept path
            // so the missing body can be recovered.
            CBlock dupProbe;
            const bool fProbeOk =
                dupProbe.ReadFromDisk(dupSnapshot.nFile, dupSnapshot.nBlockPos, false);
            const bool fHashOk = fProbeOk && dupProbe.GetHash() == hash;
            if (dupguard::DecideAuthoritativeKnownBlock(
                    true, (int)dupStatus, (int)BlockIndexHotStatus::OK,
                    (int)BlockIndexHotStatus::AUTHORITY_MISSING,
                    fProbeOk, fHashOk) == dupguard::KNOWN_DECISION_BODY_PRESENT)
            {
                // Definitive duplicate: counted + one summary line per window,
                // never one error tuple per delivery (flood guard).
                g_dupFloodAccept.Note(hash.ToString(), GetTimeMillis());
                EmitDuplicateFloodSummary("acceptblock", g_dupFloodAccept);
                return false;
            }
            // else: record without a provable body -> keep the body-recovery
            // path open (non-duplicate); this is an exceptional event and is
            // reported verbatim (real error, never aggregated away).
            printf("KNOWN_BODY_MISSING hash=%s height=%d action=accept_path_body_recovery\n",
                   hash.ToString().substr(0, 20).c_str(), dupSnapshot.height);
        }
        if (dupStatus != BlockIndexHotStatus::AUTHORITY_MISSING)
        {
            // OK handled above; AUTHORITY_MISSING means genuinely unknown. Any
            // other status is an authority/corruption failure -> fail closed.
            TraceAcceptBlockReject(*this, nBestHeight + 1, ABREJECT_DUPLICATE);
            return error("AcceptBlock() : authoritative duplicate lookup failed for %s: %s (fail closed)",
                         hash.ToString().substr(0,20).c_str(), dupErr.c_str());
        }
        (void)dupDec;
    }

    // Get prev block index
    map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashPrevBlock);
    CBlockIndex* pindexPrev = NULL;
    if (mi != mapBlockIndex.end())
    {
        pindexPrev = (*mi).second;
    }
    int nHeight = 0;
    if (!pindexPrev)
    {
        // ---- G1: BY_VALUE_AUTHORITATIVE live block-path wire ----
        // In authoritative mode the historical parent may be authoritative in V2
        // (base generation or the mutable blockindex_tip) but NOT resident in
        // mapBlockIndex. Resolve + materialize it authoritatively (bounded
        // full-topology CBlockIndex chain, pinned for the operation lifetime)
        // instead of weakening PREV_NOT_FOUND or repopulating historical
        // mapBlockIndex. (S0: the legacy non-authoritative branch was removed.)
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        if (!live || !live->IsOpen())
        {
            // Authority unavailability is a local infrastructure failure, never
            // evidence of peer-invalid input.  Fail closed without DoS.
            TraceAcceptBlockReject(*this, nBestHeight + 1, ABREJECT_PREV_NOT_FOUND);
            return error("AcceptBlock() : authoritative live parent resolution unavailable");
        }
        // Resolve the parent by value (base V2 or mutable tip).  Do not use the
        // legacy bool wrapper here: it collapses DEFINITELY_ABSENT and
        // AUTHORITY_UNAVAILABLE, which can turn a local second-lookup failure
        // into DoS against the delivering peer.
        BlockIndexAuthoritativeParentInfo parentInfo;
        std::string perr;
        const BlockIndexAuthoritativeParentStatus parentStatus =
            live->ResolveParentInfo(hashPrevBlock, &parentInfo, &perr);
        if (parentStatus == BLOCK_INDEX_AUTHORITATIVE_PARENT_FAILURE)
        {
            ObserveProcessBlockParent(*this, PROCESSBLOCK_PARENT_ACCEPT_PARENT_BOOL_FALSE, true, false, &perr);
            TraceAcceptBlockReject(*this, nBestHeight + 1, ABREJECT_PREV_NOT_FOUND);
            return error("AcceptBlock() : authoritative parent resolution unavailable: %s", perr.c_str());
        }
        if (parentStatus != BLOCK_INDEX_AUTHORITATIVE_PARENT_FOUND &&
            parentStatus != BLOCK_INDEX_AUTHORITATIVE_PARENT_NOT_ACTIVE)
        {
            // This is the only definite-absence outcome. Preserve the legacy
            // missing-parent peer-invalid handling for it.
            ObserveProcessBlockParent(*this, PROCESSBLOCK_PARENT_ACCEPT_PARENT_BOOL_FALSE, true, false, &perr);
            TraceAcceptBlockReject(*this, nBestHeight + 1, ABREJECT_PREV_NOT_FOUND);
            return DoS(10, error("AcceptBlock() : prev block not found (authoritative, non-resident): %s", perr.c_str()));
        }
        // Materialize the full-topology parent chain, pinned for the whole
        // validation + best-chain lifetime. The floor is set to the base tip S
        // (bounded: only the post-S tail + the base boundary are resident). A deep
        // reorg below S is served by the by-value chain walk, never a reorg cap.
        BlockIndexHotHandle parentPin;
        CBlockIndex* matParent = live->MaterializeParentChain(hashPrevBlock, &parentPin, &perr);
        if (!matParent)
        {
            ObserveProcessBlockParent(*this, PROCESSBLOCK_PARENT_ACCEPT_PARENT_MATERIALIZATION_FAILURE, true, true, &perr);
            // A materialization failure after a typed-known parent is an
            // authority failure, not peer-invalid input.  Fail closed without
            // carrying DoS into the P2P handler.
            TraceAcceptBlockReject(*this, nBestHeight + 1, ABREJECT_PREV_NOT_FOUND);
            return error("AcceptBlock() : authoritative parent materialization failed: %s", perr.c_str());
        }
        ObserveProcessBlockParent(*this, PROCESSBLOCK_PARENT_ACCEPT_PARENT_MATERIALIZED, true, true, &perr);
        pindexPrev = matParent;
        // nHeight from the materialized parent (already filled by-value).
    }
    else
    {
        nHeight = pindexPrev->nHeight + 1;
    }

    if (pindexPrev && nHeight == 0)
        nHeight = pindexPrev->nHeight + 1;

    // Operator-invalidation gate: reject the block (and any descendant of an
    // operator-invalidated block) without peer punishment. This is not a
    // consensus failure, so DoS()/InvalidChainFound are deliberately avoided.
    if (setInvalidBlockHash.count(hash))
    {
        TraceAcceptBlockReject(*this, nHeight, ABREJECT_OPERATOR_INVALIDATED);
        return error("AcceptBlock() : block %s is invalidated by the operator",
                     hash.ToString().substr(0, 20).c_str());
    }
    {
        BlockIndexOperatorInvalidResult oir = IsBlockOperatorInvalidTyped(pindexPrev);
        if (oir == BLOCK_INDEX_OPERATOR_UNAVAILABLE)
            return error("AcceptBlock() : operator-invalid authority unavailable for previous block %s (fail closed)",
                         hashPrevBlock.ToString().substr(0, 20).c_str());
        if (oir == BLOCK_INDEX_OPERATOR_INVALID)
        {
            TraceAcceptBlockReject(*this, nHeight,
                                   ABREJECT_PREV_OPERATOR_INVALIDATED);
            return error("AcceptBlock() : previous block %s (or an ancestor) is invalidated by the operator",
                         hashPrevBlock.ToString().substr(0, 20).c_str());
        }
    }



    // Block size enforcement (linear profile: strict 1MB limit)
    {
        unsigned int nBlockBytes = ::GetSerializeSize(*this, SER_NETWORK, PROTOCOL_VERSION);
        if (nBlockBytes > MAX_BLOCK_SIZE_LEGACY)
        {
            TraceAcceptBlockReject(*this, nHeight, ABREJECT_BLOCK_SIZE);
            return DoS(100, error("AcceptBlock() : block size %u exceeds legacy limit %u at height %d",
                                  nBlockBytes, MAX_BLOCK_SIZE_LEGACY, nHeight));
        }
    }

    // Check proof-of-work or proof-of-stake
    unsigned int nComputedBits;
    if (g_fAuthoritativeStartup)
    {
        // Stage G (S1): the authoritative difficulty read resolves the proof-type
        // ancestor(s) through the Block Index Manager (disk-backed, by value) —
        // no resident pprev walk. Fail closed if the authority cannot answer.
        // The only remaining pointer use is identity extraction (pindexPrev's
        // hash); the AcceptBlock pindexPrev parameter is the next removal target.
        const uint256 prevHashFromPointer = pindexPrev->GetBlockHash();
        if (GetBoolArg("-dgwtrace", false))
            LogPrintf("DGW_TRACE_PARENT block=%s h=%d headerPrev=%s pointerPrev=%s identityMatch=%d\n",
                      hash.ToString().c_str(), nHeight, hashPrevBlock.ToString().c_str(),
                      prevHashFromPointer.ToString().c_str(),
                      prevHashFromPointer == hashPrevBlock ? 1 : 0);
        std::string tErr;
        if (!ResolveNextTargetRequiredByValue(prevHashFromPointer, IsProofOfStake(), &nComputedBits, &tErr))
        {
            if (GetBoolArg("-dgwtrace", false))
                LogPrintf("DGW_TRACE_FAIL block=%s h=%d lookupHash=%s err=%s\n",
                          hash.ToString().c_str(), nHeight,
                          prevHashFromPointer.ToString().c_str(), tErr.c_str());
            TraceAcceptBlockReject(*this, nHeight, ABREJECT_INCORRECT_BITS);
            return error("AcceptBlock() : difficulty authority unavailable: %s", tErr.c_str());
        }
    }
    else
    {
        nComputedBits = GetNextTargetRequired(pindexPrev, IsProofOfStake());
    }
    if (nBits != nComputedBits)
    {
        if (GetBoolArg("-dgwtrace", false))
            LogPrintf("DGW_TRACE_MISMATCH block=%s h=%d blockBits=%08x computedBits=%08x\n",
                      hash.ToString().c_str(), nHeight, nBits, nComputedBits);
        TraceAcceptBlockReject(*this, nHeight, ABREJECT_INCORRECT_BITS);
        return DoS(100, error("AcceptBlock() : incorrect %s", IsProofOfWork() ? "proof-of-work" : "proof-of-stake"));
    }

    // Check timestamp (median-time-past). R2-REPAIR (C1): in BY_VALUE_AUTHORITATIVE
    // mode the pindexPrev handed to consensus is often a sparse-hot resident object
    // with pprev==NULL, so pindexPrev->GetPastTimeLimit() (a pprev POINTER window
    // walk) collapses to a 1-element window and wrongly rejects a block whose time
    // equals/leads the fresh parent's (the fresh-mainnet-IBD stall at the
    // 1.576.165.438/439 timestamp runs). Resolve the identical median-time window
    // BY VALUE through the V2 authority (same seam as duplicate/difficulty/
    // maturity/kernel). Legacy (non-authoritative) mode is byte-for-byte unchanged.
    int64_t nMTPast = pindexPrev->GetPastTimeLimit();
    if (g_fAuthoritativeStartup)
    {
        BlockIndexAuthoritativeLive* liveMTP = GetAuthoritativeLiveAuthority();
        std::string mtpErr;
        if (!liveMTP || !liveMTP->IsOpen() ||
            !liveMTP->ResolveMedianTimePastByValue(pindexPrev->GetBlockHash(), &nMTPast, &mtpErr))
        {
            // Authority unavailability is a local infrastructure failure, never
            // peer-invalid input; fail closed without DoS (like the other
            // authoritative failure paths above).
            return error("AcceptBlock() : median-time-past authority unavailable (fail closed): %s",
                         liveMTP ? mtpErr.c_str() : "authority closed");
        }
    }
    if (GetBlockTime() <= nMTPast || FutureDrift(GetBlockTime(), nHeight) < pindexPrev->GetBlockTime())
    {
        TraceAcceptBlockReject(*this, nHeight, ABREJECT_TIMESTAMP_TOO_EARLY);
        return error("AcceptBlock() : block's timestamp is too early");
    }

    // Check that all transactions are finalized
    for (const CTransaction& tx : vtx)
        //if (!tx.IsFinal(nHeight, GetBlockTime()))
		  if (!tx.IsFinal(nHeight, GetBlockTime()))
        {
            TraceAcceptBlockReject(*this, nHeight, ABREJECT_NON_FINAL_TX);
            return DoS(10, error("AcceptBlock() : contains a non-final transaction"));
        }

    // Check that the block chain matches the known block chain up to a checkpoint
    if (!Checkpoints::CheckHardened(nHeight, hash))
    {
        TraceAcceptBlockReject(*this, nHeight, ABREJECT_HARDENED_CHECKPOINT);
        return DoS(100, error("AcceptBlock() : rejected by hardened checkpoint lock-in at %d", nHeight));
    }

    uint256 hashProof;
    // Verify hash target and signature of coinstake tx
    if (IsProofOfStake())
    {
        CSyncLockPhase phase("ProcessMessage(block)", "pos_validation");
        if (blockacctrace::Enabled()) blockacctrace::SetStage(2);
        uint256 targetProofOfStake;
        //if (!CheckProofOfStake(pindexPrev, vtx[1], nBits, hashProof, targetProofOfStake))
		if (!CheckProofOfStake(pindexPrev, vtx[1], nBits, hashProof, targetProofOfStake))
        {
            // Only penalize outside IBD (PoS verification needs UTXOs)
            if (!IsInitialBlockDownload())
            {
                TraceAcceptBlockReject(*this, nHeight, ABREJECT_CHECK_POS_FAILED);
                return DoS(50, error("AcceptBlock() : check proof-of-stake failed for block %s (peer penalized)",
                                     hash.ToString().c_str()));
            }
			printf("WARNING: AcceptBlock(): check proof-of-stake failed for block %s (IBD - no penalty)\n", hash.ToString().c_str());
            TraceAcceptBlockReject(*this, nHeight, ABREJECT_CHECK_POS_FAILED);
			return false;
        }
    }
    // PoW is checked in CheckBlock()
    if (IsProofOfWork())
    {
        CSyncLockPhase phase("ProcessMessage(block)", "pow_validation");
        if (blockacctrace::Enabled()) blockacctrace::SetStage(2);
        hashProof = GetPoWHash();
    }

    // Reject ring signature (ANON) transactions unconditionally — mechanism removed.
    {
        for (unsigned int i = 0; i < vtx.size(); i++)
        {
            if (vtx[i].nVersion == ANON_TXN_VERSION)
            {
                TraceAcceptBlockReject(*this, nHeight,
                                       ABREJECT_RINGSIG_DEPRECATION);
                return DoS(100, error("AcceptBlock() : ring signature transaction (ANON_TXN_VERSION) in block rejected (mechanism removed)"));
            }
        }
    }

    bool cpSatisfies = Checkpoints::CheckSync(hash, pindexPrev);

    // Check that the block satisfies synchronized checkpoint
    if (CheckpointsMode == Checkpoints::STRICT && !cpSatisfies)
    {
        TraceAcceptBlockReject(*this, nHeight, ABREJECT_SYNC_CHECKPOINT);
        return error("AcceptBlock() : rejected by synchronized checkpoint");
    }

    if (CheckpointsMode == Checkpoints::ADVISORY && !cpSatisfies)
        strMiscWarning = _("WARNING: syncronized checkpoint violation detected, but skipped!");

    // Enforce rule that the coinbase starts with serialized block height
    CScript expect = CScript() << nHeight;
    if (vtx[0].vin[0].scriptSig.size() < expect.size() ||
        !std::equal(expect.begin(), expect.end(), vtx[0].vin[0].scriptSig.begin()))
    {
        TraceAcceptBlockReject(*this, nHeight, ABREJECT_COINBASE_HEIGHT);
        return DoS(100, error("AcceptBlock() : block height mismatch in coinbase"));
    }


    // Write block to history file
    if (!CheckDiskSpace(::GetSerializeSize(*this, SER_DISK, CLIENT_VERSION)))
    {
        TraceAcceptBlockReject(*this, nHeight, ABREJECT_DISK_SPACE);
        return error("AcceptBlock() : out of disk space");
    }
    unsigned int nFile = -1;
    unsigned int nBlockPos = 0;
    int64_t nWriteDiskStart = GetTimeMillis();
    ibdactivepath::ActivePathTimer ibdRawBlockWriteTimer(
        ibdactivepath::GetCounters().raw_block_write_us_total,
        ibdactivepath::GetCounters().raw_block_write_us_max,
        ibdactivepath::GetCounters().raw_block_write_count,
        "raw_block_write", nBestHeight + 1);
    {
        CSyncLockPhase phase("ProcessMessage(block)", "write_to_disk");
        if (blockacctrace::Enabled()) blockacctrace::SetStage(3);
        if (!WriteToDisk(nFile, nBlockPos))
        {
            TraceAcceptBlockReject(*this, nHeight, ABREJECT_WRITE_TO_DISK);
            return error("AcceptBlock() : WriteToDisk failed");
        }
    }
    int64_t nWriteDiskMs = GetTimeMillis() - nWriteDiskStart;
    int64_t nAddIndexStart = GetTimeMillis();
    {
        CSyncLockPhase phase("ProcessMessage(block)", "add_to_block_index");
        if (blockacctrace::Enabled()) blockacctrace::SetStage(3);
        if (!AddToBlockIndex(nFile, nBlockPos, hashProof))
        {
            TraceAcceptBlockReject(*this, nHeight, ABREJECT_ADD_TO_BLOCK_INDEX);
            return error("AcceptBlock() : AddToBlockIndex failed");
        }
    }
    int64_t nAddIndexMs = GetTimeMillis() - nAddIndexStart;

    p2pprop::RecordBlockAccepted(hash, nHeight, nWriteDiskMs, nAddIndexMs);

    // Relay inventory, but don't relay old inventory during initial block download
    int nBlockEstimate = Checkpoints::GetTotalBlocksEstimate();
    if (hashBestChain == hash)
    {
        LOCK(cs_vNodes);
        for (CNode* pnode : vNodes)
        {
            int nPeerHeight = pnode->nBestKnownHeight >= 0 ? pnode->nBestKnownHeight : pnode->nChainHeight;
            if (nBestHeight > (nPeerHeight != -1 ? nPeerHeight - 2000 : nBlockEstimate))
            {
                pnode->PushInventory(CInv(MSG_BLOCK, hash));
                p2pprop::RecordAnnounce(hash, pnode->GetId());
            }
        }
    }

    // ppcoin: check pending sync-checkpoint
    Checkpoints::AcceptPendingSyncCheckpoint();

    if (fDebug && GetBoolArg("-showtimers", false))
        printf("AcceptBlock: height=%d total=%" PRId64"ms write_disk=%" PRId64"ms add_index=%" PRId64"ms\n",
               nHeight, GetTimeMillis() - nAcceptStart, nWriteDiskMs, nAddIndexMs);

    ClearRejectedBlockForSync(hash);
    return true;
}

uint256 GetBlockEntropy(const uint256& hashValue)
{
    uint256 comp = ~hashValue;
    if (comp == 0)
        return 0;

    CBigNum bnComp(comp);
    unsigned int nBitSize = bnComp.bitSize();

    uint256 result = 0;
    result = (uint64_t)nBitSize << 32;

    if (nBitSize > 33)
    {
        uint256 shifted = comp >> (nBitSize - 33);
        uint32_t nFracBits = (uint32_t)(shifted.Get64(0) & 0xFFFFFFFF);
        result += nFracBits;
    }

    return result;
}

// V2-R1 (PM1-P0-08): THE one authoritative surviving block-trust rule, by value.
// This is the single network consensus trust formula. CBlockIndex::GetBlockTrust
// below and GetAuthoritativeBlockTrust (blockindex_authoritative_startup.cpp)
// both delegate here, and the LM generation builder + catch-up derive their
// persisted trust through it. Body is byte-for-byte the legacy formula.
uint256 GetAuthoritativeBlockTrustValue(uint32_t nBits, int32_t nHeight,
                                        bool fProofOfStake, const uint256& hashProof,
                                        const uint256& blockHash)
{
    CBigNum bnTarget;
    bnTarget.SetCompact(nBits);

    if (bnTarget <= 0)
        return 0;

    if (nHeight >= FORK_HEIGHT_POEM)
        return GetBlockEntropy(fProofOfStake ? hashProof : blockHash);

    return ((CBigNum(1) << 256) / (bnTarget + 1)).getuint256();
}

// V2-R1 (PM1-P0-08): migration PoS-classification validation boundary (see main.h).
bool PosClassificationConsistent(uint32_t nFlags, const uint256& prevoutStakeHash)
{
    const bool fProofOfStake = (nFlags & CBlockIndex::BLOCK_PROOF_OF_STAKE) != 0;
    const bool fHasStakeSource = (prevoutStakeHash != uint256(0));
    return fProofOfStake == fHasStakeSource;
}

uint256 CBlockIndex::GetBlockTrust() const
{
    // Delegates to the single authoritative surviving rule.
    return GetAuthoritativeBlockTrustValue(nBits, nHeight, IsProofOfStake(), hashProof, *phashBlock);
}

// -----------------------------------------------------------------------------
// A.10.1f — First production BlockIndexHotOwner consumer.
//
// Block-trust metadata derivation (CBlockIndex::GetBlockTrust) driven through
// the HotOwner pin contract: logical hash -> authority -> hot materialization ->
// pin -> real consumer logic -> release. After the handle scope closes, the hot
// object is eviction-eligible again (PinCount(hash)==0 unless anchored).
//
// Sparse-hot safe: GetBlockTrust() reads only nBits / nHeight / nFlags /
// hashProof / *phashBlock — no pprev/pnext/pskip, no ancestry walk.
//
// Fail-closed: ok=false (nTrust=0) on ANY pin/materialization failure, so a
// HotOwner failure is never silently masked by a legacy fallback.
//
// Lock contract: production callers already hold cs_main. This function does
// not acquire cs_main; BlockIndexHotOwner is a LEAF (never takes cs_main), so
// cs_main -> owner-internal-lock ordering holds with no new inversion.
// -----------------------------------------------------------------------------
BlockIndexHotDerivedTrust GetBlockTrustViaHotOwner(BlockIndexHotOwner& owner,
                                                   const uint256& hash)
{
    BlockIndexHotDerivedTrust out;
    const BlockIndexLogicalId id(hash);
    BlockIndexHotHandle handle;
    const BlockIndexHotStatus st = owner.Pin(id, &handle);
    if (st != BlockIndexHotStatus::OK || !handle.IsValid())
        return out;                      // fail-closed: materialization/pin failure
    CBlockIndex* pindex = handle.Get();
    if (!pindex)
        return out;                      // fail-closed: no resident object
    out.nTrust = pindex->GetBlockTrust(); // REAL production consumer logic
    out.ok = true;
    // handle released here -> PinCount(hash)==0, object eviction-eligible again
    return out;
}

bool CBlockIndex::IsSuperMajority(int minVersion, const CBlockIndex* pstart, unsigned int nRequired, unsigned int nToCheck)
{
    unsigned int nFound = 0;
    for (unsigned int i = 0; i < nToCheck && nFound < nRequired && pstart != NULL; i++)
    {
        if (pstart->nVersion >= minVersion)
            ++nFound;
        pstart = pstart->pprev;
    }
    return (nFound >= nRequired);
}

// -----------------------------------------------------------------------------
// Operator block invalidation (invalidateblock / reconsiderblock).
//
// Semantics:
//  * setInvalidBlockHash holds ONLY explicitly invalidated hashes. A block is
//    treated as invalid if it or any ancestor is in the set, so descendants of
//    an entry are implicitly invalid.
//  * The set is persisted (both backends) BEFORE any active-chain
//    rollback. If a crash separates the two, startup re-runs the rollback (see
//    RecoverFromInvalidatedBestChain) so the database never settles with an
//    active tip descending from an operator-invalidated block.
//  * Operator invalidation is not a consensus failure: it never raises
//    nBestInvalidTrust and never triggers peer punishment.
// -----------------------------------------------------------------------------

bool IsBlockOperatorInvalid(const CBlockIndex* pindex)
{
    if (pindex == NULL || setInvalidBlockHash.empty())
        return false;
    for (const CBlockIndex* p = pindex; p != NULL; p = p->pprev)
        if (setInvalidBlockHash.count(*p->phashBlock))
            return true;
    return false;
}

// PM1-P0-06 A1: typed operator-invalid verdict. In BY_VALUE_AUTHORITATIVE mode
// the ancestry relationship is answered through the authoritative V2 authority
// (tip OperatorInvalidSet + by-value parent walk); the persistent raw pprev
// chain is NOT required. A historical lookup failure FAILS CLOSED
// (BLOCK_INDEX_OPERATOR_UNAVAILABLE), never folded into "not invalid".
BlockIndexOperatorInvalidResult IsBlockOperatorInvalidTyped(const CBlockIndex* pindex)
{
    if (pindex == NULL)
        return BLOCK_INDEX_OPERATOR_VALID;

    // BY_VALUE_AUTHORITATIVE (single mode since S0; the legacy raw pprev walk
    // was removed with the non-authoritative branches).
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (live == NULL || !live->IsOpen())
        return BLOCK_INDEX_OPERATOR_UNAVAILABLE; // fail closed
    const BlockIndexTipAuthority* tip = live->TipAuthority();
    if (tip == NULL)
        return BLOCK_INDEX_OPERATOR_UNAVAILABLE; // fail closed

    const std::set<uint256> invalidSet = tip->OperatorInvalidSet();
    if (invalidSet.empty())
        return BLOCK_INDEX_OPERATOR_VALID; // O(1) fast path

    // Bound the by-value ancestry walk by the LOWEST operator-invalid height so
    // the per-accepted-block check is never O(chain) for a shallow invalid set.
    int minInvalidHeight = -1;
    for (std::set<uint256>::const_iterator it = invalidSet.begin();
         it != invalidSet.end(); ++it)
    {
        BlockIndexSnapshot is;
        std::string ierr;
        const BlockIndexHotStatus ist = live->ResolveBlockSnapshot(*it, &is, &ierr);
        if (ist != BlockIndexHotStatus::OK || !is.found)
            return BLOCK_INDEX_OPERATOR_UNAVAILABLE; // cannot place an invalid id -> fail closed
        if (minInvalidHeight < 0 || is.height < minInvalidHeight)
            minInvalidHeight = is.height;
    }

    // Walk the candidate's ancestry by value (tip-then-base), checking each
    // logical hash against the invalid set; stop once below the lowest invalid
    // height (no invalid can lie further down).
    //
    // core S4: the candidate's OWN hash is only tested for membership; the
    // by-value walk starts at its PARENT. A block being connected for the first
    // time is by definition not a durable tip record yet, so resolving the
    // candidate itself returned UNAVAILABLE and every post-invalidation block was
    // refused ("SetBestChain() : operator-invalid authority unavailable"), freezing
    // the chain as soon as the operator-invalid set was non-empty. Invalidity is
    // inherited, so testing the candidate for membership and then walking from the
    // parent is equivalent for verdicts and no longer depends on a record that
    // cannot exist yet.
    if (invalidSet.count(pindex->GetBlockHash()))
        return BLOCK_INDEX_OPERATOR_INVALID;
    // Start the by-value walk at the in-memory PARENT when there is one. A block
    // being connected for the first time is by definition not a durable record yet,
    // and resolving the candidate itself returned UNAVAILABLE, which refused every
    // post-invalidation block ("SetBestChain() : operator-invalid authority
    // unavailable") and froze the chain. Without a parent pointer (synthetic or
    // parentless descriptors) the historical by-value walk from the candidate is
    // kept unchanged, so no verdict is loosened.
    uint256 cur = (pindex->pprev != NULL) ? pindex->pprev->GetBlockHash()
                                          : pindex->GetBlockHash();
    for (;;)
    {
        if (invalidSet.count(cur))
            return BLOCK_INDEX_OPERATOR_INVALID;
        BlockIndexSnapshot sn;
        std::string err;
        const BlockIndexHotStatus st = live->ResolveBlockSnapshot(cur, &sn, &err);
        if (st != BlockIndexHotStatus::OK || !sn.found)
            return BLOCK_INDEX_OPERATOR_UNAVAILABLE; // missing required record -> fail closed
        if (sn.height <= 0 || sn.hashPrev == uint256(0))
            return BLOCK_INDEX_OPERATOR_VALID; // genesis / parentless boundary
        if (minInvalidHeight >= 0 && (sn.height - 1) < minInvalidHeight)
            return BLOCK_INDEX_OPERATOR_VALID;
        cur = sn.hashPrev;
    }
}

static bool PersistInvalidBlockSet()
{
    // V2 tip authority owns the durable operator-invalid log (tip-invalid.dat,
    // committed by tip.meta). Apply the in-memory set as intents so both
    // invalidate and reconsider survive restart.
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (!live || !live->IsOpen())
        return false;
    BlockIndexTipAuthority* tip = live->TipAuthorityMutable();
    if (!tip)
        return false;
    const std::set<uint256> current = tip->OperatorInvalidSet();
    std::string err;
    for (std::set<uint256>::const_iterator it = setInvalidBlockHash.begin();
         it != setInvalidBlockHash.end(); ++it)
        if (!current.count(*it) && tip->SetOperatorInvalid(*it, true, &err) != BLOCK_INDEX_TIP_OK)
            return false;
    for (std::set<uint256>::const_iterator it = current.begin(); it != current.end(); ++it)
        if (!setInvalidBlockHash.count(*it) && tip->SetOperatorInvalid(*it, false, &err) != BLOCK_INDEX_TIP_OK)
            return false;
    return true;
}

// -----------------------------------------------------------------------------
// R3 (PM1-P0-03): the legacy CTxDB view (hashBestChain + the operator-invalid
// mirror set) is a POST-COMMIT COMPATIBILITY MIRROR, never post-S authority.
// If a crash or a mirror-update failure lands between the V2 authority commit
// (tip.meta) and the legacy mirror update, the mirror can lag or be stale. On
// startup the V2 authority WINS: detect the divergence and deterministically
// re-mirror the legacy view to the committed V2 tip. The legacy store must
// never override valid V2 authority, and this path never reopens legacy
// read-open/create behavior (PM1-P0-07 stays out of scope).
// -----------------------------------------------------------------------------
bool ReconcileOperatorInvalidSetFromV2(std::string& strError)
{
    // V2 tip authority is the single durable owner of the operator-invalid
    // set; mirror it into the in-memory set at startup. There is no legacy view.
    (void)strError;
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (!live || !live->IsOpen())
        return true;
    const BlockIndexTipAuthority* tip = live->TipAuthority();
    if (!tip)
        return true;
    const BlockIndexTipRead t = tip->GetTip();
    if (t.status != BLOCK_INDEX_TIP_OK)
        return true;
    setInvalidBlockHash = tip->OperatorInvalidSet();
    return true;
}

static bool IsAncestorOfBest(const CBlockIndex* pindex)
{
    for (const CBlockIndex* p = pindexBest; p != NULL; p = p->pprev)
        if (p == pindex)
            return true;
    return false;
}

// Roll the active chain back so its tip becomes pindexTarget (an ancestor of
// the current best). Reuses SetBestChain/Reorganize, so stake-seen cleanup is
// handled by the existing machinery. The wallet and
// collateral callbacks inside that machinery are safe with no wallet /
// collateral nodes registered (startup healing).
static bool RollbackActiveChainTo(CBlockIndex* pindexTarget)
{
    AssertLockHeld(cs_main);
    if (pindexBest == NULL)
        return false;
    if (pindexTarget == NULL || pindexTarget == pindexBest)
        return true;

    CBlock block;
    if (!block.ReadFromDisk(pindexTarget))
        return error("RollbackActiveChainTo() : ReadFromDisk failed");
    if (!block.SetBestChain(pindexTarget))
        return error("RollbackActiveChainTo() : SetBestChain failed");
    return true;
}

// Activate the best eligible chain tip (the ActivateBestChain equivalent in
// this trust-based client). Only leaf tips are considered so an internal
// ancestor can never suppress a better descendant. Candidates must not be
// operator-invalid, must have block data on disk, and must have a fork point at
// or above the finalized height.
static bool ActivateBestEligibleChain()
{
    AssertLockHeld(cs_main);
    if (pindexBest == NULL || mapBlockIndex.empty())
        return true;

    std::set<uint256> setReferenced;
    for (const PAIRTYPE(const uint256, CBlockIndex*)& item : mapBlockIndex)
        if (item.second->pprev != NULL)
            setReferenced.insert(*item.second->pprev->phashBlock);

    CBlockIndex* pindexCandidate = NULL;
    for (const PAIRTYPE(const uint256, CBlockIndex*)& item : mapBlockIndex)
    {
        CBlockIndex* pindex = item.second;
        if (setReferenced.count(*pindex->phashBlock))
            continue; // not a tip
        if (IsBlockOperatorInvalid(pindex))
            continue;
        // R4 — AUTHORITY_READY consumer gate (main.cpp trust comparison #2, tip candidacy).
        // Owner-authorized R4 hunk ONLY.
        {
            std::string authorityGateErr;
            if (!AuthorityReadyConsumerEnter("main_trust_comparison_tip_candidate", &authorityGateErr))
                continue;   // no trust candidacy may be evaluated before AUTHORITY_READY
        }
        if (pindex->nChainTrust <= nBestChainTrust)
            continue;
        CBlock block;
        if (!block.ReadFromDisk(pindex))
            continue; // incomplete / header-only index entry
        if (pindexCandidate == NULL ||
            pindex->nChainTrust > pindexCandidate->nChainTrust)
            pindexCandidate = pindex;
    }

    if (pindexCandidate == NULL)
        return true;

    CBlock block;
    if (!block.ReadFromDisk(pindexCandidate))
        return true;
    if (!block.SetBestChain(pindexCandidate))
        return error("ActivateBestEligibleChain() : SetBestChain failed");

    ShadowCompareCandidateSelection();
    return true;
}

// V2-R2D (PM1-P0-02): by-value authoritative-V2 target resolution. Resolves a
// block hash across the composed V2 domain (mutable tip first, then the immutable
// base generation) WITHOUT requiring mapBlockIndex residency. Returns:
//   0 FOUND above immutable base tip S   (mutable tail: operator-supported)
//   1 FOUND at or below S                (immutable base: rebase/rebuild required)
//   2 NOT FOUND                          (no mutation)
//   3 authority/storage ERROR            (fail closed, no mutation)
static int ResolveAuthoritativeTargetV2(const uint256& hash, int32_t* outHeight,
                                        bool* outInvalid, std::string* outErr)
{
    if (outHeight) *outHeight = -1;
    if (outInvalid) *outInvalid = false;
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (live == NULL)
    {
        if (outErr) *outErr = "authoritative live authority absent";
        return 3;
    }
    BlockIndexSnapshot snap;
    std::string rerr;
    const BlockIndexHotStatus st = live->ResolveBlockSnapshot(hash, &snap, &rerr);
    if (st == BlockIndexHotStatus::OK && snap.found)
    {
        if (outHeight) *outHeight = snap.height;
        const BlockIndexTipAuthority* tip = live->TipAuthority();
        if (outInvalid && tip) *outInvalid = tip->IsOperatorInvalid(hash);
        const int32_t s = AuthoritativeBaseTipHeight();
        return (s >= 0 && snap.height > s) ? 0 : 1;
    }
    if (st == BlockIndexHotStatus::AUTHORITY_MISSING)
        return 2;
    if (outErr) *outErr = rerr.empty() ? "authoritative resolve failed" : rerr;
    return 3;
}

// V2-R2D: refresh the in-process transient projection to match the newly committed
// durable V2 authority after an authoritative operator mutation. pindexBest and the
// best-chain pointers are PROJECTIONS ONLY -- materialized from the durable tip via
// the bounded retained-parent topology. The durable tip authority remains the OWNER;
// this never rebuilds historical residency (PM1-P0-06 remains OPEN) and materializes
// at most the post-S retained ancestor chain (anchor/horizon bounded).
static void RefreshAuthoritativeTransientProjection()
{
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (live == NULL) return;
    const BlockIndexTipAuthority* tipAuth = live->TipAuthority();
    if (tipAuth == NULL) return;
    const BlockIndexTipRead tipRead = tipAuth->GetTip();
    const int32_t baseTipHeight = AuthoritativeBaseTipHeight();
    if (tipRead.status == BLOCK_INDEX_TIP_OK && tipRead.height > baseTipHeight)
    {
        std::string tipErr;
        CBlockIndex* tipObj = live->PublishAuthoritativeBestTip(tipRead.record.hash, &tipErr);
        if (tipObj != NULL)
        {
            pindexBest = tipObj;
            nBestHeight = tipObj->nHeight;
            hashBestChain = tipObj->GetBlockHash();
            nBestChainTrust = tipObj->nChainTrust;
        }
    }
    // If the tip fell back to/below S, the base bootstrap-owned anchor already
    // projects the best tip; leave pindexBest unchanged rather than truncate it.
}

// The V2 operator paths (InvalidateBlock / ReconsiderBlock) commit the blockindex
// and Store3A authorities directly and never drive ConnectBlock/DisconnectBlock, so
// no wallet notification happens: after an invalidate the wallet keeps the spent
// flags of transactions it saw in the orphaned blocks, and after a reconsider it
// never learns the transactions of the reconnected blocks. Both show up as a wrong
// balance while the Store3A UTXO set is already correct.
//
// Repair with the wallet primitives that already exist (no second sync mechanism):
// a bounded by-value rescan of the reconnected span, then the spent-flag alignment
// against the Store3A spend authority.
static void s16_OperatorResyncWallet(int32_t fromHeight, int32_t toHeight)
{
    if (pwalletMain == NULL) return;
    if (fromHeight <= toHeight)
    {
        BlockIndexActiveChainReader reader;
        std::string rerr;
        if (OpenWalletRescanReader(&reader, &rerr))
        {
            const int nFound = pwalletMain->ScanForWalletTransactionsByValue(reader, fromHeight, true);
            printf("operator wallet resync: scanned %d..%d, %d wallet tx(s)\n",
                   (int)fromHeight, (int)toHeight, nFound);
        }
        else
            printf("operator wallet resync: by-value reader unavailable (%s); spent-flag repair only\n",
                   rerr.c_str());
        fflush(stdout);
    }
    int nMismatch = 0; int64_t nBalance = 0;
    pwalletMain->FixSpentCoins(nMismatch, nBalance);
    if (nMismatch > 0)
        printf("operator wallet resync: repaired %d spent-flag mismatch(es), %s\n",
               (int)nMismatch, FormatMoney(nBalance).c_str());
    fflush(stdout);
}

// S2.1-OP: operator-driven Store3A unwind. Consumes the AUTHORITATIVE Store3A undo
// (the DisconnectBlock-equivalent path) so that after a blockindex-side operator
// invalidate truncates the mutable tip, the store tip and UTXO state follow the
// blockindex tip exactly. Unwinds from the store's current tip down to (stopping
// AT) targetHeight. The blockindex tip authority still holds the full mutable-tail
// records at call time (truncation only rewrites the ACTIVE member array; the
// RECORDS store keeps the committed tail), so each store tip block's parent hash
// resolves through the tip authority's record. Fail-closed: a failed pop aborts
// before any blockindex commit, leaving the store rolled back and the restart
// reconcile able to replay forward (no broken "store ahead" state).
static bool s16_OperatorUnwindStoreTo(cs::store3a::CommitStore3A* store,
                                      const BlockIndexTipAuthority* tip,
                                      int32_t targetHeight, std::string* err)
{
    if (err) err->clear();
    if (!store || !store->opened()) { if (err) *err = "store not open"; return false; }
    // S2.1 pre-undo contract (same as DisconnectBlock and ReorganizeAtomic): a
    // pending multi-block batch is an in-memory overlay — reads see it, but
    // tipHeight() and disconnect() only see the COMMITTED layer. Without this
    // flush the loop below is a silent no-op (committed tip <= fork) while the
    // overlay keeps the invalidated blocks applied, so every Store3A reader
    // (wallet, collateral, gettxout) keeps answering from state the operator just
    // invalidated, and the stale batch is only cleared by a shutdown commit plus
    // the next startup reconcile.
    if (!s16::g_chainObserve.pending.empty() && !s16::g_chainObserve.FlushPending())
    {
        s16::g_chainObserve.needsRecovery = true; ++s16::g_chainObserve.fails;
        if (err) *err = "Store3A batch flush before operator unwind failed: " +
                        s16::g_chainObserve.lastOpError;
        return false;
    }
    while (store->tipHeight() > targetHeight)
    {
        const int32_t cur = store->tipHeight();
        cs::Hash top; memcpy(top.data(), store->tipHash().data(), 32);
        uint256 topHash; memcpy(topHash.begin(), top.data(), 32);
        cs::Hash parent;
        // Direct parent hash = the current store tip block's record.hashPrev. Read
        // from the blockindex tip BY HASH (records still full before any commit),
        // stored in the child record so it is correct at every layer including the
        // boundary pop (block S+1's hashPrev is the immutable base tip S hash).
        if (tip)
        {
            BlockIndexTipRead rec = tip->LookupByHash(topHash, NULL);
            if (rec.status == BLOCK_INDEX_TIP_OK && !(rec.record.hashPrev == uint256(0)))
                memcpy(parent.data(), rec.record.hashPrev.begin(), 32);
        }
        cs::ChainError se;
        if (!store->disconnect(top, parent, &se))
        {
            if (err) *err = strprintf("store undo at h=%d (%s): %s",
                                      (int)cur, topHash.GetHex().substr(0,20).c_str(), se.str().c_str());
            return false;
        }
        printf("Store3A operator unwind: disconnected %s (h=%d) via undo -> store tip %d\n",
               topHash.GetHex().substr(0,20).c_str(), (int)cur, (int)store->tipHeight());
        fflush(stdout);
    }
    return true;
}

// Fork attachment for an operator reorg: the caller's fork is the invalidated
// block's parent, but a competing branch may fork BELOW that point (its root is a
// sibling of the target at the target's own height). Splicing such a branch onto
// the requested fork produces an active chain whose hashPrev linkage is broken
// while every store still reports OK, so lower the fork to the deepest active
// ancestor actually shared with the branch before the authority commit.
static bool LowerForkToBranchAttachment(BlockIndexTipAuthority* tip, int32_t* fork,
                                        const std::vector<BlockIndexTipAppend>& branch,
                                        std::string* err)
{
    if (tip == NULL || branch.empty())
        return true;
    int32_t h = branch.front().record.height - 1;
    uint256 parent = branch.front().record.hashPrev;
    const int32_t base = AuthoritativeBaseTipHeight();
    while (h > base)
    {
        BlockIndexTipRead ar = tip->LookupActiveByHeight(h, NULL);
        if (ar.status == BLOCK_INDEX_TIP_OK && ar.record.hash == parent)
        {
            *fork = h;
            return true;
        }
        BlockIndexTipRead pr = tip->LookupByHash(parent, NULL);
        if (pr.status != BLOCK_INDEX_TIP_OK || pr.height - 1 >= h)
        {
            if (err) *err = "branch ancestry is not resolvable above the base tip";
            return false;
        }
        h = pr.height - 1;
        parent = pr.record.hashPrev;
    }
    if (h != base)
    {
        if (err) *err = "branch does not attach above the immutable base tip";
        return false;
    }
    // core S4: reaching the base HEIGHT is not enough -- the hash at that height
    // must be the immutable base tip itself. Otherwise the branch roots at a SIBLING
    // of the base tip and the commit would splice a foreign parent under the chain
    // (the same defect class as D1, at the one fork height where the tip store has
    // no retained prefix to check). Unknown base hash = bare fixture: skip.
    {
        const uint256 baseHash = tip->BaseTipHash();
        if (baseHash != uint256(0) && parent != baseHash)
        {
            if (err) *err = "branch does not attach to the immutable base tip";
            return false;
        }
    }
    *fork = base;
    return true;
}

// Select the best eligible branch AND make sure its root is attached to the fork
// used by the commit. If the selection forks below the requested fork, lower the
// fork and re-select once; refuse (fail closed) if it still does not attach.
static bool SelectAttachedBranch(BlockIndexTipAuthority* tip, int32_t* fork,
                                 const uint256& pendingHash, bool pendingInvalidate,
                                 std::vector<BlockIndexTipAppend>* branch,
                                 std::vector<int32_t>* heights, std::string* err)
{
    if (tip->SelectBestEligibleBranch(*fork, pendingHash, pendingInvalidate,
                                      branch, heights, NULL, NULL, err) != BLOCK_INDEX_TIP_OK)
        return false;
    if (branch->empty())
        return true; // no eligible alternative: the tip rests at the fork
    int32_t attach = *fork;
    if (!LowerForkToBranchAttachment(tip, &attach, *branch, err))
        return false;
    if (attach == *fork)
        return true;
    *fork = attach;
    branch->clear();
    heights->clear();
    if (tip->SelectBestEligibleBranch(*fork, pendingHash, pendingInvalidate,
                                      branch, heights, NULL, NULL, err) != BLOCK_INDEX_TIP_OK)
        return false;
    int32_t again = *fork;
    if (!branch->empty() &&
        (!LowerForkToBranchAttachment(tip, &again, *branch, err) || again != *fork))
    {
        if (err) *err = "re-selected branch is not attached to the lowered fork";
        return false;
    }
    return true;
}

static bool s16_AuthV2InvalidateBody(const uint256& hash, std::string& strError)
{
    int32_t targetHeight = -1; bool alreadyInvalid = false; std::string rerr;
    const int tier = ResolveAuthoritativeTargetV2(hash, &targetHeight, &alreadyInvalid, &rerr);
    if (tier == 3) { strError = rerr.empty() ? "authoritative resolve error" : rerr; return false; }
    if (tier == 2) { strError = "Block not found"; return false; }
    if (tier == 1)
    {
        strError = "Cannot invalidate a block at or below the immutable base tip: "
                   "rebase/rebuild required (V2-R2D fail-closed)";
        return false; // BEFORE mutation; old authority intact
    }
    if (fImporting || fReindex) { strError = "Cannot invalidate while importing or reindexing"; return false; }
    if (alreadyInvalid) return true; // idempotent, no mutation

    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    BlockIndexTipAuthority* tip = live ? const_cast<BlockIndexTipAuthority*>(live->TipAuthority()) : NULL;
    if (tip == NULL) { strError = "authoritative tip authority absent"; return false; }

    // Determine the fork point: if the target is on the ACTIVE chain, truncate
    // active membership to the target's parent; otherwise the active tip is
    // unchanged (fork at the current tip, empty branch).
    int32_t fork = tip->TipHeight();
    const BlockIndexTipRead ar = tip->LookupActiveByHeight(targetHeight, NULL);
    if (ar.status == BLOCK_INDEX_TIP_OK && ar.record.hash == hash)
        fork = targetHeight - 1;
    if (fork < AuthoritativeBaseTipHeight()) fork = AuthoritativeBaseTipHeight();

    std::vector<BlockIndexTipAppend> branch;
    std::vector<int32_t> bheights;
    std::string ferr;
    // Bounded V2 eligible-tip selection: with the target treated as invalid, pick
    // the best remaining eligible branch above the fork by canonical trust (R1).
    if (!SelectAttachedBranch(tip, &fork, hash, true, &branch, &bheights, &ferr))
    { strError = "authoritative selection failed: " + ferr; return false; }
    if (MainFailpointHitForTesting("FP_BEFORE_V2_AUTHORITY_COMMIT"))
    { strError = "failpoint FP_BEFORE_V2_AUTHORITY_COMMIT"; return false; }

    // S2.1-OP: consume the authoritative Store3A undo FIRST -- unwind the store
    // to the fork point -- so the store tip and UTXO state follow the blockindex
    // truncate below. Done BEFORE the single blockindex tip.meta commit so every
    // crash window reconciles cleanly at startup (a crash beforehand leaves both
    // authorities full; a crash afterward leaves the store behind, which
    // ReconcileStore3AToChain replays forward). The blockindex still holds the
    // full mutable-tail records here, so each popped block's parent resolves.
    if (s16_V2Armed())
    {
        std::string uwErr;
        if (!s16_OperatorUnwindStoreTo(s16::g_chainObserve.store, tip, fork, &uwErr))
        {
            s16::g_chainObserve.needsRecovery = true;
            strError = "authoritative invalidate: store undo unwind failed: " + uwErr;
            return false;   // fail closed; store rolled back, restart reconciles
        }
    }

    const BlockIndexTipStatus opStatus =
        tip->ApplyOperatorInvalidAndReorg(hash, true, fork, branch, bheights, &ferr);
    if (opStatus != BLOCK_INDEX_TIP_OK)
    {
        // Blockindex unchanged (still full) but the store was unwound behind it:
        // replay the store forward so the two authorities converge before we
        // report the failure (fail closed, no store-ahead residue).
        if (s16_V2Armed())
            s16::ReconcileStore3AToChain(s16::g_chainObserve.store, NULL);
        strError = "authoritative invalidate failed: " + ferr; return false;
    }
    // core §3 (defect defect): the store was unwound to the fork BEFORE
    // the fused commit, and the re-selected active branch was committed to BI-V2 but
    // never applied to Store3A. The publish step verifies I4 against the durable tip,
    // so a successful operator invalidate was turned into FAILED_PUBLISH + a global
    // fail-stop ("Store3A tip h=fork != BI-V2 tip h=tip") while the index had already
    // committed. Apply the committed branch to the store NOW with the same forward
    // replay the startup reconciliation and the failure path above use; a replay
    // failure keeps the fail-closed semantics (needsRecovery + error).
    if (s16_V2Armed() && !branch.empty())
    {
        std::string repErr;
        if (!s16::ReconcileStore3AToChain(s16::g_chainObserve.store, &repErr))
        {
            s16::g_chainObserve.needsRecovery = true;
            strError = "authoritative invalidate: store replay to the committed tip failed: " + repErr;
            return false;
        }
    }
    if (MainFailpointHitForTesting("FP_AFTER_V2_COMMIT_BEFORE_LEGACY_MIRROR"))
    { strError = "failpoint FP_AFTER_V2_COMMIT_BEFORE_LEGACY_MIRROR"; return false; }
    setInvalidBlockHash.insert(hash); // non-authoritative compatibility mirror
    RefreshAuthoritativeTransientProjection();
    // Wallet: the truncation happened behind the wallet's back (no DisconnectBlock
    // ran), so align its spent flags with the Store3A authority. Nothing was
    // reconnected here, hence the empty scan span.
    s16_OperatorResyncWallet(tip->TipHeight() + 1, tip->TipHeight());
    printf("InvalidateBlock(auth-v2): invalidated %s height=%d fork=%d new_tip_height=%d\n",
           hash.ToString().substr(0, 20).c_str(), (int)targetHeight, (int)fork, (int)tip->TipHeight());
    fflush(stdout);
    return true;
}

// P0.3 (I6): run ONE fused operator transition through the single-writer executor.
//
// Deadlock contract (§7.3): the operator path runs the transition INLINE on the
// calling thread, which already holds cs_main. The executor's commit callback
// re-enters the same recursive mutex, so this thread never creates a cs_main
// dependency that could block the worker — the cycle-5 hang (worker waiting for a
// level the RPC thread still held) is impossible by construction, because no level
// is ever released while waiting for the worker's cs_main.
//
// The transition mutex (csTransition_) is the single-writer serialization point and
// is taken with a bounded try-lock: if the worker is mid-transition, this thread
// releases its own cs_main level (plus the registered block-path outer level) so the
// worker can finish, then retries. An exhausted budget is an explicit fail-closed
// outcome, never an unbounded wait.
static bpmr::TransitionOutcome BpmRunOperatorTransition(
    const uint256& hash, int nOperator, std::string& strError,
    CCriticalBlock* pLocalCsMain)
{
    bpmr::TransitionExecutor* pExec = BpmGetExecutor();
    BpmEnsureDurableTipBound(GetAuthoritativeLiveAuthority());
    BpmResyncDurableTipToAuthority(GetAuthoritativeLiveAuthority());

    BpmrPreparedCommit prep;
    prep.pLive = GetAuthoritativeLiveAuthority();
    prep.nOperator = nOperator;
    prep.hashTarget = hash;

    bpmr::TransitionRequest req;
    req.fPublish = true;
    req.fReorg = true;      // fused: no intermediate servable state
    req.fOperator = true;
    req.pUser = &prep;
    req.pResultHeight = &prep.nResultHeight;
    req.pResultId = &prep.nResultId;

    bpmr::TransitionResult tr;
    for (int i = 0; i < 60; ++i)
    {
        bool fBusy = false;
        const bpmr::TransitionOutcome oc = pExec->TryRunInline(req, &tr, &fBusy);
        if (!fBusy)
        {
            if (oc == bpmr::TR_COMMITTED)
            {
                printf("BPM_OP operator=%d target=%s outcome=COMMITTED durable_tip_h=%d id=%016llx\n",
                       nOperator, hash.ToString().substr(0, 20).c_str(),
                       (int)prep.nResultHeight, (unsigned long long)prep.nResultId);
                fflush(stdout);
                return oc;
            }
            // Explicit, fail-closed: nothing ambiguous is retried, and a failed
            // publication after a durable commit is a FAIL-STOP (I4/I8).
            if (oc == bpmr::TR_FAILED_PUBLISH) g_bpmFailStop = true;
            strError = tr.strDetail.empty()
                ? strprintf("operator transition refused: %s",
                            bpmr::TransitionOutcomeName(oc))
                : tr.strDetail;
            printf("BPM_OP operator=%d target=%s outcome=%s detail=%s\n",
                   nOperator, hash.ToString().substr(0, 20).c_str(),
                   bpmr::TransitionOutcomeName(oc), strError.c_str());
            fflush(stdout);
            return oc;
        }
        // The worker holds the transition mutex and needs cs_main: give it up.
        // 2 ms is not enough under mining: the RPC thread re-acquires cs_main
        // before the worker can finish, so the operator transition starves and
        // ends in INLINE_BUSY even though nothing is stuck. Yield for 200 ms.
        CCriticalBlock* pOuter = BlockPathGetOuterCsMainLock();
        if (pLocalCsMain) pLocalCsMain->Unlock();
        if (pOuter) pOuter->Unlock();
        MilliSleep(200);
        if (pOuter) pOuter->Lock();
        if (pLocalCsMain) pLocalCsMain->Lock();
    }
    strError = "operator transition: single writer busy (fail-closed, no transition performed)";
    printf("BPM_OP operator=%d target=%s outcome=INLINE_BUSY fail-closed\n",
           nOperator, hash.ToString().substr(0, 20).c_str());
    fflush(stdout);
    return bpmr::TR_INLINE_BUSY;
}

bool InvalidateBlock(const uint256& hash, std::string& strError)
{
    CCriticalBlock lockcs_main(cs_main, "cs_main", __FILE__, __LINE__);

    // P0.3 (I6): with the single-writer executor armed, the operator transition is
    // ONE fused durable transition through the executor, with an explicit outcome
    // (anything but TR_COMMITTED is fail-closed). The body below is the same one
    // the direct path executes — one implementation, not two.
    if (BpmSingleWriterMandatory())   // the single-writer contract (A): executor is the only path
    {
        std::string strOpErr;
        const bpmr::TransitionOutcome oc =
            BpmRunOperatorTransition(hash, 1, strOpErr, &lockcs_main);
        if (oc == bpmr::TR_COMMITTED)
            return true;
        strError = strOpErr;
        return false;
    }

    // V2-R2D (PM1-P0-02): authoritative-V2 routing. Resolve the target BY VALUE
    // across the composed V2 domain (no mapBlockIndex residency requirement). The
    // durable operator-invalid authority is the mutable tip (tip-invalid.dat), and
    // the invalid intent + resulting active tip are published in ONE fused tip.meta
    // commit (ApplyOperatorInvalidAndReorg). The legacy set is a mirror only.
    if (g_fAuthoritativeStartup)
        return s16_AuthV2InvalidateBody(hash, strError);
    std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hash);
    if (mi == mapBlockIndex.end())
    {
        strError = "Block not found";
        return false;
    }
    CBlockIndex* pindex = mi->second;
    if (pindex->nHeight == 0)
    {
        strError = "The genesis block cannot be invalidated";
        return false;
    }
    if (fImporting || fReindex)
    {
        strError = "Cannot invalidate while importing or reindexing";
        return false;
    }
    if (setInvalidBlockHash.count(hash))
        return true; // idempotent: already explicitly invalidated

    const bool fOnBest = IsAncestorOfBest(pindex);

    // Persist FIRST. A crash here leaves the set written and the best chain
    // un-rolled-back; startup healing completes the rollback.
    setInvalidBlockHash.insert(hash);
    if (!PersistInvalidBlockSet())
    {
        setInvalidBlockHash.erase(hash);
        strError = "Failed to persist block invalidation";
        return false;
    }

    if (fOnBest)
    {
        CBlockIndex* pTarget = pindex->pprev;
        if (!RollbackActiveChainTo(pTarget))
            printf("InvalidateBlock: rollback for %s failed; restart will heal the chain\n",
                   hash.ToString().substr(0, 20).c_str());
    }
    ActivateBestEligibleChain();

    if (pindexBest)
        uiInterface.NotifyBlocksChanged(pindexBest->nHeight, GetNumBlocksOfPeers());

    printf("InvalidateBlock: invalidated %s (height %d)\n",
           hash.ToString().substr(0, 20).c_str(), pindex->nHeight);
    return true;
}

static bool s16_AuthV2ReconsiderBody(const uint256& hash, std::string& strError)
{
    int32_t targetHeight = -1; bool alreadyInvalid = false; std::string rerr;
    const int tier = ResolveAuthoritativeTargetV2(hash, &targetHeight, &alreadyInvalid, &rerr);
    if (tier == 3) { strError = rerr.empty() ? "authoritative resolve error" : rerr; return false; }
    if (tier == 2) { strError = "Block not found"; return false; }
    if (tier == 1)
    {
        strError = "Cannot reconsider a block at or below the immutable base tip: "
                   "rebase/rebuild required (V2-R2D fail-closed)";
        return false; // BEFORE mutation; old authority intact
    }
    if (fImporting || fReindex) { strError = "Cannot reconsider while importing or reindexing"; return false; }
    if (!alreadyInvalid) return true; // idempotent: not operator-invalid, no mutation

    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    BlockIndexTipAuthority* tip = live ? const_cast<BlockIndexTipAuthority*>(live->TipAuthority()) : NULL;
    if (tip == NULL) { strError = "authoritative tip authority absent"; return false; }

    // Re-select from the reconsidered block's parent height with the target treated
    // as ELIGIBLE, so the restored branch reconnects when canonical trust makes it
    // best (a stronger competing branch keeps the tip).
    int32_t fork = targetHeight - 1;
    if (fork < AuthoritativeBaseTipHeight()) fork = AuthoritativeBaseTipHeight();
    std::vector<BlockIndexTipAppend> branch;
    std::vector<int32_t> bheights;
    std::string ferr;
    if (!SelectAttachedBranch(tip, &fork, hash, false, &branch, &bheights, &ferr))
    { strError = "authoritative selection failed: " + ferr; return false; }
    if (tip->ApplyOperatorInvalidAndReorg(hash, false, fork, branch, bheights, &ferr) != BLOCK_INDEX_TIP_OK)
    { strError = "authoritative reconsider failed: " + ferr; return false; }
    setInvalidBlockHash.erase(hash); // non-authoritative compatibility mirror
    RefreshAuthoritativeTransientProjection();
    // S2.1-OP: reconnect the authoritative Store3A to the restored chain tip. The
    // corresponding invalidate already unwound the store to fork (a residual
    // store-ahead is handled first by the unwind below -- the records store keeps
    // the full mutable tail, so parent hashes resolve), then ReconcileStore3AToChain
    // case B replays fork+1..newTip's connect deltas against the store, appending
    // fresh undo, so store tip == blockindex tip == the reconsidered hash.
    if (s16_V2Armed())
    {
        std::string uwErr, rcErr;
        if (!s16_OperatorUnwindStoreTo(s16::g_chainObserve.store, tip, fork, &uwErr))
        {
            s16::g_chainObserve.needsRecovery = true;
            strError = "authoritative reconsider: store unwind failed: " + uwErr;
            return false;   // fail closed; store behind, restart reconciles forward
        }
        if (!s16::ReconcileStore3AToChain(s16::g_chainObserve.store, &rcErr))
        {
            s16::g_chainObserve.needsRecovery = true;
            strError = "authoritative reconsider: store reconnect failed: " + rcErr;
            return false;   // fail closed; restart reconcile will finish the replay
        }
    }
    // Wallet: the reconnected blocks never went through ConnectBlock, so the wallet
    // has to learn their transactions explicitly (bounded by-value rescan of exactly
    // the reconnected span) and then align spent flags with Store3A.
    s16_OperatorResyncWallet(fork + 1, tip->TipHeight());
    printf("ReconsiderBlock(auth-v2): reconsidered %s height=%d\n",
           hash.ToString().substr(0, 20).c_str(), (int)targetHeight);
    fflush(stdout);
    return true;
}

// P0.3 (I6): the executor's commit callback for a fused operator transition. It runs
// the SAME authoritative body the direct path runs (no second implementation), under
// cs_main, and then reports the durable tip the fused commit actually produced. That
// report — not a prediction — becomes the tip the executor's I1/I2 checks use.
static bool BpmOperatorCommitBody(BpmrPreparedCommit* p, std::string* err)
{
    if (p == NULL || p->pLive == NULL)
    {
        if (err) *err = "operator payload missing";
        return false;
    }
    std::string e;
    bool fOk = false;
    if (p->nOperator == 1)
        fOk = s16_AuthV2InvalidateBody(p->hashTarget, e);
    else if (p->nOperator == 2)
        fOk = s16_AuthV2ReconsiderBody(p->hashTarget, e);
    else
    {
        if (err) *err = strprintf("unknown operator transition %d", p->nOperator);
        return false;
    }
    if (!fOk)
    {
        // Fail-closed: the body leaves both authorities consistent on every failure
        // path (store unwind replayed, or nothing mutated), so nothing to retry.
        if (err) *err = e.empty() ? "operator transition failed" : e;
        return false;
    }
    const BlockIndexTipAuthority* tip = p->pLive->TipAuthority();
    if (tip == NULL)
    {
        if (err) *err = "operator commit: tip authority absent after the transition";
        return false;
    }
    p->nResultHeight = (int32_t)tip->TipHeight();
    p->hashResult = tip->TipHash();
    p->nResultId = BpmHashFingerprint(p->hashResult);
    printf("BPM_OP_COMMIT operator=%d target=%s durable_tip_h=%d id=%016llx\n",
           p->nOperator, p->hashTarget.ToString().substr(0, 20).c_str(),
           (int)p->nResultHeight, (unsigned long long)p->nResultId);
    fflush(stdout);
    return true;
}

// P0.3 (I6): publish for a fused operator transition is the I4 verification against
// the DURABLE tip the commit reported. A mismatch is FAIL-STOP (I4/I8): the durable
// commit already happened, so it must never be reported as success.
static bool BpmOperatorPublishBody(BpmrPreparedCommit* p, std::string* err)
{
    if (p == NULL)
    {
        if (err) *err = "operator payload missing at publish";
        return false;
    }
    if (p->nResultHeight < 0)
    {
        if (err) *err = "operator publish without a committed durable tip";
        return false;
    }
    return BpmVerifyStore3ATipI4(p->hashResult, (int)p->nResultHeight, err);
}

bool ReconsiderBlock(const uint256& hash, std::string& strError)
{
    CCriticalBlock lockcs_main(cs_main, "cs_main", __FILE__, __LINE__);

    // P0.3 (I6): same single-writer route as InvalidateBlock (fused transition,
    // explicit outcome, same body as the direct path).
    if (BpmSingleWriterMandatory())   // the single-writer contract (A): executor is the only path
    {
        std::string strOpErr;
        const bpmr::TransitionOutcome oc =
            BpmRunOperatorTransition(hash, 2, strOpErr, &lockcs_main);
        if (oc == bpmr::TR_COMMITTED)
            return true;
        strError = strOpErr;
        return false;
    }

    // V2-R2D (PM1-P0-02): authoritative-V2 routing. Resolve the target BY VALUE
    // (no mapBlockIndex residency). Reverse the durable operator-invalid intent on
    // the mutable tip authority (tip-invalid.dat) via a fused tip.meta commit. The
    // legacy set is a mirror only. At/below the immutable base tip S is refused
    // before mutation (rebase/rebuild required).
    if (g_fAuthoritativeStartup)
        return s16_AuthV2ReconsiderBody(hash, strError);
    std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hash);
    if (mi == mapBlockIndex.end())
    {
        strError = "Block not found";
        return false;
    }
    if (fImporting || fReindex)
    {
        strError = "Cannot reconsider while importing or reindexing";
        return false;
    }
    if (!setInvalidBlockHash.count(hash))
        return true; // idempotent: not explicitly invalidated

    // Remove exactly this hash. Other explicit invalidations (ancestors or
    // descendants) are untouched.
    setInvalidBlockHash.erase(hash);
    if (!PersistInvalidBlockSet())
    {
        setInvalidBlockHash.insert(hash);
        strError = "Failed to persist block reconsideration";
        return false;
    }

    ActivateBestEligibleChain();

    if (pindexBest)
        uiInterface.NotifyBlocksChanged(pindexBest->nHeight, GetNumBlocksOfPeers());

    printf("ReconsiderBlock: reconsidered %s\n", hash.ToString().substr(0, 20).c_str());
    return true;
}

// Startup healing: if the stored hashBestChain descends from an
// operator-invalidated block (a crash between persisting the invalid set and
// rolling back the active chain), roll the chain back to the highest valid
// ancestor before the node starts operating. Called from CTxDB::LoadBlockIndex
// in both backends, after setInvalidBlockHash is loaded and after the naive
// pindexBest reconstruction.
bool RecoverFromInvalidatedBestChain()
{
    // cs_main is recursive; this may be called from inside or outside an
    // existing cs_main hold (the -loadblockindextest diagnostic path calls
    // CTxDB::LoadBlockIndex without holding it).
    LOCK(cs_main);
    if (setInvalidBlockHash.empty() || pindexBest == NULL)
        return true;

    // Find the highest valid ancestor of the best chain: every block above it
    // is operator-invalid (invalidity is inherited, so the whole descendant
    // region of an entry must be disconnected).
    CBlockIndex* pHeal = NULL;
    for (CBlockIndex* p = pindexBest; p != NULL; p = p->pprev)
    {
        if (!IsBlockOperatorInvalid(p))
        {
            pHeal = p;
            break;
        }
    }
    if (pHeal == NULL)
        return error("RecoverFromInvalidatedBestChain() : no valid ancestor");
    if (pHeal == pindexBest)
        return true; // best chain has no operator-invalidated block

    printf("RecoverFromInvalidatedBestChain: rolling best chain back from %s (height %d) to %s (height %d)\n",
           pindexBest->GetBlockHash().ToString().substr(0, 20).c_str(), pindexBest->nHeight,
           pHeal->GetBlockHash().ToString().substr(0, 20).c_str(), pHeal->nHeight);

    if (!RollbackActiveChainTo(pHeal))
        return false;

    // Commit the corrected tip to the durable V2 authority. The authority OWNS the
    // best-chain pointer: healing only the in-memory projection leaves tip.meta on
    // the operator-invalidated block, so the next startup (or any by-value consumer)
    // would reload the very chain this function just healed. ReorgActiveTo truncates
    // the committed active membership to pHeal without touching the invalid log.
    BlockIndexAuthoritativeLive* liveHeal = GetAuthoritativeLiveAuthority();
    BlockIndexTipAuthority* tipHeal = liveHeal ? liveHeal->TipAuthorityMutable() : NULL;
    if (tipHeal != NULL && tipHeal->TipHeight() > pHeal->nHeight)
    {
        const std::vector<BlockIndexTipAppend> noBranch;
        const std::vector<int32_t> noHeights;
        std::string terr;
        if (tipHeal->ReorgActiveTo(pHeal->nHeight, noBranch, noHeights, &terr) != BLOCK_INDEX_TIP_OK)
            return error("RecoverFromInvalidatedBestChain() : durable tip heal failed: %s", terr.c_str());
        RefreshAuthoritativeTransientProjection();
    }
    return true;
}

bool ProcessBlock(CNode* pfrom, CBlock* pblock)
{
    AssertLockHeld(cs_main);
    g_fProcessBlockLastDuplicateKnown = false;
    ObserveProcessBlockParent(*pblock, PROCESSBLOCK_PARENT_ENTRY);

    ibdactivepath::ActivePathTimer ibdProcessBlockTimer(
        ibdactivepath::GetCounters().processblock_us_total,
        ibdactivepath::GetCounters().processblock_us_max,
        ibdactivepath::GetCounters().processblock_count,
        "processblock", nBestHeight);
    g_nBlockTraceSourcePeer = pfrom ? pfrom->GetId() : -1;
    // -blockaccepttrace: mark this block in flight so a multi-minute hold can be
    // named (hash/height/stage/record reads) by the tracer ticker while it lasts.
    struct BlockAcceptTraceGuard {
        bool on;
        BlockAcceptTraceGuard(bool onIn, const uint256& h, int ht) : on(onIn)
        {
            if (on) blockacctrace::BeginBlock(h.ToString(), ht);
        }
        ~BlockAcceptTraceGuard() { if (on) blockacctrace::EndBlock(); }
    } blockAcceptTraceGuard(blockacctrace::Enabled(), pblock->GetHash(),
                            DecodeCoinbaseHeightForTrace(*pblock));
    int64_t nStartTime = GetTimeMillis();
    // Check for duplicate
    uint256 hash = pblock->GetHash();
    if (SyncTraceEnabled())
        printf("SYNC_EVENT time_us=%lld event=PROCESS_BLOCK_BEGIN hash=%s peer=%d local_height=%d\n",
               (long long)GetTimeMicros(),
               hash.ToString().c_str(),
               pfrom ? pfrom->GetId() : -1,
               nBestHeight);
    ibdblocklatency::RecordProcessBlockBegin(hash);
    if (pfrom != NULL && pindexBest != NULL && pindexBest->GetBlockTime() < GetTime() - 300 && fDebug)
        printf("sync: ProcessBlock %s from %s (height %d)\n", hash.ToString().substr(0,20).c_str(), pfrom->addrName.c_str(), nBestHeight);
    if (mapBlockIndex.count(hash)) {
        TraceProcessBlockReject(pfrom, pblock, PBREJECT_DUPLICATE_INDEXED);
        ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_ALREADY_HAVE);
        return error("ProcessBlock() : already have block %d %s", mapBlockIndex[hash]->nHeight, hash.ToString().substr(0,20).c_str());
    }
    if (mapOrphanBlocks.count(hash)) {
        TraceProcessBlockReject(pfrom, pblock, PBREJECT_DUPLICATE_ORPHAN);
        ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_ALREADY_HAVE);
        return error("ProcessBlock() : already have block (orphan) %s", hash.ToString().substr(0,20).c_str());
    }

    // authoritative duplicate-block handling: authoritatively-known duplicate gate.
    // BY_VALUE_AUTHORITATIVE mode keeps mapBlockIndex as a bounded resident
    // window, so re-delivered historical/side blocks passed the checks above
    // and were re-validated and logged (5-line tuple each) on every delivery,
    // and were then recorded as sync-rejected and retried. Allocate the
    // authoritative decision BEFORE consensus work:
    //   * body provably present -> definitive duplicate: return early (no
    //     CheckBlock/AcceptBlock work, no retry record, aggregated counters);
    //   * index known but body not proven -> NOT a duplicate: keep the normal
    //     path open so the missing body is recovered;
    //   * authority failure -> fail closed (no DoS, no retry record).
    if (g_fAuthoritativeStartup)
    {
        BlockIndexAuthoritativeLive* liveDupPB = GetAuthoritativeLiveAuthority();
        if (!liveDupPB || !liveDupPB->IsOpen())
        {
            TraceProcessBlockReject(pfrom, pblock, PBREJECT_AUTHORITY_UNAVAILABLE);
            ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
            return error("ProcessBlock() : authoritative duplicate authority unavailable (fail closed)");
        }
        BlockIndexSnapshot dupSnapPB;
        std::string dupErrPB;
        const BlockIndexHotStatus dupStPB =
            liveDupPB->ResolveBlockSnapshot(hash, &dupSnapPB, &dupErrPB);
        bool fProbeOkPB = false;
        bool fHashOkPB = false;
        if (dupStPB == BlockIndexHotStatus::OK)
        {
            CBlock probePB;
            fProbeOkPB = probePB.ReadFromDisk(dupSnapPB.nFile, dupSnapPB.nBlockPos, false);
            fHashOkPB = fProbeOkPB && probePB.GetHash() == hash;
        }
        const dupguard::KnownBlockBodyDecision decPB =
            dupguard::DecideAuthoritativeKnownBlock(
                true, (int)dupStPB, (int)BlockIndexHotStatus::OK,
                (int)BlockIndexHotStatus::AUTHORITY_MISSING, fProbeOkPB, fHashOkPB);
        if (decPB == dupguard::KNOWN_DECISION_BODY_PRESENT)
        {
            g_fProcessBlockLastDuplicateKnown = true;
            ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_ALREADY_HAVE);
            g_dupFloodProcess.Note(hash.ToString(), GetTimeMillis());
            EmitDuplicateFloodSummary("processblock", g_dupFloodProcess);
            return false;
        }
        if (decPB == dupguard::KNOWN_DECISION_AUTHORITY_ERROR)
        {
            TraceProcessBlockReject(pfrom, pblock, PBREJECT_AUTHORITY_UNAVAILABLE, NULL,
                                    dupErrPB);
            ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
            return error("ProcessBlock() : authoritative duplicate lookup failed for %s: %s (fail closed)",
                         hash.ToString().substr(0,20).c_str(), dupErrPB.c_str());
        }
        // UNKNOWN or BODY_MISSING: continue normal validation/accept path.
    }


    // Operator-invalidation gate: reject before any orphan admission or
    // consensus work. This is not a consensus failure - no peer punishment and
    // no InvalidChainFound (nBestInvalidTrust) update.
    if (setInvalidBlockHash.count(hash)) {
        TraceProcessBlockReject(pfrom, pblock, PBREJECT_OPERATOR_INVALIDATED);
        ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
        return error("ProcessBlock() : block %s is invalidated by the operator",
                     hash.ToString().substr(0,20).c_str());
    }

    // ppcoin: check proof-of-stake
    // Limited duplicity on stake: prevents block flood attack
    // Duplicate stake allowed only when there is orphan child block
    if (pblock->IsProofOfStake() && setStakeSeen.count(pblock->GetProofOfStake()) && !mapOrphanBlocksByPrev.count(hash) && !Checkpoints::WantedByPendingSyncCheckpoint(hash)) {
        TraceProcessBlockReject(pfrom, pblock, PBREJECT_DUPLICATE_INDEXED_STAKE);
        ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
        return error("ProcessBlock() : duplicate proof-of-stake (%s, %d) for block %s", pblock->GetProofOfStake().first.ToString().c_str(), pblock->GetProofOfStake().second, hash.ToString().c_str());
    }


    // Preliminary checks
    int64_t nCheckStart = GetTimeMillis();
    const char* pszCheckBlockReason = NULL;
    {
        CSyncLockPhase phase("ProcessMessage(block)", "block_precheck");
        if (!pblock->CheckBlock(true, true, true, &pszCheckBlockReason)) {
        TraceProcessBlockReject(pfrom, pblock, PBREJECT_CHECKBLOCK_FALSE, pszCheckBlockReason);
        ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
            return error("ProcessBlock() : CheckBlock FAILED");
        }
    }
    int64_t nCheckMs = GetTimeMillis() - nCheckStart;

    // V2-R2B (FIX B): under authoritative startup the synced checkpoint may be a
    // non-resident historical record, so the anti-spam surplus-work gate is fed
    // by-value anchors (checkpoint time + the last same-type block's nBits at or
    // below the checkpoint) instead of silently skipping the gate.
    // ROUND-3 P3a: under authoritative mode ALWAYS prefer the by-value path.
    // The resident GetLastBlockIndex walk uses pprev, which
    // RetireBlockIndexBelowFloor may have detached on a NOT_ACTIVE checkpoint
    // record; a detached pprev makes the anchor read unsafe. The by-value
    // resolver reads exactly the same persisted fields. The resident path is
    // kept verbatim for non-authoritative (legacy) mode.
    CBlockIndex* pcheckpoint = g_fAuthoritativeStartup ? NULL : Checkpoints::GetLastSyncCheckpoint();
    bool fCheckpointWorkGate = false;
    bool fWorkGateAnchorTransient = false;
    int64_t nWorkGateTime = 0;
    unsigned int nWorkGateBits = 0;
    int nWorkGateHeight = -1;
    if (pcheckpoint)
    {
        fCheckpointWorkGate = true;
        nWorkGateTime = pcheckpoint->nTime;
        nWorkGateHeight = pcheckpoint->nHeight;
        nWorkGateBits = GetLastBlockIndex(pcheckpoint, pblock->IsProofOfStake())->nBits;
    }
    else if (g_fAuthoritativeStartup)
    {
        // ROUND-6 TASKS 1/2: tri-state anchor. The anchor walk mirrors the legacy
        // GetLastBlockIndex semantics (stop on a proof-type match or at genesis)
        // with NO arbitrary step cutoff, so the anchor is never a block of the
        // WRONG proof type. A TRANSIENT authority/storage failure is reported
        // distinctly from a definitive absence and MUST NOT silently disable the
        // weak-competitor gate (handled fail-closed immediately below).
        //
        // ROUND-7 TASK 2: the (potentially long) anchor is resolved ONLY when the
        // gate can actually apply. Both consumer branches below require
        // (non-tip parent) AND (not wanted by a pending checkpoint); when either
        // is false the gate is skipped by definition, so walking the ancestry for
        // such a block is pure waste. The eligibility predicate is exactly that
        // condition, so the set of blocks the gate skips is UNCHANGED -- only the
        // work done for them is removed.
        const bool fWorkGateApplicable =
            (pblock->hashPrevBlock != hashBestChain) &&
            !Checkpoints::WantedByPendingSyncCheckpoint(hash);
        if (fWorkGateApplicable)
        {
            const Checkpoints::SyncCheckpointWorkGateAnchor anchor =
                Checkpoints::GetSyncCheckpointWorkGateAnchor(
                    pblock->IsProofOfStake(), &nWorkGateTime, &nWorkGateBits, &nWorkGateHeight);
            fCheckpointWorkGate = (anchor == Checkpoints::SYNC_CHECKPOINT_WORKGATE_ANCHOR_VALID);
            fWorkGateAnchorTransient = (anchor == Checkpoints::SYNC_CHECKPOINT_WORKGATE_ANCHOR_TRANSIENT);
        }
    }
    if (fWorkGateAnchorTransient && pblock->hashPrevBlock != hashBestChain && !Checkpoints::WantedByPendingSyncCheckpoint(hash))
    {
        // ROUND-6 TASK 2: the checkpoint anchor could not be resolved because of a
        // TRANSIENT authority/storage failure. Do NOT silently bypass the
        // weak-competitor protection: fail closed (no misbehaving penalty, no
        // invalidation) so the block is re-evaluated once the authoritative
        // anchor resolves again. A DEFINITIVE absence (no checkpoint / unknown
        // record) still skips the gate exactly as legacy does, and a tip
        // extension is exempt (this branch requires a non-tip parent).
        TraceProcessBlockReject(pfrom, pblock, PBREJECT_WEAK_CHECKPOINT, NULL,
                                "sync-checkpoint work-gate anchor unavailable (transient authority failure)");
        ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
        return error("ProcessBlock() : sync-checkpoint work-gate anchor unavailable (transient authority failure)");
    }
    if (fCheckpointWorkGate && pblock->hashPrevBlock != hashBestChain && !Checkpoints::WantedByPendingSyncCheckpoint(hash))
    {
        // Extra checks to prevent "fill up memory by spamming with bogus blocks"
        int64_t deltaTime = pblock->GetBlockTime() - nWorkGateTime;
        CBigNum bnNewBlock;
        bnNewBlock.SetCompact(pblock->nBits);
        CBigNum bnRequired;

        if (pblock->IsProofOfStake())
            bnRequired.SetCompact(ComputeMinStake(nWorkGateBits, deltaTime, pblock->nTime));
        else
            bnRequired.SetCompact(ComputeMinWork(nWorkGateBits, deltaTime));

        if (bnNewBlock > bnRequired)
        {
            if (pfrom)
                pfrom->Misbehaving(100);
            std::string strWeakExtra = strprintf("block_trust=%s required_trust=%s checkpoint_height=%d checkpoint_hash=%s local_best_height=%d local_best_hash=%s", bnNewBlock.ToString().c_str(), bnRequired.ToString().c_str(), nWorkGateHeight, Checkpoints::hashSyncCheckpoint.ToString().c_str(), pindexBest ? pindexBest->nHeight : -1, pindexBest ? pindexBest->GetBlockHash().ToString().c_str() : uint256(0).ToString().c_str());
            TraceProcessBlockReject(pfrom, pblock, PBREJECT_WEAK_CHECKPOINT, NULL, strWeakExtra);
            ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
            return error("ProcessBlock() : block with too little %s", pblock->IsProofOfStake()? "proof-of-stake" : "proof-of-work");
        }
    }

    // Innova: ask for pending sync-checkpoint if any
    if (!IsInitialBlockDownload()){

        Checkpoints::AskForPendingSyncCheckpoint(pfrom);

        CScript payee;

        if (!fImporting && !fReindex && pindexBest->nHeight > Checkpoints::GetTotalBlocksEstimate()){
            if(collateralnodePayments.GetBlockPayee(pindexBest->nHeight, payee)){
                // MAYBE NEEDS TO BE REWORKED
                //UPDATE COLLATERALNODE LAST PAID TIME
                // CCollateralnode* pmn = mnodeman.Find(vin);
                // if(pmn != NULL) {
                //     pmn->nLastPaid = GetAdjustedTime();
                // }

                printf("ProcessBlock() : Got BlockPayee for block : - %d\n", pindexBest->nHeight);
            }

            colLateralPool.CheckTimeout();
            colLateralPool.NewBlock();
            collateralnodePayments.ProcessBlock((pindexBest->nHeight)+10);

        }

    }


    // If don't already have its previous block, shunt it off to holding area until we get it
    // ---- G1: historical-boundary orphan bypass ----
    // In BY_VALUE_AUTHORITATIVE mode the parent of the first above-base block S+1
    // (the base tip S) is authoritative in V2 (the immutable generation / mutable
    // tip) but is intentionally NOT resident in mapBlockIndex. Treating it as a
    // genuine peer-orphan would permanently strand S+1 (its parent never enters
    // mapBlockIndex). So when authoritative mode is active AND the parent resolves
    // by-value through the live authority, do NOT orphan it: fall through to the
    // real AcceptBlock path, where the G1 parent-resolution wire materializes +
    // validates the parent from V2. Legacy mode (g_fAuthoritativeStartup false) is
    // byte-identical: the parent must be a resident mapBlockIndex member or the
    // block is orphaned exactly as before.
    bool fParentLookupAttempted = false;
    bool fAuthoritativeParentResolved = false;
    bool fAuthoritativeParentAuthorityFailure = false;
    if (g_fAuthoritativeStartup && !mapBlockIndex.count(pblock->hashPrevBlock))
    {
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        BlockIndexAuthoritativeParentStatus parentStatus =
            BLOCK_INDEX_AUTHORITATIVE_PARENT_FAILURE;
        std::string perr;
        if (live && live->IsOpen())
        {
            // Typed by-value classification (blockindex_authoritative_live.h):
            //   FOUND     -> parent known (resident OR nonresident canonical)
            //   NOT_FOUND -> parent DEFINITELY ABSENT -> genuine orphan
            //   FAILURE   -> parent existence UNAVAILABLE -> MUST fail closed
            // This replaces the previously-collapsed bool ResolveParent, which
            // folded an authority failure into 'genuine orphan' (fail-open).
            BlockIndexAuthoritativeParentInfo parentInfo;
            parentStatus =
                live->ResolveParentInfo(pblock->hashPrevBlock, &parentInfo, &perr);
        }
        else
        {
            perr = "authoritative-live: parent authority unavailable";
        }
        fParentLookupAttempted = true;
        fAuthoritativeParentResolved =
            (parentStatus == BLOCK_INDEX_AUTHORITATIVE_PARENT_FOUND ||
             parentStatus == BLOCK_INDEX_AUTHORITATIVE_PARENT_NOT_ACTIVE);
        fAuthoritativeParentAuthorityFailure =
            (parentStatus == BLOCK_INDEX_AUTHORITATIVE_PARENT_FAILURE);
        ObserveProcessBlockParent(*pblock, PROCESSBLOCK_PARENT_BOOL_RESULT,
                                  true, fAuthoritativeParentResolved, &perr);
    }
    if (!fParentLookupAttempted)
        ObserveProcessBlockParent(*pblock, PROCESSBLOCK_PARENT_BOOL_RESULT);

    // ---- G1: fail closed on AUTHORITY_UNAVAILABLE ----
    // A parent whose existence the authority could not determine (not open,
    // storage/I-O error, generation/source-token mismatch, corrupt record) is
    // NOT a genuine orphan. Admitting the child into mapOrphanBlocks would
    // strand it forever (there is NO by-value orphan retry — only P2P parent
    // arrival re-runs the orphan loop) and would incorrectly ask peers to
    // re-deliver a block the node already holds authoritatively. Reject this
    // block WITHOUT peer penalty; it may be reprocessed once the authority
    // recovers. This keeps AUTHORITY != MATERIALIZATION != definite ABSENCE
    // distinct on the parent-existence gate.
    if (fAuthoritativeParentAuthorityFailure)
    {
        TraceProcessBlockReject(pfrom, pblock, PBREJECT_AUTHORITY_UNAVAILABLE);
        ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
        return error("ProcessBlock() : authoritative parent resolution unavailable for prev=%s",
                     pblock->hashPrevBlock.ToString().substr(0, 20).c_str());
    }

    if (!mapBlockIndex.count(pblock->hashPrevBlock) && !fAuthoritativeParentResolved) //pblock->hashPrevBlock != 0 &&
    {
        if (fDebug)
            printf("ProcessBlock: ORPHAN BLOCK hash=%s prev=%s coinbase_height=%d peer_orphans=%d global_orphans=%zu\n",
                   hash.ToString().c_str(),
                   pblock->hashPrevBlock.ToString().c_str(),
                   DecodeCoinbaseHeightForTrace(*pblock),
                   pfrom ? GetPeerOrphanCount(pfrom->GetId()) : -1,
                   mapOrphanBlocks.size());
            //LogPrintf("ProcessBlock: ORPHAN BLOCK %lu, prev=%s\n", (unsigned long)mapOrphanBlocks.size(), pblock->hashPrevBlock.ToString());

        PruneOrphanBlocks();

        if (pfrom) {
            int nOrphansFromPeer = 0;
            if (PeerOrphanStorageLimitExceeded(pfrom->GetId(),
                                               &nOrphansFromPeer)) {
                if (!IbdHeaderSchedulerSelectActive())
                    pfrom->PushGetBlocks(
                        pindexBest, uint256(0),
                        ibdmetrics::GETBLOCKS_SOURCE_ORPHAN_LIMIT);

                if (IsInitialBlockDownload()) {
                    // EXPTRACE HOOK: IBD orphan-limit rejection (parent
                    // unknown by definition on this path).
                    ibdexptrace::NoteOrphanLimitReject(
                        pfrom->GetId(), nOrphansFromPeer,
                        (int)mapOrphanBlocks.size(), false);
                    TraceProcessBlockReject(pfrom, pblock, PBREJECT_ORPHAN_LIMIT_IBD);
                    ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
                    return error("ProcessBlock() : peer %d exceeded orphan limit (IBD, no penalty)", pfrom->GetId());
                }
                // EXPTRACE HOOK: non-IBD orphan-limit rejection.
                ibdexptrace::NoteOrphanLimitReject(
                    pfrom->GetId(), nOrphansFromPeer,
                    (int)mapOrphanBlocks.size(), false);
                pfrom->Misbehaving(1);
                TraceProcessBlockReject(pfrom, pblock, PBREJECT_ORPHAN_LIMIT_NORMAL);
                ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
                return error("ProcessBlock() : peer %d exceeded orphan limit", pfrom->GetId());
            }
        }

        // ppcoin: check proof-of-stake
        if (pblock->IsProofOfStake())
        {
            // Limited duplicity on stake: prevents block flood attack
            // Duplicate stake allowed only when there is orphan child block
            if (setStakeSeenOrphan.count(pblock->GetProofOfStake()) && !mapOrphanBlocksByPrev.count(hash) && !Checkpoints::WantedByPendingSyncCheckpoint(hash)) {
                TraceProcessBlockReject(pfrom, pblock, PBREJECT_DUPLICATE_STAKE_ORPHAN);
                ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
                return error("ProcessBlock() : duplicate proof-of-stake (%s, %d) for orphan block %s", pblock->GetProofOfStake().first.ToString().c_str(), pblock->GetProofOfStake().second, hash.ToString().c_str());
            }
            else
                setStakeSeenOrphan.insert(pblock->GetProofOfStake());
        }
        CBlock* pblock2 = new CBlock(*pblock);
        mapOrphanBlocks.insert(make_pair(hash, pblock2));
        mapOrphanBlocksByPrev.insert(make_pair(pblock2->hashPrevBlock, pblock2));
        ibdblocklatency::RecordBlockOrphaned(hash);

        if (pfrom) {
            mapOrphanBlocksByNode[hash] = pfrom->GetId();
            mapOrphanCountByNode[pfrom->GetId()]++;
            BlockRequestTraceOrphanWatermark(
                pfrom->GetId(), mapOrphanCountByNode[pfrom->GetId()], "add");
            // EXPTRACE HOOK: orphan added to the per-peer holding area.
            ibdexptrace::NoteOrphanAdd(
                pfrom->GetId(), mapOrphanCountByNode[pfrom->GetId()],
                (int)mapOrphanBlocks.size());
        }

        // Ask this guy to fill in what we're missing
        if (pfrom)
        {
            // Parallel IBD delivery commonly creates temporary orphans whose
            // parent is already in the advertised batch.
            if (!IsInitialBlockDownload())
                pfrom->PushGetBlocks(
                    pindexBest, GetOrphanRoot(pblock2),
                    ibdmetrics::GETBLOCKS_SOURCE_INV_CONTINUATION);
            // ppcoin: getblocks may not obtain the ancestor block rejected
            // earlier by duplicate-stake check so we ask for it again directly
            uint256 hashWanted = WantedByOrphan(pblock2);
            BlockRequestTraceUpdateBlockContextLocked(hashWanted, hashWanted, hash);
            pfrom->AskFor(
                CInv(MSG_BLOCK, hashWanted),
                BLOCKREQ_SOURCE_ORPHAN);
            if (SyncTraceEnabled())
            {
                const bool fAdmitted = pfrom->IsBlockAskForQueued(hashWanted);
                NodeId nOwnerPeer = -1;
                BlockRequestOwnerState ownerState = BLOCK_REQUEST_OWNER_QUEUED;
                const bool fOwnerClaimed =
                    GetBlockRequestOwner(hashWanted, &nOwnerPeer, &ownerState) &&
                    nOwnerPeer == pfrom->GetId();
                BlockRequestTraceMissingParentRequest(
                    pfrom, hash, pblock->hashPrevBlock, hashWanted,
                    fAdmitted, fOwnerClaimed,
                    GetPeerOrphanCount(pfrom->GetId()),
                    mapOrphanBlocks.size());
            }
        }
        ObserveProcessBlockParent(*pblock, PROCESSBLOCK_PARENT_ORPHAN_ADMITTED);
        return true;
    }

    ObserveProcessBlockParent(*pblock, PROCESSBLOCK_PARENT_ACCEPT_FALLTHROUGH);
    // Store to disk
    int64_t nAcceptStart = GetTimeMillis();
    bool fAcceptBlock = false;
    {
        CSyncLockPhase phase("ProcessMessage(block)", "acceptblock");
        fAcceptBlock = pblock->AcceptBlock();
    }
    ObserveProcessBlockParent(*pblock, PROCESSBLOCK_PARENT_ACCEPT_RETURN, false, false, NULL, fAcceptBlock ? 1 : 0);
    if (!fAcceptBlock) {
        TraceProcessBlockReject(pfrom, pblock, PBREJECT_ACCEPTBLOCK_FALSE);
        ibdblocklatency::RecordBlockTerminal(hash, ibdblocklatency::OUTCOME_REJECTED);
        return error("ProcessBlock() : AcceptBlock FAILED");
    }
    int64_t nAcceptMs = GetTimeMillis() - nAcceptStart;

    // Recursively process any orphan blocks that depended on this one
    {
    CSyncLockPhase orphanPhase("ProcessMessage(block)", "orphan_processing");
    vector<uint256> vWorkQueue;
    vWorkQueue.push_back(hash);
    for (unsigned int i = 0; i < vWorkQueue.size(); i++)
    {
        uint256 hashPrev = vWorkQueue[i];
        for (multimap<uint256, CBlock*>::iterator mi = mapOrphanBlocksByPrev.lower_bound(hashPrev);
             mi != mapOrphanBlocksByPrev.upper_bound(hashPrev);
             ++mi)
        {
            CBlock* pblockOrphan = (*mi).second;
            uint256 orphanHash = pblockOrphan->GetHash();
            if (pblockOrphan->AcceptBlock())
            {
                vWorkQueue.push_back(orphanHash);
                RetryOrphanLimitRejectedOnParentConnect(orphanHash, pfrom);
            }
            mapOrphanBlocks.erase(orphanHash);
            // Release the stake marker only when no other stored orphan still
            // references the kernel (duplicate stakes are allowed on the
            // orphan path while an orphan child depends on the block).
            if (pblockOrphan->IsProofOfStake())
                EraseStakeSeenOrphanIfUnreferenced(pblockOrphan->GetProofOfStake());

            map<uint256, NodeId>::iterator nodeIt = mapOrphanBlocksByNode.find(orphanHash);
            if (nodeIt != mapOrphanBlocksByNode.end()) {
                mapOrphanCountByNode[nodeIt->second]--;
                BlockRequestTraceOrphanWatermark(
                    nodeIt->second, mapOrphanCountByNode[nodeIt->second], "remove");
                mapOrphanBlocksByNode.erase(nodeIt);
            }

            delete pblockOrphan;
        }
        mapOrphanBlocksByPrev.erase(hashPrev);
    }
    }

    if (fDebug && GetBoolArg("-showtimers", false)) {
        printf("ProcessBlock: ACCEPTED total=%" PRId64"ms check=%" PRId64"ms accept=%" PRId64"ms\n",
               GetTimeMillis() - nStartTime, nCheckMs, nAcceptMs);
    } else {
        if (fDebug) printf("ProcessBlock: ACCEPTED\n");
    }

    // ppcoin: if responsible for sync-checkpoint send it
    if (pfrom && !CSyncCheckpoint::strMasterPrivKey.empty())
        Checkpoints::SendSyncCheckpoint(Checkpoints::AutoSelectSyncCheckpoint()->GetBlockHash());

    // ---- G1: release operation-scoped parent materializations ----
    // In authoritative mode, free the full-topology parents materialized for this
    // block accept so residency stays bounded to one block's worth of ancestors
    // (not O(history)). Called after the whole ProcessBlock succeeds, under
    // cs_main (serialized), so no dangling pprev/pnext remains.
    {
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        if (live)
            live->ReleaseOperationMaterializations();
    }

    return true;
}

// novacoin: attempt to generate suitable proof-of-stake
bool CBlock::SignBlock(CWallet& wallet, int64_t nFees)
{
    // if we are trying to sign
    //    something except proof-of-stake block template
    if (!vtx[0].vout[0].IsEmpty())
        return false;

    // if we are trying to sign
    //    a complete proof-of-stake block
    if (IsProofOfStake())
        return true;

    // nLastCoinStakeSearchTime = GetAdjustedTime(); // startup timestamp
    // nLastCoinStakeSearchTime = pindexBest->GetBlockTime(); // time of the last block in our index

    CKey key;
    CTransaction txCoinStake; // make a new transaction.
    int64_t nSearchTime = txCoinStake.nTime; // search to current time

    if (fDebug && GetBoolArg("-printcoinstake")) printf ("searchtime %ld to %ld \n",nSearchTime,nLastCoinStakeSearchTime);
    if (nSearchTime > nLastCoinStakeSearchTime)
    {
        if (fDebug && GetBoolArg("-printcoinstake")) printf ("nSearchTime %ld > nLastCoinStakeSearchTime %ld\n",nSearchTime,nLastCoinStakeSearchTime);
        if (wallet.CreateCoinStake(wallet, nBits, nSearchTime-nLastCoinStakeSearchTime, nFees, txCoinStake, key))
        {
            if (fDebug && GetBoolArg("-printcoinstake")) printf ("CreateCoinStake succeeded \n");
            if (txCoinStake.nTime >= max(pindexBest->GetPastTimeLimit()+1, PastDrift(pindexBest->GetBlockTime(), pindexBest->nHeight + 1)))
            {
                if (fDebug && GetBoolArg("-printcoinstake")) printf ("txCoinStake.nTime >= max(pindexBest->GetPastTimeLimit()+1, PastDrift(pindexBest->GetBlockTime()))");
                // make sure coinstake would meet timestamp protocol
                //    as it would be the same as the block timestamp
                vtx[0].nTime = nTime = txCoinStake.nTime;
                nTime = max(pindexBest->GetPastTimeLimit()+1, GetMaxTransactionTime());
                nTime = max(GetBlockTime(), PastDrift(pindexBest->GetBlockTime(), pindexBest->nHeight + 1));

                // we have to make sure that we have no future timestamps in
                //    our transactions set
                for (vector<CTransaction>::iterator it = vtx.begin(); it != vtx.end();)
                    if (it->nTime > nTime) { it = vtx.erase(it); } else { ++it; }

                vtx.insert(vtx.begin() + 1, txCoinStake);
                hashMerkleRoot = BuildMerkleTree();

                // append a signature to our block
                return key.Sign(GetHash(), vchBlockSig);
            }
        }
        nLastCoinStakeSearchInterval = nSearchTime - nLastCoinStakeSearchTime;
        nLastCoinStakeSearchTime = nSearchTime;
        if (fDebug && GetBoolArg("-printcoinstake")) printf ("CreateCoinStake failed at %ld. Try again in %ld\n",nLastCoinStakeSearchTime,nLastCoinStakeSearchInterval);
    }

    return false;
}

bool CBlock::CheckBlockSignature() const
{
    if (IsProofOfWork())
        return vchBlockSig.empty();

    vector<valtype> vSolutions;
    txnouttype whichType;

    const CTxOut& txout = vtx[1].vout[1];

    if (!Solver(txout.scriptPubKey, whichType, vSolutions))
        return false;

    if (whichType == TX_PUBKEY)
    {
        valtype& vchPubKey = vSolutions[0];
        return CPubKey(vchPubKey).Verify(GetHash(), vchBlockSig);
    }

    if (whichType == TX_COLDSTAKE)
    {
        const CScript& scriptSig = vtx[1].vin[0].scriptSig;
        CScript::const_iterator pc = scriptSig.begin();
        opcodetype opcode;
        valtype vchSig, vchFlag, vchPubKey;

        if (!scriptSig.GetOp(pc, opcode, vchSig))
            return false;
        if (!scriptSig.GetOp(pc, opcode, vchFlag))
            return false;
        if (!scriptSig.GetOp(pc, opcode, vchPubKey))
            return false;

        CPubKey pubkey(vchPubKey);
        if (!pubkey.IsValid())
            return false;

        CKeyID stakerKeyID = CKeyID(uint160(vSolutions[0]));
        if (pubkey.GetID() != stakerKeyID)
            return false;

        return pubkey.Verify(GetHash(), vchBlockSig);
    }

    return false;
}

bool CheckDiskSpace(uint64_t nAdditionalBytes)
{
    uint64_t nFreeBytesAvailable = fs::space(GetDataDir()).available;

    // Check for nMinDiskSpace bytes
    if (nFreeBytesAvailable < nMinDiskSpace + nAdditionalBytes)
    {
        fShutdown = true;
        string strMessage = _("Warning: Disk space is low!");
        strMiscWarning = strMessage;
        printf("*** %s\n", strMessage.c_str());
        uiInterface.ThreadSafeMessageBox(strMessage, "Innova", CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
        StartShutdown();
        return false;
    }
    return true;
}

static unsigned int nCurrentBlockFile = 1;

// Cached append handle to the currently active block file, reused across
// accepted blocks to avoid a per-block fopen/fclose/fseek on the multi-GB
// blk file (measured ~3.9 ms/block raw block write on the IBD accept path).
static FILE* g_pBlockFileOut = NULL;
static unsigned int g_nBlockFileOut = 0;

// Close (and flush) the cached block-file append handle. A no-op when none is
// open. Called on file roll and at controlled shutdown.
void FCloseBlockFile()
{
    if (g_pBlockFileOut)
    {
        fflush(g_pBlockFileOut);
        fclose(g_pBlockFileOut);
        g_pBlockFileOut = NULL;
        g_nBlockFileOut = 0;
    }
}

static fs::path BlockFilePath(unsigned int nFile)
{
    string strBlockFn = strprintf("blk%04u.dat", nFile);
    return GetDataDir() / strBlockFn;
}

FILE* OpenBlockFile(unsigned int nFile, unsigned int nBlockPos, const char* pszMode)
{
    if ((nFile < 1) || (nFile == (unsigned int) -1))
        return NULL;
    FILE* file = fopen(BlockFilePath(nFile).string().c_str(), pszMode);
    if (!file)
        return NULL;
    if (nBlockPos != 0 && !strchr(pszMode, 'a') && !strchr(pszMode, 'w'))
    {
        if (fseek(file, nBlockPos, SEEK_SET) != 0)
        {
            fclose(file);
            return NULL;
        }
    }
    return file;
}

FILE* AppendBlockFile(unsigned int& nFileRet)
{
    nFileRet = 0;
    while (true)
    {
        // Reuse the cached append handle while it still targets the current file.
        if (g_pBlockFileOut != NULL && g_nBlockFileOut != nCurrentBlockFile)
            FCloseBlockFile(); // the file rolled; drop the stale handle
        if (g_pBlockFileOut == NULL)
        {
            g_pBlockFileOut = OpenBlockFile(nCurrentBlockFile, 0, "ab");
            if (!g_pBlockFileOut)
                return NULL;
            g_nBlockFileOut = nCurrentBlockFile;
        }
        if (fseek(g_pBlockFileOut, 0, SEEK_END) != 0)
            return NULL;
        // FAT32 file size max 4GB, fseek and ftell max 2GB, so we must stay under 2GB
        if (ftell(g_pBlockFileOut) < (long)(0x7F000000 - MAX_SIZE))
        {
            nFileRet = nCurrentBlockFile;
            return g_pBlockFileOut;
        }
        // Size limit reached: close the handle and roll to the next block file.
        FCloseBlockFile();
        nCurrentBlockFile++;
    }
}

bool RebuildMainChainForwardLinks()
{
    for (PAIRTYPE(const uint256, CBlockIndex*)& item : mapBlockIndex)
        item.second->pnext = NULL;

    if (pindexBest == NULL)
        return pindexGenesisBlock == NULL;

    CBlockIndex* pindex = pindexBest;
    int nLinks = 0;
    while (pindex->pprev)
    {
        if (pindex->pprev->nHeight >= pindex->nHeight)
            return error("RebuildMainChainForwardLinks() : invalid height link %d -> %d",
                         pindex->pprev->nHeight, pindex->nHeight);
        pindex->pprev->pnext = pindex;
        pindex = pindex->pprev;
        ++nLinks;
    }

    if (pindex != pindexGenesisBlock)
        return error("RebuildMainChainForwardLinks() : best chain does not end at genesis");

    printf("Rebuilt %d main-chain forward links\n", nLinks);
    return true;
}

// PM1-P0-07b (C2-A): SINGLE canonical genesis-block construction for the active
// network. Body moved verbatim from the legacy LoadBlockIndex() genesis branch
// (same timestamps / merkle root / nBits / nNonce / validation) so the native V2
// bootstrap and the legacy resident path share ONE genesis consensus
// implementation. Never invents fields.
bool CreateBlockIndexGenesisBlock(CBlock& block)
{
    if(fRegTest)
    {
        const char* pszTimestampRegTest = "Innova RegTest Mode";
        CTransaction txNewRegTest;

        txNewRegTest.nTime = 1296688602;
        txNewRegTest.vin.resize(1);
        txNewRegTest.vout.resize(1);
        txNewRegTest.vin[0].scriptSig = CScript() << 0 << CBigNum(42) << vector<unsigned char>((const unsigned char*)pszTimestampRegTest, (const unsigned char*)pszTimestampRegTest + strlen(pszTimestampRegTest));
        txNewRegTest.vout[0].SetEmpty();

        block.vtx.push_back(txNewRegTest);
        block.hashPrevBlock = 0;
        block.hashMerkleRoot = block.BuildMerkleTree();
        block.nTime    = 1296688602;
        block.nVersion = 1;
        block.nBits    = bnProofOfWorkLimit.GetCompact();
        block.nNonce   = 2;

        printf("RegTest blockRegTest.GetHash() == %s\n", block.GetHash().ToString().c_str());
        printf("RegTest blockRegTest.hashMerkleRoot == %s\n", block.hashMerkleRoot.ToString().c_str());
        printf("RegTest blockRegTest.nBits = 0x%08x\n", block.nBits);
        return true;
    }
    else if(fTestNet)
    {
        const char* pszTimestampTestNet = "Innova Public Testnet | Neutral Genesis | V2 Store3A";
        CTransaction txNewTestNet;

        txNewTestNet.nTime = 1779753600;
        txNewTestNet.vin.resize(1);
        txNewTestNet.vout.resize(1);
        txNewTestNet.vin[0].scriptSig = CScript() << 0 << CBigNum(42) << vector<unsigned char>((const unsigned char*)pszTimestampTestNet, (const unsigned char*)pszTimestampTestNet + strlen(pszTimestampTestNet));
        txNewTestNet.vout[0].SetEmpty();

        block.vtx.push_back(txNewTestNet);
        block.hashPrevBlock = 0;
        block.hashMerkleRoot = block.BuildMerkleTree();
        block.nTime    = 1779753600;
        block.nVersion = 1;
        block.nBits    = bnProofOfWorkLimit.GetCompact();
        block.nNonce   = 709855;

        block.print();
        printf("TestNet blocktest.GetHash() == %s\n", block.GetHash().ToString().c_str());
        printf("TestNet blocktest.hashMerkleRoot == %s\n", block.hashMerkleRoot.ToString().c_str());
        printf("TestNet blocktest.nTime = %u \n", block.nTime);
        printf("TestNet blocktest.nNonce = %u \n", block.nNonce);


        // Genesis identity is FIXED by the merkle root and hash checked below.
        // (To target a different genesis: set nNonce = 0, temporarily disable both
        // checks, and let a proof-of-work search pick the nonce; then re-fix them.)
        if (block.hashMerkleRoot != uint256("0x4f81629a20ba468a5b3ee3dcdd37d7b29373575ce08387c59ec7a649b3d6da3e"))
            return error("TestNetLoadBlockIndex() : invalid testnet genesis merkle root %s", block.hashMerkleRoot.ToString().c_str());
        block.print();
        if (block.GetHash() != hashGenesisBlockTestNet)
            return error("TestNetLoadBlockIndex() : invalid testnet genesis hash %s", block.GetHash().ToString().c_str());
        if (!block.CheckBlock())
            return error("TestNetLoadBlockIndex() : testnet genesis block validation failed");

        // -- debug print
        if (fDebugChain)
        {
            printf("Initialised Innova TestNet genesis block:\n");
            block.print();
        };
        return true;
    }
    else
    {
        const char* pszTimestamp = "Innova Blockchain starts on 12/10/2019";
        CTransaction txNew;
        txNew.nTime = 1576002227;
        txNew.vin.resize(1);
        txNew.vout.resize(1);
        txNew.vin[0].scriptSig = CScript() << 0 << CBigNum(42) << vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
        txNew.vout[0].SetEmpty();

        block.vtx.push_back(txNew);
        block.hashPrevBlock = 0;
        block.hashMerkleRoot = block.BuildMerkleTree();
        block.nTime    = 1576002227;
        block.nVersion = 1;
        block.nBits    = bnProofOfWorkLimit.GetCompact();
        block.nNonce   = 253080;

        if (false && (block.GetHash() != hashGenesisBlock)) {
        // This will figure out a valid hash and Nonce if you're
        // creating a different genesis block:
            uint256 hashTarget = CBigNum().SetCompact(block.nBits).getuint256();
            while (block.GetHash() > hashTarget)
            {
                ++block.nNonce;
                if (block.nNonce == 0)
                {
                    printf("NONCE WRAPPED, incrementing time");
                    ++block.nTime;
                }
            }
        }
        block.print();
        printf("block.GetHash() == %s\n", block.GetHash().ToString().c_str());
        printf("block.hashMerkleRoot == %s\n", block.hashMerkleRoot.ToString().c_str());
        printf("block.nTime = %u \n", block.nTime);
        printf("block.nNonce = %u \n", block.nNonce);


        //// debug print
        assert(block.hashMerkleRoot == uint256("0x7fe3177ea86b03a9c8773b32a3db36f32f4011bec4a0724032c36bc1c9d569a0"));
        block.print();
        assert(block.GetHash() == hashGenesisBlock);
        assert(block.CheckBlock());

        // -- debug print
        if (fDebugChain)
        {
            printf("Initialised genesis block:\n");
            block.print();
        };
        return true;
    }
}

// PHASE4: single authoritative place for mode-dependent chain parameters.
// Body is byte-for-byte the block that used to live inline in LoadBlockIndex().
// It is now also called by InitBlockIndexAuthoritative(), because that path
// deliberately bypasses LoadBlockIndex() — which is exactly why a regtest daemon
// used to keep the MAINNET proof-of-work limit (difficulty 0.00024414) while the
// in-process test harness (which calls LoadBlockIndex directly) mined at the
// regtest limit (0x207fffff). Mainnet: fRegTest/fTestNet are false -> no-op.
void ApplyModeDependentChainParams()
{
    if (fRegTest)
    {
        pchMessageStart[0] = 0xfa;
        pchMessageStart[1] = 0xbf;
        pchMessageStart[2] = 0xb5;
        pchMessageStart[3] = 0xda;

        bnProofOfWorkLimit = CBigNum(~uint256(0) >> 1);
        nStakeMinAge = 0;
        nCoinbaseMaturity = 1;
        nTargetSpacing = 1;
    }
    else if (fTestNet)
    {
        pchMessageStart[0] = 0x9b;
        pchMessageStart[1] = 0x1d;
        pchMessageStart[2] = 0xfc;
        pchMessageStart[3] = 0x26;

        bnProofOfWorkLimit = bnProofOfWorkLimitTestNet; // 16 bits PoW target limit for testnet
        bnProofOfStakeLimit = bnProofOfStakeLimitTestNet; // much easier PoS for testnet
        nStakeMinAge = 1 * 60; // test net min age is 1 minute
        nCoinbaseMaturity = 15; // test maturity is 15 blocks
    };
}

bool LoadBlockIndex(bool fAllowNew)
{
    LOCK(cs_main);

    ApplyModeDependentChainParams();

    //
    // Load block index: V2 authoritative startup (native genesis bootstrap on a
    // fresh datadir, incl. the persisted genesis sync-checkpoint).
    //
    const std::string v2Root = ResolveBlockIndexV2Root(
        GetArg("-blockindexv2authoritative", ""), GetDataDir().string());
    std::string v2Err;
    if (!InitBlockIndexAuthoritative(v2Root, &v2Err))
        return error("LoadBlockIndex() : Block Index V2 authoritative startup failed: %s", v2Err.c_str());

    if (mapBlockIndex.empty() && !fAllowNew)
        return false;

    std::string strHRegRebuildError;
    if (!hreg::RebuildHRegStateFromActiveChain(strHRegRebuildError))
        return error("LoadBlockIndex() : HREG rebuild failed: %s", strHRegRebuildError.c_str());

    return true;
}



void PrintBlockTree()
{
    AssertLockHeld(cs_main);
    // pre-compute tree structure
    map<CBlockIndex*, vector<CBlockIndex*> > mapNext;
    for (map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.begin(); mi != mapBlockIndex.end(); ++mi)
    {
        CBlockIndex* pindex = (*mi).second;
        mapNext[pindex->pprev].push_back(pindex);
        // test
        //while (rand() % 3 == 0)
        //    mapNext[pindex->pprev].push_back(pindex);
    }

    vector<pair<int, CBlockIndex*> > vStack;
    vStack.push_back(make_pair(0, pindexGenesisBlock));

    int nPrevCol = 0;
    while (!vStack.empty())
    {
        int nCol = vStack.back().first;
        CBlockIndex* pindex = vStack.back().second;
        vStack.pop_back();

        // print split or gap
        if (nCol > nPrevCol)
        {
            for (int i = 0; i < nCol-1; i++)
                printf("| ");
            printf("|\\\n");
        }
        else if (nCol < nPrevCol)
        {
            for (int i = 0; i < nCol; i++)
                printf("| ");
            printf("|\n");
       }
        nPrevCol = nCol;

        // print columns
        for (int i = 0; i < nCol; i++)
            printf("| ");

        // print item
        CBlock block;
        block.ReadFromDisk(pindex);
        printf("%d (%u,%u) %s  %08x  %s  mint %7s  tx %" PRIszu"",
            pindex->nHeight,
            pindex->nFile,
            pindex->nBlockPos,
            block.GetHash().ToString().c_str(),
            block.nBits,
            DateTimeStrFormat("%x %H:%M:%S", block.GetBlockTime()).c_str(),
            FormatMoney(pindex->nMint).c_str(),
            block.vtx.size());

        //PrintWallets(block);

        // put the main time-chain first
        vector<CBlockIndex*>& vNext = mapNext[pindex];
        for (unsigned int i = 0; i < vNext.size(); i++)
        {
            if (vNext[i]->pnext)
            {
                swap(vNext[0], vNext[i]);
                break;
            }
        }

        // iterate children
        for (unsigned int i = 0; i < vNext.size(); i++)
            vStack.push_back(make_pair(nCol+i, vNext[i]));
    }
}

bool LoadExternalBlockFile(FILE* fileIn)
{
    int64_t nStart = GetTimeMillis();

    int nLoaded = 0;
    {
        LOCK(cs_main);
        try {
            CAutoFile blkdat(fileIn, SER_DISK, CLIENT_VERSION);
            unsigned int nPos = 0;
            while (nPos != (unsigned int)-1 && blkdat.good() && !fRequestShutdown)
            {
                unsigned char pchData[65536];
                do {
                    fseek(blkdat, nPos, SEEK_SET);
                    int nRead = fread(pchData, 1, sizeof(pchData), blkdat);
                    if (nRead <= 8)
                    {
                        nPos = (unsigned int)-1;
                        break;
                    }
                    void* nFind = memchr(pchData, pchMessageStart[0], nRead+1-sizeof(pchMessageStart));
                    if (nFind)
                    {
                        if (memcmp(nFind, pchMessageStart, sizeof(pchMessageStart))==0)
                        {
                            nPos += ((unsigned char*)nFind - pchData) + sizeof(pchMessageStart);
                            break;
                        }
                        nPos += ((unsigned char*)nFind - pchData) + 1;
                    }
                    else
                        nPos += sizeof(pchData) - sizeof(pchMessageStart) + 1;
                } while(!fRequestShutdown);
                if (nPos == (unsigned int)-1)
                    break;
                fseek(blkdat, nPos, SEEK_SET);
                unsigned int nSize;
                blkdat >> nSize;
                if (nSize > 0 && nSize <= ADAPTIVE_BLOCK_CEILING)
                {
                    CBlock block;
                    blkdat >> block;
                    if (ProcessBlock(NULL,&block))
                    {
                        nLoaded++;
                        nPos += 4 + nSize;
                    }
                }
                else if (nSize > ADAPTIVE_BLOCK_CEILING)
                {
                    // Blocks above the adaptive ceiling can never be imported.
                    // Skipping them silently would truncate a bootstrap at an
                    // arbitrary height, so report each one loudly.
                    printf("%s() : record of %u bytes at offset %u exceeds the adaptive ceiling (%u) and cannot be imported\n",
                           __PRETTY_FUNCTION__, nSize, nPos, ADAPTIVE_BLOCK_CEILING);
                    nPos += 4 + nSize;
                }
            }
        }
        catch (std::exception &e) {
            printf("%s() : Deserialize or I/O error caught during load: %s\n",
                   __PRETTY_FUNCTION__, e.what());
        }
    }
    printf("Loaded %i blocks from external file in %" PRId64"ms\n", nLoaded, GetTimeMillis() - nStart);
    return nLoaded > 0;
}

//////////////////////////////////////////////////////////////////////////////
//
// CAlert
//

extern map<uint256, CAlert> mapAlerts;
extern CCriticalSection cs_mapAlerts;

string GetWarnings(string strFor)
{
    int nPriority = 0;
    string strStatusBar;
    string strRPC;

    if (GetBoolArg("-testsafemode"))
        strRPC = "test";

    // Misc warnings like out of disk space and clock is wrong
    if (strMiscWarning != "")
    {
        nPriority = 1000;
        strStatusBar = strMiscWarning;
    }

    // if detected invalid checkpoint enter safe mode
    if (Checkpoints::hashInvalidCheckpoint != 0)
    {
        nPriority = 3000;
        strStatusBar = strRPC = _("WARNING: Invalid checkpoint found! Displayed transactions may not be correct! You may need to upgrade, or notify developers.");
    }

    // Alerts
    {
        LOCK(cs_mapAlerts);
        for (PAIRTYPE(const uint256, CAlert)& item : mapAlerts)
        {
            const CAlert& alert = item.second;
            if (alert.AppliesToMe() && alert.nPriority > nPriority)
            {
                nPriority = alert.nPriority;
                strStatusBar = alert.strStatusBar;
                if (nPriority > 1000)
                    strRPC = strStatusBar;
            }
        }
    }

    if (strFor == "statusbar")
        return strStatusBar;
    else if (strFor == "rpc")
        return strRPC;
    assert(!"GetWarnings() : invalid parameter");
    return "error";
}








//////////////////////////////////////////////////////////////////////////////
//
// Messages
//


bool static AlreadyHave(const CInv& inv)
{
    switch (inv.type)
    {
    case MSG_TX:
        {
        bool txInMap = false;
        txInMap = mempool.exists(inv.hash);
        return txInMap ||
               mapOrphanTransactions.count(inv.hash) ||
               s16_TxidKnownV2(inv.hash);
        }

    case MSG_BLOCK:
        if (mapBlockIndex.count(inv.hash) || mapOrphanBlocks.count(inv.hash))
            return true;
        if (g_fAuthoritativeStartup)
        {
            // authoritative duplicate-block handling: mapBlockIndex is a bounded
            // resident window, so a known historical/side block looked "new"
            // and was re-requested forever. Ask the durable by-value V2
            // authority instead. Only a provable BODY counts as already-have
            // (so a missing body can still be fetched); unknown -> request;
            // authority failure -> fail closed (never re-request).
            BlockIndexAuthoritativeLive* liveKnown = GetAuthoritativeLiveAuthority();
            if (!liveKnown || !liveKnown->IsOpen())
                return true;
            BlockIndexSnapshot snapKnown;
            std::string errKnown;
            const BlockIndexHotStatus stKnown =
                liveKnown->ResolveBlockSnapshot(inv.hash, &snapKnown, &errKnown);
            if (stKnown == BlockIndexHotStatus::OK)
            {
                CBlock bodyProbe;
                const bool fProbeOk =
                    bodyProbe.ReadFromDisk(snapKnown.nFile, snapKnown.nBlockPos, false);
                const bool fHashOk = fProbeOk && bodyProbe.GetHash() == inv.hash;
                return dupguard::DecideAuthoritativeKnownBlock(
                           true, (int)stKnown, (int)BlockIndexHotStatus::OK,
                           (int)BlockIndexHotStatus::AUTHORITY_MISSING,
                           fProbeOk, fHashOk) == dupguard::KNOWN_DECISION_BODY_PRESENT;
            }
            return stKnown != BlockIndexHotStatus::AUTHORITY_MISSING;
        }
        return false;
    case MSG_COLLATERALNODE_WINNER:
        return mapSeenCollateralnodeVotes.count(inv.hash);
    }
    // Don't know what it is, just say we already got one
    return true;
}

// --- Bounded getdata block-serve budget ---
// Defaults to 1, which reproduces exact legacy behavior (at most one MSG_BLOCK
// served per ProcessGetData invocation).  A larger value drains a multi-block
// getdata burst across fewer msghand passes while keeping cs_main hold and the
// per-peer send buffer bounded.  Configured once in AppInit2, then immutable.
static int nGetDataBlockBudget = 1;
static const int GETDATA_BLOCK_BUDGET_MAX = 64;

void InitGetDataBlockBudget(int n)
{
    nGetDataBlockBudget = (n < 1) ? 1 : (n > GETDATA_BLOCK_BUDGET_MAX ? GETDATA_BLOCK_BUDGET_MAX : n);
}
int GetDataBlockBudget() { return nGetDataBlockBudget; }

// Lightweight diagnostic counters (single-writer: msghand thread only).
// DataBlockBudgetCounters struct is declared in net.h.
static uint64_t gDbCalls = 0, gDbBlockServed = 0, gDbBudgetHit = 0;
// Null-block guard (send side): count of getdata items we answered with
// notfound because the local disk read failed (never a null block).
static uint64_t gBlocksServeReadFailed = 0;
static uint64_t gDbSendBufferBreak = 0, gDbQueueRemaining = 0, gDbMaxServedPerCall = 0;

DataBlockBudgetCounters GetDataBlockBudgetCounters()
{
    DataBlockBudgetCounters c;
    c.calls = gDbCalls;
    c.blockServed = gDbBlockServed;
    c.budgetHit = gDbBudgetHit;
    c.sendBufferBreak = gDbSendBufferBreak;
    c.queueRemaining = gDbQueueRemaining;
    c.maxServedPerCall = gDbMaxServedPerCall;
    return c;
}
void ResetDataBlockBudgetCountersForTesting()
{
    gDbCalls = 0; gDbBlockServed = 0; gDbBudgetHit = 0;
    gDbSendBufferBreak = 0; gDbQueueRemaining = 0; gDbMaxServedPerCall = 0;
}

void static ProcessGetData(CNode* pfrom)
{
    if (fDebugNet)
      printf("ProcessGetData\n");

    std::deque<CInv>::iterator it = pfrom->vRecvGetData.begin();

    vector<CInv> vNotFound;

    LOCK(cs_main);

    ++gDbCalls;
    int nBlocksThisCall = 0;
    bool fSendBufferBreakThisCall = false;

    while (it != pfrom->vRecvGetData.end()) {
        // Don't bother if send buffer is too full to respond anyway
        if (pfrom->nSendSize >= SendBufferSize())
        {
            fSendBufferBreakThisCall = true;
            break;
        }

        if (fShutdown)
            return;

        const CInv &inv = *it;
        {
            boost::this_thread::interruption_point();
            it++;

            if (inv.type == MSG_BLOCK || inv.type == MSG_FILTERED_BLOCK)
            {
                bool send = false;
                unsigned int nServedBlockTime = 0; // legacy nTime | V2 snapshot nTime
                // Send block from disk
                map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(inv.hash);
                if (mi != mapBlockIndex.end())
                {
                    nServedBlockTime = (unsigned int)(*mi).second->nTime;
                    pfrom->getBlocksServer.NoteBlockGetData(
                        inv.hash, mi->second->nHeight, GetTimeMillis());
                    GetBlocksServedInvNoteGetData(
                        pfrom->getBlocksServedInv, inv.hash,
                        mi->second->nHeight, GetTimeMicros());
                    // Real consumption immediately defeats any IP-keyed
                    // reconnect debt: a consuming peer must not leak
                    // zero-consumption debt into future reconnects.
                    GetBlocksServedInvReconnectClearedByConsumption(
                        static_cast<const CNetAddr&>(pfrom->addr),
                        GetTimeMicros());
                    send = true;
                    CBlock block;
                    if (!block.ReadFromDisk((*mi).second))
                    {
                        // Null-block guard (send-side mirror): a failed disk
                        // read must never push a default-constructed (null)
                        // CBlock onto the wire; peers treat that shape as a
                        // malformed block and ban us.  Answer with notfound
                        // so the requester can retry with another peer.
                        printf("BLOCK_SERVE_NULL_SELF inv=%s reason=read-failed\n",
                               inv.hash.ToString().c_str());
                        vNotFound.push_back(inv);
                        send = false;
                        ++gBlocksServeReadFailed;
                        // `it` was already advanced past this inv above.
                        continue;
                    }
                    if (inv.type == MSG_FILTERED_BLOCK)
                    {
                        LOCK(pfrom->cs_filter);
                        if (pfrom->pfilter)
                        {
                            CMerkleBlock merkleBlock(block, *pfrom->pfilter);
                            pfrom->PushMessage("merkleblock", merkleBlock);
                            typedef std::pair<unsigned int, uint256> PairType;
                            for (const PairType& pair : merkleBlock.vMatchedTxn)
                                if (!pfrom->setInventoryKnown.count(CInv(MSG_TX, pair.second)))
                                    pfrom->PushMessage("tx", block.vtx[pair.first]);
                        }
                    }
                    else
                    {
                        pfrom->PushMessage("block", block);
                        p2pprop::RecordBlockServed(inv.hash, pfrom->GetId());
                        ++gDbBlockServed;
                    }

                    // Trigger them to send a getblocks request for the next batch of inventory
                    if (inv.hash == pfrom->hashContinue)
                    {
                        // Bypass PushInventory, this must send even if redundant,
                        // and we want it right after the last block so they don't
                        // wait for other stuff first.
                        vector<CInv> vInv;
                        vInv.push_back(CInv(MSG_BLOCK, hashBestChain));
                        pfrom->PushMessage("inv", vInv);
                        pfrom->hashContinue = 0;
                    }
                }
                else if (g_fAuthoritativeStartup)
                {
                    // V2-authoritative block serving: mapBlockIndex is empty
                    // (historical residency O(0)), so resolve the block BY VALUE
                    // and read it from disk via its by-value (nFile,nBlockPos).
                    BlockIndexSnapshot snap;
                    if (GetBlockIndexManager().LookupByHash(inv.hash, &snap, NULL)
                            == BLOCK_INDEX_MANAGER_OK && snap.found)
                    {
                        nServedBlockTime = snap.nTime;
                        pfrom->getBlocksServer.NoteBlockGetData(
                            inv.hash, snap.height, GetTimeMillis());
                        GetBlocksServedInvNoteGetData(
                            pfrom->getBlocksServedInv, inv.hash, snap.height,
                            GetTimeMicros());
                        // Real consumption clears any IP-keyed reconnect debt.
                        GetBlocksServedInvReconnectClearedByConsumption(
                            static_cast<const CNetAddr&>(pfrom->addr),
                            GetTimeMicros());
                        send = true;
                        CBlock block;
                        if (!block.ReadFromDisk(snap.nFile, snap.nBlockPos, true))
                        {
                            printf("BLOCK_SERVE_NULL_SELF inv=%s reason=read-failed\n",
                                   inv.hash.ToString().c_str());
                            vNotFound.push_back(inv);
                            send = false;
                            ++gBlocksServeReadFailed;
                            continue;
                        }
                        if (inv.type == MSG_FILTERED_BLOCK)
                        {
                            LOCK(pfrom->cs_filter);
                            if (pfrom->pfilter)
                            {
                                CMerkleBlock merkleBlock(block, *pfrom->pfilter);
                                pfrom->PushMessage("merkleblock", merkleBlock);
                                typedef std::pair<unsigned int, uint256> PairType;
                                for (const PairType& pair : merkleBlock.vMatchedTxn)
                                    if (!pfrom->setInventoryKnown.count(CInv(MSG_TX, pair.second)))
                                        pfrom->PushMessage("tx", block.vtx[pair.first]);
                            }
                        }
                        else
                        {
                            pfrom->PushMessage("block", block);
                            p2pprop::RecordBlockServed(inv.hash, pfrom->GetId());
                            ++gDbBlockServed;
                        }

                        // Trigger them to send a getblocks request for the next
                        // batch of inventory.
                        if (inv.hash == pfrom->hashContinue)
                        {
                            vector<CInv> vInv;
                            vInv.push_back(CInv(MSG_BLOCK, hashBestChain));
                            pfrom->PushMessage("inv", vInv);
                            pfrom->hashContinue = 0;
                        }
                    }
                    else
                    {
                        vNotFound.push_back(inv);
                    }
                }
                // disconnect node in case we have reached the outbound limit for serving historical blocks
                static const int nOneWeek = 7 * 24 * 60 * 60; // assume > 1 week = historical
                if (send && CNode::OutboundTargetReached(true) &&
                (
                    ((pindexBest != NULL) &&
                    (pindexBest->GetBlockTime() - (int64_t)nServedBlockTime > nOneWeek)) ||
                    inv.type == MSG_BLOCK
                    ) && !pfrom->fWhitelisted)
                {
                    printf("net historical block serving limit reached, disconnected peer=%d\n", pfrom->GetId());

                    //disconnect node
                    pfrom->fDisconnect = true;
                    send = false;
                }

            }
            else if (inv.IsKnownType())
            {
                // Send stream from relay memory
                bool pushed = false;
                /*{
                    LOCK(cs_mapRelay);
                    map<CInv, CDataStream>::iterator mi = mapRelay.find(inv);
                    if (mi != mapRelay.end()) {
                        pfrom->PushMessage(inv.GetCommand(), (*mi).second);
                        pushed = true;
                    }
                }*/
                if (!pushed && inv.type == MSG_TX) {
                    if(mapCollateralNBroadcastTxes.count(inv.hash)){
                        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
                        ss.reserve(1000);
                        ss <<
                            mapCollateralNBroadcastTxes[inv.hash].tx <<
                            mapCollateralNBroadcastTxes[inv.hash].vin <<
                            mapCollateralNBroadcastTxes[inv.hash].vchSig <<
                            mapCollateralNBroadcastTxes[inv.hash].sigTime;

                        pfrom->PushMessage("dstx", ss);
                        pushed = true;
                    } else {
                        CTransaction tx;
                        if (mempool.lookup(inv.hash, tx)) {
                            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
                            ss.reserve(1000);
                            ss << tx;
                            pfrom->PushMessage("tx", ss);
                            pushed = true;
                        }
                    }
                }
                if (!pushed && inv.type == MSG_COLLATERALNODE_WINNER) {
                    if(mapSeenCollateralnodeVotes.count(inv.hash)){
                        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
                        int a = 0;
                        ss.reserve(1000);
                        ss << mapSeenCollateralnodeVotes[inv.hash] << a;
                        pfrom->PushMessage("mnw", ss);
                        pushed = true;
                    }
                }
                if (!pushed) {
                    vNotFound.push_back(inv);
                }
            }

            // Track requests for our stuff.
            g_signals.Inventory(inv.hash);

            // Bounded multi-block budget: MSG_BLOCK advances the per-pass counter
            // exactly where legacy advanced the single-block cap.  Legacy
            // (budget==1) breaks on the first MSG_BLOCK; a larger budget serves up
            // to nGetDataBlockBudget blocks per invocation.
            if (inv.type == MSG_BLOCK /* || inv.type == MSG_FILTERED_BLOCK */)
            {
                ++nBlocksThisCall;
                if (nBlocksThisCall >= nGetDataBlockBudget)
                {
                    ++gDbBudgetHit;
                    break;
                }
            }
        }
    }

    pfrom->vRecvGetData.erase(pfrom->vRecvGetData.begin(), it);

    gDbQueueRemaining = (uint64_t)pfrom->vRecvGetData.size();
    if ((uint64_t)nBlocksThisCall > gDbMaxServedPerCall)
        gDbMaxServedPerCall = (uint64_t)nBlocksThisCall;
    if (fSendBufferBreakThisCall)
        ++gDbSendBufferBreak;

    if (!vNotFound.empty()) {
        // Let the peer know that we didn't find what it asked for, so it doesn't
        // have to wait around forever. Currently only SPV clients actually care
        // about this message: it's needed when they are recursively walking the
        // dependencies of relevant unconfirmed transactions. SPV clients want to
        // do that because they want to know about (and store and rebroadcast and
        // risk analyze) the dependencies of transactions relevant to them, without
        // having to download the entire memory pool.
        pfrom->PushMessage("notfound", vNotFound);
    }
}

// Test hook: expose the file-local ProcessGetData to the unit-test harness
// (mirrors the ibdforensic::*ForTesting pattern; no production callers).
void ProcessGetDataForTesting(CNode* pfrom) { ProcessGetData(pfrom); }

// The message start string is designed to be unlikely to occur in normal data.
// The characters are rarely used upper ASCII, not valid as UTF-8, and produce
// a large 4-byte int at any alignment.
unsigned char pchMessageStart[4] = { 0xfa, 0xf4, 0x3f, 0xb7 };

// Serving-side getheaders dedup toggle.  Initialized once in AppInit2 before
// networking threads start, then immutable.
static bool fHeadersServedDedupEnabled = false;

void InitHeadersServedDedup(bool fEnabled)
{
    fHeadersServedDedupEnabled = fEnabled;
}

bool HeadersServedDedupEnabled()
{
    return fHeadersServedDedupEnabled;
}

uint256 HeaderServedDedupFingerprint(const CBlockLocator& locator,
                                     const uint256& hashStop,
                                     const uint256& tipHash)
{
    CHashWriter ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << locator;
    ss << hashStop;
    ss << tipHash;
    return ss.GetHash();
}

bool HeaderServedDedupEntryFresh(const CNode::CHeadersServedDedupEntry& entry,
                                 int64_t nNowUs)
{
    int64_t nAgeUs = nNowUs - entry.nServedUs;
    return nAgeUs >= 0 && nAgeUs < HEADER_SERVED_DEDUP_TTL * 1000000;
}

void HeaderServedDedupUpsert(std::map<uint256, CNode::CHeadersServedDedupEntry>& map,
                             const uint256& fp, int64_t nNowUs,
                             uint32_t nHeadersCount, uint64_t nBytes)
{
    // Purge expired entries.
    for (std::map<uint256, CNode::CHeadersServedDedupEntry>::iterator it = map.begin();
         it != map.end();)
    {
        if (nNowUs - it->second.nServedUs >= HEADER_SERVED_DEDUP_TTL * 1000000)
            map.erase(it++);
        else
            ++it;
    }
    // Enforce the hard cap: evict the oldest entry when full and fp is new.
    if (map.count(fp) == 0 && map.size() >= HEADER_SERVED_DEDUP_CAP)
    {
        std::map<uint256, CNode::CHeadersServedDedupEntry>::iterator itOldest = map.begin();
        for (std::map<uint256, CNode::CHeadersServedDedupEntry>::iterator it = map.begin();
             it != map.end(); ++it)
        {
            if (it->second.nServedUs < itOldest->second.nServedUs)
                itOldest = it;
        }
        map.erase(itOldest);
    }
    CNode::CHeadersServedDedupEntry& entry = map[fp];
    entry.nServedUs = nNowUs;
    entry.nRepeat += 1;
    entry.nHeadersCount = nHeadersCount;
    entry.nBytes = nBytes;
}

// ---------------------------------------------------------------------------
// Serving-side getblocks -> inv ZERO-CONSUMPTION suppression.
//
// Mechanism (separate from policy): per-peer served-inv window accounting.
// Each served getblocks inv reply accumulates items/bytes into the current
// window and its (firstHash, lastHash, min/max height) footprint into a
// bounded recent-served set.  A getdata whose block matches a recently served
// window counts as consumption.  A strict-inbound, non-whitelisted peer that
// repeats an overlapping range at an unchanged chain tip with zero consumption
// is, once the streak threshold is met, no longer served that inv: the reply
// is dropped without writing anything.  All state is guarded by cs_main, which
// both the getblocks handler and the getdata-serving path hold.
// ---------------------------------------------------------------------------
static bool fGetBlocksServedInvZeroEnabled = false;
static GetBlocksServedInvZeroConfig gGetBlocksServedInvZeroConfig;

GetBlocksServedInvZeroConfig::GetBlocksServedInvZeroConfig()
    : nGraceS(GETBLOCKS_SERVED_INV_GRACE_S),
      nMinItems(GETBLOCKS_SERVED_INV_MIN_ITEMS),
      nInitialStreak(GETBLOCKS_SERVED_INV_INITIAL_STREAK),
      nReentryStreak(GETBLOCKS_SERVED_INV_REENTRY_STREAK),
      nRecentWindowCap(GETBLOCKS_SERVED_INV_RECENT_WINDOW_CAP),
      nWindowExpiryS(GETBLOCKS_SERVED_INV_WINDOW_EXPIRY_S)
{
}

void InitGetBlocksServedInvZero(bool fEnabled)
{
    fGetBlocksServedInvZeroEnabled = fEnabled;
    GetBlocksServedInvZeroConfig cfg;
    cfg.nGraceS = std::max<int64_t>(
        1, GetArg("-getblocksservedinvgrace",
                  (int64_t)GETBLOCKS_SERVED_INV_GRACE_S));
    cfg.nMinItems = (uint64_t)std::max<int64_t>(
        0, GetArg("-getblocksservedinvminitems",
                  (int64_t)GETBLOCKS_SERVED_INV_MIN_ITEMS));
    cfg.nInitialStreak = (unsigned int)std::max<int64_t>(
        1, GetArg("-getblocksservedinvstreak",
                  (int64_t)GETBLOCKS_SERVED_INV_INITIAL_STREAK));
    cfg.nReentryStreak = (unsigned int)std::max<int64_t>(
        1, GetArg("-getblocksservedinvreentry",
                  (int64_t)GETBLOCKS_SERVED_INV_REENTRY_STREAK));
    cfg.nRecentWindowCap = (size_t)std::max<int64_t>(
        1, GetArg("-getblocksservedinvwindow",
                  (int64_t)GETBLOCKS_SERVED_INV_RECENT_WINDOW_CAP));
    cfg.nWindowExpiryS = std::max<int64_t>(
        1, GetArg("-getblocksservedinvexpiry",
                  (int64_t)GETBLOCKS_SERVED_INV_WINDOW_EXPIRY_S));
    SetGetBlocksServedInvZeroConfig(cfg);
}

bool GetBlocksServedInvZeroEnabled()
{
    return fGetBlocksServedInvZeroEnabled;
}

const GetBlocksServedInvZeroConfig& GetBlocksServedInvConfig()
{
    return gGetBlocksServedInvZeroConfig;
}

void SetGetBlocksServedInvZeroConfig(const GetBlocksServedInvZeroConfig& cfg)
{
    gGetBlocksServedInvZeroConfig = cfg;
}

GetBlocksServedInvDecision::GetBlocksServedInvDecision()
    : fSuppress(false),
      fQualify(false),
      fDisarm(false),
      nItemsAvoided(0),
      nBytesAvoided(0)
{
}

static bool GbServedInvRangesOverlap(int nAMin, int nAMax,
                                     int nBMin, int nBMax)
{
    if (nAMin < 0 || nAMax < 0 || nAMin > nAMax ||
        nBMin < 0 || nBMax < 0 || nBMin > nBMax)
        return false;
    return nAMin <= nBMax && nBMin <= nAMax;
}

bool GetBlocksServedInvWindowOverlaps(
    const CNode::CGetBlocksServedInvState& state,
    const CGetBlocksRequestInfo& request,
    int64_t nNowUs)
{
    if (!state.fGbHaveWindow || request.nPredictedResponseCount == 0)
        return false;
    const int nPredMin = request.nResolvedHeight + 1;
    const int nPredMax = request.nResolvedHeight +
        static_cast<int>(request.nPredictedResponseCount);
    const int64_t nExpiryUs =
        GetBlocksServedInvConfig().nWindowExpiryS * 1000000;
    for (size_t i = 0; i < state.vGbServedWindows.size(); ++i)
    {
        const CNode::CGetBlocksServedInvWindow& entry =
            state.vGbServedWindows[i];
        if (entry.nServedUs == 0 || nNowUs - entry.nServedUs >= nExpiryUs)
            continue;
        if (GbServedInvRangesOverlap(nPredMin, nPredMax,
                                     entry.nMinHeight, entry.nMaxHeight))
            return true;
    }
    return false;
}

static void GetBlocksServedInvResetWindow(
    CNode::CGetBlocksServedInvState& state, int64_t nNowUs)
{
    state.nGbServedInvWindowStartUs = nNowUs;
    state.nGbServedInvItems = 0;
    state.nGbServedInvBytes = 0;
    state.nGbGetDataMatches = 0;
}

GetBlocksServedInvDecision GetBlocksServedInvEvaluate(
    CNode::CGetBlocksServedInvState& state,
    const CGetBlocksRequestInfo& request,
    bool fStrictInbound,
    int64_t nNowUs,
    uint64_t nPredictedItems)
{
    GetBlocksServedInvDecision decision;
    decision.nItemsAvoided = nPredictedItems;
    decision.nBytesAvoided = nPredictedItems * 36;

    if (!GetBlocksServedInvZeroEnabled() || !fStrictInbound)
        return decision;
    if (!state.fGbHaveWindow)
        return decision;

    const GetBlocksServedInvZeroConfig& cfg = GetBlocksServedInvConfig();

    // Disarm: the response legitimately changed (tip advance or reorg/fork).
    if (request.hashChainTip != state.hashGbLastResponseChainTip)
    {
        GetBlocksServedInvResetWindow(state, nNowUs);
        state.nGbZeroConsumeStreak = 0;
        state.fGbSuppressInv = false;
        state.vGbServedWindows.clear();
        decision.fDisarm = true;
        return decision;
    }

    // Disarm: a genuinely-new (non-overlapping) range the peer is exploring
    // is still served.  No suppression until re-evidenced on this range.
    if (!GetBlocksServedInvWindowOverlaps(state, request, nNowUs))
    {
        GetBlocksServedInvResetWindow(state, nNowUs);
        state.nGbZeroConsumeStreak = 0;
        state.fGbSuppressInv = false;
        decision.fDisarm = true;
        return decision;
    }

    if (nNowUs - state.nGbServedInvWindowStartUs < cfg.nGraceS * 1000000)
        return decision;
    if (state.nGbServedInvItems < cfg.nMinItems)
        return decision;

    // Zero consumption is the load-bearing conservative signal: a
    // low-but-nonzero consumer (e.g. 0.75% of the window) is NEVER suppressed
    // by this first policy.
    if (state.nGbGetDataMatches > 0)
    {
        ibdmetrics::Get().getblocks_low_nonzero_windows.fetch_add(
            1, std::memory_order_relaxed);
        return decision;
    }

    decision.fQualify = true;
    ibdmetrics::Get().getblocks_zero_consume_windows.fetch_add(
        1, std::memory_order_relaxed);
    const unsigned int nRequiredStreak = state.fGbPriorZeroConsume
        ? cfg.nReentryStreak
        : cfg.nInitialStreak;
    if (state.nGbZeroConsumeStreak + 1 >= nRequiredStreak)
    {
        decision.fSuppress = true;
        if (state.fGbPriorZeroConsume)
        {
            ibdmetrics::Get().getblocks_reentry_ae.fetch_add(
                1, std::memory_order_relaxed);
        }
    }
    return decision;
}

void GetBlocksServedInvRecordItem(CNode::CGetBlocksServedInvState& state,
                                  int64_t nNowUs)
{
    if (!GetBlocksServedInvZeroEnabled())
        return;
    if (state.nGbServedInvWindowStartUs == 0)
        state.nGbServedInvWindowStartUs = nNowUs;
    state.nGbServedInvItems++;
    state.nGbServedInvBytes += 36;
    ibdmetrics::Get().getblocks_served_inv_items.fetch_add(
        1, std::memory_order_relaxed);
    ibdmetrics::Get().getblocks_served_inv_bytes.fetch_add(
        36, std::memory_order_relaxed);
}

void GetBlocksServedInvRecordResponse(
    CNode::CGetBlocksServedInvState& state,
    const CGetBlocksResponseInfo& response,
    const uint256& hashChainTip,
    int64_t nNowUs)
{
    if (!GetBlocksServedInvZeroEnabled())
        return;
    state.fGbHaveWindow = true;
    state.hashGbLastResponseChainTip = hashChainTip;

    const GetBlocksServedInvZeroConfig& cfg = GetBlocksServedInvConfig();
    const int64_t nExpiryUs = cfg.nWindowExpiryS * 1000000;

    // Purge expired windows.
    for (std::vector<CNode::CGetBlocksServedInvWindow>::iterator it =
             state.vGbServedWindows.begin();
         it != state.vGbServedWindows.end();)
    {
        if (it->nServedUs == 0 || nNowUs - it->nServedUs >= nExpiryUs)
            it = state.vGbServedWindows.erase(it);
        else
            ++it;
    }

    CNode::CGetBlocksServedInvWindow entry;
    entry.hashFirst = response.hashFirst;
    entry.hashLast = response.hashLast;
    entry.nMinHeight = response.nMinHeight;
    entry.nMaxHeight = response.nMaxHeight;
    entry.nServedUs = nNowUs;
    state.vGbServedWindows.push_back(entry);
    while (state.vGbServedWindows.size() > cfg.nRecentWindowCap)
        state.vGbServedWindows.erase(state.vGbServedWindows.begin());
}

bool GetBlocksServedInvNoteGetData(
    CNode::CGetBlocksServedInvState& state,
    const uint256& hashBlock, int nHeight, int64_t nNowUs)
{
    if (!GetBlocksServedInvZeroEnabled() || !state.fGbHaveWindow)
        return false;

    const int64_t nExpiryUs =
        GetBlocksServedInvConfig().nWindowExpiryS * 1000000;

    bool fMatch = false;
    for (size_t i = 0; i < state.vGbServedWindows.size(); ++i)
    {
        const CNode::CGetBlocksServedInvWindow& entry =
            state.vGbServedWindows[i];
        if (entry.nServedUs == 0 || nNowUs - entry.nServedUs >= nExpiryUs)
            continue;
        const bool fHashMatch =
            hashBlock == entry.hashFirst || hashBlock == entry.hashLast;
        const bool fHeightMatch =
            nHeight >= 0 &&
            entry.nMinHeight >= 0 &&
            entry.nMaxHeight >= entry.nMinHeight &&
            nHeight >= entry.nMinHeight &&
            nHeight <= entry.nMaxHeight;
        if (fHashMatch || fHeightMatch)
        {
            fMatch = true;
            break;
        }
    }
    if (!fMatch)
        return false;

    state.nGbGetDataMatches++;
    ibdmetrics::Get().getblocks_consumption_getdata_matches.fetch_add(
        1, std::memory_order_relaxed);
    if (state.fGbSuppressInv)
    {
        state.fGbSuppressInv = false;
        ibdmetrics::Get().getblocks_release_latch_events.fetch_add(
            1, std::memory_order_relaxed);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Reconnect-persistent zero-consumption debt.
//
// A bounded, short-TTL, CNetAddr-keyed map that carries a tiny "debt" from a
// zero-consumption peer's previous connection into a reconnecting one, so a
// same-peer reconnect does not trivially reset all evidence.  Only real
// ZERO-consumption evidence is ever written; a peer that consumes (any
// matches>0) is never written and its existing debt is cleared by consumption.
// Bootstrap-safety invariant: priming a new connection never starts it
// suppressed (fSuppressInv stays false) and re-stamps a FRESH window, so the
// GRACE window always grants a genuine serving opportunity before any
// suppression could fire.  This map is a leaf (its mutex is never acquired
// while holding cs_main/cs_vNodes or any served-dedup lock).
// ---------------------------------------------------------------------------
namespace
{
struct CGetBlocksServedInvReconnectStore
{
    std::map<CNetAddr, CGetBlocksServedInvReconnectDebtEntry> m;
    CCriticalSection mtx; // leaf lock (matches LOCK()/CCriticalBlock)
};
CGetBlocksServedInvReconnectStore g_reconnectDebt;
} // namespace

void GetBlocksServedInvReconnectWrite(const CNode* pnode, int64_t nNowUs)
{
    if (!pnode || !GetBlocksServedInvZeroEnabled())
        return;
    GetBlocksServedInvReconnectWriteState(
        pnode->getBlocksServedInv,
        static_cast<const CNetAddr&>(pnode->addr), nNowUs);
}

void GetBlocksServedInvReconnectWriteState(
    const CNode::CGetBlocksServedInvState& s, const CNetAddr& addr,
    int64_t nNowUs)
{
    if (!GetBlocksServedInvZeroEnabled())
        return;
    const GetBlocksServedInvZeroConfig& cfg = GetBlocksServedInvConfig();
    // Write debt only on real zero-consumption evidence.
    bool fZero = s.fGbSuppressInv ||
                 (s.fGbHaveWindow && s.nGbGetDataMatches == 0 &&
                  s.nGbServedInvItems >= cfg.nMinItems &&
                  s.fGbPriorZeroConsume);
    if (!fZero)
        return;
    uint64_t nDebtItems = s.nGbServedInvItems;
    uint64_t nCap = std::max<uint64_t>(cfg.nMinItems, (uint64_t)4096);
    if (nDebtItems > nCap)
        nDebtItems = nCap;
    unsigned int nStreak = s.nGbZeroConsumeStreak;
    if (nStreak < 1)
        nStreak = 1;
    LOCK(g_reconnectDebt.mtx);
    {
        for (auto it = g_reconnectDebt.m.begin();
             it != g_reconnectDebt.m.end();)
        {
            if (nNowUs - it->second.nLastSeenUs >
                GETBLOCKS_SERVED_INV_RECONNECT_DEBT_TTL_US)
                it = g_reconnectDebt.m.erase(it);
            else
                ++it;
        }
    }
    if (g_reconnectDebt.m.find(addr) == g_reconnectDebt.m.end() &&
        g_reconnectDebt.m.size() >= GETBLOCKS_SERVED_INV_RECONNECT_DEBT_CAP)
    {
        auto oldest = g_reconnectDebt.m.begin();
        for (auto it = g_reconnectDebt.m.begin();
             it != g_reconnectDebt.m.end(); ++it)
            if (it->second.nLastSeenUs < oldest->second.nLastSeenUs)
                oldest = it;
        g_reconnectDebt.m.erase(oldest);
        ibdmetrics::Get().getblocks_reconnect_debt_evicted.fetch_add(
            1, std::memory_order_relaxed);
    }
    CGetBlocksServedInvReconnectDebtEntry& e = g_reconnectDebt.m[addr];
    e.nDebtItems = nDebtItems;
    e.nDebtStreak = nStreak;
    e.nLastSeenUs = nNowUs;
    ibdmetrics::Get().getblocks_reconnect_debt_entries.store(
        (int64_t)g_reconnectDebt.m.size(), std::memory_order_relaxed);
}

void GetBlocksServedInvReconnectPrime(
    CNode::CGetBlocksServedInvState& state, const CNetAddr& addr,
    int64_t nNowUs, bool& fPrimed)
{
    fPrimed = false;
    if (!GetBlocksServedInvZeroEnabled())
        return;
    const GetBlocksServedInvZeroConfig& cfg = GetBlocksServedInvConfig();
    LOCK(g_reconnectDebt.mtx);
    {
        for (auto it = g_reconnectDebt.m.begin();
             it != g_reconnectDebt.m.end();)
        {
            if (nNowUs - it->second.nLastSeenUs >
                GETBLOCKS_SERVED_INV_RECONNECT_DEBT_TTL_US)
                it = g_reconnectDebt.m.erase(it);
            else
                ++it;
        }
    }
    auto it = g_reconnectDebt.m.find(addr);
    if (it == g_reconnectDebt.m.end())
    {
        ibdmetrics::Get().getblocks_reconnect_debt_entries.store(
            (int64_t)g_reconnectDebt.m.size(), std::memory_order_relaxed);
        return;
    }
    // Bootstrap safety: never start suppressed.  Prime items toward MIN_ITEMS
    // and set the re-entry history marker so re-qualification is FASTER, but
    // stamp a FRESH window: GRACE must elapse (and, on this connection, the
    // peer must re-demonstrate zero consumption) before suppression can fire,
    // so the first INV -> getdata -> block round trip is always granted.
    state.nGbServedInvWindowStartUs = nNowUs;
    state.nGbServedInvItems =
        std::min<uint64_t>(it->second.nDebtItems, cfg.nMinItems);
    state.fGbPriorZeroConsume = true;
    state.fGbSuppressInv = false;
    state.nGbGetDataMatches = 0;
    state.nGbZeroConsumeStreak = 0;
    fPrimed = true;
    ibdmetrics::Get().getblocks_reconnect_debt_transferred.fetch_add(
        1, std::memory_order_relaxed);
}

void GetBlocksServedInvReconnectClearedByConsumption(const CNetAddr& addr,
                                                     int64_t nNowUs)
{
    (void)nNowUs;
    if (!GetBlocksServedInvZeroEnabled())
        return;
    LOCK(g_reconnectDebt.mtx);
    auto it = g_reconnectDebt.m.find(addr);
    if (it == g_reconnectDebt.m.end())
        return;
    g_reconnectDebt.m.erase(it);
    ibdmetrics::Get().getblocks_reconnect_debt_entries.store(
        (int64_t)g_reconnectDebt.m.size(), std::memory_order_relaxed);
    ibdmetrics::Get().getblocks_reconnect_debt_cleared_by_consumption
        .fetch_add(1, std::memory_order_relaxed);
}

size_t GetBlocksServedInvReconnectSize()
{
    LOCK(g_reconnectDebt.mtx);
    return g_reconnectDebt.m.size();
}

void GetBlocksServedInvReconnectClearAll()
{
    LOCK(g_reconnectDebt.mtx);
    g_reconnectDebt.m.clear();
    ibdmetrics::Get().getblocks_reconnect_debt_entries.store(
        0, std::memory_order_relaxed);
}

//
// P2P user-agent ban filter.
//
// Peers whose slash-delimited P2P subver, AFTER stripping the surrounding slashes,
// EXACTLY matches (case-sensitive) one of the banned inner strings are refused on
// that single connection (clean disconnect of this peer only: no misbehave score,
// no IP ban). Covers inbound and outbound connections alike because both arrive
// through the "version" message. This has NO effect on consensus or block processing.
//

// Static diagnostic counter: rejections performed by this filter.
static int64_t g_rejectedUABanCount = 0;

// Strip one leading and one trailing '/' from a slash-delimited subversion,
// e.g. "/Innovai:5.1.0/" -> "Innovai:5.1.0". Interior '/' are left untouched so the
// later comparison stays exact; nothing here performs partial/substring matching.
static std::string StripSlashSubver(const std::string& subver)
{
    std::string out = subver;
    if (out.size() >= 1 && out[0] == '/')
        out.erase(0, 1);
    if (out.size() >= 1 && out[out.size() - 1] == '/')
        out.erase(out.size() - 1, 1);
    return out;
}

// Resolve the enforced banned user-agent set. Combines the three hardcoded defaults
// with every exact value supplied via the repeatable -banuseragent option. Resolved
// once per process into a function-local static; the option is re-read fresh on each
// startup because mapMultiArgs is rebuilt at every launch.
static const std::set<std::string>& BannedUserAgents()
{
    static std::set<std::string> banned;
    static bool initialized = false;
    if (!initialized)
    {
        initialized = true;
        // No hardcoded defaults.  The former set {Innovai:5.1.0,
        // Innovai:5.0.0.8, Innovai:5.0.0.6} was added because those clients
        // advertised a chain far ahead of ours.  An advertised height is not
        // evidence of misbehaviour, it cannot be validated before the handshake
        // completes, and banning on it shrinks the very peer pool IBD needs.
        // Consensus is unaffected: every block still passes PoW/PoS, header and
        // block validation independently of the peer's user-agent.
        // Only an explicit operator policy survives, via -banuseragent.
        const std::vector<std::string>& extra = mapMultiArgs["-banuseragent"];
        for (size_t i = 0; i < extra.size(); ++i)
            banned.insert(extra[i]);
    }
    return banned;
}

// Startup diagnostic: report how many user-agent entries are enforced.
void LogEnforcedUABanFilterCount()
{
    const std::set<std::string>& banned = BannedUserAgents();
    printf("banuseragent: enforcing %u banned user-agent entr%s\n",
           (unsigned)banned.size(), banned.size() == 1 ? "y" : "ies");
}

// Null-block guard (receive side): strict identifier of the default-constructed
// CBlock wire shape a peer ships when its own disk read fails
// (hashPrevBlock==0 and no transactions).  Deliberately strict so any other
// malformed block keeps the ordinary CheckBlock/DoS treatment.
bool IsBlockWireNullShape(const CBlock& block)
{
    return block.hashPrevBlock == 0 && block.vtx.empty();
}

// ---------------------------------------------------------------------------
// V2-authoritative P2P serving (Block Index V2 by value).
//
// When the node boots through the authoritative BI-V2 startup, the legacy RAM
// mapBlockIndex is deliberately empty (historical residency O(0)), so the
// reference getblocks / getheaders / getdata->block serving paths would resolve
// every locator to -1 and serve nothing. These handlers resolve a received
// locator against the ACTIVE chain via the BlockIndexManager and walk it BY
// HEIGHT, so P2P block serving never repopulates mapBlockIndex and never
// materializes historical CBlockIndex (RAM stays bounded). Consensus is
// untouched: only the serving-side read path changes.
//
// All helpers are called with cs_main held (the enclosing handlers already hold
// it), matching the legacy serving paths.
// ---------------------------------------------------------------------------

// V2 by-value equivalent of the legacy CBlockLocator::GetBlockIndex() walk
// (main.h): the FIRST locator hash (priority order) that is on our ACTIVE
// chain, or found=false when nothing is active.
static bool AuthoritativeResolveLocator(const CBlockLocator& locator,
                                        BlockIndexSnapshot* out)
{
    const uint64_t nStartUs = blockacctrace::NowUs();
    uint64_t nLookups = 0;
    for (const uint256& h : locator.GetHashesVector())
    {
        BlockIndexSnapshot s;
        ++nLookups;
        if (GetBlockIndexManager().LookupByHash(h, &s, NULL) ==
                BLOCK_INDEX_MANAGER_OK && s.found && s.fInMainChain)
        {
            *out = s;
            blockacctrace::NoteSite(blockacctrace::SITE_RESOLVE_LOCATOR, nLookups, 0,
                                    blockacctrace::NowUs() - nStartUs);
            return true;
        }
    }
    blockacctrace::NoteSite(blockacctrace::SITE_RESOLVE_LOCATOR, nLookups, 0,
                            blockacctrace::NowUs() - nStartUs);
    return false;
}

// Authoritative getblocks serving. Mirrors the legacy getblocks handler but
// walks the active chain BY HEIGHT. Returns the legacy handler's "handled"
// value so the caller returns true (message consumed).
static bool AuthoritativeServeGetBlocks(CNode* pfrom,
                                        const CBlockLocator& locator,
                                        const uint256& hashStop)
{
    BlockIndexManager& mgr = GetBlockIndexManager();
    std::string e;

    BlockIndexSnapshot locatorSnap;
    const bool haveLocator = AuthoritativeResolveLocator(locator, &locatorSnap);
    const int nResolvedHeight = haveLocator ? locatorSnap.height : -1;

    BlockIndexSnapshot tip;
    uint256 hashChainTip;
    int nTipHeight = -1;
    if (mgr.GetTip(&tip, &e) == BLOCK_INDEX_MANAGER_OK)
    {
        hashChainTip = tip.hash;
        nTipHeight = tip.height;
    }

    BlockIndexSnapshot stopSnap;
    bool haveStop = false;
    if (mgr.LookupByHash(hashStop, &stopSnap, NULL) == BLOCK_INDEX_MANAGER_OK
        && stopSnap.found && stopSnap.fInMainChain)
    {
        haveStop = true;
    }
    const int nStopHeight = haveStop ? stopSnap.height : -1;

    CGetBlocksRequestInfo request;
    uint256 hashLocatorTail;
    locator.GetHashes(request.hashLocatorTip, hashLocatorTail);
    request.nResolvedHeight = nResolvedHeight;
    request.hashStop = hashStop;
    request.nStopHeight = nStopHeight;
    request.hashChainTip = hashChainTip;
    request.nRequestTimeMillis = GetTimeMillis();

    const bool fHaveFirst = haveLocator && (nResolvedHeight + 1 <= nTipHeight);
    int nPredictedMainItems = fHaveFirst
        ? std::min(1000, std::max(0, nTipHeight - nResolvedHeight)) : 0;
    bool fPredictedTipInventory = false;
    if (haveStop && nStopHeight > nResolvedHeight
        && nStopHeight - nResolvedHeight <= 1000)
    {
        nPredictedMainItems = std::max(0, nStopHeight - nResolvedHeight - 1);
        fPredictedTipInventory = (hashStop != hashChainTip)
            && (stopSnap.nTime + nStakeMinAge > tip.nTime);
    }
    if (fHaveFirst)
    {
        BlockIndexSnapshot first;
        if (mgr.GetActiveByHeight(nResolvedHeight + 1, &first, NULL)
                == BLOCK_INDEX_MANAGER_OK && first.found)
        {
            request.hashPredictedFirst = first.hash;
            if (nPredictedMainItems > 0)
            {
                BlockIndexSnapshot last;
                if (mgr.GetActiveByHeight(nResolvedHeight + nPredictedMainItems,
                                          &last, NULL) == BLOCK_INDEX_MANAGER_OK
                    && last.found)
                {
                    request.hashPredictedLast = last.hash;
                }
            }
        }
    }
    if (fPredictedTipInventory)
    {
        if (nPredictedMainItems == 0)
            request.hashPredictedFirst = hashChainTip;
        request.hashPredictedLast = hashChainTip;
    }
    request.nPredictedResponseCount =
        nPredictedMainItems + (fPredictedTipInventory ? 1 : 0);

    const bool fStrictInbound = pfrom->fInbound && !pfrom->fWhitelisted;
    const bool fDiagnostic = BlockRequestTraceEnabled()
        || GetBoolArg("-getblocksdiag", false);
    CGetBlocksServerDecision decision =
        pfrom->getBlocksServer.Evaluate(request, fStrictInbound);
    const bool fRepeatedRange = !decision.fProgress
        && (decision.fIdenticalRequest || decision.fSameResponse);
    const uint64_t nAbuseCount = std::max<uint64_t>(
        pfrom->getBlocksServer.nConsecutiveNonProgressingRequests,
        pfrom->getBlocksServer.nRequestsRateLimited);
    const bool fLogAbuse = fDiagnostic
        || (BlockRequestTraceEnabled()
            && ShouldLogGetBlocksAbuse(nAbuseCount));

    if (fDiagnostic)
        LogGetBlocksServerEvent("GETBLOCKS_REQUEST", pfrom, request, NULL,
                                decision);
    if (fRepeatedRange && fLogAbuse)
        LogGetBlocksServerEvent("GETBLOCKS_REPEAT", pfrom, request, NULL,
                                decision);

    if (decision.fPenalize)
        pfrom->Misbehaving(decision.nPenalty);

    if (decision.action != GETBLOCKS_SERVER_ALLOW)
    {
        if (decision.action == GETBLOCKS_SERVER_RATE_LIMIT)
            ibdforensic::CountGetBlocksRateLimitInbound();
        if (decision.action == GETBLOCKS_SERVER_SUPPRESS && fLogAbuse)
            LogGetBlocksServerEvent("GETBLOCKS_SUPPRESS", pfrom, request, NULL,
                                    decision);
        else if (decision.action == GETBLOCKS_SERVER_RATE_LIMIT && fLogAbuse)
            LogGetBlocksServerEvent("GETBLOCKS_RATE_LIMIT", pfrom, request,
                                    NULL, decision);
        else if (decision.action == GETBLOCKS_SERVER_DISCONNECT)
        {
            LogGetBlocksServerEvent("GETBLOCKS_DISCONNECT", pfrom, request,
                                    NULL, decision);
            pfrom->fDisconnect = true;
        }
        return true;
    }

    // Zero-consumption served-inv suppression (only when
    // -getblocksservedinvzero is enabled): mirror of the legacy path.
    if (GetBlocksServedInvZeroEnabled())
    {
        if (!pfrom->getBlocksServedInv.fGbHaveWindow)
        {
            bool fPrimed = false;
            GetBlocksServedInvReconnectPrime(
                pfrom->getBlocksServedInv,
                static_cast<const CNetAddr&>(pfrom->addr),
                GetTimeMicros(), fPrimed);
        }
        GetBlocksServedInvDecision servedInvDecision =
            GetBlocksServedInvEvaluate(
                pfrom->getBlocksServedInv, request, fStrictInbound,
                GetTimeMicros(), request.nPredictedResponseCount);
        if (servedInvDecision.fSuppress)
        {
            CNode::CGetBlocksServedInvState& servedInv =
                pfrom->getBlocksServedInv;
            servedInv.nGbZeroConsumeStreak++;
            servedInv.fGbSuppressInv = true;
            servedInv.fGbPriorZeroConsume = true;
            ibdmetrics::Get().getblocks_suppressed_inv_replies.fetch_add(
                1, std::memory_order_relaxed);
            ibdmetrics::Get().getblocks_suppressed_inv_items.fetch_add(
                servedInvDecision.nItemsAvoided, std::memory_order_relaxed);
            ibdmetrics::Get().getblocks_suppressed_inv_bytes_avoided.fetch_add(
                servedInvDecision.nBytesAvoided, std::memory_order_relaxed);
            return true;
        }
        if (servedInvDecision.fQualify)
            pfrom->getBlocksServedInv.nGbZeroConsumeStreak++;
    }

    // Build the inv reply by walking the ACTIVE chain by height from the
    // locator fork forward (legacy: pindex=pindexLocator->pnext; pindex=pnext).
    CGetBlocksResponseInfo response;
    int nLimit = 1000;
    if (fDebugNet)
        printf("getblocks %d to %s limit %d\n", nResolvedHeight,
               hashStop.ToString().substr(0,20).c_str(), nLimit);
    if (haveLocator)
    {
        for (int h = nResolvedHeight + 1; h <= nTipHeight; ++h)
        {
            BlockIndexSnapshot s;
            if (mgr.GetActiveByHeight(h, &s, NULL) != BLOCK_INDEX_MANAGER_OK
                || !s.found)
                break;
            const uint256 hashBlock = s.hash;
            if (hashBlock == hashStop)
            {
                if (hashStop != hashChainTip
                    && s.nTime + nStakeMinAge > tip.nTime
                    && pfrom->PushGetBlocksInventory(
                        CInv(MSG_BLOCK, hashChainTip)))
                {
                    response.Add(hashChainTip, nTipHeight);
                    GetBlocksServedInvRecordItem(pfrom->getBlocksServedInv,
                                                 GetTimeMicros());
                }
                break;
            }
            if (pfrom->PushGetBlocksInventory(CInv(MSG_BLOCK, hashBlock)))
            {
                response.Add(hashBlock, s.height);
                GetBlocksServedInvRecordItem(pfrom->getBlocksServedInv,
                                             GetTimeMicros());
            }
            if (--nLimit <= 0)
            {
                pfrom->hashContinue = hashBlock;
                break;
            }
        }
    }

    pfrom->getBlocksServer.RecordResponse(request, response);
    GetBlocksServedInvRecordResponse(pfrom->getBlocksServedInv, response,
                                     request.hashChainTip, GetTimeMicros());
    if (fDiagnostic || (fRepeatedRange && fLogAbuse))
        LogGetBlocksServerEvent("GETBLOCKS_RESPONSE", pfrom, request,
                                &response, decision);
    return true;
}

// Authoritative getheaders serving. Mirrors the legacy getheaders handler
// (locator fork -> walk -> headers vector) but resolves the fork and walks the
// active chain BY HEIGHT, reading each header from disk via its by-value
// (nFile,nBlockPos). Keeping the same served-header dedup posture so repeated
// identical requests under an unchanged tip still collapse.
static bool AuthoritativeServeGetHeaders(CNode* pfrom,
                                         const CBlockLocator& locator,
                                         const uint256& hashStop)
{
    BlockIndexManager& mgr = GetBlockIndexManager();
    std::string e;

    BlockIndexSnapshot tip;
    uint256 hashTip;
    int nTipHeight = -1;
    if (mgr.GetTip(&tip, &e) == BLOCK_INDEX_MANAGER_OK)
    {
        hashTip = tip.hash;
        nTipHeight = tip.height;
    }

    const bool fHeadersDedupActive = HeadersServedDedupEnabled();
    uint256 headersDedupFp;
    if (fHeadersDedupActive)
        headersDedupFp = HeaderServedDedupFingerprint(locator, hashStop,
                                                      hashTip);

    // Resolve the fork: for a null locator, return the hashStop block itself
    // (legacy); otherwise the last locator hash we have on the active chain.
    BlockIndexSnapshot fork;
    bool haveFork = false;
    if (locator.Size() == 0)
    {
        if (mgr.LookupByHash(hashStop, &fork, NULL) == BLOCK_INDEX_MANAGER_OK
            && fork.found)
            haveFork = true;
    }
    else
    {
        haveFork = AuthoritativeResolveLocator(locator, &fork);
    }
    if (!haveFork)
        return true; // nothing to serve (legacy: no fork in main chain)

    if (fHeadersDedupActive)
    {
        uint32_t nPrevRepeat = 0;
        uint32_t nPrevCount = 0;
        uint64_t nPrevBytes = 0;
        int64_t nPrevUs = 0;
        bool fSuppress = false;
        {
            LOCK(pfrom->cs_mapHeadersServedDedup);
            std::map<uint256, CNode::CHeadersServedDedupEntry>::const_iterator
                itDedup = pfrom->mapHeadersServedDedup.find(headersDedupFp);
            if (itDedup != pfrom->mapHeadersServedDedup.end()
                && HeaderServedDedupEntryFresh(itDedup->second,
                                               GetTimeMicros()))
            {
                fSuppress = true;
                nPrevRepeat = itDedup->second.nRepeat;
                nPrevCount = itDedup->second.nHeadersCount;
                nPrevBytes = itDedup->second.nBytes;
                nPrevUs = itDedup->second.nServedUs;
            }
        }
        if (fSuppress)
        {
            if (BlockRequestTraceEnabled())
                printf("GETHEADERS_DEDUP: peer=%s fp=%s repeat=%u age=%lld "
                       "suppressed_count=%u suppressed_bytes=%llu\n",
                       pfrom->addr.ToString().c_str(),
                       headersDedupFp.ToString().substr(0, 16).c_str(),
                       (unsigned int)(nPrevRepeat + 1),
                       (long long)((GetTimeMicros() - nPrevUs) / 1000),
                       nPrevCount,
                       (unsigned long long)nPrevBytes);
            return true;
        }
    }

    std::vector<CBlock> vHeaders;
    int nLimit = 2000;
    BlockIndexSnapshot firstSent;
    bool haveFirstSent = false;
    BlockIndexSnapshot lastSent;
    bool haveLastSent = false;

    const int startH = fork.height + 1;
    const uint64_t nSiteStartUs = blockacctrace::NowUs();
    uint64_t nSiteHeights = 0;
    for (int h = startH; h <= nTipHeight; ++h)
    {
        BlockIndexSnapshot s;
        if (mgr.GetActiveByHeight(h, &s, NULL) != BLOCK_INDEX_MANAGER_OK
            || !s.found)
            break;
        ++nSiteHeights;

        // Read header-only (SER_BLOCKHEADERONLY): vtx stays empty, so the
        // serialized "headers" wire payload matches the legacy CBlockIndex::
        // GetBlockHeader() exactly.
        CBlock header;
        if (!header.ReadFromDisk(s.nFile, s.nBlockPos, false))
            break;
        if (!haveFirstSent) { firstSent = s; haveFirstSent = true; }
        lastSent = s; haveLastSent = true;
        vHeaders.push_back(header);
        if (--nLimit <= 0 || s.hash == hashStop)
            break;
    }
    blockacctrace::NoteSite(blockacctrace::SITE_SERVE_GETHEADERS, nSiteHeights, 0,
                            blockacctrace::NowUs() - nSiteStartUs);

    unsigned int nHeadersBytes = ::GetSerializeSize(vHeaders, SER_NETWORK,
                                                    PROTOCOL_VERSION);
    if (fHeadersDedupActive)
    {
        LOCK(pfrom->cs_mapHeadersServedDedup);
        HeaderServedDedupUpsert(pfrom->mapHeadersServedDedup, headersDedupFp,
                                GetTimeMicros(), (uint32_t)vHeaders.size(),
                                nHeadersBytes);
    }
    if (BlockRequestTraceEnabled())
    {
        printf("GETHEADERS_SEND: peer=%s headers=%zu bytes=%u first_hash=%s "
               "first_height=%d last_hash=%s last_height=%d fork_height=%d "
               "hashStop=%s\n",
               pfrom->addr.ToString().c_str(), vHeaders.size(), nHeadersBytes,
               haveFirstSent ? firstSent.hash.ToString().c_str() : "none",
               haveFirstSent ? firstSent.height : -1,
               haveLastSent ? lastSent.hash.ToString().c_str() : "none",
               haveLastSent ? lastSent.height : -1,
               fork.height, hashStop.ToString().c_str());
    }

    pfrom->fNextHeadersResponsePriority = true;
    pfrom->PushMessage("headers", vHeaders);
    return true;
}

bool static ProcessMessage(CNode* pfrom, string strCommand, CDataStream& vRecv, int64_t nTimeReceived)
{
    // C5: minimum seconds between getblocks "CONTINUE" refills on the IBD block-download
    // path. This is pure pacing, NOT a safety mechanism: safety lives in fPipelineDrained
    // (a CONTINUE is only sent once the pipeline is genuinely empty: setBlocksInFlight<=1 &&
    // getBlocksIndex.empty()), the single-flight getblocks queue, and the server-side
    // RepeatCooldownMillis exponential backoff. 1,578,291 of 1,618,981 pipeline-drained
    // checks were gated only by this 10s cooldown (97.5%) => it was the binding receive
    // limiter, capping sustain at ~batch(1000)/10s. Lowering to 2s lets a drained pipeline
    // refill ~2s after drain without exceeding the inflight budget (bounded by the
    // pipeline-drained gate). Revert to 10 restores prior pacing.
    static const int64_t GETBLOCKS_CONTINUE_COOLDOWN_SECONDS = 2;
    RandAddSeedPerfmon();
    if (fDebugNet)
        printf("received: %s (%" PRIszu" bytes)\n", strCommand.c_str(), vRecv.size());
    if (mapArgs.count("-dropmessagestest") && GetRand(atoi(mapArgs["-dropmessagestest"])) == 0)
    {
        printf("dropmessagestest DROPPING RECV MESSAGE\n");
        return true;
    }    if (strCommand == "version")
    {
        // Each connection can only send one version message
        if (pfrom->nVersion != 0)
        {
            pfrom->Misbehaving(1);
            return false;
        }

        int64_t nTime;
        CAddress addrMe;
        CAddress addrFrom;
        uint64_t nNonce = 1;
        vRecv >> pfrom->nVersion >> pfrom->nServices >> nTime >> addrMe;

        // Old Node Versioning with Block Height Code
        bool oldVersion = false;

        if (pfrom->nVersion < MIN_PEER_PROTO_VERSION)
            oldVersion = true;

        /*
        if (pfrom->nVersion < PROTO_VERSION)
        {
            // disconnect from peers older than this proto version
            printf("partner %s using obsolete version %i; disconnecting\n", pfrom->addr.ToString().c_str(), pfrom->nVersion);
            pfrom->fDisconnect = true;
            return false;
        }*/

        if (pfrom->nVersion == 10300)
            pfrom->nVersion = 300;
        if (!vRecv.empty())
            vRecv >> addrFrom >> nNonce;
        if (!vRecv.empty())
        {
            vRecv >> pfrom->strSubVer;
            if (pfrom->strSubVer.size() > 256)
                pfrom->strSubVer.resize(256);
        }

        // Strict P2P protocol-version allowlist (replaces the retired user-agent
        // ban filter as the handshake gate; subversion matching is intentionally
        // NOT a policy signal here). Applies to inbound and outbound alike: the
        // peer's announced nVersion must equal an allowlisted value before verack
        // and before any getheaders/getblocks/getdata request is generated.
        // Graceful close (fDisconnect), no Misbehaving, no Ban, no addrman entry.
        // Subversion is only carried on the one-line log; never compared.
        if (!IsAllowedPeerProtocolVersion(pfrom->nVersion))
        {
            printf("%s dir=%s nVersion=%d subver=%s allowed=43950,50505\n",
                   "PEER_PROTOCOL_BLOCKED",
                   pfrom->fInbound ? "in" : "out",
                   pfrom->nVersion,
                   pfrom->strSubVer.c_str());
            pfrom->fDisconnect = true;
            return false;
        }

        if (!vRecv.empty())
        {
            vRecv >> pfrom->nChainHeight;
            pfrom->UpdateBestKnownBlock(pfrom->nChainHeight, uint256(0));
        }

        // P2P user-agent ban filter: strip surrounding slashes then compare EXACTLY
        // (case-sensitive, whole string) against the enforced banned set. On a match,
        // refuse THIS connection only (pfrom->fDisconnect clean close) - no misbehave
        // score, no IP ban. Covers inbound and outbound peers via the version message.
        {
            const std::string innerUA = StripSlashSubver(pfrom->strSubVer);
            if (BannedUserAgents().count(innerUA))
            {
                g_rejectedUABanCount++;
                printf("banuseragent: rejecting peer %s, subver=\"%s\" (inner=\"%s\"), rejected_ua_total=%lld\n",
                       pfrom->addr.ToString().c_str(), pfrom->strSubVer.c_str(),
                       innerUA.c_str(), (long long)g_rejectedUABanCount);
                pfrom->fDisconnect = true;
                return false;
            }
        }

        // Disconnect if the peer's subversion is < /Innovai:3.3.9.14/
        // Leaving this out for now until new update is out for a bit
        // if (pfrom->strSubVer != "/Innovai:3.3.9.14/")
        //     oldVersion = true;

        // print the current pfrom->strSubVer
        printf("ProcessMessage(): peer=%s using SubVer=%s, oldVersion=%s\n", pfrom->addr.ToString().c_str(), pfrom->strSubVer.c_str(), oldVersion ? "true" : "false");

        if (oldVersion == true)
        {
          printf("Partner %s using obsolete version %i; DISCONNECTING\n", pfrom->addr.ToString().c_str(), pfrom->nVersion);
          pfrom->fDisconnect = true;
          if (pfrom->fColLateralMaster)
              printf("Masternode hosting node version was obsolete. This masternode should be removed from the list\n");
          return false;
        }

        // if (pfrom->nSendBytes >= 1000000) // New arg flag per peer 1MB 1000000 bytes
        // {
        //     printf("data sent by peer = %i, disconnecting\n", pfrom->nSendBytes);
        //     printf("disconnecting node from max outbound per peer target: %s\n", pfrom->addr.ToString().c_str());
        //     pfrom->fDisconnect = true;
        //     return false;
        // }

        if (pfrom->fInbound && addrMe.IsRoutable())
        {
            pfrom->addrLocal = addrMe;
            SeenLocal(addrMe);
        }

        // Disconnect if we connected to ourself
        if (nNonce == nLocalHostNonce && nNonce > 1)
        {
            printf("connected to self at %s, disconnecting\n", pfrom->addr.ToString().c_str());
            pfrom->fDisconnect = true;
            return true;
        }

        // record my external IP reported by peer
        if (addrFrom.IsRoutable() && addrMe.IsRoutable())
            addrSeenByPeer = addrMe;


        pfrom->fClient = !(pfrom->nServices & NODE_NETWORK);

        if (GetBoolArg("-synctime", true))
            AddTimeData(pfrom->addr, nTime);

        // Change version
        pfrom->PushMessage("verack");
        // Send-stream version flips to the negotiated value: the allowlist
        // guarantees nVersion is exactly 43950 or 50505, so clamp against the
        // master handshake version (50505), not the retired wire PROTOCOL_VERSION
        // (50000) — clamping to 50000 would silently downgrade an allowed
        // master-version peer's send stream below the negotiated handshake.
        pfrom->ssSend.SetVersion(min(pfrom->nVersion, P2P_HANDSHAKE_VERSION));

        if (!pfrom->fInbound)
        {
            // Advertise our address
            if (!fNoListen && !IsInitialBlockDownload())
            {
                CAddress addr = GetLocalAddress(&pfrom->addr);
                if (addr.IsRoutable())
                    pfrom->PushAddress(addr);
            }

            // Get recent addresses
            if (pfrom->fOneShot || pfrom->nVersion >= CADDR_TIME_VERSION || addrman.size() < 1000)
            {
                pfrom->PushMessage("getaddr");
                pfrom->fGetAddr = true;
            }
            addrman.Good(pfrom->addr);
        } else {
            if (((CNetAddr)pfrom->addr) == (CNetAddr)addrFrom)
            {
                addrman.Add(addrFrom, addrFrom);
                addrman.Good(addrFrom);
            }
        }

        // Ask every node for the collateralnode list straight away
        pfrom->PushMessage("iseg", CTxIn());

        // Full nodes use the historical getblocks/inv path. Header-first
        // synchronization is reserved for SPV mode, where headers are indexed.
        if (!fSPVMode && !IbdHeaderSchedulerSelectActive() &&
            !pfrom->fClient && !pfrom->fOneShot &&
            (pfrom->nBestKnownHeight < 0 ||
             pfrom->nBestKnownHeight > (nBestHeight - 144)) &&
            IsBlockSyncPeerVersion(pfrom->nVersion))
        {
            pfrom->PushGetBlocks(
                pindexBest, uint256(0), ibdmetrics::GETBLOCKS_SOURCE_VERSION);
        }

        // Relay alerts
        {
            LOCK(cs_mapAlerts);
            for (PAIRTYPE(const uint256, CAlert)& item : mapAlerts)
                item.second.RelayTo(pfrom);
        }

        // Relay sync-checkpoint
        {
            LOCK(Checkpoints::cs_hashSyncCheckpoint);
            if (!Checkpoints::checkpointMessage.IsNull())
                Checkpoints::checkpointMessage.RelayTo(pfrom);
        }

        pfrom->fSuccessfullyConnected = true;
        pfrom->fRelayTxes = true;

        printf("receive version message: version %d, blocks=%d, us=%s, them=%s, peer=%s\n", pfrom->nVersion, pfrom->nChainHeight, addrMe.ToString().c_str(), addrFrom.ToString().c_str(), pfrom->addr.ToString().c_str());

        cPeerBlockCounts.input(pfrom->nBestKnownHeight >= 0 ? pfrom->nBestKnownHeight : pfrom->nChainHeight);

        // ppcoin: ask for pending sync-checkpoint if any
        if (!IsInitialBlockDownload())
            Checkpoints::AskForPendingSyncCheckpoint(pfrom);
    }


    else if (pfrom->nVersion == 0)
    {
        // Must have a version message before anything else, as it is sent as soon as the socket opens
        pfrom->Misbehaving(1);
        if (fDebug) printf("net: received an out-of-sequence %s from peer at %s\n", strCommand.c_str(), pfrom->addr.ToString().c_str());
        if (pfrom->nMisbehavior > 10 || pfrom->nTimeConnected < GetTime() - 10)
            pfrom->fDisconnect = true; // Disconnect them so we can reconnect and try for another version message
        return false;
    }


    else if (strCommand == "verack")
    {
        // Outbound-path counterpart of the inbound strict allowlist: when we are
        // the connecting side, the peer's nVersion only becomes visible here on
        // the verack reply — re-check the allowlist before verack-driven actions
        // (sendheaders/getheaders/getblocks) and before pfrom->ssSend is flipped
        // to the peer's version. Same graceful fDisconnect close; no Misbehaving,
        // no Ban. Inbound connections already exited in the "version" handler.
        if (!IsAllowedPeerProtocolVersion(pfrom->nVersion))
        {
            printf("%s dir=%s nVersion=%d subver=%s allowed=43950,50505\n",
                   "PEER_PROTOCOL_BLOCKED",
                   pfrom->fInbound ? "in" : "out",
                   pfrom->nVersion,
                   pfrom->strSubVer.c_str());
            pfrom->fDisconnect = true;
            return false;
        }

        pfrom->SetRecvVersion(min(pfrom->nVersion, P2P_HANDSHAKE_VERSION));
        printf("net: received verack from peer version %d (recvVersion: %d) at %s\n", pfrom->nVersion, pfrom->nRecvVersion, pfrom->addr.ToString().c_str());

        if (fSPVMode)
        {
            pfrom->PushMessage("sendheaders");
            printf("SPV: Requesting headers from peer %s\n", pfrom->addr.ToString().c_str());
            pfrom->PushGetHeaders(CBlockLocator(pindexBest), uint256(0), "spv-request");
        }
        else if (IbdHeadersControlPlaneEnabled())
        {
            CBlockLocator observerLocator;
            bool requestObserver = false;
            { LOCK(cs_main); requestObserver = PrepareIbdHeadersObserverRequest(pfrom, observerLocator); }
            if (requestObserver)
                pfrom->PushGetHeaders(observerLocator, uint256(0), "ibd-observe-initial");
        }
    }


    else if (strCommand == "sendheaders")
    {
        LOCK(cs_main);
        pfrom->fPreferHeaders = true;
        if (fDebug)
            printf("peer=%s enabled headers-first announcements\n", pfrom->addr.ToString().c_str());
    }


    else if (strCommand == "addr")
    {
        vector<CAddress> vAddr;
        vRecv >> vAddr;

        // Don't want addr from older versions unless seeding
        if (pfrom->nVersion < CADDR_TIME_VERSION && addrman.size() > 1000)
            return true;
        if (vAddr.size() > 1000)
        {
            pfrom->Misbehaving(20);
            return error("message addr size() = %" PRIszu"", vAddr.size());
        }

        // Store the new addresses
        vector<CAddress> vAddrOk;
        int64_t nNow = GetAdjustedTime();
        int64_t nSince = nNow - 10 * 60;
        for (CAddress& addr : vAddr)
        {
            if (fShutdown)
                return true;
            if (addr.nTime <= 100000000 || addr.nTime > nNow + 10 * 60)
                addr.nTime = nNow - 5 * 24 * 60 * 60;
            pfrom->AddAddressKnown(addr);
            bool fReachable = IsReachable(addr);
            if (addr.nTime > nSince && !pfrom->fGetAddr && vAddr.size() <= 10 && addr.IsRoutable())
            {
                // Relay to a limited number of other nodes
                {
                    LOCK(cs_vNodes);
                    // Use deterministic randomness to send to the same nodes for 24 hours
                    // at a time so the setAddrKnowns of the chosen nodes prevent repeats
                    static uint256 hashSalt;
                    if (hashSalt == 0)
                        hashSalt = GetRandHash();
                    uint64_t hashAddr = addr.GetHash();
                    uint256 hashRand = hashSalt ^ (hashAddr<<32) ^ ((GetTime()+hashAddr)/(24*60*60));
                    hashRand = Hash(BEGIN(hashRand), END(hashRand));
                    multimap<uint256, CNode*> mapMix;
                    for (CNode* pnode : vNodes)
                    {
                        if (pnode->nVersion < CADDR_TIME_VERSION)
                            continue;
                        unsigned int nPointer;
                        memcpy(&nPointer, &pnode, sizeof(nPointer));
                        uint256 hashKey = hashRand ^ nPointer;
                        hashKey = Hash(BEGIN(hashKey), END(hashKey));
                        mapMix.insert(make_pair(hashKey, pnode));
                    }
                    int nRelayNodes = fReachable ? 2 : 1; // limited relaying of addresses outside our network(s)
                    for (multimap<uint256, CNode*>::iterator mi = mapMix.begin(); mi != mapMix.end() && nRelayNodes-- > 0; ++mi)
                        ((*mi).second)->PushAddress(addr);
                }
            }
            // Do not store addresses outside our network
            if (fReachable)
                vAddrOk.push_back(addr);
        }
        addrman.Add(vAddrOk, pfrom->addr, 2 * 60 * 60);
        if (vAddr.size() < 1000)
            pfrom->fGetAddr = false;
        if (pfrom->fOneShot) {
            printf("DEBUG-DISCONNECT fOneShot peer=%s\n", pfrom->addr.ToString().c_str());
            pfrom->fDisconnect = true;
        }
    }

    else if (strCommand == "inv")
    {
        vector<CInv> vInv;
        vRecv >> vInv;
        if (vInv.size() > MAX_INV_SZ)
        {
            pfrom->Misbehaving(20);
            return error("message inv size() = %" PRIszu"", vInv.size());
        }

        if (!pfrom->fWhitelisted)
        {
            int64_t nNow = GetTime();
            if (nNow - pfrom->nInvWindowStart >= (int64_t)INV_RATE_LIMIT_WINDOW)
            {
                pfrom->nInvCount = 0;
                pfrom->nInvWindowStart = nNow;
            }
            pfrom->nInvCount += vInv.size();

            bool fSyncing = IsInitialBlockDownload() ||
                            (pindexBest != NULL && pindexBest->GetBlockTime() < GetTime() - 300);
            if (pfrom->nInvCount > INV_RATE_LIMIT_ITEMS && !fSyncing)
            {
                pfrom->Misbehaving(25);
                if (fDebug)
                    printf("inv rate limit exceeded: peer=%s count=%" PRIu64" in %" PRId64"s\n",
                           pfrom->addr.ToString().c_str(), pfrom->nInvCount,
                           nNow - pfrom->nInvWindowStart + INV_RATE_LIMIT_WINDOW);
            }
        }

        unsigned int nLastBlock = (unsigned int)(-1);
        int nBlockCount = 0;
        for (unsigned int nInv = 0; nInv < vInv.size(); nInv++) {
            if (vInv[nInv].type == MSG_BLOCK)
                nBlockCount++;
            if (vInv[vInv.size() - 1 - nInv].type == MSG_BLOCK && nLastBlock == (unsigned int)(-1)) {
                nLastBlock = vInv.size() - 1 - nInv;
            }
        }

        if (nBlockCount > 0)
        {
            pfrom->nBlocksReceivedInBatch = 0;
            pfrom->nExpectedBatchSize = nBlockCount;
            pfrom->fPrefetchSent = false;
            if (nLastBlock != (unsigned int)(-1))
                pfrom->hashLastBlockInBatch = vInv[nLastBlock].hash;
            if (fDebug)
                printf("Prefetch: New batch of %d blocks, last=%s\n", nBlockCount,
                       pfrom->hashLastBlockInBatch.ToString().substr(0,20).c_str());
        }

        LOCK(cs_main);
        RecoveryResponseObservation recoveryObservation;
        const bool fObserveRecovery =
            pfrom->HasActiveRecoveryResponseWindow();
        if (fObserveRecovery)
            recoveryObservation.total_inv = vInv.size();
        const bool fGetBlocksResponse =
            pfrom->HasOutstandingGetBlocks();
        int64_t nGetBlocksResponseBlockInv = 0;
        int64_t nGetBlocksResponseUnknown = 0;
        if (fGetBlocksResponse)
        {
            ibdmetrics::Get().getblocks_response_inv_messages.fetch_add(
                1, std::memory_order_relaxed);
            ibdmetrics::RecordZeroLatency(ibdmetrics::ZERO_LATENCY_INV);
        }

        // Any inv message closes the active single-flight cycle.  The cycle is
        // consumed BEFORE the per-inv work so a continuation getblocks pushed
        // inside the loop below queues behind the freed slot instead of
        // joining a backlog behind an already-closed outstanding request.
        // The response counts (nGetBlocksResponseBlockInv/Unknown) below are
        // attributed to this message as "inv while a cycle was active" — the
        // wire protocol carries no request id, so the correlation is
        // heuristic, not exact.
        if (fGetBlocksResponse)
            pfrom->ConsumeGetBlocksResponse();

        // Consume the pending frontier getblocks expectation.  If this inv
        // message is a response to a getblocks that was requested with the
        // current active-tip locator, its first unknown block inv is the IBD
        // frontier candidate and is offered the single-slot admission
        // exemption (see FrontierCandidateCanAdmit).
        const bool fFrontierResponse = pfrom->fFrontierResponsePending;
        if (fFrontierResponse)
        {
            ibdmetrics::Get().frontier_response_consumed.fetch_add(
                1, std::memory_order_relaxed);
            ibdmetrics::FrontierResponsePendingAdd(-1);
        }
        pfrom->fFrontierResponsePending = false;
        bool fFrontierSlotOffered = false;

        // EXPTRACE HOOK: classify the full inv message before per-inv work.
        {
            std::vector<uint256> vBlockHashes;
            vBlockHashes.reserve(nBlockCount);
            for (unsigned int nInv = 0; nInv < vInv.size(); nInv++)
                if (vInv[nInv].type == MSG_BLOCK)
                    vBlockHashes.push_back(vInv[nInv].hash);
            ibdexptrace::NoteInv(
                pfrom->GetId(), nBlockCount, fGetBlocksResponse,
                fFrontierResponse, nBestHeight, pfrom->nBestKnownHeight,
                vBlockHashes, pfrom->hashLastBlockInBatch);
        }

        for (unsigned int nInv = 0; nInv < vInv.size(); nInv++)
        {
            const CInv &inv = vInv[nInv];

            if (fShutdown)
                return true;

            boost::this_thread::interruption_point();
            pfrom->AddInventoryKnown(inv);

            if (inv.type == MSG_BLOCK)
                p2pprop::RecordInvReceived(inv.hash, pfrom->GetId());

            bool fAlreadyHave = AlreadyHave(inv);
            if (fGetBlocksResponse && inv.type == MSG_BLOCK)
                ++nGetBlocksResponseBlockInv;
            if (fObserveRecovery && inv.type == MSG_BLOCK)
            {
                ++recoveryObservation.block_inv;
                if (recoveryObservation.first_block_hash == uint256(0))
                    recoveryObservation.first_block_hash = inv.hash;
                std::map<uint256, CBlockIndex*>::iterator miRecovery =
                    mapBlockIndex.find(inv.hash);
                if (!fAlreadyHave)
                {
                    ++recoveryObservation.unknown_blocks;
                    if (recoveryObservation.first_unknown_block_hash == uint256(0))
                        recoveryObservation.first_unknown_block_hash = inv.hash;
                }
                else if (mapOrphanBlocks.count(inv.hash))
                    ++recoveryObservation.known_orphan_blocks;
                else if (miRecovery != mapBlockIndex.end() &&
                         miRecovery->second->IsInMainChain())
                    ++recoveryObservation.known_active_blocks;
                else if (miRecovery != mapBlockIndex.end())
                    ++recoveryObservation.known_nonactive_indexed_blocks;
                else
                    ++recoveryObservation.unknown_blocks;
            }
            if (inv.type == MSG_BLOCK)
            {
                std::map<uint256, CBlockIndex*>::iterator miKnown = mapBlockIndex.find(inv.hash);
                if (miKnown != mapBlockIndex.end())
                    pfrom->UpdateBestKnownBlock(miKnown->second->nHeight, inv.hash);
            }
            if (fDebugNet)
                printf("  got inventory: %s  %s\n", inv.ToString().c_str(), fAlreadyHave ? "have" : "new");
            if (inv.type == MSG_BLOCK && pindexBest != NULL && pindexBest->GetBlockTime() < GetTime() - 300 && fDebug)
                printf("sync inv: %s %s from %s solicited=%d\n", inv.ToString().c_str(), fAlreadyHave ? "HAVE" : "NEW", pfrom->addrName.c_str(), fGetBlocksResponse ? 1 : 0);

            if (!fAlreadyHave) {
                if (inv.type == MSG_BLOCK)
                {
                    if (fGetBlocksResponse)
                    {
                        ++nGetBlocksResponseUnknown;
                        ibdmetrics::RecordZeroLatency(
                            ibdmetrics::ZERO_LATENCY_UNKNOWN_INV);
                        if (ibdmetrics::Get().global_active_current.load(
                                std::memory_order_relaxed) == 0)
                            ibdmetrics::Get().inv_unknown_during_zero_global.fetch_add(
                                1, std::memory_order_relaxed);
                    }
                    const bool fFrontierCandidate =
                        fFrontierResponse && !fFrontierSlotOffered;
                    fFrontierSlotOffered =
                        fFrontierSlotOffered || fFrontierCandidate;
                    if (IbdHeaderSchedulerSelectActive())
                    {
                        RecordIbdHeaderSchedulerInvAvailability(pfrom, inv.hash);
                        const CIbdHeadersObserver::Classification c =
                            g_ibdHeadersObserver.Classify(inv.hash, -1);
                        if (c == CIbdHeadersObserver::IN_PREDICTED_WINDOW)
                            ++g_ibdHeaderSchedulerState.invInsideWindow;
                        else if (c == CIbdHeadersObserver::BEFORE_WINDOW)
                            ++g_ibdHeaderSchedulerState.invBeforeWindow;
                        else if (c == CIbdHeadersObserver::AFTER_WINDOW)
                            ++g_ibdHeaderSchedulerState.invAfterWindow;
                        else if (c == CIbdHeadersObserver::OFF_ACTIVE_BRANCH)
                            ++g_ibdHeaderSchedulerState.invOffBranch;
                        else
                            ++g_ibdHeaderSchedulerState.invUnknown;
                        ++g_ibdHeaderSchedulerState.invPrevented;
                        printf("IBD_HEADERS_SCHED event=inv peer=%d hash=%s class=%s active_admission=prevented frontier_candidate=%d\n",
                               pfrom->GetId(), inv.hash.ToString().c_str(),
                               CIbdHeadersObserver::ClassificationName(c),
                               fFrontierCandidate ? 1 : 0);
                        if (c == CIbdHeadersObserver::UNKNOWN_TO_GRAPH &&
                            !pfrom->getHeadersSync.IsInFlight())
                        {
                            CBlockLocator observerLocator;
                            if (PrepareIbdHeadersObserverRequest(pfrom, observerLocator))
                                pfrom->PushHeadersContinuation(observerLocator, uint256(0),
                                                      "ibd-select-inv");
                        }
                        RequestBlockPipelineWake(WAKE_CAUSE_OTHER);
                    }
                    else
                        TryAdmitBlockInvOrDefer(pfrom, inv, fFrontierCandidate);
                }
                else
                    pfrom->AskFor(inv, BLOCKREQ_SOURCE_INV);
            }
            else if (inv.type == MSG_BLOCK && mapOrphanBlocks.count(inv.hash)) {
                CBlock* pblockOrphan = mapOrphanBlocks[inv.hash];
                if (IsInitialBlockDownload())
                {
                    uint256 hashWanted = WantedByOrphan(pblockOrphan);
                    BlockRequestTraceUpdateBlockContextLocked(hashWanted, hashWanted, inv.hash);
                    pfrom->AskFor(
                        CInv(MSG_BLOCK, hashWanted),
                        BLOCKREQ_SOURCE_ORPHAN);
                }
                else if (!IbdHeaderSchedulerSelectActive())
                    pfrom->PushGetBlocks(
                        pindexBest, GetOrphanRoot(pblockOrphan),
                        ibdmetrics::GETBLOCKS_SOURCE_INV_CONTINUATION);
            } else if (nInv == nLastBlock) {
                // In case we are on a very long side-chain, it is possible that we already have
                // the last block in an inv bundle sent in response to getblocks. Try to detect
                // this situation. Do not paginate our main chain from a peer that cannot advance
                // it, but retain the historical side-chain continuation path.
                std::map<uint256, CBlockIndex*>::iterator miLast = mapBlockIndex.find(inv.hash);
                if (!IbdHeaderSchedulerSelectActive() &&
                    miLast != mapBlockIndex.end() &&
                    pfrom->ShouldContinueKnownBlockInventory(
                        nBestHeight, miLast->second->IsInMainChain()))
                {
                    pfrom->PushGetBlocks(
                        miLast->second, uint256(0),
                        ibdmetrics::GETBLOCKS_SOURCE_INV_CONTINUATION);
                    if (fDebugNet)
                        printf("force request: %s\n", inv.ToString().c_str());
                }
            }

            // Don't bother if send buffer is too full to respond anyway
            if (pfrom->nSendSize >= SendBufferSize()) {
                pfrom->Misbehaving(50);
                return error("send buffer size() = %" PRIszu"", pfrom->nSendSize);
            }

            // Track requests for our stuff
            g_signals.Inventory(inv.hash);
        }

        if (fGetBlocksResponse)
        {
            ibdmetrics::Get().getblocks_response_block_inv_count.fetch_add(
                nGetBlocksResponseBlockInv, std::memory_order_relaxed);
            ibdmetrics::Get().getblocks_response_unknown_count.fetch_add(
                nGetBlocksResponseUnknown, std::memory_order_relaxed);
            ibdactivepath::RecordGetBlocksResponse(
                nGetBlocksResponseBlockInv, nGetBlocksResponseUnknown);
            if (nGetBlocksResponseUnknown > 0)
                ibdactivepath::RecordUsefulResponseEnd();
            if (nGetBlocksResponseUnknown == 0)
            {
                ibdmetrics::Get().getblocks_response_zero_unknown.fetch_add(
                    1, std::memory_order_relaxed);
                ibdmetrics::Get().getblocks_response_inv_zero_unknown.fetch_add(
                    1, std::memory_order_relaxed);
            }
        }

        if (fObserveRecovery)
        {
            RecoveryResponseResult completed;
            if (pfrom->ObserveRecoveryResponseInv(
                    GetTimeMicros(), recoveryObservation, completed) &&
                BlockRequestTraceEnabled())
            {
                printf("%s\n", FormatRecoveryResponseSummary(
                    pfrom->GetId(), completed).c_str());
            }
        }

    }


    else if (strCommand == "getdata")
    {
        vector<CInv> vInv;
        vRecv >> vInv;
        if (vInv.size() > MAX_INV_SZ)
        {
            pfrom->Misbehaving(20);
            return error("message getdata size() = %" PRIszu"", vInv.size());
        }

        pfrom->vRecvGetData.insert(pfrom->vRecvGetData.end(), vInv.begin(), vInv.end());
        if (p2pprop::Enabled())
            for (const CInv& invN : vInv)
                if (invN.type == MSG_BLOCK)
                    p2pprop::RecordGetDataReceived(invN.hash, pfrom->GetId());
        ProcessGetData(pfrom);
    }


    else if (strCommand == "getblocks")
    {
        CBlockLocator locator;
        uint256 hashStop;
        vRecv >> locator >> hashStop;

        LOCK(cs_main);

        // V2-authoritative: mapBlockIndex is empty (historical residency O(0)),
        // so resolve the locator and walk the active chain BY VALUE.
        if (g_fAuthoritativeStartup)
            return AuthoritativeServeGetBlocks(pfrom, locator, hashStop);

        CBlockIndex* pindexLocator = locator.GetBlockIndex();
        CBlockIndex* pindexStop = NULL;
        std::map<uint256, CBlockIndex*>::iterator miStop =
            mapBlockIndex.find(hashStop);
        if (miStop != mapBlockIndex.end() && miStop->second->IsInMainChain())
            pindexStop = miStop->second;

        CGetBlocksRequestInfo request;
        uint256 hashLocatorTail;
        locator.GetHashes(request.hashLocatorTip, hashLocatorTail);
        request.nResolvedHeight =
            pindexLocator ? pindexLocator->nHeight : -1;
        request.hashStop = hashStop;
        request.nStopHeight = pindexStop ? pindexStop->nHeight : -1;
        request.hashChainTip = hashBestChain;
        request.nRequestTimeMillis = GetTimeMillis();

        CBlockIndex* pindexFirst =
            pindexLocator ? pindexLocator->pnext : NULL;
        int nPredictedMainItems = pindexFirst && pindexBest
            ? std::min(1000, std::max(
                  0, pindexBest->nHeight - request.nResolvedHeight))
            : 0;
        bool fPredictedTipInventory = false;
        if (pindexStop &&
            pindexStop->nHeight > request.nResolvedHeight &&
            pindexStop->nHeight - request.nResolvedHeight <= 1000)
        {
            nPredictedMainItems = std::max(
                0, pindexStop->nHeight - request.nResolvedHeight - 1);
            fPredictedTipInventory =
                hashStop != hashBestChain && pindexBest &&
                pindexStop->GetBlockTime() + nStakeMinAge >
                    pindexBest->GetBlockTime();
        }

        CBlockIndex* pindexPredictedLast = pindexFirst;
        for (int i = 1; pindexPredictedLast &&
             i < nPredictedMainItems; ++i)
        {
            pindexPredictedLast = pindexPredictedLast->pnext;
        }
        request.nPredictedResponseCount =
            nPredictedMainItems + (fPredictedTipInventory ? 1 : 0);
        if (nPredictedMainItems > 0 && pindexFirst)
        {
            request.hashPredictedFirst = pindexFirst->GetBlockHash();
            request.hashPredictedLast =
                pindexPredictedLast->GetBlockHash();
        }
        if (fPredictedTipInventory)
        {
            if (nPredictedMainItems == 0)
                request.hashPredictedFirst = hashBestChain;
            request.hashPredictedLast = hashBestChain;
        }

        const bool fStrictInbound =
            pfrom->fInbound && !pfrom->fWhitelisted;
        const bool fDiagnostic =
            BlockRequestTraceEnabled() ||
            GetBoolArg("-getblocksdiag", false);
        CGetBlocksServerDecision decision =
            pfrom->getBlocksServer.Evaluate(request, fStrictInbound);
        const bool fRepeatedRange =
            !decision.fProgress &&
            (decision.fIdenticalRequest || decision.fSameResponse);
        const uint64_t nAbuseCount = std::max<uint64_t>(
            pfrom->getBlocksServer.nConsecutiveNonProgressingRequests,
            pfrom->getBlocksServer.nRequestsRateLimited);
        const bool fLogAbuse =
            fDiagnostic ||
            (BlockRequestTraceEnabled() && ShouldLogGetBlocksAbuse(nAbuseCount));

        if (fDiagnostic)
            LogGetBlocksServerEvent(
                "GETBLOCKS_REQUEST", pfrom, request, NULL, decision);
        if (fRepeatedRange && fLogAbuse)
            LogGetBlocksServerEvent(
                "GETBLOCKS_REPEAT", pfrom, request, NULL, decision);

        if (decision.fPenalize)
            pfrom->Misbehaving(decision.nPenalty);

        if (decision.action != GETBLOCKS_SERVER_ALLOW)
        {
            if (decision.action == GETBLOCKS_SERVER_RATE_LIMIT)
                ibdforensic::CountGetBlocksRateLimitInbound();
            if (decision.action == GETBLOCKS_SERVER_SUPPRESS &&
                fLogAbuse)
            {
                LogGetBlocksServerEvent(
                    "GETBLOCKS_SUPPRESS", pfrom, request, NULL,
                    decision);
            }
            else if (decision.action == GETBLOCKS_SERVER_RATE_LIMIT &&
                     fLogAbuse)
            {
                LogGetBlocksServerEvent(
                    "GETBLOCKS_RATE_LIMIT", pfrom, request, NULL,
                    decision);
            }
            else if (decision.action == GETBLOCKS_SERVER_DISCONNECT)
            {
                LogGetBlocksServerEvent(
                    "GETBLOCKS_DISCONNECT", pfrom, request, NULL,
                    decision);
                pfrom->fDisconnect = true;
            }
            return true;
        }

        // Zero-consumption served-inv suppression (only when
        // -getblocksservedinvzero is enabled): a strict-inbound peer that
        // repeats an overlapping range at an unchanged chain tip with zero
        // consumption (no getdata matching the served inv) stops being served
        // that inv.  Consumption via getdata is the binding signal; this never
        // affects getdata -> block serving, never penalizes, never disconnects.
        if (GetBlocksServedInvZeroEnabled())
        {
            // Reconnect-persistent zero-consumption debt: prime a NEW
            // connection's per-CNode state from the bounded, short-TTL, IP-keyed
            // debt (if any) so a reconnecting zero-consumption peer re-qualifies
            // faster.  Never starts suppressed (bootstrap safety: GRACE still
            // grants a serving opportunity before any suppression can fire).
            if (!pfrom->getBlocksServedInv.fGbHaveWindow)
            {
                bool fPrimed = false;
                GetBlocksServedInvReconnectPrime(
                    pfrom->getBlocksServedInv,
                    static_cast<const CNetAddr&>(pfrom->addr),
                    GetTimeMicros(), fPrimed);
            }
            GetBlocksServedInvDecision servedInvDecision =
                GetBlocksServedInvEvaluate(
                    pfrom->getBlocksServedInv, request, fStrictInbound,
                    GetTimeMicros(), request.nPredictedResponseCount);
            if (servedInvDecision.fSuppress)
            {
                CNode::CGetBlocksServedInvState& servedInv =
                    pfrom->getBlocksServedInv;
                servedInv.nGbZeroConsumeStreak++;
                servedInv.fGbSuppressInv = true;
                servedInv.fGbPriorZeroConsume = true;
                ibdmetrics::Get().getblocks_suppressed_inv_replies.fetch_add(
                    1, std::memory_order_relaxed);
                ibdmetrics::Get().getblocks_suppressed_inv_items.fetch_add(
                    servedInvDecision.nItemsAvoided, std::memory_order_relaxed);
                ibdmetrics::Get().getblocks_suppressed_inv_bytes_avoided.fetch_add(
                    servedInvDecision.nBytesAvoided,
                    std::memory_order_relaxed);
                if (BlockRequestTraceEnabled())
                {
                    printf("GETBLOCKS_SERVED_INV_SUPPRESS: peer=%s tip=%s streak=%u window_items=%llu window_matches=%llu window_age_ms=%lld items_avoided=%llu bytes_avoided=%llu\n",
                           pfrom->addr.ToString().c_str(),
                           request.hashChainTip.ToString().substr(0, 16).c_str(),
                           (unsigned int)servedInv.nGbZeroConsumeStreak,
                           (unsigned long long)servedInv.nGbServedInvItems,
                           (unsigned long long)servedInv.nGbGetDataMatches,
                           (long long)((GetTimeMicros() -
                                        servedInv.nGbServedInvWindowStartUs) / 1000),
                           (unsigned long long)servedInvDecision.nItemsAvoided,
                           (unsigned long long)servedInvDecision.nBytesAvoided);
                }
                return true;
            }
            if (servedInvDecision.fQualify)
                pfrom->getBlocksServedInv.nGbZeroConsumeStreak++;
        }

        CGetBlocksResponseInfo response;
        CBlockIndex* pindex = pindexFirst;
        int nLimit = 1000;
        if (fDebugNet)
            printf("getblocks %d to %s limit %d\n",
                   (pindex ? pindex->nHeight : -1),
                   hashStop.ToString().substr(0,20).c_str(), nLimit);
        for (; pindex; pindex = pindex->pnext)
        {
            const uint256 hashBlock = pindex->GetBlockHash();
            if (hashBlock == hashStop)
            {
                if (fDebugNet)
                    printf("  getblocks stopping at %d %s\n",
                           pindex->nHeight,
                           hashBlock.ToString().substr(0,20).c_str());
                // ppcoin: tell downloading node about the latest block if it's
                // without risk being rejected due to stake connection check
                if (hashStop != hashBestChain &&
                    pindex->GetBlockTime() + nStakeMinAge >
                        pindexBest->GetBlockTime() &&
                    pfrom->PushGetBlocksInventory(
                        CInv(MSG_BLOCK, hashBestChain)))
                {
                    response.Add(hashBestChain, pindexBest->nHeight);
                    GetBlocksServedInvRecordItem(pfrom->getBlocksServedInv,
                                                 GetTimeMicros());
                }
                break;
            }

            if (pfrom->PushGetBlocksInventory(
                    CInv(MSG_BLOCK, hashBlock)))
            {
                response.Add(hashBlock, pindex->nHeight);
                GetBlocksServedInvRecordItem(pfrom->getBlocksServedInv,
                                             GetTimeMicros());
            }
            if (--nLimit <= 0)
            {
                // When this block is requested, we'll send an inv that'll make them
                // getblocks the next batch of inventory.
                if (fDebugNet)
                    printf("  getblocks stopping at limit %d %s\n",
                           pindex->nHeight,
                           hashBlock.ToString().substr(0,20).c_str());
                pfrom->hashContinue = hashBlock;
                break;
            }
        }

        pfrom->getBlocksServer.RecordResponse(request, response);
        GetBlocksServedInvRecordResponse(
            pfrom->getBlocksServedInv, response, request.hashChainTip,
            GetTimeMicros());
        if (fDiagnostic || (fRepeatedRange && fLogAbuse))
        {
            LogGetBlocksServerEvent(
                "GETBLOCKS_RESPONSE", pfrom, request, &response,
                decision);
        }
    }
    else if (strCommand == "checkpoint")
    {
        CSyncCheckpoint checkpoint;
        vRecv >> checkpoint;

        if (checkpoint.ProcessSyncCheckpoint(pfrom))
        {
            // Relay
            pfrom->hashCheckpointKnown = checkpoint.hashCheckpoint;
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
                checkpoint.RelayTo(pnode);
        }
    }

    else if (strCommand == "getheaders")
    {
        CBlockLocator locator;
        uint256 hashStop;
        vRecv >> locator >> hashStop;

        uint256 hashLocatorFirst = 0;
        uint256 hashLocatorLast = 0;
        bool fHasLocatorHashes = locator.GetHashes(hashLocatorFirst, hashLocatorLast);
        size_t nLocatorSize = locator.Size();

        uint64_t nGetHeadersDiagCount = 0;
        bool fLogGetHeaders = false;
        {
            LOCK(cs_getHeadersDiag);
            uint64_t& nCount = mapGetHeadersSendDiagCount[pfrom->GetId()];
            nCount++;
            nGetHeadersDiagCount = nCount;
            fLogGetHeaders = (nCount <= 5 || (nCount % 25) == 0);
        }

        LOCK(cs_main);

        // V2-authoritative: mapBlockIndex is empty (historical residency O(0)),
        // so resolve the fork and walk the active chain BY VALUE.
        if (g_fAuthoritativeStartup)
            return AuthoritativeServeGetHeaders(pfrom, locator, hashStop);

        // Serving-side dedup (only when -headersservededup is enabled):
        // fingerprint the FULL (locator, hashStop) request PLUS the active
        // chain tip hash, so that identical requests under an unchanged tip
        // collapse while any tip change (advance or reorg) forces a fresh
        // serve.  Computed under cs_main: pindexBest is only valid here.
        const bool fHeadersDedupActive = HeadersServedDedupEnabled();
        uint256 headersDedupFp;
        if (fHeadersDedupActive)
            headersDedupFp = HeaderServedDedupFingerprint(
                locator, hashStop,
                pindexBest ? pindexBest->GetBlockHash() : uint256(0));

        CBlockIndex* pindexFork = NULL;
        CBlockIndex* pindex = NULL;
        if (locator.IsNull())
        {
            // If locator is null, return the hashStop block
            std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashStop);
            if (mi == mapBlockIndex.end())
                return true;
            pindexFork = (*mi).second;
            pindex = pindexFork;
        }
        else
        {
            // Find the last block the caller has in the main chain
            pindexFork = locator.GetBlockIndex();
            if (pindexFork)
                pindex = pindexFork->pnext;
        }

        if (BlockRequestTraceEnabled() && fLogGetHeaders)
        {
            printf("GETHEADERS_RECV: peer=%s diag=%llu locator_size=%zu locator_first=%s locator_last=%s hashStop=%s fork_height=%d start_height=%d local_height=%d best_header=%d peer_bestknownheight=%d peer_startingheight=%d\n",
                   pfrom->addr.ToString().c_str(),
                   (unsigned long long)nGetHeadersDiagCount,
                   nLocatorSize,
                   fHasLocatorHashes ? hashLocatorFirst.ToString().c_str() : "none",
                   fHasLocatorHashes ? hashLocatorLast.ToString().c_str() : "none",
                   hashStop.ToString().c_str(),
                   pindexFork ? pindexFork->nHeight : -1,
                   pindex ? pindex->nHeight : -1,
                   nBestHeight,
                   pindexBest ? pindexBest->nHeight : -1,
                   pfrom->nBestKnownHeight,
                   pfrom->nChainHeight);
        }

        // Suppress a re-ask of the identical request within the TTL.  Nothing
        // is written to the socket and parsing/peer state stays intact.
        if (fHeadersDedupActive)
        {
            uint32_t nPrevRepeat = 0;
            uint32_t nPrevCount = 0;
            uint64_t nPrevBytes = 0;
            int64_t nPrevUs = 0;
            bool fSuppress = false;
            {
                LOCK(pfrom->cs_mapHeadersServedDedup);
                std::map<uint256, CNode::CHeadersServedDedupEntry>::const_iterator itDedup =
                    pfrom->mapHeadersServedDedup.find(headersDedupFp);
                if (itDedup != pfrom->mapHeadersServedDedup.end() &&
                    HeaderServedDedupEntryFresh(itDedup->second, GetTimeMicros()))
                {
                    fSuppress = true;
                    nPrevRepeat = itDedup->second.nRepeat;
                    nPrevCount = itDedup->second.nHeadersCount;
                    nPrevBytes = itDedup->second.nBytes;
                    nPrevUs = itDedup->second.nServedUs;
                }
            }
            if (fSuppress)
            {
                if (BlockRequestTraceEnabled() && fLogGetHeaders)
                {
                    printf("GETHEADERS_DEDUP: peer=%s fp=%s repeat=%u age=%lld suppressed_count=%u suppressed_bytes=%llu\n",
                           pfrom->addr.ToString().c_str(),
                           headersDedupFp.ToString().substr(0, 16).c_str(),
                           (unsigned int)(nPrevRepeat + 1),
                           (long long)((GetTimeMicros() - nPrevUs) / 1000),
                           nPrevCount,
                           (unsigned long long)nPrevBytes);
                }
                return true;
            }
        }

        std::vector<CBlock> vHeaders;
        int nLimit = 2000;
        CBlockIndex* pindexFirstSent = NULL;
        CBlockIndex* pindexLastSent = NULL;

        for (; pindex; pindex = pindex->pnext)
        {
            if (!pindexFirstSent)
                pindexFirstSent = pindex;
            pindexLastSent = pindex;
            vHeaders.push_back(pindex->GetBlockHeader());
            if (--nLimit <= 0 || pindex->GetBlockHash() == hashStop)
                break;
        }

        unsigned int nHeadersBytes = ::GetSerializeSize(vHeaders, SER_NETWORK, PROTOCOL_VERSION);
        if (fHeadersDedupActive)
        {
            LOCK(pfrom->cs_mapHeadersServedDedup);
            HeaderServedDedupUpsert(pfrom->mapHeadersServedDedup, headersDedupFp,
                                    GetTimeMicros(), (uint32_t)vHeaders.size(),
                                    nHeadersBytes);
        }
        if (BlockRequestTraceEnabled() && fLogGetHeaders)
        {
            printf("GETHEADERS_SEND: peer=%s diag=%llu headers=%zu bytes=%u first_hash=%s first_height=%d last_hash=%s last_height=%d fork_height=%d hashStop=%s\n",
                   pfrom->addr.ToString().c_str(),
                   (unsigned long long)nGetHeadersDiagCount,
                   vHeaders.size(),
                   nHeadersBytes,
                   pindexFirstSent ? pindexFirstSent->GetBlockHash().ToString().c_str() : "none",
                   pindexFirstSent ? pindexFirstSent->nHeight : -1,
                   pindexLastSent ? pindexLastSent->GetBlockHash().ToString().c_str() : "none",
                   pindexLastSent ? pindexLastSent->nHeight : -1,
                   pindexFork ? pindexFork->nHeight : -1,
                   hashStop.ToString().c_str());
        }

        // A direct getheaders response is solicited. The wire protocol does not
        // expose whether the requester is in IBD, so bounded responder priority
        // safely applies to every direct response (including SPV requesters).
        pfrom->fNextHeadersResponsePriority = true;
        pfrom->PushMessage("headers", vHeaders);
    }

    else if (strCommand == "headers")
    {
        std::vector<CBlock> vHeaders;
        vRecv >> vHeaders;

        if (vHeaders.size() > 2000)
        {
            pfrom->Misbehaving(20);
            return error("headers message size > 2000");
        }

        unsigned int nHeadersBytes = ::GetSerializeSize(vHeaders, SER_NETWORK, PROTOCOL_VERSION);
        uint256 hashFirstHeader = vHeaders.empty() ? uint256(0) : vHeaders.front().GetHash();
        uint256 hashLastHeader = vHeaders.empty() ? uint256(0) : vHeaders.back().GetHash();

        uint64_t nHeadersDiagCount = 0;
        {
            LOCK(cs_getHeadersDiag);
            uint64_t& nCount = mapHeadersRecvDiagCount[pfrom->GetId()];
            nCount++;
            nHeadersDiagCount = nCount;
        }

        const int64_t nHeadersCsMainWaitBegin = GetTimeMicros();
        LOCK(cs_main);
        const int64_t nHeadersCsMainAcquired = GetTimeMicros();
        if (IbdHeadersControlPlaneEnabled())
            printf("IBD_HEADER_DISPATCH event=cs_main_acquired peer=%lld wait_begin_us=%lld acquired_us=%lld wait_us=%lld\n",
               (long long)pfrom->GetId(),
               (long long)nHeadersCsMainWaitBegin,
               (long long)nHeadersCsMainAcquired,
               (long long)(nHeadersCsMainAcquired - nHeadersCsMainWaitBegin));

        RecordGetHeadersResponse(pfrom, vHeaders.size(), nHeadersBytes);

        CIbdHeadersObserver::HeaderResult observerResult;
        if (IbdHeadersControlPlaneEnabled() && !fSPVMode && IsInitialBlockDownload() && pindexBest)
        {
            g_ibdHeadersObserver.SetEnabled(true);
            g_ibdHeadersObserver.UpdateAnchor(pindexBest->GetBlockHash(), pindexBest->nHeight);
            std::vector<std::pair<uint256, uint256> > observedHeaders;
            observedHeaders.reserve(vHeaders.size());
            for (std::vector<CBlock>::const_iterator it = vHeaders.begin();
                 it != vHeaders.end(); ++it)
                observedHeaders.push_back(std::make_pair(it->GetHash(), it->hashPrevBlock));
            observerResult = g_ibdHeadersObserver.ObserveHeaders(
                pfrom->GetId(), observedHeaders);
            const CIbdHeaderNode* graphTip = g_ibdHeadersObserver.Graph().ActiveTip();
            const std::vector<uint256> predicted = g_ibdHeadersObserver.PredictedWindow();
            printf("IBD_HEADERS_OBSERVE event=headers peer=%lld expected=%d count=%zu accepted=%llu duplicates=%llu disconnected=%llu quarantined=%llu window_size=%zu first=%s last=%s graph_tip_height=%d graph_ahead=%d continue=%d\n",
                   (long long)pfrom->GetId(), observerResult.expectedResponse ? 1 : 0,
                   vHeaders.size(),
                   (unsigned long long)g_ibdHeadersObserver.Stats().accepted,
                   (unsigned long long)g_ibdHeadersObserver.Stats().duplicates,
                   (unsigned long long)g_ibdHeadersObserver.Stats().disconnected,
                   (unsigned long long)g_ibdHeadersObserver.Stats().quarantined,
                   predicted.size(),
                   predicted.empty() ? "none" : predicted.front().ToString().c_str(),
                   predicted.empty() ? "none" : predicted.back().ToString().c_str(),
                   graphTip ? graphTip->height : -1,
                   graphTip ? graphTip->height - g_ibdHeadersObserver.Graph().AnchorHeight() : -1,
                   observerResult.continueHeaders ? 1 : 0);
            printf("IBD_HEADER_DISPATCH event=graph_insert_complete peer=%lld complete_us=%lld count=%zu graph_tip_height=%d mark_active_calls=%llu mark_active_touched=%llu mark_active_touched_total=%llu\n",
                   (long long)pfrom->GetId(), (long long)GetTimeMicros(),
                   vHeaders.size(), graphTip ? graphTip->height : -1,
                   (unsigned long long)g_ibdHeadersObserver.Graph().MarkActivePathCalls(),
                   (unsigned long long)g_ibdHeadersObserver.Graph().LastMarkActivePathTouched(),
                   (unsigned long long)g_ibdHeadersObserver.Graph().MarkActivePathTouchedTotal());
            if (observerResult.expectedResponse)
            {
                if (observerResult.continueHeaders &&
                    !observerResult.continuationLocator.empty())
                {
                    g_ibdHeadersObserver.MarkHeaderRequest(pfrom->GetId());
                    pfrom->PushHeadersContinuation(
                        CBlockLocator(observerResult.continuationLocator),
                        uint256(0), "ibd-observe-continue");
                }
                return true;
            }
        }

        const int nFullTipBefore = pindexBest ? pindexBest->nHeight : -1;
        const int nBestHeaderBefore = fSPVMode && pindexBest ? pindexBest->nHeight : -1;
        int nNewHeaders = 0;
        int nAlreadyKnownHeaders = 0;
        int nConnectedHeaders = 0;
        int nOrphanHeaders = 0;
        int nFirstHeightKnown = -1;
        int nLastHeightKnown = -1;
        bool fContinuousRange = true;

        if (!vHeaders.empty())
        {
            std::map<uint256, CBlockIndex*>::const_iterator miFirst = mapBlockIndex.find(hashFirstHeader);
            if (miFirst != mapBlockIndex.end())
                nFirstHeightKnown = miFirst->second->nHeight;
            else
            {
                std::map<uint256, CBlockIndex*>::const_iterator miPrev = mapBlockIndex.find(vHeaders.front().hashPrevBlock);
                if (miPrev != mapBlockIndex.end())
                    nFirstHeightKnown = miPrev->second->nHeight + 1;
            }

            uint256 hashPrevious = hashFirstHeader;
            for (size_t i = 0; i < vHeaders.size(); ++i)
            {
                const CBlock& header = vHeaders[i];
                const uint256 hash = (i == 0) ? hashFirstHeader : header.GetHash();
                if (i > 0 && header.hashPrevBlock != hashPrevious)
                    fContinuousRange = false;
                hashPrevious = hash;

                if (mapBlockIndex.count(hash))
                    nAlreadyKnownHeaders++;
                else
                {
                    nNewHeaders++;
                }
            }

            std::map<uint256, CBlockIndex*>::const_iterator miLast = mapBlockIndex.find(hashLastHeader);
            if (miLast != mapBlockIndex.end())
                nLastHeightKnown = miLast->second->nHeight;
            else if (fContinuousRange && nFirstHeightKnown >= 0)
                nLastHeightKnown = nFirstHeightKnown + (int)vHeaders.size() - 1;
        }

        if (vHeaders.empty())
        {
            if (BlockRequestTraceEnabled())
            {
                printf("HEADERS_TRACE: peer=%s peer_id=%lld response_sequence=%llu headers_count=0 headers_bytes=%u first_hash=none first_height_known=-1 last_hash=none last_height_known=-1 new_headers_count=0 already_known_count=0 connected_count=0 orphan_count=0 best_header_before=%d best_header_after=%d full_tip_before=%d full_tip_after=%d range_contiguous=1 next_getheaders_reason=empty-response\n",
                       pfrom->addrName.c_str(),
                       (long long)pfrom->GetId(),
                       (unsigned long long)nHeadersDiagCount,
                       nHeadersBytes,
                       nBestHeaderBefore,
                       nBestHeaderBefore,
                       nFullTipBefore,
                       nFullTipBefore);
            }
            return true;
        }

        CBlockIndex* pindexLast = NULL;
        std::vector<CInv> vGetData;
        for (const CBlock& header : vHeaders)
        {
            uint256 hash = header.GetHash();

            if (mapBlockIndex.count(hash))
            {
                pindexLast = mapBlockIndex[hash];
                pfrom->UpdateBestKnownBlock(pindexLast->nHeight, hash);
                continue;
            }

            if (mapBlockIndex.count(header.hashPrevBlock) == 0)
            {
                if (fDebug) printf("Header %s has unknown parent %s, waiting for in-flight blocks\n",
                       hash.ToString().substr(0,20).c_str(),
                       header.hashPrevBlock.ToString().substr(0,20).c_str());
                if (!fSPVMode && !IbdHeaderSchedulerSelectActive())
                    pfrom->PushGetBlocks(
                        pindexBest, uint256(0),
                        ibdmetrics::GETBLOCKS_SOURCE_HEADERS);
                break;
            }

            CBlockIndex* pindexPrev = mapBlockIndex[header.hashPrevBlock];
            pfrom->UpdateBestKnownBlock(pindexPrev->nHeight + 1, hash);

            // PoS blocks carry nNonce==0 in legacy headers and are not PoW
            // verified; proof-of-work headers must satisfy the target.
            if (header.nNonce != 0)
            {
                if (!CheckProofOfWork(hash, header.nBits))
                {
                    pfrom->Misbehaving(100);
                    return error("header %s has invalid proof of work", hash.ToString().c_str());
                }
            }

            if (header.GetBlockTime() > FutureDrift(GetAdjustedTime()))
            {
                pfrom->Misbehaving(10);
                return error("header %s timestamp too far in future", hash.ToString().c_str());
            }

            nConnectedHeaders++;

            if (fSPVMode)
            {
                CBlockIndex* pindexNew = new CBlockIndex();
                pindexNew->phashBlock = &(mapBlockIndex.insert(make_pair(hash, pindexNew)).first->first);
                pindexNew->pprev = pindexPrev;
                pindexNew->nHeight = pindexPrev->nHeight + 1;
                pindexNew->nVersion = header.nVersion;
                pindexNew->hashMerkleRoot = header.hashMerkleRoot;
                pindexNew->nTime = header.nTime;
                pindexNew->nBits = header.nBits;
                pindexNew->nNonce = header.nNonce;
                pindexNew->nFile = 0;
                pindexNew->nBlockPos = 0;
                pindexNew->nChainTrust = pindexPrev->nChainTrust + pindexNew->GetBlockTrust();

                // R4 — AUTHORITY_READY consumer gate (main.cpp trust comparison #3, SPV header
                // tip selection). Owner-authorized R4 hunk ONLY.
                bool spvTrustGateOpen = true;
                {
                    std::string authorityGateErr;
                    spvTrustGateOpen = AuthorityReadyConsumerEnter("main_trust_comparison_spv_header", &authorityGateErr);
                }
                if (spvTrustGateOpen && pindexNew->nChainTrust > nBestChainTrust)
                {
                    pindexPrev->pnext = pindexNew;
                    pindexBest = pindexNew;
    BumpMiningTipGeneration();   // BPMR-FIX1: mining workers must see a new tip
                    hashBestChain = hash;
                    nBestHeight = pindexNew->nHeight;
                    nBestChainTrust = pindexNew->nChainTrust;
                    nTimeBestReceived = GetTime();
                }

                pindexLast = pindexNew;
                if (fDebugNet && pindexNew->nHeight % 1000 == 0)
                    printf("SPV: Processed header at height %d\n", pindexNew->nHeight);
            }
            else
            {
                // Request full block data, skip if already in-flight
                if (pfrom->IsBlockInFlight(hash))
                {
                    if (fDebug)
                        printf("Header block %s already in-flight, skipping\n",
                               hash.ToString().substr(0,20).c_str());
                    pindexLast = pindexPrev;
                    continue;
                }
                if (fDebug)
                    printf("Header announced block %s (parent height %d), requesting full block\n",
                           hash.ToString().substr(0,20).c_str(), pindexPrev->nHeight);
                vGetData.push_back(CInv(MSG_BLOCK, hash));
                pindexLast = pindexPrev;
            }
        }

        nOrphanHeaders = std::max(0, nNewHeaders - nConnectedHeaders);
        const bool fContinueHeaders =
            fSPVMode && nConnectedHeaders > 0 && pindexLast && vHeaders.size() >= 2000;
        const int nFullTipAfter = pindexBest ? pindexBest->nHeight : -1;
        const int nBestHeaderAfter = fSPVMode && pindexBest ? pindexBest->nHeight : -1;

        if (BlockRequestTraceEnabled())
        {
            printf("HEADERS_TRACE: peer=%s peer_id=%lld response_sequence=%llu headers_count=%zu headers_bytes=%u first_hash=%s first_height_known=%d last_hash=%s last_height_known=%d new_headers_count=%d already_known_count=%d connected_count=%d orphan_count=%d best_header_before=%d best_header_after=%d full_tip_before=%d full_tip_after=%d range_contiguous=%d next_getheaders_reason=%s\n",
                   pfrom->addrName.c_str(),
                   (long long)pfrom->GetId(),
                   (unsigned long long)nHeadersDiagCount,
                   vHeaders.size(),
                   nHeadersBytes,
                   hashFirstHeader.ToString().c_str(),
                   nFirstHeightKnown,
                   hashLastHeader.ToString().c_str(),
                   nLastHeightKnown,
                   nNewHeaders,
                   nAlreadyKnownHeaders,
                   nConnectedHeaders,
                   nOrphanHeaders,
                   nBestHeaderBefore,
                   nBestHeaderAfter,
                   nFullTipBefore,
                   nFullTipAfter,
                   fContinuousRange ? 1 : 0,
                   fContinueHeaders ? "full-batch" : "none");
        }

        // In full node mode, request full blocks for announced headers
        if (!fSPVMode && !IbdHeaderSchedulerSelectActive() && !vGetData.empty())
        {
            vector<CInv> vOwnedGetData;
            for (const CInv& inv : vGetData)
            {
                NodeId nOwnerPeer = -1;
                BlockRequestOwnerState ownerState = BLOCK_REQUEST_OWNER_QUEUED;
                bool fHasOwner = GetBlockRequestOwner(
                    inv.hash, &nOwnerPeer, &ownerState);
                if ((fHasOwner &&
                     (nOwnerPeer != pfrom->GetId() ||
                      ownerState == BLOCK_REQUEST_OWNER_IN_FLIGHT)) ||
                    (!fHasOwner &&
                     !TryAssignBlockRequestOwner(
                         inv.hash, pfrom->GetId(),
                         BLOCKREQ_SOURCE_HEADERS_DIRECT,
                         &nOwnerPeer, &ownerState)))
                {
                    if (BlockRequestTraceEnabled())
                        BlockRequestTraceGetDataSkip(
                            pfrom, inv.hash, nOwnerPeer,
                            BlockRequestOwnerStateName(ownerState));
                    continue;
                }
                vOwnedGetData.push_back(inv);
                pfrom->MarkBlockInFlight(inv.hash);
                if (BlockRequestTraceEnabled())
                    BlockRequestTraceInFlightMark(pfrom, inv.hash, false);
            }
            vGetData.swap(vOwnedGetData);
            if (IbdHeadersControlPlaneEnabled())
                for (const CInv& inv : vGetData)
                    TraceIbdHeadersObserverEvent("request", pfrom, inv.hash, -1);
            if (fDebug)
                printf("Requesting %u full blocks from peer %s via getdata\n",
                       (unsigned int)vGetData.size(),
                       pfrom->addr.ToString().c_str());
            if (BlockRequestTraceEnabled())
            {
                for (const CInv& inv : vGetData)
                {
                    std::map<uint256, CBlockIndex*>::const_iterator miTrace =
                        mapBlockIndex.find(inv.hash);
                    uint256 hashParent = uint256(0);
                    if (miTrace != mapBlockIndex.end() && miTrace->second->pprev)
                        hashParent = miTrace->second->pprev->GetBlockHash();
                    BlockRequestTraceUpdateBlockContextLocked(
                        inv.hash, hashParent, uint256(0));
                    BlockRequestTraceGetDataSend(
                        pfrom, inv.hash, BLOCKREQ_SOURCE_HEADERS_DIRECT,
                        miTrace != mapBlockIndex.end() ? 1 : 0,
                        true, miTrace != mapBlockIndex.end(), false, false,
                        -1, -1);
                }
            }
            if (!vGetData.empty())
            {
                ibdforensic::RecordGetDataBatch(
                    pfrom->GetId(), BlockHashesOfGetData(vGetData),
                    GetTimeMicros(), pfrom->nSendSize,
                    pfrom->hashLastBlockInBatch, pfrom->nExpectedBatchSize);
                pfrom->nLastGetDataTime = GetTime();
                pfrom->PushBlockGetData(vGetData);
            }
        }

        // SPV continuation is allowed only after this response advanced the
        // indexed header tip, so the next locator is necessarily different.
        if (fContinueHeaders)
            pfrom->PushHeadersContinuation(CBlockLocator(pindexLast), uint256(0), "headers-continue");

        if (fSPVMode && pindexLast && pindexLast == pindexBest)
        {
            printf("SPV: Headers synced to height %d, ready to request transactions\n", nBestHeight);
        }
    }

    else if (strCommand == "tx")
    {
        // C1 (independent audit): CTxMemPool::accept requires cs_main, and the BTree read
        // contract (btree.h:126-139) states callers hold cs_main for the whole read batch.
        // The RPC path gets this lock from CRPCTable::execute (innovarpc.cpp:1456); this P2P
        // branch had no cs_main, so a relayed tx could read the tree (especially with
        // -pfprefetch worker threads) concurrently with a block-connect writer. cs_main is
        // recursive, so the nested locks below are unchanged.
        LOCK(cs_main);
        vector<uint256> vWorkQueue;
        vector<uint256> vEraseQueue;
        CTransaction tx;
        vRecv >> tx;

        CInv inv(MSG_TX, tx.GetHash());
        pfrom->AddInventoryKnown(inv);

        bool fMissingInputs = false;
        if (tx.AcceptToMemoryPool(&fMissingInputs))
        {
            SyncWithWallets(tx, NULL, true);
            RelayTransaction(tx, inv.hash);
            {
                LOCK(cs_mapAlreadyAskedFor);
                mapAlreadyAskedFor.erase(inv);
            }
            vWorkQueue.push_back(inv.hash);
            vEraseQueue.push_back(inv.hash);

            // Recursively process any orphan transactions that depended on this one
            for (unsigned int i = 0; i < vWorkQueue.size(); i++)
            {
                uint256 hashPrev = vWorkQueue[i];
                for (set<uint256>::iterator mi = mapOrphanTransactionsByPrev[hashPrev].begin();
                     mi != mapOrphanTransactionsByPrev[hashPrev].end();
                     ++mi)
                {
                    const uint256& orphanTxHash = *mi;
                    CTransaction& orphanTx = mapOrphanTransactions[orphanTxHash];
                    bool fMissingInputs2 = false;

                    if (orphanTx.AcceptToMemoryPool(&fMissingInputs2))
                    {
                        printf("   accepted orphan tx %s\n", orphanTxHash.ToString().substr(0,10).c_str());
                        SyncWithWallets(orphanTx, NULL, true);
                        RelayTransaction(orphanTx, orphanTxHash);
                        {
                            LOCK(cs_mapAlreadyAskedFor);
                            mapAlreadyAskedFor.erase(CInv(MSG_TX, orphanTxHash));
                        }
                        vWorkQueue.push_back(orphanTxHash);
                        vEraseQueue.push_back(orphanTxHash);
                    }
                    else if (!fMissingInputs2)
                    {
                        // invalid orphan
                        vEraseQueue.push_back(orphanTxHash);
                        printf("   removed invalid orphan tx %s\n", orphanTxHash.ToString().substr(0,10).c_str());
                    }
                }
            }

            for (uint256 hash : vEraseQueue)
                EraseOrphanTx(hash);
        }
        else if (fMissingInputs)
        {
            AddOrphanTx(tx);

            // DoS prevention: do not allow mapOrphanTransactions to grow unbounded
            //unsigned int nEvicted = LimitOrphanTxSize(MAX_ORPHAN_TRANSACTIONS);
            unsigned int nMaxOrphanTx = (unsigned int)std::max((int64_t)0, GetArg("-maxorphantx", DEFAULT_MAX_ORPHAN_TRANSACTIONS));
            unsigned int nEvicted = LimitOrphanTxSize(nMaxOrphanTx);

            if (nEvicted > 0)
                printf("mapOrphan overflow, removed %u tx\n", nEvicted);
        }
        if (tx.nDoS) pfrom->Misbehaving(tx.nDoS);
    }


    else if (strCommand == "block")
    {
        const uint64_t nBlockPayloadBytes = vRecv.size();
        CBlock block;
        uint256 hashBlock;
        {
            CSyncLockPhase phase("ProcessMessage(block)", "deserialize");
            vRecv >> block;
            hashBlock = block.GetHash();
        }

        if (fDebugNet) printf("received block %s\n", hashBlock.ToString().substr(0,20).c_str());
        // block.print();

        CInv inv(MSG_BLOCK, hashBlock);
        pfrom->AddInventoryKnown(inv);

        const bool fTraceBlockRequest = BlockRequestTraceEnabled();
        bool fSenderInFlightBefore =
            pfrom->setBlocksInFlight.count(hashBlock) != 0;
        int64_t nSenderInFlightAge = -1;
        if (fTraceBlockRequest)
        {
            std::map<uint256, int64_t>::const_iterator miInFlight =
                pfrom->mapBlockInFlightSince.find(hashBlock);
            if (miInFlight != pfrom->mapBlockInFlightSince.end())
                nSenderInFlightAge =
                    std::max<int64_t>(0, GetTime() - miInFlight->second);
        }
        pfrom->ClearBlockInFlight(hashBlock);
        // A real (non-null) block delivery proves the peer's own disk reads
        // work again: clear the null-block serve-broken demotion early.
        pfrom->NoteServeBrokenRecovery();
        ibdforensic::RecordReceived(
            pfrom->GetId(), hashBlock, GetTimeMicros(),
            nTimeReceived);
        // ClearBlockInFlight already releases this peer's owner slot.
        // The remaining owner slots (if any) are cleared only after the block
        // passes validation, so an invalid first copy does not kill a healthy
        // backup (Stage 5 multi-owner transport).
        ibdblocklatency::RecordBlockReceived(
            hashBlock, pfrom->GetId(), (int64_t)nBlockPayloadBytes,
            nTimeReceived, pfrom->nPingUsecTime);
        p2pprop::RecordBlockReceived(hashBlock, pfrom->GetId(),
                                     nBlockPayloadBytes);

        CSyncLockDiagnostics blockLockDiagnostics(
            "ProcessMessage(block)", "cs_main");
        int64_t nIBDCsMainWaitStart =
            ibdactivepath::IBDActivePathTraceEnabled()
                ? ibdactivepath::MonotonicMicros() : 0;
        LOCK(cs_main);
        // BPMR §7.3: register the outer cs_main level so the accept path
        // can release the whole recursion depth around a bounded executor submit.
        BlockPathOuterLockGuard blockPathOuterLock(&criticalblock);
        if (nIBDCsMainWaitStart)
            ibdactivepath::RecordCSMainWait(
                ibdactivepath::MonotonicMicros() - nIBDCsMainWaitStart);
        blockLockDiagnostics.Acquired();
        bool fKnownBefore = mapBlockIndex.count(hashBlock) != 0;
        if (IbdHeadersControlPlaneEnabled())
        {
            int observedHeight = -1;
            std::map<uint256, CBlockIndex*>::const_iterator observedIndex =
                mapBlockIndex.find(hashBlock);
            if (observedIndex != mapBlockIndex.end())
                observedHeight = observedIndex->second->nHeight;
            TraceIbdHeadersObserverEvent("receive", pfrom, hashBlock, observedHeight);
        }
        bool fOrphanBefore = mapOrphanBlocks.count(hashBlock) != 0;
        bool fMissingPrevBefore = mapBlockIndex.count(block.hashPrevBlock) == 0;
        bool fWouldHitIbdOrphanLimit = false;
        if (pfrom && fMissingPrevBefore && IsInitialBlockDownload())
        {
            int nOrphansFromPeerBefore = 0;
            fWouldHitIbdOrphanLimit = PeerOrphanStorageLimitExceeded(
                pfrom->GetId(), &nOrphansFromPeerBefore);
        }

        if (fTraceBlockRequest)
        {
            BlockRequestTraceUpdateBlockContextLocked(
                hashBlock, block.hashPrevBlock, uint256(0));
            BlockRequestTraceBlockReceive(
                pfrom, hashBlock, fKnownBefore,
                fSenderInFlightBefore, nSenderInFlightAge);
            BlockRequestTraceInFlightClear(
                pfrom, hashBlock, "receive",
                nSenderInFlightAge, fKnownBefore);
            if (fMissingPrevBefore)
            {
                const int64_t nLastAcceptedAge =
                    nTimeBestReceived > 0
                        ? std::max<int64_t>(0, GetTime() - nTimeBestReceived)
                        : -1;
                NodeId nPrevOwnerPeer = -1;
                BlockRequestOwnerState prevOwnerState =
                    BLOCK_REQUEST_OWNER_QUEUED;
                const bool fPrevOwnerKnown =
                    GetBlockRequestOwner(block.hashPrevBlock,
                                         &nPrevOwnerPeer, &prevOwnerState);
                BlockRequestTraceContinuityBreak(
                    pfrom, hashBlock, block.hashPrevBlock,
                    nBestHeight, hashBestChain,
                    nLastAcceptedAge,
                    pfrom->nBestKnownHeight,
                    pfrom->hashBestKnownBlock,
                    mapOrphanBlocks.count(block.hashPrevBlock) != 0,
                    pfrom->setBlocksInFlight.count(block.hashPrevBlock) != 0,
                    pfrom->IsBlockAskForQueued(block.hashPrevBlock),
                    fPrevOwnerKnown && nPrevOwnerPeer == pfrom->GetId(),
                    nPrevOwnerPeer,
                    BlockRequestOwnerStateName(prevOwnerState),
                    GetPeerOrphanCount(pfrom->GetId()),
                    mapOrphanBlocks.size(),
                    TipAncestorOfPeerBestKnown(pfrom->hashBestKnownBlock));
            }
        }
        ibdmetrics::Get().block_receive_total.fetch_add(
            1, std::memory_order_relaxed);

        // Null-block guard (receive side).  A peer whose own disk read fails
        // ships a default-constructed CBlock (hashPrevBlock==0, vtx empty;
        // see the send-side ReadFromDisk bug this mirrors).  The shape is
        // identifiable and carries no consensus data: punishing it bans
        // innocent peers on a server-side fault.  Any OTHER invalid block
        // keeps today's DoS/ban behaviour below.
        if (IsBlockWireNullShape(block))
        {
            // NULL-BLOCK IDENTITY PRINCIPLE: a null CBlock carries NO request
            // identifier on the wire.  hashBlock is the cryptographic hash of
            // the EMPTY serialization, so it can never name the block we asked
            // for, and the message has no fields the sender could have set
            // from our getdata.  Guessing which outstanding ask this response
            // "answers" is inference, not attribution; over-inference risks
            // cancelling the wrong download.  The only state we hold for THIS
            // peer that is provably connected to the event is "this peer was
            // asked for blocks": so treat the response exactly like the
            // disconnect cleanup — release ALL of the sender's outstanding
            // block-request bookkeeping (askfor queue, in-flight set, owner
            // slots, global anti-duplicate entries), flag the peer as
            // unable-to-serve for block fetches (never touching Misbehaving),
            // and let the bounded re-dispatch machinery (inflight expiry,
            // scheduler retry/backoff) hand the hashes to another peer.  The
            // connection stays open; the peer keeps the live chance to
            // recover once its ServeBrokenBlocksWindows decay.
            {
                LOCK(cs_vNodes);
                // Snapshot the in-flight set FIRST: ClearBlockInFlight() below
                // erases from setBlocksInFlight, so iterating it while
                // releasing would invalidate the loop iterator (live crash).
                std::vector<uint256> vInFlightSnapshot;
                vInFlightSnapshot.reserve(pfrom->setBlocksInFlight.size());
                for (std::set<uint256>::const_iterator itInFlight =
                         pfrom->setBlocksInFlight.begin();
                     itInFlight != pfrom->setBlocksInFlight.end();
                     ++itInFlight)
                    vInFlightSnapshot.push_back(*itInFlight);
                std::vector<uint256> vReleased;
                for (std::vector<uint256>::const_iterator itSnap =
                         vInFlightSnapshot.begin();
                     itSnap != vInFlightSnapshot.end(); ++itSnap)
                {
                    const uint256 hashOutstanding = *itSnap;
                    CInv invOutstanding(MSG_BLOCK, hashOutstanding);
                    pfrom->EraseAskForEntryByHash(hashOutstanding,
                                                  "null-shape");
                    pfrom->ClearBlockInFlight(hashOutstanding);
                    ReleaseBlockRequestOwner(hashOutstanding,
                                             pfrom->GetId(), "notfound");
                    EraseAlreadyAskedForIfUnowned(invOutstanding);
                    vReleased.push_back(hashOutstanding);
                }
                const size_t nReleased = vReleased.size();
                for (size_t i = 0; i < nReleased; ++i)
                    printf("BLOCK_SERVE_NULL_RELEASE peer=%d req=%s wire=%s\n",
                           pfrom->GetId(),
                           vReleased[i].ToString().c_str(),
                           hashBlock.ToString().c_str());
                printf("BLOCK_SERVE_NULL peer=%d released=%zu wire=%s reason=peer-could-not-read identity=none\n",
                       pfrom->GetId(), nReleased, hashBlock.ToString().c_str());
                if (nReleased != 0)
                    pfrom->MarkServeBrokenBlocksWindows();
                if (fTraceBlockRequest)
                    BlockRequestTraceBlockResult(
                        pfrom, hashBlock, BLOCKREQ_RESULT_NULL_SHAPE,
                        false, fKnownBefore, false, false, -1);
            }
            return true;
        }

        // A.9a.3h: a staking fetch may target an active cold source whose
        // historical parent/index is intentionally non-resident. Validate and
        // store those bytes as MATERIALIZATION only; this never supplies chain
        // authority. Normal connectable blocks publish their accepted position
        // below instead of being written twice.
        bool fStoredStakingMaterialization = false;
        unsigned int nStakingFile = 0;
        unsigned int nStakingBlockPos = 0;
        const bool fPendingStakingMaterialization =
            fHybridSPV && pwalletMain &&
            pwalletMain->IsStakingMaterializationPending(hashBlock);
        if (fPendingStakingMaterialization)
        {
            std::map<uint256, CBlockIndex*>::const_iterator known =
                mapBlockIndex.find(hashBlock);
            if (known != mapBlockIndex.end() && known->second && known->second->nFile > 0)
            {
                nStakingFile = known->second->nFile;
                nStakingBlockPos = known->second->nBlockPos;
                fStoredStakingMaterialization = true;
            }
            else if (mapBlockIndex.count(block.hashPrevBlock) == 0 &&
                     block.CheckBlock() &&
                     block.WriteToDisk(nStakingFile, nStakingBlockPos))
            {
                fStoredStakingMaterialization = true;
            }
        }

        g_fProcessBlockLastDuplicateKnown = false;
        bool fAccepted = fStoredStakingMaterialization
            ? true
            : ProcessBlock(pfrom, &block);
        // authoritative duplicate-block handling: a definitive authoritative
        // duplicate was classified by value inside ProcessBlock. Treat it as an
        // already-known delivery (satisfy the logical request; never record it
        // as a sync-rejected block and never arm a retry).
        if (!fAccepted && g_fProcessBlockLastDuplicateKnown)
            fKnownBefore = true;
        if (fStoredStakingMaterialization)
            pwalletMain->PublishStakingMaterialization(
                hashBlock, nStakingFile, nStakingBlockPos);
        if (fAccepted && fPendingStakingMaterialization)
        {
            std::map<uint256, CBlockIndex*>::const_iterator accepted =
                mapBlockIndex.find(hashBlock);
            if (accepted != mapBlockIndex.end() && accepted->second &&
                accepted->second->nFile > 0)
                pwalletMain->PublishStakingMaterialization(
                    hashBlock, accepted->second->nFile,
                    accepted->second->nBlockPos);
        }
        bool fEffRetryRecorded = false;
        if (fAccepted)
        {
            ClearRejectedBlockForSync(hashBlock);
            RetryOrphanLimitRejectedOnParentConnect(hashBlock, pfrom);
            pfrom->nLastBlockRecv = GetTime();
            std::map<uint256, CBlockIndex*>::iterator miAccepted =
                mapBlockIndex.find(hashBlock);
            if (miAccepted != mapBlockIndex.end())
            {
                pfrom->UpdateBestKnownBlock(
                    miAccepted->second->nHeight, hashBlock);
                if (miAccepted->second->IsInMainChain())
                {
                    ibdmetrics::Get().block_result_accepted_active.fetch_add(
                        1, std::memory_order_relaxed);
                    // EXPTRACE HOOK: block connected to the active chain.
                    ibdexptrace::NoteBlockConnected(hashBlock);
                }
                else if (mapOrphanBlocks.count(hashBlock) != 0)
                    ibdmetrics::Get().block_result_orphan_new.fetch_add(
                        1, std::memory_order_relaxed);
            }
            if (pfrom->nBestKnownHeight > pfrom->nChainHeight)
                pfrom->nChainHeight = pfrom->nBestKnownHeight;
        }
        else
        {
            // EXPTRACE HOOK: block received but not accepted (rejected,
            // duplicate, orphan-limit).  Non-main-chain acceptance is the
            // caller's choice; only hard non-acceptance is counted here.
            ibdexptrace::NoteBlockNotConnected(hashBlock);
        }
        // A delivered block response is no longer an outstanding global
        // anti-duplicate request, even when validation classified it as
        // already-known or orphaned.
        if (fAccepted || fKnownBefore || fOrphanBefore)
        {
            // Logical request satisfied: clear any remaining backup owner slots
            // without arming recovery.  This also lets EraseAlreadyAskedFor
            // remove the global anti-duplicate entry.
            SatisfyBlockLogicalRequest(hashBlock);
            EraseAlreadyAskedForIfUnowned(inv);
        }
        else if (!fKnownBefore && !fOrphanBefore && block.nDoS == 0 &&
                 mapBlockIndex.count(hashBlock) == 0 &&
                 mapOrphanBlocks.count(hashBlock) == 0)
        {
            const bool fOrphanLimitRetrySuppressed =
                fWouldHitIbdOrphanLimit && IsInitialBlockDownload();
            RecordRejectedBlockForSync(
                hashBlock, !fOrphanLimitRetrySuppressed);
            fEffRetryRecorded = !fOrphanLimitRetrySuppressed;
            const int64_t nRejectedUntil = GetTimeMicros() +
                (fOrphanLimitRetrySuppressed
                    ? ORPHAN_LIMIT_REJECT_RETRY_COOLDOWN_US
                    : ALREADY_ASKED_FOR_NEGATIVE_COOLDOWN_US);
            if (fOrphanLimitRetrySuppressed)
                RecordOrphanLimitRejectedBlock(
                    pfrom->GetId(), inv, nRejectedUntil, block.hashPrevBlock);
            // The 120s orphan-limit protection is peer-local only (see
            // RecordOrphanLimitRejectedBlock).  The peer-agnostic map carries
            // only the ordinary short negative cooldown so a different peer is
            // never delayed by the saturating peer's cooldown.
            RecordRejectedBlockGlobalNegativeCooldown(inv);
        }

        if (block.nDoS)
            pfrom->Misbehaving(block.nDoS);

        BlockRequestTraceResult traceResult = BLOCKREQ_RESULT_UNKNOWN;
        if (fTraceBlockRequest)
        {
            std::map<uint256, CBlockIndex*>::const_iterator miAfter =
                mapBlockIndex.find(hashBlock);
            bool fIndexedAfter = miAfter != mapBlockIndex.end();
            bool fOrphanAfter = mapOrphanBlocks.count(hashBlock) != 0;
            bool fActiveChainAfter =
                fIndexedAfter && miAfter->second->IsInMainChain();
            bool fBestChainAfter =
                fIndexedAfter && miAfter->second == pindexBest;
            int nHeightAfter =
                fIndexedAfter ? miAfter->second->nHeight : -1;

            if (fKnownBefore)
                traceResult = BLOCKREQ_RESULT_ALREADY_KNOWN;
            else if (fOrphanBefore)
                traceResult = BLOCKREQ_RESULT_ORPHAN_DUPLICATE;
            else if (fAccepted && fIndexedAfter)
                traceResult = fActiveChainAfter
                    ? BLOCKREQ_RESULT_ACCEPTED_ACTIVE
                    : BLOCKREQ_RESULT_ACCEPTED_INDEXED;
            else if (fAccepted && fOrphanAfter)
                traceResult = BLOCKREQ_RESULT_ORPHAN_NEW;
            else if (fAccepted)
                traceResult = BLOCKREQ_RESULT_TRUE_UNINDEXED;
            else if (fWouldHitIbdOrphanLimit)
                traceResult = BLOCKREQ_RESULT_ORPHAN_LIMIT_IBD;
            else if (block.nDoS == 0 && !fMissingPrevBefore)
                traceResult = BLOCKREQ_RESULT_ACCEPT_FAILED;
            else
                traceResult = BLOCKREQ_RESULT_REJECTED;
            BlockRequestTraceBlockResult(
                pfrom, hashBlock, traceResult, fAccepted,
                fIndexedAfter, fActiveChainAfter,
                fBestChainAfter, nHeightAfter);
            BlockRequestTraceMissingParentResolved(
                pfrom, hashBlock, fAccepted, nHeightAfter);
        }

        if (IBDEfficiencyTraceEnabled())
        {
            std::map<uint256, CBlockIndex*>::const_iterator miEff =
                mapBlockIndex.find(hashBlock);
            bool fIndexedAfter = miEff != mapBlockIndex.end();
            bool fOrphanAfter = mapOrphanBlocks.count(hashBlock) != 0;
            bool fActiveChainAfter =
                fIndexedAfter && miEff->second->IsInMainChain();

            bool fEffAcceptedActive = fAccepted && fActiveChainAfter;
            bool fEffAcceptedSide = fAccepted && fIndexedAfter && !fActiveChainAfter;
            bool fEffOrphanNew = fAccepted && fOrphanAfter;
            bool fEffRejected = !fAccepted;

            bool fEffUnique = !fKnownBefore && !fOrphanBefore;
            bool fEffDuplicateIndexed = fKnownBefore;
            bool fEffDuplicateOrphan = fOrphanBefore;

            IBDEfficiencyRecordBlock(nBlockPayloadBytes,
                                    fSenderInFlightBefore,
                                    fEffUnique,
                                    fEffDuplicateIndexed,
                                    fEffDuplicateOrphan,
                                    fEffAcceptedActive,
                                    fEffAcceptedSide,
                                    fEffOrphanNew,
                                    fEffRejected,
                                    fEffRetryRecorded);
            IBDEfficiencyMaybeSummary(GetTimeMicros());
        }

        // Chain sync continues via headers batch completion and stall recovery.

        if (IsInitialBlockDownload() && pfrom->nExpectedBatchSize > 0)
        {
            pfrom->nBlocksReceivedInBatch++;

            // core perf: the next batch was only requested at 75% of the current
            // one, so a single getblocks/inv round trip (server side refills its
            // token bucket at 1 token/s, >=2 tokens per response) idled the
            // pipeline for seconds at every batch boundary. -ibdprefetchpct=N
            // (1..100, default 75 = unchanged) decides how early the next batch is
            // requested; it changes request pacing only, never validation.
            int64_t nPrefetchPctRaw = 75;
            if (mapArgs.count("-ibdprefetchpct") &&
                !ParseInt64(mapArgs["-ibdprefetchpct"], &nPrefetchPctRaw))
                nPrefetchPctRaw = 75;
            if (nPrefetchPctRaw < 1) nPrefetchPctRaw = 1;
            if (nPrefetchPctRaw > 100) nPrefetchPctRaw = 100;
            int nPrefetchThreshold = (int)(((int64_t)pfrom->nExpectedBatchSize * nPrefetchPctRaw) / 100);

            if (!IbdHeaderSchedulerSelectActive() &&
                !pfrom->fPrefetchSent && pfrom->nBlocksReceivedInBatch >= nPrefetchThreshold)
            {
                if (pfrom->hashLastBlockInBatch != 0 && mapBlockIndex.count(pfrom->hashLastBlockInBatch))
                {
                    CBlockIndex* pindexLast = mapBlockIndex[pfrom->hashLastBlockInBatch];
                    bool fPrefetchSentBefore = pfrom->fPrefetchSent;
                    const bool fQueued = pfrom->PushGetBlocks(
                        pindexLast, uint256(0), ibdmetrics::GETBLOCKS_SOURCE_PREFETCH);
                    pfrom->fPrefetchSent = true;
                    if (BlockRequestTraceEnabled() && fQueued)
                    {
                        BlockRequestTraceGetBlocksTrigger(
                            pfrom, "batch75", hashBlock,
                            pfrom->nBlocksReceivedInBatch,
                            pfrom->nExpectedBatchSize,
                            fPrefetchSentBefore,
                            pfrom->hashLastBlockInBatch,
                            traceResult,
                            pindexLast->GetBlockHash(),
                            pindexLast->nHeight,
                            uint256(0));
                    }
                    if (fDebug)
                        printf("Prefetch: Requesting next batch at %d/%d blocks (from height %d)\n",
                               pfrom->nBlocksReceivedInBatch, pfrom->nExpectedBatchSize, pindexLast->nHeight);
                }
                else if (pindexBest)
                {
                    bool fPrefetchSentBefore = pfrom->fPrefetchSent;
                    const bool fQueued = pfrom->PushGetBlocks(
                        pindexBest, uint256(0), ibdmetrics::GETBLOCKS_SOURCE_PREFETCH);
                    pfrom->fPrefetchSent = true;
                    if (BlockRequestTraceEnabled() && fQueued)
                    {
                        BlockRequestTraceGetBlocksTrigger(
                            pfrom, "batch75", hashBlock,
                            pfrom->nBlocksReceivedInBatch,
                            pfrom->nExpectedBatchSize,
                            fPrefetchSentBefore,
                            pfrom->hashLastBlockInBatch,
                            traceResult,
                            pindexBest->GetBlockHash(),
                            pindexBest->nHeight,
                            uint256(0));
                    }
                    if (fDebug)
                        printf("Prefetch: Requesting next batch at %d/%d blocks (fallback from best height %d)\n",
                               pfrom->nBlocksReceivedInBatch, pfrom->nExpectedBatchSize, pindexBest->nHeight);
                }
            }
        }

        if (pindexBest && pfrom->fSuccessfullyConnected && IsInitialBlockDownload())
        {
            const int64_t nNow = GetTime();
            const bool fPeerAhead = (pfrom->nBestKnownHeight > nBestHeight);
            const bool fPipelineDrained = (pfrom->setBlocksInFlight.size() <= 1 && pfrom->getBlocksIndex.empty());
            const bool fCooldownExpired = (pfrom->nLastGetBlocksTime == 0 || (nNow - pfrom->nLastGetBlocksTime) >= GETBLOCKS_CONTINUE_COOLDOWN_SECONDS);
            ibdmetrics::Get().pipeline_drained_checks.fetch_add(
                1, std::memory_order_relaxed);
            if (!fPeerAhead)
                ibdmetrics::Get().pipeline_drained_skip_not_ahead.fetch_add(
                    1, std::memory_order_relaxed);
            else if (!fCooldownExpired)
                ibdmetrics::Get().pipeline_drained_skip_getblocks_10s_cooldown.fetch_add(
                    1, std::memory_order_relaxed);
            else if (!fPipelineDrained)
                ibdmetrics::Get().pipeline_drained_skip_other_condition.fetch_add(
                    1, std::memory_order_relaxed);
            if (!IbdHeaderSchedulerSelectActive() &&
                fPeerAhead && fPipelineDrained && fCooldownExpired)
            {
                if (fDebugNet)
                {
                    printf("GETBLOCKS_CONTINUE: peer=%s reason=empty-inflight local_height=%d peer_height=%d blocks_in_flight=%zu queued_getblocks=%zu last_getblocks_age=%lld hashContinue=%s\n",
                           pfrom->addr.ToString().c_str(),
                           nBestHeight,
                           pfrom->nBestKnownHeight,
                           pfrom->setBlocksInFlight.size(),
                           pfrom->getBlocksIndex.size(),
                           (long long)(pfrom->nLastGetBlocksTime == 0 ? -1 : (nNow - pfrom->nLastGetBlocksTime)),
                           pfrom->hashContinue.ToString().c_str());
                }
                bool fPrefetchSentBefore = pfrom->fPrefetchSent;
                const bool fQueued = pfrom->PushGetBlocks(
                    pindexBest, uint256(0),
                    ibdmetrics::GETBLOCKS_SOURCE_CONTINUATION);
                if (fQueued)
                    ibdmetrics::Get().pipeline_drained_getblocks_queued.fetch_add(
                        1, std::memory_order_relaxed);
                if (BlockRequestTraceEnabled() && fQueued)
                {
                    BlockRequestTraceGetBlocksTrigger(
                        pfrom, "pipeline-drained", hashBlock,
                        pfrom->nBlocksReceivedInBatch,
                        pfrom->nExpectedBatchSize,
                        fPrefetchSentBefore,
                        pfrom->hashLastBlockInBatch,
                        traceResult,
                        pindexBest->GetBlockHash(),
                        pindexBest->nHeight,
                        uint256(0));
                }
            }
        }
    }


    else if (strCommand == "getaddr")
    {
        // Don't return addresses older than nCutOff timestamp
        int64_t nCutOff = GetTime() - (nNodeLifespan * 24 * 60 * 60);
        pfrom->vAddrToSend.clear();
        vector<CAddress> vAddr = addrman.GetAddr();
        for (const CAddress &addr : vAddr)
            if(addr.nTime > nCutOff)
                pfrom->PushAddress(addr);
    }


    else if (strCommand == "mempool")
    {
        std::vector<uint256> vtxid;
        mempool.queryHashes(vtxid);
        vector<CInv> vInv;
        for (unsigned int i = 0; i < vtxid.size(); i++) {
            CInv inv(MSG_TX, vtxid[i]);
            vInv.push_back(inv);
            if (i == (MAX_INV_SZ - 1))
                    break;
        }
        if (vInv.size() > 0)
            pfrom->PushMessage("inv", vInv);
    }


    else if (strCommand == "ping")
    {
        if (pfrom->nVersion > BIP0031_VERSION)
        {
            uint64_t nonce = 0;
            vRecv >> nonce;
            // Echo the message back with the nonce. This allows for two useful features:
            //
            // 1) A remote node can quickly check if the connection is operational
            // 2) Remote nodes can measure the latency of the network thread. If this node
            //    is overloaded it won't respond to pings quickly and the remote node can
            //    avoid sending us more work, like chain download requests.
            //
            // The nonce stops the remote getting confused between different pings: without
            // it, if the remote node sends a ping once per second and this node takes 5
            // seconds to respond to each, the 5th ping the remote sends would appear to
            // return very quickly.
            pfrom->PushMessage("pong", nonce);
        }
    }


    else if (strCommand == "pong")
    {
        int64_t pingUsecEnd = nTimeReceived;
        uint64_t nonce = 0;
        size_t nAvail = vRecv.in_avail();
        bool bPingFinished = false;
        std::string sProblem;
        int nPongResult = PONG_RESULT_UNSOLICITED;

        if (nAvail >= sizeof(nonce)) {
            vRecv >> nonce;

            // Only process pong message if there is an outstanding ping (old ping without nonce should never pong)
            if (pfrom->nPingNonceSent != 0) {
                if (nonce == pfrom->nPingNonceSent) {
                    // Matching pong received, this ping is no longer outstanding
                    bPingFinished = true;
                    nPongResult = PONG_RESULT_MATCHED;
                    int64_t pingUsecTime = pingUsecEnd - pfrom->nPingUsecStart;
                    if (pingUsecTime > 0) {
                        // Successful ping time measurement, replace previous
                        pfrom->nPingUsecTime = pingUsecTime;
                        if (fDebug) { printf("Ping time for peer %s: %.1f msec\n", pfrom->addr.ToString().c_str(), ((double)pfrom->nPingUsecTime) / 1000.0); }
                    } else {
                        // This should never happen
                        sProblem = "Timing mishap";
                    }
                } else {
                    // Nonce mismatches are normal when pings are overlapping
                    sProblem = "Nonce mismatch";
                    nPongResult = PONG_RESULT_WRONG_NONCE;
                    if (nonce == 0) {
                        // This is most likely a bug in another implementation somewhere, cancel this ping
                        bPingFinished = true;
                        sProblem = "Nonce zero";
                        nPongResult = PONG_RESULT_NONCE_ZERO;
                    }
                }
            } else {
                sProblem = "Unsolicited pong without ping";
            }
        } else {
            // This is most likely a bug in another implementation somewhere, cancel this ping
            bPingFinished = true;
            sProblem = "Short payload";
            nPongResult = PONG_RESULT_SHORT_PAYLOAD;
        }

        if (!(sProblem.empty())) {
            printf("pong %s %s: %s, %" PRIx64" expected, %" PRIx64" received, %zu bytes\n"
                , pfrom->addr.ToString().c_str()
                , pfrom->strSubVer.c_str()
                , sProblem.c_str()
                , pfrom->nPingNonceSent
                , nonce
                , nAvail);
        }
        if (PingLifecycleTraceEnabled())
            PingLifecycleTracePongResult(pfrom, nonce, nPongResult);
        if (bPingFinished) {
            pfrom->nPingNonceSent = 0;
        }
    }


    else if (strCommand == "alert")
    {
        CAlert alert;
        vRecv >> alert;

        uint256 alertHash = alert.GetHash();
        if (pfrom->setKnown.count(alertHash) == 0)
        {
            if (alert.ProcessAlert())
            {
                // Relay
                pfrom->setKnown.insert(alertHash);
                {
                    LOCK(cs_vNodes);
                    for (CNode* pnode : vNodes)
                        alert.RelayTo(pnode);
                }
            }
            else {
                // Small DoS penalty so peers that send us lots of
                // duplicate/expired/invalid-signature/whatever alerts
                // eventually get banned.
                // This isn't a Misbehaving(100) (immediate ban) because the
                // peer might be an older or different implementation with
                // a different signature key, etc.
                pfrom->Misbehaving(10);
            }
        }
    }


    else if (strCommand == "filterload")
    {
        if (vRecv.size() > MAX_BLOOM_FILTER_SIZE + 100)  // +100 for serialization overhead
        {
            pfrom->Misbehaving(100);
            return false;
        }
        CBloomFilter filter;
        vRecv >> filter;

        if (!filter.IsWithinSizeConstraints())
        {
            pfrom->Misbehaving(100);
        }
        else
        {
            LOCK(pfrom->cs_filter);
            delete pfrom->pfilter;
            pfrom->pfilter = new CBloomFilter(filter);
            pfrom->pfilter->UpdateEmptyFull();
        }
        pfrom->fRelayTxes = true;
    }


    else if (strCommand == "filteradd")
    {
        std::vector<unsigned char> vData;
        vRecv >> vData;

        if (vData.size() > MAX_SCRIPT_ELEMENT_SIZE)
        {
            pfrom->Misbehaving(100);
        }
        else
        {
            LOCK(pfrom->cs_filter);
            if (pfrom->pfilter)
            {
                pfrom->pfilter->insert(vData);
            }
            else
            {
                pfrom->Misbehaving(100);
            }
        }
    }


    else if (strCommand == "filterclear")
    {
        LOCK(pfrom->cs_filter);
        delete pfrom->pfilter;
        pfrom->pfilter = new CBloomFilter();
        pfrom->fRelayTxes = true;
    }


    else if (strCommand == "merkleblock")
    {
        CMerkleBlock merkleBlock;
        vRecv >> merkleBlock;
        std::vector<uint256> vMatch;
        if (merkleBlock.txn.ExtractMatches(vMatch) != merkleBlock.header.hashMerkleRoot)
        {
            pfrom->Misbehaving(100);
            return error("merkleblock: Invalid merkle root");
        }

        if (fDebug)
            printf("SPV: Received merkleblock with %u matched transactions\n", (unsigned int)vMatch.size());

        if (fHybridSPV && pwalletMain)
        {
            uint256 hashBlock = Tribus(BEGIN(merkleBlock.header.nVersion), END(merkleBlock.header.nNonce));

            // Global order: cs_main -> cs_wallet -> cs_spvutxos.  Keep current
            // authority stable through publication; UpdateSPVUtxo rechecks under
            // the same cs_main transaction and never acquires cs_main itself.
            LOCK2(cs_main, pwalletMain->cs_wallet);
            int nHeight = 0;
            ColdHotSeamSnapshot source;
            std::string sourceError;
            const ColdHotSeamResult authority =
                GetStakingSourceAuthority(hashBlock, &source, &sourceError);
            if (authority != COLD_HOT_SEAM_OK)
            {
                if (fDebug)
                    printf("SPV: Ignoring merkleblock without current authority: %s\n", hashBlock.ToString().c_str());
            }
            else
            {
                nHeight = source.snapshot.height;
                CPartialMerkleTree txnCopy = merkleBlock.txn;
                std::vector<uint256> vMatchCopy;
                txnCopy.ExtractMatches(vMatchCopy);

                for (const uint256& txhash : vMatch)
                {
                    int nTxIndex = -1;
                    for (int i = 0; i < (int)vMatchCopy.size(); i++)
                    {
                        if (vMatchCopy[i] == txhash)
                        {
                            nTxIndex = i;
                            break;
                        }
                    }

                    std::map<uint256, CWalletTx>::iterator wit = pwalletMain->mapWallet.find(txhash);
                    if (wit != pwalletMain->mapWallet.end())
                    {
                        const CWalletTx& wtx = wit->second;
                        for (unsigned int n = 0; n < wtx.vout.size(); n++)
                        {
                            if (pwalletMain->IsMine(wtx.vout[n]))
                            {
                                COutPoint outpoint(txhash, n);
                                SPVUtxo utxo(txhash, n, wtx.vout[n].nValue,
                                             nHeight, hashBlock, wtx.nTime,
                                             wtx.vout[n].scriptPubKey);
                                utxo.hashMerkleRoot = merkleBlock.header.hashMerkleRoot;
                                utxo.nTxIndex = nTxIndex;
                                utxo.fHaveBlock = true;
                                utxo.fVerified = (nTxIndex >= 0 && nHeight > 0);
                                pwalletMain->UpdateSPVUtxo(outpoint, utxo);
                            }
                        }
                    }
                }
            }
        }
    }


    else
    {
        //ProcessMessageCollateralN(pfrom, strCommand, vRecv);
        ProcessMessageCollateralnode(pfrom, strCommand, vRecv);

        // Ignore unknown commands for extensibility
    }


    // Update the last seen time for this node's address
    if (pfrom->fNetworkNode)
        if (strCommand == "version" || strCommand == "addr" || strCommand == "inv" || strCommand == "getdata" || strCommand == "ping")
            AddressCurrentlyConnected(pfrom->addr);


    return true;
}

void (*g_processMessagesPostExtractHook)() = NULL;

static const unsigned int IBD_REQUESTED_BLOCK_BURST_LIMIT = 32;

static bool IsRequestedBlockMessage(CNode* pfrom, const CNetMessage& message)
{
    if (pfrom == NULL || !message.complete() || !message.hdr.IsValid() ||
        message.hdr.GetCommand() != "block")
        return false;

    try
    {
        CDataStream blockStream(message.vRecv.begin(),
                                message.vRecv.begin() + message.hdr.nMessageSize,
                                SER_NETWORK, pfrom->nRecvVersion);
        CBlock block;
        blockStream >> block;
        NodeId ownerPeer = -1;
        BlockRequestOwnerState ownerState = BLOCK_REQUEST_OWNER_QUEUED;
        if (!GetBlockRequestOwnerDetails(block.GetHash(), &ownerPeer,
                                         &ownerState, NULL) ||
            ownerPeer != pfrom->GetId())
            return false;
        return ownerState == BLOCK_REQUEST_OWNER_IN_FLIGHT ||
               pfrom->setBlocksInFlight.count(block.GetHash()) != 0;
    }
    catch (const std::exception&)
    {
        return false;
    }
}

static size_t FindRequestedBlockMessage(CNode* pfrom, size_t nStart,
                                        size_t nMaxMessages)
{
    if (pfrom == NULL || pfrom->vRecvMsg.empty())
        return std::numeric_limits<size_t>::max();

    const size_t nQueueSize = pfrom->vRecvMsg.size();
    if (nStart >= nQueueSize)
        nStart = 0;
    const size_t nCount = std::min(nMaxMessages, nQueueSize - nStart);
    for (size_t j = 0; j < nCount; ++j)
    {
        const size_t i = nStart + j;
        const CNetMessage& candidate = pfrom->vRecvMsg[i];
        if (!candidate.complete())
            break;
        if (IsRequestedBlockMessage(pfrom, candidate))
            return i;
    }
    return std::numeric_limits<size_t>::max();
}

// requires LOCK(cs_vRecvMsg)
bool ProcessMessages(CNode* pfrom, CCriticalBlock& recvLock,
                     unsigned int nBlockBurstDepth)
{
    //if (fDebug)
    //    printf("ProcessMessages(%zu messages)\n", pfrom->vRecvMsg.size());

    //
    // Message format
    //  (4) message start
    //  (12) command
    //  (4) size
    //  (4) checksum
    //  (x) data
    //
    bool fOk = true;

    size_t nPriorityIndex = std::numeric_limits<size_t>::max();
    size_t nPriorityScannedBytes = 0;
    size_t nPriorityScannedMessages = 0;
    size_t nRequestedBlockIndex = std::numeric_limits<size_t>::max();
    uint8_t nPriorityClass = 0;
    if (IbdHeadersControlPlaneEnabled() && !fSPVMode &&
        (nBlockBurstDepth > 0 || !pfrom->fIbdHeaderPriorityNeedsFifo) &&
        !pfrom->vRecvMsg.empty())
    {
        const size_t nMaxMessages = 256;
        const size_t nMaxBytes = 16 * 1024 * 1024;
        const size_t nQueueSize = pfrom->vRecvMsg.size();
        const size_t nStart = pfrom->nIbdPriorityScanOffset < nQueueSize ? pfrom->nIbdPriorityScanOffset : 0;
        size_t nHeaderIndex = std::numeric_limits<size_t>::max();
        size_t nBlockIndex = std::numeric_limits<size_t>::max();
        const size_t nScanCount = std::min(nMaxMessages, nQueueSize - nStart);
        for (size_t j = 0; j < nScanCount; ++j)
        {
            const size_t i = nStart + j;
            CNetMessage& candidate = pfrom->vRecvMsg[i];
            if (!candidate.complete()) break;
            if (candidate.hdr.nMessageSize > nMaxBytes - nPriorityScannedBytes) break;
            ++nPriorityScannedMessages;
            nPriorityScannedBytes += candidate.hdr.nMessageSize;
            if (!candidate.hdr.IsValid()) continue;
            uint256 candidateHash = Hash(candidate.vRecv.begin(), candidate.vRecv.begin() + candidate.hdr.nMessageSize);
            unsigned int candidateChecksum = 0;
            memcpy(&candidateChecksum, &candidateHash, sizeof(candidateChecksum));
            if (candidateChecksum != candidate.hdr.nChecksum) continue;
            const std::string command = candidate.hdr.GetCommand();
            if (command == "headers" && nHeaderIndex == std::numeric_limits<size_t>::max()) nHeaderIndex = i;
            else if (command == "block")
            {
                if (nBlockIndex == std::numeric_limits<size_t>::max()) nBlockIndex = i;
                if (IsRequestedBlockMessage(pfrom, candidate) && nRequestedBlockIndex == std::numeric_limits<size_t>::max()) nRequestedBlockIndex = i;
            }
        }
        const size_t nPreferredBlock = nRequestedBlockIndex;
        if (nBlockBurstDepth > 0 && nPreferredBlock != std::numeric_limits<size_t>::max())
        { nPriorityIndex = nPreferredBlock; nPriorityClass = 1; }
        else if (nPreferredBlock != std::numeric_limits<size_t>::max() && (nHeaderIndex == std::numeric_limits<size_t>::max() || pfrom->nIbdPriorityLastClass != 1))
        { nPriorityIndex = nPreferredBlock; nPriorityClass = 1; }
        else if (nHeaderIndex != std::numeric_limits<size_t>::max())
        { nPriorityIndex = nHeaderIndex; nPriorityClass = 2; }
        else if (nBlockIndex != std::numeric_limits<size_t>::max())
        { nPriorityIndex = nBlockIndex; nPriorityClass = 1; }
        if (nPriorityScannedMessages != 0) pfrom->nIbdPriorityScanOffset = (nStart + nPriorityScannedMessages) % nQueueSize;
    }
    const bool fPrioritySelected =
        nPriorityIndex != std::numeric_limits<size_t>::max();
    const bool fSelectedRequestedBlock =
        fPrioritySelected && nPriorityClass == 1 &&
        nPriorityIndex == nRequestedBlockIndex;
    if (fPrioritySelected) {
        pfrom->fIbdHeaderPriorityNeedsFifo = true;
        pfrom->nIbdPriorityLastClass = nPriorityClass;
    }

    if (!fPrioritySelected && !pfrom->vRecvGetData.empty())
        ProcessGetData(pfrom);

    // this maintains the order of responses
    if (!fPrioritySelected && !pfrom->vRecvGetData.empty()) return fOk;

    std::unique_ptr<CNetMessage> pExtracted;
    int64_t nCompleteWaiting = 0;
    std::deque<CNetMessage>::iterator it = pfrom->vRecvMsg.begin();
    if (fPrioritySelected)
        it += nPriorityIndex;
    while (!pfrom->fDisconnect && it != pfrom->vRecvMsg.end()) {
        // Don't bother if send buffer is too full to respond anyway
        if (pfrom->nSendSize >= SendBufferSize())
            break;

        // get next message
        CNetMessage& queuedMsg = *it;

        //if (fDebug)
        //    printf("ProcessMessages(message %u msgsz, %zu bytes, complete:%s)\n",
        //            queuedMsg.hdr.nMessageSize, queuedMsg.vRecv.size(),
        //            queuedMsg.complete() ? "Y" : "N");

        // end, if an incomplete message is found
        if (!queuedMsg.complete())
            break;

        if (!fPrioritySelected && pfrom->fIbdHeaderPriorityNeedsFifo)
            pfrom->fIbdHeaderPriorityNeedsFifo = false;
        // Move and erase exactly one complete frame while the receive-queue
        // lock is held. No queue reference survives recvLock.Unlock().
        for (std::deque<CNetMessage>::const_iterator itWait = it + 1;
             itWait != pfrom->vRecvMsg.end(); ++itWait)
            if (itWait->complete())
                ++nCompleteWaiting;
        pExtracted.reset(new CNetMessage(std::move(queuedMsg)));
        pfrom->vRecvMsg.erase(it);
        if (nPriorityIndex != std::numeric_limits<size_t>::max() && pfrom->nIbdPriorityScanOffset > nPriorityIndex)
            --pfrom->nIbdPriorityScanOffset;
        if (pfrom->nIbdPriorityScanOffset >= pfrom->vRecvMsg.size())
            pfrom->nIbdPriorityScanOffset = 0;
        recvLock.Unlock();
        if (g_processMessagesPostExtractHook)
            g_processMessagesPostExtractHook();
        CNetMessage& msg = *pExtracted;

        // Scan for message start
        if (memcmp(msg.hdr.pchMessageStart, pchMessageStart, sizeof(pchMessageStart)) != 0) {
            printf("\n\nPROCESSMESSAGE: INVALID MESSAGESTART\n\n");
            fOk = false;
            break;
        }

        // Read header
        CMessageHeader& hdr = msg.hdr;
        if (!hdr.IsValid())
        {
            printf("\n\nPROCESSMESSAGE: ERRORS IN HEADER %s\n\n\n", hdr.GetCommand().c_str());
            break;
        }
        string strCommand = hdr.GetCommand();

        // Message size
        unsigned int nMessageSize = hdr.nMessageSize;

        // Checksum
        CDataStream& vRecv = msg.vRecv;
        uint256 hash = Hash(vRecv.begin(), vRecv.begin() + nMessageSize);
        unsigned int nChecksum = 0;
        memcpy(&nChecksum, &hash, sizeof(nChecksum));
        if (nChecksum != hdr.nChecksum)
        {
            printf("ProcessMessages(%s, %u bytes) : CHECKSUM ERROR nChecksum=%08x hdr.nChecksum=%08x\n",
               strCommand.c_str(), nMessageSize, nChecksum, hdr.nChecksum);
            break;
        }

        RecordP2PMessageStat(pfrom, strCommand, nMessageSize, true);

        // Process message
        bool fRet = false;
        try
        {
            if (ibdactivepath::IBDActivePathTraceEnabled() &&
                strCommand == "block")
            {
                ibdactivepath::RecordBlockDispatchDelay(
                    std::max<int64_t>(0, GetTimeMicros() - msg.nTime),
                    nCompleteWaiting);
            }
            if (PingLifecycleTraceEnabled() && strCommand == "pong")
                PingLifecycleTracePongProcessBegin(pfrom, msg.nTime);
            if (IbdHeadersControlPlaneEnabled() && strCommand == "headers")
                printf("IBD_HEADER_DISPATCH event=dispatch_begin peer=%lld frame_us=%lld dispatch_us=%lld priority=%d\n",
                       (long long)pfrom->GetId(), (long long)msg.nTime,
                       (long long)GetTimeMicros(), fPrioritySelected ? 1 : 0);
            fRet = ProcessMessage(pfrom, strCommand, vRecv, msg.nTime);
            boost::this_thread::interruption_point();
        }
        catch (std::ios_base::failure& e)
        {
            if (strstr(e.what(), "end of data"))
            {
				if(fDebug)
					// Allow exceptions from under-length message on vRecv
					printf("ProcessMessages(%s, %u bytes) : Exception '%s' caught, normally caused by a message being shorter than its stated length\n", strCommand.c_str(), nMessageSize, e.what());
            }
            else if (strstr(e.what(), "size too large"))
            {
                printf("ProcessMessages(%s, %u bytes) : Oversized data from peer=%s - '%s'\n",
                       strCommand.c_str(), nMessageSize, pfrom->addr.ToString().c_str(), e.what());
                Misbehaving(pfrom->GetId(), 50);  // Severe penalty for oversized messages
            }
            else if (strstr(e.what(), "non-canonical"))
            {
                printf("ProcessMessages(%s, %u bytes) : Non-canonical encoding from peer=%s - '%s'\n",
                       strCommand.c_str(), nMessageSize, pfrom->addr.ToString().c_str(), e.what());
                Misbehaving(pfrom->GetId(), 20);  // Penalty for non-canonical encoding
            }
            else
            {
                PrintExceptionContinue(&e, "ProcessMessages()");
            }
        }
        catch (boost::thread_interrupted) {
            throw;
        }
        catch (std::exception& e) {
            PrintExceptionContinue(&e, "ProcessMessages()");
        } catch (...) {
            PrintExceptionContinue(NULL, "ProcessMessages()");
        }

        if (!fRet)
            printf("ProcessMessage(%s, %u bytes) FAILED\n", strCommand.c_str(), nMessageSize);

        if (strCommand == "block" &&
            (fSelectedRequestedBlock ||
             IsRequestedBlockMessage(pfrom, msg)) &&
            nBlockBurstDepth + 1 < IBD_REQUESTED_BLOCK_BURST_LIMIT)
        {
            TRY_LOCK(pfrom->cs_vRecvMsg, burstLock);
            if (burstLock)
            {
                const size_t nNext = FindRequestedBlockMessage(
                    pfrom, pfrom->nIbdPriorityScanOffset, 256);
                if (nNext != std::numeric_limits<size_t>::max())
                    return ProcessMessages(pfrom, burstLock,
                                           nBlockBurstDepth + 1);
            }
        }
        break;
    }

    return fOk;
}


bool SendMessages(CNode* pto, bool fSendTrickle,
                  const std::vector<CNode*>& vNodesCopy)
{
    RecoveryResponseResult recoveryResult;
    if (pto->ExpireRecoveryResponseWindow(GetTimeMicros(), recoveryResult) &&
        BlockRequestTraceEnabled())
        printf("%s\n", FormatRecoveryResponseSummary(
            pto->GetId(), recoveryResult).c_str());
    if (pto->ExpireGetBlocksOutstanding() && BlockRequestTraceEnabled())
        printf("BLOCKREQTRACE time_us=%lld event=GETBLOCKS_OUTSTANDING_TIMEOUT peer=%d\n",
               (long long)GetTimeMicros(), pto->GetId());
    if (pto->nVersion == 0)
        return true;

    bool pingSend = false;
    if (pto->fPingQueued) {
        pingSend = true;
    }
    if (pto->nPingNonceSent == 0 && pto->nPingUsecStart + PING_INTERVAL * 1000000 < GetTimeMicros()) {
        pingSend = true;
    }
    if (pingSend) {
        uint64_t nonce = 0;
        while (nonce == 0) {
            RAND_bytes((unsigned char*)&nonce, sizeof(nonce));
        }
        if (PingLifecycleTraceEnabled()) {
            if (pto->nPingNonceSent != 0)
                PingLifecycleTraceReplaced(pto, pto->nPingNonceSent);
            PingLifecycleTraceScheduled(pto, nonce);
        }
        pto->fPingQueued = false;
        pto->nPingUsecStart = GetTimeMicros();
        pto->nPingQueuedUsec = GetTimeMicros();
        if (pto->nVersion > BIP0031_VERSION) {
            pto->nPingNonceSent = nonce;
            pto->PushMessage("ping", nonce);
        } else {
            pto->nPingNonceSent = 0;
            pto->PushMessage("ping");
        }
        if (PingLifecycleTraceEnabled())
            PingLifecycleTraceQueuedSend(pto, nonce);
    }



    //
    // getblocks: handled OUTSIDE cs_main to prevent IBD stall when GUI
    // thread holds cs_main (Qt refreshWallet LOCK2).  CBlockLocator
    // construction only reads pprev pointers — same pattern used by the
    // sync-stall-recovery path above.
    //
    if (pto->fStartSync && !fImporting && !fReindex) {
        pto->fStartSync = false;
        if (!fSPVMode && !IbdHeaderSchedulerSelectActive() &&
            pto->CanAdvanceBlockSync(nBestHeight))
        {
            if (!pto->fInitialSyncRequestSent &&
                pto->PushGetBlocks(
                    pindexBest, uint256(0), ibdmetrics::GETBLOCKS_SOURCE_INITIAL))
                pto->fInitialSyncRequestPending = true;
        }
    }

    {
        // Single-flight getblocks flush: send at most one request per peer per
        // SendMessages pass, and only when no outstanding cycle is active.
        // The single-flight gate lives here (not in PushGetBlocks) so an
        // inv-continuation or recovery intent is never silently dropped while
        // a cycle is active — it coalesces into the bounded pending slot and
        // flushes once the outstanding cycle closes or expires.
        if (!pto->HasOutstandingGetBlocks() &&
            !pto->getBlocksIndex.empty())
        {
            // Stage F (L6c): the queued begin is a stable HASH, never a
            // CBlockIndex*. The getblocks locator is reconstructed by the Block
            // Index Manager through by-value ancestry — no mapBlockIndex, no
            // pointer graph, no resident index.
            const uint256 hashBegin = pto->getBlocksIndex[0];
            const uint256 hashStop = pto->getBlocksHash[0];
            const uint64_t nRecoveryId =
                pto->getBlocksRecoveryIds.size() > 0
                    ? pto->getBlocksRecoveryIds[0] : 0;
            const ibdmetrics::GetBlocksSource getBlocksSource =
                pto->getBlocksSources.size() > 0
                    ? pto->getBlocksSources[0]
                    : ibdmetrics::GETBLOCKS_SOURCE_OTHER;
            int nBeginHeight = -1;
            CBlockLocator getBlocksLocator;
            {
                BlockIndexManager& locatorManager = GetBlockIndexManager();
                std::string locatorError;
                if (hashBegin != uint256(0))
                {
                    BlockIndexSnapshot beginSnap;
                    if (locatorManager.LookupByHash(hashBegin, &beginSnap, &locatorError) ==
                        BLOCK_INDEX_MANAGER_OK)
                        nBeginHeight = beginSnap.height;
                }
                std::vector<uint256> vLocatorHashes;
                if (locatorManager.GetLocatorHashes(hashBegin, &vLocatorHashes, &locatorError) ==
                    BLOCK_INDEX_MANAGER_OK)
                {
                    // Authoritative runtime: locator is manager-backed and fully
                    // pointer-free (no mapBlockIndex, no CBlockIndex*).
                    getBlocksLocator = CBlockLocator(vLocatorHashes);
                }
                else
                {
                    // Transitional non-authoritative fallback. This runtime is not
                    // (yet) served by the authoritative manager, so the locator is
                    // rebuilt from the begin HASH via the pre-existing
                    // CBlockLocator(uint256) path (which consults mapBlockIndex).
                    // The queue stores NO CBlockIndex*; this branch is physical-
                    // deletion-gated on the manager answering for every begin
                    // (Stage F ledger L6c: deletion gate = mapBlockIndex empty,
                    // pindexBest NULL, authoritative V2 available).
                    getBlocksLocator = CBlockLocator(hashBegin);
                    if (getBlocksLocator.IsNull())
                        return true; // unresolvable begin: benign deferral
                }
            }
            if (fDebugNet)
                printf("Pushing getblocks %s to %s\n\n",
                       hashBegin.ToString().c_str(),
                       hashStop.ToString().c_str());
            if (fDebug)
                printf("GETBLOCKS_SEND peer=%d locator_height=%d locator_hash=%s stop=%s source=%s local_best_height=%d\n",
                       pto->GetId(),
                       nBeginHeight,
                       hashBegin != uint256(0) ? hashBegin.ToString().c_str() : "null",
                       hashStop.ToString().c_str(),
                       ibdexptrace::GetBlocksSourceName((int)getBlocksSource),
                       nBestHeight);
            RecoveryTraceSend(pto, nRecoveryId, hashBegin, nBeginHeight, hashStop, 1);
            pto->PushMessage("getblocks",
                             getBlocksLocator, hashStop);
            ibdmetrics::RecordGetBlocksWireSent(getBlocksSource);
            ibdactivepath::RecordGetBlocksWireSent();
            pto->SetOutstandingGetBlocks(getBlocksSource, hashStop);
            ibdmetrics::GetBlocksOutstandingAdd(1);
            // Arm the frontier response expectation when the flushed request
            // used the current active-tip locator (index == best and no stop
            // hash).  Its first unknown block inv may be admitted past a zero
            // deferred budget so the connectable frontier block can be
            // requested; the exemption is invalidated if the tip advances.
            if (hashBegin == (pindexBest ? pindexBest->GetBlockHash() : uint256(0)) && hashStop == uint256(0))
            {
                if (!pto->fFrontierResponsePending)
                    ibdmetrics::FrontierResponsePendingAdd(1);
                pto->fFrontierResponsePending = true;
                ibdmetrics::Get().frontier_response_armed.fetch_add(
                    1, std::memory_order_relaxed);
                pto->nFrontierLocatorHeight =
                    pindexBest ? pindexBest->nHeight : -1;
            }
            if (nRecoveryId == 0 && pto->fInitialSyncRequestPending)
            {
                pto->fInitialSyncRequestPending = false;
                pto->fInitialSyncRequestSent = true;
            }
            // This is the narrowest common point at which ANY block-sync
            // getblocks has actually been committed for transmission: every
            // source (initial sync, INV/orphan continuation, checkpoints,
            // wallet rescan) funnels through PushGetBlocks and is flushed
            // here.  Arm stalled-sync recovery exactly once per ordinary
            // (non-recovery) request to a peer that can advance block sync.
            RecordOrdinaryGetBlocksCommitted(
                GetTime(), nRecoveryId,
                pto->CanAdvanceBlockSync(nBestHeight));

            ibdmetrics::GetBlocksQueuedAdd(-1, true);
            pto->getBlocksIndex.clear();
            pto->getBlocksHash.clear();
            pto->getBlocksRecoveryIds.clear();
            pto->getBlocksSources.clear();
        }
    }

    {
        CSyncLockDiagnostics sendLockDiagnostics(
            "SendMessages", "cs_main");
        ibdmetrics::Get().refill_sendmessages_passes.fetch_add(
            1, std::memory_order_relaxed);
        TRY_LOCK(cs_main, lockMain);
        if (lockMain)
        {
            sendLockDiagnostics.Acquired();
            {
                CSyncLockPhase phase("SendMessages", "ibd_refill_scheduler");
                if (IbdHeaderSchedulerSelectActive())
                    RefillOrderedHeaderBlockRequests(pto, vNodesCopy);
                else
                    RefillDeferredBlockRequests(pto, vNodesCopy);
            }

        if (fSPVMode && pto->getHeadersSync.IsTimedOut(GetTime()))
            pto->PushGetHeaders(CBlockLocator(pindexBest), uint256(0), "timeout-retry");

        if (IbdHeadersControlPlaneEnabled() && !fSPVMode &&
            pto->getHeadersSync.IsTimedOut(GetTime()))
        {
            CBlockLocator observerLocator;
            if (PrepareIbdHeadersObserverRequest(pto, observerLocator))
                pto->PushGetHeaders(observerLocator, uint256(0), "ibd-observe-timeout");
        }

        {
            CSyncLockPhase phase("SendMessages", "dandelion");
        if (dandelionState.IsEnabled())
        {
            std::vector<int> vPeerIds;
            {
                TRY_LOCK(cs_vNodes, lockNodes);
                if (lockNodes)
                {
                    for (CNode* pnode : vNodes)
                        vPeerIds.push_back(pnode->GetId());
                }
            }
            if (!vPeerIds.empty())
                dandelionRouter.UpdateEpoch(GetTime(), vPeerIds);

            std::vector<uint256> vFluff = dandelionState.CheckStemTimeouts(GetTime());
            for (const uint256& txHash : vFluff)
            {
                LOCK(cs_mapRelay);
                CInv inv(MSG_TX, txHash);
                if (mapRelay.count(inv))
                    RelayInventory(inv);
            }
        }

        }
        // Resend wallet transactions that haven't gotten in a block yet
        // Except during reindex, importing and IBD, when old wallet
        // transactions become unconfirmed and spams other nodes.
        if (!fReindex && !IsInitialBlockDownload())
        {
            CSyncLockPhase phase("SendMessages", "wallet_resend");
            ResendWalletTransactions();
        }

        // Address refresh broadcast
        {
            CSyncLockPhase phase("SendMessages", "address_refresh");
            static int64_t nLastRebroadcast;
        if (!IsInitialBlockDownload() && (GetTime() - nLastRebroadcast > 24 * 60 * 60))
        {
            {
                TRY_LOCK(cs_vNodes, lockNodes);
                if (lockNodes)
                {
                    for (CNode* pnode : vNodes)
                    {
                        // Periodically clear setAddrKnown to allow refresh broadcasts
                        if (nLastRebroadcast)
                            pnode->setAddrKnown.clear();

                        // Rebroadcast our address
                        if (!fNoListen)
                        {
                            CAddress addr = GetLocalAddress(&pnode->addr);
                            if (addr.IsRoutable())
                                pnode->PushAddress(addr);
                        }
                    }
                    nLastRebroadcast = GetTime();
                }
            }
        }
        }

        //
        // Message: addr
        //
        {
            CSyncLockPhase phase("SendMessages", "addr_message");
        if (fSendTrickle)
        {
            vector<CAddress> vAddr;
            vAddr.reserve(pto->vAddrToSend.size());
            for (const CAddress& addr : pto->vAddrToSend)
            {
                // returns true if wasn't already contained in the set
                if (pto->setAddrKnown.insert(addr).second)
                {
                    vAddr.push_back(addr);
                    // receiver rejects addr messages larger than 1000
                    if (vAddr.size() >= 1000)
                    {
                        pto->PushMessage("addr", vAddr);
                        vAddr.clear();
                    }
                }
            }
            pto->vAddrToSend.clear();
            if (!vAddr.empty())
                pto->PushMessage("addr", vAddr);
        }
        }

        // A getblocks reply is protocol inventory, even when the peer prefers
        // headers for unsolicited block announcements.
        {
            CSyncLockPhase phase("SendMessages", "getblocks_inventory");
        vector<CInv> vGetBlocksInv;
        {
            LOCK(pto->cs_inventory);
            vGetBlocksInv.swap(pto->vGetBlocksInventoryToSend);
            for (const CInv& inv : vGetBlocksInv)
                pto->setInventoryKnown.insert(inv);
        }
        if (!vGetBlocksInv.empty())
        {
            vector<CInv> vResponse;
            vResponse.reserve(std::min((size_t)1000, vGetBlocksInv.size()));
            for (const CInv& inv : vGetBlocksInv)
            {
                vResponse.push_back(inv);
                if (vResponse.size() >= 1000)
                {
                    pto->PushMessage("inv", vResponse);
                    vResponse.clear();
                }
            }
            if (!vResponse.empty())
                pto->PushMessage("inv", vResponse);
        }
        }

        //
        // Message: inventory
        //
        {
            CSyncLockPhase phase("SendMessages", "inventory_construction");
        vector<CInv> vInv;
        vector<CInv> vInvWait;
        vector<CBlock> vBlockHeaders;
        {
            LOCK(pto->cs_inventory);
            vInv.reserve(pto->vInventoryToSend.size());
            vInvWait.reserve(pto->vInventoryToSend.size());
            for (const CInv& inv : pto->vInventoryToSend)
            {
                if (pto->setInventoryKnown.count(inv))
                    continue;

                // trickle out tx inv to protect privacy
                if (inv.type == MSG_TX && !fSendTrickle)
                {
                    // 1/4 of tx invs blast to all immediately
                    static uint256 hashSalt;
                    if (hashSalt == 0)
                        hashSalt = GetRandHash();
                    uint256 hashRand = inv.hash ^ hashSalt;
                    hashRand = Hash(BEGIN(hashRand), END(hashRand));
                    bool fTrickleWait = ((hashRand & 3) != 0);

                    // always trickle our own transactions
                    if (!fTrickleWait)
                    {
                        CWalletTx wtx;
                        if (GetTransaction(inv.hash, wtx))
                            if (wtx.fFromMe)
                                fTrickleWait = true;
                    }

                    if (fTrickleWait)
                    {
                        vInvWait.push_back(inv);
                        continue;
                    }
                }

                // returns true if wasn't already contained in the set
                if (pto->setInventoryKnown.insert(inv).second)
                {
                    if (inv.type == MSG_BLOCK && pto->fPreferHeaders)
                    {
                        map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(inv.hash);
                        if (mi != mapBlockIndex.end())
                        {
                            CBlockIndex* pindex = (*mi).second;
                            vBlockHeaders.push_back(pindex->GetBlockHeader());
                        }
                    }
                    else
                    {
                        vInv.push_back(inv);
                    }
                    if (vInv.size() >= 1000)
                    {
                        pto->PushMessage("inv", vInv);
                        vInv.clear();
                    }
                }
            }
            pto->vInventoryToSend = vInvWait;
        }
        if (!vInv.empty())
            pto->PushMessage("inv", vInv);
        if (!vBlockHeaders.empty())
            pto->PushMessage("headers", vBlockHeaders);
        }

        // getdata moved outside cs_main (below) for IBD reliability

    }
        else
        {
            ibdmetrics::Get().refill_skipped_cs_main_trylock_failed.fetch_add(
                1, std::memory_order_relaxed);
        }
    }
    //
    // getdata: flush pending requests outside cs_main.
    // Uses its own TRY_LOCK for AlreadyHave; if cs_main is unavailable
    // the request is sent anyway (duplicate receipt is harmless).
    //
    {
        vector<CInv> vGetData;
        int64_t nNow = GetTime() * 1000000;
        const size_t nMaxBlocksInFlightPerPeer =
            (size_t)GetMaxActiveBlockRequestsPerPeer();
        pto->ExpireBlockInFlight();
        const bool fIBDPassHadDue =
            !pto->mapAskFor.empty() &&
            (*pto->mapAskFor.begin()).first <= nNow;
        const bool fIBDPassHadFreeCapacity =
            pto->setBlocksInFlight.size() < nMaxBlocksInFlightPerPeer;
        int64_t nIBDPassSent = 0;
        // BPMR: the flush loop could spin forever when an entry is
        // re-queued due at the same instant (observed: p2p_sync_tests hung at
        // 100% CPU for hours). Bound the pass and make the bound loud instead of
        // hanging the node; the queue stays intact for the next pass.
        size_t nFlushIterations = 0;
        const size_t nFlushIterationsMax = pto->mapAskFor.size() * 4 + 64;
        while (!pto->mapAskFor.empty() && (*pto->mapAskFor.begin()).first <= nNow)
        {
            if (++nFlushIterations > nFlushIterationsMax)
            {
                printf("SENDMESSAGES_FLUSH_GUARD peer=%d queue=%zu iterations=%zu "
                       "\u2014 pass bounded, queue preserved\n",
                       (int)pto->GetId(), pto->mapAskFor.size(), nFlushIterations);
                break;
            }
            CInv inv = (*pto->mapAskFor.begin()).second;
            bool fSkip = false;
            bool fBlockRequest = (inv.type == MSG_BLOCK || inv.type == MSG_FILTERED_BLOCK);
            const bool fTraceBlockRequest =
                inv.type == MSG_BLOCK && BlockRequestTraceEnabled();
            bool fSamePeerInFlight = false;
            bool fCsMainCheckPerformed = false;
            bool fCsMainCheckResult = false;
            int nKnownInBlockIndex = -1;
            if (fBlockRequest)
            {
                fSamePeerInFlight = pto->IsBlockInFlight(inv.hash);
                if (fSamePeerInFlight)
                {
                    if (fTraceBlockRequest)
                    {
                        BlockRequestTraceAskRemoved(
                            pto, inv.hash,
                            "same-peer-inflight", -1);
                    }
                    pto->EraseAskForEntry(
                        pto->mapAskFor.begin(), false,
                        ibdmetrics::ACTIVE_DECREMENT_ASKFOR_REMOVED_OWNER_CONFLICT);
                    EraseAlreadyAskedForIfUnowned(inv);
                    continue;
                }
                if (pto->setBlocksInFlight.size() >= nMaxBlocksInFlightPerPeer)
                {
                    break;
                }
                NodeId nOwnerPeer = -1;
                BlockRequestOwnerState ownerState = BLOCK_REQUEST_OWNER_QUEUED;
                const bool fIsOwner = GetBlockRequestOwnerForPeer(
                    inv.hash, pto->GetId(), &ownerState);
                if (!fIsOwner)
                {
                    const size_t nOwnerCount = GetBlockRequestOwnerCount(inv.hash);
                    if (nOwnerCount == 0)
                    {
                        // Legacy / manually queued entries may not have an
                        // owner slot yet; claim one atomically before sending.
                        if (!TryAssignBlockRequestOwner(
                                inv.hash, pto->GetId(), BLOCKREQ_SOURCE_ASKFOR,
                                &nOwnerPeer, &ownerState))
                        {
                            if (fTraceBlockRequest)
                                BlockRequestTraceGetDataSkip(
                                    pto, inv.hash, nOwnerPeer,
                                    BlockRequestOwnerStateName(ownerState));
                            pto->EraseAskForEntry(
                                pto->mapAskFor.begin(), true,
                                ibdmetrics::ACTIVE_DECREMENT_ASKFOR_REMOVED_OWNER_CONFLICT);
                            continue;
                        }
                    }
                    else
                    {
                        GetBlockRequestOwner(inv.hash, &nOwnerPeer, NULL);
                        if (fTraceBlockRequest)
                            BlockRequestTraceGetDataSkip(
                                pto, inv.hash, nOwnerPeer,
                                BlockRequestOwnerStateName(ownerState));
                        RecordAlternateBlockAnnouncer(inv.hash, pto->GetId());
                        pto->EraseAskForEntry(
                            pto->mapAskFor.begin(), true,
                            ibdmetrics::ACTIVE_DECREMENT_ASKFOR_REMOVED_OWNER_CONFLICT);
                        continue;
                    }
                }
                else if (ownerState == BLOCK_REQUEST_OWNER_IN_FLIGHT)
                {
                    if (fTraceBlockRequest)
                        BlockRequestTraceGetDataSkip(
                            pto, inv.hash, pto->GetId(),
                            BlockRequestOwnerStateName(ownerState));
                    pto->EraseAskForEntry(
                        pto->mapAskFor.begin(), false,
                        ibdmetrics::ACTIVE_DECREMENT_ASKFOR_REMOVED_OWNER_CONFLICT);
                    continue;
                }
            }
            {
                CSyncLockPhase phase("SendMessages", "alreadyhave_txdb");
                TRY_LOCK(cs_main, lockMain);
                if (lockMain)
                {
                    fCsMainCheckPerformed = true;
                    if (fTraceBlockRequest)
                    {
                        std::map<uint256, CBlockIndex*>::const_iterator miTrace =
                            mapBlockIndex.find(inv.hash);
                        nKnownInBlockIndex = miTrace != mapBlockIndex.end() ? 1 : 0;
                        uint256 hashParent = uint256(0);
                        if (miTrace != mapBlockIndex.end() && miTrace->second->pprev)
                            hashParent = miTrace->second->pprev->GetBlockHash();
                        else if (mapOrphanBlocks.count(inv.hash) != 0)
                            hashParent = mapOrphanBlocks[inv.hash]->hashPrevBlock;
                        BlockRequestTraceUpdateBlockContextLocked(
                            inv.hash, hashParent, uint256(0));
                    }
                    fSkip = AlreadyHave(inv);
                    fCsMainCheckResult = fSkip;
                }
            }
            if (!fSkip)
            {
                if (fBlockRequest)
                {
                    NodeId nOwnerPeer = -1;
                    BlockRequestOwnerState ownerState = BLOCK_REQUEST_OWNER_QUEUED;
                    const int nDesiredCopies =
                        std::max(1, GetBlockRequestOwnerMaxCopies(inv.hash));
                    if (!TryAssignBlockRequestOwner(
                            inv.hash, pto->GetId(), BLOCKREQ_SOURCE_ASKFOR,
                            &nOwnerPeer, &ownerState, nDesiredCopies))
                    {
                        if (fTraceBlockRequest)
                            BlockRequestTraceGetDataSkip(
                                pto, inv.hash, nOwnerPeer,
                                BlockRequestOwnerStateName(ownerState));
                        pto->EraseAskForEntry(
                            pto->mapAskFor.begin(), true,
                            ibdmetrics::ACTIVE_DECREMENT_ASKFOR_REMOVED_OWNER_CONFLICT);
                        EraseAlreadyAskedForIfUnowned(inv);
                        continue;
                    }
                }
                if (fDebugNet)
                    printf("sending getdata: %s\n", inv.ToString().c_str());
                vGetData.push_back(inv);
                if (fBlockRequest)
                {
                    ibdactivepath::RecordAskForToGetData(
                        std::max<int64_t>(0, nNow - (*pto->mapAskFor.begin()).first));
                    ++nIBDPassSent;
                    const bool fGetDataRetry = (pto->setBlocksInFlight.count(inv.hash) != 0);
                    pto->MarkBlockInFlight(inv.hash);
                    ibdactivepath::RecordBlockRequestSent(inv.hash);
                    ibdblocklatency::RecordGetDataSent(inv.hash, pto->GetId());
                    p2pprop::RecordGetDataSent(inv.hash, pto->GetId(), fGetDataRetry);
                    if (IbdHeadersControlPlaneEnabled())
                        TraceIbdHeadersObserverEvent("request", pto, inv.hash, -1);
                    if (fTraceBlockRequest)
                        BlockRequestTraceInFlightMark(pto, inv.hash, true);
                }
                if (vGetData.size() >= 1000)
                {
                    ibdforensic::RecordGetDataBatch(
                        pto->GetId(), BlockHashesOfGetData(vGetData),
                        GetTimeMicros(), pto->nSendSize,
                        pto->hashLastBlockInBatch, pto->nExpectedBatchSize);
                    pto->nLastGetDataTime = GetTime();
                    pto->PushBlockGetData(vGetData);
                    vGetData.clear();
                }
            }
            int64_t nPreviousGlobalAskedTime = -1;
            {
                LOCK(cs_mapAlreadyAskedFor);
                if (fTraceBlockRequest)
                {
                    std::map<CInv, int64_t>::const_iterator miPrevious =
                        mapAlreadyAskedFor.find(inv);
                    if (miPrevious != mapAlreadyAskedFor.end())
                        nPreviousGlobalAskedTime = miPrevious->second;
                }
                if (mapAlreadyAskedFor.size() < MAX_ALREADY_ASKED_FOR_SIZE ||
                    mapAlreadyAskedFor.count(inv) != 0)
                    mapAlreadyAskedFor[inv] = nNow;
            }
            if (!fSkip && fTraceBlockRequest)
            {
                BlockRequestTraceGetDataSend(
                    pto, inv.hash, BLOCKREQ_SOURCE_ASKFOR,
                    nKnownInBlockIndex,
                    fCsMainCheckPerformed,
                    fCsMainCheckResult,
                    fSamePeerInFlight,
                    true,
                    nPreviousGlobalAskedTime,
                    nNow);
            }
            else if (fSkip && fTraceBlockRequest)
            {
                BlockRequestTraceAskRemoved(
                    pto, inv.hash, "already-have",
                    nKnownInBlockIndex);
            }
            if (fSkip)
            {
                pto->EraseAskForEntry(
                    pto->mapAskFor.begin(), true,
                    ibdmetrics::ACTIVE_DECREMENT_ASKFOR_REMOVED_ALREADY_HAVE);
                EraseAlreadyAskedForIfUnowned(inv);
            }
            else
            {
                pto->EraseAskForEntry(
                    pto->mapAskFor.begin(), false,
                    ibdmetrics::ACTIVE_DECREMENT_ASKFOR_SENT_TRANSITION);
            }
        }
        {
            int nStopReason = ibdactivepath::GETDATA_STOP_OTHER;
            if (pto->mapAskFor.empty())
                nStopReason = ibdactivepath::GETDATA_STOP_EMPTY;
            else if ((*pto->mapAskFor.begin()).first > nNow)
                nStopReason = ibdactivepath::GETDATA_STOP_NO_DUE;
            else
                nStopReason = ibdactivepath::GETDATA_STOP_INFLIGHT_CAP;
            ibdactivepath::RecordGetDataPass(
                nIBDPassSent, fIBDPassHadDue, fIBDPassHadFreeCapacity,
                nStopReason);
        }
        if (!vGetData.empty())
        {
            ibdforensic::RecordGetDataBatch(
                pto->GetId(), BlockHashesOfGetData(vGetData),
                GetTimeMicros(), pto->nSendSize,
                pto->hashLastBlockInBatch, pto->nExpectedBatchSize);
            pto->nLastGetDataTime = GetTime();
            pto->PushBlockGetData(vGetData);
        }
    }

    return true;
}

int64_t GetCollateralnodePayment(int nHeight, int64_t blockValue)
{
    if (blockValue <= 0)
        return 0;
    return (blockValue / 100) * 65 + ((blockValue % 100) * 65) / 100;
}
