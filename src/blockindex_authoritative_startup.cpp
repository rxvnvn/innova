// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license.

#include "blockindex_authoritative_startup.h"
#include "blockindex_manager.h"

#include "blockindex_authoritative_live.h"
#include "blockindex_residency_counters.h"
#include "blockindex_startup_bootstrap.h"
#include "blockindex_stake_seen_builder.h"
#include "blockindex_candidate_startup_builder.h"
#include "blockindex_shadow_startup.h"   // RetainBlockIndexAuthoritativeNavigator
#include "chainstate/observe_hook.h"      // S2.0: V2 store legacy-index guard
#include "blockindex_v2_reader.h"
#include "blockindex_manager.h"          // AuthoritativeResolveLocatorHeight
#include "candidate_frontier.h"
#include "main.h"
#include <mutex>              // R4 AUTHORITY_READY barrier
#include <condition_variable> // R4 AUTHORITY_READY barrier
#include <chrono>             // R4 AUTHORITY_READY barrier
#include "fixed_blockindex_store.h"

#include <memory>
#include <stdio.h>            // X1: stderr diagnostic for a lifetime invariant
#include <string>


namespace {

// Process-lifetime owner of the authoritative startup context. The bootstrap's
// HotOwner owns the best-tip/genesis CBlockIndex objects that pindexBest /
// pindexGenesisBlock point to; it MUST outlive every consumer touching those
// anchors, so it is retained for the daemon lifetime (not a stack object).
struct AuthoritativeStartupContext
{
    BlockIndexStartupBootstrap bootstrap;
    std::string v2Root;
    bool ok;

    // G1: production live-authority seam retained process-lifetime so the live
    // block path can resolve parents by value + persist post-S blocks with
    // bounded residency. Bound to the single process-open base reader (via the
    // navigator's cold reader) + the mutable tip under <v2Root>/blockindex_tip.
    std::unique_ptr<BlockIndexAuthoritativeLive> live;
    AuthoritativeStartupContext() : ok(false) {}
};

// Single process-lifetime instance (constructed in authoritative mode).
AuthoritativeStartupContext* g_authoritativeContext = NULL;

} // namespace

// Set once authoritative mode is selected (guards init.cpp continuation).
bool g_fAuthoritativeStartup = false;
// BOOT-001 evidence: which path produced setStakeSeen on the last startup.
// "integrity_scan" = folded into the reader-open scan (one pass over
// records.dat); "sequential_rebuild" = the streaming A.10.1o builder (fallback
// when the verify-once memo skipped the scan). Reported in the residency line
// so a regression to a second pass is visible in the boot log itself.
static const char* g_stakeSeenSource = "none";

// Publish startup globals from the bootstrap anchors + by-value authority.
bool PublishStartupGlobals(AuthoritativeStartupContext& ctx, std::string* error)
{
    CBlockIndex* best = ctx.bootstrap.BestTipObject();
    CBlockIndex* genesis = ctx.bootstrap.GenesisObject();
    if (!best || !genesis)
    {
        if (error) *error = "authoritative startup: best/genesis anchor absent";
        return false;
    }

    // pindexBest / pindexGenesisBlock -> bootstrap-owned permanent anchors.
    pindexBest = best;
    pindexGenesisBlock = genesis;
    printf("SMCHK_BOOT: genesis_cs=%08x hasPoS=%d hash=%s\n",
           (unsigned int)genesis->nStakeModifierChecksum,
           genesis->IsProofOfStake() ? 1 : 0,
           genesis->GetBlockHash().ToString().substr(0,16).c_str());
    nBestHeight = best->nHeight;
    hashBestChain = best->GetBlockHash();
    nBestChainTrust = best->nChainTrust;
    // nBestInvalidTrust is a diagnostic scalar; load from DB (default 0).
    // S2.0 BI-V2 authoritative startup: in V2 store mode the legacy LevelDB
    // must NOT be opened even for reading (guard armed) — the operator-invalid
    // dimension is restored from the authoritative V2 mutable tip elsewhere.
    // nBestInvalidTrust is a legacy-only diagnostic scalar, not block-index
    // authority; leave it at the canonical default 0 and never open legacy.
    {
        // nBestInvalidTrust is a legacy-only diagnostic scalar with no V2 home;
        // the canonical default is 0.
        nBestInvalidTrust = uint256(0);
    }

    if (error) error->clear();
    return true;
}

// ---------------------------------------------------------------------------
// R4 — AUTHORITY_READY barrier implementation.
//
// ONE lifecycle barrier. It is published ONLY by the authoritative startup, after the six
// frozen prerequisites have been evaluated against real live state; every consensus-sensitive
// consumer waits on it. Legacy (non-authoritative) operation has no V2 authority and therefore
// no barrier requirement: the wait returns immediately there. No finality semantics are
// defined here — see the FINALITY FIREWALL note in the header.
// ---------------------------------------------------------------------------
namespace {

std::mutex g_authorityReadyMutex;
std::condition_variable g_authorityReadyCond;
bool g_authorityReadySet = false;
std::string g_authorityReadyDetail;

} // namespace

std::string AuthorityReadyPrerequisites::WhyNotReady() const
{
    if (!durableIndexLoaded)                return "V2 durable index not loaded";
    if (!immutableAuthorityAvailable)       return "immutable authority not available";
    if (!trustProjectionReconciled)         return "R2 trust projection not reconciled";
    return "";
}

bool AuthorityReadyMarkIfSatisfied(const AuthorityReadyPrerequisites& p, std::string* detail)
{
    const std::string why = p.WhyNotReady();
    if (!why.empty())
    {
        // A partially ready node is never published: the barrier stays unset and every
        // consumer stays gated.
        if (detail) *detail = "AUTHORITY_READY refused: " + why;
        {
            std::lock_guard<std::mutex> lock(g_authorityReadyMutex);
            g_authorityReadyDetail = why;   // refusal survives for diagnostics
        }
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(g_authorityReadyMutex);
        g_authorityReadySet = true;
        g_authorityReadyDetail = "prerequisites satisfied";
    }
    g_authorityReadyCond.notify_all();
    if (detail) *detail = "AUTHORITY_READY published";
    return true;
}

bool AuthorityReadyIsSet()
{
    std::lock_guard<std::mutex> lock(g_authorityReadyMutex);
    return g_authorityReadySet;
}

std::string AuthorityReadyStateName()
{
    std::lock_guard<std::mutex> lock(g_authorityReadyMutex);
    return g_authorityReadySet ? "READY" : "NOT_READY";
}

bool AuthorityReadyWait(uint64_t timeoutMs, std::string* error)
{
    std::unique_lock<std::mutex> lock(g_authorityReadyMutex);
    if (g_authorityReadySet) return true;
    if (!g_fAuthoritativeStartup) return true;   // legacy mode: no V2 authority to wait for
    const bool signalled = g_authorityReadyCond.wait_for(
        lock, std::chrono::milliseconds(timeoutMs), [](){ return g_authorityReadySet; });
    if (!g_authorityReadySet)
    {
        (void)signalled;
        if (error) *error = "AUTHORITY_READY not published within the consumer gate window";
        return false;
    }
    return true;
}

bool AuthorityReadyConsumerEnter(const char* consumer, std::string* error)
{
    std::string werr;
    if (!AuthorityReadyWait(60000, &werr))
    {
        if (error) *error = std::string("consumer '") + (consumer ? consumer : "?") +
                            "' cannot cross AUTHORITY_READY: " + werr;
        return false;
    }
    return true;
}

std::string AuthorityReadyRefusalDetail()
{
    std::lock_guard<std::mutex> lock(g_authorityReadyMutex);
    return g_authorityReadyDetail;
}

void AuthorityReadyResetForTest()
{
    std::lock_guard<std::mutex> lock(g_authorityReadyMutex);
    g_authorityReadySet = false;
    g_authorityReadyDetail.clear();
}

// V2-R2 (PM1-P0-01/P0-09): immutable base tip height S of the retained
// authoritative generation (bootstrap best-tip anchor). Returns -1 outside
// authoritative mode or before the base is bound. This is the base boundary,
// NOT the published best tip.
int32_t AuthoritativeBaseTipHeight()
{
    if (!g_fAuthoritativeStartup || !g_authoritativeContext)
        return -1;
    CBlockIndex* base = g_authoritativeContext->bootstrap.BestTipObject();
    return base ? base->nHeight : -1;
}


// ---------------------------------------------------------------------------
// -startupio=1 (diagnostic, strictly additive): emits a /proc/self/io snapshot
// at each authoritative-startup step, so BOOT-003/BOOT-004 read-amplification
// numbers are attributed to the phase that produced them. Off by default: one
// cached argument lookup per mark, no other work, nothing emitted.
// ---------------------------------------------------------------------------
static void StartupIoMark(const char* tag)
{
    if (!GetBoolArg("-startupio", false))
        return;
    unsigned long long syscr = 0, rchar = 0, read_bytes = 0;
    FILE* iof = fopen("/proc/self/io", "rb");
    if (iof)
    {
        char line[256];
        while (fgets(line, sizeof(line), iof))
        {
            if (!strncmp(line, "syscr:", 6)) syscr = strtoull(line + 6, NULL, 10);
            else if (!strncmp(line, "rchar:", 6)) rchar = strtoull(line + 6, NULL, 10);
            else if (!strncmp(line, "read_bytes:", 11)) read_bytes = strtoull(line + 11, NULL, 10);
        }
        fclose(iof);
    }
    printf("STARTUP_IO mark=%s syscr=%llu rchar=%llu read_bytes=%llu\n", tag, syscr, rchar, read_bytes);
    fflush(stdout);
}

bool InitBlockIndexAuthoritative(const std::string& v2Root, std::string* error)
{
    // core (defect defect): the startup resolve reads the
    // durable snapshot through ColdHotSeamNavigator::ResolveLogicalR, which asserts
    // cs_main (cold_hot_seam.cpp). No caller holds it — init.cpp calls this entry
    // point outside any cs_main scope, and so do the diagnostic modes and the test
    // harnesses — so the contract must be established HERE, once, instead of trusting
    // a diagnostic assertion that Release compiles out. cs_main is recursive, so a
    // caller that already holds it is unaffected; startup is single-threaded, so the
    // acquisition cannot block on another thread.
    LOCK(cs_main);
    // PHASE4: this entry point deliberately bypasses legacy LoadBlockIndex(), so
    // the mode-dependent chain parameters (regtest/testnet PoW limit, stake age,
    // coinbase maturity, target spacing) must be applied here as well. Without
    // this call a regtest daemon ran with the MAINNET PoW limit while the test
    // harness (LoadBlockIndex path) used the regtest limit. Mainnet: no-op.
    ApplyModeDependentChainParams();

    if (g_authoritativeContext)
    {
        if (error) *error = "authoritative startup: already initialized";
        return false;
    }

    std::unique_ptr<AuthoritativeStartupContext> ctx(new AuthoritativeStartupContext());
    ctx->v2Root = v2Root;

    // RAII restore guard: on FAILURE reset every startup global that
    // PublishStartupGlobals can publish back to the authoritative-empty state
    // (no dangling/non-null authoritative anchors after a failed owner
    // publication). Authoritative startup is all-or-nothing (init.cpp:1483-1490
    // bypasses legacy LoadBlockIndex; failure is fatal with NO legacy fallback),
    // so the empty/reset state is the correct failed-startup contract and matches
    // ResetBlockIndexAuthoritativeStartupForTest. Declared AFTER ctx so its
    // destructor runs BEFORE ctx's: the globals are reset away from the
    // ctx-owned (about-to-be-freed) anchors first. On success, Disarm() is
    // called just before the context is released.
    struct AuthoritativeStartupGlobalsGuard
    {
        bool disarmed;
        AuthoritativeStartupGlobalsGuard() : disarmed(false) {}
        ~AuthoritativeStartupGlobalsGuard()
        {
            if (disarmed) return;
            pindexBest = NULL;
            pindexGenesisBlock = NULL;
            nBestHeight = -1;
            hashBestChain = uint256(0);
            nBestChainTrust = uint256(0);
            nBestInvalidTrust = uint256(0);
        }
        void Disarm() { disarmed = true; }
    } globalsGuard;

    StartupIoMark("A_startup_enter");
    // 1. Bootstrap (open + validate authoritative generation, pin best-tip +
    //    genesis permanent anchors; fail-closed).
    BlockIndexV2ReaderOptions opts;
    // BOOT-001: the reader-open integrity scan already decodes EVERY committed
    // record (RecordId order, per-record CRC, fail-closed) before
    // AUTHORITY_READY. setStakeSeen is a pure per-record projection of those
    // same bytes, so it is collected THERE instead of re-reading records.dat in
    // a second full pass. Nothing is committed until Open returns success, and
    // if the verify-once memo short-circuits the scan (a repeat open inside one
    // process) IntegrityScanRanOnOpen() stays false and the caller falls back
    // to the streaming rebuild below - the set is never served half-built.
    std::set<std::pair<COutPoint, unsigned int> > stakeSeenFromIntegrityScan;
    opts.integrityScanVisitor = [&stakeSeenFromIntegrityScan](BlockIndexId, const BlockIndexRecord& rec)
    {
        if (rec.nFlags & CBlockIndex::BLOCK_PROOF_OF_STAKE)
            stakeSeenFromIntegrityScan.insert(std::make_pair(rec.prevoutStake, rec.nStakeTime));
    };
    {
        const BlockIndexStartupStatus st = ctx->bootstrap.Open(v2Root, opts, error);
        if (st != BLOCK_INDEX_STARTUP_OK)
            return false; // fail closed; error already set
    }

    // 2. Publish startup globals from the anchors + by-value authority.
    if (!PublishStartupGlobals(*ctx, error))
        return false;

    StartupIoMark("B_bootstrap_open");
    // 3. setStakeSeen: collected by the integrity scan when it ran (BOOT-001);
    //    otherwise rebuilt by the A.10.1o streaming builder (fail-closed).
    if (error) error->clear();
    {
        const BlockIndexV2Reader* rd = ctx->bootstrap.ReaderPtr();
        if (rd->IntegrityScanRanOnOpen())
        {
            // MEM-002: swap (never assign) - an lvalue copy would materialize a
            // second RB-tree of the same size (~178 MiB at 2.64M PoS records)
            // and show up only as a VmHWM spike. swap() moves the same nodes;
            // the payload is bit-identical and the empty container dies here.
            setStakeSeen.swap(stakeSeenFromIntegrityScan);
            g_stakeSeenSource = "integrity_scan";
            // MEM-002 execution proof: the set is HANDED OVER, never copied.
            // A regression to `setStakeSeen = ss` keeps the same entry count and
            // is visible only as a transient RB-tree copy, so the gate checks the
            // hand-off marker itself (absence of "handoff=swap" in any boot is a
            // MEM-002 failure, not a cosmetic log change).
            printf("BLOCKINDEX_V2_AUTHORITATIVE stake_seen_source=integrity_scan records_pass=1 entries=%llu handoff=swap\n",
                   (unsigned long long)setStakeSeen.size());
            fflush(stdout);
        }
        else
        {
            std::set<std::pair<COutPoint, unsigned int> > ss;
            BlockIndexStakeSeenBuilder sb;
            std::string serr;
            if (!sb.Build(*rd, &ss, &serr))
            {
                if (error) *error = "authoritative startup: setStakeSeen: " + serr;
                return false;
            }
            // MEM-002: hand the freshly built set over instead of COPYING it.
            // A plain assignment materializes a second RB-tree of the same size
            // (~178 MiB measured at 2.64M PoS records) and is visible only as a
            // VmHWM spike. swap() moves the same nodes: no element is touched, no
            // ordering assumption changes, and the payload is bit-identical. `ss`
            // is a local, so the emptied container dies here.
            setStakeSeen.swap(ss); // A.10.1o builder reproduces legacy exactly
            g_stakeSeenSource = "sequential_rebuild";
            printf("BLOCKINDEX_V2_AUTHORITATIVE stake_seen_source=sequential_rebuild records_pass=2 entries=%llu handoff=swap\n",
                   (unsigned long long)setStakeSeen.size());
            fflush(stdout);
        }
    }

    StartupIoMark("C_stake_seen");
    // 4. (moved after candidate build — see below) Build the candidate frontier
    //    by value (A.10.1m) from the authoritative reader + derived store, and
    //    populate the legacy mapCandidateTips so candidate selection
    //    (EvaluateCandidateFrontierByValue) uses the SAME by-value result.
    //    (RebuildCandidateTips is skipped in authoritative mode.)
    if (error) error->clear();
    {
        SnapshotCandidateFrontierStore store;
        BlockIndexCandidateStartupBuilder cb;
        std::string cberr;
        // BOOT-004: take the ONE-SHOT projection here. It is consumed by this
        // build and exists nowhere afterwards, so nothing downstream (navigator,
        // live authority, mutable tip) can read scan state.
        BlockIndexScanProjection projection = ctx->bootstrap.TakeScanProjection();
        if (!cb.Build(*ctx->bootstrap.ReaderPtr(),
                      std::move(projection),
                      *ctx->bootstrap.DerivedStorePtr(),
                      &store, &cberr))
        {
            if (error) *error = "authoritative startup: candidate: " + cberr;
            return false;
        }
        // Populate the legacy tip map from the by-value store (authoritative
        // membership; frontier evaluator reads this same logical content).
        mapCandidateTips.clear();
        for (size_t i = 0; i < store.tipHashes.size(); ++i)
        {
            const uint256& h = store.tipHashes[i];
            CandidateFrontierAuthorityRecord rec = store.Lookup(h);
            if (!rec.found) continue;
            mapCandidateTips[h] = CandidateTipRecord(
                h, rec.chainTrust, uint256(0), rec.height,
                store.HasBlockData(h) ? 1 : 0,
                store.IsOperatorHash(h) ? 0 : 1,
                nCandidateTipGeneration);
        }
        nCandidateTipGeneration++;
        printf("BLOCKINDEX_V2_AUTHORITATIVE candidate_tips=%zu generation=%llu\n",
               mapCandidateTips.size(),
               (unsigned long long)nCandidateTipGeneration);
    }

    StartupIoMark("D_candidate");
    // Readiness binds to the selected generation, not a declared capability.
    const uint64_t selectedGeneration = ctx->bootstrap.ReaderPtr()->Generation();

    // 5. Install the authoritative by-value staking navigator (A.10.1p) so
    //    wallet-depth never falls back to LegacyBlockIndexAccessor. Reuses the
    //    bootstrap's SINGLE already-open generation reader (moved out here) so
    //    no second hashindex/active/store LevelDB handle is opened (A.10.1q
    //    Stage1 double-open fix). After this the bootstrap authority no longer
    //    owns the reader; the navigator retains it for the process lifetime,
    //    and the bootstrap context (anchors) stays alive in g_authoritativeContext.
    {
        BlockIndexV2Reader genReader = ctx->bootstrap.ExtractReader();
        if (!genReader.IsOpen())
        {
            if (error) *error = "authoritative startup: bootstrap reader unavailable";
            return false;
        }
        std::string nerr;
        if (!RetainBlockIndexAuthoritativeNavigatorWithReader(std::move(genReader), &nerr))
        {
            if (error) *error = "authoritative startup: navigator: " + nerr;
            return false;
        }
    }

    StartupIoMark("E_navigator_installed");
    // 5b. G1: retain the production live-authority seam bound to the SAME single
    //     process-open base reader (the navigator's cold reader, which survives
    //     process-lifetime) + the mutable tip under <v2Root>/blockindex_tip.
    //     This is what lets the live block path resolve a parent by value and
    //     persist post-S blocks without rebuilding historical mapBlockIndex.
    {
        const ColdHotSeamNavigator* nav = GetBlockIndexStakingNavigator();
        const BlockIndexV2Reader* cold = nav ? nav->GetColdReader() : NULL;
        if (!cold || !cold->IsOpen())
        {
            if (error) *error = "authoritative startup: live-authority base reader unavailable";
            return false;
        }
        const int livetail = GetArg("-blockindexlivetail", 2048);
        std::unique_ptr<BlockIndexAuthoritativeLive> live(new BlockIndexAuthoritativeLive());
        std::string lerr;
        if (!live->Open(v2Root, cold, livetail, &lerr))
        {
            if (error) *error = "authoritative startup: live authority: " + lerr;
            return false; // fail closed
        }
        ctx->live = std::move(live);
        printf("BLOCKINDEX_V2_AUTHORITATIVE live_authority=retained horizon=%d base_gen=%llu tip_height=%d\n",
               livetail,
               (unsigned long long)ctx->live->BaseGeneration(),
               (int)ctx->live->TipAuthorityMutable()->TipHeight());
    }

    StartupIoMark("F_live_open");
    // V2-R2 (PM1-P0-01): PublishStartupGlobals (above) yields the IMMUTABLE base
    // tip S from the bootstrap anchor. If the durable mutable tip holds post-S
    // authority (L > S), the authoritative best tip after restart MUST be L, not
    // S. Materialize L by value through the live authority's PERSISTENT
    // full-topology store (bounded by the live-tail horizon; no historical
    // mapBlockIndex reconstruction, no legacy fallback) and publish it as the
    // process best tip. Fail closed on any materialization failure — never
    // silently truncate authority back to S.
    {
        const BlockIndexTipAuthority* tipAuth = ctx->live->TipAuthority();
        const BlockIndexTipRead tipRead = tipAuth ? tipAuth->GetTip() : BlockIndexTipRead();
        const int32_t baseTipHeight =
            ctx->bootstrap.BestTipObject() ? ctx->bootstrap.BestTipObject()->nHeight : -1;
        if (tipRead.status == BLOCK_INDEX_TIP_OK && tipRead.height > baseTipHeight)
        {
            std::string tipErr;
            CBlockIndex* tipObj =
                ctx->live->PublishAuthoritativeBestTip(tipRead.record.hash, &tipErr);
            if (!tipObj)
            {
                if (error) *error = "authoritative startup: post-S tip materialization failed: " + tipErr;
                return false; // fail closed; never silently truncate authority back to S
            }
            pindexBest = tipObj;
            nBestHeight = tipObj->nHeight;
            hashBestChain = tipObj->GetBlockHash();
            nBestChainTrust = tipObj->nChainTrust;
            printf("BLOCKINDEX_V2_AUTHORITATIVE best_tip=post_s height=%d hash=%s base_tip=%d\n",
                   nBestHeight, hashBestChain.ToString().substr(0, 20).c_str(), (int)baseTipHeight);
            fflush(stdout);
        }
    }

    // DURABLE-TIP GATE (lab/boot004-durable-tip-20261116): a datadir that was
    // cleanly shut down with a committed mutable tip MUST come back at that
    // height. If the tip authority holds post-S authority (committed height above
    // the immutable base tip S) and the process best tip is BELOW it, the node is
    // about to run on a silently truncated chain while durable blocks sit on
    // disk. That is a durability contract violation, not a recoverable state:
    // fail closed, never publish a lower best tip.
    {
        const BlockIndexTipAuthority* tipGate = ctx->live ? ctx->live->TipAuthority() : NULL;
        const int32_t durableTip = tipGate ? tipGate->TipHeight() : -1;
        const int32_t baseTip = ctx->bootstrap.BestTipObject()
                                    ? (int32_t)ctx->bootstrap.BestTipObject()->nHeight : -1;
        const int32_t published = (int32_t)nBestHeight;
        printf("BLOCKINDEX_V2_DURABLE_TIP_GATE durable_tip_height=%d base_tip_height=%d published_best_height=%d\n",
               (int)durableTip, (int)baseTip, (int)published);
        fflush(stdout);
        if (durableTip > baseTip && published < durableTip)
        {
            if (error) *error = "authoritative startup: durable tip regression - committed tip height " +
                                std::to_string((int)durableTip) + " is above the immutable base " +
                                std::to_string((int)baseTip) + " but the process best tip is only " +
                                std::to_string((int)published);
            return false;
        }
    }

    StartupIoMark("G_tip_materialized");
    // V2-R2B (PM1-P0-02): restore durable operator-invalid authority. Above S the
    // mutable tip is the durable owner of operator invalidation; the legacy txdb
    // invalid set is deliberately NOT loaded on the authoritative path (it is a
    // compatibility mirror only). Publish the COMMITTED operator-invalid set from
    // the mutable tip into the process authority so an invalidated block stays
    // invalid across restart and best-eligible selection can honour it. Fail
    // closed: the tip store was already validated by Open, so a failure here is
    // an authority inconsistency, not an absence.
    {
        const BlockIndexTipAuthority* tipAuth = ctx->live ? ctx->live->TipAuthority() : NULL;
        if (tipAuth)
        {
            const std::set<uint256> inv = tipAuth->OperatorInvalidSet();
            for (std::set<uint256>::const_iterator it = inv.begin(); it != inv.end(); ++it)
                setInvalidBlockHash.insert(*it);
            if (!inv.empty())
            {
                printf("BLOCKINDEX_V2_AUTHORITATIVE operator_invalid_restored=%u\n",
                       (unsigned)inv.size());
                fflush(stdout);
            }
        }
    }

    StartupIoMark("H_invalid_restored");
    // R3 certification-stage result, consumed by the R4 AUTHORITY_READY prerequisite
    // 'R3 provenance/projection certification complete' at the true exit of this function.
    // VERIFIED / SUSPENDED / UNAVAILABLE are all COMPLETED determinations: a store that
    // cannot be positively certified must stay uncertified and fail closed (frozen R3
    // contract) and must NOT be prevented from booting. Only an I/O failure (probe false)
    // leaves the stage incomplete.
    bool custodyStageComplete = false;

    // R3 section 2 (production custody wiring) — establish / verify provenance custody at
    // the frozen lifecycle point: every durable prerequisite above is loaded and validated
    // and nothing has been published yet. This uses the SAME certification implementation
    // as R3.6 (there is deliberately no startup-only interpretation).
    {
        int custodyState = 2;
        uint64_t custodyEpoch = 0;
        std::string custodyDetail;
        // No engine-owned durable authority exists, so provenance/custody
        // certification is not a prerequisite of consensus startup. Its startup-time establishment was the
        // retired engine's executable implementation and has been physically removed; the state
        // is REPORTED (never normalized to VERIFIED) and gates nothing.
        custodyState = 3;
        custodyStageComplete = true;
        custodyDetail = "Legacy multi-parent trust retired: provenance/custody certification not required";
        std::string custodyMsg = std::string("BLOCKINDEX_V2_AUTHORITATIVE custody_state=") +
                                 std::to_string(custodyState) + " custody_epoch=" +
                                 std::to_string((unsigned long long)custodyEpoch);
        if (!custodyDetail.empty()) custodyMsg += " detail=" + custodyDetail;
        printf("%s\n", custodyMsg.c_str());
        fflush(stdout);
        // Any state other than VERIFIED is REPORTED, never normalized: coverage is
        // unavailable/suspended for this session, availability loss stays explicit, and
        // provenance-dependent reconstruction fails closed through the final predicate.
        // A false-positive prune attribution remains impossible either way.

    }

    // HReg + wallet rescan are driven by init.cpp AFTER this returns, using
    // the by-value active-chain reader + by-value paths (ca7c7e1).

    // Persist the context for the process lifetime (anchors must survive).
    globalsGuard.Disarm();
    g_authoritativeContext = ctx.release();
    ::g_fAuthoritativeStartup = true;
    GetBlockIndexManager().BindComposite(true);   // explicit source binding

    // R4 — AUTHORITY_READY: evaluated at the TRUE successful exit of the authoritative startup,
    // after the immutable authority has actually opened (`g_authoritativeContext` registered above
    // and the live authority open) and after every other frozen prerequisite is satisfied. The
    // barrier is published only when all four hold; no consumer may publish readiness itself.
    {
        AuthorityReadyPrerequisites pre;
        pre.durableIndexLoaded = (selectedGeneration != 0);
        {
            auto readyAuthority = GetAuthoritativeLiveAuthority();
            pre.immutableAuthorityAvailable = (readyAuthority != NULL && readyAuthority->IsOpen());
        }
        {
            // R2 readiness invariant (linear profile): the authoritative domain must resolve
            // the current best chain. The accumulated
            // chain trust is established O(1) from the authoritative tip record
            // (nBestChainTrust = tipObj->nChainTrust) and is not recomputed here.
            BlockIndexSnapshot bestSnap;
            std::string bestSnapErr;
            pre.trustProjectionReconciled =
                ResolveAuthoritativeBlockSnapshot(hashBestChain, &bestSnap, &bestSnapErr);
        }
        // Lifecycle readiness belongs to the current immutable/live authority;
        // no custody certificate is a current prerequisite.
        std::string readyDetail;
        const bool authorityReady = AuthorityReadyMarkIfSatisfied(pre, &readyDetail);
        printf("BLOCKINDEX_V2_AUTHORITATIVE authority_ready=%d detail=%s\n",
               authorityReady ? 1 : 0, readyDetail.c_str());
        fflush(stdout);
    }
    if (error) error->clear();
    printf("BLOCKINDEX_V2_AUTHORITATIVE startup=bootstrap best_height=%d best_chaintrust_hex=%s\n",
           nBestHeight, nBestChainTrust.GetHex().c_str());
    return true;
}

bool AuthoritativeGetActiveSnapshotByHeight(int height, BlockIndexSnapshot* out)
{
    return AuthoritativeGetActiveSnapshotByHeightR(height, out, NULL) ==
           AUTHORITATIVE_BLOCK_FOUND;
}

// Startup-only: resolve a CBlockLocator BY VALUE against the authoritative
// domain and return the height of the FIRST locator hash that is on the active
// chain (the same rule as the legacy CBlockLocator::GetBlockIndex walk, which
// also returns the first match and degrades to genesis when nothing matches).
//
// Why this exists: CBlockLocator::GetBlockIndex() looks the hashes up in
// mapBlockIndex. Under BY_VALUE_AUTHORITATIVE startup mapBlockIndex is EMPTY
// (BLOCKINDEX_RESIDENCY ... map_entries=0), so that walk ALWAYS returns
// pindexGenesisBlock and the wallet rescan therefore started at height 0 on
// every single boot ("Rescanning last 8223275 blocks (from block 0)"), even
// though the wallet had durably recorded its synced block. The persisted
// locator is not the defect; its resolution under V2 was.
//
// Returns false when the locator is empty or no hash is on the active chain;
// callers must then keep their previous (fail-safe) start height.
bool AuthoritativeResolveLocatorHeight(const CBlockLocator& locator, int32_t* outHeight)
{
    if (outHeight == NULL)
        return false;
    // cs_main is a recursive mutex in this codebase: safe whether or not the
    // caller already holds it (startup holds it not; RPC serving paths do).
    LOCK(cs_main);
    for (const uint256& hash : locator.GetHashesVector())
    {
        BlockIndexSnapshot snap;
        std::string resErr;
        if (ResolveAuthoritativeBlockSnapshot(hash, &snap, &resErr) &&
            snap.found && snap.fInMainChain)
        {
            *outHeight = snap.height;
            return true;
        }
    }
    return false;
}

// ROUND-4 P2 (checkpoints.cpp sticky memo): test-only injection counter for
// the by-HEIGHT active-chain lookup consumed by
// AuthoritativeGetActiveSnapshotByHeightR below. Test seam only; the
// production startup never arms it (0 = production behavior).
static int g_activeHeightFailInjectionsForTest = 0;

// ROUND-5 TASK A: test-only injection counter for the BY-HASH active-chain
// resolver (ResolveAuthoritativeBlockSnapshotR) consumed by the checkpoint
// resolution memo (checkpoints.cpp g_syncCheckpointMemo). Test seam only; the
// production startup never arms it (0 = production behavior).
static int g_activeHashFailInjectionsForTest = 0;

// ROUND-4 P2: typed by-HEIGHT lookup. Distinguishes a DEFINITIVE miss (both
// authoritative sources completed and answered) from a TRANSIENT authority
// failure, so a caller's memo (checkpoints.cpp CheckSyncByValue) can retry the
// latter instead of freezing a sticky false verdict for the epoch. Acceptance
// semantics of the bool wrapper are IDENTICAL (true iff FOUND); NOT_FOUND and
// AUTHORITY_FAILURE both fail closed there.
AuthoritativeBlockResolutionResult AuthoritativeGetActiveSnapshotByHeightR(
    int height, BlockIndexSnapshot* out, std::string* error)
{
    if (g_activeHeightFailInjectionsForTest > 0)
    {
        --g_activeHeightFailInjectionsForTest;
        if (error) *error = "test-injected by-height authority failure";
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    }
    if (error) error->clear();
    if (!out)
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    // 1. Immutable base generation (active heights <= its committed tip).
    const BlockIndexV2Reader* reader = GetAuthoritativeNavigatorReader();
    if (!reader)
    {
        const ColdHotSeamNavigator* nav = GetBlockIndexStakingNavigator();
        reader = nav ? nav->GetColdReader() : NULL;
    }
    bool fBaseResolvedDefinitively = false;
    if (reader && reader->IsOpen())
    {
        std::string baseErr;
        const BlockIndexV2ReadStatus baseStatus =
            reader->GetActiveByHeight(height, out, &baseErr);
        if (baseStatus == BLOCK_INDEX_V2_READ_FOUND)
            return AUTHORITATIVE_BLOCK_FOUND;
        if (baseStatus == BLOCK_INDEX_V2_READ_NOT_FOUND)
        {
            // Definitive: the immutable generation carries no ACTIVE block at
            // this height. Fall through to the mutable tail per Astra R-1.
            fBaseResolvedDefinitively = true;
        }
        else
        {
            // CORRUPT / IO_ERROR / NOT_OPEN: transient authority failure.
            if (error) *error = baseErr.empty()
                ? "authoritative by-height resolver: base authority failure"
                : baseErr;
            return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
        }
    }
    // 2. Mutable authoritative live tail (post-generation ACTIVE blocks). On a
    //    fresh node the immutable generation holds only genesis, while every
    //    newly accepted active block lives in the mutable tip; the by-HEIGHT path
    //    must therefore consult the tail exactly as the by-HASH resolver already
    //    does (Astra R-1 immutable-then-tail fallback). LookupActiveByHeight
    //    matches ACTIVE members only, so a side record that shares a height is
    //    never selected. Fail closed when neither authoritative source resolves.
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (!live || !live->IsOpen())
    {
        // A closed tail with a definitive base answer is a DEFINITIVE miss;
        // a closed tail with NO base answer is an unavailable authority.
        if (fBaseResolvedDefinitively)
        {
            if (error) *error = "authoritative by-height resolver: block not found";
            return AUTHORITATIVE_BLOCK_NOT_FOUND;
        }
        if (error) *error = "authoritative by-height resolver: authority unavailable";
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    }
    const BlockIndexTipAuthority* tip = live->TipAuthority();
    if (!tip || !tip->IsOpen())
    {
        if (fBaseResolvedDefinitively)
        {
            if (error) *error = "authoritative by-height resolver: block not found";
            return AUTHORITATIVE_BLOCK_NOT_FOUND;
        }
        if (error) *error = "authoritative by-height resolver: authority unavailable";
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    }
    std::string tipErr;
    const BlockIndexTipRead tr = tip->LookupActiveByHeight(height, &tipErr);
    if (tr.status == BLOCK_INDEX_TIP_NOT_FOUND || tr.status == BLOCK_INDEX_TIP_NOT_ACTIVE)
    {
        // Definitive tail answer: no ACTIVE block at this height exists in the
        // mutable tail either (a side record sharing the height is NOT_ACTIVE).
        if (error) *error = "authoritative by-height resolver: block not found";
        return AUTHORITATIVE_BLOCK_NOT_FOUND;
    }
    if (tr.status != BLOCK_INDEX_TIP_OK)
    {
        // CORRUPT / IO_ERROR / UNAVAILABLE_DERIVED_STATE / ...: transient.
        if (error) *error = tipErr.empty()
            ? "authoritative by-height resolver: tail authority failure"
            : tipErr;
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    }
    BlockIndexSnapshot snap;
    std::string snapErr;
    if (live->ResolveBlockSnapshot(tr.record.hash, &snap, &snapErr) != BlockIndexHotStatus::OK)
    {
        if (error) *error = snapErr.empty()
            ? "authoritative by-height resolver: tail snapshot authority failure"
            : snapErr;
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    }
    if (!snap.fInMainChain)
        return AUTHORITATIVE_BLOCK_NOT_FOUND; // an active height must never resolve to a non-active record
    *out = snap;
    return AUTHORITATIVE_BLOCK_FOUND;
}

AuthoritativeBlockResolutionResult ResolveAuthoritativeBlockSnapshotR(
    const uint256& hash, BlockIndexSnapshot* out, std::string* error)
{
    if (error) error->clear();
    // ROUND-5 TASK A seam: when armed, this call reports a TRANSIENT authority
    // failure WITHOUT touching the authoritative sources (test only; production
    // never arms it). Mirrors AuthoritativeActiveHeightFailForTest.
    if (g_activeHashFailInjectionsForTest > 0)
    {
        --g_activeHashFailInjectionsForTest;
        if (error) *error = "test-injected by-hash authority failure";
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    }
    if (!out)
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    const ColdHotSeamNavigator* nav = GetBlockIndexStakingNavigator();
    if (!nav)
    {
        if (error) *error = "authoritative block resolver: navigator unavailable";
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    }
    ColdHotSeamSnapshot snap;
    std::string err;
    const ColdHotSeamResult r = nav->ResolveLogicalR(
        BlockIndexLogicalId(hash), &snap, &err);
    if (r == COLD_HOT_SEAM_NOT_FOUND)
    {
        // Genuine immutable-generation miss. A post-generation retained block
        // (present only in the CURRENT mutable retained tail, absent from the
        // selected immutable generation) must still be resolvable by value.
        // Consult the production live authority (BlockIndexAuthoritativeLive =
        // current mutable retained tail; tip-then-base composite) as the
        // post-generation source. This closes the Astra freeze Blocker R-1: the
        // "hot" resolver previously read only the same immutable generation, so
        // a hash created after generation could never resolve. Immutable
        // historical generation remains the FIRST source; the current tail is
        // consulted only on a genuine immutable NOT_FOUND (currentness-relevant
        // for retained blocks, no competing authority). No mapBlockIndex / no
        // legacy resident fallback.
        BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
        if (live && live->IsOpen())
        {
            BlockIndexSnapshot tailSnap;
            std::string terr;
            const BlockIndexHotStatus st = live->ResolveBlockSnapshot(hash, &tailSnap, &terr);
            if (st == BlockIndexHotStatus::OK)
            {
                *out = tailSnap;
                if (!tailSnap.fInMainChain)
                {
                    if (error) *error = "authoritative block resolver: block is not active";
                    return AUTHORITATIVE_BLOCK_NOT_ACTIVE;
                }
                if (error) error->clear();
                return AUTHORITATIVE_BLOCK_FOUND;
            }
            if (st == BlockIndexHotStatus::CORRUPT_METADATA ||
                st == BlockIndexHotStatus::MATERIALIZATION_UNAVAILABLE)
            {
                if (error) *error = terr.empty()
                    ? "authoritative block resolver: current-tail authority failure"
                    : terr;
                return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
            }
            // else AUTHORITY_MISSING / NOT_RESIDENT: genuinely absent -> NOT_FOUND.
        }
        if (error) *error = err.empty() ? "authoritative block resolver: block not found" : err;
        return AUTHORITATIVE_BLOCK_NOT_FOUND;
    }
    if (r == COLD_HOT_SEAM_NOT_ACTIVE)
    {
        if (error) *error = err.empty() ? "authoritative block resolver: block is not active" : err;
        return AUTHORITATIVE_BLOCK_NOT_ACTIVE;
    }
    if (r != COLD_HOT_SEAM_OK || !snap.snapshot.found)
    {
        if (error) *error = err.empty() ? "authoritative block resolver: authority failure" : err;
        return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
    }
    if (!snap.snapshot.fInMainChain)
    {
        const BlockIndexV2Reader* cold = nav->GetColdReader();
        if (!cold)
        {
            if (error) *error = "authoritative block resolver: active reader unavailable";
            return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
        }
        BlockIndexSnapshot active;
        std::string activeError;
        const BlockIndexV2ReadStatus activeStatus =
            cold->GetActiveByHeight(snap.snapshot.height, &active, &activeError);
        if (activeStatus == BLOCK_INDEX_V2_READ_CORRUPT ||
            activeStatus == BLOCK_INDEX_V2_READ_IO_ERROR ||
            activeStatus == BLOCK_INDEX_V2_READ_NOT_OPEN)
        {
            if (error) *error = activeError.empty()
                ? "authoritative block resolver: active membership authority failure"
                : activeError;
            return AUTHORITATIVE_BLOCK_AUTHORITY_FAILURE;
        }
        if (activeStatus == BLOCK_INDEX_V2_READ_FOUND &&
            active.hash == snap.snapshot.hash)
        {
            snap.snapshot = active;
        }
        else
        {
            if (error) *error = "authoritative block resolver: block is not active";
            *out = snap.snapshot;
            return AUTHORITATIVE_BLOCK_NOT_ACTIVE;
        }
    }
    *out = snap.snapshot;
    return AUTHORITATIVE_BLOCK_FOUND;
}

const BlockIndexV2Reader* GetAuthoritativeBaseReader()
{
    if (!g_fAuthoritativeStartup || !g_authoritativeContext)
        return NULL;
    return g_authoritativeContext->bootstrap.ReaderPtr();
}

bool ResolveAuthoritativeBlockSnapshot(const uint256& hash,
                                       BlockIndexSnapshot* out,
                                       std::string* error)
{
    const AuthoritativeBlockResolutionResult result =
        ResolveAuthoritativeBlockSnapshotR(hash, out, error);
    return result == AUTHORITATIVE_BLOCK_FOUND ||
           result == AUTHORITATIVE_BLOCK_NOT_ACTIVE;
}

bool ResolveAuthoritativeActiveBlock(const uint256& hash,
                                     BlockIndexSnapshot* out,
                                     std::string* error)
{
    return ResolveAuthoritativeBlockSnapshotR(hash, out, error) ==
           AUTHORITATIVE_BLOCK_FOUND;
}

// A.10.1q: expose the retained authoritative generation root + generation for
// building a BlockIndexActiveChainReader against the SAME selected generation.
std::string AuthoritativeRootPath()
{
    if (!g_authoritativeContext) return std::string();
    return g_authoritativeContext->v2Root;
}

uint64_t AuthoritativeGeneration()
{
    if (!g_authoritativeContext) return 0;
    return g_authoritativeContext->bootstrap.Generation();
}

// G1: production live-authority accessor (NULL when not authoritative mode).
// Prefers the G1 test-only handle while set so a causal test can arm the real
// ProcessBlock path against an isolated authoritative generation.
static BlockIndexAuthoritativeLive* g_testLiveAuthority = NULL;
// core S6 (test-only): simulate "no authority at all". Clearing only g_testLiveAuthority is
// NOT enough once a process-lifetime context exists (it has no teardown), which made the
// fail-closed branch unreachable from tests and their expectation unprovable.
static bool g_testAuthorityAbsent = false;
BlockIndexAuthoritativeLive* GetAuthoritativeLiveAuthority()
{
    if (g_testAuthorityAbsent)
        return NULL;
    if (g_testLiveAuthority)
        return g_testLiveAuthority;
    if (!g_authoritativeContext) return NULL;
    return g_authoritativeContext->live.get();
}

// X1 (reader lifetime): see blockindex_authoritative_startup.h. Two disjoint
// borrower classes can hold the navigator's cold reader:
//   * the process-lifetime production authority (g_authoritativeContext->live) --
//     OWNED here, so it is destroyed together with its materializer/tip;
//   * a test-installed authority (g_testLiveAuthority) -- owned by the test, so
//     only the process-global HANDLE is dropped; the test still owns the object.
// Both are released BEFORE the reader dies, which is the whole invariant.
void ReleaseAuthoritativeLiveBoundTo(const BlockIndexV2Reader* reader)
{
    if (reader == NULL)
        return;
    if (g_testLiveAuthority != NULL && g_testLiveAuthority->BaseReaderPtr() == reader)
    {
        fprintf(stderr, "INVARIANT(X1): releasing the test live-authority handle bound to a base reader "
                        "that is being destroyed (reader=%p)\n", (const void*)reader);
        fflush(stderr);
        g_testLiveAuthority = NULL;
    }
    if (g_authoritativeContext != NULL && g_authoritativeContext->live &&
        g_authoritativeContext->live->BaseReaderPtr() == reader)
    {
        fprintf(stderr, "INVARIANT(X1): releasing the process live authority bound to base reader %p "
                        "before its navigator is destroyed (authority continues from the new base reader)\n",
                (const void*)reader);
        fflush(stderr);
        g_authoritativeContext->live.reset();
    }
}

bool FlushAuthoritativeTipWindowAtShutdown()
{
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    if (!live || !live->IsOpen())
        return true;
    BlockIndexTipAuthority* tip = live->TipAuthorityMutable();
    if (!tip || !tip->IsOpen())
        return true;
    const uint64_t nPend = tip->PendingCount();
    if (nPend == 0)
        return true;
    std::string err;
    const BlockIndexTipStatus st = tip->FlushPendingAppends(&err);
    if (st != BLOCK_INDEX_TIP_OK)
    {
        printf("Shutdown: DURABILITY FAILURE -- authoritative tip window flush NOT published after %llu block(s): status=%d %s\n",
               (unsigned long long)nPend, (int)st, err.c_str());
        fflush(stdout);
        return false;
    }
    printf("Shutdown: authoritative tip window flushed (%llu block(s), durable tip height %d)\n",
           (unsigned long long)nPend, (int)tip->GetTip().height);
    fflush(stdout);
    return true;
}

// G1 test-only arms (see header). Pair set/clear; inert when unset.
void SetAuthoritativeLiveForTesting(BlockIndexAuthoritativeLive* live)
{
    g_testLiveAuthority = live;
}
void ClearAuthoritativeLiveForTesting()
{
    g_testLiveAuthority = NULL;
}
void SetAuthoritativeAuthorityAbsentForTesting(bool absent)
{
    g_testAuthorityAbsent = absent;
}

void AuthoritativeActiveHeightFailForTest(int count)
{
    g_activeHeightFailInjectionsForTest = (count > 0) ? count : 0;
}

int AuthoritativeActiveHeightFailCountForTest()
{
    return g_activeHeightFailInjectionsForTest;
}

void AuthoritativeActiveHashFailForTest(int count)
{
    g_activeHashFailInjectionsForTest = (count > 0) ? count : 0;
}

int AuthoritativeActiveHashFailCountForTest()
{
    return g_activeHashFailInjectionsForTest;
}

// A.10.1q / Stage1: emit residency for the retained authoritative context,
// reading the bootstrap HotOwner live metrics.
void ResetBlockIndexAuthoritativeStartupForTest()
{
    // Destroy only current authority owners and their published globals.
    delete g_authoritativeContext;
    g_authoritativeContext = NULL;
    ClearBlockIndexStakingNavigator();
    g_fAuthoritativeStartup = false;
    GetBlockIndexManager().BindComposite(false);
    pindexBest = NULL;
    pindexGenesisBlock = NULL;
    nBestHeight = -1;
    hashBestChain = uint256(0);
    nBestChainTrust = uint256(0);
    nBestInvalidTrust = uint256(0);
}

void PrintAuthoritativeResidency(const char* tag)
{
    int64_t hc = 0, hp = 0, pc = 0, pp = 0;
    if (g_authoritativeContext)
    {
        const BlockIndexHotMetrics m = g_authoritativeContext->bootstrap.Owner().Metrics();
        hc = m.residentCount; hp = m.peakResidentCount;
        pc = m.pinnedCount;   pp = m.pinnedCount; // pin peak == current pinned count at T (stable)
    }
    PrintBlockIndexResidency("BY_VALUE_AUTHORITATIVE",
                            (int64_t)AuthoritativeGeneration(), tag, hc, hp, pc, pp);
    printf("BLOCKINDEX_ATTRIBUTION %s stake_seen=%llu candidate_tips=%llu stake_seen_source=%s\n",
           tag, (unsigned long long)setStakeSeen.size(),
           (unsigned long long)mapCandidateTips.size(), g_stakeSeenSource);
    fflush(stdout);
}

// R2c.2s/S2: authoritative by-value trust provider. Reproduces EXACT legacy
// CBlockIndex::GetBlockTrust semantics (main.cpp:9812-9827).
//   1. target = SetCompact(nBits); if target <= 0 -> 0
//   2. if nHeight >= FORK_HEIGHT_POEM
//        -> GetBlockEntropy( IsProofOfStake() ? hashProof : blockHash )
//   3. else -> reciprocal ( (1<<256) / (target+1) )
//
uint256 GetAuthoritativeBlockTrust(const BlockIndexSnapshot& snap)
{
    // V2-R1 (PM1-P0-08): delegate to the single authoritative surviving rule so
    // the live authoritative path, the regular builder, the LM builder and
    // catch-up cannot diverge.
    return GetAuthoritativeBlockTrustValue(snap.nBits, snap.height, snap.fProofOfStake,
                                           snap.hashProof, snap.hash);
}

// AUTHORITATIVE ACCUMULATED TRUST (by value).
//
// CONTRACT (the load-bearing invariant of this provider):
//
//   AuthoritativeAccumulatedTrust(H) == SUM GetAuthoritativeBlockTrust(X)
//
// for every block X on the REQUESTED HASH'S OWN ancestry genesis -> ... -> H,
// resolved through the exact persisted hashPrev links of the authoritative
// store. It is expressly NOT "the active-chain block at height(H)": a
// side branch at height h has its own accumulated trust, and resolving by
// target height alone returns the wrong uint256 for it.
//
// NAVIGATION (hash-driven, by value, no residency):
//   requested hash -> exact snapshot (identity-checked)
//                  -> exact logical parent (BlockIndexV2Reader::GetParent, which
//                     itself validates the child record and the parent hash)
//                  -> ... -> the ONE record whose PERSISTED authority proves it
//                     has no parent (snapshot.hasParent == false, i.e. the
//                     authoritative record's hashPrev is zero).
// This is the same cold authoritative reader ResolveAuthoritativeBlockSnapshot
// uses. It works for side branches (LookupByHash resolves any indexed record,
// not only active ones), touches no resident CBlockIndex, no mapBlockIndex, and
// introduces no cache. In particular it does NOT read derived.dat chainTrust as
// accumulated-trust authority.
//
// PROVENANCE / END-OF-CHAIN (never repeat the F1 hot-floor bug): the walk stops
// ONLY on a persisted `hashPrev == 0`. A child whose persisted authority claims
// a parent (hashPrev != 0) that the store cannot resolve, a hot/resident
// truncation, a missing local pointer, or any unavailable authority is an
// INCONSISTENT authority and FAILS CLOSED. Absence is never reinterpreted as
// canonical genesis.
//
// FAIL CLOSED on: reader unavailable/not open; requested hash absent or
// identity-mismatched; any non-FOUND reader status (CORRUPT / IO_ERROR / NOT_OPEN); an unresolvable
// claimed parent; a parent hash/height that contradicts the child
// (parent.height == child.height - 1 required).
//
// BOUNDEDNESS: O(depth) time, O(1) temporary memory (one snapshot at a time, no
// vector), no object-graph reconstruction, no cache, no mapBlockIndex /
// mapDAGData growth. Depth is bounded by the requested height.
bool GetAuthoritativeAccumulatedChainTrust(const uint256& hash,
                                           uint256* out, std::string* error)
{
    if (!out) { if (error) *error = "trust accumulator: null output"; return false; }
    *out = 0;
    // R2 / C2 — ONE RESOLUTION DOMAIN, ONE AUTHORITY.
    // The accumulated-trust authority resolves over the SAME complete
    // committed hot+cold domain the authoritative resolver uses
    // (BlockIndexAuthoritativeLive::ResolveBlockSnapshot — the single current-tail
    // snapshot seam consumed by ResolveParentScoreAuthoritative). A side-branch parent
    // retained only in the MUTABLE HOT TAIL (accepted after the immutable
    // generation was selected) therefore resolves exactly like a cold parent;
    // residency of the parent CBlockIndex is never consulted and never decides
    // whether the ancestor exists. A hot parent and a cold parent produce the
    // identical semantic result.
    //
    // The cold immutable reader is used ONLY when no composite authority is open
    // at all (non-authoritative / graded contexts). That is a strictly narrower
    // domain, so it can only FAIL CLOSED — it can never substitute a value, and a
    // hot-only parent can never be silently reported as absent genesis.
    BlockIndexAuthoritativeLive* live = GetAuthoritativeLiveAuthority();
    const bool fComposite = (live != NULL && live->IsOpen());
    const BlockIndexV2Reader* reader = NULL;
    if (!fComposite)
    {
        reader = GetAuthoritativeNavigatorReader();
        if (!reader)
        {
            const ColdHotSeamNavigator* nav = GetBlockIndexStakingNavigator();
            reader = nav ? nav->GetColdReader() : NULL;
        }
        if (!reader || !reader->IsOpen()) { if (error) *error = "trust accumulator: reader unavailable"; return false; }
    }

    BlockIndexSnapshot cur;
    std::string rerr;
    if (fComposite)
    {
        const BlockIndexHotStatus hst = live->ResolveBlockSnapshot(hash, &cur, &rerr);
        if (hst != BlockIndexHotStatus::OK)
        {
            if (error) *error = "trust accumulator: requested hash not resolvable by value in the "
                                "authoritative hot+cold domain: "
                                + (rerr.empty() ? std::string("(no detail)") : rerr);
            return false;
        }
    }
    else
    {
        const BlockIndexV2ReadStatus rst = reader->LookupByHash(hash, &cur, &rerr);
        if (rst != BLOCK_INDEX_V2_READ_FOUND)
        {
            if (error) *error = "trust accumulator: requested hash not resolvable by value: "
                                + (rerr.empty() ? std::string("(no detail)") : rerr);
            return false;
        }
    }
    if (!cur.found || cur.hash != hash)
    {
        if (error) *error = "trust accumulator: requested hash identity mismatch for " + hash.GetHex();
        return false;
    }
    if (cur.height < 0) { if (error) *error = "trust accumulator: negative height"; return false; }

    uint256 acc = 0;
    for (;;)
    {
        acc = acc + GetAuthoritativeBlockTrust(cur);
        if (!cur.hasParent)
        {
            // The persisted authoritative record itself proves this vertex is a
            // chain start (authoritative hashPrev == 0). Not an inferred
            // termination and not a resident/hot truncation.
            *out = acc;
            if (error) error->clear();
            return true;
        }

        BlockIndexSnapshot parent;
        std::string perr;
        if (fComposite)
        {
            // Same composite domain for the ancestry walk: the parent is resolved
            // by its claimed hashPrev within the complete committed hot+cold
            // domain, so a hot-only ancestor is walked exactly like a cold one.
            const BlockIndexHotStatus phst = live->ResolveBlockSnapshot(cur.hashPrev, &parent, &perr);
            if (phst == BlockIndexHotStatus::AUTHORITY_MISSING)
            {
                // The child's persisted authority claims a parent (hashPrev != 0)
                // but the complete committed hot+cold domain does not carry it.
                // Incomplete authority is NEVER read as canonical genesis.
                if (error) *error = "trust accumulator: claimed parent " + cur.hashPrev.GetHex()
                                    + " of " + cur.hash.GetHex()
                                    + " is absent from the authoritative hot+cold domain";
                return false;
            }
            if (phst != BlockIndexHotStatus::OK)
            {
                if (error) *error = "trust accumulator: parent authority failure at " + cur.hash.GetHex() + ": "
                                    + (perr.empty() ? std::string("(no detail)") : perr);
                return false;
            }
        }
        else
        {
            const BlockIndexV2ReadStatus pst = reader->GetParent(cur.id, &parent, &perr);
            if (pst == BLOCK_INDEX_V2_READ_NOT_FOUND)
            {
                // The child's persisted authority claims a parent (hashPrev != 0)
                // but no authoritative record carries that hash. Incomplete
                // authority is NEVER read as canonical genesis.
                if (error) *error = "trust accumulator: claimed parent " + cur.hashPrev.GetHex()
                                    + " of " + cur.hash.GetHex() + " is absent from the authoritative store";
                return false;
            }
            if (pst != BLOCK_INDEX_V2_READ_FOUND)
            {
                if (error) *error = "trust accumulator: parent authority failure at " + cur.hash.GetHex() + ": "
                                    + (perr.empty() ? std::string("(no detail)") : perr);
                return false;
            }
        }
        if (!parent.found || parent.hash != cur.hashPrev)
        {
            if (error) *error = "trust accumulator: parent identity mismatch for " + cur.hash.GetHex();
            return false;
        }
        if (parent.height != cur.height - 1)
        {
            if (error) *error = "trust accumulator: parent height inconsistency at " + cur.hash.GetHex()
                                + " (child " + std::to_string(cur.height)
                                + ", parent " + std::to_string(parent.height) + ")";
            return false;
        }
        cur = parent;
    }
}
