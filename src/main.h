// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2017-2021 The Denarius developers
// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_MAIN_H
#define BITCOIN_MAIN_H

#include "core.h"
#include "bignum.h"
#include "sync.h"
#include "net.h"
#include "script.h"
#include "scrypt.h"
#include "hashblock.h"
struct BlockIndexSnapshot;

#include <list>

class CValidationState;

#define BLOCK_START_COLLATERALNODE_PAYMENTS_TESTNET 999999 // Disabled for clean public testnet launch
#define BLOCK_START_COLLATERALNODE_PAYMENTS 800 // Mainnet Collateralnode payments not enabled until block 800
#define BLOCK_START_COLLATERALNODE_DELAYPAY 2500 // Unused

//#define START_COLLATERALNODE_PAYMENTS_TESTNET 1519430400  //Sat, 24 Feb 2018 00:00:00 GMT
//#define START_COLLATERALNODE_PAYMENTS 1520985600  //Wed, 14 Mar 2018 00:00:00 GMT

static const int64_t COLLATERALN_COLLATERAL = (25000*COIN); // 25,000 INN
static const int64_t COLLATERALN_FEE = (0.010000*COIN); // 0.01 INN
static const int64_t POOL_FEE_AMOUNT = (0.1*COIN); // 0.1 INN
static const int64_t COLLATERALN_POOL_MAX = (51000*COIN); // 51,000 INN

#define MESSAGE_START_SIZE 4
typedef unsigned char MessageStartChars[MESSAGE_START_SIZE];

#define COLLATERALNODE_NOT_PROCESSED               0 // initial state
#define COLLATERALNODE_IS_CAPABLE                  1
#define COLLATERALNODE_NOT_CAPABLE                 2
#define COLLATERALNODE_STOPPED                     3
#define COLLATERALNODE_INPUT_TOO_NEW               4
#define COLLATERALNODE_PORT_NOT_OPEN               6
#define COLLATERALNODE_PORT_OPEN                   7
#define COLLATERALNODE_SYNC_IN_PROCESS             8
#define COLLATERALNODE_REMOTELY_ENABLED            9

class CWallet;
class CWalletTx;
class CBlock;

// S1-b: explicit per-block supply accounting returned by ConnectBlock. It carries
// exactly the values ConnectBlock already computes (no formula change, no consensus
// rule added): supply = parent supply + mint - fees - burned. Used by the index-first
// pre-commit gate so the invariant is checked from an explicit result instead of the
// global reorg trail (armed only around the atomic V->C->A run).
struct CConnectSupplyAccounting
{
    int64_t supply;
    int64_t mint;
    int64_t fees;
    int64_t burned;
    CConnectSupplyAccounting() : supply(0), mint(0), fees(0), burned(0) {}
};

// Pure identity check: supply(h) - supply(h-1) == mint(h) - fees(h) - burned(h).
// Returns false (with reason) on any violation. No side effects.
bool CheckBlockSupplyInvariant(const CConnectSupplyAccounting& acc, int64_t nParentSupply, std::string* err);
/** Compute POEM entropy weight for a block hash (rehomed from finality.cpp in M5D). */
uint256 GetBlockEntropy(const uint256& hashValue);

/**
 * V2-R1 (PM1-P0-08): THE one authoritative surviving block-trust rule, BY VALUE.
 *
 * Single network block-trust formula. Its body is exactly the legacy
 * CBlockIndex::GetBlockTrust() semantics; CBlockIndex::GetBlockTrust() and the
 * authoritative by-value GetAuthoritativeBlockTrust() both delegate here, and
 * the low-memory (LM) generation builder + the legacy S->L catch-up derive
 * their persisted chainTrust through it. One rule for every writer path:
 *   1. target = SetCompact(nBits); if target <= 0 -> 0
 *   2. if nHeight >= FORK_HEIGHT_POEM -> GetBlockEntropy(
 *          fProofOfStake ? hashProof : blockHash)
 *   3. else -> reciprocal ( (1<<256) / (target+1) )
 * This does NOT change network consensus; it restores writer parity with the
 * existing surviving rules (supported testnet/regtest at/after POEM entropy).
 */
uint256 GetAuthoritativeBlockTrustValue(uint32_t nBits, int32_t nHeight,
                                        bool fProofOfStake, const uint256& hashProof,
                                        const uint256& blockHash);

/**
 * V2-R1 (PM1-P0-08): migration PoS-classification validation boundary.
 *
 * The legacy authority classifies PoS from nFlags (CBlockIndex::BLOCK_PROOF_OF_STAKE);
 * the V2 reader may infer PoS from prevoutStake.hash != 0. For production-valid
 * records these agree (CDiskBlockIndex serializes prevoutStake only for
 * nFlags-PoS, and resets it null for PoW). Migration must refuse to derive trust
 * when a record's two classifications disagree, rather than persist ambiguous
 * authority. Returns true iff the classifications are consistent.
 */
bool PosClassificationConsistent(uint32_t nFlags, const uint256& prevoutStakeHash);

class CBlockIndex;
class CKeyItem;
class CReserveKey;
class COutPoint;
struct s16_V2InputView;   // S2.0-M2b: Store3A-backed V2 transparent-input view (defined in main.cpp)

class CAddress;
class CInv;
class CNode;

// General Innova Block Values

// extern CFeeRate minRelayTxFee;
static const int ZERO_POW_BLOCK = 50000; // 50k blocks before Proof of Stake consensus, back to hybrid PoW/PoS at block 2000000, final reward 0.0001 INN per block
static const int FAIR_LAUNCH_BLOCK = 490; // Last Block until full block reward starts
// Linear profile: fixed 1 MB block size (legacy compatibility)
static const unsigned int MAX_BLOCK_SIZE_LEGACY = 1000000;

// Absolute hard ceiling for the block/wire sanity envelope (8 MB).
static const unsigned int ADAPTIVE_BLOCK_CEILING = 8000000;

// Linear-profile block-size constants — used for all consensus checks.
static const unsigned int MAX_BLOCK_SIZE = MAX_BLOCK_SIZE_LEGACY;       // 1MB (linear profile)
static const unsigned int MAX_BLOCK_SIZE_GEN = MAX_BLOCK_SIZE / 2;
static const unsigned int MAX_STANDARD_TX_SIZE = MAX_BLOCK_SIZE_GEN / 5;
static const unsigned int MAX_BLOCK_SIGOPS = MAX_BLOCK_SIZE / 50;

// Sigops budget for the hard-ceiling envelope.
static const unsigned int MAX_BLOCK_SIGOPS_ADAPTIVE = ADAPTIVE_BLOCK_CEILING / 50;
/** The maximum number of sigops we're willing to relay/mine in a single tx */
static const unsigned int MAX_TX_SIGOPS = MAX_BLOCK_SIGOPS/5;
//static const unsigned int MAX_ORPHAN_TRANSACTIONS = MAX_BLOCK_SIZE/100; deprecated
/** Default for -maxorphantx, maximum number of orphan transactions kept in memory */
static const unsigned int DEFAULT_MAX_ORPHAN_TRANSACTIONS = 100; // Was 10k
/** Default for -maxorphanblocks, maximum number of orphan blocks kept in memory */
static const unsigned int DEFAULT_MAX_ORPHAN_BLOCKS = 2500; // Increased for faster parallel sync
/** Maximum orphan blocks accounted to one peer during IBD block processing. */
static const int MAX_ORPHAN_BLOCKS_PER_PEER = 750;
/** Maximum stored-orphan plus committed block-request pressure per peer. */
static const int MAX_PROJECTED_ORPHAN_PRESSURE = 500;
/** Default for -maxmempool, maximum mempool size in MB */
static const unsigned int DEFAULT_MAX_MEMPOOL_SIZE = 300; // 300MB default
static const unsigned int MAX_INV_SZ = 50000;
static const unsigned int INV_RATE_LIMIT_WINDOW = 60;    // Time window in seconds
static const unsigned int INV_RATE_LIMIT_ITEMS = 2000;   // Max inv items per window (generous for sync)
static const int64_t MIN_TX_FEE = 1000;
static const CAmount MIN_TXOUT_AMOUNT = 10000000; // 0.1 INN dust threshold
static const int64_t MIN_TX_FEE_ANON = 10000;
static const int64_t MIN_RELAY_TX_FEE = MIN_TX_FEE;
static const int64_t MAX_MONEY = 18000000 * COIN; // 18,000,000 INN Innova Max

// Mainnet maintenance builds intentionally keep the experimental v5/finality
// fork series inert until the network explicitly opts in to a future release.
#ifndef MAINNET_EXPERIMENTAL_V5_DISABLED_HEIGHT
#define MAINNET_EXPERIMENTAL_V5_DISABLED_HEIGHT 999999999
#endif
static const int64_t COIN_YEAR_REWARD = 0.06 * COIN; // 6% per year

static const int64_t MAINNET_POSFIX = 500; // Mainnet Proof of Stake update not enabled until block 500
static const int MN_ENFORCEMENT_ACTIVE_HEIGHT = 4500; // Enforce collateralnode payments after this height - BLOCK 4500
static const int MN_ENFORCEMENT_ACTIVE_HEIGHT_TESTNET = 999999; // Enforce CN payments after this height for Innova Testnet!

inline bool MoneyRange(int64_t nValue) { return (nValue >= 0 && nValue <= MAX_MONEY); }

// Threshold for nLockTime: below this value it is interpreted as block number, otherwise as UNIX timestamp.
static const unsigned int LOCKTIME_THRESHOLD = 500000000; // Tue Nov  5 00:53:20 1985 UTC

/** Maxiumum number of signature check operations in an IsStandard() P2SH script */
static const unsigned int MAX_P2SH_SIGOPS = 15;

static const uint256 hashGenesisBlock("0x000009bd42d259eb7031ae4f634aede1a690da795e5529786a72c3cd6d989995");
static const uint256 hashGenesisBlockTestNet("0x0000080f968fca05dbcc5105271122949b6ca32da02b50850bac203f4094e26b");
// Regtest genesis hash MUST equal the block produced by the single shared
// primitive CreateBlockIndexGenesisBlock() (main.cpp:10725): version 1,
// nTime 1296688602, nonce 2, nBits = powLimit, timestamp "Innova RegTest Mode".
// The previous value (7d9f2da2...) did not match the block the node actually
// writes, so GetGenesisBlockHash() disagreed with the chain on regtest: the
// genesis locator entry (main.h:1908/1927) and the genesis detection in
// SetBestChain (main.cpp:7975) could never match. Mainnet ("0x000009bd42...")
// and testnet genesis are untouched.
static const uint256 hashGenesisBlockRegTest("0x151e40200e0c48b0bfa01cd4c7adaef53f29f19c40e369a8eac6860091bc85bb");

inline const uint256& GetGenesisBlockHash()
{
    if (fRegTest) return hashGenesisBlockRegTest;
    if (fTestNet) return hashGenesisBlockTestNet;
    return hashGenesisBlock;
}

//inline bool IsProtocolV1RetargetingFixed(int nHeight) { return fTestNet || nHeight > 0; }
//inline bool IsProtocolV2(int nHeight) { return fTestNet || nHeight > 0; }
//inline bool V3(int64_t nTime) { return fTestNet || nTime > 1524196491; } //nTime April 20th 2018

// Hard fork height for tighter timestamp drift rules
inline int GetForkHeightTighterDrift() {
    extern bool fRegTest;
    extern bool fTestNet;
    return (fRegTest || fTestNet) ? 1 : MAINNET_EXPERIMENTAL_V5_DISABLED_HEIGHT;
}
#define FORK_HEIGHT_TIGHTER_DRIFT (GetForkHeightTighterDrift())

// Hard fork height for collateralnode payment validation enhancements
inline int GetForkHeightCNPaymentValidation() {
    extern bool fRegTest;
    extern bool fTestNet;
    return (fRegTest || fTestNet) ? 1 : MAINNET_EXPERIMENTAL_V5_DISABLED_HEIGHT;
}
#define FORK_HEIGHT_CN_PAYMENT_VALIDATION (GetForkHeightCNPaymentValidation())

// Minimum CN protocol version after fork (requires v4.3.9.5+)
// Forces CN operators to update to current software for continued payments
static const int FORK_MIN_CN_PROTO_VERSION = 43950;

// Hard fork height for cold staking (P2CS) support
// In regtest/testnet mode, cold staking activates at block 1
inline int GetForkHeightColdStaking() {
    extern bool fRegTest;
    extern bool fTestNet;
    return (fRegTest || fTestNet) ? 1 : MAINNET_EXPERIMENTAL_V5_DISABLED_HEIGHT;
}
#define FORK_HEIGHT_COLD_STAKING (GetForkHeightColdStaking())

// Hard fork height for ring signature deprecation (kept; rpcwallet.cpp still reads it)
inline int GetForkHeightRingSigDeprecation() {
    extern bool fRegTest;
    extern bool fTestNet;
    return (fRegTest || fTestNet) ? 1 : MAINNET_EXPERIMENTAL_V5_DISABLED_HEIGHT;
}
#define FORK_HEIGHT_RINGSIG_DEPRECATION (GetForkHeightRingSigDeprecation())

// ANON (ring-signature) transaction version. The ring-signature consensus mechanism was
// removed (mainnet proof: zero ANON transactions). New ANON_TXN_VERSION transactions are
// rejected unconditionally at AcceptBlock / CTxMemPool::accept. Constant kept so the
// unconditional reject and surviving wallet/rpc version checks still compile.
const int ANON_TXN_VERSION = 1000;

// POEM entropy weighting
inline int GetForkHeightPoem()
{
    extern bool fRegTest;
    extern bool fTestNet;
    if (fRegTest) return 9;
    if (fTestNet) return 9;         // clean public testnet
    return MAINNET_EXPERIMENTAL_V5_DISABLED_HEIGHT;                  // mainnet maintenance build: keep experimental v5 fork gates inert
}
#define FORK_HEIGHT_POEM (GetForkHeightPoem())

// The supported Innova consensus profile is linear/V2. Any future
// non-linear consensus design, if ever implemented, will be a NEW design
// introduced by its own activation semantics.

// Supported (linear) block time.
inline unsigned int GetTargetSpacingForHeight(int nHeight)
{
    extern bool fRegTest;
    extern unsigned int nTargetSpacing;
    if (fRegTest) return 1; // regtest always 1s
    return nTargetSpacing;  // linear profile
}

inline int64_t PastDrift(int64_t nTime, int nHeight) {
    if (nHeight >= FORK_HEIGHT_TIGHTER_DRIFT)
        return nTime - 2 * 60;  // 2 minutes after fork
    return nTime - 10 * 60;     // 10 minutes before fork
}

inline int64_t FutureDrift(int64_t nTime, int nHeight) {
    if (nHeight >= FORK_HEIGHT_TIGHTER_DRIFT)
        return nTime + 2 * 60;
    return nTime + 10 * 60;
}

// Legacy drift - use when height is unknown
inline int64_t PastDrift(int64_t nTime)   { return nTime - 10 * 60; } // up to 10 minutes from the past
inline int64_t FutureDrift(int64_t nTime) { return nTime + 10 * 60; } // up to 10 minutes from the future

//inline unsigned int GetTargetSpacing(int nHeight) { return IsProtocolV2(nHeight) ? 60 : 60; }

inline int64_t GetMNCollateral() { return 25000; }

extern CScript COINBASE_FLAGS;
extern CCriticalSection cs_main;
extern std::map<uint256, CBlockIndex*> mapBlockIndex;
extern std::set<std::pair<COutPoint, unsigned int> > setStakeSeen;
extern CBlockIndex* pindexGenesisBlock;
extern unsigned int nTargetSpacing;
extern unsigned int nStakeMinAge;
extern unsigned int nStakeMaxAge;
extern int64_t nLastCoinStakeSearchTime;
extern unsigned int nNodeLifespan;
extern bool CollateralNReorgBlock;
extern int nCoinbaseMaturity;
extern int nBestHeight;
extern uint256 nBestChainTrust;
extern uint256 nBestInvalidTrust;
// Block hashes explicitly invalidated by the node operator via the
// invalidateblock RPC.  Descendants of an entry are treated as implicitly
// invalid (see IsBlockOperatorInvalid).  Persisted in the txdb so the
// invalidation survives restart.
extern std::set<uint256> setInvalidBlockHash;
extern uint256 hashBestChain;
extern CBlockIndex* pindexBest;
//extern unsigned int nTransactionsUpdated;
extern uint64_t nLastBlockTx;
extern uint64_t nLastBlockSize;
extern int64_t nLastCoinStakeSearchInterval;
extern const std::string strMessageMagic;
extern int64_t nTimeBestReceived;
extern CCriticalSection cs_setpwalletRegistered;
extern std::set<CWallet*> setpwalletRegistered;
extern unsigned char pchMessageStart[4];
extern std::map<uint256, CBlock*> mapOrphanBlocks;
extern std::multimap<uint256, CBlock*> mapOrphanBlocksByPrev;
extern std::map<uint256, NodeId> mapOrphanBlocksByNode;
extern std::map<NodeId, int> mapOrphanCountByNode;
extern std::set<std::pair<COutPoint, unsigned int> > setStakeSeenOrphan;

// Release an orphan proof-of-stake kernel marker only when no stored orphan
// still references it.  Keeps setStakeSeenOrphan in sync with the orphan table
// on every orphan-removal path (prune and parent-connect), so an evicted
// orphan cannot leave a stale marker that terminally rejects re-deliveries of
// the same block (PBREJECT_DUPLICATE_STAKE_ORPHAN), and a kernel shared by a
// duplicate orphan is not dropped while that orphan is still stored.
void EraseStakeSeenOrphanIfUnreferenced(const std::pair<COutPoint, unsigned int>& stake);
// P2P user-agent ban filter: startup diagnostic (count of enforced banned entries).
void LogEnforcedUABanFilterCount();

// Randomly evict one orphan (plus any selected descendants) once the orphan
// table exceeds -maxorphanblocks.
void PruneOrphanBlocks();

bool ShouldSkipBlockInvForOrphanPressure(CNode* pfrom, const CInv& inv,
                                          bool fAlreadyHave,
                                          int* pnOrphanCountPeer = NULL,
                                          int* pnQueuedBlockRequests = NULL,
                                          int* pnSentBlockRequests = NULL,
                                          int* pnProjectedPressure = NULL);
// Hard per-peer orphan storage cap check.  True once a peer's stored orphan
// count reaches MAX_ORPHAN_BLOCKS_PER_PEER; the peer is then refused further
// orphan storage until the count drops.  This is the sole enforcement point
// for the storage cap now that the request scheduler budget ignores orphan
// pressure.
bool PeerOrphanStorageLimitExceeded(NodeId peer,
                                    int* pnOrphanCountPeer = NULL);
int GetDeferredBlockRequestBudget(CNode* pfrom,
                                  int* pnOrphanCountPeer = NULL,
                                  int* pnQueuedBlockRequests = NULL,
                                  int* pnSentBlockRequests = NULL,
                                  int* pnPeerActivePressure = NULL,
                                  int* pnGlobalActivePressure = NULL);
size_t RefillDeferredBlockRequests(
    CNode* pfrom,
    const std::vector<CNode*>& vNodesCopy = std::vector<CNode*>());

// Admit a block INV into the request pipeline now (budget permitting), or
// defer it for a later refill pump.  The budget reflects request pressure
// only (queued + in-flight), never orphan storage pressure; orphan storage is
// bounded separately by the hard storage caps on the receive path.  When
// fFrontierCandidate is true and the budget is zero because the request
// window is full, exactly one such INV -- the first unknown block of a
// frontier getblocks response -- may bypass the budget through the
// single-slot frontier admission exemption.  Returns true if the INV was
// admitted (or asked for outright outside IBD).
bool TryAdmitBlockInvOrDefer(CNode* pfrom, const CInv& inv,
                             bool fFrontierCandidate = false);

extern CBigNum bnProofOfWorkLimit;
extern CBigNum bnProofOfWorkLimitTestNet;

//extern CTxMemPool mempool;

// Settings
extern int64_t nTransactionFee;
extern int64_t nReserveBalance;
extern int64_t nMinimumInputValue;
extern bool fUseFastIndex;
extern bool fImporting;

extern bool fReindex;
extern unsigned int nDerivationMethodIndex;
extern unsigned int nCoinCacheSize;

extern bool fEnforceCanonical;

extern bool fMinimizeCoinAge;

extern bool fSPVMode;
extern bool fIbdHeadersObserve;
extern bool fIbdHeaderScheduler;
extern bool fRegTestIbd;
bool IbdHeadersControlPlaneEnabled();
void IbdHeadersObserverPeerDisconnected(NodeId peer);
void InvalidateIbdHeaderSchedulerRefillCursor();
void MarkIbdHeaderSchedulerRecoveryNeeded();

// Effective ordered-IBD block request window (W); see -ibdblockwindow.
// Test hook: force the cached value to reload from mapArgs on the next call.
std::size_t GetIbdBlockWindow();
void ResetIbdBlockWindowConfigForTesting();

// Stage 4 head-prefix quality gate height: HP = min(512, max(64, W/8)).
int GetIbdHeaderHeadPrefixHeight();
// Stage 5 selective redundancy prefix height: HR = min(256, max(32, W/32)).
int GetIbdHeaderRedundancyPrefixHeight();

void AdvanceIbdHeaderSchedulerRound();
void ResetIbdHeaderSchedulerStateForTesting();
bool SeedIbdHeaderSchedulerAnchorForTesting(const uint256& hash, int height);
bool SeedIbdHeaderSchedulerHeadersForTesting(NodeId peer,
    const std::vector<std::pair<uint256, uint256> >& headers);
bool ActivateIbdHeaderSchedulerBranchForTesting(const uint256& tip);
void SeedIbdHeaderSchedulerInvAvailabilityForTesting(NodeId peer,
    const uint256& hash);
size_t RefillOrderedHeaderBlockRequestsForTesting(
    const std::vector<CNode*>& vNodesCopy);
// Stage 3 bounded lookahead: expose the request prelude so tests can verify
// that header requests are refused once the graph is at the lookahead cap.
bool PrepareIbdHeadersObserverRequestForTesting(CNode* pnode,
    CBlockLocator& locatorOut);
struct IbdHeaderSchedulerRefillStats
{
    uint64_t incrementalRefillCalls, fullRefillCalls;
    uint64_t incrementalEntriesExamined, fullEntriesExamined;
    uint64_t baselinePruneEntriesExamined, baselinePruneEntriesErased;
    uint64_t incrementalAdmitted, incrementalRefillUs, fullRefillUs;
    bool cursorValid, cursorInvalidated, cursorRecoveryNeeded;
    size_t cursorNextIndex, cursorPendingSlots;
    uint64_t orderedExpiryDeferredDueProgress, orderedExpiryActual;
    uint64_t frontPreemptAttempts, frontPreemptTransfers;
};
IbdHeaderSchedulerRefillStats GetIbdHeaderSchedulerRefillStatsForTesting();
std::vector<uint256> GetIbdHeaderSchedulerWindowForTesting(const uint256& frontier);
void SeedIbdHeaderSchedulerBaselineForTesting(const std::vector<std::pair<uint256, int> >& entries);
size_t GetIbdHeaderSchedulerBaselineSizeForTesting();
size_t IbdHeaderSchedulerBaselinePruneBudgetForTesting();
void RunIbdHeaderSchedulerBaselinePruneForTesting();
extern bool fSPVHeadersOnly;
extern int nSPVStartHeight;

extern bool fHybridSPV;
extern bool fDisableWallet;   // -disablewallet: node runs without a local wallet
extern bool fSPVStakingEnabled;

enum StakingMode {
    STAKE_TRANSPARENT = 0,
    STAKE_COLD = 2
};
extern StakingMode nStakingMode;
extern CCriticalSection cs_stakingMode;

extern int64_t nMinTxFee;

// Minimum disk space required - used in CheckDiskSpace()
// static const uint64_t nMinDiskSpace = 13958643712; // 13 GB Minimum (revert for production - Innova chain is ~11.5-12.5GB)
static const uint64_t nMinDiskSpace = 524288000; // 500 MB Minimum (temporary for regtest/testing)

class CReserveKey;
class CTxIndex;
class CIncrementalMerkleTree;
void RegisterWallet(CWallet* pwalletIn);
void UnregisterWallet(CWallet* pwalletIn);
void SyncWithWallets(const CTransaction& tx, const CBlock* pblock = NULL, bool fUpdate = false, bool fConnect = true);
bool ProcessBlock(CNode* pfrom, CBlock* pblock);
bool CheckDiskSpace(uint64_t nAdditionalBytes=0);
// ---------------------------------------------------------------------------
// ARCHIVE-1 invariant (Stage 3B-D1-S0) — the block archive is permanent.
//
// blk%04u.dat under GetDataDir() hold every historical block payload from genesis
// onward. They are ARCHIVE data, not index data: the block/transaction index is
// rebuildable from them, they are not rebuildable from the index. Nothing in the
// startup, version-mismatch, index-reset, migration or recovery path may unlink,
// truncate, overwrite or rename-away a blk*.dat file; only AppendBlockFile()
// (append + rollover) and OpenBlockFile() (read) may touch them. The one place
// that used to delete them was the index reset in txdb-leveldb.cpp — see the
// ARCHIVE-1 note there and src/test/d1_s0_archive_guard_tests.cpp.
// ---------------------------------------------------------------------------
FILE* OpenBlockFile(unsigned int nFile, unsigned int nBlockPos, const char* pszMode="rb");
FILE* AppendBlockFile(unsigned int& nFileRet);
// Close (flush + fclose) the cached block-file append handle (C4). No-op when none open.
void FCloseBlockFile();
bool LoadBlockIndex(bool fAllowNew=true);

// PHASE4: mode-dependent chain parameters (regtest/testnet) applied in ONE place
// so that BOTH startup paths (legacy LoadBlockIndex and V2 authoritative startup
// via InitBlockIndexAuthoritative) observe identical values. Mainnet is a no-op:
// the body only acts when fRegTest/fTestNet is set, so mainnet consensus,
// difficulty limits and chaintrust are untouched. Idempotent.
void ApplyModeDependentChainParams();
// PM1-P0-07b (C2-A): the SINGLE canonical genesis-block construction for the
// active network (mainnet/testnet/regtest). Extracted verbatim from the legacy
// LoadBlockIndex() genesis-materialisation branch so the native V2 bootstrap and
// the legacy resident path share ONE genesis consensus implementation. Never
// invents fields; on failure the block is not valid to build on.
bool CreateBlockIndexGenesisBlock(CBlock& block);
void PrintBlockTree();
CBlockIndex* FindBlockByHeight(int nHeight);
void ResetBlockIndexSkipStats();
uint64_t GetBlockIndexSkipStatsCalls();
uint64_t GetBlockIndexSkipStatsEdges();

// -----------------------------------------------------------------------------
// A.10.1f — First production BlockIndexHotOwner consumer.
//
// Block-trust metadata derivation driven through the HotOwner pin contract.
// Sparse-hot safe: CBlockIndex::GetBlockTrust() reads only nBits / nHeight /
// nFlags(BLOCK_PROOF_OF_STAKE) / hashProof / *phashBlock — every one of which
// is materialized in the layer-1 BlockIndexHotMaterialized snapshot, and none
// of which requires pprev/pnext/pskip resident topology.
//
// Fail-closed: ok=false is returned on ANY pin/materialization failure (no
// silent legacy fallback that could hide a HotOwner failure). Authority is NOT
// migrated: this consumer only reads a pin-safe hot object built from legacy
// authority; it never decides active-chain/candidate/consensus truth.
//
// Lock contract: the production caller must already hold cs_main. This function
// never acquires cs_main, and BlockIndexHotOwner is a LEAF subsystem (never
// takes cs_main), so cs_main -> owner-internal-lock ordering holds and no new
// lock inversion is introduced.
// -----------------------------------------------------------------------------
class BlockIndexHotOwner;

struct BlockIndexHotDerivedTrust
{
    bool    ok;
    uint256 nTrust;
    BlockIndexHotDerivedTrust() : ok(false), nTrust(0) {}
};

/** Derive a block's own consensus trust from its logical identity through a
 *  pinned hot object. First production HotOwner consumer. */
BlockIndexHotDerivedTrust GetBlockTrustViaHotOwner(BlockIndexHotOwner& owner,
                                                   const uint256& hash);
// True when the block itself or any ancestor is in setInvalidBlockHash (i.e.
// the operator invalidated it).  Must be consulted on every path that can
// activate a chain; enforcement is done in one place for all call sites.
//
// PM1-P0-06 A1: in BY_VALUE_AUTHORITATIVE mode the ancestry is answered through
// the authoritative V2 by-value authority (tip OperatorInvalidSet + by-value
// parent walk), never through persistent raw pprev history. The bool form is
// retained ONLY for legacy/test callers (legacy raw pprev walk, unchanged).
// Production consensus callers MUST use the typed form so a historical lookup
// failure FAILS CLOSED instead of being folded into "not invalid".
bool IsBlockOperatorInvalid(const CBlockIndex* pindex);

// Typed operator-invalid verdict (PM1-P0-06 A1).
//   BLOCK_INDEX_OPERATOR_INVALID      - the block, or an ancestor, is invalid.
//   BLOCK_INDEX_OPERATOR_VALID        - no invalid block on the ancestry.
//   BLOCK_INDEX_OPERATOR_UNAVAILABLE  - the authority could not answer (closed
//                                       authority, corrupt/absent required
//                                       record). Callers MUST fail closed
//                                       (reject the block/operation); never
//                                       treat as VALID.
enum BlockIndexOperatorInvalidResult
{
    BLOCK_INDEX_OPERATOR_VALID = 0,
    BLOCK_INDEX_OPERATOR_INVALID,
    BLOCK_INDEX_OPERATOR_UNAVAILABLE
};
BlockIndexOperatorInvalidResult IsBlockOperatorInvalidTyped(const CBlockIndex* pindex);

// PM1-P0-06 A1-b: peer tip-ancestry probe (1 when the local active-chain tip is
// an ancestor of the peer's advertised best-known block, 0 when the peer is on
// a competing branch, -1 when the peer's best-known block is unknown or too
// deep). Exposed for the dedicated by-value parity suite.
int TipAncestorOfPeerBestKnown(const uint256& hashPeerBest);
// Mark hash and its active-chain descendants invalid, rolling the active chain
// back to the block's parent (and activating the best eligible alternative).
// Returns false with *pszError set on prevalidation failure (no state change).
bool InvalidateBlock(const uint256& hash, std::string& strError);
// Clear the operator-invalidation of exactly hash, then activate the best
// eligible chain (which may re-connect the reconsidered branch).  Returns false
// with *pszError set on prevalidation failure (no state change).
bool ReconsiderBlock(const uint256& hash, std::string& strError);

// R3 (PM1-P0-03): startup reconciliation of the legacy compatibility mirror
// against committed V2 authority (V2 wins). No-op in legacy mode.
bool ReconcileOperatorInvalidSetFromV2(std::string& strError);

// R3F test-only fault injection for the PRODUCTION authority transition path.
// Inert unless armed by a test; one-shot. Names:
//   "FP_BEFORE_V2_AUTHORITY_COMMIT"
//   "FP_AFTER_V2_COMMIT_BEFORE_LEGACY_MIRROR"
void MainFailpointSetForTesting(const std::string& name, bool armed);

// BPMR (IF01-DUR-01): the outer block-path frame registers its cs_main
// lock here (thread-local) so the accept path can release BOTH recursive levels
// around a bounded executor submit and take them back afterwards (§7.3).
void BlockPathSetOuterCsMainLock(CCriticalBlock* p);
CCriticalBlock* BlockPathGetOuterCsMainLock();
struct BlockPathOuterLockGuard
{
    explicit BlockPathOuterLockGuard(CCriticalBlock* p) { BlockPathSetOuterCsMainLock(p); }
    ~BlockPathOuterLockGuard() { BlockPathSetOuterCsMainLock(NULL); }
};
// Regtest-only, process-level pause at a named BPM phase (T7 SIGKILL windows).
bool BpmFailpointPause(const char* name);
// the shutdown contract (T6, variant A): cancel not-yet-started transitions and wait for the
// in-flight one at node shutdown. Safe to call when the single writer was unused.
void BpmShutdownExecutor();

// BPMR-FIX1 (mining coordination): a lock-free generation counter that changes
// whenever the active tip changes. Mining workers read it WITHOUT cs_main to
// notice that their template is obsolete; it is a cheap early-exit, never the
// authoritative staleness check (that is the by-value CPUMiningWorkIdentity,
// consulted immediately before ProcessBlock).
void BumpMiningTipGeneration();
uint64_t GetMiningTipGeneration();

// S1 acceptance (TEST-ONLY, regtest-only): temporarily lower the proof-of-stake
// target limit so a real PoS kernel is findable on a regtest fixture. Refuses to
// run outside regtest, so mainnet/testnet can never be overridden; consensus
// formulas, serialization and blk*.dat format are untouched.
bool SetProofOfStakeLimitForTesting(const CBigNum& limit);
CBigNum GetProofOfStakeLimitForTesting();
bool MainFailpointHitForTesting(const std::string& name);
bool MainFailpointArmedForTesting(const std::string& name);
// core (§4, atomic_reorg fixture): a STICKY failpoint models a DETERMINISTIC
// V-phase failure — the production path retries a refused transition inline
// (fail-safe degradation), so a one-shot injector cannot represent "the V-phase
// fails" and silently stops testing the abort. Sticky hits are counted and never
// consumed; both are test-only and inert unless explicitly armed.
void MainFailpointSetStickyForTesting(const std::string& name, bool sticky);
uint64_t MainFailpointHitCountForTesting(const std::string& name);

// V2-R3 (ROUND-2 P1): authoritative chain switch on behalf of the
// synchronized checkpoint (LEGACY PARITY). See main.cpp for the full
// contract. Requires cs_main; dispatches through the EXISTING
// CBlock::SetBestChain consensus path (no parallel reorg).
bool AuthoritativeSyncCheckpointSwitchChainByValue(const uint256& hashCheckpoint,
                                                   std::string* outErr);

// V2-R2D (PM1-P0-09) test seam: expose the authoritative-live reorg cutover
// guard to a runtime fixture so the NULL/NULL ancestor-alias elimination can be
// asserted (two unresolved ancestors must NOT be treated as a common ancestor).
// Inert in production; never called by the daemon.
class BlockIndexAuthoritativeLive;
// core perf: authoritative publication decision (extension vs cutover) for a
// block that became best. Extension is decided against the LOGICAL (pending-aware)
// tip; see the definition in main.cpp for the contract.
bool IsAuthoritativeActiveExtension(const uint256& parentHash,
                                    const uint256& expectedParentHash);

// core durability order (see main.cpp): the mutable-tip commit boundary must
// not be coarser than the Store3A durability barrier.
bool IsTipBatchCompatibleWithStoreBarrier(int64_t tipBatch, int64_t storeBatch);

bool PublishAuthoritativeLiveTailCutoverForTesting(BlockIndexAuthoritativeLive* live,
                                                   CBlockIndex* pindexNew,
                                                   const uint256& oldPublishedTipHash,
                                                   std::string* outErr);
// V2 CPU-MINING timestamp-sync test seam: expose the header/coinbase time
// lockstep helper so a regression can assert that after a long grind the
// coinbase nTime is refreshed to match the header (and the merkle root rebuilt),
// restoring CheckBlock's FutureDrift gate. Inert in production (called only by
// the CPU miner); never invoked by the daemon outside mining.
class CBlock;
void KeepCoinbaseTimeInSyncForTesting(CBlock* pblock);
// V2 MS-FIX test seam: emulate an already-connected reorg supply/mint trail so the
// cutover's money-supply override can be unit-tested without running a full
// ConnectBlock reorg. Inert in production (the daemon populates the trail via
// the atomic V->C->A run). Never called by the daemon.
// V2 MS-FIX3: fees/burned carry the full per-height ConnectBlock accounting for
// the publication-time supply-invariant gate (defaults keep the old seam shape).
void SetAuthoritativeConnectSupplyForTesting(int32_t height, int64_t supply, int64_t mint,
                                             int64_t fees = 0, int64_t burned = 0);
void ClearAuthoritativeConnectSupplyForTesting();
// ATOMIC-REORG (S1-d) test/diagnostic seam: per-operation counters of the V->C->A
// path (branch sizes, bounded overlay entries + undo ops, RSS at the commit
// point). Read-only; never called by the daemon.
struct ReorgAtomicStats
{
    bool overlayArmed;          // must be false on every return path (invariant 8)
    bool trailArmed;            // must be false on every return path (invariant 8)
    int32_t trailEntries;       // must drain to 0 after each operation
    int32_t count;              // atomic reorgs completed
    int32_t lastForkHeight;
    int32_t lastDisconnect;
    int32_t lastConnect;
    uint64_t lastOverlayEntries;
    uint64_t lastUndoOps;
    int64_t lastRssKb;
};
void GetReorgAtomicStatsForTesting(ReorgAtomicStats* out);
// V2 MS-FIX3 test seam: the exact released-edge parent-supply carry contract
// ConnectBlock uses (ConnectBlockResolveParentSupply). Test-only wrapper; never
// called by the daemon.
bool ResolveConnectParentSupplyForTesting(CBlockIndex* pindex,
                                          int64_t& outSupply,
                                          std::string& outErr);
// MS-ANCHOR (money-supply absolute reference): verify the ACTIVE record at the
// newest APPLICABLE independent supply anchor (a matching canonical block hash)
// against the anchor's satoshi-exact expected cumulative supply. Publishes the
// result through the MoneySupplyVerification state so RPC consumers can refuse
// to present an unverified number as a success. Returns false on VIOLATION.
// `resolver` (test seam) overrides the production active-by-height resolver.
typedef bool (*MoneySupplyAnchorResolver)(int32_t height, BlockIndexSnapshot* out,
                                          std::string* error);
bool VerifyMoneySupplyAnchors(int32_t tipHeight, std::string* detail);
bool VerifyMoneySupplyAnchorsWithResolver(int32_t tipHeight,
                                          MoneySupplyAnchorResolver resolver,
                                          std::string* detail);
// Called from the V2 block-index load after setInvalidBlockHash is
// loaded and the naive pindexBest reconstructed: rolls the best chain back to
// the highest valid ancestor if it descends from an operator-invalidated block.
bool RecoverFromInvalidatedBestChain();
// Test-only synchronization seam, NULL in production. Runs after frame extraction and cs_vRecvMsg release.
extern void (*g_processMessagesPostExtractHook)();

/** Clear the FindBlockByHeight internal cache (test helpers). */
void ClearFindBlockByHeightCache();

/** Clear LegacyBlockIndexAccessor static ID maps (test helpers). */
void ClearBlockIndexAccessorState();
bool ProcessMessages(CNode* pfrom, CCriticalBlock& recvLock,
                     unsigned int nBlockBurstDepth = 0);
bool SendMessages(CNode* pto, bool fSendTrickle,
                  const std::vector<CNode*>& vNodesCopy = std::vector<CNode*>());
bool LoadExternalBlockFile(FILE* fileIn);

//void PushGetBlocks(CNode* pnode, CBlockIndex* pindexBegin, uint256 hashEnd);

bool CheckProofOfWork(uint256 hash, unsigned int nBits);
unsigned int GetNextTargetRequired(const CBlockIndex* pindexLast, bool fProofOfStake);
// Stage G (S1): by-value difficulty read path. Byte-identical arithmetic to
// GetNextTargetRequired(), but the proof-type ancestor(s) are resolved THROUGH
// the Block Index Manager (disk-backed, by value) — no resident pprev walk and
// no CBlockIndex* traversal. Returns false on an authority failure (fail closed).
bool ResolveNextTargetRequiredByValue(const uint256& hashLast, bool fProofOfStake,
                                      unsigned int* pBitsOut, std::string* error);
int64_t GetProofOfWorkReward(int nHeight, int64_t nFees);
int64_t GetProofOfStakeReward(int64_t nCoinAge, int64_t nFees);
unsigned int ComputeMinWork(unsigned int nBase, int64_t nTime);
unsigned int ComputeMinStake(unsigned int nBase, int64_t nTime, unsigned int nBlockTime);
int GetNumBlocksOfPeers();
bool IsSynchronized();
bool IsInitialBlockDownload();
// Collateralnode payee-enforcement defer counter (see ShouldValidateCollateralnodePayments).
int64_t GetCNPaymentsDeferredCount();
void ResetCNPaymentsDeferredCountForTesting();
int64_t GetCNValidationGuardPassedCount();
int64_t GetCNValidationPayeeFoundCount();
int64_t GetCNValidationPayeeMissingCount();
int64_t GetCNValidationFindCNPaymentEnteredCount();
int GetCNValidationLastGuardReason();
int64_t GetCNValidationLastGuardHeight();
void ResetCNValidationCountersForTesting();
bool ShouldValidateCollateralnodePayments(CBlockIndex* pindex, bool fJustCheck, bool fCollateralnodePaymentsEnabled);
extern bool g_forceIbdPeerSnapshotUnavailableForTesting;
// Stage 2 grace-window test hooks (function-static state inside main.cpp;
// mirrors the g_forceIbdPeerSnapshotUnavailableForTesting test-reset pattern).
void ResetIbdFreshPeerGraceForTesting();
int64_t IbdFreshPeerGraceFirstSeenForTesting();
// Stage 3 test hook: exposes the idle/reset companion clock.
int64_t IbdFreshPeerGraceLastSeenForTesting();
void PrimeIbdFreshPeerGraceFirstSeenForTesting(int64_t nFirstSeen);
int64_t IbdStaleSecondsForTesting();
std::string GetWarnings(std::string strFor);
bool GetTransaction(const uint256 &hash, CTransaction &tx, uint256 &hashBlock, bool s=false);
bool TxnHashInSystem(uint256& txnHash);
uint256 WantedByOrphan(const CBlock* pblockOrphan);
const CBlockIndex* GetLastBlockIndex(const CBlockIndex* pindex, bool fProofOfStake);
void StakeMiner(CWallet *pwallet);
bool CheckStake(CBlock* pblock, CWallet& wallet);
void ResendWalletTransactions(bool fForce = false);

bool Finalise();

/** Persist the deferred wallet best-block locator, if one is pending. */
bool FlushWalletBestChainLocator(std::string& strErrorOut);
bool HasPendingWalletLocator();
int PendingWalletLocatorBlocks();
void DeferWalletBestChain(const CBlockLocator& loc);
// Test seams for wallet_locator_batch_tests.
void ResetWalletLocatorBatchForTest();
bool WalletLocatorBatchDueForTest();



int GetInputAge(CTxIn& vin, CBlockIndex* pindex);
int GetInputAgeIX(uint256 nTXHash, CTxIn& vin);
int GetIXConfirmations(uint256 nTXHash);
/** Abort with a message */
bool AbortNode(const std::string &msg, const std::string &userMessage="");
/** Increase a node's misbehavior score. */
void Misbehaving(NodeId nodeid, int howmuch);
int64_t GetCollateralnodePayment(int nHeight, int64_t blockValue);


bool IsStandardTx(const CTransaction& tx, std::string& reason);
bool IsFinalTx(const CTransaction &tx, int nBlockHeight = 0, int64_t nBlockTime = 0);

/** Get statistics from node state */
bool GetNodeStateStats(NodeId nodeid, CNodeStateStats &stats);

bool GetWalletFile(CWallet* pwallet, std::string &strWalletFileOut);

/** Position on disk for a particular transaction. */
class CDiskTxPos
{
public:
    unsigned int nFile;
    unsigned int nBlockPos;
    unsigned int nTxPos;

    CDiskTxPos()
    {
        SetNull();
    }

    CDiskTxPos(unsigned int nFileIn, unsigned int nBlockPosIn, unsigned int nTxPosIn)
    {
        nFile = nFileIn;
        nBlockPos = nBlockPosIn;
        nTxPos = nTxPosIn;
    }

    IMPLEMENT_SERIALIZE( READWRITE(FLATDATA(*this)); )
    void SetNull() { nFile = (unsigned int) -1; nBlockPos = 0; nTxPos = 0; }
    bool IsNull() const { return (nFile == (unsigned int) -1); }

    friend bool operator==(const CDiskTxPos& a, const CDiskTxPos& b)
    {
        return (a.nFile     == b.nFile &&
                a.nBlockPos == b.nBlockPos &&
                a.nTxPos    == b.nTxPos);
    }

    friend bool operator!=(const CDiskTxPos& a, const CDiskTxPos& b)
    {
        return !(a == b);
    }


    std::string ToString() const
    {
        if (IsNull())
            return "null";
        else
            return strprintf("(nFile=%u, nBlockPos=%u, nTxPos=%u)", nFile, nBlockPos, nTxPos);
    }

    void print() const
    {
        printf("%s", ToString().c_str());
    }
};

typedef std::map<uint256, std::pair<CTxIndex, CTransaction> > MapPrevTx;

//struct CMutableTransaction;
/** The basic transaction that is broadcasted on the network and contained in
 * blocks.  A transaction can contain multiple inputs and outputs.
 */
class CTransaction
{
public:
    static const int CURRENT_VERSION=1;
    int nVersion;
    unsigned int nTime; // Innova TXs require nTime
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    unsigned int nLockTime;

    // Denial-of-service detection:
    mutable int nDoS;
    bool DoS(int nDoSIn, bool fIn) const { nDoS += nDoSIn; return fIn; }

    CTransaction()
    {
        SetNull();
    }

    /** Convert a CMutableTransaction into a CTransaction. */
    //CTransaction(const CMutableTransaction &tx);

    IMPLEMENT_SERIALIZE
    (
        READWRITE(this->nVersion);
        nVersion = this->nVersion;
        READWRITE(nTime);
        READWRITE(vin);
        READWRITE(vout);
        READWRITE(nLockTime);
    )

    void SetNull()
    {
        nVersion = CTransaction::CURRENT_VERSION;
        nTime = GetAdjustedTime();
        vin.clear();
        vout.clear();
        nLockTime = 0;
        nDoS = 0;  // Denial-of-service prevention
    }

    bool IsNull() const
    {
        return (vin.empty() && vout.empty());
    }

    uint256 GetHash() const
    {
        return SerializeHash(*this);
    }

    bool IsFinal(int nBlockHeight=0, int64_t nBlockTime=0) const
    {
        AssertLockHeld(cs_main);
        // Time based nLockTime implemented in 0.1.6
        if (nLockTime == 0)
            return true;
        if (nBlockHeight == 0)
            nBlockHeight = nBestHeight;
        if (nBlockTime == 0)
            nBlockTime = GetAdjustedTime();
        if ((int64_t)nLockTime < ((int64_t)nLockTime < LOCKTIME_THRESHOLD ? (int64_t)nBlockHeight : nBlockTime))
            return true;
        for (const CTxIn& txin : vin)
            if (!txin.IsFinal())
                return false;
        return true;
    }

    bool IsNewerThan(const CTransaction& old) const
    {
        if (vin.size() != old.vin.size())
            return false;
        for (unsigned int i = 0; i < vin.size(); i++)
            if (vin[i].prevout != old.vin[i].prevout)
                return false;

        bool fNewer = false;
        unsigned int nLowest = std::numeric_limits<unsigned int>::max();
        for (unsigned int i = 0; i < vin.size(); i++)
        {
            if (vin[i].nSequence != old.vin[i].nSequence)
            {
                if (vin[i].nSequence <= nLowest)
                {
                    fNewer = false;
                    nLowest = vin[i].nSequence;
                }
                if (old.vin[i].nSequence < nLowest)
                {
                    fNewer = true;
                    nLowest = old.vin[i].nSequence;
                }
            }
        }
        return fNewer;
    }

    bool IsCoinBase() const
    {
        return (vin.size() == 1 && vin[0].prevout.IsNull() && vout.size() >= 1);
    }

    bool IsCoinStake() const
    {
        // ppcoin: the coin stake transaction is marked with the first output empty
        return (vin.size() > 0 && (!vin[0].prevout.IsNull()) && vout.size() >= 2 && vout[0].IsEmpty());
    }

    bool HasStealthOutput() const;

    /** Check for standard transaction types
        @param[in] mapInputs	Map of previous transactions that have outputs we're spending
        @return True if all inputs (scriptSigs) use only standard transaction forms
        @see CTransaction::FetchInputs
    */
    bool AreInputsStandard(const CTransaction& tx, const MapPrevTx& mapInputs);

    /** Count ECDSA signature operations the old-fashioned (pre-0.6) way
        @return number of sigops this transaction's outputs will produce when spent
        @see CTransaction::FetchInputs
    */
    unsigned int GetLegacySigOpCount() const;

    /** Count ECDSA signature operations in pay-to-script-hash inputs.

        @param[in] mapInputs	Map of previous transactions that have outputs we're spending
        @return maximum number of sigops required to validate this transaction's inputs
        @see CTransaction::FetchInputs
     */
    unsigned int GetP2SHSigOpCount(const MapPrevTx& mapInputs) const;

    /** Amount of bitcoins spent by this transaction.
        @return sum of all outputs (note: does not include fees)
     */
    int64_t GetValueOut() const
    {
        int64_t nValueOut = 0;
        for (const CTxOut& txout : vout)
        {
            nValueOut += txout.nValue;
            if (!MoneyRange(txout.nValue) || !MoneyRange(nValueOut))
                throw std::runtime_error("CTransaction::GetValueOut() : value out of range");
        }
        return nValueOut;
    }

    /** Amount of bitcoins coming in to this transaction
        Note that lightweight clients may not know anything besides the hash of previous transactions,
        so may not be able to calculate this.

        @param[in] mapInputs	Map of previous transactions that have outputs we're spending
        @return	Sum of value of all inputs (scriptSigs)
        @see CTransaction::FetchInputs
     */
    int64_t GetValueIn(const MapPrevTx& mapInputs) const;

    int64_t GetMinFee(unsigned int nBlockSize=1, enum GetMinFee_mode mode=GMF_BLOCK, unsigned int nBytes = 0) const;

    bool ReadFromTDisk(const CDiskTxPos& postx);

    bool ReadFromDisk(CDiskTxPos pos, FILE** pfileRet=NULL)
    {
        CAutoFile filein = CAutoFile(OpenBlockFile(pos.nFile, 0, pfileRet ? "rb+" : "rb"), SER_DISK, CLIENT_VERSION);
        if (!filein)
            return error("CTransaction::ReadFromDisk() : OpenBlockFile failed");

        // Read transaction
        if (fseek(filein, pos.nTxPos, SEEK_SET) != 0)
            return error("CTransaction::ReadFromDisk() : fseek failed");

        try {
            filein >> *this;
        }
        catch (std::exception &e) {
            return error("%s() : deserialize or I/O error", __PRETTY_FUNCTION__);
        }

        // Return file pointer
        if (pfileRet)
        {
            if (fseek(filein, pos.nTxPos, SEEK_SET) != 0)
                return error("CTransaction::ReadFromDisk() : second fseek failed");
            *pfileRet = filein.release();
        }
        return true;
    }

    friend bool operator==(const CTransaction& a, const CTransaction& b)
    {
        return (a.nVersion  == b.nVersion &&
                a.nTime     == b.nTime &&
                a.vin       == b.vin &&
                a.vout      == b.vout &&
                a.nLockTime == b.nLockTime &&
                a.GetHash() == b.GetHash());
    }

    friend bool operator!=(const CTransaction& a, const CTransaction& b)
    {
        return !(a == b);
    }

    std::string ToStringShort() const
    {
        std::string str;
        str += strprintf("%s %s", GetHash().ToString().c_str(), IsCoinBase()? "base" : (IsCoinStake()? "stake" : "user"));
        return str;
    }

    std::string ToString() const
    {
        std::string str;
        str += IsCoinBase()? "Coinbase" : (IsCoinStake()? "Coinstake" : "CTransaction");
        str += strprintf("(hash=%s, nTime=%d, ver=%d, vin.size=%" PRIszu", vout.size=%" PRIszu", nLockTime=%d)\n",
            GetHash().ToString().substr(0,10).c_str(),
            nTime,
            nVersion,
            vin.size(),
            vout.size(),
            nLockTime);
        for (unsigned int i = 0; i < vin.size(); i++)
            str += "    " + vin[i].ToString() + "\n";
        for (unsigned int i = 0; i < vout.size(); i++)
            str += "    " + vout[i].ToString() + "\n";
        return str;
    }

    void print() const
    {
        printf("%s", ToString().c_str());
    }


    bool ReadFromDisk(COutPoint prevout, CTxIndex& txindexRet);
    bool ReadFromDisk(COutPoint prevout);

    /** Fetch from memory and/or disk. inputsRet keys are transaction hashes.

     @param[in] txdb	Transaction database
     @param[in] mapTestPool	List of pending changes to the transaction index database
     @param[in] fBlock	True if being called to add a new best-block to the chain
     @param[in] fMiner	True if being called by CreateNewBlock
     @param[out] inputsRet	Pointers to this transaction's inputs
     @param[out] fInvalid	returns true if transaction is invalid
     @return    Returns true if all inputs are in txdb or mapTestPool
     */
    bool FetchInputs(const std::map<uint256, CTxIndex>& mapTestPool,
                     bool fBlock, bool fMiner, MapPrevTx& inputsRet, bool& fInvalid);

    /** Sanity check previous transactions, then, if all checks succeed,
        mark them as spent by this transaction.

        @param[in] inputs	Previous transactions (from FetchInputs)
        @param[out] mapTestPool	Keeps track of inputs that need to be updated on disk
        @param[in] posThisTx	Position of this transaction on disk
        @param[in] pindexBlock
        @param[in] fBlock	true if called from ConnectBlock
        @param[in] fMiner	true if called from CreateNewBlock
        @return Returns true if all checks succeed
     */
    bool ConnectInputs(MapPrevTx inputs,
                       std::map<uint256, CTxIndex>& mapTestPool, const CDiskTxPos& posThisTx,
                       const CBlockIndex* pindexBlock, bool fBlock, bool fMiner, unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS, bool fValidateSig = true, s16_V2InputView* v2View = NULL);
    bool CheckTransaction() const;
    bool AcceptToMemoryPool(bool fCheckInputs=true, bool* pfMissingInputs=NULL, bool fOnlyCheckWithoutAdding=false);
    bool GetCoinAge(uint64_t& nCoinAge) const;  // ppcoin: get transaction coin age

    const CTxOut& GetOutputFor(const CTxIn& input, const MapPrevTx& inputs) const;
};


/** A mutable version of CTransaction. */
// struct CMutableTransaction
// {
//     int32_t nVersion;
//     uint32_t nTime;                    // Innova: transaction timestamp
//     std::vector<CTxIn> vin;
//     std::vector<CTxOut> vout;
//     uint32_t nLockTime;

//     IMPLEMENT_SERIALIZE
//     (
//         //nSerSize += SerReadWrite(s, *(CTransaction*)this, nType, nVersion, ser_action); maybe?
//         READWRITE(this->nVersion);
//         nVersion = this->nVersion;
//         READWRITE(nTime);
//         READWRITE(vin);
//         READWRITE(vout);
//         READWRITE(nLockTime);
//     )

//     CMutableTransaction();
//     CMutableTransaction(const CTransaction& tx);
//     CMutableTransaction(int nVersion, unsigned int nTime, const std::vector<CTxIn> vin, const std::vector<CTxOut> vout, unsigned int nLockTime)
//              : nVersion(nVersion), nTime(nTime), vin(vin), vout(vout), nLockTime(nLockTime)
//     {
//     }

//     /** Compute the hash of this CMutableTransaction. This is computed on the
//      * fly, as opposed to GetHash() in CTransaction, which uses a cached result.
//      */
//     uint256 GetHash() const;

//     CAmount GetMinFee(size_t nBlockSize=1) const
//     {
//         CTransaction tmp(*this);
//         size_t nBytes = ::GetSerializeSize(tmp, SER_NETWORK, PROTOCOL_VERSION);
//         return ::GetMinFee(nBytes, nBlockSize);
//     }
// };


/** A transaction with a merkle branch linking it to the block chain. */
class CMerkleTx : public CTransaction
{
private:
    /** Constant used in hashBlock to indicate tx has been abandoned */
    static const uint256 ABANDON_HASH;

    int GetDepthInMainChainINTERNAL(CBlockIndex* &pindexRet) const;
public:
    uint256 hashBlock;
    std::vector<uint256> vMerkleBranch;
    int nIndex;

    // memory only
    mutable bool fMerkleVerified;


    CMerkleTx()
    {
        Init();
    }

    CMerkleTx(const CTransaction& txIn) : CTransaction(txIn)
    {
        Init();
    }

    void Init()
    {
        hashBlock = 0;
        //hashBlock = uint256();
        nIndex = -1;
        fMerkleVerified = false;
    }


    IMPLEMENT_SERIALIZE
    (
        nSerSize += SerReadWrite(s, *(CTransaction*)this, nType, nVersion, ser_action);
        nVersion = this->nVersion;
        READWRITE(hashBlock);
        READWRITE(vMerkleBranch);
        READWRITE(nIndex);
    )


    int SetMerkleBranch(const CBlock* pblock=NULL);

    // Return depth of transaction in blockchain:
    // -1  : not in blockchain, and not in memory pool (conflicted transaction)
    //  0  : in memory pool, waiting to be included in a block
    // >=1 : this many blocks deep in the main chain
    int GetDepthInMainChain(CBlockIndex* &pindexRet) const;
    int GetDepthInMainChain() const { CBlockIndex *pindexRet; return GetDepthInMainChain(pindexRet); }
    bool IsInMainChain() const { CBlockIndex *pindexRet; return GetDepthInMainChainINTERNAL(pindexRet) > 0; }
    int GetBlocksToMaturity() const;
    // Call-local memoisation: when the caller has already resolved this tx's
    // depth in the current pass (AvailableCoins does), reuse it instead of
    // paying a second by-value block-index resolution. Identical semantics.
    int GetBlocksToMaturity(int nDepthHint) const;
    bool AcceptToMemoryPool();
    bool isAbandoned() const { return (hashBlock == ABANDON_HASH); }
    void setAbandoned() { hashBlock = ABANDON_HASH; }
};

// ---------------------------------------------------------------------------
// supporting-tx policy (B) — bounded deserialization of std::vector<CMerkleTx>.
//
// The generic container reader (serialize.h) rejects a vector when
//     count * sizeof(T) > MAX_VECTOR_SIZE (5 000 000)
// For T = CMerkleTx that compares the *element count* with the *in-memory*
// struct size (128 B), which has no relation to the serialized size. A valid
// wallet record with 41 161 / 91 867 supporting transactions was therefore
// rejected before a single element was read (P0, 2026-11-09:
// WALLET_VTXPREV_P0_REPORT.md).
//
// This overload keeps a hard, fail-closed bound but derives it from the bytes
// actually present in the stream:
//   * structural bound: one element needs at least MIN_SERIALIZED_CMERKLETX
//     bytes, so count > remaining/51 cannot be honest (truncation, inflated
//     count, garbage -> throw, exactly as before);
//   * memory bound: count * sizeof(CMerkleTx) <= MAX_SIZE, i.e. the vector may
//     not claim more resident memory than the existing record-size ceiling
//     (262 144 elements, 33.5 MB resident). MAX_VECTOR_SIZE itself is NOT
//     changed and no other vector type is affected.
// Elements are read one at a time, so no allocation is ever sized from the
// untrusted count alone.
static const unsigned int MIN_SERIALIZED_CMERKLETX = 51; // 4+4+1+1+4 + 32+1+4

inline bool GetRemainingStreamBytes(const CDataStream& s, size_t& nRemaining)
{
    nRemaining = s.size();
    return true;
}
template <typename Stream>
inline bool GetRemainingStreamBytes(const Stream&, size_t&)
{
    return false;
}

// ser_streamplaceholder is used by IMPLEMENT_SERIALIZE only to type-check the
// member signatures; it has no read()/write(). Nothing is read or written there.
inline void ReadVtxPrevBounded(ser_streamplaceholder&, std::vector<CMerkleTx>&, int, int) {}

// supporting-tx policy (A): write the (empty) supporting-transaction field.
template <typename Stream>
void WriteEmptyVtxPrev(Stream& s, int nType, int nVersion)
{
    std::vector<CMerkleTx> vEmpty;
    ::Serialize(s, vEmpty, nType, nVersion);
}
inline void WriteEmptyVtxPrev(ser_streamplaceholder&, int, int) {}

template <typename Stream>
void ReadVtxPrevBounded(Stream& is, std::vector<CMerkleTx>& v, int nType, int nVersion)
{
    v.clear();
    const uint64_t nSize = ReadCompactSize(is);

    size_t nRemaining = 0;
    if (GetRemainingStreamBytes(is, nRemaining))
    {
        if (nSize > (uint64_t)nRemaining / MIN_SERIALIZED_CMERKLETX)
            throw std::ios_base::failure("vector size too large");
    }
    else if (nSize * sizeof(CMerkleTx) > (uint64_t)MAX_VECTOR_SIZE)
    {
        // Streams without a bounded buffer (offline file readers) keep the
        // historical limit; CWalletTx is only persisted through CDataStream.
        throw std::ios_base::failure("vector size too large");
    }
    if (nSize * sizeof(CMerkleTx) > (uint64_t)MAX_SIZE)
        throw std::ios_base::failure("vector size too large");

    v.reserve((size_t)std::min<uint64_t>(nSize, 4096));
    for (uint64_t i = 0; i < nSize; ++i)
    {
        CMerkleTx tx;
        ::Unserialize(is, tx, nType, nVersion);
        v.push_back(tx);
    }
}




/**  A txdb record that contains the disk location of a transaction and the
 * locations of transactions that spend its outputs.  vSpent is really only
 * used as a flag, but having the location is very helpful for debugging.
 */
// V2-native historical transaction location (TX-LOC). Replaces the retired
// transaction database lookup for "where on disk is this txid".
bool s16_V2ReadTxIndex(const uint256& hash, CTxIndex& txindexRet);

class CTxIndex
{
public:
    CDiskTxPos pos;
    std::vector<CDiskTxPos> vSpent;

    CTxIndex()
    {
        SetNull();
    }

    CTxIndex(const CDiskTxPos& posIn, unsigned int nOutputs)
    {
        pos = posIn;
        vSpent.resize(nOutputs);
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(pos);
        READWRITE(vSpent);
    )

    void SetNull()
    {
        pos.SetNull();
        vSpent.clear();
    }

    bool IsNull()
    {
        return pos.IsNull();
    }

    friend bool operator==(const CTxIndex& a, const CTxIndex& b)
    {
        return (a.pos    == b.pos &&
                a.vSpent == b.vSpent);
    }

    friend bool operator!=(const CTxIndex& a, const CTxIndex& b)
    {
        return !(a == b);
    }
    int GetDepthInMainChain() const;

};







/** Nodes collect new transactions into a block, hash them into a hash tree,
 * and scan through nonce values to make the block's hash satisfy proof-of-work
 * requirements.  When they solve the proof-of-work, they broadcast the block
 * to everyone and the block is added to the block chain.  The first transaction
 * in the block is a special one that creates a new coin owned by the creator
 * of the block.
 *
 * Blocks are appended to blk0001.dat files on disk.  Their location on disk
 * is indexed by CBlockIndex objects in memory.
 */
class CBlock
{
public:
    // header
    static const int CURRENT_VERSION=6;
    int nVersion;
    uint256 hashPrevBlock;
    uint256 hashMerkleRoot;
    unsigned int nTime;
    unsigned int nBits;
    unsigned int nNonce;

    // network and disk
    std::vector<CTransaction> vtx;

    // ppcoin: block signature - signed by one of the coin base txout[N]'s owner
    std::vector<unsigned char> vchBlockSig;

    // memory only
    mutable std::vector<uint256> vMerkleTree;

    // Denial-of-service detection:
    mutable int nDoS;
    bool DoS(int nDoSIn, bool fIn) const { nDoS += nDoSIn; return fIn; }

    CBlock()
    {
        SetNull();
    }

    IMPLEMENT_SERIALIZE
    (
        READWRITE(this->nVersion);
        nVersion = this->nVersion;
        READWRITE(hashPrevBlock);
        READWRITE(hashMerkleRoot);
        READWRITE(nTime);
        READWRITE(nBits);
        READWRITE(nNonce);

        // ConnectBlock depends on vtx following header to generate CDiskTxPos
        if (!(nType & (SER_GETHASH|SER_BLOCKHEADERONLY)))
        {
            READWRITE(vtx);
            READWRITE(vchBlockSig);
        }
        else if (fRead)
        {
            const_cast<CBlock*>(this)->vtx.clear();
            const_cast<CBlock*>(this)->vchBlockSig.clear();
        }
    )

    void SetNull()
    {
        nVersion = CBlock::CURRENT_VERSION;
        hashPrevBlock = 0;
        hashMerkleRoot = 0;
        nTime = 0;
        nBits = 0;
        nNonce = 0;
        vtx.clear();
        vchBlockSig.clear();
        vMerkleTree.clear();
        nDoS = 0;
    }

    bool IsNull() const
    {
        return (nBits == 0);
    }

    uint256 GetHash() const
    {
        return GetPoWHash();
    }

    uint256 GetPoWHash() const
    {
        return Tribus(BEGIN(nVersion), END(nNonce));
        //return scrypt_blockhash(CVOIDBEGIN(nVersion));
    }

    int64_t GetBlockTime() const
    {
        return (int64_t)nTime;
    }

    void UpdateTime(const CBlockIndex* pindexPrev);

    // entropy bit derived from block hash last bit.
    // Stakers have partial control over this bit via timestamp grinding.
    // This is a known limitation of NovaCoin-derived PoS (shared by all forks).
    // Mitigation: stake modifier checkpoint enforcement (MIN-NEW-1) limits impact.
    unsigned int GetStakeEntropyBit() const
    {
        // Take last bit of block hash as entropy bit
        unsigned int nEntropyBit = ((GetHash().Get64()) & 1llu);
        if (fDebug && GetBoolArg("-printstakemodifier"))
            printf("GetStakeEntropyBit: hashBlock=%s nEntropyBit=%u\n", GetHash().ToString().c_str(), nEntropyBit);
        return nEntropyBit;
    }

    // ppcoin: two types of block: proof-of-work or proof-of-stake
    bool IsProofOfStake() const
    {
        return (vtx.size() > 1 && vtx[1].IsCoinStake());
    }

    bool IsProofOfWork() const
    {
        return !IsProofOfStake();
    }

    std::pair<COutPoint, unsigned int> GetProofOfStake() const
    {
        if (!IsProofOfStake())
            return std::make_pair(COutPoint(), (unsigned int)0);
        if (vtx[1].vin.empty())
            return std::make_pair(COutPoint(), (unsigned int)0);
        return std::make_pair(vtx[1].vin[0].prevout, vtx[1].nTime);
    }

    // ppcoin: get max transaction timestamp
    int64_t GetMaxTransactionTime() const
    {
        int64_t maxTransactionTime = 0;
        for (const CTransaction& tx : vtx)
            maxTransactionTime = std::max(maxTransactionTime, (int64_t)tx.nTime);
        return maxTransactionTime;
    }

    uint256 BuildMerkleTree() const
    {
        vMerkleTree.clear();
        for (const CTransaction& tx : vtx)
            vMerkleTree.push_back(tx.GetHash());
        int j = 0;
        for (int nSize = vtx.size(); nSize > 1; nSize = (nSize + 1) / 2)
        {
            for (int i = 0; i < nSize; i += 2)
            {
                int i2 = std::min(i+1, nSize-1);
                vMerkleTree.push_back(Hash(BEGIN(vMerkleTree[j+i]),  END(vMerkleTree[j+i]),
                                           BEGIN(vMerkleTree[j+i2]), END(vMerkleTree[j+i2])));
            }
            j += nSize;
        }
        return (vMerkleTree.empty() ? 0 : vMerkleTree.back());
    }

    std::vector<uint256> GetMerkleBranch(int nIndex) const
    {
        if (vMerkleTree.empty())
            BuildMerkleTree();
        std::vector<uint256> vMerkleBranch;
        int j = 0;
        for (int nSize = vtx.size(); nSize > 1; nSize = (nSize + 1) / 2)
        {
            int i = std::min(nIndex^1, nSize-1);
            vMerkleBranch.push_back(vMerkleTree[j+i]);
            nIndex >>= 1;
            j += nSize;
        }
        return vMerkleBranch;
    }

    static uint256 CheckMerkleBranch(uint256 hash, const std::vector<uint256>& vMerkleBranch, int nIndex)
    {
        // reject negative nIndex values
        if (nIndex < 0)
            return 0;
        for (const uint256& otherside : vMerkleBranch)
        {
            if (nIndex & 1)
                hash = Hash(BEGIN(otherside), END(otherside), BEGIN(hash), END(hash));
            else
                hash = Hash(BEGIN(hash), END(hash), BEGIN(otherside), END(otherside));
            nIndex >>= 1;
        }
        return hash;
    }


    bool WriteToDisk(unsigned int& nFileRet, unsigned int& nBlockPosRet)
    {
        // Append to the cached block-file handle (kept open across blocks to avoid
        // a per-block fopen/fclose/fseek on the blk file). The handle is owned by
        // AppendBlockFile/FCloseBlockFile, NOT closed here.
        FILE* fout = AppendBlockFile(nFileRet);
        if (!fout)
            return error("CBlock::WriteToDisk() : AppendBlockFile failed");

        // Write index header (magic + size) then the block, identical byte layout
        // to the previous CAutoFile path.
        unsigned int nSize = ::GetSerializeSize(*this, SER_DISK, CLIENT_VERSION);
        CDataStream hdr(SER_DISK, CLIENT_VERSION);
        hdr << FLATDATA(pchMessageStart) << nSize;
        CDataStream blk(SER_DISK, CLIENT_VERSION);
        blk << *this;

        long fileOutPos = ftell(fout);
        if (fileOutPos < 0)
            return error("CBlock::WriteToDisk() : ftell failed");
        nBlockPosRet = fileOutPos + (long)hdr.size();
        if (fwrite(&hdr[0], 1, hdr.size(), fout) != hdr.size() ||
            fwrite(&blk[0], 1, blk.size(), fout) != blk.size())
            return error("CBlock::WriteToDisk() : block file write failed");

        // Flush stdio buffers and commit to disk before returning (unchanged
        // durability: fflush per block, fsync every 500 blocks during IBD).
        fflush(fout);
        if (!IsInitialBlockDownload() || (nBestHeight+1) % 500 == 0)
            FileCommit(fout);

        return true;
    }

    bool ReadFromDisk(unsigned int nFile, unsigned int nBlockPos, bool fReadTransactions=true)
    {
        SetNull();

        // Open history file to read
        CAutoFile filein = CAutoFile(OpenBlockFile(nFile, nBlockPos, "rb"), SER_DISK, CLIENT_VERSION);
        if (!filein)
            return error("CBlock::ReadFromDisk() : OpenBlockFile failed");
        if (!fReadTransactions)
            filein.nType |= SER_BLOCKHEADERONLY;

        // Read block
        try {
            filein >> *this;
        }
        catch (std::exception &e) {
            return error("%s() : deserialize or I/O error", __PRETTY_FUNCTION__);
        }

        // Check the header
        if (fReadTransactions && IsProofOfWork() && !CheckProofOfWork(GetPoWHash(), nBits))
            return error("CBlock::ReadFromDisk() : errors in block header");

        return true;
    }



    void print() const
    {
        printf("CBlock(hash=%s, ver=%d, hashPrevBlock=%s, hashMerkleRoot=%s, nTime=%u, nBits=%08x, nNonce=%u, vtx=%" PRIszu", vchBlockSig=%s)\n",
            GetHash().ToString().c_str(),
            nVersion,
            hashPrevBlock.ToString().c_str(),
            hashMerkleRoot.ToString().c_str(),
            nTime, nBits, nNonce,
            vtx.size(),
            HexStr(vchBlockSig.begin(), vchBlockSig.end()).c_str());
        for (unsigned int i = 0; i < vtx.size(); i++)
        {
            printf("  ");
            vtx[i].print();
        }
        printf("  vMerkleTree: ");
        for (unsigned int i = 0; i < vMerkleTree.size(); i++)
            printf("%s ", vMerkleTree[i].ToString().substr(0,10).c_str());
        printf("\n");
    }


    bool DisconnectBlock(CBlockIndex* pindex);
    bool ConnectBlock(CBlockIndex* pindex, bool fJustCheck=false, CConnectSupplyAccounting* outAccounting=NULL);
    bool ReadFromDisk(const CBlockIndex* pindex, bool fReadTransactions=true);
    bool SetBestChain(CBlockIndex* pindexNew);
    bool AddToBlockIndex(unsigned int nFile, unsigned int nBlockPos, const uint256& hashProof);
    bool CheckBlock(bool fCheckPOW=true, bool fCheckMerkleRoot=true, bool fCheckSig=true, const char** ppszRejectReason=NULL) const;
    bool AcceptBlock();
    bool GetCoinAge(uint64_t& nCoinAge) const; // ppcoin: calculate total coin age spent in block
    bool SignBlock(CWallet& keystore, int64_t nFees);
    bool CheckBlockSignature() const;
	void RebuildAddressIndex();

private:
    bool SetBestChainInner(CBlockIndex *pindexNew);
};


// bool ReadBlockFromDisk(CBlock& block, const CDiskBlockPos& pos);
// bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* pindex);



/** The block chain is a tree shaped structure starting with the
 * genesis block at the root, with each block potentially having multiple
 * candidates to be the next block.  pprev and pnext link a path through the
 * main/longest chain.  A blockindex may have multiple pprev pointing back
 * to it, but pnext will only point forward to the longest branch, or will
 * be null if the block is not part of the longest chain.
 */
class CBlockIndex
{
public:
    const uint256* phashBlock;
    CBlockIndex* pprev;
    CBlockIndex* pnext;
    CBlockIndex* pskip;

    int64_t nMint;
    int64_t nMoneySupply;
    // MS-ANCHOR (runtime-only, NOT serialized): non-zero when this object's
    // nMoneySupply came from the PERSISTED authoritative record (materializer)
    // or was computed by ConnectBlock from an authoritative parent. Only such an
    // object may be used as a money-supply CARRY SOURCE; a never-connected side
    // object leaves this 0 and its (always zero) accumulator is never trusted.
    // See ConnectBlockResolveParentSupply in main.cpp.
    uint8_t nSupplyAuthority;

    uint64_t nStakeModifier; // hash modifier for proof-of-stake
    // in-memory only (NOT serialized): block time of the last generated stake
    // modifier active at this index on its own branch. Enables O(1) recovery
    // of the previous modifier/time (ComputeNextStakeModifier) without the
    // GetLastStakeModifier backward walk. 0 = unset (legacy walk fallback).
    int64_t nStakeModifierTime;

    uint256 nChainTrust; // ppcoin: trust score of block chain
    uint256 hashProof;
    uint256 hashMerkleRoot;

    // proof-of-stake specific fields
    COutPoint prevoutStake;

    int nHeight;
    unsigned int nFile;
    unsigned int nBlockPos;
    // R1/R2 core rewrite (disk-native ownership): stable BY-VALUE parent
    // identity for the PERSISTENCE path. The legacy CDiskBlockIndex mirror must
    // record the true parent hash even after the live pprev pointer has been
    // released (bounded hot window / operation-scoped consensus context). This
    // field is never serialized directly; CDiskBlockIndex::hashPrev reads it as
    // its fallback so persisted parent identity is pointer-free.
    uint256 hashPrevStable;
    unsigned int nFlags;  // ppcoin: block index flags
    enum
    {
        BLOCK_PROOF_OF_STAKE = (1 << 0), // is proof-of-stake block
        BLOCK_STAKE_ENTROPY  = (1 << 1), // entropy bit for stake modifier
        BLOCK_STAKE_MODIFIER = (1 << 2), // regenerated stake modifier
    };
    unsigned int nStakeModifierChecksum; // checksum of index; in-memeory only

    unsigned int nStakeTime;
    // block header
    int nVersion;
    unsigned int nTime;
    unsigned int nBits;
    unsigned int nNonce;
    unsigned int nSize;   // serialized block size (for adaptive block sizing)

    CBlockIndex()
    {
        phashBlock = NULL;
        pprev = NULL;
        pnext = NULL;
        pskip = NULL;
        nFile = 0;
        nBlockPos = 0;
        hashPrevStable = 0;
        nHeight = 0;
        nChainTrust = 0;
        nMint = 0;
        nMoneySupply = 0;
        nSupplyAuthority = 0;
        nFlags = 0;
        nStakeModifier = 0;
        nStakeModifierChecksum = 0;
        nStakeModifierTime = 0;
        hashProof = 0;
        prevoutStake.SetNull();
        nStakeTime = 0;
        nSize = 0;

        nVersion       = 0;
        hashMerkleRoot = 0;
        nTime          = 0;
        nBits          = 0;
        nNonce         = 0;
    }

    CBlockIndex(unsigned int nFileIn, unsigned int nBlockPosIn, CBlock& block)
    {
        phashBlock = NULL;
        pprev = NULL;
        pnext = NULL;
        nFile = nFileIn;
        nBlockPos = nBlockPosIn;
        hashPrevStable = 0;
        nHeight = 0;
        nChainTrust = 0;
        nMint = 0;
        nMoneySupply = 0;
        nSupplyAuthority = 0;
        nFlags = 0;
        nStakeModifier = 0;
        nStakeModifierChecksum = 0;
        nStakeModifierTime = 0;
        hashProof = 0;
        if (block.IsProofOfStake())
        {
            SetProofOfStake();
            prevoutStake = block.vtx[1].vin[0].prevout;
            nStakeTime = block.vtx[1].nTime;
        }
        else
        {
            prevoutStake.SetNull();
            nStakeTime = 0;
        }

        nVersion       = block.nVersion;
        hashMerkleRoot = block.hashMerkleRoot;
        nTime          = block.nTime;
        nBits          = block.nBits;
        nNonce         = block.nNonce;
        nSize          = ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
    }

    CBlock GetBlockHeader() const
    {
        CBlock block;
        block.nVersion       = nVersion;
        if (pprev)
            block.hashPrevBlock = pprev->GetBlockHash();
        block.hashMerkleRoot = hashMerkleRoot;
        block.nTime          = nTime;
        block.nBits          = nBits;
        block.nNonce         = nNonce;
        return block;
    }

    uint256 GetBlockHash() const
    {
        return *phashBlock;
    }

    int64_t GetBlockTime() const
    {
        return (int64_t)nTime;
    }

    CBigNum GetBlockWork() const
    {
        CBigNum bnTarget;
        bnTarget.SetCompact(nBits);
        if (bnTarget <= 0)
            return 0;
        return (CBigNum(1)<<256) / (bnTarget+1);
    }

    uint256 GetBlockTrust() const;

    bool IsInMainChain() const
    {
        return (pnext || this == pindexBest);
    }

    void BuildSkip();
    CBlockIndex* GetAncestor(int nHeightTarget);
    const CBlockIndex* GetAncestor(int nHeightTarget) const;

    bool CheckIndex() const
    {
        return true;
    }

    int64_t GetPastTimeLimit() const
    {
        return GetMedianTimePast();
    }

    enum { nMedianTimeSpan=11 };

    int64_t GetMedianTimePast() const
    {
        int64_t pmedian[nMedianTimeSpan];
        int64_t* pbegin = &pmedian[nMedianTimeSpan];
        int64_t* pend = &pmedian[nMedianTimeSpan];

        const CBlockIndex* pindex = this;
        for (int i = 0; i < nMedianTimeSpan && pindex; i++, pindex = pindex->pprev)
            *(--pbegin) = pindex->GetBlockTime();

        std::sort(pbegin, pend);
        return pbegin[(pend - pbegin)/2];
    }

    /**
     * Returns true if there are nRequired or more blocks of minVersion or above
     * in the last nToCheck blocks, starting at pstart and going backwards.
     */
    static bool IsSuperMajority(int minVersion, const CBlockIndex* pstart,
                                unsigned int nRequired, unsigned int nToCheck);


    bool IsProofOfWork() const
    {
        return !(nFlags & BLOCK_PROOF_OF_STAKE);
    }

    bool IsProofOfStake() const
    {
        return (nFlags & BLOCK_PROOF_OF_STAKE);
    }

    void SetProofOfStake()
    {
        nFlags |= BLOCK_PROOF_OF_STAKE;
    }

    unsigned int GetStakeEntropyBit() const
    {
        return ((nFlags & BLOCK_STAKE_ENTROPY) >> 1);
    }

    bool SetStakeEntropyBit(unsigned int nEntropyBit)
    {
        if (nEntropyBit > 1)
            return false;
        nFlags |= (nEntropyBit? BLOCK_STAKE_ENTROPY : 0);
        return true;
    }

    bool GeneratedStakeModifier() const
    {
        return (nFlags & BLOCK_STAKE_MODIFIER);
    }

    void SetStakeModifier(uint64_t nModifier, bool fGeneratedStakeModifier)
    {
        nStakeModifier = nModifier;
        if (fGeneratedStakeModifier)
            nFlags |= BLOCK_STAKE_MODIFIER;
    }

    std::string ToString() const
    {
        return strprintf("CBlockIndex(nprev=%p, pnext=%p, nFile=%u, nBlockPos=%-6d nHeight=%d, nMint=%s, nMoneySupply=%s, nFlags=(%s)(%d)(%s), nStakeModifier=%016x, nStakeModifierChecksum=%08x, hashProof=%s, prevoutStake=(%s), nStakeTime=%d merkle=%s, hashBlock=%s)",
            pprev, pnext, nFile, nBlockPos, nHeight,
            FormatMoney(nMint).c_str(), FormatMoney(nMoneySupply).c_str(),
            GeneratedStakeModifier() ? "MOD" : "-", GetStakeEntropyBit(), IsProofOfStake()? "PoS" : "PoW",
            nStakeModifier, nStakeModifierChecksum,
            hashProof.ToString().c_str(),
            prevoutStake.ToString().c_str(), nStakeTime,
            hashMerkleRoot.ToString().c_str(),
            GetBlockHash().ToString().c_str());
    }

    void print() const
    {
        printf("%s\n", ToString().c_str());
    }
};



/** Used to marshal pointers into hashes for db storage. */
class CDiskBlockIndex : public CBlockIndex
{
private:
    uint256 blockHash;

public:
    uint256 hashPrev;
    uint256 hashNext;

    CDiskBlockIndex()
    {
        hashPrev = 0;
        hashNext = 0;
        blockHash = 0;
    }

    explicit CDiskBlockIndex(CBlockIndex* pindex) : CBlockIndex(*pindex)
    {
        // R1/R2 core rewrite: parent identity is BY VALUE. Prefer the live
        // pprev when present; otherwise fall back to the block's stable parent
        // hash so the persisted legacy record stays correct even after the hot
        // window / consensus context released the parent object.
        hashPrev = (pprev ? pprev->GetBlockHash() : hashPrevStable);
        hashNext = (pnext ? pnext->GetBlockHash() : 0);
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);

        READWRITE(hashNext);
        READWRITE(nFile);
        READWRITE(nBlockPos);
        READWRITE(nHeight);
        READWRITE(nMint);
        READWRITE(nMoneySupply);
        READWRITE(nFlags);
        READWRITE(nStakeModifier);
        if (IsProofOfStake())
        {
            READWRITE(prevoutStake);
            READWRITE(nStakeTime);
        }
        else if (fRead)
        {
            const_cast<CDiskBlockIndex*>(this)->prevoutStake.SetNull();
            const_cast<CDiskBlockIndex*>(this)->nStakeTime = 0;
        }
        READWRITE(hashProof);

        // block header
        READWRITE(this->nVersion);
        READWRITE(hashPrev);
        READWRITE(hashMerkleRoot);
        READWRITE(nTime);
        READWRITE(nBits);
        READWRITE(nNonce);
        READWRITE(blockHash);
        // nSize is NOT serialized here for backward compatibility with existing DB.
        // It is populated during LoadBlockIndex from the block data on disk.
    )

    uint256 GetBlockHash() const
    {
        if (fUseFastIndex && (nTime < GetAdjustedTime() - 24 * 60 * 60) && blockHash != 0)
            return blockHash;

        CBlock block;
        block.nVersion        = nVersion;
        block.hashPrevBlock   = hashPrev;
        block.hashMerkleRoot  = hashMerkleRoot;
        block.nTime           = nTime;
        block.nBits           = nBits;
        block.nNonce          = nNonce;

        const_cast<CDiskBlockIndex*>(this)->blockHash = block.GetHash();

        return blockHash;
    }

    std::string ToString() const
    {
        std::string str = "CDiskBlockIndex(";
        str += CBlockIndex::ToString();
        str += strprintf("\n                hashBlock=%s, hashPrev=%s, hashNext=%s)",
            GetBlockHash().ToString().c_str(),
            hashPrev.ToString().c_str(),
            hashNext.ToString().c_str());
        return str;
    }

    void print() const
    {
        printf("%s\n", ToString().c_str());
    }
};








/** Describes a place in the block chain to another node such that if the
 * other node doesn't have the same branch, it can find a recent common trunk.
 * The further back it is, the further before the fork it may be.
 */
class CBlockLocator
{
protected:
    std::vector<uint256> vHave;
public:

    CBlockLocator()
    {
    }

    explicit CBlockLocator(const CBlockIndex* pindex)
    {
        Set(pindex);
    }

    explicit CBlockLocator(uint256 hashBlock)
    {
        std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hashBlock);
        if (mi != mapBlockIndex.end())
            Set((*mi).second);
    }

    CBlockLocator(const std::vector<uint256>& vHaveIn)
    {
        vHave = vHaveIn;
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vHave);
    )

    void SetNull()
    {
        vHave.clear();
    }

    bool IsNull()
    {
        return vHave.empty();
    }

    size_t Size() const
    {
        return vHave.size();
    }

    bool GetHashes(uint256& hashFirst, uint256& hashLast) const
    {
        if (vHave.empty())
            return false;
        hashFirst = vHave.front();
        hashLast = vHave.back();
        return true;
    }

    // Priority-ordered locator hashes (tip->ancestors with 10-then-doubling
    // step, trailing genesis). Exposed so the by-value V2 serving path can
    // resolve a received locator without touching mapBlockIndex.
    const std::vector<uint256>& GetHashesVector() const { return vHave; }

    void Set(const CBlockIndex* pindex)
    {
        vHave.clear();
        if (!pindex)
        {
            vHave.push_back(GetGenesisBlockHash());
            return;
        }

        const CBlockIndex* pindexStart = pindex;
        int nStep = 1;
        int nHeight = pindex->nHeight;
        while (nHeight >= 0)
        {
            const CBlockIndex* pindexAtHeight = (nHeight == pindexStart->nHeight)
                ? pindexStart
                : pindexStart->GetAncestor(nHeight);
            if (!pindexAtHeight)
                break;
            vHave.push_back(pindexAtHeight->GetBlockHash());
            nHeight -= nStep;
            if (vHave.size() > 10)
                nStep *= 2;
        }
        vHave.push_back(GetGenesisBlockHash());
    }

    int GetDistanceBack()
    {
        // Retrace how far back it was in the sender's branch
        int nDistance = 0;
        int nStep = 1;
        for (const uint256& hash : vHave)
        {
            std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hash);
            if (mi != mapBlockIndex.end())
            {
                CBlockIndex* pindex = (*mi).second;
                if (pindex->IsInMainChain())
                    return nDistance;
            }
            nDistance += nStep;
            if (nDistance > 10)
                nStep *= 2;
        }
        return nDistance;
    }

    CBlockIndex* GetBlockIndex()
    {
        // Find the first block the caller has in the main chain
        for (const uint256& hash : vHave)
        {
            std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hash);
            if (mi != mapBlockIndex.end())
            {
                CBlockIndex* pindex = (*mi).second;
                if (pindex->IsInMainChain())
                    return pindex;
            }
        }
        return pindexGenesisBlock;
    }

    uint256 GetBlockHash()
    {
        // Find the first block the caller has in the main chain
        for (const uint256& hash : vHave)
        {
            std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(hash);
            if (mi != mapBlockIndex.end())
            {
                CBlockIndex* pindex = (*mi).second;
                if (pindex->IsInMainChain())
                    return hash;
            }
        }
        return GetGenesisBlockHash();
    }

    int GetHeight()
    {
        CBlockIndex* pindex = GetBlockIndex();
        if (!pindex)
            return 0;
        return pindex->nHeight;
    }
};


/** Capture information about block/transaction validation */
class CValidationState {
private:
    enum mode_state {
        MODE_VALID,   //! everything ok
        MODE_INVALID, //! network rule violation (DoS value may be set)
        MODE_ERROR,   //! run-time error
    } mode;
    int nDoS;
    std::string strRejectReason;
    unsigned char chRejectCode;
    bool corruptionPossible;
public:
    CValidationState() : mode(MODE_VALID), nDoS(0), chRejectCode(0), corruptionPossible(false) {}
    bool DoS(int level, bool ret = false,
             unsigned char chRejectCodeIn=0, std::string strRejectReasonIn="",
             bool corruptionIn=false) {
        chRejectCode = chRejectCodeIn;
        strRejectReason = strRejectReasonIn;
        corruptionPossible = corruptionIn;
        if (mode == MODE_ERROR)
            return ret;
        nDoS += level;
        mode = MODE_INVALID;
        return ret;
    }
    bool Invalid(bool ret = false,
                 unsigned char _chRejectCode=0, std::string _strRejectReason="") {
        return DoS(0, ret, _chRejectCode, _strRejectReason);
    }
    bool Error(std::string strRejectReasonIn="") {
        if (mode == MODE_VALID)
            strRejectReason = strRejectReasonIn;
        mode = MODE_ERROR;
        return false;
    }
    bool Abort(const std::string &msg) {
        AbortNode(msg);
        return Error(msg);
    }
    bool IsValid() const {
        return mode == MODE_VALID;
    }
    bool IsInvalid() const {
        return mode == MODE_INVALID;
    }
    bool IsError() const {
        return mode == MODE_ERROR;
    }
    bool IsInvalid(int &nDoSOut) const {
        if (IsInvalid()) {
            nDoSOut = nDoS;
            return true;
        }
        return false;
    }
    bool CorruptionPossible() const {
        return corruptionPossible;
    }
    unsigned char GetRejectCode() const { return chRejectCode; }
    std::string GetRejectReason() const { return strRejectReason; }
};

class CTxMemPool
{
private:
    // CTransaction tx;
    unsigned int nTransactionsUpdated;
public:
    mutable CCriticalSection cs;
    std::map<uint256, CTransaction> mapTx;
    std::map<COutPoint, CInPoint> mapNextTx;

    bool accept(CTransaction &tx,
                bool fCheckInputs, bool* pfMissingInputs, bool fOnlyCheckWithoutAdding=false);
    bool addUnchecked(const uint256& hash, CTransaction &tx);
    bool remove(const CTransaction &tx, bool fRecursive = false);
    bool removeConflicts(const CTransaction &tx);

    void clear();
    void queryHashes(std::vector<uint256>& vtxid);
    unsigned int GetTransactionsUpdated() const;
    void AddTransactionsUpdated(unsigned int n);

    unsigned long size() const
    {
        LOCK(cs);
        return mapTx.size();
    }

    size_t GetTotalMemoryUsage() const
    {
        LOCK(cs);
        size_t usage = 0;
        for (std::map<uint256, CTransaction>::const_iterator it = mapTx.begin(); it != mapTx.end(); ++it)
            usage += ::GetSerializeSize(it->second, SER_NETWORK, PROTOCOL_VERSION);
        return usage;
    }

    bool exists(uint256 hash) const
    {
        LOCK(cs);
        return (mapTx.count(hash) != 0);
    }

    bool lookup(uint256 hash, CTransaction& result) const
    {
        LOCK(cs);
        std::map<uint256, CTransaction>::const_iterator i = mapTx.find(hash);
        if (i == mapTx.end()) return false;
        result = i->second;
        return true;
    }

};

extern CTxMemPool mempool;

// ---------------------------------------------------------------------------
// Candidate tip state — persisted subset of all-known-tips for bounded
// candidate frontier reconstruction on restart.  Updated incrementally
// during SetBestChain and reorg; rebuilt from full mapBlockIndex scan as
// fallback.  ~106 bytes per tip, max ~7 KB for 64 tips.
// ---------------------------------------------------------------------------

struct CandidateTipRecord
{
    uint256 hashTip;
    uint256 nChainTrust;
    uint256 hashForkPoint;
    int     nForkHeight;
    uint8_t fHasData;          // bool, stored as uint8_t for serialization
    uint8_t fValidAncestors;   // bool, stored as uint8_t for serialization
    uint64_t nGeneration;

    IMPLEMENT_SERIALIZE
    (
        READWRITE(hashTip);
        READWRITE(nChainTrust);
        READWRITE(hashForkPoint);
        READWRITE(nForkHeight);
        READWRITE(fHasData);
        READWRITE(fValidAncestors);
        READWRITE(nGeneration);
    )

    CandidateTipRecord() : nForkHeight(-1), fHasData(0),
        fValidAncestors(0), nGeneration(0) {}

    CandidateTipRecord(const uint256& hash, const uint256& trust,
                       const uint256& forkHash, int forkHt,
                       uint8_t data, uint8_t valid, uint64_t gen)
        : hashTip(hash), nChainTrust(trust), hashForkPoint(forkHash),
          nForkHeight(forkHt), fHasData(data), fValidAncestors(valid),
          nGeneration(gen) {}
};

/** Persistent index of current candidate leaf/tip blocks.
 *  Used by the bounded candidate frontier to avoid O(N) all-history scan. */
extern std::map<uint256, CandidateTipRecord> mapCandidateTips;
extern uint64_t nCandidateTipGeneration;

/** Rebuild the candidate tips set from a full mapBlockIndex scan.
 *  Called on startup if no persisted tips exist or generation is stale. */
bool RebuildCandidateTips();

/** Update candidate tips incrementally after a best-chain change.
 *  Called from SetBestChain. */
void UpdateCandidateTips(CBlockIndex* pindexOldTip, CBlockIndex* pindexNewTip);

/** Persist current candidate tip set to txdb. */

/** Load candidate tip set from txdb. Returns false if not found. */

/** Evaluate the bounded candidate frontier and return the best eligible tip
 *  using the EXACT same predicate as ActivateBestEligibleChain but operating
 *  on the bounded candidate tips instead of scanning all mapBlockIndex. */
CBlockIndex* EvaluateCandidateFrontier();

/** Shadow comparator: runs bounded frontier alongside legacy full scan and
 *  reports any mismatch.  When fShadowActive is true, legacy scan remains
 *  authoritative and the frontier result is only logged. */
void ShadowCompareCandidateSelection();

extern bool fCandidateFrontierShadowActive;

/** (try to) add transaction to memory pool **/
bool AcceptableInputs(CTxMemPool& pool, const CTransaction &txo, bool fLimitFree,
                        bool* pfMissingInputs);

#endif

bool BpmSingleWriterMandatory();
bool BpmCheckSingleWriterPolicy(std::string& strError);
