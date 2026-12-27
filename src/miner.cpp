// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2013 The NovaCoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "miner.h"
#include "base58.h"   // CBitcoinAddress for -miningaddress validation
#include "kernel.h"
#include "collateralnode.h"
#include "blockindex_authoritative_live.h"
#include "blockindex_authoritative_startup.h"
#include "blockindex_hot_owner.h"
#include "blockindex_manager.h"

#include <chrono>
#include <limits>
#include <memory>
#include <algorithm>
#include <cstdio>
#ifdef __linux__
#include <sched.h>
#endif
#include <boost/lexical_cast.hpp>

using namespace std;

//////////////////////////////////////////////////////////////////////////////
//
// BitcoinMiner
//

extern unsigned int nMinerSleep;

//////////////////////////////////////////////////////////////////////////////
//
// Fixed PoW mining payout (-miningaddress)
//
// Written ONCE during init (before the miner controller, the generate RPC and
// getblocktemplate can construct a template) and only ever read afterwards, so
// no runtime locking is needed. Empty == option unset == legacy keypool path.
CScript sMinerFixedPayoutScript;

bool ParseMiningPayoutAddress(const std::string& strAddress, std::string& strError)
{
    sMinerFixedPayoutScript.clear();
    if (strAddress.empty())
        return true; // option unset: clear state, legacy behaviour

    CBitcoinAddress address;
    if (!address.SetString(strAddress) || !address.IsValid())
    {
        // Covers: not valid base58, bad checksum payload, unknown version
        // bytes, size != 20, and version bytes of a FOREIGN NETWORK (the
        // built-in CBitcoinAddress::IsValid() checks fExpectTestNet==fTestNet;
        // regtest runs with the mainnet address prefixes).
        strError = strprintf("Invalid -miningaddress=%s : not a valid address on this network\n",
                             strAddress.c_str());
        return false;
    }

    CTxDestination dest = address.Get();
    if (dest.type() == typeid(CNoDestination))
    {
        strError = strprintf("Invalid -miningaddress=%s : unsupported destination type\n",
                             strAddress.c_str());
        return false;
    }

    sMinerFixedPayoutScript.SetDestination(dest);
    if (sMinerFixedPayoutScript.empty())
    {
        strError = strprintf("Invalid -miningaddress=%s : could not build scriptPubKey\n",
                             strAddress.c_str());
        return false;
    }

    printf("Using fixed PoW mining payout address %s (-miningaddress); keypool is NOT used by the miner\n",
           strAddress.c_str());
    return true;
}

bool ValidateMiningPayoutOption(bool fOptionSet, const std::string& strAddress, std::string& strError)
{
    if (!fOptionSet)
        return ParseMiningPayoutAddress(std::string(), strError);
    if (strAddress.empty())
    {
        sMinerFixedPayoutScript.clear();
        strError = "Invalid -miningaddress : empty address\n";
        return false;
    }
    return ParseMiningPayoutAddress(strAddress, strError);
}

CScript SelectFallbackCollateralnodePayee(const std::vector<CNPayeeCandidate>& candidates,
                                          int tipHeight)
{
    for (const CNPayeeCandidate& c : candidates)
    {
        if (!c.enabled || c.scriptPubKey.empty())
            continue;
        if (c.nBlockLastPaid < tipHeight - 10)
            return c.scriptPubKey;
    }
    const CNPayeeCandidate* best = NULL;
    for (const CNPayeeCandidate& c : candidates)
    {
        if (!c.enabled || c.scriptPubKey.empty())
            continue;
        if (best == NULL ||
            c.nBlockLastPaid < best->nBlockLastPaid ||
            (c.nBlockLastPaid == best->nBlockLastPaid && c.nRank < best->nRank))
            best = &c;
    }
    return best ? best->scriptPubKey : CScript();
}

CScript DeriveTemplateCollateralnodePayee(const CBlock& block)
{
    if (block.vtx.empty() || !block.vtx[0].IsCoinBase() || block.vtx[0].vout.size() < 2)
        return CScript();
    return block.vtx[0].vout.back().scriptPubKey;
}

//////////////////////////////////////////////////////////////////////////////

int static FormatHashBlocks(void* pbuffer, unsigned int len)
{
    unsigned char* pdata = (unsigned char*)pbuffer;
    unsigned int blocks = 1 + ((len + 8) / 64);
    unsigned char* pend = pdata + 64 * blocks;
    memset(pdata + len, 0, 64 * blocks - len);
    pdata[len] = 0x80;
    unsigned int bits = len * 8;
    pend[-1] = (bits >> 0) & 0xff;
    pend[-2] = (bits >> 8) & 0xff;
    pend[-3] = (bits >> 16) & 0xff;
    pend[-4] = (bits >> 24) & 0xff;
    return blocks;
}

static const unsigned int pSHA256InitState[8] =
{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

void SHA256Transform(void* pstate, void* pinput, const void* pinit)
{
    SHA256_CTX ctx;
    unsigned char data[64];

    SHA256_Init(&ctx);

    for (int i = 0; i < 16; i++)
        ((uint32_t*)data)[i] = ByteReverse(((uint32_t*)pinput)[i]);

    for (int i = 0; i < 8; i++)
        ctx.h[i] = ((uint32_t*)pinit)[i];

    SHA256_Update(&ctx, data, sizeof(data));
    for (int i = 0; i < 8; i++)
        ((uint32_t*)pstate)[i] = ctx.h[i];
}

// Some explaining would be appreciated
class COrphan
{
public:
    CTransaction* ptx;
    set<uint256> setDependsOn;
    double dPriority;
    double dFeePerKb;
    int64_t nFee;

    COrphan(CTransaction* ptxIn)
    {
        ptx = ptxIn;
        dPriority = dFeePerKb = 0;
        nFee = 0;
    }

    COrphan(double dPriority_, double dFeePerKb_, int64_t nFee_, CTransaction* ptxIn)
    {
        dPriority = dPriority_;
        dFeePerKb = dFeePerKb_;
        nFee = nFee_;
        ptx = ptxIn;
     }

    void print() const
    {
        printf("COrphan(hash=%s, dPriority=%.1f, dFeePerKb=%.1f)\n",
               ptx->GetHash().ToString().substr(0,10).c_str(), dPriority, dFeePerKb);
        BOOST_FOREACH(uint256 hash, setDependsOn)
            printf("   setDependsOn %s\n", hash.ToString().substr(0,10).c_str());
    }
};


uint64_t nLastBlockTx = 0;
uint64_t nLastBlockSize = 0;
int64_t nLastCoinStakeSearchInterval = 0;

// We want to sort transactions by priority and fee, so:
typedef boost::tuple<double, double, int64_t, CTransaction*> TxPriority;
class TxPriorityCompare
{
    bool byFee;
public:
    TxPriorityCompare(bool _byFee) : byFee(_byFee) { }
    bool operator()(const TxPriority& a, const TxPriority& b)
    {
        if (byFee)
        {
            if (a.get<1>() == b.get<1>())
                return a.get<0>() < b.get<0>();
            return a.get<1>() < b.get<1>();
        }
        else
        {
            if (a.get<0>() == b.get<0>())
                return a.get<1>() < b.get<1>();
            return a.get<0>() < b.get<0>();
        }
    }
};

// CreateNewBlock: create new block (without proof-of-work/proof-of-stake)
// R7-CPU-NBITS: difficulty source for the mining template. Authoritative (V2) mode
// resolves the required target BY VALUE through the Block Index Manager — the exact
// function AcceptBlock uses (main.cpp ResolveNextTargetRequiredByValue) — so a mined
// block's nBits always equals the accept-side nComputedBits. Returns false on an
// authority failure so CreateNewBlock fails closed instead of emitting a bad template.
// There is NO legacy GetNextTargetRequired() fallback: the authoritative path is the
// only one, so an unavailable authority can never produce a template. cs_main
// (recursive) is held here to satisfy the authority's cs_main-serialization contract;
// callers may already hold it, which is safe.
bool ResolveTemplateNextTarget(const CBlockIndex* pindexPrev, bool fProofOfStake,
                               unsigned int* pBitsOut)
{
    if (pindexPrev == NULL || pBitsOut == NULL)
        return false;
    LOCK(cs_main);
    return ResolveNextTargetRequiredByValue(pindexPrev->GetBlockHash(), fProofOfStake,
                                            pBitsOut, NULL);
}

// S2-b: mining READ helpers. Every chain fact is resolved BY VALUE from the Block
// Index Manager; a failure is fail-closed (the caller refuses to mine / reports
// not-ready) and NEVER falls back to the legacy tip globals.
static bool MinerTipScalars(uint256* hash, int* height, int64_t* time, std::string* err)
{
    BlockIndexSnapshot tip;
    if (GetBlockIndexManager().GetTip(&tip, err) != BLOCK_INDEX_MANAGER_OK)
        return false;
    if (hash) *hash = tip.hash;
    if (height) *height = tip.height;
    if (time) *time = (int64_t)tip.nTime;
    return true;
}

CBlock* CreateNewBlock(CWallet* pwallet, bool fProofOfStake, int64_t* pFees,
                       CReserveKey* pReserveKey)
{
    // A degraded wallet cannot supply coinbase/stake inputs that are provably complete.
    // Refuse to build a template (fail closed, no throw: this runs on the mining thread).
    if (pwallet && pwallet->IsWalletDegraded())
    {
        static int64_t nLastDegradedLog = 0;
        if (GetTime() - nLastDegradedLog > 300)
        {
            nLastDegradedLog = GetTime();
            printf("CreateNewBlock(): wallet is degraded (%s) -- no template until the wallet is healthy\n",
                   pwallet->strWalletDegradedReason.c_str());
        }
        return NULL;
    }

    // Create new block
    auto_ptr<CBlock> pblock(new CBlock());
    if (!pblock.get())
        return NULL;

    CBlockIndex* pindexPrev = NULL;
    // R2c.2/S6-repair: bounded winner materialization token. The selected
    // winner is served either as the resident process-lifetime object (fast
    // path — same identity; semantically equivalent to the materialized path)
    // or, when nonresident (fresh V2 boot publishes no mapBlockIndex entries),
    // via a bounded authoritative by-value materialization owned by this token
    // and released when this build returns. The token must outlive every
    // pindexPrev use below. Selection authority remains the selector's value
    // result; the token only provides a temporary usable parent representation.
    ScopedMaterializedChain winnerChain;
    {
        LOCK(cs_main);
        // The consensus head is resolved BY VALUE from the authority. No
        // mapBlockIndex lookup and no legacy-global fallback: if the by-value head
        // is unavailable the template build fails closed.
        std::string tipErr;
        uint256 tipHash;
        if (!MinerTipScalars(&tipHash, NULL, NULL, &tipErr))
        {
            fprintf(stderr, "CreateNewBlock: ERROR: authoritative head unavailable by value: %s\n",
                    tipErr.c_str()); fflush(stderr);
            return NULL;
        }
        std::string matError;
        pindexPrev = winnerChain.Acquire(GetAuthoritativeLiveAuthority(), tipHash, &matError);
        if (!pindexPrev)
        {
            fprintf(stderr, "CreateNewBlock: ERROR: authoritative head materialization unavailable: %s\n",
                    matError.c_str()); fflush(stderr);
            return NULL;
        }
    }
    if (!pindexPrev)
    {
        printf("CreateNewBlock: ERROR: pindexPrev is NULL\n");
        return NULL;
    }

    int payments = 1;
    // Create coinbase tx
    CTransaction txNew;
    txNew.vin.resize(1);
    txNew.vin[0].prevout.SetNull();
    txNew.vout.resize(1);


    int nHeight = pindexPrev->nHeight+1; // height of new block


    if (!fProofOfStake)
    {
        if (!sMinerFixedPayoutScript.empty())
        {
            // -miningaddress: the operator provided the payout
            // destination, so the script is used verbatim and NO keypool key
            // is reserved. Only vout[0] (the miner's share) is affected;
            // collateral-node payments appended later keep their own outputs.
            txNew.vout[0].scriptPubKey = sMinerFixedPayoutScript;
        }
        else
        {
            // Fail closed: a PoW template needs either a loaded wallet or the fixed
            // -miningaddress payout script. Without both, never construct a reserve key
            // from a NULL wallet.
            if (pwallet == NULL)
            {
                printf("CreateNewBlock: ERROR: no wallet and no -miningaddress fixed payout script\n");
                return NULL;
            }
            CReserveKey localReserveKey(pwallet);
            CReserveKey* reservekey = pReserveKey ? pReserveKey : &localReserveKey;
            CPubKey pubkey;
            if (!reservekey->GetReservedKey(pubkey))
                return NULL;
            txNew.vout[0].scriptPubKey.SetDestination(pubkey.GetID());
        }
    }
    else
    {
        // Height first in coinbase required for block.version=2
        txNew.vin[0].scriptSig = (CScript() << nHeight) + COINBASE_FLAGS;
        if (txNew.vin[0].scriptSig.size() > 100)
        {
            printf("CreateNewBlock() : coinbase scriptSig too large (%d bytes)\n", (int)txNew.vin[0].scriptSig.size());
            return NULL;
        }

        txNew.vout[0].SetEmpty();
    }


    // Add our coinbase tx as first transaction
    pblock->vtx.push_back(txNew);

    // Largest block you're willing to create (linear profile: fixed 1 MB):
    const unsigned int nAdaptiveLimit = MAX_BLOCK_SIZE_LEGACY;
    unsigned int nBlockMaxSize = GetArg("-blockmaxsize", nAdaptiveLimit / 2);
    // Limit to between 1K and the adaptive ceiling (underflow-safe)
    unsigned int nMaxAllowed = (nAdaptiveLimit > 1000) ? (nAdaptiveLimit - 1000) : 1000;
    nBlockMaxSize = std::max((unsigned int)1000, std::min(nMaxAllowed, nBlockMaxSize));

    // How much of the block should be dedicated to high-priority transactions,
    // included regardless of the fees they pay
    unsigned int nBlockPrioritySize = GetArg("-blockprioritysize", 27000);
    nBlockPrioritySize = std::min(nBlockMaxSize, nBlockPrioritySize);

    // Minimum block size you want to create; block will be filled with free transactions
    // until there are no more or the block reaches this size:
    unsigned int nBlockMinSize = GetArg("-blockminsize", 0);
    nBlockMinSize = std::min(nBlockMaxSize, nBlockMinSize);

    // start collateralnode payments
    bool bCollateralNodePayment = false;

	//Only if it isn't Proof of Stake?
	if (!fProofOfStake)
    {
		if (fTestNet) {
			if (nHeight >= BLOCK_START_COLLATERALNODE_PAYMENTS_TESTNET){
				bCollateralNodePayment = true;
			}
		} else {
			if (nHeight >= BLOCK_START_COLLATERALNODE_PAYMENTS && nHeight >= 2085000){
				bCollateralNodePayment = true;
			}
		}
        if(fDebug && fDebugCN) { printf("CreateNewBlock(): Collateralnode Payments : %i\n", bCollateralNodePayment); }
	}

    // Fee-per-kilobyte amount considered the same as "free"
    // Be careful setting this: if you set it to zero then
    // a transaction spammer can cheaply fill blocks using
    // 1-innovai-fee transactions. It should be set above the real
    // cost to you of processing a transaction.
    int64_t nMinTxFee = MIN_TX_FEE;
    if (mapArgs.count("-mintxfee"))
        ParseMoney(mapArgs["-mintxfee"], nMinTxFee);

    // R7-CPU-NBITS: building the template MUST use the same difficulty source that
    // AcceptBlock enforces. In authoritative (V2) mode the legacy helper walks pprev
    // POINTERS (GetLastBlockIndex); on a sparse-hot resident parent (pprev == NULL)
    // that walk collapses immediately and the helper returns the proof-type LIMIT
    // (bnProofOfWorkLimit.GetCompact() == 0x1e0fffff) instead of the retargeted target,
    // so every mined PoW block failed the accept-side `nBits != nComputedBits` check
    // (incorrect-bits). Resolve by value through the V2 authority instead; fail closed
    // (no template) when the authority cannot answer. Legacy mode is unchanged.
    unsigned int nTemplateBits = 0;
    if (!ResolveTemplateNextTarget(pindexPrev, fProofOfStake, &nTemplateBits))
    {
        printf("CreateNewBlock: ERROR: difficulty authority unavailable (fail closed)\n");
        return NULL;
    }
    pblock->nBits = nTemplateBits;

    // Collect memory pool transactions into the block
    int64_t nFees = 0;
    {
        LOCK2(cs_main, mempool.cs);
        if(bCollateralNodePayment) {
            bool hasPayment = true;
            bool found = false;
            CScript payee;
            if(!collateralnodePayments.GetBlockPayee(pindexPrev->nHeight+1, payee)){
                found = false;
                {
                    LOCK(cs_collateralnodes);
                    if (vecCollateralnodes.size() > 0) {
                        GetCollateralnodeRanks(pindexBest);
                        std::vector<CNPayeeCandidate> candidates;
                        candidates.reserve(vecCollateralnodeScores.size());
                        BOOST_FOREACH(PAIRTYPE(int, CCollateralNode*)& s, vecCollateralnodeScores)
                        {
                            CNPayeeCandidate c;
                            c.scriptPubKey.SetDestination(s.second->pubkey.GetID());
                            c.enabled = s.second->IsEnabled();
                            c.nBlockLastPaid = s.second->nBlockLastPaid;
                            c.nRank = s.second->nRank;
                            candidates.push_back(c);
                        }
                        payee = SelectFallbackCollateralnodePayee(candidates, nHeight);
                        found = !payee.empty();
                    }
                }
                if (found) {
                    if (fDebug && fDebugCN) printf("CreateNewBlock: Found a collateralnode to pay: %s\n",payee.ToString(true).c_str());
                } else {
                    // FAIL CLOSED: never build a template whose collateralnode
                    // share has an empty scriptPubKey. The legacy burn constant
                    // is not a valid mainnet address, so GetScriptForDestination
                    // produced an EMPTY script (anyone-can-spend) and CheckBlock
                    // accepted it as burnPayee - silently burning the 65% share.
                    printf("CreateNewBlock: ERROR: no collateralnode payee available (fail closed, refusing template)\n");
                    return NULL;
                }
            }

            if(hasPayment){
                payments = txNew.vout.size() + 1;
                if (fDebug && fDebugNet) printf("CreateNewBlock(): Payment Size: %i\n", payments);
                pblock->vtx[0].vout.resize(payments);

                pblock->vtx[0].vout[payments-1].scriptPubKey = payee;
                pblock->vtx[0].vout[payments-1].nValue = 0;

                CTxDestination address1;
                ExtractDestination(payee, address1);
                CBitcoinAddress address2(address1);

                if (fDebug && fDebugCN) printf("CreateNewBlock(): Collateralnode payment to %s\n", address2.ToString().c_str());
            }
        }

        // Priority order to process transactions
        list<COrphan> vOrphan; // list memory doesn't move
        map<uint256, vector<COrphan*> > mapDependers;

        // Collect txids and spent inputs from side-branch sibling
        // blocks to avoid duplicates and fee accounting drift. ConnectBlock
        // skips transactions whose inputs were already spent by earlier
        // siblings, so CreateNewBlock must exclude them before adding their
        // fees to the coinbase value.

        // This vector will be sorted into a priority queue:
        vector<TxPriority> vecPriority;
        vecPriority.reserve(mempool.mapTx.size());
        for (map<uint256, CTransaction>::iterator mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); ++mi)
        {
            CTransaction& tx = (*mi).second;
            if (tx.IsCoinBase() || tx.IsCoinStake() || !tx.IsFinal())
                continue;

            COrphan* porphan = NULL;
            double dPriority = 0;
            int64_t nTotalIn = 0;
            bool fMissingInputs = false;
            BOOST_FOREACH(const CTxIn& txin, tx.vin)
            {
                // Read prev transaction
                CTransaction txPrev;
                CTxIndex txindex;
                if (!txPrev.ReadFromDisk(txin.prevout, txindex))
                {
                    // This should never happen; all transactions in the memory
                    // pool should connect to either transactions in the chain
                    // or other transactions in the memory pool.
                    if (!mempool.mapTx.count(txin.prevout.hash))
                    {
                        printf("ERROR: mempool transaction missing input\n");
                        fMissingInputs = true;
                        if (porphan)
                            vOrphan.pop_back();
                        break;
                    }

                    // Has to wait for dependencies
                    if (!porphan)
                    {
                        // Use list for automatic deletion
                        vOrphan.push_back(COrphan(&tx));
                        porphan = &vOrphan.back();
                    }
                    mapDependers[txin.prevout.hash].push_back(porphan);
                    porphan->setDependsOn.insert(txin.prevout.hash);
                    nTotalIn += mempool.mapTx[txin.prevout.hash].vout[txin.prevout.n].nValue;
                    continue;
                }
                int64_t nValueIn = txPrev.vout[txin.prevout.n].nValue;
                nTotalIn += nValueIn;

                int nConf = txindex.GetDepthInMainChain();
                dPriority += (double)nValueIn * nConf;
            };

            if (fMissingInputs)
                continue;

            // Priority is sum(valuein * age) / txsize
            unsigned int nTxSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
            dPriority /= nTxSize;

            // This is a more accurate fee-per-kilobyte than is used by the client code, because the
            // client code rounds up the size to the nearest 1K. That's good, because it gives an
            // incentive to create smaller transactions.
            int64_t nFee = nTotalIn-tx.GetValueOut();
            double dFeePerKb =  double(nFee) / (double(nTxSize)/1000.0);

            if (porphan)
            {
                porphan->dPriority = dPriority;
                porphan->dFeePerKb = dFeePerKb;
            }
            else
                vecPriority.push_back(TxPriority(dPriority, dFeePerKb, nFee, &(*mi).second));
        }

        // Collect transactions into block
        map<uint256, CTxIndex> mapTestPool;
        uint64_t nBlockSize = 1000;
        uint64_t nBlockTx = 0;
        int nBlockSigOps = 100;
        bool fSortedByFee = (nBlockPrioritySize <= 0);

        TxPriorityCompare comparer(fSortedByFee);
        std::make_heap(vecPriority.begin(), vecPriority.end(), comparer);

        while (!vecPriority.empty())
        {
            // Take highest priority transaction off the priority queue:
            double dPriority = vecPriority.front().get<0>();
            double dFeePerKb = vecPriority.front().get<1>();
            int64_t nFee = vecPriority.front().get<2>();
            CTransaction& tx = *(vecPriority.front().get<3>());

            std::pop_heap(vecPriority.begin(), vecPriority.end(), comparer);
            vecPriority.pop_back();

            // Size limits
            unsigned int nTxSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
            if (nBlockSize + nTxSize >= nBlockMaxSize)
                continue;

            // Legacy limits on sigOps:
            unsigned int nTxSigOps = tx.GetLegacySigOpCount();
            if (nBlockSigOps + nTxSigOps >= MAX_BLOCK_SIGOPS)
                continue;

            // Timestamp limit
            if (tx.nTime > GetAdjustedTime() || (fProofOfStake && tx.nTime > pblock->vtx[0].nTime))
                continue;

            // Transaction fee
            int64_t nMinFee = tx.GetMinFee(nBlockSize, GMF_BLOCK);

            // Skip free transactions if we're past the minimum block size:
            if (fSortedByFee && (dFeePerKb < nMinTxFee) && (nBlockSize + nTxSize >= nBlockMinSize))
                continue;

            // Prioritize by fee once past the priority size or we run out of high-priority
            // transactions:
            if (!fSortedByFee &&
                ((nBlockSize + nTxSize >= nBlockPrioritySize) || (dPriority < COIN * 144 / 250)))
            {
                fSortedByFee = true;
                comparer = TxPriorityCompare(fSortedByFee);
                std::make_heap(vecPriority.begin(), vecPriority.end(), comparer);
            }

            // Connecting shouldn't fail due to dependency on other memory pool transactions
            // because we're already processing them in order of dependency
            map<uint256, CTxIndex> mapTestPoolTmp(mapTestPool);
            MapPrevTx mapInputs;
            bool fInvalid;
            if (!tx.FetchInputs(mapTestPoolTmp, false, true, mapInputs, fInvalid))
                continue;

            // -- Avoid calling CheckAnonInputs twice, use nFee from vecPriority
            //int64_t nTxFees = tx.GetValueIn(mapInputs)-tx.GetValueOut();
            if (nFee == 0) // tx came from COrphan
            {
                int64_t nTxFees = tx.GetValueIn(mapInputs)-tx.GetValueOut();
                nFee = nTxFees;
            };
            // TODO: must this be done twice!?
            // Need to look at COrphan
            if (nFee < nMinFee)
                continue;

            nTxSigOps += tx.GetP2SHSigOpCount(mapInputs);
            if (nBlockSigOps + nTxSigOps >= MAX_BLOCK_SIGOPS)
                continue;

            if (!tx.ConnectInputs(mapInputs, mapTestPoolTmp, CDiskTxPos(1,1,1), pindexPrev, false, true, MANDATORY_SCRIPT_VERIFY_FLAGS))
                continue;
            mapTestPoolTmp[tx.GetHash()] = CTxIndex(CDiskTxPos(1,1,1), tx.vout.size());
            swap(mapTestPool, mapTestPoolTmp);

            // Added
            pblock->vtx.push_back(tx);
            nBlockSize += nTxSize;
            ++nBlockTx;
            nBlockSigOps += nTxSigOps;
            //nFees += nTxFees;
            nFees += nFee;

            if (fDebug && GetBoolArg("-printpriority"))
            {
                printf("priority %.1f feeperkb %.1f txid %s\n",
                       dPriority, dFeePerKb, tx.GetHash().ToString().c_str());
            }

            // Add transactions that depend on this one to the priority queue
            uint256 hash = tx.GetHash();
            if (mapDependers.count(hash))
            {
                BOOST_FOREACH(COrphan* porphan, mapDependers[hash])
                {
                    if (!porphan->setDependsOn.empty())
                    {
                        porphan->setDependsOn.erase(hash);
                        if (porphan->setDependsOn.empty())
                        {
                            vecPriority.push_back(TxPriority(porphan->dPriority, porphan->dFeePerKb, porphan->nFee, porphan->ptx));
                            std::push_heap(vecPriority.begin(), vecPriority.end(), comparer);
                        }
                    }
                }
            }
        }

        nLastBlockTx = nBlockTx;
        nLastBlockSize = nBlockSize;

        int nRewardHeight = nHeight;
        if (nHeight < FORK_HEIGHT_TIGHTER_DRIFT && nHeight > 0)
            nRewardHeight = nHeight - 1;
        int64_t blockValue = GetProofOfWorkReward(nRewardHeight, nFees);
        if (!MoneyRange(blockValue))
        {
            printf("CreateNewBlock: ERROR: blockValue %" PRId64 " out of MoneyRange (nHeight=%d, nFees=%" PRId64 ")\n", blockValue, nHeight, nFees);
            return NULL;
        }
        int64_t collateralnodePayment = GetCollateralnodePayment(pindexPrev->nHeight+1, blockValue);

        //create collateralnode payment
        if(payments > 1){
            if (collateralnodePayment > blockValue)
            {
                printf("CreateNewBlock: WARNING: collateralnodePayment %" PRId64 " > blockValue %" PRId64 ", clamping\n",
                       collateralnodePayment, blockValue);
                collateralnodePayment = blockValue;
            }
            pblock->vtx[0].vout[payments-1].nValue = collateralnodePayment;
            blockValue -= collateralnodePayment;
        }

        if (fDebug && GetBoolArg("-printpriority"))
            printf("CreateNewBlock(): total size %" PRIu64"\n", nBlockSize);

        if (!fProofOfStake){
            pblock->vtx[0].vout[0].nValue = blockValue;
        }

        if (pFees)
            *pFees = nFees;

        // Fill in header
        pblock->hashPrevBlock  = pindexPrev->GetBlockHash();
        pblock->nTime          = max(pindexPrev->GetPastTimeLimit()+1, pblock->GetMaxTransactionTime());
        pblock->nTime          = max(pblock->GetBlockTime(), PastDrift(pindexPrev->GetBlockTime(), pindexPrev->nHeight + 1));
        if (!fProofOfStake)
            pblock->UpdateTime(pindexPrev);
        pblock->nNonce         = 0;
    }

    return pblock.release();
}


void SetExtraNonce(CBlock* pblock, CBlockIndex* pindexPrev, unsigned int nExtraNonce)
{
    unsigned int nHeight = pindexPrev->nHeight+1; // Height first in coinbase required for block.version=2
    pblock->vtx[0].vin[0].scriptSig = (CScript() << nHeight << CBigNum(nExtraNonce)) + COINBASE_FLAGS;
    if (pblock->vtx[0].vin[0].scriptSig.size() > 100)
    {
        printf("SetExtraNonce() : coinbase scriptSig too large (%d bytes)\n", (int)pblock->vtx[0].vin[0].scriptSig.size());
        return;
    }

    pblock->hashMerkleRoot = pblock->BuildMerkleTree();
}

// Innova: the block header time and the coinbase transaction time must move in
// lockstep. CheckBlock rejects a mined block when header.nTime exceeds
// coinbase.nTime by more than FutureDrift (10 minutes). CreateNewBlock fixes
// the coinbase nTime at template-build time, so a long grind that advances the
// header time (nonce overflow / UpdateTime) would otherwise produce blocks that
// fail CheckBlock with "coinbase timestamp is too early". Refreshing the
// coinbase time commits it to the merkle root, so the root is rebuilt here.
// This is NOT a consensus change: it only keeps the template internally
// consistent and never relaxes FutureDrift or the difficulty.
static void KeepCoinbaseTimeInSync(CBlock* pblock)
{
    if (!pblock || pblock->vtx.empty())
        return;
    pblock->vtx[0].nTime = pblock->nTime;
    pblock->hashMerkleRoot = pblock->BuildMerkleTree();
}

// Test seam: expose the header/coinbase lockstep helper (main.h). Inert in
// production; used by cpu_mining_tests to assert the FutureDrift restore.
void KeepCoinbaseTimeInSyncForTesting(CBlock* pblock)
{
    KeepCoinbaseTimeInSync(pblock);
}


bool CheckStake(CBlock* pblock, CWallet& wallet)
{
    uint256 proofHash = 0, hashTarget = 0;
    uint256 hashBlock = pblock->GetHash();

    if(!pblock->IsProofOfStake())
        return error("CheckStake() : %s is not a proof-of-stake block", hashBlock.GetHex().c_str());

    // A.9a.3j: hold cs_main across the fork-point check, safe non-inserting
    // parent lookup, and initial CheckProofOfStake.  The validation consumer
    // (CheckProofOfStake -> GetHybridSvmMaturityAuthorityR / ResolveLogicalR /
    // VerifySeam / GetStakingSourceDiskPositionR) requires caller-held
    // cs_main.  Using find() instead of operator[] avoids inserting a null
    // CBlockIndex entry when the parent is absent from mapBlockIndex.
    {
        LOCK(cs_main);

        // Safe non-inserting parent lookup (A.9a.3j)
        std::map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.find(pblock->hashPrevBlock);
        if (mi == mapBlockIndex.end())
            return error("CheckStake() : prev block %s not found in mapBlockIndex",
                         pblock->hashPrevBlock.ToString().c_str());
        CBlockIndex* pindexPrev = mi->second;

        // verify hash target and signature of coinstake tx
        if (!CheckProofOfStake(pindexPrev, pblock->vtx[1], pblock->nBits, proofHash, hashTarget))
            return error("CheckStake() : proof-of-stake checking failed");

        //// debug print
        printf("CheckStake() : new proof-of-stake block found  \n  hash: %s \nproofhash: %s  \ntarget: %s\n", hashBlock.GetHex().c_str(), proofHash.GetHex().c_str(), hashTarget.GetHex().c_str());
        pblock->print();
        printf("out %s\n", FormatMoney(pblock->vtx[1].GetValueOut()).c_str());

        // Found a solution. Compare against the authoritative tip hash BY VALUE; an
        // unavailable authority means we cannot prove freshness, so the stale answer
        // is fail-closed (the block is not submitted).
        uint256 tipHashNow;
        {
            std::string tipErr;
            if (!MinerTipScalars(&tipHashNow, NULL, NULL, &tipErr))
                return error("CheckStake() : authoritative tip unavailable (%s)", tipErr.c_str());
        }
        if (pblock->hashPrevBlock != tipHashNow)
            return error("CheckStake() : generated block is stale");

        // Track how many getdata requests this block gets
        {
            LOCK(wallet.cs_wallet);
            wallet.mapRequestCount[hashBlock] = 0;
        }

        // Process this block the same as if we had received it from another node
        if (!ProcessBlock(NULL, pblock))
            return error("CheckStake() : ProcessBlock, block not accepted");
    }

    return true;
}

void StakeMiner(CWallet *pwallet)
{
    SetThreadPriority(THREAD_PRIORITY_LOWEST);

    // Make this thread recognisable as the mining thread
    RenameThread("innova-miner");

    bool fTryToSync = true;
    int64_t nTimeLastStake = 0;

    while (true)
    {
        if (fShutdown)
            return;

        while (pwallet->IsLocked())
        {
            nLastCoinStakeSearchInterval = 0;
            MilliSleep(2000);
            if (fShutdown)
                return;
        }

        bool fWaitForSync;
        {
            LOCK(cs_vNodes);
            fWaitForSync = (!fRegTest && vNodes.empty()) || (!fRegTest && IsInitialBlockDownload() && !fHybridSPV);
        }
        while (fWaitForSync)
        {
            nLastCoinStakeSearchInterval = 0;
            fTryToSync = true;
            if (fDebug  && GetBoolArg("-printcoinstake"))
                printf("StakeMiner() IsInitialBlockDownload\n");
            MilliSleep(2000);
            if (fShutdown)
                return;
            {
                LOCK(cs_vNodes);
                fWaitForSync = vNodes.empty() || (IsInitialBlockDownload() && !fHybridSPV);
            }
        }

        if (fTryToSync)
        {
            fTryToSync = false;
            // Chain height for the sync gate, BY VALUE. Unavailable by value =>
            // cannot judge sync state, so pause instead of trusting a legacy global.
            int nChainHeight = -1;
            {
                std::string tipErr;
                if (!MinerTipScalars(NULL, &nChainHeight, NULL, &tipErr))
                {
                    MilliSleep(5000);
                    continue;
                }
            }
            bool fTooFewNodes;
            {
                LOCK(cs_vNodes);
                fTooFewNodes = vNodes.size() < 3;
            }
            if (fTooFewNodes || nChainHeight < GetNumBlocksOfPeers())
            {
                if (fDebug  && GetBoolArg("-printcoinstake"))
                    printf("StakeMiner() vNodes.size() < 3 || nBestHeight < GetNumBlocksOfPeers()\n");
                vnThreadsRunning[THREAD_STAKE_MINER]--;
                MilliSleep(5000);
                vnThreadsRunning[THREAD_STAKE_MINER]++;
				if (fShutdown)
                    return;
            }
        }

        // Chain height BY VALUE; unavailable => treat as behind and pause staking
        // rather than reading a legacy global.
        int nChainHeightOuter = -1;
        {
            int nByValue = -1; std::string tipErr;
            if (MinerTipScalars(NULL, &nByValue, NULL, &tipErr))
                nChainHeightOuter = nByValue;
        }
        if (!fRegTest && !fHybridSPV && nChainHeightOuter < GetNumBlocksOfPeers()-1)
        {
            if (fDebug  && GetBoolArg("-printcoinstake"))
                printf("StakeMiner() nBestHeight < GetNumBlocksOfPeers()\n");
            MilliSleep(nMinerSleep * 4);
            continue;
        };

        // Pause staking while chain is stale to yield cs_main for sync.
        // Staking during active sync causes cs_main contention that starves
        // ThreadMessageHandler, preventing block/inv processing.
        bool fChainStale = false;
        {
            LOCK(cs_main);
            // Tip time BY VALUE; a failure means we cannot prove the chain is fresh,
            // so keep staking paused (fail-closed).
            int64_t nTipTime = 0; std::string tipErr;
            if (MinerTipScalars(NULL, NULL, &nTipTime, &tipErr))
                fChainStale = !fRegTest && !fTestNet && nTipTime < GetTime() - 300;
            else
                fChainStale = true;
        }
        if (fChainStale)
        {
            if (fDebug && GetBoolArg("-printcoinstake"))
                printf("StakeMiner() chain stale, pausing for sync\n");
            MilliSleep(5000);
            continue;
        }

        int64_t nEffectiveStakeInterval = nMinStakeInterval;
        if (nEffectiveStakeInterval > 0 && nTimeLastStake + nEffectiveStakeInterval > GetTime())
        {
            if (fDebug && GetBoolArg("-printcoinstake"))
                printf("StakeMiner() Rate limited to 1 / %d seconds.\n", (int)nEffectiveStakeInterval);
            MilliSleep(nEffectiveStakeInterval * 1000);
            continue;
        };

        if (vecCollateralnodes.size() == 0 && !fTestNet && !fRegTest)
        {
            if (fDebug && GetBoolArg("-printcoinstake")) printf("StakeMiner() waiting for CN list.");
            vnThreadsRunning[THREAD_STAKE_MINER]--;
            MilliSleep(10000);
            vnThreadsRunning[THREAD_STAKE_MINER]++;
            continue;
        }

        //
        // Create new block
        //
        int64_t nFees;
        if (fDebug && GetBoolArg("-printcoinstake")) printf ("creating block. ");
        auto_ptr<CBlock> pblock(CreateNewBlock(pwallet, true, &nFees));
        if (!pblock.get())
        {
            printf("StakeMiner: CreateNewBlock failed, retrying...\n");
            MilliSleep(5000);
            continue;
        }

        if (fDebug && GetBoolArg("-printcoinstake")) printf ("signing block. ");
        // Trying to sign a block
        if (pblock->SignBlock(*pwallet, nFees))
        {
            if (fDebug && GetBoolArg("-printcoinstake")) printf ("checking stake. ");
            bool staked;
            SetThreadPriority(THREAD_PRIORITY_NORMAL);
            staked = CheckStake(pblock.get(), *pwallet);
            if (staked && fDebug && GetBoolArg("-printcoinstake")) printf ("stake is good. \n");
            SetThreadPriority(THREAD_PRIORITY_LOWEST);
			if (fShutdown)
                return;
            MilliSleep(nMinerSleep);
            if (staked) {
                nTimeLastStake = GetAdjustedTime();
                MilliSleep(nMinerSleep*3); // sleep for a while after successfully staking
            }
            else if (fDebug && GetBoolArg("-printcoinstake")) printf ("stake is bad. \n");
        }
        else
        {
            if (fDebug && GetBoolArg("-printcoinstake")) printf ("failed to sign.\n");
			if (fShutdown)
                return;
            MilliSleep(nMinerSleep);
        }
    }
}

namespace
{
CPUMiningWorkIdentity CaptureCurrentCPUMiningWorkIdentity()
{
    CPUMiningWorkIdentity identity;
    LOCK(cs_main);

    // S2-b: the primary parent is the authoritative ACTIVE CHAIN HEAD, resolved
    // by value. A by-value failure leaves the identity empty (fail-closed: the
    // caller treats it as "no work"); there is no legacy-global fallback.
    uint256 tipHash; int tipHeight = -1; std::string tipErr;
    if (MinerTipScalars(&tipHash, &tipHeight, NULL, &tipErr))
    {
        identity.hashBestChain = tipHash;
        identity.hashPrimaryParent = tipHash;
        identity.nHeight = tipHeight + 1;
    }
    identity.nTransactionsUpdated = mempool.GetTransactionsUpdated();
    return identity;
}

bool IsCPUMiningCollateralStateReady()
{
    int nNextHeight = 0;
    {
        LOCK(cs_main);
        // Readiness from the authoritative head BY VALUE; unavailable by value means
        // "not ready" (fail-closed). No legacy pindexBest/mapBlockIndex fallback.
        int tipHeight = -1; std::string tipErr;
        if (!MinerTipScalars(NULL, &tipHeight, NULL, &tipErr))
            return false;
        nNextHeight = tipHeight + 1;
    }

    bool fPaymentsRequired = fTestNet
                                 ? nNextHeight >= BLOCK_START_COLLATERALNODE_PAYMENTS_TESTNET
                                 : nNextHeight >= BLOCK_START_COLLATERALNODE_PAYMENTS &&
                                       nNextHeight >= 2085000;
    int nEnforcementHeight = fTestNet
                                 ? MN_ENFORCEMENT_ACTIVE_HEIGHT_TESTNET
                                 : MN_ENFORCEMENT_ACTIVE_HEIGHT;
    if (!fPaymentsRequired || nNextHeight < nEnforcementHeight)
        return true;

    // An EMPTY collateralnode pool must NOT permanently halt PoW production.
    // When no CN is currently known, CreateNewBlock() routes the CN reward to
    // the canonical burn address (INNXXXX...ZeeDTw) and CheckBlock-POW explicitly
    // accepts that burn payee (main.cpp), so a freshly mined block remains fully
    // consensus-valid independent of the local pool contents. The pool is
    // in-memory only and re-synced from peer CN declarations (iseg/isee), so this
    // cannot reintroduce the deadlock on restart either. This is purely a mining
    // launch-policy gate (not consensus acceptance); the real arbiter of template
    // viability is CreateNewBlock(), which returns NULL on an impossible template.
    return true;
}

bool IsCPUMiningWorkCurrent(const CPUMiningWorkIdentity& identity, bool fCheckMempool)
{
    return CPUMiningWorkIdentityMatches(identity,
                                        CaptureCurrentCPUMiningWorkIdentity(),
                                        fCheckMempool);
}

// R2c.2/S6-repair: prepare a CPU mining attempt. Resolves a usable primary
// parent for the built block ALWAYS by value: a bounded attempt-scoped
// materialization of the exact hashPrevBlock owned by the caller's token
// (released when the attempt scope ends; no pointer escapes). There is no
// resident mapBlockIndex fast path any more — under V2 that map is not
// authoritative and is empty outside the retained window, so a hit there was
// never evidence of the right parent.
// Verifies the parent height against the work identity, sets the extra nonce,
// and derives the target. Fail closed (returns false; the attempt is skipped;
// no legacy fallback) when no usable parent exists.
static bool PrepareCPUMiningAttempt(CBlock* pblock,
                                    const CPUMiningWorkIdentity& workIdentity,
                                    ScopedMaterializedChain& attemptChain,
                                    unsigned int nExtraNonce,
                                    unsigned int nWorkerId,
                                    CBlockIndex** outPrev,
                                    uint256* outTarget)
{
    *outPrev = NULL;
    *outTarget = 0;
    LOCK(cs_main);
    {
        std::string matError;
        *outPrev = attemptChain.Acquire(GetAuthoritativeLiveAuthority(),
                                        pblock->hashPrevBlock, &matError);
        if (!*outPrev)
        {
            fprintf(stderr, "CPUMiner[%u]: ERROR: primary parent materialization unavailable: %s\n",
                    nWorkerId, matError.c_str()); fflush(stderr);
        }
    }
    if (*outPrev && (*outPrev)->nHeight + 1 == workIdentity.nHeight)
    {
        CBigNum bnTarget;
        SetExtraNonce(pblock, *outPrev, nExtraNonce);
        KeepCoinbaseTimeInSync(pblock); // header time and coinbase start in lockstep
        bnTarget.SetCompact(pblock->nBits);
        *outTarget = bnTarget.getuint256();
        return true;
    }
    return false;
}

void RunCPUMinerWorker(CCPUMinerController& controller, CWallet* pwallet,
                       unsigned int nWorkerId, unsigned int nThreads,
                       uint64_t nSessionId)
{
    SetThreadPriority(THREAD_PRIORITY_LOWEST);
    RenameThread("innova-cpuminer");

    uint64_t nExtraNonceStart = nSessionId * CCPUMinerController::EXTRA_NONCE_STRIDE + nWorkerId + 1;
    unsigned int nExtraNonce = static_cast<unsigned int>(nExtraNonceStart);
    if (nExtraNonce == 0)
        nExtraNonce = nWorkerId + 1;

    // WALLET-RCA-1207: per-worker CreateNewBlock failure state (see the failure
    // branch below). Function scope so it survives the loop and is reset once a
    // template is produced again.
    int64_t nLastCreateFailLogUs = 0;
    unsigned int nSuppressedCreateFailLogs = 0;
    unsigned int nConsecutiveCreateFailures = 0;

    while (!controller.ShouldStop(nSessionId))
    {
        bool fNoNodes;
        {
            LOCK(cs_vNodes);
            fNoNodes = vNodes.empty();
        }

        if (!fRegTest && (fNoNodes || IsInitialBlockDownload()))
        {
            controller.NotePaused(nWorkerId,
                                  fNoNodes ? CCPUMinerController::PAUSE_NO_PEERS
                                           : CCPUMinerController::PAUSE_IBD);
            controller.WaitForStop(nSessionId, 1000);
            continue;
        }
        // No age-based pause: on a quiet canonical network the best block may
        // legitimately stand for longer than the former 300s heuristic (e.g.
        // block 8180388, 19.10.2026). A purely-aged but authoritative tip must
        // NOT halt PoW mining (regression: pow_chainstale/stale_canonical_chain_
        // does_not_reject_new_pow_child). Chain-state back-off remains covered by
        // the IBD / no-peers gate above and the work-identity/collateral gates
        // below.

        if (!IsCPUMiningCollateralStateReady())
        {
            if (fDebug)
                printf("CPUMiner: waiting for Collateral Node state\n");
            controller.NotePaused(nWorkerId, CCPUMinerController::PAUSE_COLLATERAL);
            controller.WaitForStop(nSessionId, 5000);
            continue;
        }

        CPUMiningWorkIdentity identityBefore = CaptureCurrentCPUMiningWorkIdentity();
        // -miningaddress: with a fixed external payout script the
        // coinbase pays that script and no local key is reserved, so the
        // worker never creates a CReserveKey for it. Without the option the
        // legacy CReserveKey path is unchanged.
        std::unique_ptr<CReserveKey> reservekey;
        CReserveKey* pReserve = NULL;
        if (sMinerFixedPayoutScript.empty())
        {
            reservekey.reset(new CReserveKey(pwallet));
            pReserve = reservekey.get();
        }
        std::unique_ptr<CBlock> pblock(CreateNewBlock(pwallet, false, NULL, pReserve));
        if (!pblock.get())
        {
            if (reservekey) reservekey->ReturnKey();
            // WALLET-RCA-1207: this branch is taken on every pass while the cause
            // persists (e.g. a degraded wallet: "CreateNewBlock(): wallet is
            // degraded"). With 8 workers and a 1 s pause it wrote ~8 lines/s —
            // 175 218 lines and a ~495 MB debug.log in one day. Log the first
            // failure at once, then at most once per 60 s per worker with a
            // suppressed counter, and back the retry off after repeated failures.
            const int64_t nNowUs = GetTimeMicros();
            ++nConsecutiveCreateFailures;
            if (nLastCreateFailLogUs == 0 || nNowUs - nLastCreateFailLogUs >= 60 * 1000000LL)
            {
                printf("CPUMiner: CreateNewBlock failed, retrying... (worker %u, consecutive=%u, suppressed=%u)\n",
                       nWorkerId, nConsecutiveCreateFailures, nSuppressedCreateFailLogs);
                nLastCreateFailLogUs = nNowUs;
                nSuppressedCreateFailLogs = 0;
            }
            else
                ++nSuppressedCreateFailLogs;
            controller.NotePaused(nWorkerId, CCPUMinerController::PAUSE_CREATEBLOCK_FAILED);
            controller.WaitForStop(nSessionId, nConsecutiveCreateFailures < 5 ? 1000 : 5000);
            continue;
        }
        nConsecutiveCreateFailures = 0;
        nLastCreateFailLogUs = 0;
        nSuppressedCreateFailLogs = 0;

        CPUMiningWorkIdentity identityAfter = CaptureCurrentCPUMiningWorkIdentity();
        if (!CPUMiningWorkIdentityMatches(identityBefore, identityAfter, true) ||
            !CPUMiningBlockMatchesWorkIdentity(*pblock, identityAfter))
        {
            if (reservekey) reservekey->ReturnKey();
            controller.NotePaused(nWorkerId, CCPUMinerController::PAUSE_WORK_REBUILD);
            controller.WaitForStop(nSessionId, 50);
            continue;
        }

        CPUMiningWorkIdentity workIdentity = identityAfter;
        uint256 hashTarget;
        CBlockIndex* pindexBlockPrev = NULL;
        // R2c.2/S6-repair: attempt-scoped bounded parent materialization token.
        // When the primary parent is authoritative-but-nonresident (fresh V2
        // boot), PrepareCPUMiningAttempt materializes it into this token and
        // uses it only within this attempt's scope; it is released when the
        // attempt iteration ends (no pointer escapes into later state).
        ScopedMaterializedChain attemptChain;
        bool fPrepared = PrepareCPUMiningAttempt(pblock.get(), workIdentity, attemptChain,
                                                 nExtraNonce, nWorkerId, &pindexBlockPrev, &hashTarget);

        uint64_t nNextExtraNonce = static_cast<uint64_t>(nExtraNonce) + nThreads;
        nExtraNonce = nNextExtraNonce > std::numeric_limits<unsigned int>::max()
                          ? nWorkerId + 1
                          : static_cast<unsigned int>(nNextExtraNonce);

        // BPMR-FIX1: remember the tip generation this attempt was prepared for.
        // Reading it is a single relaxed atomic load - no cs_main in the hot path.
        const uint64_t nTipGenAtPrep = GetMiningTipGeneration();

        if (!fPrepared || !IsCPUMiningWorkCurrent(workIdentity, false))
        {
            if (reservekey) reservekey->ReturnKey();
            controller.NotePaused(nWorkerId, CCPUMinerController::PAUSE_WORK_REBUILD);
            controller.WaitForStop(nSessionId, 50);
            continue;
        }

    if (fDebug)
    {
        printf("CPUMiner[%u]: Work identity best=%s parent=%s\n",
               nWorkerId, workIdentity.hashBestChain.ToString().c_str(),
               workIdentity.hashPrimaryParent.ToString().c_str());
    }

        printf("CPUMiner[%u]: Mining block at height %d, target bits=0x%08x\n",
               nWorkerId, workIdentity.nHeight, pblock->nBits);

        int64_t nStart = GetTime();
        uint64_t nHashesDone = 0;
        uint64_t nHashesSinceLastCall = 0;
        bool fBlockFound = false;
        while (!controller.ShouldStop(nSessionId))
        {
            uint256 hash = pblock->GetPoWHash();
            if (hash <= hashTarget)
            {
                fBlockFound = true;
                break;
            }

            ++nHashesDone;
            ++pblock->nNonce;
            if (pblock->nNonce == 0)
            {
                ++pblock->nTime;
                KeepCoinbaseTimeInSync(pblock.get()); // header time advanced
            }

            if ((nHashesDone % 500000) == 0)
            {
                int64_t nElapsed = GetTime() - nStart;
                if (nElapsed > 0)
                    printf("CPUMiner[%u]: %.0f H/s (height %d, %llu hashes)\n",
                           nWorkerId, (double)nHashesDone / nElapsed,
                           workIdentity.nHeight, (unsigned long long)nHashesDone);
                // Out of the per-hash hot path: report truthful hashing
                // progress at the same cadence as the H/s report.
                controller.NoteHashing(nWorkerId, nHashesDone - nHashesSinceLastCall);
                nHashesSinceLastCall = nHashesDone;
            }

            if ((nHashesDone % 4096) == 0)
            {
                // Keep header and coinbase timestamp in lockstep: when the
                // header time advances, refresh the coinbase time and rebuild
                // the merkle root, so a long grind can never produce a block
                // whose coinbase is too old for CheckBlock's FutureDrift gate.
                // GetNextTargetRequired is timestamp-independent (unchanged).
                unsigned int nTimeBefore = pblock->nTime;
                pblock->UpdateTime(pindexBlockPrev);
                if (pblock->nTime != nTimeBefore)
                    KeepCoinbaseTimeInSync(pblock.get());
                bool fCheckMempool = GetTime() - nStart >= 5;
                // BPMR-FIX1: cheap generation early-exit - a tip change makes this
                // grind obsolete immediately, without a cs_main identity capture.
                const uint64_t nTipGenNow = GetMiningTipGeneration();
                if (nTipGenNow != nTipGenAtPrep)
                {
                    printf("CPUMiner[%u]: STALE_WORK gen_attempt=%llu gen_now=%llu "
                           "height=%d best=%s nonce=%u (template discarded, not published)\n",
                           nWorkerId, (unsigned long long)nTipGenAtPrep,
                           (unsigned long long)nTipGenNow, workIdentity.nHeight,
                           workIdentity.hashBestChain.ToString().c_str(), pblock->nNonce);
                    fflush(stdout);
                    controller.NotePaused(nWorkerId, CCPUMinerController::PAUSE_WORK_REBUILD);
                    break;
                }
                if (!IsCPUMiningWorkCurrent(workIdentity, fCheckMempool))
                    break;
            }
        }

        bool fAccepted = false;
        if (fBlockFound && !controller.ShouldStop(nSessionId) &&
            IsCPUMiningCollateralStateReady())
        {
            uint256 hashBlock = pblock->GetHash();
            LOCK(cs_main);
            // BPMR §7.3: register this outer cs_main level so the accept
            // path can release the full recursion depth around the executor submit.
            BlockPathOuterLockGuard blockPathOuterLock(&criticalblock);
            // BPMR-FIX1: staleness is re-checked IMMEDIATELY before acceptance, not
            // only when the attempt started. Generation first (cheap), then the
            // by-value identity (authoritative). Both must agree with the tip.
            const uint64_t nTipGenAtAccept = GetMiningTipGeneration();
            const bool fGenOk = (nTipGenAtAccept == nTipGenAtPrep);
            if (!fGenOk)
            {
                printf("CPUMiner[%u]: STALE_ACCEPT_REFUSED gen_attempt=%llu gen_now=%llu "
                       "height=%d nonce=%u (solved block NOT published)\n",
                       nWorkerId, (unsigned long long)nTipGenAtPrep,
                       (unsigned long long)nTipGenAtAccept, workIdentity.nHeight,
                       pblock->nNonce);
                fflush(stdout);
            }
            if (!controller.ShouldStop(nSessionId) &&
                fGenOk &&
                IsCPUMiningWorkCurrent(workIdentity, false) &&
                IsCPUMiningCollateralStateReady())
            {
                printf("CPUMiner[%u]: Found block at height %d, nonce=%u\n",
                       nWorkerId, workIdentity.nHeight, pblock->nNonce);
                fAccepted = ProcessBlock(NULL, pblock.get());
                if (fAccepted)
                {
                    // "the block is now known to the index" is proven BY VALUE.
                    // The resident mapBlockIndex.count() check asked a question V2
                    // never publishes an answer to (an accepted block is not added
                    // to the sparse map), so it could reject a valid block.
                    BlockIndexSnapshot accepted;
                    std::string accErr;
                    fAccepted = GetBlockIndexManager().LookupByHash(hashBlock, &accepted, &accErr)
                                == BLOCK_INDEX_MANAGER_OK;
                }
            }
        }

        if (fAccepted)
        {
            if (reservekey)
            {
                LOCK(pwallet->cs_wallet);
                reservekey->KeepKey();
            }
            printf("CPUMiner[%u]: Block accepted at height %d\n",
                   nWorkerId, workIdentity.nHeight);
        }
        else
        {
            if (reservekey) reservekey->ReturnKey();
            if (fBlockFound)
                printf("CPUMiner[%u]: Found block was stale or rejected\n", nWorkerId);
        }

        controller.WaitForStop(nSessionId, fBlockFound ? 100 : 50);
    }
}

std::thread CreateCPUMinerThread(const std::function<void()>& function)
{
    return std::thread(function);
}
}

// R2c.2/S6: test-facing exports of the real production CPU-mining consumer
// functions (no behavior change; the wrappers call the same code the mining
// loop uses).
CPUMiningWorkIdentity CaptureCurrentCPUMiningWorkIdentityForTest()
{
    return CaptureCurrentCPUMiningWorkIdentity();
}

bool IsCPUMiningCollateralStateReadyForTest()
{
    return IsCPUMiningCollateralStateReady();
}

bool IsCPUMiningWorkCurrentForTest(const CPUMiningWorkIdentity& identity, bool fCheckMempool)
{
    return IsCPUMiningWorkCurrent(identity, fCheckMempool);
}

// R7-CPU-NBITS: test-facing export of the production template difficulty resolver.
bool ResolveTemplateNextTargetForTest(const CBlockIndex* pindexPrev, bool fProofOfStake,
                                      unsigned int* pBitsOut)
{
    return ResolveTemplateNextTarget(pindexPrev, fProofOfStake, pBitsOut);
}

bool PrepareCPUMiningAttemptForTest(CBlock* pblock,
                                    const CPUMiningWorkIdentity& workIdentity,
                                    unsigned int nExtraNonce,
                                    int* outParentHeight,
                                    uint256* outTarget)
{
    // Test-scoped token: any materialized parent is released before return;
    // only scalar results escape.
    ScopedMaterializedChain chain;
    CBlockIndex* prev = NULL;
    bool ok = PrepareCPUMiningAttempt(pblock, workIdentity, chain, nExtraNonce,
                                      0 /* nWorkerId */, &prev, outTarget);
    *outParentHeight = prev ? prev->nHeight : -1;
    return ok;
}

bool CPUMiningWorkIdentityMatches(const CPUMiningWorkIdentity& a,
                                  const CPUMiningWorkIdentity& b,
                                  bool fCheckMempool)
{
    // R2c.2/S6: an identity captured while the authoritative primary selection
    // was unavailable is never considered current (fail closed).
    if (a.fSelectionUnavailable || b.fSelectionUnavailable)
        return false;
    if (a.hashBestChain != b.hashBestChain ||
        a.hashPrimaryParent != b.hashPrimaryParent ||
        a.vFrontierTips != b.vFrontierTips)
        return false;
    return !fCheckMempool || a.nTransactionsUpdated == b.nTransactionsUpdated;
}

bool CPUMiningBlockMatchesWorkIdentity(const CBlock& block,
                                       const CPUMiningWorkIdentity& identity)
{
    if (block.hashPrevBlock != identity.hashPrimaryParent)
        return false;
    return true;
}

const uint64_t CCPUMinerController::EXTRA_NONCE_STRIDE;

static const char* const CPUMINING_PAUSE_REASON_STRINGS[] = {
    "hashing",          // PAUSE_NONE
    "no-peers",         // PAUSE_NO_PEERS
    "ibd",              // PAUSE_IBD
    "chain-stale",      // PAUSE_CHAIN_STALE
    "collateral",       // PAUSE_COLLATERAL
    "createblock-failed", // PAUSE_CREATEBLOCK_FAILED
    "work-rebuild"      // PAUSE_WORK_REBUILD
};

const char* CCPUMinerController::PauseReasonString(int reason)
{
    if (reason < 0 ||
        reason >= (int)(sizeof(CPUMINING_PAUSE_REASON_STRINGS) /
                        sizeof(CPUMINING_PAUSE_REASON_STRINGS[0])))
        return "unknown";
    return CPUMINING_PAUSE_REASON_STRINGS[reason];
}

namespace {
// Rate-limited, thread-safe pause/resume transition log shared by all workers.
// The original defect was a SILENT park, so transitions are logged
// unconditionally (not only under -debug) to stay observable, but bounded: at
// most one line per reason change (>=10s apart) plus at most one repeat per
// 60s, so 14 workers cannot flood the log.
CCriticalSection cs_cpuMinerPauseLog;
int64_t nLastCpuMinerPauseLogTime = 0;
int nLastCpuMinerPauseLogReason = -1;

void LogCPUMinerPauseTransition(int reason)
{
    LOCK(cs_cpuMinerPauseLog);
    const int64_t nNow = GetTime();
    if (nNow - nLastCpuMinerPauseLogTime < 10)
        return;
    if (reason == nLastCpuMinerPauseLogReason &&
        nNow - nLastCpuMinerPauseLogTime < 60)
        return;
    nLastCpuMinerPauseLogReason = reason;
    nLastCpuMinerPauseLogTime = nNow;
    if (reason == CCPUMinerController::PAUSE_NONE)
        printf("CPUMiner: workers hashing\n");
    else
        printf("CPUMiner: workers paused (reason=%s)\n",
               CCPUMinerController::PauseReasonString(reason));
}
} // namespace

CCPUMinerController::CCPUMinerController(const WorkerFunction& worker,
                                         const ThreadFactory& threadFactory)
    : m_worker(worker ? worker : WorkerFunction(RunCPUMinerWorker)),
      m_threadFactory(threadFactory ? threadFactory : ThreadFactory(CreateCPUMinerThread)),
      m_state(STOPPED),
      m_stopRequested(true),
      m_shutdownRequested(false),
      m_workerFailed(false),
      m_startReleased(false),
      m_requestedThreads(0),
      m_activeThreads(0),
      m_sessionId(0),
      m_lastHashProgress(0),
      m_totalHashes(0)
{
    m_workerHashing.clear();
    m_workerPauseReason.clear();
}

void CCPUMinerController::ClearWorkerStatusLocked()
{
    m_workerHashing.clear();
    m_workerPauseReason.clear();
}

CCPUMinerController::~CCPUMinerController()
{
    Shutdown();
}

void CCPUMinerController::SetState(State state)
{
    m_state.store(state, std::memory_order_release);
    m_stateChanged.notify_all();
}

bool CCPUMinerController::Start(CWallet* pwallet, int nThreads, std::string& strError)
{
    if (!pwallet && sMinerFixedPayoutScript.empty())
    {
        strError = "CPU mining requires a wallet or -miningaddress";
        return false;
    }
    if (nThreads < 1)
    {
        strError = "CPU mining thread count must be >= 1";
        return false;
    }

    std::lock_guard<std::mutex> lifecycleLock(m_lifecycleMutex);
    if (m_shutdownRequested.load(std::memory_order_acquire))
    {
        strError = "CPU miner is shutting down";
        return false;
    }

    Status status = GetStatus();
    if (status.running && status.requestedThreads == nThreads &&
        status.activeThreads == nThreads && m_threads.size() == static_cast<size_t>(nThreads))
        return true;

    StopAndJoinLocked(STOPPED);

    uint64_t nSessionId;
    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        m_stopRequested.store(false, std::memory_order_release);
        m_workerFailed.store(false, std::memory_order_release);
        m_startReleased.store(false, std::memory_order_release);
        m_requestedThreads.store(nThreads, std::memory_order_release);
        // Stage 2: a new session starts with no worker reporting hashing.
        ClearWorkerStatusLocked();
        nSessionId = m_sessionId.fetch_add(1, std::memory_order_acq_rel) + 1;
    }
    SetState(STARTING);

    try
    {
        m_threads.reserve(nThreads);
        for (int i = 0; i < nThreads; ++i)
        {
            std::function<void()> function = std::bind(&CCPUMinerController::WorkerEntry,
                                                       this, pwallet,
                                                       static_cast<unsigned int>(i),
                                                       static_cast<unsigned int>(nThreads),
                                                       nSessionId);
            m_threads.push_back(m_threadFactory(function));
        }
    }
    catch (std::exception& e)
    {
        strError = std::string("Failed to create CPU mining thread: ") + e.what();
        StopAndJoinLocked(STOPPED);
        return false;
    }
    catch (...)
    {
        strError = "Failed to create CPU mining thread";
        StopAndJoinLocked(STOPPED);
        return false;
    }

    bool fStartupFailed;
    {
        std::unique_lock<std::mutex> stateLock(m_stateMutex);
        m_stateChanged.wait(stateLock, [this, nThreads]() {
            return m_activeThreads.load(std::memory_order_acquire) == nThreads ||
                   m_workerFailed.load(std::memory_order_acquire);
        });
        fStartupFailed = m_workerFailed.load(std::memory_order_acquire);
        if (!fStartupFailed)
        {
            m_startReleased.store(true, std::memory_order_release);
            SetState(RUNNING);
        }
    }

    if (fStartupFailed)
    {
        strError = "CPU mining worker failed during startup";
        StopAndJoinLocked(STOPPED);
        return false;
    }

    m_stateChanged.notify_all();
    return true;
}

void CCPUMinerController::StopAndJoinLocked(State finalState)
{
    if (!m_threads.empty() || m_activeThreads.load(std::memory_order_acquire) > 0)
        SetState(finalState == SHUTTING_DOWN ? SHUTTING_DOWN : STOPPING);

    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        m_stopRequested.store(true, std::memory_order_release);
        m_startReleased.store(true, std::memory_order_release);
    }
    m_stopChanged.notify_all();
    m_stateChanged.notify_all();

    for (std::thread& thread : m_threads)
    {
        if (thread.joinable())
            thread.join();
    }
    m_threads.clear();

    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        m_activeThreads.store(0, std::memory_order_release);
        m_requestedThreads.store(0, std::memory_order_release);
        m_workerFailed.store(false, std::memory_order_release);
        // Stage 2: no worker may keep reporting hashing after the join.
        ClearWorkerStatusLocked();
    }
    SetState(finalState);
}

void CCPUMinerController::Stop()
{
    std::lock_guard<std::mutex> lifecycleLock(m_lifecycleMutex);
    StopAndJoinLocked(m_shutdownRequested.load(std::memory_order_acquire)
                          ? SHUTTING_DOWN : STOPPED);
}

void CCPUMinerController::Shutdown()
{
    std::lock_guard<std::mutex> lifecycleLock(m_lifecycleMutex);
    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        m_shutdownRequested.store(true, std::memory_order_release);
    }
    StopAndJoinLocked(SHUTTING_DOWN);
}

void CCPUMinerController::NoteHashing(unsigned int nWorkerId,
                                       unsigned long long nHashes)
{
    bool fWasHashing = false;
    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        // The per-worker arrays are sized to the ACTUAL worker count; a stale
        // worker id from a previous, larger session is ignored instead of
        // indexing out of range.
        if (nWorkerId < m_workerHashing.size())
        {
            fWasHashing = m_workerHashing[nWorkerId] != 0;
            m_workerHashing[nWorkerId] = 1;
            m_workerPauseReason[nWorkerId] = CCPUMinerController::PAUSE_NONE;
        }
    }
    // Monotonic aggregates stay lock-free: they are counters, not snapshots.
    m_lastHashProgress.store(GetTime(), std::memory_order_release);
    if (nHashes > 0)
        m_totalHashes.fetch_add(nHashes, std::memory_order_relaxed);
    // Called outside m_stateMutex: the transition log takes its own leaf lock.
    if (!fWasHashing)
        LogCPUMinerPauseTransition(CCPUMinerController::PAUSE_NONE);
}

void CCPUMinerController::NotePaused(unsigned int nWorkerId, int reason)
{
    bool fChanged = false;
    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        if (nWorkerId < m_workerPauseReason.size())
        {
            fChanged = reason != m_workerPauseReason[nWorkerId];
            m_workerPauseReason[nWorkerId] = reason;
            m_workerHashing[nWorkerId] = 0;
        }
    }
    if (fChanged)
        LogCPUMinerPauseTransition(reason);
}

CCPUMinerController::Status CCPUMinerController::GetStatus() const
{
    std::lock_guard<std::mutex> stateLock(m_stateMutex);
    Status status;
    status.state = static_cast<State>(m_state.load(std::memory_order_acquire));
    status.activeThreads = m_activeThreads.load(std::memory_order_acquire);
    status.requestedThreads = m_requestedThreads.load(std::memory_order_acquire);
    status.shutdown = m_shutdownRequested.load(std::memory_order_acquire);
    status.stopping = status.state == STOPPING || status.state == SHUTTING_DOWN;
    status.running = status.state == RUNNING && status.activeThreads > 0 &&
                     !status.shutdown &&
                     !m_stopRequested.load(std::memory_order_acquire);
    status.sessionId = m_sessionId.load(std::memory_order_acquire);
    // Stage 2 aggregate: hashing true iff at least one worker reports hashing;
    // pauseReason is NONE while any worker is hashing, otherwise the reason of
    // the first non-hashing worker that reported one. Reading both arrays under
    // m_stateMutex gives an untorn snapshot.
    int nHashingWorkers = 0;
    int nAggPauseReason = CCPUMinerController::PAUSE_NONE;
    for (size_t i = 0; i < m_workerHashing.size(); ++i)
    {
        if (m_workerHashing[i] != 0)
            ++nHashingWorkers;
    }
    if (nHashingWorkers == 0)
    {
        for (size_t i = 0; i < m_workerPauseReason.size(); ++i)
        {
            if (m_workerPauseReason[i] != CCPUMinerController::PAUSE_NONE)
            {
                nAggPauseReason = m_workerPauseReason[i];
                break;
            }
        }
    }
    status.hashingWorkers = nHashingWorkers;
    status.hashing = nHashingWorkers > 0 && status.running;
    status.pauseReason = status.hashing ? CCPUMinerController::PAUSE_NONE
                                        : nAggPauseReason;
    status.lastHashProgress = m_lastHashProgress.load(std::memory_order_acquire);
    status.totalHashes = m_totalHashes.load(std::memory_order_acquire);
    return status;
}

bool CCPUMinerController::ShouldStop(uint64_t nSessionId) const
{
    return m_stopRequested.load(std::memory_order_acquire) ||
           m_shutdownRequested.load(std::memory_order_acquire) ||
           m_sessionId.load(std::memory_order_acquire) != nSessionId;
}

bool CCPUMinerController::WaitForStop(uint64_t nSessionId, int nMilliseconds)
{
    if (ShouldStop(nSessionId))
        return true;
    std::unique_lock<std::mutex> stateLock(m_stateMutex);
    m_stopChanged.wait_for(stateLock, std::chrono::milliseconds(nMilliseconds),
                           [this, nSessionId]() { return ShouldStop(nSessionId); });
    return ShouldStop(nSessionId);
}

void CCPUMinerController::WorkerEntry(CWallet* pwallet, unsigned int nWorkerId,
                                      unsigned int nThreads, uint64_t nSessionId)
{
    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        m_activeThreads.fetch_add(1, std::memory_order_acq_rel);
    }
    m_stateChanged.notify_all();

    try
    {
        std::unique_lock<std::mutex> stateLock(m_stateMutex);
        m_stateChanged.wait(stateLock, [this, nSessionId]() {
            return m_startReleased.load(std::memory_order_acquire) || ShouldStop(nSessionId);
        });
        stateLock.unlock();

        if (!ShouldStop(nSessionId))
            m_worker(*this, pwallet, nWorkerId, nThreads, nSessionId);

        if (!ShouldStop(nSessionId))
            MarkWorkerFailed();
    }
    catch (std::exception& e)
    {
        MarkWorkerFailed();
        PrintException(&e, "CPUMiner worker");
    }
    catch (...)
    {
        MarkWorkerFailed();
        PrintException(NULL, "CPUMiner worker");
    }

    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        m_activeThreads.fetch_sub(1, std::memory_order_acq_rel);
    }
    m_stopChanged.notify_all();
    m_stateChanged.notify_all();
}

void CCPUMinerController::MarkWorkerFailed()
{
    {
        std::lock_guard<std::mutex> stateLock(m_stateMutex);
        m_workerFailed.store(true, std::memory_order_release);
        m_stopRequested.store(true, std::memory_order_release);
        if (!m_shutdownRequested.load(std::memory_order_acquire))
            m_state.store(STOPPING, std::memory_order_release);
    }
    m_stopChanged.notify_all();
    m_stateChanged.notify_all();
}

CCPUMinerController& GetCPUMinerController()
{
    static CCPUMinerController controller;
    return controller;
}

// ---------------------------------------------------------------------------
// CPU capacity + the single clamping/output rule (see miner.h).
// ---------------------------------------------------------------------------

// cgroup v2 CPU bandwidth quota for this process, expressed as a number of
// logical CPUs. Returns 0 when there is no quota or it cannot be read.
static int CgroupV2CpuQuotaCount()
{
#ifdef __linux__
    FILE* fc = fopen("/proc/self/cgroup", "r");
    if (fc == NULL)
        return 0;
    std::string strRelPath;
    char line[512];
    while (fgets(line, sizeof(line), fc) != NULL)
    {
        const std::string s(line);
        if (s.compare(0, 3, "0::") == 0)
        {
            strRelPath = s.substr(3);
            while (!strRelPath.empty() &&
                   (strRelPath[strRelPath.size() - 1] == '\n' || strRelPath[strRelPath.size() - 1] == '\r'))
                strRelPath.erase(strRelPath.size() - 1);
            break;
        }
    }
    fclose(fc);
    if (strRelPath.empty())
        return 0;

    std::string strFile = "/sys/fs/cgroup" + strRelPath;
    if (strFile[strFile.size() - 1] != '/')
        strFile += "/";
    strFile += "cpu.max";

    FILE* fq = fopen(strFile.c_str(), "r");
    if (fq == NULL)
        return 0;
    char quota[64] = {0};
    long long period = 0;
    const int nRead = fscanf(fq, "%63s %lld", quota, &period);
    fclose(fq);
    if (nRead != 2 || period <= 0 || std::string(quota) == "max")
        return 0;
    long long nQuota = 0;
    try { nQuota = boost::lexical_cast<long long>(quota); }
    catch (...) { return 0; }
    if (nQuota <= 0)
        return 0;
    // A 150% quota on a 100 ms period is 2 logical CPUs' worth of runtime.
    const long long nCpus = (nQuota + period - 1) / period;
    return (nCpus < 1) ? 1 : (int)std::min<long long>(nCpus, 1024);
#else
    return 0;
#endif
}

int AvailableLogicalCPUs(bool* pFallback)
{
    if (pFallback) *pFallback = false;

    int nAffinity = 0;
#ifdef __linux__
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) == 0)
        nAffinity = CPU_COUNT(&set);
#endif

    // Distinguish "affinity succeeded and says ZERO CPUs" (an explicit bar:
    // cpuset/affinity forbids this process from running) from "detection
    // unavailable" (fallback). The former must never start a single thread.
    bool fAffinityKnown = (nAffinity > 0);
#ifdef __linux__
    {
        cpu_set_t probe;
        CPU_ZERO(&probe);
        if (sched_getaffinity(0, sizeof(probe), &probe) == 0)
            fAffinityKnown = true;   // known even when CPU_COUNT == 0 (barred)
    }
#endif
    if (fAffinityKnown && nAffinity == 0)
        return 0;

    int nAvailable = nAffinity;
    if (nAvailable <= 0)
    {
        // Detection unavailable: documented safe fallback to the hardware
        // count. Never guesses HIGHER than what the kernel reports.
        const unsigned int nHw = std::thread::hardware_concurrency();
        nAvailable = (int)nHw;
        if (pFallback) *pFallback = true;
        if (nAvailable < 1)
            return 0;   // nothing usable could be determined -> run nothing
    }

    // Never let a CPU *quota* raise the count above the affinity/cpuset mask:
    // only reduce. This also means a later affinity narrowing is respected on
    // the next call, so threads can never be added beyond what is allowed.
    const int nQuota = CgroupV2CpuQuotaCount();
    if (nQuota > 0 && nQuota < nAvailable)
        nAvailable = nQuota;

    return (nAvailable < 1) ? 0 : nAvailable;
}

int ClampCPUMiningThreads(int nRequested, int nAvailable, bool* pClamped)
{
    if (pClamped) *pClamped = false;
    // No CPU capacity at all (empty affinity mask / explicit cpuset exclusion /
    // capacity undeterminable) => ZERO workers. Never run a single thread
    // against an explicit no-CPU instruction.
    if (nAvailable < 1 || nRequested < 1)
    {
        if (pClamped && nRequested != 0)
            *pClamped = true;
        return 0;
    }
    // The machine's usable CPU count is the ONLY ceiling: a 64-CPU host asked
    // for 64 gets 64.
    const int nEffective = (nRequested < nAvailable) ? nRequested : nAvailable;
    if (pClamped && nEffective != nRequested)
        *pClamped = true;
    return nEffective;
}

GenConfigParseResult ParseGenConfigValue(const std::string& strRaw, bool fPresent,
                                         int* pnThreads, std::string* pstrError)
{
    if (pnThreads) *pnThreads = 0;
    if (pstrError) pstrError->clear();
    if (!fPresent)
        return GEN_CONFIG_ABSENT;

    // Trim surrounding whitespace only; anything else must be a bare integer.
    std::string s = strRaw;
    const char* ws = " \t\r\n";
    const size_t nFirst = s.find_first_not_of(ws);
    if (nFirst == std::string::npos)
        return GEN_CONFIG_ABSENT;              // "gen=" (empty) = not configured
    s = s.substr(nFirst, s.find_last_not_of(ws) - nFirst + 1);

    // Reject signs other than a leading '-' (handled as invalid below), any
    // non-digit, trailing junk, and overflow; no partial parses, no defaults.
    size_t i = 0;
    bool fNegative = false;
    if (s[0] == '-')
    {
        fNegative = true;
        i = 1;
    }
    if (i >= s.size())
    {
        if (pstrError) *pstrError = "gen= value is not an integer";
        return GEN_CONFIG_INVALID;
    }
    long long nValue = 0;
    for (; i < s.size(); ++i)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            if (pstrError) *pstrError = strprintf("gen= value '%s' is not an integer", strRaw.c_str());
            return GEN_CONFIG_INVALID;
        }
        nValue = nValue * 10 + (s[i] - '0');
        if (nValue > 1000000)
        {
            if (pstrError) *pstrError = strprintf("gen= value '%s' is out of range", strRaw.c_str());
            return GEN_CONFIG_INVALID;
        }
    }
    if (fNegative)
        nValue = -nValue;

    if (nValue == 0)
        return GEN_CONFIG_DISABLED;
    if (nValue < 0)
    {
        if (pstrError) *pstrError = strprintf("gen= value '%s' is negative (use 0 to disable)", strRaw.c_str());
        return GEN_CONFIG_INVALID;
    }
    if (pnThreads) *pnThreads = (int)nValue;
    return GEN_CONFIG_ENABLED;
}

CPUMiningApplyResult ApplyCPUMiningRequest(CWallet* pwallet, bool fEnable, int nRequestedThreads)
{
    CPUMiningApplyResult r;
    r.availableCPUs = AvailableLogicalCPUs();

    if (!fEnable)
    {
        GetCPUMinerController().Stop();
        const CCPUMinerController::Status st = GetCPUMinerController().GetStatus();
        r.ok = true;
        r.mining = st.running;
        r.requestedThreads = 0;
        r.effectiveThreads = st.activeThreads;
        return r;
    }

    if (r.availableCPUs < 1)
    {
        r.error = "no usable CPU capacity: the process is barred from every CPU "
                  "(affinity/cpuset) or the available capacity cannot be determined";
        return r;
    }

    if (pwallet == NULL && sMinerFixedPayoutScript.empty())
    {
        r.error = "CPU mining requires a loaded wallet or -miningaddress";
        return r;
    }

    // -1 keeps the long-standing setgenerate meaning: "all available CPUs".
    const int nRequested = (nRequestedThreads == -1) ? r.availableCPUs : nRequestedThreads;
    if (nRequested < 1)
    {
        r.error = strprintf("threads=%d is invalid; use a positive integer (or -1 for all CPUs)", nRequestedThreads);
        return r;
    }

    bool fClamped = false;
    const int nEffective = ClampCPUMiningThreads(nRequested, r.availableCPUs, &fClamped);
    r.requestedThreads = nRequested;
    r.clamped = fClamped;
    if (fClamped)
    {
        r.warning = strprintf("requested %d mining threads, clamped to %d "
                              "(available logical CPUs=%d)",
                              nRequested, nEffective, r.availableCPUs);
    }

    std::string strError;
    if (!GetCPUMinerController().Start(pwallet, nEffective, strError))
    {
        r.error = strError.empty() ? "CPU mining start failed" : strError;
        return r;
    }

    const CCPUMinerController::Status st = GetCPUMinerController().GetStatus();
    r.ok = true;
    r.mining = st.running;
    r.effectiveThreads = st.activeThreads;
    return r;
}

void ShutdownCPUMining()
{
    GetCPUMinerController().Shutdown();
}
