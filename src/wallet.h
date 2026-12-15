// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#ifndef BITCOIN_WALLET_H
#define BITCOIN_WALLET_H

#include <string>
#include <vector>

#include <stdlib.h>


#include "main.h"
#include "blockindex_active_chain_reader.h"
#include "cold_hot_seam.h"
#include "blockindex_authoritative_startup.h"

// Caller holds cs_main. Resolves a staking source with current active-chain
// authority and verifies the cold/hot seam when a cold snapshot is used.
ColdHotSeamResult GetStakingSourceAuthority(const uint256& hashBlock,
                                            ColdHotSeamSnapshot* out,
                                            std::string* error);

// Caller holds cs_main.  Resolves the usable disk coordinates for a staking
// source block, checking authority first then the ephemeral materialization
// overlay.  Falls back to immutable cold-snapshot coordinates when no overlay
// entry exists.  Returns COLD_HOT_SEAM_OK on successful resolution; sets
// *availableOut=true and fills nFileOut/nBlockPosOut only when readable
// positive coordinates are found.
ColdHotSeamResult GetStakingSourceDiskPositionR(const CWallet& wallet,
    const uint256& hashBlock, unsigned int* nFileOut,
    unsigned int* nBlockPosOut, bool* availableOut);

// core V2-COMPAT: block time of a staking coin's source block.
// Caller holds cs_main. Legacy mapBlockIndex is the cheap first answer; when the
// block is not resident there (normal under BY_VALUE_AUTHORITATIVE) the time is
// resolved through GetStakingSourceAuthority (V2 by value). Returns false ONLY
// when neither source can answer - the single condition for failing closed.
bool ResolveStakeSourceBlockTime(const uint256& hashBlock, int64_t* outTime);

// core V2-COMPAT diagnostics (observability only, never a decision input).
struct StakeAgeDiagnostics
{
    uint64_t resolved_by_authority;
    uint64_t unresolved;
};
StakeAgeDiagnostics GetStakeAgeDiagnostics();
#include "key.h"
#include "silentpayments.h"
#include "keystore.h"
#include "script.h"
#include "ui_interface.h"
#include "util.h"
#include "walletdb.h"
#include "stealth.h"
#include "stealth_crypter.h"
#include "bloom.h"

extern bool fWalletUnlockStakingOnly;
extern bool fConfChange;
class CAccountingEntry;
class CWalletTx;
class CReserveKey;
class COutput;
class CCoinControl;
class CScript;

typedef std::map<CKeyID, CStealthKeyMetadata> StealthKeyMetaMap;
typedef std::map<std::string, std::string> mapValue_t;
typedef std::map<uint256, CWalletTx> WalletTxMap;

/** (client) version numbers for particular wallet features */
enum WalletFeature
{
    FEATURE_BASE = 10500, // the earliest version new wallets supports (only useful for getinfo's clientversion output)

    FEATURE_WALLETCRYPT = 40000, // wallet encryption
    FEATURE_COMPRPUBKEY = 60000, // compressed public keys

    FEATURE_LATEST = 60000
};

enum AvailableCoinsType
{
    ALL_COINS = 1,
    ONLY_DENOMINATED = 2,
    ONLY_NONDENOMINATED = 3,
    ONLY_NONDENOMINATED_NOTMN = 4 // ONLY_NONDENOMINATED and not 25000 INN at the same time
};

struct COutputEntry
{
    CTxDestination destination;
    int64_t amount;
    int vout;
};

/** Address book data */
class CAddressBookData
{
public:
    std::string name;
    std::string purpose;

    CAddressBookData()
    {
        purpose = "unknown";
    }

    typedef std::map<std::string, std::string> StringMap;
    StringMap destdata;
};

/** A key pool entry */
class CKeyPool
{
public:
    int64_t nTime;
    CPubKey vchPubKey;

    CKeyPool()
    {
        nTime = GetTime();
    }

    CKeyPool(const CPubKey& vchPubKeyIn)
    {
        nTime = GetTime();
        vchPubKey = vchPubKeyIn;
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(nTime);
        READWRITE(vchPubKey);
    )
};

struct StakingMaterializationInfo
{
    bool available;
    bool pending;
    unsigned int nFile;
    unsigned int nBlockPos;
    int64_t nLastRequest;
    uint32_t nRequestCount;
    uint64_t nAccessSequence;

    StakingMaterializationInfo()
        : available(false), pending(false), nFile(0), nBlockPos(0),
          nLastRequest(0), nRequestCount(0), nAccessSequence(0) {}
};

struct SPVUtxo
{
    uint256 txhash;         // tx hash
    uint32_t n;             // Output index
    int64_t nValue;         // Output value
    int nHeight;            // Block height containing this UTXO
    uint256 hashBlock;      // Block hash containing this UTXO
    uint256 hashMerkleRoot; // Merkle root from block header for verification
    std::vector<uint256> vMerkleBranch;  // Merkle proof for tx inclusion
    int nTxIndex;           // tx index in block for merkle verification
    bool fHaveBlock;        // Whether we have the full block cached
    bool fSpent;            // Whether this UTXO has been spent
    bool fVerified;         // Whether merkle proof has been verified
    int64_t nTime;          // Time of the tx
    int64_t nLastBlockRequest; // Last time we requested this block (rate limiting)
    CScript scriptPubKey;   // The scriptPubKey for this output

    SPVUtxo() : n(0), nValue(0), nHeight(0), nTxIndex(0), fHaveBlock(false),
                fSpent(false), fVerified(false), nTime(0), nLastBlockRequest(0) {}

    SPVUtxo(const uint256& txhashIn, uint32_t nIn, int64_t nValueIn,
            int nHeightIn, const uint256& hashBlockIn, int64_t nTimeIn,
            const CScript& scriptIn)
        : txhash(txhashIn), n(nIn), nValue(nValueIn), nHeight(nHeightIn),
          hashBlock(hashBlockIn), nTxIndex(0), fHaveBlock(false), fSpent(false),
          fVerified(false), nTime(nTimeIn), nLastBlockRequest(0),
          scriptPubKey(scriptIn) {}

    bool VerifyMerkleProof() const
    {
        if (vMerkleBranch.empty())
            return false;
        uint256 hashCheck = txhash;
        int nIndex = nTxIndex;
        for (const uint256& hash : vMerkleBranch)
        {
            if (nIndex & 1)
                hashCheck = Hash(BEGIN(hash), END(hash), BEGIN(hashCheck), END(hashCheck));
            else
                hashCheck = Hash(BEGIN(hashCheck), END(hashCheck), BEGIN(hash), END(hash));
            nIndex >>= 1;
        }
        return hashCheck == hashMerkleRoot;
    }
};

// Byte source for coin selection. Coin selection never uses the RNG for anything consensus-,
// key- or signature-related; those paths keep calling GetRandInt. Tests pass their own source
// explicitly through SelectCoinsMinConf's last parameter -- there is deliberately no global
// hook, so production code has no writable pointer that could substitute the wallet's RNG.
typedef void (*CoinSelectionRandBytesFn)(unsigned char* buf, int num);

// Test/tool entry: runs the subset sampler over synthetic values with an explicit byte source,
// exercising exactly the code CWallet::SelectCoinsMinConf runs. Not used by production.
void selectcoins_test_RunSampler(const std::vector<int64_t>& vValues, int64_t nTargetValue,
                                 int iterations, CoinSelectionRandBytesFn randbytes,
                                 std::vector<char>& vfBest, int64_t& nBest);

// Test/tool entry: draws nMax-range integers from the same buffered source the wallet uses, so
// the uniformity and buffer-boundary behaviour of NextInt can be checked directly.
void selectcoins_test_DrawInts(CoinSelectionRandBytesFn randbytes, int nMax, int nCount,
                               std::vector<int>& vOut);

/** A CWallet is an extension of a keystore, which also maintains a set of transactions and balances,
 * and provides the ability to create new transactions.
 */
class CWallet : public CCryptoKeyStore
{
private:
    bool SelectCoinsForStaking(int64_t nTargetValue, unsigned int nSpendTime, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;
    bool SelectCoinsForStakingSPV(std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet) const;
    bool SelectCoins(int64_t nTargetValue, unsigned int nSpendTime, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl *coinControl=NULL) const;
    // Same selection over an ALREADY BUILT candidate pool. CreateTransaction
    // builds the pool once and reuses it across fee-retry iterations instead of
    // re-walking the whole wallet (and re-resolving every tx's block index
    // record) on each attempt.
    bool SelectCoinsFromPool(int64_t nTargetValue, unsigned int nSpendTime, const std::vector<COutput>& vCoins, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl *coinControl) const;
    // bool SelectCoins(CAmount nTargetValue, unsigned int nSpendTime, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl *coinControl = NULL) const;
    CWalletDB *pwalletdbEncryption;

    // the current wallet version: clients below this version are not able to load the wallet
    int nWalletVersion;

    // the maximum wallet format version: memory-only variable that specifies to what version this wallet may be upgraded
    int nWalletMaxVersion;

    int64_t nNextResend;
    int64_t nLastResend;

public:
    /// Main wallet lock.
    /// This lock protects all the fields added by CWallet
    ///   except for:
    ///      fFileBacked (immutable after instantiation)
    ///      strWalletFile (immutable after instantiation)
    mutable CCriticalSection cs_wallet;
    //public for names
    bool SelectCoins2(int64_t nTargetValue, unsigned int nSpendTime, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, const CCoinControl *coinControl=NULL) const;
	//CollateralNodes
	bool SelectCoinsCollateralN(int64_t nValueMin, int64_t nValueMax, std::vector<CTxIn>& setCoinsRet, int64_t& nValueRet, int nCollateralNRoundsMin, int nCollateralNRoundsMax) const;
    bool SelectCoinsByDenominations(int nDenom, int64_t nValueMin, int64_t nValueMax, std::vector<CTxIn>& setCoinsRet, std::vector<COutput>& vCoins, int64_t& nValueRet, int nCollateralNRoundsMin, int nCollateralNRoundsMax);
    bool SelectCoinsDarkDenominated(int64_t nTargetValue, std::vector<CTxIn>& setCoinsRet, int64_t& nValueRet) const;
    bool SelectCoinsCollateralnode(CTxIn& vin, int64_t& nValueRet, CScript& pubScript) const;
    bool HasCollateralInputs() const;
    bool IsCollateralAmount(int64_t nInputAmount) const;
    int  CountInputsWithAmount(int64_t nInputAmount);

	bool SelectCoinsCollateral(std::vector<CTxIn>& setCoinsRet, int64_t& nValueRet) const ;
    bool SelectCoinsWithoutDenomination(int64_t nTargetValue, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;

	std::string Denominate();

    bool fFileBacked;
    std::string strWalletFile;

    std::set<int64_t> setKeyPool;
    std::map<CKeyID, CKeyMetadata> mapKeyMetadata;

    std::set<CStealthAddress> stealthAddresses;
    StealthKeyMetaMap mapStealthKeyMeta;
    uint32_t nStealth, nFoundStealth; // for reporting, zero before use


    std::vector<CSilentPaymentKey> vSilentPaymentKeys;
    bool AddSilentPaymentKey(CSilentPaymentKey&& key);
    mutable CCriticalSection cs_silentpayments;
    bool HaveSilentPaymentKeys() const { LOCK(cs_silentpayments); return !vSilentPaymentKeys.empty(); }
    bool GenerateNewSilentPaymentKey(CSilentPaymentAddress& addrOut);
    void ScanBlockForSilentPayments(const CBlock& block, int nHeight);

    typedef std::map<unsigned int, CMasterKey> MasterKeyMap;
    MasterKeyMap mapMasterKeys;
    unsigned int nMasterKeyMaxID;

	std::map<std::string, CAdrenalineNodeConfig> mapMyAdrenalineNodes;
    bool AddAdrenalineNodeConfig(CAdrenalineNodeConfig nodeConfig);

    CWallet()
    {
        SetNull();
    }
    CWallet(std::string strWalletFileIn)
    {
        SetNull();

        strWalletFile = strWalletFileIn;
        fFileBacked = true;
    }
    void SetNull()
    {
        nWalletVersion = FEATURE_BASE;
        nWalletMaxVersion = FEATURE_BASE;
        fFileBacked = false;
        nMasterKeyMaxID = 0;
        pwalletdbEncryption = NULL;
        nOrderPosNext = 0;
        nTimeFirstKey = 0;
        nStakingMaterializationSequence = 0;
        fWalletDegraded = false;
        strWalletDegradedReason.clear();
        vWalletDegradedTxids.clear();
        nWalletSkippedTxRecords = 0;
        nWalletSkippedAddrRecords = 0;
        nWalletUnreadableVectorLimit = 0;
        vWalletReadFailureSamples.clear();
    }

    // Wallet load integrity. Set when the load reported unreadable records; while
    // set, wallet aggregates must not be presented as if the wallet were healthy.
    bool fWalletDegraded;
    std::string strWalletDegradedReason;
    std::vector<uint256> vWalletDegradedTxids;
    // "skipped" = record unreadable during load (absent from the in-memory wallet),
    // "unbound" = vWalletDegradedTxids (parsed but not bound to this wallet).
    // These are different failures and are reported separately.
    unsigned int nWalletSkippedTxRecords;
    unsigned int nWalletSkippedAddrRecords;
    unsigned int nWalletUnreadableVectorLimit;
    std::vector<std::string> vWalletReadFailureSamples;

    bool IsWalletDegraded() const { return fWalletDegraded; }

    std::map<uint256, CWalletTx> mapWallet;
	std::vector<uint256> vMintingWalletUpdated;
    int64_t nOrderPosNext;
    std::map<uint256, int> mapRequestCount;

    std::map<COutPoint, SPVUtxo> mapSPVUtxos;
    // Bounded, ephemeral MATERIALIZATION facts keyed by stable logical block
    // hash. This state never supplies chain authority, depth, maturity, or seam
    // validity; cs_spvutxos protects it and mapSPVUtxos.
    std::map<uint256, StakingMaterializationInfo> mapStakingMaterializations;
    uint64_t nStakingMaterializationSequence;
    mutable CCriticalSection cs_spvutxos;

    //Innova Name DB
    std::vector<uint256> vWalletUpdated;
    std::vector<uint256> vCheckNewNames;

    std::map<CTxDestination, std::string> mapAddressBook;

    CPubKey vchDefaultKey;
    int64_t nTimeFirstKey;

    const CWalletTx* GetWalletTx(const uint256& hash) const;

	  std::set<COutPoint> setLockedCoins;

    // check whether we are allowed to upgrade (or already support) to the named feature
    bool CanSupportFeature(enum WalletFeature wf) { AssertLockHeld(cs_wallet); return nWalletMaxVersion >= wf; }

    bool AvailableCoinsForStaking(std::vector<COutput>& vCoins, unsigned int nSpendTime) const;
    void AvailableCoins(std::vector<COutput>& vCoins, bool fOnlyConfirmed=true, const CCoinControl *coinControl = NULL) const;
    // Diagnostics: number of AvailableCoins passes performed by this process
    // (one per CreateTransaction call; used by fee_retry_pool_tests).
    static int64_t GetAvailableCoinsCallCount();
    static void ResetAvailableCoinsCallCount();

    bool CreateColdStakeDelegation(const CKeyID& stakerKeyID, const CKeyID& ownerKeyID,
                                   int64_t nValue, CWalletTx& wtxNew, std::string& strError);
    int64_t GetColdStakingBalance() const;
    bool NeedsStakingPreparation() const;

    // Caller holds cs_main. Returns false without cache mutation on invalid
    // merkle proof or any non-OK current source authority.
    bool UpdateSPVUtxo(const COutPoint& outpoint, const SPVUtxo& utxo);
    void RemoveSPVUtxo(const COutPoint& outpoint);
    void MarkSPVUtxoSpent(const COutPoint& outpoint);
    void AvailableCoinsForStakingSPV(std::vector<COutPoint>& vCoins) const;
    bool RequestBlockForStaking(const uint256& hashBlock, bool fWait = false);
    void MarkSPVBlockAvailable(const uint256& hashBlock);
    void PublishStakingMaterialization(const uint256& hashBlock,
                                       unsigned int nFile,
                                       unsigned int nBlockPos);
    bool GetStakingMaterialization(const uint256& hashBlock,
                                   StakingMaterializationInfo* out) const;
    bool MarkStakingMaterializationRequested(const uint256& hashBlock,
                                              int64_t nNow);
    void InvalidateStakingMaterialization(const uint256& hashBlock);
    bool IsStakingMaterializationPending(const uint256& hashBlock) const;
    size_t GetStakingMaterializationCount() const;
    void ClearStakingMaterializations();
    void PopulateSPVUtxosFromWallet();
    void PruneSPVUtxos();
    bool IsSPVUtxoSpent(const COutPoint& outpoint) const;
    size_t GetSPVUtxoCount() const { LOCK(cs_spvutxos); return mapSPVUtxos.size(); }
    bool SaveSPVUtxoCache();
    bool LoadSPVUtxoCache();
    //void AvailableCoins(std::vector<COutput>& vCoins, bool fOnlyConfirmed=true, const CCoinControl *coinControl=NULL) const;
    void AvailableCoinsMN(std::vector<COutput>& vCoins, bool fOnlyConfirmed=true, bool fOnlyUnlocked=true, const CCoinControl *coinControl = NULL, AvailableCoinsType coin_type=ALL_COINS) const;
    // randBytes is NULL in production (the selection then uses GetRandBytes); tests pass a
    // deterministic source so the shuffle and the sampler can be reproduced exactly.
    bool SelectCoinsMinConf(int64_t nTargetValue, unsigned int nSpendTime, int nConfMine, int nConfTheirs, std::vector<COutput> vCoins, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet, std::map<const CWalletTx*, bool>* pIsFromMeCache = NULL, CoinSelectionRandBytesFn randBytes = NULL) const;
    //bool SelectCoinsMinConf2(int64_t nTargetValue, unsigned int nSpendTime, int nConfMine, int nConfTheirs, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;
    bool SelectCoinsMinConfByCoinAge(int64_t nTargetValue, unsigned int nSpendTime, int nConfMine, int nConfTheirs, std::vector<COutput> vCoins, std::set<std::pair<const CWalletTx*,unsigned int> >& setCoinsRet, int64_t& nValueRet) const;
    bool IsSpent(const uint256& hash, unsigned int n) const;

    bool IsLockedCoin(uint256 hash, unsigned int n) const;
    void LockCoin(COutPoint& output);
    void UnlockCoin(COutPoint& output);
    size_t UnlockReservedCoins(CWalletTx& wtx);
    void UnlockAllCoins();
    void ListLockedCoins(std::vector<COutPoint>& vOutpts);
    CAmount GetTotalValue(std::vector<CTxIn> vCoins);

    // keystore implementation
    // Generate a new key
    CPubKey GenerateNewKey();
    // Adds a key to the store, and saves it to disk.
    bool AddKeyPubKey(const CKey& key, const CPubKey &pubkey);

    bool AddKeyInDBTxn(CWalletDB* pdb, const CKey& key);
    // Adds a key to the store, without saving it to disk (used by LoadWallet)
    bool LoadKey(const CKey& key, const CPubKey &pubkey) { return CCryptoKeyStore::AddKeyPubKey(key, pubkey); }
    // Load metadata (used by LoadWallet)
    bool LoadKeyMetadata(const CPubKey &pubkey, const CKeyMetadata &metadata);

    bool LoadMinVersion(int nVersion) { AssertLockHeld(cs_wallet); nWalletVersion = nVersion; nWalletMaxVersion = std::max(nWalletMaxVersion, nVersion); return true; }

    // Adds an encrypted key to the store, and saves it to disk.
    bool AddCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret);
    // Adds an encrypted key to the store, without saving it to disk (used by LoadWallet)
    bool LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret);
    bool AddCScript(const CScript& redeemScript);
    bool LoadCScript(const CScript& redeemScript);

    //! Adds a destination data tuple to the store, and saves it to disk
    bool AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Erases a destination data tuple in the store and on disk
    bool EraseDestData(const CTxDestination &dest, const std::string &key);
    //! Adds a destination data tuple to the store, without saving it to disk
    bool LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Look up a destination data tuple in the store, return true if found false otherwise
    bool GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const;

    // Adds a watch-only address to the store, and saves it to disk.
    bool AddWatchOnly(const CScript &dest);
    bool RemoveWatchOnly(const CScript &dest);
    // Adds a watch-only address to the store, without saving it to disk (used by LoadWallet)
    bool LoadWatchOnly(const CScript &dest);

    bool Lock();
    bool Unlock(const SecureString& strWalletPassphrase);
    bool ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase);
    bool EncryptWallet(const SecureString& strWalletPassphrase);

    void GetKeyBirthTimes(std::map<CKeyID, int64_t> &mapKeyBirth) const;


    /** Increment the next transaction order id
        @return next transaction order id
     */
    int64_t IncOrderPosNext(CWalletDB *pwalletdb = NULL);

    typedef std::pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef std::multimap<int64_t, TxPair > TxItems;

    /** Get the wallet's activity log
        @return multimap of ordered transactions and accounting entries
        @warning Returned pointers are *only* valid within the scope of passed acentries
     */
    TxItems OrderedTxItems(std::list<CAccountingEntry>& acentries, std::string strAccount = "", bool fShowCoinstake = true);

    void MarkDirty();
    // pwalletdbIn: share an already-open wallet DB handle across the add and
    // any record writes the caller does around it (see CWalletTx::WriteToDisk).
    // NULL opens/finalizes a private handle per call, as before.
    bool AddToWallet(const CWalletTx& wtxIn, CWalletDB* pwalletdbIn = NULL, bool* pfTxnStarted = NULL);
    bool AddToWalletIfInvolvingMe(const CTransaction& tx, const CBlock* pblock, bool fUpdate = false, bool fFindBlock = false);
    bool EraseFromWallet(uint256 hash);
    void WalletUpdateSpent(const CTransaction& prevout, bool fBlock = false, CWalletDB* pwalletdbIn = NULL);
    // By-value rescan (A.10.1k/D-prereq). Scans the active chain by HEIGHT from
    // `startHeight` to the reader's active height, reading each block by
    // nFile/nBlockPos WITHOUT the resident mapBlockIndex/pnext CBlockIndex graph.
    // Honors the same nTimeFirstKey (wallet birthday) early-continue as the legacy
    // path, unless fIgnoreBirthday is set (explicit full-historical rescan).
    // Returns the count of wallet-affecting transactions.
    // outComplete (optional) is set true only when the scan read every height up to the
    // authoritative active tip without unreadable blocks or lookup failures: a pass with
    // unreadable blocks is NOT a successful full rescan.
    int ScanForWalletTransactionsByValue(const BlockIndexActiveChainReader& reader,
                                         int32_t startHeight,
                                         bool fUpdate = false,
                                         bool fIgnoreBirthday = false,
                                         bool* outComplete = NULL,
                                         int32_t* outBlocksScanned = NULL);
    void ReacceptWalletTransactions();
    void ResendWalletTransactions(bool fForce = false);
    int64_t GetBalance() const;

    // Single-pass wallet aggregates. Each value is identical to the matching
    // individual getter (GetBalance/GetUnconfirmedBalance/GetImmatureBalance/
    // GetStake/GetNewMint) but all five are computed in ONE walk of mapWallet,
    // so the per-transaction block-index work (IsTrusted ->
    // GetDepthInMainChain -> LookupByHash -> TipStoreWindow::Get) is paid once
    // per transaction instead of once per aggregate. getinfo used to walk the
    // whole wallet six times per call.
    struct Aggregates
    {
        int64_t balance;      // == GetBalance()
        int64_t unconfirmed;  // == GetUnconfirmedBalance()
        int64_t immature;     // == GetImmatureBalance()
        int64_t stake;        // == GetStake()
        int64_t newmint;      // == GetNewMint()
        Aggregates() : balance(0), unconfirmed(0), immature(0), stake(0), newmint(0) {}
    };
    Aggregates GetAggregates() const;
    int64_t GetLockedBalance() const;
    int64_t GetUnlockedBalance() const;
    int64_t GetUnconfirmedBalance() const;
    int64_t GetImmatureBalance() const;

    int64_t GetWatchOnlyBalance() const;
    int64_t GetUnconfirmedWatchOnlyBalance() const;
    int64_t GetImmatureWatchOnlyBalance() const;

    CBloomFilter* CreateSPVBloomFilter(double nFPRate = 0.0001, unsigned int nFlags = 0) const;
    bool ProcessMerkleBlock(const CMerkleBlock& merkleBlock, std::vector<uint256>& vMatch);
    void RequestSPVTransactions(CNode* pnode, int nStartHeight = 0);

    int64_t GetStake() const;
    int64_t GetStakeAmount() const;
    int64_t GetNewMint() const;
    bool CreateTransaction(const std::vector<std::pair<CScript, int64_t> >& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, int32_t& nChangePos, const CCoinControl *coinControl=NULL, const CScript* scriptChange = NULL, std::string* strFailReason = NULL);
    bool CreateTransaction(CScript scriptPubKey, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, const CCoinControl *coinControl=NULL, const CScript* scriptChange = NULL);
    bool CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey);

    bool GetStakeWeight(const CKeyStore& keystore, uint64_t& nMinWeight, uint64_t& nMaxWeight, uint64_t& nWeight);
    bool CreateCoinStake(const CKeyStore& keystore, unsigned int nBits, int64_t nSearchInterval, int64_t nFees, CTransaction& txNew, CKey& key);

    std::string SendMoney(CScript scriptPubKey, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, bool fAskFee=false);
    std::string SendMoneyToDestination(const CTxDestination& address, int64_t nValue, std::string& sNarr, CWalletTx& wtxNew, bool fAskFee=false);

    bool NewStealthAddress(std::string& sError, std::string& sLabel, CStealthAddress& sxAddr);
    bool AddStealthAddress(CStealthAddress& sxAddr);
    bool UnlockStealthAddresses(const CKeyingMaterial& vMasterKeyIn);
    bool UpdateStealthAddress(std::string &addr, std::string &label, bool addIfNotExist);

    bool FindStealthTransactions(const CTransaction& tx, mapValue_t& mapNarr);

    bool CreateCollateralTransaction(CTransaction& txCollateral, std::string strReason);
    bool ConvertList(std::vector<CTxIn> vCoins, std::vector<int64_t>& vecAmounts);

    bool NewKeyPool();
    bool TopUpKeyPool(unsigned int nSize = 0);
    int64_t AddReserveKey(const CKeyPool& keypool);
    void ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool);
    void KeepKey(int64_t nIndex);
    void ReturnKey(int64_t nIndex);
    bool GetKeyFromPool(CPubKey &key, bool fAllowReuse=true);
    int64_t GetOldestKeyPoolTime();
    void GetAllReserveKeys(std::set<CKeyID>& setAddress) const;

    std::set< std::set<CTxDestination> > GetAddressGroupings();
    std::map<CTxDestination, int64_t> GetAddressBalances();

	  bool IsDenominated(const CTxIn &txin) const;

    bool IsDenominated(const CTransaction& tx) const
    {
        /*
            Return false if ANY inputs are non-denom
        */
        bool ret = true;
        BOOST_FOREACH(const CTxIn& txin, tx.vin)
        {
            if(!IsDenominated(txin)) {
                ret = false;
            }
        }
        return ret;
    }

    bool IsDenominatedAmount(int64_t nInputAmount) const;

    isminetype IsMine(const CTxIn& txin) const;
    int64_t GetDebit(const CTxIn& txin, const isminefilter& filter) const;
    isminetype IsMine(const CTxOut& txout) const
    {
        return ::IsMine(*this, txout.scriptPubKey);
    }
    int64_t GetCredit(const CTxOut& txout, const isminefilter& filter) const
    {
        if (!MoneyRange(txout.nValue))
            throw std::runtime_error("CWallet::GetCredit() : value out of range");
        return ((IsMine(txout) & filter) ? txout.nValue : 0);
    }
    bool IsChange(const CTxOut& txout) const;
    int64_t GetChange(const CTxOut& txout) const
    {
        if (!MoneyRange(txout.nValue))
            throw std::runtime_error("CWallet::GetChange() : value out of range");
        return (IsChange(txout) ? txout.nValue : 0);
    }
    bool IsMine(const CTransaction& tx) const
    {
        BOOST_FOREACH(const CTxOut& txout, tx.vout)
            if (IsMine(txout) && txout.nValue >= nMinimumInputValue)
                return true;
        return false;
    }
    bool IsFromMe(const CTransaction& tx) const
    {
        return (GetDebit(tx, ISMINE_ALL) > 0);
    }
    int64_t GetDebit(const CTransaction& tx, const isminefilter& filter) const
    {
        int64_t nDebit = 0;
        BOOST_FOREACH(const CTxIn& txin, tx.vin)
        {
            nDebit += GetDebit(txin, filter);
            if (!MoneyRange(nDebit))
                throw std::runtime_error("CWallet::GetDebit() : value out of range");
        }
        return nDebit;
    }
    int64_t GetCredit(const CTransaction& tx, const isminefilter& filter) const
    {
        int64_t nCredit = 0;
        BOOST_FOREACH(const CTxOut& txout, tx.vout)
        {
            nCredit += GetCredit(txout, filter);
            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWallet::GetCredit() : value out of range");
        }
        return nCredit;
    }

    int64_t GetChange(const CTransaction& tx) const
    {
        int64_t nChange = 0;
        BOOST_FOREACH(const CTxOut& txout, tx.vout)
        {
            nChange += GetChange(txout);
            if (!MoneyRange(nChange))
                throw std::runtime_error("CWallet::GetChange() : value out of range");
        }
        return nChange;
    }
    void SetBestChain(const CBlockLocator& loc);

    DBErrors LoadWallet(bool& fFirstRunRet);
    DBErrors ZapWalletTx();

    //I N N O V A
    bool SetAddressBookName(const CTxDestination& address, const std::string& strName);
    bool DelAddressBookName(const CTxDestination& address);

    bool SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& purpose);
    bool DelAddressBook(const CTxDestination& address);

    void UpdatedTransaction(const uint256 &hashTx);

    void PrintWallet(const CBlock& block);

    void Inventory(const uint256 &hash)
    {
        {
            LOCK(cs_wallet);
            std::map<uint256, int>::iterator mi = mapRequestCount.find(hash);
            if (mi != mapRequestCount.end())
                (*mi).second++;
        }
    }

    unsigned int GetKeyPoolSize()
    {
        AssertLockHeld(cs_wallet); // setKeyPool
        return setKeyPool.size();
    }

    //Hmmmm
    bool GetTransaction(const uint256 &hashTx, CWalletTx& wtx);

    bool SetDefaultKey(const CPubKey &vchPubKey);

    // signify that a particular wallet feature is now used. this may change nWalletVersion and nWalletMaxVersion if those are lower
    bool SetMinVersion(enum WalletFeature, CWalletDB* pwalletdbIn = NULL, bool fExplicit = false);

    // change which version we're allowed to upgrade to (note that this does not immediately imply upgrading to that format)
    bool SetMaxVersion(int nVersion);

    // get the current wallet format (the oldest client version guaranteed to understand this wallet)
    int GetVersion() { LOCK(cs_wallet); return nWalletVersion; }

    void FixSpentCoins(int& nMismatchSpent, int64_t& nBalanceInQuestion, bool fCheckOnly = false);
    void DisableTransaction(const CTransaction &tx);

    /** Address book entry changed.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const CTxDestination &address, const std::string &label, bool isMine, ChangeType status)> NotifyAddressBookChanged;


    /** Wallet transaction added, removed or updated.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const uint256 &hashTx, ChangeType status)> NotifyTransactionChanged;

    /** Watch-only address added */
    boost::signals2::signal<void (bool fHaveWatchOnly)> NotifyWatchonlyChanged;
};

/** A key allocated from the key pool. */
class CReserveKey
{
protected:
    CWallet* pwallet;
    int64_t nIndex;
    CPubKey vchPubKey;
public:
    CReserveKey(CWallet* pwalletIn)
    {
        nIndex = -1;
        pwallet = pwalletIn;
    }

    ~CReserveKey()
    {
        if (!fShutdown)
            ReturnKey();
    }

    void ReturnKey();
    bool GetReservedKey(CPubKey &pubkey);
    void KeepKey();
};


static void ReadOrderPos(int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (!mapValue.count("n"))
    {
        nOrderPos = -1; // TODO: calculate elsewhere
        return;
    }
    nOrderPos = atoi64(mapValue["n"].c_str());
}


static void WriteOrderPos(const int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (nOrderPos == -1)
        return;
    mapValue["n"] = i64tostr(nOrderPos);
}


/** A transaction with a bunch of additional info that only the owner cares about.
 * It includes any unrecorded transactions needed to link it back to the block chain.
 */
class CWalletTx : public CMerkleTx
{
private:
    const CWallet* pwallet;

public:
    // True once BindWallet() succeeded. An unbound transaction must never be
    // dereferenced through pwallet (wallet load failure guard).
    bool IsBoundToWallet() const { return pwallet != NULL; }

    std::vector<CMerkleTx> vtxPrev;
    mapValue_t mapValue;
    std::vector<std::pair<std::string, std::string> > vOrderForm;
    unsigned int fTimeReceivedIsTxTime;
    unsigned int nTimeReceived;  // time received by this node
    unsigned int nTimeSmart;
    char fFromMe;
    std::string strFromAccount;
    std::vector<char> vfSpent; // which outputs are already spent
    int64_t nOrderPos;  // position in ordered transaction list

    // memory only
    mutable bool fDebitCached;
    mutable bool fCreditCached;
    mutable bool fImmatureCreditCached;
    mutable bool fAvailableCreditCached;
    mutable bool fWatchDebitCached;
    mutable bool fWatchCreditCached;
    mutable bool fImmatureWatchCreditCached;
    mutable bool fAvailableWatchCreditCached;
    mutable bool fChangeCached;
    mutable bool fCreditSplitCached;
    mutable int64_t nDebitCached;
    mutable int64_t nCreditCached;
    mutable int64_t nImmatureCreditCached;
    mutable int64_t nAvailableCreditCached;
    mutable int64_t nWatchDebitCached;
    mutable int64_t nWatchCreditCached;
    mutable int64_t nChangeCached;
    mutable int64_t nImmatureWatchCreditCached;
    mutable int64_t nAvailableWatchCreditCached;
    mutable int64_t nCredDCached;

    std::vector<COutPoint> vReservedCoins;

    CWalletTx()
    {
        Init(NULL);
    }

    CWalletTx(const CWallet* pwalletIn)
    {
        Init(pwalletIn);
    }

    CWalletTx(const CWallet* pwalletIn, const CMerkleTx& txIn) : CMerkleTx(txIn)
    {
        Init(pwalletIn);
    }

    CWalletTx(const CWallet* pwalletIn, const CTransaction& txIn) : CMerkleTx(txIn)
    {
        Init(pwalletIn);
    }

    void Init(const CWallet* pwalletIn)
    {
        pwallet = pwalletIn;
        vtxPrev.clear();
        mapValue.clear();
        vOrderForm.clear();
        fTimeReceivedIsTxTime = false;
        nTimeReceived = 0;
        nTimeSmart = 0;
        fFromMe = false;
        strFromAccount.clear();
        vfSpent.clear();
        fDebitCached = false;
        fCreditCached = false;
        fImmatureCreditCached = false;
        fAvailableCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fChangeCached = false;
        nCredDCached = 0;
        fCreditSplitCached = false;
        nDebitCached = 0;
        nCreditCached = 0;
        nAvailableCreditCached = 0;
        nImmatureCreditCached = 0;
        nWatchDebitCached = 0;
        nWatchCreditCached = 0;
        nAvailableWatchCreditCached = 0;
        nImmatureWatchCreditCached = 0;
        nChangeCached = 0;
        nOrderPos = -1;
    }

    IMPLEMENT_SERIALIZE
    (
        CWalletTx* pthis = const_cast<CWalletTx*>(this);
        if (fRead)
            pthis->Init(NULL);
        char fSpent = false;

        if (!fRead)
        {
            pthis->mapValue["fromaccount"] = pthis->strFromAccount;

            std::string str;
            BOOST_FOREACH(char f, vfSpent)
            {
                str += (f ? '1' : '0');
                if (f)
                    fSpent = true;
            }
            pthis->mapValue["spent"] = str;

            WriteOrderPos(pthis->nOrderPos, pthis->mapValue);

            if (nTimeSmart)
                pthis->mapValue["timesmart"] = strprintf("%u", nTimeSmart);
        }

        nSerSize += SerReadWrite(s, *(CMerkleTx*)this, nType, nVersion,ser_action);
        if (fRead)
        {
            // supporting-tx policy (B): bounded, element-by-element read (see main.h).
            ReadVtxPrevBounded(s, pthis->vtxPrev, nType, nVersion);
        }
        else
        {
            // supporting-tx policy (A): supporting transactions are in-memory only.
            // Persisting them duplicated whole ancestor transactions (measured
            // records: 12 971 538 B and 28 853 577 B against on-chain 75 465 B
            // and 81 520 B) and pushed the element count past the reader's
            // bound, making the record unreadable. The field stays in the
            // format as an empty vector, so old readers keep working and no
            // format version change is required.
            std::vector<CMerkleTx> vtxPrevEmpty;
            if (fGetSize)
                nSerSize += ::GetSerializeSize(vtxPrevEmpty, nType, nVersion);
            else
                WriteEmptyVtxPrev(s, nType, nVersion);
        }
        READWRITE(mapValue);
        READWRITE(vOrderForm);
        READWRITE(fTimeReceivedIsTxTime);
        READWRITE(nTimeReceived);
        READWRITE(fFromMe);
        READWRITE(fSpent);

        if (fRead)
        {
            pthis->strFromAccount = pthis->mapValue["fromaccount"];

            if (mapValue.count("spent"))
                BOOST_FOREACH(char c, pthis->mapValue["spent"])
                    pthis->vfSpent.push_back(c != '0');
            else
                pthis->vfSpent.assign(vout.size(), fSpent);

            ReadOrderPos(pthis->nOrderPos, pthis->mapValue);

            pthis->nTimeSmart = mapValue.count("timesmart") ? (unsigned int)atoi64(pthis->mapValue["timesmart"]) : 0;
        }

        pthis->mapValue.erase("fromaccount");
        pthis->mapValue.erase("version");
        pthis->mapValue.erase("spent");
        pthis->mapValue.erase("n");
        pthis->mapValue.erase("timesmart");
    )

    // marks certain txout's as spent
    // returns true if any update took place
    bool UpdateSpent(const std::vector<char>& vfNewSpent)
    {
        bool fReturn = false;
        for (unsigned int i = 0; i < vfNewSpent.size(); i++)
        {
            if (i == vfSpent.size())
                break;

            if (vfNewSpent[i] && !vfSpent[i])
            {
                vfSpent[i] = true;
                fReturn = true;
                fAvailableCreditCached = false;
            }
        }
        return fReturn;
    }

    // make sure balances are recalculated
    void MarkDirty()
    {
        fCreditCached = false;
        fAvailableCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fDebitCached = false;
        fChangeCached = false;
        fCreditSplitCached = false;
    }

    void BindWallet(CWallet *pwalletIn)
    {
        pwallet = pwalletIn;
        MarkDirty();
    }

    void MarkSpent(unsigned int nOut)
    {
        if (nOut >= vout.size())
            throw std::runtime_error("CWalletTx::MarkSpent() : nOut out of range");
        vfSpent.resize(vout.size());
        if (!vfSpent[nOut])
        {
            vfSpent[nOut] = true;
            fAvailableCreditCached = false;
        }
    }

    void MarkUnspent(unsigned int nOut)
    {
        if (nOut >= vout.size())
            throw std::runtime_error("CWalletTx::MarkUnspent() : nOut out of range");
        vfSpent.resize(vout.size());
        if (vfSpent[nOut])
        {
            vfSpent[nOut] = false;
            fAvailableCreditCached = false;
        }
    }

    bool IsSpent(unsigned int nOut) const
    {
        if (nOut >= vout.size())
            throw std::runtime_error("CWalletTx::IsSpent() : nOut out of range");
        if (nOut >= vfSpent.size())
            return false;
        return (!!vfSpent[nOut]);
    }

    int64_t GetDebit(const isminefilter& filter) const
    {
        if (vin.empty())
            return 0;
        int64_t debit = 0;
        if(filter & ISMINE_SPENDABLE)
        {
            if (fDebitCached)
                debit += nDebitCached;
            else
            {
                nDebitCached = pwallet->GetDebit(*this, ISMINE_SPENDABLE);
                fDebitCached = true;
                debit += nDebitCached;
            }
        }
        if(filter & ISMINE_WATCH_ONLY)
        {
            if(fWatchDebitCached)
                debit += nWatchDebitCached;
            else
            {
                nWatchDebitCached = pwallet->GetDebit(*this, ISMINE_WATCH_ONLY);
                fWatchDebitCached = true;
                debit += nWatchDebitCached;
            }
        }
        return debit;
    }

    int64_t GetCredit(const isminefilter& filter) const
    {
            int64_t credit = 0;
            if (filter & ISMINE_SPENDABLE)
            {
                // GetBalance can assume transactions in mapWallet won't change
                if (fCreditCached)
                    credit += nCreditCached;
                else
                {
                    nCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
                    fCreditCached = true;
                    credit += nCreditCached;
                }
            }
            if (filter & ISMINE_WATCH_ONLY)
            {
                if (fWatchCreditCached)
                    credit += nWatchCreditCached;
                else
                {
                    nWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
                    fWatchCreditCached = true;
                    credit += nWatchCreditCached;
                }
            }
            return credit;
    }

    int64_t GetImmatureCredit(bool fUseCache=true) const
    {
        if (fUseCache && fImmatureCreditCached)
            return nImmatureCreditCached;

        int64_t nCredit = 0;

        // If coinbase is safely deep enough in the chain then ignore it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0 && IsInMainChain())
        {

        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];
                nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
            }
        }

        nImmatureCreditCached = nCredit;
        fImmatureCreditCached = true;

        }

        return nImmatureCreditCached;
    }

    int64_t GetAvailableCredit(bool fUseCache=true) const
    {
        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;
        if (pwallet == NULL)
            throw std::runtime_error("CWalletTx::GetAvailableCredit(): unbound wallet transaction (degraded wallet)");

        if (fUseCache && fAvailableCreditCached)
            return nAvailableCreditCached;

        int64_t nCredit = 0;
        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];

                nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
            }
        }

        nAvailableCreditCached = nCredit;
        fAvailableCreditCached = true;
        return nCredit;
    }

    // Return sum of unlocked coins
    int64_t GetUnlockedCredit() const
    {
        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;
        if (pwallet == NULL)
            throw std::runtime_error("CWalletTx::GetUnlockedCredit(): unbound wallet transaction (degraded wallet)");

        int64_t nCredit = 0;
        uint256 hashTx = GetHash();
        for (unsigned int i = 0; i < vout.size(); i++) {
            const CTxOut& txout = vout[i];

            if (IsSpent(i) || pwallet->IsLockedCoin(hashTx, i)) continue;

            nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWalletTx::GetUnlockedCredit() : value out of range");
        }

        return nCredit;
    }

    // Return sum of locked coins
    int64_t GetLockedCredit() const
    {
        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;
        if (pwallet == NULL)
            throw std::runtime_error("CWalletTx::GetLockedCredit(): unbound wallet transaction (degraded wallet)");

        int64_t nCredit = 0;
        uint256 hashTx = GetHash();
        for (unsigned int i = 0; i < vout.size(); i++) {
            const CTxOut& txout = vout[i];

            // Skip spent coins
            if (IsSpent(i)) continue;

            // Add locked coins
            if (pwallet->IsLockedCoin(hashTx, i)) {
                nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
            }

            if (!MoneyRange(nCredit))
                throw std::runtime_error("CWalletTx::GetLockedCredit() : value out of range");
        }

        return nCredit;
    }

    int64_t GetImmatureWatchOnlyCredit(bool fUseCache=true) const
    {
        if (fUseCache && fImmatureWatchCreditCached)
            return nImmatureWatchCreditCached;
        int64_t nCredit = 0;

        // If coinbase is safely deep enough in the chain then ignore it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0 && IsInMainChain())
        {

        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];
                nCredit += pwallet->GetCredit(txout, ISMINE_WATCH_ONLY);
                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
            }
        }

        nImmatureWatchCreditCached = nCredit;
        fImmatureWatchCreditCached = true;

        }

        return nImmatureWatchCreditCached;
    }

    int64_t GetAvailableWatchOnlyCredit(const bool& fUseCache=true) const
    {
        if (pwallet == 0)
            return 0;

        // Must wait until coinbase is safely deep enough in the chain before valuing it
        if ((IsCoinBase() || IsCoinStake()) && GetBlocksToMaturity() > 0)
            return 0;

        if (fUseCache && fAvailableWatchCreditCached)
            return nAvailableWatchCreditCached;

        int64_t nCredit = 0;
        for (unsigned int i = 0; i < vout.size(); i++)
        {
            if (!IsSpent(i))
            {
                const CTxOut &txout = vout[i];
                nCredit += pwallet->GetCredit(txout, ISMINE_WATCH_ONLY);
                if (!MoneyRange(nCredit))
                    throw std::runtime_error("CWalletTx::GetAvailableCredit() : value out of range");
            }
        }

        nAvailableWatchCreditCached = nCredit;
        fAvailableWatchCreditCached = true;
        return nCredit;
    }

    int64_t GetChange() const
    {
        if (fChangeCached)
            return nChangeCached;
        nChangeCached = pwallet->GetChange(*this);
        fChangeCached = true;
        return nChangeCached;
    }

    void GetAmounts(std::list<COutputEntry>& listReceived,
                    std::list<COutputEntry>& listSent, int64_t& nFee, std::string& strSentAccount, const isminefilter& filter) const;

    void GetAccountAmounts(const std::string& strAccount, int64_t& nReceived,
                           int64_t& nSent, int64_t& nFee, const isminefilter& filter) const;

    bool IsFromMe(const isminefilter& filter) const
    {
        return (GetDebit(filter) > 0);
    }

    bool IsTrusted() const
    {
        // Quick answer in most cases
        if (!IsFinal())
            return false;
        {
            LOCK(cs_main);
            if (!pindexBest || nTime > pindexBest->GetBlockTime())
                return false;
            if (g_fAuthoritativeStartup)
            {
                BlockIndexSnapshot snapshot;
                std::string error;
                if (!ResolveAuthoritativeActiveBlock(hashBlock, &snapshot, &error))
                    return false;
            }
            else if (!mapBlockIndex.count(hashBlock))
                return false;
        }
        int nDepth = GetDepthInMainChain();
        if (nDepth >= 1)
            return true;
        if (nDepth < 0)
            return false;
        if (fConfChange || !IsFromMe(ISMINE_ALL)) // using wtx's cached debit
            return false;

        // If no confirmations but it's from us, we can still
        // consider it confirmed if all dependencies are confirmed
        if (!pwallet)
            return false; // unbound transaction: fail closed, never dereference
        std::map<uint256, const CMerkleTx*> mapPrev;
        std::vector<const CMerkleTx*> vWorkQueue;
        vWorkQueue.reserve(vtxPrev.size()+1);
        vWorkQueue.push_back(this);
        for (unsigned int i = 0; i < vWorkQueue.size(); i++)
        {
            const CMerkleTx* ptx = vWorkQueue[i];

            if (!ptx->IsFinal())
                return false;
            int nPDepth = ptx->GetDepthInMainChain();
            if (nPDepth >= 1)
                continue;
            if (nPDepth < 0)
                return false;
            if (!pwallet->IsFromMe(*ptx))
                return false;

            if (mapPrev.empty() && !vtxPrev.empty())
            {
                BOOST_FOREACH(const CMerkleTx& tx, vtxPrev)
                    mapPrev[tx.GetHash()] = &tx;
            }

            BOOST_FOREACH(const CTxIn& txin, ptx->vin)
            {
                std::map<uint256, const CMerkleTx*>::const_iterator itPrev =
                    mapPrev.find(txin.prevout.hash);
                if (itPrev != mapPrev.end())
                {
                    vWorkQueue.push_back(itPrev->second);
                    continue;
                }
                // supporting-tx policy (A): supporting transactions are no longer persisted,
                // so after a restart the in-memory list is empty. Resolve the
                // dependency from the wallet's own map, which holds exactly the
                // same transactions the persisted list used to carry. A parent
                // that is nowhere to be found still means "not trusted" - the
                // fail-closed behaviour is unchanged. std::map node addresses are
                // stable under insertion, so the pointer stays valid.
                std::map<uint256, CWalletTx>::const_iterator itWallet =
                    pwallet->mapWallet.find(txin.prevout.hash);
                if (itWallet == pwallet->mapWallet.end())
                    return false;
                vWorkQueue.push_back(&itWallet->second);
            }
        }

        return true;
    }

    // Memoised variant for callers that already resolved this tx's depth in the
    // current pass (AvailableCoins). Identical semantics: the depth hint is the
    // value GetDepthInMainChain() would return for this tx right now, so the
    // membership/dependency checks below still run for the 0-depth case.
    bool IsTrusted(int nDepthHint) const
    {
        // Quick answer in most cases
        if (!IsFinal())
            return false;
        {
            LOCK(cs_main);
            if (!pindexBest || nTime > pindexBest->GetBlockTime())
                return false;
            if (g_fAuthoritativeStartup)
            {
                BlockIndexSnapshot snapshot;
                std::string error;
                if (!ResolveAuthoritativeActiveBlock(hashBlock, &snapshot, &error))
                    return false;
            }
            else if (!mapBlockIndex.count(hashBlock))
                return false;
        }
        int nDepth = nDepthHint;
        if (nDepth >= 1)
            return true;
        if (nDepth < 0)
            return false;
        if (fConfChange || !IsFromMe(ISMINE_ALL)) // using wtx's cached debit
            return false;

        // If no confirmations but it's from us, we can still
        // consider it confirmed if all dependencies are confirmed
        if (!pwallet)
            return false; // unbound transaction: fail closed, never dereference
        std::map<uint256, const CMerkleTx*> mapPrev;
        std::vector<const CMerkleTx*> vWorkQueue;
        vWorkQueue.reserve(vtxPrev.size()+1);
        vWorkQueue.push_back(this);
        for (unsigned int i = 0; i < vWorkQueue.size(); i++)
        {
            const CMerkleTx* ptx = vWorkQueue[i];

            if (!ptx->IsFinal())
                return false;
            int nPDepth = (ptx == this) ? nDepthHint : ptx->GetDepthInMainChain();
            if (nPDepth >= 1)
                continue;
            if (nPDepth < 0)
                return false;
            if (!pwallet->IsFromMe(*ptx))
                return false;

            if (mapPrev.empty() && !vtxPrev.empty())
            {
                BOOST_FOREACH(const CMerkleTx& tx, vtxPrev)
                    mapPrev[tx.GetHash()] = &tx;
            }

            BOOST_FOREACH(const CTxIn& txin, ptx->vin)
            {
                std::map<uint256, const CMerkleTx*>::const_iterator itPrev =
                    mapPrev.find(txin.prevout.hash);
                if (itPrev != mapPrev.end())
                {
                    vWorkQueue.push_back(itPrev->second);
                    continue;
                }
                // Supporting-tx policy (A): supporting transactions are no
                // longer persisted, so after a restart vtxPrev is empty.
                // Resolve the dependency from the wallet map, exactly as the
                // unspecialised IsTrusted() does; a missing parent still fails
                // closed. std::map node addresses are stable under insertion.
                std::map<uint256, CWalletTx>::const_iterator itWallet =
                    pwallet->mapWallet.find(txin.prevout.hash);
                if (itWallet == pwallet->mapWallet.end())
                    return false;
                vWorkQueue.push_back(&itWallet->second);
            }
        }

        return true;
    }

    // Write the wallet-tx record to disk. When the caller already holds an
    // open CWalletDB handle (e.g. CWallet::CommitTransaction writing the new
    // tx and every spent input inside one commit), pass it so the record
    // writes land on one handle and BDB's txn_checkpoint runs once at the end
    // of scope instead of once per record. NULL keeps the old behaviour of
    // opening (and checkpointing) a fresh handle per call.
    bool WriteToDisk(CWalletDB* pwalletdbIn = NULL);

    int64_t GetTxTime() const;
    int GetRequestCount() const;

    void AddSupportingTransactions();

    bool AcceptWalletTransaction();

    void RelayWalletTransaction();
};



/*
class COutput
{
public:
    const CWalletTx *tx;
    int i;
    int nDepth;

    COutput(const CWalletTx *txIn, int iIn, int nDepthIn)
    {
        tx = txIn; i = iIn; nDepth = nDepthIn;
    }

    std::string ToString() const
    {
        return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString().substr(0,10).c_str(), i, nDepth, FormatMoney(tx->vout[i].nValue).c_str());
    }

    void print() const
    {
        printf("%s\n", ToString().c_str());
    }
};
*/
class COutput
{
public:
    const CWalletTx *tx;
    int i;
    int nDepth;
    bool fSpendable;

    COutput(const CWalletTx *txIn, int iIn, int nDepthIn, bool fSpendableIn)
    {
        tx = txIn; i = iIn; nDepth = nDepthIn; fSpendable = fSpendableIn;
    }

    std::string ToString() const
    {
        return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString().c_str(), i, nDepth, FormatMoney(tx->vout[i].nValue).c_str());
    }

    //Used with CollateralN. Will return fees, then denominations, everything else, then very small inputs that aren't fees
    int Priority() const
    {
        if(tx->vout[i].nValue == COLLATERALN_FEE) return -20000;
        BOOST_FOREACH(int64_t d, colLateralDenominations)
            if(tx->vout[i].nValue == d) return 10000;
        if(tx->vout[i].nValue < 1*COIN) return 20000;

        //nondenom return largest first
        return -(tx->vout[i].nValue/COIN);
    }

    void print() const
    {
        printf("%s\n", ToString().c_str());
    }
};



/** Private key that includes an expiration date in case it never gets used. */
class CWalletKey
{
public:
    CPrivKey vchPrivKey;
    int64_t nTimeCreated;
    int64_t nTimeExpires;
    std::string strComment;
    //// todo: add something to note what created it (user, getnewaddress, change)
    ////   maybe should have a map<string, string> property map

    CWalletKey(int64_t nExpires=0)
    {
        nTimeCreated = (nExpires ? GetTime() : 0);
        nTimeExpires = nExpires;
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPrivKey);
        READWRITE(nTimeCreated);
        READWRITE(nTimeExpires);
        READWRITE(strComment);
    )
};






/** Account information.
 * Stored in wallet with key "acc"+string account name.
 */
class CAccount
{
public:
    CPubKey vchPubKey;

    CAccount()
    {
        SetNull();
    }

    void SetNull()
    {
        vchPubKey = CPubKey();
    }

    IMPLEMENT_SERIALIZE
    (
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPubKey);
    )
};

/** Internal transfers.
 * Database key is acentry<account><counter>.
 */
class CAccountingEntry
{
public:
    std::string strAccount;
    int64_t nCreditDebit;
    int64_t nTime;
    std::string strOtherAccount;
    std::string strComment;
    mapValue_t mapValue;
    int64_t nOrderPos;  // position in ordered transaction list
    uint64_t nEntryNo;

    CAccountingEntry()
    {
        SetNull();
    }

    void SetNull()
    {
        nCreditDebit = 0;
        nTime = 0;
        strAccount.clear();
        strOtherAccount.clear();
        strComment.clear();
        nOrderPos = -1;
    }

    IMPLEMENT_SERIALIZE
    (
        CAccountingEntry& me = *const_cast<CAccountingEntry*>(this);
        if (!(nType & SER_GETHASH))
            READWRITE(nVersion);
        // Note: strAccount is serialized as part of the key, not here.
        READWRITE(nCreditDebit);
        READWRITE(nTime);
        READWRITE(strOtherAccount);

        if (!fRead)
        {
            WriteOrderPos(nOrderPos, me.mapValue);

            if (!(mapValue.empty() && _ssExtra.empty()))
            {
                CDataStream ss(nType, nVersion);
                ss.insert(ss.begin(), '\0');
                ss << mapValue;
                ss.insert(ss.end(), _ssExtra.begin(), _ssExtra.end());
                me.strComment.append(ss.str());
            }
        }

        READWRITE(strComment);

        size_t nSepPos = strComment.find("\0", 0, 1);
        if (fRead)
        {
            me.mapValue.clear();
            if (std::string::npos != nSepPos)
            {
                CDataStream ss(std::vector<char>(strComment.begin() + nSepPos + 1, strComment.end()), nType, nVersion);
                ss >> me.mapValue;
                me._ssExtra = std::vector<char>(ss.begin(), ss.end());
            }
            ReadOrderPos(me.nOrderPos, me.mapValue);
        }
        if (std::string::npos != nSepPos)
            me.strComment.erase(nSepPos);

        me.mapValue.erase("n");
    )

private:
    std::vector<char> _ssExtra;
};

bool GetWalletFile(CWallet* pwallet, std::string &strWalletFileOut);

// S2-c: opens the by-value rescan reader on the selected authoritative V2
// generation; fails closed when that generation context is unavailable (there is
// no legacy pointer-walk fallback).
bool OpenWalletRescanReader(BlockIndexActiveChainReader* reader, std::string* error);

#endif
