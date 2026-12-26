// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "walletdb.h"
#include "wallet.h"
#include "key.h"
#include <boost/version.hpp>
#include <boost/filesystem.hpp>
#include <atomic>
#include <thread>
#include <vector>

using namespace std;
namespace fs = boost::filesystem;


static uint64_t nAccountingEntryNumber = 0;
extern bool fWalletUnlockStakingOnly;

//
// CWalletDB
//

bool CWalletDB::WriteName(const string& strAddress, const string& strName)
{
    nWalletDBUpdated++;
    return Write(make_pair(string("name"), strAddress), strName);
}

bool CWalletDB::EraseName(const string& strAddress)
{
    // This should only be used for sending addresses, never for receiving addresses,
    // receiving addresses must always have an address book entry if they're not change return.
    nWalletDBUpdated++;
    return Erase(make_pair(string("name"), strAddress));
}

bool CWalletDB::WritePurpose(const string& strAddress, const string& strPurpose)
{
    nWalletDBUpdated++;
    return Write(make_pair(string("purpose"), strAddress), strPurpose);
}

bool CWalletDB::ErasePurpose(const string& strPurpose)
{
    nWalletDBUpdated++;
    return Erase(make_pair(string("purpose"), strPurpose));
}

bool CWalletDB::ReadAccount(const string& strAccount, CAccount& account)
{
    account.SetNull();
    return Read(make_pair(string("acc"), strAccount), account);
}

bool CWalletDB::WriteAccount(const string& strAccount, const CAccount& account)
{
    return Write(make_pair(string("acc"), strAccount), account);
}

bool CWalletDB::WriteAccountingEntry(const uint64_t nAccEntryNum, const CAccountingEntry& acentry)
{
    return Write(boost::make_tuple(string("acentry"), acentry.strAccount, nAccEntryNum), acentry);
}

bool CWalletDB::WriteAccountingEntry(const CAccountingEntry& acentry)
{
    return WriteAccountingEntry(++nAccountingEntryNumber, acentry);
}

bool CWalletDB::WriteAdrenalineNodeConfig(std::string sAlias, const CAdrenalineNodeConfig& nodeConfig)
{
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("adrenaline"), sAlias), nodeConfig, true);
}

bool CWalletDB::ReadAdrenalineNodeConfig(std::string sAlias, CAdrenalineNodeConfig& nodeConfig)
{
    return Read(std::make_pair(std::string("adrenaline"), sAlias), nodeConfig);
}

bool CWalletDB::EraseAdrenalineNodeConfig(std::string sAlias)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("adrenaline"), sAlias));
}

bool CWalletDB::WriteWatchOnly(const CScript &dest)
{
    nWalletDBUpdated++;
    return Write(std::make_pair(std::string("watchs"), dest), '1');
}

bool CWalletDB::EraseWatchOnly(const CScript &dest)
{
    nWalletDBUpdated++;
    return Erase(std::make_pair(std::string("watchs"), dest));
}

int64_t CWalletDB::GetAccountCreditDebit(const string& strAccount)
{
    list<CAccountingEntry> entries;
    ListAccountCreditDebit(strAccount, entries);

    int64_t nCreditDebit = 0;
    BOOST_FOREACH (const CAccountingEntry& entry, entries)
        nCreditDebit += entry.nCreditDebit;

    return nCreditDebit;
}

void CWalletDB::ListAccountCreditDebit(const string& strAccount, list<CAccountingEntry>& entries)
{
    bool fAllAccounts = (strAccount == "*");

    Dbc* pcursor = GetCursor();
    if (!pcursor)
        throw runtime_error("CWalletDB::ListAccountCreditDebit() : cannot create DB cursor");
    unsigned int fFlags = DB_SET_RANGE;
    while (true)
    {
        // Read next record
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        if (fFlags == DB_SET_RANGE)
            ssKey << boost::make_tuple(string("acentry"), (fAllAccounts? string("") : strAccount), uint64_t(0));
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = ReadAtCursor(pcursor, ssKey, ssValue, fFlags);
        fFlags = DB_NEXT;
        if (ret == DB_NOTFOUND)
            break;
        else if (ret != 0)
        {
            pcursor->close();
            throw runtime_error("CWalletDB::ListAccountCreditDebit() : error scanning DB");
        }

        // Unserialize
        string strType;
        ssKey >> strType;
        if (strType != "acentry")
            break;
        CAccountingEntry acentry;
        ssKey >> acentry.strAccount;
        if (!fAllAccounts && acentry.strAccount != strAccount)
            break;

        ssValue >> acentry;
        ssKey >> acentry.nEntryNo;
        entries.push_back(acentry);
    }

    pcursor->close();
}


DBErrors
CWalletDB::ReorderTransactions(CWallet* pwallet)
{
    LOCK(pwallet->cs_wallet);
    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx and CAccountingEntry into a sorted-by-time multimap.
    typedef pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef multimap<int64_t, TxPair > TxItems;
    TxItems txByTime;

    for (map<uint256, CWalletTx>::iterator it = pwallet->mapWallet.begin(); it != pwallet->mapWallet.end(); ++it)
    {
        CWalletTx* wtx = &((*it).second);
        txByTime.insert(make_pair(wtx->nTimeReceived, TxPair(wtx, (CAccountingEntry*)0)));
    }
    list<CAccountingEntry> acentries;
    ListAccountCreditDebit("", acentries);
    BOOST_FOREACH(CAccountingEntry& entry, acentries)
    {
        txByTime.insert(make_pair(entry.nTime, TxPair((CWalletTx*)0, &entry)));
    }

    int64_t& nOrderPosNext = pwallet->nOrderPosNext;
    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second.first;
        CAccountingEntry *const pacentry = (*it).second.second;
        int64_t& nOrderPos = (pwtx != 0) ? pwtx->nOrderPos : pacentry->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (pacentry)
                // Have to write accounting regardless, since we don't keep it in memory
                if (!WriteAccountingEntry(pacentry->nEntryNo, *pacentry))
                    return DB_LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            BOOST_FOREACH(const int64_t& nOffsetStart, nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (pwtx)
            {
                if (!WriteTx(pwtx->GetHash(), *pwtx))
                    return DB_LOAD_FAIL;
            }
            else
                if (!WriteAccountingEntry(pacentry->nEntryNo, *pacentry))
                    return DB_LOAD_FAIL;
        }
    }

    return DB_LOAD_OK;
}

class CWalletScanState {
public:
    unsigned int nKeys;
    unsigned int nCKeys;
    unsigned int nKeyMeta;
    bool fIsEncrypted;
    bool fAnyUnordered;
    int nFileVersion;
    vector<uint256> vWalletUpgrade;
    // WALLET-RCA-1207: per-record read-failure accounting. "skipped" means the
    // record could not be deserialized at all (it is absent from the in-memory
    // wallet); it is counted separately from the transactions that parsed but
    // could not be bound, and from address-book records. Bounded samples carry
    // enough detail to identify the record without dumping its content.
    unsigned int nReadFailures;
    unsigned int nTxReadFailures;
    unsigned int nTxReadFailuresVectorLimit;
    unsigned int nAddrBookReadFailures;
    vector<string> vReadFailureSamples;

    CWalletScanState() {
        nKeys = nCKeys = nKeyMeta = 0;
        fIsEncrypted = false;
        fAnyUnordered = false;
        nFileVersion = 0;
        nReadFailures = nTxReadFailures = nTxReadFailuresVectorLimit = nAddrBookReadFailures = 0;
    }
};

// P2 (walletdb): decode a plain "key"/"wkey" record WITHOUT touching any
// CWallet state, so the expensive per-key EC work (CKey::Load re-derives and
// verifies the public key for legacy records that carry no accelerator hash
// — ~1.7 ms per key on production wallets) can run BEFORE pwallet->cs_wallet
// is taken. Callers fall back to the canonical ReadKeyValue path whenever
// this returns false, so error semantics are identical (ReadKeyValue is the
// authority for error strings; this helper only mirrors the success path).
class CPreparedKeyRecord
{
public:
    CKey key;
    CPubKey vchPubKey;
};

static bool PrepareKeyRecord(const CDataStream& ssKeyIn, const CDataStream& ssValueIn,
                             bool fWKey, CPreparedKeyRecord& rec)
{
    try
    {
        // Parse from copies: the caller's streams must stay untouched, because
        // ReadKeyValue re-parses the same records canonically on fallback.
        CDataStream ssKey(ssKeyIn);
        CDataStream ssValue(ssValueIn);
        string probeType;
        ssKey >> probeType; // consume the record type (as canonical path does)
        ssKey >> rec.vchPubKey;
        if (!rec.vchPubKey.IsValid())
            return false;

        CPrivKey pkey;
        uint256 hash = 0;

        if (!fWKey)
        {
            ssValue >> pkey;
        }
        else
        {
            CWalletKey wkey;
            ssValue >> wkey;
            pkey = wkey.vchPrivKey;
        }

        try
        {
            ssValue >> hash;
        }
        catch(...){}

        bool fSkipCheck = false;
        if (hash != 0)
        {
            // hash pubkey/privkey to accelerate wallet load
            std::vector<unsigned char> vchKey;
            vchKey.reserve(rec.vchPubKey.size() + pkey.size());
            vchKey.insert(vchKey.end(), rec.vchPubKey.begin(), rec.vchPubKey.end());
            vchKey.insert(vchKey.end(), pkey.begin(), pkey.end());

            if (Hash(vchKey.begin(), vchKey.end()) != hash)
                return false; // canonical path will report the exact error

            fSkipCheck = true;
        }

        if (!rec.key.Load(pkey, rec.vchPubKey, fSkipCheck))
            return false; // canonical path will report "CPrivKey corrupt"

        return true;
    }
    catch (...)
    {
        return false;
    }
}

bool
ReadKeyValue(CWallet* pwallet, CDataStream& ssKey, CDataStream& ssValue,
             CWalletScanState &wss, string& strType, string& strErr,
             const CPreparedKeyRecord* pPrepared)
{
    // WALLET-RCA-1207: keep enough context to explain a failed read. The record
    // value is never logged; only its length, how much of it was consumed and the
    // exception text are (that is what identifies a serializer/limit defect).
    const unsigned int nValueBytes = (unsigned int)ssValue.size();
    string strDiagId;
    try {
        // Unserialize
        // Taking advantage of the fact that pair serialization
        // is just the two items serialized one after the other
        ssKey >> strType;
        if (strType == "name")
        {
            string strAddress;
            ssKey >> strAddress;
            strDiagId = strAddress;
            ssValue >> pwallet->mapAddressBook[CBitcoinAddress(strAddress).Get()];
        }
        else if (strType == "tx")
        {
            uint256 hash;
            ssKey >> hash;
            strDiagId = hash.ToString();
            // Parse into a LOCAL object and publish it only after every check passed.
            // Publishing first (mapWallet[hash] = default) leaves an unbound,
            // default-constructed CWalletTx behind whenever the value fails to
            // deserialise; such an entry later crashes any wallet aggregate because
            // GetAvailableCredit() calls pwallet->GetCredit() with pwallet == NULL.
            CWalletTx wtx;
            ssValue >> wtx;
            if (!wtx.CheckTransaction() || (wtx.GetHash() != hash))
                return false;

            // Undo serialize changes in 31600
            if (31404 <= wtx.fTimeReceivedIsTxTime && wtx.fTimeReceivedIsTxTime <= 31703)
            {
                if (!ssValue.empty())
                {
                    char fTmp;
                    char fUnused;
                    ssValue >> fTmp >> fUnused >> wtx.strFromAccount;
                    strErr = strprintf("LoadWallet() upgrading tx ver=%d %d '%s' %s",
                                       wtx.fTimeReceivedIsTxTime, fTmp, wtx.strFromAccount.c_str(), hash.ToString().c_str());
                    wtx.fTimeReceivedIsTxTime = fTmp;
                }
                else
                {
                    strErr = strprintf("LoadWallet() repairing tx ver=%d %s", wtx.fTimeReceivedIsTxTime, hash.ToString().c_str());
                    wtx.fTimeReceivedIsTxTime = 0;
                }
                wss.vWalletUpgrade.push_back(hash);
            }

            if (wtx.nOrderPos == -1)
                wss.fAnyUnordered = true;

            // Publish: the only insertion point, reached only for a fully valid record.
            wtx.BindWallet(pwallet);
            pwallet->mapWallet[hash] = wtx;
        } else
        if (strType == "sxAddr")
        {
            if (fDebug)
                printf("WalletDB ReadKeyValue sxAddr\n");

            CStealthAddress sxAddr;
            ssValue >> sxAddr;

            pwallet->stealthAddresses.insert(sxAddr);
        } else if (strType == "acentry")
        {
            string strAccount;
            ssKey >> strAccount;
            uint64_t nNumber;
            ssKey >> nNumber;
            if (nNumber > nAccountingEntryNumber)
                nAccountingEntryNumber = nNumber;

            if (!wss.fAnyUnordered)
            {
                CAccountingEntry acentry;
                ssValue >> acentry;
                if (acentry.nOrderPos == -1)
                    wss.fAnyUnordered = true;
            }
        }
        else if (strType == "watchs")
        {
            CScript script;
            ssKey >> script;
            char fYes;
            ssValue >> fYes;
            if (fYes == '1')
                pwallet->LoadWatchOnly(script);

            // Watch-only addresses have no birthday information for now,
            // so set the wallet birthday to the beginning of time.
            pwallet->nTimeFirstKey = 1;
        }
        else if (strType == "key" || strType == "wkey")
        {
            if (pPrepared)
            {
                // P2 (walletdb): the record was already decoded (and EC
                // verified) by PrepareKeyRecord outside the cs_wallet critical
                // section; only the wallet-state mutation stays under the lock.
                if (strType == "key")
                    wss.nKeys++;
                if (!pwallet->LoadKey(pPrepared->key, pPrepared->vchPubKey))
                {
                    strErr = "Error reading wallet database: LoadKey failed";
                    return false;
                }
                return true;
            }
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            if (!vchPubKey.IsValid())
            {
                strErr = "Error reading wallet database: CPubKey corrupt";
                return false;
            }
            CKey key;
            CPrivKey pkey;
            uint256 hash = 0;

            if (strType == "key")
            {
                wss.nKeys++;
                ssValue >> pkey;
            } else {
                CWalletKey wkey;
                ssValue >> wkey;
                pkey = wkey.vchPrivKey;
            }

            // Old wallets store keys as "key" [pubkey] => [privkey]
            // ... which was slow for wallets with lots of keys, because the public key is re-derived from the private key
            // using EC operations as a checksum.
            // Newer wallets store keys as "key"[pubkey] => [privkey][hash(pubkey,privkey)], which is much faster while
            // remaining backwards-compatible.
            try
            {
                ssValue >> hash;
            }
            catch(...){}

            bool fSkipCheck = false;

            if (hash != 0)
            {
                // hash pubkey/privkey to accelerate wallet load
                std::vector<unsigned char> vchKey;
                vchKey.reserve(vchPubKey.size() + pkey.size());
                vchKey.insert(vchKey.end(), vchPubKey.begin(), vchPubKey.end());
                vchKey.insert(vchKey.end(), pkey.begin(), pkey.end());

                if (Hash(vchKey.begin(), vchKey.end()) != hash)
                {
                    strErr = "Error reading wallet database: CPubKey/CPrivKey corrupt";
                    return false;
                }

                fSkipCheck = true;
            }

            if (!key.Load(pkey, vchPubKey, fSkipCheck))
            {
                strErr = "Error reading wallet database: CPrivKey corrupt";
                return false;
            }
            if (!pwallet->LoadKey(key, vchPubKey))
            {
                strErr = "Error reading wallet database: LoadKey failed";
                return false;
            }
        }
        else if (strType == "mkey")
        {
            unsigned int nID;
            ssKey >> nID;
            CMasterKey kMasterKey;
            ssValue >> kMasterKey;
            if(pwallet->mapMasterKeys.count(nID) != 0)
            {
                strErr = strprintf("Error reading wallet database: duplicate CMasterKey id %u", nID);
                return false;
            }
            pwallet->mapMasterKeys[nID] = kMasterKey;
            if (pwallet->nMasterKeyMaxID < nID)
                pwallet->nMasterKeyMaxID = nID;
        }
        else if (strType == "ckey")
        {
            wss.nCKeys++;
            vector<unsigned char> vchPubKey;
            ssKey >> vchPubKey;
            vector<unsigned char> vchPrivKey;
            ssValue >> vchPrivKey;
            if (!pwallet->LoadCryptedKey(vchPubKey, vchPrivKey))
            {
                strErr = "Error reading wallet database: LoadCryptedKey failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "keymeta")
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            CKeyMetadata keyMeta;
            ssValue >> keyMeta;
            wss.nKeyMeta++;

            pwallet->LoadKeyMetadata(vchPubKey, keyMeta);

            // find earliest key creation time, as wallet birthday
            if (!pwallet->nTimeFirstKey ||
                (keyMeta.nCreateTime < pwallet->nTimeFirstKey))
                pwallet->nTimeFirstKey = keyMeta.nCreateTime;
        }
        else if (strType == "sxKeyMeta")
        {
            if (fDebug)
                printf("WalletDB ReadKeyValue sxKeyMeta\n");

            CKeyID keyId;
            ssKey >> keyId;
            CStealthKeyMetadata sxKeyMeta;
            ssValue >> sxKeyMeta;

            pwallet->mapStealthKeyMeta[keyId] = sxKeyMeta;
        }
        else if (strType == "defaultkey")
        {
            ssValue >> pwallet->vchDefaultKey;
        }
        else if (strType == "pool")
        {
            int64_t nIndex;
            ssKey >> nIndex;
            CKeyPool keypool;
            ssValue >> keypool;
            pwallet->setKeyPool.insert(nIndex);

            // If no metadata exists yet, create a default with the pool key's
            // creation time. Note that this may be overwritten by actually
            // stored metadata for that key later, which is fine.
            CKeyID keyid = keypool.vchPubKey.GetID();
            if (pwallet->mapKeyMetadata.count(keyid) == 0)
                pwallet->mapKeyMetadata[keyid] = CKeyMetadata(keypool.nTime);

        }
        else if (strType == "version")
        {
            ssValue >> wss.nFileVersion;
            if (wss.nFileVersion == 10300)
                wss.nFileVersion = 300;
        }
        else if (strType == "cscript")
        {
            uint160 hash;
            ssKey >> hash;
            CScript script;
            ssValue >> script;
            if (!pwallet->LoadCScript(script))
            {
                strErr = "Error reading wallet database: LoadCScript failed";
                return false;
            }
        }
        else if (strType == "orderposnext")
        {
            ssValue >> pwallet->nOrderPosNext;
        }
        else if (strType == "adrenaline")
	{
	    std::string sAlias;
	    ssKey >> sAlias;
	    CAdrenalineNodeConfig adrenalineNodeConfig;
	    ssValue >> adrenalineNodeConfig;
	    pwallet->mapMyAdrenalineNodes.insert(make_pair(sAlias, adrenalineNodeConfig));
	}
    } catch (const std::exception& e)
    {
        // WALLET-RCA-1207: a failed record must say WHAT failed without dumping
        // the record. consumed/remaining locate the failure inside the value; the
        // exception text distinguishes the container limit ("vector size too
        // large") from truncation and from a bad hash/CheckTransaction.
        const unsigned int nRemaining = (unsigned int)ssValue.size();
        const unsigned int nConsumed = nValueBytes > nRemaining ? nValueBytes - nRemaining : 0;
        const std::string strWhat = e.what();
        const bool fVectorLimit = strWhat.find("vector size too large") != std::string::npos;
        wss.nReadFailures++;
        if (strType == "tx")
        {
            wss.nTxReadFailures++;
            if (fVectorLimit)
                wss.nTxReadFailuresVectorLimit++;
        }
        else if (strType == "name")
            wss.nAddrBookReadFailures++;
        if (wss.vReadFailureSamples.size() < 8)
            wss.vReadFailureSamples.push_back(strprintf(
                "type=%s id=%s value_bytes=%u consumed=%u remaining=%u vector_limit=%s error=%s",
                strType.c_str(), strDiagId.c_str(), nValueBytes, nConsumed, nRemaining,
                fVectorLimit ? "yes" : "no", strWhat.c_str()));
        strErr = wss.vReadFailureSamples.back();
        return false;
    } catch (...)
    {
        wss.nReadFailures++;
        if (strType == "tx")
            wss.nTxReadFailures++;
        else if (strType == "name")
            wss.nAddrBookReadFailures++;
        if (wss.vReadFailureSamples.size() < 8)
            wss.vReadFailureSamples.push_back(strprintf(
                "type=%s id=%s value_bytes=%u consumed=%u remaining=%u error=unknown exception",
                strType.c_str(), strDiagId.c_str(), nValueBytes,
                nValueBytes > (unsigned int)ssValue.size() ? nValueBytes - (unsigned int)ssValue.size() : 0,
                (unsigned int)ssValue.size()));
        strErr = wss.vReadFailureSamples.back();
        return false;
    }
    return true;
}

static bool IsKeyType(string strType)
{
    return (strType== "key" || strType == "wkey" ||
            strType == "mkey" || strType == "ckey");
}

// ---- WALLET-LOAD PARALLELISM (perf/startup-phase-timing) -------------------
// Records are read from the BDB cursor (single-threaded: a Dbc is not
// shareable), the STATELESS per-key preparation is computed for a bounded batch
// in parallel, and every record is then applied strictly in cursor order under
// cs_wallet. Nothing about ordering, counters, error text or the canonical
// fallback path changes; only the CPU cost of PrepareKeyRecord is spread over
// threads. Batch memory is bounded: WALLET_LOAD_BATCH records of a few hundred
// bytes (key material only, never whole transactions).
static const size_t WALLET_LOAD_BATCH = 64;

class CWalletLoadPending
{
public:
    CDataStream ssKey;
    CDataStream ssValue;
    CPreparedKeyRecord prepared;
    bool fKeyRecord;
    bool fWKey;
    bool fPrepared;

    CWalletLoadPending()
        : ssKey(SER_DISK, CLIENT_VERSION), ssValue(SER_DISK, CLIENT_VERSION),
          fKeyRecord(false), fWKey(false), fPrepared(false) {}
};

static void PrepareWalletLoadBatchParallel(std::vector<CWalletLoadPending>& batch, int nThreads)
{
    if (nThreads <= 1 || batch.size() <= 1)
    {
        for (size_t i = 0; i < batch.size(); ++i)
            if (batch[i].fKeyRecord)
                batch[i].fPrepared = PrepareKeyRecord(batch[i].ssKey, batch[i].ssValue,
                                                      batch[i].fWKey, batch[i].prepared);
        return;
    }
    std::atomic<size_t> next(0);
    auto worker = [&batch, &next]() {
        for (;;)
        {
            const size_t i = next.fetch_add(1, std::memory_order_relaxed);
            if (i >= batch.size())
                return;
            CWalletLoadPending& p = batch[i];
            if (p.fKeyRecord)
                p.fPrepared = PrepareKeyRecord(p.ssKey, p.ssValue, p.fWKey, p.prepared);
        }
    };
    std::vector<std::thread> threads;
    threads.reserve((size_t)nThreads);
    for (int t = 0; t < nThreads; ++t)
        threads.push_back(std::thread(worker));
    for (size_t t = 0; t < threads.size(); ++t)
        threads[t].join();
}

DBErrors CWalletDB::LoadWallet(CWallet* pwallet)
{
    pwallet->vchDefaultKey = CPubKey();
    CWalletScanState wss;
    bool fNoncriticalErrors = false;
    DBErrors result = DB_LOAD_OK;

    // WALLET-LOAD PARALLELISM (perf/startup-phase-timing).
    // The expensive part of loading a large wallet is the per-record key
    // preparation (decode + EC re-derivation/verification of the public key,
    // ~1.7 ms/key on production wallets): it is STATELESS and was already moved
    // outside cs_wallet by the P2 locktrace work. PrepareKeyRecord therefore
    // runs here over a bounded batch of records in a small thread pool, and the
    // records are then APPLIED STRICTLY IN CURSOR ORDER under cs_wallet. Cursor
    // reads stay single-threaded (BDB Dbc is not shareable), application order,
    // counters, error strings and the canonical fallback path are unchanged.
    //   -walletloadthreads=1  -> previous strictly sequential behaviour.
    //   -walletloadthreads=N  -> N prep threads (capped at 8).
    //   unset                 -> min(8, hardware_concurrency()).
    int nWalletLoadThreads = (int)GetArg("-walletloadthreads", -1);
    if (nWalletLoadThreads <= 0)
    {
        const unsigned int nHw = std::thread::hardware_concurrency();
        nWalletLoadThreads = (nHw == 0) ? 1 : (int)((nHw < 8) ? nHw : 8);
    }
    if (nWalletLoadThreads > 8)
        nWalletLoadThreads = 8;

    std::vector<CWalletLoadPending> batch;
    batch.reserve(WALLET_LOAD_BATCH);

    auto FlushBatch = [&](bool fForce) {
        if (batch.empty() || (!fForce && batch.size() < WALLET_LOAD_BATCH))
            return;
        PrepareWalletLoadBatchParallel(batch, nWalletLoadThreads);
        for (size_t i = 0; i < batch.size(); ++i)
        {
            CWalletLoadPending& p = batch[i];
            string strType, strErr;
            LOCK(pwallet->cs_wallet);
            if (!ReadKeyValue(pwallet, p.ssKey, p.ssValue, wss, strType, strErr,
                              p.fPrepared ? &p.prepared : NULL))
            {
                // losing keys is considered a catastrophic error, anything else
                // we assume the user can live with:
                if (IsKeyType(strType))
                    result = DB_CORRUPT;
                else
                {
                    // Leave other errors alone, if we try to fix them we might make things worse.
                    fNoncriticalErrors = true; // ... but do warn the user there is something wrong.
                    if (strType == "tx")
                        // Rescan if there is a bad transaction record:
                        SoftSetBoolArg("-rescan", true);
                }
            }
            if (!strErr.empty())
                printf("%s\n", strErr.c_str());
        }
        batch.clear();
    };

    try {
        // P2 (walletdb): do NOT hold cs_wallet across the whole cursor walk.
        // The scan of a large wallet.dat performs ~27k per-key EC verifications
        // (43.0 s hold measured in production LOCKTRACE at the former
        // walletdb.cpp:535 LOCK). Only version inspection and the per-record
        // wallet mutations stay under the lock; BDB cursor reads and the
        // stateless key decode+EC verification run unlocked (see
        // PrepareKeyRecord). Lock order is unchanged: cs_wallet only, and
        // cs_main is never involved here.
        {
            int nMinVersion = 0;
            LOCK(pwallet->cs_wallet);
            if (Read((string)"minversion", nMinVersion))
            {
                if (nMinVersion > CLIENT_VERSION)
                    return DB_TOO_NEW;
                pwallet->LoadMinVersion(nMinVersion);
            }
        }

        // Get cursor
        Dbc* pcursor = GetCursor();
        if (!pcursor)
        {
            printf("Error getting wallet database cursor\n");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record (BDB cursor read: no wallet state touched)
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                printf("Error reading next record from wallet database\n");
                return DB_CORRUPT;
            }

            // Queue the record for the batched prepare/apply path. The record
            // type probe is cheap; only "key"/"wkey" records carry the expensive
            // stateless key preparation.
            CWalletLoadPending pending;
            pending.ssKey = ssKey;
            pending.ssValue = ssValue;
            {
                CDataStream ssProbe(ssKey);
                string probeType;
                try
                {
                    ssProbe >> probeType;
                }
                catch (...) { probeType.clear(); }
                if (probeType == "key" || probeType == "wkey")
                {
                    pending.fKeyRecord = true;
                    pending.fWKey = (probeType == "wkey");
                }
            }
            batch.push_back(pending);
            if (batch.size() >= WALLET_LOAD_BATCH)
                FlushBatch(true);
        }
        // Apply the trailing partial batch (same in-order application path).
        FlushBatch(true);
        pcursor->close();
    }
    catch (...)
    {
        result = DB_CORRUPT;
    }

    if (fNoncriticalErrors && result == DB_LOAD_OK)
        result = DB_NONCRITICAL_ERROR;

    // WALLET-RCA-1207: report per-record read failures in a form that names the
    // defect (record type, id, value size, bytes consumed, exception text) instead
    // of a single generic warning, and publish the counters so getinfo can report
    // skipped records separately from unbound ones. Must run BEFORE the early
    // return below: a degraded load returns here.
    if (wss.nReadFailures > 0)
    {
        pwallet->nWalletSkippedTxRecords = wss.nTxReadFailures;
        pwallet->nWalletSkippedAddrRecords = wss.nAddrBookReadFailures;
        pwallet->nWalletUnreadableVectorLimit = wss.nTxReadFailuresVectorLimit;
        pwallet->vWalletReadFailureSamples = wss.vReadFailureSamples;
        printf("WALLET_LOAD_READ_FAILURES read=%u tx=%u tx_vector_limit=%u addr=%u\n",
               wss.nReadFailures, wss.nTxReadFailures,
               wss.nTxReadFailuresVectorLimit, wss.nAddrBookReadFailures);
        for (size_t i = 0; i < wss.vReadFailureSamples.size(); ++i)
            printf("WALLET_LOAD_READ_FAILURE %s\n", wss.vReadFailureSamples[i].c_str());
    }

    // Any wallet corruption at all: skip any rewriting or
    // upgrading, we don't want to make it worse.
    if (result != DB_LOAD_OK)
        return result;

    printf("nFileVersion = %d\n", wss.nFileVersion);

    printf("Keys: %u plaintext, %u encrypted, %u w/ metadata, %u total\n",
           wss.nKeys, wss.nCKeys, wss.nKeyMeta, wss.nKeys + wss.nCKeys);

    // nTimeFirstKey is only reliable if all keys have metadata
    if ((wss.nKeys + wss.nCKeys) != wss.nKeyMeta)
        pwallet->nTimeFirstKey = 1; // 0 would be considered 'no value'


    BOOST_FOREACH(uint256 hash, wss.vWalletUpgrade)
        WriteTx(hash, pwallet->mapWallet[hash]);

    // Rewrite encrypted wallets of versions 0.4.0 and 0.5.0rc:
    if (wss.fIsEncrypted && (wss.nFileVersion == 40000 || wss.nFileVersion == 50000))
        return DB_NEED_REWRITE;

    if (wss.nFileVersion < CLIENT_VERSION) // Update
        WriteVersion(CLIENT_VERSION);

    if (wss.fAnyUnordered)
        result = ReorderTransactions(pwallet);

    return result;
}

DBErrors CWalletDB::FindWalletTx(CWallet* pwallet, vector<uint256>& vTxHash)
{
    pwallet->vchDefaultKey = CPubKey();
    bool fNoncriticalErrors = false;
    DBErrors result = DB_LOAD_OK;

    try {
        LOCK(pwallet->cs_wallet);
        int nMinVersion = 0;
        if (Read((string)"minversion", nMinVersion))
        {
            if (nMinVersion > CLIENT_VERSION)
                return DB_TOO_NEW;
            pwallet->LoadMinVersion(nMinVersion);
        }

        // Get cursor
        Dbc* pcursor = GetCursor();
        if (!pcursor)
        {
            printf("Error getting wallet database cursor\n");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                printf("Error reading next record from wallet database\n");
                return DB_CORRUPT;
            }

            string strType;
            ssKey >> strType;
            if (strType == "tx") {
                uint256 hash;
                ssKey >> hash;

                vTxHash.push_back(hash);
            }
        }
        pcursor->close();
    }
    catch (boost::thread_interrupted) {
        throw;
    }
    catch (...) {
        result = DB_CORRUPT;
    }

    if (fNoncriticalErrors && result == DB_LOAD_OK)
        result = DB_NONCRITICAL_ERROR;

    return result;
}

DBErrors CWalletDB::ZapWalletTx(CWallet* pwallet)
{
    // build list of wallet TXs
    vector<uint256> vTxHash;
    DBErrors err = FindWalletTx(pwallet, vTxHash);
    if (err != DB_LOAD_OK)
        return err;

    // erase each wallet TX
    BOOST_FOREACH (uint256& hash, vTxHash) {
        if (!EraseTx(hash))
            return DB_CORRUPT;
    }

    return DB_LOAD_OK;
}

extern std::atomic<int> g_walletCommitActive;

void ThreadFlushWalletDB(void* parg)
{
    // Make this thread recognisable as the wallet flushing thread
    RenameThread("innova-wallet");

    const string& strFile = ((const string*)parg)[0];
    static bool fOneThread;
    if (fOneThread)
        return;
    fOneThread = true;
    if (!GetBoolArg("-flushwallet", true))
        return;

    unsigned int nLastSeen = nWalletDBUpdated;
    unsigned int nLastFlushed = nWalletDBUpdated;
    int64_t nLastWalletUpdate = GetTime();
    while (!fShutdown)
    {
        MilliSleep(500);

        if (!IsInitialBlockDownload())
        {
            LOCK(cs_vNodes);
            for (CNode* pnode : vNodes)
            {
                bool fPeerCatchingUp = nBestHeight >= 0 && pnode->nChainHeight >= 0 &&
                                        pnode->nChainHeight + 24 < nBestHeight;
                uint64_t nMaxPeerSendBytes = (uint64_t)std::max<int64_t>(0, GetArg("-maxpp", 10000000));
                if (!fPeerCatchingUp &&
                    pnode->nSendBytes >= nMaxPeerSendBytes &&
                    GetTime() - pnode->nTimeConnected < GetArg("-maxpptime", 10*60))
                {
                    printf("Disconnecting and Banning Node: %s, Too Many SendBytes = %" PRIszu"\n", pnode->addr.ToString().c_str(), pnode->nSendBytes);
                    pnode->fDisconnect = true;
                    int bantime = 60*60*24;
                    CNode::Ban(pnode->addr, BanReasonNodeMisbehaving, bantime);
                    pnode->CloseSocketDisconnect();
                }
            }
        }

        if (nLastSeen != nWalletDBUpdated)
        {
            nLastSeen = nWalletDBUpdated;
            nLastWalletUpdate = GetTime();
        }

        if (nLastFlushed != nWalletDBUpdated && GetTime() - nLastWalletUpdate >= 2)
        {
            TRY_LOCK(bitdb.cs_db,lockDb);
            if (lockDb)
            {
                // Don't do this if any databases are in use
                int nRefCount = 0;
                map<string, int>::iterator mi = bitdb.mapFileUseCount.begin();
                while (mi != bitdb.mapFileUseCount.end())
                {
                    nRefCount += (*mi).second;
                    mi++;
                }

                if (nRefCount == 0 && !fShutdown && g_walletCommitActive.load(std::memory_order_relaxed) == 0)
                {
                    map<string, int>::iterator mi = bitdb.mapFileUseCount.find(strFile);
                    if (mi != bitdb.mapFileUseCount.end())
                    {
                        nLastFlushed = nWalletDBUpdated;
                        int64_t nStart = GetTimeMillis();

                        // Flush wallet.dat so it's self contained
                        dbFlushInProgress.store(true, std::memory_order_relaxed);
                        bitdb.CloseDb(strFile);
                        bitdb.CheckpointLSN(strFile);

                        bitdb.mapFileUseCount.erase(mi++);
                        dbFlushInProgress.store(false, std::memory_order_relaxed);
                        // Logging-only: silent on routine successful flushes; retain
                        // slow-flush telemetry above a 100ms threshold.
                        int64_t nFlushMs = GetTimeMillis() - nStart;
                        if (nFlushMs >= 100)
                            printf("Flushed wallet.dat %" PRId64 "ms\n", nFlushMs);
                    }
                }
            }
        }
    }
}

bool BackupWallet(const CWallet& wallet, const string& strDest)
{
    if (!wallet.fFileBacked)
        return false;
    while (!fShutdown)
    {
        {
            LOCK(bitdb.cs_db);
            if (!bitdb.mapFileUseCount.count(wallet.strWalletFile) || bitdb.mapFileUseCount[wallet.strWalletFile] == 0)
            {
                // Flush log data to the dat file
                bitdb.CloseDb(wallet.strWalletFile);
                bitdb.CheckpointLSN(wallet.strWalletFile);
                bitdb.mapFileUseCount.erase(wallet.strWalletFile);

                // Copy wallet.dat
                fs::path pathSrc = GetDataDir() / wallet.strWalletFile;
                fs::path pathDest(strDest);
                if (fs::is_directory(pathDest))
                    pathDest /= wallet.strWalletFile;

                try {
#if BOOST_VERSION >= 107800
                    fs::copy_file(pathSrc, pathDest, fs::copy_options::overwrite_existing);
#elif BOOST_VERSION >= 104000
                    fs::copy_file(pathSrc, pathDest, fs::copy_option::overwrite_if_exists);
#else
                    fs::copy_file(pathSrc, pathDest);
#endif
                    printf("copied wallet.dat to %s\n", pathDest.string().c_str());
                    return true;
                } catch(const fs::filesystem_error &e) {
                    printf("error copying wallet.dat to %s - %s\n", pathDest.string().c_str(), e.what());
                    return false;
                }
            }
        }
        MilliSleep(100);
    }
    return false;
}

//
// Try to (very carefully!) recover wallet.dat if there is a problem.
//
bool CWalletDB::Recover(CDBEnv& dbenv, std::string filename, bool fOnlyKeys)
{
    // Recovery procedure:
    // move wallet.dat to wallet.timestamp.bak
    // Call Salvage with fAggressive=true to
    // get as much data as possible.
    // Rewrite salvaged data to wallet.dat
    // Set -rescan so any missing transactions will be
    // found.
    int64_t now = GetTime();
    std::string newFilename = strprintf("wallet.%" PRId64".bak", now);

    int result = dbenv.dbenv.dbrename(NULL, filename.c_str(), NULL,
                                      newFilename.c_str(), DB_AUTO_COMMIT);
    if (result == 0)
        printf("Renamed %s to %s\n", filename.c_str(), newFilename.c_str());
    else
    {
        printf("Failed to rename %s to %s\n", filename.c_str(), newFilename.c_str());
        return false;
    }

    // The preserved original is the operator's only rollback: verify it exists and is
    // non-empty before any byte of the wallet is rewritten. Never continue on a copy
    // that is not provably there.
    {
        boost::system::error_code ec;
        const boost::uintmax_t nBackupSize = boost::filesystem::file_size(newFilename, ec);
        if (ec || nBackupSize == 0)
        {
            printf("RECOVERY ABORTED: backup %s is missing or empty (ec=%s size=%" PRIuMAX ") -- "
                   "wallet.dat left untouched\n",
                   newFilename.c_str(), ec.message().c_str(), (uintmax_t)nBackupSize);
            return false;
        }
        printf("Recovery backup verified: %s (%" PRIuMAX " bytes)\n", newFilename.c_str(), (uintmax_t)nBackupSize);
    }

    std::vector<CDBEnv::KeyValPair> salvagedData;
    bool allOK = dbenv.Salvage(newFilename, true, salvagedData);
    if (salvagedData.empty())
    {
        printf("Salvage(aggressive) found no records in %s.\n", newFilename.c_str());
        return false;
    }
    printf("Salvage(aggressive) found %" PRIszu" records\n", salvagedData.size());

    bool fSuccess = allOK;
    Db* pdbCopy = new Db(&dbenv.dbenv, 0);
    int ret = pdbCopy->open(NULL,                 // Txn pointer
                            filename.c_str(),   // Filename
                            "main",    // Logical db name
                            DB_BTREE,  // Database type
                            DB_CREATE,    // Flags
                            0);
    if (ret > 0)
    {
        printf("Cannot create database file %s\n", filename.c_str());
        return false;
    }
    CWallet dummyWallet;
    CWalletScanState wss;

    DbTxn* ptxn = dbenv.TxnBegin();
    BOOST_FOREACH(CDBEnv::KeyValPair& row, salvagedData)
    {
        if (fOnlyKeys)
        {
            CDataStream ssKey(row.first, SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(row.second, SER_DISK, CLIENT_VERSION);
            string strType, strErr;
            bool fReadOK = ReadKeyValue(&dummyWallet, ssKey, ssValue,
                                        wss, strType, strErr, NULL);
            if (!IsKeyType(strType))
                continue;
            if (!fReadOK)
            {
                printf("WARNING: CWalletDB::Recover skipping %s: %s\n", strType.c_str(), strErr.c_str());
                continue;
            }
        }
        Dbt datKey(&row.first[0], row.first.size());
        Dbt datValue(&row.second[0], row.second.size());
        int ret2 = pdbCopy->put(ptxn, &datKey, &datValue, DB_NOOVERWRITE);
        if (ret2 > 0)
            fSuccess = false;
    }
    ptxn->commit(0);
    pdbCopy->close(0);
    delete pdbCopy;

    return fSuccess;
}

bool CWalletDB::Recover(CDBEnv& dbenv, std::string filename)
{
    return CWalletDB::Recover(dbenv, filename, false);
}
