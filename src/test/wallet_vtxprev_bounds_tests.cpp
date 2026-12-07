// supporting-tx policy — wallet vtxPrev: bounded read (B) and no persisted supporting txs (A).
//
// P0 established (2026-11-09) that the two unreadable wallet records are valid
// serializations rejected by `count * sizeof(CMerkleTx) > MAX_VECTOR_SIZE`:
// 41 161 and 91 867 elements against a derived limit of 39 062. These tests pin
// both halves of the approved fix:
//   * a CWalletTx serialized by this code never carries a supporting list;
//   * a historical record with a large list is read element by element, bounded
//     by the bytes actually present, and still fails closed on truncation,
//     inflated counts, non-canonical CompactSize and absurd memory claims.

#include "wallet.h"
#include "walletdb.h"
#include "main.h"
#include "util.h"
#include "version.h"
#include "serialize.h"

#include <boost/test/unit_test.hpp>
#include <boost/filesystem.hpp>

#include <vector>

BOOST_AUTO_TEST_SUITE(wallet_vtxprev_bounds_tests)

namespace {

CMerkleTx MakeSupportingTx(unsigned int n, size_t nScriptBytes = 0)
{
    CTransaction tx;
    tx.nVersion = 1;
    tx.nTime = 1785000000u + n;
    CTxIn in;
    in.prevout.hash = uint256();
    in.prevout.n = n;
    if (nScriptBytes)
        in.scriptSig.assign(nScriptBytes, (unsigned char)(0x30 + (n % 16)));
    tx.vin.push_back(in);
    CMerkleTx mtx;
    static_cast<CTransaction&>(mtx) = tx;
    mtx.hashBlock = uint256();
    return mtx;
}

CWalletTx MakeWalletTx(unsigned int nInputs)
{
    CTransaction tx;
    tx.nVersion = 1;
    tx.nTime = 1785000000u;
    for (unsigned int i = 0; i < nInputs; ++i)
    {
        CTxIn in;
        uint256 h = uint256();
        ((unsigned char*)&h)[0] = (unsigned char)(i & 0xff);
        ((unsigned char*)&h)[1] = (unsigned char)((i >> 8) & 0xff);
        in.prevout.hash = h;
        in.prevout.n = i;
        in.scriptSig.assign(107, (unsigned char)(0x30 + (i % 16)));
        tx.vin.push_back(in);
    }
    CTxOut out1;
    out1.nValue = 4000000000LL;
    out1.scriptPubKey.assign(25, 0x76);
    tx.vout.push_back(out1);
    CTxOut out2;
    out2.nValue = 1000000;
    out2.scriptPubKey.assign(25, 0x76);
    tx.vout.push_back(out2);
    CWalletTx w(NULL, tx);
    w.nOrderPos = -1;
    return w;
}

// Serialize a record exactly as the historical writer did (vtxPrev included).
// The production writer now emits an empty vector, which is the point of test 1.
std::vector<unsigned char> SerializeHistorical(const CWalletTx& w,
                                               const std::vector<CMerkleTx>& vtxPrev,
                                               uint64_t nForcedCount = 0)
{
    CDataStream s(SER_DISK, CLIENT_VERSION);
    s << static_cast<const CMerkleTx&>(w);
    if (nForcedCount)
        s << nForcedCount;          // deliberately inconsistent count
    else
        s << vtxPrev;
    s << w.mapValue;
    s << w.vOrderForm;
    s << w.fTimeReceivedIsTxTime;
    s << w.nTimeReceived;
    s << w.fFromMe;
    char fSpent = false;
    s << fSpent;
    return std::vector<unsigned char>(s.begin(), s.end());
}

std::vector<unsigned char> Concat(const std::vector<unsigned char>& a, size_t nKeepA,
                                  const std::vector<unsigned char>& b)
{
    std::vector<unsigned char> out(a.begin(), a.begin() + std::min(nKeepA, a.size()));
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

std::vector<unsigned char> Truncate(const std::vector<unsigned char>& v, size_t n)
{
    return std::vector<unsigned char>(v.begin(), v.begin() + std::min(n, v.size()));
}

CWalletTx ReadBlob(const std::vector<unsigned char>& blob)
{
    CDataStream s(blob, SER_DISK, CLIENT_VERSION);
    CWalletTx w;
    s >> w;
    return w;
}

// Raw bytes as a wallet value: no length prefix, so ReadKeyValue sees exactly
// the bytes a historical writer produced (plus the injected defect).
struct RawWalletValue
{
    std::vector<unsigned char> v;
    IMPLEMENT_SERIALIZE(
        for (size_t i = 0; i < v.size(); ++i)
            READWRITE(v[i]);
    )
};

// CDB::Write is protected; the test needs to store a record that no public
// writer can produce (a deliberately unreadable one).
class CTestWalletDB : public CWalletDB
{
public:
    explicit CTestWalletDB(const std::string& strFile) : CWalletDB(strFile) {}
    bool WriteRawValue(const std::string& strType, const uint256& hash, const RawWalletValue& value)
    {
        return CDB::Write(std::make_pair(strType, hash), value, true);
    }
};

} // namespace

// A: the writer must not persist supporting transactions, in any write path.
BOOST_AUTO_TEST_CASE(writer_persists_empty_vtxprev)
{
    CWalletTx w = MakeWalletTx(30);
    for (unsigned int i = 0; i < 1000; ++i)
        w.vtxPrev.push_back(MakeSupportingTx(i));

    CDataStream s(SER_DISK, CLIENT_VERSION);
    s << w;
    std::vector<unsigned char> blob(s.begin(), s.end());

    CWalletTx back = ReadBlob(blob);
    BOOST_CHECK_EQUAL(back.vtxPrev.size(), 0u);
    BOOST_CHECK(back.GetHash() == w.GetHash());
    BOOST_CHECK_EQUAL(back.vin.size(), w.vin.size());
    BOOST_CHECK_EQUAL(back.vout.size(), w.vout.size());

    // The same record with the list written the historical way is much larger,
    // which is exactly the amplification the ADR removes.
    std::vector<unsigned char> hist = SerializeHistorical(w, w.vtxPrev);
    BOOST_CHECK(blob.size() < hist.size());
    BOOST_CHECK(ReadBlob(hist).vtxPrev.size() == 1000u); // reader still accepts it
}

// B: the two real counts from the P0 RCA must be readable.
BOOST_AUTO_TEST_CASE(reader_accepts_historical_counts)
{
    CWalletTx w = MakeWalletTx(3);
    std::vector<CMerkleTx> vtxPrev;
    vtxPrev.reserve(91867);
    for (unsigned int i = 0; i < 91867; ++i)
        vtxPrev.push_back(MakeSupportingTx(i));

    // 41 161 (0b41b916…) and 91 867 (a243d8c9…), the two failing records.
    const uint64_t counts[] = {41161, 91867};
    for (size_t k = 0; k < sizeof(counts) / sizeof(counts[0]); ++k)
    {
        std::vector<CMerkleTx> sub(vtxPrev.begin(), vtxPrev.begin() + counts[k]);
        std::vector<unsigned char> blob = SerializeHistorical(w, sub);
        CWalletTx back;
        BOOST_CHECK_NO_THROW(back = ReadBlob(blob));
        BOOST_CHECK_EQUAL(back.vtxPrev.size(), (size_t)counts[k]);
        BOOST_CHECK(back.GetHash() == w.GetHash());
        BOOST_CHECK(back.vtxPrev.front().GetHash() == sub.front().GetHash());
        BOOST_CHECK(back.vtxPrev.back().GetHash() == sub.back().GetHash());
    }
}

// B: the old failure boundary must not come back for other legitimate sizes.
BOOST_AUTO_TEST_CASE(reader_boundary_39062_39063)
{
    CWalletTx w = MakeWalletTx(2);
    std::vector<CMerkleTx> vtxPrev;
    for (unsigned int i = 0; i < 39063; ++i)
        vtxPrev.push_back(MakeSupportingTx(i));

    for (size_t n : {(size_t)39062, (size_t)39063})
    {
        std::vector<CMerkleTx> sub(vtxPrev.begin(), vtxPrev.begin() + n);
        std::vector<unsigned char> blob = SerializeHistorical(w, sub);
        CWalletTx back;
        BOOST_CHECK_NO_THROW(back = ReadBlob(blob));
        BOOST_CHECK_EQUAL(back.vtxPrev.size(), n);
    }
}

// B: truncation must still fail closed (structural bound from remaining bytes).
BOOST_AUTO_TEST_CASE(reader_rejects_truncated_payload)
{
    CWalletTx w = MakeWalletTx(2);
    std::vector<CMerkleTx> vtxPrev;
    for (unsigned int i = 0; i < 500; ++i)
        vtxPrev.push_back(MakeSupportingTx(i, 100));
    std::vector<unsigned char> blob = SerializeHistorical(w, vtxPrev);

    std::vector<unsigned char> cut = Truncate(blob, blob.size() / 2);
    BOOST_CHECK_THROW(ReadBlob(cut), std::ios_base::failure);
}

// B: a count that cannot fit in the remaining bytes is rejected without
// allocating for it (no blind resize).
BOOST_AUTO_TEST_CASE(reader_rejects_inflated_count)
{
    CWalletTx w = MakeWalletTx(2);
    std::vector<CMerkleTx> vtxPrev;
    for (unsigned int i = 0; i < 10; ++i)
        vtxPrev.push_back(MakeSupportingTx(i));

    // count says 1 000 000 but only 10 elements of data exist
    std::vector<unsigned char> blob = SerializeHistorical(w, vtxPrev, 1000000);
    BOOST_CHECK_THROW(ReadBlob(blob), std::ios_base::failure);
}

// B: absurd memory claims are rejected even when enough bytes are present.
BOOST_AUTO_TEST_CASE(reader_rejects_memory_above_ceiling)
{
    const uint64_t nMaxElements = (uint64_t)MAX_SIZE / sizeof(CMerkleTx);
    BOOST_CHECK_EQUAL(nMaxElements, 262144u); // 33 554 432 / 128

    CWalletTx w = MakeWalletTx(1);
    std::vector<CMerkleTx> vtxPrev;
    vtxPrev.reserve((size_t)nMaxElements + 1);
    for (uint64_t i = 0; i < nMaxElements + 1; ++i)
        vtxPrev.push_back(MakeSupportingTx((unsigned int)i)); // 51 B serialized
    std::vector<unsigned char> blob = SerializeHistorical(w, vtxPrev);

    BOOST_CHECK_THROW(ReadBlob(blob), std::ios_base::failure);
}

// B: non-canonical CompactSize is still rejected before anything is allocated.
BOOST_AUTO_TEST_CASE(reader_rejects_noncanonical_compactsize)
{
    CWalletTx w = MakeWalletTx(1);
    std::vector<CMerkleTx> vtxPrev;
    vtxPrev.push_back(MakeSupportingTx(0));

    CDataStream s(SER_DISK, CLIENT_VERSION);
    s << static_cast<const CMerkleTx&>(w);
    // 10 encoded as 0xfd 0x0a 0x00 is non-canonical and must be refused.
    s << (unsigned char)0xfd;
    s << (unsigned short)10;
    s << vtxPrev;
    s << w.mapValue;
    s << w.vOrderForm;
    s << w.fTimeReceivedIsTxTime;
    s << w.nTimeReceived;
    s << w.fFromMe;
    char fSpent = false;
    s << fSpent;

    std::vector<unsigned char> blob(s.begin(), s.end());
    BOOST_CHECK_THROW(ReadBlob(blob), std::ios_base::failure);
}

// B: a healthy record with an empty list keeps round-tripping byte-identically.
BOOST_AUTO_TEST_CASE(reader_empty_record_unchanged)
{
    CWalletTx w = MakeWalletTx(5);
    CDataStream s(SER_DISK, CLIENT_VERSION);
    s << w;
    std::vector<unsigned char> blob(s.begin(), s.end());

    CWalletTx back = ReadBlob(blob);
    CDataStream s2(SER_DISK, CLIENT_VERSION);
    s2 << back;
    std::vector<unsigned char> blob2(s2.begin(), s2.end());
    BOOST_CHECK(blob == blob2);
    BOOST_CHECK_EQUAL(back.vtxPrev.size(), 0u);
}

// WALLET-RCA-1207: a record the reader cannot parse must be REPORTED and counted,
// not silently skipped. Drives the real CWalletDB::LoadWallet path over a BDB that
// contains one tx record whose vtxPrev count is impossible, and asserts the
// counters that getinfo exposes (skipped tx vs unbound are different failures).
BOOST_AUTO_TEST_CASE(load_reports_unreadable_tx_record)
{
    const std::string strFile = "wallet-vtxprev-corrupt-test.dat";
    boost::filesystem::remove(GetDataDir() / strFile);

    CWalletTx bad = MakeWalletTx(1);
    const uint256 hashBad = bad.GetHash();
    {
        CTestWalletDB db(strFile);
        // Historical layout with an impossible supporting count: the transaction
        // itself parses, the vtxPrev vector cannot (count > remaining/51).
        RawWalletValue raw;
        raw.v = SerializeHistorical(bad, std::vector<CMerkleTx>(), 0x7fffffffULL);
        BOOST_REQUIRE(db.WriteRawValue("tx", hashBad, raw));
    }

    // Loading must degrade, must not crash, and must say which record failed.
    const bool fHadRescan = mapArgs.count("-rescan") > 0;
    const std::string strRescan = fHadRescan ? mapArgs["-rescan"] : std::string();
    CWallet wallet(strFile);
    bool fFirstRunRet = false;
    const DBErrors err = wallet.LoadWallet(fFirstRunRet);
    if (fHadRescan) mapArgs["-rescan"] = strRescan; else mapArgs.erase("-rescan");

    BOOST_CHECK_EQUAL((int)err, (int)DB_NONCRITICAL_ERROR);
    BOOST_CHECK(wallet.IsWalletDegraded());
    BOOST_CHECK_EQUAL(wallet.mapWallet.count(hashBad), 0u);          // never published
    BOOST_CHECK_EQUAL(wallet.nWalletSkippedTxRecords, 1u);           // skipped, not unbound
    BOOST_REQUIRE_EQUAL(wallet.vWalletReadFailureSamples.size(), 1u);
    const std::string& s = wallet.vWalletReadFailureSamples[0];
    // The sample must NAME the record and the failure, whatever the exception is.
    BOOST_CHECK_MESSAGE(s.find("type=tx") != std::string::npos, "sample: " << s);
    BOOST_CHECK_MESSAGE(s.find(hashBad.ToString()) != std::string::npos, "sample: " << s);
    BOOST_CHECK_MESSAGE(s.find("value_bytes=") != std::string::npos, "sample: " << s);
    BOOST_CHECK_MESSAGE(s.find("consumed=") != std::string::npos, "sample: " << s);
    BOOST_CHECK_MESSAGE(s.find("remaining=") != std::string::npos, "sample: " << s);
    BOOST_CHECK_MESSAGE(s.find("error=") != std::string::npos, "sample: " << s);
    // The limit counter is consistent with what the message says.
    const bool fLimit = s.find("vector_limit=yes") != std::string::npos;
    BOOST_CHECK_EQUAL(wallet.nWalletUnreadableVectorLimit, fLimit ? 1u : 0u);

    boost::filesystem::remove(GetDataDir() / strFile);
}

BOOST_AUTO_TEST_SUITE_END()
