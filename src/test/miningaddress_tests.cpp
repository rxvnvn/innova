// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include "miner.h"
#include "base58.h"
#include "uint256.h"
#include "test/atomicreorg_fixture.h"

extern CWallet* pwalletMain;

/**
 * Focused coverage for the optional fixed PoW mining payout
 * (-miningaddress -> sMinerFixedPayoutScript):
 *   - valid address on the CURRENT network installs exactly the P2PKH script
 *     that the miner would use verbatim (CreateNewBlock uses this script);
 *   - invalid base58 / bad payload fails closed (no silent fallback);
 *   - a FOREIGN-NETWORK address fails closed;
 *   - P2SH destinations install the P2SH script;
 *   - the empty string clears the script (legacy reserve-key path restored).
 */

struct MiningPayoutRAII
{
    CScript saved;
    bool savedTestNet;

    MiningPayoutRAII() : savedTestNet(fTestNet)
    {
        saved = sMinerFixedPayoutScript;
        sMinerFixedPayoutScript.clear();
        fTestNet = GetBoolArg("-regtest"); // regtest uses mainnet address prefixes
    }
    ~MiningPayoutRAII()
    {
        sMinerFixedPayoutScript = saved;
        fTestNet = savedTestNet;
    }
};

BOOST_FIXTURE_TEST_SUITE(miningaddress_tests, MiningPayoutRAII)

/** Deterministic valid address on the CURRENT network prefixes. */
static std::string MakeNetworkAddress(const unsigned char seed)
{
    CBitcoinAddress addr;
    BOOST_CHECK(addr.Set(CKeyID(uint160(seed))));
    return addr.ToString();
}

BOOST_AUTO_TEST_CASE(parse_valid_installs_p2pkh_script)
{
    CBitcoinAddress source;
    BOOST_CHECK(source.Set(CKeyID(uint160(0xAA))));
    std::string strAddr = source.ToString();

    CScript expect;
    expect.SetDestination(source.Get());

    std::string strError;
    BOOST_CHECK(ParseMiningPayoutAddress(strAddr, strError));
    BOOST_CHECK_MESSAGE(strError.empty(), "no error expected, got: " << strError);
    BOOST_CHECK(!sMinerFixedPayoutScript.empty());
    BOOST_CHECK(sMinerFixedPayoutScript == expect);
}

BOOST_AUTO_TEST_CASE(parse_empty_string_clears_script)
{
    std::string strAddr1 = MakeNetworkAddress(0x01);
    std::string strError;
    BOOST_CHECK(ParseMiningPayoutAddress(strAddr1, strError));
    BOOST_CHECK(!sMinerFixedPayoutScript.empty());

    BOOST_CHECK(ParseMiningPayoutAddress("", strError));
    BOOST_CHECK_MESSAGE(strError.empty(), "no error expected, got: " << strError);
    BOOST_CHECK(sMinerFixedPayoutScript.empty());
}

BOOST_AUTO_TEST_CASE(invalid_base58_fails_closed)
{
    std::string strError;
    BOOST_CHECK(!ParseMiningPayoutAddress(",this is not base58", strError));
    BOOST_CHECK_MESSAGE(!strError.empty(), "an error must be reported");
    BOOST_CHECK(sMinerFixedPayoutScript.empty());
}

BOOST_AUTO_TEST_CASE(bad_checksum_fails_closed)
{
    // Take a valid address and corrupt one interior character: because the
    // string is checksummed, any altered character yields a different
    // payload+checksum pair and must be rejected.
    std::string strAddr = MakeNetworkAddress(0x22);
    std::string corrupted = strAddr;
    corrupted[3] = (corrupted[3] == '9' ? '8' : '9');

    std::string strError;
    BOOST_CHECK(!ParseMiningPayoutAddress(corrupted, strError));
    BOOST_CHECK_MESSAGE(!strError.empty(), "an error must be reported");
    BOOST_CHECK(sMinerFixedPayoutScript.empty());
}

BOOST_AUTO_TEST_CASE(foreign_network_fails_closed)
{
    // Mainnet-format address must be rejected while the node runs with the
    // testnet prefix, and vice versa (Innova: regtest shares mainnnet
    // prefixes; testnet has its own version bytes).
    bool fOriginalTestNet = fTestNet;
    fTestNet = false;
    std::string strMain = MakeNetworkAddress(0x33);
    fTestNet = true;
    std::string strError;
    BOOST_CHECK(!ParseMiningPayoutAddress(strMain, strError));
    BOOST_CHECK_MESSAGE(!strError.empty(), "an error must be reported");
    BOOST_CHECK(sMinerFixedPayoutScript.empty());
    fTestNet = fOriginalTestNet;
}

BOOST_AUTO_TEST_CASE(p2sh_destination_installs_script)
{
    CBitcoinAddress scriptAddr;
    BOOST_CHECK(scriptAddr.Set(CScriptID(uint160(0x5B))));
    std::string strAddr = scriptAddr.ToString();

    CScript expect;
    expect.SetDestination(scriptAddr.Get());

    std::string strError;
    BOOST_CHECK(ParseMiningPayoutAddress(strAddr, strError));
    BOOST_CHECK_MESSAGE(strError.empty(), "no error expected, got: " << strError);
    BOOST_CHECK(sMinerFixedPayoutScript == expect);
}

BOOST_AUTO_TEST_CASE(coldstake_address_installs_p2pkh_script)
{
    // A cold-staking encoding carries an ordinary CKeyID; the payout is still
    // the P2PKH script for that key, exactly as CBitcoinAddress::Get() reports.
    CBitcoinAddress source;
    BOOST_CHECK(source.SetStaking(CKeyID(uint160(0x6C))));
    std::string strAddr = source.ToString();

    CScript expect;
    expect.SetDestination(source.Get());

    std::string strError;
    BOOST_CHECK(ParseMiningPayoutAddress(strAddr, strError));
    BOOST_CHECK_MESSAGE(strError.empty(), "no error expected, got: " << strError);
    BOOST_CHECK(sMinerFixedPayoutScript == expect);
}

BOOST_AUTO_TEST_CASE(controller_null_wallet_requires_fixed_address)
{
    std::string strError;
    CCPUMinerController controller(
        [](CCPUMinerController& c, CWallet*, unsigned int, unsigned int, uint64_t sessionId) {
            while (!c.WaitForStop(sessionId, 10))
            {
            }
        });

    BOOST_CHECK(!controller.Start(NULL, 1, strError));
    BOOST_CHECK_MESSAGE(!strError.empty(), "an error must be reported");
    BOOST_CHECK_EQUAL(controller.GetStatus().activeThreads, 0);

    // With a fixed payout script the coinbase needs no local key, so the CPU
    // miner may start without a wallet.
    std::string strAddr = MakeNetworkAddress(0x41);
    BOOST_REQUIRE(ParseMiningPayoutAddress(strAddr, strError));
    strError.clear();
    BOOST_REQUIRE(controller.Start(NULL, 1, strError));
    BOOST_CHECK(controller.GetStatus().running);
    controller.Stop();
    BOOST_CHECK_EQUAL(controller.GetStatus().activeThreads, 0);
}

BOOST_AUTO_TEST_CASE(external_coinbase_not_added_to_wallet)
{
    std::string strAddr = MakeNetworkAddress(0x55);
    std::string strError;
    BOOST_REQUIRE(ParseMiningPayoutAddress(strAddr, strError));
    const CScript externalScript = sMinerFixedPayoutScript;

    CTransaction coinbase;
    coinbase.nVersion = 1;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig = CScript() << 1 << 0;
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = COIN;
    coinbase.vout[0].scriptPubKey = externalScript;

    CBlock block;
    block.nVersion = CBlock::CURRENT_VERSION;
    block.nTime = 1234567890;
    block.nBits = 0x1e0fffff;
    block.vtx.push_back(coinbase);

    size_t nWalletBefore;
    size_t nKeyPoolBefore;
    {
        LOCK(pwalletMain->cs_wallet);
        nWalletBefore = pwalletMain->mapWallet.size();
        nKeyPoolBefore = pwalletMain->setKeyPool.size();
    }

    bool fAdded = true;
    {
        LOCK(cs_main);
        fAdded = pwalletMain->AddToWalletIfInvolvingMe(coinbase, &block, true);
    }

    BOOST_CHECK(!fAdded);
    {
        LOCK(pwalletMain->cs_wallet);
        BOOST_CHECK_EQUAL(pwalletMain->mapWallet.size(), nWalletBefore);
        BOOST_CHECK_EQUAL(pwalletMain->setKeyPool.size(), nKeyPoolBefore);
    }
}

BOOST_AUTO_TEST_CASE(createblock_pays_fixed_script_without_touching_wallet)
{
    atomictest::ArmedStoreFixture armedStore;
    BOOST_REQUIRE_MESSAGE(armedStore.armed, armedStore.err);

    std::string strAddr = MakeNetworkAddress(0x66);
    std::string strError;
    BOOST_REQUIRE(ParseMiningPayoutAddress(strAddr, strError));
    const CScript fixedScript = sMinerFixedPayoutScript;

    size_t nWalletBefore;
    size_t nKeyPoolBefore;
    {
        LOCK(pwalletMain->cs_wallet);
        nWalletBefore = pwalletMain->mapWallet.size();
        nKeyPoolBefore = pwalletMain->setKeyPool.size();
    }

    std::unique_ptr<CBlock> pblock(CreateNewBlock(pwalletMain, false, NULL, NULL));
    BOOST_REQUIRE(pblock.get() != NULL);
    BOOST_REQUIRE(!pblock->vtx.empty());
    BOOST_CHECK(pblock->vtx[0].IsCoinBase());
    BOOST_REQUIRE(!pblock->vtx[0].vout.empty());
    BOOST_CHECK(pblock->vtx[0].vout[0].scriptPubKey == fixedScript);

    {
        LOCK(pwalletMain->cs_wallet);
        BOOST_CHECK_EQUAL(pwalletMain->mapWallet.size(), nWalletBefore);
        BOOST_CHECK_EQUAL(pwalletMain->setKeyPool.size(), nKeyPoolBefore);
    }

    // The wallet-side filter used by SyncWithWallets must ignore a coinbase
    // paying an address that does not belong to this wallet.
    bool fAdded = true;
    {
        LOCK(cs_main);
        fAdded = pwalletMain->AddToWalletIfInvolvingMe(pblock->vtx[0], pblock.get(), true);
    }
    BOOST_CHECK(!fAdded);
    {
        LOCK(pwalletMain->cs_wallet);
        BOOST_CHECK_EQUAL(pwalletMain->mapWallet.size(), nWalletBefore);
        BOOST_CHECK_EQUAL(pwalletMain->setKeyPool.size(), nKeyPoolBefore);
    }
}

BOOST_AUTO_TEST_CASE(explicit_empty_option_fails_closed)
{
    std::string strError;
    BOOST_CHECK(!ValidateMiningPayoutOption(true, "", strError));
    BOOST_CHECK(sMinerFixedPayoutScript.empty());
    BOOST_CHECK(!strError.empty());
    BOOST_CHECK(ValidateMiningPayoutOption(false, "", strError));
    BOOST_CHECK(sMinerFixedPayoutScript.empty());
}

/** Regression: single collateralnode paid in the previous block must still be
 *  selected. The legacy rule (nBlockLastPaid < tip-10) never matched on a
 *  one-CN network and the miner emitted an EMPTY scriptPubKey (anyone-can-
 *  spend) for the 65% collateralnode share. */
static CNPayeeCandidate MakeCNCandidate(unsigned char seed, bool enabled,
                                        int nBlockLastPaid, int nRank)
{
    CNPayeeCandidate c;
    c.scriptPubKey.SetDestination(CKeyID(uint160(seed)));
    c.enabled = enabled;
    c.nBlockLastPaid = nBlockLastPaid;
    c.nRank = nRank;
    return c;
}

BOOST_AUTO_TEST_CASE(fallback_selects_recently_paid_cn)
{
    std::vector<CNPayeeCandidate> v;
    v.push_back(MakeCNCandidate(0x11, true, 1000, 1));
    CScript chosen = SelectFallbackCollateralnodePayee(v, 1001);
    BOOST_CHECK(!chosen.empty());
    BOOST_CHECK(chosen == v[0].scriptPubKey);
}

BOOST_AUTO_TEST_CASE(fallback_prefers_older_than_window)
{
    std::vector<CNPayeeCandidate> v;
    v.push_back(MakeCNCandidate(0x11, true, 1000, 1));
    v.push_back(MakeCNCandidate(0x22, true, 900, 2));
    CScript chosen = SelectFallbackCollateralnodePayee(v, 1001);
    BOOST_CHECK(chosen == v[1].scriptPubKey);
}

BOOST_AUTO_TEST_CASE(fallback_ignores_disabled_and_empty)
{
    std::vector<CNPayeeCandidate> v;
    v.push_back(MakeCNCandidate(0x11, false, 0, 1));   // disabled, oldest
    CNPayeeCandidate noScript = MakeCNCandidate(0x33, true, 0, 1);
    noScript.scriptPubKey.clear();
    v.push_back(noScript);                             // empty script
    v.push_back(MakeCNCandidate(0x22, true, 999, 2));
    CScript chosen = SelectFallbackCollateralnodePayee(v, 1001);
    BOOST_CHECK(chosen == v[2].scriptPubKey);
}

BOOST_AUTO_TEST_CASE(fallback_ties_break_by_rank)
{
    std::vector<CNPayeeCandidate> v;
    v.push_back(MakeCNCandidate(0x11, true, 995, 3));
    v.push_back(MakeCNCandidate(0x22, true, 995, 1));
    CScript chosen = SelectFallbackCollateralnodePayee(v, 1001);
    BOOST_CHECK(chosen == v[1].scriptPubKey);
}

BOOST_AUTO_TEST_CASE(fallback_no_enabled_returns_empty_fail_closed)
{
    std::vector<CNPayeeCandidate> empty;
    BOOST_CHECK(SelectFallbackCollateralnodePayee(empty, 1001).empty());
    std::vector<CNPayeeCandidate> v;
    v.push_back(MakeCNCandidate(0x11, false, 0, 1));
    BOOST_CHECK(SelectFallbackCollateralnodePayee(v, 1001).empty());
}

/** OWNER regression (wallet A vs external wallet B):
 *  - wallet A owns its own key; miningaddress belongs to a DIFFERENT wallet B
 *    whose private key is never imported into A;
 *  - validateaddress-equivalent IsMine(B) is false in A (own stays true);
 *  - payouts/miningaddress changes never alter wallet A's balance;
 *  - changing miningaddress between two external addresses changes nothing. */
BOOST_AUTO_TEST_CASE(external_miningaddress_never_changes_wallet_balance_or_ismine)
{
    // Wallet A: fresh own key.
    CPubKey ownPub = pwalletMain->GenerateNewKey();
    CBitcoinAddress ownAddr;
    BOOST_REQUIRE(ownAddr.Set(ownPub.GetID()));

    // Wallet B: key generated outside wallet A, never added to it.
    CKey extKey;
    extKey.MakeNewKey(true);
    CBitcoinAddress extAddr;
    BOOST_REQUIRE(extAddr.Set(extKey.GetPubKey().GetID()));

    const CScript ownScript = GetScriptForDestination(ownAddr.Get());
    const CScript extScript = GetScriptForDestination(extAddr.Get());

    // CWallet::IsMine takes CTxOut (validateaddress uses the same path).
    auto walletOwns = [](const CScript& script) -> bool {
        CTxOut out;
        out.scriptPubKey = script;
        return pwalletMain->IsMine(out) != MINE_NO;
    };

    BOOST_CHECK(walletOwns(ownScript));
    BOOST_CHECK(!walletOwns(extScript));

    const int64_t balBefore = pwalletMain->GetBalance();
    const CWallet::Aggregates aggBefore = pwalletMain->GetAggregates();

    // Set miningaddress to external B.
    std::string strError;
    BOOST_REQUIRE(ParseMiningPayoutAddress(extAddr.ToString(), strError));
    BOOST_CHECK(sMinerFixedPayoutScript == extScript);
    BOOST_CHECK_EQUAL(pwalletMain->GetBalance(), balBefore);
    BOOST_CHECK(!walletOwns(extScript));
    BOOST_CHECK(walletOwns(ownScript));

    // A coinbase paying external B is not added to wallet A and does not
    // change its balance or aggregates.
    CTransaction coinbase;
    coinbase.nVersion = 1;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig = CScript() << 1 << 0;
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = 50 * COIN;
    coinbase.vout[0].scriptPubKey = extScript;
    CBlock block;
    block.nVersion = CBlock::CURRENT_VERSION;
    block.nTime = 1234567890;
    block.nBits = 0x1e0fffff;
    block.vtx.push_back(coinbase);

    bool fAdded = true;
    {
        LOCK(cs_main);
        fAdded = pwalletMain->AddToWalletIfInvolvingMe(coinbase, &block, true);
    }
    BOOST_CHECK(!fAdded);
    BOOST_CHECK_EQUAL(pwalletMain->GetBalance(), balBefore);
    {
        const CWallet::Aggregates aggAfter = pwalletMain->GetAggregates();
        BOOST_CHECK_EQUAL(aggAfter.balance, aggBefore.balance);
        BOOST_CHECK_EQUAL(aggAfter.immature, aggBefore.immature);
    }

    // Switch miningaddress to a DIFFERENT external address (wallet C):
    // wallet A's balance and ownership must stay unchanged.
    CKey ext2Key;
    ext2Key.MakeNewKey(true);
    CBitcoinAddress ext2Addr;
    BOOST_REQUIRE(ext2Addr.Set(ext2Key.GetPubKey().GetID()));
    const CScript ext2Script = GetScriptForDestination(ext2Addr.Get());
    BOOST_REQUIRE(ParseMiningPayoutAddress(ext2Addr.ToString(), strError));
    BOOST_CHECK(sMinerFixedPayoutScript == ext2Script);
    BOOST_CHECK(!walletOwns(ext2Script));
    BOOST_CHECK(!walletOwns(extScript));
    BOOST_CHECK(walletOwns(ownScript));
    BOOST_CHECK_EQUAL(pwalletMain->GetBalance(), balBefore);

    // Clearing the option (legacy keypool path) does not alter balance either.
    BOOST_REQUIRE(ParseMiningPayoutAddress("", strError));
    BOOST_CHECK(sMinerFixedPayoutScript.empty());
    BOOST_CHECK_EQUAL(pwalletMain->GetBalance(), balBefore);
}

/** getblocktemplate reporting must never disagree with the template coinbase:
 *  the collateralnode payee is the LAST coinbase output appended by
 *  CreateNewBlock (the legacy duplicate selector could report the burn
 *  address/empty script instead of the real payee). */
BOOST_AUTO_TEST_CASE(template_payee_derived_from_coinbase)
{
    CScript cnScript;
    cnScript.SetDestination(CKeyID(uint160(0xC9)));
    CScript minerScript;
    minerScript.SetDestination(CKeyID(uint160(0x35)));

    // 2 outputs: [0] miner payout, [1] collateralnode payee (last).
    {
        CTransaction cb;
        cb.nVersion = 1;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vout.resize(2);
        cb.vout[0].nValue = 5250000;
        cb.vout[0].scriptPubKey = minerScript;
        cb.vout[1].nValue = 9750000;
        cb.vout[1].scriptPubKey = cnScript;
        CBlock b;
        b.vtx.push_back(cb);
        BOOST_CHECK(DeriveTemplateCollateralnodePayee(b) == cnScript);
    }
    // 1 output only (pre-activation / no CN payment) -> empty.
    {
        CTransaction cb;
        cb.nVersion = 1;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vout.resize(1);
        cb.vout[0].nValue = 15000000;
        cb.vout[0].scriptPubKey = minerScript;
        CBlock b;
        b.vtx.push_back(cb);
        BOOST_CHECK(DeriveTemplateCollateralnodePayee(b).empty());
    }
    // Empty template -> empty.
    {
        CBlock b;
        BOOST_CHECK(DeriveTemplateCollateralnodePayee(b).empty());
    }
    // Non-coinbase first tx -> empty.
    {
        CTransaction tx;
        tx.nVersion = 1;
        tx.vin.resize(1);
        tx.vin[0].prevout.hash = uint256(1);
        tx.vin[0].prevout.n = 0;
        tx.vout.resize(2);
        tx.vout[0].nValue = 1;
        tx.vout[1].nValue = 1;
        tx.vout[1].scriptPubKey = cnScript;
        CBlock b;
        b.vtx.push_back(tx);
        BOOST_CHECK(DeriveTemplateCollateralnodePayee(b).empty());
    }
}

BOOST_AUTO_TEST_SUITE_END()
