// Copyright (c) 2026 The Innova developers
// Distributed under the MIT/X11 software license.
//
// Regression coverage for the deferred wallet best-block locator
// (restored from 8fc67d8c "ibd:[perf] batch the wallet best-block locator"):
//   - locator writes are batched by block count (default 1000) and by age
//     (30 s cap), so the per-block wallet DB update -> ThreadFlushWalletDB
//     close+checkpoint (1.5-2.5 s per block) no longer happens every block;
//   - -walletlocatorbatch=0 restores per-block flushing (fail-safe knob);
//   - flushing clears the pending state and persists the locator.

#include <boost/test/unit_test.hpp>

#include "main.h"
#include "wallet.h"
#include "util.h"

namespace {
struct LocatorBatchArgsGuard
{
    bool had;
    std::string saved;
    LocatorBatchArgsGuard() : had(mapArgs.count("-walletlocatorbatch") > 0)
    {
        if (had) saved = mapArgs["-walletlocatorbatch"];
    }
    ~LocatorBatchArgsGuard()
    {
        if (had) mapArgs["-walletlocatorbatch"] = saved;
        else mapArgs.erase("-walletlocatorbatch");
        ResetWalletLocatorBatchForTest();
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(wallet_locator_batch_tests)

BOOST_AUTO_TEST_CASE(default_batch_is_1000_blocks)
{
    LocatorBatchArgsGuard guard;
    mapArgs.erase("-walletlocatorbatch");
    ResetWalletLocatorBatchForTest();

    CBlockLocator loc;
    for (int i = 1; i <= 999; i++)
    {
        DeferWalletBestChain(loc);
        BOOST_REQUIRE(!WalletLocatorBatchDueForTest());
    }
    DeferWalletBestChain(loc);
    BOOST_CHECK_EQUAL(PendingWalletLocatorBlocks(), 1000);
    BOOST_CHECK(WalletLocatorBatchDueForTest());

    std::string err;
    BOOST_CHECK(FlushWalletBestChainLocator(err));
    BOOST_CHECK(err.empty());
    BOOST_CHECK(!HasPendingWalletLocator());
    BOOST_CHECK_EQUAL(PendingWalletLocatorBlocks(), 0);
    BOOST_CHECK(!WalletLocatorBatchDueForTest());
}

BOOST_AUTO_TEST_CASE(count_threshold_flushes_and_resets_pending)
{
    LocatorBatchArgsGuard guard;
    mapArgs["-walletlocatorbatch"] = "3";
    ResetWalletLocatorBatchForTest();

    BOOST_CHECK(!HasPendingWalletLocator());
    BOOST_CHECK(!WalletLocatorBatchDueForTest());

    CBlockLocator loc;
    DeferWalletBestChain(loc);
    DeferWalletBestChain(loc);
    BOOST_CHECK_EQUAL(PendingWalletLocatorBlocks(), 2);
    BOOST_CHECK(!WalletLocatorBatchDueForTest());
    DeferWalletBestChain(loc);
    BOOST_CHECK(WalletLocatorBatchDueForTest());

    std::string err;
    BOOST_CHECK(FlushWalletBestChainLocator(err));
    BOOST_CHECK(err.empty());
    BOOST_CHECK(!HasPendingWalletLocator());
    BOOST_CHECK_EQUAL(PendingWalletLocatorBlocks(), 0);

    // Flushing with nothing pending is a no-op success.
    BOOST_CHECK(FlushWalletBestChainLocator(err));
    BOOST_CHECK(err.empty());
}

BOOST_AUTO_TEST_CASE(zero_batch_keeps_per_block_behaviour)
{
    LocatorBatchArgsGuard guard;
    mapArgs["-walletlocatorbatch"] = "0";
    ResetWalletLocatorBatchForTest();

    CBlockLocator loc;
    DeferWalletBestChain(loc);
    BOOST_CHECK_EQUAL(PendingWalletLocatorBlocks(), 1);
    BOOST_CHECK(WalletLocatorBatchDueForTest());

    std::string err;
    BOOST_CHECK(FlushWalletBestChainLocator(err));
    BOOST_CHECK(!HasPendingWalletLocator());
}

BOOST_AUTO_TEST_CASE(negative_batch_is_clamped_to_zero)
{
    LocatorBatchArgsGuard guard;
    mapArgs["-walletlocatorbatch"] = "-5";
    ResetWalletLocatorBatchForTest();

    DeferWalletBestChain(CBlockLocator());
    BOOST_CHECK(WalletLocatorBatchDueForTest());
    std::string err;
    BOOST_CHECK(FlushWalletBestChainLocator(err));
}

BOOST_AUTO_TEST_SUITE_END()
