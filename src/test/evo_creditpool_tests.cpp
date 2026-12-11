// Copyright (c) 2026 The Kerrigan developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <evo/chainhelper.h>
#include <evo/creditpool.h>
#include <evo/evodb.h>
#include <evo/mnhftx.h>
#include <hash.h>
#include <node/context.h>
#include <sync.h>
#include <uint256.h>
#include <util/check.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <optional>
#include <string>
#include <thread>
#include <utility>

namespace {

// DB_CREDITPOOL_SNAPSHOT and DISK_SNAPSHOT_PERIOD of evo/creditpool.cpp and .h.
const std::string DB_CREDITPOOL_SNAPSHOT{"cpm_S"};
constexpr int SNAPSHOT_HEIGHT{576};

// 430 is one of TestChainSetup's pinned chains; V20, and with it the credit pool, is active
// from height 432 on regtest. Every block is mined the way a mining node does it:
// BlockAssembler::CreateNewBlock (its addPackageTxs reads the credit pool of the tip, outside
// any EvoDB transaction, then TestBlockValidity opens one and rolls it back), then
// ProcessNewBlock (ConnectTip, inside a transaction that is committed).
struct CreditPoolSetup : public TestChainSetup {
    CreditPoolSetup() : TestChainSetup(430) {}

    CEvoDB& EvoDb() { return *Assert(m_node.evodb); }
    CChainstateHelper& ChainHelper() { return *Assert(m_node.chain_helper); }
    const CBlockIndex* Tip() { return WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()); }

    void MineTo(int height)
    {
        mineBlocks(height - Tip()->nHeight);
        BOOST_REQUIRE_EQUAL(Tip()->nHeight, height);
    }

    static std::pair<std::string, uint256> Key(const CBlockIndex& block)
    {
        return {DB_CREDITPOOL_SNAPSHOT, block.GetBlockHash()};
    }

    //! The snapshot of `block` as EvoDB serves it, its pending writes included.
    std::optional<CCreditPool> Snapshot(const CBlockIndex& block)
    {
        CCreditPool pool;
        if (!EvoDb().Read(Key(block), pool)) return std::nullopt;
        return pool;
    }

    //! The snapshot of `block` in the database itself, after a full flush.
    std::optional<CCreditPool> SnapshotOnDisk(const CBlockIndex& block)
    {
        m_node.chainman->ActiveChainstate().ForceFlushStateToDisk();
        CCreditPool pool;
        if (!EvoDb().GetRawDB().Read(Key(block), pool)) return std::nullopt;
        return pool;
    }

    //! Whether EvoDB's current transaction holds no pending writes, as the next root commit
    //! (FlushStateToDisk) asserts.
    bool CurTransactionClean()
    {
        CEvoDB& evodb{EvoDb()};
        LOCK(evodb.cs);
        return evodb.GetCurTransaction().IsClean();
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(evo_creditpool_tests)

BOOST_FIXTURE_TEST_CASE(transaction_belongs_to_the_thread_that_opened_it, RegTestingSetup)
{
    CEvoDB& evodb{*Assert(m_node.evodb)};
    const auto on_other_thread{[&] {
        bool active{true};
        std::thread{[&] { active = evodb.HasActiveTransaction(); }}.join();
        return active;
    }};

    BOOST_CHECK(!evodb.HasActiveTransaction());
    {
        auto tx{evodb.BeginTransaction()};
        BOOST_CHECK(evodb.HasActiveTransaction());
        BOOST_CHECK(!on_other_thread());
        tx->Commit();
        BOOST_CHECK(!evodb.HasActiveTransaction());
    }
    {
        auto tx{evodb.BeginTransaction()};
        BOOST_CHECK(evodb.HasActiveTransaction());
        tx->Rollback();
        BOOST_CHECK(!evodb.HasActiveTransaction());
    }
    {
        auto tx{evodb.BeginTransaction()};
        BOOST_CHECK(evodb.HasActiveTransaction());
    } // rolled back by the committer
    BOOST_CHECK(!evodb.HasActiveTransaction());
}

// A node that mines its own blocks: the pool of 576 is first built by the miner for block
// 577, outside a block transaction. Before the fix its snapshot was written there, rolled
// back with TestBlockValidity, and never written again, because connecting 577 found the
// pool in the cache; so every restart rebuilt the pool from the last snapshot ever kept.
BOOST_FIXTURE_TEST_CASE(mining_node_keeps_the_snapshot, CreditPoolSetup)
{
    MineTo(SNAPSHOT_HEIGHT + 1);
    const CBlockIndex* base{Tip()->pprev};
    BOOST_REQUIRE_EQUAL(base->nHeight, SNAPSHOT_HEIGHT);

    const std::optional<CCreditPool> on_disk{SnapshotOnDisk(*base)};
    BOOST_REQUIRE(on_disk.has_value());
    BOOST_CHECK(SerializeHash(*on_disk) == SerializeHash(ChainHelper().GetCreditPool(base)));
}

// What getassetunlockstatuses and the GUI's credit-pool feed do: read the pool of a tip at a
// snapshot height, a pool no block has needed yet. Before the fix the snapshot write stayed
// pending in EvoDB's current transaction, and a flush before the next block (shutdown, or
// gettxoutsetinfo) failed assert(curDBTransaction.IsClean()) and aborted the node.
BOOST_FIXTURE_TEST_CASE(lookup_outside_a_block_transaction_writes_nothing, CreditPoolSetup)
{
    MineTo(SNAPSHOT_HEIGHT);
    const CBlockIndex* tip{Tip()};
    BOOST_REQUIRE(CurTransactionClean());
    BOOST_REQUIRE(!Snapshot(*tip).has_value());

    const CCreditPool pool{ChainHelper().GetCreditPool(tip)};
    BOOST_REQUIRE(CurTransactionClean());
    BOOST_CHECK(!Snapshot(*tip).has_value());
    BOOST_CHECK(!SnapshotOnDisk(*tip).has_value());

    // The next block's connection finds the pool in the cache, inside its block
    // transaction, and writes the snapshot there.
    MineTo(SNAPSHOT_HEIGHT + 1);
    const std::optional<CCreditPool> on_disk{SnapshotOnDisk(*tip)};
    BOOST_REQUIRE(on_disk.has_value());
    BOOST_CHECK(SerializeHash(*on_disk) == SerializeHash(pool));
}

// getassetunlockstatuses runs without cs_main, so it can read the pool while the validation
// thread holds a block transaction open. It must write nothing even then: the transaction is
// not its own, and could end between a check that one is open and the write, which would then
// be left pending outside any.
BOOST_FIXTURE_TEST_CASE(lookup_beside_another_threads_transaction_writes_nothing, CreditPoolSetup)
{
    MineTo(SNAPSHOT_HEIGHT);
    const CBlockIndex* tip{Tip()};

    std::optional<CCreditPool> pool;
    {
        auto tx{EvoDb().BeginTransaction()};
        std::thread{[&] { pool = ChainHelper().GetCreditPool(tip); }}.join();
        BOOST_CHECK(!Snapshot(*tip).has_value());
        tx->Commit();
    }
    BOOST_REQUIRE(pool.has_value());
    BOOST_REQUIRE(CurTransactionClean());
    BOOST_CHECK(!SnapshotOnDisk(*tip).has_value());
}

// EHF signal records (DB_SIGNALS_v2 in evo/mnhftx.cpp) were written the same way: when EvoDB
// lacks one, after an unclean stop say, the versionbits lookups of getblockchaininfo and the
// miner compute it outside any block transaction. A block old enough to have left the
// manager's cache, with its record gone from disk, stands for that. The cache keeps the 1000
// blocks used last once it holds more than 2000.
BOOST_FIXTURE_TEST_CASE(ehf_signals_computed_outside_a_block_transaction_are_written_later, CreditPoolSetup)
{
    MineTo(440);
    const CBlockIndex* block{Tip()};
    MineTo(440 + 2000);
    CMNHFManager& ehf{*Assert(ChainHelper().ehf_manager)};
    const std::pair<std::string, uint256> key{"mnhf_s2", block->GetBlockHash()};
    m_node.chainman->ActiveChainstate().ForceFlushStateToDisk();
    BOOST_REQUIRE(EvoDb().GetRawDB().Exists(key));
    BOOST_REQUIRE(EvoDb().GetRawDB().Erase(key, /*fSync=*/true));

    const auto signals{ehf.GetSignalsStage(block)};
    BOOST_CHECK(CurTransactionClean());
    m_node.chainman->ActiveChainstate().ForceFlushStateToDisk();
    BOOST_CHECK(!EvoDb().GetRawDB().Exists(key));

    // A block transaction that finds them in the cache writes them.
    {
        auto tx{EvoDb().BeginTransaction()};
        BOOST_CHECK(ehf.GetSignalsStage(block) == signals);
        tx->Commit();
    }
    m_node.chainman->ActiveChainstate().ForceFlushStateToDisk();
    BOOST_CHECK(EvoDb().GetRawDB().Exists(key));
}

BOOST_AUTO_TEST_SUITE_END()
