// Copyright (c) 2026 The Kerrigan developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <consensus/validation.h>
#include <key.h>
#include <node/blockstorage.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <map>
#include <memory>

// A block's seal weight is known only once ConnectBlock has run, and during a sync that is
// long after the headers on top of it were indexed. ConnectBlock then calls
// CChainState::UpdateChainSealWork(), and the headers on top of the block, which count their
// seal-weighted work from it, move with it. Regtest blocks mined here carry no seal, so the
// tests give a block the weight a seal would and call UpdateChainSealWork() the way
// ConnectBlock does: on a block whose parent's weight is known, which is either the tip's
// child or a block of the active chain.

namespace {
struct SealWorkSetup : public TestChain100Setup {
    CChainState& Chainstate() { return m_node.chainman->ActiveChainstate(); }

    static CScript ScriptFor(const CKey& key) { return CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG; }

    //! A header on top of prev that nothing validates: enough for the block tree.
    CBlockIndex* AddHeader(CBlockIndex* prev, uint32_t nonce) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        CBlockHeader header;
        header.nVersion = prev->nVersion;
        header.hashPrevBlock = prev->GetBlockHash();
        header.nTime = prev->nTime + 1;
        header.nBits = prev->nBits;
        header.nNonce = nonce;
        ChainstateManager& chainman{*m_node.chainman};
        return chainman.m_blockman.AddToBlockIndex(header, header.GetHash(), chainman.m_best_header);
    }

    //! What ConnectBlock does with a block's seal weight.
    void Weigh(CBlockIndex* index, uint64_t weight) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        index->nSealWeight = weight;
        Chainstate().UpdateChainSealWork(index);
    }

    static bool WeightKnown(const CBlockIndex* index) { return !index->m_seal_work_base; }

    //! Every block's value must be its parent's plus its own seal-weighted proof, which is
    //! what LoadBlockIndex computes at startup.
    void CheckSealWorkFollowsParents() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        for (const auto& [hash, index] : m_node.chainman->m_blockman.m_block_index) {
            const arith_uint256 parent{index.pprev ? GetChainSealWork(*index.pprev) : arith_uint256{0}};
            BOOST_CHECK_MESSAGE(GetChainSealWork(index) == parent + GetBlockSealProof(index),
                                "seal work of block " << hash.ToString() << " at height " << index.nHeight);
        }
    }

    //! The candidates are still in the order of their current values, and each can be found.
    void CheckCandidatesOrdered() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        const auto& candidates{Chainstate().setBlockIndexCandidates};
        BOOST_CHECK(std::is_sorted(candidates.begin(), candidates.end(), node::CBlockIndexWorkComparator()));
        for (CBlockIndex* candidate : candidates) {
            BOOST_CHECK(candidates.count(candidate) == 1);
        }
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(chain_sealwork_tests, SealWorkSetup)

BOOST_AUTO_TEST_CASE(headers_move_with_the_block_below_them)
{
    LOCK(::cs_main);
    CBlockIndex* tip{Chainstate().m_chain.Tip()};
    BOOST_REQUIRE(WeightKnown(tip));

    // tip <- a1 <- a2 <- a3, a fork a1 <- b1 <- b2, and <- c1 next to the tip: headers only.
    CBlockIndex* a1{AddHeader(tip, 1)};
    CBlockIndex* a2{AddHeader(a1, 2)};
    CBlockIndex* a3{AddHeader(a2, 3)};
    CBlockIndex* b1{AddHeader(a1, 4)};
    CBlockIndex* b2{AddHeader(b1, 5)};
    CBlockIndex* c1{AddHeader(tip->pprev, 6)};
    for (const CBlockIndex* index : {a1, a2, a3, b1, b2, c1}) {
        BOOST_CHECK(!WeightKnown(index));
        BOOST_CHECK_EQUAL(index->nSealWeight, 10000U);
    }
    CheckSealWorkFollowsParents();

    std::map<const CBlockIndex*, arith_uint256> before;
    for (const CBlockIndex* index : {tip, a1, a2, a3, b1, b2, c1}) {
        before[index] = GetChainSealWork(*index);
    }
    const arith_uint256 neutral{GetBlockProof(*a1)};

    // a1 connects with a seal worth 2x: it gains its proof once more, and so does every header
    // on top of it. The headers that are not on top of it stay where they are.
    Weigh(a1, 20000);
    BOOST_CHECK(WeightKnown(a1));
    for (const CBlockIndex* index : {a1, a2, a3, b1, b2}) {
        BOOST_CHECK(GetChainSealWork(*index) == before[index] + neutral);
    }
    BOOST_CHECK(GetChainSealWork(*tip) == before[tip]);
    BOOST_CHECK(GetChainSealWork(*c1) == before[c1]);
    CheckSealWorkFollowsParents();

    // a2 connects unsealed under the armed floor, 0.6667x: a3 loses as much as a2 does, while
    // the fork on a1 keeps a1's gain and goes to a base of its own.
    Weigh(a2, 6667);
    const arith_uint256 loss{neutral - GetBlockSealProof(*a2)};
    BOOST_REQUIRE(loss > 0);
    for (const CBlockIndex* index : {a2, a3}) {
        BOOST_CHECK(GetChainSealWork(*index) == before[index] + neutral - loss);
    }
    for (const CBlockIndex* index : {b1, b2}) {
        BOOST_CHECK(GetChainSealWork(*index) == before[index] + neutral);
        BOOST_CHECK(!WeightKnown(index));
    }
    BOOST_CHECK(b1->m_seal_work_base != a3->m_seal_work_base);
    BOOST_CHECK(b1->m_seal_work_base == b2->m_seal_work_base);
    BOOST_CHECK(b1->m_seal_work_base->anchor == a1);
    BOOST_CHECK(a3->m_seal_work_base->anchor == a2);
    CheckSealWorkFollowsParents();

    // The fork connects too, neutral: nothing moves, and b2 now counts from b1.
    Weigh(b1, 10000);
    BOOST_CHECK(WeightKnown(b1));
    BOOST_CHECK(b2->m_seal_work_base->anchor == b1);
    for (const CBlockIndex* index : {b1, b2}) {
        BOOST_CHECK(GetChainSealWork(*index) == before[index] + neutral);
    }
    for (const CBlockIndex* index : {a2, a3}) {
        BOOST_CHECK(GetChainSealWork(*index) == before[index] + neutral - loss);
    }

    // a1 connects again, weighed differently: everything on top of it moves back, the blocks
    // whose weight is known as well as the headers that count from them.
    Weigh(a1, 10000);
    for (const CBlockIndex* index : {a1, b1, b2}) {
        BOOST_CHECK(GetChainSealWork(*index) == before[index]);
    }
    for (const CBlockIndex* index : {a2, a3}) {
        BOOST_CHECK(GetChainSealWork(*index) == before[index] - loss);
    }
    BOOST_CHECK(GetChainSealWork(*tip) == before[tip]);
    BOOST_CHECK(GetChainSealWork(*c1) == before[c1]);
    CheckSealWorkFollowsParents();
    CheckCandidatesOrdered();
    Chainstate().CheckBlockIndex();
}

BOOST_AUTO_TEST_CASE(block_indexed_before_the_tip_gains_weight_still_connects)
{
    // The order of a sync: the header of the next block is indexed, the blocks below it gain
    // weight, then the next block's data arrives.
    CChainState& chainstate{Chainstate()};
    const CBlock next{CreateBlock({}, ScriptFor(coinbaseKey), chainstate)};
    {
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders({next.GetBlockHeader()}, state));
    }
    {
        LOCK(::cs_main);
        CBlockIndex* tip{chainstate.m_chain.Tip()};
        CBlockIndex* child{m_node.chainman->m_blockman.LookupBlockIndex(next.GetHash())};
        BOOST_REQUIRE(child != nullptr && child->pprev == tip);
        BOOST_CHECK(!WeightKnown(child));
        const arith_uint256 child_before{GetChainSealWork(*child)};

        // Seals worth 2x on the tip and its parent: the tip gains twice its own proof, more
        // than the child's whole share, so a child left behind would sort below the tip,
        // never become a candidate, and stop the chain there.
        for (CBlockIndex* index : {tip->pprev, tip}) {
            Weigh(index, 20000);
        }
        BOOST_REQUIRE(GetChainSealWork(*tip) > child_before);
        BOOST_CHECK(GetChainSealWork(*child) == GetChainSealWork(*tip) + GetBlockSealProof(*child));
        BOOST_CHECK(node::CBlockIndexWorkComparator()(tip, child));
        CheckSealWorkFollowsParents();
    }

    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(next), /*force_processing=*/true, /*new_block=*/nullptr));
    LOCK(::cs_main);
    BOOST_CHECK_EQUAL(chainstate.m_chain.Tip()->GetBlockHash(), next.GetHash());
    BOOST_CHECK(WeightKnown(chainstate.m_chain.Tip()));
    CheckSealWorkFollowsParents();
    chainstate.CheckBlockIndex();
}

BOOST_AUTO_TEST_CASE(candidates_stay_ordered_when_the_tip_changes_places_with_a_fork)
{
    // A fork block with data next to the tip, still a candidate: mine it, take it off the
    // chain, mine the tip's block instead, and clear the fork's invalid mark.
    CChainState& chainstate{Chainstate()};
    CBlockIndex* base{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    const CBlock fork{CreateAndProcessBlock({}, ScriptFor(coinbaseKey))};
    CBlockIndex* fork_index{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE_EQUAL(fork_index->GetBlockHash(), fork.GetHash());
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainstate.InvalidateBlock(state, fork_index));
    }
    CKey other_key;
    other_key.MakeNewKey(true);
    const CBlock mined{CreateAndProcessBlock({}, ScriptFor(other_key))};
    {
        LOCK(::cs_main);
        CBlockIndex* tip{chainstate.m_chain.Tip()};
        BOOST_REQUIRE_EQUAL(tip->GetBlockHash(), mined.GetHash());
        BOOST_REQUIRE(tip->pprev == base);
        chainstate.ResetBlockFailureFlags(fork_index);

        // Same height and weight, and the fork came first: it sorts above the tip, which is
        // still a candidate, and it is noted as one that is not on top of the tip.
        const auto& candidates{chainstate.setBlockIndexCandidates};
        BOOST_REQUIRE(candidates.count(fork_index) == 1);
        BOOST_REQUIRE(candidates.count(tip) == 1);
        BOOST_REQUIRE(node::CBlockIndexWorkComparator()(tip, fork_index));
        BOOST_CHECK(chainstate.m_offtip_candidates.count(fork_index) == 1);

        // The tip connects again with a seal worth 2x, above the fork, then unsealed under
        // the armed floor, below it: each time the two change places in the set.
        Weigh(tip, 20000);
        BOOST_CHECK(node::CBlockIndexWorkComparator()(fork_index, tip));
        BOOST_CHECK(candidates.count(fork_index) == 1);
        BOOST_CHECK(candidates.count(tip) == 1);
        CheckCandidatesOrdered();
        Weigh(tip, 6667);
        BOOST_CHECK(node::CBlockIndexWorkComparator()(tip, fork_index));
        BOOST_CHECK(candidates.count(fork_index) == 1);
        BOOST_CHECK(candidates.count(tip) == 1);
        CheckCandidatesOrdered();
        CheckSealWorkFollowsParents();
    }
    chainstate.CheckBlockIndex();

    // The fork has more seal-weighted work now: the chain moves to it.
    BlockValidationState state;
    BOOST_REQUIRE(chainstate.ActivateBestChain(state));
    LOCK(::cs_main);
    BOOST_CHECK(chainstate.m_chain.Tip() == fork_index);
    CheckCandidatesOrdered();
    CheckSealWorkFollowsParents();
    chainstate.CheckBlockIndex();
}

BOOST_AUTO_TEST_CASE(candidates_on_top_of_the_tip_move_with_it)
{
    // Two blocks with data on top of the tip, not connected: mine them, then take them off the
    // chain and clear the invalid marks, leaving them as candidates.
    CChainState& chainstate{Chainstate()};
    CBlockIndex* base{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    const CBlock first{CreateAndProcessBlock({}, ScriptFor(coinbaseKey))};
    const CBlock second{CreateAndProcessBlock({}, ScriptFor(coinbaseKey))};
    CBlockIndex* first_index{WITH_LOCK(::cs_main, return chainstate.m_chain[base->nHeight + 1])};
    CBlockIndex* second_index{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE_EQUAL(first_index->GetBlockHash(), first.GetHash());
    BOOST_REQUIRE_EQUAL(second_index->GetBlockHash(), second.GetHash());
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainstate.InvalidateBlock(state, first_index));
    }
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(chainstate.m_chain.Tip() == base);
        chainstate.ResetBlockFailureFlags(first_index);
        BOOST_REQUIRE(chainstate.setBlockIndexCandidates.count(second_index) == 1);

        // The tip connects again, with a gain and then a loss: the candidates on top of it
        // move with it, stay in order, and stay above it.
        for (uint64_t weight : {20000, 6667}) {
            Weigh(base, weight);
            BOOST_CHECK(chainstate.setBlockIndexCandidates.count(first_index) == 1);
            BOOST_CHECK(chainstate.setBlockIndexCandidates.count(second_index) == 1);
            BOOST_CHECK(node::CBlockIndexWorkComparator()(base, first_index));
            CheckCandidatesOrdered();
            CheckSealWorkFollowsParents();
        }
    }
    chainstate.CheckBlockIndex();

    BlockValidationState state;
    BOOST_REQUIRE(chainstate.ActivateBestChain(state));
    LOCK(::cs_main);
    BOOST_CHECK(chainstate.m_chain.Tip() == second_index);
    CheckSealWorkFollowsParents();
    chainstate.CheckBlockIndex();
}

BOOST_AUTO_TEST_CASE(candidates_next_to_a_connecting_block_stay_ordered)
{
    // Two branches with data on top of the tip, neither connected, as in the middle of a reorg:
    // a1 <- a2 and b1. Mine each, take it off the chain, then clear the invalid marks.
    CChainState& chainstate{Chainstate()};
    CBlockIndex* base{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    CreateAndProcessBlock({}, ScriptFor(coinbaseKey));
    CreateAndProcessBlock({}, ScriptFor(coinbaseKey));
    CBlockIndex* a1{WITH_LOCK(::cs_main, return chainstate.m_chain[base->nHeight + 1])};
    CBlockIndex* a2{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainstate.InvalidateBlock(state, a1));
    }
    CKey other_key;
    other_key.MakeNewKey(true);
    CreateAndProcessBlock({}, ScriptFor(other_key));
    CBlockIndex* b1{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE(b1->pprev == base);
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainstate.InvalidateBlock(state, b1));
    }
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(chainstate.m_chain.Tip() == base);
        chainstate.ResetBlockFailureFlags(a1);
        chainstate.ResetBlockFailureFlags(b1);
        const auto& candidates{chainstate.setBlockIndexCandidates};
        for (CBlockIndex* index : {a1, a2, b1}) BOOST_REQUIRE(candidates.count(index) == 1);
        // a1 came first: it sorts above b1.
        BOOST_REQUIRE(node::CBlockIndexWorkComparator()(b1, a1));

        // b1 connects with a seal worth 2x and passes a1, then again unsealed under the armed
        // floor and falls back below it. a1 and a2 are on top of b1's sibling: they are taken
        // out and put back each time, and noted as not on top of the tip b1 would be.
        Weigh(b1, 20000);
        BOOST_CHECK(node::CBlockIndexWorkComparator()(a1, b1));
        for (CBlockIndex* index : {a1, a2, b1}) BOOST_CHECK(candidates.count(index) == 1);
        BOOST_CHECK(chainstate.m_offtip_candidates.count(a1) == 1);
        BOOST_CHECK(chainstate.m_offtip_candidates.count(a2) == 1);
        CheckCandidatesOrdered();
        Weigh(b1, 6667);
        BOOST_CHECK(node::CBlockIndexWorkComparator()(b1, a1));
        for (CBlockIndex* index : {a1, a2, b1}) BOOST_CHECK(candidates.count(index) == 1);
        CheckCandidatesOrdered();
        CheckSealWorkFollowsParents();
    }
    chainstate.CheckBlockIndex();

    BlockValidationState state;
    BOOST_REQUIRE(chainstate.ActivateBestChain(state));
    LOCK(::cs_main);
    BOOST_CHECK(chainstate.m_chain.Tip() == a2);
    CheckCandidatesOrdered();
    CheckSealWorkFollowsParents();
    chainstate.CheckBlockIndex();
}

BOOST_AUTO_TEST_CASE(best_header_follows_headers_that_gain)
{
    LOCK(::cs_main);
    ChainstateManager& chainman{*m_node.chainman};
    CBlockIndex* tip{Chainstate().m_chain.Tip()};

    // Two branches of headers on the tip: a1..a4, the best header, and b1..b3, one shorter.
    CBlockIndex* a{tip};
    for (uint32_t n = 1; n <= 4; ++n) a = AddHeader(a, 100 + n);
    std::vector<CBlockIndex*> b{tip};
    for (uint32_t n = 1; n <= 3; ++n) b.push_back(AddHeader(b.back(), 200 + n));
    BOOST_REQUIRE(chainman.m_best_header == a);

    // b1 and b2 connect with seals worth 2x: b3 gains two blocks' proof and passes a4, and is
    // the best header now, without another header to compare it.
    Weigh(b[1], 20000);
    Weigh(b[2], 20000);
    BOOST_REQUIRE(node::CBlockIndexWorkComparator()(a, b[3]));
    BOOST_CHECK(chainman.m_best_header == b[3]);
    CheckSealWorkFollowsParents();
}

BOOST_AUTO_TEST_CASE(block_the_tip_falls_below_becomes_a_candidate)
{
    // x1 has its data and sorts below the tip m1, so it is not a candidate. Then m1 comes out
    // lighter, as the blocks a reorganisation connects can, and ends below x1.
    CChainState& chainstate{Chainstate()};
    CBlockIndex* base{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    CreateAndProcessBlock({}, ScriptFor(coinbaseKey));
    CBlockIndex* x1{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    {
        BlockValidationState state;
        BOOST_REQUIRE(chainstate.InvalidateBlock(state, x1));
    }
    CKey other_key;
    other_key.MakeNewKey(true);
    CreateAndProcessBlock({}, ScriptFor(other_key));
    {
        LOCK(::cs_main);
        CBlockIndex* m1{chainstate.m_chain.Tip()};
        BOOST_REQUIRE(m1->pprev == base && m1 != x1);
        chainstate.ResetBlockFailureFlags(x1);
        const auto& candidates{chainstate.setBlockIndexCandidates};

        // m1 connects with a seal worth 2x: x1 sorts below it and drops out of the candidates.
        Weigh(m1, 20000);
        chainstate.PruneBlockIndexCandidates();
        BOOST_REQUIRE(candidates.count(x1) == 0);
        chainstate.CheckBlockIndex();

        // m1 connects again, penalized to 0.1x: x1 sorts above the tip and is not a candidate,
        // until the whole index is looked through as ActivateBestChainStep() does after a
        // disconnection, and as a restart would.
        Weigh(m1, 1000);
        BOOST_REQUIRE(node::CBlockIndexWorkComparator()(m1, x1));
        BOOST_REQUIRE(candidates.count(x1) == 0);
        chainstate.AddMissingBlockIndexCandidates();
        BOOST_CHECK(candidates.count(x1) == 1);
        BOOST_CHECK(candidates.count(m1) == 1);
        BOOST_CHECK(chainstate.m_offtip_candidates.count(x1) == 1);
        CheckCandidatesOrdered();
    }
    chainstate.CheckBlockIndex();

    BlockValidationState state;
    BOOST_REQUIRE(chainstate.ActivateBestChain(state));
    LOCK(::cs_main);
    BOOST_CHECK(chainstate.m_chain.Tip() == x1);
    CheckSealWorkFollowsParents();
    chainstate.CheckBlockIndex();
}

BOOST_AUTO_TEST_SUITE_END()
