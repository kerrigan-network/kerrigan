#!/usr/bin/env python3
# Copyright (c) 2026 The Kerrigan developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Sync a sealed chain from headers first, the way initial block download does.

A header is indexed with nSealWeight 10000, so its nChainSealWork is its
parent's value of the moment plus its plain proof. ConnectBlock computes the
block's real seal weight later, and with it a new nChainSealWork. Before the
fix, only the connected block's own value changed: the blocks already indexed
on top of it kept the value computed from the old one. A run of sealed blocks
(weight above 10000) lifts the tip above its own child's stale value, and the
child then sorts below the tip: ReceivedBlockTransactions never makes it a
candidate, ActivateBestChain never connects it, and a peer whose best header
sorts below our tip is never asked for blocks. A mainnet v1.4.0 node catching
up stopped that way at block 201358, with no error, until a restart recomputed
every value in LoadBlockIndex.

With proof 2 per regtest block, a 2-of-2 Elder seal (weight 18000) adds 3 and
an unsealed block adds less than 2, so the tip overtakes a stale child after
blocks h..e whose seal-weighted work beats their plain work by more than one
block's proof. The test:
  1. Bootstraps two signer nodes (node0, node1) to Elder on x11 and mines
     paced blocks until such a run h..e exists on their chain. VRF committee
     selection is probabilistic, so this is a bounded mine-and-scan loop.
  2. Gives node2, which is connected to nobody, blocks 1..h-1, then only the
     headers of h..e+EXTRA_HEADERS: from here on, the headers are indexed
     before their parents are connected, as in initial block download. A
     restart here must leave every value where it was.
  3. Submits the blocks h.. in order. Each one's parent is the tip, so each
     must connect. Before the fix, block e+1 is stored and not connected
     (submitblock returns "inconclusive"). After each connect, every block
     still header-only must sit at the tip's nChainSealWork plus its own plain
     proof, which is what LoadBlockIndex computes after a restart.
  4. Checks that node2 ends with node0's tip, seal weights and seal work, then
     connects it to node0, lets it sync the rest over P2P, and restarts it.

Only two signer nodes: every regtest node shares 127.0.0.1 and the SEALSHARE
handler rate-limits per IP, so node2 stays isolated until the end. Seal
assembly is wall-clock, so blocks are paced with real sleeps.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

SIGNING_WINDOW_MS = 300
BLOCK_PACE = 1.2
PRIVILEGE_WINDOW = 16
NEUTRAL_WEIGHT = 10000

ELDER_BOOTSTRAP_BLOCKS = 120
# Three 2-of-2 seals in a row is about 5% at any given height, and other
# mixes of seals also qualify; 400 blocks leaves bad luck far behind.
STALL_SCAN_BLOCKS = 400
# Headers indexed above the first block that stalled before the fix.
EXTRA_HEADERS = 10


def hmp_args():
    return [
        # CCbTx v4 needs DIP3 and v20 active; the regtest defaults (432) are
        # far later than anything this test mines
        "-dip3params=2:2",
        "-testactivationheight=v20@2",
        "-debug=hmp",
        "-hmpsigningwindowms=%d" % SIGNING_WINDOW_MS,
        "-hmpprivilegewindow=%d" % PRIVILEGE_WINDOW,
        "-fallbackfee=0.00001",
        # Seal weights are a pure fold over block data from genesis, so the
        # isolated node2 computes the same weights from the same blocks.
        "-testactivationheight=hmp_deterministic_seal@1",
    ]


class HMPSealWorkSyncTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, descriptors=True, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        # The SEALSHARE rate limiter keys off GetTime(), which is frozen under
        # the framework's fixed mocktime; seal timing is wall-clock anyway.
        self.disable_mocktime = True
        self.extra_args = [hmp_args()] * 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # node2 stays alone: it is fed blocks and headers over RPC only.
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def mine_paced(self, miner, addr):
        """Mine one x11 block, sync the two signers, then sleep past the
        signing window so shares are exchanged and the seal is assembled."""
        self.generatetoaddress(miner, 1, addr, sync_fun=self.no_op)
        self.sync_blocks(self.nodes[:2])
        time.sleep(BLOCK_PACE)

    def both_elder(self, view_node, id0, id1):
        # gethmpidentity and gethmpprivilegedset serialize the same BLS key
        # with different scheme flag bits in the leading byte, so compare on
        # the remaining 47 bytes.
        entries = view_node.gethmpprivilegedset("x11")["x11"]
        tiers = {e["pubkey"][2:]: e["tier"] for e in entries}
        return tiers.get(id0[2:]) == "elder" and tiers.get(id1[2:]) == "elder"

    def bootstrap_elders(self, addrs, id0, id1):
        for i in range(ELDER_BOOTSTRAP_BLOCKS):
            self.mine_paced(self.nodes[i % 2], addrs[i % 2])
            if self.both_elder(self.nodes[1], id0, id1):
                self.log.info("Both identities reached Elder after %d blocks", i + 1)
                return
        raise AssertionError(
            "both identities failed to reach Elder tier within %d blocks; "
            "x11 set: %s" % (ELDER_BOOTSTRAP_BLOCKS,
                             self.nodes[1].gethmpprivilegedset("x11")))

    def block_state(self, node, height):
        """(hash, seal_weight, chain_seal_work, chain_work) of a block."""
        block_hash = node.getblockhash(height)
        status = node.getsealstatus(block_hash)
        header = node.getblockheader(block_hash)
        return (block_hash, status["seal_weight"],
                int(status["chain_seal_work"], 16), int(header["chainwork"], 16))

    def find_stall_window(self, addrs):
        """Mine paced blocks until node0's chain has blocks h..e (with e+1
        on chain too) whose seal-weighted work exceeds their plain work by
        more than block e+1's proof: then csw(e) > csw(h-1) + cw(e+1) -
        cw(h-1), the value block e+1 gets when its header is indexed on top
        of a header-only h..e. Returns (h, e) for the lowest such e, with
        the highest h that qualifies, and the states of blocks 0..tip."""
        node0 = self.nodes[0]
        states = []
        for i in range(STALL_SCAN_BLOCKS + 1):
            tip = node0.getblockcount()
            first_new = len(states)
            states.extend(self.block_state(node0, height)
                          for height in range(first_new, tip + 1))
            # excess(x) = csw(x) - cw(x); the run h..e qualifies when
            # excess(e) - excess(h-1) > cw(e+1) - cw(e).
            for e in range(max(1, first_new - 1), tip):
                proof_next = states[e + 1][3] - states[e][3]
                excess_e = states[e][2] - states[e][3]
                starts = [x for x in range(e)
                          if excess_e - (states[x][2] - states[x][3]) > proof_next]
                if starts:
                    return max(starts) + 1, e, states
            self.mine_paced(self.nodes[i % 2], addrs[i % 2])
        raise AssertionError("no run of sealed blocks outweighing its successor's header "
                             "within %d paced blocks" % STALL_SCAN_BLOCKS)

    def run_test(self):
        node0, node1, node2 = self.nodes

        addrs = [n.getnewaddress() for n in self.nodes[:2]]
        id0 = node0.gethmpidentity()["identity"]
        id1 = node1.gethmpidentity()["identity"]
        assert id0 != id1

        self.log.info("Bootstrapping node0 and node1 to Elder tier on x11")
        self.bootstrap_elders(addrs, id0, id1)

        self.log.info("Mining paced blocks until a run of sealed blocks outweighs the next header")
        h, e, states = self.find_stall_window(addrs)
        top = min(len(states) - 1, e + EXTRA_HEADERS)
        hashes = [s[0] for s in states]
        self.log.info("Run %d..%d: weights %s; seal work over it %d, plain work %d, "
                      "next block's proof %d", h, e,
                      [states[x][1] for x in range(h, e + 1)],
                      states[e][2] - states[h - 1][2], states[e][3] - states[h - 1][3],
                      states[e + 1][3] - states[e][3])

        self.log.info("node2: blocks 1..%d, then headers %d..%d", h - 1, h, top)
        for height in range(1, h):
            assert_equal(node2.submitblock(node0.getblock(hashes[height], 0)), None)
        assert_equal(node2.getbestblockhash(), hashes[h - 1])
        for height in range(h, top + 1):
            node2.submitheader(node0.getblockheader(hashes[height], False))
        assert_equal(node2.getblockheader(hashes[top])["confirmations"], -1)

        self.log.info("node2: restart with headers %d..%d indexed and not connected", h, top)
        header_works = [node2.getsealstatus(hashes[x])["chain_seal_work"] for x in range(h, top + 1)]
        self.restart_node(2)
        assert_equal(node2.getbestblockhash(), hashes[h - 1])
        assert_equal([node2.getsealstatus(hashes[x])["chain_seal_work"] for x in range(h, top + 1)],
                     header_works)

        self.log.info("node2: blocks %d..%d, one at a time, each on the tip", h, top)
        mismatches = []
        for height in range(h, top + 1):
            result = node2.submitblock(node0.getblock(hashes[height], 0))
            if node2.getbestblockhash() != hashes[height]:
                tip_height = node2.getblockcount()
                tip_work = int(node2.getsealstatus(node2.getbestblockhash())["chain_seal_work"], 16)
                own_work = int(node2.getsealstatus(hashes[height])["chain_seal_work"], 16)
                raise AssertionError(
                    "block %d was stored but not connected (submitblock: %s): its parent, tip %d, "
                    "has chain_seal_work %d and the block %d; %d header-only blocks were out of "
                    "line before it" % (height, result, tip_height, tip_work, own_work, len(mismatches)))
            assert_equal(result, None)
            tip_status = node2.getsealstatus(hashes[height])
            assert_equal((tip_status["seal_weight"], int(tip_status["chain_seal_work"], 16)),
                         states[height][1:3])
            # Every block still header-only sits on the tip plus its own plain proof.
            for above in range(height + 1, top + 1):
                got = int(node2.getsealstatus(hashes[above])["chain_seal_work"], 16)
                want = states[height][2] + states[above][3] - states[height][3]
                if got != want:
                    if not mismatches:
                        self.log.info("header %d is %+d off its parent chain after block %d connected",
                                      above, got - want, height)
                    mismatches.append((height, above, got - want))
        assert_equal(mismatches, [])

        self.log.info("node2 matches node0 on every block from %d to %d", h - 1, top)
        for height in range(h - 1, top + 1):
            assert_equal(self.block_state(node2, height), states[height])
        assert_greater_than(max(states[x][1] for x in range(h, e + 1)), NEUTRAL_WEIGHT)

        self.log.info("node2 syncs the rest from node0 over P2P")
        self.connect_nodes(2, 0)
        self.sync_blocks()
        tip = node0.getbestblockhash()
        assert_equal(node2.getsealstatus(tip)["chain_seal_work"],
                     node0.getsealstatus(tip)["chain_seal_work"])

        self.log.info("node2 keeps the same values after a restart")
        self.restart_node(2)
        assert_equal(node2.getbestblockhash(), tip)
        assert_equal(node2.getsealstatus(tip)["chain_seal_work"],
                     node0.getsealstatus(tip)["chain_seal_work"])


if __name__ == "__main__":
    HMPSealWorkSyncTest().main()
