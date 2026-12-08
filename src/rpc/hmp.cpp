// Copyright (c) 2026 Kerrigan Network
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <primitives/block.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <hmp/commitment.h>
#include <hmp/identity.h>
#include <hmp/privilege.h>
#include <hmp/seal_manager.h>
#include <node/context.h>
#include <spork.h>
#include <univalue.h>
#include <validation.h>

static const char* TierToString(HMPPrivilegeTier tier)
{
    switch (tier) {
    case HMPPrivilegeTier::BROOD: return "brood";
    case HMPPrivilegeTier::ELDER: return "elder";
    case HMPPrivilegeTier::NEW: return "new";
    case HMPPrivilegeTier::UNKNOWN: return "unknown";
    }
    return "unknown";
}

static RPCHelpMan gethmpinfo()
{
    return RPCHelpMan{"gethmpinfo",
        "Returns information about this daemon's Hivemind Protocol state.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "active", "whether HMP is active at current height"},
                {RPCResult::Type::NUM, "activation_height", "HMP activation height"},
                {RPCResult::Type::NUM, "stage", "current HMP bootstrap stage (1-4)"},
                {RPCResult::Type::NUM, "stage2_height", "height at which Stage 2 (commitments) opens"},
                {RPCResult::Type::NUM, "stage3_height", "height at which Stage 3 (soft seal) begins"},
                {RPCResult::Type::NUM, "stage4_height", "height at which Stage 4 (full HMP) activates"},
                {RPCResult::Type::STR_HEX, "identity", "this daemon's HMP public key"},
                {RPCResult::Type::STR, "tier_x11", "privilege tier for X11"},
                {RPCResult::Type::STR, "tier_kawpow", "privilege tier for KawPoW"},
                {RPCResult::Type::STR, "tier_equihash200", "privilege tier for Equihash(200,9)"},
                {RPCResult::Type::STR, "tier_equihash192", "privilege tier for Equihash(192,7)"},
                {RPCResult::Type::NUM, "privileged_count", "total unique privileged participants"},
                {RPCResult::Type::NUM, "window_height", "current privilege window tip height"},
                {RPCResult::Type::BOOL, "spork25_hmp_enabled", "SPORK_25_HMP_ENABLED runtime kill switch (seal production)"},
                {RPCResult::Type::NUM, "rearm_height", "v1.3.2 unified fork height (0 = never)"},
                {RPCResult::Type::BOOL, "rearm_active", "whether the v1.3.2 re-arm rules are active at the current height"},
                {RPCResult::Type::ARR, "algos", "per-algo re-arm economics state",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "algo", "algorithm id"},
                        {RPCResult::Type::STR, "name", "algorithm name"},
                        {RPCResult::Type::NUM, "organic_elders", "Elders WITHOUT dominance-catch backfill (the arming count)"},
                        {RPCResult::Type::NUM, "elders", "Elders including dominance-catch backfill"},
                        {RPCResult::Type::BOOL, "penalty_armed", "whether negative-proof penalties are armed for this algo (stateless rule)"},
                    }},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("gethmpinfo", "")
            + HelpExampleRpc("gethmpinfo", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto& consensus = Params().GetConsensus();
            ChainstateManager& chainman = EnsureAnyChainman(request.context);

            UniValue result(UniValue::VOBJ);

            int currentHeight;
            {
                LOCK(cs_main);
                currentHeight = chainman.ActiveChain().Height();
            }

            bool active = currentHeight >= consensus.HMPHeight;
            result.pushKV("active", active);
            result.pushKV("activation_height", consensus.HMPHeight);

            // Report 4-stage bootstrap status
            int stage;
            if (currentHeight < consensus.nHMPStage2Height) {
                stage = 1;
            } else if (currentHeight < consensus.nHMPStage3Height) {
                stage = 2;
            } else if (currentHeight < consensus.nHMPStage4Height) {
                stage = 3;
            } else {
                stage = 4;
            }
            result.pushKV("stage", stage);
            result.pushKV("stage2_height", consensus.nHMPStage2Height);
            result.pushKV("stage3_height", consensus.nHMPStage3Height);
            result.pushKV("stage4_height", consensus.nHMPStage4Height);

            if (g_hmp_identity && g_hmp_identity->IsValid()) {
                result.pushKV("identity", g_hmp_identity->GetPublicKey().ToString());
            } else {
                result.pushKV("identity", "not_initialized");
            }

            if (g_hmp_privilege) {
                const auto& pk = g_hmp_identity ? g_hmp_identity->GetPublicKey() : CBLSPublicKey();
                result.pushKV("tier_x11", TierToString(g_hmp_privilege->GetTier(pk, ALGO_X11)));
                result.pushKV("tier_kawpow", TierToString(g_hmp_privilege->GetTier(pk, ALGO_KAWPOW)));
                result.pushKV("tier_equihash200", TierToString(g_hmp_privilege->GetTier(pk, ALGO_EQUIHASH_200)));
                result.pushKV("tier_equihash192", TierToString(g_hmp_privilege->GetTier(pk, ALGO_EQUIHASH_192)));
                result.pushKV("privileged_count", (uint64_t)g_hmp_privilege->GetTotalPrivilegedCount());
                result.pushKV("window_height", g_hmp_privilege->GetTipHeight());
            }

            // v1.3.2 re-arm observability: the live dashboard for the mainnet flip.
            {
                const node::NodeContext& node = EnsureAnyNodeContext(request.context);
                if (node.sporkman) {
                    result.pushKV("spork25_hmp_enabled", node.sporkman->IsSporkActive(SPORK_25_HMP_ENABLED));
                }
            }
            result.pushKV("rearm_height", consensus.nHMPRearmHeight);
            result.pushKV("rearm_active", consensus.IsHMPRearmActive(currentHeight));
            if (g_hmp_privilege) {
                static const char* kAlgoNames[NUM_ALGOS] = {"x11", "kawpow", "equihash200", "equihash192"};
                UniValue algos(UniValue::VARR);
                for (int a = 0; a < NUM_ALGOS; a++) {
                    UniValue o(UniValue::VOBJ);
                    o.pushKV("algo", a);
                    o.pushKV("name", kAlgoNames[a]);
                    o.pushKV("organic_elders", (uint64_t)g_hmp_privilege->GetElderSet(a, /*includeBackfill=*/false).size());
                    o.pushKV("elders", (uint64_t)g_hmp_privilege->GetElderSet(a).size());
                    o.pushKV("penalty_armed", g_hmp_privilege->IsPenaltyArmed(a));
                    algos.push_back(o);
                }
                result.pushKV("algos", algos);
            }

            return result;
        }
    };
}

static RPCHelpMan gethmpprivilegedset()
{
    return RPCHelpMan{"gethmpprivilegedset",
        "Returns the current privileged set for all mining algorithms.\n",
        {
            {"algo", RPCArg::Type::STR, RPCArg::Default{"all"}, "Filter by algorithm: x11, kawpow, equihash200, equihash192, or all"},
        },
        RPCResult{
            RPCResult::Type::OBJ_DYN, "", "keyed by algo name (x11, kawpow, equihash200, equihash192)",
            {
                {RPCResult::Type::ARR, "algo_name", "privileged set for this algorithm",
                    {{RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::STR_HEX, "pubkey", "BLS public key"},
                            {RPCResult::Type::STR, "tier", "privilege tier (unknown, new, elder, brood)"},
                            {RPCResult::Type::NUM, "blocks_solved", "blocks solved in window"},
                            {RPCResult::Type::NUM, "seal_participations", "seal signatures in window"},
                        }
                    }}
                },
            }
        },
        RPCExamples{
            HelpExampleCli("gethmpprivilegedset", "")
            + HelpExampleCli("gethmpprivilegedset", "kawpow")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            if (!g_hmp_privilege) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "HMP privilege tracker not initialized");
            }

            std::string algoFilter = "all";
            if (!request.params[0].isNull()) {
                algoFilter = request.params[0].get_str();
            }

            if (algoFilter != "all" && algoFilter != "x11" && algoFilter != "kawpow" &&
                algoFilter != "equihash200" && algoFilter != "equihash192") {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    "Invalid algo filter. Use: all, x11, kawpow, equihash200, equihash192");
            }

            // Hold cs_main for a consistent snapshot across all algo queries
            LOCK(cs_main);

            UniValue result(UniValue::VOBJ);

            auto addAlgoSet = [&](const std::string& name, int algo) {
                UniValue arr(UniValue::VARR);
                auto privileged = g_hmp_privilege->GetPrivilegedSet(algo);
                for (const auto& pk : privileged) {
                    UniValue entry(UniValue::VOBJ);
                    entry.pushKV("pubkey", pk.ToString());
                    entry.pushKV("tier", TierToString(g_hmp_privilege->GetTier(pk, algo)));
                    auto rec = g_hmp_privilege->GetRecord(pk, algo);
                    entry.pushKV("blocks_solved", rec.blocks_solved);
                    entry.pushKV("seal_participations", rec.seal_participations);
                    arr.push_back(entry);
                }
                result.pushKV(name, arr);
            };

            if (algoFilter == "all" || algoFilter == "x11") addAlgoSet("x11", ALGO_X11);
            if (algoFilter == "all" || algoFilter == "kawpow") addAlgoSet("kawpow", ALGO_KAWPOW);
            if (algoFilter == "all" || algoFilter == "equihash200") addAlgoSet("equihash200", ALGO_EQUIHASH_200);
            if (algoFilter == "all" || algoFilter == "equihash192") addAlgoSet("equihash192", ALGO_EQUIHASH_192);

            return result;
        }
    };
}

static RPCHelpMan getsealstatus()
{
    return RPCHelpMan{"getsealstatus",
        "Returns Hivemind seal information for a given block.\n",
        {
            {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The block hash to query seal status for"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "blockhash", "the queried block hash"},
                {RPCResult::Type::NUM, "height", "block height"},
                {RPCResult::Type::NUM, "seal_weight", "seal quality in basis points (10000 = no seal, >10000 = sealed)"},
                {RPCResult::Type::BOOL, "has_seal", "whether this block has a seal bonus (seal_weight > 10000)"},
                {RPCResult::Type::STR, "chain_seal_work", "cumulative seal-weighted work to this block (hex), the fork-choice key"},
                {RPCResult::Type::STR, "miner_identity", "miner's HMP pubkey from CCbTx, or \"none\""},
            }
        },
        RPCExamples{
            HelpExampleCli("getsealstatus", "\"00000000000000001234...\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            ChainstateManager& chainman = EnsureAnyChainman(request.context);

            uint256 hash(ParseHashV(request.params[0], "blockhash"));

            UniValue result(UniValue::VOBJ);

            // Hold cs_main while reading CBlockIndex fields
            LOCK(cs_main);
            const CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(hash);
            if (!pindex) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
            }

            result.pushKV("blockhash", pindex->GetBlockHash().GetHex());
            result.pushKV("height", pindex->nHeight);
            result.pushKV("seal_weight", pindex->nSealWeight);
            result.pushKV("has_seal", pindex->nSealWeight > 10000);
            result.pushKV("chain_seal_work", GetChainSealWork(*pindex).GetHex());
            result.pushKV("miner_identity", pindex->hmpMinerPubKey.IsValid() ? pindex->hmpMinerPubKey.ToString() : "none");

            return result;
        }
    };
}

static RPCHelpMan gethmpidentity()
{
    return RPCHelpMan{"gethmpidentity",
        "Returns this daemon's HMP BLS public key (the identity used for seal signing).\n"
        "\n"
        "Operators registering a BroodNode via 'protx register_fund_evo' MUST pass the\n"
        "value returned here as the operatorPubKey argument. Otherwise the daemon will\n"
        "not recognize itself as a BroodNode (IsBroodNodeOperator() compares against the\n"
        "key in hmp_identity.dat, not against any wallet-generated BLS key), seal sign\n"
        "attempts will silently fail, and no Brood-tier privileges will be granted.\n"
        "\n"
        "The key is auto-generated on first daemon start and persisted to\n"
        "<datadir>/hmp_identity.dat. This RPC is read-only and has no consensus impact.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "identity", "the local node's HMP BLS public key (48-byte hex), or null if uninitialized"},
                {RPCResult::Type::BOOL, "valid", "true when hmp_identity.dat is loaded and the keypair is valid"},
            }
        },
        RPCExamples{
            HelpExampleCli("gethmpidentity", "")
            + HelpExampleRpc("gethmpidentity", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            UniValue result(UniValue::VOBJ);

            if (g_hmp_identity && g_hmp_identity->IsValid()) {
                result.pushKV("identity", g_hmp_identity->GetPublicKey().ToString());
                result.pushKV("valid", true);
            } else {
                result.pushKV("identity", UniValue(UniValue::VNULL));
                result.pushKV("valid", false);
            }

            return result;
        }
    };
}

static RPCHelpMan gethmpdiagnostics()
{
    return RPCHelpMan{"gethmpdiagnostics",
        "Returns detailed HMP diagnostic information including sign attempt history,\n"
        "commitment status, and active seal sessions. Use this to debug why sealing\n"
        "is not working.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "identity", "this daemon's HMP public key"},
                {RPCResult::Type::BOOL, "identity_valid", "whether identity is initialized"},
                {RPCResult::Type::OBJ, "commitment", "commitment status for this identity",
                    {
                        {RPCResult::Type::BOOL, "enabled", "whether commitment system is enabled"},
                        {RPCResult::Type::BOOL, "committed", "whether identity is committed"},
                        {RPCResult::Type::BOOL, "has_commitment", /*optional=*/true, "whether identity has any commitment record"},
                        {RPCResult::Type::NUM, "checked_at_height", /*optional=*/true, "height at which commitment was checked"},
                    }
                },
                {RPCResult::Type::OBJ, "tiers", "per-algo tier and privilege records",
                    {
                        {RPCResult::Type::OBJ, "algo_name", "tier info for this algo",
                            {
                                {RPCResult::Type::STR, "tier", "privilege tier"},
                                {RPCResult::Type::NUM, "blocks_solved", "blocks solved in window"},
                                {RPCResult::Type::NUM, "seal_participations", "seal signatures in window"},
                                {RPCResult::Type::NUM, "first_seen_height", "when first seen"},
                            }
                        },
                        {RPCResult::Type::NUM, "window_height", /*optional=*/true, "privilege window tip height"},
                    }
                },
                {RPCResult::Type::ARR, "sign_attempts", "recent SignBlock attempt results",
                    {{RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::NUM, "height", "block height"},
                            {RPCResult::Type::STR, "algo", "mining algorithm"},
                            {RPCResult::Type::BOOL, "identity_valid", "whether identity was valid"},
                            {RPCResult::Type::STR, "tier", "privilege tier at time of attempt"},
                            {RPCResult::Type::BOOL, "committed", "whether identity was committed"},
                            {RPCResult::Type::BOOL, "equivocation_blocked", "whether blocked by equivocation demotion"},
                            {RPCResult::Type::BOOL, "vrf_valid", "whether VRF proof was valid"},
                            {RPCResult::Type::BOOL, "vrf_selected", "whether VRF selected this signer"},
                            {RPCResult::Type::BOOL, "share_produced", "whether a seal share was produced"},
                            {RPCResult::Type::STR, "result", "outcome description"},
                        }
                    }}
                },
                {RPCResult::Type::ARR, "sessions", "active seal sessions",
                    {{RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::STR_HEX, "blockhash", "block hash for this session"},
                            {RPCResult::Type::NUM, "height", "block height"},
                            {RPCResult::Type::NUM, "shares", "number of shares collected"},
                            {RPCResult::Type::BOOL, "assembled", "whether seal has been assembled"},
                        }
                    }}
                },
            }
        },
        RPCExamples{
            HelpExampleCli("gethmpdiagnostics", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            UniValue result(UniValue::VOBJ);

            // Identity
            if (g_hmp_identity && g_hmp_identity->IsValid()) {
                result.pushKV("identity", g_hmp_identity->GetPublicKey().ToString());
                result.pushKV("identity_valid", true);
            } else {
                result.pushKV("identity", "not_initialized");
                result.pushKV("identity_valid", false);
            }

            // Commitment status
            UniValue commitObj(UniValue::VOBJ);
            if (g_hmp_commitments) {
                commitObj.pushKV("enabled", g_hmp_commitments->IsEnabled());
                if (g_hmp_identity && g_hmp_identity->IsValid()) {
                    ChainstateManager& chainman = EnsureAnyChainman(request.context);
                    int tipHeight;
                    {
                        LOCK(cs_main);
                        tipHeight = chainman.ActiveChain().Height();
                    }
                    bool committed = g_hmp_commitments->IsCommitted(g_hmp_identity->GetPublicKey(), tipHeight);
                    commitObj.pushKV("committed", committed);
                    commitObj.pushKV("has_commitment", g_hmp_commitments->HasCommitment(g_hmp_identity->GetPublicKey()));
                    commitObj.pushKV("checked_at_height", tipHeight);
                } else {
                    commitObj.pushKV("committed", false);
                }
            } else {
                commitObj.pushKV("enabled", false);
                commitObj.pushKV("committed", true); // disabled means always committed
            }
            result.pushKV("commitment", commitObj);

            // Per-algo tier and records
            UniValue tiersObj(UniValue::VOBJ);
            if (g_hmp_privilege && g_hmp_identity && g_hmp_identity->IsValid()) {
                const auto& pk = g_hmp_identity->GetPublicKey();
                const int algos[] = {ALGO_X11, ALGO_KAWPOW, ALGO_EQUIHASH_200, ALGO_EQUIHASH_192};
                const char* names[] = {"x11", "kawpow", "equihash200", "equihash192"};
                for (int i = 0; i < 4; i++) {
                    UniValue algoObj(UniValue::VOBJ);
                    algoObj.pushKV("tier", TierToString(g_hmp_privilege->GetTier(pk, algos[i])));
                    auto rec = g_hmp_privilege->GetRecord(pk, algos[i]);
                    algoObj.pushKV("blocks_solved", rec.blocks_solved);
                    algoObj.pushKV("seal_participations", rec.seal_participations);
                    algoObj.pushKV("first_seen_height", rec.first_seen_height);
                    tiersObj.pushKV(names[i], algoObj);
                }
                tiersObj.pushKV("window_height", g_hmp_privilege->GetTipHeight());
            }
            result.pushKV("tiers", tiersObj);

            // Sign attempts
            UniValue attemptsArr(UniValue::VARR);
            if (g_seal_manager) {
                auto attempts = g_seal_manager->GetSignAttempts();
                for (const auto& a : attempts) {
                    UniValue obj(UniValue::VOBJ);
                    obj.pushKV("height", a.height);
                    obj.pushKV("algo", GetAlgoName(a.algo));
                    obj.pushKV("identity_valid", a.identityValid);
                    obj.pushKV("tier", a.tier);
                    obj.pushKV("committed", a.committed);
                    obj.pushKV("equivocation_blocked", a.equivocationBlocked);
                    obj.pushKV("vrf_valid", a.vrfValid);
                    obj.pushKV("vrf_selected", a.vrfSelected);
                    obj.pushKV("share_produced", a.shareAccepted);
                    obj.pushKV("result", a.failReason);
                    attemptsArr.push_back(obj);
                }
            }
            result.pushKV("sign_attempts", attemptsArr);

            // Active sessions
            UniValue sessionsArr(UniValue::VARR);
            if (g_seal_manager) {
                auto sessions = g_seal_manager->GetActiveSessions();
                for (const auto& s : sessions) {
                    UniValue obj(UniValue::VOBJ);
                    obj.pushKV("blockhash", s.blockHash.ToString());
                    obj.pushKV("height", s.height);
                    obj.pushKV("shares", (uint64_t)s.shareCount);
                    obj.pushKV("assembled", s.assembled);
                    sessionsArr.push_back(obj);
                }
            }
            result.pushKV("sessions", sessionsArr);

            return result;
        }
    };
}

void RegisterHMPRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"hmp", &gethmpinfo},
        {"hmp", &gethmpprivilegedset},
        {"hmp", &getsealstatus},
        {"hmp", &gethmpidentity},
        {"hmp", &gethmpdiagnostics},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
