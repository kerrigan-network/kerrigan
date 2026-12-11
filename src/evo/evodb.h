// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_EVODB_H
#define BITCOIN_EVO_EVODB_H

#include <dbwrapper.h>
#include <sync.h>
#include <uint256.h>

#include <optional>
#include <thread>

namespace util {
struct DbWrapperParams;
} // namespace util

// "b_b" was used in the initial version of deterministic MN storage
// "b_b2" was used after compact diffs were introduced
// "b_b3" was used after masternode type introduction in evoDB
// "b_b4" was used after storing protx version for each masternode in evoDB
static const std::string EVODB_BEST_BLOCK = "b_b4";

class CEvoDB;

class CEvoDBScopedCommitter
{
private:
    CEvoDB& evoDB;
    bool didCommitOrRollback{false};

public:
    explicit CEvoDBScopedCommitter(CEvoDB& _evoDB);
    ~CEvoDBScopedCommitter();

    void Commit();
    void Rollback();
};

class CEvoDB
{
public:
    Mutex cs;
private:
    std::unique_ptr<CDBWrapper> db;

    using RootTransaction = CDBTransaction<CDBWrapper, CDBBatch>;
    using CurTransaction = CDBTransaction<RootTransaction, RootTransaction>;

    CDBBatch rootBatch;
    RootTransaction rootDBTransaction;
    CurTransaction curDBTransaction;

    //! The thread that opened the block transaction (BeginTransaction) and has not committed
    //! or rolled it back yet; nullopt while none is open.
    std::optional<std::thread::id> active_transaction_thread GUARDED_BY(cs);

public:
    CEvoDB() = delete;
    CEvoDB(const CEvoDB&) = delete;
    CEvoDB& operator=(const CEvoDB&) = delete;
    explicit CEvoDB(const util::DbWrapperParams& db_params);
    ~CEvoDB();

    std::unique_ptr<CEvoDBScopedCommitter> BeginTransaction() EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        // Block transactions are opened under cs_main, or during init, but nothing here enforces
        // it. A transaction opened meanwhile on another thread, or nested in this one, takes
        // this record, and its Commit/Rollback clears it: HasActiveTransaction() then answers
        // false on this thread for the rest of this one. An optional write is skipped then, never
        // let through on a thread without an open transaction.
        active_transaction_thread = std::this_thread::get_id();
        return std::make_unique<CEvoDBScopedCommitter>(*this);
    }

    /** Whether this thread holds an open block transaction (BeginTransaction).
     *  A write made without one stays pending in the current transaction: the next block
     *  transaction to end takes it along (ConnectTip commits it, TestBlockValidity and VerifyDB
     *  roll it back), and a root commit before that (FlushStateToDisk, at shutdown say) fails
     *  its assert(curDBTransaction.IsClean()). Writes that are only an optimization, such as
     *  credit-pool snapshots, are to be skipped while this is false. */
    bool HasActiveTransaction() EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        return active_transaction_thread == std::this_thread::get_id();
    }

    CurTransaction& GetCurTransaction() EXCLUSIVE_LOCKS_REQUIRED(cs)
    {
        AssertLockHeld(cs); // lock must be held from outside as long as the DB transaction is used
        return curDBTransaction;
    }

    template <typename K, typename V>
    bool Read(const K& key, V& value) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        return curDBTransaction.Read(key, value);
    }

    template <typename K, typename V>
    void Write(const K& key, const V& value) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        curDBTransaction.Write(key, value);
    }

    template <typename K>
    bool Exists(const K& key) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        return curDBTransaction.Exists(key);
    }

    template <typename K>
    void Erase(const K& key) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        curDBTransaction.Erase(key);
    }

    CDBWrapper& GetRawDB()
    {
        return *db;
    }

    [[nodiscard]] size_t GetMemoryUsage() const
    {
        return rootDBTransaction.GetMemoryUsage();
    }

    bool CommitRootTransaction() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool IsEmpty() { return db->IsEmpty(); }

    bool VerifyBestBlock(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void WriteBestBlock(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    // only CEvoDBScopedCommitter is allowed to invoke these
    friend class CEvoDBScopedCommitter;
    void CommitCurTransaction() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void RollbackCurTransaction() EXCLUSIVE_LOCKS_REQUIRED(!cs);
};

// Track executed escrow release proposals (key: "E_exec" + hash -> height)
inline std::string EscrowExecKey(const uint256& hash)
{
    std::string key = "E_exec";
    key.append(reinterpret_cast<const char*>(hash.begin()), hash.size());
    return key;
}

inline bool IsEscrowReleaseExecuted(CEvoDB& evodb, const uint256& hash)
{
    int32_t height;
    return evodb.Read(EscrowExecKey(hash), height);
}

inline void MarkEscrowReleaseExecuted(CEvoDB& evodb, const uint256& hash, int height)
{
    evodb.Write(EscrowExecKey(hash), static_cast<int32_t>(height));
}

inline void UnmarkEscrowReleaseExecuted(CEvoDB& evodb, const uint256& hash)
{
    evodb.Erase(EscrowExecKey(hash));
}

#endif // BITCOIN_EVO_EVODB_H
