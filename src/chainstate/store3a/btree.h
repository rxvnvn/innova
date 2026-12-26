// Stage 3A-R1 - copy-on-write paged B+tree with Merkle node hashing.
// Header: on-disk format + API. Keys are 36-byte outpoint keys; values are opaque
// byte blobs (Coin::encode()). Not part of any production build.
//
// R1: every normal traversal (get/put/erase/prefix scan/BIP30) verifies each page
// against its authenticated hash from the parent (and the root against the committed
// root hash) BEFORE consuming it -> O(depth) verification, corrupt pages fail closed.
#pragma once
#include "chainstate.h"
#include <array>
#include <deque>
#include <map>
#include <vector>
#include <string>
#include <atomic>
#include <mutex>

namespace cs { namespace store3a {

static const size_t PAGE_SIZE = 4096;
enum : uint8_t { NT_LEAF = 1, NT_INTERNAL = 2 };

typedef std::array<uint8_t, 36> Key;

inline int keyCmp(const Key& a, const Key& b) {
    int c = memcmp(a.data(), b.data(), 36);
    return c < 0 ? -1 : (c > 0 ? 1 : 0);
}

struct LeafEntry { Key key; std::vector<uint8_t> val; };

struct Node {
    uint8_t type = 0;
    std::vector<LeafEntry> entries;        // leaf
    std::vector<uint32_t> children;        // internal: count+1 ids
    std::vector<Hash> chashes;             // internal: count+1 child node hashes
    std::vector<Key> keys;                 // internal: count separators
};

// Merkle node hash (values depend only on the node's own page contents).
Hash leafHash(const Node& n);
Hash internalHash(const Node& n);
size_t leafSize(const Node& n);
size_t internalSize(const Node& n);
bool encodeNode(const Node& n, uint8_t* buf);     // false if it does not fit PAGE_SIZE
bool decodeNode(const uint8_t* buf, Node* n, ChainError* e);

struct SplitResult { bool split = false; Key sep{}; uint32_t rightId = 0; Hash rightHash{}; };

class BTree {
public:
    // core STORE3A COW BATCH OVERLAY.
    // A flush applies thousands of key operations sharing the same internal path;
    // the per-op COW rewrote that path once per operation. The overlay keeps the
    // touched nodes in memory keyed by their ORIGINAL page id, edits them in
    // place, and assigns NEW page ids only in finalizeOverlay() -- strictly
    // post-order (children first), so every parent's children[]/chashes[] is
    // encoded from FINAL child ids/hashes. Published pages are never overwritten,
    // and nothing becomes visible before the caller's MANIFEST/ACK.
    struct OverlayEnt { Node n; bool dirty = false; bool done = false; uint32_t newId = 0; Hash newHash{}; };
    void beginOverlay() { std::lock_guard<std::recursive_mutex> lk(ovMu_); overlayOn_ = true; }
    bool overlayActive() const { std::lock_guard<std::recursive_mutex> lk(ovMu_); return overlayOn_; }
    size_t overlaySize() const { std::lock_guard<std::recursive_mutex> lk(ovMu_); return ov_.size(); }
    bool overlayOverflow() const { std::lock_guard<std::recursive_mutex> lk(ovMu_); return ov_.size() >= overlayMax_; }
    bool overlayPut(const Key& k, const std::vector<uint8_t>& val, bool* needFinalize, ChainError* e);
    bool overlayErase(const Key& k, bool* needFinalize, ChainError* e);
    bool finalizeOverlay(ChainError* e);
    void abortOverlay() { std::lock_guard<std::recursive_mutex> lk(ovMu_); ov_.clear(); overlayOn_ = false; }
    ~BTree() { close(); }
    void close();
    bool create(const std::string& path, ChainError* e);   // new empty tree (page 0 = empty leaf)
    bool open(const std::string& path, ChainError* e);      // open page file; drops an unreferenced trailing partial page
    bool fsync(ChainError* e);

    bool setRoot(uint32_t id, const Hash& h, ChainError* e); // load root page; verify hash (O(1))
    bool checkRootHash(uint32_t id, const Hash& h, ChainError* e) const; // verify without mutating
    bool loadPage0AsRoot(ChainError* e);                     // fresh empty store (page 0)
    uint32_t rootId() const { return rootId_; }
    const Hash& rootHash() const { return rootHash_; }
    uint32_t nextPageId() const { return nextId_; }
    int fd() const { return fd_; }
    const std::string& path() const { return path_; }
    bool rootIsLeaf() const { return rootIsLeaf_; }
    size_t rootCount() const { return rootCount_; }
    bool truncatedTail() const { return truncatedTail_; }     // R1: an unreferenced partial page was dropped at open
    uint64_t pageReads() const { return reads_.load(std::memory_order_relaxed); } // R1 instrumentation (thread-safe: concurrent readers)
    uint64_t pageWrites() const { return writes_; }

    bool get(const Key& k, std::vector<uint8_t>* val, bool* found, ChainError* e) const;
    bool existsTxidPrefix(const uint8_t* txid32, bool* found, ChainError* e) const; // BIP30
    bool keysWithTxidPrefix(const uint8_t* txid32, std::vector<Key>* out, ChainError* e) const;
    bool put(const Key& k, const std::vector<uint8_t>& val, ChainError* e);
    bool erase(const Key& k, ChainError* e);
    // S1.8 bulk-seed: put() for a single un-acknowledged generation, then immediately
    // reclaim the retired pages (bounded tree.dat during a seed) except page 0, which
    // stays referenced by the MANIFEST.bak gen-0 root until the seed is acknowledged.
    // The caller finalizes the seed with one atomic publish; a crash before it leaves the
    // store at its (empty) gen-0 state, so the seed is simply re-run. Root hash remains
    // authenticated on every write, so an incomplete seed is never mistaken for complete.
    bool seedPut(const Key& k, const std::vector<uint8_t>& val, ChainError* e);
    // Free-page reuse (S1.7-G): pages retired by CoW commits are reclaimed and reused once
    // their generation is acknowledged, so the append-only file stops growing unboundedly
    // (no on-disk format change). Call retireMovedToFree() after each acknowledged commit.
    void retireMovedToFree();                      // move this commit's retired pages into the free-list
    void clearRetired();                          // drop any staged retired set (used on commit rollback)
    size_t freeListSize() const { return freeList_.size(); }
    bool collectAll(std::vector<LeafEntry>* out, ChainError* e) const;
    bool verifyAll(ChainError* e) const;                     // full traversal (test only)

    // R1 test hook: the next page append writes only `bytes` (< PAGE_SIZE) bytes and fails (simulated short write).
    void injectPartialAppendOnce(size_t bytes) { partialAppendBytes_ = bytes; }
    // R2 test hook: let the first (n-1) appends succeed, then fail the n-th with a short write.
    void injectPartialAppendOn(size_t n) { partialAppendOn_ = n; }

private:
    bool readPage(uint32_t id, uint8_t* buf, ChainError* e) const;
    // read + decode a page and verify it against its authenticated hash (O(page size)).
    bool readNodeVerified(uint32_t id, const Hash& expect, Node* n, ChainError* e) const;
    bool appendPage(const uint8_t* buf, uint32_t* outId, ChainError* e);
    bool modRec(uint32_t id, const Hash& expect, const Key& k, const std::vector<uint8_t>* val,
                uint32_t* outId, Hash* outHash, SplitResult* split, ChainError* e);
    bool collectRec(uint32_t id, const Hash& expect, std::vector<LeafEntry>* out, ChainError* e) const;
    bool verifyRec(uint32_t id, const Hash& expect, ChainError* e) const;
    bool keysPrefixRec(uint32_t id, const Hash& expect, const Key& lo, const Key& hi, std::vector<Key>* out, ChainError* e) const;

    // Threading contract:
    //  - Read-only traversals (get/existsTxidPrefix/keysWithTxidPrefix/collectAll/
    //    verifyAll) may run concurrently from mempool prefetch workers. readPage()
    //    uses pread() on the shared descriptor and reads_ is atomic.
    //  - Writers (put/erase/overlay*/finalizeOverlay/retireMovedToFree/close) and
    //    every switch of root/page descriptors run under cs_main (single writer).
    //    Callers hold cs_main for the whole read batch, so fd_, nextId_, rootId_,
    //    rootHash_, rootIsLeaf_, rootCount_, writes_, freeList_ and commitRetired_
    //    are stable for concurrent readers; they are not separately locked.
    //  - ovMu_ is a leaf lock (lock order: cs_main -> ovMu_) taken only inside
    //    readNodeVerified and the overlay mutators: the COW overlay map may be read
    //    by prefetch workers while an active block-connect overlay is open.
    int fd_ = -1;
    // COW batch overlay (see OverlayEnt above): ~4 KiB per touched node, capped.
    mutable std::recursive_mutex ovMu_;        // guards overlay state against parallel readers
    bool overlayOn_ = false;
    size_t overlayMax_ = 8192;                 // strict RAM bound (~33 MiB of pages)
    std::map<uint32_t, OverlayEnt> ov_;
    std::string path_;
    uint32_t nextId_ = 0;
    uint32_t rootId_ = 0;
    Hash rootHash_{};
    bool rootIsLeaf_ = true;
    size_t rootCount_ = 0;
    bool truncatedTail_ = false;
    size_t partialAppendBytes_ = 0;
    size_t partialAppendOn_ = 0;
    mutable std::atomic<uint64_t> reads_{0};
    uint64_t writes_ = 0;
    std::vector<uint32_t> commitRetired_;   // pages retired by the current commit (CoW rewrites)
    std::deque<uint32_t> freeList_;          // reusable pages unreachable from ev. current root
};

}} // namespace cs::store3a
