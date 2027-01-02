// Authoritative duplicate-block handling (duplicate flood guard).
//
// Pure classification + exact-count log aggregation for duplicate block
// deliveries in BY_VALUE_AUTHORITATIVE mode. Header-only and free of
// consensus/disk dependencies so the decision table and the aggregator are
// covered by deterministic unit tests without a running node.
#ifndef INNOVA_DUPLICATEFLOODGUARD_H
#define INNOVA_DUPLICATEFLOODGUARD_H

#include <cstdint>
#include <set>
#include <string>

namespace dupguard {

// Decision for an authoritatively-looked-up block hash.
enum KnownBlockBodyDecision {
    KNOWN_DECISION_UNKNOWN = 0,      // definitively absent from V2 authority -> normal P2P path
    KNOWN_DECISION_BODY_PRESENT,     // indexed AND body provably readable -> duplicate, never re-request
    KNOWN_DECISION_BODY_MISSING,     // indexed, body not provable -> body-recovery path must stay open
    KNOWN_DECISION_AUTHORITY_ERROR   // authority failure -> fail closed, no DoS, no retry record
};

// Pure decision table. nStatusOk / nStatusAuthorityMissing are passed in
// instead of including blockindex_hot_owner.h so the table is testable alone
// (BlockIndexHotStatus: OK = 0, AUTHORITY_MISSING = 4).
inline KnownBlockBodyDecision DecideAuthoritativeKnownBlock(
    bool fAuthoritativeMode,
    int nStatus,
    int nStatusOk,
    int nStatusAuthorityMissing,
    bool fBodyProbeOk,
    bool fBodyHashMatches)
{
    if (!fAuthoritativeMode)
        return KNOWN_DECISION_UNKNOWN;          // legacy path untouched
    if (nStatus == nStatusOk) {
        if (fBodyProbeOk && fBodyHashMatches)
            return KNOWN_DECISION_BODY_PRESENT; // index + body proven
        return KNOWN_DECISION_BODY_MISSING;     // index known, body NOT proven
    }
    if (nStatus == nStatusAuthorityMissing)
        return KNOWN_DECISION_UNKNOWN;          // genuinely unknown block
    return KNOWN_DECISION_AUTHORITY_ERROR;      // corrupt/generation/IO -> fail closed
}

// Windowed exact-count logger for repeated duplicate deliveries. Every event
// is counted exactly; at most ONE summary line per window is emitted (never one
// line per duplicate). Real errors (validation failure, authority failure,
// disk error) are NOT routed through this class and stay verbatim.
class DuplicateFloodLogAggregator
{
public:
    explicit DuplicateFloodLogAggregator(int64_t nWindowMs = 60000)
        : nWindowMs_(nWindowMs), nWindowStartMs_(-1), nTotal_(0),
          nWindowTotal_(0), nSummaries_(0)
    {
    }

    // Record one duplicate event at nowMs. Returns true when the current
    // window has elapsed and the caller must emit a summary (call TakeSummary).
    bool Note(const std::string& sHash, int64_t nowMs)
    {
        if (nWindowStartMs_ < 0)
            nWindowStartMs_ = nowMs;
        ++nTotal_;
        ++nWindowTotal_;
        windowHashes_.insert(sHash);
        sLastHash_ = sHash;
        return (nowMs - nWindowStartMs_) >= nWindowMs_;
    }

    // Returns true and hands out the EXACT counters of the elapsed window,
    // then resets the window. Never drops a counted event.
    bool TakeSummary(int64_t nowMs, uint64_t* pnEvents, uint64_t* pnDistinct,
                     std::string* psLastHash)
    {
        if (nWindowTotal_ == 0 || (nowMs - nWindowStartMs_) < nWindowMs_)
            return false;
        if (pnEvents) *pnEvents = nWindowTotal_;
        if (pnDistinct) *pnDistinct = (uint64_t)windowHashes_.size();
        if (psLastHash) *psLastHash = sLastHash_;
        nWindowTotal_ = 0;
        windowHashes_.clear();
        nWindowStartMs_ = nowMs;
        ++nSummaries_;
        return true;
    }

    uint64_t TotalEvents() const { return nTotal_; }
    uint64_t WindowEvents() const { return nWindowTotal_; }
    uint64_t SummariesEmitted() const { return nSummaries_; }
    int64_t WindowMs() const { return nWindowMs_; }

private:
    int64_t nWindowMs_;
    int64_t nWindowStartMs_;
    uint64_t nTotal_;
    uint64_t nWindowTotal_;
    uint64_t nSummaries_;
    std::set<std::string> windowHashes_;
    std::string sLastHash_;
};

} // namespace dupguard

#endif // INNOVA_DUPLICATEFLOODGUARD_H
