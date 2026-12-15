// txlat.h - opt-in wallet transaction-creation latency tracing.
// OFF by default (-txlat). Emits [TXLAT] lines via OutputDebugStringF (unconditional
// sink, util.h:?49) only when enabled. Does not change any transaction
// behavior, coin selection, fees, serialization or consensus.
// Uses a monotonic clock for intervals within one send attempt.
#ifndef INNOVA_TXLAT_H
#define INNOVA_TXLAT_H
#include <cstdint>
namespace txlat {
// Thread-safe control. OFF by default.
void SetEnabled(bool on);
bool Enabled();
uint64_t MonotonicMs();            // steady_clock, ms since process start
uint64_t MonotonicUs();            // steady_clock, us since process start
// Cheap clock probe: 0 when tracing is disabled (zero-cost-when-off idiom).
uint64_t MaybeNowUs();
// Timestamped phase mark. name is a short ascii label; a/b optional counters.
// Logs: [TXLAT] phase=<name> ms=<monotonic_ms> rpc_ms=<since Begin> del_ms=<since last Mark> a=<a> b=<b>
void Mark(const char* name, int64_t a = -1, int64_t b = -1);
// Start anchor for a send attempt (resets rpc_ms baseline). Reentrant-safe:
// stores per-thread start.
void Begin(const char* name);
// Measured duration (us) since a caller-recorded MaybeNowUs() start:
// [TXLAT] dur=<name> us=<d> a=<a> b=<b>. Used for cs_main/cs_wallet wait and
// hold times and any caller-timed interval. Never advances the phase
// (del_ms) timeline.
void DurUs(const char* name, uint64_t sinceUs, int64_t a = -1, int64_t b = -1);

// RAII microsecond span, logged at scope exit as:
// [TXLAT] span=<name> us=<dur> a=<a> b=<b>
// Zero cost when disabled (constructor only reads an atomic once).
// Code inside the timed region should call set_a()/set_b() to attach
// counters (enumeration result counts, candidates, inputs selected, db
// write counts, ...) that the benchmark harness parses.
// A span never advances the phase (del_ms) timeline.
class ScopedSpan {
public:
    explicit ScopedSpan(const char* name)
        : name_(name), active_(Enabled()), a_(-1), b_(-1)
    {
        if (active_)
            start_ = MaybeNowUs();
    }
    void set_a(int64_t a) { if (active_) a_ = a; }
    void set_b(int64_t b) { if (active_) b_ = b; }
    ~ScopedSpan()
    {
        if (!active_)
            return;
        active_ = false;
        SpanEnd(name_, start_, a_, b_);
    }
private:
    const char* name_;
    bool active_;
    uint64_t start_;
    int64_t a_;
    int64_t b_;
    static void SpanEnd(const char* name, uint64_t startUs, int64_t a, int64_t b);
};
} // namespace txlat
#endif // INNOVA_TXLAT_H
