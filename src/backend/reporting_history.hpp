#pragma once

#include "operational_event_store.hpp"

#include <filesystem>
#include <thread>

namespace smithproxy::gui {

struct TrafficPoint {
    std::int64_t timestamp_ms{};
    std::uint64_t sessions{}, up{}, down{};
    bool continuous{};
};

// The HTTP side only copies a completed snapshot. The reporting thread owns
// all filesystem access and stops before the monitor and event store go away.
class ReportingHistory {
public:
    ReportingHistory(const AppConfig&, SmithproxyMonitor&, JobStore&, OperationalEventStore&) noexcept;
    [[nodiscard]] std::vector<TrafficPoint> day() const;

private:
    void run(std::stop_token, const AppConfig&, SmithproxyMonitor&, JobStore&, OperationalEventStore&);

    mutable std::mutex mutex_;
    std::vector<TrafficPoint> day_;
    std::jthread worker_;
};

} // namespace smithproxy::gui
