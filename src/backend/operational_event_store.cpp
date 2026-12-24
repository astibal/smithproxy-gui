#include "operational_event_store.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <string_view>
#include <utility>

namespace smithproxy::gui {
namespace {

constexpr std::size_t maximum_events = 256U;

bool terminal_job_state(const std::string_view state) {
    return state == "succeeded" || state == "failed" || state == "cancelled";
}

OperationalEventRecord probe_event(const ProbeSample& sample) {
    const auto code = sample.state == "ready" ? "control-plane.ready" :
                      sample.state == "starting" ? "control-plane.starting" :
                      sample.state == "unreachable" ? "control-plane.unreachable" :
                      sample.state == "unauthorized" ? "control-plane.unauthorized" :
                      sample.state == "unconfigured" ? "control-plane.unconfigured" :
                      "control-plane.error";
    return {
        .id = {},
        .source_revision = 0U,
        .occurred_at = sample.checked_at,
        .category = "control-plane",
        .code = code,
        .severity = sample.state == "ready" ? "info" :
                    sample.state == "starting" ? "notice" : "error",
        .message = sample.state == "ready" ? "Smithproxy management connection is available" :
                   sample.state == "starting" ? "Smithproxy management check is starting" :
                   sample.state == "unreachable" ? "Smithproxy management connection became unreachable" :
                   sample.state == "unauthorized" ? "Smithproxy management connection was rejected" :
                   sample.state == "unconfigured" ? "Smithproxy management connection is not configured" :
                   "Smithproxy management connection reported an error",
    };
}

OperationalEventRecord job_event(const JobRecord& job) {
    return {
        .id = {},
        .source_revision = 0U,
        .occurred_at = job.updated_at,
        .category = "backend-job",
        .code = "config-refresh." + job.state,
        .severity = job.state == "succeeded" ? "info" :
                    job.state == "cancelled" ? "notice" : "warning",
        .message = job.state == "succeeded" ? "Configuration refresh synchronized" :
                   job.state == "cancelled" ? "Configuration refresh was cancelled" :
                   "Configuration refresh did not converge",
    };
}

} // namespace

// Rebuild display strings from our fixed vocabulary. Never present arbitrary
// database text as an operational event. Live events can arrive during restore.
void OperationalEventStore::restore(const std::vector<OperationalEventRecord>& records) {
    std::vector<OperationalEventRecord> prior;
    for (const auto& saved : records) {
        OperationalEventRecord event;
        if (saved.code.starts_with("control-plane.")) {
            event = probe_event({saved.code.substr(14), saved.occurred_at, {}, 0});
        } else if (saved.code.starts_with("config-refresh.")) {
            JobRecord job;
            job.state = saved.code.substr(15);
            if (!terminal_job_state(job.state)) continue;
            job.updated_at = saved.occurred_at;
            event = job_event(job);
        } else continue;
        if (event.code != saved.code) continue;
        event.source_revision = saved.source_revision;
        event.id = "event-" + std::to_string(saved.source_revision);
        prior.push_back(std::move(event));
    }
    std::scoped_lock lock(mutex_);
    const auto first = records_.empty() ? next_sequence_ + 1 : records_.front().source_revision;
    const auto cutoff = records_.empty() ? std::chrono::system_clock::now() : records_.front().occurred_at;
    std::erase_if(prior, [&](const auto& event) {
        return event.source_revision >= first || event.occurred_at > cutoff;
    });
    const auto count = std::min(maximum_events - records_.size(), prior.size());
    records_.insert(records_.begin(), prior.end() - static_cast<std::ptrdiff_t>(count), prior.end());
}

void OperationalEventStore::observe(
    const SmithproxyStatus& status, const std::vector<JobRecord>& jobs) {
    std::scoped_lock lock(mutex_);
    std::vector<OperationalEventRecord> pending;
    pending.reserve(status.history.size() + jobs.size());

    for (const auto& sample : status.history) {
        if (sample.sequence <= last_probe_sequence_) continue;
        last_probe_sequence_ = sample.sequence;
        if (sample.state == last_probe_state_) continue;
        last_probe_state_ = sample.state;
        pending.push_back(probe_event(sample));
    }

    const auto job_snapshot_max = jobs.empty() ? 0U : jobs.back().sequence;
    if (job_snapshot_max >= last_job_snapshot_max_) {
        std::set<std::uint64_t> current_jobs;
        for (const auto& job : jobs) {
            current_jobs.insert(job.sequence);
            const auto previous = observed_job_states_.find(job.sequence);
            if (previous != observed_job_states_.end() &&
                terminal_job_state(previous->second) && !terminal_job_state(job.state)) {
                continue;
            }
            const bool state_changed = previous == observed_job_states_.end() ||
                                       previous->second != job.state;
            observed_job_states_[job.sequence] = job.state;
            if (state_changed && terminal_job_state(job.state)) pending.push_back(job_event(job));
        }
        std::erase_if(observed_job_states_, [&](const auto& item) {
            return !current_jobs.contains(item.first);
        });
        last_job_snapshot_max_ = job_snapshot_max;
    }

    std::stable_sort(pending.begin(), pending.end(), [](const auto& left, const auto& right) {
        return left.occurred_at < right.occurred_at;
    });
    for (auto& event : pending) append(std::move(event));
}

std::vector<OperationalEventRecord> OperationalEventStore::snapshot() const {
    std::scoped_lock lock(mutex_);
    return records_;
}

void OperationalEventStore::append(OperationalEventRecord event) {
    if (next_sequence_ == std::numeric_limits<std::uint64_t>::max()) return;
    const auto sequence = ++next_sequence_;
    event.id = "event-" + std::to_string(sequence);
    event.source_revision = sequence;
    if (!records_.empty()) {
        event.occurred_at = std::max(event.occurred_at, records_.back().occurred_at);
    }
    records_.push_back(std::move(event));
    if (records_.size() > maximum_events) records_.erase(records_.begin());
}

} // namespace smithproxy::gui
