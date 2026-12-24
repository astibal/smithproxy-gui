#pragma once

#include "config.hpp"
#include "config_snapshot.hpp"
#include "interface_metrics.hpp"
#include "live_sessions.hpp"
#include "neighbor_metrics.hpp"
#include "runtime_metrics.hpp"
#include "tls_metrics.hpp"
#include "transaction_capabilities.hpp"
#include "transaction_envelope.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace smithproxy::gui {

// Makes one request's Core authority available while handling it. Standalone
// requests carry an administrator bearer; gateway requests carry the distinct
// gateway token. Background workers and unrelated requests inherit neither.
class CoreManagementScope {
public:
    struct Gateway {};

    struct Authority {
        enum class Kind {
            administrator_bearer,
            gateway,
        };

        Kind kind;
        std::string credential;
    };

    CoreManagementScope(Gateway, std::string_view gateway_token);
    explicit CoreManagementScope(std::string_view access_token);
    explicit CoreManagementScope(Authority authority);
    CoreManagementScope(const CoreManagementScope&) = delete;
    CoreManagementScope& operator=(const CoreManagementScope&) = delete;
    ~CoreManagementScope();

    [[nodiscard]] static std::optional<Authority> current_authority();
    [[nodiscard]] static std::optional<std::string> current_access_token();
    [[nodiscard]] static std::optional<std::string> current_gateway_token();

private:
    std::optional<Authority> previous_authority_;
};

struct ProbeSample {
    std::string state;
    std::chrono::system_clock::time_point checked_at{};
    std::optional<std::uint64_t> latency_ms;
    std::uint64_t sequence{};
};

struct SmithproxyStatus {
    std::string state{"unconfigured"};
    std::string detail{"Smithproxy environment is not configured"};
    std::chrono::system_clock::time_point checked_at{};
    std::chrono::system_clock::time_point last_success_at{};
    std::optional<std::uint64_t> latency_ms;
    std::uint64_t total_probes{};
    std::uint64_t consecutive_failures{};
    std::vector<ProbeSample> history;
    RuntimeMetrics runtime_metrics;
    TlsCacheMetrics tls_cache_metrics;
    LiveSessions live_sessions;
    NeighborMetrics neighbor_metrics;
    InterfaceMetrics interface_metrics;
    ConfigSnapshot config_snapshot;
    TransactionCapabilities transaction_capabilities;
};

struct ConfigSaveResponse {
    std::string state{"invalid-response"};
    std::optional<std::string> revision;
    std::optional<std::string> saved_revision;
    bool changed{};
};

struct ArchiveApiResponse {
    long status{};
    std::string body;
    bool transport_ok{};
};

struct AdministratorApiResponse {
    long status{};
    std::string body;
    bool transport_ok{};
};

struct AdministratorLoginResponse {
    long status{};
    std::optional<std::string> administrator;
    std::optional<std::string> access_token;
    // A precise, non-authorizing Core result used to start the first-password flow.
    bool password_change_required{};
    bool transport_ok{};
};

class SmithproxyMonitor {
public:
    explicit SmithproxyMonitor(
        std::optional<SmithproxyConfig> config,
        bool config_enabled = false,
        ReviewedTransactionSchemas reviewed_schemas = reviewed_transaction_schemas());
    ~SmithproxyMonitor();

    SmithproxyMonitor(const SmithproxyMonitor&) = delete;
    SmithproxyMonitor& operator=(const SmithproxyMonitor&) = delete;

    void start();
    void stop();
    // Refreshes protected monitoring and configuration snapshots using only
    // the bearer installed by the current browser request scope.
    void refresh_authorized();
    bool login_epoch_allowed(std::string_view access_token);
    unsigned core_epoch() const { return core_epoch_.load(); }
    bool epoch_compatible() const { return core_epoch() == EngineSchema::supported_epoch; }
    [[nodiscard]] SmithproxyStatus status() const;
    [[nodiscard]] SmithproxyStatus reporting_snapshot() const;
    [[nodiscard]] TransactionResponse validate_transaction(const DraftSnapshot& draft) const;
    [[nodiscard]] TransactionResponse commit_transaction(
        const DraftSnapshot& draft, std::string_view idempotency_key) const;
    [[nodiscard]] bool note_config_committed(std::string_view committed_revision);
    [[nodiscard]] bool note_config_saved(std::string_view revision);
    [[nodiscard]] ConfigSaveResponse save_config(std::string_view expected_revision) const;
    // Restricted pass-through for the reviewed native-archive API. Paths are
    // allow-listed in the implementation; callers cannot turn GUI core into a
    // generic authenticated Smithproxy proxy.
    [[nodiscard]] ArchiveApiResponse archive_api(
        std::string_view method, std::string_view path,
        std::string_view body = {},
        const std::vector<std::string>& extra_headers = {}) const;
    // Restricted pass-through for Core-owned administrator records. The
    // allow-list deliberately excludes archive resource writes: GUI core may
    // request typed administrator operations, but never serialize admin.cfg.
    [[nodiscard]] AdministratorApiResponse administrator_api(
        std::string_view method, std::string_view path,
        std::string_view body = {},
        const std::vector<std::string>& extra_headers = {}) const;
    [[nodiscard]] AdministratorLoginResponse login_administrator(
        std::string_view administrator,
        std::string_view password,
        std::optional<std::string_view> new_password = std::nullopt,
        std::optional<std::string_view> client_address = std::nullopt) const;
    [[nodiscard]] bool logout_administrator(
        std::string_view access_token) const;
    [[nodiscard]] bool administrator_session_current(
        std::string_view administrator,
        std::string_view access_token) const;
    // Exchanges one live administrator bearer for the opaque, single-use
    // preamble required by Core's public Unix CLI ingress.
    [[nodiscard]] std::optional<std::string> cli_handoff(
        std::string_view access_token) const;
    [[nodiscard]] bool configured() const noexcept { return config_.has_value(); }
    [[nodiscard]] bool config_enabled() const noexcept { return config_enabled_; }

private:
    enum class ConfigStateSupport {
        unknown,
        available,
        unavailable,
    };

    struct UpstreamSession {
        std::string access_token;
    };

    struct UpstreamSessionResult {
        std::optional<UpstreamSession> session;
        std::string error;
    };

    void run(std::stop_token stop_token);
    [[nodiscard]] UpstreamSessionResult upstream_session(
        std::optional<std::string_view> rejected_auth_token = std::nullopt) const;
    SmithproxyStatus ping() const;
    RuntimeMetrics fetch_runtime_metrics() const;
    TlsCacheMetrics fetch_tls_cache_metrics() const;
    LiveSessions fetch_live_sessions() const;
    NeighborMetrics fetch_neighbor_metrics() const;
    InterfaceMetrics fetch_interface_metrics() const;
    ConfigSnapshot fetch_config_snapshot() const;
    TransactionCapabilities fetch_transaction_capabilities() const;
    TransactionResponse execute_transaction(
        const DraftSnapshot& draft, TransactionMode mode,
        std::string_view idempotency_key) const;

    std::optional<SmithproxyConfig> config_;
    bool config_enabled_{};
    ReviewedTransactionSchemas reviewed_transaction_schemas_;
    mutable std::mutex mutex_;
    SmithproxyStatus status_;
    std::atomic_bool config_refresh_requested_{};
    mutable ConfigStateSupport config_state_support_{ConfigStateSupport::unknown};
    std::chrono::steady_clock::time_point minimum_config_observation_{};
    mutable std::mutex wakeup_mutex_;
    std::condition_variable_any wakeup_;
    std::jthread worker_;
    mutable std::atomic_uint core_epoch_{1};
    mutable std::mutex authorized_refresh_mutex_;
    std::chrono::steady_clock::time_point authorized_refresh_at_{};
};

} // namespace smithproxy::gui
