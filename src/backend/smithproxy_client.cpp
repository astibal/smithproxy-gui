#include "smithproxy_client.hpp"

#include "log.hpp"
#include "revision.hpp"
#include "secret.hpp"

#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <condition_variable>
#include <future>
#include <iterator>
#include <limits>
#include <memory>
#include <string_view>

namespace smithproxy::gui {
namespace {

struct CurlCleanup {
    void operator()(CURL* handle) const { curl_easy_cleanup(handle); }
};

struct HeaderCleanup {
    void operator()(curl_slist* headers) const { curl_slist_free_all(headers); }
};

struct CurlStringCleanup {
    void operator()(char* value) const { curl_free(value); }
};

// Clears curl's percent-encoded credential buffer before releasing it.
struct CurlSecretCleanup {
    void operator()(char* value) const {
        if(value != nullptr) secret::cleanse(value, std::char_traits<char>::length(value));
        curl_free(value);
    }
};

// Owns the form body until curl completes and clears it on every return path.
struct SecretString {
    std::string value;

    ~SecretString() {
        secret::cleanse(value);
    }
};

struct ResponseBuffer {
    std::size_t limit{256U * 1024U};
    std::string body;
    bool exceeded{};
};

constexpr std::size_t transaction_response_limit = 1024U * 1024U;

std::string runtime_api_key(const SmithproxyConfig& config) {
    if(!config.api_credential) return {};
    return config.api_credential->current().value_or("");
}

std::size_t collect_body(char* data, const std::size_t size, const std::size_t count, void* context) {
    auto& response = *static_cast<ResponseBuffer*>(context);
    if (count != 0U && size > std::numeric_limits<std::size_t>::max() / count) {
        response.exceeded = true;
        return 0U;
    }
    const auto bytes = size * count;
    if (response.body.size() > response.limit || bytes > response.limit - response.body.size()) {
        response.exceeded = true;
        return 0U;
    }
    response.body.append(data, bytes);
    return bytes;
}

void configure_request(CURL* curl, const SmithproxyConfig& config, const std::string& endpoint,
                       curl_slist* headers) {
    curl_easy_setopt(curl, CURLOPT_URL, endpoint.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_CAINFO, config.ca_cert.c_str());
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR,
                     config.api_url.starts_with("https://") ? "https" : "http");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 1500L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 2500L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
}

SmithproxyStatus probe_result(const std::string& state, std::string detail,
                              const std::chrono::steady_clock::time_point started_at) {
    const auto latency = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started_at).count();
    SmithproxyStatus result;
    result.state = state;
    result.detail = std::move(detail);
    result.checked_at = std::chrono::system_clock::now();
    result.latency_ms = latency > 0 ? static_cast<std::uint64_t>(latency) : 0U;
    return result;
}

TransactionResponse transaction_failure(std::string state) {
    return {
        .state = std::move(state),
        .revision = std::nullopt,
        .previous_revision = std::nullopt,
        .validated_operations = 0U,
        .warning_count = 0U,
        .restart = "unknown",
        .issue_code = std::nullopt,
        .issue_path = std::nullopt,
        .issue_detail = std::nullopt,
        .issue_operation = std::nullopt,
    };
}

ConfigSaveResponse config_save_failure(std::string state) {
    return {
        .state = std::move(state),
        .revision = std::nullopt,
        .saved_revision = std::nullopt,
        .changed = false,
    };
}

bool safe_issue_token(const std::string_view value) {
    return !value.empty() && value.size() <= 64U &&
           std::all_of(value.begin(), value.end(), [](const unsigned char character) {
               return (character >= 'a' && character <= 'z') || character == '_';
           });
}

bool safe_issue_path(const std::string_view value) {
    return value.size() <= 512U &&
           std::all_of(value.begin(), value.end(), [](const unsigned char character) {
               return (character >= 'a' && character <= 'z') ||
                      (character >= 'A' && character <= 'Z') ||
                      (character >= '0' && character <= '9') || character == '_' ||
                      character == '-' || character == '.' || character == '[' ||
                      character == ']';
           });
}

bool safe_issue_detail(const std::string_view value) {
    return !value.empty() && value.size() <= 512U &&
           std::all_of(value.begin(), value.end(), [](const unsigned char character) {
               return character >= 0x20U && character != 0x7fU;
           });
}

std::string issue_summary(const std::string_view code) {
    std::string summary(code);
    std::replace(summary.begin(), summary.end(), '_', ' ');
    summary.front() = static_cast<char>(std::toupper(static_cast<unsigned char>(summary.front())));
    summary.push_back('.');
    return summary;
}

TransactionResponse transaction_http_failure(
    const long status_code, const std::optional<nlohmann::json>& document = std::nullopt) {
    auto result = [&] {
        if (status_code == 401L || status_code == 403L) {
            return transaction_failure("authorization-failed");
        }
        if (status_code == 409L) return transaction_failure("conflict");
        if (status_code == 400L || status_code == 404L || status_code == 422L) {
            return transaction_failure("rejected");
        }
        if (status_code >= 500L && status_code < 600L) return transaction_failure("failed");
        return transaction_failure("invalid-response");
    }();

    // The current transaction API returns one bounded, value-free issue. Keep
    // it attached to terminal responses so the browser can identify the
    // failing operation without exposing the candidate snapshot.
    if (!document || !document->is_object() || !document->contains("error") ||
        !(*document)["error"].is_object()) {
        return result;
    }
    const auto& error = (*document)["error"];
    if (!error.contains("code") || !error["code"].is_string() ||
        !error.contains("detail") || !error["detail"].is_string()) {
        return result;
    }
    const auto code = error["code"].get<std::string>();
    const auto detail = error["detail"].get<std::string>();
    if (!safe_issue_token(code) || !safe_issue_detail(detail)) return result;
    result.issue_code = code;
    // Details are intentionally derived from the machine code. An upstream
    // validator may include an entry name or submitted write-only value in its
    // prose, so that untrusted text never crosses the browser boundary.
    result.issue_detail = issue_summary(code);
    if (error.contains("path") && error["path"].is_string()) {
        const auto path = error["path"].get<std::string>();
        if (!safe_issue_path(path)) return transaction_failure(result.state);
        if (!path.empty()) result.issue_path = path;
    }
    if (error.contains("operation") && error["operation"].is_number_unsigned()) {
        const auto operation = error["operation"].get<std::uint64_t>();
        if (operation >= 4096U) return transaction_failure(result.state);
        result.issue_operation = static_cast<std::size_t>(operation);
    }
    return result;
}

bool valid_session_token(const std::string_view token) {
    return token.size() == 32U && std::all_of(token.begin(), token.end(), [](const char value) {
        return std::isxdigit(static_cast<unsigned char>(value)) != 0;
    });
}

std::optional<std::string> sha256_hex(const std::string_view value) {
    std::array<unsigned char, 32> digest{};
    unsigned int size = 0;
    if(EVP_Digest(
           value.data(), value.size(), digest.data(), &size,
           EVP_sha256(), nullptr) != 1 || size != digest.size()) {
        return std::nullopt;
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(digest.size() * 2U);
    for(const auto byte : digest) {
        result += hex[byte >> 4];
        result += hex[byte & 15];
    }
    return result;
}

curl_slist* append_session_headers(
    curl_slist* headers, const SmithproxyConfig& config,
    const std::string_view access_token) {
    const std::array runtime_values{
        "X-API-Key: " + runtime_api_key(config),
        std::string{"Content-Type: application/json"},
        std::string{"Accept: application/json"},
    };
    for (const auto& value : runtime_values) {
        auto* updated = curl_slist_append(headers, value.c_str());
        if (!updated) {
            curl_slist_free_all(headers);
            return nullptr;
        }
        headers = updated;
    }
    if(!access_token.empty()) {
        const auto authorization = "Authorization: Bearer " +
            std::string(access_token);
        auto* updated = curl_slist_append(headers, authorization.c_str());
        if(!updated) {
            curl_slist_free_all(headers);
            return nullptr;
        }
        headers = updated;
    } else if(const auto gateway_token = CoreManagementScope::current_gateway_token()) {
        const auto gateway = "X-Smithproxy-GUI-Gateway: " + *gateway_token;
        auto* updated = curl_slist_append(headers, gateway.c_str());
        if(!updated) {
            curl_slist_free_all(headers);
            return nullptr;
        }
        headers = updated;
    }
    return headers;
}

} // namespace

namespace {
thread_local std::optional<CoreManagementScope::Authority> core_management_authority;
}

CoreManagementScope::CoreManagementScope(
    Gateway, const std::string_view gateway_token)
    : CoreManagementScope(Authority{
          .kind = Authority::Kind::gateway,
          .credential = std::string(gateway_token),
      }) {}

CoreManagementScope::CoreManagementScope(const std::string_view access_token)
    : CoreManagementScope(Authority{
          .kind = Authority::Kind::administrator_bearer,
          .credential = std::string(access_token),
      }) {}

CoreManagementScope::CoreManagementScope(Authority authority)
    : previous_authority_(std::move(core_management_authority)) {

    core_management_authority = std::move(authority);
}

CoreManagementScope::~CoreManagementScope() {

    core_management_authority = std::move(previous_authority_);
}

std::optional<CoreManagementScope::Authority>
CoreManagementScope::current_authority() {

    return core_management_authority;
}

std::optional<std::string> CoreManagementScope::current_access_token() {

    if(!core_management_authority) return std::nullopt;
    if(core_management_authority->kind == Authority::Kind::gateway) {
        return std::string{};
    }
    return core_management_authority->credential;
}

std::optional<std::string> CoreManagementScope::current_gateway_token() {

    if(!core_management_authority ||
       core_management_authority->kind != Authority::Kind::gateway) {
        return std::nullopt;
    }
    return core_management_authority->credential;
}

namespace {
curl_slist* current_administrator_headers(const SmithproxyConfig& config) {
    const auto access_token = CoreManagementScope::current_access_token();
    return access_token
        ? append_session_headers(nullptr, config, *access_token)
        : nullptr;
}
}

SmithproxyMonitor::SmithproxyMonitor(
    std::optional<SmithproxyConfig> config,
    const bool config_enabled,
    ReviewedTransactionSchemas reviewed_schemas)
    : config_(std::move(config)), config_enabled_(config_enabled),
      reviewed_transaction_schemas_(std::move(reviewed_schemas)) {
    if (config_) {
        status_.state = "starting";
        status_.detail = "Waiting for the first Smithproxy management check";
        status_.runtime_metrics.state = "starting";
        status_.runtime_metrics.detail = "Waiting for the first Smithproxy metrics sample";
        status_.tls_cache_metrics.state = "starting";
        status_.tls_cache_metrics.detail = "Waiting for the first Smithproxy TLS cache sample";
        status_.live_sessions.state = "starting";
        status_.live_sessions.detail = "Waiting for the first Smithproxy session activity sample";
        status_.neighbor_metrics.state = "starting";
        status_.neighbor_metrics.detail = "Waiting for the first Smithproxy neighborhood sample";
        status_.interface_metrics.state = "starting";
        status_.interface_metrics.detail = "Waiting for Smithproxy interface capability discovery";
        if (config_enabled_) {
            status_.config_snapshot.state = "starting";
            status_.config_snapshot.detail = "Waiting for the first Smithproxy configuration sample";
            status_.transaction_capabilities.state = "starting";
            status_.transaction_capabilities.detail =
                "Waiting for Smithproxy transaction capability discovery";
        }
    }
}

SmithproxyMonitor::~SmithproxyMonitor() { stop(); }

void SmithproxyMonitor::start() {
    if (!config_ || worker_.joinable()) return;
    worker_ = std::jthread([this](const std::stop_token token) { run(token); });
}

void SmithproxyMonitor::stop() {
    if (!worker_.joinable()) return;
    worker_.request_stop();
    wakeup_.notify_all();
    worker_.join();
}

SmithproxyMonitor::UpstreamSessionResult SmithproxyMonitor::upstream_session(
    const std::optional<std::string_view> rejected_auth_token) const {
    if (!config_) return {std::nullopt, "Smithproxy authorization is not configured"};
    const auto access_token = CoreManagementScope::current_access_token();
    if(!access_token) {
        return {std::nullopt, "no Core management authority is active"};
    }
    const bool gateway_authority = access_token->empty();
    if(!gateway_authority && !valid_session_token(*access_token)) {
        return {std::nullopt, "invalid delegated administrator bearer"};
    }
    if(rejected_auth_token && *access_token == *rejected_auth_token) {
        return {std::nullopt, "delegated administrator bearer was rejected"};
    }
    return {UpstreamSession{.access_token = *access_token}, {}};
}

// Poll only the bounded probe log and the newest aggregate, never copy
// configuration, addresses or live session details for reporting.
SmithproxyStatus SmithproxyMonitor::reporting_snapshot() const {
    SmithproxyStatus snapshot;
    std::scoped_lock lock(mutex_);
    snapshot.history = status_.history;
    const auto& history = status_.runtime_metrics.history;
    if (!history.empty()) snapshot.runtime_metrics.history.push_back(history.back());
    return snapshot;
}

SmithproxyStatus SmithproxyMonitor::status() const {
    std::scoped_lock lock(mutex_);
    return status_;
}

bool SmithproxyMonitor::login_epoch_allowed(const std::string_view access_token) {
    // Older health responses carry no epoch. Check the protected state before
    // issuing a browser cookie, even if another user refreshed the cache.
    const CoreManagementScope scope(access_token);
    std::scoped_lock lock(authorized_refresh_mutex_);
    if (!epoch_compatible()) return false;
    (void)fetch_config_snapshot();
    return epoch_compatible();
}

void SmithproxyMonitor::refresh_authorized() {
    const auto access_token = CoreManagementScope::current_access_token();
    if(!access_token) return;

    {
        const auto status_lock = std::scoped_lock(mutex_);
        if(status_.state != "ready") return;
    }

    auto refresh_lock = std::unique_lock(authorized_refresh_mutex_);
    const auto now = std::chrono::steady_clock::now();
    if(now - authorized_refresh_at_ < std::chrono::seconds(1)) return;
    authorized_refresh_at_ = now;

    const auto metrics = fetch_runtime_metrics();
    const auto tls_cache = fetch_tls_cache_metrics();
    const auto sessions = fetch_live_sessions();
    const auto neighbors = fetch_neighbor_metrics();
    const auto interfaces = fetch_interface_metrics();
    const auto config = config_enabled_
        ? std::optional<ConfigSnapshot>{fetch_config_snapshot()}
        : std::nullopt;
    const auto transaction_capabilities = config_enabled_
        ? std::optional<TransactionCapabilities>{fetch_transaction_capabilities()}
        : std::nullopt;

    auto status_lock = std::scoped_lock(mutex_);
    auto refreshed_metrics = metrics;
    refreshed_metrics.history = std::move(status_.runtime_metrics.history);
    if(refreshed_metrics.state == "ready") {
        refreshed_metrics.last_success_at = refreshed_metrics.checked_at;
    }
    refreshed_metrics.history.push_back({
        refreshed_metrics.state,
        refreshed_metrics.checked_at,
        refreshed_metrics.sessions_active,
        refreshed_metrics.bytes_up,
        refreshed_metrics.bytes_down,
    });
    if(refreshed_metrics.history.size() > 60U) {
        refreshed_metrics.history.erase(refreshed_metrics.history.begin());
    }
    status_.runtime_metrics = std::move(refreshed_metrics);

    auto refreshed_tls_cache = tls_cache;
    if(refreshed_tls_cache.state == "ready") {
        refreshed_tls_cache.last_success_at = refreshed_tls_cache.checked_at;
    }
    status_.tls_cache_metrics = std::move(refreshed_tls_cache);

    auto refreshed_sessions = sessions;
    if(refreshed_sessions.state == "ready") {
        refreshed_sessions.last_success_at = refreshed_sessions.checked_at;
        reconcile_live_sessions(
            refreshed_sessions, status_.live_sessions, refreshed_sessions.checked_at);
    }
    status_.live_sessions = std::move(refreshed_sessions);

    auto refreshed_neighbors = neighbors;
    if(refreshed_neighbors.state == "ready") {
        refreshed_neighbors.last_success_at = refreshed_neighbors.checked_at;
    }
    status_.neighbor_metrics = std::move(refreshed_neighbors);

    auto refreshed_interfaces = interfaces;
    const bool interface_sample_accepted =
        refreshed_interfaces.state == "ready" ||
        refreshed_interfaces.state == "degraded";
    if(interface_sample_accepted) {
        refreshed_interfaces.last_success_at = refreshed_interfaces.sampled_at;
    }
    status_.interface_metrics = std::move(refreshed_interfaces);
    if(config) status_.config_snapshot = *config;
    if(transaction_capabilities) {
        status_.transaction_capabilities = *transaction_capabilities;
    }
}

TransactionResponse SmithproxyMonitor::validate_transaction(const DraftSnapshot& draft) const {
    const auto idempotency_key = generate_transaction_idempotency_key();
    if (!idempotency_key) return transaction_failure("unavailable");
    return execute_transaction(draft, TransactionMode::Validate, *idempotency_key);
}

TransactionResponse SmithproxyMonitor::commit_transaction(
    const DraftSnapshot& draft, const std::string_view idempotency_key) const {
    return execute_transaction(draft, TransactionMode::Commit, idempotency_key);
}

bool SmithproxyMonitor::note_config_committed(const std::string_view committed_revision) {
    if (!config_ || !config_enabled_ || !is_config_revision(committed_revision)) return false;
    {
        std::scoped_lock lock(mutex_);
        minimum_config_observation_ = std::chrono::steady_clock::now();
        status_.config_snapshot.state = "starting";
        status_.config_snapshot.detail =
            "Refreshing configuration after an atomic commit";
        status_.config_snapshot.checked_at = std::chrono::system_clock::now();
    }
    {
        std::scoped_lock lock(wakeup_mutex_);
        config_refresh_requested_.store(true, std::memory_order_release);
    }
    wakeup_.notify_all();
    return true;
}

bool SmithproxyMonitor::note_config_saved(const std::string_view revision) {
    if (!config_ || !config_enabled_ || !is_config_revision(revision)) return false;
    {
        std::scoped_lock lock(mutex_);
        minimum_config_observation_ = std::chrono::steady_clock::now();
        status_.config_snapshot.state = "starting";
        status_.config_snapshot.detail = "Refreshing configuration after an explicit save";
        status_.config_snapshot.checked_at = std::chrono::system_clock::now();
    }
    {
        std::scoped_lock lock(wakeup_mutex_);
        config_refresh_requested_.store(true, std::memory_order_release);
    }
    wakeup_.notify_all();
    return true;
}

ConfigSaveResponse SmithproxyMonitor::save_config(
    const std::string_view expected_revision) const {
    if (!config_ || !config_enabled_ || !is_config_revision(expected_revision)) return {};
    const auto current = status();
    if (!current.transaction_capabilities.explicit_save) {
        return config_save_failure("unavailable");
    }
    if (!current.config_snapshot.revision ||
        *current.config_snapshot.revision != expected_revision) {
        return config_save_failure("conflict");
    }

    const auto request = nlohmann::json{
        {"params", {{"expected_revision", expected_revision}}},
    }.dump();
    ResponseBuffer response;
    long status_code{};
    std::optional<std::string> rejected_auth_token;

    for (unsigned attempt = 0U; attempt < 2U; ++attempt) {
        const auto session_result = upstream_session(rejected_auth_token);
        if (!session_result.session) return config_save_failure("unauthorized");
        const auto& session = *session_result.session;

        std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
        if (!curl) return config_save_failure("unavailable");
        auto* raw_headers = append_session_headers(
            nullptr, *config_, session.access_token);
        if (!raw_headers) return config_save_failure("unavailable");
        auto* updated_headers = curl_slist_append(raw_headers, "Expect:");
        if (!updated_headers) {
            curl_slist_free_all(raw_headers);
            return config_save_failure("unavailable");
        }
        std::unique_ptr<curl_slist, HeaderCleanup> headers(updated_headers);
        response = {.limit = 64U * 1024U, .body = {}, .exceeded = false};
        configure_request(
            curl.get(), *config_, config_->api_url + "/api/config/save", headers.get());
        curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 10000L);
        curl_easy_setopt(curl.get(), CURLOPT_POST, 1L);
        curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.data());
        curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE,
                         static_cast<curl_off_t>(request.size()));
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
        if (curl_easy_perform(curl.get()) != CURLE_OK || response.exceeded) {
            return config_save_failure("unavailable");
        }
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
        if ((status_code == 401L || status_code == 403L) && attempt == 0U) {
            rejected_auth_token = session.access_token;
            continue;
        }
        break;
    }
    if (status_code == 409L) return config_save_failure("conflict");
    if (status_code == 422L) return config_save_failure("rejected");
    if (status_code != 200L) {
        return config_save_failure(status_code >= 500L ? "failed" : "invalid-response");
    }

    const auto document = nlohmann::json::parse(response.body, nullptr, false);
    if (document.is_discarded() || !document.is_object() ||
        document.value("state", "") != "saved" ||
        !document.contains("revision") || !document["revision"].is_string() ||
        !document.contains("saved_revision") || !document["saved_revision"].is_string() ||
        !document.contains("unsaved") || document["unsaved"] != false ||
        !document.contains("changed") || !document["changed"].is_boolean()) {
        return {};
    }
    const auto revision = document["revision"].get<std::string>();
    const auto saved_revision = document["saved_revision"].get<std::string>();
    if (!is_config_revision(revision) || saved_revision != revision ||
        revision != expected_revision) {
        return {};
    }
    return {
        .state = "saved",
        .revision = revision,
        .saved_revision = saved_revision,
        .changed = document["changed"].get<bool>(),
    };
}

ArchiveApiResponse SmithproxyMonitor::archive_api(
    const std::string_view method,
    const std::string_view path,
    const std::string_view body,
    const std::vector<std::string>& extra_headers) const {
    if(!config_ || !config_enabled_) return {};

    const bool allowed =
        (method == "GET" && (path == "/api/config/archive/download" ||
                             path == "/api/config/archive/previous/download" ||
                             path == "/api/config/archive/resources" ||
                             path.starts_with("/api/config/archive/resource?path="))) ||
        (method == "POST" && (path == "/api/config/archive/validate" ||
                              path == "/api/config/archive/restore")) ||
        ((method == "PUT" || method == "DELETE") &&
         path.starts_with("/api/config/archive/resource?path="));
    if(!allowed || path.find_first_of("\r\n") != std::string_view::npos) return {};

    std::optional<std::string> rejected_auth_token;
    for(unsigned attempt = 0U; attempt < 2U; ++attempt) {
        curl_slist* raw_headers = nullptr;
        std::optional<UpstreamSession> session;
        const auto session_result = upstream_session(rejected_auth_token);
        if(!session_result.session) {
            return {.status = 401L, .body = {}, .transport_ok = false};
        }
        session = *session_result.session;
        raw_headers = append_session_headers(
            nullptr, *config_, session->access_token);
        if(!raw_headers) return {};

        const std::vector<std::string> values{
            "Accept: application/json, application/vnd.smithproxy.cftar, application/octet-stream",
            "Content-Type: application/octet-stream",
            "Expect:",
        };
        for(const auto& value : values) {
            auto* updated = curl_slist_append(raw_headers, value.c_str());
            if(!updated) {
                curl_slist_free_all(raw_headers);
                return {};
            }
            raw_headers = updated;
        }
        for(const auto& value : extra_headers) {
            if(value.find_first_of("\r\n") != std::string::npos) {
                curl_slist_free_all(raw_headers);
                return {};
            }
            auto* updated = curl_slist_append(raw_headers, value.c_str());
            if(!updated) {
                curl_slist_free_all(raw_headers);
                return {};
            }
            raw_headers = updated;
        }

        std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
        if(!curl) {
            curl_slist_free_all(raw_headers);
            return {};
        }
        std::unique_ptr<curl_slist, HeaderCleanup> headers(raw_headers);
        ResponseBuffer response{.limit = 272U * 1024U * 1024U, .body = {}, .exceeded = false};
        configure_request(curl.get(), *config_, config_->api_url + std::string(path), headers.get());
        curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 30000L);
        const std::string method_text(method);
        curl_easy_setopt(curl.get(), CURLOPT_CUSTOMREQUEST, method_text.c_str());
        if(method != "GET") {
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, body.data());
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE,
                             static_cast<curl_off_t>(body.size()));
        }
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
        if(curl_easy_perform(curl.get()) != CURLE_OK || response.exceeded) return {};

        long status{};
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
        if(session &&
           (status == 401L || status == 403L) && attempt == 0U) {
            rejected_auth_token = session->access_token;
            continue;
        }
        return {.status = status, .body = std::move(response.body), .transport_ok = true};
    }
    return {.status = 401L, .body = {}, .transport_ok = false};
}

AdministratorApiResponse SmithproxyMonitor::administrator_api(
    const std::string_view method,
    const std::string_view path,
    const std::string_view body,
    const std::vector<std::string>& extra_headers) const {
    if(!config_ || !config_enabled_) return {};

    const bool inventory = method == "GET" && path == "/api/admin/administrators";
    const bool create_or_remove =
        (method == "POST" || method == "DELETE") &&
        path == "/api/admin/administrators";
    const bool change_password = method == "PUT" &&
        path == "/api/admin/administrators/password";
    const bool change_enabled = method == "PATCH" &&
        path == "/api/admin/administrators/enabled";
    const bool change_authorized_keys = method == "PUT" &&
        path == "/api/admin/administrators/authorized-keys";
    const bool change_password_authentication = method == "PATCH" &&
        path == "/api/admin/administrators/password-authentication";
    const bool cli_ticket = method == "POST" &&
        path == "/api/admin/cli-ticket";

    // Keep the backend proxy fail-closed: only explicitly modelled Core admin
    // operations may cross this authenticated transport helper.
    const bool allowed = inventory || create_or_remove ||
        change_password || change_enabled || change_authorized_keys ||
        change_password_authentication || cli_ticket;

    if(!allowed || path.find_first_of("\r\n") != std::string_view::npos)
        return {};

    std::optional<std::string> rejected_auth_token;
    for(unsigned attempt = 0U; attempt < 2U; ++attempt) {
        const auto session_result = upstream_session(rejected_auth_token);
        if(!session_result.session) {
            return {.status = 401L, .body = {}, .transport_ok = false};
        }
        const auto session = *session_result.session;
        auto* raw_headers = append_session_headers(
            nullptr, *config_, session.access_token);

        const std::vector<std::string> values{
            "Accept: application/json",
            "Content-Type: application/json",
            "Expect:",
        };
        for(const auto& value : values) {
            auto* updated = curl_slist_append(raw_headers, value.c_str());
            if(!updated) {
                curl_slist_free_all(raw_headers);
                return {};
            }
            raw_headers = updated;
        }
        for(const auto& value : extra_headers) {
            if(value.find_first_of("\r\n") != std::string::npos) {
                curl_slist_free_all(raw_headers);
                return {};
            }
            auto* updated = curl_slist_append(raw_headers, value.c_str());
            if(!updated) {
                curl_slist_free_all(raw_headers);
                return {};
            }
            raw_headers = updated;
        }

        std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
        if(!curl) {
            curl_slist_free_all(raw_headers);
            return {};
        }
        std::unique_ptr<curl_slist, HeaderCleanup> headers(raw_headers);
        ResponseBuffer response{.limit = 64U * 1024U, .body = {}, .exceeded = false};
        configure_request(
            curl.get(), *config_, config_->api_url + std::string(path), headers.get());
        curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 10000L);
        const std::string method_text(method);
        curl_easy_setopt(curl.get(), CURLOPT_CUSTOMREQUEST, method_text.c_str());
        if(method != "GET") {
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, body.data());
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE,
                             static_cast<curl_off_t>(body.size()));
        }
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
        if(curl_easy_perform(curl.get()) != CURLE_OK || response.exceeded)
            return {};

        long status{};
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
        const bool rejected = status == 401L || status == 403L;
        if(rejected && attempt == 0U) {
            rejected_auth_token = session.access_token;
            continue;
        }
        return {
            .status = status,
            .body = std::move(response.body),
            .transport_ok = true,
        };
    }
    return {.status = 401L, .body = {}, .transport_ok = false};
}

AdministratorLoginResponse SmithproxyMonitor::login_administrator(
    const std::string_view administrator,
    const std::string_view password,
    const std::optional<std::string_view> new_password,
    const std::optional<std::string_view> client_address) const {
    if(!config_ || !config_enabled_) return {};

    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if(!curl) return {};
    auto* raw_headers = curl_slist_append(
        nullptr, "Content-Type: application/x-www-form-urlencoded");
    if(!raw_headers) return {};
    auto* updated_headers = curl_slist_append(raw_headers, "Accept: application/json");
    if(!updated_headers) {
        curl_slist_free_all(raw_headers);
        return {};
    }
    raw_headers = updated_headers;
    updated_headers = curl_slist_append(
        raw_headers, ("X-API-Key: " + runtime_api_key(*config_)).c_str());
    if(!updated_headers) {
        curl_slist_free_all(raw_headers);
        return {};
    }
    raw_headers = updated_headers;
    if(client_address) {
        const auto forwarded_address =
            "X-Smithproxy-GUI-Client-Address: " + std::string(*client_address);
        updated_headers = curl_slist_append(raw_headers, forwarded_address.c_str());
        if(!updated_headers) {
            curl_slist_free_all(raw_headers);
            return {};
        }
    }
    std::unique_ptr<curl_slist, HeaderCleanup> headers(updated_headers);
    std::unique_ptr<char, CurlStringCleanup> encoded_administrator(
        curl_easy_escape(curl.get(), administrator.data(),
                         static_cast<int>(administrator.size())));
    std::unique_ptr<char, CurlSecretCleanup> encoded_password(
        curl_easy_escape(curl.get(), password.data(),
                         static_cast<int>(password.size())));
    if(!encoded_administrator || !encoded_password) return {};
    SecretString request;
    request.value = "username=";
    request.value += encoded_administrator.get();
    request.value += "&password=";
    request.value += encoded_password.get();
    if(new_password) {
        std::unique_ptr<char, CurlSecretCleanup> encoded_new_password(
            curl_easy_escape(curl.get(), new_password->data(),
                             static_cast<int>(new_password->size())));
        if(!encoded_new_password) return {};
        request.value += "&new_password=";
        request.value += encoded_new_password.get();
        request.value += "&confirm_password=";
        request.value += encoded_new_password.get();
    }
    ResponseBuffer response{.limit = 4096U, .body = {}, .exceeded = false};
    configure_request(curl.get(), *config_, config_->api_url + "/api/login", headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_POST, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.value.data());
    curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE,
                     static_cast<curl_off_t>(request.value.size()));
    curl_easy_setopt(curl.get(), CURLOPT_COOKIEFILE, "");
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto performed = curl_easy_perform(curl.get());
    const bool transport_failed = performed != CURLE_OK;
    const bool response_too_large = response.exceeded;
    if(transport_failed || response_too_large) return {};

    long status{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
    if(status != 200L) {
        const auto document = nlohmann::json::parse(response.body, nullptr, false);
        const bool password_change_required = !document.is_discarded() &&
            document.is_object() && document.size() == 1U &&
            document.contains("error") && document["error"].is_string() &&
            document["error"] == "password_change_required";
        return {
            .status = status,
            .administrator = std::nullopt,
            .access_token = std::nullopt,
            .password_change_required = password_change_required,
            .transport_ok = true,
        };
    }
    const auto document = nlohmann::json::parse(response.body, nullptr, false);
    if(document.is_discarded() || !document.is_object() ||
       !document.contains("access_token") || !document["access_token"].is_string()) {
        return {
            .status = status,
            .administrator = std::nullopt,
            .access_token = std::nullopt,
            .password_change_required = false,
            .transport_ok = true,
        };
    }
    auto access_token = document["access_token"].get<std::string>();
    if(!valid_session_token(access_token)) {
        return {
            .status = status,
            .administrator = std::nullopt,
            .access_token = std::nullopt,
            .password_change_required = false,
            .transport_ok = true,
        };
    }
    return {
        .status = status,
        .administrator = std::string(administrator),
        .access_token = std::move(access_token),
        .password_change_required = false,
        .transport_ok = true,
    };
}

bool SmithproxyMonitor::logout_administrator(
    const std::string_view access_token) const {
    if(!config_ || !config_enabled_ || !valid_session_token(access_token)) {
        return false;
    }
    auto* raw_headers = append_session_headers(nullptr, *config_, access_token);
    if(!raw_headers) return false;
    auto* updated_headers = curl_slist_append(raw_headers, "Content-Type: application/json");
    if(!updated_headers) {
        curl_slist_free_all(raw_headers);
        return false;
    }
    std::unique_ptr<curl_slist, HeaderCleanup> headers(updated_headers);
    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if(!curl) return false;
    constexpr std::string_view request{"{}"};
    ResponseBuffer response{.limit = 4096U, .body = {}, .exceeded = false};
    configure_request(curl.get(), *config_, config_->api_url + "/api/logout", headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_POST, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.data());
    curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE,
                     static_cast<curl_off_t>(request.size()));
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto performed = curl_easy_perform(curl.get());
    const bool transport_ok = performed == CURLE_OK && !response.exceeded;
    if(!transport_ok) return false;
    long status{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
    return status == 200L;
}

bool SmithproxyMonitor::administrator_session_current(
    const std::string_view administrator,
    const std::string_view access_token) const {
    if(!config_ || !config_enabled_ || !valid_session_token(access_token)) {
        return false;
    }
    auto* raw_headers = append_session_headers(nullptr, *config_, access_token);
    if(!raw_headers) return false;
    std::unique_ptr<curl_slist, HeaderCleanup> headers(raw_headers);
    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if(!curl) return false;
    ResponseBuffer response{.limit = 4096U, .body = {}, .exceeded = false};
    configure_request(curl.get(), *config_, config_->api_url + "/api/session", headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto performed = curl_easy_perform(curl.get());
    const bool transport_failed = performed != CURLE_OK;
    const bool response_too_large = response.exceeded;
    if(transport_failed || response_too_large) return false;
    long status{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
    if(status != 200L) return false;
    const auto document = nlohmann::json::parse(response.body, nullptr, false);
    const bool valid_document = !document.is_discarded() && document.is_object() &&
        document.value("principal", "") == administrator &&
        document.contains("capabilities") && document["capabilities"].is_object() &&
        document["capabilities"].value("administrator", false);
    return valid_document;
}

std::optional<std::string> SmithproxyMonitor::cli_handoff(
    const std::string_view access_token) const {
    if(!config_ || !config_enabled_ || !valid_session_token(access_token)) {
        return std::nullopt;
    }

    if (!epoch_compatible()) return std::nullopt;
    const CoreManagementScope scope(access_token);
    const auto response = administrator_api(
        "POST", "/api/admin/cli-ticket", "{}");
    if(!response.transport_ok || response.status != 200L) return std::nullopt;
    const auto document = nlohmann::json::parse(response.body, nullptr, false);
    if(document.is_discarded() || !document.is_object() ||
       !document.contains("ticket") || !document["ticket"].is_string()) {
        return std::nullopt;
    }

    const auto ticket = document["ticket"].get<std::string>();
    const bool valid_ticket = ticket.size() == 64U &&
        std::all_of(ticket.begin(), ticket.end(), [](const unsigned char value) {
            return std::isdigit(value) || (value >= 'a' && value <= 'f');
        });
    const auto credential = runtime_api_key(*config_);
    const auto proof = sha256_hex(credential);
    if(!valid_ticket || !proof) return std::nullopt;

    constexpr std::array<char, 8> magic{
        '\0', 'S', 'X', 'G', 'U', 'I', '1', '\n'};
    std::string handoff(magic.data(), magic.size());
    handoff += *proof;
    handoff += ticket;
    return handoff;
}

TransactionResponse SmithproxyMonitor::execute_transaction(
    const DraftSnapshot& draft, const TransactionMode mode,
    const std::string_view idempotency_key) const {
    if (!config_ || !config_enabled_) return transaction_failure("unavailable");
    if (!draft.base_revision) return transaction_failure("unavailable");
    const auto current_status = status();
    // A queued draft can outlive a Core upgrade.
    if (!epoch_compatible() || !current_status.config_snapshot.schema.writable()) {
        return transaction_failure("unavailable");
    }
    const auto& capabilities = current_status.transaction_capabilities;
    const auto envelope = build_transaction_envelope(
        draft, mode, idempotency_key, capabilities);
    if (!envelope.body) {
        return transaction_failure(
            envelope.error_code == "transaction.request_too_large" ||
                    envelope.error_code == "transaction.invalid_draft"
            ? "rejected"
            : "unavailable");
    }

    if (capabilities.wire_version == 2U) {
        const auto prepared_operations =
            build_transaction_v2_operations(draft, current_status.config_snapshot);
        if (!prepared_operations.body) return transaction_failure("rejected");
        auto operations = nlohmann::json::parse(*prepared_operations.body, nullptr, false);
        if (!operations.is_array()) return transaction_failure("invalid-response");

        struct ApiResponse {
            long status{};
            std::optional<nlohmann::json> body;
        };
        const auto post = [&](const std::string_view path,
                              const nlohmann::json& params) -> ApiResponse {
            const auto request = nlohmann::json{{"params", params}}.dump();
            std::optional<std::string> rejected_auth_token;

            // Smithproxy accepts API keys directly for read-only requests only. Mutating
            // transaction endpoints require an authorized session and its CSRF token.
            for (unsigned attempt = 0U; attempt < 2U; ++attempt) {
                const auto session_result = upstream_session(rejected_auth_token);
                if (!session_result.session) return {401L, std::nullopt};
                const auto& session = *session_result.session;

                std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
                if (!curl) return {};
                auto* raw_headers = append_session_headers(
                    nullptr, *config_, session.access_token);
                if (!raw_headers) return {};
                auto* updated_headers = curl_slist_append(raw_headers, "Expect:");
                if (!updated_headers) {
                    curl_slist_free_all(raw_headers);
                    return {};
                }
                std::unique_ptr<curl_slist, HeaderCleanup> headers(updated_headers);
                ResponseBuffer response{
                    .limit = transaction_response_limit,
                    .body = {},
                    .exceeded = false,
                };
                configure_request(
                    curl.get(), *config_, config_->api_url + std::string(path), headers.get());
                curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 10000L);
                curl_easy_setopt(curl.get(), CURLOPT_POST, 1L);
                curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.data());
                curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE,
                                 static_cast<curl_off_t>(request.size()));
                curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
                curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
                if (curl_easy_perform(curl.get()) != CURLE_OK || response.exceeded) return {};
                long status{};
                curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
                if ((status == 401L || status == 403L) && attempt == 0U) {
                    rejected_auth_token = session.access_token;
                    continue;
                }
                auto document = nlohmann::json::parse(response.body, nullptr, false);
                if (document.is_discarded() || !document.is_object()) {
                    return {status, std::nullopt};
                }
                return {status, std::optional<nlohmann::json>{std::move(document)}};
            }
            return {401L, std::nullopt};
        };

        const auto begin = post(
            "/api/config/transaction/begin", {{"base_revision", *draft.base_revision}});
        if (begin.status != 200L) return transaction_http_failure(begin.status, begin.body);
        if (!begin.body || begin.body->value("state", "") != "open" ||
            !begin.body->contains("transaction") || !(*begin.body)["transaction"].is_string() ||
            begin.body->value("base_revision", "") != *draft.base_revision) {
            return transaction_failure("invalid-response");
        }
        const auto token = (*begin.body)["transaction"].get<std::string>();
        if (token.empty() || token.size() > 256U) return transaction_failure("invalid-response");

        const auto abort = [&] {
            (void)post("/api/config/transaction/abort", {{"transaction", token}});
        };
        const auto prepared = post(
            "/api/config/transaction/prepare",
            {{"transaction", token}, {"operations", operations}});
        if (prepared.status != 200L) {
            abort();
            return transaction_http_failure(prepared.status, prepared.body);
        }
        if (!prepared.body || prepared.body->value("state", "") != "prepared" ||
            !prepared.body->contains("operation_count") ||
            !(*prepared.body)["operation_count"].is_number_unsigned() ||
            (*prepared.body)["operation_count"].get<std::size_t>() != operations.size()) {
            abort();
            return transaction_failure("invalid-response");
        }

        if (mode == TransactionMode::Validate) {
            abort();
            return {
                .state = "succeeded",
                .revision = *draft.base_revision,
                .previous_revision = *draft.base_revision,
                .validated_operations = draft.operation_count(),
                .warning_count = 0U,
                .restart = "not-required",
                .issue_code = std::nullopt,
                .issue_path = std::nullopt,
                .issue_detail = std::nullopt,
                .issue_operation = std::nullopt,
            };
        }

        const auto committed = post(
            "/api/config/transaction/commit",
            {{"transaction", token}, {"description", "Smithproxy GUI commit"}});
        if (committed.status != 200L) return transaction_http_failure(committed.status, committed.body);
        if (!committed.body || committed.body->value("state", "") != "committed" ||
            !committed.body->contains("revision") || !(*committed.body)["revision"].is_string()) {
            return transaction_failure("invalid-response");
        }
        const auto revision = (*committed.body)["revision"].get<std::string>();
        if (!is_config_revision(revision) || revision == *draft.base_revision) {
            return transaction_failure("invalid-response");
        }
        return {
            .state = "succeeded",
            .revision = revision,
            .previous_revision = *draft.base_revision,
            .validated_operations = draft.operation_count(),
            .warning_count = 0U,
            .restart = "not-required",
            .issue_code = std::nullopt,
            .issue_path = std::nullopt,
            .issue_detail = std::nullopt,
            .issue_operation = std::nullopt,
        };
    }

    const std::string endpoint = config_->api_url + "/api/config/v2/transaction";
    std::optional<std::string> rejected_auth_token;
    for (unsigned attempt = 0U; attempt < 2U; ++attempt) {
        const auto session_result = upstream_session(rejected_auth_token);
        if (!session_result.session) return transaction_failure("unauthorized");
        const auto& session = *session_result.session;
        std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
        if (!curl) return transaction_failure("unavailable");
        auto* raw_headers = append_session_headers(
            nullptr, *config_, session.access_token);
        if (!raw_headers) return transaction_failure("unavailable");
        auto* updated_headers = curl_slist_append(raw_headers, "Expect:");
        if (!updated_headers) {
            curl_slist_free_all(raw_headers);
            return transaction_failure("unavailable");
        }
        std::unique_ptr<curl_slist, HeaderCleanup> headers(updated_headers);
        ResponseBuffer response{
            .limit = transaction_response_limit,
            .body = {},
            .exceeded = false,
        };
        configure_request(curl.get(), *config_, endpoint, headers.get());
        curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 10000L);
        curl_easy_setopt(curl.get(), CURLOPT_POST, 1L);
        curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, envelope.body->data());
        curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE_LARGE,
                         static_cast<curl_off_t>(envelope.body->size()));
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
        const auto result = curl_easy_perform(curl.get());
        if (response.exceeded) return transaction_failure("invalid-response");
        if (result != CURLE_OK) return transaction_failure("unavailable");

        long status_code{};
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
        if ((status_code == 401L || status_code == 403L) && attempt == 0U) {
            rejected_auth_token = session.access_token;
            continue;
        }
        return parse_transaction_response(
            status_code, response.body, mode, *draft.base_revision,
            draft.operation_count());
    }
    return transaction_failure("unauthorized");
}

void SmithproxyMonitor::run(const std::stop_token stop_token) {
    auto next_session_sample = std::chrono::steady_clock::time_point{};
    auto next_neighbor_sample = std::chrono::steady_clock::time_point{};
    auto next_interface_sample = std::chrono::steady_clock::time_point{};
    auto next_config_sample = std::chrono::steady_clock::time_point{};
    while (!stop_token.stop_requested()) {
        auto latest = ping();
        std::optional<RuntimeMetrics> sampled_metrics;
        std::optional<TlsCacheMetrics> sampled_tls_cache;
        std::optional<LiveSessions> sampled_sessions;
        std::optional<NeighborMetrics> sampled_neighbors;
        std::optional<InterfaceMetrics> sampled_interfaces;
        std::optional<ConfigSnapshot> sampled_config;
        std::optional<TransactionCapabilities> sampled_transaction_capabilities;
        const bool refresh_requested =
            config_refresh_requested_.exchange(false, std::memory_order_acq_rel);
        if (refresh_requested) next_config_sample = std::chrono::steady_clock::time_point{};
        const bool delegated_access =
            CoreManagementScope::current_access_token().has_value();
        if (latest.state == "ready" && delegated_access) {
            const auto now = std::chrono::steady_clock::now();
            const bool sample_sessions = now >= next_session_sample;
            const bool sample_neighbors = now >= next_neighbor_sample;
            const bool sample_interfaces = now >= next_interface_sample;
            const bool sample_config = config_enabled_ &&
                                       (refresh_requested || now >= next_config_sample);
            auto metrics_future = std::async(
                std::launch::async, [this] { return fetch_runtime_metrics(); });
            auto tls_cache_future = std::async(
                std::launch::async, [this] { return fetch_tls_cache_metrics(); });
            std::optional<std::future<ConfigSnapshot>> config_future;
            std::optional<std::future<TransactionCapabilities>> transaction_capabilities_future;
            std::optional<std::future<NeighborMetrics>> neighbor_future;
            std::optional<std::future<InterfaceMetrics>> interface_future;
            if (sample_config) {
                config_future.emplace(std::async(
                    std::launch::async, [this] { return fetch_config_snapshot(); }));
                transaction_capabilities_future.emplace(std::async(
                    std::launch::async, [this] { return fetch_transaction_capabilities(); }));
            }
            if (sample_neighbors) {
                neighbor_future.emplace(std::async(
                    std::launch::async, [this] { return fetch_neighbor_metrics(); }));
            }
            if (sample_interfaces) {
                interface_future.emplace(std::async(
                    std::launch::async, [this] { return fetch_interface_metrics(); }));
            }
            if (sample_sessions) sampled_sessions = fetch_live_sessions();
            sampled_metrics = metrics_future.get();
            sampled_tls_cache = tls_cache_future.get();
            if (neighbor_future) sampled_neighbors = neighbor_future->get();
            if (interface_future) sampled_interfaces = interface_future->get();
            if (config_future) sampled_config = config_future->get();
            if (transaction_capabilities_future) {
                sampled_transaction_capabilities = transaction_capabilities_future->get();
            }
            if (sample_sessions) {
                next_session_sample = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            }
            if (sample_neighbors) {
                next_neighbor_sample = std::chrono::steady_clock::now() + std::chrono::seconds(30);
            }
            if (sample_interfaces) {
                next_interface_sample = std::chrono::steady_clock::now() + std::chrono::seconds(30);
            }
            if (sample_config) {
                const auto interval = config_state_support_ == ConfigStateSupport::available
                    ? std::chrono::seconds(5)
                    : std::chrono::seconds(30);
                next_config_sample = std::chrono::steady_clock::now() + interval;
            }
        }
        bool authentication_failed = false;
        bool authentication_restored = false;
        std::string authentication_detail;
        {
            std::scoped_lock lock(mutex_);
            const auto previous_state = status_.state;
            const auto previous_detail = status_.detail;
            latest.total_probes = status_.total_probes + 1U;
            latest.last_success_at = status_.last_success_at;
            latest.consecutive_failures = status_.consecutive_failures + 1U;
            latest.history = std::move(status_.history);
            auto previous_metrics = std::move(status_.runtime_metrics);
            auto previous_tls_cache = std::move(status_.tls_cache_metrics);
            auto previous_sessions = std::move(status_.live_sessions);
            auto previous_neighbors = std::move(status_.neighbor_metrics);
            auto previous_interfaces = std::move(status_.interface_metrics);
            auto previous_config = std::move(status_.config_snapshot);
            auto previous_transaction_capabilities = std::move(status_.transaction_capabilities);
            const bool health_only_probe = latest.state == "ready" &&
                !sampled_metrics && !sampled_tls_cache;
            if(health_only_probe) {
                latest.last_success_at = latest.checked_at;
                latest.consecutive_failures = 0U;
                latest.runtime_metrics = std::move(previous_metrics);
                latest.tls_cache_metrics = std::move(previous_tls_cache);
                latest.live_sessions = std::move(previous_sessions);
                latest.neighbor_metrics = std::move(previous_neighbors);
                latest.interface_metrics = std::move(previous_interfaces);
                latest.config_snapshot = std::move(previous_config);
                latest.transaction_capabilities =
                    std::move(previous_transaction_capabilities);
            } else if (latest.state == "ready" && sampled_metrics && sampled_tls_cache) {
                latest.last_success_at = latest.checked_at;
                latest.consecutive_failures = 0U;
                auto metrics = std::move(*sampled_metrics);
                metrics.last_success_at = previous_metrics.last_success_at;
                metrics.history = std::move(previous_metrics.history);
                if (metrics.state == "ready") {
                    metrics.last_success_at = metrics.checked_at;
                } else {
                    metrics.workers = previous_metrics.workers;
                    metrics.sessions_total = previous_metrics.sessions_total;
                    metrics.sessions_active = previous_metrics.sessions_active;
                    metrics.bytes_up = previous_metrics.bytes_up;
                    metrics.bytes_down = previous_metrics.bytes_down;
                    metrics.listeners = std::move(previous_metrics.listeners);
                }
                metrics.history.push_back({metrics.state, metrics.checked_at, metrics.sessions_active,
                                           metrics.bytes_up, metrics.bytes_down});
                if (metrics.history.size() > 60U) metrics.history.erase(metrics.history.begin());
                latest.runtime_metrics = std::move(metrics);

                auto tls_cache = std::move(*sampled_tls_cache);
                tls_cache.last_success_at = previous_tls_cache.last_success_at;
                if (tls_cache.state == "ready") {
                    tls_cache.last_success_at = tls_cache.checked_at;
                } else {
                    tls_cache.size = previous_tls_cache.size;
                    tls_cache.capacity = previous_tls_cache.capacity;
                }
                latest.tls_cache_metrics = std::move(tls_cache);

                if (sampled_sessions) {
                    auto sessions = std::move(*sampled_sessions);
                    sessions.last_success_at = previous_sessions.last_success_at;
                    if (sessions.state == "ready") {
                        sessions.last_success_at = sessions.checked_at;
                        reconcile_live_sessions(
                            sessions, previous_sessions, sessions.checked_at);
                    } else {
                        sessions.total = previous_sessions.total;
                        sessions.speed_up = previous_sessions.speed_up;
                        sessions.speed_down = previous_sessions.speed_down;
                        sessions.protocols = std::move(previous_sessions.protocols);
                        sessions.entries = std::move(previous_sessions.entries);
                    }
                    latest.live_sessions = std::move(sessions);
                } else {
                    latest.live_sessions = std::move(previous_sessions);
                }
                if (sampled_neighbors) {
                    auto neighbors = std::move(*sampled_neighbors);
                    neighbors.last_success_at = previous_neighbors.last_success_at;
                    if (neighbors.state == "ready") {
                        neighbors.last_success_at = neighbors.checked_at;
                    } else {
                        neighbors.hosts_total = previous_neighbors.hosts_total;
                        neighbors.active_today = previous_neighbors.active_today;
                        neighbors.active_week = previous_neighbors.active_week;
                        neighbors.tagged_hosts = previous_neighbors.tagged_hosts;
                        neighbors.observations = previous_neighbors.observations;
                        neighbors.bytes_up = previous_neighbors.bytes_up;
                        neighbors.bytes_down = previous_neighbors.bytes_down;
                    }
                    latest.neighbor_metrics = std::move(neighbors);
                } else {
                    latest.neighbor_metrics = std::move(previous_neighbors);
                }
                if (sampled_interfaces) {
                    auto interfaces = std::move(*sampled_interfaces);
                    interfaces.last_success_at = previous_interfaces.last_success_at;
                    const bool successful = interfaces.state == "ready" ||
                                            interfaces.state == "degraded";
                    const bool monotonic_sample =
                        previous_interfaces.last_success_at.time_since_epoch().count() == 0 ||
                        interfaces.sampled_at >= previous_interfaces.last_success_at;
                    if (successful && monotonic_sample) {
                        interfaces.last_success_at = interfaces.sampled_at;
                    } else {
                        if (successful) {
                            interfaces.state = "unavailable";
                            interfaces.detail =
                                "Smithproxy interface sample predates the last accepted sample";
                        }
                        interfaces.generation = previous_interfaces.generation;
                        interfaces.synchronization_running = previous_interfaces.synchronization_running;
                        interfaces.synchronization_attempts = previous_interfaces.synchronization_attempts;
                        interfaces.synchronization_successes = previous_interfaces.synchronization_successes;
                        interfaces.synchronization_errors = previous_interfaces.synchronization_errors;
                        interfaces.event_datagrams = previous_interfaces.event_datagrams;
                        interfaces.changed_event_datagrams = previous_interfaces.changed_event_datagrams;
                        interfaces.interfaces = previous_interfaces.interfaces;
                        interfaces.addresses = previous_interfaces.addresses;
                        interfaces.ipv4_addresses = previous_interfaces.ipv4_addresses;
                        interfaces.ipv6_addresses = previous_interfaces.ipv6_addresses;
                    }
                    latest.interface_metrics = std::move(interfaces);
                } else {
                    latest.interface_metrics = std::move(previous_interfaces);
                }
                if (sampled_config) {
                    auto config = std::move(*sampled_config);
                    if (config.observation_started_at <= minimum_config_observation_) {
                        latest.config_snapshot = std::move(previous_config);
                    } else {
                        config.last_success_at = previous_config.last_success_at;
                        if (config.state == "ready") {
                            config.last_success_at = config.checked_at;
                        } else {
                            config.policies = std::move(previous_config.policies);
                            config.addresses = std::move(previous_config.addresses);
                            config.ports = std::move(previous_config.ports);
                            config.protocols = std::move(previous_config.protocols);
                            config.profiles = std::move(previous_config.profiles);
                            config.settings = std::move(previous_config.settings);
                            config.captures = std::move(previous_config.captures);
                            config.security_assets = std::move(previous_config.security_assets);
                        }
                        latest.config_snapshot = std::move(config);
                    }
                } else {
                    latest.config_snapshot = std::move(previous_config);
                }
                if (sampled_transaction_capabilities) {
                    latest.transaction_capabilities = std::move(*sampled_transaction_capabilities);
                } else {
                    latest.transaction_capabilities = std::move(previous_transaction_capabilities);
                }
            } else {
                previous_metrics.state = "unavailable";
                previous_metrics.detail = "Smithproxy runtime metrics are unavailable while the API probe is not ready";
                previous_metrics.checked_at = latest.checked_at;
                previous_metrics.history.push_back({
                    previous_metrics.state, previous_metrics.checked_at,
                    previous_metrics.sessions_active, previous_metrics.bytes_up, previous_metrics.bytes_down,
                });
                if (previous_metrics.history.size() > 60U) previous_metrics.history.erase(previous_metrics.history.begin());
                latest.runtime_metrics = std::move(previous_metrics);
                previous_tls_cache.state = "unavailable";
                previous_tls_cache.detail = "Smithproxy TLS cache is unavailable while the API probe is not ready";
                previous_tls_cache.checked_at = latest.checked_at;
                latest.tls_cache_metrics = std::move(previous_tls_cache);
                previous_sessions.state = "unavailable";
                previous_sessions.detail = "Smithproxy session activity is unavailable while the API probe is not ready";
                previous_sessions.checked_at = latest.checked_at;
                latest.live_sessions = std::move(previous_sessions);
                previous_neighbors.state = "unavailable";
                previous_neighbors.detail = "Smithproxy neighborhood is unavailable while the API probe is not ready";
                previous_neighbors.checked_at = latest.checked_at;
                latest.neighbor_metrics = std::move(previous_neighbors);
                previous_interfaces.state = "unavailable";
                previous_interfaces.detail =
                    "Smithproxy interface monitoring is unavailable while the API probe is not ready";
                previous_interfaces.checked_at = latest.checked_at;
                latest.interface_metrics = std::move(previous_interfaces);
                if (config_enabled_) {
                    previous_config.state = "unavailable";
                    previous_config.detail = "Smithproxy configuration is unavailable while the API probe is not ready";
                    previous_config.checked_at = latest.checked_at;
                }
                latest.config_snapshot = std::move(previous_config);
                if (config_enabled_) {
                    previous_transaction_capabilities.state = "unavailable";
                    previous_transaction_capabilities.detail =
                        "Transaction discovery is unavailable while the Smithproxy API is not ready";
                    previous_transaction_capabilities.checked_at = latest.checked_at;
                }
                latest.transaction_capabilities = std::move(previous_transaction_capabilities);
            }
            latest.history.push_back({
                latest.state, latest.checked_at, latest.latency_ms, latest.total_probes,
            });
            if (latest.history.size() > 60U) latest.history.erase(latest.history.begin());
            status_ = std::move(latest);
            const bool diagnostic_changed = status_.state != previous_state ||
                status_.detail != previous_detail;
            authentication_failed = diagnostic_changed && status_.state == "unauthorized";
            authentication_restored = diagnostic_changed && previous_state == "unauthorized" &&
                status_.state == "ready";
            if(authentication_failed) authentication_detail = status_.detail;
        }
        if(authentication_failed) {
            write_log(LogLevel::Error,
                "Backend-to-Core authentication failed: " + authentication_detail);
        } else if(authentication_restored) {
            write_log(LogLevel::Info, "Backend-to-Core authentication restored");
        }
        std::unique_lock lock(wakeup_mutex_);
        wakeup_.wait_for(lock, stop_token, std::chrono::seconds(5), [this] {
            return config_refresh_requested_.load(std::memory_order_acquire);
        });
    }
}

SmithproxyStatus SmithproxyMonitor::ping() const {
    const auto started_at = std::chrono::steady_clock::now();
    if(!config_->api_credential || !config_->api_credential->loaded()) {
        return probe_result(
            "unauthorized",
            "Smithproxy management runtime credential is unavailable; check GUI logs",
            started_at);
    }
    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if (!curl) return probe_result("error", "Cannot initialize the Smithproxy HTTP client", started_at);

    const std::string endpoint = config_->api_url + "/api/gui/health";
    std::unique_ptr<curl_slist, HeaderCleanup> headers;
    headers.reset(curl_slist_append(
        nullptr, ("X-API-Key: " + runtime_api_key(*config_)).c_str()));
    if (!headers) return probe_result("error", "Cannot prepare Smithproxy authentication", started_at);

    configure_request(curl.get(), *config_, endpoint, headers.get());
    ResponseBuffer health{.limit = 16384U, .body = {}, .exceeded = false};
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &health);

    const auto result = curl_easy_perform(curl.get());
    if (result != CURLE_OK) {
        return probe_result("unreachable", curl_easy_strerror(result), started_at);
    }
    long status_code{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
    if (status_code == 200L) {
        // An absent health hint must never clear a mismatch learned from state.
        const auto document = nlohmann::json::parse(health.body, nullptr, false);
        if (document.is_object() && document.contains("schema_epoch")) {
            const auto& epoch = document["schema_epoch"];
            const bool valid = epoch.is_number_unsigned() && epoch <= std::numeric_limits<unsigned>::max();
            core_epoch_ = valid ? epoch.get<unsigned>() : 0U;
        }
        return probe_result(
            "ready",
            "Smithproxy management check succeeded; protected configuration access is reported separately",
            started_at);
    }
    if (status_code == 401L || status_code == 403L) {
        return probe_result(
            "unauthorized",
            "Smithproxy management check returned HTTP " + std::to_string(status_code),
            started_at);
    }
    return probe_result("error", "Smithproxy API returned HTTP " + std::to_string(status_code), started_at);
}

RuntimeMetrics SmithproxyMonitor::fetch_runtime_metrics() const {
    RuntimeMetrics metrics;
    metrics.state = "unavailable";
    metrics.checked_at = std::chrono::system_clock::now();

    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if (!curl) {
        metrics.detail = "Cannot initialize the Smithproxy metrics client";
        return metrics;
    }
    std::unique_ptr<curl_slist, HeaderCleanup> headers;
    headers.reset(current_administrator_headers(*config_));
    if (!headers) {
        metrics.detail = "Cannot prepare Smithproxy metrics authentication";
        return metrics;
    }

    const std::string endpoint = config_->api_url + "/api/diag/proxy/listener/stats";
    ResponseBuffer response;
    configure_request(curl.get(), *config_, endpoint, headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto result = curl_easy_perform(curl.get());
    metrics.checked_at = std::chrono::system_clock::now();
    if (response.exceeded) {
        metrics.detail = "Smithproxy listener metrics exceeded the response limit";
        return metrics;
    }
    if (result != CURLE_OK) {
        metrics.detail = std::string("Cannot retrieve Smithproxy listener metrics: ") + curl_easy_strerror(result);
        return metrics;
    }
    long status_code{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
    if (status_code != 200L) {
        metrics.detail = "Smithproxy listener metrics returned HTTP " + std::to_string(status_code);
        return metrics;
    }
    auto parsed = parse_listener_metrics(response.body);
    if (!parsed.metrics) {
        metrics.detail = std::move(parsed.error);
        return metrics;
    }
    parsed.metrics->checked_at = metrics.checked_at;
    return std::move(*parsed.metrics);
}

TlsCacheMetrics SmithproxyMonitor::fetch_tls_cache_metrics() const {
    TlsCacheMetrics metrics;
    metrics.state = "unavailable";
    metrics.checked_at = std::chrono::system_clock::now();

    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if (!curl) {
        metrics.detail = "Cannot initialize the Smithproxy TLS cache client";
        return metrics;
    }
    std::unique_ptr<curl_slist, HeaderCleanup> headers;
    headers.reset(current_administrator_headers(*config_));
    if (!headers) {
        metrics.detail = "Cannot prepare Smithproxy TLS cache authentication";
        return metrics;
    }

    const std::string endpoint = config_->api_url + "/api/diag/ssl/cache/stats";
    ResponseBuffer response;
    configure_request(curl.get(), *config_, endpoint, headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto result = curl_easy_perform(curl.get());
    metrics.checked_at = std::chrono::system_clock::now();
    if (response.exceeded) {
        metrics.detail = "Smithproxy TLS cache metrics exceeded the response limit";
        return metrics;
    }
    if (result != CURLE_OK) {
        metrics.detail = std::string("Cannot retrieve Smithproxy TLS cache metrics: ") +
                         curl_easy_strerror(result);
        return metrics;
    }
    long status_code{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
    if (status_code != 200L) {
        metrics.detail = "Smithproxy TLS cache metrics returned HTTP " + std::to_string(status_code);
        return metrics;
    }
    auto parsed = parse_tls_cache_metrics(response.body);
    if (!parsed.metrics) {
        metrics.detail = std::move(parsed.error);
        return metrics;
    }
    parsed.metrics->checked_at = metrics.checked_at;
    return std::move(*parsed.metrics);
}

NeighborMetrics SmithproxyMonitor::fetch_neighbor_metrics() const {
    NeighborMetrics metrics;
    metrics.state = "unavailable";
    metrics.checked_at = std::chrono::system_clock::now();

    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if (!curl) {
        metrics.detail = "Cannot initialize the Smithproxy neighborhood client";
        return metrics;
    }
    std::unique_ptr<curl_slist, HeaderCleanup> headers;
    headers.reset(current_administrator_headers(*config_));
    if (!headers) {
        metrics.detail = "Cannot prepare Smithproxy neighborhood authentication";
        return metrics;
    }

    const std::string endpoint = config_->api_url + "/api/diag/proxy/neighbor/list?max_days=30";
    ResponseBuffer response{
        .limit = 2U * 1024U * 1024U,
        .body = {},
        .exceeded = false,
    };
    configure_request(curl.get(), *config_, endpoint, headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto result = curl_easy_perform(curl.get());
    metrics.checked_at = std::chrono::system_clock::now();
    if (response.exceeded) {
        metrics.detail = "Smithproxy neighborhood exceeded the response limit";
        return metrics;
    }
    if (result != CURLE_OK) {
        metrics.detail = std::string("Cannot retrieve Smithproxy neighborhood: ") +
                         curl_easy_strerror(result);
        return metrics;
    }
    long status_code{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
    if (status_code != 200L) {
        metrics.detail = "Smithproxy neighborhood returned HTTP " + std::to_string(status_code);
        return metrics;
    }
    auto parsed = parse_neighbor_metrics(response.body);
    if (!parsed.metrics) {
        metrics.detail = std::move(parsed.error);
        return metrics;
    }
    parsed.metrics->checked_at = metrics.checked_at;
    return std::move(*parsed.metrics);
}

InterfaceMetrics SmithproxyMonitor::fetch_interface_metrics() const {
    InterfaceMetrics metrics;
    metrics.state = "unavailable";
    metrics.detail = "Smithproxy interface monitoring is unavailable";
    metrics.checked_at = std::chrono::system_clock::now();

    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if (!curl) {
        metrics.detail = "Cannot initialize the Smithproxy interface client";
        return metrics;
    }
    std::unique_ptr<curl_slist, HeaderCleanup> headers;
    headers.reset(current_administrator_headers(*config_));
    if (!headers) {
        metrics.detail = "Cannot prepare Smithproxy interface authentication";
        return metrics;
    }

    const std::string endpoint = config_->api_url + "/api/diag/network/interfaces";
    ResponseBuffer response{
        // The diagnostic response contains the detailed interface inventory in
        // addition to the summary consumed here, so allow realistic host sizes.
        .limit = 256U * 1024U,
        .body = {},
        .exceeded = false,
    };
    configure_request(curl.get(), *config_, endpoint, headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto result = curl_easy_perform(curl.get());
    metrics.checked_at = std::chrono::system_clock::now();
    if (response.exceeded) {
        metrics.detail = "Smithproxy interface summary exceeded the response limit";
        return metrics;
    }
    if (result != CURLE_OK) {
        metrics.detail = std::string("Cannot retrieve Smithproxy interface summary: ") +
                         curl_easy_strerror(result);
        return metrics;
    }
    long status_code{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
    if (status_code == 404L) {
        metrics.state = "not-advertised";
        metrics.detail = "Smithproxy does not advertise interface monitoring";
        return metrics;
    }
    if (status_code != 200L) {
        metrics.detail = "Smithproxy interface summary returned HTTP " +
                         std::to_string(status_code);
        return metrics;
    }
    auto parsed = parse_interface_metrics(response.body);
    if (!parsed.metrics) {
        metrics.detail = std::move(parsed.error);
        return metrics;
    }
    const auto maximum_sample_time = metrics.checked_at + std::chrono::minutes(5);
    if (parsed.metrics->sampled_at > maximum_sample_time) {
        metrics.detail = "Smithproxy interface sample is too far in the future";
        return metrics;
    }
    parsed.metrics->checked_at = metrics.checked_at;
    return std::move(*parsed.metrics);
}

LiveSessions SmithproxyMonitor::fetch_live_sessions() const {
    LiveSessions sessions;
    sessions.state = "unavailable";
    sessions.checked_at = std::chrono::system_clock::now();

    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if (!curl) {
        sessions.detail = "Cannot initialize the Smithproxy session activity client";
        return sessions;
    }
    std::unique_ptr<curl_slist, HeaderCleanup> headers;
    headers.reset(current_administrator_headers(*config_));
    if (!headers) {
        sessions.detail = "Cannot prepare Smithproxy session activity authentication";
        return sessions;
    }

    const std::string endpoint = config_->api_url + "/api/diag/proxy/session/list";
    ResponseBuffer response;
    configure_request(curl.get(), *config_, endpoint, headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto result = curl_easy_perform(curl.get());
    sessions.checked_at = std::chrono::system_clock::now();
    if (response.exceeded) {
        sessions.detail = "Smithproxy session activity exceeded the response limit";
        return sessions;
    }
    if (result != CURLE_OK) {
        sessions.detail = std::string("Cannot retrieve Smithproxy session activity: ") +
                          curl_easy_strerror(result);
        return sessions;
    }
    long status_code{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
    if (status_code != 200L) {
        sessions.detail = "Smithproxy session activity returned HTTP " + std::to_string(status_code);
        return sessions;
    }
    auto parsed = parse_live_sessions(response.body);
    if (!parsed.snapshot) {
        sessions.detail = std::move(parsed.error);
        return sessions;
    }
    parsed.snapshot->checked_at = sessions.checked_at;
    return std::move(*parsed.snapshot);
}

TransactionCapabilities SmithproxyMonitor::fetch_transaction_capabilities() const {
    TransactionCapabilities capabilities{
        .state = "unavailable",
        .detail = "Smithproxy transaction capability discovery is unavailable",
        .checked_at = std::chrono::system_clock::now(),
        .maximum_operations = 0U,
        .maximum_request_bytes = 0U,
        .operations = {},
        .collections = {},
    };
    std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
    if (!curl) return capabilities;

    std::unique_ptr<curl_slist, HeaderCleanup> headers;
    headers.reset(current_administrator_headers(*config_));
    if (!headers) return capabilities;

    const std::string endpoint = config_->api_url + "/api/config/v2/capabilities";
    ResponseBuffer response;
    configure_request(curl.get(), *config_, endpoint, headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    const auto result = curl_easy_perform(curl.get());
    capabilities.checked_at = std::chrono::system_clock::now();
    if (response.exceeded) {
        capabilities.state = "incompatible";
        capabilities.detail = "Smithproxy transaction capabilities exceeded the response limit";
        return capabilities;
    }
    if (result != CURLE_OK) return capabilities;

    long status_code{};
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
    if (status_code == 404L) {
        // The current transaction API is advertised by the atomic state
        // endpoint. Probe it only when the legacy capability document is not
        // present, so older reviewed deployments retain their exact contract.
        ResponseBuffer state_response{
            .limit = 2U * 1024U * 1024U,
            .body = {},
            .exceeded = false,
        };
        std::unique_ptr<CURL, CurlCleanup> state_curl(curl_easy_init());
        if (!state_curl) return capabilities;
        configure_request(
            state_curl.get(), *config_, config_->api_url + "/api/config/state", headers.get());
        curl_easy_setopt(state_curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
        curl_easy_setopt(state_curl.get(), CURLOPT_WRITEDATA, &state_response);
        const auto state_result = curl_easy_perform(state_curl.get());
        long state_status{};
        curl_easy_getinfo(state_curl.get(), CURLINFO_RESPONSE_CODE, &state_status);
        const auto state_document = nlohmann::json::parse(state_response.body, nullptr, false);
        if (state_result != CURLE_OK || state_status != 200L || state_response.exceeded ||
            !parse_config_state(state_response.body).snapshot || state_document.is_discarded() ||
            !state_document.is_object()) {
            capabilities.state = "not-advertised";
            capabilities.detail = "Smithproxy does not advertise atomic configuration transactions";
            return capabilities;
        }
        capabilities.state = "ready";
        capabilities.detail = "Smithproxy exposes begin, prepare, and commit transactions";
        capabilities.maximum_operations = 4096U;
        capabilities.maximum_request_bytes = 1024U * 1024U;
        capabilities.operations = {"set", "create", "delete", "move"};
        capabilities.collections = {
            {"address_objects", false, false, "builtin:v2"},
            {"port_objects", false, false, "builtin:v2"},
            {"proto_objects", false, false, "builtin:v2"},
            {"routing", false, false, "builtin:v2"},
            {"tls_profiles", false, false, "builtin:v2"},
            {"content_profiles", false, false, "builtin:v2"},
            {"ssh_profiles", false, false, "builtin:v2"},
            {"script_profiles", false, false, "builtin:v2"},
            {"auth_profiles", false, false, "builtin:v2"},
            {"detection_profiles", false, false, "builtin:v2"},
            {"alg_dns_profiles", false, false, "builtin:v2"},
            {"tls_ca", false, false, "builtin:v2"},
            {"policy", true, false, "builtin:v2"},
            {"content_profiles.content_rules", true, true, "builtin:v2"},
            {"starttls_signatures", true, false, "builtin:v2"},
            {"detection_signatures", true, false, "builtin:v2"},
            {"starttls_signatures.flow", true, true, "builtin:v2"},
            {"detection_signatures.flow", true, true, "builtin:v2"},
            {"settings.interfaces", true, false, "builtin:v2"},
        };
        if (state_document.contains("capabilities")) {
            const auto& advertised = state_document["capabilities"];
            if (!advertised.is_object() || !advertised.contains("explicit_save") ||
                !advertised["explicit_save"].is_boolean()) {
                capabilities.state = "incompatible";
                capabilities.detail = "Smithproxy returned invalid configuration capabilities";
                capabilities.collections.clear();
                return capabilities;
            }
            capabilities.explicit_save = advertised["explicit_save"].get<bool>();
        }
        capabilities.wire_version = 2U;
        return capabilities;
    }
    if (status_code != 200L) return capabilities;

    return parse_transaction_capabilities(response.body, reviewed_transaction_schemas_);
}

ConfigSnapshot SmithproxyMonitor::fetch_config_snapshot() const {
    ConfigSnapshot snapshot;
    snapshot.state = "unavailable";
    snapshot.observation_started_at = std::chrono::steady_clock::now();
    snapshot.checked_at = std::chrono::system_clock::now();

    // New Smithproxy versions expose one revision-consistent configuration
    // document. Prefer it over the legacy fan-out of section requests.
    {
        std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
        if (curl) {
            auto* raw_headers = current_administrator_headers(*config_);
            if (raw_headers) {
                auto* updated_headers = curl_slist_append(raw_headers, "Accept: application/json");
                if (updated_headers) {
                    std::unique_ptr<curl_slist, HeaderCleanup> headers(updated_headers);
                    ResponseBuffer response{
                        .limit = 2U * 1024U * 1024U,
                        .body = {},
                        .exceeded = false,
                    };
                    configure_request(
                        curl.get(), *config_, config_->api_url + "/api/config/state", headers.get());
                    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
                    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
                    const auto result = curl_easy_perform(curl.get());
                    long status_code{};
                    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
                    if (result == CURLE_OK && status_code == 200L && !response.exceeded) {
                        EngineSchema observed;
                        auto parsed = parse_config_state(response.body, &observed);
                        if (observed.epoch != EngineSchema::supported_epoch) core_epoch_ = observed.epoch;
                        if (!parsed.snapshot) {
                            snapshot.detail = std::move(parsed.error);
                            return snapshot;
                        }
                        config_state_support_ = ConfigStateSupport::available;
                        parsed.snapshot->checked_at = std::chrono::system_clock::now();
                        parsed.snapshot->observation_started_at = snapshot.observation_started_at;
                        return std::move(*parsed.snapshot);
                    }
                    if (status_code != 404L) {
                        if (response.exceeded) {
                            snapshot.detail = "Smithproxy configuration state exceeded the response limit";
                        } else if (result != CURLE_OK) {
                            snapshot.detail = std::string("Cannot retrieve Smithproxy configuration state: ") +
                                curl_easy_strerror(result);
                        } else {
                            snapshot.detail = "Smithproxy configuration state returned HTTP " +
                                std::to_string(status_code);
                        }
                        return snapshot;
                    }
                    config_state_support_ = ConfigStateSupport::unavailable;
                } else {
                    curl_slist_free_all(raw_headers);
                }
            }
        }
    }

    struct RevisionResponse {
        bool advertised{};
        std::optional<std::string> revision;
        std::string error;
    };
    const auto fetch_revision = [this]() -> RevisionResponse {
        std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
        if (!curl) return {};
        auto* raw_headers = current_administrator_headers(*config_);
        if (!raw_headers) return {};
        auto* updated_headers = curl_slist_append(raw_headers, "Accept: application/json");
        if (!updated_headers) {
            curl_slist_free_all(raw_headers);
            return {};
        }
        std::unique_ptr<curl_slist, HeaderCleanup> headers(updated_headers);
        ResponseBuffer response{
            .limit = 4096U,
            .body = {},
            .exceeded = false,
        };
        configure_request(
            curl.get(), *config_, config_->api_url + "/api/config/v2/revision", headers.get());
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
        const auto result = curl_easy_perform(curl.get());
        if (response.exceeded) {
            return {true, std::nullopt,
                    "Smithproxy configuration revision response exceeded the limit"};
        }
        if (result != CURLE_OK) return {};
        long status_code{};
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
        if (status_code == 404L) return {};
        if (status_code != 200L) {
            return {true, std::nullopt,
                    "Smithproxy configuration revision endpoint is unavailable"};
        }
        auto parsed = parse_config_revision(response.body);
        return {true, std::move(parsed.revision), std::move(parsed.error)};
    };

    const auto initial_revision = fetch_revision();
    if (initial_revision.advertised && !initial_revision.revision) {
        snapshot.detail = initial_revision.error;
        return snapshot;
    }

    struct SectionResponse {
        std::optional<std::string> body;
        std::string error;
    };
    const auto fetch_section = [this](const std::string& section) -> SectionResponse {
        const std::string endpoint = config_->api_url + "/api/config/uni/get";
        const std::string request = "{\"params\":{\"section\":\"" + section + "\",\"name\":\"\"}}";
        std::optional<std::string> rejected_auth_token;
        for (unsigned attempt = 0U; attempt < 2U; ++attempt) {
            const auto session_result = upstream_session(rejected_auth_token);
            if (!session_result.session) {
                return {std::nullopt, session_result.error};
            }
            const auto& session = *session_result.session;
            std::unique_ptr<CURL, CurlCleanup> curl(curl_easy_init());
            if (!curl) {
                return {std::nullopt, "Cannot initialize the Smithproxy configuration client"};
            }
            auto* raw_headers = append_session_headers(
                nullptr, *config_, session.access_token);
            if (!raw_headers) {
                return {std::nullopt, "Cannot prepare Smithproxy configuration authentication"};
            }
            std::unique_ptr<curl_slist, HeaderCleanup> headers(raw_headers);
            ResponseBuffer response{
                .limit = 2U * 1024U * 1024U,
                .body = {},
                .exceeded = false,
            };
            configure_request(curl.get(), *config_, endpoint, headers.get());
            curl_easy_setopt(curl.get(), CURLOPT_POST, 1L);
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.c_str());
            curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE, static_cast<long>(request.size()));
            curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, collect_body);
            curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
            const auto result = curl_easy_perform(curl.get());
            if (response.exceeded) {
                return {std::nullopt, "Smithproxy configuration exceeded the response limit"};
            }
            if (result != CURLE_OK) {
                return {std::nullopt, std::string("Cannot retrieve Smithproxy configuration: ") +
                                          curl_easy_strerror(result)};
            }
            long status_code{};
            curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status_code);
            if ((status_code == 401L || status_code == 403L) && attempt == 0U) {
                rejected_auth_token = session.access_token;
                continue;
            }
            if (status_code != 200L) {
                return {std::nullopt, "Smithproxy configuration returned HTTP " +
                                          std::to_string(status_code)};
            }
            return {std::move(response.body), {}};
        }
        return {std::nullopt, "Smithproxy configuration session was rejected"};
    };

    const std::array profile_categories{
        std::pair{"detection_profiles", "detection"},
        std::pair{"content_profiles", "content"},
        std::pair{"tls_profiles", "tls"},
        std::pair{"ssh_profiles", "ssh"},
        std::pair{"alg_dns_profiles", "dns"},
        std::pair{"script_profiles", "script"},
        std::pair{"auth_profiles", "authentication"},
        std::pair{"routing", "routing"},
    };
    constexpr std::array section_names{
        "policy", "address_objects", "port_objects", "proto_objects", "settings", "debug",
        "captures", "tls_ca", "starttls_signatures", "detection_signatures",
        "detection_profiles", "content_profiles", "tls_profiles", "ssh_profiles",
        "alg_dns_profiles", "script_profiles", "auth_profiles", "routing",
    };
    constexpr std::size_t maximum_parallel_requests = 4U;
    std::array<SectionResponse, section_names.size()> responses;
    std::array<std::future<void>, maximum_parallel_requests> workers;
    const auto delegated_authority = CoreManagementScope::current_authority();
    if(!delegated_authority) {
        snapshot.detail = "No Core management authority is active";
        return snapshot;
    }
    // Authority is thread-local, so each worker installs its own scope.
    // Workers write disjoint response slots. Read them only after all futures finish.
    for (std::size_t worker = 0; worker < workers.size(); ++worker) {
        workers[worker] = std::async(std::launch::async, [&, worker, delegated_authority] {
            const CoreManagementScope scope(*delegated_authority);
            for (std::size_t index = worker; index < section_names.size(); index += workers.size()) {
                responses[index] = fetch_section(section_names[index]);
            }
        });
    }
    for (auto& worker : workers) worker.get();
    snapshot.checked_at = std::chrono::system_clock::now();

    for (const auto& response : responses) {
        if (!response.body) {
            snapshot.detail = response.error;
            return snapshot;
        }
    }
    if (initial_revision.advertised) {
        const auto final_revision = fetch_revision();
        if (!final_revision.advertised || !final_revision.revision ||
            final_revision.revision != initial_revision.revision) {
            snapshot.detail = "Smithproxy configuration changed while the snapshot was collected";
            return snapshot;
        }
    }
    const auto& policies = responses[0];
    const auto& addresses = responses[1];
    const auto& ports = responses[2];
    const auto& protocols = responses[3];
    const auto& settings = responses[4];
    const auto& debug = responses[5];
    const auto& captures = responses[6];
    const auto& authorities = responses[7];
    const auto& starttls = responses[8];
    const auto& detection_signatures = responses[9];
    auto parsed = parse_config_snapshot(
        *policies.body, *addresses.body, *ports.body, *protocols.body);
    if (!parsed.snapshot) {
        snapshot.detail = std::move(parsed.error);
        return snapshot;
    }
    auto parsed_settings = parse_config_settings(*settings.body);
    if (!parsed_settings.settings) {
        snapshot.detail = std::move(parsed_settings.error);
        return snapshot;
    }
    parsed.snapshot->settings = std::move(parsed_settings.settings);
    auto parsed_debug = parse_config_debug(*debug.body);
    if (!parsed_debug.debug) {
        snapshot.detail = std::move(parsed_debug.error);
        return snapshot;
    }
    parsed.snapshot->debug = std::move(parsed_debug.debug);
    auto parsed_captures = parse_config_captures(*captures.body);
    if (!parsed_captures.captures) {
        snapshot.detail = std::move(parsed_captures.error);
        return snapshot;
    }
    parsed.snapshot->captures = std::move(parsed_captures.captures);
    parsed.snapshot->captures_present = true;
    auto parsed_security_assets = parse_config_security_assets(
        *authorities.body, *starttls.body, *detection_signatures.body);
    if (!parsed_security_assets.security_assets) {
        snapshot.detail = std::move(parsed_security_assets.error);
        return snapshot;
    }
    parsed.snapshot->security_assets = std::move(parsed_security_assets.security_assets);
    parsed.snapshot->present_collections = {
        "policy", "address_objects", "port_objects", "proto_objects",
        "detection_profiles", "content_profiles", "tls_ca", "tls_profiles",
        "ssh_profiles", "alg_dns_profiles", "routing", "starttls_signatures",
        "detection_signatures", "script_profiles", "auth_profiles",
    };
    for (std::size_t index = 0; index < profile_categories.size(); ++index) {
        const auto& response = responses[index + 10U];
        const auto& [section, type] = profile_categories[index];
        auto profiles = parse_config_profiles(*response.body, section, type);
        if (!profiles.profiles) {
            snapshot.detail = std::move(profiles.error);
            return snapshot;
        }
        parsed.snapshot->profiles.insert(
            parsed.snapshot->profiles.end(),
            std::make_move_iterator(profiles.profiles->begin()),
            std::make_move_iterator(profiles.profiles->end()));
    }
    finalize_private_profile_references(parsed.snapshot->profiles);
    parsed.snapshot->checked_at = snapshot.checked_at;
    parsed.snapshot->observation_started_at = snapshot.observation_started_at;
    parsed.snapshot->revision = initial_revision.revision;
    return std::move(*parsed.snapshot);
}

} // namespace smithproxy::gui
