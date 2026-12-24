#include "reporting_history.hpp"

#ifdef GUI_HAVE_SQLITE
#include <sqlite3.h>
#include <openssl/sha.h>
#include <fcntl.h>
#include <pwd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <condition_variable>
#include <cerrno>
#include <memory>
#endif

namespace smithproxy::gui {

std::vector<TrafficPoint> ReportingHistory::day() const {
    std::scoped_lock lock(mutex_);
    return day_;
}

#ifdef GUI_HAVE_SQLITE
namespace {
using namespace std::chrono;
using Path = std::filesystem::path;
constexpr auto interval = duration_cast<milliseconds>(5min).count();
constexpr auto max_counter = 9007199254740991LL; // JavaScript safe integer.

auto millis(system_clock::time_point time) {
    return duration_cast<milliseconds>(time.time_since_epoch()).count();
}

Path history_path(const AppConfig& config) {
    auto dir = config.history_dir;
    if (dir.empty()) {
        if (geteuid() == 0) dir = "/var/lib/smithproxy-gui";
        else {
            passwd user{};
            passwd* found = nullptr;
            std::array<char, 16384> buffer{};
            if (getpwuid_r(geteuid(), &user, buffer.data(), buffer.size(), &found) || !found) return {};
            dir = Path(user.pw_dir) / ".smithproxy-gui";
        }
    }
    if (!dir.is_absolute()) return {};

    // Different deployments can share a host and even the same loopback URL.
    const auto identity = config.smithproxy->api_url + "\n" + config.smithproxy->ca_cert.string() +
        "\n" + config.base_path + "\n" + std::to_string(config.port) +
        "\n" + config.gui_config_path.value_or("").string();
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(identity.data()), identity.size(), digest);
    std::string name = "history-v1-";
    constexpr auto hex = "0123456789abcdef";
    for (auto byte : digest) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }
    return dir / (name + ".sqlite3");
}

struct Failure { int code; };
void check(int code) {
    if (code != SQLITE_OK) throw Failure{code};
}

struct File {
    explicit File(int descriptor) : fd(descriptor) {}
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    int fd;
    ~File() { if (fd >= 0) close(fd); }
};

void private_file(const Path& path) {
    File file{open(path.c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600)};
    struct stat info{};
    if (file.fd < 0 || fstat(file.fd, &info) || !S_ISREG(info.st_mode) ||
        info.st_nlink != 1 || info.st_uid != geteuid() || (info.st_mode & 0077)) {
        throw Failure{SQLITE_CANTOPEN};
    }
}

class Statement {
    sqlite3_stmt* statement_{};
public:
    Statement(sqlite3* db, const char* sql) {
        check(sqlite3_prepare_v2(db, sql, -1, &statement_, nullptr));
    }
    ~Statement() { sqlite3_finalize(statement_); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    void bind(int index, sqlite3_int64 value) { check(sqlite3_bind_int64(statement_, index, value)); }
    void bind(int index, const std::string& value) {
        check(sqlite3_bind_text(statement_, index, value.c_str(), -1, SQLITE_TRANSIENT));
    }
    bool next() {
        const auto result = sqlite3_step(statement_);
        if (result == SQLITE_ROW) return true;
        if (result != SQLITE_DONE) throw Failure{result};
        return false;
    }
    sqlite3_int64 number(int column) const { return sqlite3_column_int64(statement_, column); }
    std::string text(int column) const {
        const auto* value = sqlite3_column_text(statement_, column);
        return value ? reinterpret_cast<const char*>(value) : "";
    }
};

struct Snapshot {
    std::vector<TrafficPoint> traffic;
    std::vector<OperationalEventRecord> events;
};

Snapshot checkpoint(const Path& path, const RuntimeMetricsSample& sample, std::int64_t run,
                    const std::vector<OperationalEventRecord>& events, std::uint64_t saved) {
    private_file(path);
    sqlite3* db = nullptr;
    const auto result = sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> connection(db, sqlite3_close);
    check(result);
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 65536);
    check(sqlite3_exec(db,
        "PRAGMA trusted_schema=OFF; PRAGMA synchronous=NORMAL; BEGIN IMMEDIATE;"
        "CREATE TABLE IF NOT EXISTS traffic(slot INTEGER PRIMARY KEY,ms INTEGER,run INTEGER,"
        "sessions INTEGER,up INTEGER,down INTEGER);"
        "CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,ms INTEGER,code TEXT);",
        nullptr, nullptr, nullptr));

    // This cache has a versioned filename. A different layout here cannot
    // be used by this writer. Busy and I/O failures still propagate unchanged.
    Statement layout(db, "SELECT (SELECT group_concat(name) FROM pragma_table_info('traffic')),"
                         "(SELECT group_concat(name) FROM pragma_table_info('events'))");
    const bool valid_layout = layout.next() && layout.text(0) == "slot,ms,run,sessions,up,down" &&
                              layout.text(1) == "seq,ms,code";
    if (!valid_layout) throw Failure{SQLITE_CORRUPT};

    if (!saved) {
        Statement integrity(db, "PRAGMA quick_check(1)");
        if (integrity.next() && integrity.text(0) != "ok") throw Failure{SQLITE_CORRUPT};
    }

    const auto now = millis(system_clock::now());
    const auto slot = now / interval;
    const auto time = millis(sample.checked_at);
    if (sample.state == "ready" && time > 0 && time <= now && time / interval > slot - 288) {
        // Preserve the first observation of each slot. Job activity and
        // shutdown must not move one endpoint of a previously reported rate.
        Statement put(db, "INSERT OR IGNORE INTO traffic VALUES(?,?,?,?,?,?)");
        put.bind(1, time / interval);
        put.bind(2, time);
        put.bind(3, run);
        put.bind(4, sample.sessions_active);
        put.bind(5, sample.bytes_up);
        put.bind(6, sample.bytes_down);
        put.next();
    }
    for (const auto& event : events) {
        if (event.source_revision <= saved) continue;
        Statement put(db, "INSERT OR IGNORE INTO events VALUES(?,?,?)");
        put.bind(1, event.source_revision);
        put.bind(2, millis(event.occurred_at));
        put.bind(3, event.code);
        put.next();
    }
    Statement prune(db, "DELETE FROM traffic WHERE slot<=? OR slot>?");
    prune.bind(1, slot - 288);
    prune.bind(2, slot);
    prune.next();
    check(sqlite3_exec(db, "DELETE FROM events WHERE seq NOT IN "
        "(SELECT seq FROM events ORDER BY seq DESC LIMIT 256); COMMIT;", nullptr, nullptr, nullptr));

    Snapshot snapshot;
    Statement rows(db, "SELECT slot,ms,run,sessions,up,down FROM traffic ORDER BY slot LIMIT 288");
    sqlite3_int64 previous_slot = -1, previous_run = -1;
    while (rows.next()) {
        const auto index = rows.number(0);
        const auto ms = rows.number(1);
        if (ms <= 0 || ms > now || ms / interval != index) continue;
        const auto sessions = static_cast<std::uint64_t>(rows.number(3));
        const auto up = static_cast<std::uint64_t>(rows.number(4));
        const auto down = static_cast<std::uint64_t>(rows.number(5));
        if (sessions > max_counter || up > max_counter || down > max_counter) continue;
        const bool adjacent = index == previous_slot + 1 && rows.number(2) == previous_run;
        snapshot.traffic.push_back({ms, sessions, up, down, adjacent});
        previous_slot = index;
        previous_run = rows.number(2);
    }
    if (!saved) {
        Statement prior(db, "SELECT seq,ms,code FROM events WHERE seq<? ORDER BY seq LIMIT 256");
        prior.bind(1, run);
        sqlite3_int64 last = 0;
        while (prior.next()) {
            const auto time_ms = prior.number(1);
            if (prior.number(0) <= 0 || time_ms <= 0 || time_ms < last || time_ms > now) continue;
            OperationalEventRecord event;
            event.source_revision = static_cast<std::uint64_t>(prior.number(0));
            event.occurred_at = system_clock::time_point(milliseconds(time_ms));
            event.code = prior.text(2);
            snapshot.events.push_back(std::move(event));
            last = time_ms;
        }
    }
    return snapshot;
}

// Hold a separate lock across close/recreate. Never replace a locked database
// or treat read-only media, lack of space or a permissions error as corruption.
Snapshot synchronize(const Path& path, const RuntimeMetricsSample& sample, std::int64_t run,
                     const std::vector<OperationalEventRecord>& events, std::uint64_t saved) {
    const auto dir = path.parent_path();
    if (mkdir(dir.c_str(), 0700) && errno != EEXIST) throw Failure{SQLITE_CANTOPEN};
    struct stat info{};
    if (lstat(dir.c_str(), &info) || !S_ISDIR(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & 0077)) throw Failure{SQLITE_CANTOPEN};
    const auto lock_name = path.string() + ".lock";
    File lock{open(lock_name.c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600)};
    if (lock.fd < 0 || flock(lock.fd, LOCK_EX | LOCK_NB)) throw Failure{SQLITE_BUSY};
    try {
        return checkpoint(path, sample, run, events, saved);
    } catch (Failure failure) {
        const bool corrupt = failure.code == SQLITE_NOTADB || failure.code == SQLITE_CORRUPT;
        if (!corrupt) throw;
    }
    for (const auto* suffix : {"-journal", "-wal", "-shm", ""}) {
        if (unlink((path.string() + suffix).c_str()) && errno != ENOENT) throw Failure{SQLITE_IOERR};
    }
    return checkpoint(path, sample, run, events, 0);
}

} // namespace

void ReportingHistory::run(std::stop_token stop, const AppConfig& config, SmithproxyMonitor& monitor,
                           JobStore& jobs, OperationalEventStore& store) {
    const auto path = history_path(config);
    if (path.empty()) return;
    const auto generation = static_cast<std::int64_t>(store.initial_sequence());
    std::condition_variable_any wake;
    std::mutex timer;
    std::unique_lock wait(timer);
    std::uint64_t saved = 0;
    std::int64_t saved_slot = -1;
    auto maintenance = steady_clock::time_point{};
    auto retry = steady_clock::time_point{};
    bool restored = false;
    for (;;) {
        const bool finishing = stop.stop_requested();
        const auto status = monitor.reporting_snapshot();
        store.observe(status, jobs.snapshot());
        const auto events = store.snapshot();
        const auto latest = events.empty() ? 0U : events.back().source_revision;
        const auto& samples = status.runtime_metrics.history;
        const auto sample = samples.empty() ? RuntimeMetricsSample{} : samples.back();
        const auto slot = millis(sample.checked_at) / interval;
        const bool new_sample = sample.state == "ready" && slot != saved_slot;
        // Prune old samples even when Core is offline, and re-create a
        // missing database without waiting for another traffic observation.
        const auto now = steady_clock::now();
        const bool changed = latest > saved || new_sample || now >= maintenance;
        if (finishing || (changed && now >= retry)) {
            try {
                auto result = synchronize(path, sample, generation, events, saved);
                if (!restored) store.restore(result.events);
                restored = true;
                maintenance = now + 5min;
                saved = latest;
                if (new_sample) saved_slot = slot;
                std::scoped_lock lock(mutex_);
                day_.swap(result.traffic);
            } catch (...) {
                retry = steady_clock::now() + 30s;
            }
        }
        if (finishing) break;
        wake.wait_for(wait, stop, 2s, [] { return false; });
    }
}
#endif

ReportingHistory::ReportingHistory(const AppConfig& config, SmithproxyMonitor& monitor,
                                   JobStore& jobs, OperationalEventStore& store) noexcept {
#ifdef GUI_HAVE_SQLITE
    if (!config.smithproxy || config.history_dir == "off") return;
    try {
        worker_ = std::jthread([this, &config, &monitor, &jobs, &store](std::stop_token stop) {
            try {
                run(stop, config, monitor, jobs, store);
            } catch (...) {
                // Optional reporting must never terminate the administration process.
            }
        });
    } catch (...) {
        // Keep the live views even if the worker cannot be started.
    }
#else
    (void)config;
    (void)monitor;
    (void)jobs;
    (void)store;
#endif
}

} // namespace smithproxy::gui
