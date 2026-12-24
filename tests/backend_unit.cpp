#include "audit_store.hpp"
#include "admin_session.hpp"
#include "commit_coordinator.hpp"
#include "config.hpp"
#include "config_snapshot.hpp"
#include "draft_operation.hpp"
#include "draft_operation_json.hpp"
#include "draft_schema.hpp"
#include "draft_store.hpp"
#include "dns_lookup.hpp"
#include "json.hpp"
#include "job_store.hpp"
#include "interface_metrics.hpp"
#include "live_sessions.hpp"
#include "log.hpp"
#include "neighbor_metrics.hpp"
#include "operational_alerts.hpp"
#include "operational_event_store.hpp"
#include "path.hpp"
#include "runtime_metrics.hpp"
#include "revision.hpp"
#include "smithproxy_client.hpp"
#include "tls_metrics.hpp"
#include "transaction_capabilities.hpp"
#include "transaction_envelope.hpp"
#include "websocket.hpp"

#include <nlohmann/json.hpp>

#include <cassert>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <regex>
#include <string>
#include <utility>
#include <vector>

using namespace smithproxy::gui;

int main() {
    unsetenv("SMITHPROXY_API_URL");
    unsetenv("SMITHPROXY_API_KEY");
    unsetenv("SMITHPROXY_CA_CERT");
    unsetenv("SMITHPROXY_GUI_GATEWAY_SECRET");
    unsetenv("SMITHPROXY_GUI_GATEWAY_SECRET_PREVIOUS");
    unsetenv("SMITHPROXY_CLI_SOCKET");

    AdminSessionStore admin_sessions;
    const auto admin_session = admin_sessions.issue(
        "security-admin", std::string(32U, 'a'), 1000);
    assert(admin_session);
    assert(admin_session->token.size() == 64U);
    const auto authenticated_admin = admin_sessions.authenticate(admin_session->token, 1001);
    assert(authenticated_admin);
    assert(authenticated_admin->administrator == "security-admin");
    assert(authenticated_admin->upstream_access_token == std::string(32U, 'a'));

    assert(!admin_sessions.authenticate(std::string(64U, 'f'), 1001));
    assert(!admin_sessions.authenticate(admin_session->token,
                                        1000 + AdminSessionStore::ttl_seconds));
    assert(admin_sessions.size(1000 + AdminSessionStore::ttl_seconds) == 0U);
    const auto revoked_session = admin_sessions.issue(
        "operator", std::string(32U, 'c'), 2000);
    assert(revoked_session);
    admin_sessions.revoke(revoked_session->token);
    assert(!admin_sessions.authenticate(revoked_session->token, 2001));
    const auto first_peer_session = admin_sessions.issue(
        "peer", std::string(32U, 'e'), 3000);
    const auto second_peer_session = admin_sessions.issue(
        "peer", std::string(32U, '1'), 3000);
    const auto survivor_session = admin_sessions.issue(
        "survivor", std::string(32U, '3'), 3000);
    assert(first_peer_session && second_peer_session && survivor_session);
    admin_sessions.revoke_administrator("peer");
    assert(!admin_sessions.authenticate(first_peer_session->token, 3001));
    assert(!admin_sessions.authenticate(second_peer_session->token, 3001));
    const auto authenticated_survivor =
        admin_sessions.authenticate(survivor_session->token, 3001);
    assert(authenticated_survivor);
    assert(authenticated_survivor->administrator == "survivor");

    assert(websocket_accept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert(websocket_accept("not-a-websocket-key") == "");
    const std::string masked_text{"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", 11U};
    const auto decoded_text = decode_websocket_client_frame(masked_text, 64U);
    assert(decoded_text.state == WebSocketDecodeState::Frame);
    assert(decoded_text.frame.opcode == WebSocketOpcode::Text);
    assert(decoded_text.frame.payload == "Hello");
    assert(decoded_text.frame.consumed == masked_text.size());
    assert(decode_websocket_client_frame(masked_text.substr(0U, 8U), 64U).state ==
           WebSocketDecodeState::Incomplete);
    assert(decode_websocket_client_frame("\x81\x05Hello", 64U).state ==
           WebSocketDecodeState::ProtocolError);
    assert(decode_websocket_client_frame(masked_text, 4U).state ==
           WebSocketDecodeState::ProtocolError);
    assert(encode_websocket_server_frame(WebSocketOpcode::Text, "Hello") == "\x81\x05Hello");

    assert(normalize_dns_name("Example.COM.") == "example.com");
    assert(normalize_dns_name("internal-host") == "internal-host");
    assert(!normalize_dns_name(""));
    assert(!normalize_dns_name("bad..example"));
    assert(!normalize_dns_name("-bad.example"));
    assert(!normalize_dns_name("bad-.example"));
    assert(!normalize_dns_name("non-ascii-\xc3\xa9.example"));
    assert(!normalize_dns_name("192.0.2.1"));
    assert(!normalize_dns_name("2001:db8::1"));

    const std::string random_revision(32U, 'a');
    const std::string content_hash = "sha256:" + std::string(64U, 'b');
    assert(is_config_revision(random_revision));
    assert(is_config_revision(content_hash));
    assert(!is_config_revision(std::string(31U, 'a')));
    assert(!is_config_revision(std::string(32U, 'A')));
    assert(is_content_hash(content_hash));
    assert(!is_content_hash(random_revision));

    const auto log_line = format_log_line(
        LogLevel::Warning,
        "Configuration refresh delayed",
        std::chrono::system_clock::from_time_t(1'800'000'000));
    assert(std::regex_match(
        log_line,
        std::regex{
            R"(^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}[+-][0-9]{2}:[0-9]{2} WARNING Configuration refresh delayed$)"}));
    assert(normalize_base_path("/") == "/");
    assert(normalize_base_path("/ws001/smithproxy-gui/") == "/ws001/smithproxy-gui");
    assert(!normalize_base_path("ws001"));
    assert(!normalize_base_path("/ws001/../gui"));
    assert(!normalize_base_path("/ws001//gui"));

    DraftStore draft{"draft-test", "revision-7"};
    assert(draft.snapshot().version == 0U);
    assert(draft.snapshot().base_revision == "revision-7");
    assert(draft.upsert(0U, {"policy.[0].action", std::string("accept")}) ==
           DraftMutationResult::Applied);
    assert(draft.snapshot().changes.size() == 1U);
    assert(draft.upsert(0U, {"policy.[0].action", std::string("reject")}) ==
           DraftMutationResult::VersionConflict);
    assert(draft.upsert(1U, {"policy.[0].action", std::string("reject")}) ==
           DraftMutationResult::Applied);
    assert(draft.snapshot().changes.size() == 1U);
    assert(std::get<std::string>(draft.snapshot().changes.front().value) == "reject");
    assert(draft.upsert(2U, {"../unsafe", true}) == DraftMutationResult::InvalidPath);
    assert(draft.upsert(2U, {"settings.ratio", std::numeric_limits<double>::infinity()}) ==
           DraftMutationResult::InvalidValue);
    assert(draft.upsert_many(2U, {
        {"policy.[0].name", std::string("office")},
        {"policy.[0].disabled", false},
        {"policy.[0].dst", std::vector<std::string>{"internet", "backup"}},
        {"tls_profiles.[0].redirect_warning_ports", std::vector<std::int64_t>{443, 44443}},
    }) == DraftMutationResult::Applied);
    const auto batched = draft.snapshot();
    assert(batched.version == 3U);
    assert(batched.changes.size() == 5U);
    assert(std::get<std::vector<std::string>>(batched.changes[3].value) ==
           std::vector<std::string>({"internet", "backup"}));
    assert(std::get<std::vector<std::int64_t>>(batched.changes.back().value) ==
           std::vector<std::int64_t>({443, 44443}));
    assert(draft.upsert_many(3U, {
        {"policy.[0].name", std::string("changed")},
        {"policy.[0].name", std::string("duplicate")},
    }) == DraftMutationResult::InvalidPath);
    assert(draft.snapshot().version == 3U);
    assert(std::get<std::string>(draft.snapshot().changes[1].value) == "office");
    assert(draft.remove(3U, "settings.missing") == DraftMutationResult::Missing);
    assert(draft.remove(3U, "policy.[0].action") == DraftMutationResult::Applied);
    assert(draft.snapshot().changes.size() == 4U);
    assert(draft.clear(4U) == DraftMutationResult::Applied);
    assert(draft.snapshot().version == 5U);

    DraftStore grouped_removal{"grouped-removal"};
    assert(grouped_removal.upsert_many(0U, {
        {"policy.[0].name", std::string("office")},
        {"policy.[0].action", std::string("accept")},
        {"settings.policy_fail_open", true},
    }) == DraftMutationResult::Applied);
    assert(grouped_removal.remove_many(0U, {
        "policy.[0].name", "policy.[0].action",
    }) == DraftMutationResult::VersionConflict);
    assert(grouped_removal.remove_many(1U, {
        "policy.[0].name", "policy.[0].name",
    }) == DraftMutationResult::InvalidPath);
    assert(grouped_removal.remove_many(1U, {
        "policy.[0].name", "policy.[0].missing",
    }) == DraftMutationResult::Missing);
    assert(grouped_removal.snapshot().changes.size() == 3U);
    assert(grouped_removal.remove_many(1U, {
        "policy.[0].name", "policy.[0].action",
    }) == DraftMutationResult::Applied);
    assert(grouped_removal.snapshot().version == 2U);
    assert(grouped_removal.snapshot().changes.size() == 1U);

    DraftStore structural_store{"structural-store"};
    const DraftCreateOperation create_address{
        .local_id = "create-address-1",
        .collection = "address_objects",
        .client_id = "new-office-network",
        .parent_id = std::nullopt,
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {
            {"name", std::string("office-net")},
            {"type", std::string("cidr")},
            {"value", std::string("192.0.2.0/24")},
        },
    };
    const auto parsed_create = parse_draft_structural_operation(nlohmann::json{
        {"op", "create"}, {"local_id", "create-address-1"},
        {"collection", "address_objects"}, {"client_id", "new-office-network"},
        {"position", {{"last", true}}},
        {"fields", {{"name", "office-net"}, {"type", "cidr"},
                    {"value", "192.0.2.0/24"}}},
    });
    assert(parsed_create);
    assert(std::get<DraftCreateOperation>(*parsed_create).fields == create_address.fields);
    auto non_ascii_local_id = create_address;
    non_ascii_local_id.local_id = "create-address-á";
    assert(!valid_draft_structural_operation(non_ascii_local_id));
    auto non_ascii_client_id = create_address;
    non_ascii_client_id.client_id = "new-office-ť";
    assert(!valid_draft_structural_operation(non_ascii_client_id));
    assert(!valid_draft_structural_operation(DraftDeleteOperation{
        .local_id = "delete-address-1",
        .collection = "address_objects",
        .entity_id = "cfg:address:kancelář",
    }));
    assert(!draft_structural_field_path("address_objects", "náme"));
    const auto parsed_auth_create = parse_draft_structural_operation(nlohmann::json{
        {"op", "create"}, {"local_id", "create-auth-1"},
        {"collection", "auth_profiles"}, {"client_id", "new-auth-profile"},
        {"position", {{"last", true}}},
        {"fields", {
            {"name", "branch-auth"}, {"authenticate", true}, {"resolve", false},
            {"identities", nlohmann::json::array({{
                {"name", "branch_user"}, {"detection_profile", "branch-detect"},
                {"alg_dns_profile", "branch-dns"},
            }})},
        }},
    });
    assert(parsed_auth_create);
    assert(valid_draft_structural_operation(*parsed_auth_create));
    const DraftCreateOperation create_policy{
        .local_id = "create-policy-1",
        .collection = "policy",
        .client_id = "create-policy-1",
        .parent_id = std::nullopt,
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {
            {"name", std::string("branch-policy")}, {"src", std::vector<std::string>{"branch-net"}},
            {"dst", std::vector<std::string>{"internet"}},
            {"sport", std::vector<std::string>{}}, {"dport", std::vector<std::string>{}},
            {"proto", std::string("tcp")}, {"action", std::string("accept")},
            {"disabled", false},
        },
    };
    const DraftCreateOperation create_address_dependency{
        .local_id = "create-address-dependency-1",
        .collection = "address_objects",
        .client_id = "create-address-dependency-1",
        .parent_id = std::nullopt,
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {
            {"name", std::string("branch-net")}, {"type", std::string("cidr")},
            {"value", std::string("192.0.2.0/24")},
        },
    };
    DraftStore policy_dependency_store{"policy-dependencies"};
    assert(policy_dependency_store.upsert_structural_many(0U, {
        create_address_dependency,
        create_policy,
    }) == DraftMutationResult::Applied);
    assert(policy_dependency_store.remove_structural(1U, "create-address-dependency-1") ==
           DraftMutationResult::InvalidValue);
    assert(!parse_draft_structural_operation(nlohmann::json{
        {"op", "create"}, {"local_id", "create-address-1"},
        {"collection", "address_objects"}, {"client_id", "new-office-network"},
        {"position", {{"last", true}}}, {"fields", {{"name", "office-net"}}},
        {"unexpected", true},
    }));
    assert(!parse_draft_structural_operation(nlohmann::json{
        {"op", "create"}, {"local_id", "create-address-1"},
        {"collection", "address_objects"}, {"client_id", "new-office-network"},
        {"position", {{"last", true}}},
        {"fields", {{"name", "office-net"}, {"type", "invalid"}}},
    }));
    assert(parse_draft_structural_operation(nlohmann::json{
        {"op", "delete"}, {"local_id", "delete-address-1"},
        {"collection", "address_objects"}, {"entity_id", "cfg:address:old"},
    }));
    assert(parse_draft_structural_operation(nlohmann::json{
        {"op", "move"}, {"local_id", "move-policy-1"}, {"collection", "policy"},
        {"entity_id", "cfg:policy:second"}, {"position", {{"before", "cfg:policy:first"}}},
    }));
    assert(!parse_draft_structural_operation(nlohmann::json{
        {"op", "move"}, {"local_id", "move-policy-1"}, {"collection", "unknown"},
        {"entity_id", "cfg:policy:second"}, {"position", {{"first", true}}},
    }));
    assert(draft_structural_field_path("content_profiles.content_rules", "match") ==
           "content_profiles.[0].content_rules.[0].match");
    assert(!draft_structural_field_path("settings", "log_level"));
    assert(structural_store.upsert_structural(0U, create_address) ==
           DraftMutationResult::Applied);
    assert(structural_store.snapshot().operation_count() == 1U);
    assert(structural_store.upsert_structural(0U, create_address) ==
           DraftMutationResult::VersionConflict);
    auto duplicate_client = create_address;
    duplicate_client.local_id = "create-address-2";
    assert(structural_store.upsert_structural(1U, duplicate_client) ==
           DraftMutationResult::InvalidValue);
    assert(structural_store.upsert(1U, {"policy.[0].action", std::string("accept")}) ==
           DraftMutationResult::Applied);
    assert(structural_store.snapshot().operation_count() == 2U);
    assert(structural_store.remove_structural(1U, "create-address-1") ==
           DraftMutationResult::VersionConflict);
    assert(structural_store.remove_structural(2U, "missing-operation") ==
           DraftMutationResult::Missing);
    assert(structural_store.remove_structural(2U, "create-address-1") ==
           DraftMutationResult::Applied);
    assert(structural_store.snapshot().operation_count() == 1U);
    assert(structural_store.clear(3U) == DraftMutationResult::Applied);
    assert(structural_store.snapshot().empty());

    DraftStore ordered_removal_store{"ordered-removal-draft"};
    auto ordered_anchor = create_address;
    ordered_anchor.local_id = "ordered-anchor";
    ordered_anchor.client_id = "ordered-anchor";
    auto ordered_dependent = create_address;
    ordered_dependent.local_id = "ordered-dependent";
    ordered_dependent.client_id = "ordered-dependent";
    ordered_dependent.position = {DraftPositionKind::Before, "client:ordered-anchor"};
    std::get<std::string>(ordered_dependent.fields["name"]) = "dependent-office-network";
    assert(ordered_removal_store.upsert_structural_many(
               0U, {ordered_anchor, ordered_dependent}) == DraftMutationResult::Applied);
    assert(ordered_removal_store.remove_structural(1U, "ordered-anchor") ==
           DraftMutationResult::InvalidValue);
    assert(ordered_removal_store.snapshot().version == 1U);
    assert(ordered_removal_store.snapshot().structural_operations.size() == 2U);
    assert(ordered_removal_store.remove_structural(1U, "ordered-dependent") ==
           DraftMutationResult::Applied);
    const DraftMoveOperation ordered_move{
        .local_id = "ordered-move-dependent",
        .collection = "address_objects",
        .entity_id = "cfg:address:existing",
        .position = {DraftPositionKind::Before, "client:ordered-anchor"},
    };
    assert(ordered_removal_store.upsert_structural(2U, ordered_move) ==
           DraftMutationResult::Applied);
    assert(ordered_removal_store.remove_structural(3U, "ordered-anchor") ==
           DraftMutationResult::InvalidValue);
    assert(ordered_removal_store.remove_structural(3U, "ordered-move-dependent") ==
           DraftMutationResult::Applied);
    assert(ordered_removal_store.remove_structural(4U, "ordered-anchor") ==
           DraftMutationResult::Applied);
    assert(ordered_removal_store.snapshot().empty());

    DraftStore signature_store{"signature-draft"};
    const DraftCreateOperation create_signature{
        .local_id = "create-signature-1",
        .collection = "starttls_signatures",
        .client_id = "new-starttls-signature",
        .parent_id = std::nullopt,
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {
            {"cat", std::string("mail")},
            {"name", std::string("smtp-starttls")},
            {"side", std::string("server")},
            {"severity", std::int64_t{5}},
            {"group", std::string{}},
            {"enables", std::string{}},
            {"engine", std::string{}},
        },
    };
    const DraftCreateOperation create_signature_flow{
        .local_id = "create-signature-flow-1",
        .collection = "starttls_signatures.flow",
        .client_id = "new-starttls-signature-flow",
        .parent_id = "new-starttls-signature",
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {
            {"side", std::string("w")},
            {"type", std::string("regex")},
            {"bytes_start", std::int64_t{0}},
            {"bytes_max", std::int64_t{4096}},
            {"signature", std::string("STARTTLS")},
        },
    };
    assert(signature_store.upsert_structural(0U, create_signature) ==
           DraftMutationResult::InvalidValue);
    assert(signature_store.snapshot().version == 0U);
    assert(signature_store.upsert_structural_many(
               0U, {create_signature, create_signature_flow}) == DraftMutationResult::Applied);
    const auto atomic_signature = signature_store.snapshot();
    assert(atomic_signature.version == 1U);
    assert(atomic_signature.structural_operations.size() == 2U);
    auto invalid_flow = create_signature_flow;
    invalid_flow.local_id = "create-signature-flow-2";
    invalid_flow.client_id = "new-starttls-signature-flow-2";
    std::get<std::string>(invalid_flow.fields["side"]) = "invalid";
    assert(signature_store.upsert_structural_many(
               1U, {create_signature, invalid_flow}) == DraftMutationResult::InvalidValue);
    assert(signature_store.snapshot().version == 1U);
    assert(signature_store.snapshot().structural_operations.size() == 2U);
    assert(signature_store.upsert_structural_many(
               0U, {create_signature, create_signature_flow}) ==
           DraftMutationResult::VersionConflict);
    assert(signature_store.remove_structural(1U, "create-signature-flow-1") ==
           DraftMutationResult::Applied);
    assert(signature_store.snapshot().version == 2U);
    assert(signature_store.snapshot().structural_operations.empty());

    const std::string canonical_revision_a = "sha256:" + std::string(64U, 'a');
    const std::string canonical_revision_b = "sha256:" + std::string(64U, 'b');
    const auto revision_observation = std::chrono::steady_clock::now();
    DraftStore revision_draft{"revision-draft"};
    assert(!revision_draft.bind_base_revision("revision-7", revision_observation));
    assert(!revision_draft.bind_base_revision(
        canonical_revision_a, std::chrono::steady_clock::time_point{}));
    assert(revision_draft.bind_base_revision(canonical_revision_a, revision_observation));
    assert(revision_draft.snapshot().version == 1U);
    assert(!revision_draft.bind_base_revision(canonical_revision_a, revision_observation));
    assert(revision_draft.bind_base_revision(
        canonical_revision_a, revision_observation + std::chrono::milliseconds(1)));
    assert(revision_draft.snapshot().version == 1U);
    assert(revision_draft.upsert(1U, {"policy.[0].action", std::string("accept")}) ==
           DraftMutationResult::Applied);
    assert(!revision_draft.bind_base_revision(
        canonical_revision_b, revision_observation + std::chrono::milliseconds(2)));
    assert(revision_draft.snapshot().base_revision == canonical_revision_a);
    assert(revision_draft.clear(2U) == DraftMutationResult::Applied);
    assert(revision_draft.bind_base_revision(
        canonical_revision_b, revision_observation + std::chrono::milliseconds(3)));
    assert(revision_draft.snapshot().version == 4U);
    assert(revision_draft.snapshot().base_revision == canonical_revision_b);

    DraftStore commit_draft{"commit-draft", canonical_revision_a};
    assert(commit_draft.upsert(0U, {"policy.[0].action", std::string("reject")}) ==
           DraftMutationResult::Applied);
    assert(commit_draft.complete_commit(0U, canonical_revision_b) ==
           DraftMutationResult::VersionConflict);
    assert(commit_draft.complete_commit(1U, "revision-8") ==
           DraftMutationResult::InvalidValue);
    assert(commit_draft.complete_commit(1U, canonical_revision_a) ==
           DraftMutationResult::InvalidValue);
    assert(commit_draft.snapshot().changes.size() == 1U);
    assert(commit_draft.complete_commit(1U, canonical_revision_b) ==
           DraftMutationResult::Applied);
    assert(commit_draft.snapshot().version == 2U);
    assert(commit_draft.snapshot().base_revision == canonical_revision_b);
    assert(commit_draft.snapshot().changes.empty());
    assert(!commit_draft.bind_base_revision(canonical_revision_a, revision_observation));
    assert(commit_draft.snapshot().base_revision == canonical_revision_b);
    assert(commit_draft.complete_commit(2U, canonical_revision_a) ==
           DraftMutationResult::Missing);

    DraftStore coordinated_draft{"coordinated-draft", canonical_revision_a};
    CommitCoordinator coordinator{coordinated_draft};
    assert(coordinator.begin(0U).result() == CommitPreparationResult::Empty);
    assert(coordinator.mutate([&] {
        return coordinated_draft.upsert(
            0U, {"policy.[0].action", std::string("reject")});
    }) == DraftMutationResult::Applied);
    assert(coordinator.begin(0U).result() == CommitPreparationResult::VersionConflict);
    std::string retained_key;
    {
        auto lease = coordinator.begin(1U);
        assert(lease);
        auto moved_lease = std::move(lease);
        assert(moved_lease);
        retained_key = moved_lease.idempotency_key();
        assert(moved_lease.draft().version == 1U);
        assert(coordinator.busy());
        assert(coordinator.begin(1U).result() == CommitPreparationResult::Busy);
        assert(coordinator.mutate([&] {
            return coordinated_draft.clear(1U);
        }) == DraftMutationResult::Busy);
    }
    assert(!coordinator.busy());
    auto retry = coordinator.begin(1U);
    assert(retry);
    assert(retry.idempotency_key() == retained_key);
    retry.release(false);
    auto replacement = coordinator.begin(1U);
    assert(replacement);
    assert(replacement.idempotency_key().size() == 36U);
    assert(replacement.complete_success(canonical_revision_b) == DraftMutationResult::Applied);
    assert(!coordinator.busy());
    assert(coordinated_draft.snapshot().version == 2U);
    assert(coordinated_draft.snapshot().base_revision == canonical_revision_b);
    assert(coordinated_draft.snapshot().changes.empty());

    {
        auto reservation = coordinator.reserve();
        assert(reservation);
        auto moved_reservation = std::move(reservation);
        assert(moved_reservation);
        assert(coordinator.busy());
        assert(!coordinator.reserve());
        assert(coordinator.begin(2U).result() == CommitPreparationResult::Busy);
        assert(coordinator.mutate([&] {
            return coordinated_draft.clear(2U);
        }) == DraftMutationResult::Busy);
    }
    assert(!coordinator.busy());

    DraftStore structural_commit_draft{"structural-commit-draft", canonical_revision_a};
    CommitCoordinator structural_coordinator{structural_commit_draft};
    assert(structural_coordinator.mutate([&] {
        return structural_commit_draft.upsert_structural(0U, create_address);
    }) == DraftMutationResult::Applied);
    auto structural_lease = structural_coordinator.begin(1U);
    assert(structural_lease);
    assert(structural_lease.draft().changes.empty());
    assert(structural_lease.draft().structural_operations.size() == 1U);
    assert(structural_lease.complete_success(canonical_revision_b) ==
           DraftMutationResult::Applied);
    assert(structural_commit_draft.snapshot().version == 2U);
    assert(structural_commit_draft.snapshot().base_revision == canonical_revision_b);
    assert(structural_commit_draft.snapshot().empty());

    DraftStore invalid_commit_draft{"invalid-commit-draft", "revision-7"};
    assert(invalid_commit_draft.upsert(
        0U, {"policy.[0].action", std::string("reject")}) == DraftMutationResult::Applied);
    CommitCoordinator invalid_coordinator{invalid_commit_draft};
    assert(invalid_coordinator.begin(1U).result() == CommitPreparationResult::InvalidDraft);

    const auto parsed_revision = parse_config_revision(
        "{\"success\":{\"revision\":\"" + canonical_revision_a + "\"}}");
    assert(parsed_revision.revision == canonical_revision_a);
    assert(!parse_config_revision(R"({"success":{"revision":"sha256:ABC"}})").revision);
    assert(!parse_config_revision(
        "{\"success\":{\"revision\":\"" + canonical_revision_a + "\",\"extra\":true}}")
                .revision);

    JobStore jobs;
    assert(!jobs.create_config_refresh("revision-7"));
    const auto successful_job_id = jobs.create_config_refresh(canonical_revision_b);
    assert(successful_job_id && successful_job_id->starts_with("job-") &&
           successful_job_id->size() == 40U);
    auto job_records = jobs.snapshot();
    assert(job_records.size() == 1U);
    assert(job_records.front().state == "running");
    assert(job_records.front().phase == "refreshing");
    assert(job_records.front().progress_percent == 10U);
    assert(!job_records.front().cancelable);
    ConfigSnapshot synchronized_config;
    synchronized_config.state = "ready";
    synchronized_config.revision = canonical_revision_b;
    jobs.reconcile(synchronized_config);
    const auto successful_job = jobs.find(*successful_job_id);
    assert(successful_job && successful_job->state == "succeeded");
    assert(successful_job->phase == "synchronized");
    assert(successful_job->progress_percent == 100U);
    assert(successful_job->result == "Configuration snapshot synchronized");
    assert(!jobs.find("job-00000000-0000-0000-0000-000000000000"));

    JobStore monotonic_jobs;
    const auto monotonic_job_id = monotonic_jobs.create_config_refresh(canonical_revision_a);
    assert(monotonic_job_id);
    ConfigSnapshot different_config;
    different_config.state = "ready";
    different_config.revision = canonical_revision_b;
    monotonic_jobs.reconcile(different_config);
    assert(monotonic_jobs.find(*monotonic_job_id)->progress_percent == 75U);
    different_config.state = "unavailable";
    monotonic_jobs.reconcile(different_config);
    assert(monotonic_jobs.find(*monotonic_job_id)->progress_percent == 75U);
    assert(monotonic_jobs.find(*monotonic_job_id)->phase == "waiting-for-revision");

    JobStore expiring_jobs{std::chrono::milliseconds{0}};
    const auto expired_job_id = expiring_jobs.create_config_refresh(canonical_revision_a);
    assert(expired_job_id);
    ConfigSnapshot stale_config;
    stale_config.state = "ready";
    stale_config.revision = canonical_revision_b;
    expiring_jobs.reconcile(stale_config);
    const auto expired_job = expiring_jobs.find(*expired_job_id);
    assert(expired_job && expired_job->state == "failed");
    assert(expired_job->phase == "timed-out");
    assert(expired_job->progress_percent == 100U);

    SmithproxyStatus event_status;
    const auto event_time = std::chrono::system_clock::now();
    event_status.history = {
        {.state = "ready", .checked_at = event_time, .latency_ms = 1U, .sequence = 1U},
        {.state = "ready", .checked_at = event_time + std::chrono::seconds{1},
         .latency_ms = 2U, .sequence = 2U},
    };
    JobStore event_jobs;
    const auto event_job_id = event_jobs.create_config_refresh(canonical_revision_b);
    assert(event_job_id);
    OperationalEventStore events;
    const auto running_event_jobs = event_jobs.snapshot();
    events.observe(event_status, running_event_jobs);
    auto event_records = events.snapshot();
    assert(event_records.size() == 1U);
    assert(event_records.front().id == "event-1");
    assert(event_records.front().category == "control-plane");
    assert(event_records.front().code == "control-plane.ready");
    assert(event_records.front().message == "Smithproxy management connection is available");
    event_jobs.reconcile(synchronized_config);
    events.observe(event_status, event_jobs.snapshot());
    event_records = events.snapshot();
    assert(event_records.size() == 2U);
    assert(event_records.back().id == "event-2");
    assert(event_records.back().severity == "info");
    assert(event_records.back().category == "backend-job");
    assert(event_records.back().code == "config-refresh.succeeded");
    assert(event_records.back().message == "Configuration refresh synchronized");
    events.observe(event_status, running_event_jobs);
    events.observe(event_status, event_jobs.snapshot());
    assert(events.snapshot().size() == 2U);
    event_status.history.push_back({
        .state = "error",
        .checked_at = event_time + std::chrono::seconds{2},
        .latency_ms = std::nullopt,
        .sequence = 3U,
    });
    events.observe(event_status, event_jobs.snapshot());
    event_records = events.snapshot();
    assert(event_records.size() == 3U);
    assert(event_records.back().message == "Smithproxy management connection reported an error");

    SmithproxyStatus rotating_status;
    for (std::uint64_t sequence = 1U; sequence <= 266U; ++sequence) {
        rotating_status.history.push_back({
            .state = sequence % 2U == 0U ? "ready" : "error",
            .checked_at = event_time + std::chrono::seconds{sequence},
            .latency_ms = std::nullopt,
            .sequence = sequence,
        });
    }
    OperationalEventStore rotating_events;
    rotating_events.observe(rotating_status, {});
    const auto rotated = rotating_events.snapshot();
    assert(rotated.size() == 256U);
    assert(rotated.front().id == "event-11");
    assert(rotated.back().id == "event-266");

    auto failed_alerts = derive_job_alerts(expiring_jobs.snapshot());
    assert(failed_alerts.size() == 1U);
    assert(failed_alerts.front().id == "configuration-refresh-failed");
    auto retrying_jobs = expiring_jobs.snapshot();
    retrying_jobs.push_back(*monotonic_jobs.find(*monotonic_job_id));
    assert(derive_job_alerts(retrying_jobs).size() == 1U);
    auto resolved_jobs = expiring_jobs.snapshot();
    auto resolved_success = *successful_job;
    resolved_success.sequence = resolved_jobs.front().sequence + 1U;
    resolved_jobs.push_back(std::move(resolved_success));
    assert(derive_job_alerts(resolved_jobs).empty());

    DraftStore schema_draft{"schema"};
    assert(schema_draft.upsert(0U, {"settings.enabled", true}) ==
           DraftMutationResult::InvalidPath);
    assert(schema_draft.upsert(0U, {"policy.[00].action", std::string("accept")}) ==
           DraftMutationResult::InvalidPath);
    assert(schema_draft.upsert(0U, {"policy.[0].action", true}) ==
           DraftMutationResult::InvalidValue);
    assert(schema_draft.upsert(0U, {"policy.[0].action", std::string("drop")}) ==
           DraftMutationResult::InvalidValue);
    assert(schema_draft.upsert(0U, {"policy.[0].nat", std::string("masquerade")}) ==
           DraftMutationResult::InvalidValue);
    assert(schema_draft.upsert_many(0U, {
        {"policy.[0].action", std::string("reject")},
        {"policy.[0].nat", std::string("none")},
    }) == DraftMutationResult::Applied);
    assert(schema_draft.upsert(0U, {"port_objects.[0].start", std::int64_t{65536}}) ==
           DraftMutationResult::InvalidValue);
    assert(schema_draft.upsert(0U, {"settings.syslog_family", std::int64_t{5}}) ==
           DraftMutationResult::InvalidValue);
    assert(validate_draft_schema({"settings.plaintext_port", std::int64_t{1023}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"settings.plaintext_port", std::int64_t{1024}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.quic_port", std::int64_t{0}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"settings.quic_port", std::int64_t{1}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.plaintext_workers", std::int64_t{-1}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"settings.plaintext_workers", std::int64_t{0}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.quic_workers", std::int64_t{-1}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.quic_workers", std::int64_t{1}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.quic_workers", std::int64_t{2}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"settings.ssl_ocsp_status_ttl", std::int64_t{1800}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.ssl_crl_status_ttl", std::int64_t{86400}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.ssl_ocsp_status_ttl", std::int64_t{-1}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"settings.log_level", std::int64_t{8}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.log_level", std::int64_t{9}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"settings.syslog_facility", std::int64_t{32}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.syslog_facility", std::int64_t{33}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"settings.syslog_level", std::int64_t{9}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"settings.cli.port", std::int64_t{1023}}) ==
           DraftSchemaResult::UnknownPath);
    assert(validate_draft_schema({"settings.http_api.port", std::int64_t{1024}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"settings.http_api.port", std::int64_t{65535}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"networking.table", std::string("edge_proxy")}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"networking.table", std::string("edge-proxy")}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "networking.control_socket", std::string("/run/smithproxy-networkd/control.sock"),
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "networking.control_socket", std::string("relative.sock"),
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"networking.tenant_index", std::int64_t{65534}}) ==
           DraftSchemaResult::Valid);
    assert(validate_draft_schema({"networking.tenant_index", std::int64_t{65535}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "networking.tenant_ranges", std::vector<std::string>{"10.0.0.0/8", "2001:db8::/32"},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "networking.interfaces", std::vector<std::string>{},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "networking.interfaces", std::vector<std::string>{"*", "inside0"},
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"networking.bypass.[0].port", std::int64_t{0}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({"networking.bypass.[0].port", std::int64_t{-1}}) ==
           DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "settings.write_pcap_single_quota", std::int64_t{8796093022207LL},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "settings.write_pcap_single_quota", std::int64_t{8796093022208LL},
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "captures.local.pcap_quota", std::int64_t{8796093022207LL},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "captures.local.pcap_quota", std::int64_t{8796093022208LL},
    }) == DraftSchemaResult::InvalidValue);
    assert(schema_draft.upsert(0U, {"captures.remote.tun_type", std::string("vxlan")}) ==
           DraftMutationResult::InvalidValue);
    assert(schema_draft.upsert_many(1U, {
        {"settings.accept_api", true},
        {"settings.extended_local_destination_protection", false},
        {"settings.socks.proxy_authorization", true},
        {"settings.http_connect.proxy_authorization", true},
        {"captures.remote.tun_type", std::string("gre")},
        {"captures.remote.tun_ttl", std::int64_t{64}},
        {"content_profiles.[0].content_rules.[0].replace", std::string("first\nsecond")},
        {"detection_signatures.[0].flow.[0].type", std::string("regex")},
        {"debug.log.tls", std::string("trace")},
    }) == DraftMutationResult::Applied);
    assert(validate_draft_schema({
        "settings.socks.proxy_authorization", std::string("true"),
    }) == DraftSchemaResult::InvalidValue);
    assert(schema_draft.upsert(2U, {"policy.[4096].name", std::string("outside")}) ==
           DraftMutationResult::InvalidPath);

    DraftStore reconciled_draft{"reconciled"};
    assert(reconciled_draft.upsert_many(0U, {
        {"policy.[0].name", std::string("office")},
        {"policy.[0].action", std::string("accept")},
    }) == DraftMutationResult::Applied);
    assert(reconciled_draft.reconcile(
        1U,
        {{"policy.[0].name", std::string("office-updated")}},
        {"policy.[0].action"}) == DraftMutationResult::Applied);
    const auto reconciled = reconciled_draft.snapshot();
    assert(reconciled.version == 2U);
    assert(reconciled.changes.size() == 1U);
    assert(reconciled.changes.front().path == "policy.[0].name");
    assert(std::get<std::string>(reconciled.changes.front().value) == "office-updated");
    assert(reconciled_draft.reconcile(
        2U,
        {{"policy.[0].name", std::string("must-not-apply")}},
        {"policy.[0].missing"}) == DraftMutationResult::Missing);
    assert(std::get<std::string>(reconciled_draft.snapshot().changes.front().value) ==
           "office-updated");
    assert(reconciled_draft.reconcile(
        2U,
        {{"policy.[0].name", std::string("duplicate")}},
        {"policy.[0].name"}) == DraftMutationResult::InvalidPath);

    DraftStore schema_coverage{"schema-coverage"};
    assert(schema_coverage.upsert_many(0U, {
        {"address_objects.[0].type", std::string("cidr")},
        {"port_objects.[0].start", std::int64_t{443}},
        {"proto_objects.[0].id", std::int64_t{6}},
        {"policy.[0].features", std::vector<std::string>{"sink-all", "statistics"}},
        {"routing.[0].dnat_lb_method", std::string("round-robin")},
        {"tls_profiles.[0].client_cert_action", std::string("use_configured")},
        {"content_profiles.[0].write_format", std::string("smcap")},
        {"ssh_profiles.[0].hostkey_policy", std::string("strict")},
        {"script_profiles.[0].type", std::int64_t{0}},
        {"detection_profiles.[0].mode", std::int64_t{2}},
        {"alg_dns_profiles.[0].randomize_id", true},
        {"tls_ca.[0].path", std::string("/etc/smithproxy/ca.pem")},
        {"tls_profiles.[0].align_crypto_params", true},
        {"settings.certs_ctlog_url", std::string("https://ct.example/list")},
        {"starttls_signatures.[0].on_match_error", std::string("terminate")},
        {"detection_signatures.[0].on_match_error", std::string("continue")},
        {"starttls_signatures.[0].severity", std::int64_t{3}},
        {"detection_signatures.[0].flow.[0].signature", std::string("^TLS")},
    }) == DraftMutationResult::Applied);
    assert(validate_draft_schema({
        "detection_signatures.[0].on_match_error", std::string("unknown"),
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "auth_profiles.[0].authenticate", true,
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "policy.[0].auth_profile", std::string("legacy-auth"),
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "auth_profiles.[0].identities", DraftAuthIdentities{{
            .name = "integration_user", .detection_profile = "detect",
            .content_profile = "capture", .tls_profile = "inspect",
            .alg_dns_profile = "dns-default",
        }},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "auth_profiles.[0].identities", std::vector<std::string>{},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "settings.interfaces.[0].match", std::string("lan0"),
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "policy.[0].src", std::vector<std::string>{},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "policy.[0].dst", std::vector<std::string>{},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "policy.[0].features",
        std::vector<std::string>{"sink-left", "sink-right", "sink-all", "statistics", "access-request"},
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "policy.[0].features", std::vector<std::string>{"sinkhole"},
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "proto_objects.[0].id", std::int64_t{0},
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "address_objects.[0].type", std::string("fqdn"),
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "address_objects.[0].type", std::string("subnet"),
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "address_objects.[0].name", std::string("office_net-4"),
    }) == DraftSchemaResult::Valid);
    assert(validate_draft_schema({
        "address_objects.[0].name", std::string("office network"),
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "address_objects.[0].name", std::string("kancelář"),
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "tls_profiles.[0].name", std::string("4invalid"),
    }) == DraftSchemaResult::InvalidValue);
    assert(validate_draft_schema({
        "policy.[0].name", std::string("Office traffic policy"),
    }) == DraftSchemaResult::Valid);
    const auto parsed_identities = parse_draft_scalar(nlohmann::json::array({
        {{"name", "alice"}, {"tls_profile", "inspect"}},
        {{"name", "bob"}, {"content_profile", "capture"}},
    }));
    assert(parsed_identities);
    assert(std::get<DraftAuthIdentities>(*parsed_identities).size() == 2U);
    assert(!parse_draft_scalar(nlohmann::json::array({
        {{"name", "alice"}, {"unknown_profile", "inspect"}},
    })));

    DraftStore bounded_draft{"bounded"};
    std::vector<DraftChange> oversized_changes;
    for (std::size_t index = 0; index < 1024U; ++index) {
        oversized_changes.push_back({
            "tls_ca.[" + std::to_string(index) + "].path",
            "/" + std::string(1023U, 'x'),
        });
    }
    assert(bounded_draft.upsert_many(0U, std::move(oversized_changes)) ==
           DraftMutationResult::CapacityExceeded);
    assert(bounded_draft.snapshot().changes.empty());
    assert(bounded_draft.snapshot().version == 0U);

    AuditStore audit;
    audit.record("request-1", "config.draft.upsert", "succeeded", "gateway", 1U,
                 {"policy.[0].action"}, false);
    audit.record("request-2", "config.draft.clear", "conflict", "gateway", 0U, {}, false);
    const auto audit_entries = audit.snapshot();
    assert(audit_entries.size() == 2U);
    assert(audit_entries.front().sequence == 1U);
    assert(audit_entries.front().targets == std::vector<std::string>{"policy.[0].action"});
    assert(audit_entries.back().sequence == 2U);
    assert(audit_entries.back().outcome == "conflict");

    AuditStore bounded_audit;
    std::vector<std::string> audit_targets;
    for (std::size_t index = 0U; index < 40U; ++index) {
        audit_targets.push_back("policy.[" + std::to_string(index) + "].action");
    }
    bounded_audit.record("request-1", "config.draft.upsert", "succeeded", "gateway",
                         audit_targets.size(), audit_targets, false);
    for (std::size_t index = 1U; index < 260U; ++index) {
        bounded_audit.record("request-" + std::to_string(index + 1U), "api.mutation",
                             "rejected", "none", 0U, {}, false);
    }
    const auto bounded_entries = bounded_audit.snapshot();
    assert(bounded_entries.size() == 256U);
    assert(bounded_entries.front().sequence == 5U);
    assert(bounded_entries.back().sequence == 260U);

    AuditStore target_bounded_audit;
    const auto audit_target_count = audit_targets.size();
    target_bounded_audit.record("request-targets", "config.draft.upsert", "succeeded",
                                "gateway", audit_target_count, std::move(audit_targets), false);
    const auto target_bounded_entry = target_bounded_audit.snapshot().front();
    assert(target_bounded_entry.targets.size() == 32U);
    assert(target_bounded_entry.targets_truncated);

    assert(path_below_base("/ws001/gui", "/ws001/gui") == "/");
    assert(path_below_base("/ws001/gui/assets/a.js", "/ws001/gui") == "/assets/a.js");
    assert(!path_below_base("/ws001/gui-evil", "/ws001/gui"));

    const std::filesystem::path root("/srv/gui");
    assert(safe_asset_path(root, "/assets/app.js") == root / "assets/app.js");
    assert(!safe_asset_path(root, "/../secret"));
    assert(!safe_asset_path(root, "/%2e%2e/secret"));
    assert(!safe_asset_path(root, "/assets%2fsecret"));
    assert(!safe_asset_path(root, "/assets\\secret"));

    assert(valid_archive_resource_path("pki/ca/default/ca-cert.pem"));
    assert(valid_archive_resource_path("templates/replacement/notice.html"));
    assert(valid_archive_resource_path("commands/macros/disable-capture"));
    assert(valid_archive_resource_path("commands/scripts/collect-debug.sh"));
    assert(valid_archive_resource_path("gui.cfg"));
    assert(!valid_archive_resource_path("gui.cfg/extra"));
    assert(!valid_archive_resource_path("messages/notice.txt"));
    assert(!valid_archive_resource_path("scripts/collect-debug.sh"));
    assert(!valid_archive_resource_path("ssh/hostkeys/ed25519"));
    assert(!valid_archive_resource_path("pki/../secret"));
    assert(!valid_archive_resource_path("pki//ca.pem"));
    assert(!valid_archive_resource_path("pki/ca.pem/"));
    assert(!valid_archive_resource_path("pki/ca/default/line\nbreak.pem"));
    assert(valid_archive_resource_path("pki/" + std::string(1020U, 'a')));
    assert(!valid_archive_resource_path("pki/" + std::string(1021U, 'a')));

    const auto bundle_root = std::filesystem::temp_directory_path() / "smithproxy-gui-bundle-test";
    const auto bundle_bin = bundle_root / "bin";
    const auto bundle_assets = bundle_root / "share" / "smithproxy-gui";
    std::filesystem::create_directories(bundle_bin);
    std::filesystem::create_directories(bundle_assets);
    {
        std::ofstream entrypoint(bundle_assets / "index.html");
        entrypoint << "<!doctype html>";
    }
    assert(resolve_default_asset_root(
        bundle_bin / "smithproxy-gui", "/build/frontend", "../share/smithproxy-gui") ==
        bundle_assets);
    std::filesystem::remove(bundle_assets / "index.html");
    assert(resolve_default_asset_root(
        bundle_bin / "smithproxy-gui", "/build/frontend", "../share/smithproxy-gui") ==
        std::filesystem::path("/build/frontend"));
    std::filesystem::remove_all(bundle_root);

    assert(json_string("line\n\"quoted\"") == "\"line\\n\\\"quoted\\\"\"");

    const std::string policy_revision = "sha256:" + std::string(64U, 'a');
    const std::string address_revision = "sha256:" + std::string(64U, 'b');
    const auto capability_payload = std::string(R"({"success":{
        "transaction_version":1,"operation_version":1,"stable_entity_ids":true,
        "operations":["set","create","delete","move"],
        "maximum_operations":8192,"maximum_request_bytes":2097152,"explicit_save":true,
        "collections":[
          {"id":"policy","ordered":true,"nested":false,"schema_revision":")") +
        policy_revision + R"("},
          {"id":"address_objects","ordered":false,"nested":false,"schema_revision":")" +
        address_revision + R"("}
        ]}})";
    const auto unreviewed_capabilities = parse_transaction_capabilities(capability_payload, {});
    assert(unreviewed_capabilities.state == "review-required");
    assert(reviewed_transaction_schemas().empty());
    assert(unreviewed_capabilities.maximum_operations == 4096U);
    assert(unreviewed_capabilities.maximum_request_bytes == 1024U * 1024U);
    assert(unreviewed_capabilities.collections.size() == 2U);

    const ReviewedTransactionSchemas reviewed_schemas{
        {"address_objects", address_revision}, {"policy", policy_revision},
    };
    const auto ready_capabilities = parse_transaction_capabilities(
        capability_payload, reviewed_schemas);
    assert(ready_capabilities.state == "ready");
    assert(ready_capabilities.operations ==
           std::vector<std::string>({"create", "delete", "move", "set"}));
    assert(ready_capabilities.explicit_save);
    assert(parse_transaction_capabilities("{}", reviewed_schemas).state == "incompatible");
    assert(parse_transaction_capabilities(
        R"({"success":{"transaction_version":2}})", reviewed_schemas).state == "incompatible");
    auto invalid_save_capability = capability_payload;
    const auto explicit_save_offset = invalid_save_capability.find("\"explicit_save\":true");
    assert(explicit_save_offset != std::string::npos);
    invalid_save_capability.replace(explicit_save_offset, 20U, "\"explicit_save\":\"yes\"");
    assert(parse_transaction_capabilities(invalid_save_capability, reviewed_schemas).state ==
           "incompatible");
    const auto duplicate_collection_payload = std::string(R"({"success":{
        "transaction_version":1,"operation_version":1,"stable_entity_ids":true,
        "operations":["set","create","delete","move"],
        "maximum_operations":1,"maximum_request_bytes":1,
        "collections":[
          {"id":"policy","ordered":true,"nested":false,"schema_revision":")") +
        policy_revision + R"("},
          {"id":"policy","ordered":true,"nested":false,"schema_revision":")" +
        policy_revision + R"("}
        ]}})";
    assert(parse_transaction_capabilities(duplicate_collection_payload, reviewed_schemas).state ==
           "incompatible");

    TransactionCapabilities ready_transaction{
        .state = "ready",
        .detail = "reviewed",
        .checked_at = {},
        .maximum_operations = 8U,
        .maximum_request_bytes = 4096U,
        .operations = {"create", "delete", "move", "set"},
        .collections = {
            {"address_objects", false, false, address_revision},
            {"content_profiles.content_rules", true, true, address_revision},
            {"policy", true, false, policy_revision},
        },
    };
    DraftSnapshot transaction_draft{
        .id = "workspace-draft",
        .base_revision = "sha256:" + std::string(64U, '1'),
        .version = 3U,
        .changes = {
            {"policy.[0].action", std::string("reject")},
            {"settings.accept_api", true},
        },
        .structural_operations = {},
    };
    constexpr std::string_view idempotency_key{"018f47a1-7b2c-7def-8123-123456789abc"};
    const auto generated_idempotency_key = generate_transaction_idempotency_key();
    assert(generated_idempotency_key);
    assert(generated_idempotency_key->size() == 36U);
    assert((*generated_idempotency_key)[14] == '4');
    assert((*generated_idempotency_key)[19] == '8' || (*generated_idempotency_key)[19] == '9' ||
           (*generated_idempotency_key)[19] == 'a' || (*generated_idempotency_key)[19] == 'b');
    const auto validation_envelope = build_transaction_envelope(
        transaction_draft, TransactionMode::Validate, idempotency_key, ready_transaction);
    assert(validation_envelope.body);
    const auto validation_document = nlohmann::json::parse(*validation_envelope.body);
    assert(validation_document["mode"] == "validate");
    assert(validation_document["base_revision"] == *transaction_draft.base_revision);
    assert(validation_document["idempotency_key"] == idempotency_key);
    assert(validation_document["operations"].size() == 2U);
    assert(validation_document["operations"][0] == nlohmann::json({
        {"op", "set"}, {"path", "policy.[0].action"}, {"value", "reject"},
    }));
    auto identity_transaction_draft = transaction_draft;
    identity_transaction_draft.changes = {{
        "auth_profiles.[0].identities", DraftAuthIdentities{{
            .name = "integration_user",
            .detection_profile = "detect",
            .content_profile = "capture",
            .tls_profile = "inspect",
            .alg_dns_profile = "dns-default",
        }},
    }};
    const auto identity_envelope = build_transaction_envelope(
        identity_transaction_draft, TransactionMode::Validate, idempotency_key, ready_transaction);
    assert(identity_envelope.body);
    DraftSnapshot structural_draft{
        .id = "workspace-draft",
        .base_revision = transaction_draft.base_revision,
        .version = 4U,
        .changes = {},
        .structural_operations = {
            DraftCreateOperation{
                .local_id = "create-address-1",
                .collection = "address_objects",
                .client_id = "new-office-network",
                .parent_id = std::nullopt,
                .position = {DraftPositionKind::Last, std::nullopt},
                .fields = {
                    {"name", std::string("office-net")},
                    {"type", std::string("cidr")},
                    {"value", std::string("192.0.2.0/24")},
                },
            },
            DraftDeleteOperation{
                .local_id = "delete-address-1",
                .collection = "address_objects",
                .entity_id = "cfg:address:old",
            },
            DraftMoveOperation{
                .local_id = "move-policy-1",
                .collection = "policy",
                .entity_id = "cfg:policy:second",
                .position = {DraftPositionKind::Before, "cfg:policy:first"},
            },
        },
    };
    assert(structural_draft.operation_count() == 3U);
    const auto structural_envelope = build_transaction_envelope(
        structural_draft, TransactionMode::Validate, idempotency_key, ready_transaction);
    assert(structural_envelope.body);
    const auto structural_document = nlohmann::json::parse(*structural_envelope.body);
    assert(structural_document["operations"] == nlohmann::json::array({
        {
            {"op", "create"}, {"collection", "address_objects"},
            {"client_id", "new-office-network"}, {"position", {{"last", true}}},
            {"fields", {{"name", "office-net"}, {"type", "cidr"}, {"value", "192.0.2.0/24"}}},
        },
        {
            {"op", "delete"}, {"collection", "address_objects"},
            {"entity_id", "cfg:address:old"}, {"if_referenced", "reject"},
        },
        {
            {"op", "move"}, {"collection", "policy"},
            {"entity_id", "cfg:policy:second"}, {"position", {{"before", "cfg:policy:first"}}},
        },
    }));
    auto referenced_create_draft = structural_draft;
    referenced_create_draft.changes = {
        {"policy.[0].src", std::vector<std::string>{"office-net"}},
    };
    const auto referenced_create_envelope = build_transaction_envelope(
        referenced_create_draft, TransactionMode::Validate, idempotency_key, ready_transaction);
    assert(referenced_create_envelope.body);
    const auto referenced_create_document = nlohmann::json::parse(*referenced_create_envelope.body);
    assert(referenced_create_document["operations"].size() == 4U);
    assert(referenced_create_document["operations"][0]["op"] == "create");
    assert(referenced_create_document["operations"][0]["client_id"] == "new-office-network");
    assert(referenced_create_document["operations"][1] == nlohmann::json({
        {"op", "set"}, {"path", "policy.[0].src"}, {"value", {"office-net"}},
    }));
    assert(referenced_create_document["operations"][2]["op"] == "delete");
    assert(referenced_create_document["operations"][3]["op"] == "move");
    auto invalid_structural_draft = structural_draft;
    std::get<DraftMoveOperation>(invalid_structural_draft.structural_operations.back()).collection =
        "address_objects";
    assert(build_transaction_envelope(
        invalid_structural_draft, TransactionMode::Validate, idempotency_key, ready_transaction)
        .error_code == "transaction.invalid_draft");
    assert(!valid_draft_structural_operation(DraftCreateOperation{
        .local_id = "invalid id",
        .collection = "address_objects",
        .client_id = "new-address",
        .parent_id = std::nullopt,
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {{"name", std::string("new")}},
    }));
    assert(!valid_draft_structural_operation(DraftCreateOperation{
        .local_id = "incomplete-network-bypass",
        .collection = "networking.bypass",
        .client_id = "incomplete-network-bypass",
        .parent_id = std::nullopt,
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {{"source", std::string("10.0.0.0/8")}},
    }));
    assert(!valid_draft_structural_operation(DraftCreateOperation{
        .local_id = "zero-port-network-bypass",
        .collection = "networking.bypass",
        .client_id = "zero-port-network-bypass",
        .parent_id = std::nullopt,
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {
            {"source", std::string("10.0.0.0/8")},
            {"destination", std::string("192.0.2.10")},
            {"port", std::int64_t{0}},
        },
    }));
    const auto commit_envelope = build_transaction_envelope(
        transaction_draft, TransactionMode::Commit, idempotency_key, ready_transaction);
    assert(commit_envelope.body);
    assert(nlohmann::json::parse(*commit_envelope.body)["mode"] == "commit");
    assert(build_transaction_envelope(
        transaction_draft, TransactionMode::Commit, "invalid", ready_transaction).error_code ==
        "transaction.unavailable");

    ConfigSnapshot transaction_snapshot;
    transaction_snapshot.revision = transaction_draft.base_revision;
    transaction_snapshot.addresses.push_back({
        .id = "address-0",
        .name = "office",
        .type = "cidr",
        .value = "192.0.2.0/24",
        .transaction_value_field = "value",
    });
    auto v2_draft = transaction_draft;
    v2_draft.changes = {
        {"policy.[0].action", std::string("reject")},
        {"address_objects.[0].value", std::string("198.51.100.0/24")},
    };
    const auto v2_envelope = build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(v2_envelope.body);
    assert(nlohmann::json::parse(*v2_envelope.body) == nlohmann::json::array({
        {
            {"op", "set"},
            {"path", "policy.[0].action"},
            {"value", {{"type", "string"}, {"data", "reject"}}},
        },
        {
            {"op", "set"},
            {"path", "address_objects.office.value"},
            {"value", {{"type", "string"}, {"data", "198.51.100.0/24"}}},
        },
    }));
    auto legacy_transaction_snapshot = transaction_snapshot;
    legacy_transaction_snapshot.addresses.front().transaction_value_field = "cidr";
    const auto legacy_v2_envelope =
        build_transaction_v2_operations(v2_draft, legacy_transaction_snapshot);
    assert(legacy_v2_envelope.body);
    assert(nlohmann::json::parse(*legacy_v2_envelope.body)[1]["path"] ==
           "address_objects.office.cidr");
    auto current_type_draft = transaction_draft;
    current_type_draft.changes = {{"address_objects.[0].type", std::string("fqdn")}};
    const auto current_type_envelope =
        build_transaction_v2_operations(current_type_draft, transaction_snapshot);
    assert(current_type_envelope.body);
    assert(nlohmann::json::parse(*current_type_envelope.body)[0]["path"] ==
           "address_objects.office.type");
    assert(build_transaction_v2_operations(current_type_draft, legacy_transaction_snapshot).error_code ==
           "transaction.invalid_draft");
    auto stale_snapshot = transaction_snapshot;
    stale_snapshot.revision = "sha256:" + std::string(64U, '9');
    assert(!build_transaction_v2_operations(v2_draft, stale_snapshot).body);
    v2_draft.changes = {{"address_objects.[0].name", std::string("renamed")}};
    assert(build_transaction_v2_operations(v2_draft, transaction_snapshot).error_code ==
           "transaction.invalid_draft");

    transaction_snapshot.captures = ConfigCaptureSettings{};
    transaction_snapshot.captures->present_groups = {"local"};
    v2_draft.changes = {
        {"captures.local.enabled", true},
        {"captures.remote.enabled", false},
        {"captures.options.metadata", true},
    };
    const auto capture_materialization =
        build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(capture_materialization.body);
    assert(nlohmann::json::parse(*capture_materialization.body) == nlohmann::json::array({
        {{"op", "add"}, {"path", "captures"}, {"name", "remote"}},
        {{"op", "add"}, {"path", "captures"}, {"name", "options"}},
        {
            {"op", "set"}, {"path", "captures.local.enabled"},
            {"value", {{"type", "bool"}, {"data", true}}},
        },
        {
            {"op", "set"}, {"path", "captures.remote.enabled"},
            {"value", {{"type", "bool"}, {"data", false}}},
        },
        {
            {"op", "set"}, {"path", "captures.options.metadata"},
            {"value", {{"type", "bool"}, {"data", true}}},
        },
    }));
    transaction_snapshot.captures.reset();

    v2_draft.changes.clear();
    v2_draft.structural_operations = {
        DraftCreateOperation{
            .local_id = "create-address-1",
            .collection = "address_objects",
            .client_id = "new-office-network",
            .parent_id = std::nullopt,
            .position = {DraftPositionKind::Last, std::nullopt},
            .fields = {
                {"name", std::string("branch")},
                {"type", std::string("cidr")},
                {"value", std::string("203.0.113.0/24")},
            },
        },
        DraftDeleteOperation{
            .local_id = "delete-address-1",
            .collection = "address_objects",
            .entity_id = "address-0",
        },
    };
    const auto primitive_envelope =
        build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(primitive_envelope.body);
    assert(nlohmann::json::parse(*primitive_envelope.body) == nlohmann::json::array({
        {{"op", "add"}, {"path", "address_objects"}, {"name", "branch"}},
        {
            {"op", "set"},
            {"path", "address_objects.branch.type"},
            {"value", {{"type", "string"}, {"data", "cidr"}}},
        },
        {
            {"op", "set"},
            {"path", "address_objects.branch.value"},
            {"value", {{"type", "string"}, {"data", "203.0.113.0/24"}}},
        },
        {
            {"op", "remove"},
            {"path", "address_objects"},
            {"entries", nlohmann::json::array({"office"})},
        },
    }));
    std::get<DraftDeleteOperation>(v2_draft.structural_operations.back()).entity_id = "address-99";
    assert(build_transaction_v2_operations(v2_draft, transaction_snapshot).error_code ==
           "transaction.invalid_draft");
    v2_draft.structural_operations.pop_back();
    std::get<DraftCreateOperation>(v2_draft.structural_operations.front()).fields["name"] =
        std::string("unsafe.path");
    assert(build_transaction_v2_operations(v2_draft, transaction_snapshot).error_code ==
           "transaction.invalid_draft");

    ConfigProfile detection_profile;
    detection_profile.id = "detection-0";
    detection_profile.name = "baseline-detection";
    detection_profile.type = "detection";
    detection_profile.detection = ConfigDetectionProfile{
        .mode = 1U,
        .engines_enabled = true,
        .knowledge_base_enabled = false,
    };
    transaction_snapshot.profiles.push_back(std::move(detection_profile));
    v2_draft.structural_operations = {
        DraftCreateOperation{
            .local_id = "create-detection-1",
            .collection = "detection_profiles",
            .client_id = "new-detection",
            .parent_id = std::nullopt,
            .position = {DraftPositionKind::Last, std::nullopt},
            .fields = {
                {"name", std::string("strict-detection")},
                {"mode", std::int64_t{2}},
            },
        },
        DraftDeleteOperation{
            .local_id = "delete-detection-1",
            .collection = "detection_profiles",
            .entity_id = "detection-0",
        },
    };
    const auto named_envelope = build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(named_envelope.body);
    assert(nlohmann::json::parse(*named_envelope.body) == nlohmann::json::array({
        {{"op", "add"}, {"path", "detection_profiles"}, {"name", "strict-detection"}},
        {
            {"op", "set"},
            {"path", "detection_profiles.strict-detection.mode"},
            {"value", {{"type", "int"}, {"data", 2}}},
        },
        {
            {"op", "remove"},
            {"path", "detection_profiles"},
            {"entries", nlohmann::json::array({"baseline-detection"})},
        },
    }));

    ConfigProfile auth_profile;
    auth_profile.id = "auth-0";
    auth_profile.name = "legacy-auth";
    auth_profile.type = "authentication";
    auth_profile.authentication = ConfigAuthProfile{
        .authenticate = true,
        .resolve = true,
        .identity_count = 1U,
        .identities = {{
            .name = "old_user", .detection_profile = "", .content_profile = "",
            .tls_profile = "inspect", .alg_dns_profile = "",
        }},
        .profile_references = {},
        .private_profile_ids = {},
    };
    transaction_snapshot.profiles.push_back(std::move(auth_profile));
    v2_draft.structural_operations.clear();
    v2_draft.changes = {{
        "auth_profiles.[0].identities", DraftAuthIdentities{{
            .name = "new_user", .detection_profile = "strict-detection",
            .content_profile = "capture", .tls_profile = "inspect",
            .alg_dns_profile = "resolver",
        }},
    }};
    const auto auth_identity_envelope = build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(auth_identity_envelope.body);
    assert(nlohmann::json::parse(*auth_identity_envelope.body) == nlohmann::json::array({
        {
            {"op", "remove"}, {"path", "auth_profiles.legacy-auth.identities"},
            {"entries", nlohmann::json::array({"old_user"})},
        },
        {{"op", "add"}, {"path", "auth_profiles.legacy-auth.identities"}, {"name", "new_user"}},
        {
            {"op", "set"}, {"path", "auth_profiles.legacy-auth.identities.new_user.detection_profile"},
            {"value", {{"type", "string"}, {"data", "strict-detection"}}},
        },
        {
            {"op", "set"}, {"path", "auth_profiles.legacy-auth.identities.new_user.content_profile"},
            {"value", {{"type", "string"}, {"data", "capture"}}},
        },
        {
            {"op", "set"}, {"path", "auth_profiles.legacy-auth.identities.new_user.tls_profile"},
            {"value", {{"type", "string"}, {"data", "inspect"}}},
        },
        {
            {"op", "set"}, {"path", "auth_profiles.legacy-auth.identities.new_user.alg_dns_profile"},
            {"value", {{"type", "string"}, {"data", "resolver"}}},
        },
    }));

    v2_draft.changes.clear();
    v2_draft.structural_operations = {DraftCreateOperation{
        .local_id = "create-auth-1",
        .collection = "auth_profiles",
        .client_id = "new-auth",
        .parent_id = std::nullopt,
        .position = {DraftPositionKind::Last, std::nullopt},
        .fields = {
            {"name", std::string("branch-auth")}, {"authenticate", true}, {"resolve", false},
            {"identities", DraftAuthIdentities{{
                .name = "branch_user", .detection_profile = "strict-detection",
                .content_profile = "", .tls_profile = "", .alg_dns_profile = "",
            }}},
        },
    }};
    const auto auth_create_envelope = build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(auth_create_envelope.body);
    const auto auth_create_operations = nlohmann::json::parse(*auth_create_envelope.body);
    assert(auth_create_operations[0] == nlohmann::json({
        {"op", "add"}, {"path", "auth_profiles"}, {"name", "branch-auth"},
    }));
    assert(auth_create_operations[2] == nlohmann::json({
        {"op", "add"}, {"path", "auth_profiles.branch-auth.identities"}, {"name", "branch_user"},
    }));

    const auto policy_row = [](std::string id, std::string name) {
        ConfigPolicy policy;
        policy.id = std::move(id);
        policy.name = std::move(name);
        return policy;
    };
    transaction_snapshot.policies = {
        policy_row("policy-0", "first"),
        policy_row("policy-1", "second"),
        policy_row("policy-2", "third"),
    };
    v2_draft.changes = {{"policy.[1].action", std::string("deny")}};
    v2_draft.structural_operations = {
        DraftCreateOperation{
            .local_id = "create-policy-1",
            .collection = "policy",
            .client_id = "new-policy",
            .parent_id = std::nullopt,
            .position = {DraftPositionKind::Before, "policy-1"},
            .fields = {
                {"action", std::string("accept")},
                {"name", std::string("inserted")},
            },
        },
        DraftMoveOperation{
            .local_id = "move-policy-1",
            .collection = "policy",
            .entity_id = "policy-2",
            .position = {DraftPositionKind::First, std::nullopt},
        },
        DraftDeleteOperation{
            .local_id = "delete-policy-1",
            .collection = "policy",
            .entity_id = "policy-0",
        },
    };
    const auto policy_envelope = build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(policy_envelope.body);
    assert(nlohmann::json::parse(*policy_envelope.body) == nlohmann::json::array({
        {
            {"op", "set"}, {"path", "policy.[1].action"},
            {"value", {{"type", "string"}, {"data", "deny"}}},
        },
        {{"op", "add"}, {"path", "policy"}, {"name", ""}},
        {
            {"op", "set"}, {"path", "policy.[3].action"},
            {"value", {{"type", "string"}, {"data", "accept"}}},
        },
        {
            {"op", "set"}, {"path", "policy.[3].name"},
            {"value", {{"type", "string"}, {"data", "inserted"}}},
        },
        {
            {"op", "move"}, {"path", "policy"}, {"source", 3}, {"target", 1},
            {"position", "before"},
        },
        {
            {"op", "move"}, {"path", "policy"}, {"source", 3}, {"target", 0},
            {"position", "before"},
        },
        {
            {"op", "remove"}, {"path", "policy"},
            {"entries", nlohmann::json::array({"1"})},
        },
    }));

    transaction_snapshot.settings = ConfigSystemSettings{};
    v2_draft.changes = {
        {"settings.http_api.port", std::int64_t{55555}},
        {"settings.http_api.keys", std::vector<std::string>{"administrator-key"}},
        {"settings.webhook.url", std::string("https://events.example/")},
    };
    v2_draft.structural_operations.clear();
    const auto optional_settings_envelope =
        build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(optional_settings_envelope.body);
    assert(nlohmann::json::parse(*optional_settings_envelope.body) == nlohmann::json::array({
        {{"op", "add"}, {"path", "settings"}, {"name", "http_api"}},
        {{"op", "add"}, {"path", "settings"}, {"name", "webhook"}},
        {
            {"op", "set"}, {"path", "settings.http_api.port"},
            {"value", {{"type", "int"}, {"data", 55555}}},
        },
        {
            {"op", "set"}, {"path", "settings.http_api.keys"},
            {"value", {{"type", "string_array"}, {"data", {"administrator-key"}}}},
        },
        {
            {"op", "set"}, {"path", "settings.webhook.url"},
            {"value", {{"type", "string"}, {"data", "https://events.example/"}}},
        },
    }));
    transaction_snapshot.settings->present_groups = {"http_api"};
    const auto existing_optional_settings_envelope =
        build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(existing_optional_settings_envelope.body);
    const auto existing_optional_operations =
        nlohmann::json::parse(*existing_optional_settings_envelope.body);
    assert(existing_optional_operations.front() == nlohmann::json({
        {"op", "add"}, {"path", "settings"}, {"name", "webhook"},
    }));

    transaction_snapshot.settings->interface_roles = {
        {.id = "interface-role-0", .description = "LAN", .match_type = "if_name",
         .match = "lan0", .role = "inside"},
        {.id = "interface-role-1", .description = "WAN", .match_type = "if_name",
         .match = "wan0", .role = "outside"},
    };
    v2_draft.changes = {
        {"settings.interfaces.[1].role", std::string("internet")},
    };
    v2_draft.structural_operations = {
        DraftCreateOperation{
            .local_id = "create-interface-role-1",
            .collection = "settings.interfaces",
            .client_id = "new-interface-role",
            .parent_id = std::nullopt,
            .position = {DraftPositionKind::Before, "interface-role-1"},
            .fields = {
                {"description", std::string("DMZ")},
                {"match_type", std::string("if_name")},
                {"match", std::string("dmz0")},
                {"role", std::string("dmz")},
            },
        },
        DraftDeleteOperation{
            .local_id = "delete-interface-role-1",
            .collection = "settings.interfaces",
            .entity_id = "interface-role-0",
        },
    };
    const auto interface_role_envelope =
        build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(interface_role_envelope.body);
    assert(nlohmann::json::parse(*interface_role_envelope.body) == nlohmann::json::array({
        {
            {"op", "set"}, {"path", "settings.interfaces.[1].role"},
            {"value", {{"type", "string"}, {"data", "internet"}}},
        },
        {{"op", "add"}, {"path", "settings.interfaces"}, {"name", ""}},
        {
            {"op", "set"}, {"path", "settings.interfaces.[2].description"},
            {"value", {{"type", "string"}, {"data", "DMZ"}}},
        },
        {
            {"op", "set"}, {"path", "settings.interfaces.[2].match"},
            {"value", {{"type", "string"}, {"data", "dmz0"}}},
        },
        {
            {"op", "set"}, {"path", "settings.interfaces.[2].match_type"},
            {"value", {{"type", "string"}, {"data", "if_name"}}},
        },
        {
            {"op", "set"}, {"path", "settings.interfaces.[2].role"},
            {"value", {{"type", "string"}, {"data", "dmz"}}},
        },
        {
            {"op", "move"}, {"path", "settings.interfaces"}, {"source", 2},
            {"target", 1}, {"position", "before"},
        },
        {
            {"op", "remove"}, {"path", "settings.interfaces"},
            {"entries", nlohmann::json::array({"0"})},
        },
    }));

    transaction_snapshot.networking = ConfigNetworkingSettings{};
    transaction_snapshot.networking->bypass = {
        {.id = "network-bypass-0", .source = "10.0.0.0/8", .destination = "192.0.2.1", .port = 443U},
    };
    v2_draft.changes = {
        {"networking.table", std::string("edge_proxy")},
        {"networking.control_socket", std::string{}},
        {"networking.tenant_index", std::int64_t{7}},
        {"networking.tenant_ranges", std::vector<std::string>{"10.0.0.0/8", "2001:db8::/32"}},
        {"networking.bypass.[0].port", std::int64_t{8443}},
    };
    v2_draft.structural_operations = {
        DraftCreateOperation{
            .local_id = "create-network-bypass-1",
            .collection = "networking.bypass",
            .client_id = "new-network-bypass",
            .parent_id = std::nullopt,
            .position = {DraftPositionKind::First, std::nullopt},
            .fields = {
                {"source", std::string("10.1.0.0/16")},
                {"destination", std::string("198.51.100.10")},
                {"port", std::int64_t{443}},
            },
        },
    };
    const auto network_bypass_envelope =
        build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(network_bypass_envelope.body);
    const auto network_bypass_operations = nlohmann::json::parse(*network_bypass_envelope.body);
    assert(network_bypass_operations[0]["path"] == "networking.table");
    assert(network_bypass_operations[0]["value"]["data"] == "edge_proxy");
    assert(network_bypass_operations[1] == nlohmann::json({
        {"op", "remove"}, {"path", "networking"},
        {"entries", nlohmann::json::array({"control_socket"})},
    }));
    assert(network_bypass_operations[2]["path"] == "networking.tenant_index");
    assert(network_bypass_operations[2]["value"]["data"] == 7);
    assert(network_bypass_operations[3]["path"] == "networking.tenant_ranges");
    assert(network_bypass_operations[3]["value"]["data"] ==
           nlohmann::json::array({"10.0.0.0/8", "2001:db8::/32"}));
    assert(network_bypass_operations[4]["path"] == "networking.bypass.[0].port");
    assert(network_bypass_operations[5] == nlohmann::json({
        {"op", "add"}, {"path", "networking.bypass"}, {"name", ""},
    }));
    assert(network_bypass_operations.back() == nlohmann::json({
        {"op", "move"}, {"path", "networking.bypass"}, {"source", 1},
        {"target", 0}, {"position", "before"},
    }));

    v2_draft.changes = {
        {"networking.tenant_ranges", std::vector<std::string>{}},
        {"networking.interfaces", std::vector<std::string>{}},
    };
    v2_draft.structural_operations.clear();
    const auto network_scope_defaults_envelope =
        build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(network_scope_defaults_envelope.body);
    assert(nlohmann::json::parse(*network_scope_defaults_envelope.body) == nlohmann::json::array({
        {
            {"op", "remove"}, {"path", "networking"},
            {"entries", nlohmann::json::array({"tenant_ranges"})},
        },
        {
            {"op", "set"}, {"path", "networking.interfaces"},
            {"value", {{"type", "string_array"}, {"data", nlohmann::json::array()}}},
        },
    }));

    ConfigProfile content_profile;
    content_profile.id = "content-0";
    content_profile.name = "capture";
    content_profile.type = "content";
    ConfigContentProfile content;
    ConfigContentRule first_rule;
    first_rule.id = "content-rule-0-0";
    ConfigContentRule second_rule;
    second_rule.id = "content-rule-0-1";
    content.rules = {first_rule, second_rule};
    content_profile.content = std::move(content);
    transaction_snapshot.profiles.push_back(std::move(content_profile));
    v2_draft.changes = {
        {"content_profiles.[0].content_rules.[1].fill_length", true},
    };
    v2_draft.structural_operations = {
        DraftCreateOperation{
            .local_id = "create-content-rule-1",
            .collection = "content_profiles.content_rules",
            .client_id = "new-content-rule",
            .parent_id = "content-0",
            .position = {DraftPositionKind::Before, "content-rule-0-1"},
            .fields = {
                {"fill_length", true},
                {"match", std::string("branch")},
            },
        },
        DraftMoveOperation{
            .local_id = "move-content-rule-1",
            .collection = "content_profiles.content_rules",
            .entity_id = "content-rule-0-0",
            .position = {DraftPositionKind::Last, std::nullopt},
        },
        DraftDeleteOperation{
            .local_id = "delete-content-rule-1",
            .collection = "content_profiles.content_rules",
            .entity_id = "content-rule-0-1",
        },
    };
    const auto content_rule_envelope = build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(content_rule_envelope.body);
    assert(nlohmann::json::parse(*content_rule_envelope.body) == nlohmann::json::array({
        {
            {"op", "set"},
            {"path", "content_profiles.capture.content_rules.[1].fill_length"},
            {"value", {{"type", "bool"}, {"data", true}}},
        },
        {{"op", "add"}, {"path", "content_profiles.capture.content_rules"}, {"name", ""}},
        {
            {"op", "set"},
            {"path", "content_profiles.capture.content_rules.[2].fill_length"},
            {"value", {{"type", "bool"}, {"data", true}}},
        },
        {
            {"op", "set"},
            {"path", "content_profiles.capture.content_rules.[2].match"},
            {"value", {{"type", "string"}, {"data", "branch"}}},
        },
        {
            {"op", "move"}, {"path", "content_profiles.capture.content_rules"},
            {"source", 2}, {"target", 1}, {"position", "before"},
        },
        {
            {"op", "move"}, {"path", "content_profiles.capture.content_rules"},
            {"source", 0}, {"target", 2}, {"position", "after"},
        },
        {
            {"op", "remove"}, {"path", "content_profiles.capture.content_rules"},
            {"entries", nlohmann::json::array({"1"})},
        },
    }));

    ConfigSignature signature;
    signature.id = "starttls-signature-0";
    signature.kind = "starttls";
    signature.name = "smtp/starttls";
    ConfigSignatureFlowStep first_step;
    first_step.id = "starttls-signature-0-flow-0";
    ConfigSignatureFlowStep second_step;
    second_step.id = "starttls-signature-0-flow-1";
    signature.flow = {first_step, second_step};
    ConfigSecurityAssets transaction_security_assets;
    transaction_security_assets.signatures.push_back(std::move(signature));
    transaction_snapshot.security_assets = std::move(transaction_security_assets);
    v2_draft.changes = {
        {"starttls_signatures.[0].flow.[1].bytes_max", std::int64_t{64}},
    };
    v2_draft.structural_operations = {
        DraftCreateOperation{
            .local_id = "create-signature-1",
            .collection = "starttls_signatures",
            .client_id = "new-signature",
            .parent_id = std::nullopt,
            .position = {DraftPositionKind::Last, std::nullopt},
            .fields = {
                {"cat", std::string("mail")},
                {"name", std::string("imap/starttls")},
                {"side", std::string("server")},
            },
        },
        DraftCreateOperation{
            .local_id = "create-signature-flow-1",
            .collection = "starttls_signatures.flow",
            .client_id = "new-signature-flow",
            .parent_id = "new-signature",
            .position = {DraftPositionKind::Last, std::nullopt},
            .fields = {
                {"bytes_max", std::int64_t{32}},
                {"bytes_start", std::int64_t{0}},
                {"side", std::string("r")},
                {"signature", std::string("private matcher")},
                {"type", std::string("regex")},
            },
        },
        DraftMoveOperation{
            .local_id = "move-signature-flow-1",
            .collection = "starttls_signatures.flow",
            .entity_id = "starttls-signature-0-flow-0",
            .position = {DraftPositionKind::Last, std::nullopt},
        },
        DraftDeleteOperation{
            .local_id = "delete-signature-flow-1",
            .collection = "starttls_signatures.flow",
            .entity_id = "starttls-signature-0-flow-1",
        },
        DraftDeleteOperation{
            .local_id = "delete-signature-1",
            .collection = "starttls_signatures",
            .entity_id = "starttls-signature-0",
        },
    };
    const auto signature_envelope = build_transaction_v2_operations(v2_draft, transaction_snapshot);
    assert(signature_envelope.body);
    assert(nlohmann::json::parse(*signature_envelope.body) == nlohmann::json::array({
        {
            {"op", "set"}, {"path", "starttls_signatures.[0].flow.[1].bytes_max"},
            {"value", {{"type", "int"}, {"data", 64}}},
        },
        {{"op", "add"}, {"path", "starttls_signatures"}, {"name", "imap/starttls"}},
        {
            {"op", "set"}, {"path", "starttls_signatures.[1].cat"},
            {"value", {{"type", "string"}, {"data", "mail"}}},
        },
        {
            {"op", "set"}, {"path", "starttls_signatures.[1].name"},
            {"value", {{"type", "string"}, {"data", "imap/starttls"}}},
        },
        {
            {"op", "set"}, {"path", "starttls_signatures.[1].side"},
            {"value", {{"type", "string"}, {"data", "server"}}},
        },
        {{"op", "add"}, {"path", "starttls_signatures.[1].flow"}, {"name", ""}},
        {
            {"op", "set"}, {"path", "starttls_signatures.[1].flow.[0].bytes_max"},
            {"value", {{"type", "int"}, {"data", 32}}},
        },
        {
            {"op", "set"}, {"path", "starttls_signatures.[1].flow.[0].bytes_start"},
            {"value", {{"type", "int"}, {"data", 0}}},
        },
        {
            {"op", "set"}, {"path", "starttls_signatures.[1].flow.[0].side"},
            {"value", {{"type", "string"}, {"data", "r"}}},
        },
        {
            {"op", "set"}, {"path", "starttls_signatures.[1].flow.[0].signature"},
            {"value", {{"type", "string"}, {"data", "private matcher"}}},
        },
        {
            {"op", "set"}, {"path", "starttls_signatures.[1].flow.[0].type"},
            {"value", {{"type", "string"}, {"data", "regex"}}},
        },
        {
            {"op", "move"}, {"path", "starttls_signatures.[0].flow"},
            {"source", 0}, {"target", 1}, {"position", "after"},
        },
        {
            {"op", "remove"}, {"path", "starttls_signatures.[0].flow"},
            {"entries", nlohmann::json::array({"0"})},
        },
        {
            {"op", "remove"}, {"path", "starttls_signatures"},
            {"entries", nlohmann::json::array({"0"})},
        },
    }));

    auto oversized_transaction = ready_transaction;
    oversized_transaction.maximum_request_bytes = 64U;
    assert(build_transaction_envelope(
        transaction_draft, TransactionMode::Commit, idempotency_key, oversized_transaction)
        .error_code == "transaction.request_too_large");

    const std::string committed_revision = "sha256:" + std::string(64U, '2');
    const nlohmann::json success_document{{"success", {
        {"revision", committed_revision},
        {"previous_revision", *transaction_draft.base_revision},
        {"validated_operations", 2U},
        {"restart", "not-required"},
        {"warnings", nlohmann::json::array({"bounded warning"})},
    }}};
    const auto success_response = success_document.dump();
    const auto transaction_success = parse_transaction_response(
        200L, success_response, TransactionMode::Commit, *transaction_draft.base_revision, 2U);
    assert(transaction_success.state == "succeeded");
    assert(transaction_success.revision == committed_revision);
    assert(transaction_success.warning_count == 1U);
    assert(parse_transaction_response(
        409L, R"({"error":{"code":"revision_conflict","message":"redacted"}})",
        TransactionMode::Commit, *transaction_draft.base_revision, 2U).state ==
        "conflict");
    assert(parse_transaction_response(
        422L, R"({"error":{"code":"invalid\ncode"}})", TransactionMode::Validate,
        *transaction_draft.base_revision, 2U).state == "invalid-response");
    assert(parse_transaction_response(
        200L, success_response, TransactionMode::Commit, *transaction_draft.base_revision, 1U).state ==
        "invalid-response");
    auto validation_success_document = success_document;
    validation_success_document["success"]["revision"] = *transaction_draft.base_revision;
    assert(parse_transaction_response(
        200L, validation_success_document.dump(), TransactionMode::Validate,
        *transaction_draft.base_revision, 2U).state == "succeeded");

    SmithproxyMonitor unconfigured_monitor{std::nullopt, true};
    assert(unconfigured_monitor.validate_transaction(transaction_draft).state == "unavailable");
    assert(unconfigured_monitor.commit_transaction(transaction_draft, idempotency_key).state ==
           "unavailable");
    assert(!unconfigured_monitor.note_config_committed(canonical_revision_b));
    SmithproxyMonitor undiscovered_monitor{SmithproxyConfig{
        .api_url = "https://127.0.0.1:1",
        .api_credential = std::make_shared<RuntimeCredentialPair>(
            "not-sent-before-capability-readiness"),
        .ca_cert = "/nonexistent",
    }, true};
    assert(undiscovered_monitor.validate_transaction(transaction_draft).state == "unavailable");
    assert(undiscovered_monitor.commit_transaction(transaction_draft, idempotency_key).state ==
           "unavailable");
    assert(!undiscovered_monitor.note_config_committed("revision-8"));
    assert(undiscovered_monitor.note_config_committed(canonical_revision_b));
    assert(undiscovered_monitor.status().config_snapshot.state == "starting");
    assert(undiscovered_monitor.status().config_snapshot.revision == std::nullopt);

    const auto metrics = parse_listener_metrics(R"({"listeners":[
        {"name":"tcp","workers":2,"sessions_total":12,"sessions_active":3,
         "bytes_up":1024,"bytes_down":2048},
        {"name":"tls","workers":1,"sessions_total":7,"sessions_active":1,
         "bytes_up":512,"bytes_down":256}
    ]})");
    assert(metrics.metrics);
    assert(metrics.metrics->listeners.size() == 2U);
    assert(metrics.metrics->workers == 3U);
    assert(metrics.metrics->sessions_total == 19U);
    assert(metrics.metrics->sessions_active == 4U);
    assert(metrics.metrics->bytes_up == 1536U);
    assert(metrics.metrics->bytes_down == 2304U);
    assert(!parse_listener_metrics("not json").metrics);
    assert(!parse_listener_metrics(R"({"listeners":[{"name":"tcp","workers":1,
        "sessions_total":1,"sessions_active":2,"bytes_up":0,"bytes_down":0}]})").metrics);
    assert(!parse_listener_metrics(R"({"listeners":[
        {"name":"tcp","workers":1,"sessions_total":1,"sessions_active":0,"bytes_up":0,"bytes_down":0},
        {"name":"tcp","workers":1,"sessions_total":1,"sessions_active":0,"bytes_up":0,"bytes_down":0}
    ]})").metrics);

    const auto tls_cache = parse_tls_cache_metrics(R"({"cache_size":42,"max_size":1000})");
    assert(tls_cache.metrics);
    assert(tls_cache.metrics->size == 42U);
    assert(tls_cache.metrics->capacity == 1000U);
    assert(!parse_tls_cache_metrics(R"({"cache_size":1001,"max_size":1000})").metrics);
    assert(!parse_tls_cache_metrics(R"({"cache_size":-1,"max_size":1000})").metrics);

    const auto activity = parse_live_sessions(R"([
        {"oid":"private-session","origin":"tls acceptor","policy":"internal-policy",
         "classification":{"sift":["HTTPS"],"lored":["Web browsing"],"lored_status":"classified"},
         "left":[{"host":"10.0.0.10","port":"43100","com":"tls"}],
         "right":[{"host":"private.example","port":"443","com":"tls"}],
         "stats":{"speed":{"up":100,"down":200},
                  "counters":{"bytes_up":1000,"bytes_down":2000}}},
        {"oid":"another-session","origin":"tls acceptor","policy":"other-policy",
         "left":[{"host":"10.0.0.11","port":"43101","com":"tls"}],
         "right":[{"host":"secret.example","port":"443","com":"tls"}],
         "stats":{"speed":{"up":50,"down":75},
                  "counters":{"bytes_up":500,"bytes_down":750}}}
    ])");
    assert(activity.snapshot);
    assert(activity.snapshot->total == 2U);
    assert(activity.snapshot->speed_up == 150U);
    assert(activity.snapshot->speed_down == 275U);
    assert(activity.snapshot->protocols.size() == 1U);
    assert(activity.snapshot->protocols.front().protocol == "tls");
    assert(activity.snapshot->protocols.front().sessions == 2U);
    assert(activity.snapshot->entries.size() == 2U);
    assert(activity.snapshot->entries.front().id == "another-session");
    assert(activity.snapshot->entries.front().source_address == "10.0.0.11");
    assert(activity.snapshot->entries.front().destination_address == "secret.example");
    assert(activity.snapshot->entries.front().policy == "other-policy");
    assert(activity.snapshot->entries.back().sift_classifications == std::vector<std::string>{"HTTPS"});
    assert(activity.snapshot->entries.back().lored_classifications == std::vector<std::string>{"Web browsing"});
    assert(activity.snapshot->entries.back().lored_status == "classified");
    assert(!parse_live_sessions("not json").snapshot);
    assert(!parse_live_sessions(R"([{"left":[{"com":"tls"}],"right":[{"com":"tls"}],
        "stats":{"speed":{"up":-1,"down":0},"counters":{"bytes_up":0,"bytes_down":0}}}])").snapshot);
    assert(!parse_live_sessions(R"([
        {"oid":"duplicate","policy":"one","left":[{"host":"10.0.0.1","port":"1","com":"tcp"}],
         "right":[{"host":"10.0.0.2","port":"2","com":"tcp"}],
         "stats":{"speed":{"up":0,"down":0},"counters":{"bytes_up":0,"bytes_down":0}}},
        {"oid":"duplicate","policy":"two","left":[{"host":"10.0.0.3","port":"3","com":"tcp"}],
         "right":[{"host":"10.0.0.4","port":"4","com":"tcp"}],
         "stats":{"speed":{"up":0,"down":0},"counters":{"bytes_up":0,"bytes_down":0}}}
    ])").snapshot);
    assert(!parse_live_sessions(R"([
        {"oid":"invalid-classification","policy":"one",
         "classification":{"sift":["HTTPS","HTTPS"],"lored":[]},
         "left":[{"host":"10.0.0.1","port":"1","com":"tcp"}],
         "right":[{"host":"10.0.0.2","port":"2","com":"tcp"}],
         "stats":{"speed":{"up":0,"down":0},"counters":{"bytes_up":0,"bytes_down":0}}}
    ])").snapshot);

    const auto observed_at = std::chrono::system_clock::time_point{std::chrono::seconds{100}};
    auto previous_sessions = *activity.snapshot;
    for (auto& entry : previous_sessions.entries) {
        entry.first_seen_at = observed_at - std::chrono::seconds{20};
        entry.last_seen_at = observed_at - std::chrono::seconds{10};
    }
    auto current_sessions = *activity.snapshot;
    current_sessions.entries.erase(current_sessions.entries.begin());
    reconcile_live_sessions(current_sessions, previous_sessions, observed_at);
    assert(current_sessions.entries.size() == 2U);
    assert(current_sessions.entries.front().active);
    assert(current_sessions.entries.front().first_seen_at == observed_at - std::chrono::seconds{20});
    assert(!current_sessions.entries.back().active);
    assert(current_sessions.entries.back().closed_at == observed_at);

    LiveSessions after_retention;
    reconcile_live_sessions(
        after_retention, current_sessions, observed_at + std::chrono::minutes{6});
    // The previously closed session expires, while the previously active
    // session is observed closing at this successful empty poll.
    assert(after_retention.entries.size() == 1U);
    assert(!after_retention.entries.front().active);
    assert(after_retention.entries.front().closed_at == observed_at + std::chrono::minutes{6});

    LiveSessions fully_expired;
    reconcile_live_sessions(
        fully_expired, after_retention, observed_at + std::chrono::minutes{12});
    assert(fully_expired.entries.empty());

    const auto neighbors = parse_neighbor_metrics(R"([
        {"hostname":"private.example","tags":"office","last_seen":1,"stats":[
            {"relative_days":0,"counter":3,"bytes_up":100,"bytes_down":200,"labels":["tls","browser"]},
            {"relative_days":7,"counter":2,"bytes_up":50,"bytes_down":75}]},
        {"hostname":"another.private","tags":"","last_seen":1,"stats":[
            {"relative_days":3,"counter":4,"bytes_up":10,"bytes_down":20}]}
    ])");
    assert(neighbors.metrics);
    assert(neighbors.metrics->hosts_total == 2U);
    assert(neighbors.metrics->active_today == 1U);
    assert(neighbors.metrics->active_week == 2U);
    assert(neighbors.metrics->observations == 9U);
    assert(neighbors.metrics->bytes_down == 295U);
    assert(neighbors.metrics->entries.size() == 2U);
    assert(neighbors.metrics->entries.front().hostname == "private.example");
    assert(neighbors.metrics->entries.front().samples.front().labels.size() == 2U);
    assert(!parse_neighbor_metrics(R"([{"hostname":"duplicate","tags":"","last_seen":1,"stats":[]},
        {"hostname":"duplicate","tags":"","last_seen":1,"stats":[]}])").metrics);

    const auto interfaces = parse_interface_metrics(R"({
        "schema_version":1,"state":"ready","generation":42,"snapshot_valid":true,"roles_valid":true,
        "route_generation":8,"role_generation":3,"route_changed_at":"2026-11-12T10:00:00Z",
        "role_changed_at":"2026-11-12T10:00:01Z","sampled_at_unix_ms":1793239515319,
        "synchronization":{"running":true,"attempts":2,"successes":2,"errors":0,
            "event_datagrams":15,"changed_event_datagrams":4},
        "totals":{"interfaces":2,"addresses":3,"ipv4_addresses":2,"ipv6_addresses":1},
        "snapshot_valid":true,"interfaces":[
            {"ifindex":1,"name":"lo","role":"Local","flags":73,"uplink":false,"addresses":[
                {"family":"IPv4","address":"127.0.0.1","prefix_length":8,"scope":254,"flags":128},
                {"family":"IPv6","address":"::1","prefix_length":128,"scope":254,"flags":128}]},
            {"ifindex":2,"name":"eth0","role":"Outside","flags":69699,"uplink":true,"addresses":[
                {"family":"IPv4","address":"192.0.2.2","prefix_length":24,"scope":0,"flags":128}]}],
        "last_error":"","last_error_code":null})");
    assert(interfaces.metrics);
    assert(interfaces.metrics->generation == 42U);
    assert(interfaces.metrics->interfaces == 2U);
    assert(interfaces.metrics->addresses == 3U);
    assert(interfaces.metrics->inventory.size() == 2U);
    assert(interfaces.metrics->inventory.back().name == "eth0");
    assert(interfaces.metrics->inventory.back().uplink);
    assert(interfaces.metrics->changed_event_datagrams == 4U);
    const auto event_error = parse_interface_metrics(R"({
        "schema_version":1,"state":"degraded","generation":42,"snapshot_valid":false,"roles_valid":false,
        "route_generation":8,"role_generation":3,"route_changed_at":null,"role_changed_at":null,
        "sampled_at_unix_ms":1793239515319,
        "synchronization":{"running":true,"attempts":2,"successes":2,"errors":3,
            "event_datagrams":15,"changed_event_datagrams":4},
        "totals":{"interfaces":1,"addresses":1,"ipv4_addresses":1,"ipv6_addresses":0},
        "interfaces":[{"ifindex":2,"name":"eth0","role":"Outside","flags":69699,
            "uplink":true,"addresses":[{"family":"IPv4","address":"192.0.2.2",
            "prefix_length":24,"scope":0,"flags":128}]}],
        "last_error":"netlink receive failed","last_error_code":"network-context-error"})");
    assert(event_error.metrics);
    assert(event_error.metrics->synchronization_errors == 3U);
    assert(event_error.metrics->last_error_detail == "netlink receive failed");
    assert(!parse_interface_metrics(R"({
        "schema_version":1,"state":"ready","generation":1,"sampled_at_unix_ms":1,
        "synchronization":{"running":true,"attempts":1,"successes":2,"errors":0,
            "event_datagrams":1,"changed_event_datagrams":0},
        "totals":{"interfaces":1,"addresses":1,"ipv4_addresses":1,"ipv6_addresses":0},
        "last_error_code":null})").metrics);
    assert(!parse_interface_metrics(R"({
        "schema_version":1,"state":"ready","generation":1,"sampled_at_unix_ms":1,
        "synchronization":{"running":true,"attempts":1,"successes":1,"errors":0,
            "event_datagrams":1,"changed_event_datagrams":0},
        "totals":{"interfaces":1,"addresses":1,"ipv4_addresses":1,"ipv6_addresses":0},
        "last_error_code":"raw kernel error"})").metrics);
    assert(!parse_interface_metrics(R"({
        "schema_version":1,"state":"ready","generation":1,
        "sampled_at_unix_ms":9007199254740991,
        "synchronization":{"running":true,"attempts":1,"successes":1,"errors":0,
            "event_datagrams":1,"changed_event_datagrams":0},
        "totals":{"interfaces":1,"addresses":1,"ipv4_addresses":1,"ipv6_addresses":0},
        "last_error_code":null})").metrics);

    const auto configuration = parse_config_snapshot(
        R"({"success":{"policy":[{"name":"office policy","disabled":"0","proto":"tcp","src":["office"],"sport":["any"],"dst":["internet"],"dport":["https"],"features":["sinkhole"],"action":"accept","nat":"masquerade","routing":"main","tls_profile":"inspect"}]}})",
        R"({"success":{"address_objects":{"office":{"type":"cidr","value":"10.0.0.0/24"},"internet":{"type":"fqdn","value":"example.test"}}}})",
        R"({"success":{"port_objects":{"https":{"start":"443","end":"443"}}}})",
        R"({"success":{"proto_objects":{"tcp":{"id":"6"}}}})");
    assert(configuration.snapshot);
    assert(configuration.snapshot->policies.size() == 1U);
    assert(configuration.snapshot->policies.front().name == "office policy");
    assert(configuration.snapshot->policies.front().enabled);
    assert(configuration.snapshot->policies.front().features == std::vector<std::string>{"sinkhole"});
    assert(configuration.snapshot->policies.front().sources == std::vector<std::string>{"office"});
    assert(configuration.snapshot->addresses.size() == 2U);
    assert(configuration.snapshot->addresses.front().transaction_value_field == "value");
    assert(configuration.snapshot->ports.front().start == 443U);
    assert(configuration.snapshot->protocols.front().number == 6U);
    const auto invalid_protocol_zero = parse_config_snapshot(
        R"({"success":{"policy":[]}})",
        R"({"success":{"address_objects":{}}})",
        R"({"success":{"port_objects":{}}})",
        R"({"success":{"proto_objects":{"reserved":{"id":"0"}}}})");
    assert(!invalid_protocol_zero.snapshot);

    const auto legacy_address = parse_config_snapshot(
        R"({"success":{"policy":[]}})",
        R"({"success":{"address_objects":{"legacy":{"type":"0","cidr":"192.0.2.1/32"}}}})",
        R"({"success":{"port_objects":{}}})",
        R"({"success":{"proto_objects":{}}})");
    assert(legacy_address.snapshot);
    assert(legacy_address.snapshot->addresses.front().type == "cidr");
    assert(legacy_address.snapshot->addresses.front().transaction_value_field == "cidr");
    assert(!parse_config_snapshot("{}", "{}", "{}", "{}").snapshot);
    assert(!parse_config_snapshot(
        R"({"success":{"policy":[]}})", R"({"success":{"address_objects":{}}})",
        R"({"success":{"port_objects":{"bad":{"start":"2","end":"1"}}}})",
        R"({"success":{"proto_objects":{}}})").snapshot);
    const auto profiles = parse_config_profiles(
        R"({"success":{"tls_profiles":{"inspect":{},"bypass":{}}}})",
        "tls_profiles", "tls");
    assert(profiles.profiles);
    assert(profiles.profiles->size() == 2U);
    assert(profiles.profiles->front().type == "tls");
    assert(!parse_config_profiles("{}", "tls_profiles", "tls").profiles);
    const auto routing_profiles = parse_config_profiles(
        R"({"success":{"routing":{"main":{"dnat_address":["internet"],"dnat_port":["https"],"dnat_lb_method":"sticky-l4","rewrite_sni":"old.example","rewrite_sni_to":"new.example"}}}})",
        "routing", "routing");
    assert(routing_profiles.profiles);
    assert(routing_profiles.profiles->front().routing);
    assert(routing_profiles.profiles->front().routing->destination_addresses ==
           std::vector<std::string>{"internet"});
    assert(routing_profiles.profiles->front().routing->load_balancing_method == "sticky-l4");
    assert(!parse_config_profiles(
        R"({"success":{"routing":{"bad":{"dnat_lb_method":"random"}}}})",
        "routing", "routing").profiles);
    assert(!parse_config_profiles(
        R"({"success":{"routing":{"bad":{"rewrite_sni":"one-sided.example"}}}})",
        "routing", "routing").profiles);
    const auto tls_profiles = parse_config_profiles(
        R"({"success":{"tls_profiles":{"strict":{"inspect":"true","align_crypto_params":"true","use_pfs":"true","left_use_pfs":"false","right_use_pfs":"true","left_disable_reuse":"true","right_disable_reuse":"false","allow_invalid_certs":"false","ocsp_mode":"2","ocsp_stapling":"true","ocsp_stapling_mode":"1","sni_based_cert":"true","ip_based_cert":"false","sni_filter_use_dns_cache":"true","sni_filter_use_dns_domain_tree":"false","redirect_warning_ports":[443,"44443"],"failed_certcheck_replacement":"true","failed_certcheck_override":"true","failed_certcheck_override_timeout":"900","failed_certcheck_override_timeout_type":"1","client_hello_timeout":"3000","handshake_timeout":"10000","sni_filter_bypass":["secret.example"],"client_cert_action":"use_configured","alerts":"unusual"}}}})",
        "tls_profiles", "tls");
    assert(tls_profiles.profiles);
    assert(tls_profiles.profiles->front().tls);
    assert(tls_profiles.profiles->front().tls->inspect);
    assert(tls_profiles.profiles->front().tls->align_crypto_params);
    assert(!tls_profiles.profiles->front().tls->left_use_pfs);
    assert(tls_profiles.profiles->front().tls->left_disable_reuse);
    assert(tls_profiles.profiles->front().tls->ocsp_mode == 2U);
    assert(tls_profiles.profiles->front().tls->redirect_warning_ports ==
           std::vector<std::uint64_t>({443U, 44443U}));
    assert(tls_profiles.profiles->front().tls->failed_certificate_override_timeout == 900U);
    assert(tls_profiles.profiles->front().tls->sni_bypass ==
           std::vector<std::string>{"secret.example"});
    assert(tls_profiles.profiles->front().tls->alerts == "unusual");
    assert(!parse_config_profiles(
        R"({"success":{"tls_profiles":{"bad":{"alerts":"verbose"}}}})",
        "tls_profiles", "tls").profiles);
    assert(!parse_config_profiles(
        R"({"success":{"tls_profiles":{"bad":{"redirect_warning_ports":[443,443]}}}})",
        "tls_profiles", "tls").profiles);
    const auto detection_profiles = parse_config_profiles(
        R"({"success":{"detection_profiles":{"default":{"mode":"2","engines_enabled":"true","kb_enabled":"false"}}}})",
        "detection_profiles", "detection");
    assert(detection_profiles.profiles);
    assert(detection_profiles.profiles->front().detection);
    assert(detection_profiles.profiles->front().detection->mode == 2U);
    assert(!detection_profiles.profiles->front().detection->knowledge_base_enabled);
    const auto content_profiles = parse_config_profiles(
        R"({"success":{"content_profiles":{"capture":{"write_payload":"false","write_format":"pcap_single","write_limit_client":"4096","write_limit_server":"8192","webhook_enable":"true","rules_session_filter":"sensitive regex","content_rules":[{"match":"secret","replace":"redacted","fill_length":"true","replace_each_nth":"3"}]}}}})",
        "content_profiles", "content");
    assert(content_profiles.profiles);
    assert(content_profiles.profiles->front().content);
    assert(content_profiles.profiles->front().content->write_limit_client == 4096U);
    assert(content_profiles.profiles->front().content->write_limit_server == 8192U);
    assert(content_profiles.profiles->front().content->session_filter_configured);
    assert(content_profiles.profiles->front().content->rule_count == 1U);
    assert(content_profiles.profiles->front().content->rules.front().match_configured);
    assert(content_profiles.profiles->front().content->rules.front().replacement_has_value);
    assert(content_profiles.profiles->front().content->rules.front().fill_length);
    assert(content_profiles.profiles->front().content->rules.front().replace_each_nth == 3);
    assert(!parse_config_profiles(
        R"({"success":{"content_profiles":{"bad":{"write_payload":"false","content_rules":[{"replace":"missing match"}]}}}})",
        "content_profiles", "content").profiles);
    assert(!parse_config_profiles(
        R"({"success":{"content_profiles":{"bad":{"write_payload":"false","content_rules":[{"match":"ok","replace":"value","replace_each_nth":"2147483648"}]}}}})",
        "content_profiles", "content").profiles);
    assert(!parse_config_profiles(
        R"({"success":{"content_profiles":{"bad":{"write_payload":"false","write_format":"raw"}}}})",
        "content_profiles", "content").profiles);
    assert(!parse_config_profiles(
        R"({"success":{"content_profiles":{"bad":{"write_payload":"false","write_limit_client":"9007199254740992"}}}})",
        "content_profiles", "content").profiles);
    const auto ssh_profiles = parse_config_profiles(
        R"({"success":{"ssh_profiles":{"strict":{"host_key":"/sensitive/key/path","hostkey_policy":"strict","shell":"pass","exec":"reject","subsystem":"pass","pty":"pass","environment":"reject","local_forward":"reject","remote_forward":"reject","x11":"reject","agent":"reject"}}}})",
        "ssh_profiles", "ssh");
    assert(ssh_profiles.profiles);
    assert(ssh_profiles.profiles->front().ssh);
    assert(ssh_profiles.profiles->front().ssh->host_key_policy == "strict");
    assert(!ssh_profiles.profiles->front().ssh->exec);
    const auto dns_profiles = parse_config_profiles(
        R"({"success":{"alg_dns_profiles":{"safe":{"match_request_id":"true","randomize_id":"true","cached_responses":"false"}}}})",
        "alg_dns_profiles", "dns");
    assert(dns_profiles.profiles);
    assert(dns_profiles.profiles->front().dns);
    assert(dns_profiles.profiles->front().dns->randomize_id);
    assert(!parse_config_profiles(
        R"({"success":{"ssh_profiles":{"bad":{"host_key":"/key","shell":"allow"}}}})",
        "ssh_profiles", "ssh").profiles);
    const auto script_profiles = parse_config_profiles(
        R"({"success":{"script_profiles":{"audit":{"type":"0","script-file":"/sensitive/audit.py"}}}})",
        "script_profiles", "script");
    assert(script_profiles.profiles);
    assert(script_profiles.profiles->front().script);
    assert(script_profiles.profiles->front().script->runtime == "python");
    assert(script_profiles.profiles->front().script->module_path_configured);
    const auto auth_profiles = parse_config_profiles(
        R"({"success":{"auth_profiles":{"legacy":{"authenticate":"true","resolve":"false","identities":{"alice":{"tls_profile":"strict","detection_profile":"default"},"bob":{"detection_profile":"default"}}}}}})",
        "auth_profiles", "authentication");
    assert(auth_profiles.profiles);
    assert(auth_profiles.profiles->front().authentication);
    assert(auth_profiles.profiles->front().authentication->identity_count == 2U);
    assert(!auth_profiles.profiles->front().authentication->resolve);
    assert(auth_profiles.profiles->front().authentication->identities.size() == 2U);
    assert(auth_profiles.profiles->front().authentication->identities[0].name == "alice");
    assert(auth_profiles.profiles->front().authentication->identities[0].tls_profile == "strict");
    assert(auth_profiles.profiles->front().authentication->identities[1].name == "bob");
    std::vector<ConfigProfile> profiles_with_private_references{
        tls_profiles.profiles->front(), detection_profiles.profiles->front(),
        auth_profiles.profiles->front(),
    };
    finalize_private_profile_references(profiles_with_private_references);
    assert(profiles_with_private_references[0].private_reference_count == 1U);
    assert(profiles_with_private_references[1].private_reference_count == 1U);
    assert(profiles_with_private_references[2].private_reference_count == 0U);
    assert(profiles_with_private_references[2].authentication->profile_references.empty());
    assert(profiles_with_private_references[2].authentication->private_profile_ids ==
           std::vector<std::string>({"detection-0", "tls-0"}));
    assert(!parse_config_profiles(
        R"({"success":{"auth_profiles":{"bad":{"identities":{"alice":{"tls_profile":7}}}}}})",
        "auth_profiles", "authentication").profiles);
    assert(!parse_config_profiles(
        R"({"success":{"script_profiles":{"bad":{"type":"7"}}}})",
        "script_profiles", "script").profiles);
    const auto settings = parse_config_settings(
        R"({"success":{"settings":{"accept_tproxy":"true","policy_fail_open":"false","plaintext_workers":"2","ssl_workers":"4","quic_workers":"-1","socks_workers":"-1","plaintext_port":"50080","ssl_port":"50443","udp_port":"50080","dtls_port":"50444","quic_port":"443","socks_port":"1081","http_connect_port":"3128","tpool_log":"true","ssl_ocsp_status_ttl":"1800","ssl_crl_status_ttl":"86400","default_write_payload":"false","write_payload_dir":"/private/payloads","write_pcap_single_quota":"100","log_level":"6","log_file":"/private/messages.log","log_console":"true","sslkeylog_file":"/private/tls.keys","syslog_server":"192.0.2.60","syslog_port":"514","syslog_facility":"23","syslog_level":"6","syslog_family":"4","udp_quick_ports":["0"],"certs_path":"/private/certs","certs_ca_key_password":"password","ca_bundle_path":"/private/ca","messages_dir":"/private/messages","write_payload_file_prefix":"prefix","write_payload_file_suffix":"suffix","cli":{"ssh":{"enabled":"true","port":"2200"}},"web_rating":{"wot_key":"key"},"socks":{"async_dns":"true","ipver_mixing":"false","prefer_ipv6":"true"},"nameservers":["192.0.2.53"],"http_api":{"keys":["secret"],"allowed_ips":["127.0.0.1"],"loopback_only":"true"},"webhook":{"enabled":"true","tls_verify":"true","url":"https://private.example/","sift":"true","sift_url":"http://private-sift/","sift_tenant_id":"tenant","sift_instance_id":"instance","sift_payload_limit_per_direction":"524288","hostid":"host","bind_interface":"vrf0","ping_interval":"60","nbr_update_interval":"600","nbr_tag_refresh_age":"240","task_debug":"true","task_debug_dump":"false"}}}})");
    assert(settings.settings);
    assert(settings.settings->accept_tproxy);
    assert(settings.settings->tls_workers == 4);
    assert(settings.settings->quic_workers == -1);
    assert(settings.settings->socks_workers == -1);
    assert(settings.settings->tls_port == 50443U);
    assert(settings.settings->ocsp_status_ttl == 1800U);
    assert(settings.settings->payload_directory_configured);
    assert(settings.settings->log_file_configured);
    assert(settings.settings->syslog_server_configured);
    assert(settings.settings->syslog_family == 4U);
    assert(settings.settings->udp_quick_port_count == 1U);
    assert(settings.settings->udp_quick_ports == std::vector<std::string>{"0"});
    assert(settings.settings->certificate_password_configured);
    assert(settings.settings->cli_ssh_enabled);
    assert(settings.settings->web_rating_key_configured);
    assert(settings.settings->present_groups == std::vector<std::string>({
        "cli", "web_rating", "socks", "http_api", "webhook", "cli.ssh",
    }));
    assert(settings.settings->socks_async_dns);
    assert(settings.settings->dtls_port == 50444U);
    assert(settings.settings->socks_port == 1081U);
    assert(settings.settings->thread_pool_logging);
    assert(!settings.settings->socks_ip_version_mixing);
    assert(settings.settings->socks_prefer_ipv6);
    const auto interface_settings = parse_config_settings(
        R"({"success":{"settings":{"interfaces":[{"description":"LAN","match_type":"if_name","match":"lan0","role":"Inside"},{"description":"","match_type":"","match":"","role":""}]}}})");
    assert(interface_settings.settings);
    assert(interface_settings.settings->interface_roles.size() == 2U);
    assert(interface_settings.settings->interface_roles[0].description == "LAN");
    assert(interface_settings.settings->interface_roles[0].match_type == "if_name");
    assert(interface_settings.settings->interface_roles[0].match == "lan0");
    assert(interface_settings.settings->interface_roles[1].match_type.empty());
    assert(!parse_config_settings(
        R"({"success":{"settings":{"interfaces":[{"description":"bad","match_type":"unknown","match":"lan0","role":"Inside"}]}}})").settings);
    assert(settings.settings->webhook_sift_enabled);
    assert(settings.settings->webhook_sift_url_configured);
    assert(settings.settings->webhook_sift_tenant_configured);
    assert(settings.settings->webhook_sift_instance_configured);
    assert(settings.settings->webhook_sift_payload_limit == 524288U);
    assert(settings.settings->webhook_host_id_configured);
    assert(settings.settings->webhook_bind_interface_configured);
    assert(settings.settings->webhook_ping_interval == 60U);
    assert(settings.settings->webhook_neighbor_update_interval == 600U);
    assert(settings.settings->webhook_neighbor_tag_refresh_age == 240U);
    assert(settings.settings->webhook_task_debug);
    assert(!settings.settings->webhook_task_debug_dump);
    const auto proxy_security_settings = parse_config_settings(
        R"({"success":{"settings":{"extended_local_destination_protection":"false","socks":{"proxy_authorization":"true"},"http_connect":{"proxy_authorization":"true"}}}})"
    );
    assert(proxy_security_settings.settings);
    assert(!proxy_security_settings.settings->extended_local_destination_protection);
    assert(proxy_security_settings.settings->socks_proxy_authorization);
    assert(proxy_security_settings.settings->http_connect_proxy_authorization);
    assert(proxy_security_settings.settings->present_groups ==
           std::vector<std::string>({"socks", "http_connect"}));
    assert(!parse_config_settings(
        R"({"success":{"settings":{"http_connect":"invalid"}}})").settings);
    const auto tuning_settings = parse_config_settings(
        R"({"success":{"settings":{"certs_ctlog":"/private/ct-log.cnf","ca_bundle_file":"/private/ca.pem","admin":{"group":"smithproxy-admins"},"tuning":{"host_bufsz_min":"4096","host_bufsz_max_multiplier":"512","host_write_full":"100000","host_io_batch":"131072","tls_write_chunk":"32768","host_open_timeout":"9","host_idle_timeout":"1800","nbr_cache_size":"4000"}}}})");
    assert(tuning_settings.settings);
    assert(tuning_settings.settings->certificate_transparency_log_configured);
    assert(tuning_settings.settings->ca_bundle_file_configured);
    assert(tuning_settings.settings->admin_group_configured);
    assert(tuning_settings.settings->tuning_host_buffer_min == 4096U);
    assert(tuning_settings.settings->tuning_host_buffer_max_multiplier == 512U);
    assert(tuning_settings.settings->tuning_host_write_full == 100000U);
    assert(tuning_settings.settings->tuning_host_io_batch == 131072U);
    assert(tuning_settings.settings->tuning_tls_write_chunk == 32768U);
    assert(tuning_settings.settings->tuning_host_open_timeout == 9U);
    assert(tuning_settings.settings->tuning_host_idle_timeout == 1800U);
    assert(tuning_settings.settings->tuning_neighbor_cache_size == 4000U);
    assert(settings.settings->nameservers == std::vector<std::string>{"192.0.2.53"});
    assert(settings.settings->api_key_count == 1U);
    assert(settings.settings->api_allowed_ips == std::vector<std::string>{"127.0.0.1"});
    assert(settings.settings->api_key_timeout == 3600U);
    assert(settings.settings->api_port == 55555U);
    assert(settings.settings->api_key_extend_on_access);
    assert(!settings.settings->api_bind_address_configured);
    assert(settings.settings->webhook_url_configured);
    const auto http_api_settings = parse_config_settings(
        R"({"success":{"settings":{"default_write_payload":"false","http_api":{"key_timeout":"900","port":"55580","key_extend_on_access":"false","bind_address":"127.0.0.1","bind_interface":"private0"}}}})");
    assert(http_api_settings.settings);
    assert(http_api_settings.settings->api_key_timeout == 900U);
    assert(http_api_settings.settings->api_port == 55580U);
    assert(!http_api_settings.settings->api_key_extend_on_access);
    assert(http_api_settings.settings->api_bind_address_configured);
    assert(http_api_settings.settings->api_bind_interface_configured);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"http_api":{"keys":"secret"}}}})").settings);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"quic_workers":"-2"}}})").settings);
    const auto boundary_settings = parse_config_settings(
        R"({"success":{"settings":{"plaintext_port":"1024","ssl_port":"1024","udp_port":"1024","dtls_port":"1024","quic_port":"1","socks_port":"1024","http_connect_port":"1024","ssl_ocsp_status_ttl":"2147483647","ssl_crl_status_ttl":"2147483647","write_pcap_single_quota":"8796093022207","log_level":"8","syslog_facility":"32","syslog_level":"8","cli":{"ssh":{"port":"1"}},"http_api":{"port":"65535"}}}})");
    assert(boundary_settings.settings);
    assert(boundary_settings.settings->plaintext_port == 1024U);
    assert(boundary_settings.settings->quic_port == 1U);
    assert(boundary_settings.settings->ocsp_status_ttl == 2147483647ULL);
    assert(boundary_settings.settings->crl_status_ttl == 2147483647ULL);
    assert(boundary_settings.settings->write_pcap_single_quota == 8796093022207ULL);
    assert(boundary_settings.settings->syslog_facility == 32U);
    assert(boundary_settings.settings->cli_ssh_port == 1U);
    assert(boundary_settings.settings->api_port == 65535U);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"plaintext_port":"1023"}}})").settings);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"quic_port":"0"}}})").settings);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"log_level":"9"}}})").settings);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"syslog_facility":"33"}}})").settings);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"cli":{"ssh":{"port":"0"}}}}})").settings);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"http_api":{"port":"1023"}}}})").settings);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"write_pcap_single_quota":"8796093022208"}}})").settings);
    assert(!parse_config_settings(
        R"({"success":{"settings":{"ssl_ocsp_status_ttl":"2147483648"}}})").settings);
    const auto networking = parse_config_networking(
        R"({"success":{"networking":{"table":"edge_proxy","control_socket":"/run/smithproxy-networkd/blue/control.sock","placement":"after","interfaces":["inside0","inside1"],"tenant_index":"7","tenant_ranges":["10.0.0.0/8"],"tcp_all":"false","udp_all":"true","ipv6_udp":"false","tcp_ports":["80"],"tls_ports":["443"],"udp_ports":["53"],"dtls_ports":["4433"],"drop_udp_ports":["443"],"redirect_tcp_port":"51080","redirect_tls_port":"51443","redirect_dns_port":"51053","redirect_exempt_uids":["0","1000"],"redirect_exempt_lan":"true","bypass":[{"source":"10.1.0.0/16","destination":"192.0.2.10","port":"443"}],"manage_routing":"false","manage_sysctls":"false","routing_table":"100","routing_priority":"10000","forwarding":"true","nonlocal_bind":"true","tcp_low_latency":"true","tcp_syn_retries":"3","mark":"1","mask":"255","blackhole_max_ttl_ms":"60000"}}})");
    assert(networking.networking);
    assert(networking.networking->table == "edge_proxy");
    assert(networking.networking->control_socket == "/run/smithproxy-networkd/blue/control.sock");
    assert(networking.networking->placement == "after");
    assert(networking.networking->interfaces.size() == 2U);
    assert(networking.networking->udp_all);
    assert(!networking.networking->manage_routing);
    assert(networking.networking->bypass.size() == 1U);
    assert(networking.networking->bypass.front().destination == "192.0.2.10");
    assert(networking.networking->bypass.front().port == 443U);
    const auto default_networking = parse_config_networking(
        R"({"success":{"networking":{}}})");
    assert(default_networking.networking);
    assert(default_networking.networking->interfaces == std::vector<std::string>{"-"});
    assert(default_networking.networking->tcp_ports.front() == 80U);
    assert(!parse_config_networking(
        R"({"success":{"networking":{"interfaces":["*","eth0"]}}})").networking);
    assert(!parse_config_networking(
        R"({"success":{"networking":{"interfaces":["interface-name-is-too-long"]}}})").networking);
    assert(!parse_config_networking(
        R"({"success":{"networking":{"table":"invalid-table"}}})").networking);
    assert(!parse_config_networking(
        R"({"success":{"networking":{"control_socket":"relative.sock"}}})").networking);
    assert(!parse_config_networking(
        R"({"success":{"networking":{"routing_table":"254"}}})").networking);
    assert(!parse_config_networking(
        R"({"success":{"networking":{"mark":"3","mask":"1"}}})").networking);
    assert(!parse_config_networking(
        R"({"success":{"networking":{"bypass":[{"source":"10.0.0.0/8","destination":"192.0.2.10","port":"0"}]}}})").networking);
    assert(!parse_config_networking(
        R"({"success":{"networking":{"bypass":[{"source":"10.0.0.0/8","destination":"","port":"443"}]}}})").networking);
    assert(!parse_config_networking(R"({"success":{}})", true).networking);
    const auto debug = parse_config_debug(
        R"({"success":{"debug":{"log_data_crc":"true","log_sockets":"false","log_online_cx_name":"true","log_srclines":"false","log_srclines_always":"true","log":{"proxy":"7","tls":"8"}}}})");
    assert(debug.debug);
    assert(debug.debug->log_data_crc);
    assert(debug.debug->log_online_connection_name);
    assert(debug.debug->log_source_lines_always);
    assert(debug.debug->module_override_count == 2U);
    assert(debug.debug->module_overrides.size() == 2U);
    assert(debug.debug->module_overrides[0].name == "proxy");
    assert(debug.debug->module_overrides[0].kind == "integer");
    assert(debug.debug->module_overrides[0].value == "7");
    assert(!parse_config_debug(
        R"({"success":{"debug":{"log":{"proxy":{}}}}})").debug);
    const auto captures = parse_config_captures(
        R"({"success":{"captures":{"local":{"enabled":"true","dir":"/private/captures","format":"pcap_single","pcap_quota":"512"},"remote":{"enabled":"false","tun_type":"gre","gre_format":"traffic","tun_dst":"192.0.2.10","tun_ttl":"1","bind_interface":"private0"},"options":{"calculate_checksums":"true","metadata":"true","statistics":"false","transport":"true","protocol_events":"false"}}}})");
    assert(captures.captures);
    assert(captures.captures->editable);
    assert(captures.captures->present_groups ==
           std::vector<std::string>({"local", "remote", "options"}));
    assert(captures.captures->local_enabled);
    assert(!captures.captures->local_file_prefix_configured);
    assert(!captures.captures->local_file_suffix_configured);
    assert(captures.captures->local_quota_mib == 512U);
    assert(captures.captures->remote_destination_configured);
    const auto partial_captures = parse_config_captures(
        R"({"success":{"captures":{"local":{"enabled":"false"}}}})");
    assert(partial_captures.captures);
    assert(!partial_captures.captures->editable);
    assert(partial_captures.captures->present_groups ==
           std::vector<std::string>({"local"}));
    assert(!partial_captures.captures->local_enabled);
    assert(partial_captures.captures->local_directory_configured);
    assert(partial_captures.captures->local_format == "pcap_single");
    assert(!partial_captures.captures->remote_enabled);
    assert(partial_captures.captures->remote_tunnel_type == "gre");
    assert(partial_captures.captures->remote_gre_format == "traffic");

    const auto legacy_captures = parse_config_captures(
        R"({"success":{"captures":{"remote":{"gre_format":"spq1"}}}})");
    assert(legacy_captures.captures);
    assert(legacy_captures.captures->remote_gre_format == "spq1");
    assert(partial_captures.captures->remote_destination_configured);
    assert(partial_captures.captures->remote_ttl == 1U);
    const auto boundary_captures = parse_config_captures(
        R"({"success":{"captures":{"local":{"enabled":"true","dir":"/tmp","format":"pcap_single","pcap_quota":"8796093022207"},"remote":{"enabled":"false","tun_type":"gre","gre_format":"traffic","tun_dst":"","tun_ttl":"1"}}}})");
    assert(boundary_captures.captures);
    assert(boundary_captures.captures->local_quota_mib == 8796093022207ULL);
    assert(!parse_config_captures(
        R"({"success":{"captures":{"local":{"enabled":"true","dir":"/tmp","format":"pcap_single","pcap_quota":"8796093022208"},"remote":{"enabled":"false","tun_type":"gre","gre_format":"traffic","tun_dst":"","tun_ttl":"1"}}}})").captures);
    assert(!parse_config_captures(
        R"({"success":{"captures":{"local":{"enabled":"true","dir":"/tmp","format":"raw"},"remote":{"enabled":"false","tun_type":"gre","gre_format":"traffic","tun_dst":"","tun_ttl":"1"}}}})").captures);
    const auto security_assets = parse_config_security_assets(
        R"({"success":{"tls_ca":{"default":{"path":"/private/ca"}}}})",
        R"({"success":{"starttls_signatures":[{"cat":"mail","name":"smtp/starttls","side":"client","severity":"2","flow":[{"side":"r","type":"regex","signature":"^STARTTLS","bytes_start":"0","bytes_max":"16"},{"side":"w","type":"regex","signature":"^2[0-5]0","bytes_start":"0","bytes_max":"512"}]}]}})",
        R"({"success":{"detection_signatures":[{"cat":"www","name":"http/request","side":"client","severity":"4","group":"base","enables":"http","engine":"http1","on_match_error":"terminate","flow":[{"side":"r","type":"regex","signature":"^GET","bytes_start":"0","bytes_max":"200"}]},{"name":"eicar","flow":[{"signature":"EICAR"},{"side":"w","type":"simple","signature":"test"}]}]}})");
    assert(security_assets.security_assets);
    assert(security_assets.security_assets->certificate_authority_count == 1U);
    assert(security_assets.security_assets->certificate_authorities.size() == 1U);
    assert(security_assets.security_assets->certificate_authorities.front().name == "default");
    assert(security_assets.security_assets->certificate_authorities.front().path_configured);
    assert(security_assets.security_assets->starttls_flow_step_count == 2U);
    assert(security_assets.security_assets->detection_signature_count == 2U);
    assert(security_assets.security_assets->detection_flow_step_count == 3U);
    assert(security_assets.security_assets->signatures.size() == 3U);
    assert(security_assets.security_assets->signatures.at(0).on_match_error == "continue");
    assert(security_assets.security_assets->signatures.at(1).on_match_error == "terminate");
    assert(security_assets.security_assets->signatures.front().name == "smtp/starttls");
    assert(security_assets.security_assets->signatures.front().severity == 2);
    assert(security_assets.security_assets->signatures.front().flow.front().expression_configured);
    assert(!parse_config_security_assets(
        R"({"success":{"tls_ca":{}}})",
        R"({"success":{"starttls_signatures":[{"flow":"secret"}]}})",
        R"({"success":{"detection_signatures":[]}})").security_assets);

    const auto now = std::chrono::system_clock::now();
    SmithproxyStatus alert_status;
    alert_status.state = "ready";
    alert_status.last_success_at = now;
    alert_status.runtime_metrics.state = "ready";
    alert_status.runtime_metrics.last_success_at = now;
    alert_status.live_sessions.state = "ready";
    alert_status.live_sessions.last_success_at = now;
    alert_status.tls_cache_metrics.state = "ready";
    alert_status.tls_cache_metrics.last_success_at = now;
    alert_status.tls_cache_metrics.capacity = 100U;
    alert_status.tls_cache_metrics.size = 42U;
    alert_status.neighbor_metrics.state = "ready";
    alert_status.neighbor_metrics.last_success_at = now;
    alert_status.interface_metrics.state = "ready";
    alert_status.interface_metrics.last_success_at = now;
    alert_status.config_snapshot.state = "ready";
    alert_status.config_snapshot.last_success_at = now;
    assert(derive_operational_alerts(alert_status, true, true, now).empty());

    // Reaching capacity is the cache's normal steady state: old certificates rotate out.
    alert_status.tls_cache_metrics.size = 90U;
    auto active_alerts = derive_operational_alerts(alert_status, true, true, now);
    assert(active_alerts.empty());
    alert_status.tls_cache_metrics.size = 100U;
    active_alerts = derive_operational_alerts(alert_status, true, true, now);
    assert(active_alerts.empty());
    alert_status.tls_cache_metrics.size = 101U;
    active_alerts = derive_operational_alerts(alert_status, true, true, now);
    assert(active_alerts.empty());

    alert_status.tls_cache_metrics.size = 42U;
    alert_status.live_sessions.last_success_at = now - std::chrono::seconds{61};
    active_alerts = derive_operational_alerts(alert_status, true, true, now);
    assert(active_alerts.size() == 1U);
    assert(active_alerts.front().id == "session-activity-stale");
    alert_status.live_sessions.last_success_at = now;
    alert_status.interface_metrics.state = "degraded";
    active_alerts = derive_operational_alerts(alert_status, true, true, now);
    assert(active_alerts.size() == 1U);
    assert(active_alerts.front().id == "interfaces");
    alert_status.interface_metrics.state = "ready";
    active_alerts = derive_operational_alerts(alert_status, true, true, now);
    assert(active_alerts.empty());

    const auto unconfigured_alerts = derive_operational_alerts({}, false, false, now);
    assert(unconfigured_alerts.size() == 1U);
    assert(unconfigured_alerts.front().id == "control-plane-unconfigured");

    std::vector<std::string> arguments{"smithproxy-gui", "--base-path", "/", "--port", "18082"};
    std::vector<char*> argv;
    for (auto& argument : arguments) argv.push_back(argument.data());
    const auto parsed = parse_config(static_cast<int>(argv.size()), argv.data(), "/srv/gui");
    assert(parsed.config);
    assert(parsed.config->base_path == "/");
    assert(parsed.config->port == 18082);
    assert(!parsed.config->smithproxy_cli);

    const auto environment_ca =
        std::filesystem::temp_directory_path() / "smithproxy-gui-environment-ca.pem";
    {
        std::ofstream certificate(environment_ca);
        certificate << "test-ca";
    }
    setenv("SMITHPROXY_API_URL", "https://127.0.0.1:55555/", 1);
    setenv("SMITHPROXY_CA_CERT", environment_ca.c_str(), 1);
    const auto file_backed_environment = parse_config(
        static_cast<int>(argv.size()), argv.data(), "/srv/gui");
    assert(file_backed_environment.config);
    assert(file_backed_environment.config->smithproxy);
    assert(file_backed_environment.config->smithproxy->api_url ==
           "https://127.0.0.1:55555");
    assert(file_backed_environment.config->smithproxy->api_credential);

    setenv("SMITHPROXY_API_KEY", "legacy-api-token-0123456789abcdef", 1);
    const auto legacy_environment = parse_config(
        static_cast<int>(argv.size()), argv.data(), "/srv/gui");
    assert(legacy_environment.config);
    assert(!legacy_environment.config->smithproxy->api_credential->accepts(
        "legacy-api-token-0123456789abcdef"));
    assert(std::getenv("SMITHPROXY_API_KEY") == nullptr);

    unsetenv("SMITHPROXY_CA_CERT");
    const auto incomplete_environment = parse_config(
        static_cast<int>(argv.size()), argv.data(), "/srv/gui");
    assert(!incomplete_environment.config);
    assert(std::getenv("SMITHPROXY_API_KEY") == nullptr);
    unsetenv("SMITHPROXY_API_URL");
    std::filesystem::remove(environment_ca);

    setenv("SMITHPROXY_CLI_SOCKET", "/run/smithproxy-cli.sock", 1);
    const auto cli_configured = parse_config(
        static_cast<int>(argv.size()), argv.data(), "/srv/gui");
    assert(cli_configured.config);
    assert(cli_configured.config->smithproxy_cli);
    assert(cli_configured.config->smithproxy_cli->socket_path == "/run/smithproxy-cli.sock");

    for (const char* invalid : {"smithproxy-cli.sock", "127.0.0.1:50000", "/bad\npath"}) {
        setenv("SMITHPROXY_CLI_SOCKET", invalid, 1);
        const auto rejected = parse_config(
            static_cast<int>(argv.size()), argv.data(), "/srv/gui");
        assert(!rejected.config);
    }
    unsetenv("SMITHPROXY_CLI_SOCKET");

    setenv("SMITHPROXY_GUI_GATEWAY_SECRET", "short", 1);
    const auto ignored_secret = parse_config(
        static_cast<int>(argv.size()), argv.data(), "/srv/gui");
    assert(ignored_secret.config);
    assert(!ignored_secret.config->gateway_credential);
    assert(std::getenv("SMITHPROXY_GUI_GATEWAY_SECRET") == nullptr);
    setenv("SMITHPROXY_GUI_GATEWAY_SECRET", "0123456789abcdef0123456789abcdef", 1);
    const auto ignored_valid_secret = parse_config(
        static_cast<int>(argv.size()), argv.data(), "/srv/gui");
    assert(ignored_valid_secret.config);
    assert(!ignored_valid_secret.config->gateway_credential);
    assert(std::getenv("SMITHPROXY_GUI_GATEWAY_SECRET") == nullptr);

    setenv("SMITHPROXY_GUI_GATEWAY_SECRET_PREVIOUS", "previous-0123456789abcdef01234567", 1);
    const auto ignored_previous = parse_config(
        static_cast<int>(argv.size()), argv.data(), "/srv/gui");
    assert(ignored_previous.config);
    assert(!ignored_previous.config->gateway_credential);
    assert(std::getenv("SMITHPROXY_GUI_GATEWAY_SECRET_PREVIOUS") == nullptr);

    setenv("SMITHPROXY_API_KEY", "boot-api-token-0123456789abcdef0", 1);
    setenv("SMITHPROXY_GUI_GATEWAY_SECRET", "0123456789abcdef0123456789abcdef", 1);
    std::vector<std::string> invalid_arguments{"smithproxy-gui", "--unknown"};
    std::vector<char*> invalid_argv;
    for (auto& argument : invalid_arguments) invalid_argv.push_back(argument.data());
    assert(!parse_config(
        static_cast<int>(invalid_argv.size()), invalid_argv.data(), "/srv/gui").config);
    assert(std::getenv("SMITHPROXY_API_KEY") == nullptr);
    assert(std::getenv("SMITHPROXY_GUI_GATEWAY_SECRET") == nullptr);

    const auto gui_config_root =
        std::filesystem::temp_directory_path() / "smithproxy-gui-bootstrap-config-test";
    std::filesystem::remove_all(gui_config_root);
    std::filesystem::create_directories(gui_config_root);
    const auto api_token_path = gui_config_root / "api.token";
    const auto previous_api_token_path = gui_config_root / "api.previous.token";
    const auto gateway_secret_path = gui_config_root / "gateway.secret";
    const auto previous_gateway_secret_path = gui_config_root / "gateway.previous.secret";
    const auto ca_path = gui_config_root / "ca.pem";
    const auto gui_config_path = gui_config_root / "gui.cfg";
    {
        std::ofstream token(api_token_path);
        token << "boot-api-token-0123456789abcdef0";
        std::ofstream gateway(gateway_secret_path);
        gateway << "gateway-secret-0123456789abcdef0123456789";
        std::ofstream ca(ca_path);
        ca << "test-ca";
        std::ofstream gui(gui_config_path);
        gui << "gui = {\n"
               "  schema_version = 6;\n"
               "  backend = { bind_address = \"0.0.0.0\"; port = 18443; base_path = \"/admin\"; };\n"
               "  frontend = { asset_root = \"" << gui_config_root.string() << "\"; };\n"
               "  smithproxy = { api_url = \"https://127.0.0.1:55555/\"; ca_cert = \""
            << ca_path.string() << "\"; api_token_file = \"" << api_token_path.string()
            << "\"; previous_api_token_file = \"" << previous_api_token_path.string()
            << "\"; cli_socket = \"/run/smithproxy-cli.sock\"; };\n"
               "  gateway = { secret_file = \"" << gateway_secret_path.string()
            << "\"; previous_secret_file = \"" << previous_gateway_secret_path.string()
            << "\"; };\n"
               "};\n";
    }
    const auto owner_only = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
    std::filesystem::permissions(api_token_path, owner_only, std::filesystem::perm_options::replace);
    std::filesystem::permissions(gateway_secret_path, owner_only, std::filesystem::perm_options::replace);
    std::filesystem::permissions(ca_path, owner_only, std::filesystem::perm_options::replace);
    std::filesystem::permissions(gui_config_path, owner_only, std::filesystem::perm_options::replace);
    const auto gui_bootstrap = parse_gui_config_file(gui_config_path, "/srv/gui");
    assert(gui_bootstrap.config);
    assert(gui_bootstrap.config->bind_address == "0.0.0.0");
    assert(gui_bootstrap.config->port == 18443U);
    assert(gui_bootstrap.config->base_path == "/admin");
    assert(gui_bootstrap.config->asset_root == gui_config_root.string());
    assert(gui_bootstrap.config->smithproxy);
    assert(gui_bootstrap.config->smithproxy->api_url == "https://127.0.0.1:55555");
    assert(gui_bootstrap.config->smithproxy->api_credential->current() ==
        "boot-api-token-0123456789abcdef0");
    assert(gui_bootstrap.config->smithproxy_cli);
    assert(gui_bootstrap.config->startup_bootstrap);
    assert(gui_bootstrap.config->gateway_credential->loaded());
    std::filesystem::permissions(
        gui_config_path, owner_only | std::filesystem::perms::group_write,
        std::filesystem::perm_options::replace);
    assert(!parse_gui_config_file(gui_config_path, "/srv/gui").config);
    std::filesystem::permissions(
        gui_config_path, owner_only,
        std::filesystem::perm_options::replace);
    {
        const std::string rotated = "rotated-api-token-0123456789abcdef";
        const std::string previous = "boot-api-token-0123456789abcdef0";
        std::ofstream current(api_token_path, std::ios::trunc);
        current << rotated;
        current.close();
        std::ofstream old(previous_api_token_path);
        old << previous;
        old.close();
        std::filesystem::permissions(
            previous_api_token_path, owner_only,
            std::filesystem::perm_options::replace);
        assert(gui_bootstrap.config->smithproxy->api_credential->refresh(true));
        assert(gui_bootstrap.config->smithproxy->api_credential->current() == rotated);
        assert(gui_bootstrap.config->smithproxy->api_credential->accepts(previous));
        const std::string next = "next-api-token-0123456789abcdef012";
        std::ofstream next_current(api_token_path, std::ios::trunc);
        next_current << next;
        next_current.close();
        assert(gui_bootstrap.config->smithproxy->api_credential->accepts(next));
    }
    assert(!gui_bootstrap_restart_required(
        *gui_bootstrap.config, gui_bootstrap.config->startup_bootstrap));
    auto changed_gui_bootstrap = *gui_bootstrap.config->startup_bootstrap;
    changed_gui_bootstrap.port += 1U;
    assert(gui_bootstrap_restart_required(*gui_bootstrap.config, changed_gui_bootstrap));
    assert(gui_bootstrap_restart_required(*gui_bootstrap.config, std::nullopt));
    AppConfig command_line_bootstrap;
    assert(!gui_bootstrap_restart_required(command_line_bootstrap, std::nullopt));
    assert(gui_bootstrap_restart_required(command_line_bootstrap, changed_gui_bootstrap));
    {
        std::ofstream token(api_token_path, std::ios::trunc);
        token << "too-short";
    }
    const auto invalid_runtime_credential =
        parse_gui_config_file(gui_config_path, "/srv/gui");
    assert(invalid_runtime_credential.config);
    assert(!invalid_runtime_credential.config->smithproxy->api_credential->loaded());
    {
        std::ofstream token(api_token_path, std::ios::trunc);
        token << "boot-api-token-0123456789abcdef0";
    }
    const auto archive_bootstrap = parse_gui_bootstrap(
        "gui = { backend = { bind_address = \"127.0.0.1\"; port = 18082; "
        "base_path = \"/gui\"; }; smithproxy = { api_url = \"https://127.0.0.1:55555\"; "
        "ca_cert = \"/run/gui/ca.pem\"; api_token_file = \"/run/gui/token\"; }; };\n");
    assert(archive_bootstrap.config);
    assert(archive_bootstrap.config->base_path == "/gui");
    assert(archive_bootstrap.config->api_token_file == "/run/gui/token");
    assert(archive_bootstrap.config->schema_version == 1U);
    const auto frontend_bootstrap = parse_gui_bootstrap(
        "gui = { schema_version = 3; frontend = { "
        "asset_root = \"/usr/share/smithproxy-gui\"; }; };\n");
    assert(frontend_bootstrap.config);
    assert(frontend_bootstrap.config->asset_root == "/usr/share/smithproxy-gui");
    const auto serialized_frontend_bootstrap = serialize_gui_bootstrap(*frontend_bootstrap.config);
    assert(serialized_frontend_bootstrap);
    assert(serialized_frontend_bootstrap->find("schema_version = 6") != std::string::npos);
    assert(!parse_gui_bootstrap(
        "gui = { schema_version = 2; frontend = { asset_root = \"/srv/gui\"; }; };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { schema_version = 3; frontend = { asset_root = \"relative\"; }; };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { schema_version = 1; administrators = (); };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { schema_version = 2; administrators = ("
        "{ name = \"bad name\"; algorithm = \"scrypt\"; salt = \"00\"; "
        "verifier = \"00\"; cost = 32768L; block_size = 8; parallelism = 1; }); };\n").config);
    assert(!parse_gui_bootstrap("gui = { future_setting = true; };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { backend = { port = 18082; future_setting = true; }; };\n").config);
    assert(!parse_gui_bootstrap("gui = { backend = { port = 0; }; };\n").config);
    assert(!parse_gui_bootstrap("gui = { smithproxy = { api_url = \"http://remote:1\"; }; };\n").config);
    for(const char* invalid_api_url : {
            "https://", "https://host:", "https://host:0", "https://host:65536",
            "https://host:port", "https://host:22:33", "http://127.0.0.1:",
            "http://localhost:65536"}) {
        const auto source = std::string{"gui = { smithproxy = { api_url = \""} +
            invalid_api_url + "\"; }; };\n";
        assert(!parse_gui_bootstrap(source).config);
    }
    assert(!parse_gui_bootstrap(
        "gui = { backend = { bind_address = \"not-an-address\"; }; };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { smithproxy = { api_url = \"https://127.0.0.1:55555\"; "
        "ca_cert = \"relative-ca.pem\"; api_token_file = \"/run/gui/token\"; }; };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { gateway = { secret_file = \"relative-secret\"; }; };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { gateway = { secret_file = \"/run/gui/secret\"; "
        "previous_secret_file = \"/run/gui/secret\"; }; };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { gateway = { secret_file = \"/run/gui/secret\"; "
        "previous_secret_file = \"/var/lib/gui/secret.previous\"; }; };\n").config);
    const auto derived_previous_paths = parse_gui_bootstrap(
        "gui = { smithproxy = { api_url = \"https://127.0.0.1:55555\"; "
        "ca_cert = \"/run/gui/ca.pem\"; api_token_file = \"/srv/gui/token\"; }; "
        "gateway = { secret_file = \"/srv/gui/gateway\"; }; };\n");
    assert(derived_previous_paths.config);
    assert(derived_previous_paths.config->previous_api_token_file ==
           "/srv/gui/token.previous");
    assert(derived_previous_paths.config->gateway_previous_secret_file ==
           "/srv/gui/gateway.previous");
    assert(!parse_gui_bootstrap(
        "gui = { smithproxy = { api_url = \"https://127.0.0.1:55555\"; "
        "ca_cert = \"/run/gui/ca.pem\"; api_token_file = \"/run/gui/credential\"; }; "
        "gateway = { secret_file = \"/run/gui/credential\"; }; };\n").config);
    assert(!parse_gui_bootstrap(
        "gui = { smithproxy = { api_url = \"https://127.0.0.1:55555\"; "
        "ca_cert = \"/run/gui/ca.pem\"; api_token_file = \"/run/gui/credential\"; }; "
        "gateway = { secret_file = \"/run/gui/gateway\"; "
        "previous_secret_file = \"/run/gui/credential\"; }; };\n").config);
    std::filesystem::permissions(
        api_token_path, owner_only | std::filesystem::perms::group_read,
        std::filesystem::perm_options::replace);
    assert(parse_gui_config_file(gui_config_path, "/srv/gui").config);
    std::filesystem::permissions(api_token_path, owner_only, std::filesystem::perm_options::replace);
    std::vector<std::string> file_arguments{
        "smithproxy-gui", "--gui-config-file", gui_config_path.string(),
        "--port", "19443",
    };
    std::vector<char*> file_argv;
    for (auto& argument : file_arguments) file_argv.push_back(argument.data());
    const auto configured_from_file = parse_config(
        static_cast<int>(file_argv.size()), file_argv.data(), "/srv/gui");
    assert(configured_from_file.config);
    assert(configured_from_file.config->port == 19443U);

    const auto override_api_token_path = gui_config_root / "override-api.token";
    const auto override_gateway_secret_path = gui_config_root / "override-gateway.secret";
    {
        std::ofstream token(override_api_token_path);
        token << "override-api-token-0123456789abcdef";
        std::ofstream gateway(override_gateway_secret_path);
        gateway << "override-gateway-secret-0123456789abcdef";
    }
    std::filesystem::permissions(
        override_api_token_path, owner_only, std::filesystem::perm_options::replace);
    std::filesystem::permissions(
        override_gateway_secret_path, owner_only, std::filesystem::perm_options::replace);
    setenv("SMITHPROXY_GUI_RUNTIME_KEY_FILE", override_api_token_path.c_str(), 1);
    setenv("SMITHPROXY_GUI_GATEWAY_SECRET_FILE", override_gateway_secret_path.c_str(), 1);
    const auto location_overrides = parse_config(
        static_cast<int>(file_argv.size()), file_argv.data(), "/srv/gui");
    assert(location_overrides.config);
    assert(location_overrides.config->smithproxy->api_credential->accepts(
        "override-api-token-0123456789abcdef"));
    assert(location_overrides.config->gateway_credential->accepts(
        "override-gateway-secret-0123456789abcdef"));
    unsetenv("SMITHPROXY_GUI_RUNTIME_KEY_FILE");
    unsetenv("SMITHPROXY_GUI_GATEWAY_SECRET_FILE");

    {
        std::ofstream gui(gui_config_path, std::ios::trunc);
        gui << "gui = {\n"
               "  schema_version = 6;\n"
               "  backend = { bind_address = \"127.0.0.1\"; port = 18443; base_path = \"/admin\"; };\n"
               "  frontend = { asset_root = \"" << gui_config_root.string() << "\"; };\n"
               "  smithproxy = { credential_enabled = false; api_url = \"https://127.0.0.1:55555/\"; ca_cert = \""
            << ca_path.string() << "\"; api_token_file = \"" << api_token_path.string()
            << "\"; previous_api_token_file = \"" << previous_api_token_path.string()
            << "\"; };\n"
               "  gateway = { credential_enabled = false; secret_file = \""
            << gateway_secret_path.string() << "\"; previous_secret_file = \""
            << previous_gateway_secret_path.string() << "\"; };\n"
               "};\n";
    }
    setenv("SMITHPROXY_API_KEY", "ignored-incomplete-environment-value", 1);
    setenv("SMITHPROXY_GUI_GATEWAY_SECRET", "0123456789abcdef0123456789abcdef", 1);
    const auto disabled_gateway = parse_config(
        static_cast<int>(file_argv.size()), file_argv.data(), "/srv/gui");
    assert(disabled_gateway.config);
    assert(disabled_gateway.config->smithproxy);
    assert(!disabled_gateway.config->smithproxy->api_credential);
    assert(!disabled_gateway.config->gateway_credential);
    assert(std::getenv("SMITHPROXY_API_KEY") == nullptr);
    assert(std::getenv("SMITHPROXY_GUI_GATEWAY_SECRET") == nullptr);

    std::vector<std::string> duplicate_file_arguments{
        "smithproxy-gui", "--gui-config-file", gui_config_path.string(),
        "--config", gui_config_path.string(),
    };
    std::vector<char*> duplicate_file_argv;
    for (auto& argument : duplicate_file_arguments) duplicate_file_argv.push_back(argument.data());
    assert(!parse_config(
        static_cast<int>(duplicate_file_argv.size()), duplicate_file_argv.data(), "/srv/gui").config);
    std::filesystem::remove_all(gui_config_root);

    std::vector<std::string> remote_arguments{"smithproxy-gui", "--bind", "0.0.0.0"};
    std::vector<char*> remote_argv;
    for (auto& argument : remote_arguments) remote_argv.push_back(argument.data());
    const auto standalone_remote = parse_config(
        static_cast<int>(remote_argv.size()), remote_argv.data(), "/srv/gui");
    assert(standalone_remote.config);
    assert(!standalone_remote.config->gateway_credential);

    setenv("SMITHPROXY_GUI_GATEWAY_SECRET", "0123456789abcdef0123456789abcdef", 1);
    const auto authenticated_remote = parse_config(
        static_cast<int>(remote_argv.size()), remote_argv.data(), "/srv/gui");
    assert(authenticated_remote.config);
    assert(!authenticated_remote.config->gateway_credential);
    unsetenv("SMITHPROXY_GUI_GATEWAY_SECRET");
    return 0;
}
