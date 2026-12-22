#include "config_snapshot.hpp"

#include "revision.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cctype>
#include <initializer_list>
#include <limits>
#include <map>
#include <set>

namespace smithproxy::gui {
namespace {

using Json = nlohmann::json;

constexpr std::size_t maximum_named_objects = 4096U;
constexpr std::size_t maximum_policies = 4096U;
constexpr std::size_t maximum_references = 256U;
constexpr std::size_t maximum_name_length = 128U;
constexpr std::size_t maximum_value_length = 1024U;
constexpr std::size_t maximum_rule_length = 65536U;
constexpr std::uint64_t maximum_config_integer = 2147483647U;

bool valid_name(const std::string& value);

constexpr std::size_t maximum_unmapped_paths = 128U;
constexpr std::string_view internal_config_section = "*_internal_*";

bool safe_config_field_name(const std::string_view value) {
    if (value.empty()) return false;
    const auto first = static_cast<unsigned char>(value.front());
    const bool valid_first_character = std::isalpha(first) != 0 || value.front() == '_';
    if (!valid_first_character) return false;
    return std::all_of(value.begin() + 1, value.end(), [](const unsigned char character) {
        return std::isalnum(character) != 0 || character == '_' || character == '-';
    });
}

// Record schema drift without allowing an unknown value to cross the backend
// boundary. Unsafe field names are represented by one stable placeholder.
void append_unmapped_fields(
    const Json& object, const std::string_view prefix,
    const std::initializer_list<std::string_view> allowed,
    std::vector<std::string>& paths) {
    if (!object.is_object() || paths.size() >= maximum_unmapped_paths) return;
    const std::set<std::string_view, std::less<>> allowed_fields(allowed);
    for (const auto& [name, ignored] : object.items()) {
        if (allowed_fields.contains(name) || paths.size() >= maximum_unmapped_paths) continue;
        const auto field = safe_config_field_name(name) ? name : std::string{"_invalid_field_name"};
        paths.push_back(std::string(prefix) + '.' + field);
    }
}

std::vector<std::string> unmapped_fixed_schema_paths(const Json& config) {
    std::vector<std::string> paths;
    const auto inspect_object = [&](const char* section, const std::initializer_list<std::string_view> allowed) {
        const auto value = config.find(section);
        if (value != config.end()) append_unmapped_fields(*value, section, allowed, paths);
    };

    inspect_object("settings", {
        "accept_tproxy", "accept_redirect", "accept_socks", "accept_http_connect", "accept_api",
        "extended_local_destination_protection", "policy_fail_open", "policy_access_request_fail_open",
        "plaintext_workers", "ssl_workers", "udp_workers", "dtls_workers", "quic_workers",
        "socks_workers", "http_connect_workers", "plaintext_port", "ssl_port", "udp_port",
        "dtls_port", "quic_port", "socks_port", "http_connect_port", "ssl_ocsp_status_ttl",
        "ssl_crl_status_ttl", "default_write_payload", "write_payload_dir", "write_pcap_single_quota",
        "log_level", "log_file", "log_console", "sslkeylog_file", "syslog_server", "syslog_port",
        "syslog_facility", "syslog_level", "syslog_family", "udp_quick_ports", "certs_path",
        "certs_ca_key_password", "certs_ctlog", "certs_ctlog_url", "custom_cert_fallback_dir", "ca_bundle_path",
        "ca_bundle_file", "messages_dir", "write_payload_file_prefix", "write_payload_file_suffix",
        "tpool_log", "ssl_autodetect", "ssl_autodetect_harder", "ssl_use_ktls", "nameservers",
        "interfaces", "cli", "web_rating", "admin", "tuning", "socks", "http_connect",
        "http_api", "webhook",
    });
    inspect_object("networking", {
        "table", "control_socket", "placement", "interfaces", "tenant_ranges", "tenant_index",
        "tcp_all", "udp_all", "ipv6_udp", "tcp_ports", "tls_ports", "udp_ports", "dtls_ports",
        "drop_udp_ports", "redirect_tcp_port", "redirect_tls_port", "redirect_dns_port",
        "redirect_exempt_uids", "redirect_exempt_lan", "bypass", "manage_routing", "manage_sysctls",
        "routing_table", "routing_priority", "forwarding", "nonlocal_bind", "tcp_low_latency",
        "tcp_syn_retries", "mark", "mask", "blackhole_max_ttl_ms",
    });
    inspect_object("debug", {
        "log_data_crc", "log_sockets", "log_online_cx_name", "log_srclines",
        "log_srclines_always", "log",
    });
    inspect_object("captures", {"local", "remote", "options"});

    const auto settings = config.find("settings");
    if (settings != config.end() && settings->is_object()) {
        const auto inspect_group = [&](const char* group, const std::initializer_list<std::string_view> allowed) {
            const auto value = settings->find(group);
            if (value != settings->end()) {
                append_unmapped_fields(*value, std::string{"settings."} + group, allowed, paths);
            }
        };
        inspect_group("cli", {"ssh"});
        if (const auto cli = settings->find("cli"); cli != settings->end() && cli->is_object()) {
            if (const auto ssh = cli->find("ssh"); ssh != cli->end()) {
                append_unmapped_fields(
                    *ssh, "settings.cli.ssh", {"enabled", "address", "port", "bind_interface"}, paths);
            }
        }
        inspect_group("web_rating", {"wot_key"});
        inspect_group("admin", {"group"});
        inspect_group("tuning", {
            "host_bufsz_min", "host_bufsz_max_multiplier", "host_write_full", "host_io_batch",
            "tls_write_chunk", "quic_listener_rcvbuf", "quic_inbox_packets", "quic_inbox_bytes",
            "host_open_timeout", "host_idle_timeout", "nbr_cache_size",
        });
        inspect_group("socks", {"async_dns", "ipver_mixing", "prefer_ipv6", "proxy_authorization"});
        inspect_group("http_connect", {"proxy_authorization"});
        inspect_group("http_api", {
            "keys", "allowed_ips", "key_timeout", "port", "key_extend_on_access", "loopback_only",
            "pam_login", "allow_api_header", "bind_address", "bind_interface",
        });
        inspect_group("webhook", {
            "enabled", "tls_verify", "synchronous_mode", "url", "sift", "sift_url", "sift_tenant_id",
            "sift_instance_id", "sift_payload_limit_per_direction", "sift_lored_mode",
            "sift_lored_include_url", "hostid", "bind_interface", "api_override", "ping_interval",
            "nbr_update_interval", "nbr_tag_refresh_age", "task_debug", "task_debug_dump",
        });
        if (const auto rules = settings->find("interfaces"); rules != settings->end() && rules->is_array()) {
            for (const auto& rule : *rules) {
                append_unmapped_fields(
                    rule, "settings.interfaces[]",
                    {"description", "match_type", "match", "role"}, paths);
            }
        }
    }

    const auto networking = config.find("networking");
    if (networking != config.end() && networking->is_object()) {
        if (const auto bypass = networking->find("bypass"); bypass != networking->end() && bypass->is_array()) {
            for (const auto& rule : *bypass) {
                append_unmapped_fields(rule, "networking.bypass[]", {"source", "destination", "port"}, paths);
            }
        }
    }

    const auto captures = config.find("captures");
    if (captures != config.end() && captures->is_object()) {
        const auto inspect_group = [&](const char* group, const std::initializer_list<std::string_view> allowed) {
            const auto value = captures->find(group);
            if (value != captures->end()) {
                append_unmapped_fields(*value, std::string{"captures."} + group, allowed, paths);
            }
        };
        inspect_group("local", {"enabled", "dir", "file_prefix", "file_suffix", "format", "pcap_quota"});
        inspect_group("remote", {"enabled", "tun_type", "gre_format", "tun_dst", "tun_ttl", "bind_interface"});
        inspect_group("options", {"calculate_checksums", "metadata", "statistics", "transport", "protocol_events"});
    }

    // Named objects and ordered policies use dynamic entry names or indexes,
    // so report one schema path per unknown field instead of leaking entry names.
    const auto inspect_collection = [&](const char* section,
                                        const std::initializer_list<std::string_view> allowed) {
        const auto collection = config.find(section);
        if (collection == config.end()) return;
        if (collection->is_object()) {
            for (const auto& entry : collection->items()) {
                append_unmapped_fields(entry.value(), std::string{section} + "[]", allowed, paths);
            }
        } else if (collection->is_array()) {
            for (const auto& entry : *collection) {
                append_unmapped_fields(entry, std::string{section} + "[]", allowed, paths);
            }
        }
    };
    inspect_collection("address_objects", {"type", "value", "cidr", "fqdn"});
    inspect_collection("port_objects", {"start", "end"});
    inspect_collection("proto_objects", {"id"});
    inspect_collection("policy", {
        "name", "disabled", "proto", "src", "sport", "dst", "dport", "features", "action",
        "nat", "routing", "tls_profile", "ssh_profile", "detection_profile", "content_profile",
        "auth_profile", "alg_dns_profile", "script_profile", "ingress_role", "egress_role",
    });
    inspect_collection("routing", {
        "dnat_address", "dnat_port", "dnat_lb_method", "rewrite_sni", "rewrite_sni_to",
    });
    inspect_collection("tls_profiles", {
        "inspect", "use_pfs", "left_use_pfs", "right_use_pfs", "left_disable_reuse",
        "right_disable_reuse", "align_crypto_params", "allow_untrusted_issuers", "allow_invalid_certs", "allow_self_signed",
        "ct_enable", "ocsp_mode", "ocsp_stapling", "ocsp_stapling_mode", "alpn_block",
        "sni_based_cert", "ip_based_cert", "only_custom_certs", "no_fallback_bypass",
        "sni_filter_use_dns_cache", "sni_filter_use_dns_domain_tree", "redirect_warning_ports",
        "failed_certcheck_replacement", "failed_certcheck_override", "failed_certcheck_override_timeout",
        "failed_certcheck_override_timeout_type", "sslkeylog", "client_hello_timeout", "handshake_timeout",
        "sni_filter_bypass", "client_cert_action", "alerts",
    });
    inspect_collection("detection_profiles", {"mode", "engines_enabled", "kb_enabled"});
    inspect_collection("content_profiles", {
        "write_payload", "write_format", "write_limit_client", "write_limit_server", "webhook_enable",
        "webhook_lock_traffic", "ja4_tls_ch", "ja4_tls_ch_ignore_sni", "ja4_tls_sh", "ja4_http",
        "rules_session_filter", "content_rules",
    });
    inspect_collection("ssh_profiles", {
        "host_key", "hostkey_policy", "shell", "exec", "subsystem", "pty", "environment",
        "local_forward", "remote_forward", "x11", "agent",
    });
    inspect_collection("alg_dns_profiles", {"match_request_id", "randomize_id", "cached_responses"});
    inspect_collection("script_profiles", {"type", "script-file"});
    inspect_collection("auth_profiles", {"authenticate", "resolve", "identities"});
    inspect_collection("tls_ca", {"path"});
    inspect_collection("starttls_signatures", {
        "cat", "name", "side", "severity", "group", "enables", "engine", "on_match_error", "flow",
    });
    inspect_collection("detection_signatures", {
        "cat", "name", "side", "severity", "group", "enables", "engine", "on_match_error", "flow",
    });

    const auto inspect_named_nested_collection = [&](const char* section, const char* nested,
                                                       const std::string_view prefix,
                                                       const std::initializer_list<std::string_view> allowed) {
        const auto collection = config.find(section);
        if (collection == config.end() || !collection->is_object()) return;
        for (const auto& entry : collection->items()) {
            if (!entry.value().is_object()) continue;
            const auto nested_collection = entry.value().find(nested);
            if (nested_collection == entry.value().end()) continue;
            if (nested_collection->is_object()) {
                for (const auto& nested_entry : nested_collection->items()) {
                    append_unmapped_fields(nested_entry.value(), prefix, allowed, paths);
                }
            } else if (nested_collection->is_array()) {
                for (const auto& nested_entry : *nested_collection) {
                    append_unmapped_fields(nested_entry, prefix, allowed, paths);
                }
            }
        }
    };
    inspect_named_nested_collection(
        "content_profiles", "content_rules", "content_profiles[].content_rules[]",
        {"match", "replace", "fill_length", "replace_each_nth"});
    inspect_named_nested_collection(
        "auth_profiles", "identities", "auth_profiles[].identities[]",
        {"detection_profile", "content_profile", "tls_profile", "alg_dns_profile"});

    const auto inspect_signature_flow = [&](const char* section) {
        const auto signatures = config.find(section);
        if (signatures == config.end() || !signatures->is_array()) return;
        for (const auto& signature : *signatures) {
            if (!signature.is_object()) continue;
            const auto flow = signature.find("flow");
            if (flow == signature.end() || !flow->is_array()) continue;
            for (const auto& step : *flow) {
                append_unmapped_fields(
                    step, std::string{section} + "[].flow[]",
                    {"side", "type", "signature", "bytes_start", "bytes_max"}, paths);
            }
        }
    };
    inspect_signature_flow("starttls_signatures");
    inspect_signature_flow("detection_signatures");

    std::sort(paths.begin(), paths.end());
    paths.erase(std::unique(paths.begin(), paths.end()), paths.end());
    return paths;
}

std::optional<Json> section_value(const std::string_view payload, const char* section) {
    const auto document = Json::parse(payload, nullptr, false);
    if (document.is_discarded() || !document.is_object()) return std::nullopt;
    const auto success = document.find("success");
    if (success == document.end() || !success->is_object()) return std::nullopt;
    const auto value = success->find(section);
    if (value == success->end()) return std::nullopt;
    return std::optional<Json>(std::in_place, *value);
}

std::optional<std::string> bounded_string(const Json& object, const char* key,
                                          const std::size_t maximum, const bool optional = false) {
    const auto value = object.find(key);
    if (value == object.end()) return optional ? std::optional<std::string>{std::string{}} : std::nullopt;
    if (!value->is_string()) return std::nullopt;
    auto result = value->get<std::string>();
    if (result.size() > maximum) return std::nullopt;
    return result;
}

std::optional<std::vector<std::string>> string_array(
    const Json& object, const char* key, const bool optional = false) {
    const auto value = object.find(key);
    if (value == object.end()) {
        return optional ? std::optional<std::vector<std::string>>{std::vector<std::string>{}} : std::nullopt;
    }
    if (!value->is_array() || value->size() > maximum_references) {
        return std::nullopt;
    }
    std::vector<std::string> result;
    result.reserve(value->size());
    for (const auto& item : *value) {
        if (!item.is_string()) return std::nullopt;
        auto text = item.get<std::string>();
        if (text.empty() || text.size() > maximum_name_length) return std::nullopt;
        result.push_back(std::move(text));
    }
    return result;
}

std::optional<std::vector<std::uint64_t>> optional_decimal_array(
    const Json& object, const char* key, const std::uint64_t maximum) {
    const auto value = object.find(key);
    if (value == object.end()) return std::vector<std::uint64_t>{};
    if (!value->is_array() || value->size() > maximum_references) return std::nullopt;
    std::vector<std::uint64_t> result;
    result.reserve(value->size());
    for (const auto& item : *value) {
        std::uint64_t parsed{};
        if (item.is_number_unsigned()) {
            parsed = item.get<std::uint64_t>();
        } else if (item.is_number_integer()) {
            const auto signed_value = item.get<std::int64_t>();
            if (signed_value < 0) return std::nullopt;
            parsed = static_cast<std::uint64_t>(signed_value);
        } else if (item.is_string()) {
            const auto& text = item.get_ref<const std::string&>();
            const auto [end, error] = std::from_chars(
                text.data(), text.data() + text.size(), parsed);
            if (text.empty() || error != std::errc{} || end != text.data() + text.size()) {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }
        if (parsed > maximum || std::find(result.begin(), result.end(), parsed) != result.end()) {
            return std::nullopt;
        }
        result.push_back(parsed);
    }
    return result;
}

std::optional<std::uint64_t> decimal(const Json& object, const char* key) {
    const auto text = bounded_string(object, key, 20U);
    if (!text || text->empty()) return std::nullopt;
    std::uint64_t result{};
    const auto [end, error] = std::from_chars(text->data(), text->data() + text->size(), result);
    if (error != std::errc{} || end != text->data() + text->size()) return std::nullopt;
    return result;
}

std::optional<std::uint64_t> optional_decimal(
    const Json& object, const char* key, const std::uint64_t fallback, const std::uint64_t maximum) {
    if (object.find(key) == object.end()) return fallback;
    const auto result = decimal(object, key);
    if (!result || *result > maximum) return std::nullopt;
    return result;
}

std::optional<std::int64_t> optional_signed_decimal(
    const Json& object, const char* key, const std::int64_t fallback,
    const std::int64_t minimum, const std::int64_t maximum) {
    if (object.find(key) == object.end()) return fallback;
    const auto text = bounded_string(object, key, 20U);
    if (!text || text->empty()) return std::nullopt;
    std::int64_t result{};
    const auto [end, error] = std::from_chars(text->data(), text->data() + text->size(), result);
    if (error != std::errc{} || end != text->data() + text->size() ||
        result < minimum || result > maximum) {
        return std::nullopt;
    }
    return result;
}

std::optional<std::size_t> optional_named_object_size(const Json& object, const char* key) {
    const auto value = object.find(key);
    if (value == object.end()) return 0U;
    if (!value->is_object() || value->size() > maximum_references) return std::nullopt;
    for (const auto& [name, item] : value->items()) {
        if (!valid_name(name) || !item.is_object()) return std::nullopt;
    }
    return value->size();
}

std::optional<bool> boolean_scalar(const Json& object, const char* key, const bool fallback) {
    const auto value = object.find(key);
    if (value == object.end()) return fallback;
    if (!value->is_string()) return std::nullopt;
    const auto text = value->get<std::string>();
    if (text == "0" || text == "false") return false;
    if (text == "1" || text == "true") return true;
    return std::nullopt;
}

std::optional<bool> required_boolean_scalar(const Json& object, const char* key) {
    if (object.find(key) == object.end()) return std::nullopt;
    return boolean_scalar(object, key, false);
}

bool valid_name(const std::string& value) {
    if (value.empty() || value.size() > maximum_name_length) return false;
    for (const unsigned char character : value) {
        if (character < 0x20U || character == 0x7fU) return false;
    }
    return true;
}

std::string stable_id(const char* prefix, const std::size_t index) {
    return std::string(prefix) + '-' + std::to_string(index);
}

bool parse_addresses(const Json& section, ConfigSnapshot& snapshot, std::string& error) {
    if (!section.is_object() || section.size() > maximum_named_objects) {
        error = "Smithproxy returned an invalid address object collection";
        return false;
    }
    snapshot.addresses.reserve(section.size());
    std::size_t index{};
    for (const auto& [name, value] : section.items()) {
        if (!valid_name(name) || !value.is_object()) {
            error = "Smithproxy returned an invalid address object";
            return false;
        }
        const auto raw_type = bounded_string(value, "type", 16U);
        if (!raw_type) {
            error = "Smithproxy address object type is invalid";
            return false;
        }
        std::string type;
        std::string transaction_value_field;
        std::optional<std::string> address;
        if (*raw_type == "cidr" || *raw_type == "fqdn") {
            type = *raw_type;
            transaction_value_field = "value";
            address = bounded_string(value, "value", maximum_value_length);
        } else if (*raw_type == "0") {
            type = "cidr";
            transaction_value_field = "cidr";
            address = bounded_string(value, "cidr", maximum_value_length);
        } else if (*raw_type == "1") {
            type = "fqdn";
            transaction_value_field = "fqdn";
            address = bounded_string(value, "fqdn", maximum_value_length);
        }
        if (!address || address->empty()) {
            error = "Smithproxy address object value is invalid";
            return false;
        }
        snapshot.addresses.push_back({
            stable_id("address", index++), name, type, *address,
            std::move(transaction_value_field),
        });
    }
    return true;
}

bool parse_ports(const Json& section, ConfigSnapshot& snapshot, std::string& error) {
    if (!section.is_object() || section.size() > maximum_named_objects) {
        error = "Smithproxy returned an invalid port object collection";
        return false;
    }
    snapshot.ports.reserve(section.size());
    std::size_t index{};
    for (const auto& [name, value] : section.items()) {
        const auto start = value.is_object() ? decimal(value, "start") : std::nullopt;
        const auto end = value.is_object() ? decimal(value, "end") : std::nullopt;
        if (!valid_name(name) || !start || !end || *start > *end || *end > 65535U) {
            error = "Smithproxy returned an invalid port object";
            return false;
        }
        snapshot.ports.push_back({stable_id("port", index++), name, *start, *end});
    }
    return true;
}

bool parse_protocols(const Json& section, ConfigSnapshot& snapshot, std::string& error) {
    if (!section.is_object() || section.size() > maximum_named_objects) {
        error = "Smithproxy returned an invalid protocol object collection";
        return false;
    }
    snapshot.protocols.reserve(section.size());
    std::size_t index{};
    for (const auto& [name, value] : section.items()) {
        const auto number = value.is_object() ? decimal(value, "id") : std::nullopt;
        if (!valid_name(name) || !number || *number == 0U || *number > 255U) {
            error = "Smithproxy returned an invalid protocol object";
            return false;
        }
        snapshot.protocols.push_back({stable_id("protocol", index++), name, *number});
    }
    return true;
}

bool parse_policies(const Json& section, ConfigSnapshot& snapshot, std::string& error) {
    if (!section.is_array() || section.size() > maximum_policies) {
        error = "Smithproxy returned an invalid policy collection";
        return false;
    }
    snapshot.policies.reserve(section.size());
    for (std::size_t index = 0; index < section.size(); ++index) {
        const auto& value = section[index];
        if (!value.is_object()) {
            error = "Smithproxy returned an invalid policy entry";
            return false;
        }
        const auto configured_name = bounded_string(value, "name", maximum_name_length, true);
        const auto disabled = boolean_scalar(value, "disabled", false);
        const auto protocol = bounded_string(value, "proto", maximum_name_length);
        const auto sources = string_array(value, "src");
        const auto source_ports = string_array(value, "sport");
        const auto destinations = string_array(value, "dst");
        const auto destination_ports = string_array(value, "dport");
        const auto features = string_array(value, "features", true);
        const auto action = bounded_string(value, "action", 32U);
        const auto nat = bounded_string(value, "nat", maximum_name_length, true);
        const auto routing = bounded_string(value, "routing", maximum_name_length, true);
        const auto tls_profile = bounded_string(value, "tls_profile", maximum_name_length, true);
        const auto ssh_profile = bounded_string(value, "ssh_profile", maximum_name_length, true);
        const auto detection_profile = bounded_string(value, "detection_profile", maximum_name_length, true);
        const auto content_profile = bounded_string(value, "content_profile", maximum_name_length, true);
        const auto auth_profile = bounded_string(value, "auth_profile", maximum_name_length, true);
        const auto dns_profile = bounded_string(value, "alg_dns_profile", maximum_name_length, true);
        const auto script_profile = bounded_string(value, "script_profile", maximum_name_length, true);
        const auto ingress_role = bounded_string(value, "ingress_role", maximum_name_length, true);
        const auto egress_role = bounded_string(value, "egress_role", maximum_name_length, true);
        if (!configured_name || !disabled || !protocol || protocol->empty() || !sources || !source_ports || !destinations ||
            !destination_ports || !features || !action || action->empty() || !nat || !routing || !tls_profile ||
            !ssh_profile || !detection_profile || !content_profile || !auth_profile || !dns_profile || !script_profile ||
            !ingress_role || !egress_role) {
            error = "Smithproxy policy fields are invalid";
            return false;
        }
        snapshot.policies.push_back({
            stable_id("policy", index),
            configured_name->empty() ? "Policy " + std::to_string(index + 1U) : *configured_name,
            !*disabled, *protocol,
            *sources, *source_ports, *destinations, *destination_ports,
            *features, *action, *nat, *routing, *tls_profile, *ssh_profile,
            *detection_profile, *content_profile, *auth_profile, *dns_profile, *script_profile,
            *ingress_role, *egress_role,
        });
    }
    return true;
}

} // namespace

ConfigRevisionParseResult parse_config_revision(const std::string_view payload) {
    const auto document = Json::parse(payload, nullptr, false);
    if (document.is_discarded() || !document.is_object() || document.size() != 1U ||
        !document.contains("success") || !document["success"].is_object() ||
        document["success"].size() != 1U ||
        !document["success"].contains("revision") ||
        !document["success"]["revision"].is_string()) {
        return {std::nullopt, "Smithproxy returned an invalid configuration revision envelope"};
    }
    auto revision = document["success"]["revision"].get<std::string>();
    if (!is_config_revision(revision)) {
        return {std::nullopt, "Smithproxy returned an invalid canonical configuration revision"};
    }
    return {std::move(revision), {}};
}

ConfigSnapshotParseResult parse_config_snapshot(
    const std::string_view policy_payload,
    const std::string_view address_payload,
    const std::string_view port_payload,
    const std::string_view protocol_payload) {
    const auto policies = section_value(policy_payload, "policy");
    const auto addresses = section_value(address_payload, "address_objects");
    const auto ports = section_value(port_payload, "port_objects");
    const auto protocols = section_value(protocol_payload, "proto_objects");
    if (!policies || !addresses || !ports || !protocols) {
        return {std::nullopt, "Smithproxy returned an invalid configuration envelope"};
    }

    ConfigSnapshot result;
    result.state = "ready";
    result.detail = "Smithproxy runtime configuration is current";
    std::string error;
    if (!parse_addresses(*addresses, result, error) ||
        !parse_ports(*ports, result, error) ||
        !parse_protocols(*protocols, result, error) ||
        !parse_policies(*policies, result, error)) {
        return {std::nullopt, std::move(error)};
    }
    return {std::move(result), {}};
}

std::string EngineSchema::warning() const {
    if (writable()) return {};
    if (!version) return "Cannot determine the Core configuration schema. Check the Core configuration state.";

    const auto versions = " Core schema " + std::to_string(epoch) + "." + std::to_string(version) +
        ", GUI supports " + std::to_string(supported_epoch) + "." + std::to_string(supported) + ". ";
    if (version > supported) {
        return "GUI is older than Smithproxy Core." + versions + "Upgrade the GUI.";
    }
    return "Smithproxy Core is older than the GUI." + versions + "Upgrade Smithproxy Core.";
}

static unsigned schema_number(const Json& object, const char* key) {
    const auto field = object.find(key);
    const auto value = field != object.end() && field->is_number_unsigned()
        ? field->get<std::uint64_t>() : decimal(object, key).value_or(0);
    return value <= std::numeric_limits<unsigned>::max() ? static_cast<unsigned>(value) : 0;
}

ConfigSnapshotParseResult parse_config_state(const std::string_view payload, EngineSchema* observed) {
    const auto document = Json::parse(payload, nullptr, false);
    if (!document.is_object() || !document.contains("config") || !document["config"].is_object()) {
        return {std::nullopt, "Smithproxy returned an invalid configuration state"};
    }

    // Read the epoch before interpreting any version-dependent values. An
    // incompatible document can have an entirely different configuration tree.
    EngineSchema schema;
    const auto internal = document["config"].find(internal_config_section);
    if (internal != document["config"].end() && internal->is_object()) {
        schema.version = schema_number(*internal, "schema");
        if (internal->contains("schema_epoch")) schema.epoch = schema_number(*internal, "schema_epoch");
    }
    if (observed) *observed = schema;
    if (schema.epoch != EngineSchema::supported_epoch) {
        return {std::nullopt, "Incompatible Core configuration epoch"};
    }
    if (!document.contains("state") || document["state"] != "ready" ||
        !document.contains("revision") || !document["revision"].is_string() ||
        !document.contains("saved_revision") || !document["saved_revision"].is_string() ||
        !document.contains("unsaved") || !document["unsaved"].is_boolean()) {
        return {std::nullopt, "Smithproxy returned an invalid configuration state"};
    }

    const auto revision = document["revision"].get<std::string>();
    const auto saved_revision = document["saved_revision"].get<std::string>();
    if (!is_config_revision(revision) || !is_config_revision(saved_revision)) {
        return {std::nullopt, "Smithproxy returned an invalid configuration state revision"};
    }

    // Existing section parsers remain the single validation boundary. The
    // atomic endpoint carries the same config tree without the legacy
    // {"success": ...} transport envelope, so adapt it once here.
    auto config = document["config"];
    constexpr std::array collection_shapes{
        std::pair{"policy", Json::value_t::array},
        std::pair{"address_objects", Json::value_t::object},
        std::pair{"port_objects", Json::value_t::object},
        std::pair{"proto_objects", Json::value_t::object},
        std::pair{"detection_profiles", Json::value_t::object},
        std::pair{"content_profiles", Json::value_t::object},
        std::pair{"tls_ca", Json::value_t::object},
        std::pair{"tls_profiles", Json::value_t::object},
        std::pair{"ssh_profiles", Json::value_t::object},
        std::pair{"alg_dns_profiles", Json::value_t::object},
        std::pair{"routing", Json::value_t::object},
        std::pair{"starttls_signatures", Json::value_t::array},
        std::pair{"detection_signatures", Json::value_t::array},
        std::pair{"script_profiles", Json::value_t::object},
        std::pair{"auth_profiles", Json::value_t::object},
    };
    std::vector<std::string> present_collections;
    present_collections.reserve(collection_shapes.size());
    for (const auto& [name, shape] : collection_shapes) {
        if (config.contains(name)) {
            present_collections.emplace_back(name);
        } else {
            config[name] = shape == Json::value_t::array ? Json::array() : Json::object();
        }
    }
    const auto captures_present = config.contains("captures");
    const std::set<std::string, std::less<>> mapped_sections{
        "settings", "debug", "networking", "captures", "policy",
        "address_objects", "port_objects", "proto_objects", "detection_profiles",
        "content_profiles", "tls_ca", "tls_profiles", "ssh_profiles",
        "alg_dns_profiles", "routing", "starttls_signatures", "detection_signatures",
        "script_profiles", "auth_profiles",
    };
    std::vector<std::string> unmapped_sections;
    for (const auto& [name, ignored] : config.items()) {
        // Core owns this synthetic versioning/catalogue subtree. It is not an
        // administrator-facing setting and therefore cannot be schema drift.
        const bool core_internal = name == internal_config_section;
        if (!mapped_sections.contains(name) && !core_internal) {
            unmapped_sections.push_back(name);
        }
    }
    std::sort(unmapped_sections.begin(), unmapped_sections.end());
    auto unmapped_paths = unmapped_fixed_schema_paths(config);

    // Empty collections are optional in valid Smithproxy configurations.
    // Normalize only the parser input; presence remains available below for
    // capability gating because Add cannot create a missing parent collection.
    const auto envelope = Json{{"success", config}}.dump();
    auto parsed = parse_config_snapshot(envelope, envelope, envelope, envelope);
    if (!parsed.snapshot) return parsed;

    auto settings = parse_config_settings(envelope);
    auto networking = parse_config_networking(envelope);
    auto debug = parse_config_debug(envelope);
    auto captures = captures_present ? parse_config_captures(envelope) : ConfigCapturesParseResult{};
    auto security = parse_config_security_assets(envelope, envelope, envelope);
    if (!settings.settings) return {std::nullopt, std::move(settings.error)};
    if (!networking.error.empty()) return {std::nullopt, std::move(networking.error)};
    if (!debug.debug) return {std::nullopt, std::move(debug.error)};
    if (captures_present && !captures.captures) return {std::nullopt, std::move(captures.error)};
    if (!security.security_assets) return {std::nullopt, std::move(security.error)};

    constexpr std::array profile_categories{
        std::pair{"detection_profiles", "detection"},
        std::pair{"content_profiles", "content"},
        std::pair{"tls_profiles", "tls"},
        std::pair{"ssh_profiles", "ssh"},
        std::pair{"alg_dns_profiles", "dns"},
        std::pair{"script_profiles", "script"},
        std::pair{"auth_profiles", "authentication"},
        std::pair{"routing", "routing"},
    };
    for (const auto& [section, type] : profile_categories) {
        auto profiles = parse_config_profiles(envelope, section, type);
        if (!profiles.profiles) return {std::nullopt, std::move(profiles.error)};
        parsed.snapshot->profiles.insert(
            parsed.snapshot->profiles.end(),
            std::make_move_iterator(profiles.profiles->begin()),
            std::make_move_iterator(profiles.profiles->end()));
    }
    finalize_private_profile_references(parsed.snapshot->profiles);
    parsed.snapshot->settings = std::move(settings.settings);
    parsed.snapshot->networking = std::move(networking.networking);
    parsed.snapshot->debug = std::move(debug.debug);
    parsed.snapshot->captures = std::move(captures.captures);
    parsed.snapshot->security_assets = std::move(security.security_assets);
    parsed.snapshot->revision = revision;
    parsed.snapshot->saved_revision = saved_revision;
    parsed.snapshot->unsaved = document["unsaved"].get<bool>();
    parsed.snapshot->captures_present = captures_present;
    parsed.snapshot->present_collections = std::move(present_collections);
    parsed.snapshot->schema = schema;
    parsed.snapshot->unmapped_sections = std::move(unmapped_sections);
    parsed.snapshot->unmapped_paths = std::move(unmapped_paths);
    // Atomic snapshots bind every synthesized entity ID to one canonical
    // revision. They remain safe transaction handles until that revision
    // changes, unlike IDs assembled from legacy multi-request reads.
    parsed.snapshot->stable_entity_ids = true;
    return parsed;
}

ConfigProfileParseResult parse_config_profiles(
    const std::string_view payload,
    const std::string_view section,
    const std::string_view type) {
    if (!valid_name(std::string(section)) || !valid_name(std::string(type))) {
        return {std::nullopt, "Invalid configuration profile category"};
    }
    const auto value = section_value(payload, std::string(section).c_str());
    if (!value || !value->is_object() || value->size() > maximum_named_objects) {
        return {std::nullopt, "Smithproxy returned an invalid profile collection"};
    }
    std::vector<ConfigProfile> result;
    result.reserve(value->size());
    std::size_t index{};
    for (const auto& [name, profile] : value->items()) {
        if (!valid_name(name) || !profile.is_object()) {
            return {std::nullopt, "Smithproxy returned an invalid profile entry"};
        }
        std::optional<ConfigRoutingProfile> routing;
        std::optional<ConfigTlsProfile> tls;
        std::optional<ConfigDetectionProfile> detection;
        std::optional<ConfigContentProfile> content;
        std::optional<ConfigSshProfile> ssh;
        std::optional<ConfigDnsProfile> dns;
        std::optional<ConfigScriptProfile> script;
        std::optional<ConfigAuthProfile> authentication;
        if (type == "routing") {
            const auto addresses = string_array(profile, "dnat_address", true);
            const auto ports = string_array(profile, "dnat_port", true);
            const auto method = bounded_string(profile, "dnat_lb_method", 32U, true);
            const auto rewrite_sni = bounded_string(profile, "rewrite_sni", maximum_value_length, true);
            const auto rewrite_sni_to = bounded_string(profile, "rewrite_sni_to", maximum_value_length, true);
            if (!addresses || !ports || !method ||
                (*method != "" && *method != "round-robin" && *method != "sticky-l3" && *method != "sticky-l4") ||
                !rewrite_sni || !rewrite_sni_to || (rewrite_sni->empty() != rewrite_sni_to->empty())) {
                return {std::nullopt, "Smithproxy returned an invalid routing profile"};
            }
            routing = ConfigRoutingProfile{
                *addresses,
                *ports,
                method->empty() ? "round-robin" : *method,
                *rewrite_sni,
                *rewrite_sni_to,
            };
        } else if (type == "tls") {
            const auto inspect = boolean_scalar(profile, "inspect", false);
            const auto use_pfs = boolean_scalar(profile, "use_pfs", true);
            const auto left_use_pfs = boolean_scalar(profile, "left_use_pfs", true);
            const auto right_use_pfs = boolean_scalar(profile, "right_use_pfs", true);
            const auto left_disable_reuse = boolean_scalar(profile, "left_disable_reuse", false);
            const auto right_disable_reuse = boolean_scalar(profile, "right_disable_reuse", false);
            const auto align_crypto_params = boolean_scalar(profile, "align_crypto_params", false);
            const auto allow_untrusted = boolean_scalar(profile, "allow_untrusted_issuers", false);
            const auto allow_invalid = boolean_scalar(profile, "allow_invalid_certs", false);
            const auto allow_self_signed = boolean_scalar(profile, "allow_self_signed", false);
            const auto ct = boolean_scalar(profile, "ct_enable", true);
            const auto ocsp_mode = optional_decimal(profile, "ocsp_mode", 0U, 2U);
            const auto stapling = boolean_scalar(profile, "ocsp_stapling", false);
            const auto stapling_mode = optional_decimal(profile, "ocsp_stapling_mode", 0U, 2U);
            const auto alpn = boolean_scalar(profile, "alpn_block", false);
            const auto sni_cert = boolean_scalar(profile, "sni_based_cert", true);
            const auto ip_cert = boolean_scalar(profile, "ip_based_cert", true);
            const auto custom_only = boolean_scalar(profile, "only_custom_certs", false);
            const auto no_fallback = boolean_scalar(profile, "no_fallback_bypass", false);
            const auto dns_cache = boolean_scalar(profile, "sni_filter_use_dns_cache", true);
            const auto dns_tree = boolean_scalar(profile, "sni_filter_use_dns_domain_tree", true);
            const auto warning_ports = optional_decimal_array(profile, "redirect_warning_ports", 65535U);
            const auto failed_replacement = boolean_scalar(profile, "failed_certcheck_replacement", true);
            const auto failed_override = boolean_scalar(profile, "failed_certcheck_override", false);
            const auto override_timeout = optional_decimal(
                profile, "failed_certcheck_override_timeout", 600U, maximum_config_integer);
            const auto override_timeout_type = optional_decimal(
                profile, "failed_certcheck_override_timeout_type", 0U, 1U);
            const auto key_log = boolean_scalar(profile, "sslkeylog", false);
            const auto hello_timeout = optional_decimal(
                profile, "client_hello_timeout", 3000U, maximum_config_integer);
            const auto handshake_timeout = optional_decimal(
                profile, "handshake_timeout", 10000U, maximum_config_integer);
            const auto bypass = string_array(profile, "sni_filter_bypass", true);
            const auto client_action = bounded_string(profile, "client_cert_action", 32U, true);
            const auto alerts = bounded_string(profile, "alerts", 16U, true);
            if (!inspect || !use_pfs || !left_use_pfs || !right_use_pfs || !left_disable_reuse ||
                !right_disable_reuse || !align_crypto_params || !allow_untrusted || !allow_invalid || !allow_self_signed || !ct ||
                !ocsp_mode || !stapling || !stapling_mode || !alpn || !sni_cert || !ip_cert ||
                !custom_only || !no_fallback || !dns_cache || !dns_tree || !warning_ports ||
                !failed_replacement || !failed_override || !override_timeout || *override_timeout == 0U ||
                !override_timeout_type || !key_log || !hello_timeout || *hello_timeout == 0U ||
                !handshake_timeout || *handshake_timeout == 0U || !bypass || !client_action ||
                (*client_action != "" && *client_action != "block_or_replacement" &&
                 *client_action != "empty_client_cert" && *client_action != "tls_bypass" &&
                 *client_action != "use_configured") || !alerts ||
                (*alerts != "" && *alerts != "all" && *alerts != "unusual" && *alerts != "mute")) {
                return {std::nullopt, "Smithproxy returned an invalid TLS profile"};
            }
            tls = ConfigTlsProfile{
                *inspect, *use_pfs, *left_use_pfs, *right_use_pfs, *left_disable_reuse,
                *right_disable_reuse, *align_crypto_params, *allow_untrusted, *allow_invalid, *allow_self_signed, *ct,
                *ocsp_mode, *stapling, *stapling_mode, *alpn, *sni_cert, *ip_cert, *custom_only,
                *no_fallback, *dns_cache, *dns_tree, *warning_ports, *failed_replacement,
                *failed_override, *override_timeout, *override_timeout_type, *key_log,
                *hello_timeout, *handshake_timeout, *bypass,
                client_action->empty() ? "use_configured" : *client_action,
                alerts->empty() ? "all" : *alerts,
            };
        } else if (type == "detection") {
            const auto mode = decimal(profile, "mode");
            const auto engines = boolean_scalar(profile, "engines_enabled", true);
            const auto knowledge_base = boolean_scalar(profile, "kb_enabled", true);
            if (!mode || *mode > 2U || !engines || !knowledge_base) {
                return {std::nullopt, "Smithproxy returned an invalid detection profile"};
            }
            detection = ConfigDetectionProfile{*mode, *engines, *knowledge_base};
        } else if (type == "content") {
            const auto write_payload = required_boolean_scalar(profile, "write_payload");
            const auto write_format = bounded_string(profile, "write_format", 16U, true);
            constexpr std::uint64_t maximum_json_safe_integer = 9007199254740991ULL;
            const auto write_limit_client = optional_decimal(
                profile, "write_limit_client", 0U, maximum_json_safe_integer);
            const auto write_limit_server = optional_decimal(
                profile, "write_limit_server", 0U, maximum_json_safe_integer);
            const auto webhook = boolean_scalar(profile, "webhook_enable", false);
            const auto webhook_lock = boolean_scalar(profile, "webhook_lock_traffic", false);
            const auto ja4_client = boolean_scalar(profile, "ja4_tls_ch", false);
            const auto ja4_ignore_sni = boolean_scalar(profile, "ja4_tls_ch_ignore_sni", false);
            const auto ja4_server = boolean_scalar(profile, "ja4_tls_sh", false);
            const auto ja4_http = boolean_scalar(profile, "ja4_http", false);
            const auto session_filter = bounded_string(profile, "rules_session_filter", maximum_rule_length, true);
            std::vector<ConfigContentRule> rules;
            const auto configured_rules = profile.find("content_rules");
            if (configured_rules != profile.end()) {
                if (!configured_rules->is_array() || configured_rules->size() > maximum_references) {
                    return {std::nullopt, "Smithproxy returned invalid content rules"};
                }
                rules.reserve(configured_rules->size());
                std::size_t rule_index{};
                for (const auto& rule : *configured_rules) {
                    if (!rule.is_object()) {
                        return {std::nullopt, "Smithproxy returned invalid content rule"};
                    }
                    const auto match = bounded_string(rule, "match", maximum_rule_length);
                    const auto replacement = bounded_string(rule, "replace", maximum_rule_length, true);
                    const auto fill_length = boolean_scalar(rule, "fill_length", false);
                    const auto replace_each_nth = optional_signed_decimal(
                        rule, "replace_each_nth", 0,
                        std::numeric_limits<std::int32_t>::min(),
                        std::numeric_limits<std::int32_t>::max());
                    if (!match || match->empty() || match->find('\0') != std::string::npos ||
                        !replacement || replacement->find('\0') != std::string::npos ||
                        !fill_length || !replace_each_nth) {
                        return {std::nullopt, "Smithproxy returned invalid content rule"};
                    }
                    const auto replacement_configured = rule.find("replace") != rule.end();
                    rules.push_back({stable_id(("content-rule-" + std::to_string(index)).c_str(), rule_index++),
                                     *match, *replacement, true,
                                     replacement_configured, !replacement->empty(),
                                     *fill_length, *replace_each_nth});
                }
            }
            if (!write_payload || !write_format || !write_limit_client || !write_limit_server ||
                (*write_format != "" && *write_format != "smcap" && *write_format != "pcap" &&
                 *write_format != "pcap_single") || !webhook || !webhook_lock || !ja4_client ||
                !ja4_ignore_sni || !ja4_server || !ja4_http || !session_filter) {
                return {std::nullopt, "Smithproxy returned an invalid content profile"};
            }
            content = ConfigContentProfile{
                *write_payload, write_format->empty() ? "pcap_single" : *write_format,
                *write_limit_client, *write_limit_server,
                *webhook, *webhook_lock, *ja4_client, *ja4_ignore_sni, *ja4_server, *ja4_http,
                *session_filter, !session_filter->empty(), configured_rules != profile.end(),
                rules.size(), std::move(rules),
            };
        } else if (type == "ssh") {
            const auto host_key = bounded_string(profile, "host_key", maximum_value_length);
            const auto host_key_policy = bounded_string(profile, "hostkey_policy", 16U, true);
            const auto action = [&](const char* key) -> std::optional<bool> {
                const auto configured = bounded_string(profile, key, 16U, true);
                if (!configured || (*configured != "" && *configured != "pass" && *configured != "reject")) {
                    return std::nullopt;
                }
                return configured->empty() || *configured == "pass";
            };
            const auto shell = action("shell");
            const auto exec = action("exec");
            const auto subsystem = action("subsystem");
            const auto pty = action("pty");
            const auto environment = action("environment");
            const auto local_forward = action("local_forward");
            const auto remote_forward = action("remote_forward");
            const auto x11 = action("x11");
            const auto agent = action("agent");
            if (!host_key || host_key->empty() || !host_key_policy ||
                (*host_key_policy != "" && *host_key_policy != "insecure" &&
                 *host_key_policy != "accept-new" && *host_key_policy != "strict") ||
                !shell || !exec || !subsystem || !pty || !environment || !local_forward ||
                !remote_forward || !x11 || !agent) {
                return {std::nullopt, "Smithproxy returned an invalid SSH profile"};
            }
            ssh = ConfigSshProfile{
                *host_key,
                host_key_policy->empty() ? "accept-new" : *host_key_policy,
                *shell, *exec, *subsystem, *pty, *environment, *local_forward, *remote_forward, *x11, *agent,
            };
        } else if (type == "dns") {
            const auto match = boolean_scalar(profile, "match_request_id", false);
            const auto randomize = boolean_scalar(profile, "randomize_id", false);
            const auto cached = boolean_scalar(profile, "cached_responses", false);
            if (!match || !randomize || !cached) {
                return {std::nullopt, "Smithproxy returned an invalid DNS ALG profile"};
            }
            dns = ConfigDnsProfile{*match, *randomize, *cached};
        } else if (type == "script") {
            const auto configured_type = bounded_string(profile, "type", 4U, true);
            const auto module_path = bounded_string(profile, "script-file", maximum_value_length, true);
            if (!configured_type ||
                (*configured_type != "" && *configured_type != "-1" &&
                 *configured_type != "0" && *configured_type != "1") || !module_path) {
                return {std::nullopt, "Smithproxy returned an invalid script profile"};
            }
            const auto runtime = *configured_type == "0" ? "python" :
                                 *configured_type == "1" ? "go" : "unknown";
            script = ConfigScriptProfile{runtime, !module_path->empty(), *module_path};
        } else if (type == "authentication") {
            const auto authenticate = boolean_scalar(profile, "authenticate", false);
            const auto resolve = boolean_scalar(profile, "resolve", true);
            const auto identity_count = optional_named_object_size(profile, "identities");
            if (!authenticate || !resolve || !identity_count) {
                return {std::nullopt, "Smithproxy returned an invalid authentication profile"};
            }
            std::set<std::pair<std::string, std::string>> unique_references;
            std::vector<ConfigAuthIdentity> parsed_identities;
            parsed_identities.reserve(*identity_count);
            const auto identities = profile.find("identities");
            if (identities != profile.end()) {
                constexpr std::array reference_fields{
                    std::pair{"detection_profile", "detection"},
                    std::pair{"content_profile", "content"},
                    std::pair{"tls_profile", "tls"},
                    std::pair{"alg_dns_profile", "dns"},
                };
                for (auto identity = identities->begin(); identity != identities->end(); ++identity) {
                    if (!valid_name(identity.key())) {
                        return {std::nullopt, "Smithproxy returned an invalid authentication identity name"};
                    }
                    ConfigAuthIdentity parsed{
                        .name = identity.key(),
                        .detection_profile = {},
                        .content_profile = {},
                        .tls_profile = {},
                        .alg_dns_profile = {},
                    };
                    for (const auto& [field, reference_type] : reference_fields) {
                        const auto reference = bounded_string(*identity, field, maximum_name_length, true);
                        if (!reference) {
                            return {std::nullopt, "Smithproxy returned an invalid authentication identity"};
                        }
                        if (!reference->empty()) unique_references.emplace(reference_type, *reference);
                        if (reference_type == std::string_view{"detection"}) parsed.detection_profile = *reference;
                        else if (reference_type == std::string_view{"content"}) parsed.content_profile = *reference;
                        else if (reference_type == std::string_view{"tls"}) parsed.tls_profile = *reference;
                        else parsed.alg_dns_profile = *reference;
                    }
                    parsed_identities.push_back(std::move(parsed));
                }
            }
            std::vector<ConfigPrivateProfileReference> references;
            references.reserve(unique_references.size());
            for (auto& [reference_type, reference_name] : unique_references) {
                references.push_back({std::move(reference_type), std::move(reference_name)});
            }
            authentication = ConfigAuthProfile{
                *authenticate, *resolve, *identity_count, std::move(parsed_identities),
                std::move(references), {},
            };
        }
        result.push_back({stable_id(std::string(type).c_str(), index++), name, std::string(type),
                          std::move(routing), std::move(tls), std::move(detection), std::move(content),
                          std::move(ssh), std::move(dns), std::move(script),
                          std::move(authentication), 0U});
    }
    return {std::move(result), {}};
}

void finalize_private_profile_references(std::vector<ConfigProfile>& profiles) {
    std::map<std::pair<std::string, std::string>, ConfigProfile*> targets;
    for (auto& profile : profiles) {
        profile.private_reference_count = 0U;
        targets.emplace(std::pair{profile.type, profile.name}, &profile);
    }
    for (auto& source : profiles) {
        if (!source.authentication) continue;
        source.authentication->private_profile_ids.clear();
        for (const auto& reference : source.authentication->profile_references) {
            const auto target = targets.find({reference.type, reference.name});
            if (target != targets.end()) {
                ++target->second->private_reference_count;
                source.authentication->private_profile_ids.push_back(target->second->id);
            }
        }
        source.authentication->profile_references.clear();
        source.authentication->profile_references.shrink_to_fit();
    }
}

ConfigSettingsParseResult parse_config_settings(const std::string_view payload) {
    const auto value = section_value(payload, "settings");
    if (!value || !value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid system settings"};
    }
    const auto accept_tproxy = boolean_scalar(*value, "accept_tproxy", false);
    const auto accept_redirect = boolean_scalar(*value, "accept_redirect", false);
    const auto accept_socks = boolean_scalar(*value, "accept_socks", false);
    const auto accept_http_connect = boolean_scalar(*value, "accept_http_connect", false);
    const auto accept_api = boolean_scalar(*value, "accept_api", false);
    const auto extended_local_destination_protection = boolean_scalar(
        *value, "extended_local_destination_protection", true);
    const auto policy_fail_open = boolean_scalar(*value, "policy_fail_open", false);
    const auto access_fail_open = boolean_scalar(*value, "policy_access_request_fail_open", false);
    std::vector<ConfigInterfaceRole> interface_roles;
    if (const auto rules = value->find("interfaces"); rules != value->end()) {
        if (!rules->is_array() || rules->size() > maximum_references) {
            return {std::nullopt, "Smithproxy returned invalid interface role rules"};
        }
        interface_roles.reserve(rules->size());
        for (std::size_t index = 0; index < rules->size(); ++index) {
            const auto& rule = (*rules)[index];
            if (!rule.is_object()) {
                return {std::nullopt, "Smithproxy returned invalid interface role rule"};
            }
            const auto description = bounded_string(
                rule, "description", maximum_name_length, true);
            const auto match_type = bounded_string(
                rule, "match_type", maximum_name_length, true);
            const auto match = bounded_string(rule, "match", maximum_name_length, true);
            const auto role = bounded_string(rule, "role", maximum_name_length, true);
            if (!description || !match_type || !match || !role) {
                return {std::nullopt, "Smithproxy returned invalid interface role selector"};
            }
            const bool known_match_type = match_type->empty() ||
                                          *match_type == "if_name" ||
                                          *match_type == "if_address";
            if (!known_match_type) {
                return {std::nullopt, "Smithproxy returned unknown interface role match type"};
            }
            interface_roles.push_back({
                stable_id("interface-role", index), *description, *match_type, *match, *role});
        }
    }
    const auto plaintext_workers = optional_signed_decimal(*value, "plaintext_workers", 0, -1, 4096);
    const auto tls_workers = optional_signed_decimal(*value, "ssl_workers", 0, -1, 4096);
    const auto udp_workers = optional_signed_decimal(*value, "udp_workers", 0, -1, 4096);
    const auto dtls_workers = optional_signed_decimal(*value, "dtls_workers", 0, -1, 4096);
    const auto quic_workers = optional_signed_decimal(*value, "quic_workers", 0, -1, 4096);
    const auto socks_workers = optional_signed_decimal(*value, "socks_workers", 0, -1, 4096);
    const auto http_connect_workers = optional_signed_decimal(*value, "http_connect_workers", 0, -1, 4096);
    const auto plaintext_port = optional_decimal(*value, "plaintext_port", 50080U, 65535U);
    const auto tls_port = optional_decimal(*value, "ssl_port", 50443U, 65535U);
    const auto udp_port = optional_decimal(*value, "udp_port", 50080U, 65535U);
    const auto dtls_port = optional_decimal(*value, "dtls_port", 50443U, 65535U);
    const auto quic_port = optional_decimal(*value, "quic_port", 443U, 65535U);
    const auto socks_port = optional_decimal(*value, "socks_port", 1080U, 65535U);
    const auto http_connect_port = optional_decimal(*value, "http_connect_port", 3128U, 65535U);
    constexpr std::uint64_t maximum_status_ttl = 2147483647ULL;
    const auto ocsp_status_ttl = optional_decimal(
        *value, "ssl_ocsp_status_ttl", 1800U, maximum_status_ttl);
    const auto crl_status_ttl = optional_decimal(
        *value, "ssl_crl_status_ttl", 86400U, maximum_status_ttl);
    const auto default_write_payload = boolean_scalar(*value, "default_write_payload", false);
    const auto payload_directory = bounded_string(*value, "write_payload_dir", maximum_value_length, true);
    constexpr std::uint64_t maximum_capture_quota_mib = 8796093022207ULL;
    const auto write_pcap_single_quota = optional_decimal(
        *value, "write_pcap_single_quota", 100U, maximum_capture_quota_mib);
    const auto log_level = optional_decimal(*value, "log_level", 6U, 8U);
    const auto log_file = bounded_string(*value, "log_file", maximum_value_length, true);
    const auto log_console = boolean_scalar(*value, "log_console", true);
    const auto ssl_key_log_file = bounded_string(*value, "sslkeylog_file", maximum_value_length, true);
    const auto syslog_server = bounded_string(*value, "syslog_server", maximum_name_length, true);
    const auto syslog_port = optional_decimal(*value, "syslog_port", 514U, 65535U);
    const auto syslog_facility = optional_decimal(*value, "syslog_facility", 23U, 32U);
    const auto syslog_level = optional_decimal(*value, "syslog_level", 6U, 8U);
    const auto syslog_family = optional_decimal(*value, "syslog_family", 4U, 6U);
    const auto udp_quick_ports = string_array(*value, "udp_quick_ports", true);
    const auto certificates_path = bounded_string(*value, "certs_path", maximum_value_length, true);
    const auto certificate_password = bounded_string(
        *value, "certs_ca_key_password", maximum_value_length, true);
    const auto certificate_transparency_log = bounded_string(
        *value, "certs_ctlog", maximum_value_length, true);
    const auto certificate_transparency_log_url = bounded_string(
        *value, "certs_ctlog_url", maximum_value_length, true);
    const auto custom_certificate_fallback_directory = bounded_string(
        *value, "custom_cert_fallback_dir", maximum_value_length, true);
    const auto ca_bundle_path = bounded_string(*value, "ca_bundle_path", maximum_value_length, true);
    const auto ca_bundle_file = bounded_string(*value, "ca_bundle_file", maximum_value_length, true);
    const auto messages_directory = bounded_string(*value, "messages_dir", maximum_value_length, true);
    const auto payload_file_prefix = bounded_string(
        *value, "write_payload_file_prefix", maximum_name_length, true);
    const auto payload_file_suffix = bounded_string(
        *value, "write_payload_file_suffix", maximum_name_length, true);

    Json empty = Json::object();
    const auto cli_value = value->find("cli");
    if (cli_value != value->end() && !cli_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid CLI settings"};
    }
    const Json& cli = cli_value != value->end() && cli_value->is_object() ? *cli_value : empty;
    const auto ssh_value = cli.find("ssh");
    if (ssh_value != cli.end() && !ssh_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid CLI SSH settings"};
    }
    const Json& cli_ssh = ssh_value != cli.end() && ssh_value->is_object() ? *ssh_value : empty;
    const auto cli_ssh_enabled = boolean_scalar(cli_ssh, "enabled", false);
    auto cli_ssh_address = bounded_string(cli_ssh, "address", maximum_name_length, true);
    const auto cli_ssh_port = optional_decimal(cli_ssh, "port", 2200U, 65535U);
    const auto cli_ssh_bind_interface = bounded_string(
        cli_ssh, "bind_interface", maximum_name_length, true);
    if (cli_ssh_address && cli_ssh_address->empty()) *cli_ssh_address = "127.0.0.1";

    const auto rating_value = value->find("web_rating");
    if (rating_value != value->end() && !rating_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid web-rating settings"};
    }
    const Json& rating = rating_value != value->end() && rating_value->is_object() ? *rating_value : empty;
    const auto rating_key = bounded_string(rating, "wot_key", maximum_value_length, true);

    const auto admin_value = value->find("admin");
    if (admin_value != value->end() && !admin_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid administration settings"};
    }
    const Json& admin = admin_value != value->end() && admin_value->is_object() ? *admin_value : empty;
    const auto admin_group = bounded_string(admin, "group", maximum_name_length, true);

    const auto tuning_value = value->find("tuning");
    if (tuning_value != value->end() && !tuning_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid tuning settings"};
    }
    const Json& tuning = tuning_value != value->end() && tuning_value->is_object() ? *tuning_value : empty;
    const auto tuning_host_buffer_min = optional_decimal(tuning, "host_bufsz_min", 2048U, 10000000U);
    const auto tuning_host_buffer_max_multiplier = optional_decimal(
        tuning, "host_bufsz_max_multiplier", 1024U, 1024000000U);
    const auto tuning_host_write_full = optional_decimal(tuning, "host_write_full", 200000U, 1024000000U);
    const auto tuning_host_io_batch = optional_decimal(tuning, "host_io_batch", 262144U, 16777216U);
    const auto tuning_tls_write_chunk = optional_decimal(tuning, "tls_write_chunk", 20480U, 1048576U);
    const auto tuning_quic_listener_receive_buffer = optional_decimal(
        tuning, "quic_listener_rcvbuf", 1048576U, 1073741824U);
    const auto tuning_quic_inbox_packets = optional_decimal(
        tuning, "quic_inbox_packets", 4096U, 1048576U);
    const auto tuning_quic_inbox_bytes = optional_decimal(
        tuning, "quic_inbox_bytes", 16777216U, 1073741824U);
    const auto tuning_host_open_timeout = optional_decimal(tuning, "host_open_timeout", 7U, 65535U);
    const auto tuning_host_idle_timeout = optional_decimal(tuning, "host_idle_timeout", 3600U, 65535U);
    const auto tuning_neighbor_cache_size = optional_decimal(tuning, "nbr_cache_size", 8000U, 2147483647U);

    const auto socks_value = value->find("socks");
    if (socks_value != value->end() && !socks_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid SOCKS settings"};
    }
    const Json& socks = socks_value != value->end() && socks_value->is_object() ? *socks_value : empty;
    const auto socks_async_dns = boolean_scalar(socks, "async_dns", true);
    const auto socks_ip_version_mixing = boolean_scalar(socks, "ipver_mixing", true);
    const auto socks_prefer_ipv6 = boolean_scalar(socks, "prefer_ipv6", false);
    const auto socks_proxy_authorization = boolean_scalar(socks, "proxy_authorization", false);
    const auto http_connect_value = value->find("http_connect");
    if (http_connect_value != value->end() && !http_connect_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid HTTP CONNECT settings"};
    }
    const Json& http_connect = http_connect_value != value->end() && http_connect_value->is_object()
        ? *http_connect_value : empty;
    const auto http_connect_proxy_authorization = boolean_scalar(
        http_connect, "proxy_authorization", false);
    const auto thread_pool_logging = boolean_scalar(*value, "tpool_log", false);
    const auto tls_autodetect = boolean_scalar(*value, "ssl_autodetect", false);
    const auto tls_autodetect_harder = boolean_scalar(*value, "ssl_autodetect_harder", false);
    const auto kernel_tls = boolean_scalar(*value, "ssl_use_ktls", false);
    const auto nameservers = string_array(*value, "nameservers", true);

    const auto http_api_value = value->find("http_api");
    if (http_api_value != value->end() && !http_api_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid HTTP API settings"};
    }
    const Json& http_api = http_api_value != value->end() && http_api_value->is_object() ? *http_api_value : empty;
    const auto api_keys = string_array(http_api, "keys", true);
    const auto allowed_ips = string_array(http_api, "allowed_ips", true);
    const auto api_key_timeout = optional_decimal(http_api, "key_timeout", 3600U, 4294967295U);
    const auto api_port = optional_decimal(http_api, "port", 55555U, 65535U);
    const auto key_extend = boolean_scalar(http_api, "key_extend_on_access", true);
    const auto loopback_only = boolean_scalar(http_api, "loopback_only", true);
    const auto pam_login = boolean_scalar(http_api, "pam_login", false);
    const auto api_header = boolean_scalar(http_api, "allow_api_header", false);
    const auto bind_address = bounded_string(http_api, "bind_address", maximum_value_length, true);
    const auto bind_interface = bounded_string(http_api, "bind_interface", maximum_value_length, true);

    const auto webhook_value = value->find("webhook");
    if (webhook_value != value->end() && !webhook_value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid webhook settings"};
    }
    const Json& webhook = webhook_value != value->end() && webhook_value->is_object() ? *webhook_value : empty;
    const auto webhook_enabled = boolean_scalar(webhook, "enabled", false);
    const auto webhook_tls_verify = boolean_scalar(webhook, "tls_verify", true);
    const auto webhook_synchronous_mode = boolean_scalar(webhook, "synchronous_mode", false);
    const auto webhook_url = bounded_string(webhook, "url", maximum_value_length, true);
    const auto webhook_sift = boolean_scalar(webhook, "sift", false);
    const auto webhook_sift_url = bounded_string(webhook, "sift_url", maximum_value_length, true);
    const auto webhook_sift_tenant = bounded_string(webhook, "sift_tenant_id", maximum_value_length, true);
    const auto webhook_sift_instance = bounded_string(webhook, "sift_instance_id", maximum_value_length, true);
    const auto webhook_sift_payload_limit = optional_decimal(
        webhook, "sift_payload_limit_per_direction", 262144U, 1073741824U);
    auto webhook_sift_lored_mode = bounded_string(
        webhook, "sift_lored_mode", 16U, true);
    // Older configurations predate LoreD integration; their absent value has
    // the same meaning as the explicit disabled mode written by Smithproxy.
    if (webhook_sift_lored_mode && webhook_sift_lored_mode->empty()) {
        *webhook_sift_lored_mode = "disabled";
    }
    const auto webhook_sift_lored_include_url = boolean_scalar(
        webhook, "sift_lored_include_url", false);
    const auto webhook_host_id = bounded_string(webhook, "hostid", maximum_value_length, true);
    const auto webhook_bind_interface = bounded_string(webhook, "bind_interface", maximum_value_length, true);
    const auto webhook_api_override = boolean_scalar(webhook, "api_override", false);
    const auto webhook_ping_interval = optional_decimal(webhook, "ping_interval", 120U, 2147483647U);
    const auto webhook_neighbor_update_interval = optional_decimal(
        webhook, "nbr_update_interval", 900U, 2147483647U);
    const auto webhook_neighbor_tag_refresh_age = optional_decimal(
        webhook, "nbr_tag_refresh_age", 300U, 2147483647U);
    const auto webhook_task_debug = boolean_scalar(webhook, "task_debug", false);
    const auto webhook_task_debug_dump = boolean_scalar(webhook, "task_debug_dump", false);

    if (!accept_tproxy || !accept_redirect || !accept_socks || !accept_http_connect || !accept_api ||
        !extended_local_destination_protection ||
        !policy_fail_open || !access_fail_open || !plaintext_workers || !tls_workers || !udp_workers ||
        !dtls_workers || !quic_workers || !socks_workers || !http_connect_workers || !plaintext_port ||
        !tls_port || !udp_port || !dtls_port || !quic_port || !socks_port || !http_connect_port ||
        *plaintext_port < 1024U || *tls_port < 1024U || *udp_port < 1024U ||
        *dtls_port < 1024U || *quic_port < 1U || *socks_port < 1024U ||
        *http_connect_port < 1024U || !ocsp_status_ttl ||
        !crl_status_ttl || !default_write_payload || !payload_directory ||
        !write_pcap_single_quota || !log_level || !log_file || !log_console ||
        !ssl_key_log_file || !syslog_server || !syslog_port || !syslog_facility ||
        !syslog_level || !syslog_family || (*syslog_family != 4U && *syslog_family != 6U) ||
        !udp_quick_ports || !certificates_path || !certificate_password || !certificate_transparency_log ||
        !certificate_transparency_log_url ||
        !custom_certificate_fallback_directory ||
        !ca_bundle_path || !ca_bundle_file ||
        !messages_directory || !payload_file_prefix || !payload_file_suffix || !cli_ssh_enabled ||
        !cli_ssh_address || !cli_ssh_port || *cli_ssh_port < 1U ||
        !cli_ssh_bind_interface || !rating_key || !admin_group || !tuning_host_buffer_min ||
        *tuning_host_buffer_min < 1500U || !tuning_host_buffer_max_multiplier ||
        *tuning_host_buffer_max_multiplier == 0U || !tuning_host_write_full ||
        *tuning_host_write_full < 1024U || !tuning_host_io_batch || *tuning_host_io_batch < 16384U ||
        !tuning_tls_write_chunk || *tuning_tls_write_chunk < 1024U ||
        !tuning_quic_listener_receive_buffer || !tuning_quic_inbox_packets ||
        *tuning_quic_inbox_packets < 1U || !tuning_quic_inbox_bytes ||
        *tuning_quic_inbox_bytes < 1024U || !tuning_host_open_timeout ||
        !tuning_host_idle_timeout || !tuning_neighbor_cache_size || *tuning_neighbor_cache_size == 0U ||
        !thread_pool_logging || !socks_async_dns ||
        !socks_ip_version_mixing || !socks_prefer_ipv6 || !socks_proxy_authorization ||
        !http_connect_proxy_authorization ||
        !tls_autodetect ||
        !tls_autodetect_harder || !kernel_tls || !nameservers || !api_keys || !allowed_ips ||
        !api_key_timeout || *api_key_timeout == 0U || !api_port || *api_port < 1024U || !key_extend ||
        !loopback_only || !pam_login || !api_header || !bind_address || !bind_interface ||
        !webhook_enabled || !webhook_tls_verify || !webhook_synchronous_mode ||
        !webhook_url || !webhook_sift ||
        !webhook_sift_url || !webhook_sift_tenant || !webhook_sift_instance ||
        !webhook_sift_payload_limit || *webhook_sift_payload_limit == 0U ||
        !webhook_sift_lored_mode ||
        (*webhook_sift_lored_mode != "disabled" && *webhook_sift_lored_mode != "optional" &&
         *webhook_sift_lored_mode != "required") || !webhook_sift_lored_include_url ||
        !webhook_host_id ||
        !webhook_bind_interface || !webhook_api_override || !webhook_ping_interval ||
        !webhook_neighbor_update_interval || !webhook_neighbor_tag_refresh_age ||
        !webhook_task_debug || !webhook_task_debug_dump) {
        return {std::nullopt, "Smithproxy returned invalid system settings fields"};
    }
    for (const auto& port : *udp_quick_ports) {
        std::uint64_t number{};
        const auto [end, error] = std::from_chars(
            port.data(), port.data() + port.size(), number);
        if (error != std::errc{} || end != port.data() + port.size() || number > 65535U) {
            return {std::nullopt, "Smithproxy returned invalid UDP quick ports"};
        }
    }
    if (!std::all_of(nameservers->begin(), nameservers->end(), valid_name) ||
        !std::all_of(allowed_ips->begin(), allowed_ips->end(), valid_name)) {
        return {std::nullopt, "Smithproxy returned invalid network address settings"};
    }
    std::vector<std::string> present_groups;
    constexpr std::array optional_groups{
        "cli", "web_rating", "admin", "tuning", "socks", "http_connect", "http_api", "webhook",
    };
    for (const auto* group : optional_groups) {
        if (value->contains(group)) present_groups.emplace_back(group);
    }
    if (ssh_value != cli.end()) present_groups.emplace_back("cli.ssh");

    return {ConfigSystemSettings{
                *accept_tproxy, *accept_redirect, *accept_socks, *accept_http_connect, *accept_api,
                *extended_local_destination_protection,
                *policy_fail_open, *access_fail_open, *plaintext_workers, *tls_workers, *udp_workers,
                *dtls_workers, *quic_workers, *socks_workers, *http_connect_workers,
                *plaintext_port, *tls_port, *udp_port, *dtls_port, *quic_port, *socks_port, *http_connect_port,
                *ocsp_status_ttl, *crl_status_ttl, *default_write_payload,
                !payload_directory->empty(), *write_pcap_single_quota, *log_level,
                !log_file->empty(), *log_console, !ssl_key_log_file->empty(),
                !syslog_server->empty(), *syslog_port, *syslog_facility, *syslog_level,
                *syslog_family, udp_quick_ports->size(), *udp_quick_ports,
                !certificates_path->empty(),
                !certificate_password->empty(), !certificate_transparency_log->empty(),
                !custom_certificate_fallback_directory->empty(),
                !ca_bundle_path->empty(), !ca_bundle_file->empty(),
                !messages_directory->empty(), !payload_file_prefix->empty(),
                !payload_file_suffix->empty(), *cli_ssh_enabled, *cli_ssh_port,
                !cli_ssh_bind_interface->empty(),
                !rating_key->empty(), !admin_group->empty(), *tuning_host_buffer_min,
                *tuning_host_buffer_max_multiplier, *tuning_host_write_full, *tuning_host_io_batch,
                *tuning_tls_write_chunk, *tuning_quic_listener_receive_buffer,
                *tuning_quic_inbox_packets, *tuning_quic_inbox_bytes,
                *tuning_host_open_timeout, *tuning_host_idle_timeout,
                *tuning_neighbor_cache_size, *thread_pool_logging, *socks_async_dns,
                *socks_ip_version_mixing, *socks_prefer_ipv6, *socks_proxy_authorization,
                *http_connect_proxy_authorization, *tls_autodetect,
                *tls_autodetect_harder, *kernel_tls, nameservers->size(), *nameservers,
                api_keys->size(), allowed_ips->size(), *allowed_ips,
                *api_key_timeout, *api_port, *key_extend, *loopback_only, *pam_login, *api_header,
                !bind_address->empty(), !bind_interface->empty(), *webhook_enabled,
                *webhook_tls_verify, *webhook_synchronous_mode,
                !webhook_url->empty(), *webhook_sift, !webhook_sift_url->empty(),
                !webhook_sift_tenant->empty(), !webhook_sift_instance->empty(),
                *webhook_sift_payload_limit, *webhook_sift_lored_mode,
                *webhook_sift_lored_include_url, !webhook_host_id->empty(),
                !webhook_bind_interface->empty(), *webhook_api_override, *webhook_ping_interval,
                *webhook_neighbor_update_interval, *webhook_neighbor_tag_refresh_age,
                *webhook_task_debug, *webhook_task_debug_dump, std::move(interface_roles),
                std::move(present_groups),
                *payload_directory, *log_file, *ssl_key_log_file, *syslog_server,
                *certificates_path, *certificate_password, *certificate_transparency_log,
                *certificate_transparency_log_url,
                *custom_certificate_fallback_directory, *ca_bundle_path,
                *ca_bundle_file, *messages_directory, *payload_file_prefix,
                *payload_file_suffix, *cli_ssh_address, *cli_ssh_bind_interface,
                *rating_key, *admin_group, *api_keys,
                *bind_address, *bind_interface,
                *webhook_url, *webhook_sift_url, *webhook_sift_tenant,
                *webhook_sift_instance, *webhook_host_id, *webhook_bind_interface,
            }, {}};
}

ConfigNetworkingParseResult parse_config_networking(
    const std::string_view payload, const bool required) {
    const auto value = section_value(payload, "networking");
    if (!value) {
        return required
            ? ConfigNetworkingParseResult{std::nullopt, "Smithproxy returned no networking configuration"}
            : ConfigNetworkingParseResult{std::nullopt, {}};
    }
    if (!value->is_object()) {
        return {std::nullopt, "Smithproxy returned an invalid networking configuration"};
    }

    auto table = bounded_string(*value, "table", 40U, true);
    auto control_socket = bounded_string(*value, "control_socket", maximum_value_length, true);
    auto placement = bounded_string(*value, "placement", 16U, true);
    const bool interfaces_present = value->contains("interfaces");
    const bool tcp_ports_present = value->contains("tcp_ports");
    const bool tls_ports_present = value->contains("tls_ports");
    const bool udp_ports_present = value->contains("udp_ports");
    const bool exempt_uids_present = value->contains("redirect_exempt_uids");
    auto interfaces = string_array(*value, "interfaces", true);
    auto tenant_ranges = string_array(*value, "tenant_ranges", true);
    const auto tenant_index = optional_decimal(*value, "tenant_index", 0U, 65534U);
    const auto tcp_all = boolean_scalar(*value, "tcp_all", true);
    const auto udp_all = boolean_scalar(*value, "udp_all", false);
    const auto ipv6_udp = boolean_scalar(*value, "ipv6_udp", true);
    auto tcp_ports = optional_decimal_array(*value, "tcp_ports", 65535U);
    auto tls_ports = optional_decimal_array(*value, "tls_ports", 65535U);
    auto udp_ports = optional_decimal_array(*value, "udp_ports", 65535U);
    auto dtls_ports = optional_decimal_array(*value, "dtls_ports", 65535U);
    auto drop_udp_ports = optional_decimal_array(*value, "drop_udp_ports", 65535U);
    const auto redirect_tcp_port = optional_decimal(*value, "redirect_tcp_port", 51080U, 65535U);
    const auto redirect_tls_port = optional_decimal(*value, "redirect_tls_port", 51443U, 65535U);
    const auto redirect_dns_port = optional_decimal(*value, "redirect_dns_port", 51053U, 65535U);
    auto redirect_exempt_uids = optional_decimal_array(*value, "redirect_exempt_uids", maximum_config_integer);
    const auto redirect_exempt_lan = boolean_scalar(*value, "redirect_exempt_lan", false);
    const auto manage_routing = boolean_scalar(*value, "manage_routing", true);
    const auto manage_sysctls = boolean_scalar(*value, "manage_sysctls", true);
    const auto routing_table = optional_decimal(*value, "routing_table", 100U, maximum_config_integer);
    const auto routing_priority = optional_decimal(*value, "routing_priority", 10000U, 32765U);
    const auto forwarding = boolean_scalar(*value, "forwarding", true);
    const auto nonlocal_bind = boolean_scalar(*value, "nonlocal_bind", true);
    const auto tcp_low_latency = boolean_scalar(*value, "tcp_low_latency", true);
    const auto tcp_syn_retries = optional_decimal(*value, "tcp_syn_retries", 3U, 127U);
    const auto mark = optional_decimal(*value, "mark", 1U, maximum_config_integer);
    const auto mask = optional_decimal(*value, "mask", 1U, maximum_config_integer);
    const auto blackhole_max_ttl_ms = optional_decimal(
        *value, "blackhole_max_ttl_ms", 86400000U, 86400000U);

    if (!table || !control_socket || !placement || !interfaces || !tenant_ranges || !tenant_index || !tcp_all ||
        !udp_all || !ipv6_udp || !tcp_ports || !tls_ports || !udp_ports || !dtls_ports ||
        !drop_udp_ports || !redirect_tcp_port || !redirect_tls_port || !redirect_dns_port ||
        !redirect_exempt_uids || !redirect_exempt_lan || !manage_routing || !manage_sysctls ||
        !routing_table || !routing_priority || !forwarding || !nonlocal_bind || !tcp_low_latency ||
        !tcp_syn_retries || !mark || !mask || !blackhole_max_ttl_ms) {
        return {std::nullopt, "Smithproxy returned invalid networking fields"};
    }
    if (table->empty()) *table = "smithproxy_networkd";
    if (placement->empty()) *placement = "before";
    if (*placement != "before" && *placement != "after") {
        return {std::nullopt, "Smithproxy returned invalid Networkd placement"};
    }
    const bool valid_table = !table->empty() && std::all_of(table->begin(), table->end(), [](const char character) {
        return std::isalnum(static_cast<unsigned char>(character)) || character == '_';
    });
    if (!valid_table) {
        return {std::nullopt, "Smithproxy returned an invalid Networkd table name"};
    }
    const bool valid_control_socket = control_socket->empty() ||
        (control_socket->front() == '/' && std::all_of(
            control_socket->begin(), control_socket->end(), [](const unsigned char character) {
                return character >= 0x20U && character != 0x7fU;
            }));
    if (!valid_control_socket) {
        return {std::nullopt, "Smithproxy returned an invalid Networkd control socket"};
    }
    if (!interfaces_present) interfaces->push_back("-");
    const bool topology_selector = interfaces->size() == 1U &&
        ((*interfaces)[0] == "*" || (*interfaces)[0] == "-" || (*interfaces)[0] == "+");
    if (!topology_selector && std::any_of(interfaces->begin(), interfaces->end(), [](const auto& item) {
            return item == "*" || item == "-" || item == "+";
        })) {
        return {std::nullopt, "Smithproxy returned an invalid Networkd interface selector"};
    }
    const bool valid_interface_names = std::all_of(interfaces->begin(), interfaces->end(), [](const auto& item) {
        if (item == "*" || item == "-" || item == "+") return true;
        return !item.empty() && item.size() <= 15U && std::all_of(item.begin(), item.end(), [](const char character) {
            const auto byte = static_cast<unsigned char>(character);
            return std::isalnum(byte) || character == '_' || character == '.' ||
                character == ':' || character == '-';
        });
    });
    if (!valid_interface_names) {
        return {std::nullopt, "Smithproxy returned an invalid Networkd interface name"};
    }
    if (!tcp_ports_present) *tcp_ports = {80U, 25U, 587U, 21U, 143U, 110U, 5222U, 65000U};
    if (!tls_ports_present) *tls_ports = {443U, 465U, 636U, 993U, 995U, 10443U};
    if (!udp_ports_present) udp_ports->push_back(53U);
    if (!exempt_uids_present) redirect_exempt_uids->push_back(0U);
    const auto contains_zero = [](const auto& ports) {
        return std::find(ports.begin(), ports.end(), 0U) != ports.end();
    };
    if (contains_zero(*tcp_ports) || contains_zero(*tls_ports) || contains_zero(*udp_ports) ||
        contains_zero(*dtls_ports) || contains_zero(*drop_udp_ports) ||
        *redirect_tcp_port == 0U || *redirect_tls_port == 0U || *redirect_dns_port == 0U ||
        *routing_table == 0U || (*routing_table >= 253U && *routing_table <= 255U) ||
        *routing_priority == 0U || *mark == 0U || *mask == 0U || (*mark & *mask) != *mark ||
        *tcp_syn_retries == 0U || *blackhole_max_ttl_ms == 0U) {
        return {std::nullopt, "Smithproxy returned unsafe networking values"};
    }

    std::vector<ConfigNetworkingBypass> bypass;
    if (const auto list = value->find("bypass"); list != value->end()) {
        if (!list->is_array() || list->size() > maximum_references) {
            return {std::nullopt, "Smithproxy returned an invalid Networkd bypass list"};
        }
        bypass.reserve(list->size());
        for (std::size_t index = 0U; index < list->size(); ++index) {
            const auto& item = (*list)[index];
            if (!item.is_object()) {
                return {std::nullopt, "Smithproxy returned an invalid Networkd bypass rule"};
            }
            const auto source = bounded_string(item, "source", maximum_name_length);
            const auto destination = bounded_string(item, "destination", maximum_name_length);
            const auto port = optional_decimal(item, "port", 0U, 65535U);
            if (!source || !destination || !port || source->empty() || destination->empty()) {
                return {std::nullopt, "Smithproxy returned an incomplete Networkd bypass rule"};
            }
            if (*port == 0U) {
                return {std::nullopt, "Smithproxy returned an invalid Networkd bypass port"};
            }
            bypass.push_back({stable_id("network-bypass", index), *source, *destination, *port});
        }
    }

    return {ConfigNetworkingSettings{
        *table, *control_socket, *placement, std::move(*interfaces), *tenant_index,
        std::move(*tenant_ranges),
        *tcp_all, *udp_all, *ipv6_udp, std::move(*tcp_ports), std::move(*tls_ports),
        std::move(*udp_ports), std::move(*dtls_ports), std::move(*drop_udp_ports),
        *redirect_tcp_port, *redirect_tls_port, *redirect_dns_port,
        std::move(*redirect_exempt_uids), *redirect_exempt_lan, std::move(bypass),
        *manage_routing, *manage_sysctls, *routing_table, *routing_priority, *forwarding,
        *nonlocal_bind, *tcp_low_latency, *tcp_syn_retries, *mark, *mask,
        *blackhole_max_ttl_ms,
    }, {}};
}

ConfigDebugParseResult parse_config_debug(const std::string_view payload) {
    const auto value = section_value(payload, "debug");
    if (!value || !value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid debug settings"};
    }
    const auto log_data_crc = boolean_scalar(*value, "log_data_crc", false);
    const auto log_sockets = boolean_scalar(*value, "log_sockets", false);
    const auto log_online_connection_name = boolean_scalar(*value, "log_online_cx_name", false);
    const auto log_source_lines = boolean_scalar(*value, "log_srclines", false);
    const auto log_source_lines_always = boolean_scalar(*value, "log_srclines_always", false);
    const auto log = value->find("log");
    std::vector<ConfigDebugSettings::ModuleOverride> module_overrides;
    if (log != value->end()) {
        if (!log->is_object() || log->size() > maximum_references) {
            return {std::nullopt, "Smithproxy returned invalid debug module overrides"};
        }
        module_overrides.reserve(log->size());
        for (const auto& [name, raw] : log->items()) {
            const auto path_safe_name = !name.empty() && std::all_of(
                name.begin(), name.end(), [](const unsigned char character) {
                    return std::isalnum(character) != 0 || character == '_' || character == '-';
                });
            if (!valid_name(name) || !path_safe_name) {
                return {std::nullopt, "Smithproxy returned invalid debug module name"};
            }
            std::string kind;
            std::string normalized;
            if (raw.is_boolean()) {
                kind = "boolean";
                normalized = raw.get<bool>() ? "true" : "false";
            } else if (raw.is_number_integer()) {
                try {
                    const auto integer = raw.get<std::int64_t>();
                    if (integer < std::numeric_limits<std::int32_t>::min() ||
                        integer > std::numeric_limits<std::int32_t>::max()) {
                        return {std::nullopt, "Smithproxy returned invalid debug module value"};
                    }
                    normalized = std::to_string(integer);
                } catch (const Json::exception&) {
                    return {std::nullopt, "Smithproxy returned invalid debug module value"};
                }
                kind = "integer";
            } else if (raw.is_string()) {
                normalized = raw.get<std::string>();
                if (normalized.size() > 32U) {
                    return {std::nullopt, "Smithproxy returned invalid debug module value"};
                }
                if (normalized == "true" || normalized == "false") {
                    kind = "boolean";
                } else {
                    std::int64_t integer{};
                    const auto [end, error] = std::from_chars(
                        normalized.data(), normalized.data() + normalized.size(), integer);
                    if (error == std::errc{} && end == normalized.data() + normalized.size()) {
                        if (integer < std::numeric_limits<std::int32_t>::min() ||
                            integer > std::numeric_limits<std::int32_t>::max()) {
                            return {std::nullopt, "Smithproxy returned invalid debug module value"};
                        }
                        kind = "integer";
                    } else {
                        kind = "string";
                    }
                }
            } else {
                return {std::nullopt, "Smithproxy returned invalid debug module value"};
            }
            module_overrides.push_back({name, std::move(kind), std::move(normalized)});
        }
    }
    if (!log_data_crc || !log_sockets || !log_online_connection_name || !log_source_lines ||
        !log_source_lines_always) {
        return {std::nullopt, "Smithproxy returned invalid debug setting fields"};
    }
    return {ConfigDebugSettings{
                *log_data_crc, *log_sockets, *log_online_connection_name, *log_source_lines,
                *log_source_lines_always, module_overrides.size(), std::move(module_overrides),
            }, {}};
}

ConfigCapturesParseResult parse_config_captures(const std::string_view payload) {
    const auto value = section_value(payload, "captures");
    if (!value || !value->is_object()) {
        return {std::nullopt, "Smithproxy returned invalid capture settings"};
    }
    const auto local_value = value->find("local");
    const auto remote_value = value->find("remote");
    const auto options_value = value->find("options");
    if ((local_value != value->end() && !local_value->is_object()) ||
        (remote_value != value->end() && !remote_value->is_object()) ||
        (options_value != value->end() && !options_value->is_object())) {
        return {std::nullopt, "Smithproxy returned invalid capture setting groups"};
    }
    Json empty = Json::object();
    const Json& local = local_value == value->end() ? empty : *local_value;
    const Json& remote = remote_value == value->end() ? empty : *remote_value;
    const Json& options = options_value == value->end() ? empty : *options_value;
    const auto local_enabled = boolean_scalar(local, "enabled", true);
    const auto local_dir = bounded_string(local, "dir", maximum_value_length, true);
    const auto local_prefix = bounded_string(local, "file_prefix", maximum_name_length, true);
    const auto local_suffix = bounded_string(local, "file_suffix", maximum_name_length, true);
    const auto configured_local_format = bounded_string(local, "format", 16U, true);
    const auto local_format = configured_local_format && configured_local_format->empty()
        ? std::optional<std::string>{"pcap_single"} : configured_local_format;
    constexpr std::uint64_t maximum_capture_quota_mib = 8796093022207ULL;
    const auto local_quota = optional_decimal(
        local, "pcap_quota", 0U, maximum_capture_quota_mib);
    const auto remote_enabled = boolean_scalar(remote, "enabled", false);
    const auto configured_tunnel_type = bounded_string(remote, "tun_type", 16U, true);
    const auto tunnel_type = configured_tunnel_type && configured_tunnel_type->empty()
        ? std::optional<std::string>{"gre"} : configured_tunnel_type;
    const auto configured_gre_format = bounded_string(remote, "gre_format", 16U, true);
    const auto gre_format = configured_gre_format && configured_gre_format->empty()
        ? std::optional<std::string>{"traffic"} : configured_gre_format;
    const auto destination = bounded_string(remote, "tun_dst", maximum_name_length, true);
    const auto ttl = optional_decimal(remote, "tun_ttl", 1U, 255U);
    const auto bind_interface = bounded_string(remote, "bind_interface", maximum_name_length, true);
    const auto checksums = boolean_scalar(options, "calculate_checksums", false);
    const auto metadata = boolean_scalar(options, "metadata", false);
    const auto statistics = boolean_scalar(options, "statistics", false);
    const auto transport = boolean_scalar(options, "transport", false);
    const auto protocol_events = boolean_scalar(options, "protocol_events", false);
    if (!local_enabled || !local_dir || !local_prefix || !local_suffix || !local_format ||
        (*local_format != "pcap_single" && *local_format != "pcap" && *local_format != "smcap") ||
        !local_quota || !remote_enabled || !tunnel_type || *tunnel_type != "gre" || !gre_format ||
        (*gre_format != "traffic" && *gre_format != "pcapng" && *gre_format != "spq1") ||
        !destination || !ttl ||
        !bind_interface || !checksums || !metadata || !statistics || !transport || !protocol_events) {
        return {std::nullopt, "Smithproxy returned invalid capture setting fields"};
    }
    std::vector<std::string> present_groups;
    if (local_value != value->end()) present_groups.emplace_back("local");
    if (remote_value != value->end()) present_groups.emplace_back("remote");
    if (options_value != value->end()) present_groups.emplace_back("options");
    return {ConfigCaptureSettings{
                *local_enabled, local.find("dir") == local.end() || !local_dir->empty(), !local_prefix->empty(),
                !local_suffix->empty(), *local_format, *local_quota,
                *remote_enabled, *tunnel_type, *gre_format,
                remote.find("tun_dst") == remote.end() || !destination->empty(), *ttl,
                !bind_interface->empty(), *checksums, *metadata, *statistics, *transport, *protocol_events,
                local_value != value->end() && remote_value != value->end() &&
                    options_value != value->end(),
                *local_dir, *local_prefix, *local_suffix, *destination, *bind_interface,
                std::move(present_groups),
            }, {}};
}

ConfigSecurityAssetsParseResult parse_config_security_assets(
    const std::string_view certificate_authority_payload,
    const std::string_view starttls_signature_payload,
    const std::string_view detection_signature_payload) {
    const auto authorities = section_value(certificate_authority_payload, "tls_ca");
    const auto starttls = section_value(starttls_signature_payload, "starttls_signatures");
    const auto detection = section_value(detection_signature_payload, "detection_signatures");
    if (!authorities || !authorities->is_object() || authorities->size() > maximum_named_objects ||
        !starttls || !starttls->is_array() || starttls->size() > maximum_named_objects ||
        !detection || !detection->is_array() || detection->size() > maximum_named_objects) {
        return {std::nullopt, "Smithproxy returned invalid trust or signature collections"};
    }

    std::uint64_t authority_paths{};
    std::vector<ConfigCertificateAuthority> certificate_authorities;
    certificate_authorities.reserve(authorities->size());
    std::size_t authority_index{};
    for (const auto& [name, authority] : authorities->items()) {
        if (!valid_name(name) || !authority.is_object()) {
            return {std::nullopt, "Smithproxy returned an invalid certificate authority entry"};
        }
        const auto path = bounded_string(authority, "path", maximum_value_length, true);
        if (!path) return {std::nullopt, "Smithproxy returned an invalid certificate authority path"};
        if (!path->empty()) ++authority_paths;
        certificate_authorities.push_back(ConfigCertificateAuthority{
            stable_id("certificate-authority", authority_index++), name, !path->empty(), *path,
        });
    }

    std::vector<ConfigSignature> signatures;
    signatures.reserve(starttls->size() + detection->size());
    const auto parse_signatures = [&](const Json& collection, const std::string& kind)
        -> std::optional<std::uint64_t> {
        std::uint64_t total{};
        std::size_t signature_index{};
        for (const auto& signature : collection) {
            if (!signature.is_object()) return std::nullopt;
            const auto category = bounded_string(signature, "cat", maximum_name_length, true);
            const auto name = bounded_string(signature, "name", maximum_name_length);
            const auto side = bounded_string(signature, "side", 16U, true);
            const auto severity = optional_signed_decimal(
                signature, "severity", 0, -2147483648LL, 2147483647LL);
            const auto group = bounded_string(signature, "group", maximum_name_length, true);
            const auto enables = bounded_string(signature, "enables", maximum_name_length, true);
            const auto engine = bounded_string(signature, "engine", maximum_name_length, true);
            // Older configurations predate the match error policy.
            const auto match_error = signature.contains("on_match_error")
                ? bounded_string(signature, "on_match_error", 16U)
                : std::optional<std::string>{"continue"};
            if (!match_error || (*match_error != "continue" && *match_error != "terminate")) {
                return std::nullopt;
            }
            const auto flow = signature.find("flow");
            const auto valid_optional_name = [](const std::optional<std::string>& field) {
                return field && (field->empty() || valid_name(*field));
            };
            if (!valid_optional_name(category) || !name || !valid_name(*name) || !side || !severity ||
                (*side != "" && *side != "client" && *side != "server") ||
                !valid_optional_name(group) || !valid_optional_name(enables) ||
                !valid_optional_name(engine) || flow == signature.end() ||
                !flow->is_array() || flow->empty() || flow->size() > maximum_references) {
                return std::nullopt;
            }
            std::vector<ConfigSignatureFlowStep> parsed_flow;
            parsed_flow.reserve(flow->size());
            std::size_t flow_index{};
            for (const auto& step : *flow) {
                if (!step.is_object()) return std::nullopt;
                const auto flow_side = bounded_string(step, "side", 8U, true);
                const auto type = bounded_string(step, "type", 16U, true);
                const auto expression = bounded_string(step, "signature", maximum_rule_length);
                constexpr std::uint64_t maximum_bytes = 9007199254740991ULL;
                const auto bytes_start = optional_decimal(step, "bytes_start", 0U, maximum_bytes);
                const auto bytes_max = optional_decimal(step, "bytes_max", 0U, maximum_bytes);
                if (!flow_side || (*flow_side != "" && *flow_side != "r" && *flow_side != "w") ||
                    !type || (*type != "" && *type != "regex" && *type != "simple") ||
                    !expression || expression->find('\0') != std::string::npos ||
                    !bytes_start || !bytes_max) {
                    return std::nullopt;
                }
                parsed_flow.push_back(ConfigSignatureFlowStep{
                    stable_id((kind + "-signature-" + std::to_string(signature_index) + "-flow").c_str(),
                              flow_index++),
                    flow_side->empty() ? "r" : *flow_side,
                    type->empty() ? "regex" : *type,
                    !expression->empty(), *expression, *bytes_start, *bytes_max,
                });
            }
            signatures.push_back(ConfigSignature{
                stable_id((kind + "-signature").c_str(), signature_index++), kind,
                *category, *name, side->empty() ? "client" : *side,
                *severity, *group, *enables, *engine, *match_error, std::move(parsed_flow),
            });
            total += flow->size();
        }
        return total;
    };
    const auto starttls_steps = parse_signatures(*starttls, "starttls");
    const auto detection_steps = parse_signatures(*detection, "detection");
    if (!starttls_steps || !detection_steps) {
        return {std::nullopt, "Smithproxy returned an invalid signature flow"};
    }
    return {ConfigSecurityAssets{
                std::move(certificate_authorities), authorities->size(), authority_paths,
                starttls->size(), *starttls_steps,
                detection->size(), *detection_steps, std::move(signatures),
            }, {}};
}

} // namespace smithproxy::gui
