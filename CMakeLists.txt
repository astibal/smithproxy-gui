cmake_minimum_required(VERSION 3.20)

project(smithproxy_gui VERSION 0.1.0 LANGUAGES CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(SQLite3 3.31 QUIET)
if(SQLite3_FOUND)
    set(SQLITE_SBOM "{
      \"type\": \"library\",
      \"bom-ref\": \"sqlite:${SQLite3_VERSION}\",
      \"name\": \"sqlite\",
      \"version\": \"${SQLite3_VERSION}\",
      \"licenses\": [{ \"license\": { \"name\": \"Public Domain\" } }],
      \"purl\": \"pkg:generic/sqlite@${SQLite3_VERSION}\"
    },")
else()
    set(SQLite3_VERSION "")
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(MICROHTTPD REQUIRED IMPORTED_TARGET libmicrohttpd)
pkg_check_modules(CURL REQUIRED IMPORTED_TARGET "libcurl>=7.85")
pkg_check_modules(LIBCONFIG REQUIRED IMPORTED_TARGET libconfig++)
find_package(nlohmann_json 3.11 REQUIRED CONFIG)
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/external/lmhpp/CMakeLists.txt")
    message(FATAL_ERROR "lmhpp is missing; run: git submodule update --init")
endif()

add_subdirectory(external/lmhpp EXCLUDE_FROM_ALL)

set(SMITHPROXY_GUI_LMHPP_REVISION "" CACHE STRING
    "lmhpp Git revision recorded in the backend SBOM")
if(SMITHPROXY_GUI_LMHPP_REVISION STREQUAL "")
    find_package(Git QUIET)
    if(Git_FOUND)
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" -C "${CMAKE_CURRENT_SOURCE_DIR}/external/lmhpp"
                    rev-parse HEAD
            OUTPUT_VARIABLE SMITHPROXY_GUI_LMHPP_REVISION
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
    endif()
endif()

string(LENGTH "${SMITHPROXY_GUI_LMHPP_REVISION}" LMHPP_REVISION_LENGTH)
if(NOT LMHPP_REVISION_LENGTH EQUAL 40 OR
   NOT SMITHPROXY_GUI_LMHPP_REVISION MATCHES "^[0-9a-f]+$")
    set(SMITHPROXY_GUI_LMHPP_REVISION "unknown")
    message(WARNING
        "lmhpp revision is unavailable; set SMITHPROXY_GUI_LMHPP_REVISION for a complete SBOM")
endif()

set(SMITHPROXY_GUI_BACKEND_SBOM "${CMAKE_CURRENT_BINARY_DIR}/backend-sbom.cdx.json")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/backend-sbom.cdx.json.in"
    "${SMITHPROXY_GUI_BACKEND_SBOM}"
    @ONLY
)
add_custom_target(backend-sbom DEPENDS "${SMITHPROXY_GUI_BACKEND_SBOM}")

option(SMITHPROXY_GUI_BUILD_FRONTEND "Build the frontend with pnpm" ON)
set(SMITHPROXY_GUI_FRONTEND_DIR "${CMAKE_CURRENT_BINARY_DIR}/frontend")

if(SMITHPROXY_GUI_BUILD_FRONTEND)
    find_program(NODE_EXECUTABLE node REQUIRED)
    find_program(PNPM_EXECUTABLE pnpm REQUIRED)
    execute_process(
        COMMAND "${NODE_EXECUTABLE}" --version
        OUTPUT_VARIABLE NODE_VERSION
        OUTPUT_STRIP_TRAILING_WHITESPACE
        COMMAND_ERROR_IS_FATAL ANY
    )
    if(NOT NODE_VERSION MATCHES "^v(2[2-9]|[3-9][0-9])\\.")
        message(FATAL_ERROR "Smithproxy GUI frontend requires Node.js 22 or newer; found ${NODE_VERSION}")
    endif()
    get_filename_component(NODE_DIRECTORY "${NODE_EXECUTABLE}" DIRECTORY)
    file(GLOB_RECURSE FRONTEND_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.ts"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.css"
    )
    add_custom_command(
        OUTPUT "${SMITHPROXY_GUI_FRONTEND_DIR}/index.html"
        COMMAND "${CMAKE_COMMAND}" -E env "PATH=${NODE_DIRECTORY}:$ENV{PATH}"
                "${PNPM_EXECUTABLE}" install --frozen-lockfile --prefer-offline
        COMMAND "${CMAKE_COMMAND}" -E env "PATH=${NODE_DIRECTORY}:$ENV{PATH}"
                "${PNPM_EXECUTABLE}" run build --outDir "${SMITHPROXY_GUI_FRONTEND_DIR}"
        DEPENDS
            ${FRONTEND_SOURCES}
            "${CMAKE_CURRENT_SOURCE_DIR}/index.html"
            "${CMAKE_CURRENT_SOURCE_DIR}/package.json"
            "${CMAKE_CURRENT_SOURCE_DIR}/pnpm-lock.yaml"
            "${CMAKE_CURRENT_SOURCE_DIR}/tsconfig.json"
            "${CMAKE_CURRENT_SOURCE_DIR}/vite.config.ts"
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        COMMENT "Building Smithproxy GUI frontend"
        VERBATIM
    )
    add_custom_target(smithproxy-gui-frontend ALL
        DEPENDS "${SMITHPROXY_GUI_FRONTEND_DIR}/index.html")
endif()

add_library(smithproxy_gui_core
    src/backend/audit_store.cpp
    src/backend/admin_session.cpp
    src/backend/commit_coordinator.cpp
    src/backend/config.cpp
    src/backend/config_snapshot.cpp
    src/backend/draft_operation.cpp
    src/backend/draft_operation_json.cpp
    src/backend/draft_store.cpp
    src/backend/draft_schema.cpp
    src/backend/dns_lookup.cpp
    src/backend/interface_metrics.cpp
    src/backend/json.cpp
    src/backend/job_store.cpp
    src/backend/live_sessions.cpp
    src/backend/log.cpp
    src/backend/neighbor_metrics.cpp
    src/backend/operational_alerts.cpp
    src/backend/operational_event_store.cpp
    src/backend/path.cpp
    src/backend/revision.cpp
    src/backend/reporting_history.cpp
    src/backend/runtime_metrics.cpp
    src/backend/secret.cpp
    src/backend/smithproxy_client.cpp
    src/backend/tls_metrics.cpp
    src/backend/transaction_capabilities.cpp
    src/backend/transaction_envelope.cpp
    src/backend/websocket.cpp
)
target_include_directories(smithproxy_gui_core PUBLIC src/backend)
target_link_libraries(smithproxy_gui_core PUBLIC
    PkgConfig::CURL
    PkgConfig::LIBCONFIG
    nlohmann_json::nlohmann_json
    OpenSSL::Crypto
)
if(SQLite3_FOUND)
    target_link_libraries(smithproxy_gui_core PRIVATE SQLite::SQLite3)
    target_compile_definitions(smithproxy_gui_core PRIVATE GUI_HAVE_SQLITE)
endif()
target_compile_options(smithproxy_gui_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion)

add_executable(smithproxy-gui
    src/backend/cli_console.cpp
    src/backend/http_server.cpp
    src/backend/main.cpp
)
target_compile_definitions(smithproxy-gui PRIVATE
    SMITHPROXY_GUI_DEFAULT_ASSET_ROOT="${SMITHPROXY_GUI_FRONTEND_DIR}"
    SMITHPROXY_GUI_INSTALL_ASSET_RELATIVE="../${CMAKE_INSTALL_DATADIR}/smithproxy-gui"
)
target_link_libraries(smithproxy-gui PRIVATE smithproxy_gui_core lmhpp::lmhpp)
target_compile_options(smithproxy-gui PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
if(TARGET smithproxy-gui-frontend)
    add_dependencies(smithproxy-gui smithproxy-gui-frontend)
endif()

install(TARGETS smithproxy-gui RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES "${SMITHPROXY_GUI_BACKEND_SBOM}"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/smithproxy-gui")
if(SMITHPROXY_GUI_BUILD_FRONTEND)
    install(DIRECTORY "${SMITHPROXY_GUI_FRONTEND_DIR}/"
        DESTINATION "${CMAKE_INSTALL_DATADIR}/smithproxy-gui")
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_executable(backend_unit_tests tests/backend_unit.cpp)
    target_link_libraries(backend_unit_tests PRIVATE smithproxy_gui_core)
    target_compile_options(backend_unit_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    add_test(NAME backend_unit_tests COMMAND backend_unit_tests)
    add_executable(backend_robustness_tests tests/backend_robustness.cpp)
    target_link_libraries(backend_robustness_tests PRIVATE smithproxy_gui_core)
    target_compile_options(backend_robustness_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    add_test(NAME backend_robustness_tests COMMAND backend_robustness_tests)
    if(SMITHPROXY_GUI_BUILD_FRONTEND)
        set(SMITHPROXY_GUI_TEST_ASSET_DIR "${SMITHPROXY_GUI_FRONTEND_DIR}")
    else()
        set(SMITHPROXY_GUI_TEST_ASSET_DIR "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/frontend")
    endif()
    if(SQLite3_FOUND)
        add_test(NAME integration.reporting-history
            COMMAND Python3::Interpreter -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/reporting_history.py"
                    "$<TARGET_FILE:smithproxy-gui>" "${SMITHPROXY_GUI_TEST_ASSET_DIR}")
        set_tests_properties(integration.reporting-history PROPERTIES TIMEOUT 60)
    endif()
    add_test(NAME integration.gui-api
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tests/backend_integration.py"
                "$<TARGET_FILE:smithproxy-gui>" "${SMITHPROXY_GUI_TEST_ASSET_DIR}"
                "${CMAKE_CURRENT_SOURCE_DIR}/docs/API_SURFACE.json")
    set_tests_properties(integration.gui-api PROPERTIES TIMEOUT 25)
    add_test(NAME cli_console_integration_tests
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_console_integration.py"
                "$<TARGET_FILE:smithproxy-gui>" "${SMITHPROXY_GUI_TEST_ASSET_DIR}")
    set_tests_properties(cli_console_integration_tests PROPERTIES TIMEOUT 20)
    add_executable(backend_transaction_test_server
        tests/backend_transaction_server.cpp
        src/backend/cli_console.cpp
        src/backend/http_server.cpp
    )
    target_link_libraries(backend_transaction_test_server PRIVATE
        smithproxy_gui_core
        lmhpp::lmhpp
    )
    target_compile_options(backend_transaction_test_server PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion)
    add_test(NAME backend_transaction_integration_tests
        COMMAND Python3::Interpreter
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/backend_transaction_integration.py"
                "$<TARGET_FILE:backend_transaction_test_server>"
                "${SMITHPROXY_GUI_TEST_ASSET_DIR}")
    set_tests_properties(backend_transaction_integration_tests PROPERTIES TIMEOUT 25)
    add_test(NAME config_coverage_tests
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tests/config_coverage.py"
                "${CMAKE_CURRENT_SOURCE_DIR}/docs/CONFIG_COVERAGE.json")
    add_test(NAME backend_sbom_tests
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tests/backend_sbom.py"
                "${SMITHPROXY_GUI_BACKEND_SBOM}"
                "${PROJECT_VERSION}"
                "${SMITHPROXY_GUI_LMHPP_REVISION}"
                "${CURL_VERSION}"
                "${MICROHTTPD_VERSION}"
                "${LIBCONFIG_VERSION}"
                "${nlohmann_json_VERSION}"
                "${OPENSSL_VERSION}"
                "${SQLite3_VERSION}"
                "${CMAKE_CURRENT_SOURCE_DIR}")
    add_test(NAME api_surface_tests
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tests/api_surface.py"
                "${CMAKE_CURRENT_SOURCE_DIR}/docs/API_SURFACE.json"
                "${CMAKE_CURRENT_SOURCE_DIR}/src/backend/http_server.cpp"
                "${CMAKE_CURRENT_SOURCE_DIR}/src/backend/cli_console.cpp")
    if(SMITHPROXY_GUI_BUILD_FRONTEND)
        add_test(NAME installed_bundle_tests
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tests/installed_bundle.py"
                    "${CMAKE_COMMAND}"
                    "${CMAKE_CURRENT_BINARY_DIR}"
                    "${CMAKE_INSTALL_BINDIR}/smithproxy-gui"
                    "${CMAKE_INSTALL_DATADIR}/smithproxy-gui")
        set_tests_properties(installed_bundle_tests PROPERTIES TIMEOUT 20)
    endif()
endif()
