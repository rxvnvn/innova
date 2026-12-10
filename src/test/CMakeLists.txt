include("${CMAKE_CURRENT_SOURCE_DIR}/test-sources.cmake")

# test_innova: one Boost.Test module with its own main(). innova_core does not
# contain a main(), so there is exactly one entry point here.
add_executable(test_innova ${INNOVA_TEST_SOURCES})
# the legacy-datadir reader boundary: the catch-up / recovery tool tests need the legacy-datadir readers,
# which are deliberately outside innova_core.
target_link_libraries(test_innova PRIVATE innova_core innova_legacytools Boost::unit_test_framework)
innova_apply_common_options(test_innova)
innova_apply_platform_definitions(test_innova)

# CTest registration. Each suite runs in its own process, exactly as the
# Makefile-based workflow does; the exit code is reported as-is (no
# PASS_REGULAR_EXPRESSION masking).
set(INNOVA_CTEST_SUITES
    blockindex_activeindex_tests
    store3a_batch_chunk_tests
    blockacctrace_tests
    blockindex_authoritative_regtest_bootstrap_tests
    blockindex_derived_state_tests
    blockindex_startup_seam_tests
    candidate_frontier_tests
    cpu_mining_controller_tests
    qt_tx_semantics_tests
    blockindex_hashindex_tests
    cpu_mining_nbits_tests
    invalidate_reconsider_tests
    reorg_314_chain_tests
    atomic_reorg_tests
    atomic_sigkill_tests
    pos_reorg_tests
    createcoinstake_stakeage_tests
    reorg_314_store_tests
    supply_invariant_tests
    startup_memory_invariants_tests
    wallet_vtxprev_bounds_tests)

if(UNIX AND TARGET innovad)
    add_test(NAME daemon_startup_exit_status COMMAND sh
        "${CMAKE_CURRENT_SOURCE_DIR}/startup_exit_status.sh"
        $<TARGET_FILE:innovad> "${CMAKE_SOURCE_DIR}/contrib/systemd/innova-failure-alert")
    set_tests_properties(daemon_startup_exit_status PROPERTIES TIMEOUT 60)
endif()

add_test(NAME tip_open_recovery COMMAND test_innova
    --run_test=tip_tests/open_corrupt_side_index_quarantines_once,open_corrupt_authority_and_index_preserves_both,open_locked_side_index_fails_without_moving_it)

foreach(_suite IN LISTS INNOVA_CTEST_SUITES)
  add_test(NAME ${_suite}
           COMMAND test_innova --run_test=${_suite} --log_level=error)
  set_tests_properties(${_suite} PROPERTIES TIMEOUT 900)
endforeach()

# core §4: the atomic-reorg matrix mines 100 + 1000 + 2101 blocks through the
# production V->C->A path. The measured normal runtime of the depth case alone is
# ~1030 s (evidence: /tmp/innova-reports
# s5-atomic_reorg-full.log), i.e. the generic 900 s cap is BELOW normal execution
# time and turns a passing case into "Timeout". The cap is raised for this suite
# only; it is not used to hide a hang — every case completes and reports its own
# verdict, and the raised bound is still a bounded fail-closed stop.
set_tests_properties(atomic_reorg_tests PROPERTIES TIMEOUT 2400)

# core §4: same measured-boundary case for the Store3A reorg suite, which drives
# real fsync barriers through a daemon fixture. Measured normal runtimes of the SAME
# binary: 814.23 s (inside ctest, PASS), >900.18 s (Timeout), 1372 s (isolated, PASS,
# "*** No errors detected"). The 900 s cap is therefore BELOW the normal execution
# time, and the timeout was never a hang detector here — the suite always reports its
# own verdict. Raised for this suite only; a real functional failure or deadlock
# still surfaces as a failing verdict, not as a longer wait.
set_tests_properties(reorg_314_store_tests PROPERTIES TIMEOUT 2400)

# ---------------------------------------------------------------------------
# Standalone test modules with their own main() and their own global fixture.
# They must not be linked into test_innova (duplicate mains and globals).
# ---------------------------------------------------------------------------
add_executable(proto_allowlist_tests
    "${CMAKE_SOURCE_DIR}/src/test/allowlist_guard_fixture.cpp"
    "${CMAKE_SOURCE_DIR}/src/test/p2p_sync_tests.cpp")
target_link_libraries(proto_allowlist_tests PRIVATE innova_core Boost::unit_test_framework)
innova_apply_common_options(proto_allowlist_tests)
innova_apply_platform_definitions(proto_allowlist_tests)

add_executable(nullblock_guard_tests
    "${CMAKE_SOURCE_DIR}/src/test/nullblock_guard_fixture.cpp"
    "${CMAKE_SOURCE_DIR}/src/test/p2p_sync_tests.cpp"
    "${CMAKE_SOURCE_DIR}/src/test/pow_chainstale_tests.cpp"
    "${CMAKE_SOURCE_DIR}/src/test/pow_cn_deadlock_tests.cpp")
target_link_libraries(nullblock_guard_tests PRIVATE innova_core Boost::unit_test_framework)
innova_apply_common_options(nullblock_guard_tests)
innova_apply_platform_definitions(nullblock_guard_tests)

# ---------------------------------------------------------------------------
# Standalone regression runners (same invocations as the makefile check-*
# targets). The full suites of these binaries contain the known pre-existing
# p2p_sync inflight_limit_preserves_askfor_order UB hang, so each regression
# case is registered individually, exactly like `make check-proto-allowlist`.
# ---------------------------------------------------------------------------
set(_allowlist_cases
    p2p_sync_tests/peer_protocol_allowlist_table
    p2p_sync_tests/inbound_version_blocked_before_verack_and_requests
    p2p_sync_tests/inbound_version_allowlist_accepts_43950_and_50505
    p2p_sync_tests/outbound_verack_gate_blocks_peer_50000
    p2p_sync_tests/outbound_verack_gate_allows_50505
    p2p_sync_tests/two_own_nodes_handshake_50505_both_ways)
foreach(_c IN LISTS _allowlist_cases)
    string(REPLACE "/" "_" _n "${_c}")
    add_test(NAME "p2p_allowlist_${_n}" COMMAND proto_allowlist_tests --run_test=${_c} --log_level=error)
endforeach()

set(_nullblock_cases
    p2p_sync_tests/nullblock_answer_does_not_penalize_peer
    p2p_sync_tests/nonnull_malformed_block_still_penalized
    p2p_sync_tests/serve_never_pushes_null_block_shape
    pow_cn_deadlock)
foreach(_c IN LISTS _nullblock_cases)
    string(REPLACE "/" "_" _n "${_c}")
    add_test(NAME "p2p_nullblock_${_n}" COMMAND nullblock_guard_tests --run_test=${_c} --log_level=error)
endforeach()
