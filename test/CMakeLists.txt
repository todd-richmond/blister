add_executable(cfg Cfg.cpp)
target_link_libraries(cfg blister)

add_executable(daemonize Daemonize.cpp)
target_link_libraries(daemonize blister)
if(CMAKE_COMPILER_IS_GNUCXX AND NOT CHECK_CLANG_TIDY)
    target_compile_options(daemonize PRIVATE -Werror=stack-usage=12288)
endif()

add_executable(dlog DLog.cpp)
target_link_libraries(dlog blister)

add_executable(dtiming DTiming.cpp)
target_link_libraries(dtiming blister)

add_executable(dnstest DNSTest.cpp)
target_link_libraries(dnstest blister)

add_executable(echotest EchoTest.cpp)
target_link_libraries(echotest blistertls)

add_executable(httptest HTTPTest.cpp)
target_link_libraries(httptest blistertls)

add_executable(httpload HTTPLoad.cpp)
target_link_libraries(httpload blistertls_static)

add_executable(smtpload SMTPLoad.cpp)
target_link_libraries(smtpload blistertls_static)

add_executable(smtpsink SMTPSink.cpp)
target_link_libraries(smtpsink blistertls_static)

add_executable(uhttpd HTTPd.cpp)
target_link_libraries(uhttpd blistertls)

add_executable(stdapitest StdapiTest.cpp)
set_target_properties(stdapitest PROPERTIES EXCLUDE_FROM_ALL TRUE)
target_link_libraries(stdapitest blister)

if(LIBUV_INCLUDE_DIR AND LIBUV_LIBRARY)
    add_executable(uvechotest UVEchoTest.cpp)
    target_include_directories(uvechotest SYSTEM PRIVATE ${LIBUV_INCLUDE_DIR})
    target_link_libraries(uvechotest blister ${LIBUV_LIBRARY})
    if(COMPILE_PCH)
	target_precompile_headers(uvechotest REUSE_FROM cfg)
    endif()
endif()

# stdapitest is EXCLUDE_FROM_ALL, so ctest builds it first
add_test(NAME StdapiTestBuild COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR}
    --target stdapitest --config $<CONFIG>)
set_tests_properties(StdapiTestBuild PROPERTIES FIXTURES_SETUP stdapitest)
add_test(NAME StdapiTest COMMAND stdapitest)
set_tests_properties(StdapiTest PROPERTIES FIXTURES_REQUIRED stdapitest)
add_test(NAME DNSTestTCP COMMAND dnstest -l 50000 -m tcp)
add_test(NAME DNSTestUDP COMMAND dnstest -l 50000)
add_test(NAME DNSTestEDNS COMMAND dnstest -l 50000 -n 60 -edns 1232)
if(WIN32 OR (IDN2_INCLUDE_DIR AND IDN2_LIBRARY))
    add_test(NAME DNSTestIDN COMMAND dnstest -l 50000 -idn)
endif()
add_test(NAME DNSTestUnit COMMAND dnstest -u)
add_test(NAME EchoTest COMMAND echotest -l 500000)
add_test(NAME HTTPTest COMMAND httptest -l 200000)
add_test(NAME HTTPTestFast COMMAND httptest -l 200000 -f)
add_test(NAME HTTPTestUnit COMMAND httptest -u)
if(UNIX)
    add_test(NAME MPHTTPTest COMMAND httptest -m $<TARGET_FILE:uhttpd>)
    set_tests_properties(MPHTTPTest PROPERTIES TIMEOUT 60)
endif()
add_test(NAME SMTPSinkUnit COMMAND smtpsink -u)
add_test(NAME SMTPSinkUnitBlocking COMMAND smtpsink -b -u)
if(TLS_LIBS)
    add_test(NAME EchoTestTLS COMMAND echotest -l 100000 -ssl)
    add_test(NAME HTTPTestTLS COMMAND httptest -l 100000 -ssl)
    add_test(NAME HTTPTestTLSFast COMMAND httptest -l 100000 -f -ssl)
    if(CHECK_TSAN)
	# libcrypto's lock-free ossl_ht_get() reads race with inserts under TSAN
	set_tests_properties(EchoTestTLS HTTPTestTLS HTTPTestTLSFast PROPERTIES
	    ENVIRONMENT
	    "TSAN_OPTIONS=suppressions=${CMAKE_SOURCE_DIR}/.tsan-suppressions")
    endif()
endif()

if(COMPILE_PCH)
    target_precompile_headers(cfg PRIVATE [["stdapi.h"]])
    target_precompile_headers(daemonize REUSE_FROM cfg)
    target_precompile_headers(dlog REUSE_FROM cfg)
    target_precompile_headers(dnstest REUSE_FROM cfg)
    target_precompile_headers(dtiming REUSE_FROM cfg)
    target_precompile_headers(echotest REUSE_FROM cfg)
    target_precompile_headers(httpload REUSE_FROM cfg)
    target_precompile_headers(httptest REUSE_FROM cfg)
    target_precompile_headers(smtpload REUSE_FROM cfg)
    target_precompile_headers(smtpsink REUSE_FROM cfg)
    target_precompile_headers(uhttpd REUSE_FROM cfg)
    target_precompile_headers(stdapitest REUSE_FROM cfg)
endif()

install(FILES http.wld smtp.wld DESTINATION etc)
install(TARGETS cfg daemonize dlog dnstest httpload smtpload smtpsink DESTINATION bin)


# executables, not DLLs, set the process code page
if(WIN32)
    get_property(targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
    foreach(target ${targets})
	get_target_property(type ${target} TYPE)
	if(type STREQUAL "EXECUTABLE")
	    target_sources(${target} PRIVATE ${PROJECT_SOURCE_DIR}/lib/utf8.manifest)
	endif()
    endforeach()
endif()
