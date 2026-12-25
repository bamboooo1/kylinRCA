cmake_minimum_required(VERSION 3.16)
project(KylinRCA VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf)
find_package(Threads REQUIRED)
find_package(Python3 QUIET COMPONENTS Interpreter)
find_program(CLANG_EXECUTABLE clang REQUIRED)

# 用户态源码位于同一个构建目录层级，共用头文件路径和警告规则。BPF 由下方的 clang 命令独立编译。
include_directories(include)
add_compile_options(-Wall -Wextra -Werror)

option(KYLINRCA_CORE_ONLY "仅构建 Syscall 和 CPU 的 BPF 探针" OFF)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
    set(BPF_TARGET_ARCH x86)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
    set(BPF_TARGET_ARCH arm64)
else()
    message(FATAL_ERROR "Unsupported architecture for eBPF build: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

# BPF 对象保存在构建目录。额外参数列出各探针自己的 ABI 和状态头文件。
function(add_bpf_probe module default_target)
    set(source "${CMAKE_CURRENT_SOURCE_DIR}/bpf/${module}.bpf.c")
    set(object "${CMAKE_CURRENT_BINARY_DIR}/${module}.bpf.o")
    set(warnings)
    if(module STREQUAL "io")
        set(warnings -Wall -Werror)
    endif()
    add_custom_command(
        OUTPUT "${object}"
        COMMAND ${CLANG_EXECUTABLE} -g -O2 ${warnings} -target bpf -D__TARGET_ARCH_${BPF_TARGET_ARCH}
            -I${CMAKE_CURRENT_SOURCE_DIR}/bpf/include -I${CMAKE_CURRENT_SOURCE_DIR}/include
            -c "${source}" -o "${object}"
        DEPENDS "${source}" bpf/include/bpf_common.h bpf/include/vmlinux.h include/event.h ${ARGN}
        VERBATIM)
    add_custom_target(${module}_bpf ${default_target} DEPENDS "${object}")
endfunction()

if(NOT KYLINRCA_CORE_ONLY)
    set(OPTIONAL_PROBE_ALL ALL)
    set(LOCK_BPF_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/lock.bpf.o")
    set(IO_BPF_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/io.bpf.o")
endif()
set(SYSCALL_BPF_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/syscall.bpf.o")
set(CPU_BPF_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/cpu.bpf.o")
add_bpf_probe(syscall ALL include/bpf_abi/syscall.h)
add_bpf_probe(cpu ALL include/bpf_abi/cpu.h)
add_bpf_probe(lock "${OPTIONAL_PROBE_ALL}" include/bpf_abi/lock.h)
add_bpf_probe(io "${OPTIONAL_PROBE_ALL}" include/bpf_abi/io.h bpf/include/io_request_state.h)

# 公共设施。单独构建队列，让原始 PID 专项复用接收层时只链接采集所需的代码。
add_library(kylinrca_config STATIC src/config_manager.cpp)
add_library(kylinrca_logger STATIC src/logger.cpp)
target_link_libraries(kylinrca_logger PUBLIC Threads::Threads)
add_library(kylinrca_event_queue STATIC src/event_queue.cpp)
target_link_libraries(kylinrca_event_queue PUBLIC Threads::Threads)
add_library(kylinrca_diagnosis_reporter STATIC src/diagnosis_reporter.cpp)

# 模块采集库与内核对象分开。采样和纯用户态测试可直接链接库。
add_library(kylinrca_syscall_collector STATIC src/syscall/collector.cpp)
target_link_libraries(kylinrca_syscall_collector PRIVATE PkgConfig::LIBBPF)
add_library(kylinrca_cpu_collector STATIC src/cpu/collector.cpp)
target_link_libraries(kylinrca_cpu_collector PRIVATE PkgConfig::LIBBPF)
add_library(kylinrca_lock_collector STATIC src/lock/collector.cpp)
target_link_libraries(kylinrca_lock_collector PRIVATE PkgConfig::LIBBPF)
add_library(kylinrca_memory_collector STATIC src/memory/collector.cpp)

add_library(kylinrca_bpf_capture STATIC
    src/kernel_capability.cpp src/bpf_probe.cpp src/ring_buffer_consumer.cpp src/io/collector.cpp)
target_link_libraries(kylinrca_bpf_capture PUBLIC
    kylinrca_event_queue kylinrca_logger PkgConfig::LIBBPF)

# 每个模块的分析和报告只编译一次。Memory 单测可直接验证分析器，无需链接整个 daemon。
add_library(kylinrca_syscall_analysis STATIC src/syscall/analyzer.cpp src/syscall/report.cpp)
add_library(kylinrca_cpu_analysis STATIC src/cpu/analyzer.cpp src/cpu/report.cpp)
add_library(kylinrca_lock_analysis STATIC src/lock/analyzer.cpp src/lock/report.cpp)
target_link_libraries(kylinrca_lock_analysis PRIVATE kylinrca_diagnosis_reporter)
add_library(kylinrca_io_analysis src/io/analyzer.cpp src/io/report.cpp)
add_library(kylinrca_memory_analysis STATIC src/memory/analyzer.cpp src/memory/report.cpp)
add_library(kylinrca_module_config STATIC
    src/cpu/config.cpp src/lock/config.cpp src/io/config.cpp src/memory/config.cpp src/syscall/config.cpp)

# worker 负责结算并组装快照。Socket 读取快照并调用同一诊断渲染器。
add_library(kylinrca_daemon_analysis STATIC src/daemon_analysis.cpp src/daemon_snapshot.cpp)
target_link_libraries(kylinrca_daemon_analysis
    PUBLIC kylinrca_event_queue
    PRIVATE kylinrca_syscall_analysis kylinrca_cpu_analysis kylinrca_lock_analysis
        kylinrca_io_analysis kylinrca_memory_analysis kylinrca_diagnosis_reporter)
add_library(kylinrca_socket STATIC src/unix_socket_server.cpp)
target_link_libraries(kylinrca_socket PUBLIC kylinrca_daemon_analysis
    PRIVATE kylinrca_diagnosis_reporter Threads::Threads)

# 正式采集和查询入口。
add_library(kylinrca_resource STATIC src/resource_sampler.cpp)
target_link_libraries(kylinrca_resource PUBLIC kylinrca_daemon_analysis kylinrca_cpu_collector
    kylinrca_memory_collector kylinrca_logger)
add_executable(kylinrcad src/kylinrcad.cpp)
target_link_libraries(kylinrcad PRIVATE kylinrca_resource
    kylinrca_bpf_capture kylinrca_socket kylinrca_config kylinrca_module_config
    kylinrca_syscall_collector kylinrca_lock_collector)
target_compile_definitions(kylinrcad PRIVATE KYLINRCA_SYSCALL_BPF_OBJECT="${SYSCALL_BPF_OBJECT}")
add_dependencies(kylinrcad syscall_bpf)
add_executable(kylinrca_client src/kylinrca_client.cpp)

# 原始事件专项用相同接收层；Syscall 身份、pthread 竞争与精确 futex 各有实际验证用途。
add_executable(kylinrca_probe_capture tests/probe_capture.cpp)
target_link_libraries(kylinrca_probe_capture PRIVATE
    kylinrca_bpf_capture kylinrca_daemon_analysis kylinrca_module_config
    kylinrca_cpu_collector kylinrca_lock_collector kylinrca_io_analysis)
add_executable(kylinrca_syscall_pid_test tests/syscall_pid_test.cpp)
target_link_libraries(kylinrca_syscall_pid_test PRIVATE kylinrca_bpf_capture kylinrca_syscall_collector)
target_compile_definitions(kylinrca_syscall_pid_test PRIVATE KYLINRCA_SYSCALL_BPF_OBJECT="${SYSCALL_BPF_OBJECT}")
add_dependencies(kylinrca_syscall_pid_test syscall_bpf)
add_executable(kylinrca_lock_wait_workload tests/lock_wait_workload.cpp)
target_link_libraries(kylinrca_lock_wait_workload PRIVATE Threads::Threads)
add_executable(kylinrca_lock_test scenarios/lock_test.cpp)
target_link_libraries(kylinrca_lock_test PRIVATE Threads::Threads)

# 受控测试只替换 libbpf 系统边界，启动、错误分类和析构均使用生产代码。
add_executable(kylinrca_capability_test tests/kernel_capability_test.cpp)
target_link_libraries(kylinrca_capability_test PRIVATE kylinrca_bpf_capture kylinrca_syscall_collector)
target_compile_options(kylinrca_capability_test PRIVATE -UNDEBUG)
target_compile_definitions(kylinrca_capability_test PRIVATE
    KYLINRCA_TEST_CORE_ONLY=$<BOOL:${KYLINRCA_CORE_ONLY}>
    KYLINRCA_SYSCALL_BPF_OBJECT="${SYSCALL_BPF_OBJECT}")
target_link_options(kylinrca_capability_test PRIVATE
    -Wl,--wrap=btf__parse,--wrap=btf__load_vmlinux_btf,--wrap=bpf_object__load,--wrap=bpf_program__attach)
add_dependencies(kylinrca_capability_test syscall_bpf)

foreach(target kylinrcad kylinrca_probe_capture kylinrca_capability_test)
    # Core-only 的 Lock/I/O 路径为空，避免程序加载其他构建留下的探针。
    target_compile_definitions(${target} PRIVATE KYLINRCA_CPU_BPF_OBJECT="${CPU_BPF_OBJECT}"
        KYLINRCA_LOCK_BPF_OBJECT="${LOCK_BPF_OBJECT}" KYLINRCA_IO_BPF_OBJECT="${IO_BPF_OBJECT}")
    add_dependencies(${target} cpu_bpf)
    if(NOT KYLINRCA_CORE_ONLY)
        add_dependencies(${target} lock_bpf io_bpf)
    endif()
endforeach()

# 单元测试使用生产库。只在仍使用 assert 的测试翻译单元中保留断言，发布构建也检查结果。
enable_testing()
add_test(NAME kernel_capability COMMAND kylinrca_capability_test)
add_executable(kylinrca_analysis_window_test tests/analysis_window_test.cpp)
add_test(NAME analysis_window COMMAND kylinrca_analysis_window_test)
add_executable(kylinrca_syscall_analyzer_smoke tests/syscall_analyzer_smoke.cpp)
target_link_libraries(kylinrca_syscall_analyzer_smoke PRIVATE kylinrca_syscall_analysis)
add_test(NAME syscall_analyzer COMMAND kylinrca_syscall_analyzer_smoke)

add_executable(kylinrca_cpu_analyzer_smoke tests/cpu_analyzer_smoke.cpp)
target_link_libraries(kylinrca_cpu_analyzer_smoke PRIVATE kylinrca_cpu_analysis)
target_compile_options(kylinrca_cpu_analyzer_smoke PRIVATE -UNDEBUG)
add_test(NAME cpu_analyzer COMMAND kylinrca_cpu_analyzer_smoke)

add_executable(kylinrca_cpu_runtime_smoke tests/cpu_runtime_smoke.cpp)
target_link_libraries(kylinrca_cpu_runtime_smoke PRIVATE kylinrca_cpu_analysis kylinrca_cpu_collector)
target_compile_options(kylinrca_cpu_runtime_smoke PRIVATE -UNDEBUG)
add_test(NAME cpu_runtime_window COMMAND kylinrca_cpu_runtime_smoke)

add_executable(kylinrca_cpu_proc_test tests/cpu_proc_test.cpp)
target_link_libraries(kylinrca_cpu_proc_test PRIVATE kylinrca_cpu_collector Threads::Threads)
add_test(NAME cpu_proc_sampling COMMAND kylinrca_cpu_proc_test)
add_executable(kylinrca_resource_test tests/resource_test.cpp)
target_link_libraries(kylinrca_resource_test PRIVATE kylinrca_resource)
add_test(NAME resource_rates COMMAND kylinrca_resource_test)

add_executable(kylinrca_json_reporter_smoke tests/json_reporter_smoke.cpp)
target_link_libraries(kylinrca_json_reporter_smoke PRIVATE kylinrca_syscall_analysis)
add_test(NAME json_reporter COMMAND kylinrca_json_reporter_smoke)

add_executable(kylinrca_lock_analyzer_smoke tests/lock_analyzer_smoke.cpp)
target_link_libraries(kylinrca_lock_analyzer_smoke PRIVATE kylinrca_lock_analysis kylinrca_diagnosis_reporter)
add_test(NAME lock_analyzer COMMAND kylinrca_lock_analyzer_smoke)

add_executable(kylinrca_io_analyzer_smoke tests/io_analyzer_smoke.cpp)
target_link_libraries(kylinrca_io_analyzer_smoke PRIVATE kylinrca_io_analysis)
add_test(NAME io_analyzer COMMAND kylinrca_io_analyzer_smoke)
add_executable(kylinrca_io_lifecycle_smoke tests/io_lifecycle_smoke.cpp)
add_test(NAME io_request_lifecycle COMMAND kylinrca_io_lifecycle_smoke)

add_executable(kylinrca_logger_test tests/logger_test.cpp)
target_link_libraries(kylinrca_logger_test PRIVATE kylinrca_logger)
add_test(NAME logger COMMAND kylinrca_logger_test)

add_executable(kylinrca_config_test tests/config_manager_test.cpp)
target_link_libraries(kylinrca_config_test PRIVATE kylinrca_config)
add_test(NAME config_manager COMMAND kylinrca_config_test)
add_test(NAME config_example COMMAND kylinrca_config_test "${CMAKE_CURRENT_SOURCE_DIR}/config")

add_executable(kylinrca_io_config_test tests/io_config_test.cpp)
target_link_libraries(kylinrca_io_config_test PRIVATE kylinrca_module_config)
add_test(NAME io_module_config COMMAND kylinrca_io_config_test)

add_executable(kylinrca_cpu_lock_config_test tests/cpu_lock_config_test.cpp)
target_link_libraries(kylinrca_cpu_lock_config_test PRIVATE
    kylinrca_module_config kylinrca_cpu_analysis kylinrca_lock_analysis)
add_test(NAME cpu_lock_module_config COMMAND kylinrca_cpu_lock_config_test
    "${CMAKE_CURRENT_SOURCE_DIR}/config/cpu.conf.example" "${CMAKE_CURRENT_SOURCE_DIR}/config/lock.conf.example")

add_executable(kylinrca_memory_test tests/memory_test.cpp)
target_link_libraries(kylinrca_memory_test PRIVATE
    kylinrca_memory_analysis kylinrca_module_config kylinrca_memory_collector)
add_test(NAME memory_sampling_and_analysis COMMAND kylinrca_memory_test
    "${CMAKE_CURRENT_SOURCE_DIR}/config/memory.conf.example")

add_test(NAME probe_capture_options COMMAND kylinrca_probe_capture --help)
add_test(NAME lock_wait_workload COMMAND kylinrca_lock_wait_workload --auto --iterations 1)
add_test(NAME mutex_contention_workload COMMAND kylinrca_lock_test --scenario contention --threads 8 --auto)
add_test(NAME mutex_uncontended_workload COMMAND kylinrca_lock_test --scenario uncontended --threads 8 --auto)
set_tests_properties(mutex_contention_workload mutex_uncontended_workload PROPERTIES TIMEOUT 15)

# 合成事件回归使用正式 worker 和 Socket。Python 可用时另核对真实客户端及验收脚本的判定。
add_executable(kylinrca_daemon_fixture tests/daemon_fixture.cpp)
add_executable(kylinrca_pipeline_benchmark EXCLUDE_FROM_ALL tests/pipeline_benchmark.cpp)
target_link_libraries(kylinrca_pipeline_benchmark PRIVATE kylinrca_daemon_analysis)
target_link_libraries(kylinrca_daemon_fixture PRIVATE
    kylinrca_socket kylinrca_cpu_analysis kylinrca_lock_analysis kylinrca_io_analysis)
if(Python3_Interpreter_FOUND)
    add_test(NAME mutex_probe_validation
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/mutex_probe_validation_test.py")
    add_test(NAME lock_json_reporter COMMAND ${Python3_EXECUTABLE}
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/lock_json_reporter_test.py" $<TARGET_FILE:kylinrca_lock_analyzer_smoke>)
    add_test(NAME lock_rca_validation
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/lock_rca_validation_test.py")
    add_test(NAME lock_rca_script_help
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_lock_rca.py" --help)
    add_test(NAME cpu_pipeline_validation
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/cpu_pipeline_validation_test.py")
    add_test(NAME io_fio_validation
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/io_fio_validation_test.py")
    add_test(NAME pi_scenarios_cleanup
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/pi_scenarios_cleanup_test.py")
    set_tests_properties(pi_scenarios_cleanup PROPERTIES TIMEOUT 25)
    add_test(NAME pi_service_validation COMMAND ${Python3_EXECUTABLE} -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/pi_service_test.py" "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(pi_service_validation PROPERTIES TIMEOUT 30)
    add_test(NAME benchmark_baseline COMMAND ${Python3_EXECUTABLE} -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/benchmark_test.py" "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(benchmark_baseline PROPERTIES TIMEOUT 30)
    add_test(NAME service_installation COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/service_test.py"
        "${CMAKE_CURRENT_BINARY_DIR}" $<IF:$<BOOL:${KYLINRCA_CORE_ONLY}>,ON,OFF>)
    add_test(NAME diagnoses_rotation COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/diagnoses_test.py"
        $<TARGET_FILE:kylinrcad>)
    set_tests_properties(diagnoses_rotation PROPERTIES TIMEOUT 15)
    add_test(NAME stability_validation COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/stability_test.py")
    add_test(NAME resource_monitor COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/resource_test.py"
        $<TARGET_FILE:kylinrcad> $<TARGET_FILE:kylinrca_client>)
    set_tests_properties(resource_monitor PROPERTIES TIMEOUT 25)
    # 仅回归进程预加载模拟库，正式 daemon 不读取测试参数，也不改变系统 BTF。
    add_library(kylinrca_test_btf SHARED tests/daemon_btf.cpp)
    target_link_libraries(kylinrca_test_btf PRIVATE PkgConfig::LIBBPF)
    add_test(NAME daemon_integration COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tests/daemon_test.py"
        $<TARGET_FILE:kylinrca_daemon_fixture> $<TARGET_FILE:kylinrcad> $<TARGET_FILE:kylinrca_client>
        $<TARGET_FILE:kylinrca_test_btf> $<BOOL:${KYLINRCA_CORE_ONLY}>)
    set_tests_properties(daemon_integration PROPERTIES TIMEOUT 30)
else()
    add_test(NAME daemon_pipeline COMMAND kylinrca_daemon_fixture --self-test)
    set_tests_properties(daemon_pipeline PROPERTIES TIMEOUT 15)
endif()
