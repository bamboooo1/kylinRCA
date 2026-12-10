cmake_minimum_required(VERSION 3.16)

project(KylinRCA
	VERSION 0.1.0
	LANGUAGES C CXX
)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(
	kylinrca_toolchain_smoke
	tests/toolchain_smoke.cpp
)

find_package(PkgConfig REQUIRED) #cMake ,请帮我找到Pkg-config
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf) 
#通过pkg_config 查找系统中的libbpf相关配置，并把它包装成一个cmake可以使用的target PkgConfig::LIBBPF

find_program(CLANG_EXECUTABLE clang REQUIRED) #让 CMake 去系统里找 clang

# 架构判断，方便移植到ARM64
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
    set(BPF_TARGET_ARCH x86)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
    set(BPF_TARGET_ARCH arm64)
else()
    message(FATAL_ERROR
        "Unsupported architecture for eBPF build: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

# 核心构建保留用户态分析器，跳过 Lock 和 I/O 内核探针。
option(KYLINRCA_CORE_ONLY "仅构建 Syscall 和 CPU 采集探针" OFF)
if(KYLINRCA_CORE_ONLY)
    set(OPTIONAL_PROBE_EXCLUDE EXCLUDE_FROM_ALL)
else()
    set(OPTIONAL_PROBE_ALL ALL)
endif()

set(SYSCALL_BPF_SOURCE
    ${CMAKE_CURRENT_SOURCE_DIR}/bpf/syscall.bpf.c
)

set(SYSCALL_BPF_OBJECT
    ${CMAKE_CURRENT_BINARY_DIR}/syscall.bpf.o
)

set(CPU_BPF_SOURCE
    ${CMAKE_CURRENT_SOURCE_DIR}/bpf/cpu.bpf.c
)

set(CPU_BPF_OBJECT
    ${CMAKE_CURRENT_BINARY_DIR}/cpu.bpf.o
)

add_custom_command(
    OUTPUT
        ${SYSCALL_BPF_OBJECT}

    COMMAND
        ${CLANG_EXECUTABLE}
        -g
        -O2
        -target bpf
        -D__TARGET_ARCH_${BPF_TARGET_ARCH}
        -I${CMAKE_CURRENT_SOURCE_DIR}/bpf/include
        -I${CMAKE_CURRENT_SOURCE_DIR}/include
        -c ${SYSCALL_BPF_SOURCE}
        -o ${SYSCALL_BPF_OBJECT}

    DEPENDS
        ${SYSCALL_BPF_SOURCE}
        ${CMAKE_CURRENT_SOURCE_DIR}/include/event.h
        ${CMAKE_CURRENT_SOURCE_DIR}/bpf/include/bpf_common.h
        ${CMAKE_CURRENT_SOURCE_DIR}/bpf/include/vmlinux.h

    VERBATIM
)

add_custom_target(
    syscall_bpf
    ALL
    DEPENDS ${SYSCALL_BPF_OBJECT}
)

# daemon、独立 loader 和 PID 测试共用探针的命名空间配置实现。
add_library(kylinrca_syscall_collector STATIC src/syscall/collector.cpp)
target_include_directories(kylinrca_syscall_collector PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(kylinrca_syscall_collector PRIVATE PkgConfig::LIBBPF)
target_compile_options(kylinrca_syscall_collector PRIVATE -Wall -Wextra -Werror)

# daemon 和独立验收工具使用同一份诊断渲染实现。
add_library(kylinrca_diagnosis_reporter STATIC src/diagnosis_reporter.cpp)
target_include_directories(kylinrca_diagnosis_reporter PUBLIC include)
target_compile_options(kylinrca_diagnosis_reporter PRIVATE -Wall -Wextra -Werror)

# 实采入口与合成事件测试复用 Syscall 统计和报告实现。
add_library(kylinrca_syscall_analysis STATIC src/syscall/analyzer.cpp src/syscall/report.cpp)
target_include_directories(kylinrca_syscall_analysis PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(kylinrca_syscall_analysis PRIVATE -Wall -Wextra -Werror)

add_custom_command(
    OUTPUT
        ${CPU_BPF_OBJECT}

    COMMAND
        ${CLANG_EXECUTABLE}
        -g
        -O2
        -target bpf
        -D__TARGET_ARCH_${BPF_TARGET_ARCH}
        -I${CMAKE_CURRENT_SOURCE_DIR}/bpf/include
        -I${CMAKE_CURRENT_SOURCE_DIR}/include
        -c ${CPU_BPF_SOURCE}
        -o ${CPU_BPF_OBJECT}

    DEPENDS
        ${CPU_BPF_SOURCE}
        ${CMAKE_CURRENT_SOURCE_DIR}/include/event.h
        ${CMAKE_CURRENT_SOURCE_DIR}/include/bpf_abi/cpu.h
        ${CMAKE_CURRENT_SOURCE_DIR}/bpf/include/bpf_common.h
        ${CMAKE_CURRENT_SOURCE_DIR}/bpf/include/vmlinux.h

    VERBATIM
)

add_custom_target(
    cpu_bpf
    ALL
    DEPENDS ${CPU_BPF_OBJECT}
)

# daemon 与独立 CPU 测试复用同一份用户态采集实现，只有实采入口依赖 BPF 对象。
add_library(kylinrca_cpu_collector STATIC src/cpu/collector.cpp)
target_include_directories(kylinrca_cpu_collector PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(kylinrca_cpu_collector PRIVATE PkgConfig::LIBBPF)
target_compile_options(kylinrca_cpu_collector PRIVATE -Wall -Wextra -Werror)

add_executable(
    bpf_loader
    src/bpf_loader.cpp
    src/event_queue.cpp
    src/ring_buffer_consumer.cpp
) # 构建以 src/bpf_loader.cpp 为入口的独立 Syscall 采集程序。

target_compile_definitions(bpf_loader PRIVATE
    KYLINRCA_SYSCALL_BPF_OBJECT="${SYSCALL_BPF_OBJECT}")

add_dependencies(
    bpf_loader
    syscall_bpf
) # 构建 bpf_loader 前先生成 syscall.bpf.o。

target_link_libraries(bpf_loader PRIVATE
    PkgConfig::LIBBPF kylinrca_syscall_collector kylinrca_syscall_analysis)

add_executable(
    kylinrca_syscall_analyzer_smoke
    tests/syscall_analyzer_smoke.cpp
)
target_link_libraries(kylinrca_syscall_analyzer_smoke PRIVATE kylinrca_syscall_analysis)

add_executable(
    kylinrca_cpu_analyzer_smoke
    tests/cpu_analyzer_smoke.cpp
    src/cpu/analyzer.cpp
)

target_include_directories(
    kylinrca_cpu_analyzer_smoke
    PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_executable(
    kylinrca_json_reporter_smoke
    tests/json_reporter_smoke.cpp
)
target_link_libraries(kylinrca_json_reporter_smoke PRIVATE kylinrca_syscall_analysis)

add_executable(
    kylinrca_cpu_probe_smoke
    tests/cpu_probe_test.cpp
    src/cpu/analyzer.cpp
)

target_include_directories(
    kylinrca_cpu_probe_smoke
    PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(
    kylinrca_cpu_probe_smoke
    PRIVATE
    kylinrca_cpu_collector
    PkgConfig::LIBBPF
)

add_dependencies(
    kylinrca_cpu_probe_smoke

    cpu_bpf
)
add_executable(
    kylinrca_cpu_rca_smoke
    tests/cpu_rca_smoke.cpp
    src/cpu/analyzer.cpp
    src/cpu/report.cpp
)

target_include_directories(
    kylinrca_cpu_rca_smoke
    PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(
    kylinrca_cpu_rca_smoke
    PRIVATE
    kylinrca_cpu_collector kylinrca_diagnosis_reporter
    PkgConfig::LIBBPF
)

add_dependencies(
    kylinrca_cpu_rca_smoke
    cpu_bpf
)

add_executable(
    kylinrca_proc_cpu_sampler_smoke
    tests/proc_cpu_sampler_smoke.cpp
)

target_link_libraries(
    kylinrca_proc_cpu_sampler_smoke
    PRIVATE
    kylinrca_cpu_collector
)

add_executable(
    kylinrca_proc_cpu_sampler_stability
    tests/proc_cpu_sampler_stab.cpp
)

target_link_libraries(
    kylinrca_proc_cpu_sampler_stability
    PRIVATE
    kylinrca_cpu_collector
)

# 非特权回归纳入 CTest；真实 BPF/压力测试通过 scripts/check_cpu_pipeline.py 执行。
add_executable(kylinrca_cpu_runtime_smoke
    tests/cpu_runtime_smoke.cpp src/cpu/analyzer.cpp)
target_link_libraries(kylinrca_cpu_runtime_smoke PRIVATE kylinrca_cpu_collector)
enable_testing()
add_test(NAME syscall_analyzer COMMAND kylinrca_syscall_analyzer_smoke)
add_test(NAME cpu_analyzer COMMAND kylinrca_cpu_analyzer_smoke)
add_test(NAME cpu_runtime_window COMMAND kylinrca_cpu_runtime_smoke)
add_test(NAME json_reporter COMMAND kylinrca_json_reporter_smoke)

set(LOCK_BPF_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/bpf/lock.bpf.c)
set(LOCK_BPF_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/lock.bpf.o)

add_custom_command(
    OUTPUT ${LOCK_BPF_OBJECT}
    COMMAND
        ${CLANG_EXECUTABLE}
        -g -O2 -target bpf
        -D__TARGET_ARCH_${BPF_TARGET_ARCH}
        -I${CMAKE_CURRENT_SOURCE_DIR}/bpf/include
        -I${CMAKE_CURRENT_SOURCE_DIR}/include
        -c ${LOCK_BPF_SOURCE}
        -o ${LOCK_BPF_OBJECT}
    DEPENDS
        ${LOCK_BPF_SOURCE}
        ${CMAKE_CURRENT_SOURCE_DIR}/include/event.h
        ${CMAKE_CURRENT_SOURCE_DIR}/include/bpf_abi/lock.h
        ${CMAKE_CURRENT_SOURCE_DIR}/bpf/include/bpf_common.h
        ${CMAKE_CURRENT_SOURCE_DIR}/bpf/include/vmlinux.h
    VERBATIM
)

add_custom_target(lock_bpf ${OPTIONAL_PROBE_ALL} DEPENDS ${LOCK_BPF_OBJECT})

# daemon 和独立探针共用启动配置，分析库可独立处理合成事件。
add_library(kylinrca_lock_collector STATIC src/lock/collector.cpp)
target_include_directories(kylinrca_lock_collector PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(kylinrca_lock_collector PRIVATE PkgConfig::LIBBPF)
target_compile_options(kylinrca_lock_collector PRIVATE -Wall -Wextra -Werror)

add_library(kylinrca_lock_analysis STATIC
    src/lock/analyzer.cpp
    src/lock/report.cpp)
target_include_directories(kylinrca_lock_analysis PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(kylinrca_lock_analysis PUBLIC kylinrca_diagnosis_reporter)
target_compile_options(kylinrca_lock_analysis PRIVATE -Wall -Wextra -Werror)

add_executable(kylinrca_lock_probe_smoke ${OPTIONAL_PROBE_EXCLUDE} tests/lock_probe_test.cpp)
target_include_directories(kylinrca_lock_probe_smoke PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(kylinrca_lock_probe_smoke PRIVATE
    PkgConfig::LIBBPF kylinrca_lock_analysis kylinrca_lock_collector)
target_compile_definitions(kylinrca_lock_probe_smoke PRIVATE
    KYLINRCA_LOCK_BPF_OBJECT="${LOCK_BPF_OBJECT}")
add_dependencies(kylinrca_lock_probe_smoke lock_bpf)

add_executable(kylinrca_lock_analyzer_smoke tests/lock_analyzer_smoke.cpp)
target_link_libraries(kylinrca_lock_analyzer_smoke PRIVATE kylinrca_lock_analysis)
target_compile_options(kylinrca_lock_analyzer_smoke PRIVATE -Wall -Wextra -Werror)
add_test(NAME lock_analyzer COMMAND kylinrca_lock_analyzer_smoke)
if(NOT KYLINRCA_CORE_ONLY)
    add_test(NAME lock_probe_help COMMAND kylinrca_lock_probe_smoke --help)
endif()

find_package(Threads REQUIRED)
add_executable(kylinrca_syscall_pid_test tests/syscall_pid_test.cpp)
target_link_libraries(kylinrca_syscall_pid_test PRIVATE
    PkgConfig::LIBBPF Threads::Threads kylinrca_syscall_collector)
target_compile_definitions(kylinrca_syscall_pid_test PRIVATE
    KYLINRCA_SYSCALL_BPF_OBJECT="${SYSCALL_BPF_OBJECT}")
add_dependencies(kylinrca_syscall_pid_test syscall_bpf)

add_executable(kylinrca_lock_wait_workload tests/lock_wait_workload.cpp)
target_link_libraries(kylinrca_lock_wait_workload PRIVATE Threads::Threads)
add_test(NAME lock_wait_workload COMMAND kylinrca_lock_wait_workload --auto --iterations 1)

add_executable(kylinrca_lock_test scenarios/lock_test.cpp)
target_link_libraries(kylinrca_lock_test PRIVATE Threads::Threads)
add_test(NAME mutex_contention_workload
    COMMAND kylinrca_lock_test --scenario contention --threads 8 --auto)
add_test(NAME mutex_uncontended_workload
    COMMAND kylinrca_lock_test --scenario uncontended --threads 8 --auto)
set_tests_properties(mutex_contention_workload mutex_uncontended_workload PROPERTIES TIMEOUT 15)

find_package(Python3 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME mutex_probe_validation
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/mutex_probe_validation_test.py)
    add_test(NAME lock_json_reporter
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/lock_json_reporter_test.py
            $<TARGET_FILE:kylinrca_lock_analyzer_smoke>)
    add_test(NAME lock_rca_validation
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/lock_rca_validation_test.py)
    add_test(NAME lock_rca_script_help
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_lock_rca.py --help)
endif()


# W3 I/O 原始采集：不依赖后续 IoAnalyzer/RCA。
set(IO_BPF_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/io.bpf.o)
add_custom_command(
    OUTPUT ${IO_BPF_OBJECT}
    COMMAND ${CLANG_EXECUTABLE} -g -O2 -Wall -Werror -target bpf
        -D__TARGET_ARCH_${BPF_TARGET_ARCH}
        -I${CMAKE_CURRENT_SOURCE_DIR}/bpf/include
        -I${CMAKE_CURRENT_SOURCE_DIR}/include
        -c ${CMAKE_CURRENT_SOURCE_DIR}/bpf/io.bpf.c -o ${IO_BPF_OBJECT}
    DEPENDS bpf/io.bpf.c bpf/include/io_request_state.h include/event.h include/bpf_abi/io.h
        bpf/include/bpf_common.h ${CMAKE_CURRENT_SOURCE_DIR}/bpf/include/vmlinux.h
    VERBATIM)
add_custom_target(io_bpf ${OPTIONAL_PROBE_ALL} DEPENDS ${IO_BPF_OBJECT})
add_executable(kylinrca_io_probe_smoke ${OPTIONAL_PROBE_EXCLUDE} tests/io_probe_smoke.cpp)
target_include_directories(kylinrca_io_probe_smoke PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(kylinrca_io_probe_smoke PRIVATE PkgConfig::LIBBPF)
target_compile_options(kylinrca_io_probe_smoke PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(kylinrca_io_probe_smoke PRIVATE
    KYLINRCA_IO_BPF_OBJECT="${IO_BPF_OBJECT}")
add_dependencies(kylinrca_io_probe_smoke io_bpf)
if(NOT KYLINRCA_CORE_ONLY)
    add_test(NAME io_probe_help COMMAND kylinrca_io_probe_smoke --help)
endif()

# W3 I/O 按设备和时间窗口聚合事件并生成根因报告。
add_library(kylinrca_io_analysis src/io/analyzer.cpp src/io/report.cpp)
target_include_directories(kylinrca_io_analysis PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(kylinrca_io_analysis PRIVATE -Wall -Wextra -Werror)
add_executable(kylinrca_io_rca_smoke ${OPTIONAL_PROBE_EXCLUDE} tests/io_rca_smoke.cpp)
target_link_libraries(kylinrca_io_rca_smoke PRIVATE kylinrca_io_analysis kylinrca_diagnosis_reporter PkgConfig::LIBBPF)
target_compile_options(kylinrca_io_rca_smoke PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(kylinrca_io_rca_smoke PRIVATE KYLINRCA_IO_BPF_OBJECT="${IO_BPF_OBJECT}")
add_dependencies(kylinrca_io_rca_smoke io_bpf)
add_executable(kylinrca_io_analyzer_smoke tests/io_analyzer_smoke.cpp)
target_link_libraries(kylinrca_io_analyzer_smoke PRIVATE kylinrca_io_analysis)
add_test(NAME io_analyzer COMMAND kylinrca_io_analyzer_smoke)
if(NOT KYLINRCA_CORE_ONLY)
    add_test(NAME io_rca_help COMMAND kylinrca_io_rca_smoke --help)
endif()

add_executable(kylinrca_io_lifecycle_smoke tests/io_lifecycle_smoke.cpp)
target_compile_options(kylinrca_io_lifecycle_smoke PRIVATE -Wall -Wextra -Werror)
add_test(NAME io_request_lifecycle COMMAND kylinrca_io_lifecycle_smoke)

# 仅核对验收规则的非特权测试；真实 fio/BPF 验收需单独运行脚本。
if(Python3_Interpreter_FOUND)
    add_test(NAME io_fio_validation
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/io_fio_validation_test.py)
endif()

# W4 配置与日志模块：可独立构建，无需生成或加载 BPF 对象。
add_library(kylinrca_config STATIC src/config_manager.cpp)
target_include_directories(kylinrca_config PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(kylinrca_config PRIVATE -Wall -Wextra -Werror)

# PUBLIC 使使用 Logger 的目标继承头文件路径及平台线程依赖。
add_library(kylinrca_logger STATIC src/logger.cpp)
target_include_directories(kylinrca_logger PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(kylinrca_logger PUBLIC Threads::Threads)
target_compile_options(kylinrca_logger PRIVATE -Wall -Wextra -Werror)

add_executable(kylinrca_config_demo tests/config_demo.cpp)
target_link_libraries(kylinrca_config_demo PRIVATE kylinrca_config kylinrca_logger)
target_compile_options(kylinrca_config_demo PRIVATE -Wall -Wextra -Werror)

add_executable(kylinrca_config_test tests/config_manager_test.cpp)
target_link_libraries(kylinrca_config_test PRIVATE kylinrca_config)
target_compile_options(kylinrca_config_test PRIVATE -Wall -Wextra -Werror)

# 解析校验和实际文件读取分别注册为 CTest 用例。
add_test(NAME config_manager COMMAND kylinrca_config_test)
add_test(NAME config_example COMMAND kylinrca_config_demo
    ${CMAKE_CURRENT_SOURCE_DIR}/config/kylinrca.conf.example)

# 模块规则与公共配置分别解析，分析器通过统一快照向 Socket 提供结果。
add_library(kylinrca_module_config STATIC src/cpu/config.cpp src/lock/config.cpp src/io/config.cpp
    src/memory/config.cpp src/syscall/config.cpp)
target_include_directories(kylinrca_module_config PUBLIC include)
target_compile_options(kylinrca_module_config PRIVATE -Wall -Wextra -Werror)

# daemon 读取实际 procfs，采样单测则用样板目录调用同一份实现。
add_library(kylinrca_memory_collector STATIC src/memory/collector.cpp)
target_include_directories(kylinrca_memory_collector PUBLIC include)
target_compile_options(kylinrca_memory_collector PRIVATE -Wall -Wextra -Werror)

# 真实 daemon 与合成事件测试复用同一事件队列、分析循环和快照生成逻辑。
add_library(kylinrca_daemon_analysis STATIC
    src/daemon_analysis.cpp src/daemon_snapshot.cpp src/event_queue.cpp
    src/cpu/analyzer.cpp src/cpu/report.cpp
    src/memory/analyzer.cpp src/memory/report.cpp)
target_include_directories(kylinrca_daemon_analysis PUBLIC include)
target_link_libraries(kylinrca_daemon_analysis PUBLIC
    Threads::Threads kylinrca_syscall_analysis kylinrca_lock_analysis kylinrca_io_analysis
    kylinrca_diagnosis_reporter)
target_compile_options(kylinrca_daemon_analysis PRIVATE -Wall -Wextra -Werror)

add_library(kylinrca_socket STATIC src/unix_socket_server.cpp)
target_link_libraries(kylinrca_socket PUBLIC kylinrca_daemon_analysis)
target_compile_options(kylinrca_socket PRIVATE -Wall -Wextra -Werror)

# I/O 采集器只在 daemon 主线程访问探针，分析库和合成场景直接接收健康数据。
add_executable(kylinrcad src/kylinrcad.cpp src/ring_buffer_consumer.cpp
    src/io/collector.cpp)
target_link_libraries(kylinrcad PRIVATE
    kylinrca_socket kylinrca_config kylinrca_logger kylinrca_module_config kylinrca_cpu_collector
    kylinrca_syscall_collector kylinrca_lock_collector kylinrca_memory_collector PkgConfig::LIBBPF)
target_compile_options(kylinrcad PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(kylinrcad PRIVATE
    KYLINRCA_SYSCALL_BPF_OBJECT="${SYSCALL_BPF_OBJECT}"
    KYLINRCA_CPU_BPF_OBJECT="${CPU_BPF_OBJECT}")
add_dependencies(kylinrcad syscall_bpf cpu_bpf)
if(KYLINRCA_CORE_ONLY)
    # 空路径标识此构建未提供探针，避免误加载之前生成的对象。
    target_compile_definitions(kylinrcad PRIVATE
        KYLINRCA_LOCK_BPF_OBJECT="" KYLINRCA_IO_BPF_OBJECT="")
else()
    target_compile_definitions(kylinrcad PRIVATE
        KYLINRCA_LOCK_BPF_OBJECT="${LOCK_BPF_OBJECT}"
        KYLINRCA_IO_BPF_OBJECT="${IO_BPF_OBJECT}")
    add_dependencies(kylinrcad lock_bpf io_bpf)
endif()

add_executable(kylinrca_client src/kylinrca_client.cpp)
target_include_directories(kylinrca_client PRIVATE include)
target_compile_options(kylinrca_client PRIVATE -Wall -Wextra -Werror)

add_executable(kylinrca_io_config_test tests/io_config_test.cpp)
target_link_libraries(kylinrca_io_config_test PRIVATE kylinrca_module_config)
target_compile_options(kylinrca_io_config_test PRIVATE -Wall -Wextra -Werror)
add_test(NAME io_module_config COMMAND kylinrca_io_config_test)

add_executable(kylinrca_cpu_lock_config_test tests/cpu_lock_config_test.cpp
    src/cpu/analyzer.cpp src/cpu/report.cpp)
target_link_libraries(kylinrca_cpu_lock_config_test PRIVATE kylinrca_module_config kylinrca_lock_analysis)
target_compile_options(kylinrca_cpu_lock_config_test PRIVATE -Wall -Wextra -Werror)
add_test(NAME cpu_lock_module_config COMMAND kylinrca_cpu_lock_config_test
    ${CMAKE_CURRENT_SOURCE_DIR}/config/cpu.conf.example ${CMAKE_CURRENT_SOURCE_DIR}/config/lock.conf.example)

add_executable(kylinrca_memory_test tests/memory_test.cpp)
target_link_libraries(kylinrca_memory_test PRIVATE
    kylinrca_daemon_analysis kylinrca_module_config kylinrca_memory_collector)
target_compile_options(kylinrca_memory_test PRIVATE -Wall -Wextra -Werror)
add_test(NAME memory_sampling_and_analysis COMMAND kylinrca_memory_test
    ${CMAKE_CURRENT_SOURCE_DIR}/config/memory.conf.example)

# daemon 回归同时验证队列、五模块窗口、双格式报告、配置选项和 Socket 协议。
add_executable(kylinrca_daemon_fixture tests/daemon_fixture.cpp)
target_link_libraries(kylinrca_daemon_fixture PRIVATE kylinrca_socket)
target_compile_options(kylinrca_daemon_fixture PRIVATE -Wall -Wextra -Werror)
if(Python3_Interpreter_FOUND)
    add_test(NAME daemon_integration
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/daemon_test.py
            $<TARGET_FILE:kylinrca_daemon_fixture> $<TARGET_FILE:kylinrcad>
            $<TARGET_FILE:kylinrca_client>)
    set_tests_properties(daemon_integration PROPERTIES TIMEOUT 30)
else()
    add_test(NAME daemon_pipeline COMMAND kylinrca_daemon_fixture --self-test)
endif()
