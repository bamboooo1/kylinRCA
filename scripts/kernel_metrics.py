"""按 daemon 的程序 ID 归属 Map，读取基准主阶段两端的内核累计计数。"""

import ctypes as ct
from ctypes.util import find_library
import json
import os
import time

from check_shutdown import process_resources
from validation_common import require, run

# 顺序与 include/bpf_abi 中的枚举一致。旧版 Syscall 无统计表，保留缺测。
KEYS = {
    "cpu_stats": "wakeup_update_fail wakeup_miss oncpu_update_fail oncpu_miss requeue_update_fail "
                 "ringbuf_drop delete_fail bad_runqueue_timestamp bad_oncpu_timestamp",
    "ringbuf_submit_": "emitted",
    "lock_stats": "futex_enter wait_enter wait_exit start_update_fail start_miss delete_fail "
                  "ringbuf_drop bad_timestamp thread_exit_cleanup",
    "io_stats": "issue complete partial requeue unmatched map_update_fail map_delete_fail ringbuf_drop "
                "bad_timestamp read_fail emitted reissue",
    "syscall_stats": "enter filtered start_update_fail emitted ringbuf_drop thread_exit_cleanup delete_fail",
}


def owned_maps(ids, programs, maps):
    """只接受目标进程持有的探针，按程序引用的 Map ID 去重。同名 events 不能跨模块合并。"""
    owners = {}
    names = {}
    for prog in programs:
        if prog["id"] not in ids:
            continue
        name = prog["name"]
        module = next((m for prefix, m in (("handle_sched", "cpu"), ("handle_sys", "syscall"),
                                          ("handle_lock", "lock"), ("handle_io", "io"))
                       if name.startswith(prefix)), None)
        require(module, f"无法识别探针 {name}")
        names[prog["id"]] = name
        for mid in prog["map_ids"]:
            require(owners.setdefault(mid, module) == module, "Map 被多个模块共用")
    selected = [dict(row, module=owners[row["id"]]) for row in maps if row["id"] in owners]
    require(ids and set(names) == set(ids) and len(selected) == len(owners), "程序或 Map 已消失")
    return dict(programs=names, maps=selected, online_cpus=os.cpu_count())


def inventory(pid):
    """预热前盘点目标实例的内核对象，记录内核报告的容量和 memlock，缺失字段不补零。"""
    ids = process_resources(pid)["programs"]
    result = owned_maps(ids, json.loads(run(["bpftool", "-j", "prog", "show"])),
                        json.loads(run(["bpftool", "-j", "map", "show"])))
    result["libbpf"] = find_library("bpf")
    require(result["libbpf"], "缺少 libbpf 动态库")
    return result


def counters(kernel):
    """在负载边界读取固定布局的 per-CPU 统计，按可能 CPU 数分配缓冲区，读完立即关闭 FD。"""
    lib = ct.CDLL(kernel["libbpf"], use_errno=True)
    cpus = lib.libbpf_num_possible_cpus()
    require(cpus > 0, "无法读取可能 CPU 数")
    values = (ct.c_uint64 * cpus)()
    result = dict(begin_ns=time.monotonic_ns(), modules={})
    for row in kernel["maps"]:
        data = result["modules"].setdefault(row["module"], {})
        keys = KEYS.get(row["name"][:15])
        if not keys:
            continue
        require(row["type"] == "percpu_array" and row["bytes_key"] == 4 and row["bytes_value"] == 8
                and row["max_entries"] == len(keys.split()), "统计表布局不符")
        fd = lib.bpf_map_get_fd_by_id(row["id"])
        require(fd >= 0, f"统计表不可用 {row['id']}")
        try:
            for index, key in enumerate(keys.split()):
                if lib.bpf_map_lookup_elem(fd, ct.byref(ct.c_uint32(index)), values):
                    raise OSError(ct.get_errno(), row["name"])
                data[key] = sum(values)
        finally:
            os.close(fd)
    result["end_ns"] = time.monotonic_ns()
    return result


def summarize(kernel):
    """用同一组 Map 的两端读数计算上报速率，分列更新失败和预留失败，拒绝倒退的计数。"""
    first, last = kernel["first"], kernel["last"]
    seconds = (last["begin_ns"] - first["begin_ns"]) / 1e9
    require(seconds > 0, "内核统计时间未推进")
    summary = {}
    for module, start in first["modules"].items():
        delta = {key: last["modules"][module][key] - value for key, value in start.items()}
        require(all(v >= 0 for v in delta.values()), "内核计数回退")
        if module == "lock":
            delta["emitted"] = delta["wait_exit"] - delta["bad_timestamp"] - delta["ringbuf_drop"]
            require(delta["emitted"] >= 0, "锁事件计数边界不一致")
        require("emitted" in delta or (module == "syscall" and not delta), f"{module} 缺少上报计数")
        summary[module] = dict(delta=delta, emitted_per_sec=delta["emitted"] / seconds if delta else None)
    return summary
