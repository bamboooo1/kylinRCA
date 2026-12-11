#ifndef KYLINRCA_BPF_COUNTER_H
#define KYLINRCA_BPF_COUNTER_H

#include <bpf/bpf.h>
#include <algorithm>
#include <cstdint>
#include <numeric>
#include <optional>
#include <vector>

// 调用方按 possible CPU 数准备缓冲区，完整读取单个 Map 项；失败时不把缺失当作零。
inline std::optional<uint64_t> read_per_cpu_counter(int fd, uint32_t key, std::vector<uint64_t>& values,
                                                  bool take_max = false)
{
    if (values.empty() || bpf_map_lookup_elem(fd, &key, values.data()) != 0)
        return std::nullopt;
    if (take_max)
        return *std::max_element(values.begin(), values.end());
    return std::accumulate(values.begin(), values.end(), uint64_t{0});
}

#endif
