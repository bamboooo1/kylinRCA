#include "analysis_window.h"

#include <stdexcept>

// 与 worker 使用同一个窗口。起点故意偏离整秒，检验补算、重复通知和大跨度时钟。
int main()
{
    constexpr uint64_t second = 1'000'000'000;
    constexpr uint64_t origin = 2'300'000'000;
    AnalysisWindow window(origin, 5 * second);
    const auto now = origin + 16 * second;
    if (window.elapsed(origin - 1) || window.elapsed(window.end_ns() - 1) ||
        window.elapsed(window.end_ns()) != 1 || window.elapsed(now) != 3)
        throw std::runtime_error("unexpected deadline");
    for (unsigned i = 0; i < 3; ++i) {
        if (window.start_ns() != origin + i * 5 * second || !window.elapsed(now))
            throw std::runtime_error("window drift");
        window.advance();
    }
    if (window.elapsed(now) || window.end_ns() != origin + 20 * second)
        throw std::runtime_error("duplicate settlement");
    // 采样期限不能整除窗口或跨过多个公共窗时，只读一次，后继期限仍对齐原点。
    AnalysisWindow sampler(origin, 7 * second);
    if (sampler.take_due(origin + 5 * second) || sampler.take_due(now) != origin + 14 * second ||
        sampler.take_due(now) || sampler.end_ns() != origin + 21 * second)
        throw std::runtime_error("sample deadline drift");
    const auto later = origin + 1'000'000'000 * second;
    window.advance(window.elapsed(later));
    if (window.start_ns() != later) throw std::runtime_error("skipped period");
    try {
        AnalysisWindow invalid(0, 0);
    } catch (const std::invalid_argument&) {
        return 0;
    }
    throw std::runtime_error("zero interval");
}
