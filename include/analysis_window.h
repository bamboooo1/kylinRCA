#ifndef KYLINRCA_ANALYSIS_WINDOW_H
#define KYLINRCA_ANALYSIS_WINDOW_H

#include <cstdint>
#include <stdexcept>

// 主线程用相同的单调时钟起点计算唤醒期限，只有 worker 结算并发布业务窗口。
// 时间单位为纳秒。每个事件按完成时间进入 [start_ns, end_ns)。
class AnalysisWindow {
public:
    // 从启动时刻或指定回放起点开始计时，零周期无法推进。
    AnalysisWindow(uint64_t start_ns, uint64_t size_ns) : start_(start_ns), size_(size_ns)
    {
        if (!size_) throw std::invalid_argument("window must be positive");
    }

    uint64_t start_ns() const { return start_; }
    uint64_t end_ns() const { return start_ + size_; }

    // 迟到的唤醒可能跨过多个完整周期。旧时间不倒退，也不重复结算。
    uint64_t elapsed(uint64_t now_ns) const
    {
        return now_ns > start_ ? (now_ns - start_) / size_ : 0;
    }

    // 采集端每次唤醒只需最近一个已到期限。尚未到期返回 0，不补造错过的读数。
    uint64_t take_due(uint64_t now_ns)
    {
        const auto count = elapsed(now_ns);
        if (!count) return 0;
        advance(count);
        return start_;
    }

    // worker 每结算一次走一步。采集端可一次跳过多个期限。
    void advance(uint64_t count = 1) { start_ += count * size_; }

private:
    uint64_t start_;
    uint64_t size_;
};

#endif
