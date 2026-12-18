#ifndef KYLINRCA_MODULE_CONFIG_READER_H
#define KYLINRCA_MODULE_CONFIG_READER_H
#include <charconv>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <istream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <utility>

// 各模块共用文本格式和数字校验；模块字段与诊断规则由各自解析器管理。
namespace module_config {
struct Field {
    std::string key, value;
    std::size_t line;
};
// 给字段错误附加行号，显式配置错误时中止启动，不静默采用默认值。
[[noreturn]] inline void fail(std::size_t line, const std::string& message)
{
    throw std::runtime_error("line " + std::to_string(line) + ": " + message);
}
// 去掉配置行或字段两端空白，字段内部保持原样交给类型校验。
inline std::string trim(std::string_view text)
{
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) return {};
    const auto last = text.find_last_not_of(" \t\r\n");
    return std::string(text.substr(first, last - first + 1));
}
// 从输入流读取键值和行号，统一拒绝重复项、空值、空字节及读取故障；返回值拥有独立文本。
inline std::vector<Field> read(std::istream& input)
{
    std::vector<Field> fields;
    std::set<std::string> seen;
    std::string raw;
    std::size_t line = 0;
    while (std::getline(input, raw)) {
        ++line;
        const auto text = trim(raw);
        if (text.empty() || text.front() == '#') continue;
        if (text.find('\0') != std::string::npos) fail(line, "NUL byte is not allowed");
        const auto separator = text.find('=');
        if (separator == std::string::npos) fail(line, "expected key=value");
        auto key = trim(std::string_view(text).substr(0, separator));
        auto value = trim(std::string_view(text).substr(separator + 1));
        if (key.empty() || value.empty()) fail(line, "key and value must not be empty");
        if (!seen.insert(key).second) fail(line, "duplicate key: " + key);
        fields.push_back({std::move(key), std::move(value), line});
    }
    if (input.bad() || (input.fail() && !input.eof()))
        throw std::runtime_error("module config stream read failed");
    return fields;
}
// 公共和模块解析器传入原字段与闭区间。拒绝溢出、后缀和越界值，报错保留键名与行号。
inline uint32_t integer(const Field& field, uint32_t low = 1, uint32_t high = UINT32_MAX)
{
    uint32_t value = 0;
    const auto* end = field.value.data() + field.value.size();
    const auto parsed = std::from_chars(field.value.data(), end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end || value < low || value > high)
        fail(field.line, field.key + " must be an integer in [" +
             std::to_string(low) + ", " + std::to_string(high) + "]");
    return value;
}
// 解析 0..100 的有限百分比，可含小数；拒绝符号、指数、单位后缀和非数值。
inline double percent(const Field& field)
{
    const auto& text = field.value;
    double value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value,
                                        std::chars_format::fixed);
    if (text.empty() || text.find_first_not_of("0123456789.") != std::string_view::npos ||
        parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() ||
        !std::isfinite(value) || value < 0 || value > 100)
        fail(field.line, field.key + " expected finite decimal percent in [0, 100]");
    return value;
}
// 各模块的 load 入口共用文件打开和错误路径包装，再调用对应模块自己的 parse。
template<typename Config>
Config load(const std::string& path)
{
    std::ifstream input(path);
    if (!input.is_open()) throw std::runtime_error("cannot open module config file: " + path);
    try {
        return Config::parse(input);
    } catch (const std::runtime_error& error) {
        throw std::runtime_error(path + ": " + error.what());
    }
}
} // 模块配置基础读取函数结束
#endif
