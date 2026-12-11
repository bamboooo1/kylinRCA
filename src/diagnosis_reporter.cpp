#include "diagnosis_reporter.h"

#include <cmath>
#include <iomanip>
#include <limits>
#include <sstream>
#include <type_traits>

namespace {

// 将责任对象映射成 JSON 和 Markdown 共用的名字。
std::string_view target_name(DiagnosisTargetKind kind)
{
    switch (kind) {
    case DiagnosisTargetKind::unknown: return "unknown";
    case DiagnosisTargetKind::system: return "system";
    case DiagnosisTargetKind::process: return "process";
    case DiagnosisTargetKind::thread: return "thread";
    case DiagnosisTargetKind::device: return "device";
    case DiagnosisTargetKind::lock: return "lock";
    }
    return "unknown";
}

// 由统一报告的两种渲染方式调用，使用相同的置信度文字。
std::string_view confidence_name(DiagnosisConfidence confidence)
{
    switch (confidence) {
    case DiagnosisConfidence::low: return "low";
    case DiagnosisConfidence::medium: return "medium";
    case DiagnosisConfidence::high: return "high";
    }
    return "low";
}

// 对象标识和证据共用值格式。保留整数和 TID 列表，非有限数值输出 null。
void write_value(std::ostream& output, const DiagnosisValue& value)
{
    std::visit([&](const auto& item) {
        using Value = std::decay_t<decltype(item)>;
        if constexpr (std::is_same_v<Value, std::string>) {
            write_json_string(output, item);
        } else if constexpr (std::is_same_v<Value, std::vector<uint32_t>>) {
            output << '[';
            for (std::size_t i = 0; i < item.size(); ++i) {
                if (i)
                    output << ',';
                output << item[i];
            }
            output << ']';
        } else if constexpr (std::is_same_v<Value, double>) {
            if (std::isfinite(item))
                output << item;
            else
                output << "null";
        } else {
            output << item;
        }
    }, value);
}

// 统一设置数值格式，避免两种报告对同一证据使用不同精度。
void set_report_precision(std::ostream& output)
{
    output << std::boolalpha << std::setprecision(std::numeric_limits<double>::max_digits10);
}

} // 命名空间结束

void write_fields_json(std::ostream& output, const std::vector<DiagnosisField>& fields, bool has_fields)
{
    for (const auto& [name, value] : fields) {
        if (has_fields)
            output << ',';
        has_fields = true;
        write_json_string(output, name);
        output << ':';
        write_value(output, value);
    }
}

void write_json_string(std::ostream& output, std::string_view value)
{
    constexpr char hex[] = "0123456789abcdef";
    output << '"';
    for (const unsigned char character : value) {
        switch (character) {
        case '"': output << "\\\""; break;
        case '\\': output << "\\\\"; break;
        case '\n': output << "\\n"; break;
        case '\r': output << "\\r"; break;
        case '\t': output << "\\t"; break;
        default:
            if (character < 0x20)
                output << "\\u00" << hex[character >> 4] << hex[character & 0x0f];
            else
                output << character;
            break;
        }
    }
    output << '"';
}

void write_diagnoses_json(std::ostream& output, const std::vector<Diagnosis>& diagnoses)
{
    set_report_precision(output);
    output << '[';
    bool first = true;
    for (const auto& diagnosis : diagnoses) {
        if (!first)
            output << ',';
        first = false;
        output << "{\"type\":";
        write_json_string(output, diagnosis.type);
        output << ",\"target\":{\"kind\":";
        write_json_string(output, target_name(diagnosis.target_kind));
        write_fields_json(output, diagnosis.target_identity, true);
        output << "},\"window\":{\"start_ns\":" << diagnosis.window_start_ns
               << ",\"end_ns\":" << diagnosis.window_end_ns << "},\"confidence\":";
        write_json_string(output, confidence_name(diagnosis.confidence));
        output << ",\"evidence\":{";
        write_fields_json(output, diagnosis.evidence, false);
        output << "}}";
    }
    output << ']';
}

std::string diagnosis_markdown(const DiagnosisReport& report)
{
    std::ostringstream output;
    set_report_precision(output);
    output << "# KylinRCA diagnosis report\n\n"
           << "- **Snapshot ID** " << report.snapshot_id << '\n'
           << "- **Updated (ns)** " << report.updated_ns << '\n'
           << "- **Final** " << report.final << "\n\n";
    if (report.diagnoses.empty())
        output << "No active diagnoses.\n";
    for (const auto& diagnosis : report.diagnoses) {
        output << "## " << diagnosis.type << "\n\n"
               << "- **Target** `" << target_name(diagnosis.target_kind) << '`';
        for (const auto& [name, value] : diagnosis.target_identity) {
            output << " `" << name << '=';
            write_value(output, value);
            output << '`';
        }
        output << "\n- **Window (ns)** " << diagnosis.window_start_ns << " to "
               << diagnosis.window_end_ns << "\n- **Confidence** " << confidence_name(diagnosis.confidence)
               << "\n\n| Evidence | Value |\n| --- | --- |\n";
        for (const auto& [name, value] : diagnosis.evidence) {
            output << "| `" << name << "` | `";
            write_value(output, value);
            output << "` |\n";
        }
        output << '\n';
    }
    return output.str();
}
