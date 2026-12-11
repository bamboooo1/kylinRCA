#ifndef KYLINRCA_DIAGNOSIS_REPORTER_H
#define KYLINRCA_DIAGNOSIS_REPORTER_H

#include "diagnosis.h"

#include <iosfwd>

// 写入一组统计或证据字段，调用方负责对象外层和前置字段。
void write_fields_json(std::ostream& output, const std::vector<DiagnosisField>& fields, bool has_fields);

// 将当前告警列表写入统一 JSON；快照元数据由调用方写在外层。
void write_diagnoses_json(std::ostream& output, const std::vector<Diagnosis>& diagnoses);

// 将同一份快照渲染成 Markdown，保留对象、证据和批次号；没有告警时明确说明。
std::string diagnosis_markdown(const DiagnosisReport& report);

// 为 JSON 协议编码一个字符串，保留 Markdown 的换行和控制字符。
void write_json_string(std::ostream& output, std::string_view value);

#endif
