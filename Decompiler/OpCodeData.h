#pragma once
#include <string>
#include <map>
#include <vector>
#include <cstdint>

enum class OperandType {
    InlineNone,          // 0 bytes
    ShortInlineI,        // 1 byte (int8/uint8)
    InlineI,             // 4 bytes (int32)
    InlineI8,            // 8 bytes (int64)
    ShortInlineR,        // 4 bytes (float32)
    InlineR,             // 8 bytes (float64)
    ShortInlineBrTarget, // 1 byte (signed offset)
    InlineBrTarget,      // 4 bytes (signed offset)
    InlineMethod,        // 4 bytes (Metadata Token)
    InlineField,         // 4 bytes (Metadata Token)
    InlineType,          // 4 bytes (Metadata Token)
    InlineString,        // 4 bytes (Metadata Token)
    InlineSig,           // 4 bytes (Metadata Token)
    InlineTok,           // 4 bytes (General Metadata Token)
    InlineVar,           // 2 bytes (uint16 index)
    ShortInlineVar,      // 1 byte (uint8 index)
    InlineSwitch         // Variable (N targets)
};

struct OpCodeDef {
    std::string name;
    OperandType operandType;
};

extern std::map<uint16_t, OpCodeDef> OpCodeTable; // global map of CIL opcodes

void InitializeOpCodeTable();