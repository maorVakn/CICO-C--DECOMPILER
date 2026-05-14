#include "Disassembler.h"

/*
parses the .NET method header and extracts raw IL instructions
.NET methods use 2 header formats: 1. Tiny: for methods < 64 bytes with no exceptions and max stack <= 8.   2. Fat: for complex methods with local variables, exception handlers, and larger code sizes.
@param loader reference to the DotNetLoader for RVA to offset conversion
@param buffer the raw binary content of the PE file
@param methodRVA the relative virtual address of the method body
@return MethodBody struct
*/
MethodBody Disassembler::readMethodBody(DotNetLoader& loader, const std::vector<char>& buffer, uint32_t methodRVA)
{
    MethodBody body;
    body.isFat = false; // Default to false
    uint32_t offset = loader.rvaToFileOffset(methodRVA);
    if (offset == 0 || offset >= buffer.size())
    {
        return body;
    }

    uint8_t firstByte = static_cast<uint8_t>(buffer[offset]);
    uint8_t format = firstByte & CorILMethod_FatFormat; // mask for last 2 bits

    if (format == CorILMethod_TinyFormat) // Tiny header
    {
        body.maxStack = 8;
        uint32_t codeSize = firstByte >> 2;
        body.iLCode.assign(buffer.begin() + offset + 1, buffer.begin() + offset + 1 + codeSize);
        body.isValid = true;
    }
    else if (format == CorILMethod_FatFormat) // Fat header
    {
        body.isFat = true;
        if (offset + 12 > buffer.size())
        {
            return body;
        }
        uint16_t flagAndSize = *reinterpret_cast<const uint16_t*>(&buffer[offset]);
        body.maxStack = *reinterpret_cast<const uint16_t*>(&buffer[offset + 2]);
        uint32_t codeSize = *reinterpret_cast<const uint32_t*>(&buffer[offset + 4]);
        body.localVarSigToken = *reinterpret_cast<const uint32_t*>(&buffer[offset + 8]);
        body.iLCode.assign(buffer.begin() + offset + 12, buffer.begin() + offset + 12 + codeSize);
        body.hasExceptionHandlers = (flagAndSize & CorILMethod_MoreSects) != 0;
        body.isValid = true;
    }

    return body;
}

/*
performs a linear scan disassembly of raw IL bytes
iterates through the IL code stream identifying opcodes and increasing the program counter based on the instruction's operandType
@param body the MethodBody struct containing the IL code vector
@param us the #US stream for ldstr resolution
@return a list of human readable instructions
*/
std::vector<DecodedInstruction> Disassembler::disassemble(MethodBody& body, DotNetLoader& loader, UsStream& us)
{
    std::vector<DecodedInstruction> instructions;
    uint32_t pc = 0;
    const std::vector<uint8_t>& code = body.iLCode;

    while (pc < code.size())
    {
        DecodedInstruction inst;
        inst.offset = pc;
        uint32_t startPC = pc;

        uint16_t opcodeValue = code[pc++]; // reading opcode 
        if (opcodeValue == 0xFE && pc < code.size()) // handle 0xFE prefix
        {
            opcodeValue = (opcodeValue << 8) | code[pc++];
        }

        inst.opCodeValue = opcodeValue;

        auto it = OpCodeTable.find(opcodeValue); // look for the opcode in the global opcodes table
        if (it == OpCodeTable.end())
        {
            continue; // unknown opcode
        }

        const OpCodeDef& def = it->second;
        inst.opCodeName = def.name;
        inst.token = 0; // initialize token to 0

        // reading operand based on type
        switch (def.operandType)
        {
        case OperandType::InlineNone:
            inst.operandText = "";
            break;

        case OperandType::ShortInlineI:
        case OperandType::ShortInlineVar:
            if (pc < code.size())
            {
                uint8_t val = code[pc++];
                inst.token = val; // store the index so TypeAnalysis knows which variable it is
                inst.operandText = std::to_string(val);
            }
            break;

        case OperandType::ShortInlineBrTarget:
            if (pc < code.size())
            {
                int8_t offset = static_cast<int8_t>(code[pc++]);
                // Calculate target address relative to the end of this instruction
                // Assuming standard 1-byte opcode + 1-byte operand = 2 bytes total length
                int32_t targetAddress = inst.offset + 2 + offset;

                // FIX: Format as Hexadecimal (e.g., IL_20)
                std::stringstream ss;
                ss << "IL_" << std::hex << std::uppercase << targetAddress;
                inst.operandText = ss.str();
            }
            break;

        case OperandType::InlineI:
        case OperandType::ShortInlineR:
            if (pc + 4 <= code.size())
            {
                int32_t val = *reinterpret_cast<const int32_t*>(&code[pc]);
                pc += 4;
                inst.operandText = std::to_string(val);
            }
            break;

        case OperandType::InlineBrTarget:
            if (pc + 4 <= code.size()) {
                int32_t offset = *reinterpret_cast<const int32_t*>(&code[pc]);
                pc += 4;

                // pc is now pointing to the next instruction
                int32_t targetAddress = pc + offset;

                // FIX: Format as Hexadecimal (e.g., IL_20)
                std::stringstream ss;
                ss << "IL_" << std::hex << std::uppercase << targetAddress;
                inst.operandText = ss.str();
            }
            break;

        case OperandType::InlineI8:
        case OperandType::InlineR:
            if (pc + 8 <= code.size()) {
                int64_t val = *reinterpret_cast<const int64_t*>(&code[pc]);
                pc += 8;
                inst.operandText = std::to_string(val);
            }
            break;

        case OperandType::InlineString:
            if (pc + 4 <= code.size()) {
                uint32_t token = *reinterpret_cast<const uint32_t*>(&code[pc]);
                pc += 4;
                inst.token = token;
                // Use UsStream to resolve the string
                inst.operandText = "\"" + getStringByToken(token, us) + "\"";
            }
            break;

        case OperandType::InlineMethod:
        case OperandType::InlineField:
        case OperandType::InlineType:
        case OperandType::InlineTok:
        case OperandType::InlineSig:
            if (pc + 4 <= code.size()) {
                uint32_t token = *reinterpret_cast<const uint32_t*>(&code[pc]);
                pc += 4;
                inst.token = token;
                inst.operandText = resolveMetadataToken(token, loader);
            }
            break;

        case OperandType::InlineVar:
            if (pc + 2 <= code.size()) {
                uint16_t index = *reinterpret_cast<const uint16_t*>(&code[pc]);
                pc += 2;
                inst.token = index; // store the index
                inst.operandText = std::to_string(index);
            }
            break;

        case OperandType::InlineSwitch:
            if (pc + 4 <= code.size())
            {
                uint32_t numTargets = *reinterpret_cast<const uint32_t*>(&code[pc]);
                pc += 4; // Advance past the count

                // The base offset for switch jumps is the instruction AFTER the switch
                // calculating where PC will be after reading all target offsets
                uint32_t baseOffset = pc + (numTargets * 4);

                std::stringstream ss;
                ss << "switch (";

                for (uint32_t i = 0; i < numTargets; i++)
                {
                    if (pc + 4 <= code.size())
                    {
                        int32_t targetOffset = *reinterpret_cast<const int32_t*>(&code[pc]);
                        pc += 4;

                        // Calculate absolute target address
                        int32_t absoluteTarget = baseOffset + targetOffset;

                        ss << "IL_" << std::hex << std::uppercase << absoluteTarget;

                        if (i < numTargets - 1)
                        {
                            ss << ", ";
                        }
                    }
                }
                ss << ")";
                inst.operandText = ss.str();
            }
            break;
        }
        inst.length = pc - startPC;
        instructions.push_back(inst);
    }
    return instructions;
}

/*
translates 4 byte metadata token into a human readable string
@param token the 32 bit metadata token
@param loader the DotNetLoader containing the parsed metadata vectors
@return the name of the resolved entity (for example WriteLine)
*/
std::string Disassembler::resolveMetadataToken(uint32_t token, DotNetLoader& loader)
{
    uint8_t tableId = static_cast<uint8_t>(token >> 24);
    uint32_t rid = token & 0x00FFFFFF; // the row index - RID
    if (rid == 0)
    {
        return "NULL_TOKEN";
    }

    switch (tableId)
    {
    case 0x02: // TypeDef (classes in this file)
        if (rid <= loader._typeDefs.size())
        {
            return loader._typeDefs[rid - 1].name;
        }
        break;
    case 0x06: // MethodDef (methods in this file)
        if (rid <= loader._methodDefs.size())
        {
            return loader._methodDefs[rid - 1].name;
        }
        break;
    case 0x04: // FieldDef (fields in this file)
        if (rid <= loader._fieldDefs.size())
        {
            return loader._fieldDefs[rid - 1].name;
        }
        break;
    case 0x0A: // MemberRef (external methods/ fields like Console.WriteLine)
        if (rid <= loader._memberRefs.size())
        {
            return loader._memberRefs[rid - 1].name;
        }
        break;
    case 0x01: // TypeRef (external classes like System.Console)
        if (rid <= loader._typeRefs.size())
        {
            return loader._typeRefs[rid - 1].nameType;
        }
        break;
    }

    // if name not found returning the hex
    char buf[32];
    snprintf(buf, sizeof(buf), "Token_0x%08X", token);
    return buf;
}


/*
helper function for extracting a UTF-16 string from the #US stream using a metadata token
@param token the token from an ldstr instruction
@param us the user string stream object
@return the actual string literal found in the binary
*/
std::string Disassembler::getStringByToken(uint32_t token, const UsStream& us)
{
    uint32_t offset = token & 0x00FFFFFF; // getting the offset (the lower 24 bits from the token)
    if (offset == 0 || offset >= us.data.size()) // checking for UsStream buffer
    {
        return "";
    }
    uint32_t length = us.data[offset];
    uint32_t lengthSize = 1;

    if (length & 0x80) // if the first bit is 1, the length is longer
    {
        if ((length & 0xC0) == 0x80) // 2-byte length
        {
            length = ((us.data[offset] & 0x3F) << 8) | us.data[offset + 1];
            lengthSize = 2;
        }
        else // 4-byte length
        {
            length = ((us.data[offset] & 0x1F) << 24) | (us.data[offset + 1] << 16) | (us.data[offset + 2] << 8) | us.data[offset + 3];
            lengthSize = 4;
        }
    }

    // extracting characters
    std::string result;
    uint32_t stringStart = offset + lengthSize;
    // moving by 2 bytes due to the UTF-16LE
    for (uint32_t i = 0; i < length - 1; i += 2) // length includes the terminal byte (usually 0x00 or 0x01), so we loop through length-1
    {
        if (stringStart + i < us.data.size())
        {
            result += static_cast<char>(us.data[stringStart + i]);
        }
    }

    return result;
}

size_t Disassembler::getOperandSize(const OperandType& type) const
{
    switch (type) {
    case OperandType::InlineNone:           return 0;
    case OperandType::ShortInlineI:        return 1; // e.g. ldc.i4.s
    case OperandType::ShortInlineVar:      return 1; // e.g. ldloc.s
    case OperandType::ShortInlineBrTarget: return 1;
    case OperandType::InlineVar:           return 2; // e.g. ldloc
    case OperandType::InlineI:             return 4;
    case OperandType::InlineBrTarget:      return 4;
    case OperandType::InlineField:         return 4; // Token
    case OperandType::InlineMethod:        return 4; // Token
    case OperandType::InlineType:          return 4; // Token
    case OperandType::InlineString:        return 4; // Token
    case OperandType::InlineSig:           return 4; // Token
    case OperandType::InlineTok:           return 4; // Token
    case OperandType::ShortInlineR:        return 4;
    case OperandType::InlineI8:            return 8;
    case OperandType::InlineR:             return 8;
    case OperandType::InlineSwitch:        return 0; // Special case: variable length
    default:                               return 0;
    }
}