#pragma once

#include <vector>
#include <string>
#include <stack>
#include <memory> 
#include <cstdint>
#include "DotNetLoader.h"
#include "AST.h"
#include "OpCodeData.h"

class TypeAnalysis
{
public:

    std::shared_ptr<BlockNode> analyzeMethodToAST(const std::vector<DecodedInstruction>& instructions, DotNetLoader& loader, std::string type,
        const std::vector<std::string>& localTypes = {});
    uint32_t decompressMetadataInt(const std::vector<char>& blob, uint32_t& offset);
    uint32_t decompressMetadataInt2(const std::vector<uint8_t>& data, uint32_t& offset);
    std::string getCSharpTypeName(const ElementType& type) const;
    std::vector<std::string> buildMethodSignature(const MethodDefEntry& method, DotNetLoader& loader, int id);
    uint32_t decodeMetadataToken(uint32_t val);


private:

    void handleCall(const ResolvedToken& info, std::stack<std::string>& typeStack, std::shared_ptr<BlockNode>& currentBlock);
};